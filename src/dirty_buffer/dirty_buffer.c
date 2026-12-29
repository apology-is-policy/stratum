/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_dirty_buffer — per-inode plaintext write buffer (SWISS-4q-flush).
 *
 *   see include/stratum/dirty_buffer.h for the public API.
 *   see specs/writeback.tla for the spec this realizes.
 *
 * Internal data structure:
 *
 *   bucket[STM_DBUF_BUCKETS]   — hash table, chained
 *      → inode_entry           — one per buffered (dataset_id, ino)
 *          → range (sorted)    — one per contiguous buffered range
 *              ↓
 *              uint8_t *data   — heap-allocated, owned by the buffer
 *          → cover (sorted)    — what drains rewrite around the ranges
 *
 *   The hash buckets are fixed at STM_DBUF_BUCKETS (256). Collision
 *   chains are short for realistic workloads (per-inode entries are
 *   bounded by the global cap / per-inode min-write-size, ~64K worst
 *   case, ~256 per bucket worst case — short enough that linear scan
 *   inside a bucket is fine).
 *
 *   Ranges within an inode_entry are kept in an array of pointers
 *   sorted by `off`, with the invariant that pairwise ranges are
 *   NON-OVERLAPPING (writeback.tla::BufferRangesNonOverlapWithinIno).
 *   Insert maintains this by SPLIT-SALVAGING overlapped ranges: the
 *   new range supersedes only the bytes it actually covers; a
 *   partially-overlapped range's sticking-out head/tail bytes are
 *   preserved as remnant ranges (at most two exist -- only the first
 *   overlapped range can stick out before the write, only the last
 *   can stick out past it). Whole-dropping a partially-overlapped
 *   range would DISCARD its non-overlapped bytes -- the Thylacine
 *   #342 on-disk zeros corruption (a 41-byte updateBuildID stamp
 *   dropped a buffered 186-byte compiler flush; the lost bytes fell
 *   through to an underlying extent's zero pad). The same lost-tail
 *   class the extent layer's covering write closed (#352-F1), one
 *   layer up.
 *
 *   A program that writes a line at a time makes one insert per line. A
 *   small write that goes on where a range ends is put behind that range's
 *   bytes, up to DBUF_JOIN_MAX. Everything else finds its place by a binary search, so neither
 *   the number of ranges nor that of the covers is walked by an insert, a
 *   read or a drain.
 *
 *   What it holds is a file's cleartext, of a sealed dataset's too. A buffer
 *   it lets go of, to the shelf or to the heap, is wiped first (let_go), so a
 *   logout that has drained a home leaves none of its bytes in here.
 *
 * Concurrency: every public call locks buf->mu before touching state.
 * Drain callbacks run UNDER buf->mu — caller MUST NOT re-enter the
 * buffer from the callback (would deadlock).
 */

#include <stratum/dirty_buffer.h>
#include <stratum/dirty_buffer_testing.h>
#include <stratum/crypto.h>
#include <stratum/super.h>     /* STM_UB_SIZE — extent block granularity */

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define STM_DBUF_BUCKETS STM_DIRTY_BUFFER_PARTS

/* The covering write a drain makes for a range that partly overlaps
 * extents: every range inside it shares this one charge, so writes into
 * one extent pay for its rewrite once. Its extents stay as they were while
 * a range inside it is buffered: an op that rewrites extents drains the
 * inode first, and a drain's covering write takes in every buffered byte
 * below where it ends. */
typedef struct stm_dbuf_cover {
    uint64_t               lo, hi;   /* bytes, block-aligned; lo == hi: not
                                      * known, so never shared */
    uint64_t               charge;   /* the whole covering write */
    uint32_t               refs;     /* buffered ranges inside it */
    uint32_t               keep;     /* an insert's scratch: refs after it */
    struct stm_dbuf_cover *next;     /* an insert's list of those it ends */
} stm_dbuf_cover;

#define COVER_ENDS UINT32_MAX      /* `keep` of a cover on that list */

typedef struct stm_dbuf_range {
    uint64_t                off;
    uint64_t                len;
    uint64_t                charge;   /* footprint blocks: its span, or only
                                       * its records inside a cover */
    stm_dbuf_cover         *cover;    /* NULL: its drain writes its span */
    uint64_t                cap;      /* data allocation size (>= len; a
                                       * shelf-reused buffer keeps its true
                                       * capacity so re-shelving never
                                       * shrinks the shelf's metadata) */
    bool                    grown;    /* a small write was put behind it,
                                       * or refused after room was made */
    uint8_t                *data;     /* owned; nothing of a file's behind
                                       * the first len bytes */
} stm_dbuf_range;

/* Pointers in order, v[begin .. begin + n), with room at both ends: a drain
 * takes from the front and moves nothing. */
typedef struct {
    void  **v;
    size_t  begin, n, cap;
} dbuf_vec;

typedef struct stm_dbuf_inode {
    uint64_t                dataset_id;
    uint64_t                ino;
    size_t                  bytes;   /* sum of all ranges' len */
    uint64_t                footprint_blocks; /* ranges' and covers' charges */
    dbuf_vec                ranges;  /* stm_dbuf_range, by off */
    dbuf_vec                covers;  /* stm_dbuf_cover, by lo */
    uint64_t                cover_span; /* no cover of these is longer */
    uint64_t                held_end; /* bytes below it only here
                                       * (stm_dirty_buffer_insert_held) */
    uint64_t                writes;  /* a drain's writes begun, failed ones too */
    uint64_t                born;    /* its number among the entries made */
    struct stm_dbuf_inode  *bucket_next;
} stm_dbuf_inode;

/* T4-A-2 (task #58): the range data-buffer shelf. The insert band was
 * measured COPY-bound at ~2.3 GB/s -- demand-zero-fault speed, not
 * memcpy speed: every big insert malloc'd a fresh buffer and first-
 * touched all its pages inside the payload memcpy (one fault per 4 KiB
 * page). Freed range buffers >= DBUF_SHELF_MIN park here (bounded
 * slots; every alloc/free site already holds buf->mu), so the dominant
 * homogeneous ~127 KiB flush class reuses resident, TLB-warm pages and
 * the copy runs at memory speed. A reused buffer's stale prior bytes
 * are unreachable: every consumer serves within [0, r->len) and the
 * insert memcpys exactly that window. (Detectability caveat inherent
 * to any reuse pool: a reused buffer is cap >= len bytes, so a
 * hypothetical consumer over-read past len would return stale bytes
 * where a fresh exact-len malloc would ASan-trap -- the byte-exactness
 * regression leg guards the real hazard.) Worst-case shelf residency is
 * DBUF_SHELF_SLOTS x the largest shelved cap (24 x ~256 KiB ~= 6 MiB),
 * owned by the buffer and freed at destroy. */
#define DBUF_SHELF_SLOTS 24u
#define DBUF_SHELF_MIN   (32u * 1024u)

/* A write of at most DBUF_JOIN_WRITE bytes grows the range it goes on from
 * while that spans at most DBUF_JOIN_MAX, in whole blocks. A longer write
 * has a range of its own, and a small one behind it too: joined, the long
 * one's bytes would be copied again when the range's allocation grows. */
#define DBUF_JOIN_WRITE  (32u * 1024u)
#define DBUF_JOIN_MAX    (256u * 1024u)

struct stm_dirty_buffer {
    pthread_mutex_t   mu;
    pthread_mutex_t   turn;     /* held while waiting for mu */
    pthread_mutex_t   chains;   /* a leaf: which inodes have an entry is
                                 * changed under mu and this, and read
                                 * under either */
    size_t            inode_cap;
    size_t            global_cap;
    size_t            total_bytes;
    uint64_t          total_footprint_blocks; /* #40: sum of inodes' footprint */
    stm_dbuf_inode   *buckets[STM_DBUF_BUCKETS];    /* the newest first */
    uint64_t          born;     /* entries made so far */
    struct { uint8_t *p; uint64_t cap; } shelf[DBUF_SHELF_SLOTS];
    uint32_t          shelf_n;
    uint64_t          shelf_hits;    /* shelf_alloc served from the shelf */
    uint64_t          shelf_misses;  /* shelf_alloc fell to malloc */
    /* The pool's hold on total_footprint_blocks; NULL: none. */
    stm_dirty_buffer_reserve_fn reserve;
    stm_dirty_buffer_release_fn release;
    void                       *res_user;
    uint32_t                    charge_factor; /* pool blocks per block */
};

/* ───────────────────────────── helpers ────────────────────────────── */

/* mu for a drain. It holds mu while the device writes, and may take it again
 * at once for the next inode. A mutex promises its waiters nothing then; a
 * drain waits behind the one that holds `turn`, who gets mu in between. */
static void buf_lock_to_drain(stm_dirty_buffer *buf)
{
    pthread_mutex_lock(&buf->turn);
    pthread_mutex_lock(&buf->mu);
    pthread_mutex_unlock(&buf->turn);
}

/* mu for everybody else: a free one is taken past whoever waits, for handing
 * it over costs two threads a switch at every call. */
static void buf_lock(stm_dirty_buffer *buf)
{
    if (pthread_mutex_trylock(&buf->mu) != 0) buf_lock_to_drain(buf);
}

static uint32_t bucket_hash(uint64_t ds, uint64_t ino)
{
    /* Mix dataset_id + ino. xxHash would be nicer; this is enough for
     * v1 since collisions are rare and chain-walk is O(chain length). */
    uint64_t x = (ds * UINT64_C(0x9E3779B97F4A7C15)) ^ ino;
    x ^= x >> 33;
    x *= UINT64_C(0xFF51AFD7ED558CCD);
    x ^= x >> 33;
    return (uint32_t)(x % STM_DBUF_BUCKETS);
}

/* Caller holds mu or chains. */
static stm_dbuf_inode *find_inode_locked(stm_dirty_buffer *buf,
                                           uint64_t ds, uint64_t ino)
{
    uint32_t b = bucket_hash(ds, ino);
    for (stm_dbuf_inode *e = buf->buckets[b]; e; e = e->bucket_next) {
        if (e->dataset_id == ds && e->ino == ino) return e;
    }
    return NULL;
}

/* Find-or-create. Returns NULL on alloc failure. */
static stm_dbuf_inode *get_or_create_inode_locked(stm_dirty_buffer *buf,
                                                     uint64_t ds, uint64_t ino)
{
    stm_dbuf_inode *e = find_inode_locked(buf, ds, ino);
    if (e) return e;
    e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->dataset_id = ds;
    e->ino = ino;
    uint32_t b = bucket_hash(ds, ino);
    pthread_mutex_lock(&buf->chains);
    e->born = buf->born++;
    e->bucket_next = buf->buckets[b];
    buf->buckets[b] = e;
    pthread_mutex_unlock(&buf->chains);
    return e;
}

/* Whether a change at entry i moves the entries before it, the fewer. */
static bool vec_low(const dbuf_vec *a, size_t i) { return i < a->n / 2u; }

/* Room for `more` entries at i, so that vec_splice cannot fail. False when
 * there is no memory, and nothing changed. Entries that have to move go to
 * the middle, so that changes at either end by turns do not move them each
 * time. */
static bool vec_ready(dbuf_vec *a, size_t i, size_t more)
{
    const bool   low  = vec_low(a, i);
    const size_t room = a->cap - a->n;
    if ((low ? a->begin : room - a->begin) >= more) return true;
    if (room >= a->n / 2u + more) {          /* at the wrong end */
        const size_t to = (room - more) / 2u + (low ? more : 0u);
        memmove(a->v + to, a->v + a->begin, a->n * sizeof *a->v);
        a->begin = to;
        return true;
    }
    const size_t cap = 2u * (a->n + more) + 8u;
    void **v = malloc(cap * sizeof *v);
    if (!v) return false;
    const size_t to = (cap - a->n - more) / 2u + (low ? more : 0u);
    if (a->n > 0u) memcpy(v + to, a->v + a->begin, a->n * sizeof *v);
    free(a->v);
    a->v = v;
    a->begin = to;
    a->cap = cap;
    return true;
}

/* Puts `add` empty entries in the place of the `drop` at i, and answers the
 * first. For more than there were, vec_ready made the room. */
static void **vec_splice(dbuf_vec *a, size_t i, size_t drop, size_t add)
{
    void **at = a->v + a->begin;
    if (vec_low(a, i)) {
        memmove(at + drop - add, at, i * sizeof *at);
        a->begin = a->begin + drop - add;
    } else if (a->n > i + drop) {
        memmove(at + i + add, at + i + drop, (a->n - i - drop) * sizeof *at);
    }
    a->n = a->n - drop + add;
    if (a->n == 0u) a->begin = 0u;
    return a->v + a->begin + i;
}

static stm_dbuf_range *range_at(const stm_dbuf_inode *e, size_t i)
{
    return e->ranges.v[e->ranges.begin + i];
}

static stm_dbuf_cover *cover_at(const stm_dbuf_inode *e, size_t i)
{
    return e->covers.v[e->covers.begin + i];
}

/* The first range that ends past `off`; the number of ranges if none does. */
static size_t first_past(const stm_dbuf_inode *e, uint64_t off)
{
    size_t lo = 0u, hi = e->ranges.n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2u;
        const stm_dbuf_range *r = range_at(e, mid);
        if (r->off + r->len > off) hi = mid;
        else                       lo = mid + 1u;
    }
    return lo;
}

/* The first cover that begins past `lo`. */
static size_t cover_past(const stm_dbuf_inode *e, uint64_t lo)
{
    size_t a = 0u, b = e->covers.n;
    while (a < b) {
        const size_t mid = a + (b - a) / 2u;
        if (cover_at(e, mid)->lo > lo) b = mid;
        else                           a = mid + 1u;
    }
    return a;
}

/* A cover that holds [lo, hi), or NULL; of several the one that begins
 * last. Any of them pays for the rewrite. */
static stm_dbuf_cover *cover_holding(const stm_dbuf_inode *e, uint64_t lo,
                                     uint64_t hi)
{
    if (lo >= hi) return NULL;
    for (size_t i = cover_past(e, lo); i-- > 0u; ) {
        stm_dbuf_cover *c = cover_at(e, i);
        if (hi - c->lo > e->cover_span) break;   /* nor does one before it */
        if (c->hi >= hi) return c;
    }
    return NULL;
}

/* Takes a cover off the inode's array. */
static void cover_unlink(stm_dbuf_inode *e, const stm_dbuf_cover *c)
{
    size_t i = cover_past(e, c->lo);
    do i--; while (cover_at(e, i) != c);
    (void)vec_splice(&e->covers, i, 1u, 0u);
    if (e->covers.n == 0u) e->cover_span = 0u;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static void (*let_go_hook)(void *arg, const uint8_t *data, size_t len);
static void *let_go_arg;

void stm_dirty_buffer_set_let_go_hook_for_test(
    void (*hook)(void *arg, const uint8_t *data, size_t len), void *arg)
{
    let_go_hook = hook;
    let_go_arg  = arg;
}
#endif

/* Wipe a buffer whose first `len` bytes were a file's: every one that is let
 * go of, whoever has it next. */
static void let_go(uint8_t *data, uint64_t len)
{
    stm_ct_memzero(data, (size_t)len);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (let_go_hook) let_go_hook(let_go_arg, data, (size_t)len);
#endif
}

/* Free a range, shelving its data buffer for reuse when it is big
 * enough to matter and the shelf has room (caller holds buf->mu). Not the
 * room of small writes: nothing takes a buffer off the shelf but a write
 * that it fits, and those would fill it for good. */
static void free_range(stm_dirty_buffer *buf, stm_dbuf_range *r)
{
    if (!r) return;
    if (r->data) let_go(r->data, r->len);
    if (r->data && !r->grown && r->cap >= DBUF_SHELF_MIN
        && buf->shelf_n < DBUF_SHELF_SLOTS) {
        buf->shelf[buf->shelf_n].p   = r->data;
        buf->shelf[buf->shelf_n].cap = r->cap;
        buf->shelf_n++;
    } else {
        free(r->data);
    }
    free(r);
}

/* Shelf-first data-buffer alloc (caller holds buf->mu). Reuse a parked
 * buffer when len fits within its capacity with bounded slack
 * (cap/2 <= len keeps the waste under 2x; the homogeneous flush class
 * matches near-exactly). *cap_out records the TRUE allocation size for
 * the range's cap field. */
static uint8_t *shelf_alloc(stm_dirty_buffer *buf, uint64_t len,
                              uint64_t *cap_out)
{
    for (uint32_t i = 0; i < buf->shelf_n; i++) {
        uint64_t cap = buf->shelf[i].cap;
        if (len <= cap && len >= cap / 2u) {
            uint8_t *ptr = buf->shelf[i].p;
            buf->shelf_n--;
            buf->shelf[i] = buf->shelf[buf->shelf_n];
            *cap_out = cap;
            buf->shelf_hits++;
            return ptr;
        }
    }
    *cap_out = len;
    buf->shelf_misses++;
    return malloc((size_t)len);
}

void stm_dirty_buffer_shelf_stats(stm_dirty_buffer *buf,
                                    uint64_t *hits, uint64_t *misses)
{
    if (!buf) { if (hits) *hits = 0; if (misses) *misses = 0; return; }
    buf_lock(buf);
    if (hits)   *hits   = buf->shelf_hits;
    if (misses) *misses = buf->shelf_misses;
    pthread_mutex_unlock(&buf->mu);
}

/* What an entry owns, and the entry. */
static void free_inode(stm_dirty_buffer *buf, stm_dbuf_inode *e)
{
    for (size_t i = 0u; i < e->ranges.n; i++) free_range(buf, range_at(e, i));
    for (size_t i = 0u; i < e->covers.n; i++) free(cover_at(e, i));
    free(e->ranges.v);
    free(e->covers.v);
    free(e);
}

/* Drops a range's hold on its cover; the cover's charge when that was the
 * last hold, which the caller takes off the footprint. */
static uint64_t cover_put(stm_dbuf_inode *e, stm_dbuf_cover *c)
{
    if (!c || --c->refs > 0u) return 0;
    cover_unlink(e, c);
    uint64_t charge = c->charge;
    free(c);
    return charge;
}

/* Unlink + free entire inode entry. */
static void destroy_inode_locked(stm_dirty_buffer *buf, stm_dbuf_inode *e)
{
    uint32_t b = bucket_hash(e->dataset_id, e->ino);
    stm_dbuf_inode **slot = &buf->buckets[b];
    pthread_mutex_lock(&buf->chains);
    while (*slot && *slot != e) slot = &(*slot)->bucket_next;
    if (*slot) *slot = e->bucket_next;
    pthread_mutex_unlock(&buf->chains);
    buf->total_bytes -= e->bytes;
    buf->total_footprint_blocks -= e->footprint_blocks;
    if (e->footprint_blocks > 0u && buf->release)
        buf->release(buf->res_user, e->footprint_blocks);
    free_inode(buf, e);
}

/* Distinct STM_UB_SIZE blocks a byte range touches -- the pool footprint a
 * flush reserves for it, since a write aligns to block boundaries (a 1-byte
 * write to a fresh block costs a whole block). The #40 admission counts in
 * these, not logical bytes. Per-range summing is CONSERVATIVE (two adjacent
 * sub-block ranges in one block count it twice) -- safe: it never under-counts
 * the footprint, so admission never over-admits; the only cost is a rare, at
 * most spurious refusal on sub-block scatter within a block. len==0 -> 0.
 *
 * #40 overhead hardening (CHASE C-2): the drain emits each range as
 * <=RECORDSIZE extents whose ON-DISK reserve is plaintext + AEAD tag +
 * record header (sync.c: total_bytes = len + tag_len), i.e. up to ONE
 * block MORE per emitted extent than the plaintext span. Charge that
 * overhead here -- 1 block per started RECORDSIZE piece -- so "accepted
 * buffered write" stays "committable" exactly FOR EXTENTS LANDING ON
 * HOLES (the transition/append shape: aligned, no prior extents; the
 * charged sum >= the drain's reserve by ceil-subadditivity under run
 * coalescing). Pre-fix the invariant held only when the refusal margin
 * happened to exceed the summed per-extent overhead; the fs-level
 * transition-into-buffer change shifted the margin and exposed it.
 * A drain landing on PARTIALLY OVERLAPPED existing extents also rewrites
 * them whole (fs.c fs_write_extent_aligned_locked's covering write). The
 * caller charges those blocks as the insert's extra_blocks; the inode's
 * cover entry carries them, for every range inside it and the remnants
 * of a split. Left uncharged, a write
 * admitted on a near-full pool could never drain, and every commit after
 * it failed. DBUF_RECPIECE
 * mirrors STM_FS_RECORDSIZE_MAX (8 MiB) conservatively: a smaller real
 * recordsize would only mean MORE pieces than charged -- so keep the
 * mirror <= the fs constant. A range's charge is set once, at insert, and
 * every removal subtracts that charge, so accounting stays symmetric; a
 * cover's, when the last range inside it goes.
 * A drain that finds no free run long enough for a record writes it in
 * pieces, each with its own tag, so it may spend up to charge_factor
 * blocks per block of data (stm_dirty_buffer_set_charge_factor): the span
 * is charged that many times. */
#define DBUF_RECPIECE (8ull * 1024u * 1024u)
static uint64_t blocks_spanned(const stm_dirty_buffer *buf, uint64_t off,
                               uint64_t len)
{
    if (len == 0) return 0;
    uint64_t blk   = (uint64_t)STM_UB_SIZE;
    uint64_t first = off / blk;
    uint64_t last  = (off + len - 1u) / blk;
    uint64_t pieces = (len + DBUF_RECPIECE - 1u) / DBUF_RECPIECE;
    return buf->charge_factor * (last - first + 1u) + pieces;
}

/* A range's own charge: its span, or inside a cover, whose charge holds
 * the span, its records. */
static uint64_t range_charge(const stm_dirty_buffer *buf, uint64_t off,
                             uint64_t len, const stm_dbuf_cover *c)
{
    if (!c) return blocks_spanned(buf, off, len);
    return (len + DBUF_RECPIECE - 1u) / DBUF_RECPIECE;
}

/* ───────────────────────────── public API ─────────────────────────── */

stm_status stm_dirty_buffer_create(size_t per_inode_cap_bytes,
                                       size_t global_cap_bytes,
                                       stm_dirty_buffer **out)
{
    if (!out) return STM_EINVAL;
    if (per_inode_cap_bytes == 0 || global_cap_bytes == 0) return STM_EINVAL;
    if (per_inode_cap_bytes > global_cap_bytes) return STM_EINVAL;
    stm_dirty_buffer *buf = calloc(1, sizeof *buf);
    if (!buf) return STM_ENOMEM;
    pthread_mutex_t *const m[] = { &buf->mu, &buf->turn, &buf->chains };
    for (size_t i = 0; i < sizeof m / sizeof m[0]; i++) {
        if (pthread_mutex_init(m[i], NULL) == 0) continue;
        while (i > 0u) pthread_mutex_destroy(m[--i]);
        free(buf);
        return STM_ENOMEM;
    }
    buf->inode_cap   = per_inode_cap_bytes;
    buf->global_cap  = global_cap_bytes;
    buf->charge_factor = 1u;
    buf->total_bytes = 0;
    *out = buf;
    return STM_OK;
}

void stm_dirty_buffer_destroy(stm_dirty_buffer *buf)
{
    if (!buf) return;
    buf_lock(buf);
    for (uint32_t b = 0; b < STM_DBUF_BUCKETS; b++) {
        stm_dbuf_inode *e = buf->buckets[b];
        while (e) {
            stm_dbuf_inode *n = e->bucket_next;
            free_inode(buf, e);
            e = n;
        }
        buf->buckets[b] = NULL;
    }
    for (uint32_t i = 0; i < buf->shelf_n; i++)
        free(buf->shelf[i].p);
    buf->shelf_n = 0;
    pthread_mutex_unlock(&buf->mu);
    pthread_mutex_destroy(&buf->chains);
    pthread_mutex_destroy(&buf->turn);
    pthread_mutex_destroy(&buf->mu);
    free(buf);
}

/* The range that a write of [off, off+len) goes on from and is put behind,
 * with room for its bytes; NULL: the write has a range of its own. `i` is
 * where that would stand. The write overlaps nothing and its drain rewrites
 * nothing around it. Neither does that of a range without a cover, but for
 * the remnant of one that a write inside an extent has split: that write's
 * cover, or the one of any write that takes its place, holds the extent
 * whole, and the drain that writes it takes the remnant's bytes in there
 * with it. So the longer range needs no more than its own blocks. */
static stm_dbuf_range *range_to_grow(const stm_dirty_buffer *buf,
                                     const stm_dbuf_inode *e, size_t i,
                                     uint64_t off, uint64_t len)
{
    if (!e || i == 0u || len > DBUF_JOIN_WRITE) return NULL;
    stm_dbuf_range *r = range_at(e, i - 1u);
    if (r->off + r->len != off || r->cover) return NULL;
    if (!r->grown && r->len > DBUF_JOIN_WRITE) return NULL;
    const uint64_t blk = (uint64_t)STM_UB_SIZE;
    const uint64_t most = buf->inode_cap < DBUF_JOIN_MAX ? buf->inode_cap
                                                         : DBUF_JOIN_MAX;
    if (r->len > most) return NULL;
    /* From the start of the first block to the end of the last. */
    const uint64_t span = (r->off % blk + r->len + len + blk - 1u) / blk * blk;
    if (span > most) return NULL;
    const uint64_t need = r->len + len;
    if (r->cap < need) {
        uint64_t cap = 2u * need;
        if (cap > DBUF_JOIN_MAX) cap = DBUF_JOIN_MAX;
        uint8_t *data = malloc((size_t)cap);     /* a realloc wipes nothing */
        if (!data) return NULL;
        memcpy(data, r->data, (size_t)r->len);
        let_go(r->data, r->len);
        free(r->data);
        r->data = data;
        r->cap  = cap;
    }
    r->grown = true;
    return r;
}

static stm_dbuf_range *new_range(stm_dirty_buffer *buf, uint64_t off,
                                 uint64_t len, const uint8_t *data,
                                 uint64_t charge, stm_dbuf_cover *cover)
{
    stm_dbuf_range *r = malloc(sizeof *r);
    if (!r) return NULL;
    r->off    = off;
    r->len    = len;
    r->charge = charge;
    r->cover  = cover;
    r->grown  = false;
    r->cap    = 0;
    r->data   = shelf_alloc(buf, len, &r->cap);
    if (!r->data) {
        free(r);
        return NULL;
    }
    memcpy(r->data, data, (size_t)len);
    return r;
}

static stm_status dbuf_insert_bounded(stm_dirty_buffer *buf,
                                        uint64_t dataset_id, uint64_t ino,
                                        uint64_t off, uint64_t len,
                                        const void *data,
                                        uint64_t extra_blocks,
                                        uint64_t max_footprint_blocks,
                                        stm_dirty_buffer_admit_fn admit,
                                        void *admit_user,
                                        uint64_t hold_end)
{
    if (!buf || !data) return STM_EINVAL;
    if (extra_blocks > (uint64_t)UINT32_MAX) return STM_EINVAL;
    if (len == 0) return STM_EINVAL;
    /* Overflow guard. */
    if (off > UINT64_MAX - len) return STM_EINVAL;
    if (len > buf->inode_cap) return STM_ENOSPC;  /* impossibly large */

    buf_lock(buf);
    uint64_t c_lo = 0, c_hi = 0;
    if (admit) {
        stm_status as = admit(admit_user, dataset_id, ino, off, len,
                              &extra_blocks, &c_lo, &c_hi);
        if (as == STM_OK && extra_blocks > (uint64_t)UINT32_MAX)
            as = STM_EINVAL;
        if (as != STM_OK) {
            pthread_mutex_unlock(&buf->mu);
            return as;
        }
    }

    /* Find the overlapped ranges + the split-salvage remnants. The
     * ranges are sorted + non-overlapping, so the overlapped ones are
     * consecutive and only the FIRST can stick out before the new write
     * (head remnant) and only the LAST past it (tail remnant); one range
     * fully containing the write yields both. The new range supersedes
     * only [off, off+len) -- the remnants keep every other live byte
     * (whole-dropping them was the Thylacine #342 data loss). */
    stm_dbuf_inode *e = find_inode_locked(buf, dataset_id, ino);
    uint64_t end = off + len;
    const size_t at = e ? first_past(e, off) : 0u;   /* where it goes */
    size_t past = at;                                /* the overlapped: [at, past) */
    size_t dropped_bytes = 0;
    uint64_t removed_footprint = 0;   /* #40: block-spans the overlapped ranges vacate */
    for (; e && past < e->ranges.n && range_at(e, past)->off < end; past++) {
        const stm_dbuf_range *r = range_at(e, past);
        dropped_bytes += r->len;
        removed_footprint += r->charge;
        if (r->cover) r->cover->keep = r->cover->refs;
    }
    const stm_dbuf_range *first_ov = past > at ? range_at(e, at) : NULL;
    const stm_dbuf_range *last_ov  = past > at ? range_at(e, past - 1u) : NULL;
    uint64_t head_len = (first_ov && first_ov->off < off)
                            ? off - first_ov->off : 0u;
    uint64_t last_end = last_ov ? last_ov->off + last_ov->len : 0u;
    uint64_t tail_len = (last_ov && last_end > end) ? last_end - end : 0u;
    /* #40: the charges of the head-remnant + new range + tail-remnant.
     * Per-range (each stored separately) so it matches the drain-time
     * subtraction; conservative vs the contiguous union (see blocks_spanned).
     * A remnant stays inside its range's cover. The new range joins a cover
     * that holds its own (as the cover stands now), or charges its cover
     * whole: the extra beyond the range plus the range's blocks. */
    stm_dbuf_cover *share = NULL;
    uint64_t cover_charge = 0;
    if (extra_blocks > 0u) {
        share = e ? cover_holding(e, c_lo, c_hi) : NULL;
        if (!share)
            cover_charge = extra_blocks
                         + blocks_spanned(buf, off, len)
                         - (len + DBUF_RECPIECE - 1u) / DBUF_RECPIECE;
    }
    bool covered = extra_blocks > 0u;
    uint64_t new_charge  = covered
        ? (len + DBUF_RECPIECE - 1u) / DBUF_RECPIECE
        : blocks_spanned(buf, off, len);
    stm_dbuf_range *grow = (covered || past > at)
                         ? NULL : range_to_grow(buf, e, at, off, len);
    if (grow) {
        removed_footprint = grow->charge;
        new_charge = blocks_spanned(buf, grow->off, grow->len + len);
    }
    uint64_t head_charge = head_len > 0u
        ? range_charge(buf, first_ov->off, head_len, first_ov->cover) : 0u;
    uint64_t tail_charge = tail_len > 0u
        ? range_charge(buf, end, tail_len, last_ov->cover) : 0u;
    /* What the insert leaves each cover it touches. */
    if (share) share->keep = share->refs;
    for (size_t i = at; i < past; i++)
        if (range_at(e, i)->cover) range_at(e, i)->cover->keep--;
    if (head_len > 0u && first_ov->cover) first_ov->cover->keep++;
    if (tail_len > 0u && last_ov->cover) last_ov->cover->keep++;
    if (share) share->keep++;
    stm_dbuf_cover *ended = NULL;
    for (size_t i = at; i < past; i++) {
        stm_dbuf_cover *c = range_at(e, i)->cover;
        if (!c || c->keep != 0u) continue;
        c->keep = COVER_ENDS;                /* once, however many held it */
        c->next = ended;
        ended = c;
        removed_footprint += c->charge;
    }
    uint64_t added_footprint = new_charge + head_charge + tail_charge
                             + cover_charge;

    /* Per writeback.tla::BufferedWrite cap clauses: after superseding the
     * covered bytes (dropped minus the salvaged remnants) and adding
     * `len`, the per-inode + global byte counters must respect the caps.
     * superseded >= 0 always: the remnants are sub-spans of the dropped
     * ranges. */
    size_t superseded = dropped_bytes - (size_t)head_len - (size_t)tail_len;
    size_t cur_inode_bytes = e ? e->bytes : 0;
    size_t cur_global_bytes = buf->total_bytes;
    if (cur_inode_bytes - superseded + len > buf->inode_cap) {
        pthread_mutex_unlock(&buf->mu);
        return STM_ENOSPC;
    }
    if (cur_global_bytes - superseded + len > buf->global_cap) {
        pthread_mutex_unlock(&buf->mu);
        return STM_ENOSPC;
    }
    /* #40 pool-aware admission: the buffered block footprint (what a flush
     * reserves from the pool) must stay <= max_footprint_blocks (the pool's
     * free blocks, for a caller that passes them; the fs holds the charge in
     * the pool's reservation instead, below).
     * Checked HERE -- atomically with the insert under buf->mu -- so two
     * concurrent SH writers cannot both pass a stale free-space snapshot and
     * jointly over-admit (the check-then-insert race). The bound itself is
     * only as fresh as its reading: an admit callback reads it here, after
     * any drain. removed_footprint <= total_footprint_blocks always (the
     * overlapped ranges are resident). */
    if (buf->total_footprint_blocks - removed_footprint + added_footprint
            > max_footprint_blocks) {
        pthread_mutex_unlock(&buf->mu);
        return STM_ENOSPC;
    }
    /* The pool holds the net charge with the insert: a refusal leaves the
     * buffer as it was. */
    uint64_t taken = added_footprint > removed_footprint
                   ? added_footprint - removed_footprint : 0u;
    if (taken > 0u && buf->reserve) {
        stm_status rs = buf->reserve(buf->res_user, taken);
        if (rs != STM_OK) {
            pthread_mutex_unlock(&buf->mu);
            return rs;
        }
    } else {
        taken = 0u;
    }

    if (grow) {
        memcpy(grow->data + grow->len, data, (size_t)len);
        grow->len   += len;
        grow->charge = new_charge;
        e->bytes         += (size_t)len;
        buf->total_bytes += (size_t)len;
        goto charge;
    }

    /* Allocate the new range AND both remnants up-front (so a malloc
     * failure leaves the buffer unmodified). The remnant data is copied
     * out of the still-live overlapped ranges before any mutation. */
    stm_dbuf_range *newr = NULL, *headr = NULL, *tailr = NULL;
    stm_dbuf_cover *newc = NULL;
    const bool made = !e;
    if (made) e = get_or_create_inode_locked(buf, dataset_id, ino);
    if (!e) goto oom;
    const size_t kept = 1u + (head_len > 0u) + (tail_len > 0u);
    if (!vec_ready(&e->ranges, at, kept > past - at ? kept - (past - at) : 0u))
        goto oom;
    if (covered && !share) {
        newc = malloc(sizeof *newc);
        if (!newc) goto oom;
        newc->lo = c_lo < c_hi ? c_lo : 0u;
        newc->hi = c_lo < c_hi ? c_hi : 0u;
        newc->charge = cover_charge;
        newc->refs = 1u;
        newc->keep = 1u;
        newc->next = NULL;
        if (!vec_ready(&e->covers, cover_past(e, newc->lo), 1u)) goto oom;
    }
    newr = new_range(buf, off, len, data, new_charge, share ? share : newc);
    if (!newr) goto oom;
    if (head_len > 0u) {
        headr = new_range(buf, first_ov->off, head_len, first_ov->data,
                          head_charge, first_ov->cover);
        if (!headr) goto oom;
    }
    if (tail_len > 0u) {
        tailr = new_range(buf, end, tail_len,
                          last_ov->data + (last_ov->len - tail_len),
                          tail_charge, last_ov->cover);
        if (!tailr) goto oom;
    }

    /* Nothing fails from here on. First the covers, which the superseded
     * ranges still name: what the insert left them, and the ended ones off
     * the array. */
    if (newc) {
        *vec_splice(&e->covers, cover_past(e, newc->lo), 0u, 1u) = newc;
        if (newc->hi - newc->lo > e->cover_span)
            e->cover_span = newc->hi - newc->lo;
    }
    if (share) share->refs = share->keep;
    for (size_t i = at; i < past; i++) {
        stm_dbuf_cover *c = range_at(e, i)->cover;
        if (c && c->keep != COVER_ENDS) c->refs = c->keep;
    }
    while (ended) {
        stm_dbuf_cover *c = ended;
        ended = c->next;
        cover_unlink(e, c);
        free(c);
    }
    /* Then the ranges: head-remnant -> new -> tail-remnant in the place of
     * the superseded ones, whose salvageable bytes lie in the remnants.
     * Order stays sorted: headr->off < off (a strict prefix of the first
     * overlapped range), tailr->off == end, and any kept range past them
     * has r->off >= end but cannot start inside [end, end+tail_len) (it
     * would have overlapped last_ov, violating the invariant). */
    for (size_t i = at; i < past; i++) free_range(buf, range_at(e, i));
    void **slot = vec_splice(&e->ranges, at, past - at, kept);
    if (headr) *slot++ = headr;
    *slot++ = newr;
    if (tailr) *slot = tailr;
    e->bytes         = e->bytes - superseded + (size_t)len;
    buf->total_bytes = buf->total_bytes - superseded + (size_t)len;

charge:
    e->footprint_blocks = e->footprint_blocks - removed_footprint
                        + added_footprint;
    buf->total_footprint_blocks = buf->total_footprint_blocks
                                - removed_footprint + added_footprint;
    if (removed_footprint > added_footprint && buf->release)
        buf->release(buf->res_user, removed_footprint - added_footprint);
    if (hold_end > e->held_end) e->held_end = hold_end;

    pthread_mutex_unlock(&buf->mu);
    return STM_OK;

oom:
    free(newc);
    free_range(buf, newr);
    free_range(buf, headr);
    if (e && made) destroy_inode_locked(buf, e);
    if (taken > 0u && buf->release) buf->release(buf->res_user, taken);
    pthread_mutex_unlock(&buf->mu);
    return STM_ENOMEM;
}

stm_status stm_dirty_buffer_insert(stm_dirty_buffer *buf,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       const void *data)
{
    /* Unbounded by pool footprint (the RAM caps still apply). The footprint
     * counters are maintained regardless, so a later bounded insert sees a
     * correct total. */
    return dbuf_insert_bounded(buf, dataset_id, ino, off, len, data,
                                0u, UINT64_MAX, NULL, NULL, 0u);
}

stm_status stm_dirty_buffer_insert_bounded(stm_dirty_buffer *buf,
                                               uint64_t dataset_id, uint64_t ino,
                                               uint64_t off, uint64_t len,
                                               const void *data,
                                               uint64_t extra_blocks,
                                               uint64_t max_footprint_blocks)
{
    return dbuf_insert_bounded(buf, dataset_id, ino, off, len, data,
                                extra_blocks, max_footprint_blocks,
                                NULL, NULL, 0u);
}

stm_status stm_dirty_buffer_insert_admitted(stm_dirty_buffer *buf,
                                            uint64_t dataset_id, uint64_t ino,
                                            uint64_t off, uint64_t len,
                                            const void *data,
                                            stm_dirty_buffer_admit_fn admit,
                                            void *admit_user)
{
    if (!admit) return STM_EINVAL;
    return dbuf_insert_bounded(buf, dataset_id, ino, off, len, data,
                                0u, UINT64_MAX, admit, admit_user, 0u);
}

stm_status stm_dirty_buffer_insert_held(stm_dirty_buffer *buf,
                                        uint64_t dataset_id, uint64_t ino,
                                        uint64_t off, uint64_t len,
                                        const void *data,
                                        stm_dirty_buffer_admit_fn admit,
                                        void *admit_user, uint64_t hold_end)
{
    if (!admit) return STM_EINVAL;
    return dbuf_insert_bounded(buf, dataset_id, ino, off, len, data,
                                0u, UINT64_MAX, admit, admit_user, hold_end);
}

void stm_dirty_buffer_set_charge_factor(stm_dirty_buffer *buf,
                                        uint32_t factor)
{
    if (!buf || factor == 0u) return;
    buf_lock(buf);
    buf->charge_factor = factor;
    pthread_mutex_unlock(&buf->mu);
}

void stm_dirty_buffer_set_reservation(stm_dirty_buffer *buf,
                                      stm_dirty_buffer_reserve_fn reserve,
                                      stm_dirty_buffer_release_fn release,
                                      void *user)
{
    if (!buf) return;
    buf_lock(buf);
    buf->reserve  = reserve;
    buf->release  = release;
    buf->res_user = user;
    pthread_mutex_unlock(&buf->mu);
}

stm_status stm_dirty_buffer_lookup(stm_dirty_buffer *buf,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       void *out_buf, size_t *out_covered)
{
    if (!buf || !out_buf || !out_covered) return STM_EINVAL;
    *out_covered = 0;
    if (len == 0) return STM_OK;
    if (off > UINT64_MAX - len) return STM_EINVAL;

    buf_lock(buf);
    stm_dbuf_inode *e = find_inode_locked(buf, dataset_id, ino);
    if (!e) {
        pthread_mutex_unlock(&buf->mu);
        return STM_OK;
    }

    /* Copy the LONGEST CONTIGUOUS prefix of [off, off+len) into out_buf.
     * Stop at the first gap. */
    uint8_t *dst = (uint8_t *)out_buf;
    uint64_t covered = 0;
    for (size_t i = first_past(e, off); i < e->ranges.n; i++) {
        const stm_dbuf_range *r = range_at(e, i);
        if (r->off > off + covered) {
            /* Gap before this range. Stop. */
            break;
        }
        /* Range covers [max(r->off, off+covered), r->off+r->len). */
        uint64_t take_start = off + covered;
        uint64_t take_end   = r->off + r->len;
        if (take_end > off + len) take_end = off + len;
        if (take_end <= take_start) {
            /* Defensive — shouldn't happen given sorted-non-overlap. */
            continue;
        }
        uint64_t take_len = take_end - take_start;
        uint64_t src_off  = take_start - r->off;
        memcpy(dst + covered, r->data + src_off, (size_t)take_len);
        covered += take_len;
        if (covered >= len) break;
    }
    *out_covered = (size_t)covered;

    pthread_mutex_unlock(&buf->mu);
    return STM_OK;
}

/* Copies the inode's buffered bytes in [req_off, req_end) into dst, which
 * holds that span. Caller holds buf->mu. */
static void overlay_locked(const stm_dbuf_inode *e, uint64_t req_off,
                           uint64_t req_end, uint8_t *dst)
{
    for (size_t i = first_past(e, req_off); i < e->ranges.n; i++) {
        const stm_dbuf_range *r = range_at(e, i);
        if (r->off >= req_end) break;          /* sorted; no more overlap */
        uint64_t s  = (r->off > req_off) ? r->off : req_off;
        uint64_t en = (r->off + r->len < req_end) ? (r->off + r->len) : req_end;
        if (en <= s) continue;
        memcpy(dst + (s - req_off), r->data + (s - r->off), (size_t)(en - s));
    }
}

static stm_dirty_buffer_mark mark_locked(const stm_dbuf_inode *e)
{
    return e ? (stm_dirty_buffer_mark){ .bytes = e->bytes, .writes = e->writes }
             : (stm_dirty_buffer_mark){ 0 };
}

stm_dirty_buffer_mark stm_dirty_buffer_overlay(stm_dirty_buffer *buf,
                                  uint64_t dataset_id, uint64_t ino,
                                  uint64_t req_off, size_t req_len,
                                  void *out_buf)
{
    if (!buf || !out_buf || req_len == 0 || req_off > UINT64_MAX - req_len)
        return mark_locked(NULL);

    buf_lock(buf);
    stm_dbuf_inode *e = find_inode_locked(buf, dataset_id, ino);
    if (e) overlay_locked(e, req_off, req_off + req_len, (uint8_t *)out_buf);
    const stm_dirty_buffer_mark m = mark_locked(e);
    pthread_mutex_unlock(&buf->mu);
    return m;
}

stm_status stm_dirty_buffer_fill_and_overlay(stm_dirty_buffer *buf,
                                             uint64_t dataset_id, uint64_t ino,
                                             uint64_t req_off, size_t req_len,
                                             void *out_buf,
                                             stm_status (*fill)(void *arg),
                                             void *arg)
{
    if (!buf || !out_buf || !fill || req_len == 0 ||
        req_off > UINT64_MAX - req_len)
        return STM_EINVAL;
    buf_lock(buf);
    const stm_status s = fill(arg);
    const stm_dbuf_inode *e = find_inode_locked(buf, dataset_id, ino);
    if (s == STM_OK && e)
        overlay_locked(e, req_off, req_off + req_len, (uint8_t *)out_buf);
    pthread_mutex_unlock(&buf->mu);
    return s;
}

struct stm_dirty_buffer_drain_view {
    const stm_dbuf_inode *e;
    bool                 *over;     /* the pass ends with this inode */
};

void stm_dirty_buffer_view_overlay(const stm_dirty_buffer_drain_view *view,
                                   uint64_t off, uint64_t len, void *dst)
{
    if (!view || !dst || len == 0u || off > UINT64_MAX - len) return;
    overlay_locked(view->e, off, off + len, (uint8_t *)dst);
}

bool stm_dirty_buffer_view_holds(const stm_dirty_buffer_drain_view *view,
                                 uint64_t off)
{
    return view && off < view->e->held_end;
}

void stm_dirty_buffer_view_end_pass(const stm_dirty_buffer_drain_view *view)
{
    if (view) *view->over = true;
}

/* Drops the first `cut` bytes of a range whose head a drain wrote. The
 * charge stays: the rest lies inside the cover it was taken for. Caller
 * holds buf->mu. */
static void trim_range_head(stm_dirty_buffer *buf, stm_dbuf_inode *e,
                            stm_dbuf_range *r, uint64_t cut)
{
    memmove(r->data, r->data + cut, (size_t)(r->len - cut));
    stm_ct_memzero(r->data + (r->len - cut), (size_t)cut);
    r->off += cut;
    r->len -= cut;
    e->bytes         -= cut;
    buf->total_bytes -= cut;
}

/* Coalesce contiguous buffered ranges into as few extent writes as
 * possible — realizing the dirty buffer's stated purpose ("absorbs
 * many-small-writes ... and emits them as fewer/larger extents at
 * flush time"). Without coalescing, each <=4 KiB range becomes its own
 * extent, and each extent pays a full AEAD-tag block -> ~2-2.7x storage
 * amplification that prematurely exhausts the pool (the #352 on-device
 * `go build` ENOSPC: an 8 MiB file consumed ~16-24 MiB, failing at the
 * exact on-device offset on a near-full pool).
 *
 * A run is the maximal prefix of contiguous ranges whose 4 KiB-aligned
 * span stays within inode_cap (== the extent recordsize), so each
 * emitted extent passes the extent layer's per-record size check
 * (fs_write_extent_aligned_locked's ERANGE guard / stm_sync_write_extent
 * len<=RECORDSIZE). The run's bytes are copied into one contiguous
 * buffer and emitted as a single cb. A fully-contiguous 8 MiB buffer
 * collapses from ~2048 tiny extents to 1-2 -> ~1x amplification.
 *
 * Pop-on-success is preserved at RUN granularity (the per-range
 * pop-on-success rationale, post-c60b9e9, generalizes): on cb failure
 * the run + all later ranges stay buffered (the fs retry dance
 * re-drains them, no duplicate-extent cycle since nothing was popped);
 * on success the whole run is freed. The spec's Flush (writeback.tla)
 * models draining ranges into committed extents abstractly — it does
 * not constrain extent granularity — so coalescing preserves
 * ReadHidesFlushOrder / FlushPaddrFreshness / FlushPreservesNoOverlap.
 *
 * A run's write can take in more than the run: the covering write
 * rewrites whole every extent the run partly overlaps, as one new
 * extent. It takes the other buffered bytes inside it from the view and
 * reports where it ended, and everything below that is dropped here.
 * Otherwise the next run, starting inside that new extent, would rewrite
 * it whole again: runs that each straddle a block boundary rewrote a
 * growing extent once per run, more blocks than they were admitted on.
 *
 * Caller holds buf->mu. */
static stm_status drain_inode_coalesced_locked(stm_dirty_buffer *buf,
                                                  stm_dbuf_inode *e,
                                                  stm_dirty_buffer_drain_cb cb,
                                                  void *user, bool *over)
{
    const uint64_t ds = e->dataset_id, ino = e->ino;
    const uint64_t BLK = (uint64_t)STM_UB_SIZE;

    while (e->ranges.n > 0u) {
        const stm_dbuf_range *first = range_at(e, 0u);
        uint64_t run_start   = first->off;
        uint64_t run_end     = first->off + first->len;
        uint64_t aligned_off = run_start & ~(BLK - 1u);

        /* Extend over contiguous ranges while the emitted extent's
         * 4 KiB-aligned span stays within the recordsize cap. */
        size_t stop = 1u;                      /* the run: [0, stop) */
        while (stop < e->ranges.n && range_at(e, stop)->off == run_end) {
            uint64_t cand_end    = run_end + range_at(e, stop)->len;
            uint64_t aligned_end = (cand_end + BLK - 1u) & ~(BLK - 1u);
            if (aligned_end - aligned_off > (uint64_t)buf->inode_cap) break;
            run_end = cand_end;
            stop++;
        }

        uint64_t    run_len   = run_end - run_start;
        const uint64_t coal_len = run_len;
        const void *emit_data = first->data;   /* single-range fast path */
        uint8_t    *coal      = NULL;
        if (stop > 1u) {
            coal = malloc((size_t)run_len);
            if (coal) {
                for (size_t i = 0u; i < stop; i++) {
                    const stm_dbuf_range *x = range_at(e, i);
                    memcpy(coal + (x->off - run_start), x->data,
                           (size_t)x->len);
                }
                emit_data = coal;
            } else {
                /* Transient OOM: degrade to a single-range emit so the
                 * flush still makes progress (never wedges). */
                run_len   = first->len;
                emit_data = first->data;
            }
        }

        stm_dirty_buffer_drain_view view = { e, over };
        uint64_t upto = run_start + run_len;
        e->writes++;
        stm_status crc = cb(user, ds, ino, run_start, run_len, emit_data,
                            &view, &upto);
        if (coal) let_go(coal, coal_len);
        free(coal);
        if (crc != STM_OK) {
            if (buf->release) buf->release(buf->res_user, 0u);
            return crc;
        }
        if (upto < run_start + run_len) upto = run_start + run_len;
        /* A run starts at the lowest buffered byte, so one that took up to
         * held_end wrote every held byte (the callback drops none). */
        if (upto >= e->held_end) e->held_end = 0;

        /* Pop what the write took: the run, and every later byte below
         * upto. A range crossing upto keeps its tail. */
        uint64_t popped = 0;
        while (e->ranges.n > 0u) {
            stm_dbuf_range *done = range_at(e, 0u);
            if (done->off + done->len > upto) break;
            (void)vec_splice(&e->ranges, 0u, 1u, 0u);
            e->bytes         -= done->len;
            buf->total_bytes -= done->len;
            uint64_t sp = done->charge + cover_put(e, done->cover);
            e->footprint_blocks         -= sp;
            buf->total_footprint_blocks -= sp;
            popped += sp;
            free_range(buf, done);
        }
        if (buf->release) buf->release(buf->res_user, popped);
        if (e->ranges.n > 0u && range_at(e, 0u)->off < upto)
            trim_range_head(buf, e, range_at(e, 0u),
                            upto - range_at(e, 0u)->off);
    }
    return STM_OK;
}

stm_status stm_dirty_buffer_drain_ino(stm_dirty_buffer *buf,
                                          uint64_t dataset_id, uint64_t ino,
                                          stm_dirty_buffer_drain_cb cb,
                                          void *user)
{
    if (!buf || !cb) return STM_EINVAL;
    buf_lock_to_drain(buf);
    stm_dbuf_inode *e = find_inode_locked(buf, dataset_id, ino);
    if (!e || e->ranges.n == 0u) {
        pthread_mutex_unlock(&buf->mu);
        return STM_OK;
    }
    bool over = false;
    stm_status rc = drain_inode_coalesced_locked(buf, e, cb, user, &over);
    if (e->ranges.n == 0u) {
        /* Fully drained — destroy entry. */
        destroy_inode_locked(buf, e);
    }
    pthread_mutex_unlock(&buf->mu);
    return rc;
}

/* Drain every inode, or only `dataset_id`'s when `one` is set. */
static stm_status drain_inodes(stm_dirty_buffer *buf, bool one,
                               uint64_t dataset_id,
                               stm_dirty_buffer_drain_cb cb, void *user)
{
    if (!buf || !cb) return STM_EINVAL;
    buf_lock_to_drain(buf);
    stm_status first_err = STM_OK;
    bool over = false;
    /* Per-inode iteration uses the same pop-on-success semantics as
     * drain_ino — see the comment block there for the rationale. */
    for (uint32_t b = 0; b < STM_DBUF_BUCKETS; b++) {
        stm_dbuf_inode *e = buf->buckets[b];
        while (e && !over) {
            stm_dbuf_inode *next = e->bucket_next;
            if (one && e->dataset_id != dataset_id) { e = next; continue; }
            stm_status rc = drain_inode_coalesced_locked(buf, e, cb, user, &over);
            if (e->ranges.n == 0u) {
                destroy_inode_locked(buf, e);
            } else {
                if (first_err == STM_OK) first_err = rc;
            }
            e = next;
        }
    }
    pthread_mutex_unlock(&buf->mu);
    return first_err;
}

stm_status stm_dirty_buffer_drain_all(stm_dirty_buffer *buf,
                                          stm_dirty_buffer_drain_cb cb,
                                          void *user)
{
    return drain_inodes(buf, false, 0u, cb, user);
}

stm_status stm_dirty_buffer_drain_dataset(stm_dirty_buffer *buf,
                                              uint64_t dataset_id,
                                              stm_dirty_buffer_drain_cb cb,
                                              void *user)
{
    return drain_inodes(buf, true, dataset_id, cb, user);
}

void stm_dirty_buffer_drop_ino(stm_dirty_buffer *buf,
                                   uint64_t dataset_id, uint64_t ino)
{
    if (!buf) return;
    buf_lock(buf);
    stm_dbuf_inode *e = find_inode_locked(buf, dataset_id, ino);
    if (e) destroy_inode_locked(buf, e);
    pthread_mutex_unlock(&buf->mu);
}

void stm_dirty_buffer_drop_dataset(stm_dirty_buffer *buf, uint64_t dataset_id)
{
    if (!buf) return;
    buf_lock(buf);
    for (uint32_t b = 0; b < STM_DBUF_BUCKETS; b++) {
        stm_dbuf_inode *e = buf->buckets[b];
        while (e) {
            stm_dbuf_inode *next = e->bucket_next;
            if (e->dataset_id == dataset_id) destroy_inode_locked(buf, e);
            e = next;
        }
    }
    pthread_mutex_unlock(&buf->mu);
}

stm_dirty_buffer_mark stm_dirty_buffer_inode_mark(stm_dirty_buffer *buf,
                                                  uint64_t dataset_id,
                                                  uint64_t ino)
{
    if (!buf) return mark_locked(NULL);
    /* Most inodes have no entry, and a read of one must not wait for a drain
     * of others. */
    pthread_mutex_lock(&buf->chains);
    const bool none = !find_inode_locked(buf, dataset_id, ino);
    pthread_mutex_unlock(&buf->chains);
    if (none) return mark_locked(NULL);
    buf_lock(buf);
    const stm_dirty_buffer_mark m =
        mark_locked(find_inode_locked(buf, dataset_id, ino));
    pthread_mutex_unlock(&buf->mu);
    return m;
}

size_t stm_dirty_buffer_inos(stm_dirty_buffer *buf, uint32_t part,
                             uint64_t *before, stm_dirty_buffer_ino *out,
                             size_t cap)
{
    if (!buf || !before || !out || part >= STM_DBUF_BUCKETS) return 0;
    size_t n = 0;
    uint64_t last = *before;
    pthread_mutex_lock(&buf->chains);
    for (const stm_dbuf_inode *e = buf->buckets[part]; e && n < cap;
         e = e->bucket_next) {
        if (e->born >= *before) continue;
        out[n++] = (stm_dirty_buffer_ino){ .ds = e->dataset_id, .ino = e->ino };
        last = e->born;
    }
    pthread_mutex_unlock(&buf->chains);
    *before = last;
    return n;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
bool stm_dirty_buffer_is_waited_for_for_test(stm_dirty_buffer *buf)
{
    if (pthread_mutex_trylock(&buf->turn) != 0) return true;
    pthread_mutex_unlock(&buf->turn);
    return false;
}

uint32_t stm_dirty_buffer_part_for_test(uint64_t dataset_id, uint64_t ino)
{
    return bucket_hash(dataset_id, ino);
}
#endif

uint64_t stm_dirty_buffer_total_footprint_blocks(stm_dirty_buffer *buf)
{
    if (!buf) return 0;
    buf_lock(buf);
    uint64_t f = buf->total_footprint_blocks;
    pthread_mutex_unlock(&buf->mu);
    return f;
}

size_t stm_dirty_buffer_total_bytes(stm_dirty_buffer *buf)
{
    if (!buf) return 0;
    buf_lock(buf);
    size_t b = buf->total_bytes;
    pthread_mutex_unlock(&buf->mu);
    return b;
}

bool stm_dirty_buffer_has_ino(stm_dirty_buffer *buf,
                                  uint64_t dataset_id, uint64_t ino)
{
    if (!buf) return false;
    buf_lock(buf);
    stm_dbuf_inode *e = find_inode_locked(buf, dataset_id, ino);
    bool present = (e != NULL && e->ranges.n > 0u);
    pthread_mutex_unlock(&buf->mu);
    return present;
}
