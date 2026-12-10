/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Send — point-in-time dataset replication producer.
 *
 *   see include/stratum/send_recv.h — surface + wire format.
 *   see docs/ARCHITECTURE.md §8.7 — protocol intent.
 *
 * Design notes:
 *
 *   - At init time, we snapshot the current set of (ds, ino, off, len,
 *     gen, paddr_0) tuples for the requested dataset, filtered by the
 *     gen range derived from from_snap_id / to_snap_id, sorted by
 *     (ino, off). Sending plays back the snapshot via repeated
 *     `stm_send_next` calls. Init also reads and decrypts each
 *     distinct COLD record longer than the wire's CHUNK cap once, to
 *     hash the pieces it is cut into (send_split_big_cold).
 *
 *   - Each EXTENT record carries the extent's PLAINTEXT bytes (decrypted
 *     from the source pool's key during `stm_send_next`). The wire is
 *     plaintext; caller wraps for transport.
 *
 *   - The running BLAKE3 csum covers EVERY record's framing+body bytes
 *     in stream order; END's body carries the final csum. Receiver
 *     replays the csum and refuses any mismatch.
 *
 *   - Decrypting an extent fails the send (STM_EBADTAG / STM_EIO bubbles
 *     up). The stream is irrecoverable from that point — caller should
 *     close + report.
 */

#include <stratum/send_recv.h>

#include <stratum/block.h>
#include <stratum/cas.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/extent.h>
#include <stratum/fs.h>
#include <stratum/hash.h>
#include <stratum/pool.h>
#include <stratum/snapshot.h>
#include <stratum/super.h>
#include <stratum/sync.h>

#include <stdlib.h>
#include <string.h>

/* Internal "frozen extent record" — what we'll replay during send.
 * R39 P2-1: carry the FULL replica set so send_next can fall back to
 * a healthy replica on per-replica AEAD failure (matching the
 * read_extent path's resilience).
 * P7-10: carry key_id so read_decrypt_extent_plaintext can resolve
 * the source DEK via stm_sync_get_dek; receiver re-encrypts under
 * its own pool's CURRENT key.
 * P7-CAS-9: carry kind + (for COLD) content_hash + cas_paddrs +
 * cas_gen captured at send_init from the source's CAS index. The
 * cas paddrs let the per-extent emit decrypt the chunk under the
 * pool metadata key + stm_ad_cas without re-acquiring sync->lock —
 * matches the HOT path's "snapshot then read directly off bdev"
 * shape. The captured cas_gen is the gen the chunk was encrypted
 * under (CAS encrypt uses sync.current_gen at intern time). */
typedef struct {
    uint64_t ino;
    uint64_t off;
    uint64_t len;
    uint64_t gen;
    uint64_t key_id;
    uint8_t  kind;             /* STM_EXTENT_KIND_HOT or STM_EXTENT_KIND_COLD */
    uint8_t  n_replicas;       /* HOT: 1..STM_EXTENT_MAX_REPLICAS; COLD: 0 */
    uint64_t paddrs[STM_EXTENT_MAX_REPLICAS];   /* HOT only */
    /* COLD-only fields. */
    uint8_t  content_hash[STM_EXTENT_HASH_LEN]; /* COLD: BLAKE3-256 */
    uint8_t  cas_n_replicas;                    /* COLD: 1..STM_CAS_MAX_REPLICAS */
    uint64_t cas_paddrs[STM_CAS_MAX_REPLICAS];  /* COLD: chunk replica paddrs */
    uint64_t cas_gen;                           /* COLD: chunk's AEAD gen */
    /* P7-16: origin (dataset_id, ino, off) for AEAD-AD reconstruction.
     * For non-reflinked extents origin matches (h->dataset_id, ino,
     * off); for reflinked extents origin is inherited from the source
     * extent at write time. The send pipeline reads bytes via
     * read_decrypt_extent_plaintext which needs origin to reconstruct
     * the AEAD AD that was used at encrypt time. */
    uint64_t origin_dataset_id;
    uint64_t origin_ino;
    uint64_t origin_off;
    /* R48 P0-1: link_gen — the gen at which this record was inserted
     * into the live index. The collect-pass send filter uses link_gen
     * (NOT gen) so reflinked records created in window (S_from, S_to]
     * are included even when their AEAD gen predates S_from. */
    uint64_t link_gen;
    /* A piece of a COLD record longer than the wire's CHUNK cap: its
     * content_hash is the piece's, and its CHUNK reads the parent's
     * chunk (the cas_* fields) at piece_off. parent_len 0: no piece. */
    uint64_t parent_len;
    uint64_t piece_off;
    uint8_t  parent_hash[STM_EXTENT_HASH_LEN];
} send_extent_meta;

/* A capped migrate cuts a chunk at its start + k x the recordsize; a
 * piece ends where it would have, and fits one CHUNK record. */
#define SEND_PIECE_MAX ((uint64_t)STM_FS_RECORDSIZE_MAX)
_Static_assert(STM_FS_RECORDSIZE_MAX <= STM_SEND_CHUNK_PLAIN_MAX,
               "a piece must fit one CHUNK record");

/* P7-10 / R42 P2-1: snapshot of the DEKs the send needs, one per
 * (dataset, key_id) the records' keys belong to: the record's ORIGIN
 * dataset, as the read path asks (a clone's shared extent was written,
 * and keeps its key, under its origin's). Captured at send_init so a
 * concurrent rotate +
 * overwrite + keyschema_sweep between init and the per-extent emit
 * can't poison the send by pruning a key still referenced by the
 * snapshotted extent set. The wipe on send_close zeros the DEKs
 * before free. */
typedef struct {
    uint64_t dataset_id;
    uint64_t key_id;
    uint8_t  dek[32];
} send_dek_slot;

struct stm_send_handle {
    stm_sync          *sync;          /* borrowed; must outlive handle */
    uint64_t           dataset_id;
    uint64_t           from_snap_id;
    uint64_t           to_snap_id;
    uint64_t           gen_min_excl;  /* extents with link_gen > this */
    uint64_t           gen_max_incl;  /* and link_gen <= this */

    send_extent_meta  *extents;       /* sorted by (ino, off) */
    size_t             n_extents;
    size_t             cap_extents;

    send_dek_slot     *deks;          /* one per (origin dataset, key_id) */
    size_t             n_deks;
    size_t             cap_deks;

    /* P7-CAS-10: out-of-band chunk store plan. After collect, we
     * dedupe cold extents by content_hash and capture one extent
     * index per unique hash — that extent's cas_paddrs source the
     * CHUNK record's plaintext. Build order: HEADER, all CHUNKs
     * (one per unique cold hash), all EXTENTs (HOT + COLD by hash),
     * END. */
    size_t            *chunk_plan;    /* len n_chunk_plan; each = extent idx
                                         providing the chunk's bytes. */
    size_t             n_chunk_plan;
    size_t             cap_chunk_plan;

    /* Stream emission cursor:
     *   0                                            → HEADER
     *   1..n_chunk_plan                              → CHUNK(chunk_plan[c-1])
     *   n_chunk_plan+1..n_chunk_plan+n_extents       → EXTENT(c-n_chunk_plan-1)
     *   n_chunk_plan+n_extents+1                     → END
     *   ≥ n_chunk_plan+n_extents+2                   → STM_ENOENT */
    size_t             cursor;

    /* Running BLAKE3 hasher over the wire. */
    stm_blake3_ctx    *hasher;

    /* The blocks the stream reads, kept until close (stm_sync_send_hold_*). */
    stm_sync_send_hold *hold;

    /* Every dataset other than dataset_id that wrote a collected record
     * (a clone's shared records, HOT or COLD, name their origin). */
    uint64_t          *origins;
    size_t             n_origins;

    /* stm_sync_dek_evict_seq before anything was collected. */
    uint64_t           evict_seq0;

    /* A dataset the stream reads was logged out of after init: the keys
     * are wiped, and every later record answers STM_ELOCKED. */
    bool               revoked;

    /* The parent chunk the last piece's CHUNK record decrypted (a
     * parent's pieces come in a row), held until the CHUNKs end. */
    uint8_t           *parent_plain;
    size_t             parent_plain_cap;
    uint8_t            parent_hash[STM_EXTENT_HASH_LEN];
    uint64_t           parent_held_len;
    bool               parent_valid;
};

#ifdef STRATUM_BUILD_TESTING_HOOKS
static void (*g_send_init_hook)(void *ctx, int stage);
static void  *g_send_init_hook_ctx;

void stm_send_set_init_hook_for_test(void (*hook)(void *ctx, int stage),
                                     void *ctx)
{
    g_send_init_hook     = hook;
    g_send_init_hook_ctx = ctx;
}
#define SEND_INIT_HOOK(stage) \
    do { if (g_send_init_hook) g_send_init_hook(g_send_init_hook_ctx, (stage)); } while (0)
#else
#define SEND_INIT_HOOK(stage) do { } while (0)
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
#include <stdatomic.h>
static atomic_uint g_send_parent_wipes;

/* Counts a release whose buffer reads all zero just before its free. */
static void send_parent_note_wipe(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    if (acc == 0)
        atomic_fetch_add_explicit(&g_send_parent_wipes, 1u,
                                  memory_order_relaxed);
}
#endif

/* A long parent's plaintext, wiped before its free. */
static void send_plain_free(uint8_t *p, size_t n)
{
    if (!p) return;
    stm_ct_memzero(p, n);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    send_parent_note_wipe(p, n);
#endif
    free(p);
}

static void send_parent_release(stm_send_handle *h)
{
    send_plain_free(h->parent_plain, h->parent_plain_cap);
    h->parent_plain = NULL;
    h->parent_plain_cap = 0;
    h->parent_held_len = 0;
    h->parent_valid = false;
}

/* A stream stops at the first record after a logout of the sent dataset or
 * of any origin of its records, and stays stopped, a login after it
 * included. Asked before each record: the keys, and the bytes of a long
 * COLD record whose pieces' CHUNKs are going, wait in the handle until
 * that call or the close, and a record already being built when the evict
 * lands finishes, as a read in flight does. Callers hold no pin. */
static bool send_revoked(stm_send_handle *h)
{
    if (h->revoked) return true;
    if (stm_sync_dek_evict_seq(h->sync) == h->evict_seq0) return false;
    bool gone = stm_sync_dataset_evicted_since(h->sync, h->dataset_id,
                                               h->evict_seq0);
    for (size_t i = 0; !gone && i < h->n_origins; i++)
        gone = stm_sync_dataset_evicted_since(h->sync, h->origins[i],
                                              h->evict_seq0);
    if (!gone) return false;
    if (h->deks) stm_ct_memzero(h->deks, h->cap_deks * sizeof *h->deks);
    send_parent_release(h);
    h->revoked = true;
    return true;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
bool stm_send_keys_wiped_for_test(const stm_send_handle *h)
{
    const uint8_t *p = (const uint8_t *)h->deks;
    size_t n = h->cap_deks * sizeof *h->deks;
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return h->n_deks > 0 && acc == 0;
}

bool stm_send_parent_held_for_test(const stm_send_handle *h)
{
    return h->parent_plain != NULL;
}

bool stm_send_parent_fits_for_test(const stm_send_handle *h)
{
    return !h->parent_valid || h->parent_held_len <= h->parent_plain_cap;
}

unsigned stm_send_parent_wipes_for_test(void)
{
    return atomic_load_explicit(&g_send_parent_wipes, memory_order_relaxed);
}
#endif

/* Held, the snapshot cannot be deleted, so its release cannot find it gone
 * or unheld. */
static void send_long_release(stm_snapshot_index *si, uint64_t snap_id)
{
    stm_status rs = stm_snapshot_long_release(si, snap_id);
    (void)rs;
}

static void send_handle_free(stm_send_handle *h)
{
    if (!h) return;
    stm_sync_send_hold_end(h->sync, h->hold);
    free(h->extents);
    free(h->chunk_plan);
    if (h->deks) {
        stm_ct_memzero(h->deks, h->cap_deks * sizeof *h->deks);
        free(h->deks);
    }
    free(h->origins);
    send_parent_release(h);
    if (h->hasher) stm_blake3_free(h->hasher);
    free(h);
}

/* ------------------------------------------------------------------ */
/* Wire serialization helpers.                                         */
/* ------------------------------------------------------------------ */

static void put_le32(uint8_t *p, uint32_t v) {
    le32 le = stm_store_le32(v);
    memcpy(p, le.v, 4);
}

static void put_le64(uint8_t *p, uint64_t v) {
    le64 le = stm_store_le64(v);
    memcpy(p, le.v, 8);
}

static void write_record_hdr(uint8_t *p, uint32_t type, uint64_t body_len) {
    put_le32(p + 0, type);
    put_le32(p + 4, 0u);              /* flags reserved */
    put_le64(p + 8, body_len);
}

/* ------------------------------------------------------------------ */
/* Init: collect extents, compute gen range, set up hasher.            */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_send_handle *h;
    stm_status       err;
} send_collect_ctx;

static bool send_collect_cb(const stm_extent_record *e, void *ctx_) {
    send_collect_ctx *cc = ctx_;
    stm_send_handle *h = cc->h;

    /* R48 P0-1: filter by link_gen (the gen at which this record was
     * inserted into the live index), NOT the AEAD gen. Reflinked
     * records inherit AEAD gen from src but stamp link_gen at
     * reflink-time, so the window catches them: from S_from's capture up
     * to S_to's, a record stamped with a capture's own value being after
     * it. For non-reflinked extents link_gen == gen. */
    if (e->link_gen <= h->gen_min_excl) return true;
    if (e->link_gen > h->gen_max_incl)  return true;
    /* P7-CAS-9: extent kind validates differently for HOT vs COLD.
     * HOT: n_replicas in [1, STM_EXTENT_MAX_REPLICAS]. R39 P2-2
     * (n_replicas == 0 → STM_ECORRUPT) holds for HOT.
     * COLD: n_replicas == 0 by spec (stm_extent_record uses
     * content_hash[] instead of paddrs[]); the chunk's actual
     * replicas are captured via cas_idx lookup below. */
    if (e->kind == STM_EXTENT_KIND_HOT) {
        if (e->n_replicas < 1 || e->n_replicas > STM_EXTENT_MAX_REPLICAS) {
            cc->err = STM_ECORRUPT;
            return false;
        }
    } else if (e->kind == STM_EXTENT_KIND_COLD) {
        /* R60 P3-4: COLD extents store paddrs CAS-side, not in the
         * extent record. extent.tla::ExtentRec invariant pins
         * `n_replicas == 0` for COLD; a torn extent_idx record
         * with kind=COLD AND n_replicas != 0 indicates extent
         * corruption — refuse the send rather than silently
         * paper over it. */
        if (e->n_replicas != 0) {
            cc->err = STM_ECORRUPT;
            return false;
        }
    } else {
        /* Defensive: unknown discriminator → corruption. */
        cc->err = STM_ECORRUPT;
        return false;
    }

    if (h->n_extents == h->cap_extents) {
        size_t new_cap = h->cap_extents == 0 ? 8 : h->cap_extents * 2;
        send_extent_meta *grown = realloc(h->extents,
                                             new_cap * sizeof(send_extent_meta));
        if (!grown) { cc->err = STM_ENOMEM; return false; }
        h->extents     = grown;
        h->cap_extents = new_cap;
    }
    send_extent_meta *m = &h->extents[h->n_extents++];
    memset(m, 0, sizeof *m);
    m->ino        = e->ino;
    m->off        = e->off;
    m->len        = e->len;
    m->gen        = e->gen;
    m->key_id     = e->key_id;
    m->kind       = (uint8_t)e->kind;
    if (e->kind == STM_EXTENT_KIND_HOT) {
        m->n_replicas = e->n_replicas;
        for (uint8_t i = 0; i < e->n_replicas; i++) m->paddrs[i] = e->paddrs[i];
    } else {
        /* COLD: capture content_hash; cas_idx lookup happens after
         * the iter completes (cas_lookup takes cas_idx.lock; the iter
         * cb is allowed to call into it but the cleaner pattern is to
         * batch lookups outside the iter). */
        memcpy(m->content_hash, e->content_hash, STM_EXTENT_HASH_LEN);
    }
    /* P7-16: capture origin so the per-extent send can reconstruct AD. */
    m->origin_dataset_id = e->origin_dataset_id;
    m->origin_ino        = e->origin_ino;
    m->origin_off        = e->origin_off;
    /* R48 P0-1: capture link_gen for the collect-pass filter. */
    m->link_gen          = e->link_gen;
    return true;
}

static stm_status read_decrypt_cold_chunk(stm_send_handle *h,
                                          const uint8_t *hash,
                                          const uint64_t *paddrs,
                                          uint8_t n_replicas, uint64_t gen,
                                          uint64_t len, uint8_t *out_plain);

/* P7-CAS-10: the chunk plan. Walk the captured extents in (ino, off)
 * order and dedupe COLD content_hashes; for each unique hash, append the
 * index of its FIRST-encountered extent to chunk_plan. The CHUNK record
 * at emit-time sources its plaintext via that extent's cas_paddrs (any
 * extent with the same hash is bytewise-equivalent for read purposes;
 * using the first is deterministic). O(n_cold^2) dedup scan via memcmp:
 * n_cold is bounded by the stream, which the application bounds. */
static stm_status send_plan_chunks(stm_send_handle *h)
{
    h->n_chunk_plan = 0;
    for (size_t i = 0; i < h->n_extents; i++) {
        send_extent_meta *m = &h->extents[i];
        if (m->kind != STM_EXTENT_KIND_COLD) continue;
        bool already = false;
        for (size_t j = 0; j < h->n_chunk_plan; j++) {
            if (memcmp(h->extents[h->chunk_plan[j]].content_hash,
                          m->content_hash, STM_EXTENT_HASH_LEN) == 0) {
                already = true;
                break;
            }
        }
        if (already) continue;

        if (h->n_chunk_plan == h->cap_chunk_plan) {
            size_t new_cap = h->cap_chunk_plan == 0 ? 8 : h->cap_chunk_plan * 2;
            size_t *grown = realloc(h->chunk_plan,
                                       new_cap * sizeof(*h->chunk_plan));
            if (!grown) return STM_ENOMEM;
            h->chunk_plan     = grown;
            h->cap_chunk_plan = new_cap;
        }
        h->chunk_plan[h->n_chunk_plan++] = i;
    }
    return STM_OK;
}

/* A COLD record longer than the wire's CHUNK cap (an older pool's
 * uncapped CDC made them up to 16 MiB) goes as pieces of at most
 * SEND_PIECE_MAX, each a COLD record whose CHUNK holds that slice of the
 * parent's bytes under the slice's own hash: the target gets the records
 * a capped migrate makes of the same bytes, and a piece equal to another
 * chunk of the stream is sent once (the receiver refuses a second CHUNK
 * of one hash). Each distinct parent is decrypted once here, to hash its
 * pieces, and once more when its CHUNKs are emitted. Runs after the pins,
 * which keep the parents' blocks; the plan is made again over the pieces. */
static stm_status send_split_big_cold(stm_send_handle *h)
{
    size_t extra = 0;
    for (size_t i = 0; i < h->n_extents; i++) {
        const send_extent_meta *m = &h->extents[i];
        if (m->kind == STM_EXTENT_KIND_COLD && m->len > SEND_PIECE_MAX)
            extra += (size_t)((m->len - 1u) / SEND_PIECE_MAX);
    }
    if (extra == 0) return STM_OK;
    /* A logout since the lock check: the stream answers STM_ELOCKED from
     * its first record, so no chunk is unwrapped for it here. */
    if (send_revoked(h)) return STM_OK;
    if (extra > SIZE_MAX / sizeof(send_extent_meta) - h->n_extents)
        return STM_ENOMEM;
    size_t cap = h->n_extents + extra;
    send_extent_meta *out = malloc(cap * sizeof *out);
    if (!out) return STM_ENOMEM;
    uint8_t *plain = NULL;
    size_t plain_cap = 0;
    stm_status rc = STM_OK;
    size_t w = 0;
    for (size_t i = 0; i < h->n_extents && rc == STM_OK; i++) {
        const send_extent_meta *m = &h->extents[i];
        if (m->kind != STM_EXTENT_KIND_COLD || m->len <= SEND_PIECE_MAX) {
            out[w++] = *m;
            continue;
        }
        /* An earlier record with this chunk was cut already. */
        size_t first = SIZE_MAX;
        for (size_t j = 0; j < w && first == SIZE_MAX; j++)
            if (out[j].parent_len != 0u && out[j].piece_off == 0u &&
                memcmp(out[j].parent_hash, m->content_hash,
                       STM_EXTENT_HASH_LEN) == 0)
                first = j;
        if (first == SIZE_MAX) {
            if (plain_cap < m->len) {
                send_plain_free(plain, plain_cap);
                plain = malloc((size_t)m->len);
                plain_cap = plain ? (size_t)m->len : 0u;
                if (!plain) { rc = STM_ENOMEM; break; }
            }
            rc = read_decrypt_cold_chunk(h, m->content_hash, m->cas_paddrs,
                                         m->cas_n_replicas, m->cas_gen,
                                         m->len, plain);
            if (rc != STM_OK) break;
        }
        for (uint64_t po = 0, k = 0; po < m->len; po += SEND_PIECE_MAX, k++) {
            send_extent_meta *p = &out[w++];
            *p = *m;
            p->off        = m->off + po;
            p->len        = m->len - po < SEND_PIECE_MAX ? m->len - po
                                                         : SEND_PIECE_MAX;
            p->parent_len = m->len;
            p->piece_off  = po;
            memcpy(p->parent_hash, m->content_hash, STM_EXTENT_HASH_LEN);
            if (first != SIZE_MAX) {
                const send_extent_meta *q = &out[first + k];
                if (q->parent_len != m->len || q->piece_off != po) {
                    rc = STM_ECORRUPT;
                    break;
                }
                memcpy(p->content_hash, q->content_hash, STM_EXTENT_HASH_LEN);
            } else {
                stm_blake3_hash ph;
                stm_blake3(plain + po, (size_t)p->len, &ph);
                memcpy(p->content_hash, ph.bytes, STM_EXTENT_HASH_LEN);
            }
        }
    }
    send_plain_free(plain, plain_cap);
    if (rc != STM_OK) { free(out); return rc; }
    free(h->extents);
    h->extents     = out;
    h->n_extents   = w;
    h->cap_extents = cap;
    return send_plan_chunks(h);
}

stm_status stm_send_init(stm_sync *sync,
                            uint64_t dataset_id,
                            uint64_t from_snap_id,
                            uint64_t to_snap_id,
                            stm_send_handle **out_handle)
{
    if (!sync || !out_handle) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;
    *out_handle = NULL;
    /* Read before the lock check and every key copy below. An evict
     * publishes the locked slot before it moves the count, so an evict
     * this read missed shows the dataset locked to the check below, and
     * one that lands after moves the count past it. */
    uint64_t evict_seq0 = stm_sync_dek_evict_seq(sync);
    /* As ZFS refuses a non-raw send of a dataset whose key is not loaded.
     * An extent's key would refuse below, but a locked dataset may hold no
     * HOT extent, and its COLD chunks open under the pool's key. */
    if (stm_sync_dataset_locked(sync, dataset_id)) return STM_ELOCKED;
    SEND_INIT_HOOK(STM_SEND_INIT_HOOK_AFTER_LOCK_CHECK);

    /* Resolve gen range from snapshot ids. */
    uint64_t gen_min_excl = 0;
    uint64_t gen_max_incl = 0;

    stm_snapshot_index *snap_idx = stm_sync_snapshot_index(sync);
    if (!snap_idx) return STM_EINVAL;

    /* The hold first, before the snapshot lookups and the collect: a run
     * that goes PENDING from here on waits for the pins below, so every
     * record found after this line still has its blocks then. A snapshot
     * deleted before it is not found; one deleted after it frees its
     * runs after it. */
    stm_sync_send_hold *hold = NULL;
    stm_status rc = stm_sync_send_hold_begin(sync, &hold);
    if (rc != STM_OK) return rc;
    stm_send_handle *h = NULL;

    /* P7-8: filter by `extent_txg`, the sync.current_gen captured at
     * snap-create. This is the SAME counter space as `extent.gen`, so
     * the filter `gen_min_excl < extent.gen <= gen_max_incl` is now
     * authoritative (was best-effort pre-P7-8 when we used
     * `created_txg`, the snap-index counter). A capture's own gen is
     * after it: the view is strictly below extent_txg, and the first
     * write after the capture lands on it. */
    uint64_t from_txg = 0, to_txg = 0;
    stm_snapshot_entry to_entry;
    memset(&to_entry, 0, sizeof to_entry);
    if (from_snap_id != 0) {
        stm_snapshot_entry from_entry;
        stm_status ls = stm_snapshot_lookup(snap_idx, from_snap_id, &from_entry);
        if (ls != STM_OK) { rc = STM_ENOENT; goto fail_hold; }
        if (from_entry.dataset_id != dataset_id) { rc = STM_EINVAL; goto fail_hold; }
        from_txg = from_entry.extent_txg;
        gen_min_excl = from_txg != 0 ? from_txg - 1u : 0u;
    }
    if (to_snap_id != 0) {
        stm_status ls = stm_snapshot_lookup(snap_idx, to_snap_id, &to_entry);
        if (ls != STM_OK) { rc = STM_ENOENT; goto fail_hold; }
        if (to_entry.dataset_id != dataset_id) { rc = STM_EINVAL; goto fail_hold; }
        to_txg = to_entry.extent_txg;
        gen_max_incl = to_txg != 0 ? to_txg - 1u : 0u;
    } else if (!stm_sync_extent_index(sync)) {
        /* Full or open-ended: the collect caps the window at the txg it reads
         * under the lock its walk holds. Read apart from the walk, a commit
         * and an overwrite between the two would leave the new record past
         * the cap and the old one gone. */
        rc = STM_EINVAL;
        goto fail_hold;
    }
    /* From > To is nonsense — incremental send across snaps must have
     * the older snap (from) captured at a strictly LOWER extent_txg
     * than the newer (to). Equal extent_txg means no Write happened
     * between the two — empty diff, but still rejected here as a
     * caller bug rather than silently producing zero EXTENT records. */
    if (from_snap_id != 0 && to_snap_id != 0 && from_txg >= to_txg) {
        rc = STM_EINVAL;
        goto fail_hold;
    }

    h = calloc(1, sizeof(*h));
    if (!h) { rc = STM_ENOMEM; goto fail_hold; }
    h->hold         = hold;
    hold            = NULL;
    h->sync         = sync;
    h->dataset_id   = dataset_id;
    h->evict_seq0   = evict_seq0;
    h->from_snap_id = from_snap_id;
    h->to_snap_id   = to_snap_id;
    h->gen_min_excl = gen_min_excl;
    h->gen_max_incl = gen_max_incl;

    h->hasher = stm_blake3_new();
    if (!h->hasher) { rc = STM_ENOMEM; goto fail; }

    /* Snapshot the matching extent set. */
    stm_extent_index *eidx = stm_sync_extent_index(sync);
    if (!eidx) { rc = STM_EINVAL; goto fail; }
    /* A snapshot's stream comes from its own tree: a record overwritten since is in
     * no live tree, and its blocks stay while the snapshot does. A snapshot with no
     * tree (a zero root: an empty dataset's capture, or one made at the sync level
     * without a tree) streams the live tree, cut to its window.
     * A captured tree's walk takes no index lock: the long hold keeps the
     * snapshot's delete, the only thing that frees the tree's nodes, out for the
     * walk, so a failed walk is damage or a read error, never the snapshot gone. A
     * tree-less snapshot's walk is a full send's, under the extent lock; the long
     * hold is taken all the same, so a claim answers alike. A snapshot deleted since its
     * lookup is not found; one a rollback has claimed is busy. Once the records are
     * copied the snapshot may go: the send hold keeps their blocks, and a CAS entry
     * or a key that goes with it before its lookup below answers the retryable
     * STM_EBUSY. */
    SEND_INIT_HOOK(STM_SEND_INIT_HOOK_BEFORE_COLLECT);
    send_collect_ctx cc = { .h = h, .err = STM_OK };
    stm_status is = STM_OK;
    if (to_snap_id == 0) {
        is = stm_extent_iter_ds(eidx, dataset_id, &h->gen_max_incl,
                                send_collect_cb, &cc);
    } else {
        is = stm_snapshot_long_hold(snap_idx, to_snap_id);
        if (is == STM_OK) {
            is = to_entry.tree_root_paddr != 0
                ? stm_extent_iter_ds_at(eidx, dataset_id,
                                        to_entry.tree_root_paddr,
                                        to_entry.root_gen, to_entry.root_csum,
                                        send_collect_cb, &cc)
                : stm_extent_iter_ds(eidx, dataset_id, NULL,
                                     send_collect_cb, &cc);
            send_long_release(snap_idx, to_snap_id);
        }
    }
    if (is != STM_OK || cc.err != STM_OK) {
        rc = is != STM_OK ? is : cc.err;
        goto fail;
    }
    /* A walk that found no engine found the dataset gone, not empty. */
    {
        stm_dataset_index *didx = stm_sync_dataset_index(sync);
        stm_dataset_entry de;
        rc = didx ? stm_dataset_lookup(didx, dataset_id, &de) : STM_EINVAL;
        if (rc != STM_OK) goto fail;
    }

    /* P7-CAS-9: resolve CAS chunk paddrs + gen for every captured
     * COLD extent. cas_lookup takes cas_idx.lock; do this AFTER
     * extent_iter_ds returns so we don't nest cas_idx.lock under
     * extent_idx.lock (cleanest order: each per-extent lookup
     * acquires + releases cas_idx.lock).
     *
     * R60 P3-1: a concurrent `stm_sync_commit` between iter and
     * cas_lookup CAN cause the captured chunk to be reclaimed by
     * auto_gc — the sequence is: (a) the source extent record is
     * concurrently overwritten/snap-deleted (drops its CAS ref via
     * the cold-bookend), AND (b) the resulting refcount reaches
     * zero, AND (c) auto_gc sweeps in the same commit. The
     * captured `m->content_hash` then points at a freshly-reclaimed
     * (or now-empty) hash slot. R60 P2-1: the resulting STM_ENOENT
     * is a benign transient race (matches the HOT-path R39 P3-1
     * stale-paddr race in spirit), surfaced as STM_EBUSY so the
     * caller can retry — STM_ECORRUPT was misleading because no
     * data-integrity invariant was violated. */
    {
        stm_cas_index *cidx = stm_sync_cas_index(sync);
        for (size_t i = 0; i < h->n_extents; i++) {
            send_extent_meta *m = &h->extents[i];
            if (m->kind != STM_EXTENT_KIND_COLD) continue;
            if (!cidx) { rc = STM_ECORRUPT; goto fail; }
            stm_cas_record cas_rec;
            stm_status ls = stm_cas_lookup(cidx, m->content_hash, &cas_rec);
            if (ls != STM_OK) {
                /* R60 P2-1: STM_ENOENT → benign concurrent-reclaim
                 * race; STM_EBUSY signals "transient, retry."
                 * Other ls values (STM_EIO from a torn cas_idx
                 * read, STM_ENOMEM) propagate as the real cause. */
                rc = (ls == STM_ENOENT) ? STM_EBUSY : ls;
                goto fail;
            }
            if (cas_rec.length != m->len) { rc = STM_ECORRUPT; goto fail; }
            if (cas_rec.n_replicas < 1
                || cas_rec.n_replicas > STM_CAS_MAX_REPLICAS) {
                rc = STM_ECORRUPT;
                goto fail;
            }
            m->cas_n_replicas = cas_rec.n_replicas;
            for (uint8_t k = 0; k < cas_rec.n_replicas; k++) {
                m->cas_paddrs[k] = cas_rec.paddrs[k];
            }
            m->cas_gen = cas_rec.gen;
        }
    }

    rc = send_plan_chunks(h);
    if (rc != STM_OK) goto fail;

    /* P7-10 / R42 P2-1: snapshot DEKs for every unique key_id the
     * collected extents reference. Without this, a concurrent
     * `stm_sync_rotate_dataset_key` + `stm_sync_write_extent`
     * (overwrites in the live extent index, dropping the snapshotted
     * paddrs into a snap dead-list) + `stm_sync_keyschema_sweep`
     * (sees zero LIVE refs and prunes the now-RETIRED key) would
     * leave the send unable to decrypt bytes that ARE still on disk.
     * The snapshot pins the DEK in the handle's RAM regardless of
     * subsequent keyschema mutations.
     *
     * Capture is bounded: at most `n_extents` unique key_ids; in
     * practice |unique key_ids| ≤ rotation count for the dataset
     * over the snap range, typically tiny. */
    /* Every origin, COLD records' too: a clone's COLD record that a locked
     * dataset wrote holds that user's bytes, though the CAS opens them with
     * the pool's key. */
    for (size_t i = 0; i < h->n_extents; i++) {
        uint64_t ods = h->extents[i].origin_dataset_id;
        if (ods == dataset_id) continue;
        bool seen = false;
        for (size_t j = 0; j < h->n_origins && !seen; j++)
            seen = (h->origins[j] == ods);
        if (seen) continue;
        uint64_t *grown = realloc(h->origins,
                                  (h->n_origins + 1u) * sizeof *grown);
        if (!grown) { rc = STM_ENOMEM; goto fail; }
        h->origins = grown;
        h->origins[h->n_origins++] = ods;
        if (stm_sync_dataset_locked(sync, ods)) { rc = STM_ELOCKED; goto fail; }
    }

    for (size_t i = 0; i < h->n_extents; i++) {
        /* P7-CAS-9: COLD extents decrypt under the pool metadata
         * key (not a per-dataset DEK; ARCH §7.6.3), so skip the DEK
         * snapshot for them. The per-extent emit reads cold chunks
         * directly via cas_paddrs + stm_ad_cas + metadata_key. */
        if (h->extents[i].kind == STM_EXTENT_KIND_COLD) continue;

        uint64_t kds = h->extents[i].origin_dataset_id;
        uint64_t kid = h->extents[i].key_id;
        bool already = false;
        for (size_t j = 0; j < h->n_deks; j++) {
            if (h->deks[j].dataset_id == kds && h->deks[j].key_id == kid) {
                already = true;
                break;
            }
        }
        if (already) continue;

        if (h->n_deks == h->cap_deks) {
            size_t new_cap = h->cap_deks == 0 ? 4 : h->cap_deks * 2;
            send_dek_slot *grown = malloc(new_cap * sizeof *grown);
            if (!grown) { rc = STM_ENOMEM; goto fail; }
            if (h->deks && h->n_deks > 0)
                memcpy(grown, h->deks, h->n_deks * sizeof *h->deks);
            memset(grown + h->n_deks, 0,
                     (new_cap - h->n_deks) * sizeof *grown);
            if (h->deks) {
                stm_ct_memzero(h->deks, h->cap_deks * sizeof *h->deks);
                free(h->deks);
            }
            h->deks = grown;
            h->cap_deks = new_cap;
        }

        send_dek_slot *slot = &h->deks[h->n_deks++];
        slot->dataset_id = kds;
        slot->key_id = kid;
        stm_status ks = stm_sync_get_dek_or_locked(sync, kds, kid, slot->dek);
        if (ks != STM_OK) {
            /* No such key for an extent the iter just collected: a sweep
             * pruned it between the two, so retry (STM_EBUSY). A locked
             * dataset's key (the origin's, for a clone's shared extent)
             * is STM_ELOCKED, which no retry mends before its DEK is
             * installed; a RETIRED key the mount could not unwrap is
             * STM_ECORRUPT. send_handle_free wipes the DEKs captured. */
            rc = (ks == STM_ENOENT) ? STM_EBUSY : ks;
            goto fail;
        }
    }

    SEND_INIT_HOOK(STM_SEND_INIT_HOOK_BEFORE_PINS);

    /* Pin what the stream reads: each HOT extent's replicas, and each
     * planned chunk's replicas (a CHUNK record's bytes come from them;
     * a COLD EXTENT record carries none). The barrier has kept every
     * run since the hold began, so a collected run is still here even
     * if it went PENDING meanwhile. Then the barrier can go. */
    for (size_t i = 0; i < h->n_extents; i++) {
        const send_extent_meta *m = &h->extents[i];
        if (m->kind == STM_EXTENT_KIND_COLD) continue;
        rc = stm_sync_send_hold_pin(sync, h->hold, m->paddrs, m->n_replicas);
        if (rc != STM_OK) goto fail;
    }
    for (size_t j = 0; j < h->n_chunk_plan; j++) {
        const send_extent_meta *m = &h->extents[h->chunk_plan[j]];
        rc = stm_sync_send_hold_pin(sync, h->hold, m->cas_paddrs,
                                    m->cas_n_replicas);
        if (rc != STM_OK) goto fail;
    }
    stm_sync_send_hold_settle(sync, h->hold);

    /* The split and the pieces' CHUNKs read only blocks pinned above:
     * each reads the first record of its parent's hash, the plan entry
     * that hash was pinned through (a later record with the same hash
     * takes the earlier cut's piece hashes, and its own cas_paddrs, from
     * a separate CAS lookup, may differ and are not pinned). */
    rc = send_split_big_cold(h);
    if (rc != STM_OK) goto fail;

    *out_handle = h;
    return STM_OK;

fail:
    send_handle_free(h);
    return rc;
fail_hold:
    stm_sync_send_hold_end(sync, hold);
    return rc;
}

/* ------------------------------------------------------------------ */
/* HEADER record emission.                                             */
/* ------------------------------------------------------------------ */

static stm_status emit_header_locked(stm_send_handle *h,
                                        uint8_t *out, size_t out_cap)
{
    /* Total: 16 (framing) + 52 (body) = 68 bytes. Layout per
     * send_recv.h: magic + version + pool_uuid + dataset_id +
     * from_snap_id + to_snap_id + reserved. */
    const size_t need = STM_SEND_RECORD_HDR_LEN + STM_SEND_HEADER_BODY_LEN;
    if (out_cap < need) return STM_ERANGE;

    write_record_hdr(out, STM_SEND_REC_HEADER, STM_SEND_HEADER_BODY_LEN);

    uint8_t *body = out + STM_SEND_RECORD_HDR_LEN;
    memset(body, 0, STM_SEND_HEADER_BODY_LEN);

    const uint64_t *puuid = stm_pool_uuid(stm_sync_pool(h->sync));
    put_le32(body + 0,  STM_SEND_MAGIC);
    put_le32(body + 4,  STM_SEND_VERSION);
    put_le64(body + 8,  puuid[0]);
    put_le64(body + 16, puuid[1]);
    put_le64(body + 24, h->dataset_id);
    put_le64(body + 32, h->from_snap_id);
    put_le64(body + 40, h->to_snap_id);
    /* body offset 48..52 reserved zero. */

    stm_blake3_update(h->hasher, out, need);
    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* EXTENT record emission.                                             */
/* ------------------------------------------------------------------ */

static stm_status read_decrypt_extent_plaintext(stm_send_handle *h,
                                                   const send_extent_meta *m,
                                                   uint8_t *out_plain)
{
    /* AEGIS-256 hardcoded — matches stm_sync_write_extent. */
    stm_aead_mode mode = STM_AEAD_AEGIS256;
    size_t tag_len = stm_aead_tag_len(mode);
    if (tag_len == 0) return STM_EINVAL;

    size_t total = m->len + tag_len;
    void *cbuf = malloc(total);
    if (!cbuf) return STM_ENOMEM;

    /* AEAD AD — same shape as stm_sync_write_extent. P7-16: AD binds
     * to `origin`, not to the live (h->dataset_id, m->ino, m->off).
     * For non-reflinked extents origin matches the live identity; for
     * reflinked extents origin is inherited from the source — the
     * AEAD ciphertext at m->paddrs[*] was bound to origin at write
     * time so AD reconstructs the same identity. */
    stm_ad_extent ad;
    memset(&ad, 0, sizeof ad);
    ad.magic        = STM_AD_MAGIC_EXTENT;
    ad.version      = STM_AD_VERSION_EXTENT;
    const uint64_t *puuid = stm_pool_uuid(stm_sync_pool(h->sync));
    ad.pool_uuid[0] = puuid[0];
    ad.pool_uuid[1] = puuid[1];
    ad.dataset_id   = m->origin_dataset_id;
    ad.ino          = m->origin_ino;
    ad.offset       = m->origin_off;
    ad.content_kind = 0;

    /* P7-10 / R42 P2-1: resolve the source DEK from the handle's
     * init-time snapshot. The snapshot is pinned for the handle's
     * lifetime regardless of subsequent rotate/sweep — a concurrent
     * sweep can prune the keyschema entry, but the bytes at
     * m->paddrs[0] (which may be in a snap dead-list rather than
     * the live extent index) remain decryptable under the captured
     * DEK. STM_ENOENT here is impossible by construction (every
     * collected extent's key_id was DEK-captured at init); treat
     * as a programming-error STM_ECORRUPT to fail loudly if the
     * invariant ever drifts. */
    const uint8_t *dek_p = NULL;
    for (size_t i = 0; i < h->n_deks; i++) {
        if (h->deks[i].dataset_id == m->origin_dataset_id &&
            h->deks[i].key_id == m->key_id) {
            dek_p = h->deks[i].dek;
            break;
        }
    }
    if (!dek_p) { free(cbuf); return STM_ECORRUPT; }

    /* R39 P2-1: walk every replica until one AEAD-decrypts cleanly,
     * mirroring sync.c's stm_sync_read_extent. AEAD nonce is canonical
     * `(paddrs[0], gen)` regardless of which replica's bytes we
     * sourced, because all replicas were encrypted under that nonce
     * and replicated bytewise per P7-6. A failed primary doesn't
     * abort the send if any sibling replica is healthy. */
    stm_status last_err = STM_EBADTAG;
    for (uint8_t i = 0; i < m->n_replicas; i++) {
        uint16_t dev = stm_paddr_device(m->paddrs[i]);
        stm_bdev *bd = stm_pool_device_bdev(stm_sync_pool(h->sync), dev);
        if (!bd) { last_err = STM_EINVAL; continue; }
        uint64_t boff = stm_paddr_offset(m->paddrs[i]) * (uint64_t)STM_UB_SIZE;
        stm_status rs = stm_bdev_read(bd, boff, cbuf, total);
        if (rs != STM_OK) { last_err = rs; continue; }

        size_t pt_out = 0;
        stm_status ds = stm_extent_decrypt(mode, dek_p,
                                              m->paddrs[0], m->gen,
                                              &ad, cbuf, total,
                                              out_plain, m->len, &pt_out);
        if (ds == STM_OK) {
            free(cbuf);
            return STM_OK;
        }
        last_err = ds;
    }

    free(cbuf);
    return last_err;
}

/* P7-CAS-9: decrypt a COLD extent's chunk plaintext from the source
 * pool's CAS replicas. Mirrors sync.c's `stm_sync_read_extent_locked`
 * COLD branch (line ~4504) but uses paddrs snapshotted at send_init
 * (instead of an under-lock cas_idx lookup) so the send doesn't
 * nest sync->lock for every emit. AEAD nonce: (paddrs[0], cas_gen,
 * pool_uuid). AEAD AD: stm_ad_cas(pool_uuid, content_hash). Key:
 * pool metadata key (cross-dataset shareable per ARCH §7.6.3). */
static stm_status read_decrypt_cold_chunk(stm_send_handle *h,
                                          const uint8_t *hash,
                                          const uint64_t *paddrs,
                                          uint8_t n_replicas, uint64_t gen,
                                          uint64_t len, uint8_t *out_plain)
{
    if (n_replicas == 0
        || n_replicas > STM_CAS_MAX_REPLICAS) return STM_ECORRUPT;

    stm_aead_mode mode = STM_AEAD_AEGIS256;
    size_t tag_len = stm_aead_tag_len(mode);
    if (tag_len == 0) return STM_EINVAL;

    size_t total = (size_t)len + tag_len;
    void *cbuf = malloc(total);
    if (!cbuf) return STM_ENOMEM;

    /* Pack stm_ad_cas (56 bytes; magic + version + pool_uuid +
     * content_hash). */
    stm_ad_cas cad;
    memset(&cad, 0, sizeof cad);
    cad.magic        = STM_AD_MAGIC_CAS;
    cad.version      = STM_AD_VERSION_CAS;
    const uint64_t *puuid = stm_pool_uuid(stm_sync_pool(h->sync));
    cad.pool_uuid[0] = puuid[0];
    cad.pool_uuid[1] = puuid[1];
    memcpy(cad.content_hash, hash, STM_CAS_HASH_LEN);
    uint8_t cad_packed[STM_AD_CAS_PACKED_LEN];
    stm_ad_cas_pack(&cad, cad_packed);

    /* Nonce: paddrs[0] || cas_gen || pool_uuid (LE). */
    uint8_t nonce[STM_AEAD_NONCE_LEN];
    {
        le64 p_le  = stm_store_le64(paddrs[0]);
        le64 g_le  = stm_store_le64(gen);
        le64 u0_le = stm_store_le64(puuid[0]);
        le64 u1_le = stm_store_le64(puuid[1]);
        memcpy(nonce +  0, p_le.v,  8);
        memcpy(nonce +  8, g_le.v,  8);
        memcpy(nonce + 16, u0_le.v, 8);
        memcpy(nonce + 24, u1_le.v, 8);
    }

    const uint8_t *mkey = stm_sync_metadata_key(h->sync);
    if (!mkey) { free(cbuf); return STM_ECORRUPT; }

    stm_status last_err = STM_EBADTAG;
    for (uint8_t i = 0; i < n_replicas; i++) {
        uint16_t dev = stm_paddr_device(paddrs[i]);
        stm_bdev *bd = stm_pool_device_bdev(stm_sync_pool(h->sync), dev);
        if (!bd) { last_err = STM_EINVAL; continue; }
        uint64_t boff = stm_paddr_offset(paddrs[i]) * (uint64_t)STM_UB_SIZE;
        stm_status rs = stm_bdev_read(bd, boff, cbuf, total);
        if (rs != STM_OK) { last_err = rs; continue; }

        size_t pt_out = 0;
        stm_status ds = stm_aead_decrypt(mode, mkey, nonce,
                                            cad_packed, STM_AD_CAS_PACKED_LEN,
                                            cbuf, total,
                                            out_plain, &pt_out);
        if (ds == STM_OK) {
            if (pt_out != len) { last_err = STM_ECORRUPT; continue; }
            free(cbuf);
            return STM_OK;
        }
        last_err = ds;
    }

    free(cbuf);
    return last_err;
}

/* A piece's parent chunk, decrypted into the handle unless it holds it. */
static stm_status send_parent_plain(stm_send_handle *h,
                                    const send_extent_meta *m)
{
    if (h->parent_valid &&
        memcmp(h->parent_hash, m->parent_hash, STM_EXTENT_HASH_LEN) == 0)
        return STM_OK;
    h->parent_valid = false;
    if (h->parent_plain_cap < m->parent_len) {
        send_parent_release(h);
        h->parent_plain = malloc((size_t)m->parent_len);
        if (!h->parent_plain) return STM_ENOMEM;
        h->parent_plain_cap = (size_t)m->parent_len;
    }
    stm_status rs = read_decrypt_cold_chunk(h, m->parent_hash, m->cas_paddrs,
                                            m->cas_n_replicas, m->cas_gen,
                                            m->parent_len, h->parent_plain);
    if (rs != STM_OK) return rs;
    memcpy(h->parent_hash, m->parent_hash, STM_EXTENT_HASH_LEN);
    h->parent_held_len = m->parent_len;
    h->parent_valid = true;
    return STM_OK;
}

static stm_status emit_extent_locked(stm_send_handle *h,
                                        const send_extent_meta *m,
                                        uint8_t *out, size_t out_cap,
                                        size_t *out_len)
{
    /* P7-CAS-10: HOT extents carry meta + plaintext; COLD extents
     * carry ONLY meta + content_hash (no plaintext — the chunk's
     * bytes are already on the receiver via a prior CHUNK record).
     * The flags field's STM_SEND_FLAG_COLD bit signals the body
     * shape. */
    bool is_cold = (m->kind == STM_EXTENT_KIND_COLD);
    size_t body_len_total;
    if (is_cold) {
        body_len_total = STM_SEND_COLD_EXTENT_BODY_LEN;
    } else {
        body_len_total = (size_t)STM_SEND_EXTENT_META_LEN + m->len;
    }
    size_t need = STM_SEND_RECORD_HDR_LEN + body_len_total;
    if (out_cap < need) return STM_ERANGE;

    /* Custom record header: type=EXTENT, flags=COLD if applicable. */
    put_le32(out + 0, STM_SEND_REC_EXTENT);
    put_le32(out + 4, is_cold ? STM_SEND_FLAG_COLD : 0u);
    put_le64(out + 8, (uint64_t)body_len_total);

    uint8_t *body = out + STM_SEND_RECORD_HDR_LEN;
    put_le64(body + 0,  m->ino);
    put_le64(body + 8,  m->off);
    put_le64(body + 16, m->len);
    put_le64(body + 24, m->gen);

    if (is_cold) {
        /* COLD body suffix: 32-byte content_hash. No plaintext —
         * the chunk's bytes were emitted out-of-band via an earlier
         * CHUNK record. */
        memcpy(body + STM_SEND_EXTENT_META_LEN, m->content_hash,
                  STM_EXTENT_HASH_LEN);
    } else {
        /* HOT path: decrypt the extent's plaintext directly into
         * the output buffer (extent ciphertext on bdev → plaintext). */
        stm_status ds = read_decrypt_extent_plaintext(
                h, m, body + STM_SEND_EXTENT_META_LEN);
        if (ds != STM_OK) return ds;
    }

    stm_blake3_update(h->hasher, out, need);
    *out_len = need;
    return STM_OK;
}

/* P7-CAS-10: emit one STM_SEND_REC_CHUNK record. Body = 32-byte
 * BLAKE3-256 content_hash + plaintext. The plaintext comes from
 * decrypting the chunk on disk via the source extent's cas_paddrs
 * (read_decrypt_cold_chunk), or for a piece from its parent's. */
static stm_status emit_chunk_locked(stm_send_handle *h,
                                       const send_extent_meta *m,
                                       uint8_t *out, size_t out_cap,
                                       size_t *out_len)
{
    if (m->kind != STM_EXTENT_KIND_COLD) return STM_ECORRUPT;
    if (m->len == 0u || m->len > STM_SEND_CHUNK_PLAIN_MAX) return STM_ECORRUPT;

    size_t body_len = (size_t)STM_SEND_CHUNK_HASH_LEN + m->len;
    size_t need = STM_SEND_RECORD_HDR_LEN + body_len;
    if (out_cap < need) return STM_ERANGE;

    /* CHUNK records carry no flag bits at v2 (the hash + plaintext
     * shape is fully determined by the type=CHUNK). */
    put_le32(out + 0, STM_SEND_REC_CHUNK);
    put_le32(out + 4, 0u);
    put_le64(out + 8, (uint64_t)body_len);

    uint8_t *body = out + STM_SEND_RECORD_HDR_LEN;
    /* Hash prefix. */
    memcpy(body, m->content_hash, STM_SEND_CHUNK_HASH_LEN);
    /* Plaintext suffix: decrypt the chunk via the captured cas_paddrs
     * + cas_gen + pool metadata key + stm_ad_cas; a piece's is its
     * slice of the parent's. */
    if (m->parent_len != 0u) {
        if (m->piece_off > m->parent_len ||
            m->len > m->parent_len - m->piece_off)
            return STM_ECORRUPT;
        stm_status ps = send_parent_plain(h, m);
        if (ps != STM_OK) return ps;
        memcpy(body + STM_SEND_CHUNK_HASH_LEN,
               h->parent_plain + m->piece_off, (size_t)m->len);
    } else {
        stm_status ds = read_decrypt_cold_chunk(
                h, m->content_hash, m->cas_paddrs, m->cas_n_replicas,
                m->cas_gen, m->len, body + STM_SEND_CHUNK_HASH_LEN);
        if (ds != STM_OK) return ds;
    }

    stm_blake3_update(h->hasher, out, need);
    *out_len = need;
    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* END record emission.                                                */
/* ------------------------------------------------------------------ */

static stm_status emit_end_locked(stm_send_handle *h,
                                     uint8_t *out, size_t out_cap)
{
    const size_t need = STM_SEND_RECORD_HDR_LEN + STM_SEND_END_BODY_LEN;
    if (out_cap < need) return STM_ERANGE;

    write_record_hdr(out, STM_SEND_REC_END, STM_SEND_END_BODY_LEN);

    /* Compute final csum BEFORE writing it (it covers all prior
     * records, NOT the END body itself). */
    uint8_t *body = out + STM_SEND_RECORD_HDR_LEN;
    stm_blake3_final(h->hasher, body, STM_SEND_END_BODY_LEN);

    /* The END's framing IS in the csum's input domain conceptually,
     * but here we deliberately exclude END's body from the csum's
     * inputs — receiver's csum check is "compare END.body to recv-
     * computed BLAKE3(prior records)". */
    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* Public dispatch.                                                    */
/* ------------------------------------------------------------------ */

stm_status stm_send_next(stm_send_handle *h,
                            void *out_buf, size_t out_cap,
                            size_t *out_len,
                            size_t *out_len_needed)
{
    if (!h || !out_buf || !out_len || !out_len_needed) return STM_EINVAL;
    *out_len = 0;
    *out_len_needed = 0;

    /* P7-CAS-10 cursor:
     *   0                                            → HEADER
     *   1..n_chunk_plan                              → CHUNK(chunk_plan[c-1])
     *   n_chunk_plan+1..n_chunk_plan+n_extents       → EXTENT(c-n_chunk_plan-1)
     *   n_chunk_plan+n_extents+1                     → END
     *   ≥ n_chunk_plan+n_extents+2                   → STM_ENOENT */
    if (send_revoked(h)) return STM_ELOCKED;
    size_t end_cursor = h->n_chunk_plan + h->n_extents + 1u;
    if (h->cursor > end_cursor) return STM_ENOENT;

    uint8_t *p = out_buf;
    if (h->cursor == 0) {
        size_t need = STM_SEND_RECORD_HDR_LEN + STM_SEND_HEADER_BODY_LEN;
        if (out_cap < need) { *out_len_needed = need; return STM_ERANGE; }
        stm_status hs = emit_header_locked(h, p, out_cap);
        if (hs != STM_OK) return hs;
        *out_len = need;
        h->cursor = 1;
        return STM_OK;
    }

    if (h->cursor <= h->n_chunk_plan) {
        size_t ext_idx = h->chunk_plan[h->cursor - 1];
        const send_extent_meta *m = &h->extents[ext_idx];
        size_t need = STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN + m->len;
        if (out_cap < need) { *out_len_needed = need; return STM_ERANGE; }
        size_t emitted = 0;
        stm_status es = emit_chunk_locked(h, m, p, out_cap, &emitted);
        if (es != STM_OK) return es;
        *out_len = emitted;
        h->cursor++;
        return STM_OK;
    }

    if (h->cursor <= h->n_chunk_plan + h->n_extents) {
        send_parent_release(h);
        size_t ext_idx = h->cursor - 1u - h->n_chunk_plan;
        const send_extent_meta *m = &h->extents[ext_idx];
        size_t need;
        if (m->kind == STM_EXTENT_KIND_COLD) {
            need = STM_SEND_RECORD_HDR_LEN + STM_SEND_COLD_EXTENT_BODY_LEN;
        } else {
            need = STM_SEND_RECORD_HDR_LEN + STM_SEND_EXTENT_META_LEN + m->len;
        }
        if (out_cap < need) { *out_len_needed = need; return STM_ERANGE; }
        size_t emitted = 0;
        stm_status es = emit_extent_locked(h, m, p, out_cap, &emitted);
        if (es != STM_OK) return es;
        *out_len = emitted;
        h->cursor++;
        return STM_OK;
    }

    /* cursor == end_cursor: emit END. */
    size_t need = STM_SEND_RECORD_HDR_LEN + STM_SEND_END_BODY_LEN;
    if (out_cap < need) { *out_len_needed = need; return STM_ERANGE; }
    stm_status es = emit_end_locked(h, p, out_cap);
    if (es != STM_OK) return es;
    *out_len = need;
    h->cursor++;
    return STM_OK;
}

void stm_send_close(stm_send_handle *h)
{
    send_handle_free(h);
}
