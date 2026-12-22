/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Stratum v2 — inode index implementation
 * (9.7-impl-1c-ii: per-dataset metadata-tree engines).
 *
 * Spec: specs/inode.tla.
 *
 * 9.7-impl-1c-ii — the inode cutover. The module no longer owns its own
 * btree_engine. Each dataset's inode records live in that dataset's
 * per-dataset engine (the substrate from 9.7-impl-1c-i), resolved via
 * an attached borrowed `stm_dataset_index *`. Every public op resolves
 * the dataset's engine on entry, atomically with the inode index's own
 * lock, and routes its lookup / scan / insert through that engine.
 *
 * Keys (9 bytes): `stm_metakey_compose(STM_METAKEY_KIND_INODE, &ino_le, 8)`.
 * The previous 16-byte `(le64 dataset_id || le64 ino)` form is retired —
 * the dataset id is now woven into the engine's AEAD additional-data via
 * `tree_id = dataset_id`, so a cross-dataset substitution attack fails
 * decrypt rather than relying on the key prefix.
 *
 * Values (256 bytes): the full `struct stm_inode_value`. FREED state is
 * encoded inline via `STM_INO_FLAG_FREED` in si_flags. A free upserts
 * the record FREED; stm_inode_retire deletes a FREED record below the
 * dataset's highest record, retiring the ino for good, so the next_ino
 * a mount derives from the highest record stays past every retired ino;
 * AllocReused re-issues a FREED record with a bumped gen (vote 186,
 * inode.tla EnableRetireModel; OPEN-BUGS (bw)).
 *
 * inode.tla's allocator state machine — alloc / free / link / unlink /
 * materialize, the (ino, si_gen) tuple-uniqueness invariant — is
 * UNCHANGED; only the storage under it swapped from the pool-global
 * engine to a per-dataset engine.
 *
 * Concurrency: a single mutex (idx->lock) guards dsstate AND every
 * engine call — the btree_engine is single-threaded (one handle, one
 * thread at a time), and idx->lock IS that serialization. The engine
 * handle is BORROWED from the dataset index per call; lifetime is safe
 * because the fs.c layer holds fs->global SH/EX across every inode op,
 * and `stm_dataset_destroy` takes fs->global EX (so a slot's engine
 * cannot be closed mid-op). The _concurrent lookups are the exception:
 * they take no fs->global and resolve the engine inside the caller's
 * EBR pin, which outlives a retire. The per-inode lock pool (handle_buckets[])
 * is independent of the persistence layer and untouched by the cutover.
 */
#include <stratum/inode.h>
#include <stratum/inode_testing.h>
#include <stratum/dataset.h>
#include <stratum/btree_engine.h>
#include <stratum/ebr.h>            /* 9.8-LF-3: stm_inode_lookup_concurrent */
#include <stratum/metakey.h>
#include <stratum/types.h>
#include <stratum/rwlock.h>

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Lock helpers — match the snapshot.c / extent_index.c convention:    */
/* abort on lock-misuse rather than mask a silent race.                */
/* ------------------------------------------------------------------ */

static inline void must_lock(pthread_mutex_t *m) {
    int rc = pthread_mutex_lock(m);
    if (rc != 0) abort();
}
static inline void must_unlock(pthread_mutex_t *m) {
    int rc = pthread_mutex_unlock(m);
    if (rc != 0) abort();
}

/* ------------------------------------------------------------------ */
/* Internal types.                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t dataset_id;
    uint64_t next_ino;       /* high-water mark; alloc returns this then bumps */
    /* 9.7-impl-1c-ii: lazy next_ino seeding. The dsstate slot is
     * "seeded" once we've scanned the dataset's per-dataset engine
     * INODE subspace to raise next_ino past max(ino)+1 across every
     * record (FREED records included). Pre-seed, the slot's next_ino
     * is the in-RAM water mark from any alloc_locked path that ran
     * since attach without seeding. The seed runs the first time an
     * alloc-shaped op (or stm_inode_next_ino) is reached for the
     * dataset. */
    bool      seeded;
    /* Count of FREED inode records in this dataset's engine subspace.
     * Seeded by the same one-time scan as next_ino (in_seed_cb), then
     * maintained: ++ on free / cascade-unlink, -- on AllocReused. Gates
     * the O(N) AllocReused scan (in_find_freed) so a fresh-create storm
     * with no recyclable inos skips it entirely -- the create path is
     * O(1) instead of O(N) per alloc. A stale count is safe: it can only
     * skip a possible reuse (-> AllocFresh, always valid per inode.tla),
     * never mis-allocate. The seed re-derives it on (re)mount. The
     * snapshot-rollback engine-root swap (stm_fs_rollback_snapshot ->
     * stm_dataset_index_set_engine_root) invalidates the seed via
     * stm_inode_dsstate_invalidate (9.8-BE chunk 9b — the Area-S F1 /
     * "inode twin of Area-D F2" closure), so the next alloc-shaped op
     * re-derives this + freed_scan_lo from the rolled-back tree;
     * next_ino stays a high-water mark across the re-seed: the rollback
     * lifts it past every ino the discarded tree held
     * (stm_inode_dsstate_raise_floors, seeded or not) and the re-seed
     * keeps the max (in_seed_dsstate_locked), so AllocFresh never
     * re-issues an ino the discarded tree handed out. */
    uint64_t  freed_count;
    /* Lower bound, in the engine's key order (in_key_order: inos are
     * keyed little-endian), on every FREED record (invariant: no FREED
     * record sorts before freed_scan_lo). The AllocReused scan starts here
     * instead of ino 0, so consuming freed inos in key order does not
     * re-walk the consumed prefix. Always >= 1 and <= every freed ino, so
     * the scan is STRICTLY never broader than the old from-0 scan.
     * Amortized-O(1) for the sequential / storm reuse patterns (the common
     * case); the worst case -- an adversarial free-high-while-cursor-low
     * interleave -- is bounded by, and never worse than, the pre-fix from-0
     * O(N) scan. Maintained: set to `ino` on a free that sorts before it
     * (or is the only FREED record); advanced to the ino the scan consumed.
     * Only meaningful when freed_count > 0 (else the scan is gated off). */
    uint64_t  freed_scan_lo;
    /* What a snapshot rollback leaves behind for the rest of the mount
     * (stm_inode_dsstate_raise_floors): one past every si_gen and
     * si_cvers the discarded tree held or a retire deleted this mount
     * (retired_gen_floor, retired_cvers_floor), and next_ino past every
     * ino it held. A reuse stamps a gen of at least gen_floor and every cvers
     * stamp is at least cvers_floor, so no (ino, si_gen) a 9P fid may
     * still hold and no (ino, si_cvers) a Larder entry may still hold is
     * issued again (inode.tla Rollback).
     * Both holders die with the 9P session, which a remount ends, so RAM
     * is enough. 0 until a rollback; monotone; the re-seed keeps them. */
    uint64_t  gen_floor;
    uint64_t  cvers_floor;
    /* Vote 186: one past the largest si_gen and si_cvers stm_inode_retire
     * deleted this mount (0: none). The rollback's scan cannot see a
     * deleted record, and a retired ino the rolled-back tree still holds
     * would otherwise be stamped again with a value a holder of the
     * retired incarnation has; raise_floors folds these in. Monotone;
     * the re-seed keeps them; RAM, like the floors. */
    uint64_t  retired_gen_floor;
    uint64_t  retired_cvers_floor;
    /* Vote 186: the highest ino a record exists for (0: none), and that
     * record's ino when it is FREED (the anchor; 0: none). A free at or
     * above max_rec makes the record the anchor; stm_inode_retire deletes
     * a FREED record only below it. A record exists at max_rec whenever
     * it is nonzero: only a fresh alloc raises it, to the record it just
     * wrote, and a retire never deletes the record there -- so the highest
     * record, and the next_ino a mount derives from it, never fall below
     * a retired ino. Seeded with the highest record's ino. */
    uint64_t  max_rec;
    uint64_t  anchor_ino;
    /* Vote 189: records in the subspace, FREED included; seeded by the
     * scan, ++ on a fresh alloc, -- on a retire. Less freed_count it is
     * the live inodes the FREED reserve is sized from (stm_inode_retire). */
    uint64_t  rec_count;
    /* Vote 190: where stm_inode_freed_surplus looks next, in key order:
     * the FREED record it last offered, which the next look passes over
     * so one that cannot go (busy, or something still keyed to it) does
     * not stop the others (0: start at freed_scan_lo). */
    uint64_t  surplus_lo;
    /* T0.28: orphans nobody holds, for the sweep (stm_inode_left_next;
     * specs/left_list.tla). `left`: what a scan met; `left_more`: records
     * past left_lo, in key order, may hold others, for the scan that goes
     * on once `left` is empty. `back`: those added one by one, in that order:
     * idx->left_tick as the last free with a commit that failed was begun (0:
     * none was tried), the epoch if it was for want of room, and the sweep
     * that put it back without one. `left_lost`: some had to make room there,
     * the oldest `tick` among them lost_tick; only a scan from the start meets
     * them again. An entry is a hint: the free looks at the record and its
     * holds. */
    uint64_t  left[STM_INODE_LEFT_MAX];
    uint32_t  left_n;
    bool      left_more;
    uint64_t  left_lo;
    struct { uint64_t ino, tick, epoch, put; } back[STM_INODE_LEFT_MAX];
    uint32_t  back_n;
    bool      left_lost;
    uint64_t  lost_tick;
} stm_inode_dsstate;

/* P9.5-PARALLEL-3 impl-1: per-inode lock slot. Refcounted; lives in a
 * fixed-bucket hash chain owned by stm_inode_index. The slot's `mu`
 * is the per-inode mutex that stm_inode_pin / stm_inode_unpin lock /
 * unlock; the slot itself is heap-allocated and stable for the
 * lifetime of any non-zero refcount, so the handle pointer remains
 * valid across realloc of unrelated index state.
 *
 * Spec composition: realizes the `inode_lock_holder[i] = w` action of
 * compound_ops_per_inode.tla. Independent of the inode store — the
 * 9.7-impl-1c-ii cutover does not touch it. */
struct stm_inode_handle {
    uint64_t                  dataset_id;
    uint64_t                  ino;
    uint32_t                  refcount;     /* under idx->lock */
    /* T0.28: who holds the inode (inode.h), under idx->lock; together they
     * own one refcount while there is a hold. `opens` is the open fids
     * bound to this ino, of whichever incarnation: a rollback or the
     * dataset's destruction can take the record away and give the ino to
     * another inode, which these then hold too, and every close still
     * finds the open it ends. An anonymous inode's creator holds the
     * incarnation it made and no other: after a rollback no close would
     * come for the one that is there now. */
    uint32_t                  opens;
    bool                      anon_hold;    /* its creator's */
    uint64_t                  anon_gen;
    /* RC-2: the per-inode lock is a rwlock so the extent READ path can
     * hold it SHARED (stm_inode_pin_shared) while mutators keep the
     * EXCLUSIVE side (stm_inode_pin) — same-inode readers proceed in
     * parallel with each other and exclude same-inode write/truncate/
     * punch mid-read (RC-I2, docs/rc-design.md). unpin is mode-blind
     * (stm_rwlock_unlock releases either side). */
    stm_rwlock                rw;           /* the per-inode lock */
    struct stm_inode_handle  *next;         /* hash-chain link, under idx->lock */
};

#define STM_INODE_HANDLE_BUCKETS  256u

struct stm_inode_index {
    pthread_mutex_t     lock;

    /* Per-dataset next_ino high-water marks. Small (not file-count-
     * scaling); kept in RAM, lazily seeded per dataset from a one-time
     * engine_scan_range over the dataset's INODE subspace. */
    stm_inode_dsstate  *dsstate;
    size_t              n_datasets;
    size_t              cap_datasets;

    /* P9.5-PARALLEL-3 impl-1: per-inode lock-slot pool. Hash chains keyed
     * by mix(dataset_id, ino) % STM_INODE_HANDLE_BUCKETS. Each bucket
     * head is a linked list of stm_inode_handle. The chain head pointer
     * AND each handle's refcount live under idx->lock; the handle's
     * `mu` is independent of idx->lock. */
    struct stm_inode_handle *handle_buckets[STM_INODE_HANDLE_BUCKETS];

    /* 9.7-impl-1c-ii: borrowed dataset index. Set once by
     * stm_inode_index_attach_dataset_index; alive for the inode index's
     * lifetime. NULL pre-attach — every op refuses with STM_EINVAL. */
    stm_dataset_index  *ds_idx;

    /* The cap on each dataset's FREED reserve, STM_INODE_FREED_RESERVE; a
     * test hook may change it. Under lock. */
    uint64_t            freed_reserve;

    /* Some dataset's list of left orphans is not empty. Written under
     * lock, read without. */
    atomic_bool         left_any;
    atomic_uint_least64_t left_freed;   /* what sweeps freed or found freed,
                                         * and each step of a free in steps */
    /* Under lock: sweeps begun, orphans they took, and the sweeps that have
     * one in hand. */
    uint64_t            left_tick, left_takes;
    stm_inode_left_sweep *hands;
};

static inline pthread_mutex_t *idx_lock(const stm_inode_index *idx) {
    return (pthread_mutex_t *)&idx->lock;
}

/* The clone origin `ds`'s records may carry, asked only when one carries
 * another id (in_validate_value); 0 when none answers. */
static uint64_t in_origin_ds(const stm_inode_index *idx, uint64_t ds) {
    uint64_t o = 0;
    if (!idx->ds_idx || stm_dataset_index_origin_dataset(idx->ds_idx, ds, &o) != STM_OK)
        return 0;
    return o;
}

/* ------------------------------------------------------------------ */
/* dsstate helpers (caller holds idx->lock).                           */
/* ------------------------------------------------------------------ */

static stm_inode_dsstate *find_dsstate(stm_inode_index *idx,
                                            uint64_t dataset_id) {
    for (size_t i = 0; i < idx->n_datasets; i++) {
        if (idx->dsstate[i].dataset_id == dataset_id) return &idx->dsstate[i];
    }
    return NULL;
}

/* The per-inode slots (below). */
static bool handle_used(const struct stm_inode_handle *h);
static bool handle_holds(const struct stm_inode_handle *h, uint64_t gen);
static struct stm_inode_handle *
handle_find_locked(const stm_inode_index *idx, uint64_t dataset_id,
                   uint64_t ino);
static struct stm_inode_handle *
handle_get_or_alloc_locked(stm_inode_index *idx, uint64_t dataset_id,
                           uint64_t ino);
static void handle_release_locked(stm_inode_index *idx,
                                  struct stm_inode_handle *h);
static stm_status handle_open_locked(stm_inode_index *idx,
                                     struct stm_inode_handle *h);
static void in_anon_release_locked(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t ino);

/* Return the dsstate slot for `dataset_id`, allocating a fresh entry
 * with next_ino=1 + seeded=false if absent. Returns NULL only on
 * STM_ENOMEM. */
static stm_inode_dsstate *get_or_create_dsstate(stm_inode_index *idx,
                                                     uint64_t dataset_id) {
    stm_inode_dsstate *s = find_dsstate(idx, dataset_id);
    if (s) return s;

    if (idx->n_datasets == idx->cap_datasets) {
        if (idx->cap_datasets > (SIZE_MAX / sizeof *idx->dsstate) / 2u)
            return NULL;
        size_t new_cap = idx->cap_datasets ? idx->cap_datasets * 2u : 4u;
        stm_inode_dsstate *new_arr =
                realloc(idx->dsstate, new_cap * sizeof *new_arr);
        if (!new_arr) return NULL;
        idx->dsstate     = new_arr;
        idx->cap_datasets = new_cap;
    }
    s = &idx->dsstate[idx->n_datasets++];
    s->dataset_id    = dataset_id;
    s->next_ino      = 1u;        /* ino 0 reserved as "invalid" sentinel */
    s->seeded        = false;
    s->freed_count   = 0u;
    s->freed_scan_lo = 1u;        /* lowest valid ino */
    s->gen_floor     = 0u;
    s->cvers_floor   = 0u;
    s->retired_gen_floor   = 0u;
    s->retired_cvers_floor = 0u;
    s->max_rec       = 0u;
    s->anchor_ino    = 0u;
    s->rec_count     = 0u;
    s->surplus_lo    = 0u;
    s->left_n        = 0u;
    s->left_more     = false;
    s->left_lo       = 0u;
    s->back_n        = 0u;
    s->left_lost     = false;
    s->lost_tick     = 0u;
    return s;
}

static bool in_left_some(const stm_inode_dsstate *s) {
    return s->left_n != 0u || s->left_more || s->back_n != 0u || s->left_lost;
}

/* Recompute left_any from every dataset's list. Caller holds idx->lock. */
static void in_left_note(stm_inode_index *idx) {
    bool any = false;
    for (size_t i = 0; i < idx->n_datasets && !any; i++)
        any = in_left_some(&idx->dsstate[i]);
    atomic_store_explicit(&idx->left_any, any, memory_order_release);
}

static bool in_left_backed(const stm_inode_dsstate *s, uint64_t ino) {
    for (uint32_t i = 0; i < s->back_n; i++)
        if (s->back[i].ino == ino) return true;
    return false;
}

static void in_left_back_del(stm_inode_dsstate *s, uint32_t i) {
    s->back_n--;
    memmove(&s->back[i], &s->back[i + 1u],
            (s->back_n - i) * sizeof s->back[0]);
}

/* List `ino` for a later sweep: a free of it with a commit, begun at `tick`,
 * failed, in `epoch`; `put`, the sweep that put it back without one. Listed
 * already, the later of the two is what counts. With no room the one longest
 * there makes some, so that many which cannot go take turns with one that
 * can. Caller holds idx->lock. */
static void in_left_add_locked(stm_inode_index *idx, stm_inode_dsstate *s,
                               uint64_t ino, uint64_t tick, uint64_t epoch,
                               uint64_t put) {
    bool there = false;
    for (uint32_t i = 0; i < s->left_n && !there; i++)
        there = s->left[i] == ino;
    for (uint32_t i = 0; i < s->back_n && !there; i++) {
        if (s->back[i].ino != ino) continue;
        there = s->back[i].tick >= tick;
        if (!there) in_left_back_del(s, i);
        break;
    }
    if (!there) {
        if (s->back_n == STM_INODE_LEFT_MAX) {
            if (!s->left_lost || s->back[0].tick < s->lost_tick)
                s->lost_tick = s->back[0].tick;
            s->left_lost = true;
            in_left_back_del(s, 0u);
        }
        s->back[s->back_n].ino   = ino;
        s->back[s->back_n].tick  = tick;
        s->back[s->back_n].epoch = epoch;
        s->back[s->back_n].put   = put;
        s->back_n++;
    }
    atomic_store_explicit(&idx->left_any, true, memory_order_release);
}

/* The first added that sweep `sw` is to try: none that a free with a commit,
 * begun since the sweep did, failed on, nor one it put back; one that is not full tries
 * none that failed in its epoch either, for only a commit makes room, and
 * each try reads all the orphan's records. back_n: none. */
static uint32_t in_left_back_find(const stm_inode_dsstate *s,
                                  const stm_inode_left_sweep *sw) {
    uint32_t i = 0;
    while (i < s->back_n &&
           (s->back[i].tick >= sw->tick || s->back[i].put == sw->tick ||
            (!sw->full && sw->epoch != 0u && s->back[i].epoch == sw->epoch)))
        i++;
    return i;
}

/* An orphan of the dataset that another sweep has in hand and `sw` is to try,
 * each taking once; 0: none. One put back and taken again meanwhile is another
 * taking: nobody may have tried it with a commit. */
static uint64_t in_left_others(const stm_inode_index *idx, uint64_t ds,
                               stm_inode_left_sweep *sw) {
    const stm_inode_left_sweep *best = NULL;
    for (const stm_inode_left_sweep *h = idx->hands; h; h = h->next)
        if (h->ds == ds && h->take > sw->met && h->from < sw->tick &&
            (!best || h->take < best->take))
            best = h;
    if (!best) return 0u;
    sw->met = best->take;
    return best->ino;
}

/* The generation after `cur`, past every one a rollback threw away: a fid of
 * that inode may still name it. */
static uint64_t in_gen_next(const stm_inode_dsstate *s, uint64_t cur)
{
    const uint64_t next = cur + 1u;
    return s && next < s->gen_floor ? s->gen_floor : next;
}

/* The content-version a stamp after `cur` takes: one more, and never
 * below the dataset's rollback floor. The cast keeps the u32 wrap. */
static uint32_t in_cvers_next(const stm_inode_dsstate *s, uint32_t cur)
{
    uint64_t want = (uint64_t)cur + 1u;
    if (s && want < s->cvers_floor) want = s->cvers_floor;
    return (uint32_t)want;
}

/* ------------------------------------------------------------------ */
/* On-disk key/value encoding.                                         */
/*                                                                      */
/* Key: 9 bytes — STM_METAKEY_KIND_INODE tag byte || le64 ino.          */
/* Value: 256 bytes (struct stm_inode_value).                          */
/*                                                                      */
/* The dataset id is woven into the engine's AEAD additional-data via   */
/* tree_id = dataset_id at engine create / open time (the substrate     */
/* from 9.7-impl-1c-i). Cross-dataset substitution defense lives in the */
/* engine layer, not the key prefix.                                    */
/*                                                                      */
/* R71 P1-1 doctrine: stm_metakey_compose tags + stm_metakey_parse      */
/* decoder-side tag check are symmetric. A buggy writer / future        */
/* format-skew would surface as STM_ECORRUPT on the decoder side.       */
/* ------------------------------------------------------------------ */

#define IN_KEY_LEN  9u   /* 1 tag byte + 8 ino body */
#define IN_VAL_LEN  STM_INODE_SIZE_BYTES

static stm_status in_encode_key(uint64_t ino, uint8_t out[IN_KEY_LEN]) {
    le64 ino_le = stm_store_le64(ino);
    size_t out_len = 0;
    return stm_metakey_compose(STM_METAKEY_KIND_INODE,
                                (const uint8_t *)&ino_le, 8,
                                out, IN_KEY_LEN, &out_len);
}

static stm_status in_decode_key(const void *in, size_t in_len,
                                    uint64_t *out_ino) {
    stm_metakey_kind kind;
    const uint8_t *body = NULL;
    size_t body_len = 0;
    stm_status rc = stm_metakey_parse(in, in_len, &kind, &body, &body_len);
    if (rc != STM_OK) return rc;
    if (kind != STM_METAKEY_KIND_INODE) return STM_ECORRUPT;
    if (body_len != 8) return STM_ECORRUPT;
    le64 ino_le;
    memcpy(&ino_le, body, 8);
    *out_ino = stm_load_le64(ino_le);
    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* Engine glue.                                                         */
/* ------------------------------------------------------------------ */

/*
 * Full structural validation of a 256-byte on-disk inode value against
 * the (dataset_id, ino) key it was stored under. Run on EVERY value
 * read back from the engine (in_engine_get) and on every value the
 * seed scan walks — a corrupt record is refused before any caller
 * trusts it. Carries the R69/R70/R71/R77/R85 decoder-side guards
 * verbatim.
 *
 * The AEAD tag + Merkle chain on the enclosing engine node already
 * defend against offline tamper; this is the SEMANTIC layer on top —
 * it catches a record a buggy writer (or a future format skew) stored
 * inconsistently. The R77 P1-1 si_data_len bound is load-bearing for
 * memory safety: fs.c memcpy's si_data_len bytes out of the 100-byte
 * inline/symlink union slot, so an over-long value would OOB-read.
 */
static stm_status in_validate_value(struct stm_inode_value *v,
                                    uint64_t expected_ds,
                                    uint64_t origin_ds,
                                    uint64_t expected_ino) {
    /* Identity must match the key. A clone's tree holds its origin's
     * records until it rewrites them: `origin_ds` (0 for no clone) is
     * the one other id a record may carry, and the copy is restamped so
     * that a caller setting it back writes the clone's own. */
    if (stm_load_le64(v->si_ino) != expected_ino) return STM_ECORRUPT;
    uint64_t rec_ds = stm_load_le64(v->si_dataset_id);
    if (rec_ds != expected_ds) {
        if (origin_ds == 0 || rec_ds != origin_ds) return STM_ECORRUPT;
        v->si_dataset_id = stm_store_le64(expected_ds);
    }

    /* data_kind must be one of the four known variants. */
    switch (v->si_data_kind) {
        case STM_DATA_EXTENT:
        case STM_DATA_INLINE:
        case STM_DATA_SYMLINK:
        case STM_DATA_DEVICE:
            break;
        default:
            return STM_ECORRUPT;
    }

    /* R77 P1-1: bound si_data_len by STM_INODE_INLINE_MAX for INLINE
     * and SYMLINK kinds — the union slot is exactly that many bytes.
     *
     * R172 P1-2 defense-in-depth: ALSO bound si_size by
     * STM_INODE_INLINE_MAX for INLINE/SYMLINK. A coherent record
     * MUST have size ≤ data_len ≤ INLINE_MAX; if a torn read produces
     * (kind=INLINE, data_len ≤ 100, size > 100) — theoretically
     * reachable via the LF-3 P0-1 leaf-value UAF window when freed-
     * buffer bytes mix a current INLINE lifetime's small data_len with
     * a prior EXTENT lifetime's large si_size — validate-reject it as
     * STM_ECORRUPT so the wait-free caller's SH-fallback fires. On the
     * serial path this also catches durable on-disk corruption of an
     * inconsistent INLINE record. */
    if (v->si_data_kind == STM_DATA_INLINE ||
        v->si_data_kind == STM_DATA_SYMLINK) {
        if (v->si_data_len > STM_INODE_INLINE_MAX) return STM_ECORRUPT;
        if (stm_load_le64(v->si_size) > (uint64_t)STM_INODE_INLINE_MAX)
            return STM_ECORRUPT;
    }

    /* R70 P3-3 + P8-POSIX-7a-anon: the FREED / ORPHAN / nlink
     * invariants. FREED <=> nlink=0; ALLOCATED non-orphan => nlink>=1;
     * ORPHAN => nlink=0; ORPHAN => ALLOCATED. */
    uint32_t flags = stm_load_le32(v->si_flags);
    uint32_t nlink = stm_load_le32(v->si_nlink);
    bool is_freed  = (flags & STM_INO_FLAG_FREED) != 0;
    bool is_orphan = (flags & STM_INO_FLAG_ORPHAN) != 0;
    if (is_freed && nlink != 0) return STM_ECORRUPT;
    if (!is_freed && nlink == 0 && !is_orphan) return STM_ECORRUPT;
    if (is_orphan && nlink != 0) return STM_ECORRUPT;
    if (is_orphan && is_freed) return STM_ECORRUPT;
    return STM_OK;
}

/* Build an alloc-fresh inode value (regular: nlink=1, flags=0; anon:
 * nlink=0, flags=STM_INO_FLAG_ORPHAN). All other fields zero — caller
 * stamps timestamps on the next set; data_kind = INLINE, len 0. */
static void in_init_value(struct stm_inode_value *v,
                          uint64_t ds, uint64_t ino, uint64_t gen,
                          uint32_t mode, uint32_t uid, uint32_t gid,
                          uint32_t nlink, uint32_t flags) {
    memset(v, 0, sizeof *v);
    v->si_ino        = stm_store_le64(ino);
    v->si_dataset_id = stm_store_le64(ds);
    v->si_gen        = stm_store_le64(gen);
    v->si_mode       = stm_store_le32(mode);
    v->si_uid        = stm_store_le32(uid);
    v->si_gid        = stm_store_le32(gid);
    v->si_nlink      = stm_store_le32(nlink);
    v->si_flags      = stm_store_le32(flags);
    v->si_data_kind  = STM_DATA_INLINE;
    v->si_data_len   = 0;
}

/*
 * Resolve the dataset's per-dataset engine handle. Caller holds idx->lock.
 *
 * Returns STM_OK with *out_eng set on success. Common failures:
 *   - STM_EINVAL: ds_idx unbound (attach not called).
 *   - STM_ENOENT: dataset not PRESENT (destroyed or never created).
 *   - Engine create / open errors propagated verbatim.
 */
static stm_status in_get_engine_locked(stm_inode_index *idx,
                                       uint64_t dataset_id,
                                       stm_btree_engine **out_eng) {
    *out_eng = NULL;
    if (idx->ds_idx == NULL) return STM_EINVAL;
    return stm_dataset_index_get_engine(idx->ds_idx, dataset_id, out_eng);
}

/*
 * engine_lookup + validate. Caller holds idx->lock. On STM_OK:
 * *out_found is set; if true, *out holds the validated 256-byte value
 * (FREED or not — the caller applies the FREED filter). A device /
 * engine / corruption error propagates verbatim.
 *
 * Reads through stm_btree_engine_lookup_or_lock: wait-free first, so it
 * does not hold serial_mu (which the mini-consolidation trylocks; a
 * serial_mu-holding read on every validation would suppress consolidation
 * under CF-2's worker pool), and under serial_mu only when seals outlast
 * the wait-free budget, so it never answers STM_EBUSY (OPEN-BUGS (dz)). The
 * engine came from the index's lock, so the caller's fs lock keeps it
 * across the unpinned gap between the two. The value is copied out under
 * each pin. CONTRACT: the caller must NOT already hold an EBR pin
 * (stm_ebr_enter is non-reentrant) -- every caller (the serial reads +
 * the write setters) reaches it from an unpinned context; the wait-free
 * read ops use the independent stm_inode_lookup_concurrent, never this
 * funnel.
 */
static stm_status in_engine_get(stm_inode_index *idx,
                                uint64_t ds, uint64_t ino,
                                struct stm_inode_value *out,
                                bool *out_found) {
    *out_found = false;
    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(idx, ds, &eng);
    if (es != STM_OK) return es;

    uint8_t key[IN_KEY_LEN];
    stm_status ks = in_encode_key(ino, key);
    if (ks != STM_OK) return ks;

    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    bool found = false;
    void *vbuf = NULL;
    size_t vlen = 0;
    stm_status ls = stm_btree_engine_lookup_or_lock(eng, ebr, key, IN_KEY_LEN,
                                                    &found, &vbuf, &vlen);
    if (ls != STM_OK) return ls;
    if (!found) return STM_OK;                  /* *out_found stays false */
    /* An inode value is always exactly 256 bytes — a short / NULL / over
     * read-back is structural corruption. */
    if (vlen != IN_VAL_LEN || !vbuf) {
        free(vbuf);
        return STM_ECORRUPT;
    }
    struct stm_inode_value v;
    memcpy(&v, vbuf, IN_VAL_LEN);
    free(vbuf);
    uint64_t origin = stm_load_le64(v.si_dataset_id) != ds ? in_origin_ds(idx, ds) : 0;
    stm_status vs = in_validate_value(&v, ds, origin, ino);
    if (vs != STM_OK) return vs;
    *out = v;
    *out_found = true;
    return STM_OK;
}

/* Encode + engine_insert (upsert). Caller holds idx->lock. The engine's
 * insert is failure-atomic — a failed put never loses the prior value
 * at this key.
 *
 * 9.8-BE-fs-port (chunk 10): CAS-prepends a delta (the serial in-place
 * upsert is the R171 P0-1 UAF), through stm_btree_engine_insert_or_lock:
 * a seal another subsystem's writer holds on the shared per-dataset
 * engine is waited out under serial_mu once the wait-free budget is
 * spent, so the write never answers STM_EBUSY (OPEN-BUGS (dz)). Same
 * non-reentrant caller contract as in_engine_get. */
static stm_status in_engine_put(stm_inode_index *idx,
                                uint64_t ds, uint64_t ino,
                                const struct stm_inode_value *v) {
    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(idx, ds, &eng);
    if (es != STM_OK) return es;

    uint8_t key[IN_KEY_LEN];
    stm_status ks = in_encode_key(ino, key);
    if (ks != STM_OK) return ks;

    uint8_t val[IN_VAL_LEN];
    memcpy(val, v, IN_VAL_LEN);

    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    return stm_btree_engine_insert_or_lock(eng, ebr, key, IN_KEY_LEN, val,
                                           IN_VAL_LEN);
}

/* Engine delete of the record at (ds, ino). Caller holds idx->lock. */
static stm_status in_engine_del(stm_inode_index *idx, uint64_t ds,
                                uint64_t ino) {
    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(idx, ds, &eng);
    if (es != STM_OK) return es;

    uint8_t key[IN_KEY_LEN];
    stm_status ks = in_encode_key(ino, key);
    if (ks != STM_OK) return ks;

    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    return stm_btree_engine_delete_or_lock(eng, ebr, key, IN_KEY_LEN);
}

/* An ino's place in the engine's bytewise key order: the key holds it
 * little-endian, so the order is that of its byte-reversed value. */
static uint64_t in_key_order(uint64_t ino) {
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) {
        r = (r << 8) | (ino & 0xffu);
        ino >>= 8;
    }
    return r;
}

/*
 * AllocReused FREED-ino scan (inode.tla AllocReused). scan_range over
 * [tag||0 .. tag||UINT64_MAX] (the full INODE subspace, since the per-
 * dataset engine's keys are tag-prefixed but not dataset-prefixed) and
 * early-stops at the first FREED record whose prior gen is not
 * UINT64_MAX (a UINT64_MAX-gen slot would wrap on the +1 bump, silently
 * violating the (ino, gen) tuple-uniqueness invariant — R70 P3-1).
 * "First" is bytewise-key order, which is sufficient: any FREED slot is
 * an equally valid reuse target.
 */
typedef struct {
    uint64_t   ds;
    bool       found;
    uint64_t   ino;
    uint64_t   prior_gen;
    uint32_t   prior_cvers;   /* L1/Larder: freed record's content-version */
    uint64_t   origin_ds;     /* in_validate_value's */
    stm_status err;
    /* stm_inode_freed_surplus: any FREED record below `below` but the two
     * skipped, reusable or not. */
    bool       surplus;
    uint64_t   below;
    uint64_t   skip_a, skip_b;
} in_freed_ctx;

static int in_freed_cb(const void *k, size_t klen,
                       const void *v, size_t vlen, void *ctx_) {
    in_freed_ctx *c = ctx_;
    uint64_t ino = 0;
    if (in_decode_key(k, klen, &ino) != STM_OK) {
        c->err = STM_ECORRUPT;
        return 1;
    }
    if (vlen != IN_VAL_LEN) {
        c->err = STM_ECORRUPT;
        return 1;
    }
    struct stm_inode_value val;
    memcpy(&val, v, IN_VAL_LEN);
    /* in_validate_value pins the dataset_id stored in the record's
     * si_dataset_id matches the engine's dataset (defense-in-depth — the
     * AEAD AD already binds them). */
    if (in_validate_value(&val, c->ds, c->origin_ds, ino) != STM_OK) {
        c->err = STM_ECORRUPT;
        return 1;
    }
    uint32_t flags = stm_load_le32(val.si_flags);
    if (!(flags & STM_INO_FLAG_FREED)) return 0;         /* ALLOCATED — skip */
    if (c->surplus) {
        if (ino >= c->below || ino == c->skip_a || ino == c->skip_b)
            return 0;
        c->found = true;
        c->ino   = ino;
        return 1;
    }
    uint64_t prior_gen = stm_load_le64(val.si_gen);
    if (prior_gen == UINT64_MAX) return 0;               /* would wrap — skip */
    if (ino > STM_INODE_INO_MAX) return 0;               /* past qid.path — skip */
    c->found      = true;
    c->ino        = ino;
    c->prior_gen  = prior_gen;
    c->prior_cvers = stm_load_le32(val.si_cvers);        /* carry cvers fwd */
    return 1;                                            /* first FREED wins */
}

/* Caller holds idx->lock. Scans the INODE subspace from `lo_ino` upward for
 * the first FREED record `c`'s mode takes (a reuse's, or with c->surplus
 * stm_inode_freed_surplus's); the dsstate freed_scan_lo cursor bounds the
 * start so a reuse burst does not re-walk consumed inos.
 *
 * CF-2c: wait-free first (a FREED scan on the alloc path must not suppress
 * the mini-consolidation under the pool; cf-2-design.md section 6a); a
 * cross-subsystem writer's seals that outlast the wait-free budget are
 * waited out under serial_mu (stm_btree_engine_scan_range_or_lock, which
 * delivers each record once). */
static stm_status in_scan_freed(stm_inode_index *idx, uint64_t ds,
                                uint64_t lo_ino, in_freed_ctx *c) {
    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(idx, ds, &eng);
    if (es != STM_OK) return es;

    uint8_t lo[IN_KEY_LEN], hi[IN_KEY_LEN];
    stm_status k1 = in_encode_key(lo_ino, lo);
    if (k1 != STM_OK) return k1;
    stm_status k2 = in_encode_key(UINT64_MAX, hi);
    if (k2 != STM_OK) return k2;

    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    c->ds          = ds;
    c->found       = false;
    c->ino         = 0;
    c->prior_gen   = 0;
    c->prior_cvers = 0;
    c->origin_ds   = in_origin_ds(idx, ds);
    c->err         = STM_OK;
    stm_status ss = stm_btree_engine_scan_range_or_lock(eng, ebr,
                                                        lo, IN_KEY_LEN,
                                                        hi, IN_KEY_LEN,
                                                        in_freed_cb, c);
    if (ss != STM_OK) return ss;
    return c->err;
}

static stm_status in_find_freed(stm_inode_index *idx, uint64_t ds,
                                uint64_t lo_ino,
                                bool *out_found, uint64_t *out_ino,
                                uint64_t *out_prior_gen,
                                uint32_t *out_prior_cvers) {
    *out_found       = false;
    *out_ino         = 0;
    *out_prior_gen   = 0;
    *out_prior_cvers = 0;
    in_freed_ctx c = {0};
    stm_status ss = in_scan_freed(idx, ds, lo_ino, &c);
    if (ss != STM_OK) return ss;
    *out_found       = c.found;
    *out_ino         = c.ino;
    *out_prior_gen   = c.prior_gen;
    *out_prior_cvers = c.prior_cvers;
    return STM_OK;
}

/*
 * Seed-scan callback for lazy next_ino reconstruction. Walks every
 * record in the dataset's engine INODE subspace and raises a single
 * counter past max(ino) + 1.
 */
typedef struct {
    uint64_t   ds;
    uint64_t   max_ino_plus_one;   /* next_ino candidate */
    uint64_t   freed_count;        /* FREED records seen during the seed scan */
    uint64_t   records;            /* every record seen */
    uint64_t   min_freed;          /* first FREED ino in key order (UINT64_MAX if none) */
    uint64_t   max_rec;            /* highest ino with a record (0 if none) */
    bool       max_rec_freed;      /* ... and that record is FREED */
    bool       any;                /* at least one record */
    uint64_t   max_gen;            /* largest si_gen of any record */
    uint32_t   max_cvers;          /* largest si_cvers of any record */
    uint64_t   origin_ds;          /* in_validate_value's */
    uint64_t   left[STM_INODE_LEFT_MAX];    /* the first orphans met */
    uint32_t   left_n;
    bool       left_more;          /* ... and there were others */
    stm_status err;
} in_seed_ctx;

static int in_seed_cb(const void *k, size_t klen,
                       const void *v, size_t vlen, void *ctx_) {
    in_seed_ctx *c = ctx_;
    uint64_t ino = 0;
    stm_status ks = in_decode_key(k, klen, &ino);
    if (ks != STM_OK) { c->err = ks; return 1; }
    if (ino == 0 || ino == UINT64_MAX) {
        c->err = STM_ECORRUPT;
        return 1;
    }
    if (vlen != IN_VAL_LEN) { c->err = STM_ECORRUPT; return 1; }
    struct stm_inode_value val;
    memcpy(&val, v, IN_VAL_LEN);
    stm_status vs = in_validate_value(&val, c->ds, c->origin_ds, ino);
    if (vs != STM_OK) { c->err = vs; return 1; }
    if (ino + 1u > c->max_ino_plus_one) c->max_ino_plus_one = ino + 1u;
    c->records++;
    bool is_freed = (stm_load_le32(val.si_flags) & STM_INO_FLAG_FREED) != 0;
    if (is_freed) {
        c->freed_count++;
        if (in_key_order(ino) < in_key_order(c->min_freed)) c->min_freed = ino;
    }
    if (stm_load_le32(val.si_flags) & STM_INO_FLAG_ORPHAN) {
        if (c->left_n < STM_INODE_LEFT_MAX) c->left[c->left_n++] = ino;
        else c->left_more = true;
    }
    if (ino > c->max_rec) {
        c->max_rec = ino;
        c->max_rec_freed = is_freed;
    }
    uint64_t g  = stm_load_le64(val.si_gen);
    uint32_t cv = stm_load_le32(val.si_cvers);
    if (!c->any || g > c->max_gen)    c->max_gen   = g;
    if (!c->any || cv > c->max_cvers) c->max_cvers = cv;
    c->any = true;
    return 0;
}

/*
 * Seed a dsstate slot's next_ino from the dataset's per-dataset engine.
 * Caller holds idx->lock and verified !s->seeded. After return, on
 * STM_OK, s->seeded is TRUE and s->next_ino == max(stored ino) + 1
 * (or unchanged from its in-RAM default if the engine has no records).
 *
 * CF-2c: wait-free first, as in_scan_freed — the full-subspace seed walk is
 * the LONGEST inode-side scan, exactly the walk that must not hold
 * serial_mu under the pool. The dsstate fields are written only after a
 * clean walk, so a failed one leaves s untouched (still !seeded — the
 * next alloc re-seeds). */
static stm_status in_scan_dsstate_locked(stm_inode_index *idx,
                                         const stm_inode_dsstate *s,
                                         in_seed_ctx *out);

static stm_status in_seed_dsstate_locked(stm_inode_index *idx,
                                         stm_inode_dsstate *s) {
    in_seed_ctx c;
    stm_status ss = in_scan_dsstate_locked(idx, s, &c);
    if (ss != STM_OK) return ss;
    s->next_ino      = c.max_ino_plus_one;
    s->freed_count   = c.freed_count;
    s->rec_count     = c.records;
    s->freed_scan_lo = (c.freed_count > 0u) ? c.min_freed : 1u;
    s->max_rec       = c.max_rec;
    s->anchor_ino    = c.max_rec_freed ? c.max_rec : 0u;
    s->surplus_lo    = 0u;
    memcpy(s->left, c.left, sizeof s->left);
    s->left_n        = c.left_n;
    s->left_more     = c.left_more;
    s->left_lo       = c.left_n != 0u ? c.left[c.left_n - 1u] : 0u;
    s->back_n        = 0u;              /* the scan met them too */
    s->left_lost     = false;
    s->seeded        = true;
    in_left_note(idx);
    return STM_OK;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static stm_inode_left_scan_hook left_scan_hook;
static void *left_scan_hook_arg;
#endif

/* The scan for a dataset whose `left` ran out before its orphans did:
 * from left_lo, in key order, until it is full again. */
typedef struct {
    stm_inode_dsstate *s;
    uint64_t   origin_ds;
    uint64_t   past;               /* listed last time, passed over */
    bool       full;
    stm_status err;
} in_left_ctx;

static int in_left_cb(const void *k, size_t klen,
                      const void *v, size_t vlen, void *ctx_) {
    in_left_ctx *c = ctx_;
    uint64_t ino = 0;
    c->err = in_decode_key(k, klen, &ino);
    if (c->err != STM_OK) return 1;
    if (vlen != IN_VAL_LEN) { c->err = STM_ECORRUPT; return 1; }
    struct stm_inode_value val;
    memcpy(&val, v, IN_VAL_LEN);
    c->err = in_validate_value(&val, c->s->dataset_id, c->origin_ds, ino);
    if (c->err != STM_OK) return 1;
    if (!(stm_load_le32(val.si_flags) & STM_INO_FLAG_ORPHAN) ||
        ino == c->past || in_left_backed(c->s, ino))
        return 0;
    if (c->s->left_n == STM_INODE_LEFT_MAX) { c->full = true; return 1; }
    c->s->left[c->s->left_n++] = ino;
    c->s->left_lo = ino;
    return 0;
}

static stm_status in_left_refill_locked(stm_inode_index *idx,
                                        stm_inode_dsstate *s) {
    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(idx, s->dataset_id, &eng);
    if (es != STM_OK) return es;
    uint8_t lo[IN_KEY_LEN], hi[IN_KEY_LEN];
    stm_status ks = in_encode_key(s->left_lo, lo);
    if (ks == STM_OK) ks = in_encode_key(UINT64_MAX, hi);
    if (ks != STM_OK) return ks;
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    in_left_ctx c = { .s = s, .origin_ds = in_origin_ds(idx, s->dataset_id),
                      .past = s->left_lo, .full = false, .err = STM_OK };
    stm_status ss = stm_btree_engine_scan_range_or_lock(eng, ebr,
                                                        lo, IN_KEY_LEN,
                                                        hi, IN_KEY_LEN,
                                                        in_left_cb, &c);
    if (ss == STM_OK) ss = c.err;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (left_scan_hook) {
        stm_status hs = left_scan_hook(s->dataset_id, left_scan_hook_arg);
        if (hs != STM_OK) {
            s->left_n = 0u;
            ss = hs;
        }
    }
#endif
    /* A scan that failed is given up: every create and delete would pay
     * for it. */
    s->left_more = ss == STM_OK && c.full;
    return ss;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static stm_inode_seed_hook seed_hook;
static void *seed_hook_arg;

void stm_inode_set_freed_reserve_for_test(stm_inode_index *idx,
                                          uint64_t reserve) {
    must_lock(idx_lock(idx));
    idx->freed_reserve = reserve;
    must_unlock(idx_lock(idx));
}

size_t stm_inode_dsstate_count_for_test(stm_inode_index *idx) {
    must_lock(idx_lock(idx));
    size_t n = idx->n_datasets;
    must_unlock(idx_lock(idx));
    return n;
}

stm_status stm_inode_set_next_ino_for_test(stm_inode_index *idx,
                                           uint64_t dataset_id,
                                           uint64_t next_ino) {
    must_lock(idx_lock(idx));
    stm_inode_dsstate *s = get_or_create_dsstate(idx, dataset_id);
    stm_status rc = s ? STM_OK : STM_ENOMEM;
    if (rc == STM_OK && !s->seeded) rc = in_seed_dsstate_locked(idx, s);
    if (rc == STM_OK && next_ino < s->next_ino) rc = STM_EINVAL;
    if (rc == STM_OK) s->next_ino = next_ino;
    must_unlock(idx_lock(idx));
    return rc;
}

stm_status stm_inode_install_freed_for_test(stm_inode_index *idx,
                                            uint64_t dataset_id,
                                            uint64_t ino, uint64_t gen) {
    struct stm_inode_value v;
    in_init_value(&v, dataset_id, ino, gen, 0100644u, 0u, 0u, 0u,
                  (uint32_t)STM_INO_FLAG_FREED);
    must_lock(idx_lock(idx));
    stm_status rc = in_engine_put(idx, dataset_id, ino, &v);
    must_unlock(idx_lock(idx));
    if (rc == STM_OK) stm_inode_dsstate_invalidate(idx, dataset_id);
    return rc;
}

void stm_inode_set_seed_hook_for_test(stm_inode_seed_hook fn, void *arg) {
    seed_hook = fn;
    seed_hook_arg = arg;
}

void stm_inode_set_left_scan_hook_for_test(stm_inode_left_scan_hook fn,
                                           void *arg) {
    left_scan_hook = fn;
    left_scan_hook_arg = arg;
}
#endif

/* One clean pass over the dataset's INODE subspace into *out (the seed's
 * scan; the rollback floors read the same pass). Caller holds idx->lock,
 * and fs->global, which keeps the borrowed engine from being retired. */
static stm_status in_scan_dsstate_locked(stm_inode_index *idx,
                                         const stm_inode_dsstate *s,
                                         in_seed_ctx *out) {
    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(idx, s->dataset_id, &eng);
    if (es != STM_OK) return es;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (seed_hook) seed_hook(s->dataset_id, eng, seed_hook_arg);
#endif

    uint8_t lo[IN_KEY_LEN], hi[IN_KEY_LEN];
    stm_status k1 = in_encode_key(0u, lo);
    if (k1 != STM_OK) return k1;
    stm_status k2 = in_encode_key(UINT64_MAX, hi);
    if (k2 != STM_OK) return k2;

    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    const uint64_t origin = in_origin_ds(idx, s->dataset_id);
    in_seed_ctx c = { .ds = s->dataset_id,
                      .max_ino_plus_one = s->next_ino,
                      .freed_count = 0u, .records = 0u,
                      .min_freed = UINT64_MAX,
                      .max_rec = 0u, .max_rec_freed = false,
                      .any = false, .max_gen = 0u, .max_cvers = 0u,
                      .origin_ds = origin, .err = STM_OK };
    stm_status ss = stm_btree_engine_scan_range_or_lock(eng, ebr,
                                                        lo, IN_KEY_LEN,
                                                        hi, IN_KEY_LEN,
                                                        in_seed_cb, &c);
    if (ss != STM_OK) return ss;
    if (c.err != STM_OK) return c.err;
    *out = c;
    return STM_OK;
}

/* count_for_ds: scan_range over a dataset, count non-FREED records. */
typedef struct {
    size_t     count;
    stm_status err;
} in_count_ctx;

static int in_count_cb(const void *k, size_t klen,
                       const void *v, size_t vlen, void *ctx_) {
    (void)k; (void)klen;
    in_count_ctx *c = ctx_;
    if (vlen != IN_VAL_LEN) {
        c->err = STM_ECORRUPT;
        return 1;
    }
    struct stm_inode_value val;
    memcpy(&val, v, IN_VAL_LEN);
    if (!(stm_load_le32(val.si_flags) & STM_INO_FLAG_FREED)) c->count++;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Public API — lifecycle.                                             */
/* ------------------------------------------------------------------ */

stm_inode_index *stm_inode_index_create(void) {
    stm_inode_index *idx = calloc(1, sizeof *idx);
    if (!idx) return NULL;

    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) {
        free(idx);
        return NULL;
    }
    /* ERRORCHECK: surface lock-misuse as abort, not silent UB.
     * R69 P3-6: settype's failure is treated as init failure. */
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK) != 0) {
        pthread_mutexattr_destroy(&attr);
        free(idx);
        return NULL;
    }
    int rc = pthread_mutex_init(idx_lock(idx), &attr);
    pthread_mutexattr_destroy(&attr);
    if (rc != 0) {
        free(idx);
        return NULL;
    }
    idx->freed_reserve = STM_INODE_FREED_RESERVE;
    return idx;
}

void stm_inode_index_close(stm_inode_index *idx) {
    if (!idx) return;
    /* P9.5-PARALLEL-3 impl-1: drain any leftover handle slots. In a well-
     * formed shutdown every pin has a matching unpin so the buckets are
     * empty; the drain is defense-in-depth against leaks. We destroy
     * each slot's mutex unconditionally — at this point no other thread
     * can hold it (close is the last call). */
    for (size_t b = 0; b < STM_INODE_HANDLE_BUCKETS; b++) {
        struct stm_inode_handle *h = idx->handle_buckets[b];
        while (h) {
            struct stm_inode_handle *next = h->next;
            stm_rwlock_destroy(&h->rw);
            free(h);
            h = next;
        }
    }
    pthread_mutex_destroy(idx_lock(idx));
    /* 9.7-impl-1c-ii: the engine isn't ours to close — the per-dataset
     * engines live on the borrowed ds_idx and are closed by
     * stm_dataset_index_close at its lifecycle end. We just drop the
     * borrowed pointer + the in-RAM dsstate. */
    free(idx->dsstate);
    free(idx);
}

stm_status stm_inode_index_attach_dataset_index(stm_inode_index *idx,
                                                stm_dataset_index *ds_idx) {
    if (!idx || !ds_idx) return STM_EINVAL;
    must_lock(idx_lock(idx));
    if (idx->ds_idx != NULL) {
        /* Re-attach refused — borrow lifetime is fixed at attach. */
        must_unlock(idx_lock(idx));
        return STM_EINVAL;
    }
    idx->ds_idx = ds_idx;
    must_unlock(idx_lock(idx));
    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* Public API — alloc / free / lookup / set / count / next_ino.        */
/* ------------------------------------------------------------------ */

/* Shared body of stm_inode_alloc (anon=false) + stm_inode_alloc_anon
 * (anon=true). Models inode.tla's AllocReused -> AllocFresh fallback;
 * the anon variant is the AllocAnon action (nlink=0 + ORPHAN). */
static stm_status in_alloc_common(stm_inode_index *idx, uint64_t dataset_id,
                                  uint32_t mode, uint32_t uid, uint32_t gid,
                                  bool anon, uint64_t *out_ino) {
    if (!idx || !out_ino) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;
    if (mode == 0) return STM_EINVAL;

    *out_ino = 0;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) {
        must_unlock(idx_lock(idx));
        return STM_EINVAL;
    }

    stm_inode_dsstate *s = get_or_create_dsstate(idx, dataset_id);
    if (!s) {
        must_unlock(idx_lock(idx));
        return STM_ENOMEM;
    }

    /* Lazy seed: raise next_ino past every existing record on first
     * alloc-shaped op for this dataset. */
    if (!s->seeded) {
        stm_status ss = in_seed_dsstate_locked(idx, s);
        if (ss != STM_OK) {
            must_unlock(idx_lock(idx));
            return ss;
        }
    }

    /* AllocReused path (preferred): reuse a FREED ino with si_gen += 1.
     * The bump preserves the (ino, gen) tuple-uniqueness invariant.
     * Gated on freed_count: with no recyclable inos the O(N) keyspace
     * scan is skipped, so a fresh-create storm is O(1) per alloc. When
     * freed_count == 0 the scan would find nothing anyway, so the gate
     * is behavior-identical (just faster). */
    bool     freed = false;
    uint64_t freed_ino = 0, freed_prior_gen = 0;
    uint32_t freed_prior_cvers = 0;   /* L1/Larder: reuse seeds cvers=prior+1 */
    bool     by_scan = false;
    if (s->anchor_ino != 0u) {
        /* Vote 186: the anchor is the one FREED record frees still make;
         * a point lookup, not the scan. */
        struct stm_inode_value av;
        bool af = false;
        stm_status as = in_engine_get(idx, dataset_id, s->anchor_ino,
                                      &av, &af);
        if (as != STM_OK) {
            must_unlock(idx_lock(idx));
            return as;
        }
        if (af && (stm_load_le32(av.si_flags) & STM_INO_FLAG_FREED) &&
            stm_load_le64(av.si_gen) != UINT64_MAX &&
            s->anchor_ino <= STM_INODE_INO_MAX) {
            freed             = true;
            freed_ino         = s->anchor_ino;
            freed_prior_gen   = stm_load_le64(av.si_gen);
            freed_prior_cvers = stm_load_le32(av.si_cvers);
        } else {
            s->anchor_ino = 0u;
        }
    }
    if (!freed && s->freed_count > 0u) {
        stm_status fs = in_find_freed(idx, dataset_id, s->freed_scan_lo,
                                      &freed, &freed_ino, &freed_prior_gen,
                                      &freed_prior_cvers);
        if (fs != STM_OK) {
            must_unlock(idx_lock(idx));
            return fs;
        }
        by_scan = freed;
    }

    uint32_t nlink = anon ? 0u : 1u;
    uint32_t flags = anon ? (uint32_t)STM_INO_FLAG_ORPHAN : 0u;
    struct stm_inode_value v;
    uint64_t chosen;
    struct stm_inode_handle *hold = NULL;

    if (freed) {
        chosen = freed_ino;
        in_init_value(&v, dataset_id, chosen, in_gen_next(s, freed_prior_gen),
                      mode, uid, gid, nlink, flags);
        /* L1/Larder: carry the content-version forward MONOTONICALLY so a
         * reused ino never re-issues a (qid.path, qid.version) pair a guest
         * may still have cached from the prior incarnation. in_init_value's
         * memset seeded cvers=0 (correct for AllocFresh); reuse bumps. */
        v.si_cvers = stm_store_le32(in_cvers_next(s, freed_prior_cvers));
    } else {
        /* AllocFresh path: ino = next_ino[ds], never past what 9P's
         * qid.path can carry (inode.h STM_INODE_INO_MAX). */
        if (s->next_ino > STM_INODE_INO_MAX) {
            must_unlock(idx_lock(idx));
            return STM_ENOSPC;
        }
        chosen = s->next_ino;
        in_init_value(&v, dataset_id, chosen, /*gen=*/0u,
                      mode, uid, gid, nlink, flags);
    }

    /* The creator holds an anonymous inode from the start: an orphan
     * nobody holds is the sweep's. */
    if (anon) {
        hold = handle_get_or_alloc_locked(idx, dataset_id, chosen);
        if (!hold) {
            must_unlock(idx_lock(idx));
            return STM_ENOMEM;
        }
    }
    stm_status ps = in_engine_put(idx, dataset_id, chosen, &v);
    if (ps != STM_OK) {
        /* Engine insert is failure-atomic: on the AllocReused path the
         * FREED record is untouched; on the AllocFresh path no key was
         * inserted and next_ino is not bumped. */
        if (hold) handle_release_locked(idx, hold);
        must_unlock(idx_lock(idx));
        return ps;
    }
    if (hold) {
        if (handle_used(hold)) handle_release_locked(idx, hold);
        hold->anon_hold = true;
        hold->anon_gen  = stm_load_le64(v.si_gen);
    } else {
        /* An anonymous inode here that a rollback took away: its
         * creator may never end it. */
        in_anon_release_locked(idx, dataset_id, chosen);
    }
    if (!freed) {
        s->next_ino = chosen + 1u;            /* bump only on the fresh
                                               * path, only after success */
        if (chosen > s->max_rec) s->max_rec = chosen;
        s->rec_count++;
    } else {
        if (s->freed_count > 0u) s->freed_count--;  /* a FREED record was reused */
        if (by_scan) s->freed_scan_lo = chosen;     /* skip the consumed prefix */
        if (chosen == s->anchor_ino) s->anchor_ino = 0u;
    }
    *out_ino = chosen;
    must_unlock(idx_lock(idx));
    return STM_OK;
}

stm_status stm_inode_alloc(stm_inode_index *idx, uint64_t dataset_id,
                              uint32_t mode, uint32_t uid, uint32_t gid,
                              uint64_t *out_ino) {
    return in_alloc_common(idx, dataset_id, mode, uid, gid,
                           /*anon=*/false, out_ino);
}

/* P8-POSIX-7a-anon: alloc_anon — same allocation policy as
 * stm_inode_alloc but produces an orphan inode (nlink=0 +
 * STM_INO_FLAG_ORPHAN set). Models inode.tla's AllocAnon. */
stm_status stm_inode_alloc_anon(stm_inode_index *idx, uint64_t dataset_id,
                                   uint32_t mode, uint32_t uid, uint32_t gid,
                                   uint64_t *out_ino) {
    return in_alloc_common(idx, dataset_id, mode, uid, gid,
                           /*anon=*/true, out_ino);
}

/* P8-POSIX-7a-anon: materialize — flip an orphan inode to linked.
 * Models inode.tla's Materialize action. */
stm_status stm_inode_materialize(stm_inode_index *idx, uint64_t dataset_id,
                                    uint64_t ino) {
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }

    struct stm_inode_value v;
    bool found = false;
    stm_status gs = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (gs != STM_OK) { must_unlock(idx_lock(idx)); return gs; }
    if (!found || (stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED)) {
        must_unlock(idx_lock(idx));
        return STM_ENOENT;
    }

    /* Must be in orphan state: ORPHAN flag set + nlink == 0. */
    uint32_t flags = stm_load_le32(v.si_flags);
    uint32_t nlink = stm_load_le32(v.si_nlink);
    if (!(flags & STM_INO_FLAG_ORPHAN) || nlink != 0) {
        must_unlock(idx_lock(idx));
        return STM_EINVAL;
    }

    /* Flip: clear ORPHAN, set nlink=1. si_gen preserved
     * (TupleUniqueAllTime — handle stability across materialization). */
    v.si_flags = stm_store_le32(flags & ~(uint32_t)STM_INO_FLAG_ORPHAN);
    v.si_nlink = stm_store_le32(1u);
    stm_status ps = in_engine_put(idx, dataset_id, ino, &v);
    if (ps == STM_OK) in_anon_release_locked(idx, dataset_id, ino);
    must_unlock(idx_lock(idx));
    return ps;
}

/* Free the record of `ino`, whose FREED value is *v: it stays FREED, for
 * AllocReused, until stm_inode_retire deletes it (vote 186, OPEN-BUGS
 * (bw); inode.tla Free, Retire). Only the dataset's highest record
 * becomes the anchor: it can never be retired. An unseeded slot whose
 * seed fails is counted by the later seed. Caller holds idx->lock. */
static stm_status in_free_record_locked(stm_inode_index *idx, uint64_t ds,
                                        uint64_t ino,
                                        const struct stm_inode_value *v) {
    stm_inode_dsstate *s = get_or_create_dsstate(idx, ds);
    if (s && !s->seeded) (void)in_seed_dsstate_locked(idx, s);
    stm_status ps = in_engine_put(idx, ds, ino, v);
    if (ps == STM_OK) in_anon_release_locked(idx, ds, ino);
    if (ps == STM_OK && s && s->seeded) {
        if (s->freed_count == 0u ||
            in_key_order(ino) < in_key_order(s->freed_scan_lo))
            s->freed_scan_lo = ino;
        s->freed_count++;
        if (ino >= s->max_rec) {
            s->max_rec = ino;
            s->anchor_ino = ino;
        }
    }
    return ps;
}

/* Votes 189, 190: the FREED records dataset `s` keeps for reuse, sized
 * from its live inodes now because a kept record holds its space at a
 * full pool. Caller holds idx->lock; s is seeded. */
static uint64_t in_reserve_keep(const stm_inode_index *idx,
                                const stm_inode_dsstate *s) {
    uint64_t live = s->rec_count > s->freed_count
                  ? s->rec_count - s->freed_count : 0u;
    uint64_t keep = live / STM_INODE_FREED_RESERVE_DIV;
    return keep > idx->freed_reserve ? idx->freed_reserve : keep;
}

stm_status stm_inode_retire(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino) {
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }
    stm_inode_dsstate *s = get_or_create_dsstate(idx, dataset_id);
    if (!s) { must_unlock(idx_lock(idx)); return STM_ENOMEM; }
    if (!s->seeded) {
        stm_status ss = in_seed_dsstate_locked(idx, s);
        if (ss != STM_OK) { must_unlock(idx_lock(idx)); return ss; }
    }
    struct stm_inode_value v;
    bool found = false;
    stm_status gs = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (gs != STM_OK) { must_unlock(idx_lock(idx)); return gs; }
    if (!found || !(stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED)) {
        must_unlock(idx_lock(idx));
        return STM_ENOENT;
    }
    /* A record above it outlives it, so the next_ino a mount derives stays
     * past the retired ino; the highest stays, the anchor. The reserve
     * keeps numbers for reuse (inode.h). */
    if (ino >= s->max_rec || s->freed_count <= in_reserve_keep(idx, s)) {
        must_unlock(idx_lock(idx));
        return STM_OK;
    }
    stm_status d = in_engine_del(idx, dataset_id, ino);
    if (d == STM_OK) {
        if (s->freed_count > 0u) s->freed_count--;
        if (s->rec_count > 0u) s->rec_count--;
        if (s->anchor_ino == ino) s->anchor_ino = 0u;
        uint64_t g = stm_load_le64(v.si_gen);
        g = g == UINT64_MAX ? UINT64_MAX : g + 1u;
        if (g > s->retired_gen_floor) s->retired_gen_floor = g;
        uint64_t cv = (uint64_t)stm_load_le32(v.si_cvers) + 1u;
        if (cv > s->retired_cvers_floor) s->retired_cvers_floor = cv;
    }
    must_unlock(idx_lock(idx));
    return d;
}

stm_status stm_inode_freed_surplus(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t skip_ino, uint64_t *out_ino) {
    if (!idx || !out_ino) return STM_EINVAL;
    *out_ino = 0u;
    if (dataset_id == 0) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }
    stm_inode_dsstate *s = get_or_create_dsstate(idx, dataset_id);
    if (!s) { must_unlock(idx_lock(idx)); return STM_ENOMEM; }
    if (!s->seeded) {
        stm_status ss = in_seed_dsstate_locked(idx, s);
        if (ss != STM_OK) { must_unlock(idx_lock(idx)); return ss; }
    }
    /* The anchor is no candidate, so a dataset whose only FREED record it
     * is skips the scan. */
    uint64_t anchors = s->anchor_ino != 0u ? 1u : 0u;
    if (s->freed_count <= anchors ||
        s->freed_count <= in_reserve_keep(idx, s)) {
        must_unlock(idx_lock(idx));
        return STM_OK;
    }
    /* Past the last record offered, then from the start (every FREED
     * record sorts at or after freed_scan_lo). The first scan passes
     * over the one offered last, so a record that stays keyed or busy
     * cannot hold back the others; the second reaches it only when no
     * other candidate is left, and then offers it again. */
    in_freed_ctx c = { .surplus = true, .below = s->max_rec,
                       .skip_a = skip_ino, .skip_b = s->surplus_lo };
    stm_status fs = STM_OK;
    if (s->surplus_lo != 0u)
        fs = in_scan_freed(idx, dataset_id, s->surplus_lo, &c);
    if (fs == STM_OK && !c.found) {
        c.skip_b = 0u;
        fs = in_scan_freed(idx, dataset_id, s->freed_scan_lo, &c);
    }
    if (fs == STM_OK && c.found) {
        s->surplus_lo = c.ino;
        *out_ino = c.ino;
    }
    must_unlock(idx_lock(idx));
    return fs;
}

/* Whether `ino`, whose live record is *v, is an orphan its caller may end:
 * `creator`'s, whom only another's open stops, or anybody's that nobody
 * holds. Caller holds idx->lock. */
static stm_status in_orphan_may_go_locked(const stm_inode_index *idx,
                                          uint64_t ds, uint64_t ino,
                                          const struct stm_inode_value *v,
                                          const uint64_t *creator) {
    const struct stm_inode_handle *h = handle_find_locked(idx, ds, ino);
    const uint64_t gen = stm_load_le64(v->si_gen);
    return creator && *creator != gen ? STM_ENOENT
        : !(stm_load_le32(v->si_flags) & STM_INO_FLAG_ORPHAN) ? STM_EINVAL
        : h && (creator ? h->opens != 0u : handle_holds(h, gen)) ? STM_EBUSY
        : STM_OK;
}

stm_status stm_inode_orphan_doom(stm_inode_index *idx, uint64_t dataset_id,
                                 uint64_t ino, const uint64_t *creator) {
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }

    struct stm_inode_value v;
    bool found = false;
    stm_status s = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (s == STM_OK &&
        (!found || (stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED)))
        s = STM_ENOENT;
    if (s == STM_OK)
        s = in_orphan_may_go_locked(idx, dataset_id, ino, &v, creator);
    if (s == STM_OK && stm_load_le64(v.si_gen) == UINT64_MAX)
        s = STM_ECORRUPT;               /* no generation comes after it */
    if (s == STM_OK) {
        v.si_gen = stm_store_le64(in_gen_next(find_dsstate(idx, dataset_id),
                                              stm_load_le64(v.si_gen)));
        s = in_engine_put(idx, dataset_id, ino, &v);
    }
    if (s == STM_OK) in_anon_release_locked(idx, dataset_id, ino);
    must_unlock(idx_lock(idx));
    return s;
}

/* stm_inode_free, and stm_inode_free_orphan with `orphan`. */
static stm_status in_free_common(stm_inode_index *idx, uint64_t dataset_id,
                                 uint64_t ino, bool orphan,
                                 const uint64_t *creator) {
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }

    struct stm_inode_value v;
    bool found = false;
    stm_status gs = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (gs != STM_OK) { must_unlock(idx_lock(idx)); return gs; }
    uint32_t flags = stm_load_le32(v.si_flags);
    if (!found || (flags & STM_INO_FLAG_FREED)) {
        must_unlock(idx_lock(idx));
        return STM_ENOENT;
    }
    if (orphan) {
        stm_status os = in_orphan_may_go_locked(idx, dataset_id, ino, &v,
                                                creator);
        if (os != STM_OK) {
            must_unlock(idx_lock(idx));
            return os;
        }
    }

    /* Encode FREED state in si_flags so the on-disk record carries
     * the lifecycle bit. Clear nlink (a freed inode has zero links);
     * gen is preserved for the next AllocReused's bump (when the record
     * is kept: in_free_record_locked).
     *
     * R85 P0-1: ALSO clear STM_INO_FLAG_ORPHAN — the decoder enforces
     * FREED+ORPHAN as structurally inconsistent (orphans are an
     * ALLOCATED intermediate; freeing one extinguishes the orphan
     * property). Leaving both bits set would wedge the next mount's
     * scan with STM_ECORRUPT. */
    flags = (flags | (uint32_t)STM_INO_FLAG_FREED) &
            ~(uint32_t)STM_INO_FLAG_ORPHAN;
    v.si_flags = stm_store_le32(flags);
    v.si_nlink = stm_store_le32(0u);
    stm_status ps = in_free_record_locked(idx, dataset_id, ino, &v);
    must_unlock(idx_lock(idx));
    return ps;
}

stm_status stm_inode_free(stm_inode_index *idx, uint64_t dataset_id,
                             uint64_t ino) {
    return in_free_common(idx, dataset_id, ino, /*orphan=*/false, NULL);
}

stm_status stm_inode_free_orphan(stm_inode_index *idx, uint64_t dataset_id,
                                 uint64_t ino, const uint64_t *creator) {
    return in_free_common(idx, dataset_id, ino, /*orphan=*/true, creator);
}

/* P8-POSIX-3: nlink-aware Link. Models inode.tla's Link action. */
stm_status stm_inode_link(stm_inode_index *idx, uint64_t dataset_id,
                              uint64_t ino) {
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }

    struct stm_inode_value v;
    bool found = false;
    stm_status gs = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (gs != STM_OK) { must_unlock(idx_lock(idx)); return gs; }
    uint32_t flags = stm_load_le32(v.si_flags);
    if (!found || (flags & STM_INO_FLAG_FREED)) {
        must_unlock(idx_lock(idx));
        return STM_ENOENT;
    }
    /* P8-POSIX-7a-anon: orphan inodes must go through stm_inode_materialize
     * for the first link — refuse explicitly so a buggy wrapper can't
     * bump nlink past 0 while leaving the ORPHAN flag set. */
    if (flags & STM_INO_FLAG_ORPHAN) {
        must_unlock(idx_lock(idx));
        return STM_EINVAL;
    }
    uint32_t cur_nlink = stm_load_le32(v.si_nlink);
    if (cur_nlink == UINT32_MAX) {
        must_unlock(idx_lock(idx));
        return STM_EOVERFLOW;
    }
    v.si_nlink = stm_store_le32(cur_nlink + 1u);
    stm_status ps = in_engine_put(idx, dataset_id, ino, &v);
    must_unlock(idx_lock(idx));
    return ps;
}

stm_status stm_inode_unlink(stm_inode_index *idx, uint64_t dataset_id,
                                uint64_t ino, bool *out_freed) {
    stm_inode_fate fate = STM_INODE_FATE_LINKED;
    stm_status s = stm_inode_unlink_open(idx, dataset_id, ino,
                                         /*keep=*/false, &fate);
    if (out_freed) *out_freed = fate == STM_INODE_FATE_FREED;
    return s;
}

stm_status stm_inode_unlink_open(stm_inode_index *idx, uint64_t dataset_id,
                                 uint64_t ino, bool keep,
                                 stm_inode_fate *out_fate) {
    if (out_fate) *out_fate = STM_INODE_FATE_LINKED;
    if (!idx || !out_fate) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }

    struct stm_inode_value v;
    bool found = false;
    stm_status gs = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (gs != STM_OK) { must_unlock(idx_lock(idx)); return gs; }
    uint32_t flags = stm_load_le32(v.si_flags);
    if (!found || (flags & STM_INO_FLAG_FREED)) {
        must_unlock(idx_lock(idx));
        return STM_ENOENT;
    }
    /* P8-POSIX-7a-anon: orphan inodes aren't linked to any dirent —
     * caller must use stm_inode_free (via stm_fs_unlink_anon). */
    if (flags & STM_INO_FLAG_ORPHAN) {
        must_unlock(idx_lock(idx));
        return STM_EINVAL;
    }
    uint32_t cur_nlink = stm_load_le32(v.si_nlink);
    if (cur_nlink == 0u) {
        /* ALLOCATED + nlink=0 + non-orphan is the corrupt-record shape
         * inode.tla::LinkedAllocatedHasPositiveNlink pins against. */
        must_unlock(idx_lock(idx));
        return STM_ECORRUPT;
    }
    uint32_t new_nlink = cur_nlink - 1u;
    bool held = false;
    stm_inode_dsstate *s = NULL;        /* an orphan nobody holds: its list */
    if (new_nlink == 0u) {
        const struct stm_inode_handle *h = handle_find_locked(idx, dataset_id,
                                                              ino);
        held = h && handle_holds(h, stm_load_le64(v.si_gen));
        if (keep && !held) {
            s = get_or_create_dsstate(idx, dataset_id);
            if (!s) { must_unlock(idx_lock(idx)); return STM_ENOMEM; }
        }
    }
    bool cascade = new_nlink == 0u && !held && !keep;
    if (cascade) {
        /* Cascade-free per inode.tla::Unlink: atomically transition to
         * FREED + zero nlink + set FREED flag. gen preserved. R85 P3-1
         * (defense-in-depth): also clear ORPHAN — today unreachable
         * (orphan inputs refused above) but the right hygiene. */
        flags = (flags | (uint32_t)STM_INO_FLAG_FREED) &
                ~(uint32_t)STM_INO_FLAG_ORPHAN;
        v.si_flags = stm_store_le32(flags);
        v.si_nlink = stm_store_le32(0u);
    } else {
        /* inode.tla::UnlinkOpen for the last name: gen and data stay. */
        if (new_nlink == 0u)
            v.si_flags = stm_store_le32(flags | (uint32_t)STM_INO_FLAG_ORPHAN);
        v.si_nlink = stm_store_le32(new_nlink);
    }
    stm_status ps = cascade ? in_free_record_locked(idx, dataset_id, ino, &v)
                            : in_engine_put(idx, dataset_id, ino, &v);
    if (ps == STM_OK) {
        if (cascade) *out_fate = STM_INODE_FATE_FREED;
        else if (new_nlink == 0u) *out_fate = STM_INODE_FATE_ORPHANED;
        if (s) in_left_add_locked(idx, s, ino, 0u, 0u, 0u);
    }
    must_unlock(idx_lock(idx));
    return ps;
}

/* ------------------------------------------------------------------ */
/* Open inodes (inode.h; fid.tla's open model).                         */
/* ------------------------------------------------------------------ */

/* Count an open of the ALLOCATED record *v. Caller holds idx->lock. */
static stm_status in_open_locked(stm_inode_index *idx, uint64_t ds,
                                 uint64_t ino, uint64_t gen,
                                 const struct stm_inode_value *v,
                                 struct stm_inode_value *out_value) {
    if (stm_load_le64(v->si_gen) != gen) return STM_ESTALE;
    struct stm_inode_handle *h = handle_get_or_alloc_locked(idx, ds, ino);
    if (!h) return STM_ENOMEM;
    stm_status s = handle_open_locked(idx, h);
    if (s == STM_OK && out_value) *out_value = *v;
    return s;
}

stm_status stm_inode_open_ref(stm_inode_index *idx, stm_ebr_thread *ebr,
                              uint64_t dataset_id, uint64_t ino, uint64_t gen,
                              struct stm_inode_value *out_value) {
    if (!idx || !ebr || dataset_id == 0 || ino == 0) return STM_EINVAL;
    must_lock(idx_lock(idx));
    struct stm_inode_value v;
    stm_ebr_enter(ebr);
    stm_status s = stm_inode_lookup_concurrent(idx, ebr, dataset_id, ino, &v);
    stm_ebr_exit(ebr);
    if (s == STM_OK)
        s = in_open_locked(idx, dataset_id, ino, gen, &v, out_value);
    must_unlock(idx_lock(idx));
    return s;
}

stm_status stm_inode_open_ref_locked(stm_inode_index *idx,
                                     uint64_t dataset_id, uint64_t ino,
                                     uint64_t gen,
                                     struct stm_inode_value *out_value) {
    if (!idx || dataset_id == 0 || ino == 0) return STM_EINVAL;
    must_lock(idx_lock(idx));
    struct stm_inode_value v;
    bool found = false;
    stm_status s = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (s == STM_OK &&
        (!found || (stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED)))
        s = STM_ENOENT;
    if (s == STM_OK)
        s = in_open_locked(idx, dataset_id, ino, gen, &v, out_value);
    must_unlock(idx_lock(idx));
    return s;
}

bool stm_inode_open_unref(stm_inode_index *idx, stm_ebr_thread *ebr,
                          uint64_t dataset_id, uint64_t ino) {
    if (!idx || dataset_id == 0 || ino == 0) return false;
    must_lock(idx_lock(idx));
    struct stm_inode_handle *h = handle_find_locked(idx, dataset_id, ino);
    if (!h || h->opens == 0u) {
        must_unlock(idx_lock(idx));
        return false;
    }
    h->opens--;
    const bool last = h->opens == 0u, anon = h->anon_hold;
    const uint64_t anon_gen = h->anon_gen;
    if (!handle_used(h)) handle_release_locked(idx, h);
    bool orphan = last;
    if (last && ebr) {
        struct stm_inode_value v;
        stm_ebr_enter(ebr);
        stm_status s = stm_inode_lookup_concurrent(idx, ebr, dataset_id, ino,
                                                   &v);
        stm_ebr_exit(ebr);
        if (s == STM_OK)
            orphan = (stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN) != 0u &&
                     !(anon && anon_gen == stm_load_le64(v.si_gen));
        else if (s == STM_ENOENT)
            orphan = false;
    }
    must_unlock(idx_lock(idx));
    return orphan;
}

bool stm_inode_is_held(stm_inode_index *idx, uint64_t dataset_id,
                       uint64_t ino, uint64_t gen) {
    if (!idx) return false;
    must_lock(idx_lock(idx));
    const struct stm_inode_handle *h = handle_find_locked(idx, dataset_id, ino);
    bool held = h && handle_holds(h, gen);
    must_unlock(idx_lock(idx));
    return held;
}

void stm_inode_open_pinned(stm_inode_index *idx, stm_inode_handle *handle) {
    if (!idx || !handle) return;
    must_lock(idx_lock(idx));
    handle->refcount++;
    if (handle_open_locked(idx, handle) != STM_OK) abort();
    must_unlock(idx_lock(idx));
}

bool stm_inode_anon_gen(stm_inode_index *idx, uint64_t dataset_id,
                        uint64_t ino, uint64_t *out_gen) {
    if (!idx || !out_gen) return false;
    must_lock(idx_lock(idx));
    const struct stm_inode_handle *h = handle_find_locked(idx, dataset_id, ino);
    bool anon = h && h->anon_hold;
    if (anon) *out_gen = h->anon_gen;
    must_unlock(idx_lock(idx));
    return anon;
}

bool stm_inode_anon_release(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino, uint64_t gen) {
    if (!idx) return false;
    must_lock(idx_lock(idx));
    const struct stm_inode_handle *h = handle_find_locked(idx, dataset_id, ino);
    const bool its = h && h->anon_hold && h->anon_gen == gen;
    if (its) in_anon_release_locked(idx, dataset_id, ino);
    must_unlock(idx_lock(idx));
    return its;
}

bool stm_inode_left_any(const stm_inode_index *idx) {
    return idx && atomic_load_explicit(&idx->left_any, memory_order_acquire);
}

void stm_inode_left_went(stm_inode_index *idx) {
    if (idx)
        atomic_fetch_add_explicit(&idx->left_freed, 1u, memory_order_release);
}

uint64_t stm_inode_left_freed(const stm_inode_index *idx) {
    return idx ? atomic_load_explicit(&idx->left_freed, memory_order_acquire)
               : 0u;
}

stm_status stm_inode_left_next(stm_inode_index *idx, uint64_t dataset_id,
                               stm_inode_left_sweep *sw, uint64_t *out_ino) {
    if (!idx || !sw || !out_ino) return STM_EINVAL;
    *out_ino = 0u;
    if (dataset_id == 0 || sw->ino != 0u) return STM_EINVAL;
    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }
    stm_inode_dsstate *s = sw->full ? get_or_create_dsstate(idx, dataset_id)
                                    : find_dsstate(idx, dataset_id);
    if (!s) {
        must_unlock(idx_lock(idx));
        return sw->full ? STM_ENOMEM : STM_OK;
    }
    stm_status rc = sw->full && !s->seeded ? in_seed_dsstate_locked(idx, s)
                                           : STM_OK;
    if (sw->tick == 0u) sw->tick = ++idx->left_tick;
    /* What a scan meets comes before what stayed: one that cannot go does
     * not stand before the others. What the list lost is scanned for as long
     * as none has tried it since the sweep began: its own tries push others
     * off. That is once before what stayed, for those may be more than a
     * sweep tries, and then after it: a scan that comes before the rest of
     * them meets the one its last try pushed off, and pushes off the next.
     * One not full scans again only when nothing is listed, or every op
     * would pay for a scan as long as one stays. */
    while (rc == STM_OK && s->left_n == 0u) {
        if (!s->left_more) {
            if (!s->left_lost || s->lost_tick >= sw->tick ||
                (!sw->full && s->back_n != 0u) ||
                (sw->scanned && in_left_back_find(s, sw) < s->back_n))
                break;
            sw->scanned  = true;
            s->left_lost = false;
            s->left_lo   = 0u;
        }
        rc = in_left_refill_locked(idx, s);
    }
    if (rc == STM_OK) {
        const uint32_t i = in_left_back_find(s, sw);
        sw->added = false;
        sw->from  = 0u;
        sw->take  = 0u;
        if (s->left_n != 0u) {
            sw->ino = s->left[0];
            s->left_n--;
            memmove(&s->left[0], &s->left[1], s->left_n * sizeof s->left[0]);
        } else if (i < s->back_n) {
            sw->ino   = s->back[i].ino;
            sw->from  = s->back[i].tick;
            sw->added = true;
            in_left_back_del(s, i);
        }
        if (sw->ino != 0u) {
            sw->take   = ++idx->left_takes;
            sw->next   = idx->hands;
            idx->hands = sw;
        } else if (sw->full) {
            sw->ino = in_left_others(idx, dataset_id, sw);
        }
        sw->ds   = dataset_id;
        sw->at   = idx->left_tick;
        *out_ino = sw->ino;
    }
    if (!in_left_some(s)) in_left_note(idx);
    must_unlock(idx_lock(idx));
    return rc;
}

void stm_inode_left_settle(stm_inode_index *idx, stm_inode_left_sweep *sw,
                           stm_inode_left_fate fate, uint64_t epoch) {
    if (!idx || !sw || sw->ino == 0u) return;
    must_lock(idx_lock(idx));
    if (fate == STM_INODE_LEFT_GONE) {
        atomic_fetch_add_explicit(&idx->left_freed, 1u, memory_order_release);
    } else if (fate != STM_INODE_LEFT_PASSED) {
        const bool later = fate == STM_INODE_LEFT_LATER;
        stm_inode_dsstate *s = get_or_create_dsstate(idx, sw->ds);
        if (s) in_left_add_locked(idx, s, sw->ino,
                                  later ? sw->from : sw->at, epoch,
                                  later ? sw->tick : 0u);
    }
    if (sw->take != 0u) {
        stm_inode_left_sweep **p = &idx->hands;
        while (*p != sw) p = &(*p)->next;
        *p = sw->next;
    }
    sw->ino = 0u;
    must_unlock(idx_lock(idx));
}

uint64_t stm_inode_left_tick(stm_inode_index *idx) {
    if (!idx) return 0u;
    must_lock(idx_lock(idx));
    const uint64_t t = idx->left_tick;
    must_unlock(idx_lock(idx));
    return t;
}

void stm_inode_left_add(stm_inode_index *idx, uint64_t dataset_id,
                        uint64_t ino, uint64_t tick, uint64_t epoch) {
    if (!idx || dataset_id == 0 || ino == 0) return;
    must_lock(idx_lock(idx));
    stm_inode_dsstate *s = get_or_create_dsstate(idx, dataset_id);
    if (s) in_left_add_locked(idx, s, ino, tick, epoch, 0u);
    must_unlock(idx_lock(idx));
}

stm_status stm_inode_lookup(const stm_inode_index *idx,
                               uint64_t dataset_id, uint64_t ino,
                               struct stm_inode_value *out_value) {
    if (!idx || !out_value) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    stm_inode_index *midx = (stm_inode_index *)idx;
    must_lock(idx_lock(midx));
    if (midx->ds_idx == NULL) { must_unlock(idx_lock(midx)); return STM_EINVAL; }

    struct stm_inode_value v;
    bool found = false;
    stm_status gs = in_engine_get(midx, dataset_id, ino, &v, &found);
    if (gs != STM_OK) { must_unlock(idx_lock(midx)); return gs; }
    if (!found || (stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED)) {
        must_unlock(idx_lock(midx));
        return STM_ENOENT;
    }
    *out_value = v;
    must_unlock(idx_lock(midx));
    return STM_OK;
}

/*
 * 9.8-LF-3: wait-free sibling of stm_inode_lookup. Composes
 * stm_dataset_index_get_engine (which acquires the dataset_idx's own
 * brief mutex) + stm_btree_engine_lookup_concurrent (which uses the LF-2
 * atomic mvcc_root acquire-load + delta-chain walk; the caller's EBR pin
 * bounds the lifetime of every node the descent touches).
 *
 * NOT taken: this function's `idx_lock`. Pre-LF-3 lookups serialised
 * against same-index mutators (set / alloc / free) via that mutex. At
 * LF-3 the safety contract shifts to the engine's LF-2 substrate:
 *   - mvcc_root atomic load — readers see a coherent root snapshot.
 *   - EBR pin — superseded nodes outlive any reader still descending.
 * Concurrent writers' in-place mutation (the LF-2 limitation lifted at
 * 9.8-BE-prepend) is the residual race; see header docstring caveat.
 *
 * Lifetime: `ebr` MUST already be in an entered epoch (caller's
 * stm_ebr_enter). This function does NOT enter/exit on its behalf —
 * composability with multi-subsystem reads (one enter spans them all).
 */
stm_status stm_inode_lookup_concurrent(const stm_inode_index *idx,
                                          stm_ebr_thread *ebr,
                                          uint64_t dataset_id, uint64_t ino,
                                          struct stm_inode_value *out_value) {
    if (!idx || !ebr || !out_value) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    stm_inode_index *midx = (stm_inode_index *)idx;
    /* ds_idx is set ONCE at attach + never rewritten — safe to read
     * without idx_lock (the same posture inode_lookup_at_root uses). */
    if (midx->ds_idx == NULL) return STM_EINVAL;

    stm_btree_engine *eng = NULL;
    stm_status es = stm_dataset_index_get_engine_pinned(midx->ds_idx, ebr,
                                                         dataset_id, &eng);
    if (es != STM_OK) return es;

    uint8_t key[IN_KEY_LEN];
    stm_status ks = in_encode_key(ino, key);
    if (ks != STM_OK) return ks;

    bool found = false;
    void *vbuf = NULL;
    size_t vlen = 0;
    stm_status ls = stm_btree_engine_lookup_concurrent(
                          eng, ebr, key, IN_KEY_LEN,
                          &found, &vbuf, &vlen);
    if (ls != STM_OK) return ls;
    if (!found) return STM_ENOENT;
    if (vlen != IN_VAL_LEN || !vbuf) {
        free(vbuf);
        return STM_ECORRUPT;
    }

    struct stm_inode_value v;
    memcpy(&v, vbuf, IN_VAL_LEN);
    free(vbuf);

    /* Full R69/R70/R71/R77/R85 carry — same decoder gates as the
     * serial in_engine_get path. The value is a copy, so the origin may
     * be asked after a pin gap. */
    uint64_t origin = 0;
    if (stm_load_le64(v.si_dataset_id) != dataset_id &&
        stm_dataset_index_origin_dataset_pinned(midx->ds_idx, ebr, dataset_id,
                                                &origin) != STM_OK)
        origin = 0;
    stm_status vs = in_validate_value(&v, dataset_id, origin, ino);
    if (vs != STM_OK) return vs;

    if (stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED) return STM_ENOENT;
    *out_value = v;
    return STM_OK;
}

/* 9.7-impl-5: frozen-tree inode lookup via throwaway engine. Mirrors
 * stm_inode_lookup but resolves keys through
 * stm_dataset_index_lookup_engine_at against an arbitrary
 * (root_paddr, root_gen, root_csum) triple — used by the .snaps
 * surface to read inodes from a snapshot's captured root without
 * touching the live engine. */
stm_status stm_inode_lookup_at_root(const stm_inode_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       uint64_t ino,
                                       struct stm_inode_value *out_value) {
    if (!idx || !out_value) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    /* The idx->ds_idx pointer is read without taking idx's lock: it's
     * set once at attach_dataset_index time and never rewritten. The
     * downstream stm_dataset_index_lookup_engine_at copies ds_idx's
     * storage + crypt context under its lock and looks up unlocked; the
     * caller keeps the triple's nodes. */
    stm_inode_index *midx = (stm_inode_index *)idx;
    if (midx->ds_idx == NULL) return STM_EINVAL;

    uint8_t key[IN_KEY_LEN];
    stm_status ks = in_encode_key(ino, key);
    if (ks != STM_OK) return ks;

    uint8_t vbuf[IN_VAL_LEN];
    size_t vlen = 0;
    stm_status ls = stm_dataset_index_lookup_engine_at(
                          midx->ds_idx, dataset_id,
                          root_paddr, root_gen, root_csum,
                          key, IN_KEY_LEN,
                          vbuf, sizeof vbuf, &vlen);
    if (ls != STM_OK) return ls;     /* STM_ENOENT / STM_ECORRUPT / etc. */
    if (vlen != IN_VAL_LEN) return STM_ECORRUPT;

    struct stm_inode_value v;
    memcpy(&v, vbuf, IN_VAL_LEN);

    /* Full structural validation against the (dataset_id, ino) key —
     * same R69/R70/R71/R77/R85 carry the live engine_get applies. */
    uint64_t origin = stm_load_le64(v.si_dataset_id) != dataset_id
                          ? in_origin_ds(midx, dataset_id) : 0;
    stm_status vs = in_validate_value(&v, dataset_id, origin, ino);
    if (vs != STM_OK) return vs;

    /* The FREED filter matches the live stm_inode_lookup: a FREED slot
     * surfaces STM_ENOENT to callers (the snap captured an alloc-then-
     * free; the snap-view sees it as gone). */
    if (stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED) return STM_ENOENT;

    *out_value = v;
    return STM_OK;
}

stm_status stm_inode_set(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino,
                            const struct stm_inode_value *in_value) {
    if (!idx || !in_value) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }

    stm_status rc = STM_OK;

    struct stm_inode_value cur;
    bool found = false;
    stm_status gs = in_engine_get(idx, dataset_id, ino, &cur, &found);
    if (gs != STM_OK) { rc = gs; goto out; }
    if (!found || (stm_load_le32(cur.si_flags) & STM_INO_FLAG_FREED)) {
        rc = STM_ENOENT;
        goto out;
    }

    /* Identity must match the lookup key. */
    if (stm_load_le64(in_value->si_ino) != ino) { rc = STM_EINVAL; goto out; }
    if (stm_load_le64(in_value->si_dataset_id) != dataset_id) {
        rc = STM_EINVAL;
        goto out;
    }
    /* Protect the (ino, gen) tuple uniqueness invariant: callers cannot
     * rewrite gen via Set. The allocator owns gen. */
    if (stm_load_le64(in_value->si_gen) != stm_load_le64(cur.si_gen)) {
        rc = STM_EINVAL;
        goto out;
    }
    /* R69 P3-3: reject unknown si_data_kind. */
    switch (in_value->si_data_kind) {
        case STM_DATA_EXTENT:
        case STM_DATA_INLINE:
        case STM_DATA_SYMLINK:
        case STM_DATA_DEVICE:
            break;
        default:
            rc = STM_EINVAL;
            goto out;
    }
    /* R77 P1-1: bound si_data_len for INLINE / SYMLINK kinds — symmetric
     * with the decoder-side guard so a hostile or buggy caller can't
     * commit a record that would OOB-read downstream. */
    if (in_value->si_data_kind == STM_DATA_INLINE ||
        in_value->si_data_kind == STM_DATA_SYMLINK) {
        if (in_value->si_data_len > STM_INODE_INLINE_MAX) {
            rc = STM_EINVAL;
            goto out;
        }
    }
    /* The FREED bit is the allocator's internal lifecycle marker —
     * callers reach FREED via stm_inode_free, not by writing the flag.
     * P8-POSIX-7a-anon: the ORPHAN bit likewise — Set must not toggle
     * it (orphan-state transitions go through alloc_anon / materialize). */
    {
        uint32_t flags     = stm_load_le32(in_value->si_flags);
        uint32_t cur_flags = stm_load_le32(cur.si_flags);
        if (flags & STM_INO_FLAG_FREED) { rc = STM_EINVAL; goto out; }
        bool in_orphan  = (flags     & STM_INO_FLAG_ORPHAN) != 0;
        bool cur_orphan = (cur_flags & STM_INO_FLAG_ORPHAN) != 0;
        if (in_orphan != cur_orphan) { rc = STM_EINVAL; goto out; }
    }
    /* R71 P1-1: pin the FREED <=> nlink>=1 invariant on the WRITE side.
     * P8-POSIX-7a-anon: orphan inodes legitimately have nlink=0; the
     * dual invariant (ORPHAN => nlink=0) is enforced symmetrically. */
    {
        uint32_t in_flags = stm_load_le32(in_value->si_flags);
        bool in_orphan = (in_flags & STM_INO_FLAG_ORPHAN) != 0;
        uint32_t in_nlink = stm_load_le32(in_value->si_nlink);
        if (!in_orphan && in_nlink == 0) { rc = STM_EINVAL; goto out; }
        if (in_orphan && in_nlink != 0)  { rc = STM_EINVAL; goto out; }
    }
    /* R82 P2-2: pin the seal-stickiness invariant on the writer side —
     * a write that clears a previously-set seal bit is rejected. */
    {
        uint32_t in_seals  = stm_load_le32(in_value->si_flags) &
                             (uint32_t)STM_INO_FLAG_SEAL_MASK;
        uint32_t cur_seals = stm_load_le32(cur.si_flags) &
                             (uint32_t)STM_INO_FLAG_SEAL_MASK;
        if (cur_seals & ~in_seals) { rc = STM_EINVAL; goto out; }
    }

    /* R70 P3-4 + R69 P3-2: build the canonical post-write candidate
     * (caller's value with si_reserved zeroed) and skip the engine
     * write when the candidate is byte-identical to the current
     * record — avoids re-COWing a root-to-leaf path for a no-op Set. */
    {
        struct stm_inode_value candidate = *in_value;
        memset(candidate.si_reserved, 0, sizeof candidate.si_reserved);
        /* L1/Larder: the content-version is owned by this write path, not
         * the caller. Preserve cur's cvers for the no-op compare (so an
         * unchanged record stays byte-identical and is elided WITHOUT a
         * bump), then bump it by one on a real write. Monotonic per inode;
         * decoupled from si_gen (in_gen_next). */
        candidate.si_cvers = cur.si_cvers;
        if (memcmp(&candidate, &cur, sizeof candidate) == 0) {
            rc = STM_OK;
            goto out;
        }
        candidate.si_cvers = stm_store_le32(
            in_cvers_next(find_dsstate(idx, dataset_id),
                          stm_load_le32(cur.si_cvers)));
        rc = in_engine_put(idx, dataset_id, ino, &candidate);
    }

out:
    must_unlock(idx_lock(idx));
    return rc;
}

stm_status stm_inode_count_for_ds(const stm_inode_index *idx,
                                     uint64_t dataset_id,
                                     size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;

    *out_count = 0;
    stm_inode_index *midx = (stm_inode_index *)idx;
    must_lock(idx_lock(midx));
    if (midx->ds_idx == NULL) { must_unlock(idx_lock(midx)); return STM_EINVAL; }

    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(midx, dataset_id, &eng);
    if (es != STM_OK) {
        must_unlock(idx_lock(midx));
        /* STM_ENOENT (dataset not present) maps to count=0; mirrors the
         * pre-cutover behavior where a missing dsstate also reported 0.
         * Every other engine-resolve error propagates. */
        if (es == STM_ENOENT) {
            *out_count = 0;
            return STM_OK;
        }
        return es;
    }

    uint8_t lo[IN_KEY_LEN], hi[IN_KEY_LEN];
    stm_status k1 = in_encode_key(0u, lo);
    stm_status k2 = in_encode_key(UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) {
        must_unlock(idx_lock(midx));
        return k1 != STM_OK ? k1 : k2;
    }

    in_count_ctx c = { .count = 0, .err = STM_OK };
    stm_status ss = stm_btree_engine_scan_range(eng, lo, IN_KEY_LEN,
                                                hi, IN_KEY_LEN,
                                                in_count_cb, &c);
    must_unlock(idx_lock(midx));
    if (ss != STM_OK) return ss;
    if (c.err != STM_OK) return c.err;
    *out_count = c.count;
    return STM_OK;
}

stm_status stm_inode_next_ino(const stm_inode_index *idx,
                                 uint64_t dataset_id,
                                 uint64_t *out_next) {
    if (!idx || !out_next) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;

    stm_inode_index *midx = (stm_inode_index *)idx;
    must_lock(idx_lock(midx));

    /* Lazy seed, so the answer reflects the durable max(ino). A dataset
     * no op has touched since the mount gets its slot here: without one
     * the answer was 0, and a handle of a file deleted before the mount
     * read as never issued. The id comes from a client's handle, so a
     * slot whose seed fails is removed again. */
    stm_inode_dsstate *s = find_dsstate(midx, dataset_id);
    if (!s && midx->ds_idx != NULL) {
        s = get_or_create_dsstate(midx, dataset_id);
        if (!s) {
            must_unlock(idx_lock(midx));
            return STM_ENOMEM;
        }
        stm_status ss = in_seed_dsstate_locked(midx, s);
        if (ss != STM_OK) {
            /* get_or_create appended it, and the lock was held since. */
            midx->n_datasets--;
            must_unlock(idx_lock(midx));
            return ss;
        }
    } else if (s && !s->seeded && midx->ds_idx != NULL) {
        /* A slot whose dataset the seed cannot find (STM_ENOENT) answers
         * its in-RAM high-water mark, unseeded. */
        stm_status ss = in_seed_dsstate_locked(midx, s);
        if (ss != STM_OK && ss != STM_ENOENT) {
            must_unlock(idx_lock(midx));
            return ss;
        }
    }
    s = find_dsstate(midx, dataset_id);
    *out_next = s ? s->next_ino : 0u;
    must_unlock(idx_lock(midx));
    return STM_OK;
}

stm_status stm_inode_dsstate_raise_floors(stm_inode_index *idx,
                                         uint64_t dataset_id) {
    if (!idx || dataset_id == 0) return STM_EINVAL;
    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) {
        must_unlock(idx_lock(idx));
        return STM_EINVAL;
    }
    stm_inode_dsstate *s = get_or_create_dsstate(idx, dataset_id);
    if (!s) {
        must_unlock(idx_lock(idx));
        return STM_ENOMEM;
    }
    in_seed_ctx c;
    stm_status rc = in_scan_dsstate_locked(idx, s, &c);
    /* A mount that has not allocated in the dataset yet holds no seed:
     * next_ino is still 1 and the re-seed would take its high-water from
     * the rolled-back tree alone, making FRESH again (at gen 0) every ino
     * only the discarded tree held. */
    if (rc == STM_OK && c.max_ino_plus_one > s->next_ino)
        s->next_ino = c.max_ino_plus_one;
    if (rc == STM_OK && c.any) {
        uint64_t g = c.max_gen == UINT64_MAX ? UINT64_MAX : c.max_gen + 1u;
        if (g > s->gen_floor) s->gen_floor = g;
        uint64_t cv = (uint64_t)c.max_cvers + 1u;
        if (cv > s->cvers_floor) s->cvers_floor = cv;
    }
    /* The records retired this mount are not in the scan. */
    if (s->retired_gen_floor > s->gen_floor)
        s->gen_floor = s->retired_gen_floor;
    if (s->retired_cvers_floor > s->cvers_floor)
        s->cvers_floor = s->retired_cvers_floor;
    must_unlock(idx_lock(idx));
    return rc;
}

void stm_inode_dsstate_forget(stm_inode_index *idx, uint64_t dataset_id) {
    if (!idx || dataset_id == 0) return;
    must_lock(idx_lock(idx));
    stm_inode_dsstate *s = find_dsstate(idx, dataset_id);
    if (s) *s = idx->dsstate[--idx->n_datasets];
    in_left_note(idx);
    must_unlock(idx_lock(idx));
}

void stm_inode_dsstate_invalidate(stm_inode_index *idx, uint64_t dataset_id) {
    if (!idx || dataset_id == 0) return;
    must_lock(idx_lock(idx));
    stm_inode_dsstate *s = find_dsstate(idx, dataset_id);
    /* seeded=false alone: the next alloc-shaped op re-runs
     * in_seed_dsstate_locked, which recomputes freed_count /
     * freed_scan_lo exactly from the LIVE tree and takes MAX with the
     * in-RAM next_ino, which raise_floors lifted past every ino of the
     * discarded tree -- the high-water mark deliberately survives the
     * rollback, so no ino the discarded tree issued is ever FRESH again.
     * An ino the rolled-back tree holds FREED is reused, though, and the
     * floors raised before the swap keep its new gen and cvers past
     * anything the discarded tree issued. */
    if (s) s->seeded = false;
    must_unlock(idx_lock(idx));
}

/* ====================================================================== */
/* Per-inode locks (P9.5-PARALLEL-3 impl-1).                              */
/*                                                                          */
/* The hash mixes dataset_id and ino into a 256-bucket fixed-size table.   */
/* Distinct inodes within the same dataset typically have low ino values,  */
/* so we fold the high bits via a multiply-and-xor mix that spreads bits   */
/* across all 8 output bits. Collisions are handled by linear chain walk   */
/* under idx->lock. Striping is forward-noted: bucket head reads/writes   */
/* serialize on idx->lock today; a finer-grained per-bucket mutex is a    */
/* future optimization if pin contention becomes load-bearing.            */
/*                                                                          */
/* The pool is independent of the inode store — the 9.7-impl-1c-ii        */
/* cutover changes only stm_inode_pin's existence pre-check (now via       */
/* in_engine_get on the per-dataset engine resolved through ds_idx);       */
/* everything else here is verbatim.                                       */
/* ====================================================================== */

/* xxhash-style mix → 8-bit bucket index. */
static inline size_t handle_bucket(uint64_t dataset_id, uint64_t ino) {
    uint64_t h = dataset_id;
    h ^= ino + 0x9e3779b97f4a7c15ull;
    h ^= (h >> 33);
    h *= 0xff51afd7ed558ccdull;
    h ^= (h >> 33);
    h *= 0xc4ceb9fe1a85ec53ull;
    h ^= (h >> 33);
    return (size_t)(h & (uint64_t)(STM_INODE_HANDLE_BUCKETS - 1u));
}

/* Find or allocate the lock slot for (dataset_id, ino). Bumps refcount
 * on success. Caller holds idx->lock. Returns NULL on STM_ENOMEM (init
 * of the per-slot mutex failed). */
static struct stm_inode_handle *
handle_get_or_alloc_locked(stm_inode_index *idx,
                              uint64_t dataset_id, uint64_t ino) {
    size_t b = handle_bucket(dataset_id, ino);
    for (struct stm_inode_handle *h = idx->handle_buckets[b]; h; h = h->next) {
        if (h->dataset_id == dataset_id && h->ino == ino) {
            h->refcount++;
            return h;
        }
    }
    struct stm_inode_handle *h = malloc(sizeof *h);
    if (!h) return NULL;
    h->dataset_id = dataset_id;
    h->ino        = ino;
    h->refcount   = 1u;
    h->opens      = 0u;
    h->anon_hold  = false;
    h->anon_gen   = 0u;
    h->next       = idx->handle_buckets[b];

    /* RC-2 posture note: the pre-RC mutex was ERRORCHECK so a buggy
     * same-thread double-pin aborted loudly. A rwlock has no errorcheck
     * attr: a same-thread double-wrlock returns EDEADLK on macOS and
     * glibc (surfaced as STM_EBACKEND by the pin) and deadlocks on musl,
     * and hooks builds abort on any same-thread double pin (stm_rwlock);
     * either way the bug stays loud rather than silently recursive. The
     * lock prefers writers on every C library, so a stream of shared
     * readers cannot starve a truncate/write pin indefinitely. */
    if (stm_rwlock_init(&h->rw) != 0) {
        free(h);
        return NULL;
    }
    idx->handle_buckets[b] = h;
    return h;
}

/* Decrement refcount on the slot; if 0, remove from bucket chain +
 * free. Caller holds idx->lock. */
static void handle_release_locked(stm_inode_index *idx,
                                       struct stm_inode_handle *h) {
    if (h->refcount > 1u) {
        h->refcount--;
        return;
    }
    size_t b = handle_bucket(h->dataset_id, h->ino);
    struct stm_inode_handle **pp = &idx->handle_buckets[b];
    while (*pp && *pp != h) pp = &(*pp)->next;
    /* If the slot is unlinked while still referenced, that's a leak we
     * surface loudly rather than mask. Reachability is theoretical
     * (handle_get_or_alloc_locked is the only inserter). */
    if (*pp != h) abort();
    *pp = h->next;
    stm_rwlock_destroy(&h->rw);
    free(h);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
size_t stm_inode_handles_for_test(stm_inode_index *idx) {
    size_t n = 0;
    must_lock(idx_lock(idx));
    for (size_t b = 0; b < STM_INODE_HANDLE_BUCKETS; b++)
        for (const struct stm_inode_handle *h = idx->handle_buckets[b]; h;
             h = h->next)
            n++;
    must_unlock(idx_lock(idx));
    return n;
}
#endif

/* Whether a hold owns one of the slot's refcounts. */
static bool handle_used(const struct stm_inode_handle *h) {
    return h->opens != 0u || h->anon_hold;
}

/* Whether somebody holds the incarnation `gen`. */
static bool handle_holds(const struct stm_inode_handle *h, uint64_t gen) {
    return h->opens != 0u || (h->anon_hold && h->anon_gen == gen);
}

static struct stm_inode_handle *
handle_find_locked(const stm_inode_index *idx, uint64_t dataset_id,
                   uint64_t ino) {
    struct stm_inode_handle *h =
        idx->handle_buckets[handle_bucket(dataset_id, ino)];
    while (h && (h->dataset_id != dataset_id || h->ino != ino)) h = h->next;
    return h;
}

/* Turns one refcount of the caller's into an open. Caller holds
 * idx->lock. */
static stm_status handle_open_locked(stm_inode_index *idx,
                                     struct stm_inode_handle *h) {
    if (h->opens == UINT32_MAX) {
        handle_release_locked(idx, h);
        return STM_EOVERFLOW;
    }
    if (handle_used(h)) handle_release_locked(idx, h);
    h->opens++;
    return STM_OK;
}

static void in_anon_release_locked(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t ino) {
    struct stm_inode_handle *h = handle_find_locked(idx, dataset_id, ino);
    if (!h || !h->anon_hold) return;
    h->anon_hold = false;
    if (!handle_used(h)) handle_release_locked(idx, h);
}

/* Common pin body. `shared` selects the rwlock side: false = exclusive
 * (mutators — the pre-RC-2 stm_inode_pin semantics, byte-equivalent),
 * true = shared (the RC-2 extent-read side; same-inode shared pins
 * coexist, any shared pin excludes an exclusive pin and vice versa).
 * The existence pre-check + TOCTOU re-validate are identical for both
 * modes: a reader pinning a freed inode gets STM_ENOENT exactly like a
 * writer. `try_only` (exclusive only) refuses a held lock with
 * STM_EBUSY instead of waiting for it. `freed` pins a FREED record
 * instead, and refuses an allocated one (stm_inode_pin_freed_try). */
static stm_status inode_pin_mode(stm_inode_index *idx, uint64_t dataset_id,
                                    uint64_t ino, bool shared, bool try_only,
                                    bool freed,
                                    stm_inode_handle **out_handle) {
    if (!idx || !out_handle) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;

    /* Validate the record exists + is allocated BEFORE taking the
     * per-inode lock. This pre-check avoids alloc-then-fail thrash
     * for the common missing-inode case. */
    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) {
        must_unlock(idx_lock(idx));
        return STM_EINVAL;
    }
    struct stm_inode_value v;
    bool found = false;
    stm_status gs = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (gs != STM_OK) {
        must_unlock(idx_lock(idx));
        return gs;
    }
    if (!found ||
        ((stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED) != 0u) != freed) {
        must_unlock(idx_lock(idx));
        return STM_ENOENT;
    }
    struct stm_inode_handle *h = handle_get_or_alloc_locked(idx,
                                                                  dataset_id, ino);
    if (!h) {
        must_unlock(idx_lock(idx));
        return STM_ENOMEM;
    }
    must_unlock(idx_lock(idx));

    /* Acquire the per-inode lock; may block on a concurrent holder.
     * The slot remains live (refcount >= 1 thanks to our bump) for
     * the duration of this wait. */
    int lrc = shared   ? stm_rwlock_rdlock(&h->rw)
            : try_only ? stm_rwlock_trywrlock(&h->rw)
                       : stm_rwlock_wrlock(&h->rw);
    if (lrc != 0) {
        must_lock(idx_lock(idx));
        handle_release_locked(idx, h);
        must_unlock(idx_lock(idx));
        return (try_only && lrc == EBUSY) ? STM_EBUSY : STM_EBACKEND;
    }

    /* TOCTOU re-validate: between the pre-check and acquiring h->rw,
     * a holding writer may have freed the inode. Re-check under
     * both locks. */
    must_lock(idx_lock(idx));
    found = false;
    gs = in_engine_get(idx, dataset_id, ino, &v, &found);
    if (gs != STM_OK || !found ||
        ((stm_load_le32(v.si_flags) & STM_INO_FLAG_FREED) != 0u) != freed) {
        stm_status rc = (gs != STM_OK) ? gs : STM_ENOENT;
        must_unlock(idx_lock(idx));
        stm_rwlock_unlock(&h->rw);
        must_lock(idx_lock(idx));
        handle_release_locked(idx, h);
        must_unlock(idx_lock(idx));
        return rc;
    }
    must_unlock(idx_lock(idx));

    *out_handle = h;
    return STM_OK;
}

stm_status stm_inode_pin(stm_inode_index *idx, uint64_t dataset_id,
                            uint64_t ino, stm_inode_handle **out_handle) {
    return inode_pin_mode(idx, dataset_id, ino, /*shared=*/false,
                          /*try_only=*/false, /*freed=*/false, out_handle);
}

stm_status stm_inode_pin_try(stm_inode_index *idx, uint64_t dataset_id,
                                uint64_t ino, stm_inode_handle **out_handle) {
    return inode_pin_mode(idx, dataset_id, ino, /*shared=*/false,
                          /*try_only=*/true, /*freed=*/false, out_handle);
}

stm_status stm_inode_pin_freed_try(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t ino,
                                   stm_inode_handle **out_handle) {
    return inode_pin_mode(idx, dataset_id, ino, /*shared=*/false,
                          /*try_only=*/true, /*freed=*/true, out_handle);
}

stm_status stm_inode_pin_shared(stm_inode_index *idx, uint64_t dataset_id,
                                   uint64_t ino,
                                   stm_inode_handle **out_handle) {
    return inode_pin_mode(idx, dataset_id, ino, /*shared=*/true,
                          /*try_only=*/false, /*freed=*/false, out_handle);
}

void stm_inode_unpin(stm_inode_index *idx, stm_inode_handle *handle) {
    if (!idx || !handle) return;
    stm_rwlock_unlock(&handle->rw);
    must_lock(idx_lock(idx));
    handle_release_locked(idx, handle);
    must_unlock(idx_lock(idx));
}

/* P9.5-PARALLEL-3 impl-2: pin two inodes in canonical ascending
 * (dataset_id, ino) order. The caller passes them in arbitrary order;
 * the helper sorts internally, pins the lower one first, then the
 * higher. Returns handles in CALLER-SPECIFIED slot order — `*out_a`
 * corresponds to `(ds_a, ino_a)` regardless of which one got pinned
 * first.
 *
 * On second-pin failure, the first pin is rolled back so the caller
 * sees an atomic success/fail. */
stm_status stm_inode_pin_two(stm_inode_index *idx,
                                uint64_t ds_a, uint64_t ino_a,
                                uint64_t ds_b, uint64_t ino_b,
                                stm_inode_handle **out_a,
                                stm_inode_handle **out_b) {
    if (!idx || !out_a || !out_b) return STM_EINVAL;
    if (ds_a == 0u || ino_a == 0u) return STM_EINVAL;
    if (ds_b == 0u || ino_b == 0u) return STM_EINVAL;
    if (ds_a == ds_b && ino_a == ino_b) return STM_EINVAL;

    *out_a = NULL;
    *out_b = NULL;

    /* Determine ascending order on (dataset_id, ino) lex key. */
    bool a_first = (ds_a < ds_b) || (ds_a == ds_b && ino_a < ino_b);

    uint64_t ds_lo, ino_lo, ds_hi, ino_hi;
    if (a_first) {
        ds_lo = ds_a; ino_lo = ino_a;
        ds_hi = ds_b; ino_hi = ino_b;
    } else {
        ds_lo = ds_b; ino_lo = ino_b;
        ds_hi = ds_a; ino_hi = ino_a;
    }

    stm_inode_handle *h_lo = NULL;
    stm_status sl = stm_inode_pin(idx, ds_lo, ino_lo, &h_lo);
    if (sl != STM_OK) return sl;

    stm_inode_handle *h_hi = NULL;
    stm_status sh = stm_inode_pin(idx, ds_hi, ino_hi, &h_hi);
    if (sh != STM_OK) {
        stm_inode_unpin(idx, h_lo);
        return sh;
    }

    /* Distribute handles back to caller's slot order. */
    if (a_first) {
        *out_a = h_lo;
        *out_b = h_hi;
    } else {
        *out_a = h_hi;
        *out_b = h_lo;
    }
    return STM_OK;
}

/*
 * stm_inode_pin_many — generalised pin_two for N up to
 * STM_INODE_PIN_MANY_MAX (16).
 *
 * Algorithm:
 *   1. Validate args + bounds.
 *   2. Build a permutation `order[0..n-1]` such that
 *      `(requests[order[k]].dataset_id, requests[order[k]].ino)` is
 *      strictly ascending in `k`.
 *   3. Refuse if any two adjacent entries in the sorted order have
 *      the same (ds, ino) pair (duplicate detection).
 *   4. Pin in sorted order. On any pin failure, release all
 *      previously-acquired pins (in reverse order — doesn't matter
 *      semantically but matches conventional unwinding).
 *   5. Map handles back into caller slot order via the inverse
 *      permutation.
 *
 * N is small (≤ 16) so an O(N²) selection sort is fine and avoids
 * heap allocation. Stack-only.
 */
stm_status stm_inode_pin_many(stm_inode_index *idx,
                                 const struct stm_inode_pin_request *requests,
                                 size_t n,
                                 stm_inode_handle **out_handles) {
    if (!idx || !requests || !out_handles) return STM_EINVAL;
    if (n == 0u || n > STM_INODE_PIN_MANY_MAX) return STM_EINVAL;
    for (size_t k = 0u; k < n; k++) {
        if (requests[k].dataset_id == 0u || requests[k].ino == 0u) {
            return STM_EINVAL;
        }
    }

    /* Zero all output slots up front. */
    for (size_t k = 0u; k < n; k++) {
        out_handles[k] = NULL;
    }

    /* order[k] = index into requests[] for the k-th element in ascending
     * (ds, ino) order. Initialize identity, then selection-sort. */
    size_t order[STM_INODE_PIN_MANY_MAX];
    for (size_t k = 0u; k < n; k++) order[k] = k;

    /* Selection sort on order[] by (requests[order[k]].dataset_id,
     * requests[order[k]].ino) ascending. O(N²) but N ≤ 16. */
    for (size_t i = 0u; i + 1u < n; i++) {
        size_t min_pos = i;
        for (size_t j = i + 1u; j < n; j++) {
            const struct stm_inode_pin_request *a = &requests[order[min_pos]];
            const struct stm_inode_pin_request *b = &requests[order[j]];
            if (b->dataset_id < a->dataset_id ||
                (b->dataset_id == a->dataset_id && b->ino < a->ino)) {
                min_pos = j;
            }
        }
        if (min_pos != i) {
            size_t tmp = order[i];
            order[i] = order[min_pos];
            order[min_pos] = tmp;
        }
    }

    /* Duplicate detection on the sorted run: adjacent entries with
     * equal (ds, ino) → STM_EINVAL. Pinning a duplicate would deadlock
     * on the per-slot ERRORCHECK mutex. */
    for (size_t k = 1u; k < n; k++) {
        const struct stm_inode_pin_request *prev = &requests[order[k - 1u]];
        const struct stm_inode_pin_request *curr = &requests[order[k]];
        if (prev->dataset_id == curr->dataset_id && prev->ino == curr->ino) {
            return STM_EINVAL;
        }
    }

    /* Pin in ascending order. handles_sorted[k] receives the handle
     * for requests[order[k]]; we map back to caller slot order at the
     * end. */
    stm_inode_handle *handles_sorted[STM_INODE_PIN_MANY_MAX] = {0};
    for (size_t k = 0u; k < n; k++) {
        const struct stm_inode_pin_request *req = &requests[order[k]];
        stm_status ps = stm_inode_pin(idx, req->dataset_id, req->ino,
                                          &handles_sorted[k]);
        if (ps != STM_OK) {
            /* Roll back every previously-acquired pin (sorted order
             * 0..k-1; unpin order is conventionally reverse). */
            for (size_t j = k; j > 0u; j--) {
                stm_inode_unpin(idx, handles_sorted[j - 1u]);
            }
            return ps;
        }
    }

    /* Map handles back into caller slot order:
     * out_handles[order[k]] = handles_sorted[k]. */
    for (size_t k = 0u; k < n; k++) {
        out_handles[order[k]] = handles_sorted[k];
    }
    return STM_OK;
}

typedef struct {
    uint64_t   ds, origin_ds;
    stm_status err;
} in_verify_ctx;

static int in_verify_cb(const void *k, size_t klen,
                        const void *v, size_t vlen, void *ctx_) {
    in_verify_ctx *c = ctx_;
    uint64_t ino = 0;
    stm_status ks = in_decode_key(k, klen, &ino);
    if (ks == STM_OK && (ino == 0 || ino == UINT64_MAX || vlen != IN_VAL_LEN))
        ks = STM_ECORRUPT;
    if (ks == STM_OK) {
        struct stm_inode_value val;
        memcpy(&val, v, IN_VAL_LEN);
        ks = in_validate_value(&val, c->ds, c->origin_ds, ino);
    }
    if (ks != STM_OK) { c->err = ks; return 1; }
    return 0;
}

stm_status stm_inode_verify_engine_at(stm_inode_index *idx, uint64_t dataset_id,
                                      uint64_t root_paddr, uint64_t root_gen,
                                      const uint8_t root_csum[32]) {
    if (!idx || dataset_id == 0) return STM_EINVAL;
    uint8_t lo[IN_KEY_LEN], hi[IN_KEY_LEN];
    stm_status k1 = in_encode_key(0u, lo);
    stm_status k2 = in_encode_key(UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;
    must_lock(idx_lock(idx));
    if (idx->ds_idx == NULL) { must_unlock(idx_lock(idx)); return STM_EINVAL; }
    in_verify_ctx c = { dataset_id, in_origin_ds(idx, dataset_id), STM_OK };
    stm_status s = stm_dataset_index_scan_engine_range_at(
            idx->ds_idx, dataset_id, root_paddr, root_gen, root_csum,
            lo, IN_KEY_LEN, hi, IN_KEY_LEN, in_verify_cb, &c);
    must_unlock(idx_lock(idx));
    return s != STM_OK ? s : c.err;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
typedef struct {
    size_t     total;
    size_t     freed;
    stm_status err;
} in_rec_ctx;

static int in_rec_cb(const void *k, size_t klen,
                     const void *v, size_t vlen, void *ctx_) {
    in_rec_ctx *c = ctx_;
    uint64_t ino = 0;
    if (in_decode_key(k, klen, &ino) != STM_OK || vlen != IN_VAL_LEN) {
        c->err = STM_ECORRUPT;
        return 1;
    }
    struct stm_inode_value val;
    memcpy(&val, v, IN_VAL_LEN);
    c->total++;
    if (stm_load_le32(val.si_flags) & STM_INO_FLAG_FREED) c->freed++;
    return 0;
}

stm_status stm_inode_records_for_test(stm_inode_index *idx,
                                      uint64_t dataset_id,
                                      size_t *out_total, size_t *out_freed) {
    if (!idx || !out_total || !out_freed || dataset_id == 0)
        return STM_EINVAL;
    *out_total = 0;
    *out_freed = 0;
    must_lock(idx_lock(idx));
    stm_btree_engine *eng = NULL;
    stm_status es = in_get_engine_locked(idx, dataset_id, &eng);
    if (es != STM_OK) {
        must_unlock(idx_lock(idx));
        return es;
    }
    uint8_t lo[IN_KEY_LEN], hi[IN_KEY_LEN];
    stm_status k1 = in_encode_key(0u, lo);
    stm_status k2 = in_encode_key(UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) {
        must_unlock(idx_lock(idx));
        return k1 != STM_OK ? k1 : k2;
    }
    in_rec_ctx c = { .total = 0, .freed = 0, .err = STM_OK };
    stm_status ss = stm_btree_engine_scan_range(eng, lo, IN_KEY_LEN,
                                                hi, IN_KEY_LEN,
                                                in_rec_cb, &c);
    must_unlock(idx_lock(idx));
    if (ss != STM_OK) return ss;
    if (c.err != STM_OK) return c.err;
    *out_total = c.total;
    *out_freed = c.freed;
    return STM_OK;
}
#endif /* STRATUM_BUILD_TESTING_HOOKS */
