/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Per-dataset extent index — btree_engine-backed via an attached
 * stm_dataset_index (P7-2 → 9.6-impl-4d → 9.7-impl-1c-v).
 *
 *   see include/stratum/extent.h — public API + invariants.
 *   see specs/extent.tla -- formal model.
 *   see docs/phase-9.7-design.md section 2 -- per-dataset metadata trees.
 *
 * 9.7-impl-1c-v — the extent cutover. The module no longer owns its
 * own btree_engine. Each dataset's extent records live in that
 * dataset's per-dataset engine (the substrate from 9.7-impl-1c-i),
 * resolved via an attached borrowed `stm_dataset_index *`. Every
 * public op resolves the dataset's engine on entry, atomically with
 * the extent index's own lock, and routes its lookup / scan / insert
 * / delete through that engine.
 *
 * Keys (17 bytes): `stm_metakey_compose(STM_METAKEY_KIND_EXTENT,
 *                  body, 16)` where body = `be64 ino || be64
 *                  file_offset`.
 *
 * The previous 24-byte `(le64 dataset_id || le64 ino || le64 off)`
 * form is retired — the dataset id is now woven into the engine's
 * AEAD additional-data via `tree_id = dataset_id`, so a cross-dataset
 * substitution attack fails decrypt rather than relying on the key
 * prefix.
 *
 * Values (108 bytes): kind-discriminated (HOT vs COLD); same byte
 * layout as 9.6-impl-4d (P7-CAS / v18 + P7-CAS-11 / v21 tail).
 * Unchanged from the pre-cutover encoding.
 *
 * Engine ops:
 *   write/overwrite/reflink   -> engine_lookup / scan_range to
 *                                check overlap + cohabit + paddr-
 *                                freshness, then engine_insert.
 *   truncate / delete_file /
 *   punch_range               -> scan_range over (ino, *), filter
 *                                by predicate, engine_delete each
 *                                matching key.
 *   migrate_to_cold /
 *   promote_swap_to_hot       -> upsert at same (ino, off) key.
 *   migrate_to_cold_chunked   -> upsert at src key + engine_insert
 *                                at each chunk's (ino, off).
 *   migrate_whole_ino_to_cold -> engine_delete every HOT under
 *                                (ino, *) + engine_insert every
 *                                COLD chunk.
 *   read_hit                  -> upsert at (ino, off).
 *
 * Cross-pool scans (lookup_by_paddr / count / mount_validate, and
 * the write-time paddr-in-use / cohabit oracle of TESTING builds)
 * walk every PRESENT dataset's engine over
 * its EXTENT subspace via `ex_global_walk_locked`. The walk is
 * 2-phase: phase 1 collects PRESENT dataset ids inside
 * `stm_dataset_iter` (the iter holds dataset_idx's internal mutex
 * for its callback; we CANNOT call `stm_dataset_index_get_engine`
 * from within because the engine resolver would re-enter that same
 * mutex and EDEADLK abort). Phase 2 walks the collected id buffer
 * and resolves + scans each engine. Bounded by N_datasets ×
 * extents-per-dataset; acceptable at small-N. A paddr→extent
 * in-RAM index is a forward-noted perf optimisation; deferred until
 * data motivates.
 *
 * extent.tla's invariants are UNCHANGED; only the storage under
 * them swapped from the pool-global engine to the per-dataset
 * engines. NoOverlapWithinIno, BirthTxgBound, PaddrFreshness,
 * SharedReplicasAreCohabit, OriginConsistentInBounds all preserved
 * verbatim — the writer-side checks now consult one engine per
 * dataset rather than the single pool-global engine.
 *
 * Concurrency: idx->lock serialises the extent writers, so each sees
 * an extent op whole, and the ds_idx pointer is set once under it at
 * the sync's open, before the index is shared (readers outside the
 * lock read it after). The engine handle is BORROWED from the
 * dataset index per call; lifetime is safe because the fs.c layer
 * holds fs->global SH/EX across every extent op, and a destroy, a
 * rollback, a clone's root stamp and a create's unwind, which retire a
 * dataset's engine, hold fs->global EX. Three callers run outside
 * fs->global: the scrub's `stm_extent_lookup_by_paddr` and its second
 * look's `stm_extent_lookup_at_concurrent`, and the login's promote asking
 * `stm_extent_ds_has_cold`. Each resolves its engine inside an EBR pin and
 * reads it with the _concurrent scan, so an engine retired under it
 * stays alive until it leaves (stm_btree_engine_retire defers the free
 * past the pin), and none of them makes the retire wait. The COLD scan
 * takes no index lock at all: it reads in slices, each under its own pin
 * and a fresh resolve, so no extent writer, commit or retire waits for it
 * either, and it takes an answer that may miss a record moved beside it
 * (stm_extent_ds_has_cold). A snapshot
 * send's `stm_extent_iter_ds_at` reads the captured tree through a
 * throwaway engine of its own, which nothing else can retire, under the
 * send's long hold on the snapshot and no index lock. Every
 * _concurrent engine call here, writers' too, resolves the engine inside
 * the pin that covers it, so a caller outside fs->global that writes (a
 * receive into a dataset the fs is destroying, against its contract)
 * risks a write lost with the engine, never freed memory. The serial
 * scans left, the global walk's serial mode (stm_extent_count,
 * stm_extent_index_verify, the mount's validate), have no caller outside
 * fs->global or the mount.
 *
 * Audit-trigger surface: this module is on CLAUDE.md's trigger list.
 *
 * SPEC-TO-CODE mapping (unchanged from pre-cutover MVP):
 *
 *   extent.tla::Init               → stm_extent_index_create
 *   extent.tla::Write              → stm_extent_write
 *   extent.tla::Overwrite          → stm_extent_overwrite
 *   extent.tla::Truncate           → stm_extent_truncate
 *   extent.tla::Truncate (peek)    → stm_extent_truncate_peek
 *   extent.tla::Truncate (into)    → stm_extent_truncate_into
 *   extent.tla::DeleteFile         → stm_extent_delete_file
 *   extent.tla::AdvanceTxg         → stm_extent_index_advance_txg
 *   extent.tla::Reflink            → stm_extent_reflink
 *   extent.tla::TypeOK             → field types in stm_extent_record
 *   extent.tla::NoOverlapWithinIno → engine_scan_range per (ds, ino)
 *                                       at every write/overwrite/reflink
 *   extent.tla::LengthPositive     → len ≥ 1 check
 *   extent.tla::BirthTxgBound      → write_gen ≤ current_txg check
 *   extent.tla::AllExtentsInBounds → off + len overflow check
 *   extent.tla::PaddrFreshness     → allocator.tla::NoDoubleAlloc +
 *                                       NoReuseInSameGen; checked at
 *                                       mount (ex_validate_cross_records)
 *                                       and by the TESTING write oracle
 *   extent.tla::SharedReplicasAreCohabit
 *                                   → reflink copies its source record;
 *                                       checked as PaddrFreshness is
 *   extent.tla::OriginConsistentInBounds
 *                                   → encoder + decoder checks.
 */
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/cas.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/btree_engine.h>
#include <stratum/ebr.h>
#include <stratum/hash.h>
#include <stratum/metakey.h>
#include <stratum/monoclock.h>
#include <stratum/super.h>
#include <stratum/types.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* R53 P3-5: extent's content_hash field and CAS's hash key MUST share
 * the same byte length — chunked migrate copies between them via
 * memcpy(STM_EXTENT_HASH_LEN). If a future revision widens one without
 * the other, the copy would short-fill or buffer-overflow. */
_Static_assert(STM_EXTENT_HASH_LEN == STM_CAS_HASH_LEN,
               "extent + CAS hash lengths must agree (cross-index memcpy)");

/* MVP on-disk encoding cap: 24-bit length so `dlen` (le32 at offset 48)
 * and `clen_and_comp.clen` (low 24 bits of le32 at offset 52) both fit
 * the same value (no compression). */
#define EX_LEN_MAX_24BIT        UINT32_C(0x00FFFFFF)

/* Match snapshot.c's must_lock / must_unlock pattern. */
static inline void must_lock(pthread_mutex_t *m) {
    int rc = pthread_mutex_lock(m);
    if (rc != 0) abort();
}
static inline void must_unlock(pthread_mutex_t *m) {
    int rc = pthread_mutex_unlock(m);
    if (rc != 0) abort();
}

/* On-disk key/value lengths. */
#define EX_KEY_BODY_LEN         16u                          /* ino + off */
#define EX_KEY_LEN              (1u + EX_KEY_BODY_LEN)       /* 17 */
#define EX_VAL_LEN              108u                         /* P7-CAS-11 / v21 */
_Static_assert(EX_KEY_LEN == STM_EXTENT_RECORD_KEY_BYTES &&
               EX_VAL_LEN == STM_EXTENT_RECORD_VALUE_BYTES,
               "extent.h's record sizes are the index's");

/* Offsets of a file, both ends among them. */
typedef struct { uint64_t first, last; } ex_offsets;

/* Whether extents overlap, of those that begin in one window of a captured file or in the
 * one before: no other reaches a place of that window. */
typedef struct {
    bool       overlaps;
    bool       partial;     /* none of those that read; some did not */
    uint8_t    n_unread;    /* where those began, of the first two such nodes or records */
    ex_offsets unread[2];
} ex_compared;

/* The checksum of the tree's root names what is in it, whichever datasets have it. */
typedef struct {
    uint8_t     root[32];
    uint64_t    ino;        /* 0 for none */
    uint64_t    window;
    uint64_t    at;         /* when they were compared, by stm_mono_ns */
    ex_compared found;
} ex_captured;
#define EX_WINDOW ((uint64_t)EX_LEN_MAX_24BIT + 1u)
#define EX_CAPTURED_KEPT 1024u
/* As long as this a partial answer is believed. */
#define EX_AGAIN_NS (UINT64_C(10) * 1000000000u)

typedef struct { uint64_t ds, first, last, at; } ex_damaged;    /* ds 0: none */
#define EX_DAMAGED_KEPT 8u

struct stm_extent_index {
    pthread_mutex_t       lock;
    uint64_t              current_txg;

    /* 9.7-impl-1c-v: borrowed dataset index. Set once by
     * stm_extent_index_attach_dataset_index; alive for the extent
     * index's lifetime. NULL pre-attach — every op refuses with
     * STM_EINVAL. */
    stm_dataset_index    *ds_idx;
    /* The mount found records that contradict each other and goes on, to be read
     * only: extents of one file may overlap. Set before anybody looks one up. */
    bool                  overlaps;
    /* No mount looks into the trees of snapshots. What was found where files of them
     * were read, under a lock of its own that nothing is taken under. */
    pthread_mutex_t       captured_lock;
    ex_captured           captured[EX_CAPTURED_KEPT];
    /* Which live files a node that did not read may have records of, by the dataset, and
     * since when: under `lock`. */
    ex_damaged            damaged[EX_DAMAGED_KEPT];
    unsigned              damaged_next;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    unsigned              shift_fail_del;
    unsigned              shift_fail_put;
    stm_status            shift_fail;
    unsigned              del_fail_n;
    stm_status            del_fail;
    unsigned              put_fail_n;
    stm_status            put_fail;
    stm_status            count_fail;
#endif
};

static inline pthread_mutex_t *ex_lock(const stm_extent_index *idx) {
    return (pthread_mutex_t *)&idx->lock;
}

/* The dataset index is attached once, before any walk; a captured-tree walk
 * reads it under the lock and walks with none. */
static stm_dataset_index *ex_ds_idx(const stm_extent_index *idx) {
    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_dataset_index *d = idx->ds_idx;
    must_unlock(lock);
    return d;
}

/* ------------------------------------------------------------------ */
/* Encoding (forward decls — definitions further down).                */
/* ------------------------------------------------------------------ */

static stm_status ex_encode_key(uint64_t ino, uint64_t off,
                                uint8_t out[EX_KEY_LEN]);
static stm_status ex_decode_key(const void *in, size_t in_len,
                                uint64_t *out_ino, uint64_t *out_off);
static stm_status ex_encode_value(const stm_extent_record *r,
                                  uint8_t out[EX_VAL_LEN]);
static stm_status ex_decode_value(const void *in, size_t in_len,
                                  uint64_t ds, uint64_t ino, uint64_t off,
                                  stm_extent_record *out_rec);

/* ------------------------------------------------------------------ */
/* Common helpers.                                                      */
/* ------------------------------------------------------------------ */

static bool replica_set_is_valid(const uint64_t *paddrs, size_t n) {
    if (n < 1 || n > STM_EXTENT_MAX_REPLICAS) return false;
    for (size_t i = 0; i < n; i++) {
        if (paddrs[i] == 0) return false;
        for (size_t j = i + 1; j < n; j++) {
            if (paddrs[i] == paddrs[j]) return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Engine glue. All ops are caller-holds-idx->lock.                     */
/* ------------------------------------------------------------------ */

/*
 * Resolve the dataset's per-dataset engine handle. Caller holds
 * idx->lock.
 *
 * Returns STM_OK with *out_eng set on success. Common failures:
 *   - STM_EINVAL: ds_idx unbound (attach not called).
 *   - STM_ENOENT: dataset not PRESENT (destroyed or never created).
 *   - Engine create / open errors propagated verbatim.
 */
static stm_status ex_get_engine_locked(stm_extent_index *idx,
                                        uint64_t dataset_id,
                                        stm_btree_engine **out_eng) {
    *out_eng = NULL;
    if (idx->ds_idx == NULL) return STM_EINVAL;
    return stm_dataset_index_get_engine(idx->ds_idx, dataset_id, out_eng);
}

/* The same inside the caller's EBR pin, which (not this index's lock) keeps
 * the engine alive while it is used: a retire that lands meanwhile (a
 * rollback's swap, a destroy, a create's unwind) frees nothing under it, for
 * a caller outside fs->global too. It may drop and retake the pin to wait for
 * the dataset index's lock, so it comes before any use of the pin. The
 * serial walks, under fs->global or at mount, resolve with the one above. */
static stm_status ex_get_engine_pinned(stm_extent_index *idx,
                                        stm_ebr_thread *ebr,
                                        uint64_t dataset_id,
                                        stm_btree_engine **out_eng) {
    *out_eng = NULL;
    if (idx->ds_idx == NULL) return STM_EINVAL;
    return stm_dataset_index_get_engine_pinned(idx->ds_idx, ebr, dataset_id,
                                               out_eng);
}

/* engine_lookup + decode at exact (ds, ino, off). On STM_OK: *out_found
 * is set; if true, *out holds the validated decoded record. The
 * (dataset_id, ino, off) fields are stamped from the caller's triple,
 * NOT from the value bytes. A dataset-not-present resolves as
 * not-found rather than STM_ENOENT — the engine simply has no records
 * for it. */
static stm_status ex_engine_get(stm_extent_index *idx,
                                uint64_t ds, uint64_t ino, uint64_t off,
                                stm_extent_record *out, bool *out_found) {
    *out_found = false;

    uint8_t key[EX_KEY_LEN];
    stm_status ks = ex_encode_key(ino, off, key);
    if (ks != STM_OK) return ks;

    /* The engine is resolved inside a self-entered EBR pin, which alone
     * keeps it alive, so a seal is waited out by the trylocked form and
     * the backoff (btree_engine.h); the value is copied out under the pin.
     * Non-reentrant caller contract -- see inode.c in_engine_get. */
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    bool found = false;
    void *vbuf = NULL;
    size_t vlen = 0;
    stm_status es, ls;
    uint32_t round = 0;
    for (;;) {
        stm_ebr_enter(ebr);
        stm_btree_engine *eng = NULL;
        es = ex_get_engine_pinned(idx, ebr, ds, &eng);
        ls = STM_OK;
        if (es == STM_OK)
            ls = stm_btree_engine_lookup_or_trylock(eng, ebr, key, EX_KEY_LEN,
                                                    &found, &vbuf, &vlen);
        stm_ebr_exit(ebr);
        if (es != STM_OK || ls != STM_EBUSY) break;
        stm_btree_engine_backoff(&round);
    }
    if (es == STM_ENOENT) return STM_OK;        /* dataset not present */
    if (es != STM_OK) return es;
    if (ls != STM_OK) return ls;
    if (!found) return STM_OK;                  /* *out_found stays false */

    if (vlen != EX_VAL_LEN || !vbuf) {
        free(vbuf);
        return STM_ECORRUPT;
    }
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    stm_status vs = ex_decode_value(vbuf, vlen, ds, ino, off, &r);
    free(vbuf);
    if (vs != STM_OK) return vs;
    *out = r;
    *out_found = true;
    return STM_OK;
}

/* Encode + engine_insert (upsert). The engine's insert is failure-
 * atomic — a failed put never loses the prior value at this key. */
static stm_status ex_engine_put(stm_extent_index *idx,
                                const stm_extent_record *r) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (idx->put_fail_n != 0u && --idx->put_fail_n == 0u)
        return idx->put_fail;
#endif
    uint8_t key[EX_KEY_LEN];
    uint8_t val[EX_VAL_LEN];
    stm_status ks = ex_encode_key(r->ino, r->off, key);
    if (ks != STM_OK) return ks;
    stm_status vs = ex_encode_value(r, val);
    if (vs != STM_OK) return vs;

    /* CAS-prepend through the trylocked insert, the engine resolved
     * inside a self-entered EBR pin per try (as ex_engine_get);
     * non-reentrant caller contract. */
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    stm_status rc;
    uint32_t round = 0;
    for (;;) {
        stm_ebr_enter(ebr);
        stm_btree_engine *eng = NULL;
        rc = ex_get_engine_pinned(idx, ebr, r->dataset_id, &eng);
        if (rc == STM_OK)
            rc = stm_btree_engine_insert_or_trylock(eng, ebr, key,
                                                    EX_KEY_LEN,
                                                    val, EX_VAL_LEN);
        stm_ebr_exit(ebr);
        if (rc != STM_EBUSY) break;
        stm_btree_engine_backoff(&round);
    }
    return rc;
}

/* engine_delete at exact (ds, ino, off). Unlike dirent/xattr (where
 * Remove writes a TOMBSTONE via engine_insert), extent uses
 * engine_delete in the normal write-path: truncate / delete_file /
 * overwrite / punch_range / migrate_to_cold_chunked / shift_range_keys
 * all need STRUCTURAL removal (extent.tla doesn't model tombstone
 * slots; a stale extent record left in the tree would read back at
 * mount as a live extent → data corruption). */
static stm_status ex_engine_del(stm_extent_index *idx,
                                uint64_t ds, uint64_t ino, uint64_t off) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (idx->del_fail_n != 0u && --idx->del_fail_n == 0u)
        return idx->del_fail;
#endif
    uint8_t key[EX_KEY_LEN];
    stm_status ks = ex_encode_key(ino, off, key);
    if (ks != STM_OK) return ks;

    /* 9.8-BE-fs-port (chunk 10): CAS-prepend a DELETE delta via
     * _concurrent delete; self-entered EBR pin; non-reentrant caller
     * contract. Extent needs STRUCTURAL removal (a stale extent record
     * would read back as a live extent -> data corruption); the flush
     * of a DELETE delta annihilates the base record, matching the
     * serial delete's structural semantics (chunk-8 flush). A seal is
     * waited out as in ex_engine_put. */
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    stm_status rc;
    uint32_t round = 0;
    for (;;) {
        stm_ebr_enter(ebr);
        stm_btree_engine *eng = NULL;
        rc = ex_get_engine_pinned(idx, ebr, ds, &eng);
        if (rc == STM_OK)
            rc = stm_btree_engine_delete_or_trylock(eng, ebr, key,
                                                    EX_KEY_LEN);
        stm_ebr_exit(ebr);
        if (rc != STM_EBUSY) break;
        stm_btree_engine_backoff(&round);
    }
    return rc;
}

/* ------------------------------------------------------------------ */
/* (ds, ino) prefix iteration — extent's NoOverlapWithinIno checks +    */
/* iter / truncate / punch_range / shift_range_keys all bracket the    */
/* engine at the (ino, *) prefix WITHIN a single dataset's engine.     */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t            ds;        /* stamped on every record by caller */
    stm_extent_record  *records;
    size_t              n;
    size_t              cap;
    size_t              max;       /* no more than these, from the first; 0: all */
    bool                alone;     /* one covers all of the range: no key behind its own was asked for */
    stm_status          err;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    const stm_btree_engine *eng;   /* the live engine walked, for the hook */
#endif
} ex_collect_ctx;

#ifdef STRATUM_BUILD_TESTING_HOOKS
static stm_extent_walk_hook walk_hook;
static void *walk_hook_arg;
static _Atomic(uint64_t) around_visits;     /* records the lookups read */
static _Atomic(uint64_t) captured_walks;    /* windows of captured trees walked for overlaps */

static uint32_t captured_places = EX_CAPTURED_KEPT;
static uint64_t captured_again = EX_AGAIN_NS;

void stm_extent_set_captured_again_for_test(uint64_t ns)
{
    captured_again = ns != UINT64_MAX ? ns : EX_AGAIN_NS;
}

void stm_extent_set_captured_places_for_test(uint32_t n)
{
    captured_places = n ? n : EX_CAPTURED_KEPT;
}

uint64_t stm_extent_captured_walks_for_test(void)
{
    return atomic_load_explicit(&captured_walks, memory_order_relaxed);
}

uint64_t stm_extent_lookup_visits_for_test(void)
{
    return atomic_load_explicit(&around_visits, memory_order_relaxed);
}
#endif

static int ex_collect_cb(const void *k, size_t klen,
                         const void *v, size_t vlen, void *ctx_) {
    ex_collect_ctx *c = ctx_;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (walk_hook) {
        stm_status hs = walk_hook(c->ds, c->eng, walk_hook_arg);
        if (hs != STM_OK) { c->err = hs; return 1; }
    }
#endif
    uint64_t ino = 0, off = 0;
    stm_status ks = ex_decode_key(k, klen, &ino, &off);
    if (ks != STM_OK) { c->err = ks; return 1; }
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    stm_status vs = ex_decode_value(v, vlen, c->ds, ino, off, &r);
    if (vs != STM_OK) { c->err = vs; return 1; }

    if (c->n == c->cap) {
        if (c->cap > (SIZE_MAX / sizeof *c->records) / 2u) {
            c->err = STM_ENOMEM;
            return 1;
        }
        size_t new_cap = c->cap == 0 ? 8u : c->cap * 2u;
        stm_extent_record *nr = realloc(c->records,
                                            new_cap * sizeof *c->records);
        if (!nr) { c->err = STM_ENOMEM; return 1; }
        c->records = nr;
        c->cap = new_cap;
    }
    c->records[c->n++] = r;
    return c->n == c->max;
}

/* The keys of the records of `ino` that start in [first, last]. */
static stm_status ex_range_keys(uint64_t ino, uint64_t first, uint64_t last,
                                uint8_t lo[EX_KEY_LEN], uint8_t hi[EX_KEY_LEN])
{
    stm_status s = ex_encode_key(ino, first, lo);
    return s == STM_OK ? ex_encode_key(ino, last, hi) : s;
}

/* Scan the records of (ds, ino) that start in [first, last], in the order of their
 * offsets. Caller holds idx->lock. A dataset that is not there has none.
 *
 * CF-2c: EBR-pinned concurrent scan (no serial_mu: these run on EVERY RMW
 * write/truncate, the hottest of the write path's scan families; a serial walk
 * here suppresses the mini-consolidation under the pool; cf-2-design.md section
 * 6a). A seal the wait-free walk gives up on is waited out by the trylocked scan
 * and the backoff, with a fresh EBR pin per try, and `again` takes back what the
 * try before gave ctx: it may have been a part.
 *
 * With `on_bad` a node that does not read is put to it and passed over, serially. */
static stm_status ex_walk_locked(stm_extent_index *idx, uint64_t ds, uint64_t ino,
                                 uint64_t first, uint64_t last,
                                 stm_btree_engine_iter_cb cb,
                                 stm_btree_engine_unscanned_cb on_bad, void *ctx,
                                 void (*again)(void *ctx))
{
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status ks = ex_range_keys(ino, first, last, lo, hi);
    if (ks != STM_OK) return ks;
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    for (uint32_t round = 0;;) {
        again(ctx);
        stm_ebr_enter(ebr);
        stm_btree_engine *eng = NULL;
        stm_status s = ex_get_engine_pinned(idx, ebr, ds, &eng);
        const bool gone = s == STM_ENOENT;
        if (s == STM_OK)
            s = on_bad ? stm_btree_engine_scan_range_salvage_or_trylock(
                                 eng, lo, EX_KEY_LEN, hi, EX_KEY_LEN, cb, on_bad, ctx)
                       : stm_btree_engine_scan_range_or_trylock(
                                 eng, ebr, lo, EX_KEY_LEN, hi, EX_KEY_LEN, cb, ctx);
        stm_ebr_exit(ebr);
        if (gone) return STM_OK;
        if (s != STM_EBUSY) return s;
        stm_btree_engine_backoff(&round);
    }
}

static int ex_key_cmp(const void *k, size_t len, const uint8_t key[EX_KEY_LEN])
{
    const int c = memcmp(k, key, len < EX_KEY_LEN ? len : EX_KEY_LEN);
    return c != 0 ? c : (len > EX_KEY_LEN) - (len < EX_KEY_LEN);
}

/* Where records of `ino` in a node with such keys begin; false when it can have none. */
static bool ex_offsets_of(const stm_btree_engine_keys *of, uint64_t ino, ex_offsets *out)
{
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    uint64_t i = 0, off = 0;
    *out = (ex_offsets){ .first = 0, .last = UINT64_MAX };
    if (ex_range_keys(ino, 0u, UINT64_MAX, lo, hi) != STM_OK) return true;
    if (of->from && ex_key_cmp(of->from, of->from_len, lo) > 0) {
        if (ex_key_cmp(of->from, of->from_len, hi) > 0) return false;
        if (ex_decode_key(of->from, of->from_len, &i, &off) == STM_OK) out->first = off;
    }
    if (of->to && ex_key_cmp(of->to, of->to_len, hi) <= 0) {
        if (ex_key_cmp(of->to, of->to_len, lo) <= 0) return false;
        if (ex_decode_key(of->to, of->to_len, &i, &off) == STM_OK) out->last = off - 1u;
    }
    return true;
}

static void ex_collect_free(ex_collect_ctx *c) {
    free(c->records);
    memset(c, 0, sizeof *c);
}

static void ex_collect_again(void *ctx) {
    ex_collect_ctx *c = ctx;
    free(c->records);
    c->records = NULL;
    c->n = c->cap = 0;
    c->err = STM_OK;
}

/* Collect the records of (ds, ino) that start in [first, last], at most `max` of
 * them (0: all), in the order of their offsets. Caller holds idx->lock. */
static stm_status ex_collect_range_locked(stm_extent_index *idx, uint64_t ds,
                                          uint64_t ino, uint64_t first,
                                          uint64_t last, size_t max,
                                          ex_collect_ctx *out) {
    *out = (ex_collect_ctx){ .ds = ds, .max = max };
    stm_status s = ex_walk_locked(idx, ds, ino, first, last, ex_collect_cb, NULL, out,
                                  ex_collect_again);
    if (s == STM_OK) s = out->err;
    if (s != STM_OK) ex_collect_free(out);
    return s;
}

/* Every record under (ds, ino). Caller holds idx->lock. */
static stm_status ex_collect_in_ino_locked(stm_extent_index *idx,
                                           uint64_t ds, uint64_t ino,
                                           ex_collect_ctx *out) {
    return ex_collect_range_locked(idx, ds, ino, 0u, UINT64_MAX, 0u, out);
}

/* A record that covers an offset starts less than this before it. Most start
 * within the first step: a lookup looks there, and further back only if no record
 * starts there at all. */
#define EX_REACH ((uint64_t)EX_LEN_MAX_24BIT)
#define EX_STEP  ((uint64_t)128u * 1024u)

typedef struct {
    uint64_t           ds, ino, off;
    uint64_t           first;   /* the last scan began here */
    bool               overlaps;
    stm_extent_record  last;    /* the last that starts at or before off, if any; no scan
                                 * goes past one that covers it */
    bool               met;
    uint64_t           next;    /* where the first past it starts */
    stm_status         err;
    bool               over;    /* what does not read is passed over */
    stm_status         passed;  /* why, if it may begin at or before off */
    stm_status         near;    /* the same, if it may begin behind `last` */
    uint64_t           near_to; /* and not behind this */
    uint64_t           bad_first, bad_last; /* the files that the nodes passed over may be of */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    bool               hooked;
#endif
} ex_around_ctx;

static ex_around_ctx ex_around_at(const stm_extent_index *idx, uint64_t ds, uint64_t off) {
    return (ex_around_ctx){ .ds = ds, .off = off, .overlaps = idx->overlaps };
}

static bool ex_covers(const ex_around_ctx *c) {
    return c->met && c->off - c->last.off < c->last.len;
}

/* c->err, of the record at `at`, ends the scan or is passed over. */
static int ex_unread(ex_around_ctx *c, uint64_t at) {
    if (!c->over) return 1;
    c->passed = c->near = c->err;
    if (at > c->near_to) c->near_to = at;   /* a node passed over before may reach further */
    c->err = STM_OK;
    return 0;
}

/* A node that can only have what begins behind the offset is none of its business, but the
 * next record may be in it. */
static int ex_scan_unreadable(uint64_t paddr, const stm_btree_engine_keys *of,
                              stm_status why, void *ctx) {
    ex_around_ctx *c = ctx;
    ex_offsets at;
    (void)paddr;
    if (!stm_dataset_status_is_damage(why)) return 1;
    uint64_t first = 0, last = UINT64_MAX, off = 0;
    if (of->from && ex_decode_key(of->from, of->from_len, &first, &off) != STM_OK) first = 0;
    if (of->to && ex_decode_key(of->to, of->to_len, &last, &off) != STM_OK) last = UINT64_MAX;
    if (first < c->bad_first) c->bad_first = first;
    if (last > c->bad_last) c->bad_last = last;
    if (!ex_offsets_of(of, c->ino, &at)) return 0;
    if (at.first > c->off) {
        if (at.first < c->next) c->next = at.first;
        return 0;
    }
    c->passed = c->near = why;
    c->near_to = at.last;
    return 0;
}

static int ex_around_cb(const void *k, size_t klen, const void *v, size_t vlen,
                        void *ctx) {
    ex_around_ctx *c = ctx;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    atomic_fetch_add_explicit(&around_visits, 1u, memory_order_relaxed);
    if (c->hooked && walk_hook) {
        c->err = walk_hook(c->ds, NULL, walk_hook_arg);
        if (c->err != STM_OK) return 1;
    }
#endif
    uint64_t ino = 0, off = 0;
    c->err = ex_decode_key(k, klen, &ino, &off);
    if (c->err != STM_OK) return ex_unread(c, 0u);
    if (off > c->off) {
        if (off < c->next) c->next = off;
        return 1;
    }
    memset(&c->last, 0, sizeof c->last);
    c->met = false;
    c->err = ex_decode_value(v, vlen, c->ds, ino, off, &c->last);
    if (c->err != STM_OK) return ex_unread(c, off);
    c->met = true;
    if (off > c->near_to) c->near = STM_OK;
    return ex_covers(c);
}

/* One scan of a tree, however the caller holds it. */
typedef stm_status (*ex_scan_fn)(const void *tree, uint64_t ino, uint64_t first,
                                 ex_around_ctx *c);

#ifdef STRATUM_BUILD_TESTING_HOOKS
static void (*around_hook)(void *);         /* between two scans of one lookup */
static void *around_hook_arg;

void stm_extent_set_around_hook_for_test(void (*fn)(void *), void *arg)
{
    around_hook = fn;
    around_hook_arg = arg;
}
#endif

/* Forgets what a scan gave: the next one answers alone. */
static void ex_around_again(void *ctx) {
    ex_around_ctx *c = ctx;
    c->met  = false;
    c->next = UINT64_MAX;
    c->err  = STM_OK;
    c->passed = c->near = STM_OK;
    c->near_to = 0u;
    c->bad_first = UINT64_MAX;
    c->bad_last = 0u;
}

/* The record of `ino` that covers c->off (ex_covers), or where the next one starts.
 * No two overlap (extent.tla, NoOverlapWithinIno), so only the last that starts at
 * or before the offset can cover it. Under a pin two scans are two moments, and a
 * writer may have put a record in between: so each scan runs to the file's end and
 * reads one moment, and the answer is one scan's alone.
 * Where extents may overlap one that ends before the offset says nothing of those
 * that start before it: all that can reach the offset are asked, and the first of
 * them is read. At each offset that is one record, wherever a read begins. */
static stm_status ex_around(ex_scan_fn scan, const void *tree, uint64_t ino,
                            ex_around_ctx *c)
{
    c->ino = ino;
    for (uint64_t back = c->overlaps ? EX_REACH : EX_STEP;; ) {
        const uint64_t first = c->first = c->off > back ? c->off - back : 0u;
        ex_around_again(c);
        stm_status s = scan(tree, ino, first, c);
        if (s == STM_OK) s = c->err;
        if (s != STM_OK || c->met || first == 0u || back == EX_REACH) return s;
        back = back < EX_REACH / 8u ? back * 8u : EX_REACH;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (around_hook) around_hook(around_hook_arg);
#endif
    }
}

/* The live tree, under idx->lock. */
static stm_status ex_scan_live(const void *tree, uint64_t ino, uint64_t first,
                               ex_around_ctx *c)
{
    stm_extent_index *idx = (stm_extent_index *)tree;
    return ex_walk_locked(idx, c->ds, ino, first, UINT64_MAX, ex_around_cb,
                          c->over ? ex_scan_unreadable : NULL, c, ex_around_again);
}

static uint64_t ex_again_ns(void);

/* What is kept of `ds`, however old. NULL: nothing. */
static ex_damaged *ex_damaged_of(stm_extent_index *idx, uint64_t ds)
{
    for (size_t i = 0; i < EX_DAMAGED_KEPT; i++)
        if (idx->damaged[i].ds == ds) return &idx->damaged[i];
    return NULL;
}

static bool ex_damaged_lasts(const ex_damaged *d)
{
    return stm_mono_ns() - d->at < ex_again_ns();
}

/* The files of the nodes that `a` passed over, beside those of its dataset that are known. */
static void ex_damage_met(stm_extent_index *idx, const ex_around_ctx *a)
{
    if (a->bad_first > a->bad_last) return;
    ex_damaged *d = ex_damaged_of(idx, a->ds);
    if (!d) d = &idx->damaged[idx->damaged_next++ % EX_DAMAGED_KEPT];
    if (d->ds != a->ds || !ex_damaged_lasts(d))
        *d = (ex_damaged){ .ds = a->ds, .first = UINT64_MAX, .at = stm_mono_ns() };
    if (a->bad_first < d->first) d->first = a->bad_first;
    if (a->bad_last > d->last) d->last = a->bad_last;
}

/* ex_around in the live tree. A node that does not read has only its own records: one that
 * covers the offset is its answer, and what the node hid before the last that begins at or
 * before the offset ends before that one, but where extents overlap. A tree that reads
 * whole is asked without the engine's lock; near damage the first try would only meet it
 * once more, and read it under the caller's locks. Caller holds idx->lock. */
static stm_status ex_around_live(stm_extent_index *idx, uint64_t ino, ex_around_ctx *a)
{
    const ex_damaged *d = ex_damaged_of(idx, a->ds);
    const bool known = d && ino >= d->first && ino <= d->last && ex_damaged_lasts(d);
    if (!known) {
        const stm_status whole = ex_around(ex_scan_live, idx, ino, a);
        if (!stm_dataset_status_is_damage(whole)) return whole;
    }
    a->over = true;
    const stm_status s = ex_around(ex_scan_live, idx, ino, a);
    if (!known) ex_damage_met(idx, a);
    if (s != STM_OK || ex_covers(a)) return s;
    return a->overlaps ? a->passed : a->near;
}

/* Collect the records of (ds, ino) that overlap [off, end), for a change of the tree that
 * takes them out or puts others there: damage only where a node that may hold one does not
 * read. So a key in the range belongs into a node that does, unless one record covers all of
 * it (out->alone): then that is all there is, and only its own key's node is known to read.
 * Caller holds idx->lock. */
static stm_status ex_collect_touching_locked(stm_extent_index *idx, uint64_t ds,
                                             uint64_t ino, uint64_t off,
                                             uint64_t end, ex_collect_ctx *out)
{
    memset(out, 0, sizeof *out);
    ex_around_ctx a = ex_around_at(idx, ds, off);
    stm_status s = ex_around_live(idx, ino, &a);
    /* Where extents overlap, one that did not read may reach into the range too. */
    if (s == STM_OK && a.overlaps) s = a.passed;
    if (s != STM_OK) return s;
    if (ex_covers(&a) && !a.overlaps && end - a.last.off <= a.last.len) {
        out->records = malloc(sizeof *out->records);
        if (!out->records) return STM_ENOMEM;
        out->records[0] = a.last;
        out->n = out->cap = 1u;
        out->alone = true;
        return STM_OK;
    }
    const uint64_t first = ex_covers(&a) ? a.last.off : a.next;
    if (first >= end) return STM_OK;
    return ex_collect_range_locked(idx, ds, ino, first, end - 1u, 0u, out);
}

/* Damage where a node that may have a record of (ds, ino) from [off, end) does not read.
 * Asked before several are put there: a put itself waits at the root, and meets the node
 * only in a commit, which then fails. Caller holds idx->lock. */
static stm_status ex_range_reads_locked(stm_extent_index *idx, uint64_t ds, uint64_t ino,
                                        uint64_t off, uint64_t end)
{
    ex_collect_ctx c;
    memset(&c, 0, sizeof c);
    const stm_status s = ex_collect_range_locked(idx, ds, ino, off, end - 1u, 0u, &c);
    if (s == STM_OK) ex_collect_free(&c);
    return s;
}

/* stm_btree_engine_asks_again of the live tree; false too where there is none. Caller holds
 * idx->lock. */
static bool ex_asks_again_locked(stm_extent_index *idx, uint64_t ds, stm_status why)
{
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return false;
    for (uint32_t round = 0;;) {
        stm_ebr_enter(ebr);
        stm_btree_engine *eng = NULL;
        const stm_status s = ex_get_engine_pinned(idx, ebr, ds, &eng);
        const bool again = s == STM_OK && stm_btree_engine_asks_again(eng, why);
        stm_ebr_exit(ebr);
        if (s != STM_EBUSY) return again;
        stm_btree_engine_backoff(&round);
    }
}

bool stm_extent_range_is_lost(stm_extent_index *idx, uint64_t dataset_id, uint64_t ino,
                              uint64_t off, uint64_t end, stm_status why)
{
    if (!idx || dataset_id == 0 || ino == 0 || off >= end) return false;
    must_lock(&idx->lock);
    bool lost = idx->ds_idx != NULL && ex_asks_again_locked(idx, dataset_id, why);
    for (int reading = 0; lost && reading < 2; reading++) {
        ex_collect_ctx c;
        why = ex_collect_touching_locked(idx, dataset_id, ino, off, end, &c);
        /* A change in several pieces takes keys behind those of the one that covers it. */
        const bool further = why == STM_OK && c.alone;
        if (why == STM_OK) ex_collect_free(&c);
        if (further) why = ex_range_reads_locked(idx, dataset_id, ino, off, end);
        lost = ex_asks_again_locked(idx, dataset_id, why);
    }
    must_unlock(&idx->lock);
    return lost;
}

/* Within (ds, ino) — does any existing extent overlap [off, off+len)?
 * Caller holds idx->lock. */
static stm_status overlap_in_ino_locked(stm_extent_index *idx,
                                        uint64_t ds, uint64_t ino,
                                        uint64_t off, uint64_t len,
                                        bool *out_overlap) {
    *out_overlap = false;
    ex_collect_ctx c;
    stm_status cs = ex_collect_touching_locked(idx, ds, ino, off, off + len, &c);
    if (cs != STM_OK) return cs;
    *out_overlap = c.n != 0u;
    ex_collect_free(&c);
    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* Cross-pool walk over every PRESENT dataset's EXTENT subspace.        */
/*                                                                      */
/* Two-phase pattern (the LOAD-BEARING discipline of the per-dataset    */
/* port): phase 1 collects PRESENT dataset_ids inside                  */
/* stm_dataset_iter's callback (the iter holds dataset_idx's mutex     */
/* during the callback — calling stm_dataset_index_get_engine from     */
/* inside would re-enter the same mutex and EDEADLK abort under the    */
/* ERRORCHECK mutexattr). Phase 2 iterates the collected id buffer +    */
/* resolves + scans each engine.                                       */
/*                                                                      */
/* The walk's user callback is invoked per (ds, ino, off, decoded      */
/* record) tuple in dataset-id-ascending order, with the records       */
/* within each dataset in bytewise-key order. Returning non-zero from  */
/* the user cb terminates the walk early; the per-engine scan_range    */
/* also returns immediately on user-cb signal.                         */
/* ------------------------------------------------------------------ */

typedef int (*ex_global_record_cb)(uint64_t ds, uint64_t ino,
                                       uint64_t off,
                                       const stm_extent_record *r,
                                       void *ctx);

typedef struct {
    uint64_t *ids;
    size_t    n;
    size_t    cap;
    stm_status err;
} ex_ds_collect_ctx;

static bool ex_ds_collect_cb(const stm_dataset_entry *entry, void *ctx_) {
    ex_ds_collect_ctx *c = ctx_;
    if (entry == NULL) return true;
    if (c->n == c->cap) {
        if (c->cap > (SIZE_MAX / sizeof *c->ids) / 2u) {
            c->err = STM_ENOMEM;
            return false;
        }
        size_t new_cap = c->cap == 0 ? 8u : c->cap * 2u;
        uint64_t *na = realloc(c->ids, new_cap * sizeof *c->ids);
        if (!na) { c->err = STM_ENOMEM; return false; }
        c->ids = na;
        c->cap = new_cap;
    }
    c->ids[c->n++] = entry->id;
    return true;
}

typedef struct {
    ex_global_record_cb user_cb;
    void               *user_ctx;
    uint64_t            ds;            /* current engine's dataset id */
    int                 user_signal;   /* set if user cb returned non-zero */
    stm_status          err;
} ex_global_scan_ctx;

#ifdef STRATUM_BUILD_TESTING_HOOKS
static uint64_t   walk_fail_ds;
static unsigned   walk_fail_n;
static stm_status walk_fail;

void stm_extent_fail_walk_at_for_test(uint64_t ds, unsigned nth, stm_status fail) {
    walk_fail_ds = ds;
    walk_fail_n = nth;
    walk_fail = fail;
}
#endif

static int ex_global_scan_adapter(const void *k, size_t klen,
                                      const void *v, size_t vlen,
                                      void *ctx_) {
    ex_global_scan_ctx *gc = ctx_;
    uint64_t ino = 0, off = 0;
    stm_status ks = ex_decode_key(k, klen, &ino, &off);
    if (ks != STM_OK) { gc->err = ks; return 1; }
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    stm_status vs = ex_decode_value(v, vlen, gc->ds, ino, off, &r);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (walk_fail_n != 0 && gc->ds == walk_fail_ds && --walk_fail_n == 0) vs = walk_fail;
#endif
    if (vs != STM_OK) { gc->err = vs; return 1; }
    int rc = gc->user_cb(gc->ds, ino, off, &r, gc->user_ctx);
    if (rc != 0) {
        gc->user_signal = rc;
        return 1;            /* propagate stop to engine scanner */
    }
    return 0;
}

/* Walk every PRESENT dataset's engine over the EXTENT subspace
 * [tag||0||0 .. tag||MAX||MAX]. Caller holds idx->lock. */
/* `concurrent_retry` selects the phase-2 scan mode (CF-2d):
 *
 *   false — the serial scan_range (holds serial_mu per dataset
 *     walked). For the COLD accumulating walkers (global count,
 *     validate-collect) whose callbacks are NOT re-emission-safe (a
 *     re-walked dataset would double-count / double-collect); their
 *     rarity bounds the mini-suppression cost, the
 *     stm_xattr_list-fallback trade. Their callers hold fs->global or
 *     run at mount, which is what keeps the engine alive.
 *
 *   true — the CF-2c EBR-pinned trylocked scan, PER DATASET, a busy
 *     try backed off and gone again with no bound (btree_engine.h).
 *     REQUIRES a re-emission-safe callback: a try that finds serial_mu
 *     held re-walks THAT dataset from scratch,
 *     so the callback must accumulate monotonically / idempotently
 *     (ex_check_record_cb qualifies — it only ever sets
 *     collision = true / cohabit_ok = false). For the TESTING write
 *     oracle (any_paddr / cohabit on every extent insert + overwrite +
 *     reflink), where a serial whole-subspace walk would suppress the
 *     mini-consolidation under the pool. Also
 *     lookup_by_paddr, whose callback stops at its first match (a
 *     stopped scan returns STM_OK, so a match never comes from an
 *     attempt that went again) and whose caller holds no fs->global.
 *     Each attempt resolves the engine inside the pin that covers its
 *     scan, so the pin alone keeps a concurrently retired engine
 *     alive. */
/* Answers STM_OK to go on past dataset `ds`, whose walk failed with
 * damage `why`, or a status that ends the walk. */
typedef stm_status (*ex_damage_cb)(uint64_t ds, stm_status why, void *ctx);

/* A DAMAGED dataset (stm_dataset_index_mark_damaged) is never walked:
 * its tree is not read, and what a walk learns of the pool leaves its
 * records out; but with `marked`, by the root that the pool has for it: the
 * next open begins without marks. With `on_damage`, a dataset whose walk
 * fails with damage goes to it instead of ending the walk. `without` is one
 * that is not walked, 0 for none. */
static stm_status ex_global_walk_damage_locked(stm_extent_index *idx,
                                               uint64_t without, bool marked,
                                               ex_global_record_cb cb,
                                               void *ctx,
                                               bool concurrent_retry,
                                               ex_damage_cb on_damage,
                                               void *damage_ctx) {
    if (idx->ds_idx == NULL) return STM_EINVAL;

    /* Phase 1: collect PRESENT dataset ids. */
    ex_ds_collect_ctx dc = { .ids = NULL, .n = 0, .cap = 0, .err = STM_OK };
    stm_status is = stm_dataset_iter(idx->ds_idx, ex_ds_collect_cb, &dc);
    if (is != STM_OK || dc.err != STM_OK) {
        free(dc.ids);
        return is != STM_OK ? is : dc.err;
    }

    /* Phase 2: per-id resolve engine + scan_range over EXTENT subspace. */
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) {
        free(dc.ids);
        return k1 != STM_OK ? k1 : k2;
    }

    stm_ebr_thread *ebr = NULL;
    if (concurrent_retry) {
        ebr = stm_ebr_thread_current();
        if (!ebr) { free(dc.ids); return STM_ENOMEM; }
    }

    for (size_t i = 0; i < dc.n; i++) {
        uint64_t ds = dc.ids[i];
        const bool damaged = stm_dataset_index_damaged(idx->ds_idx, ds);
        if (ds == without || (damaged && !marked)) continue;
        ex_global_scan_ctx gc = { .user_cb = cb, .user_ctx = ctx,
                                    .ds = ds, .user_signal = 0,
                                    .err = STM_OK };
        stm_status ss;
        if (damaged) {
            stm_dataset_entry e;
            ss = stm_dataset_lookup(idx->ds_idx, ds, &e);
            if (ss == STM_ENOENT) continue;
            if (ss == STM_OK)
                ss = stm_dataset_index_scan_engine_range_at(
                        idx->ds_idx, ds, e.di_tree_root, e.di_root_gen,
                        e.di_root_csum, lo, EX_KEY_LEN, hi, EX_KEY_LEN,
                        ex_global_scan_adapter, &gc);
        } else if (!concurrent_retry) {
            stm_btree_engine *eng = NULL;
            stm_status es = ex_get_engine_locked(idx, ds, &eng);
            if (es == STM_ENOENT) continue;    /* concurrent destroy; skip */
            if (es != STM_OK) { free(dc.ids); return es; }
            ss = stm_btree_engine_scan_range(eng, lo, EX_KEY_LEN,
                                             hi, EX_KEY_LEN,
                                             ex_global_scan_adapter,
                                             &gc);
        } else {
            stm_status es = STM_OK;
            uint32_t round = 0;
            for (;;) {
                gc = (ex_global_scan_ctx){ .user_cb = cb, .user_ctx = ctx,
                                             .ds = ds, .user_signal = 0,
                                             .err = STM_OK };
                stm_btree_engine *eng = NULL;
                stm_ebr_enter(ebr);
                es = stm_dataset_index_get_engine_pinned(idx->ds_idx, ebr,
                                                         ds, &eng);
                ss = (es == STM_OK)
                   ? stm_btree_engine_scan_range_or_trylock(
                         eng, ebr, lo, EX_KEY_LEN, hi, EX_KEY_LEN,
                         ex_global_scan_adapter, &gc)
                   : es;
                stm_ebr_exit(ebr);
                if (ss != STM_EBUSY) break;
                stm_btree_engine_backoff(&round);
            }
            if (es == STM_ENOENT) continue;    /* concurrent destroy; skip */
        }
        if (ss != STM_OK || gc.err != STM_OK) {
            stm_status bad = ss != STM_OK ? ss : gc.err;
            if (on_damage && stm_dataset_status_is_damage(bad)) {
                bad = on_damage(ds, bad, damage_ctx);
                if (bad == STM_OK) continue;
            }
            free(dc.ids);
            return bad;
        }
        if (gc.user_signal != 0) break;        /* user requested stop */
    }

    free(dc.ids);
    return STM_OK;
}

static stm_status ex_global_walk_locked(stm_extent_index *idx,
                                        ex_global_record_cb cb,
                                        void *ctx,
                                        bool concurrent_retry) {
    return ex_global_walk_damage_locked(idx, 0u, false, cb, ctx, concurrent_retry,
                                        NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* Whole-pool paddr / cohabit / lookup_by_paddr helpers built on the   */
/* cross-pool walk.                                                     */
/* ------------------------------------------------------------------ */

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* The write-time freshness and cohabit oracle: TESTING builds only.
 *
 * A production write trusts the allocator for both: stm_alloc_reserve
 * hands out only a gap (no entry: a block with refcount >= 1, or PENDING
 * at 0, is never handed out -- allocator.tla NoDoubleAlloc), and a freed
 * block stays PENDING until a commit past its free gen, so what a record
 * named comes back only at a later gen (NoReuseInSameGen). The AEAD nonce
 * of a HOT extent has its write's serial besides, and needs neither
 * (data_nonce.tla). Every live
 * reference holds a count -- the write's reservation, a reflink's
 * stm_alloc_ref -- or is a clone's record of a block older than its
 * origin snapshot, whose count the origin's lineage holds while the
 * clone's snapshot is held (sync_record_holds_count); and a block a
 * snapshot still names keeps its count past the live drop
 * (sync_drop_paddr_locked lists or retains it, never frees it). This
 * walk never guarded
 * the nonce: sync_write_encrypt_store seals and stores the ciphertext
 * BEFORE the index insert runs it, so the walk could only find a double
 * allocation after the bytes were down, and it never saw snapshot
 * trees at all. Cohabit holds by construction: a reflink copies its
 * source record (paddrs, gen, key_id, origin) and stays inside one
 * dataset (stm_sync_reflink answers STM_EXDEV otherwise), and it seals
 * no bytes. What this asks of the first blocks, every mount on every
 * build asks of whole runs (ex_validate_cross_records), but on no device
 * that is being emptied, has left or is FAULTED.
 *
 * As an oracle it walks every tree that reads and passes over one that
 * does not: device damage is not the allocator bug it hunts, and a
 * write in one dataset must not fail for damage in another. It passes
 * over the written dataset too: a production write there checks only
 * the written file's records, and the oracle must not refuse a write
 * production would land. */
static stm_status ex_oracle_pass_damage(uint64_t ds, stm_status why,
                                        void *ctx) {
    (void)ds;
    (void)why;
    (void)ctx;
    return STM_OK;
}

typedef struct {
    /* paddr-uniqueness probe. */
    const uint64_t  *probe_paddrs;
    size_t           n_probe;
    /* Skip-record set: triples (ds, ino, off). The records being
     * dropped are excluded — overwrite may legitimately reuse a paddr
     * a to-be-dropped record holds because that paddr is queued for
     * return-to-allocator. NULL/0 means no skip set. */
    const uint64_t  *skip_keys;
    size_t           n_skip;
    bool             collision;
    /* cohabit probe: candidate tuple. */
    bool             cohabit_active;
    const uint64_t  *cand_paddrs;
    size_t           n_cand;
    uint64_t         cand_gen;
    uint64_t         cand_serial;
    uint64_t         cand_key_id;
    uint64_t         cand_origin_ds;
    uint64_t         cand_origin_ino;
    uint64_t         cand_origin_off;
    bool             cohabit_ok;
} ex_check_ctx;

static int ex_check_record_cb(uint64_t ds, uint64_t ino, uint64_t off,
                                  const stm_extent_record *r, void *ctx_) {
    ex_check_ctx *gc = ctx_;

    /* Check skip set. */
    bool skipped = false;
    if (gc->skip_keys && gc->n_skip > 0) {
        for (size_t si = 0; si < gc->n_skip; si++) {
            if (gc->skip_keys[si * 3 + 0] == ds &&
                gc->skip_keys[si * 3 + 1] == ino &&
                gc->skip_keys[si * 3 + 2] == off) {
                skipped = true;
                break;
            }
        }
    }

    /* Paddr-uniqueness probe (LiveReplicasDisjoint). */
    if (gc->probe_paddrs && !skipped) {
        for (uint8_t i = 0; i < r->n_replicas && !gc->collision; i++) {
            for (size_t k = 0; k < gc->n_probe; k++) {
                if (r->paddrs[i] == gc->probe_paddrs[k]) {
                    gc->collision = true;
                    break;
                }
            }
        }
    }

    /* Cohabit probe (SharedReplicasAreCohabit). */
    if (gc->cohabit_active && gc->cohabit_ok && !skipped) {
        bool any_share = false;
        for (uint8_t i = 0; i < r->n_replicas && !any_share; i++) {
            for (size_t k = 0; k < gc->n_cand; k++) {
                if (r->paddrs[i] == gc->cand_paddrs[k]) {
                    any_share = true;
                    break;
                }
            }
        }
        if (any_share) {
            if (r->n_replicas != (uint8_t)gc->n_cand) {
                gc->cohabit_ok = false;
            } else {
                bool whole_match = true;
                for (uint8_t i = 0; i < r->n_replicas && whole_match; i++) {
                    bool found = false;
                    for (size_t k = 0; k < gc->n_cand; k++) {
                        if (r->paddrs[i] == gc->cand_paddrs[k]) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) whole_match = false;
                }
                if (!whole_match) gc->cohabit_ok = false;
                /* The first is in the nonce. */
                else if (r->paddrs[0] != gc->cand_paddrs[0]) gc->cohabit_ok = false;
                else if (r->gen != gc->cand_gen) gc->cohabit_ok = false;
                else if (r->serial != gc->cand_serial) gc->cohabit_ok = false;
                else if (r->key_id != gc->cand_key_id) gc->cohabit_ok = false;
                else if (r->origin_dataset_id != gc->cand_origin_ds)  gc->cohabit_ok = false;
                else if (r->origin_ino        != gc->cand_origin_ino) gc->cohabit_ok = false;
                else if (r->origin_off        != gc->cand_origin_off) gc->cohabit_ok = false;
            }
        }
    }
    return 0;
}

/* Cross-pool paddr-uniqueness scan. Caller holds idx->lock. */
static stm_status any_paddr_in_use_global_locked(stm_extent_index *idx,
                                                  const uint64_t *paddrs,
                                                  size_t n,
                                                  const uint64_t *skip_keys,
                                                  size_t n_skip,
                                                  bool *out_collision) {
    *out_collision = false;
    ex_check_ctx gc = {0};
    gc.probe_paddrs = paddrs;
    gc.n_probe      = n;
    gc.skip_keys    = skip_keys;
    gc.n_skip       = n_skip;
    gc.cohabit_ok   = true;
    stm_status ss = ex_global_walk_damage_locked(idx, 0u, false, ex_check_record_cb,
                                                 &gc,
                                                 /*concurrent_retry=*/true,
                                                 ex_oracle_pass_damage,
                                                 NULL);
    if (ss != STM_OK) return ss;
    *out_collision = gc.collision;
    return STM_OK;
}

/* Cross-pool cohabit check. Caller holds idx->lock. */
static stm_status cohabit_check_global_locked(stm_extent_index *idx,
                                              const uint64_t *paddrs,
                                              size_t n_paddrs,
                                              uint64_t gen, uint64_t serial,
                                              uint64_t key_id,
                                              uint64_t origin_ds,
                                              uint64_t origin_ino,
                                              uint64_t origin_off,
                                              bool *out_ok) {
    *out_ok = true;
    ex_check_ctx gc = {0};
    gc.cohabit_active     = true;
    gc.cand_paddrs        = paddrs;
    gc.n_cand             = n_paddrs;
    gc.cand_gen           = gen;
    gc.cand_serial        = serial;
    gc.cand_key_id        = key_id;
    gc.cand_origin_ds     = origin_ds;
    gc.cand_origin_ino    = origin_ino;
    gc.cand_origin_off    = origin_off;
    gc.cohabit_ok         = true;
    stm_status ss = ex_global_walk_damage_locked(idx, 0u, false, ex_check_record_cb,
                                                 &gc,
                                                 /*concurrent_retry=*/true,
                                                 ex_oracle_pass_damage,
                                                 NULL);
    if (ss != STM_OK) return ss;
    *out_ok = gc.cohabit_ok;
    return STM_OK;
}
#endif /* STRATUM_BUILD_TESTING_HOOKS */

/* ------------------------------------------------------------------ */
/* Lifecycle.                                                          */
/* ------------------------------------------------------------------ */

stm_status stm_extent_index_create(uint64_t current_txg,
                                      stm_extent_index **out) {
    if (!out) return STM_EINVAL;
    *out = NULL;

    stm_extent_index *idx = calloc(1, sizeof(*idx));
    if (!idx) return STM_ENOMEM;

    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) {
        free(idx);
        return STM_ENOMEM;
    }
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK) != 0) {
        pthread_mutexattr_destroy(&attr);
        free(idx);
        return STM_ENOMEM;
    }
    int mr = pthread_mutex_init(&idx->lock, &attr);
    if (mr == 0) {
        mr = pthread_mutex_init(&idx->captured_lock, &attr);
        if (mr != 0) pthread_mutex_destroy(&idx->lock);
    }
    pthread_mutexattr_destroy(&attr);
    if (mr != 0) {
        free(idx);
        return STM_ENOMEM;
    }

    idx->current_txg = current_txg;
    *out = idx;
    return STM_OK;
}

void stm_extent_index_close(stm_extent_index *idx) {
    if (!idx) return;
    pthread_mutex_destroy(&idx->lock);
    pthread_mutex_destroy(&idx->captured_lock);
    /* 9.7-impl-1c-v: the per-dataset engines aren't ours to close —
     * they live on the borrowed ds_idx and are closed by
     * stm_dataset_index_close at its lifecycle end. We just drop the
     * borrowed pointer. */
    free(idx);
}

stm_status stm_extent_index_attach_dataset_index(stm_extent_index *idx,
                                                  stm_dataset_index *ds_idx) {
    if (!idx || !ds_idx) return STM_EINVAL;
    must_lock(ex_lock(idx));
    if (idx->ds_idx != NULL) {
        must_unlock(ex_lock(idx));
        return STM_EINVAL;
    }
    idx->ds_idx = ds_idx;
    must_unlock(ex_lock(idx));
    return STM_OK;
}

stm_status stm_extent_index_current_txg(const stm_extent_index *idx,
                                          uint64_t *out_txg) {
    if (!idx || !out_txg) return STM_EINVAL;
    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    *out_txg = idx->current_txg;
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_extent_index_advance_txg(stm_extent_index *idx,
                                          uint64_t new_txg) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    if (new_txg < idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    idx->current_txg = new_txg;
    must_unlock(&idx->lock);
    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* Writes — fresh extent / overwrite (drop overlap, insert new).        */
/* ------------------------------------------------------------------ */

stm_status stm_extent_write(stm_extent_index *idx,
                              uint64_t dataset_id, uint64_t ino,
                              uint64_t off, uint64_t len,
                              const uint64_t *paddrs, size_t n_paddrs,
                              uint64_t write_gen, uint64_t key_id) {
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (len == 0) return STM_EINVAL;
    if (!paddrs) return STM_EINVAL;
    if (!replica_set_is_valid(paddrs, n_paddrs)) return STM_EINVAL;
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (write_gen > idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

#ifdef STRATUM_BUILD_TESTING_HOOKS
    bool collision = false;
    stm_status ps = any_paddr_in_use_global_locked(idx, paddrs, n_paddrs,
                                                    NULL, 0, &collision);
    if (ps != STM_OK) {
        must_unlock(&idx->lock);
        return ps;
    }
    if (collision) {
        must_unlock(&idx->lock);
        return STM_EEXIST;
    }
#endif

    bool overlap = false;
    stm_status os = overlap_in_ino_locked(idx, dataset_id, ino, off, len,
                                            &overlap);
    if (os != STM_OK) {
        must_unlock(&idx->lock);
        return os;
    }
    if (overlap) {
        must_unlock(&idx->lock);
        return STM_EEXIST;
    }

    stm_extent_record rec = {
        .dataset_id = dataset_id, .ino = ino,
        .off = off, .len = len,
        .kind       = STM_EXTENT_KIND_HOT,
        .n_replicas = (uint8_t)n_paddrs,
        .gen = write_gen,
        .key_id = key_id,
        .origin_dataset_id = dataset_id,
        .origin_ino        = ino,
        .origin_off        = off,
        .link_gen          = write_gen,
    };
    for (size_t i = 0; i < n_paddrs; i++) rec.paddrs[i] = paddrs[i];
    stm_status pr = ex_engine_put(idx, &rec);
    must_unlock(&idx->lock);
    return pr;
}

stm_status stm_extent_overwrite(stm_extent_index *idx,
                                  uint64_t dataset_id, uint64_t ino,
                                  uint64_t off, uint64_t len,
                                  const uint64_t *new_paddrs,
                                  size_t n_new_paddrs,
                                  uint64_t write_gen, uint64_t key_id,
                                  uint64_t **out_dropped_paddrs,
                                  size_t *out_n_dropped) {
    stm_extent_piece one = { .off = off, .len = len, .paddrs = new_paddrs,
                             .n_paddrs = n_new_paddrs };
    return stm_extent_overwrite_pieces(idx, dataset_id, ino, &one, 1u,
                                       write_gen, key_id,
                                       out_dropped_paddrs, out_n_dropped, NULL);
}

static int ex_u64_cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* The piece starting at `off`, or n if none does (pieces ascend). */
static size_t ex_piece_at(const stm_extent_piece *pieces, size_t n,
                          uint64_t off) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (pieces[mid].off < off) lo = mid + 1u;
        else hi = mid;
    }
    return (lo < n && pieces[lo].off == off) ? lo : n;
}

stm_status stm_extent_overwrite_pieces(stm_extent_index *idx,
                                         uint64_t dataset_id, uint64_t ino,
                                         const stm_extent_piece *pieces,
                                         size_t n,
                                         uint64_t write_gen, uint64_t key_id,
                                         uint64_t **out_dropped_paddrs,
                                         size_t *out_n_dropped,
                                         uint64_t **out_dropped_gens) {
    if (!out_dropped_paddrs || !out_n_dropped) return STM_EINVAL;
    *out_dropped_paddrs = NULL;
    *out_n_dropped      = 0;
    if (out_dropped_gens) *out_dropped_gens = NULL;
    if (!idx || !pieces || n == 0) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    size_t total_new = 0;
    for (size_t k = 0; k < n; k++) {
        const stm_extent_piece *pc = &pieces[k];
        if (pc->len == 0) return STM_EINVAL;
        if (!pc->paddrs) return STM_EINVAL;
        if (!replica_set_is_valid(pc->paddrs, pc->n_paddrs)) return STM_EINVAL;
        if (pc->off > UINT64_MAX - pc->len) return STM_EOVERFLOW;
        if (k > 0 && pc->off != pieces[k - 1].off + pieces[k - 1].len)
            return STM_EINVAL;
        total_new += pc->n_paddrs;
    }
    const uint64_t off = pieces[0].off;
    const uint64_t len = pieces[n - 1].off + pieces[n - 1].len - off;

    /* Every new block, flattened: checked against itself (no block in two
     * pieces) and, in TESTING builds, against every other record in the
     * pool. */
    uint64_t *new_paddrs = malloc(total_new * sizeof *new_paddrs);
    if (!new_paddrs) return STM_ENOMEM;
    size_t ni = 0;
    for (size_t k = 0; k < n; k++)
        for (size_t r = 0; r < pieces[k].n_paddrs; r++)
            new_paddrs[ni++] = pieces[k].paddrs[r];
    if (n > 1u) {
        qsort(new_paddrs, total_new, sizeof *new_paddrs, ex_u64_cmp);
        for (size_t i = 1; i < total_new; i++) {
            if (new_paddrs[i] == new_paddrs[i - 1]) {
                free(new_paddrs);
                return STM_EINVAL;
            }
        }
    }

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        free(new_paddrs);
        return STM_EINVAL;
    }

    if (write_gen > idx->current_txg) {
        must_unlock(&idx->lock);
        free(new_paddrs);
        return STM_EINVAL;
    }

    ex_collect_ctx c;
    stm_status cs = ex_collect_touching_locked(idx, dataset_id, ino, off, off + len,
                                               &c);
    if (cs == STM_OK && c.alone && (n > 1u || off != c.records[0].off)) {
        cs = ex_range_reads_locked(idx, dataset_id, ino, off, off + len);
        if (cs != STM_OK) ex_collect_free(&c);
    }
    if (cs != STM_OK) {
        must_unlock(&idx->lock);
        free(new_paddrs);
        return cs;
    }

    /* Cycle check: no new paddr may equal any paddr in any to-be-
     * dropped record's replica set. */
    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *e = &c.records[i];
        for (size_t k = 0; k < total_new; k++) {
            for (uint8_t r = 0; r < e->n_replicas; r++) {
                if (e->paddrs[r] == new_paddrs[k]) {
                    ex_collect_free(&c);
                    must_unlock(&idx->lock);
                    free(new_paddrs);
                    return STM_EINVAL;
                }
            }
        }
    }

    const size_t n_drops = c.n;
    size_t total_drops = 0;
    for (size_t i = 0; i < c.n; i++) total_drops += c.records[i].n_replicas;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* The oracle's (ds, ino, off) skip-set: the records being dropped. */
    uint64_t *skip_keys = NULL;
    if (n_drops > 0) {
        skip_keys = malloc(n_drops * 3 * sizeof *skip_keys);
        if (!skip_keys) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            free(new_paddrs);
            return STM_ENOMEM;
        }
        size_t ski = 0;
        for (size_t i = 0; i < c.n; i++) {
            const stm_extent_record *e = &c.records[i];
            skip_keys[ski * 3 + 0] = e->dataset_id;
            skip_keys[ski * 3 + 1] = e->ino;
            skip_keys[ski * 3 + 2] = e->off;
            ski++;
        }
    }

    bool collision = false;
    stm_status ps = any_paddr_in_use_global_locked(idx, new_paddrs,
                                                    total_new,
                                                    skip_keys, n_drops,
                                                    &collision);
    free(skip_keys);
    if (ps != STM_OK || collision) {
        free(new_paddrs);
        ex_collect_free(&c);
        must_unlock(&idx->lock);
        if (ps != STM_OK) return ps;
        return STM_EEXIST;
    }
#endif
    free(new_paddrs);

    uint64_t *out_buf = NULL, *gen_buf = NULL;
    if (total_drops > 0) {
        out_buf = calloc(total_drops, sizeof(uint64_t));
        if (out_dropped_gens) gen_buf = calloc(total_drops, sizeof(uint64_t));
        if (!out_buf || (out_dropped_gens && !gen_buf)) {
            free(out_buf);
            free(gen_buf);
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_ENOMEM;
        }
    }

    size_t out_idx = 0;

    /* The puts go first, each replacing the record at its offset if any;
     * then the other overlapped records are deleted. After the first put
     * the index has changed: a later failure answers STM_EWEDGED with the
     * blocks of the records that did go. */
    size_t n_put = 0;
    stm_status pr = STM_OK;
    for (; n_put < n; n_put++) {
        const stm_extent_piece *pc = &pieces[n_put];
        stm_extent_record rec = {
            .dataset_id = dataset_id, .ino = ino,
            .off = pc->off, .len = pc->len,
            .kind       = STM_EXTENT_KIND_HOT,
            .n_replicas = (uint8_t)pc->n_paddrs,
            .gen = write_gen,
            .serial = pc->serial,
            .key_id = key_id,
            .origin_dataset_id = dataset_id,
            .origin_ino        = ino,
            .origin_off        = pc->off,
            .link_gen          = write_gen,
        };
        for (size_t i = 0; i < pc->n_paddrs; i++) rec.paddrs[i] = pc->paddrs[i];
        pr = ex_engine_put(idx, &rec);
        if (pr != STM_OK) break;
    }
    if (pr != STM_OK && n_put == 0) {
        free(out_buf);
        free(gen_buf);
        ex_collect_free(&c);
        must_unlock(&idx->lock);
        return pr;
    }

    stm_status last_ds = pr;
    for (size_t i = 0; i < n_drops; i++) {
        const stm_extent_record *e = &c.records[i];
        size_t at = ex_piece_at(pieces, n, e->off);
        if (at < n_put) {
            /* replaced by a put */
        } else if (pr != STM_OK) {
            continue;     /* the puts stopped: delete nothing more */
        } else {
            stm_status ds = ex_engine_del(idx, e->dataset_id, e->ino, e->off);
            if (ds != STM_OK) { last_ds = ds; continue; }
        }
        for (uint8_t r = 0; r < e->n_replicas; r++) {
            if (gen_buf) gen_buf[out_idx] = e->gen;
            out_buf[out_idx++] = e->paddrs[r];
        }
    }
    ex_collect_free(&c);

    *out_dropped_paddrs = out_buf;
    *out_n_dropped      = out_idx;
    if (out_dropped_gens) *out_dropped_gens = gen_buf;
    must_unlock(&idx->lock);
    return last_ds != STM_OK ? STM_EWEDGED : STM_OK;
}

/* ------------------------------------------------------------------ */
/* Predicate-drop driver — shared by truncate / delete_file /          */
/* truncate_into / punch_range.                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    bool       have_delete_all;
    uint64_t   threshold;        /* drop off ≥ threshold */
    bool       have_punch_range;
    uint64_t   punch_off;
    uint64_t   punch_end;
} ex_drop_pred;

/* The records that start where the predicate can match. Caller holds idx->lock. */
static stm_status ex_collect_for_pred_locked(stm_extent_index *idx, uint64_t ds,
                                             uint64_t ino, const ex_drop_pred *p,
                                             ex_collect_ctx *out) {
    if (p->have_delete_all) return ex_collect_in_ino_locked(idx, ds, ino, out);
    if (p->have_punch_range)
        return ex_collect_range_locked(idx, ds, ino, p->punch_off,
                                       p->punch_end - 1u, 0u, out);
    return ex_collect_range_locked(idx, ds, ino, p->threshold, UINT64_MAX, 0u, out);
}

static bool ex_drop_pred_matches(const ex_drop_pred *p,
                                  const stm_extent_record *e) {
    if (p->have_delete_all) return true;
    if (p->have_punch_range) {
        uint64_t e_end = e->off + e->len;
        return (e->off >= p->punch_off && e_end <= p->punch_end);
    }
    return e->off >= p->threshold;
}

static stm_status drop_by_predicate_locked(stm_extent_index *idx,
                                              uint64_t ds, uint64_t ino,
                                              const ex_drop_pred *pred,
                                              uint64_t **out_paddrs,
                                              size_t *out_n,
                                              uint64_t **out_gens) {
    *out_paddrs = NULL;
    *out_n      = 0;
    if (out_gens) *out_gens = NULL;

    ex_collect_ctx c;
    stm_status cs = ex_collect_for_pred_locked(idx, ds, ino, pred, &c);
    if (cs != STM_OK) return cs;

    size_t n_drops = 0;
    size_t total_replicas = 0;
    for (size_t i = 0; i < c.n; i++) {
        if (!ex_drop_pred_matches(pred, &c.records[i])) continue;
        n_drops++;
        total_replicas += c.records[i].n_replicas;
    }
    if (n_drops == 0) {
        ex_collect_free(&c);
        return STM_OK;
    }

    uint64_t *paddrs = NULL, *gens = NULL;
    if (total_replicas > 0) {
        paddrs = calloc(total_replicas, sizeof(uint64_t));
        if (out_gens) gens = calloc(total_replicas, sizeof(uint64_t));
        if (!paddrs || (out_gens && !gens)) {
            free(paddrs);
            free(gens);
            ex_collect_free(&c);
            return STM_ENOMEM;
        }
    }

    size_t pidx = 0, gone = 0;
    stm_status last_ds = STM_OK;
    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *e = &c.records[i];
        if (!ex_drop_pred_matches(pred, e)) continue;
        stm_status ds_ = ex_engine_del(idx, e->dataset_id, e->ino, e->off);
        if (ds_ != STM_OK) { last_ds = ds_; continue; }
        gone++;
        for (uint8_t r = 0; r < e->n_replicas; r++) {
            if (gens) gens[pidx] = e->gen;
            paddrs[pidx++] = e->paddrs[r];
        }
    }
    ex_collect_free(&c);

    /* No record gone: the index is unchanged, and the out-args stay NULL.
     * Some gone and one not: the drop is half done, so STM_EWEDGED with
     * the blocks of those that went. */
    if (last_ds != STM_OK && gone == 0) {
        free(paddrs);
        free(gens);
        return last_ds;
    }
    *out_paddrs = paddrs;
    *out_n      = pidx;
    if (out_gens) *out_gens = gens;
    return last_ds != STM_OK ? STM_EWEDGED : STM_OK;
}

static stm_status drop_by_predicate_into_locked(stm_extent_index *idx,
                                                  uint64_t ds, uint64_t ino,
                                                  const ex_drop_pred *pred,
                                                  size_t *drop_idx_buf,
                                                  size_t drop_idx_cap,
                                                  uint64_t *paddrs_buf,
                                                  size_t paddrs_cap,
                                                  size_t *out_n_dropped,
                                                  uint64_t *gens_buf) {
    *out_n_dropped = 0;

    ex_collect_ctx c;
    stm_status cs = ex_collect_for_pred_locked(idx, ds, ino, pred, &c);
    if (cs != STM_OK) return cs;

    size_t n_drops = 0;
    size_t total_replicas = 0;
    for (size_t i = 0; i < c.n; i++) {
        if (!ex_drop_pred_matches(pred, &c.records[i])) continue;
        if (n_drops >= drop_idx_cap) { ex_collect_free(&c); return STM_ERANGE; }
        drop_idx_buf[n_drops++] = i;
        total_replicas += c.records[i].n_replicas;
    }
    if (total_replicas > paddrs_cap) {
        ex_collect_free(&c);
        return STM_ERANGE;
    }
    if (n_drops == 0) {
        ex_collect_free(&c);
        return STM_OK;
    }

    size_t pidx = 0, gone = 0;
    stm_status last_ds = STM_OK;
    for (size_t i = 0; i < n_drops; i++) {
        const stm_extent_record *e = &c.records[drop_idx_buf[i]];
        stm_status ds_ = ex_engine_del(idx, e->dataset_id, e->ino, e->off);
        if (ds_ != STM_OK) { last_ds = ds_; continue; }
        gone++;
        for (uint8_t r = 0; r < e->n_replicas; r++) {
            if (gens_buf) gens_buf[pidx] = e->gen;
            paddrs_buf[pidx++] = e->paddrs[r];
        }
    }
    ex_collect_free(&c);
    /* As drop_by_predicate_locked: a half-done drop answers STM_EWEDGED. */
    *out_n_dropped = pidx;
    if (last_ds != STM_OK) return gone == 0 ? last_ds : STM_EWEDGED;
    return STM_OK;
}

stm_status stm_extent_truncate(stm_extent_index *idx,
                                  uint64_t dataset_id, uint64_t ino,
                                  uint64_t new_size,
                                  uint64_t **out_dropped_paddrs,
                                  size_t *out_n_dropped) {
    if (!out_dropped_paddrs || !out_n_dropped) return STM_EINVAL;
    *out_dropped_paddrs = NULL;
    *out_n_dropped      = 0;
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    ex_drop_pred pred = { .have_delete_all = false, .threshold = new_size,
                            .have_punch_range = false,
                            .punch_off = 0, .punch_end = 0 };
    stm_status rs = drop_by_predicate_locked(idx, dataset_id, ino, &pred,
                                                out_dropped_paddrs,
                                                out_n_dropped, NULL);
    must_unlock(&idx->lock);
    return rs;
}

stm_status stm_extent_drop_some(stm_extent_index *idx,
                                uint64_t dataset_id, uint64_t ino, size_t max,
                                stm_extent_record **out_recs, size_t *out_n) {
    if (!out_recs || !out_n) return STM_EINVAL;
    *out_recs = NULL;
    *out_n    = 0;
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    ex_collect_ctx c;
    stm_status s = max == 0u
        ? STM_OK : ex_collect_range_locked(idx, dataset_id, ino, 0u, UINT64_MAX,
                                           max, &c);
    if (s != STM_OK || max == 0u) {
        must_unlock(&idx->lock);
        return s;
    }
    size_t gone = 0;
    for (; gone < c.n; gone++) {
        s = ex_engine_del(idx, dataset_id, ino, c.records[gone].off);
        if (s != STM_OK) break;
    }
    must_unlock(&idx->lock);
    if (gone == 0u) {
        ex_collect_free(&c);
        return s;
    }
    *out_recs = c.records;
    *out_n    = gone;
    return s == STM_OK ? STM_OK : STM_EWEDGED;
}

stm_status stm_extent_truncate_peek(const stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t new_size,
                                       size_t *out_n_extents,
                                       size_t *out_n_replicas_total) {
    if (!out_n_extents || !out_n_replicas_total) return STM_EINVAL;
    *out_n_extents        = 0;
    *out_n_replicas_total = 0;
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }
    ex_collect_ctx c;
    stm_status cs = ex_collect_range_locked(m, dataset_id, ino, new_size,
                                            UINT64_MAX, 0u, &c);
    if (cs != STM_OK) {
        must_unlock(lock);
        return cs;
    }
    *out_n_extents = c.n;
    for (size_t i = 0; i < c.n; i++)
        *out_n_replicas_total += c.records[i].n_replicas;
    ex_collect_free(&c);
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_extent_truncate_into(stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t new_size,
                                       size_t *drop_idx_buf, size_t drop_idx_cap,
                                       uint64_t *paddrs_buf, size_t paddrs_cap,
                                       size_t *out_n_dropped,
                                       uint64_t *gens_buf) {
    if (!out_n_dropped) return STM_EINVAL;
    *out_n_dropped = 0;
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (drop_idx_cap > 0 && !drop_idx_buf) return STM_EINVAL;
    if (paddrs_cap   > 0 && !paddrs_buf)   return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    ex_drop_pred pred = { .have_delete_all = false, .threshold = new_size,
                            .have_punch_range = false,
                            .punch_off = 0, .punch_end = 0 };
    stm_status rs = drop_by_predicate_into_locked(idx, dataset_id, ino, &pred,
                                                     drop_idx_buf, drop_idx_cap,
                                                     paddrs_buf, paddrs_cap,
                                                     out_n_dropped, gens_buf);
    must_unlock(&idx->lock);
    return rs;
}

stm_status stm_extent_delete_file(stm_extent_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    uint64_t **out_dropped_paddrs,
                                    size_t *out_n_dropped) {
    if (!out_dropped_paddrs || !out_n_dropped) return STM_EINVAL;
    *out_dropped_paddrs = NULL;
    *out_n_dropped      = 0;
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    ex_drop_pred pred = { .have_delete_all = true, .threshold = 0,
                            .have_punch_range = false,
                            .punch_off = 0, .punch_end = 0 };
    stm_status rs = drop_by_predicate_locked(idx, dataset_id, ino, &pred,
                                                out_dropped_paddrs,
                                                out_n_dropped, NULL);
    must_unlock(&idx->lock);
    return rs;
}

stm_status stm_extent_punch_range(stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       uint64_t **out_dropped_paddrs,
                                       size_t *out_n_dropped_paddrs,
                                       uint64_t **out_dropped_gens) {
    if (out_dropped_paddrs) *out_dropped_paddrs = NULL;
    if (out_n_dropped_paddrs) *out_n_dropped_paddrs = 0;
    if (out_dropped_gens) *out_dropped_gens = NULL;
    if (!idx || !out_dropped_paddrs || !out_n_dropped_paddrs)
        return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (len == 0u) return STM_EINVAL;
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    uint64_t r_end = off + len;
    ex_collect_ctx c;
    stm_status cs = ex_collect_touching_locked(idx, dataset_id, ino, off, r_end,
                                               &c);
    if (cs != STM_OK) {
        must_unlock(&idx->lock);
        return cs;
    }
    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *e = &c.records[i];
        uint64_t e_end = e->off + e->len;
        bool fully_in = (e->off >= off && e_end <= r_end);
        if (!fully_in) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_ENOTSUPPORTED;
        }
    }
    ex_collect_free(&c);

    ex_drop_pred pred = { .have_delete_all = false, .threshold = 0,
                            .have_punch_range = true,
                            .punch_off = off, .punch_end = r_end };
    stm_status rs = drop_by_predicate_locked(idx, dataset_id, ino, &pred,
                                                out_dropped_paddrs,
                                                out_n_dropped_paddrs,
                                                out_dropped_gens);
    must_unlock(&idx->lock);
    return rs;
}

stm_status stm_extent_shift_range_keys(stm_extent_index *idx,
                                            uint64_t dataset_id, uint64_t ino,
                                            uint64_t cutoff,
                                            int64_t  delta,
                                            bool *out_torn,
                                            bool *out_moved) {
    if (out_moved) *out_moved = false;
    if (!idx || !out_torn) return STM_EINVAL;
    *out_torn = false;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (delta == 0) return STM_EINVAL;
    if (delta < 0 && cutoff < (uint64_t)(-delta)) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    ex_collect_ctx c;
    stm_status cs = ex_collect_touching_locked(
            idx, dataset_id, ino,
            delta < 0 ? cutoff - (uint64_t)(-delta) : cutoff, UINT64_MAX, &c);
    if (cs != STM_OK) {
        must_unlock(&idx->lock);
        return cs;
    }

    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *e = &c.records[i];
        uint64_t e_end = e->off + e->len;

        if (delta < 0) {
            if (e->off < cutoff) {          /* it reaches into the hole */
                ex_collect_free(&c);
                must_unlock(&idx->lock);
                return STM_ENOTSUPPORTED;
            }
        } else {
            uint64_t adelta = (uint64_t)delta;
            if (e->off < cutoff) {
                ex_collect_free(&c);
                must_unlock(&idx->lock);
                return STM_ENOTSUPPORTED;
            }
            if (e->off > UINT64_MAX - adelta) {
                ex_collect_free(&c);
                must_unlock(&idx->lock);
                return STM_EOVERFLOW;
            }
            if (e_end > UINT64_MAX - adelta) {
                ex_collect_free(&c);
                must_unlock(&idx->lock);
                return STM_EOVERFLOW;
            }
        }
    }

    /* Every moving record leaves its key before any lands on its new one:
     * a put is an upsert, so a record landing on the key of one still to
     * move would overwrite it, and that one's delete would then take the
     * record that landed. A failed delete puts back the records already taken
     * out, which one pass in order could not. A failed put leaves its
     * record out of the index: *out_torn tells the caller, which must stop
     * that state from committing. */
    size_t n_moving = 0;
    for (size_t i = 0; i < c.n; i++)
        if (c.records[i].off >= cutoff) n_moving++;
    size_t *moving = calloc(n_moving ? n_moving : 1u, sizeof *moving);
    if (!moving) {
        ex_collect_free(&c);
        must_unlock(&idx->lock);
        return STM_ENOMEM;
    }
    unsigned fail_del = 0u, fail_put = 0u;
    stm_status fail = STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    fail_del = idx->shift_fail_del;
    fail_put = idx->shift_fail_put;
    fail = idx->shift_fail;
    idx->shift_fail_del = 0u;
    idx->shift_fail_put = 0u;
#endif
    stm_status last_status = STM_OK;
    size_t n_out = 0;
    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *e = &c.records[i];
        if (e->off < cutoff) continue;
        stm_status ds_ = (fail_del == n_out + 1u)
            ? fail : ex_engine_del(idx, e->dataset_id, e->ino, e->off);
        if (ds_ != STM_OK) { last_status = ds_; break; }
        moving[n_out++] = i;
    }
    bool undo = (last_status != STM_OK);
    for (size_t k = 0; k < n_out; k++) {
        stm_extent_record nr = c.records[moving[k]];
        if (!undo) {
            if (delta < 0) nr.off -= (uint64_t)(-delta);
            else           nr.off += (uint64_t)delta;
        }
        stm_status ps = (fail_put != 0u && k + 1u >= fail_put)
            ? fail : ex_engine_put(idx, &nr);
        if (ps != STM_OK) {
            *out_torn = true;
            if (last_status == STM_OK) last_status = ps;
        }
    }
    if (out_moved) *out_moved = (last_status == STM_OK && n_out > 0u);
    free(moving);
    ex_collect_free(&c);
    must_unlock(&idx->lock);
    return last_status;
}

stm_status stm_extent_reflink(stm_extent_index *idx,
                                uint64_t dst_dataset_id, uint64_t dst_ino,
                                uint64_t dst_off, uint64_t len,
                                const uint64_t *paddrs, size_t n_paddrs,
                                uint64_t gen, uint64_t serial, uint64_t key_id,
                                uint64_t origin_dataset_id,
                                uint64_t origin_ino,
                                uint64_t origin_off,
                                uint64_t link_gen) {
    if (!idx) return STM_EINVAL;
    if (dst_dataset_id == 0 || dst_ino == 0) return STM_EINVAL;
    if (origin_dataset_id == 0 || origin_ino == 0) return STM_EINVAL;
    if (len == 0) return STM_EINVAL;
    if (!paddrs) return STM_EINVAL;
    if (!replica_set_is_valid(paddrs, n_paddrs)) return STM_EINVAL;
    if (dst_off > UINT64_MAX - len) return STM_EOVERFLOW;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (gen > idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (link_gen > idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    bool overlap = false;
    stm_status os = overlap_in_ino_locked(idx, dst_dataset_id, dst_ino,
                                            dst_off, len, &overlap);
    if (os != STM_OK) {
        must_unlock(&idx->lock);
        return os;
    }
    if (overlap) {
        must_unlock(&idx->lock);
        return STM_EEXIST;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    bool cohabit_ok = true;
    stm_status hs = cohabit_check_global_locked(idx, paddrs, n_paddrs,
                                                  gen, serial, key_id,
                                                  origin_dataset_id, origin_ino,
                                                  origin_off, &cohabit_ok);
    if (hs != STM_OK) {
        must_unlock(&idx->lock);
        return hs;
    }
    if (!cohabit_ok) {
        must_unlock(&idx->lock);
        return STM_EEXIST;
    }
#endif

    stm_extent_record rec = {
        .dataset_id = dst_dataset_id, .ino = dst_ino,
        .off = dst_off, .len = len,
        .kind       = STM_EXTENT_KIND_HOT,
        .n_replicas = (uint8_t)n_paddrs,
        .gen = gen,
        .serial = serial,
        .key_id = key_id,
        .origin_dataset_id = origin_dataset_id,
        .origin_ino        = origin_ino,
        .origin_off        = origin_off,
        .link_gen          = link_gen,
    };
    for (size_t i = 0; i < n_paddrs; i++) rec.paddrs[i] = paddrs[i];
    stm_status as = ex_engine_put(idx, &rec);
    must_unlock(&idx->lock);
    return as;
}

stm_status stm_extent_write_cold(stm_extent_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    uint64_t off, uint64_t len,
                                    const uint8_t content_hash[STM_EXTENT_HASH_LEN],
                                    uint64_t gen, uint64_t key_id,
                                    uint64_t origin_dataset_id,
                                    uint64_t origin_ino,
                                    uint64_t origin_off,
                                    uint64_t link_gen) {
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (origin_dataset_id == 0 || origin_ino == 0) return STM_EINVAL;
    if (len == 0) return STM_EINVAL;
    if (!content_hash) return STM_EINVAL;
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;
    bool any_nonzero = false;
    for (size_t i = 0; i < STM_EXTENT_HASH_LEN; i++) {
        if (content_hash[i] != 0) { any_nonzero = true; break; }
    }
    if (!any_nonzero) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (gen > idx->current_txg)         { must_unlock(&idx->lock); return STM_EINVAL; }
    if (link_gen > idx->current_txg)    { must_unlock(&idx->lock); return STM_EINVAL; }
    if (origin_off > UINT64_MAX - len)  { must_unlock(&idx->lock); return STM_EINVAL; }

    bool overlap = false;
    stm_status os = overlap_in_ino_locked(idx, dataset_id, ino, off, len,
                                            &overlap);
    if (os != STM_OK) {
        must_unlock(&idx->lock);
        return os;
    }
    if (overlap) {
        must_unlock(&idx->lock);
        return STM_EEXIST;
    }

    stm_extent_record rec = {
        .dataset_id = dataset_id, .ino = ino,
        .off = off, .len = len,
        .kind       = STM_EXTENT_KIND_COLD,
        .n_replicas = 0u,
        .gen        = gen,
        .key_id     = key_id,
        .origin_dataset_id = origin_dataset_id,
        .origin_ino        = origin_ino,
        .origin_off        = origin_off,
        .link_gen          = link_gen,
    };
    memcpy(rec.content_hash, content_hash, STM_EXTENT_HASH_LEN);

    stm_status as = ex_engine_put(idx, &rec);
    must_unlock(&idx->lock);
    return as;
}

stm_status stm_extent_migrate_to_cold(stm_extent_index *idx,
                                         uint64_t dataset_id, uint64_t ino,
                                         uint64_t off, uint64_t len,
                                         const uint8_t content_hash[STM_EXTENT_HASH_LEN],
                                         uint64_t gen, uint64_t key_id,
                                         uint64_t origin_dataset_id,
                                         uint64_t origin_ino,
                                         uint64_t origin_off,
                                         uint64_t link_gen,
                                         uint64_t out_paddrs[STM_EXTENT_MAX_REPLICAS],
                                         uint8_t  *out_n_replicas) {
    if (!out_paddrs || !out_n_replicas) return STM_EINVAL;
    *out_n_replicas = 0;
    for (size_t k = 0; k < STM_EXTENT_MAX_REPLICAS; k++) out_paddrs[k] = 0;

    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (origin_dataset_id == 0 || origin_ino == 0) return STM_EINVAL;
    if (len == 0) return STM_EINVAL;
    if (!content_hash) return STM_EINVAL;
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;
    if (origin_off > UINT64_MAX - len) return STM_EINVAL;
    bool any_nonzero = false;
    for (size_t i = 0; i < STM_EXTENT_HASH_LEN; i++) {
        if (content_hash[i] != 0) { any_nonzero = true; break; }
    }
    if (!any_nonzero) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (gen > idx->current_txg)      { must_unlock(&idx->lock); return STM_EINVAL; }
    if (link_gen > idx->current_txg) { must_unlock(&idx->lock); return STM_EINVAL; }

    stm_extent_record src;
    bool found = false;
    stm_status gs = ex_engine_get(idx, dataset_id, ino, off, &src, &found);
    if (gs != STM_OK) { must_unlock(&idx->lock); return gs; }
    if (!found) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (src.len != len) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (src.kind != STM_EXTENT_KIND_HOT) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (src.n_replicas < 1 || src.n_replicas > STM_EXTENT_MAX_REPLICAS) {
        must_unlock(&idx->lock);
        return STM_ECORRUPT;
    }

    *out_n_replicas = src.n_replicas;
    for (uint8_t r = 0; r < src.n_replicas; r++) {
        out_paddrs[r] = src.paddrs[r];
    }

    stm_extent_record cold_rec = {
        .dataset_id = dataset_id, .ino = ino,
        .off = off, .len = len,
        .kind       = STM_EXTENT_KIND_COLD,
        .n_replicas = 0u,
        .gen        = gen,
        .key_id     = key_id,
        .origin_dataset_id = origin_dataset_id,
        .origin_ino        = origin_ino,
        .origin_off        = origin_off,
        .link_gen          = link_gen,
    };
    memcpy(cold_rec.content_hash, content_hash, STM_EXTENT_HASH_LEN);

    stm_status ps = ex_engine_put(idx, &cold_rec);
    must_unlock(&idx->lock);
    return ps;
}

stm_status stm_extent_migrate_to_cold_chunked(
        stm_extent_index *idx,
        uint64_t dataset_id, uint64_t ino,
        uint64_t src_off, uint64_t src_len,
        const stm_extent_cold_chunk *chunks, size_t n_chunks,
        uint64_t src_gen, uint64_t src_key_id,
        uint64_t src_origin_dataset_id,
        uint64_t src_origin_ino,
        uint64_t src_origin_off,
        uint64_t link_gen,
        uint64_t out_paddrs[STM_EXTENT_MAX_REPLICAS],
        uint8_t  *out_n_replicas) {
    if (!out_paddrs || !out_n_replicas) return STM_EINVAL;
    *out_n_replicas = 0;
    for (size_t k = 0; k < STM_EXTENT_MAX_REPLICAS; k++) out_paddrs[k] = 0;

    if (!idx || !chunks) return STM_EINVAL;
    if (n_chunks == 0) return STM_EINVAL;
    if (n_chunks == 1) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (src_origin_dataset_id == 0 || src_origin_ino == 0) return STM_EINVAL;
    if (src_len == 0) return STM_EINVAL;
    if (src_off > UINT64_MAX - src_len) return STM_EOVERFLOW;
    if (src_origin_off > UINT64_MAX - src_len) return STM_EINVAL;

    uint64_t cursor = src_off;
    for (size_t i = 0; i < n_chunks; i++) {
        const stm_extent_cold_chunk *c = &chunks[i];
        if (c->len == 0) return STM_EINVAL;
        if (c->off != cursor) return STM_EINVAL;
        if (c->off > UINT64_MAX - c->len) return STM_EOVERFLOW;
        bool any_nonzero = false;
        for (size_t k = 0; k < STM_EXTENT_HASH_LEN; k++) {
            if (c->content_hash[k] != 0) { any_nonzero = true; break; }
        }
        if (!any_nonzero) return STM_EINVAL;
        cursor = c->off + c->len;
    }
    if (cursor != src_off + src_len) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (src_gen  > idx->current_txg) { must_unlock(&idx->lock); return STM_EINVAL; }
    if (link_gen > idx->current_txg) { must_unlock(&idx->lock); return STM_EINVAL; }

    stm_extent_record src;
    bool found = false;
    stm_status gs = ex_engine_get(idx, dataset_id, ino, src_off, &src, &found);
    if (gs != STM_OK) { must_unlock(&idx->lock); return gs; }
    if (!found) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (src.len != src_len) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (src.kind != STM_EXTENT_KIND_HOT) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (src.n_replicas < 1 || src.n_replicas > STM_EXTENT_MAX_REPLICAS) {
        must_unlock(&idx->lock);
        return STM_ECORRUPT;
    }
    gs = ex_range_reads_locked(idx, dataset_id, ino, src_off, src_off + src_len);
    if (gs != STM_OK) { must_unlock(&idx->lock); return gs; }

    *out_n_replicas = src.n_replicas;
    for (uint8_t r = 0; r < src.n_replicas; r++) {
        out_paddrs[r] = src.paddrs[r];
    }

    #define BUILD_COLD(i_)                                                     \
        ((stm_extent_record){                                                  \
            .dataset_id        = dataset_id,                                   \
            .ino               = ino,                                          \
            .off               = chunks[(i_)].off,                             \
            .len               = chunks[(i_)].len,                             \
            .kind              = STM_EXTENT_KIND_COLD,                         \
            .n_replicas        = 0u,                                           \
            .gen               = src_gen,                                      \
            .key_id            = src_key_id,                                   \
            .origin_dataset_id = src_origin_dataset_id,                        \
            .origin_ino        = src_origin_ino,                               \
            .origin_off        = src_origin_off + (chunks[(i_)].off - src_off),\
            .link_gen          = link_gen,                                     \
            .paddrs            = {0},                                          \
            .content_hash      = {0},                                          \
        })

    for (size_t i = 0; i < n_chunks; i++) {
        stm_extent_record ci = BUILD_COLD(i);
        memcpy(ci.content_hash, chunks[i].content_hash, STM_EXTENT_HASH_LEN);
        stm_status ps = ex_engine_put(idx, &ci);
        if (ps != STM_OK) {
            /* The first put replaced the HOT record: after it the index
             * is half migrated. */
            must_unlock(&idx->lock);
            return i == 0 ? ps : STM_EWEDGED;
        }
    }
    #undef BUILD_COLD

    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_extent_migrate_whole_ino_to_cold(
        stm_extent_index *idx,
        uint64_t dataset_id, uint64_t ino,
        const stm_extent_cold_chunk *chunks, size_t n_chunks,
        uint64_t key_id,
        uint64_t link_gen,
        uint64_t **out_dropped_paddrs,
        size_t *out_n_dropped_paddrs,
        uint64_t **out_dropped_gens) {
    if (out_dropped_paddrs)   *out_dropped_paddrs = NULL;
    if (out_n_dropped_paddrs) *out_n_dropped_paddrs = 0;
    if (out_dropped_gens)     *out_dropped_gens = NULL;

    if (!idx || !chunks || !out_dropped_paddrs || !out_n_dropped_paddrs)
        return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (n_chunks == 0) return STM_EINVAL;
    if (link_gen == 0) return STM_EINVAL;

    for (size_t i = 0; i < n_chunks; i++) {
        const stm_extent_cold_chunk *c = &chunks[i];
        if (c->len == 0) return STM_EINVAL;
        if (c->len > EX_LEN_MAX_24BIT) return STM_ERANGE;
        if (c->len % STM_UB_SIZE != 0) return STM_EINVAL;
        if (c->off > UINT64_MAX - c->len) return STM_EOVERFLOW;
        bool any_nonzero = false;
        for (size_t k = 0; k < STM_EXTENT_HASH_LEN; k++) {
            if (c->content_hash[k] != 0) { any_nonzero = true; break; }
        }
        if (!any_nonzero) return STM_EINVAL;
    }
    for (size_t i = 1; i < n_chunks; i++) {
        if (chunks[i].off != chunks[i - 1].off + chunks[i - 1].len)
            return STM_EINVAL;
    }

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (link_gen > idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    ex_collect_ctx c;
    stm_status cs = ex_collect_in_ino_locked(idx, dataset_id, ino, &c);
    if (cs != STM_OK) {
        must_unlock(&idx->lock);
        return cs;
    }

    uint64_t src_gen   = 0;
    uint64_t src_key_id = 0;
    uint64_t src_origin_ds  = 0;
    uint64_t src_origin_ino = 0;
    uint64_t first_off = 0;
    bool     first_off_set = false;
    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *r = &c.records[i];
        if (r->kind == STM_EXTENT_KIND_COLD) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_ENOTSUPPORTED;
        }
        if (r->kind != STM_EXTENT_KIND_HOT) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_ECORRUPT;
        }
        if (r->n_replicas < 1 || r->n_replicas > STM_EXTENT_MAX_REPLICAS) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_ECORRUPT;
        }
        if (!first_off_set) {
            first_off = r->off;
            first_off_set = true;
            src_gen        = r->gen;
            src_key_id     = r->key_id;
            src_origin_ds  = r->origin_dataset_id;
            src_origin_ino = r->origin_ino;
        }
    }
    if (c.n == 0) {
        ex_collect_free(&c);
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    /* Records of different transactions, keys or origins are legitimate:
     * the caller migrates them one by one instead. */
    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *r = &c.records[i];
        if (r->gen != src_gen || r->key_id != src_key_id ||
            r->origin_dataset_id != src_origin_ds ||
            r->origin_ino != src_origin_ino) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_ENOTSUPPORTED;
        }
    }

    first_off = c.records[0].off;

    uint64_t cumulative = first_off;
    for (size_t i = 0; i < c.n; i++) {
        if (c.records[i].off != cumulative) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_ENOTSUPPORTED;
        }
        if (cumulative > UINT64_MAX - c.records[i].len) {
            ex_collect_free(&c);
            must_unlock(&idx->lock);
            return STM_EOVERFLOW;
        }
        cumulative += c.records[i].len;
    }
    uint64_t total_len = cumulative - first_off;

    if (chunks[0].off != first_off) {
        ex_collect_free(&c);
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    uint64_t chunks_end = chunks[n_chunks - 1].off + chunks[n_chunks - 1].len;
    if (chunks_end != first_off + total_len) {
        ex_collect_free(&c);
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    size_t paddrs_n = 0;
    for (size_t i = 0; i < c.n; i++) paddrs_n += c.records[i].n_replicas;
    uint64_t *dropped = malloc(paddrs_n * sizeof(uint64_t));
    uint64_t *dgens = out_dropped_gens ? malloc(paddrs_n * sizeof(uint64_t)) : NULL;
    if (!dropped || (out_dropped_gens && !dgens)) {
        free(dropped);
        free(dgens);
        ex_collect_free(&c);
        must_unlock(&idx->lock);
        return STM_ENOMEM;
    }
    /* Delete every HOT record, then put the chunks. A failure before any
     * record went leaves the index unchanged; after, it is half migrated:
     * STM_EWEDGED, with the blocks of the records that went. */
    stm_status last_status = STM_OK;
    size_t pi = 0, gone = 0;
    for (size_t i = 0; i < c.n; i++) {
        const stm_extent_record *r = &c.records[i];
        stm_status ds_ = ex_engine_del(idx, r->dataset_id, r->ino, r->off);
        if (ds_ != STM_OK) { last_status = ds_; continue; }
        gone++;
        for (uint8_t k = 0; k < r->n_replicas; k++) {
            if (dgens) dgens[pi] = r->gen;
            dropped[pi++] = r->paddrs[k];
        }
    }

    for (size_t i = 0; i < n_chunks && last_status == STM_OK; i++) {
        stm_extent_record cold_rec;
        memset(&cold_rec, 0, sizeof cold_rec);
        cold_rec.dataset_id        = dataset_id;
        cold_rec.ino               = ino;
        cold_rec.off               = chunks[i].off;
        cold_rec.len               = chunks[i].len;
        cold_rec.kind              = STM_EXTENT_KIND_COLD;
        cold_rec.n_replicas        = 0;
        memcpy(cold_rec.content_hash, chunks[i].content_hash, STM_EXTENT_HASH_LEN);
        cold_rec.gen               = src_gen;
        cold_rec.key_id            = key_id;
        cold_rec.origin_dataset_id = dataset_id;
        cold_rec.origin_ino        = ino;
        cold_rec.origin_off        = chunks[i].off;
        cold_rec.link_gen          = link_gen;
        cold_rec.read_count        = 0;
        cold_rec.last_read_gen     = 0;
        stm_status ps = ex_engine_put(idx, &cold_rec);
        if (ps != STM_OK) last_status = ps;
    }

    ex_collect_free(&c);
    must_unlock(&idx->lock);

    if (last_status != STM_OK && gone == 0) {
        free(dropped);
        free(dgens);
        return last_status;
    }
    *out_dropped_paddrs   = dropped;
    *out_n_dropped_paddrs = pi;
    if (out_dropped_gens) *out_dropped_gens = dgens;
    return last_status != STM_OK ? STM_EWEDGED : STM_OK;
}

bool stm_extent_same_record(const stm_extent_record *a,
                            const stm_extent_record *b)
{
    if (a->dataset_id != b->dataset_id || a->ino != b->ino ||
        a->off != b->off || a->len != b->len || a->kind != b->kind ||
        a->n_replicas != b->n_replicas || a->gen != b->gen ||
        a->serial != b->serial || a->key_id != b->key_id ||
        a->origin_dataset_id != b->origin_dataset_id ||
        a->origin_ino != b->origin_ino || a->origin_off != b->origin_off ||
        a->link_gen != b->link_gen)
        return false;
    for (uint8_t i = 0; i < a->n_replicas && i < STM_EXTENT_MAX_REPLICAS; i++)
        if (a->paddrs[i] != b->paddrs[i]) return false;
    return memcmp(a->content_hash, b->content_hash,
                  sizeof a->content_hash) == 0;
}

stm_status stm_extent_promote_swap_to_hot(stm_extent_index *idx,
                                            uint64_t dataset_id, uint64_t ino,
                                            uint64_t off, uint64_t len,
                                            const stm_extent_record *expect,
                                            const uint64_t *new_paddrs,
                                            uint8_t n_replicas,
                                            uint64_t gen, uint64_t serial,
                                            uint64_t key_id,
                                            uint64_t origin_dataset_id,
                                            uint64_t origin_ino,
                                            uint64_t origin_off,
                                            uint64_t link_gen,
                                            uint8_t out_content_hash[STM_EXTENT_HASH_LEN])
{
    if (!out_content_hash) return STM_EINVAL;
    memset(out_content_hash, 0, STM_EXTENT_HASH_LEN);

    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (origin_dataset_id == 0 || origin_ino == 0) return STM_EINVAL;
    if (len == 0) return STM_EINVAL;
    if (!expect || expect->kind != STM_EXTENT_KIND_COLD ||
        expect->dataset_id != dataset_id || expect->ino != ino ||
        expect->off != off || expect->len != len)
        return STM_EINVAL;
    if (!new_paddrs) return STM_EINVAL;
    if (n_replicas < 1 || n_replicas > STM_EXTENT_MAX_REPLICAS) return STM_EINVAL;
    for (uint8_t i = 0; i < n_replicas; i++) {
        if (new_paddrs[i] == 0) return STM_EINVAL;
        for (uint8_t j = (uint8_t)(i + 1); j < n_replicas; j++) {
            if (new_paddrs[i] == new_paddrs[j]) return STM_EINVAL;
        }
    }
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;
    if (origin_off > UINT64_MAX - len) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (gen > idx->current_txg)      { must_unlock(&idx->lock); return STM_EINVAL; }
    if (link_gen > idx->current_txg) { must_unlock(&idx->lock); return STM_EINVAL; }

    stm_extent_record src;
    bool found = false;
    stm_status gs = ex_engine_get(idx, dataset_id, ino, off, &src, &found);
    if (gs != STM_OK) { must_unlock(&idx->lock); return gs; }
    if (!found) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    /* Another record moved here, or this one changed, since the caller
     * read `expect` (a shift moves records under this lock alone). */
    if (!stm_extent_same_record(expect, &src)) {
        must_unlock(&idx->lock);
        return STM_ESTALE;
    }

    memcpy(out_content_hash, src.content_hash, STM_EXTENT_HASH_LEN);

    stm_extent_record hot_rec = {
        .dataset_id = dataset_id, .ino = ino,
        .off = off, .len = len,
        .kind       = STM_EXTENT_KIND_HOT,
        .n_replicas = n_replicas,
        .gen        = gen,
        .serial     = serial,
        .key_id     = key_id,
        .origin_dataset_id = origin_dataset_id,
        .origin_ino        = origin_ino,
        .origin_off        = origin_off,
        .link_gen          = link_gen,
    };
    for (uint8_t r = 0; r < n_replicas; r++) {
        hot_rec.paddrs[r] = new_paddrs[r];
    }

    stm_status ps = ex_engine_put(idx, &hot_rec);
    must_unlock(&idx->lock);
    return ps;
}

stm_status stm_extent_promote_swap_to_hot_pieces(stm_extent_index *idx,
                                                 uint64_t dataset_id,
                                                 uint64_t ino,
                                                 uint64_t off, uint64_t len,
                                                 const stm_extent_record *expect,
                                                 const stm_extent_hot_piece *pieces,
                                                 size_t n_pieces,
                                                 uint8_t n_replicas,
                                                 uint64_t gen, uint64_t key_id,
                                                 uint64_t origin_dataset_id,
                                                 uint64_t origin_ino,
                                                 uint64_t origin_off,
                                                 uint64_t link_gen,
                                                 uint8_t out_content_hash[STM_EXTENT_HASH_LEN])
{
    if (!out_content_hash) return STM_EINVAL;
    memset(out_content_hash, 0, STM_EXTENT_HASH_LEN);
    if (!idx || !pieces) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (origin_dataset_id == 0 || origin_ino == 0) return STM_EINVAL;
    if (len == 0 || n_pieces < 1u) return STM_EINVAL;
    if (!expect || expect->kind != STM_EXTENT_KIND_COLD ||
        expect->dataset_id != dataset_id || expect->ino != ino ||
        expect->off != off || expect->len != len)
        return STM_EINVAL;
    if (n_replicas < 1 || n_replicas > STM_EXTENT_MAX_REPLICAS) return STM_EINVAL;
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;
    if (origin_off > UINT64_MAX - len) return STM_EINVAL;
    /* Each piece holds a byte at least, so n_pieces <= len. */
    uint64_t sum = 0;
    for (size_t p = 0; p < n_pieces; p++) {
        if (pieces[p].len == 0 || pieces[p].len > len - sum) return STM_EINVAL;
        sum += pieces[p].len;
        for (uint8_t i = 0; i < n_replicas; i++)
            if (pieces[p].paddrs[i] == 0) return STM_EINVAL;
    }
    if (sum != len) return STM_EINVAL;
    /* No block in two places: every paddr, flattened and sorted. */
    size_t total = n_pieces * (size_t)n_replicas;
    uint64_t *flat = malloc(total * sizeof *flat);
    if (!flat) return STM_ENOMEM;
    size_t fi = 0;
    for (size_t p = 0; p < n_pieces; p++)
        for (uint8_t i = 0; i < n_replicas; i++)
            flat[fi++] = pieces[p].paddrs[i];
    qsort(flat, total, sizeof *flat, ex_u64_cmp);
    for (size_t i = 1; i < total; i++) {
        if (flat[i] == flat[i - 1]) {
            free(flat);
            return STM_EINVAL;
        }
    }
    free(flat);
    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (gen > idx->current_txg)      { must_unlock(&idx->lock); return STM_EINVAL; }
    if (link_gen > idx->current_txg) { must_unlock(&idx->lock); return STM_EINVAL; }
    stm_extent_record src;
    bool found = false;
    stm_status gs = ex_engine_get(idx, dataset_id, ino, off, &src, &found);
    if (gs != STM_OK) { must_unlock(&idx->lock); return gs; }
    if (!found) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (!stm_extent_same_record(expect, &src)) {  /* as the one-piece swap */
        must_unlock(&idx->lock);
        return STM_ESTALE;
    }
    gs = ex_range_reads_locked(idx, dataset_id, ino, off, off + len);
    if (gs != STM_OK) { must_unlock(&idx->lock); return gs; }
    memcpy(out_content_hash, src.content_hash, STM_EXTENT_HASH_LEN);
    uint64_t at = 0;
    stm_status ps = STM_OK;
    for (size_t p = 0; p < n_pieces; p++) {
        stm_extent_record hot_rec = {
            .dataset_id = dataset_id, .ino = ino,
            .off = off + at, .len = pieces[p].len,
            .kind       = STM_EXTENT_KIND_HOT,
            .n_replicas = n_replicas,
            .gen        = gen,
            .serial     = pieces[p].serial,
            .key_id     = key_id,
            .origin_dataset_id = origin_dataset_id,
            .origin_ino        = origin_ino,
            .origin_off        = origin_off + at,
            .link_gen          = link_gen,
        };
        for (uint8_t r = 0; r < n_replicas; r++)
            hot_rec.paddrs[r] = pieces[p].paddrs[r];
        ps = ex_engine_put(idx, &hot_rec);
        if (ps != STM_OK) {
            if (p > 0) ps = STM_EWEDGED;
            break;
        }
        at += pieces[p].len;
    }
    must_unlock(&idx->lock);
    return ps;
}

stm_status stm_extent_record_promote_read_hit(stm_extent_index *idx,
                                                uint64_t dataset_id,
                                                uint64_t ino,
                                                uint64_t off,
                                                uint64_t current_gen,
                                                uint64_t decay_window)
{
    if (!idx) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    must_lock(&idx->lock);
    if (idx->ds_idx == NULL) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (current_gen > idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    ex_around_ctx a = ex_around_at(idx, dataset_id, off);
    stm_status cs = ex_around_live(idx, ino, &a);
    if (cs != STM_OK || !ex_covers(&a)) {
        must_unlock(&idx->lock);
        return cs;
    }
    stm_extent_record rec = a.last;

    if (rec.kind != STM_EXTENT_KIND_COLD) {
        must_unlock(&idx->lock);
        return STM_OK;
    }

    bool reset = false;
    if (rec.last_read_gen == 0u) {
        reset = true;
    } else if (current_gen < rec.last_read_gen) {
        reset = true;
    } else {
        uint64_t age = current_gen - rec.last_read_gen;
        if (age > decay_window) reset = true;
    }
    if (reset) {
        rec.read_count = 1u;
    } else if (rec.read_count < UINT32_MAX) {
        rec.read_count++;
    }
    rec.last_read_gen = current_gen;

    stm_status ps = ex_engine_put(idx, &rec);
    must_unlock(&idx->lock);
    return ps;
}

/* ------------------------------------------------------------------ */
/* Read paths.                                                         */
/* ------------------------------------------------------------------ */

static stm_status ex_answer(const ex_around_ctx *a, stm_status s,
                            stm_extent_record *out_extent, uint64_t *out_next) {
    if (s != STM_OK) return s;
    if (ex_covers(a)) {
        *out_extent = a->last;
        return STM_OK;
    }
    if (out_next) *out_next = a->next;
    return STM_ENOENT;
}

static stm_status ex_lookup_at_impl(const stm_extent_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    uint64_t off,
                                    stm_extent_record *out_extent,
                                    uint64_t *out_next) {
    if (!idx || !out_extent) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }

    ex_around_ctx a = ex_around_at(idx, dataset_id, off);
    stm_status cs = ex_around_live(m, ino, &a);
    must_unlock(lock);
    return ex_answer(&a, cs, out_extent, out_next);
}

stm_status stm_extent_lookup_at(const stm_extent_index *idx,
                                   uint64_t dataset_id, uint64_t ino,
                                   uint64_t off,
                                   stm_extent_record *out_extent) {
    return ex_lookup_at_impl(idx, dataset_id, ino, off, out_extent, NULL);
}

stm_status stm_extent_lookup_or_next(const stm_extent_index *idx,
                                     uint64_t dataset_id, uint64_t ino,
                                     uint64_t off,
                                     stm_extent_record *out_extent,
                                     uint64_t *out_next) {
    if (!out_next) return STM_EINVAL;
    *out_next = UINT64_MAX;
    return ex_lookup_at_impl(idx, dataset_id, ino, off, out_extent, out_next);
}

/* 9.8-LF-3b: the same lookup inside the caller's EBR pin, without this index's
 * lock. The answer is that of one moment of the tree. A write that replaces records
 * by several is several moments: a reader beside one asks again (fs_read, by the
 * dirty buffer's mark). */
typedef struct {
    stm_btree_engine *eng;
    stm_ebr_thread   *ebr;
} ex_pinned_tree;

static stm_status ex_scan_pinned(const void *tree, uint64_t ino, uint64_t first,
                                 ex_around_ctx *c)
{
    const ex_pinned_tree *t = tree;
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status s = ex_range_keys(ino, first, UINT64_MAX, lo, hi);
    return s != STM_OK ? s
         : stm_btree_engine_scan_moment_or_trylock(t->eng, t->ebr, lo, EX_KEY_LEN,
                                                   hi, EX_KEY_LEN, ex_around_cb,
                                                   ex_around_again, c);
}

static stm_status ex_lookup_at_concurrent_impl(const stm_extent_index *idx,
                                               stm_ebr_thread *ebr,
                                               uint64_t dataset_id,
                                               uint64_t ino, uint64_t off,
                                               stm_extent_record *out_extent,
                                               uint64_t *out_next) {
    if (!idx || !ebr || !out_extent) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) return STM_EINVAL;

    stm_btree_engine *eng = NULL;
    stm_status es = stm_dataset_index_get_engine_pinned(m->ds_idx, ebr,
                                                        dataset_id, &eng);
    if (es != STM_OK) {
        if (es == STM_ENOENT) return STM_ENOENT;   /* dataset absent → hole */
        return es;
    }

    const ex_pinned_tree tree = { .eng = eng, .ebr = ebr };
    ex_around_ctx c = ex_around_at(idx, dataset_id, off);
    return ex_answer(&c, ex_around(ex_scan_pinned, &tree, ino, &c), out_extent,
                     out_next);
}

stm_status stm_extent_lookup_at_concurrent(const stm_extent_index *idx,
                                              stm_ebr_thread *ebr,
                                              uint64_t dataset_id, uint64_t ino,
                                              uint64_t off,
                                              stm_extent_record *out_extent) {
    return ex_lookup_at_concurrent_impl(idx, ebr, dataset_id, ino, off,
                                        out_extent, NULL);
}

stm_status stm_extent_lookup_or_next_concurrent(const stm_extent_index *idx,
                                                stm_ebr_thread *ebr,
                                                uint64_t dataset_id,
                                                uint64_t ino, uint64_t off,
                                                stm_extent_record *out_extent,
                                                uint64_t *out_next) {
    if (!out_next) return STM_EINVAL;
    *out_next = UINT64_MAX;
    return ex_lookup_at_concurrent_impl(idx, ebr, dataset_id, ino, off,
                                        out_extent, out_next);
}

typedef struct {
    uint64_t           probe;
    stm_extent_record  hit;
    bool               found;
} ex_paddr_lookup_ctx;

#ifdef STRATUM_BUILD_TESTING_HOOKS
static stm_extent_paddr_walk_hook paddr_walk_hook;
static void *paddr_walk_hook_arg;

void stm_extent_set_paddr_walk_hook_for_test(stm_extent_paddr_walk_hook fn,
                                             void *arg)
{
    paddr_walk_hook = fn;
    paddr_walk_hook_arg = arg;
}

void stm_extent_set_walk_hook_for_test(stm_extent_walk_hook fn, void *arg)
{
    walk_hook = fn;
    walk_hook_arg = arg;
}

void stm_extent_fail_next_shift_for_test(stm_extent_index *idx,
                                         unsigned del_n, unsigned put_n,
                                         stm_status fail)
{
    if (!idx) return;
    must_lock(&idx->lock);
    idx->shift_fail_del = del_n;
    idx->shift_fail_put = put_n;
    idx->shift_fail = fail;
    must_unlock(&idx->lock);
}

void stm_extent_fail_next_delete_for_test(stm_extent_index *idx,
                                          unsigned del_n, stm_status fail)
{
    if (!idx) return;
    must_lock(&idx->lock);
    idx->del_fail_n = del_n;
    idx->del_fail = fail;
    must_unlock(&idx->lock);
}

void stm_extent_fail_next_put_for_test(stm_extent_index *idx,
                                       unsigned put_n, stm_status fail)
{
    if (!idx) return;
    must_lock(&idx->lock);
    idx->put_fail_n = put_n;
    idx->put_fail = fail;
    must_unlock(&idx->lock);
}

stm_status stm_extent_put_for_test(stm_extent_index *idx,
                                   const stm_extent_record *rec)
{
    if (!idx || !rec) return STM_EINVAL;
    must_lock(&idx->lock);
    const stm_status s = ex_engine_put(idx, rec);
    must_unlock(&idx->lock);
    return s;
}

void stm_extent_fail_next_count_for_test(stm_extent_index *idx,
                                         stm_status fail)
{
    if (!idx) return;
    must_lock(&idx->lock);
    idx->count_fail = fail;
    must_unlock(&idx->lock);
}
#endif

static int ex_paddr_lookup_cb(uint64_t ds, uint64_t ino, uint64_t off,
                                const stm_extent_record *r, void *ctx_) {
    (void)ino; (void)off;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (paddr_walk_hook) paddr_walk_hook(ds, paddr_walk_hook_arg);
#else
    (void)ds;
#endif
    ex_paddr_lookup_ctx *p = ctx_;
    for (uint8_t i = 0; i < r->n_replicas; i++) {
        if (r->paddrs[i] == p->probe) {
            p->hit = *r;
            p->found = true;
            return 1;        /* stop */
        }
    }
    return 0;
}

stm_status stm_extent_lookup_by_paddr(const stm_extent_index *idx,
                                          uint64_t paddr,
                                          stm_extent_record *out_extent) {
    if (!idx || !out_extent) return STM_EINVAL;
    if (paddr == 0) return STM_EINVAL;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }

    ex_paddr_lookup_ctx lc = { .probe = paddr, .hit = {0}, .found = false };
    stm_status ss = ex_global_walk_locked(m, ex_paddr_lookup_cb, &lc,
                                           /*concurrent_retry=*/true);
    must_unlock(lock);
    if (ss != STM_OK) return ss;
    if (!lc.found) return STM_ENOENT;
    *out_extent = lc.hit;
    return STM_OK;
}

/* stm_extent_iter, or with `range` the extents that overlap [range[0], range[1]). */
static stm_status ex_iter_ino(const stm_extent_index *idx, uint64_t dataset_id,
                              uint64_t ino, const uint64_t *range,
                              stm_extent_iter_cb cb, void *ctx) {
    if (!idx || !cb) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }

    ex_collect_ctx c;
    stm_status cs = range ? ex_collect_touching_locked(m, dataset_id, ino,
                                                       range[0], range[1], &c)
                          : ex_collect_in_ino_locked(m, dataset_id, ino, &c);
    if (cs != STM_OK) {
        must_unlock(lock);
        return cs;
    }
    for (size_t i = 0; i < c.n; i++) {
        if (!cb(&c.records[i], ctx)) break;
    }
    ex_collect_free(&c);
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_extent_iter(const stm_extent_index *idx,
                              uint64_t dataset_id, uint64_t ino,
                              stm_extent_iter_cb cb, void *ctx) {
    return ex_iter_ino(idx, dataset_id, ino, NULL, cb, ctx);
}

stm_status stm_extent_iter_touching(const stm_extent_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    uint64_t off, uint64_t end,
                                    stm_extent_iter_cb cb, void *ctx) {
    if (off >= end) return STM_OK;
    return ex_iter_ino(idx, dataset_id, ino, (const uint64_t[2]){ off, end }, cb, ctx);
}

/* Hands the collected records to `cb`, in (ino, off) order as they came, and frees
 * them. */
static void ex_iter_emit(ex_collect_ctx *c, stm_extent_iter_cb cb, void *ctx) {
    for (size_t i = 0; i < c->n; i++) {
        if (!cb(&c->records[i], ctx)) break;
    }
    free(c->records);
}

/* Every caller today holds fs->global, which no retire runs beside. A walk
 * outside it is safe too, and the race tests drive one beside a rollback's,
 * a destroy's and an unwound create's retire. Each attempt resolves the
 * engine inside the pin that covers its scan, and the retire frees it only
 * past that pin; the index's lock keeps extent writers out, so the walk sees
 * every extent op whole. A retired engine still reads whole: a node a retirer
 * lets go is stamped with the current gen and can be given out again only by
 * the commit after next, which cannot start while the next one waits at its
 * txg advance for this lock. A failed walk is walked once more before its
 * error stands: a dataset destroyed under it is found gone, which is a
 * dataset with no records, as one destroyed before the walk began, and a tree
 * replaced under it is read whole. A second failure is a read or decode error
 * of the walk's own, and stands. A seal is waited out apart from that, by
 * the trylocked scan and the backoff, with no bound. */
stm_status stm_extent_iter_ds(const stm_extent_index *idx,
                                  uint64_t dataset_id,
                                  stm_extent_iter_cb cb, void *ctx) {
    if (!idx || !cb) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;

    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }

    ex_collect_ctx c;
    memset(&c, 0, sizeof c);
    stm_status ss = STM_EBUSY;
    uint32_t round = 0;
    unsigned failed = 0;
    bool gone = false;
    for (;;) {
        /* A partial collect from the attempt before would be emitted twice. */
        free(c.records);
        memset(&c, 0, sizeof c);
        c.ds = dataset_id;
        stm_btree_engine *eng = NULL;
        stm_ebr_enter(ebr);
        stm_status rs = ex_get_engine_pinned(m, ebr, dataset_id, &eng);
        if (rs == STM_OK) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
            c.eng = eng;
#endif
            ss = stm_btree_engine_scan_range_or_trylock(eng, ebr,
                                                        lo, EX_KEY_LEN,
                                                        hi, EX_KEY_LEN,
                                                        ex_collect_cb, &c);
            if (ss == STM_OK) ss = c.err;
        }
        stm_ebr_exit(ebr);
        if (rs != STM_OK) { ss = rs; gone = rs == STM_ENOENT; break; }
        if (ss == STM_OK) break;
        if (ss != STM_EBUSY && ++failed > 1u) break;
        stm_btree_engine_backoff(&round);
    }
    if (gone) {
        memset(&c, 0, sizeof c);
        ss = STM_OK;
    }
    if (ss != STM_OK) {
        free(c.records);
        must_unlock(lock);
        return ss;
    }
    ex_iter_emit(&c, cb, ctx);
    must_unlock(lock);
    return STM_OK;
}

/* Records one slice of the COLD scan reads inside its EBR pin; the next
 * slice takes a fresh pin and resolves the engine again. */
#define EX_COLD_SLICE_RECORDS 256u

/* Slices of stm_extent_ds_has_cold in a row that met a retired engine's
 * reused node with no record read past between them. */
#define EX_COLD_STALE_MAX 64u

#ifdef STRATUM_BUILD_TESTING_HOOKS
static _Atomic(uint32_t) cold_slice_for_test;

void stm_extent_set_cold_slice_for_test(uint32_t records)
{
    atomic_store(&cold_slice_for_test, records);
}
#endif

typedef struct {
    uint64_t   ds;
    uint32_t   slice;        /* records the slice may read */
    uint32_t   n;            /* records it read past */
    bool       found;
    bool       have_last;
    uint8_t    last[EX_KEY_LEN];
    stm_status err;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    const stm_btree_engine *eng;
#endif
} ex_find_cold_ctx;

static int ex_find_cold_cb(const void *k, size_t klen,
                           const void *v, size_t vlen, void *ctx_) {
    ex_find_cold_ctx *c = ctx_;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (walk_hook) {
        stm_status hs = walk_hook(c->ds, c->eng, walk_hook_arg);
        if (hs != STM_OK) { c->err = hs; return 1; }
    }
#endif
    uint64_t ino = 0, off = 0;
    stm_status ks = ex_decode_key(k, klen, &ino, &off);
    if (ks != STM_OK) { c->err = ks; return 1; }
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    stm_status vs = ex_decode_value(v, vlen, c->ds, ino, off, &r);
    if (vs != STM_OK) { c->err = vs; return 1; }
    if (r.kind == STM_EXTENT_KIND_COLD) {
        c->found = true;
        return 1;
    }
    memcpy(c->last, k, EX_KEY_LEN);
    c->have_last = true;
    return ++c->n >= c->slice;
}

/* The key after `k` among keys of its length, in the engine's order (bytes
 * compared as unsigned); false past the last. */
static bool ex_key_after(uint8_t k[EX_KEY_LEN]) {
    for (size_t i = EX_KEY_LEN; i-- > 0;) {
        if (++k[i] != 0u) return true;
    }
    return false;
}

/* The login's promote asks this with no fs lock, and it takes no index lock
 * either: extent writers, commits and the engine's retirers (a destroy, a
 * rollback's swap, a close) never wait for it. It reads the engine in slices,
 * each inside an EBR pin of its own that it resolves the engine in, from the
 * key after the last one the slice before it read past; so the pin is short
 * however large the dataset, and an engine retired under one slice is read
 * no further than that slice's end. A retired engine's nodes go back to the
 * pool, which can give one out again from the commit after next, with no
 * regard for pins (only a full reserve's early reuse waits for them, and
 * not past 50 ms), so a slice that spans two commits after the retire can
 * meet one rewritten. Every node a read loads is checked against the
 * checksum its parent (or the root pointer) holds before it is decrypted,
 * so that read fails STM_ECORRUPT: from a retired engine the scan resolves
 * the engine again and reads on from where it was, and from a live one
 * (which heals a rewritten node inside its read) the failure stands. A
 * dataset that is gone holds no COLD record. */
stm_status stm_extent_ds_has_cold(const stm_extent_index *idx,
                                  uint64_t dataset_id, bool *out_has) {
    if (out_has) *out_has = false;
    if (!idx || !out_has || dataset_id == 0) return STM_EINVAL;

    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    /* Bound once, at the sync's open, before the index is shared. */
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) return STM_EINVAL;
    uint32_t slice = EX_COLD_SLICE_RECORDS;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    uint32_t ts = atomic_load(&cold_slice_for_test);
    if (ts != 0u) slice = ts;
#endif

    /* Waits, and stale reads, since the last record read past. */
    uint32_t round = 0, stale = 0;
    for (;;) {
        ex_find_cold_ctx c;
        memset(&c, 0, sizeof c);
        c.ds = dataset_id;
        c.slice = slice;
        bool retired = false;
        stm_status ss;
        stm_ebr_enter(ebr);
        stm_btree_engine *eng = NULL;
        stm_status es = ex_get_engine_pinned(m, ebr, dataset_id, &eng);
        if (es == STM_OK) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
            c.eng = eng;
#endif
            ss = stm_btree_engine_scan_range_or_trylock(eng, ebr,
                                                        lo, EX_KEY_LEN,
                                                        hi, EX_KEY_LEN,
                                                        ex_find_cold_cb, &c);
            if (ss == STM_OK) ss = c.err;
            if (ss == STM_ECORRUPT) retired = stm_btree_engine_retired(eng);
        } else {
            ss = es;
        }
        stm_ebr_exit(ebr);
        if (es == STM_ENOENT) return STM_OK;
        if (c.found) {
            *out_has = true;
            return STM_OK;
        }
        if (c.have_last) {
            memcpy(lo, c.last, EX_KEY_LEN);
            if (!ex_key_after(lo)) return STM_OK;
            round = 0;
            stale = 0;
        }
        if (ss == STM_OK) {
            if (c.n < slice) return STM_OK;
            continue;
        }
        if (ss != STM_EBUSY && (!retired || ++stale >= EX_COLD_STALE_MAX))
            return ss;
        stm_btree_engine_backoff(&round);
    }
}

/* A captured tree changes only when its snapshot is deleted, which the
 * caller keeps out for the walk (a send's long hold), so the walk takes
 * neither this index's lock nor the dataset index's: extent writers, engine
 * resolves and commits go on beside it. */
stm_status stm_extent_iter_ds_at(stm_extent_index *idx, uint64_t dataset_id,
                                 uint64_t root_paddr, uint64_t root_gen,
                                 const uint8_t root_csum[32],
                                 stm_extent_iter_cb cb, void *ctx) {
    if (!idx || !cb) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;

    stm_dataset_index *ds_idx = ex_ds_idx(idx);
    if (ds_idx == NULL) return STM_EINVAL;

    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;

    ex_collect_ctx c;
    memset(&c, 0, sizeof c);
    c.ds = dataset_id;
    stm_status ss = stm_dataset_index_scan_engine_range_at(
            ds_idx, dataset_id, root_paddr, root_gen, root_csum,
            lo, EX_KEY_LEN, hi, EX_KEY_LEN, ex_collect_cb, &c);
    if (ss != STM_OK || c.err != STM_OK) {
        free(c.records);
        return ss != STM_OK ? ss : c.err;
    }

    ex_iter_emit(&c, cb, ctx);
    return STM_OK;
}

typedef struct {
    size_t n;
} ex_count_ctx;

static int ex_count_cb_g(uint64_t ds, uint64_t ino, uint64_t off,
                          const stm_extent_record *r, void *ctx_) {
    (void)ds; (void)ino; (void)off; (void)r;
    ex_count_ctx *cx = ctx_;
    cx->n++;
    return 0;
}

stm_status stm_extent_count(const stm_extent_index *idx,
                               size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    *out_count = 0;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }

    ex_count_ctx cc = { .n = 0 };
    stm_status ss = ex_global_walk_locked(m, ex_count_cb_g, &cc,
                                           /*concurrent_retry=*/false);
    must_unlock(lock);
    if (ss != STM_OK) return ss;
    *out_count = cc.n;
    return STM_OK;
}

typedef struct {
    size_t     n, limit;
    uint64_t   last;            /* the offset of the last one counted */
    stm_status err;
} ex_count_upto_ctx;

static int ex_count_upto_cb(const void *k, size_t klen,
                            const void *v, size_t vlen, void *ctx_)
{
    ex_count_upto_ctx *c = ctx_;
    (void)v;
    (void)vlen;
    uint64_t ino = 0, off = 0;
    stm_status ks = ex_decode_key(k, klen, &ino, &off);
    if (ks != STM_OK) { c->err = ks; return 1; }
    c->last = off;
    return ++c->n >= c->limit;
}

static void ex_count_upto_again(void *ctx)
{
    ex_count_upto_ctx *c = ctx;
    c->n = 0;
    c->err = STM_OK;
}

static stm_status ex_count_upto(const stm_extent_index *idx,
                                uint64_t dataset_id, uint64_t ino,
                                size_t limit, size_t *out_count,
                                uint64_t *out_last);

stm_status stm_extent_count_for_ino_upto(const stm_extent_index *idx,
                                         uint64_t dataset_id, uint64_t ino,
                                         size_t limit, size_t *out_count) {
    uint64_t last = 0;
    return ex_count_upto(idx, dataset_id, ino, limit, out_count, &last);
}

stm_status stm_extent_some_keys(const stm_extent_index *idx,
                                uint64_t dataset_id, uint64_t ino, size_t max,
                                uint8_t lo[STM_EXTENT_RECORD_KEY_BYTES],
                                uint8_t hi[STM_EXTENT_RECORD_KEY_BYTES],
                                size_t *out_n) {
    if (!lo || !hi || !out_n) return STM_EINVAL;
    uint64_t last = 0;
    stm_status s = ex_count_upto(idx, dataset_id, ino, max, out_n, &last);
    if (s != STM_OK || *out_n == 0u) return s;
    s = ex_encode_key(ino, 0u, lo);
    if (s == STM_OK) s = ex_encode_key(ino, last, hi);
    if (s != STM_OK) *out_n = 0;
    return s;
}

static stm_status ex_count_upto(const stm_extent_index *idx,
                                uint64_t dataset_id, uint64_t ino,
                                size_t limit, size_t *out_count,
                                uint64_t *out_last) {
    if (!idx || !out_count) return STM_EINVAL;
    *out_count = 0;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (limit == 0) return STM_OK;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }
    ex_count_upto_ctx c = { .limit = limit };
    stm_status ss = ex_walk_locked(m, dataset_id, ino, 0u, UINT64_MAX,
                                   ex_count_upto_cb, NULL, &c, ex_count_upto_again);
    must_unlock(lock);
    if (ss != STM_OK) return ss;
    if (c.err != STM_OK) return c.err;
    *out_count = c.n;
    *out_last  = c.last;
    return STM_OK;
}

stm_status stm_extent_count_for_ino(const stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    *out_count = 0;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (m->count_fail != STM_OK) {
        stm_status f = m->count_fail;
        m->count_fail = STM_OK;
        must_unlock(lock);
        return f;
    }
#endif

    ex_collect_ctx c;
    stm_status cs = ex_collect_in_ino_locked(m, dataset_id, ino, &c);
    if (cs != STM_OK) {
        must_unlock(lock);
        return cs;
    }
    *out_count = c.n;
    ex_collect_free(&c);
    must_unlock(lock);
    return STM_OK;
}

/* =========================================================================
 * Persistence — per-dataset btree_engine via attached stm_dataset_index.
 *
 * 9.7-impl-1c-v: the extent module owns NO engines. Persistence is
 * provided by each dataset's per-dataset engine; the M-engine cascade in
 * stm_sync_commit drives commit / finalize / abort for every PRESENT
 * dataset's engine. The only "persistence-shaped" entry point retained
 * here is the mount-time validator, which runs AFTER the dataset_index
 * has opened every per-dataset engine and walks every record to:
 *
 *   - raise current_txg to max(write_gen) (extent.tla::BirthTxgBound);
 *   - validate NoOverlapWithinIno across all (ds, ino);
 *   - validate SharedReplicasAreCohabit across all replica-set shares;
 *   - validate per-record invariants (encoder/decoder symmetry).
 *
 * Value layout (108 bytes, P7-CAS-11 / v21 — UNCHANGED from 9.6-impl-4d):
 *
 *   off  size  field
 *     0    1   kind             (u8; 0x01 = HOT, 0x02 = COLD)
 *
 *   HOT (kind=0x01) — bytes 1..95:
 *     1    1   n_replicas       (u8; 1..STM_EXTENT_MAX_REPLICAS=4)
 *     2    6   serial           (le48) — the write's, for the nonce
 *     8   32   paddrs[4]        (le64 each; valid 0..n_replicas-1, zero rest)
 *    40    8   write_gen        (le64) — AEAD gen for nonce construction
 *    48    4   dlen             (le32; logical byte length)
 *    52    4   clen_and_comp    (le32; low 24: stored len; high 8: comp)
 *    56    8   key_id           (le64; per-dataset DEK key_id)
 *    64    8   origin_dataset_id (le64; AEAD-AD identity binding)
 *    72    8   origin_ino       (le64; AEAD-AD identity binding)
 *    80    8   origin_off       (le64; AEAD-AD identity binding)
 *    88    8   link_gen         (le64) — R48 P0-1.
 *
 *   COLD (kind=0x02) — bytes 1..95:
 *     1    7   reserved         (zero — 1-byte padding + 6-byte gap pre-hash)
 *     8   32   content_hash     (BLAKE3-256; names a CAS index entry)
 *    40   56   <same as HOT bytes 40..95>
 *
 *   Trailing tail (bytes 96..107) for both kinds:
 *    96    4   read_count       (le32) — saturating counter; HOT must be 0
 *   100    8   last_read_gen    (le64) — HOT must be 0
 *
 * Key layout (17 bytes, 9.7-impl-1c-v):
 *
 *   off  size  field                       contract
 *    0     1   u8   STM_METAKEY_KIND_EXTENT  metakey tag (=0x04)
 *    1     8   be64 ino                     non-zero
 *    9     8   be64 file_offset             byte offset within file
 *
 * The dataset_id prefix is retired; cross-dataset substitution
 * defense lives in the engine layer via `tree_id = dataset_id` in
 * AEAD AD. R71 P1-1 doctrine: writer-side and decoder-side bounds
 * checks SYMMETRIC at the tag byte (stm_metakey_compose /
 * stm_metakey_parse pin the tag chokepoint) AND at the body
 * (the per-module decoder enforces the 16-byte body length on every
 * read-back).
 * ========================================================================= */

stm_status stm_extent_ino_key_bounds(uint64_t ino,
                                     uint8_t lo[STM_EXTENT_RECORD_KEY_BYTES],
                                     uint8_t hi[STM_EXTENT_RECORD_KEY_BYTES])
{
    if (!lo || !hi) return STM_EINVAL;
    stm_status s = ex_encode_key(ino, 0u, lo);
    return s == STM_OK ? ex_encode_key(ino, UINT64_MAX, hi) : s;
}

static stm_status ex_encode_key(uint64_t ino, uint64_t off,
                                  uint8_t out[EX_KEY_LEN]) {
    uint8_t body[EX_KEY_BODY_LEN];
    stm_put_be64(body, ino);
    stm_put_be64(body + 8, off);
    size_t out_len = 0;
    return stm_metakey_compose(STM_METAKEY_KIND_EXTENT,
                                body, EX_KEY_BODY_LEN,
                                out, EX_KEY_LEN, &out_len);
}

static stm_status ex_decode_key(const void *in, size_t in_len,
                                  uint64_t *out_ino, uint64_t *out_off) {
    stm_metakey_kind kind;
    const uint8_t *body = NULL;
    size_t body_len = 0;
    stm_status rc = stm_metakey_parse(in, in_len, &kind, &body, &body_len);
    if (rc != STM_OK) return rc;
    if (kind != STM_METAKEY_KIND_EXTENT) return STM_ECORRUPT;
    if (body_len != EX_KEY_BODY_LEN) return STM_ECORRUPT;
    *out_ino = stm_get_be64(body);
    *out_off = stm_get_be64(body + 8);
    return STM_OK;
}

static stm_status ex_encode_value(const stm_extent_record *r,
                                     uint8_t out[EX_VAL_LEN]) {
    if (r->len > EX_LEN_MAX_24BIT) return STM_ERANGE;

    memset(out, 0, EX_VAL_LEN);

    /* R156 P3-1 carry: encoder-side mirrors of decoder-side guards. */
    if (r->origin_dataset_id == 0 || r->origin_ino == 0) return STM_ECORRUPT;
    if (r->origin_off > UINT64_MAX - r->len) return STM_ECORRUPT;

    if (r->kind == STM_EXTENT_KIND_HOT) {
        if (r->n_replicas < 1 || r->n_replicas > STM_EXTENT_MAX_REPLICAS) {
            return STM_ECORRUPT;
        }
        for (uint8_t i = 0; i < r->n_replicas; i++) {
            for (uint8_t j = (uint8_t)(i + 1); j < r->n_replicas; j++) {
                if (r->paddrs[i] == r->paddrs[j]) return STM_ECORRUPT;
            }
        }
        out[0] = (uint8_t)STM_EXTENT_KIND_HOT;
        out[1] = r->n_replicas;
        if (r->serial > STM_EXTENT_SERIAL_MAX) return STM_ECORRUPT;
        le64 serial = stm_store_le64(r->serial);
        memcpy(out + 2, serial.v, 6);
        for (uint8_t i = 0; i < r->n_replicas; i++) {
            if (r->paddrs[i] == 0) return STM_ECORRUPT;
            le64 p = stm_store_le64(r->paddrs[i]);
            memcpy(out + 8 + (size_t)i * 8, p.v, 8);
        }
    } else if (r->kind == STM_EXTENT_KIND_COLD) {
        if (r->n_replicas != 0u || r->serial != 0u) return STM_ECORRUPT;
        out[0] = (uint8_t)STM_EXTENT_KIND_COLD;
        bool any_nonzero = false;
        for (size_t i = 0; i < STM_EXTENT_HASH_LEN; i++) {
            if (r->content_hash[i] != 0) { any_nonzero = true; break; }
        }
        if (!any_nonzero) return STM_ECORRUPT;
        memcpy(out + 8, r->content_hash, STM_EXTENT_HASH_LEN);
    } else {
        return STM_ECORRUPT;
    }

    le64 write_gen = stm_store_le64(r->gen);
    le32 dlen      = stm_store_le32((uint32_t)r->len);
    uint32_t clen_and_comp = (uint32_t)r->len & 0x00FFFFFFu;
    le32 cac        = stm_store_le32(clen_and_comp);
    le64 key_id_le  = stm_store_le64(r->key_id);

    memcpy(out + 40, write_gen.v, 8);
    memcpy(out + 48, dlen.v,      4);
    memcpy(out + 52, cac.v,       4);
    memcpy(out + 56, key_id_le.v, 8);

    le64 origin_ds  = stm_store_le64(r->origin_dataset_id);
    le64 origin_ino_le = stm_store_le64(r->origin_ino);
    le64 origin_off = stm_store_le64(r->origin_off);
    memcpy(out + 64, origin_ds.v,  8);
    memcpy(out + 72, origin_ino_le.v, 8);
    memcpy(out + 80, origin_off.v, 8);
    le64 link_gen_le = stm_store_le64(r->link_gen);
    memcpy(out + 88, link_gen_le.v, 8);

    if (r->kind == STM_EXTENT_KIND_HOT) {
        if (r->read_count != 0u || r->last_read_gen != 0u) return STM_ECORRUPT;
    }
    le32 rc_le  = stm_store_le32(r->read_count);
    le64 lrg_le = stm_store_le64(r->last_read_gen);
    memcpy(out + 96,  rc_le.v,  4);
    memcpy(out + 100, lrg_le.v, 8);
    return STM_OK;
}

static stm_status ex_decode_value(const void *in, size_t in_len,
                                     uint64_t ds, uint64_t ino, uint64_t off,
                                     stm_extent_record *out_rec) {
    if (in_len != EX_VAL_LEN) return STM_ECORRUPT;
    const uint8_t *b = in;

    uint8_t kind_byte = b[0];
    uint8_t n_replicas = 0;
    uint64_t paddrs[STM_EXTENT_MAX_REPLICAS] = {0};
    uint8_t  content_hash[STM_EXTENT_HASH_LEN] = {0};
    le64     serial_le = stm_store_le64(0u);

    if (kind_byte == (uint8_t)STM_EXTENT_KIND_HOT) {
        n_replicas = b[1];
        if (n_replicas < 1 || n_replicas > STM_EXTENT_MAX_REPLICAS)
            return STM_ECORRUPT;
        memcpy(serial_le.v, b + 2, 6);

        for (uint8_t i = 0; i < STM_EXTENT_MAX_REPLICAS; i++) {
            le64 p_le;
            memcpy(p_le.v, b + 8 + (size_t)i * 8, 8);
            paddrs[i] = stm_load_le64(p_le);
            if (i < n_replicas) {
                if (paddrs[i] == 0) return STM_ECORRUPT;
            } else {
                if (paddrs[i] != 0) return STM_ECORRUPT;
            }
        }
        for (uint8_t i = 0; i < n_replicas; i++) {
            for (uint8_t j = (uint8_t)(i + 1); j < n_replicas; j++) {
                if (paddrs[i] == paddrs[j]) return STM_ECORRUPT;
            }
        }
    } else if (kind_byte == (uint8_t)STM_EXTENT_KIND_COLD) {
        for (size_t i = 1; i < 8; i++) if (b[i] != 0) return STM_ECORRUPT;
        memcpy(content_hash, b + 8, STM_EXTENT_HASH_LEN);
        bool any_nonzero = false;
        for (size_t i = 0; i < STM_EXTENT_HASH_LEN; i++) {
            if (content_hash[i] != 0) { any_nonzero = true; break; }
        }
        if (!any_nonzero) return STM_ECORRUPT;
    } else {
        return STM_ECORRUPT;
    }

    le64 write_gen_le, key_id_le;
    le32 dlen_le, cac_le;
    memcpy(write_gen_le.v, b + 40, 8);
    memcpy(dlen_le.v,      b + 48, 4);
    memcpy(cac_le.v,       b + 52, 4);
    memcpy(key_id_le.v,    b + 56, 8);

    le64 origin_ds_le, origin_ino_le, origin_off_le;
    memcpy(origin_ds_le.v,  b + 64, 8);
    memcpy(origin_ino_le.v, b + 72, 8);
    memcpy(origin_off_le.v, b + 80, 8);
    le64 link_gen_le;
    memcpy(link_gen_le.v, b + 88, 8);

    uint32_t dlen = stm_load_le32(dlen_le);
    uint32_t cac  = stm_load_le32(cac_le);
    uint32_t clen = cac & 0x00FFFFFFu;
    uint32_t comp = (cac >> 24) & 0xFFu;
    if (comp != 0) return STM_ECORRUPT;
    if (clen != dlen) return STM_ECORRUPT;
    if (dlen == 0) return STM_ECORRUPT;

    uint64_t origin_ds_v  = stm_load_le64(origin_ds_le);
    uint64_t origin_ino_v = stm_load_le64(origin_ino_le);
    uint64_t origin_off_v = stm_load_le64(origin_off_le);
    if (origin_ds_v == 0 || origin_ino_v == 0) return STM_ECORRUPT;
    if (origin_off_v > UINT64_MAX - (uint64_t)dlen) return STM_ECORRUPT;
    uint64_t link_gen_v = stm_load_le64(link_gen_le);

    le32 rc_le; le64 lrg_le;
    memcpy(rc_le.v,  b + 96,  4);
    memcpy(lrg_le.v, b + 100, 8);
    uint32_t read_count_v   = stm_load_le32(rc_le);
    uint64_t last_read_gen_v = stm_load_le64(lrg_le);
    if (kind_byte == (uint8_t)STM_EXTENT_KIND_HOT) {
        if (read_count_v != 0u || last_read_gen_v != 0u) return STM_ECORRUPT;
    }

    /* off + len overflow guard. */
    if (off > UINT64_MAX - (uint64_t)dlen) return STM_ECORRUPT;

    out_rec->dataset_id = ds;
    out_rec->ino        = ino;
    out_rec->off        = off;
    out_rec->len        = (uint64_t)dlen;
    out_rec->kind       = (kind_byte == (uint8_t)STM_EXTENT_KIND_HOT)
                           ? STM_EXTENT_KIND_HOT
                           : STM_EXTENT_KIND_COLD;
    out_rec->n_replicas = n_replicas;
    for (uint8_t i = 0; i < STM_EXTENT_MAX_REPLICAS; i++) {
        out_rec->paddrs[i] = paddrs[i];
    }
    memcpy(out_rec->content_hash, content_hash, STM_EXTENT_HASH_LEN);
    out_rec->gen        = stm_load_le64(write_gen_le);
    out_rec->serial     = stm_load_le64(serial_le);
    out_rec->key_id     = stm_load_le64(key_id_le);
    out_rec->origin_dataset_id = origin_ds_v;
    out_rec->origin_ino        = origin_ino_v;
    out_rec->origin_off        = origin_off_v;
    out_rec->link_gen          = link_gen_v;
    out_rec->read_count        = read_count_v;
    out_rec->last_read_gen     = last_read_gen_v;

    return STM_OK;
}

/* ------------------------------------------------------------------ */
/* Mount-time validator + on-demand verify.                            */
/* ------------------------------------------------------------------ */

/* A run of blocks that a record names, as the check of all records keeps it. A pool has as
 * many records as extents and every mount asks, so the records themselves are not kept. */
typedef struct {
    uint64_t paddr;             /* its first block, and the device */
    uint32_t nblocks;           /* how many it has at the least */
    uint8_t  write[12];         /* which write it is: ex_write_digest */
} ex_run;
_Static_assert(sizeof(ex_run) == 24u, "what a mount needs of memory for each run");

#ifdef STRATUM_BUILD_TESTING_HOOKS
static size_t   check_part = (size_t)1 << 16;
static unsigned check_refuse_n;
#define EX_PART_RUNS check_part
static bool ex_check_refused(void) { return check_refuse_n != 0 && --check_refuse_n == 0; }

void stm_extent_set_check_part_for_test(size_t runs) {
    check_part = runs == 0 ? (size_t)1 << 16 : runs;
}
void stm_extent_refuse_check_memory_for_test(unsigned nth) { check_refuse_n = nth; }
#else
#define EX_PART_RUNS ((size_t)1 << 16)
#define ex_check_refused() false
#endif

typedef struct {
    ex_run   **parts;           /* of EX_PART_RUNS each: growing copies no run */
    size_t     n_parts;
    size_t     cap_parts;
    size_t     n;               /* runs, in the parts in order */
    uint64_t   max_write_gen;
    bool       overlap;         /* two extents of a file do */
    uint64_t   devices;         /* whose blocks are asked: a bit for each */
    stm_extent_held_fn held;    /* asked of each record too, or NULL */
    void      *held_ctx;
    stm_status err;
    /* Of the dataset that is walked now. It counts once that has been walked whole. */
    struct {
        uint64_t ds, ino, end;  /* the record before: its file, and where it ends in it */
        size_t   n;             /* runs before this dataset's */
        uint64_t max_write_gen;
        bool     overlap;
    } now;
} ex_validate_ctx;

static void ex_validate_settle(ex_validate_ctx *m) {
    if (m->now.max_write_gen > m->max_write_gen) m->max_write_gen = m->now.max_write_gen;
    m->overlap = m->overlap || m->now.overlap;
    memset(&m->now, 0, sizeof m->now);
}

static void ex_validate_free(ex_validate_ctx *m) {
    for (size_t i = 0; i < m->n_parts; i++) free(m->parts[i]);
    free(m->parts);
}

/* All that has to be the same in two records that name one write: its blocks, the first of
 * them in the nonce, its length, and the rest of what its nonce, key and additional data are
 * made of. The order of the other blocks is nothing. */
static void ex_write_digest(const stm_extent_record *r, uint8_t out[12]) {
    uint64_t w[8u + STM_EXTENT_MAX_REPLICAS] = {
        r->n_replicas, r->len, r->gen, r->serial, r->key_id,
        r->origin_dataset_id, r->origin_ino, r->origin_off
    };
    uint64_t *blocks = w + 8;
    for (size_t i = 0; i < r->n_replicas; i++) {
        size_t at = i;
        for (; at > 1u && blocks[at - 1u] > r->paddrs[i]; at--) blocks[at] = blocks[at - 1u];
        blocks[at] = r->paddrs[i];
    }
    stm_blake3_hash h;
    stm_blake3(w, sizeof w, &h);
    memcpy(out, h.bytes, 12u);
}

static bool ex_asked(uint64_t devices, uint64_t paddr) {
    const uint16_t dev = stm_paddr_device(paddr);
    return dev >= 64u || (devices >> dev & 1u) != 0;
}

static stm_status ex_validate_keep(ex_validate_ctx *m, const ex_run *run) {
    const size_t part = m->n / EX_PART_RUNS;
    if (part == m->cap_parts) {
        const size_t cap = part == 0 ? 16u : part * 2u;
        ex_run **np = ex_check_refused() ? NULL : realloc(m->parts, cap * sizeof *np);
        if (!np) return STM_ENOMEM;
        m->parts = np;
        m->cap_parts = cap;
    }
    if (part == m->n_parts) {
        m->parts[part] = ex_check_refused() ? NULL : malloc(EX_PART_RUNS * sizeof *run);
        if (!m->parts[part]) return STM_ENOMEM;
        m->n_parts++;
    }
    m->parts[part][m->n++ % EX_PART_RUNS] = *run;
    return STM_OK;
}

/* How many blocks have the bytes and their tag. The cipher is not known here: the shortest
 * tag. */
static uint32_t ex_run_blocks(uint64_t len) {
    return (uint32_t)((len + STM_AEAD_TAG_LEN_XCHACHA20_SIV + STM_UB_SIZE - 1u) / STM_UB_SIZE);
}

/* A run that no extent record has: a write of its own, so its number here is in the place of
 * the digest. On a device that is not asked no two of these begin at one block all the same
 * (stm_cas_insert), and only that is asked there. */
static stm_status ex_validate_other(void *to, uint64_t paddr, uint64_t len,
                                    const uint8_t hash[STM_EXTENT_HASH_LEN]) {
    (void)hash;
    ex_validate_ctx *m = to;
    if (m->err != STM_OK) return m->err;
    if (len > UINT32_MAX) return m->err = STM_ECORRUPT;     /* no write is that long */
    ex_run run = { .paddr = paddr,
                   .nblocks = ex_asked(m->devices, paddr) ? ex_run_blocks(len) : 1u };
    const uint64_t nth = m->n;
    memcpy(run.write, &nth, sizeof nth);
    return m->err = ex_validate_keep(m, &run);
}

static int ex_validate_record_cb(uint64_t ds, uint64_t ino, uint64_t off,
                                 const stm_extent_record *r, void *ctx_) {
    ex_validate_ctx *m = ctx_;
    if (ds != m->now.ds) {
        ex_validate_settle(m);
        m->now.ds = ds;
        m->now.n = m->n;
    }
    /* A walk gives the records by file and by place in it, so one that overlaps any of its
     * file overlaps the one before it. One that went back to a lower file would be refused
     * too: nothing here holds without that order. */
    if (ino < m->now.ino || (ino == m->now.ino && off < m->now.end)) m->now.overlap = true;
    m->now.ino = ino;
    m->now.end = off + r->len;
    if (r->gen > m->now.max_write_gen) m->now.max_write_gen = r->gen;
    if (m->held) m->err = m->held(m->held_ctx, r, ex_run_blocks(r->len));
    if (m->err != STM_OK) return 1;
    if (r->n_replicas == 0) return 0;
    ex_run run = { .nblocks = ex_run_blocks(r->len) };
    ex_write_digest(r, run.write);
    for (uint8_t i = 0; i < r->n_replicas; i++) {
        run.paddr = r->paddrs[i];
        if (!ex_asked(m->devices, run.paddr)) continue;
        m->err = ex_validate_keep(m, &run);
        if (m->err != STM_OK) return 1;
    }
    return 0;
}

static int ex_run_by_block(const void *x, const void *y) {
    const ex_run *a = x, *b = y;
    return a->paddr < b->paddr ? -1 : a->paddr > b->paddr;
}

/* What is left of a sorted part, in a heap with the lowest block of all at its top. */
typedef struct { const ex_run *at, *end; } ex_part;

static void ex_heap_down(ex_part *h, size_t n, size_t i) {
    for (;;) {
        size_t low = 2u * i + 1u;
        if (low >= n) return;
        if (low + 1u < n && h[low + 1u].at->paddr < h[low].at->paddr) low++;
        if (h[i].at->paddr <= h[low].at->paddr) return;
        const ex_part was = h[i];
        h[i] = h[low];
        h[low] = was;
        i = low;
    }
}

/* The stretches of blocks that more than one write claims, apart from each other and in
 * order, and what the second walk needs to say whose they are. */
typedef struct { uint64_t paddr, nblocks; } ex_stretch;
typedef struct {
    ex_stretch *v;
    size_t      n, cap;
    uint8_t   (*chunks)[STM_EXTENT_HASH_LEN];       /* that have a block in one, sorted */
    size_t      n_chunks, cap_chunks;
    uint64_t    devices;        /* as ex_validate_ctx has them */
    stm_status  err;
    stm_extent_conflicts *out;
    struct { uint64_t ds, ino, end; bool named; } now;
    struct { uint64_t files; uint32_t n; } before;  /* the dataset that is walked now */
} ex_twice;

static void ex_twice_free(ex_twice *t) {
    free(t->v);
    free(t->chunks);
}

/* Room for one more, in an array that doubles. */
static bool ex_room(void **v, size_t n, size_t *cap, size_t each) {
    if (n < *cap) return true;
    const size_t more = *cap ? *cap * 2u : 16u;
    void *nv = ex_check_refused() ? NULL : realloc(*v, more * each);
    if (!nv) return false;
    *v = nv;
    *cap = more;
    return true;
}

static stm_status ex_twice_keep(ex_twice *t, uint64_t paddr, uint64_t nblocks) {
    void *v = t->v;
    const bool room = ex_room(&v, t->n, &t->cap, sizeof *t->v);
    t->v = v;
    if (!room) return STM_ENOMEM;
    t->v[t->n++] = (ex_stretch){ paddr, nblocks };
    return STM_OK;
}

/* No two extents of a file overlap, and a block belongs to one write: runs that begin at
 * one block are of the same write, and no other two have a block in common. What breaks
 * that is refused, or with `twice` kept there. */
static stm_status ex_validate_cross_records(ex_validate_ctx *m, ex_twice *twice) {
    ex_validate_settle(m);
    if (m->overlap && !twice) return STM_ECORRUPT;
    if (m->n < 2u) return STM_OK;
    size_t n = (m->n + EX_PART_RUNS - 1u) / EX_PART_RUNS;
    ex_part *h = ex_check_refused() ? NULL : malloc(n * sizeof *h);
    if (!h) return STM_ENOMEM;
    for (size_t i = 0; i < n; i++) {
        const size_t has = i + 1u < n ? EX_PART_RUNS : m->n - i * EX_PART_RUNS;
        qsort(m->parts[i], has, sizeof **m->parts, ex_run_by_block);
        h[i] = (ex_part){ m->parts[i], m->parts[i] + has };
    }
    for (size_t i = n / 2u; i-- > 0;) ex_heap_down(h, n, i);

    stm_status s = STM_OK;
    /* The runs that reach into one another so far: the first of them, how many blocks they
     * cover from there on, and whether they are of more than one write. */
    const ex_run *first = NULL;
    uint64_t blocks = 0;
    bool two = false;
    while (s == STM_OK && n != 0) {
        const ex_run *r = h[0].at++;
        if (first && r->paddr - first->paddr < blocks) {
            if (r->paddr != first->paddr || memcmp(r->write, first->write, sizeof r->write) != 0)
                two = true;
            if (two && !twice) s = STM_ECORRUPT;
            const uint64_t reach = r->paddr - first->paddr + r->nblocks;
            if (reach > blocks) blocks = reach;
        } else {
            if (two) s = ex_twice_keep(twice, first->paddr, blocks);
            first = r;
            blocks = r->nblocks;
            two = false;
        }
        if (h[0].at == h[0].end) h[0] = h[--n];
        ex_heap_down(h, n, 0);
    }
    if (s == STM_OK && two) s = ex_twice_keep(twice, first->paddr, blocks);
    free(h);
    return s;
}

/* A stretch is all that its runs reach, so a run of one begins in it. */
static bool ex_twice_has(const ex_twice *t, uint64_t paddr) {
    size_t lo = 0, hi = t->n;                       /* the first that begins behind it */
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2u;
        if (t->v[mid].paddr <= paddr) lo = mid + 1u;
        else hi = mid;
    }
    return lo != 0 && paddr - t->v[lo - 1u].paddr < t->v[lo - 1u].nblocks;
}

static int ex_hash_cmp(const void *x, const void *y) { return memcmp(x, y, STM_EXTENT_HASH_LEN); }

/* (stm_extent_run_fn) The chunks of the stretches. */
static stm_status ex_twice_chunk(void *to, uint64_t paddr, uint64_t len,
                                 const uint8_t hash[STM_EXTENT_HASH_LEN]) {
    ex_twice *t = to;
    (void)len;
    if (!ex_twice_has(t, paddr)) return STM_OK;
    void *v = t->chunks;
    const bool room = ex_room(&v, t->n_chunks, &t->cap_chunks, sizeof *t->chunks);
    t->chunks = v;
    if (!room) return t->err = STM_ENOMEM;
    memcpy(t->chunks[t->n_chunks++], hash, STM_EXTENT_HASH_LEN);
    return STM_OK;
}

/* The files of the stretches, and those with extents that overlap. */
static int ex_twice_record_cb(uint64_t ds, uint64_t ino, uint64_t off,
                              const stm_extent_record *r, void *ctx_) {
    ex_twice *t = ctx_;
    stm_extent_conflicts *out = t->out;
    if (ds != t->now.ds) {
        memset(&t->now, 0, sizeof t->now);
        t->now.ds = ds;
        t->before.files = out->files;
        t->before.n = out->n;
    }
    bool hit = ino < t->now.ino || (ino == t->now.ino && off < t->now.end);
    if (ino != t->now.ino) t->now.named = false;
    t->now.ino = ino;
    t->now.end = off + r->len;
    if (t->now.named) return 0;
    for (uint8_t i = 0; !hit && i < r->n_replicas; i++)
        hit = ex_asked(t->devices, r->paddrs[i]) && ex_twice_has(t, r->paddrs[i]);
    if (!hit && r->kind == STM_EXTENT_KIND_COLD && t->n_chunks != 0)
        hit = bsearch(r->content_hash, t->chunks, t->n_chunks, sizeof *t->chunks,
                      ex_hash_cmp) != NULL;
    if (!hit) return 0;
    t->now.named = true;
    out->files++;
    if (out->n < STM_EXTENT_CONFLICTS_NAMED) {
        out->named[out->n].dataset_id = ds;
        out->named[out->n++].ino = ino;
    }
    return 0;
}

/* A dataset that walked whole for the check and does not now is DAMAGED too, and none of
 * its files is named. */
typedef struct {
    stm_dataset_index *ds_idx;
    ex_twice          *t;
} ex_twice_damage_ctx;

static stm_status ex_twice_damaged_cb(uint64_t ds, stm_status why, void *ctx_) {
    ex_twice_damage_ctx *dc = ctx_;
    stm_status ms = stm_dataset_index_mark_damaged(dc->ds_idx, ds, why);
    if (ms != STM_OK) return ms;
    if (dc->t->now.ds == ds) {
        dc->t->out->files = dc->t->before.files;
        dc->t->out->n = dc->t->before.n;
        memset(&dc->t->now, 0, sizeof dc->t->now);
    }
    return STM_OK;
}

static stm_status ex_twice_name(stm_extent_index *idx, stm_extent_others_fn others,
                                void *others_ctx, ex_twice *t) {
    if (others && t->n != 0) {
        const stm_status os = others(others_ctx, ex_twice_chunk, t);
        if (os != STM_OK || t->err != STM_OK) return os != STM_OK ? os : t->err;
        if (t->n_chunks != 0) qsort(t->chunks, t->n_chunks, sizeof *t->chunks, ex_hash_cmp);
    }
    ex_twice_damage_ctx dmg = { .ds_idx = idx->ds_idx, .t = t };
    must_lock(&idx->lock);
    const stm_status ws = ex_global_walk_damage_locked(idx, 0u, false, ex_twice_record_cb, t,
                                                       /*concurrent_retry=*/false,
                                                       ex_twice_damaged_cb, &dmg);
    must_unlock(&idx->lock);
    return ws;
}

/* The mount's answer to a dataset whose tree failed its walk: the pool
 * mounts without it (OPEN-BUGS (ca)). What its records had said before the
 * failure leaves the cross-record check, which covers only trees that
 * walked whole. */
typedef struct {
    stm_dataset_index *ds_idx;
    bool               marks;           /* it, or nothing: a question */
    ex_validate_ctx   *m;
} ex_validate_damage_ctx;

static stm_status ex_validate_damaged_cb(uint64_t ds, stm_status why,
                                         void *ctx_) {
    ex_validate_damage_ctx *dc = ctx_;
    /* What a device does not give now it may give the next open, which then compares this
     * tree. One that is marked was read by this open, and gave nothing better then. */
    stm_status ms = dc->marks ? stm_dataset_index_mark_damaged(dc->ds_idx, ds, why)
                  : why == STM_EIO && !stm_dataset_index_damaged(dc->ds_idx, ds) ? why : STM_OK;
    if (ms != STM_OK) return ms;
    if (dc->m->now.ds == ds) {
        dc->m->n = dc->m->now.n;
        memset(&dc->m->now, 0, sizeof dc->m->now);
    }
    return STM_OK;
}

/* The runs that no extent record has. Before the index's lock: `others` has its own. */
static stm_status ex_validate_name(stm_extent_others_fn others, void *others_ctx,
                                   ex_validate_ctx *m) {
    if (!others) return STM_OK;
    const stm_status s = others(others_ctx, ex_validate_other, m);
    return s != STM_OK ? s : m->err;
}

/* Those of all live trees, but of `without`'s. */
static stm_status ex_validate_live_locked(stm_extent_index *idx, uint64_t without,
                                          bool marks, ex_validate_ctx *m) {
    ex_validate_damage_ctx dmg = { .ds_idx = idx->ds_idx, .marks = marks, .m = m };
    const stm_status s = ex_global_walk_damage_locked(idx, without, /*marked=*/!marks,
                                                      ex_validate_record_cb, m,
                                                      /*concurrent_retry=*/false,
                                                      ex_validate_damaged_cb, &dmg);
    return s != STM_OK ? s : m->err;
}

stm_status stm_extent_index_mount_validate(stm_extent_index *idx, uint64_t devices,
                                           stm_extent_others_fn others,
                                           void *others_ctx,
                                           stm_extent_conflicts *found) {
    if (!idx) return STM_EINVAL;
    if (found) memset(found, 0, sizeof *found);
    ex_validate_ctx m = { .devices = devices, .err = STM_OK };
    ex_twice twice = { .devices = devices, .err = STM_OK, .out = found };
    stm_status vs = ex_validate_name(others, others_ctx, &m);
    must_lock(&idx->lock);
    if (vs == STM_OK) vs = ex_validate_live_locked(idx, 0u, /*marks=*/true, &m);
    if (vs == STM_OK) vs = ex_validate_cross_records(&m, found ? &twice : NULL);
    ex_validate_free(&m);
    if (vs == STM_OK && m.max_write_gen > idx->current_txg) {
        idx->current_txg = m.max_write_gen;
    }
    const bool goes_on = vs == STM_OK && (twice.n != 0 || m.overlap);
    if (goes_on) idx->overlaps = true;
    must_unlock(&idx->lock);
    if (goes_on) {
        found->places = twice.n;
        vs = ex_twice_name(idx, others, others_ctx, &twice);
    }
    ex_twice_free(&twice);
    return vs;
}

stm_status stm_extent_index_validate_with(stm_extent_index *idx, uint64_t devices,
                                          stm_extent_others_fn others, void *others_ctx,
                                          uint64_t without, uint64_t dataset_id,
                                          uint64_t root_paddr, uint64_t root_gen,
                                          const uint8_t root_csum[32],
                                          stm_extent_held_fn held, void *held_ctx) {
    if (!idx || !root_csum || dataset_id == 0) return STM_EINVAL;
    ex_validate_ctx m = { .devices = devices, .err = STM_OK };
    stm_status s = ex_validate_name(others, others_ctx, &m);
    must_lock(&idx->lock);
    if (s == STM_OK) s = ex_validate_live_locked(idx, without, /*marks=*/false, &m);
    must_unlock(&idx->lock);
    ex_validate_settle(&m);             /* the last of them may be the dataset's own */
    m.held = held;
    m.held_ctx = held_ctx;

    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    if (s == STM_OK) s = ex_encode_key(0u, 0u, lo);
    if (s == STM_OK) s = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (s == STM_OK) {
        ex_global_scan_ctx gc = { .user_cb = ex_validate_record_cb, .user_ctx = &m,
                                  .ds = dataset_id, .err = STM_OK };
        s = stm_dataset_index_scan_engine_range_at(ex_ds_idx(idx), dataset_id, root_paddr,
                                                   root_gen, root_csum, lo, EX_KEY_LEN,
                                                   hi, EX_KEY_LEN, ex_global_scan_adapter, &gc);
        if (s == STM_OK) s = gc.err != STM_OK ? gc.err : m.err;
    }
    if (s == STM_OK) s = ex_validate_cross_records(&m, NULL);
    ex_validate_free(&m);
    return s;
}

stm_status stm_extent_index_verify(const stm_extent_index *idx) {
    if (!idx) return STM_EINVAL;
    pthread_mutex_t *lock = ex_lock(idx);
    must_lock(lock);
    stm_extent_index *m = (stm_extent_index *)idx;
    if (m->ds_idx == NULL) {
        must_unlock(lock);
        return STM_EINVAL;
    }

    ex_validate_ctx ctx = { .devices = UINT64_MAX, .err = STM_OK };
    stm_status ws = ex_global_walk_locked(m, ex_validate_record_cb, &ctx,
                                           /*concurrent_retry=*/false);
    if (ws != STM_OK || ctx.err != STM_OK) {
        ex_validate_free(&ctx);
        must_unlock(lock);
        return ws != STM_OK ? ws : ctx.err;
    }
    stm_status vs = ex_validate_cross_records(&ctx, NULL);
    ex_validate_free(&ctx);
    must_unlock(lock);
    return vs;
}

/* ------------------------------------------------------------------ */
/* 9.7-impl-4c: rollback DATA-extent (stm_alloc tier) reclamation —    */
/* enumerate every HOT replica paddr of a frozen tree.                 */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_extent_paddr_cb user_cb;
    void               *user_ctx;
    uint64_t            ds;            /* the tree's dataset id        */
    uint64_t            born_lo;
    stm_status          err;
} ex_collect_data_ctx;

/* stm_btree_engine_iter_cb — decode one extent value, emit its HOT
 * replica paddrs. A decode failure aborts the scan via gc->err. A
 * nonzero user-cb return halts the scan with no error (the user cb
 * surfaces its own state through user_ctx — there is no per-dataset
 * loop above this to break, unlike ex_global_scan_adapter). COLD
 * records are decoded + validated (so a corrupt COLD value still
 * aborts the scan) but contribute no paddr — the CAS tier is reclaimed
 * separately (9.7-impl-4c-ii). */
static int ex_collect_data_adapter(const void *k, size_t klen,
                                      const void *v, size_t vlen,
                                      void *ctx_) {
    ex_collect_data_ctx *gc = ctx_;
    uint64_t ino = 0, off = 0;
    stm_status ks = ex_decode_key(k, klen, &ino, &off);
    if (ks != STM_OK) { gc->err = ks; return 1; }
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    stm_status vs = ex_decode_value(v, vlen, gc->ds, ino, off, &r);
    if (vs != STM_OK) { gc->err = vs; return 1; }
    if (r.kind == STM_EXTENT_KIND_HOT && r.gen >= gc->born_lo) {
        for (uint8_t i = 0; i < r.n_replicas; i++) {
            if (gc->user_cb(r.paddrs[i], gc->user_ctx) != 0)
                return 1;          /* user cb halted the scan */
        }
    }
    return 0;
}

stm_status stm_extent_index_collect_engine_data_paddrs_at(
        stm_extent_index *idx, uint64_t dataset_id,
        uint64_t root_paddr, uint64_t root_gen, const uint8_t root_csum[32],
        uint64_t born_lo, stm_extent_paddr_cb cb, void *cb_ctx) {
    if (!idx || !cb) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;

    stm_dataset_index *ds_idx = ex_ds_idx(idx);
    if (ds_idx == NULL) return STM_EINVAL;

    /* EXTENT subspace bounds: [tag||0||0 .. tag||MAX||MAX] — the same
     * inclusive prefix range ex_global_walk_locked scans. */
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;

    ex_collect_data_ctx gc = { .user_cb = cb, .user_ctx = cb_ctx, .ds = dataset_id,
                                 .born_lo = born_lo, .err = STM_OK };
    /* Delegate the throwaway-engine open + bounded scan to the dataset
     * index; no lock is held across it (the caller keeps the tree). */
    stm_status rc = stm_dataset_index_scan_engine_range_at(
            ds_idx, dataset_id, root_paddr, root_gen, root_csum,
            lo, EX_KEY_LEN, hi, EX_KEY_LEN,
            ex_collect_data_adapter, &gc);
    if (rc != STM_OK) return rc;
    return gc.err;   /* a per-value decode failure inside the adapter */
}

/* ------------------------------------------------------------------ */
/* 9.7-impl-4c-ii: rollback COLD-extent (CAS tier) reclamation —       */
/* enumerate every COLD extent record of a frozen tree.                */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_extent_cold_record_cb user_cb;
    void                     *user_ctx;
    uint64_t                  ds;          /* the tree's dataset id     */
    stm_status                err;
} ex_collect_cold_ctx;

/* stm_btree_engine_iter_cb — decode one extent value, emit it if COLD.
 * A decode failure aborts the scan via gc->err. A nonzero user-cb
 * return halts the scan with no error. HOT records are decoded +
 * validated (so a corrupt HOT value still aborts the scan) but emit
 * nothing — the HOT (stm_alloc) tier is reclaimed by the sibling
 * ex_collect_data_adapter. */
static int ex_collect_cold_adapter(const void *k, size_t klen,
                                      const void *v, size_t vlen,
                                      void *ctx_) {
    ex_collect_cold_ctx *gc = ctx_;
    uint64_t ino = 0, off = 0;
    stm_status ks = ex_decode_key(k, klen, &ino, &off);
    if (ks != STM_OK) { gc->err = ks; return 1; }
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    /* gc->ds feeds ex_decode_value only to populate r.dataset_id, which
     * the COLD path below never reads — it is threaded purely for the
     * decoder's signature parity. The cross-dataset-substitution defense
     * is the engine layer's tree_id=dataset_id AEAD-AD binding, not this
     * argument (R163 P3-1). */
    stm_status vs = ex_decode_value(v, vlen, gc->ds, ino, off, &r);
    if (vs != STM_OK) { gc->err = vs; return 1; }
    if (r.kind == STM_EXTENT_KIND_COLD) {
        stm_extent_cold_ref cr;
        memset(&cr, 0, sizeof cr);
        cr.ino      = ino;
        cr.off      = off;
        memcpy(cr.content_hash, r.content_hash, STM_EXTENT_HASH_LEN);
        cr.gen      = r.gen;
        cr.link_gen = r.link_gen;
        if (gc->user_cb(&cr, gc->user_ctx) != 0)
            return 1;          /* user cb halted the scan */
    }
    return 0;
}

stm_status stm_extent_index_collect_engine_cold_records_at(
        stm_extent_index *idx, uint64_t dataset_id,
        uint64_t root_paddr, uint64_t root_gen, const uint8_t root_csum[32],
        stm_extent_cold_record_cb cb, void *cb_ctx) {
    if (!idx || !cb) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;

    stm_dataset_index *ds_idx = ex_ds_idx(idx);
    if (ds_idx == NULL) return STM_EINVAL;

    /* EXTENT subspace bounds: [tag||0||0 .. tag||MAX||MAX] — the same
     * inclusive prefix range ex_global_walk_locked scans. */
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;

    ex_collect_cold_ctx gc = { .user_cb = cb, .user_ctx = cb_ctx,
                                 .ds = dataset_id, .err = STM_OK };
    /* Delegate the throwaway-engine open + bounded scan to the dataset
     * index; no lock is held across it (the caller keeps the tree). */
    stm_status rc = stm_dataset_index_scan_engine_range_at(
            ds_idx, dataset_id, root_paddr, root_gen, root_csum,
            lo, EX_KEY_LEN, hi, EX_KEY_LEN,
            ex_collect_cold_adapter, &gc);
    if (rc != STM_OK) return rc;
    return gc.err;   /* a per-value decode failure inside the adapter */
}

/* ------------------------------------------------------------------ */
/* Dataset destroy: every record of a tree that reads, HOT and COLD.   */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_extent_record_cb      user_cb;
    void                     *user_ctx;
    uint64_t                  ds;
    stm_extent_salvage_stats *stats;
} ex_salvage_ctx;

static int ex_salvage_adapter(const void *k, size_t klen,
                              const void *v, size_t vlen, void *ctx_) {
    ex_salvage_ctx *gc = ctx_;
    uint64_t ino = 0, off = 0;
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    if (ex_decode_key(k, klen, &ino, &off) != STM_OK ||
        ex_decode_value(v, vlen, gc->ds, ino, off, &r) != STM_OK) {
        gc->stats->undecodable_records++;
        return 0;
    }
    return gc->user_cb(&r, gc->user_ctx) != 0;
}

static int ex_salvage_unreadable(uint64_t paddr, const stm_btree_engine_keys *of,
                                 stm_status why, void *ctx_) {
    (void)paddr;
    (void)of;
    ex_salvage_ctx *gc = ctx_;
    if (!stm_dataset_status_is_damage(why)) return 1;
    if (gc->stats->unreadable_nodes++ == 0) gc->stats->first_unreadable = why;
    return 0;
}

stm_status stm_extent_index_collect_engine_records_salvage_at(
        stm_extent_index *idx, uint64_t dataset_id,
        uint64_t root_paddr, uint64_t root_gen, const uint8_t root_csum[32],
        stm_extent_record_cb cb, void *cb_ctx, stm_extent_salvage_stats *out) {
    if (!idx || !cb || !out) return STM_EINVAL;
    memset(out, 0, sizeof *out);
    if (dataset_id == 0) return STM_EINVAL;
    stm_dataset_index *ds_idx = ex_ds_idx(idx);
    if (ds_idx == NULL) return STM_EINVAL;
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;
    ex_salvage_ctx gc = { .user_cb = cb, .user_ctx = cb_ctx,
                          .ds = dataset_id, .stats = out };
    stm_status rc = stm_dataset_index_scan_engine_range_salvage_at(
            ds_idx, dataset_id, root_paddr, root_gen, root_csum,
            lo, EX_KEY_LEN, hi, EX_KEY_LEN,
            ex_salvage_adapter, ex_salvage_unreadable, &gc);
    return rc;
}

/* ------------------------------------------------------------------ */
/* 9.7-impl-5b: snap-view EXTENT-mode file content reads — single-key  */
/* offset-covering lookup against a throwaway engine at the snapshot's */
/* captured (tree_root_paddr, root_gen, root_csum) triple.             */
/*                                                                      */
/* Same shape as the live stm_extent_lookup_at (the offset-covering    */
/* sweep over an ino's per-key range), but the underlying engine is    */
/* opened ad-hoc against a frozen root rather than the dataset's live  */
/* root. The decode discipline (ex_decode_value's full R71/R77 gates)  */
/* carries verbatim — every record is decoded under the engine's       */
/* Merkle + AEAD-AD gates first.                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_dataset_index *ds_idx;
    uint64_t           paddr, gen;
    const uint8_t     *csum;
} ex_frozen_tree;

/* The throwaway engine's scan holds no lock (the caller keeps the tree); an
 * all-zero root is an empty dataset's, and calls nothing back. */
static stm_status ex_scan_frozen(const void *tree, uint64_t ino, uint64_t first,
                                 ex_around_ctx *c)
{
    const ex_frozen_tree *t = tree;
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status s = ex_range_keys(ino, first, UINT64_MAX, lo, hi);
    if (s != STM_OK) return s;
    if (c->over)
        return stm_dataset_index_scan_engine_range_salvage_at(t->ds_idx, c->ds, t->paddr,
                                                              t->gen, t->csum,
                                                              lo, EX_KEY_LEN, hi, EX_KEY_LEN,
                                                              ex_around_cb,
                                                              ex_scan_unreadable, c);
    return stm_dataset_index_scan_engine_range_at(t->ds_idx, c->ds, t->paddr, t->gen,
                                                  t->csum, lo, EX_KEY_LEN,
                                                  hi, EX_KEY_LEN, ex_around_cb, c);
}

typedef struct {
    uint64_t    ds, ino, end;   /* where the record before ends */
    ex_compared found;
    stm_status  err;
} ex_captured_ctx;

static void ex_captured_unread(ex_compared *c, ex_offsets at)
{
    c->partial = true;
    if (c->n_unread < sizeof c->unread / sizeof c->unread[0]) c->unread[c->n_unread++] = at;
}

/* What does not read, a node or a record, is passed over. */
static int ex_captured_unreadable(uint64_t paddr, const stm_btree_engine_keys *of,
                                  stm_status why, void *ctx) {
    ex_captured_ctx *c = ctx;
    ex_offsets at;
    (void)paddr;
    if (!stm_dataset_status_is_damage(why)) return 1;
    if (ex_offsets_of(of, c->ino, &at)) ex_captured_unread(&c->found, at);
    return 0;
}

static int ex_captured_cb(const void *k, size_t klen, const void *v, size_t vlen,
                          void *ctx)
{
    ex_captured_ctx *c = ctx;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (walk_hook) {
        c->err = walk_hook(c->ds, NULL, walk_hook_arg);
        if (c->err != STM_OK) return 1;
    }
#endif
    uint64_t ino = 0, off = 0;
    stm_extent_record r;
    if (ex_decode_key(k, klen, &ino, &off) != STM_OK) {
        c->found.partial = true;
        return 0;
    }
    if (ex_decode_value(v, vlen, c->ds, ino, off, &r) != STM_OK) {
        ex_captured_unread(&c->found, (ex_offsets){ .first = off, .last = off });
        return 0;
    }
    c->found.overlaps = off < c->end;
    c->end = off + r.len;
    return c->found.overlaps;
}

/* The windows of one file have places side by side. */
static size_t ex_captured_place(const uint8_t root[32], uint64_t ino, uint64_t window)
{
    uint64_t h;
    memcpy(&h, root, sizeof h);
    h = ((h ^ ino) * UINT64_C(0x9E3779B97F4A7C15) >> 32) + window;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return (size_t)(h % captured_places);
#else
    return (size_t)(h % EX_CAPTURED_KEPT);
#endif
}

static uint64_t ex_again_ns(void)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return captured_again;
#else
    return EX_AGAIN_NS;
#endif
}

/* Whether a lookup at `off` has to ask all that can reach it, since extents near it
 * overlap: one walk of the records of two windows when a place in the later one is
 * first asked for behind EX_STEP; then remembered, until another window wants the
 * room. What does not read is passed over, and `partial` says so: near a damaged place
 * a file is not taken for one whose extents overlap, so that its holes stay holes.
 * Such an answer lasts EX_AGAIN_NS, or until a lookup reads what did not (`anew`). */
static stm_status ex_captured_overlaps(stm_extent_index *idx, const ex_frozen_tree *t,
                                       uint64_t ds, uint64_t ino, uint64_t off,
                                       bool anew, ex_compared *out)
{
    const uint64_t window = off / EX_WINDOW;
    ex_captured *e = &idx->captured[ex_captured_place(t->csum, ino, window)];
    must_lock(&idx->captured_lock);
    bool known = !anew && e->ino == ino && e->window == window &&
                 memcmp(e->root, t->csum, sizeof e->root) == 0;
    if (known && e->found.partial && !e->found.overlaps)
        known = stm_mono_ns() - e->at < ex_again_ns();
    *out = e->found;
    must_unlock(&idx->captured_lock);
    if (known) return STM_OK;

#ifdef STRATUM_BUILD_TESTING_HOOKS
    atomic_fetch_add_explicit(&captured_walks, 1u, memory_order_relaxed);
#endif
    ex_captured_ctx c = { .ds = ds, .ino = ino, .err = STM_OK };
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status s = ex_range_keys(ino, window ? (window - 1u) * EX_WINDOW : 0u,
                                 window * EX_WINDOW + (EX_WINDOW - 1u), lo, hi);
    if (s == STM_OK)
        s = stm_dataset_index_scan_engine_range_salvage_at(t->ds_idx, ds, t->paddr,
                                                           t->gen, t->csum,
                                                           lo, EX_KEY_LEN, hi, EX_KEY_LEN,
                                                           ex_captured_cb,
                                                           ex_captured_unreadable, &c);
    if (s == STM_OK) s = c.err;
    if (s != STM_OK) return s;

    must_lock(&idx->captured_lock);
    memcpy(e->root, t->csum, sizeof e->root);
    e->ino = ino;
    e->window = window;
    e->at = stm_mono_ns();
    e->found = c.found;
    must_unlock(&idx->captured_lock);
    *out = c.found;
    return STM_OK;
}

/* Whether the scan went through a place that did not read when the window was compared, and
 * met nothing there that does not. */
static bool ex_reads_again(const ex_compared *w, const ex_around_ctx *c)
{
    for (uint8_t i = 0; c->met && c->passed == STM_OK && i < w->n_unread; i++)
        if (w->unread[i].first <= c->last.off && c->first <= w->unread[i].last) return true;
    return false;
}

static stm_status ex_lookup_at_root_impl(stm_extent_index *idx,
                                         uint64_t dataset_id,
                                         uint64_t root_paddr,
                                         uint64_t root_gen,
                                         const uint8_t root_csum[32],
                                         uint64_t ino, uint64_t off,
                                         stm_extent_record *out_extent,
                                         uint64_t *out_next) {
    /* R167 P2-1: refuse NULL root_csum at the entry — the empty-triple
     * branch inside `stm_dataset_index_scan_engine_range_at` doesn't
     * touch root_csum, so a (paddr=0, gen=0, csum=NULL) call would
     * silently treat root_csum as "empty dataset"; tighter arg
     * validation here surfaces the bug as STM_EINVAL instead. The
     * paddr/gen=0 sentinel is still accepted (it's the documented
     * "empty dataset" triple); the NULL-csum gate is separate. */
    if (!idx || !out_extent || !root_csum) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    stm_dataset_index *ds_idx = ex_ds_idx(idx);
    if (ds_idx == NULL) return STM_EINVAL;

    const ex_frozen_tree tree = { .ds_idx = ds_idx, .paddr = root_paddr,
                                  .gen = root_gen, .csum = root_csum };
    ex_around_ctx c = ex_around_at(idx, dataset_id, off);
    ex_compared w = { 0 };
    stm_status s = STM_OK;
    /* A scan that begins with the file has met all that can reach the offset. */
    if (!c.overlaps && off > EX_STEP) {
        s = ex_captured_overlaps(idx, &tree, dataset_id, ino, off, false, &w);
        if (s != STM_OK) return s;
        c.overlaps = w.overlaps;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    c.hooked = true;
#endif
    c.over = true;
    s = ex_around(ex_scan_frozen, &tree, ino, &c);
    if (s == STM_OK && !c.overlaps && ex_reads_again(&w, &c)) {
        s = ex_captured_overlaps(idx, &tree, dataset_id, ino, off, true, &w);
        if (s != STM_OK) return s;
        c.overlaps = w.overlaps;
        if (c.overlaps) s = ex_around(ex_scan_frozen, &tree, ino, &c);
    }
    /* A record that covers the offset is its answer, whatever does not read. Without one that
     * may have been it: anywhere, where extents overlap or the file's beginning does not say;
     * else only behind the last record that begins at or before the offset. */
    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;
    return ex_answer(&c, s, out_extent, out_next);
}

stm_status stm_extent_index_lookup_at_root(stm_extent_index *idx,
                                              uint64_t dataset_id,
                                              uint64_t root_paddr,
                                              uint64_t root_gen,
                                              const uint8_t root_csum[32],
                                              uint64_t ino, uint64_t off,
                                              stm_extent_record *out_extent) {
    return ex_lookup_at_root_impl(idx, dataset_id, root_paddr, root_gen,
                                  root_csum, ino, off, out_extent, NULL);
}

stm_status stm_extent_index_lookup_or_next_at_root(stm_extent_index *idx,
                                                   uint64_t dataset_id,
                                                   uint64_t root_paddr,
                                                   uint64_t root_gen,
                                                   const uint8_t root_csum[32],
                                                   uint64_t ino, uint64_t off,
                                                   stm_extent_record *out_extent,
                                                   uint64_t *out_next) {
    if (!out_next) return STM_EINVAL;
    *out_next = UINT64_MAX;
    return ex_lookup_at_root_impl(idx, dataset_id, root_paddr, root_gen,
                                  root_csum, ino, off, out_extent, out_next);
}

/* ------------------------------------------------------------------ */
/* R167 P1-1: count snap-captured HOT EXTENT records by key_id —      */
/* keyschema sweep gate against pruning a DEK referenced by a frozen   */
/* tree's extent records.                                              */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t   want_key_id;
    size_t     count;
    uint64_t   ds;          /* the tree's dataset id        */
    stm_status err;         /* set on decode failure        */
} ex_key_id_refs_ctx;

static int ex_key_id_refs_adapter(const void *k, size_t klen,
                                    const void *v, size_t vlen,
                                    void *ctx_) {
    ex_key_id_refs_ctx *gc = ctx_;
    uint64_t ino = 0, off = 0;
    stm_status ks = ex_decode_key(k, klen, &ino, &off);
    if (ks != STM_OK) { gc->err = ks; return 1; }
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    stm_status vs = ex_decode_value(v, vlen, gc->ds, ino, off, &r);
    if (vs != STM_OK) { gc->err = vs; return 1; }
    /* Only HOT extents reference per-dataset DEKs; COLD records use the
     * pool-global metadata_key, which sweep doesn't touch. */
    if (r.kind == STM_EXTENT_KIND_HOT && r.key_id == gc->want_key_id) {
        gc->count++;
    }
    return 0;
}

stm_status stm_extent_index_count_key_id_refs_at(stm_extent_index *idx,
                                                   uint64_t dataset_id,
                                                   uint64_t root_paddr,
                                                   uint64_t root_gen,
                                                   const uint8_t root_csum[32],
                                                   uint64_t want_key_id,
                                                   size_t *out_count) {
    if (!idx || !root_csum || !out_count) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;
    *out_count = 0;

    stm_dataset_index *ds_idx = ex_ds_idx(idx);
    if (ds_idx == NULL) return STM_EINVAL;

    /* Whole-EXTENT-subspace bound — same shape as
     * `_collect_engine_data_paddrs_at`. */
    uint8_t lo[EX_KEY_LEN], hi[EX_KEY_LEN];
    stm_status k1 = ex_encode_key(0u,         0u,         lo);
    stm_status k2 = ex_encode_key(UINT64_MAX, UINT64_MAX, hi);
    if (k1 != STM_OK || k2 != STM_OK) return k1 != STM_OK ? k1 : k2;

    ex_key_id_refs_ctx gc = {
        .want_key_id = want_key_id,
        .count       = 0,
        .ds          = dataset_id,
        .err         = STM_OK,
    };
    /* An all-zero triple lands in the "empty dataset" path inside the
     * dataset-index helper; the scan returns STM_OK with no callback
     * invocations → gc.count stays 0. */
    stm_status rc = stm_dataset_index_scan_engine_range_at(
            ds_idx, dataset_id, root_paddr, root_gen, root_csum,
            lo, EX_KEY_LEN, hi, EX_KEY_LEN,
            ex_key_id_refs_adapter, &gc);
    if (rc != STM_OK) return rc;
    if (gc.err != STM_OK) return gc.err;
    *out_count = gc.count;
    return STM_OK;
}
