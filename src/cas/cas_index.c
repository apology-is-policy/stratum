/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Content-addressed cold-tier index (P7-CAS, v18).
 *
 *   see include/stratum/cas.h — public API + invariants.
 *   see specs/cas.tla -- formal model.
 *
 * The entries stand in one array, ascending by hash. On the disk is the image
 * of it (tree_image.h), a tree on device 0 under STM_BPTR_KIND_CAS.
 *
 * SPEC-TO-CODE mapping:
 *
 *   cas.tla::Init               → stm_cas_index_create
 *   cas.tla::WriteHot           → (extent layer; not modeled here)
 *   cas.tla::MigrateToCold (CAS-miss)
 *                                → stm_cas_insert
 *   cas.tla::MigrateToCold (CAS-hit) / Reflink-touches-cold
 *                                → stm_cas_ref
 *   cas.tla::RehydrateOnWrite (per-hash deref)
 *   cas.tla::DeleteFile (per-hash deref)
 *                                → stm_cas_deref
 *   cas.tla::GC                 → stm_cas_gc
 *   cas.tla::AdvanceTxg         → stm_cas_index_advance_txg
 *
 *   cas.tla::TypeOK             → field types in stm_cas_record
 *   cas.tla::CASIndexUnique     → upsert-by-hash (insert refuses dup)
 *   cas.tla::LengthPositive     → length ≥ 1 check in _insert
 *   cas.tla::BirthTxgBound      → gen ≤ current_txg check in _insert
 *   cas.tla::PaddrFreshness     → paddr-distinct invariant in
 *                                   _insert (within-set + cross-set)
 *   cas.tla::CASReplicasDisjoint
 *                                → cross-set paddr scan in _insert
 *   cas.tla::RefcountConsistent → refcount field updated by _ref /
 *                                   _deref; refcount=0 is a precondition
 *                                   for _gc.
 */
#include <stratum/cas.h>
#include <stratum/cas_testing.h>

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree_store.h>
#include <stratum/tree_image.h>
#include <stratum/super.h>

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/* Match snapshot.c / extent_index.c's must_lock / must_unlock pattern. */
static inline void must_lock(pthread_mutex_t *m) {
    int rc = pthread_mutex_lock(m);
    if (rc != 0) abort();
}
static inline void must_unlock(pthread_mutex_t *m) {
    int rc = pthread_mutex_unlock(m);
    if (rc != 0) abort();
}

/* An entry on the disk: the hash is the key, and the value has
 *
 *   off  size  field
 *     0    1   n_replicas (u8; 1..STM_CAS_MAX_REPLICAS=4)
 *     1    7   reserved (zero — anti-tamper)
 *     8   32   paddrs[STM_CAS_MAX_REPLICAS=4] (le64 each)
 *    40    8   refcount (le64; clamped at UINT32_MAX semantically)
 *    48    8   length (le64; chunk plaintext bytes)
 *    56    8   gen (le64; AEAD nonce gen of the stored chunk)
 */
#define CAS_KEY_LEN    STM_CAS_HASH_LEN          /* 32 */
#define CAS_VAL_LEN    64u

struct stm_cas_index {
    pthread_mutex_t   lock;
    stm_cas_record   *records;         /* ascending by content_hash */
    size_t            n_records;
    size_t            cap_records;
    size_t            n_unref;         /* of them, those without a reference */
    uint64_t          current_txg;

    stm_bdev         *bdev;
    stm_bootstrap    *boot;
    stm_btree_crypt_ctx cx;            /* its key borrowed; NULL until set */
    /* The tree under ub_cas_index_root: the entries with a reference. An entry
     * without one is there for the sweep alone and has no record on the disk
     * (cas.tla: GC takes it out), so what makes the last reference go, or a
     * first one come, touches its key, and the sweep itself does not. */
    stm_tree_image    image;
    uint8_t           rec[CAS_VAL_LEN];    /* cas_record's answer */
};

static const stm_tree_image_source CAS_SRC;

static inline pthread_mutex_t *cas_lock(const stm_cas_index *idx) {
    return (pthread_mutex_t *)&idx->lock;
}

/* ------------------------------------------------------------------ */
/* AD packing (ARCH §7.6.3).                                          */
/* ------------------------------------------------------------------ */

void stm_ad_cas_pack(const stm_ad_cas *ad,
                     uint8_t out[STM_AD_CAS_PACKED_LEN])
{
    le32 magic   = stm_store_le32(ad->magic);
    le32 version = stm_store_le32(ad->version);
    le64 pu0     = stm_store_le64(ad->pool_uuid[0]);
    le64 pu1     = stm_store_le64(ad->pool_uuid[1]);

    size_t o = 0;
    memcpy(out + o, magic.v,   4); o += 4;
    memcpy(out + o, version.v, 4); o += 4;
    memcpy(out + o, pu0.v,     8); o += 8;
    memcpy(out + o, pu1.v,     8); o += 8;
    memcpy(out + o, ad->content_hash, STM_CAS_HASH_LEN); o += STM_CAS_HASH_LEN;
    /* 4+4+8+8+32 = 56 bytes. */
    (void)o;
}

/* ------------------------------------------------------------------ */
/* Internal helpers (caller holds idx->lock).                         */
/* ------------------------------------------------------------------ */

/* The first record whose hash is not below `hash`; n_records when none is. */
static size_t first_from_locked(const stm_cas_index *idx,
                                   const uint8_t hash[STM_CAS_HASH_LEN])
{
    size_t lo = 0, hi = idx->n_records;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2u;
        if (memcmp(idx->records[mid].content_hash, hash, STM_CAS_HASH_LEN) < 0)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return lo;
}

/* Look up a record by hash. Returns the index in idx->records or -1. */
static ptrdiff_t find_by_hash_locked(const stm_cas_index *idx,
                                        const uint8_t hash[STM_CAS_HASH_LEN])
{
    const size_t i = first_from_locked(idx, hash);
    return i < idx->n_records && memcmp(idx->records[i].content_hash, hash,
                                        STM_CAS_HASH_LEN) == 0
         ? (ptrdiff_t)i : -1;
}

/* True iff `paddr` appears in any live entry's replica set. */
static bool paddr_in_use_locked(const stm_cas_index *idx, uint64_t paddr) {
    for (size_t i = 0; i < idx->n_records; i++) {
        const stm_cas_record *r = &idx->records[i];
        for (uint8_t k = 0; k < r->n_replicas; k++) {
            if (r->paddrs[k] == paddr) return true;
        }
    }
    return false;
}

/* True iff `paddrs[0..n)` are pairwise distinct, all non-zero, and
 * within bounds. */
static bool replica_set_is_valid(const uint64_t *paddrs, size_t n) {
    if (n < 1 || n > STM_CAS_MAX_REPLICAS) return false;
    for (size_t i = 0; i < n; i++) {
        if (paddrs[i] == 0) return false;
        for (size_t j = i + 1; j < n; j++) {
            if (paddrs[i] == paddrs[j]) return false;
        }
    }
    return true;
}

/* True iff `hash` is all-zero (reserved sentinel — invalid in production). */
static bool hash_is_zero(const uint8_t hash[STM_CAS_HASH_LEN]) {
    for (size_t i = 0; i < STM_CAS_HASH_LEN; i++) if (hash[i] != 0) return false;
    return true;
}

/* Put a record in its place in the array. Caller holds the lock. */
static stm_status records_insert(stm_cas_index *idx, const stm_cas_record *r) {
    if (idx->n_records == idx->cap_records) {
        size_t new_cap = idx->cap_records == 0 ? 8u : idx->cap_records * 2u;
        stm_cas_record *grown = realloc(idx->records,
                                         new_cap * sizeof(stm_cas_record));
        if (!grown) return STM_ENOMEM;
        idx->records = grown;
        idx->cap_records = new_cap;
    }
    const size_t at = first_from_locked(idx, r->content_hash);
    memmove(idx->records + at + 1u, idx->records + at,
            (idx->n_records - at) * sizeof *idx->records);
    idx->records[at] = *r;
    idx->n_records++;
    return STM_OK;
}

static void records_remove_at(stm_cas_index *idx, size_t i) {
    idx->n_records--;
    memmove(idx->records + i, idx->records + i + 1u,
            (idx->n_records - i) * sizeof *idx->records);
}

/* ========================================================================= */
/* Lifecycle.                                                                  */
/* ========================================================================= */

stm_status stm_cas_index_create(uint64_t current_txg,
                                  stm_cas_index **out) {
    if (!out) return STM_EINVAL;

    stm_cas_index *idx = calloc(1, sizeof(*idx));
    if (!idx) return STM_ENOMEM;

    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) { free(idx); return STM_ENOMEM; }
    (void)pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
    int rc = pthread_mutex_init(&idx->lock, &attr);
    pthread_mutexattr_destroy(&attr);
    if (rc != 0) { free(idx); return STM_ENOMEM; }

    idx->records     = NULL;
    idx->n_records   = 0;
    idx->cap_records = 0;
    idx->current_txg = current_txg;
    stm_tree_image_init(&idx->image, &CAS_SRC, idx, STM_TREE_IMAGE_ID_CAS);

    *out = idx;
    return STM_OK;
}

void stm_cas_index_close(stm_cas_index *idx) {
    if (!idx) return;
    stm_tree_image_close(&idx->image);
    free(idx->records);
    pthread_mutex_destroy(&idx->lock);
    free(idx);
}

stm_status stm_cas_index_current_txg(const stm_cas_index *idx,
                                       uint64_t *out_txg) {
    if (!idx || !out_txg) return STM_EINVAL;
    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    *out_txg = idx->current_txg;
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_cas_index_advance_txg(stm_cas_index *idx,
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

/* ========================================================================= */
/* Mutations.                                                                  */
/* ========================================================================= */

stm_status stm_cas_insert(stm_cas_index *idx,
                            const uint8_t content_hash[STM_CAS_HASH_LEN],
                            const uint64_t *paddrs, size_t n_paddrs,
                            uint64_t length, uint64_t gen) {
    if (!idx || !content_hash || !paddrs) return STM_EINVAL;
    if (length == 0) return STM_EINVAL;
    if (!replica_set_is_valid(paddrs, n_paddrs)) return STM_EINVAL;
    if (hash_is_zero(content_hash)) return STM_EINVAL;

    must_lock(&idx->lock);

    if (gen > idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (find_by_hash_locked(idx, content_hash) >= 0) {
        must_unlock(&idx->lock);
        return STM_EEXIST;
    }

    /* CASReplicasDisjoint: every paddr must be fresh from any live
     * CAS entry's replica set. (Hot-vs-CAS disjointness — cas.tla::
     * HotColdReplicasDisjoint — is enforced by the caller, who allocates
     * fresh paddrs from the allocator's hot-side fresh pool before
     * invoking us.) */
    for (size_t i = 0; i < n_paddrs; i++) {
        if (paddr_in_use_locked(idx, paddrs[i])) {
            must_unlock(&idx->lock);
            return STM_EEXIST;
        }
    }

    stm_cas_record r;
    memcpy(r.content_hash, content_hash, STM_CAS_HASH_LEN);
    r.n_replicas = (uint8_t)n_paddrs;
    for (size_t i = 0; i < STM_CAS_MAX_REPLICAS; i++) {
        r.paddrs[i] = (i < n_paddrs) ? paddrs[i] : 0u;
    }
    r.refcount = 1u;
    r.length   = length;
    r.gen      = gen;

    stm_status as = records_insert(idx, &r);
    if (as != STM_OK) {
        must_unlock(&idx->lock);
        return as;
    }

    stm_tree_image_touch(&idx->image, content_hash);
    must_unlock(&idx->lock);
    return STM_OK;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
stm_status stm_cas_move_for_test(stm_cas_index *idx, const uint8_t content_hash[STM_CAS_HASH_LEN],
                                 uint8_t replica, uint64_t paddr) {
    if (!idx || !content_hash) return STM_EINVAL;
    must_lock(&idx->lock);
    const ptrdiff_t i = find_by_hash_locked(idx, content_hash);
    const bool has = i >= 0 && replica < idx->records[i].n_replicas;
    if (has) {
        idx->records[i].paddrs[replica] = paddr;
        stm_tree_image_touch(&idx->image, content_hash);
    }
    must_unlock(&idx->lock);
    return has ? STM_OK : STM_ENOENT;
}
#endif

stm_status stm_cas_ref(stm_cas_index *idx,
                        const uint8_t content_hash[STM_CAS_HASH_LEN]) {
    if (!idx || !content_hash) return STM_EINVAL;

    must_lock(&idx->lock);
    ptrdiff_t i = find_by_hash_locked(idx, content_hash);
    if (i < 0) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->records[i].refcount == UINT32_MAX) {
        must_unlock(&idx->lock);
        return STM_EOVERFLOW;
    }
    if (idx->records[i].refcount++ == 0u) idx->n_unref--;
    stm_tree_image_touch(&idx->image, content_hash);
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_cas_deref(stm_cas_index *idx,
                          const uint8_t content_hash[STM_CAS_HASH_LEN]) {
    return stm_cas_deref_many(idx, content_hash, 1u);
}

stm_status stm_cas_deref_many(stm_cas_index *idx,
                              const uint8_t content_hash[STM_CAS_HASH_LEN],
                              uint64_t n) {
    if (!idx || !content_hash || n == 0u) return STM_EINVAL;

    must_lock(&idx->lock);
    ptrdiff_t i = find_by_hash_locked(idx, content_hash);
    if (i < 0) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->records[i].refcount < n) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    idx->records[i].refcount -= (uint32_t)n;
    if (idx->records[i].refcount == 0u) idx->n_unref++;
    stm_tree_image_touch(&idx->image, content_hash);
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_cas_gc(stm_cas_index *idx,
                        const uint8_t content_hash[STM_CAS_HASH_LEN],
                        uint64_t *out_paddrs, size_t paddrs_cap,
                        size_t *out_n_paddrs) {
    if (!idx || !content_hash || !out_paddrs || !out_n_paddrs) return STM_EINVAL;

    must_lock(&idx->lock);
    ptrdiff_t i = find_by_hash_locked(idx, content_hash);
    if (i < 0) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->records[i].refcount > 0u) {
        must_unlock(&idx->lock);
        return STM_EBUSY;
    }
    if (paddrs_cap < (size_t)idx->records[i].n_replicas) {
        must_unlock(&idx->lock);
        return STM_ERANGE;
    }

    *out_n_paddrs = (size_t)idx->records[i].n_replicas;
    for (size_t k = 0; k < *out_n_paddrs; k++) {
        out_paddrs[k] = idx->records[i].paddrs[k];
    }

    records_remove_at(idx, (size_t)i);
    idx->n_unref--;
    must_unlock(&idx->lock);
    return STM_OK;
}

/* ========================================================================= */
/* Lookup + iteration.                                                         */
/* ========================================================================= */

stm_status stm_cas_lookup(const stm_cas_index *idx,
                            const uint8_t content_hash[STM_CAS_HASH_LEN],
                            stm_cas_record *out_record) {
    if (!idx || !content_hash || !out_record) return STM_EINVAL;
    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    ptrdiff_t i = find_by_hash_locked(idx, content_hash);
    if (i < 0) {
        must_unlock(lock);
        return STM_ENOENT;
    }
    *out_record = idx->records[i];
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_cas_iter(const stm_cas_index *idx,
                          stm_cas_iter_cb cb, void *ctx) {
    if (!idx || !cb) return STM_EINVAL;

    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    for (size_t i = 0; i < idx->n_records; i++) {
        if (!cb(&idx->records[i], ctx)) break;
    }
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_cas_count(const stm_cas_index *idx, size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    *out_count = idx->n_records;
    must_unlock(lock);
    return STM_OK;
}

uint64_t stm_cas_unreferenced(const stm_cas_index *idx) {
    if (!idx) return 0;
    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    const uint64_t n = idx->n_unref;
    must_unlock(lock);
    return n;
}

uint64_t stm_cas_unreferenced_before(const stm_cas_index *idx, uint64_t gen) {
    if (!idx) return 0;
    uint64_t n = 0;
    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    size_t left = idx->n_unref;
    for (size_t i = 0; left != 0u && i < idx->n_records; i++) {
        if (idx->records[i].refcount != 0u) continue;
        left--;
        if (idx->records[i].gen < gen) n++;
    }
    must_unlock(lock);
    return n;
}

/* =========================================================================
 * Persistence (P7-CAS, v18).
 * ========================================================================= */

static stm_status cas_encode_value(const stm_cas_record *r,
                                      uint8_t out[CAS_VAL_LEN]) {
    if (r->n_replicas < 1 || r->n_replicas > STM_CAS_MAX_REPLICAS) {
        return STM_ECORRUPT;
    }

    memset(out, 0, CAS_VAL_LEN);
    out[0] = r->n_replicas;
    /* bytes [1..7] reserved (zero, already zeroed). */
    for (uint8_t i = 0; i < r->n_replicas; i++) {
        if (r->paddrs[i] == 0) return STM_ECORRUPT;
        le64 p = stm_store_le64(r->paddrs[i]);
        memcpy(out + 8 + (size_t)i * 8, p.v, 8);
    }
    /* Trailing replica slots zero (memset already). */

    le64 refc = stm_store_le64((uint64_t)r->refcount);
    le64 len  = stm_store_le64(r->length);
    le64 gen  = stm_store_le64(r->gen);
    memcpy(out + 40, refc.v, 8);
    memcpy(out + 48, len.v,  8);
    memcpy(out + 56, gen.v,  8);
    return STM_OK;
}

static stm_status cas_decode_value(const uint8_t *in, size_t in_len,
                                      const uint8_t hash[STM_CAS_HASH_LEN],
                                      stm_cas_record *out_rec) {
    if (in_len != CAS_VAL_LEN) return STM_ECORRUPT;
    uint8_t n_replicas = in[0];
    if (n_replicas < 1 || n_replicas > STM_CAS_MAX_REPLICAS) return STM_ECORRUPT;
    /* bytes [1..7] reserved — must be zero (anti-tamper). */
    for (size_t i = 1; i < 8; i++) if (in[i] != 0) return STM_ECORRUPT;

    uint64_t paddrs[STM_CAS_MAX_REPLICAS];
    for (uint8_t i = 0; i < STM_CAS_MAX_REPLICAS; i++) {
        le64 p_le;
        memcpy(p_le.v, in + 8 + (size_t)i * 8, 8);
        paddrs[i] = stm_load_le64(p_le);
    }
    /* Slots [n_replicas..STM_CAS_MAX_REPLICAS) MUST be zero. */
    for (uint8_t i = n_replicas; i < STM_CAS_MAX_REPLICAS; i++) {
        if (paddrs[i] != 0) return STM_ECORRUPT;
    }
    /* Active slots must be non-zero + pairwise distinct. */
    for (uint8_t i = 0; i < n_replicas; i++) {
        if (paddrs[i] == 0) return STM_ECORRUPT;
        for (uint8_t j = (uint8_t)(i + 1); j < n_replicas; j++) {
            if (paddrs[i] == paddrs[j]) return STM_ECORRUPT;
        }
    }

    le64 refc_le, len_le, gen_le;
    memcpy(refc_le.v, in + 40, 8);
    memcpy(len_le.v,  in + 48, 8);
    memcpy(gen_le.v,  in + 56, 8);

    uint64_t refc = stm_load_le64(refc_le);
    uint64_t len  = stm_load_le64(len_le);
    uint64_t gen  = stm_load_le64(gen_le);

    if (refc > (uint64_t)UINT32_MAX) return STM_ECORRUPT;
    if (len == 0u) return STM_ECORRUPT;
    if (refc == 0u) return STM_ECORRUPT; /* refcount=0 is GC-pending; not persisted */

    memcpy(out_rec->content_hash, hash, STM_CAS_HASH_LEN);
    out_rec->n_replicas = n_replicas;
    for (uint8_t i = 0; i < STM_CAS_MAX_REPLICAS; i++) {
        out_rec->paddrs[i] = paddrs[i];
    }
    out_rec->refcount = (uint32_t)refc;
    out_rec->length   = len;
    out_rec->gen      = gen;
    return STM_OK;
}

/* ---- What the image asks (caller holds idx->lock). ---- */

static stm_status cas_record(void *owner, const uint8_t *key,
                                const void **out_val, size_t *out_len) {
    stm_cas_index *idx = owner;
    ptrdiff_t i = find_by_hash_locked(idx, key);
    if (i < 0 || idx->records[i].refcount == 0u) return STM_ENOENT;
    *out_val = idx->rec;
    *out_len = CAS_VAL_LEN;
    return cas_encode_value(&idx->records[i], idx->rec);
}

static stm_status cas_each(void *owner,
                              stm_status (*put)(void *ctx, const uint8_t *key),
                              void *ctx) {
    const stm_cas_index *idx = owner;
    stm_status rc = STM_OK;
    for (size_t i = 0; rc == STM_OK && i < idx->n_records; i++)
        if (idx->records[i].refcount != 0u)
            rc = put(ctx, idx->records[i].content_hash);
    return rc;
}

static uint64_t cas_live(void *owner) {
    const stm_cas_index *idx = owner;
    return idx->n_records - idx->n_unref;
}

static const stm_tree_image_source CAS_SRC = {
    .key_len = CAS_KEY_LEN, .record = cas_record, .each = cas_each,
    .count = cas_live,
};

/* Storage and crypt context are set, so that a tree can be read or written. */
static bool cas_bound_locked(const stm_cas_index *idx) {
    return idx->boot != NULL && idx->cx.metadata_key != NULL;
}

static void cas_place_locked(stm_cas_index *idx) {
    if (cas_bound_locked(idx))
        stm_tree_image_place(&idx->image, idx->boot, idx->bdev, /*device=*/0,
                             &idx->cx);
}

/* ---- Public persistence API. ---- */

stm_status stm_cas_index_set_storage(stm_cas_index *idx,
                                        stm_bdev *bdev_0,
                                        stm_bootstrap *boot_0) {
    if (!idx || !bdev_0 || !boot_0) return STM_EINVAL;
    must_lock(&idx->lock);
    idx->bdev = bdev_0;
    idx->boot = boot_0;
    cas_place_locked(idx);
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_cas_index_set_crypt_ctx(stm_cas_index *idx,
                                       const stm_btree_crypt_ctx *cx) {
    if (!idx || !stm_btree_crypt_ctx_keyed(cx)) return STM_EINVAL;
    must_lock(&idx->lock);
    idx->cx = *cx;
    cas_place_locked(idx);
    must_unlock(&idx->lock);
    return STM_OK;
}

/* #791: report every bootstrap node the durable CAS index tree occupies. */
stm_status stm_cas_index_reconcile_mark(stm_cas_index *idx,
                                           stm_reconcile_mark_fn fn, void *ctx) {
    if (!idx || !fn) return STM_EINVAL;
    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    stm_tree_image_mark(&idx->image, fn, ctx);
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_cas_index_flush(stm_cas_index *idx, uint64_t gen,
                                  stm_tree_image_root *out) {
    if (!idx || !out) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = cas_bound_locked(idx)
                 ? stm_tree_image_flush(&idx->image, gen, out) : STM_EINVAL;
    must_unlock(&idx->lock);
    return s;
}

stm_status stm_cas_index_finalize(stm_cas_index *idx) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = stm_tree_image_finalize(&idx->image);
    must_unlock(&idx->lock);
    return s;
}

void stm_cas_index_abort(stm_cas_index *idx) {
    if (!idx) return;
    must_lock(&idx->lock);
    stm_tree_image_abort(&idx->image);
    must_unlock(&idx->lock);
}

void stm_cas_index_keep(stm_cas_index *idx, bool durable) {
    if (!idx) return;
    must_lock(&idx->lock);
    stm_tree_image_keep(&idx->image, durable);
    must_unlock(&idx->lock);
}

/* load — atomic shadow swap. */

typedef struct {
    stm_cas_record *shadow;
    size_t          shadow_len;
    size_t          shadow_cap;
    uint64_t        max_gen;
    stm_status      err;
} cas_load_ctx;

static stm_status cas_shadow_append(cas_load_ctx *lc,
                                       const stm_cas_record *r) {
    if (lc->shadow_len == lc->shadow_cap) {
        size_t new_cap = lc->shadow_cap == 0 ? 8 : lc->shadow_cap * 2;
        stm_cas_record *new_buf = stm_tree_image_realloc(
            lc->shadow, new_cap * sizeof(stm_cas_record));
        if (!new_buf) return STM_ENOMEM;
        lc->shadow     = new_buf;
        lc->shadow_cap = new_cap;
    }
    lc->shadow[lc->shadow_len++] = *r;
    return STM_OK;
}

/* The hashes come ascending, each once, and all of CAS_KEY_LEN bytes. */
static int cas_load_iter(const void *k, size_t klen,
                            const void *v, size_t vlen, void *ctx_) {
    (void)klen;
    cas_load_ctx *lc = ctx_;
    const uint8_t *hash = k;
    if (hash_is_zero(hash)) { lc->err = STM_ECORRUPT; return 1; }

    stm_cas_record r;
    stm_status vs = cas_decode_value(v, vlen, hash, &r);
    if (vs != STM_OK) { lc->err = vs; return 1; }

    if (r.gen > lc->max_gen) lc->max_gen = r.gen;

    stm_status as = cas_shadow_append(lc, &r);
    if (as != STM_OK) { lc->err = as; return 1; }
    return 0;
}

static int cas_paddr_cmp(const void *a, const void *b) {
    const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* No block is the first of two replicas (CASReplicasDisjoint), on any device: no insert makes
 * that, on one that is being emptied neither. Whole runs of blocks, hot ones among them, the
 * mount compares after this (stm_extent_index_mount_validate), on the devices that stay. */
static stm_status cas_validate_shadow(const cas_load_ctx *lc) {
    if (lc->shadow_len == 0) return STM_OK;
    uint64_t *v = malloc(lc->shadow_len * STM_CAS_MAX_REPLICAS * sizeof *v);
    if (!v) return STM_ENOMEM;
    size_t n = 0;
    for (size_t i = 0; i < lc->shadow_len; i++)
        for (uint8_t k = 0; k < lc->shadow[i].n_replicas; k++)
            v[n++] = lc->shadow[i].paddrs[k];
    qsort(v, n, sizeof *v, cas_paddr_cmp);
    stm_status s = STM_OK;
    for (size_t i = 1; s == STM_OK && i < n; i++)
        if (v[i - 1u] == v[i]) s = STM_ECORRUPT;
    free(v);
    return s;
}

stm_status stm_cas_index_load(stm_cas_index *idx,
                                 const stm_tree_image_root *root, bool written) {
    if (!idx || !root || root->paddr == 0) return STM_EINVAL;
    must_lock(&idx->lock);
    if (!cas_bound_locked(idx)) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    cas_load_ctx lc = {0};
    stm_status s = stm_tree_image_load(&idx->image, root, cas_load_iter, &lc);
    if (lc.err != STM_OK) s = lc.err;
    if (s == STM_OK && written) s = cas_validate_shadow(&lc);
    if (s != STM_OK) {
        /* A tree refused is not the image of these records. */
        stm_tree_image_close(&idx->image);
        cas_place_locked(idx);
        free(lc.shadow);
        must_unlock(&idx->lock);
        return s;
    }

    /* Atomic swap. */
    free(idx->records);
    idx->records      = lc.shadow;
    idx->n_records    = lc.shadow_len;
    idx->cap_records  = lc.shadow_cap;
    idx->n_unref      = 0;

    if (lc.max_gen > idx->current_txg) {
        idx->current_txg = lc.max_gen;
    }

    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_cas_index_verify(const stm_cas_index *idx) {
    if (!idx) return STM_EINVAL;
    pthread_mutex_t *lock = cas_lock(idx);
    must_lock(lock);
    stm_status s = cas_bound_locked(idx) ? stm_tree_image_verify(&idx->image)
                                         : STM_EINVAL;
    must_unlock(lock);
    return s;
}

stm_status stm_cas_index_check(stm_cas_index *idx, bool *out_same) {
    if (!idx || !out_same) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = cas_bound_locked(idx)
                 ? stm_tree_image_check(&idx->image, out_same) : STM_EINVAL;
    must_unlock(&idx->lock);
    return s;
}

stm_status stm_cas_index_measure(stm_cas_index *idx, stm_tree_image_size *out,
                                 uint64_t *out_unref) {
    if (!idx || !out || !out_unref) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = cas_bound_locked(idx)
                 ? stm_tree_image_measure(&idx->image, CAS_VAL_LEN, out)
                 : STM_EINVAL;
    if (s == STM_OK) *out_unref = idx->n_unref;
    must_unlock(&idx->lock);
    return s;
}
