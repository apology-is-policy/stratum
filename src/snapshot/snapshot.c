/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Per-dataset snapshot index.
 *
 *   see include/stratum/snapshot.h — public API + invariants.
 *   see specs/snapshot.tla -- formal model.
 *
 * In-RAM linear-array implementation analogous to src/dataset/dataset.c.
 * Slots are append-only — Delete marks ABSENT, the slot stays.
 * Persistent storage (ub_snap_root + btree_store) is a follow-on chunk.
 */
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree.h>
#include <stratum/btree_store.h>
#include <stratum/btree_engine.h>   /* #791 reconcile: walk captured snap content roots */
#include <stratum/engine_store.h>   /* #791 reconcile: STM_ENGINE_STORE_VT + ctx */
#include <stratum/super.h>

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/*
 * R29 self-audit P1 (also affects dataset module): ERRORCHECK pthread
 * mutex returns EDEADLK on reentry-from-same-thread, but if the
 * caller doesn't check the return code the inner lock call proceeds
 * unsafely AND the inner unlock releases the OUTER's lock claim,
 * exposing state to concurrent writers. We use ERRORCHECK to surface
 * contract violations (iter callback re-entering a public API) as
 * a hard abort rather than a silent race or silent hang.
 */
static inline void must_lock(pthread_mutex_t *m) {
    int rc = pthread_mutex_lock(m);
    if (rc != 0) abort();
}
static inline void must_unlock(pthread_mutex_t *m) {
    int rc = pthread_mutex_unlock(m);
    if (rc != 0) abort();
}

typedef struct {
    stm_snapshot_entry e;
    bool               present;

    /* P6-deadlist: per-snapshot incremental dead-list (dead_list.tla).
     * Owned by the slot; freed in close + load_at + delete (transferred
     * to caller). dead_count <= dead_capacity <= STM_SNAP_DEAD_LIST_MAX.
     * NULL/0 for slots with no overwrites. */
    uint64_t          *dead_list;
    size_t             dead_count;
    size_t             dead_capacity;

    /* P7-CAS-4c: per-snapshot cold-extent dead-list. Flat byte buffer
     * of N×STM_SNAP_HASH_LEN bytes — N=cold_dead_count. Each entry is
     * a content_hash for a cold extent record dropped from the live
     * dataset DURING this snap's lifetime. snap_delete transfers the
     * buffer to caller for stm_cas_deref routing.
     * cold_dead_count <= cold_dead_capacity <= STM_SNAP_COLD_DEAD_LIST_MAX.
     * NULL/0 for slots with no cold-record overwrites. */
    uint8_t           *cold_dead_list;
    size_t             cold_dead_count;
    size_t             cold_dead_capacity;

    /* 9.7-impl-2-routing: per-snapshot bootstrap-allocator dead-list.
     * Mirrors the paddr-tier dead-list above but for engine NODE
     * paddrs allocated via stm_bootstrap_reserve. Reclaim at
     * snap_delete routes through stm_bootstrap_free (NOT
     * stm_alloc_free); fs.c::stm_fs_delete_snapshot dispatches.
     * boot_dead_count <= boot_dead_capacity <=
     *   STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX. NULL/0 for slots with no
     * engine NODE overwrites. */
    uint64_t          *boot_dead_list;
    size_t             boot_dead_count;
    size_t             boot_dead_capacity;

    /* A rollback that will delete this snapshot has checked it unheld:
     * no hold may be taken until the delete or stm_snapshot_unclaim. */
    bool               claimed;
} snapshot_slot;

struct stm_snapshot_index {
    pthread_mutex_t lock;
    snapshot_slot  *slots;
    size_t          slots_len;
    size_t          slots_cap;
    uint64_t        next_id;       /* monotonic; starts at 1 */
    uint64_t        retained_blocks;  /* past a dead list; RAM only */
    uint64_t        retained_nodes;
    uint64_t        current_txg;

    /* ----- Persistence (P6-persist), mirrors stm_dataset_index. ----- */
    stm_bdev       *bdev;
    stm_bootstrap  *boot;
    const uint8_t  *metadata_key;
    uint64_t        pool_uuid[2];
    uint64_t        device_uuid[2];
    bool            crypt_set;
    uint64_t        root_paddr;
    uint64_t        root_gen;
    uint8_t         root_csum[32];
    bool            dirty;
    bool            boot_lists_unverified;

    /* ----- Clone-dependency hook (P6-clone). ----- */
    stm_snapshot_clone_check_cb clone_check_cb;
    void                       *clone_check_ctx;
};

/*
 * Cast away const on idx->lock for pthread_mutex_*. Safe per POSIX —
 * mutex is logically a separate state component from the data, and
 * read-only API methods (lookup/count/iter) still need exclusive
 * access to serialize against concurrent writers.
 */
static inline pthread_mutex_t *snap_lock(const stm_snapshot_index *idx) {
    return (pthread_mutex_t *)&idx->lock;
}

/* ------------------------------------------------------------------ */
/* Internal helpers (caller must hold idx->lock).                     */
/* ------------------------------------------------------------------ */

static size_t find_slot_locked(const stm_snapshot_index *idx,
                                  uint64_t snap_id) {
    for (size_t i = 0; i < idx->slots_len; i++) {
        if (idx->slots[i].e.snapshot_id == snap_id) return i;
    }
    return (size_t)-1;
}

/*
 * Sibling-name uniqueness: for snapshots, "sibling" means same
 * dataset_id. Two PRESENT snapshots of the same dataset cannot share
 * a name. Across-dataset name reuse is permitted (each dataset's
 * snapshot namespace is independent).
 */
static bool name_taken_in_dataset_locked(const stm_snapshot_index *idx,
                                            uint64_t dataset_id,
                                            const uint8_t *name,
                                            uint32_t name_len,
                                            uint64_t exclude_id) {
    for (size_t i = 0; i < idx->slots_len; i++) {
        const snapshot_slot *s = &idx->slots[i];
        if (!s->present) continue;
        if (s->e.snapshot_id == exclude_id) continue;
        if (s->e.dataset_id != dataset_id) continue;
        if (s->e.name_len != name_len) continue;
        if (memcmp(s->e.name, name, name_len) == 0) return true;
    }
    return false;
}

/*
 * Find the highest-id PRESENT snapshot for a dataset.
 * Returns STM_SNAP_NO_PREV if none.
 *
 * R29 P2-1: divergence from snapshot.tla. The spec persists a single
 * `most_recent_snap` variable past Delete (so a subsequent Create
 * gets `prev_snap_id = <ABSENT snap id>` and the chain walk filters
 * ABSENT links). The C impl computes most_recent dynamically and
 * skips ABSENT — so a subsequent Create gets a TIGHTER chain
 * (`prev_snap_id = previous PRESENT snap`). Both shapes satisfy
 * snapshot.tla::ChainTxgOrdered; the impl's variant produces a
 * cleaner chain with no dangling ABSENT links. The spec text could
 * be relaxed to match; deferred since safety is preserved either way.
 */
static uint64_t most_recent_locked(const stm_snapshot_index *idx,
                                       uint64_t dataset_id) {
    uint64_t best = STM_SNAP_NO_PREV;
    for (size_t i = 0; i < idx->slots_len; i++) {
        const snapshot_slot *s = &idx->slots[i];
        if (!s->present) continue;
        if (s->e.dataset_id != dataset_id) continue;
        if (s->e.snapshot_id > best) best = s->e.snapshot_id;
    }
    return best;
}

static size_t append_slot_locked(stm_snapshot_index *idx) {
    if (idx->slots_len == idx->slots_cap) {
        size_t new_cap = idx->slots_cap == 0 ? 8 : idx->slots_cap * 2;
        snapshot_slot *new_slots = realloc(idx->slots,
                                              new_cap * sizeof(snapshot_slot));
        if (!new_slots) return (size_t)-1;
        idx->slots = new_slots;
        idx->slots_cap = new_cap;
    }
    size_t new_idx = idx->slots_len++;
    memset(&idx->slots[new_idx], 0, sizeof(snapshot_slot));
    return new_idx;
}

/* ------------------------------------------------------------------ */
/* Public API.                                                        */
/* ------------------------------------------------------------------ */

stm_status stm_snapshot_index_create(uint64_t current_txg,
                                       stm_snapshot_index **out) {
    if (!out) return STM_EINVAL;
    *out = NULL;

    stm_snapshot_index *idx = calloc(1, sizeof(*idx));
    if (!idx) return STM_ENOMEM;

    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) {
        free(idx);
        return STM_ENOMEM;
    }
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
    int mr = pthread_mutex_init(&idx->lock, &attr);
    pthread_mutexattr_destroy(&attr);
    if (mr != 0) {
        free(idx);
        return STM_ENOMEM;
    }

    idx->next_id     = 1;
    idx->current_txg = current_txg;
    idx->dirty       = true;  /* fresh state — needs first persist */

    *out = idx;
    return STM_OK;
}

void stm_snapshot_index_close(stm_snapshot_index *idx) {
    if (!idx) return;
    pthread_mutex_destroy(&idx->lock);
    /* P6-deadlist + P7-CAS-4c + 9.7-impl-2-routing: free per-slot
     * dead-list arrays (paddr-tier + cold-tier + bootstrap-tier). */
    for (size_t i = 0; i < idx->slots_len; i++) {
        free(idx->slots[i].dead_list);
        free(idx->slots[i].cold_dead_list);
        free(idx->slots[i].boot_dead_list);
    }
    free(idx->slots);
    free(idx);
}

stm_status stm_snapshot_index_advance_txg(stm_snapshot_index *idx,
                                            uint64_t new_txg) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    /* Equal value is no-op; only strict regression refused. */
    if (new_txg < idx->current_txg) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    idx->current_txg = new_txg;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_index_current_txg(const stm_snapshot_index *idx,
                                             uint64_t *out_txg) {
    if (!idx || !out_txg) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    *out_txg = idx->current_txg;
    must_unlock(lock);
    return STM_OK;
}

/* P9-CTL-1d-actions-snapshot-create: snapshot-name char validation,
 * mirror of dataset.c's name_chars_valid (R99 P2-1 carry). Refuses
 * bytes < 0x20 (control chars including \n / \r / \t / \0) and
 * == 0x7F (DEL). UTF-8 multi-byte sequences (≥ 0x80) accepted
 * unchanged. Hardens every present and future surface that displays
 * snapshot names in line-oriented format (a /ctl/ surface listing
 * snapshot metadata is the immediate consumer; future /datasets/
 * <id>/snapshots/<name>/properties etc. inherit). Without this gate
 * a snapshot named "innocent\nflags: 0xdeadbeef" could inject a
 * forged property line into any future presentation surface — same
 * confused-deputy attack vector R99 P2-1 closed for dataset names. */
static bool stm_snap_name_chars_valid(const uint8_t *name, size_t name_len)
{
    for (size_t i = 0; i < name_len; i++) {
        uint8_t c = name[i];
        if (c < 0x20 || c == 0x7F) return false;
    }
    return true;
}

/* P7-14: shared body for stm_snapshot_create + the test-only
 * stm_snapshot_create_for_test. R46 P3-2: the entire arg-
 * validation prelude lives here so a future check added to one
 * caller can't drift away from the other.
 *
 * skip_chain_check=false: production path; full R40 P2-1
 *   in-process validator (refuses STM_EINVAL on extent_txg < prev's).
 * skip_chain_check=true: test-only path; the resulting on-disk
 *   shape will violate snapshot.tla::ChainExtentTxgOrdered and the
 *   next mount's sp_validate_shadow will reject it with
 *   STM_ECORRUPT. Used to exercise the structural validator's
 *   chain-inversion branch in regression tests.
 */
static stm_status snapshot_create_inner(stm_snapshot_index *idx,
                                           uint64_t dataset_id,
                                           const char *name,
                                           uint64_t tree_root_paddr,
                                           uint64_t root_gen,
                                           const uint8_t root_csum[32],
                                           uint64_t extent_txg,
                                           bool skip_chain_check,
                                           uint64_t *out_id) {
    if (!idx || !name || !out_id) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;
    *out_id = 0;
    size_t name_len = strlen(name);
    if (name_len == 0 || name_len > STM_SNAP_NAME_MAX) return STM_EINVAL;
    /* R99 P2-1 carry from dataset.c: refuse control chars + DEL.
     * Validates BEFORE name-collision check so syntactically-bad
     * names get a clean STM_EINVAL ("not even tried") rather than
     * leaking existence info via STM_EEXIST. */
    if (!stm_snap_name_chars_valid((const uint8_t *)name, name_len))
        return STM_EINVAL;

    must_lock(&idx->lock);

    /* R29 P3-1: defensive saturation on the monotonic counters.
     * UINT64_MAX is millennia away under realistic workloads, but
     * a hostile / buggy caller could push us there. Refuse cleanly
     * rather than wrap into an id collision or a backwards txg. */
    if (idx->next_id == UINT64_MAX || idx->current_txg == UINT64_MAX) {
        must_unlock(&idx->lock);
        return STM_EOVERFLOW;
    }

    if (name_taken_in_dataset_locked(idx, dataset_id,
                                       (const uint8_t *)name,
                                       (uint32_t)name_len, 0)) {
        must_unlock(&idx->lock);
        return STM_EEXIST;
    }

    uint64_t prev_snap = most_recent_locked(idx, dataset_id);

    /* R40 P2-1: defend against the racing-creator scenario where
     * thread T1 read sync.current_gen=G, thread T2 commits
     * (current_gen=G+2) and creates a snap with extent_txg=G+2,
     * then T1 acquires idx->lock and tries to install a snap with
     * its stale extent_txg=G. Without this check, T1's snap would
     * be persisted with extent_txg < its prev's extent_txg,
     * violating snapshot.tla::ChainExtentTxgOrdered. The next
     * mount's structural validator (sp_validate_shadow) would
     * reject the chain with STM_ECORRUPT, leaving the pool
     * unmountable. Refuse the create here with STM_EINVAL so the
     * racing thread can retry with a fresher gen instead of
     * silently corrupting the on-disk shape. P7-14: the test-only
     * `_for_test` variant skips this check to construct the
     * chain-inverted shape on disk and verify the on-disk
     * validator rejects it. */
    if (!skip_chain_check && prev_snap != STM_SNAP_NO_PREV) {
        size_t prev_idx = find_slot_locked(idx, prev_snap);
        if (prev_idx != (size_t)-1 && idx->slots[prev_idx].present) {
            if (extent_txg < idx->slots[prev_idx].e.extent_txg) {
                must_unlock(&idx->lock);
                return STM_EINVAL;
            }
        }
    }

    size_t new_slot = append_slot_locked(idx);
    if (new_slot == (size_t)-1) {
        must_unlock(&idx->lock);
        return STM_ENOMEM;
    }

    /* Spec: each Create bumps current_txg + stamps the new snap's
     * created_txg = post-bump current_txg. */
    idx->current_txg += 1;

    uint64_t id = idx->next_id++;
    snapshot_slot *s = &idx->slots[new_slot];
    s->e.snapshot_id     = id;
    s->e.dataset_id      = dataset_id;
    s->e.name_len        = (uint32_t)name_len;
    memcpy(s->e.name, name, name_len);
    s->e.name[name_len]  = '\0';
    s->e.tree_root_paddr = tree_root_paddr;
    /* 9.7-impl-3: capture the per-dataset engine root triple verbatim.
     * root_csum NULL ⇒ all-zero (append_slot_locked memset the slot,
     * so the csum is already zero in that case). The triple is opaque
     * to the snapshot module — not validated here. */
    s->e.root_gen        = root_gen;
    if (root_csum != NULL) memcpy(s->e.root_csum, root_csum, 32);
    s->e.created_txg     = idx->current_txg;
    s->e.extent_txg      = extent_txg;
    s->e.prev_snap_id    = prev_snap;
    s->e.hold_count      = 0;
    s->e.flags           = 0;
    s->e.long_holds      = 0;
    s->present           = true;

    *out_id = id;
    idx->dirty = true;

    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_create(stm_snapshot_index *idx,
                                 uint64_t dataset_id,
                                 const char *name,
                                 uint64_t tree_root_paddr,
                                 uint64_t root_gen,
                                 const uint8_t root_csum[32],
                                 uint64_t extent_txg,
                                 uint64_t *out_id) {
    return snapshot_create_inner(idx, dataset_id, name,
                                    tree_root_paddr, root_gen, root_csum,
                                    extent_txg,
                                    /*skip_chain_check=*/false, out_id);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* R46 P2-1: this symbol is opt-in via the STRATUM_BUILD_TESTING_HOOKS
 * compile flag. The CMake test build sets the flag PUBLIC on
 * stm_snapshot so the symbol is in the test-linked archive AND the
 * test sources see the prototype in <stratum/snapshot_testing.h>;
 * a production build configured with -DSTRATUM_BUILD_TESTING_HOOKS=OFF
 * compiles neither the prototype nor the definition, so no chain-
 * ordering bypass can reach a production binary even via mistaken
 * include or hand-rolled extern. */
stm_status stm_snapshot_create_for_test(stm_snapshot_index *idx,
                                          uint64_t dataset_id,
                                          const char *name,
                                          uint64_t tree_root_paddr,
                                          uint64_t root_gen,
                                          const uint8_t root_csum[32],
                                          uint64_t extent_txg,
                                          uint64_t *out_id) {
    return snapshot_create_inner(idx, dataset_id, name,
                                    tree_root_paddr, root_gen, root_csum,
                                    extent_txg,
                                    /*skip_chain_check=*/true, out_id);
}

stm_status stm_snapshot_set_prev_for_test(stm_snapshot_index *idx,
                                          uint64_t snapshot_id,
                                          uint64_t prev_snap_id) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    idx->slots[s].e.prev_snap_id = prev_snap_id;
    idx->dirty = true;
    must_unlock(&idx->lock);
    return STM_OK;
}
#endif /* STRATUM_BUILD_TESTING_HOOKS */

/* The nearest older PRESENT snapshot of slot `s`'s dataset, or (size_t)-1. */
static size_t older_neighbour_locked(const stm_snapshot_index *idx, size_t s)
{
    size_t best = (size_t)-1;
    const snapshot_slot *me = &idx->slots[s];
    for (size_t k = 0; k < idx->slots_len; k++) {
        const snapshot_slot *c = &idx->slots[k];
        if (k == s || !c->present) continue;
        if (c->e.dataset_id != me->e.dataset_id) continue;
        if (c->e.snapshot_id >= me->e.snapshot_id) continue;
        if (best == (size_t)-1 ||
            c->e.snapshot_id > idx->slots[best].e.snapshot_id) best = k;
    }
    return best;
}

/* Grow *list so it holds `want` elements of `elem` bytes, up to `max`. On a failed
 * grow the list keeps what it has and *cap is unchanged, and the caller retains. */
static void list_grow_locked(void **list, size_t *cap, size_t want, size_t max,
                             size_t elem)
{
    if (want > max) want = max;
    if (want <= *cap) return;
    void *grown = realloc(*list, want * elem);
    if (!grown) return;
    *list = grown;
    *cap  = want;
}

/* Move slot `from`'s lists onto slot `to`, which may not have room: past its caps
 * or out of memory an entry stays allocated with no list naming it, counted, as a
 * drop past a list does. A cold hash past the cap is a deref never made. */
static void merge_dead_lists_locked(stm_snapshot_index *idx, size_t from,
                                    size_t to)
{
    snapshot_slot *f = &idx->slots[from];
    snapshot_slot *t = &idx->slots[to];

    list_grow_locked((void **)&t->dead_list, &t->dead_capacity,
                     t->dead_count + f->dead_count, STM_SNAP_DEAD_LIST_MAX,
                     sizeof(uint64_t));
    for (size_t i = 0; i < f->dead_count; i++) {
        if (t->dead_count < t->dead_capacity) {
            t->dead_list[t->dead_count++] = f->dead_list[i];
        } else {
            idx->retained_blocks++;
        }
    }
    f->dead_count = 0;

    list_grow_locked((void **)&t->boot_dead_list, &t->boot_dead_capacity,
                     t->boot_dead_count + f->boot_dead_count,
                     STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX, sizeof(uint64_t));
    for (size_t i = 0; i < f->boot_dead_count; i++) {
        if (t->boot_dead_count < t->boot_dead_capacity) {
            t->boot_dead_list[t->boot_dead_count++] = f->boot_dead_list[i];
        } else {
            idx->retained_nodes++;
        }
    }
    f->boot_dead_count = 0;

    list_grow_locked((void **)&t->cold_dead_list, &t->cold_dead_capacity,
                     t->cold_dead_count + f->cold_dead_count,
                     STM_SNAP_COLD_DEAD_LIST_MAX, STM_SNAP_HASH_LEN);
    for (size_t i = 0; i < f->cold_dead_count; i++) {
        if (t->cold_dead_count < t->cold_dead_capacity) {
            memcpy(t->cold_dead_list + t->cold_dead_count * STM_SNAP_HASH_LEN,
                   f->cold_dead_list + i * STM_SNAP_HASH_LEN, STM_SNAP_HASH_LEN);
            t->cold_dead_count++;
        } else {
            idx->retained_blocks++;
        }
    }
    f->cold_dead_count = 0;
    idx->dirty = true;
}

static stm_status snapshot_delete_common(stm_snapshot_index *idx,
                                         uint64_t snapshot_id,
                                         bool move_down,
                                         uint64_t **out_freed_paddrs,
                                         size_t *out_freed_count,
                                         uint8_t **out_freed_cold_hashes,
                                         size_t *out_freed_cold_count,
                                         uint64_t **out_freed_boot_paddrs,
                                         size_t *out_freed_boot_count) {
    if (!idx || !out_freed_paddrs || !out_freed_count
        || !out_freed_cold_hashes || !out_freed_cold_count) return STM_EINVAL;
    /* R158 P3-5: zero the existing pair outputs BEFORE the mismatched-
     * NULL check. The header docstring promises "on non-OK return both
     * pairs are zero/NULL" — that contract MUST hold for the
     * mismatched-NULL EINVAL exit too. */
    *out_freed_paddrs       = NULL;
    *out_freed_count        = 0;
    *out_freed_cold_hashes  = NULL;
    *out_freed_cold_count   = 0;
    /* 9.7-impl-2-routing: bootstrap-tier output is atomic in (paddrs,
     * count) — both NULL ⇒ caller doesn't want this list (back-compat
     * surface for tests + bench); both non-NULL ⇒ caller consumes it.
     * Mismatched NULL refused (drops the dead-list silently otherwise). */
    if ((out_freed_boot_paddrs == NULL) != (out_freed_boot_count == NULL)) {
        return STM_EINVAL;
    }
    if (out_freed_boot_paddrs) {
        *out_freed_boot_paddrs = NULL;
        *out_freed_boot_count  = 0;
    }
    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->slots[s].e.hold_count > 0 || idx->slots[s].e.long_holds > 0) {
        must_unlock(&idx->lock);
        return STM_EBUSY;
    }
    /* P6-clone: clone.tla::SnapWithClonesUndeletable. If a clone-check
     * cb is registered, refuse delete when any clone references this
     * snap. Cb runs while we hold idx->lock; cb is contract-bound NOT
     * to call back into stm_snapshot_* — it queries other modules
     * (typically the dataset index) with their own locks. */
    if (idx->clone_check_cb &&
        idx->clone_check_cb(snapshot_id, idx->clone_check_ctx)) {
        must_unlock(&idx->lock);
        return STM_EBUSY;
    }
    /* An older snapshot of the dataset may name anything on these lists: a block
     * in both views goes on the newer's list when it is overwritten. The lists
     * carry no birth to tell, so with an older PRESENT neighbour they all move to
     * it and nothing is freed; the oldest snapshot's delete frees what is left
     * (dead_list.tla::SnapDelete). A block only the deleted one held costs space
     * until then. */
    if (move_down) {
        size_t older = older_neighbour_locked(idx, s);
        if (older != (size_t)-1) merge_dead_lists_locked(idx, s, older);
    }
    /* P6-deadlist + P7-CAS-4c + 9.7-impl-2-routing: transfer ALL THREE
     * dead-lists to caller for reclaim (stm_alloc_free for the paddr-tier,
     * stm_cas_deref for cold, and stm_bootstrap_free for the engine NODE
     * bootstrap-tier): empty when they moved to an older neighbour.
     *
     * If the caller passes NULL out_freed_boot_paddrs (back-compat
     * surface for tests that don't wire engine NODE retention), the
     * bootstrap-tier list is FREED here. This is a leak in principle
     * — those engine NODE paddrs become orphaned in the bootstrap
     * allocator — but only for callers that explicitly opted out.
     * Production callers (fs.c) always pass non-NULL.
     *
     * Note: we do this AFTER all the refusal checks above (hold, clone-
     * cb), so a refused delete leaves all dead-lists intact. */
    snapshot_slot *slot = &idx->slots[s];
    *out_freed_paddrs   = slot->dead_list;
    *out_freed_count    = slot->dead_count;
    slot->dead_list     = NULL;
    slot->dead_count    = 0;
    slot->dead_capacity = 0;

    *out_freed_cold_hashes = slot->cold_dead_list;
    *out_freed_cold_count  = slot->cold_dead_count;
    slot->cold_dead_list     = NULL;
    slot->cold_dead_count    = 0;
    slot->cold_dead_capacity = 0;

    if (out_freed_boot_paddrs) {
        *out_freed_boot_paddrs = slot->boot_dead_list;
        *out_freed_boot_count  = slot->boot_dead_count;
    } else {
        /* R158 P3-3: back-compat path for callers that don't wire engine
         * NODE retention (tests + bench). The paddrs PERMANENTLY leak in
         * the bootstrap allocator — scrub does not detect "bit set in
         * bootstrap bitmap but unreferenced" at v2.0. Production callers
         * (fs.c::stm_fs_delete_snapshot) always pass non-NULL to receive
         * + reclaim them via stm_alloc_bootstrap + stm_bootstrap_free. */
        free(slot->boot_dead_list);
    }
    slot->boot_dead_list     = NULL;
    slot->boot_dead_count    = 0;
    slot->boot_dead_capacity = 0;

    /* Absent slots are not encoded: the next snapshot's link goes past this one. */
    for (size_t i = 0; i < idx->slots_len; i++) {
        snapshot_slot *next = &idx->slots[i];
        if (next->present && next->e.prev_snap_id == snapshot_id)
            next->e.prev_snap_id = slot->e.prev_snap_id;
    }

    slot->present = false;
    slot->claimed = false;
    idx->dirty    = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_delete(stm_snapshot_index *idx,
                                 uint64_t snapshot_id,
                                 uint64_t **out_freed_paddrs,
                                 size_t *out_freed_count,
                                 uint8_t **out_freed_cold_hashes,
                                 size_t *out_freed_cold_count,
                                 uint64_t **out_freed_boot_paddrs,
                                 size_t *out_freed_boot_count) {
    return snapshot_delete_common(idx, snapshot_id, true,
                                  out_freed_paddrs, out_freed_count,
                                  out_freed_cold_hashes, out_freed_cold_count,
                                  out_freed_boot_paddrs, out_freed_boot_count);
}

stm_status stm_snapshot_delete_past_rollback(stm_snapshot_index *idx,
                                             uint64_t snapshot_id,
                                             uint64_t **out_freed_paddrs,
                                             size_t *out_freed_count,
                                             uint8_t **out_freed_cold_hashes,
                                             size_t *out_freed_cold_count,
                                             uint64_t **out_freed_boot_paddrs,
                                             size_t *out_freed_boot_count) {
    return snapshot_delete_common(idx, snapshot_id, false,
                                  out_freed_paddrs, out_freed_count,
                                  out_freed_cold_hashes, out_freed_cold_count,
                                  out_freed_boot_paddrs, out_freed_boot_count);
}

/* 9.7-impl-4 (rollback): free + zero all three of a PRESENT snapshot's
 * dead-lists in place. The snapshot stays PRESENT. The contents are
 * DISCARDED — see the header docstring for why a rollback caller must
 * not reclaim them (the dead-list mixes now-live paddrs with garbage). */
stm_status stm_snapshot_clear_dead_lists(stm_snapshot_index *idx,
                                            uint64_t snapshot_id) {
    if (!idx) return STM_EINVAL;
    if (snapshot_id == 0) return STM_EINVAL;

    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    snapshot_slot *slot = &idx->slots[s];

    /* R157 P2-1: a snapshot with no dead-list entries is a no-op — do
     * not dirty the index (would force a needless re-serialize). */
    bool had_any = (slot->dead_count > 0) ||
                   (slot->cold_dead_count > 0) ||
                   (slot->boot_dead_count > 0);

    free(slot->dead_list);
    slot->dead_list     = NULL;
    slot->dead_count    = 0;
    slot->dead_capacity = 0;

    free(slot->cold_dead_list);
    slot->cold_dead_list     = NULL;
    slot->cold_dead_count    = 0;
    slot->cold_dead_capacity = 0;

    free(slot->boot_dead_list);
    slot->boot_dead_list     = NULL;
    slot->boot_dead_count    = 0;
    slot->boot_dead_capacity = 0;

    if (had_any) idx->dirty = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

/* Caller holds the lock. `s` names a PRESENT slot or is (size_t)-1. The capture
 * reads current_gen after its own commit, so the view is strictly below it and
 * the first write after the capture lands on it. */
static bool born_after_slot_locked(const stm_snapshot_index *idx, size_t s,
                                   uint64_t birth_gen)
{
    if (s == (size_t)-1 || !idx->slots[s].present) return false;
    const uint64_t txg = idx->slots[s].e.extent_txg;
    return birth_gen != 0 && txg != 0 && birth_gen >= txg;
}

bool stm_snapshot_index_outside_view(const stm_snapshot_index *idx,
                                     uint64_t snapshot_id, uint64_t birth_gen)
{
    if (!idx) return false;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    bool out = born_after_slot_locked(idx, find_slot_locked(idx, snapshot_id), birth_gen);
    must_unlock(lock);
    return out;
}

bool stm_snapshot_index_born_after_most_recent(const stm_snapshot_index *idx,
                                               uint64_t dataset_id,
                                               uint64_t birth_gen)
{
    if (!idx || dataset_id == 0) return false;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    uint64_t mr = most_recent_locked(idx, dataset_id);
    bool after = mr != STM_SNAP_NO_PREV &&
                 born_after_slot_locked(idx, find_slot_locked(idx, mr), birth_gen);
    must_unlock(lock);
    return after;
}

void stm_snapshot_index_note_retained(stm_snapshot_index *idx, bool node)
{
    if (!idx) return;
    must_lock(&idx->lock);
    if (node) idx->retained_nodes++;
    else      idx->retained_blocks++;
    must_unlock(&idx->lock);
}

void stm_snapshot_index_retained(const stm_snapshot_index *idx,
                                 uint64_t *out_blocks, uint64_t *out_nodes)
{
    if (!idx) return;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    if (out_blocks) *out_blocks = idx->retained_blocks;
    if (out_nodes)  *out_nodes  = idx->retained_nodes;
    must_unlock(lock);
}

stm_status stm_snapshot_index_overwrite_block(stm_snapshot_index *idx,
                                                 uint64_t dataset_id,
                                                 uint64_t paddr,
                                                 bool *out_should_free) {
    if (!idx || !out_should_free) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;
    if (paddr == 0) return STM_EINVAL;  /* paddr=0 reserved sentinel */
    *out_should_free = false;

    must_lock(&idx->lock);

    uint64_t mr = most_recent_locked(idx, dataset_id);
    if (mr == STM_SNAP_NO_PREV) {
        /* No PRESENT snap holds this paddr — caller frees directly per
         * dead_list.tla::OverwriteBlock with most_recent_snap = 0. */
        *out_should_free = true;
        must_unlock(&idx->lock);
        return STM_OK;
    }

    size_t s = find_slot_locked(idx, mr);
    /* most_recent_locked returns only PRESENT slots; missing ⇒ corruption. */
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ECORRUPT;
    }

    snapshot_slot *slot = &idx->slots[s];

    /* R33 P2: single-ownership defense-in-depth. dead_list.tla
     * requires that a paddr appears in at most one PRESENT snap's
     * dead_list at any time. The alloc layer's live-tracking is the
     * de-jure prevention (the same paddr is never re-issued while it
     * remains on a dead-list); this scan catches caller bugs upstream
     * before they corrupt the in-RAM index and surface only at the
     * next mount via sp_validate_shadow. Bounded by total live dead
     * entries (≤ STM_SNAP_DEAD_LIST_MAX × n_snaps). */
    for (size_t k = 0; k < idx->slots_len; k++) {
        const snapshot_slot *sk = &idx->slots[k];
        if (!sk->present) continue;
        for (size_t j = 0; j < sk->dead_count; j++) {
            if (sk->dead_list[j] == paddr) {
                must_unlock(&idx->lock);
                return STM_EINVAL;
            }
        }
    }

    if (slot->dead_count >= STM_SNAP_DEAD_LIST_MAX) {
        must_unlock(&idx->lock);
        return STM_ENOSPC;
    }

    if (slot->dead_count == slot->dead_capacity) {
        size_t new_cap = slot->dead_capacity == 0 ? 8u : slot->dead_capacity * 2u;
        if (new_cap > STM_SNAP_DEAD_LIST_MAX) new_cap = STM_SNAP_DEAD_LIST_MAX;
        uint64_t *new_buf = realloc(slot->dead_list,
                                       new_cap * sizeof(uint64_t));
        if (!new_buf) {
            must_unlock(&idx->lock);
            return STM_ENOMEM;
        }
        slot->dead_list     = new_buf;
        slot->dead_capacity = new_cap;
    }

    slot->dead_list[slot->dead_count++] = paddr;
    idx->dirty = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_dead_list_count(const stm_snapshot_index *idx,
                                           uint64_t snapshot_id,
                                           size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(lock);
        return STM_ENOENT;
    }
    *out_count = idx->slots[s].dead_count;
    must_unlock(lock);
    return STM_OK;
}

/* 9.7-impl-4c-iii: non-destructive read of a PRESENT snapshot's paddr
 * dead-list — returns a malloc'd copy of the contents. Caller frees.
 * Same lock + lookup posture as _count; the empty dead-list returns
 * STM_OK with *out_paddrs = NULL + *out_count = 0. */
stm_status stm_snapshot_dead_list_get(stm_snapshot_index *idx,
                                         uint64_t snapshot_id,
                                         uint64_t **out_paddrs,
                                         size_t *out_count) {
    if (!idx || !out_paddrs || !out_count) return STM_EINVAL;
    if (snapshot_id == 0) return STM_EINVAL;
    *out_paddrs = NULL;
    *out_count  = 0;

    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    const snapshot_slot *slot = &idx->slots[s];
    size_t n = slot->dead_count;
    if (n == 0) {
        must_unlock(&idx->lock);
        return STM_OK;
    }
    uint64_t *buf = malloc(n * sizeof *buf);
    if (!buf) {
        must_unlock(&idx->lock);
        return STM_ENOMEM;
    }
    memcpy(buf, slot->dead_list, n * sizeof *buf);
    *out_paddrs = buf;
    *out_count  = n;
    must_unlock(&idx->lock);
    return STM_OK;
}

/* 9.7-impl-2-routing: mirror of stm_snapshot_index_overwrite_block for
 * the bootstrap allocator class. Same semantics + same defense-in-depth
 * single-ownership scan + same caps, but the entry lands in
 * boot_dead_list[] instead of dead_list[]. */
stm_status stm_snapshot_index_overwrite_bootstrap_block(
    stm_snapshot_index *idx,
    uint64_t dataset_id,
    uint64_t paddr,
    bool *out_should_free) {
    if (!idx || !out_should_free) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;
    if (paddr == 0) return STM_EINVAL;
    *out_should_free = false;

    must_lock(&idx->lock);

    uint64_t mr = most_recent_locked(idx, dataset_id);
    if (mr == STM_SNAP_NO_PREV) {
        /* No PRESENT snap → caller frees directly via stm_bootstrap_free. */
        *out_should_free = true;
        must_unlock(&idx->lock);
        return STM_OK;
    }

    size_t s = find_slot_locked(idx, mr);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ECORRUPT;
    }

    snapshot_slot *slot = &idx->slots[s];

    /* R33 P2 single-ownership defense (mirror): a bootstrap paddr in
     * one PRESENT snap's boot_dead_list cannot appear in another's.
     * Scoped to the boot-tier; alloc-tier collisions are intentionally
     * permitted (different allocators may produce the same bit pattern;
     * the allocator class is the resolver). */
    for (size_t k = 0; k < idx->slots_len; k++) {
        const snapshot_slot *sk = &idx->slots[k];
        if (!sk->present) continue;
        for (size_t j = 0; j < sk->boot_dead_count; j++) {
            if (sk->boot_dead_list[j] == paddr) {
                must_unlock(&idx->lock);
                return STM_EINVAL;
            }
        }
    }

    if (slot->boot_dead_count >= STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX) {
        must_unlock(&idx->lock);
        return STM_ENOSPC;
    }

    if (slot->boot_dead_count == slot->boot_dead_capacity) {
        size_t new_cap = slot->boot_dead_capacity == 0
                            ? 8u
                            : slot->boot_dead_capacity * 2u;
        if (new_cap > STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX) {
            new_cap = STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX;
        }
        uint64_t *new_buf = realloc(slot->boot_dead_list,
                                       new_cap * sizeof(uint64_t));
        if (!new_buf) {
            must_unlock(&idx->lock);
            return STM_ENOMEM;
        }
        slot->boot_dead_list     = new_buf;
        slot->boot_dead_capacity = new_cap;
    }

    slot->boot_dead_list[slot->boot_dead_count++] = paddr;
    idx->dirty = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_bootstrap_dead_list_count(
    const stm_snapshot_index *idx,
    uint64_t snapshot_id,
    size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(lock);
        return STM_ENOENT;
    }
    *out_count = idx->slots[s].boot_dead_count;
    must_unlock(lock);
    return STM_OK;
}

/* 9.7-impl-4c-iii: non-destructive read of a PRESENT snapshot's
 * bootstrap (engine NODE) dead-list. Mirror of dead_list_get for the
 * boot tier. */
stm_status stm_snapshot_bootstrap_dead_list_get(stm_snapshot_index *idx,
                                                   uint64_t snapshot_id,
                                                   uint64_t **out_paddrs,
                                                   size_t *out_count) {
    if (!idx || !out_paddrs || !out_count) return STM_EINVAL;
    if (snapshot_id == 0) return STM_EINVAL;
    *out_paddrs = NULL;
    *out_count  = 0;

    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    const snapshot_slot *slot = &idx->slots[s];
    size_t n = slot->boot_dead_count;
    if (n == 0) {
        must_unlock(&idx->lock);
        return STM_OK;
    }
    uint64_t *buf = malloc(n * sizeof *buf);
    if (!buf) {
        must_unlock(&idx->lock);
        return STM_ENOMEM;
    }
    memcpy(buf, slot->boot_dead_list, n * sizeof *buf);
    *out_paddrs = buf;
    *out_count  = n;
    must_unlock(&idx->lock);
    return STM_OK;
}

/* P7-CAS-4c: route a dropped COLD-extent record to the most-recent
 * snap's cold-dead-list. See header for full contract.
 *
 * Realizes dead_list.tla::OverwriteCold at the C-impl boundary —
 * combines with stm_cas_deref (called by caller when out_should_deref =
 * true) to satisfy ColdExtentsTrackedSomewhere across the COW + snap-
 * delete lifecycle. */
stm_status stm_snapshot_index_overwrite_cold_block(stm_snapshot_index *idx,
                                                      uint64_t dataset_id,
                                                      const uint8_t content_hash[STM_SNAP_HASH_LEN],
                                                      bool *out_should_deref) {
    if (!idx || !out_should_deref) return STM_EINVAL;
    if (dataset_id == 0) return STM_EINVAL;
    if (!content_hash) return STM_EINVAL;
    /* Reject all-zero hash (CAS sentinel). */
    bool any_nonzero = false;
    for (size_t k = 0; k < STM_SNAP_HASH_LEN; k++) {
        if (content_hash[k] != 0) { any_nonzero = true; break; }
    }
    if (!any_nonzero) return STM_EINVAL;
    *out_should_deref = false;

    must_lock(&idx->lock);

    uint64_t mr = most_recent_locked(idx, dataset_id);
    if (mr == STM_SNAP_NO_PREV) {
        /* No PRESENT snap holds this hash — caller derefs directly per
         * dead_list.tla::OverwriteCold with most_recent_snap = 0. */
        *out_should_deref = true;
        must_unlock(&idx->lock);
        return STM_OK;
    }

    size_t s = find_slot_locked(idx, mr);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ECORRUPT;
    }

    snapshot_slot *slot = &idx->slots[s];

    /* R54 P1-1 fix: NO within-snap dedup-defense scan for cold hashes.
     *
     * The paddr-tier OverwriteBlock scans for duplicate paddrs (R33
     * P2) because paddrs are unique-owned — the alloc layer's live-
     * tracking guarantees a paddr in any snap's dead-list cannot
     * also be live, so a re-route of the same paddr is a caller bug.
     *
     * Cold-extent hashes are NOT unique-owned. Distinct cold extents
     * at distinct (ds, ino, off, len) coordinates legitimately share
     * a content_hash (intra-file dedup, cross-file dedup, FastCDC
     * sub-chunking with shared content). When a single COW operation
     * drops MULTIPLE cold records sharing a hash (e.g., overwriting
     * a whole file post-migrate-with-intra-file-dedup), the post-
     * deref bookend calls overwrite_cold_block once per record. A
     * dedup-defense scan would reject the second-and-later calls,
     * silently losing CAS-deref obligations and leaving the chunk
     * unreclaimable.
     *
     * The cold-dead-list is therefore a MULTISET of hashes — each
     * entry represents one distinct cold-record-drop's deref
     * obligation. dead_list.tla::ColdSingleOwnership is at the
     * cold-extent-ID level, not the hash level; the multiset shape
     * exactly matches the spec's `snap_cold_dead[s] \subseteq
     * ColdExtentIds` semantics. */

    if (slot->cold_dead_count >= STM_SNAP_COLD_DEAD_LIST_MAX) {
        must_unlock(&idx->lock);
        return STM_ENOSPC;
    }

    if (slot->cold_dead_count == slot->cold_dead_capacity) {
        size_t new_cap = slot->cold_dead_capacity == 0
                            ? 8u : slot->cold_dead_capacity * 2u;
        if (new_cap > STM_SNAP_COLD_DEAD_LIST_MAX) {
            new_cap = STM_SNAP_COLD_DEAD_LIST_MAX;
        }
        uint8_t *new_buf = realloc(slot->cold_dead_list,
                                      new_cap * STM_SNAP_HASH_LEN);
        if (!new_buf) {
            must_unlock(&idx->lock);
            return STM_ENOMEM;
        }
        slot->cold_dead_list     = new_buf;
        slot->cold_dead_capacity = new_cap;
    }

    memcpy(slot->cold_dead_list + slot->cold_dead_count * STM_SNAP_HASH_LEN,
            content_hash, STM_SNAP_HASH_LEN);
    slot->cold_dead_count++;
    idx->dirty = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_cold_dead_list_count(const stm_snapshot_index *idx,
                                                 uint64_t snapshot_id,
                                                 size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    /* R54 P3-3: snapshot_id == 0 is the pool sentinel, never a valid snap. */
    if (snapshot_id == 0) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(lock);
        return STM_ENOENT;
    }
    *out_count = idx->slots[s].cold_dead_count;
    must_unlock(lock);
    return STM_OK;
}

/* 9.7-impl-4c-iii: non-destructive read of a PRESENT snapshot's
 * cold-tier (CAS-class) dead-list. Hashes are packed in a buffer of
 * `*out_count * STM_SNAP_HASH_LEN` bytes — same layout as
 * `stm_snapshot_delete`'s `out_freed_cold_hashes` (the destructive
 * sibling). The list is a MULTISET; a hash may legitimately repeat. */
stm_status stm_snapshot_cold_dead_list_get(stm_snapshot_index *idx,
                                              uint64_t snapshot_id,
                                              uint8_t **out_hashes,
                                              size_t *out_count) {
    if (!idx || !out_hashes || !out_count) return STM_EINVAL;
    if (snapshot_id == 0) return STM_EINVAL;
    *out_hashes = NULL;
    *out_count  = 0;

    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    const snapshot_slot *slot = &idx->slots[s];
    size_t n = slot->cold_dead_count;
    if (n == 0) {
        must_unlock(&idx->lock);
        return STM_OK;
    }
    uint8_t *buf = malloc(n * STM_SNAP_HASH_LEN);
    if (!buf) {
        must_unlock(&idx->lock);
        return STM_ENOMEM;
    }
    memcpy(buf, slot->cold_dead_list, n * STM_SNAP_HASH_LEN);
    *out_hashes = buf;
    *out_count  = n;
    must_unlock(&idx->lock);
    return STM_OK;
}

void stm_snapshot_index_set_clone_check_cb(stm_snapshot_index *idx,
                                              stm_snapshot_clone_check_cb cb,
                                              void *ctx) {
    if (!idx) return;
    must_lock(&idx->lock);
    idx->clone_check_cb  = cb;
    idx->clone_check_ctx = ctx;
    must_unlock(&idx->lock);
}

stm_status stm_snapshot_hold(stm_snapshot_index *idx,
                               uint64_t snapshot_id) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->slots[s].claimed) {
        must_unlock(&idx->lock);
        return STM_EBUSY;
    }
    /* hold_count is uint32_t; saturate at UINT32_MAX rather than wrap.
     * Realistic deployments will never approach 4B holds; guard
     * against a hostile caller anyway. */
    if (idx->slots[s].e.hold_count == UINT32_MAX) {
        must_unlock(&idx->lock);
        return STM_EOVERFLOW;
    }
    idx->slots[s].e.hold_count++;
    idx->dirty = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_release(stm_snapshot_index *idx,
                                  uint64_t snapshot_id) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->slots[s].e.hold_count == 0) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    idx->slots[s].e.hold_count--;
    idx->dirty = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_long_hold(stm_snapshot_index *idx,
                                  uint64_t snapshot_id) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->slots[s].claimed) {
        must_unlock(&idx->lock);
        return STM_EBUSY;
    }
    if (idx->slots[s].e.long_holds == UINT32_MAX) {
        must_unlock(&idx->lock);
        return STM_EOVERFLOW;
    }
    idx->slots[s].e.long_holds++;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_long_release(stm_snapshot_index *idx,
                                     uint64_t snapshot_id) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    if (idx->slots[s].e.long_holds == 0) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    idx->slots[s].e.long_holds--;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_claim(stm_snapshot_index *idx,
                              const uint64_t *ids, size_t n) {
    if (!idx || (n > 0 && !ids)) return STM_EINVAL;
    must_lock(&idx->lock);
    for (size_t i = 0; i < n; i++) {
        size_t s = find_slot_locked(idx, ids[i]);
        if (s == (size_t)-1 || !idx->slots[s].present) {
            must_unlock(&idx->lock);
            return STM_ENOENT;
        }
        if (idx->slots[s].claimed || idx->slots[s].e.hold_count > 0 ||
            idx->slots[s].e.long_holds > 0) {
            must_unlock(&idx->lock);
            return STM_EBUSY;
        }
    }
    for (size_t i = 0; i < n; i++)
        idx->slots[find_slot_locked(idx, ids[i])].claimed = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

void stm_snapshot_unclaim(stm_snapshot_index *idx,
                          const uint64_t *ids, size_t n) {
    if (!idx || !ids) return;
    must_lock(&idx->lock);
    for (size_t i = 0; i < n; i++) {
        size_t s = find_slot_locked(idx, ids[i]);
        if (s != (size_t)-1 && idx->slots[s].present)
            idx->slots[s].claimed = false;
    }
    must_unlock(&idx->lock);
}

/* TLY-A5: toggle STM_SNAP_FLAG_ROLLBACK_COMPROMISED. Shared body for
 * mark (set=true) and unmark (set=false). Idempotent — dirty is set
 * only on a real bit change. */
static stm_status snapshot_set_compromised(stm_snapshot_index *idx,
                                             uint64_t snapshot_id,
                                             bool set) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    uint32_t old_flags = idx->slots[s].e.flags;
    uint32_t new_flags = set
        ? (old_flags |  STM_SNAP_FLAG_ROLLBACK_COMPROMISED)
        : (old_flags & ~STM_SNAP_FLAG_ROLLBACK_COMPROMISED);
    if (new_flags != old_flags) {
        idx->slots[s].e.flags = new_flags;
        idx->dirty = true;
    }
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_mark_compromised(stm_snapshot_index *idx,
                                           uint64_t snapshot_id) {
    return snapshot_set_compromised(idx, snapshot_id, true);
}

stm_status stm_snapshot_unmark_compromised(stm_snapshot_index *idx,
                                             uint64_t snapshot_id) {
    return snapshot_set_compromised(idx, snapshot_id, false);
}

stm_status stm_snapshot_lookup(const stm_snapshot_index *idx,
                                 uint64_t snapshot_id,
                                 stm_snapshot_entry *out) {
    if (!idx || !out) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(lock);
        return STM_ENOENT;
    }
    *out = idx->slots[s].e;
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_snapshot_count(const stm_snapshot_index *idx,
                                size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    size_t n = 0;
    for (size_t i = 0; i < idx->slots_len; i++) {
        if (idx->slots[i].present) n++;
    }
    *out_count = n;
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_snapshot_dataset_count(const stm_snapshot_index *idx,
                                         uint64_t dataset_id,
                                         size_t *out_count) {
    if (!idx || !out_count) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    size_t n = 0;
    for (size_t i = 0; i < idx->slots_len; i++) {
        if (idx->slots[i].present && idx->slots[i].e.dataset_id == dataset_id)
            n++;
    }
    *out_count = n;
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_snapshot_most_recent(const stm_snapshot_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t *out_id) {
    if (!idx || !out_id) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    *out_id = most_recent_locked(idx, dataset_id);
    must_unlock(lock);
    return STM_OK;
}

/* 9.7-impl-4d: enumerate PRESENT snapshots of `dataset_id` whose id is
 * STRICTLY GREATER than `target_snapshot_id`. Two-pass under the lock:
 * count, malloc, fill. The slots are in id order, so the ids are. */
stm_status stm_snapshot_collect_newer(const stm_snapshot_index *idx,
                                         uint64_t dataset_id,
                                         uint64_t target_snapshot_id,
                                         uint64_t **out_snap_ids,
                                         size_t *out_count) {
    if (!idx || !out_snap_ids || !out_count) return STM_EINVAL;
    if (dataset_id == 0 || target_snapshot_id == 0) return STM_EINVAL;
    *out_snap_ids = NULL;
    *out_count    = 0;

    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);

    size_t n = 0;
    for (size_t i = 0; i < idx->slots_len; i++) {
        const snapshot_slot *s = &idx->slots[i];
        if (!s->present) continue;
        if (s->e.dataset_id != dataset_id) continue;
        if (s->e.snapshot_id > target_snapshot_id) n++;
    }
    if (n == 0) {
        must_unlock(lock);
        return STM_OK;
    }

    uint64_t *buf = malloc(n * sizeof *buf);
    if (!buf) {
        must_unlock(lock);
        return STM_ENOMEM;
    }
    size_t j = 0;
    for (size_t i = 0; i < idx->slots_len; i++) {
        const snapshot_slot *s = &idx->slots[i];
        if (!s->present) continue;
        if (s->e.dataset_id != dataset_id) continue;
        if (s->e.snapshot_id > target_snapshot_id) {
            buf[j++] = s->e.snapshot_id;
        }
    }
    /* Defense-in-depth: j MUST equal n — the locked snapshot of the
     * slot table is consistent between the two passes. */
    if (j != n) {
        free(buf);
        must_unlock(lock);
        return STM_ECORRUPT;
    }
    *out_snap_ids = buf;
    *out_count    = n;
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_snapshot_iter(const stm_snapshot_index *idx,
                               stm_snapshot_iter_cb cb, void *ctx) {
    if (!idx || !cb) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    /* The slots are in id order: Create appends the next id, and a load
     * sorts (sp_slot_by_id). */
    for (size_t i = 0; i < idx->slots_len; i++) {
        if (!idx->slots[i].present) continue;
        if (!cb(&idx->slots[i].e, ctx)) break;
    }
    must_unlock(lock);
    return STM_OK;
}

/* =========================================================================
 * Persistence (P6-persist).
 *
 * Mirrors src/dataset/dataset.c's persistence. Snapshot index has no
 * pool-level defaults so the keyspace is just le64 snapshot_id (≥ 1).
 * ========================================================================= */

#define SP_KEY_LEN              8u
/* P7-8 v14: SP_VAL_FIXED grew 44 → 52 to accommodate the new 8-byte
 * extent_txg field inserted between created_txg (off 16) and
 * prev_snap_id (off 32).
 * 9.7-impl-3 v32: SP_VAL_FIXED grew 52 → 92 — root_gen (8 bytes @ 52)
 * + root_csum[32] (@ 60) appended at the END of the fixed prefix so
 * the v31 offsets 0..52 stay byte-identical. Each format era refuses
 * the prior via the SB version check before the decoder is reached. */
#define SP_VAL_FIXED            92u                          /* before name[] */
#define SP_DEAD_TAIL_FIXED      4u                            /* le32 dead_count */
#define SP_DEAD_PADDR_BYTES     8u                            /* le64 paddr */
/* P7-CAS-4c v19: cold-dead tail = 4 bytes count + 32 bytes per hash. */
#define SP_COLD_TAIL_FIXED      4u                            /* le32 cold_dead_count */
#define SP_COLD_HASH_BYTES      32u
/* 9.7-impl-2-routing v30→v31: bootstrap-dead tail = 4 bytes count +
 * 8 bytes per engine NODE paddr. */
#define SP_BOOT_TAIL_FIXED      4u                            /* le32 boot_dead_count */
#define SP_BOOT_PADDR_BYTES     8u                            /* le64 paddr */
#define SP_VAL_MAX              (SP_VAL_FIXED + STM_SNAP_NAME_MAX \
                                  + SP_DEAD_TAIL_FIXED \
                                  + STM_SNAP_DEAD_LIST_MAX * SP_DEAD_PADDR_BYTES \
                                  + SP_COLD_TAIL_FIXED \
                                  + STM_SNAP_COLD_DEAD_LIST_MAX * SP_COLD_HASH_BYTES \
                                  + SP_BOOT_TAIL_FIXED \
                                  + STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX * SP_BOOT_PADDR_BYTES)

static void sp_encode_key(uint64_t id, uint8_t out[SP_KEY_LEN]) {
    le64 k = stm_store_le64(id);
    memcpy(out, k.v, SP_KEY_LEN);
}

static uint64_t sp_decode_key(const uint8_t in[SP_KEY_LEN]) {
    le64 k;
    memcpy(k.v, in, SP_KEY_LEN);
    return stm_load_le64(k);
}

static size_t sp_encode_value(const snapshot_slot *s,
                                 uint8_t *out, size_t out_cap) {
    size_t need = (size_t)SP_VAL_FIXED + s->e.name_len
                + SP_DEAD_TAIL_FIXED
                + (size_t)s->dead_count * SP_DEAD_PADDR_BYTES
                + SP_COLD_TAIL_FIXED
                + (size_t)s->cold_dead_count * SP_COLD_HASH_BYTES
                + SP_BOOT_TAIL_FIXED
                + (size_t)s->boot_dead_count * SP_BOOT_PADDR_BYTES;
    if (out_cap < need) return 0;

    le64 ds   = stm_store_le64(s->e.dataset_id);
    le64 trp  = stm_store_le64(s->e.tree_root_paddr);
    le64 ctxg = stm_store_le64(s->e.created_txg);
    le64 etxg = stm_store_le64(s->e.extent_txg);
    le64 prev = stm_store_le64(s->e.prev_snap_id);
    le32 hc   = stm_store_le32(s->e.hold_count);
    le32 fl   = stm_store_le32(s->e.flags);
    le16 nl   = stm_store_le16((uint16_t)s->e.name_len);

    memcpy(out + 0,  ds.v,   8);
    memcpy(out + 8,  trp.v,  8);
    memcpy(out + 16, ctxg.v, 8);
    memcpy(out + 24, etxg.v, 8);
    memcpy(out + 32, prev.v, 8);
    memcpy(out + 40, hc.v,   4);
    memcpy(out + 44, fl.v,   4);
    memcpy(out + 48, nl.v,   2);
    /* out[50..52) is pad; zero. */
    out[50] = 0; out[51] = 0;
    /* 9.7-impl-3 v32: root_gen (@52) + root_csum[32] (@60) — the
     * captured per-dataset engine root triple, opaque metadata. */
    le64 rg = stm_store_le64(s->e.root_gen);
    memcpy(out + 52, rg.v, 8);
    memcpy(out + 60, s->e.root_csum, 32);
    if (s->e.name_len > 0) {
        memcpy(out + SP_VAL_FIXED, s->e.name, s->e.name_len);
    }

    /* P6-deadlist tail: dead_count then dead_paddrs[]. */
    size_t tail_off = (size_t)SP_VAL_FIXED + s->e.name_len;
    le32 dc = stm_store_le32((uint32_t)s->dead_count);
    memcpy(out + tail_off, dc.v, 4);
    tail_off += SP_DEAD_TAIL_FIXED;
    for (size_t i = 0; i < s->dead_count; i++) {
        le64 p = stm_store_le64(s->dead_list[i]);
        memcpy(out + tail_off, p.v, 8);
        tail_off += SP_DEAD_PADDR_BYTES;
    }

    /* P7-CAS-4c v19 tail: cold_dead_count then cold_dead_hashes[].
     * Each hash is 32 bytes verbatim — content_hash is opaque BLAKE3
     * output, not endian-converted. */
    le32 cdc = stm_store_le32((uint32_t)s->cold_dead_count);
    memcpy(out + tail_off, cdc.v, 4);
    tail_off += SP_COLD_TAIL_FIXED;
    if (s->cold_dead_count > 0 && s->cold_dead_list != NULL) {
        memcpy(out + tail_off, s->cold_dead_list,
                s->cold_dead_count * SP_COLD_HASH_BYTES);
    }
    tail_off += (size_t)s->cold_dead_count * SP_COLD_HASH_BYTES;

    /* 9.7-impl-2-routing v30→v31 tail: boot_dead_count then
     * boot_dead_paddrs[]. Each paddr is an engine NODE allocated via
     * stm_bootstrap_reserve; snap-delete routes through
     * stm_bootstrap_free per device, NOT stm_alloc_free. */
    le32 bdc = stm_store_le32((uint32_t)s->boot_dead_count);
    memcpy(out + tail_off, bdc.v, 4);
    tail_off += SP_BOOT_TAIL_FIXED;
    for (size_t i = 0; i < s->boot_dead_count; i++) {
        le64 p = stm_store_le64(s->boot_dead_list[i]);
        memcpy(out + tail_off, p.v, 8);
        tail_off += SP_BOOT_PADDR_BYTES;
    }
    return need;
}

static stm_status sp_decode_value(uint64_t id, const uint8_t *in,
                                     size_t in_len, snapshot_slot *out_slot) {
    if (in_len < SP_VAL_FIXED) return STM_ECORRUPT;

    le64 ds, trp, ctxg, etxg, prev, rg;
    le32 hc, fl;
    le16 nl;
    memcpy(ds.v,   in + 0,  8);
    memcpy(trp.v,  in + 8,  8);
    memcpy(ctxg.v, in + 16, 8);
    memcpy(etxg.v, in + 24, 8);
    memcpy(prev.v, in + 32, 8);
    memcpy(hc.v,   in + 40, 4);
    memcpy(fl.v,   in + 44, 4);
    memcpy(nl.v,   in + 48, 2);
    /* 9.7-impl-3 v32: root_gen (@52) + root_csum[32] (@60). The
     * in_len < SP_VAL_FIXED (now 92) guard above bounds both reads. */
    memcpy(rg.v,   in + 52, 8);

    uint16_t name_len = stm_load_le16(nl);
    if (name_len > STM_SNAP_NAME_MAX) return STM_ECORRUPT;

    /* P6-deadlist: read dead_count + paddrs[] from the tail. */
    size_t tail_off = (size_t)SP_VAL_FIXED + name_len;
    if (in_len < tail_off + SP_DEAD_TAIL_FIXED) return STM_ECORRUPT;
    le32 dc;
    memcpy(dc.v, in + tail_off, 4);
    uint32_t dead_count = stm_load_le32(dc);
    if (dead_count > STM_SNAP_DEAD_LIST_MAX) return STM_ECORRUPT;
    size_t paddr_tail_end = tail_off + SP_DEAD_TAIL_FIXED
                          + (size_t)dead_count * SP_DEAD_PADDR_BYTES;
    /* P7-CAS-4c v19: cold_dead_count + cold_dead_hashes[] tail. */
    if (in_len < paddr_tail_end + SP_COLD_TAIL_FIXED) return STM_ECORRUPT;
    le32 cdc;
    memcpy(cdc.v, in + paddr_tail_end, 4);
    uint32_t cold_dead_count = stm_load_le32(cdc);
    if (cold_dead_count > STM_SNAP_COLD_DEAD_LIST_MAX) return STM_ECORRUPT;
    size_t cold_tail_end = paddr_tail_end + SP_COLD_TAIL_FIXED
                         + (size_t)cold_dead_count * SP_COLD_HASH_BYTES;

    /* 9.7-impl-2-routing v30→v31: boot_dead_count + boot_dead_paddrs[]. */
    if (in_len < cold_tail_end + SP_BOOT_TAIL_FIXED) return STM_ECORRUPT;
    le32 bdc;
    memcpy(bdc.v, in + cold_tail_end, 4);
    uint32_t boot_dead_count = stm_load_le32(bdc);
    if (boot_dead_count > STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX) return STM_ECORRUPT;
    size_t expected = cold_tail_end + SP_BOOT_TAIL_FIXED
                    + (size_t)boot_dead_count * SP_BOOT_PADDR_BYTES;
    if (in_len != expected) return STM_ECORRUPT;

    memset(out_slot, 0, sizeof *out_slot);
    out_slot->present              = true;
    out_slot->e.snapshot_id        = id;
    out_slot->e.dataset_id         = stm_load_le64(ds);
    out_slot->e.tree_root_paddr    = stm_load_le64(trp);
    out_slot->e.root_gen           = stm_load_le64(rg);
    memcpy(out_slot->e.root_csum, in + 60, 32);
    out_slot->e.created_txg        = stm_load_le64(ctxg);
    out_slot->e.extent_txg         = stm_load_le64(etxg);
    out_slot->e.prev_snap_id       = stm_load_le64(prev);
    out_slot->e.hold_count         = stm_load_le32(hc);
    out_slot->e.flags              = stm_load_le32(fl);
    out_slot->e.name_len           = name_len;
    if (name_len > 0) {
        memcpy(out_slot->e.name, in + SP_VAL_FIXED, name_len);
    }
    out_slot->e.name[name_len] = '\0';

    if (dead_count > 0) {
        /* R33 P3-2: zero-initialized so a partial-paddr-decode error
         * leaves the buffer free of stale or partial entries that a
         * future caller might inadvertently read. */
        out_slot->dead_list = calloc((size_t)dead_count, sizeof(uint64_t));
        if (!out_slot->dead_list) return STM_ENOMEM;
        out_slot->dead_capacity = dead_count;
        out_slot->dead_count    = dead_count;
        size_t off = tail_off + SP_DEAD_TAIL_FIXED;
        for (size_t i = 0; i < dead_count; i++) {
            le64 p;
            memcpy(p.v, in + off + i * SP_DEAD_PADDR_BYTES, 8);
            out_slot->dead_list[i] = stm_load_le64(p);
            if (out_slot->dead_list[i] == 0) {
                /* paddr=0 reserved sentinel — refuse on decode. */
                free(out_slot->dead_list);
                out_slot->dead_list     = NULL;
                out_slot->dead_count    = 0;
                out_slot->dead_capacity = 0;
                return STM_ECORRUPT;
            }
        }
    }

    /* P7-CAS-4c v19: load cold-dead-list. Each entry is 32 bytes
     * verbatim; reject all-zero entries (CAS sentinel) for the same
     * reason paddr=0 is rejected above. */
    if (cold_dead_count > 0) {
        out_slot->cold_dead_list = calloc((size_t)cold_dead_count,
                                              SP_COLD_HASH_BYTES);
        if (!out_slot->cold_dead_list) {
            free(out_slot->dead_list);
            out_slot->dead_list     = NULL;
            out_slot->dead_count    = 0;
            out_slot->dead_capacity = 0;
            return STM_ENOMEM;
        }
        out_slot->cold_dead_capacity = cold_dead_count;
        out_slot->cold_dead_count    = cold_dead_count;
        size_t coff = paddr_tail_end + SP_COLD_TAIL_FIXED;
        memcpy(out_slot->cold_dead_list, in + coff,
                (size_t)cold_dead_count * SP_COLD_HASH_BYTES);
        for (size_t i = 0; i < cold_dead_count; i++) {
            const uint8_t *h = out_slot->cold_dead_list + i * SP_COLD_HASH_BYTES;
            bool any_nonzero = false;
            for (size_t k = 0; k < SP_COLD_HASH_BYTES; k++) {
                if (h[k] != 0) { any_nonzero = true; break; }
            }
            if (!any_nonzero) {
                free(out_slot->cold_dead_list);
                out_slot->cold_dead_list     = NULL;
                out_slot->cold_dead_count    = 0;
                out_slot->cold_dead_capacity = 0;
                free(out_slot->dead_list);
                out_slot->dead_list     = NULL;
                out_slot->dead_count    = 0;
                out_slot->dead_capacity = 0;
                return STM_ECORRUPT;
            }
        }
    }

    /* 9.7-impl-2-routing v30→v31: load bootstrap-dead-list. Each entry
     * is an engine NODE paddr (16-KiB granularity bootstrap reservation);
     * reject paddr=0 for the same reason as the paddr-tier. */
    if (boot_dead_count > 0) {
        out_slot->boot_dead_list = calloc((size_t)boot_dead_count,
                                             sizeof(uint64_t));
        if (!out_slot->boot_dead_list) {
            free(out_slot->cold_dead_list);
            out_slot->cold_dead_list     = NULL;
            out_slot->cold_dead_count    = 0;
            out_slot->cold_dead_capacity = 0;
            free(out_slot->dead_list);
            out_slot->dead_list     = NULL;
            out_slot->dead_count    = 0;
            out_slot->dead_capacity = 0;
            return STM_ENOMEM;
        }
        out_slot->boot_dead_capacity = boot_dead_count;
        out_slot->boot_dead_count    = boot_dead_count;
        size_t boff = cold_tail_end + SP_BOOT_TAIL_FIXED;
        for (size_t i = 0; i < boot_dead_count; i++) {
            le64 p;
            memcpy(p.v, in + boff + i * SP_BOOT_PADDR_BYTES, 8);
            out_slot->boot_dead_list[i] = stm_load_le64(p);
            /* R158 P3-6 defense-in-depth: boot-tier paddrs are
             * bootstrap-allocated and live on device 0 only at v2.0
             * (engine_store.c refuses non-zero device IDs at write/read
             * time). A tampered on-disk record with a non-zero device
             * byte would otherwise pass decode and fail downstream at
             * fs.c::stm_fs_delete_snapshot's per-device dispatch. */
            if (out_slot->boot_dead_list[i] == 0
                || stm_paddr_device(out_slot->boot_dead_list[i]) != 0) {
                free(out_slot->boot_dead_list);
                out_slot->boot_dead_list     = NULL;
                out_slot->boot_dead_count    = 0;
                out_slot->boot_dead_capacity = 0;
                free(out_slot->cold_dead_list);
                out_slot->cold_dead_list     = NULL;
                out_slot->cold_dead_count    = 0;
                out_slot->cold_dead_capacity = 0;
                free(out_slot->dead_list);
                out_slot->dead_list     = NULL;
                out_slot->dead_count    = 0;
                out_slot->dead_capacity = 0;
                return STM_ECORRUPT;
            }
        }
    }
    return STM_OK;
}

/* ---- btree_store vtable ---- */

typedef struct {
    stm_bootstrap *boot;
    stm_bdev      *bdev;
} sp_store_ctx;

static stm_status sp_store_reserve(void *ctx_, uint64_t *out_paddr) {
    sp_store_ctx *ctx = ctx_;
    return stm_bootstrap_reserve(ctx->boot, STM_BOOTSTRAP_UNIT_BLOCKS,
                                   /*hint_paddr=*/0, out_paddr);
}

static stm_status sp_store_free(void *ctx_, uint64_t paddr, uint64_t free_gen) {
    sp_store_ctx *ctx = ctx_;
    return stm_bootstrap_free(ctx->boot, paddr, STM_BOOTSTRAP_UNIT_BLOCKS,
                                free_gen);
}

static stm_status sp_store_write(void *ctx_, uint64_t paddr,
                                    const void *buf, size_t len) {
    sp_store_ctx *ctx = ctx_;
    if (stm_paddr_device(paddr) != 0) return STM_EINVAL;
    uint64_t byte_offset = stm_paddr_offset(paddr) * (uint64_t)STM_UB_SIZE;
    return stm_bdev_write(ctx->bdev, byte_offset, buf, len);
}

static stm_status sp_store_read(void *ctx_, uint64_t paddr,
                                   void *buf, size_t len) {
    sp_store_ctx *ctx = ctx_;
    if (stm_paddr_device(paddr) != 0) return STM_EINVAL;
    uint64_t byte_offset = stm_paddr_offset(paddr) * (uint64_t)STM_UB_SIZE;
    return stm_bdev_read(ctx->bdev, byte_offset, buf, len);
}

static const stm_btree_store_vtable SP_STORE_VT = {
    .reserve = sp_store_reserve,
    .free    = sp_store_free,
    .write   = sp_store_write,
    .read    = sp_store_read,
};

static inline sp_store_ctx sp_make_store_ctx(stm_snapshot_index *idx) {
    sp_store_ctx c = { .boot = idx->boot, .bdev = idx->bdev };
    return c;
}

static inline stm_btree_crypt_ctx sp_make_crypt_ctx(const stm_snapshot_index *idx) {
    stm_btree_crypt_ctx cx = { .metadata_key = idx->metadata_key };
    cx.pool_uuid[0]   = idx->pool_uuid[0];
    cx.pool_uuid[1]   = idx->pool_uuid[1];
    cx.device_uuid[0] = idx->device_uuid[0];
    cx.device_uuid[1] = idx->device_uuid[1];
    return cx;
}

/* ---- Public persistence API. ---- */

stm_status stm_snapshot_index_set_storage(stm_snapshot_index *idx,
                                             stm_bdev *bdev_0,
                                             stm_bootstrap *boot_0) {
    if (!idx || !bdev_0 || !boot_0) return STM_EINVAL;
    must_lock(&idx->lock);
    idx->bdev = bdev_0;
    idx->boot = boot_0;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_index_set_crypt_ctx(stm_snapshot_index *idx,
                                               const uint8_t *metadata_key,
                                               const uint64_t pool_uuid[2],
                                               const uint64_t device_uuid_0[2]) {
    if (!idx || !metadata_key || !pool_uuid || !device_uuid_0) return STM_EINVAL;
    must_lock(&idx->lock);
    idx->metadata_key   = metadata_key;
    idx->pool_uuid[0]   = pool_uuid[0];
    idx->pool_uuid[1]   = pool_uuid[1];
    idx->device_uuid[0] = device_uuid_0[0];
    idx->device_uuid[1] = device_uuid_0[1];
    idx->crypt_set      = true;
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_index_get_root(const stm_snapshot_index *idx,
                                          uint64_t *out_root_paddr,
                                          uint8_t out_root_csum[32]) {
    if (!idx || !out_root_paddr) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    *out_root_paddr = idx->root_paddr;
    if (out_root_csum) memcpy(out_root_csum, idx->root_csum, 32);
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_snapshot_index_get_gen(const stm_snapshot_index *idx,
                                         uint64_t *out_root_gen) {
    if (!idx || !out_root_gen) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    *out_root_gen = idx->root_gen;
    must_unlock(lock);
    return STM_OK;
}

/* #791: report every live bootstrap node the snapshot subsystem occupies. Two
 * tiers: (1) the snapshot INDEX btree_store tree, at UNIT_BLOCKS; (2) each
 * snapshot's CAPTURED content engine root -- a verbatim older dataset
 * btree_engine root (snapshot.c capture-triple) -- at NODE_BLOCKS. A snapshot
 * retains (pins) the engine nodes the live dataset has since superseded; those
 * nodes are reachable from the snapshot's older root, NOT the live dataset
 * root, so they MUST be walked here or the reconcile would free still-pinned
 * metadata -> corruption. Each captured root is opened as a TEMP engine (tree_id
 * = the snapshot's dataset_id, so the AEAD bind matches what the dataset wrote)
 * using the index's boot/bdev/crypt, walked, then destroyed. snap_idx routing
 * is NULL (a read-only walk never frees). An all-zero captured root (empty
 * snapshot) has no engine nodes and is skipped. */
struct sp_recon_relay { stm_reconcile_mark_fn fn; void *ctx; uint32_t nblocks; };
static int sp_recon_newer_first(const void *a, const void *b) {
    const snapshot_slot *x = *(snapshot_slot *const *)a;
    const snapshot_slot *y = *(snapshot_slot *const *)b;
    if (x->e.snapshot_id == y->e.snapshot_id) return 0;
    return x->e.snapshot_id < y->e.snapshot_id ? 1 : -1;
}
static int sp_recon_cb(uint64_t paddr, void *p) {
    struct sp_recon_relay *r = p;
    r->fn(r->ctx, paddr, r->nblocks);
    return 0;
}
stm_status stm_snapshot_index_reconcile_mark(stm_snapshot_index *idx,
                                                stm_bootstrap *boot,
                                                stm_reconcile_mark_fn fn,
                                                void *ctx) {
    if (!idx || !fn) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = STM_OK;

    if (idx->root_paddr != 0) {
        sp_store_ctx        sc = sp_make_store_ctx(idx);
        stm_btree_crypt_ctx cx = sp_make_crypt_ctx(idx);
        struct sp_recon_relay relay = { fn, ctx, STM_BOOTSTRAP_UNIT_BLOCKS };
        s = stm_btree_store_walk_paddrs(idx->root_paddr, idx->root_gen,
                                          idx->root_csum, &SP_STORE_VT, &sc, &cx,
                                          sp_recon_cb, &relay);
    }

    if (s == STM_OK) s = stm_bootstrap_reconcile_split(boot);

    /* engine cx == index cx today: a single pool-wide metadata_key + uuids,
     * and tree_id is NOT AEAD-bound (plaintext n_tree_id only), so opening the
     * captured engine with the snapshot index's key decrypts correctly.
     * TLY-A6 forward-note: when DEKs split per-dataset, this MUST resolve the
     * captured snapshot's dataset DEK (via keyschema) instead of idx's key, or
     * every captured-engine walk returns STM_EBADTAG -> abort -> no snapshot-
     * tier reclaim (the #791 leak silently returns for pools with snapshots). */
    stm_btree_crypt_ctx ecx = sp_make_crypt_ctx(idx);
    snapshot_slot **order = NULL;
    size_t n_order = 0;
    if (s == STM_OK && idx->slots_len != 0) {
        order = malloc(idx->slots_len * sizeof *order);
        if (!order) s = STM_ENOMEM;
    }
    if (s == STM_OK) {
        for (size_t i = 0; i < idx->slots_len; i++)
            if (idx->slots[i].present) order[n_order++] = &idx->slots[i];
        if (n_order > 1) qsort(order, n_order, sizeof *order, sp_recon_newer_first);
    }
    /* Newest first, so what is marked when a slot's turn comes is what strictly newer
     * views name. A list entry is never in one: it sits on the newest view naming its
     * node, and an entry moved down names no view above where it landed; only a clone
     * shares a node across datasets, and a clone has no snapshots. A node there was swept
     * by an older mount and reissued, so the entry holds nothing. Freed by the snapshot's
     * delete, it would go from under that view. */
    for (size_t k = 0; s == STM_OK && k < n_order; k++) {
        snapshot_slot *sl = order[k];
        size_t kept_entries = 0;
        for (size_t j = 0; j < sl->boot_dead_count; j++) {
            uint64_t paddr = sl->boot_dead_list[j];
            if (stm_bootstrap_reconcile_view_holds(boot, paddr)) {
                idx->dirty = true;
                continue;
            }
            sl->boot_dead_list[kept_entries++] = paddr;
        }
        sl->boot_dead_count = kept_entries;
        if (sl->e.tree_root_paddr == 0) continue;       /* no captured engine root */
        stm_engine_store_ctx ectx = {
            .boot = idx->boot, .bdev = idx->bdev, .snap_idx = NULL,
            .dataset_id = sl->e.dataset_id, .origin_snap_id = 0,
        };
        stm_btree_engine *eng = NULL;
        s = stm_btree_engine_open(&STM_ENGINE_STORE_VT, &ectx, &ecx,
                                    /*tree_id=*/sl->e.dataset_id,
                                    sl->e.tree_root_paddr, sl->e.root_gen,
                                    sl->e.root_csum, &eng);
        if (s != STM_OK) break;
        struct sp_recon_relay relay = { fn, ctx, STM_BOOTSTRAP_NODE_BLOCKS };
        s = stm_btree_engine_walk_paddrs(eng, sp_recon_cb, &relay);
        stm_btree_engine_destroy(eng);
    }
    free(order);

    /* A node on a list stays allocated until its snapshot lets go, in a view or
     * not: a delete moves entries to an older neighbour whose view may not name
     * them. Swept here, it would be reissued to a live tree and that delete would
     * free it from under the tree. A pool's older mounts did sweep them, so an entry
     * may name a node gone free or a live tree's by now: it holds nothing, and goes. */
    for (size_t i = 0; s == STM_OK && i < idx->slots_len; i++) {
        snapshot_slot *sl = &idx->slots[i];
        if (!sl->present) continue;
        size_t kept = 0;
        for (size_t j = 0; j < sl->boot_dead_count; j++) {
            uint64_t paddr = sl->boot_dead_list[j];
            if (stm_bootstrap_reconcile_entry_stale(boot, paddr)) {
                idx->dirty = true;
                continue;
            }
            fn(ctx, paddr, STM_BOOTSTRAP_NODE_BLOCKS);
            sl->boot_dead_list[kept++] = paddr;
        }
        sl->boot_dead_count = kept;
    }

    must_unlock(&idx->lock);
    return s;
}

void stm_snapshot_index_set_boot_lists_unverified(stm_snapshot_index *idx, bool unverified) {
    must_lock(&idx->lock);
    idx->boot_lists_unverified = unverified;
    must_unlock(&idx->lock);
}

bool stm_snapshot_index_boot_lists_unverified(const stm_snapshot_index *idx) {
    stm_snapshot_index *m = (stm_snapshot_index *)idx;
    must_lock(&m->lock);
    bool out = m->boot_lists_unverified;
    must_unlock(&m->lock);
    return out;
}

stm_status stm_snapshot_index_get_next_id(const stm_snapshot_index *idx,
                                             uint64_t *out_next_id) {
    if (!idx || !out_next_id) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    *out_next_id = idx->next_id;
    must_unlock(lock);
    return STM_OK;
}

stm_status stm_snapshot_index_set_next_id(stm_snapshot_index *idx,
                                             uint64_t next_id) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    uint64_t max_present = 0;
    for (size_t i = 0; i < idx->slots_len; i++) {
        if (!idx->slots[i].present) continue;
        if (idx->slots[i].e.snapshot_id > max_present)
            max_present = idx->slots[i].e.snapshot_id;
    }
    if (next_id <= max_present) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (next_id != idx->next_id) {
        idx->next_id = next_id;
        /* No dirty flip — sourced from UB. */
    }
    must_unlock(&idx->lock);
    return STM_OK;
}

static stm_status sp_build_btree_locked(const stm_snapshot_index *idx,
                                            stm_btree_mt **out_tree) {
    stm_btree_opts opts = stm_btree_opts_default();
    if (opts.target_entries < 512u) opts.target_entries = 512u;

    stm_btree_mt *t = NULL;
    stm_status ts = stm_btree_mt_new(&opts, &t);
    if (ts != STM_OK) return ts;

    uint8_t key[SP_KEY_LEN];
    uint8_t val[SP_VAL_MAX];
    for (size_t i = 0; i < idx->slots_len; i++) {
        const snapshot_slot *s = &idx->slots[i];
        if (!s->present) continue;
        sp_encode_key(s->e.snapshot_id, key);
        size_t vlen = sp_encode_value(s, val, sizeof val);
        if (vlen == 0) { stm_btree_mt_free(t); return STM_ERANGE; }
        stm_status is = stm_btree_mt_insert(t, key, SP_KEY_LEN, val, vlen);
        if (is != STM_OK) { stm_btree_mt_free(t); return is; }
    }

    *out_tree = t;
    return STM_OK;
}

stm_status stm_snapshot_index_commit(stm_snapshot_index *idx,
                                        uint64_t committed_gen,
                                        uint64_t *out_root_paddr,
                                        uint8_t out_root_csum[32]) {
    if (!idx || !out_root_paddr || !out_root_csum) return STM_EINVAL;
    must_lock(&idx->lock);

    if (!idx->crypt_set || !idx->bdev || !idx->boot) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    if (!idx->dirty && idx->root_paddr != 0) {
        *out_root_paddr = idx->root_paddr;
        memcpy(out_root_csum, idx->root_csum, 32);
        must_unlock(&idx->lock);
        return STM_OK;
    }

    stm_btree_mt *t = NULL;
    stm_status bs = sp_build_btree_locked(idx, &t);
    if (bs != STM_OK) {
        must_unlock(&idx->lock);
        return bs;
    }

    sp_store_ctx       sc = sp_make_store_ctx(idx);
    stm_btree_crypt_ctx cx = sp_make_crypt_ctx(idx);

    uint64_t new_paddr = 0;
    uint8_t  new_csum[32];
    stm_status ss = stm_btree_store_serialize(t, committed_gen,
                                                 /*tree_id=*/0u,
                                                 &SP_STORE_VT, &sc, &cx,
                                                 &new_paddr, new_csum);
    stm_btree_mt_free(t);
    if (ss != STM_OK) {
        must_unlock(&idx->lock);
        return ss;
    }

    #define SP_ROLLBACK_RESERVE() \
        do { (void)stm_btree_store_free_tree(new_paddr, committed_gen,  \
                                                committed_gen, new_csum, \
                                                &SP_STORE_VT, &sc, &cx); \
        } while (0)

    if (idx->root_paddr != 0) {
        stm_status fs = stm_btree_store_free_tree(idx->root_paddr,
                                                     idx->root_gen,
                                                     committed_gen,
                                                     idx->root_csum,
                                                     &SP_STORE_VT, &sc, &cx);
        if (fs != STM_OK) {
            SP_ROLLBACK_RESERVE();
            must_unlock(&idx->lock);
            return fs;
        }
    }

    stm_status bsc = stm_bootstrap_commit(idx->boot, committed_gen);
    if (bsc != STM_OK) {
        SP_ROLLBACK_RESERVE();
        must_unlock(&idx->lock);
        return bsc;
    }
    #undef SP_ROLLBACK_RESERVE

    idx->root_paddr = new_paddr;
    idx->root_gen   = committed_gen;
    memcpy(idx->root_csum, new_csum, 32);
    idx->dirty      = false;

    *out_root_paddr = new_paddr;
    memcpy(out_root_csum, new_csum, 32);
    must_unlock(&idx->lock);
    return STM_OK;
}

/* load_at — atomic shadow swap. */

typedef struct {
    snapshot_slot *shadow_slots;
    size_t         shadow_len;
    size_t         shadow_cap;
    uint64_t       max_present_id;
    /* R31 P2-1: ceiling for post-load current_txg, mirroring dataset's
     * fix. Without this, a post-mount Create stamps created_txg less
     * than persisted snaps, violating snapshot.tla::BirthTxgMonotonic. */
    uint64_t       max_created_txg;
    stm_status     err;
} sp_load_ctx;

static stm_status sp_shadow_append(sp_load_ctx *lc, const snapshot_slot *src) {
    if (lc->shadow_len == lc->shadow_cap) {
        size_t new_cap = lc->shadow_cap == 0 ? 8 : lc->shadow_cap * 2;
        snapshot_slot *new_buf = realloc(lc->shadow_slots,
                                            new_cap * sizeof(snapshot_slot));
        if (!new_buf) return STM_ENOMEM;
        lc->shadow_slots = new_buf;
        lc->shadow_cap = new_cap;
    }
    /* Shallow-copy the slot — dead_list ownership transfers from src
     * (the local in sp_load_iter) to shadow_slots[i]. Caller MUST NOT
     * free src->dead_list after this call. */
    lc->shadow_slots[lc->shadow_len++] = *src;
    return STM_OK;
}

/* P6-deadlist + P7-CAS-4c: free shadow_slots' per-slot dead-list arrays
 * (HOT paddrs + COLD content hashes) + the shadow_slots itself. Used
 * on every load_at error path (each shadow slot owns both arrays
 * malloc'd by sp_decode_value). */
static void sp_shadow_free(sp_load_ctx *lc) {
    if (!lc->shadow_slots) return;
    for (size_t i = 0; i < lc->shadow_len; i++) {
        free(lc->shadow_slots[i].dead_list);
        free(lc->shadow_slots[i].cold_dead_list);
        free(lc->shadow_slots[i].boot_dead_list);
    }
    free(lc->shadow_slots);
    lc->shadow_slots = NULL;
    lc->shadow_len   = 0;
    lc->shadow_cap   = 0;
}

/* The tree yields its keys, little-endian ids, in byte order: 256 before 1. */
static int sp_slot_by_id(const void *a, const void *b)
{
    uint64_t x = ((const snapshot_slot *)a)->e.snapshot_id;
    uint64_t y = ((const snapshot_slot *)b)->e.snapshot_id;
    return (x > y) - (x < y);
}

static int sp_load_iter(const void *k, size_t klen,
                          const void *v, size_t vlen, void *ctx_) {
    sp_load_ctx *lc = ctx_;
    if (klen != SP_KEY_LEN) {
        lc->err = STM_ECORRUPT;
        return 1;
    }
    uint64_t key = sp_decode_key(k);
    if (key == 0) {
        /* snapshot_id=0 is reserved (STM_SNAP_NO_PREV sentinel) — never
         * emitted by encode. Refuse to load such a tree. */
        lc->err = STM_ECORRUPT;
        return 1;
    }
    snapshot_slot tmp;
    stm_status dr = sp_decode_value(key, v, vlen, &tmp);
    if (dr != STM_OK) { lc->err = dr; return 1; }
    if (key > lc->max_present_id) lc->max_present_id = key;
    if (tmp.e.created_txg > lc->max_created_txg) {
        lc->max_created_txg = tmp.e.created_txg;
    }
    stm_status as = sp_shadow_append(lc, &tmp);
    if (as != STM_OK) {
        /* Append failed: tmp still owns its lists. */
        free(tmp.dead_list);
        free(tmp.cold_dead_list);
        free(tmp.boot_dead_list);
        lc->err = as;
        return 1;
    }
    return 0;
}

/* R31 P2-2: structural validation of the load-at shadow. Catches
 * snapshot trees that decode byte-clean but violate snapshot.tla /
 * dead_list.tla invariants — zero ids, prev_snap_id pointing forward
 * or to wrong dataset, sibling-name collision within a dataset, or a
 * paddr appearing in two snaps' dead_lists (single-ownership
 * violation). Returns STM_ECORRUPT on any violation. */
static stm_status sp_validate_shadow(const sp_load_ctx *lc) {
    /* Per-slot checks. */
    for (size_t i = 0; i < lc->shadow_len; i++) {
        const snapshot_slot *si = &lc->shadow_slots[i];
        if (!si->present) continue;
        if (si->e.snapshot_id == 0) return STM_ECORRUPT;
        if (si->e.dataset_id == 0)  return STM_ECORRUPT;
        if (si->e.prev_snap_id != STM_SNAP_NO_PREV) {
            /* prev must point backward (< own id) by SnapIdMonotonic
             * + ChainTxgOrdered. Forward links indicate corruption. */
            if (si->e.prev_snap_id >= si->e.snapshot_id) return STM_ECORRUPT;
            /* A prev that resolves must be a PRESENT slot of the SAME dataset.
             * One that does not is an ABSENT link, as the spec allows: a delete
             * did not always re-point its successor, and absent slots are not
             * encoded, so a pool written then has such links for good. */
            for (size_t j = 0; j < lc->shadow_len; j++) {
                const snapshot_slot *sj = &lc->shadow_slots[j];
                if (sj->e.snapshot_id != si->e.prev_snap_id) continue;
                if (!sj->present) return STM_ECORRUPT;  /* shouldn't happen */
                if (sj->e.dataset_id != si->e.dataset_id) return STM_ECORRUPT;
                /* P7-8: snapshot.tla::ChainExtentTxgOrdered. Along the
                 * snap_prev chain, extent_txg is non-decreasing. A
                 * decoded chain whose newer snap captured a SMALLER
                 * extent_txg than its predecessor was either tampered
                 * with or written by a buggy producer; refuse the load
                 * rather than serve a chain that silently breaks the
                 * incremental-send filter's monotonicity assumption. */
                if (si->e.extent_txg < sj->e.extent_txg) return STM_ECORRUPT;
                break;
            }
        }
    }

    /* Sibling-name uniqueness within each dataset. */
    for (size_t i = 0; i < lc->shadow_len; i++) {
        const snapshot_slot *si = &lc->shadow_slots[i];
        if (!si->present) continue;
        for (size_t j = i + 1; j < lc->shadow_len; j++) {
            const snapshot_slot *sj = &lc->shadow_slots[j];
            if (!sj->present) continue;
            if (si->e.dataset_id != sj->e.dataset_id) continue;
            if (si->e.name_len != sj->e.name_len) continue;
            if (memcmp(si->e.name, sj->e.name, si->e.name_len) == 0)
                return STM_ECORRUPT;
        }
    }

    /* P6-deadlist single-ownership: a paddr appears in at most one
     * snap's dead_list. Bounded by STM_SNAP_DEAD_LIST_MAX × n_snaps,
     * the O(N²) walk is fine for any plausible mount. R33 P3-4:
     * production-grade chunked dead-list (deferred) needs a sorted-
     * merge or hash-set replacement here to avoid mount-time DoS on
     * crafted-but-byte-clean trees with very-long dead-lists. */
    for (size_t i = 0; i < lc->shadow_len; i++) {
        const snapshot_slot *si = &lc->shadow_slots[i];
        if (!si->present) continue;
        for (size_t ip = 0; ip < si->dead_count; ip++) {
            uint64_t p = si->dead_list[ip];
            for (size_t j = i; j < lc->shadow_len; j++) {
                const snapshot_slot *sj = &lc->shadow_slots[j];
                if (!sj->present) continue;
                size_t jp_start = (j == i) ? (ip + 1) : 0;
                for (size_t jp = jp_start; jp < sj->dead_count; jp++) {
                    if (sj->dead_list[jp] == p) return STM_ECORRUPT;
                }
            }
        }
    }

    /* R158 P2-3: same single-ownership scan for the bootstrap-tier
     * (boot_dead_list[]). The runtime defense at
     * stm_snapshot_index_overwrite_bootstrap_block catches caller bugs
     * at insert time; this validator catches the same invariant at
     * mount time (defense-in-depth against tampered or buggy on-disk
     * state). Bounded by STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX × n_snaps.
     * Cold-tier deliberately skips this — cold hashes are a multiset
     * (R54 P1-1); boot-tier paddrs are unique by allocator construction. */
    for (size_t i = 0; i < lc->shadow_len; i++) {
        const snapshot_slot *si = &lc->shadow_slots[i];
        if (!si->present) continue;
        for (size_t ip = 0; ip < si->boot_dead_count; ip++) {
            uint64_t p = si->boot_dead_list[ip];
            for (size_t j = i; j < lc->shadow_len; j++) {
                const snapshot_slot *sj = &lc->shadow_slots[j];
                if (!sj->present) continue;
                size_t jp_start = (j == i) ? (ip + 1) : 0;
                for (size_t jp = jp_start; jp < sj->boot_dead_count; jp++) {
                    if (sj->boot_dead_list[jp] == p) return STM_ECORRUPT;
                }
            }
        }
    }

    /* R54 P1-1 fix: NO within-snap cold-hash uniqueness check. The
     * cold-dead-list is a multiset of hashes — each entry pins one
     * distinct cold-record-drop's CAS-deref obligation. Distinct cold
     * extents at distinct (ds, ino, off, len) coordinates legitimately
     * share a content_hash (intra-file dedup, cross-file dedup,
     * FastCDC chunking with shared content); a within-snap uniqueness
     * check would reject legitimate persisted state from a single COW
     * dropping multiple shared-hash cold records. dead_list.tla::
     * ColdSingleOwnership is at the cold-extent-ID level, not the
     * hash level; a multiset of hashes maps directly to the spec's
     * `snap_cold_dead[s] \subseteq ColdExtentIds` semantics. */

    return STM_OK;
}

stm_status stm_snapshot_index_load_at(stm_snapshot_index *idx,
                                         uint64_t root_paddr, uint64_t root_gen,
                                         const uint8_t expected_csum[32]) {
    if (!idx || !expected_csum) return STM_EINVAL;
    if (root_paddr == 0) return STM_EINVAL;
    must_lock(&idx->lock);
    if (!idx->crypt_set || !idx->bdev || !idx->boot) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    stm_btree_opts opts = stm_btree_opts_default();
    if (opts.target_entries < 512u) opts.target_entries = 512u;
    stm_btree_mt *t = NULL;
    stm_status ts = stm_btree_mt_new(&opts, &t);
    if (ts != STM_OK) {
        must_unlock(&idx->lock);
        return ts;
    }

    sp_store_ctx       sc = sp_make_store_ctx(idx);
    stm_btree_crypt_ctx cx = sp_make_crypt_ctx(idx);

    stm_status ds = stm_btree_store_deserialize(t, root_paddr, root_gen,
                                                   expected_csum,
                                                   &SP_STORE_VT, &sc, &cx);
    if (ds != STM_OK) {
        stm_btree_mt_free(t);
        must_unlock(&idx->lock);
        return ds;
    }

    sp_load_ctx lc = {0};
    stm_status sr = stm_btree_mt_scan(t, NULL, 0, NULL, 0,
                                         sp_load_iter, &lc);
    stm_btree_mt_free(t);

    if (sr != STM_OK) {
        sp_shadow_free(&lc);
        must_unlock(&idx->lock);
        return sr;
    }
    if (lc.err != STM_OK) {
        sp_shadow_free(&lc);
        must_unlock(&idx->lock);
        return lc.err;
    }
    /* R31 P2-2: structural validation. */
    stm_status vs = sp_validate_shadow(&lc);
    if (vs != STM_OK) {
        sp_shadow_free(&lc);
        must_unlock(&idx->lock);
        return vs;
    }
    if (lc.shadow_len > 1)
        qsort(lc.shadow_slots, lc.shadow_len, sizeof *lc.shadow_slots,
              sp_slot_by_id);

    /* Atomic swap. P6-deadlist + P7-CAS-4c + 9.7-impl-2-routing: free
     * OLD slots' dead-list arrays (paddr-tier + cold-tier + bootstrap-
     * tier) before dropping the OLD slots[] backing store. */
    for (size_t i = 0; i < idx->slots_len; i++) {
        free(idx->slots[i].dead_list);
        free(idx->slots[i].cold_dead_list);
        free(idx->slots[i].boot_dead_list);
    }
    free(idx->slots);
    idx->slots     = lc.shadow_slots;
    idx->slots_len = lc.shadow_len;
    idx->slots_cap = lc.shadow_cap;

    if (lc.max_present_id < UINT64_MAX) {
        idx->next_id = lc.max_present_id + 1;
    }

    /* R31 P2-1: keep current_txg ≥ max(created_txg) per
     * snapshot.tla::BirthTxgMonotonic. */
    if (lc.max_created_txg > idx->current_txg) {
        idx->current_txg = lc.max_created_txg;
    }

    idx->root_paddr = root_paddr;
    idx->root_gen   = root_gen;
    memcpy(idx->root_csum, expected_csum, 32);
    idx->dirty = false;

    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_index_verify(const stm_snapshot_index *idx) {
    if (!idx) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    if (!idx->crypt_set || !idx->bdev || !idx->boot) {
        must_unlock(lock);
        return STM_EINVAL;
    }
    if (idx->root_paddr == 0) {
        must_unlock(lock);
        return STM_OK;
    }
    sp_store_ctx       sc = sp_make_store_ctx((stm_snapshot_index *)idx);
    stm_btree_crypt_ctx cx = sp_make_crypt_ctx(idx);
    stm_status vs = stm_btree_store_verify(idx->root_paddr, idx->root_gen,
                                              idx->root_csum,
                                              &SP_STORE_VT, &sc, &cx);
    must_unlock(lock);
    return vs;
}

stm_status stm_snapshot_index_store_bytes(stm_snapshot_index *idx,
                                          uint64_t *out_bytes,
                                          uint64_t *out_entry_max)
{
    if (!idx || !out_bytes || !out_entry_max) return STM_EINVAL;
    uint8_t val[SP_VAL_MAX];
    uint64_t bytes = 0;
    pthread_mutex_lock(&idx->lock);
    for (size_t i = 0; i < idx->slots_len; i++) {
        const snapshot_slot *s = &idx->slots[i];
        if (!s->present) continue;
        size_t vlen = sp_encode_value(s, val, sizeof val);
        bytes += STM_BTNODE_ENTRY_HDR_SIZE + SP_KEY_LEN +
                 (vlen ? vlen : SP_VAL_MAX);
    }
    pthread_mutex_unlock(&idx->lock);
    *out_bytes     = bytes;
    *out_entry_max = STM_BTNODE_ENTRY_HDR_SIZE + SP_KEY_LEN + SP_VAL_MAX;
    return STM_OK;
}
