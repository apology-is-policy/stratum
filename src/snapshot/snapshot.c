/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Per-dataset snapshot index.
 *
 *   see include/stratum/snapshot.h — public API + invariants.
 *   see specs/snapshot.tla -- formal model.
 *   see dead_tree.h -- what only snapshots still name.
 *
 * In-RAM linear-array implementation analogous to src/dataset/dataset.c.
 * Slots are append-only — Delete marks ABSENT, the slot stays.
 * On the disk is the image of the entries (tree_image.h) under ub_snap_root.
 */
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree_store.h>
#include <stratum/tree_image.h>
#include <stratum/btree_engine.h>   /* #791 reconcile: walk captured snap content roots */
#include <stratum/btree_engine_testing.h>
#include <stratum/engine_store.h>   /* #791 reconcile: STM_ENGINE_STORE_VT + ctx */
#include <stratum/super.h>

#include "dead_tree.h"

#include <pthread.h>
#include <stdatomic.h>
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

_Static_assert(STM_SNAP_HASH_LEN == STM_DEAD_HASH_LEN, "one content hash");

typedef struct {
    stm_snapshot_entry e;
    bool               present;

    /* Deleted, and what nothing else holds is still going back: every kind
     * before `at_kind` is done, and of that one the deaths before `at_died`
     * (dead_tree.tla's cursor). 0: nothing is owed. */
    uint8_t            at_kind;
    uint64_t           at_died;

    /* A rollback that will delete this snapshot has checked it unheld:
     * no hold may be taken until the delete or stm_snapshot_unclaim. */
    bool               claimed;
} snapshot_slot;

/* A record on the disk (its layout is told in snapshot.h). */
#define SP_KEY_LEN              8u
#define SP_VAL_FIXED            100u                         /* before name[] */
#define SP_VAL_MAX              (SP_VAL_FIXED + STM_SNAP_NAME_MAX)
/* The record under key 0: the root of the dead tree. */
#define SP_ROOT_LEN             48u

/* Entries a collector reads at a time. */
#define SP_BATCH                64u

struct stm_snapshot_index {
    pthread_mutex_t lock;
    snapshot_slot  *slots;
    size_t          slots_len;
    size_t          slots_cap;
    uint64_t        next_id;       /* monotonic; starts at 1 */
    uint64_t        current_txg;

    /* Written under the lock, read by stats without it: a commit holds the lock
     * over its writes, and stats wait for no commit. */
    _Atomic uint64_t owing;             /* slots with an `at_kind` */
    _Atomic bool     broken;            /* stm_dead_tree_broken */
    bool             looked;            /* a step only found nodes that read again */
    _Atomic uint64_t failed;            /* steps that got nowhere */
    _Atomic uint64_t retained_blocks;   /* no entry could be made; RAM only */
    _Atomic uint64_t retained_nodes;
    _Atomic uint64_t unread;            /* the dead tree's damaged nodes */
    _Atomic uint64_t again;             /* and those that read after all */

    /* ----- Persistence (P6-persist), mirrors stm_dataset_index. ----- */
    stm_bdev       *bdev;
    stm_bootstrap  *boot;
    stm_btree_crypt_ctx cx;         /* its key borrowed; NULL until set */
    /* The tree under ub_snap_root. Who changes a snapshot's record touches its
     * key (sp_touch_locked): a commit writes the touched keys and no others. */
    stm_tree_image  image;
    uint8_t         rec[SP_VAL_MAX];    /* sp_record's answer */
    stm_dead_tree   dead;
    stm_tree_image_root dead_root;      /* what the record under key 0 says */
    bool            lists_lost;         /* stm_snapshot_index_lists_lost */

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

static const stm_tree_image_source SP_SRC;
static void sp_touch_locked(stm_snapshot_index *idx, uint64_t id);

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
    stm_tree_image_init(&idx->image, &SP_SRC, idx, STM_TREE_IMAGE_ID_SNAPSHOTS);
    /* Until there is storage the entries live in memory alone, under a key
     * nothing is ever written with. */
    static const uint8_t no_key[32];
    stm_dead_tree_place(&idx->dead, NULL, NULL,
                        &(stm_btree_crypt_ctx){ .metadata_key = no_key });

    *out = idx;
    return STM_OK;
}

void stm_snapshot_index_close(stm_snapshot_index *idx) {
    if (!idx) return;
    pthread_mutex_destroy(&idx->lock);
    free(idx->slots);
    stm_dead_tree_close(&idx->dead);
    stm_tree_image_close(&idx->image);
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
    if (dataset_id == 0 || extent_txg == 0) return STM_EINVAL;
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
    sp_touch_locked(idx, id);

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
    sp_touch_locked(idx, snapshot_id);
    must_unlock(&idx->lock);
    return STM_OK;
}
#endif /* STRATUM_BUILD_TESTING_HOOKS */

/* ------------------------------------------------------------------ */
/* What only snapshots still name (dead_tree.h).                      */
/* ------------------------------------------------------------------ */

/* The nearest PRESENT snapshot of slot `s`'s dataset, newer or older than it. */
static const snapshot_slot *neighbour_locked(const stm_snapshot_index *idx,
                                             size_t s, bool newer)
{
    const snapshot_slot *me = &idx->slots[s], *best = NULL;
    for (size_t k = 0; k < idx->slots_len; k++) {
        const snapshot_slot *c = &idx->slots[k];
        if (!c->present || c->e.dataset_id != me->e.dataset_id) continue;
        if (newer) {
            if (c->e.snapshot_id > me->e.snapshot_id &&
                (!best || c->e.snapshot_id < best->e.snapshot_id)) best = c;
        } else {
            if (c->e.snapshot_id < me->e.snapshot_id &&
                (!best || c->e.snapshot_id > best->e.snapshot_id)) best = c;
        }
    }
    return best;
}

/* A capture reads current_gen after its own commit: its view was born strictly
 * below that, and what goes from then on dies at it or later. */
static bool capture_names(uint64_t txg, uint64_t born, uint64_t died)
{
    return born < txg && txg <= died;
}

static void damage_told_locked(stm_snapshot_index *idx)
{
    atomic_store_explicit(&idx->unread, idx->dead.damaged, memory_order_relaxed);
    atomic_store_explicit(&idx->again, idx->dead.again, memory_order_relaxed);
    atomic_store_explicit(&idx->broken, stm_dead_tree_broken(&idx->dead),
                          memory_order_relaxed);
}

static stm_status drop_locked(stm_snapshot_index *idx, const stm_dead_entry *e,
                              bool *out_free)
{
    for (size_t i = 0; i < idx->slots_len; i++) {
        const snapshot_slot *s = &idx->slots[i];
        if (s->present && s->e.dataset_id == e->dataset_id &&
            capture_names(s->e.extent_txg, e->born, e->died))
            return stm_dead_tree_put(&idx->dead, e);
    }
    *out_free = true;
    return STM_OK;
}

static stm_status drop(stm_snapshot_index *idx, const stm_dead_entry *e,
                       bool *out_free)
{
    *out_free = false;
    must_lock(&idx->lock);
    stm_status s = drop_locked(idx, e, out_free);
    damage_told_locked(idx);
    must_unlock(&idx->lock);
    return s;
}

stm_status stm_snapshot_index_overwrite_block(stm_snapshot_index *idx,
                                              uint64_t dataset_id,
                                              uint64_t paddr, uint64_t born,
                                              uint64_t died,
                                              bool *out_should_free)
{
    if (!idx || !out_should_free || dataset_id == 0 || paddr == 0)
        return STM_EINVAL;
    const stm_dead_entry e = {
        .kind = STM_DEAD_BLOCK, .dataset_id = dataset_id, .died = died,
        .born = born, .paddr = paddr, .count = 1u,
    };
    return drop(idx, &e, out_should_free);
}

stm_status stm_snapshot_index_overwrite_bootstrap_block(stm_snapshot_index *idx,
                                                        uint64_t dataset_id,
                                                        uint64_t paddr,
                                                        uint64_t born,
                                                        uint64_t died,
                                                        bool *out_should_free)
{
    if (!idx || !out_should_free || dataset_id == 0 || paddr == 0)
        return STM_EINVAL;
    const stm_dead_entry e = {
        .kind = STM_DEAD_NODE, .dataset_id = dataset_id, .died = died,
        .born = born, .paddr = paddr, .count = 1u,
    };
    return drop(idx, &e, out_should_free);
}

stm_status stm_snapshot_index_overwrite_cold_block(
    stm_snapshot_index *idx, uint64_t dataset_id,
    const uint8_t content_hash[STM_SNAP_HASH_LEN], uint64_t taken,
    uint64_t died, bool *out_should_deref)
{
    static const uint8_t none[STM_SNAP_HASH_LEN];   /* the CAS sentinel */
    if (!idx || !out_should_deref || dataset_id == 0 || !content_hash ||
        memcmp(content_hash, none, sizeof none) == 0) return STM_EINVAL;
    stm_dead_entry e = {
        .kind = STM_DEAD_COLD, .dataset_id = dataset_id, .died = died,
        .born = taken, .count = 1u,
    };
    memcpy(e.hash, content_hash, sizeof e.hash);
    return drop(idx, &e, out_should_deref);
}

bool stm_snapshot_index_outside_view(const stm_snapshot_index *idx,
                                     uint64_t snapshot_id, uint64_t birth_gen)
{
    if (!idx) return false;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    const size_t s = find_slot_locked(idx, snapshot_id);
    const bool out = s != (size_t)-1 && idx->slots[s].present &&
                     birth_gen >= idx->slots[s].e.extent_txg;
    must_unlock(lock);
    return out;
}

void stm_snapshot_index_note_retained(stm_snapshot_index *idx, bool node)
{
    if (!idx) return;
    atomic_fetch_add_explicit(node ? &idx->retained_nodes : &idx->retained_blocks,
                              1u, memory_order_relaxed);
}

void stm_snapshot_index_lists_stats(const stm_snapshot_index *idx,
                                    stm_snapshot_lists_stats *out)
{
    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!idx) return;
    out->deleting        = atomic_load_explicit(&idx->owing, memory_order_relaxed);
    out->retained_blocks = atomic_load_explicit(&idx->retained_blocks,
                                                memory_order_relaxed);
    out->retained_nodes  = atomic_load_explicit(&idx->retained_nodes,
                                                memory_order_relaxed);
    out->unread          = atomic_load_explicit(&idx->unread, memory_order_relaxed);
    out->failed          = atomic_load_explicit(&idx->failed, memory_order_relaxed);
    out->again           = atomic_load_explicit(&idx->again, memory_order_relaxed);
}

/* What slot `i` owes from here on; kind 0: nothing any more. */
static void owes_locked(stm_snapshot_index *idx, size_t i, uint8_t kind, uint64_t died)
{
    snapshot_slot *s = &idx->slots[i];
    if ((s->at_kind != 0) != (kind != 0)) {
        const uint64_t n = atomic_load_explicit(&idx->owing, memory_order_relaxed);
        atomic_store_explicit(&idx->owing, kind != 0 ? n + 1u : n - 1u,
                              memory_order_relaxed);
    }
    s->at_kind = kind;
    s->at_died = died;
}

/* ---- Delete, and what it gives back. ---- */

static stm_status delete_refused_locked(stm_snapshot_index *idx,
                                        uint64_t snapshot_id, size_t *out_slot)
{
    size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) return STM_ENOENT;
    if (idx->slots[s].e.hold_count > 0 || idx->slots[s].e.long_holds > 0)
        return STM_EBUSY;
    if (idx->clone_check_cb) {
        /* clone.tla::SnapWithClonesUndeletable. The check takes the dataset
         * index's lock, so this one is let go for it. */
        stm_snapshot_clone_check_cb cb = idx->clone_check_cb;
        void *cb_ctx = idx->clone_check_ctx;
        must_unlock(&idx->lock);
        const bool cloned = cb(snapshot_id, cb_ctx);
        must_lock(&idx->lock);
        if (cloned) return STM_EBUSY;
        s = find_slot_locked(idx, snapshot_id);
        if (s == (size_t)-1 || !idx->slots[s].present) return STM_ENOENT;
        if (idx->slots[s].e.hold_count > 0 || idx->slots[s].e.long_holds > 0)
            return STM_EBUSY;
    }
    *out_slot = s;
    return STM_OK;
}

/* The next snapshot's link goes past this one. */
static void slot_absent_locked(stm_snapshot_index *idx, size_t s)
{
    snapshot_slot *slot = &idx->slots[s];
    for (size_t i = 0; i < idx->slots_len; i++) {
        snapshot_slot *next = &idx->slots[i];
        if (!next->present || next->e.prev_snap_id != slot->e.snapshot_id)
            continue;
        next->e.prev_snap_id = slot->e.prev_snap_id;
        sp_touch_locked(idx, next->e.snapshot_id);
    }
    slot->present = false;
    slot->claimed = false;
    sp_touch_locked(idx, slot->e.snapshot_id);
}

stm_status stm_snapshot_delete(stm_snapshot_index *idx, uint64_t snapshot_id)
{
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = 0;
    stm_status st = delete_refused_locked(idx, snapshot_id, &s);
    if (st == STM_OK) {
        slot_absent_locked(idx, s);
        owes_locked(idx, s, STM_DEAD_NODE, idx->slots[s].e.extent_txg);
        idx->looked = false;
    }
    must_unlock(&idx->lock);
    return st;
}

stm_status stm_snapshot_forget_past_rollback(stm_snapshot_index *idx,
                                             uint64_t snapshot_id)
{
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    size_t s = 0;
    stm_status st = delete_refused_locked(idx, snapshot_id, &s);
    if (st == STM_OK) slot_absent_locked(idx, s);
    must_unlock(&idx->lock);
    return st;
}

/* The allocators are reached through the sync handle, whose lock a drop holds
 * on its way in here: so without this one. */
static void give_back(stm_snapshot_index *idx, const stm_dead_entry *e, size_t n,
                      uint64_t born_lo, const stm_snapshot_reclaim_ops *ops,
                      void *ctx)
{
    must_unlock(&idx->lock);
    for (size_t i = 0; i < n; i++) {
        if (e[i].born < born_lo) continue;
        switch (e[i].kind) {
        case STM_DEAD_NODE:  ops->free_node(ctx, e[i].paddr);  break;
        case STM_DEAD_BLOCK: ops->free_block(ctx, e[i].paddr); break;
        default:             ops->deref_cold(ctx, e[i].hash, e[i].count); break;
        }
    }
    must_lock(&idx->lock);
}

/* What slot `i` still owes of its present kind: dead_tree.tla's Range, from the
 * cursor on. The neighbours are asked for at each step, since they change. */
static stm_dead_range owed_locked(const stm_snapshot_index *idx, size_t i)
{
    const snapshot_slot *me = &idx->slots[i];
    const snapshot_slot *older = neighbour_locked(idx, i, false);
    const snapshot_slot *newer = neighbour_locked(idx, i, true);
    stm_dead_range r = {
        .kind = me->at_kind, .dataset_id = me->e.dataset_id,
        .died_lo = me->at_died, .died_hi = UINT64_MAX,
        .born_lo = older ? older->e.extent_txg : 0u,
    };
    if (newer) r.died_hi = newer->e.extent_txg - 1u;
    return r;
}

static void owes_from_locked(stm_snapshot_index *idx, size_t i, uint8_t kind,
                             uint64_t died)
{
    const snapshot_slot *s = &idx->slots[i];
    if (s->at_kind == kind && s->at_died == died) return;
    owes_locked(idx, i, kind, died);
    sp_touch_locked(idx, s->e.snapshot_id);
}

static stm_status collect_slot_locked(stm_snapshot_index *idx, size_t i,
                                      const stm_snapshot_reclaim_ops *ops,
                                      void *ctx, uint64_t *left, uint64_t *freed)
{
    while (idx->slots[i].at_kind != 0 && *left > 0) {
        const stm_dead_range r = owed_locked(idx, i);
        stm_dead_place at;
        stm_dead_place_first(&r, &at);
        stm_dead_entry batch[SP_BATCH];
        size_t n = 0, took = 0;
        const uint64_t most = 1u + *left / STM_SNAP_COLLECT_PLACE;
        uint64_t seeks = most;
        stm_status s = stm_dead_tree_read(&idx->dead, &r, &at, &seeks,
                                          STM_DEAD_STRIKE, NULL, batch,
                                          *left < SP_BATCH ? *left : SP_BATCH, &n);
        if (s != STM_OK) return s;
        while (took < n) {
            s = stm_dead_tree_take(&idx->dead, &batch[took]);
            if (s != STM_OK) break;
            took++;
        }
        if (s != STM_OK)
            owes_from_locked(idx, i, r.kind, batch[took].died);
        else if (!at.end)
            owes_from_locked(idx, i, r.kind, stm_dead_place_died(&at));
        else if (r.kind != STM_DEAD_COLD)
            owes_from_locked(idx, i, (uint8_t)(r.kind + 1u),
                             idx->slots[i].e.extent_txg);
        else
            owes_from_locked(idx, i, 0u, 0u);
        const uint64_t cost = took + (most - seeks) * STM_SNAP_COLLECT_PLACE;
        *left  -= cost < *left ? cost : *left;
        *freed += took;
        give_back(idx, batch, took, 0u, ops, ctx);
        if (s != STM_OK) return s;
    }
    return STM_OK;
}

stm_status stm_snapshot_collect(stm_snapshot_index *idx, uint64_t most,
                                const stm_snapshot_reclaim_ops *ops, void *ctx,
                                uint64_t *out_freed)
{
    if (!idx || !ops) return STM_EINVAL;
    uint64_t left = most, freed = 0;
    stm_status first = STM_OK;
    must_lock(&idx->lock);
    /* Damage first: a look costs what a place does. */
    uint64_t spent = 0, again = 0;
    if (most != 0u)
        first = stm_dead_tree_mend(&idx->dead, 1u + most / STM_SNAP_COLLECT_PLACE,
                                   &spent, &again);
    const uint64_t cost = spent * STM_SNAP_COLLECT_PLACE;
    left -= cost < left ? cost : left;
    bool went = false;
    /* What is under a node that reads again is in nobody's price until the next commit,
     * in whichever step or drop that was. */
    if (idx->dead.grown) left = 0;
    if (again != 0u) {
        /* Each look at one of many brings those down, and counts as a step until the last
         * of them read again. From then on, with nothing given back between, none does:
         * a device that comes and goes would keep an op waiting. */
        if (idx->looked && first == STM_OK && spent == again) first = STM_EAGAIN;
        if (!stm_dead_tree_mends(&idx->dead)) idx->looked = true;
    }
    /* One that cannot go on does not stand in the way of the others. */
    for (size_t i = 0; i < idx->slots_len && left > 0; i++) {
        const uint8_t  kind = idx->slots[i].at_kind;
        const uint64_t died = idx->slots[i].at_died, had = freed;
        stm_status s = collect_slot_locked(idx, i, ops, ctx, &left, &freed);
        if (first == STM_OK) first = s;
        if (freed != had || idx->slots[i].at_kind != kind ||
            idx->slots[i].at_died != died)
            went = true;
    }
    damage_told_locked(idx);
    if (went) idx->looked = false;
    /* It looked at nothing, for the device did not take the commit after the finds, and
     * may take none for long: that is no step either. */
    if (!went && first == STM_OK && spent == 0u && idx->dead.waits) first = STM_EAGAIN;
    if (!went && first != STM_OK)
        atomic_fetch_add_explicit(&idx->failed, 1u, memory_order_relaxed);
    must_unlock(&idx->lock);
    if (out_freed) *out_freed = freed;
    return went ? STM_OK : first;
}

bool stm_snapshot_index_owes(const stm_snapshot_index *idx)
{
    return idx && (atomic_load_explicit(&idx->owing, memory_order_relaxed) != 0 ||
                   atomic_load_explicit(&idx->broken, memory_order_relaxed));
}

bool stm_snapshot_index_wants_commit(stm_snapshot_index *idx)
{
    if (!idx) return false;
    must_lock(&idx->lock);
    const bool wants = stm_dead_tree_wants_commit(&idx->dead);
    must_unlock(&idx->lock);
    return wants;
}

/* ---- Rollback. ---- */

static const uint8_t g_kinds[] = { STM_DEAD_NODE, STM_DEAD_BLOCK, STM_DEAD_COLD };

/* Every entry of the dataset that died since slot `s`'s capture: its own list
 * and every newer snapshot's. `ops` NULL: only counted, a damaged node as one.
 * Such a node goes out of the tree with what it held, at once, for a rollback ends in
 * one commit: an entry that is gone costs the space of what it names, one that stayed
 * would free a block of the view. */
static stm_status rollback_pass_locked(stm_snapshot_index *idx, size_t s,
                                       const stm_snapshot_reclaim_ops *ops,
                                       void *ctx, uint64_t *n_entries)
{
    const uint64_t txg = idx->slots[s].e.extent_txg;
    stm_dead_range r = { .dataset_id = idx->slots[s].e.dataset_id,
                         .died_lo = txg, .died_hi = UINT64_MAX };
    for (size_t k = 0; k < sizeof g_kinds; k++) {
        r.kind = g_kinds[k];
        stm_dead_place at;
        stm_dead_place_first(&r, &at);
        while (!at.end) {
            stm_dead_entry batch[SP_BATCH];
            size_t n = 0;
            uint64_t seeks = 1u, passed = 0;
            stm_status st = stm_dead_tree_read(&idx->dead, &r, &at, &seeks,
                                               ops ? STM_DEAD_CUT : STM_DEAD_PASS,
                                               &passed, batch, SP_BATCH, &n);
            for (size_t i = 0; ops && st == STM_OK && i < n; i++)
                st = stm_dead_tree_take(&idx->dead, &batch[i]);
            if (st != STM_OK) return st;
            *n_entries += n + passed;
            /* Older than the capture: in its view, and live again. */
            if (ops) give_back(idx, batch, n, txg, ops, ctx);
        }
    }
    return STM_OK;
}

stm_status stm_snapshot_rollback_measure(stm_snapshot_index *idx,
                                         uint64_t snapshot_id,
                                         uint64_t *out_entries)
{
    if (!idx || !out_entries) return STM_EINVAL;
    *out_entries = 0;
    must_lock(&idx->lock);
    const size_t s = find_slot_locked(idx, snapshot_id);
    stm_status st = s == (size_t)-1 || !idx->slots[s].present
        ? STM_ENOENT : rollback_pass_locked(idx, s, NULL, NULL, out_entries);
    damage_told_locked(idx);
    must_unlock(&idx->lock);
    return st;
}

stm_status stm_snapshot_rollback_lists(stm_snapshot_index *idx,
                                       uint64_t snapshot_id,
                                       const stm_snapshot_reclaim_ops *ops,
                                       void *ctx)
{
    if (!idx || !ops) return STM_EINVAL;
    uint64_t n = 0;
    must_lock(&idx->lock);
    const size_t s = find_slot_locked(idx, snapshot_id);
    stm_status st = s == (size_t)-1 || !idx->slots[s].present
        ? STM_ENOENT : rollback_pass_locked(idx, s, ops, ctx, &n);
    /* What a deleted snapshot newer than the target owed went with the rest. */
    for (size_t i = 0; st == STM_OK && i < idx->slots_len; i++) {
        if (idx->slots[i].e.dataset_id == idx->slots[s].e.dataset_id &&
            idx->slots[i].e.snapshot_id > snapshot_id)
            owes_from_locked(idx, i, 0u, 0u);
    }
    damage_told_locked(idx);
    must_unlock(&idx->lock);
    return st;
}

stm_status stm_snapshot_index_each_block(stm_snapshot_index *idx,
                                         stm_snapshot_listed_fn fn, void *ctx)
{
    if (!idx || !fn) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_dead_place at = { .len = 0 };
    uint64_t passed = 0;
    stm_status st = STM_OK;
    for (unsigned k = 1; st == STM_OK && !at.end; k++) {
        stm_dead_entry batch[SP_BATCH];
        size_t n = 0;
        st = stm_dead_tree_read_kind(&idx->dead, STM_DEAD_BLOCK, &at, &passed, batch,
                                     SP_BATCH, &n);
        for (size_t i = 0; st == STM_OK && i < n; i++)
            st = fn(ctx, batch[i].dataset_id, batch[i].paddr, batch[i].born, batch[i].died);
        if (k % 64u == 0u) stm_dead_tree_forget_leaves(&idx->dead);
    }
    stm_dead_tree_forget_leaves(&idx->dead);    /* the lists may be long */
    damage_told_locked(idx);
    must_unlock(&idx->lock);
    return st;
}

/* ---- What tests ask. ---- */

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* The list of `snapshot_id` in one kind: what died since its capture and before
 * the next one's. *out is the caller's; each cold record counts. */
static stm_status list_for_test(stm_snapshot_index *idx, uint64_t snapshot_id,
                                uint8_t kind, stm_dead_entry **out, size_t *out_n)
{
    if (!idx || snapshot_id == 0 || !out_n) return STM_EINVAL;
    *out_n = 0;
    stm_dead_entry *all = NULL;
    must_lock(&idx->lock);
    const size_t s = find_slot_locked(idx, snapshot_id);
    if (s == (size_t)-1 || !idx->slots[s].present) {
        must_unlock(&idx->lock);
        return STM_ENOENT;
    }
    const snapshot_slot *newer = neighbour_locked(idx, s, true);
    const stm_dead_range r = {
        .kind = kind, .dataset_id = idx->slots[s].e.dataset_id,
        .died_lo = idx->slots[s].e.extent_txg,
        .died_hi = newer ? newer->e.extent_txg - 1u : UINT64_MAX,
    };
    stm_dead_place at;
    stm_dead_place_first(&r, &at);
    stm_status st = STM_OK;
    while (st == STM_OK && !at.end) {
        stm_dead_entry batch[SP_BATCH];
        size_t n = 0;
        uint64_t seeks = 1u;
        st = stm_dead_tree_read(&idx->dead, &r, &at, &seeks, STM_DEAD_STOP, NULL, batch,
                                SP_BATCH, &n);
        for (size_t i = 0; st == STM_OK && i < n; i++) {
            const uint64_t c = batch[i].count;
            stm_dead_entry *more = realloc(all, (*out_n + c) * sizeof *all);
            if (!more) { st = STM_ENOMEM; break; }
            all = more;
            for (uint64_t k = 0; k < c; k++) all[(*out_n)++] = batch[i];
        }
    }
    must_unlock(&idx->lock);
    if (st != STM_OK || !out) {
        free(all);
        all = NULL;
        if (st != STM_OK) *out_n = 0;
    }
    if (out) *out = all;
    return st;
}

static stm_status paddrs_for_test(stm_snapshot_index *idx, uint64_t snapshot_id,
                                  uint8_t kind, uint64_t **out, size_t *out_n)
{
    if (!out || !out_n) return STM_EINVAL;
    *out = NULL;
    stm_dead_entry *e = NULL;
    stm_status s = list_for_test(idx, snapshot_id, kind, &e, out_n);
    if (s == STM_OK && *out_n > 0) {
        *out = malloc(*out_n * sizeof **out);
        for (size_t i = 0; *out && i < *out_n; i++) (*out)[i] = e[i].paddr;
        if (!*out) s = STM_ENOMEM;
    }
    free(e);
    return s;
}

stm_status stm_snapshot_dead_list_count(stm_snapshot_index *idx,
                                        uint64_t snapshot_id, size_t *out_count)
{
    return list_for_test(idx, snapshot_id, STM_DEAD_BLOCK, NULL, out_count);
}

stm_status stm_snapshot_dead_list_get(stm_snapshot_index *idx,
                                      uint64_t snapshot_id, uint64_t **out_paddrs,
                                      size_t *out_count)
{
    return paddrs_for_test(idx, snapshot_id, STM_DEAD_BLOCK, out_paddrs, out_count);
}

stm_status stm_snapshot_bootstrap_dead_list_count(stm_snapshot_index *idx,
                                                  uint64_t snapshot_id,
                                                  size_t *out_count)
{
    return list_for_test(idx, snapshot_id, STM_DEAD_NODE, NULL, out_count);
}

stm_status stm_snapshot_bootstrap_dead_list_get(stm_snapshot_index *idx,
                                                uint64_t snapshot_id,
                                                uint64_t **out_paddrs,
                                                size_t *out_count)
{
    return paddrs_for_test(idx, snapshot_id, STM_DEAD_NODE, out_paddrs, out_count);
}

stm_status stm_snapshot_cold_dead_list_count(stm_snapshot_index *idx,
                                             uint64_t snapshot_id,
                                             size_t *out_count)
{
    return list_for_test(idx, snapshot_id, STM_DEAD_COLD, NULL, out_count);
}

stm_status stm_snapshot_cold_dead_list_get(stm_snapshot_index *idx,
                                           uint64_t snapshot_id,
                                           uint8_t **out_hashes,
                                           size_t *out_count)
{
    if (!out_hashes || !out_count) return STM_EINVAL;
    *out_hashes = NULL;
    stm_dead_entry *e = NULL;
    stm_status s = list_for_test(idx, snapshot_id, STM_DEAD_COLD, &e, out_count);
    if (s == STM_OK && *out_count > 0) {
        *out_hashes = malloc(*out_count * STM_SNAP_HASH_LEN);
        for (size_t i = 0; *out_hashes && i < *out_count; i++)
            memcpy(*out_hashes + i * STM_SNAP_HASH_LEN, e[i].hash,
                   STM_SNAP_HASH_LEN);
        if (!*out_hashes) s = STM_ENOMEM;
    }
    free(e);
    return s;
}

stm_status stm_snapshot_cold_records_for_test(stm_snapshot_index *idx, uint64_t ds,
                                              const uint8_t hash[STM_SNAP_HASH_LEN],
                                              uint64_t taken, uint64_t died,
                                              uint64_t *out_n)
{
    if (!idx || !hash || !out_n) return STM_EINVAL;
    *out_n = 0;
    const stm_dead_range r = { .kind = STM_DEAD_COLD, .dataset_id = ds,
                               .died_lo = died, .died_hi = died, .born_lo = taken };
    stm_dead_place at;
    stm_dead_place_first(&r, &at);
    stm_status st = STM_OK;
    must_lock(&idx->lock);
    while (st == STM_OK && !at.end) {
        stm_dead_entry batch[SP_BATCH];
        size_t n = 0;
        uint64_t seeks = 1u;
        st = stm_dead_tree_read(&idx->dead, &r, &at, &seeks, STM_DEAD_STOP, NULL, batch,
                                SP_BATCH, &n);
        for (size_t i = 0; st == STM_OK && i < n; i++)
            if (batch[i].born == taken &&
                memcmp(batch[i].hash, hash, STM_SNAP_HASH_LEN) == 0)
                *out_n += batch[i].count;
    }
    must_unlock(&idx->lock);
    return st;
}

void stm_snapshot_lists_fail_for_test(stm_snapshot_index *idx, stm_status put,
                                      stm_status read)
{
    must_lock(&idx->lock);
    idx->dead.fail_next_put  = put;
    idx->dead.fail_next_read = read;
    must_unlock(&idx->lock);
}

void stm_snapshot_lists_stay_unread_for_test(stm_snapshot_index *idx, stm_status why)
{
    must_lock(&idx->lock);
    idx->dead.fail_reads = why;
    must_unlock(&idx->lock);
}

stm_dead_tree *stm_snapshot_dead_tree_for_test(stm_snapshot_index *idx)
{
    return &idx->dead;
}

void stm_snapshot_take_fails_for_test(stm_snapshot_index *idx, uint64_t nth,
                                      stm_status why)
{
    must_lock(&idx->lock);
    idx->dead.fail_take_in = nth;
    idx->dead.fail_take    = why;
    must_unlock(&idx->lock);
}

uint64_t stm_snapshot_lists_reserves_for_test(stm_snapshot_index *idx)
{
    must_lock(&idx->lock);
    const uint64_t n = idx->dead.eng
        ? stm_btree_engine_take_commit_reserves_for_test(idx->dead.eng) : 0u;
    must_unlock(&idx->lock);
    return n;
}

stm_status stm_snapshot_owed_for_test(stm_snapshot_index *idx,
                                      uint64_t snapshot_id, uint8_t *out_kind,
                                      uint64_t *out_died)
{
    must_lock(&idx->lock);
    const size_t s = find_slot_locked(idx, snapshot_id);
    if (s != (size_t)-1) {
        *out_kind = idx->slots[s].at_kind;
        *out_died = idx->slots[s].at_died;
    }
    must_unlock(&idx->lock);
    return s == (size_t)-1 ? STM_ENOENT : STM_OK;
}
#endif /* STRATUM_BUILD_TESTING_HOOKS */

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
    sp_touch_locked(idx, snapshot_id);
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
    sp_touch_locked(idx, snapshot_id);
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
 * mark (set=true) and unmark (set=false). Idempotent — the record is
 * touched only on a real bit change. */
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
        sp_touch_locked(idx, snapshot_id);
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
 * One tree under ub_snap_root, the image of the slots (tree_image.h), keyed
 * by be64 snapshot_id (≥ 1). Key 0 holds the root of the dead tree, so that
 * the checksum over the snapshots covers what only they name.
 * ========================================================================= */

static size_t sp_encode_value(const snapshot_slot *s, uint8_t out[SP_VAL_MAX])
{
    memset(out, 0, SP_VAL_FIXED);
    le64 q;
    le32 d;
    const uint64_t at8[] = { s->e.dataset_id, s->e.tree_root_paddr,
                             s->e.created_txg, s->e.extent_txg,
                             s->e.prev_snap_id };
    for (size_t i = 0; i < 5u; i++) {
        q = stm_store_le64(at8[i]);
        memcpy(out + 8u * i, q.v, 8);
    }
    d = stm_store_le32(s->e.hold_count);
    memcpy(out + 40, d.v, 4);
    d = stm_store_le32(s->e.flags);
    memcpy(out + 44, d.v, 4);
    const le16 nl = stm_store_le16((uint16_t)s->e.name_len);
    memcpy(out + 48, nl.v, 2);
    out[50] = s->at_kind;
    q = stm_store_le64(s->e.root_gen);
    memcpy(out + 52, q.v, 8);
    memcpy(out + 60, s->e.root_csum, 32);
    q = stm_store_le64(s->at_died);
    memcpy(out + 92, q.v, 8);
    memcpy(out + SP_VAL_FIXED, s->e.name, s->e.name_len);
    return SP_VAL_FIXED + s->e.name_len;
}

static uint64_t sp_get64(const uint8_t *in)
{
    le64 q;
    memcpy(q.v, in, 8);
    return stm_load_le64(q);
}

static uint32_t sp_get32(const uint8_t *in)
{
    le32 d;
    memcpy(d.v, in, 4);
    return stm_load_le32(d);
}

static stm_status sp_decode_value(uint64_t id, const uint8_t *in, size_t in_len,
                                  snapshot_slot *out)
{
    if (in_len < SP_VAL_FIXED) return STM_ECORRUPT;
    le16 nl;
    memcpy(nl.v, in + 48, 2);
    const uint16_t name_len = stm_load_le16(nl);
    if (name_len > STM_SNAP_NAME_MAX || in_len != SP_VAL_FIXED + (size_t)name_len ||
        in[51] != 0) return STM_ECORRUPT;
    memset(out, 0, sizeof *out);
    out->e.snapshot_id     = id;
    out->e.dataset_id      = sp_get64(in + 0);
    out->e.tree_root_paddr = sp_get64(in + 8);
    out->e.created_txg     = sp_get64(in + 16);
    out->e.extent_txg      = sp_get64(in + 24);
    out->e.prev_snap_id    = sp_get64(in + 32);
    out->e.hold_count      = sp_get32(in + 40);
    out->e.flags           = sp_get32(in + 44);
    out->e.root_gen        = sp_get64(in + 52);
    memcpy(out->e.root_csum, in + 60, 32);
    out->e.name_len        = name_len;
    memcpy(out->e.name, in + SP_VAL_FIXED, name_len);
    out->at_kind = in[50];
    out->at_died = sp_get64(in + 92);
    out->present = out->at_kind == 0;
    /* A cursor starts at its snapshot's own capture. */
    if (out->present ? out->at_died != 0
                     : out->at_kind > STM_DEAD_COLD ||
                       out->at_died < out->e.extent_txg) return STM_ECORRUPT;
    return STM_OK;
}

/* ---- What the image asks (caller holds idx->lock). ---- */

static bool sp_kept(const snapshot_slot *s)
{
    return s->present || s->at_kind != 0;
}

static stm_status sp_record(void *owner, const uint8_t *key,
                            const void **out_val, size_t *out_len)
{
    stm_snapshot_index *idx = owner;
    const uint64_t id = stm_tree_image_key_get(key, SP_KEY_LEN);
    *out_val = idx->rec;
    if (id == 0) {
        if (idx->dead_root.paddr == 0) return STM_ENOENT;
        const le64 p = stm_store_le64(idx->dead_root.paddr);
        const le64 g = stm_store_le64(idx->dead_root.gen);
        memcpy(idx->rec, p.v, 8);
        memcpy(idx->rec + 8, g.v, 8);
        memcpy(idx->rec + 16, idx->dead_root.csum, 32);
        *out_len = SP_ROOT_LEN;
        return STM_OK;
    }
    const size_t s = find_slot_locked(idx, id);
    if (s == (size_t)-1 || !sp_kept(&idx->slots[s])) return STM_ENOENT;
    *out_len = sp_encode_value(&idx->slots[s], idx->rec);
    return STM_OK;
}

static stm_status sp_each(void *owner,
                          stm_status (*put)(void *ctx, const uint8_t *key),
                          void *ctx)
{
    const stm_snapshot_index *idx = owner;
    uint8_t key[SP_KEY_LEN];
    stm_status rc = STM_OK;
    if (idx->dead_root.paddr != 0) {
        stm_tree_image_key_put(key, 0u, SP_KEY_LEN);
        rc = put(ctx, key);
    }
    for (size_t i = 0; rc == STM_OK && i < idx->slots_len; i++) {
        if (!sp_kept(&idx->slots[i])) continue;
        stm_tree_image_key_put(key, idx->slots[i].e.snapshot_id, SP_KEY_LEN);
        rc = put(ctx, key);
    }
    return rc;
}

static uint64_t sp_keys(void *owner)
{
    const stm_snapshot_index *idx = owner;
    uint64_t n = idx->dead_root.paddr != 0;
    for (size_t i = 0; i < idx->slots_len; i++) n += sp_kept(&idx->slots[i]);
    return n;
}

static const stm_tree_image_source SP_SRC = {
    .key_len = SP_KEY_LEN, .record = sp_record, .each = sp_each,
    .count = sp_keys,
};

static void sp_touch_locked(stm_snapshot_index *idx, uint64_t id) {
    uint8_t key[SP_KEY_LEN];
    stm_tree_image_key_put(key, id, SP_KEY_LEN);
    stm_tree_image_touch(&idx->image, key);
}

/* Storage and crypt context are set, so that a tree can be read or written. */
static bool sp_bound_locked(const stm_snapshot_index *idx) {
    return idx->boot != NULL && idx->cx.metadata_key != NULL;
}

static void sp_place_locked(stm_snapshot_index *idx) {
    if (!sp_bound_locked(idx)) return;
    stm_tree_image_place(&idx->image, idx->boot, idx->bdev, /*device=*/0,
                         &idx->cx);
    stm_dead_tree_place(&idx->dead, idx->boot, idx->bdev, &idx->cx);
}

/* ---- Public persistence API. ---- */

stm_status stm_snapshot_index_set_storage(stm_snapshot_index *idx,
                                             stm_bdev *bdev_0,
                                             stm_bootstrap *boot_0) {
    if (!idx || !bdev_0 || !boot_0) return STM_EINVAL;
    must_lock(&idx->lock);
    idx->bdev = bdev_0;
    idx->boot = boot_0;
    sp_place_locked(idx);
    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_index_set_crypt_ctx(stm_snapshot_index *idx,
                                            const stm_btree_crypt_ctx *cx) {
    if (!idx || !stm_btree_crypt_ctx_keyed(cx)) return STM_EINVAL;
    must_lock(&idx->lock);
    idx->cx = *cx;
    sp_place_locked(idx);
    must_unlock(&idx->lock);
    return STM_OK;
}

struct sp_recon_relay { stm_reconcile_mark_fn fn; void *ctx; };

static int sp_recon_cb(uint64_t paddr, void *p) {
    struct sp_recon_relay *r = p;
    r->fn(r->ctx, paddr, STM_BOOTSTRAP_NODE_BLOCKS);
    return 0;
}

/* A node that only a snapshot names is reached from the snapshot's own root,
 * and from the live tree no more: so each captured root is opened as the tree
 * it was, the dataset's, and walked. What the dead tree lists is marked too:
 * of a deleted snapshot's nodes nothing else tells. */
stm_status stm_snapshot_index_reconcile_mark(stm_snapshot_index *idx,
                                             stm_reconcile_mark_fn fn,
                                             void *ctx)
{
    if (!idx || !fn) return STM_EINVAL;
    struct sp_recon_relay relay = { fn, ctx };
    must_lock(&idx->lock);
    stm_tree_image_mark(&idx->image, fn, ctx);
    const stm_status walked = stm_dead_tree_walk_nodes(&idx->dead, sp_recon_cb,
                                                       &relay);
    /* Past damage the entries are read all the same: one mount finds all there is. */
    stm_status s = walked == STM_ECORRUPT ? STM_OK : walked;
    stm_dead_place at = { .len = 0 };
    uint64_t passed = 0;
    while (s == STM_OK && !at.end) {
        stm_dead_entry batch[SP_BATCH];
        size_t n = 0;
        s = stm_dead_tree_read_kind(&idx->dead, STM_DEAD_NODE, &at, &passed, batch,
                                    SP_BATCH, &n);
        for (size_t i = 0; s == STM_OK && i < n; i++)
            fn(ctx, batch[i].paddr, STM_BOOTSTRAP_NODE_BLOCKS);
    }
    /* Which node an entry that cannot be meant, nobody knows: no sweep, and the next
     * step strikes it out. */
    if (s == STM_OK && (passed != 0u || walked != STM_OK)) s = STM_ECORRUPT;
    /* The key is the pool's today. With a key for each dataset this has to be
     * the captured dataset's, or no such pool is ever swept again. */
    const stm_btree_crypt_ctx ecx = idx->cx;
    for (size_t i = 0; s == STM_OK && i < idx->slots_len; i++) {
        const snapshot_slot *sl = &idx->slots[i];
        if (!sl->present || sl->e.tree_root_paddr == 0) continue;
        stm_engine_store_ctx ectx = { .boot = idx->boot, .bdev = idx->bdev };
        stm_btree_engine *eng = NULL;
        s = stm_btree_engine_open(&STM_ENGINE_STORE_VT, &ectx, &ecx,
                                  /*tree_id=*/sl->e.dataset_id,
                                  sl->e.tree_root_paddr, sl->e.root_gen,
                                  sl->e.root_csum, &eng);
        if (s != STM_OK) break;
        s = stm_btree_engine_walk_paddrs(eng, sp_recon_cb, &relay);
        stm_btree_engine_destroy(eng);
    }
    damage_told_locked(idx);
    must_unlock(&idx->lock);
    return s;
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
    /* Below no slot's id + 1, deleted or not: Create appends, and the slots
     * stay in id order. */
    if (idx->slots_len > 0 &&
        next_id <= idx->slots[idx->slots_len - 1u].e.snapshot_id) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }
    if (next_id != idx->next_id) {
        idx->next_id = next_id;
        /* No touch — sourced from UB. */
    }
    must_unlock(&idx->lock);
    return STM_OK;
}

/* The record under key 0 says `root` from the next flush on. */
static void sp_dead_root_locked(stm_snapshot_index *idx,
                                const stm_tree_image_root *root)
{
    if (root->paddr == idx->dead_root.paddr && root->gen == idx->dead_root.gen &&
        memcmp(root->csum, idx->dead_root.csum, sizeof root->csum) == 0) return;
    idx->dead_root = *root;
    sp_touch_locked(idx, 0u);
}

/* The dead tree goes back with the engines whose nodes it lists. */
static void sp_dead_back_locked(stm_snapshot_index *idx)
{
    if (stm_dead_tree_abort(&idx->dead)) idx->lists_lost = true;
    sp_dead_root_locked(idx, &idx->dead.durable);
}

stm_status stm_snapshot_index_flush(stm_snapshot_index *idx, uint64_t gen,
                                       stm_tree_image_root *out) {
    if (!idx || !out) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = STM_EINVAL;
    if (sp_bound_locked(idx)) {
        stm_tree_image_root root;
        s = stm_dead_tree_flush(&idx->dead, gen, &root);
        if (s == STM_OK) {
            sp_dead_root_locked(idx, &root);
            s = stm_tree_image_flush(&idx->image, gen, out);
        }
        if (s != STM_OK) sp_dead_back_locked(idx);
    }
    must_unlock(&idx->lock);
    return s;
}

stm_status stm_snapshot_index_finalize(stm_snapshot_index *idx, bool took) {
    if (!idx) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = stm_tree_image_finalize(&idx->image);
    if (s == STM_OK) s = stm_dead_tree_finalize(&idx->dead, took);
    must_unlock(&idx->lock);
    return s;
}

void stm_snapshot_index_abort(stm_snapshot_index *idx) {
    if (!idx) return;
    must_lock(&idx->lock);
    stm_tree_image_abort(&idx->image);
    sp_dead_back_locked(idx);
    must_unlock(&idx->lock);
}

void stm_snapshot_index_keep(stm_snapshot_index *idx, bool durable) {
    if (!idx) return;
    must_lock(&idx->lock);
    stm_tree_image_keep(&idx->image, durable);
    sp_dead_back_locked(idx);
    must_unlock(&idx->lock);
}

bool stm_snapshot_index_lists_lost(const stm_snapshot_index *idx)
{
    if (!idx) return false;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    const bool lost = idx->lists_lost;
    must_unlock(lock);
    return lost;
}

stm_status stm_snapshot_index_lists_debt(stm_snapshot_index *idx,
                                         stm_btree_engine_debt *out)
{
    if (!idx || !out) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = stm_dead_tree_debt(&idx->dead, out);
    damage_told_locked(idx);
    must_unlock(&idx->lock);
    return s;
}

uint64_t stm_snapshot_list_entry_bytes(void)
{
    return stm_dead_tree_entry_bytes();
}

/* load — atomic shadow swap. */

typedef struct {
    snapshot_slot *shadow_slots;
    size_t         shadow_len;
    size_t         shadow_cap;
    uint64_t       max_id;
    /* R31 P2-1: ceiling for post-load current_txg, mirroring dataset's
     * fix. Without this, a post-mount Create stamps created_txg less
     * than persisted snaps, violating snapshot.tla::BirthTxgMonotonic. */
    uint64_t       max_created_txg;
    stm_tree_image_root dead_root;
    stm_status     err;
} sp_load_ctx;

static stm_status sp_shadow_append(sp_load_ctx *lc, const snapshot_slot *src) {
    if (lc->shadow_len == lc->shadow_cap) {
        size_t new_cap = lc->shadow_cap == 0 ? 8 : lc->shadow_cap * 2;
        snapshot_slot *new_buf = stm_tree_image_realloc(
            lc->shadow_slots, new_cap * sizeof(snapshot_slot));
        if (!new_buf) return STM_ENOMEM;
        lc->shadow_slots = new_buf;
        lc->shadow_cap = new_cap;
    }
    lc->shadow_slots[lc->shadow_len++] = *src;
    return STM_OK;
}

/* The keys come ascending, each once, and all of SP_KEY_LEN bytes. */
static int sp_load_iter(const void *k, size_t klen,
                          const void *v, size_t vlen, void *ctx_) {
    (void)klen;
    sp_load_ctx *lc = ctx_;
    uint64_t key = stm_tree_image_key_get(k, SP_KEY_LEN);
    if (key == 0) {
        const uint8_t *in = v;
        lc->err = vlen == SP_ROOT_LEN ? STM_OK : STM_ECORRUPT;
        if (lc->err != STM_OK) return 1;
        lc->dead_root.paddr = sp_get64(in);
        lc->dead_root.gen   = sp_get64(in + 8);
        memcpy(lc->dead_root.csum, in + 16, sizeof lc->dead_root.csum);
        if (lc->dead_root.paddr == 0) lc->err = STM_ECORRUPT;
        return lc->err != STM_OK;
    }
    snapshot_slot tmp;
    lc->err = sp_decode_value(key, v, vlen, &tmp);
    if (lc->err == STM_OK) lc->err = sp_shadow_append(lc, &tmp);
    if (lc->err != STM_OK) return 1;
    lc->max_id = key;
    if (tmp.e.created_txg > lc->max_created_txg) {
        lc->max_created_txg = tmp.e.created_txg;
    }
    return 0;
}

/* R31 P2-2: structural validation of the load-at shadow. Catches
 * snapshot trees that decode byte-clean but violate snapshot.tla
 * invariants — zero ids, no captured generation, prev_snap_id pointing
 * forward or to wrong dataset, sibling-name collision within a dataset.
 * Returns STM_ECORRUPT on any violation. */
static stm_status sp_validate_shadow(const sp_load_ctx *lc) {
    /* Per-slot checks. */
    for (size_t i = 0; i < lc->shadow_len; i++) {
        const snapshot_slot *si = &lc->shadow_slots[i];
        if (si->e.dataset_id == 0 || si->e.extent_txg == 0) return STM_ECORRUPT;
        if (!si->present) continue;
        if (si->e.prev_snap_id != STM_SNAP_NO_PREV) {
            /* prev must point backward (< own id) by SnapIdMonotonic
             * + ChainTxgOrdered. Forward links indicate corruption. */
            if (si->e.prev_snap_id >= si->e.snapshot_id) return STM_ECORRUPT;
            /* A prev that resolves must be a PRESENT slot of the SAME dataset.
             * One that does not is an ABSENT link, as the spec allows. */
            for (size_t j = 0; j < lc->shadow_len; j++) {
                const snapshot_slot *sj = &lc->shadow_slots[j];
                if (sj->e.snapshot_id != si->e.prev_snap_id) continue;
                if (!sj->present) return STM_ECORRUPT;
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

    return STM_OK;
}

stm_status stm_snapshot_index_load(stm_snapshot_index *idx,
                                      const stm_tree_image_root *root) {
    if (!idx || !root || root->paddr == 0) return STM_EINVAL;
    must_lock(&idx->lock);
    if (!sp_bound_locked(idx)) {
        must_unlock(&idx->lock);
        return STM_EINVAL;
    }

    sp_load_ctx lc = {0};
    stm_status s = stm_tree_image_load(&idx->image, root, sp_load_iter, &lc);
    if (lc.err != STM_OK) s = lc.err;
    /* R31 P2-2: structural validation. */
    if (s == STM_OK) s = sp_validate_shadow(&lc);
    if (s != STM_OK) {
        /* A tree refused is not the image of these slots. */
        stm_tree_image_close(&idx->image);
        stm_tree_image_place(&idx->image, idx->boot, idx->bdev, /*device=*/0,
                             &idx->cx);
        free(lc.shadow_slots);
        must_unlock(&idx->lock);
        return s;
    }

    free(idx->slots);
    idx->slots     = lc.shadow_slots;
    idx->slots_len = lc.shadow_len;
    idx->slots_cap = lc.shadow_cap;
    uint64_t owing = 0;
    for (size_t i = 0; i < idx->slots_len; i++) owing += idx->slots[i].at_kind != 0;
    atomic_store_explicit(&idx->owing, owing, memory_order_relaxed);

    idx->dead_root = lc.dead_root;
    stm_dead_tree_load(&idx->dead, &lc.dead_root);
    damage_told_locked(idx);

    if (lc.max_id < UINT64_MAX) {
        idx->next_id = lc.max_id + 1;
    }

    /* R31 P2-1: keep current_txg ≥ max(created_txg) per
     * snapshot.tla::BirthTxgMonotonic. */
    if (lc.max_created_txg > idx->current_txg) {
        idx->current_txg = lc.max_created_txg;
    }

    must_unlock(&idx->lock);
    return STM_OK;
}

stm_status stm_snapshot_index_verify(const stm_snapshot_index *idx) {
    if (!idx) return STM_EINVAL;
    pthread_mutex_t *lock = snap_lock(idx);
    must_lock(lock);
    stm_status s = sp_bound_locked(idx) ? stm_tree_image_verify(&idx->image)
                                        : STM_EINVAL;
    if (s == STM_OK) s = stm_dead_tree_verify(&idx->dead);
    must_unlock(lock);
    return s;
}

stm_status stm_snapshot_index_check(stm_snapshot_index *idx, bool *out_same) {
    if (!idx || !out_same) return STM_EINVAL;
    must_lock(&idx->lock);
    stm_status s = sp_bound_locked(idx)
                 ? stm_tree_image_check(&idx->image, out_same) : STM_EINVAL;
    must_unlock(&idx->lock);
    return s;
}

stm_status stm_snapshot_index_measure(stm_snapshot_index *idx,
                                      stm_tree_image_size *out, uint64_t *views) {
    if (!idx || !out) return STM_EINVAL;
    must_lock(&idx->lock);
    uint64_t n = 0;
    for (size_t i = 0; i < idx->slots_len; i++)
        n += idx->slots[i].present || idx->slots[i].at_kind != 0;
    /* What is damaged goes with a step, which the reserve then holds. */
    n += stm_dead_tree_broken(&idx->dead);
    if (views) *views = n;
    stm_status s = sp_bound_locked(idx)
                 ? stm_tree_image_measure(&idx->image, SP_VAL_MAX, out)
                 : STM_EINVAL;
    must_unlock(&idx->lock);
    return s;
}
