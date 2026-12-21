/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Pool-wide dataset hierarchy + index (P6-2 C impl scaffold).
 *
 *   see docs/ARCHITECTURE.md §8 — namespace model.
 *   see docs/ARCHITECTURE.md §8.3 — dataset hierarchy + index tree.
 *   see docs/ARCHITECTURE.md §8.9 — rename / move semantics.
 *   see specs/dataset.tla -- formal model of structural invariants.
 *   see docs/ROADMAP.md section 9.1 -- Phase 6 dataset-layer deliverable.
 *
 * Datasets form a tree rooted at id 1 ("the root dataset", typically the
 * pool name e.g. "tank"). Each dataset has a u64 id, a parent_id (0 for
 * root), a UTF-8 name (≤255 bytes), and metadata (created_txg, flags,
 * next_ino). Names are unique within a parent's children but may repeat
 * across the tree — full path is the unique identifier.
 *
 * This module provides the ATOMIC operations on the dataset index:
 * Create, Destroy, Rename, Move. The spec for these operations is
 * `specs/dataset.tla`; load-bearing invariants:
 *
 *   - ForestStructure: every PRESENT dataset's chain of PRESENT
 *     parents reaches RootId by bounded depth. No cycles, no orphan
 *     subtrees.
 *   - SiblingNameUnique: among PRESENT siblings (same parent), names
 *     are pairwise distinct. Path resolution is deterministic.
 *   - IdMonotonic: ids assigned strictly increasing; never recycled
 *     after Destroy. Per ARCH §8.3.1 ids are stable across renames.
 *   - BirthTxgMonotonic: every dataset's created_txg ≤ current_txg.
 *   - RootInvariant: root (id=1) is always present, parent=0,
 *     undestroyable / unrenameable / unmoveable.
 *
 * Storage backend (this chunk): in-RAM linear array of stm_dataset_entry.
 * O(n) lookup; acceptable for the MVP dataset population (a typical
 * pool has < 1000 datasets). Persistent storage (btree under ub_main_root
 * per ARCH §8.3.2) is wired in a follow-on chunk.
 *
 * Out of scope for this chunk:
 *   - Property inheritance (separate chunk; see specs/property.tla).
 *   - Snapshots and clones (separate chunks; see snapshot.tla).
 *   - Persistent storage (this chunk is in-RAM only; persistence comes
 *     when ub_main_root is wired up).
 *   - Secondary name→id index (path-based lookup).
 *   - Per-9P-connection namespace composition (runtime concern).
 *
 * Thread safety: every public API holds an internal pthread_mutex_t for
 * the duration of the call. Multiple threads may call concurrently;
 * ordering is serialized.
 *
 * Lifetime: stm_dataset_index is heap-allocated by stm_dataset_index_create
 * and released by stm_dataset_index_close. Caller is responsible for
 * pairing.
 */
#ifndef STRATUM_V2_DATASET_H
#define STRATUM_V2_DATASET_H

#include <stratum/types.h>
#include <stratum/btree_engine.h>   /* stm_btree_engine + stm_btree_engine_paddr_cb */

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;             typedef struct stm_bdev             stm_bdev;
struct stm_bootstrap;        typedef struct stm_bootstrap        stm_bootstrap;
struct stm_snapshot_index;   typedef struct stm_snapshot_index   stm_snapshot_index;

/* Dataset id 1 is the root dataset, created at index init time.
 * Parent id 0 is the sentinel "no parent" (only root has it). */
#define STM_DATASET_ROOT_ID      ((uint64_t)1)
#define STM_DATASET_NO_PARENT    ((uint64_t)0)

/* Maximum name length per component (excluding NUL terminator).
 * Matches ARCH §8.3 "Max name length per component: 255 bytes". */
#define STM_DATASET_NAME_MAX     255u

/* Origin-snapshot sentinel. A dataset with `origin_snap_id ==
 * STM_DATASET_NO_ORIGIN` is a regular dataset; non-zero means it's a
 * clone of the referenced snapshot (clone.tla::IsClone). Snapshot ids
 * start at 1, so 0 is unambiguous. Matches `clone.tla::NoOrigin`.
 *
 * Note that NO_PARENT (parent_id sentinel) and NO_ORIGIN
 * (origin_snap_id sentinel) deliberately share the value 0. Each
 * sentinel disambiguates by FIELD it occupies, not by value: parent_id
 * vs origin_snap_id are distinct columns of the dataset entry, and 0
 * is the natural "absence" value for both. STM_SNAP_NO_PREV (snapshot
 * prev-chain sentinel) follows the same convention. */
#define STM_DATASET_NO_ORIGIN    ((uint64_t)0)

/*
 * Property identifiers for per-dataset properties (ARCH §8.4).
 *
 * MVP coverage: one inheritable, one non-inheritable, one immutable —
 * exercises every property.tla resolution path. The full canonical
 * list (ARCH §8.4.2 Table) is added incrementally; the on-disk layout
 * (di_local_props[128] bit-vector + values per ARCH §8.4.3) is wired
 * in the persistent-storage chunk.
 *
 * Kinds:
 *   - INHERITABLE   — effective(d, p) walks parent chain to find
 *                       nearest local set; pool default if none.
 *   - NONINHERITABLE — effective(d, p) is local-or-default; never
 *                       walks parent chain (matches property.tla).
 *   - IMMUTABLE     — set ONCE per dataset; subsequent Set / Clear
 *                       refused with STM_EINVAL. Encryption is the
 *                       canonical example (ARCH §8.4.2).
 */
typedef enum {
    STM_PROP_COMPRESS    = 0,   /* INHERITABLE   */
    STM_PROP_QUOTA       = 1,   /* NONINHERITABLE */
    STM_PROP_ENCRYPTION  = 2,   /* IMMUTABLE     */
    /* P7-CAS-8 (UB v19→v20): tiering opt-in. Boolean encoded as
     * uint64_t value (0 = disabled, non-zero = enabled). INHERITABLE
     * — children inherit the parent's tiering preference unless
     * locally overridden. The migration-policy pass-all wrapper
     * `stm_fs_migrate_policy_pass_all` enumerates every dataset and
     * runs the per-dataset policy step on each that resolves
     * STM_PROP_TIERING != 0. */
    STM_PROP_TIERING     = 3,   /* INHERITABLE   */
    /* P7-CAS-12 (UB v21→v22): per-dataset override for the per-COLD-
     * extent read-frequency counter's decay window (in txgs).
     * Effective value 0 = use compile-time default
     * (STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS = 1024); non-zero
     * = use that window. INHERITABLE — children inherit the parent's
     * window unless locally overridden. The promotion bump call site
     * (`stm_sync_read_extent_locked`'s COLD branch) resolves the
     * effective property at each successful decrypt and passes the
     * result to `stm_extent_record_promote_read_hit`. A larger window
     * accumulates over a longer history (more "memory" for the
     * heuristic); a smaller window means recent read patterns
     * dominate. Counter reset semantics see
     * `stm_extent_record_promote_read_hit` for details. */
    STM_PROP_PROMOTE_DECAY_WINDOW = 4,   /* INHERITABLE   */
    STM_PROP_COUNT       = 5
} stm_property;

typedef enum {
    STM_PROP_KIND_INHERITABLE     = 0,
    STM_PROP_KIND_NONINHERITABLE  = 1,
    STM_PROP_KIND_IMMUTABLE       = 2
} stm_property_kind;

/* Classifier — pure function over the enum. */
stm_property_kind stm_property_kind_of(stm_property p);

/*
 * Per-dataset entry. Mirrors ARCH §8.3.2 stm_dataset_index_entry.
 *
 * `name` is null-terminated; `name_len` is the byte count excluding
 * the NUL.
 *
 * 9.7-impl-1b (v30) extension: the `di_tree_root` / `di_root_gen` /
 * `di_root_csum` triple is the dataset's per-dataset metadata tree's
 * durable identity, surfaced for the per-dataset `btree_engine`
 * instance that 9.7-impl-1c wires in. At 1b the triple is encoded /
 * decoded but the engine still routes through the pool-global
 * 4-engine cascade; the per-dataset routing arrives at 1c. The
 * all-zero triple is the "empty dataset" sentinel — the engine's
 * `open` accepts it as a degenerate empty tree (the first sync
 * commits an actual paddr).
 *
 * See `docs/phase-9.7-design.md` section 3.1 for the dataset-entry
 * shape rationale.
 */
typedef struct {
    uint64_t id;                  /* unique, monotonically assigned */
    uint64_t parent_id;           /* STM_DATASET_NO_PARENT for root */
    uint32_t name_len;            /* bytes, excluding NUL; ≤ STM_DATASET_NAME_MAX */
    uint8_t  name[STM_DATASET_NAME_MAX + 1u]; /* UTF-8 + NUL */
    uint64_t created_txg;         /* txg at creation; ≤ current_txg */
    uint32_t flags;               /* future: encrypted / readonly / ... */
    uint64_t next_ino;            /* dataset's next-inode counter */
    /* Clone origin (P6-clone, v10). STM_DATASET_NO_ORIGIN for non-clone
     * datasets; non-zero references a snapshot in the pool's
     * snapshot index. A clone is structurally a regular dataset that
     * carries this back-reference; clone.tla::CloneOriginPresent
     * holds because Snapshot.Delete refuses while any clone
     * references the snap. */
    uint64_t origin_snap_id;
    /* 9.7-impl-1b (v30): per-dataset metadata-tree root triple.
     *   - di_tree_root: paddr of the dataset's btree_engine root.
     *   - di_root_gen:  AEAD gen at which the root node was
     *                   encrypted (also the per-node birth-gen
     *                   from 24-btree-engine.md §3.9). Carries
     *                   into the engine's AEAD additional-data so
     *                   tampering forces decrypt failure.
     *   - di_root_csum: BLAKE3-256 of the root node ciphertext —
     *                   the Merkle link from the dataset entry
     *                   into the engine's tree.
     *
     * The all-zero triple is the "empty dataset" sentinel; a fresh
     * dataset persists this until its first sync commits real
     * bytes. Snapshot create (9.7-impl-3) reads this triple to
     * capture the dataset's current durable identity. */
    uint64_t di_tree_root;
    uint64_t di_root_gen;
    uint8_t  di_root_csum[32];
} stm_dataset_entry;

struct stm_dataset_index;
typedef struct stm_dataset_index stm_dataset_index;

/*
 * Create a new dataset index. Initializes the root dataset (id 1, name
 * "" by convention since the path-prefix is the pool name) at the given
 * txg. `current_txg` becomes the index's monotonic txg counter; later
 * operations can advance it via stm_dataset_index_advance_txg.
 *
 * On success `*out` holds the new index. STM_EINVAL on NULL out.
 */
STM_MUST_USE
stm_status stm_dataset_index_create(uint64_t current_txg,
                                      stm_dataset_index **out);

/*
 * Release the index. Frees all entries. Caller must ensure no
 * concurrent access.
 */
void stm_dataset_index_close(stm_dataset_index *idx);

/*
 * Advance the internal txg counter. New datasets created after this
 * carry created_txg = the new value. Refuses regression
 * (new_txg < current_txg) with STM_EINVAL.
 *
 * Models ARCH §8.5.1 birth-txg tracking — txg only ever advances.
 */
STM_MUST_USE
stm_status stm_dataset_index_advance_txg(stm_dataset_index *idx,
                                           uint64_t new_txg);

/*
 * Read the current txg. Always STM_OK on valid args.
 */
STM_MUST_USE
stm_status stm_dataset_index_current_txg(const stm_dataset_index *idx,
                                            uint64_t *out_txg);

/*
 * Create a new dataset as a child of `parent_id`.
 *
 * Preconditions (returned errors):
 *   - parent_id refers to a PRESENT dataset (else STM_ENOENT).
 *   - name has length 1..STM_DATASET_NAME_MAX (else STM_EINVAL).
 *   - name does not collide with an existing PRESENT sibling
 *     (else STM_EEXIST).
 *
 * On success, *out_id holds the new dataset's id. created_txg is set
 * to the index's current txg (which auto-bumps by 1 — every Create
 * advances the spec's "current_txg" model).
 *
 * Models dataset.tla::Create.
 */
STM_MUST_USE
stm_status stm_dataset_create_child(stm_dataset_index *idx,
                                       uint64_t parent_id,
                                       const char *name,
                                       uint64_t *out_id);

/*
 * Destroy dataset `id`'s slot. Refused if:
 *   - id is STM_DATASET_ROOT_ID (root undestroyable; STM_EINVAL).
 *   - id is not PRESENT (STM_ENOENT).
 *   - id has any PRESENT children (STM_EBUSY — caller must destroy
 *     children first).
 *   - a commit holds its engine (STM_EBUSY).
 *
 * The slot is marked ABSENT and its engine closed, dropping anything the
 * engine holds uncommitted; the id is NOT recycled (next_dataset_id only
 * grows). Its tree's nodes and blocks are the caller's to free first
 * (stm_fs_destroy_dataset). A DAMAGED dataset is then gone, not damaged:
 * stm_dataset_index_damaged answers false for it. Models
 * dataset.tla::Destroy.
 */
STM_MUST_USE
stm_status stm_dataset_destroy(stm_dataset_index *idx, uint64_t id);

/*
 * Rename dataset `id` to `new_name`. Refused if:
 *   - id is STM_DATASET_ROOT_ID (root unrenameable; STM_EINVAL).
 *   - id is not PRESENT (STM_ENOENT).
 *   - new_name length is invalid (STM_EINVAL).
 *   - new_name collides with another PRESENT sibling (STM_EEXIST).
 *
 * Models dataset.tla::Rename.
 */
STM_MUST_USE
stm_status stm_dataset_rename(stm_dataset_index *idx, uint64_t id,
                                const char *new_name);

/*
 * Move dataset `id` to be a child of `new_parent_id`. Refused if:
 *   - id is STM_DATASET_ROOT_ID (root unmoveable; STM_EINVAL).
 *   - id == new_parent_id (self-move; STM_EINVAL).
 *   - id is not PRESENT or new_parent_id is not PRESENT (STM_ENOENT).
 *   - new_parent_id is a descendant of id (would create a cycle;
 *     STM_EINVAL).
 *   - id's name collides with a PRESENT sibling under new_parent_id
 *     (STM_EEXIST).
 *
 * Models dataset.tla::Move.
 */
STM_MUST_USE
stm_status stm_dataset_move(stm_dataset_index *idx, uint64_t id,
                              uint64_t new_parent_id);

/*
 * Look up dataset `id`. On success *out is filled with a copy of the
 * entry. STM_ENOENT if id is not PRESENT (or never allocated).
 */
STM_MUST_USE
stm_status stm_dataset_lookup(const stm_dataset_index *idx, uint64_t id,
                                stm_dataset_entry *out);

/*
 * Resolve a PRESENT child of `parent_id` by name to its id (TLY-A5b #827b-beta:
 * the `ds:<name>` 9P attach form). `name` is a single component (1..255 bytes,
 * UTF-8). STM_ENOENT if no present child matches; STM_EINVAL on a bad name.
 * Names are unique among present siblings (SiblingNameUnique), so the match is
 * unambiguous.
 */
STM_MUST_USE
stm_status stm_dataset_lookup_child_by_name(const stm_dataset_index *idx,
                                              uint64_t parent_id,
                                              const char *name, size_t name_len,
                                              uint64_t *out_id);

/*
 * Count PRESENT datasets. Always STM_OK on valid args.
 */
STM_MUST_USE
stm_status stm_dataset_count(const stm_dataset_index *idx,
                                size_t *out_count);

/*
 * Count PRESENT children of `parent_id`. Returns 0 (with STM_OK) if
 * parent has no children. STM_ENOENT if parent_id is not PRESENT.
 */
STM_MUST_USE
stm_status stm_dataset_children_count(const stm_dataset_index *idx,
                                         uint64_t parent_id,
                                         size_t *out_count);

/*
 * Iterate every PRESENT dataset, in increasing-id order. The callback
 * is invoked with a pointer to a temporary copy of the entry (caller
 * must not retain the pointer). Returning false from the callback
 * terminates iteration early.
 *
 * The iteration holds the index's mutex for the duration; the callback
 * MUST NOT call back into stm_dataset_* on the same index (deadlock —
 * ERRORCHECK mutex aborts on EDEADLK).
 */
typedef bool (*stm_dataset_iter_cb)(const stm_dataset_entry *entry,
                                       void *ctx);

STM_MUST_USE
stm_status stm_dataset_iter(const stm_dataset_index *idx,
                              stm_dataset_iter_cb cb, void *ctx);

/*
 * Set the pool-wide default for property `p`. Used as the fallback
 * when no ancestor has a local value. Defaults default to 0 at
 * index_create time; callers can override for the canonical
 * "lz4 / 8 MiB / aegis-256" defaults from ARCH §8.4.2.
 *
 * Returns STM_OK on valid args; STM_EINVAL on NULL idx or
 * out-of-range property.
 */
STM_MUST_USE
stm_status stm_dataset_set_pool_default(stm_dataset_index *idx,
                                           stm_property p, uint64_t value);

/*
 * Set property `p` on dataset `id` to `value`.
 *
 * Refusals (per property.tla):
 *   - id is STM_DATASET_ROOT_ID: allowed (root carries pool-wide
 *     property defaults via local override).
 *   - id is not PRESENT: STM_ENOENT.
 *   - p is out-of-range: STM_EINVAL.
 *   - p is IMMUTABLE and already-locally-set on this dataset:
 *     STM_EINVAL (set-once enforcement; matches
 *     property.tla::ImmutableEncryption).
 *
 * Models property.tla::SetProperty.
 *
 * R30 P2-1: SPEC-TO-CODE divergence on the IMMUTABLE-at-Create
 * pattern. The spec property.tla models CreateChild as taking an
 * `immutable_vals` argument and atomically initializing each
 * IMMUTABLE property's local_set + local_value at creation; its
 * SetProperty then refuses every IMMUTABLE-property attempt. The C
 * API splits this into stm_dataset_create_child + a follow-up
 * stm_dataset_set_property; the FIRST set on an IMMUTABLE property
 * is allowed (modeling "declared at creation" per ARCH §8.4.2),
 * subsequent sets refuse. Long-run safety property (ImmutableEncryption
 * — a set IMMUTABLE never mutates) holds in both shapes; the C
 * impl exposes a transient state where a freshly-created dataset's
 * IMMUTABLE property has no local set and effective() returns the
 * inherited / pool-default value. Callers wanting "atomic at
 * creation" semantics should set the IMMUTABLE before exposing the
 * dataset id to other observers.
 */
STM_MUST_USE
stm_status stm_dataset_set_property(stm_dataset_index *idx, uint64_t id,
                                       stm_property p, uint64_t value);

/*
 * Clear property `p` on dataset `id`. Refusals same shape as Set,
 * plus: clearing an IMMUTABLE property always refused.
 *
 * Models property.tla::ClearProperty.
 */
STM_MUST_USE
stm_status stm_dataset_clear_property(stm_dataset_index *idx, uint64_t id,
                                         stm_property p);

/*
 * Compute the effective value of property `p` on dataset `id` per
 * the resolution algorithm (property.tla::Effective):
 *
 *   - If local_set[id][p]: return local value.
 *   - If p is NONINHERITABLE: return pool default.
 *   - If parent is RootId's parent (no parent): return pool default.
 *   - Else: recurse to parent.
 *
 * STM_ENOENT if id is not PRESENT. STM_EINVAL on NULL out / OOR p.
 */
STM_MUST_USE
stm_status stm_dataset_effective_property(const stm_dataset_index *idx,
                                              uint64_t id, stm_property p,
                                              uint64_t *out_value);

/* ========================================================================= */
/* Clone API (P6-clone, v10).                                                 */
/* ========================================================================= */

/*
 * Create a clone — a new dataset that originates from `origin_snap_id`.
 *
 * `parent_id` + `name` semantics are identical to stm_dataset_create_child
 * (sibling-name unique under parent; created_txg auto-bumps).
 *
 * Preconditions in addition to create_child:
 *   - origin_snap_id != STM_DATASET_NO_ORIGIN (else STM_EINVAL — use
 *     create_child for non-clones).
 *
 * The dataset module does NOT verify that origin_snap_id refers to a
 * PRESENT snapshot — that cross-module check belongs to the caller
 * (typically sync layer). The dataset's persistent state simply
 * records the origin reference; clone.tla::CloneOriginPresent is
 * preserved by snapshot.tla::SnapshotDelete refusing while any clone
 * references the snap (see stm_snapshot_index_set_clone_check_cb).
 *
 * Models clone.tla::CloneCreate.
 */
STM_MUST_USE
stm_status stm_dataset_create_clone(stm_dataset_index *idx,
                                       uint64_t parent_id,
                                       const char *name,
                                       uint64_t origin_snap_id,
                                       uint64_t *out_id);

/*
 * Promote dataset `id`. Refused if:
 *   - id is not PRESENT (STM_ENOENT).
 *   - id is not a clone (origin_snap_id == STM_DATASET_NO_ORIGIN);
 *     STM_EINVAL.
 *
 * Effect: clears `origin_snap_id` to STM_DATASET_NO_ORIGIN. The
 * dataset becomes a regular (non-clone) dataset. The previously-
 * referenced snapshot is no longer held by this clone — it can be
 * deleted if no other clone still references it.
 *
 * Models clone.tla::Promote (MVP semantics: just clears the origin
 * dependency; full snap-chain reshuffling per ARCH §8.6.2 is a
 * future extension flagged in clone.tla "OUT OF SCOPE").
 */
STM_MUST_USE
stm_status stm_dataset_promote(stm_dataset_index *idx, uint64_t id);

/*
 * A clone's origin dataset: its tree holds that dataset's records, which
 * carry that dataset's id, until it rewrites them. Kept in RAM; the
 * caller resolves it from the clone's origin snapshot (at the clone's
 * creation and at every open). Set refuses a dataset that is not PRESENT
 * (STM_ENOENT) or is no clone (STM_EINVAL). Get answers 0 for a dataset
 * that is no clone or was never set.
 */
STM_MUST_USE
stm_status stm_dataset_index_set_origin_dataset(stm_dataset_index *idx,
                                                uint64_t id, uint64_t origin_ds);
STM_MUST_USE
stm_status stm_dataset_index_origin_dataset(const stm_dataset_index *idx,
                                            uint64_t id, uint64_t *out_origin_ds);
/* The same, for a caller inside an EBR pin: the pin may be left and
 * re-entered while it waits for the lock, as get_engine_pinned's. */
STM_MUST_USE
stm_status stm_dataset_index_origin_dataset_pinned(stm_dataset_index *idx,
                                                   stm_ebr_thread *ebr,
                                                   uint64_t id,
                                                   uint64_t *out_origin_ds);

/*
 * Count PRESENT clones whose origin_snap_id == snapshot_id. Used by
 * sync layer to enforce clone.tla::SnapWithClonesUndeletable: refuse
 * snapshot delete if any clone references it. Always STM_OK on
 * valid args; *out_count == 0 if no clones reference the snap.
 */
STM_MUST_USE
stm_status stm_dataset_clones_count_for_snap(const stm_dataset_index *idx,
                                                uint64_t snapshot_id,
                                                size_t *out_count);

/* ========================================================================= */
/* Persistence (P6-persist).                                                  */
/* ========================================================================= */

/*
 * The dataset index is persisted as a btree_store-encoded, AEAD-encrypted
 * tree under `ub_main_root`. The tree's keyspace mixes:
 *   - Dataset entries:       key = le64 dataset_id (≥ 1), value = packed entry.
 *   - Pool-property defaults: key = le64 0, value = STM_PROP_COUNT × le64
 *                              (40 bytes at v22; 32 bytes at v20; 24 bytes
 *                               at v19; 8 × N in general).
 *
 * On-disk per-dataset value (variable length, name_len bytes for the name).
 * v30 layout (current):
 *
 *   off  size  field
 *    0    8   parent_id (le64)
 *    8    8   created_txg (le64)
 *   16    8   next_ino (le64)
 *   24    4   flags (le32)
 *   28    2   local_set_bitmap (le16) — bits 0..STM_PROP_COUNT-1 = local_set[]
 *   30    2   name_len (le16) — 0..STM_DATASET_NAME_MAX
 *   32   40   local_value[STM_PROP_COUNT] (5 × le64 at v30, in property-id order)
 *   72    8   origin_snap_id (le64) — STM_DATASET_NO_ORIGIN (0) for non-clones
 *   80    8   di_tree_root (le64) — paddr of per-dataset btree_engine root (v30, 9.7-impl-1b)
 *   88    8   di_root_gen  (le64) — AEAD gen + per-node birth-gen of the root
 *   96   32   di_root_csum[32]    — BLAKE3-256 of the root node ciphertext
 *  128    L   name (UTF-8, no NUL)   L = name_len
 *
 * Total: 128 + name_len bytes (v30).
 *
 * Format-break history:
 *   v9  → v10: added origin_snap_id at offset 56 (P6-clone). Total
 *              became 64 + name_len bytes.
 *   v19 → v20: STM_PROP_COUNT 3 → 4 (P7-CAS-8 STM_PROP_TIERING).
 *              local_value grows from 24 to 32 bytes; origin_snap_id
 *              moves from offset 56 to offset 64; total 72 + name_len.
 *   v21 → v22: STM_PROP_COUNT 4 → 5 (P7-CAS-12
 *              STM_PROP_PROMOTE_DECAY_WINDOW). local_value grows from
 *              32 to 40 bytes; origin_snap_id moves from offset 64 to
 *              offset 72; total 80 + name_len.
 *   v29 → v30: per-dataset metadata-tree root triple appended after
 *              origin_snap_id (9.7-impl-1b). di_tree_root + di_root_gen
 *              + di_root_csum[32] (48 bytes total). Total grows from
 *              80 to 128 + name_len. Fresh datasets persist the
 *              all-zero triple (the "empty dataset" sentinel). v29
 *              pools refused at v30 mount via uniform STM_EBADVERSION.
 *
 * The on-disk encoder/decoder express origin_snap_id's offset as
 * `32 + 8 * STM_PROP_COUNT` so future STM_PROP_COUNT bumps slide it
 * without code duplication. Bumping STM_PROP_COUNT requires a
 * UB-version bump (v21 pools refused at v22 mount via uniform
 * STM_EBADVERSION).
 *
 * Crypt + I/O follow the alloc_roots pattern: AEAD nonce
 * paddr‖gen‖pool_uuid, AD pool_uuid‖device_uuid_0, idempotent commit
 * via internal dirty flag.
 */

/*
 * Bind storage (device 0's bdev + bootstrap).  Borrowed pointers — caller
 * must keep them live for the index's lifetime.  Mandatory before
 * _load_at / _commit.
 *
 * STM_EINVAL on NULL idx / bdev / boot.
 */
STM_MUST_USE
stm_status stm_dataset_index_set_storage(stm_dataset_index *idx,
                                            stm_bdev *bdev_0,
                                            stm_bootstrap *boot_0);

/*
 * Install crypt context.  metadata_key (32 bytes) is borrowed — must
 * outlive the index.  pool_uuid + device_uuid_0 are copied.  Mandatory
 * before _load_at / _commit.
 *
 * STM_EINVAL on NULL.
 */
STM_MUST_USE
stm_status stm_dataset_index_set_crypt_ctx(stm_dataset_index *idx,
                                              const uint8_t *metadata_key,
                                              const uint64_t pool_uuid[2],
                                              const uint64_t device_uuid_0[2]);

/*
 * 9.7-impl-2: attach a pool-wide snapshot index for snap-aware COW
 * free routing (dead_list.tla::OverwriteBlock).
 *
 * When attached, every per-dataset btree_engine's `vt->free` checks
 * the dataset's most-recent PRESENT snapshot via
 * `stm_snapshot_index_overwrite_bootstrap_block` (the bootstrap-tier
 * variant of the paddr-tier API — engine NODE paddrs are bootstrap-
 * allocated, not stm_alloc-allocated) and either appends the
 * superseded paddr to the snap's bootstrap dead-list (snap captures
 * the block) or falls through to `stm_bootstrap_free` (no PRESENT
 * snap holds the dataset). Without an attached snap_idx, every
 * superseded paddr
 * goes straight to `stm_bootstrap_free` — pre-9.7-impl-2 behaviour,
 * also the back-compat fall-through for tests + tooling without a
 * snapshot index.
 *
 * `snap_idx` is BORROWED — the dataset_index does NOT take ownership.
 * The caller (typically `stm_sync_open`) MUST keep `snap_idx` alive
 * for the dataset_index's lifetime; passing a dangling pointer is a
 * use-after-free hazard. NULL detaches.
 *
 * The attachment takes effect at the NEXT `dataset_engine_open_locked`
 * — engines already open carry the prior snap_idx in their per-slot
 * ctx. In practice this means the attachment MUST happen at mount
 * BEFORE any get_engine call (sync_open's lifecycle).
 *
 * STM_EINVAL on NULL idx.
 */
STM_MUST_USE
stm_status stm_dataset_index_set_snap_idx(stm_dataset_index *idx,
                                            stm_snapshot_index *snap_idx);

/*
 * Hydrate the index from on-disk state.  Wipes every existing slot
 * (including the fresh-from-create root) and replaces with the on-disk
 * contents.  Sets dirty=false on success.
 *
 * `root_paddr` MUST be non-zero (the caller checks for "no commit yet"
 * by inspecting the UB before invoking).  `root_gen` is the AEAD gen at
 * which the tree was last serialized (= ub_main_root_gen).
 * `expected_csum` is the Merkle link from ub_main_root.bp_csum.
 *
 * Returns STM_OK on full hydration; STM_ECORRUPT on Merkle mismatch
 * or malformed entries; STM_EBADTAG on AEAD failure; STM_EINVAL on
 * missing storage / crypt ctx; STM_ENOTSUPPORTED if the on-disk tree
 * exceeds btree_store's 2-level cap.
 */
STM_MUST_USE
stm_status stm_dataset_index_load_at(stm_dataset_index *idx,
                                        uint64_t root_paddr, uint64_t root_gen,
                                        const uint8_t expected_csum[32]);

/*
 * Serialize current state, AEAD-encrypt, write a fresh root, free the
 * previous root's nodes (if any), return new (paddr, csum).
 *
 * Idempotent when clean (dirty=false + prior commit exists): returns
 * cached values without on-disk activity.  Mandatory for
 * quorum.tla::ContentQuorumAtGen under retry — sync_commit may invoke
 * us multiple times at the same target_gen and every call must produce
 * byte-identical UB bytes across devices.
 *
 * `committed_gen` is the AEAD gen for the new root AND the free_gen for
 * reclaiming the previous root.  Mirrors stm_alloc_roots_commit.
 */
STM_MUST_USE
stm_status stm_dataset_index_commit(stm_dataset_index *idx,
                                       uint64_t committed_gen,
                                       uint64_t *out_root_paddr,
                                       uint8_t out_root_csum[32]);

/*
 * Durable root paddr + csum as last persisted by _commit / _load_at.
 * Both zero before any commit.
 */
STM_MUST_USE
stm_status stm_dataset_index_get_root(const stm_dataset_index *idx,
                                         uint64_t *out_root_paddr,
                                         uint8_t out_root_csum[32]);

/*
 * Gen at which the durable root was AEAD-encrypted.  May differ from
 * the current commit's gen when _commit idempotent-shortcircuits.
 * 0 before any commit.  Stamped into ub_main_root_gen.
 */
STM_MUST_USE
stm_status stm_dataset_index_get_gen(const stm_dataset_index *idx,
                                        uint64_t *out_root_gen);

/* #791 mount reconcile: report every live bootstrap node the dataset subsystem
 * occupies via `fn` -- the index btree_store tree (UNIT_BLOCKS) plus every
 * present dataset's content engine (NODE_BLOCKS, opened at the slot's durable
 * root). See the reconcile API in stratum/bootstrap.h. */
STM_MUST_USE
stm_status stm_dataset_index_reconcile_mark(stm_dataset_index *idx,
                                               stm_reconcile_mark_fn fn,
                                               void *ctx);

/*
 * Walk the on-disk tree's Merkle + AEAD chain without mutating
 * in-RAM state.  STM_OK trivially if no commit has persisted yet
 * (root_paddr == 0).  Symmetric to stm_alloc_roots_verify.
 */
STM_MUST_USE
stm_status stm_dataset_index_verify(const stm_dataset_index *idx);

/*
 * Override the next-id counter used for monotonic dataset id assignment.
 * Used by sync_open after load_at to seed from ub_next_dataset_id (since
 * the on-disk tree only carries assigned ids, not the next-id counter).
 *
 * Refuses regression (STM_EINVAL if `next_id` is less than any id the index
 * holds + 1, a destroyed dataset's included).  STM_OK on valid args.
 */
STM_MUST_USE
stm_status stm_dataset_index_set_next_id(stm_dataset_index *idx,
                                            uint64_t next_id);

/*
 * Read the next-id counter.  Stamped into ub_next_dataset_id at commit.
 */
STM_MUST_USE
stm_status stm_dataset_index_get_next_id(const stm_dataset_index *idx,
                                            uint64_t *out_next_id);

/*
 * P7-CAS-14: read the property-mutation gen counter.
 *
 * The counter monotonically increases with every successful
 * `stm_dataset_set_property`, `stm_dataset_clear_property`,
 * `stm_dataset_set_pool_default`, and `stm_dataset_move` call.
 * Consumers (notably the sync layer's per-COLD-read property cache)
 * read it WITHOUT holding the dataset_idx mutex to detect when their
 * cached effective values are stale.
 *
 * The counter is _Atomic uint64_t internally; this accessor reads
 * with relaxed memory ordering since the cache is best-effort and
 * race-tolerant — a stale window value yields a stale heuristic
 * decision, never a soundness violation.
 *
 * Returns 0 on NULL idx (defensive — the value is never observable
 * via the public API on a NULL handle anyway). UINT64_MAX wrap is
 * defined-and-harmless: the cache compares for equality, not
 * inequality.
 */
uint64_t stm_dataset_index_property_mutation_gen(
        const stm_dataset_index *idx);

/* ========================================================================= */
/* 9.7-impl-1c: per-dataset metadata-tree engine substrate.                    */
/*                                                                             */
/* Each PRESENT dataset owns one stm_btree_engine instance, lazily opened on  */
/* first stm_dataset_index_get_engine call. The engine is rooted at the slot */
/* entry's triple (di_tree_root, di_root_gen, di_root_csum); an all-zero      */
/* triple is the "empty dataset" sentinel and the engine starts fresh.        */
/*                                                                             */
/* The engine borrows the dataset index's storage (bdev + boot) and crypt    */
/* context (metadata_key + uuids), bound via set_storage / set_crypt_ctx.    */
/* tree_id is set to dataset_id so the engine's AEAD additional-data weaves */
/* the dataset's id in — a cross-dataset substitution attack fails decrypt.  */
/*                                                                             */
/* At 1c the substrate stands up; the four metadata modules (inode, dirent,  */
/* xattr, extent_index) still route through the four pool-global engines    */
/* (the 4-engine cascade). Subsequent chunks (1c-ii..1c-v) migrate each      */
/* module to consume the per-dataset engine via stm_metakey_compose;         */
/* 1c-vi retires the pool-global engines + reserved-zeroes the four         */
/* ub_{inode,dirent,xattr,extent}_root fields.                                */
/*                                                                             */
/* TLY-A6 (forward-noted) will eventually thread per-dataset DEKs in here   */
/* via TLY-A3's CORVUS keyslot. The substrate ABI takes the crypt ctx by    */
/* the index; for v1.0 every per-dataset engine shares the pool's metadata  */
/* key.                                                                       */
/* ========================================================================= */

/*
 * Lazily open the per-dataset btree_engine for `dataset_id`. On first call
 * the engine is created (all-zero triple) or opened (non-zero triple) from
 * the slot entry's (di_tree_root, di_root_gen, di_root_csum); subsequent
 * calls return the cached handle. The returned engine is owned by the index
 * — DO NOT destroy it; it is closed at stm_dataset_index_close OR when the
 * dataset is destroyed.
 *
 * Mandatory pre-requisites: stm_dataset_index_set_storage AND
 * stm_dataset_index_set_crypt_ctx must have been called first (the engine
 * borrows their bdev / boot / metadata_key / uuids). Storage / crypt-ctx
 * unbound returns STM_EINVAL.
 *
 * Refusals:
 *   - NULL idx OR NULL out_engine (STM_EINVAL).
 *   - dataset_id == 0 (STM_EINVAL — root sentinel).
 *   - Dataset not PRESENT (STM_ENOENT — destroyed or never created).
 *   - Dataset DAMAGED (STM_ECORRUPT; see stm_dataset_index_mark_damaged).
 *   - storage / crypt ctx not bound (STM_EINVAL).
 *   - Engine create / open failure: device / decrypt / corrupt errors
 *     propagate verbatim.
 *
 * Concurrency: takes idx's lock; safe for concurrent callers.
 */
STM_MUST_USE
stm_status stm_dataset_index_get_engine(stm_dataset_index *idx,
                                           uint64_t dataset_id,
                                           stm_btree_engine **out_engine);

/*
 * stm_dataset_index_get_engine for a caller already inside an EBR pin
 * (`ebr` entered). When idx's lock is held by another thread the pin is
 * dropped while waiting and re-entered before the slot is read, so the
 * engine returned is covered by the pin exactly as with the plain call
 * made inside it. The commit cascade (stm_dataset_index_commit_engines_flush)
 * holds the lock across every engine's node writes, and the bootstrap
 * pool's early reuse inside that cascade waits for every pinned reader
 * (stm_bootstrap_reserve): a reader pinned behind the lock would hold
 * the epoch back for the whole cascade and fail the commit.
 *
 * The caller must hold no EBR-protected pointer across the call. Same
 * refusals as stm_dataset_index_get_engine, plus a NULL `ebr` (STM_EINVAL).
 */
STM_MUST_USE
stm_status stm_dataset_index_get_engine_pinned(stm_dataset_index *idx,
                                                  stm_ebr_thread *ebr,
                                                  uint64_t dataset_id,
                                                  stm_btree_engine **out_engine);

/*
 * A DAMAGED dataset (OPEN-BUGS (ca)): its live tree failed its check at
 * mount (stm_extent_index_mount_validate, or the bootstrap reconcile's
 * walk of the whole tree), so the pool mounted without it. Every engine
 * get for it refuses STM_ECORRUPT without opening; a reconcile whose walk
 * of its tree fails sweeps nothing (its nodes cannot all be marked); and
 * stm_dataset_destroy and
 * stm_dataset_index_set_engine_root refuse it STM_ECORRUPT (its tree
 * cannot be walked to free). Nothing is written to disk: each mount
 * finds the damage again.
 *
 * stm_dataset_index_mark_damaged adds `id` (PRESENT; STM_ENOENT if not,
 * STM_EINVAL for id 0, STM_EBUSY if its engine is pinned or the set is
 * sealed, STM_ENOMEM) with `why`, the status its walk answered, and
 * closes its engine; marking it again is STM_OK. The bootstrap reconcile
 * marks a tree whose walk fails with damage the same way. Sync open
 * seals the set (stm_dataset_index_seal_damaged) before it hands the
 * sync out, so the set is fixed for the index's life after and
 * stm_dataset_index_damaged / _damaged_why / _damaged_count take no lock.
 * stm_dataset_status_is_damage names the statuses that read as damage
 * on disk rather than a fault of the walk: STM_ECORRUPT, STM_EBADTAG,
 * STM_EIO.
 */
STM_MUST_USE
stm_status stm_dataset_index_mark_damaged(stm_dataset_index *idx,
                                          uint64_t id, stm_status why);
void       stm_dataset_index_seal_damaged(stm_dataset_index *idx);
bool       stm_dataset_index_damaged(const stm_dataset_index *idx, uint64_t id);
stm_status stm_dataset_index_damaged_why(const stm_dataset_index *idx,
                                         uint64_t id);
size_t     stm_dataset_index_damaged_count(const stm_dataset_index *idx);
bool       stm_dataset_status_is_damage(stm_status st);

/*
 * Close the per-dataset engine for `dataset_id`, if open. The slot's
 * triple is unchanged (the engine's last durable root is already stamped
 * there from the most recent successful commit). After return the next
 * stm_dataset_index_get_engine for this dataset re-opens at the triple.
 *
 * No production caller; the rollback swaps through
 * stm_dataset_index_set_engine_root. A reader outside the fs (a
 * tree-less snapshot's send, the scrub, the login's has_cold) walks inside
 * an EBR pin, so the retire frees nothing under it.
 *
 * Refusals:
 *   - NULL idx (STM_EINVAL).
 *   - dataset_id == 0 (STM_EINVAL).
 *   - Dataset not PRESENT (STM_ENOENT).
 *
 * STM_OK whether the engine was open or not (no-op when closed).
 */
STM_MUST_USE
stm_status stm_dataset_index_close_engine(stm_dataset_index *idx,
                                             uint64_t dataset_id);

/*
 * 9.7-impl-4 (rollback): explicitly set a PRESENT dataset's slot triple
 * (di_tree_root, di_root_gen, di_root_csum) to an arbitrary root.
 *
 * This is the rollback primitive. Normally a slot's triple is updated
 * only as a side effect of the M-cascade (`commit_engines_flush` stamps
 * each open engine's freshly-flushed root). Rollback needs to FORCE the
 * triple to a snapshot's captured root with no engine flush behind it.
 *
 * The call (a) drops the slot's in-RAM engine if one is open — so the
 * next `stm_dataset_index_get_engine` re-opens at the new triple, AND so
 * the M-cascade (which only flushes slots whose engine is OPEN) cannot
 * re-stamp the slot back to the engine's stale root; and (b) marks the
 * index dirty (only when the triple actually changed — R157 P2-1) so the
 * next `stm_dataset_index_commit` re-serialises the slot durably.
 *
 * `root_csum` may be NULL — treated as a 32-byte all-zero csum. An
 * all-zero triple (paddr 0, gen 0, csum 0) is the "empty dataset"
 * sentinel; the next get_engine then creates a fresh empty engine.
 *
 * The caller is responsible for VALIDATING the triple (e.g. opening the
 * engine at it + `stm_btree_engine_verify`) — this setter stamps the
 * triple verbatim without interpreting it.
 *
 * Refusals:
 *   - NULL idx (STM_EINVAL).
 *   - dataset_id == 0 (STM_EINVAL).
 *   - Dataset not PRESENT (STM_ENOENT).
 *   - An un-finalised commit flush is pending on the slot (STM_EBUSY) —
 *     a caller-sequencing bug; a legitimate caller holds the fs-wide
 *     write lock with no commit in flight.
 *
 * Concurrency: takes idx's lock only. A tree-less snapshot's send may be walking
 * the engine this retires, outside the fs, inside an EBR pin: the retire
 * defers the free past the pin and does not wait for the walk.
 */
STM_MUST_USE
stm_status stm_dataset_index_set_engine_root(stm_dataset_index *idx,
                                                uint64_t dataset_id,
                                                uint64_t root_paddr,
                                                uint64_t root_gen,
                                                const uint8_t root_csum[32]);

/*
 * 9.7-impl-4 (rollback): verify that the on-disk btree_engine tree at an
 * arbitrary `(root_paddr, root_gen, root_csum)` triple is intact —
 * Merkle-chain + AEAD-walked, exactly as `stm_btree_engine_verify` does.
 *
 * Opens a THROWAWAY read-only engine at the triple (from the index's
 * bound storage + crypt context, with `tree_id = dataset_id` so the
 * AEAD additional-data matches), walks it, and destroys it — no dataset
 * slot is touched, no in-RAM engine is created or cached. The rollback
 * mechanism calls this BEFORE its destructive dirty-buffer drain, so a
 * corrupt / unverifiable snapshot triple is a true no-op refusal
 * (R160 P1-1).
 *
 * An all-zero triple (`root_paddr == 0 && root_gen == 0`) is the "empty
 * dataset" sentinel — there is no on-disk tree, so it verifies trivially
 * (STM_OK). `dataset_id` need NOT name a PRESENT dataset — only the
 * storage/crypt binding and the triple matter; `dataset_id` is used
 * solely as the AEAD `tree_id`.
 *
 * `out_debt` (may be NULL) receives the tree's engine debt as a dataset
 * opened at the triple would read it (stm_btree_engine_debt_get; a fresh
 * engine's for the empty triple), zeroed on any error.
 *
 * Returns STM_OK if the tree verifies, STM_ECORRUPT on a Merkle
 * mismatch, STM_EBADTAG on an AEAD failure, STM_EINVAL on NULL idx /
 * dataset_id == 0 / storage or crypt ctx unbound, STM_ENOMEM / device
 * errors otherwise.
 *
 * Concurrency: takes idx's lock only to copy its storage + crypt context,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for
 * the walk: a snapshot's long hold (stm_snapshot_long_hold), or a lock held
 * across it that keeps out the delete or the commits that would free them
 * or give them out again (fs->global, the sync's lock, fs->txn).
 */
STM_MUST_USE
stm_status stm_dataset_index_verify_engine_at(stm_dataset_index *idx,
                                                 uint64_t dataset_id,
                                                 uint64_t root_paddr,
                                                 uint64_t root_gen,
                                                 const uint8_t root_csum[32],
                                                 stm_btree_engine_debt *out_debt);

/*
 * 9.7-impl-4b (rollback block reclamation): enumerate every on-disk
 * block — tree NODE + large-value spill-chain block — reachable from
 * the btree_engine tree at an arbitrary `(root_paddr, root_gen,
 * root_csum)` triple, invoking `cb` once per paddr.
 *
 * Opens a THROWAWAY read-only engine at the triple (index storage +
 * crypt context, `tree_id = dataset_id` for the AEAD), runs
 * `stm_btree_engine_walk_paddrs`, and destroys it — no dataset slot is
 * touched, no in-RAM engine is cached. Each node is Merkle + AEAD
 * verified as the walk descends; a corrupt node aborts with the verify
 * error and `cb` is not called for the unreachable remainder.
 *
 * The rollback mechanism (stm_fs_rollback_snapshot) calls this on the
 * pre-rollback live root AND the snapshot root, then set-differences
 * the two paddr sets to find the post-snapshot divergence to free.
 *
 * An all-zero triple (`root_paddr == 0 && root_gen == 0`) is the "empty
 * dataset" sentinel — there is no on-disk tree, so STM_OK is returned
 * with `cb` never invoked. `dataset_id` need NOT name a PRESENT dataset
 * — only the storage/crypt binding and the triple matter.
 *
 * Returns STM_OK on a complete walk, STM_ECORRUPT / STM_EBADTAG on a
 * Merkle / AEAD failure, STM_EINVAL on NULL idx / NULL cb /
 * dataset_id == 0 / storage or crypt ctx unbound, STM_ENOMEM / device
 * errors otherwise. A nonzero `cb` return stops the walk early and is
 * NOT itself an error (STM_OK) — a cb that needs to surface a failure
 * of its own carries it in `cb_ctx`.
 *
 * Concurrency: takes idx's lock only to copy its storage + crypt context,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for
 * the walk: a snapshot's long hold (stm_snapshot_long_hold), or a lock held
 * across it that keeps out the delete or the commits that would free them
 * or give them out again (fs->global, the sync's lock, fs->txn).
 */
STM_MUST_USE
stm_status stm_dataset_index_collect_engine_paddrs_at(
                                       stm_dataset_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       stm_btree_engine_paddr_cb cb,
                                       void *cb_ctx);

/* stm_dataset_index_collect_engine_paddrs_at over a tree that may not read
 * whole (stm_btree_engine_walk_paddrs_salvage): a node that does not read
 * goes to `on_bad` (non-NULL, else STM_EINVAL), which decides whether the
 * walk passes it over. A dataset destroy frees what reads this way. */
STM_MUST_USE
stm_status stm_dataset_index_collect_engine_paddrs_salvage_at(
                                       stm_dataset_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       stm_btree_engine_paddr_cb cb,
                                       stm_btree_engine_unreadable_cb on_bad,
                                       void *cb_ctx);

/*
 * 9.7-impl-4c (rollback data-extent reclamation): enumerate every
 * (key, value) pair whose key is in the INCLUSIVE range [lo_key, hi_key]
 * of the btree_engine tree at an arbitrary `(root_paddr, root_gen,
 * root_csum)` triple, invoking `cb` per in-range entry in ascending key
 * order.
 *
 * Opens a THROWAWAY read-only engine at the triple (index storage +
 * crypt context, `tree_id = dataset_id` for the AEAD), runs
 * `stm_btree_engine_scan_range`, and destroys it — no dataset slot is
 * touched, no in-RAM engine is cached. Each node is Merkle + AEAD
 * verified as the scan descends; a corrupt node aborts with the verify
 * error. Sibling of stm_dataset_index_collect_engine_paddrs_at — same
 * throwaway-engine shape, a bounded key-range scan in place of the
 * paddr walk.
 *
 * The extent module's `stm_extent_index_collect_engine_data_paddrs_at`
 * calls this with the EXTENT-subspace key bounds to enumerate one
 * frozen tree's extent records (the rollback divergence walk); a
 * caller iterating any other metakey subspace passes that subspace's
 * natural low / high bounds.
 *
 * An all-zero triple (`root_paddr == 0 && root_gen == 0`) is the "empty
 * dataset" sentinel — there is no on-disk tree, so STM_OK is returned
 * with `cb` never invoked. `dataset_id` need NOT name a PRESENT dataset
 * — only the storage/crypt binding and the triple matter.
 *
 * Returns STM_OK on a complete scan, STM_ECORRUPT / STM_EBADTAG on a
 * Merkle / AEAD failure, STM_EINVAL on NULL idx / NULL cb /
 * dataset_id == 0 / a NULL key with nonzero length / storage or crypt
 * ctx unbound, STM_ENOMEM / device errors otherwise. A nonzero `cb`
 * return stops the scan early and is NOT itself an error (STM_OK) — a
 * cb that needs to surface a failure of its own carries it in `cb_ctx`.
 *
 * Concurrency: takes idx's lock only to copy its storage + crypt context,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for
 * the walk: a snapshot's long hold (stm_snapshot_long_hold), or a lock held
 * across it that keeps out the delete or the commits that would free them
 * or give them out again (fs->global, the sync's lock, fs->txn).
 */
STM_MUST_USE
stm_status stm_dataset_index_scan_engine_range_at(
                                       stm_dataset_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       const void *lo_key, size_t lo_key_len,
                                       const void *hi_key, size_t hi_key_len,
                                       stm_btree_engine_iter_cb cb,
                                       void *cb_ctx);

/* stm_dataset_index_scan_engine_range_at over a tree that may not read
 * whole (stm_btree_engine_scan_range_salvage): `on_bad` (non-NULL, else
 * STM_EINVAL) decides for each node that does not read. */
STM_MUST_USE
stm_status stm_dataset_index_scan_engine_range_salvage_at(
                                       stm_dataset_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       const void *lo_key, size_t lo_key_len,
                                       const void *hi_key, size_t hi_key_len,
                                       stm_btree_engine_iter_cb cb,
                                       stm_btree_engine_unreadable_cb on_bad,
                                       void *cb_ctx);

/*
 * 9.7-impl-5 (readable .snaps): single-key lookup against a THROWAWAY
 * read-only engine opened at an arbitrary `(root_paddr, root_gen,
 * root_csum)` triple. The third throwaway-engine primitive alongside
 * `stm_dataset_index_verify_engine_at` (full-tree verify) and
 * `stm_dataset_index_scan_engine_range_at` (key-range scan).
 *
 * Opens a THROWAWAY engine (idx's storage + crypt context, `tree_id =
 * dataset_id` for the AEAD), runs `stm_btree_engine_lookup`, copies the
 * resulting value into `out_value_buf` if found (refusing STM_ENOSPC if
 * `value_buf_cap` < actual_len), and destroys the engine — no dataset
 * slot is touched, no in-RAM engine is cached. Used by the .snaps
 * surface to fetch one record (inode value, dirent value) from a snap's
 * frozen tree without keeping per-snap engine state.
 *
 * Output contract:
 *   - STM_OK + key found: `*out_value_len` = bytes copied
 *     (≤ value_buf_cap); out_value_buf[0..*out_value_len) holds the
 *     value bytes verbatim.
 *   - STM_ENOENT: key not present in the frozen tree; `*out_value_len`
 *     = 0; out_value_buf untouched.
 *   - STM_ENOSPC: value_buf_cap too small for the actual value;
 *     `*out_value_len` = actual on-disk value length so the caller can
 *     resize + retry. out_value_buf may be partially written — treat
 *     as undefined.
 *
 * An all-zero triple (`root_paddr == 0 && root_gen == 0`) is the
 * "empty dataset" sentinel — STM_ENOENT is returned (the empty tree
 * contains no records). `dataset_id` need NOT name a PRESENT dataset;
 * only the storage/crypt binding and the triple matter (the dataset_id
 * is used solely as the AEAD `tree_id`).
 *
 * Refusals: NULL idx / out_value_buf / out_value_len / key (with
 * key_len > 0) / dataset_id == 0 / storage or crypt ctx unbound →
 * STM_EINVAL. Engine open/lookup errors propagated verbatim
 * (STM_ECORRUPT on Merkle / STM_EBADTAG on AEAD).
 *
 * Concurrency: takes idx's lock only to copy its storage + crypt context,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for
 * the walk: a snapshot's long hold (stm_snapshot_long_hold), or a lock held
 * across it that keeps out the delete or the commits that would free them
 * or give them out again (fs->global, the sync's lock, fs->txn).
 */
STM_MUST_USE
stm_status stm_dataset_index_lookup_engine_at(
                                       stm_dataset_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       const void *key, size_t key_len,
                                       void *out_value_buf,
                                       size_t value_buf_cap,
                                       size_t *out_value_len);

/* ========================================================================= */
/* 9.7-impl-1c-ii: per-dataset engine M-cascade commit driving APIs.          */
/*                                                                             */
/* The sync.c commit cascade now walks every PRESENT dataset with an OPEN     */
/* engine, three-phase-commits each, and (on a per-engine flush success)      */
/* updates the slot's (di_tree_root, di_root_gen, di_root_csum) triple to    */
/* the new prospective values. The dataset_index's own commit (which          */
/* serializes its slots[] as a btree_store tree) THEN runs and sees the      */
/* updated triples; main_csum transitively covers every per-dataset engine   */
/* root. Closed engines cannot be dirty and are skipped.                      */
/*                                                                             */
/* The contract carries btree_engine's three-phase shape verbatim:           */
/*   - flush: each engine writes its dirty root-to-leaf paths to fresh       */
/*     paddrs at `target_gen`; each slot's pre-flush triple is saved so      */
/*     abort can restore. On any per-engine flush failure, every previously- */
/*     flushed engine's abort runs AND its slot's triple is restored.        */
/*   - finalize: every previously-flushed engine adopts its new triple +     */
/*     deferred-frees its superseded paddrs. INFALLIBLE per the engine      */
/*     contract.                                                              */
/*   - abort: every previously-flushed engine's pending window is discarded  */
/*     + its slot's triple is restored to the saved pre-flush value.         */
/*                                                                             */
/* Ordering in sync.c:                                                       */
/*   commit_engines_flush                                                    */
/*   → dataset_index_commit (sees updated triples)                           */
/*   → … other indices …                                                     */
/*   → write_uberblock                                                       */
/*   → commit_engines_finalize                                               */
/* ========================================================================= */

/*
 * Three-phase commit driving: FLUSH every PRESENT dataset's open engine.
 *
 * For every PRESENT slot whose engine is OPEN (non-NULL handle), calls
 * the engine's commit_flush at `target_gen` and stamps the prospective
 * (paddr, gen, csum) into that slot's (di_tree_root, di_root_gen,
 * di_root_csum) — but the slot also saves the pre-flush triple so abort
 * can restore it. The index is marked dirty if any triple changed, so
 * the subsequent stm_dataset_index_commit re-serializes the slots.
 *
 * Each successful flush opens a pending-commit window on its engine.
 * The caller MUST pair this call with EXACTLY ONE of
 * stm_dataset_index_commit_engines_finalize OR
 * stm_dataset_index_commit_engines_abort.
 *
 * On per-engine flush failure mid-walk: every previously-flushed engine
 * is aborted + every saved triple is restored. The function returns the
 * failure status; NO pending window remains. STM_EBUSY indicates a
 * prior flush is still un-finalized (caller-sequencing bug).
 *
 * `target_gen` MUST strictly increase across calls (the engine's
 * monotonic-gen guard).
 *
 * Refusals:
 *   - NULL idx (STM_EINVAL).
 *   - storage / crypt ctx unbound (STM_EINVAL).
 *   - STM_EBUSY if a prior commit_engines_flush has not been
 *     finalized / aborted yet.
 *   - Engine errors propagated verbatim.
 */
STM_MUST_USE
stm_status stm_dataset_index_commit_engines_flush(stm_dataset_index *idx,
                                                     uint64_t target_gen);

/*
 * FINALIZE every previously-flushed engine. After a successful
 * stm_dataset_index_commit_engines_flush, this is INFALLIBLE per the
 * engine contract — the per-engine finalize is the lone failure
 * surface (defense-in-depth) and is unreachable by construction.
 *
 * Carries the saved pre-flush triples FORWARD (overwrites them with
 * the current slot values now they're durable). After return, every
 * engine holds its new durable root and the saved-triple bookkeeping
 * is reset so the next flush can capture fresh pre-flush state.
 *
 * No-pending is the NORMAL case when no dataset had an open engine
 * at the paired flush — returns STM_OK as a no-op. The sync layer
 * pairs every commit_engines_flush with EXACTLY ONE finalize OR abort
 * regardless of whether any work was done.
 */
STM_MUST_USE
stm_status stm_dataset_index_commit_engines_finalize(stm_dataset_index *idx);

/* The bytes the next serialization of the dataset store takes (an entry
 * costs its btnode header, key and value), and the most one entry can. */
STM_MUST_USE
stm_status stm_dataset_index_store_bytes(stm_dataset_index *idx,
                                         uint64_t *out_bytes,
                                         uint64_t *out_entry_max);

/* The ids of the present datasets, up to `cap`; *out_n is how many
 * there are (STM_ERANGE when more than `cap`). */
STM_MUST_USE
stm_status stm_dataset_index_present_engines(stm_dataset_index *idx,
                                             uint64_t *ids, size_t cap,
                                             size_t *out_n);

/*
 * ABORT every previously-flushed engine. Each pending engine commits
 * an abort (deferred-frees the freshly-written paddrs + drops the
 * in-memory tree) AND its slot's triple is restored to the saved
 * pre-flush value. The index is marked dirty if any restoration
 * occurred so the next commit re-serializes the restored triples.
 *
 * Returns STM_OK regardless of whether any flushes were pending —
 * no-pending is the NORMAL case when no dataset had an open engine
 * at the paired flush. The engine's own abort is infallible after a
 * successful flush — downstream errors are unreachable.
 */
STM_MUST_USE
stm_status stm_dataset_index_commit_engines_abort(stm_dataset_index *idx);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_DATASET_H */
