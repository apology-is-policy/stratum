/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Per-dataset snapshot index (P6-3 C impl scaffold).
 *
 *   see docs/ARCHITECTURE.md §8.5 — snapshot mechanics.
 *   see docs/ARCHITECTURE.md §8.5.2 — snapshot index entry layout.
 *   see docs/ARCHITECTURE.md §8.5.6 — snapshot holds.
 *   see specs/snapshot.tla -- formal model of lifecycle invariants.
 *   see specs/dead_tree.tla -- what only snapshots still name.
 *   see docs/ROADMAP.md section 9.1 -- Phase 6 snapshot deliverable.
 *
 * Snapshots are frozen-in-time references to a dataset's tree root.
 * Each snapshot has a unique (dataset_id, snapshot_id) pair, a name,
 * a captured tree_root_paddr, a created_txg, an optional prev_snap_id
 * back-pointer to the prior snapshot in the same dataset's chain,
 * and a hold count.
 *
 * This module manages the snapshot index — the operations are:
 * Create (capture live tree_root atomically, O(1)), Delete (mark
 * absent; refused if held), Hold/Release (toggle the hold count;
 * non-zero count blocks Delete), Lookup, count + iter helpers.
 *
 * Load-bearing invariants (snapshot.tla):
 *   - BirthTxgMonotonic: every snap's created_txg ≤ index's
 *     current_txg.
 *   - HoldPreventsDelete: an absent snap had hold_count == 0 at
 *     delete time.
 *   - TreeRootImmutable: a snap's tree_root_paddr captured at Create
 *     never changes during the snap's lifetime.
 *   - ChainTxgOrdered: along the prev_snap_id chain (filtering ABSENT
 *     links), created_txg strictly decreases.
 *   - ChainAcyclic: bounded walk along prev_snap_id never returns to
 *     the starting snap.
 *   - SnapIdMonotonic: ids assigned strictly increasing; never
 *     recycled.
 *
 * The index holds every record in memory, in a linear array (O(n) lookup); what
 * is on the disk is the image of it (Persistence, below).
 *
 * Thread safety: every public API holds an internal pthread mutex
 * for the duration of the call. ERRORCHECK type so contract
 * violations (e.g. cb-from-iter reentrancy) surface as EDEADLK
 * rather than hanging.
 */
#ifndef STRATUM_V2_SNAPSHOT_H
#define STRATUM_V2_SNAPSHOT_H

#include <stratum/btree_engine.h>
#include <stratum/tree_image.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;       typedef struct stm_bdev       stm_bdev;
struct stm_bootstrap;  typedef struct stm_bootstrap  stm_bootstrap;

#define STM_SNAP_NO_PREV         ((uint64_t)0)
#define STM_SNAP_NAME_MAX        255u

/* TLY-A5: stm_snapshot_entry.flags bits. Bit 0 — the snapshot is
 * marked rollback-compromised: it was taken under keys corvus has
 * since flagged as possibly compromised, so a rollback to it must be
 * refused-by-default (CORVUS-DESIGN §4.5 F13). The flag is a bit in
 * the EXISTING `flags` field — no on-disk format change. Future bits
 * stay reserved; readers MUST mask for the bit they care about
 * rather than testing the whole field (tamper-resilience). */
#define STM_SNAP_FLAG_ROLLBACK_COMPROMISED  ((uint32_t)0x1u)
/* Sentinel for "no captured tree_root yet" — reserved for the
 * persistent-storage chunk where on-disk encode/decode needs a
 * distinguished value for unfilled-on-disk entries. R29 P3-4.
 * Currently unused; tests pass tree_root_paddr literally. */
#define STM_SNAP_NO_TREE_ROOT    ((uint64_t)0)

/* Length of a content hash. Mirrors STM_EXTENT_HASH_LEN / STM_CAS_HASH_LEN.
 * Kept locally so consumers don't need to include extent.h or cas.h. */
#define STM_SNAP_HASH_LEN  32u

/*
 * Per-snapshot entry. Mirrors ARCH §8.5.2 stm_snapshot_entry but
 * stores tree_root as a paddr (uint64_t) rather than a stm_bptr —
 * the bptr layer integration is a follow-on chunk. Other fields
 * (name, dataset_id, prev_snap_id, created_txg, flags) match the
 * design 1:1.
 *
 * P7-8 added `extent_txg`: the sync.current_gen captured at Create
 * time. Distinct from `created_txg` which is the snap-index's own
 * monotonic counter. `extent_txg` IS the value send/recv's
 * incremental gen filter uses to bound `extent.gen` (see
 * snapshot.tla::ExtentTxgBoundedBySync). Format-break v13 → v14.
 *
 * 9.7-impl-3 added `root_gen` + `root_csum`: the snapshot captures
 * the dataset's per-dataset btree_engine root as the full triple
 * (tree_root_paddr, root_gen, root_csum) — a verbatim copy of the
 * dataset entry's (di_tree_root, di_root_gen, di_root_csum) at the
 * moment of Create. The triple is what stm_btree_engine_open
 * rehydrates the snapshot's frozen tree from (9.7-impl-4 rollback /
 * 9.7-impl-5 readable .snaps). The snapshot module treats the
 * triple as OPAQUE metadata — it is faithfully stored + round-
 * tripped, never interpreted; the real validation (csum match)
 * happens at stm_btree_engine_open in the consuming chunks. An
 * all-zero triple is the "empty dataset" snapshot (mirrors the
 * dataset entry's empty sentinel). Format-break v31 → v32.
 */
typedef struct {
    uint64_t snapshot_id;             /* unique pool-wide; monotonic */
    uint64_t dataset_id;              /* which dataset this snap belongs to */
    uint32_t name_len;                /* bytes; ≤ STM_SNAP_NAME_MAX */
    uint8_t  name[STM_SNAP_NAME_MAX + 1u];  /* UTF-8 + NUL */
    uint64_t tree_root_paddr;         /* dataset tree_root captured at Create */
    uint64_t root_gen;                /* engine root birth-gen captured (9.7-impl-3) */
    uint8_t  root_csum[32];           /* BLAKE3-256 of root node ciphertext (9.7-impl-3) */
    uint64_t created_txg;             /* snap-index counter at Create */
    uint64_t extent_txg;              /* sync.current_gen at Create (P7-8) */
    uint64_t prev_snap_id;            /* STM_SNAP_NO_PREV for first */
    uint32_t hold_count;              /* >0 ⇒ Delete refused */
    uint32_t flags;                   /* future: ro / locked / ... */
    uint32_t long_holds;              /* in RAM only: >0 => Delete refused */
} stm_snapshot_entry;

struct stm_snapshot_index;
typedef struct stm_snapshot_index stm_snapshot_index;

/*
 * Create a new snapshot index. `current_txg` becomes the index's
 * monotonic txg counter; later operations advance it via
 * stm_snapshot_index_advance_txg.
 *
 * Returns STM_OK on success. STM_EINVAL on NULL out. STM_ENOMEM if
 * allocation fails.
 */
STM_MUST_USE
stm_status stm_snapshot_index_create(uint64_t current_txg,
                                       stm_snapshot_index **out);

/*
 * Release the index. Frees all entries. Caller must ensure no
 * concurrent access at close time.
 */
void stm_snapshot_index_close(stm_snapshot_index *idx);

/*
 * Advance the internal txg. Refuses regression with STM_EINVAL
 * (equal-value advance is OK — no-op).
 */
STM_MUST_USE
stm_status stm_snapshot_index_advance_txg(stm_snapshot_index *idx,
                                            uint64_t new_txg);

STM_MUST_USE
stm_status stm_snapshot_index_current_txg(const stm_snapshot_index *idx,
                                             uint64_t *out_txg);

/*
 * Create a new snapshot of `dataset_id`. Captures the live
 * tree-root triple (`tree_root_paddr`, `root_gen`, `root_csum`)
 * atomically. Bumps current_txg (per spec semantics — every Create
 * is also a commit boundary). Sets prev_snap_id to the dataset's
 * most-recent existing snapshot (NO_PREV if this is the first).
 *
 * 9.7-impl-3: the triple is the dataset's per-dataset btree_engine
 * root, copied verbatim from the dataset entry's (di_tree_root,
 * di_root_gen, di_root_csum). It is stored opaquely — the snapshot
 * module never interprets it; stm_btree_engine_open (9.7-impl-4 /
 * 9.7-impl-5) is where the triple is validated against the root
 * node ciphertext. `root_csum` may be NULL — treated as a 32-byte
 * all-zero csum, the convenient form for an empty dataset's snapshot.
 * An all-zero triple means exactly that, the dataset held nothing, to
 * every reader: a send of it has no records, a rollback to it empties
 * the dataset, a clone and a .snaps read of it are empty. Only an
 * empty dataset has such a triple (one no write has reached, or one
 * rolled back to an empty capture), so a caller passes the entry's
 * own, never a zero for a root it has not looked up.
 *
 * `extent_txg` (P7-8): the sync.current_gen value at the moment of
 * Create. Captured into the entry as `extent_txg`. Used by send/
 * recv's incremental filter to authoritatively bound `extent.gen`
 * (which is also stamped from sync.current_gen at extent-write
 * time), and what the snapshot names of the blocks that die after it
 * (stm_snapshot_index_overwrite_block). Callers integrated with
 * `stm_sync` pass the value from `stm_sync_current_gen`. Never 0.
 *
 * Preconditions:
 *   - dataset_id != 0, extent_txg != 0 (else STM_EINVAL).
 *   - name has length 1..STM_SNAP_NAME_MAX (else STM_EINVAL).
 *   - name doesn't collide with another PRESENT snap of the
 *     same dataset (else STM_EEXIST).
 *
 * On success *out_id holds the new snapshot's id (pool-wide
 * unique). Models snapshot.tla::SnapshotCreate.
 */
STM_MUST_USE
stm_status stm_snapshot_create(stm_snapshot_index *idx,
                                 uint64_t dataset_id,
                                 const char *name,
                                 uint64_t tree_root_paddr,
                                 uint64_t root_gen,
                                 const uint8_t root_csum[32],
                                 uint64_t extent_txg,
                                 uint64_t *out_id);

/*
 * What the live tree of a dataset lets go of while a snapshot names it is kept
 * as an entry in one tree of the pool: which block, node or cold reference, the
 * generation it was `born` in and the one it `died` in. A snapshot names it for
 * ever exactly when born < extent_txg <= died, so an entry stays where it is
 * from the drop to the day nothing names it (dead_tree.tla).
 *
 * What goes back goes through these, by who allocated it. They run on the way to
 * a commit, so each is deferred or feeds the commit's sweep. They cannot refuse:
 * what one cannot free stays allocated, and it counts it
 * (stm_snapshot_index_note_retained). The index's lock is not held across a call.
 */
typedef struct {
    void (*free_block)(void *ctx, uint64_t paddr);      /* stm_alloc_free */
    void (*free_node)(void *ctx, uint64_t paddr);       /* stm_bootstrap_free */
    /* stm_cas_deref_many: the references of `n` records. */
    void (*deref_cold)(void *ctx, const uint8_t hash[STM_SNAP_HASH_LEN], uint64_t n);
} stm_snapshot_reclaim_ops;

/*
 * Delete snapshot `snapshot_id`: O(1), and nothing goes back yet. Refused if:
 *   - snapshot_id is unknown / already-deleted (STM_ENOENT).
 *   - hold_count > 0 or a long hold is out (STM_EBUSY).
 *   - clone-check cb (if registered) reports a present clone (STM_EBUSY).
 *
 * Models snapshot.tla::SnapshotDelete + dead_tree.tla::Delete. The slot is
 * marked ABSENT; the id is NOT recycled (next_snap_id only grows). A snap whose
 * prev_snap_id named this one takes this one's prev_snap_id. The record stays,
 * marked, until stm_snapshot_collect has given back what no other one names.
 */
STM_MUST_USE
stm_status stm_snapshot_delete(stm_snapshot_index *idx, uint64_t snapshot_id);

/*
 * One step of what deleted snapshots still owe: at most `most` entries go back,
 * out of at most 1 + most / STM_SNAP_COLLECT_PLACE places of the tree, and how
 * far it came is in the record, for the next step and the next mount.
 * With P and N the PRESENT neighbours of a deleted snapshot, those are the
 * entries that died in [its own capture, N's) and were born at or after P's
 * (dead_tree.tla::Collect); any other is N's or P's to give back one day.
 *
 * An entry goes in the same commit as the block it names, or both stay. Where
 * the tree does not read or change, what was given back stands, the cursor is
 * right, and a later step tries again; the error is answered when no snapshot got
 * any further. So it is at a damaged node of the tree, which goes out of it only in a
 * step after the next commit, and only if it does not read then: its entries are lost,
 * and the space of what they name with them. One that reads then is gone on with after
 * one more commit: until that, no step gives anything back. STM_EAGAIN: all that was
 * found read again, twice with nothing given back between: the device comes and goes. Or
 * nothing could be looked at, for the device did not take the commit after the find.
 */
#define STM_SNAP_COLLECT_PLACE  16u

STM_MUST_USE
stm_status stm_snapshot_collect(stm_snapshot_index *idx, uint64_t most,
                                const stm_snapshot_reclaim_ops *ops, void *ctx,
                                uint64_t *out_freed);

/* Whether the next step has something to do: a deleted snapshot owes something, or
 * damage of the lists was met and is still in them. */
bool stm_snapshot_index_owes(const stm_snapshot_index *idx);

/* Whether damage of the lists was found since the last commit their device took. The next
 * one has to write, also with nothing to write: that the device took it is what the step
 * after it goes by. */
bool stm_snapshot_index_wants_commit(stm_snapshot_index *idx);

/*
 * A rollback to `snapshot_id` takes every entry of its dataset that died since
 * the capture (dead_tree.tla::Rollback): one born before it is in the view and
 * live again, and one born since goes through `ops`. That has to be in one
 * commit with the live tree's change, or a later delete would free a live
 * block. So _measure reads them all first and says how many there are: with
 * anything but OK the rollback must not begin. If _lists fails part way the
 * session is over, as after an abort.
 *
 * _forget_past_rollback then deletes a snapshot the rollback is passing, which
 * owes nothing any more; it refuses as stm_snapshot_delete does.
 */
STM_MUST_USE
stm_status stm_snapshot_rollback_measure(stm_snapshot_index *idx,
                                         uint64_t snapshot_id,
                                         uint64_t *out_entries);
STM_MUST_USE
stm_status stm_snapshot_rollback_lists(stm_snapshot_index *idx,
                                       uint64_t snapshot_id,
                                       const stm_snapshot_reclaim_ops *ops,
                                       void *ctx);
STM_MUST_USE
stm_status stm_snapshot_forget_past_rollback(stm_snapshot_index *idx,
                                             uint64_t snapshot_id);

/*
 * `fn` for every block on a list, of every dataset, with the generations it was born and
 * died in; an answer that is not STM_OK ends it and is given back. The entries of a damaged node
 * are passed over; one that a device does not give ends it too (STM_EIO). The index's lock is held
 * across the calls.
 */
typedef stm_status (*stm_snapshot_listed_fn)(void *ctx, uint64_t dataset_id, uint64_t paddr,
                                             uint64_t born, uint64_t died);
STM_MUST_USE
stm_status stm_snapshot_index_each_block(stm_snapshot_index *idx,
                                         stm_snapshot_listed_fn fn, void *ctx);

/*
 * A block or node born at `birth_gen` is outside a snapshot's view when it was
 * written after the capture. A snapshot's extent_txg is the gen captured after its
 * own commit, so everything in its view has birth_gen < extent_txg and a birth equal
 * to it is the first write after the capture. A reflink keeps its source's gen, so
 * every record naming a block carries the block's own birth. False for a snapshot
 * that is not PRESENT.
 */
bool stm_snapshot_index_outside_view(const stm_snapshot_index *idx,
                                     uint64_t snapshot_id, uint64_t birth_gen);

/*
 * The live tree of `dataset_id` lets go of a block, a node of its engine, or a
 * cold record's reference to a chunk, `born` in one generation (0: before every
 * snapshot; for the reference, when the record took it) and dying in `died`, the
 * one being written. *out_should_free: no snapshot names it, and it is the
 * caller's to free now. Else it has an entry (dead_tree.tla::Drop).
 *
 * STM_EINVAL for a NULL argument, dataset 0, address 0 or the empty hash. With
 * any other failure there is no entry, and a snapshot may name the block: it must
 * not be freed, and the caller counts it (stm_snapshot_index_note_retained). A
 * node left so comes back at the first mount after its last snapshot went; the
 * space of a block does not.
 */
STM_MUST_USE
stm_status stm_snapshot_index_overwrite_block(stm_snapshot_index *idx,
                                              uint64_t dataset_id,
                                              uint64_t paddr, uint64_t born,
                                              uint64_t died,
                                              bool *out_should_free);
STM_MUST_USE
stm_status stm_snapshot_index_overwrite_bootstrap_block(stm_snapshot_index *idx,
                                                        uint64_t dataset_id,
                                                        uint64_t paddr,
                                                        uint64_t born,
                                                        uint64_t died,
                                                        bool *out_should_free);
STM_MUST_USE
stm_status stm_snapshot_index_overwrite_cold_block(
    stm_snapshot_index *idx, uint64_t dataset_id,
    const uint8_t content_hash[STM_SNAP_HASH_LEN], uint64_t taken,
    uint64_t died, bool *out_should_deref);

/*
 * Count a block (`node` false) or engine node (true) kept allocated because no
 * entry could be made for it, or because it could not be freed. RAM only, since
 * boot, and only ever raised: a rollback that brings a kept block back does not
 * lower it.
 */
void stm_snapshot_index_note_retained(stm_snapshot_index *idx, bool node);

typedef struct {
    uint64_t deleting;          /* deleted snapshots that still owe something */
    uint64_t retained_blocks;   /* stm_snapshot_index_note_retained's */
    uint64_t retained_nodes;
    uint64_t unread;            /* damaged nodes of the entries' tree taken out of
                                 * it, and entries that could not be, since boot */
    uint64_t failed;            /* steps (stm_snapshot_collect) that got nowhere */
    uint64_t again;             /* nodes found damaged that read when they were to go */
} stm_snapshot_lists_stats;

/* Takes no lock, so waits for no commit; each count is right by itself, the six are
 * not of one moment. All zero for a NULL index. */
void stm_snapshot_index_lists_stats(const stm_snapshot_index *idx,
                                    stm_snapshot_lists_stats *out);

/*
 * Increment snapshot's hold count. STM_ENOENT if not PRESENT; STM_EBUSY
 * while a rollback has it claimed (stm_snapshot_claim).
 *
 * Holds prevent Delete (snapshot.tla::HoldPreventsDelete). Multiple
 * agents (operators, send/recv, replication) can hold the same
 * snapshot; each Hold pairs with a Release.
 */
STM_MUST_USE
stm_status stm_snapshot_hold(stm_snapshot_index *idx,
                               uint64_t snapshot_id);

/*
 * Decrement snapshot's hold count. STM_ENOENT if not PRESENT;
 * STM_EINVAL if hold_count was already 0 (no matching Hold to
 * release).
 */
STM_MUST_USE
stm_status stm_snapshot_release(stm_snapshot_index *idx,
                                  uint64_t snapshot_id);

/*
 * A long hold: as stm_snapshot_hold, a reason Delete refuses (STM_EBUSY),
 * but kept in RAM only. It is no part of the record and is never written,
 * so a crash or a remount drops it with whatever took it. A reader that
 * walks the snapshot's tree with no lock takes one for the walk: the tree's
 * nodes are freed only by a delete. STM_ENOENT if the snapshot is not
 * PRESENT; STM_EBUSY while a rollback has it claimed (stm_snapshot_claim):
 * the rollback may yet refuse and leave it, so ask again; STM_EOVERFLOW at
 * UINT32_MAX holds.
 */
STM_MUST_USE
stm_status stm_snapshot_long_hold(stm_snapshot_index *idx,
                                  uint64_t snapshot_id);

/* STM_ENOENT if not PRESENT; STM_EINVAL if it holds no long hold. */
STM_MUST_USE
stm_status stm_snapshot_long_release(stm_snapshot_index *idx,
                                     uint64_t snapshot_id);

/*
 * For a rollback, which deletes `ids` after steps that may fail: checks that
 * none is held (STM_EBUSY, as is one already claimed) and marks them all,
 * in one step, so that a hold of either kind refuses STM_EBUSY on one until
 * it is deleted or stm_snapshot_unclaim. A long hold is taken with no fs lock, so
 * without the mark one could land between the check and the delete.
 * STM_ENOENT if one is not PRESENT. All or none are marked. RAM only.
 */
STM_MUST_USE
stm_status stm_snapshot_claim(stm_snapshot_index *idx,
                              const uint64_t *ids, size_t n);

/* Drops the mark from each of `ids` still PRESENT. */
void stm_snapshot_unclaim(stm_snapshot_index *idx,
                          const uint64_t *ids, size_t n);

/*
 * TLY-A5: set / clear STM_SNAP_FLAG_ROLLBACK_COMPROMISED on a
 * PRESENT snapshot. STM_ENOENT if the snap is unknown / ABSENT.
 *
 * Idempotent: marking an already-marked snap (or unmarking an
 * unmarked one) returns STM_OK and touches nothing: the record is
 * written again ONLY when the bit actually changes. Models
 * snapshot.tla::MarkCompromised / UnmarkCompromised.
 *
 * The flag is persisted at the next stm_snapshot_index_flush (the
 * bit lives in the existing on-disk `flags` field); these calls
 * mutate only in-RAM state, exactly like stm_snapshot_hold.
 */
STM_MUST_USE
stm_status stm_snapshot_mark_compromised(stm_snapshot_index *idx,
                                           uint64_t snapshot_id);

STM_MUST_USE
stm_status stm_snapshot_unmark_compromised(stm_snapshot_index *idx,
                                             uint64_t snapshot_id);

/*
 * Look up snapshot by id. *out filled on success. STM_ENOENT if
 * not PRESENT.
 */
STM_MUST_USE
stm_status stm_snapshot_lookup(const stm_snapshot_index *idx,
                                 uint64_t snapshot_id,
                                 stm_snapshot_entry *out);

/*
 * Count PRESENT snapshots across all datasets.
 */
STM_MUST_USE
stm_status stm_snapshot_count(const stm_snapshot_index *idx,
                                size_t *out_count);

/* For the admission (stm_tree_image_measure). `views` (NULL: not asked) gets the
 * snapshots there are, with the deleted ones that still owe entries: the records
 * are one more once there has been an entry, the root of their tree. */
STM_MUST_USE
stm_status stm_snapshot_index_measure(stm_snapshot_index *idx,
                                      stm_tree_image_size *out, uint64_t *views);

/* The same for the tree of what only snapshots name: what the next commit writes
 * of it already, and the leaf bytes one more entry takes at most. */
STM_MUST_USE
stm_status stm_snapshot_index_lists_debt(stm_snapshot_index *idx,
                                         stm_btree_engine_debt *out);
uint64_t stm_snapshot_list_entry_bytes(void);

/*
 * Count PRESENT snapshots for a specific dataset.
 */
STM_MUST_USE
stm_status stm_snapshot_dataset_count(const stm_snapshot_index *idx,
                                         uint64_t dataset_id,
                                         size_t *out_count);

/*
 * Most-recent PRESENT snapshot id for a dataset. Returns
 * STM_SNAP_NO_PREV via *out if the dataset has no PRESENT snaps.
 */
STM_MUST_USE
stm_status stm_snapshot_most_recent(const stm_snapshot_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t *out_id);

/*
 * Iterate every PRESENT snapshot in id-ascending order. Returns
 * false from the callback to terminate early. Callback runs under
 * the index's mutex; MUST NOT call back into stm_snapshot_*
 * (deadlock — ERRORCHECK mutex returns EDEADLK on reentry).
 */
typedef bool (*stm_snapshot_iter_cb)(const stm_snapshot_entry *entry,
                                        void *ctx);

STM_MUST_USE
stm_status stm_snapshot_iter(const stm_snapshot_index *idx,
                               stm_snapshot_iter_cb cb, void *ctx);

/*
 * 9.7-impl-4d (newer-snapshot cascade): collect snapshot_ids of every
 * PRESENT snapshot of `dataset_id` whose id is STRICTLY GREATER than
 * `target_snapshot_id`. The returned ids are sorted ASCENDING (so
 * iterating from index 0 visits the oldest-newer snap first).
 *
 * On success: *out_snap_ids is a malloc'd buffer (or NULL when count
 * is 0); *out_count is the buffer length; caller MUST free
 * *out_snap_ids when done. Empty result (no newer snaps) returns
 * STM_OK with *out_snap_ids == NULL and *out_count == 0.
 *
 * Refused with:
 *   - STM_EINVAL: NULL idx / out / dataset_id == 0 / target_snapshot_id == 0.
 *   - STM_ENOMEM: malloc failure (caller buffers unchanged).
 *
 * Used by the rollback flow to enumerate snapshots that must be
 * deleted (ZFS-style rollback semantics — newer snaps are destroyed
 * by the rollback). The target snapshot itself is excluded; only
 * STRICTLY-newer (greater snapshot_id) PRESENT snaps are returned.
 * dead_tree.tla::Rollback's `newer_snaps == { s2 ∈ SnapIds : s2 > s ∧
 * SnapPresent(s2) }` definition matches verbatim.
 *
 * The snapshot_id ascending order is convenient for the rollback's
 * dead-list aggregation (the ordering doesn't matter for correctness;
 * all newer snaps must be deleted before the commit either way).
 */
STM_MUST_USE
stm_status stm_snapshot_collect_newer(const stm_snapshot_index *idx,
                                         uint64_t dataset_id,
                                         uint64_t target_snapshot_id,
                                         uint64_t **out_snap_ids,
                                         size_t *out_count);

/* ========================================================================= */
/* Persistence (P6-persist).                                                  */
/* ========================================================================= */

/*
 * One encrypted tree under `ub_snap_root`, the image of what the index holds in
 * memory (tree_image.h). Keys are be64 snapshot_id (always ≥ 1). A pool that
 * never had a snapshot has an empty tree.
 *
 * Under key 0 is the root of the tree of what only snapshots name (its keys are
 * told in src/snapshot/dead_tree.h): paddr le64, gen le64, checksum[32]. So the
 * checksum over this tree covers that one.
 *
 * Per-snapshot value layout (variable length):
 *
 *   off       size   field
 *    0         8    dataset_id (le64)
 *    8         8    tree_root_paddr (le64)
 *   16         8    created_txg (le64)
 *   24         8    extent_txg (le64)  — sync.current_gen at Create (P7-8)
 *   32         8    prev_snap_id (le64) — STM_SNAP_NO_PREV (0) for chain head
 *   40         4    hold_count (le32) — persists across mount, like ZFS holds
 *   44         4    flags (le32)
 *   48         2    name_len (le16) — 1..STM_SNAP_NAME_MAX
 *   50         1    0 for a snapshot. Else it is deleted and still owes something,
 *                   from this kind on: 1 nodes, 2 blocks, 3 cold references
 *   51         1    pad (zero)
 *   52         8    root_gen (le64) — engine root birth-gen (9.7-impl-3 v32)
 *   60        32    root_csum[32] — BLAKE3-256 of root node ciphertext (v32)
 *   92         8    of that kind, from this death on (le64); 0 for a snapshot
 *  100         L    name (UTF-8, no NUL)  L = name_len
 *
 * The (tree_root_paddr@8, root_gen@52, root_csum@60) triple is the
 * snapshot's captured per-dataset btree_engine root (9.7-impl-3 v32).
 *
 * Each STM_UB_VERSION
 * bump that touches this layout is a hard format break enforced by
 * the uberblock version check (uberblock.c returns STM_EBADVERSION
 * on mismatch); the snapshot decoder is never reached on a pool of
 * a different version. The length check in
 * sp_decode_value is defense-in-depth at the snapshot layer —
 * pure-snapshot-record forgery is not in the threat model since
 * records are AEAD-validated under metadata_key, but the length
 * check rejects gross encoding drift cheaply.
 */

STM_MUST_USE
stm_status stm_snapshot_index_set_storage(stm_snapshot_index *idx,
                                             stm_bdev *bdev_0,
                                             stm_bootstrap *boot_0);

STM_MUST_USE
stm_status stm_snapshot_index_set_crypt_ctx(stm_snapshot_index *idx,
                                            const stm_btree_crypt_ctx *cx);

/*
 * Fill the index from the tree at `root`, in place of everything it held. Where
 * it fails the index keeps what it held, and nothing of it counts as written.
 *
 * STM_ECORRUPT for a node with another checksum, a record that is malformed or
 * chains and lists that do not fit together; STM_EBADTAG for a node that does
 * not decrypt; STM_EINVAL without storage or crypt context, or with no root.
 */
STM_MUST_USE
stm_status stm_snapshot_index_load(stm_snapshot_index *idx,
                                      const stm_tree_image_root *root);

/* The index's part of a commit, in the steps tree_image.h has them, after the
 * datasets' engines have offered the nodes they let go of
 * (stm_btree_engine_commit_offer): the tree of what only snapshots name goes
 * with the flush.
 *
 * An abort or a keep takes that tree back to its durable root if the flush had
 * written it, or if nodes were listed, whose engine goes back too. Blocks may have
 * been given back since the last commit that it names again then, so the session is
 * over: stm_snapshot_index_lists_lost, once true, stays so. */
STM_MUST_USE
stm_status stm_snapshot_index_flush(stm_snapshot_index *idx, uint64_t gen,
                                       stm_tree_image_root *out);
/* `took`: the device the lists are on has this commit's uberblock. One of several may
 * have missed what a quorum of them acknowledged. */
STM_MUST_USE
stm_status stm_snapshot_index_finalize(stm_snapshot_index *idx, bool took);
void stm_snapshot_index_abort(stm_snapshot_index *idx);
void stm_snapshot_index_keep(stm_snapshot_index *idx, bool durable);
bool stm_snapshot_index_lists_lost(const stm_snapshot_index *idx);

/* #791 mount reconcile: report every live bootstrap node the snapshot subsystem
 * occupies via `fn` -- both trees of the index, every snapshot's captured content
 * engine root (the pinned older dataset root), and every node with an entry. With
 * any status but OK something was not read, and nothing may be swept: STM_ECORRUPT
 * where a node of the entries' tree is damaged, or an entry cannot be, so that nobody
 * knows which node it meant. What of the two there is is met in one call. See the
 * reconcile API in stratum/bootstrap.h. */
STM_MUST_USE
stm_status stm_snapshot_index_reconcile_mark(stm_snapshot_index *idx,
                                                stm_reconcile_mark_fn fn,
                                                void *ctx);

/* Read both trees back from the device; STM_OK before the first commit. */
STM_MUST_USE
stm_status stm_snapshot_index_verify(const stm_snapshot_index *idx);

/* Whether the durable tree is the image of what the index holds, for tests:
 * stm_tree_image_check. */
STM_MUST_USE
stm_status stm_snapshot_index_check(stm_snapshot_index *idx, bool *out_same);

STM_MUST_USE
stm_status stm_snapshot_index_get_next_id(const stm_snapshot_index *idx,
                                             uint64_t *out_next_id);

STM_MUST_USE
stm_status stm_snapshot_index_set_next_id(stm_snapshot_index *idx,
                                             uint64_t next_id);

/* ========================================================================= */
/* Clone-dependency hook (P6-clone).                                          */
/* ========================================================================= */

/*
 * Callback invoked by stm_snapshot_delete to enforce
 * clone.tla::SnapWithClonesUndeletable: a snapshot with at least one
 * present clone CANNOT be deleted. Returns true iff `snapshot_id` has
 * one or more present clones in some external state (typically a
 * stm_dataset_index in the same pool). When set, snapshot_delete
 * refuses with STM_EBUSY if cb returns true.
 *
 * cb is invoked with the index's lock released: it takes the dataset
 * index's, and a commit goes from that one to this. The caller of delete
 * keeps clones from being made meanwhile (fs->global).
 *
 * If no cb is registered (default), snap_delete uses today's hold-
 * count-only semantics.
 */
typedef bool (*stm_snapshot_clone_check_cb)(uint64_t snapshot_id, void *ctx);

void stm_snapshot_index_set_clone_check_cb(stm_snapshot_index *idx,
                                              stm_snapshot_clone_check_cb cb,
                                              void *ctx);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_SNAPSHOT_H */
