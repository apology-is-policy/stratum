# 13 — Snapshot index

## Purpose

Per-pool snapshot registry. Each entry is an immutable reference
to a dataset's tree-root paddr captured at create time, with
back-pointers along a per-dataset chain via `prev_snap_id`. The
snapshot index lives under `ub_snap_root`. ARCHITECTURE §8.5.

The snapshot module is the bridge between:

- **Sync** (constructs the index at sync_create / sync_open;
  hydrates from `ub_snap_root`; persists every commit), and
- **Dataset** (clones reference snapshots; `stm_snapshot_delete`
  consults the dataset module via a callback hook to enforce
  `clone.tla::SnapWithClonesUndeletable`).

In-RAM storage is a linear array of `snapshot_slot` (slots are
append-only; Delete marks ABSENT). On-disk: one encrypted tree under
`ub_snap_root`, the image of those slots (`33-tree-image.md`), keyed
by be64 snapshot_id.

## Public API

### Lifecycle

```c
stm_status stm_snapshot_index_create (uint64_t current_txg, stm_snapshot_index **out);
void       stm_snapshot_index_close  (stm_snapshot_index *idx);
stm_status stm_snapshot_index_advance_txg (idx, new_txg);
stm_status stm_snapshot_index_current_txg (idx, *out_txg);
```

`_create` returns an empty index with `next_id = 1`, `current_txg`
seeded from caller. The first commit writes a tree even if no snapshots
have been created (of one empty leaf, so `ub_snap_root` becomes non-zero).

### Mutation

```c
stm_status stm_snapshot_create   (idx, dataset_id, name,
                                  tree_root_paddr, root_gen, root_csum,
                                  extent_txg, *out_id);
stm_status stm_snapshot_delete   (idx, snapshot_id);
stm_status stm_snapshot_hold     (idx, snapshot_id);
stm_status stm_snapshot_release  (idx, snapshot_id);
stm_status stm_snapshot_mark_compromised   (idx, snapshot_id);   /* TLY-A5 */
stm_status stm_snapshot_unmark_compromised (idx, snapshot_id);   /* TLY-A5 */
```

All run under an internal `PTHREAD_MUTEX_ERRORCHECK` mutex. Same
`must_lock` / `must_unlock` discipline as the dataset module.

`Create` auto-bumps `current_txg`, so each snapshot's
`created_txg` equals (post-bump) `current_txg`. `prev_snap_id` is
auto-stamped to the most-recent PRESENT snapshot of the same
`dataset_id` (or `STM_SNAP_NO_PREV = 0` if first).

`Create` also captures the dataset's per-dataset `btree_engine`
root as the `(tree_root_paddr, root_gen, root_csum)` triple
(9.7-impl-3). The fs-level wrapper `stm_fs_create_snapshot` reads
the triple from the dataset entry's `(di_tree_root, di_root_gen,
di_root_csum)` *after* a `stm_sync_commit`, so the captured root
is durable and reflects every write up to the snapshot point
(a failed commit wedges the fs — R154 Q2). The snapshot module
stores the triple opaquely — it is never interpreted here;
`stm_btree_engine_open` validates it at the consuming chunks
(9.7-impl-4 rollback / 9.7-impl-5 readable `.snaps`). `root_csum`
may be passed NULL (⇒ all-zero); an all-zero triple is the "empty
dataset" snapshot.

`extent_txg` (P7-8) is a caller-supplied value that the impl
captures verbatim into the entry. Production callers (sync-aware)
pass `stm_sync_current_gen(s)`; this is the value the next extent
write will stamp into `extent.gen`, so a view holds what is strictly
below it and a gen equal to it is after the capture. Send/recv's
incremental gen filter then sits in the same counter space as
`extent.gen`. Test/
bench callers without a sync handle may pass `0` — that disables
snap-bounded send for those snaps but leaves all other lifecycle
behavior unchanged. See `snapshot.tla::ExtentTxgBoundedBySync`
and `ChainExtentTxgOrdered` for the spec-level invariants.

`Delete` refuses with `STM_EBUSY` if `hold_count > 0`, if
`long_holds > 0`, or if a registered clone-check cb returns true (`clone.tla::SnapWith-
ClonesUndeletable`). Otherwise it marks the record and answers: what only this
snapshot named goes back in later steps (Dead lists, below).

`Hold` / `Release` increment / decrement `hold_count`. Holds
persist across mount (matches ZFS semantics). Release of a
zero-count slot is `STM_EINVAL`.

`stm_snapshot_long_hold` / `_long_release` count `long_holds`, a hold
kept in RAM only: no part of the record, never written, zero after
every load, so a crash drops it with its taker. It refuses `Delete` as
`hold_count` does. A snapshot send takes one for its walk of the
snapshot's tree, which holds no index lock (OpenZFS's
`dsl_dataset_long_hold`). A zero root is an empty dataset's capture, to
every reader: a send of it has no records. Every send names a snapshot;
there is no live send.

`stm_snapshot_claim` marks a set of snapshots for a rollback that will
delete them, all or none, refusing `STM_EBUSY` if any is held (either
kind) or already claimed; while marked, both `Hold` and the long hold
answer `STM_EBUSY`. `stm_snapshot_unclaim` drops the mark; the delete
clears it. RAM only.

### Rollback-compromise marker (TLY-A5)

`stm_snapshot_mark_compromised` / `_unmark_compromised` set / clear
bit 0 of the entry's existing `flags` field
(`STM_SNAP_FLAG_ROLLBACK_COMPROMISED`) — **no on-disk format
change**. A marked snapshot is one taken while the dataset's wrap
keys were live and those keys are now suspect; rolling back to it
would resurrect a compromised key chain (the "F13 hazard",
CORVUS-DESIGN §4.5). Both calls are idempotent — marking an
already-marked snap is `STM_OK` and touches nothing (the record is
written again only on a real change). The bit becomes durable at the
next commit; the `/ctl/` admin verbs that drive these
(`mark-snapshot-compromised` / `unmark-snapshot-compromised`)
commit synchronously so it is durable on verb return.

The fs-level surface is `stm_fs_{mark,unmark}_snapshot_compromised`
(fs.h) — thin `fs->global` EX wrappers — and
`stm_fs_rollback_snapshot(fs, snapshot_id, force)`:

- **Consultation gate** (`snapshot.tla::RollbackBlockedIffCompromised`):
  if the target carries `STM_SNAP_FLAG_ROLLBACK_COMPROMISED` AND
  `force` is false, the call refuses with `STM_ECOMPROMISED` (-217)
  *before* the mechanism. The lookup + the flag check run under one
  `fs->global` EX hold, so a racing unmark is never torn.
- **Mechanism (9.7-impl-4)** — validate-then-swap. After the gate:
  (1) claim every newer snapshot of the dataset, which goes with the
  rollback, and refuse `STM_EBUSY` if one is held or cloned (below);
  (2) **validate** the
  snapshot's captured `(di_tree_root, di_root_gen, di_root_csum)`
  triple via `stm_dataset_index_verify_engine_at` — a throwaway engine
  opened at the triple + `stm_btree_engine_verify`; a bad triple
  refuses `STM_ECORRUPT` (a true no-op, fs not wedged), an all-zero
  "empty dataset" triple verifies trivially; read the view's data
  blocks, whose counts the rollback sets, and its cold records, whose
  names it leaves their chunks, refusing if the walk fails or
  a view names a free block; (3) drain every dirty
  buffer (`fs_flush_all_locked`) — the FIRST destructive step, so
  every refusal above is a true no-op (R160 P1-1: validating *after*
  the drain would silently destroy the caller's un-committed writes);
  (4) `stm_sync_commit`, and read the old tree's triple after it: the
  walks below read that tree as what is still held, so it has to be the
  tree after every drop, and read from the last committed root a record
  dropped since is still there. What was written is durable from here,
  as if the caller had committed, and a refusal below leaves only
  that: the first is the question whether the snapshot's tree may be
  live in place of the dataset's own (`stm_sync_may_go_live`,
  14-extent.md), asked here because a drop in the drain may have freed
  what the view names, or put it on a list. With unwritten changes on a pool out of node space
  this commit can fail and wedge, where nothing wrote them before: a
  remount drops them and the rollback can be asked for again; (5) swap
  the dataset
  entry's triple to the snapshot's captured triple via
  `stm_dataset_index_set_engine_root` (which drops the live in-RAM
  engine, so the M-cascade skips the closed slot and the stamped triple
  persists); (6) `stm_snapshot_rollback_lists`: every entry that died since
  the capture goes, and what it names lives again or is freed; (7)
  `stm_sync_commit`. Either commit failing wedges (R154 Q2).
  The commit's gen advance is the AEAD-nonce bump: every
  post-rollback write lands at a strictly-higher gen, so reused
  snapshot paddrs never collide on `(paddr, write_gen)`. v2's rollback
  does **not** roll back the allocator, so there is no allocator swap
  to "bump before" (the v1 R9-1 doctrine is subsumed by the commit).
- **Metadata-node reclamation (9.7-impl-4b)** — after the swap, the
  view's counts and the newer snapshots' detach, the rollback reclaims the
  post-snapshot
  metadata-node divergence: `fs_rollback_diverged_nodes` walks
  the pre-rollback live tree and the snapshot tree
  (`stm_dataset_index_collect_engine_paddrs_at` →
  `stm_btree_engine_walk_paddrs`) and set-differences the node + spill
  paddr sets, read-only, after the first commit and before the
  admission, which credits what freeing the set gives the next epoch
  (31-durability-commit.md 31.2.3); after the swap
  `fs_rollback_free_diverged_nodes` bootstrap-frees `old \ snap` — the
  node half of `dead_tree.tla::Rollback`'s `since`. The COW-shared nodes (`old ∩ snap`) ARE the snapshot's tree
  post-swap and are never freed; if either walk fails the set is empty
  and nothing is freed or credited (best-effort — an unreclaimed block
  leaks, a space cost, never a corruption: it stays allocated so the
  allocator never reissues it and the AEAD `(paddr, write_gen)` nonce
  stays unique). A free that fails leaks its node the same way; one the
  admission counted comes out of its credit, and only when the epoch no
  longer fits without it does the rollback stop wedged before its second
  commit.
- **Data-extent reclamation (9.7-impl-4c)** — the data-tier sibling of
  the above, run in the same pre-commit window:
  `fs_rollback_reclaim_diverged_extents` walks the EXTENT keyspace of
  the old tree, and step (2) has walked the view's
  (`stm_extent_index_collect_engine_data_paddrs_at` →
  `stm_dataset_index_scan_engine_range_at` → `stm_btree_engine_scan_range`,
  decoding each value to its HOT replica paddrs), set-differences the
  data-paddr sets, and takes every count off `old \ snap` -- the data-tier
  projection of the same live-divergence term. A paddr a HOT extent
  reflink-shares across the snapshot boundary lands in the snapshot set
  and is excluded. So is one written before the capture: a sound view has
  every such paddr that the old tree has, and where this one has not, an
  older snapshot may. Same best-effort + walk-must-complete posture as the
  node reclaim.
- **The view's counts** -- after the swap a block's only holders are the
  view's records (a clone's hold no count, and a clone has no snapshot of
  its own), so a block the view names gets a count of how many name it,
  whatever the old tree and the lists held. A reflink pair both dropped
  before the rollback would otherwise come back on one count, and the
  first sibling's next drop would free the block under the second. This
  is not best-effort: the view's data blocks are read before the drain, a
  failure there refuses, and a count that cannot be set wedges.
- **Cold-extent reclamation (9.7-impl-4c-ii)** — the CAS-tier sibling,
  run in the same pre-commit window: `fs_rollback_reclaim_diverged_cold`
  walks the EXTENT keyspace of the old tree, as step (2) has the view's
  (`stm_extent_index_collect_engine_cold_records_at`), and
  derefs each old-tree COLD record with no partner in the
  snapshot tree, as multisets of record identity: `(content_hash, gen,
  link_gen)`, and never the key, since COLLAPSE and INSERT move a record
  and keep its reference. A **per-record merge, not a per-hash count
  subtraction** — content-defined dedup lets distinct records share a
  hash, so a count subtraction would cancel a diverged record against
  an unrelated snapshot record and leak its refcount. `link_gen` (the
  gen at which a record entered the live extent index) separates the
  eras: every record of a view is below the capture. Two records of one
  identity may pair either way, since each holds a reference of its own.
  The derefs feed the rollback commit's CAS auto-GC sweep. Same
  best-effort + walk-must-complete posture; this reclaim NEVER
  over-derefs (a shared record always has its partner). Where a chunk's
  count was short before, one name for each record of the view stays
  (`fs_deref_beside`): neither this, nor the entries below, nor a step that
  a commit for room takes on the way goes below that.
- **What the live tree had let go of** (`stm_snapshot_rollback_lists`) --
  every entry of the dataset that died since the capture, whichever snapshot
  held it: the target, a newer one, or a deleted one still on its way. One
  born before the capture is in the view and lives again; the entry goes and
  nothing is freed. One born since is in no view that is left, and is freed or
  dereffed, but for a block that the view names after all, which stays
  (14-extent.md, "What goes live is asked first"). The entry says which it is, so
  no tree is read for it, and no hash
  is matched by count (`cold_rollback.tla`). `stm_snapshot_rollback_measure`
  has read all of them after the first commit, and the admission has asked for
  their room. An entry in a damaged node counts with its node as one, and goes out of
  the tree in the second pass (Damage, below); one that cannot be read for another
  reason refuses the rollback there. From the
  swap on nothing may fail, or a later delete would free a live block, so a
  failure in the second pass wedges.
- **Newer snapshots** are destroyed by the rollback (ZFS semantics).
  `stm_snapshot_collect_newer` gives their ids, ascending. Every one is looked
  up before the drain and claimed (`stm_snapshot_claim`); one that is held
  (`hold_count` or `long_holds`) refuses the rollback `STM_EBUSY`, with nothing
  done. Every exit before they are deleted unclaims them.
  `stm_snapshot_forget_past_rollback` deletes one that owes nothing: its entries
  go with the pass above. A deleted snapshot newer than the target that was still
  giving back owes nothing any more either.
- **The order**: view's blocks and cold records -> drain -> commit -> may it go live ->
  measure -> node walk ->
  admission (refused: a pressure commit, the walk again, admission again) ->
  floors -> swap -> view's counts -> newer snapshots leave the index -> node
  frees -> the credit held to what they gave (misfit: wedge) -> data -> cold ->
  entries -> commit. The first commit gives a slice of what deleted snapshots owe,
  as any commit does; the second does not, for the admission reckoned without it.
  Every freed paddr and dereffed record rides the second commit, deferred by the
  strict `free_gen < committed_gen` rule, so an AEAD nonce (paddr, write_gen) is
  never used twice.

### Dead lists

What the live tree of a dataset lets go of while a snapshot names it is kept as an
entry: a block, a node of the dataset's tree, or a cold record's reference to a chunk;
the generation it was **born** in; and the one it **died** in. A snapshot captured at T
names it for ever exactly when `born < T <= died`. So the entry says by itself who may
hold it, and it stays where it is from the drop to the day nothing names it
(`dead_tree.tla`). All entries of the pool are in one engine tree
(`src/snapshot/dead_tree.h`), of any length, whose root is in the snapshots' tree. A
pool that never had an entry has no such tree; from the first one on it stays, one empty
leaf when nothing is in it.

```c
stm_status stm_snapshot_index_overwrite_block           (idx, dataset_id, paddr,
                                                         born, died, *out_should_free);
stm_status stm_snapshot_index_overwrite_bootstrap_block (idx, dataset_id, paddr,
                                                         born, died, *out_should_free);
stm_status stm_snapshot_index_overwrite_cold_block      (idx, dataset_id, hash[32],
                                                         taken, died, *out_should_deref);
stm_status stm_snapshot_collect                         (idx, most, *ops, ctx, *out_freed);
bool       stm_snapshot_index_owes                      (idx);
stm_status stm_snapshot_rollback_measure                (idx, snapshot_id, *out_entries);
stm_status stm_snapshot_rollback_lists                  (idx, snapshot_id, *ops, ctx);
stm_status stm_snapshot_forget_past_rollback            (idx, snapshot_id);
void       stm_snapshot_index_note_retained             (idx, node);
void       stm_snapshot_index_lists_stats               (idx, *out);
stm_status stm_snapshot_index_lists_debt                (idx, *out);
```

**A drop.** With no PRESENT snapshot of the dataset in `(born, died]` nothing names what
was dropped: `*out_should_free` is true and the caller frees it now. Otherwise it gets an
entry. `born` 0 stands for older than every snapshot. For a cold record `born` is when it
took its reference, the later of its gen and its link_gen; several with one hash and the
same gens are one entry that counts them, since each owns a reference.

An entry can fail to be made: no memory, or no room in the tree. Then a snapshot may name
the block, so it stays allocated, and the caller counts it (`_note_retained`). The drop
itself does not fail for it: a buffered write has answered long before its drain. A node
kept so comes back at the first mount after its last snapshot went; the space of a block
does not, and /ctl shows the count.

**A delete** marks the record and is done, whatever the snapshot held. What no other one
names goes back later, in steps. With P and N the PRESENT neighbours of a deleted snapshot,
that is what died in `[its own capture, N's)` and was born at or after P's; the key order
is death, then birth, so of one death it is one run. `stm_snapshot_collect` takes a step:
at most `most` entries, out of at most `1 + most / STM_SNAP_COLLECT_PLACE` places of the
tree, through the three calls of `stm_snapshot_reclaim_ops` (`stm_alloc_free`,
`stm_bootstrap_free`, `stm_cas_deref`). How far it came is in the snapshot's record, for
the next step and the next mount. P may go while the step stands in the middle: that
delete has a mark of its own and finds what this one passed over. When the last kind is
through, the record owes nothing and stays as any deleted one does.

An entry and the block it names go in one commit: the snapshots' tree, the entries' tree
and the bitmaps are all under the uberblock. A crash finds both or neither.

**Who takes the steps** is the file system (`31-durability-commit.md`): every commit takes
one while something is owed, `stm_fs_delete_snapshot` takes the first within the call, and
an operation that finds no room takes more before it is refused.

**Damage.** A node of the entries' tree that does not read twice in a row, for its bytes or for
its sector (`STM_ECORRUPT`, `STM_EBADTAG`, `STM_EIO`), counts as damaged, and nobody comes to it
from then on (24-btree-engine.md, "A tree with a node that does not read"). A device that reads
no label either is away, and nothing is damaged for that. The index owes such a node from the
moment anybody met it (`stm_snapshot_index_owes`, true then without a deleted snapshot). A
damaged node goes out of the tree with what it holds: the entries are lost, and with them only
the space of what they name, for an entry that is gone frees nothing. That holds for a rollback
too, where an entry that stayed would free a block of the view one day. The cut is durable with
the commit, and from then on the tree reads whole.

A cut is for good, and a label is no proof: where a cache below the device answers for it (a
guest's disk with `cache=writeback`, a file on macOS), a device that is away for a moment looks
like damage, to every node a walk comes to. So a step never takes out what no commit has come
after. A device takes a commit only if it is there, and one that comes after such a find does
write, also with nothing to write (`stm_snapshot_index_wants_commit`). In a pool of several
devices a quorum acknowledges a commit, and the lists lie on one: a commit whose uberblock that
one did not take proves nothing, and the find waits for the next (`took`,
`stm_snapshot_index_finalize`). The first step after it reads each such node once more, and it
goes only if it does not read then either (`stm_dead_tree_mend`; each costs the step what a
place does). One that reads is in the tree as before (`stm_snapshot_lists_stats.again`), and as
nobody had counted what is under it, no step gives anything back before the next commit, takes
out a node under it, or looks at one more (`stm_dead_tree.grown`; a drop that came to one does
the same). A step that comes to a damaged node ends with `STM_ECORRUPT`, after a look
at what lies behind the node (4,096 entries), so that the next one has the others there too. A
device that comes and goes could keep that up for ever. So steps whose looks all found nodes
that read again count as steps that went on only until the last noted node read: with nothing
given back and no snapshot deleted since, each such one after it failed (`STM_EAGAIN`), and an
op that waits for room is told. A drop on its way to a damaged node and a rollback cannot wait,
and take it out where they stand, after the same third reading: an outage that a cache hides and that ends
between that reading and the commit can cost them the entries of that node.

A mount marks what the tree names before it sweeps. Where a node is damaged it sweeps nothing
(and refuses a pool whose bitmap has to be made anew), but its walk has then found every
damaged node, and every entry that cannot be (below); the second commit takes the nodes out, and
the mount after that sweeps.

An entry that no drop can have written, in a node that reads, goes alone. A step and a rollback
strike it out where they meet it, and a drop under its key puts its own in the place. A reading
that changes nothing (a mount's, for the nodes; a rollback's count) passes over it and keeps its
key, up to 64 of them; the index owes them like a damaged node, and the next step strikes them
out first, without waiting for a commit: their node read, with its own checksum. One that went
with its leaf meanwhile is no failure of that step. A mount that met one sweeps nothing: what the
entry stood for is not known. An entry whose key does not lead to it (a key in the wrong leaf)
cannot be struck out: the step that comes to it fails and is counted, a rollback that meets it
wedges the pool. /ctl counts nodes and entries that went (`lists-unread`).

Any other error (`STM_ENOMEM`, `STM_EAGAIN`, an outage) says nothing of the node: what came to it fails,
the delete goes on from there at a later commit, and a rollback is refused. A step that gave
nothing back for one is counted (`lists-steps-failed`). No commit fails for any of this: a merge
does without a neighbour it cannot read, and the debt leaves a damaged node out.

What a drop costs a commit in nodes is known before: `stm_snapshot_index_lists_debt` and
`stm_snapshot_list_entry_bytes` serve the admission.

Production callers of a cold drop go through `sync_drop_cold_locked`. A clone's drop derefs
a reference the clone took and leaves the rest to the origin's lineage.

- `stm_sync_write_extent_locked`: per-hash, after `stm_extent_overwrite`.
- `stm_sync_truncate`: past-extent and crossing-extent, the same.
- `promote_one_extent_locked`: the record the swap to hot dropped.

The undo paths of reflink and migrate call `stm_cas_deref` themselves: the failing
operation has just inserted those records, and no snapshot has them.

### Read-only

```c
stm_status stm_snapshot_lookup            (idx, snapshot_id, *out_entry);
stm_status stm_snapshot_count             (idx, *out_count);
stm_status stm_snapshot_dataset_count     (idx, dataset_id, *out_count);
stm_status stm_snapshot_most_recent       (idx, dataset_id, *out_id);
stm_status stm_snapshot_iter              (idx, cb, ctx);

/* 9.7-impl-4d: enumerate PRESENT snap_ids of `dataset_id` strictly
 * greater than `target_snapshot_id`. Returned ids are sorted
 * ASCENDING; caller frees `*out_snap_ids`. Empty result returns
 * STM_OK with NULL/0. */
stm_status stm_snapshot_collect_newer     (idx, dataset_id,
                                           target_snapshot_id,
                                           **out_snap_ids, *out_count);
```

### Persistence (P6-persist)

```c
stm_status stm_snapshot_index_set_storage    (idx, bdev_0, boot_0);
stm_status stm_snapshot_index_set_crypt_ctx  (idx, cx);   // key, cipher, uuids
stm_status stm_snapshot_index_load           (idx, *root);
stm_status stm_snapshot_index_flush          (idx, target_gen, *out_root);
stm_status stm_snapshot_index_finalize       (idx);
void       stm_snapshot_index_abort          (idx);
void       stm_snapshot_index_keep           (idx);
stm_status stm_snapshot_index_verify         (idx);
stm_status stm_snapshot_index_get_next_id    (idx, *out_next_id);
stm_status stm_snapshot_index_set_next_id    (idx, next_id);
```

Every iteration promises id order, and `.snapshots` lists from a cursor, the
smallest id not shown. A load fills the slots as the tree yields them, which is
that order since the keys are big-endian (v38); with little-endian keys, 256 came
before 1 and a mount past 255 snapshots once left the older ones out (OPEN-BUGS
(er); `fs_snaps_parent_readdir_lists_every_snapshot_after_a_mount`).

Whatever changes a record touches its key, and a flush writes the touched ones.
Most changes touch the record they name. A delete also re-points the link of the
next newer snapshot of the dataset. The entries' tree has its root under key 0 of
this one, so the checksum over the snapshots covers what only they name. A flush of
the datasets' engines drops nodes and so makes entries while the commit is open: the
index is flushed after them, in the same commit.

Same shape + semantics as the dataset module's persistence API.
`load` runs the structural validator (`sp_validate_shadow`;
R31 P2-2): rejects zero ids, forward-pointing prev_snap_id,
prev_snap_id pointing at a wrong-dataset slot, sibling-name
collisions within a dataset, and **chain inversion** —
`extent_txg < prev's extent_txg` along the `prev_snap_id` chain
within a dataset (P7-8 added the field; `snapshot.tla::
ChainExtentTxgOrdered` is the corresponding invariant). The
chain-inversion path has a per-process producer-side check at
`stm_snapshot_create` (R40 P2-1) and the on-disk validator path
exercised by `fs_snap_chain_inversion_on_disk_refused_at_mount`
in test_fs (P7-14, closes R40 P3-3); see
`<stratum/snapshot_testing.h>` for the gated `_for_test` seam.

### Clone-dependency hook (P6-clone)

```c
typedef bool (*stm_snapshot_clone_check_cb)(uint64_t snapshot_id, void *ctx);

void stm_snapshot_index_set_clone_check_cb(idx, cb, ctx);
```

When a cb is registered, `stm_snapshot_delete` invokes
`cb(snapshot_id, ctx)` while holding `idx->lock`. If cb returns
true, delete refuses with `STM_EBUSY`. Without a cb (default),
delete uses today's hold-count-only semantics.

Lock-order contract: cb runs with `idx->lock` held (snap_idx
outer). cb MAY take other locks (e.g., dataset_idx) but MUST NOT
re-enter `stm_snapshot_*` (deadlock — ERRORCHECK aborts).

Sync.c registers a default cb at sync_create + sync_open that
queries `stm_dataset_clones_count_for_snap` to enforce
`clone.tla::SnapWithClonesUndeletable` through-stack. The cb is
explicitly un-registered in `stm_sync_close` BEFORE the dataset
index is freed (R32 P2-1 defensive hygiene).

The fs-layer wrappers that drive the cb live in `12-dataset.md`'s
"fs-level clone wrappers (9.7-impl-6e)" section:
`stm_fs_create_clone` takes the snap-hold + stamps the snap's
captured triple into the clone; `stm_fs_delete_snapshot` is the
sync.c-cb's gate (refuses STM_EBUSY when clones exist);
`stm_fs_rollback_snapshot`'s cascade pre-validate (§9.1.6) also
refuses STM_EBUSY when a newer snap of the target dataset has any
clone. Snap-of-clone is refused STM_ENOTSUPPORTED at the
`stm_fs_create_snapshot` entry BEFORE any destructive step
(R160 P1-1). Integration tests for the full surface live in
`tests/test_fs_clone.c` (9.7-impl-6f) — eight cases covering
create / share-root reads / COW divergence / arg validation /
all three refusals / promote stub.

The sync.c-internal `sync_clone_check_cb` is fail-CLOSED on
count-lookup error (refuses delete by returning true). A
historical design note in the 9.7-impl-6 series suggested fs.c
might install this cb at mount, but as of 9.7-impl-6e the
sync.c wiring is authoritative; fs.c does NOT install a sibling
cb (would race + override sync.c's fail-CLOSED with a less-safe
posture).

## On-disk encoding (v14+)

### Key

8 bytes be64 snapshot_id (le64 before v38; always ≥ 1; `STM_SNAP_NO_PREV = 0` is the
sentinel for "first in chain", never a snapshot's key). Under key 0 is the root of the
entries' tree: `paddr le64 | gen le64 | checksum[32]`, all zero while there is none.

### Value (variable length)

```
off                 size   field
  0                    8   dataset_id        (le64; ≠ 0)
  8                    8   tree_root_paddr   (le64; engine root paddr — 0 = empty dataset)
 16                    8   created_txg       (le64; ≤ idx->current_txg)
 24                    8   extent_txg        (le64; ≤ sync.current_gen at Create — P7-8)
 32                    8   prev_snap_id      (le64; STM_SNAP_NO_PREV for chain head)
 40                    4   hold_count        (le32; persists across mount)
 44                    4   flags             (le32)
 48                    2   name_len          (le16; 1..STM_SNAP_NAME_MAX)
 50                    1   at_kind           (0: a snapshot. Else deleted and still owing, from
                                                this kind on: 1 nodes, 2 blocks, 3 cold) — v40
 51                    1   pad               (zero)
 52                    8   root_gen          (le64; engine root birth-gen — 9.7-impl-3 v32)
 60                   32   root_csum         (uint8_t[32]; BLAKE3 of root node ct — v32)
 92                    8   at_died           (le64; of that kind, from this death on; 0 for a
                                                snapshot) — v40
100                    L   name              (UTF-8, no NUL)
```

`100 + name_len` bytes; `SP_VAL_FIXED == 100`.

An entry, in the tree of its own:

```
key    kind u8 | dataset be64 | died be64 | born be64 | what
       what: the address be64 (kinds 1 and 2), or a chunk's hash[32] (kind 3)
value  nothing, or for kind 3 how many cold records with these gens (le64)
```

The kind comes first, so that a mount reads the nodes and passes the rest over.

The `(tree_root_paddr@8, root_gen@52, root_csum@60)` triple is the
snapshot's captured per-dataset `btree_engine` root — a verbatim
copy of the dataset entry's `(di_tree_root, di_root_gen,
di_root_csum)` at Create time (9.7-impl-3). The snapshot module
treats the triple as opaque metadata: it is faithfully stored and
round-tripped, never interpreted. The real validation (root-node
csum match) happens at `stm_btree_engine_open` in the consuming
chunks (9.7-impl-4 rollback / 9.7-impl-5 readable `.snaps`). An
all-zero triple is the "empty dataset" snapshot.

Each STM_UB_VERSION bump that touches this layout is a HARD format
break: v13→v14 added extent_txg + dead-list tail; v18→v19
(P7-CAS-4c) appended the cold-dead tail; v30→v31 (9.7-impl-2)
appended the bootstrap-dead tail; v31→v32 (9.7-impl-3) grew the
fixed prefix 52→92 for root_gen + root_csum; v37→v38 made the tree the
engine's and its keys big-endian; v39→v40 took the three lists out of the
record, gave them the tree above, and grew the prefix 92→100. A pool of the wrong
version is refused at mount via uniform STM_EBADVERSION (uberblock.c
version gate) before the snap decoder runs; the decoder's own
length checks are defense-in-depth against gross encoding drift.

### Crypt + Merkle

Same envelope as the dataset tree: the pool's cipher under `metadata_key`,
nonce `paddr || gen || pool_uuid`, AD `pool_uuid || device_uuid_0`.
Merkle chain via BLAKE3 over node ciphertext, rooted at
`ub_snap_root.bp_csum` and folded into `ub_merkle_root`.

The snapshot tree's root carries `bp_kind = STM_BPTR_KIND_SNAP`
(value 5; reserved long before the C impl landed). The dataset
tree uses `STM_BPTR_KIND_DATASET = 9` (added in P6-clone). It is sealed
under a number of its own, `STM_TREE_IMAGE_ID_SNAPSHOTS`, so that none
of its nodes passes for one of another tree.

## Spec cross-reference

| Spec | Pins |
|---|---|
| `snapshot.tla` | `SnapIdMonotonic` — ids only grow; never recycled. `BirthTxgMonotonic` — `created_txg ≤ current_txg`. `HoldPreventsDelete` — `hold_count > 0` blocks delete. `TreeRootImmutable` — once captured, the snap's `tree_root_paddr` cannot change. `ChainTxgOrdered` — along prev_snap_id chain (filtering ABSENT links), `created_txg` strictly decreases. `ChainAcyclic` — bounded walk along prev_snap_id never returns to the start. **`ExtentTxgBoundedBySync` (P7-8)** — every snap's captured `extent_txg ≤ sync_gen`. **`ChainExtentTxgOrdered` (P7-8)** — along prev_snap_id chain, `extent_txg` is non-decreasing (older has ≤ newer). Buggy demos: `snapshot_chain_disorder_buggy.cfg` (BuggyChainOutOfOrder), `snapshot_delete_held_buggy.cfg` (BuggyDeleteWithHold), `snapshot_extent_txg_unbounded_buggy.cfg` (BuggyExtentTxgUnbounded — P7-8 new). |
| `clone.tla` | `SnapWithClonesUndeletable` — operationally enforced via the cb hook. Snap deletion refused while any present clone references the snap. |
| `dead_tree.tla` | `EntrySaysWho` — a PRESENT snapshot names a dropped block iff `born < T <= died`. `NothingHeldIsFree` and `ViewIsWhole` — nothing a live tree or a snapshot names is freed. `OneOwner` — live, listed or freed, and never two of them. `NothingLost` — every block ever written is one of the three. `NothingKept` — once no deleted snapshot owes anything, every entry is held by one. |
| `cold_rollback.tla` | `Counted` — the CAS count of a hash is its live records and what its entries count, exactly, through drops, deletes and rollbacks. `ReaderSafe` — nothing a live tree or a view can read is short of its reference. |

## Implementation notes

**What a mount does with an entry.** Nothing that writes. A node only a snapshot names
stays allocated, so the mount's sweep marks every node with an entry, beside both trees of
the index and every PRESENT snapshot's own (`stm_snapshot_index_reconcile_mark`). If any of
them does not read, nothing is swept, and the bitmap stays as found. A node a snapshot names
that could get no entry is marked while its view is, and swept at the first mount after the
snapshot went. Damage to a view therefore holds nothing back: steps go by entries alone.

A pass that finishes also takes back a free node a tree or a view names. This code leaves
none, an older mount's sweep and an older delete could, and until the allocator comes round
its bytes are whole. The count is in the bootstrap stats as restored_nodes.

- **prev_snap_id at Create**: walks slots[] for the most-recent
  PRESENT slot with matching `dataset_id`, captures its id. If
  none, sets to `STM_SNAP_NO_PREV`. (R29 P2-1: a documented
  divergence from `snapshot.tla` which keeps `most_recent_snap`
  past Delete; impl computes dynamically and skips ABSENT — both
  shapes preserve `ChainTxgOrdered`.)
- **Shadow swap on load**: `load` builds shadow `snapshot_slot[]`,
  validates structurally, atomic swaps. Failures leave the live
  index untouched.
- **txg sync at load (R31 P2-1)**: `current_txg` is bumped to
  `max(loaded created_txg)` to preserve `BirthTxgMonotonic` for
  post-mount Create.
- **ERRORCHECK mutex + must_lock helpers**: an iter callback that
  re-enters a snap_idx public API hits EDEADLK; `must_lock` aborts
  on non-zero return rather than silently corrupting state (R29
  self-audit P1).
- **clone-check cb invocation**: under `idx->lock`. cb may query
  external state (e.g., dataset module) with its own locks. Lock
  order: snap_idx outer, dataset_idx inner.
- **What the lock covers**: `idx->lock` covers the entries' tree. It is dropped
  around each batch of a step's reclaim calls, which take the allocator's, the
  bootstrap's and the CAS index's own; the entries are out of the tree by then,
  and a commit cannot come between, since the file system holds it off.

## Tests

| Suite | Count | Coverage |
|---|---|---|
| `test_snapshot` | 78 | Lifecycle (create / delete / hold / release w/ all error paths); concurrent stress on per-dataset + same-dataset chains; SnapIdMonotonic / BirthTxgMonotonic / HoldPreventsDelete / TreeRootImmutable / ChainTxgOrdered / ChainAcyclic; persist roundtrip including persisted holds + ABSENT slots; idempotent commit; tamper detection (csum/key); next_id + current_txg seeding from on-disk + UB; the captured root triple; the store of the dead: who names a dropped block, steps and their cursor, a rollback's pass, an entry refused, a damaged node, lists far past any leaf. |
| `test_fs_snapshot_lists` | 34 | Nodes and blocks of real files under snapshots, deletes and rollbacks, over mounts. |
| `test_fs_snapshot_steps` | 21 | Steps over commits, a mount and a crash; an operation out of room takes what is owed; snapshots against a plain model. |
| `test_fs_snapshot_capacity` | 3 | What once stopped at 256 entries. |
| `test_sync` | included | Snap-delete cb integration covered through dataset persistence + clone tests (sync_snap_delete_refused_with_clone, sync_clone_state_survives_mount). |

## Status

- [x] Create / Delete / Hold / Release.
- [x] Per-dataset chain via prev_snap_id.
- [x] Hold count persists across mount.
- [x] Persistent storage (P6-persist).
- [x] Clone-check cb hook (P6-clone).
- [x] R31 atomic shadow-swap on load + structural validator.
- [x] Idempotent commit.
- [x] STM_BPTR_KIND_SNAP (=5) on `ub_snap_root`.
- [x] What only snapshots name (ROADMAP §9.2 criterion 2): entries in a tree of
      their own, of any length; `Delete` is O(1), and what it frees goes back in
      steps.
- [x] Rollback-compromise marker (TLY-A5) — `STM_SNAP_FLAG_ROLLBACK_COMPROMISED`
      + `stm_snapshot_{mark,unmark}_compromised` + the fs-level
      consultation gate in `stm_fs_rollback_snapshot`.
- [x] Snapshot rollback (ARCH §8.10) — the `/ctl/` verb surface, the
      consultation gate, and `STM_ECOMPROMISED` shipped at
      TLY-A5-impl-2; the **swap mechanism** (per-dataset engine-root
      swap + validate + commit) shipped at 9.7-impl-4, the reclamation of what
      the live tree held since at 9.7-impl-4b to 4d, over newer snapshots too.
- [x] Readable `.snaps/<name>/` mount surface (ARCH §8.5.4) — 9.7-impl-5.
      `.snaps` is a synthetic dir at every dataset's root (LOOKUP
      reachable; INVISIBLE in readdir of root at v1.0). Synthetic
      ino encoding (bit 63 = tag; bits 62..32 = snap_id; bits 31..0 =
      frozen_ino) routes reads through a throwaway-engine pattern
      against the snapshot's captured triple. Every write op
      refuses STM_EROFS via a synth-ino gate at the public entry.
      Scope: namespace + lookup + stat + readdir + readlink + INLINE
      file read. EXTENT (regular-file > 100B) read shipped at
      **9.7-impl-5b** via `stm_extent_index_lookup_at_root` (sibling
      of the impl-5 throwaway-engine primitives) + a shared
      `sync_decrypt_extent_record_locked` helper (the AEAD-decrypt
      body factored out of `stm_sync_read_extent_locked`) + a
      public `stm_sync_read_extent_at_snap`. HOT + COLD decrypt
      paths both work; size-clamp at fs.c masks block-padding past
      EOF.
- [ ] Snapshot send/recv via birth-txg incremental diffs — Phase 7.

## Known caveats

- **An entry that cannot be made** keeps its block allocated. The space of a data
  block or a cold chunk kept so is not found again by any mount (`retained` in
  /ctl counts them since boot); a scrub that compares the allocator with the trees
  could.
- **A dataset's destroy leaves its snapshots' entries** where they are; they go
  with the snapshots.
- **Most-recent skipping ABSENT (R29 P2-1)**: a Create after a
  Delete-of-most-recent links to the next-older PRESENT snap, not
  the just-deleted one. Spec models the historical chain
  including ABSENT links; impl prefers the cleaner present-only
  chain. Both satisfy `ChainTxgOrdered`.
- **R31 P1-1 contract**: same as dataset — no concurrent mutation
  during sync_commit / between EQUORUM retries. Documented in
  `stm_sync_snapshot_index` docstring.
