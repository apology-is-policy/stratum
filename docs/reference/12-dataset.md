# 12 — Dataset index

## Purpose

Pool-wide dataset hierarchy + per-dataset metadata + property
inheritance + clones. The dataset index is a forest rooted at id 1,
with structural invariants (no cycles, sibling-name uniqueness,
monotonic ids) enforced both in-RAM and at on-disk decode time.
ARCHITECTURE §8.3, §8.4, §8.6.

The dataset module is the bridge between:

- **Sync** (which constructs the index at sync_create / sync_open,
  hydrates from `ub_main_root`, persists every commit), and
- **Snapshot** (clones reference snapshots; snap_delete consults the
  dataset module via a callback hook to enforce
  `clone.tla::SnapWithClonesUndeletable`).

In-RAM storage is an array of `dataset_slot` in id order, searched by
halves (slots are append-only: Destroy marks ABSENT, the slot stays). On
the disk the index is one tree under `ub_main_root`, the image of the slots
(`33-tree-image.md`), keyed by be64 dataset_id with a reserved key=0 entry
holding pool-property defaults.

## Public API

### Lifecycle

```c
stm_status stm_dataset_index_create (uint64_t current_txg, stm_dataset_index **out);
void       stm_dataset_index_close  (stm_dataset_index *idx);

stm_status stm_dataset_index_advance_txg (stm_dataset_index *idx, uint64_t new_txg);
stm_status stm_dataset_index_current_txg (const stm_dataset_index *idx, uint64_t *out_txg);
```

`_create` allocates the root (id=1, parent=0, name="") and seeds
`next_id = 2`; everything counts as touched, so the first commit writes
it. `_close` frees slots + any allocated buffers; the bdev /
bootstrap / metadata_key are borrowed and outlive the handle.

`_advance_txg` is monotonic-only (rejects strict regression with
`STM_EINVAL`; same-value is a no-op). The internal txg auto-bumps
on every Create / CreateClone, so the explicit advance is for
syncing with an external txg source (e.g., the sync layer's
`current_gen`).

### Mutation

```c
stm_status stm_dataset_create_child  (idx, parent_id, name, *out_id);
stm_status stm_dataset_create_clone  (idx, parent_id, name, origin_snap_id, *out_id);
stm_status stm_dataset_destroy       (idx, id);
stm_status stm_dataset_rename        (idx, id, new_name);
stm_status stm_dataset_move          (idx, id, new_parent_id);
stm_status stm_dataset_promote       (idx, id);
```

All run under an internal `PTHREAD_MUTEX_ERRORCHECK` mutex; the
mutex's `must_lock` / `must_unlock` helpers `abort()` on EDEADLK
(R29 self-audit P1: ERRORCHECK without checking the return code is
actively unsafe — inner unlock would release the outer's lock
claim). Same-value Rename is a no-op (R31 P3-2). `set_pool_default`
is idempotent on unchanged value.

`Destroy` refuses on a dataset with any PRESENT children
(`STM_EBUSY`); the id is **not** recycled (`SnapIdMonotonic` from
dataset.tla). `Move` rejects cycles via a bounded parent-chain walk.
`Promote` is the clone's "I'm done depending on the origin snap"
operation: clears `origin_snap_id` to `STM_DATASET_NO_ORIGIN`,
refuses on non-clones (clone.tla::Promote MVP semantics).

### Read-only

```c
stm_status stm_dataset_lookup           (idx, id, *out_entry);
stm_status stm_dataset_count            (idx, *out_count);
stm_status stm_dataset_children_count   (idx, parent_id, *out_count);
stm_status stm_dataset_iter             (idx, cb, ctx);
stm_status stm_dataset_clones_count_for_snap (idx, snapshot_id, *out_count);
```

`iter` invokes `cb` while holding the index lock; the callback MUST
NOT call back into `stm_dataset_*` (deadlock — ERRORCHECK aborts).

`clones_count_for_snap` is consumed by sync's clone-check cb to
enforce `clone.tla::SnapWithClonesUndeletable` at snap-delete time.
A snapshot with one or more present clones is undeletable.

### fs-level clone wrappers (9.7-impl-6e)

```c
stm_status stm_fs_create_clone (fs, parent_id, name, origin_snap_id, *out_clone_id);
stm_status stm_fs_promote_clone(fs, clone_dataset_id);  /* v1.0: STM_ENOTSUPPORTED */
```

`stm_fs_create_clone` composes `stm_dataset_create_clone` +
`stm_snapshot_hold(origin)` + `stm_dataset_index_set_engine_root`
(stamps the origin snap's captured triple into the clone's slot —
the share-root mechanism per `phase-9.7-design.md §9.1.2`) +
`stm_sync_add_dataset_key` (clone's fresh per-dataset DEK). Held
under `fs->global` EX across every step; on any post-create failure
rollback chains stm_snapshot_release + stm_dataset_destroy (both
infallible by construction on a freshly-created leaf + a hold-we-
own).

Before anything is minted the clone walks its snapshot's whole tree
(`stm_dataset_index_verify_engine_at`), decodes every extent record
in it, and asks whether the next mount that writes would take the pool
with that tree live (`stm_sync_may_go_live`, 14-extent.md): nothing checks
a snapshot's tree at mount, and the clone would make a node that does not
read, a record that does not decode, or a block or chunk that is not its
own any more, live. With both, a snapshot of a
DAMAGED dataset clones as any other does (vote 182: recover from the last
good snapshot, as ZFS clones one).

A clone's tree holds its origin's records until it rewrites them, and an
inode record carries the id of the dataset that wrote it
(`si_dataset_id`). The slot keeps the clone's origin dataset in RAM
(`stm_dataset_index_set_origin_dataset` / `_origin_dataset`, `_pinned`
for a caller inside an EBR pin): `stm_fs_create_clone` sets it, and sync
open resolves it for every clone from its origin snapshot (the snapshot
lookups run with the dataset index's lock dropped: the snapshot index
orders before it). The inode index accepts a record carrying either id
and hands the copy back restamped with the clone's, so a set writes the
clone's own (OPEN-BUGS (cr): before, every inherited inode of every
clone answered `STM_ECORRUPT`). A clone whose origin snapshot does not
resolve at open keeps 0, and its inherited inodes refuse, it alone.

`stm_fs_promote_clone` is a v1.0 stub returning STM_ENOTSUPPORTED;
the full mechanism (ARCH §8.6.2 snap-chain reshuffling) needs per-
block-birth deadlist tracking deferred to v1.x.

`stm_fs_create_snapshot` refuses STM_ENOTSUPPORTED when the target
dataset has `origin_snap_id != STM_DATASET_NO_ORIGIN` (snap-of-
clone forward-noted to v1.x).

`stm_fs_rollback_snapshot`'s newer-snapshot cascade pre-validate
ALSO refuses STM_EBUSY when any newer snap has
`stm_dataset_clones_count_for_snap > 0` — closes the §6.10 P2-1
forward-note's latent corruption window.

### Property API

```c
stm_status stm_dataset_set_pool_default      (idx, p, value);
stm_status stm_dataset_set_property          (idx, id, p, value);
stm_status stm_dataset_clear_property        (idx, id, p);
stm_status stm_dataset_effective_property    (idx, id, p, *out_value);
```

Production callers (and post-P7-CAS-13 tests) should prefer the
fs-level wrappers in `<stratum/fs.h>`:

```c
stm_status stm_fs_set_dataset_property      (fs, id, p, value);
stm_status stm_fs_clear_dataset_property    (fs, id, p);
stm_status stm_fs_effective_dataset_property(fs, id, p, *out_value);
stm_status stm_fs_set_dataset_pool_default  (fs, p, value);
```

The wrappers add the standard fs-layer protections (fs->lock,
wedged/RO guards, uniform out-param zero-init contract) on top
of the dataset.c API. The bare `stm_dataset_*` API remains
available for in-process callers (notably the sync layer's
property lookup at the bump call site for P7-CAS-12) and tests
that exercise dataset-only behavior without the fs-layer
plumbing; production callers shouldn't need it.

Three property kinds (per `property.tla`):

| Property | Kind | Resolution |
|---|---|---|
| `STM_PROP_COMPRESS` | INHERITABLE | local → walk parent chain → pool default |
| `STM_PROP_QUOTA` | NONINHERITABLE | local → pool default (no walk) |
| `STM_PROP_ENCRYPTION` | IMMUTABLE | set-once; clear refused |
| `STM_PROP_TIERING` | INHERITABLE | local → walk parent chain → pool default; gates migration/promotion policy passes (P7-CAS-8 / P7-CAS-11) |
| `STM_PROP_PROMOTE_DECAY_WINDOW` | INHERITABLE | local → walk parent chain → pool default; effective 0 = use compile-time default `STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS = 1024`; non-zero = use that window. Read by `stm_sync_read_extent_locked`'s COLD branch at each successful decrypt to set the windowed-counter decay window (P7-CAS-12) |

`set_property` on an IMMUTABLE that is already locally set returns
`STM_EINVAL` (write-once enforcement). `clear_property` on any
IMMUTABLE always returns `STM_EINVAL` (R30 P2-2). The C impl allows
first-set on IMMUTABLE post-create; that's a documented divergence
from `property.tla` which models IMMUTABLE as set-at-create-only —
both shapes preserve the long-run safety invariant
`ImmutableEncryption` (a set IMMUTABLE never mutates).

### Persistence (P6-persist)

```c
stm_status stm_dataset_index_set_storage    (idx, bdev_0, boot_0);
stm_status stm_dataset_index_set_crypt_ctx  (idx, cx);   // key, cipher, uuids

stm_status stm_dataset_index_load           (idx, *root);
stm_status stm_dataset_index_flush          (idx, target_gen, *out_root);
stm_status stm_dataset_index_finalize       (idx);
void       stm_dataset_index_abort          (idx);
void       stm_dataset_index_keep           (idx);
stm_status stm_dataset_index_verify         (idx);
stm_status stm_dataset_index_check          (idx, *out_same);       // tests

stm_status stm_dataset_index_get_next_id    (idx, *out_next_id);
stm_status stm_dataset_index_set_next_id    (idx, next_id);
```

`flush`, `finalize`, `abort` and `keep` are the image's steps
(`33-tree-image.md` 33.3). Each call that changes a dataset's record or the
pool's defaults touches that key, and one that changes nothing touches
nothing; a flush writes the touched records and answers the root the tree
would have. With none it answers the root there is, so that a commit's retry
stamps the same uberblock (`quorum.tla::ContentQuorumAtGen`). The flush comes
after `commit_engines_flush`: a dataset's record holds its engine's root, and
an engine whose root changed touches it. When the engines are aborted the
records go back and are touched again, so a flush that was kept for a retry is
not answered for engines that are gone.

`load` hydrates into a shadow buffer first, in id order as the tree has it,
validates structural invariants (`ds_validate_shadow`: root has parent=0 +
origin=0; no orphan parents; no cycles; sibling-name uniqueness) and that the
root dataset and the pool's defaults are there, then atomically swaps into the
live index. A failed load leaves the index unchanged, and the tree it refused
is not taken for the index's: the next commit writes everything.

`set_next_id` is used at mount to seed from `ub_next_dataset_id`;
refuses regression below `max_present + 1` (R31 P2-4).

### Per-dataset metadata-tree engine substrate (9.7-impl-1c)

```c
stm_status stm_dataset_index_get_engine   (stm_dataset_index *idx,
                                              uint64_t dataset_id,
                                              stm_btree_engine **out_engine);
stm_status stm_dataset_index_close_engine (stm_dataset_index *idx,
                                              uint64_t dataset_id);
stm_status stm_dataset_index_set_engine_root (stm_dataset_index *idx,
                                              uint64_t dataset_id,
                                              uint64_t root_paddr,
                                              uint64_t root_gen,
                                              const uint8_t root_csum[32]);
stm_status stm_dataset_index_verify_engine_at(stm_dataset_index *idx,
                                              uint64_t dataset_id,
                                              uint64_t root_paddr,
                                              uint64_t root_gen,
                                              const uint8_t root_csum[32]);
stm_status stm_dataset_index_collect_engine_paddrs_at(
                                              stm_dataset_index *idx,
                                              uint64_t dataset_id,
                                              uint64_t root_paddr,
                                              uint64_t root_gen,
                                              const uint8_t root_csum[32],
                                              stm_btree_engine_paddr_cb cb,
                                              void *cb_ctx);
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
```

`get_engine` lazily opens the per-dataset `btree_engine` rooted at
the slot entry's triple (`di_tree_root`, `di_root_gen`,
`di_root_csum`); on first call the engine is created (all-zero
triple) or opened (non-zero triple). Subsequent calls return the
cached handle. The engine borrows the dataset index's storage +
crypt context (`set_storage` + `set_crypt_ctx` populate engine
context mirrors at the same time they populate the dataset table's
own context). The engine's `tree_id` is set to the dataset id so
the AEAD additional-data weaves the dataset's id in — a
cross-dataset substitution attack fails decrypt.

`close_engine` drops the cached handle without touching the durable
triple; a subsequent `get_engine` re-opens at the same address.
Used by the rollback mechanism (9.7-impl-4) which swaps the
dataset's triple and needs the in-RAM tree dropped so the swapped
root governs the next access.

Since 9.8-BE-engine-retire (chunk 9b — the R171 P0-2 closure), every
close path funnels through `dataset_engine_close_locked`, which
UNPUBLISHES the slot (`slot->engine = NULL`, under `idx->lock`) and
then `stm_btree_engine_retire`s the engine instead of destroying it
in place: a wait-free reader that resolved the engine via
`get_engine` inside its `stm_ebr_enter` pin (the fs.c LF-3
acquisition order — get_engine takes the same `idx->lock` the
unpublish holds) keeps a usable engine until it exits its epoch; a
post-unpublish reader sees NULL and lazily re-opens. The
pool-touching implicit abort of a flushed-but-unfinalized commit
still runs synchronously in the closer's thread. Serial ops and
`_concurrent` writers are excluded by the close callers' fs-level EX
envelope. The throwaway engines (`verify_engine_at` /
`collect_engine_paddrs_at` / `scan_engine_range_at` /
`lookup_engine_at` — opened locally, never slot-published)
correctly keep immediate destroy.

`set_engine_root` (9.7-impl-4) is the rollback primitive: it forces
a PRESENT dataset's slot triple to an arbitrary `(root_paddr,
root_gen, root_csum)`. Normally a slot triple is updated only as a
side effect of the M-cascade (`commit_engines_flush` stamps each
open engine's flushed root); rollback needs to FORCE it to a
snapshot's captured root with no engine flush behind it. The call
drops the slot's in-RAM engine (so the next `get_engine` re-opens
at the new triple AND the M-cascade — which flushes only OPEN
engines — skips the slot, leaving the stamped triple untouched
through to the `dataset_index_flush`), and touches the record
(R157 P2-1 — only when the triple actually changed). A NULL
`root_csum` ⇒ all-zero. The caller validates the triple
(`stm_btree_engine_verify`); `set_engine_root` stamps it verbatim.
Refuses `STM_EBUSY` on a pending un-finalised commit flush.

`verify_engine_at` (9.7-impl-4, R160 P1-1) Merkle/AEAD-verifies the
on-disk tree at an arbitrary triple by opening a THROWAWAY read-only
engine (`tree_id = dataset_id` for the AEAD bind), walking it with
`stm_btree_engine_verify`, and destroying it — no dataset slot is
touched. An all-zero triple verifies trivially (`STM_OK` — no on-disk
tree). The rollback mechanism calls this BEFORE its destructive
dirty-buffer drain so an unverifiable snapshot triple is a true no-op
refusal; `dataset_id` need not name a PRESENT dataset.

`collect_engine_paddrs_at` (9.7-impl-4b) is the sibling enumerator —
the same throwaway read-only engine, `stm_btree_engine_walk_paddrs` in
place of `verify`. It invokes `cb` once per on-disk block — tree NODE
or large-value spill-chain block — reachable from the triple. The
rollback block reclamation calls it on the pre-rollback live root AND
the snapshot root, then set-differences the two paddr sets to find the
post-snapshot metadata-node divergence to bootstrap-free. An all-zero
triple enumerates nothing (`STM_OK`, `cb` never invoked).

`scan_engine_range_at` (9.7-impl-4c) is the third throwaway-engine
primitive — `stm_btree_engine_scan_range` over an INCLUSIVE
`[lo_key, hi_key]` range in place of `walk_paddrs`. It invokes `cb`
per in-range `(key, value)` entry in ascending key order. The extent
module's `stm_extent_index_collect_engine_data_paddrs_at` calls it
with the EXTENT-subspace bounds to enumerate one frozen tree's extent
records for the rollback data-extent reclamation (9.7-impl-4c). A NULL
key with nonzero length is refused `STM_EINVAL` triple-independently;
an all-zero triple scans nothing (`STM_OK`, `cb` never invoked).

**1c-i posture**: the four metadata modules (inode / dirent / xattr
/ extent_index) STILL route through the pool-global 4-engine
cascade. The per-dataset engines stand up + survive the lifecycle
(create / destroy / index close / load swap) but are not yet
consumed by any module. Subsequent chunks (1c-ii..1c-v) migrate
each module to consume the per-dataset engine via
`stm_metakey_compose`; 1c-vi retires the four pool-global engines +
reserved-zeroes `ub_{inode,dirent,xattr,extent}_root`.

**Lifecycle**:
- Fresh slot (after `_create_child`): `engine == NULL`, triple
  all-zero. First `get_engine` creates a fresh empty-leaf engine;
  the dataset's first sync commit stamps a real triple.
- Destroy: `stm_dataset_destroy` calls `dataset_engine_close_locked`
  on the doomed slot BEFORE flipping `present = false`, so a future
  get_engine on the destroyed id surfaces `STM_ENOENT`.
- Index close: every slot's engine is destroyed before slots[] is
  freed (defense-in-depth — destroyed slots already had their
  engine closed at destroy time).
- `load`: existing slots' engines are closed before the
  wholesale shadow-swap. In practice `load` runs on a fresh idx
  with no engines yet (R65 P3-1), but the discipline carries.

**Crypt forward-note (TLY-A6)**: per-dataset DEKs threaded through
TLY-A3's CORVUS keyslot will eventually replace the shared engine
crypt context; the substrate ABI takes the crypt ctx by the index
for v1.0. Every per-dataset engine shares the pool's metadata key
today.

### Damaged datasets (OPEN-BUGS (ca))

A dataset whose live tree fails its check at mount is DAMAGED: the
pool mounts without it, as ZFS imports a pool and fails only the mount
of a dataset whose objset does not read. The mount's extent sweep
(`stm_extent_index_mount_validate`, 14-extent) walks every PRESENT
dataset's tree; when one dataset's walk fails with damage (a node that
does not read, authenticate or check: `STM_ECORRUPT`, `STM_EBADTAG`,
`STM_EIO`; a record that does not decode) it calls
`stm_dataset_index_mark_damaged`, drops what it had collected from that
dataset out of the cross-record checks, and goes on. Any other failure,
and a cross-record contradiction between trees that walked whole,
still refuses the pool; a read-only open goes on over the contradiction
and names the files that it concerns (14-extent).

The index keeps the damaged ids, each with the status its walk met, in
a set written only while sync open owns the index; sync open seals it
(`stm_dataset_index_seal_damaged`, a later mark answers `STM_EBUSY`)
before it hands the sync out, so `stm_dataset_index_damaged` /
`_damaged_why` / `_damaged_count` take no lock. Marking closes the slot's
engine, so the commit cascade (which visits open engines only) has
nothing of it to commit. Then:

- every engine get (`stm_dataset_index_get_engine`, `_pinned`) refuses
  it `STM_ECORRUPT` without opening, so no path reads or writes its live
  tree through its slot (snapshot paths open their own throwaway engines
  on the nodes it shares: a send at a snapshot, the `_at` reads; a clone
  walks its snapshot's whole tree and decodes every record of every kind
  first -- extent, inode, directory entry, xattr -- and refuses one that
  does not read or decode);
- every extent-index walk (`ex_global_walk_locked`: `lookup_by_paddr`
  for scrub, count, verify, and the TESTING build's write-time
  paddr-freshness and cohabit oracle) leaves it out. Nothing is lost
  that the allocator does not hold: its blocks stay allocated, so no
  write is handed one;
- the bootstrap reconcile (`stm_dataset_index_reconcile_mark`) walks
  every tree's every node; a tree that fails with damage cannot be marked
  whole, and a sweep would free its unmarked nodes for the next allocation
  to overwrite, so the pass fails and sweeps nothing. It marks that
  dataset DAMAGED (damage outside the extent key range the sweep above
  reads, OPEN-BUGS (ck)) and walks the rest, so one pass names every
  damaged tree. A dataset marked for a record that does not decode, its
  nodes whole, walks and lets the sweep run. Over a bitmap open could not
  confirm, a read-write mount whose pass fails fails (a read-only mount,
  which runs no reconcile, serves the rest). A mark that fails (out of
  memory) stops the pass like any other reconcile failure: nothing is
  swept, that tree and the ones after it stay unmarked, and their ops
  meet the damage one by one, as on a read-only mount.
  `stm_sync_reconcile_status` keeps how the pass ended, and stratumd
  reports one that did not complete, whatever stopped it;
- while a tree does not walk whole, no mount completes the pass, so
  the metadata nodes each mount's last commit freed (open rebuilds no
  pending free) and crash orphans stay allocated: metadata leaks for as long
  as the dataset stays damaged. What a deleted snapshot held goes back all the
  same, by its entries (`13-snapshot.md`);
- `stm_dataset_index_set_engine_root` refuses it `STM_ECORRUPT`. The way
  out is a destroy (below): it frees what reads of the damaged tree,
  and once no tree that fails is left the next mount's pass completes
  and sweeps the rest. `stm_dataset_destroy` sets the entry's gone flag
  (`damaged_gone`, an atomic beside the sealed arrays), so the damaged
  queries pass over a dataset that is gone and its ops answer
  `STM_ENOENT`.

Damage that appears after the mount, in a tree the mount read whole,
marks nothing (the set is sealed): each op that reads the bad node
answers its error. No write reads another dataset's tree (vote 177: the
write-time pool walk is a TESTING oracle that passes over a tree that
does not read, 14-extent), so the rest of the pool writes and commits.
That also rests on an op loading every node of its own tree that its
buffered drain and commit will read, with no open engine dropping a
loaded node: a drain that met an unreadable node of its own tree would
keep its run and fail every commit of the pool (OPEN-BUGS (cn)).

Nothing is written about the damage: each mount finds it again. The txg
floor the sweep raises needs none of the damaged tree's records: sync
open raises the extent index's `current_txg` to the pool's
`current_gen` after the load. The fs refuses every op on the dataset
(`FS_GUARD_DATASET_SERVES`, fs.h's DAMAGED paragraph); fs admission
reads no debt for it (the engine get refuses, so its entry carries the
error and claims on it refuse). A read-only mount runs no reconcile, so
damage outside the extent key range stays unmarked there; its ops meet
it one by one.

### Dataset destroy (OPEN-BUGS (cj)+(cl), votes 178-180, 184, 185)

```c
stm_status stm_fs_destroy_dataset(fs, dataset_id, stm_fs_destroy_report *out);
```

Under `fs->global` EX, as a rollback:

1. Refusals, before anything moves: the root or id 0 (`STM_EINVAL`), a
   dataset that is not PRESENT (`STM_ENOENT`), one with PRESENT
   children, clones under it included, or with a snapshot
   (`STM_EBUSY`: its snapshots go first, vote 180). A clone whose origin
   snapshot holds no hold answers `STM_ECORRUPT`. A DAMAGED dataset is
   not refused (vote 178), nor a LOCKED one (vote 185: its tree is under
   the pool's metadata key and a block needs no key to free).
2. `fs_flush_all_locked` and a commit, so the tree on disk holds every
   record (closing an engine drops what it holds uncommitted); a failed
   commit wedges.
3. Every read before the first change. On a dataset this mount found
   DAMAGED the walks salvage. The nodes: a salvage walk
   (`stm_dataset_index_collect_engine_paddrs_salvage_at`) passes over a
   node that does not read with a damage status, and neither it nor
   anything under it is freed: a block that fails its check may have
   been given out again and hold another tree's node, so the next
   mount's sweep, which walks every tree, decides. Any other error
   refuses. The records: a salvage scan of the extent range
   (`stm_extent_index_collect_engine_records_salvage_at`) hands on, for a
   child it cannot read, the messages its ancestors buffer for that
   child's keys (newest for their keys; a DELETE hides), and counts a
   record that does not decode. On a dataset this mount found whole any
   read that fails, and any record that does not decode, refuses the
   destroy with nothing changed: it is a fault since the mount, and
   salvaging would leave every block under the unread node allocated
   for good (no sweep reclaims data blocks). The destroy can be tried
   again; a remount marks the dataset DAMAGED if the fault stays. A
   clone's own nodes are its tree's minus its origin snapshot's whole
   walk; if that walk fails with damage no node is freed
   (`view_unread`; any other failure refuses).
4. The changes, pending at one gen. The keys first: every key of the
   dataset purged with its DEK and the decrypted-extent cache drained
   (`stm_sync_purge_dataset_keys`, corvus-wrapped keys too); the map
   without them is built before anything changes, so running out of
   memory refuses the destroy with nothing changed, and past it the
   purge cannot fail. Then each HOT replica and COLD record
   dropped while the entry still names the clone's origin
   (`stm_sync_drop_dataset_records`: a clone's record inside its
   origin's view holds no count; best-effort, a failed drop is counted
   and leaks, vote 184), each node `stm_bootstrap_free`d (a free that
   fails is counted; the next mount's sweep finds the node unreached),
   a clone's hold released, the inode
   index's per-dataset state forgotten, and the entry made absent
   (`stm_dataset_destroy`), which retires the live engine. A walk
   outside every fs lock -- the scrub's, or the login's has_cold -- may
   be in that engine; it walks inside an EBR pin, so the retire neither
   waits for it nor frees the engine under it (has_cold's next slice finds
   the dataset gone, and answers none). No send is: a send names
   a snapshot, and a dataset with one refuses the destroy. A create that
   fails after its entry is minted unwinds the same way, and a clone's
   root is stamped the same way: the entry is visible from the mint on.
   A send that collected before keeps its blocks by its hold (vote 136);
   one whose snapshot is deleted and its dataset destroyed after its
   walk finds the dataset gone (`STM_ENOENT`). The
   destroy's last commit still waits at its txg advance for a walk in
   progress, which holds the extent index's lock (OPEN-BUGS (db)).
5. One commit makes it all durable together; a failure past the first
   change wedges, crash-equivalent: a remount finds the dataset as step
   2 left it.

`stm_fs_destroy_report` counts what went (nodes, failed node frees,
HOT drops, COLD drops, failed drops, keys) and what could not be read
(unreadable nodes in each walk, undecodable records, `view_unread`):
blocks only an unreadable node named stay allocated, reported and not
tracked (vote 184). A destroyed dataset's open files answer `STM_ENOENT`
on every op: each resolves the engine, which the absent slot refuses,
and the ops that would otherwise answer from no record at all -- fsync,
migrate to cold, the migrate and promote policy steps, the sealed
promote pass -- ask whether the dataset is there first. The ctl file `datasets/<id>/destroy` (21-stratumd) is the
operator's way in.

What leaves RAM for certain is each of the dataset's DEKs (the displaced
map is scrubbed when EBR frees it) and the HOT cleartext the decrypted-extent
cache held. The retired engine's node cache is freed, not scrubbed: the tree
is under the pool's metadata key, so its inode, directory and xattr records
were never the dataset's secret. When EBR cannot take a retire (out of
memory) the displaced map or cache entry is leaked unscrubbed rather than
zeroed under a reader that may still hold it (the RC-1 posture).

A clone of a damaged dataset's snapshot (vote 182's recovery) holds that
snapshot, and a dataset with a snapshot is not destroyed, so for as long
as the clone lives the damaged dataset stays, and with it the reconcile
that cannot complete and the metadata it leaks. There is no promote
(`stm_fs_promote_clone` refuses, OPEN-BUGS (cs)); to be rid of the
damaged dataset, copy what the clone holds out and destroy the clone,
then the snapshot, then the dataset (OPEN-BUGS (ct)).

## On-disk encoding (v22)

### Key

8 bytes le64. Reserved values:

- `0` — pool-property defaults entry.
- `1` (= `STM_DATASET_ROOT_ID`) — the root dataset.
- `≥2` — regular datasets + clones (monotonically assigned).

### Pool-defaults value (key = 0)

```
off  size  field
  0   40   le64 pool_default[STM_PROP_COUNT]
```

For `STM_PROP_COUNT == 5` (v22): 40 bytes. Resizing
`STM_PROP_COUNT` is a format break (v19 = 24 bytes / 3 props,
v20 = 32 bytes / 4 props, v22 = 40 bytes / 5 props).

### Dataset value (key ≥ 1)

```
off  size  field
  0    8   parent_id        (le64; STM_DATASET_NO_PARENT only for root)
  8    8   created_txg      (le64; ≤ idx->current_txg)
 16    8   next_ino         (le64)
 24    4   flags            (le32)
 28    2   local_set_bitmap (le16; bits 0..STM_PROP_COUNT-1 = local_set[])
 30    2   name_len         (le16; 0..STM_DATASET_NAME_MAX)
 32   40   local_value[STM_PROP_COUNT] (5 × le64, in property-id order)
 72    8   origin_snap_id   (le64; STM_DATASET_NO_ORIGIN for non-clones)
 80    8   di_tree_root     (le64; paddr of per-dataset btree_engine root; v30)
 88    8   di_root_gen      (le64; AEAD gen + birth-gen of the root; v30)
 96   32   di_root_csum[32] (BLAKE3-256 of the root node ciphertext; v30)
128    L   name             (UTF-8, no NUL)
```

Total: `128 + name_len` bytes (v30). `DS_VAL_FIXED == 128`.

Layout history:
- pre-v10: 56 + name_len (no `origin_snap_id`).
- v9 → v10 (P6-clone): inserted `origin_snap_id` at offset 56;
  total 64 + name_len.
- v19 → v20 (P7-CAS-8 STM_PROP_TIERING): local_value grew from 24
  to 32 bytes; `origin_snap_id` moved from offset 56 to offset
  64; total 72 + name_len.
- v21 → v22 (P7-CAS-12 STM_PROP_PROMOTE_DECAY_WINDOW):
  local_value grew from 32 to 40 bytes; `origin_snap_id` moved
  from offset 64 to offset 72; total 80 + name_len.
- v29 → v30 (Phase 9.7-impl-1b, per-dataset metadata-tree
  substrate): appended `di_tree_root` (le64) + `di_root_gen`
  (le64) + `di_root_csum[32]` after `origin_snap_id`. Total
  grows from 80 to 128 + name_len. The triple is the dataset's
  per-dataset `btree_engine` root identity — paddr +
  AEAD-gen-with-birth-gen + Merkle csum. Fresh datasets persist
  the all-zero triple (the "empty dataset" sentinel — the
  engine's `open` accepts it as a degenerate empty tree).
  9.7-impl-1c wires the per-dataset routing; at 1b the fields
  are encoded / decoded but the engine still routes through
  the pool-global 4-engine cascade.

The encoder/decoder express `origin_snap_id`'s offset as
`32 + 8 * STM_PROP_COUNT` so future STM_PROP_COUNT bumps slide it
without code duplication. The v30 triple is at literal offset 80
via the `DS_VAL_V22_PREFIX_LEN` constant; future bumps that grow
the v22 prefix (e.g., STM_PROP_COUNT > 5) MUST slide the triple's
offsets in lockstep AND bump STM_UB_VERSION.

### Crypt + Merkle

- AEAD: the pool's cipher under `metadata_key`, nonce = `paddr || gen ||
  pool_uuid` (32 B), AD = `pool_uuid || device_uuid_0` (32 B).
- Merkle: BLAKE3 of node ciphertext bytes; chains up through
  `ub_main_root.bp_csum` to `ub_merkle_root`.

The tree is sealed under a number of its own, `STM_TREE_IMAGE_ID_DATASETS`,
so that none of its nodes passes for one of another tree.

## Spec cross-reference

| Spec | Pins |
|---|---|
| `dataset.tla` | `ForestStructure` — every present dataset's parent chain reaches root via PRESENT intermediates. `SiblingNameUnique` — among PRESENT siblings, names are pairwise distinct. `IdMonotonic` — ids assigned strictly increasing; never recycled after Destroy. `BirthTxgMonotonic` — every dataset's `created_txg ≤ current_txg`. `RootInvariant` — root (id=1) is always present, parent=0, undestroyable / unrenameable / unmoveable. |
| `property.tla` | `LocalOverrideWins` — local set takes precedence over inherited. `NonInheritableNoWalk` — non-inheritable resolves at d's slot only. `InheritFromParent` — inheritable walks parent chain. `ImmutableEncryption` — once locally set, immutable property cannot mutate (`set_property` rejects, `clear_property` always rejects on IMMUTABLE). |
| `clone.tla` | `CloneOriginPresent` — a clone's `origin_snap_id` references a PRESENT snapshot; enforced at snap-delete time via the cb. `SnapWithClonesUndeletable` — snap-delete refuses while any clone references it. `PromoteIsTerminalForOrigin` — after Promote, the dataset is no longer a clone. `RootInvariant` — root never carries an origin (validated at load). |

## Implementation notes

- **Linear-array storage**: O(n) lookup, fine for the MVP scale
  (a typical pool has < 1000 datasets).
- **Shadow swap on load**: `load` builds a shadow `dataset_slot`
  array from the tree's records, validates structural invariants,
  then atomically swaps in. Failures (decode error / ENOMEM /
  validator) leave the live index untouched.
- **txg advance at load (R31 P2-1)**: `load` walks the loaded
  slots and bumps `idx->current_txg` to `max(loaded created_txg)`.
  Without this, post-mount Create stamps a `created_txg` less than
  persisted slots — `BirthTxgMonotonic` violation.
- **Cross-module clone-check**: snap_delete invokes the cb
  registered by sync; cb queries `stm_dataset_clones_count_for_snap`.
  Lock order is snap_idx outer, dataset_idx inner.
- **Idempotent commit**: with no key touched since the last commit the
  flush answers the root there is. Load-bearing for retry-equivalent UB
  content under `quorum.tla::ContentQuorumAtGen`.

## Tests

| Suite | Count | Coverage |
|---|---|---|
| `test_dataset` | 89 | Each kind of change alone in its commit, every record compared with the tree after it, and what changes nothing writes nothing (v38); the records go back with their engines, whichever is aborted first, and a kept flush is not answered for engines that are gone. Lifecycle (create/destroy/rename/move w/ all error paths); concurrent Create stress (8 threads × 100 ops); IdMonotonic / BirthTxgMonotonic / SiblingNameUnique / ForestStructure / RootInvariant; property API (5 props × 3 kinds × inherit-walk); STM_PROP_PROMOTE_DECAY_WINDOW chain inheritance + explicit-zero-as-legal-value (P7-CAS-12); property-mutation gen counter advance on each mutation type + no-advance on idempotent / failed mutation + NULL-defensive read (P7-CAS-14); clone create + arg validation + sibling-collision; promote semantics; clones_count_for_snap; persist roundtrip including pool defaults, ABSENT slots, properties (all 5 slots in v22 layout), clones, and post-mount counters; idempotent commit; tamper detection (csum/key/gen); next_id + current_txg seeding from on-disk + UB. 9.7-impl-1c per-dataset engine substrate (9 tests): EINVAL on NULL / dataset_id=0; storage+crypt-unbound EINVAL; ENOENT on missing dataset; lazy create + cached-handle on second get; insert/lookup roundtrip on the opened engine; engine instances distinct per dataset (D1 invariant); close + re-open; close idempotent on never-opened slot; destroy closes engine → subsequent get ENOENT; index close releases all open engines without leaking. 9.7-impl-4 `set_engine_root` (2 tests): triple round-trips through lookup + NULL-csum⇒zero; arg validation (NULL idx / dataset_id=0 / unknown dataset). 9.7-impl-4b `collect_engine_paddrs_at` (2 tests): arg validation (NULL idx / NULL cb / dataset_id=0 / storage-unbound EINVAL); all-zero "empty dataset" triple → STM_OK with cb never invoked. 9.7-impl-4c `scan_engine_range_at` (2 tests): arg validation (NULL idx / NULL cb / dataset_id=0 / NULL-key-nonzero-length / storage-unbound EINVAL); all-zero "empty dataset" triple → STM_OK with cb never invoked. |
| `test_sync` | 65 | Mount/unmount roundtrip via sync handle; snap delete refused with clone (cb wires through); destroy-all-clones unblocks delete; clone state survives mount with cb rehydration. |

## Status

- [x] Create / Destroy / Rename / Move with full precondition coverage.
- [x] Property system (3 kinds × set/clear/effective).
- [x] Clone create / Promote / clones_count_for_snap.
- [x] Persistent storage (P6-persist), as a tree image since v38.
- [x] Cross-module SnapWithClonesUndeletable enforcement (cb hook).
- [x] R31 atomic shadow-swap on load + structural validator.
- [x] Idempotent commit.
- [x] STM_BPTR_KIND_DATASET (=9) on `ub_main_root`.
- [x] 9.7-impl-1c per-dataset engine substrate: `stm_dataset_index_get_engine`
      / `_close_engine` + slot lifecycle wiring. Module-level cutover
      (consume the engine from inode / dirent / xattr / extent_index)
      lands in 1c-ii..1c-v.
- [x] 9.7-impl-4 `stm_dataset_index_set_engine_root` — the rollback
      primitive (force a slot triple; drop the in-RAM engine).
- [x] 9.7-impl-4 `stm_dataset_index_verify_engine_at` /
      9.7-impl-4b `stm_dataset_index_collect_engine_paddrs_at` /
      9.7-impl-4c `stm_dataset_index_scan_engine_range_at` —
      throwaway-engine triple verify + node/spill paddr enumeration +
      bounded key-range scan (the rollback validate + metadata-node +
      data-extent reclamation primitives).
- [ ] Concurrent dataset/snap mutation guarded against sync_commit
      retries (R31 P1-1 documented, not enforced; caller-side
      quiescence required).

## Known caveats

- **Size**: the index's tree has no bound of its own. A pool runs out of
  keys first: every dataset has at least one in the key schema, which holds
  about 160 000 ([06-keyschema.md](06-keyschema.md)).
- **R31 P1-1 contract**: callers MUST NOT mutate the index while
  `sync_commit` is in flight or between EQUORUM retries. Documented
  in `stm_sync_dataset_index` docstring; enforcement is caller-side
  (typically a single fs-writer thread).
- **Promote MVP semantics**: clone.tla::Promote MVP just clears
  `origin_snap_id`. Full snap-chain reshuffling per ARCH §8.6.2 is
  deferred (per clone.tla "OUT OF SCOPE" note). `stm_dataset_promote`
  has no fs caller (`stm_fs_promote_clone` refuses), and is unsound as
  it stands: the promoted tree still shares its origin snapshot's nodes
  and blocks, which that snapshot's delete would free, and its origin
  dataset would no longer resolve at open (OPEN-BUGS (cs)).
- **No cross-module CloneOriginPresent at load**: a corrupt UB
  could refer to a snapshot id that doesn't exist in the snapshot
  index. The dataset module's load validates structural
  invariants but doesn't query the snapshot module. The cb at
  snap-delete time enforces the spec invariant operationally; full
  static check is deferred.
