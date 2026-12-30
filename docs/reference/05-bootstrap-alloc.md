# 05 — Allocator (bootstrap pool + data area)

## Purpose

The allocator tracks every 4 KiB block on a device. Because the
allocator's own metadata (its Bε-tree of allocated ranges) needs
durable storage, Stratum v2 partitions each device into **two**
allocator regions — a small bootstrap pool for the allocator tree's
nodes and keyschema nodes, and a large data area for everything else.

```
Device layout (ARCH §5.3.1, §6.5):

  [ Label 0 | Label 1 | margin | Bootstrap pool | data area | Label 2 | Label 3 ]
  ^         ^         ^        ^                ^            ^         ^
  0         256K      512K     1 MiB            1 MiB+bpool  end-512K  end-256K
```

- **Label regions** (4 × 256 KiB): uberblock commit ring, slot 63
  reserved for pool-config mirror (future).
- **Bootstrap pool** (default `max(64 MiB, device_size / 1024)`):
  bitmap-managed, tracks 16 KiB data nodes (9.6-impl-1a; was
  128 KiB units). Hosts every tree's nodes, each a reservation of one.
- **Data area** (rest of device): tree-managed, tracks individual
  4 KiB blocks with length + refcount. Hosts extents + btree leaves
  that a filesystem actually cares about.

`end` is the device's layout size (`stm_bdev_layout_bytes`): the size its
roster entry recorded when it joined the pool, which `stm_pool_open` sets
from the roster it is given and the mount's scan reads from labels 0 and 1
(since v35, operator vote 161). A device that grew keeps its data area; the
new space stays unused. `stm_alloc_check_layout` answers whether an
allocator's data area is the one its device's layout gives, and
`stm_sync_create`, `stm_sync_open` and `stm_sync_attach_alloc` refuse one
that is not:
`STM_EINVAL` when it was opened before the layout was set on a device that
grew (it would span the tail labels), `STM_ERANGE` when the device is
smaller than its layout.

Each region is independent — bootstrap is a bitmap, data is a
Bε-tree. The split exists because the allocator tree's nodes need a
place to live BEFORE the allocator tree can track them (chicken-
and-egg). Bootstrap breaks the recursion.

The two regions are exposed through **one** handle: `stm_alloc`.

## Public API

### Lifecycle

```c
stm_status stm_alloc_create(stm_bdev *d,
                             const uint64_t pool_uuid[2],
                             const uint64_t device_uuid[2],
                             uint64_t bootstrap_size_bytes,   // 0 = ARCH default
                             stm_alloc **out);

// No I/O: whether stm_alloc_create can lay a pool out at this size
stm_status stm_alloc_check_geometry(uint64_t layout_bytes,
                                    uint64_t bootstrap_size_bytes,
                                    uint64_t *out_bootstrap_bytes);
stm_status stm_bootstrap_size_for(uint64_t layout_bytes,
                                  uint64_t bootstrap_size_bytes,
                                  uint64_t *out_size_bytes);

stm_status stm_alloc_open      (stm_bdev *d, stm_alloc **out);   // alias
stm_status stm_alloc_open_blank(stm_bdev *d, stm_alloc **out);
stm_status stm_alloc_load(stm_alloc *a, const stm_tree_image_root *root);

void stm_alloc_close(stm_alloc *a);

stm_status stm_alloc_set_crypt_ctx(stm_alloc *a,
                                   const stm_btree_crypt_ctx *cx);

// P5-3c: device-id stamping for multi-device pools
stm_status stm_alloc_set_device_id(stm_alloc *a, uint16_t device_id);
stm_status stm_alloc_get_device_id(const stm_alloc *a, uint16_t *out);
```

`stm_alloc_check_geometry` asks, with no I/O, every rule a layout must
meet: the labels' (`stm_label_offsets`), the bootstrap pool's
(`stm_bootstrap_size_for`, the rule `stm_bootstrap_create` applies) and
a data area of at least one block between the bootstrap pool and the
tail labels. `stm_alloc_create` writes nothing until it admits the
device's layout; `stm_fs_format` asks it of the size the device will
have before it resizes, and of the size it has before the label wipe,
and `stratum mkfs` asks it before it claims the volume. A refused format
leaves the device as it was, the pool a `--force` format would have
replaced included.

`stm_alloc_open_blank` returns an allocator whose data-area tree is
empty; the caller (usually `stm_sync_open`) then hydrates the tree
via `stm_alloc_load` from the root the alloc-roots object has for the
device. A load takes the place of all the handle held; one that fails
changes nothing in it.

`stm_alloc_set_crypt_ctx` is mandatory before `load` or `flush`, and
begins a session: a flush the last one left open is given up. It provides the AEAD key + UUIDs for encrypting / decrypting
tree nodes. Production callers install this from the keyschema.

### Reserve / free / commit

```c
stm_status stm_alloc_reserve(stm_alloc *a, uint64_t nblocks,
                              uint64_t hint_paddr,       // 0 = no hint
                              uint64_t *out_paddr);
stm_status stm_alloc_free   (stm_alloc *a, uint64_t paddr, uint64_t free_gen);
stm_status stm_alloc_ref    (stm_alloc *a, uint64_t paddr);
stm_status stm_alloc_flush  (stm_alloc *a, uint64_t committed_gen,
                              uint64_t leave, stm_tree_image_root *out);
stm_status stm_alloc_finalize(stm_alloc *a);
void       stm_alloc_abort  (stm_alloc *a);
void       stm_alloc_keep   (stm_alloc *a, bool durable);
```

Reserve asks the map of the free runs (below) for the first gap that fits and
inserts a tree entry with refcount=1. Free decrements refcount: on reaching 0 the entry
becomes PENDING (bitmap bit stays set, in-RAM list remembers
`free_gen`). Ref bumps refcount (future snapshot support). Flush
sweeps the PENDING entries with `free_gen < committed_gen` that no
hold keeps (below), deletes the tree entry, drops the PENDING list
record, and writes what changed in the tree since the last commit.

An armed commit sweeps no more entries than it has nodes for: it asks
what the pool may still hand it over its floor
(`stm_bootstrap_commit_spare`), takes off the `leave` nodes the caller
still needs, and measures whether every entry fits the rest beside the
tree's other changes. If not, it sorts the list by address, in place, and
takes entries in that order while they fit. Entries that share a leaf stand
side by side then, and the leaf counts once (`stm_tree_image_one_leaf`), so
a sweep takes whole leaves of them and not one entry per leaf. The next one
goes on at the address where this one stopped (`sweep_from`), round and
round, so none waits for more than one lap. The others wait for the next
commit. `stm_alloc_swept_blocks` counts what all sweeps gave back. That is why
the commit flushes the allocators after every other tree, with only the
allocator roots to come: the sweep has what the rest left, no op's claim
counts the runs that wait for one, and no commit fails over one. A flush
kept for a commit's retry sweeps nothing, for the retry must write the
same tree.

The bootstrap pool's state is the caller's to commit, right after it.
The other three end the flush, as `33-tree-image.md` has them.

### Holds (in RAM)

```c
stm_status stm_alloc_barrier_raise(stm_alloc *a, uint64_t *out_token);
stm_status stm_alloc_barrier_drop (stm_alloc *a, uint64_t token);
stm_status stm_alloc_pin          (stm_alloc *a, uint64_t paddr);
stm_status stm_alloc_unpin        (stm_alloc *a, uint64_t paddr);
uint64_t   stm_alloc_serial       (const stm_alloc *a);
uint64_t   stm_alloc_pending_unheld_blocks(const stm_alloc *a);
```

A send copies records by value outside the sync lock and reads their
blocks for as long as its handle lives; these keep those blocks from
the sweep. Neither kind changes a refcount, the tree or anything
durable: a held run stays PENDING and is swept as it would have been
without the hold, at the earliest by the later of the second commit after
its free and the first after its last hold goes; a crash drops every hold.

- A **barrier** keeps every entry that goes PENDING after it is
  raised. Each PENDING entry carries a sequence number taken under the
  allocator's lock at its free, and a barrier keeps entries at or
  above the number current when it went up. The order of the frees,
  not their `free_gen`: the evacuation paths stamp the authoritative
  gen, below the current one, and a `free_gen` test would let them past
  (`allocator_send_barrier_by_free_gen_buggy.cfg`).
- A **pin** keeps the run that starts at `paddr`, counted (two sends
  can pin one run), in a second in-RAM B-tree keyed like the
  allocation tree. A PENDING run can be pinned; a block with no run
  starting at it cannot (`STM_ENOENT`). A pin keeps whatever run starts
  there, and cannot tell the run a record named from a later write's at
  the same start.
- The serial tells a replaced allocator (a device removed and attached
  again) from the one a hold was taken on.
- `stm_alloc_pending_unheld_blocks` is what commits can
  sweep; the reclaim-on-ENOSPC gate (`fs_reclaim_due`) counts by the same
  test, so held blocks do not buy commits per refused reserve.

The send's use (`stm_sync_send_hold_begin` / `_pin` / `_settle` /
`_end`, sync.h): every attached allocator's barrier before the send
looks anything up; the collect; a pin per run the stream reads (each
HOT extent's replicas, each planned chunk's CAS replicas; a record is
held if one of its replicas is, `STM_ECORRUPT` if none is); the
barriers dropped; the pins dropped at `stm_send_close`. What makes the
barrier enough: a run goes PENDING only after the record naming it has
left every tree a send reads from (the write path drops a replaced
record then frees its blocks; a snapshot delete removes the snapshot
before a step frees what only it named; a rollback takes every newer snapshot
out of the index before it reclaims what the old tree and they held),
or in one hold of the sync lock with it. A run freed before the barrier
therefore belongs to no record the collect can find. `allocator.tla`
states this as `DeindexBeforeFree`, and its buggy cfg (a free while a
tree still names the range) breaks `SendBlocksKept`. The exceptions are
the evacuation defect (T0.89: records never rehomed) and a rejoined
device's stale allocator (T0.90): such a record names a block that may
already be swept. The send refuses it while no run starts there; once
another write has the block, the pin lands on that write's run and the
stream's tag check refuses it instead.

The hold keeps data blocks, not tree nodes (the bootstrap tier). A
walk of a live engine (`stm_extent_iter_ds`) loads nodes from disk as it
goes, holding the extent index's lock and an EBR pin throughout. The pin
keeps the engine and every node it holds in memory, even should a
retire run beside the walk (no caller walks outside `fs->global` today,
which every retire holds exclusive): the retire defers the free past
the pin and does not wait for the walk. The lock keeps nodes on disk
from being given out again: a node a commit supersedes, or one a
rollback lets go, is freed at
the gen of a commit that waits at its txg advance for that lock, so
neither that commit nor the later one that could reuse the node
finishes before the walk does. A walk begun after a swap reads the
rolled-back tree, which no tier of the rollback frees. A walk that
fails anyway is walked once more, on the tree that replaced its own.

A send reads its snapshot's nodes from disk in its collect and holds no
index lock (`stm_extent_iter_ds_at`): its
long hold (`stm_snapshot_long_hold`) keeps the snapshot's delete, the
only thing that frees those nodes, out until the walk ends, and a freed
node is given out again only by a later commit, so none of the
snapshot's nodes is reused under the walk. A snapshot deleted before
the long hold is not found (`STM_ENOENT`); a scan that fails under it
is damage or a read error, and stands. The nodes are verified against
the snapshot's root checksum, so a scan that completes read the
snapshot's own records. After the collect the send reads only data
blocks, which the pins keep.

### A commit's available view and its floor (OPEN-BUGS (bn))

The fs admits every metadata op against what device 0's bootstrap can
give the next commit (31-durability-commit.md section 31.2.3), so the
bootstrap states it exactly. Every node is a reservation of its own, so a count
of nodes says it all:

- `stm_bootstrap_avail(a, next_target_gen)`: inside an armed commit window,
  the nodes the commit may still reserve; outside one, what a commit
  targeting `next_target_gen` starts with -- a node is available when its
  bit is clear or it is PENDING below the target. A commit takes the
  clear ones first, and those the last commit freed only when none is left
  (the uberblock before that one names them still). Inside a window the count
  is kept: a reserve takes from it, and so does a node freed anew at the
  window's stamp or whose free is taken back, where it counted before. Test
  builds count afresh as the window ends. Outside a window the caller excludes
  commits, as for a reserve.
- `stm_bootstrap_commit_set_floor(a, nodes)`: a reserve that would leave
  fewer than `nodes` available refuses with `STM_ENOSPC`, before any wait for
  reuse. A floored commit (`stm_sync_commit_floored`) sets it, so a commit that
  grows metadata never takes the room a later delete needs. `_begin`,
  `_finalize` and `_cancel` reset it to 0.
- `stm_bootstrap_free_credit(a, paddrs, n, &nodes)`: what freeing the
  one-node reservations at `paddrs` (duplicates allowed) would give the
  commit after the one that frees them, beyond what it has anyway: the nodes
  allocated now and in no PENDING entry, each once. Read-only; `STM_ENOMEM`
  leaves the count 0. A snapshot rollback's admission credits its second
  commit's frees with it (31.2.3).
- `stm_bootstrap_freed_gain(a, free_gen, paddrs, n, &nodes)`: the counterpart
  after the frees, the nodes of `paddrs` now in a PENDING entry stamped
  `free_gen`. The rollback holds its credit to this once its frees are done.

A bit for each node says whether it is in a PENDING entry (`pending_map`, in
memory alone). A free walks the list only where the bit is set, to find the
entry it repeats: a commit frees thousands of nodes one by one, and the walk
for each was the square of that.

### Mount-time reconcile (#791)

```c
stm_status stm_bootstrap_reconcile_begin(stm_bootstrap *a);
stm_status stm_bootstrap_reconcile_mark (stm_bootstrap *a, uint64_t paddr,
                                          uint32_t nblocks);
stm_status stm_bootstrap_reconcile_end  (stm_bootstrap *a, uint64_t *out_freed);
void       stm_bootstrap_reconcile_abort(stm_bootstrap *a);
```

The deferred-free bitmap is 1-bit-per-node and cannot distinguish a
crash-orphaned node (the last commit's unswept PENDING, or a rolled-back
alloc whose root never reached the durable uberblock) from a live one,
and `stm_bootstrap_open` does no PENDING rebuild — so across a crash-loop
these orphans accumulate and brick the pool (#791). The fix is a mark-sweep
rooted at the durable uberblock, run once at `stm_sync_open` by the
sync-layer driver `sync_reconcile_bootstrap`:

- `begin` allocates a transient marked-bitmap.
- `mark(paddr, nblocks)` sets the `nblocks/NODE_BLOCKS` consecutive bits for
  the node at `paddr` — the span MUST match how that node was reserved,
  symmetric with `free`. A non-bootstrap paddr is ignored, so the
  driver may feed every paddr a tree walk yields. A mark also takes back the
  pending free of its range: a handle kept over an earlier session can hold
  frees of a commit the pool does not stand at (one that failed after its
  frees), or of the nodes one that answered as failed had written, which is
  the commit the mount then found.
- `end` frees every ALLOCATED-but-UNMARKED node (the orphans), reports the
  count, and the freed bits become durable on the next `stm_bootstrap_commit`.
  A node on the in-RAM pending list counts as marked: the commit past its
  `free_gen` releases it, and swept first, its entry would name a free node,
  which that commit clears again under whatever reserve took it (an alloc
  carried over to a later session's attach holds such entries; Stratum (r)
  round 2 F5). A reserve made since the last commit cannot be told from an
  orphan, so the pass runs before any.
- `abort` drops the marked-bitmap WITHOUT sweeping: the fail-safe when a mark
  pass could not complete (an incomplete mark must never free a live node).
- `end` also takes back every node a tree names that the bitmap calls free
  (`restored_nodes`): what repairs a bitmap open fell back to. A pass that
  does not complete leaves the mount going only when open confirmed its
  bitmap and the handle holds no earlier session's frees; over an
  unconfirmed one (`stm_bootstrap_bitmap_unconfirmed`) or with such frees the
  mount fails with the pass's error, since the next reserve would hand out a
  live node (o1c review round 1, F4). This covers device 0's bootstrap. The
  allocators of a multi-device pool's other devices attach after the open
  (`stm_sync_attach_alloc`); on a writable pool the attach reconciles that
  device's bootstrap before any reserve, as the open does device 0's: it
  reclaims the nodes the device's last commit freed and any a crash
  orphaned, and takes back those a bitmap its open could not confirm
  marks free (vote 153; Stratum (r) round 1 O3 reclaims on a confirmed
  one too). A pass that does not complete refuses the attach in the same two
  cases alone. The device's own alloc tree is
  all that bootstrap holds, so marking it is the complete mark; each node's
  paddr carries the device's id and is marked in the bootstrap's device-0
  form (marked as it is, reconcile_mark would pass over it and the sweep
  free the whole tree).

**Completeness is the caller's obligation**: a bootstrap-backed tree left
unwalked has its live nodes swept → corruption. The driver walks alloc +
alloc_roots + keyschema + repair_log + cas + the dataset index (and every
present dataset's content engine) + the snapshot index (and every snapshot's
captured content engine): the trees that image an index in memory from the list
of nodes each keeps (`tree_image.h`), the engines via `stm_btree_engine_walk_paddrs`. `freed > 0` on a
clean remount is EXPECTED: a clean unmount leaves its final commit's
deferred-frees unswept (no next commit), and the reconcile reclaims those dead
nodes — which is exactly the leak class.

### Inspection + cursor helpers

```c
stm_status stm_alloc_stats_get(const stm_alloc *a, stm_alloc_stats *out);
stm_status stm_alloc_lookup    (const stm_alloc *a, uint64_t paddr,
                                 uint64_t *out_len, uint32_t *out_refcount);
stm_status stm_alloc_is_allocated(const stm_alloc *a, uint64_t paddr,
                                    bool *out);
stm_status stm_alloc_get_tree_root(const stm_alloc *a,
                                     stm_tree_image_root *out);  // the last landed
stm_status stm_alloc_verify       (const stm_alloc *a);     // walk + Merkle check

// P5-4b-ii / P5-5 cursor scans
stm_status stm_alloc_first_allocated     (const stm_alloc *a, uint64_t *paddr, uint64_t *len);
stm_status stm_alloc_first_allocated_from(const stm_alloc *a,
                                             uint64_t min_start_block,
                                             uint64_t *paddr, uint64_t *len);
```

`stm_alloc_stats` fields:

- `bootstrap_size_blocks`, `bootstrap_total_nodes`,
  `bootstrap_allocated_nodes`, `bootstrap_bitmap_gen`.
- `data_first_block`, `data_last_block`, `data_total_blocks`.
- `data_allocated_blocks`, `data_pending_blocks`, `data_free_blocks`.
- `n_allocated_ranges`, `n_pending_ranges`.
- `data_dirty_reserved_blocks`, `data_avail_blocks`: what the dirty
  buffer's drains hold, and the room an ordinary allocation has left.

They are counters, kept where the tree changes, so a call costs the same
whatever the tree holds. `alloc->lock` is held while a commit writes the
tree, so the stats do not take it: every release of it (`alloc_unlock`)
copies the counters, if any changed, to a second place under a leaf mutex
that no I/O runs under, and `stm_alloc_stats_get` reads them there, all of
one moment. During a commit it answers with the state before that commit's
sweep. `stm_alloc_data_free_blocks`, `_avail_blocks` and
`_pending_blocks`, which the admission asks, take `alloc->lock` and wait the
allocator's part of a commit out: what its sweep frees is what they are asked
for. The admission asks under the sync's lock, and so does the login's promote
pass (`stm_sync_avail_blocks`), which no commit holds part way. A test
build compares the counters with the tree's entries at each load and
commit and aborts on a difference.

`stm_alloc_verify` walks every on-disk tree node, AEAD-decrypts it,
verifies the Merkle-chain bp_csum against the parent's claim. Used
by admin-invoked scrubs (future β) and regression tests.

## Implementation

### Bootstrap pool — `include/stratum/bootstrap.h` + `src/bootstrap/*.c`

Bitmap-managed allocator. The bitmap quantum is a 16-KiB **node**
(`STM_BOOTSTRAP_NODE_BLOCKS` = 4 × 4 KiB) — the COW B+tree node size
(Phase 9.6 §3.4). One bit per node. `stm_bootstrap_reserve` / `_free`
take an `nblocks` that must be a nonzero multiple of
`STM_BOOTSTRAP_NODE_BLOCKS`; the 128-KiB-btnode consumers
(the key schema and the repair log) reserve
`STM_BOOTSTRAP_UNIT_BLOCKS` = 8-node runs. Returned paddrs are
node-aligned.

On-disk layout, within the bootstrap region:

```
block 0:       header slot A   (primary)
block 1:       header slot B   (ping-pong)
blocks 2..15:  bitmap slot A   (14 × 4 KiB region)
blocks 16..29: bitmap slot B   (14 × 4 KiB region, ping-pong)
blocks 30..31: padding         (reserved)
blocks 32..35: data node 0     (16 KiB)
blocks 36..39: data node 1
...
```

- **Header** (1 block): format magic, version (`STM_BOOTSTRAP_HDR_VERSION`
  = **2** as of 9.6-impl-1a), pool_uuid, geometry (`h_data_node_blocks`
  = 4, `h_bitmap_block_count` = 14, bit-count, sizes), 256-byte
  user_data slot (layers above — e.g. alloc — stash their own state
  there for atomic commit), bitmap_gen counter, csum.
- **Bitmap** (`STM_BOOTSTRAP_BITMAP_BLOCKS` = 14 blocks): 14 × 4 KiB
  = 458752 bits = `STM_BOOTSTRAP_MAX_NODES` nodes × 16 KiB ≈ 7 GiB
  bootstrap cap. A single BLAKE3 csum covers the whole region; a torn
  write anywhere in it mismatches and the reader falls back to the
  other slot. Devices needing a larger bootstrap return
  `STM_ENOTSUPPORTED` at create until a dynamically sized bitmap lands.
- **Slot A/B ping-pong**: every *persisting* commit writes to the OTHER
  slot from the one the current state lives in, then fsyncs, then the
  header points at the new slot. Torn-write safe: either slot can
  be the authoritative one on mount based on a higher `bitmap_gen`
  (a header whose bitmap fails `h_bitmap_csum` or does not read is rejected
  and open falls back to the other pair: the R7a fallback). A header slot the
  device cannot read is treated like one that does not decode, so the other
  slot alone can open the pool. When neither header slot can be used, a slot
  at another version answers STM_EBADVERSION even beside a failed read;
  otherwise, when no header or no bitmap can be used and the device failed a
  read, open answers the device's error (STM_EIO); a header slot with no
  magic is blank, and blank or failing its checksum otherwise is
  STM_ECORRUPT (under a pool's uberblock, a missing bootstrap is damage).
  Open is sure it took the newest pair only
  when both slots decoded and the newer one's bitmap loaded;
  otherwise `stm_bootstrap_bitmap_unconfirmed` is true, the bitmap may be a
  commit older than the trees the mount takes, and the mount's reconcile must
  complete (below).
- **CF-4 B clean short-circuit**: a commit with no bitmap/user_data
  mutation since the last persisted COW AND nothing sweepable is a
  no-op — no COW, no fsync, `bitmap_gen` unchanged (the gen exists
  solely as the dual-slot tiebreak; a byte-identical re-write is
  unobservable at open). Mutators taint an atomic dirty flag
  (reserve / reconcile-sweep / set_user_data; `free` deliberately
  not — a PENDING append changes no durable state until swept).
- **CF-4 B commit-defer window** (`stm_bootstrap_commit_defer_begin`
  / `_stage` / `_finalize` / `_cancel`): inside one `stm_sync_commit`
  the N per-component `stm_bootstrap_commit` calls RECORD instead of
  COWing; the 4b-iii barrier site stages ONE (bitmap, header) pair
  into the non-live slots (its fsyncs ride the bdev barrier-defer
  window), and promotion runs only after the pool-wide data barrier
  fired. Single-COW-per-window is load-bearing: two un-barriered COWs
  would ping-pong onto BOTH pairs and a crash could tear both headers
  (unmountable). Stage-without-promote keeps failed-commit retries
  sound (the retry re-COWs into the same still-non-live pair). A
  plain `stm_bootstrap_commit` inside an armed bdev window without
  defer mode is refused `STM_EINVAL` (it would promote an undurable
  COW). See `docs/cf-4-design.md` §4 + `31-durability-commit.md`.

Deferred-free follows `allocator.tla`, with the refinement in item 3:

1. `stm_bootstrap_free(paddr, nblocks, free_gen)` — stamps PENDING
   entry. Bitmap bit stays set; in-RAM list remembers `free_gen`.
   `stm_bootstrap_unfree` drops the entry again: the mount's reconcile takes
   back the frees of the nodes it marks (above). Tests:
   `sync_multi_attach_takes_back_the_frees_of_a_failed_commit`,
   `sync_open_over_a_kept_allocator_completes_its_reconcile`.
2. `stm_bootstrap_commit(committed_gen)` — sweeps every PENDING
   with `free_gen < committed_gen`; clears bitmap bit; drops entry;
   COWs bitmap to the other slot; writes new header to the other
   header slot; fsyncs before return (fsyncs deferred to the pool
   barrier when staged inside a CF-4 B window).
3. Inside a CF-4 B window the sweep reaches the in-RAM bitmap only at
   `_finalize`, after the commit's own flushes. So a reserve that finds
   no free run first returns to the free set every PENDING entry with
   `free_gen` below the armed commit's target generation
   (`stm_bootstrap_commit_defer_begin(a, target_gen)` sets the bound)
   and retries. These are exactly the entries the commit's stage would
   sweep: freed while building a generation at or before the
   authoritative one, so no durable uberblock names them. The reuse
   happens during that commit's flush, before its uberblock, where the
   per-component commits before CF-4 B swept them. The spec does not
   have this step: its `Commit` makes a node FREE atomically with the
   uberblock that stops naming it, and FREE there also means no reader
   holds it. The generation gives the first; readers need more, because
   a commit can run beside them (CF-4 C's reclaim-on-ENOSPC commits hold
   `fs->global` SH, wait-free lookups hold no lock). So each entry
   records the EBR epoch of its free, and the reserve prefers to reuse
   an entry only once EBR would free an object retired at that moment
   (`stm_ebr_epoch_reclaimable`): it advances EBR and naps between tries
   while pinned readers hold entries back, for up to 50 ms on the
   monotonic clock (`BOOT_REUSE_WAIT_NS`), then reuses them anyway, and
   it skips the wait when even the held-back nodes could not complete a
   contiguous run of the request (decided once, on a scratch copy of the
   bitmap). The deadline is a preference, not the safety argument (vote
   22, 2026-10-26): a scan can stay pinned for hundreds of milliseconds
   (a cold readdir of 100k entries, about 410 ms) and a stopped thread
   for ever, and a hard gate then wedged the filesystem. A descent still
   pinned when its node is rewritten reads it by the (paddr, csum) its
   RAM parent holds, so the read fails the Merkle gate; every wait-free
   engine entry point then checks the engine's `publish_seq`, bumped by
   each commit finalize after it publishes and before it frees, and when
   a commit has published since the descent began a lookup restarts and a
   scan resumes after its last delivered key, from the current root,
   which never references a freed paddr (`engine_published_since` in
   `src/btree_engine/engine.c`). An unmoved count leaves the failure
   reported as corruption; the frees that skip the count are a retired
   engine's (a rollback's diverged nodes, a dataset destroy), whose
   pinned readers fall back and resolve the engine again. The same check covers the ordinary sweep's
   reuse, which has no EBR gate at all. A wait-free op resolves its
   dataset engine through `stm_dataset_index_get_engine_pinned`, which
   drops the pin while it waits for the index lock the commit cascade
   holds across every engine's node writes, so most readers leave well
   inside the deadline. Without the early reuse a commit whose COW
   needed the previous commit's retires answered `STM_ENOSPC` with most
   of the region PENDING, and the failed commit wedged the filesystem
   (`test_fs` `fs_churn_commit_reuses_retired_metadata_nodes`,
   `test_bootstrap` `bootstrap_full_reserve_reuses_settled_pending`,
   `bootstrap_early_reuse_takes_a_held_node_after_the_wait`,
   `bootstrap_early_reuse_waits_out_a_short_reader`, `test_dataset`
   `dataset_engine_get_pinned_unpins_while_waiting`, `test_btree_engine`
   `engine_lookup_concurrent_survives_a_reused_node`,
   `engine_scan_concurrent_resumes_after_a_reused_node`,
   `engine_concurrent_reports_corruption_without_a_publish`).

Caller-supplied `free_gen` and `committed_gen` are the pool's
commit gens from sync.tla. The strict-less-than criterion
(`free_gen < committed_gen`) is the spec's. `free_gen` must be the
generation whose build made the node unreferenced, never an older one:
item 3 reuses anything below the armed target before that commit's
uberblock lands, so an older stamp on a node the authoritative
uberblock still names would be overwritten live.
`stm_bootstrap_free` refuses a stamp below the last armed target.

### Data-area allocator — `src/alloc/alloc.c`

Bε-tree of allocated ranges, an `stm_btree` under the allocator's own
mutex, which every access holds. It has no lock of its own. A flush of the
whole map hands the image each record inside a scan of this tree, and the
image asks for records inside a scan of its own (to find the ones that
went, and in the check a load ends with), so a lock here and the image's
would be taken in both orders. Until 2026-12-24 it was an `stm_btree_mt`,
whose rwlock was that lock: the mutex above both kept it from ever
stopping, and ThreadSanitizer named it in four suites.

- **Key**: `u64 start_block`, big-endian-encoded (lex order = numeric
  order for `memcmp`).
- **Value**: packed `le32 length_blocks || le32 refcount`. 8 bytes.
  `refcount = 0` means PENDING.

Operations:

- **Reserve**: the first gap from the search's start on that fits, by the
  map of the free runs. Every allocation takes at least 2 blocks, and none leaves a 1-block gap: a gap of
  exactly `nblocks`, or of at least `nblocks + 2`, is taken first, and
  the first gap of `nblocks + 1` is taken whole only when nothing else
  fits and the room admits the extra block. `hint_paddr` is preferred
  when it falls in a usable gap and leaves no single block on either
  side. Insert `(start, length, refcount=1)`. Returns the paddr with
  device_id stamped in top 16 bits (P5-3c). The rule bounds a drain that
  finds no run long enough and writes pieces, each with its own tag
  (`07-sb-sync.md`): at most 2 blocks per block of data plus 1 on one
  device (only the last piece can absorb a single block), at most 3 per
  block on a mirror. The dirty buffer charges exactly that
  (`26-fs-write-path.md`).
- **Reserve up to** (`stm_alloc_reserve_upto`, with drain and net-free
  forms): the first free run of at least 2 blocks, taking up to `max`
  of it and absorbing a remainder of 1 block; `*got` says how many.
- **Unreserve** (`stm_alloc_unreserve`, `stm_alloc_unreserve_for_drain`):
  a reservation that no record names goes back free at once, not
  PENDING: one nothing was written to, or a data write's, whose nonce has
  a serial of its own (`01-crypto.md`, `data_nonce.tla`). It needs
  refcount 1, deletes the entry and gives back what the drain had in
  flight. A cold chunk's that was written to is freed with
  `stm_alloc_free` and stays PENDING until a later commit, for its nonce
  is (paddr, write_gen) alone (`allocator.tla`: `Unreserve`, guarded by
  `UnreserveChecksWritten`).
- **Pass by** (`stm_alloc_drain_pass`): from now until the next flush the
  drain's places are looked for from a mark on, behind a place that took
  no write. The first such place puts the mark right behind it; each
  further one of the row puts it as far behind itself as the row has come,
  so a bad patch of n places costs about log2(n) of them. Once the search
  has started again from the front, the mark goes from place to place, or a
  good stretch shorter than a step would be jumped in every lap. A range
  the drain wrote ends the row (`stm_alloc_drain_landed`). With nothing free
  behind the mark a request starts at the front of the area again; an exact
  one of more than 2 blocks answers `STM_ENOSPC` as long as a shorter run
  lies behind, and its caller takes pieces from there first.
  The first range placed at the mark cuts its gap: the free blocks in
  front become a run of their own (never of 1 block), which a later write
  could take as a piece no claim counted. So the caller admits one run
  first (`stm_alloc_drain_cut`); that one serves again when its range is
  given back and joins the front. With none admitted the gap across the
  mark is left out. The mark, the row and the run admitted end with the
  epoch: at a flush, a load, and at the abort by which a commit leaves a
  FAULTED device out.
- **Load**: a tree written before these rules may hold 1-block gaps and
  1-block ranges. The open counts them (an upper bound, never
  decremented) and keeps that many blocks out of the room of every
  allocation outside the drain.
- **Free**: lookup `(start)`, decrement refcount. On refcount→0,
  mark PENDING (set value's refcount to 0; keep tree entry).
- **Ref**: lookup, increment refcount.
- **Flush**: walk the PENDING list; each entry with
  `free_gen < committed_gen` and no hold goes, from the tree and from the
  list, as many as the commit has nodes for. That stands whatever becomes of
  the commit. Then write the image.

**On the disk** (v38) each device has one encrypted tree in its own bootstrap
pool, the image of the tree in RAM (`33-tree-image.md`), entry for entry. What
inserts, changes or deletes an entry (reserve, unreserve, free, ref, the sweep)
touches its key, and a flush writes the touched ones, in 16 KiB nodes. Its root
goes into the alloc-roots object, and becomes the allocator's own when the
commit lands: until then the handle answers the root before it, whose nodes are
all still there. That is the root a commit names for a FAULTED device, which it
writes nothing to. A device no commit has landed with leaves the roots.

### The map of the free runs — `src/alloc/free_map.c`

Reserve takes the first gap that fits, and the entries in front of it are many on a
pool that has been used. Until 2026-12-30 it read them all, at some 9 ns each, for
every extent written. `stm_free_map` finds the same gap in O(log n), and is asked again of the tree (below).

The data area is cut into regions of 2^k blocks, k at least 10, and no more than
65,536 of them. Over the regions stands a binary tree in one array. A node says of its
blocks how many are free at its two edges, and of the free runs that touch neither
edge the longest, whether there is one of 1 block less, and how many: a node follows
from its two halves, and all of it is exact. A search goes down to the first region
that has what is wanted and reads that region's entries. Of the others it reads at
most the one it begins inside of.

- The entries stay the allocator's, in its tree. A change of one (an insert, an
  unreserve, a sweep) marks its region (`stm_free_map_taken`, `_given`); the next
  question reads the marked regions anew, through `stm_btree_scan` over their keys.
  A load marks all (`stm_free_map_reset`), so the first question after a mount reads
  every entry twice, once for the covers and once for its region. An entry that does not decode is `STM_ECORRUPT` there.
- `cover` holds, for each region, how far an entry that begins before it reaches into
  it. So a region is read without the entries in front of it.
- The rule of the gaps asks for a gap of n blocks, or of n + 2 or more; of n + 1 only
  when no other fits. A node answers that for every n: its longest run is wanted
  itself, unless it has just n + 1 blocks, and then it matters alone whether there is
  one of 1 block less. So the search goes into no region in vain, however many gaps of
  n + 1 there are.
- Each gap that has a wanted length is taken, so one search finds the place, and a
  second one the gap of n + 1 where that is all there is.
- The map takes its memory when the allocator is opened, some 7 MB at the most (28 KB for a data area of 1 GiB), and no
  change of it can fail.
- `stm_alloc_free_runs` and the join of an unreserve are answered by it as well.
- The place that a search finds is asked of the tree as well before it is given out. An entry
  that begins anywhere in it is `STM_ECORRUPT`, and so is one in front of it that reaches in:
  then the map is wrong, and nothing is written. The last range in front is looked for in steps
  of 64 blocks, 128 and so on, so this reads the ranges in twice the distance to where that one
  begins: a few beside others, more behind a long one, and all that is near a place far inside a
  free run (the drain asks for one a pass).

A test build runs the old walk beside every search and stops where the two differ, and
compares the count of the runs at each commit and load. So the timing of a test build
says nothing of a daemon's.

Measured on three of GitHub's Linux machines, on each of them the version before and this
one in turn, twice, with that walk left out: 100,000 extents of one block written into 100
files, a commit behind each file.

| | before | with the map |
|---|---|---|
| all 100 files | 29 to 56 s | 8 to 13 s |
| the commit of 1,000 new extents, beside 99,000 | 0.63 to 0.98 s | 0.08 to 0.12 s |
| the commits of 10,000 extents written anew | 3.1 to 5.8 s | 0.77 to 1.05 s |
| a mount, the median of 24, by machine | 0.23, 0.29, 0.33 s | 0.23, 0.28, 0.34 s |

On each machine the whole takes a third to a fifth of the time. A mount takes the same, and so
does the first commit on an empty pool (0.06 to 0.09 s but for one machine, where it swung
from 0.09 to 0.52 s with both). 60 files took 18 to 20 s before and 3.5 to 6.4 s with the map.

### Accel (chunk 4c)

An in-RAM SDArray + parallel length array accelerates
`stm_alloc_is_allocated` from O(log n) tree traversal to O(log n)
rank/select on a bit-packed array. Maintained lazily — if a
reserve or free happens, the accel is marked dirty; the next
`is_allocated` call rebuilds it, which reads every range. `stm_alloc_lookup` never does: it asks the xor filter
only while it is fresh, and the tree otherwise, since a write looks up each
block it drops.

Alloc internals (`src/alloc/alloc.c`) expose an
`accel_ensure_fresh_locked` helper that's called inside the
inspection functions.

### Device-id stamping (P5-3c)

Multi-device pools run one `stm_alloc` per device. Each one stamps
its `device_id` into the top 16 bits of every reserved paddr and
validates it on free / ref / lookup. The device_id must be set
BEFORE any reserve (enforced by `stm_alloc_set_device_id` returning
`STM_EBUSY` if the tree is dirty or already loaded) so the returned-
paddr stream is internally consistent.

R15 F1: metadata nonce uniqueness depends on `(paddr, gen)` being
unique across devices. With device_id in top 16 bits, two per-device
allocators reserving the same offset produce distinct paddrs →
distinct nonces. `metadata_nonce.tla` pins this; its buggy config
(`DeviceStampPaddrs = FALSE`) demonstrates the pre-fix collision at
depth 5.

### Allocator-roots object — `include/stratum/alloc_roots.h` + `src/alloc_roots/alloc_roots.c`

The index of the devices' allocator-tree roots (P5-3b): one record a device,
keyed by `be16 device_id`, valued `le64 paddr || uint8 csum[32] || le64 gen`
(48 bytes, P5-3c). `gen` is the generation the device's tree was sealed under,
older than the pool's when a commit found nothing to write in it. In memory it
is an array of 64 records; on the disk it is an image (`33-tree-image.md`), at
most two 16 KiB leaves under a root for 64 devices.

It lives in device 0's bootstrap pool, and `ub_alloc_root` points at it (kind
`STM_BPTR_KIND_ALLOC_ROOTS`; a mount refuses another kind, STM_ECORRUPT). A
mount loads the index, then device 0's allocator tree by its record; the other
devices' trees load when their allocators attach. A record of another length,
of a device id past the pool's most, or without a root ends the load with
STM_ECORRUPT, and the index keeps what it held.

A commit calls `stm_alloc_roots_set` for each device, `_flush` after the last
allocator, and `_finalize` once the final uberblock has its quorum; a commit
that fails calls `_abort`, and the next one writes the same records again. A
root that did not change is no change, so a commit that finds every allocator
as it was answers the tree it has and writes nothing: `ContentQuorumAtGen` of
quorum.tla across retries.

## Spec cross-reference

| Spec | Pins |
|---|---|
| `allocator.tla` | Refcount + deferred-free state machine (`NoReuseInSameGen`, `PendingSweepCriterion`, `NoOrphanOnCommit`). Proves that a paddr freed at gen G cannot be re-reserved before a commit at gen > G completes. `SendBlocksKept`: no range a send collected goes FREE before it ends (barrier, then pins); three buggy cfgs drop each part. |
| `metadata_nonce.tla` | Per-device paddr-stamping under a shared metadata_key. Fixed config (DeviceStampPaddrs=TRUE, the R15 fix) clean at 51939 states. |

## Tests

| Suite | Count | Coverage |
|---|---|---|
| `test_bootstrap` | 49 | Bootstrap-pool format (v2), open-roundtrip, node- and 8-node-unit reserve/free/commit, bitmap ping-pong, torn-write recovery (incl. a flip in the last block of the 14-block region), capacity boundaries, the widened bitmap region carrying a >32768-node pool (high-index bit round-trip), and `STM_ENOTSUPPORTED` past `STM_BOOTSTRAP_MAX_NODES`; the mount-time reconcile frees unmarked nodes, keeps marked runs whole, and keeps a pending free's node allocated for the commit that releases it (control: not freed, the node is an orphan and swept); a free taken back leaves its range allocated, and no other; a mark takes back the free of what it marks. |
| `test_alloc` | 81 | The geometry check against `stm_alloc_create` at each rule's edge (a refused create leaves the device's bytes alone); tree insertion order, gap-scan reserve, free-then-pending, commit-sweeps-pending, refcount transitions, double-free rejected, full-tree scan, stats, accel is_allocated consistency, device_id stamping, set_device_id-refused-after-reserve, first_allocated + first_allocated_from basic cases, corrupt-tree-entry -> STM_ECORRUPT, **first_allocated_from boundary cases** (R20 P3-2 close: NULL args; `min_start_block >= 2^48` -> STM_EINVAL; empty tree; inclusive lower bound at exact start_block; cursor past end-of-range -> next entry; cursor mid-range -> next entry by start_block; PENDING-skip; cursor below first entry returns leftmost). A load replaces the content, the list and the counters of the handle, forgets the whole runs it had reserved, and changes nothing when it fails, at an entry that cannot be right too. The tree on the disk: each kind of change alone in its commit, with every entry compared after it; a flush given up leaves the tree before. |
| `test_free_map` | 7 | The map against the blocks themselves, over random changes: the first run of each wanted length from each place on, the run of a block, the count; runs that go over many regions; how few regions a search reads; an area of 2^40 blocks; an empty area, one block, a source that fails. |
| `test_alloc_roots` | 7 | Records in memory; for every pool size, what a commit wrote the next mount reads, and no commit takes more nodes than was reckoned; only a change is written, each field counting; a device that left is gone, but not before the commit lands; a tree of another checksum, generation or key is refused and the index keeps what it held; forged records. |
| `test_sync_multi` (indirectly) | — | Exercises `stm_alloc_set_device_id`, multi-alloc attach, roots-object load, mirror reservation across devices. |

## Status

- [x] Bootstrap pool create / open / format / reserve / free /
      commit / COW bitmap / torn-write-safe headers.
- [x] 16-KiB node granularity + 14-block bitmap region
      (9.6-impl-1a; on-disk header format v2, ≈ 7 GiB pool cap).
- [x] Data-area tree reserve / free / ref / commit / stats /
      lookup / is_allocated / scan.
- [x] The tree on the disk, an image on the engine (AEAD + Merkle, v38).
- [x] Device_id stamping (P5-3c).
- [x] Alloc-roots object (P5-3b + P5-3c per-tree-gen).
- [x] Cursor scans for evacuation + scrub
      (`first_allocated`, `first_allocated_from`).
- [ ] **Dynamically sized bitmap**: return `STM_ENOTSUPPORTED`
      today when the bootstrap pool exceeds `STM_BOOTSTRAP_MAX_NODES`
      (458752 nodes ≈ 7 GiB). Needed for >7 TiB devices at the
      default sizing, or a larger metadata-tree-node footprint.
      Known-bounded extension; no spec change.
- [ ] **Slot reclamation** for evacuated device roster slots.
      Today's REMOVED slots stay tombstoned (burned-UUID tracking).
      Future work when add/remove cycle count becomes interesting.
- [ ] **Partial-free streaming** for large evacuation ranges
      (>4 MiB). Today returns `STM_ENOTSUPPORTED`. Phase 6 extent-
      manager refactor may subsume.

## Known caveats

- **A region with very many entries** is read whole at each search that ends in it
  after a change. On devices of more than 65,536 regions of 4 MiB (256 GiB) a region
  grows with the device: at 16 TiB it has 65,536 blocks, 256 MiB, and at the worst
  half as many entries.
- **Bootstrap size is frozen at format time.** Growing the
  bootstrap pool later would require an on-disk migration path;
  not planned.
- **Tree persistence is two-phase**: `stm_alloc_flush` writes the
  tree's new nodes, and the bootstrap bitmap, which owns their paddrs,
  goes out after it. A crash between them
  leaks bootstrap bits (orphan) but does NOT corrupt — the next
  mount picks the previous tree + previous bitmap. R7d P0-2 flagged
  this as known-bounded leak; **the #791 mount-time reconcile (see
  "Mount-time reconcile" above) now reclaims these orphans on every
  mount**, so they no longer accumulate across a crash-loop (which
  otherwise bricked the pool — #791).
- **`stm_alloc_verify` requires `set_crypt_ctx`** — no admin-scrub
  path without the key. Future: a key-aware scrub that pulls the
  key from a keyfile or janus.
