# 14 — Extent index

## Purpose

The extent index is the LOGICAL data layer between datasets and stored
bytes. For each `(dataset_id, ino)` pair, the index tracks an ordered
set of extent records mapping `[off, off+len)` byte ranges of a file
to a paddr in the pool. Reads at `(ds, ino, off)` resolve through this
index; writes mutate it (insert / overwrite / truncate / delete-file).

ARCHITECTURE §11.6 specifies the on-disk layout. P7-2 lands the in-RAM
MVP of the module against `extent.tla`'s formal model. Persistence
(per-inode Bε-tree under `ub_extent_root`) is a follow-on chunk (P7-3)
which will bump `STM_UB_VERSION` to v12.

The extent module is the bridge between:

- **Sync** (constructs the index at sync_create / sync_open;
  hydrates from `ub_extent_root`; persists every commit — P7-3).
- **Dataset** (every regular file's data lives in this index, keyed
  by the file's dataset_id + ino).
- **What only snapshots name** (extent-mutation paths that drop a live
  paddr feed each dropped paddr, with the gen it was born in, through
  `stm_snapshot_index_overwrite_block` to compose with
  `dead_tree.tla::Drop`).
- **Allocator** (the new extent's paddr is reserved upstream; the
  dropped paddrs flow back through allocator-free at sync close).

## Public API

The header `include/stratum/extent.h` carries both the Phase 4 AEAD
helpers (`stm_extent_encrypt` / `stm_extent_decrypt`) and the index
API. Both relate to extents but are independent — encrypt/decrypt
serve the data-plane payload; the index serves metadata.

### Persistence (9.7-impl-1c-v — per-dataset metadata-tree engines, v30)

```c
stm_status stm_extent_index_attach_dataset_index(idx, ds_idx);
stm_status stm_extent_index_mount_validate     (idx, devices, others, others_ctx, found);
stm_status stm_extent_index_verify             (idx);
```

At 9.7-impl-1c-v the extent module owns NO storage of its own. Each
dataset's extent records live in that dataset's per-dataset
`btree_engine` (the substrate from 9.7-impl-1c-i), resolved via the
attached `stm_dataset_index *`.

**Key layout** (17 bytes — UB v30; its numbers big-endian since v39):

```
off  size  field                       contract
 0     1   u8   STM_METAKEY_KIND_EXTENT  metakey tag (=0x04)
 1     8   be64 ino                     non-zero
 9     8   be64 file_offset             byte offset within file
```

The 24-byte `(le64 dataset_id || le64 ino || le64 offset)` form is
retired. The dataset id is now woven into the engine's AEAD
additional-data via the engine's `tree_id = dataset_id`; a
cross-dataset substitution attack fails decrypt rather than relying
on the key prefix.

**Value layout** (108 bytes — P7-CAS-11 / v21) UNCHANGED. Same
HOT/COLD discriminator + replicas + gen + origin tuple + read_count
tail.

**Retired persistence API** (pre-1c-v):
`stm_extent_index_set_storage` / `_set_crypt_ctx` / `_load_at` /
`_commit` / `_commit_flush` / `_commit_finalize` / `_commit_abort` /
`_get_root` / `_get_gen` — none of these exist post-1c-v. The
remaining commit machinery lives in the dataset_index's M-engine
cascade: `stm_dataset_index_commit_engines_{flush,finalize,abort}`
drives every PRESENT dataset's per-dataset engine in lockstep with
the dataset_index commit.

**Mount discipline**: `stm_extent_index_create(current_txg)` →
`stm_extent_index_attach_dataset_index(idx, ds_idx)` ONCE (re-attach
refused) → `stm_extent_index_mount_validate(idx, devices, others, ctx, found)` (the cross-pool
sweep that replaces what `stm_extent_index_load_at` used to do as a
single tree scan: it walks every PRESENT dataset's engine over its
EXTENT subspace via `ex_global_walk_locked`, raises current_txg =
max(write_gen) and validates NoOverlapWithinIno +
SharedReplicasAreCohabit + per-record invariants). `others` names the
data blocks that no extent record has, the cold chunks' (15-cas.md), and
they are in the same comparison: so the sync layer asks after it has
loaded the content index. `devices` has a bit for each device whose blocks
are asked: all but one that is being emptied, has left or is FAULTED. An
evacuation frees what it has copied and rewrites no record, and writes go
on to the device meanwhile, so on one that is being emptied or has left
two records may name one block and both files read by their other
replicas; and the allocator of a FAULTED one is in no commit. Once a
device that was FAULTED over a commit is mounted again and rejoined, it
is asked like any other, though its allocator missed that commit and may
have given out a block that a record names: such a pool is refused at the
next mount. It opens read-only without that device, and for writing with
the device declared dead (`stm_sync_open_dead`). A dataset whose own
walk fails with damage is marked DAMAGED and the sweep goes on without
its records; the pool mounts without the dataset (OPEN-BUGS (ca),
12-dataset "Damaged datasets"). Every later walk leaves a damaged
dataset out.

**Records that contradict each other.** Where two writes claim one block,
or two extents of a file one place, no record says which is right. A pool
that is written is refused (`found` NULL: `STM_ECORRUPT` at the first),
since the next free of one would give away what the other names. A pool
opened read-only goes on (operator vote, 2026-12-29): the comparison keeps
each stretch of blocks that more than one write claims, and only when there
is one, or an overlap, a second walk of the records says whose they are: a
hot record by its blocks, a cold one by the hash of its chunk, which
`others` gives again. `stm_extent_conflicts` has the count of the stretches
and of the files, and the first `STM_EXTENT_CONFLICTS_NAMED` files by
dataset and number. A sound mount pays nothing for it, neither memory nor a
walk. A place has no file where only snapshots, a damaged dataset or
nothing at all names it. Nothing is freed on such a mount, and each block is
checked by its tag as it is read: a file whose block another write took
answers `STM_EBADTAG` there. Where extents of one file overlap, the one that
begins first is read. A lookup elsewhere stops at the last record before
its offset, since no two overlap; here (`overlaps`) it asks all that begin
within the longest length before it. Without that a long extent would read
as a hole behind a short one within it.

No mount looks into the trees of snapshots, so a pool whose live trees are
sound may have a snapshot in which extents of one file overlap. That is found
where it is read. A lookup nearer than 128 KiB to the file's beginning sees
all records before its offset anyway. One behind that belongs to a window of
16 MiB, and no extent that begins before the window in front of it reaches
into it: so the records that begin in the two are walked once
(`ex_captured_overlaps`), up to the first two that overlap, and if there are
any, lookups in this window go back the longest length as above. The answer
is kept by the checksum of the tree's root, the file's number and the window,
in a table of 1,024 places; one that has lost its place is found again by
another walk. A walk is bounded by the two windows, whatever the size of the
file: 8,192 records where each has one block. A file read from end to end has
each record compared twice.

A node or a record that does not read is passed over, and what else begins in
the two windows is still compared: damage in one place takes no other place
away, and hides no overlap but its own. The walk says of a node that it could
not read which keys the node may have (24-btree-engine.md, "A scan past a node
that does not read"), so the offsets that are missing are known. The answer
then says that it is partial, and where the first two such places are. Lookups
in such a window go back no further than elsewhere, or each read beside a
damaged place would cost what one among overlaps does. But what did not read
may read later, and hold a long extent. So a partial answer lasts 10 s, and a
lookup whose own scan went through such a place, and met nothing that does not
read, has the window compared anew before it answers.

A lookup's own scan passes damage over as well: a record that covers the offset
is the answer, whatever does not read. Where none does, the damage is, if it
may have held one that does: anywhere in the scan where extents of the window
overlap, or where the offset is in the file's first 128 KiB, whose extents
nobody has compared; else only behind the last record that begins at or before
the offset, so that the other holes of a file with a damaged node stay holes. A
node that has only what begins behind the offset is no error for it: the hole
ends where the node may begin. For want of memory the lookup fails, and nothing
is kept.

A lookup in a live tree is first made as in a tree that reads whole, and looks
past damage only when it has met some (`ex_around_live`), by the same rules:
the mount has compared a live tree's extents, so only the last record counts
unless they overlap. The lookup without the index's lock leaves this to the
locked one. A change of the tree in a range (a write, a
truncation, a hole, a move) finds what begins before the range by the same rule
(`ex_around_live`) and ends at damage where a node that does not read may hold a
record of the range or take one of its keys: beside such a node a file is written
as it is read. A record that covers all of the range is all that the range has, so
no node is read for the keys behind its own (`alone`), and a write whose one new
record takes that key goes out, also where the record reaches over a node that does
not read. What puts records at other keys within it asks for all of them first
(`ex_range_reads_locked`): a write in several pieces, a promotion in pieces, a
migration into chunks. For a put waits at the root and meets the node only in a
commit, which then fails. Where extents overlap it ends there too when such a node may hold
one that reaches into the range. The scrub's lookup ends at any node that does
not read. `stm_extent_range_is_lost` tells the write path whether a change that
failed can ever succeed (26-fs-write-path.md). A mount leaves every node of a live
tree in memory, so all this happens only to a tree that was opened since: behind a
rollback, or in a new clone.

Live lookups run under the index's lock, and a damaged sector may cost its device
seconds at each reading. So the index keeps which files the nodes that did not read
may have records of (`damaged`: from the first to the last, for each of the last
eight datasets), for ten seconds, and begins there with the scan that passes over
what does not read; that scan takes the engine's last answer for such a node, also
for ten seconds (24-btree-engine.md). The locked lookups so read a damaged node
twice in ten seconds, not each of them; each look without the lock that comes to
it still reads it once. A node that reads again is found by the first such look, by
a write path that asks for the medium's word, or when the ten seconds are over:
until then a write there may still be refused.

**What goes live is asked first.** Nothing names a file of a snapshot, and no
mount asks its tree anything. So whatever makes that tree a live one, a clone
of it or a rollback to it, asks before it does (`stm_sync_may_go_live`) what
the next mount that writes would ask, and what no mount can see:

- Each replica of a hot record, on the devices that a mount asks, is held by its
  device's allocator, in a run at least as long as the record's. A write takes its run as one entry, so a
  shorter one at the first block is another write's, and the rest is anybody's.
- The chunk of each cold record is in the content index and has a name left.
- With this tree beside all live ones no block has two writes, a chunk's blocks
  included, and no two extents of a file one place
  (`stm_extent_index_validate_with`, which shares its body with
  `mount_validate`, but marks no dataset).
- No block of its runs is on a list for anything but this tree
  (`stm_snapshot_index_each_block`, 13-snapshot.md): an entry frees its block one
  day, under the live tree. A drop beside another record of the block makes no
  entry, only the last one does. So an entry is sound only as the word that the
  last live record of this very write went after the capture: on a list of the
  snapshot's own dataset, not from before the capture, with the record's birth.

Records of one write are no contradiction: the live file that a snapshot's
record is the twin of, a reflink, another clone. A rollback leaves out what it
takes away itself: the live tree of its dataset, and the entries of the
dataset's lists since the capture. If one of those names a block of the view it
goes without the block being freed, also in a step that a commit for room takes
on the way. No deref of the rollback takes a name that a cold record of the
view has in its chunk, where the chunk's count was short before. And of the tree
that goes only blocks written since the capture are freed: an older one that the
view does not name may be an older snapshot's. A rollback asks behind its drain and first
commit, since a drop in the drain may free what the view names; a refusal there
leaves the dataset as if the caller had committed.

A dataset that this mount has marked DAMAGED is read once more, by the root that
the pool has for it, since the next mount begins without marks; if that fails
again it is left out, and a snapshot that may be the last good one stays
clonable (vote 182). If a tree that is not marked, or a list, is on a device that
does not give it now, there is no answer, and the question ends with `STM_EIO`.
What contradicts itself is `STM_ECORRUPT`; a node or a record of the snapshot
that does not read answers with its damage, `STM_EBADTAG` among them, and want of
memory is `STM_ENOMEM`. A node of the lists that fails two readings is left out
from then on, as wherever it is met (13-snapshot.md, "Damage"): an entry that
nobody can read frees nothing.

Two things are not asked. The blocks of the tree's own nodes: a mount takes back
a free node that a snapshot names, and nothing here leaves one. And whether a
chunk has as many names as records: only that it has one. A rollback has the
view's records at hand and raises a count that is short to their number behind
the swap, as it sets the blocks' counts. A clone's records hold no name and
nobody counts them, so a clone beside a chunk whose count is short can lose it,
when other files give up the names that are left.

It costs one walk of all live extents, of the snapshot's and of all lists, and
the memory of a mount's comparison, with every call on the pool waiting, reads
too (`fs->global` is held exclusively). On GitHub's Linux machines, with the pool
in the system's cache, a clone of a snapshot of 100,000 extents took 0.13 to
0.18 s to be asked beside one live tree of as many, and 0.26 to 0.36 s beside
five; the mount of the pool with the one took 0.36 to 0.63 s. A list of 100,000
entries added nothing that one could measure. The memory is 24 bytes for each
run of the snapshot, in one piece that doubles as it grows; the leaves of the
lists are let go every 4,096 entries.

A send of a snapshot in which extents of a file overlap is refused as well: its
receiver writes one extent after the other, and the short one would drop the
long one whole. An incremental send compares all records, those that it does
not send too, since the receiver has them. A receiver refuses a stream in which
an extent begins before the end of the one before it, or whose files go back.
The files can be copied out of the snapshot.

`stm_sync_conflicts` and `stm_fs_conflicts` hand it on; stratumd says the
files by their paths (21-stratumd.md).

**UB field retirement**: `ub_extent_root` / `ub_extent_root_gen` /
`ub_extent_root_csum` stamped ZERO at v30. The `extent_csum` slot in
`compute_merkle_root` is also zero bytes. Per-dataset engine roots
are transitively covered by `main_csum` (the dataset_index tree's
root csum, which serializes each slot's
`(di_tree_root, di_root_gen, di_root_csum)` triple). Full UB field
retirement to reserved-on-the-wire happens at 1c-vi when all four
pool-global engines (inode, dirent, xattr, extent) are retired
together.

**Cross-pool walk discipline** (load-bearing new pattern):
`ex_global_walk_locked` is the single chokepoint for lookup_by_paddr
/ count / mount_validate and, in TESTING builds only, the write-time
paddr-uniqueness and cohabit oracle (below). Two-phase
implementation: phase 1 collects PRESENT dataset_ids via
`stm_dataset_iter` (the iter holds dataset_idx's internal mutex
during its callback — we CANNOT call
`stm_dataset_index_get_engine` from inside or we re-enter the same
mutex and EDEADLK abort). Phase 2 iterates the collected id buffer +
resolves + scans each engine over the EXTENT subspace
`[tag||0||0 .. tag||MAX||MAX]`. Bounded by N_datasets ×
extents-per-dataset; acceptable at small-N. A paddr→extent in-RAM
index is the forward-noted perf optimization, deferred until data
motivates.

**No write walks the pool (vote 177).** A production build's
`stm_extent_write`, `stm_extent_overwrite_pieces` and
`stm_extent_reflink` check only their own file (overlap, the new
replica sets against each other and against the records they drop).
The pool-wide paddr-in-use and cohabit scans are compiled only with
`STRATUM_BUILD_TESTING_HOOKS`, as an oracle that passes over a dataset
whose tree does not read. The allocator decides a block is free, as in
ZFS: `stm_alloc_reserve` hands out only a gap
(allocated and PENDING entries are never handed out:
`allocator.tla::NoDoubleAlloc`), and a freed block stays PENDING until
a commit past its free gen, so it returns only at a later gen
(`NoReuseInSameGen`). The AEAD nonce of a data write needs neither, for
the write has a serial (`01-crypto.md`). Every live reference holds a
count -- the write's reservation, a reflink's `stm_alloc_ref` -- or is
a clone's record of a block older than its origin snapshot, whose count
the origin's lineage holds while the clone's snapshot is held
(`sync_record_holds_count`); and a block a snapshot still names keeps
its count past the live drop (`sync_drop_paddr_locked` lists or retains
it). The scan never guarded
the nonce: `sync_write_encrypt_store` seals and stores the ciphertext
before the index insert, so the scan could only find a double
allocation after the bytes were down, and it never read snapshot
trees. Cohabit holds by construction: `stm_sync_reflink` copies its
source record and refuses a cross-dataset link (`STM_EXDEV`). Both
invariants are still checked at every mount on every build
(`ex_validate_cross_records`), and over whole runs of blocks: a record's
run is its bytes and the tag behind them, and two runs that have a block in
common have to begin at one block and be of one write. (Until December 2026
it compared the first blocks only, every record with every other.) The
walk gives a file's extents in order, so overlap is asked of the record
before; of each run it keeps 24 bytes, its first block, its length and a
digest of the write, which are then sorted. What the write-time scan cost: O(extents in the
pool) per write (`bench/bench_write_pool`), and one node gone bad after
the mount, in any dataset, failed every write and commit in the pool.

**Pre-1c-v context** (kept for historical reference; pre-1c-v
context if reading an older audit):

At 9.6-impl-4d the extent index was `btree_engine`-backed
(incremental-COW B+tree), the same persistence substrate the inode /
dirent / xattr indices used as of 9.6-impl-4b/c. The on-disk key was
24 bytes (`le64 dataset_id || le64 ino || le64 offset`); the value
shape (108 bytes / v21) is UNCHANGED at 1c-v. What changed at
9.6-impl-4d is the on-disk envelope around them: the prior
`btree_store` whole-tree-rebuild MVP became the engine's
incremental-COW B+tree (16 KiB nodes, AEAD-encrypted via the
shared crypt ctx, per-node BLAKE3 Merkle csum).

**Three-phase commit** mirrors the inode / dirent / xattr cutover.
`_commit_flush` writes the dirty root-to-leaf paths to fresh paddrs
at `target_gen` and returns the PROSPECTIVE root triple — the durable
root mirror (`idx->root_*`) is untouched until `_commit_finalize`. The
sync layer drives the trio: Phase 2 flush, then `compute_merkle_root`
on the prospective csum, then `stm_bootstrap_commit` (the single
durable-bitmap barrier covering all four engine-backed indices), then
the final UB write, then `_commit_finalize` (post-UB, infallible per
the engine contract — adopts the flushed root + deferred-frees the
superseded paddrs). Every error path between flush and finalize runs
`_commit_abort` for every engine whose flush has already succeeded —
discarding the flush(es) and reverting the in-memory tree(s) to
crash-equivalent state. A failed `stm_sync_commit` is crash-equivalent;
fs.c wedges the fs (R154 doctrine carry).

**Monolithic `_commit`** is kept for the non-sync test path
(`stm_extent_index_commit` runs the engine's single-shot
`stm_btree_engine_commit` + an internal `stm_bootstrap_commit` for
unit-test isolation); the sync layer uses the three-phase trio.

**`_load_at`**: opens the engine (lazy — no device I/O until first
descend), then `stm_btree_engine_scan` walks every record into a
mount scratch ctx. Validates each record's decode + runs
`ex_validate_cross_records` (NoOverlapWithinIno +
SharedReplicasAreCohabit: two records whose runs have a block in common
are refused, unless they are reflink-siblings: the same set of blocks
with the same first one, and the same (len, gen, serial, key_id,
origin_*); first block, gen and serial are the nonce's; a run of a cold
chunk may share no block with any other; no block of a device that is
being emptied, has left or is FAULTED is compared). Post-condition:
`current_txg` raised to `max(loaded write_gen)` per `extent.tla::BirthTxgBound`, so post-
mount Write/Overwrite cannot stamp an extent at a gen below any
persisted gen.

### Rollback reclamation (9.7-impl-4c)

```c
stm_status stm_extent_index_collect_engine_data_paddrs_at(
        idx, dataset_id, root_paddr, root_gen, root_csum[32],
        born_lo, stm_extent_paddr_cb cb, void *cb_ctx);
```

`collect_engine_data_paddrs_at` enumerates every DATA-tier
(stm_alloc-class) replica paddr a frozen tree references — the
rollback data-extent reclamation primitive. It walks the EXTENT
subspace of a THROWAWAY read-only engine opened at the triple
(delegating the open + bounded scan to
`stm_dataset_index_scan_engine_range_at` →
`stm_btree_engine_scan_range`), decodes each 108-byte value, and for
every HOT extent invokes `cb` once per replica paddr in
`paddrs[0..n_replicas)`. COLD extents are decoded + validated (a
corrupt COLD value still aborts the walk) but contribute no paddr —
their CAS-tier storage is reclaimed separately (9.7-impl-4c-ii).

`stm_fs_rollback_snapshot`'s `fs_rollback_reclaim_diverged_extents`
calls it on the pre-rollback live root with the capture as `born_lo`, so
that only blocks written since come up, and `stm_alloc_free`s those that
are not in the view (the snapshot's blocks, read in full before the swap)
— the data half of `dead_tree.tla::Rollback`'s `since`. A paddr a HOT extent reflink-shares across the
snapshot boundary is referenced by a snapshot-tree extent, so it
lands in the snapshot set and the difference excludes it. An all-zero
triple enumerates nothing (`STM_OK`, `cb` never invoked).

### Cold-extent rollback reclamation (9.7-impl-4c-ii)

```c
typedef struct {
    uint64_t ino, off;
    uint8_t  content_hash[32];
    uint64_t gen, link_gen;
} stm_extent_cold_ref;

stm_status stm_extent_index_collect_engine_cold_records_at(
        idx, dataset_id, root_paddr, root_gen, root_csum[32],
        stm_extent_cold_record_cb cb, void *cb_ctx);
```

`collect_engine_cold_records_at` is the COLD-tier sibling of
`collect_engine_data_paddrs_at`: the same throwaway-engine
EXTENT-subspace walk, but it emits one `stm_extent_cold_ref` per COLD
record (HOT extents are decoded + validated but contribute nothing).
Each record carries its logical key `(ino, off)`, its CAS
`content_hash`, and the `(gen, link_gen)` identity pair.

`stm_fs_rollback_snapshot`'s `fs_rollback_reclaim_diverged_cold` calls
it on the pre-rollback live root AND the snapshot root, then merges
the two record sets by `(ino, off)` and `stm_cas_deref`s each old-tree
COLD record that is NOT the same logical record as a snapshot-tree
record at the same key. A **per-key structural merge, not a per-hash
count subtraction**: content-defined dedup lets distinct records share
a hash, so subtracting per-hash counts would cancel a diverged record
against an unrelated snapshot record and leak the refcount. `link_gen`
— the gen at which a record entered the live extent index — is the
load-bearing identity discriminator (snapshot creation forces a
commit, so a snapshot's records all carry `link_gen ≤` the snapshot
gen while a post-snapshot diverged record carries a strictly higher
one). An all-zero triple enumerates nothing (`STM_OK`).

### Lifecycle

```c
stm_status stm_extent_index_create  (uint64_t current_txg, stm_extent_index **out);
void       stm_extent_index_close   (stm_extent_index *idx);
stm_status stm_extent_index_current_txg (idx, *out_txg);
stm_status stm_extent_index_advance_txg (idx, new_txg);
```

`_create` returns an empty index. `_advance_txg` refuses regression
(`new_txg < current_txg`); equal value is no-op.

### Mutation

```c
stm_status stm_extent_write          (idx, ds, ino, off, len, paddr, write_gen);
stm_status stm_extent_overwrite      (idx, ds, ino, off, len, new_paddr, write_gen,
                                         **out_dropped_paddrs, *out_n_dropped);
stm_status stm_extent_truncate       (idx, ds, ino, new_size,
                                         **out_dropped_paddrs, *out_n_dropped);
stm_status stm_extent_truncate_peek  (idx, ds, ino, new_size,           /* P7-12 */
                                         *out_n_extents, *out_n_replicas_total);
stm_status stm_extent_truncate_into  (idx, ds, ino, new_size,           /* P7-12 */
                                         drop_idx_buf, drop_idx_cap,
                                         paddrs_buf, paddrs_cap,
                                         *out_n_dropped);
stm_status stm_extent_delete_file    (idx, ds, ino,
                                         **out_dropped_paddrs, *out_n_dropped);
stm_status stm_extent_reflink        (idx, dst_ds, dst_ino,            /* P7-16 */
                                         dst_off, len,
                                         paddrs, n_paddrs,
                                         gen, key_id,
                                         origin_dataset_id,
                                         origin_ino, origin_off);
```

All run under an internal `PTHREAD_MUTEX_ERRORCHECK` mutex. Same
`must_lock` / `must_unlock` discipline as the snapshot module.

`stm_extent_overwrite_pieces(idx, ds, ino, pieces, n, write_gen, key_id,
**out_dropped_paddrs, *out_n_dropped)` is `Overwrite` for a write the
sync made in `n` records (`07-sb-sync.md`): the pieces lie end to end,
and together they replace every live extent of `(ds, ino)` overlapping
their union in one hold of the index lock. `Overwrite`'s checks apply
to every piece, and no block may appear in two. A failure before the
first record went answers its cause with the index unchanged; one after
answers `STM_EWEDGED`.

`Write` is the pure-insert path: refuses overlap with any live extent
of `(ds, ino)`, refuses zero len, refuses paddr already in use by a
live extent, refuses `write_gen > current_txg`.

`Overwrite` is the COW path: drops every live extent of `(ds, ino)`
overlapping `[off, off+len)`, then inserts the fresh extent. Dropped
paddrs are returned via `**out_dropped_paddrs` (caller-owned malloc'd
array; `free()` after routing each through
`stm_snapshot_index_overwrite_block`). On failure the index is
unchanged and the out-args are zeroed (`*paddrs = NULL`, `*n = 0`),
except `STM_EWEDGED`: a delete prepends a delta in the engine, which can
fail, and a failure after the new record went in (or, for a truncate or
punch, after another record went) leaves the index half changed. The
out-args then hold the blocks of the records that did go, and the sync
wedges: no commit may take the index.

`Truncate` drops every extent of `(ds, ino)` with `off ≥ new_size`.
Partial-extent shrinking (an extent CROSSING the boundary) is
handled at the sync layer by `stm_sync_truncate` (P7-9) — the
extent_index API itself remains drop-only; `stm_sync_truncate`
issues a fresh-replica re-encrypted prefix-write BEFORE invoking
the drop, so the crossing extent is dropped through
the COW path naturally. See `stm_sync_truncate` in `sync.h` for
the production POSIX-shape entry point.

`DeleteFile` drops every extent of `(ds, ino)`. Used on inode unlink.

`Truncate` and `DeleteFile` use the same out-arg shape as `Overwrite`:
caller owns the malloc'd dropped-paddr array.

**P7-16** adds the `Reflink` action — extent.tla::Reflink at the
C-impl boundary. `stm_extent_reflink(idx, dst_ds, dst_ino, dst_off,
len, paddrs, n_paddrs, gen, key_id, origin_dataset_id, origin_ino,
origin_off)` inserts a NEW extent record at `(dst_ds, dst_ino,
dst_off)` that REUSES the supplied paddr set + gen + key_id +
origin tuple. The caller (sync layer's `stm_sync_reflink`) MUST
have already bumped allocator refcounts on each paddr — this API
only inserts the record. In TESTING builds `cohabit_check_global_locked`
checks extent.tla::SharedReplicasAreCohabit at insert time: a paddr can
appear in another live record ONLY when the whole replica set, its
first block, gen, serial, key_id and origin tuple match; partial overlap or whole-
share-with-mismatched-tuple is refused with STM_EEXIST. Refusals
also include zero (dst_ds, dst_ino, origin_ds, origin_ino), zero
or invalid replica set, dst-overlap with an existing extent, and
write_gen > current_txg. The dst record's origin is CALLER-
PROVIDED so the sync layer can pass the SRC's origin (legitimate
inheritance) — passing dst's live identity instead is the buggy
"rotates origin" pattern that the spec's
`BuggyReflinkRotatesOrigin` variant + cfg models.

**P7-12** adds two paired APIs so a truncate never fails for want of a
buffer:

- `stm_extent_truncate_peek(idx, ds, ino, new_size, *out_n_extents,
  *out_n_replicas_total)` — pure read; counts past-extents + total
  replica paddrs without mutating. Returns the exact buffer sizes a
  subsequent `_into` call needs.
- `stm_extent_truncate_into(idx, ds, ino, new_size, drop_idx_buf,
  drop_idx_cap, paddrs_buf, paddrs_cap, *out_n_dropped)` — truncate
  using caller-provided pre-allocated buffers. Returns `STM_ERANGE`
  atomically (no index mutation) if either cap is insufficient, so
  `stm_sync_truncate` never fails for want of a buffer. Each record's
  delete can still fail in the engine; after the first record went that
  answers `STM_EWEDGED`.
- `stm_extent_shift_range_keys(idx, ds, ino, cutoff, delta, &torn, &moved)` -- re-keys
  every extent at or above `cutoff` by `delta` without touching its
  blocks (fallocate's COLLAPSE_RANGE and INSERT_RANGE). It deletes
  every moving record before putting any back: a put is an upsert, so a
  record landing on the key of one still to move would overwrite it,
  and that one's delete would then take the record that landed. The
  walk runs in the order of the offsets, from `cutoff` on; a cutoff that
  `delta` would move below 0 is STM_EINVAL. A failed
  delete puts back the records already taken out
  (`fs_a_range_shift_moves_every_extent_once`). A failed put leaves its
  record out of the index and sets `*out_torn`; fallocate then wedges
  the fs inside its span, so no commit makes the loss durable
  (`fs_a_range_shift_that_fails_loses_nothing_durable`). `*moved` says
  whether any record moved: a shift with nothing at or above `cutoff`
  changes nothing, and fallocate's inode update failing after it does
  not wedge.

### Read paths

```c
stm_status stm_extent_lookup_at        (idx, ds, ino, off, *out_extent);
stm_status stm_extent_lookup_by_paddr  (idx, paddr, *out_extent);
stm_status stm_extent_iter             (idx, ds, ino, cb, ctx);
stm_status stm_extent_iter_touching    (idx, ds, ino, off, end, cb, ctx);
stm_status stm_extent_count            (idx, *out_count);
stm_status stm_extent_count_for_ino    (idx, ds, ino, *out_count);
```

`iter_touching` hands out the extents that overlap `[off, end)`, in the
order of their offsets, and reads those and what lies near `off`: a write
and a truncate look with it for the COLD extents they drop.

`lookup_at` returns the extent covering `off` (any byte in `[e.off,
e.off+e.len)`) or `STM_ENOENT` for a hole. `NoOverlapWithinIno`
guarantees at most one extent matches; first match suffices.

`lookup_by_paddr` (P7-5) returns the live extent whose stored
`record.paddr` exactly equals the queried paddr — used by the
production scrub β verify-callback to resolve paddr → extent at
verify time. Live-paddr `PaddrFreshness` (the C impl's narrowing of
extent.tla's monotonic `used_paddrs`) guarantees at most one match.
Mid-extent paddrs (a paddr in `[base+1, base+nblocks)`) DO NOT match
— only the base paddr each extent record carries does. Returns
`STM_ENOENT` if no live extent has paddr == queried (a metadata
block, bootstrap region, or trailing block of a multi-block
extent — the production cb treats ENOENT as "no extent verify
path; charge to OK").

`iter` invokes `cb` once per matching extent in **off-ascending**
order. Returning false from cb terminates iteration. cb runs with the
index lock held; cb MUST NOT call back into `stm_extent_*` (deadlock
— ERRORCHECK aborts).

`iter_ds(idx, ds, cb, ctx)` walks a whole dataset, in
`(ino, off)` order. Every caller today holds `fs->global`, but the walk
is safe outside it too (`29-concurrency.md`): each attempt resolves the
engine inside an EBR pin and reads it with the concurrent scan, under the
index lock, so a rollback's swap retires the engine without waiting for
the walk, and the pin keeps it until the walk leaves, as it keeps one a
destroy or a create's unwind retires; the race tests drive all three. A
walk that fails is walked once more before its error stands: on the tree that replaced its own, or
finding the dataset gone, which answers no records, as for a dataset
absent at the start.

`ds_has_cold(idx, ds, &has)` asks whether a dataset holds a COLD record
(the login's promote, outside every fs lock) and takes no lock at all: it
reads the engine in slices, each inside its own EBR pin and a fresh
resolve, so no writer, commit or retire waits for it. A slice that fails
`STM_ECORRUPT` on an engine retired under it resolves the engine again; on
a live engine the failure stands. "None" under concurrent change may miss
a record moved behind the scan; the promote takes it up at the next
login (`29-concurrency.md`).

## Spec cross-reference

| Spec | Pins |
|---|---|
| `extent.tla` | `NoOverlapWithinIno` (load-bearing) — two distinct extents in the same `(ds, ino)` cannot cover overlapping byte ranges. `LengthPositive` — every extent has `len ≥ 1`. `BirthTxgBound` — `gen ≤ current_txg`. `AllExtentsInBounds` — `off + len` doesn't overflow the modeled file size cap (uint64 in C). `PaddrFreshness` — every extent's paddr is fresh from the allocator's perspective; the C impl narrows the spec's monotonic-only `used_paddrs` to "paddrs in current extents", which composes with `allocator.tla::NoReuseInSameGen`: what a record of this gen named is not written again before the gen commits. |
| `data_nonce.tla` | a data write's nonce is its own by its serial (`01-crypto.md`), and a record opens what lies on its block, before and after a crash. |
| `dead_tree.tla` | composed at the C-impl boundary: each dropped paddr from `Overwrite` / `Truncate` / `DeleteFile` flows through `stm_snapshot_index_overwrite_block` (which realizes `dead_tree.tla::Drop`). |
| `allocator.tla` | composed at the C-impl boundary: every paddr passed to `Write` / `Overwrite` is an allocator-fresh paddr; the allocator pins `NoReuseInSameGen`. The extent module additionally pins live-disjointness across all (ds, ino). |

SPEC-TO-CODE mapping (in `src/extent/extent_index.c`):

| Spec action / invariant | C surface |
|---|---|
| `Init` | `stm_extent_index_create` |
| `Write(ds, ino, off, len, paddr)` | `stm_extent_write` |
| `Overwrite(ds, ino, off, len, new_paddr)` | `stm_extent_overwrite` |
| `Truncate(ds, ino, new_size)` | `stm_extent_truncate` |
| `DeleteFile(ds, ino)` | `stm_extent_delete_file` |
| `AdvanceTxg` | `stm_extent_index_advance_txg` |
| `NoOverlapWithinIno` | overlap-scan in `_write` / `_overwrite` |
| `LengthPositive` | `len ≥ 1` arg check |
| `BirthTxgBound` | `write_gen ≤ current_txg` arg check |
| `PaddrFreshness` (live-paddr) | allocator (`NoDoubleAlloc`, `NoReuseInSameGen`); checked at mount and by the TESTING write oracle |

Note: `stm_extent_lookup_by_paddr` (P7-5) is a read path used by the
production scrub cb; it doesn't realize a spec action — it leverages
the live-paddr `PaddrFreshness` invariant (no two live extents share
a paddr) to return at most one match. The scrub holds no `fs->global`,
so the lookup walks each dataset's engine under an EBR pin and resolves
the engine inside it: a rollback that retires the engine mid-walk
cannot free it until the walk leaves.

Extent records are keyed by `(ds, ino, off)` and their AD binds
`(pool, ds, ino, offset, kind)`, with no inode generation. fs.c truncates
an inode's extents before it frees the inode, best-effort; a create that
is handed a reused ino (`si_gen != 0`) counts what is left under it and
truncates that too, refusing if any survives
(`fs_clean_reused_ino_locked`), so a free whose truncate failed never
hands the old file's bytes to the new one (test
`fs_create_clears_extents_a_reused_ino_still_holds`).

## On-disk encoding (v12+)

### Key (24 bytes, lexicographically sorted)

```
off  size  field
  0    8   dataset_id (le64; ≠ 0)
  8    8   ino        (le64; ≠ 0)
 16    8   offset     (le64) — byte offset within the file
```

The unified key shape places all extents in a single Bε-tree under
`ub_extent_root`. ARCH §11.6.2 specifies a per-file Bε-tree keyed
by `(ino, type, offset)`; the unified MVP here is structurally
compatible (no semantic divergence). Migration to per-file or per-
dataset trees is incremental.

### Value (96 bytes; P7-16 / v17 layout)

```
off  size  field
  0    1   kind             (u8)   — HOT; a COLD value has the chunk's hash in
                                     place of the paddrs, no replica, no serial
  1    1   n_replicas       (u8)   — 1..STM_EXTENT_MAX_REPLICAS=4
  2    6   serial           (le48) — the data write's, in the nonce (v40)
  8    8   paddr_0          (le64) — always non-zero
 16    8   paddr_1          (le64) — 0 if n_replicas < 2
 24    8   paddr_2          (le64) — 0 if n_replicas < 3
 32    8   paddr_3          (le64) — 0 if n_replicas < 4
 40    8   write_gen        (le64)
 48    4   dlen             (le32) — logical byte length
 52    4   clen_and_comp    (le32) — low 24: stored length; high 8: comp algo
 56    8   key_id           (le64) — P7-10: per-dataset DEK key_id
 64    8   origin_dataset_id (le64) — P7-16: AEAD-AD identity binding;
                                       != 0 (sentinel guard)
 72    8   origin_ino       (le64) — P7-16: AEAD-AD identity; != 0
 80    8   origin_off       (le64) — P7-16: AEAD-AD identity
 88    8   reserved         (zero) — anti-tamper; future per-extent
                                     integrity slot
```

Each extent stores up to `STM_EXTENT_MAX_REPLICAS=4` paddrs; unused
slots are zero (sentinel). `paddrs[0]` is the canonical "base" paddr
used for the AEAD nonce (with gen, serial and pool_uuid, `01-crypto.md`); other replicas
hold bytewise-identical ciphertext+tag. The decoder enforces:
n_replicas ∈ [1, 4]; paddrs[0..n) all non-zero; paddrs[n..4) all
zero; pairwise distinctness within the replica set; origin_*
sentinel-non-zero (origin_dataset_id != 0 AND origin_ino != 0);
bytes [88..95] all-zero.

`key_id` (P7-10): names which DEK in the dataset's keyschema
(`(dataset_id, key_id)`) decrypts the extent. The sync layer's
`stm_sync_write_extent` resolves the dataset's CURRENT
`(key_id, DEK)` at write time (via `keyschema_lookup_current` +
`sync_dek_find`), encrypts under the DEK, and stamps the key_id
here. `stm_sync_read_extent` reads the stamped key_id and resolves
the matching DEK — RETIRED keys remain reachable so pre-rotation
extents stay decryptable. The DEK is NOT in the AEAD nonce or AD;
the nonce stays canonical `(paddrs[0], write_gen, serial, pool_uuid)` so
the per-replica AEAD-tag check is unchanged. The pre-P7-10 always-
zero `xxh` slot at offset 56 is reused for `key_id` — a v14 pool
mounted under v15 would have `key_id=0` everywhere (semantically
"every extent decrypts under the dataset's first DEK") but v14
keyschemas don't carry per-dataset DEKs at all, so the version
check at the uberblock layer rejects the mount before the value
layer is reached.

`origin_dataset_id` / `origin_ino` / `origin_off` (P7-16): name the
(ds, ino, off) at which the AEAD ciphertext was first encrypted.
Used by AD reconstruction at read / scrub / send — both reflink-
siblings sharing the same paddrs reconstruct the SAME AEAD AD
(invariant via extent.tla::SharedReplicasAreCohabit) so the seal's
verify succeeds. For non-reflinked extents origin equals the live
(dataset_id, ino, off) — the prior write/read-path semantics are
unchanged. `stm_extent_write` / `_overwrite` stamp origin = current
(ds, ino, off); `stm_extent_reflink` inherits origin from the src
extent so siblings share. Tampering with origin requires defeating
the metadata-tree (btnode) AEAD; the field is no weaker than the
live (dataset_id, ino, off) was for non-reflinked extents. Decoder
rejects `origin_dataset_id == 0` OR `origin_ino == 0` (sentinel
guard) with STM_ECORRUPT; bytes 88..95 must be all-zero (anti-
tamper).

MVP caps:
- `len` must fit in 24 bits (≤ 0xFFFFFF; ~16 MiB-1) so both `dlen`
  and `clen` (low 24 bits of `clen_and_comp`) hold the same value
  (no compression). The runtime invariant `STM_FS_RECORDSIZE_MAX`
  (8 MiB at UB v23, P7-CAS-16; was 128 KiB at v22 and earlier) sits
  comfortably under the 24-bit on-disk limit. `_commit` refuses with
  STM_ERANGE on encoding overflow; `stm_sync_write_extent` refuses
  with STM_ERANGE on `len > STM_FS_RECORDSIZE_MAX` at write entry.
- Compression algo byte = 0 always.

### Crypt + Merkle

Same envelope as the dataset / snapshot trees: the pool's cipher under
`metadata_key`, nonce `paddr || gen || pool_uuid`, AD `pool_uuid ||
device_uuid_0`. Merkle chain via BLAKE3 over node ciphertext,
rooted at `ub_extent_root.bp_csum` and folded into
`ub_merkle_root` (P7-3 added the 6th input slot to
`compute_merkle_root` after main / alloc / snap / cas /
keyschema).

The extent tree's root carries `bp_kind = STM_BPTR_KIND_EXTENT_TREE`
(value 10; introduced for P7-3). Note the distinction from
`STM_BPTR_KIND_EXTENT = 3` which references a user-data extent
(the data-plane payload), not the metadata tree root.

### UB carve

```
3128  64   ub_extent_root      (stm_bptr; bp_kind = EXTENT_TREE)
3192   8   ub_extent_root_gen  (le64; AEAD gen at last serialize)
3200 864   ub_reserved         (was 936, shrinks by 72 bytes)
```

v11 → v12 bump gates this carve. v11 pools had `ub_reserved` at
[3128..4064) — interpretation as v12's `ub_extent_root` would
yield bp_kind = 0 (none), bp_paddr = 0 (load skips), bp_csum =
zeros (Merkle recompute mismatches). The version check refuses
v11 mounts at v12 up-front via uniform STM_EBADVERSION (existing
handler).

v12 → v13 bump (P7-6) gates the extent record value layout grow
(32B → 64B). v12 entries length-mismatch the v13 decoder; v12
mounts at v13 are refused via the same STM_EBADVERSION handler.
The UB carve is unchanged at v13 — only the extent btree's value
layout changes.

## Implementation notes

- **Storage**: the records stand in their dataset's engine tree
  ([24-btree-engine.md](24-btree-engine.md)); a mutation changes the records it
  overlaps, and a commit writes the nodes they are in.
- **Live-paddr interpretation**: extent.tla's `used_paddrs` is
  monotonic in the spec (paddrs never leave the set); the C impl
  narrows this to "paddrs in CURRENT extents" so the allocator can
  recycle paddrs cross-gen without the extent module spuriously
  refusing. Both shapes preserve the load-bearing safety property
  (no two LIVE extents share a paddr).
- **Overwrite order**: the new record is put first (replacing one at the
  same offset), then the other overlapped records are deleted, so a
  failed put changes nothing. A failed delete after the put leaves the
  new record overlapping the one not deleted; the overwrite answers
  `STM_EWEDGED` and the sync wedges, keeping the blocks the index names
  (`fs_a_write_whose_index_update_fails_part_way_commits_nothing`; before,
  the write freed them, the commit took the index and the pool no longer
  mounted).
- **Off-ascending iter**: the inode's records in key order, which is the
  order of their offsets (v39). `NoOverlapWithinIno` makes that total.
- **Truncate split (P7-9)**: `stm_extent_truncate` itself is still
  drop-only (drops fully-past-truncation extents). Production
  partial-shrink semantics live one layer up at
  `stm_sync_truncate`, which read+decrypt+re-encrypts the kept
  prefix under a fresh `(paddr_0, current_gen, serial)` AEAD nonce before
  delegating to `stm_extent_truncate` for the past-extent drop. The
  spec model is in `extent.tla::Truncate` (P7-9 refinement);
  `NoOverlapWithinIno` holds across both branches.
- **ERRORCHECK mutex + must_lock helpers**: an iter callback that
  re-enters a public extent API hits `EDEADLK`; `must_lock` aborts
  on non-zero return rather than silently corrupting state. Same
  pattern as the snapshot/dataset modules.
- **No persistence in this chunk**: P7-3 will add `stm_extent_index_*`
  set_storage / set_crypt_ctx / load_at / commit / verify per the
  alloc_roots gold-standard pattern (AEAD-encrypted btree_store with
  Merkle chain, idempotent commit via dirty flag).

## Tests

| Suite | Count | Coverage |
|---|---|---|
| `test_extent_index` | 108 | Lifecycle (create / close / advance_txg with all error paths including R34 P3-2 NULL-idx parity). Write — basic insert + lookup roundtrip; refuses zero-len, zero-args, off+len overflow, future write_gen, overlap with existing in-ino, paddr already-in-use. Overwrite — into hole returns no drops; drops one extent; drops multiple overlapping; doesn't touch other (ds, ino); refuses paddr-cycle (new_paddr equals a dropped extent); refuses paddr-collision with live extent in different (ds, ino); refuses bad args. Truncate — drops past-size extents; truncate-to-zero drops all; no drops when new_size > max extent end; doesn't touch other (ds, ino). DeleteFile — drops all in (ds, ino); idempotent on empty (ds, ino). Lookup — hole boundaries (off < extent.off, off ≥ extent.off+extent.len, off=last byte); unknown (ds, ino) returns ENOENT. Iter — returns off-ascending despite insertion order; early terminate on cb=false; filters by (ds, ino). Multi-replica write / overwrite / truncate / reflink (P7-6 / P7-16). ERRORCHECK reentry — cb-runs-under-lock smoke test. Concurrent stress — 4 workers × 256 ops each on disjoint (ds, ino) all serialize cleanly. **R34 P2-1 regression** — out-arg zeroing on `idx==NULL` early return for overwrite / truncate / delete_file. **9.7-impl-4c `collect_engine_data_paddrs_at`** (2 tests) — arg validation (NULL idx / NULL cb / dataset_id=0 / dataset-index-unattached EINVAL); all-zero "empty dataset" triple → STM_OK with cb never invoked (the real-tree walk on committed trees is covered end-to-end by `test_fs`'s rollback-reclaim integration test). **9.7-impl-4c-ii `collect_engine_cold_records_at`** (2 tests) — same arg-validation + empty-triple shape for the COLD-record collector. What a mount asks of records that share a block, field by field (`ex_validate_refuses_records_that_share_a_block_and_differ`, past the write checks by `stm_extent_put_for_test`), and the same of random sets against a comparison of all pairs (`ex_validate_answers_as_all_pairs_do`); each of its allocations refused once; what a tree said that does not read to its end is left out. The serials an encoder refuses. |
| `test_fs` | 298 | The fs-integration suite, with the binaries split from it (`test_fs_phase8`, `test_fs_write_path`, `test_fs_identity`, `test_fs_windows`, `test_fs_frag`, `test_fs_clone`) (cross-referenced here for the data-path coverage it exercises via the extent index). Extent-relevant: write/read 4 KiB roundtrip; read-hole returns zeros; write-args validation; COW-drop routing (to alloc-free without a snapshot, to the snap dead-list with one); cross-mount durability; multi-extent per ino; **9.7-impl-4c** `fs_rollback_reclaims_diverged_data_extents`; **9.7-impl-4c-ii** `fs_rollback_reclaims_diverged_cold_extents`; **9.7-impl-4c-iii** `fs_rollback_gives_back_what_only_newer_snapshots_held_cold`; **9.7-impl-4d (this chunk)** lifts the impl-4 newer-snapshot refusal and adds 6 new tests: `fs_rollback_destroys_newer_snapshot_cascade` (rolling back past a newer snap now succeeds + the newer snap is destroyed -- replaces the prior `..._refuses_when_newer_snapshot_exists` which pinned the impl-4 STM_ENOTSUPPORTED behavior); `fs_rollback_refuses_when_newer_snapshot_held` (R160 P1-1 -- pre-drain `STM_EBUSY` refusal as a true no-op; both snapshots remain PRESENT post-refusal); `fs_rollback_4d_frees_newer_snap_case_b_data_garbage` (case-(b) HOT-extent garbage in a newer snap's data dead-list IS reclaimed at rollback); `fs_rollback_4d_keeps_case_a_data_paddrs_live` (case-(a) -- a paddr in s.view that ALSO appears in a newer snap's data dead-list stays allocated; the post-rollback live tree reads through it); `fs_rollback_4d_destroys_multiple_newer_snaps` (a chain of 3 newer snaps -> all ABSENT post-rollback, target is most-recent); `fs_rollback_4d_cold_dedup_correct` (cold-tier counted subtraction -- a hash unique to the newer snap's dead-list dereffes correctly; the case-(a) hash in s.view stays at refcount 1). API-surface tests: `snapshot_collect_newer_empty_returns_ok_null` + `snapshot_collect_newer_returns_ascending_present` (ascending order, only PRESENT snaps, ABSENT slots skipped, args validation). Per-test detail lives in the fs / snapshot reference sections. |

`test_extent` (Phase 4) covers the AEAD-wrap helpers; that suite is
unrelated to the index API and stays separate.

## Status

- [x] In-RAM MVP per `extent.tla` (P7-2).
- [x] All lifecycle + mutation + read APIs.
- [x] No-overlap, length-positive, birth-txg-bound, paddr-freshness
      enforced.
- [x] ERRORCHECK mutex with must_lock contract.
- [x] Persistent storage (P7-3): `ub_extent_root` +
      `ub_extent_root_gen` carved from `ub_reserved`. Single unified
      Bε-tree keyed by (ds, ino, off); 32-byte ARCH §11.6.1 record.
      Idempotent commit + atomic shadow swap + structural validator.
      STM_UB_VERSION 11→12.
- [x] Sync wire-in (P7-3): create / open / commit / close / accessor.
- [x] Sync.c COW path integration (P7-4): `stm_sync_write_extent` /
      `stm_sync_read_extent` with full alloc.reserve + AEAD encrypt
      + bdev.write + extent_overwrite + drop-routing through
      `sync_drop_paddr_locked` (snapshot.overwrite_block → if
      free, alloc.free with device routing via stm_paddr_device).
      Composes extent.tla::Overwrite + dead_tree.tla::Drop
      + allocator.tla::Free at the C-impl boundary.
- [x] POSIX-shape `stm_fs_write` / `stm_fs_read` (P7-4): thin fs.c
      wrappers with FS_GUARD_WRITE / FS_GUARD_READ.
- [x] `stm_extent_index_advance_txg(sync->current_gen)` per sync_create
      / sync_open / sync_commit (R35 forward-looking note acted on
      in P7-4).
- [x] `stm_extent_lookup_by_paddr` (P7-5): exact-paddr lookup helper
      backing the production scrub cb's paddr→bptr resolver. O(n)
      linear scan; first match suffices by live-paddr
      `PaddrFreshness`. **P7-6: now scans each record's full
      replica set** — every paddr in `paddrs[0..n_replicas)`
      resolves to that record.
- [x] **P7-6 replica-list extension (v13)**: extent record gains
      `paddrs[STM_EXTENT_MAX_REPLICAS=4]` + `n_replicas`. On-disk
      record grows 32B → 64B. Encode/decode + structural validator
      enforce within-set distinctness (no replica appears twice in
      a record) and cross-record disjointness (extent.tla::
      LiveReplicasDisjoint). API signatures of `stm_extent_write` /
      `stm_extent_overwrite` take `(paddrs, n_paddrs)` instead of a
      single paddr. Dropped paddrs flatten across each dropped
      extent's full replica set.
- [x] **P7-9 partial-extent shrink** at `stm_sync_truncate`:
      crossing extent is read+decrypted, kept prefix re-encrypted
      under a fresh `(paddr_0, current_gen, serial)` AEAD nonce, original
      drops via the COW overwrite path (each replica gets an entry
      or is freed, as a snapshot names it or not). Spec refinement in
      `extent.tla::Truncate` adds a second branch for the
      crossing case under fresh `replicas \cap used_paddrs = {}`.
- [ ] Coalescing — quality-of-implementation; correctness preserved
      by `NoOverlapWithinIno`.
- [x] Reflinks / refcount-bump path — Phase 7 §10.4 (P7-16).
- [x] **CAS / cold-tier extents** (P7-CAS, P7-CAS-2, P7-CAS-3,
      P7-CAS-4a, P7-CAS-4b, P7-CAS-17): extent records carry a `kind`
      discriminator (HOT / COLD) and a `content_hash[32]` field for
      COLD records. New `stm_extent_write_cold` inserts a COLD record;
      new `stm_extent_migrate_to_cold` atomically swaps a HOT extent
      for ONE COLD extent at the same coordinates;
      `stm_extent_migrate_to_cold_chunked` (P7-CAS-4b) swaps a HOT
      extent for N >= 2 COLD chunks tiling the source range -- puts
      chunks[0] over the src record, then chunks[1..K-1]; `stm_extent_
      migrate_whole_ino_to_cold` (P7-CAS-17) replaces ALL HOT extents
      at (ds, ino) with K' COLD chunks tiling the
      union of the source HOT range — refuses STM_ENOTSUPPORTED for
      mixed HOT+COLD inputs (caller falls back to per-extent migrate)
      or sparse files (non-contiguous HOT extents). Each changes the
      index one record at a time: a failure after the first change
      answers `STM_EWEDGED`, and the sync wedges. Per-chunk
      descriptor `stm_extent_cold_chunk { off, len, content_hash[32] }`
      pre-validated to tile [src_off, src_off+src_len) (chunked) or
      [first_off, first_off+total_len) (whole-ino). See
      `15-cas.md` for the cold-tier index module + migration data
      plane + FastCDC sub-chunking integration + cross-extent FastCDC
      at migrate.
- [ ] Per-file or per-dataset Bε-tree partitioning — current unified
      MVP scales to small pools; production scale-out to many-inode
      pools needs partitioning.

## Known caveats

- **MVP write/read constraints (P7-4; cap lifted at P7-CAS-16)**:
  `stm_fs_write` / `_read` require `len > 0`, `len` multiple of
  4 KiB, `len ≤ STM_FS_RECORDSIZE_MAX` (8 MiB at UB v23; was
  128 KiB at v22 and earlier — see `include/stratum/fs.h`),
  `off` multiple of 4 KiB. Single-extent per
  call. Encryption uses the dataset's CURRENT DEK (P7-10): the sync
  layer resolves `(dataset_id, key_id) → DEK` via the keyschema
  sub-tree at write time, stamps `key_id` on the extent record, and
  resolves DEK by the stamped key_id at read time so RETIRED keys
  still decrypt their original extents. Reads cap at the matching
  extent's length; partial reads spanning multiple extents are
  caller-iterated.
- **Live-paddr semantics**: a paddr re-used in a future gen by the
  allocator is allowed; a paddr that's CURRENTLY in any live extent
  is refused. Callers MUST drop the old extent (via Overwrite /
  Truncate / DeleteFile) before the allocator's free path runs to
  release the paddr for cross-gen reuse.
- **Truncate doesn't split**: the simplification is in line with
  `extent.tla::Truncate`; production work needs partial-extent
  shrinking. Unblocks no immediate roadmap exit criterion; deferred.
- **24-bit length cap**: extents larger than ~16 MiB-1 bytes are
  refused at commit time (STM_ERANGE). Recordsize defaults far
  under this; the cap is essentially the on-disk `clen_and_comp`
  field's clen width. Production extension would either bump the
  on-disk format (post-v12) or add chunking.
- **No compression in MVP**: `clen_and_comp.comp = 0` always.
  Adding compression (clen ≠ dlen) would not bump the on-disk
  format — only the `clen_and_comp` field's currently-zero high
  byte would change.
- **No xxh slot in v15**: P7-10 repurposed the offset-56 slot for
  `key_id`. Adding unencrypted-extent integrity (xxhash-based)
  would need a new field carve from `ub_reserved` or another
  slot; deferred until ARCH §11.6's encryption-optional pathway
  has a documented mode flag.
