# 31 — Durability + the commit path

As-built reference for Stratum's durability machinery: the transaction commit
(`stm_sync_commit`), the write-ordering barriers, the redundant-superblock
torn-write defense, the block-device flush primitive, and crash consistency.
Written for **Stratum Stabilization Area G** (durability under load:
commit / sync / fsync). Companion to `07-sb-sync.md` (superblock + sync state)
and `28-bdev-error-recovery.md` (the bdev failed-latch + recovery).

---

## 31.1 Purpose

A Stratum commit makes every in-RAM mutation since the last commit **durable
and atomic**: after a power loss at any instant, a remount observes either the
full prior committed state or the full new committed state — never a torn mix.
The 9P `Tsync` (and a clean unmount) map to a pool-wide commit; there is no
per-file fsync at v1.0 (31.6).

Two properties define correctness (both proven by `tests/test_durability.c`):

- **Durability** — a committed write is present + byte-exact after a crash.
- **Atomicity** — an uncommitted write rolls back; a power-cut at any point in
  a commit leaves exactly the old XOR exactly the new content.

---

## 31.2 The commit path — `stm_sync_commit` (`src/sync/sync.c`)

The commit is a **two-phase, copy-on-write checkpoint** (the fresh-pool case
collapses to one phase) with **exactly two durability barriers** (CF-4 B,
`docs/cf-4-design.md`). Sequence for an established pool (`auth_gen > 0`),
target gen `G = auth + 2`:

1. **Build the reservation prototype** (`reservation_gen = auth + 1`) — a copy
   of the previous authoritative uberblock with the gen bumped (content from
   the pre-flush mirrors, which phase 2 never mutates). Written in step 5.
2. **Arm the CF-4 B defer windows**: the bdev barrier-defer window on every
   pool device (fsyncs record "pending" instead of flushing) + the bootstrap
   commit-defer window on every attached alloc's bootstrap (the per-component
   `stm_bootstrap_commit` calls RECORD instead of COWing).
3. **Flush all metadata** at `G` (unchanged content + order):
   - keyschema commit
   - CAS auto-GC sweep (frees expired content-addressed entries)
   - per-device alloc flush (writes what changed in the allocator tree), then
     that device's bootstrap commit, which records into the window
   - alloc-roots, per-dataset M-engine cascade flush (inode / dirent / xattr /
     extent records — folded into `main_csum` since v30), dataset / snapshot /
     CAS / repair-log index flushes. The key schema was flushed first.
4. **Merkle root + the final-UB prototype + the clean check** — if the
   would-be final UB is content-identical (mod `ub_gen`/`ub_txg`/
   `ub_final_gen`) to the last UB this session durably wrote, the
   commit returns `STM_OK` **writing nothing**: no reservation, no COW, no
   barrier, gens unchanged (31.2.1, which names the one exception).
5. **Reservation UB write** to every device under quorum (fsyncs deferred).
   This is the **rollback target** if the rest of the commit fails.
6. **The staged bootstrap COW** — ONE (bitmap, header) slot-pair write per
   bootstrap into the NON-live slots (`stm_bootstrap_commit_defer_stage`;
   fsyncs deferred; no in-RAM promotion yet).
7. **THE data barrier** — `stm_bdev_barrier_defer_end` per device: one real
   flush that makes the reservation + the staged pair + every phase-3 node
   write durable, strictly before the final UB write. Then the staged
   bootstrap state promotes (`_defer_finalize`: live-slot swap + pending
   sweep + dirty-taint clear).
8. **The commit point** — write the final UB at gen `G` to every device +
   **fsync** (`stm_sb_label_write` → `stm_bdev_write` + `stm_bdev_fsync`,
   real — the window is disarmed), under quorum.
9. **Post-commit** — engines finalize; advance the in-RAM `auth_gen` /
   `current_gen` / root pointers under `s->lock`; stash the final prototype
   for the next commit's clean check.

Every error exit inside the armed region routes through one ladder that
cancels both defer layers **without issuing barriers** — fail-closed: the
final UB never landed, COW discipline keeps the auth state intact, and the
fs wedges per R154 wherever an engine flushed. The bootstrap cancel keeps
the dirty taint and never promotes, so a retry re-COWs into the same
still-non-live pair (regression: `sync_cf4b_inject_fail_then_retry`, an
injected-failure sweep over every device op with in-process retries). A retry
after a write that failed can be acknowledged; after a data barrier that failed
none is on that handle (OPEN-BUGS (ev)), since no later flush tells what the
failed one lost.

The durability hinge is the ordering **{all data + bitmap + header +
reservation durable} → {final UB durable}** — one barrier instead of ~8,
same invariant:

- Crash before the barrier → any SUBSET of the un-barriered writes may be
  durable: new nodes are unreferenced COW blocks; the staged bootstrap pair
  is torn-detected by the header's bitmap csum (open falls back to the live
  pair — R7a); a whole staged pair mounted with the old UB is the bounded
  case-A leak; the reservation is self-csummed and content-equals the auth
  UB. Every combination mounts to the auth state.
- Crash after the barrier, before the final UB → the previous authoritative
  UB is still the highest-gen valid one; the new metadata nodes are
  unreferenced garbage, reclaimed by the next mount's mark-and-sweep.
- Crash after the final UB fsync → the new tree is live; every node it
  references was made durable at the barrier.

### 31.2.1 The clean-commit short-circuit

`stm_sync` stashes the shared (device-0-normalized) prototype of the last UB
it durably wrote. A commit whose would-be prototype is byte-identical outside
three masked fields — `ub_gen` + `ub_txg` (the monotone counters) and
`ub_final_gen` (a final's own generation, which says that it is one) — skips
ALL I/O and does NOT advance gens (in-RAM auth state
keeps equaling durable state). Structural consequence: any durable-relevant
activity (a tree write, a CAS-GC/PENDING sweep via the alloc tree, a roster
change, a scrub-cursor push) changes a compared byte and defeats the skip —
no flag plumbing. The one thing asked beside the bytes is whether damage of the
snapshots' lists was found since the last commit
(`stm_snapshot_index_wants_commit`): that commit writes, with the same content,
for a step takes the damaged node out only once the device has taken a commit
after the find (13-snapshot.md, "Damage"). One deliberate composition delta (CF-4 B audit F2): the
BOOTSTRAP-tier pending sweep is invisible to the UB (the bootstrap is
self-rooted), so a commit whose only pending work is sweeping the previous
commit's node retires IS skipped — those bits stay SET on disk until the
next UB-dirty commit or the next mount's #791 reconcile. That commit cannot
sweep them before its own flushes (promotion follows the barrier), so a
reserve that finds the region full reuses them inside it, once no EBR
reader can still reach them (`05-bootstrap-alloc.md`, the deferred-free
list, item 3); before that, a near-full region answered `STM_ENOSPC`
there and the failed commit wedged the filesystem. The stash starts invalid at
open, so a session's first commit always writes. Deliberate semantics
change: gen-age is now REAL-commit count (a quiescent pool does not age;
the CAS `min_age_txgs` policy ages with activity) — and a caller of the
raw `stm_fs_free`/`stm_alloc_free` API who stamps `free_gen ==
current_gen` on an otherwise-quiescent pool defers that free's durability
to the next mutating commit (gens frozen ⇒ the strict-less-than sweep
never fires; no production path does this — every in-tree free rides
dirt or stamps `auth_gen`). The engine pending windows opened by the flush
are closed by FINALIZE on the clean path (a clean engine flush keeps its
prior root triple; abort would drop the resident memtree).

A failed `stm_sync_commit` **wedges** the fs (`stm_fs_commit`, R154 P2-1): the
inode engine's three-phase abort drops the in-RAM tree, so an in-process retry
would silently commit the reverted-to-previous-durable state. The wedge refuses
the retry with `STM_EWEDGED` (regression: `test_crash_inject.c::r154_*`).

### 31.2.2 Deferred block reclaim + reclaim-on-ENOSPC (CF-4 C)

An extent unlink / rmdir / overwriting-rename / truncate-shrink frees the
file's data blocks: the free stamps each block `free_gen = current_gen = G`
and moves it to the allocator's PENDING list (refcount 0). The sweep that
returns PENDING to FREE runs inside `stm_alloc_flush` under the strict
`free_gen < committed_gen` predicate (R50 P2-1 crash-safety — a freed block is
reusable only once a generation ≥ G is durable). So reclaiming G within a
session needs a commit at a gen > G.

Pre-CF-4-C, the three inode-*free* paths (`fs_unlink_inode_and_dirent`,
`stm_fs_unlink_anon`, `stm_fs_rename` overwrite) fired an eager **double-commit**
(`fs_post_inode_free_reclaim_locked`) at unlink to reclaim immediately — one
commit to make UB-gen-G durable, a second at G+2 to sweep. That was **the**
cost of the go-build `$WORK` cleanup: 222 extent unlinks = 444 commits, 3.2 s
(Thylacine #374). truncate-shrink and COW-overwrite already DEFERRED (no eager
reclaim), so the eager double-commit was the inconsistent special case, and
there was no reclaim-on-ENOSPC backstop anywhere (truncate/overwrite-then-
rewrite near-full-no-commit was a latent ENOSPC gap).

CF-4 C removes the eager double-commit and defers all three: freed blocks stay
PENDING (crash-safe — #791 mount reconcile rebuilds `pending_head`; any later
commit's sweep reclaims), returning to FREE either **lazily** at the next
commit (which rides a commit that was happening anyway) or **on demand** via a
reserve-path backstop. `fs_reclaim_on_enospc_locked`: when a data reserve
returns `STM_ENOSPC` and something is due (`fs_reclaim_due`), it runs one
round: a commit that sweeps some of the PENDING, or, where the frees were not
durable yet, the one after it. The caller then tries the reserve again
(`fs_try_reclaiming`) and asks for another round if it is still refused: a sweep
takes the nodes its commit has left (05-bootstrap-alloc.md), so where the metadata
area is nearly full a round is not all of them, and the op waits for no more
rounds than it needs. Due are blocks that are pending
(`stm_sync_pending_freed_by`), what deleted snapshots owe, and cold chunks
without a reference (`stm_cas_unreferenced_before`): a deleted cold file's blocks are
neither free nor pending until a commit's sweep takes the chunks out of the CAS
index, so a round's first commit makes them pending and its second frees them.
Of what is pending, the reservations given up (`stm_alloc_free_unnamed`), as where a
device refused the place, are room to a try that the pool refused
(`fs_the_places_a_device_refused_are_room_to_a_full_pool`). Neither they nor this
generation's chunks without a reference are due to a try that a device had no room for: it
may have left them itself, and would bring on commits into that device
(`stm_sync_pending_named_by`, 26-fs-write-path.md).
With none of it due, the room may be held by what peers have buffered: an
overwrite's old blocks are in use until its bytes are written out, and a small write
into a hole is charged more blocks than its drain takes. So an op writes the buffer
out, once, looks again, and tries again also where that freed nothing but the charge.
One that fails leaves its ranges buffered and still gave back the charges of those that
went, so the op tries once more, with no round: a round drains first and commits nothing
over a drain that fails, nor does it wedge the fs for one. However many fail, the room
their bytes need stays theirs (26-fs-write-path.md). With nothing
due after that it retries only if
another op committed since the try began (`fs_since`): of two writers refused
together, one's reclaim makes the room of both. A commit that still runs has swept
already, so nothing is pending, and counts only at its end: the op waits for it
(`fs->txn`) before it says that nobody committed. A commit of the op's own does
not count, for it came before the op's last asking. Another's commit may leave pending
what was freed beside it, so the op looks again after it: what is due by then keeps it
going for one more round. It ends: an op waits for the
runs freed by its first round's generation that no hold keeps
(`stm_sync_pending_freed_by`), not for what others free later, and the sweep, which
goes on where it last stopped, comes to each within one lap; a round that sweeps
nothing is the last. What deleted snapshots owe is due as well (§31.2.3): a round
takes a step of it, and what the step frees is swept by the next. A round whose first
commit swept but had no room for a step commits once more, in an epoch that holds
nothing else and so has it. What is owed keeps a round due only where one took a step: a
step that fails with all that room will fail again, and with other ops freeing blocks
beside it the op would commit without end. A reserve
refused with nothing due any more met a pool that is full, or a device that is (26,
"A device can also have no room itself"). Wired at every data-reserve
choke: `fs_flush_ino_locked` / `fs_flush_all_locked` (the buffer drain — covers
buffered writes + the pre-flush of reflink/cfr/migrate/promote/truncate + the
commit flush), the direct `stm_fs_write` paths, the inline→extent transitions,
and the migrate/promote tier reserves. (reflink + cfr share existing blocks —
no new data reserve — so need no backstop. `stm_fs_reserve` — the raw
data-reserve API, test-only, no production caller — is also wrapped for
uniformity, CF-4 C audit F1.) A failed reclaim commit is crash-equivalent ⇒ it
wedges in place (`fs_mark_wedged_locked`, a monotone release-store safe under
either lock mode). Every fs wedge also wedges the sync (`stm_sync_mark_wedged`,
under `s->lock`), and that latch is what stops the reclaim after another op
wedged: the reclaiming op passed its wedge check before the wedge (it was
waiting on a pin the wedging rename held), so only `stm_sync_commit`'s own
refusal keeps it from making the half-undone state durable. NOTE that metadata and data draw from **disjoint** pools
(B-tree engine nodes + the alloc-tree's own COW nodes come from the bootstrap
bitmap via `stm_bootstrap_reserve`; only file-data extents come from the data
`stm_alloc_reserve`), so a data-full pool holding deferred DATA pending can
never starve a metadata commit's engine flush — the fsync path cannot wedge on
deferred data (CF-4 C audit, the withdrawn concern).

fsync-ENOSPC durability nuance (CF-4 C audit F2): the flush-internal reclaim
pops+commits successfully-drained runs before it retries, so a `stm_fs_commit`
that still returns `STM_ENOSPC` (a full pool, or a full device) leaves the
drained-so-far runs **durable** — a torn-partial file (si_size set at
write-time, only part of the extents durable → sparse holes past the drained
prefix) is exposed on a crash after such a failed fsync. This is POSIX-legal
(a failed fsync grants no durability guarantee) and is a deliberate consequence
of moving the reclaim into the drain; pre-CF-4-C a flush-ENOSPC committed
nothing (the buffer stayed intact for retry).

Deliberate semantics change (documented, POSIX-correct): unlink no longer
commits, so it is no longer durable-without-fsync and no longer advances the
generation — aligned with every other lazy-durable mutation and with 31.2.1's
"gen-age = real-commit count". Freed space is visible in
`stm_fs_stats.data_pending_blocks` longer (the ZFS `freeing` shape). A
round's commits run under whatever `fs->global` mode the reserving op holds (SH
for the per-inode write/truncate/migrate/promote paths, EX for commit). Under
SH it runs beside other ops, so it first takes `fs->txn` EX, which waits for
every writer's {insert or extent; iset} span, every namespace op's mutations
and every data op's extent change + inode update to finish and holds off new
ones (29-concurrency.md section 29.6): its commit lands between two ops'
steps, never inside one, so a rename or an insert range it races is durable
whole or not at all. Design: `docs/cf-4c-design.md`. SOTA parallels:
Btrfs pinned-extents + delayed-refs + `flush_space`→`COMMIT_TRANS`; ZFS
`ms_defer` 2-txg deferral + `async_destroy`; WAFL consistency-point deferral.

### 31.2.3 Metadata admission: no commit fails for space (OPEN-BUGS (bn))

Every metadata tree (each dataset's engine, and the images of an index in
memory, 33-tree-image.md: allocator roots, datasets, snapshots, CAS index,
allocator, key schema, repair log) reserves its nodes from device 0's
bootstrap pool, 16 KiB each and one at a time. Until 2026-12 the seven were
written whole at every commit, in units of eight nodes, and the admission
counted units and aligned groups beside nodes. A
commit that cannot reserve fails, and a failed commit is crash-equivalent
(R154): the filesystem wedges until remount. So no op may leave the next
commit owing more than the pool holds. `src/fs/fs.c` admits every op
before it mutates, against a sound bound on what the next commit writes.

**The invariants** (stated here; the code comments name them where they
lean on them):

| | |
|---|---|
| INV-1 | A commit never fails for space on device 0's bootstrap once its ops were admitted. |
| INV-2 | After any committed state reached by admitted ops, a minimal delete is admissible: a full area can always be cut down. |
| INV-3 | `stm_btree_engine_commit_bound(debt, claim)` is at least the nodes the engine's commit writes, for every tree the engine's API builds (both write paths refuse a key over `STM_BTNODE_MSG_KEY_MAX`, so a leaf split promotes no longer key than the bound prices) and every claim; `stm_btree_engine_debt_after` bounds the post-commit shape (24-btree-engine.md). |
| INV-4 | An admitted op is never refused later in its span, and an op refused with `STM_ENOSPC` has mutated nothing -- three stated exceptions below. |
| INV-5 | The allocator's view (available nodes) never overstates what a commit window hands out (05-bootstrap-alloc.md). |
| INV-6 | `stm_sync_meta_price` is at least the nodes the next commit reserves for the stores, and its growth at least the nodes by which they are more after it, while the commit writes no key past the claims (33-tree-image.md). |

**Epochs and claims.** An epoch is the span between two commits.
`fs_admit_reset` starts one after every successful commit: it reads what
the pool has available to the next commit (`stm_sync_meta_avail`: nodes),
the size of each store (`stm_sync_meta_stores`: the shape of its durable
tree, its records, the keys already due, and what the commit changes in it of
itself -- the freed runs it sweeps, the chunks nobody refers to), the free
data runs, and
every present dataset's engine debt (`stm_btree_engine_debt_get`: the tree's
height, internal nodes, leaves, messages at rest). The debts are read
before `admit_mu` (a tree's first read walks its internal nodes) under the
commit's exclusion. A debt that does not read refuses only its own
dataset's claims that epoch (`fs_admit_eng.err`), never the pool's: no op
writes that tree, so its engine commits idle (below) and costs nothing,
and its entry keeps the minimal delete the last epoch priced in that
tree (a rollback prices the tree it makes live into that entry before
its commit, below). A dataset whose debt has not read since mount is
outside the deletes' reserve until it reads (its ops are refused
meanwhile). The tree of what only snapshots name serves the whole pool, so
no damage of it refuses anything: a damaged node is left out of its debt, and
nothing reaches into that node until a step has cut it out of the tree
(24-btree-engine.md, "A tree with a node that does not read"). A device that
is away while that debt is read, and any other error of the epoch's reading,
refuses the whole pool's claims (`admit_err`). It does so for no longer than it
lasts: nothing is admitted in such an epoch, so the next op refused for it
reads the epoch again under `fs->txn` exclusive, without a commit, and asks
again (`fs_admit_reread`).

An op claims, before it mutates, an upper bound on what it adds:
engine messages per dataset (`fs_claim`: puts, deletes, spill blocks, leaf
bytes, and a `reach` -- the leaves a ranged claim can land on), extent
writes per inode (`fs_ext_claim`: first pieces, further pieces each
needing a whole free run, deletes, store drops), and store growth
(`fs_claim_store`). `fs_admit_claims_locked` adds the claims to the
epoch, re-evaluates each touched engine's `commit_bound`, prices the stores
(`stm_sync_meta_price`), and admits all or nothing (`fs_admit_fits`): with E the
engines' bounds, W what the stores write and G by how much they grow,

    E + W <= available
    E + G + reserve <= available         (a growing op)

The first is the next commit's own need. The second is what the commit after it
finds: a node of a store that is written anew takes the place of the one it
was, which the next commit finds free, so only G is gone for good; of the
engines nothing is counted back, as a snapshot may keep all they supersede.

**What a claim costs a store.** A claim on a store is a count of its records,
of two kinds. An *add* is a record that may be made or change its length: only a leaf
that grows can split, so an add pays for the leaf it is in, its path, and its
share of the splits. An *edit* is a record that goes, or stays as long as it is:
it pays for its leaf and the path, and grows nothing. A record that gets shorter
is an add all the same when it may have been out of line: a long one takes a
reference's bytes of its leaf (89), and once it is short enough it comes back
inline and takes its own. A store counts for no more than all its nodes, however
many records a claim names.

| Store | adds | edits |
|---|---|---|
| allocator roots | a device that has no record yet | every other device |
| datasets | datasets made | trees the commit writes (the root in the record), properties set, datasets gone |
| snapshots | snapshots made; the root of the entries' tree | holds, marks, snapshots gone, the neighbour whose link goes past one; how far a deleted one has given back |
| entries of what only snapshots name | where the pool has a snapshot, one for each record and node dropped | entries given back |
| CAS index | chunks made | chunks shared or dropped, and the unreferenced ones the commit takes out |
| allocator | runs reserved | runs dropped or shared, freed runs swept |
| key schema | keys made | keys retired or purged |

Every entry made in one epoch died in that epoch's generation, the youngest there
is, so those of one dataset and kind lie side by side at one place of their tree
(13-snapshot.md): however many they are, they touch no more than three places for each
dataset, and past those they pay by their bytes. The flush of the datasets' engines
makes the last of them, so what the engines will drop is claimed with the op: each node
written takes the place of one, or of two that it joins (`fs_tree_drops`). The repair
log is no claim's: a repair asks nobody before it notes itself, so the
price always holds the room of the log when it is full (2,048 records) and that
of one rewrite, less what the log has already. Full it is 10 nodes at most:
an event only joins past the last, so its leaves stay nine tenths full
(`tail_bytes`, [24-btree-engine.md](24-btree-engine.md)).

An op that only gives room back claims all the same, not growing: a free, a
snapshot's delete, a dataset's destroy, a release. It may
use the deletes' reserve, and is refused before anything changes when even that
is too little. A dataset with many extents and a nearly full area can be refused
a destroy so; files deleted first make the room. A clone's destroy is always let
in, for there they would not (below).

**What deleted snapshots owe.** A snapshot's delete marks its record and gives the
next newer one another predecessor, two edits, so a full pool lets any snapshot go. What
only it named goes back afterwards, a step in every commit (`fs_lists_step`): the step
asks for 8,192 entries, halves that while this epoch has no room for so many, and under
64 leaves it to the next commit. A step adds nothing to any store, and the reserve holds
the least of them, so the first commit of an empty epoch always takes one. The call that
deletes takes the first step itself. An op refused for nodes or for data goes on
committing while something is owed and the steps go on (below, and §31.2.2), so an
`STM_ENOSPC` still means that nothing is left to give, or that nothing could be given: a
step that got nowhere for an error is counted (`lists-steps-failed` in /ctl's `state`,
`stratum_pool_lists_steps_failed_total` in the metrics) and tried again by the next
commit. A crash finds the entries the last commit left, and the next mount's commits go
on.

A damaged node of the lists' tree is owed too, also where no snapshot is deleted: a step
after the next commit takes it out first (13-snapshot.md, "Damage"), and the reserve holds the
least step from the moment the damage is known. A node that reads again then was in no count:
the epoch that begins after that commit counts what is under it, and until something is freed
its deletes' reserve can be short by those nodes: by an internal node or the root, and by the
leaves under one, for a leaf is counted by its parent. No step gives anything back between the
finding and that commit (`stm_dead_tree.grown`), and the commit after damage was found writes
also where nothing changed, or the step after it would have no proof that the device is there.

An admission is made inside the op's mutation span, as it begins
(`fs_txn_begin_claim`), or under `fs->global` EX. A commit waits out every
span, so a claim never straddles a commit; a span begun after another in
an op whose epoch has moved admits the op's whole claim again
(`fs_admit_try_locked`, `whole`), with every message counted as its own
leaf when its reach was read in an earlier epoch.

**Refusal and the pressure commit.** A refused op leaves its span, takes
`fs->txn` exclusive and commits (`fs_press_admit`, `fs_press_commit`:
drain the dirty buffer, `fs_sync_commit`), which starts an epoch with the
debt flushed and the nodes it superseded back. It asks again before it lets
the lock go, and keeps the lock as its span: every op that may be admitted
beside another asks inside a span, so none can take the room first. Refused
again, it commits on while a run freed by then waits for a sweep, or a deleted
snapshot owes something, and each round gave something back (`fs_press_sweep`): a commit that holds
the reserve sweeps only what it has nodes
for, and runs that lay together give back whole leaves of the allocator's tree.
The op holds `fs->txn` through these rounds, so the pool's other changes wait for a
commit a round, and there may be as many as the sweep needs to come to what was
freed before the op. They are not bounded: an op that gave up earlier would answer
`STM_ENOSPC` with its room on the way.
With none left the op answers `STM_ENOSPC` before it mutates, and that is true of
the pool: the claim does not fit an epoch that holds nothing else
(`admit_room.tla`). It is not known to be true when the drain fails: then no
commit runs, the bytes stay buffered for a later one, and the op answers
`STM_ENOSPC` all the same. Until 2026-12-22 the op let the lock go between the
commit and the second asking, and one kept off its CPU there answered
`STM_ENOSPC` on a nearly empty pool, another writer having filled the new
epoch. Of several ops refused in one epoch the first commits; the others
find the epoch moved and ask before they commit again. A failed pressure
commit wedges, as any failed commit does.

The free of an orphan whose records fit no epoch at once goes in steps, each
as many of them as an empty epoch takes, a commit between; its unlink takes
the name alone (reference/16, "A free in steps"; `free_steps.tla`).

What an op finds out inside its span, where no commit can run -- the
records an earlier tenant left under a reused inode number
(`fs_clean_reused_ino_locked`) -- is asked for there, and refused, once more
with all the op claims in a new span.

**The deletes' reserve.** An op that may grow the metadata
(`fs_mark_growing`, and deletes under a snapshot or clone, whose old nodes
the snapshot keeps: `fs_mark_if_shared`) admits only while a minimal
delete -- four puts: a dirent tombstone, the inode's unlink and free, the
parent's stamp -- still fits after it (`fs_admit_reserve`): the worst
dataset's minimal delete -- the larger of `commit_bound(debt_after(snap,
claims), delete)` and `commit_bound(snap, delete)`, since a tree no op of
the epoch writes keeps an older pool's messages at rest for the delete to
drain --, and what that delete changes in the stores at their sizes after this
epoch's growth (`fs_delete_stores_price`: one tree, the extent records a step
of an orphan's free drops, and the entries of all it lets go of). Where the pool has a
snapshot the reserve is at least what a snapshot's delete takes
(`fs_snap_delete_growth`) and what the least step after one does. Where it has a
clone the reserve is at least what a clone's destroy takes, whatever it drops
(`fs_clone_destroy_growth`: the allocator's and the CAS index's trees written
whole, its record and its keys gone, the hold on its origin given back): the
origin snapshot is held for the clone, and a delete in either dataset grows the
area, so with every dataset snapshotted or cloned nothing else could go first.
On a small pool that is no more than a snapshot's delete; with some thousands of
allocator leaves it is about their number.

What may use the reserve adds nothing to any store. That is why it lasts: a
commit that spends it writes nodes in the place of others, which the next one
finds free, so any number of deletes go one after another. Of a snapshotted pool
any snapshot goes, of a clone's origin the clone and then the snapshot, of
any other dataset its files. The runs such a delete frees are due a sweep, and no
op pays for that: a commit sweeps what it has nodes left for (05-bootstrap-alloc.md).
Once a growing claim is in, the
commit is a floored one: it arms the bootstrap's floor
(`stm_sync_commit_floored`, `stm_bootstrap_commit_set_floor`) at the reserve less
what the stores' own frees give back (W - G) and a rollback's, so its own
reserves refuse rather than
take the reserve; `meta_growing` keeps every later admission of the epoch
keeping it too.

**Buffered writes** are admitted at insert for the drains that write them
(26-fs-write-path.md: `fs_buffered_ext`, the IOU noted under the buffer's
lock by `fs_buffer_admit`, spent by `fs_iou_spend`). **Direct writes** go
in admitted segments of at most a recordsize, each ending at a record's
edge (`fs_direct_seg_end`), each with its size update in one span.
**Cold migrates** are admitted from inside the sync under `s->lock`
(`fs_migrate_gate`): the sync hands the gate the most chunks its cut can
make (`sync_cold_chunks_max`: FastCDC ends every chunk but the last at
least `min_size` in, the 4 KiB grid moves a cut half a block at most,
and the recordsize cap adds a piece per recordsize); a whole-file migrate
refused before a commit made room ends the migrate to commit and ask
again, and only one refused right after a commit moves to the per-extent
path. A pass the commit bought no step takes one, alone, under the lock it
commits under: another writer may have filled the epoch between the commit
and the pass, and only a step refused there is the pool's answer.

**The three stated exceptions to INV-4.** The free of an orphan nobody holds
that goes in steps may be refused after some of them: the orphan has fewer
records, and nobody can open it (reference/16, "A free in steps"). Only
`stm_fs_unlink_anon` called for such a one answers that `STM_ENOSPC`.
Unlink's name-back after a failed
inode decrement, and rename's restore after a failed second half
(`fs_rename_restore_claimed`), admit inside the span they repair
(`fs_admit_in_span`). Claiming them up front would cost every unlink 64
puts (`FS_DIRENT_ALLOC_PUTS`) and break the four-put minimal delete. They
run only after an engine error; a refusal there wedges at the last good
commit with the name intact (the tombstone never committed).

**A snapshot rollback** (`stm_fs_rollback_snapshot`) commits twice. Its
first commit carries its drain of the dirty buffer and whatever its
epoch admitted, as any commit does. Its second carries the swap, the
inode floors, the view's counts, the newer snapshots' detach, the reclaim
and the entries that died since the capture: no engine node (nothing writes a tree
between the two commits, so every engine commits idle), one record of the dataset
index, one of the snapshot index for each newer snapshot and one more, the entries,
counted before the admission (`stm_snapshot_rollback_measure`), and any
number of the allocator's and the CAS index's (`fs_rollback_claim`: the counts
are not known before the walks, so both stores are priced whole). It takes no step of
what deleted snapshots owe (`fs_sync_commit_only`). It is
admitted as a growing one after the first (`fs_admit_rollback`), and keeps
the deletes' reserve with the rolled-back
dataset's minimal delete priced on the tree the swap makes live -- the
price the next epoch reads (`fs_delete_price` over that tree's debt, read
with the triple's verify before the drain,
`stm_dataset_index_verify_engine_at`). A snapshot an older pool took can
hold messages at rest that the live tree has since drained, so its delete
can cost several times the live tree's. Refused even after the pressure
commit, the rollback answers `STM_ENOSPC` with only its first commit and
that pressure commit made: they made durable what was written, and nothing
the rollback discards is gone (as INV-4 asks: the refused rollback mutated
nothing a commit by the caller would not have).

**What a rollback's second commit frees** (vote 174, OPEN-BUGS (ce)). The
second commit frees the old tree's nodes the snapshot does not share,
stamped at its own target: it cannot take them, and the commit after it
finds them available. Before its admission the rollback reads that set --
the reclaim's walks, read-only (`fs_rollback_diverged_nodes`), after the
first commit and under `fs->global` EX, so nothing writes either tree in
between -- and asks device 0's bootstrap what freeing it gives
(`stm_bootstrap_free_credit`): the nodes allocated now and in no PENDING
entry, each once. The count comes off the deletes' reserve term
(`fs_admit_fits`, `admit_freed`), never off the op's own need, and stays with the
epoch, so the commit's floor counts it as the admission did; an under-count only
refuses. It is recomputed after the pressure commit and taken
back on a refusal (`fs_admit_priced_try`). A rollback that stops after its
admission and before its swap (the floors or the swap refused) leaves the
tree it would discard live: the credit goes, and so does the restored
tree's price (`fs_admit_rollback_undo`). A free that fails (out of memory;
a counted node is allocated and in no PENDING entry, so `STM_EINVAL` cannot
reach one) leaks its node, as before vote 174. After the frees the
rollback holds its credit to what they gave (`fs_rollback_frees_stand`).
With every device-0 free answered OK, each counted node is PENDING at the
commit's own target and the credit stands. With some failed, it reads the
gain (`stm_bootstrap_freed_gain`: the set's nodes now PENDING at that
target); a read that cannot allocate counts the credit less one node per failed
free, the most that one keeps.
Short of the credit, the credit drops to the gain and the epoch's
admission is asked again; only if it no longer fits does the rollback stop
wedged before its second commit, crash-equivalent, since the next epoch
would be short of the reserve that commit is floored on.

**Trees no op writes.** Admission reads every dataset's debt each epoch,
which opens its engine. An engine with nothing to commit -- a durable
tree, no delta minted past what the last finalized commit consumed, the
resident tree clean, no spill chain orphaned (`engine_idle_locked`) --
commits idle: the window names the durable triple, and neither the debt
read nor the root load runs, so a node of the tree that does not read
fails only the ops that reach it. Messages an older pool left at rest
stay there until a commit writes the tree (the debt counts them). A
dataset with an empty root triple opens as a fresh engine; the dataset
index skips at commit an engine `stm_btree_engine_untouched` names (no
durable root, an empty leaf root with no chain, no prepend ever minted,
nothing pending or orphaned), so a dataset nothing wrote keeps its empty
triple, and admission gives it bound 0 and no reserve (OPEN-BUGS (bq)).
Admission gives bound 0 to every tree nothing wrote since its last commit
(no insert, delete or spill block in its debt) that no op of the epoch
claims: its commit is idle, whatever messages it holds at rest. The
deletes' reserve still prices those messages (a delete drains them).

**What is checked.** TESTING builds abort when a commit's engine writes
pass the epoch's bound for it, when a commit wrote more keys or nodes of a store
than its claims say (`fs_admit_check`, `fs_admit_check_stores`,
`stm_sync_stores_kept_for_test`, which names the store: an op that changes one
without a claim is found by the first test that runs it), when a drain needs more than
its inserts admitted (`fs_iou_spend`; a retry after a drain that failed
and kept its run is excused up to what that drain took from the IOU),
when a floored commit leaves less
than the whole reserve, when a minimal delete after a floored
commit asks more of the stores than that reserve held, and when any
commit after an epoch whose whole deletes' reserve fit what it had
available leaves the next epoch, pricing its trees afresh, needing a larger
reserve than is available (`fs_admit_reset`; a pool mounted short of the
reserve is held to it from the first epoch that has it, runs due a sweep
counted as one commit of their own, and so is the
epoch in which a dataset no epoch read since mount first reads), and when
a rollback priced its dataset's delete otherwise than the next epoch reads
it on the restored tree, and when a rollback's frees all land but give
less than its admission credited.
Test fixtures that write below the fs claim with
`stm_fs_claim_raw_for_test`. At the wall of a small pool some 40 to 50 nodes
(under 1 MiB) stay free: the reserve, 20 of them the room of the repair log and
of its rewrite. With a snapshot and some hundred allocator leaves it goes up to
about 550, and with a clone as said above.

**Not covered.** No admission on devices other than 0, whose bootstraps hold
their allocator's tree alone (OPEN-BUGS (br)).
Unlink deletes no record, so an unlink-only workload wins back no space at
the wall (OPEN-BUGS (bw), vote pending). Receive (`src/send_recv/recv.c`)
writes behind admission; it has no production caller (OPEN-BUGS (by)).
A DAMAGED dataset (a node of its tree that did not read at mount,
OPEN-BUGS (ca), 12-dataset) is refused whole; admission reads no debt
for it, its entry carries the error and no claim on it is admitted, and
it keeps no deletes' reserve: it cannot be deleted.

---

## 31.3 The superblock — redundancy + torn-write defense (`src/sb/mount.c`)

- **Layout:** `STM_LABELS_PER_DEVICE = 4` labels x `STM_UB_SLOTS_PER_LABEL = 63`
  commit-ring slots; each generation's uberblock goes to its slot in **all four
  labels** (since v34), so a device holds 63 generations, four copies each. Labels 0/1 sit at
  the device head (offsets 0 / 256 KiB); labels 2/3 at the tail of the size the
  device's roster entry records (since v35; a device that grew keeps them) -- localized so
  a controller scribble / firmware rewrite / cable-induced torn write cannot
  destroy all copies.
- **Ring rotation:** `slot = gen % 63`. A commit never overwrites the
  most-recent-prior UB until a full ring cycle (63 generations), so the prior
  durable state always survives a single torn UB write; a device confirms a
  final or a claim only when all four copies were written and flushed, a
  reservation with two (07-sb-sync, "A slot's copies in flight").
- **Selection (`stm_sb_mount_scan`):** scan all 4x63 copies, decode each
  (a BLAKE3 csum mismatch = torn/partial -> skipped), pick the **highest valid
  `ub_gen`**. A torn final UB fails its MAC and is skipped, so mount falls back
  to the prior gen automatically. A copy the device cannot READ is not a torn
  write: if it is in a slot that could hold a newer acknowledged commit, no
  other copy there holds an older generation or reads back blank, and two
  re-reads fail, the mount fails closed (STM_EIO) instead (`07-sb-sync.md`
  says which slots).

The generation counter is monotonic (each commit bumps by 2 for an established
pool); the MAC over the encoded UB rejects any partial write. Together these
give torn-write recovery without a separate journal.

---

## 31.4 Write-ordering barriers (the bdev flush primitive)

Every durability barrier is `stm_bdev_fsync`. Since CF-4 B a dirty commit
issues exactly **two real barriers per device**, or three where the pool has
three live devices or more: the pre-final-UB data
barrier (`stm_bdev_barrier_defer_end` — covering the reservation UB's first
two copies, the staged bootstrap pair, and every phase-3 node write) and the
final-UB fsync (the reservation's other two copies and the final's four, then
one fsync; on three live devices or more, and for every final of a roster
change, two of the final's with the reservation's, an fsync, the other two, an
fsync; whatever another device did:
07-sb-sync, "A slot's copies in flight"). `_end` fails once a flush of the
device has failed with data in flight, until the pool is opened again or the
device was out and back, and when any flush of it failed since the window opened
(OPEN-BUGS (eu), (ev); 07-sb-sync, "A flush that failed"). All intermediate fsyncs issued inside the commit's
armed window (bootstrap COW fsyncs, reservation-UB fsyncs) are recorded and
folded into the data barrier; a clean commit issues zero. Outside a commit
(`stm_sync_mirror_write`, `stm_sync_evacuation_step`, mount/format) fsyncs
are immediate as before — the window is armed only inside `stm_sync_commit`,
under the lock envelope that excludes every other fsync caller but one: an
allocator opened to be attached settles its device under no lock of the pool's
(07-sb-sync, "A flush that failed"). The
barrier's strength is the backend's:

### POSIX backend (`src/block/posix.c`) — host tests

`op_fsync` issues a real `fsync(2)` (or `F_FULLFSYNC` on macOS, which flushes
the disk cache — `fsync` alone does not on macOS). So the host test suite +
`test_durability` exercise true barriers.

A macOS disk node answers `F_FULLFSYNC` (and `F_BARRIERFSYNC`) ENOTTY, so on
a disk the barrier is `fsync(2)`, which writes out what the system buffers,
then the `DKIOCSYNCHRONIZECACHE` ioctl, the drive's own cache flush. A drive
that refuses the cache flush fails every barrier, so nothing commits on it:
the barrier fails closed.

### Thylacine backend (`src/block/bdev_thylacine.c`) — on-device (guest)

The in-guest virtio-blk driver. **Area G made durability self-contained:**

- **Negotiation (`init_device`):** if the device offers `VIRTIO_BLK_F_FLUSH`
  (feature bit 9, bank 0 — QEMU's virtio-blk always does), the driver accepts
  it and records `flush_supported`. It never requests a feature the device did
  not offer, so `FEATURES_OK` cannot be refused on the driver's account.
- **`op_fsync`:** when `flush_supported`, issue a `VIRTIO_BLK_T_FLUSH` request
  (a header→status descriptor chain with no data buffer: `desc[0].next` is
  repointed from 1 to 2 for the flush, restored to 1 by the next read/write),
  driven through the same `do_request` path as read/write — so a transient
  flush hiccup self-heals via the Area-F bounded reinit recovery. When the
  device offers no cache (`!flush_supported`), every completed write is already
  durable and `op_fsync` is a no-op.

Before Area G, `op_fsync` was an unconditional no-op whose correctness depended
entirely on the launch attaching the drives `cache=writethrough` (run-vm.sh).
Under a `cache=writeback` backing store that no-op would silently lose committed
writes on a host crash (RW-8 R4-F3). The FLUSH negotiation removes that coupling:
durability now rests on the on-device flush, not the launch flag — and a device
that genuinely offers no cache still works (the no-op is correct there).

---

## 31.5 Crash detection + recovery

There is **no persistent dirty/wedged flag on disk.** Instead:

- The `wedged` flag is in-RAM (`atomic`, set by `stm_fs_mark_wedged`), cleared
  on every fresh mount. It refuses writes/commits after an unrecoverable
  failure within a session; a crash simply drops it.
- Crash recovery is **mount-time mark-and-sweep** (`src/bootstrap/pool.c`):
  the mount walks every reachable tree from the selected UB, marks live nodes,
  and frees orphaned allocations left by a crashed mid-commit. The freed bits
  become durable on the next commit. Bounded at ~9 nodes/boot.

So a crash mid-commit costs at most a bounded leak of unreferenced metadata
nodes, reclaimed on the next remount + commit — never a torn or unmountable
tree (within the single-torn-write envelope the four-copy UB ring + dual-bitmap/header
redundancy guarantees).

---

## 31.6 fsync / Tsync semantics

`h_sync` (`src/9p/server.c`) maps `Tsync` → `stm_fs_commit` → a full pool-wide
commit. `h_fsync` maps `Tfsync` -> `stm_fs_fsync_since(ds, ino, the fid's gen,
the fid's sample)`: the same pool-wide commit (an extent write is durable only
after a pool commit), then `STM_EIO` if a flush dropped a run of the file's
buffered bytes after the fid's sample (26, Error paths), and the sample moves
to it. A fid samples at Tlopen and Tlcreate (`stm_fs_write_error_sample`), so,
as with Linux's errseq, every fid open before a drop hears of it once, from its
own fsync, and one opened after an fsync reported it does not; a retried fsync
through the same fid answers OK over the lost bytes. The server decides the
report under its lock, so two Tfsyncs on one fid report a drop once, as Linux
checks and advances a file's sample under `f_lock`; a fid never opened makes
the commit and takes no report. A commit error wins and keeps the report. The
reports live in RAM, for 256 files at most; a crash forgets them. A clean
unmount (`stm_fs_unmount`) performs a final commit unless the fs is read-only
or wedged, and answers `STM_EIO` when a report no fsync saw is left or was
evicted.

---

## 31.7 Throughput characterization (Area G bench)

`tests/bench_commit.c` measures the durable write+commit cycle (per-commit
device I/O via the `stm_bdev_io_stats` POSIX counter). Measured (256 MiB pool,
AEAD on; macOS `F_FULLFSYNC` host, so absolute commits/s reflects the host's
disk-cache-flush latency — the *structural* per-commit costs are
host-independent). BEFORE = pre-CF-4-B, AFTER = as-built:

| Scenario | fsyncs/c (before → after) | dev-KiB/c | us/commit | write-amp |
|---|---|---|---|---|
| empty (nothing dirty) | 6 → **0** | 128 → **0** | 19,756 → **13.6** | — |
| metadata (reserve) | 8 → **2** | 444 → 324 | 36,081 → 19,489 | — |
| data-4k | 10 → **2** | 652 → 472 | 51,324 → 27,732 | 163× → **118×** |
| data-64k | 10 → **2** | 712 → 532 | 48,149 → 27,250 | 11× → 8.3× |

In-guest (Thylacine fsbench, write+fsync per 4-KiB file): **39 → 340
files/s** (2,933 us/durable-file).

**The two Area-G findings this table used to carry are CLOSED by CF-4 B**
(`docs/cf-4-design.md`): the clean-commit short-circuit landed (31.2.1 —
including the CAS-GC/PENDING-sweep accounting, which falls out structurally
from the prototype comparison), and barrier batching landed (31.2/31.4: one
data barrier + one UB barrier). Remaining per-commit debt, tracked:

- **Metadata re-COW density.** ~470 KiB of metadata re-COW per 4-KiB data
  sync (118× write-amp) — the Area-S S-2 metadata-density axis, untouched by
  barrier work.
- **The per-engine O(resident) flush cycle.** `commit_engines_flush` walks
  every open engine's resident tree per commit even when clean (clone +
  consolidate + EBR retire; ~24 ms CPU at 500K resident keys — the chunk-11
  datum). CPU-only: a clean engine keeps its prior root triple, so the
  top-level skip already zeroes the I/O. A per-engine dirtiness skip is a
  wrong-skip-loses-acked-data hazard class (R174-F1 lineage), so it lands
  only on a provably-sound mutation-counter choke point — the named seam in
  cf-4-design.md §6.1.

The FLUSH negotiation (31.4) is also a throughput *enabler*: it lets the launch
use `cache=writeback` (writes batch in the device cache; only the 2 fsyncs
become real barriers) instead of `cache=writethrough` (every write a synchronous
barrier). That default-posture change is a separate decision (surfaced with
measured data), not part of the FLUSH-correctness fix.

---

## 31.8 Tests

- `tests/test_durability.c` (Area G) — the content differential:
  `committed_write_survives_crash`, `uncommitted_write_rolls_back_atomic`, and
  `crash_during_data_commit_is_atomic` (sweeps a power-cut across every device
  op of a data commit; each survivor reads exactly old XOR exactly new).
  Passes unchanged over the CF-4 B ordering.
- `tests/test_crash_inject.c` — structural recovery (mountable-or-clean-error;
  deferred-free sweep; R154 wedge-on-failed-commit). Passes unchanged.
- CF-4 B (`tests/test_sync.c`): `sync_cf4b_dirty_commit_two_fsyncs` (the
  exactly-2 witness — a swallowed barrier would read < 2),
  `sync_cf4b_clean_commit_skips` (0 writes / 0 fsyncs / gens unchanged +
  remount verify), `sync_cf4b_first_commit_of_session_writes`,
  `sync_cf4b_inject_fail_then_retry` (the fsyncgate axis: injected failure at
  every device op + in-process retry, refused after the data barrier's alone, +
  remount verify).
- CF-4 B (`tests/test_bootstrap.c`): `bootstrap_cf4b_defer_single_cow`,
  `bootstrap_cf4b_defer_cancel_then_retry`,
  `bootstrap_cf4b_plain_commit_inside_bdev_window_refused`, and
  `bootstrap_cf4b_torn_staged_pair_falls_back` (torn staged header AND
  valid-header-torn-bitmap both fall back per R7a — the §31.2 crash-matrix
  outcomes constructed by direct slot scribble).
- CF-4 C (`tests/test_fs.c`, §31.2.2): `fs_cf4c_unlink_defers_reclaim`
  (unlink does NOT commit — gen unchanged — and moves blocks to PENDING, then
  two commits sweep), `fs_cf4c_reclaim_on_enospc_after_unlink` (the
  availability guarantee: fill near-full, unlink deferred, rewrite the volume
  with no commit → the reserve-path backstop reclaims + succeeds;
  non-vacuous — `data_free_blocks < a_blocks` after the unlink proves the
  reclaim is load-bearing, and neutering `fs_reclaim_on_enospc_locked` fails
  it), `fs_cf4c_reclaim_on_enospc_after_truncate` (the closed latent gap),
  `fs_cf4c_loop_freedom_genuinely_full` (a genuinely-full pool returns clean
  STM_ENOSPC, not wedged, no hang),
  `fs_a_write_refused_beside_anothers_reclaim_is_tried_again`
  (`tests/test_fs_write_path.c`: nothing pending, for another writer's reclaim
  came first). `tests/bench_create_many.c` CHURN — the
  extent-unlink collapse (47,000 → 15 µs/file host, gen_delta 888 → 0).
- `tests/bench_commit.c` (Area G) — the commit-throughput probe (31.7).
- Metadata admission (§31.2.3): `tests/test_fs_admission.c` (a dataset
  nothing wrote, a dataset whose debt does not read and its delete kept in
  the reserve, one nobody writes keeping an older pool's messages, trees
  at rest costing no drain, empty datasets costing no node, a rollback
  keeping the reserve for the tree it restores, each growing op flooring
  its commit, the buffered claims), `tests/test_fs_admission_wall.c` (a
  full area cut down, deletes under a snapshot, the buffered appends at
  the wall), `tests/test_fs_write_path.c` (the migrate gate's one-run and
  refused-then-whole cases), `tests/test_fs_windows.c` (the churn at the
  area's wall beside a deleted snapshot and a wait-free reader),
  `tests/test_fs_snapshot_lists.c`, `tests/test_fs_snapshot_steps.c`,
  `tests/test_fs_reserve.c`, `tests/test_corvus_mount.c` (direct
  segments over a big cold record: whole, failing part way, from inside),
  and `tests/test_btree_engine.c` (the commit bound under buffered debt,
  older trees' drains, the idle commit over an unreadable tree, the key
  cap, splits promoting keys at the cap); `tests/test_bootstrap.c` for the
  floor, placement and the available view (05-bootstrap-alloc.md).

---

## 31.9 Known caveats

- **No no-AEAD FS mode.** `stm_fs_format_opts` requires a keyfile; the encrypted
  path is the only path. The charter's "+/- AEAD" throughput axis cannot be a
  FS-level toggle (the AEAD primitive's MB/s is measured by `test_crypto`; the
  data-vs-metadata commit delta is the available proxy). Per-dataset
  `encryption=off` is an unbuilt future design.
- **Per-commit overhead**: the barrier + clean-commit halves are CLOSED
  (CF-4 B, 31.7); the metadata re-COW density + the per-engine O(resident)
  flush cycle remain (31.7's tracked list).
- **Clean-commit gen semantics (CF-4 B)**: a content-identical
  `stm_sync_commit` returns STM_OK without advancing gens (but where damage of
  the lists was found since, 31.2.1: that one writes, and can fail as any
  does) — callers must not infer "gens advanced" from a successful commit; gen-age counts REAL
  commits. Multi-device: a data-barrier failure on any live device fails the
  commit (matches the alloc-loop's per-device strictness; UB writes keep
  quorum tolerance).
- **No per-file fsync** (31.6).
- **bdev_thylacine durability rests on the device honoring `VIRTIO_BLK_T_FLUSH`.**
  QEMU's virtio-blk does (it issues `bdrv_flush`); a device that advertises
  FLUSH but ignores it would be non-compliant. The driver fails safe to the
  no-op only when FLUSH is *not advertised* (a genuinely cacheless device).
