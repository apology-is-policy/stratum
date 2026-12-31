# 29 — Concurrency model (as-built)

> As-built reference for the threading model, the 9P dispatch pool, the
> 3-phase server, the lock hierarchy, the 9.8-BE lock-free metadata engine,
> EBR reclamation, the wait-free read path, and the STM_EBUSY retry policy.
> First written 2026-06-25 from the Stabilization **Area D** audit; rewritten
> 2026-07-07 at the close of the **concurrent-FS arc** (CF-1 chunks 7–11 + 9b
> = the 9.8-BE engine, R172–R175; CF-2 = the stratumd per-connection worker
> pool, `docs/cf-2-design.md`). Companion specs: `specs/concurrency.tla`,
> `specs/concurrency_mvcc.tla`.

## 29.1 — Purpose + the one-paragraph model

Stratum's concurrency is now a **two-layer** story. At the top, `stratumd`
dispatches the 9P requests of a single connection onto a per-connection
worker pool (CF-2), so pipelined requests from one client execute
concurrently server-side. Below it, the FS core (`stm_fs`) permits parallel
single-inode mutators (per-inode pins), wait-free metadata reads (EBR-pinned
MVCC), and — since the 9.8-BE engine (CF-1) — **lock-free metadata writers**
(CAS-prepend delta chains), serializing only the genuinely shared resources
(the dirty buffer, the allocator, the block device, commits). The model
mirrors a kernel FS's `i_rwsem` + RCU shape, with the Bε-tree engine playing
the role of a lock-free index. The pre-arc situation ("the FS core's
concurrency machinery sits unused at v1.0" — one serial connection) is
retired: the shared Thylacine kernel mount now drives concurrent in-flight
tags into the pool.

## 29.2 — Threading model — where concurrency arises

`stratumd` is **thread-per-connection PLUS a per-connection dispatch pool**
(`src/cmd/stratumd/serve.c` + `src/cmd/stratumd/fs_pool.{c,h}`, CF-2a):

- The accept loop spawns one worker pthread per connection (unchanged).
- That thread becomes the connection's **reader**: it reads frames and
  admits them into a slot table, and `stm_fs_pool_serve` (fs_pool.h:72)
  spawns **N handler workers** that pull queued requests and execute
  `stm_9p_server_handle` concurrently.
- N defaults to **1 (the serial loop; the pool is OPT-IN via an
  explicit `--fs-workers >= 2`)** — user-decided 2026-07-07 on the
  §29.9 + #368 data (measured workloads run ~84% at in-flight depth 1;
  the pool taxes single-in-flight paths 15-24% and gofmt is a wash);
  the earlier auto=4-flat default is retired (an in-VM `ncpu` probe
  reading 1 was the reason auto existed at all). Capped at
  `STM_FS_POOL_WORKERS_MAX` = 16; CLI `--fs-workers N`
  (`src/cmd/stratumd/run.c:660`, `stratumd.h:174`).
- **`--fs-workers 1` takes the untouched pre-CF-2 serial loop**
  (serve.c:431 branches only on `g_fs_workers >= 2`) — byte-identical
  behavior, the serial-fidelity bisect lever (CF2-I7).

Two requests on one connection **do** execute concurrently server-side now.
Consequence for Thylacine (the primary client): every Proc resolves through
one shared kernel dev9p mount = one connection, and the kernel client
pipelines the wire (the #841 elected reader, multi-in-flight tags), so a
parallel guest workload (`go build -p 4`, parallel Procs) fans out across
the pool's workers. The `/ctl` control surface and the proxy path stay
serial (deliberately out of CF-2's scope).

## 29.3 — The 9P dispatch pool (CF-2a; `src/cmd/stratumd/fs_pool.c`)

- **Slots + back-pressure (CF2-I6):** a 64-slot table
  (`STM_FS_POOL_SLOTS`), byte-budgeted against the negotiated msize; when
  slots/budget are exhausted the READER blocks — back-pressure propagates to
  the wire, never unbounded allocation. The frame-size gate is the
  negotiated msize.
- **Reply integrity (CF2-I1):** every admitted request produces exactly one
  reply unless flushed while queued (it never executes: exactly zero) or the
  connection latches dead. Every reply is a single atomic `stratumd_write_full` under the
  connection's **`write_mu`** (fs_pool.c:247) — the single-writer guarantee
  the Thylacine kernel srvconn server-send path assumes (the #354-class S12
  re-verification: stratumd never issues two concurrent writes on one fd).
- **Flush state machine (CF2-I2):** slots move QUEUED → EXECUTING →
  REPLYING → FREE. A Tflush of a QUEUED op cancels it (it never executes);
  of an EXECUTING op, waits for its reply to go out; Rflush is written only
  after the flushed op's reply is sent (flush(5): an op that ran is
  answered). The REPLYING state
  exists so a completed-tag's slot stays findable by Tflush until its reply
  has committed to the wire while the TAG becomes reusable the instant the
  reply lands (the in-chunk F2 tag-0 completion race fix — split lookup).
- **Tversion barrier (CF2-I4):** h_version runs with zero in-flight ops;
  worker response buffers resize only under that barrier (msize
  renegotiate).
- **Teardown (CF2-I8):** pool join precedes server destroy; no worker
  touches srv/fd after the join; frames are freed on every exit path (clean
  EOF, error, flush-cancel, dead-latch). A fatal (dup in-flight tag,
  oversized frame, write failure) latches the connection dead
  (`pool_latch_dead_locked`); the `on_fatal` test hook observes the latch.
- **A close's room (CF2-I9; `specs/pool_order.tla`):** requests of one
  connection run beside each other in any order, with one exception. A
  client may send its next request before a close is answered, and a last
  close of an unlinked file gives room back. So a request popped while an
  older Tclunk runs, and refused for room (Rlerror ENOSPC), waits on
  `slot_cv` for those Tclunks to end and is handled once more
  (`pool_handle`). It waits outside the handler, with no lock and no fid
  pin held. Two requests have one try and wait before that
  (`stm_9p_server_one_try`): a Tclunk that writes an attribute, for its fid
  goes with it, and a Tsetattr that sets several things, for the first of
  them stays set, and set again would undo what another client did in
  between and was answered. Waits are for older requests only, which
  all have a worker. Requests of different connections have no order: one
  refused beside another connection's close may answer ENOSPC, and its next
  try finds the room.

## 29.4 — The 3-phase server (CF-2b; `src/9p/server.c` + `server_internal.h`)

`stm_9p_server` was written single-caller; the pool makes it multi-threaded.
The surgery (design `docs/cf-2-design.md` §4):

- **`s->lock`** serializes the fid table and all fid-owned state; it is
  **OUTER to every `stm_fs_*` internal lock** (server.c:467 comment) and is
  NEVER held across a core call.
- **The per-fid shared pin (CF2-I3):** `p9_fid.busy` (server.c:142) +
  `s->fid_cv`. The 15 hot handlers split 3-phase: **(a)** gates + a by-value
  snapshot of fid state + pin, under `s->lock`; **(b)** UNLOCKED
  `verify_fresh_snapshot` + the core call + reply build — NO fid deref
  (mechanically verified; only `s->fs` and write-once `auth_uid` are read);
  **(c)** identity-guarded mutations (`kind==NODE && ds && ino` — the lopen
  stamp / lcreate repurpose / setattr gen refresh) + unpin (broadcast at 0),
  under `s->lock` again.
- The pin keeps the **slot** alive, not the fid's semantic state: a
  concurrent same-fid op (a client protocol violation) resolves to a legal
  serialization against its (a) snapshot (CF2-I5).
- **h_clunk waits `busy == 0`** with a RE-LOOKUP after every wake (the slot
  may be released + repurposed by a concurrent protocol-violating clunk);
  `fid_release_locked` abort-tripwires on `busy > 0` (server.c:436). A clunk
  only ever waits for EXECUTING ops (QUEUED ops have not pinned), so worker
  exhaustion cannot deadlock it.
- h_walk is factored into `walk_components` over a stack cursor +
  `walk_finish_locked` (the always-locked bind tail); with bindings present
  the original full-lock body runs.

## 29.5 — Lock hierarchy (held in this order, never reversed)

The full as-built stack, outermost first:

```
s->lock / pool locks        (9P layer; NEVER held across a core call)
fs->global                  (stm_rwlock; EX compound, SH per-inode +
                             reads; prefers writers, R133 P1-1)
   -> per-inode handle->rw  (PARALLEL-3 SH path; stm_inode_pin = wrlock,
                             stm_inode_pin_shared = rdlock since RC-2 — the
                             extent-read side; an stm_rwlock)
   -> fs->txn               (stm_rwlock, prefers writers like fs->global; SH
                             spans: a writer's {insert or extent; iset},
                             a namespace op's mutations and a data op's
                             extent change + inode update; EX: the ENOSPC
                             reclaim's drain->commit; section 29.6. An op
                             refused for room also takes it SH and lets go at
                             once, to wait for a commit that runs)
   -> subsystem idx->lock   (inode idx->lock -> dataset idx->lock; R175 SA-3)
   -> engine serial_mu      (serial APIs + serial scans + the mini's trylock)
   -> engine commit_mu      (chain fold/commit; load_root_locked single-flight)
   -> dirty_buffer->mu      (global; src/dirty_buffer/dirty_buffer.c. A drain
                             takes it behind ->turn, which whoever waits for mu
                             holds, so one that comes back for the next file
                             lets a waiter in between; the others take a free
                             mu past the waiters. ->chains is
                             a leaf below it: which files have buffered bytes,
                             which a read asks without mu)
   -> sync->lock            (src/sync/sync.c:163)
      -> sync->dcache_wlock (RC-1 dcache writer mutex; readers EBR-pinned
                             lock-free; never takes sync->lock; section 29.12)
      -> sync->promote_lock (RC-2 promote_cache leaf; never held across the
                             dataset_idx slow path or any other lock)
   -> alloc->lock           (src/alloc/alloc.c:77)
   -> sync->info_lock, alloc->pub_lock, scrub->pub_lock
                            (leaves over the copies the stats read; no I/O
                             and no other lock under them; section 29.6)
```

Plus the per-dataset `extent_index->lock` (`src/extent/extent_index.c`) and
the one-in-flight `bdev d->lock` (invariant B-2). Deadlock-avoidance rules:

- **Never** `stm_fs_mark_wedged` under a held `fs->global` EX (R133 P1-2).
- **Never** take `alloc->lock` then `sync->lock` (commit owns the reverse).
- Multi-inode ops pin in ascending `(dataset_id, ino)` order — `NoCircularWait`.
- **Never** wait for an inode pin, or take a second `fs->txn` span, while
  holding one: a pinned writer waits for `fs->txn`, and the lock queues a
  new SH behind a waiting reclaim, so either wait closes a cycle. A create
  pins its new inode, which it takes after its parent and out of ascending
  order, with `stm_inode_pin_try`; on a held lock it leaves its span and
  the parent, pins both in order, re-checks the parent (its gen and that
  it is still a directory) and starts a new span (`fs_txn_pin_fresh`).
  Hooks builds count every breach, and every namespace or range mutation
  made outside a span (`stm_fs_txn_order_violations_for_test`).
- Every rwlock in `src/` is an `stm_rwlock` (`src/util/rwlock.c`):
  `fs->global`, `fs->txn`, the inode slot locks, the pool's roster lock and
  `btree_mt`'s tree lock. It prefers writers on every C library: a writer
  counts itself in before it waits for the `pthread_rwlock_t` underneath
  and out once it holds it, and a new reader waits at the gate while any
  writer is counted. musl's lock and glibc's default one prefer readers,
  so a stream of SH ops would otherwise starve an EX taker on Thylacine;
  macOS's prefers writers by itself. Readers wait at the gate in a
  parking lot (one of 64 static mutex and condvar stripes, by the lock's
  address), so a lock carries no mutex or condvar of its own. A reader
  pays one relaxed load more; a writer two atomic read-modify-writes and
  a load, and the stripe's lock and broadcast only when a reader waits
  (measured 2026-11-20 and 11-23, macOS arm64: an uncontended
  wrlock+unlock 7.8 -> 14.5 ns, rdlock+unlock 8.2 -> 8.3 ns; a 64 B write
  +4% and chmod +2% on one thread, four threads within the runs' own
  spread). So **a shared hold is a hold**: no
  thread takes, blocking, a gated lock it already holds, in either mode
  (a second read hold waits behind a writer queued on the first), and no
  thread holding one shared waits for anything a later reader of it may
  hold or be about to do -- a join or condvar wait on a thread that will
  take it shared, or another lock (a gated one, shared or exclusive, a
  mutex) that such a reader takes in the other order. Hooks builds track
  each thread's held gated locks and abort on a blocking re-take, on an
  unlock by a thread that does not hold the lock, on a thread exiting or
  destroying a lock while it holds it, and past 64 holds; the
  `check_rwlocks` ctest (`tools/check-rwlocks.py`) fails on a
  `pthread_rwlock_` name in `src/` outside the gate. In hooks builds
  `stm_rwlock_prefer_readers_for_test` (or `STM_RWLOCK_PREFER_READERS=1`)
  puts the gated locks initialised while it is on onto a lock that
  prefers readers, so a test sees the gate as it works over musl's on any
  host.
- Dirty-buffer drain callbacks run under `buf->mu`; no re-entry.
- `serial_mu -> commit_mu` (engine_internal.h:631, R170 P3-2); the mini
  realizes it via **trylock** only, so it bails rather than blocks.
- The engine never calls up: the R175 SA-3 chain
  (inode idx->lock -> dataset idx->lock -> serial_mu -> commit_mu) is
  acyclic; `stm_inode_alloc`'s whole body runs under the inode idx->lock.
- The CF-2c/2d retry loops `sched_yield` while HOLDING their subsystem
  idx->lock but never an EBR pin (fresh `stm_ebr_enter/exit` per attempt) —
  starvation-bounded (64 attempts), never a deadlock (the seal holder does
  not take the waiter's idx->lock).
- **EBR destructors are lock-free by contract** (RC-1 audit F2; ebr.h):
  `stm_ebr_try_advance` is driven from paths that may hold subsystem locks
  (the dcache drives it from extent paths holding sync->lock at RC-1) and
  runs ALL epoch-safe destructors globally on the calling thread — a
  destructor that acquired sync->lock (or anything ordered above it) would
  be a lock-order inversion. memzero/free only.

## 29.6 — The three op classes (PARALLEL-3)

| Class | Lock taken | Concurrency |
|---|---|---|
| Compound ops (commit, snapshot, unmount, rollback) | `fs->global` **EX** | fully serialized |
| Single-inode mutators (chmod/chown/utimens/unlink/rename/reflink/truncate/write) | `fs->global` **SH** + per-inode pin(s) | parallel on disjoint inodes; serialized per inode |
| Pure reads (stat/read-INLINE/lookup/readlink/readdir/getxattr/...) | **none** (LF-3 wait-free): atomic wedge gate + EBR pin | fully wait-free |

**What statfs and the ctl stats read waits for no commit.** `sync->lock` is
held across a whole commit, its fsyncs included, and `alloc->lock` and the
index locks across the writes of their trees, so `stm_fs_stats_get`,
`stm_fs_alloc_stats_get`, `stm_fs_alloc_attached` and
`stm_fs_dataset_count` take none of them: a device that is slow, or that
stops answering, holds up the commit and not the report of it. The sync
copies its info under `info_lock` where it changes (create, open, a
commit's publish), the allocator its counters under `pub_lock` at every
release of `alloc->lock`; the attach table's slots, the dataset count and
the snapshot lists' four counts are atomics. A commit's changes show as each
module releases them: the space figures move when the allocator's own part
returns, its sweep done, and the sync's gen and roots at the publish, once
the uberblocks are written. A scrub's status is copied out the same way, since a step holds
the scrub's lock across its reads (`scrub_status_waits_for_no_read_of_a_step`).
`fs_stats_wait_for_no_io_of_a_commit` (`test_fs_windows.c`)
stops a commit before each of its reads and writes until a second thread
has every answer.

A single-inode write holds `fs->global` SH; a commit takes EX, which drains
SH holders first — writes and commit are mutually exclusive, no quiesce
primitive needed. Two committers run under SH, the ENOSPC reclaim
(31-durability-commit.md section 31.2.2) and the periodic commit
(21-stratumd.md), and take `fs->txn` EX instead. A
namespace op (create, mkdir, symlink, link, unlink, rmdir, rename, and
the anonymous create, link and unlink) holds `fs->txn` SH from just before
its first mutation to its release of `fs->global`, so that commit lands
before the op or after it, never between its steps. The one exception is a
create that must wait for its new inode's pin (section 29.5) or for room to
clean a reused number: it leaves its span while it waits, and a commit then
finds the new inode allocated with no name, which a crash leaves leaked
(unreferenced, not corrupt). It is counted meanwhile (`fs->nameless`), and the
periodic commit, which comes by the clock or where the changes need much room
(21-stratumd.md), so at any fill of the pool, waits for it one interval or one
second at the most, whichever is less; the reclaim does not.

The data ops whose extent change and inode update are two steps hold a span
the same way: fallocate's punch, zero, collapse and insert range, a truncate
that cuts an extent file or moves an inline file to extents, a write that moves
one sparsely (it starts past the first block or ends past a recordsize), and a reflink
(which also serves copy_file_range's whole-file path). A write that puts its
bytes straight into an extent (an inline file's first large write, or any
write of 1 MiB or more) holds its span from the extent to the size update, as
a buffered write does from its insert. A commit between the steps would leave
an insert's shifted tail past the old size, a cut file at its old size, or
an extent under an inode that does not know it, which a later grow reads
back as the file's content. A truncate whose inline-to-extent move must
reclaim to write its prefix leaves its span for the reclaim, whose commit
waits for every span, before it has changed anything
(`fs_a_reclaim_commit_waits_for_a_data_op_between_its_steps`).

Since CF-1 chunk 10, the mutators' metadata funnels are
`_concurrent` (CAS-prepend) under those pins, so two mutators on DISTINCT
inodes no longer serialize on the metadata index either.

## 29.7 — The 9.8-BE lock-free metadata engine (CF-1)

The Bε-tree engine (`src/btree_engine/engine.c`) carries per-node **delta
chains**: a writer CAS-prepends a delta (`chain_prepend`, engine.c:1104)
instead of mutating the node; readers resolve chain → buffer → base. The
pieces:

- **CAS-prepend + seal windows:** a consolidation SEALS a chain head before
  folding; a prepend that observes a seal spins bounded
  (`ENG_SEAL_RETRY_MAX` = 65536, engine.c:867, `sched_yield` every 1024)
  then returns retriable `STM_EBUSY`. The mini-consolidation folds the BULK
  from a pre-seal head snapshot (the segment below a captured head is
  immutable — prepend-only); only the arrived-during-bulk suffix folds
  inside the seal (R174-F2: seal windows are O(suffix), not O(chain)).
- **The mini** runs opportunistically at a chain-depth threshold under
  **trylock** `serial_mu` (engine_internal.h:194) — it bails on contention;
  the commit-cadence chain bound (a commit's fold under `fs->global` EX
  cannot be starved) is the backstop.
- **Lazy-open single-flight:** the six serial `*_locked` bodies and the
  concurrent slow-warm path materialize a root only via `load_root_locked`
  on `commit_mu` (R174-F1: the double-materialise race — a lost acked
  prepend — is closed by construction).
- **Teardown (chunk 9b):** `stm_btree_engine_retire` splits teardown — the
  pool-touching implicit abort runs synchronously in the closer's thread;
  the RAM half (published tree + chains, cache, both mutexes, the struct)
  is **EBR-deferred** (`engine_free_ram_cb`), so a pinned reader that
  resolved the engine before its unpublish can never deref freed memory.
  Dataset slots are pointer-stable per-slot heap allocations (R175-F1: the
  realloc-moved flat array dangled every open engine's `vt_ctx`).
- **The funnels (chunk 10):** all 11 metadata funnels (inode/dirent/xattr/
  extent put/del/get shapes) run `_concurrent` with a self-pinning EBR
  discipline (`stm_ebr_thread_current`); the serial write APIs REFUSE a
  chained root (regime purity) — no production serial writer remains.

**R171 status update (was: a known-open P0 UAF family).** P0-1 (in-place
`eng_leaf_put` upsert vs a wait-free reader), P0-2 (engine freed under a
reader by rollback/`dataset_destroy`), and P0-4 (`invalidate_memtree` frees
the tree under a pinned reader) are **CLOSED** by chunks 9b + 10 (the
CAS-prepend write regime + the EBR-retire teardown + unpublish-then-retire
under `idx->lock`). P0-3 (#1232, unmount drain) remains the only open R171
row — production-mitigated (stratumd's shutdown drains workers first; see
§29.11).

## 29.8 — EBR, wait-free reads, and the STM_EBUSY retry policy

Wait-free reads take no rwlock: `stm_ebr_enter`, atomic-acquire-load the
root, descend chain → buffer → base, `stm_ebr_exit`. EBR (`src/ebr/ebr.c`)
keeps superseded nodes alive until every reader that could observe them has
exited its epoch; `stm_ebr_shutdown` is process-teardown-only (R175-F6).

**The EBUSY contract** (`include/stratum/btree_engine.h:501`): the engine's
internal retry restarts only a seal observed BEFORE any callback fired; a
MID-WALK seal/tombstone returns `STM_EBUSY` **immediately** (restarting
after emission would duplicate entries — only the caller can reset its
accumulation state). `STM_EBUSY` from a `_concurrent` API means only that
the wait-free op gave up on seals (`ENG_SEAL_RETRY_MAX` attempts), never
corruption. A bound on attempts runs out exactly when a sealer is off the
CPU under load, so no caller answers `STM_EBUSY` past its own bound any
more (OPEN-BUGS (dz)); each waits on the sealer's progress, as Linux pairs
an optimistic reader with a locked pass (`read_seqbegin_or_lock`):

- **Read ops (fs.c):** the wait-free sites fall back to a serial re-read
  under `fs->global` SH on `STM_ECORRUPT || STM_EBUSY` (R175-F2). The GET
  legs read through the blocking forms; the scan legs take the serial scan
  (it holds `serial_mu`, so it cannot meet a seal).
- **The blocking forms** (`stm_btree_engine_*_or_lock`, (dz) part a): the
  inode, dirent and xattr funnels (`in/di/xa_engine_get/put/del`) and
  write-path scans (`in_find_freed`, the dataset-state scan, dirent
  `drop_for_dir`, xattr `drop_for_ino`). The wait-free op runs first; on
  `STM_EBUSY` the op runs again holding `serial_mu`, which every sealer
  holds across its seal and publish, so it waits for the sealer and
  cannot meet a seal. These resolve their engine before the pin, borrowed
  under the caller's `fs->global` or index lock: each writes, or feeds a
  write, and a write into a retired engine would be lost, so `fs->global`
  must exclude a retire there in any case (the inode index's read of
  `next_ino` takes SH for the same reason). ONE deliberate exception:
  `stm_xattr_list` keeps its serial body -- its only production caller is
  the listxattr SH-fallback whose serial walk IS the forward-progress
  guarantee. The fallback holds the inode's shared pin across its two
  passes, because the xattr drops of an inode free or a reusing create
  run under SH (each with the inode's exclusive pin).
- **The trylocked forms** (`stm_btree_engine_*_or_trylock`, (dz) part b):
  every caller whose engine only its own EBR pin keeps alive -- the extent
  index (its funnels `ex_engine_get/put/del`, the per-ino collect, the
  global walk's concurrent mode, `stm_extent_iter_ds`,
  `stm_extent_ds_has_cold`, `stm_extent_count_for_ino_upto`), sync's
  lock-free read and the scrub's lookups. Such a caller may not wait for
  `serial_mu` (unpinned, the engine could be retired; pinned, it would hold
  up a commit draining pins), so the form TRIES it under the pin: taken,
  the op runs there; held, it answers `STM_EBUSY`, and the caller leaves
  its pin, waits in `stm_btree_engine_backoff` (a yield, then naps from
  50 us doubling to 1 ms), resolves the engine again and goes again, with
  no bound. The caller may hold only locks ordered before `serial_mu`
  (the extent index lock; the scrub's `s->lock`, the pool's shared lock
  and `sc.lock`; `fs->global` and inode pins). A scan's callers reset
  what a busy try collected, or have a re-emission-safe callback (below).
  The trylocked scan's locked leg, like the blocking one's, holds
  `serial_mu` to the end of its range, so a commit's flush waits for the
  rest of the walk; its forward-progress justification is in
  24-btree-engine.md ("The trylocked forms"): it runs only after a seal
  stayed visible across the wait-free leg's restarts, and a sliced leg
  could fail its next try and start the scan over.
- **`ex_global_walk_locked`** (the cross-pool paddr/cohabit walk on every
  extent insert/overwrite/reflink): the two HOT write-path checks run
  the trylocked scan, going again per dataset WITHOUT a ctx reset — their shared callback is MONOTONE
  (it only ever sets `collision`/`cohabit_ok`), so re-emission is
  idempotent; the three COLD accumulating walkers (count, validate-collect
  ×2) keep the serial scan, documented at the helper. `lookup_by_paddr`
  runs concurrent too: its caller, the scrub verify callback, holds no
  `fs->global`, so only an EBR pin keeps an engine a rollback retires under
  it alive, and each attempt resolves the engine inside that pin
  (`stm_dataset_index_get_engine_pinned`). Its callback stops at the first
  match, and a stopped scan returns `STM_OK`, so a match never comes from
  a try that went again.
- **`stm_extent_iter_ds`** (sync's whole-dataset walks) runs the trylocked
  scan, going again WITH a ctx reset, each try resolving
  the engine inside its pin, under the extent index's lock (no extent
  writer runs beside it, so it sees each extent op whole). Every caller
  today holds `fs->global`, which no retire runs beside; a walk outside it
  is safe too, and the race tests drive one: a rollback's swap, a destroy
  or a create's unwind retires the engine without waiting for it, and the
  pin keeps it until the walk leaves. A retired engine still reads whole: a node a
  retirer lets go is stamped with the current gen and can be given out
  again only by the commit after next, which cannot start while the next
  one waits at its txg advance for the lock the walk holds. A walk that
  fails is walked once more (a dataset destroyed under it is then found
  gone, no records); a second failure is the walk's own read or decode
  error. The pin is held for the whole walk, and EBR is process-wide: a
  long collect defers every retire in the process, every pool's included,
  so memory grows with the metadata write rate for its length, and a full
  bootstrap reserve that needs held-back entries naps up to 50 ms before
  it reuses them. Both are latency and memory, not correctness (OPEN-BUGS
  (db) owns bounding them).
- **`stm_extent_ds_has_cold`** (asked by the login's promote before it
  takes `fs->global`, at every login of a user-sealed home, where the
  usual answer is "none": a walk of every extent record) takes no lock:
  not `s->lock`, not the extent index's. It reads the engine in slices of
  at most 256 records, each inside an EBR pin of its own that it resolves
  the engine in (`stm_dataset_index_get_engine_pinned`), from the key
  after the last record the slice before it read past; so no commit,
  extent writer or retire waits for it, and the pin is short however
  large the dataset. An engine retired under a slice (a rollback's swap, a
  destroy, a close) is read no further than that slice's end. Its nodes
  go back to the pool, which can give one out again from the commit after
  next with no regard for pins (only a full reserve's early reuse waits
  for them, up to 50 ms), so a slice spanning two commits after the retire
  can meet one rewritten. Every node read is checked against the checksum
  its parent or the root pointer holds, before it is decrypted, so that
  read fails `STM_ECORRUPT`, and since a retired engine publishes nothing
  more, the engine's own heal (`publish_seq`) cannot see it: a
  slice that fails `STM_ECORRUPT` asks `stm_btree_engine_retired` under
  its pin, and on a retired engine resolves the engine again and reads on
  from where it was; on a live one the failure is the tree's and stands.
  A dataset gone at a slice's resolve holds no COLD record. The answer is
  the tree's as the scan passed it: "found" means a COLD record was there;
  "none" while extents change beside it can miss one that moved behind
  the scan (a shift of keys across a slice boundary, a rollback's older
  tree below the cursor), which only defers the promote to the next login.
- **Walks of a captured triple** -- `stm_extent_iter_ds_at` (a snapshot
  send's collect), the extent index's `stm_extent_index_collect_engine_*_at`,
  `_lookup_at_root`, `_lookup_or_next_at_root` and `_count_key_id_refs_at`,
  and the dataset index's verify, collect paddrs, scan range and lookup --
  open a throwaway engine of their own, from a copy of the dataset index's
  storage + crypt context taken under its lock, and walk it holding no index
  lock and no EBR pin: extent writers, engine resolves and commits go on
  beside them. The caller keeps the tree's nodes from reuse. A snapshot send
  holds the snapshot's long hold for its walk (`stm_snapshot_long_hold`, RAM
  only), so its delete and a rollback that would delete it answer
  `STM_EBUSY` meanwhile; the other callers hold `fs->global` (rollback,
  clone and destroy EX; the `.snaps` views and file reads SH, a `.snaps`
  extent read included), the sync's lock (the keyschema sweep, which holds
  back every commit) or `fs->txn` RD (a file handle's incarnation check). A
  send takes its long hold with no fs lock, so a rollback claims the newer
  snapshots it will delete at its pre-validate (`stm_snapshot_claim`): no
  hold lands on one between that check and the delete. One asked for
  meanwhile answers `STM_EBUSY`, since the rollback may still refuse and
  keep the snapshot; once the rollback has deleted it, `STM_ENOENT`.

Serial scans (`stm_btree_engine_scan_range`) hold `serial_mu` for the whole
walk — they cannot EBUSY, but they suppress the mini for the duration (the
#39/#40 chain-growth family). Post-CF-2c the deliberate exceptions above
remain on that path, with the dirent scans (`di_scan_dir`,
`stm_dirent_child_dirs`, `stm_dirent_readdir`) and
`stm_inode_count_for_ds`; each runs under `fs->global` (readdir's SH
fallback, `fs_dir_holds`, unlink, rename) or at mount, which is what keeps
its engine alive, or has no production caller (`count_for_ds`).

## 29.9 — Throughput characterization

**The default decision (2026-07-07, user call closed)**: `--fs-workers`
defaults to **1** (serial); the pool is opt-in. Basis: the A/B below —
gofmt inside noise between modes, fsbench single-in-flight −15..24%
under the pool — plus the #368 in-flight histogram (84% depth-1,
hw=5): today's clients cannot feed 4 workers, so the handoff tax buys
nothing. Revisit when a client can offer real depth (parallel build
actions / multi-user sessions / a pipelining kernel client).

**Re-tested 2026-07-08 (the Thylacine CF-4 measurement pass); the
default STANDS for a new reason**: post-CF-3 the ops are ms-scale
(bulk-Tread AEAD units, not the us-scale metadata ops the handoff-tax
verdict was measured on), but `--fs-workers 4` was still FLAT on the
go-build window (cold 20723 vs 20706 ms) — the 4-vCPU guest is
CPU-saturated by the compile processes plus the server's decrypt, so
parallelizing a CPU-BOUND server merely re-slices the same cores. The
lever that actually moved the window was cutting the work itself (the
Thylacine-side AT_HWCAP + libsodium-armcrypto chunk: hardware AEGIS
decrypt, ~43 MB/s -> ~2.2 GB/s measured in-guest; gofmt cold 21.3 ->
4.4 s). The pool's win case remains a server-CPU-idle configuration
(more vCPUs than active clients, or I/O-bound ops).

**Core-level (Area D, `tests/bench_concurrent_write.c` — still current):**
aggregate multi-thread write throughput is flat ~52–62 MB/s across 1→8
threads (writers funnel through the global `dirty_buffer->mu`, the
per-dataset `extent_index->lock`, `alloc->lock`, and the one-in-flight
bdev); the dominant single-thread cost is a fixed per-extent overhead
(64 KiB records ~52 MB/s; 4 MiB records ~200 MB/s, approaching the software
AEAD ceiling); commit cadence is irrelevant (1 commit == 8 commits).

**End-to-end (CF-2f, 2026-07-07; in-guest, HVF, cpus=4; identical
seed-restored pool per leg; `usr/fsbench` + the gofmt 91-pkg build):**

| measure | pool (workers=4) | serial (--fs-workers=1) |
|---|---|---|
| gofmt cold (91 pkgs) | 26.9 s | 27.6 s |
| gofmt warm | 3.7 s | 3.5 s |
| hello build / build2 | 6.0 / 6.0 s | 5.2 / 5.2 s |
| fsbench seqwrite | 9.16 MiB/s | 9.32 MiB/s |
| fsbench seqread (cold) | 26.8 MiB/s | 28.7 MiB/s |
| fsbench reread (dcache) | 78.3 MiB/s | 102.8 MiB/s |
| fsbench create | 1283 files/s | 1558 files/s |
| fsbench fsync | 39 files/s | 41 files/s |

Two honest findings, both tracked: (1) on op-dense SINGLE-in-flight
workloads the pool pays a per-op reader→worker handoff cost (reread −24%,
create −18%, hello −15%) and buys nothing on the gofmt build despite `-p 4`
— where parallel build actions actually serialize is an open question
(#368: guest-side tag concurrency? the package DAG? the core locks below
the pool?). (2) gofmt cold regressed ~23% vs the pre-CF-1 bar (21.8/21.9 s
→ 26.9/27.6 s) in BOTH pool modes with a byte-identical kernel — the delta
is CF-1-chunk-8-11-shaped (per-op EBR + chain machinery on the metadata
path), tracked as #367. The pool's designed win case — genuinely concurrent
in-flight tags — is real but not yet demonstrated by this workload.

## 29.10 — Tests

- `tests/test_9p_pool.c` (CF-2a/2b; 17 tests) — raw-frame client over a
  socketpair: pipelined mixed ops, Tflush of QUEUED/EXECUTING/UNKNOWN,
  duplicate-tag fatal, Tversion barrier + msize renegotiate, frame > msize,
  clean-EOF drain, back-pressure (64 slots), N=1 bypass equivalence, and the
  4 `pin_*` tests (clunk-wait REVERT-PROVEN via the busy==0 unpin abort;
  same-newfid walk/walk; shared-pin overlap; version-barrier wait). The
  determinism substrate is `stm_9p_server_set_test_hooks` (a phase-(b) park
  hook) + the pool's `pre_handle`/`on_fatal` hooks.
- `tests/test_compound_ops_concurrent.c` — the mature PARALLEL-3 suite +
  `cf2c_scan_ports_alloc_reuse_vs_write_storm` (create/unlink churn vs a
  write+commit storm + a post-join integrity probe).
- The 10 CF-2d injected tests across `test_inode/test_dirent/test_xattr/
  test_extent_index.c`, driven by `eng_test_busy_countdown`
  (engine_internal.h; skip-N-fire-once self-disabling / −2 fire-always;
  hooked at `insert/delete_concurrent` tops + per-emission in the CONCURRENT
  `leaf_merge_emit`) -- each form's leg lands an injected seal, a scan's
  leg resumes after the last key delivered, and with every wait-free try
  busy (-2) every op lands in a leg. The (dz) part b tests add a thread
  that holds `serial_mu`, so each waiting loop of the extent index, the
  lock-free read and the scrub's repair look is seen to go around and
  land; each was run against a mutant that answers the first busy try.
- `tests/test_concurrent_lf_read.c` + `tests/bench_concurrent_write.c`
  (Area D) — the wait-free-read stress + the §29.9 core scaling probe.
- `tests/test_rwlock.c`, `test_rwlock_under.c`, `test_rwlock_fs.c` --
  `stm_rwlock`: each of the hooks' aborts (by its message, in a child),
  sharing and exclusion, `tryrdlock` refused while a writer waits, and a
  writer getting in under a stream of readers that never lets go of the
  lock as a whole. `test_rwlock_under.c` runs the gate in its test mode,
  over a lock that prefers readers, so the gate's preference is what it
  sees on every host: the same stream starving a writer on that lock bare
  is its control; a new reader waits for a waiting writer, and for every
  writer counted; no reader is lost at a count-out (a stress over each
  lock of at least 2 s and at least 100 count-outs, capped at 20 s: a
  count-out waits for three readers to be scheduled, about 20 ms each on
  CI's macOS runner under the thread sanitizer); and a reader woken for
  another lock on its stripe waits again. The hooks refuse a 64th gated
  lock before taking it, so a sanitizer that tracks each lock a thread
  holds (TSan's deadlock detector stops at 64) never sees one past its
  limit, the gate's own mutex included; mutexes the caller holds are not
  counted. `test_rwlock_fs.c` lets a commit in under a stream of writes
  holding `fs->global` shared; the ctest entries `test_corvus_mount_rp_*`
  run the ENOSPC reclaim's witnesses in the test mode.

**Sanitizer posture:** macOS ASan + TSan are host-broken (hello-world-proven
environmental breakage, task #52); guard-malloc + UBSan are the local
substitutes (both green across the arc). A Linux ASan/LeakSan/TSan pass is
OWED infra (propose-then-execute; three deterministic payloads are staged:
the R175-F1 slot-growth regression, the 9b close race, the R174 leak
points).

## 29.11 — Known caveats / footguns

- **R171 P0-3 (#1232):** the wait-free read path does not synchronize
  against `stm_fs_unmount`; callers MUST quiesce in-flight reads before
  unmount. stratumd's shutdown joins the pool (CF2-I8) then the connection
  threads, so the production obligation holds. The only open R171 row.
- **O_APPEND cross-connection TOCTOU** — pre-existing, documented in
  `docs/cf-2-design.md` §4.3; not a CF-2 regression (same-connection appends
  serialize per-inode).
- The dirty buffer is a single global mutex; concurrent writers to distinct
  inodes still serialize there (§29.9 is why).
- The per-inode mutex is released between `stm_inode_lookup` and
  `stm_inode_set`, but the caller's per-inode PIN excludes any other writer
  across that window — do not remove the pin.
- The extent index's waiting loops hold its `idx->lock` while they wait for
  a sealer (or another holder) to let `serial_mu` go, with no bound: the
  lock order (`idx->lock`, then `serial_mu`) is what keeps that a wait and
  not a deadlock. Never take the extent index lock, `s->lock` or the
  pool's lock while holding a `serial_mu`, nor call into the extent index
  from a callback of a serial scan.
- A serial scan under `serial_mu` suppresses the mini for its duration; do
  not add new serial-scan callers without the `stm_xattr_list`-style
  forward-progress justification.
- The pool adds a measurable per-op cost on single-in-flight workloads
  (§29.9); `--fs-workers 1` is the untouched serial loop if a deployment is
  known single-threaded.

## 29.12 — The stm_sync layer (the RC arc)

This section exists because its OMISSION is how the tree's biggest
serializer went unmapped until the 2026-07-10 measurement (`docs/
rc-design.md` §1): everything above documents the fs core + engine as
concurrent, but every extent data op then funnels into `stm_sync_read_extent`
/ `stm_sync_write_extent` / truncate / punch, each of which takes **one
exclusive `s->lock` across the whole op** — extent-index lookup, blocking
bdev I/O, AEAD en/decrypt, dcache. Measured under `--fs-workers 4`: the
`s->lock` wait exploded ~4700× while the bdev wait stayed ~7 µs — the
workers never reach the device concurrently. `stm_sync` is therefore a
first-class concurrency surface, and the **RC arc** (`docs/rc-design.md`,
ratified 2026-07-10; spec modules `specs/dcache_ebr.tla` +
`specs/dek_guard.tla`) retires `s->lock` from the extent data path in
stages:

- **RC-1 (BUILT — this section's as-built):** the decrypted-extent cache is
  EBR-pinned with LOCK-FREE readers: heap-allocated immutable entries,
  atomic bucket chains, `dcache_wlock` serializing insert/evict/drain among
  themselves, unlink-then-EBR-retire on every removal (the destructor
  memzeroes + frees after the grace). Full as-built:
  `32-decrypted-extent-cache.md` §32.2–§32.4; the runtime witness is
  `tests/test_dcache_concurrent.c` (the pinned-reader hammer). At RC-1 the
  extent paths still hold `s->lock` — the cache no longer NEEDS it, which is
  what RC-2 harvests.
- **RC-2 (BUILT):** the read path holds NO `s->lock` on the common path.
  `stm_sync_read_extent`: atomic wedged gate → ONE EBR pin over the
  `_concurrent` extent lookup + the dcache probe (the record returns BY
  VALUE; nothing tree-resident outlives the pin) → on a miss,
  `sync_extent_fetch_decrypt` UNPINNED (the CAS index self-locks, the bdev
  self-locks, the decrypt is thread-local; a pin must never span device
  I/O) with a SHORT own pin around the DEK-map copy → RC-1 dcache insert.
  STM_EBUSY (a seal, with `serial_mu` held) goes again whole with a fresh
  pin after the engine's backoff; a thread with no EBR handle, and a miss
  whose unpinned fetch failed, fall back to the serial locked path. The snap
  read went lock-free on the same dispatch (its frozen-root lookup is
  self-locked). The under-lock decrypt entry
  (`sync_decrypt_extent_record_locked`) survives byte-equivalent for the
  truncate / migrate / snap-view / send compounds that legitimately hold
  `s->lock`. The DEK map is EBR-published immutable COW snapshots
  (`dek_guard.tla`; mutators under `s->lock` build-publish-retire; the
  swap-with-last in-place remove and the realloc-moving grow are DELETED —
  the modeled bugs are structurally gone). The same-inode read-vs-mutate
  exclusion moved to the fs layer: the per-inode slot lock is a rwlock and
  `stm_fs_read`'s extent arm holds it SHARED across the whole read (RC-I2;
  §29.5 + §29.6). `promote_cache` rides its own leaf mutex; `wedged` /
  `current_gen` are atomics. P0-3 (#1232) closed for real: stratumd's FS
  workers now carry a bump-before-spawn/drop-at-exit in-flight count that
  `stm_stratumd_run` drains after the accept loop exits, before any
  fs/ctl/scrub teardown — the pre-RC "drain" did not exist. Runtime
  witnesses: `tests/test_rc2_concurrent.c` (the read/overwrite hammer, the
  rotate+re-encrypt+sweep DEK hammer, the fs-level single-version RC-I2
  test, the pin-mode semantics).
- **RC-3 (BUILT):** the public `stm_sync_write_extent` is three-phase:
  `sync_write_reserve_locked` (brief `s->lock`: DEK resolve via the
  borrowed under-lock map walk, size math, per-device replica reserves,
  the gen capture) → `sync_write_encrypt_store` (NO `s->lock`: the AEAD
  encrypt + per-replica `stm_bdev_write`, all thread-local or self-locked
  — the measured bulk of a write; where disjoint-inode writers overlap)
  → `sync_write_index_commit_locked` (brief `s->lock`: the cold-overlap
  bookend + `stm_extent_overwrite` + the gated CF-5a dcache
  write-populate + drop/deref routing — ONE lock hold, so the
  scan-matches-overwrite atomicity vs every other extent mutator is
  exactly pre-RC-3). `stm_sync_write_extent_locked` (truncate's prefix
  re-encrypt) composes the same three helpers under its caller's single
  lock span, sequence-equivalent to the old monolith. The captured
  `write_gen` feeds the encrypt nonce, the record stamp, and the dcache
  key; nonce-unique across a phase-straddling gen advance, for every
  sealed piece has a serial of its own (`01-crypto.md`). THE new
  obligation the split opens: `stm_sync_keyschema_sweep` can prune the
  resolved CURRENT key mid-window (the zero-refs gate cannot see an
  un-indexed in-flight write) — closed by the epilogue's keyschema
  re-validation under the same lock hold that indexes, with a bounded
  whole-op retry against the fresh CURRENT (`write_key_liveness.tla`,
  clean + the `no_revalidate` buggy counterexample; exhaustion degrades
  to the fully-locked body — sweep-immune by construction, so a write
  never surfaces a transient, the RC-2 fallback precedent). Evict-dek
  mid-window does NOT fail the write (the
  keyschema entry persists; the record indexes,
  decryptable-on-reinstall) but its plaintext must not outlive the DEK
  denial: the write populate is pre-gated on DEK-slot liveness (fully
  serialized — the epilogue holds `s->lock`), and the RC-2 read-fetch
  populate — the same window, a pre-existing RC-2 latent — is closed
  EXACTLY at RC-6 (#35): the entry births probe-INVISIBLE (the
  `visible` flag the lock-free probe skips) and
  `dcache_publish_hot_gated` commits-or-kills it with the DEK-slot
  liveness re-check UNDER the same `dcache_wlock` hold that flips —
  no party can observe an unvalidated entry, retiring the
  RC-3-audit-F1 third-party residual (`specs/dcache_provisional.tla`
  `NoVisiblePostEvict`; the `stale_publish` buggy cfg is the
  split-design counterexample; see 32-decrypted-extent-cache.md
  I-dcache-6). COLD populates
  need no gate — they decrypt under the pool-wide `metadata_key`,
  backing-path-consistent. `stm_sync_truncate` / `stm_sync_punch_range`
  keep their single-lock compounds: punch refuses crossing extents
  (pure index work — nothing to unlock); truncate's crossing-extent
  re-encrypt stays under the compound span whose R41/R55 atomicity
  closures depend on it (the recorded sync.c "production extension"
  seam; zero measured weight in the build workload). Runtime witnesses:
  `tests/test_rc3_concurrent.c` (the disjoint-writer hammer, the
  deterministic key-liveness-retry regression via the phase-2 test
  hook, the writers-vs-rotate+sweep hammer) +
  `tests/test_corvus_mount.c` (`corvus_rc3_write_evict_window`,
  `corvus_rc3_read_evict_window` — both deterministic via the
  `sync_testing.h` window hooks, compiled out of production builds).
- **RC-4 (RAN — the gate HELD the default OFF):** the A/B re-ran
  post-RC-3 (six instrumented guest boots, snapshot-restored pool per
  boot). The pre-RC regression mechanism is GONE — `s->lock` wait is 0
  under `--fs-workers 4` (pre-RC: 141 ms) and per-window bdev
  count/service are byte-identical across arms — but workers=4 still
  does not WIN: same-build-day pairs regress the depth-1-dominated
  build windows +9-11% (disjoint ranges; within-arm spread <= 1.5%)
  while the deep gofmt windows are a wash. The residual is the pool's
  per-op dispatch handoff (reader->worker wake + writer-mutex), down
  from the CF-2f 15-24% but not free; the bdev one-in-flight wait rose
  0.006 -> ~27 ms cumulative (the stage-2 trigger fires; not
  load-bearing under the host page cache). `--fs-workers` therefore
  REMAINS OPT-IN; the recorded candidate that could flip it is
  adaptive dispatch (execute inline at depth 1, dispatch at
  depth >= 2) — a design fork, not silently built. Full record:
  `docs/rc-design.md` "As-built (RC-4)".

Compounds/admin/getters KEEP `s->lock` (brief). Lock order: `s->lock ->
dcache_wlock` and `s->lock -> promote_lock`; the dcache + promote-cache
functions never take `s->lock` (§29.5).

The RC-2 op-class table update for §29.6: the extent READ moved from the
"stm_sync serializes it anyway" implicit class to `fs->global` SH + the
per-inode SHARED pin + EBR pins in the sync layer — same-inode reads
parallel with each other, excluded against same-inode mutators (their
EXCLUSIVE pin), fully parallel across disjoint inodes.
