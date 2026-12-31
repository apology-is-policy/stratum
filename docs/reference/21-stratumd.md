# 21 — stratumd (Unix-socket daemon transport)

## Purpose

`stratumd` is the Unix-socket transport that hosts:

1. The filesystem-bound 9P2000.L server (`stm_9p_server`, see
   `20-9p.md`) on the FS socket.
2. **Optionally** the operator-state `/ctl/` server
   (`stm_lp9_server` + `stm_ctl_conn`, see `22-ctl.md`) on a
   second socket.

One stratumd process owns one mounted `stm_fs *`. Up to two listen
sockets bound. Each accepted connection on either socket gets a
fresh per-connection server instance + a **DETACHED pthread**
serving it — the PARALLEL-1 regime where neither socket serialises
accepts (TUI pollers, Prometheus scrapers, future kernel-9P mounts
don't block each other).

Header: `include/stratum/stratumd.h` (317 lines).
Impl: `src/cmd/stratumd/serve.c` (979 lines) +
      `src/cmd/stratumd/run.c` (311 lines, the `stm_stratumd_run` body
      called from both the standalone binary and `stratum serve` in the
      swiss-army monolith) + `src/cmd/stratumd/main.c` (13 lines wrapper).

## Defaults

```
STM_STRATUMD_DEFAULT_SOCKET        "/var/run/stratum.sock"
STM_STRATUMD_DEFAULT_BACKLOG       16
STM_STRATUMD_DEFAULT_SOCKET_MODE   0600
STM_STRATUMD_DEFAULT_IDLE_MS       30000  (30 s)
```

Socket mode 0600 is the only access-control gate until pluggable
auth backends land (forward-noted ARCH §10.10.3). R95 P1-1 / R11
P1-1 doctrine: the socket file's mode bits MUST be tight by default;
`chmod` failure during bind is fatal. R95 P3-1: stale-socket cleanup
verifies S_ISSOCK before unlink so the daemon never deletes an
arbitrary file at the configured path.

Idle timeout (30 s) bounds slow-loris hold time per R95 P2-1 — a
legitimate 9P client exchanges messages on millisecond timescales.

## Public API

```c
typedef struct stm_stratumd_opts {
    /* FS mount */
    const char *fs_path;             /* required */
    const char *keyfile_path;        /* legacy in-process unwrap */
    const char *janus_socket;        /* janus-routed unwrap */
    bool        read_only;
    const char *keyfile_passphrase;  /* SWISS-4m */
    size_t      keyfile_passphrase_len;

    /* Listen */
    const char *socket_path;         /* required (FS) */
    const char *ctl_socket_path;     /* optional (/ctl/) */
    int         backlog;
    mode_t      socket_mode;

    /* 9P */
    uint32_t    msize_max;
    uint64_t    root_dataset;
    uint32_t    idle_timeout_ms;

    /* Auth fallback */
    bool        allow_unauthenticated_peer;

    /* Stop signaling */
    atomic_bool *stop_flag;
} stm_stratumd_opts;

stm_status stm_stratumd_run         (const stm_stratumd_opts *opts);

/* Lower-level — testing + custom drivers */
int        stm_stratumd_listen_unix (const char *path, int backlog, mode_t mode);
stm_status stm_stratumd_serve_client(int fd, stm_fs *fs,
                                     uid_t peer_uid, gid_t peer_gid,
                                     uint32_t msize_max, uint64_t root_dataset,
                                     uint32_t idle_timeout_ms);
stm_status stm_stratumd_accept_loop (int listen_fd, stm_fs *fs,
                                     uint32_t msize_max, uint64_t root_dataset,
                                     uint32_t idle_timeout_ms,
                                     bool allow_unauthenticated_peer,
                                     atomic_bool *stop_flag);
stm_status stm_stratumd_serve_ctl_client (int fd, stm_ctl *ctl,
                                          uid_t peer_uid, gid_t peer_gid,
                                          uint32_t msize_max,
                                          uint32_t idle_timeout_ms);
stm_status stm_stratumd_accept_ctl_loop  (int listen_fd, stm_ctl *ctl,
                                          uint32_t msize_max,
                                          uint32_t idle_timeout_ms,
                                          bool allow_unauthenticated_peer,
                                          atomic_bool *stop_flag);
```

`stm_stratumd_run` is the high-level entry: mount → bind → accept-
loops → unmount. Blocks for the daemon's lifetime; tests run it on a
worker pthread and signal stop_flag from the controlling thread.

The lower-level entry points exist so tests can compose the daemon's
pieces (e.g., pre-bind a socket fd, hand-craft a connection without
actually accept()'ing) — they're NOT part of the deployment surface.

## Implementation

### Lifecycle (`stm_stratumd_run`)

```
1. Validate opts.
2. Mount fs (stm_fs_mount + opts->keyfile_* / opts->janus_socket).
   A refused mount gets a stderr line saying why, where its status tells
   (say_why_mount_failed): among them STM_ECORRUPT, a volume whose records
   contradict each other or cannot be read, with a second line on what
   --read-only would do about the first.
   A read-only mount over records that contradict each other gets a line
   that says so, one with the count of the files, and one for each of the
   first 64: its dataset and its path, the first that a walk down the
   dataset's directories meets, or its number where none has it
   (say_conflicts). In a name, here and in the lines on damaged datasets, a
   control character, one that turns the text around and a byte that is not
   UTF-8 are each written as "?".
   The walk comes to each directory once and ends with the last file
   found; for one that no directory has it reads them all, before the
   socket is there.
   A pool that mounted without a DAMAGED dataset (OPEN-BUGS (ca),
   12-dataset) gets one stderr line naming the count, then one per
   dataset (`dataset <id> (<name>): <reason> (rc=<status>)`, the reason
   "the device failed a read of its tree" for STM_EIO, else "its tree
   failed its integrity check"), then advice to mount read-only first to
   recover one by other means; serving goes on. A read-write mount whose
   bootstrap reconcile did not complete (stm_fs_reconcile_status: a
   damaged tree, a node only a snapshot holds, memory) gets a line
   saying so with its status and what stays allocated until one does.
3. If opts->ctl_socket_path != NULL:
     a. stm_ctl_create(fs, &ctl).
     b. stm_ctl_attach_pool(ctl, stm_fs_pool(fs)).
     c. stm_scrub_create(stm_fs_sync(fs), &scrub).
     d. stm_sync_scrub_install_production_cb(stm_fs_sync(fs), scrub).
     e. stm_ctl_attach_scrub(ctl, scrub).
     f. stm_ctl_set_admin_uid(ctl, geteuid()).
   ALL attaches MUST complete BEFORE any worker pthread is spawned
   (R97 P2-2 timing barrier — pthread_create provides the
   happens-before for unsynchronised worker reads of c->fs / c->pool /
   c->scrub / c->admin_uid).
4. Bind FS listen socket via stm_stratumd_listen_unix.
5. If /ctl/ enabled: bind /ctl/ listen socket on a second pthread
   (stm_stratumd_accept_ctl_loop worker).
6. Run stm_stratumd_accept_loop on the calling thread (FS socket).
7. On stop_flag: end the FS connections (stratumd_conns_finish) →
   shutdown(2) both listen fds → join the /ctl/ accept worker → end
   the /ctl/ connections → stm_ctl_destroy (BLOCKS on worker_cv until every
   per-conn worker has decremented worker_count) → stm_scrub_close
   → stm_fs_unmount.
```

### Concurrent-accept regime (PARALLEL-1)

Each accept loop (FS + /ctl/) is its OWN pthread. Each accept spawns
a DETACHED pthread (`pthread_create` + `pthread_detach`) serving that
one connection. The accept loop never blocks on serve.

Pre-PARALLEL-1 the /ctl/ socket was one-connection-at-a-time
(`serve_one → accept → serve_one`); P9.5-PARALLEL-1 retired that. The
FS socket has always been concurrent-accept.

### How a stop ends the connections

`stratumd_conns_finish` ends every connection of one accept loop once
that loop has ended. On return no worker touches the fs, the ctl or the
policy again, so they can be torn down.

- **Where a connection can be dup'd** (a host): its reading side is shut,
  so its worker ends at its next read, after the request in hand. Past
  `STRATUMD_STOP_GRACE_MS` (2 s) the writing side is shut as well.
- **Where it has one descriptor** (Thylacine): nothing wakes a worker that
  waits in a read, so none is woken. Each connection has a word of state
  (`struct stratumd_conn`): the requests in hand, the threads at work, and
  two marks. A stop sets `CONN_STOPPING`, after which no request is taken
  up; waits up to the grace for the requests in hand; sets `CONN_CUT`,
  after which no work is begun; waits for the work begun, however long it
  takes; and then ends the 9P server of each connection itself
  (`stratumd_conns_take`).

The rule for a worker, serial loop and pool alike: a request is in hand
from `stratumd_req_begin`, once its size is read, to `stratumd_req_end`,
once its answer is written, and the server, the fs, the ctl and the policy
are touched only between `stratumd_work_begin` and `stratumd_work_end`.
A `false` from either begin means that the connection is over. Anything
new on this path keeps to it, or a stop frees it from under the worker.

`stm_stratumd_test_one_descriptor` chooses the second arm on a host, which
is how `tests/test_9p_socket.c` runs it.
A worker that a stop left in its read ends when its client goes, and looks
at the pool's test hooks on the way out. So the hooks are published
atomically, and a test that stops a daemon gives them in a static table.

### Signal-mask discipline (R113 P1-1, load-bearing)

ALL worker pthreads (the /ctl/ accept-loop AND every per-connection
detached worker on both sockets) are spawned with
SIGINT/SIGTERM/SIGHUP/SIGQUIT BLOCKED. Pattern:

```c
sigset_t block_set, prev;
sigemptyset(&block_set);
sigaddset(&block_set, SIGINT);  /* + TERM, HUP, QUIT */
pthread_sigmask(SIG_BLOCK, &block_set, &prev);
pthread_create(&t, NULL, worker, ...);
pthread_sigmask(SIG_SETMASK, &prev, NULL);
```

Process-directed signals route to the calling (main) thread, which
observes `stop_flag` and drives shutdown. Without this discipline,
POSIX may deliver the signal to ANY unmasked thread; if it lands on
a worker, the worker exits but the accept loop blocks forever in
accept() → the daemon hangs.

Future multi-threaded extensions (auth-backend workers, etc.) MUST
adopt the same convention: main thread receives signals; worker
threads have signals masked.

### Per-connection auth (SO_PEERCRED / getpeereid)

Linux: `getsockopt(SO_PEERCRED)` reads peer ucred.
macOS/*BSD: `getpeereid()`.

If resolution fails AND `allow_unauthenticated_peer == false` (the
default), the connection is REFUSED (R95 P2-2 — fail-closed posture).
`allow_unauthenticated_peer = true` opts INTO a legacy fallback (peer
= daemon's own uid/gid); intended for testing on exotic platforms or
controlled deployments only.

### Per-connection 9P-server lifecycle (FS)

```
accept(listen_fd) → fd
resolve_peer(fd, &uid, &gid)
SO_RCVTIMEO + SO_SNDTIMEO = idle_timeout_ms
stm_9p_server_create(fs, root_dataset, uid, gid, msize_max, &s)
loop:
  read 4-byte size header → req_len
  bounds-check req_len in [STM_9P_HDR_SIZE, msize_max]
  read body
  stm_9p_server_handle(s, req, req_len, resp_buf, resp_cap, &resp_len)
  write resp
stm_9p_server_destroy(s)
close(fd)
```

### A device that is handed over open (`--device-fd N`)

Opts `device_fd_named` + `device_fd`. The device is the regular file that
whoever started the daemon has open as descriptor N; `<fs-path>` only names it
in what is said about it, and is never opened, looked up or created. It is for a
system where the disks lie behind another program: on Thylacine a card's server
serves each partition as a file, and the first program opens it and hands it on.
The daemon then needs no right to any hardware, and cannot reach another disk.

`device_fd_claim` refuses with a sentence and `STM_EINVAL`, before a byte is
read: descriptors 0 to 2 (the daemon's own lines would be written into the
pool), nothing open there, no regular file, an empty one, one open for
appending (Linux appends a `pwrite` to it wherever it was meant to go), one not
open for reading, one open for reading alone without `--read-only`, and
`--role client`, which has no device. A descriptor open for writing serves
`--read-only` as well. What is refused as an argument: anything but decimal
digits that fit an `int`.

The file is locked with `flock`, as an image opened by name is, so either way
of having it keeps the other out (`already open in another stratumd`). The lock
belongs to the open file, not to the daemon: a starter that keeps its
descriptor keeps the lock after the daemon has ended. A descriptor open for
reading alone takes a shared lock: an exclusive one wants a descriptor that can
write on Thylacine and on NFS. So several daemons may read one file, and none
may write to it meanwhile. The file's server may give no lock (`ENOLCK`): a card's has none and
has each file open once at a time instead, and Stratum's own has room for so many. The
daemon says that and serves.

Tests: `test_device_fd`, against a real daemon. The name given is another
volume's, which stays as it was byte for byte, or nobody's, which is not
created; each refusal by its sentence, the volume unchanged; reading alone; a
second daemon, by descriptor and by name; and two that read, which keep a writer out.

### The periodic commit (`--commit-interval S`)

What nobody syncs is committed 5 s after it was written, or S seconds; 0 is
never. The thread is the mount's (`stm_fs_set_commit_interval`, `src/fs/fs.c`);
the daemon starts it as the last step before its socket takes its path, and the
unmount ends it, a commit that runs being finished first. In the library, and
so in `stm_stratumd_opts`, 0 is the default. `--role client` has no pool and
refuses the option.

- The time counts from the oldest change that no commit holds. That is known
  from the admission: every operation that changes the pool claims what it adds
  before it does (`fs_admit_mark_locked`), and each commit starts an epoch
  without a claim. The first claim of an epoch wakes the thread, which sleeps
  without a timeout until then: an idle daemon is not woken by it.
- It comes before its time once what the epoch's changes claim needs half of the
  metadata nodes that they may still take, or 128 MiB of them (`FS_EARLY_NODES`,
  the memory pressure of ARCHITECTURE.md 3.7.1). An operation that finds no room
  for its claim commits itself, with the whole buffer still to be written and
  everybody else shut out; the timer makes that room beside the others, and what
  one commit has to write has a bound. The claims are the worst case, some twenty
  times what is written for files of a few KiB, and an epoch's first changes claim
  the most (`fs_admit_early_from`). Where fewer than 1,024 nodes are left (16 MiB,
  `FS_EARLY_LEAST`) it does not hurry: some hundred new files fill such an epoch, no
  more than a refused operation then writes, and each commit has costs of its own.
  A commit that failed is not hurried either. What a read of cold data claims for its
  count hurries nothing by itself; the next change sees it.
- It drains the files with buffered bytes one by one, each under its own pin, as
  a flush of one does (`fs_timer_drain`). Then it commits as an operation out of
  room does: `fs->global` shared and `fs->txn` exclusive, so between the spans of
  all others, with a drain of what has come since. The first part is done again while
  it finds more than 64 files (`FS_TIMER_FEW`), a quarter fewer each time, and the
  change has not waited for its interval: what comes as fast as it is drained is
  left to the second. So that there is time for it, the thread looks four times in
  the last quarter of the interval, and begins there and then when more than 64
  files wait. Beside the first part the
  others go on; what needs the buffer (a buffered write, a read of a file with
  buffered bytes) waits for the drain of one file, of which 8 MiB at the most are
  buffered (small pieces inside large records have each record written anew).
  Behind the second waits what changes the pool, and such a read for as long as
  its drain takes. A read of a file without buffered bytes waits for neither.
- A file that finds no room for its bytes keeps no other from being drained. For
  those that are left it goes on as `stm_fs_commit`,
  which gives back what was freed and shuts everybody out meanwhile. A drain that
  fails for another reason, a device that refuses writes, does not: room is no
  help there.
- A create that waits outside its span with an inode allocated and not named yet
  (reference/29) has the thread look again 10 ms later, for one interval and for
  one second at the most, and what it drains meanwhile ends with that. It counts from
  when it found one first, or from the change's own time where the thread began ahead of
  that: a commit there and a cut of the power would leave that
  inode for ever.
- A scrub's state goes into the next uberblock and is no operation's; `/ctl`'s
  verbs mark it themselves (`stm_fs_note_change`), which waits for a commit that
  runs: the end of one that has not taken the state must not end its mark.
- A sync that comes first takes the change with it, and the thread finds
  nothing to do.
- A failed drain is tried again after 1, 2, 4, 8 and 16 intervals, and every 16
  from there; one that began ahead of the change's time, or early, first at that time.
  Each such try drains beside the others first. A failed commit wedges the pool.
  Nobody asked for that one, so an event says it (`periodic-commit: ends, ...`), and
  the thread commits no more.
- The thread also finishes what a logout, or the destroy of a home, could not see
  wiped, because a reader was pinned for longer than it waits
  (`32-decrypted-extent-cache.md`, I-dcache-3). That goes on when it has ended committing.
- With `--read-only` and in the provisioning mode the option is taken and does
  nothing: neither has a change that waits.

Tests: `test_fs_commit_timer`; with a real daemon and a `kill -9`,
`test_multi_stratumd_crash`.

### What a connection keeps of its last requests

A connection has frames that it keeps from one request to the next: the two of
the serial loops (the file system's and `/ctl`'s), and in the pool the reader's
buffer, its own answer and one answer for each worker. A connection may outlive a
logout, so it keeps nothing of a home in them for long (`stratumd_frame`,
`src/cmd/stratumd/fs_pool.h`): what a frame holds is wiped as soon as its answer
is sent if that is 4 KiB at the most, and else 100 ms after it last held more,
whether small requests come meanwhile or none. So a program that reads a file in
big pieces pays for no wipe between two of them.
Until 2026-12-29 a frame was wiped at the end of its connection alone, and then
whole: 16 MiB of memory that nobody had touched for each `/ctl` connection.

A frame knows how much of it was written (`used`); no more is wiped. A read that
fails half way wipes what it had read itself (`h_read`), for the Rlerror that goes
out in its place is a few bytes long.

Tests: `p9_serial_at_rest_keeps_nothing`, `p9_serial_small_ones_keep_no_big_one`,
`p9_serial_busy_pays_for_no_wipe` and the same three of the pool's reader and of a
worker (`test_9p_pool`); `p9_pool_worker_that_never_waits_keeps_nothing`, with the
next request in the queue each time; `p9_serial_a_request_cut_short_leaves_nothing` and the same
of the pool; `p9_a_read_that_fails_leaves_nothing_in_the_frame` (`test_9p`). In
`test_9p_pool` the server's own sources have a `free` that looks into what it is
given (`tests/freed.h`; `26-fs-write-path.md`), so a request or an answer that is
freed as it is fails these tests too.

### The CF-2a dispatch pool (per-connection worker pool)

`--fs-workers N` (opts `fs_workers`; 0 = auto = 4 flat, 1 = the serial
loop above byte-unchanged, 2..16 = pool). Published process-wide once
at the top of `stm_stratumd_run` (the `g_bake_owner_*` discipline);
every direct caller of `stm_stratumd_serve_client` (tests, proxy)
defaults to serial. Design + invariants: `docs/cf-2-design.md` §3
(CF2-I1..I9); implementation `src/cmd/stratumd/fs_pool.{c,h}`.

```
serve_client:  workers >= 2 → stm_fs_pool_serve(fd, s, workers, uid, policy)

reader (the connection thread)      N workers
──────────────────────────────      ─────────────────────────────────
read frame (idle-aware header:      pop slot from the FIFO ring
 RCVTIMEO expiry retries while       cancelled/dead → discard frame
 ops are in flight; fatal only       stm_9p_server_handle → private
 when fully idle)                     resp buffer (sized to the
Tversion → barrier (drain all),       negotiated msize, re-sized at
 handle inline, republish msize       the version barrier)
Tflush   → cancel QUEUED +Rflush;    dead peer → no reply,
 wait EXECUTING/REPLYING, then       else REPLYING (tag retired for
 Rflush (ordered after the            admission — tag-0 reuse is
 flushed op's reply)                  race-free) → write_full under
                                      write_mu → FREE + broadcast
Tattach  → policy gate inline
else     → admit: 64 slots, dup-
 in-flight tag = fatal, frame
 gate = NEGOTIATED msize, queued-
 bytes budget max(1MiB, 4×msize);
 back-pressure blocks the reader
```

Teardown: clean EOF drains (queued + executing ops reply — a client
may half-close and still read); errors abandon the queue; reader joins
every worker BEFORE `stm_9p_server_destroy` + `close(fd)`. Exactly one
reply per admitted request, zero for flushed-while-queued. The pool is
STRICTER than the serial loop in two documented ways: frames above the
negotiated msize (serial: msize_max) and duplicate in-flight tags
(serial: unobservable) are connection-fatal. A test hook
(`stm_fs_pool_set_test_hooks`) parks chosen tags inside the worker for
deterministic flush/overlap tests — NULL in production.

### Per-connection /ctl/ lifecycle (P9-CTL-2c → PARALLEL-1)

```
accept(ctl_listen_fd) → fd
resolve_peer(fd, &uid, &gid)
SO_RCVTIMEO + SO_SNDTIMEO = idle_timeout_ms
stm_ctl_conn_create(ctl, uid, gid, &cn)    ← increments worker_count
stm_lp9_server_create(&lp9_vops_table = stm_ctl_vops(),
                       ctx = cn,            ← per-conn pointer, NOT ctl
                       root_qid = stm_ctl_root(cn->ctl),
                       msize_max, &s)
loop: read/dispatch/write   (same framing as FS)
stm_lp9_server_destroy(s)
stm_ctl_conn_destroy(cn)                    ← decrements worker_count + bcast cv
close(fd)
```

### Trust boundaries

1. **Wire framing**: read 4-byte LE size header; reject sizes
   outside `[STM_9P_HDR_SIZE, msize_max]` (FS) /
   `[STM_LP9_HDR_SIZE, msize_max]` (/ctl/); out-of-range disconnects.
2. **Peer credentials**: SO_PEERCRED / getpeereid; refuse-by-default
   on resolution failure (R95 P2-2).
3. **fs lifecycle**: mount/unmount in `stm_stratumd_run`, NOT
   per-connection. Concurrent serving against one `stm_fs *` IS
   the regime under which the audit-derived guards
   (`stm_fs_*` re-snapshot patterns, R128/R130 pre-flush wiring)
   become observable.
4. **/ctl/ lifecycle ordering** (P9.5-PARALLEL-1, load-bearing):
   shutdown is `servers → ctl_destroy (blocks on worker_cv) →
   scrub_close → fs_unmount`. Reversal trips R26 P3-4 / ctl.h
   Lifetime contract.
5. **Stale socket cleanup** (R95 P3-1): bind path is unlinked
   ONLY if S_ISSOCK is true. Defends against a confused operator
   pointing `socket_path` at a regular file.
6. **Idle timeout** (R95 P2-1): SO_RCVTIMEO + SO_SNDTIMEO applied
   to each accepted fd before the per-message loop starts.
7. **/ctl/ admin uid policy** (P9-CTL-1d-uid → PARALLEL-1):
   `stm_ctl_set_admin_uid(ctl, geteuid())` is called ONCE at
   startup, BEFORE any worker pthread spawn. The pthread_create
   barrier provides the happens-before for worker reads of
   `c->admin_uid`. R97 P2-2 carry.
8. **stm_ctl attaches** (S5-PRE-A): pool + scrub attaches happen
   AFTER `stm_ctl_create` and BEFORE `stm_ctl_set_admin_uid` —
   preserving the timing barrier so workers see consistent
   subsystem pointers.

## Spec composition

stratumd itself has no dedicated TLA+ spec — it's the transport
glue, not a state machine. The spec composition is by reference:

- The FS server it hosts composes against `specs/fid.tla` +
  `specs/namespace.tla` + `specs/locks.tla` per connection.
- The /ctl/ server it hosts composes against
  `specs/ctl_conn.tla` per connection.
- The client-mode proxy (TLY-A2-impl-2) composes against
  `specs/multi_stratumd.tla::{ClientAdmitsDataset,
  CrossClientIsolation}`. The proxy is a transparent forwarder;
  the spec abstracts it as a per-client admit predicate.
- The corvus notify consumer (TLY-A4) composes against
  `specs/eviction.tla` (4 invariants on data-sealed-on-exit
  + stop-before-unmount + in-flight-drain + consumer-escalates).
- Workers run concurrently within and across sockets; the spec
  invariants hold by the per-conn state-isolation discipline +
  the worker_count refcount lifecycle.

## Client mode (TLY-A2-impl-2)

When `opts->client_mode == true`, `stm_stratumd_run` dispatches to
the internal `stratumd_run_client` helper. The per-user stratumd
mounts no fs, exposes no /ctl/, and refuses-loud on any of:
`fs_path`, `keyfile_path`, `janus_socket`, `ctl_socket_path`,
`user_policy`, `bind_pool_serial` (each gets its own stderr line
naming the specific incompatibility).

Required fields:
- `coordinator_socket_path` — coord's FS socket; dialed afresh per
  accepted upstream conn (per-conn fid namespace contract).
- `socket_path` — the per-user stratumd's listen socket.

Optional fields:
- `datasets_allowed` / `n_datasets_allowed` — borrowed array of
  pattern strings (`*` one-level + `**` recursive glob; see
  `dataset_pattern.h`). NULL/0 = no Tattach gate (test posture);
  production MUST populate.

The proxy worker (`stm_proxy_9p_serve_client` in `proxy_9p.c`)
intercepts Tattach for `aname` validation and forwards every
other frame byte-for-byte (identity fid map). Tattach refusal
emits Rlerror(EACCES) directly to upstream without ever touching
coord — refuse-don't-defer doctrine (R139 carry).

## Bilateral authentication (TLY-A2-impl-3)

Layer-2 of the Thylacine auth posture per design §4. Two
complementary gates:

- **Coord-side accept-time refusal**: when `user_policy` is
  non-empty AND the SO_PEERCRED-derived peer uid has no entry
  in the policy table, `stm_stratumd_accept_loop` closes the
  conn BEFORE spawning a worker. uid 0 has NO special bypass;
  the operator MUST add a `uid=0:...` entry for
  `stratumd-system`. NULL/empty policy → no gate (back-compat).
- **Client-side downstream coord-uid check**: opt-in via
  `--coordinator-uid <N>` (`opts.coordinator_uid_check_enabled`
  + `opts.coordinator_uid`). After `dial_coord` succeeds the
  proxy verifies the dialed coord's peer uid via SO_PEERCRED /
  getpeereid; mismatch → close + STM_EBACKEND. Defense against
  socket-bind impersonation. Default-disabled for back-compat.

## Corvus provisioning mode (TLY-A3-keyslot-wrap)

When `opts->provision_corvus == true`, `stm_stratumd_run` dispatches
to the internal `stratumd_run_provision` helper — a one-shot:
mount → create a corvus-encrypted dataset → unmount → return. It
binds no socket and does not block. The unmount's final
`stm_sync_commit` is what makes the new dataset + its CURRENT
`STM_KS_WRAPPER_CORVUS` keyslot durable.

CLI: `--provision-corvus-dataset <name>` (the trigger + the new
dataset's Stratum-namespace name), `--corvus-dataset-path <path>`
(corvus's AEAD-AD identity, e.g. `users/<name>`), optional
`--provision-parent <id>` (default 1, the root dataset). Requires
the pool wrap source (`--keyfile` / `--janus-socket` /
`--passphrase-stdin`) to mount, plus `--corvus-session-token-file`
(the WRAP needs a token) and optionally `--corvus-socket`.

`stratumd_run_provision` refuses-loud on misconfig (each its own
stderr line): missing `--corvus-dataset-path` / token-file;
`--read-only` (provisioning writes); `--ctl-listen` (one-shot
serves nothing). The corvus dataset path is operator-supplied — its
length is bounded (`STM_CORVUS_DATASET_MAX`) and control bytes are
refused (R99 line-injection doctrine). Flow:
`stm_fs_create_dataset_corvus` (compose dataset-table create +
`stm_sync_add_dataset_key_corvus` WRAP, rollback on failure) →
`stm_fs_init_dataset_root` (so the dataset is immediately
attachable) → `stm_fs_unmount` (the durable commit). The 33-byte
session token is loaded into an mlock'd buffer for the WRAP and
`stm_ct_memzero`'d + freed before unmount.

## Tests

- `tests/test_9p_pool.c` — CF-2a: 13 pool tests over a
  socketpair (the test hook parks chosen tags inside a worker, so
  flush-of-EXECUTING / worker-overlap / queued-cancellation are test-
  scheduled): pipelined exactly-once storm, provable 2-worker
  overlap, Tflush of unknown/EXECUTING (the op ran: its reply, then
  the Rflush — never Rflush-first, never the Rflush alone)/
  QUEUED (never executes; Rflush precedes worker release), tag reuse
  straight after a queued-flush (the self-audit F1 regression —
  non-vacuity proven by reverting the lookup fix), a 5000-op
  synchronous tag-0 storm (the boot-gate F2 shape; the race window is
  substrate-dependent, so the pool-on boot gate is its true witness),
  Tversion barrier + fid reset, duplicate-tag + oversize-frame
  connection-fatal, clean-EOF pipeline drain, 82-op back-pressure
  with zero drops, serial-vs-pool byte equivalence (CF2-I7), and
  requests with no room behind the closes sent before them (CF2-I9).
- `tests/test_stratumd_ctl.c` — exercises the daemon end-to-end:
  spawn stratumd as a child process via the standalone binary
  (`stratumd`), dial both sockets via libstratum-9p, drive both
  sides, validate clean shutdown.
- `tests/test_ctl_concurrent.c` — in-process /ctl/-side
  concurrent regime tests against `stm_ctl` + `stm_ctl_conn`.
- `tests/test_ctl_conn_lifecycle.c` — refcount + destroy-blocks-
  on-cv tests.
- `tools/stratum/tests/concurrent_ctl.rs` -- end-to-end Rust
  test driving N libstratum-9p clients in parallel against the
  /ctl/ socket; asserts wall-time bound for the concurrent-accept
  payoff.

## Status

| Feature | State | Notes |
|---|---|---|
| Single FS socket + serial accept | LIVE | P9-9P-4 baseline |
| /ctl/ second socket (P9-CTL-2c) | LIVE | Optional via `ctl_socket_path` |
| Concurrent accept on both sockets (P9.5-PARALLEL-1) | LIVE | Detached per-conn pthread each |
| SO_PEERCRED / getpeereid auth | LIVE | Linux + macOS/*BSD |
| Refuse-by-default on auth-resolve failure (R95 P2-2) | LIVE | `allow_unauthenticated_peer` opt-in |
| 0600 socket mode (R95 P1-1) | LIVE | DEFAULT_SOCKET_MODE; chmod-failure fatal |
| Stale-socket cleanup with S_ISSOCK gate (R95 P3-1) | LIVE | Defense-in-depth at bind |
| Idle timeout (R95 P2-1) | LIVE | 30 s default; per-fd SO_*TIMEO |
| Signal-mask discipline on workers (R113 P1-1) | LIVE | SIGINT/TERM/HUP/QUIT blocked |
| Pluggable auth backends (factotum / SASL / token) | DEFERRED | ARCH §10.10.3 forward-noted |
| Lifecycle ordering (servers → ctl_destroy → scrub_close → fs_unmount) | LIVE | R26 P3-4 + ctl.h contract |
| TLY-A1: `--bind-pool-serial` + `STM_ESERIAL` | LIVE | Thylacine pool binding (`f89e5a9` + R137 close) |
| TLY-A4: corvus SESSION_CLOSED consumer + `STM_ECORVUSGONE` | LIVE | `corvus_notify.{h,c}` + `eviction.tla` (`f37c518` + R138 close) |
| TLY-A2-impl-1: coord mode `--user-policy` Tattach gate | LIVE | `stratumd_check_tattach` refuse-don't-defer (`ad55173` + R139 close) |
| TLY-A2-impl-2: client mode raw 9P proxy + `--datasets-allowed` | LIVE | `proxy_9p.{h,c}` (`9d954ce` + R140 audit) |
| TLY-A2-impl-3: bilateral SO_PEERCRED (accept-time + `--coordinator-uid`) | LIVE | `0c16d91` + R141 audit |
| TLY-A2-impl-4: crash recovery sweep tests | LIVE | `test_multi_stratumd_crash.c` (3 scenarios) + R142 audit |
| TLY-A2-impl-5: 72-hour stress | DEFERRED | GCP-gated; 4 clients concurrent for long-form sweep |
| TLY-A3-impl-1: corvus UNWRAP codec + token loader | LIVE | `src/corvus_client/` -- pure codec (`1eb7480`) |
| TLY-A3-impl-2: corvus UNWRAP transport + retry | LIVE | `stm_corvus_unwrap_once` + `stm_corvus_unwrap` (Q9 backoff); raw AF_UNIX (`58a7253`) |
| TLY-A3-keyslot-impl-3b: mount-time UNWRAP wiring + CLI | LIVE | `--corvus-socket` + `--corvus-session-token-file` → `stm_fs_mount_opts` → `stm_sync_open`'s `stm_corvus_mount_cfg`; `sync_unwrap_cb` routes `STM_KS_WRAPPER_CORVUS` slots |
| TLY-A5-impl-1c: corvus-principal gate `--corvus-admin-uid` | LIVE | CLI → `stm_stratumd_opts.corvus_admin_uid` → `stm_ctl_set_corvus_admin_uid`; the `/ctl/` `mark-snapshot-compromised` verb admits that uid alongside admin (`unmark` stays strict-admin). Requires `--ctl-listen` |
| CF-2a: per-connection FS worker pool (`--fs-workers`, default auto=4) | LIVE | `fs_pool.{c,h}`; reader-demux + N workers + writer mutex; real Tflush; Tversion barrier; N=1 = the serial loop byte-unchanged. Design `docs/cf-2-design.md`; audit folds into the CF-2 close (R176) |
| TLY-A3-keyslot-wrap: one-shot `--provision-corvus-dataset` mode | LIVE | `stratumd_run_provision` → `stm_fs_create_dataset_corvus` (corvus WRAP) + `stm_fs_init_dataset_root`; non-serving; `test_corvus_provision.c` |

The corvus UNWRAP client (`src/corvus_client/`) is a standalone
library, NOT part of stratumd's transport, but is listed here because
it is consumed by stratumd at mount time (TLY-A3-impl-3). Its
audit-trigger surface is the "corvus UNWRAP client (v2)" row in
CLAUDE.md's trigger list. A dedicated `reference/24-corvus_client.md`
section folds in at TLY-A3-impl-3 close (when the module is as-built
complete with the mount path wired).

Audit class: changes to wire framing, peer-cred resolution, socket
binding, the lifecycle ordering, or signal-mask discipline MUST be
re-audited (R95 / R97 / R113 / R131 doctrine + the "stratumd
Unix-socket transport (v2)" row in CLAUDE.md's trigger list).
