# 23 — libstratum-9p (synchronous 9P2000.L client)

## Purpose

`libstratum-9p` is **the stable public ABI** per ARCH §10.2: "all
language bindings wrap it." Stratum's daemon model is a single 9P
server on a Unix socket (`stratumd`); the FUSE shim, CLI tools (
`stratum fs`, `stratum tui`, `stratum slate`), Rust integrations
(slate's panel polling, `concurrent_ctl.rs`), and future
Go/Python/Zig bindings are all 9P clients of that server. This
header is the C surface every consumer compiles against.

Scope at v2.0 (cumulative through P9.5-POLISH-1 batch):

- Sync one-op-at-a-time client (Tmsg + matching Rmsg blocking call).
- 9P2000.L dialect only — stratumd serves .L only. /ctl/-over-the-
  wire access requires the /ctl/-on-stratumd integration (forward-
  noted; not relevant to libstratum-9p itself).
- Per-call malloc avoided: per-connection buffer pre-sized to msize
  at dial time.
- Caller-managed fid namespace except for the dial-time root fid.
- Advisory byte-range locking (Tlock/Tgetlock) with owner-id derived
  per-fid by the server — kernel v9fs critical path.
- Filesystem stats (Tstatfs) for df / vfs_statfs.
- Stratum extensions: Tsync (pool-wide commit without a fid),
  Treflink (FICLONE-shape), Tfallocate (Linux fallocate(2)),
  Tfadvise (Linux posix_fadvise(2)).
- Extended attributes: Txattrwalk (LIST + VALUE-read aux fids) +
  Txattrcreate (in-place fid repurpose for atomic VALUE-write at
  Tclunk).

Header: `include/stratum/9p_client.h` (836 lines).
Impl: `src/9p_client/9p_client.c` (2066 lines).
No dedicated TLA+ spec — composes against the server's `fid.tla` +
`namespace.tla` per connection.

## Public API

### Connection lifecycle

```c
typedef struct {
    uint32_t    msize;       /* 0 ⇒ STM_9P_MSIZE_DEFAULT */
    const char *uname;       /* Tattach Linux user name */
    const char *aname;       /* mount-point selector */
    uint32_t    n_uname;     /* numeric uid; (uint32_t)-1 = default */
    uint32_t    root_fid;    /* caller-allocated root fid */
    const stm_9p_wait *wait; /* how calls wait; NULL = for as long as the daemon takes */
} stm_9p_dial_opts;

typedef struct {
    bool   (*to_leave)(void *arg);  /* asked between ticks, on the calling thread */
    void    *arg;
    uint32_t tick_ms;               /* not 0, and no more than INT_MAX: poll's timeout */
    uint32_t give_up_after_ms;      /* not 0 */
} stm_9p_wait;

stm_status stm_9p_dial_unix  (const char *path, const stm_9p_dial_opts *opts,
                              stm_9p_client **out);
void       stm_9p_close      (stm_9p_client *c);
uint32_t   stm_9p_msize      (const stm_9p_client *c);
int        stm_9p_last_errno (const stm_9p_client *c);
```

Dial sequence: `connect → Tversion("9P2000.L", msize) → Tattach`. On
non-.L Rversion the lib returns STM_EBACKEND. On negotiated
msize < STM_9P_MSIZE_MIN (1 KiB) the lib returns STM_EOVERFLOW.

`stm_9p_last_errno` exposes the last syscall errno (read/write) for
post-mortem diagnostics on STM_EIO; NOT available for dial-time
failures because the client is freed before the caller can query it.
A dial whose connect failed leaves the cause in `errno` (ETIMEDOUT
where a wait rule gave the connect up).

**A call's wait.** With `wait` NULL a call waits in its read or its
write for as long as the daemon takes, and no signal ends it: a caller
that must be able to leave cannot use it against a daemon that may
never answer. With a `stm_9p_wait` the client's socket is made not to
wait (`O_NONBLOCK`; a flag on one message would not do, macOS waits in
a `send` that does not fit all the same), and where a message cannot be
sent or its reply has not come the call polls a tick at a time and asks
`to_leave` between. The write or the read is tried again after every
tick, whatever poll said: Linux calls a full Unix socket writable only
once 183 KB of the 219 KB it holds have been read, and takes a write
again after the first 37 KB (measured), so a client that waited for
poll alone would count a daemon that reads a little at a time as one
that takes nothing. macOS takes a write that does not fit a full
socket's room only when it calls the socket writable, with 2048 of its
8192 bytes read (measured), so there the two differ only for the last
bytes of a message. From
the first true, `give_up_after_ms` of waiting
with nothing sent and nothing received ends the call with STM_EIO,
`stm_9p_last_errno` ETIMEDOUT, and poisons the client: the reply given
up on may still come, so every later call is refused with
STM_EBACKEND. A wait counts for what it lasted and for a tick at most:
a wait a signal cut short counts for less than a tick, and a process
that was stopped, or a machine that slept, has not waited meanwhile.
It is counted to the nanosecond, so waits that a storm of signals cuts
under a millisecond still add up, and only where `to_leave` said true
at the look before it and at the look after it: the wait a stop is
asked in began before the asking, so a call is given up no sooner than
`give_up_after_ms` after it.
Bytes sent or received start the count again, so a daemon that is only
slow is waited for. So does the daemon's reading of what the kernel
already holds, where the system tells of it. A message goes into the
kernel's buffer ahead of the daemon's reading, and once it is all there
nothing more is sent while the daemon reads on. Linux says how much of a
socket's output is still unread (`SIOCOUTQ`), and at each tick less of
it than at the tick before counts as taken (`daemon_took`). That figure
falls a piece of the kernel's at a time, 36.5 KB (measured), so a
daemon that takes more than the limit over one piece is given up as
one that does not answer. macOS does
not say; it holds 8 KiB (measured), so there a daemon that takes more
than the limit to read that much and to answer is given up the same
way. The dial's own handshake waits by the same rule,
and so does its connect: the socket is made not to wait before it
connects, a connect the listener holds (Linux, a full backlog that
nobody accepts from; macOS refuses such a connect at once) is tried
again each tick, and given up the same way, the dial returning STM_EIO
with `errno` ETIMEDOUT. A tick above INT_MAX is refused at the dial
(STM_EINVAL): poll would take it for a wait without end.
The manager dials every client of its own this way (tools/stratum/src/
tui.rs `dial_daemon`), on its screen's flag for a stop asked or a quit.

### Read-side ops

```c
stm_status stm_9p_walk     (c, fid, new_fid, n_names, names,
                            out_qids, out_walked);
stm_status stm_9p_lopen    (c, fid, flags, out_qid, out_iounit);
stm_status stm_9p_read     (c, fid, offset, buf, count, out_count);
stm_status stm_9p_clunk    (c, fid);
stm_status stm_9p_getattr  (c, fid, request_mask, out_attr);
stm_status stm_9p_readdir  (c, fid, offset, count, cb, cb_ctx,
                            out_entries, out_next_offset);
```

### Write-side ops

```c
stm_status stm_9p_write    (c, fid, offset, buf, count, out_written);
stm_status stm_9p_lcreate  (c, fid, name, flags, mode, gid,
                            out_qid, out_iounit);
stm_status stm_9p_mkdir    (c, dfid, name, mode, gid, out_qid);
stm_status stm_9p_unlinkat (c, dirfd, name, flags);     /* AT_REMOVEDIR for dirs */
stm_status stm_9p_setattr  (c, fid, setattr_in *);      /* Linux setattr_valid mask */
stm_status stm_9p_renameat (c, old_dirfid, old_name,
                            new_dirfid, new_name);
stm_status stm_9p_symlink  (c, dfid, name, target, gid, out_qid);
stm_status stm_9p_readlink (c, fid, buf, buf_cap, out_len);
stm_status stm_9p_link     (c, dfid, fid, name);        /* same-dataset only */
stm_status stm_9p_fsync    (c, fid, datasync);
```

### Advisory byte-range locking (P9.5-POLISH-1)

```c
typedef struct {
    uint8_t   type;        /* STM_9P_LOCK_TYPE_RDLCK / WRLCK / UNLCK */
    uint32_t  flags;       /* STM_9P_LOCK_FLAG_BLOCK | RECLAIM */
    uint64_t  start;
    uint64_t  length;      /* 0 ⇒ to EOF */
    uint32_t  proc_id;     /* advisory; server v2.0 ignores */
    const char *client_id; /* advisory; NULL ⇒ "" */
} stm_9p_lock_args;

typedef struct {
    uint8_t   type;
    uint64_t  start;
    uint64_t  length;
    uint32_t  proc_id;     /* advisory */
    const char *client_id; /* advisory; NULL ⇒ "" */
} stm_9p_getlock_args;

typedef struct {
    uint8_t   type;        /* UNLCK ⇒ would-grant; else conflict */
    uint64_t  start;
    uint64_t  length;
    uint32_t  proc_id;     /* on conflict: low-32-bits of conflict owner */
} stm_9p_getlock_out;

stm_status stm_9p_lock     (c, fid, lock_args *);                /* SUCCESS ⇒ STM_OK; BLOCKED ⇒ STM_EAGAIN */
stm_status stm_9p_getlock  (c, fid, getlock_args *, out *);      /* out->type reports conflict */
```

The server's `owner_id` is `(lock_owner_base | fid)`; the client's
"lock owner" is therefore implicit in the fid. To take separate-owner
locks on the same inode (POSIX OFD-lock semantics), Twalk-clone the
fid and lock through the clones. Tclunk auto-releases every lock held
by the clunked fid's owner_id (server-side `stm_fs_release_lock_owner`).

### Filesystem stats (P9.5-POLISH-1)

```c
typedef struct {
    uint32_t type;       /* STM_9P_FS_MAGIC (0x53545241 = "STRA") */
    uint32_t bsize;      /* 4096 at v2.0 */
    uint64_t blocks;     /* total data blocks */
    uint64_t bfree;      /* free blocks */
    uint64_t bavail;     /* free blocks for unprivileged users */
    uint64_t files;      /* ≈ unlimited at v2.0 */
    uint64_t ffree;      /* free inodes */
    uint64_t fsid;       /* server-derived, stable per mount */
    uint32_t namelen;    /* STM_9P_NAME_MAX (255) */
} stm_9p_statfs_out;

stm_status stm_9p_statfs(c, fid, out *);
```

fid identifies a mount point (typically the Tattach root fid).
Server v2.0 derives `fsid` from the server instance's
`lock_owner_base` — stable for the server's lifetime; v2.1+ may
switch to the pool UUID.

### Stratum extensions (P9.5-POLISH-1)

```c
stm_status stm_9p_sync     (c);
stm_status stm_9p_reflink  (c, src_fid, dst_fid, out_qid *);
stm_status stm_9p_fallocate(c, fid, flags, offset, length);
stm_status stm_9p_fadvise  (c, fid, offset, length, advice);
```

`Tsync` is a whole-pool barrier without an open fid (distinct from
Tfsync which threads through a fid; both route to `stm_fs_commit`).

`Treflink` is FICLONE-shape: src's extents reflink-share into dst's
inode. dst MUST be empty; cross-dataset is STM_EXDEV. Server v2.0
does NOT bump dst's si_gen on reflink (R94 P3-1) — clients keying
cache invalidation on qid.version must re-open dst after reflink.

`Tfallocate` flags match Linux `<linux/falloc.h>` (STM_9P_FALLOC_FL_*):
KEEP_SIZE / PUNCH_HOLE / COLLAPSE_RANGE / ZERO_RANGE / INSERT_RANGE /
UNSHARE_RANGE. Files in INLINE mode (≤ 100 bytes, no extents) refuse
fallocate-grow with STM_ERANGE — callers must transition to EXTENT
mode first via a write > 100 bytes or `stm_9p_setattr` truncate-up.

`Tfadvise` advice values match Linux `<linux/fadvise.h>` generic
numbering (STM_9P_FADV_*). v2.0 server treats advice as inode-
granularity hint — offset/length are advisory but not enforced.

### Extended attributes (P9.5-POLISH-1)

```c
stm_status stm_9p_xattrwalk  (c, fid, newfid, name, out_size *);
stm_status stm_9p_xattrcreate(c, fid, name, attr_size, flags);
```

Read flow (Txattrwalk):

  1. `stm_9p_xattrwalk(c, fid, newfid, name, &size)`. If `name` is
     NULL or empty → LIST mode (newfid binds to a NUL-separated
     names buffer, Linux listxattr shape). Else → VALUE-read mode
     (newfid binds to the named xattr's value).
  2. `stm_9p_read(c, newfid, off, …)` drains the buffer.
  3. `stm_9p_clunk(c, newfid)` releases the aux fid.

Write flow (Txattrcreate):

  1. `stm_9p_xattrcreate(c, fid, name, attr_size, flags)`. Repurposes
     `fid` IN PLACE into an AUX_XATTR_WRITE collector. flags is
     `XATTR_CREATE` / `XATTR_REPLACE` (Linux semantics; enforced
     server-side via `stm_fs_setxattr`).
  2. `stm_9p_write(c, fid, off, value, count, …)` accumulates the
     value. Twrite on the AUX_XATTR_WRITE fid is APPEND-ONLY — the
     caller MUST pass `off == current accumulated length` (start at
     0; increment by `*out_written` after each chunk). The server
     refuses non-append offsets with STM_EINVAL.
  3. `stm_9p_clunk(c, fid)` atomically commits via
     `stm_fs_setxattr` IFF the accumulated size equals `attr_size`.
     Mismatched size discards the buffered bytes (no commit).
     Commit failures surface via the Tclunk reply's Rlerror.

Lifecycle caveat: Txattrcreate repurposes the SAME fid slot (no
newfid). Callers that need to preserve a NODE binding to the inode
MUST Twalk-clone the navigation fid BEFORE calling Txattrcreate.

Trust posture (R111 doctrine carry): lib-boundary refusal of
`newfid == fid` (mirrors the server-side gate); lib-boundary refusal
of oversize name (server caps at 255 bytes); embedded-NUL refusal
in xattrcreate name. Caller-cap-bound is not applicable here —
Rxattrwalk returns a single u64 `size`, and the actual value bytes
flow through `stm_9p_read` which already carries R111 P0 F-1.

### Deferred from v2.0 (forward-noted)

- **Tflush** — sync client doesn't need it (every Tmsg has its Rmsg
  before the next is sent).
- **Async API (P9-LIB-2)** — pipelined Txx with reply matching by
  tag, io_uring transport, callback-based completion.
- **Stratum-extension opcodes** (Tsync/Treflink/Tfallocate/Tfadvise
  from the 124-159 band) — server present, client deferred.
- **9P2000 (non-.L) dialect** — not needed at v2.0; stratumd is
  .L-only.

## Implementation

### Client state

Per-connection:

```c
struct stm_9p_client {
    int       fd;             /* connected socket */
    uint32_t  msize;          /* negotiated; 0 before Tversion */
    uint32_t  iounit;         /* msize - hdr - 4 */
    uint16_t  next_tag;       /* cycles over 1..NOTAG-1; 0 unused */
    int       last_errno;     /* the last call's: its syscall's errno, ETIMEDOUT,
                                 EPIPE or EPROTO; 0 after a reply */
    int       poisoned;       /* tag-mismatch detected, or a call given up */
    uint8_t  *buf;            /* msize-sized request/response buffer */
    uint32_t  buf_cap;        /* its size */
    stm_9p_wait wait;         /* copied at dial; to_leave NULL = none */
    uint64_t  waited_ns;      /* since to_leave said true, nothing moved */
    bool      asked;          /* what to_leave said at the last look */
    int       unread;         /* Linux: the socket's unread output at the last tick; -1 */
};
```

Single shared buffer at msize is the per-call working space. No
per-op malloc/free; the caller's count caps every server-supplied
write target.

### Tag auto-allocation

Each request takes `next_tag`, which then steps over 1..NOTAG-1 and
wraps back to 1; no request uses 0 or `STM_9P_NOTAG` (0xFFFF), which
Tversion alone uses. v2.0 is one-op-at-a-time, so no two requests in
flight share a tag, and a client makes any number of calls.

### Five trust boundaries (R111 doctrine)

The lib's audit posture closes five canonical attack shapes:

1. **Wire-framing bounds** — every Rxx reply's size is bound-checked
   against the negotiated msize BEFORE parse. Out-of-range size
   disconnects with STM_EBACKEND (no silent corruption).

2. **Rlerror parsing** — `ecode` field maps Linux errno → stm_status
   via `err_map()`. Unknown ecodes collapse to STM_EBACKEND so lib
   callers see a CLOSED status set (no leaking server-side
   peculiarities).

3. **Tag allocation** — STM_EOVERFLOW on NOTAG wrap. Synchronous
   send/recv can't disambiguate a wrap-collision from a stale reply,
   so the policy is fail-loud rather than guess.

4. **Tag-mismatch on reply** — the connection is POISONED
   (`c->poisoned = true`). Every public op short-circuits at
   `op_entry_check` (R111 P3 F-11) on a poisoned client → STM_EBACKEND.
   Caller MUST close the client and reconnect — the lib cannot
   recover state.

5. **Caller-cap bound on every server-supplied count** (R111 P0 F-1
   doctrine — load-bearing): every server-supplied count field that
   gets written into a caller buffer is bounded against the caller-
   supplied cap BEFORE the write.
    - Rwalk's `nwqid` clamped against Twalk's `n_names`.
    - Rwrite's `count` clamped against Twrite's `count`.
    - Rreadlink's `tlen` clamped against caller's `buf_cap`.
    - Rread's `count` clamped against Tread's `count` (R111 P0).
    - Rreaddir's per-entry walk clamped against `count` cap.

   Without this discipline, an out-of-spec server reply (e.g.,
   `Rwalk(nwqid=99)` on a `Twalk(n_names=2)`) would OOB-write
   attacker-controlled data into the caller's buffer.

6. **Strict body-length equality** (R111 P3 F-10 cleanup): Rxx
   parsers refuse both truncated AND extra trailing bytes (was lax
   `<`, now `!=`). Defends against a future server bug emitting
   hidden extra payload that could mask a real shape change.

### Doctrine for every new op

Every new public op in this lib MUST:

1. Call `op_entry_check` at entry (poison + arg-NULL gate).
2. Validate names at the lib boundary (`""`, `.`, `..`, embedded
   `'/'`) so the round-trip is saved on guaranteed-rejections AND
   the surfaced status is stable across server versions.
3. Use STRICT body-length equality on the reply parse.
4. Bound any server-supplied count against the caller's cap BEFORE
   writing into the caller's buffer.

### Concurrency model

NOT thread-safe across concurrent calls on the same client. One
client = one connection = one fid namespace. Callers wanting
concurrent ops open multiple clients.

For workloads that need parallel access (Slate panel pollers, TUI's
volmap + snapgraph pollers in `tools/stratum/src/{volmap,snapgraph}.rs`,
slate's per-connection workers), each driver opens its own
`stm_9p_client` to the same socket.

### Linux errno mapping table (`err_map`)

```
EPERM   → STM_EPERM        EBUSY        → STM_EBUSY
ENOENT  → STM_ENOENT       EEXIST       → STM_EEXIST
EIO     → STM_EIO          EXDEV        → STM_EXDEV
EBADF   → STM_EINVAL       ENOTDIR      → STM_ENOTDIR
EAGAIN  → STM_EAGAIN       EISDIR       → STM_EISDIR
ENOMEM  → STM_ENOMEM       EINVAL       → STM_EINVAL
EACCES  → STM_EACCES       EROFS        → STM_EROFS
ENODEV  → STM_ENODEV       ENOSPC       → STM_ENOSPC
ENOLCK  → STM_ENOLCK       ERANGE       → STM_ERANGE
ENFILE  → STM_ENFILE       ENAMETOOLONG → STM_ENAMETOOLONG
EFBIG   → STM_EOVERFLOW    ENOSYS       → STM_ENOTSUPPORTED
                           ENOTEMPTY    → STM_ENOTEMPTY
                           ENODATA      → STM_ENODATA
                           EPROTO       → STM_EPROTOCOL
                           EOVERFLOW    → STM_EOVERFLOW
                           ENOTSUP      → STM_ENOTSUPPORTED
                           ESTALE       → STM_ESTALE
(default)                  → STM_EBACKEND
```

Each ecode the server sends maps to its own stm_status where one exists
(EBADF has none and reads as STM_EINVAL; EFBIG and ENOSYS fold into the
nearest). Any ecode the lib does not recognise becomes STM_EBACKEND, so
callers never see undefined status values.

## Spec composition

No dedicated TLA+ spec — the lib is sync glue. Its correctness is
the SERVER's correctness viewed through the wire:

- `fid.tla` — every Twalk binds gen at the server; Tread/Twrite/
  Tgetattr/Tsetattr return ESTALE on stale gen.
- `namespace.tla` — Tbind/Tunbind on the server's per-connection
  table. The lib doesn't yet expose Tbind/Tunbind (forward-noted);
  when it does it inherits the spec.
- `locks.tla` — Tlock/Tgetlock client primitives (P9.5-POLISH-1) compose
  against AcquireLock / ReleaseLock / GetLock with owner_id derived
  per-fid by the server. Tclunk auto-release maps to ReleaseOwner.

## SPEC-TO-CODE mapping

| Server-side spec action | Client primitive | File |
|---|---|---|
| `Walk` (fid.tla) | `stm_9p_walk` | `src/9p_client/9p_client.c` |
| `Lopen` | `stm_9p_lopen` | same |
| `Read` / `Write` | `stm_9p_read` / `stm_9p_write` | same |
| `Clunk` (ClunkClearsBinding) | `stm_9p_clunk` | same |
| `Lcreate` / `Mkdir` / `Symlink` / `Link` / `Unlinkat` | corresponding ops | same |
| `Setattr` (extends fid lifetime metadata) | `stm_9p_setattr` | same |
| `Renameat` | `stm_9p_renameat` | same |
| `Readlink` | `stm_9p_readlink` (caller-cap bound — R111 P0) | same |
| `Getattr` / `Readdir` | `stm_9p_getattr` / `stm_9p_readdir` | same |
| `Fsync` | `stm_9p_fsync` | same |
| `AcquireLock` / `ReleaseLock` (locks.tla) | `stm_9p_lock` | same |
| `GetLock` (locks.tla) | `stm_9p_getlock` | same |
| `ReleaseOwner` on Tclunk | (automatic -- server-side) | `src/9p/server.c::fid_release_locked` |
| `Statfs` | `stm_9p_statfs` | same |
| `Sync` / `Reflink` / `Fallocate` / `Fadvise` (Stratum extensions, server-side P9-9P-3) | `stm_9p_sync` / `stm_9p_reflink` / `stm_9p_fallocate` / `stm_9p_fadvise` | same |

## Tests

- `tests/test_9p_client.c` — in-process unit + e2e tests. Spawns a
  stratumd against a temp keyfile, dials via the lib, exercises
  every public op. Includes the R111 caller-cap-bound regressions
  for each op.
  The wait rule is tested against a daemon of the test's own that
  takes a client through the dial and then never answers, answers a
  byte at a time, never reads, reads slowly, or reads a little at a
  time (16 KiB each 50 ms of half a megabyte: what Linux's poll is late
  for, and slow enough that the kernel's part of the message is still
  being read twice the limit after the last byte went in); and against
  a listener with a full backlog that accepts no one. Each give-up is
  bounded from below by time and from above by a count of `to_leave`'s
  sayings of true, which the machine's load does not move.
- `tests/test_9p_socket.c` — bigger e2e harness that exercises
  9P-server + stratumd + libstratum-9p across two processes.
- `tools/stratum/tests/concurrent_ctl.rs` -- Rust-side e2e
  driving multiple libstratum-9p clients in parallel.
- The lib is the foundation under every Rust integration test in
  `tools/stratum/tests/*.rs` and every C-side test that uses a
  real socket (test_stratumd_ctl.c, test_slate_socket.c, ...).

## Status

| Feature | State | Notes |
|---|---|---|
| Sync .L client (dial → Tversion → Tattach) | LIVE | P9-LIB-1 |
| Twalk / Tlopen / Tread / Tclunk / Tgetattr / Treaddir | LIVE | Read-side (P9-LIB-1) |
| Twrite (P9-LIB-1b) | LIVE | iounit clamping |
| Tlcreate / Tmkdir / Tunlinkat (P9-LIB-1c) | LIVE | + name validation at lib boundary |
| Tsetattr / Trenameat / Tsymlink / Treadlink / Tfsync (P9-LIB-1d) | LIVE | Full POSIX-mutation surface |
| Tlink (P9-LIB-1d-link) | LIVE | Cross-dataset refused server-side |
| Caller-cap bound on every server-supplied count (R111 P0) | LIVE | All ops |
| Connection-poisoned flag on tag-mismatch (R111 P3 F-11) | LIVE | op_entry_check at entry |
| Strict body-length equality (R111 P3 F-10) | LIVE | All Rxx parsers |
| Tlock / Tgetlock (P9.5-POLISH-1) | LIVE | Owner-id derived per-fid by server; SUCCESS ⇒ STM_OK, BLOCKED ⇒ STM_EAGAIN; Tclunk auto-releases |
| Tstatfs (P9.5-POLISH-1) | LIVE | df / vfs_statfs critical path |
| Tsync / Treflink / Tfallocate / Tfadvise (P9.5-POLISH-1) | LIVE | Stratum extensions; server-side P9-9P-3 |
| Txattrwalk / Txattrcreate (P9.5-POLISH-1) | LIVE | Aux-fid lifecycle: walk-then-read for fetch; in-place fid repurpose + clunk-time commit for set |
| Tflush | DEFERRED | Sync client doesn't need it |
| Async API (P9-LIB-2) | DEFERRED | Pipelined; io_uring transport |
| Stratum-extension opcodes (Tsync/Treflink/Tfallocate/Tfadvise) | DEFERRED | Tail chunk |
| 9P2000 (non-.L) dialect | DEFERRED | Not needed at v2.0 |

Audit class: any change to wire framing, tag allocation, error
mapping, or the caller-cap-bound discipline MUST be re-audited (R111
doctrine + the "9P client library (v2)" row in CLAUDE.md's trigger
list).
