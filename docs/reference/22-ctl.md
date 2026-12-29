# 22 — /ctl/ synthetic FS (P9-CTL-1..1e + P9.5-PARALLEL-1)

## Purpose

`/ctl/` is Stratum's operational surface (ARCH §14.3). Every
subsystem exposes counters, properties, and action triggers as a 9P
file tree. Read paths report state; write paths trigger actions.
External tools (`stratum` CLI, Prometheus scrapers, OpenTelemetry
exporters, TUI pollers, Slate panes) talk to this tree over
9P2000.L.

`/ctl/` is **NOT** a POSIX filesystem on top of `stm_fs`. It surfaces
operator state on top of process-level objects (`stm_fs`, `stm_pool`,
`stm_scrub`, future `stm_snapshot_index` reads, future tracing). The
kind table is the single source of truth for what files exist.

Architecture: `stm_ctl` is a **backend for the generic
`stm_lp9_server`** — same vops-table shape that janus uses for
`/keys/` (but on 9P2000 there), driven onto the .L wire here so that
libstratum-9p (.L-only) can dial /ctl/ end-to-end without a dialect
bridge.

Header: `include/stratum/ctl.h` (366 lines).
Impl: `src/ctl/synfs.c` (3661 lines).
Spec: `specs/ctl_conn.tla`.

## Kind table

37 kinds (KIND_MAX = 37) covering the v2.0 surface:

```
KIND_ROOT                      /                                         dir
KIND_VERSION                   /version                          0444    file
KIND_STATE                     /state                            0444    file
KIND_POOLS_DIR                 /pools/                                   dir
KIND_POOL_DIR                  /pools/<uuid>/                            dir
KIND_POOL_STATUS               /pools/<uuid>/status              0444    file
KIND_POOL_SCRUB                /pools/<uuid>/scrub               0444    file
KIND_POOL_SCRUB_TRIGGER        /pools/<uuid>/scrub-trigger       0200    admin-write
KIND_POOL_METRICS_DIR          /pools/<uuid>/metrics/                    dir
KIND_POOL_METRICS_PROMETHEUS   /pools/<uuid>/metrics/prometheus  0444    file (bulk)
KIND_DEVICES_DIR               /pools/<uuid>/devices/                    dir
KIND_DEVICE_DIR                /pools/<uuid>/devices/<id>/               dir
KIND_DEVICE_STATUS             /pools/<uuid>/devices/<id>/status 0444    file
KIND_DATASETS_DIR              /datasets/                                dir
KIND_DATASET_DIR               /datasets/<id>/                           dir
KIND_DATASET_PROPERTIES        /datasets/<id>/properties         0444    file
KIND_DATASET_SNAPSHOTS_DIR     /datasets/<id>/snapshots/                 dir (S5-PRE-C)
KIND_DATASET_SNAPSHOT_INFO     /datasets/<id>/snapshots/<sid>    0444    file
KIND_DATASET_CREATE_SNAPSHOT   /datasets/<id>/create-snapshot    0200    admin-write
KIND_DATASET_DELETE_SNAPSHOT   /datasets/<id>/delete-snapshot    0200    admin-write
KIND_DATASET_HOLD_SNAPSHOT     /datasets/<id>/hold-snapshot      0200    admin-write
KIND_DATASET_RELEASE_SNAPSHOT  /datasets/<id>/release-snapshot   0200    admin-write
KIND_DATASET_MARK_SNAPSHOT_COMPROMISED   /datasets/<id>/mark-snapshot-compromised   0200  admin-write (TLY-A5)
KIND_DATASET_UNMARK_SNAPSHOT_COMPROMISED /datasets/<id>/unmark-snapshot-compromised 0200  admin-write (TLY-A5)
KIND_DATASET_ROLLBACK_SNAPSHOT /datasets/<id>/rollback-snapshot  0200    admin-write (TLY-A5-impl-2)
KIND_DATASET_DESTROY           /datasets/<id>/destroy            0200    admin-write (OPEN-BUGS (cl))
KIND_DATASET_INSTALL_DEK       /datasets/<id>/install-dek        0200    SYSTEM-write (TLY-A5b)
KIND_DATASET_EVICT_DEK         /datasets/<id>/evict-dek          0200    SYSTEM-write (TLY-A5b)
KIND_DATASETS_PROVISION_DEK    /datasets/provision-dek           0200    SYSTEM-write (TLY-A5b #826c; datasets-LEVEL)
KIND_HALT                      /halt                             0600    SYSTEM read and write
KIND_EVENTS                    /events                           0444    file (snapshot-at-Tlopen)
KIND_ADMIN_DIR                 /admin/                           0500    admin-dir
KIND_ADMIN_PEER                /admin/peer                       0400    admin-file
KIND_ADMIN_CLEAR_EVENTS        /admin/clear-events               0200    admin-write
KIND_DEBUG_DIR                 /debug/                           0500    admin-dir
KIND_DEBUG_ALLOC_DIR           /debug/allocator-state/                   admin-dir
KIND_DEBUG_ALLOC               /debug/allocator-state/<id>       0400    admin-file
```

The `KIND_META[]` array in synfs.c is the single source of truth for
mode bits + admin-required flag + display name. Adding a kind:

1. Append to the `ctl_kind` enum (before KIND_MAX).
2. Append a row to KIND_META[] (`{is_dir, admin_required, mode, name}`).
3. Implement the materializer (read path) + vops_write (if writable).
4. Wire vops_walk + vops_readdir to surface it.

### qid encoding

```
bits 56-63   kind        (8 bits — index into KIND_META[])
bits  0-55   id payload  (pool index / device id / dataset id /
                          snapshot id / dialog id depending on kind)
```

Static kinds carry id=0 in the lower 56 bits. Dynamic kinds (
KIND_POOL_DIR's UUID-index, KIND_DEVICE_DIR's device id,
KIND_DATASET_DIR's dataset id, KIND_DATASET_SNAPSHOT_INFO's snap id)
encode the lookup key in the lower 56 bits via the helpers
`qid_of_pool` / `qid_of_dev` / `qid_of_ds` / `qid_of_snap`. The 56-bit
ceiling is wide enough that snap-id saturation refuses at qid
encoding before it can break the kind bits.

## Public API

```c
typedef struct stm_ctl      stm_ctl;
typedef struct stm_ctl_conn stm_ctl_conn;   /* P9.5-PARALLEL-1 */

/* Process-wide instance lifecycle */
stm_status stm_ctl_create        (struct stm_fs *fs, stm_ctl **out);
stm_status stm_ctl_attach_pool   (stm_ctl *c, struct stm_pool *pool);
stm_status stm_ctl_attach_scrub  (stm_ctl *c, struct stm_scrub *scrub);
stm_status stm_ctl_set_admin_uid (stm_ctl *c, uid_t admin_uid);
void       stm_ctl_destroy       (stm_ctl *c);     /* blocks on worker_cv */

/* Per-connection wrapper (PARALLEL-1) */
stm_status stm_ctl_conn_create   (stm_ctl *ctl, uid_t uid, gid_t gid,
                                   stm_ctl_conn **out);
void       stm_ctl_conn_destroy  (stm_ctl_conn *cn);
uid_t      stm_ctl_conn_caller_uid(const stm_ctl_conn *cn);

/* Audit log */
void       stm_ctl_log_event     (stm_ctl *c, const char *fmt, ...);

/* lp9 wiring */
const stm_lp9_vops *stm_ctl_vops(void);
uint64_t   stm_ctl_root          (const stm_ctl *c);

/* Deprecated (PARALLEL-1 retired the underlying mechanism) */
stm_status stm_ctl_set_caller    (stm_ctl *c, uid_t uid, gid_t gid);  /* test-stash only */
void       stm_ctl_drop_all_sessions(stm_ctl *c);                      /* no-op stub */
```

### Lifecycle ownership

- `stm_ctl_create` binds `stm_fs *` non-owningly. Caller keeps fs
  alive longer than ctl.
- `stm_ctl_attach_pool` / `stm_ctl_attach_scrub`: same posture
  (non-owning).
- `stm_ctl_destroy` BLOCKS on `worker_cv` until every live
  `stm_ctl_conn` has destroyed (LifecycleNoUAF — see Spec section).
- Shutdown ordering (R26 P3-4): servers → ctl_destroy → scrub_close
  → fs_unmount. Reversal = UAF or dangling subsystem pointers.

## Implementation

### State split (PARALLEL-1, load-bearing)

| `stm_ctl` (process-wide shared) | `stm_ctl_conn` (per-connection) |
|---|---|
| Immutable subsystem pointers: `fs / pool / scrub` (set at create + attach, BEFORE worker spawn — R97 P2-2 barrier) | `caller_uid` / `caller_gid` (immutable post-create) |
| Immutable `admin_uid` (set ONCE at startup, BEFORE worker spawn) | Per-fid `sessions[STM_CTL_MAX_SESSIONS=64]` table |
| Audit log: `event_buf` + `event_gen` under `event_mu` | Per-conn mutex `mu` (guards sessions[]) |
| Refcount: `worker_count` + `worker_mu` + `worker_cv` | |

Vops dispatch (`stm_ctl_vops()`) takes ctx as `stm_ctl_conn *`,
NEVER `stm_ctl *`. Transports MUST pass `cn` (not the shared ctl)
into `stm_lp9_server_create`'s ctx field.

### Lock order (PARALLEL-1)

```
cn->mu  (per-conn sessions[]; OUTER)
  └── event_mu  (event_buf + event_gen; INNER, nested on
                  /events Tlopen + Tread snapshot-capture paths)

worker_mu / worker_cv  (alone; conn-create / conn-destroy / destroy-drain)

Subsystem-internal locks (fs->lock, pool::lock, scrub::lock,
snapshot index mutex) sit underneath cn->mu — no callbacks into
/ctl/, no cycles reachable.
```

Future writable kinds + future logged paths nested inside
sessions[]-touching critical sections MUST take `cn->mu` BEFORE
`event_mu`.

### Admin gate (P9-CTL-1d-uid → PARALLEL-1)

```c
static bool ctl_caller_is_admin(const stm_ctl_conn *cn) {
    if (cn->caller_uid == 0) return true;
    return cn->caller_uid == cn->ctl->admin_uid;
}
```

Both fields are immutable post-establishment; no lock needed.
Default unset-caller (uid_t)-1 AND default unset-admin_uid (uid_t)-1
both fail-closed (only uid 0 is admin).

The gate fires:

1. At **`vops_lopen`** for any KIND with `admin_required=true` —
   non-admin gets ENOACCES.
2. At **`vops_walk`** through admin-required directories — non-admin
   gets ENOENT (R100 P2-1 carry — Tgetattr-after-walk cannot leak
   the file's mode bits; same posture as POSIX path-traversal through
   a mode-0500 dir).
3. At **`vops_write`** as defense-in-depth re-check for writable
   admin kinds — every admin-write rechecks the gate.

### Corvus principal (TLY-A5-impl-1c)

`mark-snapshot-compromised` has a SECOND, narrower principal beyond
the operator admin. `stm_ctl::corvus_admin_uid` (set once at startup
via `stm_ctl_set_corvus_admin_uid`, fed by stratumd's
`--corvus-admin-uid`) names a uid that `ctl_caller_may_mark_compromised`
admits ALONGSIDE the admin — for the mark verb ONLY. Rationale: corvus
(the key agent) detects a compromised wrap chain and must autonomously
RAISE the F13 rollback-compromise marker; clearing it
(`unmark-snapshot-compromised`) and every other admin surface stay
strict-admin-only. The gate is consulted at both `vops_lopen` and the
`vops_write` defense-in-depth re-check, for `KIND_DATASET_MARK_SNAPSHOT_COMPROMISED`
only. Default (`corvus_admin_uid == (uid_t)-1`) = no corvus principal;
the mark verb collapses back to strict-admin (back-compat). Fails
closed: an unset `caller_uid` never matches.

### /halt

An orderly power-off has to stop the daemon whose tree is the machine's root, and its caller may be
no parent of the daemon's and so unable to signal it. `/halt` is that stop as a file, for the SYSTEM
principal alone (below). Reading it gives the daemon's pid and a newline, so that the caller can wait
for the process to end. Writing `halt`, whole (a newline may follow), commits the pool, and then stops
the daemon as SIGTERM does. The write's answer is the commit's (`stm_fs_commit_all`): when it is good,
everything written before is on the disk, and it goes out before the stop ends the connection, being a
request in hand. Any other answer stops nothing:

| Answer | Means | Asked again |
|---|---|---|
| EIO | the commit failed; or it went through, and some earlier write was lost to a damaged record of its file and no fsync has said so | goes through when only that loss was in the way |
| ENOSPC | the pool, or a device under it, has no room for what is buffered | goes through once there is room |
| EROFS | the pool is wedged: an earlier commit failed on the device, and the daemon takes no more writes | the same for ever; what is not on the disk by now is lost |

A read-only daemon has nothing to save and stops. Each open is for reading or for writing, not both. The
file is there only while an fs is attached and the daemon has a stop flag (`stm_ctl_set_halt`). Who asked
is told on the daemon's stderr, since the event log ends with it.

### SYSTEM principal + DEK lifecycle (TLY-A5b)

`install-dek` / `evict-dek` are the runtime DEK lifecycle for per-user
encrypted home (Thylacine A-5b). After `stm_sync_open` soft-skips a
corvus-sealed dataset (mounted present-but-LOCKED because no session
token was held at mount), the long-lived coordinator installs the
dataset's DEK when the owning user logs in and evicts it at logout.

These two verbs are gated by a THIRD principal: `stm_ctl::system_uid`
(set once via `stm_ctl_set_system_uid`, fed by stratumd's
`--bake-owner-uid` -- the A-5b login coordinator runs as
`PRINCIPAL_SYSTEM`, the same uid the host-bake stamps). `ctl_caller_is_system`
admits ONLY that uid -- NOT admin, NOT root: the DEK lifecycle is the
coordinator's job, orthogonal to operator admin. Default
(`system_uid == (uid_t)-1`) fails closed (both verbs deny every caller).

- **install-dek** body = the raw 33-byte corvus session token (binary;
  NO whitespace trimming). The handler UNWRAPs the dataset's CURRENT
  corvus keyslot over `stm_ctl::corvus_socket_path` (set via
  `stm_ctl_set_corvus_socket`, fed by `--corvus-socket`) with that
  token and installs the plaintext DEK -- `stm_fs_install_dek` ->
  `stm_sync_install_dek` (proof checked on each new ctl lease, CORVUS-only,
  RAM-only, no commit).
- **evict-dek** body = any non-empty trigger (content ignored). Removes
  + zeroes the DEK -> `stm_fs_evict_dek` -> `stm_sync_evict_dek`.

**F7 connection-binding.** A per-`stm_ctl` DEK lease table
(`dek_leases[]`, guarded by `dek_mu`) records which `stm_ctl_conn`
installed each dataset's runtime DEK:

- Each `(connection, dataset)` pair owns one lease, within the existing 64
  total lease slots. Re-install by that same connection is idempotent. A new
  connection must successfully UNWRAP with its own live Corvus token even
  when the DEK is already installed; the unwrapped key must equal the installed
  key. Failed proof or exhaustion creates no lease and changes no live key.
- Evict releases only the caller's lease; foreign leases return `STM_EACCES`.
  The last lease first drains buffered writes under `fs->global` EX while
  their keys are available, then evicts the DEK and drains plaintext caches.
  Flush failure preserves the key for retry, but on a wedged pool, which takes
  no write any more: there the key goes, and the home's buffered writes with
  it. The answer waits until key and cleartext are wiped, for a pinned reader
  up to a second; with no memory for a map without the key (`STM_ENOMEM`) the
  cleartext goes and the key stays for a retry. What a connection holds of its
  last answers goes 100 ms after they were sent
  ([stratumd](21-stratumd.md#what-a-connection-keeps-of-its-last-requests)).
  This prevents logout from
  stranding dirty home data and breaking a later unrelated whole-pool fsync. Earlier releases
  leave the key available for surviving sessions. Explicit failed final eviction
  retains the lease for retry; connection teardown clears its identity before
  freeing it, with the existing best-effort final eviction semantics.
- Provision reserves lease capacity under the same lock before creating a
  home, so a successful creation never leaves its new DEK unleased.

This D7 completion supports concurrent logins without changing the ctl wire
format, disk format, SYSTEM-only gate, or Corvus token authority. Lock order
remains `dek_mu -> fs->global -> sync lock`; bounded Corvus I/O stays serialized.

The login coordinator therefore holds ONE persistent ctl connection per
session: install at login, evict at logout, both on the same conn; a
crashed session's DEKs evict automatically. The UNWRAP runs under
`dek_mu` (logins are console-serialized in v1.0; bounded by the corvus
client's own connect/io timeouts). Lock order:
`dek_mu` OUTER -> `stm_fs_*_dek` -> `fs->global`; `dek_mu` is never
nested under `cn->mu`.

**`provision-dek` (TLY-A5b #826c) — first-login home creation.** A THIRD
SYSTEM verb, but at the **`/datasets` LEVEL** (`KIND_DATASETS_PROVISION_DEK`,
a fixed-name child of `/datasets`, NOT per-`<id>`) because it *creates* the
dataset -- there is no id to address yet. Same SYSTEM gate
(`ctl_caller_is_system`); same write-only 0200; reachable at walk +
readdir of `/datasets` when an fs is attached. Body is a structured binary
payload (parsed + bounded in `ctl_provision_dek`):

```
owner_uid (u32 LE)  owner_gid (u32 LE)  name_len (u8)  name[name_len]
path_len (u8)  corvus_path[path_len]  token[STM_CORVUS_TOKEN_LEN=33]
```

The handler builds an `stm_corvus_mount_cfg{socket = the ctl's stored
corvus socket, session_token = the payload token}` and calls
`stm_fs_provision_corvus_dataset` (parent = pool root ds=1): create the
child + mint a fresh DEK + corvus WRAP -> CURRENT keyslot, init the root
inode user-owned **0700** (F1 isolation -- a second user must not read this
home, since the A-3 kernel rwx keys on owner), then `stm_fs_commit` for
durability. The `owner_uid`/`owner_gid` are LOAD-BEARING and login-supplied;
a SYSTEM coordinator passing an arbitrary owner is safe because the token is
corvus-owner-gated to the real user (the WRAP only succeeds for that user) --
`owner` merely stamps the root inode.

**Idempotent** (the returning-user case): a name collision returns
`STM_EEXIST` from `stm_dataset_create_child` BEFORE the WRAP, and the
handler maps it to `STM_OK` -- so a 2nd login never re-mints or re-WRAPs the
existing home's DEK. provision writes the DURABLE on-disk keyslot AND installs
the minted DEK into the session RAM map (init_dataset_root needs it to encrypt
the root inode); it records a **conn-bound `dek_lease`** for that DEK (#828
A-F2) so conn-destroy auto-evicts it on any login exit -- closing the window
where a provision NOT followed by a successful install-dek (the install fails,
or login exits/crashes before it) would leave the cleartext DEK resident until
unmount. The per-login install-dek that follows finds the lease (owner==cn) ->
idempotent OK. The dataset, its root inode and its key are made under one
hold of `fs->global`, and taken back if one of them fails, so no commit, the
periodic one included, finds a home without its root: that home's name would
answer every later login with EEXIST, and its attach would fail for good. Nor
does the commit that the call itself runs where it finds no room: the home is
taken back first and made anew behind it (`fs_make_dataset`).

### Writable kinds discipline

All writable kinds inherit:

- **Admin gate** at vops_lopen + defense-in-depth at vops_write.
- **Zero-byte refusal** (R101 P2-2): `len == 0` returns STM_EINVAL.
  Zero-byte writes are too easy to trigger accidentally; legitimate
  callers always supply a verb.
- **KIND_META[].mode** matches dispatch (0200 admin-write, 0600 `/halt`, 0644 RW
  data kinds).

Live writable kinds:

| Kind | Verb format | Action |
|---|---|---|
| `KIND_ADMIN_CLEAR_EVENTS` | any non-empty | Zero event_buf + bump event_gen |
| `KIND_POOL_SCRUB_TRIGGER` | "start" / "pause" / "resume" / "abort" | Route to stm_scrub_* |
| `KIND_DATASET_CREATE_SNAPSHOT` | `<name>` | stm_fs_create_snapshot |
| `KIND_DATASET_DELETE_SNAPSHOT` | `<snap_id>` (decimal) | stm_fs_delete_snapshot |
| `KIND_DATASET_HOLD_SNAPSHOT` | `<snap_id>` | stm_fs_hold_snapshot |
| `KIND_DATASET_RELEASE_SNAPSHOT` | `<snap_id>` | stm_fs_release_snapshot |
| `KIND_DATASET_MARK_SNAPSHOT_COMPROMISED` | `<snap_id>` | stm_fs_mark_snapshot_compromised (TLY-A5; commits synchronously; admits the corvus principal — see above) |
| `KIND_DATASET_UNMARK_SNAPSHOT_COMPROMISED` | `force <snap_id>` | stm_fs_unmark_snapshot_compromised (TLY-A5; `force` token required per Q15) |
| `KIND_DATASET_ROLLBACK_SNAPSHOT` | `<snap_id>` or `force <snap_id>` | stm_fs_rollback_snapshot (TLY-A5-impl-2; strict-admin). The consultation gate refuses a `STM_SNAP_FLAG_ROLLBACK_COMPROMISED` snap with `STM_ECOMPROMISED` unless `force` is given (`snapshot.tla::RollbackBlockedIffCompromised`). |
| `KIND_DATASET_DESTROY` | the dataset's own id (decimal), as confirmation | stm_fs_destroy_dataset (strict-admin; 12-dataset "Dataset destroy"). Any other body destroys nothing and answers `STM_EINVAL`, logged. The event carries the report: `nodes-freed`, `node-frees-failed`, `blocks-dropped`, `cold-dropped`, `drops-failed`, `keys-purged`, `unreadable-nodes`, `unreadable-record-nodes`, `undecodable-records`, `view-unread`. |
| `KIND_DATASET_INSTALL_DEK` | 33-byte corvus session token (binary) | stm_fs_install_dek (TLY-A5b; SYSTEM-only; F7 connection-binding — see above) |
| `KIND_DATASET_EVICT_DEK` | any non-empty trigger (ignored) | stm_fs_evict_dek (TLY-A5b; SYSTEM-only; releases owning-conn lease; final lease alone evicts) |
| `KIND_HALT` | `halt` | stm_fs_commit_all, then the daemon's stop (SYSTEM-only; mode 0600, see above) |
| `KIND_DATASETS_PROVISION_DEK` | `owner_uid,owner_gid,name,corvus_path,token` (binary) | stm_fs_provision_corvus_dataset (TLY-A5b #826c; SYSTEM-only; datasets-LEVEL; creates the user's encrypted home 0700; idempotent EEXIST->OK; no conn-binding) |

Every successful admin write logs `result=ok` to /events via
`stm_ctl_log_event`; every failed admin write logs
`result=err:<rc>`. R107 / R108 doctrine.

### Audit log (P9-CTL-1d-events)

- Bounded to `STM_CTL_EVENT_MAX = 8 MiB`.
- Append via `stm_ctl_log_event(c, fmt, ...)` — printf-shaped, mu-protected.
- Format: `<sec>.<nsec> <fmt-output>\n`.
- Line truncation at 511 bytes with forced newline (no merge with next).
- Once buffer hits cap, further appends DROPPED (log pressure never OOMs).
- Reset via admin Twrite to /admin/clear-events → zeros buffer + bumps
  `event_gen` under `event_mu`.
- The fs's events arrive too: `stm_ctl_create` installs `ctl_fs_event` as the
  fs's event sink (`stm_fs_set_event_sink`) and `stm_ctl_destroy` removes it.
  A flush that dropped a file's run logs `write-error dataset=D ino=I gen=G
  off=O len=L status=S (...): run dropped, fsync answers EIO`, and a report
  the 256-file bound evicts logs `... report evicted unmade`. A flush that
  failed and kept the run logs `write-held dataset=D ino=I off=O len=L status=S
  (...): bytes stay buffered, nothing commits until they are written`, the first
  of each generation only. The fs calls the
  sink under its own locks, which holds because `event_mu` is a leaf.

### Reader-vs-clear snapshot invalidation (R101 P2-1 → PARALLEL-1)

Every /events Tlopen captures `s->snapshot_event_gen` under
`event_mu`. Every vops_read for /events compares
`s->snapshot_event_gen != cn->ctl->event_gen` and returns EOF
(count=0) on mismatch — no zero-padded frankenstein bytes.

The gen-bump replaces the pre-PARALLEL-1 cross-conn sessions[] walk
(which is impossible under concurrent regime — a writer can't
enumerate sibling conns' sessions[] tables without a registry).

Future writable kinds that mutate a buffer surfaced by a snapshot-
at-Tlopen reader MUST adopt the same gen-bump + per-session-snapshot
pattern.

### Per-fid sessions[] (PARALLEL-1)

Each conn carries an array of 64 session slots. A session is
allocated at vops_lopen (the fid's first Read-capable open) and
freed at vops_clunk. The session caches:

- `bool active`
- `uint32_t fid`
- `ctl_kind kind`
- `char buf[STM_CTL_BODY_MAX = 1 KiB]` for bounded-body kinds
- `char *bulk_buf` + `size_t bulk_len` for bulk-format kinds (e.g.,
  Prometheus exposition) — heap-allocated, grow-doubled up to
  `STM_CTL_METRICS_MAX = 64 KiB`
- `uint64_t snapshot_event_gen` for KIND_EVENTS (R101 P2-1)

`session_free_locked` runs free(bulk_buf) BEFORE the memset that
clears the slot pointer — the comment is load-bearing; reverse the
order and the alloc leaks.

### Bulk-format kinds (P9-CTL-1e)

`/pools/<uuid>/metrics/prometheus` is the FIRST kind whose worst-
case body exceeds STM_CTL_BODY_MAX (1 KiB). The per-fid `bulk_buf`
heap pattern is the template: future bulk kinds (debug tree-walk
dumps, extent-map dumps) MUST set `s->bulk_buf + s->bulk_len` at
materializer time; the vops_read branch reads from `bulk_buf` (not
the bounded `buf`).

The Prometheus exposition is line-oriented ASCII; label values are
bounded to a fixed allowlist (UUIDs 36-char hex; enum-name strings
filtered through `device_*_name` / `scrub_state_name` with R98 P3-4
trailing-"unknown" tamper-resilience). NO user-supplied strings flow
into Prometheus labels at v2.0 — defers the label-escape rule.

R99 P2-1 line-injection class will extend to label-value-injection
when per-dataset metrics get added (dataset name sanitized OR labels
keyed by dataset_id only).

### Admin-only dir trees (P9-CTL-1d-debug-alloc)

`/admin/` and `/debug/` are admin-only dir trees. Every NEW admin-only
dir tree MUST:

- Flag `admin_required=true` in KIND_META[] for the dir kind AND
  every leaf child kind.
- Add an explicit `case KIND_X_DIR:` to vops_walk with the
  `if (!ctl_caller_is_admin(c)) return STM_ENOENT;` head check.

Clause 5's R100 P2-1 walk-through gate scales to N trees this way.

### Listings that change under their reader

`readdir` of `/datasets` and `/datasets/<id>/snapshots` has no longest
length: it takes the next 256 ids above the last one answered, in id
order, until the reply is full. An entry's cookie is its id (the last
entry of `/datasets`, `provision-dek`, has the largest cookie), so a
dataset destroyed or a snapshot deleted between two replies takes only
its own name out of the listing. The fixed listings (`/`, a pool, a
dataset) resume by position.

### Snapshot-listing surface (S5-PRE-C)

`/datasets/<id>/snapshots/` + `/datasets/<id>/snapshots/<sid>` is a
read-only listing. The materializer filters the global snapshot
index by parent dataset_id (`stm_snapshot_iter` walks ALL snaps;
`snap_batch_cb` takes only the matching dataset's).

**Stale-id discipline** (R29 P3-1 doctrine, load-bearing): every
walk + lopen + getattr re-checks the snap_id exists against the
current snapshot index under the appropriate lock. A snap can be
deleted between Tgetattr probe and Tlopen materialize; the second op
must return ENOENT, not stale state.

R99 P2-1 line-injection class closed inside
`stm_snap_name_chars_valid` (snapshot create refuses control bytes;
this listing surface inherits the closure).

### Saturation discipline (R131 P3-4 + P3-5)

Two monotonic counters on `stm_ctl` refuse with `STM_EOVERFLOW`
rather than wrapping (R29 P3-1 doctrine class):

- `worker_count` (uint32_t) at `stm_ctl_conn_create` — saturation
  would break the LifecycleNoUAF refcount (decrement-past-zero on
  the next destroy could prematurely unblock `stm_ctl_destroy`
  while live conns still dereference the shared ctl). Refused at
  `UINT32_MAX`. Unreachable under realistic fd limits but the
  refusal closes the doctrine gap.
- `event_gen` (uint64_t) at `/admin/clear-events` — saturation
  would spuriously match a stale snapshot's
  `snapshot_event_gen` captured in the distant past, leaking
  pre-clear bytes through the gen-check. Refused at `UINT64_MAX`.
  Unreachable in human time, but doctrine carry.

The refused-clear path STILL logs the refusal via
`stm_ctl_log_event` (R107 doctrine: post-admin refusals are
audit-logged regardless of outcome) — the log append uses
`event_append_locked` directly and does NOT bump `event_gen`, so
the saturation guard is the unique source of `event_gen` mutation.

## Spec cross-reference

`specs/ctl_conn.tla` pins the PARALLEL-1 isolation contract:

- **`CallerScopedPerConn`** — every admin check reads the conn's
  immutable `caller_uid`, NEVER a shared field. A buggy variant that
  reads from `stm_ctl` directly trips this (the pre-PARALLEL-1
  confused-deputy hole).
- **`NoClunkSpillover`** — clunking conn A's fid does NOT free conn
  B's session at the same fid number. Two conns can both bind fid
  101 with no cross-talk.
- **`LifecycleNoUAF`** — `stm_ctl_destroy` blocks on `worker_cv`
  until every live `stm_ctl_conn` has destroyed; no in-flight vops
  can dereference a torn-down ctl.

Three buggy configs (`ctl_conn_shared_caller_buggy.cfg`,
`ctl_conn_shared_sessions_buggy.cfg`,
`ctl_conn_destroy_uaf_buggy.cfg`) each trip exactly one invariant.

## SPEC-TO-CODE mapping

| Spec action | Impl function | File |
|---|---|---|
| `ConnCreate` | `stm_ctl_conn_create` | `src/ctl/synfs.c` |
| `ConnDestroy` | `stm_ctl_conn_destroy` | same |
| `Lopen` (admin gate at fid open) | `vops_lopen` | same |
| `Read` (snapshot capture for /events) | `vops_read` | same |
| `Write` (admin verb dispatch) | `vops_write` | same |
| `Walk` (admin gate on dir traversal) | `vops_walk` | same |
| `LogEvent` (audit append) | `stm_ctl_log_event` | same |
| `ClearEvents` (admin clear + gen bump) | `vops_write` KIND_ADMIN_CLEAR_EVENTS branch | same |
| `Destroy` (worker_cv drain) | `stm_ctl_destroy` | same |

## Tests

- `tests/test_ctl.c` — direct unit coverage. Every kind's
  walk/getattr/read; every writable kind's happy path + error paths;
  admin-gate refusals across all admin-required kinds.
- `tests/test_ctl_concurrent.c` — 5 in-process tests covering the
  PARALLEL-1 invariants: caller isolation, per-conn fid namespace
  independence, cross-conn event_gen invalidation, 4-way no-collision,
  create-input validation.
- `tests/test_ctl_conn_lifecycle.c` — 6 tests on the refcount
  discipline: destroy-blocks-on-cv, N short conns, NULL safety,
  caller_uid accessor.
- `tests/test_corvus_provision.c` — the SYSTEM-gated DEK lifecycle over
  the ctl vops: `dek_install_evict_via_ctl` + `dek_ctl_authz` (install /
  evict / F7 connection-binding / cross-conn refusal) and
  `provision_via_ctl` (TLY-A5b #826c: SYSTEM provisions a user's
  encrypted home -- create + corvus WRAP + root-init 0700 + commit;
  non-SYSTEM EACCES; truncated payload EINVAL; idempotent EEXIST->OK).
- `tools/stratum/tests/concurrent_ctl.rs` -- e2e Rust harness
  driving 2-way + 3-way concurrent libstratum-9p clients;
  wall-time-bounds the concurrent-accept payoff.

## Status

| Feature | State | Notes |
|---|---|---|
| Kind table (37 kinds) | LIVE | KIND_MAX = 37 |
| /datasets/<id>/{install,evict}-dek (TLY-A5b) | LIVE | SYSTEM-gated runtime DEK lifecycle; F7 connection-binding |
| /datasets/provision-dek (TLY-A5b #826c) | LIVE | SYSTEM-gated first-login home creation; datasets-LEVEL; idempotent |
| /halt | LIVE | SYSTEM-gated; there while the daemon can be stopped and an fs is attached |
| Admin gate (P9-CTL-1d-uid) | LIVE | Immutable per-conn caller_uid |
| /events + /admin/clear-events (P9-CTL-1d-events) | LIVE | 8 MiB cap; gen-bump invalidation |
| /pools/<uuid>/scrub + scrub-trigger (1d-scrub) | LIVE | start/pause/resume/abort |
| /datasets/<id>/{create,delete,hold,release}-snapshot | LIVE | Audit-logged result=ok / result=err:rc |
| /pools/<uuid>/metrics/prometheus (P9-CTL-1e) | LIVE | First bulk-format kind; 64 KiB cap |
| /debug/allocator-state/<id> (P9-CTL-1d-debug-alloc) | LIVE | Admin-only diagnostic |
| /datasets/<id>/snapshots/<sid> (S5-PRE-C) | LIVE | Read-only listing with stale-id discipline |
| stm_ctl_conn state-isolation (PARALLEL-1) | LIVE | Process-wide ctl + per-conn cn |
| Concurrent-accept worker_cv drain (PARALLEL-1) | LIVE | LifecycleNoUAF |
| worker_count + event_gen saturation refusal (R131 P3-4/P3-5) | LIVE | STM_EOVERFLOW at UINT32/64_MAX |
| Per-dataset metrics (op counters + latency histograms) | DEFERRED | Needs instrumentation hot-path |
| OTLP exposition (binary protobuf) | DEFERRED | Sidecar translator path |
| TLC verify ctl_conn.tla green | PENDING | #958 — tooling-gated |

Audit class: any change to the admin gate, writable kinds, per-conn
sessions[] lifecycle, audit-log mutation, or attach/destroy ordering
MUST be re-audited (R96 / R97 / R98 / R99 / R100 / R101 / R102 /
R103 / R104 / R105 / R106 / R107 / R108 / R110 / R112 / R113 /
R131 doctrine + the "/ctl/ synthetic FS (v2)" row in CLAUDE.md's
trigger list).
