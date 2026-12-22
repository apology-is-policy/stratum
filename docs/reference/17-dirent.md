# 17 — Dirent index (P8-POSIX-2 + 9.6-impl-4c + 9.7-impl-1c-iii)

## Purpose

Per-dataset directory-entry index. Each entry is the canonical mapping
from `(dataset_id, dir_ino, hash_probe)` → dirent record, where
`hash_probe = fnv1a64(name) + probe_offset` resolves hash collisions
via open-addressing per ARCHITECTURE §11.4.2. The on-disk record
carries `child_ino`, `child_gen`, `child_type` (POSIX DT_* shape), plus
flags for TOMBSTONE / WHITEOUT.

## 9.7-impl-1c-iii cutover

As of 9.7-impl-1c-iii the dirent module no longer owns its own
`btree_engine`. Records live in each dataset's per-dataset
`btree_engine` (the substrate from 9.7-impl-1c-i), resolved at every
op via an attached `stm_dataset_index *`. Keys are 17 bytes
(`stm_metakey_compose(STM_METAKEY_KIND_DIRENT, body, 16)` where body =
`le64 dir_ino || le64 hash_probe`) instead of the previous 24-byte
`(le64 dataset_id, le64 dir_ino, le64 hash_probe)`; the dataset id is
now woven into the engine's AEAD additional-data via `tree_id =
dataset_id`, so cross-dataset substitution attacks fail decrypt.

The retired persistence API (`set_storage`, `set_crypt_ctx`,
`load_at`, `commit`/`commit_flush`/`commit_finalize`/`commit_abort`,
`get_root`, `get_gen`) has been replaced by a single one-time bind:
`stm_dirent_index_attach_dataset_index(idx, ds_idx)` at mount time.
The dirent flush/finalize/abort calls in `stm_sync_commit` are
retired — per-dataset dirent records flow through the same M-engine
three-phase cascade as the inode records (1c-ii); the cascade is
driven once per commit by `stm_dataset_index_commit_engines_{flush,
finalize,abort}` immediately BEFORE the dataset_index commit, so the
ds_idx commit's `main_csum` transitively covers every per-dataset
engine root. The `ub_dirent_root` / `ub_dirent_root_gen` /
`ub_dirent_csum` fields are stamped ZERO at v30 and ignored on mount.
The `dirent_csum` slot in `compute_merkle_root` is also zero bytes —
the chain-integrity invariants from `dirent.tla` are UNCHANGED; only
the storage under them swapped from the pool-global engine to a
per-dataset engine. Full UB field retirement to reserved-on-the-wire
lands at 1c-vi when all four pool-global engines (inode, dirent,
xattr, extent) are retired together.

The dirent module is the bridge between:

- **Sync** (constructs the index at `sync_create` / `sync_open`;
  attaches the dataset index at mount; per-dataset engines hold the
  records).
- **Inode allocator** (every `child_ino` references an `inode.tla` slot;
  `child_gen` mirrors `si_gen` so 9P fid staleness can re-check freshness;
  a record whose `child_gen` is not its inode's `si_gen`, or whose inode
  is an orphan, is a dead name, see "Dead names" below).
- **fs.c** (per-fs lookup / create_file / mkdir / unlink / rmdir / rename /
  link wrappers).
- **Inode cascade-free** (`stm_dirent_drop_for_dir` collects every
  record under a freed directory so AllocReused can't inherit its
  tombstones or whiteouts).

In-RAM storage: NONE — each dataset's per-dataset `btree_engine` IS
the store. The dirent module is now a lightweight chain walker over
the resolved engine; it keeps only a borrowed `ds_idx` pointer + the
serialization mutex.

Header: `include/stratum/dirent.h`.
Impl: `src/dirent/dirent.c`.
Spec: `specs/dirent.tla`.

## Public API

### Lifecycle

```c
stm_dirent_index *stm_dirent_index_create (void);
void              stm_dirent_index_close  (stm_dirent_index *idx);
```

`_create` returns an empty index. `_close` frees records. Safe on NULL.

### Mutation

```c
stm_status stm_dirent_alloc        (idx, ds, dir_ino, name, name_len,
                                       child_ino, child_gen, child_type);
stm_status stm_dirent_unlink       (idx, ds, dir_ino, name, name_len);
stm_status stm_dirent_swap_two     (idx, ds,
                                       dir1, name1, n1, dir2, name2, n2,
                                       *out_torn);
stm_status stm_dirent_whiteout     (idx, ds, dir_ino, name, name_len);
stm_status stm_dirent_drop_for_dir (idx, ds, dir_ino, *out_dropped);
```

`stm_dirent_alloc` walks the open-addressing chain from probe 0:
EMPTY slot (install here) or TOMBSTONE (remember + keep walking to
verify name not already present further). The name's own WHITEOUT,
wherever it sits in the chain, is the install slot instead, even past
an earlier tombstone: installing at the tombstone would leave the
whiteout beside the new record, so readdir would list the name twice
and an unlink would bring the whiteout back. A chain can hold the
name's whiteout twice (a pool written before the first-whiteout rule
and a hash collision): the first is the install slot, and the later
ones become tombstones before the install, so the name keeps one slot
and a failure part way leaves it whited out as it was. A different
name's whiteout is walked past and kept. Existing same-name returns
`STM_EEXIST`. Chain exhaustion (`STM_DIRENT_PROBE_MAX = 64`) returns
`STM_ENOSPC`. So does a chain that reaches the end of the probe space:
no name new to its directory takes a slot past `STM_DIRENT_PROBE_LAST` (`UINT64_MAX - 3`),
because a listing's cursor is the probe after the last entry, plus 2 for
"." and "..", with `UINT64_MAX` for done, so the entries past it would
follow a cursor nothing can resume from. FNV-1a can be run backwards, so
such names were easy to make: whoever made two could keep one out of
every one-at-a-time listing (OPEN-BUGS (dk)). An entry an older build put
there is still found, unlinked and refused as a duplicate, and keeps the
slot it has: a create over its whiteout takes that slot, and so do a
rename over it and a rollback that puts it back
(`stm_dirent_alloc_replacing`: any slot of the chain, for a name whose own
entry was just removed; refused there, a rename had already freed its
target and wedged the pool). Two such entries can still hide one another
from a one-at-a-time listing. Models `dirent.tla::Create`
(`InstallSlot`, `LastProbe`; `dirent_create_past_last_buggy.cfg`).

`stm_dirent_unlink` walks for the live match (a matching whiteout
hides the name: ENOENT) and, at its probe `j` (vote 186, OPEN-BUGS
(bw)), walks forward up to 63 slots. An EMPTY first: nothing past `j`
is reached through it, so `j` is **deleted**, with the tombstones
passed (dead too) and the run of tombstones just before `j` (dead
once `j` is gone). A live record or whiteout first: `j` becomes a
**TOMBSTONE** (EMPTY would cut off a colliding name further on,
`dirent.tla::BuggyUnlinkUsesEmpty`). 63 tombstones: `j` goes, they
stay. A slot the walk cannot read counts as one that guards: ahead of
`j` it leaves `j` a tombstone, behind it ends the run, so another
name's unreadable record never fails the unlink. `j`'s own delete is first (the unlink's linearization point; a
failure leaves the name intact), then the back run nearest first,
then the forward run; a trim that fails after `j` is gone leaves a
dead tombstone, counts it (`trims_abandoned`) and answers OK.
Nothing sweeps dead tombstones (vote 188): one written before vote 186,
or left by a cap or a failed trim, goes only when a later unlink's walk
reaches it.
`stm_dirent_unlink_bounded(..., max_trims)` caps the trims, the back
run first; the fs layer passes 2 (`FS_UNLINK_TRIMS`, claimed as 2
deletes per unlink) and 0 on a create's or rename's rollback. Models
`dirent.tla::Unlink` / `UnlinkFail` (`DeadAfter`, `NoDeadTombstone`).

`stm_dirent_swap_two` atomically swaps the `(ino, gen, type)` triples
of two live dirents in-place (slots don't move; chain integrity
preserved by construction). Linux `renameat2(2)` `RENAME_EXCHANGE`
shape. Same-dir + cross-dir cases are unified; self-swap (same dir
AND same name) refused with `STM_EINVAL`. Models
`dirent.tla::Swap`. The two slot writes can fail apart: a failed write
changes nothing, so when the second fails the first record is put back,
and the call fails with both names as they were. Only when that put
fails too is the swap left half done -- one child under both names, the
other under none -- and `*out_torn` says so; `stm_fs_rename`'s
EXCHANGE then wedges the fs before releasing its pins, so nothing
commits it. Models `dirent.tla::SwapFail`.

`stm_dirent_whiteout` converts a live record to a **WHITEOUT** marker
(distinct from TOMBSTONE): name is PRESERVED so `readdir` emits the
entry as `STM_DT_WHITEOUT` (= 14) for overlayfs userspace; lookup
hides the whiteout entry. Linux `renameat2(2)` `RENAME_WHITEOUT`
shape. Models `dirent.tla::Whiteout`.

`stm_dirent_drop_for_dir` is the directory-cascade-free hook: drops
EVERY record (live + tombstone + whiteout) keyed at `(ds, dir_ino,
*)`. fs.c's freed-inode cleanup calls it for every directory it frees
(rmdir, and rename over an empty directory, whose emptiness check
counts live records only), once the directory is freed, so a directory
AllocReused at this
`dir_ino` inherits neither the tombstone trail (probe budget) nor the
whiteouts (readdir lists them). That drop is best-effort, and a
directory freed below the fs layer gets none, so every create handed a
reused ino (`si_gen != 0`) calls it again before linking the new inode,
whatever its type, and refuses the create if it fails.

### Inspection

```c
stm_status stm_dirent_lookup         (idx, ds, dir_ino, name, name_len,
                                         *out_child_ino, *out_child_gen,
                                         *out_child_type);
stm_status stm_dirent_count_for_dir  (idx, ds, dir_ino, *out_count);
stm_status stm_dirent_readdir        (idx, ds, dir_ino, *cursor,
                                         entries, max_entries, *out_returned);
```

`stm_dirent_lookup` walks the chain from probe 0: skips tombstones,
hides whiteouts (returns `STM_ENOENT`), stops at first EMPTY OR after
`STM_DIRENT_PROBE_MAX` probes. Models `dirent.tla::LookupWalk`.

`stm_dirent_count_for_dir` returns live count (excludes tombstones +
whiteouts). Used to implement POSIX `nlink` for dirs (parent +
children + 1 for `.`) and to gate `rmdir` on empty directories.

`stm_dirent_readdir` is the P8-POSIX-4 cursor-stable iterator:

- First call: `*cursor = 0`; impl returns smallest-probe live records.
- Subsequent calls: pass back the returned cursor; resume at the next
  probe past the last returned record. **Strict monotonic advance**
  — no duplicate emit.
- Iteration done: `*out_returned == 0` OR `*cursor == UINT64_MAX`
  (R75 P2-1 sentinel).
- Stability: tombstones skipped; Create/Unlink mid-iteration can
  appear or vanish, but the same probe is never returned twice.

Models `dirent.tla::ReaddirReset(d) ; ReaddirStep(d)* ;
ReaddirEnd(d)`, collapsed to a single C call boundary.

### Persistence (9.7-impl-1c-iii)

```c
stm_status stm_dirent_index_attach_dataset_index (idx, ds_idx);
```

The previous persistence API (`set_storage`, `set_crypt_ctx`,
`load_at`, `commit`/`commit_flush`/`commit_finalize`/`commit_abort`,
`get_root`, `get_gen`) has been retired. The dirent module now
borrows the dataset index via `attach_dataset_index` (one-time, at
mount); every public op resolves the per-dataset
`btree_engine` via `stm_dataset_index_get_engine(ds_idx, dataset_id,
&eng)` under the dirent module's lock. Per-dataset engine commits
flow through `stm_dataset_index_commit_engines_{flush,finalize,
abort}` (driven by `stm_sync_commit`, see
`reference/12-dataset.md` §M-cascade); the dirent module has no
per-pool durable root any more. AEAD nonce / AAD / pool-Merkle-root
binding for the per-dataset engine is owned by the engine layer; the
dirent_csum slot in `compute_merkle_root` is stamped zero at v30.

A failed `stm_sync_commit` is crash-equivalent; the fs.c caller MUST
wedge the fs (R154 Q2 doctrine carry — unchanged at 1c-iii since the
M-cascade preserves the same all-or-nothing posture across every
per-dataset engine).

## Implementation

### On-disk layout

Key (17 bytes at 9.7-impl-1c-iii):

```
  off  size  field
   0     1   u8   STM_METAKEY_KIND_DIRENT (=0x02)
   1     8   le64 dir_ino      (non-zero)
   9     8   le64 hash_probe   (fnv1a64(name) + probe_offset)
```

The dataset_id prefix retired at the 1c-iii cutover; it now lives in
the engine's AEAD AAD via `tree_id = dataset_id`. Pre-1c-iii key
shape was 24-byte `(le64 ds, le64 dir, le64 hp)`.

Value (variable-length, 32 + name_len):

```
  off  size  field           live           tombstone   whiteout
   0     8   le64 child_ino  != 0           0           0
   8     8   le64 child_gen  any            0           0
  16     1   u8   child_type {1,2,4,6,8,    0           14 (DT_WHITEOUT)
                              10,12}
  17     1   u8   name_len   1..255         0           1..255
  18     1   u8   flags      0              bit 0       bit 1
  19    13   u8[13] reserved 0 (anti-tamper)
  32   var   u8[name_len]    bytes (no NUL) 0-len       bytes preserved
```

Bits 0 (TOMBSTONE) and 1 (WHITEOUT) are mutually exclusive — the
decoder rejects records with both set. STM_DT_WHITEOUT (=14) is
reserved for whiteout slots ONLY: the decoder rejects "live"
records claiming type=14, and rejects whiteouts claiming any other
type.

### Open-addressing chain integrity

- `BuggyUnlinkUsesEmpty`: Unlink writes EMPTY instead of TOMBSTONE
  → colliding name at higher probe becomes unreachable. Refused at
  write-site: Unlink deletes only when the forward walk meets EMPTY.
- `BuggyUnlinkKeepsDeadTombstone` (the pre-vote-186 behaviour): every
  unlink leaves a tombstone, so unique-name churn grows a directory
  without bound → `NoDeadTombstone`.
- `BuggyTrimWhenGuarded`: the back run is trimmed although `j` stayed
  a tombstone → a name past `j` becomes unreachable
  (`LookupAgreesWithLinks`).
- `BuggyTrimBeforeDelete`: the back run is trimmed before `j`'s own
  delete, which fails → the name stays linked but unreachable
  (`LookupAgreesWithLinks`, under `EnableUnlinkFailModel`).
- `BuggyCreateOverwritesNoProbe`: Create installs at probe 0
  without walking → silent overwrite of colliding occupant.
  Refused at write-site: Create walks the chain from probe 0.
- `BuggyLookupStopsOnTombstone`: read-side analog — Lookup returns
  ENOENT at tombstone instead of continuing. Refused at read-site:
  Lookup walks past tombstones.

### Whiteout-vs-tombstone semantic split

|              | readdir | lookup | alloc-of-same-name |
|---|---|---|---|
| LIVE         | emit    | return | EEXIST             |
| TOMBSTONE    | skip    | ENOENT | overwrite (install)|
| WHITEOUT     | emit (DT_WHITEOUT) | ENOENT | overwrite |
| EMPTY (no slot) | n/a  | ENOENT | install            |

Whiteouts are emit-visible to overlayfs userspace; tombstones are
purely internal-to-chain-integrity.

### Trust boundaries (R71 P1-1 doctrine)

Writer-side guards mirror decoder-side guards symmetrically. Every
`dirent_alloc` call validates:

- `name_len` in `[1, STM_DIRENT_NAME_MAX = 255]`.
- `child_type` in {STM_DT_FIFO, _CHR, _DIR, _BLK, _REG, _LNK, _SOCK}
  — UNKNOWN(0) reserved for tombstones; WHITEOUT(14) reserved for
  whiteouts.
- `child_ino != 0` for live records.

A buggy or hostile caller cannot commit a record that would wedge
the pool on next mount.

### Concurrency

Single mutex (`PTHREAD_MUTEX_ERRORCHECK`) guards the persistence
fields AND every engine call — the `btree_engine` is single-threaded
(one handle, one thread at a time), and `idx->lock` IS that
serialization. No `btree_engine` API is ever touched without
`idx->lock` held. No cross-layer dependencies — the dirent module
takes its own lock only.

## Spec cross-reference

`specs/dirent.tla` pins the chain-integrity invariants:

- **`Reachable`** — every live name is reachable via probe-from-0.
- **`NoColliderShadowing`** — TOMBSTONE preserves reachability of
  later-probe records with the same hash.
- **`SwapDoesNotMove`** — swap leaves slot positions intact.
- **`WhiteoutPreservesName`** — whiteout name field is non-empty
  + preserved across overwrite-with-live.

Spec actions: `Create`, `Unlink`, `Swap`, `Whiteout`, `LookupWalk`,
`ReaddirReset` / `ReaddirStep` / `ReaddirEnd`, `DropForDir`.

Buggy variants enumerate the canonical chain-integrity failure
modes (UnlinkUsesEmpty / CreateOverwritesNoProbe /
LookupStopsOnTombstone / UnlinkKeepsDeadTombstone / TrimWhenGuarded /
TrimBeforeDelete). Each trips its targeted invariant. `dirent_collide3`
puts three names on one chain (`HashABC_0`); `dirent_unlink_fail` lets
any subset of an unlink's trims fail after its delete.

## SPEC-TO-CODE mapping

| Spec action | Impl function | File |
|---|---|---|
| `Create` | `stm_dirent_alloc` | `src/dirent/dirent.c` |
| `Unlink` | `stm_dirent_unlink_bounded` (`di_plan_unlink_locked`, `di_unlink_at_locked`) | same |
| `UnlinkFail` | `di_unlink_at_locked`'s failed delete / abandoned trims | same |
| `Swap` | `stm_dirent_swap_two` | same |
| `SwapFail` | `stm_dirent_swap_two`'s failed-put path (`*out_torn`) | same |
| `Whiteout` | `stm_dirent_whiteout` | same |
| `LookupWalk` | `stm_dirent_lookup` | same |
| `ReaddirReset/Step/End` | `stm_dirent_readdir` | same |
| `DropForDir` | `stm_dirent_drop_for_dir` | same |
| `Reachable` invariant | chain walk in lookup + readdir | same |

## Tests

- `tests/test_dirent.c` — direct unit coverage. Every action + the
  canonical chain-integrity scenarios + readdir cursor stability +
  swap atomicity + whiteout vs tombstone semantic split +
  load_at / commit roundtrip preserving tombstones + whiteouts + the
  vote-186 unlink on collision chains built with a forced hash (a
  guarding tombstone kept, a whole chain emptied, trims after the
  record, the cap, a failed unlink or trim, whiteouts, a slot that
  cannot be read, a full window still reaching a record past it) +
  (cy)'s snapshot lookup down a chain.
- `tests/test_fs_bw.c` — vote 186 through the fs: unique-name churn
  gives its space back over three fill cycles, rename-over churn,
  removexattr churn, retired inos never come back after a remount, a
  rollback never stamps a retired ino's gen or cvers again, a freed
  inode with records left is not retired, a snapshot lookup down a
  probe chain.
- `tests/test_fs.c` — composes with fs.c wrappers (`stm_fs_lookup` /
  `_create_file` / `_mkdir` / `_unlink` / `_rmdir` / `_rename` /
  `_link` / `_readdir`).

## Status

| Feature | State | Notes |
|---|---|---|
| Create / Unlink / Lookup / Swap / Whiteout | LIVE | Per `dirent.tla` |
| readdir cursor stability | LIVE | P8-POSIX-4 (single-call boundary; monotonic-cursor) |
| Whiteout (RENAME_WHITEOUT) | LIVE | P8-POSIX-9b WHITEOUT |
| Drop-for-dir cascade GC | LIVE | Called by `stm_fs_rmdir` (R73 P2-1) |
| Persistence | LIVE | 9.7-impl-1c-iii — borrowed `ds_idx`; per-dataset engines hold records; pool-global dirent root retired (zero at v30) |
| Three-phase commit (flush / finalize / abort) | LIVE | Per-dataset; driven by the M-engine cascade in `stm_dataset_index_commit_engines_*` |
| Merkle root binding | LIVE | `dirent_csum` slot in `compute_merkle_root` is zero at v30; per-dataset roots transitively covered by `main_csum` |
| Case-insensitivity | DEFERRED | Hash function abstraction lets per-dataset property substitute `fnv1a64(NFKD(lower(name)))`; full impl deferred |

Audit class: any change to chain walks, tombstone/whiteout semantics,
or `name_len`/`child_type` bounds MUST be re-audited (R71 P1-1
doctrine). The trigger lives in CLAUDE.md's "Dirent layer" row.

## Dead names (October 27, rename review follow-up)

A record names a file by `(child_ino, child_gen)`. The name is live while
the inode at `child_ino` is allocated, its `si_gen` is the record's
`child_gen`, and it counts names at all, that is, it is not an orphan
(`fs_named_by`). Otherwise the name is dead: the inode is gone, the ino now
holds another incarnation, or the inode's last name went while it was open
(T0.28). No op that completes leaves such a record (a
create or link writes the inode's current gen under its pin, and an inode
is freed only once its last name is gone), but a commit that caught an op
half-done, or a bug, can. Before this change the fs layer resolved a dead
name by its ino alone:

- a lookup handed out the ino's current tenant under the old name;
- an unlink or rmdir of the old name took a link from the tenant, and freed
  it when that was its last;
- a rename onto the old name did the same, so renaming a file onto a dead
  record of its own ino freed the file being renamed;
- a dead record naming a freed ino could not be removed at all, because
  every pin refuses a freed inode.

The fs layer (`fs_name_live_locked`, `src/fs/fs.c`) now treats a dead name
as an entry that names no file, the way a dangling symlink is a name whose
target is absent:

- `stm_fs_lookup`, `stm_fs_lookup_if_gen`, a snapshot view's lookup and
  `stm_fs_name_to_handle` answer `STM_ENOENT`, on the lockless path and
  under `fs->global` alike.
- A link or a rename from it, a rename of it onto itself, and an EXCHANGE
  with it either way answer `STM_ENOENT`.
- It is still an entry: readdir lists it, and a create, mkdir, symlink,
  link or NOREPLACE rename onto it answers `STM_EEXIST`.
- unlink and rmdir drop only its record, and a rename onto it replaces only
  its record. Both take its type from the record (`STM_EISDIR` and
  `STM_ENOTDIR` as for a live name) and count nothing under a dead
  directory. Neither pins the inode the record names, which may be freed or
  belong to another name, so neither waits on it nor changes it.
- A rename onto a dead name that fails puts the record back and gives the
  inode no link.

An op that pins on a verdict reads it before pinning, to know what to pin,
and again under the pins, and goes round again if it changed. It can
change between the two: where nlink undercounts the names (two records, one
link), the other name's removal frees the inode and a create reuses it while
the op waits for its pins; acting on the first verdict would take the new
tenant's link (`fs_a_name_that_dies_before_its_pins_is_taken_as_dead`).
Under the pins a verdict holds: a live name's inode is pinned, so no other
name's removal can free it, and a dead name's gen never comes back. Only a
record carrying a gen its inode has not reached could turn live, and no op
writes one.

The lockless lookup reads the record, then the inode, inside one EBR
section. A free and reuse between the two reads makes the name read as
dead, which orders the lookup after the name's removal. That order exists
because every removal drops the record before it frees the inode, a
rename-over included: it drops the destination's record before installing
the source's, so a lockless reader can find the destination briefly
absent, and an exchange half done (`stm_dirent_swap_two`); Linux readers
see neither. Only gen-less in-process callers reach the lockless readers; 9P's walk and readdir pass a gen and take the locked
paths, which see neither.

Tests (`tests/test_fs_identity.c`): `fs_a_dead_name_is_absent_to_lookups`,
`fs_a_dead_name_names_no_file`, `fs_a_dead_name_is_still_taken`,
`fs_a_rename_onto_a_dead_name_replaces_only_its_record`,
`fs_a_dead_name_goes_by_its_record`,
`fs_a_dead_name_whose_inode_is_gone_can_still_go`,
`fs_a_failed_rename_onto_a_dead_name_puts_back_only_its_record`,
`fs_a_dead_name_in_a_snapshot_is_absent`,
`fs_name_to_handle_names_the_incarnation_the_name_resolved_to`, and
(`tests/test_fs_open.c`) `fs_a_name_left_on_an_orphan_names_nobody`.
