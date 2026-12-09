# 30 — Inode / dirent create path (as-built)

> Stratum Stabilization Arc, **Area S** ("Pleiades" — many-small-files
> throughput). As-built reference for the small-file create path: inode
> allocation, directory-entry insertion, inline storage, and the metadata
> region that bounds them. Written 2026-06-25 from the Area S line-by-line
> audit + the create-throughput bench ground truth. Companion: `tests/
> bench_create_many.c`, `tests/test_pleiades.c`, `specs/inode.tla`,
> `specs/dirent.tla`.

## 30.1 — Purpose + the one-paragraph model

A `go build` (and any source-tree extraction, `git clone`, or toolchain
unpack) is a **storm of small files**: thousands of create / write / unlink
across nested directories. This is the metadata path, not the data path —
each create allocates an inode, links a dirent, and (for ≤100-byte files)
stores the content inline in the inode, touching **no extent and no data-area
block** (outside a user-sealed dataset; see section 30.5). The cost is therefore dominated by btree-engine inserts + the dirent
probe walk + the per-commit metadata flush, **not** file-data bandwidth (§30.6).

## 30.2 — The create path

`stm_fs_create_file` (`src/fs/fs.c:2772`) → `fs_create_inode_and_link`
(`src/fs/fs.c:2645`), under `fs->global` SH + a parent pin + a fresh-child pin
(PARALLEL-3 CREATE shape):

1. Pin parent, load its dir value (`fs_load_parent_dir`).
2. **Allocate the inode** — `stm_inode_alloc` (§30.3). Writes the inode record
   (gen 0 fresh, or `prior_gen+1` reused; zero timestamps).
3. Pin the fresh child; **read it back** — `stm_inode_lookup` — to recover
   `si_gen` for the dirent's `child_gen` field.
4. **Stamp create times** (btime/atime/mtime/ctime, POSIX-7a) into the read-back
   value and **re-write** it — `stm_inode_set`.
5. **Link the dirent** — `stm_dirent_alloc` (§30.4). On failure, the inode is
   freed (full rollback).
6. **Stamp the parent** — `fs_stamp_parent_dir_locked`: the parent's mtime +
   ctime move (POSIX: creating an entry modifies the directory). Best-effort,
   after the dirent is published; unlink and rmdir stamp the same way.

> **Per-create metadata work** = TWO inode btree inserts to the same key
> (alloc at step 2, the timestamp-stamped rewrite at step 4) + one read-back
> lookup (step 3) + one dirent insert (step 5) + the parent's rewrite
> (step 6, from the value step 1 loaded under the pin). Folding steps 2–4 into a single
> stamped insert (have `stm_inode_alloc` return the gen so the read-back is
> unnecessary, and construct the final value once) is a tracked throughput seam
> — **S-3** (§30.7). It is layering-sensitive: the inode layer allocs a bare
> record; the FS layer owns the POSIX timestamp policy (`fs.c:2729`).

## 30.3 — The inode allocator (the O(1) reuse-gate, Area S fix)

`stm_inode_alloc` → `in_alloc_common` (`src/inode/inode.c`). Models
`inode.tla`'s **AllocReused → AllocFresh** fallback:

- **AllocReused** (preferred): reuse a FREED ino, `si_gen += 1` (preserves the
  `(ino, gen)` tuple-uniqueness invariant; a `gen == UINT64_MAX` slot is
  skipped — `in_freed_cb` — so the +1 never wraps). Since vote 186 the fs
  retires a freed inode below the dataset's highest (`max_rec`) once nothing
  is keyed to it, keeping the highest FREED, the **anchor**, and a reserve
  (votes 189, 190: up to min(4096, live / 16) FREED records, at any
  `next_ino`, shrinking with the dataset as each free retires one more while
  it holds more; none below 16 live inodes) (16-inode.md): the anchor is tried first
  by point lookup; the scan below finds the rest (freed and not retired, or
  held by an older pool).
- **AllocFresh**: `ino = next_ino`, gen 0, bump `next_ino` (the high-water mark,
  lazily seeded past every stored record on first use — `in_seed_dsstate_locked`);
  `STM_ENOSPC` once `next_ino` passes `STM_INODE_INO_MAX` (2^32 - 1, the
  most 9P's qid.path carries).

**The fix (S-1/S-1b — the O(N²) → O(1) reuse-gate).** Before Area S, *every*
alloc called `in_find_freed`, a `stm_btree_engine_scan_range` over the WHOLE
inode keyspace looking for a FREED ino, early-stopping only at the first one.
A fresh-create storm (no freed inos) scanned **all N existing inodes per
alloc → O(N²)** for N creates; a recreate-after-mass-unlink storm was likewise
O(N²) on the reuse path (each scan re-walked the consumed prefix). Two in-RAM
per-dataset (`stm_inode_dsstate`) fields close it:

- **`freed_count`** — the number of FREED records in the dataset. **Gates** the
  scan: `in_find_freed` runs only when `freed_count > 0`. When it is 0 the scan
  would find nothing anyway, so the gate is behavior-identical, just O(1).
  Seeded by the existing mount scan (`in_seed_cb` counts FREED records for
  free); `++` on free / cascade-unlink; `--` on AllocReused.
- **`freed_scan_lo`** — a cursor with the invariant **"no FREED record's KEY
  sorts below freed_scan_lo's."** `in_find_freed` starts the scan here instead
  of ino 0, so consuming freed inos in key order does not re-walk the consumed
  prefix. Keys are le64, so key order is byte-reversed numeric order
  (`in_key_order`): 256 sorts below 1. Lowered on a free whose key sorts below
  it; advanced to an ino the scan consumed; seeded to the FREED ino first in
  key order. (Until vote 186's chunk it was kept in numeric order, so a scan
  from it could pass over a FREED ino whose key sorted lower -- 256 after 1 --
  until a remount: a missed reuse, never a wrong one.)

**Behavior preservation.** `freed_scan_lo`'s key sorts at or below every FREED
record's, so the scan from the cursor returns the *same first FREED record in
key order* the old from-0 scan did. The gate skips the scan only when
`freed_count == 0` ⟺ no FREED record exists ⟺ the scan would find nothing
⟺ AllocFresh, which `inode.tla` always permits. **A stale count/cursor is
safe-degraded**: the only failure mode is "skip a possible reuse" → AllocFresh
(model-valid, just grows `next_ino`); it can never mis-allocate (no live ino
re-handed-out, no gen reuse), and a remount's seed re-derives both fields.

**FREED-producer completeness.** All inode-record writes go through
`in_engine_put` (inode.c-only — no recv/migrate/snapshot/clone bypass; a clone's
seed re-counts the copied engine). The FREED bit is OR-set in exactly two
places — `stm_inode_free` and `stm_inode_unlink`'s cascade — both maintain
`freed_count`/`freed_scan_lo` (guarded `if (s && s->seeded)`; an unseeded free
is counted by the later lazy seed, so the tally is exactly-once).

## 30.4 — The directory (dirent open-addressing)

`stm_dirent_alloc` (`src/dirent/dirent.c:514`). Each dataset has one dirent
btree-engine keyed `(dir_ino, hash_probe)`; entries use **open addressing**:
`hash_base = fnv1a64(name)`, probe `hash_base + k` for `k ∈ [0, STM_DIRENT_
PROBE_MAX=64)`. The walk tracks the first install-eligible slot (EMPTY /
TOMBSTONE / same-name WHITEOUT) but keeps walking to detect EEXIST; it
**early-terminates only at an EMPTY slot**. A tombstone is a reusable install
slot but a chain-occupying slot for lookup. Since vote 186 an unlink deletes
its record and the tombstones that leaves dead, keeping a tombstone only where
a record past it may be reached through it (17-dirent.md), so churn no longer
fills a window with tombstones.

**Throughput + ceiling caveats** (§30.7): a directory with many guarding
tombstones (no EMPTY within a 64-probe window) makes every alloc walk all 64
`di_engine_get` probes; and 64 *simultaneously-live* different-named entries
colliding in one window return STM_ENOSPC. For non-adversarial names (the
go-build's `_pkg_.a` / `go_asm.h` / `importcfg`) FNV-1a over 2⁶⁴ makes both
astronomically unlikely — verified by `test_pleiades` (2000 files in one dir,
all create + readdir-complete + lookup-each).

## 30.5 — Inline storage + the metadata region

**Inline.** A regular file ≤ `STM_INODE_INLINE_MAX = 100` bytes
(`include/stratum/inode.h`) stores its content in the inode's `inline_data[]`
(`fs.c:1960` inline write fast-path; wait-free inline read `fs.c:2360`) — no
extent, no data-area block. Crossing 100 bytes transitions to a single extent
(`fs.c:1981`). `test_pleiades` pins the 99/100/101-byte boundary round-trip.

**Not in a user-sealed dataset.** The pool's metadata key seals the inode,
and every mount unwraps it with no session, so a regular file of a dataset
whose CURRENT key corvus wraps keeps no bytes there: create and
`stm_fs_create_anon` make it extent-kind (`fs_regular_bytes_sealed`,
`fs_iv_make_extent`), and a write to an older inline file there, empty or
not, takes the cutover first. Its small writes therefore pay an extent each.
An older inline file keeps its bytes until it is rewritten. The interim
until per-dataset metadata keys (PRODUCTION-PLAN T0.94, T0.95).

**Metadata region.** Inode + dirent + allocator btree nodes are COW'd into the
**bootstrap region**, NOT the data area (a create-only workload leaves
`stm_fs_stats.data_allocated_blocks == 0`). Production auto-sizes it
`default_bootstrap_for(device_bytes) = device/16`, floor 8 MiB, ceiling 256 MiB
(`src/cmd/stratum-mkfs/run.c:65`). This is the documented metadata-density limit
(§30.7 S-2).

## 30.6 — Throughput characterization

`tests/bench_create_many.c` (create N files in a dir; env knobs
`STM_BENCH_NFILES`/`FSIZE`/`COMMIT`/`DIRS`/`CHURN`/`BOOT_MB`/`VERBOSE`;
non-sanitized build).

**S-1 fix — fresh-create rate (create-only, single commit), before vs after:**

```
   N      before us/file   after us/file   speedup
  5000        33.2             15.0          2.2x
 10000        52.2              9.5          5.5x
 20000        99.3              7.6           13x
 40000       192.8              7.8           25x
 80000       498.8              8.4           59x
```

Before, per-file cost *doubled when N doubled* (the O(N²) signature); after, it
is **flat** (~8 µs/file, O(1) per create). The reuse path (recreate-after-mass-
unlink) tracks the same shape: before 33→58→95 µs/file (5k/10k/20k), after
13→10→8.8 (the `freed_scan_lo` cursor; churn_ratio ≈ 1.0 — reuse ≈ fresh).

**Re-measured 2026-10-22.** The S-1 table above was taken at `5227790`, and
the per-file cost has moved since. Release build, `STM_BENCH_NFILES=20000`,
`STM_BENCH_BOOT_MB=32` (device/16), AEAD on, one host, three rounds of each,
µs/file as min–max; N was not varied, so the flatness above is still the
`5227790` result:

```
single commit; churn = create, unlink, recreate, one commit each
  build                        create       unlink      recreate
  5227790                     5.6-6.0         --        5.8-6.5
  7dd103d                    15.2-18.6    14.2-27.7    ENOSPC 3/3, wedged
  af7f8a5                    17.4-19.4    18.1-21.5    ENOSPC 3/3, wedged
  647f74a                    17.2-18.4    18.0-18.5    19.4-19.8

commit every 1000 files, churn
  5227790                    40.3-42.9        --       35.0-37.0
  7dd103d                    30.1-32.2    14.5-14.6    27.7-28.5
  af7f8a5                    33.0-33.5    18.4-18.9    32.0-33.9
  647f74a                    33.7-38.5    18.4-19.3    33.9-38.4
```

(`5227790`'s bench did not time the unlink.) A bisect on the single-commit
create names `2befe85`, the 9.8-BE metadata-engine write cutover, which closed
a use-after-free (R171 P0-1) and took the create to 324 µs/file; `8cc3708`'s
bounded mini brought most of it back. The remaining factor of about 2.5 is the
cost of that change, not a separate defect. `af7f8a5` stamps the parent
directory's times on every create and unlink, which costs about 15% on the
create and 30% on the unlink. The churn ran out of metadata space at
`7dd103d` and `af7f8a5` and wedged the filesystem: a commit could not reuse
the nodes the previous commit retired (CF-4 B, `573a919`). From `dd0b772` a
full reserve reuses them early once no reader can reach them
(`05-bootstrap-alloc.md`, deferred-free item 3, `647f74a`), which costs the
create nothing measurable. Commit-every-1000 is faster than at `5227790`
because CF-4 B stages one bootstrap COW per commit.

**Re-taken 2026-10-28** at `4678391`, the tip this series lands at: the same
build flags and knobs, three rounds of it alternating with three of `647f74a`
in one session, us/file as min-max:

```
  build                        create       unlink      recreate
single commit
  647f74a                    17.4-17.7    17.7-18.5    19.4-19.8
  4678391                    17.6-18.7    18.9-19.6    20.8-21.2
commit every 1000 files
  647f74a                    37.2-38.7    17.8-18.3    33.4-35.4
  4678391                    37.2-38.0    19.0-19.5    36.0-37.5
```

`647f74a` reads within about half a microsecond of its ranges above. At the
tip a create on a fresh number costs the same; the unlink and the recreate
cost about 6% more, with their ranges apart. That was not bisected. On those
two paths the series adds the cleanup of a freed inode's records: the free
drops them, and a create that reuses a number first clears any xattrs,
directory entries and extents still keyed to it (`fs_clean_reused_ino_locked`),
which a fresh number skips.

**S-2 — per-commit metadata amplification (NOT the S-1 fix; tracked seam).**
Committing *frequently* re-COWs the growing metadata tree each commit:
commit-every-2000 runs ~125 µs/file vs ~52 µs/file single-commit (20k files), and
at an under-sized bootstrap (8 MiB on a 512 MB device = device/64, below
production's device/16) the multi-commit case exhausts the metadata region
(STM_ENOSPC). At production-representative bootstrap (32 MiB = device/16) the
same 20k-file / 10-commit workload **succeeds**. So the ENOSPC is bootstrap
under-sizing, not an acute defect; the *throughput* amplification is real and
redesign-class (§30.7).

## 30.7 — Known caveats / tracked perf debt

- **S-2 [redesign-class, tracked].** All FS metadata is confined to the
  fixed-at-format bootstrap region (device/16, ceiling 256 MiB), and frequent
  commits re-COW the growing tree (per-commit metadata write-amplification). The
  *proper* fix is server-side metadata-density work — larger default extents,
  btree fanout tuning, and/or batching small metadata updates (the Bε buffer of
  Stratum phase 9.8 / the Thylacine concurrent-FS arc) — explicitly forward-noted
  at `run.c:67`. Bounds a *very* metadata-heavy or per-file-fsync workload, not
  the v1.0 go-build at production bootstrap sizing.
- **S-3 [point-fixable, tracked].** The create path writes the inode twice
  (alloc + timestamp-stamp) + reads it back. Folding to one stamped insert
  (alloc returns gen) removes a btree insert + a lookup per create. Layering-
  sensitive (the inode layer must not learn FS timestamp policy); a clean
  realization passes the initial timestamps to the alloc or returns the gen so
  the FS builds the final value once. The Area S audit confirmed the fold is
  sound + layering-safe (the gen is already allocator-computed) and is now the
  *largest* remaining per-create cost (a root-to-leaf btree COW per redundant
  insert) — the recommended next Area-S create-path optimization.
- **Inline threshold = 100 bytes.** Files 101 B–4 KiB pay a full extent + AEAD
  tag + alloc despite being sub-block. Raising the threshold is an on-disk inode
  format change (tracked, not v1.0).
- **gen == UINT64_MAX FREED slot.** Counted in `freed_count` but skipped by
  `in_freed_cb` (no gen wrap), so it can pin `freed_count > 0` and re-enable the
  per-alloc scan for that dataset. Reachable only after 2⁶⁴ alloc/free cycles on
  one ino — practically impossible — and degrades to the pre-fix O(N) scan, never
  incorrect.
- **Rollback leaves the dsstate stale (Area S audit F1).** The snapshot-rollback
  engine-root swap (`stm_fs_rollback_snapshot` → `stm_dataset_index_set_engine_
  root`) does NOT re-seed the in-RAM inode dsstate, so `next_ino` / `freed_count`
  / `freed_scan_lo` reflect the discarded post-snapshot tree after a rollback.
  **Safe-degraded** (pre-existing for `next_ino`): the scan reads the LIVE
  engine, and `next_ino` stays a monotone high-water mark ≥ the rolled-back
  tree's max, so AllocFresh never re-issues a live ino. The robust fix
  (invalidate `seeded=false` at `set_engine_root`) is the inode twin of Area-D's
  `eng->root` F2 — tracked on the phase-9.8 ledger, fixed with the concurrent-FS
  arc (where the multi-connection model must also re-validate the monotonicity).
- **The reuse-gate complexity bound.** The `freed_scan_lo` cursor is amortized-
  O(1) for the sequential / storm reuse patterns (the measured common case, §30.6)
  and **strictly never worse than the pre-fix from-0 scan**; the adversarial
  worst case (a free-high-while-cursor-low interleave a real workload does not
  produce) is O(N) per alloc — equal to, never worse than, pre-fix. A true freed-
  ino min-heap would close the residual but is unwarranted for v1.0.
- **Dirent 64-probe ENOSPC ceiling.** A directory with 64 simultaneously-live
  different-named entries colliding in one FNV-1a window returns STM_ENOSPC.
  Astronomically unlikely for non-adversarial names; a hostile-name workload is a
  separate hardening concern.

## 30.8 — Tests

- `tests/test_pleiades.c` (Area S) — 2000 files in one dir (create + readdir
  completeness + lookup-each), chain integrity at N=1000 (unlink-half), churn
  (create/unlink/recreate same names), inline 99/100/101-byte boundary.
- `tests/test_inode.c :: inode_reuse_scattered_lowest_first` (Area S) — pins the
  `freed_count` gate + `freed_scan_lo` cursor: scattered out-of-order frees →
  lowest-first reuse (gen-bumped) → drain-to-fresh → free-below-cursor still
  found. Plus the pre-existing `inode_reuse_gen_monotonic_across_cycles`.
- `tests/bench_create_many.c` (Area S) — the §30.6 create-throughput probe (the
  permanent perf regression for the O(1) reuse-gate).
