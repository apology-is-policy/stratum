# tests INDEX

Quick reference for which test file covers which feature. Optimized
for context efficiency: when you need to read tests for a feature,
read just the file pointed at here.

## The runner

`tests/tharness.{h,c}` runs each test in a child process of its own
(`STM_TEST_NOFORK=1` runs them in place), and gives it a directory of its
own: `stm_test_dir()` is `/tmp/stm_t<pid>/w` (`/tmp/stm_t<pid>_<n>/w` in
place), made before the test starts and removed with everything in it
when the test ends -- by the parent, after the child is gone, so a test
that crashes or is killed leaves nothing either. Its holder
`/tmp/stm_t<pid>` is locked (`flock`) for the test's life and never
handed out, so a lock a test takes on its own directory (`listen.c`'s
turn) is never the harness's. Every file, socket and directory a test
makes goes there: `snprintf(buf, sizeof buf, "%s/name", stm_test_dir())`,
or `stm_test_path("name")` where a literal path would do (storage that
holds until the test ends, a test nested in place included). A program
that runs no test through the runner gets `/tmp/stm_t<pid>/w` at its
first `stm_test_dir()`, removed at its exit, and reads
`stm_test_failures()` for its exit status.

The first failed assertion, on any thread, ends its test: what follows it
would run without what the failed step should have given it. In a process
the test forked it ends that process, and the test fails whether or not it
looks at the status: a test, the processes it forked and the runner share a
page that counts the failures, which no process can close. One that returns
from the test function fails it too. A test is a process group of its own,
and what is left of the group when the test ends -- a daemon a failed test
had no chance to stop -- is killed. So is the group when the runner ends
first, SIGKILL included: a guard process learns the test's pid before the
test may start, and sees the runner go by a pipe that only the runner writes
(a test gives up its copy before it starts). The guard is in a session of
its own and no child of the runner's, so what kills the runner with its
group or with its children (ctest, at a test's timeout) leaves it; what
kills by name or command line (`pkill -f`) takes the runner, the test and
the guard, and leaves a process the test started under another name. In
place a test goes on after a failure, and its failures are counted, a forked
process's too, up to the end of the run: one that comes after its test's
verdict fails the run.

At its start a run removes what earlier runs left in `/tmp`
(`stm_test_sweep_stale`): a holder no process holds locked (60 s after it
was made at the earliest), and any entry 6 h old whose name starts as the
old C tests' names did (`stm_v2_`, `stm_socktest_`, `stm-accept-`, ... --
the closed set from before each test had a directory, plus
`stm_aside_`; a name a person picks, `/tmp/stm-repro`, is not one) or is
a temporary name test code makes outside a test's directory with
`mkdtemp`, `mktemp` or Python's `tempfile` (`ksr-` and six letters or
digits, `stm-stop.` and eight, ...: matched whole, and not all lower
case, which is a word a person picks: `/tmp/ksr-backup` stays). The
lock, not the pid, says a holder is in use: it goes with the last process
holding it however that process ends, a test that runs for hours keeps
its directory, and a reused pid or another pid namespace changes nothing
-- the isolated runner removes only the holder its child made (the child
notes its identity in the page they share). Only what this user owns, on `/tmp`'s device, is
removed; a link is removed, never followed (each directory is opened from
the one above it, must be the directory just looked at, and is made 0700
before it is read, which also empties one a crash left 0444 or 0000; a
mode is changed by a call that could follow a link only inside a
directory the walk has made 0700). A leftover at a new test's name is
cleared, or set aside as `stm_aside_*` if it will not go -- only while
the runner holds its lock, so a live holder made at the name meanwhile
never moves; one a live process holds is waited on for 2 s and then
left whole (the test fails instead). A holder removed or replaced
between its making and its lock is made again. An entry the sweep cannot
remove is named at the run's start ("will not go"): remove it by hand.

Limits: one pid namespace per `/tmp` (two containers sharing it can be
given the same name; the lock makes that a failed test, never a removed
live directory); on a host with several users, another user's leftover
at a holder's name fails that test. What no test can make -- another
user's file, a file on another device, an entry replaced between two
looks, or between the walk's look and its open -- is shown to the
removal through two hooks of the runner's own (`stm_test_rm_looked`, at
every look a removal takes; `stm_test_rm_opening`). Each of these checks
has a mutant that fails the named test:
- the walk's owner and device checks, the sweep's owner check, and the
  root's device passed by the walk and by the sweep: another user's file
  and files on another device, at the top and below
  (`tharness_a_sweep_removes_only_this_users_files_on_its_device`);
- `O_DIRECTORY` on a directory's open: a FIFO at a test's name or
  swapped in mid-walk; `O_NOFOLLOW`: a link to a directory at a test's
  name (`tharness_a_file_or_link_at_the_name_goes`), and on Linux a link
  swapped in mid-walk to a directory that denies everyone
  (`tharness_a_link_swapped_in_mid_walk_changes_no_mode`; on macOS the
  link's own mode changes instead, so that test cannot tell);
- the opened directory's inode against the walk's look
  (`tharness_a_sweep_walks_only_the_directory_it_looked_at`);
- what the sweep hands the removal, inode and device, and the test
  directory it holds open; the sweep's opened directory against its look,
  and its age judged on the one it opened; an entry gone before the
  sweep's open, not counted (`tharness_a_sweep_removes_only_what_it_judged`);
- what a leftover's clearing hands the removal, and the root's device it
  passes (`tharness_a_leftover_replaced_before_its_removal_stays`);
- a file at a test directory's name ages as any entry
  (`tharness_the_start_sweep_removes_only_stale_entries`).
Three mutants fail no test and guard no removal: the clearing's two
"not a directory" tests on a leftover that will not open (they choose
the failure's message) and `O_CLOEXEC`. These stand on the code's
argument: a leftover set aside only while it
is held (a race inside the clearing), the opened directory's device
against the look's (a swap across devices keeping the inode number), the
root's device the clearing and the sweep pass for a directory they hold
open (the same as its own without a mount), and a mode changed by a
following call only inside the walk's own directories (Linux, an older
glibc). Tests run in place must not leave threads that use their
directory.

The `check_test_counts` ctest (`tools/check-test-counts.py`) fails when a
table of the reference gives a suite another number of tests than its source
has; `--write` puts the numbers right.

The `check_test_tmp` ctest (`tools/check-test-tmp.py`) fails on a string
literal in `tests/` that starts with `/tmp`; and, in a test script
(`tests/*.py`, `tests/*.sh`, `tools/test-*`), on a temporary name made in
the temporary directory that the sweep does not know, on one it cannot
read (no prefix of its own, a prefix that is not a constant), and on a
`/tmp` literal whose line does not say why (`check-test-tmp: <reason>`).
In the manager's Rust (`tools/stratum/src`, `tools/stratum/tests`) it fails
on a `/tmp`, `/private/tmp` or `/var/tmp` literal, a `"TMPDIR"` literal, any
use of `temp_dir`, and a guard defeated (`.keep()`, `into_path()`,
`disable_cleanup`, `mem::forget`); a unit test makes its directory with
`test_dir()` (main.rs), whose `TEST_DIR_PREFIX` must be in the sweep's
table, and any other `tempfile::` use in `src` fails; each unless its line
says why.
Witnesses: the `tharness_*` tests in `test_tharness` (each way a test can go
wrong fails it, and the next runs; a failure ends an isolated test, loses
nothing it printed, and counts for its own test in place, or, after its
verdict, for the run; what a test
started ends with it; a runner that dies, by any signal, takes the test and
what it started along; a test starts once its guard knows of it; a lost
guard is replaced, and is no child of the runner's; a run needs none of 0,
1 and 2 open; a directory goes
however its test ends; the sweep's removed, kept and stuck sets; the
holder locked while a test runs; a leftover cleared, set aside, waited
on, or refused while in use; a file or link at the name removed, its
target kept; a leftover that will not open fails the test and stays; a
run's start sweep; the runner removes only the holder its test made, in
either mode; a holder replaced before its lock made again, after a
leftover was cleared too; an outer test's paths hold across a nested
run; another user's file and one on another device stay, at the top
and below; a directory, a link or a FIFO put at a stale directory's name
between the look and the open stays, with what it holds; a link swapped
in mid-walk changes no mode; what replaced a judged entry or a leftover
before the removal's own look stays, and so does one the sweep's look
saw otherwise than what it opened; a file, a link to a file or to a
directory, or a FIFO at a test's name goes), and `test_tharness_own_dir`.

## fs-layer suites

`tests/test_fs_common.{h,c}` — shared lifecycle helpers
(`make_tmp` / `default_format_opts` / `rw_mount_opts` /
`g_tmp_path` / `g_key_path` / TEST_DEVICE_BYTES). Linked into
both fs test executables.

### `tests/test_fs.c` — Phase 1-7 fs surface (~7100 lines, 159 tests)

| Section | First test | Approx line |
|---|---|---|
| Lifecycle | `fs_format_mount_unmount_roundtrip` | 30 |
| Basic I/O | `fs_io_write_read_roundtrip` | 330 |
| Scrub | `fs_io_scrub_production_cb_verifies_extents` | 620 |
| Truncate (extent) | `fs_truncate_inside_extent_shrinks_prefix` | 815 |
| Per-dataset DEK / keyschema | `fs_io_per_dataset_dek_rotation_roundtrip` | 1020 |
| Dataset creation | `fs_create_dataset_basic_write_read_roundtrip` | 1230 |
| Snapshot interaction | `fs_snap_chain_inversion_on_disk_refused_at_mount` | 1480 |
| Repair log | `fs_repair_log_persists_emit_across_mount` | 1545 |
| Reflink | `fs_reflink_basic_share` | 1610 |
| P7-CAS-2 migrate-to-cold | `fs_migrate_to_cold_basic_roundtrip` | 2010 |
| P7-CAS-3..17 (rest of Phase 7) | various `fs_p7cas*_*` | up through line 7000 |

### `tests/test_fs_phase8.c` — Phase 8 POSIX surface (~6200 lines, 163 tests)

P8-internal helpers (`p2b_alloc_root_dir` / `fs_p7a_now_sec` /
`p7a_seals_setup` / `p10b_setup_named_pair`) live inline at the
top of this file — they're only used here.

| Sub-chunk | First test | Approx line |
|---|---|---|
| P8-POSIX-2b lookup/create/mkdir/unlink/rmdir | `fs_p2b_lookup_returns_enoent_when_unlinked` | ~70 |
| P8-POSIX-3 stat/chmod/chown/utimens/link | `fs_p3_stat_basic` | ~550 |
| P8-POSIX-4 readdir cursor stability | `fs_p4_readdir_*` | ~840 |
| P8-POSIX-5 inline data | `fs_p5_inline_*` | ~1430 |
| P8-POSIX-6 xattr (fs-level) | `fs_p6_setxattr_*` | ~2330 |
| P8-POSIX-8 symlinks | `fs_p8_symlink_*` | ~2940 |
| P8-POSIX-10 truncate (inode-aware) | `fs_p10_truncate_*` | ~3170 |
| P8-POSIX-9 rename MVP | `fs_p9_rename_*` | ~3380 |
| P8-POSIX-7a-statx ctime/mtime/btime stamping | `fs_p7a_create_stamps_*` | ~3510 |
| P8-POSIX-7a-seals F_SEAL_* | `fs_p7a_seals_*` | ~3980 |
| P8-POSIX-7c file handles | `fs_p7c_handle_*` | ~4720 |
| P8-POSIX-10b copy_file_range / reflink stamping | `fs_p10b_*` | ~5360 |
| P8-POSIX-7a-anon O_TMPFILE | `fs_p7a_anon_*` | ~5730 |
| P8-POSIX-9b RENAME_EXCHANGE | `fs_p9b_rename_exchange_*` | ~6080 |

## Other test suites

| File | Coverage |
|---|---|
| `test_inode.c` | Inode allocator (P8-POSIX-1/1b + 7a-anon orphan tests) |
| `test_dirent.c` | Dirent layer (P8-POSIX-2/4 + 9b Swap) |
| `test_xattr.c` | Xattr layer (P8-POSIX-6) |
| `test_sync.c` | Single-device sync layer + commit |
| `test_sync_multi.c` | Multi-device commit / quorum |
| `test_extent.c` | Extent records |
| `test_extent_index.c` | Extent index Bε-tree |
| `test_cas_index.c` | CAS index |
| `test_send_recv.c` | Send/recv replication |
| `test_dataset.c` | Dataset hierarchy + properties |
| `test_snapshot.c` | Snapshot creation + dead-list |
| `test_scrub.c` | Scrubber + Merkle verification |
| `test_repair_log.c` | Repair log |
| `test_pool.c` | Pool / roster / multi-device |
| `test_p9.c` | 9P wire (deferred to Phase 9) |
| `test_janus.c` | Janus daemon |
| `test_keyschema_rotate.c` | Key rotation |
| `test_keyschema_tree.c` | The key schema and its image: every change, damage, forged trees, space, mounts |
| `test_tree_image.c` | An index's image on the engine: what a commit writes, damage, failures at every step, 300 random rounds |
| `test_alloc_roots.c` | The allocator roots and their image |
| `test_commit_cuts.c` | The power gone before each write of two commits |
| `test_crash_inject.c` | Crash-injection fuzzer |
| `test_btree*` | Bε-tree primitives |
| `test_alloc*` | Allocator |
| `test_free_map.c` | The map of the free runs, against the blocks themselves |
| `test_bdev*` | Block device |
| `test_crypto.c` / `test_hash.c` / `test_hybrid.c` | Crypto primitives |

## Conventions

- Every test executable runs in its own process (per-process state
  via globals; `make_tmp()` refreshes per-test).
- Each test names its tmpfile with a unique tag (PID + tag) to
  avoid cross-test interference.
- All tests format/mount/unmount per test (~150ms wall under
  ASan/TSan); a full single-suite run is ~40-50s wall.
- ctest timeout default is 60s; tests/CMakeLists.txt sets longer caps
  for the slow suites. Each cap is the hang bound on a CPU with AES
  instructions and no sanitizer: STM_TEST_TIMEOUT_SCALE (default auto)
  scales every cap on a CPU without them, and a tsan build by 3 more.
