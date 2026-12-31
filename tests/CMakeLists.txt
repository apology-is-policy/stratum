# ---------------------------------------------------------------------------
# Test harness library (stm_testlib) shared by every test binary.
# ---------------------------------------------------------------------------

add_library(stm_testlib STATIC
    tharness.c)

target_include_directories(stm_testlib PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(stm_testlib
    PRIVATE stm_warnings stm_sanitize stm_coverage
    PUBLIC  stratum)

# ---------------------------------------------------------------------------
# A tiny macro to declare a test and register with ctest.
# ---------------------------------------------------------------------------

function(stm_add_test name)
    add_executable(${name} ${ARGN})
    target_link_libraries(${name} PRIVATE stm_testlib stratum
                                          stm_warnings stm_sanitize stm_coverage)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
endfunction()

# Special timeout for test_btree_lf — the long-stress test can run for
# a user-configurable duration via STM_BT_LF_LONG_SEC (default 2s).
# Operators running 1h+ sustained passes should override ctest timeout
# with --timeout=0 or set a large value; the CMakeLists default here
# only needs to accommodate the short default run path.

# ---------------------------------------------------------------------------
# Individual test binaries.
# ---------------------------------------------------------------------------

stm_add_test(test_types      test_types.c)
stm_add_test(test_tharness   test_tharness.c)
stm_add_test(test_tharness_own_dir test_tharness_own_dir.c)
# The runner's canary, judged by ctest: its exit status must be a failure,
# and its count must show six failures and the pass after them. Isolated
# whatever the environment says (the in-process run would die at its
# signal test).
add_executable(tharness_canary tharness_canary.c)
target_link_libraries(tharness_canary PRIVATE stm_testlib stratum
                                              stm_warnings stm_sanitize stm_coverage)
add_test(NAME tharness_canary_fails COMMAND tharness_canary)
set_tests_properties(tharness_canary_fails PROPERTIES
    WILL_FAIL TRUE TIMEOUT 60 ENVIRONMENT "STM_TEST_NOFORK=0")
add_test(NAME tharness_canary_counts COMMAND tharness_canary)
set_tests_properties(tharness_canary_counts PROPERTIES
    PASS_REGULAR_EXPRESSION "-- 1 passed, 6 failed" TIMEOUT 60
    ENVIRONMENT "STM_TEST_NOFORK=0")
# And the in-process runner's (STM_TEST_NOFORK=1), with the cases one
# process survives.
add_executable(tharness_canary_inproc tharness_canary_inproc.c)
target_link_libraries(tharness_canary_inproc PRIVATE stm_testlib stratum
                                                     stm_warnings stm_sanitize stm_coverage)
add_test(NAME tharness_canary_inproc_fails COMMAND tharness_canary_inproc)
set_tests_properties(tharness_canary_inproc_fails PROPERTIES
    WILL_FAIL TRUE TIMEOUT 60 ENVIRONMENT "STM_TEST_NOFORK=1")
add_test(NAME tharness_canary_inproc_counts COMMAND tharness_canary_inproc)
set_tests_properties(tharness_canary_inproc_counts PROPERTIES
    PASS_REGULAR_EXPRESSION "-- 1 passed, 1 failed" TIMEOUT 60
    ENVIRONMENT "STM_TEST_NOFORK=1")
stm_add_test(test_hash       test_hash.c)
stm_add_test(test_crypto     test_crypto.c)
stm_add_test(test_hybrid     test_hybrid.c)
stm_add_test(test_bdev       test_bdev.c)
stm_add_test(test_bdev_async test_bdev_async.c)
# The Thylacine virtio-blk driver against a scripted device: the test
# compiles the driver itself (the host library builds posix.c instead).
if(NOT STM_PLATFORM_THYLACINE)
    stm_add_test(test_bdev_thylacine test_bdev_thylacine.c)
    target_include_directories(test_bdev_thylacine PRIVATE
        ${CMAKE_SOURCE_DIR}/src/block ${CMAKE_SOURCE_DIR}/src)
endif()
stm_add_test(test_ebr        test_ebr.c)
stm_add_test(test_btree      test_btree.c)
stm_add_test(test_btree_mt   test_btree_mt.c)
stm_add_test(test_btree_lf   test_btree_lf.c)
stm_add_test(test_sb         test_sb.c)
stm_add_test(test_bootstrap  test_bootstrap.c)
stm_add_test(test_btnode     test_btnode.c)
stm_add_test(test_btree_store test_btree_store.c)
stm_add_test(test_btree_engine test_btree_engine.c)
set_tests_properties(test_btree_engine PROPERTIES TIMEOUT 300)   # 38 s under TSan alone
stm_add_test(test_metakey    test_metakey.c)
stm_add_test(test_free_map   test_free_map.c)
stm_add_test(test_alloc      test_alloc.c)
stm_add_test(test_alloc_roots test_alloc_roots.c)
stm_add_test(test_sync       test_sync.c)
stm_add_test(test_fs         test_fs.c       test_fs_common.c)
stm_add_test(test_fs_phase8  test_fs_phase8.c test_fs_common.c)
stm_add_test(test_fs_clone   test_fs_clone.c  test_fs_common.c)
stm_add_test(test_fs_frag    test_fs_frag.c   test_fs_common.c)
stm_add_test(test_fs_windows test_fs_windows.c test_fs_common.c)
stm_add_test(test_fs_identity test_fs_identity.c test_fs_common.c)
stm_add_test(test_fs_write_path test_fs_write_path.c test_fs_common.c)
stm_add_test(test_fs_admission test_fs_admission.c test_fs_common.c)
stm_add_test(test_fs_admission_wall test_fs_admission_wall.c test_fs_common.c)
stm_add_test(test_fs_reserve test_fs_reserve.c test_fs_common.c)
stm_add_test(test_fs_damage test_fs_damage.c test_fs_common.c)
stm_add_test(test_fs_destroy test_fs_destroy.c test_fs_common.c)
stm_add_test(test_fs_bw test_fs_bw.c test_fs_common.c)
stm_add_test(test_fs_open test_fs_open.c test_fs_common.c)
stm_add_test(test_fs_commit_timer test_fs_commit_timer.c test_fs_common.c)
stm_add_test(test_waits      test_waits.c)
stm_add_test(test_fs_snapshot_capacity test_fs_snapshot_capacity.c test_fs_common.c)
stm_add_test(test_fs_snapshot_lists test_fs_snapshot_lists.c test_fs_common.c)
stm_add_test(test_fs_snapshot_steps test_fs_snapshot_steps.c test_fs_common.c)
stm_add_test(test_sdarray    test_sdarray.c)
stm_add_test(test_xor_filter test_xor_filter.c)
stm_add_test(test_crash_inject test_crash_inject.c)
stm_add_test(test_durability test_durability.c)
stm_add_test(test_extent     test_extent.c)
stm_add_test(test_extent_index test_extent_index.c)
stm_add_test(test_cas_index    test_cas_index.c)
stm_add_test(test_tree_image   test_tree_image.c)
stm_add_test(test_commit_cuts  test_commit_cuts.c test_fs_common.c)
stm_add_test(test_p9         test_p9.c)
stm_add_test(test_janus      test_janus.c)
stm_add_test(test_takename   test_takename.c)
# test_rwlock_under.c and test_rwlock_fs.c run the gate over a lock that
# prefers readers (its test mode, stm_rwlock_prefer_readers_for_test).
stm_add_test(test_rwlock     test_rwlock.c test_rwlock_under.c
                             test_rwlock_fs.c test_fs_common.c)
stm_add_test(test_accept     test_accept.c)
stm_add_test(test_keyschema_rotate test_keyschema_rotate.c)
stm_add_test(test_keyschema_tree test_keyschema_tree.c test_fs_common.c)
stm_add_test(test_keyfile_passphrase test_keyfile_passphrase.c)
stm_add_test(test_pool       test_pool.c)
stm_add_test(test_sync_multi test_sync_multi.c)
# Its 206 cases format and open pools of up to five file devices. In CI 200 of
# them took 92 s to 204 s plain and up to 374 s under gcc's thread sanitizer.
# The limit is for a hang, so it stands well past that.
set_tests_properties(test_sync_multi PROPERTIES TIMEOUT 900)
stm_add_test(test_scrub      test_scrub.c)
stm_add_test(test_dcache_concurrent test_dcache_concurrent.c)
# Its hammer runs for as long as its writer does. Under a thread sanitizer in CI
# that has been 10 s to 57 s on Linux and 41 s on macOS 14, and it was cut off at
# 60 s on macOS 15, where test_locks, whose time it follows, took twice as long.
set_tests_properties(test_dcache_concurrent PROPERTIES TIMEOUT 240)
stm_add_test(test_rc2_concurrent test_rc2_concurrent.c test_fs_common.c)
stm_add_test(test_rc3_concurrent test_rc3_concurrent.c test_fs_common.c)
stm_add_test(test_cdc        test_cdc.c)
stm_add_test(test_dataset    test_dataset.c)
stm_add_test(test_snapshot   test_snapshot.c)
# Its lists of three levels are written node by node: 6 s in a release build,
# 152 s under ASan and 176 s under TSan alone on a hosted runner (2026-12-25).
set_tests_properties(test_snapshot PROPERTIES TIMEOUT 900)
stm_add_test(test_send_recv  test_send_recv.c)
# About 10 s of CPU and 1900 full flushes, which one drive serves one at a
# time: 22 s alone on a mac, 170 s and once past 180 s there at ctest -j6.
set_tests_properties(test_send_recv PROPERTIES TIMEOUT 360)
stm_add_test(test_repair_log test_repair_log.c)
stm_add_test(test_inode      test_inode.c)
stm_add_test(test_dirent     test_dirent.c)
stm_add_test(test_xattr      test_xattr.c)
stm_add_test(test_locks      test_locks.c)
# locks_table_bound fills the table one acquire at a time, about 6.4e9 record visits
# in all, and a sanitizer pays for each of them.
set_tests_properties(test_locks PROPERTIES TIMEOUT 900)
stm_add_test(test_dirty_buffer test_dirty_buffer.c)
target_link_libraries(test_dirty_buffer PRIVATE stm_dirty_buffer)
# Includes dirty_buffer.c, with allocators that fail when told to.
stm_add_test(test_dirty_buffer_nomem test_dirty_buffer_nomem.c)

# Sources compiled into a test of their own, with a free that looks into what it
# is given (freed.h). They stand before the libraries, whose copies of them then
# stay out. Where the linker can, it leads the frees of every other source there too.
function(stm_watch_frees name)
    list(TRANSFORM ARGN PREPEND ${CMAKE_SOURCE_DIR}/src/ OUTPUT_VARIABLE watched)
    target_sources(${name} PRIVATE freed.c ${watched})
    set_source_files_properties(${watched} PROPERTIES
        COMPILE_DEFINITIONS STM_WATCH_FREES
        COMPILE_OPTIONS "-include;${CMAKE_CURRENT_LIST_DIR}/freed.h")
    if(NOT APPLE)
        target_compile_definitions(${name} PRIVATE STM_FREED_WRAPS)
        target_link_options(${name} PRIVATE -Wl,--wrap=free -Wl,--wrap=realloc)
    endif()
endfunction()
stm_add_test(test_freed      test_freed.c    test_fs_common.c)
stm_watch_frees(test_freed fs/fs.c sync/sync.c dirty_buffer/dirty_buffer.c)
set_tests_properties(test_freed PROPERTIES TIMEOUT 180)
stm_add_test(test_9p         test_9p.c       test_fs_common.c)
stm_add_test(test_9p_socket  test_9p_socket.c test_fs_common.c)
target_link_libraries(test_9p_socket PRIVATE stm_stratumd)
stm_add_test(test_9p_pool    test_9p_pool.c  test_fs_common.c)
target_link_libraries(test_9p_pool PRIVATE stm_stratumd)
stm_watch_frees(test_9p_pool 9p/server.c cmd/stratumd/fs_pool.c cmd/stratumd/serve.c)
stm_add_test(test_9p_client  test_9p_client.c test_fs_common.c)
target_link_libraries(test_9p_client PRIVATE stm_stratumd stm_9p_client)
stm_add_test(test_ctl        test_ctl.c      test_fs_common.c)
target_link_libraries(test_ctl PRIVATE stm_lp9)
stm_add_test(test_ctl_concurrent test_ctl_concurrent.c)
target_link_libraries(test_ctl_concurrent PRIVATE stm_lp9)
stm_add_test(test_ctl_conn_lifecycle test_ctl_conn_lifecycle.c)
target_link_libraries(test_ctl_conn_lifecycle PRIVATE stm_lp9)
stm_add_test(test_compound_ops_concurrent
             test_compound_ops_concurrent.c test_fs_common.c)
# Timing-sensitive concurrency test: two worker threads churn same-dataset
# compound ops, each guarded by an internal 30s deadlock-detector deadline.
# After the P9.5-PARALLEL-3 engine-serialisation fix (btree_engine serial_mu)
# same-dataset writes correctly serialise, so the write-heavy cfr /
# write-truncate variants are CPU+disk bound -- slower than the prior racy
# (corruption-prone) concurrent version. Run alongside the disk-heavy
# test_fs / test_fs_phase8 / test_crash_inject under -j8 the host
# oversubscribes and the internal deadline trips. The test's OWN 2-thread
# concurrency is the subject; competing test PROCESSES are noise, so
# RUN_SERIAL gives it the host to itself (solo it completes in ~6s).
set_tests_properties(test_compound_ops_concurrent PROPERTIES RUN_SERIAL TRUE)
# Area D R171 ground-truth repro: wait-free LF-3 read vs same-key writer upsert.
# NOT a default gate -- reproduces the documented #1218 UAF; run explicitly
# under ASan (TSan is host-broken on macOS arm64 post-2026-06).
stm_add_test(test_concurrent_lf_read
             test_concurrent_lf_read.c test_fs_common.c)
set_tests_properties(test_concurrent_lf_read PROPERTIES RUN_SERIAL TRUE)
# Area D throughput probe: concurrent-writer scaling. A bench, not a ctest.
add_executable(bench_concurrent_write bench_concurrent_write.c test_fs_common.c)
target_link_libraries(bench_concurrent_write PRIVATE stm_testlib stratum
                                             stm_warnings stm_sanitize stm_coverage)
# Area S many-small-files correctness stress (2000-file create / readdir
# completeness / chain integrity at N=1000 / churn / inline<->extent boundary).
stm_add_test(test_pleiades   test_pleiades.c test_fs_common.c)
# Area S throughput probe: create/metadata rate. A bench, not a ctest.
add_executable(bench_create_many bench_create_many.c test_fs_common.c)
target_link_libraries(bench_create_many PRIVATE stm_testlib stratum
                                        stm_warnings stm_sanitize stm_coverage)
add_executable(bench_commit bench_commit.c test_fs_common.c)
target_link_libraries(bench_commit PRIVATE stm_testlib stratum
                                   stm_warnings stm_sanitize stm_coverage)
# CF-1 chunk 11 (9.8-BE-bench): metadata write-amplification, serial (9.7
# write regime) vs Be concurrent (9.8), counted at the engine's
# eng_node_write chokepoint over a commit-cadence sweep. Pure engine, no
# FS. A bench, not a ctest.
add_executable(bench_write_amp bench_write_amp.c)
target_link_libraries(bench_write_amp PRIVATE stratum
                                      stm_warnings stm_sanitize stm_coverage)
# Area E crypto/integrity throughput baseline (the G2 measurement reference:
# AEAD enc/dec + BLAKE3/xxh3 + the dcache decrypt->memcpy ratio). Pure
# primitives, no FS. A bench, not a ctest.
add_executable(bench_crypto bench_crypto.c)
target_link_libraries(bench_crypto PRIVATE stratum
                                   stm_warnings stm_sanitize stm_coverage)
# Thylacine #342 regression: replay of the in-guest go-build write sequence
# that exposed stm_dirty_buffer_insert's whole-drop-on-partial-overlap data
# loss. No-arg = ctest mode (all variants must be byte-clean); an argv[1]
# variant name runs one shape for hunting.
stm_add_test(repro_342 repro_342.c test_fs_common.c)
stm_add_test(test_lp9        test_lp9.c)
target_link_libraries(test_lp9 PRIVATE stm_lp9)
stm_add_test(test_host_fs    test_host_fs.c)
target_link_libraries(test_host_fs PRIVATE stm_host_fs)
stm_add_test(test_stratum_fs test_stratum_fs.c test_fs_common.c)
target_link_libraries(test_stratum_fs PRIVATE stm_stratumd)
target_link_libraries(test_fs PRIVATE stm_cmd_stratumd) # TLY-A1 R137 P2-1
stm_add_test(test_stratumd_ctl test_stratumd_ctl.c test_fs_common.c)
target_link_libraries(test_stratumd_ctl PRIVATE stm_stratumd stm_9p_client stm_lp9)
stm_add_test(test_corvus_notify test_corvus_notify.c)
target_link_libraries(test_corvus_notify PRIVATE stm_stratumd)
stm_add_test(test_dataset_pattern test_dataset_pattern.c)
target_link_libraries(test_dataset_pattern PRIVATE stm_stratumd)
stm_add_test(test_stratumd_user_policy test_stratumd_user_policy.c test_fs_common.c)
target_link_libraries(test_stratumd_user_policy PRIVATE stm_stratumd)
stm_add_test(test_proxy_9p test_proxy_9p.c test_fs_common.c)
target_link_libraries(test_proxy_9p PRIVATE stm_stratumd)
stm_add_test(test_corvus_client test_corvus_client.c)
target_link_libraries(test_corvus_client PRIVATE stm_corvus_client)
stm_add_test(test_corvus_mount test_corvus_mount.c)
stm_watch_frees(test_corvus_mount sync/sync.c corvus_client/corvus_client.c)
# test_corvus_mount formats and mounts a pool per test, many of them moving
# 24 MiB files to the cold tier and back: under the gate's ctest -j4
# (RelWithDebInfo) its first 85 of 97 tests took 58.2 s (2026-11-20), so
# the whole binary outran the default 60 s. 180 s, as test_fs.
set_tests_properties(test_corvus_mount PROPERTIES TIMEOUT 180)
# The ENOSPC reclaim's witnesses with every gated lock on a lock that
# prefers readers (as musl's and glibc's default ones do): there only the
# gate shows the reclaim queued at fs->txn and lets it in.
foreach(t holds_off_a_reclaims_commit lets_a_reclaim_in_between_records)
    add_test(NAME test_corvus_mount_rp_${t} COMMAND test_corvus_mount)
    set_tests_properties(test_corvus_mount_rp_${t} PROPERTIES TIMEOUT 120
        ENVIRONMENT "STM_RWLOCK_PREFER_READERS=1;STM_TEST_ONLY=corvus_promote_through_the_fs_${t}")
endforeach()
stm_add_test(test_ctl_halt test_ctl_halt.c test_fs_common.c)
target_link_libraries(test_ctl_halt PRIVATE stm_stratumd)
stm_add_test(test_corvus_provision test_corvus_provision.c test_fs_common.c)
target_link_libraries(test_corvus_provision PRIVATE stm_stratumd)
stm_add_test(test_multi_stratumd_crash test_multi_stratumd_crash.c test_fs_common.c)
target_link_libraries(test_multi_stratumd_crash PRIVATE stm_9p_client)
set_tests_properties(test_multi_stratumd_crash PROPERTIES
    ENVIRONMENT "STM_STRATUMD_BIN=$<TARGET_FILE:stratumd>"
    TIMEOUT 120)
stm_add_test(test_device_fd test_device_fd.c test_fs_common.c)
set_tests_properties(test_device_fd PROPERTIES
    ENVIRONMENT "STM_STRATUMD_BIN=$<TARGET_FILE:stratumd>"
    TIMEOUT 120)
stm_add_test(test_slate test_slate.c)
target_link_libraries(test_slate PRIVATE stm_slate stm_lp9)
stm_add_test(test_slate_socket test_slate_socket.c)
target_link_libraries(test_slate_socket PRIVATE stm_slate stm_lp9 stm_stratumd stm_9p_client)
# stratum-fs binary path passed in via env so the test can fork/exec it.
set_tests_properties(test_stratum_fs PROPERTIES
    ENVIRONMENT "STM_STRATUM_FS_BIN=$<TARGET_FILE:stratum-fs>"
    TIMEOUT 120)

# test_stratumd_ctl forks a worker thread to serve /ctl/ over a Unix
# socket and runs ~8 retry-dial-bounded sub-tests. Solo runs finish in
# < 1 s, but under heavy parallel ctest load (slate's 2-slate e2e
# fixture pumps the same /tmp socket-allocation path) the cumulative
# retry-dial wait can push the run past the default 60 s. Bumping to
# 180 s matches test_fs's discipline for stratumd-style integration
# tests.
set_tests_properties(test_stratumd_ctl PROPERTIES TIMEOUT 180)
# test_slate_socket spawns multiple slate instances in the SLATE-2
# e2e attach test (one foreground + one backend), each with its own
# accept thread and per-connection worker pool. Bump for parallel
# resilience.
set_tests_properties(test_slate_socket PROPERTIES TIMEOUT 120)

# The crash-injection fuzzer runs ~168 independent format+mount+unmount
# cycles. Original default budget was ~25 s on default, ~42 s under
# ASan/TSan; subsequent chunks (P7-3 extent index, P7-15 repair-log)
# added per-cycle metadata-tree commits that compound under TSan's
# mutex instrumentation. Pre-P7-15 the TSan run was ~120 s; P7-15
# pushed it past the 180 s cap on contention-heavy CI runs. Bumped to
# 300 s to give comfortable headroom; the underlying test work hasn't
# regressed in correctness, just runtime under instrumentation.
set_tests_properties(test_crash_inject PROPERTIES TIMEOUT 300)

# The fs suites format, mount and unmount per test. They are split by area
# so each binary stays well inside its budget under the sanitizers;
# measured in a Debug build, serial ctest (2026-12-03): test_fs (294 tests)
# 36 s, test_fs_phase8 (260) 50 s, test_fs_identity (40) 7 s. The write
# path and admission binaries, Debug then macOS ASan, each run alone
# (2026-12-07): test_fs_write_path (39) 20 s / 30 s, test_fs_admission (13)
# 4 s / 13 s, test_fs_admission_wall (4) 53 s / 91 s. test_fs_admission_wall
# fills a 4 MiB metadata area to the wall with directories of files, a
# commit per directory and nearly one per op at the wall, four times; a
# thermally throttled host has run such fills 2.5 times slower.
set_tests_properties(test_fs            PROPERTIES TIMEOUT 180)
set_tests_properties(test_fs_snapshot_capacity PROPERTIES TIMEOUT 300)
set_tests_properties(test_fs_snapshot_lists PROPERTIES TIMEOUT 300)
set_tests_properties(test_fs_snapshot_steps PROPERTIES TIMEOUT 900)
set_tests_properties(test_fs_phase8     PROPERTIES TIMEOUT 180)
set_tests_properties(test_fs_write_path PROPERTIES TIMEOUT 180)
set_tests_properties(test_fs_admission PROPERTIES TIMEOUT 180)
set_tests_properties(test_fs_commit_timer PROPERTIES TIMEOUT 240)
set_tests_properties(test_fs_admission_wall test_fs_reserve PROPERTIES TIMEOUT 900)
# Its fills to the create wall are sync-bound (a 41 s test spends 4.6 s of
# CPU on a Mac): 126-201 s under ctest -j4 on a Mac before the
# emptied-datasets test, 510 s alone on a Pi's SD card with it.
set_tests_properties(test_fs_bw PROPERTIES TIMEOUT 600)
# Two of its tests drain at a device that refuses, again and again: with clang's
# address sanitizer and the software cipher the suite took 152 s and 181 s in CI.
set_tests_properties(test_fs_open PROPERTIES TIMEOUT 600)
set_tests_properties(test_fs_identity   PROPERTIES TIMEOUT 180)
# One of its tests waits out real commit windows. Under a thread sanitizer in CI
# the suite has taken 133 s to 172 s and been cut off at 180 s, and a test that is
# cut off shows nothing of what the sanitizer found.
set_tests_properties(test_fs_windows    PROPERTIES TIMEOUT 600)
# test_9p forms a pool per leg: 155 legs, 22 s alone in a Debug build, past
# 60 s beside the rest of the suite at ctest -j8, every leg passing. The two
# below it read 43 s and 45 s there, on the same 60 s.
set_tests_properties(test_9p         PROPERTIES TIMEOUT 180)
set_tests_properties(test_9p_client  PROPERTIES TIMEOUT 180)
set_tests_properties(test_ctl        PROPERTIES TIMEOUT 180)
# test_fs_frag fills and punches a 24 MiB pool per test (~18 s each
# in a Debug build). Under a thread sanitizer in CI it has taken 127 s
# and 147 s on Linux and been cut off at 180 s there, and on macOS it
# has never finished in 180 s.
set_tests_properties(test_fs_frag   PROPERTIES TIMEOUT 600)

# The ctl DEK lease table's mutation-checked model: it compiles the lease
# functions out of src/ctl/synfs.c against a shim and runs them clean and
# under each mutant, each of which must fail.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME test_dek_leases
             COMMAND ${Python3_EXECUTABLE}
                     ${CMAKE_CURRENT_SOURCE_DIR}/../tools/test-dek-leases.py)
    # Every rwlock in src/ is an stm_rwlock (writer-preferring on every libc).
    add_test(NAME check_rwlocks
             COMMAND ${Python3_EXECUTABLE}
                     ${CMAKE_CURRENT_SOURCE_DIR}/../tools/check-rwlocks.py)
    # Every path a test makes is in its own directory (stm_test_dir()).
    add_test(NAME check_test_tmp
             COMMAND ${Python3_EXECUTABLE}
                     ${CMAKE_CURRENT_SOURCE_DIR}/../tools/check-test-tmp.py)
    # The reference says how many tests a suite has.
    add_test(NAME check_test_counts
             COMMAND ${Python3_EXECUTABLE}
                     ${CMAKE_CURRENT_SOURCE_DIR}/../tools/check-test-counts.py)
else()
    message(WARNING "python3 not found: test_dek_leases, check_rwlocks, "
                    "check_test_tmp and check_test_counts are not registered")
endif()

# Every TIMEOUT above is the hang bound on a CPU with AES instructions and no
# sanitizer. Two things run these binaries several times slower, and each scales
# every timeout by one factor, read off the test itself, so a timeout added
# later is scaled too:
# - a CPU without AES instructions: every metadata node is sealed with
#   AEGIS-256, which libsodium then runs in software AES. Measured on a Pi 400
#   (Cortex-A72) at ctest -j3, the slowest test against its cap was
#   test_corvus_mount, 919 s = 5.1 x its 180 s; the factor below leaves that
#   1.5 x. STM_TEST_TIMEOUT_SCALE=auto asks libsodium on the build host; a
#   cross build cannot ask, and takes 1 unless given a number, as does a slow
#   CPU that has AES instructions;
# - ThreadSanitizer, and on macOS each test's fork and exit cost a further
#   ~180 ms (test_fs_phase8: 35 s in one process, 88 s isolated, macOS tsan).
set(STM_TEST_TIMEOUT_SCALE "auto" CACHE STRING
    "Multiply every test TIMEOUT: auto (more on a CPU without AES instructions) or a whole number")
set(STM_SOFT_AES_TIMEOUT_SCALE 8)
set(_stm_scale 1)
if(STM_TEST_TIMEOUT_SCALE STREQUAL "auto")
    if(CMAKE_CROSSCOMPILING)
        message(STATUS "test timeouts: a cross build cannot probe AES")
    else()
        unset(STM_AES_PROBE_RUN CACHE)
        unset(STM_AES_PROBE_COMPILE CACHE)
        try_run(STM_AES_PROBE_RUN STM_AES_PROBE_COMPILE
                ${CMAKE_CURRENT_BINARY_DIR}/aes_probe
                ${CMAKE_CURRENT_SOURCE_DIR}/aes_probe.c
                LINK_LIBRARIES PkgConfig::LIBSODIUM
                RUN_OUTPUT_VARIABLE _stm_hw_aes)
        if(NOT STM_AES_PROBE_COMPILE OR NOT STM_AES_PROBE_RUN EQUAL 0)
            message(FATAL_ERROR "test timeouts: the AES probe did not run; "
                    "set STM_TEST_TIMEOUT_SCALE to a number")
        endif()
        string(STRIP "${_stm_hw_aes}" _stm_hw_aes)
        if(_stm_hw_aes STREQUAL "0")
            set(_stm_scale ${STM_SOFT_AES_TIMEOUT_SCALE})
        elseif(NOT _stm_hw_aes STREQUAL "1")
            message(FATAL_ERROR "test timeouts: the AES probe printed '${_stm_hw_aes}'")
        endif()
        message(STATUS "test timeouts: hardware AES ${_stm_hw_aes}")
    endif()
elseif(STM_TEST_TIMEOUT_SCALE MATCHES "^[1-9][0-9]*$")
    set(_stm_scale ${STM_TEST_TIMEOUT_SCALE})
else()
    message(FATAL_ERROR "STM_TEST_TIMEOUT_SCALE must be auto or a whole number, "
            "not '${STM_TEST_TIMEOUT_SCALE}'")
endif()
if(STM_SANITIZE STREQUAL "tsan")
    math(EXPR _stm_scale "${_stm_scale} * 3")
endif()
message(STATUS "test timeouts: scale ${_stm_scale}")
if(NOT _stm_scale EQUAL 1)
    get_property(_stm_tests DIRECTORY PROPERTY TESTS)
    foreach(_t IN LISTS _stm_tests)
        get_test_property(${_t} TIMEOUT _to)
        if(_to)
            math(EXPR _to "${_to} * ${_stm_scale}")
            set_tests_properties(${_t} PROPERTIES TIMEOUT ${_to})
        endif()
    endforeach()
endif()
