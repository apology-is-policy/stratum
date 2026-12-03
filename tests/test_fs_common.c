/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Shared test scaffold for stm_fs test suites — implementations.
 * See tests/test_fs_common.h for the rationale.
 */
#include "test_fs_common.h"
#include "tharness.h"

#include <stratum/cdc.h>
#include <stratum/dirent.h>
#include <stratum/extent.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/keyfile.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>

#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const uint64_t POOL_UUID[2]   = { 0xAA11, 0xBB22 };
static const uint64_t DEVICE_UUID[2] = { 0xCC33, 0xDD44 };

char g_tmp_path[256];
char g_key_path[256];

/* CF-2e (#57, the 32 GB stale-fixture leak): make_tmp unlinks a
 * fixture only at the NEXT test's start, and the names are per-PID —
 * so every binary's last fixture persisted forever, and killed or
 * crashed runs leaked everything they had created. Two sweeps close
 * the class:
 *
 *   - at process exit, unlink every /tmp/stm_v2_* file carrying THIS
 *     pid ("_<pid>." infix) — the clean-exit half;
 *   - once per process (first make_tmp), unlink every /tmp/stm_v2_*
 *     file older than 6 hours — the crashed/killed-run half. The age
 *     gate makes it safe under parallel ctest (no live run holds a
 *     fixture for hours; deliberate crash-inject children run
 *     seconds).
 */
#define SWEEP_PREFIX      "stm_v2_"
#define SWEEP_STALE_SECS  (6 * 60 * 60)

static void sweep_dir(bool stale_only)
{
    char pid_infix[32];
    snprintf(pid_infix, sizeof pid_infix, "_%d.", (int)getpid());

    DIR *d = opendir("/tmp");
    if (!d) return;

    time_t now = time(NULL);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, SWEEP_PREFIX, sizeof SWEEP_PREFIX - 1) != 0)
            continue;
        char path[512];
        snprintf(path, sizeof path, "/tmp/%s", de->d_name);
        if (stale_only) {
            struct stat st;
            if (lstat(path, &st) != 0) continue;
            if (!S_ISREG(st.st_mode)) continue;
            if (now - st.st_mtime < SWEEP_STALE_SECS) continue;
        } else {
            if (!strstr(de->d_name, pid_infix)) continue;
        }
        (void)unlink(path);
    }
    closedir(d);
}

static void sweep_own_at_exit(void)  { sweep_dir(/*stale_only=*/false); }
static void sweep_once_init(void)
{
    sweep_dir(/*stale_only=*/true);
    (void)atexit(sweep_own_at_exit);
}

static pthread_once_t g_sweep_once = PTHREAD_ONCE_INIT;

void make_tmp(const char *tag)
{
    (void)pthread_once(&g_sweep_once, sweep_once_init);

    snprintf(g_tmp_path, sizeof g_tmp_path, "/tmp/stm_v2_fs_%s_%d.bin",
             tag, (int)getpid());
    unlink(g_tmp_path);
    snprintf(g_key_path, sizeof g_key_path, "/tmp/stm_v2_fs_%s_%d.key",
             tag, (int)getpid());
    unlink(g_key_path);
    STM_ASSERT_OK(stm_keyfile_generate(g_key_path));
}

stm_status raw_inode_alloc(stm_fs *fs, uint64_t ds, uint32_t mode,
                           uint32_t uid, uint32_t gid, uint64_t *out_ino)
{
    stm_status s = stm_fs_claim_raw_for_test(fs, ds, 1u, 0u, NULL);
    if (s != STM_OK) return s;
    return stm_inode_alloc(stm_sync_inode_index(stm_fs_sync(fs)), ds, mode,
                           uid, gid, out_ino);
}

void raw_claim(stm_fs *fs, uint64_t ds, uint64_t puts, uint64_t dels)
{
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, ds, puts, dels, NULL));
}

void raw_claim_stores(stm_fs *fs, uint64_t pieces, uint64_t drops,
                      uint64_t snapshots)
{
    stm_sync_store_growth g = { .data_pieces = pieces, .data_drops = drops,
                                .snapshots = snapshots };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g));
}

void raw_claim_dead_entries(stm_fs *fs, uint64_t n)
{
    stm_sync_store_growth g = { .engine_nodes = n };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g));
}

stm_status raw_truncate(stm_fs *fs, uint64_t ds, uint64_t ino, uint64_t size,
                        bool *out_changed)
{
    stm_sync *s = stm_fs_sync(fs);
    size_t n = 0;
    stm_status cs = stm_extent_count_for_ino(stm_sync_extent_index(s), ds,
                                             ino, &n);
    if (cs != STM_OK) return cs;
    stm_sync_store_growth g = { .data_pieces = 2u, .data_drops = n + 1u };
    cs = stm_fs_claim_raw_for_test(fs, ds, 2u, n, &g);
    if (cs != STM_OK) return cs;
    return stm_sync_truncate(s, ds, ino, size, out_changed);
}

void raw_claim_dir_drop(stm_fs *fs, uint64_t ds, uint64_t dir)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_records_for_dir(
        stm_sync_dirent_index(stm_fs_sync(fs)), ds, dir, &n));
    raw_claim(fs, ds, 0, n);
}

stm_fs_format_opts default_format_opts(void)
{
    return (stm_fs_format_opts){
        .device_size_bytes    = TEST_DEVICE_BYTES,
        .bootstrap_size_bytes = TEST_BOOTSTRAP_BYTES,
        .pool_uuid            = { POOL_UUID[0], POOL_UUID[1] },
        .device_uuid          = { DEVICE_UUID[0], DEVICE_UUID[1] },
        .keyfile_path         = g_key_path,
    };
}

stm_fs_mount_opts rw_mount_opts(void)
{
    return (stm_fs_mount_opts){
        .read_only    = false,
        .keyfile_path = g_key_path,
    };
}

stm_fs *reuse_fs(const char *name, uint64_t *out_dir)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return NULL;
    STM_ASSERT_OK(raw_inode_alloc(fs, 1, (uint32_t)S_IFDIR | 0755u, 0, 0,
                                  out_dir));
    return fs;
}

void reuse_fs_done(stm_fs *fs)
{
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

stm_status mtc4b_install_test_params(stm_fs *fs) {
    stm_sync *s = stm_fs_sync_for_test(fs);
    if (!s) return STM_EINVAL;
    stm_cdc_params p;
    stm_status mp = stm_cdc_make_params(8u * 1024u, &p);
    if (mp != STM_OK) return mp;
    return stm_sync_set_cdc_params_for_test(s, &p);
}
