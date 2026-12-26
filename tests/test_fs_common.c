/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Shared test scaffold for stm_fs test suites — implementations.
 * See tests/test_fs_common.h for the rationale.
 */
#include "test_fs_common.h"
#include "tharness.h"

#include <stratum/block_inject.h>
#include <stratum/btree_engine.h>
#include <stratum/cdc.h>
#include <stratum/dirent.h>
#include <stratum/extent.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/keyfile.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const uint64_t POOL_UUID[2]   = { 0xAA11, 0xBB22 };
static const uint64_t DEVICE_UUID[2] = { 0xCC33, 0xDD44 };

char g_tmp_path[256];
char g_key_path[256];

/* CF-2e (#57, the 32 GB stale-fixture leak): the fixture lives in the
 * test's own directory, which the runner removes when the test ends,
 * however it ends. */
void make_tmp(const char *tag)
{
    snprintf(g_tmp_path, sizeof g_tmp_path, "%s/stm_v2_fs_%s_%d.bin", stm_test_dir(),
             tag, (int)getpid());
    unlink(g_tmp_path);
    snprintf(g_key_path, sizeof g_key_path, "%s/stm_v2_fs_%s_%d.key", stm_test_dir(),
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
    /* A piece may be a chunk's; a drop comes of a change in one dataset. */
    stm_sync_store_growth g = { .data_pieces = pieces, .chunks = pieces,
                                .data_drops = drops, .trees = drops != 0u,
                                .snapshots = snapshots };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g));
}

void raw_claim_keys(stm_fs *fs, uint64_t n)
{
    /* The one it takes the place of retires, and a sweep takes that out. */
    stm_sync_store_growth g = { .keys = n, .key_edits = 2u * n };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g));
}

void raw_claim_snapshot_delete(stm_fs *fs)
{
    stm_sync_store_growth g = { .snapshots = 1u, .snapshot_edits = 2u };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g));
}

typedef struct { uint64_t *at; size_t cap, n; } nodes_read;

static void saw_node(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    nodes_read *r = ctx;
    if (!is_write && len >= STM_BTREE_ENGINE_NODE_SIZE && r->n < r->cap)
        r->at[r->n++] = offset;
}

size_t lists_nodes_at(stm_fs *fs, uint64_t snap, uint64_t *at, size_t cap)
{
    nodes_read r = { .at = at, .cap = cap };
    const stm_bdev_io_observer o = { .fn = saw_node, .ctx = &r };
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    size_t n = 0;
    stm_bdev_set_io_observer_for_test(d, &o);
    STM_ASSERT_OK(stm_snapshot_dead_list_count(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), snap, &n));
    stm_bdev_set_io_observer_for_test(d, NULL);
    return r.n;
}

void flip_byte(uint64_t at)
{
    uint8_t c = 0;
    int fd = open(g_tmp_path, O_RDWR);
    STM_ASSERT_TRUE(fd >= 0 && pread(fd, &c, 1, (off_t)at) == 1);
    c ^= 0x40u;
    STM_ASSERT_TRUE(pwrite(fd, &c, 1, (off_t)at) == 1 && close(fd) == 0);
}

void assert_metadata_full(stm_fs *fs)
{
    stm_fs_stats st = {0};
    uint64_t reserve = 0, avail = 0;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    stm_fs_deletes_reserve_for_test(fs, &reserve, &avail);
    stm_test_info("full: %llu nodes available, %llu of them the reserve; %llu "
                  "data blocks", (unsigned long long)avail,
                  (unsigned long long)reserve,
                  (unsigned long long)st.data_avail_blocks);
    STM_ASSERT_TRUE(st.data_avail_blocks >= 256u);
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
