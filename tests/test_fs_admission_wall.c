/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of metadata admission (31.2.3) that fill a small metadata area
 * to the wall with directories of files, each holding one extent: the
 * area can still be cut down, deletes under a snapshot keep the deletes'
 * reserve, and buffered appends at the wall still commit. Split from
 * test_fs_admission so each binary stays inside its budget under the
 * sanitizers.
 */
#include "tharness.h"
#include "test_fs_common.h"
#include <sys/stat.h>

#include <stratum/alloc.h>
#include <stratum/alloc_testing.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/btree_engine_testing.h>
#include <stratum/cas.h>
#include <stratum/cdc.h>
#include <stratum/dataset.h>
#include <stratum/dataset_testing.h>
#include <stratum/dirent.h>
#include <stratum/dirent_testing.h>
#include <stratum/ebr.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/keyfile.h>
#include <stratum/repair_log.h>
#include <stratum/scrub.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>
#include <stratum/stratumd.h>     /* TLY-A1 R137 P2-1: parse_pool_serial_hex */
#include <stratum/sync.h>
#include <stratum/sync_testing.h>
#include <stratum/types.h>
#include <stratum/xattr.h>

#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* The fill tests' files: BN_PER_DIR to a directory "s<k>" under `root`,
 * each holding one extent, so that deleting a directory's files and then
 * the directory removes inode, dirent and extent records from the tree. */
#define BN_PER_DIR   16u
#define BN_FILE_LEN  4096u
/* Room for the files' blocks, so that the area is what fills up. */
#define BN_DEVICE_BYTES (UINT64_C(128) * 1024u * 1024u)

static stm_status bn_fill_dir(stm_fs *fs, uint64_t ds, uint64_t root,
                              unsigned k, unsigned *io_files)
{
    static uint8_t data[BN_FILE_LEN];
    memset(data, 0x5A, sizeof data);
    char nm[24];
    int l = snprintf(nm, sizeof nm, "s%u", k);
    uint64_t dir = 0;
    stm_status s = stm_fs_mkdir(fs, ds, root, (const uint8_t *)nm, (uint8_t)l,
                                0755u, 0, 0, &dir);
    for (unsigned j = 0; s == STM_OK && j < BN_PER_DIR; j++) {
        l = snprintf(nm, sizeof nm, "f%u", j);
        uint64_t ino = 0;
        s = stm_fs_create_file(fs, ds, dir, (const uint8_t *)nm, (uint8_t)l,
                               0100644u, 0, 0, &ino);
        if (s == STM_OK) s = stm_fs_write(fs, ds, ino, 0, data, sizeof data);
        if (s == STM_OK) (*io_files)++;
    }
    return s;
}

/* Fill from directory `first`, committing every directory, to the first
 * refusal or until `limit` files are made; returns the directories begun
 * (the last one may be short) and the refusal, or STM_OK at the limit. */
static stm_status bn_fill(stm_fs *fs, uint64_t ds, uint64_t root,
                          unsigned first, unsigned limit, unsigned *out_dirs,
                          unsigned *io_files)
{
    stm_status s = STM_OK;
    unsigned k = first;
    for (; k < 100000u && *io_files < limit; k++) {
        s = bn_fill_dir(fs, ds, root, k, io_files);
        stm_status cs = stm_fs_commit(fs);
        if (cs != STM_OK) return cs;
        if (s != STM_OK) { k++; break; }
    }
    if (s == STM_ENOSPC) assert_metadata_full(fs);
    *out_dirs = k - first;
    return s;
}

/* Unlink file j of directory "s<k>". */
static stm_status bn_unlink_one(stm_fs *fs, uint64_t ds, uint64_t root,
                                unsigned k, unsigned j)
{
    char nm[24];
    int l = snprintf(nm, sizeof nm, "s%u", k);
    uint64_t dir = 0;
    stm_status s = stm_fs_lookup(fs, ds, root, (const uint8_t *)nm,
                                 (uint8_t)l, &dir);
    if (s != STM_OK) return s;
    l = snprintf(nm, sizeof nm, "f%u", j);
    return stm_fs_unlink(fs, ds, dir, (const uint8_t *)nm, (uint8_t)l);
}

/* Delete directory "s<k>": its files, then itself. A file or the
 * directory a refused fill never made is skipped. */
static stm_status bn_drop_dir(stm_fs *fs, uint64_t ds, uint64_t root,
                              unsigned k)
{
    char nm[24];
    int l = snprintf(nm, sizeof nm, "s%u", k);
    uint64_t dir = 0;
    stm_status s = stm_fs_lookup(fs, ds, root, (const uint8_t *)nm,
                                 (uint8_t)l, &dir);
    if (s == STM_ENOENT) return STM_OK;
    for (unsigned j = 0; s == STM_OK && j < BN_PER_DIR; j++) {
        l = snprintf(nm, sizeof nm, "f%u", j);
        s = stm_fs_unlink(fs, ds, dir, (const uint8_t *)nm, (uint8_t)l);
        if (s == STM_ENOENT) s = STM_OK;
    }
    if (s != STM_OK) return s;
    l = snprintf(nm, sizeof nm, "s%u", k);
    return stm_fs_rmdir(fs, ds, root, (const uint8_t *)nm, (uint8_t)l);
}

/* OPEN-BUGS (bn): every op is admitted against a sound bound on what the
 * next commit writes to the metadata area, and a growing op only while
 * the deletes' reserve stays free. So filling the area ends at an op that
 * answers STM_ENOSPC, every commit lands, and deletes then commit, batch
 * after batch, before and after a remount -- and once they have removed
 * records, the tree's commits merge the nodes they emptied, and the space
 * takes creates again: the pool can be cut down and fills again. (Before
 * admission, the fill ended at a commit that refused, and without the
 * reserve no delete could commit after it.) A 4 MiB area (248 nodes). */
STM_TEST(fs_a_full_metadata_area_can_still_be_cut_down) {
    make_tmp("bn_full");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = BN_DEVICE_BYTES;
    fopts.bootstrap_size_bytes = UINT64_C(4) * 1024u * 1024u;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t ds = 0, root = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bn", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_commit(fs));

    unsigned dirs = 0, files = 0;
    STM_ASSERT_ERR(bn_fill(fs, ds, root, 0, UINT32_MAX, &dirs, &files),
                   STM_ENOSPC);
    STM_ASSERT_TRUE(files >= 400u);

    /* Every directory and its files, one directory per commit, half before
     * a remount and half after. */
    unsigned next = 0;
    for (unsigned leg = 1; leg <= 2u; leg++) {
        for (; next < dirs * leg / 2u; next++) {
            STM_ASSERT_OK(bn_drop_dir(fs, ds, root, next));
            STM_ASSERT_OK(stm_fs_commit(fs));
        }
        STM_ASSERT_OK(stm_fs_unmount(fs));
        fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        if (!fs) return;
    }
    /* The space the deletes gave back takes creates again: at least half
     * as many files. */
    unsigned again = 0, more = 0;
    STM_ASSERT_OK(bn_fill(fs, ds, root, dirs, files / 2u, &more, &again));
    STM_ASSERT_TRUE(again >= files / 2u);
    stm_fs_stats st;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_FALSE(st.wedged);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Unlink bn_fill's files, one of each directory from `first` on in turn, a
 * commit after each, until one is refused, and stand at that one, file *j of
 * directory *k; answers how many went. In turn, for the leaves are then all
 * rewritten and none is emptied: under a snapshot each takes a node more. A
 * round over all the directories copies the tree, and the next one is under a
 * snapshot of its own, its id in `snaps`, so the area does fill up. */
static unsigned bn_unlink_to_the_wall(stm_fs *fs, uint64_t ds, uint64_t root,
                                      unsigned first, unsigned dirs, unsigned *k,
                                      unsigned *j, uint64_t snaps[BN_PER_DIR],
                                      unsigned *n_snaps)
{
    stm_status s = STM_OK;
    unsigned went = 0;
    for (; *j < BN_PER_DIR; (*j)++, *k = first) {
        if (*k == first && *n_snaps == *j) {
            char nm[8];
            const int l = snprintf(nm, sizeof nm, "s%u", *j);
            s = stm_fs_create_snapshot(fs, ds, nm, (size_t)l, &snaps[*j]);
            if (s != STM_OK) break;
            (*n_snaps)++;
            STM_ASSERT_OK(stm_fs_commit(fs));   /* its record joins this one */
        }
        for (; *k < dirs; (*k)++) {
            s = bn_unlink_one(fs, ds, root, *k, *j);
            if (s == STM_ENOENT) continue;
            if (s != STM_OK) break;
            went++;
            STM_ASSERT_OK(stm_fs_commit(fs));
        }
        if (s != STM_OK && s != STM_ENOENT) break;
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    return went;
}

/* OPEN-BUGS (bn) review round 1 F2: a delete in a snapshotted dataset frees
 * none of the nodes it rewrites (the snapshot holds them), so it grows the
 * metadata and is admitted only while the deletes' reserve stays free.
 * Unlinks under a snapshot on a full area are refused at the op, every
 * commit lands, and the reserve is still there: a delete in a dataset no
 * snapshot shares is admitted and commits, before and after a remount.
 * Deleting the snapshot then lets the snapshotted dataset's deletes run.
 * (Before admission, those deletes spent the reserve: a remount found 27
 * nodes free, then 16, and no delete could commit.) */
STM_TEST(fs_deletes_under_a_snapshot_keep_the_reserve) {
    make_tmp("bn_snapdel");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = BN_DEVICE_BYTES;
    fopts.bootstrap_size_bytes = UINT64_C(4) * 1024u * 1024u;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t ds = 0, root = 0, ds2 = 0, root2 = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bn", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bn2", &ds2));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds2, 0755u, 0, 0, &root2));
    char nm[24];
    for (unsigned k = 0; k < 4u; k++) {
        int l = snprintf(nm, sizeof nm, "u%u", k);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, ds2, root2, (const uint8_t *)nm,
                                         (uint8_t)l, 0100644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    unsigned dirs = 0, files = 0;
    STM_ASSERT_ERR(bn_fill(fs, ds, root, 0, UINT32_MAX, &dirs, &files),
                   STM_ENOSPC);

    /* Directories go, one per commit, until a create is admitted again:
     * the snapshot then starts a little above the wall. */
    unsigned next = 0;
    stm_status cr = STM_ENOSPC;
    while (cr == STM_ENOSPC && next < dirs) {
        STM_ASSERT_OK(bn_drop_dir(fs, ds, root, next++));
        STM_ASSERT_OK(stm_fs_commit(fs));
        uint64_t ino = 0;
        cr = stm_fs_create_file(fs, ds, root, (const uint8_t *)"probe", 5,
                                0100644u, 0, 0, &ino);
    }
    STM_ASSERT_OK(cr);
    /* And more, for each unlink under the snapshot takes some nodes for good:
     * the snapshot keeps what it rewrites. The files' numbers are stored low byte
     * first, so a directory's files lie all over the tree, and its leaves empty
     * together: nearly half the files go before many nodes come back. */
    for (uint64_t reserve = 0, avail = 0; avail < reserve + 64u && next < dirs;) {
        STM_ASSERT_OK(bn_drop_dir(fs, ds, root, next++));
        STM_ASSERT_OK(stm_fs_commit(fs));
        stm_fs_deletes_reserve_for_test(fs, &reserve, &avail);
    }
    STM_ASSERT_OK(stm_fs_commit(fs));

    /* One unlink per commit under the snapshot until one is refused, before
     * each delete beside it: the area stands at the wall each time. */
    unsigned k = next, j = 0, n_snaps = 0;
    uint64_t snaps[BN_PER_DIR];
    const unsigned under = bn_unlink_to_the_wall(fs, ds, root, next, dirs, &k,
                                                 &j, snaps, &n_snaps);
    fprintf(stderr, "    %u unlinks under %u snapshots", under, n_snaps);
    STM_ASSERT_TRUE(under >= 1u);
    for (unsigned u = 0; u < 2u; u++) {
        int l = snprintf(nm, sizeof nm, "u%u", u);
        STM_ASSERT_OK(stm_fs_unlink(fs, ds2, root2, (const uint8_t *)nm,
                                    (uint8_t)l));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_unmount(fs));
        fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        if (!fs) return;
        /* What a mount leaves less to price lets in a few more at most. */
        const unsigned more = bn_unlink_to_the_wall(fs, ds, root, next, dirs,
                                                    &k, &j, snaps, &n_snaps);
        fprintf(stderr, ", %u more%s", more, u == 1u ? "\n" : "");
        STM_ASSERT_TRUE(more <= 4u);
    }

    size_t freed = 0;
    STM_ASSERT_TRUE(n_snaps >= 1u);
    for (unsigned i = 0; i < n_snaps; i++) {
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snaps[i], &freed));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    for (; next < dirs; next++) {
        STM_ASSERT_OK(bn_drop_dir(fs, ds, root, next));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    stm_fs_stats st;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_FALSE(st.wedged);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Buffered appends at the wall. The data allocator is fragmented (an odd
 * file of each later directory unlinked, a hole each) so a coalesced run
 * may land in many pieces, the metadata area is filled and then given a
 * directory's room back, and one file is appended to until the wall. The
 * commit that drains the appends must land, and so must a delete after
 * it. Adjacent appends coalesce into one run per recordsize, whose drain
 * needs more pieces than any one append did; appends a block apart never
 * coalesce, the control one variable away. */
static void bn_appends_at_the_wall(const char *tag, uint64_t stride)
{
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = BN_DEVICE_BYTES;
    fopts.bootstrap_size_bytes = UINT64_C(4) * 1024u * 1024u;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t ds = 0, root = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bn", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_commit(fs));

    unsigned dirs = 0, files = 0, holes = 0;
    STM_ASSERT_ERR(bn_fill(fs, ds, root, 0, UINT32_MAX, &dirs, &files),
                   STM_ENOSPC);
    for (unsigned k = dirs / 2u; k + 1u < dirs; k++) {
        for (unsigned j = 1; j < BN_PER_DIR; j += 2u) {
            stm_status us = bn_unlink_one(fs, ds, root, k, j);
            if (us == STM_ENOENT) continue;
            STM_ASSERT_OK(us);
            holes++;
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_TRUE(holes >= 64u);
    unsigned next = 0;
    uint64_t f = 0;
    stm_status cr = STM_ENOSPC;
    while (cr == STM_ENOSPC && next < dirs / 2u) {
        STM_ASSERT_OK(bn_drop_dir(fs, ds, root, next++));
        STM_ASSERT_OK(stm_fs_commit(fs));
        cr = stm_fs_create_file(fs, ds, root, (const uint8_t *)"app", 3,
                                0100644u, 0, 0, &f);
    }
    STM_ASSERT_OK(cr);
    STM_ASSERT_OK(stm_fs_commit(fs));

    static uint8_t blk[4096];
    memset(blk, 0xA5, sizeof blk);
    stm_status ws = STM_ENOSPC;
    unsigned n = 1;         /* the first asks for more than the create did */
    while ((ws = stm_fs_write(fs, ds, f, 0, blk, sizeof blk)) == STM_ENOSPC &&
           next < dirs / 2u) {
        STM_ASSERT_OK(bn_drop_dir(fs, ds, root, next++));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(ws);
    for (; n < 1500u; n++) {
        ws = stm_fs_write(fs, ds, f, (uint64_t)n * stride * 4096u, blk,
                          sizeof blk);
        if (ws != STM_OK) break;
    }
    STM_ASSERT_ERR(ws, STM_ENOSPC);
    stm_status c1 = stm_fs_commit(fs);
    stm_status c2 = bn_drop_dir(fs, ds, root, next);
    stm_status c3 = stm_fs_commit(fs);
    fprintf(stderr, "    stride %llu: %u files, %u holes, %u dirs dropped, "
            "%u appends (last %d); commit %d, delete %d, its commit %d\n",
            (unsigned long long)stride, files, holes, next, n, (int)ws,
            (int)c1, (int)c2, (int)c3);
    STM_ASSERT_OK(c1);
    STM_ASSERT_OK(c2);
    STM_ASSERT_OK(c3);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_adjacent_buffered_appends_at_the_wall_still_commit) {
    bn_appends_at_the_wall("bn_app_adj", 1u);
}

STM_TEST(fs_spaced_buffered_appends_at_the_wall_still_commit) {
    bn_appends_at_the_wall("bn_app_gap", 2u);
}

STM_TEST_MAIN("fs_admission_wall")
