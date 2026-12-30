/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of metadata admission (31.2.3): datasets and trees no op
 * writes cost no room, each op that grows the metadata floors its commit,
 * a snapshot rollback keeps the deletes' reserve for the tree it restores,
 * dataset creates stop at the key schema, and buffered writes claim what
 * their drain rewrites. Pools are filled to the wall with 64 KiB xattrs,
 * which reach it in tens of ops rather than thousands of creates. Split
 * from test_fs_write_path so each binary stays inside its budget under
 * the sanitizers.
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

/* A directory inode allocated below the fs, as a fixture writes it. */
static stm_status raw_dir_alloc(stm_fs *fs, stm_inode_index *iidx,
                                uint64_t *out)
{
    stm_status s = stm_fs_claim_raw_for_test(fs, 1, 1u, 0u, NULL);
    return s != STM_OK ? s
                       : stm_inode_alloc(iidx, 1, (uint32_t)S_IFDIR | 0755u,
                                         0, 0, out);
}

/* Write `len` bytes of `byte` at `off` in dataset 1's file and commit. */
static bool fs_put_commit(stm_fs *fs, uint64_t ino, uint64_t off, uint64_t len,
                          uint8_t byte)
{
    uint8_t *b = malloc((size_t)len);
    STM_ASSERT(b != NULL);
    if (!b) return false;
    memset(b, byte, (size_t)len);
    stm_status ws = stm_fs_write(fs, 1, ino, off, b, (size_t)len);
    STM_ASSERT_OK(ws);
    free(b);
    stm_status cs = stm_fs_commit(fs);
    STM_ASSERT_OK(cs);
    return ws == STM_OK && cs == STM_OK;
}

/* The byte at `off` in dataset 1's file. */
static uint8_t fs_byte_at(stm_fs *fs, uint64_t ino, uint64_t off)
{
    uint8_t b[16] = {0};
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1, ino, off, b, sizeof b, &n));
    STM_ASSERT_TRUE(n > 0u);
    return b[0];
}


/* The dataset's tree root, 0 while it has none. */
static uint64_t ds_tree_root(stm_fs *fs, uint64_t ds)
{
    stm_dataset_entry de;
    memset(&de, 0, sizeof de);
    STM_ASSERT_OK(stm_dataset_lookup(stm_sync_dataset_index(stm_fs_sync(fs)),
                                     ds, &de));
    return de.di_tree_root;
}

/* A dataset nothing has written holds no tree node, though every
 * commit's admission opens its engine to read its debt, and so does a
 * remount; a sibling given its root inode holds one. */
STM_TEST(fs_a_dataset_nothing_wrote_commits_no_tree_node) {
    make_tmp("empty_ds");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    enum { N = 20 };
    uint64_t ds[N], rooted = 0, r = 0;
    char nm[16];
    for (unsigned i = 0; i < N; i++) {
        snprintf(nm, sizeof nm, "e%u", i);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, nm, &ds[i]));
    }
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "rooted", &rooted));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, rooted, 0755u, 0, 0, &r));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(ds_tree_root(fs, rooted) != 0u);
    for (unsigned i = 0; i < N; i++)
        STM_ASSERT_EQ(ds_tree_root(fs, ds[i]), 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(ds_tree_root(fs, rooted) != 0u);
    for (unsigned i = 0; i < N; i++)
        STM_ASSERT_EQ(ds_tree_root(fs, ds[i]), 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static stm_fs *bclaim_pool(const char *name, uint64_t *out_x);

/* Messages an older pool's commit left at rest in dataset `ds`'s tree. */
static uint64_t ds_msgs_at_rest(stm_fs *fs, uint64_t ds)
{
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(
        stm_sync_dataset_index(stm_fs_sync(fs)), ds, &eng));
    stm_btree_engine_debt d;
    memset(&d, 0, sizeof d);
    if (eng) STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    return d.msgs;
}

/* A dataset's tree holds messages an older pool left at rest, and no op
 * writes it: its commit drains none of them, so it writes none of its
 * tree. With `unread`, the epoch's read of its debt fails, so admission
 * counts nothing for it; fs_admit_check aborts a commit that writes past
 * that. */
static void unwritten_tree_case(const char *name, bool unread)
{
    uint64_t x = 0;
    stm_fs *fs = bclaim_pool(name, &x);
    if (!fs) return;
    uint64_t ds = 0, root = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "other", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    char nm[16];
    for (unsigned i = 0; i < 800u; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_partial_flush_for_test(true);
    for (unsigned i = 0; i < 3u; i++) {
        int nl = snprintf(nm, sizeof nm, "g%u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    if (unread) stm_fs_fail_debt_reads_for_test(fs, ds, STM_EIO);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_partial_flush_for_test(false);
    stm_fs_fail_debt_reads_for_test(fs, 0, STM_OK);
    uint64_t m = ds_msgs_at_rest(fs, ds);
    uint64_t r0 = ds_tree_root(fs, ds);
    STM_ASSERT(m > 0u);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 0, "w", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    fprintf(stderr, "    %s: %llu messages at rest, %llu after the commit\n",
            unread ? "debt unread" : "debt read", (unsigned long long)m,
            (unsigned long long)ds_msgs_at_rest(fs, ds));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, ds), m);
    STM_ASSERT_EQ(ds_tree_root(fs, ds), r0);
    /* A write to it drains them. */
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"h", 1,
                                     0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, ds), 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_dataset_whose_debt_does_not_read_commits_none_of_its_tree) {
    unwritten_tree_case("unread_debt", true);
}

STM_TEST(fs_a_dataset_nobody_writes_keeps_older_messages_at_rest) {
    unwritten_tree_case("unwritten_tree", false);
}

/* Datasets nothing writes cost admission no node: beside forty of them a
 * pool fills to the wall with as many creates as beside none. */
/* What fill_to_the_wall placed before each refusal. */
typedef struct {
    unsigned xattrs, creates;
} wall_fill;

/* Fill dataset w to the wall: 64 KiB xattrs of a file named `prefix`
 * (each spills into bootstrap nodes) until admission refuses one, then
 * creates until it refuses one of those. */
static wall_fill fill_to_the_wall(stm_fs *fs, uint64_t w, uint64_t wroot,
                                  char prefix)
{
    wall_fill f = { 0, 0 };
    static uint8_t big[STM_XATTR_VALUE_MAX];
    char nm[24];
    uint64_t holder = 0;
    nm[0] = prefix;
    STM_ASSERT_OK(stm_fs_create_file(fs, w, wroot, (const uint8_t *)nm, 1,
                                     0644u, 0, 0, &holder));
    stm_status cs = STM_OK;
    unsigned k = 0;
    for (; k < 100000u && cs == STM_OK; k++) {
        int xl = snprintf(nm, sizeof nm, "user.%u", k);
        memset(big, (int)(k & 0xffu), sizeof big);
        bool rep = false;
        cs = stm_fs_setxattr(fs, w, holder, (const uint8_t *)nm, (uint8_t)xl,
                             big, sizeof big, 0, &rep);
        if (cs == STM_OK) f.xattrs++;
    }
    STM_ASSERT_ERR(cs, STM_ENOSPC);
    STM_ASSERT(k > 1u);
    for (unsigned n = 0; n < 100000u; n++) {
        int nl = snprintf(nm, sizeof nm, "%c%u", prefix, n);
        uint64_t ino = 0;
        cs = stm_fs_create_file(fs, w, wroot, (const uint8_t *)nm,
                                (uint8_t)nl, 0644u, 0, 0, &ino);
        if (cs != STM_OK) break;
        f.creates++;
    }
    STM_ASSERT_ERR(cs, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(fs));
    return f;
}

/* Fill a default pool's dataset w to the wall beside `k` empty datasets. */
static wall_fill fill_beside(unsigned k)
{
    char tag[32];
    snprintf(tag, sizeof tag, "empty_beside_%u", k);
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    wall_fill f = { 0, 0 };
    if (!fs) return f;
    uint64_t ds = 0, root = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "w", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    char nm[16];
    for (unsigned i = 0; i < k; i++) {
        uint64_t e = 0;
        snprintf(nm, sizeof nm, "e%u", i);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, nm, &e));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    f = fill_to_the_wall(fs, ds, root, 'f');
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
    return f;
}

/* An empty dataset takes its record and its key, two leaves full of them for the
 * 40 here, and no node of a tree. The fill ends within about one xattr of the
 * wall, some 5 nodes, so a node each would show eight times over. */
STM_TEST(fs_datasets_nothing_writes_cost_admission_no_node) {
    wall_fill a = fill_beside(0);
    wall_fill b = fill_beside(40);
    fprintf(stderr, "    to the wall beside 0 empty datasets %u xattrs then "
            "%u creates, beside 40 %u then %u\n", a.xattrs, a.creates,
            b.xattrs, b.creates);
    STM_ASSERT_TRUE(b.xattrs <= a.xattrs && b.xattrs + 2u >= a.xattrs);
}

/* Two datasets of one shape whose trees hold messages an older pool left
 * at rest. With `drain_one`, one of them is then written once (its
 * messages drained); otherwise a file of an empty dataset e is written
 * instead, so w is the same in both. Neither is written while w fills, so
 * each commits idle in every epoch. Returns w's fill to the wall. */
static wall_fill fill_beside_trees_at_rest(bool drain_one)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(drain_one ? "rest_one" : "rest_two");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 128u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    wall_fill f = { 0, 0 };
    if (!fs) return f;
    uint64_t w = 0, wroot = 0, d[2] = { 0, 0 }, droot[2] = { 0, 0 };
    uint64_t e = 0, eroot = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "w", &w));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, w, 0755u, 0, 0, &wroot));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "e", &e));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, e, 0755u, 0, 0, &eroot));
    char nm[16];
    for (unsigned k = 0; k < 2u; k++) {
        snprintf(nm, sizeof nm, "d%u", k);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, nm, &d[k]));
        STM_ASSERT_OK(stm_fs_init_dataset_root(fs, d[k], 0755u, 0, 0,
                                               &droot[k]));
        for (unsigned i = 0; i < 800u; i++) {
            int nl = snprintf(nm, sizeof nm, "f%u", i);
            uint64_t ino = 0;
            STM_ASSERT_OK(stm_fs_create_file(fs, d[k], droot[k],
                                             (const uint8_t *)nm, (uint8_t)nl,
                                             0644u, 0, 0, &ino));
        }
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_partial_flush_for_test(true);
    for (unsigned k = 0; k < 2u; k++) {
        for (unsigned i = 0; i < 3u; i++) {
            int nl = snprintf(nm, sizeof nm, "g%u", i);
            uint64_t ino = 0;
            STM_ASSERT_OK(stm_fs_create_file(fs, d[k], droot[k],
                                             (const uint8_t *)nm, (uint8_t)nl,
                                             0644u, 0, 0, &ino));
        }
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT(ds_msgs_at_rest(fs, d[0]) > 0u);
    STM_ASSERT(ds_msgs_at_rest(fs, d[1]) > 0u);
    uint64_t ino = 0;
    if (drain_one)
        STM_ASSERT_OK(stm_fs_create_file(fs, d[1], droot[1],
                                         (const uint8_t *)"h", 1, 0644u, 0, 0,
                                         &ino));
    else
        STM_ASSERT_OK(stm_fs_create_file(fs, e, eroot, (const uint8_t *)"h",
                                         1, 0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d[1]) == 0u, drain_one);
    STM_ASSERT(ds_msgs_at_rest(fs, d[0]) > 0u);
    f = fill_to_the_wall(fs, w, wroot, 'c');
    /* Neither tree was written while w filled. */
    STM_ASSERT(ds_msgs_at_rest(fs, d[0]) > 0u);
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d[1]) == 0u, drain_one);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
    return f;
}

/* A tree no op writes commits idle, so its messages at rest cost the
 * epoch's bound nothing: the second tree at rest takes no room from w
 * (the deletes' reserve is the same in both, the other tree's kept
 * drain), so w fills at least as far beside it. */
STM_TEST(fs_a_tree_nobody_writes_costs_admission_no_drain) {
    wall_fill a = fill_beside_trees_at_rest(true);
    wall_fill b = fill_beside_trees_at_rest(false);
    fprintf(stderr, "    to the wall: one tree at rest %u xattrs then %u "
            "creates, two at rest %u then %u\n", a.xattrs, a.creates,
            b.xattrs, b.creates);
    STM_ASSERT_TRUE(b.xattrs > a.xattrs ||
                    (b.xattrs == a.xattrs && b.creates >= a.creates));
}

/* Dataset x's tree holds messages an older pool left at rest, so a delete
 * in it pays their drain: the largest delete of the pool, the one the
 * reserve holds. An epoch whose read of x's debt fails admits nothing in
 * x, so x commits idle and keeps that tree: the reserve still holds its
 * delete. */
STM_TEST(fs_a_dataset_whose_debt_does_not_read_keeps_its_delete_in_the_reserve) {
    uint64_t x = 0;
    stm_fs *fs = bclaim_pool("res_unread", &x);
    if (!fs) return;
    uint64_t ds = 0, root = 0, ino = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "x", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    char nm[16];
    for (unsigned i = 0; i < 800u; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t r_drained = stm_fs_deletes_reserve_nodes_for_test(fs);
    stm_btree_engine_set_partial_flush_for_test(true);
    for (unsigned i = 0; i < 3u; i++) {
        int nl = snprintf(nm, sizeof nm, "g%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT(ds_msgs_at_rest(fs, ds) > 0u);
    uint64_t r_read = stm_fs_deletes_reserve_nodes_for_test(fs);
    stm_fs_fail_debt_reads_for_test(fs, ds, STM_EIO);
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t r_unread = stm_fs_deletes_reserve_nodes_for_test(fs);
    /* A reservation placed inside a free run splits it: the epoch
     * recounts every entry. */
    uint64_t p0 = 0, p1 = 0;
    STM_ASSERT_OK(stm_fs_reserve(fs, 1u, 0, &p0));
    STM_ASSERT_OK(stm_fs_reserve(fs, 1u, p0 + 64u, &p1));
    uint64_t r_split = stm_fs_deletes_reserve_nodes_for_test(fs);
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t r_unread2 = stm_fs_deletes_reserve_nodes_for_test(fs);
    stm_fs_fail_debt_reads_for_test(fs, 0, STM_OK);
    fprintf(stderr, "    reserve nodes: x drained %llu, at rest %llu, debt "
            "unread %llu, after a split %llu, next epoch %llu\n",
            (unsigned long long)r_drained, (unsigned long long)r_read,
            (unsigned long long)r_unread, (unsigned long long)r_split,
            (unsigned long long)r_unread2);
    /* x's messages at rest make its delete the pool's largest. */
    STM_ASSERT(r_read > r_drained);
    STM_ASSERT_EQ(r_unread, r_read);
    STM_ASSERT_EQ(r_split, r_read);
    STM_ASSERT_EQ(r_unread2, r_read);
    STM_ASSERT(ds_msgs_at_rest(fs, ds) > 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Whether the pool holds the whole deletes' reserve the epoch would keep:
 * a minimal delete in any dataset is admissible. */
static bool pool_holds_deletes_reserve(stm_fs *fs, const char *when)
{
    uint64_t rn = 0, an = 0;
    stm_fs_deletes_reserve_for_test(fs, &rn, &an);
    fprintf(stderr, "    %s: reserve %llu nodes, available %llu\n", when,
            (unsigned long long)rn, (unsigned long long)an);
    return rn <= an;
}


/* Dataset d's snapshot holds messages an older pool left at rest, which
 * d's live tree has since drained, and w fills the pool to the wall. A
 * rollback of d makes the snapshot's tree live again, and a delete in it
 * pays their drain: the rollback is admitted only while the pool then
 * still holds that delete. */
STM_TEST(fs_a_rollback_keeps_the_deletes_reserve_for_the_tree_it_restores) {
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("rb_reserve");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 128u * MIB;
    fopts.bootstrap_size_bytes = 12u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, ino = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "d", &d));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, d, 0755u, 0, 0, &droot));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "w", &w));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, w, 0755u, 0, 0, &wroot));
    /* Enough files for a tree of three levels, whose lower internal
     * nodes can hold messages at rest too. */
    char nm[16];
    for (unsigned i = 0; i < 5000u; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_partial_flush_for_test(true);
    for (unsigned i = 0; i < 200u; i++) {
        int nl = snprintf(nm, sizeof nm, "g%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
        if (i % 20u == 19u) STM_ASSERT_OK(stm_fs_commit(fs));
    }
    stm_btree_engine_set_partial_flush_for_test(false);
    /* An older pool's tree is met by a fresh mount, whose first commit
     * to it drains every buffer. */
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t m = ds_msgs_at_rest(fs, d);
    STM_ASSERT(m > 0u);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, d, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)"h", 1,
                                     0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), 0u);
    uint64_t live = stm_fs_dataset_delete_nodes_for_test(fs, d);
    fill_to_the_wall(fs, w, wroot, 'a');
    fprintf(stderr, "    %llu messages at rest in the snapshot; a delete in "
            "d's live tree %llu nodes\n", (unsigned long long)m,
            (unsigned long long)live);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "at the wall"));

    stm_status rs = stm_fs_rollback_snapshot(fs, d, snap, false);
    fprintf(stderr, "    rollback at the wall: %d\n", (int)rs);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after it"));
    STM_ASSERT_ERR(rs, STM_ENOSPC);
    /* Refused, it changed nothing: d is the live tree, h in it. */
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), 0u);
    uint64_t h = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h", 1, &h));
    STM_ASSERT_EQ(stm_fs_dataset_delete_nodes_for_test(fs, d), live);

    /* With room made in w, it goes through and restores the tree. */
    STM_ASSERT_OK(stm_fs_unlink(fs, w, wroot, (const uint8_t *)"a", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h", 1, &h),
                   STM_ENOENT);
    uint64_t restored = stm_fs_dataset_delete_nodes_for_test(fs, d);
    fprintf(stderr, "    a delete in the restored tree %llu nodes\n",
            (unsigned long long)restored);
    STM_ASSERT(restored > live);

    /* With the snapshot gone, a delete in d frees what it rewrites: at the
     * wall again, it is admitted, and drains the messages at rest. */
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    fill_to_the_wall(fs, w, wroot, 'b');
    STM_ASSERT(pool_holds_deletes_reserve(fs, "at the wall again"));
    STM_ASSERT_OK(stm_fs_unlink(fs, d, droot, (const uint8_t *)"f0", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static bool fs_wedged(const stm_fs *fs)
{
    stm_fs_stats st;
    memset(&st, 0, sizeof st);
    return stm_fs_stats_get(fs, &st) == STM_OK && st.wedged;
}

/* Creates in w until one is refused, in the epoch as it stands: how many
 * went through. */
static unsigned creates_to_the_wall(stm_fs *fs, uint64_t w, uint64_t wroot,
                                    char prefix, const char *when)
{
    char nm[16];
    stm_status cs = STM_OK;
    unsigned n = 0;
    for (; n < 100000u; n++) {
        int nl = snprintf(nm, sizeof nm, "%c%u", prefix, n);
        uint64_t ino = 0;
        cs = stm_fs_create_file(fs, w, wroot, (const uint8_t *)nm,
                                (uint8_t)nl, 0644u, 0, 0, &ino);
        if (cs != STM_OK) break;
    }
    STM_ASSERT_ERR(cs, STM_ENOSPC);
    fprintf(stderr, "    %s the epoch admits %u creates\n", when, n);
    return n;
}

/* Vote 174 (OPEN-BUGS (ce)): a rollback's commit frees the nodes the live
 * tree wrote after the snapshot, which the commit after it finds available.
 * d's snapshot holds messages at rest whose delete costs more than the
 * live tree's (as above), and the live tree has rewritten much of itself
 * since. At the wall the rollback is refused while its admission counts
 * none of its frees, and admitted once it counts them -- one variable
 * apart, in one pool -- and the pool then holds the deletes' reserve the
 * restored tree needs: a delete in it goes through. */
static void rb_credit_pool(stm_fs **out_fs, uint64_t *d, uint64_t *droot,
                           uint64_t *w, uint64_t *wroot, uint64_t *snap,
                           uint64_t *msgs, const char *tag,
                           unsigned at_rest, unsigned rewrites)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 128u * MIB;
    fopts.bootstrap_size_bytes = 12u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    *out_fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "d", d));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, *d, 0755u, 0, 0, droot));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "w", w));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, *w, 0755u, 0, 0, wroot));
    char nm[16];
    for (unsigned i = 0; i < 5000u; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, *d, *droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_partial_flush_for_test(true);
    for (unsigned i = 0; i < at_rest; i++) {
        int nl = snprintf(nm, sizeof nm, "g%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, *d, *droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
        if (i % 20u == 19u) STM_ASSERT_OK(stm_fs_commit(fs));
    }
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    *msgs = ds_msgs_at_rest(fs, *d);
    STM_ASSERT(*msgs > 0u);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, *d, "s", 1, snap));
    /* The live tree rewrites much of itself: a new file's inode stands behind all
     * the others, so files from end to end of the tree change their mode too. */
    for (unsigned i = 0; i < rewrites; i++) {
        int nl = snprintf(nm, sizeof nm, "h%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, *d, *droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
        nl = snprintf(nm, sizeof nm, "f%u", i * 5000u / rewrites);
        STM_ASSERT_OK(stm_fs_lookup(fs, *d, *droot, (const uint8_t *)nm,
                                    (uint8_t)nl, &ino));
        STM_ASSERT_OK(stm_fs_chmod(fs, *d, ino, 0600u));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, *d), 0u);
    fill_to_the_wall(fs, *w, *wroot, 'a');
    STM_ASSERT(pool_holds_deletes_reserve(fs, "at the wall"));
    *out_fs = fs;
}

STM_TEST(fs_a_rollback_at_the_wall_counts_what_its_commit_frees) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit", 100u, 300u);
    if (!fs) return;
    uint64_t live = stm_fs_dataset_delete_nodes_for_test(fs, d);

    stm_fs_set_rollback_credit_off_for_test(fs, true);
    stm_status off = stm_fs_rollback_snapshot(fs, d, snap, false);
    stm_fs_set_rollback_credit_off_for_test(fs, false);
    fprintf(stderr, "    rollback at the wall, frees not counted: %d\n",
            (int)off);
    STM_ASSERT_ERR(off, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h));
    STM_ASSERT_EQ(stm_fs_dataset_delete_nodes_for_test(fs, d), live);

    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    const uint64_t cn = stm_fs_rollback_credit_for_test(fs);
    fprintf(stderr, "    rollback at the wall, frees counted: %llu nodes\n",
            (unsigned long long)cn);
    STM_ASSERT(cn > 0u);
    /* Every free landed: they gave at least the credit, which stands. */
    bool known = false;
    uint64_t gn = 0, sn = 0;
    stm_fs_rollback_settle_for_test(fs, &known, &gn, &sn);
    STM_ASSERT(known && gn >= cn);
    STM_ASSERT_EQ(sn, cn);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h),
                   STM_ENOENT);
    uint64_t restored = stm_fs_dataset_delete_nodes_for_test(fs, d);
    STM_ASSERT(restored > live);

    /* The reserve the credit stood in for is there: a delete in the
     * restored tree goes through and drains its messages. */
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    STM_ASSERT_OK(stm_fs_unlink(fs, d, droot, (const uint8_t *)"f0", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), 0u);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the delete"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Refused once (a pressure commit between the tries), the rollback reads
 * what its commit frees afresh and counts it again on the retry. */
STM_TEST(fs_a_rollback_refused_once_counts_its_frees_afresh) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_again",
                   100u, 300u);
    if (!fs) return;
    stm_fs_refuse_admissions_for_test(fs, 1u);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    const uint64_t cn = stm_fs_rollback_credit_for_test(fs);
    fprintf(stderr, "    retried, counting %llu nodes\n",
            (unsigned long long)cn);
    STM_ASSERT(cn > 0u);
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h),
                   STM_ENOENT);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The restored tree's delete needs more nodes than the rollback's frees give,
 * so the rollback is refused even counting them, and the pool keeps its
 * reserve. */
STM_TEST(fs_a_rollback_whose_frees_give_too_little_is_refused) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_short",
                   200u, 1u);
    if (!fs) return;
    STM_ASSERT_EQ(creates_to_the_wall(fs, w, wroot, 'y', "at the wall"), 0u);
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, d, snap, false), STM_ENOSPC);
    const uint64_t cn = stm_fs_rollback_credit_for_test(fs);
    fprintf(stderr, "    refused, counting %llu nodes\n",
            (unsigned long long)cn);
    STM_ASSERT(cn > 0u);
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h));
    /* The refusal took the credit back: the epoch admits no create, as at
     * the wall. */
    STM_ASSERT_EQ(creates_to_the_wall(fs, w, wroot, 'z', "after the refusal"),
                  0u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the refusal"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A credited rollback whose swap is refused leaves the old tree live: the
 * credit and the restored tree's price both go, so the epoch's next commit
 * keeps only the reserve the pool holds, and goes through. */
STM_TEST(fs_a_credited_rollback_refused_at_its_swap_keeps_the_old_price) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_swap", 100u, 300u);
    if (!fs) return;
    uint64_t live = stm_fs_dataset_delete_nodes_for_test(fs, d);
    STM_ASSERT_EQ(creates_to_the_wall(fs, w, wroot, 'y', "at the wall"), 0u);
    stm_fs_fail_next_rollback_swap_for_test(fs, STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, d, snap, false), STM_ENOENT);
    STM_ASSERT(stm_fs_rollback_credit_for_test(fs) > 0u);
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h));
    /* The rollback's first commit had nothing to write and its refused
     * swap freed nothing, so the epoch admits no create, as at the wall --
     * unless it still counts the credit the refused rollback counted on. */
    STM_ASSERT_EQ(creates_to_the_wall(fs, w, wroot, 'z',
                                      "after the refused swap"), 0u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(!fs_wedged(fs));
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the refused swap"));
    STM_ASSERT_EQ(stm_fs_dataset_delete_nodes_for_test(fs, d), live);
    /* Asked again it goes through. */
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Take one of the large attributes fill_to_the_wall wrote back out of w: a few
 * nodes off the wall. */
static void off_the_wall(stm_fs *fs, uint64_t w, uint64_t wroot, char prefix)
{
    uint64_t holder = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, w, wroot, (const uint8_t *)&prefix, 1,
                                &holder));
    STM_ASSERT_OK(stm_fs_removexattr(fs, w, holder, (const uint8_t *)"user.0",
                                     6));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
}

/* Frees the credit counted on that do not land, past what the admission can
 * spare, would leave the next epoch short of the reserve the rollback's
 * commit was floored on: with every free failing, the rollback stops wedged
 * before that commit, and a remount finds the pool as its first commit left
 * it -- the live tree, the snapshot -- and the rollback, asked again, goes
 * through. */
STM_TEST(fs_a_credited_rollback_whose_frees_fail_wedges) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_free", 100u, 300u);
    if (!fs) return;
    stm_fs_fail_rollback_node_frees_for_test(fs, STM_ENOMEM, UINT32_MAX, 1u);
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, d, snap, false), STM_ENOMEM);
    STM_ASSERT(fs_wedged(fs));
    bool known = false;
    uint64_t gn = 7, sn = 7;
    stm_fs_rollback_settle_for_test(fs, &known, &gn, &sn);
    STM_ASSERT(known);
    STM_ASSERT_EQ(gn, 0u);
    STM_ASSERT_EQ(sn, 0u);
    (void)stm_fs_unmount(fs);
    fs = NULL;
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h));
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the remount"));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* One free failing at the wall leaks its node, as before vote 174: the
 * credit loses that node, the admission still fits on the rest, and the
 * rollback goes through with the pool holding its reserve. */
STM_TEST(fs_a_credited_rollback_spares_a_free_that_fails) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_one",
                   100u, 300u);
    if (!fs) return;
    stm_fs_fail_rollback_node_frees_for_test(fs, STM_ENOMEM, 1u, 1u);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT(!fs_wedged(fs));
    const uint64_t cn = stm_fs_rollback_credit_for_test(fs);
    STM_ASSERT(cn > 1u);
    /* The credit kept is what the frees gave. */
    bool known = false;
    uint64_t gn = 0, sn = 0;
    stm_fs_rollback_settle_for_test(fs, &known, &gn, &sn);
    fprintf(stderr, "    one failed: credit %llu, gave %llu\n",
            (unsigned long long)cn, (unsigned long long)gn);
    STM_ASSERT(known);
    STM_ASSERT_EQ(gn, cn - 1u);
    STM_ASSERT_EQ(sn, gn);
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h),
                   STM_ENOENT);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Most of the frees failing: they gave some nodes, the admission no longer fits
 * on those, and the rollback stops wedged. */
STM_TEST(fs_a_credited_rollback_most_of_whose_frees_fail_wedges) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_spread",
                   100u, 300u);
    if (!fs) return;
    stm_fs_fail_rollback_node_frees_for_test(fs, STM_ENOMEM, 160u, 1u);
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, d, snap, false), STM_ENOMEM);
    STM_ASSERT(fs_wedged(fs));
    const uint64_t cn = stm_fs_rollback_credit_for_test(fs);
    uint64_t gn = 0, sn = 0;
    bool known = false;
    stm_fs_rollback_settle_for_test(fs, &known, &gn, &sn);
    fprintf(stderr, "    160 failed: credit %llu, gave %llu\n",
            (unsigned long long)cn, (unsigned long long)gn);
    STM_ASSERT(known);
    STM_ASSERT(gn > 0u && gn < cn);
    STM_ASSERT_EQ(sn, gn);
    (void)stm_fs_unmount(fs);
    fs = NULL;
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h));
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the remount"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* What the frees gave cannot always be read (the read allocates). With
 * every free landed the credit stands unread: the rollback goes through at
 * the wall. */
STM_TEST(fs_a_credited_rollback_stands_on_frees_it_cannot_read) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_unread_all",
                   100u, 300u);
    if (!fs) return;
    stm_fs_leave_next_rollback_gain_unread_for_test(fs);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT(!fs_wedged(fs));
    const uint64_t cn = stm_fs_rollback_credit_for_test(fs);
    uint64_t gn = 0, sn = 0;
    bool known = true;
    stm_fs_rollback_settle_for_test(fs, &known, &gn, &sn);
    STM_ASSERT(cn > 0u && !known);
    STM_ASSERT_EQ(sn, cn);
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h),
                   STM_ENOENT);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* With one free failed and the gain unread, the credit loses one node (the
 * most a failed free can cost it) and the rollback still goes through where it
 * has that to spare. */
STM_TEST(fs_a_credited_rollback_bounds_a_failed_free_it_cannot_read) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_unread_one",
                   100u, 300u);
    if (!fs) return;
    off_the_wall(fs, w, wroot, 'a');
    stm_fs_leave_next_rollback_gain_unread_for_test(fs);
    stm_fs_fail_rollback_node_frees_for_test(fs, STM_ENOMEM, 1u, 1u);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT(!fs_wedged(fs));
    const uint64_t cn = stm_fs_rollback_credit_for_test(fs);
    uint64_t gn = 0, sn = 0;
    bool known = true;
    stm_fs_rollback_settle_for_test(fs, &known, &gn, &sn);
    STM_ASSERT(cn > 1u && !known);
    STM_ASSERT_EQ(sn, cn - 1u);
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h),
                   STM_ENOENT);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A pool with room: the rollback's admission would fit with no credit, so a
 * free that fails costs a leaked node, never a wedge. */
STM_TEST(fs_a_roomy_credited_rollback_leaks_a_free_that_fails) {
    make_tmp("rb_roomy_free");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t d = 0, droot = 0, ino = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "d", &d));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, d, 0755u, 0, 0, &droot));
    STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)"a", 1,
                                     0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, d, "s", 1, &snap));
    char nm[16];
    for (unsigned i = 0; i < 3000u; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_fail_rollback_node_frees_for_test(fs, STM_ENOMEM, 1u, 1u);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT(stm_fs_rollback_credit_for_test(fs) > 0u);
    STM_ASSERT(!fs_wedged(fs));
    uint64_t f0 = 0;
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"f0", 2, &f0),
                   STM_ENOENT);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A rollback that credits nothing counts on none of its frees: one that
 * fails leaks its node, and the rollback goes through. */
STM_TEST(fs_an_uncredited_rollback_leaks_a_free_that_fails) {
    make_tmp("rb_uncredited_free");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t d = 0, droot = 0, ino = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "d", &d));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, d, 0755u, 0, 0, &droot));
    STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)"a", 1,
                                     0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, d, "s", 1, &snap));
    char nm[16];
    for (unsigned i = 0; i < 3000u; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_set_rollback_credit_off_for_test(fs, true);
    stm_fs_fail_rollback_node_frees_for_test(fs, STM_ENOMEM, UINT32_MAX, 1u);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    stm_fs_set_rollback_credit_off_for_test(fs, false);
    stm_fs_fail_rollback_node_frees_for_test(fs, STM_OK, 0u, 1u);
    STM_ASSERT(!fs_wedged(fs));
    uint64_t f0 = 0;
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"f0", 2, &f0),
                   STM_ENOENT);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The credit is the rollback's epoch's alone: after its commit the next
 * epoch fills w to the wall and commits, floored, on the whole reserve. */
STM_TEST(fs_a_rollback_credit_ends_with_its_epoch) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_epoch",
                   100u, 300u);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT(stm_fs_rollback_credit_for_test(fs) > 0u);
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the rollback"));
    STM_ASSERT(creates_to_the_wall(fs, w, wroot, 'q', "after the rollback")
               > 0u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the fill's commit"));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* As at the swap: a credited rollback whose floors raise is refused leaves
 * the old tree live, the credit and the restored price both go, and the
 * epoch admits no create at the wall. */
STM_TEST(fs_a_credited_rollback_refused_at_its_floors_keeps_the_old_price) {
    stm_fs *fs = NULL;
    uint64_t d = 0, droot = 0, w = 0, wroot = 0, snap = 0, m = 0, h = 0;
    rb_credit_pool(&fs, &d, &droot, &w, &wroot, &snap, &m, "rb_credit_floors",
                   100u, 300u);
    if (!fs) return;
    uint64_t live = stm_fs_dataset_delete_nodes_for_test(fs, d);
    STM_ASSERT_EQ(creates_to_the_wall(fs, w, wroot, 'y', "at the wall"), 0u);
    stm_fs_fail_next_rollback_floors_for_test(fs, STM_ENOMEM);
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, d, snap, false), STM_ENOMEM);
    STM_ASSERT(stm_fs_rollback_credit_for_test(fs) > 0u);
    STM_ASSERT(!fs_wedged(fs));
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"h0", 2, &h));
    STM_ASSERT_EQ(creates_to_the_wall(fs, w, wroot, 'z',
                                      "after the refused floors"), 0u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(pool_holds_deletes_reserve(fs, "after the refused floors"));
    STM_ASSERT_EQ(stm_fs_dataset_delete_nodes_for_test(fs, d), live);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d), m);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* OPEN-BUGS (bn): a commit keeps the deletes' reserve exactly when it
 * carries a growing claim admitted since the last commit -- an op that
 * writes its own guard (a dataset or clone create), a create, a
 * snapshot's record (inserted after the snapshot's own commit, which
 * keeps the reserve only for what came before it), a delete in a dataset
 * a snapshot shares nodes with, a rollback's second commit (it keeps the
 * reserve for the tree it restores; its first carries only what its epoch
 * admitted), the delete of a snapshot with an older one -- and not otherwise: a
 * delete nothing shares frees what it rewrites, an oldest snapshot's and a
 * clone's destroy add nothing. */
STM_TEST(fs_each_op_that_grows_the_metadata_floors_its_commit) {
    make_tmp("bn_mark");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t ds = 0, root = 0, f = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bn", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t n = stm_fs_floored_commits_for_test(fs);
    STM_ASSERT_TRUE(n >= 1u);

    /* Nothing since the last clear: no floor. */
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n);

    uint64_t ds2 = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bn2", &ds2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    n++;

    uint64_t snap = 0, s0 = 0, w = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s1", 2, &snap));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n);
    STM_ASSERT_OK(stm_fs_commit(fs));      /* carries the snapshot's record */
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    n++;
    /* A create before the snapshot: its own commit keeps the reserve for
     * it, and the next one for the record. */
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"w", 1,
                                     0100644u, 0, 0, &w));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s0", 2, &s0));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 2u);
    n += 2u;
    /* Its delete marks a record and takes entries away: no floor, whichever
     * snapshots there are before it. */
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, s0, NULL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n);

    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"x", 1,
                                     0100644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    n++;
    /* A rollback's first commit carries what its epoch admitted (here
     * nothing); its second keeps the reserve. */
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, ds, snap, false));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    n++;
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n);

    uint64_t clone = 0;
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c1", snap, &clone));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    n++;

    /* An unlink frees what it rewrites only where no snapshot shares it. */
    uint64_t root2 = 0, g = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds2, 0755u, 0, 0, &root2));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds2, root2, (const uint8_t *)"y", 1,
                                     0100644u, 0, 0, &g));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"z", 1,
                                     0100644u, 0, 0, &g));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    n++;
    STM_ASSERT_OK(stm_fs_unlink(fs, ds2, root2, (const uint8_t *)"y", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n);
    STM_ASSERT_OK(stm_fs_unlink(fs, ds, root, (const uint8_t *)"z", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n + 1u);
    n++;

    /* A clone's destroy and the oldest snapshot's delete add nothing. */
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, clone, NULL));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(fs), n);

    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Dataset creates stop where the metadata pool has no room for the stores
 * they grow (the key schema first, at 1.2 KiB a key), not at a leaf of it
 * and not at the commit after. The create past it refuses, its index entry
 * undone; the ones before it are all there after a mount, and room that
 * destroys give back takes creates again. */
STM_TEST(fs_dataset_creates_stop_at_the_metadata_pools_room) {
    make_tmp("bp_ks");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    char name[32];
    static uint64_t ds[10000];
    uint64_t got = 0;
    stm_status rc = STM_OK;
    size_t n = 0;
    for (; n < sizeof ds / sizeof ds[0]; n++) {
        snprintf(name, sizeof name, "d%zu", n);
        rc = stm_fs_create_dataset(fs, 1, name, &ds[n]);
        if (rc != STM_OK) break;
    }
    stm_test_info("%zu datasets", n);
    STM_ASSERT_ERR(rc, STM_ENOSPC);
    STM_ASSERT_TRUE(n > 300u);              /* three leaves of keys, or more */
    STM_ASSERT_ERR(stm_fs_lookup_child_dataset(fs, 1, name, strlen(name), &got),
                   STM_ENOENT);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    for (size_t i = 0; i < n; i++) {
        snprintf(name, sizeof name, "d%zu", i);
        got = 0;
        STM_ASSERT_OK(stm_fs_lookup_child_dataset(fs, 1, name, strlen(name),
                                                  &got));
        STM_ASSERT_EQ(got, ds[i]);
    }
    for (size_t i = 0; i < 32u; i++)
        STM_ASSERT_OK(stm_fs_destroy_dataset(fs, ds[i], NULL));
    for (size_t i = 0; i < 8u; i++) {
        snprintf(name, sizeof name, "e%zu", i);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, name, &got));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A 128 MiB pool and one file in it, for the buffered-claim tests. */
static stm_fs *bclaim_pool(const char *name, uint64_t *out_x)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 128u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return NULL;
    uint64_t dir = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, stm_sync_inode_index(stm_fs_sync(fs)),
                                &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, out_x));
    STM_ASSERT_OK(stm_fs_commit(fs));
    return fs;
}

/* Assert that inode x's record at byte `at` is [off, off + len). */
static void bclaim_record_is(stm_fs *fs, uint64_t x, uint64_t at,
                             uint64_t off, uint64_t len)
{
    stm_extent_record e;
    memset(&e, 0, sizeof e);
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(stm_fs_sync(fs)),
                                       1, x, at, &e));
    STM_ASSERT_EQ(e.off, off);
    STM_ASSERT_EQ(e.len, len);
}

/* Eight adjacent one-block buffered writes drain as one record: one run,
 * its seven pieces past the first more than any write alone needs. */
STM_TEST(fs_adjacent_buffered_writes_drain_on_what_they_claimed) {
    const uint64_t K = 4096u;
    uint64_t x = 0;
    stm_fs *fs = bclaim_pool("bclaim_adj", &x);
    if (!fs) return;
    uint8_t b[4096];
    for (unsigned i = 0; i < 8u; i++) {
        memset(b, 0x30 + (int)i, sizeof b);
        STM_ASSERT_OK(stm_fs_write(fs, 1, x, (uint64_t)i * K, b, sizeof b));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    bclaim_record_is(fs, x, 0, 0, 8u * K);
    for (unsigned i = 0; i < 8u; i++)
        STM_ASSERT_EQ(fs_byte_at(fs, x, (uint64_t)i * K + 7u),
                      (uint8_t)(0x30 + i));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* What a buffered write and its drain cost does not grow with the files that have buffered writes:
 * what each has admitted is found at its own place, before the table grows and after, and in the
 * next epoch. */
STM_TEST(fs_a_files_claims_are_found_beside_many_others) {
    enum { FILES = 400 };
    const uint64_t K = 4096u;
    uint64_t x = 0, dir = 0, y[FILES];
    stm_fs *fs = bclaim_pool("bclaim_many", &x);
    if (!fs) return;
    STM_ASSERT_OK(raw_dir_alloc(fs, stm_sync_inode_index(stm_fs_sync(fs)), &dir));
    uint8_t b[4096];
    for (unsigned i = 0; i < FILES; i++) {
        char nm[16];
        const int n = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)nm, (uint8_t)n, 0644u, 0, 0, &y[i]));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    for (unsigned round = 0; round < 2u; round++) {
        const uint64_t before = stm_fs_claim_looks_for_test(fs);
        for (unsigned at = 0; at < 2u; at++)
            for (unsigned i = 0; i < FILES; i++) {
                memset(b, (int)(i + at + round), sizeof b);
                STM_ASSERT_OK(stm_fs_write(fs, 1, y[i], (64u + 2u * at) * K, b, sizeof b));
            }
        STM_ASSERT_OK(stm_fs_commit(fs));
        const uint64_t looks = stm_fs_claim_looks_for_test(fs) - before;
        STM_ASSERT_TRUE(looks >= 3u * FILES);       /* each write but the first, each drain */
        STM_ASSERT_TRUE(looks <= 12u * FILES);
        for (unsigned i = 0; i < FILES; i += 7u)
            for (unsigned at = 0; at < 2u; at++)
                STM_ASSERT_EQ(fs_byte_at(fs, y[i], (64u + 2u * at) * K + 9u), (uint8_t)((i + at + round) & 0xffu));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static unsigned bclaim_commits;

static void bclaim_count_commit(bool locked, void *arg)
{
    (void)arg;
    if (locked) bclaim_commits++;
}

/* A buffered write's drain is claimed on the records it meets as it goes
 * into the buffer. Here its admission finds the epoch full, and the
 * commit that empties it drains an earlier write first, merging a 4 MiB
 * record with the 12 KiB one the write straddles: the write drains as a
 * rewrite of 4 MiB + 24 KiB where its claim first read 24 KiB, in an
 * epoch that holds nothing else. */
STM_TEST(fs_a_buffered_write_admitted_across_a_commit_claims_the_merged_record) {
    const uint64_t K = 4096u, MIB = 1024u * 1024u, M4 = 4u * MIB;
    uint64_t x = 0;
    stm_fs *fs = bclaim_pool("bclaim_commit", &x);
    if (!fs) return;
    STM_ASSERT_TRUE(fs_put_commit(fs, x, 0, M4, 0x11));
    STM_ASSERT_TRUE(fs_put_commit(fs, x, M4, 3u * K, 0x22));
    STM_ASSERT_TRUE(fs_put_commit(fs, x, M4 + 3u * K, 3u * K, 0x33));
    bclaim_record_is(fs, x, 0, 0, M4);
    bclaim_record_is(fs, x, M4 + K, M4, 3u * K);
    bclaim_record_is(fs, x, M4 + 4u * K, M4 + 3u * K, 3u * K);

    uint8_t b[2u * 4096u];
    memset(b, 0x44, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, M4 - K, b, sizeof b));
    bclaim_commits = 0;
    stm_fs_set_pressure_hook_for_test(fs, bclaim_count_commit, NULL);
    stm_fs_refuse_admissions_for_test(fs, 1u);
    memset(b, 0x66, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, M4 + 2u * K, b, sizeof b));
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_EQ(bclaim_commits, 1u);
    bclaim_record_is(fs, x, M4 + 2u * K, 0, M4 + 3u * K);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(fs_byte_at(fs, x, 0), 0x11);
    STM_ASSERT_EQ(fs_byte_at(fs, x, M4 - K), 0x44);
    STM_ASSERT_EQ(fs_byte_at(fs, x, M4 + K - 16u), 0x44);
    STM_ASSERT_EQ(fs_byte_at(fs, x, M4 + K), 0x22);
    STM_ASSERT_EQ(fs_byte_at(fs, x, M4 + 2u * K), 0x66);
    STM_ASSERT_EQ(fs_byte_at(fs, x, M4 + 4u * K - 16u), 0x66);
    STM_ASSERT_EQ(fs_byte_at(fs, x, M4 + 4u * K), 0x33);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Two one-block buffered writes either side of the boundary between two
 * whole-recordsize records drain as one run covering both records, which
 * takes 7 calls where each write alone covers one record in one. */
STM_TEST(fs_buffered_writes_meeting_two_records_claim_their_merged_calls) {
    const uint64_t K = 4096u, R = (uint64_t)STM_FS_RECORDSIZE_MAX;
    uint64_t x = 0;
    stm_fs *fs = bclaim_pool("bclaim_two", &x);
    if (!fs) return;
    STM_ASSERT_TRUE(fs_put_commit(fs, x, 0, R, 0x11));
    STM_ASSERT_TRUE(fs_put_commit(fs, x, R, R, 0x22));
    bclaim_record_is(fs, x, 0, 0, R);
    bclaim_record_is(fs, x, R, R, R);
    uint8_t b[4096];
    memset(b, 0x33, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, R - K, b, sizeof b));
    memset(b, 0x44, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, R, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(fs_byte_at(fs, x, 0), 0x11);
    STM_ASSERT_EQ(fs_byte_at(fs, x, R - K), 0x33);
    STM_ASSERT_EQ(fs_byte_at(fs, x, R), 0x44);
    STM_ASSERT_EQ(fs_byte_at(fs, x, R + K), 0x22);
    STM_ASSERT_EQ(fs_byte_at(fs, x, 2u * R - 16u), 0x22);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A dataset whose engine debt does not read refuses its own writes for
 * the epoch, and only those: another dataset still writes, and the next
 * epoch reads the debt again. */
STM_TEST(fs_an_unreadable_dataset_refuses_only_its_own_writes) {
    uint64_t x = 0;
    stm_fs *fs = bclaim_pool("bclaim_unread", &x);
    if (!fs) return;
    uint64_t ds = 0, root = 0, y = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "other", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"y", 1,
                                     0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint8_t b[4096];
    memset(b, 0x5A, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 0, b, sizeof b));
    stm_fs_fail_debt_reads_for_test(fs, ds, STM_EIO);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 4096u, b, sizeof b));
    STM_ASSERT_ERR(stm_fs_write(fs, ds, y, 0, b, sizeof b), STM_EIO);
    stm_fs_fail_debt_reads_for_test(fs, 0, STM_OK);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, ds, y, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(fs));
    size_t n = 0;
    uint8_t r[16] = {0};
    STM_ASSERT_OK(stm_fs_read(fs, ds, y, 0, r, sizeof r, &n));
    STM_ASSERT_EQ(n, sizeof r);
    STM_ASSERT_EQ(r[0], 0x5A);
    STM_ASSERT_EQ(fs_byte_at(fs, x, 4096u), 0x5A);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}


/* A rollback refused between its admission and its swap leaves the old
 * tree live, and the next epoch reads it at its own price: the TESTING
 * rollback oracle arms only once the restored tree is live (OPEN-BUGS
 * (ch)). Armed at the admission, it took this commit for a broken
 * price and aborted. The trees differ in height, so their prices do. */
STM_TEST(fs_a_rollback_refused_before_its_swap_leaves_no_price_armed) {
    make_tmp("rb_swap_refused");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t d = 0, droot = 0, ino = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "d", &d));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, d, 0755u, 0, 0, &droot));
    STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)"a", 1,
                                     0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, d, "s", 1, &snap));
    char nm[16];
    for (unsigned i = 0; i < 3000u; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, d, droot, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t live = stm_fs_dataset_delete_nodes_for_test(fs, d);

    stm_fs_fail_next_rollback_swap_for_test(fs, STM_EBUSY);
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, d, snap, false), STM_EBUSY);
    uint64_t f0 = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, d, droot, (const uint8_t *)"f0", 2, &f0));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_dataset_delete_nodes_for_test(fs, d), live);

    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, d, snap, false));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_ERR(stm_fs_lookup(fs, d, droot, (const uint8_t *)"f0", 2, &f0),
                   STM_ENOENT);
    uint64_t restored = stm_fs_dataset_delete_nodes_for_test(fs, d);
    fprintf(stderr, "    a delete in d: %llu nodes live, %llu restored\n",
            (unsigned long long)live, (unsigned long long)restored);
    STM_ASSERT(restored != live);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The least room with which admission takes a claim: the nodes of the trees and what
 * the stores write for it, its extent pieces past the first with them, as far as there
 * are free runs. If the commit grows, also what it grows by and the deletes' reserve
 * over the stores as they are then. */
STM_TEST(fs_admission_wants_the_trees_the_stores_and_the_reserve_after) {
    enum { NODES = 700 };
    const stm_sync_store_growth made = { .chunks = 5000u, .snapshots = 300u };
    uint64_t dir = 0, id = 0;
    stm_fs *fs = reuse_fs("least_room", &dir);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &id));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_sync_stores z;
    STM_ASSERT_OK(stm_sync_meta_stores(stm_fs_sync(fs), &z));
    uint64_t runs = 0, wrote = 0;
    (void)stm_fs_admit_least_for_test(fs, &made, NODES, 0, false, &runs);
    STM_ASSERT_TRUE(runs > 0u);
    static const uint64_t frag[] = { 0, 1, UINT64_MAX };
    for (size_t i = 0; i < sizeof frag / sizeof frag[0]; i++) {
        stm_sync_store_growth all = made;
        all.data_pieces = frag[i] < runs ? frag[i] : runs;
        all.tree_drops  = 3u * NODES;   /* a node written takes the place of three */
        stm_sync_store_price p;
        stm_sync_meta_price(&z, &all, &p);
        STM_ASSERT_TRUE(i != 1u || p.writes > wrote);
        wrote = p.writes;
        const uint64_t now  = stm_fs_deletes_reserve_over_for_test(fs, &z);
        const uint64_t then = stm_fs_deletes_reserve_over_for_test(fs, &p.after);
        stm_test_info("%llu pieces: writes %llu, grows by %llu, the reserve %llu and "
                      "then %llu", (unsigned long long)all.data_pieces,
                      (unsigned long long)p.writes, (unsigned long long)p.grows,
                      (unsigned long long)now, (unsigned long long)then);
        STM_ASSERT_TRUE(then > now && p.grows + now > p.writes);
        STM_ASSERT_EQ(stm_fs_admit_least_for_test(fs, &made, NODES, frag[i], false, &runs),
                      NODES + p.writes);
        STM_ASSERT_EQ(stm_fs_admit_least_for_test(fs, &made, NODES, frag[i], true, &runs),
                      NODES + p.grows + then);
    }
    reuse_fs_done(fs);
}

/* What a change costs the stores. A record that goes, or a count that changes,
 * takes the place of the one it was: the stores have no more nodes after it, and
 * however many go, no more are written than the stores have. A record made may
 * cost one. The answer never falls as a claim grows. */
STM_TEST(fs_a_store_grows_by_what_is_made_and_not_by_what_goes) {
    const stm_sync_store_growth none = {0};
    const stm_sync_store_growth goes = {
        .data_frees = 1000000u, .dataset_edits = 1000000u,
        .snapshot_edits = 1000000u, .key_edits = 1000000u,
        .list_takes = 1000000u, .list_leaves = 1000000u,
    };
    uint64_t dir = 0, id = 0;
    stm_fs *fs = reuse_fs("drops_claim", &dir);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &id));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_sync_stores z;
    stm_sync_store_price p0, p, q;
    STM_ASSERT_OK(stm_sync_meta_stores(stm_fs_sync(fs), &z));
    stm_sync_meta_price(&z, NULL, &p0);
    stm_sync_meta_price(&z, &none, &p);
    STM_ASSERT_EQ(p.writes, p0.writes);
    STM_ASSERT_EQ(p.grows, p0.grows);

    stm_sync_meta_price(&z, &goes, &p);
    STM_ASSERT_EQ(p.grows, p0.grows);
    STM_ASSERT_TRUE(p.writes >= p0.writes);
    const stm_tree_image_size *const store[] = { &z.roots, &z.datasets,
        &z.snapshots, &z.cas, &z.alloc, &z.keys };
    uint64_t have = 0;
    for (size_t i = 0; i < sizeof store / sizeof store[0]; i++)
        have += store[i]->debt.leaves + store[i]->debt.internal +
                store[i]->records * store[i]->rec_spill + 1u;
    have += z.lists.leaves + z.lists.internal + 1u;
    stm_test_info("%llu nodes for the commit alone, %llu for every record gone, "
                  "of %llu there are; the log's: %llu",
                  (unsigned long long)p0.writes, (unsigned long long)p.writes,
                  (unsigned long long)have,
                  (unsigned long long)(z.repairs.debt.leaves +
                                       z.repairs.debt.internal));
    STM_ASSERT_TRUE(p.writes - p0.writes <= have);
    STM_ASSERT_EQ(p.after.unref, 0u);

    /* Each kind of record made costs, and more of them cost no less. */
    for (unsigned k = 0; k < 6u; k++) {
        stm_sync_store_growth g = {0};
        uint64_t *const at[] = { &g.data_pieces, &g.chunks, &g.trees,
                                 &g.datasets, &g.snapshots, &g.keys };
        uint64_t w = p0.writes, more = p0.grows;
        for (uint64_t n = 1; n <= 4096u; n *= 8u) {
            *at[k] = n;
            stm_sync_meta_price(&z, &g, &q);
            STM_ASSERT_TRUE(q.writes >= w && q.grows >= more);
            w = q.writes;
            more = q.grows;
        }
        STM_ASSERT_TRUE(w > p0.writes);
        STM_ASSERT_TRUE(k == 2u || more > p0.grows);    /* a tree is no record */
    }
    /* What goes from a dataset's tree or its data has an entry of the lists as long
     * as there is a snapshot, or one comes with the claim: the more go, the more
     * nodes. With none it only goes. */
    STM_ASSERT_EQ(z.views, 1u);
    stm_sync_stores bare = z;
    bare.views = 0;
    for (unsigned k = 0; k < 2u; k++) {
        uint64_t w = 0, more = 0;
        for (uint64_t n = 1; n <= 1000000u; n *= 10u) {
            stm_sync_store_growth g = { .trees = 1u };
            *(k ? &g.tree_drops : &g.data_drops) = n;
            stm_sync_meta_price(&z, &g, &q);
            STM_ASSERT_TRUE(q.writes >= w && q.grows >= more);
            STM_ASSERT_TRUE(n < 1000u || q.grows > more);
            w = q.writes;
            more = q.grows;
            stm_sync_meta_price(&bare, &g, &p);
            STM_ASSERT_EQ(p.after.lists.leaves, z.lists.leaves);
            g.snapshots = 1u;
            stm_sync_meta_price(&bare, &g, &p);
            STM_ASSERT_EQ(p.after.lists.leaves, q.after.lists.leaves);
        }
    }
    /* Over a tree of three levels: each dataset's nodes come to three places of it,
     * a leaf and what is above it, and so do its blocks and its chunks; a take reaches
     * as many leaves as it says; and a block is an entry for each copy there may be. */
    stm_sync_stores far = z;
    far.views = 1u;
    far.lists = (stm_btree_engine_debt){ .internal = 21u, .leaves = 2000u,
                                         .max_key = 57u, .height = 3u };
    uint64_t w[5];
    const stm_sync_store_growth reach[5] = {
        { .trees = 1u, .tree_drops = 60u }, { .trees = 2u, .tree_drops = 60u },
        { .list_takes = 64u, .list_leaves = 1u }, { .list_takes = 64u, .list_leaves = 9u },
        { .list_takes = 64u, .list_leaves = 1000u },
    };
    for (size_t i = 0; i < 5u; i++) {
        stm_sync_meta_price(&far, &reach[i], &q);
        w[i] = q.writes;
    }
    stm_test_info("nodes of one more tree %llu, of eight more leaves %llu, of 64 %llu",
                  (unsigned long long)(w[1] - w[0]), (unsigned long long)(w[3] - w[2]),
                  (unsigned long long)(w[4] - w[2]));
    STM_ASSERT_TRUE(w[1] >= w[0] + 2u * 3u);
    STM_ASSERT_TRUE(w[3] >= w[2] + 2u * 8u);
    STM_ASSERT_TRUE(w[4] >= w[2] + 2u * 20u && w[4] <= w[2] + 2u * 63u);
    STM_ASSERT_EQ(z.copies, 1u);
    for (uint64_t copies = 1; copies <= 4u; copies++) {
        const stm_sync_store_growth once = { .data_drops = 10000u * copies, .trees = 1u },
                                    each = { .data_drops = 10000u, .trees = 1u };
        far.copies = 1u;
        stm_sync_meta_price(&far, &once, &p);
        far.copies = copies;
        stm_sync_meta_price(&far, &each, &q);
        STM_ASSERT_EQ(q.after.lists.leaves, p.after.lists.leaves);
        STM_ASSERT_TRUE(q.after.lists.leaves > far.lists.leaves);
    }
    /* A chunk without a reference leaves with the next commit, whoever asks for it:
     * it costs the index and the allocator what the drop of its record would where
     * no snapshot is, which would want an entry. */
    stm_sync_stores u = bare, v = bare;
    u.cas.records = v.cas.records = u.alloc.records = v.alloc.records = 100000u;
    u.cas.debt.leaves = v.cas.debt.leaves = 700u;
    u.alloc.debt.leaves = v.alloc.debt.leaves = 900u;
    u.cas.debt.internal = v.cas.debt.internal = 7u;
    u.alloc.debt.internal = v.alloc.debt.internal = 7u;
    u.cas.debt.height = v.cas.debt.height = 3u;
    u.alloc.debt.height = v.alloc.debt.height = 3u;
    u.unref = 50u;
    v.unref = 0;
    const stm_sync_store_growth dropped = { .data_drops = 50u };
    stm_sync_meta_price(&v, NULL, &p0);
    stm_sync_meta_price(&v, &dropped, &p);
    stm_sync_meta_price(&u, NULL, &q);
    STM_ASSERT_TRUE(p.writes >= p0.writes + 2u * 50u);
    STM_ASSERT_EQ(q.writes, p.writes);
    /* The reserve has a step of what a deleted snapshot owes while there is one; the
     * other record of their tree, its entries' root, is none. */
    STM_ASSERT_TRUE(v.snapshots.records != 0u && v.views == 0u);
    u = v;
    u.views = 1u;
    STM_ASSERT_TRUE(stm_fs_deletes_reserve_over_for_test(fs, &u) >
                    stm_fs_deletes_reserve_over_for_test(fs, &v));

    /* The repair log is written once more whole, with the nodes it has yet to get. */
    u = v = z;
    u.repairs.debt.leaves = u.repairs.debt.internal = 0;
    v.repairs.debt.leaves = 1000000u;
    v.repairs.debt.internal = 0;
    stm_sync_meta_price(&u, NULL, &q);
    stm_sync_meta_price(&v, NULL, &p);
    const uint64_t log = q.writes - p.writes;
    STM_ASSERT_TRUE(q.writes > p.writes && log > 1u && p.writes >= log);
    for (uint64_t has = 0; has <= log + 1u; has++) {
        u.repairs.debt.leaves   = has / 2u;
        u.repairs.debt.internal = has - has / 2u;
        stm_sync_meta_price(&u, NULL, &q);
        STM_ASSERT_EQ(q.writes, p.writes + (has < log ? log - has : 0u));
    }

    /* How many keys one dataset may have after a claim: one comes with each dataset,
     * and any other may be the same one's. */
    static const struct { uint64_t most, datasets, keys, after; } key[] = {
        { 0, 0, 0, 0 }, { 0, 1, 1, 1 }, { 3, 1, 1, 3 }, { 3, 0, 2, 5 }, { 3, 2, 5, 6 },
        { 0, 2, 2, 1 },
    };
    for (size_t i = 0; i < sizeof key / sizeof key[0]; i++) {
        const stm_sync_store_growth g = { .datasets = key[i].datasets,
                                          .keys = key[i].keys };
        v.most_keys = key[i].most;
        stm_sync_meta_price(&v, &g, &q);
        STM_ASSERT_EQ(q.after.most_keys, key[i].after);
    }
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &goes));
    reuse_fs_done(fs);
}

STM_TEST_MAIN("fs_admission")

/* ------------------------------------------------------------------ */
/* An op refused for room, beside others that fill each epoch.         */
/* ------------------------------------------------------------------ */

/* One op refused once (or a whole pass of a migrate), and a filler that
 * creates files until the epoch is full, let go at a chosen moment. */
typedef struct {
    stm_fs    *fs;
    uint64_t   dir;           /* the filler's: the op has its own's pin */
    pthread_t  filler;
    bool       started;
    pthread_t  op;            /* the refused op's thread */
    unsigned   presses;       /* the op's own commits for room */
    unsigned   let_at;        /* start the filler at this press (0: never) */
    unsigned   wait_ms;       /* ... and wait so long for a full epoch */
    unsigned   stop_at;       /* the filler makes no more from this press on (0: until full) */
    uint32_t   refuse_then;   /* ... and so many asks of a migrate are refused */
    atomic_bool stop;
    atomic_bool full;         /* the filler was refused: the epoch is full */
    atomic_bool answered;     /* the op has answered */
    atomic_int  err;
    atomic_uint made;
} ar_ctx;

static void ar_sleep_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    (void)nanosleep(&ts, NULL);
}

static void ar_wait(atomic_bool *b, unsigned ms)
{
    for (unsigned i = 0; i < ms && !atomic_load(b); i++) ar_sleep_ms(1);
}

/* Create files until one is refused (ar_press_hook holds that one until the
 * op has answered), then end. */
static void *ar_fill(void *arg)
{
    ar_ctx *c = arg;
    char nm[16];
    for (unsigned i = 0; i < 4000u && !atomic_load(&c->full) && !atomic_load(&c->stop); i++) {
        int n = snprintf(nm, sizeof nm, "f%u", i);
        uint64_t ino = 0;
        stm_status s = stm_fs_create_file(c->fs, 1, c->dir,
                                          (const uint8_t *)nm, (uint8_t)n,
                                          0644u, 0, 0, &ino);
        if (s != STM_OK) { atomic_store(&c->err, (int)s); break; }
        atomic_fetch_add(&c->made, 1u);
    }
    return NULL;
}

static void ar_let_filler(ar_ctx *c)
{
    if (!c->started)
        c->started = pthread_create(&c->filler, NULL, ar_fill, c) == 0;
    ar_wait(&c->full, c->wait_ms);
}

/* Whoever was refused is about to commit: the filler found the epoch full. */
static void ar_press_hook(bool locked, void *arg)
{
    ar_ctx *c = arg;
    if (locked || pthread_equal(pthread_self(), c->op)) return;
    atomic_store(&c->full, true);
    ar_wait(&c->answered, 5000u);
}

/* The op's commit made its room: the moment another could take it. */
static void ar_pressed_hook(void *arg)
{
    ar_ctx *c = arg;
    if (!pthread_equal(pthread_self(), c->op)) return;
    if (++c->presses == c->let_at) ar_let_filler(c);
    if (c->presses == c->stop_at) {
        atomic_store(&c->stop, true);
        stm_fs_refuse_migrate_asks_for_test(c->fs, c->refuse_then);
    }
}

static void ar_begin(ar_ctx *c, stm_fs *fs, uint64_t dir, unsigned let_at)
{
    memset(c, 0, sizeof *c);
    c->fs = fs;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, dir, (const uint8_t *)"fill", 4, 0755u,
                               0, 0, &c->dir));
    c->op = pthread_self();
    c->let_at = let_at;
    c->wait_ms = 300u;
    stm_fs_set_pressure_hook_for_test(fs, ar_press_hook, c);
    stm_fs_set_pressed_hook_for_test(fs, ar_pressed_hook, c);
}

static void ar_end(ar_ctx *c)
{
    atomic_store(&c->answered, true);
    if (c->started) (void)pthread_join(c->filler, NULL);
    stm_fs_set_pressure_hook_for_test(c->fs, NULL, NULL);
    stm_fs_set_pressed_hook_for_test(c->fs, NULL, NULL);
    STM_ASSERT_EQ(atomic_load(&c->err), 0);
}

static stm_status ar_create(stm_fs *fs, uint64_t dir, const char *nm)
{
    uint64_t ino = 0;
    return stm_fs_create_file(fs, 1, dir, (const uint8_t *)nm,
                              (uint8_t)strlen(nm), 0644u, 0, 0, &ino);
}

/* An op refused for room commits and asks again. Another writer let go
 * right after that commit cannot take the room it made first. */
STM_TEST(fs_a_refused_op_gets_the_room_its_commit_made) {
    uint64_t dir = 0;
    stm_fs *fs = reuse_fs("refused_room", &dir);
    if (!fs) return;
    ar_ctx c;
    ar_begin(&c, fs, dir, 1u);
    stm_fs_refuse_admissions_for_test(fs, 1u);
    stm_status s = ar_create(fs, dir, "op");
    ar_end(&c);
    STM_ASSERT_OK(s);
    STM_ASSERT_EQ(c.presses, 1u);
    STM_ASSERT(c.started);
    STM_ASSERT_TRUE(atomic_load(&c.full));
    stm_test_info("the filler made %u files", atomic_load(&c.made));
    reuse_fs_done(fs);
}

/* Before the op takes the lock it commits under, another op refused in the
 * same epoch commits. */
typedef struct {
    ar_ctx     a;
    bool       fill;          /* ... and fills the epoch it began */
    bool       done;
    atomic_bool pressed;      /* the other op's own commit is behind it */
    stm_status other;
} ar_beside;

static void *ar_other(void *arg)
{
    ar_beside *b = arg;
    b->other = ar_create(b->a.fs, b->a.dir, "other");
    atomic_store(&b->pressed, true);
    if (b->other == STM_OK && b->fill) (void)ar_fill(&b->a);
    return NULL;
}

static void ar_beside_hook(bool locked, void *arg)
{
    ar_beside *b = arg;
    if (!pthread_equal(pthread_self(), b->a.op)) {
        if (atomic_load(&b->pressed)) ar_press_hook(locked, &b->a);
        return;
    }
    if (locked || b->done) return;
    b->done = true;
    b->a.started = pthread_create(&b->a.filler, NULL, ar_other, b) == 0;
    ar_wait(b->fill ? &b->a.full : &b->pressed, 5000u);
}

static void ar_beside_leg(const char *name, bool fill, unsigned want_presses)
{
    uint64_t dir = 0;
    stm_fs *fs = reuse_fs(name, &dir);
    if (!fs) return;
    ar_beside b = { .fill = fill };
    ar_begin(&b.a, fs, dir, 0u);
    stm_fs_set_pressure_hook_for_test(fs, ar_beside_hook, &b);
    stm_fs_refuse_admissions_for_test(fs, 2u);
    stm_status s = ar_create(fs, dir, "op");
    ar_end(&b.a);
    STM_ASSERT_OK(s);
    STM_ASSERT_OK(b.other);
    STM_ASSERT_TRUE(atomic_load(&b.pressed));
    STM_ASSERT_EQ(atomic_load(&b.a.full), fill);
    STM_ASSERT_EQ(b.a.presses, want_presses);
    reuse_fs_done(fs);
}

/* Ops refused in one epoch need one commit between them. */
STM_TEST(fs_a_refused_op_uses_the_room_anothers_commit_made) {
    ar_beside_leg("refused_beside", false, 0u);
}

/* That commit's epoch may be full again already: then the op's own is owed. */
STM_TEST(fs_a_refused_op_commits_when_anothers_epoch_is_full_too) {
    ar_beside_leg("refused_beside_full", true, 1u);
}

/* A migrate whose fresh epoch another writer fills before its next pass
 * takes a step under the lock it commits under. Two records, `gap` apart,
 * and the first `refuse` asks refused: those before the first commit, and
 * those of the pass after it, as they are when the filler came first. So may
 * it in the last pass (`last`), which costs one commit more; the filler itself
 * ends at the third commit, or the count would hang on who is quicker. */
static void ar_migrate_leg(const char *name, uint64_t gap, uint32_t refuse,
                           uint32_t last)
{
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX, TAIL = 65536u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 8u * 1024u * 1024u + 8u * REC;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint8_t *b = malloc((size_t)REC), *got = malloc((size_t)TAIL);
    STM_ASSERT(fs && b && got);
    if (!fs || !b || !got) return;
    uint64_t dir = 0, x = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, stm_sync_inode_index(stm_fs_sync(fs)),
                                &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, &x));
    for (uint64_t i = 0; i < REC; i++) b[i] = (uint8_t)(i * 31u + (i >> 9));
    /* In one epoch: records of two are never cut as one run. */
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 0u, b, (size_t)REC));
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, REC + gap, b, (size_t)TAIL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    ar_ctx c;
    ar_begin(&c, fs, dir, 1u);
    c.stop_at = 3u;
    c.refuse_then = last;
    stm_fs_refuse_migrate_asks_for_test(fs, refuse);
    stm_status s = stm_fs_migrate_to_cold(fs, 1, x);
    stm_fs_refuse_migrate_asks_for_test(fs, 0u);
    ar_end(&c);
    STM_ASSERT_OK(s);
    /* One for the first refusal, one kept for a step of its own, and one
     * for the rest of the file, which goes on in shared passes. */
    STM_ASSERT_EQ(c.presses, 3u + last);
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1, x, REC + gap, got, (size_t)TAIL, &n));
    STM_ASSERT_EQ(n, (size_t)TAIL);
    STM_ASSERT_MEM_EQ(got, b, TAIL);
    free(got);
    free(b);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A migrate no commit has room for: it takes the lock for its one step, and
 * says so after that, not after the whole of it again. */
typedef struct {
    stm_fs    *fs;
    uint64_t   other;           /* a file another writer writes */
    pthread_t  op;
    unsigned   locks, presses, fail_at;
    stm_status wrote;
} ar_never;

static void *ar_never_write(void *arg)
{
    ar_never *a = arg;
    static const uint8_t b[65536];
    a->wrote = stm_fs_write(a->fs, 1, a->other, 0, b, sizeof b);
    return NULL;
}

/* The commit before the migrate's lock number `fail_at` has another writer's
 * bytes to drain, and the device refuses them. */
static void ar_never_lock(bool locked, void *arg)
{
    ar_never *a = arg;
    pthread_t t;
    if (locked || !pthread_equal(pthread_self(), a->op)) return;
    if (++a->locks != a->fail_at) return;
    if (pthread_create(&t, NULL, ar_never_write, a) != 0) return;
    (void)pthread_join(t, NULL);
    stm_fs_fail_drains_for_test(a->fs, STM_EIO);
}

static void ar_never_pressed(void *arg)
{
    ((ar_never *)arg)->presses++;
}

static void ar_never_refused(void *arg)
{
    stm_fs_fail_drains_for_test(((ar_never *)arg)->fs, STM_OK);
}

static void ar_never_leg(const char *name, unsigned fail_at)
{
    static uint8_t b[65536];
    uint64_t dir = 0, f = 0;
    stm_fs *fs = reuse_fs(name, &dir);
    if (!fs) return;
    ar_never a = { .fs = fs, .op = pthread_self(), .fail_at = fail_at };
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"g", 1,
                                     0644u, 0, 0, &a.other));
    for (size_t i = 0; i < sizeof b; i++) b[i] = (uint8_t)(i * 7u + (i >> 8));
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_set_pressure_hook_for_test(fs, ar_never_lock, &a);
    stm_fs_set_pressed_hook_for_test(fs, ar_never_pressed, &a);
    stm_fs_set_refused_hook_for_test(fs, ar_never_refused, &a);
    stm_fs_refuse_migrate_asks_for_test(fs, 1000u);
    STM_ASSERT_ERR(stm_fs_migrate_to_cold(fs, 1, f), STM_ENOSPC);
    stm_fs_refuse_migrate_asks_for_test(fs, 0u);
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    stm_fs_set_pressed_hook_for_test(fs, NULL, NULL);
    stm_fs_set_refused_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_EQ(stm_fs_txn_depth_for_test(), 0u);
    STM_ASSERT_OK(a.wrote);
    /* What the other writer has buffered is written out once the migrate is
     * refused, which is worth another try of it. */
    STM_ASSERT_EQ(a.locks, fail_at ? 4u : 2u);
    STM_ASSERT_EQ(a.presses, fail_at ? 3u : 2u);
    STM_ASSERT_OK(ar_create(fs, dir, "after"));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, 1, f));
    reuse_fs_done(fs);
}

STM_TEST(fs_a_migrate_with_no_room_asks_twice) {
    ar_never_leg("migrate_never", 0u);
}

/* The commit before that step fails: the lock taken for it is let go. */
STM_TEST(fs_a_migrate_whose_commit_fails_lets_the_others_in) {
    ar_never_leg("migrate_commit_fails", 2u);
}

/* A freed run a hold kept, due from the commit number `at` on. */
typedef struct {
    stm_alloc *a;
    uint64_t   run;
    unsigned   presses, at;
} ar_late;

static void ar_late_pressed(void *arg)
{
    ar_late *l = arg;
    if (++l->presses == l->at) STM_ASSERT_OK(stm_alloc_unpin(l->a, l->run));
}

/* A migrate refused on its own asks again after a sweep that gave something back,
 * and lets go of the lock it commits under. So too of a file without an inode's
 * record, which has every other op kept out and no span. */
STM_TEST(fs_a_refused_migrate_asks_again_after_a_sweep) {
    static uint8_t b[65536];
    for (size_t i = 0; i < sizeof b; i++) b[i] = (uint8_t)(i * 7u + (i >> 8));
    for (unsigned way = 0; way < 2u; way++) {
        uint64_t dir = 0, f = 5000u;
        stm_fs *fs = reuse_fs(way ? "migrate_late_ex" : "migrate_late", &dir);
        if (!fs) return;
        stm_sync *sync = stm_fs_sync_for_test(fs);
        ar_late l = { .a = stm_sync_alloc(sync, 0), .at = way ? 1u : 2u };
        if (way == 0u)
            STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                             0644u, 0, 0, &f));
        STM_ASSERT_OK(stm_fs_write(fs, 1, f, 0, b, sizeof b));
        raw_claim_stores(fs, 1, 0, 0);
        STM_ASSERT_OK(stm_alloc_reserve(l.a, 1u, 0, &l.run));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_alloc_pin(l.a, l.run));
        raw_claim_stores(fs, 0, 1, 0);
        const uint64_t went = stm_sync_current_gen(sync);
        STM_ASSERT_OK(stm_alloc_free(l.a, l.run, went));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_commit(fs));
        stm_fs_set_pressed_hook_for_test(fs, ar_late_pressed, &l);
        stm_fs_refuse_migrate_asks_for_test(fs, l.at + 1u);
        const stm_status s = stm_fs_migrate_to_cold(fs, 1, f);
        stm_fs_refuse_migrate_asks_for_test(fs, 0u);
        stm_fs_set_pressed_hook_for_test(fs, NULL, NULL);
        STM_ASSERT_EQ(stm_fs_txn_depth_for_test(), 0u);
        STM_ASSERT_OK(s);
        STM_ASSERT_EQ(l.presses, l.at);
        STM_ASSERT_EQ(stm_sync_pending_freed_by(sync, went), 0u);
        STM_ASSERT_OK(ar_create(fs, dir, "after"));

        STM_ASSERT_OK(stm_fs_write(fs, 1, f, 0, b, sizeof b));      /* hot again */
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_commit(fs));
        stm_fs_refuse_migrate_asks_for_test(fs, 1000u);
        STM_ASSERT_ERR(stm_fs_migrate_to_cold(fs, 1, f), STM_ENOSPC);
        stm_fs_refuse_migrate_asks_for_test(fs, 0u);
        STM_ASSERT_EQ(stm_fs_txn_depth_for_test(), 0u);
        STM_ASSERT_OK(ar_create(fs, dir, "and after"));
        reuse_fs_done(fs);
    }
}

STM_TEST(fs_a_migrate_steps_though_another_fills_its_epoch) {
    /* The whole file, the whole again, and its first record alone. */
    ar_migrate_leg("refused_migrate_whole", 0u, 3u, 0u);
    ar_migrate_leg("refused_migrate_whole_last", 0u, 3u, 1u);
    /* Record by record from the start. */
    ar_migrate_leg("refused_migrate_steps", (uint64_t)STM_FS_RECORDSIZE_MAX,
                   2u, 0u);
    ar_migrate_leg("refused_migrate_steps_last",
                   (uint64_t)STM_FS_RECORDSIZE_MAX, 2u, 1u);
}
