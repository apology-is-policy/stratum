/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of vote 186 (OPEN-BUGS (bw)): an unlink, a rename over a name
 * and a removexattr delete their records, so unique-name churn leaves a
 * directory, an inode table and a metadata area where they started; a
 * retired ino never comes back across a remount; and a snapshot lookup
 * walks a probe chain one key per probe ((cy)).
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/alloc.h>
#include <stratum/bootstrap.h>
#include <stratum/dirent.h>
#include <stratum/dirent_testing.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/inode_testing.h>
#include <stratum/sync.h>
#include <stratum/types.h>
#include <stratum/xattr.h>

#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static stm_fs *bw_mount_fresh(const char *tag, uint64_t area_bytes,
                              uint64_t *out_ds, uint64_t *out_root)
{
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    if (area_bytes) fopts.bootstrap_size_bytes = area_bytes;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bw", out_ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, *out_ds, 0755u, 0, 0,
                                           out_root));
    STM_ASSERT_OK(stm_fs_commit(fs));
    return fs;
}

static stm_fs *bw_remount(stm_fs *fs)
{
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *out = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &out));
    return out;
}

static void bw_done(stm_fs *fs)
{
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static size_t bw_dir_records(stm_fs *fs, uint64_t ds, uint64_t dir)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_records_for_dir(
        stm_sync_dirent_index(stm_fs_sync(fs)), ds, dir, &n));
    return n;
}

static void bw_ino_records(stm_fs *fs, uint64_t ds, size_t *total,
                           size_t *freed)
{
    STM_ASSERT_OK(stm_inode_records_for_test(
        stm_sync_inode_index(stm_fs_sync(fs)), ds, total, freed));
}

/* Metadata-area nodes in use (pending frees included). */
static uint64_t bw_nodes(stm_fs *fs)
{
    stm_bootstrap *boot =
        stm_alloc_bootstrap(stm_sync_alloc(stm_fs_sync_for_test(fs), 0));
    stm_bootstrap_stats bs;
    STM_ASSERT_OK(stm_bootstrap_stats_get(boot, &bs));
    return bs.allocated_nodes;
}

static stm_status bw_create(stm_fs *fs, uint64_t ds, uint64_t dir,
                            const char *nm, uint64_t *out_ino)
{
    uint64_t ino = 0;
    stm_status s = stm_fs_create_file(fs, ds, dir, (const uint8_t *)nm,
                                      (uint8_t)strlen(nm), 0100644u, 0, 0,
                                      &ino);
    if (out_ino) *out_ino = ino;
    return s;
}

static stm_status bw_unlink(stm_fs *fs, uint64_t ds, uint64_t dir,
                            const char *nm)
{
    return stm_fs_unlink(fs, ds, dir, (const uint8_t *)nm,
                         (uint8_t)strlen(nm));
}

/* Fill `dir` with empty files "<tag>-<i>" to the create refusal or
 * `limit`, committing every 64; returns how many were made. */
static unsigned bw_fill(stm_fs *fs, uint64_t ds, uint64_t dir,
                        const char *tag, unsigned limit, stm_status *out_s)
{
    char nm[32];
    unsigned n = 0;
    stm_status s = STM_OK;
    for (; n < limit; n++) {
        snprintf(nm, sizeof nm, "%s-%u", tag, n);
        s = bw_create(fs, ds, dir, nm, NULL);
        if (s != STM_OK) break;
        if (n % 64u == 63u) STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    *out_s = s;
    return n;
}

/* Unlink what bw_fill made. Every name goes; of the inode records only
 * the root and the anchor stay: the reserve shrinks with the dataset, so
 * an emptied one keeps none (vote 190). */
static void bw_unlink_all(stm_fs *fs, uint64_t ds, uint64_t dir,
                          const char *tag, unsigned n)
{
    char nm[32];
    for (unsigned i = 0; i < n; i++) {
        snprintf(nm, sizeof nm, "%s-%u", tag, i);
        STM_ASSERT_OK(bw_unlink(fs, ds, dir, nm));
        if (i % 64u == 63u) STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(bw_dir_records(fs, ds, dir), (size_t)0);
    size_t total = 0, freed = 0;
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_EQ(freed, total - 1u);       /* all but the root */
    STM_ASSERT_EQ(total, (size_t)2);
    (void)n;
}

/* The original (bw) wall: empty files made to the create refusal, then
 * unlinked, left a tombstone each, so files of other names hit the wall
 * at about half the count (980 of 1954 measured with tombstones kept),
 * then at none. Now each refill comes back (1954, 1771, 1819 measured;
 * where the wall falls moves with the tree's shape, 1484-1841 over six
 * name sets), and the nodes in use after each cycle's unlinks stay level
 * (57, 57, 57): no space is lost per cycle. A 4 MiB area. */
STM_TEST(fs_unlinked_names_give_their_space_back) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_wall", UINT64_C(4) * 1024u * 1024u,
                                &ds, &root);
    static const char *const tag[3] = { "first", "second", "third" };
    unsigned made[3];
    uint64_t nodes[3], after[3];
    for (unsigned c = 0; c < 3u; c++) {
        stm_status s = STM_OK;
        made[c] = bw_fill(fs, ds, root, tag[c], 200000u, &s);
        STM_ASSERT_ERR(s, STM_ENOSPC);
        nodes[c] = bw_nodes(fs);
        bw_unlink_all(fs, ds, root, tag[c], made[c]);
        fs = bw_remount(fs);
        after[c] = bw_nodes(fs);
    }
    fprintf(stderr, "    bw wall: fills %u %u %u, nodes in use at each "
            "wall %llu %llu %llu, after each cycle %llu %llu %llu\n",
            made[0], made[1], made[2], (unsigned long long)nodes[0],
            (unsigned long long)nodes[1], (unsigned long long)nodes[2],
            (unsigned long long)after[0], (unsigned long long)after[1],
            (unsigned long long)after[2]);
    STM_ASSERT_TRUE(made[0] >= 1000u);
    STM_ASSERT_TRUE(made[1] >= made[0] / 5u * 3u);
    STM_ASSERT_TRUE(made[2] >= made[0] / 5u * 3u);
    STM_ASSERT_TRUE(after[1] <= after[0] + 2u);
    STM_ASSERT_TRUE(after[2] <= after[0] + 2u);
    stm_fs_stats st;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_FALSE(st.wedged);
    bw_done(fs);
}

/* Write-then-rename with unique temporary names: each rename removes the
 * temporary name and the replaced file, so the directory keeps one
 * record and the inode table the root, the target and an anchor. */
STM_TEST(fs_rename_over_churn_leaves_one_record) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_rename", 0, &ds, &root);
    STM_ASSERT_OK(bw_create(fs, ds, root, "target", NULL));
    char nm[32];
    for (unsigned i = 0; i < 300u; i++) {
        int l = snprintf(nm, sizeof nm, "target.tmp.%u", i);
        STM_ASSERT_OK(bw_create(fs, ds, root, nm, NULL));
        STM_ASSERT_OK(stm_fs_rename(fs, ds, root, (const uint8_t *)nm,
                                    (uint8_t)l, root,
                                    (const uint8_t *)"target", 6, 0));
        if (i % 50u == 49u) STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(bw_dir_records(fs, ds, root), (size_t)1);
    size_t total = 0, freed = 0;
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_TRUE(total <= 3u);
    STM_ASSERT_TRUE(freed <= 1u);
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)"target", 6,
                                &ino));
    bw_done(fs);
}

/* An ino an unlink retired never comes back, even after a remount
 * re-derives the next ino from the records left. */
STM_TEST(fs_retired_inos_never_come_back_after_a_remount) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_retire", 0, &ds, &root);
    char nm[32];
    uint64_t issued[10];
    for (unsigned i = 0; i < 10u; i++) {
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_create(fs, ds, root, nm, &issued[i]));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t top = 0;
    for (unsigned i = 0; i < 10u; i++)
        if (issued[i] > top) top = issued[i];
    for (unsigned i = 0; i < 10u; i++) {
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_unlink(fs, ds, root, nm));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    fs = bw_remount(fs);
    for (unsigned i = 0; i < 20u; i++) {
        snprintf(nm, sizeof nm, "g%u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(bw_create(fs, ds, root, nm, &ino));
        STM_ASSERT_TRUE(ino >= top);
    }
    bw_done(fs);
}

/* (cy): a snapshot lookup walks the chain one key per probe. With every
 * name on one chain whose head's low byte is 0xff, b sits at head+1,
 * which sorts below the head bytewise; a scan from the head never saw
 * it. */
STM_TEST(fs_snapshot_lookup_walks_a_probe_chain) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_snapchain", 0, &ds, &root);
    stm_dirent_force_hash_for_test(stm_sync_dirent_index(stm_fs_sync(fs)),
                                   true, UINT64_C(0x12345678abcdefff));
    uint64_t b_ino = 0;
    STM_ASSERT_OK(bw_create(fs, ds, root, "a", NULL));
    STM_ASSERT_OK(bw_create(fs, ds, root, "b", &b_ino));
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "a"));
    uint64_t live = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)"b", 1, &live));
    STM_ASSERT_EQ(live, b_ino);
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));

    uint64_t view = 0, got = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)".snaps", 6,
                                &view));
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, view, (const uint8_t *)"s", 1, &view));
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, view, (const uint8_t *)"b", 1, &got));
    STM_ASSERT_EQ(got, tfs_synth_encode(snap, b_ino));
    STM_ASSERT_ERR(stm_fs_lookup(fs, ds, view, (const uint8_t *)"a", 1, &got),
                   STM_ENOENT);
    stm_dirent_force_hash_for_test(stm_sync_dirent_index(stm_fs_sync(fs)),
                                   false, 0);
    bw_done(fs);
}

/* A name an older build put past the last probe is a target like any other: a
 * rename over it lands in the slot it had, and a rename or an unlink that
 * fails after it took the name puts it back. Refused that slot, a rename had
 * already freed the target and could undo nothing: the pool wedged, again
 * after every remount. */
STM_TEST(fs_a_name_past_the_last_probe_is_replaced_and_put_back) {
    enum { OVER_ONE_LINK, OVER_TWO, INSTALL_FAILS, FREE_FAILS, UNLINK_FAILS,
           LEGS };
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_pastlast", 0, &ds, &root);
    stm_dirent_index *didx = stm_sync_dirent_index(stm_fs_sync(fs));
    const uint8_t *x = (const uint8_t *)"x", *y = (const uint8_t *)"y";
    for (int leg = 0; leg < LEGS; leg++) {
        char from[8], to[8], other[8];
        snprintf(from, sizeof from, "f%d", leg);
        snprintf(to, sizeof to, "t%d", leg);
        snprintf(other, sizeof other, "o%d", leg);
        uint64_t d1 = 0, d2 = 0, ix = 0, iy = 0, got = 0;
        STM_ASSERT_OK(stm_fs_mkdir(fs, ds, root, (const uint8_t *)from,
                                   (uint8_t)strlen(from), 0755u, 0, 0, &d1));
        STM_ASSERT_OK(stm_fs_mkdir(fs, ds, root, (const uint8_t *)to,
                                   (uint8_t)strlen(to), 0755u, 0, 0, &d2));
        stm_dirent_force_hash_for_test(didx, true, UINT64_MAX - 1u);
        stm_dirent_take_past_last_for_test(didx, true);
        STM_ASSERT_OK(bw_create(fs, ds, d1, "y", &iy));
        STM_ASSERT_OK(bw_create(fs, ds, d2, "x", &ix));
        stm_dirent_take_past_last_for_test(didx, false);
        const bool linked = leg == OVER_TWO || leg == INSTALL_FAILS;
        if (linked) {
            stm_dirent_force_hash_for_test(didx, false, 0);
            STM_ASSERT_OK(stm_fs_link_by_ino(fs, ds, ix, root,
                                             (const uint8_t *)other,
                                             (uint8_t)strlen(other)));
            stm_dirent_force_hash_for_test(didx, true, UINT64_MAX - 1u);
        }
        if (leg == INSTALL_FAILS)
            stm_fs_fail_next_rename_install_for_test(fs, STM_EIO);
        if (leg == FREE_FAILS || leg == UNLINK_FAILS)
            stm_fs_fail_next_inode_free_for_test(fs, STM_EIO);
        stm_status rc = leg == UNLINK_FAILS
            ? bw_unlink(fs, ds, d2, "x")
            : stm_fs_rename(fs, ds, d1, y, 1, d2, x, 1, 0);
        const bool kept = leg >= INSTALL_FAILS;
        STM_ASSERT_EQ((int)rc, kept ? (int)STM_EIO : (int)STM_OK);
        STM_ASSERT_OK(stm_fs_lookup(fs, ds, d2, x, 1, &got));
        STM_ASSERT_EQ(got, kept ? ix : iy);
        STM_ASSERT_EQ(stm_fs_lookup(fs, ds, d1, y, 1, &got) == STM_OK, kept);
        stm_dirent_slot k = STM_DIRENT_SLOT_EMPTY;
        STM_ASSERT_OK(stm_dirent_slot_for_test(didx, ds, d2, UINT64_MAX - 1u,
                                               &k));
        STM_ASSERT_EQ((int)k, (int)STM_DIRENT_SLOT_LIVE);
        stm_dirent_force_hash_for_test(didx, false, 0);
        if (linked) {
            struct stm_inode_value v = { 0 };
            STM_ASSERT_OK(stm_fs_stat(fs, ds, ix, &v));
            STM_ASSERT_EQ(stm_load_le32(v.si_nlink), kept ? 2u : 1u);
        }
        /* Not wedged, and it commits. */
        STM_ASSERT_OK(bw_create(fs, ds, d1, "after", NULL));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    bw_done(fs);
}

/* (dk): every name a directory takes is listed, one a call, up to the last
 * probe; the next one on that chain is refused and leaves nothing. */
STM_TEST(fs_every_name_taken_near_the_last_probe_is_listed) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_lastprobe", 0, &ds, &root);
    stm_dirent_index *didx = stm_sync_dirent_index(stm_fs_sync(fs));
    stm_dirent_force_hash_for_test(didx, true, 7u);
    STM_ASSERT_OK(bw_create(fs, ds, root, "low", NULL));
    stm_dirent_force_hash_for_test(didx, true, STM_DIRENT_PROBE_LAST - 1u);
    STM_ASSERT_OK(bw_create(fs, ds, root, "a", NULL));
    STM_ASSERT_OK(bw_create(fs, ds, root, "b", NULL));
    STM_ASSERT_ERR(bw_create(fs, ds, root, "c", NULL), STM_ENOSPC);
    STM_ASSERT_ERR(stm_fs_rename(fs, ds, root, (const uint8_t *)"a", 1, root,
                                 (const uint8_t *)"c", 1, 0), STM_ENOSPC);
    char names[64] = { 0 };
    uint64_t cursor = 0;
    for (unsigned calls = 0; calls < 16u; calls++) {
        stm_fs_dirent_entry e;
        size_t got = 0;
        STM_ASSERT_OK(stm_fs_readdir(fs, ds, root, root,
                                     STM_FS_READDIR_FLAG_NO_DOTS, &cursor, &e,
                                     1, &got));
        if (got == 0) break;
        const size_t have = strlen(names);
        snprintf(names + have, sizeof names - have, "%.*s ", (int)e.name_len,
                 (const char *)e.name);
        STM_ASSERT_EQ(e.next_cursor, cursor);
    }
    STM_ASSERT_TRUE(strcmp(names, "low a b ") == 0);
    stm_dirent_force_hash_for_test(didx, false, 0);
    bw_done(fs);
}

/* removexattr of unique names leaves only the attributes still set. */
STM_TEST(fs_removexattr_churn_leaves_no_records) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_xattr", 0, &ds, &root);
    uint64_t ino = 0;
    STM_ASSERT_OK(bw_create(fs, ds, root, "f", &ino));
    char nm[40];
    for (unsigned i = 0; i < 200u; i++) {
        int l = snprintf(nm, sizeof nm, "user.churn-%u", i);
        STM_ASSERT_OK(stm_fs_setxattr(fs, ds, ino, (const uint8_t *)nm,
                                      (uint8_t)l, (const uint8_t *)"v", 1, 0, NULL));
        STM_ASSERT_OK(stm_fs_removexattr(fs, ds, ino, (const uint8_t *)nm,
                                         (uint8_t)l));
        if (i % 50u == 49u) STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    size_t n = 99;
    uint64_t blocks = 0;
    STM_ASSERT_OK(stm_xattr_records_for_ino(
        stm_sync_xattr_index(stm_fs_sync(fs)), ds, ino, &n, &blocks));
    STM_ASSERT_EQ(n, (size_t)0);
    bw_done(fs);
}

struct bw_leftover {
    stm_fs  *fs;
    uint64_t ino;
    int      calls;
};

/* At the cleanup of `ino`, key a dirent record to it: a regular file's
 * cleanup drops none, so it is left over, as a directory's records were
 * under an ino a file reused. */
static void bw_leave_a_record(uint64_t ds, uint64_t ino, void *arg)
{
    struct bw_leftover *l = arg;
    if (ino != l->ino) return;
    l->calls++;
    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
        stm_sync_dirent_index(stm_fs_sync(l->fs)), ds, ino, 77u,
        (const uint8_t *)"ghost", 5, 5, 0, STM_DT_REG, 0));
}

/* A freed inode is retired only once nothing is keyed to it: one with a
 * record left stays FREED, and the create that reuses it clears the
 * record first. A clean free retires (the control, one variable away). */
STM_TEST(fs_a_freed_inode_with_records_left_is_not_retired) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_leftover", 0, &ds, &root);
    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(bw_create(fs, ds, root, "a", &a));
    STM_ASSERT_OK(bw_create(fs, ds, root, "b", &b));
    STM_ASSERT_OK(bw_create(fs, ds, root, "c", &c));
    size_t total = 0, freed = 0;
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_EQ(total, (size_t)4);

    STM_ASSERT_OK(bw_unlink(fs, ds, root, "b"));          /* clean */
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_EQ(total, (size_t)3);
    STM_ASSERT_EQ(freed, (size_t)0);

    struct bw_leftover l = { .fs = fs, .ino = a, .calls = 0 };
    stm_fs_set_free_cleanup_hook_for_test(fs, bw_leave_a_record, &l);
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "a"));
    stm_fs_set_free_cleanup_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_EQ(l.calls, 1);
    STM_ASSERT_EQ(bw_dir_records(fs, ds, a), (size_t)1);
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_EQ(total, (size_t)3);                      /* a stays FREED */
    STM_ASSERT_EQ(freed, (size_t)1);

    uint64_t d = 0;
    STM_ASSERT_OK(bw_create(fs, ds, root, "d", &d));
    STM_ASSERT_EQ(d, a);
    STM_ASSERT_EQ(bw_dir_records(fs, ds, a), (size_t)0);
    bw_done(fs);
}

/* Vote 190: in a dataset of 17 files the reserve keeps the first freed
 * (live 17: a share of 1); two frees later the share is 0 and the third
 * free retires the kept record as its surplus -- unless a record is
 * still keyed to it, when it stays FREED for the create that reuses it.
 * One variable apart. */
static void bw_surplus_shape(const char *pool, bool leave, size_t *total,
                             size_t *freed, size_t *left)
{
    uint64_t ds = 0, root = 0, f1 = 0;
    stm_fs *fs = bw_mount_fresh(pool, 0, &ds, &root);
    char nm[16];
    for (unsigned i = 1; i <= 17u; i++) {
        uint64_t ino = 0;
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_create(fs, ds, root, nm, &ino));
        if (i == 1u) f1 = ino;
    }
    struct bw_leftover l = { .fs = fs, .ino = f1, .calls = 0 };
    if (leave) stm_fs_set_free_cleanup_hook_for_test(fs, bw_leave_a_record, &l);
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "f1"));
    stm_fs_set_free_cleanup_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_EQ(l.calls, leave ? 1 : 0);
    bw_ino_records(fs, ds, total, freed);
    STM_ASSERT_EQ(*total, (size_t)18);                    /* f1 kept */
    STM_ASSERT_EQ(*freed, (size_t)1);
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "f2"));
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "f3"));
    bw_ino_records(fs, ds, total, freed);
    *left = bw_dir_records(fs, ds, f1);
    bw_done(fs);
}

STM_TEST(fs_a_kept_record_goes_once_the_share_shrinks_unless_keyed) {
    size_t total = 0, freed = 0, left = 9;
    bw_surplus_shape("bw_surplus", false, &total, &freed, &left);
    STM_ASSERT_EQ(total, (size_t)15);                     /* f1 retired */
    STM_ASSERT_EQ(freed, (size_t)0);
    STM_ASSERT_EQ(left, (size_t)0);
    bw_surplus_shape("bw_surplus_keyed", true, &total, &freed, &left);
    STM_ASSERT_EQ(total, (size_t)16);                     /* f1 stays */
    STM_ASSERT_EQ(freed, (size_t)1);
    STM_ASSERT_EQ(left, (size_t)1);
}

/* A rollback raises the gen floor past every gen the discarded tree
 * issued, and the tree it scans no longer holds a retired ino's record:
 * c's (ino, gen), retired before the rollback, is not issued again when
 * the rolled-back tree's FREED record for that ino is reused, so a holder
 * of c's handle reads ESTALE, not the new file. */
STM_TEST(fs_a_rollback_never_reissues_a_retired_inos_gen) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_rb_gen", 0, &ds, &root);
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t a = 0, c = 0, d = 0, e = 0;
    STM_ASSERT_OK(bw_create(fs, ds, root, "a", &a));
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "a"));      /* the anchor */
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));
    STM_ASSERT_OK(bw_create(fs, ds, root, "c", &c));
    STM_ASSERT_EQ(c, a);
    struct stm_inode_value v;
    STM_ASSERT_OK(stm_inode_lookup(iidx, ds, c, &v));
    uint64_t c_gen = stm_load_le64(v.si_gen);
    STM_ASSERT_OK(stm_fs_write_if_gen(fs, ds, c, c_gen, 0, "C-SECRET", 8));
    STM_ASSERT_OK(bw_create(fs, ds, root, "d", &d));
    STM_ASSERT_TRUE(d > c);
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "c"));      /* below d: retired */
    size_t total = 0, freed = 0;
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_EQ(total, (size_t)2);                  /* the root and d */
    STM_ASSERT_EQ(freed, (size_t)0);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, ds, snap, false));
    STM_ASSERT_OK(bw_create(fs, ds, root, "e", &e));
    STM_ASSERT_EQ(e, c);                              /* the anchor again */
    STM_ASSERT_OK(stm_inode_lookup(iidx, ds, e, &v));
    uint64_t e_gen = stm_load_le64(v.si_gen);
    STM_ASSERT_TRUE(e_gen > c_gen);
    STM_ASSERT_OK(stm_fs_write_if_gen(fs, ds, e, e_gen, 0, "E-OTHER!", 8));
    char buf[16] = {0};
    size_t got = 0;
    STM_ASSERT_ERR(stm_fs_read_if_gen(fs, ds, c, c_gen, 0, buf, 8, &got),
                   STM_ESTALE);
    bw_done(fs);
}

/* The same for the content version: x lives in the snapshot, is written
 * past it and retired, and the rollback brings back x's older record. Its
 * next write stamps a cvers past every one the retired incarnation had,
 * so no (ino, cvers) a cache may hold names other bytes. */
STM_TEST(fs_a_rollback_never_restamps_a_retired_inos_cvers) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_rb_cvers", 0, &ds, &root);
    uint64_t x = 0, y = 0;
    STM_ASSERT_OK(bw_create(fs, ds, root, "x", &x));
    STM_ASSERT_OK(bw_create(fs, ds, root, "y", &y));
    STM_ASSERT_TRUE(y > x);
    STM_ASSERT_OK(stm_fs_write(fs, ds, x, 0, "x0", 2));
    struct stm_inode_value iv;
    STM_ASSERT_OK(stm_fs_stat(fs, ds, x, &iv));
    uint32_t snap_cvers = stm_load_le32(iv.si_cvers);
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));
    for (int i = 0; i < 12; i++)
        STM_ASSERT_OK(stm_fs_write(fs, ds, x, 0, "x1", 2));
    STM_ASSERT_OK(stm_fs_stat(fs, ds, x, &iv));
    uint32_t top_cvers = stm_load_le32(iv.si_cvers);
    STM_ASSERT_TRUE(top_cvers > snap_cvers + 1u);
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "x"));      /* below y: retired */
    size_t total = 0, freed = 0;
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_EQ(total, (size_t)2);                  /* the root and y */
    /* Every record the rollback's scan reads stays below x's last cvers,
     * so only the retired floor lifts the next stamp past it. */
    STM_ASSERT_OK(stm_fs_stat(fs, ds, y, &iv));
    STM_ASSERT_TRUE(stm_load_le32(iv.si_cvers) < top_cvers);
    STM_ASSERT_OK(stm_fs_stat(fs, ds, root, &iv));
    STM_ASSERT_TRUE(stm_load_le32(iv.si_cvers) < top_cvers);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, ds, snap, false));
    STM_ASSERT_OK(stm_fs_stat(fs, ds, x, &iv));
    STM_ASSERT_EQ(stm_load_le32(iv.si_cvers), snap_cvers);
    STM_ASSERT_OK(stm_fs_write(fs, ds, x, 0, "x2", 2));
    STM_ASSERT_OK(stm_fs_stat(fs, ds, x, &iv));
    STM_ASSERT_TRUE(stm_load_le32(iv.si_cvers) > top_cvers);
    bw_done(fs);
}

/* Vote 189: a create past STM_INODE_INO_MAX answers STM_ENOSPC and adds
 * no name; a FREED record is still reused; the bound holds across a
 * remount, which derives next_ino from the record at the top. */
STM_TEST(fs_a_create_past_the_qid_path_range_answers_enospc) {
    uint64_t ds = 0, root = 0;
    stm_fs *fs = bw_mount_fresh("bw_inomax", 0, &ds, &root);
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(
        stm_sync_inode_index(stm_fs_sync(fs)), ds, STM_INODE_INO_MAX));
    uint64_t a = 0, ino = 0;
    STM_ASSERT_OK(bw_create(fs, ds, root, "a", &a));
    STM_ASSERT_EQ(a, STM_INODE_INO_MAX);
    STM_ASSERT_ERR(bw_create(fs, ds, root, "b", &ino), STM_ENOSPC);
    STM_ASSERT_ERR(stm_fs_lookup(fs, ds, root, (const uint8_t *)"b", 1u,
                                 &ino), STM_ENOENT);
    STM_ASSERT_EQ(bw_dir_records(fs, ds, root), (size_t)1);
    STM_ASSERT_OK(stm_fs_commit(fs));

    fs = bw_remount(fs);
    STM_ASSERT_ERR(bw_create(fs, ds, root, "b", &ino), STM_ENOSPC);
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "a"));
    STM_ASSERT_OK(bw_create(fs, ds, root, "b", &ino));
    STM_ASSERT_EQ(ino, a);                          /* the anchor, reused */
    STM_ASSERT_ERR(bw_create(fs, ds, root, "c", &ino), STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_stats st;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_FALSE(st.wedged);
    bw_done(fs);
}

/* Vote 190: a dataset far along its number space still retires past its
 * reserve. Kept every freed record there (vote 189's retire limit), an
 * emptied dataset A held its records' space and dataset B then made 0
 * files (1274 with A's records retired). */
STM_TEST(fs_an_emptied_dataset_near_the_ino_bound_frees_the_pool) {
    uint64_t ds = 0, root = 0, ds2 = 0, root2 = 0;
    stm_fs *fs = bw_mount_fresh("bw_nearbound", UINT64_C(4) * 1024u * 1024u,
                                &ds, &root);
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "bw2", &ds2));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds2, 0755u, 0, 0, &root2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(
        stm_sync_inode_index(stm_fs_sync(fs)), ds,
        STM_INODE_INO_MAX + 1u - (UINT64_C(1) << 30)));
    stm_status s = STM_OK;
    unsigned made = bw_fill(fs, ds, root, "a", 200000u, &s);
    STM_ASSERT_ERR(s, STM_ENOSPC);
    STM_ASSERT_TRUE(made >= 1000u);
    bw_unlink_all(fs, ds, root, "a", made);
    fs = bw_remount(fs);
    unsigned made2 = bw_fill(fs, ds2, root2, "b", 200000u, &s);
    fprintf(stderr, "    bw near the bound: A made %u and emptied; B made "
            "%u\n", made, made2);
    STM_ASSERT_TRUE(made2 >= made / 5u * 3u);
    bw_done(fs);
}

/* Vote 190: datasets filled to the create refusal and emptied in turn
 * each give their reserve back. Each kept up to a sixteenth of its peak
 * while only its own creates could reuse them, and the fills fell 1269,
 * 1192, 1142, 1005, 962 over five datasets of a 4 MiB area (1268-1272
 * with no reserve). The fills are checked first, then the space, then
 * the records. */
STM_TEST(fs_emptied_datasets_give_their_reserve_back) {
    enum { N = 2 };
    uint64_t ds[N] = {0}, root[N] = {0};
    stm_fs *fs = bw_mount_fresh("bw_seq", UINT64_C(4) * 1024u * 1024u,
                                &ds[0], &root[0]);
    for (unsigned k = 1; k < N; k++) {
        char nm[16];
        snprintf(nm, sizeof nm, "d%u", k);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, nm, &ds[k]));
        STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds[k], 0755u, 0, 0,
                                               &root[k]));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    fs = bw_remount(fs);
    uint64_t base = bw_nodes(fs);
    unsigned made[N];
    uint64_t after[N];
    size_t total[N], freed[N];
    for (unsigned k = 0; k < N; k++) {
        stm_status s = STM_OK;
        char tag[8], nm[32];
        snprintf(tag, sizeof tag, "k%u", k);
        made[k] = bw_fill(fs, ds[k], root[k], tag, 200000u, &s);
        STM_ASSERT_ERR(s, STM_ENOSPC);
        for (unsigned i = 0; i < made[k]; i++) {
            snprintf(nm, sizeof nm, "%s-%u", tag, i);
            STM_ASSERT_OK(bw_unlink(fs, ds[k], root[k], nm));
            if (i % 64u == 63u) STM_ASSERT_OK(stm_fs_commit(fs));
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
        bw_ino_records(fs, ds[k], &total[k], &freed[k]);
        fs = bw_remount(fs);
        after[k] = bw_nodes(fs);
    }
    fprintf(stderr, "    bw seq: base %llu; fills %u %u, nodes after each "
            "%llu %llu, inode records left %zu %zu\n",
            (unsigned long long)base, made[0], made[1],
            (unsigned long long)after[0], (unsigned long long)after[1],
            total[0], total[1]);
    STM_ASSERT_TRUE(made[0] >= 1000u);
    STM_ASSERT_TRUE(made[1] + made[0] / 50u >= made[0]);
    STM_ASSERT_TRUE(after[0] <= base + 1u);
    STM_ASSERT_TRUE(after[1] <= base + 1u);
    STM_ASSERT_EQ(total[0], (size_t)2);             /* root + anchor */
    STM_ASSERT_EQ(total[1], (size_t)2);
    bw_done(fs);
}

/* A freed file whose extents could not be dropped keeps them keyed to
 * its ino, so its record stays FREED (the keyed check counts extents, to
 * one) and the create that reuses the ino drops them; with the drop
 * answering, the record is retired. One variable apart. */
static void bw_fail_extent_count(uint64_t ds, uint64_t ino, void *arg)
{
    (void)ds;
    (void)ino;
    stm_extent_fail_next_count_for_test(arg, STM_EIO);
}

static void bw_extents_shape(const char *pool, bool leave, size_t *freed,
                             size_t *left, bool *reused)
{
    uint64_t ds = 0, root = 0, a = 0, z = 0, b = 0;
    stm_fs *fs = bw_mount_fresh(pool, 0, &ds, &root);
    STM_ASSERT_OK(bw_create(fs, ds, root, "a", &a));
    STM_ASSERT_OK(bw_create(fs, ds, root, "z", &z));    /* a stays below */
    static uint8_t buf[16u * 1024u];
    memset(buf, 0x5A, sizeof buf);
    for (uint64_t k = 0; k < 4u; k++)               /* four runs, holes between */
        STM_ASSERT_OK(stm_fs_write(fs, ds, a, k << 20, buf, sizeof buf));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    size_t e = 0, total = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(eidx, ds, a, &e));
    STM_ASSERT_TRUE(e > 1u);
    if (leave) stm_fs_set_free_cleanup_hook_for_test(fs, bw_fail_extent_count,
                                                     eidx);
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "a"));
    stm_fs_set_free_cleanup_hook_for_test(fs, NULL, NULL);
    bw_ino_records(fs, ds, &total, freed);
    STM_ASSERT_OK(stm_extent_count_for_ino(eidx, ds, a, left));
    STM_ASSERT_OK(bw_create(fs, ds, root, "b", &b));
    *reused = b == a;
    STM_ASSERT_OK(stm_extent_count_for_ino(eidx, ds, a, &e));
    STM_ASSERT_EQ(e, (size_t)0);
    STM_ASSERT_OK(stm_fs_commit(fs));
    bw_done(fs);
}

STM_TEST(fs_a_freed_file_whose_extents_stay_keeps_its_record) {
    size_t freed = 9, left = 9;
    bool reused = true;
    bw_extents_shape("bw_extents_gone", false, &freed, &left, &reused);
    STM_ASSERT_EQ(freed, (size_t)0);                      /* retired */
    STM_ASSERT_EQ(left, (size_t)0);
    STM_ASSERT_FALSE(reused);
    bw_extents_shape("bw_extents_stay", true, &freed, &left, &reused);
    STM_ASSERT_EQ(freed, (size_t)1);                      /* kept FREED */
    STM_ASSERT_TRUE(left > 1u);
    STM_ASSERT_TRUE(reused);
}

/* The surplus holds its record's FREED pin from the keyed check to the
 * retire, the pin a create reusing the ino waits for: a second thread
 * trying it inside that window finds it busy. */
struct bw_pin_probe {
    stm_inode_index *idx;
    uint64_t ds, ino;
    stm_status rc;
    int calls;
};

static void *bw_pin_probe_thread(void *arg)
{
    struct bw_pin_probe *p = arg;
    stm_inode_handle *h = NULL;
    p->rc = stm_inode_pin_freed_try(p->idx, p->ds, p->ino, &h);
    if (p->rc == STM_OK) stm_inode_unpin(p->idx, h);
    return NULL;
}

static void bw_surplus_probe(uint64_t ds, uint64_t ino, void *arg)
{
    struct bw_pin_probe *p = arg;
    p->ds = ds;
    p->ino = ino;
    p->calls++;
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, bw_pin_probe_thread, p), 0);
    STM_ASSERT_EQ(pthread_join(th, NULL), 0);
}

STM_TEST(fs_a_surplus_retire_holds_its_records_pin) {
    uint64_t ds = 0, root = 0, f1 = 0;
    stm_fs *fs = bw_mount_fresh("bw_surplus_pin", 0, &ds, &root);
    char nm[16];
    for (unsigned i = 1; i <= 17u; i++) {
        uint64_t ino = 0;
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_create(fs, ds, root, nm, &ino));
        if (i == 1u) f1 = ino;
    }
    struct bw_pin_probe p = {
        .idx = stm_sync_inode_index(stm_fs_sync(fs)), .rc = STM_EINVAL,
    };
    stm_fs_set_surplus_hook_for_test(fs, bw_surplus_probe, &p);
    for (unsigned i = 1; i <= 3u; i++) {
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_unlink(fs, ds, root, nm));
    }
    stm_fs_set_surplus_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_EQ(p.calls, 1);
    STM_ASSERT_EQ(p.ino, f1);
    STM_ASSERT_ERR(p.rc, STM_EBUSY);
    size_t total = 0, freed = 0;
    bw_ino_records(fs, ds, &total, &freed);
    STM_ASSERT_EQ(total, (size_t)15);                     /* f1 retired */
    STM_ASSERT_EQ(freed, (size_t)0);
    bw_done(fs);
}

/* A surplus record refused once -- its pin busy at the one free that
 * offers it -- is offered again by a later free once no other candidate
 * is left, so an emptied dataset still keeps only root and anchor. The
 * busy pin is the one variable. */
struct bw_holder {
    stm_inode_index *idx;
    uint64_t ds, ino;
    stm_status rc;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int held, release;
};

static void *bw_hold_thread(void *arg)
{
    struct bw_holder *h = arg;
    stm_inode_handle *hd = NULL;
    h->rc = stm_inode_pin_freed_try(h->idx, h->ds, h->ino, &hd);
    pthread_mutex_lock(&h->mu);
    h->held = 1;
    pthread_cond_broadcast(&h->cv);
    while (!h->release) pthread_cond_wait(&h->cv, &h->mu);
    pthread_mutex_unlock(&h->mu);
    if (h->rc == STM_OK) stm_inode_unpin(h->idx, hd);
    return NULL;
}

static size_t bw_refused_once(bool busy)
{
    uint64_t ds = 0, root = 0, inos[21] = {0};
    stm_fs *fs = bw_mount_fresh(busy ? "bw_refused1" : "bw_refused0", 0,
                                &ds, &root);
    char nm[16];
    for (unsigned i = 1; i <= 20u; i++) {
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_create(fs, ds, root, nm, &inos[i]));
    }
    for (unsigned i = 1; i <= 5u; i++) {           /* f1 kept: live 20 */
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_unlink(fs, ds, root, nm));
    }
    size_t t = 0, f = 0;
    bw_ino_records(fs, ds, &t, &f);
    STM_ASSERT_EQ(t, (size_t)17);
    STM_ASSERT_EQ(f, (size_t)1);
    struct bw_holder h = { .idx = stm_sync_inode_index(stm_fs_sync(fs)),
                           .ds = ds, .ino = inos[1], .rc = STM_EINVAL };
    pthread_mutex_init(&h.mu, NULL);
    pthread_cond_init(&h.cv, NULL);
    pthread_t th;
    if (busy) {
        STM_ASSERT_EQ(pthread_create(&th, NULL, bw_hold_thread, &h), 0);
        pthread_mutex_lock(&h.mu);
        while (!h.held) pthread_cond_wait(&h.cv, &h.mu);
        pthread_mutex_unlock(&h.mu);
        STM_ASSERT_OK(h.rc);
    }
    STM_ASSERT_OK(bw_unlink(fs, ds, root, "f6"));  /* share 0: f1 offered */
    if (busy) {
        pthread_mutex_lock(&h.mu);
        h.release = 1;
        pthread_cond_broadcast(&h.cv);
        pthread_mutex_unlock(&h.mu);
        STM_ASSERT_EQ(pthread_join(th, NULL), 0);
        bw_ino_records(fs, ds, &t, &f);
        STM_ASSERT_EQ(f, (size_t)1);               /* f1 stayed, refused */
    }
    for (unsigned i = 7; i <= 20u; i++) {
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(bw_unlink(fs, ds, root, nm));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    bw_ino_records(fs, ds, &t, &f);
    pthread_mutex_destroy(&h.mu);
    pthread_cond_destroy(&h.cv);
    bw_done(fs);
    return t;
}

STM_TEST(fs_a_surplus_refused_once_is_offered_again) {
    STM_ASSERT_EQ(bw_refused_once(false), (size_t)2);
    STM_ASSERT_EQ(bw_refused_once(true), (size_t)2);
}

STM_TEST_MAIN("test_fs_bw")
