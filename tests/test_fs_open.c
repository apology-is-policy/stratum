/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of T0.28: an inode that is open outlives its last name, on
 * every way a name goes, and its last close frees it; what a crash or a
 * failed free left goes with the dataset's next creates and deletes
 * (specs/fid.tla, the open model; specs/inode.tla UnlinkOpen).
 */
#include "tharness.h"
#include "test_fs_common.h"
#include "../src/snapshot/dead_tree.h"

#include <stratum/dirent.h>
#include <stratum/dirent_testing.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/cas.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/inode_testing.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>
#include <stratum/types.h>
#include <stratum/xattr.h>

#include "../src/btree_engine/engine_internal.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    stm_fs  *fs;
    uint64_t ds, root;
} fo;

#define FO_NAME(nm) (const uint8_t *)(nm), (uint8_t)strlen(nm)

static fo fo_up_sized(const char *tag, uint64_t area_bytes, uint64_t bytes)
{
    fo x = { 0 };
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    if (bytes) fopts.device_size_bytes = bytes;
    if (area_bytes) fopts.bootstrap_size_bytes = area_bytes;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &x.fs));
    STM_ASSERT_OK(stm_fs_create_dataset(x.fs, 1, "fo", &x.ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(x.fs, x.ds, 0755u, 0, 0, &x.root));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    return x;
}

static fo fo_up(const char *tag, uint64_t area_bytes)
{
    return fo_up_sized(tag, area_bytes, 0);
}

/* What was open is not after this: to the pool, a crash. */
static void fo_remount(fo *x)
{
    STM_ASSERT_OK(stm_fs_unmount(x->fs));
    stm_fs_mount_opts mopts = rw_mount_opts();
    x->fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &x->fs));
}

static stm_inode_index *fo_iidx(const fo *x)
{
    return stm_sync_inode_index(stm_fs_sync(x->fs));
}

/* Every open was let go of. */
static void fo_down(fo *x)
{
    STM_ASSERT_EQ(stm_inode_handles_for_test(fo_iidx(x)), (size_t)0);
    STM_ASSERT_OK(stm_fs_unmount(x->fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static stm_status fo_create(const fo *x, uint64_t dir, const char *nm,
                            uint64_t *out_ino)
{
    uint64_t ino = 0;
    stm_status s = stm_fs_create_file(x->fs, x->ds, dir, FO_NAME(nm),
                                      0100644u, 0, 0, &ino);
    if (out_ino) *out_ino = ino;
    return s;
}

static stm_status fo_lookup(const fo *x, const char *nm, uint64_t *out_ino)
{
    uint64_t ino = 0;
    stm_status s = stm_fs_lookup(x->fs, x->ds, x->root, FO_NAME(nm), &ino);
    if (out_ino) *out_ino = ino;
    return s;
}

static struct stm_inode_value fo_stat(const fo *x, uint64_t ino)
{
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(x->fs, x->ds, ino, &v));
    return v;
}

static bool fo_is_orphan(const fo *x, uint64_t ino)
{
    struct stm_inode_value v = fo_stat(x, ino);
    bool o = (stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN) != 0u;
    STM_ASSERT_EQ(o, stm_load_le32(v.si_nlink) == 0u);
    return o;
}

/* A file made since may have its number. */
static bool fo_still(const fo *x, uint64_t ino)
{
    struct stm_inode_value v = {0};
    return stm_fs_stat(x->fs, x->ds, ino, &v) == STM_OK &&
           (stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN) != 0u;
}

static bool fo_held(const fo *x, uint64_t ino)
{
    return stm_inode_is_held(fo_iidx(x), x->ds, ino,
                             stm_load_le64(fo_stat(x, ino).si_gen));
}

static void fo_open(const fo *x, uint64_t ino)
{
    struct stm_inode_value v = fo_stat(x, ino), w = {0};
    STM_ASSERT_OK(stm_fs_open_ref(x->fs, x->ds, ino, stm_load_le64(v.si_gen),
                                  &w));
    STM_ASSERT_EQ(stm_load_le64(w.si_ino), ino);
}

static void fo_close(const fo *x, uint64_t ino)
{
    stm_fs_open_unref(x->fs, x->ds, ino);
}

static void fo_assert_gone(const fo *x, uint64_t ino)
{
    struct stm_inode_value v = {0};
    STM_ASSERT_ERR(stm_fs_stat(x->fs, x->ds, ino, &v), STM_ENOENT);
}

static uint8_t fo_byte(uint64_t at, unsigned seed)
{
    return (uint8_t)(at * 131u + (at >> 12) * 7u + seed);
}

static void fo_write(const fo *x, uint64_t ino, uint64_t off, size_t n,
                     unsigned seed)
{
    uint8_t *b = malloc(n);
    STM_ASSERT_TRUE(b != NULL);
    for (size_t i = 0; i < n; i++) b[i] = fo_byte(off + i, seed);
    STM_ASSERT_OK(stm_fs_write(x->fs, x->ds, ino, off, b, n));
    free(b);
}

/* The file holds exactly [0, n) of `seed`'s bytes. */
static void fo_check(const fo *x, uint64_t ds, uint64_t ino, size_t n,
                     unsigned seed)
{
    uint8_t *b = malloc(n + 16u);
    STM_ASSERT_TRUE(b != NULL);
    size_t at = 0, got = 1;
    while (at < n + 16u && got != 0) {
        STM_ASSERT_OK(stm_fs_read(x->fs, ds, ino, at, b + at, n + 16u - at,
                                  &got));
        at += got;
    }
    STM_ASSERT_EQ(at, n);
    size_t bad = 0;
    for (size_t i = 0; i < at; i++) bad += b[i] != fo_byte(i, seed);
    STM_ASSERT_EQ(bad, (size_t)0);
    free(b);
}

static size_t fo_extents(const fo *x, uint64_t ino)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(
        stm_sync_extent_index(stm_fs_sync(x->fs)), x->ds, ino, &n));
    return n;
}

/* The dataset's inode records that are not FREED. */
static size_t fo_live(const fo *x)
{
    size_t total = 0, freed = 0;
    STM_ASSERT_OK(stm_inode_records_for_test(fo_iidx(x), x->ds, &total,
                                             &freed));
    return total - freed;
}

/* An orphan no one holds: the file `nm`, unlinked while open and closed by
 * a free that failed, if `listed`; else by the caller's fo_remount. */
static uint64_t fo_orphan(const fo *x, const char *nm, size_t n, bool listed)
{
    uint64_t ino = 0;
    STM_ASSERT_OK(fo_create(x, x->root, nm, &ino));
    if (n) fo_write(x, ino, 0, n, 1);
    fo_open(x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x->fs, x->ds, x->root, FO_NAME(nm)));
    if (listed) {
        stm_fs_fail_next_inode_free_for_test(x->fs, STM_EIO);
        fo_close(x, ino);
    }
    STM_ASSERT_TRUE(fo_is_orphan(x, ino));
    return ino;
}

/* ------------------------------------------------------------------ */
/* A name goes, the open file stays.                                    */
/* ------------------------------------------------------------------ */

/* SQLite's temporary files: unlinked at once, then written, read back,
 * grown, cut and synced; the last close gives everything back. */
STM_TEST(fs_an_unlinked_open_file_works_until_its_last_close) {
    fo x = fo_up("fo_unlinked", 0);
    uint64_t ino = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    const size_t live = fo_live(&x);
    struct stm_inode_value v0 = fo_stat(&x, ino);
    fo_open(&x, ino);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_ERR(fo_lookup(&x, "t", NULL), STM_ENOENT);
    STM_ASSERT_TRUE(fo_is_orphan(&x, ino));
    struct stm_inode_value v = fo_stat(&x, ino);
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), stm_load_le64(v0.si_gen));
    STM_ASSERT_TRUE(stm_load_le32(v.si_cvers) != stm_load_le32(v0.si_cvers));

    fo_write(&x, ino, 0, 100, 3);                       /* inline */
    fo_check(&x, x.ds, ino, 100, 3);
    fo_write(&x, ino, 100, 300000, 3);                  /* and extents */
    STM_ASSERT_OK(stm_fs_fsync(x.fs, x.ds, ino, NULL));
    fo_check(&x, x.ds, ino, 300100, 3);
    STM_ASSERT_TRUE(fo_extents(&x, ino) > 0u);
    bool replaced = false;
    STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME("user.k"),
                                  (const uint8_t *)"v", 1, 0, &replaced));
    STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, ino, 5000));
    fo_check(&x, x.ds, ino, 5000, 3);
    fo_write(&x, ino, 5000, 200000, 3);
    STM_ASSERT_OK(stm_fs_commit(x.fs));

    fo_close(&x, ino);
    fo_check(&x, x.ds, ino, 205000, 3);                 /* one is left */
    fo_close(&x, ino);
    fo_assert_gone(&x, ino);
    STM_ASSERT_EQ(fo_live(&x), live - 1u);
    STM_ASSERT_EQ(fo_extents(&x, ino), (size_t)0);
    uint32_t need = 0;
    STM_ASSERT_ERR(stm_xattr_get(stm_sync_xattr_index(stm_fs_sync(x.fs)),
                                 x.ds, ino, FO_NAME("user.k"), NULL, 0, &need),
                   STM_ENODATA);
    fo_down(&x);
}

/* The space comes back as an unlink's does. */
STM_TEST(fs_the_last_close_gives_the_space_back) {
    fo x = fo_up("fo_space", 0);
    uint64_t ino = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "big", &ino));
    stm_fs_stats st0, st1, st2;
    STM_ASSERT_OK(stm_fs_stats_get(x.fs, &st0));
    fo_write(&x, ino, 0, 2u * 1024u * 1024u, 5);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("big")));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_stats_get(x.fs, &st1));
    STM_ASSERT_TRUE(st1.data_allocated_blocks >= st0.data_allocated_blocks + 512u);
    fo_close(&x, ino);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_stats_get(x.fs, &st2));
    STM_ASSERT_EQ(st2.data_allocated_blocks, st0.data_allocated_blocks);
    fo_down(&x);
}

STM_TEST(fs_an_open_file_with_another_name_keeps_it) {
    fo x = fo_up("fo_link", 0);
    uint64_t ino = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "a", &ino));
    fo_write(&x, ino, 0, 9000, 2);
    STM_ASSERT_OK(stm_fs_link(x.fs, x.ds, x.root, FO_NAME("a"), x.root,
                              FO_NAME("b")));
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    STM_ASSERT_FALSE(fo_is_orphan(&x, ino));
    fo_close(&x, ino);
    STM_ASSERT_FALSE(fo_is_orphan(&x, ino));
    fo_check(&x, x.ds, ino, 9000, 2);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("b")));
    fo_assert_gone(&x, ino);
    fo_down(&x);
}

/* A file whose names are gone gets no new one, and nothing answers for the
 * name it had. */
STM_TEST(fs_an_unlinked_open_file_takes_no_new_name) {
    fo x = fo_up("fo_relink", 0);
    uint64_t ino = fo_orphan(&x, "t", 9000, /*listed=*/false);
    struct stm_inode_value v = fo_stat(&x, ino), rv = fo_stat(&x, x.root);
    STM_ASSERT_ERR(stm_fs_link_by_ino_if_gen(
                       x.fs, x.ds, ino, stm_load_le64(v.si_gen), x.root,
                       stm_load_le64(rv.si_gen), FO_NAME("again")),
                   STM_ENOENT);
    STM_ASSERT_ERR(fo_lookup(&x, "again", NULL), STM_ENOENT);
    uint64_t other = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &other));
    STM_ASSERT_NE(other, ino);
    fo_check(&x, x.ds, ino, 9000, 1);
    fo_close(&x, ino);
    fo_assert_gone(&x, ino);
    STM_ASSERT_FALSE(fo_is_orphan(&x, other));
    fo_down(&x);
}

STM_TEST(fs_a_file_renamed_over_while_open_stays) {
    fo x = fo_up("fo_over", 0);
    uint64_t src = 0, dst = 0, found = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "new", &src));
    STM_ASSERT_OK(fo_create(&x, x.root, "conf", &dst));
    fo_write(&x, src, 0, 40000, 7);
    fo_write(&x, dst, 0, 50000, 8);
    fo_open(&x, dst);
    struct stm_inode_value v0 = fo_stat(&x, dst);
    STM_ASSERT_OK(stm_fs_rename(x.fs, x.ds, x.root, FO_NAME("new"), x.root,
                                FO_NAME("conf"), 0));
    STM_ASSERT_OK(fo_lookup(&x, "conf", &found));
    STM_ASSERT_EQ(found, src);
    STM_ASSERT_TRUE(fo_is_orphan(&x, dst));
    struct stm_inode_value v = fo_stat(&x, dst);
    STM_ASSERT_TRUE(stm_load_le32(v.si_cvers) != stm_load_le32(v0.si_cvers));
    fo_write(&x, dst, 50000, 1000, 8);
    fo_check(&x, x.ds, dst, 51000, 8);
    fo_close(&x, dst);
    fo_assert_gone(&x, dst);
    fo_check(&x, x.ds, src, 40000, 7);
    fo_down(&x);
}

/* A dst with another name loses a link, which its ctime and content
 * version say. Across directories, each name with another behind it in its
 * probe chain, so both leave a tombstone: the most records a rename
 * writes, all admitted (the suite's admission check). */
STM_TEST(fs_a_file_renamed_over_stamps_the_link_it_loses) {
    fo x = fo_up("fo_over_link", 0);
    uint64_t src = 0, dst = 0, d = 0;
    stm_dirent_index *didx = stm_sync_dirent_index(stm_fs_sync(x.fs));
    stm_dirent_force_hash_for_test(didx, true, UINT64_C(0x12345678abcdefff));
    STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, x.root, FO_NAME("d"), 0755u, 0, 0,
                               &d));
    STM_ASSERT_OK(fo_create(&x, d, "new", &src));
    STM_ASSERT_OK(fo_create(&x, d, "behind", NULL));
    STM_ASSERT_OK(fo_create(&x, x.root, "conf", &dst));
    STM_ASSERT_OK(stm_fs_link(x.fs, x.ds, x.root, FO_NAME("conf"), x.root,
                              FO_NAME("keep")));
    struct stm_inode_value v0 = fo_stat(&x, dst);
    STM_ASSERT_OK(stm_fs_commit(x.fs));         /* no other op's to spare */
    STM_ASSERT_OK(stm_fs_rename(x.fs, x.ds, d, FO_NAME("new"), x.root,
                                FO_NAME("conf"), 0));
    struct stm_inode_value v = fo_stat(&x, dst);
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), 1u);
    STM_ASSERT_TRUE(stm_load_le32(v.si_cvers) != stm_load_le32(v0.si_cvers));
    STM_ASSERT_TRUE(
        stm_load_le64(v.si_ctime_sec) > stm_load_le64(v0.si_ctime_sec) ||
        (stm_load_le64(v.si_ctime_sec) == stm_load_le64(v0.si_ctime_sec) &&
         stm_load_le32(v.si_ctime_nsec) > stm_load_le32(v0.si_ctime_nsec)));
    stm_dirent_force_hash_for_test(didx, false, 0);
    fo_down(&x);
}

/* A rename that fails after it took dst's last name gives it back, whole,
 * to an open file as to a hard-linked one. */
static void fo_rollback_leg(const char *tag, bool at_install)
{
    fo x = fo_up(tag, 0);
    uint64_t src = 0, dst = 0, found = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "new", &src));
    STM_ASSERT_OK(fo_create(&x, x.root, "conf", &dst));
    fo_write(&x, dst, 0, 50000, 8);
    fo_open(&x, dst);
    if (at_install) stm_fs_fail_next_rename_install_for_test(x.fs, STM_EIO);
    else            stm_fs_fail_next_rename_src_drop_for_test(x.fs, STM_EIO);
    STM_ASSERT_ERR(stm_fs_rename(x.fs, x.ds, x.root, FO_NAME("new"), x.root,
                                 FO_NAME("conf"), 0),
                   STM_EIO);
    STM_ASSERT_OK(fo_lookup(&x, "conf", &found));
    STM_ASSERT_EQ(found, dst);
    STM_ASSERT_OK(fo_lookup(&x, "new", &found));
    STM_ASSERT_EQ(found, src);
    STM_ASSERT_FALSE(fo_is_orphan(&x, dst));
    fo_close(&x, dst);
    fo_check(&x, x.ds, dst, 50000, 8);
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));    /* not wedged */
    fo_check(&x, x.ds, dst, 50000, 8);
    fo_down(&x);
}

STM_TEST(fs_a_rename_undone_at_its_install_names_the_open_dst_again) {
    fo_rollback_leg("fo_rb_install", true);
}

STM_TEST(fs_a_rename_undone_at_its_src_names_the_open_dst_again) {
    fo_rollback_leg("fo_rb_src", false);
}

/* A directory removed while it is open: stat works, every name op in it
 * answers that it is gone (and not "try again"), its last close frees it. */
STM_TEST(fs_a_directory_removed_while_open_takes_no_entry) {
    fo x = fo_up("fo_dir", 0);
    uint64_t d = 0, f = 0, ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, x.root, FO_NAME("d"), 0755u, 0, 0,
                               &d));
    STM_ASSERT_OK(fo_create(&x, d, "was", NULL));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, d, FO_NAME("was")));
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    const size_t live = fo_live(&x);
    fo_open(&x, d);
    STM_ASSERT_OK(stm_fs_rmdir(x.fs, x.ds, x.root, FO_NAME("d")));
    STM_ASSERT_TRUE(fo_is_orphan(&x, d));

    STM_ASSERT_ERR(fo_create(&x, d, "n", NULL), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_mkdir(x.fs, x.ds, d, FO_NAME("n"), 0755u, 0, 0,
                                &ino), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_symlink(x.fs, x.ds, d, FO_NAME("n"),
                                  (const uint8_t *)"t", 1, 0, 0, &ino),
                   STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_link(x.fs, x.ds, x.root, FO_NAME("f"), d,
                               FO_NAME("n")), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_rename(x.fs, x.ds, x.root, FO_NAME("f"), d,
                                 FO_NAME("n"), 0), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_rename(x.fs, x.ds, d, FO_NAME("n"), x.root,
                                 FO_NAME("g"), 0), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_unlink(x.fs, x.ds, d, FO_NAME("n")), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_lookup(x.fs, x.ds, d, FO_NAME("n"), &ino),
                   STM_ENOENT);
    uint64_t anon = 0;
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &anon));
    STM_ASSERT_ERR(stm_fs_linkat_anon(x.fs, x.ds, anon, d, FO_NAME("n")),
                   STM_ENOENT);
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, anon));

    fo_close(&x, d);
    fo_assert_gone(&x, d);
    STM_ASSERT_EQ(fo_live(&x), live - 1u);
    STM_ASSERT_EQ(fo_lookup(&x, "f", &ino), STM_OK);
    STM_ASSERT_EQ(ino, f);
    fo_down(&x);
}

/* An anonymous file (O_TMPFILE) that somebody else has open outlives its
 * creator; the creator alone frees it at once. */
STM_TEST(fs_an_anonymous_file_open_elsewhere_outlives_its_creator) {
    fo x = fo_up("fo_anon", 0);
    uint64_t a = 0;
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &a));
    fo_write(&x, a, 0, 20000, 4);
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));    /* sweeps nothing */
    fo_check(&x, x.ds, a, 20000, 4);
    fo_open(&x, a);
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, a));
    fo_check(&x, x.ds, a, 20000, 4);
    fo_close(&x, a);
    fo_assert_gone(&x, a);

    /* Closed first, then the creator's end. */
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &a));
    fo_open(&x, a);
    fo_close(&x, a);
    STM_ASSERT_TRUE(fo_is_orphan(&x, a));
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, a));
    fo_assert_gone(&x, a);

    /* A holder gone as soon as the creator's free has met it. */
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &a));
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EBUSY);
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, a));
    fo_assert_gone(&x, a);

    /* A creator whose free fails still holds it. */
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &a));
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    STM_ASSERT_ERR(stm_fs_unlink_anon(x.fs, x.ds, a), STM_EIO);
    STM_ASSERT_TRUE(fo_held(&x, a));
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, a));
    fo_assert_gone(&x, a);

    /* Named, unlinked while open, closed. */
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &a));
    fo_open(&x, a);
    STM_ASSERT_OK(stm_fs_linkat_anon(x.fs, x.ds, a, x.root, FO_NAME("n")));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("n")));
    STM_ASSERT_TRUE(fo_is_orphan(&x, a));
    fo_close(&x, a);
    fo_assert_gone(&x, a);
    fo_down(&x);
}

typedef struct {
    const fo         *x;
    uint64_t          ino;
    stm_inode_handle *h;
    uint32_t          refuse;
} fo_fresh;

/* Has the fresh child's pin be found taken, and what the create then asks
 * the pool for refused. */
static void fo_fresh_hook(uint64_t ino, bool busy, void *arg)
{
    fo_fresh *f = arg;
    if (!busy && f->ino == 0u) {
        f->ino = ino;
        STM_ASSERT_OK(stm_inode_pin(fo_iidx(f->x), f->x->ds, ino, &f->h));
    } else if (busy) {
        stm_inode_unpin(fo_iidx(f->x), f->h);
        stm_fs_refuse_ops_for_test(f->x->fs, f->refuse);
    }
}

/* An anonymous create that fails, and whose own free fails too, leaves an
 * orphan no caller knows of: the sweep's. */
STM_TEST(fs_an_anonymous_create_that_fails_leaves_no_hold) {
    fo x = fo_up("fo_anon_fail", 0);
    const size_t base = fo_live(&x);
    uint64_t a = 9;
    /* The create and its free; and the sweep's free: it is listed. */
    fo_fresh f = { .x = &x, .refuse = 3u };
    stm_fs_set_fresh_pin_hook_for_test(x.fs, fo_fresh_hook, &f);
    STM_ASSERT_ERR(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &a), STM_ENOSPC);
    stm_fs_refuse_ops_for_test(x.fs, 0u);
    STM_ASSERT_EQ(a, (uint64_t)0);
    STM_ASSERT_TRUE(fo_is_orphan(&x, f.ino));
    STM_ASSERT_FALSE(fo_held(&x, f.ino));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
    fo_assert_gone(&x, f.ino);
    STM_ASSERT_EQ(fo_live(&x), base + 1u);

    /* Swept at once, it makes the room its create had not. */
    f = (fo_fresh){ .x = &x, .refuse = 2u };
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &a));
    stm_fs_set_fresh_pin_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_NE(f.ino, (uint64_t)0);
    STM_ASSERT_EQ(fo_live(&x), base + 2u);
    STM_ASSERT_TRUE(fo_held(&x, a));
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, a));
    STM_ASSERT_EQ(fo_live(&x), base + 1u);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));

    /* Given up over what the number's last file left behind. */
    const uint64_t was = a;
    stm_fs_fail_next_reused_ino_drop_for_test(x.fs, STM_EIO);
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    STM_ASSERT_ERR(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &a), STM_EIO);
    STM_ASSERT_TRUE(fo_is_orphan(&x, was));
    STM_ASSERT_FALSE(fo_held(&x, was));
    STM_ASSERT_OK(fo_create(&x, x.root, "y", NULL));
    STM_ASSERT_FALSE(fo_still(&x, was));
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

/* Polls `*done` for `ms` milliseconds; what it is then. */
static bool fo_wait(const atomic_bool *done, unsigned ms)
{
    for (unsigned i = 0; i < ms && !atomic_load(done); i++) usleep(1000);
    return atomic_load(done);
}

typedef struct {
    const fo  *x;
    pthread_t  t;
    uint64_t   ino, gen;        /* what the create that fails gives up */
    uint64_t   other;           /* what the other one made */
    stm_status s;
    bool       ran, taken;
} fo_abandon;

static void *fo_abandon_other(void *arg)
{
    fo_abandon *a = arg;
    a->s = stm_fs_create_anon(a->x->fs, a->x->ds, 0600u, 0, 0, &a->other);
    return NULL;
}

/* Returns once the number is another creator's, who waits for its pin. */
static void fo_abandon_hook(uint64_t ino, uint64_t gen, void *arg)
{
    fo_abandon *a = arg;
    if (a->ran) return;
    a->ran = true;
    a->ino = ino;
    a->gen = gen;
    STM_ASSERT_EQ(pthread_create(&a->t, NULL, fo_abandon_other, a), 0);
    for (unsigned i = 0; i < 5000u && !a->taken; i++) {
        uint64_t now = 0;
        a->taken = stm_inode_anon_gen(fo_iidx(a->x), a->x->ds, ino, &now) &&
                   now != gen;
        if (!a->taken) usleep(1000);
    }
}

/* An anonymous create that gives up may find its number another creator's
 * already: that one's hold is not its to end, nor its file the sweep's. */
STM_TEST(fs_a_create_that_gives_up_ends_its_own_hold_only) {
    fo x = fo_up("fo_abandon", 0);
    uint64_t was = 0, none = 9;
    STM_ASSERT_OK(fo_create(&x, x.root, "was", &was));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("was")));
    fo_abandon a = { .x = &x };
    stm_fs_set_anon_abandon_hook_for_test(x.fs, fo_abandon_hook, &a);
    stm_fs_fail_next_reused_ino_drop_for_test(x.fs, STM_EIO);
    STM_ASSERT_ERR(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &none), STM_EIO);
    STM_ASSERT_TRUE(a.ran);
    STM_ASSERT_EQ(pthread_join(a.t, NULL), 0);
    stm_fs_set_anon_abandon_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_EQ(a.ino, was);
    STM_ASSERT_TRUE(a.taken);
    STM_ASSERT_OK(a.s);
    STM_ASSERT_EQ(a.other, was);
    STM_ASSERT_TRUE(fo_held(&x, was));
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_write(&x, was, 0, 20000, 4);
    STM_ASSERT_OK(fo_create(&x, x.root, "a", NULL));
    STM_ASSERT_OK(fo_create(&x, x.root, "b", NULL));
    fo_check(&x, x.ds, was, 20000, 4);
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, was));
    fo_assert_gone(&x, was);
    fo_down(&x);
}

/* linkat_anon names what its caller made, and no other orphan: a file whose
 * last name went gets no new one, and it may be a directory, which the name
 * would call a file. */
STM_TEST(fs_only_its_creator_names_an_orphan) {
    fo x = fo_up("fo_linkat", 0);
    uint64_t o[3], a = 0;
    STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, x.root, FO_NAME("d"), 0755u, 0, 0,
                               &o[0]));
    STM_ASSERT_OK(stm_fs_symlink(x.fs, x.ds, x.root, FO_NAME("l"),
                                 (const uint8_t *)"t", 1, 0, 0, &o[1]));
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &o[2]));
    for (unsigned i = 0; i < 3u; i++) fo_open(&x, o[i]);
    STM_ASSERT_OK(stm_fs_rmdir(x.fs, x.ds, x.root, FO_NAME("d")));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("l")));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("f")));
    for (unsigned i = 0; i < 3u; i++) {
        STM_ASSERT_ERR(stm_fs_linkat_anon(x.fs, x.ds, o[i], x.root,
                                          FO_NAME("back")),
                       STM_EINVAL);
        STM_ASSERT_TRUE(fo_is_orphan(&x, o[i]));
        STM_ASSERT_ERR(fo_lookup(&x, "back", NULL), STM_ENOENT);
        fo_close(&x, o[i]);
        fo_assert_gone(&x, o[i]);
    }
    /* An anonymous one is its creator's; after a crash it has none. */
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &a));
    fo_remount(&x);
    STM_ASSERT_ERR(stm_fs_linkat_anon(x.fs, x.ds, a, x.root, FO_NAME("back")),
                   STM_EINVAL);
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, a));
    fo_assert_gone(&x, a);
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &a));
    STM_ASSERT_OK(stm_fs_linkat_anon(x.fs, x.ds, a, x.root, FO_NAME("back")));
    STM_ASSERT_FALSE(fo_is_orphan(&x, a));
    fo_down(&x);
}

/* A create that opens holds the file before its name can be unlinked. */
STM_TEST(fs_create_open_holds_what_it_made) {
    fo x = fo_up("fo_creat", 0);
    struct stm_inode_value rv = fo_stat(&x, x.root), v = {0};
    uint64_t ino = 0, again = 0;
    STM_ASSERT_OK(stm_fs_create_open_if_gen(
        x.fs, x.ds, x.root, stm_load_le64(rv.si_gen), FO_NAME("c"), 0100600u,
        0, 0, &ino, &v));
    STM_ASSERT_TRUE(fo_held(&x, ino));
    STM_ASSERT_ERR(stm_fs_create_open_if_gen(
                       x.fs, x.ds, x.root, stm_load_le64(rv.si_gen),
                       FO_NAME("c"), 0100600u, 0, 0, &again, &v),
                   STM_EEXIST);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("c")));
    STM_ASSERT_TRUE(fo_is_orphan(&x, ino));
    fo_close(&x, ino);                                  /* the only hold */
    fo_assert_gone(&x, ino);
    STM_ASSERT_OK(fo_create(&x, x.root, "p", &ino));
    STM_ASSERT_FALSE(fo_held(&x, ino));
    fo_down(&x);
}

/* A snapshot's file opens and closes, and nobody counts: no unlink reaches
 * it. */
STM_TEST(fs_a_snapshots_file_opens_uncounted) {
    fo x = fo_up("fo_snapview", 0);
    uint64_t ino = 0, snap = 0, view = 0, got = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "a", &ino));
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(fo_lookup(&x, ".snaps", &view));
    STM_ASSERT_OK(stm_fs_lookup(x.fs, x.ds, view, FO_NAME("s"), &view));
    STM_ASSERT_OK(stm_fs_lookup(x.fs, x.ds, view, FO_NAME("a"), &got));
    STM_ASSERT_NE(got, ino);
    struct stm_inode_value v = {0};
    uint64_t gen = stm_load_le64(fo_stat(&x, got).si_gen);
    STM_ASSERT_ERR(stm_fs_open_ref(x.fs, x.ds, got, gen + 1u, &v), STM_ESTALE);
    STM_ASSERT_OK(stm_fs_open_ref(x.fs, x.ds, got, gen, &v));
    STM_ASSERT_EQ(stm_inode_handles_for_test(fo_iidx(&x)), (size_t)0);
    fo_close(&x, got);
    STM_ASSERT_OK(stm_fs_stat(x.fs, x.ds, got, &v));
    fo_down(&x);
}

/* The lockless read of an open or a close can find the tree busy: the open
 * reads again under the lock, and the close leaves the reading to the
 * free. */
STM_TEST(fs_an_open_and_a_close_beside_a_busy_tree) {
    fo x = fo_up("fo_busy", 0);
    uint64_t ino = 0;
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(fo_create(&x, x.root, "a", &ino));
    fo_write(&x, ino, 0, 20000, 1);
    uint64_t gen = stm_load_le64(fo_stat(&x, ino).si_gen);
    atomic_store(&eng_test_lookup_busy_countdown, -2);
    stm_status s = stm_fs_open_ref(x.fs, x.ds, ino, gen, &v);
    stm_status e = stm_fs_open_ref(x.fs, x.ds, ino, gen + 1u, &v);
    atomic_store(&eng_test_lookup_busy_countdown, -1);
    STM_ASSERT_OK(s);
    STM_ASSERT_ERR(e, STM_ESTALE);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    fo_check(&x, x.ds, ino, 20000, 1);
    atomic_store(&eng_test_lookup_busy_countdown, -2);
    fo_close(&x, ino);
    atomic_store(&eng_test_lookup_busy_countdown, -1);
    fo_assert_gone(&x, ino);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));

    /* A named one's: the free finds the name, and nothing to do. */
    STM_ASSERT_OK(fo_create(&x, x.root, "b", &ino));
    fo_open(&x, ino);
    atomic_store(&eng_test_lookup_busy_countdown, -2);
    fo_close(&x, ino);
    atomic_store(&eng_test_lookup_busy_countdown, -1);
    STM_ASSERT_FALSE(fo_is_orphan(&x, ino));
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

/* A refused open leaves nothing held. */
STM_TEST(fs_open_ref_refuses_another_incarnation_and_no_file) {
    fo x = fo_up("fo_refuse", 0);
    uint64_t ino = 0;
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(fo_create(&x, x.root, "a", &ino));
    uint64_t gen = stm_load_le64(fo_stat(&x, ino).si_gen);
    STM_ASSERT_ERR(stm_fs_open_ref(x.fs, x.ds, ino, gen + 1u, &v), STM_ESTALE);
    STM_ASSERT_ERR(stm_fs_open_ref(x.fs, x.ds, 9999u, 0, &v), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_open_ref(x.fs, x.ds, 0, 0, &v), STM_EINVAL);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    fo_assert_gone(&x, ino);
    STM_ASSERT_ERR(stm_fs_open_ref(x.fs, x.ds, ino, gen, &v), STM_ENOENT);
    fo_down(&x);
}

/* ------------------------------------------------------------------ */
/* An open or a close between an unlink's judgment and its record write. */
/* ------------------------------------------------------------------ */

typedef struct {
    const fo *x;
    uint64_t  ino, gen;
    bool      open;             /* open it; else close it */
    unsigned  calls;
    bool      frees;
} fo_judged;

static void fo_judged_hook(uint64_t ds, uint64_t ino, bool frees, void *arg)
{
    fo_judged *j = arg;
    if (ds != j->x->ds || ino != j->ino) return;
    j->calls++;
    j->frees = frees;
    struct stm_inode_value v = {0};
    if (j->open) STM_ASSERT_OK(stm_fs_open_ref(j->x->fs, ds, ino, j->gen, &v));
    else         stm_fs_open_unref(j->x->fs, ds, ino);
}

static void fo_judged_leg(const char *tag, bool open, bool over)
{
    fo x = fo_up(tag, 0);
    uint64_t ino = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "a", &ino));
    STM_ASSERT_OK(fo_create(&x, x.root, "b", NULL));
    fo_write(&x, ino, 0, 30000, 6);
    /* Many records: a free the op did not claim for would show. */
    for (unsigned i = 0; i < 60u; i++) {
        char k[16];
        bool replaced = false;
        snprintf(k, sizeof k, "user.k%u", i);
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME(k),
                                      (const uint8_t *)"v", 1, 0, &replaced));
    }
    if (!open) fo_open(&x, ino);
    fo_judged j = { .x = &x, .ino = ino, .open = open,
                    .gen = stm_load_le64(fo_stat(&x, ino).si_gen) };
    stm_fs_set_unlink_judged_hook_for_test(x.fs, fo_judged_hook, &j);
    if (over)
        STM_ASSERT_OK(stm_fs_rename(x.fs, x.ds, x.root, FO_NAME("b"), x.root,
                                    FO_NAME("a"), 0));
    else
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    stm_fs_set_unlink_judged_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_EQ(j.calls, 1u);
    STM_ASSERT_EQ(j.frees, open);               /* judged the other way */
    if (open) {
        STM_ASSERT_TRUE(fo_is_orphan(&x, ino));
        fo_check(&x, x.ds, ino, 30000, 6);
        fo_close(&x, ino);
    }
    /* Closed in between: an orphan the op's own sweep takes. */
    fo_assert_gone(&x, ino);
    STM_ASSERT_EQ(fo_extents(&x, ino), (size_t)0);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

STM_TEST(fs_a_file_opened_as_its_unlink_is_judged_stays) {
    fo_judged_leg("fo_j_open", true, false);
}

STM_TEST(fs_a_file_closed_as_its_unlink_is_judged_goes) {
    fo_judged_leg("fo_j_close", false, false);
}

STM_TEST(fs_a_file_opened_as_its_rename_over_is_judged_stays) {
    fo_judged_leg("fo_j_open_r", true, true);
}

STM_TEST(fs_a_file_closed_as_its_rename_over_is_judged_goes) {
    fo_judged_leg("fo_j_close_r", false, true);
}

/* ------------------------------------------------------------------ */
/* What a crash, or a free that failed, leaves.                         */
/* ------------------------------------------------------------------ */

STM_TEST(fs_what_a_crash_left_goes_with_the_next_creates) {
    fo x = fo_up("fo_crash", 0);
    uint64_t o[5], anon = 0, ds2 = 0, root2 = 0, ino = 0;
    char nm[8];
    for (unsigned i = 0; i < 5u; i++) {
        snprintf(nm, sizeof nm, "o%u", i);
        o[i] = fo_orphan(&x, nm, i == 0u ? 20000u : 0u, /*listed=*/false);
    }
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &anon));
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &ino));
    STM_ASSERT_OK(stm_fs_create_dataset(x.fs, 1, "other", &ds2));
    STM_ASSERT_OK(stm_fs_init_dataset_root(x.fs, ds2, 0755u, 0, 0, &root2));
    const size_t live = fo_live(&x);            /* root, f, 5, anon */
    STM_ASSERT_EQ(live, (size_t)8);

    fo_remount(&x);
    /* Neither the mount, nor a read or a write, nor another dataset's
     * create touches them. */
    STM_ASSERT_OK(fo_lookup(&x, "f", &ino));
    fo_check(&x, x.ds, o[0], 20000, 1);
    fo_write(&x, ino, 0, 5000, 2);
    uint64_t i2 = 0;
    STM_ASSERT_OK(stm_fs_create_file(x.fs, ds2, root2, FO_NAME("g"), 0100644u,
                                     0, 0, &i2));
    STM_ASSERT_EQ(fo_live(&x), live);

    /* Two a time: after a create (which adds one), an unlink of a file
     * that stays by another name, a rename, a mkdir, a symlink, an rmdir. */
    STM_ASSERT_OK(fo_create(&x, x.root, "g", NULL));
    STM_ASSERT_EQ(fo_live(&x), live + 1u - 2u);
    STM_ASSERT_OK(stm_fs_rename(x.fs, x.ds, x.root, FO_NAME("g"), x.root,
                                FO_NAME("h"), 0));
    STM_ASSERT_EQ(fo_live(&x), live + 1u - 4u);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("h")));
    STM_ASSERT_EQ(fo_live(&x), (size_t)2);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    for (unsigned i = 0; i < 5u; i++) fo_assert_gone(&x, o[i]);
    fo_assert_gone(&x, anon);
    fo_check(&x, x.ds, ino, 5000, 2);
    fo_down(&x);
}

STM_TEST(fs_mkdir_symlink_and_rmdir_sweep_too) {
    fo x = fo_up("fo_sweepers", 0);
    uint64_t d = 0, l = 0, o = 0;
    o = fo_orphan(&x, "a", 0, /*listed=*/true);
    STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, x.root, FO_NAME("d"), 0755u, 0, 0,
                               &d));
    fo_assert_gone(&x, o);
    o = fo_orphan(&x, "b", 0, /*listed=*/true);
    STM_ASSERT_OK(stm_fs_rmdir(x.fs, x.ds, x.root, FO_NAME("d")));
    fo_assert_gone(&x, o);
    o = fo_orphan(&x, "c", 0, /*listed=*/true);
    STM_ASSERT_OK(stm_fs_symlink(x.fs, x.ds, x.root, FO_NAME("l"),
                                 (const uint8_t *)"t", 1, 0, 0, &l));
    fo_assert_gone(&x, o);
    fo_down(&x);
}

/* A free that fails at the last close leaves the file whole; the next
 * create frees it, and one that fails there stays listed. */
STM_TEST(fs_a_last_close_whose_free_fails_is_made_good_later) {
    fo x = fo_up("fo_late", 0);
    uint64_t o = fo_orphan(&x, "t", 20000, /*listed=*/true);
    fo_check(&x, x.ds, o, 20000, 1);
    STM_ASSERT_TRUE(stm_inode_left_any(fo_iidx(&x)));
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    STM_ASSERT_OK(fo_create(&x, x.root, "a", NULL));
    fo_check(&x, x.ds, o, 20000, 1);
    STM_ASSERT_TRUE(stm_inode_left_any(fo_iidx(&x)));
    STM_ASSERT_OK(fo_create(&x, x.root, "b", NULL));
    fo_assert_gone(&x, o);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));

    /* Opened again before the sweep: the sweep leaves it to that close. */
    o = fo_orphan(&x, "t", 20000, /*listed=*/true);
    fo_open(&x, o);
    STM_ASSERT_OK(fo_create(&x, x.root, "c", NULL));
    fo_check(&x, x.ds, o, 20000, 1);
    fo_close(&x, o);
    fo_assert_gone(&x, o);
    fo_down(&x);
}

/* Whatever a free fails of, the orphan it could not take is listed. For want
 * of room, it is tried again after a commit: nothing else makes any. */
STM_TEST(fs_an_orphan_no_free_could_take_stays_listed) {
    fo x = fo_up("fo_stays", 0);
    static const stm_status why[] = { STM_ENOSPC, STM_ECORRUPT, STM_EIO,
                                      STM_ENOMEM };
    for (unsigned i = 0; i < sizeof why / sizeof why[0]; i++) {
        uint64_t o = fo_orphan(&x, "t", 20000, /*listed=*/true);
        stm_fs_fail_next_inode_free_for_test(x.fs, why[i]);
        STM_ASSERT_OK(fo_create(&x, x.root, "a", NULL));
        fo_check(&x, x.ds, o, 20000, 1);
        STM_ASSERT_TRUE(stm_inode_left_any(fo_iidx(&x)));
        if (why[i] == STM_ENOSPC) {
            STM_ASSERT_OK(fo_create(&x, x.root, "b", NULL));
            STM_ASSERT_TRUE(fo_is_orphan(&x, o));
            STM_ASSERT_OK(stm_fs_commit(x.fs));
        }
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
        fo_assert_gone(&x, o);
        STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    }
    fo_down(&x);
}

enum { FO_LEFT = 140 };

typedef struct {
    uint64_t o[FO_LEFT];        /* in key order */
    bool     stays[256];        /* its free answers EIO */
    unsigned tries[256];
} fo_left;

static stm_status fo_left_hook(uint64_t ino, void *arg)
{
    fo_left *l = arg;
    STM_ASSERT_TRUE(ino < 256u);
    l->tries[ino]++;
    return l->stays[ino] ? STM_EIO : STM_OK;
}

/* A pool with `n` orphans a crash left, and a file "f". */
static fo fo_left_up(const char *tag, fo_left *l, unsigned n)
{
    fo x = fo_up(tag, 0);
    memset(l, 0, sizeof *l);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    for (unsigned i = 0; i < n; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "o%u", i);
        l->o[i] = fo_orphan(&x, nm, 0, /*listed=*/false);
        STM_ASSERT_TRUE(l->o[i] < 256u);        /* the hook's tables */
        STM_ASSERT_TRUE(i == 0u || l->o[i] > l->o[i - 1u]);
    }
    fo_remount(&x);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_left_hook, l);
    return x;
}

static unsigned fo_left_still(const fo *x, const fo_left *l, unsigned n)
{
    unsigned k = 0;
    for (unsigned i = 0; i < n; i++) k += fo_still(x, l->o[i]);
    return k;
}

/* An op the pool has no room for, once; it does not sweep of itself. */
static stm_status fo_refused_op(const fo *x)
{
    uint64_t f = 0;
    STM_ASSERT_OK(fo_lookup(x, "f", &f));
    stm_fs_refuse_ops_for_test(x->fs, 1u);
    return stm_fs_chmod(x->fs, x->ds, f, 0600u);
}

/* One orphan that cannot be freed, the first one met: the ops' own small
 * sweeps free every other, past the 64 the list holds too. */
STM_TEST(fs_an_orphan_that_stays_hides_no_other) {
    enum { N = 100 };
    static fo_left l;
    fo x = fo_left_up("fo_hides", &l, N);
    l.stays[l.o[0]] = true;
    for (unsigned i = 0; i < 60u; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "z%u", i);
        STM_ASSERT_OK(fo_create(&x, x.root, nm, NULL));
    }
    STM_ASSERT_EQ(fo_left_still(&x, &l, N), 1u);
    STM_ASSERT_TRUE(fo_is_orphan(&x, l.o[0]));
    STM_ASSERT_TRUE(stm_inode_left_any(fo_iidx(&x)));
    l.stays[l.o[0]] = false;
    STM_ASSERT_OK(fo_create(&x, x.root, "y", NULL));
    fo_assert_gone(&x, l.o[0]);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

/* As above for an op the pool has no room for: 64 went, then the others
 * past the one that stays; with none but it left, the op has no room. */
STM_TEST(fs_a_refused_op_passes_an_orphan_that_stays) {
    enum { N = 100 };
    static fo_left l;
    fo x = fo_left_up("fo_passes", &l, N);
    l.stays[l.o[0]] = true;
    STM_ASSERT_OK(fo_refused_op(&x));
    STM_ASSERT_EQ(fo_left_still(&x, &l, N), N - 64u);
    STM_ASSERT_OK(fo_refused_op(&x));
    STM_ASSERT_EQ(fo_left_still(&x, &l, N), 1u);
    memset(l.tries, 0, sizeof l.tries);
    STM_ASSERT_ERR(fo_refused_op(&x), STM_ENOSPC);
    STM_ASSERT_EQ(l.tries[l.o[0]], 1u);
    fo_down(&x);
}

/* More that stay than a sweep tries, or its list holds, before one that
 * goes: an op gives up after 64, and the next goes on from there. */
STM_TEST(fs_the_next_refused_op_goes_on_past_those_that_stay) {
    enum { N = 131 };
    static fo_left l;
    fo x = fo_left_up("fo_goes_on", &l, N);
    for (unsigned i = 0; i < N - 1u; i++) l.stays[l.o[i]] = true;
    for (unsigned op = 1; op <= 3u; op++) {
        STM_ASSERT_EQ(fo_refused_op(&x), op < 3u ? STM_ENOSPC : STM_OK);
        unsigned tried = 0;
        for (unsigned i = 0; i < N; i++) tried += l.tries[l.o[i]] != 0u;
        STM_ASSERT_EQ(tried, op < 3u ? 64u * op : (unsigned)N);
    }
    fo_assert_gone(&x, l.o[N - 1u]);

    /* The list lost some of those; no orphan is lost for that. */
    memset(l.stays, 0, sizeof l.stays);
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(fo_refused_op(&x));
    STM_ASSERT_EQ(fo_left_still(&x, &l, N), 0u);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

/* The files somebody has open and unlinked stand first in what a scan
 * meets, more than the list holds: they cost the sweep nothing. */
STM_TEST(fs_files_held_open_use_up_no_sweep) {
    enum { N = 120, HELD = 80 };
    static fo_left l;
    fo x = fo_left_up("fo_heldfirst", &l, N);
    for (unsigned i = 0; i < HELD; i++) fo_open(&x, l.o[i]);
    STM_ASSERT_OK(fo_refused_op(&x));
    STM_ASSERT_EQ(fo_left_still(&x, &l, N), (unsigned)HELD);
    for (unsigned i = 0; i < HELD; i++) {
        STM_ASSERT_EQ(l.tries[l.o[i]], 0u);
        fo_close(&x, l.o[i]);
    }
    STM_ASSERT_EQ(fo_left_still(&x, &l, N), 0u);
    fo_down(&x);
}

/* An op refused in its own thread, and the free of an orphan that waits. */
typedef struct {
    const fo   *x;
    atomic_bool in, go;         /* the first free is in the hook; may go on */
    atomic_bool done;           /* the op answered */
    stm_status  s;
    pthread_t   t;
} fo_beside;

static stm_status fo_beside_hook(uint64_t ino, void *arg)
{
    (void)ino;
    fo_beside *b = arg;
    if (!atomic_exchange(&b->in, true)) (void)fo_wait(&b->go, 20000);
    return STM_OK;
}

static void *fo_beside_op(void *arg)
{
    fo_beside *b = arg;
    b->s = fo_refused_op(b->x);
    atomic_store(&b->done, true);
    return NULL;
}

static void fo_beside_start(fo_beside *b)
{
    STM_ASSERT_EQ(pthread_create(&b->t, NULL, fo_beside_op, b), 0);
}

/* Two ops refused at once, and one orphan: the second finds it in the first
 * one's hand, and answers only once that free ended. */
STM_TEST(fs_an_op_refused_beside_a_free_waits_for_it) {
    fo x = fo_up("fo_beside", 0);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    const uint64_t o = fo_orphan(&x, "o", 20000, /*listed=*/true);
    static fo_beside one, two;
    one = (fo_beside){ .x = &x };
    two = (fo_beside){ .x = &x };
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_beside_hook, &one);
    fo_beside_start(&one);
    STM_ASSERT_TRUE(fo_wait(&one.in, 20000));
    fo_beside_start(&two);
    const bool early = fo_wait(&two.done, 300);
    atomic_store(&one.go, true);
    STM_ASSERT_EQ(pthread_join(one.t, NULL), 0);
    STM_ASSERT_EQ(pthread_join(two.t, NULL), 0);
    STM_ASSERT_FALSE(early);
    STM_ASSERT_OK(one.s);
    STM_ASSERT_OK(two.s);
    STM_ASSERT_FALSE(fo_still(&x, o));
    stm_fs_set_orphan_free_hook_for_test(x.fs, NULL, NULL);
    fo_down(&x);
}

typedef struct {
    const fo  *x;
    uint64_t   first;           /* it stays */
    uint64_t   made;            /* by the create that fails beside its free */
    stm_status s;
    bool       ran;
} fo_gives_up;

static void *fo_gives_up_run(void *arg)
{
    fo_gives_up *g = arg;
    uint64_t none = 0;
    stm_fs_fail_next_reused_ino_drop_for_test(g->x->fs, STM_EIO);
    stm_fs_fail_next_inode_free_for_test(g->x->fs, STM_EIO);
    g->s = stm_fs_create_anon(g->x->fs, g->x->ds, 0600u, 0, 0, &none);
    return NULL;
}

static stm_status fo_gives_up_hook(uint64_t ino, void *arg)
{
    fo_gives_up *g = arg;
    pthread_t t;
    if (ino != g->first) { g->made = ino; return STM_OK; }
    if (g->ran) return STM_EIO;
    g->ran = true;
    if (pthread_create(&t, NULL, fo_gives_up_run, g) == 0)
        (void)pthread_join(t, NULL);
    return STM_EIO;
}

/* An anonymous create gives up what it made and could not free, as another
 * op's sweep runs: nobody has tried that one since, so the sweep does, and
 * its op has room. */
STM_TEST(fs_a_running_sweep_tries_what_a_create_gives_up) {
    fo x = fo_up("fo_gives_up", 0);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    fo_gives_up g = { .x = &x };
    g.first = fo_orphan(&x, "o", 0, /*listed=*/false);
    STM_ASSERT_OK(fo_create(&x, x.root, "was", NULL));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("was")));
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    fo_close(&x, g.first);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_gives_up_hook, &g);
    STM_ASSERT_OK(fo_refused_op(&x));
    stm_fs_set_orphan_free_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_TRUE(g.ran);
    STM_ASSERT_ERR(g.s, STM_EIO);
    STM_ASSERT_NE(g.made, (uint64_t)0);
    fo_assert_gone(&x, g.made);
    STM_ASSERT_TRUE(fo_is_orphan(&x, g.first));
    fo_down(&x);
}

typedef struct {
    const fo   *x;
    uint64_t    first, second;
    bool        closes;         /* `second`, as the sweep has `first` */
    atomic_bool in, go;
    atomic_uint tries;          /* of `second` */
} fo_pair;

static void *fo_pair_close(void *arg)
{
    const fo_pair *p = arg;
    fo_close(p->x, p->second);
    return NULL;
}

/* `first` stays; `second` does the first time, unless its close frees it. */
static stm_status fo_pair_hook(uint64_t ino, void *arg)
{
    fo_pair *p = arg;
    if (ino == p->second)
        return atomic_fetch_add(&p->tries, 1u) == 0u && !p->closes ? STM_EIO
                                                                   : STM_OK;
    if (atomic_exchange(&p->in, true)) return STM_EIO;
    if (p->closes) {
        pthread_t t;
        STM_ASSERT_EQ(pthread_create(&t, NULL, fo_pair_close, p), 0);
        STM_ASSERT_EQ(pthread_join(t, NULL), 0);
    } else {
        (void)fo_wait(&p->go, 20000);
    }
    return STM_EIO;
}

/* An orphan the sweep listed is gone as it comes to it, by the last close of
 * one who opened it since: that is room as well. */
STM_TEST(fs_what_a_close_freed_before_the_sweep_came_counts) {
    static fo_left l;
    fo x = fo_left_up("fo_gone", &l, 2u);
    static fo_pair p;
    p = (fo_pair){ .x = &x, .first = l.o[0], .second = l.o[1],
                   .closes = true };
    fo_open(&x, p.second);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_pair_hook, &p);
    STM_ASSERT_OK(fo_refused_op(&x));
    STM_ASSERT_TRUE(fo_is_orphan(&x, p.first));
    fo_assert_gone(&x, p.second);
    STM_ASSERT_EQ(atomic_load(&p.tries), 1u);
    fo_down(&x);
}

/* One an op's own small sweep could not free without a commit is still to be
 * tried by the refused op that began before it. */
STM_TEST(fs_a_refused_op_tries_what_a_small_sweep_put_back) {
    fo x = fo_up("fo_put_back", 0);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    static fo_pair p;
    p = (fo_pair){ .x = &x };
    p.first  = fo_orphan(&x, "o1", 0, /*listed=*/false);
    p.second = fo_orphan(&x, "o2", 0, /*listed=*/false);
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    fo_close(&x, p.first);
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    fo_close(&x, p.second);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_pair_hook, &p);
    static fo_beside b;
    b = (fo_beside){ .x = &x };
    fo_beside_start(&b);
    STM_ASSERT_TRUE(fo_wait(&p.in, 20000));
    STM_ASSERT_OK(fo_create(&x, x.root, "a", NULL));
    STM_ASSERT_EQ(atomic_load(&p.tries), 1u);
    STM_ASSERT_TRUE(fo_is_orphan(&x, p.second));
    atomic_store(&p.go, true);
    STM_ASSERT_EQ(pthread_join(b.t, NULL), 0);
    STM_ASSERT_OK(b.s);
    STM_ASSERT_EQ(atomic_load(&p.tries), 2u);
    STM_ASSERT_FALSE(fo_still(&x, p.second));
    fo_down(&x);
}

static void fo_since_hook(uint64_t ds, uint64_t ino, bool frees, void *arg)
{
    (void)ds; (void)ino; (void)frees;
    fo_beside *b = arg;
    if (atomic_exchange(&b->in, true)) return;
    fo_beside_start(b);
    STM_ASSERT_EQ(pthread_join(b->t, NULL), 0);
    stm_fs_refuse_ops_for_test(b->x->fs, 1u);
}

/* What another op's sweep freed since an op began is room for that one too,
 * though it finds nothing more to free. */
STM_TEST(fs_an_op_refused_after_anothers_free_is_tried_again) {
    fo x = fo_up("fo_since", 0);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    STM_ASSERT_OK(fo_create(&x, x.root, "g", NULL));
    const uint64_t o = fo_orphan(&x, "o", 20000, /*listed=*/true);
    static fo_beside b;
    b = (fo_beside){ .x = &x };
    stm_fs_set_unlink_judged_hook_for_test(x.fs, fo_since_hook, &b);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("g")));
    stm_fs_set_unlink_judged_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_TRUE(atomic_load(&b.in));
    STM_ASSERT_OK(b.s);
    STM_ASSERT_FALSE(fo_still(&x, o));

    /* Nothing was freed since: it has no room. */
    STM_ASSERT_ERR(fo_refused_op(&x), STM_ENOSPC);
    fo_down(&x);
}

/* What another op's sweep found freed since an op began is room for that one
 * too, whoever freed it. */
STM_TEST(fs_what_another_sweep_found_gone_counts_too) {
    static fo_left l;
    fo x = fo_left_up("fo_told", &l, 2u);
    static fo_pair p;
    p = (fo_pair){ .x = &x, .first = l.o[0], .second = l.o[1],
                   .closes = true };
    l.stays[p.first] = l.stays[p.second] = true;
    STM_ASSERT_OK(fo_create(&x, x.root, "g", NULL));
    fo_open(&x, p.second);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_pair_hook, &p);
    static fo_beside b;
    b = (fo_beside){ .x = &x };
    stm_fs_set_unlink_judged_hook_for_test(x.fs, fo_since_hook, &b);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("g")));
    stm_fs_set_unlink_judged_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_OK(b.s);
    STM_ASSERT_TRUE(fo_is_orphan(&x, p.first));
    fo_assert_gone(&x, p.second);
    fo_down(&x);
}

/* The free of a close's orphan, begun before a refused op's sweep did: it
 * waits for the sweep, which waits, at the first it has in hand, for that
 * close to end. */
typedef struct {
    const fo   *x;
    uint64_t    first, closed;
    atomic_bool begun, swept, ended;
    atomic_uint tries;          /* of `closed` */
} fo_late;

static stm_status fo_late_hook(uint64_t ino, void *arg)
{
    fo_late *l = arg;
    if (ino == l->closed) {
        if (atomic_fetch_add(&l->tries, 1u) != 0u) return STM_OK;
        atomic_store(&l->begun, true);
        (void)fo_wait(&l->swept, 20000);
        return STM_EIO;
    }
    atomic_store(&l->swept, true);
    (void)fo_wait(&l->ended, 20000);
    return STM_EIO;
}

static void *fo_late_close(void *arg)
{
    fo_late *l = arg;
    fo_close(l->x, l->closed);
    atomic_store(&l->ended, true);
    return NULL;
}

/* A close whose free failed for what there was before the op was refused says
 * nothing of what there is since, however late it lists the orphan. */
STM_TEST(fs_a_close_begun_before_the_sweep_does_not_count_for_it) {
    fo x = fo_up("fo_late_close", 0);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    static fo_late l;
    l = (fo_late){ .x = &x };
    l.first  = fo_orphan(&x, "o1", 0, /*listed=*/false);
    l.closed = fo_orphan(&x, "o2", 0, /*listed=*/false);
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    fo_close(&x, l.first);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_late_hook, &l);
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, fo_late_close, &l), 0);
    STM_ASSERT_TRUE(fo_wait(&l.begun, 20000));
    STM_ASSERT_OK(fo_refused_op(&x));
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
    STM_ASSERT_TRUE(atomic_load(&l.ended));
    STM_ASSERT_EQ(atomic_load(&l.tries), 2u);
    STM_ASSERT_TRUE(fo_is_orphan(&x, l.first));
    STM_ASSERT_FALSE(fo_still(&x, l.closed));
    stm_fs_set_orphan_free_hook_for_test(x.fs, NULL, NULL);
    fo_down(&x);
}

/* A free the pool had no room for counts for the epoch it began in: the next
 * small sweeps pass the orphan over until a commit, and the free's own commit
 * is one. By a close, then by a sweep. */
STM_TEST(fs_a_free_with_no_room_counts_for_the_epoch_it_began_in) {
    fo x = fo_up("fo_epoch", 0);
    uint64_t o = fo_orphan(&x, "a", 0, /*listed=*/false);
    stm_fs_refuse_ops_for_test(x.fs, 1u);           /* no commit */
    fo_close(&x, o);
    STM_ASSERT_OK(fo_create(&x, x.root, "a1", NULL));
    STM_ASSERT_TRUE(fo_is_orphan(&x, o));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(fo_create(&x, x.root, "a2", NULL));
    STM_ASSERT_FALSE(fo_still(&x, o));

    o = fo_orphan(&x, "b", 0, /*listed=*/false);
    stm_fs_refuse_admissions_for_test(x.fs, 1u);    /* a commit, then none */
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_ENOSPC);
    fo_close(&x, o);
    STM_ASSERT_TRUE(fo_is_orphan(&x, o));
    STM_ASSERT_OK(fo_create(&x, x.root, "b1", NULL));
    STM_ASSERT_FALSE(fo_still(&x, o));

    o = fo_orphan(&x, "c", 0, /*listed=*/false);
    fo_remount(&x);
    stm_fs_refuse_admissions_for_test(x.fs, 2u);    /* the create, too */
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_ENOSPC);
    STM_ASSERT_OK(fo_create(&x, x.root, "c1", NULL));
    STM_ASSERT_TRUE(fo_is_orphan(&x, o));
    STM_ASSERT_OK(fo_create(&x, x.root, "c2", NULL));
    STM_ASSERT_FALSE(fo_still(&x, o));
    fo_down(&x);
}

/* Every op of a client the pool has no room for looks for what a crash
 * left, and is done once room is found. */
typedef struct { uint64_t src, dst, dir, anon; } fo_leg;

static stm_status fo_one_op(const fo *x, unsigned op, bool by_gen, fo_leg *l,
                            const char *name)
{
    stm_fs *fs = x->fs;
    const uint64_t ds = x->ds, root = x->root;
    static uint8_t b[8192];
    bool replaced = false;
    uint64_t ino = 0, n = 0;
    const uint64_t g = stm_load_le64(fo_stat(x, l->src).si_gen);
    const uint64_t gt = stm_load_le64(fo_stat(x, l->dst).si_gen);
    const uint64_t gr = stm_load_le64(fo_stat(x, root).si_gen);
    char to[24];
    snprintf(to, sizeof to, "to-%s", name);
    switch (op) {
    case 0:
        return by_gen ? stm_fs_truncate_if_gen(fs, ds, l->src, g, 100000u)
                      : stm_fs_truncate(fs, ds, l->src, 100000u);
    case 1:
        return by_gen ? stm_fs_chmod_if_gen(fs, ds, l->src, g, 0600u)
                      : stm_fs_chmod(fs, ds, l->src, 0600u);
    case 2:
        return by_gen ? stm_fs_chown_if_gen(fs, ds, l->src, g, 7u, 7u)
                      : stm_fs_chown(fs, ds, l->src, 7u, 7u);
    case 3:
        return by_gen ? stm_fs_utimens_if_gen(fs, ds, l->src, g, 1, 0, 2, 0,
                                              0, 0)
                      : stm_fs_utimens(fs, ds, l->src, 1, 0, 2, 0, 0, 0);
    case 4:
        return by_gen
            ? stm_fs_setxattr_if_gen(fs, ds, l->src, g, FO_NAME("user.n"), b,
                                     4000u, STM_FS_XATTR_CREATE, &replaced)
            : stm_fs_setxattr(fs, ds, l->src, FO_NAME("user.n"), b, 4000u,
                              STM_FS_XATTR_CREATE, &replaced);
    case 5:
        return by_gen ? stm_fs_fallocate_if_gen(fs, ds, l->src, g, 0, 200000u,
                                                0)
                      : stm_fs_fallocate(fs, ds, l->src, 0, 200000u, 0);
    case 6:
        return by_gen
            ? stm_fs_link_by_ino_if_gen(fs, ds, l->src, g, root, gr,
                                        FO_NAME(to))
            : stm_fs_link_by_ino(fs, ds, l->src, root, FO_NAME(to));
    case 7:
        return by_gen ? stm_fs_reflink_if_gen(fs, ds, l->src, g, ds, l->dst,
                                              gt)
                      : stm_fs_reflink(fs, ds, l->src, ds, l->dst);
    case 8:
        return by_gen ? stm_fs_write_if_gen(fs, ds, l->dst, gt, 0, b, sizeof b)
                      : stm_fs_write(fs, ds, l->dst, 0, b, sizeof b);
    default: break;
    }
    if (by_gen) return STM_ENOTSUPPORTED;
    switch (op) {
    case 9:
        return stm_fs_link(fs, ds, root, FO_NAME(name), root, FO_NAME(to));
    case 10: {
        stm_status s = stm_fs_create_anon(fs, ds, 0600u, 0, 0, &ino);
        return s == STM_OK ? stm_fs_unlink_anon(fs, ds, ino) : s;
    }
    case 11: {
        stm_status s = stm_fs_linkat_anon(fs, ds, l->anon, root, FO_NAME(to));
        if (s == STM_OK) l->anon = 0;
        return s;
    }
    case 12: {
        stm_status s = stm_fs_unlink_anon(fs, ds, l->anon);
        if (s == STM_OK) l->anon = 0;
        return s;
    }
    case 13: return stm_fs_add_seals(fs, ds, l->src, STM_FS_SEAL_GROW);
    case 14: return stm_fs_removexattr(fs, ds, l->src, FO_NAME("user.r"));
    case 15: {
        stm_status s = stm_fs_copy_file_range(fs, ds, l->src, 0, ds, l->dst, 0,
                                              sizeof b, &n);
        if (s == STM_OK) STM_ASSERT_EQ(n, (uint64_t)sizeof b);
        return s;
    }
    case 16: return fo_create(x, root, to, NULL);
    case 17:
        return stm_fs_mkdir(fs, ds, root, FO_NAME(to), 0755u, 0, 0, &ino);
    case 18:
        return stm_fs_symlink(fs, ds, root, FO_NAME(to), (const uint8_t *)"t",
                              1, 0, 0, &ino);
    case 19:
        return stm_fs_rename(fs, ds, root, FO_NAME(name), root, FO_NAME(to),
                             0);
    case 20: return stm_fs_unlink(fs, ds, root, FO_NAME(name));
    case 21: return stm_fs_rmdir(fs, ds, l->dir, FO_NAME("d"));
    default: return STM_ERANGE;
    }
}

STM_TEST(fs_every_op_refused_for_room_sweeps) {
    fo x = fo_up("fo_every", 0);
    enum { OPS = 22 };
    unsigned legs = 0;
    for (unsigned op = 0; op < OPS; op++) {
        for (int by_gen = 0; by_gen < 2; by_gen++) {
            if (by_gen && op > 8u) continue;
            char nm[16], t[16], d[16];
            snprintf(nm, sizeof nm, "s%u-%d", op, by_gen);
            snprintf(t, sizeof t, "t%u-%d", op, by_gen);
            snprintf(d, sizeof d, "d%u-%d", op, by_gen);
            fo_leg l = { 0 };
            uint64_t sub = 0;
            bool replaced = false;
            STM_ASSERT_OK(fo_create(&x, x.root, nm, &l.src));
            STM_ASSERT_OK(fo_create(&x, x.root, t, &l.dst));
            fo_write(&x, l.src, 0, 8192u, 3);
            /* Nothing buffered: to write that out is room found, too. */
            STM_ASSERT_OK(stm_fs_commit(x.fs));
            STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, l.src, FO_NAME("user.r"),
                                          (const uint8_t *)"v", 1, 0,
                                          &replaced));
            STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, x.root, FO_NAME(d), 0755u,
                                       0, 0, &l.dir));
            STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, l.dir, FO_NAME("d"), 0755u,
                                       0, 0, &sub));
            STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0,
                                             &l.anon));
            const uint64_t o = fo_orphan(&x, "o", 0, /*listed=*/true);
            stm_fs_refuse_ops_for_test(x.fs, 1u);
            stm_status s = fo_one_op(&x, op, by_gen != 0, &l, nm);
            stm_fs_refuse_ops_for_test(x.fs, 0u);
            if (s != STM_OK)
                fprintf(stderr, "op %u by_gen %d: %d\n", op, by_gen, (int)s);
            STM_ASSERT_OK(s);
            STM_ASSERT_FALSE(fo_still(&x, o));
            if (l.anon != 0u)
                STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, l.anon));
            legs++;
        }
    }
    STM_ASSERT_EQ(legs, 31u);
    fo_down(&x);
}

/* A pool a crash left full of orphans has room: the first op it refuses
 * finds them, though nothing in the dataset has looked yet. */
STM_TEST(fs_a_full_data_area_finds_what_a_crash_left) {
    fo x = fo_up("fo_full_data", 0);
    uint64_t w = 0, fill = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "w", &w));
    STM_ASSERT_OK(fo_create(&x, x.root, "fill", &fill));
    uint64_t o = fo_orphan(&x, "big", 3u * 1024u * 1024u, /*listed=*/false);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    enum { STEP = 1024 * 1024 };
    uint8_t *b = calloc(1, STEP);
    STM_ASSERT_TRUE(b != NULL);
    stm_status s = STM_OK;
    for (uint64_t at = 0; s == STM_OK; at += STEP) {
        s = stm_fs_write(x.fs, x.ds, fill, at, b, STEP);
        STM_ASSERT_TRUE(at < 64u * (uint64_t)STEP);
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    STM_ASSERT_TRUE(fo_is_orphan(&x, o));       /* open: not the sweep's */
    fo_remount(&x);
    STM_ASSERT_TRUE(fo_is_orphan(&x, o));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, w, 0, b, STEP));
    fo_assert_gone(&x, o);
    free(b);
    fo_down(&x);
}

typedef struct {
    const fo   *x;
    uint64_t    ino;
    atomic_int *go;
    stm_status  s;
    pthread_t   t;
} fo_writer;

static void *fo_writer_run(void *arg)
{
    fo_writer *w = arg;
    static const uint8_t b[65536];
    while (!atomic_load(w->go)) usleep(100);
    w->s = stm_fs_write(w->x->fs, w->x->ds, w->ino, 0, b, sizeof b);
    return NULL;
}

/* One orphan of many extents holds the room eight writers need at once: its
 * free takes a while, and none of them answers before it. */
STM_TEST(fs_writers_refused_together_all_find_the_room) {
    enum { MIB = 1024 * 1024, WRITERS = 8, EXTENTS = 400 };
    fo x = fo_up_sized("fo_together", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    static const uint8_t b[MIB];
    fo_writer w[WRITERS];
    atomic_int go = 0;
    uint64_t fill = 0, at = 0;
    const uint64_t big = fo_orphan(&x, "big", 0, /*listed=*/false);
    for (unsigned i = 0; i < EXTENTS; i++)      /* apart: an extent each */
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, big, i * UINT64_C(8192), b,
                                   4096));
    STM_ASSERT_OK(fo_create(&x, x.root, "fill", &fill));
    for (unsigned i = 0; i < WRITERS; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "w%u", i);
        w[i] = (fo_writer){ .x = &x, .go = &go };
        STM_ASSERT_OK(fo_create(&x, x.root, nm, &w[i].ino));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_TRUE(fo_extents(&x, big) >= (size_t)EXTENTS);
    for (size_t step = MIB; step >= 4096u; step /= 4u) {
        while (stm_fs_write(x.fs, x.ds, fill, at, b, step) == STM_OK) {
            at += step;
            STM_ASSERT_TRUE(at < 48u * (uint64_t)MIB);
        }
    }
    fo_remount(&x);
    for (unsigned i = 0; i < WRITERS; i++)
        STM_ASSERT_EQ(pthread_create(&w[i].t, NULL, fo_writer_run, &w[i]), 0);
    usleep(20000);
    atomic_store(&go, 1);
    for (unsigned i = 0; i < WRITERS; i++)
        STM_ASSERT_EQ(pthread_join(w[i].t, NULL), 0);
    for (unsigned i = 0; i < WRITERS; i++) STM_ASSERT_OK(w[i].s);
    fo_assert_gone(&x, big);
    fo_down(&x);
}

typedef struct {
    const fo   *x;
    uint64_t    big, ino;
    pthread_t   t;
    atomic_bool half, done;
    atomic_uint tries, tries_at_half;
    stm_status  s;
} fo_beside_free;

static _Thread_local bool fo_is_beside_free;

static void fo_beside_free_refused(void *arg)
{
    if (fo_is_beside_free)
        atomic_fetch_add(&((fo_beside_free *)arg)->tries, 1u);
}

/* The orphan is freed and holds its blocks still: the other one asks now. */
static void fo_half_freed(uint64_t ds, uint64_t ino, void *arg)
{
    fo_beside_free *b = arg;
    if (ds != b->x->ds || ino != b->big) return;
    atomic_store(&b->half, true);
    for (unsigned i = 0; i < 10000u && atomic_load(&b->tries) == 0u; i++)
        usleep(1000);
    (void)fo_wait(&b->done, 200);
    atomic_store(&b->tries_at_half, atomic_load(&b->tries));
}

static void *fo_beside_free_run(void *arg)
{
    fo_beside_free *b = arg;
    static const uint8_t data[65536];
    fo_is_beside_free = true;
    if (!fo_wait(&b->half, 10000)) return NULL;
    b->s = stm_fs_write(b->x->fs, b->x->ds, b->ino, 0, data, sizeof data);
    atomic_store(&b->done, true);
    return NULL;
}

/* An orphan that one op's sweep is freeing is gone before its blocks are given
 * back. Another op waits for that, and takes "gone" for no answer: it would ask
 * again and again, or strike it off for a third one, that then finds nothing
 * pending and nobody at work. */
STM_TEST(fs_an_op_refused_beside_a_free_waits_until_it_is_over) {
    enum { MIB = 1024 * 1024 };
    fo x = fo_up_sized("fo_beside_free", 8u * (uint64_t)MIB,
                       48u * (uint64_t)MIB);
    static const uint8_t data[MIB];
    fo_beside_free b = { .x = &x, .s = STM_EBACKEND };
    uint64_t mine = 0, fill = 0, at = 0;
    b.big = fo_orphan(&x, "big", MIB, /*listed=*/false);
    STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
    STM_ASSERT_OK(fo_create(&x, x.root, "other", &b.ino));
    STM_ASSERT_OK(fo_create(&x, x.root, "fill", &fill));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    for (size_t step = MIB; step >= 4096u; step /= 4u) {
        while (stm_fs_write(x.fs, x.ds, fill, at, data, step) == STM_OK) {
            at += step;
            STM_ASSERT_TRUE(at < 48u * (uint64_t)MIB);
        }
    }
    fo_remount(&x);
    STM_ASSERT_TRUE(fo_is_orphan(&x, b.big));
    stm_fs_set_refused_hook_for_test(x.fs, fo_beside_free_refused, &b);
    stm_fs_set_free_cleanup_hook_for_test(x.fs, fo_half_freed, &b);
    STM_ASSERT_EQ(pthread_create(&b.t, NULL, fo_beside_free_run, &b), 0);
    const stm_status s = stm_fs_write(x.fs, x.ds, mine, 0, data, 65536);
    STM_ASSERT_EQ(pthread_join(b.t, NULL), 0);
    stm_fs_set_refused_hook_for_test(x.fs, NULL, NULL);
    stm_fs_set_free_cleanup_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_OK(s);
    STM_ASSERT_OK(b.s);
    STM_ASSERT_EQ(atomic_load(&b.tries_at_half), 1u);
    fo_assert_gone(&x, b.big);
    fo_down(&x);
}

typedef struct {
    const fo   *x;
    uint64_t    ino;
    pthread_t   t;
    atomic_bool refused, swept, asks, done;
    uint64_t    left;           /* pending as the first commit ended */
    stm_status  s;
} fo_beside_commit;

static _Thread_local bool fo_is_the_refused;

static void fo_refused_beside(void *arg)
{
    fo_beside_commit *c = arg;
    if (!fo_is_the_refused || atomic_exchange(&c->refused, true)) return;
    (void)fo_wait(&c->swept, 10000);
}

/* The commit has swept and does not count yet: the other one asks now. */
static void fo_uncounted(void *arg)
{
    fo_beside_commit *c = arg;
    if (!atomic_load(&c->refused) || atomic_load(&c->swept)) return;
    c->left = stm_sync_pending_free_blocks(stm_fs_sync_for_test(c->x->fs));
    atomic_store(&c->swept, true);
    (void)fo_wait(&c->asks, 10000);
    (void)fo_wait(&c->done, 200);
}

static void fo_asks_beside(void *arg)
{
    if (fo_is_the_refused) atomic_store(&((fo_beside_commit *)arg)->asks, true);
}

static void *fo_beside_commit_run(void *arg)
{
    fo_beside_commit *c = arg;
    static const uint8_t b[65536];
    fo_is_the_refused = true;
    c->s = stm_fs_write(c->x->fs, c->x->ds, c->ino, 0, b, sizeof b);
    atomic_store(&c->done, true);
    return NULL;
}

/* One write is refused, and before it asks what is pending another one's commit
 * sweeps that: nothing is, and the commit is not over. The room is there. */
STM_TEST(fs_a_write_refused_beside_a_commit_finds_what_it_swept) {
    enum { MIB = 1024 * 1024 };
    fo x = fo_up_sized("fo_beside_commit", 8u * (uint64_t)MIB,
                       48u * (uint64_t)MIB);
    static const uint8_t b[MIB];
    fo_beside_commit c = { .x = &x };
    uint64_t gone = 0, mine = 0, fill = 0, at = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "gone", &gone));
    STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
    STM_ASSERT_OK(fo_create(&x, x.root, "other", &c.ino));
    STM_ASSERT_OK(fo_create(&x, x.root, "fill", &fill));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, gone, 0, b, MIB));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    for (size_t step = MIB; step >= 4096u; step /= 4u) {
        while (stm_fs_write(x.fs, x.ds, fill, at, b, step) == STM_OK) {
            at += step;
            STM_ASSERT_TRUE(at < 48u * (uint64_t)MIB);
        }
    }
    STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, gone, 0));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_TRUE(
        stm_sync_pending_free_blocks(stm_fs_sync_for_test(x.fs)) != 0u);
    stm_fs_set_refused_hook_for_test(x.fs, fo_refused_beside, &c);
    stm_fs_set_uncounted_hook_for_test(x.fs, fo_uncounted, &c);
    stm_fs_set_none_due_hook_for_test(x.fs, fo_asks_beside, &c);
    STM_ASSERT_EQ(pthread_create(&c.t, NULL, fo_beside_commit_run, &c), 0);
    const bool refused = fo_wait(&c.refused, 10000);
    const stm_status s = stm_fs_write(x.fs, x.ds, mine, 0, b, 65536);
    STM_ASSERT_EQ(pthread_join(c.t, NULL), 0);
    stm_fs_set_refused_hook_for_test(x.fs, NULL, NULL);
    stm_fs_set_uncounted_hook_for_test(x.fs, NULL, NULL);
    stm_fs_set_none_due_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_TRUE(refused && atomic_load(&c.swept) && atomic_load(&c.asks));
    STM_ASSERT_EQ(c.left, 0u);
    STM_ASSERT_OK(s);
    STM_ASSERT_OK(c.s);
    fo_down(&x);
}

/* A pool written full but for `spare` bytes, all of it settled: a file "fill" has
 * the rest, and nothing waits for a sweep. */
static void fo_all_but(const fo *x, size_t spare)
{
    enum { MIB = 1024 * 1024 };
    static const uint8_t b[MIB];
    uint64_t gap = 0, fill = 0, at = 0;
    STM_ASSERT_TRUE(spare <= (size_t)MIB);
    STM_ASSERT_OK(fo_create(x, x->root, "gap", &gap));
    STM_ASSERT_OK(fo_create(x, x->root, "fill", &fill));
    if (spare) STM_ASSERT_OK(stm_fs_write(x->fs, x->ds, gap, 0, b, spare));
    STM_ASSERT_OK(stm_fs_commit(x->fs));
    for (size_t step = MIB; step >= 4096u; step /= 4u) {
        while (stm_fs_write(x->fs, x->ds, fill, at, b, step) == STM_OK) {
            at += step;
            STM_ASSERT_TRUE(at < 64u * (uint64_t)MIB);
        }
    }
    STM_ASSERT_OK(stm_fs_unlink(x->fs, x->ds, x->root, FO_NAME("gap")));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x->fs));
    stm_sync *s = stm_fs_sync_for_test(x->fs);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
    STM_ASSERT_TRUE(stm_sync_avail_blocks(s) >= spare / 4096u);
    STM_ASSERT_TRUE(stm_sync_avail_blocks(s) < spare / 4096u + 16u);
}

enum { FO_SMALL = 65536, FO_SMALLS = 8 };

/* Small files, each written at once. */
static void fo_smalls(const fo *x, uint64_t f[FO_SMALLS])
{
    static const uint8_t b[FO_SMALL];
    for (unsigned i = 0; i < (unsigned)FO_SMALLS; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(fo_create(x, x->root, nm, &f[i]));
        STM_ASSERT_OK(stm_fs_write(x->fs, x->ds, f[i], 0, b, sizeof b));
    }
}

/* Whether less than one of them would fit. */
static bool fo_full(const fo *x)
{
    return stm_sync_avail_blocks(stm_fs_sync_for_test(x->fs)) <
           FO_SMALL / 4096u;
}

/* Buffered bytes take the room a write needs until they are written out: those of
 * an overwrite, whose old blocks come back with it, and those of small writes into
 * a hole, which are charged more than they take. Neither has a block pending. */
STM_TEST(fs_a_write_finds_the_room_that_buffered_bytes_hold) {
    enum { MIB = 1024 * 1024 };
    static const uint8_t b[FO_SMALL];
    for (unsigned holes = 0; holes < 2u; holes++) {
        fo x = fo_up_sized("fo_buffered", 8u * (uint64_t)MIB,
                           48u * (uint64_t)MIB);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f[FO_SMALLS], mine = 0;
        fo_smalls(&x, f);
        STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
        fo_all_but(&x, 4u * (size_t)FO_SMALL);
        for (unsigned i = 0; !fo_full(&x); i++) {
            STM_ASSERT_TRUE(i < (holes ? 64u : (unsigned)FO_SMALLS));
            STM_ASSERT_OK(holes
                ? stm_fs_write(x.fs, x.ds, f[0], (i + 1u) * (uint64_t)MIB, b,
                               4096u)
                : stm_fs_write(x.fs, x.ds, f[i], 0, b, sizeof b));
        }
        const uint64_t gen = stm_sync_current_gen(s);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
        STM_ASSERT_TRUE(stm_sync_dirty_reserved(s) != 0u);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine, 0, b, sizeof b));
        /* The holes' needed no commit. */
        STM_ASSERT_EQ(stm_sync_current_gen(s) == gen, holes == 1u);
        fo_down(&x);
    }
}

/* Peers' bytes that cannot be written out go on being buffered, and every op refused
 * for room is told so, by whichever way it writes: nothing commits over them, and
 * the fs goes on. The first flush frees one file's old blocks, which are due for
 * the ops after it. */
STM_TEST(fs_a_write_refused_over_bytes_that_cannot_be_written_wedges_nothing) {
    enum { MIB = 1024 * 1024 };
    static const uint8_t b[FO_SMALL];
    fo x = fo_up_sized("fo_unwritten", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint64_t f[FO_SMALLS], mine[2] = { 0 };
    fo_smalls(&x, f);
    STM_ASSERT_OK(fo_create(&x, x.root, "mine0", &mine[0]));
    STM_ASSERT_OK(fo_create(&x, x.root, "mine1", &mine[1]));
    fo_all_but(&x, 4u * (size_t)FO_SMALL);
    unsigned n = 0;
    for (; !fo_full(&x); n++) {
        STM_ASSERT_TRUE(n < (unsigned)FO_SMALLS - 1u);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[n], 0, b, sizeof b));
    }
    const uint64_t gen = stm_sync_current_gen(s);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    stm_fs_fail_drains_after_for_test(x.fs, STM_EBACKEND, 1u);  /* one goes */
    STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, mine[0], 0, b, sizeof b), STM_ENOSPC);
    STM_ASSERT_TRUE(stm_sync_pending_free_blocks(s) != 0u);
    STM_ASSERT_TRUE(stm_sync_dirty_reserved(s) != 0u);
    STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, mine[1], 0, b, sizeof b), STM_ENOSPC);
    STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, f[n], 0, b, sizeof b), STM_ENOSPC);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    stm_fs_fail_drains_for_test(x.fs, STM_OK);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine[0], 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine[1], 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_down(&x);
}

static struct stm_bdev *g_fo_trial_dev;

/* What a drain writes again of a place that was refused: its first sixteen blocks and, where
 * it has more, its last. */
static unsigned g_fo_again;

/* Whether this write is one of those, or `now` is the first refused of its place. */
static bool fo_refused(bool now, size_t len)
{
    if (g_fo_again != 0u) {
        g_fo_again--;
        return true;
    }
    if (now) g_fo_again = len > 65536u ? 2u : 1u;
    return now;
}

/* Whether it is the first write of a place: data is no whole number of blocks, for its tag. */
static bool fo_places(size_t len)
{
    return g_fo_again == 0u && len % 4096u != 0u;
}

/* Refuses the place numbered *ctx, from 1, of those that data is written to. */
static void fo_refuse_one(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    unsigned *n = ctx;
    if (!is_write) return;
    const bool bad = fo_refused(fo_places(len) && *n != 0u && --*n == 0u, len);
    stm_bdev_inject_write_range(g_fo_trial_dev, bad ? offset : 0, bad ? offset + len : 0);
}

static unsigned g_fo_held;

static void fo_count_held(void *ctx, const char *line)
{
    (void)ctx;
    if (strncmp(line, "write-held ", 11u) == 0) g_fo_held++;
}

/* A device that takes no write for a while costs a full pool no room that what is
 * buffered needs: it goes out once the device writes again, however many ops failed
 * over it, and a place that still takes none is passed by. The log says once what no
 * commit can get past. */
static void fo_an_outage(bool thin) {
    enum { MIB = 1024 * 1024, TRIES = 750 };      /* more than the pool has places */
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    const stm_status why = thin ? STM_ENOSPC : STM_EROFS;
    void (*refuse)(struct stm_bdev *, bool) =
        thin ? stm_bdev_inject_writes_thin : stm_bdev_inject_writes_read_only;
    fo x = fo_up_sized(thin ? "fo_thin" : "fo_outage", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint64_t f[FO_SMALLS], mine = 0;
    fo_smalls(&x, f);
    STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
    fo_all_but(&x, 4u * (size_t)FO_SMALL);
    unsigned n = 0;
    for (; !fo_full(&x); n++) {
        STM_ASSERT_TRUE(n < (unsigned)FO_SMALLS);
        memset(b, (int)(0xa0u + n), sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[n], 0, b, sizeof b));
    }
    const uint64_t gen = stm_sync_current_gen(s);
    struct stm_bdev *d = stm_fs_bdev_for_test(x.fs);
    g_fo_held = 0;
    stm_fs_set_event_sink(x.fs, fo_count_held, NULL);
    refuse(d, true);
    for (unsigned i = 0; i < (unsigned)TRIES; i++) {
        STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, mine, 0, b, sizeof b), STM_ENOSPC);
        STM_ASSERT_ERR(stm_fs_fsync(x.fs, x.ds, f[i % n], NULL), why);
        STM_ASSERT_ERR(stm_fs_commit(x.fs), why);
    }
    refuse(d, false);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    STM_ASSERT_EQ(g_fo_held, 1u);
    unsigned at = 1;
    const stm_bdev_io_observer ob = { fo_refuse_one, &at };
    g_fo_trial_dev = d;
    stm_bdev_set_io_observer_for_test(d, &ob);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    stm_bdev_set_io_observer_for_test(d, NULL);
    STM_ASSERT_EQ(at, 0u);
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
    stm_fs_set_event_sink(x.fs, NULL, NULL);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine, 0, b, sizeof b));
    fo_remount(&x);
    for (unsigned i = 0; i < n; i++) {
        size_t r = 0;
        memset(b, (int)(0xa0u + i), sizeof b);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f[i], 0, got, sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
    }
    fo_down(&x);
}

STM_TEST(fs_buffered_bytes_go_out_after_a_device_refused_many_writes) {
    fo_an_outage(false);
}

/* So it does where the device takes zeros and nothing else, as a thin volume on a
 * host that is full. */
STM_TEST(fs_buffered_bytes_go_out_after_a_thin_device_was_full) {
    fo_an_outage(true);
}

static unsigned g_fo_probes;

/* A drain's look for where a device refuses writes the place again 64 KiB at a time, and no
 * ciphertext has the length of a file's 64 KiB, for its tag. */
static void fo_count_probes(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)ctx;
    (void)offset;
    if (is_write && len == (size_t)FO_SMALL) g_fo_probes++;
}

/* An outage costs no run and no entry in the allocator's tree, whatever number of files
 * has bytes and is tried how often. The commit after it writes at once: a drain looks
 * for where a device refuses only once it did. */
STM_TEST(fs_an_outage_costs_no_run_however_often_a_drain_fails) {
    enum { FILES = 4, TRIES = 40 };
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    static const stm_bdev_io_observer ob = { fo_count_probes, NULL };
    fo x = fo_up("fo_roomy", 0);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    struct stm_bdev *d = stm_fs_bdev_for_test(x.fs);
    uint64_t f[FILES];
    for (unsigned i = 0; i < (unsigned)FILES; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(fo_create(&x, x.root, nm, &f[i]));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    for (unsigned i = 0; i < (unsigned)FILES; i++) {
        memset(b, (int)(0xb0u + i), sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i], 0, b, sizeof b));
    }
    const uint64_t before = stm_sync_pending_free_blocks(s);
    for (unsigned out = 0; out < 2u; out++) {
        g_fo_probes = 0;
        stm_bdev_set_io_observer_for_test(d, &ob);
        stm_bdev_inject_writes_read_only(d, out == 0u);
        for (unsigned i = 0; out == 0u && i < (unsigned)TRIES; i++)
            STM_ASSERT_ERR(stm_fs_fsync(x.fs, x.ds, f[i % (unsigned)FILES], NULL),
                           STM_EROFS);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
        if (out != 0u) STM_ASSERT_OK(stm_fs_commit(x.fs));
        stm_bdev_set_io_observer_for_test(d, NULL);
        STM_ASSERT_EQ(g_fo_probes == 0u, out != 0u);
    }
    fo_remount(&x);
    for (unsigned i = 0; i < (unsigned)FILES; i++) {
        size_t r = 0;
        memset(b, (int)(0xb0u + i), sizeof b);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f[i], 0, got, sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
    }
    fo_down(&x);
}

/* Where a drain's next range of `n` blocks would stand. */
static uint64_t fo_next_place(const fo *x, uint64_t n)
{
    stm_alloc *a = stm_sync_alloc(stm_fs_sync_for_test(x->fs), 0);
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, n, 0, &p));
    STM_ASSERT_OK(stm_alloc_unreserve_joining_for_drain(a, p));
    return stm_paddr_offset(p);
}

/* Blocks of the first device that take no write, or with none every one does. */
static void fo_patch(const fo *x, uint64_t block, uint64_t n)
{
    stm_bdev_inject_write_range(stm_fs_bdev_for_test(x->fs), block * 4096u,
                                (block + n) * 4096u);
}

/* The free runs no more than the epoch's claims were made for. */
static void fo_assert_runs_admitted(const fo *x)
{
    const stm_sync_store_growth none = { 0 };
    uint64_t now = 0, admitted = 0;
    STM_ASSERT_OK(stm_sync_meta_free_runs(stm_fs_sync_for_test(x->fs), &now));
    (void)stm_fs_admit_least_for_test(x->fs, &none, 0, 0, false, &admitted);
    STM_ASSERT_TRUE(now <= admitted);
}

/* A patch of the device that takes no write costs no run, and no commit: a drain goes on
 * behind each place that refused, each time as far again as it has come. What stays free
 * in front of its place was admitted. */
STM_TEST(fs_a_bad_patch_stops_no_commit) {
    enum { MIB = 1024 * 1024 };
    static uint8_t b[4096], got[4096];
    for (uint64_t patch = 16u; patch <= 256u; patch *= 16u) {
        fo x = fo_up("fo_patch", 0);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f = 0;
        size_t r = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        fo_patch(&x, fo_next_place(&x, 2u), patch);
        for (unsigned gen = 0; gen < 2u; gen++) {
            const uint64_t before = stm_sync_pending_free_blocks(s);
            memset(b, (int)(0x61u + gen), sizeof b);
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, (gen + 1u) * (uint64_t)MIB,
                                       b, sizeof b));
            /* A new size asks for the drain, and for no commit. */
            STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, f, 8u * (uint64_t)MIB));
            STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
            STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
            fo_assert_runs_admitted(&x);
            STM_ASSERT_OK(stm_fs_commit(x.fs));
        }
        fo_patch(&x, 0, 0);
        fo_remount(&x);
        for (unsigned gen = 0; gen < 2u; gen++) {
            memset(b, (int)(0x61u + gen), sizeof b);
            STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, (gen + 1u) * (uint64_t)MIB,
                                      got, sizeof got, &r));
            STM_ASSERT_EQ(r, sizeof got);
            STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
        }
        fo_down(&x);
    }
}

/* Nor is anything lost by an unmount that nothing asked before to write what is
 * buffered: neither the bytes, nor what else the epoch changed. */
STM_TEST(fs_a_bad_patch_costs_an_unmount_nothing) {
    enum { MIB = 1024 * 1024, PATCH = 64 };
    static uint8_t b[4096], got[4096];
    fo x = fo_up("fo_patch_unmount", 0);
    uint64_t f = 0, made = 0, found = 0;
    size_t r = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    memset(b, 0x5e, sizeof b);
    STM_ASSERT_OK(fo_create(&x, x.root, "made", &made));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, MIB, b, sizeof b));
    fo_patch(&x, fo_next_place(&x, 2u), PATCH);
    fo_remount(&x);
    STM_ASSERT_OK(stm_fs_lookup(x.fs, x.ds, x.root, FO_NAME("made"), &found));
    STM_ASSERT_EQ(found, made);
    STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, MIB, got, sizeof got, &r));
    STM_ASSERT_EQ(r, sizeof got);
    STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
    fo_down(&x);
}

/* The longest free run a drain could have. */
static uint64_t fo_longest_run(const fo *x, uint64_t *out_len)
{
    stm_alloc *a = stm_sync_alloc(stm_fs_sync_for_test(x->fs), 0);
    uint64_t p = 0, n = stm_alloc_data_free_blocks(a);
    while (n > 1u && stm_alloc_reserve_for_drain(a, n, 0, &p) != STM_OK) n--;
    STM_ASSERT_TRUE(n > 1u);
    STM_ASSERT_OK(stm_alloc_unreserve_joining_for_drain(a, p));
    *out_len = n;
    return stm_paddr_offset(p);
}

/* On a pool written full neither, as long as what the pool keeps back is longer than
 * the patch. */
STM_TEST(fs_a_bad_patch_stops_no_commit_of_a_full_pool) {
    enum { MIB = 1024 * 1024, RUN = FO_SMALL / 4096 + 1, PATCH = 7 * RUN };
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    fo x = fo_up_sized("fo_patch_full", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint64_t f = 0;
    size_t r = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    fo_all_but(&x, 8u * (size_t)FO_SMALL);
    unsigned n = 0;
    for (; !fo_full(&x); n++) {
        STM_ASSERT_TRUE(n < 8u);
        memset(b, (int)(0xd0u + n), sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 2u * n * (uint64_t)FO_SMALL, b,
                                   sizeof b));
    }
    STM_ASSERT_TRUE(n > 4u);
    STM_ASSERT_TRUE(stm_alloc_slop_blocks(stm_sync_alloc(s, 0)) >
                    (uint64_t)PATCH + (uint64_t)RUN);
    fo_patch(&x, fo_next_place(&x, RUN), PATCH);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
    fo_assert_runs_admitted(&x);
    fo_patch(&x, 0, 0);
    fo_remount(&x);
    for (unsigned i = 0; i < n; i++) {
        memset(b, (int)(0xd0u + i), sizeof b);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, 2u * i * (uint64_t)FO_SMALL, got,
                                  sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
    }
    fo_down(&x);
}

/* The last 84 blocks of the device are free and nothing else, and of those the last 4
 * take a write: the steps jump them, and a later lap finds them after more places
 * than a commit's drain tries. So a commit is asked for again. The unmount and the
 * commit before the machine ends are asked once, and try as many. */
STM_TEST(fs_an_unmount_tries_more_places_than_a_commit) {
    enum { MIB = 1024 * 1024, LEFT = 84, GOOD = 4 };
    static uint8_t b[4096], got[4096];
    enum { UNMOUNT, COMMIT, COMMIT_ALL, HOW };
    for (int how = 0; how < HOW; how++) {
        fo x = fo_up_sized("fo_last_places", 8u * (uint64_t)MIB, 24u * (uint64_t)MIB);
        stm_alloc *a = stm_sync_alloc(stm_fs_sync_for_test(x.fs), 0);
        uint64_t f = 0, len = 0, p = 0;
        size_t r = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
        /* A machine that was to end and did not: the commits after it are as any. */
        STM_ASSERT_OK(stm_fs_commit_all(x.fs));
        memset(b, 0x6c, sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, MIB, b, sizeof b));
        const uint64_t tail = fo_longest_run(&x, &len) + len - (uint64_t)LEFT;
        STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, len - (uint64_t)LEFT, 0, &p));
        while (stm_alloc_data_free_blocks(a) > (uint64_t)LEFT) {
            STM_ASSERT_OK(stm_alloc_reserve_upto_for_drain(a, 1u << 16, &p, &len));
            STM_ASSERT_TRUE(stm_paddr_offset(p) < tail);
        }
        fo_patch(&x, tail, LEFT - GOOD);
        unsigned refused = 0;
        if (how == COMMIT_ALL) {
            /* What a drain of another kind does not find, before it or after one. */
            STM_ASSERT_ERR(stm_fs_truncate(x.fs, x.ds, f, 2u * (uint64_t)MIB), STM_EIO);
            STM_ASSERT_OK(stm_fs_commit_all(x.fs));
        }
        if (how == COMMIT)
            for (stm_status c; (c = stm_fs_commit(x.fs)) != STM_OK; refused++) {
                STM_ASSERT_ERR(c, STM_EIO);
                STM_ASSERT_TRUE(refused < 4u);
                fo_assert_runs_admitted(&x);
            }
        STM_ASSERT_EQ(refused != 0u, how == COMMIT);
        fo_remount(&x);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, MIB, got, sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
        fo_down(&x);
    }
}

/* One bad spot in a long run costs the drain what it asked for at once, and not the
 * run's length: the next place begins right behind. Where the run's end is bad too,
 * that begins behind all of it. A run written ends the row: the next spot is passed
 * by alone again. */
STM_TEST(fs_a_bad_spot_is_passed_by_alone) {
    enum { MIB = 1024 * 1024, HALF = MIB / 2, RUN = MIB / 4096 + 1, SPOT = 40 };
    fo x = fo_up_sized("fo_spot", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(MIB), *got = malloc(MIB);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    uint64_t f = 0;
    size_t r = 0;
    memset(b, 0x3c, MIB);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    uint64_t p = fo_next_place(&x, RUN);
    /* A spot at the run's begin and one in it, a patch as long as the run, and a spot
     * once more: sixteen blocks are asked at once. */
    static const uint64_t at[4] = { 0, SPOT, 0, SPOT }, bad[4] = { 1u, 1u, RUN, 1u },
                          step[4] = { 16u, 48u, RUN, 48u };
    for (unsigned i = 0; i < 4u; i++) {
        /* In halves: a write of a whole MiB passes the buffer. */
        for (uint64_t o = 0; o < (uint64_t)MIB; o += (uint64_t)HALF)
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 2u * i * (uint64_t)MIB + o, b,
                                       HALF));
        fo_patch(&x, p + at[i], bad[i]);
        STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, f, (8u + i) * (uint64_t)MIB));
        p += step[i] + (uint64_t)RUN;
        STM_ASSERT_EQ(fo_next_place(&x, RUN), p);
    }
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
    fo_assert_runs_admitted(&x);
    fo_patch(&x, 0, 0);
    fo_remount(&x);
    for (unsigned i = 0; i < 4u; i++) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, 2u * i * (uint64_t)MIB, got, MIB, &r));
        STM_ASSERT_EQ(r, (size_t)MIB);
        STM_ASSERT_TRUE(memcmp(got, b, MIB) == 0);
    }
    free(got);
    free(b);
    fo_down(&x);
}

/* A run whose cover is two records, the second refused: the next place gets what is
 * left of it, and the first record stands where it was written. */
STM_TEST(fs_a_record_a_drain_wrote_is_not_written_again) {
    enum { MIB = 1024 * 1024, REC = 8 * MIB, RUN = REC / 4096 + 1, HALF = 65536 };
    fo x = fo_up_sized("fo_two_records", 8u * (uint64_t)MIB, 160u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(2u * (size_t)REC), *got = malloc(2u * (size_t)REC);
    STM_ASSERT_TRUE(b != NULL && got != NULL && (uint64_t)REC == STM_FS_RECORDSIZE_MAX);
    uint64_t f = 0;
    size_t r = 0;
    for (size_t i = 0; i < 2u * (size_t)REC; i++) b[i] = (uint8_t)(i * 131u >> 7);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    for (size_t o = 0; o < 2u * (size_t)REC; o += (size_t)REC)
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, o, b + o, REC));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    memset(b + REC - HALF, 0x77, 2u * (size_t)HALF);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, REC - HALF, b + REC - HALF,
                               2u * (size_t)HALF));
    fo_patch(&x, fo_next_place(&x, RUN) + (uint64_t)RUN + 40u, 1u);
    const uint64_t before = stm_sync_pending_free_blocks(s);
    STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, f, 3u * (uint64_t)REC));
    /* The two old records. */
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s) - before, 2u * (uint64_t)RUN);
    fo_patch(&x, 0, 0);
    fo_remount(&x);
    for (size_t o = 0; o < 2u * (size_t)REC; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, 2u * (size_t)REC - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, 2u * (size_t)REC) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

/* Data fails, as a whole and by its last part, and all else goes through. */
static void fo_refuse_data(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)ctx;
    if (!is_write) return;
    const bool trial = len % 4096u == 0u;
    stm_bdev_inject_write_range(g_fo_trial_dev, trial ? 0 : offset,
                                trial ? 0 : offset + len);
}

/* What a part that landed cannot have used of its run's claims is there for the next
 * place, which so asks for none: the refusal set for that is not met. */
STM_TEST(fs_what_a_part_left_of_its_claims_serves_the_rest) {
    enum { MIB = 1024 * 1024, REC = 8 * MIB, RUN = REC / 4096 + 1, HALF = 65536 };
    fo x = fo_up_sized("fo_part_claims", 8u * (uint64_t)MIB, 160u * (uint64_t)MIB);
    uint8_t *b = malloc(2u * (size_t)REC), *got = malloc(2u * (size_t)REC);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    uint64_t f = 0;
    size_t r = 0;
    for (size_t i = 0; i < 2u * (size_t)REC; i++) b[i] = (uint8_t)(i * 61u >> 6);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    for (size_t o = 0; o < 2u * (size_t)REC; o += (size_t)REC)
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, o, b + o, REC));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    memset(b + REC - HALF, 0x79, 2u * (size_t)HALF);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, REC - HALF, b + REC - HALF,
                               2u * (size_t)HALF));
    fo_patch(&x, fo_next_place(&x, RUN) + (uint64_t)RUN + 40u, 1u);
    stm_fs_refuse_drain_claims_for_test(x.fs, 1u);
    STM_ASSERT_OK(stm_fs_drain_for_test(x.fs));
    fo_patch(&x, 0, 0);
    fo_remount(&x);
    for (size_t o = 0; o < 2u * (size_t)REC; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, 2u * (size_t)REC - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, 2u * (size_t)REC) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

static unsigned g_fo_refuse;

/* So it is for the first g_fo_refuse of them. */
static void fo_refuse_some(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)ctx;
    if (!is_write) return;
    const bool now = fo_places(len) && g_fo_refuse != 0u, bad = fo_refused(now, len);
    if (now) g_fo_refuse--;
    stm_bdev_inject_write_range(g_fo_trial_dev, bad ? offset : 0, bad ? offset + len : 0);
}

/* A drain goes on past a device that refuses its writes wherever they go, for sixteen
 * places, and the last one, whose bytes nothing would write after it, for sixty-four. */
STM_TEST(fs_the_last_drain_goes_on_past_writes_a_device_refuses) {
    enum { COMMIT, COMMIT_ALL, UNMOUNT, HOW, PLACES = 16, REFUSED = 63 };
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    static const stm_bdev_io_observer ob = { fo_refuse_some, NULL };
    for (int how = 0; how < HOW; how++) {
        fo x = fo_up("fo_last_goes_on", 0);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f = 0;
        size_t r = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        memset(b, 0x3a + how, sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, sizeof b));
        const uint64_t before = stm_sync_pending_free_blocks(s);
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        g_fo_refuse = REFUSED;
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
        if (how == COMMIT) {
            STM_ASSERT_ERR(stm_fs_commit(x.fs), STM_EIO);
            STM_ASSERT_EQ(g_fo_refuse, (unsigned)REFUSED - (unsigned)PLACES);
            STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
        } else if (how == COMMIT_ALL) {
            STM_ASSERT_OK(stm_fs_commit_all(x.fs));
            STM_ASSERT_EQ(g_fo_refuse, 0u);
            stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        }
        fo_remount(&x);
        STM_ASSERT_EQ(g_fo_refuse, 0u);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, 0, got, sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
        fo_down(&x);
    }
}

/* Where a write outside a drain would stand. */
static uint64_t fo_next_gap(const fo *x, uint64_t n)
{
    stm_alloc *a = stm_sync_alloc(stm_fs_sync_for_test(x->fs), 0);
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, n, 0, &p));
    STM_ASSERT_OK(stm_alloc_unreserve_joining(a, p));
    return stm_paddr_offset(p);
}

/* A write that passes the buffer, and the record that a truncate cuts, take the first gap
 * that fits. One bad block in it fails them once and not for good: what was refused waits
 * for a commit, and the next try lies elsewhere. */
STM_TEST(fs_a_write_refused_by_a_bad_block_goes_elsewhere_next) {
    enum { MIB = 1024 * 1024, RUN = MIB / 4096 + 1, KEEP = MIB / 2 + 100,
           CUT = KEEP / 4096 + 2 };     /* its last block whole, and the tag's */
    fo x = fo_up_sized("fo_elsewhere", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(MIB), *got = malloc(MIB);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    for (size_t i = 0; i < (size_t)MIB; i++) b[i] = (uint8_t)(i * 37u >> 7);
    uint64_t f = 0, before = 0;
    size_t r = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    const uint64_t gen = stm_sync_current_gen(s);
    for (unsigned cut = 0; cut < 2u; cut++) {
        const uint64_t n = cut ? CUT : RUN, bad = fo_next_gap(&x, n) + 40u;
        before = stm_sync_pending_free_blocks(s);
        fo_patch(&x, bad, 1u);
        for (unsigned again = 0; again < 2u; again++) {
            const stm_status want = again ? STM_OK : STM_EIO;
            STM_ASSERT_EQ(cut ? stm_fs_truncate(x.fs, x.ds, f, KEEP)
                              : stm_fs_write(x.fs, x.ds, f, 0, b, MIB), want);
            if (!again) STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before + n);
        }
        STM_ASSERT_TRUE(fo_next_gap(&x, n) > bad);
    }
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    fo_patch(&x, 0, 0);
    fo_remount(&x);
    for (size_t o = 0; o < (size_t)KEEP; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, (size_t)MIB - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, KEEP) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

/* As data is first written, takes the blocks behind it for a peer. */
typedef struct {
    stm_alloc *a;
    uint64_t   at;
} fo_peer;

static void fo_peer_behind(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    fo_peer *p = ctx;
    if (!is_write || len % 4096u == 0u || p->at != 0u) return;
    const uint64_t behind = (offset + len + 4095u) / 4096u;
    STM_ASSERT_OK(stm_alloc_reserve(p->a, 2u, stm_paddr_make(0, behind), &p->at));
    STM_ASSERT_EQ(stm_paddr_offset(p->at), behind);
}

/* On a host that is full, a write past the buffer, a truncate and a migrate are refused, and
 * that is all: what they leave waiting brings on no commit, which would write to the device
 * that has no room, fail, and wedge the fs. So each time, as long as what waits and what
 * was admitted leave the pool room (docs/reference/26 has the numbers). */
STM_TEST(fs_what_a_full_host_refuses_brings_on_no_commit) {
    enum { MIB = 1024 * 1024, KEEP = MIB / 2 + 100 };
    fo x = fo_up_sized("fo_full_host", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    struct stm_bdev *d = stm_fs_bdev_for_test(x.fs);
    uint8_t *b = malloc(MIB), *got = malloc(MIB);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    for (size_t i = 0; i < (size_t)MIB; i++) b[i] = (uint8_t)(i * 43u >> 7);
    uint64_t f = 0, g = 0, small = 0;
    size_t r = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(fo_create(&x, x.root, "g", &g));
    STM_ASSERT_OK(fo_create(&x, x.root, "small", &small));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, MIB));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, small, 0, b, 40));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    const uint64_t gen = stm_sync_current_gen(s);
    stm_bdev_inject_writes_thin(d, true);
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, g, 0, b, MIB), STM_ENOSPC);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    }
    fo_peer p = { stm_sync_alloc(s, 0), 0 };    /* fenced in, a place is not free at once */
    const stm_bdev_io_observer ob = { fo_peer_behind, &p };
    stm_bdev_set_io_observer_for_test(d, &ob);
    STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, g, 0, b, MIB), STM_ENOSPC);
    stm_bdev_set_io_observer_for_test(d, NULL);
    STM_ASSERT_TRUE(p.at != 0u);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), (uint64_t)MIB / 4096u + 1u);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    for (unsigned i = 0; i < 2u; i++) {
        const uint64_t waited = stm_sync_pending_free_blocks(s);
        STM_ASSERT_ERR(stm_fs_migrate_to_cold(x.fs, x.ds, f), STM_ENOSPC);
        const uint64_t waits = stm_sync_pending_free_blocks(s);
        STM_ASSERT_TRUE(waits > waited);    /* a chunk's nonce is not to be used again */
        STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, g, 0, b, MIB), STM_ENOSPC);
        STM_ASSERT_ERR(stm_fs_truncate(x.fs, x.ds, f, KEEP), STM_ENOSPC);
        STM_ASSERT_ERR(stm_fs_truncate(x.fs, x.ds, small, MIB), STM_ENOSPC);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), waits);
    }
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    stm_bdev_inject_writes_thin(d, false);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, g, 0, b, MIB));
    STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, f, KEEP));
    STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, small, MIB));
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    STM_ASSERT_OK(stm_fs_free(x.fs, p.at, gen));
    fo_remount(&x);
    for (size_t o = 0; o < (size_t)MIB; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, g, o, got + o, (size_t)MIB - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, MIB) == 0);
    for (size_t o = 0; o < (size_t)KEEP; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, (size_t)MIB - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, KEEP) == 0);
    STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, small, 0, got, 4096u, &r));
    STM_ASSERT_TRUE(r >= 40u && memcmp(got, b, 40) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

/* Lets the first write of data through, and none after it: the host is full. */
static void fo_full_after_one(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    unsigned *n = ctx;
    (void)offset;
    if (!is_write || len % 4096u == 0u) return;
    if ((*n)++ != 0u) stm_bdev_inject_writes_thin(g_fo_trial_dev, true);
}

/* Nor do the chunks of a migrate that a host took before it was full. */
STM_TEST(fs_what_a_migrate_stored_on_a_full_host_brings_on_no_commit) {
    enum { MIB = 1024 * 1024, ALL = 12 * MIB };
    fo x = fo_up_sized("fo_full_chunks", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(ALL), *got = malloc(ALL);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    uint64_t z = 0x9e3779b97f4a7c15ull, f = 0;
    for (size_t i = 0; i < (size_t)ALL; i += 8u) {
        z ^= z << 13;
        z ^= z >> 7;
        z ^= z << 17;
        memcpy(b + i, &z, 8);
    }
    size_t r = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    for (size_t o = 0; o < (size_t)ALL; o += (size_t)MIB)
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, o, b + o, MIB));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    STM_ASSERT_EQ(stm_cas_unreferenced(stm_sync_cas_index(s)), 0u);
    const uint64_t gen = stm_sync_current_gen(s);
    unsigned n = 0;
    const stm_bdev_io_observer ob = { fo_full_after_one, &n };
    g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
    STM_ASSERT_ERR(stm_fs_migrate_to_cold(x.fs, x.ds, f), STM_ENOSPC);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
    STM_ASSERT_TRUE(n >= 2u);
    STM_ASSERT_TRUE(stm_cas_unreferenced(stm_sync_cas_index(s)) != 0u);
    STM_ASSERT_EQ(stm_sync_pending_named_by(s, UINT64_MAX), 0u);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    stm_bdev_inject_writes_thin(g_fo_trial_dev, false);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_remount(&x);
    for (size_t o = 0; o < (size_t)ALL; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, (size_t)ALL - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, ALL) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

/* A host that is full but for what the image holds already: data past *ctx, in bytes, finds
 * no room. */
typedef struct {
    uint64_t end;
    unsigned refused;
} fo_host;

static void fo_no_more_than(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    fo_host *h = ctx;
    if (!is_write) return;
    const bool full = len % 4096u != 0u && offset + len > h->end;
    if (full) h->refused++;
    stm_bdev_inject_writes_thin(g_fo_trial_dev, full);
}

/* On such a host an overwrite lives on the blocks that the ones before it freed, which the
 * host has room for: the pool, with gaps enough that the host has none for, commits to get
 * them back. */
STM_TEST(fs_on_a_full_host_an_overwrite_lives_on_what_it_frees) {
    enum { MIB = 1024 * 1024, RUN = MIB / 4096 + 1, TIMES = 8 };
    fo x = fo_up_sized("fo_full_reuse", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(MIB), *got = malloc(MIB);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    memset(b, 0x11, MIB);
    uint64_t f = 0;
    size_t r = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, MIB));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_TRUE(stm_sync_avail_blocks(s) > 16u * (uint64_t)RUN);
    fo_host h = { (fo_next_gap(&x, RUN) + (uint64_t)RUN) * 4096u, 0 };
    const stm_bdev_io_observer ob = { fo_no_more_than, &h };
    g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
    for (unsigned i = 0; i < (unsigned)TIMES; i++) {
        memset(b, (int)(0x20u + i), MIB);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, MIB));
    }
    STM_ASSERT_TRUE(h.refused != 0u);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
    stm_bdev_inject_writes_thin(g_fo_trial_dev, false);
    fo_remount(&x);
    for (size_t o = 0; o < (size_t)MIB; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, (size_t)MIB - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, MIB) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

/* So do the chunks of a cold file, which the host has room for as well: one that was deleted,
 * and one that was written over. */
STM_TEST(fs_on_a_full_host_a_write_finds_the_room_of_a_cold_file) {
    enum { MIB = 1024 * 1024, RUN = MIB / 4096 + 1 };
    for (unsigned over = 0; over < 2u; over++) {
        fo x = fo_up_sized("fo_full_cold", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        stm_cas_index *cas = stm_sync_cas_index(s);
        uint8_t *b = malloc(MIB), *got = malloc(MIB);
        STM_ASSERT_TRUE(b != NULL && got != NULL);
        uint32_t z = 7u;
        for (size_t i = 0; i < (size_t)MIB; i++) {
            z = z * 1664525u + 1013904223u;
            b[i] = (uint8_t)(z >> 24);
        }
        uint64_t cold = 0, mine = 0;
        size_t r = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "cold", &cold));
        STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, cold, 0, b, MIB));
        STM_ASSERT_OK(stm_fs_migrate_to_cold(x.fs, x.ds, cold));
        for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine, 0, b, MIB));
        for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
        const uint64_t gap = fo_next_gap(&x, RUN);
        fo_host h = { (gap + (over ? (uint64_t)RUN : 0u)) * 4096u, 0 };
        const stm_bdev_io_observer ob = { fo_no_more_than, &h };
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
        const uint64_t f = over ? cold : mine;
        if (over) STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, cold, 0, b, MIB));
        else STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("cold")));
        STM_ASSERT_EQ(h.refused, 0u);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
        STM_ASSERT_TRUE(stm_cas_unreferenced(cas) != 0u);
        memset(b, 0x5c, MIB);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, MIB));
        STM_ASSERT_TRUE(h.refused != 0u);
        STM_ASSERT_EQ(stm_cas_unreferenced(cas), 0u);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        stm_bdev_inject_writes_thin(g_fo_trial_dev, false);
        fo_remount(&x);
        for (size_t o = 0; o < (size_t)MIB; o += r) {
            STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, (size_t)MIB - o, &r));
            STM_ASSERT_TRUE(r != 0u);
        }
        STM_ASSERT_TRUE(memcmp(got, b, MIB) == 0);
        free(got);
        free(b);
        fo_down(&x);
    }
}

/* The places that a device refused are room once a commit has swept them: a write that the
 * pool has none for, for them alone, gets it. */
STM_TEST(fs_the_places_a_device_refused_are_room_to_a_full_pool) {
    enum { MIB = 1024 * 1024, RUN = MIB / 4096 + 1 };
    static const stm_bdev_io_observer ob = { fo_refuse_data, NULL };
    fo x = fo_up_sized("fo_refused_room", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(MIB);
    STM_ASSERT_TRUE(b != NULL);
    memset(b, 0x3d, MIB);
    uint64_t f = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    const uint64_t gen = stm_sync_current_gen(s);
    g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
    unsigned n = 0;
    for (; stm_sync_avail_blocks(s) >= (uint64_t)RUN; n++) {
        STM_ASSERT_TRUE(n < 48u);
        STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, f, 0, b, MIB), STM_EIO);
    }
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
    fo_patch(&x, 0, 0);
    STM_ASSERT_TRUE(n > 1u);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), (uint64_t)n * RUN);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, MIB));
    STM_ASSERT_TRUE(stm_sync_current_gen(s) > gen);
    free(b);
    fo_down(&x);
}

/* Refuses data that is written at once and is longer than sixteen blocks. */
static void fo_refuse_long_data(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    if (!is_write) return;
    const bool bad = len > 65536u && len % 4096u != 0u;
    if (bad) ++*(unsigned *)ctx;
    stm_bdev_inject_write_range(g_fo_trial_dev, bad ? offset : 0, bad ? offset + len : 0);
}

/* What a device refuses at once and takes in parts stands where it is, on the first place. */
STM_TEST(fs_a_device_that_takes_only_short_writes_loses_no_drain) {
    enum { MIB = 1024 * 1024, HALF = MIB / 2, RUN = MIB / 4096 + 1 };
    fo x = fo_up_sized("fo_short_only", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(MIB), *got = malloc(MIB);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    for (size_t i = 0; i < (size_t)MIB; i++) b[i] = (uint8_t)(i * 41u >> 7);
    uint64_t f = 0;
    unsigned refused = 0;
    size_t r = 0;
    const stm_bdev_io_observer ob = { fo_refuse_long_data, &refused };
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    for (size_t o = 0; o < (size_t)MIB; o += (size_t)HALF)
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, o, b + o, HALF));
    const uint64_t p = fo_next_place(&x, RUN), before = stm_sync_pending_free_blocks(s);
    g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
    STM_ASSERT_OK(stm_fs_drain_for_test(x.fs));
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
    fo_patch(&x, 0, 0);
    STM_ASSERT_EQ(refused, 1u);
    STM_ASSERT_EQ(fo_next_place(&x, RUN), p + (uint64_t)RUN);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
    fo_remount(&x);
    for (size_t o = 0; o < (size_t)MIB; o += r) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, o, got + o, (size_t)MIB - o, &r));
        STM_ASSERT_TRUE(r != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, MIB) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

enum { FO_FRONT = 64 };

/* Takes all that is free in front of a block that begins a free run: how many runs. */
static unsigned fo_fill_front(const fo *x, uint64_t block, uint64_t held[FO_FRONT])
{
    stm_alloc *a = stm_sync_alloc(stm_fs_sync_for_test(x->fs), 0);
    for (unsigned n = 0; ; n++) {
        uint64_t got = 0;
        STM_ASSERT_TRUE(n < (unsigned)FO_FRONT);
        STM_ASSERT_OK(stm_alloc_reserve_upto(a, 2u, &held[n], &got));
        STM_ASSERT_OK(stm_alloc_unreserve_joining(a, held[n]));
        const uint64_t at = stm_paddr_offset(held[n]);
        if (at >= block) return n;
        STM_ASSERT_OK(stm_alloc_reserve_upto(a, block - at, &held[n], &got));
    }
}

typedef struct { stm_alloc *a; unsigned refuse, bare, n; uint64_t at[8]; } fo_fences;

/* Refuses the first writes of data, and takes what lies behind each for a peer; then
 * `bare` more, and takes nothing. */
static void fo_fence_in(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    fo_fences *w = ctx;
    if (!is_write) return;
    const bool data = fo_places(len), fence = data && w->n < w->refuse,
               bare = data && !fence && w->bare != 0u, bad = fo_refused(fence || bare, len);
    if (bare) w->bare--;
    if (fence) {
        const uint64_t behind = (offset + len + 4095u) / 4096u;
        STM_ASSERT_OK(stm_alloc_reserve(w->a, 2u, stm_paddr_make(0, behind), &w->at[w->n]));
        STM_ASSERT_EQ(stm_paddr_offset(w->at[w->n]), behind);
        w->n++;
    }
    stm_bdev_inject_write_range(g_fo_trial_dev, bad ? offset : 0, bad ? offset + len : 0);
}

/* A place given back that peers have fenced in would be a free run more than a commit
 * admitted: it waits for one, and leaves an entry in the allocator's tree, which is
 * admitted, but for the first of a generation, which the insert's claims hold (the commit's
 * check stands in stm_fs_commit). Where the entry has no room the drain ends. The unmount's
 * goes on past that: where it ends, the bytes are lost for certain. A place given back
 * whole asks for none, whatever the one before it left. */
STM_TEST(fs_a_place_that_peers_fenced_in_waits_for_a_commit) {
    enum { FLUSH, REFUSED, THEN_BARE, UNMOUNT_REFUSED, HOW, RUN = FO_SMALL / 4096 + 1 };
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    for (int how = 0; how < HOW; how++) {
        fo x = fo_up("fo_fenced_in", 0);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f = 0, held[FO_FRONT];
        size_t r = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
        for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
        const unsigned nh = fo_fill_front(&x, fo_next_place(&x, RUN), held);
        memset(b, 0x2a + how, sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, sizeof b));
        const uint64_t before = stm_sync_pending_free_blocks(s);
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        const unsigned places = how == THEN_BARE ? 1u : 2u;
        fo_fences w = { .a = stm_sync_alloc(s, 0), .refuse = places, .bare = 2u - places };
        const stm_bdev_io_observer ob = { fo_fence_in, &w };
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
        if (how != FLUSH) stm_fs_refuse_admissions_for_test(x.fs, 1u);
        if (how == UNMOUNT_REFUSED) {
            fo_remount(&x);
        } else {
            STM_ASSERT_EQ(stm_fs_drain_for_test(x.fs), how == REFUSED ? STM_EIO : STM_OK);
            STM_ASSERT_EQ(stm_sync_pending_free_blocks(s) - before,
                          (uint64_t)places * (uint64_t)RUN);
            stm_fs_refuse_admissions_for_test(x.fs, 0u);
        }
        STM_ASSERT_EQ(w.n, places);
        STM_ASSERT_EQ(w.bare, 0u);
        stm_bdev_set_io_observer_for_test(stm_fs_bdev_for_test(x.fs), NULL);
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        fo_patch(&x, 0, 0);
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, 0, got, sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
        s = stm_fs_sync_for_test(x.fs);
        for (unsigned i = 0; i < w.n; i++)
            STM_ASSERT_OK(stm_fs_free(x.fs, w.at[i], stm_sync_current_gen(s)));
        for (unsigned i = 0; i < nh; i++)
            STM_ASSERT_OK(stm_fs_free(x.fs, held[i], stm_sync_current_gen(s)));
        fo_down(&x);
    }
}

/* As fo_refuse_data, of a device that is out of room. */
static void fo_refuse_data_thin(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)ctx;
    (void)offset;
    if (is_write) stm_bdev_inject_writes_thin(g_fo_trial_dev, len % 4096u != 0u);
}

/* A place that a device refuses costs the pool nothing: its blocks are free again at once,
 * for the next write there has a serial of its own. So whatever drains and fails, and how
 * often, a halt, a commit, an op's flush or the round it makes for room, it takes nothing
 * from the commit that comes once the device is well, though the pool is full but for what
 * is buffered. */
STM_TEST(fs_a_drain_a_device_refuses_takes_no_room) {
    enum { HALT, COMMIT, FLUSH, FSYNC, CUT, SNAPSHOT, WRITE, OPS, FILES = 2, TIMES = 3,
           MIB = 1024 * 1024, CAP = 8 * MIB, STEP = MIB / 2 };
    static const stm_bdev_io_observer ob = { fo_refuse_data, NULL },
                                      out = { fo_refuse_data_thin, NULL };
    uint8_t *b = malloc(CAP), *got = malloc(CAP);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    for (size_t i = 0; i < (size_t)CAP; i++) b[i] = (uint8_t)(i * 29u >> 7);
    for (unsigned thin = 0; thin < 2u; thin++) {
        const stm_status why = thin ? STM_ENOSPC : STM_EIO;
        fo x = fo_up_sized("fo_refused_room", 8u * (uint64_t)MIB, 160u * (uint64_t)MIB);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f[FILES], gone = 0, at = 0, snap = 0;
        size_t r = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "f", &f[0]));
        STM_ASSERT_OK(fo_create(&x, x.root, "g", &f[1]));
        STM_ASSERT_OK(fo_create(&x, x.root, "gone", &gone));
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, gone, 0, b, FO_SMALL));
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        for (unsigned i = 0; i < (unsigned)FILES; i++)
            for (size_t o = 0; o < (size_t)CAP; o += (size_t)STEP)
                STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i], o, b + o, STEP));
        /* What waits for a commit makes a round of whatever finds no room. */
        STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, gone, 0));
        STM_ASSERT_OK(stm_alloc_reserve(stm_sync_alloc(s, 0), stm_sync_avail_blocks(s) - 2u,
                                        0, &at));
        const uint64_t before = stm_sync_pending_free_blocks(s),
                       held = stm_sync_dirty_reserved(s), gen = stm_sync_current_gen(s);
        STM_ASSERT_TRUE(before != 0u && held >= 2u * (uint64_t)CAP / 4096u);
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, thin ? &out : &ob);
        for (unsigned i = 0; i < (unsigned)TIMES * (unsigned)OPS; i++) {
            const int op = (int)(i % (unsigned)OPS);
            const uint64_t ino = f[i % (unsigned)FILES];
            STM_ASSERT_ERR(op == HALT     ? stm_fs_commit_all(x.fs)
                         : op == COMMIT   ? stm_fs_commit(x.fs)
                         : op == FLUSH    ? stm_fs_drain_for_test(x.fs)
                         : op == FSYNC    ? stm_fs_fsync(x.fs, x.ds, ino, NULL)
                         : op == CUT      ? stm_fs_truncate(x.fs, x.ds, ino, CAP + 1u)
                         : op == SNAPSHOT ? stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap)
                                          : stm_fs_write(x.fs, x.ds, ino, CAP, b, 4096u), why);
            STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
            STM_ASSERT_EQ(stm_sync_dirty_reserved(s), held);
            STM_ASSERT_EQ(stm_sync_avail_blocks(s), 2u);
        }
        STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        stm_bdev_inject_writes_thin(g_fo_trial_dev, false);
        fo_patch(&x, 0, 0);
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
        for (unsigned i = 0; i < (unsigned)FILES; i++) {
            for (size_t o = 0; o < (size_t)CAP; o += r) {
                STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f[i], o, got + o, (size_t)CAP - o, &r));
                STM_ASSERT_TRUE(r != 0u);
            }
            STM_ASSERT_TRUE(memcmp(got, b, CAP) == 0);
        }
        STM_ASSERT_OK(stm_fs_free(x.fs, at, stm_sync_current_gen(s)));
        fo_down(&x);
    }
    free(got);
    free(b);
}

typedef struct { unsigned places, each; bool broken; } fo_turns;

/* Refuses all data: the first `each` places for want of room, as many as broken, and the
 * rest for want of room again. */
static void fo_refuse_in_turns(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    fo_turns *t = ctx;
    if (!is_write) return;
    const bool now = fo_places(len), bad = fo_refused(now, len);
    if (now) t->broken = t->places++ / t->each == 1u;
    stm_bdev_inject_writes_thin(g_fo_trial_dev, bad && !t->broken);
    stm_bdev_inject_write_range(g_fo_trial_dev, bad && t->broken ? offset : 0,
                                bad && t->broken ? offset + len : 0);
}

/* A flush that finds no room waits for a commit. What the round that makes one met is what
 * keeps the bytes, and the flush's answer: here a device that breaks, and not that there is
 * no room. */
STM_TEST(fs_a_flush_answers_what_kept_its_commit_from_running) {
    enum { COMMIT, CUT, HOW, PLACES = 16 };
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    for (int how = 0; how < HOW; how++) {
        fo x = fo_up("fo_told", 0);
        uint64_t f = 0, gone = 0;
        size_t r = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
        STM_ASSERT_OK(fo_create(&x, x.root, "gone", &gone));
        memset(b, 0x51 + how, sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, gone, 0, b, sizeof b));
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, sizeof b));
        /* What waits for a commit makes the flush try a round. */
        STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, gone, 0));
        fo_turns t = { 0u, PLACES, false };
        const stm_bdev_io_observer ob = { fo_refuse_in_turns, &t };
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
        STM_ASSERT_ERR(how == COMMIT ? stm_fs_commit(x.fs)
                                     : stm_fs_truncate(x.fs, x.ds, f, FO_SMALL + 4096u),
                       STM_EIO);
        STM_ASSERT_EQ(t.places, 3u * (unsigned)PLACES);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        stm_bdev_inject_writes_thin(g_fo_trial_dev, false);
        fo_patch(&x, 0, 0);
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, 0, got, sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
        fo_down(&x);
    }
}

/* About `room` free blocks, in runs of two: held[] is what lies between them. */
typedef struct { uint64_t at[2048]; unsigned n; } fo_spacers;

static void fo_holes(const fo *x, uint64_t room, fo_spacers *held)
{
    static uint64_t p[2048];
    stm_sync *s = stm_fs_sync_for_test(x->fs);
    stm_alloc *a = stm_sync_alloc(s, 0);
    const uint64_t all = stm_alloc_avail_blocks(a) + stm_alloc_slop_blocks(a);
    unsigned n = 0;
    held->n = 1u;
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, all - 2u * room, 0, &held->at[0]));
    while (stm_alloc_reserve_for_drain(a, 2u, 0, &p[n]) == STM_OK) STM_ASSERT_TRUE(++n < 2048u);
    stm_sync_dirty_release(s, 0u);          /* none of it is a drain's */
    const stm_sync_store_growth g = { .data_pieces = 2u * (uint64_t)n + 2u };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(x->fs, 0, 0, 0, &g));
    for (unsigned i = 0; i < n; i++) {
        if (i % 2u) held->at[held->n++] = p[i];
        else STM_ASSERT_OK(stm_alloc_free(a, p[i], stm_sync_current_gen(s)));
    }
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x->fs));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
}

/* Refuses the last piece of each place, after the others landed: the bytes of FO_SMALL
 * in as many pieces as they have blocks. */
static void fo_refuse_last_piece(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    unsigned *n = ctx;
    if (!is_write) return;
    const bool now = fo_places(len) && ++*n % (FO_SMALL / 4096u) == 0u,
               bad = fo_refused(now, len);
    stm_bdev_inject_write_range(g_fo_trial_dev, bad ? offset : 0, bad ? offset + len : 0);
}

/* Nor does one of many pieces, of which all but the last landed, each the whole of a free
 * run: here every run holds one block of the bytes. */
STM_TEST(fs_a_drain_a_device_refuses_takes_no_room_from_a_pool_of_holes) {
    enum { MIB = 1024 * 1024, TIMES = 3 };
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    static fo_spacers held;
    unsigned pieces = 0;
    const stm_bdev_io_observer ob = { fo_refuse_last_piece, &pieces };
    fo x = fo_up_sized("fo_refused_holes", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint64_t f = 0;
    size_t r = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    fo_holes(&x, stm_alloc_slop_blocks(stm_sync_alloc(s, 0)) + 40u, &held);
    memset(b, 0x47, sizeof b);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, sizeof b));
    STM_ASSERT_TRUE(stm_sync_avail_blocks(s) < 2u * (uint64_t)FO_SMALL / 4096u);
    g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
    for (unsigned i = 0; i < 3u * (unsigned)TIMES; i++) {
        STM_ASSERT_ERR(i % 3u == 0u   ? stm_fs_commit_all(x.fs)
                       : i % 3u == 1u ? stm_fs_commit(x.fs)
                                      : stm_fs_drain_for_test(x.fs), STM_EIO);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    }
    STM_ASSERT_TRUE(pieces >= 3u * (unsigned)TIMES * (FO_SMALL / 4096u));
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
    fo_patch(&x, 0, 0);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f, 0, got, sizeof got, &r));
    STM_ASSERT_EQ(r, sizeof got);
    STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
    const stm_sync_store_growth g = { .data_pieces = 2u * (uint64_t)held.n };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(x.fs, 0, 0, 0, &g));
    for (unsigned i = 0; i < held.n; i++)
        STM_ASSERT_OK(stm_fs_free(x.fs, held.at[i], stm_sync_current_gen(s)));
    fo_down(&x);
}

/* Leaves the first device `left` free blocks, the slop aside: *at is what lies on the
 * others. */
static void fo_leave(const fo *x, uint64_t left, uint64_t *at)
{
    const uint64_t n = stm_sync_avail_blocks(stm_fs_sync_for_test(x->fs));
    STM_ASSERT_TRUE(n >= left + 2u);
    STM_ASSERT_OK(stm_fs_reserve(x->fs, n - left, 0, at));
    STM_ASSERT_OK(stm_fs_commit(x->fs));
}

/* Refuses each place of more than *ctx bytes, and takes the shorter ones. */
static void fo_take_short(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    if (!is_write) return;
    const bool bad = fo_refused(fo_places(len) && len > *(const size_t *)ctx, len);
    stm_bdev_inject_write_range(g_fo_trial_dev, bad ? offset : 0, bad ? offset + len : 0);
}

/* Refuses every other place of data, the first of them. */
static void fo_refuse_every_other(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    unsigned *n = ctx;
    if (!is_write) return;
    const bool bad = fo_refused(fo_places(len) && (*n)++ % 2u == 0u, len);
    stm_bdev_inject_write_range(g_fo_trial_dev, bad ? offset : 0, bad ? offset + len : 0);
}

/* A file that was refused a place and found the next takes nothing from the others, whether
 * a commit follows the drain, or a snapshot's, or none, and however little is free. */
STM_TEST(fs_a_file_refused_a_place_takes_none_from_the_others) {
    enum { COMMIT, FLUSH, SNAPSHOT, HOW,
           MIB = 1024 * 1024, LEN = 4 * FO_SMALL, FILES = 3 };
    static uint8_t b[LEN];
    memset(b, 0x74, sizeof b);
    for (int how = 0; how < HOW; how++) {
        fo x = fo_up_sized("fo_commit_files", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f[FILES], at = 0, snap = 0;
        unsigned n = 0;
        const stm_bdev_io_observer ob = { fo_refuse_every_other, &n };
        for (unsigned i = 0; i < (unsigned)FILES; i++) {
            const char nm[2] = { (char)('f' + i), 0 };
            STM_ASSERT_OK(fo_create(&x, x.root, nm, &f[i]));
        }
        /* A block of theirs may need a run of two. */
        fo_leave(&x, (unsigned)FILES * 2u * (unsigned)LEN / 4096u + 16u, &at);
        for (unsigned i = 0; i < (unsigned)FILES; i++)
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i], 0, b, sizeof b));
        const uint64_t before = stm_sync_pending_free_blocks(s);
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
        STM_ASSERT_OK(how == COMMIT ? stm_fs_commit(x.fs)
                    : how == FLUSH  ? stm_fs_drain_for_test(x.fs)
                                    : stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
        STM_ASSERT_EQ(n, 2u * (unsigned)FILES);
        if (how == FLUSH) STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        fo_patch(&x, 0, 0);
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_OK(stm_fs_free(x.fs, at, stm_sync_current_gen(s)));
        fo_down(&x);
    }
}

/* What a device refuses of two files keeps a third one's bytes waiting for nothing, though
 * the pool has no place to spare: its own flush writes them. Each of the three is the third
 * once, since a drain comes to one of them first. */
STM_TEST(fs_a_run_a_device_refuses_keeps_no_other_files_flush_waiting) {
    enum { MIB = 1024 * 1024, LONG = 2 * MIB, STEP = 512 * 1024, FILES = 3 };
    static uint8_t b[STEP];
    size_t taken = (size_t)FO_SMALL + 4096u;
    const stm_bdev_io_observer ob = { fo_take_short, &taken };
    memset(b, 0x75, sizeof b);
    for (unsigned third = 0; third < (unsigned)FILES; third++) {
        fo x = fo_up_sized("fo_two_flushes", 8u * (uint64_t)MIB, 64u * (uint64_t)MIB);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f[FILES], at = 0;
        for (unsigned i = 0; i < (unsigned)FILES; i++) {
            const char nm[2] = { (char)('f' + i), 0 };
            STM_ASSERT_OK(fo_create(&x, x.root, nm, &f[i]));
        }
        fo_leave(&x, 2u * (2u * (uint64_t)LONG + FO_SMALL) / 4096u + 64u, &at);
        for (unsigned i = 0; i < (unsigned)FILES; i++)
            for (size_t o = 0; i != third && o < (size_t)LONG; o += (size_t)STEP)
                STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i], o, b, STEP));
        const uint64_t before = stm_sync_dirty_reserved(s);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[third], 0, b, FO_SMALL));
        const uint64_t held = stm_sync_dirty_reserved(s);
        STM_ASSERT_TRUE(before < held);
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
        for (unsigned i = 0; i < (unsigned)FILES; i++)
            if (i != third) STM_ASSERT_ERR(stm_fs_fsync(x.fs, x.ds, f[i], NULL), STM_EIO);
        STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, f[third], (uint64_t)FO_SMALL / 2u));
        STM_ASSERT_TRUE(stm_sync_dirty_reserved(s) < held);
        STM_ASSERT_ERR(stm_fs_commit(x.fs), STM_EIO);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        fo_patch(&x, 0, 0);
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
        STM_ASSERT_OK(stm_fs_free(x.fs, at, stm_sync_current_gen(s)));
        fo_down(&x);
    }
}

/* One bad block costs a drain nothing, however little is free: it goes behind it. */
STM_TEST(fs_a_drain_short_of_room_passes_by_a_bad_block) {
    enum { HALT, COMMIT, FLUSH, HOW,
           MIB = 1024 * 1024, LEN = 4 * FO_SMALL, RUN = LEN / 4096 + 1 };
    static uint8_t b[LEN];
    for (unsigned left = 140u; left < 440u; left += 20u) {
        const int how = (int)(left / 20u) % HOW;
        fo x = fo_up_sized("fo_halt_bad", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f = 0, at = 0;
        STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
        fo_leave(&x, left, &at);
        memset(b, (int)(left % 251u), sizeof b);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, sizeof b));
        const uint64_t before = stm_sync_pending_free_blocks(s);
        fo_patch(&x, fo_next_place(&x, RUN) + 5u, 1u);
        STM_ASSERT_OK(how == HALT   ? stm_fs_commit_all(x.fs)
                    : how == COMMIT ? stm_fs_commit(x.fs) : stm_fs_drain_for_test(x.fs));
        STM_ASSERT_EQ(stm_sync_dirty_reserved(s), 0u);
        if (how == FLUSH) STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
        fo_patch(&x, 0, 0);
        STM_ASSERT_OK(stm_fs_free(x.fs, at, stm_sync_current_gen(s)));
        fo_down(&x);
    }
}

typedef struct {
    stm_alloc *a;
    unsigned   writes;      /* tried so far */
    unsigned   refuse;      /* of them, the first */
    uint64_t   avail[7];    /* what others may take, as each was tried */
    uint64_t   fence;       /* a peer's, taken behind the first place */
} fo_watch;

static void fo_watch_room(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    fo_watch *w = ctx;
    if (!is_write) return;
    if (w->writes < 7u) w->avail[w->writes] = stm_alloc_avail_blocks(w->a);
    if (w->writes == 1u)
        STM_ASSERT_OK(stm_alloc_reserve(w->a, 2u, 0, &w->fence));
    const bool ok = w->writes++ >= w->refuse;
    stm_bdev_inject_write_range(g_fo_trial_dev, ok ? 0 : offset, ok ? 0 : offset + len);
}

/* What a drain gives back, or cannot because a peer has taken what lies beside it, is no
 * room for others while the drain goes on: the bytes need as much again. */
STM_TEST(fs_a_drain_that_was_refused_a_place_leaves_no_room_to_others) {
    enum { RUN = FO_SMALL / 4096 + 1 };
    fo x = fo_up("fo_watched", 0);
    uint64_t f[FO_SMALLS];
    fo_smalls(&x, f);
    fo_watch w = { .a = stm_sync_alloc(stm_fs_sync_for_test(x.fs), 0), .refuse = 6u };
    const uint64_t before = stm_alloc_avail_blocks(w.a);
    const stm_bdev_io_observer ob = { fo_watch_room, &w };
    g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
    STM_ASSERT_OK(stm_fs_commit_all(x.fs));
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
    /* The write, then the look at its place's start and end: a peer took what lies behind
     * that, so it waits for a commit. */
    STM_ASSERT_EQ(w.avail[0], before);
    STM_ASSERT_EQ(w.avail[1], before);
    STM_ASSERT_EQ(w.avail[2], before - 2u);
    STM_ASSERT_EQ(w.avail[3], before - (uint64_t)RUN - 2u);
    /* The second place is free again: it was the drain's, and the third is. */
    STM_ASSERT_EQ(w.avail[6], before - (uint64_t)RUN - 2u);
    STM_ASSERT_OK(stm_fs_free(x.fs, w.fence,
                              stm_sync_current_gen(stm_fs_sync_for_test(x.fs))));
    fo_down(&x);
}

typedef struct { unsigned reads, writes; } fo_ios;

static void fo_count_ios(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    fo_ios *n = ctx;
    (void)offset;
    (void)len;
    ++*(is_write ? &n->writes : &n->reads);
}

/* A device that is gone is asked for one file's run and not for every file's: no commit
 * could follow, and each try may take long to fail. A run that covers part of a record
 * reads that first. */
STM_TEST(fs_a_device_that_is_gone_is_asked_for_one_files_places) {
    static uint8_t b[FO_SMALL], got[FO_SMALL];
    for (int records = 0; records < 2; records++) {
        fo x = fo_up("fo_gone", 0);
        struct stm_bdev *d = stm_fs_bdev_for_test(x.fs);
        uint64_t f[FO_SMALLS];
        size_t r = 0;
        fo_ios n = { 0, 0 };
        const stm_bdev_io_observer ob = { fo_count_ios, &n };
        fo_smalls(&x, f);
        if (records) {
            STM_ASSERT_OK(stm_fs_commit(x.fs));
            for (unsigned i = 0; i < (unsigned)FO_SMALLS; i++)
                STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i], 4096, b, 4096));
            stm_sync_dcache_drain_for_test(stm_fs_sync_for_test(x.fs));
            stm_bdev_inject_read_range(d, 0, UINT64_MAX, -1, STM_EIO);
        }
        stm_bdev_set_io_observer_for_test(d, &ob);
        stm_bdev_inject_writes_read_only(d, true);
        for (unsigned i = 0; i < 3u; i++) {
            n = (fo_ios){ 0, 0 };
            STM_ASSERT_ERR(i < 2u ? stm_fs_commit(x.fs) : stm_fs_commit_all(x.fs),
                           records ? STM_EIO : STM_EROFS);
            if (records) {
                /* The record's, twice, and the labels'. */
                STM_ASSERT_TRUE(n.reads > 0u && n.reads < 2u * (unsigned)FO_SMALLS);
                STM_ASSERT_EQ(n.writes, 0u);
            } else {
                /* A place is written, and then looked at, at its start and its end. */
                STM_ASSERT_TRUE(n.writes > 0u && n.writes <= 3u * (i < 2u ? 16u : 64u));
            }
        }
        stm_bdev_inject_read_range_clear(d);
        stm_bdev_inject_writes_read_only(d, false);
        stm_bdev_set_io_observer_for_test(d, NULL);
        fo_remount(&x);
        for (unsigned i = 0; i < (unsigned)FO_SMALLS; i++) {
            STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f[i], 0, got, sizeof got, &r));
            STM_ASSERT_EQ(r, sizeof got);
            STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
        }
        fo_down(&x);
    }
}

static uint64_t g_fo_least, g_fo_most;
static unsigned g_fo_asked;

/* The bad patch lies where the runs of some lengths go: the others find a place. */
static void fo_refuse_lengths(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)ctx;
    if (!is_write) return;
    g_fo_asked++;
    const bool ok = len < g_fo_least || len > g_fo_most;
    stm_bdev_inject_write_range(g_fo_trial_dev, ok ? 0 : offset, ok ? 0 : offset + len);
}

static void fo_note_asked(void *ctx)
{
    unsigned *at = ctx;
    if (at[0] < 2u) at[1u + at[0]++] = g_fo_asked;
}

/* A flush that makes room writes the other files out past a run that no place takes:
 * each is offered one place, until a device refuses a second. So an op finds the room
 * their bytes held against it, though no commit can follow: a write, a truncate that
 * rewrites more than the pool keeps for it, and a promotion, also where a round is due.
 * Where the run lies among the files is chance, so each has it once. */
STM_TEST(fs_a_write_finds_the_room_behind_a_run_no_place_takes) {
    enum { WRITE, CUT, HOT, HOT_DUE, OPS, MIB = 1024 * 1024, CUT_TO = 130 * 4096, COLD = 40000 };
    static uint8_t b[FO_SMALL], got[FO_SMALL], big[MIB];
    memset(b, 0x6b, sizeof b);
    for (unsigned at = 0; at < (unsigned)OPS * (unsigned)FO_SMALLS; at++) {
        const unsigned bad = at % (unsigned)FO_SMALLS, op = at / (unsigned)FO_SMALLS;
        fo x = fo_up_sized("fo_behind", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
        stm_sync *s = stm_fs_sync_for_test(x.fs);
        uint64_t f[FO_SMALLS], mine = 0;
        size_t r = 0;
        fo_smalls(&x, f);
        STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
        STM_ASSERT_OK(fo_create(&x, x.root, "was", &(uint64_t){ 0 }));
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine, 0, op == CUT ? big : b,
                                   op == CUT ? sizeof big : op == WRITE ? sizeof b : (size_t)COLD));
        if (op == HOT || op == HOT_DUE)
            STM_ASSERT_OK(stm_fs_migrate_to_cold(x.fs, x.ds, mine));
        fo_all_but(&x, op == CUT ? (size_t)MIB : 11u * (size_t)FO_SMALL);
        if (op == HOT_DUE) {
            STM_ASSERT_OK(stm_fs_truncate(x.fs, x.ds, f[(bad + 1u) % FO_SMALLS], 0));
            STM_ASSERT_TRUE(stm_sync_pending_free_blocks(s) != 0u);
        }
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[bad], (uint64_t)MIB, b, sizeof b));
        for (unsigned i = 0; stm_sync_avail_blocks(s) >= (op == WRITE ? 16u : 3u); i++) {
            STM_ASSERT_TRUE(i < 128u);
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[(bad + 1u + i % 7u) % FO_SMALLS],
                                       (i + 1u) * (uint64_t)MIB, b, 4096u));
        }
        const uint64_t gen = stm_sync_current_gen(s);
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        g_fo_least = FO_SMALL;
        g_fo_most = 2u * (uint64_t)FO_SMALL;
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev,
                                          &(stm_bdev_io_observer){ fo_refuse_lengths, NULL });
        STM_ASSERT_OK(op == WRITE ? stm_fs_write(x.fs, x.ds, mine, 0, b, sizeof b)
                    : op == CUT   ? stm_fs_truncate(x.fs, x.ds, mine, CUT_TO)
                                  : stm_fs_promote_to_hot(x.fs, x.ds, mine));
        STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        fo_patch(&x, 0, 0);
        fo_remount(&x);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f[bad], (uint64_t)MIB, got, sizeof got, &r));
        STM_ASSERT_EQ(r, sizeof got);
        STM_ASSERT_TRUE(memcmp(got, b, sizeof b) == 0);
        fo_down(&x);
    }
}

/* A run dropped because its record cannot be read ends no flush: the commit after it
 * holds the other files' bytes. */
STM_TEST(fs_a_run_that_is_dropped_keeps_no_other_from_being_written) {
    static uint8_t b[4096], got[4096];
    memset(b, 0x35, sizeof b);
    for (unsigned bad = 0; bad < (unsigned)FO_SMALLS; bad++) {
        fo x = fo_up("fo_dropped", 0);
        struct stm_bdev *d = stm_fs_bdev_for_test(x.fs);
        uint64_t f[FO_SMALLS], place = 0;
        size_t r = 0;
        static const uint8_t zero[FO_SMALL];
        for (unsigned i = 0; i < (unsigned)FO_SMALLS; i++) {
            char nm[16];
            snprintf(nm, sizeof nm, "f%u", i);
            STM_ASSERT_OK(fo_create(&x, x.root, nm, &f[i]));
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i], 0, zero, sizeof zero));
            if (i == bad) place = fo_next_place(&x, FO_SMALL / 4096u + 1u);
            STM_ASSERT_OK(stm_fs_commit(x.fs));
        }
        for (unsigned i = 0; i < (unsigned)FO_SMALLS; i++)
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i], 4096, b, sizeof b));
        stm_sync_dcache_drain_for_test(stm_fs_sync_for_test(x.fs));
        stm_bdev_inject_read_range(d, place * 4096u, (place + 1u) * 4096u, -1, STM_EIO);
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        STM_ASSERT_EQ(stm_sync_dirty_reserved(stm_fs_sync_for_test(x.fs)), 0u);
        for (unsigned i = 0; i < (unsigned)FO_SMALLS; i++) {
            const stm_status s = stm_fs_fsync(x.fs, x.ds, f[i], NULL);
            STM_ASSERT_EQ(s, i == bad ? STM_EIO : STM_OK);
        }
        stm_bdev_inject_read_range_clear(d);
        fo_remount(&x);
        for (unsigned i = 0; i < (unsigned)FO_SMALLS; i++) {
            STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, f[i], 4096, got, sizeof got, &r));
            STM_ASSERT_EQ(r, sizeof got);
            STM_ASSERT_EQ(memcmp(got, i == bad ? zero : b, sizeof got), 0);
        }
        fo_down(&x);
    }
}

/* A device that is gone is asked for one more file than by a commit's flush, however
 * many have bytes. */
STM_TEST(fs_a_flush_for_room_ends_at_the_second_file_refused) {
    enum { MIB = 1024 * 1024 };
    static const uint8_t b[FO_SMALL];
    unsigned asked[2];
    for (unsigned all = 0; all < 2u; all++) {
        fo x = fo_up_sized("fo_two_refused", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
        uint64_t f[FO_SMALLS], mine = 0;
        unsigned at[3] = { 0, 0, 0 };
        fo_smalls(&x, f);
        STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
        fo_all_but(&x, 4u * (size_t)FO_SMALL);
        for (unsigned i = 0; !fo_full(&x); i++)
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[i % (all ? FO_SMALLS : 2)],
                                       (i + 1u) * (uint64_t)MIB, b, 4096u));
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        g_fo_least = 0u;
        g_fo_most = UINT64_MAX;
        g_fo_asked = 0u;
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev,
                                          &(stm_bdev_io_observer){ fo_refuse_lengths, NULL });
        stm_fs_set_refused_hook_for_test(x.fs, fo_note_asked, at);
        STM_ASSERT_ERR(stm_fs_write(x.fs, x.ds, mine, 0, b, sizeof b), STM_ENOSPC);
        stm_fs_set_refused_hook_for_test(x.fs, NULL, NULL);
        STM_ASSERT_EQ(at[0], 2u);
        asked[all] = at[2] - at[1];
        g_fo_asked = 0u;
        STM_ASSERT_ERR(stm_fs_commit(x.fs), STM_EIO);
        /* The second file's one place, written, and looked at at its start and its end. */
        STM_ASSERT_TRUE(asked[all] > g_fo_asked && asked[all] <= g_fo_asked + 3u);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
        fo_patch(&x, 0, 0);
        fo_down(&x);
    }
    STM_ASSERT_EQ(asked[1], asked[0]);
}

/* What a drain wrote and the index then refused is free again as well. */
STM_TEST(fs_what_an_index_step_refuses_costs_no_room) {
    static const uint8_t b[FO_SMALL];
    fo x = fo_up("fo_index_lost", 0);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint64_t f = 0, other = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f, 0, b, sizeof b));
    const uint64_t gen = stm_sync_current_gen(s), before = stm_sync_pending_free_blocks(s);
    for (unsigned i = 0; i < 2u; i++) {
        stm_extent_fail_next_put_for_test(stm_sync_extent_index(s), 1u, STM_ECORRUPT);
        STM_ASSERT_ERR(stm_fs_commit(x.fs), STM_ECORRUPT);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
    }
    /* Another place would not help it: none is tried, also where the device refused the
     * one before. */
    static const stm_bdev_io_observer ob = { fo_refuse_some, NULL };
    g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
    g_fo_refuse = 1u;
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
    stm_extent_fail_next_put_for_test(stm_sync_extent_index(s), 1u, STM_ECORRUPT);
    STM_ASSERT_ERR(stm_fs_commit(x.fs), STM_ECORRUPT);
    STM_ASSERT_EQ(g_fo_refuse, 0u);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
    stm_bdev_set_io_observer_for_test(g_fo_trial_dev, NULL);
    fo_patch(&x, 0, 0);
    STM_ASSERT_OK(fo_create(&x, x.root, "other", &other));
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_down(&x);
}

typedef struct {
    uint64_t off, len, ino;
} fo_rec;

static bool fo_longest_cold(const stm_extent_record *e, void *c_)
{
    fo_rec *c = c_;
    if (e->kind == STM_EXTENT_KIND_COLD && e->len > c->len) {
        c->off = e->off;
        c->len = e->len;
    }
    return true;
}

/* A cold file of FO_LONG bytes, which b gets, with a record longer than a drain writes:
 * that record. */
enum { FO_LONG = 24 * 1024 * 1024 };
static fo_rec fo_long_cold(const fo *x, uint8_t *b)
{
    enum { PART = 4 * 1024 * 1024 };
    stm_sync *s = stm_fs_sync_for_test(x->fs);
    uint64_t z = 0x1234567887654321ull;
    fo_rec r = { 0 };
    for (size_t j = 0; j < (size_t)FO_LONG; j += 8u) {
        z ^= z << 13;
        z ^= z >> 7;
        z ^= z << 17;
        memcpy(b + j, &z, 8);
    }
    STM_ASSERT_OK(fo_create(x, x->root, "cold", &r.ino));
    for (size_t j = 0; j < (size_t)FO_LONG; j += (size_t)PART)
        STM_ASSERT_OK(stm_fs_write(x->fs, x->ds, r.ino, j, b + j, PART));
    STM_ASSERT_OK(stm_fs_commit(x->fs));
    stm_sync_set_cold_chunks_uncapped_for_test(s, true);
    STM_ASSERT_OK(stm_fs_migrate_to_cold(x->fs, x->ds, r.ino));
    stm_sync_set_cold_chunks_uncapped_for_test(s, false);
    for (unsigned i = 0; i < 2u; i++) STM_ASSERT_OK(stm_fs_commit(x->fs));
    STM_ASSERT_OK(stm_extent_iter(stm_sync_extent_index(s), x->ds, r.ino,
                                  fo_longest_cold, &r));
    STM_ASSERT_TRUE(r.len > STM_FS_RECORDSIZE_MAX);
    return r;
}

/* A drain that brought such a record back has spent its run's claims, and asks for them
 * again at its next place. The unmount goes on where it gets none, whichever of its
 * writes was refused: its bytes are lost where it ends. */
STM_TEST(fs_an_unmount_goes_on_past_a_claim_that_is_refused) {
    enum { MIB = 1024 * 1024 };
    uint8_t *b = malloc(FO_LONG), *got = malloc(FO_LONG);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    unsigned at = 1;
    for (bool met = true; met; at++) {
        fo x = fo_up_sized("fo_claim_gone", 8u * (uint64_t)MIB, 192u * (uint64_t)MIB);
        const fo_rec r = fo_long_cold(&x, b);
        unsigned left = at;
        const stm_bdev_io_observer ob = { fo_refuse_one, &left };
        size_t n = 0;
        memset(b + r.off + 8192u, 0x5b, 4096u);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, r.ino, r.off + 8192u, b + r.off + 8192u, 4096u));
        g_fo_trial_dev = stm_fs_bdev_for_test(x.fs);
        stm_bdev_set_io_observer_for_test(g_fo_trial_dev, &ob);
        stm_fs_refuse_admissions_for_test(x.fs, 8u);
        stm_fs_refuse_drain_claims_for_test(x.fs, 8u);
        fo_remount(&x);
        met = left == 0u;
        for (size_t o = 0; o < (size_t)FO_LONG; o += n) {
            STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, r.ino, o, got + o, (size_t)FO_LONG - o, &n));
            STM_ASSERT_TRUE(n != 0u);
        }
        STM_ASSERT_TRUE(memcmp(got, b, FO_LONG) == 0);
        fo_down(&x);
    }
    STM_ASSERT_TRUE(at > 4u);               /* two parts and the bytes over them */
    free(got);
    free(b);
}

/* A drain that must bring back a cold record longer than one of its own, as only
 * pools of before the cap on a chunk hold, loses no part's blocks in an outage, nor where
 * the first part landed and the second did not. */
STM_TEST(fs_an_outage_costs_a_drains_promote_no_part) {
    enum { MIB = 1024 * 1024, LONG = FO_LONG, TRIES = 20 };
    fo x = fo_up_sized("fo_promote", 8u * (uint64_t)MIB, 192u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    struct stm_bdev *d = stm_fs_bdev_for_test(x.fs);
    uint8_t *b = malloc(LONG), *got = malloc(LONG);
    STM_ASSERT_TRUE(b != NULL && got != NULL);
    const fo_rec r = fo_long_cold(&x, b);
    const uint64_t cold = r.ino;
    memset(b + r.off + 8192u, 0x5a, 4096u);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, cold, r.off + 8192u,
                               b + r.off + 8192u, 4096u));
    STM_ASSERT_TRUE(stm_sync_dirty_reserved(s) != 0u);
    const uint64_t before = stm_sync_pending_free_blocks(s);
    const uint64_t part = 8u * (uint64_t)MIB / 4096u + 1u;
    stm_bdev_inject_writes_read_only(d, true);
    STM_ASSERT_ERR(stm_fs_fsync(x.fs, x.ds, cold, NULL), STM_EROFS);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
    stm_bdev_inject_writes_read_only(d, false);
    /* The first part has a good place here, and no other has, with all in front of that
     * taken. */
    stm_alloc *a = stm_sync_alloc(s, 0);
    uint64_t held[FO_FRONT];
    const uint64_t good = fo_next_place(&x, part);
    unsigned nh = fo_fill_front(&x, good, held);
    fo_patch(&x, good + part, 1u << 20);
    STM_ASSERT_ERR(stm_fs_fsync(x.fs, x.ds, cold, NULL), STM_EIO);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
    fo_patch(&x, 0, 0);
    while (nh != 0u) STM_ASSERT_OK(stm_alloc_unreserve_joining(a, held[--nh]));
    stm_bdev_inject_writes_read_only(d, true);
    for (unsigned i = 0; i < (unsigned)TRIES; i++) {
        STM_ASSERT_ERR(stm_fs_fsync(x.fs, x.ds, cold, NULL), STM_EROFS);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), before);
    }
    stm_bdev_inject_writes_read_only(d, false);
    /* The second part's place refused, and both are placed again in the same drain. */
    unsigned second = 2;
    const stm_bdev_io_observer ob = { fo_refuse_one, &second };
    g_fo_trial_dev = d;
    stm_bdev_set_io_observer_for_test(d, &ob);
    STM_ASSERT_OK(stm_fs_fsync(x.fs, x.ds, cold, NULL));
    stm_bdev_set_io_observer_for_test(d, NULL);
    STM_ASSERT_EQ(second, 0u);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_remount(&x);
    size_t n = 0;
    for (size_t at = 0; at < (size_t)LONG; at += n) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, cold, at, got + at,
                                  (size_t)LONG - at, &n));
        STM_ASSERT_TRUE(n != 0u);
    }
    STM_ASSERT_TRUE(memcmp(got, b, LONG) == 0);
    free(got);
    free(b);
    fo_down(&x);
}

/* A flush gives back a range's charge as it goes: where it fails half way there may
 * be room, and the op it was for finds it. */
STM_TEST(fs_a_write_finds_the_room_a_flush_that_failed_made) {
    enum { MIB = 1024 * 1024, GOES = 12 };
    static const uint8_t b[FO_SMALL];
    fo x = fo_up_sized("fo_half_flush", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint64_t f[FO_SMALLS], mine = 0;
    fo_smalls(&x, f);
    STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
    fo_all_but(&x, 4u * (size_t)FO_SMALL);
    unsigned n = 0;
    for (; !fo_full(&x); n++) {
        STM_ASSERT_TRUE(n < 64u);
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, f[0], (n + 1u) * (uint64_t)MIB, b,
                                   4096u));
    }
    STM_ASSERT_TRUE(n > (unsigned)GOES);
    stm_fs_fail_drains_after_for_test(x.fs, STM_EBACKEND, GOES);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine, 0, b, sizeof b));
    STM_ASSERT_TRUE(stm_sync_dirty_reserved(s) != 0u);
    stm_fs_fail_drains_for_test(x.fs, STM_OK);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_down(&x);
}

/* The chunks of a cold file that went have no reference, and are neither free nor
 * pending until a commit's sweep: an op out of room runs the commits they need. */
STM_TEST(fs_a_write_finds_the_room_of_a_deleted_cold_file) {
    enum { MIB = 1024 * 1024 };
    fo x = fo_up_sized("fo_cold_gone", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    stm_sync *s = stm_fs_sync_for_test(x.fs);
    uint8_t *b = malloc(MIB);
    STM_ASSERT_TRUE(b != NULL);
    uint32_t r = 1u;
    for (size_t i = 0; i < (size_t)MIB; i++) {
        r = r * 1664525u + 1013904223u;
        b[i] = (uint8_t)(r >> 24);
    }
    uint64_t cold = 0, mine = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "cold", &cold));
    STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, cold, 0, b, MIB));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(x.fs, x.ds, cold));
    fo_all_but(&x, 0);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("cold")));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
    STM_ASSERT_TRUE(stm_sync_avail_blocks(s) < 16u);
    STM_ASSERT_TRUE(stm_cas_unreferenced(stm_sync_cas_index(s)) != 0u);
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, mine, 0, b, 65536));
    STM_ASSERT_EQ(stm_cas_unreferenced(stm_sync_cas_index(s)), 0u);
    free(b);
    fo_down(&x);
}

typedef struct {
    const fo   *x;
    uint64_t    first, second, taker;
    pthread_t   t;
    atomic_bool asks, over;
    stm_status  s[3];
} fo_meanwhile;

static _Thread_local bool fo_is_the_asker;

static void fo_none_due(void *arg)
{
    fo_meanwhile *m = arg;
    if (!fo_is_the_asker || atomic_exchange(&m->asks, true)) return;
    (void)fo_wait(&m->over, 20000);
}

static void *fo_meanwhile_run(void *arg)
{
    fo_meanwhile *m = arg;
    static const uint8_t b[65536];
    if (!fo_wait(&m->asks, 20000)) return NULL;
    m->s[0] = stm_fs_truncate(m->x->fs, m->x->ds, m->first, 0);
    m->s[1] = stm_fs_write(m->x->fs, m->x->ds, m->taker, 0, b, sizeof b);
    m->s[2] = stm_fs_truncate(m->x->fs, m->x->ds, m->second, 0);
    atomic_store(&m->over, true);
    return NULL;
}

/* Nothing is due when an op looks, and before it asks whether somebody committed
 * another one has, for room that it took itself, and more is freed after it. The
 * try that is worth it finds that pending, and is not the last. */
STM_TEST(fs_an_op_looks_again_after_another_ones_commit) {
    enum { MIB = 1024 * 1024 };
    fo x = fo_up_sized("fo_meanwhile", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    static const uint8_t b[65536];
    fo_meanwhile m = { .x = &x,
                       .s = { STM_EBACKEND, STM_EBACKEND, STM_EBACKEND } };
    uint64_t mine = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "first", &m.first));
    STM_ASSERT_OK(fo_create(&x, x.root, "second", &m.second));
    STM_ASSERT_OK(fo_create(&x, x.root, "taker", &m.taker));
    STM_ASSERT_OK(fo_create(&x, x.root, "mine", &mine));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, m.first, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, m.second, 0, b, sizeof b));
    fo_all_but(&x, 0);
    stm_fs_set_none_due_hook_for_test(x.fs, fo_none_due, &m);
    STM_ASSERT_EQ(pthread_create(&m.t, NULL, fo_meanwhile_run, &m), 0);
    fo_is_the_asker = true;
    const stm_status s = stm_fs_write(x.fs, x.ds, mine, 0, b, sizeof b);
    fo_is_the_asker = false;
    STM_ASSERT_EQ(pthread_join(m.t, NULL), 0);
    stm_fs_set_none_due_hook_for_test(x.fs, NULL, NULL);
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(m.s[i]);
    STM_ASSERT_TRUE(atomic_load(&m.over));
    STM_ASSERT_OK(s);
    fo_down(&x);
}

/* An append that ran out of room part way is a short one, though the sweep
 * would find some: tried again, it would put its first part twice. */
STM_TEST(fs_a_short_append_is_not_tried_again) {
    enum { MIB = 1024 * 1024, MORE = 12 * MIB };
    fo x = fo_up_sized("fo_append", 8u * (uint64_t)MIB, 48u * (uint64_t)MIB);
    uint64_t w = 0, spare = 0, fill = 0, at = 0;
    uint8_t *b = calloc(1, MORE);
    STM_ASSERT_TRUE(b != NULL);
    STM_ASSERT_OK(fo_create(&x, x.root, "w", &w));
    STM_ASSERT_OK(fo_create(&x, x.root, "spare", &spare));
    STM_ASSERT_OK(fo_create(&x, x.root, "fill", &fill));
    uint64_t o = fo_orphan(&x, "big", 4u * MIB, /*listed=*/false);
    /* Room for a first piece, 8 MiB, and not for the rest. */
    for (unsigned i = 0; i < 9u; i++)
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, spare, i * (uint64_t)MIB, b,
                                   MIB));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    for (size_t step = MIB; step >= 4096u; step /= 16u) {
        while (stm_fs_write(x.fs, x.ds, fill, at, b, step) == STM_OK) {
            at += step;
            STM_ASSERT_TRUE(at < 48u * (uint64_t)MIB);
        }
    }
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("spare")));
    for (unsigned i = 0; i < 2u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_remount(&x);
    const uint64_t gen = stm_load_le64(fo_stat(&x, w).si_gen);
    size_t wrote = 0, rest = 0;
    STM_ASSERT_OK(stm_fs_append_if_gen(x.fs, x.ds, w, gen, b, MORE, &wrote));
    STM_ASSERT_EQ(wrote, (size_t)8 * MIB);
    STM_ASSERT_EQ(stm_load_le64(fo_stat(&x, w).si_size), (uint64_t)wrote);
    STM_ASSERT_TRUE(fo_is_orphan(&x, o));
    /* The rest, none of which fits, finds room. */
    STM_ASSERT_OK(stm_fs_append_if_gen(x.fs, x.ds, w, gen, b, MORE - wrote,
                                       &rest));
    STM_ASSERT_EQ(rest, (size_t)MORE - wrote);
    STM_ASSERT_FALSE(fo_still(&x, o));
    STM_ASSERT_EQ(stm_load_le64(fo_stat(&x, w).si_size), (uint64_t)MORE);
    free(b);
    fo_down(&x);
}

enum { FO_WEIGHT = 8000 };

/* Files of FO_WEIGHT bytes of attributes beside those there are, until no other
 * is made; how many there are. */
static unsigned fo_fill_meta(const fo *x)
{
    static const uint8_t val[FO_WEIGHT];
    for (unsigned n = 0;; n++) {
        STM_ASSERT_TRUE(n < 20000u);
        char nm[32];
        uint64_t ino = 0;
        bool replaced = false;
        snprintf(nm, sizeof nm, "f-%u", n);
        stm_status s = fo_create(x, x->root, nm, &ino);
        if (s == STM_EEXIST) continue;
        if (s != STM_OK) {
            STM_ASSERT_ERR(s, STM_ENOSPC);
            STM_ASSERT_OK(stm_fs_commit(x->fs));
            return n;
        }
        (void)stm_fs_setxattr(x->fs, x->ds, ino, FO_NAME("user.w"), val,
                              FO_WEIGHT, 0, &replaced);
        if (n % 16u == 15u) STM_ASSERT_OK(stm_fs_commit(x->fs));
    }
}

/* An orphan of FO_WEIGHT bytes of attributes, held by the caller. */
static uint64_t fo_heavy(const fo *x, const char *nm)
{
    static const uint8_t val[FO_WEIGHT];
    bool replaced = false;
    const uint64_t ino = fo_orphan(x, nm, 0, /*listed=*/false);
    STM_ASSERT_OK(stm_fs_setxattr(x->fs, x->ds, ino, FO_NAME("user.w"), val,
                                  FO_WEIGHT, 0, &replaced));
    return ino;
}

/* The `i`th of a run of one op, which takes some room each time. */
typedef enum { FO_CREATE, FO_SETXATTR, FO_SYMLINK, FO_RENAME, FO_WRITE } fo_kind;

static stm_status fo_nth(const fo *x, fo_kind k, uint64_t f, unsigned i)
{
    static const uint8_t b[8192];
    char nm[32], prev[32];
    uint64_t ino = 0;
    bool replaced = false;
    snprintf(nm, sizeof nm, "user.n%u", i);
    snprintf(prev, sizeof prev, "user.n%u", i - 1u);
    switch (k) {
    case FO_CREATE: return fo_create(x, x->root, nm, NULL);
    case FO_SETXATTR:
        return stm_fs_setxattr(x->fs, x->ds, f, FO_NAME(nm), b, 4000u,
                               STM_FS_XATTR_CREATE, &replaced);
    case FO_SYMLINK:
        return stm_fs_symlink(x->fs, x->ds, x->root, FO_NAME(nm),
                              (const uint8_t *)"t", 1, 0, 0, &ino);
    case FO_RENAME:
        return stm_fs_rename(x->fs, x->ds, x->root,
                             FO_NAME(i ? prev : "s"), x->root, FO_NAME(nm), 0);
    case FO_WRITE:
        return stm_fs_write(x->fs, x->ds, f, i * UINT64_C(16384), b, sizeof b);
    }
    return STM_ERANGE;
}

/* The op on a full area a crash left orphans in. The first 64 the sweep
 * takes, in key order, are empty files, whose records give back no whole
 * node: it goes on to those past them. */
static void fo_full_meta_leg(const char *tag, fo_kind k)
{
    fo x = fo_up(tag, UINT64_C(4) * 1024u * 1024u);
    enum { LIGHT = 70, HEAVY = 40 };
    uint64_t f = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "s", &f));
    for (unsigned i = 0; i < LIGHT + HEAVY; i++) {
        char nm[32];
        snprintf(nm, sizeof nm, "orphan-%u", i);
        (void)(i < LIGHT ? fo_orphan(&x, nm, 0, /*listed=*/false)
                         : fo_heavy(&x, nm));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    (void)fo_fill_meta(&x);
    unsigned n = 0, m = 0;
    while (fo_nth(&x, FO_SETXATTR, f, m) == STM_OK) m++;
    stm_status s = STM_ENOSPC;
    while (k != FO_SETXATTR && (s = fo_nth(&x, k, f, n)) == STM_OK) {
        n++;
        STM_ASSERT_TRUE(n < 4000u);
    }
    if (k == FO_SETXATTR) n = m;
    STM_ASSERT_ERR(s, STM_ENOSPC);
    const size_t live = fo_live(&x);
    fo_remount(&x);
    /* A mount may leave it a little more room than it was refused at. */
    unsigned more = 0;
    do {
        STM_ASSERT_OK(fo_nth(&x, k, f, n + more));
        more++;
        STM_ASSERT_TRUE(more < 200u);
    } while (fo_live(&x) + LIGHT > live + more);
    fprintf(stderr, "%u fitted, then %u; %zu records, then %zu\n", n, more,
            live, fo_live(&x));
    fo_down(&x);
}

STM_TEST(fs_a_create_on_a_full_metadata_area_finds_what_a_crash_left) {
    fo_full_meta_leg("fo_full_create", FO_CREATE);
}
STM_TEST(fs_a_setxattr_on_a_full_metadata_area_finds_what_a_crash_left) {
    fo_full_meta_leg("fo_full_setxattr", FO_SETXATTR);
}
STM_TEST(fs_a_symlink_on_a_full_metadata_area_finds_what_a_crash_left) {
    fo_full_meta_leg("fo_full_symlink", FO_SYMLINK);
}
STM_TEST(fs_a_rename_on_a_full_metadata_area_finds_what_a_crash_left) {
    fo_full_meta_leg("fo_full_rename", FO_RENAME);
}
STM_TEST(fs_a_write_on_a_full_metadata_area_finds_what_a_crash_left) {
    fo_full_meta_leg("fo_full_write", FO_WRITE);
}

static void fo_count_hook(bool in, void *arg)
{
    if (in) atomic_fetch_add((atomic_uint *)arg, 1u);
}

/* Those commits that ran. */
static void fo_pressed_hook(void *arg)
{
    atomic_fetch_add((atomic_uint *)arg, 1u);
}

/* An op that has no room after its commit is not tried again for that: the
 * commit was its own, whichever op it is. */
STM_TEST(fs_an_op_refused_on_a_full_metadata_area_commits_once) {
    fo x = fo_up("fo_full_once", UINT64_C(4) * 1024u * 1024u);
    uint64_t f = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "s", &f));
    fo_write(&x, f, 0, 8192, 1);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    (void)fo_fill_meta(&x);
    static const fo_kind kinds[] = { FO_SETXATTR, FO_CREATE, FO_WRITE };
    unsigned at = 0;
    for (unsigned k = 0; k < 3u; k++)
        while (fo_nth(&x, kinds[k], f, at) == STM_OK)
            STM_ASSERT_TRUE(++at < 4000u);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    atomic_uint commits = 0;
    stm_fs_set_pressed_hook_for_test(x.fs, fo_pressed_hook, &commits);
    for (unsigned k = 0; k < 6u; k++) {
        atomic_store(&commits, 0u);
        STM_ASSERT_ERR(fo_nth(&x, kinds[k % 3u], f, 5000u + k), STM_ENOSPC);
        STM_ASSERT_EQ(atomic_load(&commits), 1u);
    }
    stm_fs_set_pressed_hook_for_test(x.fs, NULL, NULL);
    fo_down(&x);
}

/* A file of `n` extents, in key order on few leaves. */
static void fo_many_extents(const fo *x, const char *nm, unsigned n)
{
    uint64_t f = 0;
    STM_ASSERT_OK(fo_create(x, x->root, nm, &f));
    for (unsigned i = 0; i < n; i++) {
        fo_write(x, f, i * UINT64_C(8192), 4096u, 1);
        if (i % 64u == 63u) STM_ASSERT_OK(stm_fs_commit(x->fs));
    }
    STM_ASSERT_OK(stm_fs_commit(x->fs));
    STM_ASSERT_EQ(fo_extents(x, f), (size_t)n);
}

typedef struct {
    const fo   *x;
    uint64_t    small;          /* the other op's file */
    pthread_t   op;
    bool        beside, done;
    stm_status  other;
    unsigned    presses;        /* the op's own */
} fo_reach;

static void *fo_reach_other(void *arg)
{
    fo_reach *r = arg;
    r->other = stm_fs_chmod(r->x->fs, r->x->ds, r->small, 0600u);
    return NULL;
}

/* As the op is about to commit, another one, refused too, has. */
static void fo_reach_hook(bool locked, void *arg)
{
    fo_reach *r = arg;
    pthread_t t;
    if (locked || r->done || !pthread_equal(pthread_self(), r->op)) return;
    r->done = true;
    if (!r->beside) return;
    if (pthread_create(&t, NULL, fo_reach_other, r) == 0)
        (void)pthread_join(t, NULL);
}

static void fo_reach_pressed(void *arg)
{
    fo_reach *r = arg;
    r->presses += pthread_equal(pthread_self(), r->op) != 0;
}

/* The unlink of a file whose extents lie on few leaves of many fits, and does
 * not if each extent counts as a leaf of its own. What the op measured of
 * them held for the epoch it was refused in: it measures again in the next
 * one, whoever's commit began that. */
STM_TEST(fs_a_refused_unlink_measures_its_extents_again) {
    enum { EXTENTS = 200, ATTRS = 300 };
    static const uint8_t val[2000];
    for (unsigned leg = 0; leg < 2u; leg++) {
        fo x = fo_up_sized("fo_reach", UINT64_C(4) * 1024u * 1024u,
                           UINT64_C(64) * 1024u * 1024u);
        fo_reach r = { .x = &x, .op = pthread_self(), .beside = leg == 1u };
        STM_ASSERT_OK(fo_create(&x, x.root, "small", &r.small));
        fo_many_extents(&x, "big", EXTENTS);
        /* The rest of the tree: far more leaves than the file's own. */
        for (unsigned i = 0; i < ATTRS; i++) {
            char nm[16];
            bool replaced = false;
            snprintf(nm, sizeof nm, "user.%u", i);
            STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, r.small, FO_NAME(nm),
                                          val, sizeof val, 0, &replaced));
            if (i % 64u == 63u) STM_ASSERT_OK(stm_fs_commit(x.fs));
        }
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        stm_fs_set_pressure_hook_for_test(x.fs, fo_reach_hook, &r);
        stm_fs_set_pressed_hook_for_test(x.fs, fo_reach_pressed, &r);
        stm_fs_refuse_admissions_for_test(x.fs, 1u + leg);
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("big")));
        stm_fs_refuse_admissions_for_test(x.fs, 0u);
        stm_fs_set_pressure_hook_for_test(x.fs, NULL, NULL);
        stm_fs_set_pressed_hook_for_test(x.fs, NULL, NULL);
        STM_ASSERT_TRUE(r.done);
        STM_ASSERT_OK(r.other);
        STM_ASSERT_EQ(r.presses, leg == 0u ? 1u : 0u);
        fo_down(&x);
    }
}

/* Unlinked files closed one after another on a full area: each goes at its
 * close. And an unlink's own sweep frees what a crash left there. */
STM_TEST(fs_a_full_metadata_area_frees_each_file_at_its_close) {
    fo x = fo_up("fo_full_close", UINT64_C(4) * 1024u * 1024u);
    enum { HEAVY = 24, OPEN = 20 };
    uint64_t o[HEAVY];
    for (unsigned i = 0; i < HEAVY; i++) {
        char nm[32];
        snprintf(nm, sizeof nm, "orphan-%u", i);
        o[i] = fo_heavy(&x, nm);
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    (void)fo_fill_meta(&x);
    for (unsigned i = 0; i < OPEN; i++) {
        fo_close(&x, o[i]);
        fo_assert_gone(&x, o[i]);
    }
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));

    (void)fo_fill_meta(&x);
    fo_remount(&x);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("f-0")));
    unsigned left = 0;
    for (unsigned i = OPEN; i < HEAVY; i++) left += fo_still(&x, o[i]);
    STM_ASSERT_TRUE(left < (unsigned)(HEAVY - OPEN));
    fo_down(&x);
}

/* A close whose free has no room before a commit runs one, and so does an
 * op's own sweep. */
STM_TEST(fs_a_close_and_a_sweep_commit_for_the_room_to_free) {
    fo x = fo_up("fo_commits", 0);
    atomic_uint commits = 0;
    uint64_t o = fo_orphan(&x, "o", 20000, /*listed=*/false);
    stm_fs_set_pressure_hook_for_test(x.fs, fo_count_hook, &commits);
    stm_fs_refuse_admissions_for_test(x.fs, 1u);
    fo_close(&x, o);
    fo_assert_gone(&x, o);
    STM_ASSERT_EQ(atomic_load(&commits), 1u);

    o = fo_orphan(&x, "o", 20000, /*listed=*/false);
    fo_remount(&x);
    stm_fs_set_pressure_hook_for_test(x.fs, fo_count_hook, &commits);
    stm_fs_refuse_admissions_for_test(x.fs, 2u);        /* the create, too */
    STM_ASSERT_OK(fo_create(&x, x.root, "a", NULL));
    STM_ASSERT_FALSE(fo_still(&x, o));
    STM_ASSERT_EQ(atomic_load(&commits), 3u);

    /* One that stayed for want of room had its commit. */
    o = fo_orphan(&x, "p", 20000, /*listed=*/true);
    stm_fs_refuse_admissions_for_test(x.fs, 2u);
    STM_ASSERT_OK(fo_create(&x, x.root, "b", NULL));
    STM_ASSERT_EQ(atomic_load(&commits), 4u);
    STM_ASSERT_FALSE(fo_still(&x, o));
    stm_fs_refuse_admissions_for_test(x.fs, 0u);
    fo_down(&x);
}

/* The commits `n` creates run for want of room. */
static unsigned fo_commits_of(const fo *x, atomic_uint *commits, unsigned n,
                              const char *tag)
{
    atomic_store(commits, 0u);
    for (unsigned i = 0; i < n; i++) {
        char nm[32];
        snprintf(nm, sizeof nm, "%s-%u", tag, i);
        STM_ASSERT_OK(fo_create(x, x->root, nm, NULL));
    }
    return atomic_load(commits);
}

static stm_status fo_no_room_hook(uint64_t ino, void *arg)
{
    return ino == *(const uint64_t *)arg ? STM_ENOSPC : STM_OK;
}

/* An orphan whose free takes more than the area has, and no step of it
 * either, before those that would make room: a refused create finds these,
 * and the ops after it do not each commit to try the big one again. */
STM_TEST(fs_a_full_metadata_area_gets_past_what_it_cannot_free) {
    fo x = fo_up("fo_full_big", UINT64_C(8) * 1024u * 1024u);
    enum { ATTRS = 1000, ATTR = 2000, HEAVY = 40 };
    static const uint8_t val[FO_WEIGHT];
    uint64_t heavy[HEAVY], big = fo_orphan(&x, "big", 0, /*listed=*/false);
    char nm[32];
    bool replaced = false;
    for (unsigned i = 0; i < ATTRS; i++) {
        snprintf(nm, sizeof nm, "user.%u", i);
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, big, FO_NAME(nm), val, ATTR,
                                      0, &replaced));
        if (i % 256u == 255u) STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    for (unsigned i = 0; i < HEAVY; i++) {
        snprintf(nm, sizeof nm, "orphan-%u", i);
        heavy[i] = fo_orphan(&x, nm, 0, /*listed=*/false);
        STM_ASSERT_TRUE(heavy[i] > big && heavy[i] < 256u);
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, heavy[i], FO_NAME("user.w"),
                                      val, FO_WEIGHT, 0, &replaced));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_TRUE(fo_fill_meta(&x) > 24u);
    fo_remount(&x);

    atomic_uint commits = 0;
    stm_fs_set_pressure_hook_for_test(x.fs, fo_count_hook, &commits);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_no_room_hook, &big);
    STM_ASSERT_OK(fo_create(&x, x.root, "late", NULL));
    unsigned left = 0;
    for (unsigned i = 0; i < HEAVY; i++) left += fo_still(&x, heavy[i]);
    fprintf(stderr, "%u heavy orphans left, %u commits\n", left,
            atomic_load(&commits));
    STM_ASSERT_TRUE(fo_still(&x, big));
    STM_ASSERT_TRUE(left < (unsigned)HEAVY);

    /* Some room, for the creates to need few commits of their own. */
    for (unsigned i = 0; i < 24u; i++) {
        snprintf(nm, sizeof nm, "f-%u", i);
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME(nm)));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_open(&x, big);           /* no sweep tries one that is held */
    const unsigned own = fo_commits_of(&x, &commits, 20u, "held");
    fo_close(&x, big);
    const unsigned with = fo_commits_of(&x, &commits, 20u, "left");
    fprintf(stderr, "20 creates: %u commits, %u beside the big one\n", own,
            with);
    STM_ASSERT_TRUE(fo_still(&x, big));
    STM_ASSERT_TRUE(stm_inode_left_any(fo_iidx(&x)));
    STM_ASSERT_TRUE(own < 10u && with < 10u);
    fo_down(&x);
}

/* How many creates a full area takes, a commit after each, once two orphans
 * have gone: with a commit between them, or together. */
static unsigned fo_fit_after(const char *tag, bool together)
{
    enum { N = 2, MOST = 200 };
    static const uint8_t val[FO_WEIGHT];
    fo x = fo_up(tag, UINT64_C(4) * 1024u * 1024u);
    uint64_t ino[N], got = 0;
    bool replaced = false;
    char nm[32];
    for (unsigned i = 0; i < (unsigned)N; i++) {
        snprintf(nm, sizeof nm, "orphan-%u", i);
        ino[i] = fo_orphan(&x, nm, 0, /*listed=*/false);
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino[i], FO_NAME("user.w"),
                                      val, FO_WEIGHT, 0, &replaced));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    (void)fo_fill_meta(&x);
    for (unsigned i = 0; i < (unsigned)N; i++) {
        fo_close(&x, ino[i]);
        fo_assert_gone(&x, ino[i]);
        if (!together) STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    for (unsigned i = 0; i < 2u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));

    unsigned made = 0;
    for (; made < (unsigned)MOST; made++) {
        snprintf(nm, sizeof nm, "late-%u", made);
        const stm_status s = fo_create(&x, x.root, nm, NULL);
        if (s != STM_OK) {
            STM_ASSERT_ERR(s, STM_ENOSPC);
            break;
        }
        STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    fprintf(stderr, "    %s: %u creates\n", tag, made);
    STM_ASSERT_TRUE(made >= 8u && made < (unsigned)MOST);
    fo_remount(&x);
    for (unsigned i = 0; i < made; i++) {
        snprintf(nm, sizeof nm, "late-%u", i);
        STM_ASSERT_OK(fo_lookup(&x, nm, &got));
    }
    fo_down(&x);
    return made;
}

/* What files leave free is found whether a commit came between their frees or
 * not. Freed together it lies scattered, most of it freed by the last commit;
 * the nodes lie elsewhere then, so the two may differ by a little. */
STM_TEST(fs_the_room_of_files_freed_together_is_found) {
    const unsigned apart = fo_fit_after("fo_freed_apart", false);
    const unsigned together = fo_fit_after("fo_freed_together", true);
    STM_ASSERT_TRUE(together + apart / 4u >= apart);
    STM_ASSERT_TRUE(apart + together / 4u >= together);
}

/* What the last commit freed counts as room for the next, which takes it back
 * when the free nodes do not do: a dataset that has most of a full area goes,
 * and the files of the next commit take its place at once. */
STM_TEST(fs_a_commit_takes_what_the_last_one_freed) {
    enum { ATTRS = 350, MOST = 400 };
    static const uint8_t val[FO_WEIGHT];
    fo x = fo_up("fo_taken_back", UINT64_C(8) * 1024u * 1024u);
    stm_bootstrap *b = stm_alloc_bootstrap(
        stm_sync_alloc(stm_fs_sync_for_test(x.fs), 0));
    stm_bootstrap_stats was = {0}, now = {0};
    uint64_t ds = 0, root = 0, got = 0;
    bool replaced = false;
    char nm[32];
    STM_ASSERT_OK(stm_fs_create_dataset(x.fs, 1, "most", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(x.fs, ds, 0755u, 0, 0, &root));
    for (unsigned i = 0; i < (unsigned)ATTRS; i++) {
        snprintf(nm, sizeof nm, "user.%u", i);
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, ds, root, FO_NAME(nm), val,
                                      FO_WEIGHT, 0, &replaced));
        if (i % 16u == 15u) STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    (void)fo_fill_meta(&x);
    STM_ASSERT_OK(stm_fs_destroy_dataset(x.fs, ds, NULL));
    STM_ASSERT_OK(stm_fs_commit(x.fs));

    STM_ASSERT_OK(stm_bootstrap_stats_get(b, &was));
    unsigned made = 0;
    for (; made < (unsigned)MOST; made++) {
        snprintf(nm, sizeof nm, "late-%u", made);
        stm_status s = fo_create(&x, x.root, nm, &got);
        if (s == STM_OK)
            s = stm_fs_setxattr(x.fs, x.ds, got, FO_NAME("user.w"), val,
                                FO_WEIGHT, 0, &replaced);
        if (s != STM_OK) {
            STM_ASSERT_ERR(s, STM_ENOSPC);
            break;
        }
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_bootstrap_stats_get(b, &now));
    const uint64_t back = now.early_reclaimed_nodes - was.early_reclaimed_nodes;
    fprintf(stderr, "    %u files, %llu nodes free and %llu freed before, %llu "
            "taken back\n", made, (unsigned long long)was.free_nodes,
            (unsigned long long)was.pending_nodes, (unsigned long long)back);
    STM_ASSERT_TRUE(made < (unsigned)MOST && made > was.free_nodes);
    STM_ASSERT_TRUE(back > 0u);
    fo_remount(&x);
    for (unsigned i = 0; i < made; i++) {
        snprintf(nm, sizeof nm, "late-%u", i);
        STM_ASSERT_OK(fo_lookup(&x, nm, &got));
    }
    fo_down(&x);
}

/* ------------------------------------------------------------------ */
/* An inode with more records than the pool has room to drop at once.   */
/* ------------------------------------------------------------------ */

enum { FO_BIG = 1000, FO_BIG_AREA = 8 * 1024 * 1024 };

static size_t fo_xattrs(const fo *x, uint64_t ino)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_xattr_records_for_ino(
        stm_sync_xattr_index(stm_fs_sync_for_test(x->fs)), x->ds, ino, &n));
    return n;
}

/* FO_BIG attributes for `ino`: about a third of an area of FO_BIG_AREA. */
static void fo_make_big(const fo *x, uint64_t ino)
{
    static const uint8_t val[2000];
    for (unsigned i = 0; i < (unsigned)FO_BIG; i++) {
        char nm[32];
        bool replaced = false;
        snprintf(nm, sizeof nm, "user.%u", i);
        STM_ASSERT_OK(stm_fs_setxattr(x->fs, x->ds, ino, FO_NAME(nm), val,
                                      sizeof val, 0, &replaced));
        if (i % 256u == 255u) STM_ASSERT_OK(stm_fs_commit(x->fs));
    }
    STM_ASSERT_OK(stm_fs_commit(x->fs));
}

typedef struct {
    const fo *x;
    uint64_t  ino;
    unsigned  steps;
    unsigned  stop;             /* after this many: EIO; 0: never */
    size_t    left;             /* its attributes after the last step */
    uint64_t  gen, gen_now;     /* it was, it is */
    stm_status old_open, new_open;
    bool      open_new;
    bool      unread;           /* a commit after the first, whose epoch does not read */
} fo_steps;

static stm_status fo_step_hook(uint64_t ino, void *arg)
{
    fo_steps *t = arg;
    STM_ASSERT_EQ(ino, t->ino);
    const size_t left = fo_xattrs(t->x, ino);
    STM_ASSERT_TRUE(t->steps == 0u || left < t->left);
    t->left = left;
    t->steps++;
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(t->x->fs, t->x->ds, ino, &v));
    t->gen_now = stm_load_le64(v.si_gen);
    t->old_open = stm_fs_open_ref(t->x->fs, t->x->ds, ino, t->gen, &v);
    if (t->open_new && t->steps == 1u)
        t->new_open = stm_fs_open_ref(t->x->fs, t->x->ds, ino, t->gen_now, &v);
    if (t->unread && t->steps == 1u) {
        stm_dead_tree *lists = stm_snapshot_dead_tree_for_test(
            stm_sync_snapshot_index(stm_fs_sync_for_test(t->x->fs)));
        lists->fail_debts = 100u;
        STM_ASSERT_OK(stm_fs_commit(t->x->fs));
        STM_ASSERT_TRUE(lists->fail_debts < 100u);
        lists->fail_debts = 0u;
    }
    return t->stop != 0u && t->steps == t->stop ? STM_EIO : STM_OK;
}

typedef enum { FO_BY_UNLINK, FO_BY_RENAME, FO_BY_CLOSE, FO_BY_MAKER } fo_way;

/* A big file on a full area, "big" by name but for the maker's, and the way
 * it goes. */
static fo fo_big_up(const char *tag, fo_way way, fo_steps *t)
{
    fo x = fo_up(tag, FO_BIG_AREA);
    uint64_t big = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    if (way == FO_BY_MAKER)
        STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &big));
    else
        STM_ASSERT_OK(fo_create(&x, x.root, "big", &big));
    fo_make_big(&x, big);
    STM_ASSERT_TRUE(fo_fill_meta(&x) > 8u);
    if (way == FO_BY_CLOSE) {
        fo_open(&x, big);
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("big")));
        STM_ASSERT_TRUE(fo_is_orphan(&x, big));
    }
    struct stm_inode_value v = fo_stat(&x, big);
    memset(t, 0, sizeof *t);
    t->ino = big;
    t->gen = stm_load_le64(v.si_gen);
    return x;
}

static stm_status fo_big_go(const fo *x, fo_way way, uint64_t big)
{
    switch (way) {
    case FO_BY_UNLINK:
        return stm_fs_unlink(x->fs, x->ds, x->root, FO_NAME("big"));
    case FO_BY_RENAME:
        /* It may grow the area, so it needs more room than a remove. */
        for (unsigned i = 0;; i++) {
            char nm[32];
            stm_status s = stm_fs_rename(x->fs, x->ds, x->root, FO_NAME("f"),
                                         x->root, FO_NAME("big"), 0u);
            if (s != STM_ENOSPC || i == 100u) return s;
            snprintf(nm, sizeof nm, "f-%u", i);
            STM_ASSERT_OK(stm_fs_unlink(x->fs, x->ds, x->root, FO_NAME(nm)));
            STM_ASSERT_OK(stm_fs_commit(x->fs));
            STM_ASSERT_OK(stm_fs_commit(x->fs));
        }
    case FO_BY_CLOSE:
        fo_close(x, big);
        return STM_OK;
    case FO_BY_MAKER:
        return stm_fs_unlink_anon(x->fs, x->ds, big);
    }
    return STM_EINVAL;
}

static void fo_big_leg(const char *tag, fo_way way)
{
    fo_steps t;
    fo x = fo_big_up(tag, way, &t);
    t.x = &x;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_step_hook, &t);
    STM_ASSERT_OK(fo_big_go(&x, way, t.ino));
    fprintf(stderr, "%s: %u steps\n", tag, t.steps);
    STM_ASSERT_TRUE(t.steps >= 1u && t.steps < 40u);
    STM_ASSERT_ERR(t.old_open, STM_ESTALE);
    STM_ASSERT_TRUE(t.gen_now > t.gen);
    fo_assert_gone(&x, t.ino);
    STM_ASSERT_EQ(fo_xattrs(&x, t.ino), (size_t)0);
    /* Its room is there. */
    for (unsigned i = 0; i < 40u; i++) {
        char nm[32];
        snprintf(nm, sizeof nm, "after-%u", i);
        STM_ASSERT_OK(fo_create(&x, x.root, nm, NULL));
    }
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

STM_TEST(fs_a_remove_too_big_for_one_step_goes_in_steps) {
    fo_big_leg("fo_big_unlink", FO_BY_UNLINK);
}
STM_TEST(fs_a_file_replaced_that_is_too_big_for_one_step_goes_in_steps) {
    fo_big_leg("fo_big_rename", FO_BY_RENAME);
}
STM_TEST(fs_a_last_close_too_big_for_one_step_goes_in_steps) {
    fo_big_leg("fo_big_close", FO_BY_CLOSE);
}
STM_TEST(fs_an_anonymous_file_too_big_for_one_step_goes_in_steps) {
    fo_big_leg("fo_big_maker", FO_BY_MAKER);
}

/* A free that ends between two steps, and the pool with it: what is left is
 * an orphan with fewer records, which the next op's sweep finds. */
STM_TEST(fs_a_crash_between_two_steps_leaves_an_orphan) {
    fo_steps t;
    fo x = fo_big_up("fo_big_crash", FO_BY_UNLINK, &t);
    t.x = &x;
    t.stop = 1u;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_step_hook, &t);
    STM_ASSERT_OK(fo_big_go(&x, FO_BY_UNLINK, t.ino));
    STM_ASSERT_EQ(t.steps, 1u);
    STM_ASSERT_TRUE(fo_is_orphan(&x, t.ino));
    STM_ASSERT_TRUE(stm_inode_left_any(fo_iidx(&x)));
    const size_t left = fo_xattrs(&x, t.ino);
    STM_ASSERT_TRUE(left > 0u && left < (size_t)FO_BIG);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_remount(&x);
    STM_ASSERT_TRUE(fo_is_orphan(&x, t.ino));
    STM_ASSERT_EQ(fo_xattrs(&x, t.ino), left);
    STM_ASSERT_OK(fo_create(&x, x.root, "next", NULL));
    STM_ASSERT_FALSE(fo_still(&x, t.ino));
    STM_ASSERT_EQ(fo_xattrs(&x, t.ino), (size_t)0);
    fo_down(&x);
}

/* A commit between two steps, and the device away for the reading its epoch begins with:
 * the next step reads again and goes on, or the rest would wait for a sweep. */
STM_TEST(fs_a_step_reads_an_epoch_that_did_not_read_again) {
    fo_steps t;
    fo x = fo_big_up("fo_big_unread", FO_BY_UNLINK, &t);
    t.x = &x;
    t.unread = true;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_step_hook, &t);
    STM_ASSERT_OK(fo_big_go(&x, FO_BY_UNLINK, t.ino));
    STM_ASSERT_TRUE(t.steps >= 1u);
    fo_assert_gone(&x, t.ino);
    STM_ASSERT_EQ(fo_xattrs(&x, t.ino), (size_t)0);
    STM_ASSERT_OK(fo_create(&x, x.root, "after", NULL));
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

/* One that finds it between two steps, by the number it has now, holds it:
 * no step goes on, and that hold's end frees it. */
STM_TEST(fs_no_step_takes_from_an_inode_somebody_holds) {
    fo_steps t;
    fo x = fo_big_up("fo_big_held", FO_BY_UNLINK, &t);
    t.x = &x;
    t.open_new = true;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_step_hook, &t);
    STM_ASSERT_OK(fo_big_go(&x, FO_BY_UNLINK, t.ino));
    STM_ASSERT_EQ(t.steps, 1u);
    STM_ASSERT_OK(t.new_open);
    STM_ASSERT_ERR(t.old_open, STM_ESTALE);
    const size_t left = fo_xattrs(&x, t.ino);
    STM_ASSERT_TRUE(left > 0u && left < (size_t)FO_BIG);
    STM_ASSERT_OK(fo_create(&x, x.root, "beside", NULL));
    STM_ASSERT_EQ(fo_xattrs(&x, t.ino), left);
    fo_close(&x, t.ino);
    fo_assert_gone(&x, t.ino);
    STM_ASSERT_EQ(fo_xattrs(&x, t.ino), (size_t)0);
    fo_down(&x);
}

/* A maker whose file has gone in part cannot end it again by the number it
 * made: it is done with it, and the rest is the sweep's. */
STM_TEST(fs_a_makers_end_that_fails_after_a_step_is_an_end) {
    fo_steps t;
    fo x = fo_big_up("fo_big_maker_stop", FO_BY_MAKER, &t);
    t.x = &x;
    t.stop = 1u;
    uint64_t g = 0;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_step_hook, &t);
    STM_ASSERT_TRUE(stm_inode_anon_gen(fo_iidx(&x), x.ds, t.ino, &g));
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, t.ino));
    STM_ASSERT_FALSE(stm_inode_anon_gen(fo_iidx(&x), x.ds, t.ino, &g));
    STM_ASSERT_FALSE(fo_still(&x, t.ino));
    fo_down(&x);
}

static stm_status fo_no_second_hook(uint64_t ino, void *arg)
{
    const fo_steps *t = arg;
    return ino == t->ino && t->steps != 0u ? STM_EIO : STM_OK;
}

/* The same when no later step works, nor the free after it: the maker is
 * done, and what is left is listed for a sweep. */
STM_TEST(fs_a_makers_end_leaves_what_no_step_takes_to_a_sweep) {
    fo_steps t;
    fo x = fo_big_up("fo_big_maker_left", FO_BY_MAKER, &t);
    t.x = &x;
    uint64_t g = 0;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_step_hook, &t);
    stm_fs_set_orphan_free_hook_for_test(x.fs, fo_no_second_hook, &t);
    const uint64_t went = stm_inode_left_freed(fo_iidx(&x));
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, t.ino));
    STM_ASSERT_EQ(t.steps, 1u);
    /* An op refused before it hears of the step's room. */
    STM_ASSERT_EQ(stm_inode_left_freed(fo_iidx(&x)), went + 1u);
    STM_ASSERT_FALSE(stm_inode_anon_gen(fo_iidx(&x), x.ds, t.ino, &g));
    STM_ASSERT_TRUE(fo_is_orphan(&x, t.ino));
    STM_ASSERT_TRUE(stm_inode_left_any(fo_iidx(&x)));
    stm_fs_set_orphan_free_hook_for_test(x.fs, NULL, NULL);
    /* An op with room sweeps too, but takes no step, which may commit. */
    STM_ASSERT_OK(fo_create(&x, x.root, "next", NULL));
    STM_ASSERT_EQ(t.steps, 1u);
    STM_ASSERT_TRUE(fo_still(&x, t.ino));
    STM_ASSERT_OK(fo_refused_op(&x));
    STM_ASSERT_FALSE(fo_still(&x, t.ino));
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

/* Each kind of record, with the asks refused that make a step halve: all of
 * them refused before and after a commit, then half; a quarter fits. The next
 * step takes twice as many, the last what is left. With `snap` a snapshot
 * keeps them, and a commit follows each step: no other claim in its epoch
 * stands for what it dropped. */
typedef enum { FO_ATTRS, FO_PIECES, FO_COLD, FO_WHITEOUTS } fo_records;

static size_t fo_keyed(const fo *x, fo_records k, uint64_t ino)
{
    size_t n = 0;
    if (k == FO_ATTRS) return fo_xattrs(x, ino);
    if (k == FO_PIECES || k == FO_COLD) return fo_extents(x, ino);
    STM_ASSERT_OK(stm_dirent_records_for_dir(
        stm_sync_dirent_index(stm_fs_sync_for_test(x->fs)), x->ds, ino, &n));
    return n;
}

typedef struct {
    const fo  *x;
    fo_records k;
    bool       commits;
    unsigned   steps;
    size_t     left[4];
} fo_halves;

static stm_status fo_halves_hook(uint64_t ino, void *arg)
{
    fo_halves *h = arg;
    STM_ASSERT_TRUE(h->steps < 4u);
    h->left[h->steps++] = fo_keyed(h->x, h->k, ino);
    if (h->commits) STM_ASSERT_OK(stm_fs_commit(h->x->fs));
    return STM_OK;
}

/* The data blocks in use once what was dropped is swept. */
static uint64_t fo_blocks(const fo *x)
{
    stm_fs_stats st = {0};
    (void)stm_sync_cas_gc_sweep(stm_fs_sync_for_test(x->fs));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(x->fs));
    STM_ASSERT_OK(stm_fs_stats_get(x->fs, &st));
    return st.data_allocated_blocks + st.data_pending_blocks;
}

static void fo_records_leg(const char *tag, fo_records k, bool snap)
{
    enum { N = 240 };
    static uint8_t b[4096];
    fo x = fo_up(tag, 0);
    uint64_t ino = 0;
    char nm[32];
    const uint64_t blocks = fo_blocks(&x);
    if (k == FO_WHITEOUTS)
        STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, x.root, FO_NAME("t"), 0755u, 0,
                                   0, &ino));
    else
        STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    for (unsigned i = 0; i < (unsigned)N; i++) {
        bool replaced = false;
        snprintf(nm, sizeof nm, "user.%u", i);
        if (k == FO_ATTRS) {
            STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME(nm), b,
                                          100, 0, &replaced));
        } else if (k == FO_PIECES || k == FO_COLD) {
            const uint32_t mark = i + 1u;
            memcpy(b, &mark, sizeof mark);     /* no two alike */
            STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, ino, (uint64_t)i * 8192u,
                                       b, sizeof b));
        } else {
            STM_ASSERT_OK(fo_create(&x, ino, nm, NULL));
            STM_ASSERT_OK(stm_fs_rename(x.fs, x.ds, ino, FO_NAME(nm), x.root,
                                        FO_NAME(nm), STM_FS_RENAME_WHITEOUT));
        }
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    if (k == FO_COLD)
        STM_ASSERT_OK(stm_fs_migrate_to_cold(x.fs, x.ds, ino));
    const size_t had = fo_keyed(&x, k, ino);
    STM_ASSERT_TRUE(had >= (size_t)N);
    fo_open(&x, ino);
    STM_ASSERT_OK(k == FO_WHITEOUTS
        ? stm_fs_rmdir(x.fs, x.ds, x.root, FO_NAME("t"))
        : stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_EQ(fo_keyed(&x, k, ino), had);
    if (snap) {
        uint64_t sid = 0;
        STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &sid));
    }

    fo_halves h = { .x = &x, .k = k, .commits = snap };
    atomic_uint commits = 0;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_halves_hook, &h);
    stm_fs_set_pressed_hook_for_test(x.fs, fo_pressed_hook, &commits);
    stm_fs_refuse_ops_for_test(x.fs, 1u);
    stm_fs_refuse_admissions_for_test(x.fs, 3u);
    fo_close(&x, ino);
    const size_t first = had / 2u / 2u;
    STM_ASSERT_EQ(h.steps, 3u);
    STM_ASSERT_EQ(h.left[0], had - first);
    STM_ASSERT_EQ(h.left[1], had - 3u * first);
    STM_ASSERT_EQ(h.left[2], (size_t)0);
    STM_ASSERT_EQ(atomic_load(&commits), 1u);
    fo_assert_gone(&x, ino);
    STM_ASSERT_EQ(fo_keyed(&x, k, ino), (size_t)0);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_remount(&x);
    STM_ASSERT_EQ(fo_keyed(&x, k, ino), (size_t)0);
    if (k != FO_WHITEOUTS && !snap) STM_ASSERT_EQ(fo_blocks(&x), blocks);
    fo_down(&x);
}

STM_TEST(fs_attributes_go_in_steps) {
    fo_records_leg("fo_step_attrs", FO_ATTRS, false);
}
STM_TEST(fs_pieces_go_in_steps) {
    fo_records_leg("fo_step_pieces", FO_PIECES, false);
}
STM_TEST(fs_pieces_a_snapshot_keeps_go_in_steps) {
    fo_records_leg("fo_step_snap", FO_PIECES, true);
}
STM_TEST(fs_cold_pieces_go_in_steps) {
    fo_records_leg("fo_step_cold", FO_COLD, false);
}

/* What was buffered for it is not written after its first step. */
typedef struct {
    const fo *x;
    unsigned  steps;
    size_t    landed;
} fo_buffered;

static stm_status fo_buffered_hook(uint64_t ino, void *arg)
{
    fo_buffered *t = arg;
    t->steps++;
    STM_ASSERT_OK(stm_fs_commit(t->x->fs));
    t->landed += fo_extents(t->x, ino);
    return STM_OK;
}

STM_TEST(fs_a_step_drops_what_was_buffered) {
    static const uint8_t b[4096];
    fo x = fo_up("fo_step_buffered", 0);
    fo_buffered t = { .x = &x };
    uint64_t ino = 0;
    bool replaced = false;
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME("user.a"), b, 100,
                                  0, &replaced));
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, ino, 0, b, sizeof b));
    STM_ASSERT_EQ(fo_extents(&x, ino), (size_t)0);      /* buffered */
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_buffered_hook, &t);
    stm_fs_refuse_ops_for_test(x.fs, 1u);
    fo_close(&x, ino);
    STM_ASSERT_EQ(t.steps, 1u);
    STM_ASSERT_EQ(t.landed, (size_t)0);
    fo_assert_gone(&x, ino);
    fo_down(&x);
}
STM_TEST(fs_whiteouts_go_in_steps) {
    fo_records_leg("fo_step_whites", FO_WHITEOUTS, false);
}

/* `n` pieces of a block each, no two alike, committed. */
static void fo_pieces(const fo *x, uint64_t ino, unsigned n)
{
    static uint8_t b[4096];
    for (unsigned i = 0; i < n; i++) {
        const uint32_t mark = i + 1u;
        memcpy(b, &mark, sizeof mark);
        STM_ASSERT_OK(stm_fs_write(x->fs, x->ds, ino, (uint64_t)i * 8192u, b,
                                   sizeof b));
    }
    STM_ASSERT_OK(stm_fs_commit(x->fs));
}

/* The next free goes in steps, the first of them a quarter of the records. */
static void fo_refuse_whole(const fo *x)
{
    stm_fs_refuse_ops_for_test(x->fs, 1u);
    stm_fs_refuse_admissions_for_test(x->fs, 3u);
}

/* A file's number after a rollback: the generations of the files that had it
 * since the snapshot are not issued again, by a step's raise either. */
typedef struct {
    const fo  *x;
    uint64_t   gen;
    unsigned   steps, opened;
} fo_thrown;

static stm_status fo_thrown_hook(uint64_t ino, void *arg)
{
    fo_thrown *t = arg;
    struct stm_inode_value v = {0};
    t->steps++;
    if (stm_fs_open_ref(t->x->fs, t->x->ds, ino, t->gen, &v) == STM_OK) {
        t->opened++;
        fo_close(t->x, ino);
    }
    return STM_OK;
}

STM_TEST(fs_a_step_issues_no_generation_a_rollback_threw_away) {
    fo x = fo_up("fo_step_thrown", 0);
    uint64_t a = 0, b = 0, snap = 0;
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(fo_create(&x, x.root, "a", &a));
    fo_pieces(&x, a, 64);
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    STM_ASSERT_OK(fo_create(&x, x.root, "b", &b));
    STM_ASSERT_EQ(b, a);
    fo_thrown t = { .x = &x, .gen = stm_load_le64(fo_stat(&x, b).si_gen) };
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, snap, false));
    STM_ASSERT_ERR(stm_fs_open_ref(x.fs, x.ds, a, t.gen, &v), STM_ESTALE);
    fo_open(&x, a);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_thrown_hook, &t);
    fo_refuse_whole(&x);
    fo_close(&x, a);
    STM_ASSERT_TRUE(t.steps > 1u);
    STM_ASSERT_EQ(t.opened, 0u);
    fo_assert_gone(&x, a);
    fo_down(&x);
}

static stm_status fo_commit_hook(uint64_t ino, void *arg)
{
    (void)ino;
    STM_ASSERT_OK(stm_fs_commit(((const fo *)arg)->fs));
    return STM_OK;
}

/* Attributes whose values lie in blocks of their own, which a snapshot keeps:
 * what their deletes add to its list was claimed, or the commit aborts. */
static void fo_large_attrs(const char *tag, bool steps)
{
    static uint8_t val[65000];
    enum { N = 40 };
    fo x = fo_up_sized(tag, UINT64_C(32) * 1024u * 1024u,
                       UINT64_C(64) * 1024u * 1024u);
    uint64_t ino = 0, kept = 0, snap = 0;
    char nm[32];
    bool replaced = false;
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    STM_ASSERT_OK(fo_create(&x, x.root, "kept", &kept));
    for (unsigned i = 0; i < (unsigned)N; i++) {
        snprintf(nm, sizeof nm, "user.%u", i);
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME(nm), val,
                                      sizeof val, 0, &replaced));
        if (i % 16u == 15u) STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    for (unsigned i = 0; i < 2u; i++) {
        snprintf(nm, sizeof nm, "user.%u", i);
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, kept, FO_NAME(nm), val,
                                      sizeof val, 0, &replaced));
    }
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    /* One replaced by a small one, one removed, each on its own. */
    STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, kept, FO_NAME("user.0"), val, 1,
                                  0, &replaced));
    STM_ASSERT_TRUE(replaced);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_removexattr(x.fs, x.ds, kept, FO_NAME("user.1")));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    if (steps) {
        stm_fs_set_orphan_step_hook_for_test(x.fs, fo_commit_hook, &x);
        fo_refuse_whole(&x);
    }
    fo_close(&x, ino);
    fo_assert_gone(&x, ino);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_down(&x);
}

STM_TEST(fs_large_attributes_a_snapshot_keeps_go) {
    fo_large_attrs("fo_large_whole", false);
    fo_large_attrs("fo_large_steps", true);
}

/* The blocks of large values that ops of one epoch give up go to the
 * snapshot's lists, by the ops' claims: replaced, removed, or found by a
 * create under the number it reuses. The commit checks the lists' growth. */
STM_TEST(fs_large_attributes_given_up_together_are_claimed) {
    static uint8_t val[65000];
    enum { N = 12 };
    for (unsigned how = 0; how < 3u; how++) {
        fo x = fo_up_sized("fo_large_epoch", UINT64_C(32) * 1024u * 1024u,
                           UINT64_C(64) * 1024u * 1024u);
        uint64_t ino = 0, got = 0, snap = 0;
        char nm[32];
        bool replaced = false;
        STM_ASSERT_OK(raw_inode_alloc(x.fs, x.ds, (uint32_t)S_IFREG | 0600u, 0,
                                      0, &ino));
        for (unsigned i = 0; i < (unsigned)N; i++) {
            snprintf(nm, sizeof nm, "user.%u", i);
            STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME(nm), val,
                                          sizeof val, 0, &replaced));
        }
        STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        for (unsigned i = 0; how < 2u && i < (unsigned)N; i++) {
            snprintf(nm, sizeof nm, "user.%u", i);
            if (how == 0u)
                STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME(nm), val,
                                              1, 0, &replaced));
            else
                STM_ASSERT_OK(stm_fs_removexattr(x.fs, x.ds, ino, FO_NAME(nm)));
        }
        if (how == 2u) {
            raw_claim(x.fs, x.ds, 1, 0);
            STM_ASSERT_OK(stm_inode_free(fo_iidx(&x), x.ds, ino));
            STM_ASSERT_OK(stm_fs_commit(x.fs));
            STM_ASSERT_EQ(fo_xattrs(&x, ino), (size_t)N);
            STM_ASSERT_OK(fo_create(&x, x.root, "again", &got));
            STM_ASSERT_EQ(got, ino);
        }
        STM_ASSERT_EQ(fo_xattrs(&x, ino), how == 0u ? (size_t)N : (size_t)0);
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        fo_down(&x);
    }
}

/* A creator's end in steps beside a sweep that takes the rest: it is an end. */
static stm_status fo_takes_hook(uint64_t ino, void *arg)
{
    (void)ino;
    STM_ASSERT_OK(fo_refused_op(arg));          /* tried again, after a sweep */
    return STM_OK;
}

STM_TEST(fs_a_makers_end_whose_rest_a_sweep_takes_is_an_end) {
    fo x = fo_up("fo_maker_rest", 0);
    uint64_t mine = 0, o = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    for (unsigned i = 0; i < STM_INODE_LEFT_MAX + 1u; i++)
        STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &o));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    fo_remount(&x);
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &mine));
    fo_pieces(&x, mine, 32);
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_takes_hook, &x);
    fo_refuse_whole(&x);
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, mine));
    STM_ASSERT_FALSE(fo_still(&x, mine));
    fo_down(&x);
}

/* An op undone after the name of a big file went alone: it has its name back,
 * and all its records. */
typedef enum { FO_UNDO_INSTALL, FO_UNDO_SRC, FO_UNDO_UNLINK } fo_undo;

static void fo_undone(const char *tag, fo_undo how)
{
    enum { N = 32 };
    fo x = fo_up(tag, 0);
    uint64_t src = 0, big = 0, found = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "new", &src));
    STM_ASSERT_OK(fo_create(&x, x.root, "big", &big));
    fo_pieces(&x, big, N);
    stm_fs_refuse_ops_for_test(x.fs, 1u);
    if (how == FO_UNDO_UNLINK) {
        stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
        STM_ASSERT_ERR(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("big")),
                       STM_EIO);
    } else {
        if (how == FO_UNDO_INSTALL)
            stm_fs_fail_next_rename_install_for_test(x.fs, STM_EIO);
        else
            stm_fs_fail_next_rename_src_drop_for_test(x.fs, STM_EIO);
        STM_ASSERT_ERR(stm_fs_rename(x.fs, x.ds, x.root, FO_NAME("new"),
                                     x.root, FO_NAME("big"), 0),
                       STM_EIO);
    }
    STM_ASSERT_OK(fo_lookup(&x, "big", &found));
    STM_ASSERT_EQ(found, big);
    STM_ASSERT_FALSE(fo_is_orphan(&x, big));
    STM_ASSERT_EQ(fo_extents(&x, big), (size_t)N);
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
    STM_ASSERT_OK(fo_create(&x, x.root, "z2", NULL));
    STM_ASSERT_EQ(fo_extents(&x, big), (size_t)N);
    fo_down(&x);
}

STM_TEST(fs_an_op_undone_gives_a_big_file_all_of_itself_back) {
    fo_undone("fo_undo_install", FO_UNDO_INSTALL);
    fo_undone("fo_undo_src", FO_UNDO_SRC);
    fo_undone("fo_undo_unlink", FO_UNDO_UNLINK);
}

/* One opened after the free saw nobody hold it and before its step began. */
typedef struct {
    const fo  *x;
    uint64_t   ino, gen;
    bool       done;
    stm_status s;
} fo_between;

static void fo_between_press(bool in, void *arg)
{
    fo_between *t = arg;
    struct stm_inode_value v = {0};
    if (in || t->done) return;
    t->done = true;
    t->s = stm_fs_open_ref(t->x->fs, t->x->ds, t->ino, t->gen, &v);
}

STM_TEST(fs_a_file_opened_as_its_step_begins_stays_whole) {
    enum { N = 64 };
    fo x = fo_up("fo_step_between", 0);
    uint64_t ino = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    fo_pieces(&x, ino, N);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    fo_between t = { .x = &x, .ino = ino,
                     .gen = stm_load_le64(fo_stat(&x, ino).si_gen) };
    stm_fs_set_pressure_hook_for_test(x.fs, fo_between_press, &t);
    fo_refuse_whole(&x);
    fo_close(&x, ino);
    STM_ASSERT_TRUE(t.done);
    STM_ASSERT_OK(t.s);
    STM_ASSERT_EQ(fo_extents(&x, ino), (size_t)N);
    STM_ASSERT_EQ(stm_load_le64(fo_stat(&x, ino).si_gen), t.gen);
    fo_close(&x, ino);
    fo_assert_gone(&x, ino);
    fo_down(&x);
}

/* Opens by the number racing the steps: whoever has it open finds all of it,
 * so the raise comes before the first drop. */
typedef struct {
    const fo   *x;
    uint64_t    ino, gen;
    atomic_bool stop;
    unsigned    opened, torn;
} fo_racer;

enum { FO_RACE_ATTRS = 300 };

static void *fo_racer_run(void *arg)
{
    fo_racer *t = arg;
    while (!atomic_load(&t->stop)) {
        struct stm_inode_value v = {0};
        if (stm_fs_open_ref(t->x->fs, t->x->ds, t->ino, t->gen, &v) != STM_OK)
            continue;
        t->opened++;
        if (fo_xattrs(t->x, t->ino) != (size_t)FO_RACE_ATTRS) t->torn++;
        fo_close(t->x, t->ino);
    }
    return NULL;
}

STM_TEST(fs_an_open_beside_a_step_finds_all_of_it) {
    fo x = fo_up("fo_step_race", 0);
    unsigned opened = 0;
    for (unsigned r = 0; r < 20u; r++) {
        fo_racer t = { .x = &x };
        STM_ASSERT_OK(fo_create(&x, x.root, "t", &t.ino));
        for (unsigned i = 0; i < (unsigned)FO_RACE_ATTRS; i++) {
            char nm[32];
            bool replaced = false;
            snprintf(nm, sizeof nm, "user.%u", i);
            STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, t.ino, FO_NAME(nm),
                                          (const uint8_t *)"v", 1, 0,
                                          &replaced));
        }
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        t.gen = stm_load_le64(fo_stat(&x, t.ino).si_gen);
        fo_open(&x, t.ino);
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
        pthread_t th;
        STM_ASSERT_EQ(pthread_create(&th, NULL, fo_racer_run, &t), 0);
        stm_fs_refuse_ops_for_test(x.fs, 1u);
        fo_close(&x, t.ino);
        for (unsigned i = 0; i < 5000u && fo_still(&x, t.ino); i++)
            usleep(1000);
        atomic_store(&t.stop, true);
        pthread_join(th, NULL);
        stm_fs_refuse_ops_for_test(x.fs, 0u);
        opened += t.opened;
        STM_ASSERT_EQ(t.torn, 0u);
        STM_ASSERT_FALSE(fo_still(&x, t.ino));
    }
    fprintf(stderr, "%u opens beside 20 frees\n", opened);
    fo_down(&x);
}

/* A step that fails part way: what is gone and what is not cannot be told
 * apart by the next commit, so none follows, and the next mount has all. */
static void fo_part_way(const char *tag, bool block)
{
    enum { N = 64 };
    fo x = fo_up(tag, 0);
    uint64_t ino = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    fo_pieces(&x, ino, N);
    const uint64_t blocks = fo_blocks(&x);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    if (block)
        stm_sync_fail_next_drop_for_test(stm_fs_sync_for_test(x.fs), 5u,
                                         STM_EIO);
    else
        stm_extent_fail_next_delete_for_test(
            stm_sync_extent_index(stm_fs_sync_for_test(x.fs)), 5u, STM_EIO);
    stm_fs_refuse_ops_for_test(x.fs, 1u);
    fo_close(&x, ino);
    STM_ASSERT_ERR(fo_create(&x, x.root, "z", NULL), STM_EWEDGED);
    STM_ASSERT_ERR(stm_fs_commit(x.fs), STM_EWEDGED);
    (void)stm_fs_unmount(x.fs);
    stm_fs_mount_opts mopts = rw_mount_opts();
    x.fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &x.fs));
    STM_ASSERT_TRUE(fo_is_orphan(&x, ino));
    STM_ASSERT_EQ(fo_extents(&x, ino), (size_t)N);
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
    fo_assert_gone(&x, ino);
    STM_ASSERT_TRUE(fo_blocks(&x) < blocks);
    fo_down(&x);
}

STM_TEST(fs_a_step_that_fails_part_way_is_not_committed) {
    fo_part_way("fo_part_record", false);
    fo_part_way("fo_part_block", true);
}

/* An op with no room beside an orphan whose records cannot be dropped: the
 * steps that fail are no room, so it answers. */
typedef struct {
    const fo *x;
    unsigned  presses;
} fo_fails;

static void fo_fails_press(bool in, void *arg)
{
    fo_fails *t = arg;
    if (in) return;
    t->presses++;
    stm_extent_fail_next_delete_for_test(
        stm_sync_extent_index(stm_fs_sync_for_test(t->x->fs)), 1u, STM_ENOMEM);
}

STM_TEST(fs_an_op_beside_a_drop_that_fails_answers) {
    fo x = fo_up("fo_drop_fails", 0);
    uint64_t ino = 0, f = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    fo_pieces(&x, ino, 8);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    stm_fs_fail_next_inode_free_for_test(x.fs, STM_EIO);
    fo_close(&x, ino);
    STM_ASSERT_TRUE(fo_still(&x, ino));
    fo_fails t = { .x = &x };
    stm_fs_set_pressure_hook_for_test(x.fs, fo_fails_press, &t);
    stm_fs_refuse_ops_for_test(x.fs, 400u);
    STM_ASSERT_ERR(stm_fs_chmod(x.fs, x.ds, f, 0600u), STM_ENOSPC);
    STM_ASSERT_TRUE(t.presses >= 1u && t.presses < 4u);
    stm_fs_set_pressure_hook_for_test(x.fs, NULL, NULL);
    stm_fs_refuse_ops_for_test(x.fs, 0u);
    stm_extent_fail_next_delete_for_test(
        stm_sync_extent_index(stm_fs_sync_for_test(x.fs)), 0u, STM_OK);
    fo_down(&x);
}

/* Whether the pool as a commit leaves it holds the removes' reserve. */
static bool fo_reserve_stands(const fo *x)
{
    uint64_t rn = 0, an = 0;
    STM_ASSERT_OK(stm_fs_commit(x->fs));
    stm_fs_deletes_reserve_for_test(x->fs, &rn, &an);
    if (rn > an)
        fprintf(stderr, "reserve %llu, available %llu\n",
                (unsigned long long)rn, (unsigned long long)an);
    return rn <= an;
}

static stm_status fo_reserve_hook(uint64_t ino, void *arg)
{
    fo_steps *t = arg;
    (void)ino;
    t->steps++;
    const uint64_t floored = stm_fs_floored_commits_for_test(t->x->fs);
    STM_ASSERT_TRUE(fo_reserve_stands(t->x));
    STM_ASSERT_EQ(stm_fs_floored_commits_for_test(t->x->fs), floored + 1u);
    return STM_OK;
}

/* The last close of a big file on a full area whose old leaves a snapshot
 * keeps: its steps may grow the area, so each keeps to what the removes'
 * reserve leaves, and the commit after it is held to that. */
STM_TEST(fs_steps_under_a_snapshot_leave_the_removes_their_room) {
    enum { BESIDE = 40 };       /* room for some of it, not for all */
    fo_steps t;
    fo x = fo_big_up("fo_step_kept", FO_BY_CLOSE, &t);
    uint64_t snap = 0;
    char nm[32];
    t.x = &x;
    uint64_t rn = 0, an = 0;
    unsigned gone = 0;
    for (; an < rn + BESIDE; gone++) {
        snprintf(nm, sizeof nm, "f-%u", gone);
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME(nm)));
        STM_ASSERT_OK(stm_fs_commit(x.fs));
        stm_fs_deletes_reserve_for_test(x.fs, &rn, &an);
    }
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_TRUE(fo_reserve_stands(&x));
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_reserve_hook, &t);
    fo_close(&x, t.ino);
    fprintf(stderr, "a close under a snapshot, %u files gone: %u steps, %zu left\n",
            gone, t.steps, fo_xattrs(&x, t.ino));
    STM_ASSERT_TRUE(t.steps > 1u);
    STM_ASSERT_TRUE(fo_reserve_stands(&x));
    STM_ASSERT_OK(stm_fs_delete_snapshot(x.fs, snap, NULL));
    for (unsigned i = gone; i < gone + 4u; i++) {
        snprintf(nm, sizeof nm, "f-%u", i);
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME(nm)));
    }
    fo_assert_gone(&x, t.ino);
    fo_down(&x);
}

/* What came between the free's refused whole try and its first step. */
typedef struct {
    const fo *x;
    uint64_t  cold;
    bool      reads, done;
    size_t    got;
} fo_step_between;

static void *fo_read_cold(void *arg)
{
    fo_step_between *t = arg;
    static uint8_t b[4096];
    (void)stm_fs_read(t->x->fs, t->x->ds, t->cold, 0, b, sizeof b, &t->got);
    return NULL;
}

static void fo_step_between_press(bool in, void *arg)
{
    fo_step_between *t = arg;
    pthread_t th;
    if (in || t->done || !t->reads) return;
    t->done = true;
    STM_ASSERT_EQ(pthread_create(&th, NULL, fo_read_cold, t), 0);
    pthread_join(th, NULL);
}

/* The commits a step makes when its first ask is refused in an epoch that
 * holds nothing, or one read hit of a cold file. */
static unsigned fo_step_commits(const char *tag, bool reads, unsigned *steps)
{
    fo x = fo_up(tag, 0);
    uint64_t ino = 0, cold = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "cold", &cold));
    fo_pieces(&x, cold, 4);
    STM_ASSERT_OK(stm_fs_migrate_to_cold(x.fs, x.ds, cold));
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    fo_pieces(&x, ino, 64);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    atomic_uint commits = 0;
    fo_halves h = { .x = &x, .k = FO_PIECES };
    fo_step_between t = { .x = &x, .cold = cold, .reads = reads };
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_halves_hook, &h);
    stm_fs_set_pressed_hook_for_test(x.fs, fo_pressed_hook, &commits);
    stm_fs_set_pressure_hook_for_test(x.fs, fo_step_between_press, &t);
    stm_fs_refuse_ops_for_test(x.fs, 1u);
    stm_fs_refuse_admissions_for_test(x.fs, 1u);
    fo_close(&x, ino);
    STM_ASSERT_EQ(t.done, reads);
    if (reads) STM_ASSERT_TRUE(t.got != 0u);
    fo_assert_gone(&x, ino);
    stm_fs_set_pressure_hook_for_test(x.fs, NULL, NULL);
    stm_fs_set_pressed_hook_for_test(x.fs, NULL, NULL);
    *steps = h.steps;
    fo_down(&x);
    return atomic_load(&commits);
}

STM_TEST(fs_a_step_beside_a_read_of_a_cold_file_commits) {
    unsigned s0 = 0, s1 = 0;
    const unsigned c0 = fo_step_commits("fo_idle", false, &s0);
    const unsigned c1 = fo_step_commits("fo_hit", true, &s1);
    STM_ASSERT_EQ(c0, 0u);
    STM_ASSERT_EQ(c1, 1u);
    STM_ASSERT_EQ(s1, 1u);
}

/* A snapshot deleted between two steps, after a commit: its blocks come back
 * with the next one, so a refused step has to make it. */
typedef struct {
    const fo *x;
    uint64_t  snap;
    unsigned  steps;
} fo_snap_went;

/* A step with no room for one record in an epoch that holds nothing else answers
 * at once, also with freed blocks waiting for a commit: no op pays for their
 * sweep. The orphan is as it was, and goes when there is room. */
STM_TEST(fs_a_step_with_no_room_for_one_record_answers) {
    enum { N = 64, HALVES = 7 };        /* 64, 32, ... 1 refused */
    fo x = fo_up("fo_no_room", 0);
    uint64_t ino = 0, gone = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "gone", &gone));
    fo_pieces(&x, gone, 4);
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    fo_pieces(&x, ino, N);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("gone")));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_TRUE(stm_sync_pending_free_blocks(stm_fs_sync_for_test(x.fs)) != 0u);
    atomic_uint commits = 0;
    stm_fs_set_pressed_hook_for_test(x.fs, fo_pressed_hook, &commits);
    stm_fs_refuse_ops_for_test(x.fs, 1u);
    stm_fs_refuse_admissions_for_test(x.fs, HALVES);
    fo_close(&x, ino);
    stm_fs_set_pressed_hook_for_test(x.fs, NULL, NULL);
    STM_ASSERT_EQ(atomic_load(&commits), 0u);
    STM_ASSERT_TRUE(fo_still(&x, ino));
    STM_ASSERT_EQ(fo_extents(&x, ino), (size_t)N);
    STM_ASSERT_OK(fo_create(&x, x.root, "f", NULL));
    STM_ASSERT_OK(fo_refused_op(&x));
    fo_assert_gone(&x, ino);
    fo_down(&x);
}

static stm_status fo_snap_hook(uint64_t ino, void *arg)
{
    (void)ino;
    fo_snap_went *t = arg;
    if (t->steps++ != 0u) return STM_OK;
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_commit(t->x->fs));
    STM_ASSERT_OK(stm_fs_delete_snapshot(t->x->fs, t->snap, &freed));
    STM_ASSERT_TRUE(freed != 0u);
    stm_fs_refuse_admissions_for_test(t->x->fs, 1u);
    return STM_OK;
}

STM_TEST(fs_a_step_after_a_snapshot_went_commits) {
    fo x = fo_up("fo_snap_went", 0);
    uint64_t ino = 0;
    fo_snap_went t = { .x = &x };
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    fo_pieces(&x, ino, 64);
    fo_open(&x, ino);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &t.snap));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    atomic_uint commits = 0;
    stm_fs_set_orphan_step_hook_for_test(x.fs, fo_snap_hook, &t);
    stm_fs_refuse_ops_for_test(x.fs, 1u);
    stm_fs_refuse_admissions_for_test(x.fs, 2u);
    stm_fs_set_pressed_hook_for_test(x.fs, fo_pressed_hook, &commits);
    fo_close(&x, ino);
    fo_assert_gone(&x, ino);
    STM_ASSERT_EQ(atomic_load(&commits), 1u);   /* the second step's */
    stm_fs_set_pressed_hook_for_test(x.fs, NULL, NULL);
    fo_down(&x);
}

/* An insert into a small file on a pool whose only room is what a reclaim
 * gives back: the second try writes where the first would have. */
STM_TEST(fs_an_insert_that_waits_for_room_lands_where_it_should) {
    fo x = fo_up_sized("fo_insert", UINT64_C(8) * 1024u * 1024u,
                       UINT64_C(16) * 1024u * 1024u);
    static uint8_t blk[4096];
    uint64_t f = 0, b = 0, small = 0, off = 0;
    uint8_t got[64];
    size_t n = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "b", &b));
    STM_ASSERT_OK(fo_create(&x, x.root, "f", &f));
    STM_ASSERT_OK(fo_create(&x, x.root, "small", &small));
    STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, small, 0, "bytes", 5));
    fo_pieces(&x, b, 64);
    memset(blk, 'F', sizeof blk);
    for (;; off += sizeof blk) {
        stm_status s = stm_fs_write(x.fs, x.ds, f, off, blk, sizeof blk);
        if (s == STM_OK) continue;
        STM_ASSERT_ERR(s, STM_ENOSPC);
        break;
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("b")));
    STM_ASSERT_OK(stm_fs_fallocate(x.fs, x.ds, small, 0, 4096u,
                                   STM_FS_FALLOC_FL_INSERT_RANGE));
    for (unsigned r = 0; r < 2u; r++) {
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, small, 0, got, 5, &n));
        STM_ASSERT_TRUE(n == 5u && memcmp(got, "\0\0\0\0\0", 5) == 0);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, small, 4096u, got, sizeof got,
                                  &n));
        STM_ASSERT_TRUE(n == 5u && memcmp(got, "bytes", 5) == 0);
        fo_remount(&x);
    }
    fo_down(&x);
}

/* A small file a snapshot has keeps its bytes there, whatever a fallocate does
 * to the live one. */
STM_TEST(fs_a_fallocate_leaves_a_snapshots_small_file_alone) {
    static const uint32_t flags[] = {
        STM_FS_FALLOC_FL_PUNCH_HOLE | STM_FS_FALLOC_FL_KEEP_SIZE,
        STM_FS_FALLOC_FL_INSERT_RANGE, 0u };
    fo x = fo_up("fo_small_snap", 0);
    uint64_t ino[3] = {0}, snap = 0;
    char got[5], nm[8];
    size_t n = 0;
    for (unsigned i = 0; i < 3u; i++) {
        snprintf(nm, sizeof nm, "s%u", i);
        STM_ASSERT_OK(fo_create(&x, x.root, nm, &ino[i]));
        STM_ASSERT_OK(stm_fs_write(x.fs, x.ds, ino[i], 0, "bytes", 5));
    }
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    for (unsigned i = 0; i < 3u; i++) {
        STM_ASSERT_OK(stm_fs_fallocate(x.fs, x.ds, ino[i], 0, 4096u, flags[i]));
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, ino[i], 0, got, 5, &n));
        STM_ASSERT_EQ(memcmp(got, "bytes", 5) == 0, i == 2u);
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, snap, false));
    for (unsigned i = 0; i < 3u; i++) {
        STM_ASSERT_EQ(stm_load_le64(fo_stat(&x, ino[i]).si_size), 5u);
        STM_ASSERT_OK(stm_fs_read(x.fs, x.ds, ino[i], 0, got, 5, &n));
        STM_ASSERT_TRUE(n == 5u && memcmp(got, "bytes", 5) == 0);
    }
    fo_down(&x);
}

/* A full area takes the same after a mount as before it: the nodes of the images
 * a mount loaded are counted like those a commit wrote. */
static unsigned fo_wall(const char *tag, bool mount)
{
    fo x = fo_up(tag, UINT64_C(4) * 1024u * 1024u);
    const unsigned had = fo_fill_meta(&x);
    unsigned went = 0;
    char nm[32];
    if (mount) fo_remount(&x);
    while (went < had && fo_create(&x, x.root, "late", NULL) != STM_OK) {
        snprintf(nm, sizeof nm, "f-%u", went++);
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME(nm)));
        for (unsigned i = 0; i < 2u; i++) STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    fprintf(stderr, "    %s: %u of %u files went before a create fit\n", tag,
            went, had);
    fo_down(&x);
    return went;
}

STM_TEST(fs_a_full_area_admits_as_much_after_a_mount) {
    const unsigned stays = fo_wall("fo_wall_stays", false);
    STM_ASSERT_EQ(fo_wall("fo_wall_mounts", true), stays);
}

/* A commit that finds free nodes leaves the last one's frees alone: the uberblock
 * before that one names them still. (One that finds too few takes them:
 * fs_a_commit_takes_what_the_last_one_freed.) */
STM_TEST(fs_a_commit_with_room_reuses_nothing_early) {
    static const uint8_t val[FO_WEIGHT];
    fo x = fo_up("fo_roomy", 0);
    stm_bootstrap *b = stm_alloc_bootstrap(
        stm_sync_alloc(stm_fs_sync_for_test(x.fs), 0));
    char nm[32];
    stm_bootstrap_stats st = {0};
    for (unsigned i = 0; i < 64u; i++) {
        uint64_t ino = 0;
        bool replaced = false;
        snprintf(nm, sizeof nm, "r%u", i);
        STM_ASSERT_OK(fo_create(&x, x.root, nm, &ino));
        STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME("user.w"), val,
                                      FO_WEIGHT, 0, &replaced));
        if (i >= 32u) {
            snprintf(nm, sizeof nm, "r%u", i - 32u);
            STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME(nm)));
        }
        STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    STM_ASSERT_OK(stm_bootstrap_stats_get(b, &st));
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 0u);
    fo_down(&x);
}

/* ------------------------------------------------------------------ */
/* Snapshots, clones, rollbacks, a destroyed dataset.                   */
/* ------------------------------------------------------------------ */

STM_TEST(fs_a_clone_frees_its_own_copy_of_an_orphan) {
    fo x = fo_up("fo_clone", 0);
    uint64_t o = fo_orphan(&x, "t", 20000, /*listed=*/false);
    uint64_t snap = 0, cds = 0, ino = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_clone(x.fs, 1, "c", snap, &cds));
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(x.fs, cds, o, &v));
    STM_ASSERT_TRUE(stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN);
    STM_ASSERT_OK(stm_fs_create_file(x.fs, cds, x.root, FO_NAME("n"), 0100644u,
                                     0, 0, &ino));
    STM_ASSERT_ERR(stm_fs_stat(x.fs, cds, o, &v), STM_ENOENT);
    fo_check(&x, x.ds, o, 20000, 1);                    /* the origin's */
    fo_close(&x, o);
    fo_assert_gone(&x, o);
    fo_down(&x);
}

STM_TEST(fs_a_rollback_under_an_open_file) {
    fo x = fo_up("fo_rollback", 0);
    uint64_t s0 = 0, s1 = 0, s2 = 0, f = 0, ino = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s0", 2, &s0));
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &f));
    fo_write(&x, f, 0, 20000, 1);
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s1", 2, &s1));
    fo_open(&x, f);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s2", 2, &s2));

    /* Freed, then an orphan again, which nobody holds: swept. */
    fo_close(&x, f);
    fo_assert_gone(&x, f);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, s2, false));
    fo_check(&x, x.ds, f, 20000, 1);
    STM_ASSERT_TRUE(fo_is_orphan(&x, f));
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
    fo_assert_gone(&x, f);

    /* Back to an orphan, open; then to where it has its name: the close
     * frees nothing. */
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, s2, false));
    fo_open(&x, f);
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
    fo_check(&x, x.ds, f, 20000, 1);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, s1, true));
    STM_ASSERT_FALSE(fo_is_orphan(&x, f));
    fo_close(&x, f);
    STM_ASSERT_OK(fo_lookup(&x, "t", &ino));
    STM_ASSERT_EQ(ino, f);
    fo_check(&x, x.ds, f, 20000, 1);

    /* To before it was made. */
    fo_open(&x, f);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, s0, true));
    fo_assert_gone(&x, f);
    fo_close(&x, f);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
    fo_down(&x);
}

/* A rollback gives the number of an anonymous file back to the file that
 * had it: that one is not the creator's. */
static void fo_rb_back(const char *tag, bool ends_first, bool open)
{
    fo x = fo_up(tag, 0);
    uint64_t a = 0, anon = 0, snap = 0, got = 0, gen = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "a", &a));
    fo_write(&x, a, 0, 20000, 1);
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &anon));
    STM_ASSERT_EQ(anon, a);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, snap, false));
    STM_ASSERT_OK(fo_lookup(&x, "a", &got));
    STM_ASSERT_EQ(got, a);
    STM_ASSERT_FALSE(fo_held(&x, a));
    if (ends_first) {
        STM_ASSERT_ERR(stm_fs_unlink_anon(x.fs, x.ds, anon), STM_ENOENT);
        STM_ASSERT_FALSE(stm_inode_anon_gen(fo_iidx(&x), x.ds, a, &gen));
        fo_check(&x, x.ds, a, 20000, 1);
    }
    if (open) fo_open(&x, a);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("a")));
    if (open) {
        STM_ASSERT_TRUE(fo_is_orphan(&x, a));
        STM_ASSERT_ERR(stm_fs_linkat_anon(x.fs, x.ds, anon, x.root,
                                          FO_NAME("back")),
                       STM_EINVAL);
        fo_close(&x, a);
    }
    fo_assert_gone(&x, a);
    STM_ASSERT_EQ(fo_extents(&x, a), (size_t)0);
    if (!ends_first)
        STM_ASSERT_ERR(stm_fs_unlink_anon(x.fs, x.ds, anon), STM_ENOENT);
    fo_down(&x);
}

STM_TEST(fs_a_rollback_gives_an_anonymous_files_number_back) {
    fo_rb_back("fo_rb_back0", true, false);
    fo_rb_back("fo_rb_back1", false, false);
    fo_rb_back("fo_rb_back2", false, true);
    fo_rb_back("fo_rb_back3", true, true);
}

/* One it took away has an end all the same; one older than the snapshot is
 * still its creator's. */
STM_TEST(fs_an_anonymous_file_and_a_rollback) {
    fo x = fo_up("fo_rb_anon2", 0);
    uint64_t older = 0, newer = 0, snap = 0, gen = 0;
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &older));
    fo_write(&x, older, 0, 20000, 2);
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &newer));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, snap, false));
    for (unsigned i = 0; i < 3u; i++) {
        char nm[8];
        snprintf(nm, sizeof nm, "z%u", i);
        STM_ASSERT_OK(stm_fs_mkdir(x.fs, x.ds, x.root, FO_NAME(nm), 0755u, 0,
                                   0, &gen));
    }
    fo_check(&x, x.ds, older, 20000, 2);
    STM_ASSERT_TRUE(fo_held(&x, older));
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, older));
    fo_assert_gone(&x, older);
    STM_ASSERT_ERR(stm_fs_unlink_anon(x.fs, x.ds, newer), STM_ENOENT);

    /* Before anything was made at its number. */
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &newer));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, snap, false));
    STM_ASSERT_ERR(stm_fs_unlink_anon(x.fs, x.ds, newer), STM_ENOENT);
    STM_ASSERT_FALSE(stm_inode_anon_gen(fo_iidx(&x), x.ds, newer, &gen));
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, older));
    fo_down(&x);
}

/* A rollback took it away before its creator ended it, and the number is
 * another creator's: that one holds its file, whatever the first one left. */
STM_TEST(fs_a_rollback_gives_an_anonymous_files_number_to_another) {
    fo x = fo_up("fo_rb_other", 0);
    uint64_t was = 0, first = 0, second = 0, snap = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "was", &was));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("was")));
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &first));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, snap, false));
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0600u, 0, 0, &second));
    STM_ASSERT_EQ(second, first);
    STM_ASSERT_TRUE(fo_held(&x, second));
    fo_write(&x, second, 0, 20000, 5);
    for (unsigned i = 0; i < 6u; i++) {
        char nm[8];
        snprintf(nm, sizeof nm, "z%u", i);
        STM_ASSERT_OK(fo_create(&x, x.root, nm, NULL));
        if (i == 2u) stm_inode_left_add(fo_iidx(&x), x.ds, second, 0u, 0u);
    }
    fo_check(&x, x.ds, second, 20000, 5);
    STM_ASSERT_OK(stm_fs_unlink_anon(x.fs, x.ds, second));
    fo_assert_gone(&x, second);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    fo_down(&x);
}

/* A rollback took the anonymous file away, and its ino went to a named
 * one: the first one's creator does not hold the second. */
STM_TEST(fs_a_rollback_ends_an_anonymous_files_creation) {
    fo x = fo_up("fo_rb_anon", 0);
    uint64_t snap = 0, was = 0, anon = 0, ino = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "was", &was));
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("was")));
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_anon(x.fs, x.ds, 0644u, 0, 0, &anon));
    STM_ASSERT_EQ(anon, was);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x.fs, x.ds, snap, false));
    STM_ASSERT_OK(fo_create(&x, x.root, "n", &ino));
    STM_ASSERT_EQ(ino, anon);
    STM_ASSERT_FALSE(fo_held(&x, ino));
    STM_ASSERT_EQ(stm_inode_handles_for_test(fo_iidx(&x)), (size_t)0);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("n")));
    fo_assert_gone(&x, ino);
    fo_down(&x);
}

STM_TEST(fs_a_dataset_destroyed_under_an_open_file) {
    fo x = fo_up("fo_destroy", 0);
    uint64_t f = 0, ds2 = 0, root2 = 0, ino = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(x.fs, 1, "other", &ds2));
    STM_ASSERT_OK(stm_fs_init_dataset_root(x.fs, ds2, 0755u, 0, 0, &root2));
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &f));
    fo_open(&x, f);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_OK(stm_fs_destroy_dataset(x.fs, x.ds, NULL));
    const size_t slots = stm_inode_dsstate_count_for_test(fo_iidx(&x));
    fo_close(&x, f);
    STM_ASSERT_FALSE(stm_inode_left_any(fo_iidx(&x)));
    STM_ASSERT_EQ(stm_inode_dsstate_count_for_test(fo_iidx(&x)), slots);
    STM_ASSERT_OK(stm_fs_create_file(x.fs, ds2, root2, FO_NAME("g"), 0100644u,
                                     0, 0, &ino));
    fo_down(&x);
}

/* A name whose record is an orphan, what a bug or a torn state leaves, is
 * dead as one of another incarnation is: absent to every lookup, still an
 * entry to a create, and an unlink drops the record alone. */
STM_TEST(fs_a_name_left_on_an_orphan_names_nobody) {
    fo x = fo_up("fo_dead_name", 0);
    uint64_t ino = 0, got = 0, other = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &ino));
    fo_write(&x, ino, 0, 20000, 1);
    fo_open(&x, ino);
    raw_claim(x.fs, x.ds, 1, 0);
    stm_inode_fate fate = STM_INODE_FATE_LINKED;
    STM_ASSERT_OK(stm_inode_unlink_open(fo_iidx(&x), x.ds, ino, false, &fate));
    STM_ASSERT_EQ(fate, STM_INODE_FATE_ORPHANED);
    STM_ASSERT_ERR(fo_lookup(&x, "t", NULL), STM_ENOENT);
    struct stm_inode_value cv = {0};
    STM_ASSERT_ERR(stm_fs_lookup_if_gen(
                       x.fs, x.ds, x.root,
                       stm_load_le64(fo_stat(&x, x.root).si_gen), FO_NAME("t"),
                       &got, &cv),
                   STM_ENOENT);
    for (int locked = 0; locked < 2; locked++) {
        stm_fs_force_name_to_handle_fallback_for_test(x.fs, locked != 0);
        stm_fs_file_handle h = {0};
        STM_ASSERT_ERR(stm_fs_name_to_handle(x.fs, x.ds, x.root, FO_NAME("t"),
                                             &h),
                       STM_ENOENT);
    }
    stm_fs_force_name_to_handle_fallback_for_test(x.fs, false);
    uint64_t snap = 0, view = 0;
    STM_ASSERT_OK(fo_create(&x, x.root, "u", NULL));
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    STM_ASSERT_OK(fo_lookup(&x, ".snaps", &view));
    STM_ASSERT_OK(stm_fs_lookup(x.fs, x.ds, view, FO_NAME("s"), &view));
    STM_ASSERT_OK(stm_fs_lookup(x.fs, x.ds, view, FO_NAME("u"), &got));
    STM_ASSERT_ERR(stm_fs_lookup(x.fs, x.ds, view, FO_NAME("t"), &got),
                   STM_ENOENT);
    STM_ASSERT_ERR(fo_create(&x, x.root, "t", NULL), STM_EEXIST);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("t")));
    fo_check(&x, x.ds, ino, 20000, 1);
    STM_ASSERT_OK(fo_create(&x, x.root, "t", &other));
    STM_ASSERT_NE(other, ino);
    fo_close(&x, ino);
    fo_assert_gone(&x, ino);
    STM_ASSERT_OK(fo_lookup(&x, "t", &got));
    STM_ASSERT_EQ(got, other);
    fo_down(&x);
}

/* ------------------------------------------------------------------ */
/* Opens and closes against unlinks and renames over, under TSan.       */
/* ------------------------------------------------------------------ */

enum { FO_NAMES = 4, FO_MAKERS = 2, FO_OPENERS = 3, FO_ROUNDS = 120 };

typedef struct {
    fo           *x;
    unsigned      id;
    atomic_int   *stop;
    atomic_uint  *held_past_unlink;
    unsigned      lost, torn, other;
} fo_race;

static void *fo_maker(void *arg)
{
    fo_race *r = arg;
    char tmp[16], nm[16];
    snprintf(tmp, sizeof tmp, "tmp%u", r->id);
    for (unsigned i = 0; i < FO_ROUNDS; i++) {
        snprintf(nm, sizeof nm, "n%u", (i + r->id) % FO_NAMES);
        uint64_t ino = 0;
        uint8_t b[64];
        memset(b, (int)('a' + i % 26u), sizeof b);
        if (fo_create(r->x, r->x->root, tmp, &ino) != STM_OK ||
            stm_fs_write(r->x->fs, r->x->ds, ino, 0, b, sizeof b) != STM_OK) {
            r->other++;
            continue;
        }
        stm_status s = stm_fs_rename(r->x->fs, r->x->ds, r->x->root,
                                     FO_NAME(tmp), r->x->root, FO_NAME(nm), 0);
        if (s != STM_OK) r->other++;
        if (i % 3u == 0u) {
            s = stm_fs_unlink(r->x->fs, r->x->ds, r->x->root, FO_NAME(nm));
            if (s != STM_OK && s != STM_ENOENT) r->other++;
        }
    }
    return NULL;
}

static void *fo_opener(void *arg)
{
    fo_race *r = arg;
    const fo *x = r->x;
    for (unsigned i = r->id; !atomic_load(r->stop); i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "n%u", i % FO_NAMES);
        uint64_t ino = 0;
        struct stm_inode_value v = {0};
        if (fo_lookup(x, nm, &ino) != STM_OK ||
            stm_fs_stat(x->fs, x->ds, ino, &v) != STM_OK)
            continue;
        const uint64_t gen = stm_load_le64(v.si_gen);
        if (stm_fs_open_ref(x->fs, x->ds, ino, gen, &v) != STM_OK) continue;
        if (stm_load_le64(v.si_size) == 64u) {
            for (unsigned k = 0; k < 4u; k++) {
                uint8_t b[64] = {0};
                size_t got = 0, bad = 0;
                stm_status s = stm_fs_read_if_gen(x->fs, x->ds, ino, gen, 0, b,
                                                  sizeof b, &got);
                if (s != STM_OK) { r->lost++; break; }
                for (size_t j = 1; j < got; j++) bad += b[j] != b[0];
                if (got != sizeof b || bad != 0u) { r->torn++; break; }
            }
        }
        struct stm_inode_value w = {0};
        if (stm_fs_stat(x->fs, x->ds, ino, &w) != STM_OK) r->lost++;
        else if (stm_load_le32(w.si_flags) & STM_INO_FLAG_ORPHAN)
            atomic_fetch_add(r->held_past_unlink, 1u);
        stm_fs_open_unref(x->fs, x->ds, ino);
    }
    return NULL;
}

STM_TEST(fs_opens_race_unlinks_and_nobody_loses_an_open_file) {
    fo x = fo_up("fo_race", 0);
    const size_t base = fo_live(&x);
    atomic_int stop = 0;
    atomic_uint past = 0;
    pthread_t mk[FO_MAKERS], op[FO_OPENERS];
    fo_race m[FO_MAKERS], o[FO_OPENERS];
    for (unsigned i = 0; i < FO_OPENERS; i++) {
        o[i] = (fo_race){ .x = &x, .id = i, .stop = &stop,
                          .held_past_unlink = &past };
        STM_ASSERT_EQ(pthread_create(&op[i], NULL, fo_opener, &o[i]), 0);
    }
    for (unsigned i = 0; i < FO_MAKERS; i++) {
        m[i] = (fo_race){ .x = &x, .id = i, .stop = &stop,
                          .held_past_unlink = &past };
        STM_ASSERT_EQ(pthread_create(&mk[i], NULL, fo_maker, &m[i]), 0);
    }
    for (unsigned i = 0; i < FO_MAKERS; i++) {
        STM_ASSERT_EQ(pthread_join(mk[i], NULL), 0);
        STM_ASSERT_EQ(m[i].other, 0u);
    }
    atomic_store(&stop, 1);
    for (unsigned i = 0; i < FO_OPENERS; i++) {
        STM_ASSERT_EQ(pthread_join(op[i], NULL), 0);
        STM_ASSERT_EQ(o[i].lost, 0u);
        STM_ASSERT_EQ(o[i].torn, 0u);
    }
    for (unsigned i = 0; i < FO_NAMES; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "n%u", i);
        stm_status s = stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME(nm));
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOENT);
    }
    /* A few creates take what a close and an unlink left between them. */
    for (unsigned i = 0; i < 8u; i++) {
        STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("z")));
    }
    fprintf(stderr, "files held past their last name: %u\n",
            atomic_load(&past));
    STM_ASSERT_EQ(fo_live(&x), base);
    fo_down(&x);
}

/* The same names and anonymous files, as a rollback takes them away again
 * and again and their numbers go to others. */
typedef struct {
    fo         *x;
    unsigned    id, other;
    uint64_t    snap;
    atomic_int *stop;
} fo_rb;

static bool fo_rb_ok(fo_rb *r, stm_status s, const char *what)
{
    if (s == STM_OK) return true;
    if (s != STM_ENOENT && s != STM_EEXIST && s != STM_EAGAIN &&
        s != STM_ESTALE) {
        fprintf(stderr, "thread %u: %s answered %d\n", r->id, what, (int)s);
        r->other++;
    }
    return false;
}

static void *fo_rb_maker(void *arg)
{
    fo_rb *r = arg;
    const fo *x = r->x;
    for (unsigned i = 0; i < FO_ROUNDS; i++) {
        char nm[16], to[16];
        snprintf(nm, sizeof nm, "n%u", (i + r->id) % FO_NAMES);
        snprintf(to, sizeof to, "n%u", (i / 2u + r->id) % FO_NAMES);
        uint64_t ino = 0;
        (void)fo_rb_ok(r, fo_create(x, x->root, nm, NULL), "create");
        if (i % 2u == 0u)
            (void)fo_rb_ok(r, stm_fs_rename(x->fs, x->ds, x->root, FO_NAME(nm),
                                            x->root, FO_NAME(to), 0),
                           "rename");
        else
            (void)fo_rb_ok(r, stm_fs_unlink(x->fs, x->ds, x->root,
                                            FO_NAME(nm)),
                           "unlink");
        if (!fo_rb_ok(r, stm_fs_create_anon(x->fs, x->ds, 0600u, 0, 0, &ino),
                      "create_anon"))
            continue;
        struct stm_inode_value v = {0};
        const bool open =
            i % 3u == 0u && stm_fs_stat(x->fs, x->ds, ino, &v) == STM_OK &&
            stm_fs_open_ref(x->fs, x->ds, ino, stm_load_le64(v.si_gen), &v) ==
                STM_OK;
        /* EINVAL: its number is a file's that has a name by now. */
        stm_status s = STM_EINVAL;
        if (i % 4u < 2u)
            s = stm_fs_linkat_anon(x->fs, x->ds, ino, x->root, FO_NAME(nm));
        if (s != STM_OK) {
            if (s != STM_EINVAL) (void)fo_rb_ok(r, s, "linkat_anon");
            s = stm_fs_unlink_anon(x->fs, x->ds, ino);
            if (s != STM_EINVAL) (void)fo_rb_ok(r, s, "unlink_anon");
        }
        if (open) stm_fs_open_unref(x->fs, x->ds, ino);
    }
    return NULL;
}

static void *fo_rb_roller(void *arg)
{
    fo_rb *r = arg;
    while (!atomic_load(r->stop)) {
        (void)fo_rb_ok(r, stm_fs_rollback_snapshot(r->x->fs, r->x->ds, r->snap,
                                                   false),
                       "rollback");
        usleep(2000);
    }
    return NULL;
}

STM_TEST(fs_rollbacks_race_opens_and_no_hold_or_orphan_is_left) {
    fo x = fo_up("fo_rb_race", 0);
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(x.fs, x.ds, "s", 1, &snap));
    const size_t base = fo_live(&x);
    atomic_int stop = 0;
    pthread_t mk[FO_MAKERS], rb;
    fo_rb m[FO_MAKERS], b = { .x = &x, .id = 9u, .snap = snap, .stop = &stop };
    STM_ASSERT_EQ(pthread_create(&rb, NULL, fo_rb_roller, &b), 0);
    for (unsigned i = 0; i < FO_MAKERS; i++) {
        m[i] = (fo_rb){ .x = &x, .id = i, .stop = &stop };
        STM_ASSERT_EQ(pthread_create(&mk[i], NULL, fo_rb_maker, &m[i]), 0);
    }
    for (unsigned i = 0; i < FO_MAKERS; i++) {
        STM_ASSERT_EQ(pthread_join(mk[i], NULL), 0);
        STM_ASSERT_EQ(m[i].other, 0u);
    }
    atomic_store(&stop, 1);
    STM_ASSERT_EQ(pthread_join(rb, NULL), 0);
    STM_ASSERT_EQ(b.other, 0u);
    STM_ASSERT_EQ(stm_inode_handles_for_test(fo_iidx(&x)), (size_t)0);
    for (unsigned i = 0; i < FO_NAMES; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "n%u", i);
        stm_status s = stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME(nm));
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOENT);
    }
    for (unsigned i = 0; i < 64u && stm_inode_left_any(fo_iidx(&x)); i++) {
        STM_ASSERT_OK(fo_create(&x, x.root, "z", NULL));
        STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("z")));
    }
    STM_ASSERT_EQ(fo_live(&x), base);
    fo_down(&x);
}

STM_TEST_MAIN("test_fs_open")
