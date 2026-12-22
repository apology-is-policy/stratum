/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of T0.28: an inode that is open outlives its last name, on
 * every way a name goes, and its last close frees it; what a crash or a
 * failed free left goes with the dataset's next creates and deletes
 * (specs/fid.tla, the open model; specs/inode.tla UnlinkOpen).
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/dirent.h>
#include <stratum/dirent_testing.h>
#include <stratum/extent.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/inode_testing.h>
#include <stratum/sync.h>
#include <stratum/types.h>
#include <stratum/xattr.h>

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

static fo fo_up(const char *tag, uint64_t area_bytes)
{
    fo x = { 0 };
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    if (area_bytes) fopts.bootstrap_size_bytes = area_bytes;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &x.fs));
    STM_ASSERT_OK(stm_fs_create_dataset(x.fs, 1, "fo", &x.ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(x.fs, x.ds, 0755u, 0, 0, &x.root));
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    return x;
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
    STM_ASSERT_TRUE(stm_inode_is_held(fo_iidx(&x), x.ds, a));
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

/* A create that opens holds the file before its name can be unlinked. */
STM_TEST(fs_create_open_holds_what_it_made) {
    fo x = fo_up("fo_creat", 0);
    struct stm_inode_value rv = fo_stat(&x, x.root), v = {0};
    uint64_t ino = 0, again = 0;
    STM_ASSERT_OK(stm_fs_create_open_if_gen(
        x.fs, x.ds, x.root, stm_load_le64(rv.si_gen), FO_NAME("c"), 0100600u,
        0, 0, &ino, &v));
    STM_ASSERT_TRUE(stm_inode_is_held(fo_iidx(&x), x.ds, ino));
    STM_ASSERT_ERR(stm_fs_create_open_if_gen(
                       x.fs, x.ds, x.root, stm_load_le64(rv.si_gen),
                       FO_NAME("c"), 0100600u, 0, 0, &again, &v),
                   STM_EEXIST);
    STM_ASSERT_OK(stm_fs_unlink(x.fs, x.ds, x.root, FO_NAME("c")));
    STM_ASSERT_TRUE(fo_is_orphan(&x, ino));
    fo_close(&x, ino);                                  /* the only hold */
    fo_assert_gone(&x, ino);
    STM_ASSERT_OK(fo_create(&x, x.root, "p", &ino));
    STM_ASSERT_FALSE(stm_inode_is_held(fo_iidx(&x), x.ds, ino));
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

/* The first 64 the sweep takes, in key order, are empty files, whose
 * records give back no whole node: it goes on to those past them. */
STM_TEST(fs_a_full_metadata_area_finds_what_a_crash_left) {
    fo x = fo_up("fo_full_meta", UINT64_C(4) * 1024u * 1024u);
    enum { LIGHT = 70, HEAVY = 40, WEIGHT = 8000 };
    static uint8_t val[WEIGHT];
    char nm[32];
    bool replaced = false;
    uint64_t ino = 0;
    for (unsigned i = 0; i < LIGHT + HEAVY; i++) {
        snprintf(nm, sizeof nm, "orphan-%u", i);
        ino = fo_orphan(&x, nm, 0, /*listed=*/false);
        STM_ASSERT_TRUE(ino < 256u);            /* key order is ino order */
        memset(val, (int)i, sizeof val);
        if (i >= LIGHT)
            STM_ASSERT_OK(stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME("user.w"),
                                          val, WEIGHT, 0, &replaced));
    }
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    stm_status s = STM_OK;
    for (unsigned n = 0; s == STM_OK; n++) {
        STM_ASSERT_TRUE(n < 20000u);
        snprintf(nm, sizeof nm, "f-%u", n);
        s = fo_create(&x, x.root, nm, &ino);
        if (s == STM_OK)
            (void)stm_fs_setxattr(x.fs, x.ds, ino, FO_NAME("user.w"), val,
                                  WEIGHT, 0, &replaced);
        if (n % 16u == 15u) STM_ASSERT_OK(stm_fs_commit(x.fs));
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(x.fs));
    STM_ASSERT_ERR(fo_create(&x, x.root, "late", NULL), STM_ENOSPC);
    const size_t live = fo_live(&x);
    fo_remount(&x);
    STM_ASSERT_OK(fo_create(&x, x.root, "late", NULL));
    STM_ASSERT_TRUE(fo_live(&x) + LIGHT <= live);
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
    STM_ASSERT_FALSE(stm_inode_is_held(fo_iidx(&x), x.ds, ino));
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

STM_TEST_MAIN("test_fs_open")
