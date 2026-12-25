/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The power goes before any one write of a commit: the pool mounts with what it
 * held before that commit or with all of it, and goes on. Each write before the
 * cut is on the medium and none after it, in the order they were made; writes
 * the medium takes in another order are not tried here.
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/cas.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/sync.h>
#include <stratum/super.h>

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { CT_FILES = 24, CT_BYTES = 5000, CT_CUTS_MAX = 600, CT_MARK = 4321,
       CT_COLD = 700001, CT_COLD_BYTES = 4096 };  /* an object, cold */

typedef struct {
    uint64_t dir;
    uint64_t snap;
} ct_pool;

/* ---- The pool as a file. -------------------------------------------------- */

static bool all_zero(const uint8_t *b, size_t n)
{
    return n == 0 || (b[0] == 0 && memcmp(b, b + 1, n - 1u) == 0);
}

static void ct_copy(const char *from, const char *to)
{
    static uint8_t buf[256 * 1024];
    struct stat st;
    int a = open(from, O_RDONLY);
    STM_ASSERT(a >= 0 && fstat(a, &st) == 0);
    int b = open(to, O_RDWR | O_CREAT | O_TRUNC, 0600);
    STM_ASSERT(b >= 0 && ftruncate(b, st.st_size) == 0);
    for (off_t at = 0; at < st.st_size;) {
        ssize_t n = pread(a, buf, sizeof buf, at);
        STM_ASSERT(n > 0);
        if (!all_zero(buf, (size_t)n)) STM_ASSERT(pwrite(b, buf, (size_t)n, at) == n);
        at += n;
    }
    close(a);
    close(b);
}

/* ---- What it holds. ------------------------------------------------------- */

static void ct_bytes(uint32_t i, uint8_t out[CT_BYTES])
{
    for (uint32_t k = 0; k < CT_BYTES; k++) out[k] = (uint8_t)(i * 31u + k / 7u + k);
}

static uint8_t ct_name(uint32_t i, char out[16])
{
    return (uint8_t)snprintf(out, 16, "file%u", i);
}

static void ct_put(stm_fs *fs, uint64_t dir, uint32_t i)
{
    uint8_t buf[CT_BYTES];
    char name[16];
    uint64_t ino = 0;
    const uint8_t len = ct_name(i, name);
    ct_bytes(i, buf);
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)name, len, 0644,
                                     0, 0, &ino));
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, buf, sizeof buf));
}

/* A file is there whole or not at all. */
static bool ct_there(stm_fs *fs, uint64_t dir, uint32_t i)
{
    uint8_t want[CT_BYTES], got[CT_BYTES + 1];
    char name[16];
    uint64_t ino = 0;
    size_t n = 0;
    const uint8_t len = ct_name(i, name);
    stm_status s = stm_fs_lookup(fs, 1, dir, (const uint8_t *)name, len, &ino);
    if (s == STM_ENOENT) return false;
    STM_ASSERT_OK(s);
    STM_ASSERT_OK(stm_fs_read(fs, 1, ino, 0, got, sizeof got, &n));
    STM_ASSERT_EQ(n, sizeof want);
    ct_bytes(i, want);
    STM_ASSERT_EQ(memcmp(got, want, sizeof want), 0);
    return true;
}

static bool ct_cold_one(const stm_cas_record *r, void *ctx)
{
    uint32_t *refs = ctx;
    STM_ASSERT_EQ(*refs, 0u);
    *refs = r->refcount;
    return true;
}

/* The references of the one cold chunk there is. */
static uint32_t ct_cold(stm_fs *fs)
{
    uint32_t refs = 0;
    STM_ASSERT_OK(stm_cas_iter(stm_sync_cas_index(stm_fs_sync_for_test(fs)),
                               ct_cold_one, &refs));
    return refs;
}

static void ct_check(stm_fs *fs, const ct_pool *u)
{
    uint64_t kid = 0;
    uint8_t want[CT_BYTES], got[CT_BYTES];
    size_t n = 0;
    ct_bytes(CT_COLD, want);
    STM_ASSERT_OK(stm_fs_read(fs, 1, CT_COLD, 0, got, CT_COLD_BYTES, &n));
    STM_ASSERT_EQ(n, (size_t)CT_COLD_BYTES);
    STM_ASSERT_MEM_EQ(got, want, CT_COLD_BYTES);
    for (uint32_t i = 0; i < CT_FILES; i++) STM_ASSERT_TRUE(ct_there(fs, u->dir, i));
    STM_ASSERT_OK(stm_fs_lookup_child_dataset(fs, 1, "kid", 3, &kid));
    STM_ASSERT_OK(stm_fs_hold_snapshot(fs, u->snap));
    STM_ASSERT_OK(stm_fs_release_snapshot(fs, u->snap));
}

/* A record of the dataset index that only the second commit changes, one of the
 * snapshot index and one of the CAS index. All are there or none is. */
static bool ct_marked(stm_fs *fs, const ct_pool *u)
{
    uint64_t kid = 0, v = 0;
    STM_ASSERT_OK(stm_fs_lookup_child_dataset(fs, 1, "kid", 3, &kid));
    STM_ASSERT_OK(stm_fs_effective_dataset_property(
        fs, kid, STM_PROP_PROMOTE_DECAY_WINDOW, &v));
    const stm_status held = stm_fs_release_snapshot(fs, u->snap);
    if (held == STM_OK) STM_ASSERT_OK(stm_fs_hold_snapshot(fs, u->snap));
    else                STM_ASSERT_EQ(held, STM_EINVAL);
    STM_ASSERT_EQ(held == STM_OK, v == CT_MARK);
    STM_ASSERT_EQ(ct_cold(fs), v == CT_MARK ? 2u : 1u);
    return v == CT_MARK;
}

static void ct_mark(stm_fs *fs, const ct_pool *u)
{
    uint64_t kid = 0;
    STM_ASSERT_OK(stm_fs_lookup_child_dataset(fs, 1, "kid", 3, &kid));
    STM_ASSERT_OK(stm_fs_set_dataset_property(
        fs, kid, STM_PROP_PROMOTE_DECAY_WINDOW, CT_MARK));
    STM_ASSERT_OK(stm_fs_hold_snapshot(fs, u->snap));
    STM_ASSERT_OK(stm_fs_reflink(fs, 1, CT_COLD, 1, CT_COLD + 1u));
}

/* Files on both sides of a snapshot, so that its dead list is not empty. */
static void ct_make(const char *tag, ct_pool *u)
{
    uint64_t kid = 0;
    memset(u, 0, sizeof *u);
    stm_fs *fs = reuse_fs(tag, &u->dir);
    for (uint32_t i = 0; i < CT_FILES + 4u; i++) ct_put(fs, u->dir, i);
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "kid", &kid));
    uint8_t cold[CT_BYTES];
    ct_bytes(CT_COLD, cold);
    STM_ASSERT_OK(stm_fs_write(fs, 1, CT_COLD, 0, cold, CT_COLD_BYTES));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, 1, CT_COLD));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &u->snap));
    for (uint32_t i = CT_FILES; i < CT_FILES + 4u; i++) {
        char name[16];
        const uint8_t len = ct_name(i, name);
        STM_ASSERT_OK(stm_fs_unlink(fs, 1, u->dir, (const uint8_t *)name, len));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
}

static stm_fs *ct_mount(const char *path)
{
    stm_fs_mount_opts mo = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(path, &mo, &fs));
    return fs;
}

/* ---- The cuts. ------------------------------------------------------------ */

typedef struct {
    uint32_t n;
} ct_cuts;

static void cut_path(uint32_t k, char out[300])
{
    snprintf(out, 300, "%s.cut%u", g_tmp_path, k);
}

static void cut_before_write(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)offset; (void)len;
    ct_cuts *c = ctx;
    if (!is_write) return;
    STM_ASSERT(c->n < CT_CUTS_MAX);
    char to[300];
    cut_path(c->n++, to);
    ct_copy(g_tmp_path, to);
}

STM_TEST(commit_cut_before_each_write) {
    ct_pool u;
    ct_cuts c = { 0 };
    ct_make("cuts", &u);
    stm_fs *fs = ct_mount(g_tmp_path);
    const stm_bdev_io_observer watch = { .fn = cut_before_write, .ctx = &c };
    stm_bdev_set_io_observer_for_test(stm_fs_bdev_for_test(fs), &watch);
    ct_put(fs, u.dir, 100);
    STM_ASSERT_OK(stm_fs_commit(fs));
    const uint32_t first = c.n;                 /* the second commit's follow */
    ct_put(fs, u.dir, 101);
    ct_mark(fs, &u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_bdev_set_io_observer_for_test(stm_fs_bdev_for_test(fs), NULL);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    STM_ASSERT(first > 8u && c.n > first);

    uint32_t with = 0;
    for (uint32_t k = 0; k < c.n; k++) {
        char at[300];
        cut_path(k, at);
        fs = ct_mount(at);
        ct_check(fs, &u);
        const bool one = ct_there(fs, u.dir, 100), two = ct_there(fs, u.dir, 101);
        STM_ASSERT_TRUE(k < first ? !two : one);
        STM_ASSERT_EQ(ct_marked(fs, &u), two);
        with += one;
        ct_put(fs, u.dir, 102);
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_unmount(fs));

        fs = ct_mount(at);
        ct_check(fs, &u);
        STM_ASSERT_EQ(ct_there(fs, u.dir, 100), one);
        STM_ASSERT_EQ(ct_there(fs, u.dir, 101), two);
        STM_ASSERT_EQ(ct_marked(fs, &u), two);
        STM_ASSERT_TRUE(ct_there(fs, u.dir, 102));
        STM_ASSERT_OK(stm_fs_unmount(fs));
        unlink(at);
    }
    fprintf(stderr, "cuts: %u, %u in the first commit; %u found that one landed\n",
            c.n, first, with);
    STM_ASSERT(with > 0u && with < c.n);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST_MAIN("commit_cuts")
