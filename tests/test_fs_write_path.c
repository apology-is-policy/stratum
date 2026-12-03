/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of the write path under failure and a full pool: a reclaim
 * commit that waits for the operation between its steps, an index change
 * that fails part way and commits nothing, cold migration of a file
 * written across commits, the buffered write's admission and the dirty
 * reservation that holds its blocks, the largest file size, and short and
 * sparse writes.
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

/* A writer's ENOSPC reclaim commit, started while a rename is between its
 * steps (dst freed, src not yet installed there), waits until the rename
 * is done. A crash right after that commit finds the rename whole: the
 * destination names the renamed file, never nothing. */
typedef struct {
    stm_fs          *fs;
    uint64_t         ino;
    pthread_mutex_t  mu;
    pthread_cond_t   cv;
    bool             armed, spawned, reclaiming, locked, finished;
    bool             committed_mid_rename, pressured;
    stm_status       rc;
    pthread_t        th;
} mid_rename_writer;

static void *mid_rename_writer_run(void *arg)
{
    mid_rename_writer *w = arg;
    uint8_t *buf = malloc(LATE_WRITE_BYTES);
    memset(buf, 0xD0, LATE_WRITE_BYTES);
    stm_status rc = stm_fs_write(w->fs, 1, w->ino, 0, buf, LATE_WRITE_BYTES);
    free(buf);
    pthread_mutex_lock(&w->mu);
    w->rc = rc;
    w->finished = true;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return NULL;
}

static void mid_rename_reclaim(bool locked, void *arg)
{
    mid_rename_writer *w = arg;
    pthread_mutex_lock(&w->mu);
    if (locked) w->locked = true;
    else w->reclaiming = true;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
}

/* A refused admission's commit takes the commit lock the same way. */
static void mid_rename_pressure(bool locked, void *arg)
{
    mid_rename_writer *w = arg;
    pthread_mutex_lock(&w->mu);
    w->pressured = true;
    pthread_mutex_unlock(&w->mu);
    mid_rename_reclaim(locked, arg);
}

/* Inside the rename, after dst's free: start the writer, wait for its
 * reclaim to ask for the commit lock, then give it 300 ms to get it. With
 * the rename holding it off the wait times out, whatever the timing; when
 * nothing holds it off, its commit runs here, and the rename waits for
 * the write to finish so the commit is the rename's torn state. */
static void mid_rename_start(uint64_t dataset_id, uint64_t ino, void *arg)
{
    (void)dataset_id; (void)ino;
    mid_rename_writer *w = arg;
    if (!w->armed) return;
    w->armed = false;
    w->spawned = true;
    STM_ASSERT_EQ(pthread_create(&w->th, NULL, mid_rename_writer_run, w), 0);
    pthread_mutex_lock(&w->mu);
    while (!w->reclaiming && !w->finished) pthread_cond_wait(&w->cv, &w->mu);
    if (w->reclaiming) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += 300L * 1000L * 1000L;
        if (until.tv_nsec >= 1000000000L) {
            until.tv_sec += 1;
            until.tv_nsec -= 1000000000L;
        }
        while (!w->locked &&
               pthread_cond_timedwait(&w->cv, &w->mu, &until) == 0) {
        }
        if (w->locked) {
            while (!w->finished) pthread_cond_wait(&w->cv, &w->mu);
            w->committed_mid_rename = true;
        }
    }
    pthread_mutex_unlock(&w->mu);
}

/* A directory inode straight from the index, as a parent for the test's
 * files, admitted first like any write. */
static stm_status raw_dir_alloc(stm_fs *fs, stm_inode_index *iidx,
                                uint64_t *out)
{
    stm_status s = stm_fs_claim_raw_for_test(fs, 1, 1u, 0u, NULL);
    return s != STM_OK ? s
                       : stm_inode_alloc(iidx, 1, (uint32_t)S_IFDIR | 0755u,
                                         0, 0, out);
}

STM_TEST(fs_a_reclaim_commit_waits_for_a_rename_between_its_steps) {
    make_tmp("mid_rename");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = (uint64_t)16u * 1024u * 1024u;
    fopts.bootstrap_size_bytes = (uint64_t)8u * 1024u * 1024u;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, a = 0, b = 0, c = 0, d = 0, f = 0, got = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                     &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"a", 1,
                                        0644u, 0, 0, &a));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"b", 1,
                                        0644u, 0, 0, &b));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1,
                                        0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"d", 1,
                                        0644u, 0, 0, &d));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                        0644u, 0, 0, &f));
    uint8_t *buf = malloc(LATE_WRITE_BYTES);
    memset(buf, 0xAB, LATE_WRITE_BYTES);
    STM_ASSERT_OK(stm_fs_write(fs, 1, a, 0, buf, LATE_WRITE_BYTES));
    STM_ASSERT_OK(stm_fs_write(fs, 1, b, 0, buf, LATE_WRITE_BYTES));
    STM_ASSERT_OK(stm_fs_write(fs, 1, d, 0, buf, LATE_WRITE_BYTES));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t off = 0;
    for (;;) {
        stm_status ws = stm_fs_write(fs, 1, f, off, buf, LATE_WRITE_BYTES);
        if (ws != STM_OK) { STM_ASSERT_ERR(ws, STM_ENOSPC); break; }
        off += LATE_WRITE_BYTES;
    }
    free(buf);
    STM_ASSERT_OK(stm_fs_commit(fs));
    /* d's blocks go PENDING: the writer's write fits only by reclaiming. */
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"d", 1));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.data_pending_blocks > 0u);

    mid_rename_writer w = { .fs = fs, .ino = c, .rc = STM_EINVAL,
                            .armed = true };
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    stm_fs_set_reclaim_hook_for_test(fs, mid_rename_reclaim, &w);
    stm_fs_set_pressure_hook_for_test(fs, mid_rename_pressure, &w);
    stm_fs_set_free_cleanup_hook_for_test(fs, mid_rename_start, &w);
    STM_ASSERT_OK(stm_fs_rename(fs, 1, dir, (const uint8_t *)"a", 1,
                                dir, (const uint8_t *)"b", 1, 0));
    STM_ASSERT_TRUE(w.spawned);
    if (w.spawned) pthread_join(w.th, NULL);
    stm_fs_set_free_cleanup_hook_for_test(fs, NULL, NULL);
    stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    fprintf(stderr, "  writer's commit: %s\n",
            w.pressured ? "admission pressure" : "data reclaim");
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);

    /* The premise: the writer asked for the commit lock mid-rename, and
     * its reclaim, run after the rename, made the room it needed. */
    STM_ASSERT_TRUE(w.reclaiming);
    STM_ASSERT_TRUE(w.locked);
    STM_ASSERT_TRUE(!w.committed_mid_rename);
    STM_ASSERT_OK(w.rc);

    /* A crash now: the wedged unmount commits nothing, so the image is
     * the reclaim's last commit. */
    stm_fs_mark_wedged(fs);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_lookup(fs, 1, dir, (const uint8_t *)"b", 1, &got));
    STM_ASSERT_EQ(got, a);
    STM_ASSERT_ERR(stm_fs_lookup(fs, 1, dir, (const uint8_t *)"a", 1, &got),
                   STM_ENOENT);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The same for the data ops whose extent change and inode update are two
 * steps: a writer's ENOSPC reclaim commit, started between them, waits
 * until the op is done, so a crash right after that commit finds the op
 * whole, and leaves no extent the inode does not know for a later grow to
 * read back. Each leg runs on a near-full pool: a spare is freed for the
 * op's own allocation, and the writer's 1 MiB fits only by reclaiming. */
typedef enum {
    MO_INSERT, MO_COLLAPSE, MO_ZERO_GROW, MO_SHRINK, MO_CUTOVER, MO_REFLINK,
    MO_TRANSITION, MO_DIRECT, MO_SPARSE
} mid_op_kind;

static const char *const mid_op_name[] = {
    "insert", "collapse", "zero_grow", "shrink", "cutover", "reflink",
    "transition", "direct", "sparse"
};

/* False on a failure, which a caller looping on the pool's state must
 * stop at: the harness's asserts do not end a test. */
static bool mid_op_put(stm_fs *fs, uint64_t ino, uint64_t off, uint64_t len,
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

static uint8_t mid_op_byte(stm_fs *fs, uint64_t ino, uint64_t off)
{
    uint8_t b[16] = {0};
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1, ino, off, b, sizeof b, &n));
    STM_ASSERT_TRUE(n > 0u);
    return b[0];
}

static uint64_t mid_op_size(stm_fs *fs, uint64_t ino)
{
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, ino, &v));
    return stm_load_le64(v.si_size);
}

/* Fill the pool through f until no block is free. */
static void mid_op_fill(stm_fs *fs, uint64_t f)
{
    uint8_t *buf = malloc(LATE_WRITE_BYTES);
    memset(buf, 0x77, LATE_WRITE_BYTES);
    uint64_t off = 0;
    for (size_t chunk = LATE_WRITE_BYTES; chunk >= 4096u; chunk /= 16u) {
        for (;;) {
            stm_status ws = stm_fs_write(fs, 1, f, off, buf, chunk);
            if (ws != STM_OK) { STM_ASSERT_ERR(ws, STM_ENOSPC); break; }
            off += chunk;
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    free(buf);
}

typedef struct {
    mid_rename_writer *w;
    uint64_t ino;           /* the op's; the writer's own write passes too */
} mid_op_ctx;

/* The premise below asks for the writer's reclaim; the op's own would
 * answer for it, so none may come first. */
static void mid_op_gap(uint64_t dataset_id, uint64_t ino, void *arg)
{
    mid_op_ctx *m = arg;
    if (ino != m->ino) return;
    pthread_mutex_lock(&m->w->mu);
    bool early = m->w->reclaiming;
    pthread_mutex_unlock(&m->w->mu);
    STM_ASSERT_TRUE(!early);
    mid_rename_start(dataset_id, ino, m->w);
}

static void mid_op_leg(mid_op_kind k)
{
    const uint64_t KIB = 1024u, MIB = 1024u * 1024u;
    make_tmp(mid_op_name[k]);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 32u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, x = 0, y = 0, c = 0, d = 0, f = 0, sp = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, &x));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"y", 1,
                                     0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1,
                                     0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"d", 1,
                                     0644u, 0, 0, &d));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1,
                                     0644u, 0, 0, &sp));
    switch (k) {
    case MO_INSERT:
        mid_op_put(fs, x, 0, MIB, 0xAB);
        break;
    case MO_COLLAPSE:              /* a 256 KiB hole before the data */
        mid_op_put(fs, x, 0, 256u * KIB, 0xAB);
        STM_ASSERT_OK(stm_fs_fallocate(fs, 1, x, 0, 256u * KIB,
                                       STM_FS_FALLOC_FL_INSERT_RANGE));
        STM_ASSERT_OK(stm_fs_commit(fs));
        break;
    case MO_ZERO_GROW:
    case MO_SHRINK:                /* two extents meeting at 512 KiB */
        mid_op_put(fs, x, 0, 512u * KIB, 0xAB);
        mid_op_put(fs, x, 512u * KIB, 512u * KIB, 0xAB);
        break;
    case MO_CUTOVER:               /* inline */
    case MO_SPARSE: {
        STM_ASSERT_OK(stm_fs_write(fs, 1, x, 0, "0123456789", 10));
        STM_ASSERT_OK(stm_fs_commit(fs));
        break;
    }
    case MO_REFLINK:               /* x empty; y the source */
        mid_op_put(fs, y, 0, MIB, 0xCD);
        break;
    case MO_TRANSITION:            /* x empty and inline */
        break;
    case MO_DIRECT:                /* one block of extent */
        mid_op_put(fs, x, 0, 4096u, 0xAB);
        break;
    }
    uint64_t spare = 64u * KIB;
    if (k == MO_TRANSITION || k == MO_DIRECT) spare += MIB;
    uint8_t *big = malloc(MIB);
    memset(big, 0xEE, MIB);
    mid_op_put(fs, d, 0, MIB, 0x5A);
    mid_op_put(fs, sp, 0, spare, 0x5A);
    mid_op_fill(fs, f);
    /* the spare is free for the op; d's blocks only for a reclaim */
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"d", 1));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.data_pending_blocks > 0u);

    mid_rename_writer w = { .fs = fs, .ino = c, .rc = STM_EINVAL,
                            .armed = true };
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    stm_fs_set_reclaim_hook_for_test(fs, mid_rename_reclaim, &w);
    stm_fs_set_pressure_hook_for_test(fs, mid_rename_pressure, &w);
    mid_op_ctx m = { .w = &w, .ino = x };
    stm_fs_set_step_gap_hook_for_test(fs, mid_op_gap, &m);
    unsigned violations = stm_fs_txn_order_violations_for_test();
    stm_status os = STM_EINVAL;
    switch (k) {
    case MO_INSERT:
        os = stm_fs_fallocate(fs, 1, x, 0, 4096u,
                              STM_FS_FALLOC_FL_INSERT_RANGE);
        break;
    case MO_COLLAPSE:
        os = stm_fs_fallocate(fs, 1, x, 0, 256u * KIB,
                              STM_FS_FALLOC_FL_COLLAPSE_RANGE);
        break;
    case MO_ZERO_GROW:
        os = stm_fs_fallocate(fs, 1, x, 512u * KIB, MIB,
                              STM_FS_FALLOC_FL_ZERO_RANGE);
        break;
    case MO_SHRINK:
        os = stm_fs_truncate(fs, 1, x, 512u * KIB);
        break;
    case MO_CUTOVER:
        os = stm_fs_truncate(fs, 1, x, MIB);
        break;
    case MO_REFLINK:
        os = stm_fs_reflink(fs, 1, y, 1, x);
        break;
    case MO_TRANSITION:
        os = stm_fs_write(fs, 1, x, 0, big, MIB);
        break;
    case MO_DIRECT:
        os = stm_fs_write(fs, 1, x, MIB, big, MIB);
        break;
    case MO_SPARSE:                /* the cutover, then a buffered byte */
        os = stm_fs_write(fs, 1, x, MIB, big, 1);
        break;
    }
    free(big);
    STM_ASSERT_OK(os);
    if (w.spawned) pthread_join(w.th, NULL);
    stm_fs_set_step_gap_hook_for_test(fs, NULL, NULL);
    stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    fprintf(stderr, "  writer's commit: %s\n",
            w.pressured ? "admission pressure" : "data reclaim");
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);

    /* The premise: the writer asked for the commit lock mid-op, and its
     * reclaim, run after the op, made the room it needed. */
    STM_ASSERT_TRUE(w.spawned);
    STM_ASSERT_TRUE(w.reclaiming);
    STM_ASSERT_TRUE(w.locked);
    STM_ASSERT_TRUE(!w.committed_mid_rename);
    STM_ASSERT_OK(w.rc);
    STM_ASSERT_EQ(stm_fs_txn_order_violations_for_test(), violations);

    /* A crash now: the image is the reclaim's commit, after the op. */
    stm_fs_mark_wedged(fs);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    switch (k) {
    case MO_INSERT:
        STM_ASSERT_EQ(mid_op_size(fs, x), MIB + 4096u);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0x00);
        STM_ASSERT_EQ(mid_op_byte(fs, x, MIB), 0xAB);
        break;
    case MO_COLLAPSE:
        STM_ASSERT_EQ(mid_op_size(fs, x), 256u * KIB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 256u * KIB - 16u), 0xAB);
        break;
    case MO_ZERO_GROW:
        STM_ASSERT_EQ(mid_op_size(fs, x), 512u * KIB + MIB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 512u * KIB), 0x00);
        break;
    case MO_SHRINK:
        STM_ASSERT_EQ(mid_op_size(fs, x), 512u * KIB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
        break;
    case MO_CUTOVER:
    case MO_REFLINK:
        STM_ASSERT_EQ(mid_op_size(fs, x), MIB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), k == MO_CUTOVER ? '0' : 0xCD);
        break;
    case MO_TRANSITION:
        STM_ASSERT_EQ(mid_op_size(fs, x), MIB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, MIB - 16u), 0xEE);
        break;
    case MO_DIRECT:
        STM_ASSERT_EQ(mid_op_size(fs, x), 2u * MIB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, MIB), 0xEE);
        break;
    case MO_SPARSE:                /* the commit came between the two spans */
        STM_ASSERT_EQ(mid_op_size(fs, x), 10u);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), '0');
        break;
    }
    /* What a cut and a grow expose must be zeros, not an extent the
     * crash left behind the inode's back. */
    if (k == MO_CUTOVER || k == MO_TRANSITION || k == MO_DIRECT ||
        k == MO_SPARSE) {
        uint64_t keep = k == MO_DIRECT ? 4096u : 0u;
        uint64_t at = k == MO_DIRECT ? MIB : 0u;
        STM_ASSERT_OK(stm_fs_truncate(fs, 1, x, keep));
        STM_ASSERT_OK(stm_fs_truncate(fs, 1, x, 2u * MIB));
        STM_ASSERT_EQ(mid_op_byte(fs, x, at), 0x00);
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_reclaim_commit_waits_for_a_data_op_between_its_steps) {
    mid_op_leg(MO_INSERT);
    mid_op_leg(MO_COLLAPSE);
    mid_op_leg(MO_ZERO_GROW);
    mid_op_leg(MO_SHRINK);
    mid_op_leg(MO_CUTOVER);
    mid_op_leg(MO_REFLINK);
    mid_op_leg(MO_TRANSITION);
    mid_op_leg(MO_DIRECT);
    mid_op_leg(MO_SPARSE);
}

static void mid_op_count_reclaim(bool locked, void *arg)
{
    if (locked) ++*(unsigned *)arg;
}

/* A truncate that must reclaim before it can move an inline file to
 * extents leaves its span for the reclaim, whose commit waits for every
 * span, its own included. */
STM_TEST(fs_a_truncate_that_reclaims_moves_an_inline_file_whole) {
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("trunc_reclaim");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 32u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, x = 0, d = 0, f = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, &x));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"d", 1,
                                     0644u, 0, 0, &d));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 0, "0123456789", 10));
    STM_ASSERT_OK(stm_fs_commit(fs));
    mid_op_put(fs, d, 0, MIB, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"d", 1));

    unsigned reclaims = 0;
    unsigned violations = stm_fs_txn_order_violations_for_test();
    stm_fs_set_reclaim_hook_for_test(fs, mid_op_count_reclaim, &reclaims);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, x, MIB));
    stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_TRUE(reclaims > 0u);
    STM_ASSERT_EQ(stm_fs_txn_order_violations_for_test(), violations);
    STM_ASSERT_EQ(mid_op_size(fs, x), MIB);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 0), '0');

    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_EQ(mid_op_size(fs, x), MIB);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 0), '0');
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A pool whose file x holds n 1 MiB extents, the k-th of byte 0x10 + k,
 * committed. */
static stm_fs *partial_index_pool(const char *name, unsigned n,
                                  uint64_t *out_x)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return NULL;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, out_x));
    for (unsigned k = 0; k < n; k++)
        mid_op_put(fs, *out_x, k * MIB, MIB, (uint8_t)(0x10u + k));
    return fs;
}

/* The op answered STM_EWEDGED and none of it commits: the fs is wedged,
 * its commit refused, and after a remount x is what it was. */
static void partial_index_check(stm_fs *fs, stm_status op, uint64_t x,
                                unsigned n)
{
    const uint64_t MIB = 1024u * 1024u;
    STM_ASSERT_ERR(op, STM_EWEDGED);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.wedged);
    STM_ASSERT_ERR(stm_fs_commit(fs), STM_EWEDGED);
    (void)stm_fs_unmount(fs);
    stm_fs_mount_opts mopts = rw_mount_opts();
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_EQ(mid_op_size(fs, x), (uint64_t)n * MIB);
    for (unsigned k = 0; k < n; k++) {
        STM_ASSERT_EQ(mid_op_byte(fs, x, k * MIB), (uint8_t)(0x10u + k));
        STM_ASSERT_EQ(mid_op_byte(fs, x, (k + 1u) * MIB - 16u),
                      (uint8_t)(0x10u + k));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A write whose index update fails part way -- a record it overlaps left
 * in, or a block it replaced failing its drop -- commits nothing, and the
 * blocks the index names stay allocated. */
STM_TEST(fs_a_write_whose_index_update_fails_part_way_commits_nothing) {
    const uint64_t MIB = 1024u * 1024u;
    uint8_t *big = malloc((size_t)(2u * MIB));
    memset(big, 0x99, (size_t)(2u * MIB));
    for (int leg = 0; leg < 2; leg++) {
        uint64_t x = 0;
        stm_fs *fs = partial_index_pool(leg ? "pi_write_drop" : "pi_write_del",
                                        2u, &x);
        if (!fs) break;
        stm_sync *s = stm_fs_sync(fs);
        stm_extent_index *eidx = stm_sync_extent_index(s);
        /* [0, 2 MiB) replaces the record at 0 and deletes the one at 1 MiB */
        if (leg == 0) stm_extent_fail_next_delete_for_test(eidx, 1u, STM_ENOMEM);
        else          stm_sync_fail_next_drop_for_test(s, 1u, STM_ENOMEM);
        stm_status ws = stm_fs_write(fs, 1, x, 0, big, (size_t)(2u * MIB));
        stm_extent_record e;
        STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, 0, &e));
        uint64_t length = 0;
        uint32_t refs = 0;
        STM_ASSERT_OK(stm_alloc_lookup(stm_sync_alloc(s, stm_paddr_device(e.paddrs[0])),
                                       e.paddrs[0], &length, &refs));
        STM_ASSERT_TRUE(refs > 0u);
        partial_index_check(fs, ws, x, 2u);
    }
    free(big);
}

/* A truncate whose drop fails part way -- the second record's delete, the
 * first block's drop, or the first delete after the cut extent's prefix was
 * written -- commits nothing. */
STM_TEST(fs_a_truncate_whose_drop_fails_part_way_commits_nothing) {
    const uint64_t MIB = 1024u * 1024u;
    static const char *const names[3] = {
        "pi_trunc_del", "pi_trunc_drop", "pi_trunc_cut"
    };
    for (int leg = 0; leg < 3; leg++) {
        uint64_t x = 0;
        stm_fs *fs = partial_index_pool(names[leg], 3u, &x);
        if (!fs) break;
        stm_sync *s = stm_fs_sync(fs);
        stm_extent_index *eidx = stm_sync_extent_index(s);
        /* to 1 MiB the records at 1 and 2 MiB go; to 1.5 MiB the one at
         * 1 MiB is cut to its prefix, a put with no delete, first */
        if (leg == 0)      stm_extent_fail_next_delete_for_test(eidx, 2u, STM_ENOMEM);
        else if (leg == 1) stm_sync_fail_next_drop_for_test(s, 1u, STM_ENOMEM);
        else               stm_extent_fail_next_delete_for_test(eidx, 1u, STM_ENOMEM);
        uint64_t to = leg == 2 ? 3u * MIB / 2u : MIB;
        partial_index_check(fs, stm_fs_truncate(fs, 1, x, to), x, 3u);
    }
}

/* A hole punched over whole extents whose drop fails part way commits
 * nothing. */
STM_TEST(fs_a_punch_whose_drop_fails_part_way_commits_nothing) {
    const uint64_t MIB = 1024u * 1024u;
    for (int leg = 0; leg < 2; leg++) {
        uint64_t x = 0;
        stm_fs *fs = partial_index_pool(leg ? "pi_punch_drop" : "pi_punch_del",
                                        3u, &x);
        if (!fs) break;
        stm_sync *s = stm_fs_sync(fs);
        if (leg == 0)
            stm_extent_fail_next_delete_for_test(stm_sync_extent_index(s), 2u,
                                                 STM_ENOMEM);
        else
            stm_sync_fail_next_drop_for_test(s, 1u, STM_ENOMEM);
        stm_status ps = stm_fs_fallocate(fs, 1, x, MIB, 2u * MIB,
                                         STM_FS_FALLOC_FL_PUNCH_HOLE |
                                         STM_FS_FALLOC_FL_KEEP_SIZE);
        partial_index_check(fs, ps, x, 3u);
    }
}

/* A reflink whose second record fails to go in, and whose rollback then
 * cannot take the first back out, answers the wedge: the fs is wedged, its
 * commit refused, and after a remount the source is what it was. */
STM_TEST(fs_a_reflink_whose_rollback_fails_answers_the_wedge) {
    uint64_t x = 0, y = 0, dir = 0;
    stm_fs *fs = partial_index_pool("pi_reflink_back", 3u, &x);
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"y", 1,
                                     0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    stm_extent_fail_next_put_for_test(eidx, 2u, STM_ENOMEM);
    stm_extent_fail_next_delete_for_test(eidx, 1u, STM_ENOMEM);
    stm_status rs = stm_fs_reflink(fs, 1, x, 1, y);
    stm_extent_fail_next_put_for_test(eidx, 0u, STM_OK);
    stm_extent_fail_next_delete_for_test(eidx, 0u, STM_OK);
    /* premise: the first record went in and stayed */
    size_t recs = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(eidx, 1, y, &recs));
    STM_ASSERT_EQ(recs, (size_t)1);
    partial_index_check(fs, rs, x, 3u);
}

/* The references on the block under x's record at off. */
static uint32_t pi_refcount(stm_fs *fs, uint64_t x, uint64_t off)
{
    stm_sync *sy = stm_fs_sync(fs);
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(sy), 1, x, off,
                                       &r));
    uint32_t rc = 0;
    STM_ASSERT_OK(stm_alloc_lookup(stm_sync_alloc(sy, 0), r.paddrs[0], NULL,
                                   &rc));
    return rc;
}

/* A reflink whose second record fails to go in, and whose rollback works,
 * answers the failure and leaves the fs healthy: y holds no record, x's
 * blocks are back at one reference, and a reflink after it shares them. */
STM_TEST(fs_a_reflink_whose_rollback_works_answers_its_cause) {
    const uint64_t MIB = 1024u * 1024u;
    uint64_t x = 0, y = 0, dir = 0;
    stm_fs *fs = partial_index_pool("pi_reflink_undone", 3u, &x);
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"y", 1,
                                     0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    stm_extent_fail_next_put_for_test(eidx, 2u, STM_ENOMEM);
    STM_ASSERT_ERR(stm_fs_reflink(fs, 1, x, 1, y), STM_ENOMEM);
    stm_extent_fail_next_put_for_test(eidx, 0u, STM_OK);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(!st.wedged);
    size_t recs = 1;
    STM_ASSERT_OK(stm_extent_count_for_ino(eidx, 1, y, &recs));
    STM_ASSERT_EQ(recs, (size_t)0);
    for (unsigned k = 0; k < 3u; k++)
        STM_ASSERT_EQ(pi_refcount(fs, x, k * MIB), 1u);
    STM_ASSERT_OK(stm_fs_reflink(fs, 1, x, 1, y));
    for (unsigned k = 0; k < 3u; k++)
        STM_ASSERT_EQ(pi_refcount(fs, x, k * MIB), 2u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A reflink whose rollback cannot take back a reference it added -- after
 * a record that failed to go in, or after a reference that failed to be
 * added -- wedges the fs and answers the wedge: the extra reference would
 * persist, a leak once x goes. After a remount x is as it was. */
static void reflink_undo_leg(const char *name, bool at_insert)
{
    uint64_t x = 0, y = 0, dir = 0;
    stm_fs *fs = partial_index_pool(name, 3u, &x);
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"y", 1,
                                     0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    stm_alloc *a = stm_sync_alloc(stm_fs_sync(fs), 0);
    if (at_insert)
        stm_extent_fail_next_put_for_test(eidx, 2u, STM_ENOMEM);
    else
        stm_alloc_fail_next_ref_for_test(a, 2u, STM_ENOMEM);
    stm_alloc_fail_next_free_for_test(a, 1u, STM_ENOMEM);
    stm_status rs = stm_fs_reflink(fs, 1, x, 1, y);
    stm_extent_fail_next_put_for_test(eidx, 0u, STM_OK);
    stm_alloc_fail_next_ref_for_test(a, 0u, STM_OK);
    stm_alloc_fail_next_free_for_test(a, 0u, STM_OK);
    /* premise: it was the undo's free that failed, leaving x's first block
     * with the extra reference and the next back at one */
    STM_ASSERT_EQ(pi_refcount(fs, x, 0), 2u);
    STM_ASSERT_EQ(pi_refcount(fs, x, 1024u * 1024u), 1u);
    partial_index_check(fs, rs, x, 3u);
}

STM_TEST(fs_a_reflink_whose_reference_undo_fails_answers_the_wedge) {
    reflink_undo_leg("pi_reflink_undo_put", true);
    reflink_undo_leg("pi_reflink_undo_ref", false);
}

/* Byte i of a cold-migration pool's file: varied, so the chunker cuts. */
static uint8_t cold_pat(uint64_t i)
{
    uint32_t v = (uint32_t)i * 2654435761u + 0x9e3779b9u;
    v ^= v >> 15;
    v *= 2246822519u;
    v ^= v >> 13;
    return (uint8_t)(v >> 24);
}

/* A pool whose file x holds two 1 MiB extents of cold_pat bytes, at 0 and
 * at `second`, written in one transaction, migrating in 8 KiB chunks. */
static stm_fs *cold_pool(const char *name, uint64_t second, uint64_t *out_x)
{
    const uint64_t MIB = 1024u * 1024u;
    stm_fs *fs = partial_index_pool(name, 0u, out_x);
    if (!fs) return NULL;
    STM_ASSERT_OK(mtc4b_install_test_params(fs));
    uint8_t *b = malloc((size_t)MIB);
    for (int k = 0; k < 2; k++) {
        uint64_t base = k ? second : 0u;
        for (uint64_t i = 0; i < MIB; i++) b[i] = cold_pat(base + i);
        STM_ASSERT_OK(stm_fs_write(fs, 1, *out_x, base, b, (size_t)MIB));
    }
    free(b);
    STM_ASSERT_OK(stm_fs_commit(fs));
    return fs;
}

/* Every byte cold_pool wrote reads back (a read may stop at a chunk). */
static void cold_check_bytes(stm_fs *fs, uint64_t x, uint64_t second)
{
    const uint64_t MIB = 1024u * 1024u;
    STM_ASSERT_EQ(mid_op_size(fs, x), second + MIB);
    uint8_t *b = malloc((size_t)MIB);
    for (int k = 0; k < 2; k++) {
        uint64_t base = k ? second : 0u;
        size_t got = 0, bad = 0;
        while (got < MIB) {
            size_t n = 0;
            STM_ASSERT_OK(stm_fs_read(fs, 1, x, base + got, b + got,
                                      (size_t)MIB - got, &n));
            if (n == 0) break;
            got += n;
        }
        STM_ASSERT_EQ(got, (size_t)MIB);
        for (size_t i = 0; i < got; i++) bad += b[i] != cold_pat(base + i);
        STM_ASSERT_EQ(bad, (size_t)0);
    }
    free(b);
}

/* A cold migration whose index change fails part way commits nothing: the
 * whole-file path's second delete, first or tenth chunk put, or first
 * block drop; the per-extent path's second chunk put or first block drop.
 * Two controls migrate the same files with no fault, in chunks. */
STM_TEST(fs_a_cold_migration_whose_index_change_fails_part_way_commits_nothing) {
    const uint64_t MIB = 1024u * 1024u;
    static const char *const names[8] = {
        "pi_cold_ok", "pi_cold_del", "pi_cold_put", "pi_cold_put10",
        "pi_cold_drop", "pi_cold_x_ok", "pi_cold_x_put", "pi_cold_x_drop"
    };
    for (int leg = 0; leg < 8; leg++) {
        /* contiguous extents take the whole-file path; with a hole between
         * them each extent goes its own way */
        uint64_t second = leg >= 5 ? 2u * MIB : MIB;
        uint64_t x = 0;
        stm_fs *fs = cold_pool(names[leg], second, &x);
        if (!fs) break;
        stm_sync *s = stm_fs_sync(fs);
        stm_extent_index *eidx = stm_sync_extent_index(s);
        switch (leg) {
        case 1: stm_extent_fail_next_delete_for_test(eidx, 2u, STM_ENOMEM); break;
        case 2: stm_extent_fail_next_put_for_test(eidx, 1u, STM_ENOMEM); break;
        case 3: stm_extent_fail_next_put_for_test(eidx, 10u, STM_ENOMEM); break;
        case 6: stm_extent_fail_next_put_for_test(eidx, 2u, STM_ENOMEM); break;
        case 4: case 7: stm_sync_fail_next_drop_for_test(s, 1u, STM_ENOMEM); break;
        default: break;
        }
        stm_status ms = stm_fs_migrate_to_cold(fs, 1, x);
        stm_fs_mount_opts mopts = rw_mount_opts();
        if (leg != 0 && leg != 5) {
            STM_ASSERT_ERR(ms, STM_EWEDGED);
            stm_fs_stats st = {0};
            STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
            STM_ASSERT_TRUE(st.wedged);
            STM_ASSERT_ERR(stm_fs_commit(fs), STM_EWEDGED);
            (void)stm_fs_unmount(fs);
        } else {
            STM_ASSERT_OK(ms);
            stm_extent_record e;
            STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, 0, &e));
            STM_ASSERT_EQ((unsigned)e.kind, (unsigned)STM_EXTENT_KIND_COLD);
            STM_ASSERT_TRUE(e.len < MIB);
            STM_ASSERT_OK(stm_fs_commit(fs));
            STM_ASSERT_OK(stm_fs_unmount(fs));
        }
        fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        if (fs) {
            cold_check_bytes(fs, x, second);
            STM_ASSERT_OK(stm_fs_unmount(fs));
        }
        unlink(g_tmp_path);
        unlink(g_key_path);
    }
}

/* A truncate that cuts a cold chunk, with cold chunks past the cut, and
 * whose kept prefix fails to go in answers the error and changes nothing:
 * the fs is not wedged, and after a remount the file reads back whole. */
STM_TEST(fs_a_truncate_whose_cut_prefix_fails_keeps_the_file) {
    const uint64_t MIB = 1024u * 1024u;
    uint64_t x = 0;
    stm_fs *fs = cold_pool("cold_cut_fail", MIB, &x);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, 1, x));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    const uint64_t cut = MIB / 2u + 4096u;
    stm_extent_record e;
    /* premise: the cut lands inside a cold chunk, with cold chunks past it */
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, cut, &e));
    STM_ASSERT_EQ((unsigned)e.kind, (unsigned)STM_EXTENT_KIND_COLD);
    STM_ASSERT_TRUE(e.off < cut && cut < e.off + e.len);
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, 2u * MIB - 4096u, &e));
    STM_ASSERT_EQ((unsigned)e.kind, (unsigned)STM_EXTENT_KIND_COLD);
    stm_extent_fail_next_put_for_test(eidx, 1u, STM_ENOMEM);
    STM_ASSERT_ERR(stm_fs_truncate(fs, 1, x, cut), STM_ENOMEM);
    stm_extent_fail_next_put_for_test(eidx, 0u, STM_OK);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(!st.wedged);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_fs_mount_opts mopts = rw_mount_opts();
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (fs) {
        cold_check_bytes(fs, x, MIB);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A file whose two contiguous extents were committed in different
 * transactions (so their gens differ) migrates to cold, each extent in
 * chunks, and reads back after a remount. */
STM_TEST(fs_a_file_written_across_commits_migrates_to_cold) {
    const uint64_t MIB = 1024u * 1024u;
    uint64_t x = 0;
    stm_fs *fs = partial_index_pool("cold_two_txgs", 0u, &x);
    if (!fs) return;
    STM_ASSERT_OK(mtc4b_install_test_params(fs));
    uint8_t *b = malloc((size_t)MIB);
    for (int k = 0; k < 2; k++) {
        uint64_t base = k ? MIB : 0u;
        for (uint64_t i = 0; i < MIB; i++) b[i] = cold_pat(base + i);
        STM_ASSERT_OK(stm_fs_write(fs, 1, x, base, b, (size_t)MIB));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    free(b);
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    stm_extent_record e0, e1;
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, 0, &e0));
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, MIB, &e1));
    STM_ASSERT_TRUE(e0.gen != e1.gen);
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, 1, x));
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, 0, &e0));
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, 1, x, MIB, &e1));
    STM_ASSERT_EQ((unsigned)e0.kind, (unsigned)STM_EXTENT_KIND_COLD);
    STM_ASSERT_EQ((unsigned)e1.kind, (unsigned)STM_EXTENT_KIND_COLD);
    STM_ASSERT_TRUE(e0.len < MIB);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_fs_mount_opts mopts = rw_mount_opts();
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (fs) {
        cold_check_bytes(fs, x, MIB);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

typedef struct {
    uint64_t rec;       /* the hot records' length */
    unsigned cold, inside;
} whole_cold_census;

static bool whole_cold_cb(const stm_extent_record *e, void *ctx)
{
    whole_cold_census *c = ctx;
    if (e->kind != STM_EXTENT_KIND_COLD) return true;
    c->cold++;
    uint64_t next = (e->off / c->rec + 1u) * c->rec;
    if (next < e->off + e->len) c->inside++;
    return true;
}

static unsigned whole_cold_commits;

static void whole_cold_count_commit(bool locked, void *arg)
{
    (void)arg;
    if (locked) whole_cold_commits++;
}

/* A 40 MiB file written in one commit, ten hot records of 4 MiB, at the
 * 8 MiB test bootstrap, migrated to cold with `refuse` of the migrate's
 * admission asks refused first. The whole file cut as one run puts cold
 * records across its hot records' ends; the per-extent path cuts each
 * hot record alone. */
static void whole_cold_case(const char *name, uint32_t refuse,
                            unsigned want_commits)
{
    const uint64_t MIB = 1024u * 1024u, REC = 4u * MIB, LEN = 40u * MIB;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 160u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, x = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, &x));
    uint8_t *b = malloc((size_t)LEN);
    STM_ASSERT(b != NULL);
    if (!b) { (void)stm_fs_unmount(fs); return; }
    uint64_t seed = 0x51d3c0ffee5eedull;
    for (uint64_t i = 0; i < LEN; i++) {
        seed = seed * 6364136223846793005ull + 1442695040888963407ull;
        b[i] = (uint8_t)(seed >> 56);
    }
    for (uint64_t k = 0; k < LEN; k += REC)
        STM_ASSERT_OK(stm_fs_write(fs, 1, x, k, b + k, (size_t)REC));
    STM_ASSERT_OK(stm_fs_commit(fs));
    whole_cold_census c = { .rec = REC };
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    whole_cold_commits = 0;
    stm_fs_set_pressure_hook_for_test(fs, whole_cold_count_commit, NULL);
    stm_fs_refuse_migrate_asks_for_test(fs, refuse);
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, 1, x));
    stm_fs_refuse_migrate_asks_for_test(fs, 0);
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_OK(stm_extent_iter(eidx, 1, x, whole_cold_cb, &c));
    stm_test_info("%s: %u cold records, %u across a hot record's end, "
                  "%u commits", name, c.cold, c.inside, whole_cold_commits);
    STM_ASSERT_EQ(whole_cold_commits, want_commits);
    STM_ASSERT(c.cold > 0u);
    STM_ASSERT(c.inside > 0u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint8_t *got = malloc((size_t)REC);
    STM_ASSERT(got != NULL);
    for (uint64_t k = 0; got && k < LEN; k += REC) {
        size_t n = 0;
        STM_ASSERT_OK(stm_fs_read(fs, 1, x, k, got, (size_t)REC, &n));
        STM_ASSERT_EQ((uint64_t)n, REC);
        STM_ASSERT(memcmp(got, b + k, (size_t)REC) == 0);
    }
    free(got);
    free(b);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The whole file's admission counts its chunks, not its blocks, so a
 * file far larger than the bootstrap's share for a block each still
 * migrates as one run, with no commit. */
STM_TEST(fs_a_big_file_migrates_to_cold_as_one_run_at_a_small_bootstrap) {
    whole_cold_case("cold_whole_fits", 0u, 0u);
}

/* Refused before any commit made room, the whole file's migrate commits
 * and asks again rather than cut each hot record alone. */
STM_TEST(fs_a_whole_file_migrate_refused_in_a_full_epoch_commits_and_goes_whole) {
    whole_cold_case("cold_whole_refused", 1u, 1u);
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
static unsigned creates_to_the_wall_beside(unsigned k)
{
    char tag[32];
    snprintf(tag, sizeof tag, "empty_beside_%u", k);
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return 0;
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
    unsigned n = 0;
    stm_status cs = STM_OK;
    while (n < 100000u) {
        int nl = snprintf(nm, sizeof nm, "f%u", n);
        uint64_t ino = 0;
        cs = stm_fs_create_file(fs, ds, root, (const uint8_t *)nm,
                                (uint8_t)nl, 0644u, 0, 0, &ino);
        if (cs != STM_OK) break;
        n++;
    }
    STM_ASSERT_ERR(cs, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
    return n;
}

STM_TEST(fs_datasets_nothing_writes_cost_admission_no_node) {
    unsigned a = creates_to_the_wall_beside(0);
    unsigned b = creates_to_the_wall_beside(40);
    fprintf(stderr, "    creates to the wall beside 0 empty datasets %u, "
            "beside 40 %u\n", a, b);
    STM_ASSERT_EQ(b, a);
}

/* Two datasets of one shape whose trees hold messages an older pool left
 * at rest. With `drain_one`, one of them is then written once (its
 * messages drained); otherwise a file of w is written instead. Neither is
 * written while w fills, so each commits idle in every epoch. Returns the
 * creates in w to the wall. */
static unsigned creates_beside_trees_at_rest(bool drain_one)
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
    if (!fs) return 0;
    uint64_t w = 0, wroot = 0, d[2] = { 0, 0 }, droot[2] = { 0, 0 };
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "w", &w));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, w, 0755u, 0, 0, &wroot));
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
        STM_ASSERT_OK(stm_fs_create_file(fs, w, wroot, (const uint8_t *)"h",
                                         1, 0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d[1]) == 0u, drain_one);
    STM_ASSERT(ds_msgs_at_rest(fs, d[0]) > 0u);
    unsigned n = 0;
    stm_status cs = STM_OK;
    while (n < 100000u) {
        int nl = snprintf(nm, sizeof nm, "c%u", n);
        cs = stm_fs_create_file(fs, w, wroot, (const uint8_t *)nm,
                                (uint8_t)nl, 0644u, 0, 0, &ino);
        if (cs != STM_OK) break;
        n++;
    }
    STM_ASSERT_ERR(cs, STM_ENOSPC);
    /* Neither tree was written while w filled. */
    STM_ASSERT(ds_msgs_at_rest(fs, d[0]) > 0u);
    STM_ASSERT_EQ(ds_msgs_at_rest(fs, d[1]) == 0u, drain_one);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
    return n;
}

/* A tree no op writes commits idle, so its messages at rest cost the
 * epoch's bound nothing: the second tree at rest takes no room from w
 * (the deletes' reserve is the same in both, the other tree's kept
 * drain). The arm that drains one wrote "h" into d1 rather than w, so w
 * may hold one file fewer there. */
STM_TEST(fs_a_tree_nobody_writes_costs_admission_no_drain) {
    unsigned a = creates_beside_trees_at_rest(true);
    unsigned b = creates_beside_trees_at_rest(false);
    fprintf(stderr, "    creates to the wall: one tree at rest %u, two at "
            "rest %u\n", a, b);
    STM_ASSERT_TRUE(b + 1u >= a);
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
    uint64_t rn = 0, rg = 0, an = 0, ag = 0;
    stm_fs_deletes_reserve_for_test(fs, &rn, &rg, &an, &ag);
    fprintf(stderr, "    %s: reserve %llu nodes / %llu groups, available "
            "%llu / %llu\n", when, (unsigned long long)rn,
            (unsigned long long)rg, (unsigned long long)an,
            (unsigned long long)ag);
    return rn <= an && rg <= ag;
}

/* Fill dataset w to the wall: 64 KiB xattrs of a file named `prefix`
 * (each spills into bootstrap nodes) until admission refuses one, then
 * creates until it refuses one of those. */
static void fill_to_the_wall(stm_fs *fs, uint64_t w, uint64_t wroot,
                                 char prefix)
{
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
    }
    STM_ASSERT_ERR(cs, STM_ENOSPC);
    STM_ASSERT(k > 1u);
    for (unsigned n = 0; n < 100000u; n++) {
        int nl = snprintf(nm, sizeof nm, "%c%u", prefix, n);
        uint64_t ino = 0;
        cs = stm_fs_create_file(fs, w, wroot, (const uint8_t *)nm,
                                (uint8_t)nl, 0644u, 0, 0, &ino);
        if (cs != STM_OK) break;
    }
    STM_ASSERT_ERR(cs, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(fs));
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

/* A pool whose only free room is a spare, freed. Layout 0: x is one 0xAB
 * block and the spare 9 MiB, so a write's first 8 MiB piece fits and its
 * next does not. Layout 1: x is 4 MiB of 0xAB then 8 MiB of 0xCD, two
 * extents, and the spare 4.5 MiB, so a cover's 4 MiB piece fits and its
 * 8 MiB piece does not, even once a reclaim frees what the first replaced.
 * Layout 2: x is one 8 MiB extent of 0xAB and the spare 9 MiB. */
static stm_fs *short_write_pool(const char *name, int layout,
                                uint64_t *out_x)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return NULL;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, sp = 0, f = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, out_x));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1,
                                     0644u, 0, 0, &sp));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    if (layout == 1) {
        mid_op_put(fs, *out_x, 0, 4u * MIB, 0xAB);
        mid_op_put(fs, *out_x, 4u * MIB, 8u * MIB, 0xCD);
        mid_op_put(fs, sp, 0, 9u * MIB / 2u, 0x5A);
    } else {
        mid_op_put(fs, *out_x, 0, layout == 2 ? 8u * MIB : 4096u, 0xAB);
        mid_op_put(fs, sp, 0, 9u * MIB / 2u, 0x5A);
        mid_op_put(fs, sp, 9u * MIB / 2u, 9u * MIB / 2u, 0x5A);
    }
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    return fs;
}

/* A buffered write into a large extent is admitted on the whole extent
 * its drain rewrites, not on its own blocks: with room for less, it
 * answers ENOSPC and the fs still commits; with room, it lands. */
static void cover_admission_leg(const char *name, uint64_t spare, bool fits)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, x = 0, sp = 0, f = 0, g = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, &x));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1,
                                     0644u, 0, 0, &sp));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    mid_op_put(fs, x, 0, 8u * MIB, 0xAB);
    mid_op_put(fs, sp, 0, spare, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));

    uint8_t b[4096];
    memset(b, 0xEE, sizeof b);
    stm_status ws = stm_fs_write(fs, 1, x, 4u * MIB, b, sizeof b);
    if (fits) STM_ASSERT_OK(ws);
    else      STM_ASSERT_ERR(ws, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"g", 1,
                                     0644u, 0, 0, &g));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_EQ(mid_op_byte(fs, x, 4u * MIB), fits ? 0xEE : 0xAB);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, g, &v));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_buffered_write_is_admitted_on_the_extent_its_drain_rewrites) {
    const uint64_t MIB = 1024u * 1024u;
    cover_admission_leg("cover_full", 4u * MIB, false);
    cover_admission_leg("cover_room", 9u * MIB, true);
}

/* A file ends at or below STM_FS_FILE_MAX. A write, truncate or fallocate
 * whose end passes it answers EOVERFLOW and changes nothing; pwrite writes
 * the part below it; a write that ends at it lands and survives a
 * remount. */
STM_TEST(fs_a_file_ends_at_the_largest_file_size) {
    const uint64_t MAX = STM_FS_FILE_MAX;
    uint64_t dir = 0, f = 0, g = 0;
    stm_fs *fs = reuse_fs("file_max", &dir);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"g", 1,
                                     0644u, 0, 0, &g));
    uint8_t a[4096], b[4096];
    memset(a, 0xC3, sizeof a);
    memset(b, 0x3C, sizeof b);
    size_t n = 0;

    /* The end's block round-up would wrap past 2^64. */
    STM_ASSERT_ERR(stm_fs_write(fs, 1, f, UINT64_MAX - 4096u, a, 4096u),
                   STM_EOVERFLOW);
    STM_ASSERT_ERR(stm_fs_pwrite(fs, 1, f, MAX, a, 1u, &n), STM_EOVERFLOW);
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_EQ(mid_op_size(fs, f), (uint64_t)0);

    STM_ASSERT_OK(stm_fs_write(fs, 1, f, MAX - 4096u, a, 4096u));
    STM_ASSERT_EQ(mid_op_size(fs, f), MAX);
    STM_ASSERT_ERR(stm_fs_write(fs, 1, f, MAX - 100u, b, 4096u),
                   STM_EOVERFLOW);
    STM_ASSERT_EQ(mid_op_byte(fs, f, MAX - 100u), 0xC3);
    STM_ASSERT_OK(stm_fs_pwrite(fs, 1, f, MAX - 100u, b, 4096u, &n));
    STM_ASSERT_EQ(n, (size_t)100);
    STM_ASSERT_EQ(mid_op_byte(fs, f, MAX - 100u), 0x3C);
    STM_ASSERT_EQ(mid_op_byte(fs, f, MAX - 101u), 0xC3);
    STM_ASSERT_EQ(mid_op_size(fs, f), MAX);

    STM_ASSERT_ERR(stm_fs_truncate(fs, 1, f, MAX + 1u), STM_EOVERFLOW);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, f, MAX));
    STM_ASSERT_EQ(mid_op_size(fs, f), MAX);

    /* fallocate: the range's end, and INSERT_RANGE's new size. */
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, g, 8192u));
    STM_ASSERT_ERR(stm_fs_fallocate(fs, 1, g, (MAX + 1u) - 4096u, 4096u, 0u),
                   STM_EOVERFLOW);
    STM_ASSERT_EQ(mid_op_size(fs, g), (uint64_t)8192);
    STM_ASSERT_OK(stm_fs_fallocate(fs, 1, g, (MAX + 1u) - 8192u, 4096u, 0u));
    STM_ASSERT_EQ(mid_op_size(fs, g), (MAX + 1u) - 4096u);
    STM_ASSERT_ERR(stm_fs_fallocate(fs, 1, g, 0u, 4096u,
                                    STM_FS_FALLOC_FL_INSERT_RANGE),
                   STM_EOVERFLOW);
    STM_ASSERT_EQ(mid_op_size(fs, g), (MAX + 1u) - 4096u);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, g, (MAX + 1u) - 8192u));
    STM_ASSERT_OK(stm_fs_fallocate(fs, 1, g, 0u, 4096u,
                                   STM_FS_FALLOC_FL_INSERT_RANGE));
    STM_ASSERT_EQ(mid_op_size(fs, g), (MAX + 1u) - 4096u);

    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_EQ(mid_op_size(fs, f), MAX);
    STM_ASSERT_EQ(mid_op_byte(fs, f, MAX - 4096u), 0xC3);
    STM_ASSERT_EQ(mid_op_byte(fs, f, MAX - 100u), 0x3C);
    STM_ASSERT_EQ(mid_op_byte(fs, f, 0), 0x00);
    reuse_fs_done(fs);
}

/* A write to an inline file over four recordsizes cuts it over and lands
 * whole, unaligned (the direct write goes a recordsize at a time) or
 * aligned (it splits without a cover). */
STM_TEST(fs_an_inline_file_takes_a_write_over_4_recordsizes_at_its_cutover) {
    const uint64_t MIB = 1024u * 1024u, REC = STM_FS_RECORDSIZE_MAX;
    make_tmp("inline_cover_bound");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 128u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, f = 0, g = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"g", 1,
                                     0644u, 0, 0, &g));
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, 0, "prefix", 6));
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 0, "prefix", 6));
    uint8_t *big = malloc((size_t)(4u * REC + 4096u));
    STM_ASSERT_TRUE(big != NULL);
    if (!big) return;
    memset(big, 0x9D, (size_t)(4u * REC + 4096u));

    /* [4097, 4097 + 4 REC): its blocks span 4 REC + 4 KiB. */
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, 4097u, big, (size_t)(4u * REC)));
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, f, &v));
    STM_ASSERT_EQ(v.si_data_kind, STM_DATA_EXTENT);
    STM_ASSERT_EQ(stm_load_le64(v.si_size), 4097u + 4u * REC);
    STM_ASSERT_EQ(mid_op_byte(fs, f, 0), (uint8_t)'p');
    STM_ASSERT_EQ(mid_op_byte(fs, f, 4096u), 0x00);
    STM_ASSERT_EQ(mid_op_byte(fs, f, 4097u), 0x9D);
    STM_ASSERT_EQ(mid_op_byte(fs, f, 4096u + 4u * REC), 0x9D);

    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 4096u, big,
                               (size_t)(4u * REC + 4096u)));
    STM_ASSERT_OK(stm_fs_stat(fs, 1, g, &v));
    STM_ASSERT_EQ(v.si_data_kind, STM_DATA_EXTENT);
    STM_ASSERT_EQ(stm_load_le64(v.si_size), 8192u + 4u * REC);
    STM_ASSERT_EQ(mid_op_byte(fs, g, 0), (uint8_t)'p');
    STM_ASSERT_EQ(mid_op_byte(fs, g, 4096u), 0x9D);
    free(big);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Writes that each straddle a block boundary of a sparse file, one drain
 * run each: the drain writes every block once, so on a pool with room for
 * that, and not for each run rewriting the extent the run before it
 * wrote, every acknowledged write commits and survives a remount. */
static uint8_t drain_once_byte(uint64_t off)
{
    return (uint8_t)(1u + off % 251u);
}

static void drain_once_leg(const char *name, uint64_t spare)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, sp = 0, f = 0, y = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"y", 1,
                                     0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1,
                                     0644u, 0, 0, &sp));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, y, 1u * MIB));
    if (spare) {
        mid_op_put(fs, sp, 0, spare, 0x5A);
        mid_op_fill(fs, f);
        STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    uint64_t free0 = st.data_free_blocks;
    bool acked[63];
    unsigned n_acked = 0;
    for (unsigned k = 0; k < 63u; k++) {
        uint8_t b[200];
        for (size_t i = 0; i < sizeof b; i++)
            b[i] = drain_once_byte((uint64_t)k * 4096u + 4000u + i);
        stm_status ws = stm_fs_write(fs, 1, y, (uint64_t)k * 4096u + 4000u,
                                     b, sizeof b);
        acked[k] = ws == STM_OK;
        if (!acked[k]) STM_ASSERT_ERR(ws, STM_ENOSPC);
        n_acked += acked[k] ? 1u : 0u;
    }
    STM_ASSERT_EQ(n_acked, 63u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    /* About two blocks per write (its block and the extent's tag), not a
     * growing extent per write. */
    STM_ASSERT_TRUE(free0 - st.data_free_blocks < 4u * 63u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    for (unsigned k = 0; k < 63u; k++) {
        if (!acked[k]) continue;
        /* the write's first byte, the first past its block boundary, its last */
        static const uint64_t at[] = { 4000u, 4096u, 4199u };
        for (size_t i = 0; i < 3u; i++) {
            uint64_t o = (uint64_t)k * 4096u + at[i];
            STM_ASSERT_EQ(mid_op_byte(fs, y, o), drain_once_byte(o));
        }
    }
    STM_ASSERT_EQ(mid_op_byte(fs, y, 4200u), 0x00);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_drain_writes_each_region_once) {
    drain_once_leg("drain_once_roomy", 0);
    drain_once_leg("drain_once_tight", 1536u * 1024u);
}

/* A peer's drain, landing as a buffered write is about to insert: a writer
 * of another file, refused on the pool, flushes every file, so it drains
 * this file's earlier range, merging the extents the write's cover takes in
 * and spending the blocks that range was charged. The write must be
 * admitted on what that drain left: an acknowledged write is one the
 * commit can drain. */
typedef struct {
    stm_fs *fs;
    uint64_t z;              /* the peer's file */
    uint64_t at;             /* the peer's write, inside z's extents */
    bool armed;
    stm_status rc;           /* the peer's write */
    uint64_t free_before, free_after, dirty_before, avail_after;
    pthread_t th;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool started, done, timed_out;
} peer_drain;

static void *peer_drain_write(void *arg)
{
    peer_drain *p = arg;
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(p->fs, &st));
    p->free_before = st.data_free_blocks;
    p->dirty_before = st.data_dirty_reserved_blocks;
    uint8_t b[200];
    memset(b, 0xC3, sizeof b);
    p->rc = stm_fs_write(p->fs, 1, p->z, p->at, b, sizeof b);
    STM_ASSERT_OK(stm_fs_stats_get(p->fs, &st));
    p->free_after = st.data_free_blocks;
    p->avail_after = st.data_avail_blocks;
    pthread_mutex_lock(&p->mu);
    p->done = true;
    pthread_cond_signal(&p->cv);
    pthread_mutex_unlock(&p->mu);
    return NULL;
}

/* The hook may not call the fs, so a thread does while the write waits.
 * The write holds its span here, so a peer that reached the reclaim would
 * wait it out: the wait is bounded, and the test joins after the write. */
static void peer_drain_hook(uint64_t dataset_id, uint64_t ino, void *arg)
{
    (void)dataset_id; (void)ino;
    peer_drain *p = arg;
    if (!p->armed) return;
    p->armed = false;
    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv, NULL);
    STM_ASSERT_EQ(pthread_create(&p->th, NULL, peer_drain_write, p), 0);
    p->started = true;
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 30;
    pthread_mutex_lock(&p->mu);
    while (!p->done && !p->timed_out)
        if (pthread_cond_timedwait(&p->cv, &p->mu, &dl) == ETIMEDOUT)
            p->timed_out = true;
    pthread_mutex_unlock(&p->mu);
}

static void peer_drain_join(peer_drain *p)
{
    if (!p->started) return;
    pthread_join(p->th, NULL);
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->mu);
    STM_ASSERT_TRUE(!p->timed_out);
}

/* y gets an earlier range A whose drain rewrites [0, 8M) as one extent, and
 * B straddling 8M; on the extents B looks up first its cover is smaller than
 * after the peer's drain of A. hole: A is a run filling the hole between two
 * one-block extents, so B's cover grows from 257 blocks to 2304, which no
 * reclaim gives back; the peer, refused, writes the first record of its
 * cover direct and leaves room for B's charge on the old cover (517 blocks)
 * but not for B's drain (2306), so a stale cover alone overcommits. Else A
 * straddles 4M between 4 MiB extents. */
static void peer_drain_leg(const char *name, bool hole)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 64u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, sp = 0, f = 0, y = 0, z = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"y", 1, 0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"z", 1, 0644u, 0, 0, &z));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1, 0644u, 0, 0, &sp));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1, 0644u, 0, 0, &f));
    uint8_t *big = malloc((size_t)(8u * MIB));
    if (hole) {
        /* y: [0, 4K) 0x20, [8M-4K, 8M) 0x21, [8M, 9M) 0x22; z: two 8 MiB. */
        memset(big, 0x20, 4096u);
        STM_ASSERT_OK(stm_fs_write(fs, 1, y, 0u, big, 4096u));
        memset(big, 0x22, (size_t)MIB);
        STM_ASSERT_OK(stm_fs_write(fs, 1, y, 8u * MIB, big, (size_t)MIB));
        memset(big, 0x21, 4096u);
        STM_ASSERT_OK(stm_fs_write(fs, 1, y, 8u * MIB - 4096u, big, 4096u));
        memset(big, 0x30, (size_t)(8u * MIB));
        STM_ASSERT_OK(stm_fs_write(fs, 1, z, 0u, big, (size_t)(8u * MIB)));
        STM_ASSERT_OK(stm_fs_write(fs, 1, z, 8u * MIB, big, (size_t)(8u * MIB)));
    } else {
        /* y: three 4 MiB, 0x10 0x11 0x12; z: two 8 MiB. */
        for (unsigned k = 0; k < 3u; k++) {
            memset(big, (int)(0x10u + k), (size_t)(4u * MIB));
            STM_ASSERT_OK(stm_fs_write(fs, 1, y, (uint64_t)k * 4u * MIB,
                                       big, (size_t)(4u * MIB)));
        }
        memset(big, 0x30, (size_t)(8u * MIB));
        STM_ASSERT_OK(stm_fs_write(fs, 1, z, 0u, big, (size_t)(8u * MIB)));
        STM_ASSERT_OK(stm_fs_write(fs, 1, z, 8u * MIB, big, (size_t)(8u * MIB)));
    }
    free(big);
    STM_ASSERT_OK(stm_fs_commit(fs));
    mid_op_put(fs, sp, 0, hole ? 21u * MIB : 20u * MIB, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    /* A snapshot keeps every extent A's drain supersedes, so the peer's
     * refused write finds nothing to reclaim: a reclaim would wait out
     * this write's span, which the hook holds while it waits for the
     * peer. */
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "k", 1, &snap));

    uint8_t b[200];
    memset(b, 0xB2, sizeof b);
    if (hole) {
        /* A: [100, 8M - 100) in eight contiguous buffered writes. */
        const size_t piece = (size_t)((8u * MIB - 200u) / 8u);
        uint8_t *a = malloc(piece);
        memset(a, 0xA1, piece);
        for (unsigned k = 0; k < 8u; k++)
            STM_ASSERT_OK(stm_fs_write(fs, 1, y, 100u + (uint64_t)k * piece,
                                       a, piece));
        free(a);
    } else {
        uint8_t a[200];
        memset(a, 0xA1, sizeof a);
        STM_ASSERT_OK(stm_fs_write(fs, 1, y, 4u * MIB - 100u, a, sizeof a));
    }
    peer_drain p = { .fs = fs, .z = z, .armed = true,
                     .at = 8u * MIB - 100u };
    stm_fs_set_buffer_insert_hook_for_test(fs, peer_drain_hook, &p);
    stm_status rb = stm_fs_write(fs, 1, y, 8u * MIB - 100u, b, sizeof b);
    stm_fs_set_buffer_insert_hook_for_test(fs, NULL, NULL);
    peer_drain_join(&p);
    /* premise: the peer, refused, flushed and drained A inside the window */
    STM_ASSERT_TRUE(!p.armed);
    STM_ASSERT_ERR(p.rc, STM_ENOSPC);
    STM_ASSERT_TRUE(p.dirty_before > 0u);
    STM_ASSERT_TRUE(p.free_before - p.free_after >= 2048u);
    if (hole) {
        STM_ASSERT_TRUE(p.avail_after >= 517u);
        STM_ASSERT_TRUE(p.free_after < 2306u);
    }
    stm_fs_stats ps = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &ps));
    STM_ASSERT_EQ(ps.data_pending_blocks, (uint64_t)0);

    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_EQ(mid_op_byte(fs, y, hole ? 100u : 4u * MIB - 100u), 0xA1);
    if (rb == STM_OK) {
        STM_ASSERT_EQ(mid_op_byte(fs, y, 8u * MIB - 100u), 0xB2);
        STM_ASSERT_EQ(mid_op_byte(fs, y, 8u * MIB + 50u), 0xB2);
    } else {
        STM_ASSERT_ERR(rb, STM_ENOSPC);
        STM_ASSERT_EQ(mid_op_byte(fs, y, 8u * MIB - 100u), hole ? 0x21 : 0x11);
        STM_ASSERT_EQ(mid_op_byte(fs, y, 8u * MIB + 50u), hole ? 0x22 : 0x12);
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_buffered_write_is_admitted_on_the_pool_a_peer_drain_left) {
    peer_drain_leg("peer_drain", false);
}

STM_TEST(fs_a_buffered_write_is_admitted_on_the_extents_a_peer_drain_left) {
    peer_drain_leg("peer_drain_hole", true);
}

/* A buffered transition (an inline file's write moving it to extents) whose
 * inode update fails after a peer's drain landed its range as an extent:
 * the fs wedges, so the image keeps the inline file and no stray block at 0
 * comes back through a later cutover with no prefix. */
STM_TEST(fs_a_transition_whose_update_fails_after_a_peer_drain_wedges) {
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("transition_peer");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, sp = 0, f = 0, c = 0, z = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1, 0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"z", 1, 0644u, 0, 0, &z));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1, 0644u, 0, 0, &sp));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1, 0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_write(fs, 1, c, 0, "abc", 3));
    uint8_t *big = malloc((size_t)(8u * MIB));
    memset(big, 0x30, (size_t)(8u * MIB));
    STM_ASSERT_OK(stm_fs_write(fs, 1, z, 0u, big, (size_t)(8u * MIB)));
    free(big);
    STM_ASSERT_OK(stm_fs_commit(fs));
    mid_op_put(fs, sp, 0, 4u * MIB, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));

    /* The peer writes inside z's extent: refused on the pool, it flushes
     * every file, c's buffered [0, 4K) among them. */
    peer_drain p = { .fs = fs, .z = z, .armed = true, .at = 4u * MIB + 100u };
    stm_fs_set_step_gap_hook_for_test(fs, peer_drain_hook, &p);
    stm_fs_fail_next_data_iset_for_test(fs, STM_ENOMEM);
    uint8_t w[200];
    memset(w, 0xE0, sizeof w);
    stm_status r = stm_fs_write(fs, 1, c, 100u, w, sizeof w);
    stm_fs_set_step_gap_hook_for_test(fs, NULL, NULL);
    peer_drain_join(&p);
    /* premise: the peer's flush drained c's range inside the window */
    STM_ASSERT_TRUE(!p.armed);
    STM_ASSERT_TRUE(p.free_before > p.free_after);
    STM_ASSERT_ERR(r, STM_ENOMEM);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.wedged);
    STM_ASSERT_ERR(stm_fs_commit(fs), STM_EWEDGED);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, c, &v));
    STM_ASSERT_EQ(v.si_data_kind, (uint8_t)STM_DATA_INLINE);
    STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)3);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, 0));
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, 8192u));
    uint8_t rb[4096];
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1, c, 0, rb, sizeof rb, &n));
    STM_ASSERT_EQ(n, sizeof rb);
    size_t nonzero = 0;
    for (size_t i = 0; i < n; i++) nonzero += rb[i] != 0u;
    STM_ASSERT_EQ(nonzero, (size_t)0);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

typedef struct {
    stm_fs *fs;
    uint64_t z;              /* the peer's file */
    uint64_t at;             /* the peer's write, inside z's extent */
    bool armed;
    stm_status rc;           /* the peer's write */
    pthread_t th, peer;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool started, peer_set, in_phase2, resumed, timed_out;
} drain_hold;

static void *drain_hold_write(void *arg)
{
    drain_hold *p = arg;
    pthread_mutex_lock(&p->mu);
    p->peer = pthread_self();
    p->peer_set = true;
    pthread_mutex_unlock(&p->mu);
    uint8_t b[200];
    memset(b, 0xC3, sizeof b);
    p->rc = stm_fs_write(p->fs, 1, p->z, p->at, b, sizeof b);
    return NULL;
}

/* The peer's first sync write is its flush's drain of c's range: it is held
 * between the encrypt and the index commit until the transition's update
 * has failed, however long the writer takes to get there. The 200 ms after
 * is for a count taken before the drop, which waits on nothing this drain
 * holds and would find no extent yet. */
static void drain_hold_phase2(void *ctx)
{
    drain_hold *p = ctx;
    pthread_mutex_lock(&p->mu);
    if (!p->peer_set || !pthread_equal(pthread_self(), p->peer) ||
        p->in_phase2) {
        pthread_mutex_unlock(&p->mu);
        return;
    }
    p->in_phase2 = true;
    pthread_cond_broadcast(&p->cv);
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 30;
    while (!p->resumed && !p->timed_out)
        if (pthread_cond_timedwait(&p->cv, &p->mu, &dl) == ETIMEDOUT)
            p->timed_out = true;
    pthread_mutex_unlock(&p->mu);
    for (int i = 0; i < 30000; i++) {
        if (stm_fs_data_iset_failures_for_test(p->fs) != 0u) break;
        usleep(1000);
    }
    if (stm_fs_data_iset_failures_for_test(p->fs) == 0u) {
        pthread_mutex_lock(&p->mu);
        p->timed_out = true;
        pthread_mutex_unlock(&p->mu);
    }
    usleep(200 * 1000);
}

static void drain_hold_gap(uint64_t dataset_id, uint64_t ino, void *arg)
{
    (void)dataset_id; (void)ino;
    drain_hold *p = arg;
    if (!p->armed) return;
    p->armed = false;
    STM_ASSERT_EQ(pthread_create(&p->th, NULL, drain_hold_write, p), 0);
    p->started = true;
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 30;
    pthread_mutex_lock(&p->mu);
    while (!p->in_phase2 && !p->timed_out)
        if (pthread_cond_timedwait(&p->cv, &p->mu, &dl) == ETIMEDOUT)
            p->timed_out = true;
    p->resumed = true;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
}

/* A buffered transition whose inode update fails while a peer's drain of
 * its range is in flight: the drop waits the drain out, so the extent count
 * after it sees the extent the drain lands, and the fs wedges; the image
 * keeps the inline file and no stray block comes back through a grow. */
STM_TEST(fs_a_transition_whose_update_fails_during_a_peer_drain_wedges) {
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("transition_inflight");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, sp = 0, f = 0, c = 0, z = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1, 0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"z", 1, 0644u, 0, 0, &z));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1, 0644u, 0, 0, &sp));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1, 0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_write(fs, 1, c, 0, "abc", 3));
    uint8_t *big = malloc((size_t)(8u * MIB));
    memset(big, 0x30, (size_t)(8u * MIB));
    STM_ASSERT_OK(stm_fs_write(fs, 1, z, 0u, big, (size_t)(8u * MIB)));
    free(big);
    STM_ASSERT_OK(stm_fs_commit(fs));
    mid_op_put(fs, sp, 0, 4u * MIB, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));

    drain_hold p;
    memset(&p, 0, sizeof p);
    p.fs = fs; p.z = z; p.at = 4u * MIB + 100u; p.armed = true;
    pthread_mutex_init(&p.mu, NULL);
    pthread_cond_init(&p.cv, NULL);
    stm_sync_set_write_phase2_hook_for_test(stm_fs_sync(fs), drain_hold_phase2,
                                            &p);
    stm_fs_set_step_gap_hook_for_test(fs, drain_hold_gap, &p);
    stm_fs_fail_next_data_iset_for_test(fs, STM_ENOMEM);
    uint8_t w[200];
    memset(w, 0xE0, sizeof w);
    stm_status r = stm_fs_write(fs, 1, c, 100u, w, sizeof w);
    stm_fs_set_step_gap_hook_for_test(fs, NULL, NULL);
    if (p.started) pthread_join(p.th, NULL);
    stm_sync_set_write_phase2_hook_for_test(stm_fs_sync(fs), NULL, NULL);
    pthread_cond_destroy(&p.cv);
    pthread_mutex_destroy(&p.mu);
    /* premise: the peer was held inside a drain that landed c's range,
     * until the update had failed */
    STM_ASSERT_TRUE(p.in_phase2);
    STM_ASSERT_TRUE(!p.timed_out);
    STM_ASSERT_EQ(stm_fs_data_iset_failures_for_test(fs), 1u);
    size_t recs = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(
        stm_sync_extent_index(stm_fs_sync(fs)), 1, c, &recs));
    STM_ASSERT_EQ(recs, (size_t)1);
    STM_ASSERT_ERR(r, STM_ENOMEM);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.wedged);
    STM_ASSERT_ERR(stm_fs_commit(fs), STM_EWEDGED);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, c, &v));
    STM_ASSERT_EQ(v.si_data_kind, (uint8_t)STM_DATA_INLINE);
    STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)3);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, 0));
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, 8192u));
    uint8_t rb[4096];
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1, c, 0, rb, sizeof rb, &n));
    STM_ASSERT_EQ(n, sizeof rb);
    size_t nonzero = 0;
    for (size_t i = 0; i < n; i++) nonzero += rb[i] != 0u;
    STM_ASSERT_EQ(nonzero, (size_t)0);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A buffered transition whose inode update fails and whose extent count
 * then fails cannot tell whether a drain landed its range, so the fs
 * wedges; with the count answering, the same failure only answers its
 * error. Either way the image keeps the inline file. */
static void count_fail_leg(const char *name, bool count_fails)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, c = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1,
                                     0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_write(fs, 1, c, 0, "abc", 3));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
    stm_fs_fail_next_data_iset_for_test(fs, STM_ENOMEM);
    if (count_fails) stm_extent_fail_next_count_for_test(eidx, STM_EIO);
    uint8_t w[200];
    memset(w, 0xE0, sizeof w);
    STM_ASSERT_ERR(stm_fs_write(fs, 1, c, 100u, w, sizeof w), STM_ENOMEM);
    stm_extent_fail_next_count_for_test(eidx, STM_OK);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.wedged == count_fails);
    if (count_fails) {
        STM_ASSERT_ERR(stm_fs_commit(fs), STM_EWEDGED);
        (void)stm_fs_unmount(fs);
    } else {
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (fs) {
        struct stm_inode_value v = {0};
        STM_ASSERT_OK(stm_fs_stat(fs, 1, c, &v));
        STM_ASSERT_EQ(v.si_data_kind, (uint8_t)STM_DATA_INLINE);
        STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)3);
        uint8_t rb[3] = {0};
        size_t got = 0;
        STM_ASSERT_OK(stm_fs_read(fs, 1, c, 0, rb, sizeof rb, &got));
        STM_ASSERT_EQ(got, sizeof rb);
        STM_ASSERT_EQ(memcmp(rb, "abc", 3), 0);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_transition_whose_extent_count_fails_wedges) {
    count_fail_leg("transition_count_ok", false);
    count_fail_leg("transition_count_fails", true);
}

/* The legacy direct-extent write (an ino with no inode) ends at the largest
 * file size like every other write. */
STM_TEST(fs_the_legacy_extent_write_ends_at_the_largest_file_size) {
    make_tmp("legacy_file_max");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    static uint8_t b[4096];
    memset(b, 0x6C, sizeof b);
    const uint64_t ghost = 999999u;
    STM_ASSERT_OK(stm_fs_write(fs, 1, ghost, STM_FS_FILE_MAX + 1u - 8192u,
                               b, sizeof b));
    STM_ASSERT_ERR(stm_fs_write(fs, 1, ghost, STM_FS_FILE_MAX + 1u - 4096u,
                                b, sizeof b), STM_EOVERFLOW);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Buffered writes hold the blocks they were admitted on: a direct write to
 * another file finds room only beyond them, so the commit drains every
 * acknowledged one. 300 blocks are left past the writes' charges, fewer
 * than the 2 MiB write's 513, so it lands only on blocks they hold. */
STM_TEST(fs_a_direct_write_leaves_the_blocks_buffered_writes_hold) {
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("direct_vs_buffered");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, x = 0, y = 0, f = 0, sp = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1, 0644u, 0, 0, &x));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"y", 1, 0644u, 0, 0, &y));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1, 0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1, 0644u, 0, 0, &sp));
    mid_op_put(fs, sp, 0, 3u * MIB, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.data_free_blocks > 600u);
    /* Each 4 KiB write into a hole is charged twice its block and a block
     * for its record. */
    const uint64_t n = (st.data_free_blocks - 300u) / 3u;
    uint64_t acked = 0;
    uint8_t b[4096];
    for (uint64_t k = 0; k < n; k++) {
        memset(b, (int)(0x10u + k % 200u), sizeof b);
        if (stm_fs_write(fs, 1, x, k * 8192u, b, sizeof b) == STM_OK) acked++;
    }
    /* premise: every write was buffered, none drained */
    STM_ASSERT_EQ(acked, n);
    stm_fs_stats sb = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &sb));
    STM_ASSERT_EQ(sb.data_free_blocks, st.data_free_blocks);
    uint8_t *big = malloc((size_t)(2u * MIB));
    memset(big, 0x99, (size_t)(2u * MIB));
    stm_status rd = stm_fs_write(fs, 1, y, 0, big, (size_t)(2u * MIB));
    free(big);
    STM_ASSERT_TRUE(rd == STM_OK || rd == STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t lost = 0;
    for (uint64_t k = 0; k < n; k++)
        lost += mid_op_byte(fs, x, k * 8192u) != (uint8_t)(0x10u + k % 200u);
    STM_ASSERT_EQ(lost, (uint64_t)0);
    if (rd == STM_OK) {
        STM_ASSERT_EQ(mid_op_byte(fs, y, 0), 0x99);
        STM_ASSERT_EQ(mid_op_byte(fs, y, 2u * MIB - 1u), 0x99);
    } else {
        STM_ASSERT_EQ(mid_op_size(fs, y), (uint64_t)0);
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Inline files moving to extents on a near-full pool: a transition the
 * buffer cannot hold writes its block itself, and that block comes from
 * beyond what the buffered ones hold, so every committed prefix and every
 * acknowledged append survives the commit. */
STM_TEST(fs_a_refused_transition_spends_no_buffered_block) {
    enum { M = 700 };
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("refused_transition");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, f = 0, sp = 0, z = 0;
    static uint64_t c[M];
    static bool acked[M];
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1, 0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1, 0644u, 0, 0, &sp));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"z", 1, 0644u, 0, 0, &z));
    for (unsigned i = 0; i < M; i++) {
        char nm[16];
        int nl = snprintf(nm, sizeof nm, "c%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)nm,
                                         (uint8_t)nl, 0644u, 0, 0, &c[i]));
        uint8_t hello[50];
        memset(hello, (int)(0x30u + i % 64u), sizeof hello);
        STM_ASSERT_OK(stm_fs_write(fs, 1, c[i], 0, hello, sizeof hello));
    }
    mid_op_put(fs, z, 0, 64u * 1024u, 0x6B);
    mid_op_put(fs, sp, 0, 3u * MIB, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    /* z's blocks go PENDING, so a refusal can reach the reclaim. */
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"z", 1));
    unsigned refused = 0;
    for (unsigned i = 0; i < M; i++) {
        uint8_t nb[200];
        memset(nb, 0xE0, sizeof nb);
        stm_status ws = stm_fs_write(fs, 1, c[i], 100u, nb, sizeof nb);
        acked[i] = ws == STM_OK;
        if (!acked[i]) { STM_ASSERT_ERR(ws, STM_ENOSPC); refused++; }
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    unsigned destroyed = 0, lost = 0;
    for (unsigned i = 0; i < M; i++) {
        destroyed += mid_op_byte(fs, c[i], 0) != (uint8_t)(0x30u + i % 64u);
        if (acked[i]) lost += mid_op_byte(fs, c[i], 100u) != 0xE0;
    }
    STM_ASSERT_EQ(destroyed, 0u);
    STM_ASSERT_EQ(lost, 0u);
    /* the pool ran out: some transitions were refused */
    STM_ASSERT_TRUE(refused > 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A drain that fails leaves bytes in the buffer, so the reclaim must not
 * commit after it: a transitioned file's kind flip would go durable without
 * its extent, its committed inline bytes read back as zeros. The fs wedges
 * and the image keeps the last good commit. */
STM_TEST(fs_the_reclaim_never_commits_over_a_failed_drain) {
    make_tmp("reclaim_failed_drain");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, c = 0, pf = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1, 0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"p", 1, 0644u, 0, 0, &pf));
    STM_ASSERT_OK(stm_fs_write(fs, 1, c, 0, "abc", 3));
    mid_op_put(fs, pf, 0, 8192u, 0x44);
    /* p's blocks go PENDING, so the commit's failed drain reaches the
     * reclaim. */
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"p", 1));
    STM_ASSERT_TRUE(stm_sync_pending_free_blocks(stm_fs_sync(fs)) > 0u);
    uint8_t w[200];
    memset(w, 0xE0, sizeof w);
    STM_ASSERT_OK(stm_fs_write(fs, 1, c, 100u, w, sizeof w));
    /* premise: the transition's flip is in the index, its bytes buffered */
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, c, &v));
    STM_ASSERT_EQ(v.si_data_kind, (uint8_t)STM_DATA_EXTENT);
    stm_fs_fail_drains_for_test(fs, STM_ENOSPC);
    STM_ASSERT_ERR(stm_fs_commit(fs), STM_ENOSPC);
    stm_fs_fail_drains_for_test(fs, STM_OK);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.wedged);
    /* a crash here: the image is what the commits left */
    stm_fs_mark_wedged(fs);
    (void)stm_fs_unmount(fs);
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_stat(fs, 1, c, &v));
    STM_ASSERT_EQ(v.si_data_kind, (uint8_t)STM_DATA_INLINE);
    STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)3);
    uint8_t r[3] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1, c, 0, r, sizeof r, &got));
    STM_ASSERT_EQ(got, sizeof r);
    STM_ASSERT_EQ(memcmp(r, "abc", 3), 0);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The pool holds what the buffer charges: buffered writes take it, an
 * unlink and a commit give it back, and what a write can get is free less
 * the hold and the slop. */
STM_TEST(fs_the_dirty_reservation_follows_the_buffer) {
    make_tmp("dirty_reservation");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, a = 0, b = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"a", 1, 0644u, 0, 0, &a));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"b", 1, 0644u, 0, 0, &b));
    mid_op_put(fs, a, 0, 8192u, 0x11);
    mid_op_put(fs, b, 0, 8192u, 0x22);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_EQ(st.data_dirty_reserved_blocks, (uint64_t)0);
    STM_ASSERT_TRUE(st.data_avail_blocks < st.data_free_blocks);
    const uint64_t slop = st.data_free_blocks - st.data_avail_blocks;
    uint8_t w[4096];
    memset(w, 0x33, sizeof w);
    STM_ASSERT_OK(stm_fs_write(fs, 1, a, 1u << 20, w, sizeof w));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    const uint64_t held_a = st.data_dirty_reserved_blocks;
    STM_ASSERT_TRUE(held_a > 0u);
    STM_ASSERT_OK(stm_fs_write(fs, 1, b, (2u << 20) + 100u, w, 200u));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.data_dirty_reserved_blocks > held_a);
    STM_ASSERT_EQ(st.data_avail_blocks,
                  st.data_free_blocks - st.data_dirty_reserved_blocks - slop);
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"b", 1));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_EQ(st.data_dirty_reserved_blocks, held_a);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_EQ(st.data_dirty_reserved_blocks, (uint64_t)0);
    STM_ASSERT_EQ(st.data_avail_blocks, st.data_free_blocks - slop);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A pool filled into its slop, with room left in the slop's half: c is 64 KiB of
 * 0x3C in one hot extent, and with `past` another 64 KiB of 0x5A after it; a
 * 4 KiB write to g has been refused. */
static stm_fs *slop_pool(const char *name, bool past, uint64_t *out_c)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return NULL;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, c = 0, f = 0, g = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1, 0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1, 0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"g", 1, 0644u, 0, 0, &g));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    const uint64_t slop = st.data_free_blocks - st.data_avail_blocks;
    STM_ASSERT_TRUE(slop >= 8u);
    mid_op_put(fs, c, 0, 65536u, 0x3C);
    if (past) mid_op_put(fs, c, 65536u, 65536u, 0x5A);
    mid_op_fill(fs, f);
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    /* premise: the fill ended inside the slop, with room in its half */
    STM_ASSERT_EQ(st.data_dirty_reserved_blocks, (uint64_t)0);
    STM_ASSERT_TRUE(st.data_avail_blocks < 2u);
    STM_ASSERT_TRUE(st.data_free_blocks >= slop / 2u + 2u);
    uint8_t w[4096];
    memset(w, 0x44, sizeof w);
    STM_ASSERT_ERR(stm_fs_write(fs, 1, g, 0, w, sizeof w), STM_ENOSPC);
    *out_c = c;
    return fs;
}

/* A truncate's kept prefix replaces the longer extent it is cut from, so it
 * may spend half the slop: a pool filled to the slop refuses a write but
 * can still be cut down. */
STM_TEST(fs_a_shrinking_truncate_may_spend_half_the_slop) {
    uint64_t c = 0;
    stm_fs *fs = slop_pool("netfree_truncate", false, &c);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, 4096u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_EQ(mid_op_size(fs, c), (uint64_t)4096);
    STM_ASSERT_EQ(mid_op_byte(fs, c, 0), 0x3C);
    STM_ASSERT_EQ(mid_op_byte(fs, c, 4080u), 0x3C);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A size inside the last block of an extent rewrites that extent at its own
 * length, which frees nothing it does not also take, so the slop is not its to
 * spend: the same pool refuses it and changes nothing, and still takes a cut
 * one block shorter. */
STM_TEST(fs_a_truncate_freeing_nothing_may_not_spend_the_slop) {
    uint64_t c = 0;
    stm_fs *fs = slop_pool("netfree_same_length", false, &c);
    if (!fs) return;
    STM_ASSERT_ERR(stm_fs_truncate(fs, 1, c, 65536u - 100u), STM_ENOSPC);
    STM_ASSERT_EQ(mid_op_size(fs, c), (uint64_t)65536);
    STM_ASSERT_EQ(mid_op_byte(fs, c, 65536u - 16u), 0x3C);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, 65536u - 4096u - 100u));
    STM_ASSERT_EQ(mid_op_size(fs, c), (uint64_t)(65536u - 4096u - 100u));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The same cut with an extent past it: the rewrite still takes its own length,
 * but the truncate frees what is past it, so a full pool must let it through. */
STM_TEST(fs_a_truncate_dropping_an_extent_past_may_spend_the_slop) {
    uint64_t c = 0;
    stm_fs *fs = slop_pool("netfree_past", true, &c);
    if (!fs) return;
    const uint64_t size = 65536u - 100u;
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, size));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_EQ(mid_op_size(fs, c), size);
    STM_ASSERT_EQ(mid_op_byte(fs, c, size - 16u), 0x3C);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, c, 2u * 65536u));
    STM_ASSERT_EQ(mid_op_byte(fs, c, size), 0x00);
    STM_ASSERT_EQ(mid_op_byte(fs, c, 65536u), 0x00);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A peer's buffered ranges hold the room their drain might spend. A truncate's
 * rewrite that finds none makes them give it back, as a write does. */
typedef struct {
    stm_fs  *fs;
    uint64_t dir, c, g, goff;
} peer_charge;

/* A full pool, c's 16 blocks whole, p committed and free to unlink, and only a
 * peer's buffered charge keeping a rewrite of c's 16 blocks out. */
static bool peer_charge_pool(const char *name, peer_charge *out)
{
    const uint64_t MIB = 1024u * 1024u;
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return false;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, c = 0, f = 0, g = 0, pf = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx, &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1, 0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"f", 1, 0644u, 0, 0, &f));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"g", 1, 0644u, 0, 0, &g));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"p", 1, 0644u, 0, 0, &pf));
    mid_op_put(fs, c, 0, 65536u, 0x3C);
    mid_op_put(fs, pf, 0, 8192u, 0x11);
    stm_fs_stats st = {0};
    uint64_t off = 0;
    for (;;) {
        stm_status gs = stm_fs_stats_get(fs, &st);
        STM_ASSERT_OK(gs);
        if (gs != STM_OK || st.data_avail_blocks < 512u) break;
        uint64_t len = st.data_avail_blocks >= 2048u ? MIB : 65536u;
        if (!mid_op_put(fs, f, off, len, 0x77)) break;
        off += len;
    }
    uint8_t w[4096];
    memset(w, 0x44, sizeof w);
    uint64_t goff = 0;
    while (st.data_avail_blocks >= 16u) {
        stm_status ws = stm_fs_write(fs, 1, g, goff, w, sizeof w);
        STM_ASSERT_OK(ws);
        if (ws != STM_OK) break;
        goff += MIB;
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    }
    /* premise: only the peer's charge keeps the rewrite's 16 blocks out */
    STM_ASSERT_TRUE(st.data_dirty_reserved_blocks >= 16u);
    STM_ASSERT_TRUE(st.data_avail_blocks < 16u);
    *out = (peer_charge){ .fs = fs, .dir = dir, .c = c, .g = g, .goff = goff };
    return true;
}

static void peer_charge_cut_and_check(peer_charge *p)
{
    const uint64_t MIB = 1024u * 1024u;
    const uint64_t size = 65536u - 100u;
    STM_ASSERT_OK(stm_fs_truncate(p->fs, 1, p->c, size));
    STM_ASSERT_EQ(mid_op_size(p->fs, p->c), size);
    STM_ASSERT_OK(stm_fs_commit(p->fs));
    STM_ASSERT_OK(stm_fs_unmount(p->fs));
    p->fs = NULL;
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &p->fs));
    if (!p->fs) return;
    STM_ASSERT_EQ(mid_op_size(p->fs, p->c), size);
    STM_ASSERT_EQ(mid_op_byte(p->fs, p->c, size - 16u), 0x3C);
    STM_ASSERT_EQ(mid_op_byte(p->fs, p->g, 0), 0x44);
    STM_ASSERT_EQ(mid_op_byte(p->fs, p->g, p->goff - MIB), 0x44);
    STM_ASSERT_OK(stm_fs_unmount(p->fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Beside a buffered peer the rewrite finds room by draining it. */
STM_TEST(fs_a_truncate_drains_a_peer_for_its_rewrite) {
    peer_charge p;
    if (!peer_charge_pool("trunc_peer_charge", &p)) return;
    peer_charge_cut_and_check(&p);
}

/* A peer's drain that fails hard costs this truncate its room, and no more: as
 * under a commit, the range stays buffered and nothing wedges, though frees are
 * pending for a reclaim that would repeat the drain. */
STM_TEST(fs_a_truncate_beside_a_failing_drain_refuses_and_wedges_nothing) {
    peer_charge p;
    if (!peer_charge_pool("trunc_peer_fail", &p)) return;
    STM_ASSERT_OK(stm_fs_unlink(p.fs, 1, p.dir, (const uint8_t *)"p", 1));
    STM_ASSERT_TRUE(stm_sync_pending_free_blocks(stm_fs_sync(p.fs)) > 0u);
    stm_fs_fail_drains_for_test(p.fs, STM_EIO);
    STM_ASSERT_ERR(stm_fs_truncate(p.fs, 1, p.c, 65536u - 100u), STM_ENOSPC);
    stm_fs_fail_drains_for_test(p.fs, STM_OK);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(p.fs, &st));
    STM_ASSERT_FALSE(st.wedged);
    STM_ASSERT_EQ(mid_op_size(p.fs, p.c), (uint64_t)65536u);
    peer_charge_cut_and_check(&p);
}

/* A direct write split into pieces, whose second piece finds no room,
 * keeps the first and grows the size over it: nothing it wrote is left
 * past EOF for a later grow to read back as the file's content. */
STM_TEST(fs_a_write_that_fails_part_way_keeps_no_bytes_past_eof) {
    const uint64_t MIB = 1024u * 1024u;
    uint64_t x = 0;
    stm_fs *fs = short_write_pool("short_eof", 0, &x);
    if (!fs) return;
    uint8_t *big = malloc(12u * MIB);
    memset(big, 0xEE, 12u * MIB);
    stm_status ws = stm_fs_write(fs, 1, x, 4096u, big, 12u * MIB);
    free(big);
    STM_ASSERT_ERR(ws, STM_ENOSPC);
    uint64_t eof = mid_op_size(fs, x);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, x, 16u * MIB));
    STM_ASSERT_EQ(mid_op_byte(fs, x, eof), 0x00);
    STM_ASSERT_EQ(eof, 4096u + 8u * MIB);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 4096u), 0xEE);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 4096u + 8u * MIB - 16u), 0xEE);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A split write whose second piece finds no room, where a reclaim frees
 * what its first piece replaced, carries on from where it stopped and
 * completes. */
STM_TEST(fs_a_split_write_a_reclaim_can_finish_completes) {
    const uint64_t MIB = 1024u * 1024u;
    uint64_t x = 0;
    stm_fs *fs = short_write_pool("short_finish", 2, &x);
    if (!fs) return;
    uint8_t *big = malloc(2u * MIB);
    memset(big, 0xEE, 2u * MIB);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 8u * MIB - 100u, big, 2u * MIB));
    free(big);
    STM_ASSERT_EQ(mid_op_size(fs, x), 10u * MIB - 100u);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 8u * MIB - 101u), 0xAB);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 8u * MIB - 100u), 0xEE);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 10u * MIB - 116u), 0xEE);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* stm_fs_pwrite answers what landed, as pwrite(2) does: the 8 MiB the
 * first piece holds, or the 100 bytes of an unaligned write that its
 * cover's first piece holds when even a reclaim leaves no room for the
 * rest; and an error once nothing lands. */
STM_TEST(fs_a_short_write_reports_what_landed) {
    const uint64_t MIB = 1024u * 1024u;
    uint8_t *big = malloc(12u * MIB);
    memset(big, 0xEE, 12u * MIB);
    uint64_t x = 0;
    size_t n = 1;
    stm_fs *fs = short_write_pool("short_count", 0, &x);
    if (fs) {
        STM_ASSERT_OK(stm_fs_pwrite(fs, 1, x, 4096u, big, 12u * MIB, &n));
        STM_ASSERT_EQ(n, 8u * MIB);
        STM_ASSERT_EQ(mid_op_size(fs, x), 4096u + 8u * MIB);
        STM_ASSERT_ERR(stm_fs_pwrite(fs, 1, x, 4096u + 8u * MIB, big,
                                     4u * MIB, &n), STM_ENOSPC);
        STM_ASSERT_EQ(n, 0u);
        STM_ASSERT_EQ(mid_op_size(fs, x), 4096u + 8u * MIB);
        STM_ASSERT_OK(stm_fs_unmount(fs));
        unlink(g_tmp_path);
        unlink(g_key_path);
    }
    /* A write at 4 MiB - 100 covers [0, 12 MiB): the first piece rewrites
     * [0, 4 MiB) and holds the write's first 100 bytes. */
    fs = short_write_pool("short_rmw", 1, &x);
    if (fs) {
        STM_ASSERT_OK(stm_fs_pwrite(fs, 1, x, 4u * MIB - 100u, big,
                                    2u * MIB, &n));
        STM_ASSERT_EQ(n, 100u);
        STM_ASSERT_EQ(mid_op_size(fs, x), 12u * MIB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0xAB);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 4u * MIB - 100u), 0xEE);
        STM_ASSERT_EQ(mid_op_byte(fs, x, 4u * MIB), 0xCD);
        STM_ASSERT_OK(stm_fs_unmount(fs));
        unlink(g_tmp_path);
        unlink(g_key_path);
    }
    free(big);
}

/* A pool whose file x is an 8 MiB record of 0x11 at 0, then 2 MiB of 0x22
 * at 8 MiB and 2 MiB of 0x23 at 10 MiB, committed. */
static stm_fs *wedge_split_pool(const char *name, uint64_t *out_x)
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
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"x", 1,
                                     0644u, 0, 0, out_x));
    mid_op_put(fs, *out_x, 0, 8u * MIB, 0x11);
    mid_op_put(fs, *out_x, 8u * MIB, 2u * MIB, 0x22);
    mid_op_put(fs, *out_x, 10u * MIB, 2u * MIB, 0x23);
    return fs;
}

typedef struct {
    stm_fs *fs;
    int      reclaims;
} retry_iset_arm;

static void arm_retry_iset(bool locked, void *arg)
{
    retry_iset_arm *a = arg;
    if (!locked) return;
    a->reclaims++;
    stm_fs_fail_next_data_iset_for_test(a->fs, STM_ENOMEM);
}

/* A short write's prefix stands only while a commit can take it. A direct
 * write at 7 MiB covers [0, 12 MiB) and splits at 8 MiB: its first piece
 * lands, and its second wedges the fs when the record at 10 MiB fails to
 * go out after the piece's own went in. A split write whose second piece
 * finds no room until a reclaim lands the rest and then fails its inode
 * update, which wedges the fs with the error it answers. Either way pwrite
 * answers the error and counts nothing. The first leaves the file as it
 * was after a remount; the second's prefix, which the reclaim's commit took
 * before the wedge, is durable. */
STM_TEST(fs_a_short_write_over_a_wedge_counts_nothing) {
    const uint64_t MIB = 1024u * 1024u;
    uint8_t *big = malloc(4u * MIB);
    memset(big, 0x33, 4u * MIB);
    uint64_t x = 0;
    size_t n = 1;
    stm_fs *fs = wedge_split_pool("short_wedge", &x);
    if (fs) {
        stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync(fs));
        size_t recs = 0;
        STM_ASSERT_OK(stm_extent_count_for_ino(eidx, 1, x, &recs));
        STM_ASSERT_EQ(recs, (size_t)3);
        stm_extent_fail_next_delete_for_test(eidx, 1u, STM_ENOMEM);
        STM_ASSERT_ERR(stm_fs_pwrite(fs, 1, x, 7u * MIB, big, 4u * MIB, &n),
                       STM_EWEDGED);
        stm_extent_fail_next_delete_for_test(eidx, 0u, STM_OK);
        STM_ASSERT_EQ(n, (size_t)0);
        stm_fs_stats st = {0};
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        STM_ASSERT_TRUE(st.wedged);
        STM_ASSERT_ERR(stm_fs_commit(fs), STM_EWEDGED);
        (void)stm_fs_unmount(fs);
        stm_fs_mount_opts mopts = rw_mount_opts();
        fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        if (fs) {
            STM_ASSERT_EQ(mid_op_size(fs, x), 12u * MIB);
            STM_ASSERT_EQ(mid_op_byte(fs, x, 7u * MIB), 0x11);
            STM_ASSERT_EQ(mid_op_byte(fs, x, 9u * MIB), 0x22);
            STM_ASSERT_EQ(mid_op_byte(fs, x, 11u * MIB), 0x23);
            STM_ASSERT_OK(stm_fs_unmount(fs));
        }
        unlink(g_tmp_path);
        unlink(g_key_path);
    }
    fs = short_write_pool("short_wedge_retry", 2, &x);
    if (fs) {
        retry_iset_arm arm = { fs, 0 };
        stm_fs_set_reclaim_hook_for_test(fs, arm_retry_iset, &arm);
        n = 1;
        STM_ASSERT_ERR(stm_fs_pwrite(fs, 1, x, 8u * MIB - 100u, big, 2u * MIB,
                                     &n), STM_ENOMEM);
        stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
        STM_ASSERT_EQ(arm.reclaims, 1);
        STM_ASSERT_EQ(n, (size_t)0);
        stm_fs_stats st = {0};
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        STM_ASSERT_TRUE(st.wedged);
        (void)stm_fs_unmount(fs);
        stm_fs_mount_opts mopts = rw_mount_opts();
        fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        if (fs) {
            STM_ASSERT_EQ(mid_op_size(fs, x), 8u * MIB);
            STM_ASSERT_EQ(mid_op_byte(fs, x, 8u * MIB - 101u), 0xAB);
            STM_ASSERT_EQ(mid_op_byte(fs, x, 8u * MIB - 100u), 0x33);
            STM_ASSERT_OK(stm_fs_unmount(fs));
        }
        unlink(g_tmp_path);
        unlink(g_key_path);
    }
    free(big);
}

/* A first write to an inline file that only the buffer took, whose inode
 * update answers STM_ENOSPC: the stored inode is still inline, so the
 * reclaim's retry moves it to extents again from its inline bytes, which
 * are the file's first bytes after a remount. */
STM_TEST(fs_a_transition_retried_after_a_reclaim_keeps_the_inline_bytes) {
    make_tmp("transition_retry");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, c = 0, s = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1,
                                     0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"s", 1,
                                     0644u, 0, 0, &s));
    STM_ASSERT_OK(stm_fs_write(fs, 1, c, 0, "abc", 3));
    uint8_t blk[65536];
    memset(blk, 0x5A, sizeof blk);
    STM_ASSERT_OK(stm_fs_write(fs, 1, s, 0, blk, sizeof blk));
    STM_ASSERT_OK(stm_fs_commit(fs));
    /* s's blocks go PENDING, so the reclaim has something to sweep */
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)"s", 1));
    STM_ASSERT_TRUE(stm_sync_pending_free_blocks(stm_fs_sync(fs)) > 0u);
    unsigned reclaims = 0;
    stm_fs_set_reclaim_hook_for_test(fs, mid_op_count_reclaim, &reclaims);
    stm_fs_fail_next_data_iset_for_test(fs, STM_ENOSPC);
    uint8_t w[200];
    memset(w, 0xE0, sizeof w);
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_pwrite(fs, 1, c, 100u, w, sizeof w, &n));
    stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_EQ(reclaims, 1u);
    STM_ASSERT_EQ(n, sizeof w);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint8_t rb[300];
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1, c, 0, rb, sizeof rb, &got));
    STM_ASSERT_EQ(got, sizeof rb);
    STM_ASSERT_EQ(memcmp(rb, "abc", 3), 0);
    size_t bad = 0;
    for (size_t i = 3; i < 100u; i++) bad += rb[i] != 0u;
    for (size_t i = 100u; i < sizeof rb; i++) bad += rb[i] != 0xE0u;
    STM_ASSERT_EQ(bad, (size_t)0);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A write far past an empty or inline file's bytes moves it to extents
 * sparsely: it lands at any offset, keeps the prefix, and costs its own
 * blocks, not a record of zeros from 0. */
STM_TEST(fs_a_write_far_past_a_small_file_is_sparse) {
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("far_write");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 64u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    uint64_t dir = 0, a = 0, b = 0, c = 0, e = 0;
    STM_ASSERT_OK(raw_dir_alloc(fs, iidx,
                                  &dir));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"a", 1,
                                     0644u, 0, 0, &a));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"b", 1,
                                     0644u, 0, 0, &b));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"c", 1,
                                     0644u, 0, 0, &c));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)"e", 1,
                                     0644u, 0, 0, &e));
    const uint8_t one = 0x5A;
    STM_ASSERT_OK(stm_fs_write(fs, 1, a, 16u * MIB, &one, 1));
    STM_ASSERT_OK(stm_fs_write(fs, 1, b, 0, "hi", 2));
    STM_ASSERT_OK(stm_fs_write(fs, 1, b, 9u * MIB, &one, 1));
    uint8_t *big = malloc(2u * MIB);
    memset(big, 0xEE, 2u * MIB);
    STM_ASSERT_OK(stm_fs_write(fs, 1, e, 0, "0123456789", 10));
    STM_ASSERT_OK(stm_fs_write(fs, 1, e, 4096u, big, 2u * MIB));
    free(big);

    stm_fs_stats st0 = {0}, st1 = {0};
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st0));
    STM_ASSERT_OK(stm_fs_write(fs, 1, c, 7u * MIB, &one, 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st1));
    STM_ASSERT_TRUE(st0.data_free_blocks - st1.data_free_blocks < 256u);

    for (int pass = 0; pass < 2; pass++) {
        STM_ASSERT_EQ(mid_op_size(fs, a), 16u * MIB + 1u);
        STM_ASSERT_EQ(mid_op_byte(fs, a, 0), 0x00);
        STM_ASSERT_EQ(mid_op_byte(fs, a, 8u * MIB), 0x00);
        STM_ASSERT_EQ(mid_op_byte(fs, a, 16u * MIB), 0x5A);
        STM_ASSERT_EQ(mid_op_size(fs, b), 9u * MIB + 1u);
        STM_ASSERT_EQ(mid_op_byte(fs, b, 0), 'h');
        STM_ASSERT_EQ(mid_op_byte(fs, b, 1), 'i');
        STM_ASSERT_EQ(mid_op_byte(fs, b, 2), 0x00);
        STM_ASSERT_EQ(mid_op_byte(fs, b, 9u * MIB), 0x5A);
        STM_ASSERT_EQ(mid_op_size(fs, c), 7u * MIB + 1u);
        STM_ASSERT_EQ(mid_op_byte(fs, c, 7u * MIB), 0x5A);
        STM_ASSERT_EQ(mid_op_size(fs, e), 4096u + 2u * MIB);
        STM_ASSERT_EQ(mid_op_byte(fs, e, 9), '9');
        STM_ASSERT_EQ(mid_op_byte(fs, e, 10), 0x00);
        STM_ASSERT_EQ(mid_op_byte(fs, e, 4096u), 0xEE);
        if (pass == 0) {
            STM_ASSERT_OK(stm_fs_unmount(fs));
            fs = NULL;
            STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
            if (!fs) return;
        }
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The fill tests' files: BN_PER_DIR to a directory "s<k>" under `root`,
 * each holding one extent, so that deleting a directory's files and then
 * the directory removes records from the tree (an unlink alone leaves a
 * freed inode and a tombstone, which later creates reuse). */
#define BN_PER_DIR   16u
#define BN_FILE_LEN  4096u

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
     * as many files (the freed inode records stay, and the creates reuse
     * them). */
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

/* OPEN-BUGS (bn): a commit keeps the deletes' reserve exactly when it
 * carries a growing claim admitted since the last commit -- an op that
 * writes its own guard (a dataset or clone create), a create, a
 * snapshot's record (inserted after the snapshot's own commit, which
 * keeps the reserve only for what came before it), a delete in a dataset
 * a snapshot shares nodes with -- and not otherwise: a rollback only
 * frees (its swap follows its first commit, both under fs->global EX),
 * and a delete nothing shares frees what it rewrites. */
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

    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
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
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_commit(fs));         /* its record joins this one */

    /* One unlink per commit under the snapshot until one is refused. */
    stm_status us = STM_OK;
    unsigned under = 0, k = next, j = 0;
    for (; k < dirs; k++) {
        for (j = 0; j < BN_PER_DIR; j++) {
            us = bn_unlink_one(fs, ds, root, k, j);
            if (us == STM_ENOENT) { us = STM_OK; continue; }
            if (us != STM_OK) break;
            under++;
            STM_ASSERT_OK(stm_fs_commit(fs));
        }
        if (us != STM_OK) break;
    }
    STM_ASSERT_ERR(us, STM_ENOSPC);
    (void)under;
    for (unsigned u = 0; u < 2u; u++) {
        int l = snprintf(nm, sizeof nm, "u%u", u);
        STM_ASSERT_OK(stm_fs_unlink(fs, ds2, root2, (const uint8_t *)nm,
                                    (uint8_t)l));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_unmount(fs));
        fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        if (!fs) return;
        /* still refused under the snapshot */
        STM_ASSERT_ERR(bn_unlink_one(fs, ds, root, k, j), STM_ENOSPC);
    }

    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, &freed));
    STM_ASSERT_OK(stm_fs_commit(fs));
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

/* A dataset's key goes in the key schema's one leaf. The create past
 * it refuses, its index entry undone, and the commit lands. */
STM_TEST(fs_dataset_creates_stop_at_the_key_schema) {
    make_tmp("bp_ks");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    char name[32];
    uint64_t ds = 0;
    stm_status rc = STM_OK;
    int n = 0;
    for (; n < 300; n++) {
        snprintf(name, sizeof name, "d%d", n);
        rc = stm_fs_create_dataset(fs, 1, name, &ds);
        if (rc != STM_OK) break;
    }
    STM_ASSERT_ERR(rc, STM_ENOSPC);
    STM_ASSERT_TRUE(n > 50);
    STM_ASSERT_ERR(stm_fs_lookup_child_dataset(fs, 1, name, strlen(name), &ds),
                   STM_ENOENT);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    STM_ASSERT_ERR(stm_fs_create_dataset(fs, 1, "past", &ds), STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_commit(fs));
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
    stm_status ws = STM_OK;
    unsigned n = 0;
    for (; n < 1500u; n++) {
        ws = stm_fs_write(fs, ds, f, (uint64_t)n * stride * 4096u, blk,
                          sizeof blk);
        if (ws != STM_OK) break;
    }
    STM_ASSERT_TRUE(n >= 1u);
    STM_ASSERT_TRUE(ws == STM_OK || ws == STM_ENOSPC);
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
        STM_ASSERT_EQ(mid_op_byte(fs, x, (uint64_t)i * K + 7u),
                      (uint8_t)(0x30 + i));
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
    STM_ASSERT_TRUE(mid_op_put(fs, x, 0, M4, 0x11));
    STM_ASSERT_TRUE(mid_op_put(fs, x, M4, 3u * K, 0x22));
    STM_ASSERT_TRUE(mid_op_put(fs, x, M4 + 3u * K, 3u * K, 0x33));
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
    STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0x11);
    STM_ASSERT_EQ(mid_op_byte(fs, x, M4 - K), 0x44);
    STM_ASSERT_EQ(mid_op_byte(fs, x, M4 + K - 16u), 0x44);
    STM_ASSERT_EQ(mid_op_byte(fs, x, M4 + K), 0x22);
    STM_ASSERT_EQ(mid_op_byte(fs, x, M4 + 2u * K), 0x66);
    STM_ASSERT_EQ(mid_op_byte(fs, x, M4 + 4u * K - 16u), 0x66);
    STM_ASSERT_EQ(mid_op_byte(fs, x, M4 + 4u * K), 0x33);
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
    STM_ASSERT_TRUE(mid_op_put(fs, x, 0, R, 0x11));
    STM_ASSERT_TRUE(mid_op_put(fs, x, R, R, 0x22));
    bclaim_record_is(fs, x, 0, 0, R);
    bclaim_record_is(fs, x, R, R, R);
    uint8_t b[4096];
    memset(b, 0x33, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, R - K, b, sizeof b));
    memset(b, 0x44, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, R, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(mid_op_byte(fs, x, 0), 0x11);
    STM_ASSERT_EQ(mid_op_byte(fs, x, R - K), 0x33);
    STM_ASSERT_EQ(mid_op_byte(fs, x, R), 0x44);
    STM_ASSERT_EQ(mid_op_byte(fs, x, R + K), 0x22);
    STM_ASSERT_EQ(mid_op_byte(fs, x, 2u * R - 16u), 0x22);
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
    STM_ASSERT_EQ(mid_op_byte(fs, x, 4096u), 0x5A);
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

STM_TEST_MAIN("fs_write_path")
