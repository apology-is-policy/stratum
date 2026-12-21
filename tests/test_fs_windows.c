/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of a commit beside other work: metadata nodes one commit
 * retires and the next reuses, and the reads, counts and renames that meet
 * a commit's window. The window tests race real commits from several
 * threads, so they run in a binary of their own.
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
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* Churn at the metadata area's wall, at the 8 MiB test bootstrap: a
 * snapshot holds a tree of N names, the names are unlinked (their nodes
 * go onto its list), the dataset is filled until a create is refused, the
 * snapshot is deleted (its commit retires those nodes at once), and the
 * dataset is filled to the wall again. Before admission a commit there
 * ran out of nodes with most of the region pending and wedged the
 * filesystem. Now each fill ends at STM_ENOSPC; the second fill gets in
 * where the first was refused, on the nodes the delete retired; a delete
 * still goes through at the wall; nothing wedges; and a remount reads both
 * fills. (Admission keeps an op's worst case free at the wall -- about a
 * quarter of this small area -- so no commit here takes a retired node
 * before its sweep; the allocator's tests cover that path.) With `reader`,
 * wait-free stat and lookup run throughout and must see every read
 * succeed. */
typedef struct {
    stm_fs        *fs;
    uint64_t       ds, root, ino;
    atomic_int     stop;
    uint64_t       ops;
    stm_status     err;
} churn_reader;

static void *churn_reader_thread(void *arg)
{
    churn_reader *r = arg;
    while (!atomic_load(&r->stop)) {
        (void)stm_plant_read();
        struct stm_inode_value v;
        stm_status s = stm_fs_stat(r->fs, r->ds, r->ino, &v);
        uint64_t got = 0;
        if (s == STM_OK)
            s = stm_fs_lookup(r->fs, r->ds, r->root,
                              (const uint8_t *)"keep", 4, &got);
        if (s == STM_OK && got != r->ino) s = STM_ECORRUPT;
        if (s != STM_OK) { r->err = s; break; }
        r->ops++;
        stm_test_race_pause();
    }
    return NULL;
}

/* Create "<p><i>" from i = 0 until a create fails or `max` went in; the
 * count, and the failing status in *last. */
static unsigned churn_fill(stm_fs *fs, uint64_t ds, uint64_t root, char p,
                           unsigned max, stm_status *last)
{
    char nm[16];
    unsigned n = 0;
    *last = STM_OK;
    while (n < max) {
        int nl = snprintf(nm, sizeof nm, "%c%u", p, n);
        uint64_t ino = 0;
        *last = stm_fs_create_file(fs, ds, root, (const uint8_t *)nm,
                                   (uint8_t)nl, 0100644u, 0, 0, &ino);
        if (*last != STM_OK) break;
        n++;
    }
    return n;
}

static void churn_at_the_wall(const char *name, bool reader)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t ds = 0, root = 0, keep = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "churn", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"keep", 4,
                                     0100644u, 0, 0, &keep));
    STM_ASSERT_OK(stm_fs_commit(fs));

    churn_reader r = { .fs = fs, .ds = ds, .root = root, .ino = keep };
    atomic_init(&r.stop, 0);
    pthread_t th;
    if (reader)
        STM_ASSERT_EQ(pthread_create(&th, NULL, churn_reader_thread, &r), 0);

    enum { N = 3000, MAX = 100000 };
    stm_status last = STM_OK;
    STM_ASSERT_EQ(churn_fill(fs, ds, root, 'f', N, &last), (unsigned)N);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));
    stm_plant_write();
    char nm[16];
    for (unsigned i = 0; i < N; i++) {
        int nl = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_unlink(fs, ds, root, (const uint8_t *)nm,
                                    (uint8_t)nl));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));

    unsigned g = churn_fill(fs, ds, root, 'g', MAX, &last);
    STM_ASSERT_ERR(last, STM_ENOSPC);
    /* A commit alone frees nothing that lets one more in. */
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t no = 0;
    STM_ASSERT_ERR(stm_fs_create_file(fs, ds, root, (const uint8_t *)"x", 1,
                                      0100644u, 0, 0, &no), STM_ENOSPC);
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, &freed));
    STM_ASSERT_OK(stm_fs_commit(fs));
    unsigned h = churn_fill(fs, ds, root, 'h', MAX, &last);
    STM_ASSERT_ERR(last, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_unlink(fs, ds, root, (const uint8_t *)"g0", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));

    if (reader) {
        atomic_store(&r.stop, 1);
        pthread_join(th, NULL);
        STM_ASSERT_OK(r.err);
        STM_ASSERT_TRUE(r.ops > 0);
    }
    stm_test_info("%s: %u names to the wall, the snapshot freed %zu, %u more "
                  "to the wall", name, g, freed, h);
    STM_ASSERT(g > 0u);
    STM_ASSERT(freed > 0u);
    STM_ASSERT(h > 0u);
    stm_fs_stats st;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(!st.wedged);
    STM_ASSERT_OK(stm_fs_unmount(fs));

    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (fs) {
        uint64_t ino = 0;
        int nl = snprintf(nm, sizeof nm, "g%u", g - 1u);
        STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)nm,
                                    (uint8_t)nl, &ino));
        nl = snprintf(nm, sizeof nm, "h%u", h - 1u);
        STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)nm,
                                    (uint8_t)nl, &ino));
        STM_ASSERT_ERR(stm_fs_lookup(fs, ds, root, (const uint8_t *)"g0", 2,
                                     &ino), STM_ENOENT);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_churn_at_the_wall_refills_on_a_deleted_snapshots_nodes) {
    churn_at_the_wall("churn_wall", false);
}

STM_TEST(fs_churn_at_the_wall_beside_a_wait_free_reader) {
    churn_at_the_wall("churn_wall_reader", true);
}

/* OPEN-BUGS (dz) at the API: a stat beside an xattr writer whose mini-
 * consolidation is held inside its seal window, as a sealer preempted there
 * is. The inode, dirent and xattr indexes share a dataset's engine, and
 * each index's writers hold only their own index lock, so the inode
 * reader's fallback (under the inode index lock) meets the xattr writer's
 * seal. Its wait-free read gives up on the seal; its locked leg (whose
 * hook lets the mini go) waits for it and answers. Before the blocking
 * forms the fallback made the same wait-free attempts and answered
 * STM_EBUSY, which fs_churn_at_the_wall_beside_a_wait_free_reader's reader
 * met under load. */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             sealed, legs;
    bool            released;   /* the first mini parks until this */
    bool            timed_out;  /* a wait gave up at its 10 s bound */
} stat_park;

static struct timespec stat_park_deadline(void)
{
    struct timespec at = { 0 };
    (void)clock_gettime(CLOCK_REALTIME, &at);
    at.tv_sec += 10;
    return at;
}

static void stat_park_seal_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    stat_park *p = arg;
    pthread_mutex_lock(&p->mu);
    p->sealed++;
    pthread_cond_broadcast(&p->cv);
    struct timespec at = stat_park_deadline();
    while (!p->released) {
        if (pthread_cond_timedwait(&p->cv, &p->mu, &at) == ETIMEDOUT) {
            p->timed_out = true;
            p->released = true;
        }
    }
    pthread_mutex_unlock(&p->mu);
}

static void stat_park_leg_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    stat_park *p = arg;
    pthread_mutex_lock(&p->mu);
    p->legs++;
    p->released = true;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
}

typedef struct {
    stm_fs          *fs;
    stm_xattr_index *xa;
    uint64_t         ds, ino;
    stat_park       *p;
    stm_status       rc;
} stat_park_writer;

/* Fresh names through the xattr index (its lock only, each put claimed
 * as admission would) until a mini parks. */
static void *stat_park_writer_thread(void *arg)
{
    stat_park_writer *w = arg;
    w->rc = STM_OK;
    char nm[24];
    for (int i = 0; i < 4096 && w->rc == STM_OK; i++) {
        pthread_mutex_lock(&w->p->mu);
        bool done = w->p->sealed > 0;
        pthread_mutex_unlock(&w->p->mu);
        if (done) break;
        int l = snprintf(nm, sizeof nm, "user.pk%d", i);
        bool replaced = false;
        w->rc = stm_fs_claim_raw_for_test(w->fs, w->ds, 1u, 0u, NULL);
        if (w->rc == STM_OK)
            w->rc = stm_xattr_set(w->xa, w->ds, w->ino, (const uint8_t *)nm,
                                  (uint8_t)l, (const uint8_t *)"v", 1, 0,
                                  &replaced);
    }
    return NULL;
}

STM_TEST(fs_stat_waits_out_a_parked_seal) {
    make_tmp("stat_parked_seal");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t ds = 0, root = 0, a = 0, b = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "stpk", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"a", 1,
                                     0100644u, 0, 0, &a));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"b", 1,
                                     0100640u, 0, 0, &b));
    STM_ASSERT_OK(stm_fs_commit(fs));

    stat_park p = { .mu = PTHREAD_MUTEX_INITIALIZER,
                    .cv = PTHREAD_COND_INITIALIZER };
    stm_btree_engine_set_mini_seal_hook_for_test(stat_park_seal_hook, &p);
    stm_btree_engine_set_locked_leg_hook_for_test(stat_park_leg_hook, &p);
    stat_park_writer w = {
        .fs = fs, .xa = stm_sync_xattr_index(stm_fs_sync(fs)), .ds = ds,
        .ino = a, .p = &p };
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, stat_park_writer_thread, &w), 0);
    pthread_mutex_lock(&p.mu);
    struct timespec at = stat_park_deadline();
    while (p.sealed == 0) {
        if (pthread_cond_timedwait(&p.cv, &p.mu, &at) == ETIMEDOUT) break;
    }
    bool parked = p.sealed > 0;
    pthread_mutex_unlock(&p.mu);
    struct stm_inode_value v;
    memset(&v, 0, sizeof v);
    stm_status rc = stm_fs_stat(fs, ds, b, &v);
    pthread_mutex_lock(&p.mu);
    p.released = true;          /* a stat that never reached a locked leg */
    pthread_cond_broadcast(&p.cv);
    pthread_mutex_unlock(&p.mu);
    pthread_join(t, NULL);
    stm_btree_engine_set_mini_seal_hook_for_test(NULL, NULL);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    printf("  stat beside a parked seal: rc=%d seals=%d locked legs=%d\n",
           (int)rc, p.sealed, p.legs);

    STM_ASSERT_TRUE(parked);
    STM_ASSERT_OK(rc);
    STM_ASSERT_EQ(stm_load_le32(v.si_mode) & 07777u, 0640u);
    STM_ASSERT_TRUE(p.legs >= 1);
    STM_ASSERT_FALSE(p.timed_out);
    STM_ASSERT_OK(w.rc);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* rename over an existing directory may replace it only when it is empty.
 * When the destination's emptiness check fails, rename must refuse with
 * that error rather than read the failure as "empty" and replace the
 * directory and its entries. */
STM_TEST(fs_rename_refuses_when_the_dst_count_fails) {
    make_tmp("rename_count_fails");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t ds = 0, root = 0, src = 0, dst = 0, kid = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "renc", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_mkdir(fs, ds, root, (const uint8_t *)"src", 3,
                               040755u, 0, 0, &src));
    STM_ASSERT_OK(stm_fs_mkdir(fs, ds, root, (const uint8_t *)"dst", 3,
                               040755u, 0, 0, &dst));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, dst, (const uint8_t *)"kid", 3,
                                     0100644u, 0, 0, &kid));
    STM_ASSERT_OK(stm_fs_commit(fs));

    /* Control: the check succeeds and rename says the destination is not
     * empty. */
    STM_ASSERT_EQ(stm_fs_rename(fs, ds, root, (const uint8_t *)"src", 3,
                                root, (const uint8_t *)"dst", 3, 0),
                  STM_ENOTEMPTY);
    stm_dirent_fail_next_scan_for_test(stm_sync_dirent_index(stm_fs_sync(fs)),
                                       STM_EIO);
    STM_ASSERT_EQ(stm_fs_rename(fs, ds, root, (const uint8_t *)"src", 3,
                                root, (const uint8_t *)"dst", 3, 0),
                  STM_EIO);
    /* The rename spent the one-shot failure on its check. */
    STM_ASSERT_EQ(stm_fs_rename(fs, ds, root, (const uint8_t *)"src", 3,
                                root, (const uint8_t *)"dst", 3, 0),
                  STM_ENOTEMPTY);

    uint64_t got = 0, k = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)"dst", 3, &got));
    STM_ASSERT_EQ(got, dst);
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, dst, (const uint8_t *)"kid", 3, &k));
    STM_ASSERT_EQ(k, kid);
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)"src", 3, &got));
    STM_ASSERT_EQ(got, src);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Beside an open commit window (CF-4 C runs its reclaim commits under
 * fs->global SH, beside an SH rename) rename's emptiness check reads on
 * through the window and answers from the tree: STM_ENOTEMPTY, with no
 * wait. The window-read hook shows the check met the open window; the wait
 * bound is set long, so a check that waited would hold rename for 60 s and
 * then fail it. */
static _Thread_local bool fs_window_hooks_count;

static void fs_window_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    if (fs_window_hooks_count) atomic_fetch_add((atomic_int *)arg, 1);
}

STM_TEST(fs_rename_reads_through_a_commit_window) {
    make_tmp("rename_window_read");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t ds = 0, root = 0, src = 0, dst = 0, kid = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "renw", &ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_mkdir(fs, ds, root, (const uint8_t *)"src", 3,
                               040755u, 0, 0, &src));
    STM_ASSERT_OK(stm_fs_mkdir(fs, ds, root, (const uint8_t *)"dst", 3,
                               040755u, 0, 0, &dst));
    STM_ASSERT_OK(stm_fs_create_file(fs, ds, dst, (const uint8_t *)"kid", 3,
                                     0100644u, 0, 0, &kid));
    STM_ASSERT_OK(stm_fs_commit(fs));

    stm_sync *sync = stm_fs_sync(fs);
    stm_dataset_index *di = stm_sync_dataset_index(sync);
    STM_ASSERT_OK(stm_dataset_index_commit_engines_flush(
        di, stm_sync_current_gen(sync)));

    atomic_int waits, reads;
    atomic_init(&waits, 0);
    atomic_init(&reads, 0);
    stm_btree_engine_set_window_wait_hook_for_test(fs_window_hook, &waits);
    stm_btree_engine_set_window_read_hook_for_test(fs_window_hook, &reads);
    stm_btree_engine_set_window_wait_for_test(60ull * 1000000000ull);
    fs_window_hooks_count = true;
    stm_status rc = stm_fs_rename(fs, ds, root, (const uint8_t *)"src", 3,
                                  root, (const uint8_t *)"dst", 3, 0);
    fs_window_hooks_count = false;
    stm_btree_engine_set_window_wait_hook_for_test(NULL, NULL);
    stm_btree_engine_set_window_read_hook_for_test(NULL, NULL);
    stm_btree_engine_set_window_wait_for_test(0);
    STM_ASSERT_OK(stm_dataset_index_commit_engines_abort(di));

    STM_ASSERT_EQ(rc, STM_ENOTEMPTY);
    STM_ASSERT_EQ(atomic_load(&waits), 0);
    STM_ASSERT_TRUE(atomic_load(&reads) > 0);
    uint64_t got = 0, k = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)"dst", 3, &got));
    STM_ASSERT_EQ(got, dst);
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, dst, (const uint8_t *)"kid", 3, &k));
    STM_ASSERT_EQ(k, kid);
    STM_ASSERT_OK(stm_fs_lookup(fs, ds, root, (const uint8_t *)"src", 3, &got));
    STM_ASSERT_EQ(got, src);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The serial reads against real windows: stm_sync_commit runs with no
 * fs->global (CF-4 C commits under SH) beside an SH creator and two serial
 * dirent counts. Every count answers, none waits, and the window-read hook
 * shows the counts met open windows. The wait bound does not touch a
 * read: at 1 us the same run answers the same. */
typedef struct {
    stm_fs      *fs;
    uint64_t     dir;
    atomic_bool  stop;
    atomic_uint  ebusy, other;
} real_window_ctx;

static void *real_window_counter(void *arg)
{
    real_window_ctx *c = arg;
    stm_dirent_index *di = stm_sync_dirent_index(stm_fs_sync(c->fs));
    fs_window_hooks_count = true;
    while (!atomic_load(&c->stop)) {
        size_t n = 0;
        stm_status s = stm_dirent_count_for_dir(di, 1, c->dir, &n);
        if (s == STM_EBUSY)    atomic_fetch_add(&c->ebusy, 1);
        else if (s != STM_OK)  atomic_fetch_add(&c->other, 1);
        /* Back to back, the two counters take turns on the dirent index
         * lock and hold the creator off: with a yield between counts the
         * test took 89 s under Linux asan and 196 s under tsan. A 50 us
         * pause lets the creator in (~1 s) while the counts still meet the
         * commits' windows. */
        usleep(50);
    }
    return NULL;
}

static void *real_window_creator(void *arg)
{
    real_window_ctx *c = arg;
    char nm[16];
    for (int i = 0; i < 400; i++) {
        uint64_t ino = 0;
        int l = snprintf(nm, sizeof nm, "w%d", i);
        (void)stm_fs_create_file(c->fs, 1, c->dir, (const uint8_t *)nm,
                                 (uint8_t)l, 0644u, 0, 0, &ino);
    }
    return NULL;
}

static void *real_window_committer(void *arg)
{
    real_window_ctx *c = arg;
    for (int i = 0; i < 200; i++) (void)stm_fs_commit(c->fs);
    return NULL;
}

static void real_windows_run(uint64_t bound_ns, const char *tag,
                             int *out_waits, int *out_reads,
                             unsigned *out_ebusy, unsigned *out_other)
{
    *out_waits = *out_reads = 0;
    *out_ebusy = *out_other = 0;
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    real_window_ctx c = { .fs = fs };
    STM_ASSERT_OK(raw_inode_alloc(fs, 1, (uint32_t)S_IFDIR | 0755u, 0, 0,
                                  &c.dir));
    atomic_init(&c.stop, false);
    atomic_init(&c.ebusy, 0);
    atomic_init(&c.other, 0);
    atomic_int waits, reads;
    atomic_init(&waits, 0);
    atomic_init(&reads, 0);
    stm_btree_engine_set_window_wait_hook_for_test(fs_window_hook, &waits);
    stm_btree_engine_set_window_read_hook_for_test(fs_window_hook, &reads);
    stm_btree_engine_set_window_wait_for_test(bound_ns);
    pthread_t r1, r2, w, k;
    STM_ASSERT_EQ(pthread_create(&r1, NULL, real_window_counter, &c), 0);
    STM_ASSERT_EQ(pthread_create(&r2, NULL, real_window_counter, &c), 0);
    STM_ASSERT_EQ(pthread_create(&w, NULL, real_window_creator, &c), 0);
    STM_ASSERT_EQ(pthread_create(&k, NULL, real_window_committer, &c), 0);
    pthread_join(w, NULL);
    pthread_join(k, NULL);
    atomic_store(&c.stop, true);
    pthread_join(r1, NULL);
    pthread_join(r2, NULL);
    stm_btree_engine_set_window_wait_hook_for_test(NULL, NULL);
    stm_btree_engine_set_window_read_hook_for_test(NULL, NULL);
    stm_btree_engine_set_window_wait_for_test(0);
    *out_waits = atomic_load(&waits);
    *out_reads = atomic_load(&reads);
    *out_ebusy = atomic_load(&c.ebusy);
    *out_other = atomic_load(&c.other);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_serial_counts_read_through_real_commit_windows) {
    static const struct { uint64_t bound_ns; const char *tag, *what; } leg[] = {
        { 0,    "real_windows",     "production bound" },
        { 1000, "real_windows_1us", "1 us bound" },
    };
    for (size_t i = 0; i < sizeof leg / sizeof leg[0]; i++) {
        int waits = 0, reads = 0;
        unsigned ebusy = 0, other = 0;
        real_windows_run(leg[i].bound_ns, leg[i].tag, &waits, &reads, &ebusy,
                         &other);
        printf("  %s: reads in a window=%d waits=%d ebusy=%u other=%u\n",
               leg[i].what, reads, waits, ebusy, other);
        STM_ASSERT_TRUE(reads > 0);
        STM_ASSERT_EQ(waits, 0);
        STM_ASSERT_EQ(ebusy, 0u);
        STM_ASSERT_EQ(other, 0u);
    }
}

/* ---- Stats beside a commit ----
 * What statfs and the ctl stats read waits for no commit, whatever I/O the
 * commit is at: before each read and write the committing thread makes, its
 * observer asks a second thread for every one of them and holds the I/O back
 * until the answers are in. A lock such a read shares with a stretch of the
 * commit that does I/O leaves the first I/O of that stretch unanswered. The
 * commit writes the dataset index, the snapshot index, an engine, the
 * allocator's tree and the uberblocks. */
enum { SBC_FS, SBC_ALLOC, SBC_ATTACHED, SBC_DATASETS, SBC_READS };

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    stm_fs         *fs;
    pthread_t       committer;
    unsigned        ios, asked, answered, late_at;
    int             at;             /* the read under way */
    int             late_read;
    bool            stop;
    unsigned        bad;            /* an answer that is not one moment's */
    size_t          datasets;
    uint64_t        gen;
} sbc_ctx;

static void sbc_step(sbc_ctx *c, int read)
{
    pthread_mutex_lock(&c->mu);
    c->at = read;
    pthread_mutex_unlock(&c->mu);
}

static void *sbc_reader(void *arg)
{
    sbc_ctx *c = arg;
    pthread_mutex_lock(&c->mu);
    for (;;) {
        while (!c->stop && c->asked == c->answered)
            pthread_cond_wait(&c->cv, &c->mu);
        if (c->stop) break;
        pthread_mutex_unlock(&c->mu);
        unsigned bad = 0;
        stm_fs_stats st;
        stm_alloc_stats as;
        bool attached = false;
        size_t n = 0;
        sbc_step(c, SBC_FS);
        if (stm_fs_stats_get(c->fs, &st) != STM_OK) bad++;
        else if (st.data_allocated_blocks + st.data_pending_blocks +
                     st.data_free_blocks != st.data_total_blocks ||
                 st.data_avail_blocks > st.data_free_blocks ||
                 st.current_gen != c->gen) bad++;
        sbc_step(c, SBC_ALLOC);
        if (stm_fs_alloc_stats_get(c->fs, 0, &as) != STM_OK) bad++;
        else if (as.data_allocated_blocks + as.data_pending_blocks +
                     as.data_free_blocks != as.data_total_blocks) bad++;
        sbc_step(c, SBC_ATTACHED);
        if (stm_fs_alloc_attached(c->fs, 0, &attached) != STM_OK || !attached) bad++;
        sbc_step(c, SBC_DATASETS);
        if (stm_fs_dataset_count(c->fs, &n) != STM_OK || n != c->datasets) bad++;
        pthread_mutex_lock(&c->mu);
        c->at = SBC_READS;
        c->bad += bad;
        c->answered++;
        pthread_cond_broadcast(&c->cv);
    }
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static void sbc_io(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    sbc_ctx *c = ctx;
    (void)is_write; (void)offset; (void)len;
    if (!pthread_equal(pthread_self(), c->committer)) return;
    pthread_mutex_lock(&c->mu);
    c->ios++;
    if (c->late_at == 0) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_sec += 10;
        const unsigned want = ++c->asked;
        pthread_cond_broadcast(&c->cv);
        while (c->answered != want)
            if (pthread_cond_timedwait(&c->cv, &c->mu, &until) != 0) break;
        if (c->answered != want) {
            c->late_at   = c->ios;
            c->late_read = c->at;
        }
    }
    pthread_mutex_unlock(&c->mu);
}

STM_TEST(fs_stats_wait_for_no_io_of_a_commit) {
    static const char *const what[] = { "stm_fs_stats_get", "stm_fs_alloc_stats_get",
                                        "stm_fs_alloc_attached", "stm_fs_dataset_count",
                                        "none" };
    make_tmp("stats_beside_commit");
    stm_fs_format_opts fo = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs *fs = NULL;
    stm_fs_mount_opts mo = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    uint8_t buf[8192];
    memset(buf, 0x5E, sizeof buf);
    uint64_t snap = 0, ds = 0;
    STM_ASSERT_OK(stm_fs_write(fs, 1, 1, 0, buf, sizeof buf));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "d", &ds));
    STM_ASSERT_OK(stm_fs_write(fs, 1, 1, 0, buf, sizeof buf));

    sbc_ctx c;
    memset(&c, 0, sizeof c);
    pthread_mutex_init(&c.mu, NULL);
    pthread_cond_init(&c.cv, NULL);
    c.fs = fs;
    c.committer = pthread_self();
    c.at = SBC_READS;
    stm_fs_stats before, after;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &before));
    STM_ASSERT_OK(stm_fs_dataset_count(fs, &c.datasets));
    c.gen = before.current_gen;
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, sbc_reader, &c), 0);
    stm_bdev *d = stm_fs_bdev_for_test(fs);
    const stm_bdev_io_observer ob = { .fn = sbc_io, .ctx = &c };
    stm_bdev_set_io_observer_for_test(d, &ob);
    const stm_status rc = stm_fs_commit(fs);
    stm_bdev_set_io_observer_for_test(d, NULL);
    pthread_mutex_lock(&c.mu);
    c.stop = true;
    pthread_cond_broadcast(&c.cv);
    pthread_mutex_unlock(&c.mu);
    pthread_join(th, NULL);
    stm_test_info("%u reads and writes in the commit, stats answered at %u; first "
                  "unanswered: %u (%s); answers not of one moment: %u",
                  c.ios, c.answered, c.late_at,
                  c.late_at ? what[c.late_read] : "none", c.bad);
    STM_ASSERT_OK(rc);
    STM_ASSERT(c.ios > 0);
    STM_ASSERT_EQ(c.late_at, 0u);
    STM_ASSERT_EQ(c.bad, 0u);

    /* What the commit changed shows once it is done, and is the tree's. */
    stm_alloc_stats tree;
    STM_ASSERT_OK(stm_fs_stats_get(fs, &after));
    STM_ASSERT_OK(stm_alloc_stats_scan_for_test(
        stm_sync_alloc(stm_fs_sync(fs), 0), &tree));
    STM_ASSERT(after.current_gen > before.current_gen);
    STM_ASSERT(after.alloc_root_paddr != 0);
    STM_ASSERT_EQ(after.data_allocated_blocks, tree.data_allocated_blocks);
    STM_ASSERT_EQ(after.data_pending_blocks, tree.data_pending_blocks);
    STM_ASSERT_EQ(after.n_allocated_ranges, tree.n_allocated_ranges);
    pthread_cond_destroy(&c.cv);
    pthread_mutex_destroy(&c.mu);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The room the login's promote pass is judged by is no commit's part way: asked
 * at a commit's first read or write, it is answered once that commit is done,
 * with the blocks its sweep freed. */
typedef struct {
    stm_sync   *s;
    pthread_t   committer, asker;
    atomic_bool asking, answered;
    bool        started, early;
    uint64_t    room;
} room_ctx;

static void *room_asker(void *arg)
{
    room_ctx *c = arg;
    atomic_store(&c->asking, true);
    c->room = stm_sync_avail_blocks(c->s);
    atomic_store(&c->answered, true);
    return NULL;
}

static void room_io(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    room_ctx *c = ctx;
    (void)is_write; (void)offset; (void)len;
    if (c->started || !pthread_equal(pthread_self(), c->committer)) return;
    c->started = pthread_create(&c->asker, NULL, room_asker, c) == 0;
    while (c->started && !atomic_load(&c->asking)) (void)sched_yield();
    const struct timespec t = { 0, 100 * 1000 * 1000 };
    (void)nanosleep(&t, NULL);
    c->early = atomic_load(&c->answered);
}

STM_TEST(fs_room_is_asked_past_a_commit) {
    make_tmp("room_past_commit");
    stm_fs_format_opts fo = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs *fs = NULL;
    stm_fs_mount_opts mo = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    static uint8_t buf[256 * 1024];
    for (int i = 0; i < 2; i++) {        /* the second frees the first's blocks */
        memset(buf, 0x5E + i, sizeof buf);
        STM_ASSERT_OK(stm_fs_write(fs, 1, 1, 0, buf, sizeof buf));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    room_ctx c;
    memset(&c, 0, sizeof c);
    c.s = stm_fs_sync(fs);
    c.committer = pthread_self();
    const uint64_t before = stm_sync_avail_blocks(c.s);
    STM_ASSERT(stm_sync_pending_free_blocks(c.s) > 0);
    stm_bdev *d = stm_fs_bdev_for_test(fs);
    const stm_bdev_io_observer ob = { .fn = room_io, .ctx = &c };
    stm_bdev_set_io_observer_for_test(d, &ob);
    const stm_status rc = stm_sync_commit(c.s);
    stm_bdev_set_io_observer_for_test(d, NULL);
    STM_ASSERT(c.started);
    pthread_join(c.asker, NULL);
    const uint64_t after = stm_sync_avail_blocks(c.s);
    stm_test_info("room %llu before the commit, %llu asked in it, %llu after",
                  (unsigned long long)before, (unsigned long long)c.room,
                  (unsigned long long)after);
    STM_ASSERT_OK(rc);
    STM_ASSERT(!c.early);
    STM_ASSERT(after > before);
    STM_ASSERT_EQ(c.room, after);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST_MAIN("fs_windows")
