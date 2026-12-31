/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The periodic commit (stm_fs_set_commit_interval). A power cut is
 * stm_fs_mark_wedged and the unmount, which then commits nothing: the pool
 * is what the last commit made it.
 *
 * No test here fails for a slow machine: a wait ends when what it waits for
 * is there, WAIT_MS at the longest, and where a test asserts that something
 * does not happen, a slow machine only gives it less time to happen.
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/block_inject.h>
#include <stratum/dataset.h>
#include <stratum/dirent.h>
#include <stratum/dirty_buffer_testing.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/monoclock.h>
#include <stratum/sync.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { INTERVAL = 100, NEVER = 24 * 3600 * 1000, WAIT_MS = 60 * 1000 };

#define N(s) (const uint8_t *)(s), (uint8_t)(sizeof(s) - 1u)

static uint64_t now_ms(void) { return stm_mono_ns() / 1000000u; }

static uint64_t gen_of(stm_fs *fs)
{
    return stm_sync_current_gen(stm_fs_sync_for_test(fs));
}

static void count_one(void *arg) { atomic_fetch_add((atomic_uint *)arg, 1u); }

/* Commits that another thread than `me` made. */
typedef struct { pthread_t me; atomic_uint n; } others;

static void count_others(void *arg)
{
    others *o = arg;
    if (!pthread_equal(pthread_self(), o->me)) atomic_fetch_add(&o->n, 1u);
}

static unsigned tries(stm_fs *fs) { return stm_fs_timer_counts_for_test(fs).tries; }
static unsigned earlies(stm_fs *fs) { return stm_fs_timer_counts_for_test(fs).early; }

/* Whether the timer has made so many commits before the wait is over. */
static bool commits_come(stm_fs *fs, unsigned n)
{
    const uint64_t end = now_ms() + WAIT_MS;
    while (stm_fs_timer_counts_for_test(fs).commits < n) {
        if (now_ms() > end) return false;
        usleep(500);
    }
    return true;
}

/* Whether every change is in a commit before the wait is over. */
static bool settles(stm_fs *fs)
{
    const uint64_t end = now_ms() + WAIT_MS;
    while (stm_fs_is_dirty_for_test(fs)) {
        if (now_ms() > end) return false;
        usleep(5 * 1000);
    }
    return true;
}

static stm_fs *cut_the_power(stm_fs *fs)
{
    stm_fs_mark_wedged(fs);
    (void)stm_fs_unmount(fs);
    stm_fs_mount_opts mopts = rw_mount_opts();
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    return fs;
}

/* A pool whose fixture is committed, down to what a commit's frees leave the next. */
static stm_fs *cleaned(stm_fs *fs)
{
    for (int i = 0; i < 4; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(!stm_fs_is_dirty_for_test(fs));
    return fs;
}

static stm_fs *clean_fs(const char *name, uint64_t *dir) { return cleaned(reuse_fs(name, dir)); }

/* The same with so much room, `meta_mb` of it for metadata. */
static stm_fs *clean_fs_of(const char *name, unsigned mb, unsigned meta_mb, uint64_t *dir)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes    = UINT64_C(1048576) * mb;
    fopts.bootstrap_size_bytes = UINT64_C(1048576) * meta_mb;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    STM_ASSERT_OK(raw_inode_alloc(fs, 1, (uint32_t)S_IFDIR | 0755u, 0, 0, dir));
    return cleaned(fs);
}

static uint64_t new_file(stm_fs *fs, uint64_t dir, const char *name)
{
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)name, (uint8_t)strlen(name),
                                     0644u, 0, 0, &ino));
    return ino;
}

static uint8_t g_big[40 * 1024], g_back[40 * 1024];

static void fill(uint8_t salt)
{
    for (size_t i = 0; i < sizeof g_big; i++) g_big[i] = (uint8_t)(i * 7u + i / 251u + salt);
}

static void expect_file(stm_fs *fs, uint64_t dir, const uint8_t *name, uint8_t len, uint64_t want)
{
    uint64_t ino = 0;
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, 1, dir, name, len, &ino));
    STM_ASSERT_EQ(ino, want);
    STM_ASSERT_OK(stm_fs_read(fs, 1, ino, 0, g_back, sizeof g_back, &got));
    STM_ASSERT_EQ(got, sizeof g_big);
    STM_ASSERT(memcmp(g_back, g_big, sizeof g_big) == 0);
}

/* The control of the test below, and what the timer is for. */
STM_TEST(commit_timer_off_a_cut_loses_what_nobody_synced) {
    uint64_t dir = 0, ino = 0;
    stm_fs *fs = clean_fs("ct_off", &dir);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT(stm_fs_has_commit_timer_for_test(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT(!stm_fs_has_commit_timer_for_test(fs));
    ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    usleep(5 * INTERVAL * 1000);
    STM_ASSERT(stm_fs_is_dirty_for_test(fs));
    fs = cut_the_power(fs);
    STM_ASSERT_EQ(stm_fs_lookup(fs, 1, dir, N("f"), &ino), STM_ENOENT);
    reuse_fs_done(fs);
}

STM_TEST(commit_timer_saves_what_nobody_synced) {
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_saves", &dir);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    fill(1);
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT(settles(fs));
    fs = cut_the_power(fs);
    expect_file(fs, dir, N("f"), ino);
    reuse_fs_done(fs);
}

/* It was there before the timer: the timer still counts from it. */
STM_TEST(commit_timer_takes_a_change_older_than_itself) {
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_older", &dir);
    fill(2);
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT(settles(fs));
    fs = cut_the_power(fs);
    expect_file(fs, dir, N("f"), ino);
    reuse_fs_done(fs);
}

/* An idle pool is not written to, nor one that is only read; and a change that a sync
 * has taken needs no commit of the timer's. */
STM_TEST(commit_timer_leaves_an_idle_pool_alone) {
    uint64_t dir = 0;
    atomic_uint commits = 0;
    stm_fs *fs = clean_fs("ct_idle", &dir);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    fill(3);
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    stm_fs_set_uncounted_hook_for_test(fs, count_one, &commits);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    const uint64_t gen = gen_of(fs);
    for (int i = 0; i < 50; i++) {
        size_t got = 0;
        STM_ASSERT_OK(stm_fs_read(fs, 1, ino, 0, g_back, sizeof g_back, &got));
        usleep(INTERVAL * 1000 / 5);
    }
    STM_ASSERT_EQ(atomic_load(&commits), 0u);
    STM_ASSERT_EQ(gen_of(fs), gen);

    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, NEVER));
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, "x", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(!stm_fs_is_dirty_for_test(fs));
    STM_ASSERT_EQ(atomic_load(&commits), 1u);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    stm_fs_set_uncounted_hook_for_test(fs, NULL, NULL);
    reuse_fs_done(fs);
}

/* A read of cold bytes notes the read in the file's record. That note joins the next
 * commit and is worth none of its own. */
STM_TEST(commit_timer_starts_no_commit_for_a_read) {
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_cold", &dir);
    fill(7);
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, 1, ino));
    uint64_t gen;
    int rounds = 0;
    do {
        gen = gen_of(fs);
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT(++rounds < 20);
    } while (gen_of(fs) != gen);
    expect_file(fs, dir, N("f"), ino);
    STM_ASSERT(!stm_fs_is_dirty_for_test(fs));
    /* There was a note, or this asked nothing. */
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(gen_of(fs) != gen);
    reuse_fs_done(fs);
}

/* The time counts from the oldest change, so changes that never pause put no commit off.
 * The writer commits too, when its changes fill the epoch: those do not count. */
STM_TEST(commit_timer_is_not_put_off_by_a_steady_writer) {
    uint64_t dir = 0;
    others o = { .me = pthread_self() };
    stm_fs *fs = clean_fs("ct_steady", &dir);
    stm_fs_set_uncounted_hook_for_test(fs, count_others, &o);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 5 * INTERVAL));
    const uint64_t ino = new_file(fs, dir, "log");
    const uint64_t end = now_ms() + WAIT_MS;
    uint32_t mode = 0600u;
    while (atomic_load(&o.n) < 3u && now_ms() < end) {
        STM_ASSERT_OK(stm_fs_chmod(fs, 1, ino, mode ^= 0044u));
        usleep(1000);
    }
    STM_ASSERT(atomic_load(&o.n) >= 3u);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT_EQ(earlies(fs), 0u);                     /* by the clock, all of them */
    stm_fs_set_uncounted_hook_for_test(fs, NULL, NULL);
    reuse_fs_done(fs);
}

/* What a commit would write, something marked. Each change alone, on a pool whose commits
 * have come to rest; that a commit wrote is told by the pool's generation, which a commit
 * without anything to write leaves. */
typedef struct { stm_fs *fs; uint64_t dir, ino, sub, snap, ds; } place;
typedef struct { const char *name; stm_status (*run)(place *p); } change;

static stm_status c_create(place *p)
{
    return stm_fs_create_file(p->fs, 1, p->dir, N("a"), 0644u, 0, 0, &p->ino);
}
static stm_status c_inline(place *p) { return stm_fs_write(p->fs, 1, p->ino, 0, "abc", 3); }
static stm_status c_buffered(place *p)
{
    return stm_fs_write(p->fs, 1, p->ino, 0, g_big, sizeof g_big);
}
static stm_status c_over(place *p) { return stm_fs_write(p->fs, 1, p->ino, 5000, "abc", 3); }
static stm_status c_direct(place *p)
{
    static uint8_t mb[1024 * 1024];
    return stm_fs_write(p->fs, 1, p->ino, 1024 * 1024, mb, sizeof mb);
}
static stm_status c_punch(place *p)
{
    return stm_fs_fallocate(p->fs, 1, p->ino, 1024 * 1024, 1024 * 1024,
                            STM_FS_FALLOC_FL_PUNCH_HOLE | STM_FS_FALLOC_FL_KEEP_SIZE);
}
static stm_status c_truncate(place *p) { return stm_fs_truncate(p->fs, 1, p->ino, 10000); }
static stm_status c_chmod(place *p) { return stm_fs_chmod(p->fs, 1, p->ino, 0600u); }
static stm_status c_chown(place *p) { return stm_fs_chown(p->fs, 1, p->ino, 5u, 6u); }
static stm_status c_utimens(place *p)
{
    return stm_fs_utimens(p->fs, 1, p->ino, 5, 0, 6, 0, 7, 0);
}
static stm_status c_setxattr(place *p)
{
    return stm_fs_setxattr(p->fs, 1, p->ino, N("user.x"), N("value"), 0, NULL);
}
static stm_status c_removexattr(place *p)
{
    return stm_fs_removexattr(p->fs, 1, p->ino, N("user.x"));
}
static stm_status c_mkdir(place *p)
{
    return stm_fs_mkdir(p->fs, 1, p->dir, N("d"), 0755u, 0, 0, &p->sub);
}
static stm_status c_link(place *p)
{
    return stm_fs_link(p->fs, 1, p->dir, N("a"), p->sub, N("b"));
}
static stm_status c_rename(place *p)
{
    return stm_fs_rename(p->fs, 1, p->sub, N("b"), p->dir, N("c"), 0);
}
static stm_status c_symlink(place *p)
{
    uint64_t ino = 0;
    return stm_fs_symlink(p->fs, 1, p->dir, N("s"), (const uint8_t *)"a", 1, 0, 0, &ino);
}
static stm_status c_unlink(place *p) { return stm_fs_unlink(p->fs, 1, p->dir, N("c")); }
static stm_status c_rmdir(place *p) { return stm_fs_rmdir(p->fs, 1, p->dir, N("d")); }
static stm_status c_reflink(place *p)
{
    uint64_t ino = 0;
    stm_status s = stm_fs_create_file(p->fs, 1, p->dir, N("r"), 0644u, 0, 0, &ino);
    return s != STM_OK ? s : stm_fs_reflink(p->fs, 1, p->ino, 1, ino);
}
static stm_status c_cold(place *p) { return stm_fs_migrate_to_cold(p->fs, 1, p->ino); }
static stm_status c_snapshot(place *p)
{
    return stm_fs_create_snapshot(p->fs, 1, "s1", 2, &p->snap);
}
static stm_status c_hold(place *p) { return stm_fs_hold_snapshot(p->fs, p->snap); }
static stm_status c_release(place *p) { return stm_fs_release_snapshot(p->fs, p->snap); }
static stm_status c_mark(place *p)
{
    bool changed = false;
    return stm_fs_mark_snapshot_compromised(p->fs, 1, p->snap, &changed);
}
static stm_status c_unlink_shared(place *p) { return stm_fs_unlink(p->fs, 1, p->dir, N("a")); }
static stm_status c_delete_snapshot(place *p)
{
    size_t freed = 0;
    return stm_fs_delete_snapshot(p->fs, p->snap, &freed);
}
static stm_status c_dataset(place *p) { return stm_fs_create_dataset(p->fs, 1, "ds", &p->ds); }
static stm_status c_dataset_root(place *p)
{
    uint64_t root = 0;
    return stm_fs_init_dataset_root(p->fs, p->ds, 0755u, 0, 0, &root);
}
static stm_status c_property(place *p)
{
    return stm_fs_set_dataset_property(p->fs, p->ds, STM_PROP_QUOTA, 1u << 20);
}
static stm_status c_clear_property(place *p)
{
    return stm_fs_clear_dataset_property(p->fs, p->ds, STM_PROP_QUOTA);
}
static stm_status c_destroy(place *p)
{
    stm_fs_destroy_report r;
    return stm_fs_destroy_dataset(p->fs, p->ds, &r);
}

static const change CHANGES[] = {
    { "create", c_create }, { "inline", c_inline }, { "buffered", c_buffered },
    { "over", c_over }, { "direct", c_direct }, { "punch", c_punch },
    { "truncate", c_truncate }, { "chmod", c_chmod }, { "chown", c_chown },
    { "utimens", c_utimens }, { "setxattr", c_setxattr }, { "removexattr", c_removexattr },
    { "mkdir", c_mkdir }, { "link", c_link }, { "rename", c_rename },
    { "symlink", c_symlink }, { "unlink", c_unlink }, { "rmdir", c_rmdir },
    { "reflink", c_reflink }, { "cold", c_cold }, { "snapshot", c_snapshot },
    { "hold", c_hold }, { "release", c_release }, { "mark", c_mark },
    { "unlink_shared", c_unlink_shared }, { "delete_snapshot", c_delete_snapshot },
    { "dataset", c_dataset }, { "dataset_root", c_dataset_root },
    { "property", c_property }, { "clear_property", c_clear_property },
    { "destroy", c_destroy },
};

STM_TEST(commit_timer_knows_of_every_kind_of_change) {
    place p = { 0 };
    unsigned wrote = 0;
    p.fs = clean_fs("ct_kinds", &p.dir);
    for (size_t i = 0; i < sizeof CHANGES / sizeof CHANGES[0]; i++) {
        /* What a commit frees the next one gives back, which is no change of anybody's. */
        uint64_t gen;
        int rounds = 0;
        do {
            gen = gen_of(p.fs);
            STM_ASSERT_OK(stm_fs_commit(p.fs));
            STM_ASSERT(++rounds < 20);
        } while (gen_of(p.fs) != gen);
        STM_ASSERT(!stm_fs_is_dirty_for_test(p.fs));

        const stm_status s = CHANGES[i].run(&p);
        if (s != STM_OK) fprintf(stderr, "  %s answered %d\n", CHANGES[i].name, (int)s);
        STM_ASSERT_OK(s);
        const bool marked = stm_fs_is_dirty_for_test(p.fs);
        gen = gen_of(p.fs);
        STM_ASSERT_OK(stm_fs_commit(p.fs));
        const bool writes = gen_of(p.fs) != gen;
        if (writes) wrote++;
        if (writes && !marked)
            fprintf(stderr, "  %s: a commit wrote what nothing had marked\n", CHANGES[i].name);
        STM_ASSERT(marked || !writes);
    }
    /* Most of them left the next commit something, or this asked nothing. */
    STM_ASSERT(wrote >= 25u);
    reuse_fs_done(p.fs);
}

typedef struct { atomic_uint asked, held; atomic_bool go; } door;

static void at_the_door(bool locked, void *arg)
{
    door *d = arg;
    if (!locked) {
        atomic_fetch_add(&d->asked, 1u);
        return;
    }
    atomic_fetch_add(&d->held, 1u);
    const uint64_t end = now_ms() + WAIT_MS;
    while (!atomic_load(&d->go) && now_ms() < end) usleep(1000);
}

static bool comes(atomic_uint *n, unsigned least)
{
    const uint64_t end = now_ms() + WAIT_MS;
    while (atomic_load(n) < least) {
        if (now_ms() > end) return false;
        usleep(1000);
    }
    return true;
}

/* Holds the timer's thread before a write of the device's, and once before its commit's
 * lock. */
typedef struct { pthread_t me; atomic_uint at_write, at_lock; atomic_bool writes, lock; } gate;

static void stays_until(atomic_uint *here, atomic_bool *open)
{
    atomic_fetch_add(here, 1u);
    const uint64_t end = now_ms() + WAIT_MS;
    while (!atomic_load(open) && now_ms() < end) usleep(1000);
}

static void at_a_write(void *arg, bool is_write, uint64_t offset, size_t len)
{
    gate *g = arg;
    (void)offset; (void)len;
    if (is_write && !pthread_equal(pthread_self(), g->me) && !atomic_load(&g->writes))
        stays_until(&g->at_write, &g->writes);
}

static void before_the_lock(bool locked, void *arg)
{
    gate *g = arg;
    if (!locked && !pthread_equal(pthread_self(), g->me)) stays_until(&g->at_lock, &g->lock);
}

/* A file without buffered bytes is read while the device takes the timer's writes: those
 * of the files' own drains, beside which a file is made too, and those of the drain that
 * shuts writers out. */
STM_TEST(commit_timer_lets_reads_go_on) {
    uint64_t dir = 0;
    gate g = { .me = pthread_self() };
    stm_fs *fs = clean_fs("ct_reads", &dir);
    fill(4);
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT_OK(stm_fs_commit(fs));
    const stm_bdev_io_observer o = { at_a_write, &g };
    stm_bdev_set_io_observer_for_test(stm_fs_bdev_for_test(fs), &o);
    stm_fs_set_pressure_hook_for_test(fs, before_the_lock, &g);
    const uint64_t first = new_file(fs, dir, "first"), second = new_file(fs, dir, "second");
    STM_ASSERT_OK(stm_fs_write(fs, 1, first, 0, g_big, sizeof g_big));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));

    STM_ASSERT(comes(&g.at_write, 1u));
    STM_ASSERT_EQ(atomic_load(&g.at_lock), 0u);
    uint64_t began = now_ms();
    expect_file(fs, dir, N("f"), ino);
    (void)new_file(fs, dir, "beside");
    /* Shut out, either would have ended with the gate's own wait. */
    STM_ASSERT(now_ms() - began < WAIT_MS / 2);

    atomic_store(&g.writes, true);
    STM_ASSERT(comes(&g.at_lock, 1u));
    STM_ASSERT_OK(stm_fs_write(fs, 1, second, 0, g_big, sizeof g_big));
    const unsigned so_far = atomic_load(&g.at_write);
    atomic_store(&g.writes, false);
    atomic_store(&g.lock, true);
    STM_ASSERT(comes(&g.at_write, so_far + 1u));
    began = now_ms();
    expect_file(fs, dir, N("f"), ino);
    STM_ASSERT(now_ms() - began < WAIT_MS / 2);
    STM_ASSERT(stm_fs_is_dirty_for_test(fs));
    atomic_store(&g.writes, true);
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    stm_bdev_set_io_observer_for_test(stm_fs_bdev_for_test(fs), NULL);
    expect_file(fs, dir, N("second"), second);
    reuse_fs_done(fs);
}

static void *open_the_door(void *arg)
{
    door *d = arg;
    usleep(200 * 1000);
    atomic_store(&d->go, true);
    return NULL;
}

/* The unmount waits for a commit of the timer's that runs, and ends the thread. */
STM_TEST(commit_timer_ends_with_the_mount) {
    uint64_t dir = 0;
    door d = { 0 };
    pthread_t opener;
    stm_fs *fs = clean_fs("ct_unmount", &dir);
    fill(5);
    stm_fs_set_pressure_hook_for_test(fs, at_the_door, &d);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT(comes(&d.held, 1u));
    STM_ASSERT_EQ(pthread_create(&opener, NULL, open_the_door, &d), 0);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    STM_ASSERT_EQ(pthread_join(opener, NULL), 0);
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    expect_file(fs, dir, N("f"), ino);
    /* And with one that waits, for a change or for its time. */
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, NEVER));
    (void)new_file(fs, dir, "g");
    const uint64_t began = now_ms();
    reuse_fs_done(fs);
    STM_ASSERT(now_ms() - began < WAIT_MS);
}

/* How many tries fit into so many intervals: at 1, 2, 4, 8, 16, 32, 48 .. */
static unsigned most_tries(uint64_t intervals)
{
    unsigned n = 0;
    for (uint64_t at = 1, wait = 1; at <= intervals; at += wait, wait = wait < 16u ? 2u * wait : 16u) n++;
    return n;
}

/* A drain that fails is no end: the timer tries again, less and less often, and saves
 * when it can. Nobody is shut out for it: room is not what the device wants. */
STM_TEST(commit_timer_tries_a_failed_drain_again) {
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_drain", &dir);
    fill(6);
    /* The write alone is the change: the file's making could be saved before it. */
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_fail_drains_for_test(fs, STM_EIO);
    const uint64_t began = now_ms();
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    usleep(30 * INTERVAL * 1000);
    const unsigned n = tries(fs);
    STM_ASSERT(n <= most_tries((now_ms() - began) / INTERVAL));
    const uint64_t end = now_ms() + WAIT_MS;
    while (tries(fs) < 3u && now_ms() < end) usleep(1000);
    STM_ASSERT(tries(fs) >= 3u);
    STM_ASSERT(stm_fs_is_dirty_for_test(fs));
    STM_ASSERT_EQ(stm_fs_timer_counts_for_test(fs).shut_out, 0u);
    stm_fs_fail_drains_for_test(fs, STM_OK);
    STM_ASSERT(settles(fs));
    fs = cut_the_power(fs);
    expect_file(fs, dir, N("f"), ino);
    reuse_fs_done(fs);
}

/* The waits stop to grow: doubled for ever, the fifteenth try would come after 160 s. */
STM_TEST(commit_timer_never_waits_longer_than_sixteen_intervals) {
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_most", &dir);
    stm_fs_fail_drains_for_test(fs, STM_EIO);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL / 10));
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    const uint64_t end = now_ms() + WAIT_MS;
    while (tries(fs) < 15u && now_ms() < end) usleep(1000);
    STM_ASSERT(tries(fs) >= 15u);
    stm_fs_fail_drains_for_test(fs, STM_OK);
    STM_ASSERT(settles(fs));
    reuse_fs_done(fs);
}

/* Once anybody's commit has taken what the timer failed for, the next change waits one
 * interval and not what is left of the long one. A machine that stalls spoils a try, so it
 * has some. */
STM_TEST(commit_timer_forgets_a_failure_that_a_sync_ended) {
    uint64_t dir = 0;
    bool soon = false;
    stm_fs *fs = clean_fs("ct_heals", &dir);
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    for (int i = 0; i < 10 && !soon; i++) {
        const unsigned before = tries(fs);
        stm_fs_fail_drains_for_test(fs, STM_EIO);
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
        const uint64_t end = now_ms() + WAIT_MS;    /* the next is 8 intervals off */
        while (tries(fs) < before + 4u && now_ms() < end) usleep(1000);
        STM_ASSERT(tries(fs) >= before + 4u);
        usleep(50 * 1000);
        stm_fs_fail_drains_for_test(fs, STM_OK);
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, "x", 1));
        const uint64_t began = now_ms();
        STM_ASSERT(settles(fs));
        soon = now_ms() - began < 5u * INTERVAL;
    }
    STM_ASSERT(soon);
    reuse_fs_done(fs);
}

/* The commit that makes room has come, and the drains that wait for it go as `then`. */
typedef struct { stm_fs *fs; stm_status then; } room;

static void room_is_made(bool locked, void *arg)
{
    const room *r = arg;
    if (!locked) stm_fs_fail_drains_for_test(r->fs, r->then);
}

/* A pool where a commit gives an old file's room back. */
static void leave_room(stm_fs *fs, uint64_t dir)
{
    const uint64_t old = new_file(fs, dir, "old");
    STM_ASSERT_OK(stm_fs_write(fs, 1, old, 0, g_big, sizeof g_big));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, N("old")));
}

/* Where the bytes of a file find no room until a commit gives some back, the timer's own
 * try makes it, as a sync's does. Every other file is drained before anybody is shut out. */
STM_TEST(commit_timer_makes_the_room_its_drain_needs) {
    enum { MANY = 24 };
    uint64_t dir = 0, ino = 0;
    char who[16] = "";
    stm_fs *fs = clean_fs("ct_room", &dir);
    room r = { fs, STM_OK };
    fill(8);
    leave_room(fs, dir);
    /* The one without room is the first in the timer's way. */
    uint32_t first = STM_DIRTY_BUFFER_PARTS;
    for (int i = 0; i < MANY; i++) {
        char name[16];
        (void)snprintf(name, sizeof name, "m%d", i);
        const uint64_t it = new_file(fs, dir, name);
        const uint32_t part = stm_dirty_buffer_part_for_test(1, it);
        STM_ASSERT_OK(stm_fs_write(fs, 1, it, 0, g_big, sizeof g_big));
        if (part >= first) continue;
        first = part;
        ino = it;
        memcpy(who, name, sizeof who);
    }
    stm_fs_set_reclaim_hook_for_test(fs, room_is_made, &r);
    stm_fs_fail_drains_of_for_test(fs, ino, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT_EQ(tries(fs), 1u);
    STM_ASSERT_EQ(stm_fs_timer_counts_for_test(fs).shut_out, 1u);
    STM_ASSERT_EQ(stm_fs_timer_counts_for_test(fs).left, 1u);
    stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
    fs = cut_the_power(fs);
    expect_file(fs, dir, (const uint8_t *)who, (uint8_t)strlen(who), ino);
    reuse_fs_done(fs);
}

/* Bytes that a drain of the timer's has to drop are reported by those who are asked, as
 * if a sync had dropped them: the commit before the machine ends, and the file's fsync. On
 * both ways, the second through the commit that makes room. */
STM_TEST(commit_timer_leaves_its_losses_to_be_reported) {
    for (int way = 0; way < 2; way++) {
        uint64_t dir = 0;
        stm_fs *fs = clean_fs("ct_lost", &dir);
        room r = { fs, STM_ECORRUPT };
        fill(9);
        if (way == 1) leave_room(fs, dir);
        const uint64_t ino = new_file(fs, dir, "f");
        struct stm_inode_value iv = {0};
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
        STM_ASSERT_OK(stm_fs_stat(fs, 1, ino, &iv));
        stm_fs_set_reclaim_hook_for_test(fs, way == 1 ? room_is_made : NULL, &r);
        stm_fs_fail_drains_for_test(fs, way == 1 ? STM_ENOSPC : STM_ECORRUPT);
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
        STM_ASSERT(settles(fs));
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
        STM_ASSERT_EQ(stm_fs_timer_counts_for_test(fs).shut_out, (unsigned)way);
        stm_fs_fail_drains_for_test(fs, STM_OK);
        stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
        STM_ASSERT_EQ(stm_fs_commit_all(fs), STM_EIO);
        STM_ASSERT_OK(stm_fs_commit_all(fs));
        const uint64_t gen = stm_load_le64(iv.si_gen);
        STM_ASSERT_EQ(stm_fs_fsync(fs, 1, ino, &gen), STM_EIO);
        STM_ASSERT_OK(stm_fs_fsync(fs, 1, ino, &gen));
        reuse_fs_done(fs);
    }
}

/* However many files there are, and in one part of the buffer's table: each is drained by
 * itself, and none is left for the drain that shuts writers out. */
STM_TEST(commit_timer_drains_every_file_by_itself) {
    enum { MANY = 20, MOST = 10000 };
    static uint64_t made[MOST];
    unsigned in[STM_DIRTY_BUFFER_PARTS] = { 0 }, part = 0;
    int n = 0;
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_many", &dir);
    while (in[part] < MANY && n < MOST) {
        char name[16];
        (void)snprintf(name, sizeof name, "m%d", n);
        made[n] = new_file(fs, dir, name);
        part = stm_dirty_buffer_part_for_test(1, made[n++]);
        in[part]++;
    }
    STM_ASSERT_EQ(in[part], (unsigned)MANY);
    for (int i = 0; i < n; i++)
        if (stm_dirty_buffer_part_for_test(1, made[i]) == part)
            STM_ASSERT_OK(stm_fs_write(fs, 1, made[i], 0, g_big, 5000));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT(stm_fs_timer_counts_for_test(fs).commits >= 1u);
    STM_ASSERT_EQ(stm_fs_timer_counts_for_test(fs).left, 0u);
    reuse_fs_done(fs);
}

/* Commits for room by the test's own thread, and what the timer made. */
typedef struct { pthread_t me; unsigned mine; atomic_uint timers; } rooms;

static void a_room_is_made(void *arg)
{
    rooms *r = arg;
    if (pthread_equal(pthread_self(), r->me)) r->mine++;
    else atomic_fetch_add(&r->timers, 1u);
}

static void new_buffered(stm_fs *fs, uint64_t dir, int n)
{
    char name[16];
    (void)snprintf(name, sizeof name, "b%d", n);
    const uint64_t ino = new_file(fs, dir, name);
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, 5000));
}

/* Files until the changes need so much room that the epoch's commit is due at once; `made`
 * counts all of them. */
static int until_early(stm_fs *fs, uint64_t dir, int *made)
{
    const int was = *made;
    const unsigned e = earlies(fs);
    while (earlies(fs) == e && *made < was + 6000) new_buffered(fs, dir, (*made)++);
    STM_ASSERT_EQ(earlies(fs), e + 1u);
    return *made - was;
}

/* Changes that need much of the epoch's room have it committed long before its time, so no
 * op finds the room gone and makes some with everybody shut out. Without the timer the same
 * changes come to that. */
STM_TEST(commit_timer_comes_early_when_the_room_goes) {
    enum { ROUNDS = 6 };
    int each = 0;
    fill(10);
    for (int on = 1; on >= 0; on--) {
        uint64_t dir = 0;
        int n = 0;
        stm_fs *fs = clean_fs_of("ct_early", 128, 24, &dir);
        rooms r = { .me = pthread_self() };
        stm_fs_set_pressed_hook_for_test(fs, a_room_is_made, &r);
        if (on) STM_ASSERT_OK(stm_fs_set_commit_interval(fs, NEVER));
        for (unsigned i = 0; on && i < ROUNDS; i++) {
            STM_ASSERT(until_early(fs, dir, &n) > 2);   /* not for each change */
            /* What came behind the claim that was too much may be the next epoch's. */
            STM_ASSERT(commits_come(fs, i + 1u));
            each = n;
        }
        while (n < each) new_buffered(fs, dir, n++);
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
        STM_ASSERT_EQ(atomic_load(&r.timers), on ? (unsigned)ROUNDS : 0u);
        if (on) STM_ASSERT_EQ(r.mine, 0u);
        else    STM_ASSERT(r.mine > 0u);
        stm_fs_set_pressed_hook_for_test(fs, NULL, NULL);
        reuse_fs_done(fs);
    }
}

/* It is half way from what an epoch without a change needs, for the deletes, to
 * what there is as the epoch begins: in a pool of any size, and as it fills. */
STM_TEST(commit_timer_comes_half_way_to_the_end_of_the_room) {
    static const unsigned meta_mb[] = { 24, 60 };
    fill(15);
    for (int i = 0; i < 2; i++) {
        uint64_t dir = 0, avail = 0, first = 0;
        int n = 0;
        stm_fs *fs = clean_fs_of("ct_part", 2u * meta_mb[i] + 100u, meta_mb[i], &dir);
        for (int k = 0; k < 3; k++) {
            const uint64_t none = stm_fs_admit_need_for_test(fs, &avail);
            STM_ASSERT(avail > none);
            const uint64_t part = none + (avail - none) / 2u;
            STM_ASSERT(until_early(fs, dir, &n) > 1);
            const uint64_t need = stm_fs_admit_need_for_test(fs, &avail);
            /* The last file's claims took it there. */
            STM_ASSERT(need > part && need - part <= 16u);
            if (k == 0) first = part;
            if (i == 0 && k == 2) STM_ASSERT(part + 32u < first);
            /* Empty ones: a write in a build for tests looks at every extent there is. */
            for (int j = 0; i == 0 && j < 1000; j++) {
                char name[16];
                (void)snprintf(name, sizeof name, "m%d", 1000 * k + j);
                (void)new_file(fs, dir, name);
            }
            for (int j = 0; j < 4; j++) STM_ASSERT_OK(stm_fs_commit(fs));
        }
        reuse_fs_done(fs);
    }
}

/* A pool with little room has an epoch full after few changes, and no commit before that:
 * an op that is refused makes the room. */
STM_TEST(commit_timer_does_not_come_early_in_a_small_pool) {
    uint64_t dir = 0;
    rooms r = { .me = pthread_self() };
    stm_fs *fs = clean_fs("ct_small", &dir);
    fill(16);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, NEVER));
    stm_fs_set_pressed_hook_for_test(fs, a_room_is_made, &r);
    for (int n = 0; r.mine < 2u && n < 2000; n++) new_buffered(fs, dir, n);
    STM_ASSERT_EQ(r.mine, 2u);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT_EQ(earlies(fs), 0u);
    STM_ASSERT_EQ(atomic_load(&r.timers), 0u);
    stm_fs_set_pressed_hook_for_test(fs, NULL, NULL);
    reuse_fs_done(fs);
}

/* Where the pool has much room for metadata, it is 128 MiB of nodes and no share of it: one
 * commit writes no more, whatever the pool's size. */
STM_TEST(commit_timer_comes_as_early_in_a_large_pool) {
    enum { NODES = 8192 };
    uint64_t dir = 0, avail = 0;
    int n = 0;
    stm_fs *fs = clean_fs_of("ct_large", 700, 340, &dir);
    fill(14);
    const uint64_t none = stm_fs_admit_need_for_test(fs, &avail);
    STM_ASSERT((avail - none) / 2u > NODES + NODES / 4u);
    (void)until_early(fs, dir, &n);
    const uint64_t need = stm_fs_admit_need_for_test(fs, &avail);
    STM_ASSERT(need > none + NODES && need - none <= NODES + 16u);
    reuse_fs_done(fs);
}

/* A commit that failed is not hurried by a change that needs the room: the waits are what
 * they are without it. */
STM_TEST(commit_timer_that_failed_is_not_early) {
    uint64_t dir = 0;
    int n = 0;
    stm_fs *fs = clean_fs_of("ct_eager", 128, 24, &dir);
    fill(11);
    stm_fs_fail_drains_for_test(fs, STM_EIO);
    const uint64_t began = now_ms();
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    (void)until_early(fs, dir, &n);
    usleep(20 * INTERVAL * 1000);
    /* One more, for the first try may come early. */
    STM_ASSERT(tries(fs) <= most_tries((now_ms() - began) / INTERVAL) + 1u);
    STM_ASSERT(tries(fs) >= 1u);
    stm_fs_fail_drains_for_test(fs, STM_OK);
    STM_ASSERT(settles(fs));
    reuse_fs_done(fs);
}

/* Files that come while the timer drains: `come[i]` behind its i-th time through. */
typedef struct {
    stm_fs *fs; uint64_t dir; const int *come; int n_come, made; useconds_t each_us;
    size_t found[16]; int times;
    uint64_t late_dir;                          /* of put_off_a_while's create; 0: dir */
    uint64_t began;                             /* when the timer first drained, in ms */
} comer;

static void more_come(size_t files, void *arg)
{
    comer *c = arg;
    if (c->times < 16) c->found[c->times] = files;
    const int k = c->times++;
    for (int i = 0; k < c->n_come && i < c->come[k]; i++) new_buffered(c->fs, c->dir, c->made++);
    if (c->each_us != 0u) usleep(c->each_us);
}

/* `first` files are there before; 0: as many as make the commit due at once, so that no
 * time enters into it. The pool has the room for them and for all that come. */
static stm_fs_timer_counts drained_while_they_come(comer *c, int before, uint32_t interval)
{
    rooms r = { .me = pthread_self() };
    c->fs = clean_fs_of("ct_again", 256, 40, &c->dir);
    if (before == 0) (void)until_early(c->fs, c->dir, &c->made);
    while (c->made < before) new_buffered(c->fs, c->dir, c->made++);
    STM_ASSERT_EQ(earlies(c->fs), before == 0 ? 1u : 0u);
    const size_t first = (size_t)c->made;
    stm_fs_set_pressed_hook_for_test(c->fs, a_room_is_made, &r);
    stm_fs_set_drained_hook_for_test(c->fs, more_come, c);
    STM_ASSERT_OK(stm_fs_set_commit_interval(c->fs, interval));
    const uint64_t end = now_ms() + WAIT_MS;
    while (stm_fs_timer_counts_for_test(c->fs).commits == 0u && now_ms() < end) usleep(1000);
    STM_ASSERT_OK(stm_fs_set_commit_interval(c->fs, 0));
    const stm_fs_timer_counts n = stm_fs_timer_counts_for_test(c->fs);
    STM_ASSERT_EQ(n.commits, 1u);
    STM_ASSERT_EQ(n.drains, (unsigned)c->times);
    STM_ASSERT_EQ(c->found[0], first);
    /* The timer's own commit, and none that a file which came made for room. */
    STM_ASSERT_EQ(r.mine, 0u);
    STM_ASSERT_EQ(atomic_load(&r.timers), 1u);
    stm_fs_set_drained_hook_for_test(c->fs, NULL, NULL);
    stm_fs_set_pressed_hook_for_test(c->fs, NULL, NULL);
    return n;
}

static const int g_less[] = { 140, 100, 70, 3 };

/* What came while the timer drained is drained beside the others too, until it is little.
 * It is not where nearly as much comes each time: the commit shuts them out then. */
STM_TEST(commit_timer_drains_again_what_came_meanwhile) {
    static const int same[] = { 100, 90, 82, 75, 70, 66 };
    fill(12);
    comer c = { .come = g_less, .n_come = 4 };
    stm_fs_timer_counts n = drained_while_they_come(&c, 0, NEVER);
    STM_ASSERT_EQ(c.times, 5);
    for (int i = 0; i < 4; i++) STM_ASSERT_EQ(c.found[i + 1], (size_t)g_less[i]);
    STM_ASSERT_EQ(n.left, 0u);
    reuse_fs_done(c.fs);

    c = (comer){ .come = same, .n_come = 6 };
    n = drained_while_they_come(&c, 0, NEVER);
    STM_ASSERT_EQ(c.times, 3);
    STM_ASSERT_EQ(c.found[2], 90u);
    STM_ASSERT_EQ(n.left, 82u);
    reuse_fs_done(c.fs);
}

/* However well it catches up, the commit comes once the change has waited its interval. With
 * many files it begins ahead of that, which leaves it the time to go through them again. */
STM_TEST(commit_timer_drains_again_until_its_time) {
    static const int few[] = { 66, 3 };
    fill(13);
    comer c = { .come = g_less, .n_come = 4, .each_us = 10 * INTERVAL * 1000 };
    const stm_fs_timer_counts n = drained_while_they_come(&c, 0, 10 * INTERVAL);
    STM_ASSERT_EQ(c.times, 1);
    STM_ASSERT_EQ(n.left, (unsigned)g_less[0]);
    reuse_fs_done(c.fs);

    /* On a machine that stood still or is slow its time may have come: then once more, with
     * twice the time. */
    bool again = false;
    for (int i = 0; i < 6 && !again; i++) {
        c = (comer){ .come = few, .n_come = 2 };
        (void)drained_while_they_come(&c, 100, (5 * INTERVAL) << i);
        again = c.times > 1;
        reuse_fs_done(c.fs);
    }
    STM_ASSERT(again);
}

/* `first` files at once and `later` ones when four fifths of the interval, `whole` ms, are
 * over: how long after the first the timer began, in ms, reckoned from before it or behind it. */
static uint64_t began_after(int first, int later, unsigned whole, bool from_before)
{
    uint64_t dir = 0;
    int n = 0;
    stm_fs *fs = clean_fs_of("ct_ahead", 256, 40, &dir);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, whole));
    const uint64_t before = now_ms();
    new_buffered(fs, dir, n++);
    const uint64_t behind = now_ms();
    while (n < first) new_buffered(fs, dir, n++);
    while (later > 0 && now_ms() < before + whole / 5u * 4u) usleep(1000);
    while (n < first + later) new_buffered(fs, dir, n++);
    const uint64_t end = now_ms() + WAIT_MS;
    while (tries(fs) == 0u && now_ms() < end) usleep(500);
    const uint64_t took = now_ms() - (from_before ? before : behind);
    STM_ASSERT(tries(fs) > 0u);
    STM_ASSERT_EQ(earlies(fs), 0u);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    reuse_fs_done(fs);
    return took;
}

/* Few files wait their whole interval. With many it begins ahead of that, by a quarter at
 * the most, also where they come in that quarter. */
STM_TEST(commit_timer_begins_ahead_with_many_files) {
    bool ahead = false, late = false;
    fill(18);
    STM_ASSERT(began_after(64, 0, 10 * INTERVAL, true) >= 10 * INTERVAL);
    /* Twice the time with each try, for a slow machine. */
    for (int i = 0; i < 5 && !ahead; i++) {
        const unsigned whole = (10 * INTERVAL) << i;
        const uint64_t took = began_after(100, 0, whole, true);
        STM_ASSERT(took >= whole - whole / 4u);
        ahead = took < whole;
    }
    for (int i = 0; i < 5 && !late; i++)
        late = began_after(1, 100, (10 * INTERVAL) << i, false) < (uint64_t)((10 * INTERVAL) << i);
    STM_ASSERT(ahead && late);
}

/* A drain that fails ahead of the change's time is tried again when that comes, as if the
 * timer had begun then, and not one interval behind the failure. */
STM_TEST(commit_timer_tries_again_at_the_changes_time) {
    bool in_time = false;
    fill(19);
    for (int i = 0; i < 5 && !in_time; i++) {
        const unsigned whole = (10 * INTERVAL) << i;
        uint64_t dir = 0;
        int n = 0;
        stm_fs *fs = clean_fs_of("ct_ahead_fails", 256, 40, &dir);
        stm_fs_fail_drains_for_test(fs, STM_EIO);
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, whole));
        const uint64_t before = now_ms();
        while (n < 100) new_buffered(fs, dir, n++);
        const uint64_t end = now_ms() + WAIT_MS;
        while (tries(fs) == 0u && now_ms() < end) usleep(500);
        const bool ahead = now_ms() < before + whole;
        while (tries(fs) < 2u && now_ms() < end) usleep(500);
        /* The second has begun: no sooner, where the first was ahead. */
        const uint64_t second = now_ms() - before;
        if (ahead) STM_ASSERT(second >= whole);
        in_time = ahead && second < whole + whole / 2u;
        stm_fs_fail_drains_for_test(fs, STM_OK);
        STM_ASSERT(settles(fs));
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
        reuse_fs_done(fs);
    }
    STM_ASSERT(in_time);
}

/* Notes a change while a commit is between its writing and its epoch's end. */
typedef struct { stm_fs *fs; pthread_t t; atomic_bool begun, noted; } noter;

static void *notes_it(void *arg)
{
    noter *n = arg;
    stm_fs_note_change(n->fs);
    atomic_store(&n->noted, true);
    return NULL;
}

static void a_change_comes(void *arg)
{
    noter *n = arg;
    if (atomic_exchange(&n->begun, true)) return;
    STM_ASSERT_EQ(pthread_create(&n->t, NULL, notes_it, n), 0);
    /* It must not end here, so this waits in vain, and only where it does not. */
    for (int i = 0; i < 300 && !atomic_load(&n->noted); i++) usleep(1000);
}

/* A scrub's start that a commit has not taken is in the next one: the end of that commit
 * does not end its mark. */
STM_TEST(commit_timer_keeps_a_change_that_came_beside_a_commit) {
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_note", &dir);
    noter n = { .fs = fs };
    (void)new_file(fs, dir, "f");
    stm_fs_set_uncounted_hook_for_test(fs, a_change_comes, &n);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(atomic_load(&n.begun));
    STM_ASSERT_EQ(pthread_join(n.t, NULL), 0);
    stm_fs_set_uncounted_hook_for_test(fs, NULL, NULL);
    STM_ASSERT(stm_fs_is_dirty_for_test(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(!stm_fs_is_dirty_for_test(fs));
    reuse_fs_done(fs);
}

typedef struct { others o; atomic_bool due; stm_fs *fs; uint64_t until; } slow_sync;

/* The sync's commit is written and its epoch not over yet: the timer's time comes. */
static void holds_up(void *arg)
{
    slow_sync *y = arg;
    count_others(&y->o);
    if (!pthread_equal(pthread_self(), y->o.me)) return;
    const uint64_t end = now_ms() + WAIT_MS;
    while (tries(y->fs) == 0u && now_ms() < end) usleep(1000);
    if (tries(y->fs) == 1u && atomic_load(&y->o.n) == 0u) atomic_store(&y->due, true);
}

/* A sync that runs when the timer's time comes takes the change with it. A machine that
 * stalls between the change and the sync spoils a try, so it has some. */
STM_TEST(commit_timer_leaves_to_a_sync_what_it_takes) {
    bool seen = false;
    for (int i = 0; i < 10 && !seen; i++) {
        uint64_t dir = 0;
        stm_fs *fs = clean_fs("ct_sync", &dir);
        slow_sync y = { .o = { .me = pthread_self() }, .fs = fs };
        stm_fs_set_uncounted_hook_for_test(fs, holds_up, &y);
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 5 * INTERVAL));
        (void)new_file(fs, dir, "f");
        STM_ASSERT_OK(stm_fs_commit(fs));
        /* The stop waits for the try that has begun. */
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
        stm_fs_set_uncounted_hook_for_test(fs, NULL, NULL);
        if (atomic_load(&y.due)) {
            STM_ASSERT_EQ(atomic_load(&y.o.n), 0u);
            seen = true;
        }
        reuse_fs_done(fs);
    }
    STM_ASSERT(seen);
}

/* Holds the pin of the inode that a create has just allocated. */
typedef struct {
    stm_fs *fs; uint64_t dir, child; pthread_t th; atomic_bool held, release; atomic_uint busy;
    const char *name;
} pinner;

static void *pins_it(void *arg)
{
    pinner *p = arg;
    stm_inode_index *x = stm_sync_inode_index(stm_fs_sync_for_test(p->fs));
    stm_inode_handle *h = NULL;
    const bool ok = stm_inode_pin(x, 1, p->child, &h) == STM_OK;
    atomic_store(&p->held, true);
    const uint64_t end = now_ms() + 2u * WAIT_MS;
    while (ok && !atomic_load(&p->release) && now_ms() < end) usleep(1000);
    if (ok) stm_inode_unpin(x, h);
    return NULL;
}

static void has_it_pinned(uint64_t ino, bool busy, void *arg)
{
    pinner *p = arg;
    if (busy) { atomic_fetch_add(&p->busy, 1u); return; }
    if (atomic_load(&p->held)) return;          /* one that the timer's hook makes */
    p->child = ino;
    STM_ASSERT_EQ(pthread_create(&p->th, NULL, pins_it, p), 0);
    while (!atomic_load(&p->held)) usleep(100);
}

static void *creates(void *arg)
{
    pinner *p = arg;
    (void)new_file(p->fs, p->dir, p->name ? p->name : "late");
    return NULL;
}

/* A create that waits for its inode's pin has it allocated and not named. The timer lets
 * it end first, for one interval; then the oldest change has waited long enough. */
STM_TEST(commit_timer_waits_a_little_for_an_inode_without_a_name) {
    bool waited = false;
    for (int i = 0; i < 10 && !waited; i++) {
        uint64_t dir = 0;
        pthread_t maker;
        stm_fs *fs = clean_fs("ct_name", &dir);
        pinner p = { .fs = fs, .dir = dir };
        stm_fs_set_fresh_pin_hook_for_test(fs, has_it_pinned, &p);
        STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 5 * INTERVAL));
        STM_ASSERT_EQ(pthread_create(&maker, NULL, creates, &p), 0);
        STM_ASSERT(comes(&p.busy, 1u));
        const uint64_t end = now_ms() + WAIT_MS;
        while (tries(fs) == 0u && now_ms() < end) usleep(500);
        STM_ASSERT(tries(fs) > 0u);
        usleep(20 * 1000);
        waited = stm_fs_timer_counts_for_test(fs).put_off > 0u && stm_fs_is_dirty_for_test(fs);
        if (i % 2 == 0 && waited) STM_ASSERT(settles(fs));      /* though it goes on */
        atomic_store(&p.release, true);
        STM_ASSERT_EQ(pthread_join(maker, NULL), 0);
        STM_ASSERT_EQ(pthread_join(p.th, NULL), 0);
        stm_fs_set_fresh_pin_hook_for_test(fs, NULL, NULL);
        STM_ASSERT(settles(fs));
        /* And nothing is counted for ever. */
        const unsigned so_far = stm_fs_timer_counts_for_test(fs).put_off;
        (void)new_file(fs, dir, "next");
        STM_ASSERT(settles(fs));
        STM_ASSERT_EQ(stm_fs_timer_counts_for_test(fs).put_off, so_far);
        reuse_fs_done(fs);
    }
    STM_ASSERT(waited);
}

/* Whether a create that has no name yet puts off a commit, which comes all the same.
 * interval 0: of the timer that runs. */
static bool put_off_a_while(comer *c, bool early, uint32_t interval, const char *name)
{
    pthread_t maker;
    pinner p = { .fs = c->fs, .dir = c->late_dir ? c->late_dir : c->dir, .name = name };
    if (early) (void)until_early(c->fs, c->dir, &c->made);
    const stm_fs_timer_counts was = stm_fs_timer_counts_for_test(c->fs);
    stm_fs_set_fresh_pin_hook_for_test(c->fs, has_it_pinned, &p);
    STM_ASSERT_EQ(pthread_create(&maker, NULL, creates, &p), 0);
    STM_ASSERT(comes(&p.busy, 1u));
    if (interval != 0u) STM_ASSERT_OK(stm_fs_set_commit_interval(c->fs, interval));
    STM_ASSERT(commits_come(c->fs, was.commits + 1u));
    const stm_fs_timer_counts n = stm_fs_timer_counts_for_test(c->fs);
    atomic_store(&p.release, true);
    STM_ASSERT_EQ(pthread_join(maker, NULL), 0);
    STM_ASSERT_EQ(pthread_join(p.th, NULL), 0);
    stm_fs_set_fresh_pin_hook_for_test(c->fs, NULL, NULL);
    return n.put_off > was.put_off;
}

/* That interval, or second, counts from when the timer was ready to commit: an early commit
 * is not put off until its time, and one that drained past its time is put off all the same. */
STM_TEST(commit_timer_waits_for_a_name_from_when_it_is_ready) {
    for (int early = 1; early >= 0; early--) {
        bool waited = false;
        for (int i = 0; i < 10 && !waited; i++) {
            comer c = { .each_us = early ? 0u : 4 * INTERVAL * 1000 };
            c.fs = clean_fs_of("ct_ready", 128, 24, &c.dir);
            stm_fs_set_drained_hook_for_test(c.fs, more_come, &c);
            waited = put_off_a_while(&c, early, early ? NEVER : INTERVAL, "late");
            STM_ASSERT_OK(stm_fs_set_commit_interval(c.fs, 0));
            stm_fs_set_drained_hook_for_test(c.fs, NULL, NULL);
            reuse_fs_done(c.fs);
        }
        STM_ASSERT(waited);
    }
}

static void notes_the_first(size_t files, void *arg)
{
    comer *c = arg;
    (void)files;
    if (c->times++ == 0) c->began = now_ms();
}

/* Where the timer begins ahead of the change's time, that interval, or second, counts from
 * that time: no create is given up sooner than by a timer that begins then. */
STM_TEST(commit_timer_waits_for_a_name_from_the_changes_time) {
    bool waited = false;
    fill(20);
    for (int i = 0; i < 5 && !waited; i++) {
        const unsigned whole = (10 * INTERVAL) << i;
        comer c = { 0 };
        c.fs = clean_fs_of("ct_ahead_waits", 256, 40, &c.dir);
        STM_ASSERT_OK(raw_inode_alloc(c.fs, 1, (uint32_t)S_IFDIR | 0755u, 0, 0, &c.late_dir));
        stm_fs_set_drained_hook_for_test(c.fs, notes_the_first, &c);
        const uint64_t before = now_ms();
        while (c.made < 100) new_buffered(c.fs, c.dir, c.made++);
        waited = put_off_a_while(&c, false, whole, "late");
        const uint64_t took = now_ms() - before;
        STM_ASSERT_OK(stm_fs_set_commit_interval(c.fs, 0));
        waited = waited && c.began < before + whole;
        if (waited) STM_ASSERT(took >= whole + (whole < 1000u ? whole : 1000u));
        stm_fs_set_drained_hook_for_test(c.fs, NULL, NULL);
        reuse_fs_done(c.fs);
    }
    STM_ASSERT(waited);
}

typedef struct { atomic_bool on; atomic_uint times; } shut_outs;

static void counts_shut_outs(bool locked, void *arg)
{
    shut_outs *x = arg;
    if (locked && atomic_load(&x->on)) atomic_fetch_add(&x->times, 1u);
}

/* Behind a put-off and a failure the timer drains beside the others again: a device that goes
 * on refusing has nobody shut out for it. */
STM_TEST(commit_timer_drains_beside_the_others_after_a_put_off) {
    uint64_t dir = 0, late = 0;
    int n = 0;
    pthread_t maker;
    shut_outs x = { 0 };
    stm_fs *fs = clean_fs_of("ct_refused", 128, 24, &dir);
    fill(21);
    STM_ASSERT_OK(raw_inode_alloc(fs, 1, (uint32_t)S_IFDIR | 0755u, 0, 0, &late));
    pinner p = { .fs = fs, .dir = late };
    stm_fs_set_pressure_hook_for_test(fs, counts_shut_outs, &x);
    stm_fs_set_fresh_pin_hook_for_test(fs, has_it_pinned, &p);
    STM_ASSERT_EQ(pthread_create(&maker, NULL, creates, &p), 0);
    STM_ASSERT(comes(&p.busy, 1u));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL / 2));
    const uint64_t end = now_ms() + WAIT_MS;
    while (stm_fs_timer_counts_for_test(fs).put_off == 0u && now_ms() < end) usleep(500);
    STM_ASSERT(stm_fs_timer_counts_for_test(fs).put_off > 0u);
    stm_fs_fail_drains_for_test(fs, STM_EIO);
    new_buffered(fs, dir, n++);
    atomic_store(&p.release, true);
    STM_ASSERT_EQ(pthread_join(maker, NULL), 0);
    STM_ASSERT_EQ(pthread_join(p.th, NULL), 0);
    /* The first may have begun before that; the second has failed when the third begins. */
    const unsigned was = tries(fs);
    while (tries(fs) < was + 3u && now_ms() < end) usleep(500);
    atomic_store(&x.on, true);
    while (tries(fs) < was + 6u && now_ms() < end) usleep(500);
    STM_ASSERT(tries(fs) >= was + 6u);
    STM_ASSERT_EQ(atomic_load(&x.times), 0u);
    atomic_store(&x.on, false);
    stm_fs_fail_drains_for_test(fs, STM_OK);
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    stm_fs_set_fresh_pin_hook_for_test(fs, NULL, NULL);
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    reuse_fs_done(fs);
}

/* Each change is waited with anew. */
STM_TEST(commit_timer_waits_for_the_next_name_too) {
    int both = 0;
    for (int i = 0; i < 10 && both == 0; i++) {
        comer c = { 0 };
        c.fs = clean_fs("ct_next", &c.dir);
        STM_ASSERT_OK(stm_fs_set_commit_interval(c.fs, 5 * INTERVAL));
        const bool one = put_off_a_while(&c, false, 0, "one");
        STM_ASSERT(settles(c.fs));
        both += put_off_a_while(&c, false, 0, "two") && one;
        STM_ASSERT_OK(stm_fs_set_commit_interval(c.fs, 0));
        reuse_fs_done(c.fs);
    }
    STM_ASSERT(both > 0);
}

static void takes_a_while(void *arg)
{
    if (((comer *)arg)->times > 0) usleep(2000);
}

/* A drain that began while a create puts the commit off ends where that ends: what is left,
 * here of 300 files that take 2 ms each, is drained by the commit. */
STM_TEST(commit_timer_waits_for_a_name_and_not_for_a_drain) {
    static const int many[] = { 300 };
    bool waited = false;
    fill(17);
    for (int i = 0; i < 10 && !waited; i++) {
        comer c = { .come = many, .n_come = 1, .each_us = 2 * INTERVAL * 1000 };
        c.fs = clean_fs_of("ct_drains", 128, 24, &c.dir);
        /* The create that waits holds its directory. */
        STM_ASSERT_OK(raw_inode_alloc(c.fs, 1, (uint32_t)S_IFDIR | 0755u, 0, 0, &c.late_dir));
        stm_fs_set_drained_hook_for_test(c.fs, more_come, &c);
        stm_fs_set_drains_hook_for_test(c.fs, takes_a_while, &c);
        waited = put_off_a_while(&c, false, INTERVAL, "late");
        STM_ASSERT_OK(stm_fs_set_commit_interval(c.fs, 0));
        STM_ASSERT(c.times > 0);
        if (waited) STM_ASSERT(stm_fs_timer_counts_for_test(c.fs).left > 0u);
        stm_fs_set_drained_hook_for_test(c.fs, NULL, NULL);
        stm_fs_set_drains_hook_for_test(c.fs, NULL, NULL);
        reuse_fs_done(c.fs);
    }
    STM_ASSERT(waited);
}

static void counts_the_nameless(bool locked, void *arg)
{
    pinner *p = arg;
    if (!locked && stm_fs_timer_counts_for_test(p->fs).nameless == 1u)
        atomic_fetch_add(&p->busy, 1u);
}

/* The other create that waits so: its number was somebody's, whose records it takes away,
 * and its span has no room for that. */
STM_TEST(commit_timer_knows_a_create_that_cleans_a_reused_number) {
    uint64_t dir = 0, old = 0, got = 0;
    stm_fs *fs = clean_fs("ct_reused", &dir);
    pinner p = { .fs = fs };
    STM_ASSERT_OK(raw_inode_alloc(fs, 1, (uint32_t)S_IFDIR | 0755u, 0, 0, &old));
    raw_claim(fs, 1, 2, 0);
    STM_ASSERT_OK(stm_dirent_alloc(stm_sync_dirent_index(stm_fs_sync_for_test(fs)), 1, old,
                                   N("ghost"), dir, 0, STM_DT_DIR));
    raw_claim(fs, 1, 1, 0);
    STM_ASSERT_OK(stm_inode_free(stm_sync_inode_index(stm_fs_sync_for_test(fs)), 1, old));

    stm_fs_set_pressure_hook_for_test(fs, counts_the_nameless, &p);
    stm_fs_refuse_span_admissions_for_test(fs, 1u);
    stm_fs_refuse_admissions_for_test(fs, 2u);      /* as it begins, and as it goes on */
    got = new_file(fs, dir, "n");
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_EQ(got, old);
    STM_ASSERT(atomic_load(&p.busy) >= 1u);
    STM_ASSERT_EQ(stm_fs_timer_counts_for_test(fs).nameless, 0u);
    reuse_fs_done(fs);
}

typedef struct { atomic_uint lines; } ear;

static void hears(void *ctx, const char *line)
{
    if (strncmp(line, "periodic-commit: ", 17) == 0) atomic_fetch_add(&((ear *)ctx)->lines, 1u);
}

/* Nobody asked for the commit that fails, so the pool says that it is wedged. Once. */
STM_TEST(commit_timer_says_that_it_wedged_the_pool) {
    uint64_t dir = 0;
    ear e = { 0 };
    stm_fs *fs = clean_fs("ct_wedge", &dir);
    stm_fs_set_event_sink(fs, hears, &e);
    const uint64_t ino = new_file(fs, dir, "f");
    stm_bdev_inject_fail_after(stm_fs_bdev_for_test(fs), 1);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT(comes(&e.lines, 1u));
    STM_ASSERT_EQ(stm_fs_write(fs, 1, ino, 0, "x", 1), STM_EWEDGED);
    STM_ASSERT_EQ(stm_fs_commit(fs), STM_EWEDGED);
    usleep(5 * INTERVAL * 1000);
    STM_ASSERT_EQ(atomic_load(&e.lines), 1u);
    stm_fs_set_event_sink(fs, NULL, &e);
    (void)stm_fs_unmount(fs);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(commit_timer_of_a_read_only_mount_is_none) {
    uint64_t dir = 0;
    stm_fs *fs = clean_fs("ct_ro", &dir);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_fs_mount_opts mopts = rw_mount_opts();
    mopts.read_only = true;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT(!stm_fs_has_commit_timer_for_test(fs));
    STM_ASSERT_EQ(stm_fs_set_commit_interval(NULL, INTERVAL), STM_EINVAL);
    reuse_fs_done(fs);
}

typedef struct { stm_fs *fs; uint64_t dir; unsigned id; atomic_bool *stop; atomic_uint *bad; } hand;

static void *writes_on(void *arg)
{
    hand *h = arg;
    for (unsigned i = 0; !atomic_load(h->stop); i++) {
        char name[32];
        uint64_t ino = 0;
        const int n = snprintf(name, sizeof name, "w%u.%u", h->id, i % 8u);
        stm_status s = stm_fs_lookup(h->fs, 1, h->dir, (const uint8_t *)name, (uint8_t)n, &ino);
        if (s == STM_ENOENT)
            s = stm_fs_create_file(h->fs, 1, h->dir, (const uint8_t *)name, (uint8_t)n,
                                   0644u, 0, 0, &ino);
        if (s == STM_OK) s = stm_fs_write(h->fs, 1, ino, (i % 64u) * 512u, g_big, 3000);
        if (s == STM_OK && i % 5u == 4u)
            s = stm_fs_unlink(h->fs, 1, h->dir, (const uint8_t *)name, (uint8_t)n);
        if (s == STM_OK && h->id == 0u && i < 1000u && i % 16u == 15u) s = stm_fs_commit(h->fs);
        if (s != STM_OK) atomic_fetch_add(h->bad, 1u);
    }
    return NULL;
}

/* Beside writers and a pool with little room, with an interval of 1 ms. One of them syncs
 * at first, and then no more: what a sync has taken is no work for the timer. */
STM_TEST(commit_timer_runs_beside_writers) {
    uint64_t dir = 0;
    atomic_bool stop = false;
    atomic_uint bad = 0;
    hand h[4];
    pthread_t t[4];
    stm_fs *fs = clean_fs("ct_beside", &dir);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 1));
    for (unsigned i = 0; i < 4u; i++) {
        h[i] = (hand){ fs, dir, i, &stop, &bad };
        STM_ASSERT_EQ(pthread_create(&t[i], NULL, writes_on, &h[i]), 0);
    }
    const uint64_t least = now_ms() + 3000u, end = now_ms() + WAIT_MS;
    while ((now_ms() < least || stm_fs_timer_counts_for_test(fs).commits < 11u) && now_ms() < end)
        usleep(10 * 1000);
    atomic_store(&stop, true);
    for (unsigned i = 0; i < 4u; i++) STM_ASSERT_EQ(pthread_join(t[i], NULL), 0);
    STM_ASSERT_EQ(atomic_load(&bad), 0u);
    STM_ASSERT(stm_fs_timer_counts_for_test(fs).commits > 10u);
    STM_ASSERT_EQ(earlies(fs), 0u);                     /* by the clock, all of them */
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    fs = cut_the_power(fs);
    reuse_fs_done(fs);
}

static void *makes_files(void *arg)
{
    hand *h = arg;
    for (unsigned i = 0; !atomic_load(h->stop); i++) {
        char name[32];
        uint64_t ino = 0;
        const int n = snprintf(name, sizeof name, "f%u.%u", h->id, i);
        stm_status s = stm_fs_create_file(h->fs, 1, h->dir, (const uint8_t *)name, (uint8_t)n,
                                          0644u, 0, 0, &ino);
        if (s == STM_OK) s = stm_fs_write(h->fs, 1, ino, 0, g_big, 3000);
        if (s == STM_OK && i % 4u != 0u)
            s = stm_fs_unlink(h->fs, 1, h->dir, (const uint8_t *)name, (uint8_t)n);
        if (s != STM_OK) { atomic_fetch_add(h->bad, 1u); break; }
    }
    return NULL;
}

/* Beside writers whose changes make it come early, and never by the clock. */
STM_TEST(commit_timer_comes_early_beside_writers) {
    uint64_t dir = 0;
    atomic_bool stop = false;
    atomic_uint bad = 0;
    hand h[4];
    pthread_t t[4];
    stm_fs *fs = clean_fs_of("ct_early4", 256, 24, &dir);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, NEVER));
    for (unsigned i = 0; i < 4u; i++) {
        h[i] = (hand){ fs, dir, i, &stop, &bad };
        STM_ASSERT_EQ(pthread_create(&t[i], NULL, makes_files, &h[i]), 0);
    }
    const bool came = commits_come(fs, 8);
    atomic_store(&stop, true);
    for (unsigned i = 0; i < 4u; i++) STM_ASSERT_EQ(pthread_join(t[i], NULL), 0);
    STM_ASSERT(came);
    STM_ASSERT_EQ(atomic_load(&bad), 0u);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    fs = cut_the_power(fs);
    reuse_fs_done(fs);
}

STM_TEST_MAIN("fs_commit_timer")
