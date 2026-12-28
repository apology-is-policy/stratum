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
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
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
static stm_fs *clean_fs(const char *name, uint64_t *dir)
{
    stm_fs *fs = reuse_fs(name, dir);
    for (int i = 0; i < 4; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(!stm_fs_is_dirty_for_test(fs));
    return fs;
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
 * Each is one that asks for room of its own: bytes added to a run that waits do not. */
STM_TEST(commit_timer_is_not_put_off_by_a_steady_writer) {
    uint64_t dir = 0;
    atomic_uint commits = 0;
    stm_fs *fs = clean_fs("ct_steady", &dir);
    stm_fs_set_uncounted_hook_for_test(fs, count_one, &commits);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 5 * INTERVAL));
    const uint64_t ino = new_file(fs, dir, "log");
    const uint64_t end = now_ms() + WAIT_MS;
    uint32_t mode = 0600u;
    while (atomic_load(&commits) < 3u && now_ms() < end) {
        STM_ASSERT_OK(stm_fs_chmod(fs, 1, ino, mode ^= 0044u));
        usleep(1000);
    }
    STM_ASSERT(atomic_load(&commits) >= 3u);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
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

/* A file whose bytes lie in extents is read while the timer's commit runs. */
STM_TEST(commit_timer_lets_reads_go_on) {
    uint64_t dir = 0;
    door d = { 0 };
    stm_fs *fs = clean_fs("ct_reads", &dir);
    fill(4);
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_set_pressure_hook_for_test(fs, at_the_door, &d);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    (void)new_file(fs, dir, "g");
    STM_ASSERT(comes(&d.held, 1u));
    const uint64_t began = now_ms();
    expect_file(fs, dir, N("f"), ino);
    /* Shut out, the read would have ended with the door's own wait. */
    STM_ASSERT(now_ms() - began < WAIT_MS / 2);
    STM_ASSERT(stm_fs_is_dirty_for_test(fs));
    atomic_store(&d.go, true);
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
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

/* A drain that fails is no end: the timer tries again, less and less often, and saves
 * when it can. */
STM_TEST(commit_timer_tries_a_failed_drain_again) {
    uint64_t dir = 0;
    door d = { 0 };
    atomic_store(&d.go, true);
    stm_fs *fs = clean_fs("ct_drain", &dir);
    fill(6);
    stm_fs_set_pressure_hook_for_test(fs, at_the_door, &d);
    stm_fs_fail_drains_for_test(fs, STM_EIO);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    STM_ASSERT(comes(&d.held, 2u));
    /* After 1, 2, 4, 8 and 16 intervals: at most six tries in the first 32. */
    usleep(30 * INTERVAL * 1000);
    STM_ASSERT(atomic_load(&d.held) <= 6u);
    STM_ASSERT(comes(&d.held, 3u));
    STM_ASSERT(stm_fs_is_dirty_for_test(fs));
    stm_fs_fail_drains_for_test(fs, STM_OK);
    STM_ASSERT(settles(fs));
    fs = cut_the_power(fs);
    expect_file(fs, dir, N("f"), ino);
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
        door d = { 0 };
        atomic_store(&d.go, true);
        stm_fs_set_pressure_hook_for_test(fs, at_the_door, &d);
        stm_fs_fail_drains_for_test(fs, STM_EIO);
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
        STM_ASSERT(comes(&d.held, 4u));             /* the next is 8 intervals off */
        usleep(50 * 1000);
        stm_fs_fail_drains_for_test(fs, STM_OK);
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, "x", 1));
        const uint64_t began = now_ms();
        STM_ASSERT(settles(fs));
        soon = now_ms() - began < 5u * INTERVAL;
        stm_fs_set_pressure_hook_for_test(fs, NULL, NULL);
    }
    STM_ASSERT(soon);
    reuse_fs_done(fs);
}

static void room_is_made(bool locked, void *arg)
{
    if (!locked) stm_fs_fail_drains_for_test(arg, STM_OK);
}

/* Where the bytes find no room until a commit gives some back, the timer's own try makes
 * it, as a sync's does. */
STM_TEST(commit_timer_makes_the_room_its_drain_needs) {
    uint64_t dir = 0;
    door d = { 0 };
    atomic_store(&d.go, true);
    stm_fs *fs = clean_fs("ct_room", &dir);
    fill(8);
    const uint64_t old = new_file(fs, dir, "old");
    STM_ASSERT_OK(stm_fs_write(fs, 1, old, 0, g_big, sizeof g_big));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, N("old")));
    const uint64_t ino = new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, g_big, sizeof g_big));
    stm_fs_set_pressure_hook_for_test(fs, at_the_door, &d);
    stm_fs_set_reclaim_hook_for_test(fs, room_is_made, fs);
    stm_fs_fail_drains_for_test(fs, STM_ENOSPC);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT_EQ(atomic_load(&d.held), 1u);
    fs = cut_the_power(fs);
    expect_file(fs, dir, N("f"), ino);
    reuse_fs_done(fs);
}

static void holds_up(void *arg)
{
    if (atomic_fetch_add((atomic_uint *)arg, 1u) == 0u) usleep(5 * INTERVAL * 1000);
}

/* A sync that runs when the timer's time comes takes the change with it. */
STM_TEST(commit_timer_leaves_to_a_sync_what_it_takes) {
    uint64_t dir = 0;
    atomic_uint commits = 0;
    stm_fs *fs = clean_fs("ct_sync", &dir);
    (void)new_file(fs, dir, "f");
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, INTERVAL));
    stm_fs_set_uncounted_hook_for_test(fs, holds_up, &commits);
    STM_ASSERT_OK(stm_fs_commit(fs));
    usleep(5 * INTERVAL * 1000);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    STM_ASSERT_EQ(atomic_load(&commits), 1u);
    stm_fs_set_uncounted_hook_for_test(fs, NULL, NULL);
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
        if (s == STM_OK && h->id == 0u && i % 16u == 15u) s = stm_fs_commit(h->fs);
        if (s != STM_OK) atomic_fetch_add(h->bad, 1u);
    }
    return NULL;
}

/* Beside writers, a syncer and a pool with little room, with an interval of 1 ms. */
STM_TEST(commit_timer_runs_beside_writers) {
    uint64_t dir = 0;
    atomic_bool stop = false;
    atomic_uint bad = 0, commits = 0;
    hand h[4];
    pthread_t t[4];
    stm_fs *fs = clean_fs("ct_beside", &dir);
    stm_fs_set_uncounted_hook_for_test(fs, count_one, &commits);
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 1));
    for (unsigned i = 0; i < 4u; i++) {
        h[i] = (hand){ fs, dir, i, &stop, &bad };
        STM_ASSERT_EQ(pthread_create(&t[i], NULL, writes_on, &h[i]), 0);
    }
    const uint64_t end = now_ms() + 3000u;
    while (now_ms() < end) usleep(10 * 1000);
    atomic_store(&stop, true);
    for (unsigned i = 0; i < 4u; i++) STM_ASSERT_EQ(pthread_join(t[i], NULL), 0);
    STM_ASSERT_EQ(atomic_load(&bad), 0u);
    STM_ASSERT(atomic_load(&commits) > 10u);
    STM_ASSERT(settles(fs));
    STM_ASSERT_OK(stm_fs_set_commit_interval(fs, 0));
    stm_fs_set_uncounted_hook_for_test(fs, NULL, NULL);
    fs = cut_the_power(fs);
    reuse_fs_done(fs);
}

STM_TEST_MAIN("fs_commit_timer")
