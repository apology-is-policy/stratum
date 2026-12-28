/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of what a deleted snapshot gives back: in steps, one with each commit,
 * over a mount and a crash, sooner for an op the pool has no room for, all of it
 * and nothing else.
 */

#include "tharness.h"
#include "test_fs_common.h"
#include "../src/snapshot/dead_tree.h"
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>

#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/cas.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/types.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ST_MIB (UINT64_C(1024) * 1024u)

static stm_fs *st_mount(const char *name, uint64_t device_bytes,
                        uint64_t area_bytes, stm_fs_mount_opts *mopts)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = device_bytes;
    fopts.bootstrap_size_bytes = area_bytes;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    *mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, mopts, &fs));
    return fs;
}

static stm_fs *st_remount(stm_fs *fs, const stm_fs_mount_opts *mopts)
{
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, mopts, &fs));
    return fs;
}

static void st_done(stm_fs *fs)
{
    if (fs) {
        stm_fs_stats st = {0};
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        STM_ASSERT_FALSE(st.wedged);
        STM_ASSERT_EQ(st.lists.unread, 0u);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The device as a crash now leaves it, in a file beside it; the pool is then that. */
static stm_fs *st_crash(stm_fs *fs, const stm_fs_mount_opts *mopts)
{
    static uint8_t chunk[ST_MIB];
    static const uint8_t zero[ST_MIB];
    char crashed[300];
    snprintf(crashed, sizeof crashed, "%s.crashed", g_tmp_path);
    int in = open(g_tmp_path, O_RDONLY);
    int to = open(crashed, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    STM_ASSERT_TRUE(in >= 0 && to >= 0);
    off_t at = 0;
    for (;;) {
        ssize_t n = pread(in, chunk, sizeof chunk, at);
        STM_ASSERT_TRUE(n >= 0);
        if (n <= 0) break;
        if (memcmp(chunk, zero, (size_t)n) != 0)
            STM_ASSERT_EQ(pwrite(to, chunk, (size_t)n, at), n);
        at += n;
    }
    STM_ASSERT_EQ(ftruncate(to, at), 0);
    close(in);
    close(to);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    STM_ASSERT_EQ(rename(crashed, g_tmp_path), 0);
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, mopts, &fs));
    return fs;
}

static bool st_owes(stm_fs *fs)
{
    return stm_snapshot_index_owes(stm_sync_snapshot_index(stm_fs_sync_for_test(fs)));
}

/* Commits until deleted snapshots owe nothing and what was freed is free: how many
 * of them found something owed. */
static unsigned st_settle(stm_fs *fs, unsigned most)
{
    unsigned owing = 0;
    for (unsigned n = 0; n < most; n++) {
        const bool owes = st_owes(fs);
        if (!owes && stm_sync_pending_free_blocks(stm_fs_sync_for_test(fs)) == 0u) {
            /* and the nodes the last of them freed */
            STM_ASSERT_OK(stm_fs_commit(fs));
            STM_ASSERT_OK(stm_fs_commit(fs));
            return owing;
        }
        owing += owes;
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_EQ(owing, UINT64_MAX);   /* the pool never settles */
    return owing;
}

static uint64_t st_free_blocks(stm_fs *fs)
{
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_EQ(st.lists.retained_blocks, 0u);
    STM_ASSERT_EQ(st.lists.retained_nodes, 0u);
    return st.data_free_blocks;
}

/* `n` files of one block each, all `byte`, in one commit. */
static void st_files(stm_fs *fs, uint64_t ds, unsigned n, uint8_t byte)
{
    static uint8_t b[4096];
    memset(b, byte, sizeof b);
    for (unsigned i = 0; i < n; i++)
        STM_ASSERT_OK(stm_fs_write(fs, ds, (uint64_t)i + 100u, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(fs));
}

static void st_files_are(stm_fs *fs, uint64_t ds, unsigned n, uint8_t byte)
{
    static uint8_t want[4096], out[4096];
    memset(want, byte, sizeof want);
    size_t bad = 0;
    for (unsigned i = 0; i < n; i++) {
        size_t got = 0;
        memset(out, (uint8_t)~byte, sizeof out);
        const stm_status s = stm_fs_read(fs, ds, (uint64_t)i + 100u, 0, out,
                                         sizeof out, &got);
        if (s != STM_OK || got != sizeof out || memcmp(want, out, sizeof out) != 0)
            bad++;
    }
    STM_ASSERT_EQ(bad, 0u);
}

/* What a snapshot named alone comes back a step with each commit, over a mount and
 * over a crash between two of them, where the steps since the last commit are undone
 * and made again. At the end the pool has the room it had, to the block. */
STM_TEST(fs_a_deleted_snapshot_gives_back_all_it_held_step_by_step) {
    enum { FILES = 2000, STEP = 300 };
    for (int how = 0; how < 3; how++) {
        stm_fs_mount_opts mopts;
        stm_fs *fs = st_mount("snapstep_all", 64u * ST_MIB, 16u * ST_MIB, &mopts);
        if (!fs) return;
        uint64_t snap = 0;
        st_files(fs, 1, FILES, 0x31);
        (void)st_settle(fs, 16u);
        const uint64_t had = st_free_blocks(fs);
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
        st_files(fs, 1, FILES, 0x32);
        stm_snapshot_index *idx = stm_sync_snapshot_index(stm_fs_sync_for_test(fs));
        size_t blocks = 0, nodes = 0, freed = 0;
        STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, snap, &blocks));
        STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, snap, &nodes));
        STM_ASSERT_EQ(blocks, (size_t)FILES);
        STM_ASSERT_TRUE(nodes >= 1u);

        stm_fs_set_lists_step_for_test(fs, STEP);
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, &freed));
        /* each place of the tree it goes to counts as some entries */
        STM_ASSERT_TRUE(freed > (size_t)STEP / 2u && freed <= (size_t)STEP);
        STM_ASSERT_ERR(stm_fs_delete_snapshot(fs, snap, &freed), STM_ENOENT);
        STM_ASSERT_OK(stm_fs_commit(fs));       /* and the second step */
        STM_ASSERT_TRUE(st_owes(fs));
        const uint64_t mid = st_free_blocks(fs);
        STM_ASSERT_TRUE(mid < had);
        if (how == 1) fs = st_remount(fs, &mopts);
        if (how == 2) {
            static const uint8_t lost[4096];
            st_files(fs, 1, 8u, 0x32);
            STM_ASSERT_OK(stm_fs_write(fs, 1, 99u, 0, lost, sizeof lost));
            fs = st_crash(fs, &mopts);
        }
        if (!fs) return;
        STM_ASSERT_TRUE(st_owes(fs));
        stm_fs_set_lists_step_for_test(fs, STEP);
        const unsigned commits = st_settle(fs, 32u);
        stm_test_info("%zu blocks and %zu nodes in steps of %u: %u commits after "
                      "the second", blocks, nodes, (unsigned)STEP, commits);
        STM_ASSERT_TRUE(commits >= (FILES - 4u * STEP) / STEP);
        STM_ASSERT_EQ(st_free_blocks(fs), had);
        st_files_are(fs, 1, FILES, 0x32);
        fs = st_remount(fs, &mopts);
        if (!fs) return;
        STM_ASSERT_FALSE(st_owes(fs));
        st_files_are(fs, 1, FILES, 0x32);
        st_done(fs);
    }
}

/* A commit writes the entries of what it lets go of with the trees that let go: a
 * crash finds as many as the last commit left, and the snapshot whole. */
STM_TEST(fs_a_crash_finds_the_entries_the_last_commit_left) {
    enum { FILES = 300 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_crash", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    static uint8_t b[4096];
    uint64_t snap = 0;
    st_files(fs, 1, FILES, 0x41);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES / 2u, 0x42);
    stm_snapshot_index *idx = stm_sync_snapshot_index(stm_fs_sync_for_test(fs));
    size_t blocks = 0, nodes = 0, now = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, snap, &blocks));
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, snap, &nodes));
    STM_ASSERT_EQ(blocks, (size_t)FILES / 2u);
    STM_ASSERT_TRUE(nodes >= 1u);
    memset(b, 0x43, sizeof b);
    for (unsigned i = FILES / 2u; i < FILES; i++)
        STM_ASSERT_OK(stm_fs_write(fs, 1, (uint64_t)i + 100u, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_drain_for_test(fs));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, snap, &now));
    STM_ASSERT_EQ(now, (size_t)FILES);          /* the part a crash loses */

    fs = st_crash(fs, &mopts);
    if (!fs) return;
    idx = stm_sync_snapshot_index(stm_fs_sync_for_test(fs));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, snap, &now));
    STM_ASSERT_EQ(now, blocks);
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, snap, &now));
    STM_ASSERT_EQ(now, nodes);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, snap, false));
    st_files_are(fs, 1, FILES, 0x41);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    st_files_are(fs, 1, FILES, 0x41);
    st_done(fs);
}

/* A write is refused for room only when no deleted snapshot owes any more: one that
 * finds the pool full goes through as many commits as it takes, with nobody asking
 * for them. */
STM_TEST(fs_a_write_takes_the_room_deleted_snapshots_owe) {
    enum { FILES = 2000, STEP = 100, BYTES = 64 * 1024 };
    static uint8_t chunk[BYTES], out[BYTES];
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_data", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0, off = 0;
    st_files(fs, 1, FILES, 0x51);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0x52);
    memset(chunk, 0x53, sizeof chunk);
    stm_status s = STM_OK;
    while (s == STM_OK) {
        s = stm_fs_write(fs, 1, 90000u, off, chunk, sizeof chunk);
        if (s == STM_OK) off += sizeof chunk;
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    const uint64_t full = off;
    stm_fs_set_lists_step_for_test(fs, STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    STM_ASSERT_TRUE(st_owes(fs));
    do {
        s = stm_fs_write(fs, 1, 90000u, off, chunk, sizeof chunk);
        if (s == STM_OK) off += sizeof chunk;
    } while (s == STM_OK);
    STM_ASSERT_ERR(s, STM_ENOSPC);
    stm_test_info("full at %llu KiB, at %llu once the snapshot had gone",
                  (unsigned long long)full / 1024u, (unsigned long long)off / 1024u);
    STM_ASSERT_FALSE(st_owes(fs));
    /* two blocks each came back, of which a small file's last may lie alone */
    STM_ASSERT_TRUE(off - full >= (uint64_t)FILES * 4096u);
    st_files_are(fs, 1, FILES, 0x52);
    for (uint64_t at = 0; at < off; at += sizeof chunk) {
        size_t got = 0;
        memset(out, 0, sizeof out);
        STM_ASSERT_OK(stm_fs_read(fs, 1, 90000u, at, out, sizeof out, &got));
        STM_ASSERT_TRUE(got == sizeof out && memcmp(chunk, out, sizeof out) == 0);
    }
    st_done(fs);
}

static uint64_t st_name_in(stm_fs *fs, uint64_t ds, uint64_t dir, const char *pre,
                           unsigned i, stm_status *out)
{
    char nm[24];
    uint64_t ino = 0;
    const int l = snprintf(nm, sizeof nm, "%s%u", pre, i);
    *out = stm_fs_create_file(fs, ds, dir, (const uint8_t *)nm, (uint8_t)l, 0100644u,
                              0, 0, &ino);
    return ino;
}

static uint64_t st_name(stm_fs *fs, uint64_t dir, const char *pre, unsigned i,
                        stm_status *out)
{
    return st_name_in(fs, 1, dir, pre, i, out);
}

/* As the write, of the metadata area: files are made until there is no node for
 * one, and what a deleted snapshot's tree still holds is there for more. */
STM_TEST(fs_a_create_takes_the_nodes_deleted_snapshots_owe) {
    enum { OLD = 3000, STEP = 8 };
    static uint64_t ino[OLD];
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_meta", 64u * ST_MIB, 8u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t root = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root));
    stm_status s = STM_OK;
    for (unsigned i = 0; i < OLD; i++) {
        ino[i] = st_name(fs, root, "old", i, &s);
        STM_ASSERT_OK(s);
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    for (unsigned i = 0; i < OLD; i++)
        STM_ASSERT_OK(stm_fs_chmod(fs, 1, ino[i], 0600u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    size_t nodes = 0;
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), snap, &nodes));
    unsigned made = 0;
    while (s == STM_OK && made < 1000000u) {
        (void)st_name(fs, root, "new", made, &s);
        if (s == STM_OK) made++;
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    assert_metadata_full(fs);
    const unsigned full = made;
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    /* The control: the mark alone gives no node. */
    (void)st_name(fs, root, "new", made, &s);
    STM_ASSERT_ERR(s, STM_ENOSPC);
    STM_ASSERT_TRUE(st_owes(fs));
    stm_fs_set_lists_step_for_test(fs, STEP);
    do {
        (void)st_name(fs, root, "new", made, &s);
        if (s == STM_OK) made++;
    } while (s == STM_OK);
    STM_ASSERT_ERR(s, STM_ENOSPC);
    stm_test_info("%zu nodes held: full at %u files, at %u once the snapshot had "
                  "gone", nodes, full, made);
    STM_ASSERT_FALSE(st_owes(fs));
    STM_ASSERT_TRUE(nodes >= 32u && made >= full + 8u * nodes);
    st_done(fs);
}

/* `n` inodes on `fs`, a snapshot, and every inode changed: it names nodes, and no
 * block. */
static uint64_t st_nodes_held(stm_fs *fs, unsigned n, size_t *out_nodes)
{
    static uint64_t ino[4000];
    uint64_t root = 0, snap = 0;
    stm_status s = STM_OK;
    STM_ASSERT_TRUE(n <= sizeof ino / sizeof ino[0]);
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root));
    for (unsigned i = 0; i < n; i++) {
        ino[i] = st_name(fs, root, "held", i, &s);
        STM_ASSERT_OK(s);
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    for (unsigned i = 0; i < n; i++)
        STM_ASSERT_OK(stm_fs_chmod(fs, 1, ino[i], 0600u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    size_t blocks = 0;
    stm_snapshot_index *idx = stm_sync_snapshot_index(stm_fs_sync_for_test(fs));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, snap, &blocks));
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, snap, out_nodes));
    STM_ASSERT_EQ(blocks, 0u);
    return snap;
}

/* An op that no pool could take is refused only once every deleted snapshot has given
 * back all it held and no block of it waits to be free: a step may free nodes alone,
 * which no sweep counts, and the last one blocks, which the next sweep has. So for the
 * metadata area and for the data; for the data also where the first step finds no room
 * in its commit and the second takes all there is. */
STM_TEST(fs_a_refused_op_has_seen_all_that_deleted_snapshots_owe) {
    enum { FILES = 500 };
    static const struct { bool nodes, data; uint64_t step; uint32_t late; } leg[] = {
        { true,  false, 8u,   0 }, { false, false, 100u, 0 }, { false, false, 0, 1u },
        { true,  true,  8u,   0 }, { false, true,  100u, 0 }, { false, true,  0, 1u },
    };
    for (size_t l = 0; l < sizeof leg / sizeof leg[0]; l++) {
        stm_fs_mount_opts mopts;
        stm_fs *fs = st_mount("snapstep_hopeless", 64u * ST_MIB, 16u * ST_MIB, &mopts);
        if (!fs) return;
        stm_sync *sync = stm_fs_sync_for_test(fs);
        uint64_t snap = 0, at = 0;
        size_t nodes = 0;
        if (leg[l].nodes) {
            snap = st_nodes_held(fs, 2000u, &nodes);
            STM_ASSERT_TRUE(nodes >= 3u * leg[l].step);
        } else {
            st_files(fs, 1, FILES, 0x81);
            STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
            st_files(fs, 1, FILES, 0x82);
        }
        stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
        for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_TRUE(st_owes(fs));
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 0u);
        stm_fs_set_lists_step_for_test(fs, leg[l].step);
        stm_fs_lists_step_fits_for_test(fs, 0, leg[l].late);
        const uint64_t steps = stm_fs_lists_steps_for_test(fs);
        if (leg[l].data)
            STM_ASSERT_ERR(stm_fs_reserve(fs, 64u * ST_MIB / 4096u, 0, &at), STM_ENOSPC);
        else
            STM_ASSERT_ERR(stm_fs_claim_raw_for_test(fs, 1, 1000000u, 0, NULL),
                           STM_ENOSPC);
        stm_test_info("leg %zu: %llu steps", l, (unsigned long long)
                      (stm_fs_lists_steps_for_test(fs) - steps));
        STM_ASSERT_FALSE(st_owes(fs));
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 0u);
        if (!leg[l].nodes) st_files_are(fs, 1, FILES, 0x82);
        st_done(fs);
    }
}

/* A peer that lets go of one block each time the write is refused. */
typedef struct {
    stm_fs    *fs;
    uint64_t   root;
    pthread_t  writer;
    unsigned   refused, gone, most;
    stm_status why;
} st_peer;

static void *st_peer_lets_go(void *arg)
{
    st_peer *p = arg;
    char nm[16];
    const int l = snprintf(nm, sizeof nm, "v%u", p->gone);
    p->why = stm_fs_unlink(p->fs, 1, p->root, (const uint8_t *)nm, (uint8_t)l);
    return NULL;
}

static void st_refused(void *arg)
{
    st_peer *p = arg;
    pthread_t t;
    if (!pthread_equal(pthread_self(), p->writer)) return;
    p->refused++;
    if (p->gone == p->most || p->why != STM_OK) return;
    if (pthread_create(&t, NULL, st_peer_lets_go, p) != 0) abort();
    (void)pthread_join(t, NULL);
    p->gone++;
}

/* A delete that no step gets on with keeps nobody waiting: a write the pool has no room
 * for is refused after a few commits, though others go on freeing blocks beside it.
 * Where the steps go on, the same write gets what they give back. */
STM_TEST(fs_a_refused_write_is_answered_while_a_delete_is_held_up) {
    enum { FILES = 600, PEER = 60, BYTES = 256 * 1024 };
    static uint8_t chunk[1024 * 1024], b[4096];
    memset(chunk, 0xb3, sizeof chunk);
    memset(b, 0xb4, sizeof b);
    for (int held = 1; held >= 0; held--) {
        stm_fs_mount_opts mopts;
        stm_fs *fs = st_mount("snapstep_heldup", 64u * ST_MIB, 16u * ST_MIB, &mopts);
        if (!fs) return;
        stm_sync *sync = stm_fs_sync_for_test(fs);
        stm_snapshot_index *idx = stm_sync_snapshot_index(sync);
        st_peer p = { .fs = fs, .writer = pthread_self(), .most = PEER };
        uint64_t snap = 0, off = 0;
        stm_fs_stats st = {0};
        stm_status named = STM_OK;
        st_files(fs, 1, FILES, 0xb1);
        STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &p.root));
        const uint64_t w = st_name(fs, p.root, "w", 0, &named);
        STM_ASSERT_OK(named);
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
        st_files(fs, 1, FILES, 0xb2);
        for (unsigned i = 0; i < PEER; i++) {
            stm_status s = STM_OK;
            const uint64_t ino = st_name(fs, p.root, "v", i, &s);
            STM_ASSERT_OK(s);
            STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, b, sizeof b));
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
        for (size_t n = sizeof chunk; n >= 4096u;) {
            const stm_status s = stm_fs_write(fs, 1, 90000u, off, chunk, n);
            if (s == STM_OK) { off += n; continue; }
            STM_ASSERT_ERR(s, STM_ENOSPC);
            n /= 2u;
        }
        stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
        for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 0u);
        STM_ASSERT_TRUE(st_owes(fs));

        stm_fs_set_lists_step_for_test(fs, 0);
        if (held) stm_snapshot_lists_stay_unread_for_test(idx, STM_EAGAIN);
        stm_fs_set_refused_hook_for_test(fs, st_refused, &p);
        const stm_status s = stm_fs_write(fs, 1, w, 0, chunk, BYTES);
        stm_fs_set_refused_hook_for_test(fs, NULL, NULL);
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        stm_test_info("%s: refused %u times, %u blocks from the peer, %llu steps failed",
                      held ? "held up" : "going on", p.refused, p.gone,
                      (unsigned long long)st.lists.failed);
        STM_ASSERT_OK(p.why);
        STM_ASSERT_TRUE(p.gone >= 1u && p.refused <= 5u && !st.wedged);
        if (held) {
            STM_ASSERT_ERR(s, STM_ENOSPC);
            STM_ASSERT_TRUE(st.lists.failed != 0u && st.lists.deleting == 1u);
        } else {
            STM_ASSERT_OK(s);
            STM_ASSERT_EQ(st.lists.failed, 0u);
        }
        stm_snapshot_lists_stay_unread_for_test(idx, STM_OK);
        (void)st_settle(fs, 32u);
        STM_ASSERT_FALSE(st_owes(fs));
        STM_ASSERT_OK(stm_fs_write(fs, 1, w, 0, chunk, BYTES));
        st_files_are(fs, 1, FILES, 0xb2);
        st_done(fs);
    }
}

/* Data until no block is left for more; `*off` goes on. */
static void st_fill(stm_fs *fs, uint64_t *off)
{
    static uint8_t chunk[ST_MIB];
    memset(chunk, 0xd3, sizeof chunk);
    for (size_t n = sizeof chunk; n >= 4096u;) {
        const stm_status s = stm_fs_write(fs, 1, 90000u, *off, chunk, n);
        if (s == STM_OK) { *off += n; continue; }
        STM_ASSERT_ERR(s, STM_ENOSPC);
        n /= 2u;
    }
}

/* A round's first commit gives back a little and has no room for a step. The second
 * takes it, or an op that needs what the snapshot held would be told of a full pool:
 * one that asks for more rounds only once, which a write does at more than one place. */
STM_TEST(fs_a_round_takes_the_step_its_first_commit_had_no_room_for) {
    enum { FILES = 600, BYTES = 256 * 1024 };
    static uint8_t chunk[BYTES];
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_round", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    stm_sync *sync = stm_fs_sync_for_test(fs);
    uint64_t snap = 0, off = 0, dir = 0;
    stm_status s = STM_OK;
    memset(chunk, 0xd4, sizeof chunk);
    st_files(fs, 1, FILES, 0xd1);
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &dir));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0xd2);
    const uint64_t little = st_name(fs, dir, "l", 0, &s);
    STM_ASSERT_OK(s);
    STM_ASSERT_OK(stm_fs_write(fs, 1, little, 0, chunk, 8192u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    st_fill(fs, &off);
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 0u);
    STM_ASSERT_OK(stm_fs_truncate(fs, 1, little, 0));
    const uint64_t pending = stm_sync_pending_free_blocks(sync);
    STM_ASSERT_TRUE(pending != 0u && pending < 8u && st_owes(fs));
    /* The next commit gives them back: this one cannot, the frees go with it. */
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), pending);

    stm_fs_set_lists_step_for_test(fs, 0);
    stm_fs_lists_step_fits_for_test(fs, 0, 1u);
    const uint64_t steps = stm_fs_lists_steps_for_test(fs);
    uint64_t at = 0;
    STM_ASSERT_OK(stm_fs_reserve(fs, BYTES / 4096u, 0, &at));
    STM_ASSERT_TRUE(stm_fs_lists_steps_for_test(fs) > steps);
    STM_ASSERT_OK(stm_fs_free(fs, at, stm_sync_current_gen(sync)));
    (void)st_settle(fs, 32u);
    st_files_are(fs, 1, FILES, 0xd2);
    st_done(fs);
}

/* A device that takes writes and reads its labels but none of the lists' leaves: that is
 * damage. An op out of room does not go round for it: the leaves are given up, what they
 * held stays allocated, and the op is told of a full pool. */
STM_TEST(fs_an_op_out_of_room_ends_where_no_list_reads) {
    enum { FILES = 2000, BYTES = 256 * 1024 };
    static uint8_t chunk[BYTES];
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_nolist", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0, off = 0, at[STM_BDEV_INJECT_READ_RANGES];
    memset(chunk, 0xe4, sizeof chunk);
    st_files(fs, 1, FILES, 0xe1);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0xe2);
    st_fill(fs, &off);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    const size_t n = lists_nodes_at(fs, snap, at, STM_BDEV_INJECT_READ_RANGES);
    STM_ASSERT_TRUE(n >= 4u && n < STM_BDEV_INJECT_READ_RANGES);
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    STM_ASSERT_TRUE(st_owes(fs));
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    for (size_t i = 1; i < n; i++)                              /* all but the root */
        stm_bdev_inject_read_range(d, at[i], at[i] + 4096u, -1, STM_EIO);
    /* What the mount's walk left in memory still gives something back. */
    unsigned more = 0;
    stm_status s = STM_OK;
    for (; more < 40u && s == STM_OK; more++) {
        s = stm_fs_write(fs, 1, 90000u, off, chunk, sizeof chunk);
        if (s == STM_OK) off += sizeof chunk;
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    stm_test_info("%zu leaves, %llu given up, %llu steps failed, %u writes more", n - 1u,
                  (unsigned long long)st.lists.unread,
                  (unsigned long long)st.lists.failed, more - 1u);
    STM_ASSERT_TRUE(!st.wedged && st.lists.deleting == 0u);
    STM_ASSERT_TRUE(st.lists.unread < n && st.lists.unread + 3u >= n);
    STM_ASSERT_FALSE(st_owes(fs));
    stm_bdev_inject_read_range_clear(d);
    st_files_are(fs, 1, FILES, 0xe2);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    st_files_are(fs, 1, FILES, 0xe2);
    st_done(fs);
}

/* The device goes away as a mount comes to the second node of the lists, and is back when
 * the walk has given up. */
typedef struct {
    struct stm_bdev *d;
    uint64_t from, but;         /* `but` != 0: the one block that still answers */
    uint32_t times;
    bool out;
} st_outage;

static void st_outage_fn(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    st_outage *o = ctx;
    if (o->out || is_write || len == 0u || offset != o->from) return;
    o->out = true;
    stm_bdev_inject_read_range(o->d, o->but != 0u ? o->but + 4096u : 0u, UINT64_MAX,
                               (int64_t)o->times, STM_EIO);
}

typedef struct { st_outage o; stm_bdev_io_observer ob; } st_outage_arm;

static void st_outage_hook(struct stm_bdev *d, int phase, void *arg)
{
    st_outage_arm *a = arg;
    if (phase != STM_FS_MOUNT_HOOK_SYNC_OPEN) return;
    a->o.d = d;
    stm_bdev_set_io_observer_for_test(d, &a->ob);
}

STM_TEST(fs_an_outage_at_a_mount_costs_no_entry) {
    enum { FILES = 2000 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_outage", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0, at[32];
    st_files(fs, 1, FILES, 0xf1);
    (void)st_settle(fs, 8u);
    const uint64_t had = st_free_blocks(fs);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0xf2);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    STM_ASSERT_TRUE(lists_nodes_at(fs, snap, at, 32u) >= 4u);
    STM_ASSERT_OK(stm_fs_unmount(fs));

    st_outage_arm arm = { .o = { .from = at[1], .times = 1u + STM_LABELS_PER_DEVICE } };
    arm.ob = (stm_bdev_io_observer){ .fn = st_outage_fn, .ctx = &arm.o };
    stm_fs_set_mount_open_hook_for_test(st_outage_hook, &arm);
    fs = NULL;
    const stm_status s = stm_fs_mount(g_tmp_path, &mopts, &fs);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(s);
    if (!fs) return;
    stm_bdev_set_io_observer_for_test(arm.o.d, NULL);
    STM_ASSERT_TRUE(arm.o.out);
    STM_ASSERT_EQ(stm_bdev_inject_read_range_fired(arm.o.d), 1u + STM_LABELS_PER_DEVICE);
    stm_bdev_inject_read_range_clear(arm.o.d);
    STM_ASSERT_ERR(stm_fs_reconcile_status(fs), STM_EIO);
    STM_ASSERT_FALSE(st_owes(fs));
    size_t left = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), snap, &left));
    STM_ASSERT_EQ(left, (size_t)FILES);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    (void)st_settle(fs, 32u);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    (void)st_settle(fs, 32u);
    STM_ASSERT_EQ(st_free_blocks(fs), had);
    st_files_are(fs, 1, FILES, 0xf2);
    st_done(fs);
}

/* The same where a cache below still answers for the label, so that the mount takes the
 * outage for damage: from the lists' root on, or from the first node under it. It owes
 * a step for each and sweeps nothing. The commit after the mount finds the device there,
 * the one after that reads every node, and nothing is lost: also with files written
 * between, whose drops go into the lists. */
static void st_hidden_outage(unsigned from, bool write)
{
    enum { FILES = 2000 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_hidden", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0, at[32], label[STM_LABELS_PER_DEVICE], slot = 0;
    st_files(fs, 1, FILES, 0xf1);
    (void)st_settle(fs, 8u);
    const uint64_t had = st_free_blocks(fs);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0xf2);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    const size_t n = lists_nodes_at(fs, snap, at, 32u);
    STM_ASSERT_TRUE(n >= 4u && n < 32u);
    STM_ASSERT_OK(stm_label_offsets(stm_bdev_layout_bytes(stm_fs_bdev_for_test(fs)),
                                    label));
    STM_ASSERT_OK(stm_ub_slot_offset(label[0], STM_UB_MIRROR_SLOT, &slot));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    /* Each node it comes to is read twice. */
    const uint32_t nodes = from == 0u ? 1u : (uint32_t)n - 1u;
    st_outage_arm arm = { .o = { .from = at[from], .but = slot, .times = 2 * nodes } };
    arm.ob = (stm_bdev_io_observer){ .fn = st_outage_fn, .ctx = &arm.o };
    stm_fs_set_mount_open_hook_for_test(st_outage_hook, &arm);
    fs = NULL;
    const stm_status s = stm_fs_mount(g_tmp_path, &mopts, &fs);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(s);
    if (!fs) return;
    stm_bdev_set_io_observer_for_test(arm.o.d, NULL);
    STM_ASSERT_TRUE(arm.o.out);
    STM_ASSERT_EQ(stm_bdev_inject_read_range_fired(arm.o.d), 2u * nodes);
    stm_bdev_inject_read_range_clear(arm.o.d);
    STM_ASSERT_ERR(stm_fs_reconcile_status(fs), STM_ECORRUPT);
    STM_ASSERT_TRUE(st_owes(fs));
    stm_fs_stats st = {0};
    if (write) st_files(fs, 1, FILES / 2u, 0xf3);
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        STM_ASSERT_TRUE(st.lists.unread == 0u && st.lists.failed == 0u && !st.wedged);
        if (!write) STM_ASSERT_EQ(st.lists.again, i == 0u ? 0u : (uint64_t)nodes);
    }
    STM_ASSERT_FALSE(st_owes(fs));
    STM_ASSERT_EQ(st.lists.again, (uint64_t)nodes);
    size_t left = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), snap, &left));
    STM_ASSERT_EQ(left, (size_t)FILES);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    (void)st_settle(fs, 32u);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_reconcile_status(fs));
    (void)st_settle(fs, 32u);
    STM_ASSERT_EQ(st_free_blocks(fs), had);
    if (!write) st_files_are(fs, 1, FILES, 0xf2);
    st_done(fs);
}

STM_TEST(fs_an_outage_a_cache_hides_costs_no_entry) {
    for (unsigned leg = 0; leg < 4u; leg++) st_hidden_outage(leg % 2u, leg >= 2u);
}

/* An outage that a cache hides, and that ends as the pool writes. */
typedef struct { struct stm_bdev *d; unsigned writes; } st_until;

static void st_until_fn(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    st_until *u = ctx;
    (void)offset;
    (void)len;
    if (is_write && u->writes++ == 0u) stm_bdev_inject_read_range_clear(u->d);
}

/* A commit with nothing to write asks no device for anything, so it says nothing about
 * one. In a quiet pool the commit after a step that found damage writes all the same, and
 * the step after that finds every node. With nothing found there is none to write. */
STM_TEST(fs_a_commit_that_wrote_nothing_is_no_proof) {
    enum { FILES = 2000 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_quiet", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0, label[STM_LABELS_PER_DEVICE], slot = 0;
    st_files(fs, 1, FILES, 0xf1);
    (void)st_settle(fs, 8u);
    const uint64_t had = st_free_blocks(fs);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0xf2);
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_label_offsets(stm_bdev_layout_bytes(stm_fs_bdev_for_test(fs)),
                                    label));
    STM_ASSERT_OK(stm_ub_slot_offset(label[0], STM_UB_MIRROR_SLOT, &slot));
    st_until u = { .d = stm_fs_bdev_for_test(fs) };
    const stm_bdev_io_observer ob = { .fn = st_until_fn, .ctx = &u };
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    stm_bdev_set_io_observer_for_test(u.d, &ob);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(u.writes, 0u);                /* control */

    stm_fs_set_lists_step_for_test(fs, 0u);
    stm_bdev_inject_read_range(u.d, slot + 4096u, UINT64_MAX, -1, STM_EIO);
    stm_fs_stats st = {0};
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        STM_ASSERT_TRUE(st.lists.unread == 0u && !st.wedged);
        STM_ASSERT_TRUE(u.writes != 0u && (st.lists.again != 0u) == (i != 0u));
    }
    stm_bdev_set_io_observer_for_test(u.d, NULL);
    (void)st_settle(fs, 32u);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_reconcile_status(fs));
    (void)st_settle(fs, 32u);
    STM_ASSERT_EQ(st_free_blocks(fs), had);
    st_files_are(fs, 1, FILES, 0xf2);
    st_done(fs);
}

/* The epoch after a commit begins with a reading of the lists. Where the device is away
 * for that one, the first op after it reads again and goes on, whichever it is, and
 * nobody commits for it; where it still is, that op is told, and the next goes on. A change
 * noted before it still waits for a commit, and its time counts on. */
STM_TEST(fs_an_epoch_that_did_not_read_is_read_again) {
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_epoch", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0, ino = 0, id = 0, root = 0;
    static uint8_t chunk[4096], big[65536];
    st_files(fs, 1, 20u, 0xa1);
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, 20u, 0xa2);
    stm_dead_tree *t = stm_snapshot_dead_tree_for_test(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)));
    for (unsigned op = 0; op < 8u; op++) {
        for (uint32_t away = 1u; away <= 2u; away++) {
            if (op == 7u) {
                const uint8_t m = (uint8_t)('0' + away);
                STM_ASSERT_OK(stm_fs_create_file(fs, 1, root, &m, 1u, 0100644u, 0, 0, &ino));
                STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 0, big, sizeof big));
            }
            t->fail_debts = 100u;
            STM_ASSERT_OK(stm_fs_commit(fs));
            STM_ASSERT_TRUE(t->fail_debts < 100u);
            t->fail_debts = away - 1u;
            const uint64_t gen = stm_sync_current_gen(stm_fs_sync_for_test(fs));
            STM_ASSERT_EQ(stm_fs_dirty_since_for_test(fs), 0u);
            stm_fs_note_change(fs);
            const uint64_t since = stm_fs_dirty_since_for_test(fs);
            STM_ASSERT_TRUE(since != 0u);
            char nm[16];
            const uint8_t *nmb = (const uint8_t *)nm;
            for (uint32_t left = away; left != 0u; left--) {
                const uint8_t l = (uint8_t)snprintf(nm, sizeof nm, "f%u", away);
                const stm_status s =
                    op == 0u ? stm_fs_create_file(fs, 1, root, nmb, l, 0100644u, 0, 0, &ino)
                  : op == 1u ? stm_fs_write(fs, 1, ino, 0, chunk, sizeof chunk)
                  : op == 2u ? stm_fs_truncate(fs, 1, ino, 0)
                  : op == 3u ? stm_fs_unlink(fs, 1, root, nmb, l)
                  : op == 4u ? stm_fs_create_dataset(fs, 1, nm, &id)
                  : op == 5u ? stm_fs_create_clone(fs, 1, away == 1u ? "c" : "d", snap, &id)
                  : op == 6u ? stm_fs_rollback_snapshot(fs, 1, snap, false)
                             : stm_fs_migrate_to_cold(fs, 1, ino);
                stm_test_info("op %u away %u: %d", op, away, (int)s);
                /* A rollback commits before it asks, and that reads the epoch too. */
                if (left > 1u && op != 6u) STM_ASSERT_ERR(s, STM_EIO);
                else                       STM_ASSERT_OK(s);
                STM_ASSERT_EQ(t->fail_debts, 0u);
            }
            if (op < 4u || op == 7u) {
                STM_ASSERT_EQ(stm_sync_current_gen(stm_fs_sync_for_test(fs)), gen);
                STM_ASSERT_EQ(stm_fs_dirty_since_for_test(fs), since);
            }
        }
    }
    st_done(fs);
}

/* A rollback commits before it asks. Where the reading its epoch begins with fails, it
 * reads once more, and goes on or is told. */
STM_TEST(fs_a_rollback_reads_an_epoch_that_did_not_read_again) {
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_rbepoch", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0;
    st_files(fs, 1, 20u, 0xa1);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, 20u, 0xa2);
    stm_dead_tree *t = stm_snapshot_dead_tree_for_test(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)));
    STM_ASSERT_OK(stm_fs_commit(fs));
    t->fail_debts = 100u;
    STM_ASSERT_OK(stm_fs_commit(fs));
    const uint32_t reads = 100u - t->fail_debts;
    STM_ASSERT_TRUE(reads != 0u);
    t->fail_debts = 100u;
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, 1, snap, false), STM_EIO);
    STM_ASSERT_EQ(100u - t->fail_debts, reads + 1u);
    t->fail_debts = 0u;
    st_files_are(fs, 1, 20u, 0xa2);
    t->fail_debts = reads;
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, snap, false));
    STM_ASSERT_EQ(t->fail_debts, 0u);
    st_files_are(fs, 1, 20u, 0xa1);
    st_done(fs);
}

/* Two leaves of the list that do not read. The mount finds both, serves, and gives
 * nothing back it is not sure of. The first commit shows that the device is there, the
 * second takes them out, and what they held is lost as room only. The mount after that
 * has every node back that nobody names. */
STM_TEST(fs_a_damaged_list_is_mended_by_the_second_commit) {
    enum { FILES = 3000 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_mend", 128u * ST_MIB, 32u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0, clone = 0, at[16], reserve = 0, had = 0, now = 0;
    st_files(fs, 1, FILES, 0xc1);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0xc2);
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    STM_ASSERT_FALSE(st_owes(fs));
    STM_ASSERT_TRUE(lists_nodes_at(fs, snap, at, 16u) >= 6u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    flip_byte(at[2] + 5000u);
    flip_byte(at[4] + 5000u);
    fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;

    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.lists.unread == 0u && st.lists.deleting == 0u && st_owes(fs));
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        STM_ASSERT_TRUE(st.lists.unread == 2u * i && st.lists.failed == 0u && !st.wedged);
        STM_ASSERT_EQ(st_owes(fs), i == 0u);
    }
    STM_ASSERT_EQ(st.lists.again, 0u);
    size_t left = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), snap, &left));
    STM_ASSERT_TRUE(left != 0u && left < (size_t)FILES);
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_deletes_reserve_for_test(fs, &reserve, &had);

    fs = st_remount(fs, &mopts);
    if (!fs) return;
    STM_ASSERT_FALSE(st_owes(fs));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_deletes_reserve_for_test(fs, &reserve, &now);
    stm_test_info("%zu of %u entries left; %llu nodes free, %llu after the next mount",
                  left, (unsigned)FILES, (unsigned long long)had,
                  (unsigned long long)now);
    STM_ASSERT_TRUE(now >= had + 2u);
    st_files_are(fs, 1, FILES, 0xc2);
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", snap, &clone));
    st_files_are(fs, clone, FILES, 0xc1);
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, clone, NULL));
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    (void)st_settle(fs, 32u);
    st_files_are(fs, 1, FILES, 0xc2);
    st_done(fs);
}

/* A step is as large as its commit has room for: half of what was asked for and half
 * of that again, down to the least there is; with no room for that either it waits
 * for the next commit, and all it was about is still owed. */
STM_TEST(fs_a_step_is_as_large_as_its_commit_has_room_for) {
    enum { FILES = 500 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_room", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t snap = 0;
    st_files(fs, 1, FILES, 0x91);
    (void)st_settle(fs, 8u);
    const uint64_t had = st_free_blocks(fs);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0x92);
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_set_lists_step_for_test(fs, 0);

    const uint64_t steps = stm_fs_lists_steps_for_test(fs), full = st_free_blocks(fs);
    STM_ASSERT_EQ(full + 2u * FILES, had);                  /* two blocks each */
    stm_fs_lists_step_fits_for_test(fs, 63u, 3u);           /* not even the least */
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_lists_steps_for_test(fs), steps);
    STM_ASSERT_EQ(st_free_blocks(fs), full);
    STM_ASSERT_TRUE(st_owes(fs));
    stm_fs_lists_step_fits_for_test(fs, 200u, 1u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_fs_lists_steps_for_test(fs), steps + 1u);
    stm_fs_lists_step_fits_for_test(fs, 0, 3u);
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    const uint64_t some = st_free_blocks(fs) - full;
    stm_test_info("room for 200: %llu blocks", (unsigned long long)some);
    STM_ASSERT_TRUE(some > 2u * 64u && some <= 2u * 128u && st_owes(fs));
    STM_ASSERT_TRUE(st_settle(fs, 8u) >= 1u);
    STM_ASSERT_EQ(st_free_blocks(fs), had);
    st_done(fs);
}

/* A rollback commits twice. The first takes a step of what is owed; the second, which
 * the swapped tree waits for, has room for that alone. */
STM_TEST(fs_a_rollbacks_second_commit_takes_no_step) {
    enum { FILES = 300 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_second", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t other = 0, gone = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "other", &other));
    st_files(fs, other, FILES, 0xa1);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, other, "gone", 4, &gone));
    st_files(fs, other, FILES, 0xa2);
    st_files(fs, 1, FILES, 0xa3);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    st_files(fs, 1, FILES, 0xa4);
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, gone, NULL));
    stm_fs_set_lists_step_for_test(fs, 32u);
    const uint64_t steps = stm_fs_lists_steps_for_test(fs);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, snap, false));
    STM_ASSERT_EQ(stm_fs_lists_steps_for_test(fs), steps + 1u);
    STM_ASSERT_TRUE(st_owes(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));                               /* the control */
    STM_ASSERT_EQ(stm_fs_lists_steps_for_test(fs), steps + 2u);
    (void)st_settle(fs, 32u);
    st_files_are(fs, 1, FILES, 0xa3);
    st_files_are(fs, other, FILES, 0xa2);
    st_done(fs);
}

/* A node that gets no entry stays allocated and is counted: it costs the commit
 * nothing, no other tree is given it, and the snapshot is whole. */
STM_TEST(fs_a_node_with_no_entry_is_kept_and_counted) {
    enum { FILES = 400 };
    static uint64_t ino[FILES];
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_noentry", 32u * ST_MIB, 4u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t root = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root));
    stm_status s = STM_OK;
    for (unsigned i = 0; i < FILES; i++) {
        ino[i] = st_name(fs, root, "f", i, &s);
        STM_ASSERT_OK(s);
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    stm_snapshot_lists_fail_for_test(
        stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), STM_ENOMEM, STM_OK);
    for (unsigned i = 0; i < FILES; i++)
        STM_ASSERT_OK(stm_fs_chmod(fs, 1, ino[i], 0600u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_FALSE(st.wedged);
    STM_ASSERT_EQ(st.lists.retained_nodes, 1u);
    STM_ASSERT_EQ(st.lists.retained_blocks, 0u);
    for (unsigned i = 0; i < 64u; i++) {
        STM_ASSERT_OK(stm_fs_chmod(fs, 1, ino[i], 0640u));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    /* Another dataset's tree takes what is free, and lets go of it again. */
    uint64_t fill = 0, froot = 0;
    unsigned made = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "fill", &fill));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, fill, 0755u, 0, 0, &froot));
    while (s == STM_OK && made < 1000000u) {
        (void)st_name_in(fs, fill, froot, "f", made, &s);
        if (s == STM_OK) made++;
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    assert_metadata_full(fs);
    stm_test_info("%u files until the area was full", made);
    for (unsigned i = 0; i < made; i++) {
        char nm[24];
        const int l = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_unlink(fs, fill, froot, (const uint8_t *)nm, (uint8_t)l));
    }
    for (unsigned i = 0; i < 4u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, snap, false));
    for (int round = 0; fs && round < 2; round++) {
        for (unsigned i = 0; i < FILES; i++) {
            struct stm_inode_value v = {0};
            STM_ASSERT_OK(stm_fs_stat(fs, 1, ino[i], &v));
            STM_ASSERT_EQ(stm_load_le32(v.si_mode) & 0777u, 0644u);
        }
        fs = st_remount(fs, &mopts);
    }
    st_done(fs);
}

/* A chunk that the store does not know, or knows fewer of, cannot come back for its
 * entry: it is counted, once, and the delete is through. */
STM_TEST(fs_a_chunk_that_cannot_come_back_is_counted) {
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_nochunk", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_snapshot_index *idx = stm_sync_snapshot_index(sync);
    static const uint8_t hash[STM_SNAP_HASH_LEN] = { 0x77 };
    uint64_t snap = 0;
    stm_snapshot_entry e;
    bool now = true;
    st_files(fs, 1, 4u, 0xd1);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, snap, &e));
    raw_claim_stores(fs, 0, 1u, 0);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(
        idx, 1, hash, e.extent_txg - 1u, stm_sync_current_gen(sync), &now));
    STM_ASSERT_FALSE(now);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    for (unsigned i = 0; i < 4u; i++) STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.lists.retained_blocks == 1u && st.lists.retained_nodes == 0u);
    STM_ASSERT_TRUE(st.lists.deleting == 0u && st.lists.failed == 0u && !st.wedged);
    STM_ASSERT_FALSE(st_owes(fs));
    st_files_are(fs, 1, 4u, 0xd1);
    st_done(fs);
}

/* An entry since the capture that cannot be read now, and is not damaged, may name a
 * block the rollback makes live again: with its entry left, a later delete would free
 * it. (One in a damaged node goes out of the tree instead.) So the rollback is refused, and only
 * what was dirty has been committed; a clone reads the snapshot. */
STM_TEST(fs_a_rollback_is_refused_past_an_entry_that_does_not_read) {
    enum { FILES = 300 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_refused", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t s1 = 0, s2 = 0, clone = 0;
    st_files(fs, 1, FILES, 0x61);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s1", 2, &s1));
    st_files(fs, 1, FILES, 0x62);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s2", 2, &s2));
    st_files(fs, 1, FILES, 0x63);
    stm_snapshot_index *idx = stm_sync_snapshot_index(stm_fs_sync_for_test(fs));
    size_t before[2] = { 0, 0 }, after[2] = { 0, 0 };
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s1, &before[0]));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s2, &before[1]));

    stm_snapshot_lists_fail_for_test(idx, STM_OK, STM_EAGAIN);
    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, 1, s1, false), STM_EAGAIN);
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_FALSE(st.wedged);
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s1, &after[0]));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s2, &after[1]));
    STM_ASSERT_TRUE(before[0] == after[0] && before[1] == after[1]);
    st_files_are(fs, 1, FILES, 0x63);
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", s1, &clone));
    st_files_are(fs, clone, FILES, 0x61);
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, clone, NULL));
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    st_files_are(fs, 1, FILES, 0x63);

    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, s1, false));
    st_files_are(fs, 1, FILES, 0x61);
    st_done(fs);
}

/* A dataset can go while a deleted snapshot of it still owes: its entries are not the
 * live tree's, and go back all the same. */
STM_TEST(fs_a_destroyed_datasets_snapshots_still_give_back) {
    enum { FILES = 600, STEP = 100 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = st_mount("snapstep_destroy", 64u * ST_MIB, 16u * ST_MIB, &mopts);
    if (!fs) return;
    uint64_t ds = 0, snap = 0;
    (void)st_settle(fs, 16u);
    const uint64_t had = st_free_blocks(fs);
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "d", &ds));
    st_files(fs, ds, FILES, 0x71);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));
    st_files(fs, ds, FILES, 0x72);
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, ds, NULL), STM_EBUSY);
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, ds, NULL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_TRUE(st_owes(fs));
    fs = st_remount(fs, &mopts);
    if (!fs) return;
    STM_ASSERT_TRUE(st_owes(fs));
    stm_fs_set_lists_step_for_test(fs, STEP);
    STM_ASSERT_TRUE(st_settle(fs, 32u) >= FILES / STEP);
    STM_ASSERT_EQ(st_free_blocks(fs), had);
    st_done(fs);
}

/* ---- Files, their snapshots and a plain model of both ---- */

enum { SM_FILES = 8, SM_MOST = 70000, SM_SNAPS = 6, SM_OPS = 160 };

typedef struct {
    uint32_t len, xlen;         /* xlen 0: no xattr */
    uint8_t  xbyte;
    uint8_t  b[SM_MOST];
} sm_file;

typedef struct { sm_file f[SM_FILES]; } sm_tree;

typedef struct {
    sm_tree *live;
    struct { uint64_t id; sm_tree *t; } snap[SM_SNAPS];
    unsigned n;
} sm_model;

typedef struct {
    stm_fs           *fs;
    stm_fs_mount_opts mopts;
    uint64_t          r, ino[SM_FILES];
    unsigned          named, did[16];
    sm_model          m;
} sm_run;

static uint64_t sm_rand(sm_run *x, uint64_t below)
{
    x->r ^= x->r << 13;
    x->r ^= x->r >> 7;
    x->r ^= x->r << 17;
    return (x->r >> 11) % below;
}

static sm_tree *sm_copy(const sm_tree *t)
{
    sm_tree *c = malloc(sizeof *c);
    STM_ASSERT_TRUE(c != NULL);
    memcpy(c, t, sizeof *c);
    return c;
}

static void sm_drop(sm_model *m)
{
    for (unsigned i = 0; i < m->n; i++) free(m->snap[i].t);
    free(m->live);
    memset(m, 0, sizeof *m);
}

static sm_model sm_dup(const sm_model *m)
{
    sm_model c = *m;
    c.live = sm_copy(m->live);
    for (unsigned i = 0; i < m->n; i++) c.snap[i].t = sm_copy(m->snap[i].t);
    return c;
}

static const uint8_t SM_X[] = "user.x";

static void sm_is(sm_run *x, uint64_t ds, const sm_tree *t, const char *what)
{
    static uint8_t out[SM_MOST + 1u];
    for (unsigned i = 0; i < SM_FILES; i++) {
        const sm_file *f = &t->f[i];
        size_t at = 0, got = 1;
        stm_status s = STM_OK;
        while (at < sizeof out && got != 0u) {
            s = stm_fs_read(x->fs, ds, x->ino[i], at, out + at, sizeof out - at, &got);
            if (s != STM_OK) break;
            at += got;
        }
        if (s != STM_OK || at != f->len || memcmp(out, f->b, f->len) != 0)
            stm_test_info("%s, file %u: %s, %zu bytes of %u", what, i, stm_strerror(s),
                          at, f->len);
        STM_ASSERT_OK(s);
        STM_ASSERT_EQ(at, (size_t)f->len);
        STM_ASSERT_TRUE(memcmp(out, f->b, f->len) == 0);
        uint32_t n = 0;
        s = stm_fs_getxattr(x->fs, ds, x->ino[i], SM_X, sizeof SM_X - 1u, out,
                            sizeof out, &n);
        if (f->xlen == 0u) {
            STM_ASSERT_TRUE(s != STM_OK);
            continue;
        }
        STM_ASSERT_OK(s);
        STM_ASSERT_EQ(n, f->xlen);
        for (uint32_t k = 0; k < n; k++)
            if (out[k] != f->xbyte) { STM_ASSERT_EQ(out[k], f->xbyte); break; }
    }
}

/* A snapshot is read by a clone of it, which goes again. */
static void sm_snap_is(sm_run *x, unsigned i)
{
    uint64_t clone = 0;
    STM_ASSERT_OK(stm_fs_create_clone(x->fs, 1, "c", x->m.snap[i].id, &clone));
    sm_is(x, clone, x->m.snap[i].t, "a snapshot");
    STM_ASSERT_OK(stm_fs_destroy_dataset(x->fs, clone, NULL));
}

static void sm_write(sm_run *x)
{
    static const uint32_t most[] = { 200, 4096, 20000, SM_MOST };
    sm_file *f = &x->m.live->f[sm_rand(x, SM_FILES)];
    const uint64_t ino = x->ino[f - x->m.live->f];
    const uint32_t len = 1u + (uint32_t)sm_rand(x, most[sm_rand(x, 4)]);
    const uint32_t off = sm_rand(x, 2) ? 0u : (uint32_t)sm_rand(x, SM_MOST - len + 1u);
    const uint8_t key = (uint8_t)sm_rand(x, 256);
    for (uint32_t k = 0; k < len; k++)
        f->b[off + k] = (uint8_t)(key + k * 31u + (k >> 8));
    if (off + len > f->len) f->len = off + len;
    STM_ASSERT_OK(stm_fs_write(x->fs, 1, ino, off, f->b + off, len));
}

static void sm_cut(sm_run *x)
{
    sm_file *f = &x->m.live->f[sm_rand(x, SM_FILES)];
    const uint32_t len = sm_rand(x, 2) ? 0u : (uint32_t)sm_rand(x, f->len + 1u);
    memset(f->b + len, 0, f->len - len);
    f->len = len;
    STM_ASSERT_OK(stm_fs_truncate(x->fs, 1, x->ino[f - x->m.live->f], len));
}

static void sm_xattr(sm_run *x)
{
    static uint8_t v[60000];
    sm_file *f = &x->m.live->f[sm_rand(x, SM_FILES)];
    const uint64_t ino = x->ino[f - x->m.live->f];
    if (f->xlen != 0u && sm_rand(x, 3) == 0u) {
        STM_ASSERT_OK(stm_fs_removexattr(x->fs, 1, ino, SM_X, sizeof SM_X - 1u));
        f->xlen = 0;
        return;
    }
    f->xlen  = 1u + (uint32_t)sm_rand(x, sm_rand(x, 2) ? 100u : sizeof v);
    f->xbyte = (uint8_t)sm_rand(x, 256);
    memset(v, f->xbyte, f->xlen);
    STM_ASSERT_OK(stm_fs_setxattr(x->fs, 1, ino, SM_X, sizeof SM_X - 1u, v, f->xlen,
                                  0, NULL));
}

static void sm_share(sm_run *x)
{
    const uint64_t a = sm_rand(x, SM_FILES), b = sm_rand(x, SM_FILES);
    const sm_file *from = &x->m.live->f[a];
    sm_file *to = &x->m.live->f[b];
    if (a == b || from->len == 0u) return;
    STM_ASSERT_OK(stm_fs_truncate(x->fs, 1, x->ino[b], 0));
    memset(to->b, 0, SM_MOST);
    to->len = 0;
    const stm_status s = stm_fs_reflink(x->fs, 1, x->ino[a], 1, x->ino[b]);
    if (from->len <= STM_INODE_INLINE_MAX && s == STM_ENOTSUPPORTED)
        return;                         /* its bytes are in its record */
    STM_ASSERT_OK(s);
    memcpy(to->b, from->b, SM_MOST);
    to->len = from->len;
}

static void sm_tier(sm_run *x, bool cold)
{
    const uint64_t i = sm_rand(x, SM_FILES);
    if (x->m.live->f[i].len == 0u) return;
    const stm_status s = cold ? stm_fs_migrate_to_cold(x->fs, 1, x->ino[i])
                              : stm_fs_promote_to_hot(x->fs, 1, x->ino[i]);
    /* a file with a hole, one that is there already */
    STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOTSUPPORTED || s == STM_ENOENT);
}

static void sm_snapshot(sm_run *x)
{
    if (x->m.n == SM_SNAPS) return;
    char nm[16];
    const int l = snprintf(nm, sizeof nm, "s%u", x->named++);
    STM_ASSERT_OK(stm_fs_create_snapshot(x->fs, 1, nm, (size_t)l,
                                         &x->m.snap[x->m.n].id));
    x->m.snap[x->m.n++].t = sm_copy(x->m.live);
}

static void sm_delete(sm_run *x)
{
    if (x->m.n == 0u) return;
    const unsigned i = (unsigned)sm_rand(x, x->m.n);
    STM_ASSERT_OK(stm_fs_delete_snapshot(x->fs, x->m.snap[i].id, NULL));
    free(x->m.snap[i].t);
    memmove(&x->m.snap[i], &x->m.snap[i + 1u], (--x->m.n - i) * sizeof x->m.snap[0]);
}

static void sm_rollback(sm_run *x)
{
    if (x->m.n == 0u) return;
    const unsigned i = (unsigned)sm_rand(x, x->m.n);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(x->fs, 1, x->m.snap[i].id, false));
    memcpy(x->m.live, x->m.snap[i].t, sizeof *x->m.live);
    while (x->m.n > i + 1u) free(x->m.snap[--x->m.n].t);
}

static void sm_step(sm_run *x)
{
    static const uint64_t most[] = { 0, 1, 16, 60, 300, STM_FS_LISTS_NO_STEP };
    stm_fs_set_lists_step_for_test(x->fs, most[sm_rand(x, 6)]);
}

/* Changes no commit has, then the device as it is. */
static void sm_crash(sm_run *x)
{
    stm_sync *sync = stm_fs_sync_for_test(x->fs);
    STM_ASSERT_OK(stm_fs_commit(x->fs));
    sm_model disk = sm_dup(&x->m);
    const uint64_t gen = stm_sync_current_gen(sync);
    for (uint64_t n = 1u + sm_rand(x, 6); n-- > 0u;)
        switch (sm_rand(x, 4)) {
        case 0:  sm_write(x);  break;
        case 1:  sm_cut(x);    break;
        case 2:  sm_xattr(x);  break;
        default: sm_delete(x); break;
        }
    STM_ASSERT_OK(stm_fs_drain_for_test(x->fs));
    if (stm_sync_current_gen(sync) != gen) {    /* one of them committed */
        sm_drop(&disk);
        return;
    }
    x->did[15]++;
    x->fs = st_crash(x->fs, &x->mopts);
    sm_drop(&x->m);
    x->m = disk;
}

static void sm_go(uint64_t seed)
{
    static sm_run x;
    memset(&x, 0, sizeof x);
    x.r = seed * UINT64_C(0x9E3779B97F4A7C15) | 1u;
    x.fs = st_mount("snapstep_model", 64u * ST_MIB, 16u * ST_MIB, &x.mopts);
    if (!x.fs) return;
    uint64_t root = 0, nodes = 0, after = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(x.fs, 1, 0755u, 0, 0, &root));
    stm_status s = STM_OK;
    for (unsigned i = 0; i < SM_FILES; i++) {
        x.ino[i] = st_name(x.fs, root, "f", i, &s);
        STM_ASSERT_OK(s);
    }
    x.m.live = calloc(1, sizeof *x.m.live);
    STM_ASSERT_TRUE(x.m.live != NULL);
    (void)st_settle(x.fs, 16u);
    const uint64_t had = st_free_blocks(x.fs);
    STM_ASSERT_OK(stm_sync_meta_avail(stm_fs_sync_for_test(x.fs), &nodes));

    for (unsigned op = 0; x.fs && op < SM_OPS; op++) {
        const uint64_t k = sm_rand(&x, 100);
        const unsigned what = k < 30 ? 0u : k < 38 ? 1u : k < 45 ? 2u : k < 51 ? 3u
                            : k < 57 ? 4u : k < 60 ? 5u : k < 72 ? 6u : k < 80 ? 7u
                            : k < 88 ? 8u : k < 91 ? 9u : k < 95 ? 10u : k < 97 ? 11u
                            : 12u;
        x.did[what]++;
        switch (what) {
        case 0:  sm_write(&x);       break;
        case 1:  sm_cut(&x);         break;
        case 2:  sm_xattr(&x);       break;
        case 3:  sm_share(&x);       break;
        case 4:  sm_tier(&x, true);  break;
        case 5:  sm_tier(&x, false); break;
        case 6:  STM_ASSERT_OK(stm_fs_commit(x.fs)); break;
        case 7:  sm_snapshot(&x);    break;
        case 8:  sm_delete(&x);      break;
        case 9:  sm_rollback(&x);    break;
        case 10: sm_step(&x);        break;
        case 11: x.fs = st_remount(x.fs, &x.mopts); break;
        default: sm_crash(&x);       break;
        }
        if (!x.fs) return;
        if (op % 8u == 7u) sm_is(&x, 1, x.m.live, "live");
        if (op % 24u == 23u && x.m.n != 0u)
            sm_snap_is(&x, (unsigned)sm_rand(&x, x.m.n));
    }
    for (unsigned i = 0; i < x.m.n; i++) sm_snap_is(&x, i);
    stm_test_info("seed %llu: %u snapshots, %u deletes, %u rollbacks, %u mounts, %u "
                  "crashes; %u stand", (unsigned long long)seed, x.did[7], x.did[8],
                  x.did[9], x.did[11], x.did[15], x.m.n);

    /* Nothing is left of any of it. */
    while (x.m.n != 0u) sm_delete(&x);
    sm_is(&x, 1, x.m.live, "live, no snapshot left");
    for (unsigned i = 0; i < SM_FILES; i++) {
        char nm[8];
        const int l = snprintf(nm, sizeof nm, "f%u", i);
        STM_ASSERT_OK(stm_fs_truncate(x.fs, 1, x.ino[i], 0));
        if (x.m.live->f[i].xlen != 0u)
            STM_ASSERT_OK(stm_fs_removexattr(x.fs, 1, x.ino[i], SM_X, sizeof SM_X - 1u));
        STM_ASSERT_OK(stm_fs_unlink(x.fs, 1, root, (const uint8_t *)nm, (uint8_t)l));
    }
    stm_fs_set_lists_step_for_test(x.fs, 0);
    (void)st_settle(x.fs, 64u);
    size_t chunks = 99u;
    STM_ASSERT_OK(stm_cas_count(stm_sync_cas_index(stm_fs_sync_for_test(x.fs)), &chunks));
    STM_ASSERT_EQ(chunks, 0u);
    STM_ASSERT_EQ(st_free_blocks(x.fs), had);
    STM_ASSERT_OK(stm_sync_meta_avail(stm_fs_sync_for_test(x.fs), &after));
    if (after < nodes)
        stm_test_info("%llu nodes available, %llu at the start",
                      (unsigned long long)after, (unsigned long long)nodes);
    STM_ASSERT_TRUE(after + 4u >= nodes);
    sm_drop(&x.m);
    st_done(x.fs);
}

STM_TEST(fs_snapshots_are_what_a_plain_model_says_and_leave_nothing) {
    const uint64_t from = stm_test_seed();
    for (uint64_t seed = from; seed < from + 24u; seed++) sm_go(seed);
}

STM_TEST_MAIN("fs_snapshot_steps")
