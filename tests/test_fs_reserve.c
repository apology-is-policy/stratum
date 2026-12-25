/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of the deletes' reserve: the nodes of the metadata area no growing
 * op may take, so that whatever fills the pool, the ops that give room back are
 * still admitted, one after another, until nothing is left to go.
 */

#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/alloc.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree_engine.h>
#include <stratum/cas.h>
#include <stratum/dataset.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/snapshot.h>
#include <stratum/sync.h>
#include <stratum/types.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define RSV_MIB      (UINT64_C(1024) * 1024u)
#define RSV_PER_DIR  16u

static stm_fs *rsv_mount_on(const char *name, uint64_t device_bytes,
                            uint64_t area_bytes, stm_fs_mount_opts *mopts)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = device_bytes;
    if (area_bytes != 0u) fopts.bootstrap_size_bytes = area_bytes;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    *mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, mopts, &fs));
    return fs;
}

/* The metadata area fills up first. */
static stm_fs *rsv_mount(const char *name, uint64_t area_bytes,
                         stm_fs_mount_opts *mopts)
{
    return rsv_mount_on(name, 256u * RSV_MIB, area_bytes, mopts);
}

static void rsv_done(stm_fs *fs)
{
    if (fs) {
        stm_fs_stats st = {0};
        STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
        STM_ASSERT_FALSE(st.wedged);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static void rsv_dataset(stm_fs *fs, const char *name, uint64_t *ds,
                        uint64_t *root)
{
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, name, ds));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, *ds, 0755u, 0, 0, root));
}

/* A file of `len` bytes, all `byte`. */
static stm_status rsv_file(stm_fs *fs, uint64_t ds, uint64_t dir,
                           const char *name, uint8_t byte, size_t len,
                           uint64_t *ino)
{
    static uint8_t data[64u * 1024u];
    memset(data, byte, sizeof data);
    stm_status s = stm_fs_create_file(fs, ds, dir, (const uint8_t *)name,
                                      (uint8_t)strlen(name), 0100644u, 0, 0, ino);
    if (s == STM_OK) s = stm_fs_write(fs, ds, *ino, 0, data, len);
    return s;
}

/* Directories "d<k>" of small files under `root`, a commit after each, until
 * one is refused. */
static unsigned rsv_fill(stm_fs *fs, uint64_t ds, uint64_t root)
{
    stm_status s = STM_OK;
    unsigned k = 0;
    for (; s == STM_OK && k < 100000u; k++) {
        char nm[24];
        uint64_t dir = 0, ino = 0;
        const int l = snprintf(nm, sizeof nm, "d%u", k);
        s = stm_fs_mkdir(fs, ds, root, (const uint8_t *)nm, (uint8_t)l, 0755u, 0,
                         0, &dir);
        for (unsigned j = 0; s == STM_OK && j < RSV_PER_DIR; j++) {
            (void)snprintf(nm, sizeof nm, "f%u", j);
            s = rsv_file(fs, ds, dir, nm, 0x5Au, 4096u, &ino);
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    assert_metadata_full(fs);
    return k;
}

/* Directory "d<k>" and what it has, all in the next commit. */
static void rsv_drop_dir(stm_fs *fs, uint64_t ds, uint64_t root, unsigned k)
{
    char nm[24];
    uint64_t dir = 0;
    const int l = snprintf(nm, sizeof nm, "d%u", k);
    stm_status s = stm_fs_lookup(fs, ds, root, (const uint8_t *)nm, (uint8_t)l,
                                 &dir);
    if (s == STM_ENOENT) return;
    STM_ASSERT_OK(s);
    for (unsigned j = 0; j < RSV_PER_DIR; j++) {
        char f[24];
        const int n = snprintf(f, sizeof f, "f%u", j);
        s = stm_fs_unlink(fs, ds, dir, (const uint8_t *)f, (uint8_t)n);
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOENT);
    }
    STM_ASSERT_OK(stm_fs_rmdir(fs, ds, root, (const uint8_t *)nm, (uint8_t)l));
    STM_ASSERT_OK(stm_fs_commit(fs));
}

static bool rsv_hash_cb(const stm_cas_record *r, void *ctx)
{
    memcpy(ctx, r->content_hash, STM_CAS_HASH_LEN);
    return false;
}

/* The hash of a chunk the pool holds: a file of `ds` gone cold. */
static void rsv_chunk(stm_fs *fs, uint64_t ds, uint64_t root,
                      uint8_t hash[STM_CAS_HASH_LEN])
{
    uint64_t ino = 0;
    STM_ASSERT_OK(rsv_file(fs, ds, root, "cold", 0x33u, 64u * 1024u, &ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, ds, ino));
    STM_ASSERT_OK(stm_fs_commit(fs));
    memset(hash, 0, STM_CAS_HASH_LEN);
    STM_ASSERT_OK(stm_cas_iter(stm_sync_cas_index(stm_fs_sync_for_test(fs)),
                               rsv_hash_cb, hash));
    static const uint8_t zero[STM_CAS_HASH_LEN];
    STM_ASSERT_TRUE(memcmp(hash, zero, sizeof zero) != 0);
}

/* `n` references to the chunk on the lists of the newest snapshot of `ds`, as
 * so many cold records overwritten under it leave them. */
static void rsv_list_cold(stm_fs *fs, uint64_t ds,
                          const uint8_t hash[STM_CAS_HASH_LEN], unsigned n)
{
    stm_sync *sync = stm_fs_sync_for_test(fs);
    raw_claim_stores(fs, 0, n, 0);
    for (unsigned i = 0; i < n; i++) {
        bool deref = true;
        STM_ASSERT_OK(stm_cas_ref(stm_sync_cas_index(sync), hash));
        STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(
            stm_sync_snapshot_index(sync), ds, hash, &deref));
        STM_ASSERT_FALSE(deref);
    }
}

/* The reserve is there; answers what is available beside it. */
static uint64_t rsv_holds(stm_fs *fs, const char *when)
{
    uint64_t reserve = 0, avail = 0;
    stm_fs_deletes_reserve_for_test(fs, &reserve, &avail);
    if (reserve > avail)
        stm_test_info("%s: reserve %llu, available %llu", when,
                      (unsigned long long)reserve, (unsigned long long)avail);
    STM_ASSERT_TRUE(reserve <= avail);
    return avail > reserve ? avail - reserve : 0u;
}

/* A snapshot's delete moves its lists to the one before it, whose record gets
 * longer: out of line once past what a leaf takes, a node more. It frees
 * nothing. A full pool refuses it so, where many of them would have eaten the
 * reserve, and after that no delete at all would have been let in. The oldest's
 * moves nothing and is let in always: from it on, all of them go. */
STM_TEST(fs_newer_snapshots_deletes_leave_the_reserve_whole) {
    /* Two such lists fit a leaf each, and are too long for one together. */
    enum { VIEWS = 128, LISTED = 84 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount("rsv_newer", 4u * RSV_MIB, &mopts);
    if (!fs) return;
    uint64_t ds = 0, root = 0, full = 0, full_root = 0, snap[VIEWS];
    uint8_t hash[STM_CAS_HASH_LEN];
    rsv_dataset(fs, "views", &ds, &root);
    rsv_chunk(fs, ds, root, hash);
    for (unsigned i = 0; i < VIEWS; i++) {
        char nm[16];
        const int l = snprintf(nm, sizeof nm, "s%u", i);
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, nm, (size_t)l, &snap[i]));
        rsv_list_cold(fs, ds, hash, LISTED);
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    rsv_dataset(fs, "full", &full, &full_root);
    const unsigned dirs = rsv_fill(fs, full, full_root);
    const uint64_t beside = rsv_holds(fs, "full");

    unsigned went = 0, refused = 0;
    for (unsigned i = 1; i < VIEWS; i += 2u) {
        const stm_status s = stm_fs_delete_snapshot(fs, snap[i], NULL);
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOSPC);
        if (s == STM_OK) { went++; snap[i] = 0; } else refused++;
        STM_ASSERT_OK(stm_fs_commit(fs));
        (void)rsv_holds(fs, "a newer snapshot deleted");
    }
    stm_test_info("%llu nodes beside the reserve, %llu after %u of %u newer "
                  "snapshots went, %u refused", (unsigned long long)beside,
                  (unsigned long long)rsv_holds(fs, "all asked"), went,
                  (unsigned)VIEWS / 2u, refused);
    STM_ASSERT_TRUE(refused > 0u);

    for (unsigned i = 0; i < VIEWS; i++) {
        if (snap[i] == 0u) continue;
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap[i], NULL));
        STM_ASSERT_OK(stm_fs_commit(fs));
        (void)rsv_holds(fs, "the oldest snapshot deleted");
    }
    for (unsigned k = 0; k < dirs; k++) rsv_drop_dir(fs, full, full_root, k);
    rsv_done(fs);
}

/* Each dataset with a snapshot leaves that one's record due as its commit ends:
 * the nodes it wrote anew go on the list then, past the commit's own image. The
 * reserve holds the writing of all of them. */
STM_TEST(fs_the_reserve_holds_what_a_commit_leaves_due) {
    enum { DS = 12 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount("rsv_due", 0, &mopts);
    if (!fs) return;
    uint64_t ds[DS], root[DS], snap = 0, ino = 0;
    char nm[16];
    for (unsigned i = 0; i < DS; i++) {
        (void)snprintf(nm, sizeof nm, "v%u", i);
        rsv_dataset(fs, nm, &ds[i], &root[i]);
        STM_ASSERT_OK(rsv_file(fs, ds[i], root[i], "a", 1, 4096u, &ino));
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds[i], "s", 1, &snap));
    }
    for (unsigned many = 1; many <= DS; many++) {
        (void)snprintf(nm, sizeof nm, "b%u", many);
        for (unsigned i = 0; i < many; i++)
            STM_ASSERT_OK(rsv_file(fs, ds[i], root[i], nm, 2, 4096u, &ino));
        uint64_t held = 0, need = 0, avail = 0;
        stm_fs_deletes_reserve_for_test(fs, &held, &avail);
        STM_ASSERT_OK(stm_fs_commit(fs));
        stm_fs_deletes_reserve_for_test(fs, &need, &avail);
        if (need > held)
            stm_test_info("%u trees: held %llu, needed %llu", many,
                          (unsigned long long)held, (unsigned long long)need);
        STM_ASSERT_TRUE(need <= held);
    }
    rsv_done(fs);
}

/* The bytes of a leaf a snapshot's record takes. */
static uint64_t rsv_record_bytes(size_t name_len, unsigned cold)
{
    return stm_btree_engine_leaf_bytes(8u, 104u + name_len + 32u * cold);
}

/* A rollback empties the lists of the snapshot it goes back to. Out of line
 * they took a leaf the bytes of a reference, and the record without them fits
 * inline: it takes more. Here the leaf is as full as it gets before that, so it
 * splits, and the commit writes no more than was admitted. */
STM_TEST(fs_a_rollback_pays_for_a_record_that_comes_back_inline) {
    enum { LISTED = 200, FILLERS = 3 };
    const uint64_t cap = STM_BTNODE_PAYLOAD_CAP(STM_BTREE_ENGINE_NODE_SIZE);
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount("rsv_inline", 0, &mopts);
    if (!fs) return;
    char name[STM_SNAP_NAME_MAX];
    memset(name, 'n', sizeof name);
    uint64_t dir = 0, ino = 0, target = 0, id = 0, ds[FILLERS], root[FILLERS];
    uint8_t hash[STM_CAS_HASH_LEN];
    rsv_dataset(fs, "back", &id, &dir);
    const uint64_t back = id;
    rsv_chunk(fs, back, dir, hash);
    for (unsigned i = 0; i < FILLERS; i++) {
        char nm[8];
        (void)snprintf(nm, sizeof nm, "x%u", i);
        rsv_dataset(fs, nm, &ds[i], &root[i]);
        STM_ASSERT_OK(rsv_file(fs, ds[i], root[i], "a", 1, 4096u, &ino));
    }
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, back, name, 200u, &target));
    rsv_list_cold(fs, back, hash, LISTED);
    STM_ASSERT_OK(stm_fs_commit(fs));

    uint64_t left = cap - rsv_record_bytes(200u, LISTED);
    STM_ASSERT_TRUE(rsv_record_bytes(200u, 0) >
                    rsv_record_bytes(200u, LISTED) + 16u);
    for (unsigned i = 0; i < FILLERS; i++) {
        /* The last one takes what is left but for a few bytes. */
        const uint64_t want = i + 1u < FILLERS ? left / (FILLERS - i) : left - 8u;
        unsigned cold = 0;
        while (rsv_record_bytes(64u, cold + 1u) <= want) cold++;
        size_t len = 64u;
        while (len < STM_SNAP_NAME_MAX && rsv_record_bytes(len + 1u, cold) <= want)
            len++;
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds[i], name, len, &id));
        rsv_list_cold(fs, ds[i], hash, cold);
        STM_ASSERT_OK(stm_fs_commit(fs));
        left -= rsv_record_bytes(len, cold);
    }
    stm_sync_stores z;
    STM_ASSERT_OK(stm_sync_meta_stores(stm_fs_sync_for_test(fs), &z));
    stm_test_info("the snapshots' leaf has %llu bytes left of %llu, %llu leaves",
                  (unsigned long long)left, (unsigned long long)cap,
                  (unsigned long long)z.snapshots.debt.leaves);
    STM_ASSERT_EQ(z.snapshots.debt.leaves, 1u);
    STM_ASSERT_TRUE(left < 100u);

    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, back, target, false));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_sync_meta_stores(stm_fs_sync_for_test(fs), &z));
    STM_ASSERT_EQ(z.snapshots.debt.leaves, 2u);     /* the premise */
    rsv_done(fs);
}

/* A clone that filled the pool is all that can go: the origin's snapshot is
 * held for it, and a delete in either grows the area. Its destroy is let in,
 * then the snapshot's delete. */
STM_TEST(fs_a_clone_that_filled_the_pool_can_be_destroyed) {
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount("rsv_clone", 4u * RSV_MIB, &mopts);
    if (!fs) return;
    uint64_t ds = 0, root = 0, snap = 0, clone = 0, ino = 0;
    rsv_dataset(fs, "origin", &ds, &root);
    for (unsigned i = 0; i < 64u; i++) {
        char nm[16];
        (void)snprintf(nm, sizeof nm, "o%u", i);
        STM_ASSERT_OK(rsv_file(fs, ds, root, nm, 1, 4096u, &ino));
    }
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", snap, &clone));
    (void)rsv_fill(fs, clone, root);
    (void)rsv_holds(fs, "full");
    STM_ASSERT_ERR(stm_fs_delete_snapshot(fs, snap, NULL), STM_EBUSY);
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, clone, NULL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    (void)rsv_holds(fs, "the clone destroyed");
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, NULL));
    STM_ASSERT_OK(stm_fs_commit(fs));
    rsv_done(fs);
}

/* The runs a delete frees leave the allocator's tree with a later commit, and what
 * that writes is no op's to pay: a commit sweeps what it has the room for. So when
 * the oldest snapshot of a full pool has gone, its list full of runs all over that
 * tree, a directory goes at once, and the next snapshot, and one more directory,
 * no commit asked for between them; and all the runs are free a few commits on. */
STM_TEST(fs_a_delete_that_freed_much_does_not_hold_up_the_next) {
    enum { RUNS = 28000, STEP = 2000, VIEWS = 2, DIRS = 2,     /* two blocks each */
           LISTED = STM_SNAP_DEAD_LIST_MAX };
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount_on("rsv_next", 512u * RSV_MIB, 8u * RSV_MIB, &mopts);
    if (!fs) return;
    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_alloc *a = stm_sync_alloc(sync, 0);
    uint64_t ds = 0, root = 0, full = 0, full_root = 0, dir = 0, snap[VIEWS];
    uint64_t *run = calloc(RUNS, sizeof *run);
    STM_ASSERT(run != NULL);
    rsv_dataset(fs, "views", &ds, &root);
    for (unsigned i = 0; i < RUNS; i++) {
        if (i % STEP == 0u) {
            STM_ASSERT_OK(stm_fs_commit(fs));
            raw_claim_stores(fs, STEP, 0, 0);
        }
        STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &run[i]));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    for (unsigned v = 0; v < VIEWS; v++) {
        char nm[16];
        const int l = snprintf(nm, sizeof nm, "s%u", v);
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, nm, (size_t)l, &snap[v]));
        raw_claim_stores(fs, 0, LISTED, 0);
        for (unsigned k = 0; k < LISTED; k++) {
            bool now = true;
            STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
                stm_sync_snapshot_index(sync), ds,
                run[(k * VIEWS + v) * (RUNS / (LISTED * VIEWS))], &now));
            STM_ASSERT_FALSE(now);
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    free(run);
    rsv_dataset(fs, "full", &full, &full_root);
    for (unsigned k = 0; k < DIRS; k++) {
        char nm[16];
        const int l = snprintf(nm, sizeof nm, "e%u", k);
        STM_ASSERT_OK(stm_fs_mkdir(fs, full, full_root, (const uint8_t *)nm,
                                   (uint8_t)l, 0755u, 0, 0, &dir));
    }
    (void)rsv_fill(fs, full, full_root);
    for (unsigned k = 0; k < 100000u; k++) {    /* and what a smaller op finds */
        char nm[16];
        uint64_t ino = 0;
        const int l = snprintf(nm, sizeof nm, "z%u", k);
        const stm_status s = stm_fs_create_file(fs, full, full_root,
                                                (const uint8_t *)nm, (uint8_t)l,
                                                0100644u, 0, 0, &ino);
        if (s == STM_ENOSPC) break;
        STM_ASSERT_OK(s);
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 0u);
    stm_sync_stores z;
    STM_ASSERT_OK(stm_sync_meta_stores(sync, &z));
    stm_test_info("%llu leaves of the allocator, %llu nodes beside the reserve",
                  (unsigned long long)z.alloc.debt.leaves,
                  (unsigned long long)rsv_holds(fs, "full"));
    STM_ASSERT_TRUE(z.alloc.debt.leaves >= 40u);

    for (unsigned k = 0; k < VIEWS; k++) {
        char nm[16];
        const int l = snprintf(nm, sizeof nm, "e%u", k);
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap[k], NULL));
        STM_ASSERT_OK(stm_fs_rmdir(fs, full, full_root, (const uint8_t *)nm,
                                   (uint8_t)l));
    }
    unsigned commits = 0;
    for (; commits < 16u; commits++) {
        STM_ASSERT_OK(stm_fs_commit(fs));
        (void)rsv_holds(fs, "after the deletes");
        if (stm_sync_pending_free_blocks(sync) == 0u) break;
    }
    stm_test_info("every run free after %u commits", commits + 1u);
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 0u);
    rsv_done(fs);
}

/* The records of a directory's files lie side by side, so what goes with it are
 * whole leaves: a quarter of the directories, deleted in the order they were made,
 * gives back an eighth of the nodes and more, and so many come back in again. */
STM_TEST(fs_a_directorys_files_give_their_nodes_back) {
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount("rsv_dirs", 4u * RSV_MIB, &mopts);
    if (!fs) return;
    uint64_t ds = 0, root = 0, reserve = 0, full = 0, avail = 0;
    rsv_dataset(fs, "d", &ds, &root);
    const unsigned dirs = rsv_fill(fs, ds, root);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_deletes_reserve_for_test(fs, &reserve, &full);
    STM_ASSERT_TRUE(dirs >= 64u);
    for (unsigned k = dirs / 4u; k < dirs / 2u; k++) rsv_drop_dir(fs, ds, root, k);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_deletes_reserve_for_test(fs, &reserve, &avail);
    const uint64_t nodes = 4u * RSV_MIB / (STM_BOOTSTRAP_NODE_BLOCKS * 4096u);
    stm_test_info("%u of %u directories gave %llu nodes back, of an area of %llu",
                  dirs / 4u, dirs, (unsigned long long)(avail - full),
                  (unsigned long long)nodes);
    STM_ASSERT_TRUE(avail >= full + nodes / 8u);
    rsv_done(fs);
}

/* Take nodes out of the metadata area until `beside` are left beside the reserve:
 * what a pool full of small files has, without writing them. */
static void rsv_take_nodes(stm_fs *fs, uint64_t beside)
{
    stm_bootstrap *b = stm_alloc_bootstrap(stm_sync_alloc(stm_fs_sync_for_test(fs),
                                                          0));
    uint64_t at = 0;
    for (unsigned k = 0; k < 8u; k++) {     /* the count is the last commit's */
        uint64_t over = rsv_holds(fs, "taking nodes");
        if (over <= beside) break;
        stm_status s = STM_OK;
        for (over -= beside; over != 0u && s == STM_OK; over--)
            s = stm_bootstrap_reserve(b, STM_BOOTSTRAP_NODE_BLOCKS, 0, &at);
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOSPC);    /* some are not free yet */
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_TRUE(rsv_holds(fs, "nodes taken") <= beside);
    assert_metadata_full(fs);
}

/* Runs another hold keeps, let go of as a reclaim begins its `at`th round. */
typedef struct {
    stm_alloc *a;
    uint64_t   run[4];
    unsigned   rounds, at;
} rsv_later;

static void rsv_lets_go(bool locked, void *arg)
{
    rsv_later *l = arg;
    if (locked || ++l->rounds != l->at) return;
    for (unsigned i = 0; i < 4u; i++)
        STM_ASSERT_OK(stm_alloc_unpin(l->a, l->run[i]));
}

/* A send held many freed runs while the pool filled up. Once it ends each commit
 * sweeps what it has the nodes for, in the order of the addresses, and the run
 * at the highest comes back last. A write waits for no more commits than it
 * needs: a small one for the first that sweeps, one that needs that last run for
 * all of them. The freed runs lie in every leaf, more than two commits rewrite.
 * And it does wait for them all: runs that lie before the last one and become due
 * meanwhile, more blocks than it waited for, are swept too and end nothing. */
STM_TEST(fs_a_reclaim_goes_on_while_the_sweep_has_no_room_for_all) {
    enum { RUNS = 100000, STEP = 2000, FREED = 1000, WHOLE = 8192, LATER = 3072 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount_on("rsv_sweeps", 1024u * RSV_MIB, 12u * RSV_MIB,
                              &mopts);
    if (!fs) return;
    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_alloc *a = stm_sync_alloc(sync, 0);
    uint64_t whole = 0, held = 0, at = 0;
    rsv_later later = { .a = a, .at = 2u };
    uint64_t *run = calloc(RUNS, sizeof *run);
    STM_ASSERT(run != NULL);
    for (unsigned i = 0; i < RUNS; i++) {
        if (i % STEP == 0u) {
            STM_ASSERT_OK(stm_fs_commit(fs));
            raw_claim_stores(fs, STEP + 4u, 0, 0);
        }
        STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &run[i]));
        if (i >= RUNS / 4u * 3u && i < RUNS / 4u * 3u + 4u) {
            uint64_t *l = &later.run[i - RUNS / 4u * 3u];
            STM_ASSERT_OK(stm_alloc_reserve(a, LATER, 0, l));
            STM_ASSERT_OK(stm_alloc_pin(a, *l));
        }
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    raw_claim_stores(fs, 1, 0, 0);
    STM_ASSERT_OK(stm_alloc_reserve(a, WHOLE, 0, &whole));
    STM_ASSERT_OK(stm_fs_commit(fs));

    STM_ASSERT_OK(stm_alloc_barrier_raise(a, &held));
    raw_claim_stores(fs, 0, FREED + 5u, 0);
    STM_ASSERT_OK(stm_alloc_free(a, whole, stm_sync_current_gen(sync)));
    for (unsigned i = 0; i < 4u; i++)
        STM_ASSERT_OK(stm_alloc_free(a, later.run[i], stm_sync_current_gen(sync)));
    for (unsigned k = 0; k < FREED; k++)
        STM_ASSERT_OK(stm_alloc_free(a, run[k * (RUNS / FREED)],
                                     stm_sync_current_gen(sync)));
    free(run);
    STM_ASSERT_OK(stm_fs_commit(fs));

    rsv_take_nodes(fs, 20u);
    for (uint64_t want = 32768u; want != 0u;) {            /* the data left */
        raw_claim_stores(fs, 1, 0, 0);
        const stm_status s = stm_alloc_reserve(a, want, 0, &at);
        if (s == STM_ENOSPC) want /= 2u;
        else STM_ASSERT_OK(s);
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 0u);      /* all held */
    STM_ASSERT_OK(stm_alloc_barrier_drop(a, held));
    STM_ASSERT_TRUE(stm_sync_pending_free_blocks(sync) >= FREED + WHOLE);

    uint64_t gen = stm_sync_current_gen(sync);
    const uint64_t due = stm_sync_pending_free_blocks(sync);
    STM_ASSERT_OK(stm_fs_reserve(fs, 1u, 0, &at));
    const uint64_t few = (stm_sync_current_gen(sync) - gen) / 2u,
                   left = stm_sync_pending_free_blocks(sync);
    stm_test_info("a small run came back after %llu commits, %llu of %llu blocks "
                  "still due", (unsigned long long)few, (unsigned long long)left,
                  (unsigned long long)due);
    STM_ASSERT_TRUE(few == 1u && left >= WHOLE);
    STM_ASSERT_TRUE(left < 4u * LATER);     /* or the count of them says nothing */
    gen = stm_sync_current_gen(sync);
    stm_fs_set_reclaim_hook_for_test(fs, rsv_lets_go, &later);
    STM_ASSERT_OK(stm_fs_reserve(fs, WHOLE, 0, &at));
    stm_fs_set_reclaim_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_TRUE(later.rounds > later.at);
    STM_ASSERT_EQ(at, whole);
    const uint64_t commits = (stm_sync_current_gen(sync) - gen) / 2u;
    stm_test_info("the whole run came back after %llu more",
                  (unsigned long long)commits);
    STM_ASSERT_TRUE(commits >= 2u);     /* or the pool was not full enough */
    STM_ASSERT_TRUE(commits <= 8u);     /* a leaf costs its nodes once */
    rsv_done(fs);
}

/* Runs that lay together and went together give back whole leaves of the
 * allocator's tree. A commit that holds the reserve sweeps only what it has the
 * nodes for, so an op too big for what the first one gives waits for the next:
 * STM_ENOSPC would say of the pool what is true of one commit. */
STM_TEST(fs_a_refused_op_waits_for_the_sweeps_that_give_nodes_back) {
    enum { RUNS = 28000, STEP = 2000, PIECES = 1200 };
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount_on("rsv_back", 512u * RSV_MIB, 8u * RSV_MIB, &mopts);
    if (!fs) return;
    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_alloc *a = stm_sync_alloc(sync, 0);
    uint64_t ds = 0, root = 0, held = 0, ino = 0;
    rsv_dataset(fs, "d", &ds, &root);
    uint64_t *run = calloc(RUNS, sizeof *run);
    STM_ASSERT(run != NULL);
    for (unsigned i = 0; i < RUNS; i++) {
        if (i % STEP == 0u) {
            STM_ASSERT_OK(stm_fs_commit(fs));
            raw_claim_stores(fs, STEP, 0, 0);
        }
        STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &run[i]));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_alloc_barrier_raise(a, &held));
    for (unsigned i = 0; i < RUNS; i++) {
        if (i % STEP == 0u) {
            STM_ASSERT_OK(stm_fs_commit(fs));
            raw_claim_stores(fs, 0, STEP, 0);
        }
        STM_ASSERT_OK(stm_alloc_free(a, run[i], stm_sync_current_gen(sync)));
    }
    free(run);
    STM_ASSERT_OK(stm_fs_commit(fs));
    rsv_take_nodes(fs, 24u);
    STM_ASSERT_OK(stm_alloc_barrier_drop(a, held));
    STM_ASSERT_EQ(stm_sync_pending_free_blocks(sync), 2u * RUNS);

    STM_ASSERT_OK(stm_fs_create_file(fs, ds, root, (const uint8_t *)"one", 3,
                                     0100644u, 0, 0, &ino));  /* the epoch grows */
    const uint64_t gen = stm_sync_current_gen(sync);
    const stm_sync_store_growth g = { .data_pieces = PIECES };
    const stm_status s = stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g);
    const uint64_t commits = (stm_sync_current_gen(sync) - gen) / 2u;
    stm_test_info("%s after %llu commits, %llu of %u blocks still due",
                  s == STM_OK ? "let in" : "refused", (unsigned long long)commits,
                  (unsigned long long)stm_sync_pending_free_blocks(sync), 2u * RUNS);
    STM_ASSERT_OK(s);
    STM_ASSERT_TRUE(commits >= 2u);         /* or the first one gave enough */
    rsv_done(fs);
}

/* However many records a clone drops, the reserve holds its destroy: with an
 * allocator's tree of many leaves the two full lists of a snapshot's delete
 * touch fewer of them. */
STM_TEST(fs_the_reserve_holds_a_clones_destroy_whatever_it_drops) {
    stm_fs_mount_opts mopts;
    stm_fs *fs = rsv_mount("rsv_price", 0, &mopts);
    if (!fs) return;
    uint64_t ds = 0, root = 0, snap = 0, clone = 0;
    stm_sync_stores z;
    rsv_dataset(fs, "origin", &ds, &root);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "s", 1, &snap));
    STM_ASSERT_OK(stm_sync_meta_stores(stm_fs_sync_for_test(fs), &z));
    STM_ASSERT_EQ(z.clones, 0u);
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", snap, &clone));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_sync_meta_stores(stm_fs_sync_for_test(fs), &z));
    STM_ASSERT_EQ(z.clones, 1u);
    STM_ASSERT_TRUE(z.most_keys >= 1u);

    z.alloc.records       = 400000u;
    z.alloc.debt.leaves   = 900u;
    z.alloc.debt.internal = 7u;
    z.alloc.debt.height   = 3u;
    const uint64_t reserve = stm_fs_deletes_reserve_over_for_test(fs, &z);
    uint64_t most = 0;
    for (uint64_t drops = 1; drops <= 1000000u; drops *= 10u) {
        const stm_sync_store_growth g = {
            .data_drops = drops, .dataset_edits = 1u, .snapshot_edits = 1u,
            .key_edits = z.most_keys,
        };
        stm_sync_store_price p;
        stm_sync_meta_price(&z, &g, &p);
        STM_ASSERT_TRUE(p.writes <= reserve);
        if (p.writes > most) most = p.writes;
    }
    /* The premise: without a clone about, less is held than that. */
    z.clones = 0;
    const uint64_t plain = stm_fs_deletes_reserve_over_for_test(fs, &z);
    stm_test_info("a clone's destroy %llu nodes, reserve %llu, %llu with no "
                  "clone", (unsigned long long)most, (unsigned long long)reserve,
                  (unsigned long long)plain);
    STM_ASSERT_TRUE(plain < most);
    /* The claim that makes the first clone leaves the next that much. */
    const stm_sync_store_growth first = {
        .datasets = 1u, .clones = 1u, .snapshot_edits = 1u, .keys = 1u,
    };
    stm_sync_store_price made;
    stm_sync_meta_price(&z, &first, &made);
    STM_ASSERT_TRUE(stm_fs_deletes_reserve_over_for_test(fs, &made.after) >= most);
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, clone, NULL));
    STM_ASSERT_OK(stm_sync_meta_stores(stm_fs_sync_for_test(fs), &z));
    STM_ASSERT_EQ(z.clones, 0u);
    rsv_done(fs);
}

STM_TEST_MAIN("fs_reserve")
