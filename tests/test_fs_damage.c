/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of a damaged dataset (OPEN-BUGS (ca)): a node of one dataset's
 * live tree that fails its check at mount refuses that dataset, and the
 * rest of the pool mounts, serves and commits. Each damaged run has an
 * undamaged twin one variable away.
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/alloc.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/btree_engine.h>
#include <stratum/cas.h>
#include <stratum/cas_testing.h>
#include <stratum/dataset.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/metakey.h>
#include <stratum/send_recv.h>
#include <stratum/snapshot.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>
#include <stratum/types.h>

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint8_t k_bytes_a[] = "the pool's own dataset";
static const uint8_t k_bytes_b[] = "the dataset that is damaged";

typedef struct {
    uint64_t b;        /* the second dataset */
    uint64_t rb;       /* its root directory */
    uint64_t fa;       /* a file in dataset 1 */
    uint64_t fb;       /* a file in b */
    uint64_t fr;       /* a file in b with a record */
    uint64_t fc;       /* two empty files in b */
    uint64_t fd;
    uint64_t snap;     /* a snapshot of b */
    uint64_t behind;   /* one behind it */
    uint64_t root_a;   /* the trees' roots at the unmount */
    uint64_t root_b;
} dmg_pool_ids;

static uint64_t dmg_root_of(stm_fs *fs, uint64_t ds)
{
    stm_dataset_entry e;
    memset(&e, 0, sizeof e);
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, ds, &e));
    return e.di_tree_root;
}

static void dmg_smash(uint64_t paddr)
{
    uint8_t junk[4096];
    memset(junk, 0x5a, sizeof junk);
    int fd = open(g_tmp_path, O_WRONLY);
    STM_ASSERT(fd >= 0);
    if (fd < 0) return;
    ssize_t w = pwrite(fd, junk, sizeof junk,
                       (off_t)(stm_paddr_offset(paddr) * 4096u));
    STM_ASSERT_EQ(w, (ssize_t)sizeof junk);
    close(fd);
}

/* Formats and mounts a pool with dataset 1 and a dataset "b", a file in
 * each, a snapshot of b, and `extra` more files in b (to give its tree
 * more than one node); commits and unmounts. */
static void dmg_build_of(uint64_t bytes, const char *tag, unsigned extra, dmg_pool_ids *ids)
{
    memset(ids, 0, sizeof *ids);
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = bytes;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t r = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &r));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "b", &ids->b));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ids->b, 0755u, 0, 0, &ids->rb));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, 1, (const uint8_t *)"fa", 2,
                                     0644u, 0, 0, &ids->fa));
    STM_ASSERT_OK(stm_fs_create_file(fs, ids->b, ids->rb,
                                     (const uint8_t *)"fb", 2,
                                     0644u, 0, 0, &ids->fb));
    STM_ASSERT_OK(stm_fs_create_file(fs, ids->b, ids->rb,
                                     (const uint8_t *)"fr", 2,
                                     0644u, 0, 0, &ids->fr));
    STM_ASSERT_OK(stm_fs_create_file(fs, ids->b, ids->rb,
                                     (const uint8_t *)"fc", 2,
                                     0644u, 0, 0, &ids->fc));
    STM_ASSERT_OK(stm_fs_create_file(fs, ids->b, ids->rb,
                                     (const uint8_t *)"fd", 2,
                                     0644u, 0, 0, &ids->fd));
    static uint8_t rec[8192];
    memset(rec, 'R', sizeof rec);
    STM_ASSERT_OK(stm_fs_write(fs, ids->b, ids->fr, 0, rec, sizeof rec));
    STM_ASSERT_OK(stm_fs_write(fs, 1, ids->fa, 0, k_bytes_a, sizeof k_bytes_a));
    STM_ASSERT_OK(stm_fs_write(fs, ids->b, ids->fb, 0, k_bytes_b,
                               sizeof k_bytes_b));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, ids->b, "s", 1, &ids->snap));
    for (unsigned i = 0; i < extra; i++) {
        char nm[40];
        int n = snprintf(nm, sizeof nm, "file-with-a-long-name-%04u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, ids->b, ids->rb,
                                         (const uint8_t *)nm, (uint8_t)n,
                                         0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    ids->root_a = dmg_root_of(fs, 1);
    ids->root_b = dmg_root_of(fs, ids->b);
    STM_ASSERT(ids->root_a != 0u && ids->root_b != 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
}

static void dmg_build(const char *tag, unsigned extra, dmg_pool_ids *ids)
{
    dmg_build_of(TEST_DEVICE_BYTES, tag, extra, ids);
}

static stm_fs *dmg_mount(bool read_only, stm_status *out_mount)
{
    stm_fs_mount_opts mopts = rw_mount_opts();
    mopts.read_only = read_only;
    stm_fs *fs = NULL;
    *out_mount = stm_fs_mount(g_tmp_path, &mopts, &fs);
    return fs;
}

static bool dmg_reads(stm_fs *fs, uint64_t ds, uint64_t ino,
                      const uint8_t *want, size_t len)
{
    uint8_t buf[64];
    size_t got = 0;
    if (stm_fs_read(fs, ds, ino, 0, buf, len, &got) != STM_OK) return false;
    return got == len && memcmp(buf, want, len) == 0;
}

/* One op of the battery: its name and what it answered. */
typedef struct { const char *op; stm_status rc; } dmg_rc;
enum { DMG_OPS = 22 };

/* Every kind of op on dataset b, in an order in which each succeeds on a
 * whole b; init_dataset_root on a rooted dataset answers STM_EEXIST. */
static void dmg_battery(stm_fs *fs, const dmg_pool_ids *id, dmg_rc out[DMG_OPS])
{
    const uint64_t b = id->b, rb = id->rb, fb = id->fb;
    unsigned k = 0;
    uint8_t buf[64];
    size_t got = 0;
    uint64_t ino = 0, cur = 0, copied = 0;
    struct stm_inode_value iv;
    stm_fs_dirent_entry ents[4];
    size_t nret = 0;
    uint32_t xsz = 0;
    bool replaced = false;
#define DMG_OP(name, call) do { out[k].op = (name); out[k].rc = (call); k++; } while (0)
    DMG_OP("read", stm_fs_read(fs, b, fb, 0, buf, sizeof k_bytes_b, &got));
    static uint8_t rec[8192];
    memset(rec, 'r', sizeof rec);
    DMG_OP("write", stm_fs_write(fs, b, fb, 0, "W", 1));
    DMG_OP("write-record", stm_fs_write(fs, b, id->fr, 8192, rec, sizeof rec));
    DMG_OP("stat", stm_fs_stat(fs, b, fb, &iv));
    DMG_OP("lookup", stm_fs_lookup(fs, b, rb, (const uint8_t *)"fb", 2, &ino));
    DMG_OP("readdir", stm_fs_readdir(fs, b, rb, rb, 0, &cur, ents, 4, &nret));
    DMG_OP("create", stm_fs_create_file(fs, b, rb, (const uint8_t *)"n1", 2,
                                        0644u, 0, 0, &ino));
    DMG_OP("mkdir", stm_fs_mkdir(fs, b, rb, (const uint8_t *)"d1", 2,
                                 0755u, 0, 0, &ino));
    DMG_OP("symlink", stm_fs_symlink(fs, b, rb, (const uint8_t *)"s1", 2,
                                     (const uint8_t *)"fb", 2, 0, 0, &ino));
    DMG_OP("link", stm_fs_link(fs, b, rb, (const uint8_t *)"fb", 2,
                               rb, (const uint8_t *)"l1", 2));
    DMG_OP("rename", stm_fs_rename(fs, b, rb, (const uint8_t *)"l1", 2,
                                   rb, (const uint8_t *)"l2", 2, 0));
    DMG_OP("setxattr", stm_fs_setxattr(fs, b, fb, (const uint8_t *)"user.k", 6,
                                       (const uint8_t *)"v", 1, 0, &replaced));
    DMG_OP("getxattr", stm_fs_getxattr(fs, b, fb, (const uint8_t *)"user.k", 6,
                                       buf, sizeof buf, &xsz));
    DMG_OP("truncate", stm_fs_truncate(fs, b, fb, 4));
    DMG_OP("fallocate", stm_fs_fallocate(fs, b, fb, 0, 8, 0));
    DMG_OP("reflink", stm_fs_reflink(fs, b, id->fr, b, id->fc));
    DMG_OP("copy", stm_fs_copy_file_range(fs, b, id->fr, 0, b, id->fd, 0,
                                          16384, &copied));   /* fr's size */
    DMG_OP("unlink", stm_fs_unlink(fs, b, rb, (const uint8_t *)"l2", 2));
    stm_sync *s = stm_fs_sync_for_test(fs);
    const uint64_t gen = stm_sync_current_gen(s);
    DMG_OP("snapshot", stm_fs_create_snapshot(fs, b, "s2", 2, &cur));
    DMG_OP("init-root", stm_fs_init_dataset_root(fs, b, 0755u, 0, 0, &ino));
    DMG_OP("rollback", stm_fs_rollback_snapshot(fs, b, id->snap, true));
    DMG_OP("clone", stm_fs_create_clone(fs, 1, "c", id->snap, &ino));
    /* Refused, each answers before it commits anything. */
    if (stm_fs_dataset_damaged(fs, b))
        STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
#undef DMG_OP
    STM_ASSERT_EQ(k, (unsigned)DMG_OPS);
}

/* `snap_whole`: the battery's snapshot of b reads whole, so its clone is
 * made even when b is damaged (vote 182). */
static void dmg_expect(const dmg_rc rc[DMG_OPS], bool damaged, bool snap_whole)
{
    for (unsigned i = 0; i < DMG_OPS; i++) {
        stm_status want = damaged ? STM_ECORRUPT
                        : (strcmp(rc[i].op, "init-root") == 0 ? STM_EEXIST
                                                               : STM_OK);
        if (snap_whole && strcmp(rc[i].op, "clone") == 0) want = STM_OK;
        if (rc[i].rc != want)
            fprintf(stderr, "  op %s answered %d, want %d\n",
                    rc[i].op, (int)rc[i].rc, (int)want);
        STM_ASSERT_EQ(rc[i].rc, want);
    }
}

/* The damaged run and its whole twin: the same pool, the same ops. */
static void dmg_one(bool damage)
{
    dmg_pool_ids id;
    dmg_build(damage ? "dmg_one" : "dmg_whole", 0, &id);
    if (damage) dmg_smash(id.root_b);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_EQ(stm_fs_dataset_damaged(fs, id.b), damage);
    STM_ASSERT(!stm_fs_dataset_damaged(fs, 1));
    STM_ASSERT_EQ(stm_fs_damaged_count(fs), damage ? 1u : 0u);
    /* The reconcile could not mark b's tree, so it swept nothing. */
    STM_ASSERT_EQ(stm_fs_reconcile_status(fs), damage ? STM_ECORRUPT : STM_OK);
    /* The set is sealed once the mount hands the fs out. */
    STM_ASSERT_ERR(stm_dataset_index_mark_damaged(
                       stm_sync_dataset_index(stm_fs_sync_for_test(fs)), 1,
                       STM_ECORRUPT), STM_EBUSY);
    STM_ASSERT(!stm_fs_dataset_damaged(fs, 1));

    /* What needs nothing inside b still works. */
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, id.b, &e));
    uint64_t found = 0, child = 0;
    STM_ASSERT_OK(stm_fs_lookup_child_dataset(fs, 1, "b", 1, &found));
    STM_ASSERT_EQ(found, id.b);
    STM_ASSERT_OK(stm_fs_set_dataset_property(fs, id.b, STM_PROP_COMPRESS, 1));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, id.b, "child", &child));

    /* Dataset 1 serves before b's ops... */
    STM_ASSERT(dmg_reads(fs, 1, id.fa, k_bytes_a, sizeof k_bytes_a));
    dmg_rc rc[DMG_OPS];
    dmg_battery(fs, &id, rc);
    /* The snapshot's tree is the live one: the smash reaches it too. */
    dmg_expect(rc, damage, !damage);

    /* A policy pass over the pool says which dataset it could not touch. */
    STM_ASSERT_OK(stm_fs_set_dataset_property(fs, id.b, STM_PROP_TIERING, 1));
    stm_fs_migrate_policy_params mp;
    memset(&mp, 0, sizeof mp);
    mp.min_age_txgs = UINT64_MAX;               /* nothing old enough to move */
    stm_fs_migrate_policy_pass_all_stats ps;
    memset(&ps, 0, sizeof ps);
    STM_ASSERT_OK(stm_fs_migrate_policy_pass_all(fs, &mp, &ps));
    STM_ASSERT_EQ(ps.last_err, damage ? STM_ECORRUPT : STM_OK);
    if (damage) STM_ASSERT_EQ(ps.last_err_dataset_id, id.b);
    stm_fs_promote_policy_params pp;
    memset(&pp, 0, sizeof pp);
    stm_fs_promote_policy_pass_all_stats pps;
    memset(&pps, 0, sizeof pps);
    STM_ASSERT_OK(stm_fs_promote_policy_pass_all(fs, &pp, &pps));
    STM_ASSERT_EQ(pps.last_err, damage ? STM_ECORRUPT : STM_OK);
    if (damage) STM_ASSERT_EQ(pps.last_err_dataset_id, id.b);

    /* ...and after them it writes and commits: nothing wedged. */
    static const uint8_t later[] = "written after the mount";
    static uint8_t rec[8192];
    memset(rec, 'L', sizeof rec);
    memcpy(rec, later, sizeof later);
    STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, rec, sizeof rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(dmg_reads(fs, 1, id.fa, later, sizeof later));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    /* Each mount finds the damage again; dataset 1 kept its write. */
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_EQ(stm_fs_dataset_damaged(fs, id.b), damage);
    STM_ASSERT(dmg_reads(fs, 1, id.fa, later, sizeof later));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_damaged_dataset_refuses_only_itself_at_mount)
{
    dmg_one(true);
}

STM_TEST(fs_the_same_pool_whole_serves_both_datasets)
{
    dmg_one(false);
}

/* The walk meets the damage at the first dataset it reads: dataset 1. */
STM_TEST(fs_damage_to_the_pools_first_dataset_spares_the_others)
{
    dmg_pool_ids id;
    dmg_build("dmg_first", 0, &id);
    dmg_smash(id.root_a);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT(stm_fs_dataset_damaged(fs, 1));
    STM_ASSERT(!stm_fs_dataset_damaged(fs, id.b));
    STM_ASSERT(dmg_reads(fs, id.b, id.fb, k_bytes_b, sizeof k_bytes_b));
    uint8_t buf[64];
    size_t got = 0;
    STM_ASSERT_ERR(stm_fs_read(fs, 1, id.fa, 0, buf, sizeof buf, &got),
                   STM_ECORRUPT);
    static uint8_t rec[8192];
    memset(rec, 'Z', sizeof rec);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fr, 0, rec, sizeof rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

typedef struct { uint64_t *p; size_t n, cap; } dmg_paddrs;

static int dmg_collect(uint64_t paddr, void *ctx)
{
    dmg_paddrs *v = ctx;
    if (v->n == v->cap) {
        size_t nc = v->cap ? v->cap * 2u : 64u;
        uint64_t *np = realloc(v->p, nc * sizeof *np);
        if (!np) return 1;
        v->p = np;
        v->cap = nc;
    }
    v->p[v->n++] = paddr;
    return 0;
}

/* Every block of dataset `ds`'s durable tree, from a fresh mount. */
static void dmg_tree_blocks(uint64_t ds, dmg_paddrs *out)
{
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(true, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(
        stm_sync_dataset_index(stm_fs_sync_for_test(fs)), ds, &eng));
    if (eng) STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, dmg_collect, out));
    STM_ASSERT_OK(stm_fs_unmount(fs));
}

/* A damaged tree's nodes stay allocated through a read-write mount and a
 * run of commits that allocate: the reconcile cannot mark them, so it
 * must sweep nothing. Damage on a node below the root: the walk fails
 * part way and the records it read before leave the checks. */
static void dmg_nodes_kept(bool damage)
{
    dmg_pool_ids id;
    dmg_build(damage ? "dmg_kept" : "dmg_kept_whole", 300, &id);
    dmg_paddrs blocks = {0};
    dmg_tree_blocks(id.b, &blocks);
    STM_ASSERT(blocks.n >= 3u);                 /* a tree with a node below its root */
    if (blocks.n < 3u) { free(blocks.p); return; }
    uint64_t victim = 0;
    for (size_t i = 0; i < blocks.n; i++)
        if (blocks.p[i] != id.root_b) victim = blocks.p[i];
    if (damage) dmg_smash(victim);

    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { free(blocks.p); return; }
    STM_ASSERT_EQ(stm_fs_dataset_damaged(fs, id.b), damage);
    stm_sync *s = stm_fs_sync_for_test(fs);
    if (damage) STM_ASSERT_EQ(stm_sync_reconcile_freed_nodes(s), 0u);
    /* With only a leaf gone most of b's records still read: every op
     * on b is refused all the same, but for a clone of its snapshot,
     * taken before the 300 files and so reading whole. (Whole, the
     * battery's rollback would free b's nodes; dmg_one runs it on a
     * whole pool.) */
    if (damage) {
        dmg_rc rc[DMG_OPS];
        dmg_battery(fs, &id, rc);
        dmg_expect(rc, true, true);
    }
    for (unsigned i = 0; i < 200; i++) {
        char nm[16];
        int n = snprintf(nm, sizeof nm, "a%04u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, 1, 1, (const uint8_t *)nm,
                                         (uint8_t)n, 0644u, 0, 0, &ino));
        if (i % 50u == 49u) STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_bootstrap *boot = stm_alloc_bootstrap(stm_sync_alloc(s, 0));
    STM_ASSERT(boot != NULL);
    size_t freed = 0;
    for (size_t i = 0; boot && i < blocks.n; i++) {
        bool held = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(boot, blocks.p[i], &held));
        if (!held) freed++;
    }
    STM_ASSERT_EQ(freed, 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    free(blocks.p);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_damaged_trees_nodes_stay_allocated)
{
    dmg_nodes_kept(true);
}

STM_TEST(fs_a_whole_trees_nodes_stay_allocated)
{
    dmg_nodes_kept(false);
}

/* A read-only mount runs no reconcile; it serves the rest the same way. */
STM_TEST(fs_a_damaged_dataset_refuses_only_itself_read_only)
{
    dmg_pool_ids id;
    dmg_build("dmg_ro", 0, &id);
    dmg_smash(id.root_b);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(true, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT(stm_fs_dataset_damaged(fs, id.b));
    STM_ASSERT(dmg_reads(fs, 1, id.fa, k_bytes_a, sizeof k_bytes_a));
    uint8_t buf[64];
    size_t got = 0;
    STM_ASSERT_ERR(stm_fs_read(fs, id.b, id.fb, 0, buf, sizeof buf, &got),
                   STM_ECORRUPT);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A read of b's root that the device fails, armed as the mount opens the
 * pool: an I/O error marks b DAMAGED and the rest mounts; an answer that
 * is not damage still refuses the pool, with `refused`. */
typedef struct { uint64_t off; stm_status answer; } dmg_fault;

static void dmg_fault_hook(struct stm_bdev *d, int phase, void *arg)
{
    const dmg_fault *f = arg;
    if (phase == STM_FS_MOUNT_HOOK_SYNC_OPEN)
        stm_bdev_inject_read_range(d, f->off, f->off + 4096u, -1, f->answer);
}

static void dmg_read_fault(stm_status answer, stm_status refused)
{
    dmg_pool_ids id;
    dmg_build(answer == STM_EIO ? "dmg_eio" : "dmg_busy", 0, &id);
    dmg_fault f = { stm_paddr_offset(id.root_b) * 4096u, answer };
    stm_fs_set_mount_open_hook_for_test(dmg_fault_hook, &f);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    if (answer == STM_EIO) {
        STM_ASSERT_OK(ms);
        if (!fs) return;
        STM_ASSERT(stm_fs_dataset_damaged(fs, id.b));
        STM_ASSERT_EQ(stm_fs_dataset_damaged_why(fs, id.b), STM_EIO);
        STM_ASSERT_EQ(stm_fs_dataset_damaged_why(fs, 1), STM_OK);
        STM_ASSERT(dmg_reads(fs, 1, id.fa, k_bytes_a, sizeof k_bytes_a));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    } else {
        STM_ASSERT_EQ(ms, refused);
        STM_ASSERT(fs == NULL);
        if (fs) (void)stm_fs_unmount(fs);
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_read_the_device_fails_marks_the_dataset_damaged)
{
    dmg_read_fault(STM_EIO, STM_OK);
}

/* A device that answers busy is not damage: the engine reads it as the
 * device's try-again, and the mount refuses the pool with it. */
STM_TEST(fs_a_walk_fault_that_is_not_damage_still_refuses_the_pool)
{
    dmg_read_fault(STM_EBUSY, STM_EAGAIN);
}

static void dmg_rw_block(uint64_t paddr, uint8_t *buf, bool write)
{
    int fd = open(g_tmp_path, write ? O_WRONLY : O_RDONLY);
    STM_ASSERT(fd >= 0);
    if (fd < 0) return;
    off_t at = (off_t)(stm_paddr_offset(paddr) * 4096u);
    ssize_t n = write ? pwrite(fd, buf, 4096, at) : pread(fd, buf, 4096, at);
    STM_ASSERT_EQ(n, (ssize_t)4096);
    close(fd);
}

/* Smashes a node of dataset `ds`'s tree, not its root, that the mount's
 * extent sweep never reads (it holds only names and inodes): one a
 * read-only mount, which runs no reconcile, leaves unmarked. */
static bool dmg_smash_off_extents(uint64_t ds, uint64_t root)
{
    dmg_paddrs blocks = {0};
    dmg_tree_blocks(ds, &blocks);
    bool found = false;
    static uint8_t keep[4096];
    for (size_t i = 0; i < blocks.n && !found; i++) {
        if (blocks.p[i] == root) continue;
        dmg_rw_block(blocks.p[i], keep, false);
        dmg_smash(blocks.p[i]);
        stm_status ms = STM_OK;
        stm_fs *fs = dmg_mount(true, &ms);
        bool unmarked = (ms == STM_OK && fs && !stm_fs_dataset_damaged(fs, ds));
        if (fs) STM_ASSERT_OK(stm_fs_unmount(fs));
        if (unmarked) { found = true; break; }
        dmg_rw_block(blocks.p[i], keep, true);      /* not this one: put it back */
    }
    free(blocks.p);
    return found;
}

/* A node of b's tree that the mount's extent sweep never reads: the
 * read-only mount leaves b unmarked; the read-write mount's reconcile
 * walks every node, marks b DAMAGED and sweeps nothing (OPEN-BUGS (ck)). */
STM_TEST(fs_damage_outside_the_extent_range_is_marked_by_a_read_write_mount)
{
    dmg_pool_ids id;
    dmg_build("dmg_names", 300, &id);
    bool found = dmg_smash_off_extents(id.b, id.root_b);
    STM_ASSERT(found);
    if (found) {
        stm_status ms = STM_OK;
        stm_fs *fs = dmg_mount(false, &ms);
        STM_ASSERT_OK(ms);
        if (fs) {
            STM_ASSERT(stm_fs_dataset_damaged(fs, id.b));
            STM_ASSERT(!stm_fs_dataset_damaged(fs, 1));
            STM_ASSERT_EQ(stm_sync_reconcile_freed_nodes(stm_fs_sync_for_test(fs)), 0u);
            uint8_t buf[64];
            size_t got = 0;
            STM_ASSERT_ERR(stm_fs_read(fs, id.b, id.fb, 0, buf, sizeof buf, &got),
                           STM_ECORRUPT);
            STM_ASSERT(dmg_reads(fs, 1, id.fa, k_bytes_a, sizeof k_bytes_a));
            STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, "N", 1));
            STM_ASSERT_OK(stm_fs_commit(fs));
            STM_ASSERT_OK(stm_fs_unmount(fs));
        }
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Two datasets damaged outside the extent range: the one read-write
 * mount's reconcile marks the first and walks on, so one pass names both,
 * and the rest of the pool serves. */
STM_TEST(fs_one_reconcile_pass_names_every_damaged_tree)
{
    dmg_pool_ids id;
    dmg_build("dmg_two", 300, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    uint64_t c = 0, rc = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "c", &c));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, c, 0755u, 0, 0, &rc));
    for (unsigned i = 0; i < 300u; i++) {
        char nm[40];
        int n = snprintf(nm, sizeof nm, "another-long-file-name-%04u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, c, rc, (const uint8_t *)nm,
                                         (uint8_t)n, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t root_c = dmg_root_of(fs, c);
    STM_ASSERT(dmg_root_of(fs, id.b) == id.root_b);
    STM_ASSERT_OK(stm_fs_unmount(fs));

    bool found_b = dmg_smash_off_extents(id.b, id.root_b);
    bool found_c = dmg_smash_off_extents(c, root_c);
    STM_ASSERT(found_b && found_c);
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT(stm_fs_dataset_damaged(fs, id.b));
    STM_ASSERT(stm_fs_dataset_damaged(fs, c));
    STM_ASSERT(!stm_fs_dataset_damaged(fs, 1));
    STM_ASSERT_EQ(stm_fs_damaged_count(fs), 2u);
    STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_ECORRUPT);
    STM_ASSERT(dmg_reads(fs, 1, id.fa, k_bytes_a, sizeof k_bytes_a));
    STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, "N", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static int dmg_has(const dmg_paddrs *v, uint64_t p)
{
    for (size_t i = 0; i < v->n; i++)
        if (v->p[i] == p) return 1;
    return 0;
}

/* A node only a snapshot holds, damaged: the live tree reads whole, so
 * the dataset is not marked, and nothing checks a snapshot's tree at
 * mount. A clone of that snapshot would make the node live; it is
 * refused, and every later commit in the pool still lands. Whole, the
 * clone is made (review (ca) R1 P1-1). */
static void dmg_clone_of_bad_snapshot(bool damage)
{
    dmg_pool_ids id;
    dmg_build(damage ? "dmg_snaponly" : "dmg_snaponly_whole", 300, &id);
    /* A snapshot of the 300-file tree, then names that sort after every
     * one of them: the live tree rewrites its last leaves, and the
     * snapshot alone keeps the old ones. */
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "s2", 2, &id.snap));
    for (unsigned i = 0; i < 200; i++) {
        char nm[16];
        int n = snprintf(nm, sizeof nm, "zz%04u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, id.b, id.rb, (const uint8_t *)nm,
                                         (uint8_t)n, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    dmg_paddrs live = {0};
    dmg_tree_blocks(id.b, &live);
    fs = dmg_mount(true, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { free(live.p); return; }
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_snapshot_entry se;
    memset(&se, 0, sizeof se);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), id.snap, &se));
    dmg_paddrs snap = {0};
    STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
        stm_sync_dataset_index(s), id.b, se.tree_root_paddr, se.root_gen,
        se.root_csum, dmg_collect, &snap));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    /* Not its root: anything that touches the tree reads the root, and
     * would refuse the clone without the check under test. */
    uint64_t victim = 0;
    for (size_t i = 0; i < snap.n; i++)
        if (!dmg_has(&live, snap.p[i]) && snap.p[i] != se.tree_root_paddr)
            victim = snap.p[i];
    STM_ASSERT(snap.n >= 3u);
    STM_ASSERT(victim != 0u);
    if (damage && victim) dmg_smash(victim);

    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { free(live.p); free(snap.p); return; }
    STM_ASSERT(!stm_fs_dataset_damaged(fs, id.b));
    uint64_t clone = 0;
    stm_status cs = stm_fs_create_clone(fs, 1, "c", id.snap, &clone);
    if (damage) STM_ASSERT(cs == STM_ECORRUPT || cs == STM_EBADTAG);
    else        STM_ASSERT_OK(cs);
    static uint8_t rec[8192];
    memset(rec, 'K', sizeof rec);
    STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, rec, sizeof rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        STM_ASSERT(dmg_reads(fs, 1, id.fa, rec, 16));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    free(live.p);
    free(snap.p);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_clone_of_a_snapshot_whose_tree_does_not_read_is_refused)
{
    dmg_clone_of_bad_snapshot(true);
}

STM_TEST(fs_a_clone_of_a_whole_snapshot_is_made)
{
    dmg_clone_of_bad_snapshot(false);
}

/* A damaged dataset's older snapshot, whose tree the damage did not
 * reach, clones (vote 182: recover from the last good snapshot): the
 * clone serves the snapshot's files and takes writes, and the pool
 * commits. The whole twin clones the same. */
static void dmg_clone_of_damaged_datasets_snapshot(bool damage)
{
    dmg_pool_ids id;
    /* The snapshot is taken before the 300 files: the live tree has
     * rewritten every node it holds, so smashing the live root leaves
     * the snapshot whole. */
    dmg_build(damage ? "dmg_v182" : "dmg_v182_whole", 300, &id);
    if (damage) dmg_smash(id.root_b);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_EQ(stm_fs_dataset_damaged(fs, id.b), damage);
    uint64_t c = 0;
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", id.snap, &c));
    STM_ASSERT(!stm_fs_dataset_damaged(fs, c));
    STM_ASSERT(dmg_reads(fs, c, id.fb, k_bytes_b, sizeof k_bytes_b));
    static uint8_t rec[8192];
    memset(rec, 'R', sizeof rec);
    STM_ASSERT(dmg_reads(fs, c, id.fr, rec, 16));
    static const uint8_t mine[] = "the clone's own bytes";
    STM_ASSERT_OK(stm_fs_write(fs, c, id.fb, 0, mine, sizeof mine));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        STM_ASSERT_EQ(stm_fs_dataset_damaged(fs, id.b), damage);
        STM_ASSERT(dmg_reads(fs, c, id.fb, mine, sizeof mine));
        STM_ASSERT(dmg_reads(fs, c, id.fr, rec, 16));
        STM_ASSERT(dmg_reads(fs, 1, id.fa, k_bytes_a, sizeof k_bytes_a));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_damaged_datasets_whole_snapshot_clones)
{
    dmg_clone_of_damaged_datasets_snapshot(true);
}

STM_TEST(fs_a_whole_datasets_snapshot_clones_the_same)
{
    dmg_clone_of_damaged_datasets_snapshot(false);
}

/* A snapshot whose nodes all read but one of whose records does not
 * decode (a value of the wrong length, put straight into the tree), of
 * each kind in turn: the clone would serve it, so it is refused and
 * nothing is made. The mount marks a dataset damaged for an extent record
 * only; the others the clone's own check finds. The twin, without the
 * record, clones. Kind 0 is the twin. */
static void dmg_clone_of_snapshot_with_bad_record(int kind)
{
    const bool bad = kind != 0;
    dmg_pool_ids id;
    dmg_build(bad ? "dmg_badrec" : "dmg_badrec_whole", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    if (bad) {
        stm_btree_engine *eng = NULL;
        STM_ASSERT_OK(stm_dataset_index_get_engine(
            stm_sync_dataset_index(stm_fs_sync_for_test(fs)), id.b, &eng));
        uint8_t body[16], key[32], val[7];
        /* An extent at a real file's offset 0; the others under an ino
         * no record names, so only a whole scan meets them. */
        stm_put_be64(body, kind == STM_METAKEY_KIND_EXTENT ? id.fd : 999999u);
        stm_put_be64(body + 8, kind == STM_METAKEY_KIND_EXTENT ? 0u : 77u);
        size_t klen = 0;
        STM_ASSERT_OK(stm_metakey_compose((stm_metakey_kind)kind, body,
                                          kind == STM_METAKEY_KIND_INODE ? 8u : sizeof body,
                                          key, sizeof key, &klen));
        memset(val, 0x33, sizeof val);
        STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, id.b, 1u, 0u, NULL));
        if (eng) STM_ASSERT_OK(stm_btree_engine_insert(eng, key, klen, val, sizeof val));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t snap = 0, c = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "bad", 3, &snap));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    const uint64_t gen = stm_sync_current_gen(s);
    stm_status cs = stm_fs_create_clone(fs, 1, "c", snap, &c);
    uint64_t found = 0;
    if (bad) {
        STM_ASSERT_ERR(cs, STM_ECORRUPT);
        STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
        STM_ASSERT_ERR(stm_fs_lookup_child_dataset(fs, 1, "c", 1, &found), STM_ENOENT);
    } else {
        STM_ASSERT_OK(cs);
        STM_ASSERT_OK(stm_fs_lookup_child_dataset(fs, 1, "c", 1, &found));
        STM_ASSERT(dmg_reads(fs, c, id.fb, k_bytes_b, sizeof k_bytes_b));
    }
    STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, k_bytes_a, sizeof k_bytes_a));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_clone_of_a_snapshot_with_a_record_that_does_not_decode_is_refused)
{
    dmg_clone_of_snapshot_with_bad_record(STM_METAKEY_KIND_EXTENT);
}

STM_TEST(fs_a_clone_of_a_snapshot_with_an_inode_that_does_not_decode_is_refused)
{
    dmg_clone_of_snapshot_with_bad_record(STM_METAKEY_KIND_INODE);
}

STM_TEST(fs_a_clone_of_a_snapshot_with_a_dirent_that_does_not_decode_is_refused)
{
    dmg_clone_of_snapshot_with_bad_record(STM_METAKEY_KIND_DIRENT);
}

STM_TEST(fs_a_clone_of_a_snapshot_with_an_xattr_that_does_not_decode_is_refused)
{
    dmg_clone_of_snapshot_with_bad_record(STM_METAKEY_KIND_XATTR);
}

STM_TEST(fs_a_clone_of_the_same_snapshot_without_it_is_made)
{
    dmg_clone_of_snapshot_with_bad_record(0);
}

/* A tree that stops reading AFTER the mount (vote 177): the mount found
 * it whole, so it is not marked, and only its own ops meet the fault. A
 * write, a reflink and the commits in dataset 1 go on: no write walks
 * the pool in a production build, and the TESTING build's oracle passes
 * over a tree that does not read. A rollback of b to a fresh snapshot
 * retires its engine (the mount had read the tree whole) and the epoch
 * after reads only its internal nodes, so the next walk of its leaves
 * goes to the device. The control is the fault itself: it fired, and b's
 * own read answers it. */
STM_TEST(fs_damage_after_the_mount_spares_the_other_datasets_writes)
{
    dmg_pool_ids id;
    dmg_build("dmg_late", 300, &id);
    dmg_paddrs blocks = {0};
    dmg_tree_blocks(id.b, &blocks);
    STM_ASSERT(blocks.n >= 3u && blocks.n <= STM_BDEV_INJECT_READ_RANGES);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { free(blocks.p); return; }
    STM_ASSERT(!stm_fs_dataset_damaged(fs, id.b));
    uint64_t late = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "late", 1, &late));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, id.b, late, false));
    STM_ASSERT_EQ(dmg_root_of(fs, id.b), id.root_b);
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    for (size_t i = 0; i < blocks.n && blocks.n <= STM_BDEV_INJECT_READ_RANGES; i++) {
        if (blocks.p[i] == id.root_b) continue;
        uint64_t off = stm_paddr_offset(blocks.p[i]) * 4096u;
        stm_bdev_inject_read_range(d, off, off + 4096u, -1, STM_EIO);
    }
    free(blocks.p);

    static uint8_t data[8192];
    memset(data, 'L', sizeof data);
    STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, data, sizeof data));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t fe = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, 1, (const uint8_t *)"fe", 2,
                                     0644u, 0, 0, &fe));
    STM_ASSERT_OK(stm_fs_reflink(fs, 1, id.fa, 1, fe));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(stm_bdev_inject_read_range_fired(d) > 0u);
    uint8_t buf[64];
    size_t got = 0;
    STM_ASSERT_ERR(stm_fs_read(fs, id.b, id.fb, 0, buf, sizeof buf, &got),
                   STM_EIO);
    STM_ASSERT(!stm_fs_dataset_damaged(fs, id.b));
    stm_bdev_inject_read_range_clear(d);
    STM_ASSERT_OK(stm_fs_unmount(fs));

    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_EQ(stm_fs_damaged_count(fs), 0u);
    STM_ASSERT(dmg_reads(fs, 1, id.fa, data, 64));
    STM_ASSERT(dmg_reads(fs, 1, fe, data, 64));
    STM_ASSERT(dmg_reads(fs, id.b, id.fb, k_bytes_b, sizeof k_bytes_b));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The record of a file of two blocks is moved on to a block of another file's two: to the
 * first, or to the second, where the two runs begin apart. Which of the two files is right
 * nobody can say, so no mount that writes takes the volume; a read-only one names the two. */
enum { DMG_NOT_MOVED, DMG_ON_THE_FIRST, DMG_ON_THE_SECOND, DMG_WITH_ITS_NONCE };

/* The mounts of a volume whose records contradict each other, or do not: to write, to read,
 * and to write again. Of the files, `whole` reads and `lost` does not, where the volume is
 * not sound; `n` of the two are named, `lost` the first of them where it is one. */
static void dmg_mounts_of(bool sound, uint64_t ds, uint64_t whole, const uint8_t *whole_has,
                          uint64_t lost, const uint8_t *lost_had, uint64_t other,
                          const uint64_t *named, uint32_t n)
{
    for (int leg = 0; leg < 3; leg++) {
        const bool read_only = leg == 1;
        stm_status ms = STM_OK;
        stm_fs *fs = dmg_mount(read_only, &ms);
        STM_ASSERT_EQ(ms, sound || read_only ? STM_OK : STM_ECORRUPT);
        STM_ASSERT((fs != NULL) == (sound || read_only));
        if (!fs) continue;
        /* The pool of a read-only mount takes no change of its devices either. */
        if (read_only)
            STM_ASSERT_ERR(stm_pool_begin_evacuation(stm_fs_pool(fs), 0, 0), STM_EROFS);
        STM_ASSERT_EQ(stm_fs_damaged_count(fs), 0u);
        const stm_extent_conflicts *c = stm_fs_conflicts(fs);
        STM_ASSERT_EQ(c->places, sound ? 0u : 1u);
        STM_ASSERT_EQ(c->files, sound ? 0u : (uint64_t)n);
        STM_ASSERT_EQ(c->n, sound ? 0u : n);
        for (uint32_t i = 0; !sound && i < n; i++) {
            STM_ASSERT_EQ(c->named[i].dataset_id, ds);
            STM_ASSERT_EQ(c->named[i].ino, named[i]);
        }
        STM_ASSERT(dmg_reads(fs, ds, whole, whole_has, 64));
        STM_ASSERT(dmg_reads(fs, ds, other, k_bytes_b, sizeof k_bytes_b));
        if (lost != 0) {
            uint8_t buf[64];
            size_t got = 0;
            const stm_status rs = stm_fs_read(fs, ds, lost, 0, buf, sizeof buf, &got);
            STM_ASSERT_EQ(rs, sound ? STM_OK : STM_EBADTAG);
            if (sound) STM_ASSERT_MEM_EQ(buf, lost_had, sizeof buf);
        }
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
}

static void dmg_one_block_in_two_files(int moved)
{
    static uint8_t data[8192];
    dmg_pool_ids id;
    dmg_build("fs_twice", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(data, 'C', sizeof data);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, data, sizeof data));
    STM_ASSERT_OK(stm_fs_commit(fs));
    memset(data, 'D', sizeof data);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, data, sizeof data));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *idx = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    stm_extent_record c, d;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fc, 0, &c));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fd, 0, &d));
    STM_ASSERT_EQ(c.len, (uint64_t)sizeof data);
    if (moved != DMG_NOT_MOVED) d.paddrs[0] = c.paddrs[0] + (moved == DMG_ON_THE_SECOND);
    if (moved == DMG_WITH_ITS_NONCE) {          /* only whose it was tells them apart */
        d.gen = c.gen;
        d.link_gen = c.link_gen;
        d.serial = c.serial;
        STM_ASSERT_EQ(d.len, c.len);
        STM_ASSERT_TRUE(d.origin_ino != c.origin_ino);
    }
    raw_claim(fs, id.b, 4u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &d));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    static uint8_t first[8192];
    memset(first, 'C', sizeof first);
    const uint64_t named[2] = { id.fc < id.fd ? id.fc : id.fd, id.fc < id.fd ? id.fd : id.fc };
    dmg_mounts_of(moved == DMG_NOT_MOVED, id.b, id.fc, first, id.fd, data, id.fb, named, 2u);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_two_files_on_blocks_of_their_own_mount) { dmg_one_block_in_two_files(DMG_NOT_MOVED); }
STM_TEST(fs_two_files_on_one_first_block_do_not_mount) { dmg_one_block_in_two_files(DMG_ON_THE_FIRST); }
STM_TEST(fs_two_files_whose_runs_overlap_do_not_mount) { dmg_one_block_in_two_files(DMG_ON_THE_SECOND); }
/* The first one's plaintext is in the cache when the second one is read. */
STM_TEST(fs_two_files_with_one_nonce_do_not_read_each_other) { dmg_one_block_in_two_files(DMG_WITH_ITS_NONCE); }

/* A file has an extent within another of its own, one long before it. */
enum { DMG_LONG = 1024 * 1024 };
static uint8_t dmg_long[DMG_LONG];

/* The snapshot in `ids` has the long one alone; `cold` in chunks of its data. */
static stm_fs *dmg_one_place_twice(const char *tag, bool cold, dmg_pool_ids *ids)
{
    dmg_build(tag, 0, ids);
    const dmg_pool_ids id = *ids;
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return NULL;
    uint8_t *data = dmg_long;
    for (size_t i = 0; i < DMG_LONG; i++) data[i] = (uint8_t)(1u + (i / 4096u * 7u + i) % 255u);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, data, DMG_LONG));
    STM_ASSERT_OK(stm_fs_commit(fs));
    if (cold) STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, id.fc));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "long", 4, &ids->snap));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, data + 4096, 4096u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *idx = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    stm_extent_record c, d;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fc, DMG_LONG / 2, &c));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fd, 0, &d));
    STM_ASSERT_EQ(c.kind, cold ? STM_EXTENT_KIND_COLD : STM_EXTENT_KIND_HOT);
    STM_ASSERT_TRUE(cold ? c.len > 8192u : c.len == DMG_LONG);
    STM_ASSERT_EQ(d.len, 4096u);
    d.ino = id.fc;                              /* the same write, as a reflink names and counts it */
    d.off = cold ? c.off + 4096u : DMG_LONG / 2;
    raw_claim(fs, id.b, 4u, 4u);
    raw_claim_stores(fs, 4u, 4u, 0u);
    STM_ASSERT_OK(stm_alloc_ref(stm_sync_alloc(stm_fs_sync_for_test(fs), stm_paddr_device(d.paddrs[0])),
                                d.paddrs[0]));
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &d));
    STM_ASSERT_OK(stm_fs_commit(fs));
    return fs;
}

/* A mount that is only read gives the long one's bytes, in reads of any size, and no zeros
 * behind the short one. */
STM_TEST(fs_a_file_whose_extents_overlap_reads_whole) {
    enum { LONG = DMG_LONG };
    static uint8_t back[LONG];
    const uint8_t *data = dmg_long;
    dmg_pool_ids id;
    stm_fs *fs = dmg_one_place_twice("fs_overlap", false, &id);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_unmount(fs));

    stm_status ms = STM_OK;
    STM_ASSERT(dmg_mount(false, &ms) == NULL);
    STM_ASSERT_ERR(ms, STM_ECORRUPT);
    fs = dmg_mount(true, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    const stm_extent_conflicts *f = stm_fs_conflicts(fs);
    STM_ASSERT_TRUE(f->places == 0u && f->files == 1u && f->n == 1u);
    STM_ASSERT_TRUE(f->named[0].dataset_id == id.b && f->named[0].ino == id.fc);
    static const size_t STEP[] = { 4096u, 65536u, 100000u, LONG };
    for (size_t k = 0; k < sizeof STEP / sizeof STEP[0]; k++) {
        memset(back, 0, sizeof back);
        for (size_t at = 0; at < sizeof back;) {
            const size_t want = sizeof back - at < STEP[k] ? sizeof back - at : STEP[k];
            size_t got = 0;
            STM_ASSERT_OK(stm_fs_read(fs, id.b, id.fc, at, back + at, want, &got));
            STM_ASSERT_TRUE(got != 0u && got <= want);
            if (got == 0u) break;
            at += got;
        }
        STM_ASSERT_MEM_EQ(back, data, sizeof back);
    }
    STM_ASSERT(dmg_reads(fs, id.b, id.fd, data + 4096, 64));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* What makes the tree of `id`'s snapshot live: a clone, and a rollback of its dataset. A clone
 * that is refused changes nothing, and a rollback no more than its drain and commit do. */
static void dmg_goes_live(stm_fs *fs, const dmg_pool_ids *id, bool cloned, bool rolled_back)
{
    const stm_sync *s = stm_fs_sync_for_test(fs);
    uint64_t c = 0, gen = stm_sync_current_gen(s);
    STM_ASSERT_EQ(stm_fs_create_clone(fs, STM_DATASET_ROOT_ID, "again", id->snap, &c),
                  cloned ? STM_OK : STM_ECORRUPT);
    if (!cloned) {
        STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
        STM_ASSERT_ERR(stm_fs_lookup_child_dataset(fs, STM_DATASET_ROOT_ID, "again", 5, &c), STM_ENOENT);
    }
    const uint64_t root = dmg_root_of(fs, id->b);
    size_t before = 0, after = 0;
    STM_ASSERT_OK(stm_snapshot_count(stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), &before));
    STM_ASSERT_EQ(stm_fs_rollback_snapshot(fs, id->b, id->snap, false),
                  rolled_back ? STM_OK : STM_ECORRUPT);
    if (rolled_back) return;
    STM_ASSERT_EQ(dmg_root_of(fs, id->b), root);
    STM_ASSERT_OK(stm_snapshot_count(stm_sync_snapshot_index(stm_fs_sync_for_test(fs)), &after));
    STM_ASSERT_EQ(after, before);
}

/* Only a snapshot has such a file still. No mount looks into it, so the pool is written as
 * any, and the snapshot's file reads whole. Nothing makes its tree a live one or hands on what
 * a receiver would lose, and the refusals change nothing. */
static void dmg_a_snapshots_overlap(bool cold)
{
    static uint8_t back[DMG_LONG];
    dmg_pool_ids id;
    stm_fs *fs = dmg_one_place_twice(cold ? "fs_overlap_cold" : "fs_overlap_snap", cold, &id);
    if (!fs) return;
    const uint64_t before = id.snap;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fc", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    stm_status ms = STM_OK;
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), id.snap, &e));
    for (size_t at = 0; at < sizeof back;) {
        const size_t want = sizeof back - at < 65536u ? sizeof back - at : 65536u;
        size_t got = 0;
        STM_ASSERT_OK(stm_sync_read_extent_at_snap(s, id.b, e.tree_root_paddr, e.root_gen,
                                                   e.root_csum, id.fc, at, back + at, want, &got));
        STM_ASSERT_TRUE(got != 0u && got <= want);
        if (got == 0u) break;
        at += got;
    }
    STM_ASSERT_MEM_EQ(back, dmg_long, sizeof back);

    uint64_t clone = 0;
    dmg_goes_live(fs, &id, false, false);
    stm_send_handle *sh = NULL;
    STM_ASSERT_ERR(stm_send_init(s, id.b, 0, id.snap, &sh), STM_ECORRUPT);
    STM_ASSERT_TRUE(sh == NULL);
    /* The receiver has the long one since the snapshot before, and would drop it. */
    STM_ASSERT_ERR(stm_send_init(s, id.b, before, id.snap, &sh), STM_ECORRUPT);
    STM_ASSERT_TRUE(sh == NULL);
    /* A sound one is sent and cloned: two files with an extent in the same place, and in one of
     * them two that touch. */
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 4096u, dmg_long, 4096u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), id.b, id.fd, 4096u, &r));
    STM_ASSERT_TRUE(r.off == 4096u && r.len == 4096u);
    uint64_t sound = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "three", 5, &sound));
    STM_ASSERT_OK(stm_send_init(s, id.b, 0, sound, &sh));
    stm_send_close(sh);
    STM_ASSERT_OK(stm_fs_create_clone(fs, STM_DATASET_ROOT_ID, "again", sound, &clone));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, dmg_long, 4096u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT(dmg_reads(fs, id.b, id.fd, dmg_long, 64));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_snapshots_file_whose_extents_overlap_reads_whole) { dmg_a_snapshots_overlap(false); }
STM_TEST(fs_a_snapshots_cold_file_whose_extents_overlap_reads_whole) { dmg_a_snapshots_overlap(true); }

/* A snapshot has a record of a block that another write has: of its own files, of a chunk's
 * data, or of a file that is live. The live trees agree, so the pool is written as any. With the
 * snapshot's tree live as well the next mount would refuse it: so no clone is made, and no
 * rollback to it, but where what it contradicts is what the rollback takes away. Records of one
 * write, and cold ones, are no contradiction. */
enum { DMG_TWO_ON_ONE_BLOCK, DMG_ONE_WITHIN_ANOTHERS_RUN, DMG_ONE_ON_A_CHUNKS, DMG_ONE_ON_ANOTHER_DATASETS,
       DMG_ONE_ON_ITS_OWN_DATASETS, DMG_ONE_WRITE_TWICE };

static void dmg_a_snapshot_on_anothers_block(int how)
{
    static uint8_t a[8192], c[8192], d[8192];
    const bool within = how <= DMG_ONE_ON_A_CHUNKS, sound = how == DMG_ONE_WRITE_TWICE;
    dmg_pool_ids id;
    dmg_build("fs_snap_twice", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(a, 'A', sizeof a);
    memset(c, 'C', sizeof c);
    memset(d, sound ? 'C' : 'D', sizeof d);
    STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, c, sizeof c));
    if (sound) STM_ASSERT_OK(stm_fs_reflink(fs, id.b, id.fc, id.b, id.fd));
    else STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, d, sizeof d));
    STM_ASSERT_OK(stm_fs_commit(fs));
    if (sound) STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, id.fr));
    if (how == DMG_ONE_ON_A_CHUNKS) STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, id.fc));
    if (!within) STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    if (!sound) {
        stm_sync *s = stm_fs_sync_for_test(fs);
        stm_extent_index *idx = stm_sync_extent_index(s);
        const uint64_t ds = how == DMG_ONE_ON_ANOTHER_DATASETS ? 1u : id.b;
        stm_extent_record has, moves;
        STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fc, 0, &has));
        STM_ASSERT_OK(stm_extent_lookup_at(idx, ds, ds == 1u ? id.fa : id.fd, 0, &moves));
        if (has.kind == STM_EXTENT_KIND_COLD) {
            stm_cas_record chunk;
            STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), has.content_hash, &chunk));
            has.paddrs[0] = chunk.paddrs[0];
        }
        STM_ASSERT_TRUE(moves.n_replicas == 1u && has.paddrs[0] != 0u);
        const stm_extent_record was = moves;
        moves.paddrs[0] = has.paddrs[0] + (how == DMG_ONE_WITHIN_ANOTHERS_RUN);
        raw_claim(fs, ds, 4u, 4u);
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &moves));
        STM_ASSERT_OK(stm_fs_commit(fs));
        if (within) {                           /* and the live one has its own again */
            STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
            raw_claim(fs, ds, 4u, 4u);
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &was));
        } else {
            STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fc", 2));
        }
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    for (int leg = 0; leg < 2; leg++) {
        fs = dmg_mount(false, &ms);
        STM_ASSERT_OK(ms);
        if (!fs) return;
        STM_ASSERT_EQ(stm_fs_conflicts(fs)->places, 0u);
        STM_ASSERT_EQ(stm_fs_damaged_count(fs), 0u);
        STM_ASSERT(dmg_reads(fs, id.b, id.fb, k_bytes_b, sizeof k_bytes_b));
        if (leg == 0) dmg_goes_live(fs, &id, sound, sound || how == DMG_ONE_ON_ITS_OWN_DATASETS);
        if (within || (leg == 1 && how != DMG_ONE_ON_ANOTHER_DATASETS)) {
            STM_ASSERT(dmg_reads(fs, id.b, id.fc, c, 64));
            STM_ASSERT(dmg_reads(fs, id.b, id.fd, d, 64));
        }
        STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 8192u, a, sizeof a));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_snapshot_of_two_files_on_one_block_is_not_made_live) {
    dmg_a_snapshot_on_anothers_block(DMG_TWO_ON_ONE_BLOCK);
}
/* Refused since no run begins there; the comparison itself is test_extent_index's. */
STM_TEST(fs_a_snapshot_of_a_file_within_anothers_run_is_not_made_live) {
    dmg_a_snapshot_on_anothers_block(DMG_ONE_WITHIN_ANOTHERS_RUN);
}
STM_TEST(fs_a_snapshot_of_a_file_on_a_chunks_block_is_not_made_live) {
    dmg_a_snapshot_on_anothers_block(DMG_ONE_ON_A_CHUNKS);
}
STM_TEST(fs_a_snapshot_of_a_file_on_a_live_ones_block_is_not_made_live) {
    dmg_a_snapshot_on_anothers_block(DMG_ONE_ON_ANOTHER_DATASETS);
}
STM_TEST(fs_a_snapshot_goes_live_in_place_of_what_contradicts_it) {
    dmg_a_snapshot_on_anothers_block(DMG_ONE_ON_ITS_OWN_DATASETS);
}
STM_TEST(fs_a_snapshot_goes_live_beside_its_twins) { dmg_a_snapshot_on_anothers_block(DMG_ONE_WRITE_TWICE); }

/* The blocks of a snapshot's file were freed once by mistake and given to another write, which
 * took a run of its own at the first of them: as long, or shorter. That one is live, or it has
 * gone and is left on a list for a snapshot behind it. The live trees agree and each block has one
 * name in the allocator, so the pool is written as any. */
enum { DMG_LIVE_HERE, DMG_LIVE_ELSEWHERE, DMG_LISTED_HERE, DMG_LISTED_ELSEWHERE };
enum { DMG_RUN = 5 };                           /* 16 KiB and their tags */
static uint8_t dmg_first[16384], dmg_later[16384];

typedef struct { uint64_t paddr; size_t n; } dmg_listed;

static stm_status dmg_listed_cb(void *ctx, uint64_t ds, uint64_t paddr, uint64_t born, uint64_t died)
{
    dmg_listed *l = ctx;
    (void)ds;
    STM_ASSERT_TRUE(born < died);
    l->n += paddr == l->paddr;
    return STM_OK;
}

static uint64_t dmg_block_given_again(int where, bool as_long, dmg_pool_ids *ids)
{
    dmg_build("fs_given_again", 0, ids);
    const dmg_pool_ids id = *ids;
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return 0;
    memset(dmg_first, 'C', sizeof dmg_first);
    memset(dmg_later, 'W', sizeof dmg_later);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, dmg_first, sizeof dmg_first));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &ids->snap));
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_extent_index *idx = stm_sync_extent_index(s);
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fc, 0, &r));
    STM_ASSERT_TRUE(r.len == sizeof dmg_first && r.n_replicas == 1u);
    const uint64_t p = r.paddrs[0];
    STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fc", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));

    stm_alloc *a = stm_sync_alloc(s, stm_paddr_device(p));
    uint64_t run = 0, got = 0;
    uint32_t names = 0;
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &run, &names));
    STM_ASSERT_TRUE(run == DMG_RUN && names == 1u);
    raw_claim_stores(fs, 8u, 8u, 0u);
    STM_ASSERT_OK(stm_alloc_free(a, p, stm_sync_current_gen(s)));
    for (int i = 0; i < 6 && stm_alloc_lookup(a, p, NULL, NULL) == STM_OK; i++)
        STM_ASSERT_OK(stm_fs_commit(fs));
    raw_claim_stores(fs, 8u, 8u, 0u);
    STM_ASSERT_OK(stm_alloc_reserve(a, as_long ? DMG_RUN : 2u, p, &got));
    STM_ASSERT_EQ(got, p);

    const bool here = where == DMG_LIVE_HERE || where == DMG_LISTED_HERE;
    const bool listed = where == DMG_LISTED_HERE || where == DMG_LISTED_ELSEWHERE;
    const uint64_t ds = here ? id.b : 1u, ino = here ? id.fd : id.fa;
    STM_ASSERT_OK(stm_fs_write(fs, ds, ino, 0, dmg_later, as_long ? sizeof dmg_later : 4096u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, ds, ino, 0, &r));
    r.paddrs[0] = p;
    raw_claim(fs, ds, 4u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
    STM_ASSERT_OK(stm_fs_commit(fs));
    if (listed) {
        uint64_t behind = 0;
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, "three", 5, &behind));
        ids->behind = behind;
        STM_ASSERT_OK(stm_fs_unlink(fs, ds, here ? id.rb : 1u, (const uint8_t *)(here ? "fd" : "fa"), 2));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    /* Of the snapshot's own write there is one entry as well. */
    dmg_listed l = { .paddr = p };
    STM_ASSERT_OK(stm_snapshot_index_each_block(stm_sync_snapshot_index(s), dmg_listed_cb, &l));
    STM_ASSERT_EQ(l.n, listed ? 2u : 1u);
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &run, &names));
    STM_ASSERT_TRUE(run == (as_long ? DMG_RUN : 2u) && names == 1u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    return p;
}

/* The snapshot's tree is not made live beside that write. A rollback takes the write away if it
 * is of the same dataset, and is made if the blocks are held whole then: they stay held behind
 * it, for the tree that is live has them. */
static void dmg_a_snapshot_on_a_block_given_again(int where, bool as_long)
{
    const bool back = as_long && (where == DMG_LIVE_HERE || where == DMG_LISTED_HERE);
    dmg_pool_ids id;
    const uint64_t p = dmg_block_given_again(where, as_long, &id);
    stm_status ms = STM_OK;
    for (int leg = 0; leg < 2; leg++) {
        stm_fs *fs = dmg_mount(false, &ms);
        STM_ASSERT_OK(ms);
        if (!fs) return;
        STM_ASSERT_EQ(stm_fs_conflicts(fs)->places, 0u);
        STM_ASSERT_EQ(stm_fs_damaged_count(fs), 0u);
        if (leg == 0) dmg_goes_live(fs, &id, false, back);
        for (int i = 0; i < 4; i++) {
            STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fb, 65536u * (uint64_t)(1 + i), dmg_later, sizeof dmg_later));
            STM_ASSERT_OK(stm_fs_commit(fs));
        }
        uint64_t run = 0;
        uint32_t names = 0;
        STM_ASSERT_OK(stm_alloc_lookup(stm_sync_alloc(stm_fs_sync_for_test(fs), stm_paddr_device(p)), p, &run, &names));
        STM_ASSERT_TRUE(run == (as_long ? DMG_RUN : 2u) && names == 1u);
        if (back) STM_ASSERT(dmg_reads(fs, id.b, id.fc, dmg_first, 64));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_snapshot_goes_live_in_place_of_a_later_write) {
    dmg_a_snapshot_on_a_block_given_again(DMG_LIVE_HERE, true);
}
STM_TEST(fs_a_snapshot_goes_live_in_place_of_a_later_write_on_a_list) {
    dmg_a_snapshot_on_a_block_given_again(DMG_LISTED_HERE, true);
}
STM_TEST(fs_a_snapshot_of_a_block_given_to_another_dataset_is_not_made_live) {
    dmg_a_snapshot_on_a_block_given_again(DMG_LIVE_ELSEWHERE, true);
}
STM_TEST(fs_a_snapshot_of_a_block_on_another_datasets_list_is_not_made_live) {
    dmg_a_snapshot_on_a_block_given_again(DMG_LISTED_ELSEWHERE, true);
}
STM_TEST(fs_a_snapshot_of_a_run_of_which_less_is_held_is_not_made_live) {
    for (int where = DMG_LIVE_HERE; where <= DMG_LISTED_ELSEWHERE; where++)
        dmg_a_snapshot_on_a_block_given_again(where, false);
}

/* The snapshot behind it was deleted, and what its list owes has not all gone back when a
 * rollback, granted, finds no room and commits: the step in that commit has the later write's
 * entry, and does not free the block that the rollback brings back. */
STM_TEST(fs_a_rollback_that_commits_for_room_keeps_what_it_brings_back)
{
    dmg_pool_ids id;
    const uint64_t p = dmg_block_given_again(DMG_LISTED_HERE, true, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, id.behind, NULL));
    const uint64_t steps = stm_fs_lists_steps_for_test(fs);
    stm_fs_set_lists_step_for_test(fs, 0);
    stm_fs_lists_step_fits_for_test(fs, 0, 1u);         /* none in the first commit */
    stm_fs_refuse_admissions_for_test(fs, 1u);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, id.b, id.snap, false));
    STM_ASSERT_EQ(stm_fs_lists_steps_for_test(fs), steps + 1u);
    for (int leg = 0; leg < 2; leg++) {
        uint64_t run = 0;
        uint32_t names = 0;
        STM_ASSERT_OK(stm_alloc_lookup(stm_sync_alloc(stm_fs_sync_for_test(fs), stm_paddr_device(p)), p, &run, &names));
        STM_ASSERT_TRUE(run == DMG_RUN && names == 1u);
        STM_ASSERT(dmg_reads(fs, id.b, id.fc, dmg_first, 64));
        STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fb, 65536u, dmg_later, sizeof dmg_later));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_unmount(fs));
        if (leg == 1) break;
        fs = dmg_mount(false, &ms);
        STM_ASSERT_OK(ms);
        if (!fs) return;
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The later write is overwritten in a buffer: the rollback's drain drops it, and with no snapshot
 * behind it frees the block that the snapshot has. The rollback is refused then, with what was
 * written durable, and the pool goes on. */
STM_TEST(fs_a_snapshot_of_a_block_that_the_drain_frees_is_not_made_live)
{
    static uint8_t x[16384];
    memset(x, 'X', sizeof x);
    dmg_pool_ids id;
    const uint64_t p = dmg_block_given_again(DMG_LIVE_HERE, true, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_alloc *a = stm_sync_alloc(s, stm_paddr_device(p));
    stm_extent_record r;
    stm_fs_stats st;
    uint32_t names = 0;
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, x, sizeof x));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.data_dirty_reserved_blocks != 0u);
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), id.b, id.fd, 0, &r));
    STM_ASSERT_EQ(r.paddrs[0], p);
    STM_ASSERT_OK(stm_alloc_lookup(a, p, NULL, &names));
    STM_ASSERT_EQ(names, 1u);

    STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, id.b, id.snap, false), STM_ECORRUPT);
    const stm_status held = stm_alloc_lookup(a, p, NULL, &names);
    STM_ASSERT_TRUE(held == STM_ENOENT || (held == STM_OK && names == 0u));
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_EQ(st.data_dirty_reserved_blocks, 0u);
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), id.b, id.fd, 0, &r));
    STM_ASSERT_TRUE(r.paddrs[0] != p);
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), id.snap, &e));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fb, 65536u, x, sizeof x));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT(dmg_reads(fs, id.b, id.fd, x, 64));
    STM_ASSERT(dmg_reads(fs, id.b, id.fb, k_bytes_b, sizeof k_bytes_b));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* An entry on a block of a snapshot's run, in whatever order its files have their blocks: that
 * block goes back with the entry one day. Only the snapshot's own write may have one, on a list
 * of its dataset and from since the capture: before that, or elsewhere, a record that the
 * snapshot has cannot have been the last to go. One right behind the run is no matter. */
enum { DMG_ENTRY_BEHIND, DMG_ENTRY_ITS_OWN, DMG_ENTRY_OF_ANOTHER_WRITE, DMG_ENTRY_OF_ANOTHER_DATASET,
       DMG_ENTRY_FROM_BEFORE };

static void dmg_a_snapshot_with_an_entry(int how)
{
    const bool made = how <= DMG_ENTRY_ITS_OWN;
    dmg_pool_ids id;
    dmg_build("fs_listed_within", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(dmg_first, 'C', sizeof dmg_first);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, dmg_first, sizeof dmg_first));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, dmg_first, sizeof dmg_first));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_extent_record c, d;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), id.b, id.fc, 0, &c));
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), id.b, id.fd, 0, &d));
    STM_ASSERT_TRUE(id.fc < id.fd && d.paddrs[0] + DMG_RUN <= c.paddrs[0]);
    uint64_t older = 0, other = 0, clone = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "older", 5, &older));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "three", 5, &other));
    if (how != DMG_ENTRY_FROM_BEFORE) STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    STM_ASSERT_OK(stm_fs_commit(fs));
    const uint64_t of[][3] = {                  /* its dataset, its block, its birth */
        [DMG_ENTRY_BEHIND]             = { 1u,   c.paddrs[0] + DMG_RUN,      d.gen + 1u },
        [DMG_ENTRY_ITS_OWN]            = { id.b, d.paddrs[0],                d.gen },
        [DMG_ENTRY_OF_ANOTHER_WRITE]   = { 1u,   d.paddrs[0] + DMG_RUN - 1u, d.gen - 1u },
        [DMG_ENTRY_OF_ANOTHER_DATASET] = { 1u,   d.paddrs[0],                d.gen },
        [DMG_ENTRY_FROM_BEFORE]        = { id.b, d.paddrs[0],                d.gen },
    };
    bool go = true;
    raw_claim_stores(fs, 0u, 4u, 0u);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(stm_sync_snapshot_index(s), of[how][0], of[how][1],
                                                     of[how][2], stm_sync_current_gen(s), &go));
    STM_ASSERT_FALSE(go);
    STM_ASSERT_OK(stm_fs_commit(fs));
    if (how == DMG_ENTRY_FROM_BEFORE) STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    if (!made) STM_ASSERT_ERR(stm_fs_rollback_snapshot(fs, id.b, id.snap, false), STM_ECORRUPT);
    STM_ASSERT_EQ(stm_fs_create_clone(fs, STM_DATASET_ROOT_ID, "again", id.snap, &clone),
                  made ? STM_OK : STM_ECORRUPT);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_snapshot_goes_live_with_entries_that_are_sound) {
    dmg_a_snapshot_with_an_entry(DMG_ENTRY_BEHIND);
    dmg_a_snapshot_with_an_entry(DMG_ENTRY_ITS_OWN);
}
STM_TEST(fs_a_snapshot_with_a_listed_block_within_a_run_is_not_made_live) {
    dmg_a_snapshot_with_an_entry(DMG_ENTRY_OF_ANOTHER_WRITE);
}
STM_TEST(fs_a_snapshot_with_a_block_on_another_datasets_list_is_not_made_live) {
    dmg_a_snapshot_with_an_entry(DMG_ENTRY_OF_ANOTHER_DATASET);
}
STM_TEST(fs_a_snapshot_with_a_block_listed_before_it_is_not_made_live) {
    dmg_a_snapshot_with_an_entry(DMG_ENTRY_FROM_BEFORE);
}

/* A snapshot's cold file whose chunk has lost its last name, or has gone. */
static void dmg_a_snapshot_without_its_chunk(int how)
{
    static uint8_t c[8192];
    dmg_pool_ids id;
    dmg_build("fs_no_chunk", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(c, 'C', sizeof c);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, c, sizeof c));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, id.fc));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_cas_index *cas = stm_sync_cas_index(s);
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), id.b, id.fc, 0, &r));
    STM_ASSERT_EQ(r.kind, STM_EXTENT_KIND_COLD);
    STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fc", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_cas_record chunk;
    STM_ASSERT_OK(stm_cas_lookup(cas, r.content_hash, &chunk));
    STM_ASSERT_EQ(chunk.refcount, 1u);
    raw_claim_stores(fs, 8u, 8u, 0u);
    if (how > 0) STM_ASSERT_OK(stm_cas_deref(cas, r.content_hash));
    if (how > 1) {
        uint64_t p[STM_CAS_MAX_REPLICAS];
        size_t n = 0;
        STM_ASSERT_OK(stm_cas_gc(cas, r.content_hash, p, STM_CAS_MAX_REPLICAS, &n));
        for (size_t i = 0; i < n; i++)
            STM_ASSERT_OK(stm_alloc_free(stm_sync_alloc(s, stm_paddr_device(p[i])), p[i], stm_sync_current_gen(s)));
    }
    dmg_goes_live(fs, &id, how == 0, how == 0);
    if (how == 0) STM_ASSERT(dmg_reads(fs, id.b, id.fc, c, 64));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fb, 65536u, c, sizeof c));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_snapshot_of_a_cold_file_goes_live_with_its_chunk) { dmg_a_snapshot_without_its_chunk(0); }
STM_TEST(fs_a_snapshot_whose_chunk_has_no_name_is_not_made_live) { dmg_a_snapshot_without_its_chunk(1); }
STM_TEST(fs_a_snapshot_whose_chunk_is_gone_is_not_made_live) { dmg_a_snapshot_without_its_chunk(2); }

/* A snapshot's cold file and one written since are one chunk, which has lost one of its two names
 * by mistake. The rollback gives back the name of the later file, from the tree that it takes
 * away, from a newer snapshot's list, or in a commit for room from what a deleted one owes: the
 * snapshot's file keeps the one that is left. */
enum { DMG_NAME_LIVE, DMG_NAME_LISTED, DMG_NAME_OWED };

static void dmg_a_chunk_short_of_a_name(int how)
{
    static uint8_t c[8192];
    dmg_pool_ids id;
    dmg_build("fs_short_chunk", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(c, 'C', sizeof c);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, c, sizeof c));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, id.fc));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, c, sizeof c));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, id.fd));
    STM_ASSERT_OK(stm_fs_commit(fs));
    if (how != DMG_NAME_LIVE) STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "three", 5, &id.behind));
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(stm_fs_sync_for_test(fs)), id.b, id.fc, 0, &r));
    STM_ASSERT_EQ(r.kind, STM_EXTENT_KIND_COLD);
    STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fc", 2));
    if (how != DMG_NAME_LIVE) STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fd", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_cas_record chunk;
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(fs)), r.content_hash, &chunk));
    STM_ASSERT_EQ(chunk.refcount, 2u);
    raw_claim_stores(fs, 8u, 8u, 0u);
    STM_ASSERT_OK(stm_cas_deref(stm_sync_cas_index(stm_fs_sync_for_test(fs)), r.content_hash));
    if (how == DMG_NAME_OWED) {
        stm_fs_set_lists_step_for_test(fs, STM_FS_LISTS_NO_STEP);
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, id.behind, NULL));
        stm_fs_set_lists_step_for_test(fs, 0);
        stm_fs_lists_step_fits_for_test(fs, 0, 1u);
        stm_fs_refuse_admissions_for_test(fs, 1u);
    }
    const uint64_t steps = stm_fs_lists_steps_for_test(fs);
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, id.b, id.snap, how == DMG_NAME_LISTED));
    STM_ASSERT_EQ(stm_fs_lists_steps_for_test(fs), steps + (how == DMG_NAME_OWED));
    STM_ASSERT_EQ(stm_fs_going_live_for_test(fs), 0u);
    for (int leg = 0; leg < 2; leg++) {
        STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fb, 65536u, c, sizeof c));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(fs)), r.content_hash, &chunk));
        STM_ASSERT_EQ(chunk.refcount, 1u);
        STM_ASSERT(dmg_reads(fs, id.b, id.fc, c, 64));
        STM_ASSERT_OK(stm_fs_unmount(fs));
        if (leg == 1) break;
        fs = dmg_mount(false, &ms);
        STM_ASSERT_OK(ms);
        if (!fs) return;
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_rollback_that_drops_a_later_file_leaves_the_chunk) { dmg_a_chunk_short_of_a_name(DMG_NAME_LIVE); }
STM_TEST(fs_a_rollback_that_drops_a_newer_snapshot_leaves_the_chunk) { dmg_a_chunk_short_of_a_name(DMG_NAME_LISTED); }
STM_TEST(fs_a_rollback_that_commits_for_room_leaves_the_chunk) { dmg_a_chunk_short_of_a_name(DMG_NAME_OWED); }

/* A snapshot has two cold files of one chunk, which has lost one of its two names by mistake. Once
 * the rollback has made both live each has its own again: one of them and the snapshot go, and the
 * other reads. */
STM_TEST(fs_a_rollback_gives_each_of_its_files_a_name_in_their_chunk)
{
    static uint8_t c[8192];
    dmg_pool_ids id;
    dmg_build("fs_two_names", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(c, 'C', sizeof c);
    const uint64_t ino[] = { id.fc, id.fd };
    for (size_t i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_fs_write(fs, id.b, ino[i], 0, c, sizeof c));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, ino[i]));
    }
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    stm_cas_index *cas = stm_sync_cas_index(stm_fs_sync_for_test(fs));
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(stm_fs_sync_for_test(fs)), id.b, id.fc, 0, &r));
    STM_ASSERT_EQ(r.kind, STM_EXTENT_KIND_COLD);
    stm_cas_record chunk;
    STM_ASSERT_OK(stm_cas_lookup(cas, r.content_hash, &chunk));
    STM_ASSERT_EQ(chunk.refcount, 2u);
    raw_claim_stores(fs, 8u, 8u, 0u);
    STM_ASSERT_OK(stm_cas_deref(cas, r.content_hash));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, id.b, id.snap, false));
    STM_ASSERT_OK(stm_cas_lookup(cas, r.content_hash, &chunk));
    STM_ASSERT_EQ(chunk.refcount, 2u);
    STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fc", 2));
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, id.snap, NULL));
    for (int i = 0; i < 4; i++) {
        STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fb, 65536u * (uint64_t)(1 + i), dmg_later, sizeof dmg_later));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT(dmg_reads(fs, id.b, id.fd, c, 64));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A snapshot's file and a later one are the same chunk many times over. The rollback finds for each
 * name that it gives back how many the snapshot has by two searches, not by going through them. */
STM_TEST(fs_a_rollback_beside_a_chunk_of_many_names_searches_for_them)
{
    enum { NAMES = 128 };                       /* a block in every second place */
    static uint8_t c[4096];
    dmg_pool_ids id;
    dmg_build_of(4u * TEST_DEVICE_BYTES, "fs_many_names", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(c, 'C', sizeof c);
    const uint64_t ino[] = { id.fc, id.fd };
    for (size_t i = 0; i < 2u; i++) {
        for (uint64_t k = 0; k < NAMES; k++)
            STM_ASSERT_OK(stm_fs_write(fs, id.b, ino[i], k * 8192u, c, sizeof c));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, ino[i]));
        STM_ASSERT_OK(stm_fs_commit(fs));
        if (i == 0u) STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    }
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(stm_fs_sync_for_test(fs)), id.b, id.fc, 0, &r));
    STM_ASSERT_EQ(r.kind, STM_EXTENT_KIND_COLD);
    stm_cas_record chunk;
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(fs)), r.content_hash, &chunk));
    STM_ASSERT_EQ(chunk.refcount, 2u * NAMES);
    const uint64_t looks = stm_fs_cold_looks_for_test();
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, id.b, id.snap, false));
    const uint64_t looked = stm_fs_cold_looks_for_test() - looks;
    STM_ASSERT_TRUE(looked >= NAMES * 12u && looked <= NAMES * 24u);    /* two searches of seven or eight steps */
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(fs)), r.content_hash, &chunk));
    STM_ASSERT_EQ(chunk.refcount, (uint64_t)NAMES);
    STM_ASSERT(dmg_reads(fs, id.b, id.fc, c, 64));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The live tree has a block from before the capture that the snapshot's tree does not name, by a
 * mistake of either: an older snapshot has it too. The rollback takes the record away and leaves
 * the block. */
STM_TEST(fs_a_rollback_that_drops_an_older_block_does_not_free_it)
{
    dmg_pool_ids id;
    dmg_build("fs_older_block", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(dmg_first, 'C', sizeof dmg_first);
    memset(dmg_later, 'W', sizeof dmg_later);
    stm_extent_index *idx = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    uint64_t older = 0;
    stm_extent_record was, r;
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, dmg_first, sizeof dmg_first));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fc, 0, &was));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "older", 5, &older));
    STM_ASSERT_OK(stm_fs_unlink(fs, id.b, id.rb, (const uint8_t *)"fc", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, id.b, "two", 3, &id.snap));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, dmg_later, sizeof dmg_later));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fd, 0, &r));
    STM_ASSERT_TRUE(r.paddrs[0] != was.paddrs[0] && r.gen > was.gen);
    r.paddrs[0] = was.paddrs[0];
    r.gen = was.gen;
    raw_claim(fs, id.b, 4u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
    STM_ASSERT_OK(stm_fs_commit(fs));

    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, id.b, id.snap, false));
    /* Asked at once: a freed block that a later write takes has one name again. */
    uint64_t run = 0;
    uint32_t names = 0;
    STM_ASSERT_OK(stm_alloc_lookup(stm_sync_alloc(stm_fs_sync_for_test(fs), stm_paddr_device(was.paddrs[0])),
                                   was.paddrs[0], &run, &names));
    STM_ASSERT_TRUE(run == DMG_RUN && names == 1u);
    for (int i = 0; i < 4; i++) {
        STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fb, 65536u * (uint64_t)(1 + i), dmg_later, sizeof dmg_later));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, id.b, older, true));
    STM_ASSERT(dmg_reads(fs, id.b, id.fc, dmg_first, 64));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A dataset that this mount marked damaged, for its device did not give a node, has a file on a
 * block that another dataset's snapshot has too. The device is back: the next mount reads both, so
 * no clone is made. As long as it is away the dataset is as good as gone, and the snapshot may be
 * the last that is good. */
typedef struct { uint64_t off; struct stm_bdev *d; } dmg_outage;

static void dmg_outage_hook(struct stm_bdev *d, int phase, void *arg)
{
    dmg_outage *f = arg;
    if (phase != STM_FS_MOUNT_HOOK_SYNC_OPEN) return;
    f->d = d;
    stm_bdev_inject_read_range(d, f->off, f->off + 4096u, -1, STM_EIO);
}

static void dmg_a_snapshot_beside_a_marked_dataset(bool back)
{
    static uint8_t a[8192];
    dmg_pool_ids id;
    dmg_build("fs_marked", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(a, 'A', sizeof a);
    STM_ASSERT_OK(stm_fs_write(fs, 1, id.fa, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_extent_index *idx = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    stm_extent_record has, moves;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fc, 0, &has));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, id.fa, 0, &moves));
    const stm_extent_record was = moves;
    moves.paddrs[0] = has.paddrs[0];
    raw_claim(fs, 1, 4u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &moves));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t snap = 0, clone = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "one", 3, &snap));
    raw_claim(fs, 1, 4u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &was));
    STM_ASSERT_OK(stm_fs_commit(fs));
    dmg_outage f = { .off = stm_paddr_offset(dmg_root_of(fs, id.b)) * 4096u };
    STM_ASSERT_OK(stm_fs_unmount(fs));

    stm_fs_set_mount_open_hook_for_test(dmg_outage_hook, &f);
    fs = dmg_mount(false, &ms);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_TRUE(stm_fs_dataset_damaged(fs, id.b) && stm_fs_damaged_count(fs) == 1u);
    if (back) stm_bdev_inject_read_range_clear(f.d);
    STM_ASSERT_EQ(stm_fs_create_clone(fs, STM_DATASET_ROOT_ID, "again", snap, &clone),
                  back ? STM_ECORRUPT : STM_OK);
    STM_ASSERT_TRUE(stm_fs_dataset_damaged(fs, id.b));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_snapshot_on_a_marked_datasets_block_is_not_made_live) {
    dmg_a_snapshot_beside_a_marked_dataset(true);
}
STM_TEST(fs_a_snapshot_goes_live_beside_a_dataset_that_does_not_read) {
    dmg_a_snapshot_beside_a_marked_dataset(false);
}

/* A node of a file's tree that the device stops giving while the pool is mounted takes the
 * blocks away that it names, and no neighbour of theirs. */
static void dmg_device_hook(struct stm_bdev *d, int phase, void *arg)
{
    if (phase == STM_FS_MOUNT_HOOK_SYNC_OPEN) *(struct stm_bdev **)arg = d;
}

STM_TEST(fs_a_node_that_stops_reading_takes_no_neighbour_along)
{
    enum { BLOCKS = 600 };
    static bool reads[BLOCKS];
    static uint8_t b[4096], got[4096];
    dmg_pool_ids id;
    dmg_build("fs_stops", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    for (uint64_t i = 0; i < BLOCKS; i++) {
        memset(b, (int)(1u + i % 251u), sizeof b);
        STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, i * 8192u, b, sizeof b));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    struct stm_bdev *dev = NULL;
    stm_fs_set_mount_open_hook_for_test(dmg_device_hook, &dev);
    fs = dmg_mount(true, &ms);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_TRUE(dev != NULL);
    stm_dataset_index *ds = stm_sync_dataset_index(stm_fs_sync_for_test(fs));
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(ds, id.b, &d));
    stm_btree_engine *eng = NULL;
    dmg_paddrs nodes = {0};
    STM_ASSERT_OK(stm_dataset_index_get_engine(ds, id.b, &eng));
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, dmg_collect, &nodes));
    size_t leaves = 0;
    for (size_t n = 0; n < nodes.n; n++) {
        const uint64_t at = stm_paddr_offset(nodes.p[n]) * 4096u;
        if (nodes.p[n] == d.di_tree_root) continue;
        STM_ASSERT_OK(stm_dataset_index_set_engine_root(ds, id.b, d.di_tree_root, d.di_root_gen, d.di_root_csum));
        stm_bdev_inject_read_range(dev, at, at + 4096u, -1, STM_EIO);
        size_t lost = 0, beside = 0, first = BLOCKS, last = 0;
        for (size_t i = 0; i < BLOCKS; i++) {
            stm_extent_record r;
            size_t n_got = 0;
            const stm_status want = stm_extent_index_lookup_at_root(
                stm_sync_extent_index(stm_fs_sync_for_test(fs)), id.b, d.di_tree_root, d.di_root_gen,
                d.di_root_csum, id.fc, i * 8192u, &r);
            const stm_status s = stm_fs_read(fs, id.b, id.fc, i * 8192u, got, sizeof got, &n_got);
            reads[i] = s == STM_OK;
            if (reads[i]) {
                STM_ASSERT_TRUE(n_got == sizeof got && got[0] == (uint8_t)(1u + i % 251u) && got[4095] == got[0]);
                continue;
            }
            STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
            if (want == STM_OK) {
                beside++;
                continue;
            }
            if (first == BLOCKS) first = i;
            last = i;
            lost++;
        }
        stm_bdev_inject_read_range_clear(dev);
        if (lost + beside == BLOCKS) continue;      /* the file's inode is in it */
        STM_ASSERT_EQ(beside, 0u);
        /* A leaf in the midst of the file: what is lost lies together. */
        if (lost == 0 || last + 1u == BLOCKS || first == 0) continue;
        STM_ASSERT_EQ(lost, last + 1u - first);
        leaves++;
    }
    STM_ASSERT_TRUE(leaves >= 2u);
    free(nodes.p);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* File fc of `BLOCKS` records of a block each, side by side, and one leaf of its tree that has
 * nothing but some from the midst of it. */
enum { DMG_DENSE = 1600 };
static uint8_t dmg_want[DMG_DENSE];
typedef struct { uint64_t lo, hi; size_t first, last; } dmg_leaf;

static stm_fs *dmg_dense_pool(const char *tag, dmg_pool_ids *id, struct stm_bdev **dev)
{
    static uint8_t b[4096];
    dmg_build_of(4u * TEST_DEVICE_BYTES, tag, 0, id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return NULL;
    for (size_t odd = 0; odd < 2u; odd++) {
        for (size_t i = odd; i < DMG_DENSE; i += 2u) {
            memset(b, dmg_want[i] = (uint8_t)(1u + i % 100u), sizeof b);
            STM_ASSERT_OK(stm_fs_write(fs, id->b, id->fc, i * 4096u, b, sizeof b));
            if (i % 200u == 198u + odd) STM_ASSERT_OK(stm_fs_commit(fs));
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    *dev = NULL;
    stm_fs_set_mount_open_hook_for_test(dmg_device_hook, dev);
    fs = dmg_mount(false, &ms);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(ms);
    STM_ASSERT_TRUE(*dev != NULL);
    return fs;
}

/* None of the dataset's nodes is in memory. */
static void dmg_cold(stm_fs *fs, uint64_t ds)
{
    stm_dataset_index *all = stm_sync_dataset_index(stm_fs_sync_for_test(fs));
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(all, ds, &d));
    STM_ASSERT_OK(stm_dataset_index_set_engine_root(all, ds, d.di_tree_root, d.di_root_gen, d.di_root_csum));
}

/* The first such leaf whose records begin 40 blocks behind `from` or later. */
static dmg_leaf dmg_leaf_behind(stm_fs *fs, struct stm_bdev *dev, const dmg_pool_ids *id, size_t from)
{
    stm_extent_index *idx = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    stm_btree_engine *eng = NULL;
    dmg_paddrs nodes = {0};
    dmg_leaf best = { .first = SIZE_MAX };
    STM_ASSERT_OK(stm_dataset_index_get_engine(stm_sync_dataset_index(stm_fs_sync_for_test(fs)), id->b, &eng));
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, dmg_collect, &nodes));
    for (size_t n = 0; n < nodes.n; n++) {
        const uint64_t at = stm_paddr_offset(nodes.p[n]) * 4096u;
        dmg_cold(fs, id->b);
        stm_bdev_inject_read_range(dev, at, at + 4096u, -1, STM_EIO);
        size_t lost = 0, first = 0, last = 0;
        for (size_t i = 0; i < DMG_DENSE; i++) {
            stm_extent_record r;
            if (stm_extent_lookup_at(idx, id->b, id->fc, i * 4096u, &r) == STM_OK) continue;
            if (lost++ == 0u) first = i;
            last = i;
        }
        stm_bdev_inject_read_range_clear(dev);
        if (lost == 0u || lost != last + 1u - first || last + 41u > DMG_DENSE || lost > 170u) continue;
        if (first >= from + 40u && first < best.first)
            best = (dmg_leaf){ .lo = at, .hi = at + 4096u, .first = first, .last = last };
    }
    free(nodes.p);
    dmg_cold(fs, id->b);
    STM_ASSERT_TRUE(best.first != SIZE_MAX);
    return best;
}

/* `n` blocks from the `i`th on. */
static stm_status dmg_put(stm_fs *fs, uint64_t ds, uint64_t ino, size_t i, size_t n, uint8_t what)
{
    static uint8_t b[250u * 4096u];
    STM_ASSERT_TRUE(n <= 250u);
    memset(b, what, sizeof b);
    return stm_fs_write(fs, ds, ino, i * 4096u, b, n * 4096u);
}

/* What the file has but for the blocks of `but`, which do not read. */
static void dmg_has_what_it_should(stm_fs *fs, const dmg_pool_ids *id, const dmg_leaf *but)
{
    static uint8_t got[4096];
    for (size_t i = 0; i < DMG_DENSE; i++) {
        size_t n = 0;
        const stm_status s = stm_fs_read(fs, id->b, id->fc, i * 4096u, got, sizeof got, &n);
        if (but && i >= but->first && i <= but->last) {
            STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
            continue;
        }
        STM_ASSERT_OK(s);
        STM_ASSERT_TRUE(n == sizeof got && got[0] == dmg_want[i] && got[4095] == dmg_want[i]);
    }
}

/* What the pool has once it is mounted anew, on a device that reads; dataset 1's file has a block
 * of `other` in front, unless that is 0. */
static void dmg_ends_with_it(stm_fs *fs, const dmg_pool_ids *id, uint8_t other)
{
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    dmg_has_what_it_should(fs, id, NULL);
    uint8_t want[64];
    memset(want, other, sizeof want);
    if (other) STM_ASSERT_TRUE(dmg_reads(fs, 1, id->fa, want, sizeof want));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Beside the node a file is written as it is read: what is let in goes out, with all that the pool
 * has to save, and what the node may have had is not let in. */
STM_TEST(fs_a_node_that_stops_reading_keeps_no_write_beside_it)
{
    for (int leg = 0; leg < 2; leg++) {
        dmg_pool_ids id;
        struct stm_bdev *dev = NULL;
        stm_fs *fs = dmg_dense_pool("fs_beside", &id, &dev);
        if (!fs) return;
        const dmg_leaf l = dmg_leaf_behind(fs, dev, &id, 0);
        stm_bdev_inject_read_range(dev, l.lo, l.hi, -1, leg ? STM_EBADTAG : STM_EIO);
        STM_ASSERT_TRUE(stm_dataset_status_is_damage(dmg_put(fs, id.b, id.fc, l.first + 3u, 1u, 0xe0u)));
        STM_ASSERT_TRUE(stm_dataset_status_is_damage(dmg_put(fs, id.b, id.fc, l.last, 1u, 0xe0u)));
        static const int BESIDE[] = { -2, -1, 1, 3, 4, 31, 33 };
        for (size_t k = 0; k < sizeof BESIDE / sizeof BESIDE[0]; k++) {
            const size_t i = BESIDE[k] < 0 ? l.first - (size_t)-BESIDE[k] : l.last + (size_t)BESIDE[k];
            STM_ASSERT_OK(dmg_put(fs, id.b, id.fc, i, 1u, dmg_want[i] = 0xe1u));
        }
        STM_ASSERT_OK(dmg_put(fs, 1, id.fa, 0, 1u, 0xf1u));
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_fsync(fs, id.b, id.fc, NULL));
        STM_ASSERT_TRUE(stm_bdev_inject_read_range_fired(dev) != 0u);
        dmg_has_what_it_should(fs, &id, &l);
        dmg_ends_with_it(fs, &id, 0xf1u);
    }
}

/* A write that was let in all the same: one over all that the node has, for its two ends are asked
 * alone, or one block of it, when it still read. It can never go out: its file is told, and all else
 * that the pool has to save is saved. One block of a record that reaches from the leaf before among
 * the node's goes out: the new record takes the old one's key. */
STM_TEST(fs_a_node_that_stops_reading_under_a_write_holds_no_commit_up)
{
    for (int leg = 0; leg < 4; leg++) {
        dmg_pool_ids id;
        struct stm_bdev *dev = NULL;
        stm_fs *fs = dmg_dense_pool("fs_under", &id, &dev);
        if (!fs) return;
        dmg_leaf l = dmg_leaf_behind(fs, dev, &id, 0);
        if (leg == 3) {             /* a record from the leaf before reaches five blocks into it */
            const size_t was = l.first;
            memset(dmg_want + was - 5u, 0xe2, 10u);
            STM_ASSERT_OK(dmg_put(fs, id.b, id.fc, was - 5u, 10u, 0xe2u));
            STM_ASSERT_OK(stm_fs_commit(fs));
            l = dmg_leaf_behind(fs, dev, &id, was - 40u);
            STM_ASSERT_EQ(l.first, was + 5u);
        }
        if (leg == 2) {
            STM_ASSERT_OK(dmg_put(fs, id.b, id.fc, l.first + 3u, 1u, 0xe0u));
            dmg_cold(fs, id.b);
        }
        stm_bdev_inject_read_range(dev, l.lo, l.hi, -1, leg == 1 ? STM_EBADTAG : STM_EIO);
        if (leg < 2) STM_ASSERT_OK(dmg_put(fs, id.b, id.fc, l.first - 35u, l.last - l.first + 71u, 0xe0u));
        if (leg == 3) STM_ASSERT_OK(dmg_put(fs, id.b, id.fc, l.first - 8u, 1u, dmg_want[l.first - 8u] = 0xe0u));
        STM_ASSERT_OK(dmg_put(fs, 1, id.fa, 0, 1u, 0xf1u));
        STM_ASSERT_OK(dmg_put(fs, id.b, id.fc, l.last + 38u, 1u, dmg_want[l.last + 38u] = 0xe1u));
        STM_ASSERT_OK(stm_fs_commit(fs));
        dmg_has_what_it_should(fs, &id, &l);
        if (leg < 3) STM_ASSERT_ERR(stm_fs_fsync(fs, id.b, id.fc, NULL), STM_EIO);
        STM_ASSERT_OK(stm_fs_fsync(fs, id.b, id.fc, NULL));
        STM_ASSERT_OK(stm_fs_fsync(fs, 1, id.fa, NULL));
        dmg_ends_with_it(fs, &id, 0xf1u);
    }
}

/* A small file's bytes are in its inode. Where that does not read, nobody takes the file for one
 * without an inode, whose bytes only extents have: a hole. */
STM_TEST(fs_a_node_that_stops_reading_with_an_inode_is_no_hole)
{
    enum { NOBODY = 900000, FILES = 300 };
    static uint64_t file[FILES];
    uint8_t got[64], own[40];
    dmg_pool_ids id;
    struct stm_bdev *dev = NULL;
    dmg_build("fs_inode", 0, &id);
    stm_status ms = STM_OK;
    stm_fs_set_mount_open_hook_for_test(dmg_device_hook, &dev);
    stm_fs *fs = dmg_mount(false, &ms);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    STM_ASSERT_TRUE(dev != NULL);
    for (unsigned i = 0; i < FILES; i++) {
        char nm[16];
        const int n = snprintf(nm, sizeof nm, "small%u", i);
        STM_ASSERT_OK(stm_fs_create_file(fs, id.b, id.rb, (const uint8_t *)nm, (uint8_t)n, 0644u, 0, 0, &file[i]));
        memset(own, (int)(1u + i % 200u), sizeof own);
        STM_ASSERT_OK(stm_fs_write(fs, id.b, file[i], 0, own, sizeof own));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_inode_index *inodes = stm_sync_inode_index(stm_fs_sync_for_test(fs));
    stm_extent_index *extents = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(inodes, id.b, file[0], &v));
    STM_ASSERT_EQ(v.si_data_kind, STM_DATA_INLINE);
    stm_btree_engine *eng = NULL;
    dmg_paddrs nodes = {0};
    STM_ASSERT_OK(stm_dataset_index_get_engine(stm_sync_dataset_index(stm_fs_sync_for_test(fs)), id.b, &eng));
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, dmg_collect, &nodes));
    size_t with = 0;
    for (size_t k = 0; k < nodes.n; k++) {
        const uint64_t at = stm_paddr_offset(nodes.p[k]) * 4096u;
        size_t n = 0;
        dmg_cold(fs, id.b);
        stm_bdev_inject_read_range(dev, at, at + 4096u, -1, STM_EIO);
        for (unsigned i = 0; i < FILES; i++) {
            stm_extent_record e;
            if (stm_inode_lookup(inodes, id.b, file[i], &v) != STM_EIO) continue;
            /* Its extents' keys are in another node, which says that it has none. */
            with += stm_extent_lookup_at(extents, id.b, file[i], 0, &e) == STM_ENOENT;
            STM_ASSERT_ERR(stm_fs_read(fs, id.b, file[i], 0, got, sizeof got, &n), STM_EIO);
            STM_ASSERT_EQ(n, 0u);
            STM_ASSERT_ERR(stm_fs_write(fs, id.b, file[i], 0, got, 1u), STM_EIO);
            /* The other of the two has no inode, and is asked first. */
            STM_ASSERT_ERR(stm_fs_reflink(fs, id.b, file[i], 1, NOBODY), STM_EIO);
            STM_ASSERT_ERR(stm_fs_reflink(fs, 1, NOBODY, id.b, file[i]), STM_EIO);
        }
        stm_bdev_inject_read_range_clear(dev);
    }
    free(nodes.p);
    STM_ASSERT_TRUE(with >= FILES / 2u);
    dmg_cold(fs, id.b);
    for (unsigned i = 0; i < FILES; i++) {
        memset(own, (int)(1u + i % 200u), sizeof own);
        STM_ASSERT_TRUE(dmg_reads(fs, id.b, file[i], own, sizeof own));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static bool dmg_biggest_cold(const stm_extent_record *e, void *ctx)
{
    stm_extent_record *r = ctx;
    if (e->kind == STM_EXTENT_KIND_COLD && e->len > r->len) *r = *e;
    return true;
}

static bool dmg_pass_over(const stm_extent_record *e, void *ctx)
{
    (void)e;
    (void)ctx;
    return true;
}

/* The node of b's tree without which [off, end) of `ino` does not read, though [off, near)
 * does and, with `last`, the record at its end too. 0: there is none. */
static uint64_t dmg_node_between(stm_fs *fs, struct stm_bdev *dev, uint64_t ds, uint64_t ino,
                                 uint64_t off, uint64_t near, uint64_t end, bool last)
{
    stm_extent_index *idx = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    stm_btree_engine *eng = NULL;
    dmg_paddrs nodes = {0};
    uint64_t found = 0;
    STM_ASSERT_OK(stm_dataset_index_get_engine(stm_sync_dataset_index(stm_fs_sync_for_test(fs)), ds, &eng));
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, dmg_collect, &nodes));
    for (size_t n = 0; n < nodes.n && !found; n++) {
        const uint64_t at = stm_paddr_offset(nodes.p[n]) * 4096u;
        stm_extent_record r;
        dmg_cold(fs, ds);
        stm_bdev_inject_read_range(dev, at, at + 4096u, -1, STM_EIO);
        if ((last ? stm_extent_lookup_at(idx, ds, ino, end - 1u, &r) == STM_OK
                  : stm_extent_iter_touching(idx, ds, ino, off, near, dmg_pass_over, NULL) == STM_OK) &&
            stm_extent_range_is_lost(idx, ds, ino, off, end, STM_EIO))
            found = at;
        stm_bdev_inject_read_range_clear(dev);
    }
    free(nodes.p);
    dmg_cold(fs, ds);
    return found;
}

/* The cold tier once made records of up to 16 MiB. A write into one puts it back hot in pieces of
 * 8 MiB at the most, and the second piece's place is a leaf that does not read. */
STM_TEST(fs_a_node_that_stops_reading_within_a_big_cold_record_holds_no_commit_up)
{
    const uint64_t MiB = 1u << 20, LEN = 12u * MiB;
    static uint8_t b[4096];
    dmg_pool_ids id;
    dmg_build_of(8u * TEST_DEVICE_BYTES, "fs_big_cold", 0, &id);
    struct stm_bdev *dev = NULL;
    stm_status ms = STM_OK;
    stm_fs_set_mount_open_hook_for_test(dmg_device_hook, &dev);
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    /* The middle one's records go again, and leave a leaf that begins among them with the last one's. */
    uint64_t f[3] = { 0 };
    static const unsigned STEP[3] = { 8192u, 196608u, 8192u };
    memset(b, 7, sizeof b);
    for (unsigned t = 0;; t++) {
        STM_ASSERT_TRUE(t < 40u);
        const unsigned many[3] = { 60u + 7u * t, 60u, 90u };
        for (unsigned k = 0; k < 3u; k++) {
            char nm[16];
            const int n = snprintf(nm, sizeof nm, "%c%u", "egh"[k], t);
            STM_ASSERT_OK(stm_fs_create_file(fs, id.b, id.rb, (const uint8_t *)nm, (uint8_t)n, 0644u, 0, 0, &f[k]));
            for (uint64_t i = 0; i < many[k]; i++) STM_ASSERT_OK(stm_fs_write(fs, id.b, f[k], i * STEP[k], b, sizeof b));
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_OK(stm_fs_truncate(fs, id.b, f[1], 0));
        STM_ASSERT_OK(stm_fs_commit(fs));
        if (dmg_node_between(fs, dev, id.b, f[1], 0, 2u * MiB, 8u * MiB, false)) break;
    }
    uint8_t *all = malloc(LEN);
    STM_ASSERT(all != NULL);
    stm_extent_record r = { 0 };
    uint64_t seed = 0x1234567887654321ull;
    for (unsigned t = 0; r.len <= 8u * MiB; t++) {
        STM_ASSERT_TRUE(t < 8u);
        for (size_t j = 0; j + 8u <= LEN; j += 8u) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            memcpy(all + j, &seed, 8);
        }
        STM_ASSERT_OK(stm_fs_truncate(fs, id.b, f[1], 0));
        STM_ASSERT_OK(stm_fs_commit(fs));
        for (size_t k = 0; k < LEN; k += 4u * MiB) STM_ASSERT_OK(stm_fs_write(fs, id.b, f[1], k, all + k, 4u * MiB));
        STM_ASSERT_OK(stm_fs_commit(fs));
        stm_sync_set_cold_chunks_uncapped_for_test(stm_fs_sync_for_test(fs), true);
        STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, id.b, f[1]));
        stm_sync_set_cold_chunks_uncapped_for_test(stm_fs_sync_for_test(fs), false);
        STM_ASSERT_OK(stm_fs_commit(fs));
        memset(&r, 0, sizeof r);
        STM_ASSERT_OK(stm_extent_iter(stm_sync_extent_index(stm_fs_sync_for_test(fs)), id.b, f[1], dmg_biggest_cold, &r));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    stm_fs_set_mount_open_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    const uint64_t bad = dmg_node_between(fs, dev, id.b, f[1], r.off, 0, r.off + r.len, true);
    STM_ASSERT_TRUE(bad != 0u);
    stm_bdev_inject_read_range(dev, bad, bad + 4096u, -1, STM_EIO);
    memset(b, 0xe1, sizeof b);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, f[1], r.off + 1u * MiB, b, sizeof b));
    STM_ASSERT_OK(dmg_put(fs, 1, id.fa, 0, 1u, 0xf1u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_ERR(stm_fs_fsync(fs, id.b, f[1], NULL), STM_EIO);
    STM_ASSERT_OK(stm_fs_fsync(fs, 1, id.fa, NULL));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(b, 0xf1, sizeof b);
    STM_ASSERT_TRUE(dmg_reads(fs, 1, id.fa, b, 64));
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(fs, id.b, f[1], r.off + 1u * MiB, b, sizeof b, &n));
    STM_ASSERT_TRUE(n == sizeof b && memcmp(b, all + r.off + 1u * MiB, sizeof b) == 0);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    free(all);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A device that is away says nothing of a node, and one reading that fails neither: what was let in
 * stays, and goes out when the device is back. Three in a row are the node's end. */
STM_TEST(fs_a_node_that_stops_reading_for_a_while_loses_no_write)
{
    dmg_pool_ids id;
    struct stm_bdev *dev = NULL;
    stm_fs *fs = dmg_dense_pool("fs_while", &id, &dev);
    if (!fs) return;
    dmg_leaf l = { .last = 0 };
    for (int64_t times = 0; times <= 3; times++) {       /* 0: the whole device, until it is back */
        l = dmg_leaf_behind(fs, dev, &id, l.last);
        const size_t from = l.first - 35u, n = l.last - l.first + 71u;
        const uint8_t what = (uint8_t)(0xe0u + times);
        stm_bdev_inject_read_range(dev, l.lo, l.hi, -1, STM_EIO);   /* or the write reads it */
        STM_ASSERT_OK(dmg_put(fs, id.b, id.fc, from, n, what));
        stm_bdev_inject_read_range_clear(dev);
        const uint32_t before = stm_bdev_inject_read_range_fired(dev);
        if (times == 0) stm_bdev_inject_read_range(dev, 0, UINT64_MAX, -1, STM_EIO);
        else stm_bdev_inject_read_range(dev, l.lo, l.hi, times, STM_EIO);
        const stm_status s = stm_fs_commit(fs);
        if (times == 0) STM_ASSERT_ERR(stm_fs_commit(fs), STM_EIO);
        const uint32_t failed = stm_bdev_inject_read_range_fired(dev) - before;
        STM_ASSERT_TRUE(times == 0 ? failed != 0u : failed == (uint32_t)times);
        stm_bdev_inject_read_range_clear(dev);
        STM_ASSERT_ERR(s, times == 3 ? STM_OK : STM_EIO);
        STM_ASSERT_OK(stm_fs_commit(fs));
        STM_ASSERT_ERR(stm_fs_fsync(fs, id.b, id.fc, NULL), times == 3 ? STM_EIO : STM_OK);
        if (times != 3) memset(dmg_want + from, what, n);
        dmg_has_what_it_should(fs, &id, NULL);
        l.last += 36u;
    }
    dmg_ends_with_it(fs, &id, 0);
}

/* A chunk of cold data has blocks as a file has them. A file's record is moved on to one of
 * a chunk's, or a second chunk has one of them in its second replica. */
enum { DMG_CHUNKS_APART, DMG_FILE_ON_ITS_FIRST, DMG_FILE_ON_ITS_SECOND, DMG_CHUNK_ON_ITS_FIRST,
       DMG_CHUNK_ON_ITS_SECOND };

static void dmg_one_block_in_a_chunk_too(int how)
{
    static uint8_t cold[8192], hot[4096];
    dmg_pool_ids id;
    dmg_build("fs_chunk", 0, &id);
    stm_status ms = STM_OK;
    stm_fs *fs = dmg_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    memset(cold, 'C', sizeof cold);
    memset(hot, 'H', sizeof hot);
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fc, 0, cold, sizeof cold));
    STM_ASSERT_OK(stm_fs_write(fs, id.b, id.fd, 0, hot, sizeof hot));
    STM_ASSERT_OK(stm_fs_commit(fs));

    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_extent_index *idx = stm_sync_extent_index(sync);
    stm_cas_index *cas = stm_sync_cas_index(sync);
    raw_claim(fs, id.b, 8u, 8u);
    raw_claim_stores(fs, 8u, 8u, 0u);
    STM_ASSERT_OK(stm_sync_migrate_to_cold(sync, id.b, id.fc));
    stm_extent_record c, h;
    stm_cas_record chunk;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fc, 0, &c));
    STM_ASSERT_EQ(c.kind, STM_EXTENT_KIND_COLD);
    STM_ASSERT_OK(stm_cas_lookup(cas, c.content_hash, &chunk));
    STM_ASSERT_EQ(chunk.length, (uint64_t)sizeof cold);
    STM_ASSERT_EQ(chunk.n_replicas, 1u);

    STM_ASSERT_OK(stm_extent_lookup_at(idx, id.b, id.fd, 0, &h));
    if (how == DMG_FILE_ON_ITS_FIRST) h.paddrs[0] = chunk.paddrs[0];
    if (how == DMG_FILE_ON_ITS_SECOND) h.paddrs[0] = chunk.paddrs[0] + 1u;
    raw_claim(fs, id.b, 4u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &h));
    /* Of the last blocks of the device, which nothing has. Where all are apart the second
     * chunk begins right behind the first one's 8192 bytes and their tag. */
    const uint64_t end = TEST_DEVICE_BYTES / 4096u;
    uint64_t second[2] = { stm_paddr_make(0, end - 1000u), stm_paddr_make(0, end - 990u) };
    if (how == DMG_CHUNK_ON_ITS_SECOND) second[1] = chunk.paddrs[0] + 1u;
    if (how == DMG_CHUNKS_APART) second[0] = chunk.paddrs[0] + 3u;
    uint8_t hash[STM_CAS_HASH_LEN];
    memset(hash, 0x5A, sizeof hash);
    raw_claim_stores(fs, 4u, 0u, 0u);
    STM_ASSERT_OK(stm_cas_insert(cas, hash, second, 2u, 4096u, chunk.gen));
    if (how == DMG_CHUNK_ON_ITS_FIRST)              /* which no insert takes */
        STM_ASSERT_OK(stm_cas_move_for_test(cas, hash, 1u, chunk.paddrs[0]));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    /* The second chunk is of no file, so where the two chunks meet only the first's is named. */
    const bool file = how == DMG_FILE_ON_ITS_FIRST || how == DMG_FILE_ON_ITS_SECOND;
    const uint64_t both[2] = { id.fc < id.fd ? id.fc : id.fd, id.fc < id.fd ? id.fd : id.fc };
    dmg_mounts_of(how == DMG_CHUNKS_APART, id.b, id.fc, cold, file || how == DMG_CHUNKS_APART ? id.fd : 0,
                  hot, id.fb, file ? both : &id.fc, file ? 2u : 1u);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_a_file_and_chunks_on_blocks_of_their_own_mount) { dmg_one_block_in_a_chunk_too(DMG_CHUNKS_APART); }
STM_TEST(fs_a_file_on_a_chunks_first_block_does_not_mount) { dmg_one_block_in_a_chunk_too(DMG_FILE_ON_ITS_FIRST); }
STM_TEST(fs_a_file_on_a_chunks_second_block_does_not_mount) { dmg_one_block_in_a_chunk_too(DMG_FILE_ON_ITS_SECOND); }
STM_TEST(fs_two_chunks_on_one_first_block_do_not_mount) { dmg_one_block_in_a_chunk_too(DMG_CHUNK_ON_ITS_FIRST); }
STM_TEST(fs_two_chunks_whose_runs_overlap_do_not_mount) { dmg_one_block_in_a_chunk_too(DMG_CHUNK_ON_ITS_SECOND); }

STM_TEST_MAIN("fs_damage")
