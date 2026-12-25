/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs tests of dataset destroy (OPEN-BUGS (cj)+(cl); votes 178-180, 184).
 * Each refusal has a twin that destroys; what a destroy frees is read off
 * the allocators and the next mount's reconcile, not off its report alone.
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/alloc.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/btree_engine.h>
#include <stratum/btree_engine_testing.h>
#include <stratum/cas.h>
#include <stratum/dataset.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/ebr.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/metakey.h>
#include <stratum/snapshot.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>
#include <stratum/types.h>

/* CF-2d: the injected-seal knob (eng_test_busy_countdown). */
#include "../src/btree_engine/engine_internal.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint8_t k_a[] = "dataset one keeps its bytes";

typedef struct { uint64_t *p; size_t n, cap; } ds_set;

static int ds_collect(uint64_t paddr, void *ctx)
{
    ds_set *v = ctx;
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

static int ds_cmp(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Sorts and drops repeats. */
static void ds_unique(ds_set *v)
{
    if (v->n < 2) return;
    qsort(v->p, v->n, sizeof *v->p, ds_cmp);
    size_t w = 1;
    for (size_t i = 1; i < v->n; i++)
        if (v->p[i] != v->p[w - 1]) v->p[w++] = v->p[i];
    v->n = w;
}

static bool ds_has(const ds_set *v, uint64_t p)
{
    for (size_t i = 0; i < v->n; i++)
        if (v->p[i] == p) return true;
    return false;
}

/* A tree's extent records: every HOT replica named (repeats kept: two
 * records of one block name it twice) and every cold hash. */
typedef struct {
    ds_set   hot;
    uint8_t (*cold)[STM_EXTENT_HASH_LEN];
    size_t   n_cold, cap_cold;
} ds_recs;

static int ds_rec_cb(const stm_extent_record *r, void *ctx)
{
    ds_recs *d = ctx;
    if (r->kind == STM_EXTENT_KIND_HOT) {
        for (uint8_t i = 0; i < r->n_replicas; i++)
            if (ds_collect(r->paddrs[i], &d->hot) != 0) return 1;
    } else if (r->kind == STM_EXTENT_KIND_COLD) {
        if (d->n_cold == d->cap_cold) {
            size_t nc = d->cap_cold ? d->cap_cold * 2u : 8u;
            void *g = realloc(d->cold, nc * sizeof *d->cold);
            if (!g) return 1;
            d->cold = g;
            d->cap_cold = nc;
        }
        memcpy(d->cold[d->n_cold++], r->content_hash, STM_EXTENT_HASH_LEN);
    }
    return 0;
}

static void ds_recs_free(ds_recs *r)
{
    free(r->hot.p);
    free(r->cold);
    memset(r, 0, sizeof *r);
}

/* Dataset `ds`'s committed tree as it stands: its nodes and its records. */
static void ds_tree(stm_fs *fs, uint64_t ds, ds_set *nodes, ds_recs *recs)
{
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_dataset_entry e;
    memset(&e, 0, sizeof e);
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, ds, &e));
    if (nodes)
        STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
            stm_sync_dataset_index(s), ds, e.di_tree_root, e.di_root_gen,
            e.di_root_csum, ds_collect, nodes));
    if (recs) {
        stm_extent_salvage_stats xs;
        STM_ASSERT_OK(stm_extent_index_collect_engine_records_salvage_at(
            stm_sync_extent_index(s), ds, e.di_tree_root, e.di_root_gen,
            e.di_root_csum, ds_rec_cb, recs, &xs));
        STM_ASSERT_EQ(xs.unreadable_nodes, 0u);
        STM_ASSERT_EQ(xs.undecodable_records, 0u);
    }
}

static uint32_t ds_refcount(stm_fs *fs, uint64_t paddr)
{
    stm_alloc *a = stm_sync_alloc(stm_fs_sync_for_test(fs), stm_paddr_device(paddr));
    uint64_t len = 0;
    uint32_t rc = 0;
    if (!a || stm_alloc_lookup(a, paddr, &len, &rc) != STM_OK) return UINT32_MAX;
    return rc;
}

static uint32_t ds_cas_refs(stm_fs *fs, const uint8_t hash[STM_EXTENT_HASH_LEN])
{
    stm_cas_record cr;
    memset(&cr, 0, sizeof cr);
    if (stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(fs)), hash, &cr) != STM_OK)
        return 0;
    return cr.refcount;
}

static bool ds_node_allocated(stm_fs *fs, uint64_t paddr)
{
    stm_alloc *a = stm_sync_alloc(stm_fs_sync_for_test(fs), stm_paddr_device(paddr));
    bool held = true;
    if (!a || stm_bootstrap_is_allocated(stm_alloc_bootstrap(a), paddr, &held) != STM_OK)
        return true;
    return held;
}

static stm_fs *ds_mount(bool read_only, stm_status *out)
{
    stm_fs_mount_opts mopts = rw_mount_opts();
    mopts.read_only = read_only;
    stm_fs *fs = NULL;
    *out = stm_fs_mount(g_tmp_path, &mopts, &fs);
    return fs;
}

static bool ds_reads(stm_fs *fs, uint64_t ds, uint64_t ino, uint64_t off,
                     const uint8_t *want, size_t len)
{
    uint8_t buf[256];
    size_t got = 0;
    if (len > sizeof buf) return false;
    if (stm_fs_read(fs, ds, ino, off, buf, len, &got) != STM_OK) return false;
    return got == len && memcmp(buf, want, len) == 0;
}

typedef struct {
    uint64_t fa;        /* dataset 1's file */
    uint64_t b, rb;     /* the dataset destroyed, its root */
    uint64_t f1;        /* three records */
    uint64_t f2;        /* f1's first record, reflinked */
    uint64_t fc;        /* a cold record */
} ds_pool;

static uint8_t g_rec[8192];

/* Formats and mounts a pool: dataset 1 with a file, dataset "b" with a
 * file of three records, a reflink of it in b, a cold record, and `extra`
 * empty files (to give b's tree more nodes). Committed; left mounted. */
static stm_fs *ds_build(const char *tag, unsigned extra, ds_pool *p)
{
    memset(p, 0, sizeof *p);
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_status ms = STM_OK;
    stm_fs *fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return NULL;
    uint64_t r = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &r));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, 1, (const uint8_t *)"fa", 2,
                                     0644u, 0, 0, &p->fa));
    STM_ASSERT_OK(stm_fs_write(fs, 1, p->fa, 0, k_a, sizeof k_a));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "b", &p->b));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, p->b, 0755u, 0, 0, &p->rb));
    STM_ASSERT_OK(stm_fs_create_file(fs, p->b, p->rb, (const uint8_t *)"f1", 2,
                                     0644u, 0, 0, &p->f1));
    STM_ASSERT_OK(stm_fs_create_file(fs, p->b, p->rb, (const uint8_t *)"f2", 2,
                                     0644u, 0, 0, &p->f2));
    STM_ASSERT_OK(stm_fs_create_file(fs, p->b, p->rb, (const uint8_t *)"fc", 2,
                                     0644u, 0, 0, &p->fc));
    for (unsigned k = 0; k < 3; k++) {
        memset(g_rec, 'A' + (int)k, sizeof g_rec);
        STM_ASSERT_OK(stm_fs_write(fs, p->b, p->f1, (uint64_t)k * 3u * sizeof g_rec,
                                   g_rec, sizeof g_rec));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    memset(g_rec, 'C', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, p->b, p->fc, 0, g_rec, sizeof g_rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, p->b, p->fc));
    STM_ASSERT_OK(stm_fs_reflink(fs, p->b, p->f1, p->b, p->f2));
    for (unsigned i = 0; i < extra; i++) {
        char nm[40];
        int n = snprintf(nm, sizeof nm, "file-with-a-long-name-%04u", i);
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, p->b, p->rb, (const uint8_t *)nm,
                                         (uint8_t)n, 0644u, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    return fs;
}

static void ds_done(void)
{
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Every op on a destroyed dataset's files answers STM_ENOENT. */
static void ds_expect_gone(stm_fs *fs, const ds_pool *p)
{
    stm_dataset_entry e;
    STM_ASSERT_ERR(stm_fs_dataset_lookup(fs, p->b, &e), STM_ENOENT);
    uint64_t found = 0, ino = 0, cur = 0;
    STM_ASSERT_ERR(stm_fs_lookup_child_dataset(fs, 1, "b", 1, &found), STM_ENOENT);
    uint8_t buf[16];
    size_t got = 0;
    STM_ASSERT_ERR(stm_fs_read(fs, p->b, p->f1, 0, buf, sizeof buf, &got), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_write(fs, p->b, p->f1, 0, "x", 1), STM_ENOENT);
    struct stm_inode_value iv;
    STM_ASSERT_ERR(stm_fs_stat(fs, p->b, p->f1, &iv), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_create_file(fs, p->b, p->rb, (const uint8_t *)"n", 1,
                                      0644u, 0, 0, &ino), STM_ENOENT);
    bool replaced = false;
    STM_ASSERT_ERR(stm_fs_setxattr(fs, p->b, p->f1, (const uint8_t *)"user.k", 6,
                                   (const uint8_t *)"v", 1, 0, &replaced), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_truncate(fs, p->b, p->f1, 1), STM_ENOENT);
    stm_fs_dirent_entry ents[2];
    size_t nret = 0;
    STM_ASSERT_ERR(stm_fs_readdir(fs, p->b, p->rb, p->rb, 0, &cur, ents, 2, &nret),
                   STM_ENOENT);
    const uint8_t *f1 = (const uint8_t *)"f1";
    STM_ASSERT_ERR(stm_fs_chmod(fs, p->b, p->f1, 0600), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_chown(fs, p->b, p->f1, 1, 1), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_utimens(fs, p->b, p->f1, 1, 0, 1, 0, 1, 0), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_mkdir(fs, p->b, p->rb, (const uint8_t *)"d", 1, 0755, 0, 0,
                                &ino), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_rmdir(fs, p->b, p->rb, (const uint8_t *)"d", 1), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_unlink(fs, p->b, p->rb, f1, 2), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_rename(fs, p->b, p->rb, f1, 2, p->rb, (const uint8_t *)"g", 1,
                                 0), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_link(fs, p->b, p->rb, f1, 2, p->rb, (const uint8_t *)"h", 1),
                   STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_symlink(fs, p->b, p->rb, (const uint8_t *)"l", 1,
                                  (const uint8_t *)"t", 1, 0, 0, &ino), STM_ENOENT);
    size_t zs = 0;
    uint32_t xs = 0;
    STM_ASSERT_ERR(stm_fs_readlink(fs, p->b, p->f1, buf, sizeof buf, &zs), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_lookup(fs, p->b, p->rb, f1, 2, &ino), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_getxattr(fs, p->b, p->f1, (const uint8_t *)"user.k", 6, buf,
                                   sizeof buf, &xs), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_listxattr(fs, p->b, p->f1, buf, sizeof buf, &zs), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_removexattr(fs, p->b, p->f1, (const uint8_t *)"user.k", 6),
                   STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_fsync(fs, p->b, p->f1, NULL), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_migrate_to_cold(fs, p->b, p->f1), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_promote_to_hot(fs, p->b, p->fc), STM_ENOENT);
    stm_fs_promote_policy_stats ps;
    STM_ASSERT_ERR(stm_fs_promote_sealed_cold(fs, p->b, 1u << 20, &ps), STM_ENOENT);
    stm_fs_migrate_policy_params mpp;
    memset(&mpp, 0, sizeof mpp);
    stm_fs_migrate_policy_stats mps;
    STM_ASSERT_ERR(stm_fs_migrate_policy_step(fs, p->b, &mpp, &mps), STM_ENOENT);
    stm_fs_promote_policy_params ppp;
    memset(&ppp, 0, sizeof ppp);
    STM_ASSERT_ERR(stm_fs_promote_policy_step(fs, p->b, &ppp, &ps), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_evict_dek(fs, p->b), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_set_dataset_property(fs, p->b, STM_PROP_TIERING, 1),
                   STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_init_dataset_root(fs, p->b, 0755, 0, 0, &ino), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_create_anon(fs, p->b, 0644, 0, 0, &ino), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_reflink(fs, p->b, p->f1, p->b, p->f2), STM_ENOENT);
    uint64_t made = 0;
    STM_ASSERT_ERR(stm_fs_create_snapshot(fs, p->b, "s", 1, &made), STM_ENOENT);
    STM_ASSERT_ERR(stm_fs_create_dataset(fs, p->b, "x", &made), STM_ENOENT);
    /* No send: a send names a snapshot, and a destroy refuses while the
     * dataset has one. */
}

/* A whole dataset: every record's blocks and references go, every node of
 * its tree is freed, its keys are deleted, and its files answer
 * STM_ENOENT. The pool goes on, and the next mount's reconcile walks every
 * tree that is left and finds next to nothing to sweep. */
STM_TEST(fs_destroy_frees_every_record_node_and_key)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_frees", 400, &p);
    if (!fs) return;
    ds_set nodes = {0};
    ds_recs recs = {0};
    ds_tree(fs, p.b, &nodes, &recs);
    ds_unique(&nodes);
    STM_ASSERT(nodes.n >= 4u);
    STM_ASSERT_EQ(recs.hot.n, 6u);           /* three records, reflinked whole */
    STM_ASSERT_EQ(recs.n_cold, 1u);
    for (size_t i = 0; i < recs.hot.n; i++)
        STM_ASSERT(ds_refcount(fs, recs.hot.p[i]) >= 1u);
    STM_ASSERT_EQ(ds_cas_refs(fs, recs.cold[0]), 1u);
    stm_sync *s = stm_fs_sync_for_test(fs);
    size_t deks = stm_sync_dek_count(s);
    uint8_t want[64];
    memset(want, 'A', sizeof want);
    STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, want, sizeof want));
    size_t cached = 0;
    stm_sync_dcache_stats(s, NULL, NULL, &cached);
    STM_ASSERT(cached > 0u);

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    /* The dataset's cleartext leaves RAM with its keys. */
    stm_sync_dcache_stats(s, NULL, NULL, &cached);
    STM_ASSERT_EQ(cached, 0u);
    STM_ASSERT_EQ(rep.nodes_freed, (uint64_t)nodes.n);
    STM_ASSERT_EQ(rep.node_frees_failed, 0u);
    STM_ASSERT_EQ(rep.blocks_dropped, 6u);
    STM_ASSERT_EQ(rep.cold_dropped, 1u);
    STM_ASSERT_EQ(rep.drops_failed, 0u);
    STM_ASSERT_EQ(rep.unreadable_nodes, 0u);
    STM_ASSERT_EQ(rep.unreadable_record_nodes, 0u);
    STM_ASSERT_EQ(rep.undecodable_records, 0u);
    STM_ASSERT(!rep.view_unread);
    STM_ASSERT(rep.keys_purged >= 1u);
    STM_ASSERT_EQ(stm_sync_dek_count(s), deks - (size_t)rep.keys_purged);
    /* Each block lost every count it had, the reflinked one both: pending
     * until a commit past the free. */
    for (size_t i = 0; i < recs.hot.n; i++)
        STM_ASSERT_EQ(ds_refcount(fs, recs.hot.p[i]), 0u);
    STM_ASSERT_EQ(ds_cas_refs(fs, recs.cold[0]), 0u);
    ds_expect_gone(fs, &p);

    /* Every node is back in the allocator once a commit has passed the
     * free: this commit's own nodes are reserved before it sweeps, so
     * none of them can be one of the tree's yet. (The next mount's sweep
     * counts what the last commit left pending, any tree's: no witness.) */
    STM_ASSERT_OK(stm_fs_write(fs, 1, p.fa, 64, k_a, sizeof k_a));
    STM_ASSERT_OK(stm_fs_commit(fs));
    for (size_t i = 0; i < nodes.n; i++)
        STM_ASSERT(!ds_node_allocated(fs, nodes.p[i]));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        ds_expect_gone(fs, &p);
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
        STM_ASSERT(ds_reads(fs, 1, p.fa, 0, k_a, sizeof k_a));
        STM_ASSERT(ds_reads(fs, 1, p.fa, 64, k_a, sizeof k_a));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    free(nodes.p);
    ds_recs_free(&recs);
    ds_done();
}

/* Each refusal changes nothing (no commit runs) and its twin destroys. */
STM_TEST(fs_destroy_refuses_the_root_a_missing_id_children_and_snapshots)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_refuse", 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    const uint64_t gen = stm_sync_current_gen(s);
    stm_fs_destroy_report rep;
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, STM_DATASET_ROOT_ID, &rep), STM_EINVAL);
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, 0, &rep), STM_EINVAL);
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b + 100u, &rep), STM_ENOENT);

    uint64_t child = 0, snap = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, p.b, "child", &child));
    STM_ASSERT_OK(stm_fs_commit(fs));
    const uint64_t gen2 = stm_sync_current_gen(s);
    STM_ASSERT(gen2 > gen);
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b, &rep), STM_EBUSY);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen2);
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, child, &rep));     /* the twin */

    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "s", 1, &snap));
    const uint64_t gen3 = stm_sync_current_gen(s);
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b, &rep), STM_EBUSY);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen3);
    STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"AAAA", 4));
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, &freed));
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));       /* the twin */
    ds_expect_gone(fs, &p);
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b, &rep), STM_ENOENT);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A clone shares its origin snapshot's nodes and blocks until it rewrites
 * them: destroying it frees exactly the nodes it wrote and the blocks it
 * wrote, gives back its hold on the snapshot (which then deletes), and
 * leaves the origin and the snapshot reading as they did. */
STM_TEST(fs_destroy_of_a_clone_frees_only_what_the_clone_wrote)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_clone", 300, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    uint64_t snap = 0, c = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "s", 1, &snap));
    stm_snapshot_entry se;
    memset(&se, 0, sizeof se);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
    const uint32_t holds = se.hold_count;
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", snap, &c));
    /* The clone writes a block of its own and rewrites one it shares. */
    memset(g_rec, 'N', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, c, p.f1, 0, g_rec, sizeof g_rec));
    uint64_t fn = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, c, p.rb, (const uint8_t *)"new", 3,
                                     0644u, 0, 0, &fn));
    STM_ASSERT_OK(stm_fs_write(fs, c, fn, 0, g_rec, sizeof g_rec));
    STM_ASSERT_OK(stm_fs_commit(fs));

    ds_set cnodes = {0}, vnodes = {0};
    ds_recs crecs = {0}, vrecs = {0};
    ds_tree(fs, c, &cnodes, &crecs);
    STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
        stm_sync_dataset_index(s), se.dataset_id, se.tree_root_paddr, se.root_gen,
        se.root_csum, ds_collect, &vnodes));
    STM_ASSERT_OK(stm_extent_index_collect_engine_data_paddrs_at(
        stm_sync_extent_index(s), se.dataset_id, se.tree_root_paddr, se.root_gen,
        se.root_csum, ds_collect, &vrecs.hot));
    ds_unique(&cnodes);
    ds_unique(&vnodes);
    size_t own_nodes = 0, shared_nodes = 0;
    for (size_t i = 0; i < cnodes.n; i++) {
        if (ds_has(&vnodes, cnodes.p[i])) shared_nodes++;
        else                              own_nodes++;
    }
    STM_ASSERT(own_nodes >= 1u);
    STM_ASSERT(shared_nodes >= 1u);
    /* The clone's own blocks: the two it wrote. */
    ds_set own_blocks = {0};
    for (size_t i = 0; i < crecs.hot.n; i++)
        if (!ds_has(&vrecs.hot, crecs.hot.p[i])) ds_collect(crecs.hot.p[i], &own_blocks);
    STM_ASSERT_EQ(own_blocks.n, 2u);
    uint32_t view_rc[16];
    STM_ASSERT(vrecs.hot.n <= 16u);
    for (size_t i = 0; i < vrecs.hot.n && i < 16u; i++)
        view_rc[i] = ds_refcount(fs, vrecs.hot.p[i]);

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, c, &rep));
    STM_ASSERT_EQ(rep.nodes_freed, (uint64_t)own_nodes);
    STM_ASSERT_EQ(rep.blocks_dropped, (uint64_t)crecs.hot.n);   /* each record let go... */
    for (size_t i = 0; i < own_blocks.n; i++)                    /* ...its own freed... */
        STM_ASSERT_EQ(ds_refcount(fs, own_blocks.p[i]), 0u);
    for (size_t i = 0; i < vrecs.hot.n && i < 16u; i++)          /* ...the view's kept */
        STM_ASSERT_EQ(ds_refcount(fs, vrecs.hot.p[i]), view_rc[i]);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
    STM_ASSERT_EQ(se.hold_count, holds);
    STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"AAAA", 4));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        s = stm_fs_sync_for_test(fs);
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
        STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
        STM_ASSERT_OK(stm_dataset_index_verify_engine_at(
            stm_sync_dataset_index(s), se.dataset_id, se.tree_root_paddr,
            se.root_gen, se.root_csum, NULL));
        STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"AAAA", 4));
        size_t freed = 0;
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, &freed));
        STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"AAAA", 4));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    free(cnodes.p);
    free(vnodes.p);
    free(own_blocks.p);
    ds_recs_free(&crecs);
    ds_recs_free(&vrecs);
    ds_done();
}

static void ds_smash(uint64_t paddr)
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

/* A dataset whose tree's root does not read, marked DAMAGED at mount:
 * its snapshot deletes, then it destroys (vote 178). Nothing reads, so no
 * node is freed, the root's block included (it may have been given out
 * again); the dataset is gone, not damaged; the next mount's reconcile
 * walks every tree left whole and sweeps every node of the destroyed one
 * (vote 180). The twin keeps the dataset: the reconcile still cannot
 * finish. */
static void ds_destroy_damaged(bool destroy)
{
    ds_pool p;
    stm_fs *fs = ds_build(destroy ? "dst_dmg" : "dst_dmg_kept", 300, &p);
    if (!fs) return;
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "s", 1, &snap));
    ds_set nodes = {0};
    ds_tree(fs, p.b, &nodes, NULL);
    ds_unique(&nodes);
    STM_ASSERT(nodes.n >= 3u);
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, p.b, &e));
    const uint64_t root = e.di_tree_root;
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_smash(root);

    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { free(nodes.p); return; }
    STM_ASSERT(stm_fs_dataset_damaged(fs, p.b));
    STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_ECORRUPT);
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, &freed));
    if (destroy) {
        stm_fs_destroy_report rep;
        STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
        STM_ASSERT_EQ(rep.unreadable_nodes, 1u);
        STM_ASSERT_EQ(rep.unreadable_record_nodes, 1u);
        STM_ASSERT_EQ(rep.nodes_freed, 0u);
        STM_ASSERT_EQ(rep.node_frees_failed, 0u);
        STM_ASSERT_EQ(rep.blocks_dropped, 0u);
        STM_ASSERT(!stm_fs_dataset_damaged(fs, p.b));
        STM_ASSERT_EQ(stm_fs_damaged_count(fs), 0u);
        STM_ASSERT_EQ(stm_fs_dataset_damaged_why(fs, p.b), STM_OK);
        ds_expect_gone(fs, &p);
    }
    STM_ASSERT_OK(stm_fs_write(fs, 1, p.fa, 64, k_a, sizeof k_a));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    if (destroy) STM_ASSERT(ds_node_allocated(fs, root));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        if (destroy) {
            ds_expect_gone(fs, &p);
            STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
            STM_ASSERT(stm_sync_reconcile_freed_nodes(stm_fs_sync_for_test(fs)) >=
                       (uint64_t)nodes.n);
            for (size_t i = 0; i < nodes.n; i++)
                STM_ASSERT(!ds_node_allocated(fs, nodes.p[i]));
        } else {
            STM_ASSERT(stm_fs_dataset_damaged(fs, p.b));
            STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_ECORRUPT);
        }
        STM_ASSERT(ds_reads(fs, 1, p.fa, 64, k_a, sizeof k_a));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    free(nodes.p);
    ds_done();
}

STM_TEST(fs_destroy_of_a_damaged_dataset_lets_the_next_reconcile_finish)
{
    ds_destroy_damaged(true);
}

STM_TEST(fs_a_damaged_dataset_kept_keeps_the_reconcile_from_finishing)
{
    ds_destroy_damaged(false);
}

/* A tree one node of which, not its root, does not read: the walk's
 * second, the leftmost leaf under a root of leaves, holding the lowest
 * keys, inodes, and no extent record. The mount marks the dataset DAMAGED.
 * The destroy passes over the node and frees every other node, not it (it
 * may have been given out again), and lets go of every record; it stays
 * allocated until the next mount's sweep finds it unreached. */
STM_TEST(fs_destroy_frees_what_reads_of_a_tree_with_an_unreadable_node)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_part", 400, &p);
    if (!fs) return;
    ds_recs recs = {0};
    ds_tree(fs, p.b, NULL, &recs);
    ds_set walk = {0};
    ds_tree(fs, p.b, &walk, NULL);
    STM_ASSERT(walk.n >= 3u);
    const uint64_t victim = walk.n >= 2u ? walk.p[1] : 0u;
    ds_set nodes = {0};
    for (size_t i = 0; i < walk.n; i++) ds_collect(walk.p[i], &nodes);
    ds_unique(&nodes);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_smash(victim);
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { free(walk.p); free(nodes.p); ds_recs_free(&recs); return; }
    STM_ASSERT(stm_fs_dataset_damaged(fs, p.b));

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT_EQ(rep.unreadable_nodes, 1u);
    STM_ASSERT_EQ(rep.unreadable_record_nodes, 0u);
    STM_ASSERT_EQ(rep.nodes_freed, (uint64_t)nodes.n - 1u);
    STM_ASSERT_EQ(rep.node_frees_failed, 0u);
    STM_ASSERT_EQ(rep.blocks_dropped, (uint64_t)recs.hot.n);
    STM_ASSERT_EQ(rep.drops_failed, 0u);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(ds_node_allocated(fs, victim));
    STM_ASSERT(!ds_node_allocated(fs, walk.p[0]));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
        STM_ASSERT(!ds_node_allocated(fs, victim));
        STM_ASSERT(ds_reads(fs, 1, p.fa, 0, k_a, sizeof k_a));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    free(walk.p);
    free(nodes.p);
    ds_recs_free(&recs);
    ds_done();
}

/* A record whose newest word is a message buffered in the root, over a
 * subtree none of which reads: the destroy lets go of it (the scan hands
 * on what the root holds for a child it cannot read). The commits leave
 * the message at rest, as an older pool's tree holds one; every node
 * under the root is smashed, and the mount marks the dataset DAMAGED. */
STM_TEST(fs_destroy_lets_go_of_records_buffered_above_an_unreadable_subtree)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_window", 400, &p);
    if (!fs) return;
    ds_recs before = {0}, after = {0};
    ds_tree(fs, p.b, NULL, &before);
    memset(g_rec, 'W', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, p.b, p.f1, 12u * sizeof g_rec, g_rec, sizeof g_rec));
    stm_btree_engine_set_partial_flush_for_test(true);
    stm_status cs = stm_fs_commit(fs);
    ds_tree(fs, p.b, NULL, &after);
    ds_set fresh = {0};
    for (size_t i = 0; i < after.hot.n; i++)
        if (!ds_has(&before.hot, after.hot.p[i])) ds_collect(after.hot.p[i], &fresh);
    ds_set walk = {0};
    ds_tree(fs, p.b, &walk, NULL);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT_OK(cs);
    STM_ASSERT_EQ(fresh.n, 1u);
    STM_ASSERT(walk.n >= 3u);
    for (size_t i = 1; i < walk.n; i++) ds_smash(walk.p[i]);
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) {
        free(walk.p);
        free(fresh.p);
        ds_recs_free(&before);
        ds_recs_free(&after);
        return;
    }
    STM_ASSERT(stm_fs_dataset_damaged(fs, p.b));
    STM_ASSERT(fresh.n == 0u || ds_refcount(fs, fresh.p[0]) >= 1u);

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT(rep.unreadable_nodes >= 1u);
    STM_ASSERT(rep.unreadable_record_nodes >= 1u);
    STM_ASSERT(rep.blocks_dropped >= 1u);
    STM_ASSERT_EQ(rep.nodes_freed, 1u);
    STM_ASSERT(fresh.n == 0u || ds_refcount(fs, fresh.p[0]) == 0u);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    free(walk.p);
    free(fresh.p);
    ds_recs_free(&before);
    ds_recs_free(&after);
    ds_done();
}

/* A dataset the mount found whole, whose nodes fail to read during the
 * destroy (a fault since the mount): the destroy refuses with the read's
 * status and changes nothing -- salvaging would leave every block under
 * the unread nodes allocated for good, since no sweep reclaims data
 * blocks. Tried again once the fault clears, it frees everything. */
STM_TEST(fs_destroy_of_a_whole_dataset_refuses_a_failed_read)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_whole_eio", 400, &p);
    if (!fs) return;
    ds_recs recs = {0};
    ds_tree(fs, p.b, NULL, &recs);
    STM_ASSERT(recs.hot.n >= 3u);
    uint64_t late = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "late", 1, &late));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, p.b, late, false));
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, late, &freed));
    ds_set walk = {0};
    ds_tree(fs, p.b, &walk, NULL);
    STM_ASSERT(walk.n >= 3u);
    ds_set nodes = {0};
    for (size_t i = 0; i < walk.n; i++) ds_collect(walk.p[i], &nodes);
    ds_unique(&nodes);
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    for (size_t i = 1; i < walk.n && i <= STM_BDEV_INJECT_READ_RANGES; i++) {
        uint64_t off = stm_paddr_offset(walk.p[i]) * 4096u;
        stm_bdev_inject_read_range(d, off, off + 4096u, -1, STM_EIO);
    }
    STM_ASSERT(!stm_fs_dataset_damaged(fs, p.b));

    stm_fs_destroy_report rep;
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b, &rep), STM_EIO);
    STM_ASSERT(stm_bdev_inject_read_range_fired(d) > 0u);
    stm_bdev_inject_read_range_clear(d);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, p.b, &e));
    for (size_t i = 0; i < recs.hot.n; i++)
        STM_ASSERT(ds_refcount(fs, recs.hot.p[i]) >= 1u);
    uint8_t want[64];
    memset(want, 'A', sizeof want);
    STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, want, sizeof want));

    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT_EQ(rep.unreadable_nodes, 0u);
    STM_ASSERT_EQ(rep.nodes_freed, (uint64_t)nodes.n);
    STM_ASSERT_EQ(rep.blocks_dropped, (uint64_t)recs.hot.n);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
        unsigned held = 0;
        for (size_t i = 0; i < recs.hot.n; i++) {
            uint32_t rc = ds_refcount(fs, recs.hot.p[i]);
            if (rc != 0u && rc != UINT32_MAX) held++;
        }
        STM_ASSERT_EQ(held, 0u);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    free(walk.p);
    free(nodes.p);
    ds_recs_free(&recs);
    ds_done();
}

/* An extent key of `ds`'s tree, (ino, off). */
static size_t ds_extent_key(uint64_t ino, uint64_t off, uint8_t key[32])
{
    uint8_t body[16];
    le64 i = stm_store_le64(ino), o = stm_store_le64(off);
    memcpy(body, i.v, 8);
    memcpy(body + 8, o.v, 8);
    size_t klen = 0;
    STM_ASSERT_OK(stm_metakey_compose(STM_METAKEY_KIND_EXTENT, body, sizeof body,
                                      key, 32, &klen));
    return klen;
}

/* Puts `val` straight into `ds`'s live tree under (ino, off). The tree's
 * engine must not have taken a write since the mount (a serial insert into
 * one that has is refused). */
static void ds_raw_put(stm_fs *fs, uint64_t ds, uint64_t ino, uint64_t off,
                       const void *val, size_t len)
{
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(
        stm_sync_dataset_index(stm_fs_sync_for_test(fs)), ds, &eng));
    uint8_t key[32];
    size_t klen = ds_extent_key(ino, off, key);
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, ds, 1u, 0u, NULL));
    if (eng) STM_ASSERT_OK(stm_btree_engine_insert(eng, key, klen, val, len));
}

/* A clone whose origin snapshot's tree does not read whole: no node of
 * the clone's can be told from the view's, so none is freed (a later
 * mount's sweep finds the clone's own unreached), while every record is
 * still let go. The node that fails is one only the view holds. */
STM_TEST(fs_destroy_of_a_clone_whose_view_does_not_read_frees_no_node)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_clone_view", 300, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    uint64_t snap = 0, c = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "s", 1, &snap));
    stm_snapshot_entry se;
    memset(&se, 0, sizeof se);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
    const uint32_t holds = se.hold_count;
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", snap, &c));
    memset(g_rec, 'N', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, c, p.f1, 0, g_rec, sizeof g_rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    ds_set cnodes = {0}, vnodes = {0};
    ds_recs crecs = {0};
    ds_tree(fs, c, &cnodes, &crecs);
    STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
        stm_sync_dataset_index(s), se.dataset_id, se.tree_root_paddr, se.root_gen,
        se.root_csum, ds_collect, &vnodes));
    uint64_t view_only = 0;
    for (size_t i = 0; i < vnodes.n && !view_only; i++)
        if (!ds_has(&cnodes, vnodes.p[i])) view_only = vnodes.p[i];
    STM_ASSERT(view_only != 0u);
    size_t own_nodes = 0;
    for (size_t i = 0; i < cnodes.n; i++)
        if (!ds_has(&vnodes, cnodes.p[i])) own_nodes++;
    STM_ASSERT(own_nodes >= 1u);
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    uint64_t off = stm_paddr_offset(view_only) * 4096u;
    stm_bdev_inject_read_range(d, off, off + 4096u, -1, STM_EIO);

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, c, &rep));
    STM_ASSERT(stm_bdev_inject_read_range_fired(d) > 0u);
    stm_bdev_inject_read_range_clear(d);
    STM_ASSERT(rep.view_unread);
    STM_ASSERT_EQ(rep.nodes_freed, 0u);
    STM_ASSERT_EQ(rep.unreadable_nodes, 0u);
    STM_ASSERT_EQ(rep.blocks_dropped, (uint64_t)crecs.hot.n);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
    STM_ASSERT_EQ(se.hold_count, holds);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    for (size_t i = 0; i < cnodes.n; i++)
        STM_ASSERT(ds_node_allocated(fs, cnodes.p[i]));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        s = stm_fs_sync_for_test(fs);
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
        for (size_t i = 0; i < cnodes.n; i++)
            if (!ds_has(&vnodes, cnodes.p[i]))
                STM_ASSERT(!ds_node_allocated(fs, cnodes.p[i]));
        STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
        STM_ASSERT_OK(stm_dataset_index_verify_engine_at(
            stm_sync_dataset_index(s), se.dataset_id, se.tree_root_paddr,
            se.root_gen, se.root_csum, NULL));
        size_t freed = 0;
        STM_ASSERT_OK(stm_fs_delete_snapshot(fs, snap, &freed));
        STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"AAAA", 4));
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    free(cnodes.p);
    free(vnodes.p);
    ds_recs_free(&crecs);
    ds_done();
}

/* A clone whose origin snapshot holds no hold has lost the count its
 * creation took: refused before anything moves. */
STM_TEST(fs_destroy_of_a_clone_whose_origin_holds_no_hold_is_refused)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_clone_nohold", 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    uint64_t snap = 0, c = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", snap, &c));
    STM_ASSERT_OK(stm_fs_commit(fs));
    const stm_sync_store_growth hold = { .snapshot_edits = 1u };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &hold));
    STM_ASSERT_OK(stm_snapshot_release(stm_sync_snapshot_index(s), snap));
    stm_snapshot_entry se;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
    STM_ASSERT_EQ(se.hold_count, 0u);
    const uint64_t gen = stm_sync_current_gen(s);
    stm_fs_destroy_report rep;
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, c, &rep), STM_ECORRUPT);
    STM_ASSERT_EQ(stm_sync_current_gen(s), gen);
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, c, &e));
    STM_ASSERT(ds_reads(fs, c, p.f1, 0, (const uint8_t *)"AAAA", 4));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A record that reads but does not decode (a value of the wrong length,
 * put straight into the tree). On a dataset this mount found whole that
 * is a fault since the mount: refused, nothing changed. The next mount
 * marks the dataset DAMAGED, and the destroy then passes over it, counted:
 * the blocks it named, if any, stay allocated. */
STM_TEST(fs_destroy_counts_a_record_that_does_not_decode)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_undecodable", 0, &p);
    if (!fs) return;
    ds_recs recs = {0};
    ds_tree(fs, p.b, NULL, &recs);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { ds_recs_free(&recs); return; }
    uint8_t junk[7];
    memset(junk, 0x33, sizeof junk);
    ds_raw_put(fs, p.b, p.f1, 40u * sizeof g_rec, junk, sizeof junk);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(!stm_fs_dataset_damaged(fs, p.b));
    stm_fs_destroy_report rep;
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b, &rep), STM_ECORRUPT);
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, p.b, &e));
    for (size_t i = 0; i < recs.hot.n; i++)
        STM_ASSERT(ds_refcount(fs, recs.hot.p[i]) >= 1u);
    STM_ASSERT_OK(stm_fs_unmount(fs));

    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        STM_ASSERT(stm_fs_dataset_damaged(fs, p.b));
        STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
        STM_ASSERT_EQ(rep.undecodable_records, 1u);
        STM_ASSERT_EQ(rep.unreadable_nodes, 0u);
        STM_ASSERT_EQ(rep.blocks_dropped, (uint64_t)recs.hot.n);
        ds_expect_gone(fs, &p);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    ds_recs_free(&recs);
    ds_done();
}

/* A second record naming a block that holds one count fewer than its
 * records (a record's value copied under another key): the drop past the
 * count fails and is counted, and the destroy goes on. */
STM_TEST(fs_destroy_counts_a_reference_that_would_not_go)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_dropfail", 0, &p);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) return;
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(
        stm_sync_dataset_index(stm_fs_sync_for_test(fs)), p.b, &eng));
    uint8_t key[32];
    size_t klen = ds_extent_key(p.f1, 0u, key);
    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    if (eng) STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, klen, &found, &val, &vlen));
    STM_ASSERT(found && val);
    if (val) ds_raw_put(fs, p.b, p.f1, 40u * sizeof g_rec, val, vlen);
    free(val);
    STM_ASSERT_OK(stm_fs_commit(fs));
    ds_recs recs = {0};
    ds_tree(fs, p.b, NULL, &recs);
    STM_ASSERT_EQ(recs.hot.n, 7u);
    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT_EQ(rep.drops_failed, 1u);
    STM_ASSERT_EQ(rep.blocks_dropped, 6u);
    for (size_t i = 0; i < recs.hot.n; i++)
        STM_ASSERT_EQ(ds_refcount(fs, recs.hot.p[i]), 0u);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_recs_free(&recs);
    ds_done();
}

/* The key purge, the first change, runs out of memory building its map:
 * the destroy refuses with nothing changed and no wedge, and goes through
 * when tried again. */
STM_TEST(fs_destroy_out_of_memory_in_its_key_purge_changes_nothing)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_purge_oom", 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    ds_recs recs = {0};
    ds_tree(fs, p.b, NULL, &recs);
    const size_t deks = stm_sync_dek_count(s);
    stm_sync_fail_next_purge_for_test(s);
    stm_fs_destroy_report rep;
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b, &rep), STM_ENOMEM);
    STM_ASSERT_EQ(stm_sync_dek_count(s), deks);
    for (size_t i = 0; i < recs.hot.n; i++)
        STM_ASSERT(ds_refcount(fs, recs.hot.p[i]) >= 1u);
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, p.b, &e));
    STM_ASSERT_OK(stm_fs_write(fs, p.b, p.f1, 1, "z", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"Az", 2));
    /* Its keys are still durable: a remount opens and reads the dataset. */
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (!fs) { ds_recs_free(&recs); return; }
    STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"Az", 2));
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT(rep.keys_purged >= 1u);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_recs_free(&recs);
    ds_done();
}

/* As above, but the fault arms after the node walk read every node whole
 * and before the record scan: the scan passes over what it cannot read,
 * and on a whole dataset that refuses too, with nothing changed. */
typedef struct { struct stm_bdev *d; const ds_set *walk; } ds_arm_ctx;

static void ds_arm_between_walks(void *arg)
{
    ds_arm_ctx *a = arg;
    for (size_t i = 1; i < a->walk->n && i <= STM_BDEV_INJECT_READ_RANGES; i++) {
        uint64_t off = stm_paddr_offset(a->walk->p[i]) * 4096u;
        stm_bdev_inject_read_range(a->d, off, off + 4096u, -1, STM_EIO);
    }
}

STM_TEST(fs_destroy_of_a_whole_dataset_refuses_a_failed_read_in_its_record_scan)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_whole_scan", 400, &p);
    if (!fs) return;
    ds_recs recs = {0};
    ds_tree(fs, p.b, NULL, &recs);
    uint64_t late = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "late", 1, &late));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, p.b, late, false));
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, late, &freed));
    ds_set walk = {0};
    ds_tree(fs, p.b, &walk, NULL);
    STM_ASSERT(walk.n >= 3u);
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    ds_arm_ctx arm = { d, &walk };
    stm_fs_set_destroy_between_walks_hook_for_test(fs, ds_arm_between_walks, &arm);
    stm_fs_destroy_report rep;
    stm_status drc = stm_fs_destroy_dataset(fs, p.b, &rep);
    stm_fs_set_destroy_between_walks_hook_for_test(fs, NULL, NULL);
    STM_ASSERT(stm_bdev_inject_read_range_fired(d) > 0u);
    stm_bdev_inject_read_range_clear(d);
    STM_ASSERT_ERR(drc, STM_EIO);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, p.b, &e));
    for (size_t i = 0; i < recs.hot.n; i++)
        STM_ASSERT(ds_refcount(fs, recs.hot.p[i]) >= 1u);
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT_EQ(rep.blocks_dropped, (uint64_t)recs.hot.n);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    free(walk.p);
    ds_recs_free(&recs);
    ds_done();
}

/* A clone whose origin view's walk fails with something other than damage
 * (a fault the view test's EIO is not): refused, nothing changed, where
 * damage would have freed no node and gone on. */
STM_TEST(fs_destroy_of_a_clone_refuses_a_view_walk_failure_that_is_not_damage)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_clone_viewerr", 300, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    uint64_t snap = 0, c = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "s", 1, &snap));
    stm_snapshot_entry se;
    memset(&se, 0, sizeof se);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &se));
    STM_ASSERT_OK(stm_fs_create_clone(fs, 1, "c", snap, &c));
    memset(g_rec, 'N', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, c, p.f1, 0, g_rec, sizeof g_rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    ds_set cnodes = {0}, vnodes = {0};
    ds_tree(fs, c, &cnodes, NULL);
    STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
        stm_sync_dataset_index(s), se.dataset_id, se.tree_root_paddr, se.root_gen,
        se.root_csum, ds_collect, &vnodes));
    uint64_t view_only = 0;
    for (size_t i = 0; i < vnodes.n && !view_only; i++)
        if (!ds_has(&cnodes, vnodes.p[i])) view_only = vnodes.p[i];
    STM_ASSERT(view_only != 0u);
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    uint64_t off = stm_paddr_offset(view_only) * 4096u;
    stm_bdev_inject_read_range(d, off, off + 4096u, -1, STM_EACCES);
    const uint64_t gen = stm_sync_current_gen(s);
    stm_fs_destroy_report rep;
    stm_status drc = stm_fs_destroy_dataset(fs, c, &rep);
    STM_ASSERT(stm_bdev_inject_read_range_fired(d) > 0u);
    stm_bdev_inject_read_range_clear(d);
    STM_ASSERT_ERR(drc, STM_EACCES);
    STM_ASSERT(stm_sync_current_gen(s) <= gen + 1u);
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, c, &e));
    STM_ASSERT(ds_reads(fs, c, p.f1, 0, (const uint8_t *)"NNNN", 4));
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, c, &rep));
    STM_ASSERT(!rep.view_unread);
    STM_ASSERT(rep.nodes_freed >= 1u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    free(cnodes.p);
    free(vnodes.p);
    ds_done();
}

/* A create that fails after its entry is minted unwinds it. The entry was
 * visible: a walk of the live tree outside every fs lock (stm_extent_iter_ds,
 * driven directly: no send can name an unwound id) can name it and walk its
 * engine (a clone's is its origin snapshot's whole tree). The walk is pinned,
 * so the unwind retires that engine without waiting for it, and EBR frees
 * the engine only once the walk has left. Each walk parks in the engine it
 * walks until that engine is retired, 500 ms at most: an unwind that waited
 * for the walk would retire none under it. The clone's key is made to
 * collide, so each create fails after its root is stamped. */
typedef struct {
    stm_sync          *sync;
    atomic_ullong      target;
    atomic_bool        stop;
    atomic_uint        walks, retired_in_walk, freed_in_walk;
    _Atomic uintptr_t  parked_in;   /* the engine a parked walk is in, or 0 */
    _Atomic uintptr_t  retired;     /* the engine retired last */
} ds_unwind_race;

static ds_unwind_race g_unwind;
static _Thread_local bool ds_unwind_walker;
static _Thread_local uintptr_t ds_unwind_last;

static stm_status ds_unwind_walk(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    ds_unwind_race *c = arg;
    if (!ds_unwind_walker || !eng || ds != (uint64_t)atomic_load(&c->target))
        return STM_OK;
    if ((uintptr_t)eng == ds_unwind_last) return STM_OK;   /* parked once already */
    ds_unwind_last = (uintptr_t)eng;
    atomic_fetch_add(&c->walks, 1u);
    atomic_store(&c->parked_in, (uintptr_t)eng);
    for (int i = 0; i < 500 && atomic_load(&c->retired) != (uintptr_t)eng; i++)
        usleep(1000);
    if (atomic_load(&c->retired) == (uintptr_t)eng) {
        atomic_fetch_add(&c->retired_in_walk, 1u);
        /* The reclaimer's turns, with the walk still in. A pinned walk keeps
         * the engine, so this runs out; an unpinned one would see it freed
         * within a few of the reclaimer's advances. */
        const unsigned freed0 = atomic_load(&c->freed_in_walk);
        for (int i = 0; i < 200 && atomic_load(&c->freed_in_walk) == freed0; i++)
            usleep(1000);
    }
    atomic_store(&c->parked_in, (uintptr_t)0);
    return STM_OK;
}

/* A retire stands until that engine is freed: an engine at a recycled
 * address comes only after the free, so it never matches a stale retire. A
 * retire before the walk's first record is still one under the walk: the
 * walk resolved the engine inside its pin. */
static void ds_unwind_life(const stm_btree_engine *eng, bool freed, void *arg)
{
    ds_unwind_race *c = arg;
    uintptr_t e = (uintptr_t)eng;
    if (!freed) {
        atomic_store(&c->retired, e);
        return;
    }
    if (e == atomic_load(&c->parked_in)) atomic_fetch_add(&c->freed_in_walk, 1u);
    (void)atomic_compare_exchange_strong(&c->retired, &e, (uintptr_t)0);
}

static void *ds_unwind_reclaim(void *arg)
{
    ds_unwind_race *c = arg;
    while (!atomic_load(&c->stop)) {
        (void)stm_ebr_try_advance();
        usleep(200);
    }
    return NULL;
}

static bool ds_unwind_record(const stm_extent_record *e, void *arg)
{
    (void)e;
    (void)arg;
    return true;
}

static void *ds_unwind_walk_thread(void *arg)
{
    ds_unwind_race *c = arg;
    ds_unwind_walker = true;
    while (!atomic_load(&c->stop))
        (void)stm_extent_iter_ds(stm_sync_extent_index(c->sync),
                                 (uint64_t)atomic_load(&c->target),
                                 ds_unwind_record, NULL);
    return NULL;
}

STM_TEST(fs_a_failed_clone_unwinds_without_freeing_a_walked_engine)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_unwind", 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    uint64_t snap = 0, probe = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, "probe", &probe));
    memset(&g_unwind, 0, sizeof g_unwind);
    g_unwind.sync = s;
    atomic_store(&g_unwind.target, probe + 1u);
    stm_btree_engine_set_lifecycle_hook_for_test(ds_unwind_life, &g_unwind);
    stm_extent_set_walk_hook_for_test(ds_unwind_walk, &g_unwind);
    pthread_t st, rt;
    STM_ASSERT(pthread_create(&st, NULL, ds_unwind_walk_thread, &g_unwind) == 0);
    STM_ASSERT(pthread_create(&rt, NULL, ds_unwind_reclaim, &g_unwind) == 0);
    static const uint8_t blob[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    unsigned failed = 0;
    for (int k = 0; k < 60 && atomic_load(&g_unwind.retired_in_walk) < 3u; k++) {
        uint64_t x = probe + 1u + (uint64_t)k;
        atomic_store(&g_unwind.target, x);
        STM_ASSERT_OK(stm_sync_keyschema_insert_for_test(s, x, 0, STM_KS_WRAPPER_LEGACY,
                                                         blob, sizeof blob, NULL, 0));
        char nm[16];
        snprintf(nm, sizeof nm, "c%d", k);
        uint64_t cid = 0;
        if (stm_fs_create_clone(fs, 1, nm, snap, &cid) != STM_OK) failed++;
        usleep(25000);
    }
    atomic_store(&g_unwind.stop, true);
    pthread_join(st, NULL);
    pthread_join(rt, NULL);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_btree_engine_set_lifecycle_hook_for_test(NULL, NULL);
    stm_test_info("clone unwinds beside a walk: %u failed creates, %u walks parked, "
                  "%u retired under a walk, %u freed under one", failed,
                  atomic_load(&g_unwind.walks), atomic_load(&g_unwind.retired_in_walk),
                  atomic_load(&g_unwind.freed_in_walk));
    /* Every create failed after its mint, and the walker walked the
     * minted clones' engines ... */
    STM_ASSERT(failed > 0u);
    STM_ASSERT(atomic_load(&g_unwind.walks) > 0u);
    /* ... an unwind retired one under a parked walk, not waiting for it ... */
    STM_ASSERT(atomic_load(&g_unwind.retired_in_walk) > 0u);
    /* ... and none was freed while a walk was in it. */
    STM_ASSERT_EQ(atomic_load(&g_unwind.freed_in_walk), 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A destroy whose last commit fails wedges the fs; nothing it changed is
 * durable, so a remount finds the dataset as it was. */
STM_TEST(fs_destroy_whose_last_commit_fails_wedges_and_keeps_the_dataset)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_wedge", 0, &p);
    if (!fs) return;
    stm_fs_fail_next_destroy_commit_for_test(fs, STM_EIO);
    stm_fs_destroy_report rep;
    STM_ASSERT_ERR(stm_fs_destroy_dataset(fs, p.b, &rep), STM_EIO);
    STM_ASSERT_ERR(stm_fs_write(fs, 1, p.fa, 0, "x", 1), STM_EWEDGED);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        stm_dataset_entry e;
        STM_ASSERT_OK(stm_fs_dataset_lookup(fs, p.b, &e));
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
        STM_ASSERT(ds_reads(fs, p.b, p.f1, 0, (const uint8_t *)"AAAA", 4));
        STM_ASSERT(ds_reads(fs, p.b, p.f2, 0, (const uint8_t *)"AAAA", 4));
        STM_ASSERT(ds_reads(fs, 1, p.fa, 0, k_a, sizeof k_a));
        /* And it destroys now. */
        STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
        ds_expect_gone(fs, &p);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    ds_done();
}

/* Buffered writes to the dataset drain before it goes: a write the
 * destroy found buffered is in the tree it freed, so its block is let go
 * with the rest, and no later commit meets a run for a dataset that is
 * gone. */
STM_TEST(fs_destroy_drains_the_datasets_buffered_writes_first)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_buffered", 0, &p);
    if (!fs) return;
    static const uint8_t small[] = "a small buffered write";
    STM_ASSERT_OK(stm_fs_write(fs, p.b, p.f1, 100, small, sizeof small));
    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT_EQ(rep.drops_failed, 0u);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_write(fs, 1, p.fa, 0, k_a, sizeof k_a));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
        ds_expect_gone(fs, &p);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    ds_done();
}

/* A walk of the live tree (stm_extent_iter_ds) inside an EBR pin, outside
 * every fs lock: the destroy retires that engine without waiting for the
 * walk, and EBR frees it only once the walk has left. No send can be this
 * walk (a dataset with a snapshot refuses the destroy); the test drives the
 * pin's contract directly. Just before its retire the destroy waits (bounded)
 * for a walk to park in the engine, and that walk waits for the retire. */
typedef struct {
    stm_sync               *sync;
    uint64_t                ds;
    const stm_btree_engine *watched;
    atomic_bool             stop, destroying, armed, parked;
    atomic_bool             retired, freed, freed_in_walk;
    atomic_uint             retired_mid_walk, walks_in_destroy, walk_rounds;
    atomic_int              last_walk;
    atomic_uint             last_records;
} ds_send_race;

static _Thread_local bool ds_is_walker;

static stm_status ds_race_walk(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    ds_send_race *c = arg;
    if (!ds_is_walker || ds != c->ds || eng != c->watched) return STM_OK;
    if (atomic_load(&c->destroying)) atomic_fetch_add(&c->walks_in_destroy, 1u);
    if (!atomic_load(&c->armed) || atomic_load(&c->retired)) return STM_OK;
    atomic_store(&c->parked, true);
    for (int i = 0; i < 10000 && !atomic_load(&c->retired); i++)
        usleep(1000);
    if (atomic_load(&c->retired)) {
        atomic_fetch_add(&c->retired_mid_walk, 1u);
        /* The reclaimer's turns, with the walk still in. A pinned walk keeps
         * the engine, so this runs out; an unpinned one would see it freed
         * within a few of the reclaimer's advances. */
        for (int i = 0; i < 200 && !atomic_load(&c->freed); i++)
            usleep(1000);
    }
    if (atomic_load(&c->freed)) atomic_store(&c->freed_in_walk, true);
    atomic_store(&c->parked, false);
    return STM_OK;
}

static void ds_race_life(const stm_btree_engine *eng, bool freed, void *arg)
{
    ds_send_race *c = arg;
    if (eng != c->watched) return;
    if (!freed) {
        atomic_store(&c->retired, true);
        return;
    }
    atomic_store(&c->freed, true);
    if (atomic_load(&c->parked)) atomic_store(&c->freed_in_walk, true);
}

/* On the destroy's thread, just before it retires the engine. */
static void ds_race_at_retire(void *arg)
{
    ds_send_race *c = arg;
    atomic_store(&c->armed, true);
    for (int i = 0; i < 10000 && !atomic_load(&c->parked); i++)
        usleep(1000);
}

static bool ds_race_record(const stm_extent_record *e, void *arg)
{
    (void)e;
    (*(unsigned *)arg)++;
    return true;
}

static void *ds_race_walker(void *arg)
{
    ds_send_race *c = arg;
    ds_is_walker = true;
    while (!atomic_load(&c->stop)) {
        unsigned records = 0;
        atomic_store(&c->last_walk,
                     (int)stm_extent_iter_ds(stm_sync_extent_index(c->sync), c->ds,
                                             ds_race_record, &records));
        atomic_store(&c->last_records, records);
        atomic_fetch_add(&c->walk_rounds, 1u);
    }
    return NULL;
}

static void *ds_race_reclaimer(void *arg)
{
    ds_send_race *c = arg;
    while (!atomic_load(&c->stop)) {
        (void)stm_ebr_try_advance();
        usleep(200);
    }
    return NULL;
}

STM_TEST(fs_destroy_frees_no_engine_under_a_live_walk)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_send_race", 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    static ds_send_race c;
    memset(&c, 0, sizeof c);
    c.sync = s;
    c.ds = p.b;
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(stm_sync_dataset_index(s), p.b, &eng));
    c.watched = eng;
    stm_btree_engine_set_lifecycle_hook_for_test(ds_race_life, &c);
    stm_extent_set_walk_hook_for_test(ds_race_walk, &c);
    stm_fs_set_destroy_retire_hook_for_test(fs, ds_race_at_retire, &c);
    pthread_t st, rt;
    STM_ASSERT(pthread_create(&st, NULL, ds_race_walker, &c) == 0);
    STM_ASSERT(pthread_create(&rt, NULL, ds_race_reclaimer, &c) == 0);
    while (atomic_load(&c.walk_rounds) < 2u) usleep(1000);
    const unsigned records_before = atomic_load(&c.last_records);
    atomic_store(&c.destroying, true);
    stm_fs_destroy_report rep;
    stm_status drc = stm_fs_destroy_dataset(fs, p.b, &rep);
    atomic_store(&c.destroying, false);
    stm_fs_set_destroy_retire_hook_for_test(fs, NULL, NULL);
    unsigned after = atomic_load(&c.walk_rounds);
    while (atomic_load(&c.walk_rounds) < after + 2u) usleep(1000);
    atomic_store(&c.stop, true);
    pthread_join(st, NULL);
    pthread_join(rt, NULL);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_btree_engine_set_lifecycle_hook_for_test(NULL, NULL);
    stm_test_info("destroy beside a live walk: %u walks during it, retired under "
                  "a walk %u times, freed under one %d",
                  atomic_load(&c.walks_in_destroy), atomic_load(&c.retired_mid_walk),
                  (int)atomic_load(&c.freed_in_walk));
    STM_ASSERT_OK(drc);
    /* The walker walked the engine while the destroy ran ... */
    STM_ASSERT(atomic_load(&c.walks_in_destroy) > 0u);
    STM_ASSERT(atomic_load(&c.retired));
    /* ... retired the engine under one ... */
    STM_ASSERT(atomic_load(&c.retired_mid_walk) > 0u);
    /* ... and no walk had it freed under it. */
    STM_ASSERT(!atomic_load(&c.freed_in_walk));
    /* A walk after the destroy finds the dataset gone: no records, where a
     * walk before it found some. */
    STM_ASSERT(records_before > 0u);
    STM_ASSERT_OK(atomic_load(&c.last_walk));
    STM_ASSERT_EQ(atomic_load(&c.last_records), 0u);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* The login's promote asks whether a dataset holds a COLD record before it
 * takes fs->global, so a destroy can retire the engine under that scan; the
 * scan's EBR pin keeps it until the scan leaves. Just before its retire the
 * destroy starts the scan and waits (bounded) for it to park in the engine,
 * and the scan waits for the retire. */
typedef struct {
    stm_sync               *sync;
    uint64_t                ds;
    const stm_btree_engine *watched;
    atomic_bool             stop, parked, left, done, retired, freed;
    atomic_uint             retired_in_scan, visits_after_retire;
    stm_status              rc;
    bool                    has, started;
    pthread_t               th;
} ds_cold_scan;

static _Thread_local bool ds_is_cold_scanner;

static stm_status ds_cold_walk(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    ds_cold_scan *c = arg;
    if (!ds_is_cold_scanner || ds != c->ds || eng != c->watched) return STM_OK;
    if (atomic_load(&c->retired) && atomic_load(&c->parked))
        atomic_fetch_add(&c->visits_after_retire, 1u);
    if (atomic_load(&c->retired) || atomic_exchange(&c->parked, true))
        return STM_OK;
    for (int i = 0; i < 10000 && !atomic_load(&c->retired); i++)
        usleep(1000);
    if (atomic_load(&c->retired)) {
        atomic_fetch_add(&c->retired_in_scan, 1u);
        usleep(20000);  /* the reclaimer's turns, with the scan still in */
    }
    if (atomic_load(&c->freed)) {
        /* Resuming would walk freed memory. */
        fprintf(stderr, "  retired engine freed under the cold scan\n");
        _exit(3);
    }
    atomic_store(&c->left, true);
    return STM_OK;
}

static void ds_cold_life(const stm_btree_engine *eng, bool freed, void *arg)
{
    ds_cold_scan *c = arg;
    if (eng != c->watched) return;
    atomic_store(freed ? &c->freed : &c->retired, true);
}

static void *ds_cold_scanner(void *arg)
{
    ds_cold_scan *c = arg;
    ds_is_cold_scanner = true;
    c->rc = stm_sync_dataset_has_cold(c->sync, c->ds, &c->has);
    atomic_store(&c->done, true);
    return NULL;
}

static void *ds_cold_reclaimer(void *arg)
{
    ds_cold_scan *c = arg;
    while (!atomic_load(&c->stop)) {
        (void)stm_ebr_try_advance();
        usleep(200);
    }
    return NULL;
}

/* On the destroy's thread, just before it retires the engine. */
static void ds_cold_at_retire(void *arg)
{
    ds_cold_scan *c = arg;
    c->started = pthread_create(&c->th, NULL, ds_cold_scanner, c) == 0;
    for (int i = 0; i < 10000 && c->started && !atomic_load(&c->parked) &&
                    !atomic_load(&c->done); i++)
        usleep(1000);
}

STM_TEST(fs_destroy_frees_no_engine_under_the_login_promotes_cold_scan)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_scan", 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    static ds_cold_scan c;
    memset(&c, 0, sizeof c);
    c.sync = s;
    c.ds = p.b;
    c.rc = STM_EINVAL;
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(stm_sync_dataset_index(s), p.b, &eng));
    c.watched = eng;
    bool has_live = false;
    STM_ASSERT_OK(stm_sync_dataset_has_cold(s, p.b, &has_live));
    /* The fixture's COLD record, or an engine that reads nothing would
     * answer as the live one. */
    STM_ASSERT(has_live);
    stm_btree_engine_set_lifecycle_hook_for_test(ds_cold_life, &c);
    stm_extent_set_walk_hook_for_test(ds_cold_walk, &c);
    stm_fs_set_destroy_retire_hook_for_test(fs, ds_cold_at_retire, &c);
    pthread_t rt;
    STM_ASSERT(pthread_create(&rt, NULL, ds_cold_reclaimer, &c) == 0);
    stm_fs_destroy_report rep;
    stm_status drc = stm_fs_destroy_dataset(fs, p.b, &rep);
    stm_fs_set_destroy_retire_hook_for_test(fs, NULL, NULL);
    if (c.started) pthread_join(c.th, NULL);
    /* Control: with the scan gone, nothing holds the engine back. */
    for (int i = 0; i < 2000 && !atomic_load(&c.freed); i++) usleep(1000);
    atomic_store(&c.stop, true);
    pthread_join(rt, NULL);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_btree_engine_set_lifecycle_hook_for_test(NULL, NULL);
    stm_test_info("cold scan beside a destroy: parked %d, retired under it %u, "
                  "visits after %u, left %d, scan rc %d, cold %d (live %d), "
                  "freed after %d",
                  (int)atomic_load(&c.parked), atomic_load(&c.retired_in_scan),
                  atomic_load(&c.visits_after_retire),
                  (int)atomic_load(&c.left), (int)c.rc, (int)c.has,
                  (int)has_live, (int)atomic_load(&c.freed));
    STM_ASSERT_OK(drc);
    STM_ASSERT(c.started);
    STM_ASSERT(atomic_load(&c.parked));
    STM_ASSERT(atomic_load(&c.retired_in_scan) > 0u);
    STM_ASSERT(atomic_load(&c.left));
    /* The retired engine still reads whole: past the record it parked on,
     * to the live engine's answer. */
    STM_ASSERT_OK(c.rc);
    STM_ASSERT(atomic_load(&c.visits_after_retire) > 0u);
    STM_ASSERT_EQ((int)c.has, (int)has_live);
    STM_ASSERT(atomic_load(&c.freed));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A walk of a dataset's live engine that fails is walked once more before
 * its error stands. An error that comes once is walked past; one that comes
 * again stands, after exactly two walks. The dataset destroyed under the
 * first walk (the dataset index's destroy, straight: the fs's destroy takes
 * the extent lock before its retire, so it would wait for the parked walk)
 * is found gone on the second: no records, as for a dataset destroyed before
 * the walk. */
enum { DS_REFAIL_ALWAYS, DS_REFAIL_ONCE, DS_REFAIL_GONE };

typedef struct {
    stm_dataset_index *didx;
    uint64_t           ds;
    int                mode;
    atomic_uint        calls, fails;
    atomic_bool        parked, destroyed;
    stm_status         destroy_rc;
} ds_refail;

static stm_status ds_refail_walk(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    ds_refail *c = arg;
    if (!eng || ds != c->ds) return STM_OK;
    unsigned n = atomic_fetch_add(&c->calls, 1u);
    if (c->mode != DS_REFAIL_ALWAYS && n != 0u) return STM_OK;
    if (c->mode == DS_REFAIL_GONE) {
        atomic_store(&c->parked, true);
        for (int i = 0; i < 5000 && !atomic_load(&c->destroyed); i++) usleep(1000);
    }
    atomic_fetch_add(&c->fails, 1u);
    return STM_ECORRUPT;
}

static void *ds_refail_destroyer(void *arg)
{
    ds_refail *c = arg;
    for (int i = 0; i < 5000 && !atomic_load(&c->parked); i++) usleep(1000);
    c->destroy_rc = stm_dataset_destroy(c->didx, c->ds);
    atomic_store(&c->destroyed, true);
    return NULL;
}

static bool ds_refail_count(const stm_extent_record *r, void *ctx)
{
    (void)r;
    (*(unsigned *)ctx)++;
    return true;
}

static void ds_refail_case(const char *tag, int mode, stm_status *out_rc,
                           unsigned *out_recs, unsigned *out_fails)
{
    ds_pool p;
    stm_fs *fs = ds_build(tag, 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    static ds_refail c;
    memset(&c, 0, sizeof c);
    c.didx = stm_sync_dataset_index(s);
    c.ds = p.b;
    c.mode = mode;
    unsigned before = 0;
    STM_ASSERT_OK(stm_extent_iter_ds(stm_sync_extent_index(s), p.b,
                                     ds_refail_count, &before));
    STM_ASSERT(before >= 3u);
    pthread_t dt;
    bool started = false;
    const stm_sync_store_growth gone = { .dataset_edits = 1u };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &gone));
    if (mode == DS_REFAIL_GONE)
        started = pthread_create(&dt, NULL, ds_refail_destroyer, &c) == 0;
    stm_extent_set_walk_hook_for_test(ds_refail_walk, &c);
    unsigned recs = 0;
    *out_rc = stm_extent_iter_ds(stm_sync_extent_index(s), p.b,
                                 ds_refail_count, &recs);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    if (started) pthread_join(dt, NULL);
    *out_recs = recs;
    *out_fails = atomic_load(&c.fails);
    stm_test_info("walk refail %s: rc %d, %u records of %u, %u walks failed",
                  tag, (int)*out_rc, recs, before, *out_fails);
    if (mode == DS_REFAIL_GONE) {
        STM_ASSERT(started);
        STM_ASSERT_OK(c.destroy_rc);
        STM_ASSERT(atomic_load(&c.destroyed));
        (void)stm_fs_unmount(fs);
    } else {
        if (*out_rc == STM_OK) STM_ASSERT_EQ(recs, before);
        else                   STM_ASSERT_EQ(recs, 0u);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    ds_done();
}

STM_TEST(fs_a_walk_that_fails_once_is_walked_again)
{
    stm_status rc = STM_EIO;
    unsigned recs = 0, fails = 0;
    ds_refail_case("dst_refail_once", DS_REFAIL_ONCE, &rc, &recs, &fails);
    STM_ASSERT_OK(rc);
    STM_ASSERT_EQ(fails, 1u);
}

STM_TEST(fs_a_walk_that_fails_twice_answers_its_error)
{
    stm_status rc = STM_OK;
    unsigned recs = 0, fails = 0;
    ds_refail_case("dst_refail_always", DS_REFAIL_ALWAYS, &rc, &recs, &fails);
    STM_ASSERT_ERR(rc, STM_ECORRUPT);
    STM_ASSERT_EQ(fails, 2u);
    STM_ASSERT_EQ(recs, 0u);
}

STM_TEST(fs_a_walk_whose_dataset_is_destroyed_under_it_finds_it_gone)
{
    stm_status rc = STM_EIO;
    unsigned recs = 99, fails = 0;
    ds_refail_case("dst_refail_gone", DS_REFAIL_GONE, &rc, &recs, &fails);
    STM_ASSERT_OK(rc);
    STM_ASSERT_EQ(recs, 0u);
    STM_ASSERT_EQ(fails, 1u);
}

/* The login's COLD scan holds no lock across its walk: parked in the walk
 * at its first record, it waits up to 20 s for another thread to write a
 * file of the dataset and commit. With the extent index's lock or the sync's
 * held across the scan, the write or the commit waits for the scan, and the
 * wait runs out. */
typedef struct {
    stm_fs         *fs;
    const ds_pool  *p;
    int             fired;
    bool            started, write_done, write_in_scan;
    stm_status      write_rc, commit_rc;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       th;
} ds_nl_scan;

static _Thread_local bool ds_is_nl_scanner;

static void *ds_nl_writer(void *arg)
{
    ds_nl_scan *c = arg;
    uint8_t x[8192];
    memset(x, 0x5A, sizeof x);
    c->write_rc  = stm_fs_write(c->fs, c->p->b, c->p->f1, 9u * sizeof x, x,
                                sizeof x);
    c->commit_rc = stm_fs_commit(c->fs);
    pthread_mutex_lock(&c->mu);
    c->write_done = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static stm_status ds_nl_walk(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    ds_nl_scan *c = arg;
    if (!ds_is_nl_scanner || ds != c->p->b || eng == NULL || c->fired++ != 0)
        return STM_OK;
    if (pthread_create(&c->th, NULL, ds_nl_writer, c) != 0) return STM_OK;
    c->started = true;
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 20;
    pthread_mutex_lock(&c->mu);
    while (!c->write_done)
        if (pthread_cond_timedwait(&c->cv, &c->mu, &until) != 0) break;
    c->write_in_scan = c->write_done;
    pthread_mutex_unlock(&c->mu);
    return STM_OK;
}

STM_TEST(login_cold_scan_holds_no_lock_across_its_walk)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_nolock", 0, &p);
    if (!fs) return;
    static ds_nl_scan c;
    memset(&c, 0, sizeof c);
    c.fs = fs;
    c.p = &p;
    pthread_mutex_init(&c.mu, NULL);
    pthread_cond_init(&c.cv, NULL);
    stm_extent_set_walk_hook_for_test(ds_nl_walk, &c);
    ds_is_nl_scanner = true;
    bool has = false;
    stm_status rc = stm_sync_dataset_has_cold(stm_fs_sync_for_test(fs), p.b, &has);
    ds_is_nl_scanner = false;
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    if (c.started) pthread_join(c.th, NULL);
    stm_test_info("beside the cold scan: write + commit %s (%d, %d); scan %d, "
                  "cold %d", c.write_in_scan ? "done" : "waited",
                  (int)c.write_rc, (int)c.commit_rc, (int)rc, (int)has);
    STM_ASSERT(c.started);
    STM_ASSERT(c.write_in_scan);
    STM_ASSERT_OK(c.write_rc);
    STM_ASSERT_OK(c.commit_rc);
    STM_ASSERT_OK(rc);
    STM_ASSERT(has);
    pthread_cond_destroy(&c.cv);
    pthread_mutex_destroy(&c.mu);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* Each slice of the COLD scan pins EBR afresh: one record a slice, and at
 * the k-th record the scan waits (up to 2 s) for the epoch to reach k - 1
 * past the one it read at the first, while another thread drives the
 * advance. A pin taken at P lets the epoch reach P + 1, no further; the
 * first read is P or P + 1 (the advance may land between the pin and the
 * first record), so the third record's target is out of its reach, while a
 * slice pinned afresh at E lets the epoch reach E + 1. */
typedef struct {
    uint64_t    ds;
    uint64_t    first;
    unsigned    visits, reached;
    atomic_bool stop;
} ds_ep_scan;

static _Thread_local bool ds_is_ep_scanner;

static stm_status ds_ep_walk(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    ds_ep_scan *c = arg;
    if (!ds_is_ep_scanner || ds != c->ds || eng == NULL) return STM_OK;
    if (c->visits++ == 0u) c->first = stm_ebr_current_epoch();
    uint64_t want = c->first + c->visits - 1u;
    for (int i = 0; i < 2000 && stm_ebr_current_epoch() < want; i++)
        usleep(1000);
    if (stm_ebr_current_epoch() >= want) c->reached++;
    return STM_OK;
}

static void *ds_ep_advancer(void *arg)
{
    ds_ep_scan *c = arg;
    while (!atomic_load(&c->stop)) {
        (void)stm_ebr_try_advance();
        usleep(200);
    }
    return NULL;
}

STM_TEST(login_cold_scan_lets_the_epoch_advance_between_slices)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_epoch", 0, &p);
    if (!fs) return;
    static ds_ep_scan c;
    memset(&c, 0, sizeof c);
    c.ds = p.b;
    pthread_t at;
    STM_ASSERT(pthread_create(&at, NULL, ds_ep_advancer, &c) == 0);
    stm_extent_set_cold_slice_for_test(1u);
    stm_extent_set_walk_hook_for_test(ds_ep_walk, &c);
    ds_is_ep_scanner = true;
    bool has = false;
    stm_status rc = stm_sync_dataset_has_cold(stm_fs_sync_for_test(fs), p.b, &has);
    ds_is_ep_scanner = false;
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_extent_set_cold_slice_for_test(0u);
    atomic_store(&c.stop, true);
    pthread_join(at, NULL);
    stm_test_info("cold scan of one record a slice: %u records, the epoch "
                  "moved on at %u; scan %d, cold %d", c.visits, c.reached,
                  (int)rc, (int)has);
    STM_ASSERT_OK(rc);
    STM_ASSERT(has);
    STM_ASSERT(c.visits >= 3u);
    STM_ASSERT_EQ(c.reached, c.visits);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A COLD scan of one record a slice, run on its own thread and parked at its
 * first record in the dataset's engine until the test lets it go (bounded),
 * so a rollback or a destroy can retire that engine between its slices. */
enum { DS_CS_PLAIN, DS_CS_FAIL_RETIRED, DS_CS_FAIL_LIVE };

typedef struct {
    stm_sync               *sync;
    uint64_t                ds;
    const stm_btree_engine *watched;
    int                     mode;
    atomic_bool             parked, go, retired, freed, saw_other, failed;
    stm_status              rc;
    bool                    has, started;
    pthread_t               th;
} ds_cs_scan;

static _Thread_local bool ds_is_cs_scanner;

static stm_status ds_cs_walk(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    ds_cs_scan *c = arg;
    if (!ds_is_cs_scanner || ds != c->ds || eng == NULL) return STM_OK;
    /* Once the watched engine is freed its address can come back on
     * another. */
    if (eng != c->watched || atomic_load(&c->freed)) {
        atomic_store(&c->saw_other, true);
        return STM_OK;
    }
    if (c->mode == DS_CS_FAIL_LIVE) {
        if (atomic_exchange(&c->failed, true)) return STM_OK;
        return STM_ECORRUPT;
    }
    if (atomic_exchange(&c->parked, true)) return STM_OK;
    for (int i = 0; i < 10000 && !atomic_load(&c->go); i++)
        usleep(1000);
    if (c->mode == DS_CS_FAIL_RETIRED && atomic_load(&c->retired) &&
        !atomic_exchange(&c->failed, true))
        return STM_ECORRUPT;
    return STM_OK;
}

static void ds_cs_life(const stm_btree_engine *eng, bool freed, void *arg)
{
    ds_cs_scan *c = arg;
    if (eng != c->watched) return;
    atomic_store(freed ? &c->freed : &c->retired, true);
}

static void *ds_cs_scanner(void *arg)
{
    ds_cs_scan *c = arg;
    ds_is_cs_scanner = true;
    c->rc = stm_sync_dataset_has_cold(c->sync, c->ds, &c->has);
    return NULL;
}

/* Arms the scan on dataset `ds` of `fs`, starts it and waits (bounded) for
 * it to park. */
static void ds_cs_start(ds_cs_scan *c, stm_fs *fs, uint64_t ds, int mode)
{
    memset(c, 0, sizeof *c);
    c->sync = stm_fs_sync_for_test(fs);
    c->ds = ds;
    c->mode = mode;
    c->rc = STM_EINVAL;
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(stm_sync_dataset_index(c->sync),
                                               ds, &eng));
    c->watched = eng;
    stm_extent_set_cold_slice_for_test(1u);
    stm_btree_engine_set_lifecycle_hook_for_test(ds_cs_life, c);
    stm_extent_set_walk_hook_for_test(ds_cs_walk, c);
    c->started = pthread_create(&c->th, NULL, ds_cs_scanner, c) == 0;
    if (mode == DS_CS_FAIL_LIVE) return;
    for (int i = 0; i < 10000 && c->started && !atomic_load(&c->parked); i++)
        usleep(1000);
}

static void ds_cs_finish(ds_cs_scan *c)
{
    atomic_store(&c->go, true);
    if (c->started) pthread_join(c->th, NULL);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_btree_engine_set_lifecycle_hook_for_test(NULL, NULL);
    stm_extent_set_cold_slice_for_test(0u);
}

/* Dataset b's COLD record kept in a snapshot and gone from the live tree. */
static stm_fs *ds_cs_build_rollback(const char *tag, ds_pool *p, uint64_t *snap)
{
    stm_fs *fs = ds_build(tag, 0, p);
    if (!fs) return NULL;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p->b, "keep", 4, snap));
    STM_ASSERT_OK(stm_fs_unlink(fs, p->b, p->rb, (const uint8_t *)"fc", 2));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    bool has = true;
    STM_ASSERT_OK(stm_sync_dataset_has_cold(stm_fs_sync_for_test(fs), p->b, &has));
    /* The live tree holds no COLD record, or the scan below would find
     * one without reading the restored tree. */
    STM_ASSERT(!has);
    return fs;
}

static void ds_cs_rollback_case(const char *tag, int mode)
{
    ds_pool p;
    uint64_t snap = 0;
    stm_fs *fs = ds_cs_build_rollback(tag, &p, &snap);
    if (!fs) return;
    static ds_cs_scan c;
    ds_cs_start(&c, fs, p.b, mode);
    stm_status rb = atomic_load(&c.parked)
                  ? stm_fs_rollback_snapshot(fs, p.b, snap, false) : STM_EINVAL;
    ds_cs_finish(&c);
    stm_test_info("cold scan across a rollback: parked %d, retired %d, failed "
                  "%d, read the new tree %d; rollback %d, scan %d, cold %d",
                  (int)atomic_load(&c.parked), (int)atomic_load(&c.retired),
                  (int)atomic_load(&c.failed), (int)atomic_load(&c.saw_other),
                  (int)rb, (int)c.rc, (int)c.has);
    STM_ASSERT(c.started);
    STM_ASSERT(atomic_load(&c.parked));
    STM_ASSERT_OK(rb);
    STM_ASSERT(atomic_load(&c.retired));
    if (mode == DS_CS_FAIL_RETIRED) STM_ASSERT(atomic_load(&c.failed));
    /* The slices after the swap read the restored tree, and its COLD. */
    STM_ASSERT_OK(c.rc);
    STM_ASSERT(atomic_load(&c.saw_other));
    STM_ASSERT(c.has);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

STM_TEST(login_cold_scan_reads_the_restored_tree_after_a_rollback_between_slices)
{
    ds_cs_rollback_case("dst_cold_rb", DS_CS_PLAIN);
}

/* A slice that fails STM_ECORRUPT on an engine retired under it, as a read
 * of a node the pool gave out again would, resolves the engine again. */
STM_TEST(login_cold_scan_failing_on_a_retired_engine_resolves_it_again)
{
    ds_cs_rollback_case("dst_cold_rbfail", DS_CS_FAIL_RETIRED);
}

/* The same failure on the dataset's live engine is the tree's own: it
 * stands, though a second read would pass. */
STM_TEST(login_cold_scan_failing_on_a_live_engine_answers_it)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_livefail", 0, &p);
    if (!fs) return;
    static ds_cs_scan c;
    ds_cs_start(&c, fs, p.b, DS_CS_FAIL_LIVE);
    ds_cs_finish(&c);
    bool has = false;
    stm_status again = stm_sync_dataset_has_cold(stm_fs_sync_for_test(fs), p.b,
                                                 &has);
    stm_test_info("cold scan failing on the live engine: scan %d (cold %d), "
                  "retired %d; again %d (cold %d)", (int)c.rc, (int)c.has,
                  (int)atomic_load(&c.retired), (int)again, (int)has);
    STM_ASSERT(c.started);
    STM_ASSERT(atomic_load(&c.failed));
    STM_ASSERT(!atomic_load(&c.retired));
    STM_ASSERT_ERR(c.rc, STM_ECORRUPT);
    STM_ASSERT(!c.has);
    STM_ASSERT_OK(again);
    STM_ASSERT(has);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A dataset destroyed between two slices of the scan holds no COLD record:
 * the next slice finds it gone. */
STM_TEST(login_cold_scan_of_a_dataset_destroyed_between_slices_finds_none)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_gone", 0, &p);
    if (!fs) return;
    static ds_cs_scan c;
    ds_cs_start(&c, fs, p.b, DS_CS_PLAIN);
    stm_fs_destroy_report rep;
    stm_status drc = atomic_load(&c.parked)
                   ? stm_fs_destroy_dataset(fs, p.b, &rep) : STM_EINVAL;
    ds_cs_finish(&c);
    stm_test_info("cold scan across a destroy: parked %d, retired %d, read "
                  "another engine %d; destroy %d, scan %d, cold %d",
                  (int)atomic_load(&c.parked), (int)atomic_load(&c.retired),
                  (int)atomic_load(&c.saw_other), (int)drc, (int)c.rc,
                  (int)c.has);
    STM_ASSERT(c.started);
    STM_ASSERT(atomic_load(&c.parked));
    STM_ASSERT_OK(drc);
    STM_ASSERT(atomic_load(&c.retired));
    STM_ASSERT_OK(c.rc);
    STM_ASSERT(!c.has);
    STM_ASSERT(!atomic_load(&c.saw_other));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A real rewritten node on a retired engine. The scan opens a fresh engine
 * (its root not yet read) and parks in its slow root load, inside its pin;
 * the engine is then retired (closed: a rollback's or a destroy's commit
 * would read the root itself first, as any commit of an open engine does),
 * and the old root's next device read comes back with a byte inverted, as
 * a node the pool gave out again and another write rewrote would. The root
 * fails its checksum on the retired engine; the slice resolves the engine
 * again and reads the tree's COLD record. */
typedef struct {
    stm_sync                         *sync;
    uint64_t                          ds;
    _Atomic(const stm_btree_engine *) eng;
    atomic_bool                       parked, go, retired;
    stm_status                        rc;
    bool                              has, started;
    pthread_t                         th;
} ds_rr_scan;

static _Thread_local bool ds_is_rr_scanner;

static void ds_rr_cold_root(stm_btree_engine *eng, void *arg)
{
    ds_rr_scan *c = arg;
    if (!ds_is_rr_scanner || atomic_load(&c->eng) != NULL) return;
    atomic_store(&c->eng, eng);
    atomic_store(&c->parked, true);
    for (int i = 0; i < 10000 && !atomic_load(&c->go); i++)
        usleep(1000);
}

static void ds_rr_life(const stm_btree_engine *eng, bool freed, void *arg)
{
    ds_rr_scan *c = arg;
    if (!freed && eng == atomic_load(&c->eng)) atomic_store(&c->retired, true);
}

static void *ds_rr_scanner(void *arg)
{
    ds_rr_scan *c = arg;
    ds_is_rr_scanner = true;
    c->rc = stm_sync_dataset_has_cold(c->sync, c->ds, &c->has);
    return NULL;
}

STM_TEST(login_cold_scan_reading_a_retired_engines_rewritten_root_resolves_it_again)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_reread", 0, &p);
    if (!fs) return;
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_dataset_index *didx = stm_sync_dataset_index(s);
    stm_dataset_entry e;
    STM_ASSERT_OK(stm_fs_dataset_lookup(fs, p.b, &e));
    const uint64_t root = e.di_tree_root;
    STM_ASSERT(root != 0u);
    /* The scan's resolve opens a new engine, whose root nothing has read. */
    STM_ASSERT_OK(stm_dataset_index_close_engine(didx, p.b));
    static ds_rr_scan c;
    memset(&c, 0, sizeof c);
    c.sync = s;
    c.ds = p.b;
    c.rc = STM_EINVAL;
    stm_btree_engine_set_lifecycle_hook_for_test(ds_rr_life, &c);
    stm_btree_engine_set_cold_root_hook_for_test(ds_rr_cold_root, &c);
    c.started = pthread_create(&c.th, NULL, ds_rr_scanner, &c) == 0;
    for (int i = 0; i < 10000 && c.started && !atomic_load(&c.parked); i++)
        usleep(1000);
    stm_status cl = atomic_load(&c.parked)
                  ? stm_dataset_index_close_engine(didx, p.b) : STM_EINVAL;
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    const uint64_t off = stm_paddr_offset(root) * 4096u;
    if (cl == STM_OK) stm_bdev_inject_read_range(d, off, off + 4096u, 1, STM_OK);
    atomic_store(&c.go, true);
    if (c.started) pthread_join(c.th, NULL);
    const uint32_t fired = stm_bdev_inject_read_range_fired(d);
    stm_bdev_inject_read_range_clear(d);
    stm_btree_engine_set_cold_root_hook_for_test(NULL, NULL);
    stm_btree_engine_set_lifecycle_hook_for_test(NULL, NULL);
    stm_test_info("cold scan over a retired engine's rewritten root: parked "
                  "%d, retired %d, rewritten reads %u; close %d, scan %d, "
                  "cold %d", (int)atomic_load(&c.parked),
                  (int)atomic_load(&c.retired), fired, (int)cl, (int)c.rc,
                  (int)c.has);
    STM_ASSERT(c.started);
    STM_ASSERT(atomic_load(&c.parked));
    STM_ASSERT_OK(cl);
    STM_ASSERT(atomic_load(&c.retired));
    /* The parked scan read the root itself, after the retire, and the
     * engine it resolved next read it whole. */
    STM_ASSERT_EQ(fired, 1u);
    STM_ASSERT_OK(c.rc);
    STM_ASSERT(c.has);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* The scan goes on from the key after the last one it read past, in the
 * engine's order, which is the key's bytes: the offset is stored little-
 * endian, so off 0x10000 (bytes 00 00 01) sorts before off 0x2000 (00 20
 * 00). One file holds a HOT record at 0x10000 and the dataset's only COLD
 * record at 0x2000; a scan of one record a slice that stepped to the next
 * offset by number (0x10001, bytes 01 00 01) would pass the COLD one by. */
static stm_status ds_count_walk(uint64_t ds, const stm_btree_engine *eng,
                                void *arg);

STM_TEST(login_cold_scan_resumes_at_the_next_key_in_the_engines_order)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_order", 0, &p);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_unlink(fs, p.b, p.rb, (const uint8_t *)"fc", 2));
    uint64_t g = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, p.b, p.rb, (const uint8_t *)"g", 1,
                                     0644u, 0, 0, &g));
    memset(g_rec, 'G', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, p.b, g, 0x2000u, g_rec, sizeof g_rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, p.b, g));
    memset(g_rec, 'H', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, p.b, g, 0x10000u, g_rec, sizeof g_rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_sync *s = stm_fs_sync_for_test(fs);
    bool whole = false, sliced = false;
    STM_ASSERT_OK(stm_sync_dataset_has_cold(s, p.b, &whole));
    stm_extent_set_cold_slice_for_test(1u);
    stm_status rc = stm_sync_dataset_has_cold(s, p.b, &sliced);
    stm_extent_set_cold_slice_for_test(0u);
    stm_test_info("cold record behind a higher offset: one slice %d, one "
                  "record a slice %d (%d)", (int)whole, (int)sliced, (int)rc);
    /* Control: read in one slice, the COLD record is there. */
    STM_ASSERT(whole);
    STM_ASSERT_OK(rc);
    STM_ASSERT(sliced);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* A slice whose wait-free scan meets a seal is read in the trylocked leg
 * (OPEN-BUGS (dz), its second part), so the scan goes on to the COLD
 * record at the end: with one injected seal before each of ~70 records,
 * every slice lands in a leg; with every wait-free emission busy, the same.
 * The migrate that makes the COLD record runs with every wait-free try
 * busy too, through the extent index's lookup, collect, put and delete. */
typedef struct {
    uint64_t ds;
    unsigned visits;
    bool     rearm;
} ds_busy_scan;

static _Thread_local bool ds_is_busy_scanner;
static atomic_int ds_legs;

static stm_status ds_count_walk(uint64_t ds, const stm_btree_engine *eng,
                                void *arg)
{
    ds_busy_scan *c = arg;
    if (!ds_is_busy_scanner || ds != c->ds || eng == NULL) return STM_OK;
    c->visits++;
    if (c->rearm) atomic_store(&eng_test_busy_countdown, 0);
    return STM_OK;
}

static void ds_leg_count(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    (void)arg;
    if (ds_is_busy_scanner) atomic_fetch_add(&ds_legs, 1);
}

STM_TEST(login_cold_scan_lands_every_busy_slice)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_cold_busy", 0, &p);
    if (!fs) return;
    STM_ASSERT_OK(stm_fs_unlink(fs, p.b, p.rb, (const uint8_t *)"fc", 2));
    uint64_t m = 0, z = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, p.b, p.rb, (const uint8_t *)"m", 1,
                                     0644u, 0, 0, &m));
    STM_ASSERT_OK(stm_fs_create_file(fs, p.b, p.rb, (const uint8_t *)"z", 1,
                                     0644u, 0, 0, &z));
    memset(g_rec, 'M', sizeof g_rec);
    for (unsigned i = 0; i < 70u; i++)
        STM_ASSERT_OK(stm_fs_write(fs, p.b, m, (uint64_t)i * 2u * 4096u,
                                   g_rec, 4096u));
    memset(g_rec, 'Z', sizeof g_rec);
    STM_ASSERT_OK(stm_fs_write(fs, p.b, z, 0, g_rec, sizeof g_rec));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_btree_engine_set_locked_leg_hook_for_test(ds_leg_count, NULL);
    ds_is_busy_scanner = true;
    atomic_store(&ds_legs, 0);
    atomic_store(&eng_test_busy_countdown, -2);
    atomic_store(&eng_test_lookup_busy_countdown, -2);
    stm_status mig = stm_fs_migrate_to_cold(fs, p.b, z);
    atomic_store(&eng_test_busy_countdown, -1);
    atomic_store(&eng_test_lookup_busy_countdown, -1);
    const int mig_legs = atomic_load(&ds_legs);
    ds_is_busy_scanner = false;
    STM_ASSERT_OK(mig);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_sync *s = stm_fs_sync_for_test(fs);
    static ds_busy_scan c;
    memset(&c, 0, sizeof c);
    c.ds = p.b;
    c.rearm = true;
    stm_extent_set_cold_slice_for_test(1u);
    stm_extent_set_walk_hook_for_test(ds_count_walk, &c);
    ds_is_busy_scanner = true;
    atomic_store(&ds_legs, 0);
    atomic_store(&eng_test_busy_countdown, 0);
    bool has = false;
    stm_status rc = stm_sync_dataset_has_cold(s, p.b, &has);
    const unsigned visits = c.visits;
    const int legs = atomic_load(&ds_legs);
    atomic_store(&eng_test_busy_countdown, -2);
    c.rearm = false;
    c.visits = 0;
    atomic_store(&ds_legs, 0);
    bool has_busy = false;
    stm_status rc_busy = stm_sync_dataset_has_cold(s, p.b, &has_busy);
    const unsigned visits_busy = c.visits;
    const int legs_busy = atomic_load(&ds_legs);
    atomic_store(&eng_test_busy_countdown, -1);
    ds_is_busy_scanner = false;
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_extent_set_cold_slice_for_test(0u);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    stm_test_info("migrate, every try busy: %d legs; cold scan, one seal "
                  "before each record: %u records, %d legs, scan %d, cold "
                  "%d; every emission busy: %u records, %d legs, scan %d, "
                  "cold %d", mig_legs, visits, legs, (int)rc, (int)has,
                  visits_busy, legs_busy, (int)rc_busy, (int)has_busy);
    STM_ASSERT(mig_legs > 0);
    STM_ASSERT(visits > 70u);
    STM_ASSERT_EQ(legs, (int)visits);
    STM_ASSERT_OK(rc);
    STM_ASSERT(has);
    STM_ASSERT_EQ(visits_busy, visits);
    STM_ASSERT_EQ(legs_busy, (int)visits_busy);
    STM_ASSERT_OK(rc_busy);
    STM_ASSERT(has_busy);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* The testing build's pin check (engine.c). Nothing else runs in this
 * process during the test and nothing retires but the close it makes, so
 * the reads it makes outside a pin's protection touch live engines. */
typedef struct {
    int  n;
    char what[8][96];      /* the first eight */
    char last[96];
} ds_pin_breaches;

static void ds_pin_breach(const stm_btree_engine *eng, const char *what,
                          void *arg)
{
    ds_pin_breaches *b = arg;
    if (!eng) return;
    if (b->n < 8) snprintf(b->what[b->n], sizeof b->what[0], "%s", what);
    snprintf(b->last, sizeof b->last, "%s", what);
    b->n++;
}

typedef struct {
    int             n;
    stm_ebr_thread *renew;     /* heartbeat this handle at the first record */
} ds_pin_count;

static int ds_pin_count_cb(const void *k, size_t kl, const void *v, size_t vl,
                           void *ctx)
{
    (void)k; (void)kl; (void)v; (void)vl;
    ds_pin_count *c = ctx;
    if (c->n++ == 0 && c->renew) stm_ebr_heartbeat(c->renew);
    return 0;
}

static const stm_btree_engine *ds_pin_watch;
static bool ds_pin_watch_freed;

static void ds_pin_life(const stm_btree_engine *eng, bool freed, void *arg)
{
    (void)arg;
    if (freed && eng == ds_pin_watch) ds_pin_watch_freed = true;
}

static stm_status ds_pin_scan(stm_btree_engine *eng, stm_ebr_thread *t,
                              ds_pin_count *c)
{
    uint8_t hi[32];
    memset(hi, 0xff, sizeof hi);
    return stm_btree_engine_scan_range_concurrent(eng, t, NULL, 0, hi,
                                                  sizeof hi, ds_pin_count_cb, c);
}

static stm_status ds_pin_lookup(stm_btree_engine *eng, stm_ebr_thread *t,
                                const uint8_t *key, size_t klen)
{
    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    stm_status s = stm_btree_engine_lookup_concurrent(eng, t, key, klen,
                                                      &found, &val, &vlen);
    if (s == STM_OK && found) free(val);
    return s;
}

/* An engine resolved under one EBR pin and read under the next is reported,
 * and so is a read under no pin; a read under the resolve's own pin, after
 * a fresh resolve, or after a resolve under the index's lock, is not. */
STM_TEST(engine_read_under_another_pin_than_its_resolve_is_reported)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_pin_check", 0, &p);
    if (!fs) return;
    static ds_pin_breaches b;
    memset(&b, 0, sizeof b);
    stm_dataset_index *di = stm_sync_dataset_index(stm_fs_sync_for_test(fs));
    stm_ebr_thread *t = stm_ebr_thread_current();
    stm_btree_engine *eng = NULL, *e1 = NULL;
    ds_pin_count seen = {0}, again = {0}, fresh = {0}, locked = {0};
    uint8_t key[32];
    size_t klen = ds_extent_key(p.f1, 0, key);
    int n[6];
    stm_status st[8];
    stm_btree_engine_set_pin_breach_hook_for_test(ds_pin_breach, &b);
    stm_ebr_enter(t);
    stm_status r1 = stm_dataset_index_get_engine_pinned(di, t, p.b, &eng);
    st[0] = r1 == STM_OK ? ds_pin_scan(eng, t, &seen) : r1;
    n[0] = b.n;                     /* under the resolve's pin: none */
    stm_ebr_heartbeat(t);           /* a new pin: the resolve's has ended */
    st[1] = ds_pin_scan(eng, t, &again);
    n[1] = b.n;                     /* +1 "later pin" */
    stm_ebr_exit(t);
    st[2] = ds_pin_lookup(eng, t, key, klen);
    n[2] = b.n;                     /* +1 "no EBR pin" */
    stm_ebr_enter(t);
    stm_status r4 = stm_dataset_index_get_engine_pinned(di, t, p.b, &eng);
    st[3] = r4 == STM_OK ? ds_pin_scan(eng, t, &fresh) : r4;
    stm_ebr_exit(t);
    /* Taken under the index's lock (kept by the fs's own lock, as the inode
     * and dirent paths keep theirs): any pin will do. */
    stm_btree_engine *le = NULL;
    st[4] = stm_dataset_index_get_engine(di, p.b, &le);
    stm_ebr_enter(t);
    if (st[4] == STM_OK) st[4] = ds_pin_scan(le, t, &locked);
    stm_ebr_exit(t);
    n[3] = b.n;                     /* fresh and locked: none */
    /* Two engines: the second resolve renews the pin, the first is read. */
    stm_ebr_enter(t);
    stm_status r5 = stm_dataset_index_get_engine_pinned(di, t, 1, &e1);
    stm_ebr_heartbeat(t);
    stm_status r6 = stm_dataset_index_get_engine_pinned(di, t, p.b, &eng);
    st[5] = r5 == STM_OK && r6 == STM_OK
        ? ds_pin_lookup(e1, t, key, klen) : (r5 != STM_OK ? r5 : r6);
    n[4] = b.n;                     /* +1 "later pin" for the first engine */
    /* A scan whose callback renews its pin. */
    ds_pin_count renewed = { .renew = t };
    st[6] = ds_pin_scan(eng, t, &renewed);
    n[5] = b.n;                     /* +1 "callback" (at least once) */
    stm_ebr_exit(t);
    /* An engine retired before a pin began: closed, the epoch past its
     * retire, read by a second handle (no note of its own) under a pin
     * entered after. Freed only three advances past the retire. */
    int before_retire = b.n;
    stm_ebr_enter(t);
    stm_status r7 = stm_dataset_index_get_engine_pinned(di, t, p.b, &eng);
    stm_ebr_exit(t);
    ds_pin_watch = eng;
    ds_pin_watch_freed = false;
    stm_btree_engine_set_lifecycle_hook_for_test(ds_pin_life, NULL);
    stm_status rc7 = r7 == STM_OK ? stm_dataset_index_close_engine(di, p.b) : r7;
    uint64_t retired_at = rc7 == STM_OK ? eng->retire_epoch : 0;
    for (int i = 0; i < 2 && stm_ebr_current_epoch() <= retired_at; i++)
        (void)stm_ebr_try_advance();
    stm_ebr_thread *h2 = stm_ebr_register();
    stm_ebr_enter(h2);
    bool freed_before_read = ds_pin_watch_freed;
    uint64_t h2_epoch = stm_ebr_pin_epoch(h2);
    st[7] = rc7 == STM_OK ? ds_pin_lookup(eng, h2, key, klen) : rc7;
    int after_retire = b.n;
    stm_ebr_exit(h2);
    stm_ebr_thread_free(h2);
    stm_btree_engine_set_lifecycle_hook_for_test(NULL, NULL);
    stm_btree_engine_set_pin_breach_hook_for_test(NULL, NULL);
    stm_test_info("breaches %d %d %d %d %d %d, retire %d -> %d (retired at %llu, "
                  "read at %llu); records %d %d %d %d %d",
                  n[0], n[1], n[2], n[3], n[4], n[5], before_retire,
                  after_retire, (unsigned long long)retired_at,
                  (unsigned long long)h2_epoch, seen.n, again.n, fresh.n,
                  locked.n, renewed.n);
    for (int i = 0; i < b.n && i < 8; i++) stm_test_info("breach %d: %s", i, b.what[i]);
    for (int i = 0; i < 8; i++) STM_ASSERT_OK(st[i]);
    STM_ASSERT(seen.n > 1);
    STM_ASSERT_EQ(again.n, seen.n);
    STM_ASSERT_EQ(fresh.n, seen.n);
    STM_ASSERT_EQ(locked.n, seen.n);
    STM_ASSERT_EQ(renewed.n, seen.n);
    STM_ASSERT_EQ(n[0], 0);
    STM_ASSERT_EQ(n[1], 1);
    STM_ASSERT(strstr(b.what[0], "later pin") != NULL);
    STM_ASSERT_EQ(n[2], 2);
    STM_ASSERT(strstr(b.what[1], "no EBR pin") != NULL);
    STM_ASSERT_EQ(n[3], 2);
    STM_ASSERT_EQ(n[4], 3);
    STM_ASSERT(strstr(b.what[2], "later pin") != NULL);
    STM_ASSERT(n[5] >= 4);
    STM_ASSERT(strstr(b.what[3], "callback") != NULL);
    STM_ASSERT(!freed_before_read);
    STM_ASSERT(h2_epoch > retired_at);
    STM_ASSERT_EQ(after_retire, before_retire + 1);
    STM_ASSERT(strstr(b.last, "began after its retire") != NULL);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

/* The backstop's quiet side: an engine resolved under pin P and retired
 * while P stands is still held by P, so reads under P are not reported --
 * in the retire's own epoch, and after the epoch moves past it. */
STM_TEST(engine_read_under_its_resolving_pin_after_its_retire_is_not_reported)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_pin_quiet", 0, &p);
    if (!fs) return;
    static ds_pin_breaches b;
    memset(&b, 0, sizeof b);
    stm_dataset_index *di = stm_sync_dataset_index(stm_fs_sync_for_test(fs));
    stm_ebr_thread *t = stm_ebr_thread_current();
    stm_btree_engine *eng = NULL;
    uint8_t key[32];
    size_t klen = ds_extent_key(p.f1, 0, key);
    stm_status st[4];
    int n[3];
    stm_btree_engine_set_pin_breach_hook_for_test(ds_pin_breach, &b);
    stm_ebr_enter(t);
    uint64_t pin_e = stm_ebr_pin_epoch(t);
    st[0] = stm_dataset_index_get_engine_pinned(di, t, p.b, &eng);
    st[1] = st[0] == STM_OK ? ds_pin_lookup(eng, t, key, klen) : st[0];
    n[0] = b.n;
    st[2] = st[0] == STM_OK ? stm_dataset_index_close_engine(di, p.b) : st[0];
    uint64_t ret_e = st[2] == STM_OK ? eng->retire_epoch : 0;
    if (st[2] == STM_OK) st[2] = ds_pin_lookup(eng, t, key, klen);
    n[1] = b.n;                     /* in the retire's epoch */
    for (int i = 0; i < 2 && stm_ebr_current_epoch() <= ret_e; i++)
        (void)stm_ebr_try_advance();
    uint64_t cur = stm_ebr_current_epoch();
    st[3] = st[0] == STM_OK ? ds_pin_lookup(eng, t, key, klen) : st[0];
    n[2] = b.n;                     /* the epoch past the retire */
    stm_ebr_exit(t);
    stm_btree_engine_set_pin_breach_hook_for_test(NULL, NULL);
    stm_test_info("pin epoch %llu, retire epoch %llu, then %llu; breaches %d %d %d",
                  (unsigned long long)pin_e, (unsigned long long)ret_e,
                  (unsigned long long)cur, n[0], n[1], n[2]);
    for (int i = 0; i < b.n && i < 8; i++) stm_test_info("breach %d: %s", i, b.what[i]);
    for (int i = 0; i < 4; i++) STM_ASSERT_OK(st[i]);
    /* The premises that make the two legs discriminate: a retire in the
     * resolving pin's own epoch, then a current epoch past it. */
    STM_ASSERT_EQ(pin_e, ret_e);
    STM_ASSERT(cur > ret_e);
    STM_ASSERT_EQ(n[0], 0);
    STM_ASSERT_EQ(n[1], 0);
    STM_ASSERT_EQ(n[2], 0);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    ds_done();
}

STM_TEST_MAIN("fs_destroy")
