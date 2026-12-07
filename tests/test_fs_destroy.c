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
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/snapshot.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/types.h>

#include <fcntl.h>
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

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT_EQ(rep.nodes_freed, (uint64_t)nodes.n);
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
 * its snapshot deletes, then it destroys (vote 178). Nothing under the
 * root reads, so only the root's own block is freed; the dataset is gone,
 * not damaged; the next mount's reconcile walks every tree left whole and
 * sweeps the nodes the destroy could not reach (vote 180). The twin keeps
 * the dataset: the reconcile still cannot finish. */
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
        STM_ASSERT_EQ(rep.nodes_freed, 1u);
        STM_ASSERT_EQ(rep.blocks_dropped, 0u);
        STM_ASSERT(!stm_fs_dataset_damaged(fs, p.b));
        STM_ASSERT_EQ(stm_fs_damaged_count(fs), 0u);
        STM_ASSERT_EQ(stm_fs_dataset_damaged_why(fs, p.b), STM_OK);
        ds_expect_gone(fs, &p);
    }
    STM_ASSERT_OK(stm_fs_write(fs, 1, p.fa, 64, k_a, sizeof k_a));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        if (destroy) {
            ds_expect_gone(fs, &p);
            STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
            STM_ASSERT(stm_sync_reconcile_freed_nodes(stm_fs_sync_for_test(fs)) >=
                       (uint64_t)nodes.n - 1u);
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

/* A tree one node of which, not its root, does not read, the fault armed
 * after the mount found the tree whole: a rollback to a fresh snapshot
 * retires the engine, so the walks go to the device. The node is the
 * walk's second, the leftmost leaf under a root of leaves: it holds the
 * lowest keys, inodes, and no extent record. The destroy passes over it,
 * frees its block too (its parent named it) and every other node, and
 * lets go of every record. */
STM_TEST(fs_destroy_frees_what_reads_of_a_tree_with_an_unreadable_node)
{
    ds_pool p;
    stm_fs *fs = ds_build("dst_part", 400, &p);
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
    const uint64_t victim = walk.n >= 2u ? walk.p[1] : 0u;
    ds_set nodes = {0};
    for (size_t i = 0; i < walk.n; i++) ds_collect(walk.p[i], &nodes);
    ds_unique(&nodes);
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    uint64_t off = stm_paddr_offset(victim) * 4096u;
    stm_bdev_inject_read_range(d, off, off + 4096u, -1, STM_EIO);

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT(stm_bdev_inject_read_range_fired(d) > 0u);
    STM_ASSERT_EQ(rep.unreadable_nodes, 1u);
    STM_ASSERT_EQ(rep.unreadable_record_nodes, 0u);
    STM_ASSERT_EQ(rep.nodes_freed, (uint64_t)nodes.n);
    STM_ASSERT_EQ(rep.blocks_dropped, (uint64_t)recs.hot.n);
    STM_ASSERT_EQ(rep.drops_failed, 0u);
    stm_bdev_inject_read_range_clear(d);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    stm_status ms = STM_OK;
    fs = ds_mount(false, &ms);
    STM_ASSERT_OK(ms);
    if (fs) {
        STM_ASSERT_EQ(stm_fs_reconcile_status(fs), STM_OK);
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
 * on what the root holds for a child it cannot read). The commit leaves
 * the message at rest, as an older pool's tree holds one; every node
 * under the root is armed to fail, after a rollback retired the engine. */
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
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT_OK(cs);
    ds_tree(fs, p.b, NULL, &after);
    ds_set fresh = {0};
    for (size_t i = 0; i < after.hot.n; i++)
        if (!ds_has(&before.hot, after.hot.p[i])) ds_collect(after.hot.p[i], &fresh);
    STM_ASSERT_EQ(fresh.n, 1u);
    uint64_t late = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, p.b, "late", 1, &late));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, p.b, late, false));
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(fs, late, &freed));
    ds_set walk = {0};
    ds_tree(fs, p.b, &walk, NULL);
    STM_ASSERT(walk.n >= 3u && walk.n <= STM_BDEV_INJECT_READ_RANGES + 1u);
    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    for (size_t i = 1; i < walk.n && i <= STM_BDEV_INJECT_READ_RANGES; i++) {
        uint64_t off = stm_paddr_offset(walk.p[i]) * 4096u;
        stm_bdev_inject_read_range(d, off, off + 4096u, -1, STM_EIO);
    }
    STM_ASSERT(fresh.n == 0u || ds_refcount(fs, fresh.p[0]) >= 1u);

    stm_fs_destroy_report rep;
    STM_ASSERT_OK(stm_fs_destroy_dataset(fs, p.b, &rep));
    STM_ASSERT(rep.unreadable_nodes >= 1u);
    STM_ASSERT(rep.unreadable_record_nodes >= 1u);
    STM_ASSERT(rep.blocks_dropped >= 1u);
    STM_ASSERT(fresh.n == 0u || ds_refcount(fs, fresh.p[0]) == 0u);
    stm_bdev_inject_read_range_clear(d);
    ds_expect_gone(fs, &p);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    free(walk.p);
    free(fresh.p);
    ds_recs_free(&before);
    ds_recs_free(&after);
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

STM_TEST_MAIN("fs_destroy")
