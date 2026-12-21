/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The indexes that keep their content in RAM and write it as one tree
 * (tree_home.h), each through the same cases: a commit over a tree that no
 * longer reads, a commit that fails at each write in turn, one whose free of
 * the old tree is refused, and a load after a load that failed. After every
 * commit the bootstrap pool holds the nodes the index names as its tree's,
 * and no other. An allocator's commit can be undone as well. The key schema,
 * the sixth of them, has its own such cases in test_keyschema_tree.c.
 */
#include "tharness.h"

#include <stratum/alloc.h>
#include <stratum/alloc_roots.h>
#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/cas.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/snapshot.h>
#include <stratum/super.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define TH_DEVICE_BYTES     (UINT64_C(96) * 1024u * 1024u)
#define TH_BOOTSTRAP_BYTES  (UINT64_C(8)  * 1024u * 1024u)

static const uint64_t TH_POOL[2] = { 0x7413001122334455ULL, 0x8899aabbccddeeffULL };
static const uint64_t TH_DEV[2]  = { 0x7413ffeeddccbbaaULL, 0x0011223344556677ULL };
static const uint8_t  TH_KEY[32] = { 0x74, 0x13, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };

static char th_path[256];

/* One index and what it is on. */
typedef struct {
    stm_bdev      *d;
    stm_bootstrap *b;
    void          *x;
} th_env;

typedef struct {
    const char *name;
    uint32_t    n;            /* entries before the first commit */
    uint64_t    nodes;        /* at least so many nodes hold them */
    uint16_t    device;       /* in its paddrs */
    void       (*make)(th_env *e, bool fresh);
    stm_status (*add)(void *x, uint32_t i);
    stm_status (*commit)(void *x, uint64_t gen, uint64_t *paddr, uint8_t csum[32]);
    stm_status (*verify)(const void *x);
    stm_status (*load)(void *x, uint64_t paddr, uint64_t gen, const uint8_t csum[32]);
    stm_status (*mark)(th_env *e, stm_reconcile_mark_fn fn, void *ctx);
    uint64_t   (*count)(const void *x);
    void       (*close)(th_env *e);
} th_kind;

static void th_boot(th_env *e, bool fresh)
{
    if (fresh)
        STM_ASSERT_OK(stm_bootstrap_create(e->d, TH_POOL, TH_DEV,
                                           TH_BOOTSTRAP_BYTES, &e->b));
    else
        STM_ASSERT_OK(stm_bootstrap_open(e->d, &e->b));
}

/* ---- the dataset index ---- */

static void ds_make(th_env *e, bool fresh)
{
    th_boot(e, fresh);
    stm_dataset_index *x = NULL;
    STM_ASSERT_OK(stm_dataset_index_create(10, &x));
    STM_ASSERT_OK(stm_dataset_index_set_storage(x, e->d, e->b));
    STM_ASSERT_OK(stm_dataset_index_set_crypt_ctx(x, TH_KEY, TH_POOL, TH_DEV));
    e->x = x;
}
static stm_status ds_add(void *x, uint32_t i)
{
    char name[24];
    uint64_t id = 0;
    snprintf(name, sizeof name, "ds%06u", i);
    return stm_dataset_create_child(x, STM_DATASET_ROOT_ID, name, &id);
}
static stm_status ds_commit(void *x, uint64_t gen, uint64_t *paddr, uint8_t csum[32])
{
    return stm_dataset_index_commit(x, gen, paddr, csum);
}
static stm_status ds_verify(const void *x) { return stm_dataset_index_verify(x); }
static stm_status ds_load(void *x, uint64_t paddr, uint64_t gen, const uint8_t csum[32])
{
    return stm_dataset_index_load_at(x, paddr, gen, csum);
}
static stm_status ds_mark(th_env *e, stm_reconcile_mark_fn fn, void *ctx)
{
    return stm_dataset_index_reconcile_mark(e->x, fn, ctx);
}
static uint64_t ds_count(const void *x)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_dataset_count(x, &n));
    return n - 1u;    /* the root */
}
static void ds_close(th_env *e)
{
    stm_dataset_index_close(e->x);
    stm_bootstrap_close(e->b);
}

/* ---- the snapshot index ---- */

static void sp_make(th_env *e, bool fresh)
{
    th_boot(e, fresh);
    stm_snapshot_index *x = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(10, &x));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(x, e->d, e->b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(x, TH_KEY, TH_POOL, TH_DEV));
    e->x = x;
}
static stm_status sp_add(void *x, uint32_t i)
{
    char name[24];
    uint64_t id = 0;
    snprintf(name, sizeof name, "snap%06u", i);
    return stm_snapshot_create(x, 42u, name, 0, 0, NULL, 0, &id);
}
static stm_status sp_commit(void *x, uint64_t gen, uint64_t *paddr, uint8_t csum[32])
{
    return stm_snapshot_index_commit(x, gen, paddr, csum);
}
static stm_status sp_verify(const void *x) { return stm_snapshot_index_verify(x); }
static stm_status sp_load(void *x, uint64_t paddr, uint64_t gen, const uint8_t csum[32])
{
    return stm_snapshot_index_load_at(x, paddr, gen, csum);
}
static stm_status sp_mark(th_env *e, stm_reconcile_mark_fn fn, void *ctx)
{
    return stm_snapshot_index_reconcile_mark(e->x, e->b, fn, ctx);
}
static uint64_t sp_count(const void *x)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_snapshot_count(x, &n));
    return n;
}
static void sp_close(th_env *e)
{
    stm_snapshot_index_close(e->x);
    stm_bootstrap_close(e->b);
}

/* ---- the CAS index ---- */

static void cas_make(th_env *e, bool fresh)
{
    th_boot(e, fresh);
    stm_cas_index *x = NULL;
    STM_ASSERT_OK(stm_cas_index_create(10, &x));
    STM_ASSERT_OK(stm_cas_index_set_storage(x, e->d, e->b));
    STM_ASSERT_OK(stm_cas_index_set_crypt_ctx(x, TH_KEY, TH_POOL, TH_DEV));
    e->x = x;
}
static stm_status cas_add(void *x, uint32_t i)
{
    uint8_t h[STM_CAS_HASH_LEN] = { 0x51 };
    memcpy(h + 4, &i, sizeof i);
    const uint64_t paddr = stm_paddr_make(0, 4096u + i);
    return stm_cas_insert(x, h, &paddr, 1, 4096, 0);
}
static stm_status cas_commit(void *x, uint64_t gen, uint64_t *paddr, uint8_t csum[32])
{
    return stm_cas_index_commit(x, gen, paddr, csum);
}
static stm_status cas_verify(const void *x) { return stm_cas_index_verify(x); }
static stm_status cas_load(void *x, uint64_t paddr, uint64_t gen, const uint8_t csum[32])
{
    return stm_cas_index_load_at(x, paddr, gen, csum);
}
static stm_status cas_mark(th_env *e, stm_reconcile_mark_fn fn, void *ctx)
{
    return stm_cas_index_reconcile_mark(e->x, fn, ctx);
}
static uint64_t cas_count(const void *x)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_cas_count(x, &n));
    return n;
}
static void cas_close(th_env *e)
{
    stm_cas_index_close(e->x);
    stm_bootstrap_close(e->b);
}

/* ---- the allocator roots ---- */

static void ar_make(th_env *e, bool fresh)
{
    th_boot(e, fresh);
    stm_alloc_roots *x = NULL;
    STM_ASSERT_OK(fresh ? stm_alloc_roots_create(e->d, e->b, &x)
                        : stm_alloc_roots_open(e->d, e->b, &x));
    STM_ASSERT_OK(stm_alloc_roots_set_crypt_ctx(x, TH_KEY, TH_POOL, TH_DEV));
    e->x = x;
}
static stm_status ar_add(void *x, uint32_t i)
{
    uint8_t cs[32] = { 0xa1, (uint8_t)(i & 0xffu) };
    return stm_alloc_roots_set(x, (uint16_t)i, 0xf000u + i, cs, 1u);
}
static stm_status ar_commit(void *x, uint64_t gen, uint64_t *paddr, uint8_t csum[32])
{
    return stm_alloc_roots_commit(x, gen, paddr, csum);
}
static stm_status ar_verify(const void *x) { return stm_alloc_roots_verify(x); }
static stm_status ar_load(void *x, uint64_t paddr, uint64_t gen, const uint8_t csum[32])
{
    return stm_alloc_roots_load_at(x, paddr, gen, csum);
}
static stm_status ar_mark(th_env *e, stm_reconcile_mark_fn fn, void *ctx)
{
    return stm_alloc_roots_reconcile_mark(e->x, fn, ctx);
}
static uint64_t ar_count(const void *x) { return stm_alloc_roots_count(x); }
static void ar_close(th_env *e)
{
    stm_alloc_roots_close(e->x);
    stm_bootstrap_close(e->b);
}

/* ---- one device's allocator, which holds the bootstrap itself ---- */

static void al_make(th_env *e, bool fresh)
{
    stm_alloc *x = NULL;
    if (fresh)
        STM_ASSERT_OK(stm_alloc_create(e->d, TH_POOL, TH_DEV,
                                       TH_BOOTSTRAP_BYTES, &x));
    else
        STM_ASSERT_OK(stm_alloc_open_blank(e->d, &x));
    STM_ASSERT_OK(stm_alloc_set_crypt_ctx(x, TH_KEY, TH_POOL, TH_DEV));
    e->x = x;
    e->b = stm_alloc_bootstrap(x);
}
static stm_status al_add(void *x, uint32_t i)
{
    (void)i;
    uint64_t paddr = 0;
    return stm_alloc_reserve(x, 2, 0, &paddr);    /* the least it takes */
}
static stm_status al_commit(void *x, uint64_t gen, uint64_t *paddr, uint8_t csum[32])
{
    stm_status s = stm_alloc_commit(x, gen);
    return s != STM_OK ? s : stm_alloc_get_tree_root(x, paddr, csum);
}
static stm_status al_verify(const void *x) { return stm_alloc_verify(x); }
static stm_status al_load(void *x, uint64_t paddr, uint64_t gen, const uint8_t csum[32])
{
    return stm_alloc_load_tree_at(x, paddr, gen, csum);
}
static stm_status al_mark(th_env *e, stm_reconcile_mark_fn fn, void *ctx)
{
    return stm_alloc_reconcile_mark(e->x, fn, ctx);
}
static uint64_t al_count(const void *x)
{
    stm_alloc_stats st;
    memset(&st, 0, sizeof st);
    STM_ASSERT_OK(stm_alloc_stats_get(x, &st));
    return st.data_allocated_blocks / 2u;
}
static void al_close(th_env *e) { stm_alloc_close(e->x); }

/* ---- and one on a pool's second device ---- */

static void al1_make(th_env *e, bool fresh)
{
    al_make(e, fresh);
    STM_ASSERT_OK(stm_alloc_set_device_id(e->x, 1));
}

static const th_kind DATASETS  = { "dataset",  1500u, 3u, 0, ds_make, ds_add, ds_commit,
    ds_verify, ds_load, ds_mark, ds_count, ds_close };
static const th_kind SNAPSHOTS = { "snapshot", 2500u, 3u, 0, sp_make, sp_add, sp_commit,
    sp_verify, sp_load, sp_mark, sp_count, sp_close };
static const th_kind CAS       = { "cas",      3000u, 3u, 0, cas_make, cas_add, cas_commit,
    cas_verify, cas_load, cas_mark, cas_count, cas_close };
static const th_kind ROOTS     = { "roots",      40u, 1u, 0, ar_make, ar_add, ar_commit,
    ar_verify, ar_load, ar_mark, ar_count, ar_close };
static const th_kind ALLOC     = { "alloc",    6000u, 3u, 0, al_make, al_add, al_commit,
    al_verify, al_load, al_mark, al_count, al_close };
static const th_kind ALLOC1    = { "alloc1",   6000u, 3u, 1, al1_make, al_add, al_commit,
    al_verify, al_load, al_mark, al_count, al_close };

/* ------------------------------------------------------------------ */

static void th_open(const th_kind *k, th_env *e, bool fresh, const char *tag)
{
    memset(e, 0, sizeof *e);
    if (fresh) {
        snprintf(th_path, sizeof th_path, "%s/stm_v2_tree_home_%s_%s_%d.bin",
                 stm_test_dir(), k->name, tag, (int)getpid());
        unlink(th_path);
    }
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(th_path, &bo, &e->d));
    if (fresh) STM_ASSERT_OK(stm_bdev_resize(e->d, TH_DEVICE_BYTES));
    STM_ASSERT_OK(stm_crypto_init());
    k->make(e, fresh);
}

static void th_shut(const th_kind *k, th_env *e)
{
    k->close(e);
    stm_bdev_close(e->d);
}

/* The nodes of the pool that no free is waiting for. */
static uint64_t th_held(const th_env *e)
{
    stm_bootstrap_stats st;
    memset(&st, 0, sizeof st);
    STM_ASSERT_OK(stm_bootstrap_stats_get(e->b, &st));
    return st.allocated_nodes - st.pending_nodes;
}

/* Put junk over a node, what was there in `was` if not NULL. */
static void th_wreck(th_env *e, uint64_t paddr, uint8_t *was)
{
    static uint8_t junk[STM_BTNODE_SIZE];
    const uint64_t off = stm_paddr_offset(paddr) * STM_UB_SIZE;
    memset(junk, 0x5a, sizeof junk);
    if (was) STM_ASSERT_OK(stm_bdev_read(e->d, off, was, STM_BTNODE_SIZE));
    STM_ASSERT_OK(stm_bdev_write(e->d, off, junk, sizeof junk));
}

/* The pool knows its nodes as device 0's. */
static void th_mark(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(
        ctx, stm_paddr_make(0, stm_paddr_offset(paddr)), nblocks));
}

/* The nodes an index names as its tree's. */
enum { TH_NODES_MAX = 32 };
typedef struct {
    uint16_t device;
    size_t   n;
    uint64_t p[TH_NODES_MAX];
} th_nodes;

static void th_tally(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    th_nodes *v = ctx;
    STM_ASSERT_EQ(nblocks, STM_BOOTSTRAP_UNIT_BLOCKS);
    STM_ASSERT_EQ(stm_paddr_device(paddr), v->device);
    STM_ASSERT(v->n < TH_NODES_MAX);
    v->p[v->n++] = paddr;
}

static void th_named(const th_kind *k, th_env *e, th_nodes *v)
{
    memset(v, 0, sizeof *v);
    v->device = k->device;
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(e->b));
    STM_ASSERT_OK(k->mark(e, th_tally, v));
    stm_bootstrap_reconcile_abort(e->b);
}

#define TH_UNIT (STM_BOOTSTRAP_UNIT_BLOCKS / STM_BOOTSTRAP_NODE_BLOCKS)

static uint64_t th_restored(const th_env *e)
{
    stm_bootstrap_stats st;
    memset(&st, 0, sizeof st);
    STM_ASSERT_OK(stm_bootstrap_stats_get(e->b, &st));
    return st.restored_nodes;
}

/* The pool holds the nodes the index names, and no other: as many, and the
 * mount's reconcile, which keeps a node a free is waiting for, finds none held
 * that the index does not name and none named that is free. */
static void th_one_tree(const th_kind *k, th_env *e)
{
    th_nodes v;
    th_named(k, e, &v);
    STM_ASSERT(v.n >= 1u);
    STM_ASSERT_EQ(th_held(e), v.n * TH_UNIT);
    const uint64_t restored = th_restored(e);
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(e->b));
    STM_ASSERT_OK(k->mark(e, th_mark, e->b));
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(e->b, &freed));
    STM_ASSERT_EQ(freed, 0u);
    STM_ASSERT_EQ(th_restored(e), restored);
}

/* A commit reads nothing of the tree it replaces: with that tree's root
 * gone on the device it goes through, and gives back every node of it. So
 * after a load, whose list of nodes the mount's reconcile marks by. */
static void th_commit_over_damage(const th_kind *k)
{
    th_env e;
    th_open(k, &e, true, "damage");
    STM_ASSERT_EQ(th_held(&e), 0u);
    uint64_t root = 0;
    uint8_t  cs[32] = { 0 };
    for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    STM_ASSERT_OK(k->verify(e.x));
    const uint64_t one = th_held(&e);
    STM_ASSERT(one >= k->nodes * TH_UNIT);
    th_one_tree(k, &e);

    uint32_t n = k->n;
    for (uint64_t gen = 2; gen < 4; gen++) {
        const uint64_t was = root;
        th_wreck(&e, was, NULL);
        STM_ASSERT(k->verify(e.x) != STM_OK);
        STM_ASSERT_OK(k->add(e.x, n++));
        STM_ASSERT_OK(k->commit(e.x, gen, &root, cs));
        STM_ASSERT_NE(root, was);
        STM_ASSERT_OK(k->verify(e.x));
        STM_ASSERT_EQ(th_held(&e), one);
        th_one_tree(k, &e);
    }
    th_shut(k, &e);

    /* The pool's bitmap still holds the tree the last commit replaced. */
    th_open(k, &e, false, "damage");
    STM_ASSERT_OK(k->load(e.x, root, 3u, cs));
    STM_ASSERT_EQ(k->count(e.x), n);
    STM_ASSERT(th_held(&e) > one);
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(e.b));
    STM_ASSERT_OK(k->mark(&e, th_mark, e.b));
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(e.b, &freed));
    STM_ASSERT_EQ(th_held(&e), one);
    th_one_tree(k, &e);
    STM_ASSERT_OK(k->verify(e.x));

    th_wreck(&e, root, NULL);
    STM_ASSERT_OK(k->add(e.x, n++));
    STM_ASSERT_OK(k->commit(e.x, 4u, &root, cs));
    STM_ASSERT_EQ(th_held(&e), one);
    th_one_tree(k, &e);
    STM_ASSERT_OK(k->verify(e.x));
    th_shut(k, &e);
    unlink(th_path);
}

/* A commit that fails at any one of its writes keeps the tree it had, and
 * its retry leaves one tree: neither attempt's nodes stay claimed. From
 * `first` entries on. */
static void th_failing_from(const th_kind *k, uint32_t first, uint64_t nodes)
{
    th_env e;
    th_open(k, &e, true, "retry");
    STM_ASSERT_EQ(th_held(&e), 0u);
    uint64_t root = 0;
    uint8_t  cs[32] = { 0 };
    uint32_t n = 0, retries = 0;
    while (n < first) STM_ASSERT_OK(k->add(e.x, n++));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    STM_ASSERT(th_held(&e) >= nodes * TH_UNIT);

    bool fired = true;
    for (uint32_t at = 1; fired && at < 64u; at++) {
        th_nodes had, has;
        th_named(k, &e, &had);
        STM_ASSERT_OK(k->add(e.x, n++));
        const uint32_t before = stm_bdev_inject_fired_count(e.d);
        stm_bdev_inject_fail_after(e.d, at);
        stm_status s = k->commit(e.x, 1u + at, &root, cs);
        fired = stm_bdev_inject_fired_count(e.d) != before;
        stm_bdev_inject_fail_after(e.d, 0);
        STM_ASSERT_EQ(s != STM_OK, fired);
        if (s != STM_OK) {
            retries++;
            STM_ASSERT_OK(k->verify(e.x));
            th_named(k, &e, &has);
            STM_ASSERT(has.n == had.n &&
                       memcmp(has.p, had.p, had.n * sizeof had.p[0]) == 0);
            STM_ASSERT_OK(k->commit(e.x, 1u + at, &root, cs));
        }
        th_one_tree(k, &e);
        STM_ASSERT_OK(k->verify(e.x));
    }
    STM_ASSERT(!fired);
    STM_ASSERT(retries > nodes);      /* each node's write, and the pool's */
    stm_test_info("%s, %u entries: %u retries", k->name, first, retries);
    th_shut(k, &e);
    unlink(th_path);
}

static void th_commit_failing_at_each_write(const th_kind *k)
{
    th_failing_from(k, 4u, 1u);
    th_failing_from(k, k->n, k->nodes);
}

/* A commit whose free of a node of the old tree is refused (half of it is
 * pending already) fails, frees the others and gives back the new tree. */
static void th_commit_that_cannot_free(const th_kind *k)
{
    th_env e;
    th_open(k, &e, true, "nofree");
    uint64_t root = 0;
    uint8_t  cs[32] = { 0 };
    for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    th_nodes had, has;
    th_named(k, &e, &had);
    STM_ASSERT(had.n >= k->nodes);
    STM_ASSERT_OK(stm_bootstrap_free(
        e.b, stm_paddr_make(0, stm_paddr_offset(had.p[had.n / 2u])),
        STM_BOOTSTRAP_NODE_BLOCKS, 1u));
    const uint64_t held = th_held(&e);

    STM_ASSERT_OK(k->add(e.x, k->n));
    STM_ASSERT_ERR(k->commit(e.x, 2u, &root, cs), STM_EINVAL);
    STM_ASSERT_EQ(th_held(&e), held - (had.n - 1u) * TH_UNIT);
    th_named(k, &e, &has);
    STM_ASSERT_EQ(has.n, had.n);
    STM_ASSERT_OK(k->verify(e.x));
    th_shut(k, &e);
    unlink(th_path);
}

/* A load that fails part way leaves nothing of what it read: a load after it
 * on the same handle names the tree's nodes once. */
static void th_load_after_a_failed_load(const th_kind *k)
{
    static uint8_t was[STM_BTNODE_SIZE];
    th_env e;
    th_open(k, &e, true, "reload");
    STM_ASSERT_EQ(th_held(&e), 0u);
    uint64_t root = 0;
    uint8_t  cs[32] = { 0 };
    for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    th_nodes had;
    th_named(k, &e, &had);
    uint64_t bad = root;    /* a leaf, if the tree has one below its root */
    for (size_t i = 0; i < had.n && bad == root; i++) bad = had.p[i];
    STM_ASSERT(bad != root || had.n == 1u);
    th_shut(k, &e);

    th_open(k, &e, false, "reload");
    th_wreck(&e, bad, was);
    STM_ASSERT(k->load(e.x, root, 1u, cs) != STM_OK);
    STM_ASSERT_OK(stm_bdev_write(e.d, stm_paddr_offset(bad) * STM_UB_SIZE, was,
                                 sizeof was));
    STM_ASSERT_OK(k->load(e.x, root, 1u, cs));
    STM_ASSERT_EQ(k->count(e.x), k->n);
    th_one_tree(k, &e);
    STM_ASSERT_OK(k->add(e.x, k->n));
    STM_ASSERT_OK(k->commit(e.x, 2u, &root, cs));
    th_one_tree(k, &e);
    STM_ASSERT_OK(k->verify(e.x));
    th_shut(k, &e);
    unlink(th_path);
}

/* The handle outlives a commit that failed after the index's own: it has the
 * new tree, and the pool still names the old one, whose nodes wait to be freed.
 * Loaded again, that tree is in use, and later commits of the bootstrap, with
 * the index unchanged and then changed, leave it so. */
static void th_load_over_a_commit_that_failed(const th_kind *k)
{
    th_env e;
    th_open(k, &e, true, "kept");
    uint64_t root = 0, lost = 0;
    uint8_t  cs[32] = { 0 }, lost_cs[32] = { 0 };
    for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    th_nodes had, has;
    th_named(k, &e, &had);
    STM_ASSERT(had.n >= k->nodes);
    STM_ASSERT_OK(k->add(e.x, k->n));
    STM_ASSERT_OK(k->commit(e.x, 2u, &lost, lost_cs));

    STM_ASSERT_OK(k->load(e.x, root, 1u, cs));
    STM_ASSERT_EQ(k->count(e.x), k->n);
    th_named(k, &e, &has);
    STM_ASSERT_EQ(has.n, had.n);
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(e.b));
    STM_ASSERT_OK(k->mark(&e, th_mark, e.b));
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(e.b, &freed));
    STM_ASSERT(freed >= k->nodes * TH_UNIT);       /* the lost tree's */
    STM_ASSERT_OK(stm_bootstrap_commit(e.b, 4u));
    th_one_tree(k, &e);
    STM_ASSERT_OK(k->verify(e.x));
    STM_ASSERT_OK(k->add(e.x, k->n));
    STM_ASSERT_OK(k->commit(e.x, 5u, &root, cs));
    STM_ASSERT_OK(stm_bootstrap_commit(e.b, 6u));
    th_one_tree(k, &e);
    STM_ASSERT_OK(k->verify(e.x));
    th_shut(k, &e);
    unlink(th_path);
}

/* The one retry at a later gen: a device's allocator, alone on its bootstrap,
 * after the pool committed without the device. With no unit free but those the
 * failed attempt gave back or freed, the retry takes from the attempt's, since
 * it frees the tree it has before it reserves. */
STM_TEST(tree_home_alloc1_retry_at_a_later_gen) {
    const th_kind *k = &ALLOC1;
    th_env e;
    th_open(k, &e, true, "later");
    uint64_t root = 0;
    uint8_t  cs[32] = { 0 };
    for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    th_nodes had;
    th_named(k, &e, &had);
    STM_ASSERT(had.n >= k->nodes);
    STM_ASSERT_OK(k->add(e.x, k->n));
    stm_bdev_inject_fail_after(e.d, (int64_t)had.n + 1);
    STM_ASSERT(k->commit(e.x, 2u, &root, cs) != STM_OK);
    stm_bdev_inject_fail_after(e.d, 0);

    static uint64_t fill[TH_BOOTSTRAP_BYTES / STM_BTNODE_SIZE];
    size_t n_fill = 0;
    while (n_fill < sizeof fill / sizeof fill[0] &&
           stm_bootstrap_reserve(e.b, STM_BOOTSTRAP_UNIT_BLOCKS, 0,
                                 &fill[n_fill]) == STM_OK)
        n_fill++;
    STM_ASSERT(n_fill > 0 && n_fill < sizeof fill / sizeof fill[0]);
    stm_bootstrap_commit_defer_begin(e.b, 4u);
    STM_ASSERT_OK(k->commit(e.x, 4u, &root, cs));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(e.b));
    stm_bootstrap_commit_defer_finalize(e.b);
    th_nodes has;
    th_named(k, &e, &has);
    STM_ASSERT_EQ(has.n, had.n);
    for (size_t i = 0; i < has.n; i++)
        for (size_t j = 0; j < had.n; j++) STM_ASSERT(has.p[i] != had.p[j]);
    for (size_t i = 0; i < n_fill; i++)
        STM_ASSERT_OK(stm_bootstrap_free(e.b, fill[i], STM_BOOTSTRAP_UNIT_BLOCKS, 4u));
    STM_ASSERT_OK(stm_bootstrap_commit(e.b, 5u));
    th_one_tree(k, &e);
    STM_ASSERT_OK(k->verify(e.x));
    th_shut(k, &e);
    unlink(th_path);
}

/* A commit undone (stm_alloc_tree_undo) names the tree confirmed before it, or
 * loaded, whose nodes are in use again: no commit of the bootstrap after gives
 * them to anyone, and the lost tree's nodes are given back. The content is not
 * undone, and the next commit writes it, though nothing changed since. */
STM_TEST(tree_home_alloc1_undone_commit) {
    const th_kind *k = &ALLOC1;
    for (int loaded = 0; loaded < 2; loaded++) {
        th_env e;
        th_open(k, &e, true, "undone");
        uint64_t root = 0, lost = 0, now = 0, gen = 0;
        uint8_t  cs[32] = { 0 }, lost_cs[32] = { 0 }, now_cs[32] = { 0 };
        for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
        STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
        if (loaded) {
            th_shut(k, &e);
            th_open(k, &e, false, "undone");
            STM_ASSERT_OK(k->load(e.x, root, 1u, cs));
        } else {
            stm_alloc_tree_confirmed(e.x);
        }
        th_nodes had, has;
        th_named(k, &e, &had);
        STM_ASSERT(had.n >= k->nodes);
        STM_ASSERT_OK(k->add(e.x, k->n));
        STM_ASSERT_OK(k->commit(e.x, 2u, &lost, lost_cs));
        STM_ASSERT(lost != root);
        for (int again = 0; again < 2; again++) {      /* the second finds nothing */
            STM_ASSERT_OK(stm_alloc_tree_undo(e.x, 2u, true));
            STM_ASSERT_OK(stm_alloc_get_tree_root(e.x, &now, now_cs));
            STM_ASSERT_OK(stm_alloc_get_tree_gen(e.x, &gen));
            STM_ASSERT_EQ(now, root);
            STM_ASSERT_EQ(gen, 1u);
            STM_ASSERT_MEM_EQ(now_cs, cs, sizeof cs);
            th_named(k, &e, &has);
            STM_ASSERT_EQ(has.n, had.n);
            for (size_t i = 0; i < had.n; i++) STM_ASSERT_EQ(has.p[i], had.p[i]);
        }
        STM_ASSERT_OK(stm_bootstrap_commit(e.b, 3u));
        STM_ASSERT_OK(stm_bootstrap_commit(e.b, 4u));
        th_one_tree(k, &e);

        STM_ASSERT_EQ(k->count(e.x), k->n + 1u);
        STM_ASSERT_OK(k->commit(e.x, 5u, &now, now_cs));
        STM_ASSERT(now != root);
        STM_ASSERT_OK(stm_bootstrap_commit(e.b, 6u));
        th_one_tree(k, &e);
        STM_ASSERT_OK(k->verify(e.x));
        STM_ASSERT_OK(k->load(e.x, now, 5u, now_cs));
        STM_ASSERT_EQ(k->count(e.x), k->n + 1u);
        th_shut(k, &e);
        unlink(th_path);
    }
}

/* An undo that fails part way: one free of the lost tree's is refused (half of
 * the node is pending already), the others are made. Tried again it is undone;
 * and if the caller has no cause to by then, the device back in with nothing lost
 * since, the next commit names another tree all the same, for the nodes freed go
 * to whoever asks. */
STM_TEST(tree_home_alloc1_undo_that_fails) {
    const th_kind *k = &ALLOC1;
    for (int again = 0; again < 2; again++) {
        th_env e;
        th_open(k, &e, true, "noundo");
        uint64_t root = 0, lost = 0, now = 0;
        uint8_t  cs[32] = { 0 };
        for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
        STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
        stm_alloc_tree_confirmed(e.x);
        STM_ASSERT_OK(k->add(e.x, k->n));
        STM_ASSERT_OK(k->commit(e.x, 2u, &lost, cs));
        th_nodes of;
        th_named(k, &e, &of);
        const uint64_t half = stm_paddr_make(0, stm_paddr_offset(of.p[of.n / 2u]));
        STM_ASSERT_OK(stm_bootstrap_free(e.b, half, STM_BOOTSTRAP_NODE_BLOCKS, 2u));
        STM_ASSERT_ERR(stm_alloc_tree_undo(e.x, 2u, true), STM_EINVAL);
        stm_bootstrap_unfree(e.b, half, STM_BOOTSTRAP_NODE_BLOCKS);
        STM_ASSERT_OK(stm_alloc_tree_undo(e.x, 2u, again != 0));
        STM_ASSERT_OK(k->commit(e.x, 2u, &now, cs));
        STM_ASSERT(now != lost && now != root);
        stm_alloc_tree_confirmed(e.x);
        STM_ASSERT_OK(stm_bootstrap_commit(e.b, 4u));
        th_one_tree(k, &e);
        STM_ASSERT_OK(k->add(e.x, k->n + 1u));
        STM_ASSERT_OK(k->commit(e.x, 5u, &now, cs));
        STM_ASSERT_OK(k->verify(e.x));
        STM_ASSERT_EQ(k->count(e.x), k->n + 2u);
        th_shut(k, &e);
        unlink(th_path);
    }
}

/* A flush that fails as the tree is being written, told of the nodes before it,
 * is one the tree may have lost them to. */
typedef struct { stm_bdev *d; unsigned writes; bool in; } mid_tree;
static void fail_a_flush_mid_tree(void *ctx, bool is_write, uint64_t off, size_t len)
{
    (void)off;
    (void)len;
    mid_tree *m = ctx;
    if (!is_write || m->in || m->writes++ != 1) return;
    m->in = true;
    stm_bdev_inject_fail_after(m->d, 1);
    STM_ASSERT_ERR(stm_bdev_fsync(m->d), STM_EIO);
    m->in = false;
}

STM_TEST(tree_home_alloc1_flush_lost_mid_tree) {
    const th_kind *k = &ALLOC1;
    for (int fails = 0; fails < 2; fails++) {
        th_env e;
        th_open(k, &e, true, "midtree");
        uint64_t root = 0, lost = 0, now = 0;
        uint8_t  cs[32] = { 0 };
        for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
        STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
        stm_alloc_tree_confirmed(e.x);
        STM_ASSERT_OK(stm_bdev_fsync(e.d));
        STM_ASSERT_OK(k->add(e.x, k->n));
        mid_tree m = { .d = e.d, .writes = fails ? 0 : 2 };
        stm_bdev_io_observer ob = { fail_a_flush_mid_tree, &m };
        stm_bdev_set_io_observer_for_test(e.d, &ob);
        STM_ASSERT_OK(k->commit(e.x, 2u, &lost, cs));
        stm_bdev_set_io_observer_for_test(e.d, NULL);
        STM_ASSERT(m.writes > 2u);
        STM_ASSERT_OK(stm_alloc_tree_undo(e.x, 2u, false));
        STM_ASSERT_OK(stm_alloc_get_tree_root(e.x, &now, cs));
        STM_ASSERT_EQ(now, fails ? root : lost);
        th_shut(k, &e);
        unlink(th_path);
    }
}

STM_TEST(tree_home_datasets_commit_over_damage)  { th_commit_over_damage(&DATASETS); }
STM_TEST(tree_home_snapshots_commit_over_damage) { th_commit_over_damage(&SNAPSHOTS); }
STM_TEST(tree_home_cas_commit_over_damage)       { th_commit_over_damage(&CAS); }
STM_TEST(tree_home_roots_commit_over_damage)     { th_commit_over_damage(&ROOTS); }
STM_TEST(tree_home_alloc_commit_over_damage)     { th_commit_over_damage(&ALLOC); }
STM_TEST(tree_home_alloc1_commit_over_damage)    { th_commit_over_damage(&ALLOC1); }

STM_TEST(tree_home_datasets_retry)  { th_commit_failing_at_each_write(&DATASETS); }
STM_TEST(tree_home_snapshots_retry) { th_commit_failing_at_each_write(&SNAPSHOTS); }
STM_TEST(tree_home_cas_retry)       { th_commit_failing_at_each_write(&CAS); }
STM_TEST(tree_home_roots_retry)     { th_commit_failing_at_each_write(&ROOTS); }
STM_TEST(tree_home_alloc_retry)     { th_commit_failing_at_each_write(&ALLOC); }
STM_TEST(tree_home_alloc1_retry)    { th_commit_failing_at_each_write(&ALLOC1); }

STM_TEST(tree_home_datasets_free_refused)  { th_commit_that_cannot_free(&DATASETS); }
STM_TEST(tree_home_snapshots_free_refused) { th_commit_that_cannot_free(&SNAPSHOTS); }
STM_TEST(tree_home_cas_free_refused)       { th_commit_that_cannot_free(&CAS); }
STM_TEST(tree_home_roots_free_refused)     { th_commit_that_cannot_free(&ROOTS); }
STM_TEST(tree_home_alloc_free_refused)     { th_commit_that_cannot_free(&ALLOC); }
STM_TEST(tree_home_alloc1_free_refused)    { th_commit_that_cannot_free(&ALLOC1); }

STM_TEST(tree_home_datasets_load_again)  { th_load_after_a_failed_load(&DATASETS); }
STM_TEST(tree_home_snapshots_load_again) { th_load_after_a_failed_load(&SNAPSHOTS); }
STM_TEST(tree_home_cas_load_again)       { th_load_after_a_failed_load(&CAS); }
STM_TEST(tree_home_roots_load_again)     { th_load_after_a_failed_load(&ROOTS); }
STM_TEST(tree_home_alloc_load_again)     { th_load_after_a_failed_load(&ALLOC); }
STM_TEST(tree_home_alloc1_load_again)    { th_load_after_a_failed_load(&ALLOC1); }

STM_TEST(tree_home_datasets_load_over_a_failure)  { th_load_over_a_commit_that_failed(&DATASETS); }
STM_TEST(tree_home_snapshots_load_over_a_failure) { th_load_over_a_commit_that_failed(&SNAPSHOTS); }
STM_TEST(tree_home_cas_load_over_a_failure)       { th_load_over_a_commit_that_failed(&CAS); }
STM_TEST(tree_home_roots_load_over_a_failure)     { th_load_over_a_commit_that_failed(&ROOTS); }
STM_TEST(tree_home_alloc_load_over_a_failure)     { th_load_over_a_commit_that_failed(&ALLOC); }
STM_TEST(tree_home_alloc1_load_over_a_failure)    { th_load_over_a_commit_that_failed(&ALLOC1); }

STM_TEST_MAIN("tree_home")
