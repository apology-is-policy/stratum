/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The indexes that keep their content in RAM and write it as one tree
 * (tree_home.h), each through the same two cases: a commit over a tree that
 * no longer reads, and a commit that fails at each write in turn. What the
 * bootstrap pool holds is counted after every commit: one tree, no more.
 * The key schema, the sixth of them, has these in test_keyschema_tree.c.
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

#define TH_DEVICE_BYTES     (UINT64_C(24) * 1024u * 1024u)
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

static const th_kind DATASETS  = { "dataset",  1500u, 3u, ds_make, ds_add, ds_commit,
    ds_verify, ds_load, ds_mark, ds_count, ds_close };
static const th_kind SNAPSHOTS = { "snapshot", 2500u, 3u, sp_make, sp_add, sp_commit,
    sp_verify, sp_load, sp_mark, sp_count, sp_close };
static const th_kind CAS       = { "cas",      3000u, 3u, cas_make, cas_add, cas_commit,
    cas_verify, cas_load, cas_mark, cas_count, cas_close };
static const th_kind ROOTS     = { "roots",      40u, 1u, ar_make, ar_add, ar_commit,
    ar_verify, ar_load, ar_mark, ar_count, ar_close };
static const th_kind ALLOC     = { "alloc",     200u, 1u, al_make, al_add, al_commit,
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

static void th_wreck(th_env *e, uint64_t paddr)
{
    static uint8_t junk[STM_BTNODE_SIZE];
    memset(junk, 0x5a, sizeof junk);
    STM_ASSERT_OK(stm_bdev_write(e->d, stm_paddr_offset(paddr) * STM_UB_SIZE,
                                 junk, sizeof junk));
}

static void th_mark(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(ctx, paddr, nblocks));
}

/* A commit reads nothing of the tree it replaces: with that tree's root
 * gone on the device it goes through, and gives back every node of it. So
 * after a load, whose list of nodes the mount's reconcile marks by. */
static void th_commit_over_damage(const th_kind *k)
{
    th_env e;
    th_open(k, &e, true, "damage");
    const uint64_t none = th_held(&e);
    uint64_t root = 0;
    uint8_t  cs[32] = { 0 };
    for (uint32_t i = 0; i < k->n; i++) STM_ASSERT_OK(k->add(e.x, i));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    STM_ASSERT_OK(k->verify(e.x));
    const uint64_t one = th_held(&e);
    const uint64_t unit = STM_BOOTSTRAP_UNIT_BLOCKS / STM_BOOTSTRAP_NODE_BLOCKS;
    STM_ASSERT(one >= none + k->nodes * unit);

    uint32_t n = k->n;
    for (uint64_t gen = 2; gen < 4; gen++) {
        const uint64_t was = root;
        th_wreck(&e, was);
        STM_ASSERT(k->verify(e.x) != STM_OK);
        STM_ASSERT_OK(k->add(e.x, n++));
        STM_ASSERT_OK(k->commit(e.x, gen, &root, cs));
        STM_ASSERT_NE(root, was);
        STM_ASSERT_OK(k->verify(e.x));
        STM_ASSERT_EQ(th_held(&e), one);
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
    STM_ASSERT_OK(k->verify(e.x));

    th_wreck(&e, root);
    STM_ASSERT_OK(k->add(e.x, n++));
    STM_ASSERT_OK(k->commit(e.x, 4u, &root, cs));
    STM_ASSERT_EQ(th_held(&e), one);
    STM_ASSERT_OK(k->verify(e.x));
    th_shut(k, &e);
    unlink(th_path);
}

/* A commit that fails at any one of its writes keeps the tree it had, and
 * its retry leaves one tree: neither attempt's nodes stay claimed. */
static void th_commit_failing_at_each_write(const th_kind *k)
{
    th_env e;
    th_open(k, &e, true, "retry");
    uint64_t root = 0;
    uint8_t  cs[32] = { 0 };
    uint32_t n = 0, retries = 0;
    while (n < 4u) STM_ASSERT_OK(k->add(e.x, n++));
    STM_ASSERT_OK(k->commit(e.x, 1u, &root, cs));
    const uint64_t one = th_held(&e);

    bool fired = true;
    for (uint32_t at = 1; fired && at < 64u; at++) {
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
            STM_ASSERT_OK(k->commit(e.x, 1u + at, &root, cs));
        }
        STM_ASSERT_EQ(th_held(&e), one);
        STM_ASSERT_OK(k->verify(e.x));
    }
    STM_ASSERT(!fired);
    STM_ASSERT(retries >= 2u);
    stm_test_info("%s: %u retries", k->name, retries);
    th_shut(k, &e);
    unlink(th_path);
}

STM_TEST(tree_home_datasets_commit_over_damage)  { th_commit_over_damage(&DATASETS); }
STM_TEST(tree_home_snapshots_commit_over_damage) { th_commit_over_damage(&SNAPSHOTS); }
STM_TEST(tree_home_cas_commit_over_damage)       { th_commit_over_damage(&CAS); }
STM_TEST(tree_home_roots_commit_over_damage)     { th_commit_over_damage(&ROOTS); }
STM_TEST(tree_home_alloc_commit_over_damage)     { th_commit_over_damage(&ALLOC); }

STM_TEST(tree_home_datasets_retry)  { th_commit_failing_at_each_write(&DATASETS); }
STM_TEST(tree_home_snapshots_retry) { th_commit_failing_at_each_write(&SNAPSHOTS); }
STM_TEST(tree_home_cas_retry)       { th_commit_failing_at_each_write(&CAS); }
STM_TEST(tree_home_roots_retry)     { th_commit_failing_at_each_write(&ROOTS); }
STM_TEST(tree_home_alloc_retry)     { th_commit_failing_at_each_write(&ALLOC); }

STM_TEST_MAIN("tree_home")
