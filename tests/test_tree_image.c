/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The image on the disk of an index that lives in memory (tree_image.h).
 *
 * The index here is an array of versions; a record's bytes follow from its id
 * and its version. After every commit that lands, the image is compared with
 * the index both ways, and the bootstrap pool holds the nodes the image names
 * and no other. After a power loss a mount finds what the index held when the
 * last commit that landed was flushed.
 */
#include "tharness.h"

#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/btree.h>
#include <stratum/crypto.h>
#include <stratum/super.h>
#include <stratum/tree_image.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TI_DEVICE_BYTES     (UINT64_C(96) * 1024u * 1024u)
#define TI_BOOTSTRAP_BYTES  (UINT64_C(64) * 1024u * 1024u)
#define TI_KEYS             6000u
#define TI_VAL_MAX          9000u
#define TI_DEVICE_ID        3u

static const uint64_t TI_POOL[2] = { 0x7469001122334455ULL, 0x8899aabbccddeeffULL };
static const uint64_t TI_DEV[2]  = { 0x7469ffeeddccbbaaULL, 0x0011223344556677ULL };
static const uint8_t  TI_KEY[32] = { 0x74, 0x69, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };

/* ---- The index. ---- */

typedef struct {
    uint32_t ver[TI_KEYS];      /* 0: no record */
    uint8_t  val[TI_VAL_MAX];
} ti_index;

static uint32_t ti_mix(uint32_t x)
{
    x ^= x >> 16; x *= 0x7feb352du;
    x ^= x >> 15; x *= 0x846ca68bu;
    return x ^ (x >> 16);
}

/* Mostly short, some empty, some long, a few out of line. */
static size_t ti_value(uint32_t id, uint32_t ver, uint8_t *out)
{
    uint32_t h = ti_mix(id * 31u + ver * 0x9e3779b1u);
    size_t len = h % 16u == 0 ? 0u : h % 16u < 12u ? 16u : h % 16u < 15u ? 300u
               : h % 256u == 15u ? TI_VAL_MAX : 40u;
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)(h >> (8u * (i % 4u))) ^ (uint8_t)i;
    return len;
}

static void ti_key(uint32_t id, uint8_t key[8])
{
    memset(key, 0, 8);
    for (unsigned i = 0; i < 4u; i++) key[4u + i] = (uint8_t)(id >> (24u - 8u * i));
}

static uint32_t ti_id(const uint8_t *key)
{
    uint32_t id = 0;
    for (unsigned i = 0; i < 8u; i++) id = (id << 8) | key[i];
    return id;
}

static stm_status ti_record(void *owner, const uint8_t *key, const void **out,
                            size_t *out_len)
{
    ti_index *x = owner;
    uint32_t id = ti_id(key);
    if (id >= TI_KEYS || x->ver[id] == 0) return STM_ENOENT;
    *out_len = ti_value(id, x->ver[id], x->val);
    *out     = x->val;
    return STM_OK;
}

static stm_status ti_each(void *owner,
                          stm_status (*put)(void *ctx, const uint8_t *key),
                          void *ctx)
{
    ti_index *x = owner;
    for (uint32_t id = 0; id < TI_KEYS; id++) {
        if (x->ver[id] == 0) continue;
        uint8_t key[8];
        ti_key(id, key);
        stm_status s = put(ctx, key);
        if (s != STM_OK) return s;
    }
    return STM_OK;
}

static uint64_t ti_count(void *owner)
{
    ti_index *x = owner;
    uint64_t n = 0;
    for (uint32_t id = 0; id < TI_KEYS; id++) n += x->ver[id] != 0;
    return n;
}

static const stm_tree_image_source TI_SRC = {
    .key_len = 8, .record = ti_record, .each = ti_each, .count = ti_count,
};

/* ---- A pool of one index. ---- */

typedef struct {
    stm_bdev           *d;
    stm_bootstrap      *b;
    stm_tree_image      im;
    ti_index           *x;
    uint32_t           *truth;      /* x->ver as the named root's flush saw it */
    uint32_t           *shot;       /* ... as the open flush saw it */
    stm_tree_image_root named;
    uint64_t            gen;
    uint32_t            rng;
    uint32_t            next_ver;
} ti_env;

static char ti_path[256];

static uint32_t ti_rand(ti_env *e, uint32_t below)
{
    e->rng = e->rng * 1664525u + 1013904223u;
    return ti_mix(e->rng) % below;
}

static void ti_place(ti_env *e)
{
    stm_btree_crypt_ctx cx = { .metadata_key = TI_KEY };
    memcpy(cx.pool_uuid, TI_POOL, sizeof TI_POOL);
    memcpy(cx.device_uuid, TI_DEV, sizeof TI_DEV);
    stm_tree_image_init(&e->im, &TI_SRC, e->x, 77u);
    stm_tree_image_place(&e->im, e->b, e->d, TI_DEVICE_ID, &cx);
}

static void ti_open(ti_env *e, const char *tag, uint32_t seed)
{
    *e = (ti_env){ .gen = 1, .rng = seed, .next_ver = 1 };
    snprintf(ti_path, sizeof ti_path, "%s/stm_v2_tree_image_%s_%d.bin",
             stm_test_dir(), tag, (int)getpid());
    unlink(ti_path);
    STM_ASSERT_OK(stm_crypto_init());
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(ti_path, &bo, &e->d));
    STM_ASSERT_OK(stm_bdev_resize(e->d, TI_DEVICE_BYTES));
    STM_ASSERT_OK(stm_bootstrap_create(e->d, TI_POOL, TI_DEV, TI_BOOTSTRAP_BYTES,
                                       &e->b));
    e->x     = calloc(1, sizeof *e->x);
    e->truth = calloc(TI_KEYS, sizeof *e->truth);
    e->shot  = calloc(TI_KEYS, sizeof *e->shot);
    STM_ASSERT(e->x && e->truth && e->shot);
    ti_place(e);
}

static void ti_close(ti_env *e)
{
    stm_tree_image_close(&e->im);
    stm_bootstrap_close(e->b);
    stm_bdev_close(e->d);
    free(e->x);
    free(e->truth);
    free(e->shot);
    unlink(ti_path);
}

static void ti_set(ti_env *e, uint32_t id, bool there)
{
    uint8_t key[8];
    ti_key(id, key);
    e->x->ver[id] = there ? e->next_ver++ : 0u;
    stm_tree_image_touch(&e->im, key);
}

static void ti_change(ti_env *e, uint32_t n)
{
    uint32_t lo = ti_rand(e, TI_KEYS), run = ti_rand(e, 3);
    for (uint32_t i = 0; i < n; i++)
        ti_set(e, run ? (lo + i) % TI_KEYS : ti_rand(e, TI_KEYS),
               ti_rand(e, 100) < 60u);
}

/* The pool holds what the image names, and nothing else. */
static void ti_no_leak(ti_env *e)
{
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(e->b, &st));
    STM_ASSERT_EQ(st.allocated_nodes - st.pending_nodes,
                  e->im.nodes.n + 8u * e->im.home.nodes.n);
    for (size_t i = 0; i < e->im.nodes.n; i++) {
        uint64_t p = e->im.nodes.v[i];
        bool is = false;
        STM_ASSERT_EQ(stm_paddr_device(p), TI_DEVICE_ID);
        STM_ASSERT_OK(stm_bootstrap_is_allocated(
            e->b, stm_paddr_make(0, stm_paddr_offset(p)), &is));
        STM_ASSERT_TRUE(is);
        STM_ASSERT_TRUE(i == 0 || e->im.nodes.v[i - 1u] < p);
    }
}

static stm_status ti_flush(ti_env *e, stm_tree_image_root *r)
{
    stm_status s = stm_tree_image_flush(&e->im, e->gen, r);
    if (s == STM_OK) memcpy(e->shot, e->x->ver, TI_KEYS * sizeof *e->shot);
    return s;
}

static bool ti_same_root(const stm_tree_image_root *a, const stm_tree_image_root *b)
{
    return a->paddr == b->paddr && a->gen == b->gen && a->old == b->old &&
           memcmp(a->csum, b->csum, sizeof a->csum) == 0;
}

/* The pool's bitmap, the uberblock with its quorum, and the finalize. */
static void ti_land(ti_env *e, const stm_tree_image_root *r)
{
    STM_ASSERT_OK(stm_bootstrap_commit(e->b, e->gen));
    e->named = *r;
    memcpy(e->truth, e->shot, TI_KEYS * sizeof *e->truth);
    STM_ASSERT_OK(stm_tree_image_finalize(&e->im));
    stm_tree_image_root now;
    stm_tree_image_root_get(&e->im, &now);
    STM_ASSERT_TRUE(ti_same_root(&now, r));
    e->gen++;
}

static void ti_commit(ti_env *e)
{
    stm_tree_image_root r;
    STM_ASSERT_OK(ti_flush(e, &r));
    ti_land(e, &r);
    STM_ASSERT_OK(stm_tree_image_check(&e->im));
    ti_no_leak(e);
}

static int ti_load_one(const void *key, size_t key_len, const void *value,
                       size_t value_len, void *ctx)
{
    ti_env *e = ctx;
    static uint8_t want[TI_VAL_MAX];
    uint32_t id = ti_id(key);
    if (key_len != 8u || id >= TI_KEYS || e->truth[id] == 0) return 1;
    size_t len = ti_value(id, e->truth[id], want);
    if (len != value_len || (len > 0 && memcmp(want, value, len) != 0)) return 1;
    e->x->ver[id] = e->truth[id];
    return 0;
}

static void ti_mark_one(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    ti_env *e = ctx;
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(
        e->b, stm_paddr_make(0, stm_paddr_offset(paddr)), nblocks));
}

/* Power is lost and the pool is mounted again. */
static void ti_crash(ti_env *e)
{
    /* The window's nodes stay allocated, as a lost process leaves them. */
    e->im.open = false;
    stm_tree_image_close(&e->im);
    stm_bootstrap_close(e->b);
    stm_bdev_close(e->d);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(ti_path, &bo, &e->d));
    STM_ASSERT_OK(stm_bootstrap_open(e->d, &e->b));
    memset(e->x, 0, sizeof *e->x);
    ti_place(e);
    if (e->named.paddr != 0) {
        STM_ASSERT_OK(stm_tree_image_load(&e->im, &e->named, ti_load_one, e));
        STM_ASSERT_EQ(stm_tree_image_due(&e->im), e->named.old);
        STM_ASSERT_OK(stm_tree_image_verify(&e->im));
    }
    STM_ASSERT_EQ(memcmp(e->x->ver, e->truth, TI_KEYS * sizeof *e->truth), 0);
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(e->b));
    stm_tree_image_mark(&e->im, ti_mark_one, e);
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(e->b, &freed));
    e->gen += 2u;
    ti_no_leak(e);
}

/* The index as a build before v38 writes it: one tree, whole, whose root then
 * lands. */
static void ti_old_pool(ti_env *e)
{
    stm_btree_opts opts = stm_btree_opts_default();
    stm_btree_mt *mt = NULL;
    STM_ASSERT_OK(stm_btree_mt_new(&opts, &mt));
    for (uint32_t id = 0; id < TI_KEYS; id++) {
        if (id % 5u == 0) continue;
        uint8_t key[8];
        ti_key(id, key);
        e->truth[id] = e->next_ver++;
        size_t len = ti_value(id, e->truth[id], e->x->val);
        STM_ASSERT_OK(stm_btree_mt_insert(mt, key, 8u, e->x->val, len));
    }
    stm_tree_home h = { 0 };
    stm_tree_home_begin(&h, e->b, e->d, TI_DEVICE_ID);
    e->named = (stm_tree_image_root){ .gen = e->gen, .old = true };
    STM_ASSERT_OK(stm_btree_store_serialize(mt, e->gen, 0, &STM_TREE_HOME_VT, &h,
                                            &e->im.cx, &e->named.paddr,
                                            e->named.csum));
    STM_ASSERT_OK(stm_bootstrap_commit(e->b, e->gen++));
    stm_tree_home_close(&h);
    stm_btree_mt_free(mt);
    ti_crash(e);
}

/* The device bytes of a node of the durable tree stop reading, or read wrong. */
static void ti_damage(ti_env *e, size_t node, bool silent)
{
    uint64_t lo = stm_paddr_offset(e->im.nodes.v[node]) * STM_UB_SIZE;
    stm_bdev_inject_read_range(e->d, lo, lo + STM_BTREE_ENGINE_NODE_SIZE, -1,
                               silent ? STM_OK : STM_EIO);
}

/* ---- The tests. ---- */

static void ti_count_reads(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)offset; (void)len;
    if (!is_write) ++*(uint32_t *)ctx;
}

/* One record among thousands changes: one path is written, and a commit with
 * nothing to say writes nothing. Of the leaves only those the last commit
 * wrote are still in memory: a check would load them all, so there is none
 * before the end. */
STM_TEST(tree_image_writes_what_was_touched) {
    ti_env e;
    ti_open(&e, "touched", 1);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    ti_commit(&e);
    size_t whole = e.im.nodes.n;
    STM_ASSERT_TRUE(whole > 20u);
    for (uint32_t i = 0; i < 20u; i++) {
        uint32_t id = i % 2u == 0 ? i * 200u : (i - 1u) * 200u, reads = 0;
        stm_bdev_io_observer o = { .fn = ti_count_reads, .ctx = &reads };
        e.x->ver[id] = 0;               /* a short record, never out of line */
        while (ti_value(id, e.next_ver, e.x->val) > 40u) e.next_ver++;
        ti_set(&e, id, true);
        stm_tree_image_root r;
        stm_bdev_set_io_observer_for_test(e.d, &o);
        STM_ASSERT_OK(ti_flush(&e, &r));
        stm_bdev_set_io_observer_for_test(e.d, NULL);
        STM_ASSERT_TRUE(e.im.fresh.n >= 1u && e.im.fresh.n <= 6u);
        /* The first commit wrote every leaf; from then on, two for each id. */
        if (i == 0 || i % 2u == 1u) STM_ASSERT_EQ(reads, 0u);
        else                        STM_ASSERT_TRUE(reads >= 1u);
        ti_land(&e, &r);
        ti_no_leak(&e);
        stm_tree_image_root same;
        STM_ASSERT_OK(ti_flush(&e, &same));
        STM_ASSERT_EQ(e.im.fresh.n, 0u);
        STM_ASSERT_TRUE(ti_same_root(&same, &r));
        ti_land(&e, &same);
    }
    STM_ASSERT_OK(stm_tree_image_check(&e.im));
    ti_close(&e);
}

/* The notes take the memory of the keys, not of the touches. */
STM_TEST(tree_image_notes_a_key_once) {
    ti_env e;
    ti_open(&e, "once", 5);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    ti_commit(&e);
    for (uint32_t i = 0; i < 100000u; i++) ti_set(&e, i * 7u % 40u, i % 3u != 0);
    STM_ASSERT_FALSE(e.im.all);
    STM_ASSERT_TRUE(e.im.touched.cap <= 128u);
    ti_commit(&e);
    ti_close(&e);
}

/* A leaf that does not read any more does not stop the commit that needs it:
 * the tree is written anew, and nothing of the old one stays allocated. */
STM_TEST(tree_image_is_written_anew_over_a_leaf_that_does_not_read) {
    for (unsigned silent = 0; silent < 2u; silent++) {
        ti_env e;
        ti_open(&e, "anew", 2);
        for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
        ti_commit(&e);
        STM_ASSERT_EQ(stm_btree_engine_drop_leaves(e.im.eng, UINT64_MAX), STM_OK);
        for (size_t i = 0; i < 8u; i++)
            ti_damage(&e, i * (e.im.nodes.n / 8u), silent);
        for (uint32_t id = 0; id < TI_KEYS; id += 7u) ti_set(&e, id, id % 2u);
        stm_tree_image_root r;
        STM_ASSERT_OK(ti_flush(&e, &r));
        STM_ASSERT_TRUE(stm_bdev_inject_read_range_fired(e.d) > 0);
        STM_ASSERT_TRUE(e.im.rebuilt);

        /* First it does not land, and the old tree is as bad as before. */
        stm_tree_image_abort(&e.im);
        ti_no_leak(&e);
        STM_ASSERT_OK(ti_flush(&e, &r));
        STM_ASSERT_TRUE(e.im.rebuilt);
        ti_land(&e, &r);
        stm_bdev_inject_read_range_clear(e.d);
        STM_ASSERT_OK(stm_tree_image_check(&e.im));
        ti_no_leak(&e);
        ti_crash(&e);
        ti_close(&e);
    }
}

/* A pool of an older build: the image loads its tree, names it until a commit
 * has landed, and frees it then and not before. */
STM_TEST(tree_image_takes_over_an_old_tree) {
    ti_env e;
    ti_open(&e, "old", 7);
    ti_old_pool(&e);
    size_t units = e.im.home.nodes.n;
    uint64_t held = 0, aligned = 0;
    STM_ASSERT_TRUE(units > 2u);
    STM_ASSERT_EQ(e.im.nodes.n, 0u);
    stm_bootstrap_held_units(e.b, &held, &aligned);
    STM_ASSERT_EQ(held, units);
    for (uint32_t id = 0; id < TI_KEYS; id += 9u) ti_set(&e, id, id % 2u);

    stm_tree_image_root r, now;
    STM_ASSERT_ERR(stm_tree_image_flush(&e.im, e.named.gen, &r), STM_EINVAL);
    STM_ASSERT_OK(ti_flush(&e, &r));
    STM_ASSERT_FALSE(r.old);
    stm_tree_image_root_get(&e.im, &now);
    STM_ASSERT_TRUE(ti_same_root(&now, &e.named));
    stm_tree_image_abort(&e.im);
    stm_tree_image_root_get(&e.im, &now);
    STM_ASSERT_TRUE(ti_same_root(&now, &e.named));
    STM_ASSERT_EQ(e.im.home.nodes.n, units);
    ti_no_leak(&e);
    STM_ASSERT_OK(ti_flush(&e, &r));
    ti_crash(&e);                               /* the old root still stands */
    STM_ASSERT_EQ(e.im.home.nodes.n, units);

    for (uint32_t id = 0; id < TI_KEYS; id += 9u) ti_set(&e, id, id % 2u);
    ti_commit(&e);
    STM_ASSERT_EQ(e.im.home.nodes.n, 0u);
    STM_ASSERT_FALSE(e.named.old);
    STM_ASSERT_OK(stm_tree_image_verify(&e.im));
    ti_crash(&e);
    ti_close(&e);
}

/* The verify reads the device: what is in memory does not stand in for it. */
STM_TEST(tree_image_verify_reads_every_node) {
    for (unsigned old = 0; old < 2u; old++) {
        ti_env e;
        ti_open(&e, "verify", 8);
        if (old) {
            ti_old_pool(&e);
        } else {
            for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
            ti_commit(&e);
        }
        size_t n = old ? e.im.home.nodes.n : e.im.nodes.n;
        for (size_t i = 0; i < n; i++) {
            if (old) {
                uint64_t lo = stm_paddr_offset(e.im.home.nodes.v[i]) * STM_UB_SIZE;
                stm_bdev_inject_read_range(e.d, lo, lo + STM_UB_SIZE, -1, STM_OK);
            } else {
                ti_damage(&e, i, true);
            }
            STM_ASSERT_ERR(stm_tree_image_verify(&e.im), STM_ECORRUPT);
            stm_bdev_inject_read_range_clear(e.d);
        }
        STM_ASSERT_OK(stm_tree_image_verify(&e.im));
        ti_close(&e);
    }
}

/* No memory for a note: everything is touched, and nothing is lost. */
STM_TEST(tree_image_without_memory_writes_everything) {
    ti_env e;
    ti_open(&e, "nomem", 3);
    for (uint32_t id = 0; id < TI_KEYS; id += 2u) ti_set(&e, id, true);
    ti_commit(&e);
    for (int64_t after = 0; after < 12; after++) {
        stm_tree_image_fail_alloc_for_test(after);
        for (uint32_t i = 0; i < 700u; i++)
            ti_set(&e, ti_rand(&e, TI_KEYS), ti_rand(&e, 2));
        stm_tree_image_root r;
        stm_status s = ti_flush(&e, &r);
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOMEM);
        stm_tree_image_fail_alloc_for_test(-1);
        if (s == STM_OK) ti_land(&e, &r);
        ti_no_leak(&e);
        ti_commit(&e);
    }
    ti_close(&e);
}

/* The first commit of an image fails at each allocation in turn, the last of
 * them after its nodes are written: none of them stays allocated. */
STM_TEST(tree_image_without_memory_at_every_step) {
    ti_env e;
    ti_open(&e, "step", 6);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    int64_t steps = 0;
    stm_tree_image_root r;
    for (;; steps++) {
        STM_ASSERT_TRUE(steps < 64);
        stm_tree_image_close(&e.im);
        ti_place(&e);
        stm_tree_image_fail_alloc_for_test(steps);
        stm_status s = ti_flush(&e, &r);
        stm_tree_image_fail_alloc_for_test(-1);
        if (s == STM_OK) break;
        STM_ASSERT_EQ(s, STM_ENOMEM);
        ti_no_leak(&e);
    }
    STM_ASSERT_TRUE(steps > 4);
    ti_land(&e, &r);
    STM_ASSERT_OK(stm_tree_image_check(&e.im));
    ti_no_leak(&e);
    ti_close(&e);
}

/* Changes, commits, aborts, failures, damage and power losses in any order,
 * with changes also while a commit is open. */
static uint32_t landed, aborted, failed, rebuilt, crashed, passed_by;
static uint64_t worst;

static void ti_lives(uint32_t seed, uint32_t rounds, bool old)
{
    ti_env e;
    ti_open(&e, "lives", seed);
    if (old) ti_old_pool(&e);
    for (uint32_t round = 0; round < rounds; round++) {
        uint32_t size = ti_rand(&e, 10);
        ti_change(&e, size < 6u ? 1u + ti_rand(&e, 8) : 1u + ti_rand(&e, 900));
        if (ti_rand(&e, 40) == 0) stm_tree_image_touch_all(&e.im);

        uint32_t what = ti_rand(&e, 20);
        if (what == 0) {                        /* the commit has no such device */
            STM_ASSERT_OK(stm_bootstrap_commit(e.b, e.gen));
            e.gen++;
            passed_by++;
            continue;
        }
        if (what == 1) {
            ti_crash(&e);
            crashed++;
            continue;
        }
        bool bad = what == 2 && e.im.nodes.n > 0;
        if (bad) ti_damage(&e, ti_rand(&e, (uint32_t)e.im.nodes.n), ti_rand(&e, 2));
        uint64_t bound = 0;
        STM_ASSERT_OK(stm_tree_image_bound(&e.im, 0, 0, TI_VAL_MAX, &bound));
        bool fail = what >= 3 && what < 7;
        uint32_t fired = stm_bdev_inject_fired_count(e.d);
        if (fail) stm_bdev_inject_fail_after(e.d, 1 + ti_rand(&e, 12));
        stm_tree_image_root r;
        stm_status s = ti_flush(&e, &r);
        stm_bdev_inject_fail_after(e.d, 0);
        if (s != STM_OK) {
            STM_ASSERT_TRUE(stm_bdev_inject_fired_count(e.d) > fired);
            failed++;
            ti_no_leak(&e);
        } else {
            STM_ASSERT_TRUE(bad || !e.im.rebuilt);
            if (e.im.rebuilt) rebuilt++;
            else STM_ASSERT_TRUE(e.im.fresh.n <= bound);
            if (!e.im.rebuilt && bound > 0 && e.im.fresh.n * 100u / bound > worst)
                worst = e.im.fresh.n * 100u / bound;
            if (ti_rand(&e, 3) == 0) ti_change(&e, 1u + ti_rand(&e, 60));
            if (what >= 7 && what < 11) {
                if (ti_rand(&e, 4) == 0) {      /* lost before it landed */
                    if (!bad) { ti_crash(&e); crashed++; continue; }
                }
                stm_tree_image_abort(&e.im);
                aborted++;
                ti_no_leak(&e);
            } else {
                ti_land(&e, &r);
                landed++;
            }
        }
        if (bad) stm_bdev_inject_read_range_clear(e.d);
        if (!e.im.open && !stm_tree_image_due(&e.im)) {
            STM_ASSERT_OK(stm_tree_image_check(&e.im));
            ti_no_leak(&e);
        }
    }
    ti_commit(&e);
    ti_crash(&e);
    ti_close(&e);
}

STM_TEST(tree_image_random_lives) {
    const char *se = getenv("TI_SEED"), *re = getenv("TI_ROUNDS");
    uint32_t seed = se ? (uint32_t)strtoul(se, NULL, 0) : 20261224u;
    uint32_t rounds = re ? (uint32_t)strtoul(re, NULL, 0) : 600u;
    ti_lives(seed, rounds / 2u, false);
    /* Short ones, for an old tree goes with the first commit that lands. */
    for (uint32_t i = 0; i < 10u; i++) ti_lives(seed + 1u + i, rounds / 20u, true);
    printf("  %u rounds: %u landed, %u aborted, %u failed, %u written anew, "
           "%u power losses, %u passed by; at most %llu%% of the bound\n",
           rounds, landed, aborted, failed, rebuilt, crashed, passed_by,
           (unsigned long long)worst);
    STM_ASSERT_TRUE(landed > 0 && aborted > 0 && failed > 0 && rebuilt > 0 &&
                    crashed > 0 && passed_by > 0);
}

STM_TEST_MAIN("tree_image")
