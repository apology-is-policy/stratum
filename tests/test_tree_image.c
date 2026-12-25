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
#include "test_cx.h"

#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/hash.h>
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
    stm_tree_image_claim claim;     /* what ti_set did since this was cleared */
} ti_env;

static char ti_path[256];

static uint32_t ti_rand(ti_env *e, uint32_t below)
{
    e->rng = e->rng * 1664525u + 1013904223u;
    return ti_mix(e->rng) % below;
}

static void ti_place(ti_env *e)
{
    stm_btree_crypt_ctx cx = { .metadata_key = TI_KEY, .mode = t_mode() };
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
    static uint8_t v[TI_VAL_MAX];
    uint8_t key[8];
    ti_key(id, key);
    const bool   had = e->x->ver[id] != 0;
    const size_t was = had ? ti_value(id, e->x->ver[id], v) : 0u;
    e->x->ver[id] = there ? e->next_ver++ : 0u;
    if (there && (!had || ti_value(id, e->x->ver[id], v) > was))
        e->claim.adds++;
    else
        e->claim.edits++;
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
    STM_ASSERT_EQ(st.allocated_nodes - st.pending_nodes, e->im.nodes.n);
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

static void ti_same(stm_tree_image *im)
{
    bool same = false;
    STM_ASSERT_OK(stm_tree_image_check(im, &same));
    STM_ASSERT_TRUE(same);
}

static stm_status ti_flush(ti_env *e, stm_tree_image_root *r)
{
    stm_status s = stm_tree_image_flush(&e->im, e->gen, r);
    if (s == STM_OK) memcpy(e->shot, e->x->ver, TI_KEYS * sizeof *e->shot);
    return s;
}

/* The pool's bitmap, the uberblock with its quorum, and the finalize. */
static void ti_land(ti_env *e, const stm_tree_image_root *r)
{
    STM_ASSERT_OK(stm_bootstrap_commit(e->b, e->gen));
    e->named = *r;
    memcpy(e->truth, e->shot, TI_KEYS * sizeof *e->truth);
    STM_ASSERT_OK(stm_tree_image_finalize(&e->im));
    e->gen++;
}

static void ti_commit(ti_env *e)
{
    stm_tree_image_root r;
    STM_ASSERT_OK(ti_flush(e, &r));
    ti_land(e, &r);
    ti_same(&e->im);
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
        STM_ASSERT_FALSE(stm_tree_image_due(&e->im));
    }
    STM_ASSERT_EQ(memcmp(e->x->ver, e->truth, TI_KEYS * sizeof *e->truth), 0);
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(e->b));
    stm_tree_image_mark(&e->im, ti_mark_one, e);
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(e->b, &freed));
    e->gen += 2u;
    ti_no_leak(e);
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
        STM_ASSERT_EQ(memcmp(&same, &r, sizeof r), 0);
        ti_land(&e, &same);
    }
    ti_same(&e.im);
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
    /* One put and taken out again between two commits is no key that changed. */
    ti_set(&e, 3u, false);
    ti_commit(&e);
    ti_set(&e, 3u, true);
    ti_set(&e, 3u, false);
    ti_set(&e, 5u, true);
    ti_commit(&e);
    STM_ASSERT_EQ(e.im.last_keys, 1u);
    ti_close(&e);
}

/* An index with no record has a tree all the same, of one empty leaf: written by
 * its first commit, loaded, filled, emptied and loaded again. */
STM_TEST(tree_image_of_nothing) {
    ti_env e;
    ti_open(&e, "nothing", 4);
    for (uint32_t life = 0; life < 3u; life++) {
        ti_commit(&e);
        STM_ASSERT_TRUE(e.named.paddr != 0);
        STM_ASSERT_EQ(e.im.nodes.n, 1u);
        const stm_tree_image_root was = e.named;
        ti_commit(&e);
        STM_ASSERT_EQ(memcmp(&was, &e.named, sizeof was), 0);
        STM_ASSERT_OK(stm_tree_image_verify(&e.im));
        ti_crash(&e);
        /* One record, then thousands, over the empty leaf that was read. */
        for (uint32_t id = 0; id < (life ? TI_KEYS : 1u); id++) ti_set(&e, id, true);
        ti_commit(&e);
        if (life == 2u) ti_crash(&e);
        for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, false);
    }
    ti_commit(&e);
    ti_crash(&e);
    STM_ASSERT_EQ(e.im.nodes.n, 1u);
    ti_close(&e);
}

/* A node of the durable tree, as its encoder left it. */
static void ti_node_read(ti_env *e, const stm_tree_image_root *at, uint8_t *node)
{
    stm_blake3_hash h;
    STM_ASSERT_OK(stm_bdev_read(e->d, stm_paddr_offset(at->paddr) * STM_UB_SIZE,
                                node, STM_BTREE_ENGINE_NODE_SIZE));
    STM_ASSERT_OK(stm_btree_node_decrypt(&e->im.cx, at->paddr, at->gen, node,
                                         STM_BTREE_ENGINE_NODE_SIZE));
    stm_blake3(node, STM_BTREE_ENGINE_NODE_SIZE - 32u, &h);
    memcpy(node + STM_BTREE_ENGINE_NODE_SIZE - 32u, h.bytes, 32);
}

/* It sealed again, in a place of its own. */
static stm_tree_image_root ti_node_write(ti_env *e, uint64_t gen,
                                         const uint8_t *node)
{
    static uint8_t buf[STM_BTREE_ENGINE_NODE_SIZE];
    stm_tree_image_root at = { .gen = gen };
    stm_blake3_hash h;
    memcpy(buf, node, sizeof buf);
    STM_ASSERT_OK(stm_bootstrap_reserve(e->b, STM_BOOTSTRAP_NODE_BLOCKS, 0,
                                        &at.paddr));
    at.paddr = stm_paddr_make(TI_DEVICE_ID, stm_paddr_offset(at.paddr));
    STM_ASSERT_OK(stm_btree_node_encrypt(&e->im.cx, at.paddr, gen, buf,
                                         sizeof buf));
    stm_blake3(buf, sizeof buf - 32u, &h);
    memcpy(at.csum, h.bytes, 32);
    STM_ASSERT_OK(stm_bdev_write(e->d, stm_paddr_offset(at.paddr) * STM_UB_SIZE,
                                 buf, sizeof buf));
    return at;
}

typedef struct {
    const uint8_t *node;
    size_t         at[2];       /* where its first two children stand in it */
    uint32_t       n;
} ti_kids;

static int ti_kid(const uint8_t bptr[STM_BTNODE_CHILD_BPTR_SIZE], uint32_t i,
                  void *ctx)
{
    ti_kids *k = ctx;
    if (i < 2u) k->at[i] = (size_t)(bptr - k->node);
    k->n = i + 1u;
    return 0;
}

typedef struct {
    uint8_t key[STM_TREE_IMAGE_KEY_MAX], value[TI_VAL_MAX];
    size_t  key_len, value_len;
} ti_last;

static int ti_keep_last(const void *key, size_t key_len, const void *value,
                        size_t value_len, void *ctx)
{
    ti_last *l = ctx;
    STM_ASSERT(key_len <= sizeof l->key && value_len <= sizeof l->value);
    memcpy(l->key, key, l->key_len = key_len);
    if (value_len) memcpy(l->value, value, value_len);
    l->value_len = value_len;
    return 0;
}

static int ti_tally(const void *key, size_t key_len, const void *value,
                    size_t value_len, void *ctx)
{
    (void)key; (void)key_len; (void)value; (void)value_len;
    ++*(uint32_t *)ctx;
    return 0;
}

/* Every node of these trees is sound, its keys ascending, and sealed with the
 * pool's key. Only from one leaf to the next do the keys fall back, or come a
 * second time. A tree that was refused leaves nothing behind: the image's next
 * commit, though no later than that tree, writes every record. */
STM_TEST(tree_image_load_wants_each_key_above_the_last) {
    enum { KID = STM_BTNODE_CHILD_BPTR_SIZE };
    static uint8_t root[STM_BTREE_ENGINE_NODE_SIZE], leaf[sizeof root],
                   forged[sizeof root];
    ti_env e;
    ti_open(&e, "order", 9);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    ti_commit(&e);
    ti_node_read(&e, &e.named, root);
    ti_kids k = { .node = root };
    stm_btnode_info info;
    STM_ASSERT_OK(stm_btnode_internal_decode(root, sizeof root, &info, NULL,
                                             ti_kid, &k));
    STM_ASSERT_TRUE(k.n > 2u);

    /* The first leaf once more, elsewhere. */
    le64 v;
    stm_tree_image_root first = { 0 };
    memcpy(v.v, root + k.at[0], 8);
    first.paddr = stm_load_le64(v);
    memcpy(v.v, root + k.at[0] + 48, 8);
    first.gen = stm_load_le64(v);
    ti_node_read(&e, &first, leaf);
    STM_ASSERT_OK(stm_btnode_peek(leaf, sizeof leaf, &info));
    STM_ASSERT_EQ(info.kind, STM_BTNODE_KIND_LEAF);
    const stm_tree_image_root twin = ti_node_write(&e, first.gen, leaf);

    /* And a leaf that holds its last key alone. */
    static ti_last last;
    STM_ASSERT_OK(stm_btnode_leaf_decode(leaf, sizeof leaf, &info, ti_keep_last,
                                         &last));
    const stm_btnode_entry again = { .key = last.key, .key_len = last.key_len,
                                     .value = last.value,
                                     .value_len = last.value_len };
    STM_ASSERT_OK(stm_btnode_leaf_encode(&again, 1, info.gen, info.tree_id,
                                         leaf, sizeof leaf));
    const stm_tree_image_root echo = ti_node_write(&e, first.gen, leaf);

    for (uint32_t how = 0; how < 4u; how++) {
        memcpy(forged, root, sizeof forged);
        if (how == 1u) {
            memcpy(forged + k.at[0], root + k.at[1], KID);
            memcpy(forged + k.at[1], root + k.at[0], KID);
        } else if (how >= 2u) {
            const stm_tree_image_root *of = how == 2u ? &twin : &echo;
            v = stm_store_le64(of->paddr);
            memcpy(forged + k.at[1], root + k.at[0], KID);
            memcpy(forged + k.at[1], v.v, 8);
            memcpy(forged + k.at[1] + 16, of->csum, 32);
        }
        const stm_tree_image_root at = ti_node_write(&e, e.named.gen, forged);
        stm_tree_image im;
        uint32_t n = 0;
        stm_tree_image_init(&im, &TI_SRC, e.x, 77u);
        stm_tree_image_place(&im, e.b, e.d, TI_DEVICE_ID, &e.im.cx);
        /* An image that holds a tree already, all of it written. */
        STM_ASSERT_OK(stm_tree_image_load(&im, &e.named, ti_tally, &n));
        STM_ASSERT_TRUE(n == TI_KEYS && !stm_tree_image_due(&im));
        n = 0;
        stm_status s = stm_tree_image_load(&im, &at, ti_tally, &n);
        if (s != (how ? STM_ECORRUPT : STM_OK)) printf("  info: forgery %u\n", how);
        STM_ASSERT_EQ(s, how ? STM_ECORRUPT : STM_OK);
        STM_ASSERT_EQ(im.nodes.n == 0, how != 0);
        if (how == 0) {
            STM_ASSERT_EQ(n, TI_KEYS);
        } else {
            stm_tree_image_root anew;
            STM_ASSERT_OK(stm_tree_image_flush(&im, at.gen, &anew));
            STM_ASSERT_OK(stm_tree_image_finalize(&im));
            ti_same(&im);
        }
        stm_tree_image_close(&im);
    }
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
        STM_ASSERT_TRUE(e.im.last_keys == 0u && e.im.last_nodes == 0u);

        /* First it does not land, and the old tree is as bad as before. */
        stm_tree_image_abort(&e.im);
        ti_no_leak(&e);
        STM_ASSERT_OK(ti_flush(&e, &r));
        STM_ASSERT_TRUE(e.im.rebuilt);
        ti_land(&e, &r);
        stm_bdev_inject_read_range_clear(e.d);
        ti_same(&e.im);
        ti_no_leak(&e);
        ti_crash(&e);
        ti_close(&e);
    }
}

/* A flush kept for the commit's retry is answered again, with no write; one
 * that no longer fits, because a key was touched since or the generation is
 * another, gives its nodes back and is done anew. One not kept is in the way. */
STM_TEST(tree_image_kept_for_the_retry) {
    ti_env e;
    stm_tree_image_root one, two;
    ti_open(&e, "kept", 9);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    for (uint32_t leg = 0; leg < 4u; leg++) {
        for (uint32_t id = leg; id < TI_KEYS; id += 97u) ti_set(&e, id, leg % 2u);
        STM_ASSERT_OK(ti_flush(&e, &one));
        STM_ASSERT_ERR(ti_flush(&e, &two), STM_EBUSY);
        stm_tree_image_keep(&e.im, true);
        if (leg == 2u) ti_set(&e, 5, true);
        if (leg == 3u) e.gen++;
        uint64_t before = 0, after = 0;
        stm_bdev_io_stats(e.d, &before, NULL, NULL);
        STM_ASSERT_OK(ti_flush(&e, &two));
        stm_bdev_io_stats(e.d, &after, NULL, NULL);
        const bool same = one.paddr == two.paddr && one.gen == two.gen &&
                          memcmp(one.csum, two.csum, sizeof one.csum) == 0;
        STM_ASSERT_EQ(same, leg < 2u);
        STM_ASSERT_EQ(after == before, leg < 2u);
        if (leg == 1u) {                        /* kept again, and given up */
            stm_tree_image_keep(&e.im, true);
            stm_tree_image_abort(&e.im);
            ti_no_leak(&e);
            STM_ASSERT_OK(ti_flush(&e, &two));
        }
        ti_land(&e, &two);
        ti_no_leak(&e);
        ti_same(&e.im);
    }
    /* An attempt that failed before its nodes were durable: a kept flush stays,
     * with no write, whether the attempt asked for it or failed before, and
     * what it wrote itself goes. */
    ti_set(&e, 11, true);
    STM_ASSERT_OK(ti_flush(&e, &one));
    stm_tree_image_keep(&e.im, true);
    stm_tree_image_keep(&e.im, false);
    for (unsigned again = 0; again < 2u; again++) {
        uint64_t before = 0, after = 0;
        stm_bdev_io_stats(e.d, &before, NULL, NULL);
        STM_ASSERT_OK(ti_flush(&e, &two));
        stm_bdev_io_stats(e.d, &after, NULL, NULL);
        STM_ASSERT_TRUE(after == before && one.paddr == two.paddr);
        stm_tree_image_keep(&e.im, false);
    }
    ti_set(&e, 12, true);
    STM_ASSERT_OK(ti_flush(&e, &two));
    STM_ASSERT_TRUE(one.paddr != two.paddr);
    stm_tree_image_keep(&e.im, false);
    STM_ASSERT_FALSE(e.im.open);
    ti_no_leak(&e);
    STM_ASSERT_OK(ti_flush(&e, &two));
    ti_land(&e, &two);
    ti_same(&e.im);
    STM_ASSERT_OK(ti_flush(&e, &one));          /* of nothing, given up too */
    stm_tree_image_keep(&e.im, true);
    stm_tree_image_abort(&e.im);
    STM_ASSERT_OK(ti_flush(&e, &two));
    ti_land(&e, &two);
    ti_crash(&e);
    ti_close(&e);
}

STM_TEST(tree_image_verify_reads_every_node) {
    ti_env e;
    ti_open(&e, "verify", 8);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    ti_commit(&e);
    STM_ASSERT(e.im.nodes.n > 2u);
    for (size_t i = 0; i < e.im.nodes.n; i++) {
        ti_damage(&e, i, true);
        STM_ASSERT_ERR(stm_tree_image_verify(&e.im), STM_ECORRUPT);
        stm_bdev_inject_read_range_clear(e.d);
    }
    STM_ASSERT_OK(stm_tree_image_verify(&e.im));
    ti_close(&e);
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
    ti_same(&e.im);
    ti_no_leak(&e);
    ti_close(&e);
}

/* Changes, commits, aborts, failures, damage and power losses in any order,
 * with changes also while a commit is open. */
STM_TEST(tree_image_random_lives) {
    const char *se = getenv("TI_SEED"), *re = getenv("TI_ROUNDS");
    uint32_t seed = se ? (uint32_t)strtoul(se, NULL, 0) : 20261224u;
    uint32_t rounds = re ? (uint32_t)strtoul(re, NULL, 0) : 600u;
    ti_env e;
    ti_open(&e, "lives", seed);
    uint32_t landed = 0, aborted = 0, failed = 0, rebuilt = 0, crashed = 0,
             passed_by = 0;
    uint64_t worst = 0;
    for (uint32_t round = 0; round < rounds; round++) {
        /* Priced as the admission does, before the change and with a claim on
         * it, or after it with none. */
        const bool ahead = ti_rand(&e, 2) == 0;
        stm_tree_image_size z;
        if (ti_rand(&e, 40) == 0) stm_tree_image_touch_all(&e.im);
        e.claim = (stm_tree_image_claim){0};
        if (ahead) STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &z));
        uint32_t size = ti_rand(&e, 10);
        ti_change(&e, size < 6u ? 1u + ti_rand(&e, 8) : 1u + ti_rand(&e, 900));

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
        if (!ahead) {
            STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &z));
            e.claim = (stm_tree_image_claim){0};
        }
        const uint64_t bound = stm_tree_image_size_bound(&z, &e.claim);
        const uint64_t keys  = z.all ? UINT64_MAX
                                     : z.due + e.claim.adds + e.claim.edits;
        stm_tree_image_size after;
        const uint64_t more = stm_tree_image_size_after(&z, &e.claim, &after);
        const size_t had = e.im.nodes.n;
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
            if (e.im.rebuilt) {     /* which no claim is made for */
                STM_ASSERT_TRUE(e.im.last_keys == 0u && e.im.last_nodes == 0u);
                rebuilt++;
            } else STM_ASSERT_TRUE(e.im.fresh.n <= bound &&
                                 e.im.last_nodes == e.im.fresh.n &&
                                 e.im.last_keys <= keys);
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
                const bool rebuilt_now = e.im.rebuilt;
                ti_land(&e, &r);
                landed++;
                if (!rebuilt_now) {     /* and what the one after it is priced on */
                    STM_ASSERT_TRUE(e.im.nodes.n <= had + more);
                    stm_tree_image_size now;
                    STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &now));
                    STM_ASSERT_TRUE(now.debt.leaves <= after.debt.leaves);
                    STM_ASSERT_TRUE(now.debt.internal <= after.debt.internal);
                    STM_ASSERT_TRUE(now.debt.height <= after.debt.height);
                }
            }
        }
        if (bad) stm_bdev_inject_read_range_clear(e.d);
        if (!e.im.open && !stm_tree_image_due(&e.im)) {
            ti_same(&e.im);
            ti_no_leak(&e);
        }
    }
    ti_commit(&e);
    ti_crash(&e);
    printf("  %u rounds: %u landed, %u aborted, %u failed, %u written anew, "
           "%u power losses, %u passed by; at most %llu%% of the bound\n",
           rounds, landed, aborted, failed, rebuilt, crashed, passed_by,
           (unsigned long long)worst);
    STM_ASSERT_TRUE(landed > 0 && aborted > 0 && failed > 0 && rebuilt > 0 &&
                    crashed > 0 && passed_by > 0);
    ti_close(&e);
}

/* However many records go, or change and get no longer, the image has no more
 * nodes for it: the price says so, and so does the tree. Made longer, or made at
 * all, they may cost some. */
STM_TEST(tree_image_edits_grow_nothing) {
    ti_env e;
    ti_open(&e, "edits", 9u);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    ti_commit(&e);
    for (uint32_t round = 0; round < 6u; round++) {
        stm_tree_image_size z, after;
        STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &z));
        e.claim = (stm_tree_image_claim){0};
        for (uint32_t id = round; id < TI_KEYS; id += 7u)
            if (e.x->ver[id] != 0) ti_set(&e, id, false);
        STM_ASSERT_TRUE(e.claim.adds == 0u && e.claim.edits > 0u);
        const size_t had = e.im.nodes.n;
        STM_ASSERT_EQ(stm_tree_image_size_after(&z, &e.claim, &after), 0u);
        STM_ASSERT_EQ(after.records, z.records);
        const uint64_t bound = stm_tree_image_size_bound(&z, &e.claim);
        ti_commit(&e);
        STM_ASSERT_TRUE(e.im.nodes.n <= had);
        STM_ASSERT_TRUE(e.im.last_nodes > 0u && e.im.last_nodes <= bound);
        const stm_tree_image_claim made = { .adds = e.claim.edits };
        STM_ASSERT_TRUE(stm_tree_image_size_after(&z, &made, &after) > 0u);
        /* So many that the inner nodes are more too: each is one the pool gives. */
        const stm_tree_image_claim many = { .adds = 1000000u };
        const uint64_t grown = stm_tree_image_size_after(&z, &many, &after);
        STM_ASSERT_TRUE(after.debt.internal > z.debt.internal);
        const uint64_t puts = (z.all ? z.records : z.due) + many.adds;
        STM_ASSERT_EQ(grown, after.debt.leaves - z.debt.leaves +
                             after.debt.internal - z.debt.internal +
                             puts * z.rec_spill);
    }
    ti_close(&e);
}

/* What is due already costs the leaves it lies in, also where the claim says in how
 * many its own edits lie. */
STM_TEST(tree_image_what_is_due_costs_its_own_leaves) {
    enum { DUE = 16 };
    ti_env e;
    ti_open(&e, "due", 11u);
    for (uint32_t id = 0; id < TI_KEYS; id++) ti_set(&e, id, true);
    ti_commit(&e);
    for (uint32_t i = 0; i < DUE; i++) ti_set(&e, i * (TI_KEYS / DUE), false);
    stm_tree_image_size z;
    STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &z));
    STM_ASSERT_EQ(z.due, (uint64_t)DUE);
    ti_set(&e, 1u, false);
    const stm_tree_image_claim one = { .edits = 1u, .leaves = 1u };
    const uint64_t bound = stm_tree_image_size_bound(&z, &one);
    stm_tree_image_size after, now;
    (void)stm_tree_image_size_after(&z, &one, &after);
    const stm_tree_image_claim anywhere = { .edits = 1u };
    STM_ASSERT_EQ(bound, stm_tree_image_size_bound(&z, &anywhere));
    const stm_tree_image_claim apart = { .edits = 9u }, beside = { .edits = 9u, .leaves = 1u };
    STM_ASSERT_TRUE(stm_tree_image_size_bound(&z, &beside) <
                    stm_tree_image_size_bound(&z, &apart));
    ti_commit(&e);
    stm_test_info("%llu nodes written, at most %llu",
                  (unsigned long long)e.im.last_nodes, (unsigned long long)bound);
    STM_ASSERT_TRUE(e.im.last_nodes > DUE / 2u && e.im.last_nodes <= bound);
    /* It is settled then, and the flush after that one does not pay for it. */
    STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &now));
    STM_ASSERT_EQ(now.due, 0u);
    STM_ASSERT_EQ(after.due, 0u);
    STM_ASSERT_EQ(after.all, now.all);
    ti_close(&e);
}

static void ti_set_long(ti_env *e, uint32_t id)
{
    while (ti_value(id, e->next_ver, e->x->val) != TI_VAL_MAX) e->next_ver++;
    ti_set(e, id, true);
}

/* A record out of line takes less of its leaf than the longest that stays in it,
 * and nodes of its own each time it is written, also when it gets no longer. */
STM_TEST(tree_image_records_out_of_line_are_priced) {
    enum { LONG = 48 };
    ti_env e;
    ti_open(&e, "outofline", 12u);
    stm_tree_image_size z, after;
    STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &z));
    uint64_t most = 0;
    for (size_t len = 0; len <= TI_VAL_MAX; len++) {
        const uint64_t takes = stm_btree_engine_leaf_bytes(8u, len);
        if (takes > most) most = takes;
    }
    STM_ASSERT_TRUE(most > stm_btree_engine_leaf_bytes(8u, TI_VAL_MAX));
    STM_ASSERT_EQ(z.rec_bytes, most);
    STM_ASSERT_TRUE(z.rec_spill > 0u);
    for (uint32_t id = 0; id < LONG; id++) ti_set_long(&e, id);
    ti_commit(&e);
    STM_ASSERT_OK(stm_tree_image_measure(&e.im, TI_VAL_MAX, &z));
    e.claim = (stm_tree_image_claim){0};
    for (uint32_t id = 0; id < LONG; id++) ti_set_long(&e, id);
    STM_ASSERT_TRUE(e.claim.adds == 0u && e.claim.edits == LONG);
    const uint64_t bound = stm_tree_image_size_bound(&z, &e.claim);
    STM_ASSERT_EQ(stm_tree_image_size_after(&z, &e.claim, &after), 0u);
    const size_t had = e.im.nodes.n;
    ti_commit(&e);
    STM_ASSERT_TRUE(e.im.last_nodes > LONG * z.rec_spill);
    STM_ASSERT_TRUE(e.im.last_nodes <= bound);
    STM_ASSERT_EQ(e.im.nodes.n, had);
    ti_close(&e);
}

STM_TEST_MAIN("tree_image")
