/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The key schema past one leaf (OPEN-BUGS (dj), votes 203 and 204): it was
 * one 128-KiB node, so a pool took about 105 datasets. It is now a
 * plaintext stm_btree_store tree, and its header says version 2 only while
 * the root is an internal node.
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/alloc.h>
#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree_store.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/fs.h>
#include <stratum/keyschema.h>
#include <stratum/pool.h>
#include <stratum/super.h>
#include <stratum/sync.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint64_t KT_POOL[2] = { 0xabcdef12, 0x34567890 };
static const uint64_t KT_DEV[2]  = { 0x11223344, 0x55667788 };

/* The length of a real wrapped key. */
#define KT_WRAPPED  1192u

static stm_bdev *kt_open(uint64_t bytes)
{
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, bytes));
    return d;
}

/* ------------------------------------------------------------------ */
/* The schema alone, over a fresh device's bootstrap pool.              */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_bdev      *d;
    stm_alloc     *a;
    stm_bootstrap *boot;
    stm_keyschema *ks;
    uint64_t       gen;
    uint64_t       root;        /* the last kt_commit's */
    uint8_t        csum[32];
    uint32_t       version;
} kt_env;

static void kt_begin(kt_env *e, const char *tag, uint64_t dev_bytes,
                     uint64_t boot_bytes)
{
    memset(e, 0, sizeof *e);
    make_tmp(tag);
    STM_ASSERT_OK(stm_crypto_init());
    e->d = kt_open(dev_bytes);
    STM_ASSERT_OK(stm_alloc_create(e->d, KT_POOL, KT_DEV, boot_bytes, &e->a));
    e->boot = stm_alloc_bootstrap(e->a);
    STM_ASSERT(e->boot != NULL);
    STM_ASSERT_OK(stm_keyschema_create(e->d, e->boot, &e->ks));
    e->gen = 10;
}

static void kt_end(kt_env *e)
{
    stm_keyschema_close(e->ks);
    stm_alloc_close(e->a);
    stm_bdev_close(e->d);
    unlink(g_tmp_path);
}

/* A blob that says whose it is. */
static void kt_blob(uint64_t ds, uint64_t kid, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)(ds * 31u + kid * 7u + i * 13u);
}

static stm_status kt_add(stm_keyschema *ks, uint64_t ds)
{
    uint8_t w[KT_WRAPPED];
    kt_blob(ds, 0, w, sizeof w);
    return stm_keyschema_insert_wrapped(ks, ds, 0, STM_KS_STATE_CURRENT,
                                          STM_KS_WRAPPER_PASSPHRASE, w,
                                          sizeof w, NULL, 0);
}

static stm_status kt_commit(kt_env *e)
{
    stm_status s = stm_keyschema_commit(e->ks, ++e->gen, &e->root, e->csum,
                                          &e->version);
    if (s != STM_OK) return s;
    return stm_bootstrap_commit(e->boot, e->gen);
}

typedef struct { uint64_t p[4096]; size_t n; bool bad; } kt_nodes;

static void kt_mark(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    kt_nodes *v = ctx;
    if (nblocks != STM_BOOTSTRAP_UNIT_BLOCKS) v->bad = true;
    for (size_t i = 0; i < v->n; i++)
        if (v->p[i] == paddr) v->bad = true;
    if (v->n < 4096u) v->p[v->n++] = paddr;
}

/* Every node a reconcile would keep: whole units, each once. */
static void kt_marked(stm_keyschema *ks, kt_nodes *out)
{
    memset(out, 0, sizeof *out);
    STM_ASSERT_OK(stm_keyschema_reconcile_mark(ks, kt_mark, out));
    STM_ASSERT(!out->bad);
}

static size_t kt_held(kt_env *e, const kt_nodes *v)
{
    size_t held = 0;
    for (size_t i = 0; i < v->n; i++) {
        bool h = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(e->boot, v->p[i], &h));
        if (h) held++;
    }
    return held;
}

typedef struct { uint64_t next, step; size_t n; bool bad; } kt_seq;

static int kt_seq_cb(uint64_t ds, uint64_t kid, stm_keyschema_state st,
                     stm_keyschema_wrapper wr, const void *w, size_t len,
                     void *ctx)
{
    kt_seq *q = ctx;
    uint8_t want[KT_WRAPPED];
    kt_blob(ds, kid, want, sizeof want);
    if (ds != q->next || kid != 0 || st != STM_KS_STATE_CURRENT ||
        wr != STM_KS_WRAPPER_PASSPHRASE || len != sizeof want ||
        memcmp(w, want, len) != 0)
        q->bad = true;
    q->next = ds + q->step;
    q->n++;
    return 0;
}

/* A second handle reads the committed tree back: `n` datasets from
 * `first`, `step` apart, each with its own blob. */
static void kt_reads_back(kt_env *e, uint64_t first, uint64_t step, size_t n)
{
    stm_keyschema *k2 = NULL;
    STM_ASSERT_OK(stm_keyschema_open(e->d, e->boot, &k2));
    STM_ASSERT_OK(stm_keyschema_load_at(k2, e->root, e->csum, e->version));
    kt_seq q = { .next = first, .step = step };
    STM_ASSERT_OK(stm_keyschema_iter(k2, kt_seq_cb, &q));
    STM_ASSERT(!q.bad);
    STM_ASSERT_EQ(q.n, n);
    STM_ASSERT_EQ(stm_keyschema_count(k2), n);
    uint64_t b1 = 0, b2 = 1;
    stm_keyschema_store_bytes(e->ks, &b1, NULL);
    stm_keyschema_store_bytes(k2, &b2, NULL);
    STM_ASSERT_EQ(b1, b2);
    /* The loaded handle keeps the nodes the committing one does. */
    kt_nodes n1, n2;
    kt_marked(e->ks, &n1);
    kt_marked(k2, &n2);
    STM_ASSERT_EQ(n1.n, n2.n);
    for (size_t i = 0; i < n1.n; i++) {
        bool found = false;
        for (size_t j = 0; j < n2.n; j++) found |= n1.p[i] == n2.p[j];
        STM_ASSERT(found);
    }
    stm_keyschema_close(k2);
}

static stm_status kt_load(kt_env *e, uint32_t version, size_t *out_count)
{
    stm_keyschema *k2 = NULL;
    STM_ASSERT_OK(stm_keyschema_open(e->d, e->boot, &k2));
    stm_status s = stm_keyschema_load_at(k2, e->root, e->csum, version);
    *out_count = stm_keyschema_count(k2);
    stm_keyschema_close(k2);
    return s;
}

/* Grown past a leaf and shrunk back: the version, the nodes a reconcile
 * keeps and what the next commit frees all follow the tree's shape. */
STM_TEST(ks_tree_grows_past_a_leaf_and_back)
{
    kt_env e;
    kt_begin(&e, "kt_grow", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    kt_nodes one, tree, small;

    for (uint64_t ds = 1; ds <= 50; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_EQ(e.version, STM_UB_KEY_SCHEMA_VERSION);
    kt_marked(e.ks, &one);
    STM_ASSERT_EQ(one.n, 1u);
    STM_ASSERT_EQ(one.p[0], e.root);
    kt_reads_back(&e, 1, 1, 50);

    /* Added from the top down, so each goes in front of the last. */
    for (uint64_t ds = 300; ds > 50; ds--) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_EQ(e.version, STM_UB_KEY_SCHEMA_VERSION_TREE);
    kt_marked(e.ks, &tree);
    /* 300 entries of 1224 bytes: 106 a leaf, three leaves and the root. */
    STM_ASSERT_EQ(tree.n, 4u);
    STM_ASSERT_EQ(tree.p[3], e.root);
    STM_ASSERT_EQ(kt_held(&e, &tree), 4u);
    kt_reads_back(&e, 1, 1, 300);

    for (uint64_t ds = 1; ds <= 300; ds++) {
        size_t gone = 0;
        if (ds % 10u == 0) continue;
        STM_ASSERT_OK(stm_keyschema_purge_dataset(e.ks, ds, &gone));
        STM_ASSERT_EQ(gone, 1u);
    }
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_EQ(e.version, STM_UB_KEY_SCHEMA_VERSION);
    kt_marked(e.ks, &small);
    STM_ASSERT_EQ(small.n, 1u);
    kt_reads_back(&e, 10, 10, 30);

    /* The commit after the one that dropped them sweeps every node. */
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    STM_ASSERT_EQ(kt_held(&e, &one), 0u);
    STM_ASSERT_EQ(kt_held(&e, &tree), 0u);
    STM_ASSERT_EQ(kt_held(&e, &small), 1u);
    kt_end(&e);
}

/* Nothing changed since the last commit: the same root and the same
 * version, so a retried commit writes the same uberblock. */
STM_TEST(ks_tree_commit_again_returns_the_same_root)
{
    kt_env e;
    kt_begin(&e, "kt_again", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    for (uint64_t ds = 1; ds <= 200; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    uint64_t root = e.root;
    uint8_t csum[32];
    memcpy(csum, e.csum, 32);
    e.version = 0;
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_EQ(e.root, root);
    STM_ASSERT_MEM_EQ(e.csum, csum, 32);
    STM_ASSERT_EQ(e.version, STM_UB_KEY_SCHEMA_VERSION_TREE);
    kt_end(&e);
}

/* A header whose version is not the shape's is not one a commit wrote. */
STM_TEST(ks_tree_refuses_a_version_that_is_not_its_shape)
{
    kt_env e;
    size_t n = 0;
    kt_begin(&e, "kt_shape", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    for (uint64_t ds = 1; ds <= 20; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_OK(kt_load(&e, STM_UB_KEY_SCHEMA_VERSION, &n));
    STM_ASSERT_EQ(n, 20u);
    STM_ASSERT_ERR(kt_load(&e, STM_UB_KEY_SCHEMA_VERSION_TREE, &n),
                   STM_ECORRUPT);
    STM_ASSERT_EQ(n, 0u);

    for (uint64_t ds = 21; ds <= 200; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_OK(kt_load(&e, STM_UB_KEY_SCHEMA_VERSION_TREE, &n));
    STM_ASSERT_EQ(n, 200u);
    STM_ASSERT_ERR(kt_load(&e, STM_UB_KEY_SCHEMA_VERSION, &n), STM_ECORRUPT);
    STM_ASSERT_EQ(n, 0u);
    kt_end(&e);
}

static void kt_node_io(kt_env *e, uint64_t paddr, uint8_t *buf, bool write)
{
    uint64_t off = stm_paddr_offset(paddr) * (uint64_t)STM_UB_SIZE;
    STM_ASSERT_OK(write ? stm_bdev_write(e->d, off, buf, STM_BTNODE_SIZE)
                        : stm_bdev_read(e->d, off, buf, STM_BTNODE_SIZE));
}

/* A changed byte in any node, its trailing self-csum included, and a
 * sound leaf standing in another's place are each refused. */
STM_TEST(ks_tree_refuses_a_damaged_or_misplaced_node)
{
    kt_env e;
    kt_nodes v;
    size_t n = 0;
    kt_begin(&e, "kt_damage", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    for (uint64_t ds = 1; ds <= 300; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &v);
    STM_ASSERT_EQ(v.n, 4u);

    uint8_t *keep = malloc(STM_BTNODE_SIZE), *b = malloc(STM_BTNODE_SIZE);
    STM_ASSERT(keep && b);
    const size_t at[] = { 0u, 5000u, STM_BTNODE_SIZE - 1u };
    for (size_t i = 0; i < v.n; i++) {
        kt_node_io(&e, v.p[i], keep, false);
        for (size_t k = 0; k < sizeof at / sizeof at[0]; k++) {
            memcpy(b, keep, STM_BTNODE_SIZE);
            b[at[k]] ^= 0x40u;
            kt_node_io(&e, v.p[i], b, true);
            STM_ASSERT_ERR(kt_load(&e, e.version, &n), STM_ECORRUPT);
            STM_ASSERT_EQ(n, 0u);
        }
        kt_node_io(&e, v.p[i], keep, true);
        STM_ASSERT_OK(kt_load(&e, e.version, &n));
        STM_ASSERT_EQ(n, 300u);
    }
    kt_node_io(&e, v.p[0], keep, false);
    kt_node_io(&e, v.p[1], b, false);
    kt_node_io(&e, v.p[0], b, true);
    STM_ASSERT_ERR(kt_load(&e, e.version, &n), STM_ECORRUPT);
    kt_node_io(&e, v.p[0], keep, true);
    STM_ASSERT_OK(kt_load(&e, e.version, &n));
    free(keep);
    free(b);
    kt_end(&e);
}

/* The entries are all in RAM, so a commit reads nothing of the tree it
 * replaces: one whose every node went bad on the device is mended by the
 * next change, and its nodes are freed all the same. */
STM_TEST(ks_tree_commit_mends_a_tree_gone_bad)
{
    kt_env e;
    kt_nodes v;
    size_t n = 0;
    kt_begin(&e, "kt_mend", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    for (uint64_t ds = 1; ds <= 300; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &v);
    STM_ASSERT_EQ(v.n, 4u);
    uint8_t *b = calloc(1, STM_BTNODE_SIZE);
    STM_ASSERT(b != NULL);
    for (size_t i = 0; i < v.n; i++) kt_node_io(&e, v.p[i], b, true);
    free(b);
    STM_ASSERT_ERR(kt_load(&e, e.version, &n), STM_ECORRUPT);

    STM_ASSERT_OK(kt_add(e.ks, 301));
    STM_ASSERT_OK(kt_commit(&e));
    kt_reads_back(&e, 1, 1, 301);
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    STM_ASSERT_EQ(kt_held(&e, &v), 0u);
    kt_end(&e);
}

/* Bootstrap nodes held and not on their way out. */
static uint64_t kt_live_nodes(kt_env *e)
{
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(e->boot, &st));
    return st.allocated_nodes - st.pending_nodes;
}

/* A commit that cannot free the tree it replaces (here: part of one node
 * is on its way out already) fails with the old root standing and gives
 * back the tree it wrote: only the old one's other three nodes go. */
STM_TEST(ks_tree_commit_that_cannot_free_gives_back_the_new_tree)
{
    kt_env e;
    kt_nodes v;
    size_t n = 0;
    kt_begin(&e, "kt_nofree", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    for (uint64_t ds = 1; ds <= 300; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &v);
    STM_ASSERT_EQ(v.n, 4u);
    STM_ASSERT_OK(stm_bootstrap_free(e.boot, v.p[1], STM_BOOTSTRAP_NODE_BLOCKS,
                                     e.gen));
    uint64_t live = kt_live_nodes(&e), root = 0;
    uint8_t csum[32];

    STM_ASSERT_OK(kt_add(e.ks, 301));
    uint64_t r = 0;
    uint32_t ver = 0;
    STM_ASSERT_ERR(stm_keyschema_commit(e.ks, e.gen + 1u, &r, csum, &ver),
                   STM_EINVAL);
    STM_ASSERT_EQ(kt_live_nodes(&e),
                  live - 3u * (STM_BOOTSTRAP_UNIT_BLOCKS /
                               STM_BOOTSTRAP_NODE_BLOCKS));
    STM_ASSERT_OK(stm_keyschema_get_root(e.ks, &root, csum));
    STM_ASSERT_EQ(root, e.root);
    STM_ASSERT_OK(kt_load(&e, e.version, &n));
    STM_ASSERT_EQ(n, 300u);
    kt_end(&e);
}

/* The retry of such a commit, once it can free that node, frees again the
 * three the first one freed: the old tree goes whole, and one tree stays. */
STM_TEST(ks_tree_retry_frees_what_the_failed_commit_had_freed)
{
    kt_env e;
    kt_nodes v;
    kt_begin(&e, "kt_refree", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    for (uint64_t ds = 1; ds <= 300; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &v);
    STM_ASSERT_EQ(v.n, 4u);
    const uint64_t live = kt_live_nodes(&e);
    STM_ASSERT_OK(stm_bootstrap_free(e.boot, v.p[1], STM_BOOTSTRAP_NODE_BLOCKS,
                                     e.gen));
    STM_ASSERT_OK(kt_add(e.ks, 301));
    STM_ASSERT_ERR(kt_commit(&e), STM_EINVAL);

    /* The sweep takes that part, and a reserve brings it back: the unit is
     * the old tree's again, whole. */
    uint64_t x = 0;
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, e.gen));
    STM_ASSERT_OK(stm_bootstrap_reserve(e.boot, STM_BOOTSTRAP_NODE_BLOCKS,
                                        v.p[1], &x));
    STM_ASSERT_EQ(x, v.p[1]);
    STM_ASSERT_OK(kt_commit(&e));
    kt_reads_back(&e, 1, 1, 301);
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    STM_ASSERT_EQ(kt_held(&e, &v), 0u);
    STM_ASSERT_EQ(kt_live_nodes(&e), live);
    kt_end(&e);
}

/* A commit the bootstrap pool has no room for keeps the root it had and
 * gives back every node it took; the next one, with room, lands. */
STM_TEST(ks_tree_commit_out_of_space_keeps_the_old_root)
{
    kt_env e;
    kt_nodes v;
    kt_begin(&e, "kt_enospc", TEST_DEVICE_BYTES, TEST_BOOTSTRAP_BYTES);
    for (uint64_t ds = 1; ds <= 300; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    uint64_t root = e.root;
    uint8_t csum[32];
    memcpy(csum, e.csum, 32);
    kt_marked(e.ks, &v);

    /* Take every free unit, then give two back: a tree needs four. */
    uint64_t took[128];
    size_t n = 0;
    while (n < 128u && stm_bootstrap_reserve(e.boot, STM_BOOTSTRAP_UNIT_BLOCKS,
                                             0, &took[n]) == STM_OK)
        n++;
    STM_ASSERT(n > 2u && n < 128u);
    for (int i = 0; i < 2; i++)
        STM_ASSERT_OK(stm_bootstrap_free(e.boot, took[--n],
                                         STM_BOOTSTRAP_UNIT_BLOCKS, e.gen));
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));

    STM_ASSERT_OK(kt_add(e.ks, 301));
    STM_ASSERT_ERR(kt_commit(&e), STM_ENOSPC);
    uint64_t r2 = 0;
    uint8_t c2[32];
    STM_ASSERT_OK(stm_keyschema_get_root(e.ks, &r2, c2));
    STM_ASSERT_EQ(r2, root);
    STM_ASSERT_MEM_EQ(c2, csum, 32);
    STM_ASSERT_EQ(kt_held(&e, &v), v.n);

    /* The two units it took are free again once a commit has swept. */
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    uint64_t x[2];
    for (int i = 0; i < 2; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(e.boot, STM_BOOTSTRAP_UNIT_BLOCKS,
                                            0, &x[i]));
    for (int i = 0; i < 2; i++)
        STM_ASSERT_OK(stm_bootstrap_free(e.boot, x[i],
                                         STM_BOOTSTRAP_UNIT_BLOCKS, e.gen));
    while (n > 0)
        STM_ASSERT_OK(stm_bootstrap_free(e.boot, took[--n],
                                         STM_BOOTSTRAP_UNIT_BLOCKS, e.gen));
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT(e.root != root);
    kt_reads_back(&e, 1, 1, 301);
    kt_end(&e);
}

/* The op that would take the tree past two levels refuses, not the commit
 * after it: filled with the largest entries to the first refusal, the
 * schema still commits and reads back. */
STM_TEST(ks_tree_full_refuses_the_add_not_the_commit)
{
    kt_env e;
    kt_begin(&e, "kt_full", UINT64_C(640) << 20, UINT64_C(450) << 20);
    static uint8_t w[STM_KEYSCHEMA_WRAPPED_MAX];
    char path[STM_KEYSCHEMA_CORVUS_PATH_MAX];
    memset(path, 'p', sizeof path);
    uint64_t bytes = 0, entry_max = 0, ds = 1;
    stm_status s = STM_OK;
    while (ds < 200000u) {
        s = stm_keyschema_insert_wrapped(e.ks, ds, 0, STM_KS_STATE_CURRENT,
                                           STM_KS_WRAPPER_CORVUS, w, sizeof w,
                                           path, sizeof path);
        if (s != STM_OK) break;
        ds++;
    }
    STM_ASSERT_ERR(s, STM_ENOSPC);
    size_t n = stm_keyschema_count(e.ks);
    STM_ASSERT_EQ(n, ds - 1u);
    stm_keyschema_store_bytes(e.ks, &bytes, &entry_max);
    STM_ASSERT_EQ(bytes, n * entry_max);
    /* Within a leaf in fifty of what two levels hold. */
    STM_ASSERT(bytes / STM_BTNODE_PAYLOAD_MAX >
               STM_BTREE_STORE_LEAVES_MAX(16u) * 49u / 50u);
    uint64_t old_id = 99;
    STM_ASSERT_ERR(stm_keyschema_rotate(e.ks, 1, 1, STM_KS_WRAPPER_CORVUS, w,
                                          sizeof w, path, sizeof path,
                                          &old_id), STM_ENOSPC);
    STM_ASSERT_EQ(old_id, 99u);
    /* One of the same size in another's place takes no room. */
    w[0] = 1u;
    STM_ASSERT_OK(stm_keyschema_insert_wrapped(e.ks, 1, 0, STM_KS_STATE_CURRENT,
                                                 STM_KS_WRAPPER_CORVUS, w,
                                                 sizeof w, path, sizeof path));
    STM_ASSERT_EQ(stm_keyschema_count(e.ks), n);
    STM_ASSERT_OK(kt_commit(&e));
    size_t back = 0;
    STM_ASSERT_OK(kt_load(&e, STM_UB_KEY_SCHEMA_VERSION_TREE, &back));
    STM_ASSERT_EQ(back, n);
    kt_end(&e);
}

/* ------------------------------------------------------------------ */
/* Through sync: the uberblock's header, and the keys after a mount.    */
/* ------------------------------------------------------------------ */

static stm_hybrid_keys g_kt_wk;

typedef struct { stm_bdev *d; stm_pool *p; stm_alloc *a; stm_sync *s; } kt_pool;

/* What an open refused here leaves is NULL, not the handle of the pool the
 * caller closed before: an assertion that fails does not end its test. */
static void kt_pool_open(kt_pool *k, bool fresh)
{
    memset(k, 0, sizeof *k);
    k->d = kt_open(TEST_DEVICE_BYTES);
    const stm_bdev_caps *caps = stm_bdev_caps_of(k->d);
    stm_pool_open_opts o;
    memset(&o, 0, sizeof o);
    memcpy(o.pool_uuid, KT_POOL, sizeof o.pool_uuid);
    o.device_count = 1;
    memcpy(o.devices[0].uuid, KT_DEV, sizeof o.devices[0].uuid);
    o.devices[0].size_bytes = caps->size_bytes;
    o.devices[0].role       = STM_DEV_ROLE_DATA;
    o.devices[0].class_     = STM_DEV_CLASS_SSD;
    o.devices[0].state      = STM_DEV_STATE_ONLINE;
    o.devices[0].bdev       = k->d;
    STM_ASSERT_OK(stm_pool_open(&o, &k->p));
    if (fresh) {
        STM_ASSERT_OK(stm_alloc_create(k->d, KT_POOL, KT_DEV,
                                         TEST_BOOTSTRAP_BYTES, &k->a));
        STM_ASSERT_OK(stm_sync_create(k->p, k->a, &g_kt_wk, NULL, &k->s));
    } else {
        STM_ASSERT_OK(stm_alloc_open_blank(k->d, &k->a));
        STM_ASSERT_OK(stm_sync_open(k->p, k->a, &g_kt_wk, NULL, NULL, &k->s));
    }
}

static void kt_pool_close(kt_pool *k)
{
    stm_sync_close(k->s);
    stm_alloc_close(k->a);
    stm_pool_close(k->p);
    stm_bdev_close(k->d);
}

/* The schema version of the newest uberblock on the device. */
static uint32_t kt_disk_version(void)
{
    stm_bdev *d = kt_open(TEST_DEVICE_BYTES);
    static stm_uberblock ub;
    uint32_t label = 0, slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &label, &slot));
    stm_ub_key_schema_hdr h;
    memset(&h, 0, sizeof h);
    STM_ASSERT_OK(stm_ub_key_schema_unpack(ub.ub_key_schema, &h));
    stm_bdev_close(d);
    return h.ks_version;
}

#define KT_N  257u            /* prime, so the steps below visit each once */

/* 257 datasets added out of order, some rotated, most destroyed: after
 * each mount every key is the one that was made, and the header a build
 * that knows only version 1 would read says 2 exactly while the tree has
 * an internal root. */
STM_TEST(sync_keys_past_a_leaf_survive_mounts_both_ways)
{
    make_tmp("kt_sync");
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_hybrid_keygen(g_kt_wk.pk, g_kt_wk.sk));
    static uint8_t dek[KT_N][32];
    static uint8_t rot[KT_N][32];
    kt_pool k;
    kt_pool_open(&k, true);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION);

    kt_pool_open(&k, false);
    for (uint64_t i = 0; i < KT_N; i++) {
        uint64_t j = (i * 100u) % KT_N, kid = 9;
        STM_ASSERT_OK(stm_sync_add_dataset_key(k.s, 10u + j, &g_kt_wk, NULL,
                                                 &kid));
        STM_ASSERT_EQ(kid, 0u);
        STM_ASSERT_OK(stm_sync_get_dek(k.s, 10u + j, 0, dek[j]));
    }
    for (uint64_t j = 0; j < KT_N; j += 16u) {
        uint64_t nid = 0, oid = 9;
        STM_ASSERT_OK(stm_sync_rotate_dataset_key(k.s, 10u + j, &g_kt_wk, NULL,
                                                    &nid, &oid));
        STM_ASSERT_EQ(nid, 1u);
        STM_ASSERT_EQ(oid, 0u);
        STM_ASSERT_OK(stm_sync_get_dek(k.s, 10u + j, 1, rot[j]));
    }
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION_TREE);

    uint8_t got[32];
    for (int round = 0; round < 3; round++) {
        kt_pool_open(&k, false);
        for (uint64_t j = 0; j < KT_N; j++) {
            STM_ASSERT_OK(stm_sync_get_dek(k.s, 10u + j, 0, got));
            STM_ASSERT_MEM_EQ(got, dek[j], 32);
            if (j % 16u) {
                STM_ASSERT(stm_sync_get_dek(k.s, 10u + j, 1, got) != STM_OK);
                continue;
            }
            STM_ASSERT_OK(stm_sync_get_dek(k.s, 10u + j, 1, got));
            STM_ASSERT_MEM_EQ(got, rot[j], 32);
        }
        STM_ASSERT(stm_sync_get_dek(k.s, 9, 0, got) != STM_OK);
        STM_ASSERT(stm_sync_get_dek(k.s, 10u + KT_N, 0, got) != STM_OK);
        /* Each commit writes other trees over what the mount's reconcile
         * and earlier commits freed: a schema node it took would not read
         * at the next mount. */
        for (int c = 0; c < 4; c++) STM_ASSERT_OK(stm_sync_commit(k.s));
        kt_pool_close(&k);
        STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION_TREE);
    }

    kt_pool_open(&k, false);
    for (uint64_t j = 0; j < KT_N; j++) {
        size_t gone = 0;
        if (j % 8u == 0) continue;
        STM_ASSERT_OK(stm_sync_purge_dataset_keys(k.s, 10u + j, &gone));
        STM_ASSERT_EQ(gone, 1u);
    }
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION);

    kt_pool_open(&k, false);
    for (uint64_t j = 0; j < KT_N; j++) {
        stm_status s = stm_sync_get_dek(k.s, 10u + j, 0, got);
        if (j % 8u) { STM_ASSERT(s != STM_OK); continue; }
        STM_ASSERT_OK(s);
        STM_ASSERT_MEM_EQ(got, dek[j], 32);
    }
    kt_pool_close(&k);
    unlink(g_tmp_path);
}

/* Zero every copy of the newest uberblock: the device a crash just before
 * it left. */
static void kt_drop_newest(void)
{
    stm_bdev *d = kt_open(TEST_DEVICE_BYTES);
    static stm_uberblock ub;
    static const uint8_t zero[STM_UB_SIZE];
    uint32_t label = 0, slot = 0;
    uint64_t lo[STM_LABELS_PER_DEVICE], off = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &label, &slot));
    STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
    for (size_t i = 0; i < STM_LABELS_PER_DEVICE; i++) {
        STM_ASSERT_OK(stm_ub_slot_offset(lo[i], slot, &off));
        STM_ASSERT_OK(stm_bdev_write(d, off, zero, sizeof zero));
    }
    STM_ASSERT_OK(stm_bdev_fsync(d));
    stm_bdev_close(d);
}

static void kt_sync_add(stm_sync *s, uint64_t first, uint64_t n)
{
    for (uint64_t i = 0; i < n; i++) {
        uint64_t kid = 9;
        STM_ASSERT_OK(stm_sync_add_dataset_key(s, first + i, &g_kt_wk, NULL,
                                                 &kid));
    }
}

/* A commit writes two uberblocks and an open one: its reservation and the
 * open's claim name the schema that was, under that schema's version. A
 * crash can leave either newest, on both sides of the change of version. */
STM_TEST(sync_each_uberblock_names_its_schemas_own_version)
{
    make_tmp("kt_crash");
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_hybrid_keygen(g_kt_wk.pk, g_kt_wk.sk));
    uint8_t dek[32];
    kt_pool k;
    kt_pool_open(&k, true);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_sync_add(k.s, 10, 200);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION_TREE);

    /* The reservation of the commit that grew it: one leaf. */
    kt_drop_newest();
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION);
    kt_pool_open(&k, false);
    STM_ASSERT(stm_sync_get_dek(k.s, 10, 0, dek) != STM_OK);
    kt_sync_add(k.s, 10, 200);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    /* The reservation of the commit after that one, in the same session. */
    kt_sync_add(k.s, 500, 1);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    kt_drop_newest();
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION_TREE);
    kt_pool_open(&k, false);
    STM_ASSERT_OK(stm_sync_get_dek(k.s, 209, 0, dek));
    STM_ASSERT(stm_sync_get_dek(k.s, 500, 0, dek) != STM_OK);
    kt_pool_close(&k);

    /* The claim of an open that wrote nothing else: the tree. */
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION_TREE);
    kt_pool_open(&k, false);
    kt_pool_close(&k);
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION_TREE);

    /* The reservation of the commit that shrank it: the tree. */
    kt_pool_open(&k, false);
    for (uint64_t i = 1; i < 200; i++) {
        size_t gone = 0;
        STM_ASSERT_OK(stm_sync_purge_dataset_keys(k.s, 10u + i, &gone));
        STM_ASSERT_EQ(gone, 1u);
    }
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION);
    kt_drop_newest();
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION_TREE);
    kt_pool_open(&k, false);
    for (uint64_t i = 0; i < 200; i++)
        STM_ASSERT_OK(stm_sync_get_dek(k.s, 10u + i, 0, dek));
    /* And of the commit after the one that shrinks it: one leaf. */
    for (uint64_t i = 1; i < 200; i++) {
        size_t gone = 0;
        STM_ASSERT_OK(stm_sync_purge_dataset_keys(k.s, 10u + i, &gone));
        STM_ASSERT_EQ(gone, 1u);
    }
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_sync_add(k.s, 500, 1);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    kt_drop_newest();
    STM_ASSERT_EQ(kt_disk_version(), STM_UB_KEY_SCHEMA_VERSION);
    kt_pool_open(&k, false);
    STM_ASSERT_OK(stm_sync_get_dek(k.s, 10, 0, dek));
    STM_ASSERT(stm_sync_get_dek(k.s, 11, 0, dek) != STM_OK);
    STM_ASSERT(stm_sync_get_dek(k.s, 500, 0, dek) != STM_OK);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    unlink(g_tmp_path);
}

/* The keys 10 to 129 are there, or are not. */
static void kt_expect(stm_sync *s, bool there)
{
    uint8_t dek[32];
    for (uint64_t ds = 10; ds < 130; ds++)
        STM_ASSERT_EQ(stm_sync_get_dek(s, ds, 0, dek) == STM_OK, there);
}

/* The commit that changes the schema's shape, failed at each of its writes
 * and flushes in turn, then made again in the same session: the pool holds
 * the new schema; and the uberblock before the last names the old one,
 * under its own version, whichever try wrote it. A dataset made in the same
 * session puts writes between the schema's and the reservation, where a
 * failure leaves the schema in its new shape and no reservation to repeat. */
static void kt_fail_at_each_write(bool grow)
{
    const uint32_t was = grow ? STM_UB_KEY_SCHEMA_VERSION
                              : STM_UB_KEY_SCHEMA_VERSION_TREE;
    const uint32_t is  = grow ? STM_UB_KEY_SCHEMA_VERSION_TREE
                              : STM_UB_KEY_SCHEMA_VERSION;
    uint32_t retried = 0, failed = 0, lost = 0;
    bool fired = true;
    for (int64_t at = 1; fired; at++) {
        STM_ASSERT(at < 200);
        if (at >= 200) return;
        kt_pool k;
        kt_pool_open(&k, false);
        kt_expect(k.s, !grow);
        if (grow) kt_sync_add(k.s, 10, 120);
        for (uint64_t ds = 10; !grow && ds < 130; ds++) {
            size_t gone = 0;
            STM_ASSERT_OK(stm_sync_purge_dataset_keys(k.s, ds, &gone));
        }
        uint64_t child = 0;
        STM_ASSERT_OK(stm_dataset_create_child(stm_sync_dataset_index(k.s), 1,
                                               "beside", &child));
        stm_bdev_inject_fail_after(k.d, at);
        stm_status s = stm_sync_commit(k.s);
        fired = stm_bdev_inject_fired_count(k.d) != 0;
        stm_bdev_inject_fail_after(k.d, 0);
        if (s != STM_OK) {
            STM_ASSERT(fired);
            failed++;
            s = stm_sync_commit(k.s);
            if (s == STM_EIO) {         /* the barrier failed: OPEN-BUGS (ev) */
                lost++;
                stm_bdev_flush_loss_known(k.d);
                s = stm_sync_commit(k.s);
            }
            STM_ASSERT_OK(s);
            if (s == STM_OK) retried++;
        }
        kt_pool_close(&k);
        if (s != STM_OK) continue;      /* the next open reads what it left */

        STM_ASSERT_EQ(kt_disk_version(), is);
        kt_pool_open(&k, false);
        kt_expect(k.s, grow);
        kt_pool_close(&k);
        kt_drop_newest();               /* that open's claim */
        kt_drop_newest();               /* the commit */
        STM_ASSERT_EQ(kt_disk_version(), was);
    }
    printf("  info: %s: %u failed, %u retried\n", grow ? "grown" : "shrunk",
           failed, retried);
    STM_ASSERT_EQ(retried, failed);
    STM_ASSERT_EQ(lost, 1u);
    STM_ASSERT(failed > 8u);
}

STM_TEST(sync_a_retried_commit_that_changes_the_shape_names_each_schema_right)
{
    make_tmp("kt_retry");
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_hybrid_keygen(g_kt_wk.pk, g_kt_wk.sk));
    kt_pool k;
    kt_pool_open(&k, true);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    kt_fail_at_each_write(true);

    kt_pool_open(&k, false);
    kt_sync_add(k.s, 10, 120);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    kt_fail_at_each_write(false);
    unlink(g_tmp_path);
}

/* ------------------------------------------------------------------ */
/* Through the filesystem.                                              */
/* ------------------------------------------------------------------ */

#define KT_DATASETS  180u

/* A pool takes 180 datasets, each with a file under its own key, and the
 * files read after two mounts. */
STM_TEST(fs_takes_more_datasets_than_one_leaf_of_keys)
{
    make_tmp("kt_fs");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes    = UINT64_C(256) << 20;
    fopts.bootstrap_size_bytes = UINT64_C(128) << 20;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));

    static uint64_t ds[KT_DATASETS], ino[KT_DATASETS];
    char text[64];
    for (uint32_t i = 0; i < KT_DATASETS; i++) {
        snprintf(text, sizeof text, "d%u", i);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1, text, &ds[i]));
        uint64_t root = 0;
        STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ds[i], 0755u, 0, 0, &root));
        STM_ASSERT_OK(stm_fs_create_file(fs, ds[i], root,
                                         (const uint8_t *)"f", 1,
                                         0644u, 0, 0, &ino[i]));
        snprintf(text, sizeof text, "the file of dataset %u", i);
        STM_ASSERT_OK(stm_fs_write(fs, ds[i], ino[i], 0, text, sizeof text));
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));

    for (int round = 0; round < 2; round++) {
        fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        for (uint32_t i = 0; i < KT_DATASETS; i++) {
            char got[64];
            size_t n = 0;
            snprintf(text, sizeof text, "the file of dataset %u", i);
            STM_ASSERT_OK(stm_fs_read(fs, ds[i], ino[i], 0, got, sizeof got,
                                        &n));
            STM_ASSERT_EQ(n, sizeof got);
            STM_ASSERT(strcmp(got, text) == 0);
        }
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
}

STM_TEST_MAIN("keyschema_tree")
