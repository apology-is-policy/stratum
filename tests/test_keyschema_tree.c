/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The key schema on the disk: the one tree in the clear (tree_image.h), alone
 * and through a pool's mounts, with more keys than a node holds.
 */
#include "tharness.h"
#include "test_cx.h"
#include "test_fs_common.h"

#include <stratum/alloc.h>
#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/fs.h>
#include <stratum/keyschema.h>
#include <stratum/pool.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/tree_image.h>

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
    stm_bdev           *d;
    stm_alloc          *a;
    stm_bootstrap      *boot;
    stm_keyschema      *ks;
    uint64_t            gen;
    stm_tree_image_root root;       /* the last kt_commit's */
} kt_env;

static void kt_begin(kt_env *e, const char *tag)
{
    memset(e, 0, sizeof *e);
    make_tmp(tag);
    STM_ASSERT_OK(stm_crypto_init());
    e->d = kt_open(TEST_DEVICE_BYTES);
    STM_ASSERT_OK(stm_alloc_create(e->d, KT_POOL, KT_DEV, TEST_BOOTSTRAP_BYTES,
                                   &e->a));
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

/* The most keys one dataset has, wherever it stands among the others. */
STM_TEST(ks_most_of_one_counts_a_datasets_keys)
{
    static const uint64_t more[4][3] = { { 0, 0, 0 }, { 3, 0, 1 }, { 0, 4, 2 }, { 1, 0, 5 } };
    uint8_t w[KT_WRAPPED];
    kt_env e;
    kt_begin(&e, "kt_most");
    STM_ASSERT_EQ(stm_keyschema_most_of_one(e.ks), (size_t)0);
    for (uint64_t ds = 1; ds <= 3u; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    uint64_t has[3] = { 1, 1, 1 };
    for (size_t k = 0; k < 4u; k++) {
        uint64_t most = 0;
        for (uint64_t i = 0; i < 3u; i++) {
            for (uint64_t n = 0; n < more[k][i]; n++) {
                uint64_t old = 0;
                kt_blob(i + 1u, has[i], w, sizeof w);
                STM_ASSERT_OK(stm_keyschema_rotate(e.ks, i + 1u, has[i]++,
                                                   STM_KS_WRAPPER_PASSPHRASE, w,
                                                   sizeof w, NULL, 0, &old));
            }
            if (has[i] > most) most = has[i];
        }
        STM_ASSERT_EQ(stm_keyschema_most_of_one(e.ks), (size_t)most);
    }
    kt_end(&e);
}

/* A commit of the schema alone; when it lands, every entry is compared with the
 * tree. */
static stm_status kt_commit(kt_env *e)
{
    stm_tree_image_root r;
    bool same = false;
    stm_status s = stm_keyschema_flush(e->ks, ++e->gen, &r);
    if (s != STM_OK) return s;
    STM_ASSERT_OK(stm_bootstrap_commit(e->boot, e->gen));
    STM_ASSERT_OK(stm_keyschema_finalize(e->ks));
    STM_ASSERT_OK(stm_keyschema_check(e->ks, &same));
    STM_ASSERT_TRUE(same);
    e->root = r;
    return STM_OK;
}

typedef struct { uint64_t p[4096]; size_t n; bool bad; } kt_nodes;

static void kt_mark(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    kt_nodes *v = ctx;
    if (nblocks != STM_BOOTSTRAP_NODE_BLOCKS) v->bad = true;
    for (size_t i = 0; i < v->n; i++)
        if (v->p[i] == paddr) v->bad = true;
    if (v->n < 4096u) v->p[v->n++] = paddr;
}

/* Every node a reconcile would keep, each once. */
static void kt_marked(stm_keyschema *ks, kt_nodes *out)
{
    memset(out, 0, sizeof *out);
    STM_ASSERT_OK(stm_keyschema_reconcile_mark(ks, kt_mark, out));
    STM_ASSERT(!out->bad);
}

static bool kt_among(const kt_nodes *v, uint64_t paddr)
{
    for (size_t i = 0; i < v->n; i++)
        if (v->p[i] == paddr) return true;
    return false;
}

static bool kt_is_held(kt_env *e, uint64_t paddr)
{
    bool h = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(e->boot, paddr, &h));
    return h;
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
    STM_ASSERT_OK(stm_keyschema_create(e->d, e->boot, &k2));
    STM_ASSERT_OK(stm_keyschema_load(k2, &e->root));
    kt_seq q = { .next = first, .step = step };
    STM_ASSERT_OK(stm_keyschema_iter(k2, kt_seq_cb, &q));
    STM_ASSERT(!q.bad);
    STM_ASSERT_EQ(q.n, n);
    STM_ASSERT_EQ(stm_keyschema_count(k2), n);
    stm_tree_image_size z1, z2;
    STM_ASSERT_OK(stm_keyschema_measure(e->ks, &z1));
    STM_ASSERT_OK(stm_keyschema_measure(k2, &z2));
    STM_ASSERT_TRUE(z1.records == n && z2.records == n);
    STM_ASSERT_TRUE(z1.due == 0u && z2.due == 0u && !z2.all);
    STM_ASSERT_EQ(z1.debt.leaves, z2.debt.leaves);
    STM_ASSERT_EQ(z1.debt.internal, z2.debt.internal);
    /* The loaded handle keeps the nodes the committing one does. */
    kt_nodes n1, n2;
    kt_marked(e->ks, &n1);
    kt_marked(k2, &n2);
    STM_ASSERT_EQ(n1.n, n2.n);
    for (size_t i = 0; i < n1.n; i++) STM_ASSERT(kt_among(&n2, n1.p[i]));
    stm_keyschema_close(k2);
}

static stm_status kt_load(kt_env *e, size_t *out_count)
{
    stm_keyschema *k2 = NULL;
    STM_ASSERT_OK(stm_keyschema_create(e->d, e->boot, &k2));
    stm_status s = stm_keyschema_load(k2, &e->root);
    *out_count = stm_keyschema_count(k2);
    stm_keyschema_close(k2);
    return s;
}

/* Grown past a node and shrunk back: what a reconcile keeps and what the next
 * commit frees follow the tree. */
STM_TEST(ks_tree_grows_past_a_node_and_back)
{
    kt_env e;
    kt_begin(&e, "kt_grow");
    static kt_nodes one, tree, small;

    STM_ASSERT_OK(kt_commit(&e));           /* no key at all */
    kt_reads_back(&e, 1, 1, 0);
    for (uint64_t ds = 1; ds <= 5; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &one);
    STM_ASSERT_EQ(one.n, 1u);
    STM_ASSERT_EQ(one.p[0], e.root.paddr);
    kt_reads_back(&e, 1, 1, 5);

    /* Added from the top down, so each goes in front of the last. */
    for (uint64_t ds = 300; ds > 5; ds--) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &tree);
    /* 1224 bytes an entry, 13 to a node. */
    STM_ASSERT(tree.n > 23u && tree.n < 60u);
    for (size_t i = 0; i < tree.n; i++) STM_ASSERT(kt_is_held(&e, tree.p[i]));
    kt_reads_back(&e, 1, 1, 300);

    for (uint64_t ds = 1; ds <= 300; ds++) {
        size_t gone = 0;
        if (ds % 10u == 0) continue;
        STM_ASSERT_OK(stm_keyschema_purge_dataset(e.ks, ds, &gone));
        STM_ASSERT_EQ(gone, 1u);
    }
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &small);
    STM_ASSERT(small.n < tree.n);
    kt_reads_back(&e, 10, 10, 30);

    /* The commit after the one that dropped them sweeps every node. */
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    STM_ASSERT(!kt_is_held(&e, one.p[0]) || kt_among(&small, one.p[0]));
    for (size_t i = 0; i < tree.n; i++)
        STM_ASSERT_EQ(kt_is_held(&e, tree.p[i]), kt_among(&small, tree.p[i]));
    for (size_t i = 0; i < small.n; i++) STM_ASSERT(kt_is_held(&e, small.p[i]));
    kt_end(&e);
}

/* What one dataset has in the schema: each key's state and wrapper. */
typedef struct { uint64_t ds; char text[64]; } kt_state;

static int kt_state_cb(uint64_t ds, uint64_t kid, stm_keyschema_state st,
                       stm_keyschema_wrapper wr, const void *w, size_t len,
                       void *ctx)
{
    kt_state *q = ctx;
    size_t at = strlen(q->text);
    if (ds == q->ds)
        snprintf(q->text + at, sizeof q->text - at, "%u%c%u:%u ", (unsigned)kid,
                 "?crp"[st], (unsigned)wr,
                 len ? (unsigned)((const uint8_t *)w)[len - 1u] : 999u);
    return 0;
}

/* Each kind of change alone in its commit, after which every entry is compared
 * with the tree, and what a mount would find is read. A rotation changes two
 * entries. What is refused writes nothing. */
STM_TEST(ks_tree_every_change_reaches_the_tree)
{
    static const char path[] = "pool/home";
    kt_env e;
    kt_begin(&e, "kt_touch");
    /* Neighbours, so that a change is not alone in its node. */
    for (uint64_t ds = 1; ds <= 40; ds++) STM_ASSERT_OK(kt_add(e.ks, 100u + ds));
    STM_ASSERT_OK(kt_commit(&e));
    uint8_t w[1] = { 0 };
    uint64_t old_id = 0;
    size_t gone = 0;
    bool more = true;
    for (uint32_t step = 0; more; step++) {
        stm_status s = STM_OK, want = STM_OK;
        const char *then = "";
        bool writes = true;
        w[0] = (uint8_t)(step + 1u);
        switch (step) {
        case 0:  s = stm_keyschema_insert_wrapped(e.ks, 7, 0, STM_KS_STATE_CURRENT,
                         STM_KS_WRAPPER_JANUS, w, 1, NULL, 0);
                 then = "0c2:1 "; break;
        case 1:  s = stm_keyschema_insert_wrapped(e.ks, 7, 0, STM_KS_STATE_CURRENT,
                         STM_KS_WRAPPER_CORVUS, w, 1, path, sizeof path - 1u);
                 then = "0c3:2 "; break;
        case 2:  s = stm_keyschema_rotate(e.ks, 7, 1, STM_KS_WRAPPER_PASSPHRASE,
                         w, 1, NULL, 0, &old_id);
                 then = "0r3:2 1c1:3 "; break;
        case 3:  s = stm_keyschema_rotate(e.ks, 7, 2, STM_KS_WRAPPER_CORVUS, w, 1,
                         path, sizeof path - 1u, &old_id);
                 then = "0r3:2 1r1:3 2c3:4 "; break;
        case 4:  s = stm_keyschema_mark_pruning(e.ks, 7, 0);
                 then = "0p3:2 1r1:3 2c3:4 "; break;
        case 5:  s = stm_keyschema_prune(e.ks, 7, 0);
                 then = "1r1:3 2c3:4 "; break;
        /* Refused: a key id that is not the next, a key that is not retired, one
         * not marked, one that is not there. */
        case 6:  s = stm_keyschema_rotate(e.ks, 7, 9, STM_KS_WRAPPER_JANUS, w, 1,
                         NULL, 0, &old_id);
                 want = STM_EINVAL; writes = false; then = "1r1:3 2c3:4 "; break;
        case 7:  s = stm_keyschema_mark_pruning(e.ks, 7, 2);
                 want = STM_EINVAL; writes = false; then = "1r1:3 2c3:4 "; break;
        case 8:  s = stm_keyschema_prune(e.ks, 7, 1);
                 want = STM_EINVAL; writes = false; then = "1r1:3 2c3:4 "; break;
        case 9:  s = stm_keyschema_prune(e.ks, 8, 0);
                 want = STM_ENOENT; writes = false; then = "1r1:3 2c3:4 "; break;
        case 10: s = stm_keyschema_purge_dataset(e.ks, 8, &gone);
                 writes = false; then = "1r1:3 2c3:4 "; break;
        case 11: s = stm_keyschema_purge_dataset(e.ks, 7, &gone); break;
        default: writes = more = false; break;
        }
        if (s != want) printf("  info: step %u\n", step);
        STM_ASSERT_EQ(s, want);
        const uint64_t was = e.root.paddr;
        STM_ASSERT_OK(kt_commit(&e));
        if ((e.root.paddr != was) != writes) printf("  info: step %u\n", step);
        STM_ASSERT_EQ(e.root.paddr != was, writes);
        stm_keyschema *k2 = NULL;
        kt_state got = { .ds = 7 };
        STM_ASSERT_OK(stm_keyschema_create(e.d, e.boot, &k2));
        STM_ASSERT_OK(stm_keyschema_load(k2, &e.root));
        STM_ASSERT_OK(stm_keyschema_iter(k2, kt_state_cb, &got));
        if (strcmp(got.text, then) != 0)
            printf("  info: step %u: \"%s\", not \"%s\"\n", step, got.text, then);
        STM_ASSERT(strcmp(got.text, then) == 0);
        if (step == 1u || step == 2u) {
            char p[STM_KEYSCHEMA_CORVUS_PATH_MAX] = { 0 };
            size_t n = 0;
            STM_ASSERT_OK(stm_keyschema_get_corvus_path(k2, 7, 0, p, sizeof p, &n));
            STM_ASSERT_EQ(n, sizeof path - 1u);
            STM_ASSERT_MEM_EQ(p, path, sizeof path - 1u);
        }
        STM_ASSERT_EQ(stm_keyschema_count(k2), stm_keyschema_count(e.ks));
        stm_keyschema_close(k2);
    }
    STM_ASSERT_EQ(old_id, 1u);
    kt_end(&e);
}

static void kt_node_io(kt_env *e, uint64_t paddr, uint8_t *buf, bool write)
{
    uint64_t off = stm_paddr_offset(paddr) * (uint64_t)STM_UB_SIZE;
    STM_ASSERT_OK(write
        ? stm_bdev_write(e->d, off, buf, STM_BTREE_ENGINE_NODE_SIZE)
        : stm_bdev_read(e->d, off, buf, STM_BTREE_ENGINE_NODE_SIZE));
}

/* A changed byte in any node, its trailing csum included, and a sound leaf
 * standing in another's place are each refused. */
STM_TEST(ks_tree_refuses_a_damaged_or_misplaced_node)
{
    kt_env e;
    static kt_nodes v;
    size_t n = 0;
    kt_begin(&e, "kt_damage");
    for (uint64_t ds = 1; ds <= 100; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &v);
    STM_ASSERT(v.n > 8u);

    static uint8_t keep[STM_BTREE_ENGINE_NODE_SIZE], b[STM_BTREE_ENGINE_NODE_SIZE];
    const size_t at[] = { 0u, 5000u, sizeof b - 1u };
    for (size_t i = 0; i < v.n; i++) {
        kt_node_io(&e, v.p[i], keep, false);
        for (size_t k = 0; k < sizeof at / sizeof at[0]; k++) {
            memcpy(b, keep, sizeof b);
            b[at[k]] ^= 0x40u;
            kt_node_io(&e, v.p[i], b, true);
            STM_ASSERT_ERR(kt_load(&e, &n), STM_ECORRUPT);
            STM_ASSERT_EQ(n, 0u);
        }
        kt_node_io(&e, v.p[i], keep, true);
        STM_ASSERT_OK(kt_load(&e, &n));
        STM_ASSERT_EQ(n, 100u);
    }
    const size_t i0 = v.p[0] == e.root.paddr ? 1u : 0u;
    const size_t i1 = v.p[i0 + 1u] == e.root.paddr ? i0 + 2u : i0 + 1u;
    kt_node_io(&e, v.p[i0], keep, false);
    kt_node_io(&e, v.p[i1], b, false);
    kt_node_io(&e, v.p[i0], b, true);
    STM_ASSERT_ERR(kt_load(&e, &n), STM_ECORRUPT);
    kt_node_io(&e, v.p[i0], keep, true);
    STM_ASSERT_OK(kt_load(&e, &n));
    kt_end(&e);
}

/* A handle whose load was refused is as it was made and takes the right tree; one
 * that holds keys takes none. And the check of a schema reads its tree from the
 * device: with any node of it damaged it does not say yes. */
STM_TEST(ks_tree_a_handle_that_refused_takes_the_right_tree)
{
    kt_env e;
    static kt_nodes v;
    static uint8_t keep[STM_BTREE_ENGINE_NODE_SIZE], b[STM_BTREE_ENGINE_NODE_SIZE];
    stm_keyschema *k2 = NULL;
    kt_begin(&e, "kt_again");
    for (uint64_t ds = 1; ds <= 100; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    kt_marked(e.ks, &v);
    STM_ASSERT(v.n > 8u);
    STM_ASSERT_OK(stm_keyschema_create(e.d, e.boot, &k2));
    for (size_t i = 0; i < v.n; i++) {
        bool same = false;
        kt_node_io(&e, v.p[i], keep, false);
        memcpy(b, keep, sizeof b);
        b[5000] ^= 0x40u;
        kt_node_io(&e, v.p[i], b, true);
        STM_ASSERT_ERR(stm_keyschema_load(k2, &e.root), STM_ECORRUPT);
        STM_ASSERT_EQ(stm_keyschema_count(k2), 0u);
        STM_ASSERT_ERR(stm_keyschema_check(e.ks, &same), STM_ECORRUPT);
        kt_node_io(&e, v.p[i], keep, true);
        STM_ASSERT_OK(stm_keyschema_check(e.ks, &same));
        STM_ASSERT_TRUE(same);
    }
    STM_ASSERT_OK(stm_keyschema_load(k2, &e.root));
    STM_ASSERT_EQ(stm_keyschema_count(k2), 100u);
    STM_ASSERT_ERR(stm_keyschema_load(k2, &e.root), STM_EINVAL);
    STM_ASSERT_EQ(stm_keyschema_count(k2), 100u);
    stm_keyschema_close(k2);
    kt_end(&e);
}

/* A commit the bootstrap pool has no room for leaves the tree it had, and gives
 * back what it took; the next one, with room, lands. */
STM_TEST(ks_tree_commit_out_of_space_keeps_the_old_tree)
{
    kt_env e;
    static kt_nodes v;
    kt_begin(&e, "kt_enospc");
    for (uint64_t ds = 1; ds <= 300; ds++) STM_ASSERT_OK(kt_add(e.ks, ds));
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    kt_marked(e.ks, &v);

    /* Every free node taken but two: a change in ten leaves needs more. */
    static uint64_t took[8192];
    size_t n = 0;
    while (n < 8192u && stm_bootstrap_reserve(e.boot, STM_BOOTSTRAP_NODE_BLOCKS,
                                              0, &took[n]) == STM_OK)
        n++;
    STM_ASSERT(n > 2u && n < 8192u);
    for (int i = 0; i < 2; i++)
        STM_ASSERT_OK(stm_bootstrap_free(e.boot, took[--n],
                                         STM_BOOTSTRAP_NODE_BLOCKS, e.gen));
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));

    for (uint64_t ds = 1; ds <= 300; ds += 30) {
        size_t gone = 0;
        STM_ASSERT_OK(stm_keyschema_purge_dataset(e.ks, ds, &gone));
        STM_ASSERT_EQ(gone, 1u);
    }
    STM_ASSERT_ERR(kt_commit(&e), STM_ENOSPC);
    size_t back = 0;
    STM_ASSERT_OK(kt_load(&e, &back));
    STM_ASSERT_EQ(back, 300u);
    for (size_t i = 0; i < v.n; i++) STM_ASSERT(kt_is_held(&e, v.p[i]));

    /* The two it took are free again once a commit has swept. */
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    uint64_t x[2];
    for (int i = 0; i < 2; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(e.boot, STM_BOOTSTRAP_NODE_BLOCKS, 0,
                                            &x[i]));
    for (int i = 0; i < 2; i++)
        STM_ASSERT_OK(stm_bootstrap_free(e.boot, x[i], STM_BOOTSTRAP_NODE_BLOCKS,
                                         e.gen));
    while (n > 0)
        STM_ASSERT_OK(stm_bootstrap_free(e.boot, took[--n],
                                         STM_BOOTSTRAP_NODE_BLOCKS, e.gen));
    STM_ASSERT_OK(stm_bootstrap_commit(e.boot, ++e.gen));
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_OK(kt_load(&e, &back));
    STM_ASSERT_EQ(back, 290u);
    kt_end(&e);
}

/* The longest entries, more of them than two levels of nodes hold. */
STM_TEST(ks_tree_of_many_of_the_longest_entries)
{
    enum { MANY = 2600 };
    static uint8_t w[STM_KEYSCHEMA_WRAPPED_MAX];
    char path[STM_KEYSCHEMA_CORVUS_PATH_MAX];
    kt_env e;
    kt_begin(&e, "kt_many");
    memset(path, 'p', sizeof path);
    for (uint64_t ds = 1; ds <= MANY; ds++) {
        kt_blob(ds, 0, w, sizeof w);
        STM_ASSERT_OK(stm_keyschema_insert_wrapped(e.ks, ds, 0,
                          STM_KS_STATE_CURRENT, STM_KS_WRAPPER_CORVUS, w,
                          sizeof w, path, sizeof path));
    }
    const stm_tree_image_claim none = {0};
    stm_tree_image_size z, after;
    STM_ASSERT_OK(stm_keyschema_measure(e.ks, &z));
    STM_ASSERT_EQ(z.records, MANY);
    const uint64_t most = stm_tree_image_size_bound(&z, &none);
    (void)stm_tree_image_size_after(&z, &none, &after);
    STM_ASSERT_OK(kt_commit(&e));
    STM_ASSERT_OK(stm_keyschema_measure(e.ks, &z));
    stm_test_info("%llu nodes written of at most %llu",
                  (unsigned long long)z.last_nodes, (unsigned long long)most);
    STM_ASSERT_TRUE(z.last_nodes <= most);
    STM_ASSERT_TRUE(z.debt.leaves + z.debt.internal <=
                    after.debt.leaves + after.debt.internal);
    stm_keyschema *k2 = NULL;
    STM_ASSERT_OK(stm_keyschema_create(e.d, e.boot, &k2));
    STM_ASSERT_OK(stm_keyschema_load(k2, &e.root));
    STM_ASSERT_EQ(stm_keyschema_count(k2), (size_t)MANY);
    for (uint64_t ds = 1; ds <= MANY; ds += 7) {
        uint8_t got[STM_KEYSCHEMA_WRAPPED_MAX];
        size_t len = 0;
        kt_blob(ds, 0, w, sizeof w);
        STM_ASSERT_OK(stm_keyschema_lookup(k2, ds, 0, NULL, NULL, got, sizeof got,
                                             &len));
        STM_ASSERT_EQ(len, sizeof w);
        STM_ASSERT_MEM_EQ(got, w, sizeof w);
    }
    stm_keyschema_close(k2);
    kt_end(&e);
}

/* ---- A tree of one record that no schema wrote. ---- */

typedef struct { uint8_t val[1600]; size_t len; } kt_forged;

static stm_status kt_forged_record(void *owner, const uint8_t *key,
                                   const void **out, size_t *out_len)
{
    kt_forged *f = owner;
    (void)key;
    *out     = f->val;
    *out_len = f->len;
    return STM_OK;
}

static stm_status kt_forged_each(void *owner,
                                 stm_status (*put)(void *ctx, const uint8_t *key),
                                 void *ctx)
{
    static const uint8_t key[16] = { [7] = 3 };
    (void)owner;
    return put(ctx, key);
}

static uint64_t kt_forged_count(void *owner)
{
    (void)owner;
    return 1;
}

static const stm_tree_image_source KT_FORGED = {
    .key_len = 16, .record = kt_forged_record, .each = kt_forged_each,
    .count = kt_forged_count,
};

static stm_status kt_forge(kt_env *e, kt_forged *f, uint64_t id, size_t *out_count)
{
    static const uint8_t key[32] = { 0x4b, 0x53 };
    stm_tree_image im;
    stm_btree_crypt_ctx cx = { .plain = true };
    if (id == 0)            /* the schema's own number, but sealed */
        cx = (stm_btree_crypt_ctx){ .metadata_key = key, .mode = t_mode() };
    stm_tree_image_init(&im, &KT_FORGED, f,
                        id ? id : STM_TREE_IMAGE_ID_KEYSCHEMA);
    stm_tree_image_place(&im, e->boot, e->d, 0, &cx);
    STM_ASSERT_OK(stm_tree_image_flush(&im, ++e->gen, &e->root));
    STM_ASSERT_OK(stm_bootstrap_commit(e->boot, e->gen));
    STM_ASSERT_OK(stm_tree_image_finalize(&im));
    stm_tree_image_close(&im);
    return kt_load(e, out_count);
}

STM_TEST(ks_tree_refuses_what_is_no_entry)
{
    kt_env e;
    size_t n = 0;
    kt_begin(&e, "kt_forged");
    /* The state, the wrapper and the path's length; then the path, the blob. */
    kt_forged good = { .val = { [0] = STM_KS_STATE_RETIRED,
                                [2] = STM_KS_WRAPPER_CORVUS, [3] = 2,
                                [8] = 'p', [9] = 'q' }, .len = 10u + 1280u };
    STM_ASSERT_OK(kt_forge(&e, &good, STM_TREE_IMAGE_ID_KEYSCHEMA, &n));
    STM_ASSERT_EQ(n, 1u);
    for (uint32_t i = 0; i < 9u; i++) {
        kt_forged f = good;
        switch (i) {
        case 0: f.len = 7; break;                           /* no whole header */
        case 1: f.len = 9; break;                           /* nor whole path */
        case 2: f.val[0] = STM_KS_STATE_INVALID; break;
        case 3: f.val[0] = 4; break;
        case 4: f.val[2] = 4; break;
        case 5: f.val[2] = STM_KS_WRAPPER_JANUS; break;     /* a path, not its */
        case 6: f.val[3] = 0; f.len = 9; break;             /* corvus, no path */
        case 7: f.len++; break;                             /* a blob too long */
        default: f.len = 0; break;
        }
        stm_status s = kt_forge(&e, &f, STM_TREE_IMAGE_ID_KEYSCHEMA, &n);
        if (s != STM_ECORRUPT) printf("  info: case %u\n", i);
        STM_ASSERT_ERR(s, STM_ECORRUPT);
        STM_ASSERT_EQ(n, 0u);
    }
    /* A good entry in another tree's node, and one in a sealed node. */
    STM_ASSERT_ERR(kt_forge(&e, &good, STM_TREE_IMAGE_ID_REPAIR_LOG, &n),
                   STM_ECORRUPT);
    STM_ASSERT_ERR(kt_forge(&e, &good, 0, &n), STM_ECORRUPT);
    kt_end(&e);
}

/* ------------------------------------------------------------------ */
/* Through sync: the keys after a mount.                                 */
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
        STM_ASSERT_OK(stm_sync_create(k->p, k->a, &g_kt_wk, NULL, 0, &k->s));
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

#define KT_N  257u            /* prime, so the steps below visit each once */

/* 257 datasets added out of order, some rotated, most destroyed: after
 * each mount every key is the one that was made. */
STM_TEST(sync_keys_past_a_node_survive_mounts)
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
 * open's claim name the schema that was. A crash can leave either newest. */
STM_TEST(sync_each_uberblock_names_its_own_schema)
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

    /* The reservation of the commit that grew it: the old schema. */
    kt_drop_newest();
    kt_pool_open(&k, false);
    STM_ASSERT(stm_sync_get_dek(k.s, 10, 0, dek) != STM_OK);
    kt_sync_add(k.s, 10, 200);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    /* The reservation of the commit after that one, in the same session. */
    kt_sync_add(k.s, 500, 1);
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    kt_drop_newest();
    kt_pool_open(&k, false);
    STM_ASSERT_OK(stm_sync_get_dek(k.s, 209, 0, dek));
    STM_ASSERT(stm_sync_get_dek(k.s, 500, 0, dek) != STM_OK);
    kt_pool_close(&k);

    /* The claim of an open that wrote nothing else. */
    kt_pool_open(&k, false);
    kt_pool_close(&k);

    /* The reservation of the commit that shrank it: the large one. */
    kt_pool_open(&k, false);
    for (uint64_t i = 1; i < 200; i++) {
        size_t gone = 0;
        STM_ASSERT_OK(stm_sync_purge_dataset_keys(k.s, 10u + i, &gone));
        STM_ASSERT_EQ(gone, 1u);
    }
    STM_ASSERT_OK(stm_sync_commit(k.s));
    kt_pool_close(&k);
    kt_drop_newest();
    kt_pool_open(&k, false);
    for (uint64_t i = 0; i < 200; i++)
        STM_ASSERT_OK(stm_sync_get_dek(k.s, 10u + i, 0, dek));
    /* And of the commit after the one that shrinks it: the small one. */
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

/* A commit that changes most of the schema, failed at each of its writes and
 * flushes in turn, then made again in the same session: the pool holds the new
 * schema; and the uberblock before the last names the old one, whichever try
 * wrote it (the next round's open reads it). A dataset made in the same session
 * puts writes between the schema's and the reservation, where a failure leaves
 * the schema written and no reservation to repeat. */
static void kt_fail_at_each_write(bool grow)
{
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

            kt_pool_open(&k, false);
        kt_expect(k.s, grow);
        kt_pool_close(&k);
        kt_drop_newest();               /* that open's claim */
        kt_drop_newest();               /* the commit */
        }
    printf("  info: %s: %u failed, %u retried\n", grow ? "grown" : "shrunk",
           failed, retried);
    STM_ASSERT_EQ(retried, failed);
    STM_ASSERT_EQ(lost, 1u);
    STM_ASSERT(failed > 8u);
}

STM_TEST(sync_a_retried_commit_names_each_schema_right)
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
STM_TEST(fs_takes_more_datasets_than_one_node_of_keys)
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
