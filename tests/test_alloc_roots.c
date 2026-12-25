/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The allocator roots (alloc_roots.h): the records in memory, what a commit
 * puts on the device and a load takes from it, and a record that says nothing
 * sensible. How the image keeps up with its records, and what it does when a
 * read or a write fails, is test_tree_image.c.
 */
#include "tharness.h"
#include "test_cx.h"

#include <stratum/alloc_roots.h>
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/pool.h>
#include <stratum/super.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define AR_DEVICE_BYTES     (UINT64_C(16) * 1024u * 1024u)
#define AR_BOOTSTRAP_BYTES  (UINT64_C(8)  * 1024u * 1024u)

static const uint64_t AR_POOL[2] = { 0x1122334455667788ULL, 0x99aabbccddeeff00ULL };
static const uint64_t AR_DEV[2]  = { 0xdeadbeefcafebabeULL, 0x0123456789abcdefULL };
static const uint8_t  AR_KEY[32] = { 0x61, 0x72, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };

typedef struct {
    stm_bdev        *d;
    stm_bootstrap   *b;
    stm_alloc_roots *r;
    char             path[256];
} ar_env;

static void ar_open_key(ar_env *e, const uint8_t key[32])
{
    STM_ASSERT_OK(stm_alloc_roots_create(e->d, e->b, &e->r));
    STM_ASSERT_OK(stm_alloc_roots_set_crypt_ctx(e->r, T_CX(key, AR_POOL, AR_DEV)));
}

static void ar_new(ar_env *e, const char *tag)
{
    memset(e, 0, sizeof *e);
    snprintf(e->path, sizeof e->path, "%s/stm_v2_alloc_roots_%s_%d.bin",
             stm_test_dir(), tag, (int)getpid());
    unlink(e->path);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(e->path, &bo, &e->d));
    STM_ASSERT_OK(stm_bdev_resize(e->d, AR_DEVICE_BYTES));
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_bootstrap_create(e->d, AR_POOL, AR_DEV, AR_BOOTSTRAP_BYTES,
                                       &e->b));
    ar_open_key(e, AR_KEY);
}

/* Another handle over the same device, as the next mount has it. */
static void ar_again(ar_env *e, const uint8_t key[32])
{
    stm_alloc_roots_close(e->r);
    stm_bootstrap_close(e->b);
    stm_bdev_close(e->d);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(e->path, &bo, &e->d));
    STM_ASSERT_OK(stm_bootstrap_open(e->d, &e->b));
    ar_open_key(e, key);
}

static void ar_end(ar_env *e)
{
    stm_alloc_roots_close(e->r);
    stm_bootstrap_close(e->b);
    stm_bdev_close(e->d);
    unlink(e->path);
}

/* A root no pool owns: the index only records it. */
static stm_tree_image_root ar_tree(uint32_t i)
{
    stm_tree_image_root t = { .paddr = 0xf000u + 0x100u * i, .gen = 1u + i % 5u };
    for (size_t k = 0; k < sizeof t.csum; k++) t.csum[k] = (uint8_t)(i * 7u + k);
    return t;
}

static bool ar_same(const stm_tree_image_root *a, const stm_tree_image_root *b)
{
    return a->paddr == b->paddr && a->gen == b->gen &&
           memcmp(a->csum, b->csum, sizeof a->csum) == 0;
}

static void ar_put(ar_env *e, uint32_t id, uint32_t i)
{
    stm_tree_image_root t = ar_tree(i);
    STM_ASSERT_OK(stm_alloc_roots_set(e->r, (uint16_t)id, &t));
}

static void ar_want(ar_env *e, uint32_t id, uint32_t i)
{
    stm_tree_image_root t = ar_tree(i), got;
    STM_ASSERT_OK(stm_alloc_roots_get(e->r, (uint16_t)id, &got));
    STM_ASSERT_TRUE(ar_same(&got, &t));
}

/* A commit that lands: the pool's bootstrap first, as sync has it. */
static stm_tree_image_root ar_land(ar_env *e, uint64_t gen)
{
    stm_tree_image_root root;
    STM_ASSERT_OK(stm_alloc_roots_flush(e->r, gen, &root));
    STM_ASSERT_OK(stm_bootstrap_commit(e->b, gen));
    STM_ASSERT_OK(stm_alloc_roots_finalize(e->r));
    return root;
}

static uint64_t ar_held(const ar_env *e)
{
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(e->b, &st));
    return st.allocated_nodes - st.pending_nodes;
}

STM_TEST(alloc_roots_refuse_bad_arguments) {
    ar_env e;
    ar_new(&e, "args");
    stm_alloc_roots *r = NULL;
    stm_tree_image_root t = ar_tree(1), none = { 0 }, out;
    STM_ASSERT_ERR(stm_alloc_roots_create(NULL, e.b, &r), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_create(e.d, NULL, &r), STM_EINVAL);
    STM_ASSERT(r == NULL);
    STM_ASSERT_ERR(stm_alloc_roots_set(e.r, STM_POOL_DEVICES_MAX, &t), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_set(e.r, 0, &none), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_set(e.r, 0, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_remove(NULL, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_remove(e.r, STM_POOL_DEVICES_MAX), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_get(e.r, STM_POOL_DEVICES_MAX, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_load(e.r, &none), STM_EINVAL);
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 0u);

    /* Without the key: nothing is read, written or reckoned. */
    STM_ASSERT_OK(stm_alloc_roots_create(e.d, e.b, &r));
    STM_ASSERT_ERR(stm_alloc_roots_load(r, &t), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_flush(r, 1, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_roots_verify(r), STM_EINVAL);
    stm_tree_image_size z;
    STM_ASSERT_ERR(stm_alloc_roots_measure(r, &z), STM_EINVAL);
    stm_alloc_roots_close(r);
    ar_end(&e);
}

STM_TEST(alloc_roots_keep_a_record_a_device) {
    ar_env e;
    ar_new(&e, "records");
    ar_put(&e, 0, 10);
    ar_put(&e, 2, 12);
    ar_put(&e, 1, 11);
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 3u);
    ar_want(&e, 1, 11);
    ar_put(&e, 1, 21);
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 3u);
    ar_want(&e, 0, 10);
    ar_want(&e, 1, 21);
    ar_want(&e, 2, 12);
    STM_ASSERT_ERR(stm_alloc_roots_get(e.r, 42, NULL), STM_ENOENT);
    STM_ASSERT_OK(stm_alloc_roots_get(e.r, 2, NULL));
    STM_ASSERT_OK(stm_alloc_roots_remove(e.r, 2));
    STM_ASSERT_ERR(stm_alloc_roots_get(e.r, 2, NULL), STM_ENOENT);
    STM_ASSERT_ERR(stm_alloc_roots_remove(e.r, 2), STM_ENOENT);
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 2u);
    ar_end(&e);
}

/* A pool of every size: what one commit wrote the next mount reads, every
 * field of it, and no commit takes more nodes than was reckoned. */
STM_TEST(alloc_roots_come_back_at_the_next_mount) {
    ar_env e;
    ar_new(&e, "back");
    for (uint32_t n = 1; n <= STM_POOL_DEVICES_MAX; n++) {
        stm_tree_image_size z;
        STM_ASSERT_OK(stm_alloc_roots_measure(e.r, &z));
        const uint64_t bound = stm_tree_image_size_bound(
            &z, &(stm_tree_image_claim){ .adds = 2 });
        const uint64_t before = ar_held(&e);
        ar_put(&e, n - 1u, n);
        ar_put(&e, n / 2u, 100u + n);
        stm_tree_image_root root;
        STM_ASSERT_OK(stm_alloc_roots_flush(e.r, 2u * n, &root));
        STM_ASSERT_TRUE(ar_held(&e) - before <= bound);
        stm_alloc_roots_abort(e.r);
        root = ar_land(&e, 2u * n + 1u);
        STM_ASSERT_EQ(root.gen, 2u * n + 1u);
        STM_ASSERT_OK(stm_alloc_roots_verify(e.r));

        stm_tree_image_root all[STM_POOL_DEVICES_MAX], got;
        for (uint32_t id = 0; id < n; id++)
            STM_ASSERT_OK(stm_alloc_roots_get(e.r, (uint16_t)id, &all[id]));
        ar_again(&e, AR_KEY);
        STM_ASSERT_OK(stm_alloc_roots_load(e.r, &root));
        STM_ASSERT_EQ(stm_alloc_roots_count(e.r), n);
        for (uint32_t id = 0; id < n; id++) {
            STM_ASSERT_OK(stm_alloc_roots_get(e.r, (uint16_t)id, &got));
            STM_ASSERT_TRUE(ar_same(&got, &all[id]));
        }
    }
    ar_end(&e);
}

STM_TEST(alloc_roots_write_only_a_change) {
    ar_env e;
    ar_new(&e, "clean");
    ar_put(&e, 0, 1);
    ar_put(&e, 1, 2);
    const stm_tree_image_root one = ar_land(&e, 1);

    /* The same roots again, as a commit that found every allocator clean. */
    ar_put(&e, 0, 1);
    ar_put(&e, 1, 2);
    stm_tree_image_root root = ar_land(&e, 3);
    STM_ASSERT_TRUE(ar_same(&root, &one));

    /* Each field counts. */
    for (uint32_t f = 0; f < 3u; f++) {
        stm_tree_image_root t;
        STM_ASSERT_OK(stm_alloc_roots_get(e.r, 1, &t));
        if (f == 0) t.paddr++;
        if (f == 1) t.gen++;
        if (f == 2) t.csum[31] ^= 1u;
        STM_ASSERT_OK(stm_alloc_roots_set(e.r, 1, &t));
        const stm_tree_image_root next = ar_land(&e, 5u + 2u * f);
        STM_ASSERT_FALSE(ar_same(&next, &root));
        root = next;
        stm_tree_image_root got;
        ar_again(&e, AR_KEY);
        STM_ASSERT_OK(stm_alloc_roots_load(e.r, &root));
        STM_ASSERT_OK(stm_alloc_roots_get(e.r, 1, &got));
        STM_ASSERT_TRUE(ar_same(&got, &t));
    }
    ar_end(&e);
}

/* A device that left is gone from the disk too, and while the commit has not
 * landed the tree with it still reads. */
STM_TEST(alloc_roots_forget_a_device_that_left) {
    ar_env e;
    ar_new(&e, "left");
    ar_put(&e, 0, 1);
    ar_put(&e, 1, 2);
    const stm_tree_image_root both = ar_land(&e, 1);
    STM_ASSERT_OK(stm_alloc_roots_remove(e.r, 1));
    stm_tree_image_root root;
    STM_ASSERT_OK(stm_alloc_roots_flush(e.r, 3, &root));
    stm_alloc_roots_abort(e.r);
    STM_ASSERT_OK(stm_alloc_roots_verify(e.r));
    ar_again(&e, AR_KEY);
    STM_ASSERT_OK(stm_alloc_roots_load(e.r, &both));
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 2u);

    STM_ASSERT_OK(stm_alloc_roots_remove(e.r, 1));
    STM_ASSERT_OK(stm_alloc_roots_flush(e.r, 3, &root));
    stm_alloc_roots_abort(e.r);
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 1u);
    root = ar_land(&e, 3);                      /* it is still due */
    ar_again(&e, AR_KEY);
    STM_ASSERT_OK(stm_alloc_roots_load(e.r, &root));
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 1u);
    ar_want(&e, 0, 1);
    ar_end(&e);
}

/* What does not check out leaves the index as it was, with everything to
 * write. */
STM_TEST(alloc_roots_refuse_a_tree_that_is_not_theirs) {
    ar_env e;
    ar_new(&e, "wrong");
    ar_put(&e, 0, 1);
    const stm_tree_image_root root = ar_land(&e, 1);
    ar_again(&e, AR_KEY);
    ar_put(&e, 5, 6);

    stm_tree_image_root bad = root;
    bad.csum[0] ^= 1u;
    STM_ASSERT_ERR(stm_alloc_roots_load(e.r, &bad), STM_ECORRUPT);
    bad = root;
    bad.gen = 7;
    STM_ASSERT_ERR(stm_alloc_roots_load(e.r, &bad), STM_EBADTAG);
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 1u);
    ar_want(&e, 5, 6);
    const stm_tree_image_root mine = ar_land(&e, 9);
    ar_again(&e, AR_KEY);
    STM_ASSERT_OK(stm_alloc_roots_load(e.r, &mine));
    STM_ASSERT_EQ(stm_alloc_roots_count(e.r), 1u);
    ar_want(&e, 5, 6);

    uint8_t other[32];
    memcpy(other, AR_KEY, sizeof other);
    other[0] ^= 1u;
    ar_again(&e, other);
    STM_ASSERT_ERR(stm_alloc_roots_load(e.r, &root), STM_EBADTAG);
    ar_end(&e);
}

/* ---- Records nobody should have written. ---------------------------------- */

typedef struct {
    uint8_t key[4];
    uint8_t val[64];
    size_t  key_len;
    size_t  len;
    bool    after_a_good_one;
} ar_forged;

static const uint8_t AR_GOOD_KEY[2] = { 0, 2 };
static const uint8_t AR_GOOD_VAL[48] = { 0x20, [40] = 1 };

static stm_status forged_record(void *owner, const uint8_t *key,
                                const void **out, size_t *out_len)
{
    const ar_forged *f = owner;
    if (f->after_a_good_one && memcmp(key, AR_GOOD_KEY, 2) == 0) {
        *out = AR_GOOD_VAL;
        *out_len = sizeof AR_GOOD_VAL;
        return STM_OK;
    }
    *out = f->val;
    *out_len = f->len;
    return STM_OK;
}
static stm_status forged_each(void *owner,
                              stm_status (*put)(void *ctx, const uint8_t *key),
                              void *ctx)
{
    const ar_forged *f = owner;
    stm_status s = f->after_a_good_one ? put(ctx, AR_GOOD_KEY) : STM_OK;
    return s == STM_OK ? put(ctx, f->key) : s;
}
static uint64_t forged_count(void *owner)
{
    return 1u + ((const ar_forged *)owner)->after_a_good_one;
}

STM_TEST(alloc_roots_refuse_a_record_that_says_nothing_sensible) {
    ar_env e;
    ar_new(&e, "forged");
    for (uint32_t leg = 0; leg < 7u; leg++) {
        ar_forged f = { .key = { 0, 3 }, .key_len = 2, .len = 48 };
        f.val[0]  = 0x10;                       /* paddr */
        f.val[40] = 1;                          /* gen */
        switch (leg) {
            case 0: break;                      /* a good one */
            case 1: f.val[0] = 0; break;        /* no root */
            case 2: f.len = 47; break;
            case 3: f.len = 49; break;
            case 4: f.key[1] = STM_POOL_DEVICES_MAX; break;
            case 5: f.key_len = 3; break;
            default: f.val[0] = 0; f.after_a_good_one = true; break;
        }
        const stm_tree_image_source src = {
            .key_len = f.key_len, .record = forged_record, .each = forged_each,
            .count = forged_count,
        };
        stm_btree_crypt_ctx cx = { .metadata_key = AR_KEY, .mode = t_mode() };
        memcpy(cx.pool_uuid, AR_POOL, sizeof cx.pool_uuid);
        memcpy(cx.device_uuid, AR_DEV, sizeof cx.device_uuid);
        stm_tree_image im;
        stm_tree_image_root root, got;
        stm_tree_image_init(&im, &src, &f, STM_TREE_IMAGE_ID_ALLOC_ROOTS);
        stm_tree_image_place(&im, e.b, e.d, 0, &cx);
        STM_ASSERT_OK(stm_tree_image_flush(&im, 1u + leg, &root));
        STM_ASSERT_OK(stm_tree_image_finalize(&im));
        stm_tree_image_close(&im);

        stm_alloc_roots *r = NULL;
        STM_ASSERT_OK(stm_alloc_roots_create(e.d, e.b, &r));
        STM_ASSERT_OK(stm_alloc_roots_set_crypt_ctx(r, T_CX(AR_KEY, AR_POOL, AR_DEV)));
        stm_status s = stm_alloc_roots_load(r, &root);
        STM_ASSERT_EQ(s, leg == 0 ? STM_OK : STM_ECORRUPT);
        STM_ASSERT_EQ(stm_alloc_roots_count(r), leg == 0 ? 1u : 0u);
        if (leg == 0) {
            STM_ASSERT_OK(stm_alloc_roots_get(r, 3, &got));
            STM_ASSERT_EQ(got.paddr, 0x10u);
            STM_ASSERT_EQ(got.gen, 1u);
        }
        stm_alloc_roots_close(r);
    }
    ar_end(&e);
}

STM_TEST_MAIN("alloc_roots")
