/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The roots of the devices' allocator trees. See include/stratum/alloc_roots.h. */

#include <stratum/alloc_roots.h>

#include <stdlib.h>
#include <string.h>

#define AR_KEY_LEN  2u
#define AR_VAL_LEN  STM_ALLOC_ROOTS_VALUE_BYTES

/* As many records as a pool has slots: an array, a record there when its paddr
 * is not 0. */
struct stm_alloc_roots {
    stm_bdev           *bdev;       /* borrowed: device 0's */
    stm_bootstrap      *boot;
    bool                crypt_set;
    stm_tree_image      im;
    stm_tree_image_root at[STM_POOL_DEVICES_MAX];
    uint8_t             val[AR_VAL_LEN];    /* ar_record's answer */
};

/* ---- A record on the disk. ------------------------------------------------ */

static void put_le(uint8_t *out, uint64_t v, size_t n)
{
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(v >> (8u * i));
}

static uint64_t get_le(const uint8_t *in, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) v |= (uint64_t)in[i] << (8u * i);
    return v;
}

static void ar_encode(const stm_tree_image_root *t, uint8_t out[AR_VAL_LEN])
{
    put_le(out, t->paddr, 8);
    memcpy(out + 8, t->csum, 32);
    put_le(out + 40, t->gen, 8);
}

static bool ar_decode(const uint8_t *in, size_t len, stm_tree_image_root *t)
{
    if (len != AR_VAL_LEN) return false;
    *t = (stm_tree_image_root){ .paddr = get_le(in, 8),
                                .gen = get_le(in + 40, 8) };
    memcpy(t->csum, in + 8, 32);
    return t->paddr != 0;
}

/* ---- What the image asks. ------------------------------------------------- */

static stm_status ar_record(void *owner, const uint8_t *key, const void **out_val,
                            size_t *out_len)
{
    stm_alloc_roots *r = owner;
    const uint64_t id = stm_tree_image_key_get(key, AR_KEY_LEN);
    if (id >= STM_POOL_DEVICES_MAX || r->at[id].paddr == 0) return STM_ENOENT;
    ar_encode(&r->at[id], r->val);
    *out_val = r->val;
    *out_len = AR_VAL_LEN;
    return STM_OK;
}

static stm_status ar_each(void *owner,
                          stm_status (*put)(void *ctx, const uint8_t *key),
                          void *ctx)
{
    const stm_alloc_roots *r = owner;
    for (uint32_t id = 0; id < STM_POOL_DEVICES_MAX; id++) {
        if (r->at[id].paddr == 0) continue;
        uint8_t key[AR_KEY_LEN];
        stm_tree_image_key_put(key, id, AR_KEY_LEN);
        stm_status s = put(ctx, key);
        if (s != STM_OK) return s;
    }
    return STM_OK;
}

static uint64_t ar_count(void *owner)
{
    return stm_alloc_roots_count(owner);
}

static const stm_tree_image_source AR_SRC = {
    .key_len = AR_KEY_LEN, .record = ar_record, .each = ar_each,
    .count = ar_count,
};

/* ---- Life. ---------------------------------------------------------------- */

stm_status stm_alloc_roots_create(stm_bdev *bdev_0, stm_bootstrap *boot_0,
                                  stm_alloc_roots **out)
{
    if (!bdev_0 || !boot_0 || !out) return STM_EINVAL;
    stm_alloc_roots *r = calloc(1, sizeof *r);
    if (!r) return STM_ENOMEM;
    r->bdev = bdev_0;
    r->boot = boot_0;
    stm_tree_image_init(&r->im, &AR_SRC, r, STM_TREE_IMAGE_ID_ALLOC_ROOTS);
    *out = r;
    return STM_OK;
}

void stm_alloc_roots_close(stm_alloc_roots *r)
{
    if (!r) return;
    stm_tree_image_close(&r->im);
    free(r);
}

stm_status stm_alloc_roots_set_crypt_ctx(stm_alloc_roots *r,
                                         const uint8_t *metadata_key,
                                         const uint64_t pool_uuid[2],
                                         const uint64_t device_uuid_0[2])
{
    if (!r || !metadata_key || !pool_uuid || !device_uuid_0) return STM_EINVAL;
    stm_btree_crypt_ctx cx = { .metadata_key = metadata_key };
    memcpy(cx.pool_uuid, pool_uuid, sizeof cx.pool_uuid);
    memcpy(cx.device_uuid, device_uuid_0, sizeof cx.device_uuid);
    stm_tree_image_place(&r->im, r->boot, r->bdev, 0, &cx);
    r->crypt_set = true;
    return STM_OK;
}

/* ---- The mount and the commit. -------------------------------------------- */

static int ar_load_one(const void *key, size_t key_len, const void *value,
                       size_t value_len, void *ctx)
{
    stm_tree_image_root *at = ctx;
    (void)key_len;
    const uint64_t id = stm_tree_image_key_get(key, AR_KEY_LEN);
    return id >= STM_POOL_DEVICES_MAX ||
           !ar_decode(value, value_len, &at[id]);
}

stm_status stm_alloc_roots_load(stm_alloc_roots *r,
                                const stm_tree_image_root *root)
{
    if (!r || !root || root->paddr == 0 || !r->crypt_set) return STM_EINVAL;
    stm_tree_image_root at[STM_POOL_DEVICES_MAX] = { 0 };
    stm_status s = stm_tree_image_load(&r->im, root, ar_load_one, at);
    if (s == STM_OK) memcpy(r->at, at, sizeof r->at);
    return s;
}

stm_status stm_alloc_roots_flush(stm_alloc_roots *r, uint64_t gen,
                                 stm_tree_image_root *out)
{
    if (!r || !out || !r->crypt_set) return STM_EINVAL;
    return stm_tree_image_flush(&r->im, gen, out);
}

stm_status stm_alloc_roots_finalize(stm_alloc_roots *r)
{
    return r ? stm_tree_image_finalize(&r->im) : STM_EINVAL;
}

void stm_alloc_roots_abort(stm_alloc_roots *r)
{
    if (r) stm_tree_image_abort(&r->im);
}

void stm_alloc_roots_keep(stm_alloc_roots *r)
{
    if (r) stm_tree_image_keep(&r->im);
}

stm_status stm_alloc_roots_bound(stm_alloc_roots *r, uint32_t devices,
                                 uint64_t *out_nodes)
{
    if (!r || !out_nodes || !r->crypt_set) return STM_EINVAL;
    return stm_tree_image_bound(&r->im, devices, 0, AR_VAL_LEN, out_nodes);
}

stm_status stm_alloc_roots_reconcile_mark(stm_alloc_roots *r,
                                          stm_reconcile_mark_fn fn, void *ctx)
{
    if (!r || !fn) return STM_EINVAL;
    stm_tree_image_mark(&r->im, fn, ctx);
    return STM_OK;
}

stm_status stm_alloc_roots_verify(const stm_alloc_roots *r)
{
    if (!r || !r->crypt_set) return STM_EINVAL;
    return stm_tree_image_verify(&r->im);
}

stm_status stm_alloc_roots_check(stm_alloc_roots *r, bool *out_same)
{
    if (!r || !out_same || !r->crypt_set) return STM_EINVAL;
    return stm_tree_image_check(&r->im, out_same);
}

/* ---- The records. --------------------------------------------------------- */

static void ar_touch(stm_alloc_roots *r, uint16_t device_id)
{
    uint8_t key[AR_KEY_LEN];
    stm_tree_image_key_put(key, device_id, AR_KEY_LEN);
    stm_tree_image_touch(&r->im, key);
}

stm_status stm_alloc_roots_set(stm_alloc_roots *r, uint16_t device_id,
                               const stm_tree_image_root *tree)
{
    if (!r || !tree || tree->paddr == 0 || device_id >= STM_POOL_DEVICES_MAX)
        return STM_EINVAL;
    stm_tree_image_root *t = &r->at[device_id];
    if (t->paddr == tree->paddr && t->gen == tree->gen &&
        memcmp(t->csum, tree->csum, sizeof t->csum) == 0)
        return STM_OK;
    *t = *tree;
    ar_touch(r, device_id);
    return STM_OK;
}

stm_status stm_alloc_roots_remove(stm_alloc_roots *r, uint16_t device_id)
{
    if (!r || device_id >= STM_POOL_DEVICES_MAX) return STM_EINVAL;
    if (r->at[device_id].paddr == 0) return STM_ENOENT;
    r->at[device_id] = (stm_tree_image_root){ 0 };
    ar_touch(r, device_id);
    return STM_OK;
}

stm_status stm_alloc_roots_get(const stm_alloc_roots *r, uint16_t device_id,
                               stm_tree_image_root *out)
{
    if (!r || device_id >= STM_POOL_DEVICES_MAX) return STM_EINVAL;
    if (r->at[device_id].paddr == 0) return STM_ENOENT;
    if (out) *out = r->at[device_id];
    return STM_OK;
}

size_t stm_alloc_roots_count(const stm_alloc_roots *r)
{
    size_t n = 0;
    for (uint32_t id = 0; r && id < STM_POOL_DEVICES_MAX; id++)
        n += r->at[id].paddr != 0;
    return n;
}
