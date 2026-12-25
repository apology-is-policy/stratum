/* SPDX-License-Identifier: GPL-3.0-or-later */
/* An index's tree on one device: the store vtable and the list of its nodes.
 * See include/stratum/tree_home.h. */

#include <stratum/super.h>
#include <stratum/tree_home.h>

#include <stdlib.h>

/* Make room for one more node, so that the add after it cannot fail. */
static stm_status nodes_room(stm_tree_nodes *l)
{
    if (l->n < l->cap) return STM_OK;
    size_t cap = l->cap ? l->cap * 2u : 8u;
    uint64_t *v = realloc(l->v, cap * sizeof *v);
    if (!v) return STM_ENOMEM;
    l->v   = v;
    l->cap = cap;
    return STM_OK;
}

/* R15 F1 (P0): a node's AEAD nonce is its paddr and its gen, and every
 * bootstrap pool numbers its units alike, device 0. The paddr is stamped
 * with the device it is on, or two devices' trees of one gen share nonces. */
static stm_status home_reserve(void *ctx, uint64_t *out_paddr)
{
    stm_tree_home *h = ctx;
    uint64_t raw = 0;
    stm_status s = nodes_room(&h->fresh);
    if (s == STM_OK)
        s = stm_bootstrap_reserve(h->boot, STM_BOOTSTRAP_UNIT_BLOCKS,
                                  /*hint_paddr=*/0, &raw);
    if (s != STM_OK) return s;
    *out_paddr = stm_paddr_make(h->device_id, stm_paddr_offset(raw));
    h->fresh.v[h->fresh.n++] = *out_paddr;
    return STM_OK;
}

static stm_status home_free(void *ctx, uint64_t paddr, uint64_t free_gen)
{
    stm_tree_home *h = ctx;
    if (stm_paddr_device(paddr) != h->device_id) return STM_EINVAL;
    return stm_bootstrap_free(h->boot,
                              stm_paddr_make(0, stm_paddr_offset(paddr)),
                              STM_BOOTSTRAP_UNIT_BLOCKS, free_gen);
}

static stm_status home_write(void *ctx, uint64_t paddr, const void *buf,
                             size_t len)
{
    stm_tree_home *h = ctx;
    if (stm_paddr_device(paddr) != h->device_id) return STM_EINVAL;
    return stm_bdev_write(h->bdev, stm_paddr_offset(paddr) * STM_UB_SIZE, buf,
                          len);
}

static stm_status home_read(void *ctx, uint64_t paddr, void *buf, size_t len)
{
    stm_tree_home *h = ctx;
    if (stm_paddr_device(paddr) != h->device_id) return STM_EINVAL;
    return stm_bdev_read(h->bdev, stm_paddr_offset(paddr) * STM_UB_SIZE, buf,
                         len);
}

static stm_status home_load(void *ctx, uint64_t paddr, void *buf, size_t len)
{
    stm_tree_home *h = ctx;
    if (stm_paddr_device(paddr) != h->device_id) return STM_EINVAL;
    stm_status s = nodes_room(&h->fresh);
    if (s != STM_OK) return s;
    h->fresh.v[h->fresh.n++] = paddr;
    return home_read(ctx, paddr, buf, len);
}

const stm_btree_store_vtable STM_TREE_HOME_VT = {
    .reserve = home_reserve,
    .free    = home_free,
    .write   = home_write,
    .read    = home_read,
};

const stm_btree_store_vtable STM_TREE_HOME_LOAD_VT = {
    .read    = home_load,
};

void stm_tree_home_begin(stm_tree_home *h, stm_bootstrap *boot, stm_bdev *bdev,
                         uint16_t device_id)
{
    h->boot      = boot;
    h->bdev      = bdev;
    h->device_id = device_id;
    h->fresh.n   = 0;
}

void stm_tree_home_take(stm_tree_home *h)
{
    stm_tree_nodes was = h->nodes;
    h->nodes   = h->fresh;
    h->fresh   = was;
    h->fresh.n = 0;
}

static void nodes_unfree(stm_tree_home *h)
{
    for (size_t i = 0; i < h->nodes.n; i++) {
        const uint64_t at = stm_paddr_make(0, stm_paddr_offset(h->nodes.v[i]));
        stm_bootstrap_unfree(h->boot, at, STM_BOOTSTRAP_UNIT_BLOCKS);
        stm_bootstrap_hold_unit(h->boot, at);
    }
}

void stm_tree_home_take_loaded(stm_tree_home *h)
{
    stm_tree_home_take(h);
    nodes_unfree(h);
}

static void nodes_swap(stm_tree_nodes *a, stm_tree_nodes *b)
{
    stm_tree_nodes was = *a;
    *a = *b;
    *b = was;
}

void stm_tree_home_keep(stm_tree_home *h)
{
    nodes_swap(&h->kept, &h->nodes);
    h->nodes.n = 0;
}

void stm_tree_home_back(stm_tree_home *h)
{
    nodes_swap(&h->kept, &h->nodes);
    h->kept.n = 0;
    nodes_unfree(h);
}

static stm_status nodes_free(stm_tree_home *h, const stm_tree_nodes *l,
                             uint64_t free_gen)
{
    stm_status first = STM_OK;
    for (size_t i = 0; i < l->n; i++) {
        stm_status s = home_free(h, l->v[i], free_gen);
        if (first == STM_OK) first = s;
    }
    return first;
}

stm_status stm_tree_home_free_nodes(stm_tree_home *h, uint64_t free_gen)
{
    return nodes_free(h, &h->nodes, free_gen);
}

stm_status stm_tree_home_free_fresh(stm_tree_home *h, uint64_t free_gen)
{
    return nodes_free(h, &h->fresh, free_gen);
}

void stm_tree_home_mark(const stm_tree_home *h, stm_reconcile_mark_fn fn,
                        void *ctx)
{
    for (size_t i = 0; i < h->nodes.n; i++)
        fn(ctx, h->nodes.v[i], STM_BOOTSTRAP_UNIT_BLOCKS);
}

void stm_tree_home_close(stm_tree_home *h)
{
    free(h->nodes.v);
    free(h->fresh.v);
    free(h->kept.v);
    h->nodes = h->fresh = h->kept = (stm_tree_nodes){ 0 };
}
