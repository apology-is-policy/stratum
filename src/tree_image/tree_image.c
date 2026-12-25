/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The image on the disk of an index that lives in memory.
 * See include/stratum/tree_image.h. */

#include <stratum/super.h>
#include <stratum/tree_image.h>

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#ifdef STRATUM_BUILD_TESTING_HOOKS
static _Atomic int64_t alloc_fails_after = -1;

void stm_tree_image_fail_alloc_for_test(int64_t after)
{
    alloc_fails_after = after;
}
#endif

void *stm_tree_image_realloc(void *was, size_t bytes)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (alloc_fails_after == 0) return NULL;
    if (alloc_fails_after > 0) alloc_fails_after--;
#endif
    return realloc(was, bytes);
}

/* ---- The set of touched keys. --------------------------------------------- */

static uint8_t *key_at(const stm_tree_image_keys *k, size_t i, size_t len)
{
    return k->v + i * len;
}

static void key_swap(uint8_t *a, uint8_t *b, size_t len)
{
    uint8_t t[STM_TREE_IMAGE_KEY_MAX];
    memcpy(t, a, len);
    memcpy(a, b, len);
    memcpy(b, t, len);
}

static void keys_sift(stm_tree_image_keys *k, size_t root, size_t n, size_t len)
{
    for (;;) {
        size_t kid = 2u * root + 1u;
        if (kid >= n) return;
        if (kid + 1u < n &&
            memcmp(key_at(k, kid, len), key_at(k, kid + 1u, len), len) < 0)
            kid++;
        if (memcmp(key_at(k, root, len), key_at(k, kid, len), len) >= 0) return;
        key_swap(key_at(k, root, len), key_at(k, kid, len), len);
        root = kid;
    }
}

/* Ascending, each key once. In place: no memory to fail for. */
static void keys_settle(stm_tree_image_keys *k, size_t len)
{
    for (size_t i = k->n / 2u; i-- > 0;) keys_sift(k, i, k->n, len);
    for (size_t n = k->n; n > 1u; n--) {
        key_swap(key_at(k, 0, len), key_at(k, n - 1u, len), len);
        keys_sift(k, 0, n - 1u, len);
    }
    size_t out = 0;
    for (size_t i = 0; i < k->n; i++) {
        if (out > 0 &&
            memcmp(key_at(k, out - 1u, len), key_at(k, i, len), len) == 0)
            continue;
        if (out != i) memcpy(key_at(k, out, len), key_at(k, i, len), len);
        out++;
    }
    k->n = out;
}

static bool keys_add(stm_tree_image_keys *k, const uint8_t *key, size_t len)
{
    if (k->n > 0 && memcmp(key_at(k, k->n - 1u, len), key, len) == 0)
        return true;
    if (k->n == k->cap) {
        if (k->n > 0) keys_settle(k, len);
        if (k->n >= k->cap / 2u) {
            size_t cap = k->cap ? k->cap * 2u : 64u;
            uint8_t *v = stm_tree_image_realloc(k->v, cap * len);
            if (v) {
                k->v   = v;
                k->cap = cap;
            } else if (k->n == k->cap) {
                return false;
            }
        }
    }
    memcpy(key_at(k, k->n, len), key, len);
    k->n++;
    return true;
}

/* ---- The places of the nodes. --------------------------------------------- */

static stm_status places_room(stm_tree_image_places *p, size_t more)
{
    if (p->cap - p->n >= more) return STM_OK;
    size_t cap = p->cap ? p->cap : 16u;
    while (cap - p->n < more) cap *= 2u;
    uint64_t *v = stm_tree_image_realloc(p->v, cap * sizeof *v);
    if (!v) return STM_ENOMEM;
    p->v = v;
    uint8_t *gone = stm_tree_image_realloc(p->gone, cap);
    if (!gone) return STM_ENOMEM;
    p->gone = gone;
    p->cap  = cap;
    return STM_OK;
}

static int place_cmp(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void places_sort(stm_tree_image_places *p)
{
    if (p->n > 1u) qsort(p->v, p->n, sizeof *p->v, place_cmp);
    size_t out = 0;
    for (size_t i = 0; i < p->n; i++)
        if (out == 0 || p->v[out - 1u] != p->v[i]) p->v[out++] = p->v[i];
    p->n = out;
    if (p->n > 0) memset(p->gone, 0, p->n);
}

static size_t places_find(const stm_tree_image_places *p, uint64_t paddr)
{
    size_t lo = 0, hi = p->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (p->v[mid] < paddr) lo = mid + 1u;
        else                   hi = mid;
    }
    return lo < p->n && p->v[lo] == paddr ? lo : SIZE_MAX;
}

static void places_gone(stm_tree_image_places *p, uint64_t paddr)
{
    size_t at = places_find(p, paddr);
    if (at != SIZE_MAX) p->gone[at] = 1u;
}

/* What is gone leaves, `fresh` comes in. Room was made by the flush. */
static void places_turn(stm_tree_image_places *p, stm_tree_image_places *fresh)
{
    size_t n = 0;
    for (size_t i = 0; i < p->n; i++)
        if (!p->gone[i]) p->v[n++] = p->v[i];
    places_sort(fresh);
    size_t at = n + fresh->n, a = n, b = fresh->n;
    p->n = at;
    while (b > 0) {
        if (a > 0 && p->v[a - 1u] > fresh->v[b - 1u]) p->v[--at] = p->v[--a];
        else                                          p->v[--at] = fresh->v[--b];
    }
    if (p->n > 0) memset(p->gone, 0, p->n);
    fresh->n = 0;
}

/* ---- The store of the engine's nodes. ------------------------------------- */

/* A node's nonce is its place and its generation, and every bootstrap pool
 * numbers its blocks alike, as device 0: the place carries the device, or two
 * devices' trees of one generation would share nonces. */
static stm_status image_reserve(void *ctx, uint64_t *out_paddr)
{
    stm_tree_image *im = ctx;
    uint64_t raw = 0;
    stm_status s = places_room(&im->fresh, 1u);
    if (s == STM_OK)
        s = stm_bootstrap_reserve(im->boot, STM_BOOTSTRAP_NODE_BLOCKS,
                                  /*hint_paddr=*/0, &raw);
    if (s != STM_OK) return s;
    *out_paddr = stm_paddr_make(im->device_id, stm_paddr_offset(raw));
    im->fresh.v[im->fresh.n++] = *out_paddr;
    return STM_OK;
}

static stm_status place_free(stm_tree_image *im, uint64_t paddr, uint64_t gen)
{
    return stm_bootstrap_free(im->boot,
                              stm_paddr_make(0, stm_paddr_offset(paddr)),
                              STM_BOOTSTRAP_NODE_BLOCKS, gen);
}

/* The engine frees what a finalize replaced, and otherwise only its own fresh
 * nodes, all of them. */
static stm_status image_free(void *ctx, uint64_t paddr, uint64_t free_gen)
{
    stm_tree_image *im = ctx;
    if (stm_paddr_device(paddr) != im->device_id) return STM_EINVAL;
    if (im->finalizing) places_gone(&im->nodes, paddr);
    return place_free(im, paddr, free_gen);
}

static stm_status image_write(void *ctx, uint64_t paddr, const void *buf,
                              size_t len)
{
    stm_tree_image *im = ctx;
    if (stm_paddr_device(paddr) != im->device_id) return STM_EINVAL;
    return stm_bdev_write(im->bdev, stm_paddr_offset(paddr) * STM_UB_SIZE, buf,
                          len);
}

static stm_status image_read(void *ctx, uint64_t paddr, void *buf, size_t len)
{
    stm_tree_image *im = ctx;
    if (stm_paddr_device(paddr) != im->device_id) return STM_EINVAL;
    if (im->loading) {
        stm_status s = places_room(&im->nodes, 1u);
        if (s != STM_OK) return s;
        im->nodes.v[im->nodes.n++] = paddr;
    }
    stm_status s = stm_bdev_read(im->bdev, stm_paddr_offset(paddr) * STM_UB_SIZE,
                                 buf, len);
    if (s != STM_OK) im->read_failed = true;
    return s;
}

static const stm_btree_store_vtable IMAGE_VT = {
    .reserve = image_reserve,
    .free    = image_free,
    .write   = image_write,
    .read    = image_read,
};

/* ---- Life. ---------------------------------------------------------------- */

void stm_tree_image_init(stm_tree_image *im, const stm_tree_image_source *src,
                         void *owner, uint64_t tree_id)
{
    *im = (stm_tree_image){ .src = src, .owner = owner, .tree_id = tree_id,
                            .all = true };
}

void stm_tree_image_place(stm_tree_image *im, stm_bootstrap *boot,
                          stm_bdev *bdev, uint16_t device_id,
                          const stm_btree_crypt_ctx *cx)
{
    im->boot      = boot;
    im->bdev      = bdev;
    im->device_id = device_id;
    im->cx        = *cx;
}

/* The engine's memory goes; with a flush open its nodes are given back. */
static void engine_drop(stm_tree_image *im)
{
    stm_btree_engine_destroy(im->eng);
    im->eng     = NULL;
    im->fresh.n = 0;
}

void stm_tree_image_close(stm_tree_image *im)
{
    engine_drop(im);
    free(im->touched.v);
    free(im->flight.v);
    free(im->nodes.v);
    free(im->nodes.gone);
    free(im->fresh.v);
    free(im->fresh.gone);
    *im = (stm_tree_image){ .src = im->src, .owner = im->owner,
                            .tree_id = im->tree_id, .all = true };
}

void stm_tree_image_touch_all(stm_tree_image *im)
{
    im->all       = true;
    im->touched.n = 0;
}

void stm_tree_image_touch(stm_tree_image *im, const uint8_t *key)
{
    if (im->all) return;
    if (!keys_add(&im->touched, key, im->src->key_len))
        stm_tree_image_touch_all(im);
}

bool stm_tree_image_due(const stm_tree_image *im)
{
    return im->all || im->touched.n > 0;
}

/* An engine over the durable tree; its reads go to `at`. */
static stm_status engine_open(const stm_tree_image *im, stm_tree_image *at,
                              stm_btree_engine **out)
{
    stm_status s = stm_btree_engine_open(&IMAGE_VT, at, &im->cx, im->tree_id,
                                         im->durable.paddr, im->durable.gen,
                                         im->durable.csum, out);
    if (s == STM_OK) stm_btree_engine_own_nodes_only(*out);
    return s;
}

/* One over no tree yet. */
static stm_status engine_new(stm_tree_image *im)
{
    stm_status s = stm_btree_engine_create(&IMAGE_VT, im, &im->cx, im->tree_id,
                                           &im->eng);
    if (s == STM_OK) stm_btree_engine_own_nodes_only(im->eng);
    return s;
}

static stm_status engine_want(stm_tree_image *im)
{
    if (im->eng) return STM_OK;
    return im->durable.paddr == 0 ? engine_new(im) : engine_open(im, im, &im->eng);
}

/* ---- The mount. ----------------------------------------------------------- */

typedef struct {
    size_t                   key_len;
    stm_btree_engine_iter_cb cb;
    void                    *ctx;
    uint8_t                  last[STM_TREE_IMAGE_KEY_MAX];
    bool                     any;
    bool                     refused;
} load_ctx;

static int load_one(const void *key, size_t key_len, const void *value,
                    size_t value_len, void *ctx)
{
    load_ctx *l = ctx;
    /* The engine sees to the order within a node, not from leaf to leaf. */
    if (key_len != l->key_len ||
        (l->any && memcmp(l->last, key, key_len) >= 0) ||
        l->cb(key, key_len, value, value_len, l->ctx)) {
        l->refused = true;
        return 1;
    }
    memcpy(l->last, key, key_len);
    l->any = true;
    return 0;
}

stm_status stm_tree_image_load(stm_tree_image *im,
                               const stm_tree_image_root *root,
                               stm_btree_engine_iter_cb cb, void *ctx)
{
    if (im->open || root->paddr == 0) return STM_EINVAL;
    engine_drop(im);
    im->durable = *root;
    im->nodes.n = 0;
    im->loading = true;
    load_ctx l = { .key_len = im->src->key_len, .cb = cb, .ctx = ctx };
    stm_status s = engine_want(im);
    if (s == STM_OK) s = stm_btree_engine_scan(im->eng, load_one, &l);
    if (s == STM_OK && l.refused) s = STM_ECORRUPT;
    im->loading = false;
    if (s != STM_OK) {
        engine_drop(im);
        im->durable = (stm_tree_image_root){ 0 };
        im->nodes.n = 0;
        stm_tree_image_touch_all(im);
        return s;
    }
    places_sort(&im->nodes);
    im->all       = false;
    im->touched.n = 0;
    (void)stm_btree_engine_drop_leaves(im->eng, UINT64_MAX);
    return STM_OK;
}

/* ---- The commit. ---------------------------------------------------------- */

static stm_status apply_key(stm_tree_image *im, const uint8_t *key)
{
    const void *val = NULL;
    size_t len = 0;
    stm_status s = im->src->record(im->owner, key, &val, &len);
    bool there = s == STM_OK;
    if (there)
        s = stm_btree_engine_insert(im->eng, key, im->src->key_len, val, len);
    else if (s == STM_ENOENT)
        s = stm_btree_engine_delete(im->eng, key, im->src->key_len, &there);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (there && !im->rebuilt) im->last_keys++;
#endif
    return s;
}

static stm_status put_new(void *ctx, const uint8_t *key)
{
    return apply_key(ctx, key);
}

/* Only what differs is written. */
static stm_status put_if_other(void *ctx, const uint8_t *key)
{
    stm_tree_image *im = ctx;
    const void *val = NULL;
    void *have = NULL;
    size_t len = 0, have_len = 0;
    bool found = false;
    stm_status s = stm_btree_engine_lookup(im->eng, key, im->src->key_len,
                                           &found, &have, &have_len);
    if (s != STM_OK) return s;
    s = im->src->record(im->owner, key, &val, &len);
    if (s == STM_OK && (!found || len != have_len ||
                        (len > 0 && memcmp(val, have, len) != 0)))
        s = stm_btree_engine_insert(im->eng, key, im->src->key_len, val, len);
    free(have);
    return s;
}

typedef struct {
    stm_tree_image     *im;
    stm_tree_image_keys dead;
    stm_status          s;
} orphan_ctx;

static int orphan_one(const void *key, size_t key_len, const void *value,
                      size_t value_len, void *ctx)
{
    (void)value; (void)value_len;
    orphan_ctx *o = ctx;
    const void *val = NULL;
    size_t len = 0;
    if (key_len != o->im->src->key_len) {
        o->s = STM_ECORRUPT;
        return 1;
    }
    stm_status s = o->im->src->record(o->im->owner, key, &val, &len);
    if (s == STM_ENOENT)
        s = keys_add(&o->dead, key, key_len) ? STM_OK : STM_ENOMEM;
    o->s = s;
    return s != STM_OK;
}

static stm_status apply_all(stm_tree_image *im)
{
    if (im->durable.paddr == 0 || im->rebuilt)
        return im->src->each(im->owner, put_new, im);
    orphan_ctx o = { .im = im };
    stm_status s = stm_btree_engine_scan(im->eng, orphan_one, &o);
    if (s == STM_OK) s = o.s;
    for (size_t i = 0; s == STM_OK && i < o.dead.n; i++)
        s = apply_key(im, key_at(&o.dead, i, im->src->key_len));
    free(o.dead.v);
    if (s == STM_OK) s = im->src->each(im->owner, put_if_other, im);
    return s;
}

static stm_status write_due(stm_tree_image *im, uint64_t gen)
{
    stm_status s = engine_want(im);
    if (s == STM_OK && im->all) {
        s = apply_all(im);
    } else if (s == STM_OK) {
        keys_settle(&im->touched, im->src->key_len);
        for (size_t i = 0; s == STM_OK && i < im->touched.n; i++)
            s = apply_key(im, key_at(&im->touched, i, im->src->key_len));
    }
    if (s == STM_OK)
        s = stm_btree_engine_commit_flush(im->eng, gen, &im->next.paddr,
                                          &im->next.gen, im->next.csum);
    /* Room now, so that the finalize cannot fail for it; an engine dropped
     * with its flush open gives the new nodes back. */
    if (s == STM_OK) s = places_room(&im->nodes, im->fresh.n);
    if (s != STM_OK) engine_drop(im);
    return s;
}

stm_status stm_tree_image_flush(stm_tree_image *im, uint64_t gen,
                                stm_tree_image_root *out)
{
    if (im->kept) {
        if (!stm_tree_image_due(im) &&
            (im->next.gen == gen || im->next.gen == im->durable.gen)) {
            *out = im->next;
            return STM_OK;
        }
        stm_tree_image_abort(im);
    }
    if (im->open) return STM_EBUSY;
    im->rebuilt = false;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    im->last_keys = im->last_nodes = 0;
#endif
    if (!stm_tree_image_due(im) && im->durable.paddr != 0) {
        im->next = im->durable;
        im->open = true;
        *out     = im->next;
        return STM_OK;
    }
    if (im->durable.paddr != 0 && gen <= im->durable.gen) return STM_EINVAL;
    im->read_failed = false;
    stm_status s = write_due(im, gen);
    if (s != STM_OK && im->durable.paddr != 0 &&
        (im->read_failed || s == STM_ECORRUPT || s == STM_EBADTAG)) {
        /* A leaf of the old tree does not read, and it must not stop the
         * commit that would write it anew. */
        im->rebuilt = true;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        im->last_keys = 0;      /* no claim is made for a tree written anew */
#endif
        s = engine_new(im);
        if (s == STM_OK) {
            stm_tree_image_touch_all(im);
            s = write_due(im, gen);
        }
    }
    if (s != STM_OK) {
        im->rebuilt = false;
        return s;
    }
    stm_tree_image_keys was = im->flight;
    im->flight     = im->touched;
    im->flight_all = im->all;
    im->touched    = was;
    im->touched.n  = 0;
    im->all        = false;
    im->open       = true;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    im->last_nodes = im->rebuilt ? 0u : im->fresh.n;
#endif
    *out           = im->next;
    return STM_OK;
}

stm_status stm_tree_image_finalize(stm_tree_image *im)
{
    if (!im->open) return STM_EINVAL;
    if (im->next.paddr != im->durable.paddr || im->next.gen != im->durable.gen) {
        im->finalizing = true;
        stm_status s = stm_btree_engine_commit_finalize(im->eng);
        im->finalizing = false;
        if (s != STM_OK) return s;
        if (im->rebuilt) {
            for (size_t i = 0; i < im->nodes.n; i++) {
                (void)place_free(im, im->nodes.v[i], im->next.gen);
                im->nodes.gone[i] = 1u;
            }
        }
        places_turn(&im->nodes, &im->fresh);
        im->durable = im->next;
        /* The index holds these records already. What this commit wrote is
         * what the next one is likely to want. */
        (void)stm_btree_engine_drop_leaves(im->eng, im->next.gen);
    } else if (im->flight.n > 0 || im->flight_all) {
        stm_status s = stm_btree_engine_commit_finalize(im->eng);
        if (s != STM_OK) return s;
    }
    im->flight.n   = 0;
    im->flight_all = false;
    im->rebuilt    = false;
    im->open       = false;
    im->kept       = false;
    return STM_OK;
}

void stm_tree_image_keep(stm_tree_image *im, bool durable)
{
    if (im->open && (durable || im->kept)) im->kept = true;
    else                                   stm_tree_image_abort(im);
}

void stm_tree_image_abort(stm_tree_image *im)
{
    if (!im->open) return;
    im->open = false;
    im->kept = false;
    if (im->rebuilt) {
        engine_drop(im);
    } else if (im->flight.n > 0 || im->flight_all) {
        if (stm_btree_engine_commit_abort(im->eng) != STM_OK) engine_drop(im);
        im->fresh.n = 0;
    }
    if (im->flight_all) stm_tree_image_touch_all(im);
    for (size_t i = 0; i < im->flight.n; i++)
        stm_tree_image_touch(im, key_at(&im->flight, i, im->src->key_len));
    im->flight.n   = 0;
    im->flight_all = false;
    im->rebuilt    = false;
}

/* ---- What it takes, where it lies, whether it is right. ------------------- */

stm_status stm_tree_image_verify(const stm_tree_image *im)
{
    if (im->durable.paddr == 0) return STM_OK;
    /* A store of its own: what a read notes there is not this image's. */
    stm_tree_image at = { .bdev = im->bdev, .device_id = im->device_id };
    stm_btree_engine *eng = NULL;
    stm_status s = engine_open(im, &at, &eng);
    if (s == STM_OK) s = stm_btree_engine_verify(eng);
    stm_btree_engine_destroy(eng);
    return s;
}

void stm_tree_image_mark(const stm_tree_image *im, stm_reconcile_mark_fn fn,
                         void *ctx)
{
    for (size_t i = 0; i < im->nodes.n; i++)
        fn(ctx, im->nodes.v[i], STM_BOOTSTRAP_NODE_BLOCKS);
}

static uint64_t sat_add(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static uint64_t sat_mul(uint64_t a, uint64_t b)
{
    return b != 0 && a > UINT64_MAX / b ? UINT64_MAX : a * b;
}

/* A value that spills takes less of a leaf than one that just does not. */
static uint64_t leaf_bytes_most(size_t key_len, size_t val_max)
{
    size_t fits = 0, past = val_max + 1u;
    while (past - fits > 1u) {
        const size_t mid = fits + (past - fits) / 2u;
        if (stm_btree_engine_spill_blocks(key_len, mid) == 0) fits = mid;
        else                                                  past = mid;
    }
    const uint64_t in  = stm_btree_engine_leaf_bytes(key_len, fits);
    const uint64_t out = stm_btree_engine_leaf_bytes(key_len, val_max);
    return in > out ? in : out;
}

stm_status stm_tree_image_measure(stm_tree_image *im, size_t val_max,
                                  stm_tree_image_size *out)
{
    if (im->open) return STM_EBUSY;
    const size_t kl = im->src->key_len;
    stm_btree_engine_debt d;
    im->read_failed = false;
    stm_status s = engine_want(im);
    if (s == STM_OK) s = stm_btree_engine_debt_get(im->eng, &d);
    if (s != STM_OK) {
        if (!im->read_failed && s != STM_ECORRUPT && s != STM_EBADTAG) return s;
        /* The flush will find the same and write the tree anew. */
        engine_drop(im);
        stm_tree_image_touch_all(im);
        d = (stm_btree_engine_debt){ .fresh = true };
    }
    *out = (stm_tree_image_size){
        .debt      = d,
        .records   = im->src->count(im->owner),
        .due       = im->touched.n,
        .all       = im->all,
        .rec_bytes = leaf_bytes_most(kl, val_max),
        .rec_spill = stm_btree_engine_spill_blocks(kl, val_max),
#ifdef STRATUM_BUILD_TESTING_HOOKS
        .last_keys  = im->last_keys,
        .last_nodes = im->last_nodes,
#endif
    };
    return STM_OK;
}

/* No more records than there are, and those made, are written out of line. */
static uint64_t spill_of(const stm_tree_image_size *z,
                         const stm_tree_image_claim *c, uint64_t keys)
{
    const uint64_t most = sat_add(z->records, c->adds);
    return sat_mul(keys < most ? keys : most, z->rec_spill);
}

/* An edit counts as a delete does: a record as long as the one it replaces adds
 * no byte to its leaf, and only a leaf that grows splits. */
static stm_btree_engine_claim claim_of(const stm_tree_image_size *z,
                                       const stm_tree_image_claim *c)
{
    const uint64_t puts = sat_add(z->all ? z->records : z->due, c->adds);
    return (stm_btree_engine_claim){
        .puts      = puts,
        .dels      = c->edits,
        .put_bytes = sat_mul(puts, z->rec_bytes),
        .spill     = spill_of(z, c, sat_add(puts, c->edits)),
        .reach     = c->leaves != 0u ? sat_add(puts, c->leaves) : 0u,
        .tail_bytes = c->tail ? z->rec_bytes : 0u,
    };
}

bool stm_tree_image_one_leaf(stm_tree_image *im, const uint8_t *a,
                             const uint8_t *b)
{
    const size_t kl = im->src->key_len;
    uint64_t n = 0;
    return im->eng && stm_btree_engine_leaves_in_range(im->eng, a, kl, b, kl, 2u,
                                                       &n) == STM_OK && n == 1u;
}

uint64_t stm_tree_image_size_bound(const stm_tree_image_size *z,
                                   const stm_tree_image_claim *c)
{
    const stm_btree_engine_claim ec = claim_of(z, c);
    const uint64_t over = stm_btree_engine_commit_bound(&z->debt, &ec);
    if (!z->all) return over;
    /* Every record, over the tree there is, where keys may have gone
     * meanwhile, or into an empty one. */
    static const stm_btree_engine_debt none = { .fresh = true };
    const uint64_t upon = sat_add(over, sat_add(z->debt.leaves,
                                                z->debt.internal));
    const uint64_t anew = stm_btree_engine_commit_bound(&none, &ec);
    return upon > anew ? upon : anew;
}

uint64_t stm_tree_image_size_after(const stm_tree_image_size *z,
                                   const stm_tree_image_claim *c,
                                   stm_tree_image_size *out)
{
    const stm_btree_engine_claim ec = claim_of(z, c);
    stm_tree_image_size after = *z;
    stm_btree_engine_debt_after(&z->debt, &ec, &after.debt);
    after.records = sat_add(z->records, c->adds);
    after.due     = 0;
    after.all     = false;
    const uint64_t more = sat_add(after.debt.leaves - z->debt.leaves,
                                  after.debt.internal - z->debt.internal);
    *out = after;
    return sat_add(more, spill_of(z, c, ec.puts));
}

typedef struct {
    stm_tree_image *im;
    uint64_t        n;
    bool            same;
} check_ctx;

static int check_one(const void *key, size_t key_len, const void *value,
                     size_t value_len, void *ctx)
{
    check_ctx *c = ctx;
    const void *val = NULL;
    size_t len = 0;
    c->n++;
    c->same = key_len == c->im->src->key_len &&
              c->im->src->record(c->im->owner, key, &val, &len) == STM_OK &&
              len == value_len && (len == 0 || memcmp(val, value, len) == 0);
    return !c->same;
}

/* Of a tree each block is walked once: as many as there are places, and each
 * of them one, is all of them. */
static int check_place(uint64_t paddr, void *ctx)
{
    check_ctx *c = ctx;
    c->n++;
    c->same = places_find(&c->im->nodes, paddr) != SIZE_MAX;
    return !c->same;
}

stm_status stm_tree_image_check(stm_tree_image *im, bool *out_same)
{
    if (im->open || stm_tree_image_due(im)) return STM_EBUSY;
    check_ctx c = { .im = im, .same = true };
    stm_status s = engine_want(im);
    if (s == STM_OK) s = stm_btree_engine_scan(im->eng, check_one, &c);
    if (s != STM_OK) return s;
    *out_same = c.same && c.n == im->src->count(im->owner);
    c = (check_ctx){ .im = im, .same = true };
    s = stm_btree_engine_walk_paddrs(im->eng, check_place, &c);
    if (s != STM_OK) return s;
    *out_same = *out_same && c.same && c.n == im->nodes.n;
    return stm_btree_engine_drop_leaves(im->eng, im->durable.gen);
}
