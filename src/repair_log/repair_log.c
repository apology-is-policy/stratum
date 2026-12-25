/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The repair log: each rewrite of a replica that did not read, in the order
 * they were made.
 *
 *   see include/stratum/repair_log.h for the public surface.
 *   see ARCHITECTURE §7.15.4 for the design intent.
 *   see specs/bptr.tla `LogIntegrity` for the formal invariant.
 *
 * The events stand in one array, ascending by seq_id; none is ever changed or
 * taken out. On the disk is the image of it (tree_image.h), a tree on device 0
 * under STM_BPTR_KIND_REPAIR_LOG.
 */

#include <stratum/repair_log.h>
#include <stratum/super.h>

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define RL_KEY_LEN 8u

struct stm_repair_log_index {
    pthread_mutex_t       lock;
    stm_repair_log_entry *v;
    size_t                n;
    size_t                cap;
    /* The next event's seq_id, above each of v's. ub_repair_log_next_seq keeps
     * it over a mount. */
    uint64_t              next_seq;

    stm_bdev             *bdev;     /* borrowed */
    stm_bootstrap        *boot;     /* borrowed */
    stm_btree_crypt_ctx   cx;       /* its key borrowed */
    stm_tree_image        image;
    uint8_t               val[STM_REPAIR_LOG_VAL_LEN];  /* rl_record's answer */
};

/* ========================================================================= */
/* Value codec.                                                               */
/* ========================================================================= */

/* Value layout (32 bytes, little-endian for the integers; matches
 * the project's standard wire byte order):
 *
 *   off  0 : le64 timestamp_ns
 *   off  8 : le64 target_paddr
 *   off 16 : le64 source_paddr
 *   off 24 :  u8  target_replica_idx
 *   off 25 :  u8  source_replica_idx
 *   off 26 :  u8  type             (stm_repair_type)
 *   off 27 :  u8  result           (stm_repair_result)
 *   off 28 : le32 reserved         (zero on emit; ignored on load)
 */
static void put_le64(uint8_t *out, uint64_t v)
{
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(v >> (i * 8));
}

static uint64_t get_le64(const uint8_t *in)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)in[i] << (i * 8);
    return v;
}

static void encode_val(const stm_repair_log_entry *e, uint8_t out[STM_REPAIR_LOG_VAL_LEN])
{
    put_le64(out +  0, e->timestamp_ns);
    put_le64(out +  8, e->target_paddr);
    put_le64(out + 16, e->source_paddr);
    out[24] = e->target_replica_idx;
    out[25] = e->source_replica_idx;
    out[26] = (uint8_t)e->type;
    out[27] = (uint8_t)e->result;
    /* reserved = 0 */
    out[28] = 0; out[29] = 0; out[30] = 0; out[31] = 0;
}

static stm_status decode_val(const uint8_t *in, size_t in_len,
                                stm_repair_log_entry *out)
{
    if (in_len != STM_REPAIR_LOG_VAL_LEN) return STM_ECORRUPT;
    out->timestamp_ns       = get_le64(in +  0);
    out->target_paddr       = get_le64(in +  8);
    out->source_paddr       = get_le64(in + 16);
    out->target_replica_idx = in[24];
    out->source_replica_idx = in[25];
    uint8_t t = in[26];
    uint8_t r = in[27];
    if (t != STM_REPAIR_TYPE_CSUM_FAIL && t != STM_REPAIR_TYPE_IO_ERR)
        return STM_ECORRUPT;
    if (r != STM_REPAIR_RESULT_OK_VERIFIED && r != STM_REPAIR_RESULT_FAIL)
        return STM_ECORRUPT;
    out->type   = (stm_repair_type)t;
    out->result = (stm_repair_result)r;
    /* LogIntegrity (bptr.tla): target ≠ source. */
    if (out->target_replica_idx == out->source_replica_idx) return STM_ECORRUPT;
    memset(out->reserved, 0, sizeof out->reserved);
    return STM_OK;
}

/* ========================================================================= */
/* What the image asks (caller holds rl->lock).                               */
/* ========================================================================= */

static stm_status rl_record(void *owner, const uint8_t *key,
                            const void **out_val, size_t *out_len)
{
    stm_repair_log_index *rl = owner;
    const uint64_t seq = stm_tree_image_key_get(key, RL_KEY_LEN);
    size_t lo = 0, hi = rl->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (rl->v[mid].seq_id < seq) lo = mid + 1u;
        else                         hi = mid;
    }
    if (lo == rl->n || rl->v[lo].seq_id != seq) return STM_ENOENT;
    encode_val(&rl->v[lo], rl->val);
    *out_val = rl->val;
    *out_len = sizeof rl->val;
    return STM_OK;
}

static stm_status rl_each(void *owner,
                          stm_status (*put)(void *ctx, const uint8_t *key),
                          void *ctx)
{
    stm_repair_log_index *rl = owner;
    stm_status s = STM_OK;
    for (size_t i = 0; s == STM_OK && i < rl->n; i++) {
        uint8_t key[RL_KEY_LEN];
        stm_tree_image_key_put(key, rl->v[i].seq_id, sizeof key);
        s = put(ctx, key);
    }
    return s;
}

static uint64_t rl_count(void *owner)
{
    return ((stm_repair_log_index *)owner)->n;
}

static const stm_tree_image_source RL_SRC = {
    .key_len = RL_KEY_LEN, .record = rl_record, .each = rl_each,
    .count = rl_count,
};

static void rl_place(stm_repair_log_index *rl)
{
    stm_tree_image_place(&rl->image, rl->boot, rl->bdev, /*device=*/0, &rl->cx);
}

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

static inline void must_lock(pthread_mutex_t *m)   { (void)pthread_mutex_lock(m); }
static inline void must_unlock(pthread_mutex_t *m) { (void)pthread_mutex_unlock(m); }

/* A const handle's lock is no part of its visible value. */
static pthread_mutex_t *rl_lock(const stm_repair_log_index *rl)
{
    return &((stm_repair_log_index *)rl)->lock;
}

stm_status stm_repair_log_index_create(stm_bdev *d, stm_bootstrap *boot,
                                         const stm_btree_crypt_ctx *cx,
                                         stm_repair_log_index **out_rl)
{
    if (!d || !boot || !stm_btree_crypt_ctx_keyed(cx) || !out_rl) return STM_EINVAL;
    stm_repair_log_index *rl = calloc(1, sizeof *rl);
    if (!rl) return STM_ENOMEM;
    pthread_mutexattr_t a;
    bool ok = pthread_mutexattr_init(&a) == 0;
    if (ok) {
        ok = pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK) == 0 &&
             pthread_mutex_init(&rl->lock, &a) == 0;
        pthread_mutexattr_destroy(&a);
    }
    if (!ok) { free(rl); return STM_ENOMEM; }
    rl->bdev = d;
    rl->boot = boot;
    rl->cx   = *cx;
    stm_tree_image_init(&rl->image, &RL_SRC, rl, STM_TREE_IMAGE_ID_REPAIR_LOG);
    rl_place(rl);
    *out_rl = rl;
    return STM_OK;
}

void stm_repair_log_index_close(stm_repair_log_index *rl)
{
    if (!rl) return;
    stm_tree_image_close(&rl->image);
    free(rl->v);
    pthread_mutex_destroy(&rl->lock);
    free(rl);
}

/* Room for one more event. */
static stm_status rl_reserve(stm_repair_log_index *rl)
{
    if (rl->n < rl->cap) return STM_OK;
    size_t cap = rl->cap ? rl->cap * 2u : 16u;
    stm_repair_log_entry *v = stm_tree_image_realloc(rl->v, cap * sizeof *v);
    if (!v) return STM_ENOMEM;
    rl->v   = v;
    rl->cap = cap;
    return STM_OK;
}

/* ========================================================================= */
/* Persistence.                                                               */
/* ========================================================================= */

typedef struct {
    stm_repair_log_index *rl;
    stm_status            err;
} load_ctx;

/* The keys come ascending, each once, and all of RL_KEY_LEN bytes. */
static int load_cb(const void *key, size_t key_len,
                    const void *value, size_t value_len, void *ctx_)
{
    (void)key_len;
    load_ctx *lc = ctx_;
    stm_repair_log_entry e = { 0 };
    lc->err = decode_val(value, value_len, &e);
    if (lc->err == STM_OK) lc->err = rl_reserve(lc->rl);
    if (lc->err != STM_OK) return 1;
    e.seq_id = stm_tree_image_key_get(key, RL_KEY_LEN);
    lc->rl->v[lc->rl->n++] = e;
    return 0;
}

stm_status stm_repair_log_index_load(stm_repair_log_index *rl,
                                       const stm_tree_image_root *root,
                                       uint64_t next_seq)
{
    if (!rl || !root || root->paddr == 0) return STM_EINVAL;
    must_lock(&rl->lock);
    if (rl->n != 0 || rl->next_seq != 0) {
        must_unlock(&rl->lock);
        return STM_EINVAL;
    }
    load_ctx lc = { .rl = rl };
    stm_status s = stm_tree_image_load(&rl->image, root, load_cb, &lc);
    if (lc.err != STM_OK) s = lc.err;
    /* A counter set back would give a new event the seq_id of an old one. */
    if (s == STM_OK && rl->n > 0 && next_seq <= rl->v[rl->n - 1u].seq_id)
        s = STM_ECORRUPT;
    if (s == STM_OK) {
        rl->next_seq = next_seq;
    } else {
        /* A tree refused is not the image of this log. */
        stm_tree_image_close(&rl->image);
        rl_place(rl);
        rl->n = 0;
    }
    must_unlock(&rl->lock);
    return s;
}

stm_status stm_repair_log_index_flush(stm_repair_log_index *rl, uint64_t gen,
                                        stm_tree_image_root *out,
                                        uint64_t *out_next_seq)
{
    if (!rl || !out || !out_next_seq) return STM_EINVAL;
    must_lock(&rl->lock);
    stm_status s = stm_tree_image_flush(&rl->image, gen, out);
    if (s == STM_OK) *out_next_seq = rl->next_seq;
    must_unlock(&rl->lock);
    return s;
}

stm_status stm_repair_log_index_finalize(stm_repair_log_index *rl)
{
    if (!rl) return STM_EINVAL;
    must_lock(&rl->lock);
    stm_status s = stm_tree_image_finalize(&rl->image);
    must_unlock(&rl->lock);
    return s;
}

void stm_repair_log_index_abort(stm_repair_log_index *rl)
{
    if (!rl) return;
    must_lock(&rl->lock);
    stm_tree_image_abort(&rl->image);
    must_unlock(&rl->lock);
}

void stm_repair_log_index_keep(stm_repair_log_index *rl, bool durable)
{
    if (!rl) return;
    must_lock(&rl->lock);
    stm_tree_image_keep(&rl->image, durable);
    must_unlock(&rl->lock);
}

stm_status stm_repair_log_index_measure(stm_repair_log_index *rl,
                                        stm_tree_image_size *out)
{
    if (!rl || !out) return STM_EINVAL;
    must_lock(&rl->lock);
    stm_status s = stm_tree_image_measure(&rl->image, STM_REPAIR_LOG_VAL_LEN,
                                          out);
    must_unlock(&rl->lock);
    return s;
}

stm_status stm_repair_log_index_check(stm_repair_log_index *rl, bool *out_same)
{
    if (!rl || !out_same) return STM_EINVAL;
    must_lock(&rl->lock);
    stm_status s = stm_tree_image_check(&rl->image, out_same);
    must_unlock(&rl->lock);
    return s;
}

stm_status stm_repair_log_index_reconcile_mark(stm_repair_log_index *rl,
                                                 stm_reconcile_mark_fn fn,
                                                 void *ctx)
{
    if (!rl || !fn) return STM_EINVAL;
    must_lock(&rl->lock);
    stm_tree_image_mark(&rl->image, fn, ctx);
    must_unlock(&rl->lock);
    return STM_OK;
}

/* ========================================================================= */
/* Emit + iterate.                                                            */
/* ========================================================================= */

stm_status stm_repair_log_index_emit(stm_repair_log_index *rl,
                                       const stm_repair_log_entry *entry,
                                       uint64_t *out_seq_id)
{
    if (!rl || !entry || !out_seq_id) return STM_EINVAL;
    if (entry->type != STM_REPAIR_TYPE_CSUM_FAIL &&
        entry->type != STM_REPAIR_TYPE_IO_ERR) return STM_EINVAL;
    if (entry->result != STM_REPAIR_RESULT_OK_VERIFIED &&
        entry->result != STM_REPAIR_RESULT_FAIL) return STM_EINVAL;
    /* bptr.tla::LogIntegrity: source ≠ target. */
    if (entry->target_replica_idx == entry->source_replica_idx) return STM_EINVAL;

    must_lock(&rl->lock);
    stm_status s = STM_OK;
    if (rl->n >= STM_REPAIR_LOG_MAX_ENTRIES) s = STM_ERANGE;
    /* UINT64_MAX of seq_ids is millennia of repairs at any
     * realistic scrub cadence; defensive guard for the saturation
     * case (consistent with R29 P3-1 across the project). */
    else if (rl->next_seq == UINT64_MAX) s = STM_EOVERFLOW;
    else s = rl_reserve(rl);
    if (s == STM_OK) {
        stm_repair_log_entry *e = &rl->v[rl->n++];
        *e = *entry;
        e->seq_id = rl->next_seq++;
        memset(e->reserved, 0, sizeof e->reserved);
        uint8_t key[RL_KEY_LEN];
        stm_tree_image_key_put(key, e->seq_id, sizeof key);
        stm_tree_image_touch(&rl->image, key);
        *out_seq_id = e->seq_id;
    }
    must_unlock(&rl->lock);
    return s;
}

size_t stm_repair_log_index_count(const stm_repair_log_index *rl)
{
    if (!rl) return 0;
    must_lock(rl_lock(rl));
    size_t n = rl->n;
    must_unlock(rl_lock(rl));
    return n;
}

stm_status stm_repair_log_index_iter(const stm_repair_log_index *rl,
                                       stm_repair_log_iter_cb cb, void *ctx)
{
    if (!rl || !cb) return STM_EINVAL;
    must_lock(rl_lock(rl));
    for (size_t i = 0; i < rl->n; i++)
        if (cb(&rl->v[i], ctx) != 0) break;
    must_unlock(rl_lock(rl));
    return STM_OK;
}
