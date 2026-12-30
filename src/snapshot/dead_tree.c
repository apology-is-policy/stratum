/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dead_tree.h"

#include <stdlib.h>
#include <string.h>

#include <stratum/super.h>

#define DT_HEAD_LEN   25u       /* kind, dataset, died, born */
#define DT_PADDR_LEN  8u
#define DT_COUNT_LEN  8u

static size_t dt_head(uint8_t *k, uint8_t kind, uint64_t dataset_id,
                      uint64_t died, uint64_t born)
{
    k[0] = kind;
    stm_tree_image_key_put(k + 1, dataset_id, 8);
    stm_tree_image_key_put(k + 9, died, 8);
    stm_tree_image_key_put(k + 17, born, 8);
    return DT_HEAD_LEN;
}

static size_t dt_key(uint8_t k[STM_DEAD_KEY_MAX], const stm_dead_entry *e)
{
    size_t len = dt_head(k, e->kind, e->dataset_id, e->died, e->born);
    if (e->kind == STM_DEAD_COLD) {
        memcpy(k + len, e->hash, STM_DEAD_HASH_LEN);
        return len + STM_DEAD_HASH_LEN;
    }
    stm_tree_image_key_put(k + len, e->paddr, DT_PADDR_LEN);
    return len + DT_PADDR_LEN;
}

static bool dt_hash_none(const uint8_t *h)
{
    static const uint8_t none[STM_DEAD_HASH_LEN];
    return memcmp(h, none, sizeof none) == 0;
}

/* What no drop can have made is damage, whoever sealed it. */
static bool dt_entry_ok(const stm_dead_entry *e)
{
    if (e->dataset_id == 0 || e->born >= e->died || e->count == 0) return false;
    switch (e->kind) {
    case STM_DEAD_NODE:  return e->paddr != 0 && stm_paddr_device(e->paddr) == 0;
    case STM_DEAD_BLOCK: return e->paddr != 0;
    case STM_DEAD_COLD:  return !dt_hash_none(e->hash);
    default:             return false;
    }
}

static stm_status dt_decode(const uint8_t *k, size_t klen, const uint8_t *v,
                            size_t vlen, stm_dead_entry *e)
{
    if (klen < DT_HEAD_LEN) return STM_ECORRUPT;
    *e = (stm_dead_entry){
        .kind       = k[0],
        .dataset_id = stm_tree_image_key_get(k + 1, 8),
        .died       = stm_tree_image_key_get(k + 9, 8),
        .born       = stm_tree_image_key_get(k + 17, 8),
        .count      = 1u,
    };
    if (e->kind == STM_DEAD_COLD) {
        if (klen != DT_HEAD_LEN + STM_DEAD_HASH_LEN || vlen != DT_COUNT_LEN)
            return STM_ECORRUPT;
        memcpy(e->hash, k + DT_HEAD_LEN, STM_DEAD_HASH_LEN);
        le64 n;
        memcpy(n.v, v, DT_COUNT_LEN);
        e->count = stm_load_le64(n);
    } else {
        if (klen != DT_HEAD_LEN + DT_PADDR_LEN || vlen != 0) return STM_ECORRUPT;
        e->paddr = stm_tree_image_key_get(k + DT_HEAD_LEN, DT_PADDR_LEN);
    }
    return dt_entry_ok(e) ? STM_OK : STM_ECORRUPT;
}

/* ---- Where it lives. ------------------------------------------------------ */

static void dt_drop_engine(stm_dead_tree *t)
{
    stm_btree_engine_destroy(t->eng);
    while (t->n_bad != 0u) free(t->bad[--t->n_bad].key);
    t->eng   = NULL;
    t->open  = false;
    t->nodes = false;
    t->waits = false;
}

void stm_dead_tree_place(stm_dead_tree *t, stm_bootstrap *boot, stm_bdev *bdev,
                         const stm_btree_crypt_ctx *cx)
{
    dt_drop_engine(t);
    /* No snapshot names a node of this tree: they go straight back. */
    t->store = (stm_engine_store_ctx){ .boot = boot, .bdev = bdev };
    t->cx    = *cx;
}

void stm_dead_tree_load(stm_dead_tree *t, const stm_tree_image_root *root)
{
    dt_drop_engine(t);
    t->durable = *root;
    t->lost    = false;
    t->damaged = t->again = 0;
}

void stm_dead_tree_close(stm_dead_tree *t)
{
    dt_drop_engine(t);
    t->durable = (stm_tree_image_root){ 0 };
}

static stm_status dt_open(const stm_dead_tree *t, stm_engine_store_ctx *store,
                          stm_btree_engine **out)
{
    stm_status s = t->durable.paddr == 0
        ? stm_btree_engine_create(&STM_ENGINE_STORE_VT, store, &t->cx,
                                  STM_TREE_IMAGE_ID_DEAD, out)
        : stm_btree_engine_open(&STM_ENGINE_STORE_VT, store, &t->cx,
                                STM_TREE_IMAGE_ID_DEAD, t->durable.paddr,
                                t->durable.gen, t->durable.csum, out);
    if (s == STM_OK) {
        stm_btree_engine_own_nodes_only(*out);
        stm_btree_engine_go_past_unreadable(*out);
    }
    return s;
}

static stm_status dt_want(stm_dead_tree *t)
{
    if (t->open) return STM_EBUSY;
    return t->eng ? STM_OK : dt_open(t, &t->store, &t->eng);
}

/* ---- Entries. ------------------------------------------------------------- */

/* `why` a path to a key from `lo` on did not read. A damaged node goes out of the
 * tree, so that the next try gets on (STM_OK): what it held is lost, and only the
 * space of what that names. Or it reads after all, and stays in memory. Anything
 * else may read the next time. */
static stm_status dt_mend(stm_dead_tree *t, const uint8_t *lo, size_t lo_len,
                          const uint8_t *hi, size_t hi_len, stm_status why)
{
    if (why != STM_ECORRUPT) return why;
    uint64_t cut = 0, again = 0;
    const stm_status s = stm_btree_engine_cut_unreadable(t->eng, lo, lo_len, hi,
                                                         hi_len, 1u, &cut, &again);
    t->damaged += cut;
    t->again   += again;
    if (again != 0u) t->grown = true;
    return s == STM_OK && cut + again == 0u ? why : s;
}

bool stm_dead_tree_broken(const stm_dead_tree *t)
{
    uint64_t since;
    return t->n_bad != 0u || stm_btree_engine_left_out(t->eng, &since) + since != 0u;
}

bool stm_dead_tree_wants_commit(const stm_dead_tree *t)
{
    uint64_t since;
    (void)stm_btree_engine_left_out(t->eng, &since);
    return since != 0u;
}

bool stm_dead_tree_mends(const stm_dead_tree *t)
{
    uint64_t since;
    return t->n_bad != 0u || stm_btree_engine_left_out(t->eng, &since) != 0u;
}

/* What stands under this key is gone, or can be: the next mend leaves it alone. */
static void dt_forget_bad(stm_dead_tree *t, const uint8_t *k, size_t klen)
{
    for (size_t i = 0; i < t->n_bad; i++) {
        if (t->bad[i].len != klen || memcmp(t->bad[i].key, k, klen) != 0) continue;
        free(t->bad[i].key);
        t->bad[i] = t->bad[--t->n_bad];
        return;
    }
}

/* An entry that cannot be, in a node that reads, goes alone. STM_ECORRUPT where its key
 * does not lead to it. */
static stm_status dt_strike(stm_dead_tree *t, const uint8_t *k, size_t klen)
{
    bool found = false;
    const stm_status s = stm_btree_engine_delete(t->eng, k, klen, &found);
    if (s != STM_OK) return s;
    if (!found) return STM_ECORRUPT;
    t->damaged++;
    dt_forget_bad(t, k, klen);
    return STM_OK;
}

static stm_status dt_note_bad(stm_dead_tree *t, const void *k, size_t klen)
{
    for (size_t i = 0; i < t->n_bad; i++)
        if (t->bad[i].len == klen && memcmp(t->bad[i].key, k, klen) == 0)
            return STM_OK;
    if (t->n_bad == sizeof t->bad / sizeof t->bad[0]) return STM_OK;
    uint8_t *key = malloc(klen + 1u);
    if (!key) return STM_ENOMEM;
    memcpy(key, k, klen);
    t->bad[t->n_bad].key = key;
    t->bad[t->n_bad++].len = klen;
    return STM_OK;
}

stm_status stm_dead_tree_mend(stm_dead_tree *t, uint64_t most, uint64_t *spent,
                              uint64_t *again)
{
    *spent = *again = 0;
    if (!stm_dead_tree_broken(t)) return STM_OK;
    if (t->open) return STM_EBUSY;
    for (; t->n_bad != 0u && *spent < most; ++*spent) {
        const size_t last = t->n_bad - 1u;
        stm_status s = dt_want(t);
        if (s == STM_OK) s = dt_strike(t, t->bad[last].key, t->bad[last].len);
        /* It went with its leaf, or its key does not lead to it: the next reading
         * that comes to it says so. */
        if (s == STM_ECORRUPT) dt_forget_bad(t, t->bad[last].key, t->bad[last].len);
        else if (s != STM_OK)  return s;
    }
    /* Under a node that read again in this epoch is what nobody has counted. */
    if (t->grown || *spent == most || !stm_dead_tree_mends(t)) return STM_OK;
    uint64_t cut = 0;
    const stm_status s = stm_btree_engine_cut_left_out(t->eng, most - *spent, &cut,
                                                       again);
    t->damaged += cut;
    t->again   += *again;
    if (*again != 0u) t->grown = true;
    *spent     += cut + *again;
    return s;
}

static stm_status dt_put(stm_dead_tree *t, const stm_dead_entry *e,
                         const uint8_t *k, size_t klen)
{
    stm_status s = STM_OK;
    bool   found = false;
    void  *was = NULL;
    size_t was_len = 0;
    s = stm_btree_engine_lookup(t->eng, k, klen, &found, &was, &was_len);
    if (s != STM_OK) return s;
    stm_dead_entry had = { .count = 0 };
    if (found && dt_decode(k, klen, was, was_len, &had) != STM_OK) {
        /* Nothing that was written: the new one takes its place. */
        t->damaged++;
        found = false;
        had.count = 0;
    }
    free(was);
    if (e->kind != STM_DEAD_COLD) {
        /* A node and a block have one owner, which lets go once. */
        if (found) return STM_EINVAL;
        return stm_btree_engine_insert(t->eng, k, klen, NULL, 0);
    }
    if (had.count > UINT64_MAX - e->count) return STM_ECORRUPT;
    const le64 n = stm_store_le64(had.count + e->count);
    return stm_btree_engine_insert(t->eng, k, klen, n.v, DT_COUNT_LEN);
}

stm_status stm_dead_tree_put(stm_dead_tree *t, const stm_dead_entry *e)
{
    if (!dt_entry_ok(e)) return STM_EINVAL;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (t->fail_next_put != STM_OK) {
        stm_status f = t->fail_next_put;
        t->fail_next_put = STM_OK;
        return f;
    }
#endif
    stm_status s = dt_want(t);
    if (s != STM_OK) return s;
    uint8_t k[STM_DEAD_KEY_MAX];
    const size_t klen = dt_key(k, e);
    /* Each round takes a node out or finds one that reads, or is the last. */
    while ((s = dt_put(t, e, k, klen)) != STM_OK) {
        s = dt_mend(t, k, klen, k, klen, s);
        if (s != STM_OK) return s;
    }
    dt_forget_bad(t, k, klen);
    if (e->kind == STM_DEAD_NODE) t->nodes = true;
    return STM_OK;
}

stm_status stm_dead_tree_take(stm_dead_tree *t, const stm_dead_entry *e)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (t->fail_take_in != 0u && --t->fail_take_in == 0u) return t->fail_take;
#endif
    stm_status s = dt_want(t);
    if (s != STM_OK) return s;
    uint8_t k[STM_DEAD_KEY_MAX];
    const size_t klen = dt_key(k, e);
    bool found = false;
    s = stm_btree_engine_delete(t->eng, k, klen, &found);
    return s == STM_OK && !found ? STM_ECORRUPT : s;
}

void stm_dead_place_first(const stm_dead_range *r, stm_dead_place *at)
{
    at->len = dt_head(at->key, r->kind, r->dataset_id, r->died_lo, r->born_lo);
    at->end = r->died_lo > r->died_hi;
}

uint64_t stm_dead_place_died(const stm_dead_place *at)
{
    return stm_tree_image_key_get(at->key + 9, 8);
}

typedef struct {
    stm_dead_tree  *t;
    uint64_t        born_lo;
    stm_dead_place *at;
    stm_dead_entry *out;
    size_t          cap, n;
    uint64_t       *passed;     /* NULL: what is damaged ends it */
    uint64_t        ahead;      /* once `met`: entries it still goes past */
    bool            met;        /* a damaged node */
    stm_status      err;        /* of the entry under `bad`, the caller's */
    uint8_t        *bad;
    size_t          bad_len;
    bool            again;      /* go on at `at` */
} dt_reading;

static int dt_read_bad(uint64_t paddr, const stm_btree_engine_keys *of, stm_status why,
                       void *ctx)
{
    (void)paddr;
    (void)of;
    dt_reading *r = ctx;
    if (why != STM_ECORRUPT) return 1;
    if (r->passed) {
        ++*r->passed;
        return 0;
    }
    r->met = true;
    return r->ahead == 0u;
}

static int dt_read_one(const void *k, size_t klen, const void *v, size_t vlen,
                       void *ctx)
{
    dt_reading *r = ctx;
    if (r->met) return --r->ahead == 0u;
    stm_dead_entry e;
    if (dt_decode(k, klen, v, vlen, &e) != STM_OK) {
        if (r->passed) {
            r->err = dt_note_bad(r->t, k, klen);
            if (r->err != STM_OK) return 1;
            ++*r->passed;
            return 0;
        }
        r->bad = malloc(klen);
        r->err = r->bad ? STM_ECORRUPT : STM_ENOMEM;
        if (r->bad) memcpy(r->bad, k, r->bad_len = klen);
        return 1;
    }
    if (e.born < r->born_lo) {
        /* A death's entries begin with the oldest. */
        r->at->len = dt_head(r->at->key, e.kind, e.dataset_id, e.died, r->born_lo);
        r->again = true;
        return 1;
    }
    if (r->n == r->cap) {
        memcpy(r->at->key, k, klen);
        r->at->len = klen;
        r->again = true;
        return 1;
    }
    r->out[r->n++] = e;
    return 0;
}

/* Past a damaged node the reading of a step still looks at so many entries, for what
 * else is damaged there: one step then has the nodes the step before it found. */
#define DT_AHEAD 4096u

static stm_status dt_read(stm_dead_tree *t, const uint8_t *hi, size_t hi_len,
                          uint64_t born_lo, stm_dead_place *at, uint64_t *seeks,
                          stm_dead_damage damage, uint64_t *passed,
                          stm_dead_entry *out, size_t cap, size_t *n)
{
    *n = 0;
    if (cap == 0) return STM_EINVAL;
    if (!t->eng && t->durable.paddr == 0) at->end = true;
    if (at->end) return STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (t->fail_next_read != STM_OK) {
        stm_status f = t->fail_next_read;
        t->fail_next_read = STM_OK;
        return f;
    }
    if (t->fail_reads != STM_OK) return t->fail_reads;
#endif
    stm_status s = dt_want(t);
    dt_reading r = { .t = t, .born_lo = born_lo, .at = at, .out = out, .cap = cap,
                     .passed = damage == STM_DEAD_PASS ? passed : NULL };
    while (s == STM_OK && r.n < cap && *seeks > 0) {
        --*seeks;
        r.again = false;
        r.ahead = damage == STM_DEAD_STRIKE ? DT_AHEAD : 0u;
        const stm_dead_place from = *at;
        const size_t had = r.n;
        s = stm_btree_engine_scan_range_salvage(t->eng, from.key, from.len, hi,
                                                hi_len, dt_read_one, dt_read_bad,
                                                &r);
        if (s == STM_OK && r.met) s = STM_ECORRUPT;
        if (s == STM_OK && r.err == STM_OK) {
            if (r.again) continue;
            at->end = true;
            break;
        }
        /* Once more from here, without what was damaged. */
        if (s == STM_OK) {
            s = damage != STM_DEAD_STOP && r.bad ? dt_strike(t, r.bad, r.bad_len)
                                                 : r.err;
            free(r.bad);
            r.bad = NULL;
        } else if (damage == STM_DEAD_CUT) {
            s = dt_mend(t, from.key, from.len, hi, hi_len, s);
        }
        r.met = false;
        r.err = STM_OK;
        r.n   = had;
        *at   = from;
    }
    if (s == STM_OK) *n = r.n;
    return s;
}

stm_status stm_dead_tree_read(stm_dead_tree *t, const stm_dead_range *r,
                              stm_dead_place *at, uint64_t *seeks,
                              stm_dead_damage damage, uint64_t *passed,
                              stm_dead_entry *out, size_t cap, size_t *n)
{
    uint8_t hi[STM_DEAD_KEY_MAX];
    size_t len = dt_head(hi, r->kind, r->dataset_id, r->died_hi, UINT64_MAX);
    memset(hi + len, 0xff, sizeof hi - len);
    return dt_read(t, hi, sizeof hi, r->born_lo, at, seeks, damage, passed, out,
                   cap, n);
}

stm_status stm_dead_tree_read_kind(stm_dead_tree *t, uint8_t kind, stm_dead_place *at,
                                   uint64_t *passed, stm_dead_entry *out,
                                   size_t cap, size_t *n)
{
    const uint8_t after[1] = { (uint8_t)(kind + 1u) };
    if (at->len == 0) {
        at->key[0] = kind;
        at->len = 1u;
    }
    uint64_t seeks = 1u;
    return dt_read(t, after, sizeof after, 0u, at, &seeks, STM_DEAD_PASS, passed,
                   out, cap, n);
}

void stm_dead_tree_forget_leaves(stm_dead_tree *t)
{
    if (t->eng) (void)stm_btree_engine_drop_leaves(t->eng, UINT64_MAX);
}

/* ---- The commit. ---------------------------------------------------------- */

stm_status stm_dead_tree_flush(stm_dead_tree *t, uint64_t gen,
                               stm_tree_image_root *out)
{
    if (t->open) return STM_EBUSY;
    *out = t->durable;
    if (!t->eng || (t->durable.paddr == 0 && stm_btree_engine_untouched(t->eng)))
        return STM_OK;
    stm_status s = stm_btree_engine_commit_flush(t->eng, gen, &t->next.paddr,
                                                 &t->next.gen, t->next.csum);
    if (s != STM_OK) {
        /* What was put and taken went with the engine's memory. */
        dt_drop_engine(t);
        t->lost = true;
        return s;
    }
    t->open = true;
    *out = t->next;
    return STM_OK;
}

stm_status stm_dead_tree_finalize(stm_dead_tree *t, bool took)
{
    if (t->open) {
        if (!took) stm_btree_engine_commit_unproven(t->eng);
        const stm_status s = stm_btree_engine_commit_finalize(t->eng);
        if (s != STM_OK) return s;
    }
    t->grown = false;
    t->waits = !took && stm_dead_tree_wants_commit(t);
    if (!t->open) return STM_OK;
    t->durable = t->next;
    t->open    = false;
    t->nodes   = false;
    /* What a delete read, and what was written before: the next drops go to
     * the leaves this commit wrote. */
    (void)stm_btree_engine_drop_leaves(t->eng, t->durable.gen);
    return STM_OK;
}

bool stm_dead_tree_abort(stm_dead_tree *t)
{
    const bool wrote = t->open && (t->next.paddr != t->durable.paddr ||
                                   t->next.gen != t->durable.gen);
    const bool lost = wrote || t->nodes || t->lost;
    if (t->open && stm_btree_engine_commit_abort(t->eng) != STM_OK) dt_drop_engine(t);
    else if (t->nodes && !wrote)                                    dt_drop_engine(t);
    t->open  = false;
    t->nodes = false;
    t->lost  = false;
    return lost;
}

/* ---- What it takes, where it lies, whether it is right. ------------------- */

stm_status stm_dead_tree_walk_nodes(stm_dead_tree *t, stm_btree_engine_paddr_cb cb,
                                    void *ctx)
{
    if (t->durable.paddr == 0) return STM_OK;
    stm_status s = dt_want(t);
    return s == STM_OK ? stm_btree_engine_walk_paddrs(t->eng, cb, ctx) : s;
}

stm_status stm_dead_tree_verify(const stm_dead_tree *t)
{
    if (t->durable.paddr == 0) return STM_OK;
    /* An engine of its own, so that it reads the medium. */
    stm_engine_store_ctx store = t->store;
    stm_btree_engine *eng = NULL;
    stm_status s = dt_open(t, &store, &eng);
    if (s == STM_OK) s = stm_btree_engine_verify(eng);
    stm_btree_engine_destroy(eng);
    return s;
}

stm_status stm_dead_tree_debt(stm_dead_tree *t, stm_btree_engine_debt *out)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (t->fail_debts != 0u) {
        t->fail_debts--;
        return STM_EIO;
    }
#endif
    *out = (stm_btree_engine_debt){ .fresh = true };
    if (!t->eng && t->durable.paddr == 0) return STM_OK;
    stm_status s = dt_want(t);
    return s == STM_OK ? stm_btree_engine_debt_get(t->eng, out) : s;
}

uint64_t stm_dead_tree_entry_bytes(void)
{
    return stm_btree_engine_leaf_bytes(DT_HEAD_LEN + STM_DEAD_HASH_LEN, DT_COUNT_LEN);
}
