/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * btree_engine — in-memory node primitives.
 *
 * The eng_node structure and the leaf / internal mutation primitives:
 * lower-bound search, child routing, insert / upsert, and the 2-way
 * node splits. See engine_internal.h for the structures and
 * docs/reference/24-btree-engine.md section Split for the split correctness
 * argument (why a 2-way split under ENG_MAX_ITEM_BYTES always yields
 * two well-formed nodes).
 *
 * Allocation discipline: every primitive that can fail does its
 * fallible allocations BEFORE any tree mutation, so an STM_ENOMEM
 * return leaves its node untouched — except eng_split_*, which leaves
 * the input node intact (over-cap but complete) on failure.
 */

#include "engine_internal.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ========================================================================= */
/* Key comparison.                                                            */
/* ========================================================================= */

int eng_key_cmp(const void *a, size_t alen, const void *b, size_t blen)
{
    size_t m = alen < blen ? alen : blen;
    int r = (m == 0) ? 0 : memcmp(a, b, m);
    if (r != 0) return r;
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

/* ========================================================================= */
/* Small helpers.                                                             */
/* ========================================================================= */

/* Duplicate `len` bytes into a fresh buffer; a zero-length input
 * becomes a NULL pointer (so malloc(0) ambiguity never bites). */
static stm_status eng_dup(const void *src, size_t len, uint8_t **out)
{
    if (len == 0) { *out = NULL; return STM_OK; }
    uint8_t *p = malloc(len);
    if (!p) return STM_ENOMEM;
    memcpy(p, src, len);
    *out = p;
    return STM_OK;
}

static stm_status grow_entries(eng_node *n, uint32_t want)
{
    if (n->entries_cap >= want) return STM_OK;
    uint32_t nc = n->entries_cap ? n->entries_cap * 2u : 8u;
    if (nc < want) nc = want;
    eng_entry *p = realloc(n->entries, (size_t)nc * sizeof *p);
    if (!p) return STM_ENOMEM;
    n->entries = p;
    n->entries_cap = nc;
    return STM_OK;
}

static stm_status grow_pivots(eng_node *n, uint32_t want)
{
    if (n->pivots_cap >= want) return STM_OK;
    uint32_t nc = n->pivots_cap ? n->pivots_cap * 2u : 8u;
    if (nc < want) nc = want;
    eng_pivot *p = realloc(n->pivots, (size_t)nc * sizeof *p);
    if (!p) return STM_ENOMEM;
    n->pivots = p;
    n->pivots_cap = nc;
    return STM_OK;
}

static stm_status grow_children(eng_node *n, uint32_t want)
{
    if (n->children_cap >= want) return STM_OK;
    uint32_t nc = n->children_cap ? n->children_cap * 2u : 8u;
    if (nc < want) nc = want;
    eng_child *p = realloc(n->children, (size_t)nc * sizeof *p);
    if (!p) return STM_ENOMEM;
    n->children = p;
    n->children_cap = nc;
    return STM_OK;
}

/* ========================================================================= */
/* Node lifecycle.                                                            */
/* ========================================================================= */

/* 9.8-LF-1: per-node concurrency-substrate initialisation.
 *
 * `chain_head` + `chain_depth` are zero from calloc — explicit
 * atomic_init makes the publication explicit and traps the (rare)
 * platform where _Atomic types need non-trivial init.
 * `flush_mu` is pthread_mutex_init; pthread_mutex_destroy in
 * eng_node_free. */
static stm_status node_init_chain_substrate(eng_node *n)
{
    atomic_init(&n->chain_head, NULL);
    atomic_init(&n->chain_depth, 0u);
    if (pthread_mutex_init(&n->flush_mu, NULL) != 0)
        return STM_ENOMEM;
    return STM_OK;
}

eng_node *eng_node_new_leaf(void)
{
    eng_node *n = calloc(1, sizeof *n);
    if (!n) return NULL;
    n->is_leaf = true;
    n->dirty   = true;          /* fresh in RAM — never written */
    if (node_init_chain_substrate(n) != STM_OK) { free(n); return NULL; }
    return n;
}

eng_node *eng_node_new_internal(void)
{
    eng_node *n = calloc(1, sizeof *n);
    if (!n) return NULL;
    n->is_leaf = false;
    n->dirty   = true;
    if (node_init_chain_substrate(n) != STM_OK) { free(n); return NULL; }
    return n;
}

eng_node *eng_node_new_internal_sized(uint32_t np, uint32_t nc)
{
    eng_node *n = eng_node_new_internal();
    if (!n) return NULL;
    if (grow_pivots(n, np) != STM_OK || grow_children(n, nc) != STM_OK) {
        eng_node_free(n);
        return NULL;
    }
    /* Zero the slots so a partially-populated node is always safe to
     * free (eng_node_free_recursive dereferences child.mem). */
    if (n->pivots)
        memset(n->pivots, 0, (size_t)n->pivots_cap * sizeof *n->pivots);
    if (n->children)
        memset(n->children, 0, (size_t)n->children_cap * sizeof *n->children);
    return n;
}

void eng_delta_free(eng_delta *d)
{
    if (!d) return;
    free(d->key);
    free(d->value);
    free(d);
}

/* The chain SEAL sentinel (9.8-BE-prepend) — compared by address,
 * never dereferenced or freed. See engine_internal.h. */
eng_delta eng_chain_sealed_sentinel;

/* The child-slot TOMBSTONE — same discipline. */
eng_node eng_child_tombstone;

eng_delta *eng_delta_new(eng_delta_op op, uint64_t seq,
                         const void *key, uint32_t key_len,
                         const void *value, uint32_t value_len)
{
    eng_delta *d = eng_buf_alloc(sizeof *d);
    if (!d) return NULL;
    memset(d, 0, sizeof *d);
    d->op  = op;
    d->seq = seq;
    if (key_len) {
        d->key = eng_buf_alloc(key_len);
        if (!d->key) { free(d); return NULL; }
        memcpy(d->key, key, key_len);
        d->key_len = key_len;
    }
    if (value_len) {
        d->value = eng_buf_alloc(value_len);
        if (!d->value) { free(d->key); free(d); return NULL; }
        memcpy(d->value, value, value_len);
        d->value_len = value_len;
    }
    return d;
}

void eng_delta_chain_free(void *head)
{
    eng_delta *d = head;
    while (d) {
        eng_delta *next = d->next;
        eng_delta_free(d);
        d = next;
    }
}

/* Drain any residual delta chain at node-destroy. Safe whether the
 * chain is empty (the LF-1 steady state, every node) or carries
 * mutations a writer prepended after LF-2; either way the deltas die
 * with the node. Single-threaded: destroy is the engine teardown
 * path, no concurrent reader / writer can be touching the node.
 *
 * LF-2 retires consolidated deltas via EBR; this path frees only the
 * never-consolidated residue at engine destroy. */
static void node_drain_chain(eng_node *n)
{
    eng_delta *d = atomic_load_explicit(&n->chain_head, memory_order_relaxed);
    atomic_store_explicit(&n->chain_head, NULL, memory_order_relaxed);
    /* A sealed husk (its chain was detached by a consolidator; the
     * sentinel marks it) has nothing left to drain — and the sentinel
     * itself must never be freed. */
    if (d == ENG_CHAIN_SEALED) return;
    while (d) {
        eng_delta *next = d->next;
        eng_delta_free(d);
        d = next;
    }
}

void eng_msg_array_free(eng_msg *msgs, uint32_t n)
{
    if (!msgs) return;
    for (uint32_t i = 0; i < n; i++) {
        free(msgs[i].key);
        free(msgs[i].value);
    }
    free(msgs);
}

size_t eng_msgs_region_bytes(const eng_msg *msgs, uint32_t n)
{
    size_t s = 0;
    for (uint32_t i = 0; i < n; i++)
        s += (size_t)STM_BTNODE_MSG_HDR_SIZE +
             msgs[i].key_len + msgs[i].value_len;
    return s;
}

size_t eng_leaf_entry_bytes(size_t key_len, size_t val_len)
{
    size_t hdr_key = (size_t)STM_BTNODE_ENTRY_HDR_SIZE + key_len +
                     ENG_VAL_TAG_SIZE;
    return eng_value_spills(key_len, val_len)
           ? hdr_key + ENG_SPILL_INDIRECT_SIZE
           : hdr_key + val_len;
}

uint64_t eng_msgs_put_bytes(const eng_msg *msgs, uint32_t n)
{
    uint64_t b = 0;
    for (uint32_t i = 0; i < n; i++)
        if (msgs[i].op == ENG_DELTA_INSERT)
            b += eng_leaf_entry_bytes(msgs[i].key_len, msgs[i].value_len);
    return b;
}

uint32_t eng_msgs_count_puts(const eng_msg *msgs, uint32_t n)
{
    uint32_t puts = 0;
    for (uint32_t i = 0; i < n; i++)
        if (msgs[i].op == ENG_DELTA_INSERT) puts++;
    return puts;
}

void eng_split_vec_free_deep(eng_split_vec *vec)
{
    if (!vec) return;
    for (uint32_t i = 0; i < vec->n; i++) {
        free(vec->v[i].sep_key);
        eng_node_free_recursive(vec->v[i].right);
    }
    free(vec->v);
    vec->v   = NULL;
    vec->n   = 0;
    vec->cap = 0;
}

/* R172 F5: the buffer machinery's hooked allocator — see the
 * engine_internal.h contract. Countdown semantics: a test stores
 * N >= 0 and the (N+1)-th hooked allocation returns NULL. */
_Atomic(int) eng_test_oom_countdown = -1;

void *eng_buf_alloc(size_t sz)
{
    if (atomic_load_explicit(&eng_test_oom_countdown,
                             memory_order_relaxed) >= 0 &&
        atomic_fetch_sub_explicit(&eng_test_oom_countdown, 1,
                                  memory_order_relaxed) == 0)
        return NULL;
    return malloc(sz);
}

void *eng_buf_realloc(void *p, size_t sz)
{
    if (atomic_load_explicit(&eng_test_oom_countdown,
                             memory_order_relaxed) >= 0 &&
        atomic_fetch_sub_explicit(&eng_test_oom_countdown, 1,
                                  memory_order_relaxed) == 0)
        return NULL;
    return realloc(p, sz);
}

void eng_node_free(eng_node *n)
{
    if (!n) return;
    node_drain_chain(n);
    pthread_mutex_destroy(&n->flush_mu);
    eng_msg_array_free(n->buf_msgs, n->buf_count);
    for (uint32_t i = 0; i < n->n_entries; i++) {
        free(n->entries[i].key);
        free(n->entries[i].val);
        if (n->entries[i].spill) {       /* spilled-value chain bookkeeping */
            free(n->entries[i].spill->blocks);
            free(n->entries[i].spill);
        }
    }
    free(n->entries);
    for (uint32_t i = 0; i < n->n_pivots; i++)
        free(n->pivots[i].key);
    free(n->pivots);
    free(n->children);
    free(n);
}

/* The `depth` cap is defence in depth: the in-memory tree is always a
 * strict tree of depth <= ENG_MAX_DEPTH (load_child rejects DAGs and
 * cycles, node_insert is depth-capped), so the cap never fires. If it
 * ever did, the deeper subtree leaks rather than the recursion blowing
 * the stack — the safe failure mode for a destructor. */
static void node_free_rec(eng_node *n, uint32_t depth)
{
    if (!n) return;
    if (!n->is_leaf && depth <= ENG_MAX_DEPTH) {
        /* An internal node has n_pivots + 1 children. */
        uint32_t nc = n->n_pivots + 1u;
        for (uint32_t i = 0; i < nc; i++) {
            if (n->children && n->children[i].mem)
                node_free_rec(n->children[i].mem, depth + 1u);
        }
    }
    eng_node_free(n);
}

void eng_node_free_recursive(eng_node *n)
{
    node_free_rec(n, 0);
}

/* ========================================================================= */
/* Resident-tree clone (9.8-BE-prepend).                                      */
/* ========================================================================= */

/* Allocate a bare clone-node via the OOM-injectable allocator,
 * mirroring eng_node_new_*'s init (fresh chain substrate, fresh
 * flush_mu). Counts start zero and are advanced only past fully-owned
 * elements, so eng_node_free_recursive is safe on a partial clone at
 * any bail point. */
static eng_node *clone_node_bare(const eng_node *src)
{
    eng_node *c = eng_buf_alloc(sizeof *c);
    if (!c) return NULL;
    memset(c, 0, sizeof *c);
    c->is_leaf = src->is_leaf;
    c->dirty   = src->dirty;
    c->paddr   = src->paddr;
    c->gen     = src->gen;
    memcpy(c->csum, src->csum, STM_BTNODE_CSUM_SIZE);
    c->seq_hw  = src->seq_hw;
    c->acct_msgs = src->acct_msgs;
    c->acct_puts = src->acct_puts;
    c->acct_put_bytes = src->acct_put_bytes;
    atomic_init(&c->chain_head, NULL);
    atomic_init(&c->chain_depth, 0u);
    if (pthread_mutex_init(&c->flush_mu, NULL) != 0) { free(c); return NULL; }
    return c;
}

/* Deep-copy `len` bytes via the OOM-injectable allocator; zero-length
 * stays NULL (the eng_dup convention). */
static stm_status clone_dup(const void *src, size_t len, uint8_t **out)
{
    if (len == 0) { *out = NULL; return STM_OK; }
    uint8_t *p = eng_buf_alloc(len);
    if (!p) return STM_ENOMEM;
    memcpy(p, src, len);
    *out = p;
    return STM_OK;
}

static eng_node *node_clone_rec(const eng_node *n, uint32_t depth)
{
    if (depth > ENG_MAX_DEPTH) return NULL;

    eng_node *c = clone_node_bare(n);
    if (!c) return NULL;

    if (n->is_leaf) {
        if (n->n_entries) {
            c->entries = eng_buf_alloc((size_t)n->n_entries
                                       * sizeof *c->entries);
            if (!c->entries) goto fail;
            memset(c->entries, 0,
                   (size_t)n->n_entries * sizeof *c->entries);
            c->entries_cap = n->n_entries;
            for (uint32_t i = 0; i < n->n_entries; i++) {
                const eng_entry *e = &n->entries[i];
                eng_entry ce = { 0 };
                if (clone_dup(e->key, e->key_len, &ce.key) != STM_OK)
                    goto fail;
                ce.key_len = e->key_len;
                if (clone_dup(e->val, e->val_len, &ce.val) != STM_OK) {
                    free(ce.key);
                    goto fail;
                }
                ce.val_len = e->val_len;
                if (e->spill) {
                    eng_spill *sp = eng_buf_alloc(sizeof *sp);
                    if (!sp) { free(ce.key); free(ce.val); goto fail; }
                    *sp = *e->spill;
                    sp->blocks = NULL;
                    if (e->spill->n_blocks) {
                        sp->blocks = eng_buf_alloc(
                            (size_t)e->spill->n_blocks * sizeof *sp->blocks);
                        if (!sp->blocks) {
                            free(sp); free(ce.key); free(ce.val);
                            goto fail;
                        }
                        memcpy(sp->blocks, e->spill->blocks,
                               (size_t)e->spill->n_blocks
                               * sizeof *sp->blocks);
                    }
                    ce.spill = sp;
                }
                c->entries[i] = ce;
                c->n_entries  = i + 1u;
            }
        }
        return c;
    }

    /* Internal: pivots, then children structs (mem NULLed), then the
     * recursive child clones, then the message buffer. */
    uint32_t nc = n->n_pivots + 1u;
    if (n->n_pivots) {
        c->pivots = eng_buf_alloc((size_t)n->n_pivots * sizeof *c->pivots);
        if (!c->pivots) goto fail;
        memset(c->pivots, 0, (size_t)n->n_pivots * sizeof *c->pivots);
        c->pivots_cap = n->n_pivots;
        for (uint32_t i = 0; i < n->n_pivots; i++) {
            uint8_t *k = NULL;
            if (clone_dup(n->pivots[i].key, n->pivots[i].key_len, &k)
                != STM_OK)
                goto fail;
            c->pivots[i].key     = k;
            c->pivots[i].key_len = n->pivots[i].key_len;
            c->n_pivots          = i + 1u;
        }
    }
    /* All pivots owned; pin the count for the child loop + free paths. */
    c->n_pivots = n->n_pivots;

    c->children = eng_buf_alloc((size_t)nc * sizeof *c->children);
    if (!c->children) goto fail;
    c->children_cap = nc;
    for (uint32_t i = 0; i < nc; i++) {
        /* Field-wise, mem via the acquire helper — a racing wait-free
         * cold descent may CAS-link the source slot mid-copy, and a
         * whole-struct copy would read it plainly (R174 F3). */
        const eng_child *sc = &n->children[i];
        c->children[i].paddr   = sc->paddr;
        c->children[i].gen     = sc->gen;
        memcpy(c->children[i].csum, sc->csum, STM_BTNODE_CSUM_SIZE);
        c->children[i].is_leaf = sc->is_leaf;
        c->children[i].mem     = NULL;
    }
    for (uint32_t i = 0; i < nc; i++) {
        /* Acquire: NULL keeps the cold bptr (the shadow loads from
         * disk on demand); non-NULL is a fully-built child. */
        eng_node *src_child = eng_child_mem_acquire(&n->children[i]);
        if (!src_child) continue;
        eng_node *cc = node_clone_rec(src_child, depth + 1u);
        if (!cc) goto fail;
        c->children[i].mem = cc;
    }

    if (n->buf_count) {
        c->buf_msgs = eng_buf_alloc((size_t)n->buf_count
                                    * sizeof *c->buf_msgs);
        if (!c->buf_msgs) goto fail;
        memset(c->buf_msgs, 0, (size_t)n->buf_count * sizeof *c->buf_msgs);
        for (uint32_t i = 0; i < n->buf_count; i++) {
            const eng_msg *m = &n->buf_msgs[i];
            eng_msg cm = { 0 };
            cm.op  = m->op;
            cm.seq = m->seq;
            if (clone_dup(m->key, m->key_len, &cm.key) != STM_OK)
                goto fail;
            cm.key_len = m->key_len;
            if (clone_dup(m->value, m->value_len, &cm.value) != STM_OK) {
                free(cm.key);
                goto fail;
            }
            cm.value_len   = m->value_len;
            c->buf_msgs[i] = cm;
            c->buf_count   = i + 1u;
        }
    }
    return c;

fail:
    eng_node_free_recursive(c);
    return NULL;
}

eng_node *eng_node_clone_resident(const eng_node *n)
{
    if (!n) return NULL;
    return node_clone_rec(n, 0);
}

eng_node *eng_node_clone_shallow(const eng_node *n)
{
    eng_node *c = clone_node_bare(n);
    if (!c) return NULL;

    if (n->n_pivots) {
        c->pivots = eng_buf_alloc((size_t)n->n_pivots * sizeof *c->pivots);
        if (!c->pivots) goto fail;
        memset(c->pivots, 0, (size_t)n->n_pivots * sizeof *c->pivots);
        c->pivots_cap = n->n_pivots;
        for (uint32_t i = 0; i < n->n_pivots; i++) {
            uint8_t *k = NULL;
            if (clone_dup(n->pivots[i].key, n->pivots[i].key_len, &k)
                != STM_OK)
                goto fail;
            c->pivots[i].key     = k;
            c->pivots[i].key_len = n->pivots[i].key_len;
            c->n_pivots          = i + 1u;
        }
    }
    c->n_pivots = n->n_pivots;

    if (!n->is_leaf) {
        uint32_t nc = n->n_pivots + 1u;
        c->children = eng_buf_alloc((size_t)nc * sizeof *c->children);
        if (!c->children) goto fail;
        c->children_cap = nc;
        for (uint32_t i = 0; i < nc; i++) {
            /* Field-wise; the shared-inheritance mem read goes through
             * the acquire helper (a wait-free cold descent may be
             * CAS-linking it right now — R174 F3: a whole-struct copy
             * would read the racing field plainly). */
            const eng_child *sc = &n->children[i];
            c->children[i].paddr   = sc->paddr;
            c->children[i].gen     = sc->gen;
            memcpy(c->children[i].csum, sc->csum, STM_BTNODE_CSUM_SIZE);
            c->children[i].is_leaf = sc->is_leaf;
            c->children[i].mem     = eng_child_mem_acquire(sc);
        }
    }

    if (n->buf_count) {
        c->buf_msgs = eng_buf_alloc((size_t)n->buf_count
                                    * sizeof *c->buf_msgs);
        if (!c->buf_msgs) goto fail;
        memset(c->buf_msgs, 0, (size_t)n->buf_count * sizeof *c->buf_msgs);
        for (uint32_t i = 0; i < n->buf_count; i++) {
            const eng_msg *m = &n->buf_msgs[i];
            eng_msg cm = { 0 };
            cm.op  = m->op;
            cm.seq = m->seq;
            if (clone_dup(m->key, m->key_len, &cm.key) != STM_OK)
                goto fail;
            cm.key_len = m->key_len;
            if (clone_dup(m->value, m->value_len, &cm.value) != STM_OK) {
                free(cm.key);
                goto fail;
            }
            cm.value_len   = m->value_len;
            c->buf_msgs[i] = cm;
            c->buf_count   = i + 1u;
        }
    }

    /* The mini's clone source is always an internal root (no entries);
     * entries handling deliberately absent — assert-by-construction. */
    return c;

fail:
    /* SINGLE-node free: the shared children[].mem still belong to the
     * live tree. */
    eng_node_free(c);
    return NULL;
}

/* ========================================================================= */
/* Search.                                                                    */
/* ========================================================================= */

uint32_t eng_leaf_lower_bound(const eng_node *n,
                               const void *key, size_t key_len,
                               bool *out_found)
{
    uint32_t lo = 0, hi = n->n_entries;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        int c = eng_key_cmp(n->entries[mid].key, n->entries[mid].key_len,
                            key, key_len);
        if (c < 0) lo = mid + 1u;
        else       hi = mid;
    }
    if (out_found) {
        *out_found = (lo < n->n_entries) &&
                     eng_key_cmp(n->entries[lo].key, n->entries[lo].key_len,
                                 key, key_len) == 0;
    }
    return lo;
}

uint32_t eng_pivot_child_for(const eng_node *n,
                              const void *key, size_t key_len)
{
    /* Child index = count of pivots <= key (= first pivot > key). */
    uint32_t lo = 0, hi = n->n_pivots;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        int c = eng_key_cmp(n->pivots[mid].key, n->pivots[mid].key_len,
                            key, key_len);
        if (c <= 0) lo = mid + 1u;
        else        hi = mid;
    }
    return lo;
}

/* ========================================================================= */
/* Encoded-payload sizing (matches the btnode codec).                         */
/* ========================================================================= */

bool eng_value_spills(size_t key_len, size_t val_len)
{
    return (size_t)STM_BTNODE_ENTRY_HDR_SIZE + key_len +
           ENG_VAL_TAG_SIZE + val_len > ENG_MAX_ITEM_BYTES;
}

/* On-disk encoded size of one leaf entry: the 8-byte btnode entry
 * header + key + the [tag][payload] value field. The payload is the
 * value inline, or — when the value spills — the fixed indirection
 * record. Every accepted entry is <= ENG_MAX_ITEM_BYTES (the insert
 * path refuses a key too large to fit even a spilled entry), so the
 * 2-way split correctness argument holds for spilled entries too. */
static size_t leaf_entry_ondisk_bytes(const eng_entry *e)
{
    return eng_leaf_entry_bytes(e->key_len, e->val_len);
}

size_t eng_leaf_payload_bytes(const eng_node *n)
{
    size_t s = 0;
    for (uint32_t i = 0; i < n->n_entries; i++)
        s += leaf_entry_ondisk_bytes(&n->entries[i]);
    return s;
}

size_t eng_internal_payload_bytes(const eng_node *n)
{
    size_t s = (size_t)(n->n_pivots + 1u) * STM_BTNODE_CHILD_BPTR_SIZE;
    for (uint32_t i = 0; i < n->n_pivots; i++)
        s += (size_t)4u + n->pivots[i].key_len;
    return s;
}

/* ========================================================================= */
/* Leaf insert / upsert.                                                       */
/* ========================================================================= */

stm_status eng_leaf_put(eng_node *n,
                         const void *key, size_t key_len,
                         const void *val, size_t val_len)
{
    bool found = false;
    uint32_t i = eng_leaf_lower_bound(n, key, key_len, &found);

    if (found) {
        /* Upsert: replace the value, keep the key. */
        uint8_t *vc = NULL;
        stm_status s = eng_dup(val, val_len, &vc);
        if (s != STM_OK) return s;
        free(n->entries[i].val);
        n->entries[i].val     = vc;
        n->entries[i].val_len = (uint32_t)val_len;
        /* The value changed — if it has an on-disk spill chain that
         * chain is now stale (commit rewrites it, supersedes the old
         * one). A value that newly crosses the inline bound gets its
         * eng_spill allocated by leaf_sync_spill at commit. */
        if (n->entries[i].spill)
            n->entries[i].spill->dirty = true;
        return STM_OK;
    }

    /* Insert a new entry at index i. All fallible work first. */
    uint8_t *kc = NULL, *vc = NULL;
    stm_status s = eng_dup(key, key_len, &kc);
    if (s != STM_OK) return s;
    s = eng_dup(val, val_len, &vc);
    if (s != STM_OK) { free(kc); return s; }
    s = grow_entries(n, n->n_entries + 1u);
    if (s != STM_OK) { free(kc); free(vc); return s; }

    /* Infallible from here. */
    memmove(&n->entries[i + 1u], &n->entries[i],
            (size_t)(n->n_entries - i) * sizeof(eng_entry));
    n->entries[i].key     = kc;
    n->entries[i].key_len = (uint32_t)key_len;
    n->entries[i].val     = vc;
    n->entries[i].val_len = (uint32_t)val_len;
    n->entries[i].spill   = NULL;        /* on-disk form decided at commit;
                                          * MUST clear — memmove aliased the
                                          * shifted slot's spill into [i] */
    n->n_entries++;
    return STM_OK;
}

stm_status eng_leaf_append(eng_node *n,
                            const void *key, size_t key_len,
                            const void *val, size_t val_len)
{
    /* Append to the tail — used only by the in-order node load, where
     * the codec already delivers entries sorted. */
    uint8_t *kc = NULL, *vc = NULL;
    stm_status s = eng_dup(key, key_len, &kc);
    if (s != STM_OK) return s;
    s = eng_dup(val, val_len, &vc);
    if (s != STM_OK) { free(kc); return s; }
    s = grow_entries(n, n->n_entries + 1u);
    if (s != STM_OK) { free(kc); free(vc); return s; }
    n->entries[n->n_entries].key     = kc;
    n->entries[n->n_entries].key_len = (uint32_t)key_len;
    n->entries[n->n_entries].val     = vc;
    n->entries[n->n_entries].val_len = (uint32_t)val_len;
    n->entries[n->n_entries].spill   = NULL;   /* leaf-load attaches it for
                                                * a spilled entry */
    n->n_entries++;
    return STM_OK;
}

/* ========================================================================= */
/* Leaf delete (9.6-impl-4a).                                                  */
/* ========================================================================= */

stm_status eng_leaf_remove(eng_node *n, uint32_t idx, paddr_vec *orphan_sink)
{
    eng_entry *e  = &n->entries[idx];
    eng_spill *sp = e->spill;
    bool has_chain = sp && sp->n_blocks > 0u;

    /* Fallible work first — on STM_ENOMEM the leaf is left untouched.
     * A spilled entry's on-disk chain outlives the entry that named
     * it: route its block paddrs to the orphan sink so commit can
     * supersede them (leaf_sync_spill walks only LIVE entries and
     * could not otherwise see a removed entry's chain). */
    if (has_chain) {
        stm_status s = paddr_vec_reserve(orphan_sink, sp->n_blocks);
        if (s != STM_OK) return s;
    }

    /* Infallible from here. */
    if (has_chain) {
        for (uint32_t j = 0; j < sp->n_blocks; j++)
            (void)paddr_vec_push(orphan_sink, sp->blocks[j], sp->head_gen);   /* reserved */
    }
    free(e->key);
    free(e->val);
    if (sp) { free(sp->blocks); free(sp); }

    /* Shift the tail down. The vacated last slot is left stale (a
     * struct-copy of the new last entry) but n_entries excludes it,
     * so it is never freed; a later append / insert overwrites it.
     * Unlike eng_leaf_put's insert (memmove UP, then a NEW entry
     * written at the aliased slot), this memmove DOWN writes no new
     * entry, so no spill-pointer clearing is needed. */
    memmove(&n->entries[idx], &n->entries[idx + 1u],
            (size_t)(n->n_entries - idx - 1u) * sizeof(eng_entry));
    n->n_entries--;
    return STM_OK;
}

/* ========================================================================= */
/* Internal splice.                                                            */
/* ========================================================================= */

stm_status eng_internal_reserve_splice(eng_node *n)
{
    stm_status s = grow_pivots(n, n->n_pivots + 1u);
    if (s != STM_OK) return s;
    return grow_children(n, n->n_pivots + 2u);
}

void eng_internal_splice(eng_node *n, uint32_t at,
                          uint8_t *sep_key, uint32_t sep_len,
                          eng_node *right_child)
{
    /* Capacity was reserved by eng_internal_reserve_splice — infallible. */
    uint32_t old_nc = n->n_pivots + 1u;

    memmove(&n->pivots[at + 1u], &n->pivots[at],
            (size_t)(n->n_pivots - at) * sizeof(eng_pivot));
    n->pivots[at].key     = sep_key;     /* ownership transfers to n */
    n->pivots[at].key_len = sep_len;

    memmove(&n->children[at + 2u], &n->children[at + 1u],
            (size_t)(old_nc - (at + 1u)) * sizeof(eng_child));
    n->children[at + 1u] = (eng_child){
        .mem     = right_child,
        .paddr   = 0,
        .gen     = 0,
        .is_leaf = right_child->is_leaf,
    };

    n->n_pivots++;
}

stm_status eng_internal_set_pivot(eng_node *n, uint32_t idx,
                                   const void *key, size_t key_len)
{
    /* In-order pivot fill during a node load; the pivots array is
     * pre-sized by eng_node_new_internal_sized. n_pivots tracks the
     * populated prefix so a partial fill stays free-safe. */
    uint8_t *kc = NULL;
    stm_status s = eng_dup(key, key_len, &kc);
    if (s != STM_OK) return s;
    n->pivots[idx].key     = kc;
    n->pivots[idx].key_len = (uint32_t)key_len;
    if (idx + 1u > n->n_pivots) n->n_pivots = idx + 1u;
    return STM_OK;
}

/* ========================================================================= */
/* Splits.                                                                     */
/* ========================================================================= */

bool eng_leaf_ends_with(const eng_node *n, const void *key, size_t key_len)
{
    if (n->n_entries == 0) return false;
    const eng_entry *e = &n->entries[n->n_entries - 1u];
    return eng_key_cmp(e->key, e->key_len, key, key_len) == 0;
}

stm_status eng_split_leaf(eng_node *n, bool at_tail, eng_node **out_right,
                           uint8_t **out_sep_key, uint32_t *out_sep_len)
{
    /* Byte-balanced split: pick the split index m in [1, n_entries-1]
     * that most evenly divides the payload. A balanced split leaves
     * each half ~half-full, so front- and back-insertion both keep
     * O(1) amortised splits — a greedy largest-prefix split would
     * degrade front-insertion to O(n^2). With every entry <= cap/3,
     * a balanced split keeps both halves below 5/6 of the payload cap
     * (reference doc §Split). */
    size_t   total = eng_leaf_payload_bytes(n);
    uint32_t m = 1;
    size_t   best_diff = SIZE_MAX;
    size_t   left_bytes = 0;
    for (uint32_t i = 0; i < n->n_entries; i++) {
        if (i >= 1) {
            size_t right_bytes = total - left_bytes;
            size_t d = (left_bytes > right_bytes) ? (left_bytes - right_bytes)
                                                  : (right_bytes - left_bytes);
            if (d < best_diff) { best_diff = d; m = i; }
        }
        left_bytes += leaf_entry_ondisk_bytes(&n->entries[i]);
    }
    /* Ascending keys never come back to the left half: a balanced split
     * would leave every leaf half empty for good. Only at the tree's end:
     * the commit bound's count of splits allows for this cut in one leaf at
     * a time (ENG_LEAF_RESPLIT_BYTES); elsewhere the same leaf could be cut
     * again after each tenth of a leaf, and it would be left to the
     * commit's merges to undo that. The right half must fit too -- it
     * might not when an earlier split of this leaf failed and left it over
     * the cap. */
    if (at_tail) {
        size_t   left = 0;
        uint32_t k    = 0;
        while (k + 1u < n->n_entries) {
            size_t b = leaf_entry_ondisk_bytes(&n->entries[k]);
            if (left + b > ENG_LEAF_TAIL_FILL) break;
            left += b;
            k++;
        }
        if (k > 0 && total - left <= ENG_PAYLOAD_CAP) m = k;
    }
    /* n overflowed => n_entries >= 2 => m lands in [1, n_entries-1]. */
    if (m == 0 || m >= n->n_entries) return STM_EBACKEND;  /* invariant guard */

    uint32_t rn = n->n_entries - m;
    uint32_t sep_len = n->entries[m].key_len;

    eng_node *r = eng_node_new_leaf();
    if (!r) return STM_ENOMEM;

    uint8_t *sk = NULL;
    stm_status s = eng_dup(n->entries[m].key, sep_len, &sk);
    if (s != STM_OK) { eng_node_free(r); return s; }

    eng_entry *re = malloc((size_t)rn * sizeof *re);
    if (!re) { free(sk); eng_node_free(r); return STM_ENOMEM; }

    /* Infallible: move the right half's entry structs (key/val pointer
     * ownership transfers with them). */
    memcpy(re, &n->entries[m], (size_t)rn * sizeof *re);
    r->entries     = re;
    r->entries_cap = rn;
    r->n_entries   = rn;
    r->dirty       = true;
    n->n_entries   = m;          /* left keeps [0, m) */

    *out_right   = r;
    *out_sep_key = sk;
    *out_sep_len = sep_len;
    return STM_OK;
}

stm_status eng_split_internal(eng_node *n, eng_node **out_right,
                               uint8_t **out_sep_key, uint32_t *out_sep_len)
{
    uint32_t m = n->n_pivots;
    /* An over-cap internal node has m >= 3 under ENG_MAX_ITEM_BYTES
     * (reference doc §Split). The guard is pure defense. */
    if (m < 3) return STM_EBACKEND;

    /* pc[k] = sum of pivot costs (4 + key_len) for pivots [0, k). */
    size_t *pc = malloc((size_t)(m + 1u) * sizeof *pc);
    if (!pc) return STM_ENOMEM;
    pc[0] = 0;
    for (uint32_t k = 0; k < m; k++)
        pc[k + 1u] = pc[k] + (size_t)4u + n->pivots[k].key_len;

    /* Pick the split pivot s in [1, m-2] minimising |left - right|;
     * pivot s is extracted as the separator and lives in neither side.
     * left  = pivots [0, s)   + children [0, s].
     * right = pivots [s+1, m) + children [s+1, m]. */
    uint32_t best_s = 0;
    size_t   best_diff = SIZE_MAX;
    bool     found = false;
    for (uint32_t s = 1; s + 2u <= m; s++) {
        size_t L = pc[s] + (size_t)(s + 1u) * STM_BTNODE_CHILD_BPTR_SIZE;
        size_t R = (pc[m] - pc[s + 1u]) +
                   (size_t)(m - s) * STM_BTNODE_CHILD_BPTR_SIZE;
        /* 9.8-BE (chunk 7b): split products must fit the CARVED
         * pivot/child budget (payload minus the epsilon buffer region),
         * so a future full buffer can never wedge a just-split node. */
        if (L > ENG_INTERNAL_PC_CAP || R > ENG_INTERNAL_PC_CAP) continue;
        size_t d = (L > R) ? (L - R) : (R - L);
        if (!found || d < best_diff) {
            found = true;
            best_diff = d;
            best_s = s;
        }
    }
    free(pc);
    if (!found) return STM_ERANGE;   /* unreachable under ENG_MAX_ITEM_BYTES */

    uint32_t s    = best_s;
    uint32_t r_np = m - s - 1u;      /* >= 1 since s <= m-2 */
    uint32_t r_nc = m - s;           /* = r_np + 1 */
    uint32_t sl   = n->pivots[s].key_len;

    /* 9.8-BE (chunk 7b): PARTITION the message buffer by the separator
     * — a message keyed < sep belongs to the left side, >= sep to the
     * right (== routes right: the separator is extracted, and child
     * s+1 — the right side's child 0 — covers [sep, next)). Leaving a
     * message on the wrong SIDE mis-routes it past that side's pivots
     * forever: the #35 internal_split data-loss class, closed here
     * preemptively before any production writer exists. The stable
     * partition preserves per-side (target_child, seq) order.
     * Allocate-early / commit-late: an ENOMEM here fails the split
     * with n untouched.
     * R172 F1: this partition MUTATES buf_msgs (and frees the old
     * array), so it may only ever run on a node that is not
     * mvcc-published — a wait-free reader holds no rwlock; its safety
     * rests on COW, not exclusion. True today (splits happen on the
     * serial insert path against dirty descent copies); BINDING on
     * chunk 8/9. */
    eng_msg *lm = NULL, *rm = NULL;
    uint32_t lm_n = 0, rm_n = 0;
    if (n->buf_count) {
        lm = eng_buf_alloc((size_t)n->buf_count * sizeof *lm);
        rm = eng_buf_alloc((size_t)n->buf_count * sizeof *rm);
        if (!lm || !rm) { free(lm); free(rm); return STM_ENOMEM; }
        for (uint32_t i = 0; i < n->buf_count; i++) {
            const eng_msg *msg = &n->buf_msgs[i];
            if (eng_key_cmp(msg->key, msg->key_len,
                            n->pivots[s].key, sl) < 0)
                lm[lm_n++] = *msg;           /* struct copy; heap moves */
            else
                rm[rm_n++] = *msg;
        }
    }

    eng_node *r = eng_node_new_internal();
    if (!r) { free(lm); free(rm); return STM_ENOMEM; }

    uint8_t *sk = NULL;
    stm_status st = eng_dup(n->pivots[s].key, sl, &sk);
    if (st != STM_OK) { free(lm); free(rm); eng_node_free(r); return st; }

    eng_pivot *rp = malloc((size_t)r_np * sizeof *rp);
    if (!rp) { free(lm); free(rm); free(sk); eng_node_free(r); return STM_ENOMEM; }
    eng_child *rc = malloc((size_t)r_nc * sizeof *rc);
    if (!rc) { free(lm); free(rm); free(rp); free(sk); eng_node_free(r); return STM_ENOMEM; }

    /* Infallible: move the right half. Pivot key-pointer ownership and
     * child slots (no owned heap) transfer to r. */
    memcpy(rp, &n->pivots[s + 1u], (size_t)r_np * sizeof *rp);
    memcpy(rc, &n->children[s + 1u], (size_t)r_nc * sizeof *rc);
    r->pivots       = rp;
    r->pivots_cap   = r_np;
    r->n_pivots     = r_np;
    r->children     = rc;
    r->children_cap = r_nc;
    r->dirty        = true;

    free(n->pivots[s].key);          /* separator extracted into sk */
    n->n_pivots = s;                 /* left keeps [0, s) pivots, [0, s] kids */

    /* Install the partitioned buffers (infallible from here). The old
     * array is freed WITHOUT its heap (key/value ownership moved into
     * lm/rm by the struct copies above). */
    if (n->buf_count) {
        free(n->buf_msgs);
        n->buf_msgs  = lm_n ? lm : NULL;
        n->buf_count = lm_n;
        if (!lm_n) free(lm);
        r->buf_msgs  = rm_n ? rm : NULL;
        r->buf_count = rm_n;
        if (!rm_n) free(rm);
    }

    *out_right   = r;
    *out_sep_key = sk;
    *out_sep_len = sl;
    return STM_OK;
}

/* ========================================================================= */
/* Merges.                                                                     */
/* ========================================================================= */

stm_status eng_leaf_absorb(eng_node *left, eng_node *right)
{
    if (!left->is_leaf || !right->is_leaf) return STM_EBACKEND;
    uint64_t want = (uint64_t)left->n_entries + right->n_entries;
    if (want > UINT32_MAX) return STM_ERANGE;
    stm_status s = grow_entries(left, (uint32_t)want);
    if (s != STM_OK) return s;
    /* Infallible: the entry structs move, their key / value / spill
     * ownership with them; the right sibling is left empty. */
    if (right->n_entries)
        memcpy(&left->entries[left->n_entries], right->entries,
               (size_t)right->n_entries * sizeof *right->entries);
    left->n_entries += right->n_entries;
    right->n_entries = 0;
    left->dirty = true;
    return STM_OK;
}

stm_status eng_internal_absorb(eng_node *left, uint8_t *sep_key,
                                uint32_t sep_len, eng_node *right)
{
    if (left->is_leaf || right->is_leaf) return STM_EBACKEND;
    if (left->buf_count || right->buf_count) return STM_EBACKEND;
    uint64_t np = (uint64_t)left->n_pivots + 1u + right->n_pivots;
    if (np + 1u > UINT32_MAX) return STM_ERANGE;
    stm_status s = grow_pivots(left, (uint32_t)np);
    if (s != STM_OK) return s;
    s = grow_children(left, (uint32_t)np + 1u);
    if (s != STM_OK) return s;
    /* Infallible: the separator closes the left range and opens the
     * right one; the right sibling's pivots and child slots move after
     * it. */
    uint32_t at = left->n_pivots;
    left->pivots[at].key     = sep_key;
    left->pivots[at].key_len = sep_len;
    if (right->n_pivots)
        memcpy(&left->pivots[at + 1u], right->pivots,
               (size_t)right->n_pivots * sizeof *right->pivots);
    memcpy(&left->children[at + 1u], right->children,
           (size_t)(right->n_pivots + 1u) * sizeof *right->children);
    left->n_pivots = (uint32_t)np;
    for (uint32_t i = 0; i <= right->n_pivots; i++)
        right->children[i].mem = NULL;
    right->n_pivots = 0;
    left->dirty = true;
    return STM_OK;
}

uint8_t *eng_internal_unsplice(eng_node *n, uint32_t at, uint32_t *out_len)
{
    uint32_t old_nc = n->n_pivots + 1u;
    uint8_t *key = n->pivots[at].key;
    *out_len = n->pivots[at].key_len;
    memmove(&n->pivots[at], &n->pivots[at + 1u],
            (size_t)(n->n_pivots - at - 1u) * sizeof(eng_pivot));
    memmove(&n->children[at + 1u], &n->children[at + 2u],
            (size_t)(old_nc - (at + 2u)) * sizeof(eng_child));
    n->n_pivots--;
    n->dirty = true;
    return key;
}
