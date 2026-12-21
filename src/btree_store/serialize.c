/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Tree serialize / deserialize driver (Phase 3 chunk 5c).
 *
 * Algorithm (serialize):
 *   1. Scan the in-RAM tree to collect every (key, value) pair in key
 *      order.
 *   2. Partition the collected entries into leaf-sized chunks, each
 *      ≤ STM_BTNODE_PAYLOAD_MAX bytes.
 *   3. For each leaf chunk: reserve a node paddr via the vtable,
 *      encode with stm_btnode_leaf_encode, write.
 *   4. If > 1 leaf, build a single internal node whose pivots are the
 *      first-key of each leaf after the first, and whose N+1 children
 *      are the leaf paddrs. Chunk 5c caps depth at 2 levels —
 *      STM_ENOTSUPPORTED if the internal encoding would exceed
 *      STM_BTNODE_PAYLOAD_MAX.
 *   5. Return the root paddr.
 *
 * Algorithm (deserialize):
 *   1. Read the root node.
 *   2. If LEAF: stm_btnode_leaf_decode with a callback that inserts
 *      into t.
 *   3. If INTERNAL: decode children; for each, recursively read as a
 *      LEAF. (MVP caps at two levels.)
 *
 * Child encoding:
 *   Children in internal nodes are 64-byte blobs laid out as the
 *   packed form of an stm_bptr — first 8 bytes are the paddr (LE u64),
 *   then kind (1 byte) + flags (1 byte) + 6 bytes pad + 32 bytes
 *   csum (populated in P4-1 with the child node's BLAKE3 self-csum
 *   so internal nodes carry the Merkle chain) + 16 bytes reserved.
 *   Parallels the stm_bptr layout in super.h exactly.
 */

#include <stratum/btree.h>
#include <stratum/btnode.h>
#include <stratum/btree_store.h>
#include <stratum/crypto.h>
#include <stratum/hash.h>
#include <stratum/super.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* P4-3b: size of the ciphertext region in an encrypted node image. The
 * trailing STM_BTNODE_CSUM_SIZE bytes hold the AEAD tag; bp_csum covers
 * ONLY the ciphertext region, not the tag. A plaintext tree's node holds
 * its self-csum there, which covers the same bytes and so is its bp_csum. */
#define CT_LEN (STM_BTNODE_SIZE - STM_BTNODE_CSUM_SIZE)

/* ========================================================================= */
/* Collector: walk the in-RAM tree via scan, store entries in an              */
/* owned, order-preserving buffer.                                            */
/* ========================================================================= */

typedef struct {
    uint8_t *key;
    size_t   key_len;
    uint8_t *value;
    size_t   value_len;
} coll_entry;

typedef struct {
    coll_entry *entries;
    size_t      n_entries;
    size_t      cap;
    stm_status  err;       /* first encountered error */
} collector;

static int scan_collect_cb(const void *key, size_t key_len,
                            const void *value, size_t value_len, void *ctx_)
{
    collector *c = ctx_;
    if (c->err != STM_OK) return 1;

    if (c->n_entries == c->cap) {
        size_t new_cap = c->cap ? c->cap * 2 : 64;
        coll_entry *newp = realloc(c->entries, new_cap * sizeof *newp);
        if (!newp) { c->err = STM_ENOMEM; return 1; }
        c->entries = newp;
        c->cap = new_cap;
    }

    coll_entry *e = &c->entries[c->n_entries];
    e->key       = NULL;
    e->key_len   = key_len;
    e->value     = NULL;
    e->value_len = value_len;

    if (key_len) {
        e->key = malloc(key_len);
        if (!e->key) { c->err = STM_ENOMEM; return 1; }
        memcpy(e->key, key, key_len);
    }
    if (value_len) {
        e->value = malloc(value_len);
        if (!e->value) {
            /* R9 P2-2: null out the key pointer after free so any
             * future refactor that accidentally iterates past
             * n_entries can't double-free the now-dangling slot. */
            free(e->key);
            e->key = NULL;
            c->err = STM_ENOMEM;
            return 1;
        }
        memcpy(e->value, value, value_len);
    }

    c->n_entries++;
    return 0;
}

static void collector_free(collector *c)
{
    if (!c->entries) return;
    for (size_t i = 0; i < c->n_entries; i++) {
        free(c->entries[i].key);
        free(c->entries[i].value);
    }
    free(c->entries);
    c->entries = NULL;
    c->n_entries = 0;
    c->cap = 0;
}

/* Byte-string lex compare, matching stm_btree's ordering. Returns
 * < 0, 0, > 0. */
static int keys_cmp(const void *a, size_t alen,
                    const void *b, size_t blen)
{
    size_t m = alen < blen ? alen : blen;
    int r = memcmp(a, b, m);
    if (r != 0) return r;
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

/* ========================================================================= */
/* Leaf partitioning.                                                         */
/* ========================================================================= */

/*
 * Partition the collected entries into leaf chunks, each ≤ PAYLOAD_MAX.
 * Writes out_starts[] (one index per leaf, length out_n_leaves + 1 so
 * out_starts[L] is a sentinel "one past the end"). Caller owns the
 * out_starts buffer; pass a reasonable initial capacity.
 *
 * Returns STM_ERANGE if any single entry is larger than PAYLOAD_MAX.
 */
static stm_status partition_leaves(const stm_btnode_entry *entries, size_t n,
                                     size_t **out_starts,
                                     size_t *out_n_leaves)
{
    /* Worst case: one leaf per entry. Bound allocation accordingly. */
    size_t cap = (n == 0) ? 2 : (n + 1);
    size_t *starts = calloc(cap, sizeof *starts);
    if (!starts) return STM_ENOMEM;

    size_t n_leaves = 0;
    starts[0] = 0;

    if (n == 0) {
        /* One empty leaf. */
        n_leaves = 1;
        starts[1] = 0;
        *out_starts   = starts;
        *out_n_leaves = n_leaves;
        return STM_OK;
    }

    size_t leaf_bytes = 0;
    for (size_t i = 0; i < n; i++) {
        size_t e_bytes = STM_BTNODE_ENTRY_HDR_SIZE +
                         entries[i].key_len + entries[i].value_len;
        if (e_bytes > STM_BTNODE_PAYLOAD_MAX) {
            free(starts);
            return STM_ERANGE;
        }

        if (leaf_bytes + e_bytes > STM_BTNODE_PAYLOAD_MAX) {
            /* Close current leaf, start new. */
            starts[n_leaves + 1] = i;
            n_leaves++;
            leaf_bytes = 0;
        }
        leaf_bytes += e_bytes;
    }
    /* Close the last leaf. */
    starts[n_leaves + 1] = n;
    n_leaves++;

    *out_starts   = starts;
    *out_n_leaves = n_leaves;
    return STM_OK;
}

/* ========================================================================= */
/* Child bptr encoding.                                                       */
/* ========================================================================= */

/* Pack the 64 bytes of an stm_bptr pointing at `paddr` with `kind`.
 * Csum carries the child node's BLAKE3-256 self-csum (P4-1 —
 * Merkle chain). Reserved regions zeroed. */
static void encode_child_bptr(uint64_t paddr, stm_bptr_kind kind,
                                const uint8_t child_csum[32],
                                uint8_t out[STM_BTNODE_CHILD_BPTR_SIZE])
{
    memset(out, 0, STM_BTNODE_CHILD_BPTR_SIZE);
    stm_bptr bp = { 0 };
    bp.bp_paddr = stm_store_le64(paddr);
    bp.bp_kind  = (uint8_t)kind;
    if (child_csum) memcpy(bp.bp_csum, child_csum, 32);
    memcpy(out, &bp, sizeof bp);
}

static void decode_child_bptr(const uint8_t in[STM_BTNODE_CHILD_BPTR_SIZE],
                                uint64_t *out_paddr, uint8_t *out_kind,
                                uint8_t out_csum[32])
{
    stm_bptr bp;
    memcpy(&bp, in, sizeof bp);
    *out_paddr = stm_load_le64(bp.bp_paddr);
    *out_kind  = bp.bp_kind;
    if (out_csum) memcpy(out_csum, bp.bp_csum, 32);
}

/* P4-3b: Compute bp_csum for an on-disk encrypted node image —
 * BLAKE3 over the ciphertext region (first CT_LEN bytes). The AEAD
 * tag in the trailing STM_BTNODE_CSUM_SIZE bytes is NOT included;
 * tag integrity is provided by the AEAD decrypt path, not the Merkle
 * chain. */
static inline void compute_bp_csum(const uint8_t *buf, uint8_t out[32])
{
    stm_blake3_hash h;
    stm_blake3(buf, CT_LEN, &h);
    memcpy(out, h.bytes, 32);
}

/* After stm_btree_node_decrypt, buf[0..CT_LEN) is plaintext but
 * buf[CT_LEN..SIZE) still holds the AEAD tag (decrypt only writes
 * the first CT_LEN bytes). btnode_verify_csum — called from every
 * leaf/internal decode path — expects the trailing 32 bytes to be
 * the plaintext self-csum (BLAKE3 over the first CT_LEN bytes with
 * those last 32 zeroed). We recompute and write it so the
 * downstream decoders pass their self-csum check.
 *
 * Redundant with AEAD+Merkle (both already verify integrity of the
 * plaintext-we-are-about-to-trust), but avoids touching btnode.c —
 * keeps self-csum semantics single-sourced in btnode. */
static void restore_plaintext_self_csum(uint8_t *buf)
{
    compute_bp_csum(buf, buf + CT_LEN);
}

/* ========================================================================= */
/* Node write / read.                                                         */
/*                                                                            */
/* `cx` NULL is a plaintext tree's node, written as encoded: its bp_csum is   */
/* then the self-csum in its trailing 32 bytes. Only the _plain functions     */
/* below pass NULL; every other public function refuses it.                   */
/* ========================================================================= */

/* Reserve a node, seal the image in `scratch` for that paddr (the AEAD
 * nonce binds it, so the reserve comes first; bp_csum hashes the sealed
 * bytes, so it comes last) and write it. A node reserved but not written
 * is freed here, so a failure leaves the caller nothing of this node. */
static stm_status emit_node(uint64_t gen, const stm_btree_store_vtable *vt,
                              void *ctx, const stm_btree_crypt_ctx *cx,
                              uint8_t *scratch, uint64_t *out_paddr,
                              uint8_t out_csum[32])
{
    stm_status s = vt->reserve(ctx, out_paddr);
    if (s != STM_OK) return s;

    if (cx) s = stm_btree_node_encrypt(cx, *out_paddr, gen, scratch,
                                       STM_BTNODE_SIZE);
    if (s == STM_OK) {
        compute_bp_csum(scratch, out_csum);
        s = vt->write(ctx, *out_paddr, scratch, STM_BTNODE_SIZE);
    }
    if (s != STM_OK && vt->free) (void)vt->free(ctx, *out_paddr, gen);
    return s;
}

/* Read the node at `paddr`, check it against `expected` (the uberblock's
 * or its parent's bp_csum) and open it: `buf` then holds the encoder's
 * image. The Merkle check runs before the decrypt: it catches a changed
 * ciphertext, and a well-formed node put in another's place; a changed
 * tag alone is the decrypt's to catch. A plaintext node's trailing 32
 * bytes are its self-csum and must be `expected` too. */
static stm_status load_node(uint64_t paddr, uint64_t gen,
                              const uint8_t expected[32],
                              const stm_btree_store_vtable *vt, void *ctx,
                              const stm_btree_crypt_ctx *cx,
                              uint8_t *buf, stm_btnode_info *out_info)
{
    stm_status s = vt->read(ctx, paddr, buf, STM_BTNODE_SIZE);
    if (s != STM_OK) return s;

    uint8_t actual[32];
    compute_bp_csum(buf, actual);
    if (memcmp(actual, expected, 32) != 0) return STM_ECORRUPT;
    if (cx) {
        s = stm_btree_node_decrypt(cx, paddr, gen, buf, STM_BTNODE_SIZE);
        if (s != STM_OK) return s;
        restore_plaintext_self_csum(buf);
    } else if (memcmp(buf + CT_LEN, expected, 32) != 0) {
        return STM_ECORRUPT;
    }
    return stm_btnode_peek(buf, STM_BTNODE_SIZE, out_info);
}

/* ========================================================================= */
/* Serialize.                                                                 */
/* ========================================================================= */

/* The tree of `entries` (sorted by key). `*out_internal` (may be NULL):
 * whether its root is an internal node. */
static stm_status serialize_entries(const stm_btnode_entry *entries, size_t n,
                                      uint64_t gen, uint64_t tree_id,
                                      const stm_btree_store_vtable *vt,
                                      void *vt_ctx,
                                      const stm_btree_crypt_ctx *cx,
                                      uint64_t *out_root_paddr,
                                      uint8_t out_root_csum[32],
                                      bool *out_internal)
{
    size_t *starts   = NULL;
    size_t  n_leaves = 0;
    stm_status s = partition_leaves(entries, n, &starts, &n_leaves);
    if (s != STM_OK) return s;

    uint8_t         *scratch     = malloc(STM_BTNODE_SIZE);
    uint64_t        *leaf_paddrs = calloc(n_leaves, sizeof *leaf_paddrs);
    uint8_t         *children    = calloc(n_leaves, STM_BTNODE_CHILD_BPTR_SIZE);
    /* n_leaves - 1 pivots; one more, so that the size is never 0. */
    stm_btnode_pivot *pivots     = calloc(n_leaves, sizeof *pivots);
    size_t emitted = 0;
    if (!scratch || !leaf_paddrs || !children || !pivots) {
        s = STM_ENOMEM;
        goto out;
    }

    /* Pivots are the first key of leaves 1..n_leaves-1 (leaf 0 is below
     * every pivot). A root that would not fit one node refuses here, with
     * nothing reserved: the tree is two levels at most. */
    uint32_t n_pivots = (uint32_t)(n_leaves - 1);
    for (uint32_t i = 0; i < n_pivots; i++) {
        pivots[i].key     = entries[starts[i + 1]].key;
        pivots[i].key_len = entries[starts[i + 1]].key_len;
    }
    if (n_leaves > 1 && stm_btnode_internal_encoded_bytes(pivots, n_pivots)
                            > STM_BTNODE_PAYLOAD_MAX) {
        s = STM_ENOTSUPPORTED;
        goto out;
    }

    uint8_t csum[32];
    for (size_t i = 0; i < n_leaves; i++) {
        s = stm_btnode_leaf_encode(n ? entries + starts[i] : NULL,
                                     (uint32_t)(starts[i + 1] - starts[i]),
                                     gen, tree_id, scratch, STM_BTNODE_SIZE);
        if (s == STM_OK)
            s = emit_node(gen, vt, vt_ctx, cx, scratch, &leaf_paddrs[i], csum);
        if (s != STM_OK) goto out;
        emitted = i + 1;
        encode_child_bptr(leaf_paddrs[i], STM_BPTR_KIND_LEAF, csum,
                          children + i * STM_BTNODE_CHILD_BPTR_SIZE);
    }

    /* A single leaf is the root. */
    uint64_t root = leaf_paddrs[0];
    if (n_leaves > 1) {
        s = stm_btnode_internal_encode(pivots, n_pivots, children,
                                         n_leaves * STM_BTNODE_CHILD_BPTR_SIZE,
                                         gen, tree_id, scratch,
                                         STM_BTNODE_SIZE);
        if (s == STM_OK)
            s = emit_node(gen, vt, vt_ctx, cx, scratch, &root, csum);
        if (s != STM_OK) goto out;
    }
    *out_root_paddr = root;
    memcpy(out_root_csum, csum, 32);
    if (out_internal) *out_internal = n_leaves > 1;

out:
    /* R9 P2-1: the leaves already written go to PENDING-free, for the
     * next commit's sweep. Best-effort: a failure here is a failure
     * already. */
    if (s != STM_OK && vt->free)
        for (size_t i = 0; i < emitted; i++)
            (void)vt->free(vt_ctx, leaf_paddrs[i], gen);
    /* A plaintext tree is the key schema: wrapped keys, wiped all the same. */
    if (scratch && !cx) stm_ct_memzero(scratch, STM_BTNODE_SIZE);
    free(scratch);
    free(leaf_paddrs);
    free(children);
    free(pivots);
    free(starts);
    return s;
}

stm_status stm_btree_store_serialize(stm_btree_mt *t,
                                       uint64_t gen, uint64_t tree_id,
                                       const stm_btree_store_vtable *vt,
                                       void *vt_ctx,
                                       const stm_btree_crypt_ctx *cx,
                                       uint64_t *out_root_paddr,
                                       uint8_t  out_root_csum[32])
{
    if (!t || !vt || !out_root_paddr || !out_root_csum) return STM_EINVAL;
    if (!vt->reserve || !vt->write)   return STM_EINVAL;
    if (!cx || !cx->metadata_key) return STM_EINVAL;

    collector coll = { 0 };
    stm_status s = stm_btree_mt_scan(t, NULL, 0, NULL, 0,
                                      scan_collect_cb, &coll);
    if (s == STM_OK && coll.err != STM_OK) s = coll.err;

    stm_btnode_entry *view = NULL;
    if (s == STM_OK && coll.n_entries) {
        view = calloc(coll.n_entries, sizeof *view);
        if (!view) s = STM_ENOMEM;
        for (size_t i = 0; view && i < coll.n_entries; i++) {
            view[i].key       = coll.entries[i].key;
            view[i].key_len   = coll.entries[i].key_len;
            view[i].value     = coll.entries[i].value;
            view[i].value_len = coll.entries[i].value_len;
        }
    }
    if (s == STM_OK)
        s = serialize_entries(view, coll.n_entries, gen, tree_id, vt, vt_ctx,
                                cx, out_root_paddr, out_root_csum, NULL);
    free(view);
    collector_free(&coll);
    return s;
}

stm_status stm_btree_store_serialize_plain(const stm_btnode_entry *entries,
                                             size_t n,
                                             uint64_t gen, uint64_t tree_id,
                                             const stm_btree_store_vtable *vt,
                                             void *vt_ctx,
                                             uint64_t *out_root_paddr,
                                             uint8_t out_root_csum[32],
                                             bool *out_internal)
{
    if ((n && !entries) || !vt || !out_root_paddr || !out_root_csum)
        return STM_EINVAL;
    if (!vt->reserve || !vt->write) return STM_EINVAL;
    for (size_t i = 1; i < n; i++)
        if (keys_cmp(entries[i - 1].key, entries[i - 1].key_len,
                     entries[i].key, entries[i].key_len) >= 0)
            return STM_EINVAL;
    return serialize_entries(entries, n, gen, tree_id, vt, vt_ctx, NULL,
                               out_root_paddr, out_root_csum, out_internal);
}

/* ========================================================================= */
/* Read side: one walk for load, verify, free and enumerate.                  */
/* ========================================================================= */

typedef struct {
    uint64_t *paddrs;
    uint8_t  *kinds;
    uint8_t  *csums;              /* 32 bytes per child */
    uint32_t  n;
    uint32_t  cap;
    stm_status err;
} child_list;

static void child_list_free(child_list *c)
{
    free(c->paddrs);
    free(c->kinds);
    free(c->csums);
}

static int child_record_cb(const uint8_t bptr[STM_BTNODE_CHILD_BPTR_SIZE],
                             uint32_t idx, void *ctx_)
{
    (void)idx;
    child_list *c = ctx_;
    if (c->n == c->cap) { c->err = STM_EOVERFLOW; return 1; }
    decode_child_bptr(bptr, &c->paddrs[c->n], &c->kinds[c->n],
                      &c->csums[(size_t)c->n * 32u]);
    c->n++;
    return 0;
}

/* Load the root into `buf`. An internal root's children go to `*out`
 * (two levels at most, so each must be a leaf: STM_ENOTSUPPORTED); a leaf
 * root leaves it empty and its image in `buf`. The caller frees `*out`,
 * whatever this returns. */
static stm_status load_root(uint64_t paddr, uint64_t gen,
                              const uint8_t expected[32],
                              const stm_btree_store_vtable *vt, void *ctx,
                              const stm_btree_crypt_ctx *cx,
                              uint8_t *buf, child_list *out, bool *out_internal)
{
    memset(out, 0, sizeof *out);
    stm_btnode_info info;
    stm_status s = load_node(paddr, gen, expected, vt, ctx, cx, buf, &info);
    if (s != STM_OK) return s;
    *out_internal = info.kind != STM_BTNODE_KIND_LEAF;
    if (!*out_internal) return STM_OK;

    uint32_t cap = info.n_entries + 1u;      /* pivots + 1 */
    out->paddrs = calloc(cap, sizeof *out->paddrs);
    out->kinds  = calloc(cap, sizeof *out->kinds);
    out->csums  = calloc(cap, 32u);
    out->cap    = cap;
    if (!out->paddrs || !out->kinds || !out->csums) return STM_ENOMEM;
    s = stm_btnode_internal_decode(buf, STM_BTNODE_SIZE, NULL,
                                     NULL, child_record_cb, out);
    if (s == STM_OK) s = out->err;
    for (uint32_t i = 0; s == STM_OK && i < out->n; i++)
        if (out->kinds[i] != STM_BPTR_KIND_LEAF) s = STM_ENOTSUPPORTED;
    return s;
}

/* Every leaf of the tree in key order, each loaded into the walk's buffer
 * and handed to `leaf` (NULL: loaded, and so verified, only). A leaf of
 * an internal root that is not one is STM_ECORRUPT. */
typedef stm_status (*leaf_fn)(const uint8_t *buf, void *ctx);

static stm_status walk_leaves(uint64_t root_paddr, uint64_t gen,
                                const uint8_t expected[32],
                                const stm_btree_store_vtable *vt, void *vt_ctx,
                                const stm_btree_crypt_ctx *cx,
                                leaf_fn leaf, void *leaf_ctx,
                                bool *out_internal)
{
    uint8_t *buf = malloc(STM_BTNODE_SIZE);
    if (!buf) return STM_ENOMEM;
    child_list kids;
    bool internal = false;
    stm_status s = load_root(root_paddr, gen, expected, vt, vt_ctx, cx, buf,
                               &kids, &internal);
    if (s == STM_OK && !internal && leaf) s = leaf(buf, leaf_ctx);
    /* Every node of a tree carries the one gen its serialize was given. */
    for (uint32_t i = 0; s == STM_OK && i < kids.n; i++) {
        stm_btnode_info info;
        s = load_node(kids.paddrs[i], gen, &kids.csums[(size_t)i * 32u], vt,
                        vt_ctx, cx, buf, &info);
        if (s == STM_OK && info.kind != STM_BTNODE_KIND_LEAF)
            s = STM_ECORRUPT;
        if (s == STM_OK && leaf) s = leaf(buf, leaf_ctx);
    }
    if (s == STM_OK && out_internal) *out_internal = internal;
    child_list_free(&kids);
    free(buf);
    return s;
}

typedef struct {
    stm_btnode_entry_cb cb;
    void         *cb_ctx;
    /* R7c P2-6: the last key seen, over every leaf: a leaf that repeats a
     * key, or one out of order, is a damaged tree, and an upsert would
     * have masked it. */
    uint8_t      *prev_key;
    size_t        prev_key_len;
    size_t        prev_key_cap;
    bool          prev_valid;
    bool          stopped;
    stm_status    err;
} entry_walk;

static int entry_walk_cb(const void *key, size_t key_len,
                           const void *value, size_t value_len, void *ctx_)
{
    entry_walk *w = ctx_;
    if (w->prev_valid &&
        keys_cmp(w->prev_key, w->prev_key_len, key, key_len) >= 0) {
        w->err = STM_ECORRUPT;
        return 1;
    }
    if (key_len > w->prev_key_cap) {
        uint8_t *grew = realloc(w->prev_key, key_len * 2u);
        if (!grew) { w->err = STM_ENOMEM; return 1; }
        w->prev_key     = grew;
        w->prev_key_cap = key_len * 2u;
    }
    if (key_len) memcpy(w->prev_key, key, key_len);
    w->prev_key_len = key_len;
    w->prev_valid   = true;
    if (w->cb(key, key_len, value, value_len, w->cb_ctx) != 0) {
        w->stopped = true;
        return 1;
    }
    return 0;
}

static stm_status entry_walk_leaf(const uint8_t *buf, void *ctx_)
{
    entry_walk *w = ctx_;
    if (w->stopped) return STM_OK;
    stm_status s = stm_btnode_leaf_decode(buf, STM_BTNODE_SIZE, NULL,
                                            entry_walk_cb, w);
    return s != STM_OK ? s : w->err;
}

static stm_status walk_entries(uint64_t root_paddr, uint64_t gen,
                                 const uint8_t expected[32],
                                 const stm_btree_store_vtable *vt,
                                 void *vt_ctx, const stm_btree_crypt_ctx *cx,
                                 stm_btnode_entry_cb cb, void *cb_ctx,
                                 bool *out_internal)
{
    entry_walk w = { .cb = cb, .cb_ctx = cb_ctx };
    stm_status s = walk_leaves(root_paddr, gen, expected, vt, vt_ctx, cx,
                                 entry_walk_leaf, &w, out_internal);
    free(w.prev_key);
    return s;
}

typedef struct {
    stm_btree_mt *tree;
    stm_status    err;
} insert_ctx;

static int insert_cb(const void *key, size_t key_len,
                      const void *value, size_t value_len, void *ctx_)
{
    insert_ctx *c = ctx_;
    c->err = stm_btree_mt_insert(c->tree, key, key_len, value, value_len);
    return c->err != STM_OK;
}

stm_status stm_btree_store_deserialize(stm_btree_mt *t, uint64_t root_paddr,
                                         uint64_t gen,
                                         const uint8_t expected_root_csum[32],
                                         const stm_btree_store_vtable *vt,
                                         void *vt_ctx,
                                         const stm_btree_crypt_ctx *cx)
{
    if (!t || !vt || !vt->read || !expected_root_csum) return STM_EINVAL;
    if (!cx || !cx->metadata_key) return STM_EINVAL;
    insert_ctx ic = { .tree = t };
    stm_status s = walk_entries(root_paddr, gen, expected_root_csum, vt,
                                  vt_ctx, cx, insert_cb, &ic, NULL);
    return s != STM_OK ? s : ic.err;
}

stm_status stm_btree_store_deserialize_plain(
    uint64_t root_paddr, const uint8_t expected_root_csum[32],
    const stm_btree_store_vtable *vt, void *vt_ctx,
    stm_btnode_entry_cb cb, void *cb_ctx, bool *out_internal)
{
    if (!vt || !vt->read || !expected_root_csum || !cb) return STM_EINVAL;
    return walk_entries(root_paddr, 0, expected_root_csum, vt, vt_ctx, NULL,
                          cb, cb_ctx, out_internal);
}

stm_status stm_btree_store_verify(uint64_t root_paddr, uint64_t gen,
                                    const uint8_t expected_root_csum[32],
                                    const stm_btree_store_vtable *vt,
                                    void *vt_ctx,
                                    const stm_btree_crypt_ctx *cx)
{
    if (!vt || !vt->read || !expected_root_csum) return STM_EINVAL;
    if (!cx || !cx->metadata_key) return STM_EINVAL;
    return walk_leaves(root_paddr, gen, expected_root_csum, vt, vt_ctx, cx,
                         NULL, NULL, NULL);
}

/* ========================================================================= */
/* Free / enumerate: the leaves an internal root names, then the root. No     */
/* leaf is read.                                                              */
/* ========================================================================= */

typedef stm_status (*paddr_fn)(void *ctx, uint64_t paddr, bool *stop);

static stm_status each_paddr(uint64_t root_paddr, uint64_t gen,
                               const uint8_t expected[32],
                               const stm_btree_store_vtable *vt, void *vt_ctx,
                               const stm_btree_crypt_ctx *cx,
                               paddr_fn fn, void *fn_ctx)
{
    uint8_t *buf = malloc(STM_BTNODE_SIZE);
    if (!buf) return STM_ENOMEM;
    child_list kids;
    bool internal = false, stop = false;
    stm_status s = load_root(root_paddr, gen, expected, vt, vt_ctx, cx, buf,
                               &kids, &internal);
    free(buf);
    for (uint32_t i = 0; s == STM_OK && !stop && i < kids.n; i++)
        s = fn(fn_ctx, kids.paddrs[i], &stop);
    if (s == STM_OK && !stop) s = fn(fn_ctx, root_paddr, &stop);
    child_list_free(&kids);
    return s;
}

typedef struct {
    const stm_btree_store_vtable *vt;
    void     *vt_ctx;
    uint64_t  free_gen;
} free_ctx;

static stm_status free_fn(void *ctx_, uint64_t paddr, bool *stop)
{
    (void)stop;
    free_ctx *f = ctx_;
    return f->vt->free(f->vt_ctx, paddr, f->free_gen);
}

/* The root is checked against `expected_root_csum` before anything is
 * freed (R9 P1-2): a root paddr gone wrong in RAM would otherwise free
 * another tree's nodes. */
stm_status stm_btree_store_free_tree(uint64_t root_paddr, uint64_t root_gen,
                                       uint64_t free_gen,
                                       const uint8_t expected_root_csum[32],
                                       const stm_btree_store_vtable *vt,
                                       void *vt_ctx,
                                       const stm_btree_crypt_ctx *cx)
{
    if (!vt || !vt->read || !vt->free || !expected_root_csum)
        return STM_EINVAL;
    if (!cx || !cx->metadata_key) return STM_EINVAL;
    free_ctx f = { vt, vt_ctx, free_gen };
    return each_paddr(root_paddr, root_gen, expected_root_csum, vt, vt_ctx,
                        cx, free_fn, &f);
}

stm_status stm_btree_store_free_tree_plain(
    uint64_t root_paddr, uint64_t free_gen,
    const uint8_t expected_root_csum[32],
    const stm_btree_store_vtable *vt, void *vt_ctx)
{
    if (!vt || !vt->read || !vt->free || !expected_root_csum)
        return STM_EINVAL;
    free_ctx f = { vt, vt_ctx, free_gen };
    return each_paddr(root_paddr, 0, expected_root_csum, vt, vt_ctx, NULL,
                        free_fn, &f);
}

typedef struct {
    stm_btree_store_paddr_cb cb;
    void *cb_ctx;
} report_ctx;

static stm_status report_fn(void *ctx_, uint64_t paddr, bool *stop)
{
    report_ctx *r = ctx_;
    *stop = r->cb(paddr, r->cb_ctx) != 0;
    return STM_OK;
}

stm_status stm_btree_store_walk_paddrs(uint64_t root_paddr, uint64_t root_gen,
                                         const uint8_t expected_root_csum[32],
                                         const stm_btree_store_vtable *vt,
                                         void *vt_ctx,
                                         const stm_btree_crypt_ctx *cx,
                                         stm_btree_store_paddr_cb cb,
                                         void *cb_ctx)
{
    if (!vt || !vt->read || !cb || !expected_root_csum) return STM_EINVAL;
    if (!cx || !cx->metadata_key) return STM_EINVAL;
    report_ctx r = { cb, cb_ctx };
    return each_paddr(root_paddr, root_gen, expected_root_csum, vt, vt_ctx,
                        cx, report_fn, &r);
}

stm_status stm_btree_store_walk_paddrs_plain(
    uint64_t root_paddr, const uint8_t expected_root_csum[32],
    const stm_btree_store_vtable *vt, void *vt_ctx,
    stm_btree_store_paddr_cb cb, void *cb_ctx)
{
    if (!vt || !vt->read || !cb || !expected_root_csum) return STM_EINVAL;
    report_ctx r = { cb, cb_ctx };
    return each_paddr(root_paddr, 0, expected_root_csum, vt, vt_ctx, NULL,
                        report_fn, &r);
}
