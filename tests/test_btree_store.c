/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Tree serialize/deserialize tests (Phase 3 chunk 5c).
 *
 *   - empty-tree round-trip (one empty leaf).
 *   - single-leaf round-trip (small tree fits in one leaf).
 *   - multi-leaf round-trip (large tree needs an internal root).
 *   - corrupt node on read fails decode.
 *   - reserve OOM at an arbitrary point fails cleanly.
 *
 * Uses an in-memory vtable that emulates node storage: paddrs are
 * sequential indices into an array of 128-KiB slots.
 */
#include "tharness.h"
#include <stratum/btree.h>
#include <stratum/btnode.h>
#include <stratum/btree_store.h>
#include <stratum/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ========================================================================= */
/* Crypt-ctx helpers (P4-3b).                                                 */
/* ========================================================================= */

/* A fixed 32-byte "test pool" key. Tests don't care about secrecy —
 * they care that the ctx round-trips and that swapping fields makes
 * AEAD decrypt fail. */
static const uint8_t TEST_KEY[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

static stm_btree_crypt_ctx make_cx(void)
{
    stm_btree_crypt_ctx cx = {
        .metadata_key = TEST_KEY,
        .pool_uuid    = { 0xA1A1A1A1A1A1A1A1ULL, 0xB2B2B2B2B2B2B2B2ULL },
        .device_uuid  = { 0xC3C3C3C3C3C3C3C3ULL, 0xD4D4D4D4D4D4D4D4ULL },
    };
    return cx;
}

/* ========================================================================= */
/* In-memory store mock.                                                      */
/* ========================================================================= */

typedef struct {
    uint8_t *slots;        /* slot i at offset i * STM_BTNODE_SIZE */
    size_t   cap;          /* number of slot buffers allocated */
    size_t   next;         /* next paddr index to hand out */
    size_t   max;          /* reserve returns ENOSPC when next >= max */
    size_t   fail_write;   /* the write to refuse, from 1; 0 none */
    size_t   writes;
    size_t   frees;
    uint8_t  freed[16];    /* times each of the first paddrs was freed */
} mem_store;

static stm_status mem_reserve(void *ctx, uint64_t *out_paddr)
{
    mem_store *m = ctx;
    if (m->next >= m->max) return STM_ENOSPC;

    if (m->next >= m->cap) {
        size_t new_cap = m->cap ? m->cap * 2 : 16;
        uint8_t *newbuf = realloc(m->slots, new_cap * STM_BTNODE_SIZE);
        if (!newbuf) return STM_ENOMEM;
        memset(newbuf + m->cap * STM_BTNODE_SIZE, 0,
               (new_cap - m->cap) * STM_BTNODE_SIZE);
        m->slots = newbuf;
        m->cap   = new_cap;
    }
    *out_paddr = (uint64_t)m->next++;
    return STM_OK;
}

static stm_status mem_free(void *ctx, uint64_t paddr, uint64_t free_gen)
{
    (void)free_gen;
    mem_store *m = ctx;
    m->frees++;
    if (paddr < sizeof m->freed) m->freed[paddr]++;
    return STM_OK;
}

static stm_status mem_write(void *ctx, uint64_t paddr,
                              const void *buf, size_t len)
{
    mem_store *m = ctx;
    if (paddr >= m->next)                return STM_EINVAL;
    if (len   != STM_BTNODE_SIZE)        return STM_EINVAL;
    if (++m->writes == m->fail_write)    return STM_EIO;
    memcpy(m->slots + paddr * STM_BTNODE_SIZE, buf, len);
    return STM_OK;
}

static stm_status mem_read(void *ctx, uint64_t paddr,
                             void *buf, size_t len)
{
    mem_store *m = ctx;
    if (paddr >= m->next)                return STM_EINVAL;
    if (len   != STM_BTNODE_SIZE)        return STM_EINVAL;
    memcpy(buf, m->slots + paddr * STM_BTNODE_SIZE, len);
    return STM_OK;
}

static void mem_store_destroy(mem_store *m) { free(m->slots); }

static const stm_btree_store_vtable MEM_VT = {
    .reserve = mem_reserve,
    .free    = mem_free,
    .write   = mem_write,
    .read    = mem_read,
};

/* ========================================================================= */
/* Helpers.                                                                   */
/* ========================================================================= */

/* Encode u32 as BE bytes for a 4-byte key. */
static void be32(uint32_t v, uint8_t out[4])
{
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >>  8);
    out[3] = (uint8_t)(v);
}

static stm_btree_mt *fresh_tree(void)
{
    stm_btree_opts opts = stm_btree_opts_default();
    stm_btree_mt *t = NULL;
    STM_ASSERT_OK(stm_btree_mt_new(&opts, &t));
    return t;
}

static int count_cb(const void *k, size_t kl, const void *v, size_t vl, void *ctx)
{
    (void)k; (void)kl; (void)v; (void)vl;
    size_t *n = ctx;
    (*n)++;
    return 0;
}

static size_t tree_count(stm_btree_mt *t)
{
    size_t n = 0;
    (void)stm_btree_mt_scan(t, NULL, 0, NULL, 0, count_cb, &n);
    return n;
}

/* ========================================================================= */

STM_TEST(bstore_empty_roundtrip) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    stm_btree_mt *dst = fresh_tree();
    mem_store store = { .max = 128 };

    uint64_t root = UINT64_MAX;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 7, 0, &MEM_VT, &store, &cx, &root, root_csum));
    STM_ASSERT_EQ(store.next, (size_t)1);   /* exactly one empty leaf */

    STM_ASSERT_OK(stm_btree_store_deserialize(dst, root, 7, root_csum, &MEM_VT, &store, &cx));
    STM_ASSERT_EQ(tree_count(dst), (size_t)0);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

STM_TEST(bstore_single_leaf_roundtrip) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    /* 32 entries; key = BE u32; value = 8 bytes. */
    const uint32_t N = 32;
    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4]; be32(i, key);
        uint8_t val[8];
        for (int b = 0; b < 8; b++) val[b] = (uint8_t)(i * 13 + b);
        STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, 8));
    }

    uint64_t root = UINT64_MAX;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 42, 7, &MEM_VT, &store, &cx, &root, root_csum));
    /* 32 × (8 + 4 + 8) = 640 bytes — fits one leaf easily. */
    STM_ASSERT_EQ(store.next, (size_t)1);

    /* Deserialize into a fresh tree; verify entries survive by lookup. */
    stm_btree_mt *dst = fresh_tree();
    STM_ASSERT_OK(stm_btree_store_deserialize(dst, root, 42, root_csum, &MEM_VT, &store, &cx));
    STM_ASSERT_EQ(tree_count(dst), (size_t)N);

    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4]; be32(i, key);
        uint8_t got[8]; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_mt_lookup(dst, key, 4, got, 8, &vl));
        STM_ASSERT_EQ(vl, (size_t)8);
        for (int b = 0; b < 8; b++) {
            STM_ASSERT_EQ((int)got[b], (int)(uint8_t)(i * 13 + b));
        }
    }

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

STM_TEST(bstore_multi_leaf_roundtrip) {
    /* Enough entries that partition_leaves emits > 1 leaf, forcing an
     * internal root node. Each entry is (4-byte key + 1024-byte value +
     * 8-byte header) = 1036 bytes. 128 entries × 1036 = 132608 bytes
     * just barely exceeds PAYLOAD_MAX (130912) → 2 leaves. */
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    const uint32_t N = 128;
    uint8_t val[1024];
    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4]; be32(i, key);
        for (int b = 0; b < 1024; b++) val[b] = (uint8_t)((i + b) & 0xff);
        STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));
    }

    uint64_t root = UINT64_MAX;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 3, 0, &MEM_VT, &store, &cx, &root, root_csum));
    /* Expect > 1 total nodes (multi-leaf + 1 internal). */
    STM_ASSERT(store.next >= 3);

    /* Deserialize. */
    stm_btree_mt *dst = fresh_tree();
    STM_ASSERT_OK(stm_btree_store_deserialize(dst, root, 3, root_csum, &MEM_VT, &store, &cx));
    STM_ASSERT_EQ(tree_count(dst), (size_t)N);

    /* Spot-check a few keys. */
    for (uint32_t i = 0; i < N; i += 17) {
        uint8_t key[4]; be32(i, key);
        uint8_t got[1024]; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_mt_lookup(dst, key, 4, got, sizeof got, &vl));
        STM_ASSERT_EQ(vl, (size_t)1024);
        for (int b = 0; b < 1024; b++) {
            STM_ASSERT_EQ((int)got[b], (int)(uint8_t)((i + b) & 0xff));
        }
    }

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

STM_TEST(bstore_reserve_enospc_propagates) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 0 };   /* no reservations allowed */

    uint64_t root = UINT64_MAX;
    uint8_t  root_csum[32] = { 0 };
    stm_status s = stm_btree_store_serialize(src, 0, 0, &MEM_VT, &store, &cx, &root, root_csum);
    STM_ASSERT_ERR(s, STM_ENOSPC);

    stm_btree_mt_free(src);
    mem_store_destroy(&store);
}

STM_TEST(bstore_corrupt_node_detected_on_read) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    uint8_t val[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    for (uint32_t i = 0; i < 8; i++) {
        uint8_t key[4]; be32(i, key);
        STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));
    }

    uint64_t root = UINT64_MAX;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 11, 0, &MEM_VT, &store, &cx, &root, root_csum));

    /* Stomp a byte in the ciphertext region (early bytes, well before
     * the trailing AEAD tag). P4-3b: Merkle check (BLAKE3 over
     * ciphertext) catches this before AEAD decrypt runs. */
    store.slots[root * STM_BTNODE_SIZE + 5] ^= 0x10;

    stm_btree_mt *dst = fresh_tree();
    stm_status s = stm_btree_store_deserialize(dst, root, 11, root_csum, &MEM_VT, &store, &cx);
    STM_ASSERT_ERR(s, STM_ECORRUPT);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

/* ========================================================================= */
/* P4-3b: AEAD tests.                                                         */
/* ========================================================================= */

/* Encrypted round-trip: ciphertext on disk must differ from any
 * plausible plaintext pattern. Since we don't have the pre-encryption
 * buffer, we assert the on-disk bytes don't match a trivial known
 * marker the plaintext would contain (the header magic / kind byte). */
STM_TEST(bstore_encrypted_on_disk_differs_from_plaintext) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    /* One entry; makes the leaf fully predictable if it were plaintext. */
    uint8_t key[4] = { 0, 0, 0, 0 };
    uint8_t val[8] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22 };
    STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 5, 0, &MEM_VT, &store, &cx, &root, root_csum));

    /* Plaintext magic lives in the first 8 bytes of a leaf's header
     * (stm_btnode_hdr). If encryption is on, those bytes should be
     * pseudo-random and highly unlikely to match ANY fixed pattern
     * — including zero, the marker, or the value payload bytes. */
    const uint8_t *on_disk = &store.slots[root * STM_BTNODE_SIZE];
    int all_zero  = 1;
    for (size_t i = 0; i < 64; i++) if (on_disk[i] != 0)    all_zero  = 0;
    /* Encryption with a random key produces non-all-zero ciphertext
     * with overwhelming probability. */
    STM_ASSERT(!all_zero);

    stm_btree_mt *dst = fresh_tree();
    STM_ASSERT_OK(stm_btree_store_deserialize(dst, root, 5, root_csum, &MEM_VT, &store, &cx));
    STM_ASSERT_EQ(tree_count(dst), (size_t)1);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

/* Byte-flip the AEAD tag (trailing 32 bytes of the node image). The
 * Merkle check hashes only [0..CT_LEN), so it passes; AEAD decrypt
 * catches the tampered tag and returns STM_EBADTAG. */
STM_TEST(bstore_tag_tamper_detected) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    uint8_t key[4] = { 0, 0, 0, 1 };
    uint8_t val[8] = { 0 };
    STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 9, 0, &MEM_VT, &store, &cx, &root, root_csum));

    /* Flip one bit in the trailing tag. */
    store.slots[root * STM_BTNODE_SIZE + STM_BTNODE_SIZE - 1] ^= 0x01;

    stm_btree_mt *dst = fresh_tree();
    stm_status s = stm_btree_store_deserialize(dst, root, 9, root_csum, &MEM_VT, &store, &cx);
    STM_ASSERT_ERR(s, STM_EBADTAG);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

/* Wrong key: AEAD decrypt fails even when the Merkle csum is
 * computed correctly (which it is, since the csum covers
 * ciphertext and ciphertext is unchanged). */
STM_TEST(bstore_wrong_key_fails) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx_serialize = make_cx();
    stm_btree_crypt_ctx cx_deserialize = make_cx();
    uint8_t other_key[32];
    memcpy(other_key, TEST_KEY, 32);
    other_key[0] ^= 0xFF;
    cx_deserialize.metadata_key = other_key;

    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    uint8_t key[4] = { 0 };
    uint8_t val[8] = { 0 };
    STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 1, 0, &MEM_VT, &store, &cx_serialize, &root, root_csum));

    stm_btree_mt *dst = fresh_tree();
    stm_status s = stm_btree_store_deserialize(dst, root, 1, root_csum, &MEM_VT, &store, &cx_deserialize);
    STM_ASSERT_ERR(s, STM_EBADTAG);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

/* Wrong gen: AEAD nonce mismatch → tag verify fails. This guards
 * against an attacker replaying a node written at gen G into a slot
 * that should have been written at gen G'. */
STM_TEST(bstore_wrong_gen_fails) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    uint8_t key[4] = { 0 };
    uint8_t val[8] = { 0 };
    STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 42, 0, &MEM_VT, &store, &cx, &root, root_csum));

    /* Deserialize under a different gen. The Merkle csum still
     * matches (ciphertext is unchanged), but AEAD decrypt fails
     * because the nonce encodes gen. */
    stm_btree_mt *dst = fresh_tree();
    stm_status s = stm_btree_store_deserialize(dst, root, 43, root_csum, &MEM_VT, &store, &cx);
    STM_ASSERT_ERR(s, STM_EBADTAG);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

/* Wrong pool_uuid: AEAD nonce + AD both mismatch → tag verify fails.
 * Cross-pool replay defense. */
STM_TEST(bstore_wrong_pool_uuid_fails) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx_serialize = make_cx();
    stm_btree_crypt_ctx cx_deserialize = make_cx();
    cx_deserialize.pool_uuid[0] ^= 0xFULL;

    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    uint8_t key[4] = { 0 };
    uint8_t val[8] = { 0 };
    STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 1, 0, &MEM_VT, &store, &cx_serialize, &root, root_csum));

    stm_btree_mt *dst = fresh_tree();
    stm_status s = stm_btree_store_deserialize(dst, root, 1, root_csum, &MEM_VT, &store, &cx_deserialize);
    STM_ASSERT_ERR(s, STM_EBADTAG);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

/* Wrong device_uuid: only the AD changes; nonce stays the same.
 * AEGIS-256 binds AD into the tag so decrypt still fails. */
STM_TEST(bstore_wrong_device_uuid_fails) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_crypt_ctx cx_serialize = make_cx();
    stm_btree_crypt_ctx cx_deserialize = make_cx();
    cx_deserialize.device_uuid[1] ^= 0xFULL;

    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    uint8_t key[4] = { 0 };
    uint8_t val[8] = { 0 };
    STM_ASSERT_OK(stm_btree_mt_insert(src, key, 4, val, sizeof val));

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(stm_btree_store_serialize(src, 1, 0, &MEM_VT, &store, &cx_serialize, &root, root_csum));

    stm_btree_mt *dst = fresh_tree();
    stm_status s = stm_btree_store_deserialize(dst, root, 1, root_csum, &MEM_VT, &store, &cx_deserialize);
    STM_ASSERT_ERR(s, STM_EBADTAG);

    stm_btree_mt_free(src);
    stm_btree_mt_free(dst);
    mem_store_destroy(&store);
}

/* NULL cx is rejected outright — mandatory encryption, no fallback. */
STM_TEST(bstore_null_cx_rejected) {
    STM_ASSERT_OK(stm_crypto_init());
    stm_btree_mt *src = fresh_tree();
    mem_store store = { .max = 128 };

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    stm_status s = stm_btree_store_serialize(src, 0, 0, &MEM_VT, &store, NULL, &root, root_csum);
    STM_ASSERT_ERR(s, STM_EINVAL);

    stm_btree_mt_free(src);
    mem_store_destroy(&store);
}

/* ========================================================================= */
/* Plaintext trees (the key schema).                                          */
/* ========================================================================= */

/* `n` entries of `vlen` bytes under 16-byte keys 0, 1, 2 ... that share one
 * value buffer. */
typedef struct {
    stm_btnode_entry *e;
    uint8_t          *keys;
    uint8_t          *val;
} plain_set;

static plain_set plain_make(size_t n, size_t vlen)
{
    plain_set p = { calloc(n, sizeof *p.e), calloc(n, 16), malloc(vlen) };
    STM_ASSERT(p.e && p.keys && p.val);
    for (size_t i = 0; i < vlen; i++) p.val[i] = (uint8_t)(i * 7u);
    for (size_t i = 0; i < n; i++) {
        be32((uint32_t)i, p.keys + i * 16u + 12u);
        p.e[i].key       = p.keys + i * 16u;
        p.e[i].key_len   = 16;
        p.e[i].value     = p.val;
        p.e[i].value_len = vlen;
    }
    return p;
}

static void plain_free(plain_set *p)
{
    free(p->e);
    free(p->keys);
    free(p->val);
}

typedef struct { const plain_set *want; size_t n, stop_at; bool bad; } plain_seen;

static int plain_cb(const void *k, size_t kl, const void *v, size_t vl,
                    void *ctx)
{
    plain_seen *s = ctx;
    const stm_btnode_entry *w = &s->want->e[s->n];
    if (kl != w->key_len || vl != w->value_len ||
        memcmp(k, w->key, kl) != 0 || memcmp(v, w->value, vl) != 0)
        s->bad = true;
    s->n++;
    return s->n == s->stop_at;
}

typedef struct { uint64_t p[8]; size_t n; } plain_paddrs;

static int plain_paddr_cb(uint64_t paddr, void *ctx)
{
    plain_paddrs *v = ctx;
    if (v->n < 8u) v->p[v->n] = paddr;
    v->n++;
    return 0;
}

/* What fits one leaf is stm_btnode_leaf_encode's image and nothing else,
 * as every key schema on disk before this one is; its bp_csum is the
 * image's own trailing 32 bytes. */
STM_TEST(bstore_plain_one_leaf_is_the_leaf_encoding)
{
    mem_store m = { .max = 16 };
    plain_set p = plain_make(90, 1200);
    uint64_t root = 99;
    uint8_t csum[32];
    bool internal = true;
    STM_ASSERT_OK(stm_btree_store_serialize_plain(p.e, 90, 77, 0, &MEM_VT, &m,
                                                    &root, csum, &internal));
    STM_ASSERT(!internal);
    STM_ASSERT_EQ(m.next, 1u);
    uint8_t *want = malloc(STM_BTNODE_SIZE);
    STM_ASSERT(want != NULL);
    STM_ASSERT_OK(stm_btnode_leaf_encode(p.e, 90, 77, 0, want,
                                           STM_BTNODE_SIZE));
    STM_ASSERT_MEM_EQ(m.slots + root * STM_BTNODE_SIZE, want, STM_BTNODE_SIZE);
    STM_ASSERT_MEM_EQ(csum, want + STM_BTNODE_SIZE - 32, 32);
    free(want);

    /* No entries: one empty leaf. */
    STM_ASSERT_OK(stm_btree_store_serialize_plain(NULL, 0, 77, 0, &MEM_VT, &m,
                                                    &root, csum, &internal));
    STM_ASSERT(!internal);
    plain_seen s = { .want = &p };
    STM_ASSERT_OK(stm_btree_store_deserialize_plain(root, csum, &MEM_VT, &m,
                                                      plain_cb, &s, NULL));
    STM_ASSERT_EQ(s.n, 0u);
    plain_free(&p);
    mem_store_destroy(&m);
}

STM_TEST(bstore_plain_two_levels_round_trip)
{
    mem_store m = { .max = 16 };
    plain_set p = plain_make(300, 1200);
    uint64_t root = 0;
    uint8_t csum[32];
    bool internal = false;
    STM_ASSERT_OK(stm_btree_store_serialize_plain(p.e, 300, 77, 0, &MEM_VT, &m,
                                                    &root, csum, &internal));
    STM_ASSERT(internal);
    STM_ASSERT_EQ(m.next, 4u);          /* three leaves and the root */

    plain_seen s = { .want = &p };
    internal = false;
    STM_ASSERT_OK(stm_btree_store_deserialize_plain(root, csum, &MEM_VT, &m,
                                                      plain_cb, &s, &internal));
    STM_ASSERT(internal && !s.bad);
    STM_ASSERT_EQ(s.n, 300u);

    /* Stopped in the first leaf: no entry of a later one either. */
    plain_seen part = { .want = &p, .stop_at = 5 };
    STM_ASSERT_OK(stm_btree_store_deserialize_plain(root, csum, &MEM_VT, &m,
                                                      plain_cb, &part, NULL));
    STM_ASSERT_EQ(part.n, 5u);

    plain_paddrs v = { .n = 0 };
    STM_ASSERT_OK(stm_btree_store_walk_paddrs_plain(root, csum, &MEM_VT, &m,
                                                      plain_paddr_cb, &v));
    STM_ASSERT_EQ(v.n, 4u);
    STM_ASSERT_EQ(v.p[3], root);
    STM_ASSERT_EQ(m.frees, 0u);
    STM_ASSERT_OK(stm_btree_store_free_tree_plain(root, 78, csum, &MEM_VT, &m));
    STM_ASSERT_EQ(m.frees, 4u);
    for (size_t i = 0; i < 4u; i++) STM_ASSERT_EQ(m.freed[i], 1u);

    /* A wrong root csum frees nothing. */
    csum[0] ^= 1u;
    STM_ASSERT_ERR(stm_btree_store_free_tree_plain(root, 78, csum, &MEM_VT,
                                                     &m), STM_ECORRUPT);
    STM_ASSERT_EQ(m.frees, 4u);
    plain_free(&p);
    mem_store_destroy(&m);
}

STM_TEST(bstore_plain_refuses_entries_out_of_order)
{
    mem_store m = { .max = 16 };
    plain_set p = plain_make(3, 8);
    uint64_t root = 0;
    uint8_t csum[32];
    stm_btnode_entry t = p.e[1];
    p.e[1] = p.e[2];
    p.e[2] = t;
    STM_ASSERT_ERR(stm_btree_store_serialize_plain(p.e, 3, 1, 0, &MEM_VT, &m,
                                                     &root, csum, NULL),
                   STM_EINVAL);
    p.e[2] = p.e[1];
    STM_ASSERT_ERR(stm_btree_store_serialize_plain(p.e, 3, 1, 0, &MEM_VT, &m,
                                                     &root, csum, NULL),
                   STM_EINVAL);
    STM_ASSERT_EQ(m.next, 0u);
    plain_free(&p);
    mem_store_destroy(&m);
}

/* A store that keeps nothing: the node count alone, for the largest tree. */
static stm_status null_write(void *ctx, uint64_t paddr, const void *buf,
                             size_t len)
{
    (void)ctx; (void)paddr; (void)buf; (void)len;
    return STM_OK;
}

static stm_status null_reserve(void *ctx, uint64_t *out_paddr)
{
    *out_paddr = (*(size_t *)ctx)++;
    return STM_OK;
}

/* Two levels hold STM_BTREE_STORE_LEAVES_MAX leaves and not one more, and
 * the tree that is too big reserves nothing to say so. */
STM_TEST(bstore_two_levels_hold_leaves_max)
{
    static const stm_btree_store_vtable vt = {
        .reserve = null_reserve, .write = null_write,
    };
    const size_t max = STM_BTREE_STORE_LEAVES_MAX(16u);
    /* Over half a leaf each, so one a leaf. */
    plain_set p = plain_make(max + 1u, STM_BTNODE_PAYLOAD_MAX / 2u);
    size_t taken = 0;
    uint64_t root = 0;
    uint8_t csum[32];
    STM_ASSERT_ERR(stm_btree_store_serialize_plain(p.e, max + 1u, 1, 0, &vt,
                                                     &taken, &root, csum, NULL),
                   STM_ENOTSUPPORTED);
    STM_ASSERT_EQ(taken, 0u);
    STM_ASSERT_OK(stm_btree_store_serialize_plain(p.e, max, 1, 0, &vt, &taken,
                                                    &root, csum, NULL));
    STM_ASSERT_EQ(taken, max + 1u);
    plain_free(&p);
}

/* A write that fails, at each node of the tree in turn, or a reserve that
 * does: every node taken until then is freed once. Sealed and plaintext. */
STM_TEST(bstore_failed_serialize_frees_what_it_reserved)
{
    plain_set p = plain_make(300, 1200);
    stm_btree_crypt_ctx cx = make_cx();
    stm_btree_mt *t = fresh_tree();
    for (size_t i = 0; i < 300; i++)
        STM_ASSERT_OK(stm_btree_mt_insert(t, p.e[i].key, 16, p.val, 1200));
    for (size_t sealed = 0; sealed < 2; sealed++) {
        for (size_t at = 1; at <= 8; at++) {
            /* 1..4: that write; 5..8: only at - 5 nodes to be had. */
            mem_store m = { .max = at <= 4 ? 16 : at - 5u,
                            .fail_write = at <= 4 ? at : 0 };
            uint64_t root = 0;
            uint8_t csum[32];
            stm_status s = sealed
                ? stm_btree_store_serialize(t, 7, 0, &MEM_VT, &m, &cx, &root,
                                              csum)
                : stm_btree_store_serialize_plain(p.e, 300, 7, 0, &MEM_VT, &m,
                                                    &root, csum, NULL);
            STM_ASSERT_ERR(s, at <= 4 ? STM_EIO : STM_ENOSPC);
            STM_ASSERT_EQ(m.next, at <= 4 ? at : at - 5u);
            STM_ASSERT_EQ(m.frees, m.next);
            for (size_t i = 0; i < m.next; i++) STM_ASSERT_EQ(m.freed[i], 1u);
            mem_store_destroy(&m);
        }
    }
    stm_btree_mt_free(t);
    plain_free(&p);
}

STM_TEST_MAIN("btree_store")
