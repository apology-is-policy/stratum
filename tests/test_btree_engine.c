/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Metadata Tree Engine tests (Phase 9.6-impl-2).
 *
 * Exercises the COW B+tree engine through an in-RAM node store (the
 * engine is allocator-agnostic — it talks to storage only through the
 * stm_btree_store_vtable; the in-RAM store also models deferred-free,
 * recording vt->free without deleting the slot):
 *
 *   - create / insert / lookup / upsert round-trips
 *   - many-entry inserts in ascending, descending, and shuffled order
 *   - multi-level splits force a height >= 3 tree (the 2-level cap is
 *     gone)
 *   - commit writes the tree out; open + scan + verify reads it back
 *   - incremental commit: a second commit rewrites only the dirty
 *     root-to-leaf path, shares the unchanged subtrees, and hands the
 *     superseded paddrs back to the allocator (deferred-free)
 *   - three-phase commit: flush / finalize / abort, the pending-commit
 *     STM_EBUSY window, and crash-revert to the last durable root
 *   - ciphertext tamper is caught by the Merkle chain
 *   - argument validation + the oversize-entry bound
 */
#include "tharness.h"
#include "test_cx.h"
#include <stratum/btree_engine.h>
#include <stratum/btree_engine_testing.h>
#include <stratum/hash.h>          /* stm_blake3 — for the corrupt-tree forges */
#include <stratum/engine_store.h>  /* 4b-i: the production bootstrap-backed vtable */
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/ebr.h>           /* 9.8-LF-1: concurrent-lookup harness */

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* stm_bptr_kind values (super.h) — used to forge child bptrs by hand. */
#define BPTR_KIND_INTERNAL  1
#define BPTR_KIND_LEAF      2

/* ========================================================================= */
/* In-RAM node store — the test's stm_btree_store_vtable backing.              */
/* ========================================================================= */

/* One recorded deferred-free: vt->free(paddr, free_gen). */
typedef struct { uint64_t paddr; uint64_t free_gen; } memfree;

typedef struct {
    uint8_t **slots;          /* one STM_BTREE_ENGINE_NODE_SIZE buffer each */
    size_t    n;
    size_t    cap;
    uint64_t  next_paddr;     /* monotonic; paddr P -> slot index P-1       */

    /* impl-2 deferred-free tracking: memstore_free records (paddr,
     * free_gen) here but does NOT delete the slot — deferred-free keeps
     * the bytes readable (a prior root must stay openable) until a real
     * allocator sweep, which is stm_bootstrap's job, not the engine's. */
    memfree  *freed;
    size_t    n_freed;
    size_t    freed_cap;

    /* One-shot write-fault injection: -1 = disarmed; >= 0 = the next
     * `fail_after` writes succeed and the one after that fails once
     * (then re-disarms). Exercises the failed-flush crash-revert path. */
    int64_t   fail_after;

    /* One-shot read hook: the (hook_skip+1)-th read after arming, not
     * counting reads of hook_pass, first calls hook(hook_arg, paddr),
     * disarmed before the call, then serves whatever the slot holds. */
    void    (*hook)(void *arg, uint64_t paddr);
    void     *hook_arg;
    uint32_t  hook_skip;
    uint64_t  hook_pass;

    /* After read_skip reads, the next read_fail_left answer read_fail and
     * serve nothing. */
    stm_status read_fail;
    uint32_t   read_fail_left;
    uint32_t   read_skip;

    uint64_t   reuse;           /* what the next reserve gives, or 0 for a new one */
} memstore;

static void memstore_init(memstore *ms)
{
    *ms = (memstore){ 0 };
    ms->fail_after = -1;                   /* fault injection disarmed */
}

static void memstore_destroy(memstore *ms)
{
    for (size_t i = 0; i < ms->n; i++)
        free(ms->slots[i]);
    free(ms->slots);
    free(ms->freed);
    *ms = (memstore){ 0 };
}

/* Direct buffer access — for the tamper test. */
static uint8_t *memstore_buf(memstore *ms, uint64_t paddr)
{
    if (paddr == 0 || paddr > ms->n) return NULL;
    return ms->slots[paddr - 1];
}

static stm_status memstore_reserve(void *ctx, uint64_t *out_paddr)
{
    memstore *ms = ctx;
    if (ms->reuse) {
        *out_paddr = ms->reuse;
        ms->reuse = 0;
        return STM_OK;
    }
    if (ms->n == ms->cap) {
        size_t nc = ms->cap ? ms->cap * 2 : 16;
        uint8_t **p = realloc(ms->slots, nc * sizeof *p);
        if (!p) return STM_ENOMEM;
        ms->slots = p;
        ms->cap = nc;
    }
    uint8_t *buf = calloc(1, STM_BTREE_ENGINE_NODE_SIZE);
    if (!buf) return STM_ENOMEM;
    ms->slots[ms->n++] = buf;
    *out_paddr = ++ms->next_paddr;          /* fresh, never reused */
    return STM_OK;
}

static stm_status memstore_free(void *ctx, uint64_t paddr, uint64_t free_gen)
{
    /* Deferred-free: record (paddr, free_gen) but leave the slot buffer
     * in place — the bytes stay readable until a real allocator sweep.
     * That models stm_bootstrap_free, and lets a test both assert which
     * paddrs were superseded AND still open a prior root. */
    memstore *ms = ctx;
    if (paddr == 0 || paddr > ms->n) return STM_EINVAL;
    if (ms->n_freed == ms->freed_cap) {
        size_t nc = ms->freed_cap ? ms->freed_cap * 2 : 16;
        memfree *p = realloc(ms->freed, nc * sizeof *p);
        if (!p) return STM_ENOMEM;
        ms->freed = p;
        ms->freed_cap = nc;
    }
    ms->freed[ms->n_freed++] = (memfree){ .paddr = paddr, .free_gen = free_gen };
    return STM_OK;
}

/* Number of vt->free calls recorded so far. */
static size_t memstore_freed_count(const memstore *ms) { return ms->n_freed; }

/* Was `paddr` handed to vt->free? On a hit, *out_free_gen (if non-NULL)
 * gets the free_gen of the first matching record. */
static bool memstore_was_freed(const memstore *ms, uint64_t paddr,
                                uint64_t *out_free_gen)
{
    for (size_t i = 0; i < ms->n_freed; i++) {
        if (ms->freed[i].paddr == paddr) {
            if (out_free_gen) *out_free_gen = ms->freed[i].free_gen;
            return true;
        }
    }
    return false;
}

/* True iff no paddr was handed to vt->free more than once across the
 * whole run — the direct no-double-free guard for the COW free sets. */
static bool memstore_no_double_free(const memstore *ms)
{
    for (size_t i = 0; i < ms->n_freed; i++)
        for (size_t j = i + 1u; j < ms->n_freed; j++)
            if (ms->freed[i].paddr == ms->freed[j].paddr)
                return false;
    return true;
}

static stm_status memstore_write(void *ctx, uint64_t paddr,
                                  const void *buf, size_t len)
{
    memstore *ms = ctx;
    if (paddr == 0 || paddr > ms->n) return STM_EINVAL;
    if (len > STM_BTREE_ENGINE_NODE_SIZE) return STM_EINVAL;
    /* One-shot fault injection: when armed, count down `fail_after`
     * successful writes, then fail the next one once (and disarm). */
    if (ms->fail_after == 0) {
        ms->fail_after = -1;               /* one-shot — disarm */
        return STM_EBACKEND;
    }
    if (ms->fail_after > 0) ms->fail_after--;
    memcpy(ms->slots[paddr - 1], buf, len);
    return STM_OK;
}

static stm_status memstore_read(void *ctx, uint64_t paddr,
                                 void *buf, size_t len)
{
    memstore *ms = ctx;
    if (paddr == 0 || paddr > ms->n) return STM_EINVAL;
    if (len > STM_BTREE_ENGINE_NODE_SIZE) return STM_EINVAL;
    if (ms->read_skip) {
        ms->read_skip--;
    } else if (ms->read_fail_left) {
        ms->read_fail_left--;
        return ms->read_fail;
    }
    if (ms->hook && paddr != ms->hook_pass) {
        if (ms->hook_skip) {
            ms->hook_skip--;
        } else {
            void (*h)(void *, uint64_t) = ms->hook;
            ms->hook = NULL;
            h(ms->hook_arg, paddr);
        }
    }
    memcpy(buf, ms->slots[paddr - 1], len);
    return STM_OK;
}

static const stm_btree_store_vtable g_memstore_vt = {
    .reserve = memstore_reserve,
    .free    = memstore_free,
    .write   = memstore_write,
    .read    = memstore_read,
};

/* ========================================================================= */
/* Fixtures.                                                                   */
/* ========================================================================= */

/* A deterministic 32-byte metadata key. Lives in the test's static
 * storage so the borrowed cx.metadata_key pointer stays valid. */
static const uint8_t g_test_key[32] = {
    0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
};

/* With libsodium initialised, as every pool's open initialises it: before
 * sodium_init its AEGIS runs on the software AES, about twenty times
 * slower. */
static stm_btree_crypt_ctx test_cx(void)
{
    stm_btree_crypt_ctx cx = { 0 };
    if (stm_crypto_init() != STM_OK) abort();
    cx.metadata_key  = g_test_key;
    cx.mode = t_mode();
    cx.pool_uuid[0]  = UINT64_C(0xA1A2A3A4A5A6A7A8);
    cx.pool_uuid[1]  = UINT64_C(0xB1B2B3B4B5B6B7B8);
    cx.device_uuid[0] = UINT64_C(0xC1C2C3C4C5C6C7C8);
    cx.device_uuid[1] = UINT64_C(0xD1D2D3D4D5D6D7D8);
    return cx;
}

/* Encode `v` as a 4-byte big-endian key so lex order == numeric. */
static void be32_key(uint32_t v, uint8_t out[4])
{
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)(v);
}

/* ========================================================================= */
/* Scan helpers.                                                               */
/* ========================================================================= */

typedef struct {
    uint8_t *prev_key;
    size_t   prev_key_len;
    size_t   prev_cap;
    uint64_t count;
    bool     sorted;
} scan_ctx;

static int scan_check_cb(const void *key, size_t key_len,
                          const void *value, size_t value_len, void *ctx_)
{
    (void)value; (void)value_len;
    scan_ctx *c = ctx_;
    if (c->count > 0) {
        size_t m = c->prev_key_len < key_len ? c->prev_key_len : key_len;
        int r = (m == 0) ? 0 : memcmp(c->prev_key, key, m);
        bool gt = (r > 0) || (r == 0 && c->prev_key_len >= key_len);
        if (gt) c->sorted = false;          /* not strictly ascending */
    }
    if (key_len > c->prev_cap) {
        uint8_t *g = realloc(c->prev_key, key_len);
        if (!g) { c->sorted = false; return 1; }
        c->prev_key = g;
        c->prev_cap = key_len;
    }
    if (key_len) memcpy(c->prev_key, key, key_len);
    c->prev_key_len = key_len;
    c->count++;
    return 0;
}

static void scan_ctx_free(scan_ctx *c) { free(c->prev_key); }

/* ========================================================================= */
/* Corrupt-tree forges — build on-disk node images by hand (public codec +    */
/* crypt) so a descent meets a hostile structure the engine never wrote.       */
/* ========================================================================= */

/* Pack a 64-byte child bptr the way btnode_io.c::encode_child_bptr does:
 * paddr LE @0, kind @8, csum @16..48, gen LE @48..56. */
static void pack_bptr(uint8_t out[64], uint64_t paddr, uint8_t kind,
                       const uint8_t csum[32], uint64_t gen)
{
    memset(out, 0, 64);
    for (int i = 0; i < 8; i++) out[i]      = (uint8_t)(paddr >> (8 * i));
    out[8] = kind;
    memcpy(out + 16, csum, 32);
    for (int i = 0; i < 8; i++) out[48 + i] = (uint8_t)(gen >> (8 * i));
}

/* Encode + encrypt one leaf into the store; return its paddr + ciphertext
 * csum (the Merkle link a parent records). */
static void forge_leaf(memstore *ms, const stm_btree_crypt_ctx *cx,
                        uint64_t gen, uint64_t *out_paddr, uint8_t out_csum[32])
{
    uint8_t *buf = calloc(1, STM_BTREE_ENGINE_NODE_SIZE);
    STM_ASSERT(buf != NULL);
    if (!buf) return;
    stm_btnode_entry e = { .key = "k", .key_len = 1, .value = "v", .value_len = 1 };
    STM_ASSERT_OK(stm_btnode_leaf_encode(&e, 1, gen, 0, buf,
                                          STM_BTREE_ENGINE_NODE_SIZE));
    uint64_t p = 0;
    STM_ASSERT_OK(memstore_reserve(ms, &p));
    STM_ASSERT_OK(stm_btree_node_encrypt(cx, p, gen, buf,
                                          STM_BTREE_ENGINE_NODE_SIZE));
    stm_blake3_hash h;
    stm_blake3(buf, STM_BTREE_ENGINE_NODE_SIZE - 32u, &h);
    memcpy(out_csum, h.bytes, 32);
    STM_ASSERT_OK(memstore_write(ms, p, buf, STM_BTREE_ENGINE_NODE_SIZE));
    *out_paddr = p;
    free(buf);
}

/* Encode + encrypt an internal root with one pivot + two given child
 * bptrs; return its paddr + ciphertext csum. */
static void forge_internal_root(memstore *ms, const stm_btree_crypt_ctx *cx,
                                 uint64_t gen, const uint8_t children[2 * 64],
                                 uint64_t *out_paddr, uint8_t out_csum[32])
{
    uint8_t *buf = calloc(1, STM_BTREE_ENGINE_NODE_SIZE);
    STM_ASSERT(buf != NULL);
    if (!buf) return;
    stm_btnode_pivot pv = { .key = "m", .key_len = 1 };
    STM_ASSERT_OK(stm_btnode_internal_encode(&pv, 1, children, 2u * 64u,
                                              gen, 0, buf,
                                              STM_BTREE_ENGINE_NODE_SIZE));
    uint64_t p = 0;
    STM_ASSERT_OK(memstore_reserve(ms, &p));
    STM_ASSERT_OK(stm_btree_node_encrypt(cx, p, gen, buf,
                                          STM_BTREE_ENGINE_NODE_SIZE));
    stm_blake3_hash h;
    stm_blake3(buf, STM_BTREE_ENGINE_NODE_SIZE - 32u, &h);
    memcpy(out_csum, h.bytes, 32);
    STM_ASSERT_OK(memstore_write(ms, p, buf, STM_BTREE_ENGINE_NODE_SIZE));
    *out_paddr = p;
    free(buf);
}

/* ========================================================================= */
/* Tests — round-trips.                                                        */
/* ========================================================================= */

STM_TEST(engine_create_empty_commit_reopen) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();

    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* A fresh tree has no durable root yet. */
    uint64_t rp = 0, rg = 0;
    uint8_t  rc[32];
    STM_ASSERT_ERR(stm_btree_engine_get_root(eng, &rp, &rg, rc), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_verify(eng), STM_EINVAL);

    /* Commit the empty tree, then reopen at its root. */
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));
    bool found = true;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "absent", 6,
                                           &found, &val, &vlen));
    STM_ASSERT_TRUE(!found);
    STM_ASSERT(val == NULL);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    memstore_destroy(&ms);
}

STM_TEST(engine_single_insert_lookup) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "hello", 5, "world!", 6));

    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "hello", 5, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(vlen, (size_t)6);
    STM_ASSERT(val && memcmp(val, "world!", 6) == 0);
    free(val);

    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "miss", 4, &found, &val, &vlen));
    STM_ASSERT_TRUE(!found);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_upsert_replaces_value) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "first", 5));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "second-longer", 13));

    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "k", 1, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(vlen, (size_t)13);
    STM_ASSERT(val && memcmp(val, "second-longer", 13) == 0);
    free(val);

    stm_btree_engine_stats out;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &out));
    STM_ASSERT_EQ(out.n_keys, UINT64_C(1));   /* upsert is not a new key */

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_empty_key_and_zero_value) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, NULL, 0, "v", 1));   /* "" key */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "z", 1, NULL, 0));   /* 0 value */

    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, NULL, 0, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(vlen, (size_t)1);
    free(val);

    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "z", 1, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(vlen, (size_t)0);
    STM_ASSERT(val == NULL);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Tests — many entries + ordering.                                            */
/* ========================================================================= */

/* Insert N small keys in a given order, then assert: scan returns N
 * sorted entries, every key looks up to its value, a commit + reopen
 * round-trips, and verify passes. */
static void many_entries_run(uint32_t n, int order)
{
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    for (uint32_t step = 0; step < n; step++) {
        uint32_t i;
        if      (order == 0) i = step;                 /* ascending  */
        else if (order == 1) i = n - 1u - step;        /* descending */
        else {
            /* A true permutation of 0..n-1: the Knuth multiplier is
             * coprime with n (n = 3000 here), and the 64-bit product
             * avoids the 32-bit wrap that would break the bijection. */
            i = (uint32_t)(((uint64_t)step * 2654435761u) % n);
        }
        uint8_t key[4];
        be32_key(i, key);
        uint8_t val[8];
        for (int b = 0; b < 8; b++) val[b] = (uint8_t)(i + (uint32_t)b);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, val, 8));
    }

    /* Scan: strictly ascending, count == n. */
    scan_ctx sc = { .sorted = true };
    STM_ASSERT_OK(stm_btree_engine_scan(eng, scan_check_cb, &sc));
    STM_ASSERT_TRUE(sc.sorted);
    STM_ASSERT_EQ(sc.count, (uint64_t)n);
    scan_ctx_free(&sc);

    /* Every key looks up to its value. */
    for (uint32_t i = 0; i < n; i++) {
        uint8_t key[4];
        be32_key(i, key);
        bool found = false;
        void *val = NULL;
        size_t vlen = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, 4,
                                               &found, &val, &vlen));
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ(vlen, (size_t)8);
        STM_ASSERT(val && ((uint8_t *)val)[0] == (uint8_t)i);
        free(val);
    }

    /* Commit, reopen, re-verify the same key set. */
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));
    sc = (scan_ctx){ .sorted = true };
    STM_ASSERT_OK(stm_btree_engine_scan(eng, scan_check_cb, &sc));
    STM_ASSERT_TRUE(sc.sorted);
    STM_ASSERT_EQ(sc.count, (uint64_t)n);
    scan_ctx_free(&sc);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_many_ascending) {
    many_entries_run(3000, 0);
}

STM_TEST(engine_many_descending) {
    many_entries_run(3000, 1);
}

STM_TEST(engine_many_shuffled) {
    many_entries_run(3000, 2);
}

/* ========================================================================= */
/* Tests — multi-level (the 2-level cap is gone).                               */
/* ========================================================================= */

STM_TEST(engine_multilevel_forces_height_three) {
    /* Keys at the cap: a leaf holds about 58 entries, an internal node
     * about 34 children, so 3000 ascending entries (leaves left half
     * full) need more children than one root holds -- height >= 3,
     * proving multi-level descent / split / commit. */
    enum { N = 3000, KLEN = STM_BTNODE_MSG_KEY_MAX };
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    uint8_t *key = malloc(KLEN);
    STM_ASSERT(key != NULL);
    if (!key) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(key, 0xAB, KLEN);

    for (uint32_t i = 0; i < N; i++) {
        be32_key(i, key + KLEN - 4);        /* vary the last 4 bytes */
        uint8_t val[8];
        for (int b = 0; b < 8; b++) val[b] = (uint8_t)(i + (uint32_t)b);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, KLEN, val, 8));
    }

    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, (uint64_t)N);
    STM_ASSERT_TRUE(st.height >= 3);        /* multi-level — headline */

    /* Commit + reopen + verify the deep tree. */
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 7, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 7, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, (uint64_t)N);
    STM_ASSERT_TRUE(st.height >= 3);

    /* Spot-check lookups across the deep tree. */
    for (uint32_t i = 0; i < N; i += 17) {
        be32_key(i, key + KLEN - 4);
        bool found = false;
        void *val = NULL;
        size_t vlen = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, KLEN,
                                               &found, &val, &vlen));
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ(vlen, (size_t)8);
        STM_ASSERT(val && ((uint8_t *)val)[0] == (uint8_t)i);
        free(val);
    }
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    free(key);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Tests — commit semantics.                                                    */
/* ========================================================================= */

STM_TEST(engine_commit_idempotent) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    for (uint32_t i = 0; i < 200; i++) {
        uint8_t key[4];
        be32_key(i, key);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, &i, sizeof i));
    }

    uint64_t rp1 = 0, rp2 = 0;
    uint8_t  rc1[32], rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 5, &rp1, rc1));

    /* No mutation since — a re-commit at a higher gen returns the same
     * root and writes nothing new. */
    uint64_t slots_before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 6, &rp2, rc2));
    STM_ASSERT_EQ(rp2, rp1);
    STM_ASSERT(memcmp(rc1, rc2, 32) == 0);
    STM_ASSERT_EQ(ms.n, slots_before);              /* no new nodes reserved */

    /* The no-op commit did NOT rewrite the root — so the authoritative
     * gen is the gen the root was actually written at (5, not 6). */
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gg, UINT64_C(5));
    STM_ASSERT_EQ(gp, rp1);

    /* A non-monotonic commit gen is refused. */
    STM_ASSERT_ERR(stm_btree_engine_commit(eng, 5, &rp2, rc2), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_commit(eng, 3, &rp2, rc2), STM_EINVAL);
    stm_btree_engine_destroy(eng);

    /* Reopen at the published triple — proves it is openable. A stale
     * root_gen would make the AEAD nonce wrong → STM_EBADTAG. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         gp, gg, gc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    memstore_destroy(&ms);
}

STM_TEST(engine_incremental_commit_shares_subtrees) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* A multi-node tree: 600 entries with 64-byte values overflow one
     * leaf several times over, forcing an internal root with multiple
     * leaf children — so the second commit can share unchanged ones. */
    enum { K = 600 };
    uint8_t bigval[64];
    for (uint32_t i = 0; i < K; i++) {
        uint8_t key[4];
        be32_key(i * 2u, key);              /* even keys 0,2,4,... */
        memset(bigval, (int)(i & 0xFFu), sizeof bigval);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4,
                                               bigval, sizeof bigval));
    }
    stm_btree_engine_stats s0;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &s0));
    STM_ASSERT_TRUE(s0.height >= 2);        /* genuinely multi-node */

    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));

    /* One more key, second commit at a new gen. */
    uint8_t newkey[4];
    be32_key(1u, newkey);                   /* an odd key — a new leaf slot */
    uint32_t marker = 0xFEEDFACEu;
    STM_ASSERT_OK(stm_btree_engine_insert(eng, newkey, 4, &marker, sizeof marker));
    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));

    /* The root was copied on write — a different paddr. */
    STM_ASSERT(rp2 != rp1);
    stm_btree_engine_destroy(eng);

    /* The PRIOR root is still intact and readable (its nodes were never
     * overwritten — incremental COW shares the unchanged subtrees and
     * leaves the superseded root in place). */
    stm_btree_engine *e1 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp1, 1, rc1, &e1));
    stm_btree_engine_stats s1;
    STM_ASSERT_OK(stm_btree_engine_stats_get(e1, &s1));
    STM_ASSERT_EQ(s1.n_keys, (uint64_t)K);          /* the new key absent */
    bool found = true;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(e1, newkey, 4, &found, &val, &vlen));
    STM_ASSERT_TRUE(!found);
    STM_ASSERT_OK(stm_btree_engine_verify(e1));
    stm_btree_engine_destroy(e1);

    /* The new root has K+1 keys including the new one. */
    stm_btree_engine *e2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp2, 2, rc2, &e2));
    stm_btree_engine_stats s2;
    STM_ASSERT_OK(stm_btree_engine_stats_get(e2, &s2));
    STM_ASSERT_EQ(s2.n_keys, (uint64_t)(K + 1));
    STM_ASSERT_OK(stm_btree_engine_lookup(e2, newkey, 4, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && memcmp(val, &marker, sizeof marker) == 0);
    free(val);
    STM_ASSERT_OK(stm_btree_engine_verify(e2));
    stm_btree_engine_destroy(e2);

    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Tests — integrity + validation.                                             */
/* ========================================================================= */

STM_TEST(engine_ciphertext_tamper_detected) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "alpha", 5, "one", 3));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "beta", 4, "two", 3));
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    stm_btree_engine_destroy(eng);

    /* Flip a byte in the on-disk ciphertext of the root node. */
    uint8_t *buf = memstore_buf(&ms, rp);
    STM_ASSERT(buf != NULL);
    if (buf) buf[64] ^= 0x40;

    /* Open + verify must reject the corrupted node. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));
    STM_ASSERT_ERR(stm_btree_engine_verify(eng), STM_ECORRUPT);
    /* And a lookup that has to read the node also fails. */
    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_ERR(stm_btree_engine_lookup(eng, "alpha", 5,
                                            &found, &val, &vlen),
                   STM_ECORRUPT);
    stm_btree_engine_destroy(eng);

    memstore_destroy(&ms);
}

STM_TEST(engine_wrong_csum_open_rejected) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "x", 1, "y", 1));
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    stm_btree_engine_destroy(eng);

    /* Open with a deliberately wrong root csum — the Merkle gate fires. */
    uint8_t bad[32];
    memcpy(bad, rc, 32);
    bad[0] ^= 0xFF;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, bad, &eng));
    STM_ASSERT_ERR(stm_btree_engine_verify(eng), STM_ECORRUPT);
    stm_btree_engine_destroy(eng);

    memstore_destroy(&ms);
}

STM_TEST(engine_value_size_bounds) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* A value past the inline bound is no longer refused — it spills
     * out-of-line (9.6-impl-3). */
    size_t over_inline = STM_BTREE_ENGINE_MAX_ENTRY_BYTES;
    uint8_t *big = malloc(over_inline);
    STM_ASSERT(big != NULL);
    if (!big) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(big, 0x5A, over_inline);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, big, over_inline));

    /* A value over the hard cap IS refused (the bound check fires
     * before any read of `value`, so a short buffer is safe here). */
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, "big", 3, big,
                                  (size_t)STM_BTREE_ENGINE_MAX_VALUE_BYTES + 1u),
                   STM_ERANGE);
    free(big);

    /* A key so large the entry could not fit even as a spilled
     * indirection is refused. */
    size_t huge_key = STM_BTREE_ENGINE_MAX_ENTRY_BYTES;
    uint8_t *kbuf = malloc(huge_key);
    STM_ASSERT(kbuf != NULL);
    if (!kbuf) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(kbuf, 0x33, huge_key);
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, kbuf, huge_key, "v", 1),
                   STM_ERANGE);
    free(kbuf);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_invalid_args) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;

    /* create / open argument validation. */
    STM_ASSERT_ERR(stm_btree_engine_create(NULL, &ms, &cx, 0, &eng),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_create(&g_memstore_vt, &ms, NULL, 0, &eng),
                   STM_EINVAL);

    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* insert: NULL key with nonzero length. */
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, NULL, 3, "v", 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, "k", 1, NULL, 3), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_insert(NULL, "k", 1, "v", 1), STM_EINVAL);

    /* lookup: NULL out-pointers. */
    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_ERR(stm_btree_engine_lookup(eng, "k", 1, NULL, &val, &vlen),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_lookup(NULL, "k", 1, &found, &val, &vlen),
                   STM_EINVAL);

    stm_btree_engine_destroy(eng);
    stm_btree_engine_destroy(NULL);          /* NULL-safe */
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Tests — hostile on-disk trees (R150 P1 regressions).                         */
/* ========================================================================= */

STM_TEST(engine_corrupt_dag_rejected) {
    /* An internal root whose two child slots reference the SAME leaf
     * paddr — a DAG, not a tree. Each node verifies fine under
     * Merkle+AEAD; load_child must reject the duplicate paddr (a cache
     * hit on an already-linked node) rather than build a DAG that would
     * double-free at destroy. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    const uint64_t gen = 9;

    uint64_t pleaf = 0;
    uint8_t  cleaf[32];
    forge_leaf(&ms, &cx, gen, &pleaf, cleaf);

    uint8_t children[2 * 64];
    pack_bptr(children + 0,  pleaf, BPTR_KIND_LEAF, cleaf, gen);
    pack_bptr(children + 64, pleaf, BPTR_KIND_LEAF, cleaf, gen);  /* dup */

    uint64_t proot = 0;
    uint8_t  croot[32];
    forge_internal_root(&ms, &cx, gen, children, &proot, croot);

    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         proot, gen, croot, &eng));
    /* A scan descends every child; the second slot's duplicate paddr is
     * caught by load_child's cache-hit gate. */
    scan_ctx sc = { .sorted = true };
    STM_ASSERT_ERR(stm_btree_engine_scan(eng, scan_check_cb, &sc),
                   STM_ECORRUPT);
    scan_ctx_free(&sc);
    /* destroy must not double-free — only one slot was ever linked. */
    stm_btree_engine_destroy(eng);

    memstore_destroy(&ms);
}

STM_TEST(engine_corrupt_kind_mismatch_rejected) {
    /* A child bptr whose kind byte disagrees with the actual node kind
     * at the referenced paddr. load_child must reject it and free the
     * freshly-read node WITHOUT leaving a dangling pointer in the cache. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    const uint64_t gen = 4;

    uint64_t pl0 = 0, pl1 = 0;
    uint8_t  c0[32], c1[32];
    forge_leaf(&ms, &cx, gen, &pl0, c0);
    forge_leaf(&ms, &cx, gen, &pl1, c1);

    uint8_t children[2 * 64];
    pack_bptr(children + 0,  pl0, BPTR_KIND_LEAF,     c0, gen);
    pack_bptr(children + 64, pl1, BPTR_KIND_INTERNAL, c1, gen);   /* lie */

    uint64_t proot = 0;
    uint8_t  croot[32];
    forge_internal_root(&ms, &cx, gen, children, &proot, croot);

    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         proot, gen, croot, &eng));
    scan_ctx sc = { .sorted = true };
    STM_ASSERT_ERR(stm_btree_engine_scan(eng, scan_check_cb, &sc),
                   STM_ECORRUPT);
    scan_ctx_free(&sc);
    stm_btree_engine_destroy(eng);

    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Tests — 9.6-impl-2 incremental commit: deferred-free, three-phase, abort.    */
/* ========================================================================= */

STM_TEST(engine_commit_deferred_free) {
    /* Incremental COW: a second commit rewrites only the dirty
     * root-to-leaf path and hands the SUPERSEDED paddrs back to the
     * allocator (deferred-free). The shared/clean subtrees are neither
     * rewritten nor freed — btree.tla::FreedNodesNotReachable. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* 10 entries x 4000-byte values overflow one leaf into a height-2
     * tree: an internal root over multiple leaves. */
    enum { N = 10, VLEN = 4000 };
    uint8_t val[VLEN];
    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        memset(val, (int)(i & 0xFFu), sizeof val);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, val, sizeof val));
    }
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, (uint64_t)N);
    STM_ASSERT_TRUE(st.height == 2u);         /* internal root + leaves */

    /* First commit: every node is RAM-fresh (paddr 0) — nothing is
     * superseded, so nothing is freed. */
    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)0);

    /* Upsert one existing key with a same-size value: rewrites exactly
     * the leaf holding it (no split) plus the root — 2 COWed nodes. */
    uint8_t key3[4];
    be32_key(3, key3);
    uint8_t newval[VLEN];
    memset(newval, 0x77, sizeof newval);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key3, 4, newval, sizeof newval));

    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));

    /* The root was copied on write. */
    STM_ASSERT(rp2 != rp1);
    /* Exactly two paddrs superseded — the rewritten leaf + the old
     * root. The other leaves were shared, NOT freed. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)2);
    /* The old root is among them, freed at the commit's gen. */
    uint64_t fg = 0;
    STM_ASSERT_TRUE(memstore_was_freed(&ms, rp1, &fg));
    STM_ASSERT_EQ(fg, UINT64_C(2));
    /* The new root is live — never freed. */
    STM_ASSERT_TRUE(!memstore_was_freed(&ms, rp2, NULL));
    stm_btree_engine_destroy(eng);

    /* Deferred-free keeps the bytes: the PRIOR root still opens, still
     * verifies, and still holds key 3's OLD value. */
    stm_btree_engine *e1 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp1, 1, rc1, &e1));
    STM_ASSERT_OK(stm_btree_engine_verify(e1));
    bool found = false;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(e1, key3, 4, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(glen, (size_t)VLEN);
    STM_ASSERT(got && ((uint8_t *)got)[0] == (uint8_t)3);    /* old value */
    free(got);
    stm_btree_engine_destroy(e1);

    /* The new root holds key 3's NEW value. */
    stm_btree_engine *e2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp2, 2, rc2, &e2));
    STM_ASSERT_OK(stm_btree_engine_verify(e2));
    found = false; got = NULL; glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(e2, key3, 4, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(got && ((uint8_t *)got)[0] == 0x77);          /* new value */
    free(got);
    stm_btree_engine_destroy(e2);

    memstore_destroy(&ms);
}

STM_TEST(engine_commit_phased_flush_finalize) {
    /* The three-phase commit: flush returns the prospective root and
     * opens a pending-commit window in which the serial reads go on and
     * every other op except finalize/abort is STM_EBUSY (the serial
     * writes once their wait runs out, cut short here); finalize
     * publishes the flushed root. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "alpha", 5, "one", 3));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "beta",  4, "two", 3));

    /* Flush phase — writes the dirty nodes, returns the PROSPECTIVE
     * root, opens the pending-commit window. */
    uint64_t fp = 0, fgg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 7, &fp, &fgg, fc));
    STM_ASSERT_EQ(fgg, UINT64_C(7));

    /* The window: the reads go on, every other op except finalize/abort
     * is STM_EBUSY. */
    stm_btree_engine_set_window_wait_for_test(1000000u);
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_ERR(stm_btree_engine_get_root(eng, &gp, &gg, gc), STM_EBUSY);
    STM_ASSERT_ERR(stm_btree_engine_verify(eng), STM_EBUSY);
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, "c", 1, "v", 1), STM_EBUSY);
    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "alpha", 5,
                                           &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(vlen, (size_t)3);
    STM_ASSERT_TRUE(val && memcmp(val, "one", 3) == 0);
    free(val);
    val = NULL;
    scan_ctx sc = { .sorted = true };
    STM_ASSERT_OK(stm_btree_engine_scan(eng, scan_check_cb, &sc));
    STM_ASSERT_EQ(sc.count, (size_t)2);
    STM_ASSERT_TRUE(sc.sorted);
    scan_ctx_free(&sc);
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, (uint64_t)2);
    uint64_t xp = 0, xg = 0;
    uint8_t  xc[32];
    STM_ASSERT_ERR(stm_btree_engine_commit(eng, 8, &xp, xc), STM_EBUSY);
    STM_ASSERT_ERR(stm_btree_engine_commit_flush(eng, 8, &xp, &xg, xc),
                   STM_EBUSY);
    stm_btree_engine_set_window_wait_for_test(0);

    /* Final phase — publishes the flushed root. */
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    /* finalize/abort with no commit pending now → STM_EINVAL. */
    STM_ASSERT_ERR(stm_btree_engine_commit_finalize(eng), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_commit_abort(eng), STM_EINVAL);

    /* The published root is exactly what flush returned. */
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, fp);
    STM_ASSERT_EQ(gg, fgg);
    STM_ASSERT(memcmp(gc, fc, 32) == 0);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "alpha", 5,
                                           &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    free(val);

    /* A no-op flush of the now-all-clean tree still opens a window that
     * finalize closes; the root keeps its prior write gen. */
    uint64_t np = 0, ng = 0;
    uint8_t  nc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 9, &np, &ng, nc));
    STM_ASSERT_EQ(np, fp);                    /* root unchanged */
    STM_ASSERT_EQ(ng, UINT64_C(7));           /* root keeps its write gen */
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_commit_abort_reverts) {
    /* btree.tla::Crash — a flush followed by abort reverts to the last
     * durable root, reclaims the flushed-but-unrooted nodes, and leaves
     * the engine usable. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "a", 1, "1", 1));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "b", 1, "2", 1));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "c", 1, "3", 1));
    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));

    /* Insert one more key, flush at gen 2 — but then abort. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "d", 1, "4", 1));
    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &fp, &fg, fc));
    STM_ASSERT(fp != rp1);                    /* a fresh prospective root */

    size_t freed_before = memstore_freed_count(&ms);
    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));

    /* The durable root is UNCHANGED — reverted to commit 1. */
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, rp1);
    STM_ASSERT_EQ(gg, UINT64_C(1));
    STM_ASSERT(memcmp(gc, rc1, 32) == 0);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    /* The aborted commit's freshly-written nodes were reclaimed. */
    STM_ASSERT_TRUE(memstore_freed_count(&ms) > freed_before);

    /* "d" is gone (the in-memory tree was dropped, the durable root
     * reloaded); the committed keys survive. */
    bool found = true;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "d", 1, &found, &val, &vlen));
    STM_ASSERT_TRUE(!found);
    found = false;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "a", 1, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    free(val);

    /* The engine is still usable — and gen 2 is free to reuse (the
     * aborted flush never advanced the durable gen). */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "d", 1, "4", 1));
    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));
    found = false;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "d", 1, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    free(val);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_commit_abort_uncommitted) {
    /* Aborting the first-ever commit's flush: the tree has no durable
     * root to fall back to, so it reverts to empty + uncommitted, and
     * the engine stays usable (load_root lazily re-creates the leaf). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "x", 1, "1", 1));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "y", 1, "2", 1));

    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 1, &fp, &fg, fc));
    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));

    /* Still no durable root — the abort reverted the first commit. */
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_ERR(stm_btree_engine_get_root(eng, &gp, &gg, gc), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_verify(eng), STM_EINVAL);

    /* The tree is empty again. */
    bool found = true;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "x", 1, &found, &val, &vlen));
    STM_ASSERT_TRUE(!found);
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, UINT64_C(0));

    /* The flushed nodes were reclaimed. */
    STM_ASSERT_TRUE(memstore_freed_count(&ms) > 0);

    /* The engine is usable — gen 1 is free to reuse (no durable root
     * was ever advanced). */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "z", 1, "9", 1));
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    found = false;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "z", 1, &found, &val, &vlen));
    STM_ASSERT_TRUE(found);
    free(val);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_commit_destroy_aborts_pending) {
    /* destroy() with a flushed-but-unfinalized commit implicitly aborts
     * it — the flushed-but-unrooted paddrs are reclaimed, not leaked. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v", 1));
    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 1, &fp, &fg, fc));

    /* Nothing freed yet — flush only writes; finalize/abort free. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)0);

    stm_btree_engine_destroy(eng);             /* implicit abort */

    /* The flushed node was handed back — not leaked. */
    STM_ASSERT_TRUE(memstore_freed_count(&ms) > 0);

    memstore_destroy(&ms);
}

STM_TEST(engine_phased_invalid_args) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();

    uint64_t p = 0, g = 0;
    uint8_t  c[32];

    /* NULL-argument matrix for the phased API. */
    STM_ASSERT_ERR(stm_btree_engine_commit_flush(NULL, 1, &p, &g, c),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_commit_finalize(NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_commit_abort(NULL), STM_EINVAL);

    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_ERR(stm_btree_engine_commit_flush(eng, 1, NULL, &g, c),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_commit_flush(eng, 1, &p, NULL, c),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_commit_flush(eng, 1, &p, &g, NULL),
                   STM_EINVAL);

    /* finalize / abort with no commit pending. */
    STM_ASSERT_ERR(stm_btree_engine_commit_finalize(eng), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_commit_abort(eng), STM_EINVAL);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_commit_failed_flush_reverts) {
    /* A device write error mid-flush is the in-process crash: the
     * commit fails, the durable root is untouched, the nodes written
     * before the failure are reclaimed, and the engine stays usable
     * (R151 P3-2 — the failed-flush crash-revert path). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* A height >= 2 tree so the upsert's COW path is >= 2 nodes — at
     * least one node is written before the failing one. */
    enum { N = 10, VLEN = 4000 };
    uint8_t val[VLEN];
    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        memset(val, (int)(i & 0xFFu), sizeof val);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, val, sizeof val));
    }
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.height >= 2u);
    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));

    /* Re-dirty one leaf (upsert, same-size value — no split), then make
     * the SECOND write of the next commit fail: one node lands, the
     * next does not — a genuine partial flush. */
    uint8_t key3[4];
    be32_key(3, key3);
    uint8_t newval[VLEN];
    memset(newval, 0x77, sizeof newval);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key3, 4, newval, sizeof newval));

    size_t freed_before = memstore_freed_count(&ms);
    ms.fail_after = 1;                        /* 1 write lands, the 2nd fails */
    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_ERR(stm_btree_engine_commit(eng, 2, &rp2, rc2), STM_EBACKEND);

    /* The failed commit reclaims two distinct paddrs: the node written
     * before the failure (handed back by the failed-flush handler) and
     * the failing node's reserved-but-never-written paddr (eng_node_write
     * hands its own reserve back on a write error). No leak, no
     * double-free — disjoint paddrs. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), freed_before + 2u);

    /* The durable root is untouched — still commit 1 — and intact. */
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, rp1);
    STM_ASSERT_EQ(gg, UINT64_C(1));
    STM_ASSERT(memcmp(gc, rc1, 32) == 0);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    /* The in-memory tree was dropped, so the failed upsert is gone —
     * key 3 reverts to its committed value. */
    bool found = false;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key3, 4, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(got && ((uint8_t *)got)[0] == (uint8_t)3);
    free(got);

    /* The engine is usable — retry the commit (the fault disarmed
     * itself), it succeeds. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key3, 4, newval, sizeof newval));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));
    STM_ASSERT(rp2 != rp1);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    found = false; got = NULL; glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key3, 4, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(got && ((uint8_t *)got)[0] == 0x77);
    free(got);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_commit_deferred_free_three) {
    /* Three commits down one chain: each commit supersedes exactly the
     * paddr the PREVIOUS commit wrote — never an older one — so no
     * paddr is freed twice across the chain (R151 P3-2 — the
     * no-double-free-across-commits property). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v0", 2));
    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)0);   /* nothing superseded */

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v1", 2));
    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));
    /* commit 2 supersedes commit 1's root (a one-node tree). */
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)1);
    STM_ASSERT_TRUE(memstore_was_freed(&ms, rp1, NULL));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v2", 2));
    uint64_t rp3 = 0;
    uint8_t  rc3[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3, &rp3, rc3));
    /* commit 3 supersedes commit 2's root — NOT commit 1's (already
     * freed). Exactly one new free; the count of 2 (not 3) proves rp1
     * was not freed a second time. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)2);
    STM_ASSERT_TRUE(memstore_was_freed(&ms, rp2, NULL));

    /* The three roots are distinct; rp3 (the live one) is never freed. */
    STM_ASSERT(rp1 != rp2 && rp2 != rp3 && rp1 != rp3);
    STM_ASSERT_TRUE(!memstore_was_freed(&ms, rp3, NULL));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    bool found = false;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "k", 1, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(got && glen == 2 && memcmp(got, "v2", 2) == 0);
    free(got);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Tests — 9.6-impl-3 large-value spill.                                        */
/* ========================================================================= */

STM_TEST(engine_spill_roundtrip) {
    /* Three values — small inline, single-block spill, multi-block
     * spill — commit, reopen, verify, every value materialises. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { ONE_BLK = 10u * 1024u, MULTI = 200u * 1024u };
    uint8_t *vone = malloc(ONE_BLK);
    uint8_t *vmul = malloc(MULTI);
    STM_ASSERT(vone && vmul);
    if (!vone || !vmul) {
        free(vone); free(vmul);
        stm_btree_engine_destroy(eng); memstore_destroy(&ms); return;
    }
    for (size_t i = 0; i < ONE_BLK; i++) vone[i] = (uint8_t)(i * 7u + 1u);
    for (size_t i = 0; i < MULTI;  i++) vmul[i] = (uint8_t)(i * 31u + 5u);

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "small", 5, "tiny", 4));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "one",   3, vone, ONE_BLK));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "multi", 5, vmul, MULTI));

    /* In-RAM lookup before any commit — the value is always materialised. */
    bool found = false;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "multi", 5, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(glen, (size_t)MULTI);
    STM_ASSERT(got && memcmp(got, vmul, MULTI) == 0);
    free(got);

    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));   /* walks the spill chains */
    stm_btree_engine_destroy(eng);

    /* Reopen — spilled values materialise from disk. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "one", 3, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(glen, (size_t)ONE_BLK);
    STM_ASSERT(got && memcmp(got, vone, ONE_BLK) == 0);
    free(got);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "multi", 5, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(glen, (size_t)MULTI);
    STM_ASSERT(got && memcmp(got, vmul, MULTI) == 0);
    free(got);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "small", 5, &found, &got, &glen));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(glen, (size_t)4);
    free(got);

    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, UINT64_C(3));

    free(vone); free(vmul);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_spill_upsert) {
    /* A value crossing the inline bound in either direction round-trips:
     * inline -> spilled (grow), spilled -> spilled (replace), spilled ->
     * inline (shrink). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { BIG1 = 40u * 1024u, BIG2 = 90u * 1024u };
    uint8_t *b1 = malloc(BIG1), *b2 = malloc(BIG2);
    STM_ASSERT(b1 && b2);
    if (!b1 || !b2) {
        free(b1); free(b2);
        stm_btree_engine_destroy(eng); memstore_destroy(&ms); return;
    }
    memset(b1, 0xC1, BIG1);
    memset(b2, 0xD2, BIG2);

    bool found = false;
    void *got = NULL;
    size_t glen = 0;
    uint64_t r = 0;
    uint8_t  rc[32];

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "small", 5));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));

    /* inline -> spilled. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, b1, BIG1));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "k", 1, &found, &got, &glen));
    STM_ASSERT_TRUE(found && glen == BIG1 && got && memcmp(got, b1, BIG1) == 0);
    free(got);

    /* spilled -> spilled (different size). */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, b2, BIG2));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "k", 1, &found, &got, &glen));
    STM_ASSERT_TRUE(found && glen == BIG2 && got && memcmp(got, b2, BIG2) == 0);
    free(got);

    /* spilled -> inline. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "back-small", 10));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 4, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    /* Reopen at the final root — the value is inline again. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         r, 4, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "k", 1, &found, &got, &glen));
    STM_ASSERT_TRUE(found && glen == 10 && got &&
                    memcmp(got, "back-small", 10) == 0);
    free(got);

    free(b1); free(b2);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_spill_per_value_cow) {
    /* A spill chain is rewritten only when ITS value changes — not when
     * the leaf is rewritten because a sibling entry changed. The
     * headline "spic and span COW" property for spilled values. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { BIG = 12u * 1024u };          /* single-block spill */
    uint8_t *big = malloc(BIG), *big2 = malloc(BIG);
    STM_ASSERT(big && big2);
    if (!big || !big2) {
        free(big); free(big2);
        stm_btree_engine_destroy(eng); memstore_destroy(&ms); return;
    }
    memset(big, 0xAA, BIG);
    memset(big2, 0xBB, BIG);

    /* A small inline entry "a" + a spilled entry "b" in the same leaf. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "a", 1, "v0", 2));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "b", 1, big, BIG));
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)0);   /* first commit */

    /* Change ONLY the sibling "a". The leaf is COWed — but "b"'s spill
     * chain is SHARED, not superseded: exactly one paddr freed (the old
     * leaf node), proving per-value COW. */
    size_t before = memstore_freed_count(&ms);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "a", 1, "v1", 2));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &r, rc));
    STM_ASSERT_EQ(memstore_freed_count(&ms), before + 1u);  /* leaf only */

    /* Now change "b" itself: the leaf AND b's one-block spill chain are
     * rewritten — old leaf + old chain block both superseded. */
    before = memstore_freed_count(&ms);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "b", 1, big2, BIG));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3, &r, rc));
    STM_ASSERT_EQ(memstore_freed_count(&ms), before + 2u);  /* leaf + 1 block */

    bool found = false;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "b", 1, &found, &got, &glen));
    STM_ASSERT_TRUE(found && glen == BIG && got && memcmp(got, big2, BIG) == 0);
    free(got);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    free(big); free(big2);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_spill_abort_frees_chain) {
    /* A flush that writes a fresh multi-block spill chain, then aborts,
     * reclaims every spill-block paddr — they were never durably rooted
     * (FreedNodesNotReachable / btree.tla::Crash for spill blocks). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { BIG = 100u * 1024u };          /* ~7 spill blocks */
    uint8_t *big = malloc(BIG);
    STM_ASSERT(big != NULL);
    if (!big) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(big, 0x9E, BIG);

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "x", 1, "seed", 4));
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));

    /* Insert a spilling value, flush at gen 2, then abort. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "big", 3, big, BIG));
    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    size_t freed_before = memstore_freed_count(&ms);
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &fp, &fg, fc));
    /* The flush wrote the nodes + the spill chain but freed nothing. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), freed_before);
    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));
    /* The abort reclaimed the whole `fresh` set, exactly: 7 spill-chain
     * blocks (ceil(100 KiB / ENG_SPILL_CHUNK_CAP)) + the 1 COWed root
     * leaf. An exact count — a loose `>=` would not catch an over-free
     * (a still-reachable superseded block freed, or a paddr freed
     * twice). */
    STM_ASSERT_EQ(memstore_freed_count(&ms), freed_before + 8u);
    STM_ASSERT_TRUE(memstore_no_double_free(&ms));

    /* The durable root is unchanged; "big" never landed. */
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, r);
    bool found = true;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "big", 3, &found, &got, &glen));
    STM_ASSERT_TRUE(!found);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    free(big);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_spill_write_fails_midchain) {
    /* A device write error INSIDE eng_spill_chain_write's tail-to-head
     * loop — a distinct path from engine_commit_failed_flush_reverts,
     * which fails an early tree-node write. The chain writer reserves a
     * paddr and logs it in pending.fresh BEFORE writing each block, so
     * a mid-chain failure leaves every started block logged; the
     * failed-flush handler must reclaim them all, leave the durable
     * root naming the prior tree, and leave the engine usable
     * (R152 P3-2). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { BIG = 100u * 1024u };          /* ceil(100 KiB / 16272) = 7 blocks */
    uint8_t *big = malloc(BIG);
    STM_ASSERT(big != NULL);
    if (!big) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(big, 0x5C, BIG);

    /* A durable gen-1 root holding only a tiny inline entry. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "x", 1, "seed", 4));
    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));

    /* Insert a 7-block-spilling value, then arm the fault so the 4th
     * device write fails. The chain (7 blocks) is written before the
     * leaf node, so write 4 is spill-chain block 4 of 7 — squarely
     * mid-chain. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "big", 3, big, BIG));
    uint64_t paddr_before = ms.next_paddr;
    size_t   freed_before = memstore_freed_count(&ms);
    ms.fail_after = 3;                        /* 3 writes land, the 4th fails */
    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_ERR(stm_btree_engine_commit(eng, 2, &rp2, rc2), STM_EBACKEND);

    /* The failed-flush handler frees pending.fresh. When block 4's write
     * failed, blocks 1..4 had each been reserved + logged; the leaf's
     * own paddr was never reached (leaf_sync_spill runs before the
     * leaf's reserve). So exactly 4 paddrs are reclaimed. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), freed_before + 4u);
    /* No leak: every paddr the failed commit reserved was reclaimed. */
    for (uint64_t p = paddr_before + 1u; p <= ms.next_paddr; p++)
        STM_ASSERT_TRUE(memstore_was_freed(&ms, p, NULL));
    /* No double-free anywhere in the run. */
    STM_ASSERT_TRUE(memstore_no_double_free(&ms));

    /* The durable root is untouched — still the gen-1 tree — and "big"
     * never landed. */
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, rp1);
    STM_ASSERT_EQ(gg, UINT64_C(1));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    bool found = true;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "big", 3, &found, &got, &glen));
    STM_ASSERT_TRUE(!found);

    /* The engine stays usable — the one-shot fault disarmed itself; the
     * retried commit succeeds and the spilled value round-trips. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "big", 3, big, BIG));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    found = false; got = NULL; glen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "big", 3, &found, &got, &glen));
    STM_ASSERT_TRUE(found && glen == BIG && got && memcmp(got, big, BIG) == 0);
    free(got);

    free(big);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_spill_tamper_detected) {
    /* A flipped byte in a spill block's ciphertext is caught — the
     * Merkle chain extends leaf -> spill chain. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { BIG = 30u * 1024u };           /* 2 spill blocks */
    uint8_t *big = malloc(BIG);
    STM_ASSERT(big != NULL);
    if (!big) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(big, 0x44, BIG);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "spilled", 7, big, BIG));
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    free(big);

    /* The root leaf is paddr `r`; the spill blocks are other slots —
     * flip a byte in a non-root slot's ciphertext. */
    uint64_t victim = (r == 1u) ? 2u : 1u;
    uint8_t *vbuf = memstore_buf(&ms, victim);
    STM_ASSERT(vbuf != NULL);
    if (vbuf) vbuf[200] ^= 0x20;

    stm_btree_engine_destroy(eng);
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         r, 1, rc, &eng));
    /* verify walks the spill chain and catches the tampered block. */
    STM_ASSERT_ERR(stm_btree_engine_verify(eng), STM_ECORRUPT);
    /* A lookup that materialises the value also fails. */
    bool found = false;
    void *got = NULL;
    size_t glen = 0;
    STM_ASSERT_ERR(stm_btree_engine_lookup(eng, "spilled", 7,
                                            &found, &got, &glen),
                   STM_ECORRUPT);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_spill_many) {
    /* Many spilled values: commit, reopen, verify, every value
     * round-trips. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { N = 40, VLEN = 8u * 1024u };   /* each value spills */
    uint8_t *v = malloc(VLEN);
    STM_ASSERT(v != NULL);
    if (!v) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }

    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        memset(v, (int)(i & 0xFFu), VLEN);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, v, VLEN));
    }
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         r, 1, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, (uint64_t)N);

    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        bool found = false;
        void *got = NULL;
        size_t glen = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, 4,
                                               &found, &got, &glen));
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ(glen, (size_t)VLEN);
        STM_ASSERT(got && ((uint8_t *)got)[0] == (uint8_t)i);
        free(got);
    }

    free(v);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Tests — 9.6-impl-4a delete + range-scan.                                    */
/* ========================================================================= */

STM_TEST(engine_delete_basic) {
    /* Delete removes a key; siblings survive; an absent-key delete is
     * a benign no-op; the delete is durable across reopen. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "a", 1, "va", 2));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "b", 1, "vb", 2));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "c", 1, "vc", 2));
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));

    bool found = false;
    STM_ASSERT_OK(stm_btree_engine_delete(eng, "b", 1, &found));
    STM_ASSERT_TRUE(found);

    bool lf = false;
    void *gv = NULL;
    size_t gl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "b", 1, &lf, &gv, &gl));
    STM_ASSERT_TRUE(!lf);                                  /* gone */
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "a", 1, &lf, &gv, &gl));
    STM_ASSERT_TRUE(lf && gl == 2 && gv && memcmp(gv, "va", 2) == 0);
    free(gv);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "c", 1, &lf, &gv, &gl));
    STM_ASSERT_TRUE(lf && gl == 2 && gv && memcmp(gv, "vc", 2) == 0);
    free(gv);

    /* Re-delete "b" — a miss, benign no-op; absent key with NULL
     * out_found also OK. */
    found = true;
    STM_ASSERT_OK(stm_btree_engine_delete(eng, "b", 1, &found));
    STM_ASSERT_TRUE(!found);
    STM_ASSERT_OK(stm_btree_engine_delete(eng, "zzz", 3, NULL));

    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         r, 2, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "b", 1, &lf, &gv, &gl));
    STM_ASSERT_TRUE(!lf);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "a", 1, &lf, &gv, &gl));
    STM_ASSERT_TRUE(lf);
    free(gv);
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, UINT64_C(2));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_delete_spilled_supersedes_chain) {
    /* Deleting a spilled-value key supersedes its out-of-line chain:
     * the next commit frees exactly the chain blocks + the COWed leaf,
     * once each — no leak, no double-free. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { BIG = 30u * 1024u };           /* ceil(30 KiB / 16272) = 2 blocks */
    uint8_t *big = malloc(BIG);
    STM_ASSERT(big != NULL);
    if (!big) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(big, 0x71, BIG);

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "keep", 4, "small", 5));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "big", 3, big, BIG));
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    STM_ASSERT_EQ(memstore_freed_count(&ms), (size_t)0);   /* first commit */

    size_t before = memstore_freed_count(&ms);
    bool found = false;
    STM_ASSERT_OK(stm_btree_engine_delete(eng, "big", 3, &found));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &r, rc));
    /* 2 spill-chain blocks + the 1 COWed root leaf — exact. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), before + 3u);
    STM_ASSERT_TRUE(memstore_no_double_free(&ms));

    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    bool lf = false;
    void *gv = NULL;
    size_t gl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "big", 3, &lf, &gv, &gl));
    STM_ASSERT_TRUE(!lf);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "keep", 4, &lf, &gv, &gl));
    STM_ASSERT_TRUE(lf && gl == 5);
    free(gv);

    free(big);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_delete_then_abort) {
    /* delete + commit_flush + commit_abort reverts the delete: the
     * entry comes back intact and its spill chain is NOT freed (the
     * unchanged durable root still references it). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { BIG = 30u * 1024u };           /* 2 spill blocks */
    uint8_t *big = malloc(BIG);
    STM_ASSERT(big != NULL);
    if (!big) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(big, 0x4D, BIG);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "big", 3, big, BIG));
    uint64_t r1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r1, rc1));

    bool found = false;
    STM_ASSERT_OK(stm_btree_engine_delete(eng, "big", 3, &found));
    STM_ASSERT_TRUE(found);

    size_t before = memstore_freed_count(&ms);
    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &fp, &fg, fc));
    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));
    /* Abort frees only the flush's fresh node (the COWed leaf); the
     * superseded spill chain is NOT freed — gen-1 still owns it. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), before + 1u);
    STM_ASSERT_TRUE(memstore_no_double_free(&ms));

    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, r1);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    bool lf = false;
    void *gv = NULL;
    size_t gl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "big", 3, &lf, &gv, &gl));
    STM_ASSERT_TRUE(lf && gl == BIG && gv && memcmp(gv, big, BIG) == 0);
    free(gv);

    free(big);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_delete_to_empty) {
    /* Delete every key of a multi-leaf tree — empty non-root leaves
     * are well-formed; commit / reopen / verify all hold. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { N = 600 };
    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        uint8_t val[40];
        memset(val, (int)(i & 0xFFu), sizeof val);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, val, sizeof val));
    }
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.height >= 2u);              /* genuinely multi-leaf */

    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        bool found = false;
        STM_ASSERT_OK(stm_btree_engine_delete(eng, key, 4, &found));
        STM_ASSERT_TRUE(found);
    }
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));    /* empty leaves OK */
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, UINT64_C(0));

    /* Reopen at the all-deleted root — still well-formed + empty. */
    stm_btree_engine_destroy(eng);
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         r, 2, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, UINT64_C(0));
    uint8_t k0[4];
    be32_key(0, k0);
    bool lf = true;
    void *gv = NULL;
    size_t gl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, k0, 4, &lf, &gv, &gl));
    STM_ASSERT_TRUE(!lf);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_delete_cow_incremental) {
    /* Deleting one key from a multi-level tree COWs only its
     * root-to-leaf path — exactly `height` nodes superseded, the
     * sibling subtrees shared (FreedNodesNotReachable for delete). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { N = 500 };
    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        uint8_t val[40];
        memset(val, (int)(i & 0xFFu), sizeof val);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, val, sizeof val));
    }
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.height >= 2u);

    size_t before = memstore_freed_count(&ms);
    uint8_t k[4];
    be32_key(N / 2u, k);
    bool found = false;
    STM_ASSERT_OK(stm_btree_engine_delete(eng, k, 4, &found));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &r, rc));
    /* Exactly `height` nodes superseded — the COWed path, nothing
     * else. A wrongly-freed sibling subtree would push the count up. */
    STM_ASSERT_EQ(memstore_freed_count(&ms), before + (size_t)st.height);
    STM_ASSERT_TRUE(memstore_no_double_free(&ms));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    /* Every other key survives. */
    for (uint32_t i = 0; i < N; i++) {
        if (i == N / 2u) continue;
        uint8_t key[4];
        be32_key(i, key);
        bool lf = false;
        void *gv = NULL;
        size_t gl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, 4, &lf, &gv, &gl));
        STM_ASSERT_TRUE(lf);
        free(gv);
    }
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* Range-scan collector: records each visited 4-byte key, in order. */
typedef struct {
    uint8_t got[300][4];
    size_t  n;
    size_t  stop_after;     /* 0 = never; else cb returns nonzero at n == this */
} range_ctx;

static int range_cb(const void *k, size_t kl,
                     const void *v, size_t vl, void *ctx)
{
    (void)v; (void)vl;
    range_ctx *rcx = ctx;
    if (kl == 4u && rcx->n < 300u) memcpy(rcx->got[rcx->n], k, 4u);
    rcx->n++;
    if (rcx->stop_after != 0u && rcx->n >= rcx->stop_after) return 1;
    return 0;
}

STM_TEST(engine_scan_range_basic) {
    /* scan_range over [lo, hi] yields exactly the in-range keys, in
     * ascending order, both bounds inclusive. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    for (uint32_t i = 0; i < 100u; i++) {
        uint8_t key[4];
        be32_key(i, key);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, "v", 1));
    }
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));

    uint8_t lo[4], hi[4];
    be32_key(10, lo);
    be32_key(20, hi);
    range_ctx rcx;
    memset(&rcx, 0, sizeof rcx);
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, lo, 4, hi, 4,
                                               range_cb, &rcx));
    STM_ASSERT_EQ(rcx.n, (size_t)11);              /* 10..20 inclusive */
    for (uint32_t j = 0; j <= 10u; j++) {
        uint8_t exp[4];
        be32_key(10u + j, exp);
        STM_ASSERT(memcmp(rcx.got[j], exp, 4) == 0);
    }

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_scan_range_prefix_isolation) {
    /* The readdir use case: keys under two 4-byte prefixes; a prefix
     * scan [prefix, prefix+1] yields ONLY that prefix's keys. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* 8-byte keys: [prefix:4][sub:4]. Prefix 100 and prefix 200. */
    for (uint32_t pfx = 100u; pfx <= 200u; pfx += 100u) {
        for (uint32_t sub = 0; sub < 10u; sub++) {
            uint8_t key[8];
            be32_key(pfx, key);
            be32_key(sub, key + 4);
            STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 8, "v", 1));
        }
    }
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));

    /* Scan prefix 100: lo = the 4-byte prefix (<= every [100][*] key),
     * hi = the 4-byte next prefix (> every [100][*], < every [200][*]). */
    uint8_t lo[4], hi[4];
    be32_key(100, lo);
    be32_key(101, hi);
    range_ctx rcx;
    memset(&rcx, 0, sizeof rcx);
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, lo, 4, hi, 4,
                                               range_cb, &rcx));
    /* n == 10 (not 20) is the isolation proof — scan_range visited no
     * prefix-200 key. The lookups confirm the 10 are the right keys. */
    STM_ASSERT_EQ(rcx.n, (size_t)10);
    for (uint32_t sub = 0; sub < 10u; sub++) {
        uint8_t key[8];
        be32_key(100, key);
        be32_key(sub, key + 4);
        bool lf = false;
        void *gv = NULL;
        size_t gl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, 8, &lf, &gv, &gl));
        STM_ASSERT_TRUE(lf);
        free(gv);
    }

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_scan_range_multilevel) {
    /* A sub-range scan of a multi-level tree visits the right subset —
     * exercises scan_range_node's child pruning. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { N = 500 };
    for (uint32_t i = 0; i < N; i++) {
        uint8_t key[4];
        be32_key(i, key);
        uint8_t val[40];
        memset(val, (int)(i & 0xFFu), sizeof val);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, val, sizeof val));
    }
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.height >= 2u);

    uint8_t lo[4], hi[4];
    be32_key(100, lo);
    be32_key(250, hi);
    range_ctx rcx;
    memset(&rcx, 0, sizeof rcx);
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, lo, 4, hi, 4,
                                               range_cb, &rcx));
    STM_ASSERT_EQ(rcx.n, (size_t)151);             /* 100..250 inclusive */
    for (uint32_t j = 0; j <= 150u; j++) {
        uint8_t exp[4];
        be32_key(100u + j, exp);
        STM_ASSERT(memcmp(rcx.got[j], exp, 4) == 0);
    }

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_scan_range_edges) {
    /* Empty range (lo > hi), no-match range, and early-stop via the
     * callback all behave. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    for (uint32_t i = 0; i < 100u; i++) {
        uint8_t key[4];
        be32_key(i, key);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, "v", 1));
    }
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));

    uint8_t a[4], b[4];

    /* lo sorts after hi — empty. */
    be32_key(50, a);
    be32_key(40, b);
    range_ctx rcx;
    memset(&rcx, 0, sizeof rcx);
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, a, 4, b, 4,
                                               range_cb, &rcx));
    STM_ASSERT_EQ(rcx.n, (size_t)0);

    /* In-order range with no keys in it — empty. */
    be32_key(200, a);
    be32_key(300, b);
    memset(&rcx, 0, sizeof rcx);
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, a, 4, b, 4,
                                               range_cb, &rcx));
    STM_ASSERT_EQ(rcx.n, (size_t)0);

    /* Early stop — the callback halts the walk after 5 entries. */
    be32_key(10, a);
    be32_key(90, b);
    memset(&rcx, 0, sizeof rcx);
    rcx.stop_after = 5u;
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, a, 4, b, 4,
                                               range_cb, &rcx));
    STM_ASSERT_EQ(rcx.n, (size_t)5);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_scan_range_args) {
    /* NULL-argument matrix for delete + scan_range. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    bool found = false;
    STM_ASSERT_ERR(stm_btree_engine_delete(NULL, "k", 1, &found), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_delete(eng, NULL, 1, &found), STM_EINVAL);
    /* A NULL key with key_len 0 is the (valid) empty key. */
    STM_ASSERT_OK(stm_btree_engine_delete(eng, NULL, 0, &found));
    STM_ASSERT_TRUE(!found);

    range_ctx rcx;
    memset(&rcx, 0, sizeof rcx);
    STM_ASSERT_ERR(stm_btree_engine_scan_range(NULL, "a", 1, "z", 1,
                                                range_cb, &rcx), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_scan_range(eng, "a", 1, "z", 1,
                                                NULL, &rcx), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_scan_range(eng, NULL, 1, "z", 1,
                                                range_cb, &rcx), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_scan_range(eng, "a", 1, NULL, 1,
                                                range_cb, &rcx), STM_EINVAL);
    /* Empty-key bounds (NULL key, len 0) are valid args, not EINVAL. */
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, NULL, 0, NULL, 0,
                                               range_cb, &rcx));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_delete_height1_empty_root) {
    /* Delete the only key of a height-1 (single-leaf-root) tree — the
     * durable root itself becomes an empty leaf. Distinct from
     * engine_delete_to_empty, which keeps an internal root over empty
     * leaves: this exercises eng_node_write / verify / open /
     * load_root / re-insert of an empty-LEAF root. impl-4d's extent
     * cutover hits exactly this shape — a single-extent file truncated
     * to zero. R153 P3-2. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "only", 4, "v", 1));
    uint64_t r = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &r, rc));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.height, 1u);                  /* the root is a leaf */

    bool found = false;
    STM_ASSERT_OK(stm_btree_engine_delete(eng, "only", 4, &found));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));    /* empty-leaf root */
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, UINT64_C(0));
    STM_ASSERT_EQ(st.height, 1u);

    /* Reopen at the empty-leaf root; it must verify + accept an insert. */
    stm_btree_engine_destroy(eng);
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         r, 2, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    bool lf = true;
    void *gv = NULL;
    size_t gl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "only", 4, &lf, &gv, &gl));
    STM_ASSERT_TRUE(!lf);

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "fresh", 5, "w", 1));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3, &r, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "fresh", 5, &lf, &gv, &gl));
    STM_ASSERT_TRUE(lf && gl == 1 && gv && memcmp(gv, "w", 1) == 0);
    free(gv);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* Production store vtable (9.6-impl-4b-i) — STM_ENGINE_STORE_VT over a real   */
/* stm_bdev + stm_bootstrap, the binding the inode cutover relies on.          */
/* ========================================================================= */

STM_TEST(engine_store_vt_bootstrap_roundtrip) {
    /* The production stm_btree_store_vtable (engine_store.c) backed by a
     * real block device + bootstrap allocator, reserving at 16-KiB node
     * granularity. Exercises create / insert / commit / durable-bitmap
     * commit / verify, a bdev+bootstrap close+reopen, engine open at the
     * durable root, full lookup, and an incremental commit — all through
     * the bootstrap-backed vtable rather than the in-RAM memstore. */
    char path[256];
    snprintf(path, sizeof path, "%s/stm_v2_engine_store_%d.bin", stm_test_dir(), (int)getpid());
    unlink(path);

    STM_ASSERT_OK(stm_crypto_init());

    stm_bdev *d = NULL;
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(path, &bo, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, UINT64_C(8) * 1024u * 1024u));

    stm_btree_crypt_ctx cx = test_cx();
    stm_bootstrap *b = NULL;
    STM_ASSERT_OK(stm_bootstrap_create(d, cx.pool_uuid, cx.device_uuid,
                                         UINT64_C(2) * 1024u * 1024u, &b));

    stm_engine_store_ctx ctx = { .boot = b, .bdev = d };

    /* create → 1500 keys (forces a 2-level tree) → commit at gen 1. */
    enum { N = 1500u };
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&STM_ENGINE_STORE_VT, &ctx, &cx,
                                           /*tree_id=*/7, &eng));
    for (uint32_t i = 0; i < N; i++) {
        uint8_t k[4]; be32_key(i, k);
        uint8_t v[4]; be32_key(i * 3u + 1u, v);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, 4, v, 4));
    }
    uint64_t rp = 0, rg = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, /*gen=*/1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));

    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, (uint64_t)N);
    STM_ASSERT_TRUE(st.height >= 2u);          /* multi-level via the real vtable */

    /* The vt->reserve bitmap bits are in-RAM until a bootstrap commit —
     * the 4b durable-bitmap barrier (design note §5). */
    STM_ASSERT_OK(stm_bootstrap_commit(b, /*committed_gen=*/1));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    /* Close + reopen the bdev + bootstrap — the durable path. */
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(path, &bo, &d));
    STM_ASSERT_OK(stm_bootstrap_open(d, &b));
    ctx.boot = b;
    ctx.bdev = d;

    STM_ASSERT_OK(stm_btree_engine_open(&STM_ENGINE_STORE_VT, &ctx, &cx,
                                         /*tree_id=*/7, rp, rg, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    for (uint32_t i = 0; i < N; i++) {
        uint8_t k[4]; be32_key(i, k);
        bool   found = false;
        void  *gv = NULL;
        size_t gl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, k, 4, &found, &gv, &gl));
        uint8_t want[4]; be32_key(i * 3u + 1u, want);
        STM_ASSERT_TRUE(found && gl == 4 && gv && memcmp(gv, want, 4) == 0);
        free(gv);
    }

    /* An incremental commit through the production vtable: one value
     * rewritten, committed at a higher gen, deferred-free + durable
     * bitmap. The unchanged sibling subtree is shared, not rewritten. */
    {
        uint8_t k[4]; be32_key(7u, k);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, 4, "ZZZZ", 4));
    }
    STM_ASSERT_OK(stm_btree_engine_commit(eng, /*gen=*/3, &rp, rc));
    STM_ASSERT_OK(stm_bootstrap_commit(b, /*committed_gen=*/3));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    {
        uint8_t k[4]; be32_key(7u, k);
        bool   found = false;
        void  *gv = NULL;
        size_t gl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, k, 4, &found, &gv, &gl));
        STM_ASSERT_TRUE(found && gl == 4 && gv && memcmp(gv, "ZZZZ", 4) == 0);
        free(gv);
    }

    stm_btree_engine_destroy(eng);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(path);
}

/* ========================================================================= */
/* Tests — paddr enumeration (9.7-impl-4b: rollback block reclamation).         */
/* ========================================================================= */

/* Collector for stm_btree_engine_walk_paddrs. 512 slots covers every
 * tree the tests below build (a height-3 150-key tree is ~50 nodes; a
 * 200-KiB spilled value is ~14 blocks). */
typedef struct { uint64_t v[512]; size_t n; bool overflow; } walk_paddr_buf;

static int walk_paddr_cb(uint64_t paddr, void *ctx)
{
    walk_paddr_buf *b = ctx;
    if (b->n >= 512) { b->overflow = true; return 1; }   /* stop the walk */
    b->v[b->n++] = paddr;
    return 0;
}

static bool walk_buf_has(const walk_paddr_buf *b, uint64_t p)
{
    for (size_t i = 0; i < b->n; i++) if (b->v[i] == p) return true;
    return false;
}

static bool walk_buf_all_distinct(const walk_paddr_buf *b)
{
    for (size_t i = 0; i < b->n; i++)
        for (size_t j = i + 1u; j < b->n; j++)
            if (b->v[i] == b->v[j]) return false;
    return true;
}

/* A single-leaf tree (empty, or one tiny inline entry) walks to exactly
 * one paddr — its leaf root. */
STM_TEST(engine_walk_paddrs_basic) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Empty committed tree: one leaf node (the empty root). */
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    walk_paddr_buf wb = {0};
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, walk_paddr_cb, &wb));
    STM_ASSERT_TRUE(!wb.overflow);
    STM_ASSERT_EQ(wb.n, (size_t)1);
    STM_ASSERT_EQ(wb.v[0], rp);

    /* One tiny inline insert: still a single leaf root. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v", 1));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    walk_paddr_buf wb2 = {0};
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, walk_paddr_cb, &wb2));
    STM_ASSERT_EQ(wb2.n, (size_t)1);
    STM_ASSERT_EQ(wb2.v[0], rp);

    /* Determinism: a second walk yields the same single paddr. */
    walk_paddr_buf wb3 = {0};
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, walk_paddr_cb, &wb3));
    STM_ASSERT_EQ(wb3.n, (size_t)1);
    STM_ASSERT_EQ(wb3.v[0], rp);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* A multi-level tree walks to >= 3 distinct paddrs, all of them store
 * slots, with the root among them. An incremental commit COWs one
 * root-to-leaf path: the two roots SHARE every unchanged subtree (the
 * exact set-up the rollback reclamation set-differences). */
STM_TEST(engine_walk_paddrs_multilevel) {
    enum { N = 3000, KLEN = STM_BTNODE_MSG_KEY_MAX };
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    uint8_t *key = malloc(KLEN);
    STM_ASSERT(key != NULL);
    if (!key) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    memset(key, 0xAB, KLEN);
    for (uint32_t i = 0; i < N; i++) {
        be32_key(i, key + KLEN - 4);
        uint8_t val[8];
        for (int b = 0; b < 8; b++) val[b] = (uint8_t)(i + (uint32_t)b);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, KLEN, val, 8));
    }
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.height >= 3);

    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 7, &rp1, rc1));

    walk_paddr_buf w1 = {0};
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, walk_paddr_cb, &w1));
    STM_ASSERT_TRUE(!w1.overflow);
    STM_ASSERT_TRUE(w1.n >= 3);                  /* root + internal + leaves */
    STM_ASSERT_TRUE(walk_buf_all_distinct(&w1));
    STM_ASSERT_TRUE(walk_buf_has(&w1, rp1));     /* the root is emitted */
    for (size_t i = 0; i < w1.n; i++)            /* every paddr was reserved */
        STM_ASSERT_TRUE(w1.v[i] >= 1 && w1.v[i] <= ms.n);

    /* Incremental commit COWs one root-to-leaf path; the new root shares
     * every unchanged subtree with the old. old\new is the superseded
     * path, the intersection is the shared subtrees — the rollback diff. */
    be32_key(7u, key + KLEN - 4);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key, KLEN, "ZZZZ", 4));
    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 9, &rp2, rc2));

    walk_paddr_buf w2 = {0};
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, walk_paddr_cb, &w2));
    STM_ASSERT_TRUE(!w2.overflow);

    size_t shared = 0, only1 = 0;
    for (size_t i = 0; i < w1.n; i++) {
        if (walk_buf_has(&w2, w1.v[i])) shared++;
        else                            only1++;
    }
    STM_ASSERT_TRUE(shared > 0);   /* unchanged subtrees are shared (COW) */
    STM_ASSERT_TRUE(only1 > 0);    /* the superseded root-to-leaf path */

    free(key);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* The walk emits spill-chain blocks, not just tree nodes: a leaf with a
 * large out-of-line value walks to strictly more paddrs than the same
 * leaf with a tiny inline value. */
STM_TEST(engine_walk_paddrs_spill) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();

    /* Tree A: one tiny inline value — a single leaf node, no spill. */
    stm_btree_engine *ea = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &ea));
    STM_ASSERT_OK(stm_btree_engine_insert(ea, "k", 1, "v", 1));
    uint64_t rpa = 0;
    uint8_t  rca[32];
    STM_ASSERT_OK(stm_btree_engine_commit(ea, 1, &rpa, rca));
    walk_paddr_buf wa = {0};
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(ea, walk_paddr_cb, &wa));
    STM_ASSERT_EQ(wa.n, (size_t)1);              /* leaf only */
    stm_btree_engine_destroy(ea);

    /* Tree B: one large value that spills out-of-line. The walk must
     * emit the leaf node AND every spill-chain block. */
    enum { BIG = 200u * 1024u };
    uint8_t *big = malloc(BIG);
    STM_ASSERT(big != NULL);
    if (!big) { memstore_destroy(&ms); return; }
    for (size_t i = 0; i < BIG; i++) big[i] = (uint8_t)(i * 31u + 7u);
    stm_btree_engine *eb = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eb));
    STM_ASSERT_OK(stm_btree_engine_insert(eb, "k", 1, big, BIG));
    uint64_t rpb = 0;
    uint8_t  rcb[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eb, 1, &rpb, rcb));
    walk_paddr_buf wbb = {0};
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eb, walk_paddr_cb, &wbb));
    STM_ASSERT_TRUE(!wbb.overflow);
    STM_ASSERT_TRUE(wbb.n > 1);                  /* leaf + >= 1 spill block */
    STM_ASSERT_TRUE(walk_buf_has(&wbb, rpb));    /* the leaf root */
    STM_ASSERT_TRUE(walk_buf_all_distinct(&wbb));
    stm_btree_engine_destroy(eb);

    free(big);
    memstore_destroy(&ms);
}

/* Argument + state validation: NULL eng / cb, no durable root, the
 * un-finalized-flush EBUSY window. */
STM_TEST(engine_walk_paddrs_args) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    walk_paddr_buf wb = {0};
    STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(NULL, walk_paddr_cb, &wb),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, NULL, &wb), STM_EINVAL);
    /* A fresh, never-committed tree has no durable root (mirrors verify). */
    STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, walk_paddr_cb, &wb),
                   STM_EINVAL);

    /* During an un-finalized commit flush: STM_EBUSY. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v", 1));
    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 1, &fp, &fg, fc));
    STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, walk_paddr_cb, &wb),
                   STM_EBUSY);
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* 9.8-LF-1: concurrent-lookup (EBR-pinned) tests.                             */
/* ========================================================================= */

/*
 * LF-1 ships the surface. The writer-side CAS-prepend lands at
 * 9.8-BE-prepend; at LF-1 the in-memory delta chain at every node is
 * always empty, and the concurrent lookup walks an empty chain in
 * O(1) at each node, then falls through to the existing serial
 * descent. These tests pin the contract that lookup_concurrent
 * returns the SAME (found, value) tuple lookup does, across a tree
 * shape that exercises every code path the concurrent walk has
 * (single-level, multi-level, leaf-chain, internal-chain — the
 * chain code paths are exercised even when the chain is empty
 * because chain_resolve_for_key runs on every node visited).
 */

/* Helper: assert lookup_concurrent's return matches lookup's. */
static void assert_concurrent_matches_serial(stm_btree_engine *eng,
                                              stm_ebr_thread *me,
                                              const void *key, size_t kl)
{
    bool   ser_found = false; void *ser_val = NULL; size_t ser_vl = 0;
    bool   con_found = false; void *con_val = NULL; size_t con_vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, kl,
                                          &ser_found, &ser_val, &ser_vl));
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, key, kl,
                                                    &con_found, &con_val, &con_vl));
    STM_ASSERT_EQ(con_found ? 1 : 0, ser_found ? 1 : 0);
    STM_ASSERT_EQ((long long)con_vl, (long long)ser_vl);
    if (ser_found && ser_vl > 0) {
        STM_ASSERT_TRUE(con_val != NULL);
        if (con_val) STM_ASSERT_MEM_EQ(con_val, ser_val, ser_vl);
    }
    free(ser_val); free(con_val);
}

STM_TEST(engine_lf1_concurrent_lookup_single_level) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* A few entries — small enough to stay one leaf, so the descent
     * touches only the root (a leaf), exercising the leaf-chain
     * walk path. */
    static const char *keys[] = { "alpha", "bravo", "charlie", "delta" };
    static const char *vals[] = { "A",     "BB",    "CCC",     "DDDD"   };
    for (size_t i = 0; i < 4; i++)
        STM_ASSERT_OK(stm_btree_engine_insert(eng, keys[i], strlen(keys[i]),
                                              vals[i], strlen(vals[i])));

    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    /* Pre-warm: a serial lookup of each key loads the root + leaves
     * into RAM so subsequent _concurrent calls hit cached `mem`
     * pointers and don't trigger I/O via the (non-thread-safe at
     * LF-1) load_root / load_child. */
    bool found = false; void *val = NULL; size_t vl = 0;
    for (size_t i = 0; i < 4; i++) {
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, keys[i], strlen(keys[i]),
                                              &found, &val, &vl));
        free(val); val = NULL;
    }

    stm_ebr_enter(me);
    for (size_t i = 0; i < 4; i++)
        assert_concurrent_matches_serial(eng, me, keys[i], strlen(keys[i]));
    /* Miss case — chain miss + leaf-lower-bound miss. */
    assert_concurrent_matches_serial(eng, me, "missing", 7);
    /* Zero-length key — the engine accepts the empty key as the minimum. */
    assert_concurrent_matches_serial(eng, me, NULL, 0);
    stm_ebr_exit(me);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

STM_TEST(engine_lf1_concurrent_lookup_multilevel) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Enough entries to force a multi-level tree. The descent walks
     * internal nodes — exercising chain_resolve_for_key on every
     * internal node visited (chain is empty; falls through to the
     * pivot descent). */
    enum { N = 600u };
    char k[32], v[32];
    for (uint32_t i = 0; i < N; i++) {
        int kl = snprintf(k, sizeof k, "key-%06u", i);
        int vl = snprintf(v, sizeof v, "val-%06u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, (size_t)kl, v, (size_t)vl));
    }
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    /* Verify the tree is genuinely multi-level — otherwise the test
     * doesn't exercise the internal-node chain-walk path. */
    stm_btree_engine_stats st = { 0 };
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.height >= 2u);

    /* Pre-warm via a full serial scan-ish pass so every node is in
     * RAM before the concurrent walks fire. */
    bool found = false; void *val = NULL; size_t vlen = 0;
    for (uint32_t i = 0; i < N; i++) {
        int kl = snprintf(k, sizeof k, "key-%06u", i);
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, k, (size_t)kl,
                                              &found, &val, &vlen));
        free(val); val = NULL;
    }

    /* Now exercise lookup_concurrent over the same key set. */
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < N; i += 17u) {       /* every 17th key */
        int kl = snprintf(k, sizeof k, "key-%06u", i);
        assert_concurrent_matches_serial(eng, me, k, (size_t)kl);
    }
    /* A miss in the middle of the key space — internal-pivot
     * descent that finds nothing in its leaf. */
    int kl = snprintf(k, sizeof k, "key-%06u_x", N / 2u);
    assert_concurrent_matches_serial(eng, me, k, (size_t)kl);
    stm_ebr_exit(me);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

STM_TEST(engine_lf1_concurrent_lookup_args) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    bool   f = false; void *v = NULL; size_t vl = 0;
    /* NULL eng / ebr / out params. */
    STM_ASSERT_ERR(stm_btree_engine_lookup_concurrent(NULL, me, "k", 1, &f, &v, &vl),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_lookup_concurrent(eng, NULL, "k", 1, &f, &v, &vl),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_lookup_concurrent(eng, me, "k", 1, NULL, &v, &vl),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_lookup_concurrent(eng, me, "k", 1, &f, NULL, &vl),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_lookup_concurrent(eng, me, "k", 1, &f, &v, NULL),
                   STM_EINVAL);
    /* NULL key with nonzero key_len. */
    STM_ASSERT_ERR(stm_btree_engine_lookup_concurrent(eng, me, NULL, 1, &f, &v, &vl),
                   STM_EINVAL);

    /* 9.8-LF-2: reads DURING an un-finalized commit flush SUCCEED.
     * The LF-1 carry-over STM_EBUSY gate was removed at LF-2 — the
     * flush window mutates paddr/gen/csum/dirty/spill-bookkeeping on
     * in-memory nodes but does NOT touch reader-visible fields
     * (entries / pivots / children[].mem / chain_head). The publish
     * at commit_finalize is the release-store synchronisation point
     * for subsequent readers. Tests that need the gate must use the
     * serial stm_btree_engine_lookup (still gated on pending.active). */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v", 1));
    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 1, &fp, &fg, fc));
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "k", 1,
                                                      &f, &v, &vl));
    stm_ebr_exit(me);
    STM_ASSERT_TRUE(f);
    STM_ASSERT(v != NULL && vl == 1 && memcmp(v, "v", 1) == 0);
    free(v);
    v = NULL; vl = 0; f = false;
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    /* And after finalize the same lookup still succeeds — the
     * mvcc_root republish at finalize is reader-transparent (same
     * pointer at LF-2; LF-BE-prepend will COW the dirty path). */
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "k", 1,
                                                      &f, &v, &vl));
    stm_ebr_exit(me);
    STM_ASSERT_TRUE(f);
    STM_ASSERT(v != NULL && vl == 1 && memcmp(v, "v", 1) == 0);
    free(v);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* Multi-reader correctness — N reader threads each pin EBR and
 * repeatedly lookup_concurrent against a committed, fully-loaded
 * tree. The "single writer" is the main thread that built and
 * committed the tree before spawning readers; no writes happen
 * during the concurrent phase (the writer-side prepend lands at
 * 9.8-BE-prepend).
 *
 * What this test pins at LF-1:
 *   - The concurrent reader API is callable from multiple threads
 *     simultaneously without corruption (chain_head atomic load is
 *     the only mutating contact point at LF-1, and even that is
 *     reader-only here since no writer prepends).
 *   - EBR enter / exit symmetric pairing across N threads holds.
 *   - The two-result invariant: every reader sees the same
 *     committed result for the same key.
 *
 * What LF-2 + LF-BE will extend this to: concurrent commits, then
 * concurrent commits + concurrent writer-side prepends.
 */
typedef struct {
    stm_btree_engine        *eng;
    const char             **keys;
    size_t                   n_keys;
    uint32_t                 iters;
    _Atomic(uint32_t)       *go;
    _Atomic(uint64_t)       *hits;
    _Atomic(int)            *first_err;
} reader_ctx;

static void *reader_thread(void *arg)
{
    reader_ctx *c = arg;
    stm_ebr_thread *me = stm_ebr_register();
    if (!me) {
        atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)STM_ENOMEM);
        return NULL;
    }
    /* Spin until the main thread releases all readers together. */
    while (atomic_load_explicit(c->go, memory_order_acquire) == 0u)
        ;
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < c->iters; i++) {
        const char *k = c->keys[i % c->n_keys];
        bool   found = false; void *val = NULL; size_t vl = 0;
        stm_status s = stm_btree_engine_lookup_concurrent(c->eng, me, k, strlen(k),
                                                           &found, &val, &vl);
        if (s != STM_OK) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)s);
            free(val);
            break;
        }
        if (!found) {
            /* The keyset is wholly resident; a miss is a correctness bug. */
            atomic_compare_exchange_strong(c->first_err, &(int){0}, -1);
            free(val);
            break;
        }
        atomic_fetch_add_explicit(c->hits, 1, memory_order_relaxed);
        free(val);
    }
    stm_ebr_exit(me);
    stm_ebr_thread_free(me);
    return NULL;
}

STM_TEST(engine_lf1_concurrent_multi_reader) {
    STM_ASSERT_OK(stm_ebr_init());

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Build a tree wide enough to force a multi-level shape so
     * descent visits internal nodes (exercises the internal-chain
     * walk path). */
    enum { N = 400u };
    char **keys = calloc(N, sizeof *keys);
    STM_ASSERT_TRUE(keys != NULL);
    if (!keys) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    for (uint32_t i = 0; i < N; i++) {
        char buf[32];
        int kl = snprintf(buf, sizeof buf, "lf1-key-%05u", i);
        keys[i] = strndup(buf, (size_t)kl);
        STM_ASSERT_TRUE(keys[i] != NULL);
        char vbuf[16];
        int vl = snprintf(vbuf, sizeof vbuf, "v-%05u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, keys[i], strlen(keys[i]),
                                              vbuf, (size_t)vl));
    }
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    /* Pre-warm every key into RAM so concurrent readers hit cached
     * `mem` pointers and never trigger the (not-yet-thread-safe at
     * LF-1) load_child. */
    for (uint32_t i = 0; i < N; i++) {
        bool   found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, keys[i], strlen(keys[i]),
                                              &found, &val, &vl));
        STM_ASSERT_TRUE(found);
        free(val);
    }

    enum { N_READERS = 4u, ITERS_PER_READER = 2000u };
    _Atomic(uint32_t) go     = 0u;
    _Atomic(uint64_t) hits   = 0u;
    _Atomic(int)      ferr   = STM_OK;
    pthread_t threads[N_READERS];
    reader_ctx ctx = {
        .eng = eng, .keys = (const char **)keys, .n_keys = N,
        .iters = ITERS_PER_READER,
        .go = &go, .hits = &hits, .first_err = &ferr,
    };
    for (uint32_t i = 0; i < N_READERS; i++)
        STM_ASSERT_EQ(pthread_create(&threads[i], NULL, reader_thread, &ctx), 0);
    /* Release the readers together — bounded barrier so we see real
     * concurrency rather than serialised threads. */
    atomic_store_explicit(&go, 1u, memory_order_release);
    for (uint32_t i = 0; i < N_READERS; i++)
        pthread_join(threads[i], NULL);

    STM_ASSERT_EQ(atomic_load(&ferr), (int)STM_OK);
    STM_ASSERT_EQ(atomic_load(&hits),
                  (long long)(N_READERS * ITERS_PER_READER));

    for (uint32_t i = 0; i < N; i++) free(keys[i]);
    free(keys);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* ========================================================================= */
/* 9.8-LF-2 tests — mvcc_root atomic publish + commit-time republish.          */
/* ========================================================================= */

/* engine_create's empty-leaf root is immediately published to mvcc_root —
 * a lookup_concurrent issued without any prior serial-path op returns
 * STM_OK with found=false for any key. */
STM_TEST(engine_lf2_create_publishes_mvcc_root) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    bool found = true; void *val = (void *)1; size_t vl = 99;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "any", 3,
                                                      &found, &val, &vl));
    stm_ebr_exit(me);
    STM_ASSERT_FALSE(found);
    STM_ASSERT(val == NULL && vl == 0);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* engine_open is lazy — mvcc_root stays NULL until first descent.
 * lookup_concurrent's slow-warm path under commit_mu materialises the
 * root + publishes mvcc_root on first call; subsequent calls take the
 * atomic-load fast path. */
STM_TEST(engine_lf2_lazy_open_warms_on_first_concurrent_lookup) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();

    /* Build + commit a 2-entry tree. */
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "alpha", 5, "one", 3));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "beta",  4, "two", 3));
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    stm_btree_engine_destroy(eng);

    /* Re-open lazy — mvcc_root must be unwarmed at this point;
     * lookup_concurrent's slow warm materialises it on first call. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));

    bool found = false; void *val = NULL; size_t vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "alpha", 5,
                                                      &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && vl == 3 && memcmp(val, "one", 3) == 0);
    free(val); val = NULL; vl = 0; found = false;

    /* Second call must succeed via the atomic fast path. */
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "beta", 4,
                                                      &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && vl == 3 && memcmp(val, "two", 3) == 0);
    free(val);
    stm_ebr_exit(me);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* commit_finalize re-publishes mvcc_root. At LF-2 this is a same-pointer
 * republish (in-place commit mutation) — the test verifies the
 * post-commit reader observes every byte the commit_node mutated via the
 * release-store/acquire-load synchronisation pair. */
STM_TEST(engine_lf2_commit_finalize_republishes) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Pre-warm via insert + commit so eng->root + mvcc_root are live. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k0", 2, "v0", 2));
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    /* Insert a fresh key + commit; lookup_concurrent must observe it
     * via the post-finalize republished mvcc_root. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k1", 2, "v1", 2));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));

    bool found = false; void *val = NULL; size_t vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "k1", 2,
                                                      &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && vl == 2 && memcmp(val, "v1", 2) == 0);
    free(val); val = NULL; vl = 0; found = false;
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "k0", 2,
                                                      &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && vl == 2 && memcmp(val, "v0", 2) == 0);
    free(val);
    stm_ebr_exit(me);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* R170 P2-2 carry: this test (and the body comment at the post-warm
 * lookup_concurrent below) exercise the post-invalidate slow-warm
 * path of `lookup_concurrent` for the NEVER-COMMITTED case — a failed
 * first flush sets `has_durable_root` false + clears `mvcc_root`,
 * and the next concurrent lookup's slow warm re-creates the empty
 * leaf via load_root's `!has_durable_root` branch. STM_EBUSY is
 * unreachable at LF-2 (the slow warm always synchronously materialises
 * a root OR surfaces an underlying STM_ENOMEM / STM_ECORRUPT). The
 * sibling test below exercises the disk-read branch of the slow warm.
 *
 * LF-2 LIMITATION (documented in invalidate_memtree): the test is
 * single-threaded — concurrent readers + concurrent invalidate is
 * UAF at LF-2. */
STM_TEST(engine_lf2_invalidate_clears_then_serial_rewarms) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Build a small tree; first flush must fail to trigger
     * invalidate_memtree. The memstore's fail_after = 0 fails the
     * first write. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v", 1));
    ms.fail_after = 0;
    uint64_t fp = 0, fg = 0; uint8_t fc[32];
    stm_status flush_rc = stm_btree_engine_commit_flush(eng, 1, &fp, &fg, fc);
    STM_ASSERT_TRUE(flush_rc != STM_OK);   /* in-memory tree invalidated */

    /* mvcc_root has been cleared by invalidate_memtree — lookup_concurrent
     * returns STM_EBUSY. */
    bool found = true; void *val = (void *)1; size_t vl = 99;
    stm_ebr_enter(me);
    stm_status concurrent_rc =
        stm_btree_engine_lookup_concurrent(eng, me, "k", 1, &found, &val, &vl);
    stm_ebr_exit(me);
    /* Slow-warm path triggers load_root which lazily re-creates the
     * empty-leaf root for the never-committed tree case (the original
     * insert+failed-flush left eng->has_durable_root == false). So
     * STM_OK with found=false is the post-warm result. The pre-warm
     * pure-EBUSY case requires a path where load_root itself would
     * fail; harder to provoke without a corrupt durable root. */
    STM_ASSERT_OK(concurrent_rc);
    STM_ASSERT_FALSE(found);
    STM_ASSERT(val == NULL && vl == 0);

    /* Recovery: insert + commit succeeds (fail_after disarmed after the
     * one-shot failure); lookup_concurrent now sees the committed key. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k", 1, "v", 1));
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    val = NULL; vl = 0; found = false;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "k", 1,
                                                      &found, &val, &vl));
    stm_ebr_exit(me);
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && vl == 1 && memcmp(val, "v", 1) == 0);
    free(val);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* R170 P2-2 sibling: invalidate-AFTER-durable-commit exercises the
 * disk-read branch of load_root under the slow-warm path. The flow:
 *
 *   - create + commit a 2-entry tree (durable root persisted).
 *   - second insert → fail second flush → invalidate_memtree clears
 *     mvcc_root + drops eng->root, but leaves has_durable_root true
 *     + the durable-root triple naming the committed tree.
 *   - lookup_concurrent → slow-warm enters load_root → eng->root is
 *     NULL + has_durable_root true → DISK-READ branch (the previously-
 *     uncovered code path engine.c:220-227). load_root reads the
 *     durable root, publishes mvcc_root, returns.
 *   - the lookup returns the COMMITTED tree's bytes — the un-flushed
 *     second insert is correctly lost (revert-to-prior-durable, the
 *     btree.tla::Crash semantic). */
STM_TEST(engine_lf2_invalidate_with_durable_root_rewarms_from_disk) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* First commit lands the durable root. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "alpha", 5, "one", 3));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "beta",  4, "two", 3));
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    /* Insert a third key + force the next flush to fail at the FIRST
     * device write — invalidate_memtree clears mvcc_root + drops
     * eng->root, but the durable-root triple still names the
     * first-commit tree. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "gamma", 5, "three", 5));
    ms.fail_after = 0;
    uint64_t fp = 0, fg = 0; uint8_t fc[32];
    stm_status flush_rc = stm_btree_engine_commit_flush(eng, 2, &fp, &fg, fc);
    STM_ASSERT_TRUE(flush_rc != STM_OK);   /* invalidated */

    /* lookup_concurrent triggers the slow warm → load_root's disk-read
     * branch (has_durable_root == true). The committed two keys are
     * visible; the un-flushed third is correctly absent (revert-to-
     * prior-durable). */
    bool found = false; void *val = NULL; size_t vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "alpha", 5,
                                                      &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && vl == 3 && memcmp(val, "one", 3) == 0);
    free(val); val = NULL; vl = 0; found = false;

    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "beta", 4,
                                                      &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT(val && vl == 3 && memcmp(val, "two", 3) == 0);
    free(val); val = NULL; vl = 0; found = false;

    /* The un-flushed third key reverted with the failed flush. */
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "gamma", 5,
                                                      &found, &val, &vl));
    STM_ASSERT_FALSE(found);
    STM_ASSERT(val == NULL && vl == 0);
    stm_ebr_exit(me);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* Wait-free readers beside a writer that inserts and commits. The writer
 * puts one fresh key ("lf2-w-NNNNN") in before each commit, so every
 * commit has dirty nodes to write; the readers look up 300 keys that were
 * there before it, each of which must be found, with STM_OK, whatever the
 * writer has published in between (concurrency_mvcc.tla:
 * RootAlwaysReachable, ReaderObservesCoherentTree).
 *
 * The writer's first _concurrent insert latches the engine's concurrent
 * regime, so each commit here writes a private clone and no node a reader
 * can reach changes. The arm that stamps paddr, gen and csum into the
 * published nodes runs only in an engine that has seen serial calls alone,
 * which no production path makes; engine_legacy_lookup_survives_a_reused_node
 * and commit_step_waits_for_serial_op cover it. */
typedef struct {
    stm_btree_engine        *eng;
    const char             **keys;
    size_t                   n_keys;
    uint32_t                 iters;
    _Atomic(uint32_t)       *go;
    _Atomic(int)            *first_err;
} lf2_reader_ctx;

static void *lf2_reader_thread(void *arg)
{
    lf2_reader_ctx *c = arg;
    stm_ebr_thread *me = stm_ebr_register();
    if (!me) {
        atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)STM_ENOMEM);
        return NULL;
    }
    while (atomic_load_explicit(c->go, memory_order_acquire) == 0u)
        ;
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < c->iters; i++) {
        const char *k = c->keys[i % c->n_keys];
        bool   found = false; void *val = NULL; size_t vl = 0;
        stm_status s = stm_btree_engine_lookup_concurrent(c->eng, me, k,
                                                           strlen(k), &found,
                                                           &val, &vl);
        if (s != STM_OK) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)s);
            free(val);
            break;
        }
        if (!found) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, -1);
            free(val);
            break;
        }
        free(val);
        stm_test_race_pause();
    }
    stm_ebr_exit(me);
    stm_ebr_thread_free(me);
    return NULL;
}

typedef struct {
    stm_btree_engine        *eng;
    uint32_t                 iters;
    uint64_t                 start_gen;
    _Atomic(uint32_t)       *go;
    _Atomic(int)            *first_err;
} lf2_writer_ctx;

static void *lf2_writer_thread(void *arg)
{
    lf2_writer_ctx *c = arg;
    stm_ebr_thread *me = stm_ebr_thread_current();
    if (!me) {
        atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)STM_ENOMEM);
        return NULL;
    }
    while (atomic_load_explicit(c->go, memory_order_acquire) == 0u)
        ;
    for (uint32_t i = 0; i < c->iters; i++) {
        /* A commit of a clean tree writes no node. The concurrent insert,
         * as every production write is: the serial one moves a leaf's
         * entries in place, under the readers. */
        char kbuf[32], vbuf[32];
        int kl = snprintf(kbuf, sizeof kbuf, "lf2-w-%05u", i);
        int vl = snprintf(vbuf, sizeof vbuf, "w-%05u", i);
        stm_ebr_enter(me);
        stm_status s = stm_btree_engine_insert_concurrent(c->eng, me, kbuf,
                                                           (size_t)kl, vbuf,
                                                           (size_t)vl);
        stm_ebr_exit(me);
        if (s != STM_OK) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)s);
            return NULL;
        }
        uint64_t gen = c->start_gen + 1u + (uint64_t)i;
        uint64_t fp = 0, fg = 0; uint8_t fc[32];
        s = stm_btree_engine_commit_flush(c->eng, gen, &fp, &fg, fc);
        if (s != STM_OK) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)s);
            return NULL;
        }
        s = stm_btree_engine_commit_finalize(c->eng);
        if (s != STM_OK) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)s);
            return NULL;
        }
    }
    return NULL;
}

STM_TEST(engine_lf2_concurrent_reader_vs_commit) {
    STM_ASSERT_OK(stm_ebr_init());

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { N_KEYS = 300u };
    char **keys = calloc(N_KEYS, sizeof *keys);
    STM_ASSERT_TRUE(keys != NULL);
    if (!keys) { stm_btree_engine_destroy(eng); memstore_destroy(&ms); return; }
    for (uint32_t i = 0; i < N_KEYS; i++) {
        char buf[32];
        int kl = snprintf(buf, sizeof buf, "lf2-key-%05u", i);
        keys[i] = strndup(buf, (size_t)kl);
        STM_ASSERT_TRUE(keys[i] != NULL);
        char vbuf[16];
        int vl = snprintf(vbuf, sizeof vbuf, "v-%05u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, keys[i], strlen(keys[i]),
                                              vbuf, (size_t)vl));
    }
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    /* Pre-warm every key into RAM so concurrent descents hit resident
     * mem pointers (load_child not yet thread-safe — same LF-1 caveat). */
    for (uint32_t i = 0; i < N_KEYS; i++) {
        bool   found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, keys[i], strlen(keys[i]),
                                              &found, &val, &vl));
        STM_ASSERT_TRUE(found);
        free(val);
    }

    enum { N_READERS = 4u, READER_ITERS = 2000u, WRITER_ITERS = 100u };
    _Atomic(uint32_t) go    = 0u;
    _Atomic(int)      ferr  = STM_OK;
    pthread_t readers[N_READERS];
    pthread_t writer;
    lf2_reader_ctx rctx = {
        .eng = eng, .keys = (const char **)keys, .n_keys = N_KEYS,
        .iters = READER_ITERS, .go = &go, .first_err = &ferr,
    };
    lf2_writer_ctx wctx = {
        .eng = eng, .iters = WRITER_ITERS, .start_gen = 1u,
        .go = &go, .first_err = &ferr,
    };
    for (uint32_t i = 0; i < N_READERS; i++)
        STM_ASSERT_EQ(pthread_create(&readers[i], NULL, lf2_reader_thread,
                                     &rctx), 0);
    STM_ASSERT_EQ(pthread_create(&writer, NULL, lf2_writer_thread, &wctx), 0);
    atomic_store_explicit(&go, 1u, memory_order_release);
    for (uint32_t i = 0; i < N_READERS; i++)
        pthread_join(readers[i], NULL);
    pthread_join(writer, NULL);

    STM_ASSERT_EQ(atomic_load(&ferr), (int)STM_OK);
    for (uint32_t i = 0; i < WRITER_ITERS; i++) {
        char kbuf[32], want[32];
        int kl = snprintf(kbuf, sizeof kbuf, "lf2-w-%05u", i);
        int wl = snprintf(want, sizeof want, "w-%05u", i);
        bool found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, kbuf, (size_t)kl, &found,
                                              &val, &vl));
        STM_ASSERT(found && vl == (size_t)wl && memcmp(val, want, vl) == 0);
        free(val);
    }

    for (uint32_t i = 0; i < N_KEYS; i++) free(keys[i]);
    free(keys);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}


/* ========================================================================= */
/* 9.8-BE-format chunk 7b: the engine's persisted message buffer.             */
/* ========================================================================= */

/* The buffer-injection tests reach the in-memory tree directly (the
 * only writer of buf_msgs before the chunk-8 flush / chunk-9 prepend
 * land) — the same relative-include pattern test_corvus_notify uses. */
#include "../src/btree_engine/engine_internal.h"

static int msgs_count_cb(const void *k, size_t kl, const void *v,
                          size_t vl, void *ctx)
{
    (void)k; (void)kl; (void)v; (void)vl;
    (*(uint64_t *)ctx)++;
    return 0;
}

static void mkmsg(eng_msg *m, uint8_t op, uint64_t seq,
                   const char *key, const char *val)
{
    memset(m, 0, sizeof *m);
    m->op  = op;
    m->seq = seq;
    size_t kl = strlen(key);
    m->key = malloc(kl);
    STM_ASSERT(m->key != NULL);
    memcpy(m->key, key, kl);
    m->key_len = (uint32_t)kl;
    if (val) {
        size_t vl = strlen(val);
        m->value = malloc(vl);
        STM_ASSERT(m->value != NULL);
        memcpy(m->value, val, vl);
        m->value_len = (uint32_t)vl;
    }
}

/* Encode + encrypt an internal root with one pivot "m", two children,
 * and a caller-supplied message array (any order — the codec cannot
 * route, which is exactly what the read-side order gate is for). */
static void forge_internal_root_msgs(memstore *ms,
                                      const stm_btree_crypt_ctx *cx,
                                      uint64_t gen,
                                      const uint8_t children[2 * 64],
                                      const stm_btnode_msg *msgs,
                                      uint32_t n_msgs,
                                      uint64_t *out_paddr,
                                      uint8_t out_csum[32])
{
    uint8_t *buf = calloc(1, STM_BTREE_ENGINE_NODE_SIZE);
    STM_ASSERT(buf != NULL);
    if (!buf) return;
    stm_btnode_pivot pv = { .key = "m", .key_len = 1 };
    STM_ASSERT_OK(stm_btnode_internal_encode_msgs(&pv, 1, children, 2u * 64u,
                                                    msgs, n_msgs,
                                                    gen, 0, /*seq_hw=*/0, buf,
                                                    STM_BTREE_ENGINE_NODE_SIZE));
    uint64_t p = 0;
    STM_ASSERT_OK(memstore_reserve(ms, &p));
    STM_ASSERT_OK(stm_btree_node_encrypt(cx, p, gen, buf,
                                          STM_BTREE_ENGINE_NODE_SIZE));
    stm_blake3_hash h;
    stm_blake3(buf, STM_BTREE_ENGINE_NODE_SIZE - 32u, &h);
    memcpy(out_csum, h.bytes, 32);
    STM_ASSERT_OK(memstore_write(ms, p, buf, STM_BTREE_ENGINE_NODE_SIZE));
    *out_paddr = p;
    free(buf);
}

STM_TEST(engine_msgs_persist_lookup_scan) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Enough bulk to force an internal root. */
    uint8_t bigval[400];
    memset(bigval, 0xa5, sizeof bigval);
    char kb[16];
    for (uint32_t i = 0; i < 60; i++) {
        snprintf(kb, sizeof kb, "key-%04u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, kb, strlen(kb),
                                              bigval, sizeof bigval));
    }
    STM_ASSERT(eng->root != NULL);
    STM_ASSERT_TRUE(!eng->root->is_leaf);

    /* Attach three messages DELIBERATELY un-normalised (descending
     * target child): eng_node_write must sort by (route, seq) — a
     * verbatim write would fail the read-side order gate at reopen,
     * so the green reopen below proves the normalisation. */
    eng_msg *msgs = malloc(3 * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    mkmsg(&msgs[0], ENG_DELTA_INSERT, 100, "zzz-buf", "bufval-z");
    mkmsg(&msgs[1], ENG_DELTA_DELETE, 101, "key-0005", NULL);
    mkmsg(&msgs[2], ENG_DELTA_INSERT, 102, "aaa-buf", "bufval-a");
    eng->root->buf_msgs  = msgs;
    eng->root->buf_count = 3;
    eng->root->dirty     = true;

    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));

    /* Serial lookups consult the persisted buffer (design 5.2). */
    bool found = false; void *val = NULL; size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "zzz-buf", 7,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)8);
    STM_ASSERT_MEM_EQ(val, "bufval-z", 8);
    free(val); val = NULL;

    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "aaa-buf", 7,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_MEM_EQ(val, "bufval-a", 8);
    free(val); val = NULL;

    /* The buffered tombstone hides a committed leaf entry. */
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "key-0005", 8,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(!found);

    /* An unbuffered key still descends through. */
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "key-0010", 8,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)sizeof bigval);
    free(val); val = NULL;

    /* The concurrent lookup sees the same buffer. */
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT(me != NULL);
    stm_ebr_enter(me);
    assert_concurrent_matches_serial(eng, me, "zzz-buf", 7);
    assert_concurrent_matches_serial(eng, me, "key-0005", 8);
    assert_concurrent_matches_serial(eng, me, "key-0010", 8);
    stm_ebr_exit(me);
    stm_ebr_thread_free(me);

    /* Scans MERGE the buffered messages (chunk 8): the full scan sees
     * 60 stored keys minus the tombstoned key-0005 plus the two
     * buffered inserts = 61; the range scan's window excludes zzz-buf
     * ("zzz-buf" sorts after "z") = 60. */
    uint64_t n_seen = 0;
    STM_ASSERT_OK(stm_btree_engine_scan(eng, msgs_count_cb, &n_seen));
    STM_ASSERT_EQ((long long)n_seen, (long long)61);
    n_seen = 0;
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, "a", 1, "z", 1,
                                              msgs_count_cb, &n_seen));
    STM_ASSERT_EQ((long long)n_seen, (long long)60);

    /* Verify walks the buffered root structurally clean. */
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_msgs_disorder_on_disk_rejected) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();

    /* Engine-readable leaves: the shared forge_leaf writes a RAW value
     * (its consumers only ever expect downstream ECORRUPT); the (c)
     * control's leaf pass-through needs the engine's TAGGED value
     * ([ENG_VAL_INLINE | bytes]), so forge them here with the tag. */
    uint64_t lp1 = 0, lp2 = 0;
    uint8_t  lc1[32], lc2[32];
    {
        uint8_t tagged_v[2] = { ENG_VAL_INLINE, 'v' };
        stm_btnode_entry te = { .key = "k", .key_len = 1,
                                .value = tagged_v, .value_len = 2 };
        uint8_t *lb = calloc(1, STM_BTREE_ENGINE_NODE_SIZE);
        STM_ASSERT(lb != NULL);
        for (int li = 0; li < 2; li++) {
            STM_ASSERT_OK(stm_btnode_leaf_encode(&te, 1, 3, 0, lb,
                                                 STM_BTREE_ENGINE_NODE_SIZE));
            uint64_t p_ = 0;
            STM_ASSERT_OK(memstore_reserve(&ms, &p_));
            STM_ASSERT_OK(stm_btree_node_encrypt(&cx, p_, 3, lb,
                                                 STM_BTREE_ENGINE_NODE_SIZE));
            stm_blake3_hash h_;
            stm_blake3(lb, STM_BTREE_ENGINE_NODE_SIZE - 32u, &h_);
            STM_ASSERT_OK(memstore_write(&ms, p_, lb,
                                         STM_BTREE_ENGINE_NODE_SIZE));
            if (li == 0) { lp1 = p_; memcpy(lc1, h_.bytes, 32); }
            else         { lp2 = p_; memcpy(lc2, h_.bytes, 32); }
        }
        free(lb);
    }
    uint8_t children[2 * 64];
    pack_bptr(children,      lp1, BPTR_KIND_LEAF, lc1, 3);
    pack_bptr(children + 64, lp2, BPTR_KIND_LEAF, lc2, 3);

    bool found = false; void *val = NULL; size_t vl = 0;
    uint64_t rp = 0;
    uint8_t  rc[32];
    stm_btree_engine *eng = NULL;

    /* (a) Descending target child ("z" routes child 1, "a" child 0). */
    {
        stm_btnode_msg mm[2] = {
            { STM_BTNODE_MSG_INSERT, 1, "z", 1, "vz", 2 },
            { STM_BTNODE_MSG_INSERT, 2, "a", 1, "va", 2 },
        };
        forge_internal_root_msgs(&ms, &cx, 3, children, mm, 2, &rp, rc);
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                             rp, 3, rc, &eng));
        STM_ASSERT_ERR(stm_btree_engine_lookup(eng, "k", 1,
                                               &found, &val, &vl),
                       STM_ECORRUPT);
        stm_btree_engine_destroy(eng);
    }

    /* (b) Equal child, non-increasing seq. */
    {
        stm_btnode_msg mm[2] = {
            { STM_BTNODE_MSG_INSERT, 5, "a", 1, "v1", 2 },
            { STM_BTNODE_MSG_INSERT, 5, "a", 1, "v2", 2 },
        };
        forge_internal_root_msgs(&ms, &cx, 3, children, mm, 2, &rp, rc);
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                             rp, 3, rc, &eng));
        STM_ASSERT_ERR(stm_btree_engine_lookup(eng, "k", 1,
                                               &found, &val, &vl),
                       STM_ECORRUPT);
        stm_btree_engine_destroy(eng);
    }

    /* (c) Control: the same messages correctly ordered load, resolve
     * through the buffer, and pass through to the leaf. */
    {
        stm_btnode_msg mm[2] = {
            { STM_BTNODE_MSG_INSERT, 1, "a", 1, "va", 2 },
            { STM_BTNODE_MSG_INSERT, 2, "z", 1, "vz", 2 },
        };
        forge_internal_root_msgs(&ms, &cx, 3, children, mm, 2, &rp, rc);
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                             rp, 3, rc, &eng));
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, "a", 1,
                                              &found, &val, &vl));
        STM_ASSERT_TRUE(found);
        STM_ASSERT_MEM_EQ(val, "va", 2);
        free(val); val = NULL;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, "k", 1,
                                              &found, &val, &vl));
        STM_ASSERT_TRUE(found);            /* the forged leaf's ("k","v") */
        STM_ASSERT_MEM_EQ(val, "v", 1);
        free(val); val = NULL;
        stm_btree_engine_destroy(eng);
    }
    memstore_destroy(&ms);
}

STM_TEST(engine_msgs_split_partitions_buffer) {
    /* The #35 internal_split class, engine edition: a split must
     * partition buffered messages by the separator, or a message on
     * the wrong side mis-routes past that side's pivots forever. */
    eng_node *n = eng_node_new_internal_sized(3, 4);
    STM_ASSERT(n != NULL);
    STM_ASSERT_OK(eng_internal_set_pivot(n, 0, "b", 1));
    STM_ASSERT_OK(eng_internal_set_pivot(n, 1, "d", 1));
    STM_ASSERT_OK(eng_internal_set_pivot(n, 2, "f", 1));
    for (uint32_t i = 0; i < 4; i++) n->children[i].is_leaf = true;

    eng_msg *msgs = malloc(5 * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    mkmsg(&msgs[0], ENG_DELTA_INSERT, 1, "a", "v1");   /* child 0 -> left  */
    mkmsg(&msgs[1], ENG_DELTA_INSERT, 2, "c", "v2");   /* child 1 -> left  */
    mkmsg(&msgs[2], ENG_DELTA_INSERT, 3, "d", "vd");   /* == sep -> RIGHT
        (R172 F5: the boundary the partition's `<` hinges on — the
        separator is extracted; child s+1, the right side's child 0,
        covers [sep, next)) */
    mkmsg(&msgs[3], ENG_DELTA_DELETE, 4, "e", NULL);   /* child 2 -> right */
    mkmsg(&msgs[4], ENG_DELTA_INSERT, 5, "g", "v4");   /* child 3 -> right */
    n->buf_msgs  = msgs;
    n->buf_count = 5;

    eng_node *right = NULL;
    uint8_t  *sep = NULL;
    uint32_t  sl  = 0;
    STM_ASSERT_OK(eng_split_internal(n, &right, &sep, &sl));
    STM_ASSERT_EQ((long long)sl, (long long)1);
    STM_ASSERT_MEM_EQ(sep, "d", 1);

    STM_ASSERT_EQ(n->buf_count, (uint32_t)2);
    STM_ASSERT_MEM_EQ(n->buf_msgs[0].key, "a", 1);
    STM_ASSERT_MEM_EQ(n->buf_msgs[1].key, "c", 1);
    STM_ASSERT_EQ(right->buf_count, (uint32_t)3);
    STM_ASSERT_MEM_EQ(right->buf_msgs[0].key, "d", 1);
    STM_ASSERT_MEM_EQ(right->buf_msgs[1].key, "e", 1);
    STM_ASSERT_MEM_EQ(right->buf_msgs[2].key, "g", 1);

    free(sep);
    eng_node_free(n);
    eng_node_free(right);
}

/* ========================================================================= */
/* 9.8-BE-flush chunk 8: the Bε flush + scan merge + verify order gate.       */
/* ========================================================================= */

/* mkmsg with an arbitrary (non-string) value buffer. */
static void mkmsg_buf(eng_msg *m, uint8_t op, uint64_t seq,
                       const char *key, const void *val, uint32_t val_len)
{
    memset(m, 0, sizeof *m);
    m->op  = op;
    m->seq = seq;
    size_t kl = strlen(key);
    m->key = malloc(kl);
    STM_ASSERT(m->key != NULL);
    memcpy(m->key, key, kl);
    m->key_len = (uint32_t)kl;
    if (val_len) {
        m->value = malloc(val_len);
        STM_ASSERT(m->value != NULL);
        memcpy(m->value, val, val_len);
        m->value_len = val_len;
    }
}

static eng_node *forge_leaf2(const char *k1, const char *v1,
                              const char *k2, const char *v2)
{
    eng_node *l = eng_node_new_leaf();
    STM_ASSERT(l != NULL);
    STM_ASSERT_OK(eng_leaf_put(l, k1, strlen(k1), v1, strlen(v1)));
    STM_ASSERT_OK(eng_leaf_put(l, k2, strlen(k2), v2, strlen(v2)));
    l->dirty = true;
    return l;
}

static eng_node *forge_inner1(const char *pivot, eng_node *c0, eng_node *c1)
{
    eng_node *n = eng_node_new_internal_sized(1, 2);
    STM_ASSERT(n != NULL);
    STM_ASSERT_OK(eng_internal_set_pivot(n, 0, pivot, strlen(pivot)));
    n->children[0] = (eng_child){ .mem = c0, .is_leaf = c0->is_leaf };
    n->children[1] = (eng_child){ .mem = c1, .is_leaf = c1->is_leaf };
    n->dirty = true;
    return n;
}

/* Install a forged tree as a fresh engine's root, freeing the empty leaf
 * the create made (published, never shared: no reader holds it). */
static void forge_root(stm_btree_engine *eng, eng_node *root)
{
    eng_node_free(eng->root);
    eng->root = root;
    atomic_store(&eng->mvcc_root, root);
}

/* The 3-level in-memory fixture (everything resident — load_child
 * never touches the store):
 *   root [m] -> inner0 [f] -> leafA {aa,cc} | leafB {ff,hh}
 *            -> inner1 [t] -> leafC {mm,pp} | leafD {tt,vv}
 */
static eng_node *forge_tree3(eng_node **out_inner0, eng_node **out_inner1)
{
    eng_node *leafA = forge_leaf2("aa", "va", "cc", "vc");
    eng_node *leafB = forge_leaf2("ff", "vf", "hh", "vh");
    eng_node *leafC = forge_leaf2("mm", "vm", "pp", "vp");
    eng_node *leafD = forge_leaf2("tt", "vt", "vv", "vw");
    eng_node *inner0 = forge_inner1("f", leafA, leafB);
    eng_node *inner1 = forge_inner1("t", leafC, leafD);
    eng_node *root   = forge_inner1("m", inner0, inner1);
    if (out_inner0) *out_inner0 = inner0;
    if (out_inner1) *out_inner1 = inner1;
    return root;
}

static void lookup_expect(stm_btree_engine *eng, const char *key,
                           const char *want /* NULL = absent */)
{
    bool found = false; void *val = NULL; size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, strlen(key),
                                          &found, &val, &vl));
    if (!want) {
        STM_ASSERT_TRUE(!found);
        return;
    }
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)strlen(want));
    STM_ASSERT_MEM_EQ(val, want, strlen(want));
    free(val);
}

STM_TEST(engine_flush_delivers_one_level_and_applies) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    eng_node *inner0 = NULL, *inner1 = NULL;
    forge_root(eng, forge_tree3(&inner0, &inner1));

    eng_msg *msgs = malloc(6 * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    mkmsg(&msgs[0], ENG_DELTA_INSERT, 10, "ab", "AB");    /* new in leafA   */
    mkmsg(&msgs[1], ENG_DELTA_DELETE, 11, "cc", NULL);    /* kills leafA's  */
    mkmsg(&msgs[2], ENG_DELTA_INSERT, 12, "hh", "HH2");   /* overwrites B's */
    mkmsg(&msgs[3], ENG_DELTA_INSERT, 13, "zz", "ZZ");    /* new in leafD   */
    mkmsg(&msgs[4], ENG_DELTA_DELETE, 14, "qq", NULL);    /* absent — no-op */
    mkmsg(&msgs[5], ENG_DELTA_INSERT, 15, "nn", "NN");    /* new in leafC   */
    eng->root->buf_msgs  = msgs;
    eng->root->buf_count = 6;

    /* The merged logical view, before any flush: 8 stored − cc + ab +
     * zz + nn = 10. */
    uint64_t n_seen = 0;
    STM_ASSERT_OK(stm_btree_engine_scan(eng, msgs_count_cb, &n_seen));
    STM_ASSERT_EQ((long long)n_seen, (long long)10);

    /* One flush moves messages exactly ONE level down: into the
     * internal children's buffers, not the leaves. */
    eng_split_vec vec = { 0 };
    STM_ASSERT_OK(eng_flush_node(eng, eng->root, 0, true, &vec, NULL));
    STM_ASSERT_EQ(vec.n, (uint32_t)0);
    STM_ASSERT_EQ(eng->root->buf_count, (uint32_t)0);
    STM_ASSERT_EQ(inner0->buf_count, (uint32_t)3);   /* ab, cc, hh */
    STM_ASSERT_EQ(inner1->buf_count, (uint32_t)3);   /* zz, qq, nn */
    STM_ASSERT_EQ(inner0->children[0].mem->n_entries, (uint32_t)2);
    STM_ASSERT_EQ(inner1->children[1].mem->n_entries, (uint32_t)2);

    /* Lookups and merged scans see the same logical view from the
     * mid-level buffers. */
    lookup_expect(eng, "ab", "AB");
    lookup_expect(eng, "cc", NULL);
    lookup_expect(eng, "hh", "HH2");
    lookup_expect(eng, "nn", "NN");
    n_seen = 0;
    STM_ASSERT_OK(stm_btree_engine_scan(eng, msgs_count_cb, &n_seen));
    STM_ASSERT_EQ((long long)n_seen, (long long)10);

    /* The second level of flushes APPLIES to the leaves. */
    STM_ASSERT_OK(eng_flush_node(eng, inner0, 0, false, &vec, NULL));
    STM_ASSERT_OK(eng_flush_node(eng, inner1, 0, true, &vec, NULL));
    STM_ASSERT_EQ(vec.n, (uint32_t)0);
    STM_ASSERT_EQ(inner0->buf_count, (uint32_t)0);
    STM_ASSERT_EQ(inner1->buf_count, (uint32_t)0);
    STM_ASSERT_EQ(inner0->children[0].mem->n_entries, (uint32_t)2); /* aa,ab */
    STM_ASSERT_EQ(inner1->children[0].mem->n_entries, (uint32_t)3); /* mm,nn,pp */
    STM_ASSERT_EQ(inner1->children[1].mem->n_entries, (uint32_t)3); /* tt,vv,zz */

    lookup_expect(eng, "ab", "AB");
    lookup_expect(eng, "cc", NULL);
    lookup_expect(eng, "hh", "HH2");
    lookup_expect(eng, "zz", "ZZ");
    lookup_expect(eng, "qq", NULL);
    n_seen = 0;
    STM_ASSERT_OK(stm_btree_engine_scan(eng, msgs_count_cb, &n_seen));
    STM_ASSERT_EQ((long long)n_seen, (long long)10);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* Exact merged-scan semantics: order, overwrite bytes, hidden keys,
 * range clipping of overlay-introduced keys, early stop, and the
 * concurrent walker's parity. */
typedef struct {
    char     keys[16][8];
    char     vals[16][8];
    uint32_t n;
    int      stop_after;      /* 0 = never */
} rec_ctx;

static int rec_cb(const void *k, size_t kl, const void *v, size_t vl,
                   void *ctx_)
{
    rec_ctx *c = ctx_;
    STM_ASSERT(c->n < 16 && kl < 8 && vl < 8);
    memcpy(c->keys[c->n], k, kl); c->keys[c->n][kl] = 0;
    memcpy(c->vals[c->n], v, vl); c->vals[c->n][vl] = 0;
    c->n++;
    return (c->stop_after > 0 && (int)c->n >= c->stop_after) ? 1 : 0;
}

STM_TEST(engine_scan_merge_exact_and_bounds) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    forge_root(eng, forge_tree3(NULL, NULL));

    eng_msg *msgs = malloc(5 * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    mkmsg(&msgs[0], ENG_DELTA_INSERT, 10, "ab", "AB");
    mkmsg(&msgs[1], ENG_DELTA_DELETE, 11, "cc", NULL);
    mkmsg(&msgs[2], ENG_DELTA_INSERT, 12, "hh", "HH2");
    mkmsg(&msgs[3], ENG_DELTA_INSERT, 13, "nn", "NN");
    mkmsg(&msgs[4], ENG_DELTA_INSERT, 14, "zz", "ZZ");
    eng->root->buf_msgs  = msgs;
    eng->root->buf_count = 5;

    /* Full scan: exact merged sequence in key order. */
    static const char *want_k[] = { "aa", "ab", "ff", "hh", "mm",
                                    "nn", "pp", "tt", "vv", "zz" };
    static const char *want_v[] = { "va", "AB", "vf", "HH2", "vm",
                                    "NN", "vp", "vt", "vw", "ZZ" };
    rec_ctx rc0; memset(&rc0, 0, sizeof rc0);
    STM_ASSERT_OK(stm_btree_engine_scan(eng, rec_cb, &rc0));
    STM_ASSERT_EQ(rc0.n, (uint32_t)10);
    for (uint32_t i = 0; i < 10; i++) {
        STM_ASSERT_MEM_EQ(rc0.keys[i], want_k[i], strlen(want_k[i]) + 1);
        STM_ASSERT_MEM_EQ(rc0.vals[i], want_v[i], strlen(want_v[i]) + 1);
    }

    /* Range scan clips both stored entries AND overlay keys — an
     * overlay-introduced key INSIDE the window (nn) appears in place;
     * ab/zz outside the window do not. */
    rec_ctx rc1; memset(&rc1, 0, sizeof rc1);
    STM_ASSERT_OK(stm_btree_engine_scan_range(eng, "ff", 2, "pp", 2,
                                              rec_cb, &rc1));
    STM_ASSERT_EQ(rc1.n, (uint32_t)5);       /* ff hh mm nn pp */
    STM_ASSERT_MEM_EQ(rc1.keys[0], "ff", 3);
    STM_ASSERT_MEM_EQ(rc1.vals[1], "HH2", 4);
    STM_ASSERT_MEM_EQ(rc1.keys[3], "nn", 3);
    STM_ASSERT_MEM_EQ(rc1.vals[3], "NN", 3);
    STM_ASSERT_MEM_EQ(rc1.keys[4], "pp", 3);

    /* Early stop from inside a merged emit. */
    rec_ctx rc2; memset(&rc2, 0, sizeof rc2);
    rc2.stop_after = 3;
    STM_ASSERT_OK(stm_btree_engine_scan(eng, rec_cb, &rc2));
    STM_ASSERT_EQ(rc2.n, (uint32_t)3);
    STM_ASSERT_MEM_EQ(rc2.keys[2], "ff", 3);

    /* The concurrent walker shares the merge. */
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT(me != NULL);
    stm_ebr_enter(me);
    rec_ctx rc3; memset(&rc3, 0, sizeof rc3);
    STM_ASSERT_OK(stm_btree_engine_scan_range_concurrent(eng, me, "a", 1,
                                                         "zz", 2,
                                                         rec_cb, &rc3));
    STM_ASSERT_EQ(rc3.n, (uint32_t)10);
    STM_ASSERT_MEM_EQ(rc3.keys[9], "zz", 3);
    stm_ebr_exit(me);
    stm_ebr_thread_free(me);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_commit_flush_triggers_on_overflow) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    uint8_t bigval[400];
    memset(bigval, 0xa5, sizeof bigval);
    char kb[16];
    for (uint32_t i = 0; i < 60; i++) {
        snprintf(kb, sizeof kb, "key-%04u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, kb, strlen(kb),
                                              bigval, sizeof bigval));
    }
    STM_ASSERT_TRUE(!eng->root->is_leaf);

    /* Inject a buffer OVER the region cap (42 messages ~ 4.5 KiB >
     * ENG_BUFFER_REGION_MAX) so the commit-time walk must flush it —
     * the root's children are leaves, so the messages APPLY. */
    uint8_t mval[90];
    memset(mval, 0x3c, sizeof mval);
    enum { NBUF = 40 };
    eng_msg *msgs = malloc((NBUF + 2) * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    for (uint32_t i = 0; i < NBUF; i++) {
        snprintf(kb, sizeof kb, "buf-%03u", i);
        mkmsg_buf(&msgs[i], ENG_DELTA_INSERT, 100 + i, kb,
                  mval, sizeof mval);
    }
    mkmsg(&msgs[NBUF],      ENG_DELTA_DELETE, 100 + NBUF, "key-0005", NULL);
    mkmsg(&msgs[NBUF + 1u], ENG_DELTA_INSERT, 101 + NBUF, "key-0010",
          "NEWVAL!!");
    eng->root->buf_msgs  = msgs;
    eng->root->buf_count = NBUF + 2u;
    eng->root->dirty     = true;
    STM_ASSERT_TRUE(eng_msgs_region_bytes(eng->root->buf_msgs,
                                          eng->root->buf_count) >
                    ENG_BUFFER_REGION_MAX);

    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_EQ(eng->root->buf_count, (uint32_t)0);   /* flushed */
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));

    /* The buffered inserts landed in the leaves with their 90-byte
     * values; the tombstone killed key-0005; the overwrite took. */
    bool found = false; void *val = NULL; size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "buf-000", 7,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)sizeof mval);
    STM_ASSERT_MEM_EQ(val, mval, sizeof mval);
    free(val); val = NULL;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "buf-039", 7,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    free(val); val = NULL;
    lookup_expect(eng, "key-0005", NULL);
    lookup_expect(eng, "key-0010", "NEWVAL!!");

    uint64_t n_seen = 0;
    STM_ASSERT_OK(stm_btree_engine_scan(eng, msgs_count_cb, &n_seen));
    STM_ASSERT_EQ((long long)n_seen, (long long)(60 - 1 + NBUF));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_flush_splits_leaf_and_grows_root) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Huge-key fixture: root [g*, q*] with three leaves; the middle
     * leaf holds three ~5.3 KiB-key entries (~16.1 KiB — just under
     * the payload cap), the pivots are ~5.3 KiB each (~10.8 KiB —
     * just under the carved pivot/child cap). The flush then forces:
     * leaf split (huge separator) -> root over ENG_INTERNAL_PC_CAP ->
     * eager root split -> peel -> root grow. */
    enum { HK = 5300, NMSG = 25 };
    char *gk = malloc(HK), *qk = malloc(HK);
    char *ik = malloc(HK), *jk = malloc(HK), *kk = malloc(HK);
    STM_ASSERT(gk && qk && ik && jk && kk);
    memset(gk, 'g', HK); memset(qk, 'q', HK);
    memset(ik, 'i', HK); memset(jk, 'j', HK); memset(kk, 'k', HK);
    char val59[59];
    memset(val59, 0x77, sizeof val59);

    eng_node *leaf0 = forge_leaf2("a1", "xx", "b2", "yy");
    eng_node *leaf2 = forge_leaf2("r1", "zz", "s2", "ww");
    /* The outer leaves hold over a quarter of a node, so no merge undoes
     * the grow this test is about. */
    static uint8_t fat[1000];
    memset(fat, 0x33, sizeof fat);
    for (uint32_t i = 0; i < 5u; i++) {
        char fk[4];
        snprintf(fk, sizeof fk, "c%u", i);
        STM_ASSERT_OK(eng_leaf_put(leaf0, fk, 2, fat, sizeof fat));
        snprintf(fk, sizeof fk, "t%u", i);
        STM_ASSERT_OK(eng_leaf_put(leaf2, fk, 2, fat, sizeof fat));
    }
    eng_node *leaf1 = eng_node_new_leaf();
    STM_ASSERT(leaf1 != NULL);
    STM_ASSERT_OK(eng_leaf_put(leaf1, ik, HK, val59, sizeof val59));
    STM_ASSERT_OK(eng_leaf_put(leaf1, jk, HK, val59, sizeof val59));
    STM_ASSERT_OK(eng_leaf_put(leaf1, kk, HK, val59, sizeof val59));
    leaf1->dirty = true;

    eng_node *root = eng_node_new_internal_sized(2, 3);
    STM_ASSERT(root != NULL);
    STM_ASSERT_OK(eng_internal_set_pivot(root, 0, gk, HK));
    STM_ASSERT_OK(eng_internal_set_pivot(root, 1, qk, HK));
    root->children[0] = (eng_child){ .mem = leaf0, .is_leaf = true };
    root->children[1] = (eng_child){ .mem = leaf1, .is_leaf = true };
    root->children[2] = (eng_child){ .mem = leaf2, .is_leaf = true };
    root->dirty = true;
    STM_ASSERT_TRUE(eng_internal_payload_bytes(root) <= ENG_INTERNAL_PC_CAP);

    uint8_t mval[150];
    memset(mval, 0x5a, sizeof mval);
    eng_msg *msgs = malloc((size_t)NMSG * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    char mk[8];
    for (uint32_t i = 0; i < NMSG; i++) {
        snprintf(mk, sizeof mk, "h%02u", i);      /* routes into leaf1 */
        mkmsg_buf(&msgs[i], ENG_DELTA_INSERT, 200 + i, mk,
                  mval, sizeof mval);
    }
    root->buf_msgs  = msgs;
    root->buf_count = NMSG;
    STM_ASSERT_TRUE(eng_msgs_region_bytes(root->buf_msgs, root->buf_count) >
                    ENG_BUFFER_REGION_MAX);

    forge_root(eng, root);

    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));

    /* The tree grew a level (the eager root split's peel forced a
     * root grow inside the commit's flush pass). */
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ((long long)st.height, (long long)3);
    STM_ASSERT_EQ((long long)st.n_keys, (long long)(4 + 10 + 3 + NMSG));
    stm_btree_engine_destroy(eng);

    /* Everything survives a reopen from the durable root. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));
    bool found = false; void *val = NULL; size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, jk, HK, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)sizeof val59);
    free(val); val = NULL;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "h00", 3, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)sizeof mval);
    STM_ASSERT_MEM_EQ(val, mval, sizeof mval);
    free(val); val = NULL;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "h24", 3, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    free(val); val = NULL;
    lookup_expect(eng, "a1", "xx");
    lookup_expect(eng, "s2", "ww");
    stm_btree_engine_destroy(eng);

    free(gk); free(qk); free(ik); free(jk); free(kk);
    memstore_destroy(&ms);
}

STM_TEST(engine_flush_mid_oom_fails_clean) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    forge_root(eng, forge_tree3(NULL, NULL));

    /* An over-cap buffer whose delivery appends to INTERNAL children —
     * the hooked eng_buf_realloc path. */
    enum { NMSG = 30 };
    uint8_t mval[150];
    memset(mval, 0x11, sizeof mval);
    eng_msg *msgs = malloc((size_t)NMSG * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    char mk[8];
    for (uint32_t i = 0; i < NMSG; i++) {
        snprintf(mk, sizeof mk, "e%02u", i);      /* all route to inner0 */
        mkmsg_buf(&msgs[i], ENG_DELTA_INSERT, 300 + i, mk,
                  mval, sizeof mval);
    }
    eng->root->buf_msgs  = msgs;
    eng->root->buf_count = NMSG;

    /* The first hooked buffer allocation fails: the flush dies
     * mid-delivery, the memtree is dropped, the (nonexistent) durable
     * root is untouched, and nothing leaks (ASan is the witness). */
    atomic_store(&eng_test_oom_countdown, 0);
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_ERR(stm_btree_engine_commit_flush(eng, 1, &rp, &rp, rc),
                   STM_ENOMEM);
    STM_ASSERT(eng->root == NULL);                 /* invalidated */
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_oom_countdown),
                  (long long)-1);                  /* self-disarmed */

    /* The engine recovers: fresh writes + a commit work. */
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k1", 2, "v1", 2));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    lookup_expect(eng, "k1", "v1");

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_split_partition_oom_fails_clean) {
    /* R172 F5: the split's message-partition allocation fails —
     * allocate-early / commit-late must leave the node UNTOUCHED. */
    eng_node *n = eng_node_new_internal_sized(3, 4);
    STM_ASSERT(n != NULL);
    STM_ASSERT_OK(eng_internal_set_pivot(n, 0, "b", 1));
    STM_ASSERT_OK(eng_internal_set_pivot(n, 1, "d", 1));
    STM_ASSERT_OK(eng_internal_set_pivot(n, 2, "f", 1));
    for (uint32_t i = 0; i < 4; i++) n->children[i].is_leaf = true;

    eng_msg *msgs = malloc(2 * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    mkmsg(&msgs[0], ENG_DELTA_INSERT, 1, "a", "v1");
    mkmsg(&msgs[1], ENG_DELTA_INSERT, 2, "e", "v2");
    n->buf_msgs  = msgs;
    n->buf_count = 2;

    eng_node *right = NULL;
    uint8_t  *sep = NULL;
    uint32_t  sl  = 0;

    /* lm fails. */
    atomic_store(&eng_test_oom_countdown, 0);
    STM_ASSERT_ERR(eng_split_internal(n, &right, &sep, &sl), STM_ENOMEM);
    STM_ASSERT_EQ(n->n_pivots, (uint32_t)3);
    STM_ASSERT_EQ(n->buf_count, (uint32_t)2);
    STM_ASSERT_MEM_EQ(n->buf_msgs[0].key, "a", 1);
    STM_ASSERT_MEM_EQ(n->buf_msgs[1].key, "e", 1);

    /* rm fails (lm freed on the same path — ASan the witness). */
    atomic_store(&eng_test_oom_countdown, 1);
    STM_ASSERT_ERR(eng_split_internal(n, &right, &sep, &sl), STM_ENOMEM);
    STM_ASSERT_EQ(n->n_pivots, (uint32_t)3);
    STM_ASSERT_EQ(n->buf_count, (uint32_t)2);
    atomic_store(&eng_test_oom_countdown, -1);

    /* Control: the split now succeeds and partitions. */
    STM_ASSERT_OK(eng_split_internal(n, &right, &sep, &sl));
    STM_ASSERT_EQ(n->buf_count, (uint32_t)1);
    STM_ASSERT_EQ(right->buf_count, (uint32_t)1);
    STM_ASSERT_MEM_EQ(right->buf_msgs[0].key, "e", 1);

    free(sep);
    eng_node_free(n);
    eng_node_free(right);
}

STM_TEST(engine_serial_write_refuses_buffered_path) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    eng_node *inner0 = NULL;
    forge_root(eng, forge_tree3(&inner0, NULL));

    /* Buffer on inner0 only: a serial write routed THROUGH it is
     * refused (a direct leaf write would break newest-wins against
     * the pending messages); a write routed elsewhere still works. */
    eng_msg *msgs = malloc(1 * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    mkmsg(&msgs[0], ENG_DELTA_INSERT, 10, "ab", "AB");
    inner0->buf_msgs  = msgs;
    inner0->buf_count = 1;

    STM_ASSERT_ERR(stm_btree_engine_insert(eng, "aa", 2, "nv", 2),
                   STM_ENOTSUPPORTED);
    bool found = false;
    STM_ASSERT_ERR(stm_btree_engine_delete(eng, "cc", 2, &found),
                   STM_ENOTSUPPORTED);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "uu", 2, "nv", 2));
    STM_ASSERT_OK(stm_btree_engine_delete(eng, "tt", 2, &found));
    STM_ASSERT_TRUE(found);

    /* And with the buffer at the root, every serial write refuses. */
    inner0->buf_msgs  = NULL;   /* move the array up to the root */
    inner0->buf_count = 0;
    eng->root->buf_msgs  = msgs;
    eng->root->buf_count = 1;
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, "uu", 2, "n2", 2),
                   STM_ENOTSUPPORTED);
    STM_ASSERT_ERR(stm_btree_engine_delete(eng, "vv", 2, &found),
                   STM_ENOTSUPPORTED);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_flush_deep_node_dirties_ancestors) {
    /* R173 F1 regression: a commit-time flush of a buffered node under
     * a CLEAN ancestor must bubble dirtiness to the commit root, or
     * commit_node short-circuits at the clean root and the
     * "successful" commit persists nothing of the flush (acked-commit
     * data loss — proven by compiled reproduction pre-fix). The
     * injection marks inner0 dirty, the chunk-9 consolidator's
     * dirty-what-you-mutate shape; the root stays clean. */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    eng_node *inner0 = NULL;
    forge_root(eng, forge_tree3(&inner0, NULL));

    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));
    STM_ASSERT_TRUE(!eng->root->dirty);
    STM_ASSERT_TRUE(!inner0->dirty);

    enum { NMSG = 30 };
    uint8_t mval[150];
    memset(mval, 0x22, sizeof mval);
    eng_msg *msgs = malloc((size_t)NMSG * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    char mk[8];
    for (uint32_t i = 0; i < NMSG; i++) {
        snprintf(mk, sizeof mk, "e%02u", i);      /* routes to inner0/leafA */
        mkmsg_buf(&msgs[i], ENG_DELTA_INSERT, 400 + i, mk,
                  mval, sizeof mval);
    }
    inner0->buf_msgs  = msgs;
    inner0->buf_count = NMSG;
    inner0->dirty     = true;
    STM_ASSERT_TRUE(eng_msgs_region_bytes(inner0->buf_msgs,
                                          inner0->buf_count) >
                    ENG_BUFFER_REGION_MAX);

    uint64_t rp2 = 0;
    uint8_t  rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));
    STM_ASSERT_TRUE(rp2 != rp1);          /* the root WAS rewritten */
    STM_ASSERT_TRUE(!eng->root->dirty);   /* no dirty node survives */
    STM_ASSERT_TRUE(!inner0->dirty);
    stm_btree_engine_destroy(eng);

    /* The flush is IN the durable tree named by the new triple. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp2, 2, rc2, &eng));
    bool found = false; void *val = NULL; size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "e00", 3, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)sizeof mval);
    free(val); val = NULL;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "e29", 3, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    free(val); val = NULL;
    lookup_expect(eng, "aa", "va");       /* pre-existing content intact */
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* The R173 F4(b) fixture: a small-pivot root over a huge-pivot inner0
 * ([g-blob, q-blob], middle leaf pre-filled to ~16.1 KiB with three
 * huge i/j/k-blob keys) and a normal inner1. A root flush targeting
 * inner0's middle range forces, mid-batch: the inline child cascade
 * (inner0's buffer crosses the cap) -> leaf split (huge separator) ->
 * splice -> inner0 over ENG_INTERNAL_PC_CAP -> eager split -> a peel
 * absorbed into the ROOT's family. Returns the engine with the tree
 * installed; out params expose the pieces. HK-sized key buffers are
 * heap-allocated and owned by the caller. */
enum { CASCADE_HK = 5300, CASCADE_NMSG = 30 };

static void forge_cascade_fixture(memstore *ms, stm_btree_crypt_ctx *cx,
                                   stm_btree_engine **out_eng,
                                   eng_node **out_root,
                                   eng_node **out_inner0,
                                   char **out_ik, char **out_jk,
                                   char **out_kk)
{
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, ms, cx, 0, &eng));

    char *gk = malloc(CASCADE_HK), *qk = malloc(CASCADE_HK);
    char *ik = malloc(CASCADE_HK), *jk = malloc(CASCADE_HK);
    char *kk = malloc(CASCADE_HK);
    STM_ASSERT(gk && qk && ik && jk && kk);
    memset(gk, 'g', CASCADE_HK); memset(qk, 'q', CASCADE_HK);
    memset(ik, 'i', CASCADE_HK); memset(jk, 'j', CASCADE_HK);
    memset(kk, 'k', CASCADE_HK);
    char val59[59];
    memset(val59, 0x66, sizeof val59);

    eng_node *leaf0 = forge_leaf2("a1", "xx", "b2", "yy");
    eng_node *leaf2 = forge_leaf2("r1", "zz", "s2", "ww");
    eng_node *leaf1 = eng_node_new_leaf();
    STM_ASSERT(leaf1 != NULL);
    STM_ASSERT_OK(eng_leaf_put(leaf1, ik, CASCADE_HK, val59, sizeof val59));
    STM_ASSERT_OK(eng_leaf_put(leaf1, jk, CASCADE_HK, val59, sizeof val59));
    STM_ASSERT_OK(eng_leaf_put(leaf1, kk, CASCADE_HK, val59, sizeof val59));
    leaf1->dirty = true;

    eng_node *inner0 = eng_node_new_internal_sized(2, 3);
    STM_ASSERT(inner0 != NULL);
    STM_ASSERT_OK(eng_internal_set_pivot(inner0, 0, gk, CASCADE_HK));
    STM_ASSERT_OK(eng_internal_set_pivot(inner0, 1, qk, CASCADE_HK));
    inner0->children[0] = (eng_child){ .mem = leaf0, .is_leaf = true };
    inner0->children[1] = (eng_child){ .mem = leaf1, .is_leaf = true };
    inner0->children[2] = (eng_child){ .mem = leaf2, .is_leaf = true };
    inner0->dirty = true;

    eng_node *inner1 = forge_inner1("t",
                                    forge_leaf2("nn", "n1", "oo", "o1"),
                                    forge_leaf2("uu", "u1", "vv", "v1"));
    eng_node *root = forge_inner1("m", inner0, inner1);

    uint8_t mval[150];
    memset(mval, 0x5b, sizeof mval);
    eng_msg *msgs = malloc((size_t)CASCADE_NMSG * sizeof *msgs);
    STM_ASSERT(msgs != NULL);
    char mk[8];
    for (uint32_t i = 0; i < CASCADE_NMSG; i++) {
        snprintf(mk, sizeof mk, "h%02u", i);   /* root->inner0->leaf1 */
        mkmsg_buf(&msgs[i], ENG_DELTA_INSERT, 500 + i, mk,
                  mval, sizeof mval);
    }
    root->buf_msgs  = msgs;
    root->buf_count = CASCADE_NMSG;

    forge_root(eng, root);

    free(gk); free(qk);
    *out_eng = eng; *out_root = root; *out_inner0 = inner0;
    *out_ik = ik; *out_jk = jk; *out_kk = kk;
}

STM_TEST(engine_flush_inline_cascade_absorbs_child_peel) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    eng_node *root = NULL, *inner0 = NULL;
    char *ik = NULL, *jk = NULL, *kk = NULL;
    forge_cascade_fixture(&ms, &cx, &eng, &root, &inner0, &ik, &jk, &kk);

    /* Drive the flush directly: the appends into inner0 cross the
     * region cap mid-batch -> inline cascade -> leaf1 splits (huge
     * separator) -> inner0 over the carve -> eager split -> the peel
     * absorbs into the ROOT family: root gains the separator pivot.
     * (Dirty propagation under a CLEAN ancestor is pinned by
     * engine_flush_deep_node_dirties_ancestors — the forged fixture
     * here is dirty by construction.) */
    eng_split_vec vec = { 0 };
    STM_ASSERT_OK(eng_flush_node(eng, root, 0, true, &vec, NULL));
    STM_ASSERT_EQ(vec.n, (uint32_t)0);         /* absorbed, not peeled */
    STM_ASSERT_EQ(root->n_pivots, (uint32_t)2);
    STM_ASSERT_EQ(root->buf_count, (uint32_t)0);
    STM_ASSERT_TRUE(inner0->buf_count > 0);    /* post-cascade remainder */
    STM_ASSERT_TRUE(inner0->buf_count < (uint32_t)CASCADE_NMSG);

    /* Every message + every pre-existing key resolves through the
     * mixed leaf/buffer state. */
    bool found = false; void *val = NULL; size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "h00", 3, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    free(val); val = NULL;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "h29", 3, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    free(val); val = NULL;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, kk, CASCADE_HK,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(found);                    /* reached via the peel */
    free(val); val = NULL;
    lookup_expect(eng, "a1", "xx");
    lookup_expect(eng, "uu", "u1");

    /* And the whole shape commits + survives a reopen. */
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "h15", 3, &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    free(val); val = NULL;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, jk, CASCADE_HK,
                                          &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    free(val); val = NULL;
    stm_btree_engine_destroy(eng);

    free(ik); free(jk); free(kk);
    memstore_destroy(&ms);
}

STM_TEST(engine_flush_oom_sweep_fails_clean) {
    /* R173 F4(c): sweep the allocation-failure point across EVERY
     * hooked allocation of the full cascade commit (appends, the peel
     * vector push, the partition legs) — the crash-injection
     * discipline applied to ENOMEM. Whatever call fails, the contract
     * holds: the commit reports ENOMEM, the memtree is dropped, and
     * the engine recovers; a countdown that outlives the commit means
     * no injection fired and the commit must have succeeded. ASan is
     * the no-leak witness at every point. */
    for (int cd = 0; cd < 30; cd++) {
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        stm_btree_engine *eng = NULL;
        eng_node *root = NULL, *inner0 = NULL;
        char *ik = NULL, *jk = NULL, *kk = NULL;
        forge_cascade_fixture(&ms, &cx, &eng, &root, &inner0,
                              &ik, &jk, &kk);

        atomic_store(&eng_test_oom_countdown, cd);
        uint64_t rp = 0;
        uint8_t  rc[32];
        stm_status s = stm_btree_engine_commit(eng, 1, &rp, rc);
        int residue = atomic_load(&eng_test_oom_countdown);
        atomic_store(&eng_test_oom_countdown, -1);

        if (s == STM_OK) {
            /* The countdown outlived the hooked calls — no injection. */
            STM_ASSERT_TRUE(residue >= 0);
            bool found = false; void *val = NULL; size_t vl = 0;
            STM_ASSERT_OK(stm_btree_engine_lookup(eng, "h00", 3,
                                                  &found, &val, &vl));
            STM_ASSERT_TRUE(found);
            free(val);
        } else {
            STM_ASSERT_EQ((long long)s, (long long)STM_ENOMEM);
            STM_ASSERT(eng->root == NULL);       /* memtree dropped */
            /* Recovery: the engine still works. */
            STM_ASSERT_OK(stm_btree_engine_insert(eng, "k1", 2, "v1", 2));
            STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
        }
        stm_btree_engine_destroy(eng);
        free(ik); free(jk); free(kk);
        memstore_destroy(&ms);
    }
}

STM_TEST(engine_verify_rejects_disordered_buffer) {
    /* R172 F2: scrub must reject the disorder a load would. The forged
     * roots reuse the disorder test's shapes; pre-chunk-8 verify
     * walked them structurally clean (the order gate lived only on
     * the load path). */
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();

    uint64_t lp1 = 0, lp2 = 0;
    uint8_t  lc1[32], lc2[32];
    {
        uint8_t tagged_v[2] = { ENG_VAL_INLINE, 'v' };
        stm_btnode_entry te = { .key = "k", .key_len = 1,
                                .value = tagged_v, .value_len = 2 };
        uint8_t *lb = calloc(1, STM_BTREE_ENGINE_NODE_SIZE);
        STM_ASSERT(lb != NULL);
        for (int li = 0; li < 2; li++) {
            STM_ASSERT_OK(stm_btnode_leaf_encode(&te, 1, 3, 0, lb,
                                                 STM_BTREE_ENGINE_NODE_SIZE));
            uint64_t p_ = 0;
            STM_ASSERT_OK(memstore_reserve(&ms, &p_));
            STM_ASSERT_OK(stm_btree_node_encrypt(&cx, p_, 3, lb,
                                                 STM_BTREE_ENGINE_NODE_SIZE));
            stm_blake3_hash h_;
            stm_blake3(lb, STM_BTREE_ENGINE_NODE_SIZE - 32u, &h_);
            STM_ASSERT_OK(memstore_write(&ms, p_, lb,
                                         STM_BTREE_ENGINE_NODE_SIZE));
            if (li == 0) { lp1 = p_; memcpy(lc1, h_.bytes, 32); }
            else         { lp2 = p_; memcpy(lc2, h_.bytes, 32); }
        }
        free(lb);
    }
    uint8_t children[2 * 64];
    pack_bptr(children,      lp1, BPTR_KIND_LEAF, lc1, 3);
    pack_bptr(children + 64, lp2, BPTR_KIND_LEAF, lc2, 3);

    uint64_t rp = 0;
    uint8_t  rc[32];
    stm_btree_engine *eng = NULL;

    /* Disordered (descending target child): verify rejects. */
    {
        stm_btnode_msg mm[2] = {
            { STM_BTNODE_MSG_INSERT, 1, "z", 1, "vz", 2 },
            { STM_BTNODE_MSG_INSERT, 2, "a", 1, "va", 2 },
        };
        forge_internal_root_msgs(&ms, &cx, 3, children, mm, 2, &rp, rc);
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                             rp, 3, rc, &eng));
        STM_ASSERT_ERR(stm_btree_engine_verify(eng), STM_ECORRUPT);
        stm_btree_engine_destroy(eng);
    }

    /* Control: the ordered twin verifies clean end-to-end. */
    {
        stm_btnode_msg mm[2] = {
            { STM_BTNODE_MSG_INSERT, 1, "a", 1, "va", 2 },
            { STM_BTNODE_MSG_INSERT, 2, "z", 1, "vz", 2 },
        };
        forge_internal_root_msgs(&ms, &cx, 3, children, mm, 2, &rp, rc);
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                             rp, 3, rc, &eng));
        STM_ASSERT_OK(stm_btree_engine_verify(eng));
        stm_btree_engine_destroy(eng);
    }
    memstore_destroy(&ms);
}


/* ========================================================================= */
/* 9.8-BE-prepend (chunk 9) — the lock-free writer path.                       */
/* ========================================================================= */

/* Serial + concurrent lookups against one key; frees the value. */
static void expect_value(stm_btree_engine *eng, stm_ebr_thread *me,
                         const char *key, const char *want /* NULL = absent */)
{
    bool found = false; void *val = NULL; size_t vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, key, strlen(key),
                                                     &found, &val, &vl));
    stm_ebr_exit(me);
    if (want) {
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ((long long)vl, (long long)strlen(want));
        STM_ASSERT_TRUE(vl == 0 || memcmp(val, want, vl) == 0);
    } else {
        STM_ASSERT_FALSE(found);
    }
    free(val); val = NULL; vl = 0; found = false;

    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, strlen(key),
                                          &found, &val, &vl));
    if (want) {
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ((long long)vl, (long long)strlen(want));
        STM_ASSERT_TRUE(vl == 0 || memcmp(val, want, vl) == 0);
    } else {
        STM_ASSERT_FALSE(found);
    }
    free(val);
}

/* Prepended deltas resolve on BOTH read paths (chain-first, newest-
 * wins over committed base state), a tombstone hides a base entry,
 * and the serial write APIs refuse the chained root (regime purity). */
STM_TEST(engine_prepend_visible_and_serial_guard) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k1", 2, "old", 3));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "k3", 2, "gone-soon", 9));
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "k1", 2,
                                                     "new", 3));
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "k2", 2,
                                                     "fresh", 5));
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, "k3", 2));
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, "kx", 2));
    stm_ebr_exit(me);

    expect_value(eng, me, "k1", "new");
    expect_value(eng, me, "k2", "fresh");
    expect_value(eng, me, "k3", NULL);
    expect_value(eng, me, "kx", NULL);

    /* Regime purity: the serial write path refuses a chained root. */
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, "s", 1, "v", 1),
                   STM_ENOTSUPPORTED);
    bool removed = false;
    STM_ASSERT_ERR(stm_btree_engine_delete(eng, "k1", 2, &removed),
                   STM_ENOTSUPPORTED);

    /* Arg / bound table. */
    stm_ebr_enter(me);
    STM_ASSERT_ERR(stm_btree_engine_insert_concurrent(NULL, me, "k", 1,
                                                      "v", 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_insert_concurrent(eng, NULL, "k", 1,
                                                      "v", 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_btree_engine_insert_concurrent(eng, me, NULL, 1,
                                                      "v", 1), STM_EINVAL);
    char bigkey[STM_BTNODE_MSG_KEY_MAX + 1u];
    memset(bigkey, 'K', sizeof bigkey);
    STM_ASSERT_ERR(stm_btree_engine_insert_concurrent(eng, me, bigkey,
                                                      sizeof bigkey, "v", 1),
                   STM_ERANGE);
    STM_ASSERT_ERR(stm_btree_engine_delete_concurrent(eng, me, bigkey,
                                                      sizeof bigkey),
                   STM_ERANGE);
    stm_ebr_exit(me);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* Build a committed multi-level tree with `n` fixed-format keys. */
static void be9_build_tree(stm_btree_engine *eng, uint32_t n, uint64_t gen)
{
    for (uint32_t i = 0; i < n; i++) {
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "be9-key-%05u", i);
        int vl = snprintf(v, sizeof v, "base-%05u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, (size_t)kl,
                                              v, (size_t)vl));
    }
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen, &rp, rc));
}

/* The threshold-triggered mini-consolidation: the chain drains into a
 * single-node clone's buffer, the clone is published (fresh root
 * pointer), and every read stays correct across the swap. */
STM_TEST(engine_prepend_mini_consolidates) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);          /* internal root (height >= 2) */
    STM_ASSERT_FALSE(eng->root->is_leaf);

    eng_node *root_before = eng->root;
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < ENG_CONSOLIDATE_THRESHOLD + 2u; i++) {
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "mini-key-%02u", i);
        int vl = snprintf(v, sizeof v, "mini-val-%02u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         v, (size_t)vl));
    }
    stm_ebr_exit(me);

    /* The threshold prepend consolidated: fresh published root, the
     * drained deltas now buffered messages, the chain (near-)reset. */
    STM_ASSERT_TRUE(eng->root != root_before);
    STM_ASSERT_TRUE(eng->root->buf_count >= ENG_CONSOLIDATE_THRESHOLD);
    STM_ASSERT_TRUE(atomic_load(&eng->root->chain_depth) <
                    ENG_CONSOLIDATE_THRESHOLD);

    for (uint32_t i = 0; i < ENG_CONSOLIDATE_THRESHOLD + 2u; i++) {
        char k[32], v[32];
        snprintf(k, sizeof k, "mini-key-%02u", i);
        snprintf(v, sizeof v, "mini-val-%02u", i);
        expect_value(eng, me, k, v);
    }
    expect_value(eng, me, "be9-key-00000", "base-00000");

    /* And the whole state survives a (clone-arm) commit + reopen. */
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    STM_ASSERT_OK(stm_btree_engine_verify(re));
    expect_value(re, me, "mini-key-00", "mini-val-00");
    expect_value(re, me, "be9-key-00999", "base-00999");
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* OPEN-BUGS (dz): the blocking forms beside a sealer held inside its seal
 * window. The mini seal hook parks a writer's mini with the root's chain
 * sealed; the reader's wait-free leg spends its attempts on the seal and
 * gives up, and its locked leg (whose hook lets the mini go as it starts)
 * waits for the mini on serial_mu and answers. Each op answers, and each
 * ran its locked leg exactly once. */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             sealed;     /* minis parked so far */
    int             released;   /* minis let go so far */
    int             legs;       /* locked legs started */
    bool            timed_out;  /* a wait gave up at its 10 s bound */
} dz_park;

static struct timespec dz_deadline(void)
{
    struct timespec at = { 0 };
    (void)clock_gettime(CLOCK_REALTIME, &at);
    at.tv_sec += 10;
    return at;
}

static void dz_park_seal_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    dz_park *p = arg;
    pthread_mutex_lock(&p->mu);
    int mine = ++p->sealed;
    pthread_cond_broadcast(&p->cv);
    struct timespec at = dz_deadline();
    while (p->released < mine) {
        if (pthread_cond_timedwait(&p->cv, &p->mu, &at) == ETIMEDOUT) {
            p->timed_out = true;
            p->released = mine;
        }
    }
    pthread_mutex_unlock(&p->mu);
}

static void dz_park_leg_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    dz_park *p = arg;
    pthread_mutex_lock(&p->mu);
    p->legs++;
    p->released = p->sealed;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
}

/* Waits until `n` minis have parked; false at the 10 s bound. */
static bool dz_park_wait_sealed(dz_park *p, int n)
{
    pthread_mutex_lock(&p->mu);
    struct timespec at = dz_deadline();
    while (p->sealed < n) {
        if (pthread_cond_timedwait(&p->cv, &p->mu, &at) == ETIMEDOUT) break;
    }
    bool ok = p->sealed >= n;
    if (!ok) p->timed_out = true;
    pthread_mutex_unlock(&p->mu);
    return ok;
}

typedef struct {
    stm_btree_engine *eng;
    dz_park          *p;
    int               round;
    uint32_t          base;     /* the round's first writer key */
    stm_status        rc;
} dz_writer;

/* Fresh keys until the writer's own mini has parked: the chain's depth at
 * the start of a round depends on the reader's writes before it, so a
 * fixed count could cross the threshold twice. */
static void *dz_writer_thread(void *arg)
{
    dz_writer *w = arg;
    stm_ebr_thread *me = stm_ebr_register();
    w->rc = me ? STM_OK : STM_ENOMEM;
    for (uint32_t i = 0; me && w->rc == STM_OK &&
                         i < 4u * ENG_CONSOLIDATE_THRESHOLD; i++) {
        pthread_mutex_lock(&w->p->mu);
        bool done = w->p->sealed >= w->round;
        pthread_mutex_unlock(&w->p->mu);
        if (done) break;
        char k[32];
        int kl = snprintf(k, sizeof k, "dz-w-%06u", w->base + i);
        stm_ebr_enter(me);
        w->rc = stm_btree_engine_insert_concurrent(w->eng, me, k, (size_t)kl,
                                                   "w", 1);
        stm_ebr_exit(me);
    }
    if (me) stm_ebr_thread_free(me);
    return NULL;
}

typedef struct {
    uint32_t n;
    char     last[32];
    bool     in_order;
} dz_scan;

static int dz_scan_cb(const void *k, size_t kl, const void *v, size_t vl,
                      void *ctx)
{
    (void)v; (void)vl;
    dz_scan *c = ctx;
    char key[32] = { 0 };
    memcpy(key, k, kl < sizeof key - 1 ? kl : sizeof key - 1);
    if (c->n && strcmp(key, c->last) <= 0) c->in_order = false;
    memcpy(c->last, key, sizeof c->last);
    c->n++;
    return 0;
}

STM_TEST(engine_blocking_forms_wait_out_a_parked_seal) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    dz_park p = { .mu = PTHREAD_MUTEX_INITIALIZER,
                  .cv = PTHREAD_COND_INITIALIZER };
    stm_btree_engine_set_mini_seal_hook_for_test(dz_park_seal_hook, &p);
    stm_btree_engine_set_locked_leg_hook_for_test(dz_park_leg_hook, &p);
    static const char *const what[] = { "lookup", "insert", "delete",
                                        "scan_range" };
    for (int round = 1; round <= 4; round++) {
        dz_writer w = { .eng = eng, .p = &p, .round = round,
                        .base = (uint32_t)round * 1000u };
        pthread_t t;
        STM_ASSERT_EQ(pthread_create(&t, NULL, dz_writer_thread, &w), 0);
        bool parked = dz_park_wait_sealed(&p, round);
        stm_status rc = STM_EINVAL;
        bool found = false; void *val = NULL; size_t vl = 0;
        dz_scan sc = { .in_order = true };
        switch (round) {
        case 1:
            rc = stm_btree_engine_lookup_or_lock(eng, me, "be9-key-00007", 13,
                                                 &found, &val, &vl);
            break;
        case 2:
            rc = stm_btree_engine_insert_or_lock(eng, me, "dz-ins", 6, "v", 1);
            break;
        case 3:
            rc = stm_btree_engine_delete_or_lock(eng, me, "be9-key-00008", 13);
            break;
        default:
            rc = stm_btree_engine_scan_range_or_lock(eng, me, "be9-key-00000",
                                                     13, "be9-key-00099", 13,
                                                     dz_scan_cb, &sc);
            break;
        }
        pthread_join(t, NULL);
        pthread_mutex_lock(&p.mu);
        int legs = p.legs, sealed = p.sealed;
        bool late = p.timed_out;
        pthread_mutex_unlock(&p.mu);
        printf("  %s beside a parked seal: rc=%d seals=%d locked legs=%d\n",
               what[round - 1], (int)rc, sealed, legs);
        STM_ASSERT_TRUE(parked);
        STM_ASSERT_OK(rc);
        STM_ASSERT_OK(w.rc);
        STM_ASSERT_EQ(sealed, round);
        STM_ASSERT_EQ(legs, round);
        STM_ASSERT_FALSE(late);
        if (round == 1) {
            STM_ASSERT_TRUE(found);
            STM_ASSERT_TRUE(vl == 10 && memcmp(val, "base-00007", 10) == 0);
        }
        free(val);
        if (round == 4) {
            STM_ASSERT_EQ(sc.n, 99u);   /* 00000..00099, 00008 deleted */
            STM_ASSERT_TRUE(sc.in_order);
        }
    }
    stm_btree_engine_set_mini_seal_hook_for_test(NULL, NULL);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    expect_value(eng, me, "dz-ins", "v");
    expect_value(eng, me, "be9-key-00008", NULL);
    expect_value(eng, me, "dz-w-001000", "w");
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* A scan whose wait-free leg gives up mid-range: the injected seal lets 10
 * keys out and then fails the eleventh, which ends the wait-free scan; the
 * locked leg goes on after the tenth, so the caller sees each key once, in
 * order. */
STM_TEST(engine_scan_range_or_lock_resumes_after_the_last_key_given) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    dz_park p = { .mu = PTHREAD_MUTEX_INITIALIZER,
                  .cv = PTHREAD_COND_INITIALIZER };
    stm_btree_engine_set_locked_leg_hook_for_test(dz_park_leg_hook, &p);
    atomic_store(&eng_test_busy_countdown, 10);
    dz_scan sc = { .in_order = true };
    stm_status rc = stm_btree_engine_scan_range_or_lock(
        eng, me, "be9-key-00000", 13, "be9-key-00199", 13, dz_scan_cb, &sc);
    int knob = atomic_load(&eng_test_busy_countdown);
    atomic_store(&eng_test_busy_countdown, -1);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);

    STM_ASSERT_OK(rc);
    STM_ASSERT_EQ(knob, -1);            /* the injection fired */
    STM_ASSERT_EQ(p.legs, 1);
    STM_ASSERT_EQ(sc.n, 200u);
    STM_ASSERT_TRUE(sc.in_order);
    STM_ASSERT_EQ(strcmp(sc.last, "be9-key-00199"), 0);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* A device that answers busy is its try-again: a blocking lookup on a cold
 * engine reports STM_EAGAIN and runs no locked leg. Were the device's busy
 * passed up, the lookup would take it for a seal, read again under
 * serial_mu, meet busy again and answer STM_ECORRUPT. A read after the
 * device recovers finds the key. */
STM_TEST(engine_a_busy_device_is_a_try_again_not_a_seal) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    for (uint32_t i = 0; i < 1000u; i++) {
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "be9-key-%05u", i);
        int vl = snprintf(v, sizeof v, "base-%05u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, (size_t)kl,
                                              v, (size_t)vl));
    }
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    stm_btree_engine_destroy(eng);
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                         rp, 1, rc, &eng));

    dz_park p = { .mu = PTHREAD_MUTEX_INITIALIZER,
                  .cv = PTHREAD_COND_INITIALIZER };
    stm_btree_engine_set_locked_leg_hook_for_test(dz_park_leg_hook, &p);
    ms.read_fail = STM_EBUSY;
    ms.read_fail_left = 2;
    bool found = true;
    void *val = NULL;
    size_t vlen = 0;
    stm_status s = stm_btree_engine_lookup_or_lock(eng, me, "be9-key-00007",
                                                   13, &found, &val, &vlen);
    uint32_t left = ms.read_fail_left;
    ms.read_fail_left = 0;
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);

    STM_ASSERT_ERR(s, STM_EAGAIN);
    STM_ASSERT_TRUE(left < 2u);             /* the device was asked */
    STM_ASSERT_EQ(p.legs, 0);
    free(val);
    expect_value(eng, me, "be9-key-00007", "base-00007");
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* OPEN-BUGS (dz), its second part: the trylocked forms, for a caller whose
 * pin alone keeps the engine alive. The caller below is pinned around each
 * call and goes again after the backoff while the form answers STM_EBUSY,
 * as the extent index does. */
typedef struct {
    dz_park *p;
    int      busy;          /* STM_EBUSY answers for a held serial_mu */
    int      release_at;    /* the busy answer that lets the mini go */
} dzb_busy;

static void dzb_busy_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    dzb_busy *b = arg;
    pthread_mutex_lock(&b->p->mu);
    if (++b->busy >= b->release_at && b->release_at > 0) {
        b->p->released = b->p->sealed;
        pthread_cond_broadcast(&b->p->cv);
    }
    pthread_mutex_unlock(&b->p->mu);
}

/* One op through its trylocked form, pinned per try, until it answers
 * other than STM_EBUSY. A busy try may have delivered keys or a value, so
 * each try starts from nothing. */
static stm_status dzb_run(stm_btree_engine *eng, stm_ebr_thread *me, int op,
                          bool *found, void **val, size_t *vl, dz_scan *sc)
{
    uint32_t round = 0;
    for (;;) {
        *found = false;
        free(*val);
        *val = NULL;
        *vl = 0;
        *sc = (dz_scan){ .in_order = true };
        stm_status rc;
        stm_ebr_enter(me);
        switch (op) {
        case 1:
            rc = stm_btree_engine_lookup_or_trylock(eng, me, "be9-key-00007",
                                                    13, found, val, vl);
            break;
        case 2:
            rc = stm_btree_engine_insert_or_trylock(eng, me, "dz-ins", 6,
                                                    "v", 1);
            break;
        case 3:
            rc = stm_btree_engine_delete_or_trylock(eng, me, "be9-key-00008",
                                                    13);
            break;
        default:
            rc = stm_btree_engine_scan_range_or_trylock(eng, me,
                                                        "be9-key-00000", 13,
                                                        "be9-key-00099", 13,
                                                        dz_scan_cb, sc);
            break;
        }
        stm_ebr_exit(me);
        if (rc != STM_EBUSY) return rc;
        stm_btree_engine_backoff(&round);
    }
}

/* Beside a mini parked in its seal window (holding serial_mu), each op's
 * wait-free leg gives up on the seal and its trylock finds serial_mu held,
 * so it answers STM_EBUSY; the caller backs off and goes again. The second
 * such answer lets the mini go, and the op then lands. */
STM_TEST(engine_trylocked_forms_wait_out_a_parked_seal) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    dz_park p = { .mu = PTHREAD_MUTEX_INITIALIZER,
                  .cv = PTHREAD_COND_INITIALIZER };
    dzb_busy b = { .p = &p };
    stm_btree_engine_set_mini_seal_hook_for_test(dz_park_seal_hook, &p);
    stm_btree_engine_set_trylock_busy_hook_for_test(dzb_busy_hook, &b);
    static const char *const what[] = { "lookup", "insert", "delete",
                                        "scan_range" };
    for (int round = 1; round <= 4; round++) {
        pthread_mutex_lock(&p.mu);
        b.release_at = b.busy + 2;
        pthread_mutex_unlock(&p.mu);
        dz_writer w = { .eng = eng, .p = &p, .round = round,
                        .base = (uint32_t)round * 1000u };
        pthread_t t;
        STM_ASSERT_EQ(pthread_create(&t, NULL, dz_writer_thread, &w), 0);
        bool parked = dz_park_wait_sealed(&p, round);
        int busy0 = b.busy;
        bool found = false; void *val = NULL; size_t vl = 0;
        dz_scan sc = { .in_order = true };
        stm_status rc = dzb_run(eng, me, round, &found, &val, &vl, &sc);
        pthread_join(t, NULL);
        pthread_mutex_lock(&p.mu);
        int busy = b.busy - busy0, sealed = p.sealed;
        bool late = p.timed_out;
        pthread_mutex_unlock(&p.mu);
        printf("  %s beside a parked seal: rc=%d seals=%d busy answers=%d\n",
               what[round - 1], (int)rc, sealed, busy);
        STM_ASSERT_TRUE(parked);
        STM_ASSERT_OK(rc);
        STM_ASSERT_OK(w.rc);
        STM_ASSERT_EQ(sealed, round);
        STM_ASSERT_TRUE(busy >= 2);
        STM_ASSERT_FALSE(late);
        if (round == 1) {
            STM_ASSERT_TRUE(found);
            STM_ASSERT_TRUE(vl == 10 && memcmp(val, "base-00007", 10) == 0);
        }
        free(val);
        if (round == 4) {
            STM_ASSERT_EQ(sc.n, 99u);   /* 00000..00099, 00008 deleted */
            STM_ASSERT_TRUE(sc.in_order);
        }
    }
    stm_btree_engine_set_mini_seal_hook_for_test(NULL, NULL);
    stm_btree_engine_set_trylock_busy_hook_for_test(NULL, NULL);
    expect_value(eng, me, "dz-ins", "v");
    expect_value(eng, me, "be9-key-00008", NULL);
    expect_value(eng, me, "dz-w-001000", "w");
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* Every wait-free try busy (the CF-2d knobs at -2): with serial_mu held
 * elsewhere each trylocked form answers STM_EBUSY and runs no leg; with it
 * free each lands in its leg, where the knobs are quiet. */
STM_TEST(engine_trylocked_forms_answer_busy_only_while_serial_mu_is_held) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    dz_park p = { .mu = PTHREAD_MUTEX_INITIALIZER,
                  .cv = PTHREAD_COND_INITIALIZER };
    dzb_busy b = { .p = &p };
    stm_btree_engine_set_trylock_busy_hook_for_test(dzb_busy_hook, &b);
    stm_btree_engine_set_locked_leg_hook_for_test(dz_park_leg_hook, &p);
    atomic_store(&eng_test_busy_countdown, -2);
    atomic_store(&eng_test_lookup_busy_countdown, -2);
    stm_status held[5], freed[5];
    bool found = false; void *val = NULL; size_t vl = 0;
    dz_scan sc = { .in_order = true };

    pthread_mutex_lock(&eng->serial_mu);
    for (int op = 1; op <= 4; op++) {
        stm_ebr_enter(me);
        switch (op) {
        case 1:
            held[op] = stm_btree_engine_lookup_or_trylock(
                eng, me, "be9-key-00007", 13, &found, &val, &vl);
            break;
        case 2:
            held[op] = stm_btree_engine_insert_or_trylock(eng, me, "dz-ins",
                                                          6, "v", 1);
            break;
        case 3:
            held[op] = stm_btree_engine_delete_or_trylock(
                eng, me, "be9-key-00008", 13);
            break;
        default:
            held[op] = stm_btree_engine_scan_range_or_trylock(
                eng, me, "be9-key-00000", 13, "be9-key-00099", 13,
                dz_scan_cb, &sc);
            break;
        }
        stm_ebr_exit(me);
    }
    pthread_mutex_unlock(&eng->serial_mu);
    int busy_held = b.busy, legs_held = p.legs;
    for (int op = 1; op <= 4; op++)
        freed[op] = dzb_run(eng, me, op, &found, &val, &vl, &sc);
    atomic_store(&eng_test_busy_countdown, -1);
    atomic_store(&eng_test_lookup_busy_countdown, -1);
    stm_btree_engine_set_trylock_busy_hook_for_test(NULL, NULL);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);

    for (int op = 1; op <= 4; op++) {
        STM_ASSERT_ERR(held[op], STM_EBUSY);
        STM_ASSERT_OK(freed[op]);
    }
    STM_ASSERT_EQ(busy_held, 4);
    STM_ASSERT_EQ(legs_held, 0);
    STM_ASSERT_EQ(b.busy, 4);
    STM_ASSERT_EQ(p.legs, 4);
    STM_ASSERT_EQ(sc.n, 99u);
    STM_ASSERT_TRUE(sc.in_order);
    free(val);
    expect_value(eng, me, "dz-ins", "v");
    expect_value(eng, me, "be9-key-00008", NULL);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* The trylocked scan's leg goes on after the last key its wait-free leg
 * delivered, under the caller's one pin: each key once, in order. */
static int dz_stops_at_damage(uint64_t paddr, const stm_btree_engine_keys *of, stm_status why,
                              void *ctx)
{
    (void)paddr; (void)of; (void)why; (void)ctx;
    return 1;
}

/* Keys so long that a node has room for few, and a small tree has three levels. */
enum { DZ_LONG = 240 };
typedef struct {
    uint64_t node[512];
    size_t   n;
    uint64_t gone;              /* the one that does not read */
    unsigned told;
    uint32_t from, to;          /* the keys that it may have, by their numbers */
    uint32_t given, next;       /* so many pairs, and the last one's number plus one */
    bool     in_order, in_of;
} dz_lost;

static int dz_note_node(uint64_t paddr, void *ctx)
{
    dz_lost *l = ctx;
    STM_ASSERT_TRUE(l->n < sizeof l->node / sizeof l->node[0]);
    l->node[l->n++] = paddr;
    return 0;
}

static uint32_t dz_number(const void *k, size_t klen)
{
    char s[16] = { 0 };
    STM_ASSERT_EQ(klen, (size_t)DZ_LONG);
    memcpy(s, k, 13);
    return (uint32_t)strtoul(s + 8, NULL, 10);
}

static int dz_lost_cb(const void *k, size_t klen, const void *v, size_t vlen, void *ctx)
{
    (void)v; (void)vlen;
    dz_lost *l = ctx;
    const uint32_t i = dz_number(k, klen);
    if (i < l->next) l->in_order = false;
    if (l->told != 0u && i >= l->from && i < l->to) l->in_of = true;
    l->next = i + 1u;
    l->given++;
    return 0;
}

static int dz_lost_bad(uint64_t paddr, const stm_btree_engine_keys *of, stm_status why, void *ctx)
{
    dz_lost *l = ctx;
    STM_ASSERT_EQ(paddr, l->gone);
    STM_ASSERT_TRUE(why != STM_OK);
    l->told++;
    l->from = of->from ? dz_number(of->from, of->from_len) : 0u;
    l->to = of->to ? dz_number(of->to, of->to_len) : UINT32_MAX;
    /* All before it were given, and the first that is missing begins it. */
    STM_ASSERT_EQ(l->from, l->next);
    return 0;
}

/* Whichever node of a tree of three levels does not read, it is told once, with the keys that
 * are missing: the ones of the level above count where the node is the first or the last there. */
STM_TEST(engine_a_salvage_scan_says_which_keys_are_missing) {
    enum { KEYS = 2000 };
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    for (uint32_t i = 0; i < KEYS; i++) {
        char k[DZ_LONG], v[700];
        memset(k, 'k', sizeof k);
        memset(v, 'v', sizeof v);
        STM_ASSERT_EQ(snprintf(k, sizeof k, "be9-key-%05u", i), 13);
        k[13] = 'k';
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, sizeof k, v, sizeof v));
    }
    uint64_t rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    static dz_lost l;
    memset(&l, 0, sizeof l);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, dz_note_node, &l));
    stm_btree_engine_destroy(eng);
    STM_ASSERT_EQ(l.node[0], rp);

    unsigned inner = 0, first = 0, last = 0;
    for (size_t i = 0; i < l.n; i++) {
        uint8_t was[STM_BTREE_ENGINE_NODE_SIZE];
        uint8_t *slot = ms.slots[l.node[i] - 1u];
        memcpy(was, slot, sizeof was);
        memset(slot, 0x5a, sizeof was);
        l.gone = l.node[i];
        l.told = 0;
        l.given = l.next = 0;
        l.in_order = true;
        l.in_of = false;
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0, rp, 1, rc, &eng));
        STM_ASSERT_OK(stm_btree_engine_scan_range_salvage(eng, "be9-key-", 8, "be9-key-:", 9,
                                                          dz_lost_cb, dz_lost_bad, &l));
        stm_btree_engine_destroy(eng);
        memcpy(slot, was, sizeof was);
        STM_ASSERT_EQ(l.told, 1u);
        STM_ASSERT_TRUE(l.in_order && !l.in_of && l.from < l.to);
        const uint32_t missing = (l.to < KEYS ? l.to : KEYS) - l.from;
        STM_ASSERT_EQ(l.given + missing, (uint32_t)KEYS);
        inner += missing > 100u;
        first += l.from == 0u;
        last += l.to == UINT32_MAX;
    }
    STM_ASSERT_TRUE(inner >= 3u);               /* the root and two below it */
    STM_ASSERT_EQ(first, 3u);
    STM_ASSERT_EQ(last, 3u);
    memstore_destroy(&ms);
}

/* The salvage scan has no wait-free try: with serial_mu held elsewhere it gives nothing and
 * answers STM_EBUSY, and does not wait. */
STM_TEST(engine_a_trylocked_salvage_scan_waits_for_nobody) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);
    dz_scan sc = { .in_order = true };
    pthread_mutex_lock(&eng->serial_mu);
    const stm_status held = stm_btree_engine_scan_range_salvage_or_trylock(
        eng, "be9-key-00000", 13, "be9-key-00099", 13, dz_scan_cb, dz_stops_at_damage, &sc);
    pthread_mutex_unlock(&eng->serial_mu);
    STM_ASSERT_ERR(held, STM_EBUSY);
    STM_ASSERT_EQ(sc.n, 0u);
    STM_ASSERT_OK(stm_btree_engine_scan_range_salvage_or_trylock(
        eng, "be9-key-00000", 13, "be9-key-00099", 13, dz_scan_cb, dz_stops_at_damage, &sc));
    STM_ASSERT_EQ(sc.n, 100u);
    STM_ASSERT_TRUE(sc.in_order);
    STM_ASSERT_ERR(stm_btree_engine_scan_range_salvage_or_trylock(
        eng, "be9-key-00000", 13, "be9-key-00099", 13, dz_scan_cb, NULL, &sc), STM_EINVAL);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* It takes the last answer of a node that did not read, of the last eight such: they are read
 * again when that has grown old, when the store is asked for its word, or when more than eight
 * have not read. No other scan does, and none of a tree that goes past what does not read. */
static int dz_passes(uint64_t paddr, const stm_btree_engine_keys *of, stm_status why, void *ctx)
{
    (void)paddr; (void)of; (void)why;
    ++*(unsigned *)ctx;
    return 0;
}
static int dz_takes(const void *k, size_t kl, const void *v, size_t vl, void *ctx)
{
    (void)k; (void)kl; (void)v; (void)vl; (void)ctx;
    return 0;
}

STM_TEST(engine_a_trylocked_salvage_scan_reads_no_damaged_node_twice) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    for (uint32_t i = 0; i < 1000u; i++) {
        char k[DZ_LONG], v[700];
        memset(k, 'k', sizeof k);
        memset(v, 'v', sizeof v);
        STM_ASSERT_EQ(snprintf(k, sizeof k, "be9-key-%05u", i), 13);
        k[13] = 'k';
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, sizeof k, v, sizeof v));
    }
    uint64_t rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    static dz_lost l;
    memset(&l, 0, sizeof l);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, dz_note_node, &l));
    stm_btree_engine_destroy(eng);
    STM_ASSERT_TRUE(l.n > 20u && l.node[0] == rp);
    /* Nine leaves: a node that is junk alone and hides few keys. */
    size_t leaves = 0;
    for (size_t i = 1; i < l.n && leaves < 9u; i++) {
        uint8_t *slot = ms.slots[l.node[i] - 1u];
        static uint8_t node_was[STM_BTREE_ENGINE_NODE_SIZE];
        memcpy(node_was, slot, sizeof node_was);
        memset(slot, 0x5a, sizeof node_was);
        l.gone = l.node[i];
        l.told = 0;
        l.given = l.next = 0;
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0, rp, 1, rc, &eng));
        STM_ASSERT_OK(stm_btree_engine_scan_range_salvage(eng, "be9-key-", 8, "be9-key-:", 9,
                                                          dz_lost_cb, dz_lost_bad, &l));
        stm_btree_engine_destroy(eng);
        memcpy(slot, node_was, sizeof node_was);
        if (l.given + 100u > 1000u) l.node[++leaves] = l.gone;
    }
    STM_ASSERT_EQ(leaves, 9u);
    static uint8_t was[9][STM_BTREE_ENGINE_NODE_SIZE];
#define DZ_SAY(which, junk) do { uint8_t *slot = ms.slots[l.node[(which)] - 1u]; \
        if (junk) { memcpy(was[(which) - 1u], slot, sizeof was[0]); memset(slot, 0x5a, sizeof was[0]); } \
        else memcpy(slot, was[(which) - 1u], sizeof was[0]); } while (0)
#define DZ_BAD(scan, want) do { unsigned bad = 0; \
        STM_ASSERT_OK(scan(eng, "be9-key-", 8, "be9-key-:", 9, dz_takes, dz_passes, &bad)); \
        STM_ASSERT_EQ(bad, (unsigned)(want)); } while (0)
    for (size_t gone = 8; gone <= 9u; gone++) {
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0, rp, 1, rc, &eng));
        for (size_t i = 1; i <= gone; i++) DZ_SAY(i, true);
        DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, gone);
        for (size_t i = 1; i <= gone; i++) DZ_SAY(i, false);
        /* Nine take each other's places in turn, so the first is read, and reads. */
        DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 8u);
        DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 8u);
        STM_ASSERT_TRUE(!stm_btree_engine_asks_again(eng, STM_ENOMEM));
        DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 8u);
        if (gone == 8u) {
            STM_ASSERT_TRUE(stm_btree_engine_asks_again(eng, STM_EBADTAG));
            DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 0u);
        } else {
            stm_btree_engine_set_unread_kept_for_test(0);
            DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 0u);
            stm_btree_engine_set_unread_kept_for_test(UINT64_MAX);
        }
        stm_btree_engine_destroy(eng);
    }
    /* The scan that waits reads what is there. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0, rp, 1, rc, &eng));
    DZ_SAY(1, true);
    DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 1u);
    DZ_BAD(stm_btree_engine_scan_range_salvage, 1u);
    DZ_SAY(1, false);
    DZ_BAD(stm_btree_engine_scan_range_salvage, 0u);
    DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 0u);
    stm_btree_engine_destroy(eng);
    /* The place of a node that did not read once has another since, which nobody has read. */
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0, rp, 1, rc, &eng));
    DZ_SAY(1, true);
    DZ_BAD(stm_btree_engine_scan_range_salvage_or_trylock, 1u);
    DZ_SAY(1, false);
    char k[DZ_LONG];
    memset(k, 'k', sizeof k);
    STM_ASSERT_EQ(snprintf(k, sizeof k, "be9-key-%05u", 999u), 13);
    k[13] = 'k';
    STM_ASSERT_OK(stm_btree_engine_insert(eng, k, sizeof k, "two", 3));
    ms.reuse = l.node[1];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    STM_ASSERT_EQ(ms.reuse, 0u);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, k, sizeof k, "three", 5));
    ms.fail_after = 0;
    STM_ASSERT_ERR(stm_btree_engine_commit(eng, 3, &rp, rc), STM_EBACKEND);     /* nothing is in memory */
    unsigned bad = 0;
    STM_ASSERT_OK(stm_btree_engine_scan_range_salvage_or_trylock(eng, k, sizeof k, k, sizeof k,
                                                                 dz_takes, dz_passes, &bad));
    STM_ASSERT_EQ(bad, 0u);
    stm_btree_engine_destroy(eng);
#undef DZ_SAY
#undef DZ_BAD
    memstore_destroy(&ms);
}

STM_TEST(engine_scan_range_or_trylock_resumes_after_the_last_key_given) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    dz_park p = { .mu = PTHREAD_MUTEX_INITIALIZER,
                  .cv = PTHREAD_COND_INITIALIZER };
    stm_btree_engine_set_locked_leg_hook_for_test(dz_park_leg_hook, &p);
    atomic_store(&eng_test_busy_countdown, 10);
    dz_scan sc = { .in_order = true };
    stm_ebr_enter(me);
    stm_status rc = stm_btree_engine_scan_range_or_trylock(
        eng, me, "be9-key-00000", 13, "be9-key-00199", 13, dz_scan_cb, &sc);
    stm_ebr_exit(me);
    int knob = atomic_load(&eng_test_busy_countdown);
    atomic_store(&eng_test_busy_countdown, -1);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);

    STM_ASSERT_OK(rc);
    STM_ASSERT_EQ(knob, -1);            /* the injection fired */
    STM_ASSERT_EQ(p.legs, 1);
    STM_ASSERT_EQ(sc.n, 200u);
    STM_ASSERT_TRUE(sc.in_order);
    STM_ASSERT_EQ(strcmp(sc.last, "be9-key-00199"), 0);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* #367 (design 5.3.1) — the leaf-root mini fold. Pre-#367 the mini
 * structurally bailed on a leaf root, so a fresh (never-committed)
 * engine's chain held EVERY uncommitted delta and each lookup scanned
 * it (the measured O(N^2) create collapse). Post: the mini's leaf arm
 * applies the chain into a resident deep clone every threshold
 * prepends. Non-vacuity: on pre-#367 code the chain-depth assert
 * fails (depth == 3 x threshold). */
STM_TEST(engine_mini_leaf_root_folds) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 3u * ENG_CONSOLIDATE_THRESHOLD; i++) {
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "lr-key-%02u", i);
        int vl = snprintf(v, sizeof v, "lr-val-%02u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         v, (size_t)vl));
    }
    stm_ebr_exit(me);

    /* Small load: the leaf never overflows — the root stays a LEAF
     * with the deltas APPLIED as entries and the chain bounded. */
    STM_ASSERT_TRUE(eng->root->is_leaf);
    STM_ASSERT_TRUE(atomic_load(&eng->root->chain_depth) <
                    ENG_CONSOLIDATE_THRESHOLD);
    STM_ASSERT_TRUE(eng->root->n_entries > 0);

    for (uint32_t i = 0; i < 3u * ENG_CONSOLIDATE_THRESHOLD; i++) {
        char k[32], v[32];
        snprintf(k, sizeof k, "lr-key-%02u", i);
        snprintf(v, sizeof v, "lr-val-%02u", i);
        expect_value(eng, me, k, v);
    }

    /* Overwrite + tombstone across further folds resolve newest-wins. */
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "lr-key-00",
                                                     9, "REWRITE", 7));
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, "lr-key-01",
                                                     9));
    for (uint32_t i = 0; i < 2u * ENG_CONSOLIDATE_THRESHOLD; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "lr-fill-%02u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         "f", 1));
    }
    stm_ebr_exit(me);
    expect_value(eng, me, "lr-key-00", "REWRITE");
    expect_value(eng, me, "lr-key-01", NULL);

    /* The uncommitted state survives a commit + reopen. */
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);
    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    STM_ASSERT_OK(stm_btree_engine_verify(re));
    expect_value(re, me, "lr-key-00", "REWRITE");
    expect_value(re, me, "lr-key-01", NULL);
    expect_value(re, me, "lr-key-02", "lr-val-02");
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* #367 — the leaf-root arm's split + grow: a never-committed engine
 * outgrows one leaf entirely through mini folds (no commit anywhere),
 * ending with an internal root and every key readable. Pre-#367 the
 * root stayed a leaf with a 200-deep chain. */
STM_TEST(engine_mini_leaf_root_grows_internal) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    char big[300];
    memset(big, 'B', sizeof big);
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 200u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "grow-key-%03u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         big, sizeof big));
    }
    stm_ebr_exit(me);

    STM_ASSERT_FALSE(eng->root->is_leaf);      /* grew without a commit */
    STM_ASSERT_TRUE(atomic_load(&eng->root->chain_depth) <
                    ENG_CONSOLIDATE_THRESHOLD);
    for (uint32_t i = 0; i < 200u; i++) {
        char k[32];
        snprintf(k, sizeof k, "grow-key-%03u", i);
        stm_ebr_enter(me);
        bool found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me,
                                                         k, strlen(k),
                                                         &found, &val, &vl));
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ((long long)vl, (long long)sizeof big);
        STM_ASSERT_TRUE(memcmp(val, big, vl) == 0);
        free(val);
    }
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* #367 — the size-triggered flush bounds the ROOT buffer independent
 * of commit cadence. Pre-#367 every mini folded ~threshold more
 * messages into the root buffer and only a commit drained it, so 400
 * uncommitted writes left ~400 messages there (the linear-scan +
 * whole-buffer-clone O(N^2)). Post: the resident bound is the region
 * cap + one fold quantum. */
STM_TEST(engine_mini_flush_bounds_root_buffer) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);
    STM_ASSERT_FALSE(eng->root->is_leaf);

    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 400u; i++) {
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "fl-key-%04u", i);
        int vl = snprintf(v, sizeof v, "fl-val-%04u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         v, (size_t)vl));
    }
    stm_ebr_exit(me);

    STM_ASSERT_TRUE(atomic_load(&eng->root->chain_depth) <
                    ENG_CONSOLIDATE_THRESHOLD);
    if (!eng->root->is_leaf) {
        size_t region = eng_msgs_region_bytes(eng->root->buf_msgs,
                                              eng->root->buf_count);
        /* <= cap + one fold's worth; 2x cap is the generous structural
         * bound (pre-#367 this is ~400 messages, way past it). */
        STM_ASSERT_TRUE(region <= 2u * (size_t)ENG_BUFFER_REGION_MAX);
    }
    for (uint32_t i = 0; i < 400u; i += 37u) {
        char k[32], v[32];
        snprintf(k, sizeof k, "fl-key-%04u", i);
        snprintf(v, sizeof v, "fl-val-%04u", i);
        expect_value(eng, me, k, v);
    }
    expect_value(eng, me, "be9-key-00000", "base-00000");
    expect_value(eng, me, "be9-key-00999", "base-00999");
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* #367 — newest-wins holds across fold -> flush -> suffix phases: a
 * key rewritten / tombstoned / re-inserted across several flush
 * cycles always resolves to its newest state, uncommitted AND after a
 * commit + reopen. */
STM_TEST(engine_mini_flush_newest_wins) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 500u, 1);

    char pad[64];
    memset(pad, 'p', sizeof pad);
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "nw-a", 4,
                                                     "v1", 2));
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "nw-b", 4,
                                                     "keep", 4));
    for (uint32_t i = 0; i < 120u; i++) {      /* force flush cycles */
        char k[32];
        int kl = snprintf(k, sizeof k, "nw-pad1-%03u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         pad, sizeof pad));
    }
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "nw-a", 4,
                                                     "v2", 2));
    for (uint32_t i = 0; i < 120u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "nw-pad2-%03u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         pad, sizeof pad));
    }
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, "nw-a", 4));
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, "nw-gone", 7));
    for (uint32_t i = 0; i < 120u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "nw-pad3-%03u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         pad, sizeof pad));
    }
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "nw-a", 4,
                                                     "v3", 2));
    stm_ebr_exit(me);

    expect_value(eng, me, "nw-a", "v3");
    expect_value(eng, me, "nw-b", "keep");
    expect_value(eng, me, "nw-gone", NULL);
    expect_value(eng, me, "be9-key-00000", "base-00000");

    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);
    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    STM_ASSERT_OK(stm_btree_engine_verify(re));
    expect_value(re, me, "nw-a", "v3");
    expect_value(re, me, "nw-b", "keep");
    expect_value(re, me, "nw-gone", NULL);
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* #367 — the flushed-round husk-sweep discipline: a flush that splits
 * one child SHIFTS its siblings' slot indices, so the sweep must
 * dispose of husk children by IDENTITY, not index. The regression
 * shape: hammer child-0's key range (COW + split + splice at index 0)
 * while child-1 stays untouched-shared; then read child-1's keys.
 * Pre-fix the index-paired sweep recursively EBR-retired the live,
 * still-reachable child-1 — a UAF this test makes deterministic under
 * guard-malloc (the plain run may read stale-but-intact bytes). */
STM_TEST(engine_mini_flush_shifted_slot_survives) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    char big[300];
    memset(big, 'S', sizeof big);
    /* Grow to an internal root through the leaf arm with keys spread
     * across two ranges, so the split leaves a low (aa) and a high
     * (zz) child. */
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 30u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "aa-key-%03u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         big, sizeof big));
        kl = snprintf(k, sizeof k, "zz-key-%03u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         big, sizeof big));
    }
    STM_ASSERT_FALSE(eng->root->is_leaf);

    /* Hammer the LOW range only: flushes COW + split the aa child and
     * splice at index 0, shifting the zz child's slot. */
    for (uint32_t i = 30u; i < 150u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "aa-key-%03u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         big, sizeof big));
    }
    stm_ebr_exit(me);

    /* Force reclamation of anything wrongly retired before reading. */
    while (stm_ebr_try_advance() > 0) { }

    for (uint32_t i = 0; i < 30u; i++) {
        char k[32];
        snprintf(k, sizeof k, "zz-key-%03u", i);
        stm_ebr_enter(me);
        bool found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me,
                                                         k, strlen(k),
                                                         &found, &val, &vl));
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(found);
        STM_ASSERT_TRUE(vl == sizeof big && memcmp(val, big, vl) == 0);
        free(val);
    }
    for (uint32_t i = 0; i < 150u; i++) {
        char k[32];
        snprintf(k, sizeof k, "aa-key-%03u", i);
        stm_ebr_enter(me);
        bool found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me,
                                                         k, strlen(k),
                                                         &found, &val, &vl));
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(found);
        free(val);
    }
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* R177 F1 — a COW-replaced node's slots are tombstone-swept at
 * publish: it retires SINGLE-node, so (like the husk root) a reader
 * pinned on the old tree must not be able to cold-CAS a fresh load
 * into one of its slots after the supersede — the single free would
 * leak that subtree. The test pins the pre-mini root, captures the
 * internal child the flush will COW, drives a flushed mini into its
 * key range, and asserts (a) the child really was replaced and
 * (b) EVERY slot of the captured original is ENG_CHILD_TOMBSTONE.
 * Fails on pre-R177-F1 code at (b): the slots keep their old
 * pointers/NULLs. Needs a depth-3 tree so the replaced child is
 * internal. */
STM_TEST(engine_mini_flush_replaced_slots_tombstoned) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* Depth-3: ~6500 x 300-byte values -> ~160 leaves over ~118-wide
     * internals -> root / internal / leaf. Serial build + commit. */
    char big[300];
    memset(big, 'T', sizeof big);
    /* Descending keys leave the leaves half full, so the tree is tall. */
    for (uint32_t i = 0; i < 6500u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "d3-key-%05u", 6499u - i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, (size_t)kl,
                                              big, sizeof big));
    }
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_FALSE(eng->root->is_leaf);
    eng_node *c0 = eng->root->children[0].mem;
    STM_ASSERT_TRUE(c0 != NULL);
    STM_ASSERT_FALSE(c0->is_leaf);          /* depth 3 achieved */

    /* Pin BEFORE the minis so the captured original stays readable
     * (every retire this window defers past our epoch). Keys "a-*"
     * sort below every "d3-*" pivot -> route to child 0 -> the first
     * flush COWs c0. */
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 40u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "a-%04u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         big, sizeof big));
    }

    /* (a) the flush really replaced c0 (non-vacuity guard)... */
    STM_ASSERT_TRUE(eng->root->children[0].mem != c0);
    /* ...and (b) every slot of the RETIRED original is tombstoned. */
    for (uint32_t i = 0; i < c0->n_pivots + 1u; i++) {
        STM_ASSERT_TRUE(eng_child_mem_acquire(&c0->children[i]) ==
                        ENG_CHILD_TOMBSTONE);
    }
    stm_ebr_exit(me);

    /* Reads through the replacement stay correct — both the hammered
     * range and the original one. */
    {
        stm_ebr_enter(me);
        bool found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me,
                                                         "a-0039", 6,
                                                         &found, &val, &vl));
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(found && vl == sizeof big);
        free(val);
        stm_ebr_enter(me);
        found = false; val = NULL; vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me,
                                                         "d3-key-00000", 12,
                                                         &found, &val, &vl));
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(found && vl == sizeof big);
        free(val);
    }
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* #367 — mini failure atomicity: an allocation failure ANYWHERE in
 * the mini (clone / track / fold / COW / split / grow / suffix) must
 * discard the round completely — the published tree and live chain
 * stay coherent, no accepted write is lost, and the engine keeps
 * working once memory returns. The mini swallows its own OOM (it is
 * best-effort), so every injected op still returns OK or ENOMEM (the
 * prepend's own allocs); the countdown sweep drives the injection
 * point through the whole round. */
STM_TEST(engine_mini_flush_oom_atomic) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    char big[220];
    memset(big, 'O', sizeof big);

    for (int f = 0; f < 400; f += 1) {
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        stm_btree_engine *eng = NULL;
        STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0,
                                              &eng));
        bool written[120] = { false };

        atomic_store(&eng_test_oom_countdown, f);
        stm_ebr_enter(me);
        for (uint32_t i = 0; i < 120u; i++) {
            char k[32];
            int kl = snprintf(k, sizeof k, "oom-key-%03u", i);
            stm_status s = stm_btree_engine_insert_concurrent(
                eng, me, k, (size_t)kl, big, sizeof big);
            STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOMEM);
            written[i] = (s == STM_OK);
        }
        stm_ebr_exit(me);
        atomic_store(&eng_test_oom_countdown, -1);

        /* Every accepted write resolves; every refused one is absent
         * (each key is written at most once). The engine keeps
         * accepting writes after recovery. */
        for (uint32_t i = 0; i < 120u; i++) {
            char k[32];
            snprintf(k, sizeof k, "oom-key-%03u", i);
            stm_ebr_enter(me);
            bool found = false; void *val = NULL; size_t vl = 0;
            STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(
                eng, me, k, strlen(k), &found, &val, &vl));
            stm_ebr_exit(me);
            STM_ASSERT_TRUE(found == written[i]);
            if (found) {
                STM_ASSERT_TRUE(vl == sizeof big &&
                                memcmp(val, big, vl) == 0);
            }
            free(val);
        }
        stm_ebr_enter(me);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         "oom-post", 8,
                                                         "alive", 5));
        stm_ebr_exit(me);
        expect_value(eng, me, "oom-post", "alive");

        stm_btree_engine_destroy(eng);
        memstore_destroy(&ms);
        while (stm_ebr_try_advance() > 0) { }
    }
    stm_ebr_thread_free(me);
}

/* The clone-arm commit: overwrites + tombstones from the chain land
 * durably; the in-RAM root pointer swaps (shadow adoption); scans see
 * the merged view; reopen agrees. */
STM_TEST(engine_clone_commit_persists_deltas) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 5u; i++) {      /* stay under the threshold */
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "be9-key-%05u", i);
        int vl = snprintf(v, sizeof v, "OVERWRITE-%02u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         v, (size_t)vl));
    }
    {
        char k[32];
        int kl = snprintf(k, sizeof k, "be9-key-%05u", 999u);
        STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me,
                                                         k, (size_t)kl));
    }
    stm_ebr_exit(me);

    eng_node *root_before = eng->root;
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    STM_ASSERT_TRUE(eng->root != root_before);   /* shadow adopted */

    expect_value(eng, me, "be9-key-00000", "OVERWRITE-00");
    expect_value(eng, me, "be9-key-00004", "OVERWRITE-04");
    expect_value(eng, me, "be9-key-00005", "base-00005");
    expect_value(eng, me, "be9-key-00999", NULL);

    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    STM_ASSERT_OK(stm_btree_engine_verify(re));
    expect_value(re, me, "be9-key-00000", "OVERWRITE-00");
    expect_value(re, me, "be9-key-00999", NULL);

    /* Merged scan count: 1000 base - 1 tombstoned. */
    uint64_t n = 0;
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(re, &st));
    n = st.n_keys;
    STM_ASSERT_EQ((long long)n, 999LL);

    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* The cross-restart seq high water (btnode.h n_seq_hw): a message
 * persisted in a buffer must never outrank a delta minted after
 * reopen. Fails without the hw seeding: the reopened counter would
 * mint seq 1, the next consolidation would buffer it BELOW the
 * persisted seq, and buffer_resolve's max-seq pick would serve the
 * stale value. */
STM_TEST(engine_seq_hw_reopen_newest_wins) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);           /* internal root */

    /* Three deltas -> the clone commit consolidates them into the
     * shadow root's PERSISTED buffer (under the flush trigger). Every
     * commit now drains, so only an older pool keeps a buffer at rest:
     * write one the way commits used to. */
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "hw-k", 4,
                                                     "v-first", 7));
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "hw-k2", 5,
                                                     "x", 1));
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "hw-k3", 5,
                                                     "y", 1));
    stm_ebr_exit(me);

    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    stm_btree_engine_set_partial_flush_for_test(true);
    stm_status cs = stm_btree_engine_commit(eng, 2, &rp, rc);
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT_OK(cs);
    STM_ASSERT_TRUE(eng->root->buf_count >= 3u);   /* messages persisted */
    STM_ASSERT_TRUE(eng->root->seq_hw >= 3u);      /* hw stamped */
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    /* Reopen (fresh process-lifetime counter) and overwrite hw-k. */
    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(re, me, "hw-k", 4,
                                                     "v-SECOND", 8));
    stm_ebr_exit(me);
    expect_value(re, me, "hw-k", "v-SECOND");      /* chain outranks */

    /* The decisive step: consolidate BOTH generations into one buffer
     * — max-seq must pick the post-reopen value. */
    STM_ASSERT_OK(stm_btree_engine_commit(re, 3, &rp, rc));
    expect_value(re, me, "hw-k", "v-SECOND");

    STM_ASSERT_OK(stm_btree_engine_get_root(re, &rp, &rg, rc));
    stm_btree_engine_destroy(re);
    stm_btree_engine *re2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re2));
    expect_value(re2, me, "hw-k", "v-SECOND");
    stm_btree_engine_destroy(re2);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* Clone-arm failure atomicity: the published tree and its chain are
 * BYTE-UNTOUCHED across a flushed-then-aborted commit AND across
 * every injected allocation failure — reads keep serving everything,
 * no invalidate, and a retried commit lands it all. */
STM_TEST(engine_clone_commit_abort_and_oom_keep_state) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 5u; i++) {
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "ab-key-%02u", i);
        int vl = snprintf(v, sizeof v, "ab-val-%02u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         v, (size_t)vl));
    }
    stm_ebr_exit(me);

    /* Flush + abort: mid-pending WAIT-FREE reads already see the
     * deltas (the published tree is untouched; the serial path stays
     * EBUSY-gated during the window — pre-existing contract, so the
     * probe here is concurrent-only); the abort keeps them. */
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &rp, &rg, rc));
    {
        bool found = false; void *val = NULL; size_t vl = 0;
        stm_ebr_enter(me);
        STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me,
                                                         "ab-key-00", 9,
                                                         &found, &val, &vl));
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ((long long)vl, 9LL);
        STM_ASSERT_TRUE(memcmp(val, "ab-val-00", 9) == 0);
        free(val);
    }
    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));
    expect_value(eng, me, "ab-key-00", "ab-val-00");
    expect_value(eng, me, "ab-key-04", "ab-val-04");

    /* OOM sweep over the clone commit's hooked allocations. */
    uint32_t completed_at = UINT32_MAX;
    for (uint32_t inject = 0; inject < 64u; inject++) {
        atomic_store(&eng_test_oom_countdown, (int)inject);
        stm_status s = stm_btree_engine_commit_flush(eng, 2, &rp, &rg, rc);
        atomic_store(&eng_test_oom_countdown, -1);
        if (s == STM_OK) {
            STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
            completed_at = inject;
            break;
        }
        STM_ASSERT_ERR(s, STM_ENOMEM);
        /* The old tree + chain survive every failure. */
        expect_value(eng, me, "ab-key-00", "ab-val-00");
        expect_value(eng, me, "ab-key-04", "ab-val-04");
        expect_value(eng, me, "be9-key-00000", "base-00000");
    }
    if (completed_at == UINT32_MAX) {
        /* More hooked allocations than the sweep bound — finish clean. */
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    }

    expect_value(eng, me, "ab-key-00", "ab-val-00");
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    STM_ASSERT_OK(stm_btree_engine_verify(re));
    expect_value(re, me, "ab-key-00", "ab-val-00");
    expect_value(re, me, "ab-key-04", "ab-val-04");
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* A LEAF-rooted engine consolidates by APPLYING; enough bulk grows it
 * to an internal root inside the clone commit (the shadow_consolidate
 * leaf arm's split + grow + buffer-the-remainder path). */
STM_TEST(engine_clone_commit_leaf_root_grows) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    /* 7 x ~3-KiB values through the chain (below the threshold: no
     * mini, and a leaf root skips minis regardless) -> ~21 KiB of
     * leaf payload > the 16-KiB node cap -> the consolidation MUST
     * split + grow. */
    char big[3072];
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 7u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "leafgrow-%02u", i);
        memset(big, (int)('a' + i), sizeof big);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         big, sizeof big));
    }
    stm_ebr_exit(me);

    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_FALSE(eng->root->is_leaf);        /* grew */

    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);
    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    STM_ASSERT_OK(stm_btree_engine_verify(re));
    for (uint32_t i = 0; i < 7u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "leafgrow-%02u", i);
        bool found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(re, k, (size_t)kl,
                                              &found, &val, &vl));
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ((long long)vl, (long long)sizeof big);
        const uint8_t *b = val;
        STM_ASSERT_TRUE(b[0] == (uint8_t)('a' + i) &&
                        b[vl - 1u] == (uint8_t)('a' + i));
        free(val);
    }
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* ---- The reader/writer/commit soak (the R171 P0-1/P0-4 closure
 * witness): wait-free readers assert full-value integrity while
 * writers CAS-prepend versioned patterns over the same hot keys and
 * the main thread drives clone commits (consolidate + publish +
 * retire + residue migration) through the middle of it. Run under
 * ASan; any UAF / torn value / lost delta fails deterministically. */

enum { BE9_SOAK_KEYS = 8u, BE9_SOAK_VAL = 64u };

typedef struct {
    stm_btree_engine *eng;
    _Atomic(uint32_t) *go;
    _Atomic(uint32_t) *stop;
    _Atomic(int)      *first_err;
    uint32_t           iters;
    uint32_t           id;
} be9_soak_ctx;

static void be9_soak_key(char *out, size_t cap, uint32_t k)
{
    snprintf(out, cap, "soak-key-%02u", k);
}

static void *be9_soak_writer(void *arg)
{
    be9_soak_ctx *c = arg;
    stm_ebr_thread *me = stm_ebr_register();
    if (!me) {
        atomic_compare_exchange_strong(c->first_err, &(int){0},
                                       (int)STM_ENOMEM);
        return NULL;
    }
    while (atomic_load_explicit(c->go, memory_order_acquire) == 0u) { }
    char key[32];
    uint8_t val[BE9_SOAK_VAL];
    for (uint32_t i = 0; i < c->iters; i++) {
        be9_soak_key(key, sizeof key, i % BE9_SOAK_KEYS);
        /* A full-length single-byte pattern: any torn read shows a
         * mixed or truncated buffer. */
        memset(val, (int)('A' + ((c->id + i) % 26u)), sizeof val);
        /* STM_EBUSY is the API's documented-retriable consolidation /
         * seal back-pressure ("the delta is NOT prepended when it
         * surfaces") — retry it like a production funnel would, do
         * not record it as a failure. Under guard-malloc's ~100x
         * slowdown the mini-consolidation's seal window stretches
         * enough that a peer writer lands in it deterministically
         * (#366; unobservable at normal timing). Any other status is
         * a real error. */
        stm_status s;
        uint32_t   tries = 0;
        for (;;) {
            stm_ebr_enter(me);
            s = stm_btree_engine_insert_concurrent(c->eng, me,
                                                   key, strlen(key),
                                                   val, sizeof val);
            stm_ebr_exit(me);
            if (s != STM_EBUSY || ++tries > 1000000u) break;
            if ((tries & 63u) == 0u) sched_yield();
        }
        if (s != STM_OK) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)s);
            break;
        }
    }
    stm_ebr_thread_free(me);
    return NULL;
}

static void *be9_soak_reader(void *arg)
{
    be9_soak_ctx *c = arg;
    stm_ebr_thread *me = stm_ebr_register();
    if (!me) {
        atomic_compare_exchange_strong(c->first_err, &(int){0},
                                       (int)STM_ENOMEM);
        return NULL;
    }
    while (atomic_load_explicit(c->go, memory_order_acquire) == 0u) { }
    char key[32];
    for (uint32_t i = 0;
         atomic_load_explicit(c->stop, memory_order_acquire) == 0u; i++) {
        be9_soak_key(key, sizeof key, i % BE9_SOAK_KEYS);
        bool found = false; void *val = NULL; size_t vl = 0;
        /* A surfaced STM_EBUSY here means lookup_concurrent exhausted
         * its INTERNAL ENG_SEAL_RETRY_MAX attempts inside one seal
         * window — under guard-malloc the sealer (allocation-heavy
         * mini fold) is slowed ~100x while the allocation-free retry
         * descents are not, so the internal budget can expire inside
         * one legitimate seal (#366). Retry boundedly like the
         * writer: a genuinely wedged seal still exhausts the outer
         * bound and fails the test. */
        stm_status s;
        uint32_t   tries = 0;
        for (;;) {
            stm_ebr_enter(me);
            s = stm_btree_engine_lookup_concurrent(c->eng, me,
                                                   key, strlen(key),
                                                   &found, &val, &vl);
            stm_ebr_exit(me);
            if (s != STM_EBUSY || ++tries > 1000u) break;
            sched_yield();
        }
        if (s != STM_OK) {
            atomic_compare_exchange_strong(c->first_err, &(int){0}, (int)s);
            free(val);
            break;
        }
        if (found) {
            /* Integrity: exact length, uniform bytes. */
            const uint8_t *b = val;
            if (vl != BE9_SOAK_VAL) {
                atomic_compare_exchange_strong(c->first_err, &(int){0}, -2);
                free(val);
                break;
            }
            for (size_t j = 1; j < vl; j++) {
                if (b[j] != b[0]) {
                    atomic_compare_exchange_strong(c->first_err, &(int){0},
                                                   -3);
                    break;
                }
            }
        }
        free(val);
    }
    stm_ebr_thread_free(me);
    return NULL;
}

STM_TEST(engine_concurrent_soak_readers_writers_commits) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);           /* internal root */

    enum { N_WRITERS = 2u, N_READERS = 2u, WRITER_ITERS = 1500u,
           N_COMMITS = 40u };
    _Atomic(uint32_t) go = 0u, stop = 0u;
    _Atomic(int) ferr = STM_OK;
    pthread_t wt[N_WRITERS], rt[N_READERS];
    be9_soak_ctx wc[N_WRITERS], rcx[N_READERS];
    for (uint32_t i = 0; i < N_WRITERS; i++) {
        wc[i] = (be9_soak_ctx){ .eng = eng, .go = &go, .stop = &stop,
                                .first_err = &ferr, .iters = WRITER_ITERS,
                                .id = i };
        STM_ASSERT_EQ(pthread_create(&wt[i], NULL, be9_soak_writer, &wc[i]),
                      0);
    }
    for (uint32_t i = 0; i < N_READERS; i++) {
        rcx[i] = (be9_soak_ctx){ .eng = eng, .go = &go, .stop = &stop,
                                 .first_err = &ferr, .iters = 0u,
                                 .id = 100u + i };
        STM_ASSERT_EQ(pthread_create(&rt[i], NULL, be9_soak_reader, &rcx[i]),
                      0);
    }

    atomic_store_explicit(&go, 1u, memory_order_release);

    /* Commits through the storm: consolidation, shadow flush, publish,
     * whole-tree retire, chain-residue migration — every cycle. */
    uint64_t gen = 2;
    for (uint32_t i = 0; i < N_COMMITS; i++) {
        uint64_t rp = 0; uint8_t rc[32];
        STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    }

    for (uint32_t i = 0; i < N_WRITERS; i++) pthread_join(wt[i], NULL);
    atomic_store_explicit(&stop, 1u, memory_order_release);
    for (uint32_t i = 0; i < N_READERS; i++) pthread_join(rt[i], NULL);
    STM_ASSERT_EQ(atomic_load(&ferr), (int)STM_OK);

    /* Quiesced: a final commit lands the tail; every soak key is a
     * whole untorn pattern, durable across reopen. (Untorn/no-UAF is
     * the claim — the P0-1/P0-4 witness; last-write-wins ORDER is
     * pinned by the single-threaded seq tests, not by this racy
     * final state.) */
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    STM_ASSERT_OK(stm_btree_engine_verify(re));
    for (uint32_t k = 0; k < BE9_SOAK_KEYS; k++) {
        char key[32];
        be9_soak_key(key, sizeof key, k);
        bool found = false; void *val = NULL; size_t vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(re, key, strlen(key),
                                              &found, &val, &vl));
        STM_ASSERT_TRUE(found);
        STM_ASSERT_EQ((long long)vl, (long long)BE9_SOAK_VAL);
        const uint8_t *b = val;
        for (size_t j = 1; j < vl; j++) STM_ASSERT_TRUE(b[j] == b[0]);
        free(val);
    }
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}


/* Concurrent-only probe — usable inside a pending window (the serial
 * path is EBUSY-gated there by contract). */
static void expect_value_concurrent(stm_btree_engine *eng,
                                    stm_ebr_thread *me,
                                    const char *key, const char *want)
{
    bool found = false; void *val = NULL; size_t vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, key,
                                                     strlen(key),
                                                     &found, &val, &vl));
    stm_ebr_exit(me);
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, (long long)strlen(want));
    STM_ASSERT_TRUE(vl == 0 || memcmp(val, want, vl) == 0);
    free(val);
}

/* ---- R174 close regressions ---- */

/* F1: the lazy-open first-materialisation race — a serial op and a
 * _concurrent writer race the engine's first touch; single-flight
 * materialisation (load_root_locked) must keep exactly one tree and
 * never lose the acknowledged prepend. Probabilistic per iteration on
 * the pre-fix code (two bare load_root bodies); always-pass by
 * construction post-fix. */
typedef struct {
    stm_btree_engine *eng;
    _Atomic(uint32_t) *go;
    _Atomic(int)      *err;
    bool               serial;
} f1_race_ctx;

static void *f1_race_thread(void *arg)
{
    f1_race_ctx *c = arg;
    while (atomic_load_explicit(c->go, memory_order_acquire) == 0u) { }
    if (c->serial) {
        bool found = false; void *val = NULL; size_t vl = 0;
        stm_status s = stm_btree_engine_lookup(c->eng, "warm", 4,
                                               &found, &val, &vl);
        free(val);
        if (s != STM_OK)
            atomic_compare_exchange_strong(c->err, &(int){0}, (int)s);
    } else {
        stm_ebr_thread *me = stm_ebr_register();
        if (!me) {
            atomic_compare_exchange_strong(c->err, &(int){0},
                                           (int)STM_ENOMEM);
            return NULL;
        }
        stm_ebr_enter(me);
        stm_status s = stm_btree_engine_insert_concurrent(c->eng, me,
                                                          "f1-key", 6,
                                                          "f1-val", 6);
        stm_ebr_exit(me);
        stm_ebr_thread_free(me);
        if (s != STM_OK)
            atomic_compare_exchange_strong(c->err, &(int){0}, (int)s);
    }
    return NULL;
}

STM_TEST(engine_lazy_open_first_touch_race) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "warm", 4, "w", 1));
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    for (uint32_t iter = 0; iter < 150u; iter++) {
        stm_btree_engine *re = NULL;
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                            rp, rg, rc, &re));
        _Atomic(uint32_t) go = 0u;
        _Atomic(int) err = STM_OK;
        f1_race_ctx a = { .eng = re, .go = &go, .err = &err,
                          .serial = true };
        f1_race_ctx b = { .eng = re, .go = &go, .err = &err,
                          .serial = false };
        pthread_t ta, tb;
        STM_ASSERT_EQ(pthread_create(&ta, NULL, f1_race_thread, &a), 0);
        STM_ASSERT_EQ(pthread_create(&tb, NULL, f1_race_thread, &b), 0);
        atomic_store_explicit(&go, 1u, memory_order_release);
        pthread_join(ta, NULL);
        pthread_join(tb, NULL);
        STM_ASSERT_EQ(atomic_load(&err), (int)STM_OK);

        /* The acknowledged prepend must be readable — the lost-write
         * witness (pre-fix: the loser's materialised tree, chain
         * included, silently vanished). */
        bool found = false; void *val = NULL; size_t vl = 0;
        stm_ebr_enter(me);
        STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(re, me,
                                                         "f1-key", 6,
                                                         &found, &val, &vl));
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(found);
        free(val);
        stm_btree_engine_destroy(re);
    }
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* F5b: the mini's fold-OOM arms — a bulk-fold OOM discards the clone
 * with the live chain untouched; a suffix-fold OOM restores the
 * detached chain. Either way every acknowledged delta stays readable
 * and a later disarmed mini/commit lands them all. */
STM_TEST(engine_mini_fold_oom_restores_chain) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);           /* internal root */

    /* Sweep injection points across the threshold prepend's mini. */
    uint32_t landed = 0;
    for (uint32_t inject = 0; inject < 24u; inject++) {
        stm_ebr_enter(me);
        /* 7 clean prepends (below threshold)... */
        for (uint32_t i = 0; i < ENG_CONSOLIDATE_THRESHOLD - 1u; i++) {
            char k[32], v[32];
            int kl = snprintf(k, sizeof k, "oomk-%02u-%02u", inject, i);
            int vl = snprintf(v, sizeof v, "oomv-%02u-%02u", inject, i);
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                             k, (size_t)kl,
                                                             v, (size_t)vl));
        }
        /* ...then the threshold prepend with the countdown armed: the
         * mini's clone/fold allocations fail at `inject`. The prepend
         * itself may eat the injection (its own delta alloc) — then
         * ENOMEM surfaces and we retry it disarmed. */
        char k[32], v[32];
        int kl = snprintf(k, sizeof k, "oomk-%02u-%02u", inject, 99u);
        int vl = snprintf(v, sizeof v, "oomv-%02u-%02u", inject, 99u);
        atomic_store(&eng_test_oom_countdown, (int)inject);
        stm_status s = stm_btree_engine_insert_concurrent(eng, me,
                                                          k, (size_t)kl,
                                                          v, (size_t)vl);
        atomic_store(&eng_test_oom_countdown, -1);
        if (s != STM_OK) {
            STM_ASSERT_ERR(s, STM_ENOMEM);
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                             k, (size_t)kl,
                                                             v, (size_t)vl));
        }
        stm_ebr_exit(me);

        /* Every delta of this round reads back regardless of where
         * the mini died (or whether it succeeded). */
        for (uint32_t i = 0; i < ENG_CONSOLIDATE_THRESHOLD; i++) {
            uint32_t tag = (i == ENG_CONSOLIDATE_THRESHOLD - 1u) ? 99u : i;
            snprintf(k, sizeof k, "oomk-%02u-%02u", inject, tag);
            snprintf(v, sizeof v, "oomv-%02u-%02u", inject, tag);
            expect_value(eng, me, k, v);
        }
        landed++;
    }
    STM_ASSERT_EQ((long long)landed, 24LL);

    /* And the whole accumulation commits + reopens. */
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);
    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    expect_value(re, me, "oomk-00-99", "oomv-00-99");
    expect_value(re, me, "oomk-23-00", "oomv-23-00");
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* F5c: the finalize residue-migration OOM — the one fallible finalize
 * step must be retriable: chain restored, pending intact, nothing
 * published, nothing lost; the retried finalize migrates the residue
 * onto the live root and a follow-up commit persists it. */
STM_TEST(engine_finalize_migrate_oom_retries) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);

    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 3u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "mig-pre-%u", i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me,
                                                         k, (size_t)kl,
                                                         "A", 1));
    }
    stm_ebr_exit(me);

    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &rp, &rg, rc));

    /* The residue: prepends AFTER the flush snapshot. */
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "mig-res-0",
                                                     9, "B", 1));
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "mig-res-1",
                                                     9, "B", 1));
    stm_ebr_exit(me);

    /* Inject across the migrate's copy allocations. */
    bool saw_enomem = false;
    for (uint32_t inject = 0; inject < 8u; inject++) {
        atomic_store(&eng_test_oom_countdown, (int)inject);
        stm_status s = stm_btree_engine_commit_finalize(eng);
        atomic_store(&eng_test_oom_countdown, -1);
        if (s == STM_OK) break;
        STM_ASSERT_ERR(s, STM_ENOMEM);
        saw_enomem = true;
        /* Retriable: pending intact, residue still readable (the
         * serial path is EBUSY-gated mid-pending — concurrent-only). */
        expect_value_concurrent(eng, me, "mig-res-0", "B");
        expect_value_concurrent(eng, me, "mig-res-1", "B");
    }
    STM_ASSERT_TRUE(saw_enomem);           /* the arm actually fired */
    if (eng->pending.active)
        STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));

    /* Migrated residue lives on the adopted root; everything reads. */
    expect_value(eng, me, "mig-pre-0", "A");
    expect_value(eng, me, "mig-res-0", "B");
    expect_value(eng, me, "mig-res-1", "B");

    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);
    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));
    expect_value(re, me, "mig-res-1", "B");
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* F5d: the cold-descent CAS-link race — four wait-free readers race
 * lazy child materialisation on a freshly-reopened (fully cold) tree;
 * the losers free-and-adopt, one linked child per slot, every lookup
 * finds its key. Read-only against the memstore (no reserve/realloc),
 * so the harness is race-free for this shape. */
STM_TEST(engine_cold_descent_cas_link_race) {
    STM_ASSERT_OK(stm_ebr_init());

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { N = 1000u };
    char **keys = calloc(N, sizeof *keys);
    STM_ASSERT_TRUE(keys != NULL);
    for (uint32_t i = 0; i < N; i++) {
        char buf[32];
        int kl = snprintf(buf, sizeof buf, "cold-key-%05u", i);
        keys[i] = strndup(buf, (size_t)kl);
        char v[16];
        int vl = snprintf(v, sizeof v, "v-%05u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, keys[i], strlen(keys[i]),
                                              v, (size_t)vl));
    }
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    stm_btree_engine *re = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &re));

    enum { N_READERS = 4u, ITERS = 1500u };
    _Atomic(uint32_t) go = 0u;
    _Atomic(uint64_t) hits = 0u;
    _Atomic(int) ferr = STM_OK;
    pthread_t threads[N_READERS];
    reader_ctx ctx = { .eng = re, .keys = (const char **)keys, .n_keys = N,
                       .iters = ITERS, .go = &go, .hits = &hits,
                       .first_err = &ferr };
    for (uint32_t i = 0; i < N_READERS; i++)
        STM_ASSERT_EQ(pthread_create(&threads[i], NULL, reader_thread,
                                     &ctx), 0);
    atomic_store_explicit(&go, 1u, memory_order_release);
    for (uint32_t i = 0; i < N_READERS; i++)
        pthread_join(threads[i], NULL);
    STM_ASSERT_EQ(atomic_load(&ferr), (int)STM_OK);
    STM_ASSERT_EQ(atomic_load(&hits),
                  (long long)(N_READERS * (uint64_t)ITERS));

    for (uint32_t i = 0; i < N; i++) free(keys[i]);
    free(keys);
    stm_btree_engine_destroy(re);
    memstore_destroy(&ms);
}

/* ---- chunk 9b: 9.8-BE-engine-retire ---- */

/* stm_btree_engine_retire defers the RAM teardown through EBR: a
 * pinned reader that acquired the engine pointer BEFORE the retire
 * keeps a fully-usable engine (struct + published tree + commit_mu)
 * until it exits its epoch; the free happens on a later try_advance.
 * This is the engine half of the R171 P0-2 closure (the dataset-slot
 * unpublish half is exercised in test_dataset.c). */
STM_TEST(engine_retire_defers_free_under_pin) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "held", 4, "H", 1));

    /* NULL-safe like destroy. */
    stm_btree_engine_retire(NULL);

    uint64_t before = stm_ebr_pending_retires();

    /* Pin FIRST (the LF-3 acquisition order), then retire the engine
     * out from under the pin — the caller-side unpublish is the test
     * body dropping its own use of `eng` after this block. */
    stm_ebr_enter(me);
    stm_btree_engine_retire(eng);
    /* Our record cannot have been reclaimed: it was retired at the
     * epoch we are pinned in, and reclaim needs the global epoch two
     * past it — our pin blocks the second advance. (Not `>= before+1`:
     * retire's internal try_advance may reclaim OLDER objects.) */
    STM_ASSERT_TRUE(stm_ebr_pending_retires() >= 1u);

    /* Still pinned: the engine must remain fully usable — the exact
     * reader-mid-descent-across-close scenario. On pre-9b code (free
     * in place) this dereferences freed memory. */
    bool found = false; void *val = NULL; size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "held", 4,
                                                     &found, &val, &vl));
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, 1ll);
    STM_ASSERT_TRUE(vl == 1 && ((const char *)val)[0] == 'H');
    free(val);
    stm_ebr_exit(me);

    /* Unpinned: advances now reclaim (2 epochs to age out; bound the
     * loop rather than assuming batch shape). */
    for (int i = 0; i < 8 && stm_ebr_pending_retires() > before; i++)
        (void)stm_ebr_try_advance();
    STM_ASSERT_TRUE(stm_ebr_pending_retires() <= before);

    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

STM_TEST(engine_clone_commit_write_fault_sweep_small_tree) {
    /* R174 obligation #2 (closed at chunk 11): the memstore fail_after
     * knob swept over EVERY device-write ordinal of a CLONE-arm commit
     * on a small tree — the hooked-allocator OOM sweeps stop at
     * eng_buf_alloc sites and never reach commit_node's write of a
     * shadow node. Every physical write of a clone commit flows
     * through eng_node_write <- commit_node over the PRIVATE shadow,
     * so each injection point f exercises a distinct partial-flush
     * crash there. The clone-arm contract under a failed flush is
     * STRONGER than the serial revert (engine_commit_failed_flush_
     * reverts): the published tree AND the un-flushed chain deltas
     * are untouched, so the concurrent updates SURVIVE the failure
     * and a retry commit persists them — no acked message is lost
     * (the #35 / R173-F1 loss class). The chunk-11 node_writes
     * counter pins each iteration: exactly f COWs land before the
     * injected failure. */
    enum { BASE = 1200, UPD = 60, BVLEN = 100 };
    uint64_t writes_seen = 0;   /* W of the clean run — set on success */
    int64_t  f;
    for (f = 0; f < 64; f++) {
        STM_ASSERT_OK(stm_ebr_init());
        stm_ebr_thread *me = stm_ebr_register();
        STM_ASSERT_TRUE(me != NULL);
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        stm_btree_engine *eng = NULL;
        STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0,
                                              &eng));

        /* Phase A: a durable depth->=2 base (even keys, tiny values). */
        for (uint32_t i = 0; i < BASE; i++) {
            uint8_t key[4];
            be32_key(2u * i, key);
            STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, "a", 1));
        }
        uint64_t rp1 = 0;
        uint8_t  rc1[32];
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));
        stm_btree_engine_stats st0;
        STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st0));
        STM_ASSERT_TRUE(st0.height >= 2u);

        /* Phase B: concurrent updates big enough that the shadow
         * root's folded buffer crosses ENG_BUFFER_REGION_MAX, so the
         * commit's flush cascades to the leaves — and STRIDED across
         * the whole key range so EVERY leaf receives messages: the
         * sweep then covers each leaf write plus the root, in
         * commit_node's child-first order (W >= 3). */
        uint8_t bval[BVLEN];
        for (uint32_t i = 0; i < UPD; i++) {
            uint8_t key[4];
            be32_key(2u * (i * (BASE / UPD)) + 1u, key);
            memset(bval, (int)(i & 0xFFu), sizeof bval);
            stm_ebr_enter(me);
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 4,
                                                             bval,
                                                             sizeof bval));
            stm_ebr_exit(me);
        }

        stm_btree_engine_stats stb;
        STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &stb));
        ms.fail_after = f;                 /* f writes land; f+1 fails */
        uint64_t rp2 = 0, rg2 = 0;
        uint8_t  rc2[32];
        stm_status s = stm_btree_engine_commit_flush(eng, 2, &rp2, &rg2, rc2);
        ms.fail_after = -1;                /* disarm any residual */

        if (s == STM_OK) {
            /* f exceeded the commit's write count W: the sweep is
             * complete. Finalize and prove the messages persisted. */
            stm_btree_engine_stats stc;
            STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
            STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &stc));
            writes_seen = stc.node_writes - stb.node_writes;
            STM_ASSERT_EQ(stc.n_keys, (uint64_t)(BASE + UPD));

            /* Reopen from the durable root — the acked updates are on
             * disk, not just in RAM (the no-loss proof). */
            uint64_t gp = 0, gg = 0;
            uint8_t  gc[32];
            STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
            stm_btree_engine *eng2 = NULL;
            STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                                gp, gg, gc, &eng2));
            stm_btree_engine_stats str;
            STM_ASSERT_OK(stm_btree_engine_stats_get(eng2, &str));
            STM_ASSERT_EQ(str.n_keys, (uint64_t)(BASE + UPD));
            stm_btree_engine_destroy(eng2);
        } else {
            /* A genuine partial flush at write ordinal f. */
            STM_ASSERT_ERR(s, STM_EBACKEND);

            /* Exactly f COWs landed before the injection (the chunk-11
             * counter is the write-ordinal witness). */
            stm_btree_engine_stats stf;
            STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &stf));
            STM_ASSERT_EQ(stf.node_writes - stb.node_writes, (uint64_t)f);

            /* Durable root untouched; no double-free of reclaimed
             * paddrs; the failed flush left no pending window. */
            uint64_t gp = 0, gg = 0;
            uint8_t  gc[32];
            STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
            STM_ASSERT_EQ(gp, rp1);
            STM_ASSERT_EQ(gg, UINT64_C(1));
            STM_ASSERT(memcmp(gc, rc1, 32) == 0);
            STM_ASSERT_TRUE(memstore_no_double_free(&ms));

            /* The CLONE-arm survival contract: every phase-B update is
             * still visible (published tree + chain untouched by the
             * private shadow's death) — spot-check via the concurrent
             * reader, count via the logical scan. */
            STM_ASSERT_EQ(stf.n_keys, (uint64_t)(BASE + UPD));
            stm_ebr_enter(me);
            for (uint32_t i = 0; i < UPD; i += 7) {
                uint8_t key[4];
                be32_key(2u * (i * (BASE / UPD)) + 1u, key);
                bool  found = false;
                void *val = NULL;
                size_t vl = 0;
                STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me,
                                                                 key, 4,
                                                                 &found,
                                                                 &val, &vl));
                STM_ASSERT_TRUE(found);
                STM_ASSERT_EQ((long long)vl, (long long)BVLEN);
                STM_ASSERT_EQ((long long)((uint8_t *)val)[0],
                              (long long)(i & 0xFFu));
                free(val);
            }
            stm_ebr_exit(me);

            /* A retry commit succeeds and persists everything. */
            STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp2, rc2));
            stm_btree_engine_stats str;
            STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &str));
            STM_ASSERT_EQ(str.n_keys, (uint64_t)(BASE + UPD));
            STM_ASSERT_TRUE(memstore_no_double_free(&ms));
        }

        stm_btree_engine_destroy(eng);
        for (int i = 0; i < 8 && stm_ebr_pending_retires() > 0; i++)
            (void)stm_ebr_try_advance();
        memstore_destroy(&ms);
        stm_ebr_thread_free(me);
        if (s == STM_OK) break;
    }

    /* The sweep must have covered a real multi-write cascade: leaves
     * before the root (child-first commit_node order), so W >= 3 means
     * f = 0..W-1 injected into leaf AND root writes of the clone arm. */
    STM_ASSERT_TRUE(f >= 3);
    STM_ASSERT_TRUE(writes_seen >= 3u);
    STM_ASSERT_TRUE(f == (int64_t)writes_seen);
}

/* A commit can run under fs->global SH beside a serial op (CF-4 C's
 * reclaim-on-ENOSPC pair), so its flush, finalize and abort must each
 * wait for a serial op already on the engine: a legacy flush rewrites
 * the tree in place, a clone finalize swaps the root and EBR-retires the
 * tree an unpinned serial walk stands on, and a legacy abort drops it.
 * The flush legs park a real scan mid-walk. A serial op refuses to start
 * inside the flush..finalize window (STM_EBUSY), so the finalize and
 * abort legs hold serial_mu the way every serial op does for its span.
 * Each step runs alone on its own thread and must not finish until the
 * serial op lets go. */
typedef struct {
    stm_btree_engine *eng;
    atomic_int        parked;
    atomic_int        release;
    uint64_t          seen;
    stm_status        rc;
} serial_scan_park;

static int serial_scan_park_cb(const void *key, size_t key_len,
                               const void *value, size_t value_len,
                               void *ctx_)
{
    (void)key; (void)key_len; (void)value; (void)value_len;
    serial_scan_park *p = ctx_;
    p->seen++;
    if (atomic_exchange(&p->parked, 1) == 0) {
        /* Bounded so a failing test cannot hang the binary. */
        for (int i = 0; i < 10000 && !atomic_load(&p->release); i++)
            usleep(1000);
    }
    return 0;
}

static void *serial_scan_park_thread(void *arg)
{
    serial_scan_park *p = arg;
    p->rc = stm_btree_engine_scan(p->eng, serial_scan_park_cb, p);
    return NULL;
}

typedef enum { STEP_FLUSH, STEP_FINALIZE, STEP_ABORT } commit_step_kind;

typedef struct {
    stm_btree_engine *eng;
    commit_step_kind  kind;
    atomic_int        started;
    atomic_int        done;
    stm_status        rc;
} commit_step;

static void *commit_step_thread(void *arg)
{
    commit_step *c = arg;
    uint64_t rp = 0, rg = 0;
    uint8_t  rc[32];
    atomic_store(&c->started, 1);
    switch (c->kind) {
    case STEP_FLUSH:
        c->rc = stm_btree_engine_commit_flush(c->eng, 2, &rp, &rg, rc);
        break;
    case STEP_FINALIZE:
        c->rc = stm_btree_engine_commit_finalize(c->eng);
        break;
    case STEP_ABORT:
        c->rc = stm_btree_engine_commit_abort(c->eng);
        break;
    }
    atomic_store(&c->done, 1);
    return NULL;
}

static void commit_step_waits_for_serial_op(bool latched,
                                            commit_step_kind kind)
{
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }
    for (uint32_t i = 0; i < 64; i++) {
        uint8_t key[4];
        be32_key(2u * i, key);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, "a", 1));
    }
    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));

    /* A concurrent insert latches the clone arm; a serial one keeps the
     * engine on the legacy arm. */
    uint8_t ck[4];
    be32_key(1u, ck);
    if (latched) {
        stm_ebr_enter(me);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, ck, 4,
                                                         "b", 1));
        stm_ebr_exit(me);
    } else {
        STM_ASSERT_OK(stm_btree_engine_insert(eng, ck, 4, "b", 1));
    }
    if (kind != STEP_FLUSH) {
        uint64_t rp = 0, rg = 0;
        uint8_t  rc[32];
        STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &rp, &rg, rc));
    }

    serial_scan_park p = { .eng = eng };
    atomic_init(&p.parked, 0);
    atomic_init(&p.release, 0);
    pthread_t st;
    bool parked = false;
    if (kind == STEP_FLUSH) {
        STM_ASSERT_EQ(pthread_create(&st, NULL, serial_scan_park_thread,
                                     &p), 0);
        for (int i = 0; i < 5000 && !atomic_load(&p.parked); i++)
            usleep(1000);
        parked = atomic_load(&p.parked) != 0;
    } else {
        pthread_mutex_lock(&eng->serial_mu);
    }

    commit_step c = { .eng = eng, .kind = kind };
    atomic_init(&c.started, 0);
    atomic_init(&c.done, 0);
    pthread_t ct;
    STM_ASSERT_EQ(pthread_create(&ct, NULL, commit_step_thread, &c), 0);
    for (int i = 0; i < 5000 && !atomic_load(&c.started); i++) usleep(1000);
    bool started = atomic_load(&c.started) != 0;
    for (int i = 0; i < 200 && !atomic_load(&c.done); i++) usleep(1000);
    bool finished_under_op = atomic_load(&c.done) != 0;

    if (kind == STEP_FLUSH) {
        atomic_store(&p.release, 1);
        pthread_join(st, NULL);
    } else {
        pthread_mutex_unlock(&eng->serial_mu);
    }
    pthread_join(ct, NULL);

    STM_ASSERT_TRUE(started);
    STM_ASSERT_TRUE(!finished_under_op);
    STM_ASSERT_OK(c.rc);
    if (kind == STEP_FLUSH) {
        STM_ASSERT_TRUE(parked);
        STM_ASSERT_OK(p.rc);
        STM_ASSERT_EQ(p.seen, (uint64_t)65);
        STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    }

    /* A legacy abort drops the in-memory tree with the uncommitted
     * insert; a clone abort leaves the chain's deltas live. */
    stm_btree_engine_stats stc;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &stc));
    STM_ASSERT_EQ(stc.n_keys,
                  (uint64_t)(kind == STEP_ABORT && !latched ? 64 : 65));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

STM_TEST(engine_commit_flush_waits_for_serial_scan) {
    commit_step_waits_for_serial_op(true, STEP_FLUSH);
}

STM_TEST(engine_commit_flush_waits_for_serial_scan_legacy) {
    commit_step_waits_for_serial_op(false, STEP_FLUSH);
}

STM_TEST(engine_commit_finalize_waits_for_serial_op) {
    commit_step_waits_for_serial_op(true, STEP_FINALIZE);
}

STM_TEST(engine_commit_finalize_waits_for_serial_op_legacy) {
    commit_step_waits_for_serial_op(false, STEP_FINALIZE);
}

STM_TEST(engine_commit_abort_waits_for_serial_op) {
    commit_step_waits_for_serial_op(true, STEP_ABORT);
}

STM_TEST(engine_commit_abort_waits_for_serial_op_legacy) {
    commit_step_waits_for_serial_op(false, STEP_ABORT);
}

/* A wait-free descent pinned on an old root can read a cold child whose
 * paddr a later commit superseded, freed and the pool handed out again.
 * The fixture reopens a committed depth->=2 tree cold, so a descent reads
 * its children through memstore_read; the read hook then lands a commit
 * that rewrites every leaf (concurrent updates strided over the range,
 * big enough that the flush cascades), and scribbles every paddr that
 * commit freed, before the read is served: the reuse, in one thread. */
enum { RU_BASE = 1200, RU_UPD = 60, RU_VLEN = 100 };

typedef struct {
    uint8_t  last[4];
    bool     have;
    bool     in_order;
    uint32_t evens, odds;
} reuse_scan;

typedef struct {
    stm_btree_engine *eng;
    memstore         *ms;
    stm_ebr_thread   *me;
    bool              commit;     /* false: scribble the read node only */
    bool              fired;
    stm_status        rc;
    size_t            scribbled;
    const reuse_scan *scan;       /* a scan's progress, read at the fire */
    uint32_t          delivered;
    bool              serial;     /* serial inserts: the legacy arm */
} reuse_hook;

static void reuse_hook_fire(void *arg, uint64_t paddr)
{
    reuse_hook *h = arg;
    h->fired = true;
    if (h->scan) h->delivered = h->scan->evens + h->scan->odds;
    if (!h->commit) {
        memset(memstore_buf(h->ms, paddr), 0xA5, STM_BTREE_ENGINE_NODE_SIZE);
        h->scribbled++;
        return;
    }
    size_t before = h->ms->n_freed;
    uint8_t v[RU_VLEN];
    for (uint32_t i = 0; i < RU_UPD && h->rc == STM_OK; i++) {
        uint8_t key[4];
        be32_key(2u * (i * (RU_BASE / RU_UPD)) + 1u, key);
        memset(v, (int)(i & 0xFFu), sizeof v);
        h->rc = h->serial
                    ? stm_btree_engine_insert(h->eng, key, 4, v, sizeof v)
                    : stm_btree_engine_insert_concurrent(h->eng, h->me, key,
                                                         4, v, sizeof v);
    }
    uint64_t rp = 0;
    uint8_t  rc[32];
    if (h->rc == STM_OK) h->rc = stm_btree_engine_commit(h->eng, 2, &rp, rc);
    for (size_t i = before; i < h->ms->n_freed; i++) {
        memset(memstore_buf(h->ms, h->ms->freed[i].paddr), 0xA5,
               STM_BTREE_ENGINE_NODE_SIZE);
        h->scribbled++;
    }
}

/* Builds the tree, commits it at gen 1 and reopens it cold; *out_height
 * is the committed height. The hook passes the root's read: the first
 * descent reads it inside the slow warm, under commit_mu, where the
 * hook's commit would wait on itself. */
static stm_btree_engine *reuse_cold_engine(memstore *ms,
                                           const stm_btree_crypt_ctx *cx,
                                           uint32_t *out_height)
{
    stm_btree_engine *eng = NULL;
    if (stm_btree_engine_create(&g_memstore_vt, ms, cx, 0, &eng) != STM_OK)
        return NULL;
    for (uint32_t i = 0; i < RU_BASE; i++) {
        uint8_t key[4];
        be32_key(2u * i, key);
        if (stm_btree_engine_insert(eng, key, 4, "a", 1) != STM_OK) {
            stm_btree_engine_destroy(eng);
            return NULL;
        }
    }
    uint64_t rp = 0;
    uint8_t  rc[32];
    stm_btree_engine_stats st;
    if (stm_btree_engine_commit(eng, 1, &rp, rc) != STM_OK ||
        stm_btree_engine_stats_get(eng, &st) != STM_OK) {
        stm_btree_engine_destroy(eng);
        return NULL;
    }
    *out_height   = st.height;
    ms->hook_pass = rp;
    stm_btree_engine_destroy(eng);
    eng = NULL;
    if (stm_btree_engine_open(&g_memstore_vt, ms, cx, 0, rp, 1, rc,
                              &eng) != STM_OK)
        return NULL;
    return eng;
}

static void heal_count_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    (*(int *)arg)++;
}

static void resume_count_hook(stm_btree_engine *eng, const void *lo,
                              size_t lo_len, void *arg)
{
    (void)eng; (void)lo; (void)lo_len;
    (*(int *)arg)++;
}

STM_TEST(engine_lookup_concurrent_survives_a_reused_node) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint32_t height = 0;
    stm_btree_engine *eng = reuse_cold_engine(&ms, &cx, &height);
    STM_ASSERT_TRUE(eng != NULL);
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }
    STM_ASSERT_TRUE(height >= 2u);

    reuse_hook h = { .eng = eng, .ms = &ms, .me = me, .commit = true };
    ms.hook = reuse_hook_fire;
    ms.hook_arg = &h;
    int heals = 0;
    stm_btree_engine_set_heal_hook_for_test(heal_count_hook, &heals);
    uint8_t key[4];
    be32_key(2u * 600u, key);
    bool found = false;
    void *val = NULL;
    size_t vl = 0;
    stm_ebr_enter(me);
    stm_status s = stm_btree_engine_lookup_concurrent(eng, me, key, 4,
                                                      &found, &val, &vl);
    stm_ebr_exit(me);
    stm_btree_engine_set_heal_hook_for_test(NULL, NULL);

    STM_ASSERT_TRUE(h.fired);
    STM_ASSERT_OK(h.rc);
    STM_ASSERT_TRUE(h.scribbled > 0u);
    STM_ASSERT_TRUE(heals >= 1);
    STM_ASSERT_OK(s);
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ((long long)vl, 1ll);
    STM_ASSERT_TRUE(vl == 1 && ((const char *)val)[0] == 'a');
    free(val);

    stm_btree_engine_destroy(eng);
    for (int i = 0; i < 8 && stm_ebr_pending_retires() > 0; i++)
        (void)stm_ebr_try_advance();
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

static int reuse_scan_cb(const void *key, size_t key_len,
                         const void *val, size_t val_len, void *ctx)
{
    (void)val; (void)val_len;
    reuse_scan *r = ctx;
    if (key_len != 4) { r->in_order = false; return 1; }
    if (r->have && memcmp(key, r->last, 4) <= 0) r->in_order = false;
    memcpy(r->last, key, 4);
    r->have = true;
    if (((const uint8_t *)key)[3] & 1u) r->odds++;
    else                                r->evens++;
    return 0;
}

/* Each time the scan goes again, its lower bound must be the last key it
 * delivered: restarting from the original bound with the filter would
 * deliver the same keys, but a scan longer than the gap between reuses
 * would never get past its first stretch. */
typedef struct {
    const reuse_scan *r;
    int               resumes;
    bool              at_last;
} resume_check;

static void resume_check_hook(stm_btree_engine *eng, const void *lo,
                              size_t lo_len, void *arg)
{
    (void)eng;
    resume_check *c = arg;
    c->resumes++;
    if (!c->r->have || lo_len != 4 || memcmp(lo, c->r->last, 4) != 0)
        c->at_last = false;
}

/* The scan has delivered the first leaf when the commit lands: it resumes
 * from the new root after the last key it delivered, with no key twice. */
STM_TEST(engine_scan_concurrent_resumes_after_a_reused_node) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint32_t height = 0;
    stm_btree_engine *eng = reuse_cold_engine(&ms, &cx, &height);
    STM_ASSERT_TRUE(eng != NULL);
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }
    STM_ASSERT_TRUE(height >= 2u);

    reuse_hook h = { .eng = eng, .ms = &ms, .me = me, .commit = true };
    ms.hook = reuse_hook_fire;
    ms.hook_arg = &h;
    ms.hook_skip = height - 1u;            /* the path to the first leaf */
    reuse_scan r = { .in_order = true };
    h.scan = &r;
    int heals = 0;
    resume_check rc = { .r = &r, .at_last = true };
    stm_btree_engine_set_heal_hook_for_test(heal_count_hook, &heals);
    stm_btree_engine_set_resume_hook_for_test(resume_check_hook, &rc);
    uint8_t lo[4], hi[4];
    be32_key(0u, lo);
    be32_key(UINT32_MAX, hi);
    stm_ebr_enter(me);
    stm_status s = stm_btree_engine_scan_range_concurrent(eng, me, lo, 4,
                                                          hi, 4,
                                                          reuse_scan_cb, &r);
    stm_ebr_exit(me);
    stm_btree_engine_set_resume_hook_for_test(NULL, NULL);
    stm_btree_engine_set_heal_hook_for_test(NULL, NULL);

    STM_ASSERT_TRUE(h.fired);
    STM_ASSERT_OK(h.rc);
    STM_ASSERT_TRUE(h.scribbled > 0u);
    STM_ASSERT_TRUE(h.delivered > 0u);
    STM_ASSERT_TRUE(heals >= 1);
    STM_ASSERT_TRUE(rc.resumes >= 1);
    STM_ASSERT_TRUE(rc.at_last);
    STM_ASSERT_OK(s);
    STM_ASSERT_TRUE(r.in_order);
    STM_ASSERT_EQ(r.evens, (uint32_t)RU_BASE);
    STM_ASSERT_TRUE(r.odds > 0u && r.odds <= (uint32_t)RU_UPD);

    stm_btree_engine_destroy(eng);
    for (int i = 0; i < 8 && stm_ebr_pending_retires() > 0; i++)
        (void)stm_ebr_try_advance();
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* With no commit under the descent a node that fails its Merkle gate is
 * corruption, and both entry points report it rather than going again. */
STM_TEST(engine_concurrent_reports_corruption_without_a_publish) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;
    for (int leg = 0; leg < 2; leg++) {
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        uint32_t height = 0;
        stm_btree_engine *eng = reuse_cold_engine(&ms, &cx, &height);
        STM_ASSERT_TRUE(eng != NULL);
        if (!eng) { memstore_destroy(&ms); break; }

        reuse_hook h = { .eng = eng, .ms = &ms, .me = me, .commit = false };
        ms.hook = reuse_hook_fire;
        ms.hook_arg = &h;
        int heals = 0;
        stm_btree_engine_set_heal_hook_for_test(heal_count_hook, &heals);
        stm_status s;
        stm_ebr_enter(me);
        if (leg == 0) {
            uint8_t key[4];
            be32_key(2u * 600u, key);
            bool found = false;
            void *val = NULL;
            size_t vl = 0;
            s = stm_btree_engine_lookup_concurrent(eng, me, key, 4,
                                                   &found, &val, &vl);
            free(val);
        } else {
            reuse_scan r = { .in_order = true };
            uint8_t lo[4], hi[4];
            be32_key(0u, lo);
            be32_key(UINT32_MAX, hi);
            s = stm_btree_engine_scan_range_concurrent(eng, me, lo, 4,
                                                       hi, 4,
                                                       reuse_scan_cb, &r);
        }
        stm_ebr_exit(me);
        stm_btree_engine_set_heal_hook_for_test(NULL, NULL);
        STM_ASSERT_TRUE(h.fired);
        STM_ASSERT_EQ((long long)h.scribbled, 1ll);
        STM_ASSERT_EQ(heals, 0);
        STM_ASSERT_EQ(s, STM_ECORRUPT);

        stm_btree_engine_destroy(eng);
        for (int i = 0; i < 8 && stm_ebr_pending_retires() > 0; i++)
            (void)stm_ebr_try_advance();
        memstore_destroy(&ms);
    }
    stm_ebr_thread_free(me);
}

/* On the legacy arm (no concurrent write ever latched the engine) a commit
 * rewrites the tree in place and republishes the same root, and its
 * finalize must still bump the count: a descent already reading a
 * superseded leaf's paddr gets the reused bytes. The hook's updates are
 * serial, so the engine stays unlatched. */
STM_TEST(engine_legacy_lookup_survives_a_reused_node) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint32_t height = 0;
    stm_btree_engine *eng = reuse_cold_engine(&ms, &cx, &height);
    STM_ASSERT_TRUE(eng != NULL);
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }
    STM_ASSERT_TRUE(height >= 2u);

    reuse_hook h = { .eng = eng, .ms = &ms, .me = me, .commit = true,
                     .serial = true };
    ms.hook = reuse_hook_fire;
    ms.hook_arg = &h;
    int heals = 0;
    stm_btree_engine_set_heal_hook_for_test(heal_count_hook, &heals);
    uint8_t key[4];
    be32_key(2u * 600u, key);
    bool found = false;
    void *val = NULL;
    size_t vl = 0;
    stm_ebr_enter(me);
    stm_status s = stm_btree_engine_lookup_concurrent(eng, me, key, 4,
                                                      &found, &val, &vl);
    stm_ebr_exit(me);
    stm_btree_engine_set_heal_hook_for_test(NULL, NULL);

    STM_ASSERT_TRUE(h.fired);
    STM_ASSERT_OK(h.rc);
    STM_ASSERT_TRUE(h.scribbled > 0u);
    STM_ASSERT_FALSE(atomic_load(&eng->concurrent_regime));
    STM_ASSERT_TRUE(heals >= 1);
    STM_ASSERT_OK(s);
    STM_ASSERT_TRUE(found);
    STM_ASSERT_TRUE(vl == 1 && ((const char *)val)[0] == 'a');
    free(val);

    stm_btree_engine_destroy(eng);
    for (int i = 0; i < 8 && stm_ebr_pending_retires() > 0; i++)
        (void)stm_ebr_try_advance();
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* A wait-free descent that finds no published root must not wait on
 * commit_mu while pinned: a commit flush warms the root itself and then
 * keeps the lock through its writes and the pool's reserve, which may be
 * waiting for that very pin. The hook parks the descent after it saw no
 * root. The test warms the root with a serial lookup, takes commit_mu,
 * withdraws the root and lets the descent go, then publishes the root
 * again under the lock, as the flush's own load_root does: the descent
 * must keep looking (one look and then a blocking lock would hang here)
 * and finish while the lock is still held. */
typedef struct {
    stm_btree_engine *eng;
    stm_ebr_thread   *me;
    atomic_int        at_hook;
    atomic_int        go;
    atomic_int        done;
    stm_status        rc;
    bool              found;
} cold_root_park;

static void cold_root_park_hook(stm_btree_engine *eng, void *arg)
{
    cold_root_park *p = arg;
    if (eng != p->eng || atomic_exchange(&p->at_hook, 1) != 0) return;
    for (int i = 0; i < 10000 && !atomic_load(&p->go); i++) usleep(1000);
}

static void *cold_root_reader(void *arg)
{
    cold_root_park *p = arg;
    p->me = stm_ebr_register();
    if (!p->me) {
        p->rc = STM_ENOMEM;
        atomic_store(&p->at_hook, 1);
        atomic_store(&p->done, 1);
        return NULL;
    }
    uint8_t key[4];
    be32_key(2u * 7u, key);
    void  *v  = NULL;
    size_t vl = 0;
    stm_ebr_enter(p->me);
    p->rc = stm_btree_engine_lookup_concurrent(p->eng, p->me, key, 4,
                                               &p->found, &v, &vl);
    stm_ebr_exit(p->me);
    free(v);
    atomic_store(&p->done, 1);
    return NULL;
}

STM_TEST(engine_cold_concurrent_root_never_waits_on_commit_mu) {
    STM_ASSERT_OK(stm_ebr_init());
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint32_t height = 0;
    stm_btree_engine *eng = reuse_cold_engine(&ms, &cx, &height);
    STM_ASSERT_TRUE(eng != NULL);
    if (!eng) { memstore_destroy(&ms); return; }

    cold_root_park p = { .eng = eng };
    atomic_init(&p.at_hook, 0);
    atomic_init(&p.go, 0);
    atomic_init(&p.done, 0);
    stm_btree_engine_set_cold_root_hook_for_test(cold_root_park_hook, &p);
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, cold_root_reader, &p), 0);
    for (int i = 0; i < 5000 && !atomic_load(&p.at_hook); i++) usleep(1000);
    bool parked = atomic_load(&p.at_hook) != 0 && !atomic_load(&p.done);

    uint8_t key[4];
    be32_key(0u, key);
    bool   sf = false;
    void  *sv = NULL;
    size_t svl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, 4, &sf, &sv, &svl));
    free(sv);
    eng_node *warm = atomic_load_explicit(&eng->mvcc_root,
                                          memory_order_acquire);
    bool published = warm != NULL;

    pthread_mutex_lock(&eng->commit_mu);
    atomic_store_explicit(&eng->mvcc_root, NULL, memory_order_release);
    atomic_store(&p.go, 1);
    usleep(50000);
    bool waited_unpublished = !atomic_load(&p.done);
    atomic_store_explicit(&eng->mvcc_root, warm, memory_order_release);
    for (int i = 0; i < 1000 && !atomic_load(&p.done); i++) usleep(1000);
    bool done_under_lock = atomic_load(&p.done) != 0;
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_join(th, NULL);
    stm_btree_engine_set_cold_root_hook_for_test(NULL, NULL);

    STM_ASSERT_TRUE(parked);
    STM_ASSERT_TRUE(sf);
    STM_ASSERT_TRUE(published);
    STM_ASSERT_TRUE(waited_unpublished);
    STM_ASSERT_TRUE(done_under_lock);
    STM_ASSERT_OK(p.rc);
    STM_ASSERT_TRUE(p.found);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    if (p.me) stm_ebr_thread_free(p.me);
}

/* A mini that supersedes the node a wait-free scan is walking tombstones
 * that node's slots; the scan goes again from the new root after its last
 * delivered key instead of failing with STM_EBUSY. The callback lands the
 * mini (the R177 F1 shape: a depth-3 tree, inserts below every pivot so
 * the flush COWs child 0) while the scan is in child 0's first leaf. */
typedef struct {
    stm_btree_engine *eng;
    stm_ebr_thread   *me;
    eng_node         *c0;
    uint32_t          seen;
    bool              in_order;
    bool              replaced;
    stm_status        rc;
    char              last[16];
    uint32_t          starts;
} tomb_scan;

static void tomb_scan_again(void *ctx)
{
    tomb_scan *t = ctx;
    t->starts++;
    t->seen = 0;
}

static int tomb_scan_cb(const void *key, size_t key_len,
                        const void *val, size_t val_len, void *ctx)
{
    (void)val; (void)val_len;
    tomb_scan *t = ctx;
    if (key_len != 12u) { t->in_order = false; return 1; }
    if (t->seen && memcmp(key, t->last, 12u) <= 0) t->in_order = false;
    memcpy(t->last, key, 12u);
    if (++t->seen == 5u && !t->replaced) {
        char big[300];
        memset(big, 'T', sizeof big);
        for (uint32_t i = 0; i < 40u && t->rc == STM_OK; i++) {
            char k[32];
            int kl = snprintf(k, sizeof k, "a-%010u", i);
            t->rc = stm_btree_engine_insert_concurrent(t->eng, t->me,
                                                       k, (size_t)kl,
                                                       big, sizeof big);
        }
        t->replaced = t->eng->root->children[0].mem != t->c0;
    }
    return 0;
}

static void scan_past_a_tombstone(bool moment)
{
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }

    char big[300];
    memset(big, 'T', sizeof big);
    /* Descending keys leave the leaves half full, so the tree is tall. */
    for (uint32_t i = 0; i < 6500u; i++) {
        char k[32];
        int kl = snprintf(k, sizeof k, "d3-key-%05u", 6499u - i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, k, (size_t)kl,
                                              big, sizeof big));
    }
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_FALSE(eng->root->is_leaf);
    eng_node *c0 = eng->root->children[0].mem;
    STM_ASSERT_TRUE(c0 != NULL && !c0->is_leaf);   /* depth 3 */

    tomb_scan ts = { .eng = eng, .me = me, .c0 = c0, .in_order = true };
    int heals = 0, resumes = 0;
    stm_btree_engine_set_heal_hook_for_test(heal_count_hook, &heals);
    stm_btree_engine_set_resume_hook_for_test(resume_count_hook, &resumes);
    stm_ebr_enter(me);
    stm_status s = moment
        ? stm_btree_engine_scan_moment_or_trylock(eng, me, "a", 1, "d3-key-99999",
                                                  12, tomb_scan_cb,
                                                  tomb_scan_again, &ts)
        : stm_btree_engine_scan_range_concurrent(eng, me, "a", 1, "d3-key-99999",
                                                 12, tomb_scan_cb, &ts);
    stm_ebr_exit(me);
    stm_btree_engine_set_resume_hook_for_test(NULL, NULL);
    stm_btree_engine_set_heal_hook_for_test(NULL, NULL);

    STM_ASSERT_OK(ts.rc);
    STM_ASSERT_TRUE(ts.replaced);
    STM_ASSERT_OK(s);
    STM_ASSERT_TRUE(ts.in_order);
    STM_ASSERT_EQ(ts.seen, moment ? 6540u : 6500u);
    STM_ASSERT_EQ(ts.starts, moment ? (uint32_t)resumes + 1u : 0u);
    STM_ASSERT_TRUE(resumes >= 1);
    STM_ASSERT_EQ(heals, 0);

    stm_btree_engine_destroy(eng);
    for (int i = 0; i < 8 && stm_ebr_pending_retires() > 0; i++)
        (void)stm_ebr_try_advance();
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

STM_TEST(engine_scan_concurrent_resumes_past_a_mid_walk_tombstone) {
    scan_past_a_tombstone(false);
}

/* The forty keys the callback put in stand below all it had been given: a scan
 * that goes on misses them, one of one moment starts over and has them all. */
STM_TEST(engine_scan_moment_starts_over_at_a_mid_walk_tombstone) {
    scan_past_a_tombstone(true);
}

/* A serial op that meets an open commit window waits for the finalize or
 * abort that closes it, then answers from the tree the close left. The
 * bound is set long, so a close that wakes nobody shows as a wait to the
 * bound rather than as a pass. */
static uint64_t window_mono_ns(void)
{
    struct timespec ts = { 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void window_wait_count_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    atomic_fetch_add((atomic_int *)arg, 1);
}

static int window_count_cb(const void *key, size_t key_len,
                           const void *value, size_t value_len, void *ctx)
{
    (void)key; (void)key_len; (void)value; (void)value_len;
    (*(uint64_t *)ctx)++;
    return 0;
}

typedef struct {
    stm_btree_engine *eng;
    bool              scan;
    bool              insert;      /* a serial write of key 5 instead */
    stm_status        rc;
    bool              found;
    uint64_t          seen;
    uint64_t          done_ns;
} window_op;

static void *window_op_thread(void *arg)
{
    window_op *w = arg;
    if (w->insert) {
        uint8_t key[4];
        be32_key(5u, key);
        w->rc = stm_btree_engine_insert(w->eng, key, 4, "w", 1);
    } else if (w->scan) {
        uint8_t lo[4], hi[4];
        be32_key(0u, lo);
        be32_key(UINT32_MAX, hi);
        w->rc = stm_btree_engine_scan_range(w->eng, lo, 4, hi, 4,
                                            window_count_cb, &w->seen);
    } else {
        uint8_t key[4];
        be32_key(1u, key);
        void *v = NULL;
        size_t vl = 0;
        w->rc = stm_btree_engine_lookup(w->eng, key, 4, &w->found, &v, &vl);
        free(v);
    }
    w->done_ns = window_mono_ns();
    return NULL;
}

/* A serial read in the window goes on at once and sees the tree as the
 * flush left it (key 1 is there, whichever arm); a serial write parks until
 * the window closes, then runs (a latched engine refuses it then). */
static void serial_ops_meet_the_window(bool latched, bool finalize, bool scan)
{
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;

    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }
    for (uint32_t i = 0; i < 64; i++) {
        uint8_t key[4];
        be32_key(2u * i, key);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, "a", 1));
    }
    uint64_t rp1 = 0;
    uint8_t  rc1[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp1, rc1));

    uint8_t ck[4];
    be32_key(1u, ck);
    if (latched) {
        stm_ebr_enter(me);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, ck, 4,
                                                         "b", 1));
        stm_ebr_exit(me);
    } else {
        STM_ASSERT_OK(stm_btree_engine_insert(eng, ck, 4, "b", 1));
    }
    uint64_t rp = 0, rg = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &rp, &rg, rc));

    atomic_int waits;
    atomic_init(&waits, 0);
    stm_btree_engine_set_window_wait_hook_for_test(window_wait_count_hook,
                                                   &waits);
    stm_btree_engine_set_window_wait_for_test(60ull * 1000000000ull);

    window_op r = { .eng = eng, .scan = scan };
    (void)window_op_thread(&r);
    int read_waits = atomic_load(&waits);

    window_op w = { .eng = eng, .insert = true };
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, window_op_thread, &w), 0);
    for (int i = 0; i < 5000 && atomic_load(&waits) == 0; i++) usleep(1000);
    bool parked = atomic_load(&waits) != 0;
    uint64_t closed_ns = window_mono_ns();
    STM_ASSERT_OK(finalize ? stm_btree_engine_commit_finalize(eng)
                           : stm_btree_engine_commit_abort(eng));
    pthread_join(t, NULL);
    stm_btree_engine_set_window_wait_hook_for_test(NULL, NULL);
    stm_btree_engine_set_window_wait_for_test(0);

    STM_ASSERT_OK(r.rc);
    STM_ASSERT_EQ(read_waits, 0);
    if (scan) STM_ASSERT_EQ(r.seen, (uint64_t)65);
    else      STM_ASSERT_TRUE(r.found);
    STM_ASSERT_TRUE(parked);
    STM_ASSERT_ERR(w.rc, latched ? STM_ENOTSUPPORTED : STM_OK);
    STM_ASSERT_TRUE(w.done_ns >= closed_ns);
    STM_ASSERT_TRUE(w.done_ns - closed_ns < 10ull * 1000000000ull);
    /* After the window: a legacy abort dropped the uncommitted insert with
     * the in-memory tree; a clone abort leaves its delta live. */
    bool kept = finalize || latched;
    window_op after = { .eng = eng, .scan = scan };
    (void)window_op_thread(&after);
    STM_ASSERT_OK(after.rc);
    if (scan) STM_ASSERT_EQ(after.seen, (uint64_t)(kept ? 65 : 64) +
                                        (latched ? 0u : 1u));
    else      STM_ASSERT_TRUE(after.found == kept);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

STM_TEST(engine_serial_scan_reads_through_a_clone_finalize_window) {
    serial_ops_meet_the_window(true, true, true);
}

STM_TEST(engine_serial_lookup_reads_through_a_clone_abort_window) {
    serial_ops_meet_the_window(true, false, false);
}

STM_TEST(engine_serial_lookup_reads_through_a_legacy_finalize_window) {
    serial_ops_meet_the_window(false, true, false);
}

STM_TEST(engine_serial_scan_reads_through_a_legacy_abort_window) {
    serial_ops_meet_the_window(false, false, true);
}

/* A window that outlasts the bound still answers STM_EBUSY to the serial
 * writes, and only once the wait has run out; the serial reads go on at
 * once, and outside a window nothing waits. */
STM_TEST(engine_serial_writes_refuse_a_window_that_outlasts_the_wait) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    if (!eng) { memstore_destroy(&ms); return; }
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "alpha", 5, "one", 3));

    atomic_int waits;
    atomic_init(&waits, 0);
    stm_btree_engine_set_window_wait_hook_for_test(window_wait_count_hook,
                                                   &waits);
    const uint64_t bound = 20ull * 1000000ull;
    stm_btree_engine_set_window_wait_for_test(bound);

    bool found = false;
    void *val = NULL;
    size_t vlen = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "alpha", 5, &found, &val,
                                          &vlen));
    free(val);
    val = NULL;
    STM_ASSERT_TRUE(found);
    STM_ASSERT_EQ(atomic_load(&waits), 0);

    uint64_t cp = 0;
    uint8_t  cc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &cp, cc));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "gamma", 5, "three", 5));
    uint64_t fp = 0, fg = 0;
    uint8_t  fc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &fp, &fg, fc));

    uint64_t n = 0;
    stm_btree_engine_stats st;
    for (int op = 0; op < 6; op++) {
        int before = atomic_load(&waits);
        uint64_t t0 = window_mono_ns();
        stm_status s;
        switch (op) {
        case 0:
            s = stm_btree_engine_insert(eng, "beta", 4, "two", 3);
            break;
        case 1:
            s = stm_btree_engine_lookup(eng, "alpha", 5, &found, &val, &vlen);
            break;
        case 2:
            s = stm_btree_engine_delete(eng, "alpha", 5, &found);
            break;
        case 3:
            s = stm_btree_engine_scan(eng, window_count_cb, &n);
            break;
        case 4:
            s = stm_btree_engine_scan_range(eng, "a", 1, "z", 1,
                                            window_count_cb, &n);
            break;
        default:
            s = stm_btree_engine_stats_get(eng, &st);
            break;
        }
        uint64_t waited = window_mono_ns() - t0;
        if (op == 0 || op == 2) {
            STM_ASSERT_ERR(s, STM_EBUSY);
            STM_ASSERT_TRUE(waited >= bound);
            STM_ASSERT_TRUE(waited < 100u * bound);
            STM_ASSERT_TRUE(atomic_load(&waits) > before);
        } else {
            STM_ASSERT_OK(s);
            STM_ASSERT_EQ(atomic_load(&waits), before);
        }
        if (op == 1) {
            STM_ASSERT_TRUE(found);
            STM_ASSERT_TRUE(val && vlen == 3 && memcmp(val, "one", 3) == 0);
            free(val);
            val = NULL;
        }
    }
    STM_ASSERT_EQ(n, (uint64_t)4);           /* alpha and gamma, twice */
    STM_ASSERT_EQ(st.n_keys, (uint64_t)2);
    stm_btree_engine_set_window_wait_hook_for_test(NULL, NULL);
    stm_btree_engine_set_window_wait_for_test(0);

    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, "alpha", 5, &found, &val,
                                          &vlen));
    free(val);
    STM_ASSERT_TRUE(found);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* Fails each clone finalize of the engine `arg` names. */
static stm_status finalize_fail_hook(stm_btree_engine *eng, void *arg)
{
    return eng == (stm_btree_engine *)arg ? STM_ENOMEM : STM_OK;
}

/* A latched engine (so commits take the clone arm) holding 64 even keys,
 * committed at gen 1, plus key 1 written concurrently since. */
static stm_btree_engine *failed_finalize_engine(memstore *ms,
                                                stm_btree_crypt_ctx *cx,
                                                stm_ebr_thread *me,
                                                uint64_t *out_rp1)
{
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, ms, cx, 0, &eng));
    if (!eng) return NULL;
    for (uint32_t i = 0; i < 64; i++) {
        uint8_t key[4];
        be32_key(2u * i, key);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 4, "a", 1));
    }
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, out_rp1, rc));
    uint8_t ck[4];
    be32_key(1u, ck);
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, ck, 4, "b", 1));
    stm_ebr_exit(me);
    return eng;
}

/* A window whose finalize failed has nothing to close it: a serial write
 * already waiting leaves when the failure broadcasts, and a new one
 * refuses without waiting at all, while the serial reads go on. The
 * failure lost nothing, a retried finalize closes the window, and the
 * next window is waited out again. */
STM_TEST(engine_serial_writes_refuse_a_failed_finalize_window_at_once) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp1 = 0;
    stm_btree_engine *eng = failed_finalize_engine(&ms, &cx, me, &rp1);
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }
    /* A finalize with no window open fails without marking the next one. */
    STM_ASSERT_ERR(stm_btree_engine_commit_finalize(eng), STM_EINVAL);
    uint64_t rp = 0, rg = 0;
    uint8_t  rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &rp, &rg, rc));

    atomic_int waits;
    atomic_init(&waits, 0);
    stm_btree_engine_set_window_wait_hook_for_test(window_wait_count_hook,
                                                   &waits);
    stm_btree_engine_set_window_wait_for_test(20ull * 1000000000ull);

    window_op w = { .eng = eng, .insert = true };
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, window_op_thread, &w), 0);
    for (int i = 0; i < 5000 && atomic_load(&waits) == 0; i++) usleep(1000);
    bool parked = atomic_load(&waits) != 0;
    stm_btree_engine_set_finalize_hook_for_test(finalize_fail_hook, eng);
    uint64_t failed_ns = window_mono_ns();
    STM_ASSERT_ERR(stm_btree_engine_commit_finalize(eng), STM_ENOMEM);
    pthread_join(t, NULL);
    STM_ASSERT_TRUE(parked);
    STM_ASSERT_ERR(w.rc, STM_EBUSY);
    STM_ASSERT_TRUE(w.done_ns >= failed_ns);
    STM_ASSERT_TRUE(w.done_ns - failed_ns < 10ull * 1000000000ull);

    uint8_t ck[4];
    be32_key(1u, ck);
    bool found = false;
    void *v = NULL;
    size_t vl = 0;
    int before = atomic_load(&waits);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, ck, 4, &found, &v, &vl));
    STM_ASSERT_TRUE(found);
    free(v);
    v = NULL;
    found = false;
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, ck, 4, "c", 1), STM_EBUSY);
    STM_ASSERT_EQ(atomic_load(&waits), before);
    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_ERR(stm_btree_engine_get_root(eng, &gp, &gg, gc), STM_EBUSY);
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, ck, 4, &found,
                                                     &v, &vl));
    stm_ebr_exit(me);
    STM_ASSERT_TRUE(found);
    free(v);
    v = NULL;

    stm_btree_engine_set_finalize_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, rp);
    found = false;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, ck, 4, &found, &v, &vl));
    free(v);
    v = NULL;
    STM_ASSERT_TRUE(found);

    be32_key(3u, ck);
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, ck, 4, "c", 1));
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 3, &rp, &rg, rc));
    atomic_store(&waits, 0);
    window_op w2 = { .eng = eng, .insert = true };
    STM_ASSERT_EQ(pthread_create(&t, NULL, window_op_thread, &w2), 0);
    for (int i = 0; i < 5000 && atomic_load(&waits) == 0; i++) usleep(1000);
    bool parked2 = atomic_load(&waits) != 0;
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    pthread_join(t, NULL);
    stm_btree_engine_set_window_wait_hook_for_test(NULL, NULL);
    stm_btree_engine_set_window_wait_for_test(0);
    STM_ASSERT_TRUE(parked2);
    STM_ASSERT_ERR(w2.rc, STM_ENOTSUPPORTED);   /* latched: after the wait */
    window_op r2 = { .eng = eng, .scan = true };
    (void)window_op_thread(&r2);
    STM_ASSERT_OK(r2.rc);
    STM_ASSERT_EQ(r2.seen, (uint64_t)66);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* A one-shot commit whose finalize fails aborts its flush: no window is
 * left, the durable root is still the previous commit's, the concurrent
 * write survives, and the same gen commits on the next try. */
STM_TEST(engine_one_shot_commit_aborts_a_failed_finalize) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    if (!me) return;
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp1 = 0;
    stm_btree_engine *eng = failed_finalize_engine(&ms, &cx, me, &rp1);
    if (!eng) { memstore_destroy(&ms); stm_ebr_thread_free(me); return; }

    stm_btree_engine_set_finalize_hook_for_test(finalize_fail_hook, eng);
    uint64_t rp = 0;
    uint8_t  rc[32];
    STM_ASSERT_ERR(stm_btree_engine_commit(eng, 2, &rp, rc), STM_ENOMEM);
    stm_btree_engine_set_finalize_hook_for_test(NULL, NULL);

    uint64_t gp = 0, gg = 0;
    uint8_t  gc[32];
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, rp1);
    uint8_t ck[4];
    be32_key(1u, ck);
    bool found = false;
    void *v = NULL;
    size_t vl = 0;
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, ck, 4, &found, &v, &vl));
    free(v);
    STM_ASSERT_TRUE(found);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
    STM_ASSERT_EQ(gp, rp);
    STM_ASSERT_TRUE(rp != rp1);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* The commit bound holds against a tree built to hand its buffered debt
 * down: 256-byte keys (the smallest internal fanout), large values first
 * so the tree is three levels deep within a small test, then small
 * messages, single-insert commits, deletes and spilled values. Rounds
 * 30-79 commit the way an older pool did, leaving messages buffered at
 * rest; round 80 reopens on that tree, commits once with nothing written
 * (the messages stay at rest and nothing is written), then writes one
 * message, and that commit drains the tree; every later commit leaves
 * nothing buffered.
 * Each commit reserves no more than the bound read just before it, and
 * the debt kept across commits equals a fresh walk; every tenth commit
 * the engine is reopened from its root, as a remount does. */
static uint32_t bnd_rng(uint32_t *x)
{
    *x ^= *x << 13; *x ^= *x >> 17; *x ^= *x << 5;
    return *x;
}

static void bnd_key(char key[256], uint32_t id)
{
    memset(key, 'k', 256);
    char head[16];
    snprintf(head, sizeof head, "%08x", id);
    memcpy(key, head, 8);
}

STM_TEST(engine_commit_bound_holds_under_buffered_debt) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    static uint8_t val[6000];
    memset(val, 'v', sizeof val);
    char key[256];
    uint32_t rng = 0x2545F491u;
    uint64_t gen = 1, worst_actual = 0, worst_bound = 0, max_msgs = 0;
    uint64_t max_internal = 0, walks = 0, drain_actual = 0, drain_bound = 0;
    uint64_t max_height = 0;
    for (uint32_t round = 0; round < 130u; round++) {
        uint32_t batch;
        size_t vlen;
        if (round < 30u)          { batch = 50u; vlen = 1500u; }
        else if (round == 80u)    { batch = 1u;  vlen = 16u; }
        else if (round % 3u == 0) { batch = 1u;  vlen = 16u; }
        else                      { batch = 1u + bnd_rng(&rng) % 120u; vlen = 16u; }
        bool old_rule = round >= 30u && round < 80u;
        if (round == 80u) {
            stm_btree_engine_debt d0, d1;
            STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d0));
            STM_ASSERT_EQ(d0.n_put + d0.n_del, 0u);
            STM_ASSERT_TRUE(d0.msgs >= 20u);   /* at rest, not in memory */
            uint64_t gp = 0, gg = 0, ip = 0;
            uint8_t gc[32], ic[32];
            STM_ASSERT_OK(stm_btree_engine_get_root(eng, &gp, &gg, gc));
            size_t b0 = ms.n;
            STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &ip, ic));
            STM_ASSERT_EQ((uint64_t)ms.n, (uint64_t)b0);
            STM_ASSERT_EQ(ip, gp);
            STM_ASSERT_TRUE(memcmp(ic, gc, sizeof gc) == 0);
            STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d1));
            STM_ASSERT_EQ(d1.msgs, d0.msgs);
            STM_ASSERT_EQ(d1.internal, d0.internal);
            STM_ASSERT_EQ(d1.leaves, d0.leaves);
        }
        stm_btree_engine_set_partial_flush_for_test(old_rule);
        stm_ebr_enter(me);
        for (uint32_t i = 0; i < batch; i++) {
            bnd_key(key, bnd_rng(&rng) % 4000u);
            uint32_t pick = bnd_rng(&rng) % 20u;
            if (round >= 30u && pick == 0)
                STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key, 256));
            else
                STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 256,
                    val, (round >= 30u && pick == 1) ? 6000u : vlen));
        }
        stm_ebr_exit(me);

        stm_btree_engine_debt d;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        uint64_t bound = stm_btree_engine_commit_bound(&d, NULL);
        stm_btree_engine_debt pred;
        stm_btree_engine_debt_after(&d, NULL, &pred);
        if (round == 80u) {
            STM_ASSERT_EQ(d.n_put + d.n_del, 1u);
            STM_ASSERT_TRUE(d.msgs >= 20u);
        }
        size_t before = ms.n;
        uint64_t rp = 0; uint8_t rc[32];
        STM_ASSERT_OK(stm_btree_engine_commit(eng, gen, &rp, rc));
        stm_btree_engine_set_partial_flush_for_test(false);
        uint64_t actual = (uint64_t)(ms.n - before);
        STM_ASSERT_TRUE(actual <= bound);
        if (bound && (worst_bound == 0 ||
                      actual * worst_bound > worst_actual * bound)) {
            worst_actual = actual; worst_bound = bound;
        }
        if (round == 80u) {
            STM_ASSERT_TRUE(actual >= 3u);     /* the drain wrote paths */
            drain_actual = actual;
            drain_bound = bound;
        }

        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_EQ(d.n_put + d.n_del, 0u);
        STM_ASSERT_TRUE(d.height >= 1u && d.height <= pred.height);
        STM_ASSERT_TRUE(d.internal <= pred.internal);
        STM_ASSERT_TRUE(d.leaves <= pred.leaves);
        if (d.height > max_height) max_height = d.height;
        if (!old_rule) {
            STM_ASSERT_EQ(d.msgs, 0u);
            STM_ASSERT_EQ(d.msg_puts, 0u);
            STM_ASSERT_EQ(d.msg_put_bytes, 0u);
        }
        if (d.msgs > max_msgs) max_msgs = d.msgs;
        if (d.internal > max_internal) max_internal = d.internal;
        if (round % 10u == 9u) {
            stm_btree_engine *e2 = NULL;
            STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                                rp, gen, rc, &e2));
            stm_btree_engine_debt w;
            STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &w));
            STM_ASSERT_EQ(w.internal, d.internal);
            STM_ASSERT_EQ(w.leaves, d.leaves);
            STM_ASSERT_EQ(w.height, d.height);
            STM_ASSERT_EQ(w.msgs, d.msgs);
            STM_ASSERT_EQ(w.msg_puts, d.msg_puts);
            STM_ASSERT_EQ(w.msg_put_bytes, d.msg_put_bytes);
            /* Carry on in the reopened engine, so later commits rewrite
             * nodes it decoded rather than nodes it built. */
            stm_btree_engine_destroy(eng);
            eng = e2;
            walks++;
        }
        gen++;
    }
    /* The shape the bound is about was reached: internal levels with
     * messages buffered at rest. */
    STM_ASSERT_TRUE(max_internal >= 3u);
    STM_ASSERT_TRUE(max_height >= 3u);
    STM_ASSERT_TRUE(max_msgs >= 20u);
    STM_ASSERT_EQ(walks, 13u);
    fprintf(stderr, "    bound: worst commit %llu of %llu; %llu internal, "
            "%llu buffered at most; the draining commit %llu of %llu\n",
            (unsigned long long)worst_actual,
            (unsigned long long)worst_bound, (unsigned long long)max_internal,
            (unsigned long long)max_msgs, (unsigned long long)drain_actual,
            (unsigned long long)drain_bound);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* An older pool's tree keeps messages buffered at rest, some below the
 * root where a reopened engine holds nothing in memory. A commit with
 * nothing written leaves them there, writing nothing and keeping the
 * triple; the first commit that writes the tree loads them and drains
 * every one: the debt and a fresh walk then read nothing buffered, and
 * every key reads back its newest value. */
enum { OLD_NK = 3000u };

static void older_tree(memstore *ms, const stm_btree_crypt_ctx *cx,
                       stm_ebr_thread *me, uint32_t ver[OLD_NK],
                       uint64_t *gen, uint64_t *rp, uint64_t *rg,
                       uint8_t rc[32])
{
    static uint8_t big[1500];
    memset(big, 'b', sizeof big);
    memset(ver, 0, OLD_NK * sizeof *ver);
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, ms, cx, 0, &eng));
    char key[256];
    *gen = 1;
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < OLD_NK; i++) {
        bnd_key(key, i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 256,
                                                         big, sizeof big));
        if (i % 500u == 499u) {
            stm_ebr_exit(me);
            STM_ASSERT_OK(stm_btree_engine_commit(eng, (*gen)++, rp, rc));
            stm_ebr_enter(me);
        }
    }
    stm_ebr_exit(me);

    /* Small overwrites committed the old way: the root's buffer spills
     * into the level below and stays there. */
    stm_btree_engine_set_partial_flush_for_test(true);
    uint32_t rng = 0x9E3779B9u;
    for (uint32_t round = 0; round < 12u; round++) {
        stm_ebr_enter(me);
        for (uint32_t j = 0; j < 150u; j++) {
            uint32_t id = bnd_rng(&rng) % OLD_NK;
            char v[16];
            ver[id]++;
            snprintf(v, sizeof v, "v%08x", ver[id]);
            bnd_key(key, id);
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 256,
                                                             v, 9));
        }
        stm_ebr_exit(me);
        STM_ASSERT_OK(stm_btree_engine_commit(eng, (*gen)++, rp, rc));
    }
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, rp, rg, rc));
    stm_btree_engine_destroy(eng);
}

static void older_tree_drains(bool idle_first)
{
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    static uint32_t ver[OLD_NK];
    uint64_t gen = 0, rp = 0, rg = 0;
    uint8_t rc[32];
    older_tree(&ms, &cx, me, ver, &gen, &rp, &rg, rc);

    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &eng));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.internal >= 3u);
    STM_ASSERT_EQ(d.n_put + d.n_del, 0u);
    /* A wait-free read brings in the root alone; it holds fewer
     * messages than the tree does, so some sit in nodes not read. */
    char key[256];
    bnd_key(key, 0);
    bool found = false; void *v = NULL; size_t vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, key, 256,
                                                     &found, &v, &vl));
    free(v);
    stm_ebr_exit(me);
    STM_ASSERT_TRUE(eng->root != NULL);
    STM_ASSERT_TRUE(d.msgs > (uint64_t)eng->root->buf_count);
    if (idle_first) {
        uint64_t ip = 0, ig = 0;
        uint8_t ic[32];
        size_t b0 = ms.n;
        STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &ip, ic));
        STM_ASSERT_EQ((uint64_t)ms.n, (uint64_t)b0);
        STM_ASSERT_EQ(ip, rp);
        STM_ASSERT_OK(stm_btree_engine_get_root(eng, &ip, &ig, ic));
        STM_ASSERT_EQ(ip, rp);
        STM_ASSERT_EQ(ig, rg);
        STM_ASSERT_TRUE(memcmp(ic, rc, sizeof ic) == 0);
        stm_btree_engine_destroy(eng);
        eng = NULL;
        /* Opened again, as a remount does: still at rest. */
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                            rp, rg, rc, &eng));
        stm_btree_engine_debt k;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &k));
        STM_ASSERT_EQ(k.msgs, d.msgs);
        STM_ASSERT_EQ(k.msg_puts, d.msg_puts);
        STM_ASSERT_EQ(k.internal, d.internal);
    }
    /* A delete of a key the tree lacks writes it. */
    stm_ebr_enter(me);
    bnd_key(key, OLD_NK + 7u);
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key, 256));
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    uint64_t bound = stm_btree_engine_commit_bound(&d, NULL);
    STM_ASSERT_TRUE(bound > 0u);

    size_t before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    uint64_t actual = (uint64_t)(ms.n - before);
    STM_ASSERT_TRUE(actual >= 3u);
    STM_ASSERT_TRUE(actual <= bound);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.msgs, 0u);
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &eng));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));   /* a fresh walk */
    STM_ASSERT_EQ(d.msgs, 0u);
    STM_ASSERT_EQ(d.msg_puts, 0u);
    STM_ASSERT_EQ(d.msg_put_bytes, 0u);
    for (uint32_t id = 0; id < OLD_NK; id++) {
        bnd_key(key, id);
        found = false; v = NULL; vl = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, 256, &found, &v, &vl));
        STM_ASSERT_TRUE(found);
        if (ver[id] == 0) {
            STM_ASSERT_EQ((long long)vl, 1500LL);
        } else {
            char want[16];
            snprintf(want, sizeof want, "v%08x", ver[id]);
            STM_ASSERT_EQ((long long)vl, 9LL);
            STM_ASSERT_TRUE(memcmp(v, want, 9) == 0);
        }
        free(v);
    }
    fprintf(stderr, "    older tree (%s): %llu internal, the drain wrote "
            "%llu of bound %llu\n",
            idle_first ? "an idle commit first" : "written at once",
            (unsigned long long)d.internal, (unsigned long long)actual,
            (unsigned long long)bound);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

STM_TEST(engine_commit_drains_an_older_trees_buffers_in_a_clone) {
    older_tree_drains(false);
}

STM_TEST(engine_an_older_tree_nobody_writes_keeps_its_buffers_at_rest) {
    older_tree_drains(true);
}

/* A writer whose delta is on the chain but not yet in the totals a commit
 * reads before its head: the commit consumes the delta, and the bound
 * read after the head must count it (the oracle aborts the test when
 * not). Its count lands after, so the next commit counts it again. */
typedef struct {
    _Atomic(uint32_t) in_hook, release;
} uncounted_gate;

static void uncounted_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    uncounted_gate *g = arg;
    atomic_store_explicit(&g->in_hook, 1u, memory_order_release);
    while (!atomic_load_explicit(&g->release, memory_order_acquire))
        sched_yield();
}

typedef struct {
    stm_btree_engine *eng;
    stm_status        rc;
} uncounted_writer_ctx;

static void *uncounted_writer(void *arg)
{
    uncounted_writer_ctx *w = arg;
    stm_ebr_thread *t = stm_ebr_register();
    if (!t) { w->rc = STM_ENOMEM; return NULL; }
    stm_ebr_enter(t);
    w->rc = stm_btree_engine_insert_concurrent(w->eng, t, "late-key", 8,
                                               "late-val", 8);
    stm_ebr_exit(t);
    stm_ebr_thread_free(t);
    return NULL;
}

STM_TEST(engine_commit_bound_counts_a_delta_its_writer_has_not_counted) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    be9_build_tree(eng, 1000u, 1);
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "latch", 5,
                                                     "x", 1));
    stm_ebr_exit(me);
    uint64_t rp = 0, rg = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));

    uncounted_gate g = { 0 };
    uncounted_writer_ctx w = { .eng = eng, .rc = STM_EINVAL };
    stm_btree_engine_set_prepend_hook_for_test(uncounted_hook, &g);
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, uncounted_writer, &w), 0);
    while (!atomic_load_explicit(&g.in_hook, memory_order_acquire))
        sched_yield();

    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.n_put, 1u);             /* minted, not landed */
    size_t before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3, &rp, rc));
    STM_ASSERT_TRUE(ms.n - before >= 2u);    /* root and a leaf */

    atomic_store_explicit(&g.release, 1u, memory_order_release);
    pthread_join(th, NULL);
    stm_btree_engine_set_prepend_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(w.rc);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.n_put, 1u);             /* counted again, not lost */
    before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 4, &rp, rc));
    STM_ASSERT_EQ((long long)(ms.n - before), 0LL);

    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &eng));
    expect_value(eng, me, "late-key", "late-val");
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* Spilled values are reserves outside the node count: a commit taking
 * three 200 KB values writes one leaf and thirteen spill blocks each. */
STM_TEST(engine_commit_bound_counts_spilled_values) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    size_t vlen = 200u * 1024u;
    uint8_t *val = malloc(vlen);
    STM_ASSERT_TRUE(val != NULL);
    memset(val, 's', vlen);
    STM_ASSERT_EQ(stm_btree_engine_spill_blocks(3, vlen), 13u);
    STM_ASSERT_EQ(stm_btree_engine_spill_blocks(3, 100), 0u);
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "ka", 2, val, vlen));
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "kb", 2, val, vlen));
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, "kc", 2, val, vlen));
    stm_ebr_exit(me);

    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.spill, 39u);
    uint64_t bound = stm_btree_engine_commit_bound(&d, NULL);
    size_t before = ms.n;
    uint64_t rp = 0; uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    uint64_t actual = (uint64_t)(ms.n - before);
    STM_ASSERT_EQ(actual, 40u);
    STM_ASSERT_TRUE(actual <= bound);

    free(val);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* A run of inserts into one key range: the bound counts the leaves the
 * range covers, not one per message, and the leaf splits by the bytes
 * inserted, not one per insert -- the shape of a data write's extents.
 * Measured against the debt before the inserts, with the claim. */
static void rng_key(uint8_t key[9], uint8_t tag, uint64_t id)
{
    key[0] = tag;
    for (int i = 0; i < 8; i++) key[1 + i] = (uint8_t)(id >> (56 - 8 * i));
}

STM_TEST(engine_commit_bound_counts_a_ranged_claim_by_leaves_and_bytes) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    uint64_t n_leaves = 0;
    STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "a", 1, "z", 1, 100,
                                                   &n_leaves));
    STM_ASSERT_EQ(n_leaves, 1u);

    /* Many leaves spread over keys tagged 'a' and 'z'; nothing tagged 'm'. */
    static uint8_t val[108];
    memset(val, 'x', sizeof val);
    uint8_t key[9];
    uint32_t rng = 0x9E3779B9u;
    uint64_t gen = 1, rp = 0;
    uint8_t rc[32];
    for (uint32_t round = 0; round < 6u; round++) {
        stm_ebr_enter(me);
        for (uint32_t i = 0; i < 1500u; i++) {
            rng_key(key, (bnd_rng(&rng) & 1u) ? 'a' : 'z', bnd_rng(&rng));
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 9,
                                                             val, sizeof val));
        }
        stm_ebr_exit(me);
        STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    }
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.leaves >= 40u);
    STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "\x00", 1, "\xff", 1,
                                                   UINT64_MAX, &n_leaves));
    STM_ASSERT_EQ(n_leaves, d.leaves);
    STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "\x00", 1, "\xff", 1,
                                                   7, &n_leaves));
    STM_ASSERT_EQ(n_leaves, 7u);

    /* 3000 inserts tagged 'm' land between the two populations. */
    const uint64_t n = 3000u;
    uint8_t lo[9], hi[9];
    rng_key(lo, 'm', 0);
    rng_key(hi, 'm', n - 1u);
    uint64_t reach = 0;
    STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, lo, 9, hi, 9, n,
                                                   &reach));
    STM_ASSERT_TRUE(reach >= 1u && reach <= 2u);
    stm_btree_engine_claim c = {
        .puts = n, .put_bytes = n * stm_btree_engine_leaf_bytes(9, sizeof val),
        .reach = reach,
    };
    stm_btree_engine_claim c_flat = c;
    c_flat.reach = 0;
    uint64_t bound = stm_btree_engine_commit_bound(&d, &c);
    uint64_t flat  = stm_btree_engine_commit_bound(&d, &c_flat);

    stm_ebr_enter(me);
    for (uint64_t i = 0; i < n; i++) {
        rng_key(key, 'm', i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 9,
                                                         val, sizeof val));
    }
    stm_ebr_exit(me);
    stm_btree_engine_debt d2;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d2));
    STM_ASSERT_EQ(d2.n_put, n);
    STM_ASSERT_EQ(d2.n_put_bytes, c.put_bytes);
    size_t before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    uint64_t actual = (uint64_t)(ms.n - before);
    STM_ASSERT_TRUE(actual <= bound);
    /* The claim's own terms are what keep it small: not one leaf per
     * insert, and not every leaf of the tree. */
    STM_ASSERT_TRUE(bound < n / 8u);
    STM_ASSERT_TRUE(bound < flat);
    fprintf(stderr, "    ranged claim: %llu written, bound %llu (%llu "
            "unranged), %llu leaves\n", (unsigned long long)actual,
            (unsigned long long)bound, (unsigned long long)flat,
            (unsigned long long)d.leaves);

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* Inserts that each go past the last key fill the leaves nine tenths full, and
 * the bound counts on it: for each commit, for the tree after it, and for an
 * empty tree that takes at once all that came in many commits. */
STM_TEST(engine_commit_bound_counts_inserts_past_the_last_key) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    static const size_t most[] = { 32u, 700u, 5000u };
    static uint8_t val[5000];
    uint32_t rng = 0x2545F491u;
    for (size_t shape = 0; shape < 4u * sizeof most / sizeof most[0]; shape++) {
        const size_t vmax = most[shape / 4u];
        const bool   alike = shape % 2u == 0u;      /* or of any length */
        const bool   buffered = shape % 4u >= 2u;
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        stm_btree_engine *eng = NULL;
        STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
        const stm_btree_engine_debt none = { .fresh = true };
        stm_btree_engine_claim all = {
            .tail_bytes = stm_btree_engine_leaf_bytes(8, vmax),
        };
        stm_btree_engine_debt d, then;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        uint64_t id = 0, gen = 1, rp = 0;
        uint8_t rc[32];
        for (unsigned round = 0; round < 60u; round++) {
            const uint32_t batch = round % 3u == 0u ? 1u : 1u + bnd_rng(&rng) % 400u;
            stm_btree_engine_claim c = { .tail_bytes = all.tail_bytes };
            if (buffered) stm_ebr_enter(me);
            for (uint32_t i = 0; i < batch; i++, id++) {
                uint8_t key[8];
                for (unsigned b = 0; b < 8u; b++)
                    key[b] = (uint8_t)(id >> (56u - 8u * b));
                const size_t vl = alike ? vmax : bnd_rng(&rng) % (vmax + 1u);
                if (buffered)
                    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(
                        eng, me, key, 8, val, vl));
                else
                    STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 8, val, vl));
                c.puts++;
                c.put_bytes += stm_btree_engine_leaf_bytes(8, vl);
            }
            if (buffered) stm_ebr_exit(me);
            all.puts += c.puts;
            all.put_bytes += c.put_bytes;
            const uint64_t bound = stm_btree_engine_commit_bound(&d, &c);
            stm_btree_engine_debt_after(&d, &c, &then);
            const size_t before = ms.n;
            STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
            STM_ASSERT_TRUE((uint64_t)(ms.n - before) <= bound);
            STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
            STM_ASSERT_TRUE(d.leaves <= then.leaves && d.internal <= then.internal &&
                            d.height <= then.height);
            STM_ASSERT_TRUE(d.leaves + d.internal <=
                            stm_btree_engine_commit_bound(&none, &all));
        }
        stm_btree_engine_claim any = all;
        any.tail_bytes = 0;
        const uint64_t bound = stm_btree_engine_commit_bound(&none, &all);
        const uint64_t blind = stm_btree_engine_commit_bound(&none, &any);
        fprintf(stderr, "    %llu %sof %s%zu bytes: %llu leaves, %llu internal, "
                "bound %llu (%llu for any keys)\n", (unsigned long long)id,
                buffered ? "buffered " : "", alike ? "" : "up to ", vmax,
                (unsigned long long)d.leaves,
                (unsigned long long)d.internal, (unsigned long long)bound,
                (unsigned long long)blind);
        if (alike) STM_ASSERT_TRUE(bound < d.leaves * 3u / 2u + 8u && bound < blind);
        stm_btree_engine_destroy(eng);
        memstore_destroy(&ms);
    }
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* Entries shorter than the claim says make a leaf that splits sooner: what is
 * cut off to the left may be all of the leaf's own, and small ones go with it. */
STM_TEST(engine_commit_bound_counts_short_entries_at_the_tail) {
    static const uint64_t had[] = { 4866u, 4850u, 17u, 4866u, 1625u };
    enum { MOST = 4866, MORE = 12 };
    const uint64_t over = stm_btree_engine_leaf_bytes(8, 0);
    static uint8_t val[MOST];
    STM_ASSERT_EQ(over, 17u);
    unsigned worst = 0;
    for (unsigned n = 1; n <= MORE; n++) {
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        stm_btree_engine *eng = NULL;
        STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
        uint8_t key[8] = { 0 };
        for (; key[7] < sizeof had / sizeof had[0]; key[7]++)
            STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 8, val,
                                                  had[key[7]] - over));
        uint64_t rp = 0;
        uint8_t rc[32];
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
        stm_btree_engine_debt d, now, then;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_EQ(d.leaves, 1u);                /* the leaf is just full */
        const stm_btree_engine_claim c = {
            .puts = n, .put_bytes = (uint64_t)n * MOST, .tail_bytes = MOST,
        };
        const uint64_t bound = stm_btree_engine_commit_bound(&d, &c);
        stm_btree_engine_debt_after(&d, &c, &then);
        for (unsigned i = 0; i < n; i++, key[7]++)
            STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 8, val, MOST - over));
        const size_t before = ms.n;
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
        STM_ASSERT_TRUE((uint64_t)(ms.n - before) <= bound);
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &now));
        STM_ASSERT_TRUE(now.leaves <= then.leaves);
        const unsigned splits = (unsigned)(now.leaves - 1u);
        if (splits > worst) worst = splits;
        stm_btree_engine_destroy(eng);
        memstore_destroy(&ms);
    }
    STM_ASSERT_TRUE(worst >= 3u);
}

/* A tall tree's bound follows its height, not its size. A commit that
 * reaches R leaves rewrites the root and R paths below it, so deleting
 * the first and the last key writes exactly 2h - 1 nodes, and the bound
 * says so, where a bound blind to the height charges every internal
 * node. One insert is charged its path, a split per level below the
 * root and a new root: 2h + 1. 1500-byte values keep leaves few-entried,
 * so the tree is four levels deep within some thousands of keys. */
STM_TEST(engine_commit_bound_follows_the_height) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    static uint8_t val[1500];
    memset(val, 'v', sizeof val);
    char key[256];
    uint32_t rng = 0x6A09E667u, lo_id = UINT32_MAX, hi_id = 0;
    uint64_t gen = 1, rp = 0;
    uint8_t rc[32];
    stm_btree_engine_stats st = { 0 };
    for (uint32_t batch = 0; batch < 60u && st.height < 4u; batch++) {
        stm_ebr_enter(me);
        for (uint32_t i = 0; i < 500u; i++) {
            uint32_t id = 1u + bnd_rng(&rng) % 1000000u;
            if (id < lo_id) lo_id = id;
            if (id > hi_id) hi_id = id;
            bnd_key(key, id);
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 256,
                                                             val, sizeof val));
        }
        stm_ebr_exit(me);
        STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
        STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    }
    stm_btree_engine_debt d, blind;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    uint64_t h = d.height;
    STM_ASSERT_EQ(h, (uint64_t)st.height);
    STM_ASSERT_TRUE(h >= 4u);
    STM_ASSERT_TRUE(d.internal > 2u * h);
    uint64_t internal = d.internal;

    /* The first and the last key: two paths that share only the root. */
    stm_ebr_enter(me);
    bnd_key(key, lo_id);
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key, 256));
    bnd_key(key, hi_id);
    STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key, 256));
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    blind = d;
    blind.height = 0;
    uint64_t del_bound = stm_btree_engine_commit_bound(&d, NULL);
    uint64_t del_blind = stm_btree_engine_commit_bound(&blind, NULL);
    STM_ASSERT_EQ(del_bound, 2u * h - 1u);
    STM_ASSERT_TRUE(del_blind > internal);
    size_t before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    uint64_t del_actual = (uint64_t)(ms.n - before);
    STM_ASSERT_EQ(del_actual, del_bound);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.height, h);

    /* One insert below every key. */
    stm_ebr_enter(me);
    bnd_key(key, 0u);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 256,
                                                     val, 16u));
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    blind = d;
    blind.height = 0;
    uint64_t ins_bound = stm_btree_engine_commit_bound(&d, NULL);
    uint64_t ins_blind = stm_btree_engine_commit_bound(&blind, NULL);
    stm_btree_engine_debt pred;
    stm_btree_engine_debt_after(&d, NULL, &pred);
    STM_ASSERT_EQ(ins_bound, 2u * h + 1u);
    STM_ASSERT_TRUE(ins_blind > internal);
    STM_ASSERT_EQ(pred.height, h + 1u);
    before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    uint64_t ins_actual = (uint64_t)(ms.n - before);
    STM_ASSERT_TRUE(ins_actual >= h && ins_actual <= ins_bound);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.height >= h && d.height <= pred.height);

    stm_btree_engine *e2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, gen - 1u, rc, &e2));
    stm_btree_engine_debt w;
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &w));
    STM_ASSERT_EQ(w.height, d.height);
    STM_ASSERT_EQ(w.internal, d.internal);
    fprintf(stderr, "    height %llu, %llu internal: two deletes wrote %llu, "
            "bound %llu (%llu blind); one insert wrote %llu, bound %llu "
            "(%llu blind)\n", (unsigned long long)h,
            (unsigned long long)internal, (unsigned long long)del_actual,
            (unsigned long long)del_bound, (unsigned long long)del_blind,
            (unsigned long long)ins_actual, (unsigned long long)ins_bound,
            (unsigned long long)ins_blind);

    stm_btree_engine_destroy(e2);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* An older pool's internal node may hold pivots and children up to the
 * whole payload, past the carve the tree now splits at: its first splice
 * splits it into halves of half the payload each, and those split again
 * after fewer splices than a carved node's halves. Forged: a root over
 * such nodes, each over full leaves, committed and opened again (the walk
 * reads the shape, as a remount of an older pool does). One insert into
 * each of the outer leaves under every node splits that leaf; a node's
 * first splice splits it and the rest split each half again. The commit's
 * internal splits stay within those the bound counts, and its nodes
 * within the bound. */
STM_TEST(engine_commit_bound_counts_the_splits_of_nodes_packed_past_the_carve) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { M = 20, EDGE = 15, VL = 1000, SLOT = 64 };
    const uint64_t pe = 4u + 256u + STM_BTNODE_CHILD_BPTR_SIZE;
    uint32_t np = (uint32_t)((ENG_PAYLOAD_CAP - STM_BTNODE_CHILD_BPTR_SIZE) / pe);
    uint32_t nc = np + 1u;
    STM_ASSERT_TRUE(nc > 2u * EDGE);
    uint64_t eb = stm_btree_engine_leaf_bytes(256, VL);
    uint32_t per_leaf = (uint32_t)(ENG_PAYLOAD_CAP / eb);
    STM_ASSERT_TRUE(per_leaf + 1u < SLOT);
    static uint8_t val[VL];
    memset(val, 'v', sizeof val);
    char key[256];

    eng_node *root = eng_node_new_internal_sized(M - 1u, M);
    STM_ASSERT(root != NULL);
    size_t packed = 0;
    for (uint32_t g = 0; g < M; g++) {
        eng_node *n = eng_node_new_internal_sized(np, nc);
        STM_ASSERT(n != NULL);
        for (uint32_t j = 0; j < nc; j++) {
            uint32_t base = (g * nc + j) * SLOT;
            eng_node *l = eng_node_new_leaf();
            STM_ASSERT(l != NULL);
            for (uint32_t t = 1; t <= per_leaf; t++) {
                bnd_key(key, base + t);
                STM_ASSERT_OK(eng_leaf_put(l, key, 256, val, VL));
            }
            STM_ASSERT_TRUE(eng_leaf_payload_bytes(l) <= ENG_PAYLOAD_CAP);
            STM_ASSERT_TRUE(eng_leaf_payload_bytes(l) + eb > ENG_PAYLOAD_CAP);
            l->dirty = true;
            if (j > 0u) {
                bnd_key(key, base);
                STM_ASSERT_OK(eng_internal_set_pivot(n, j - 1u, key, 256));
            }
            n->children[j] = (eng_child){ .mem = l, .is_leaf = true };
        }
        n->dirty = true;
        packed = eng_internal_payload_bytes(n);
        STM_ASSERT_TRUE(packed <= ENG_PAYLOAD_CAP);
        STM_ASSERT_TRUE(packed > ENG_INTERNAL_PC_CAP);
        if (g > 0u) {
            bnd_key(key, g * nc * SLOT);
            STM_ASSERT_OK(eng_internal_set_pivot(root, g - 1u, key, 256));
        }
        root->children[g] = (eng_child){ .mem = n, .is_leaf = false };
    }
    root->dirty = true;
    forge_root(eng, root);
    uint64_t rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    stm_btree_engine *e2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, 1, rc, &e2));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &d));
    STM_ASSERT_EQ(d.internal, (uint64_t)M + 1u);  /* the packed nodes stood */
    STM_ASSERT_EQ(d.leaves, (uint64_t)M * nc);
    STM_ASSERT_EQ(d.height, 3u);
    STM_ASSERT_EQ(d.max_key, 256u);

    stm_ebr_enter(me);
    for (uint32_t g = 0; g < M; g++) {
        for (uint32_t j = 0; j < nc; j++) {
            if (j >= EDGE && j < nc - EDGE) continue;
            bnd_key(key, (g * nc + j) * SLOT + SLOT - 1u);
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(e2, me, key, 256,
                                                             val, VL));
        }
    }
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &d));
    stm_btree_engine_debt pred, w;
    stm_btree_engine_debt_after(&d, NULL, &pred);
    uint64_t bound = stm_btree_engine_commit_bound(&d, NULL);
    size_t before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(e2, 2, &rp, rc));
    uint64_t wrote = (uint64_t)(ms.n - before);
    STM_ASSERT_OK(stm_btree_engine_verify(e2));
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &w));
    uint64_t s_leaf = w.leaves - d.leaves;
    uint64_t s_int = (w.internal - d.internal) - (w.height - d.height);
    uint64_t s_pred = (pred.internal - d.internal) -
                      (pred.height - d.height);
    fprintf(stderr, "    %u nodes of %u pivots (%zu bytes, carve %u, "
            "payload %u): %llu leaf splits, %llu internal splits, the "
            "bound counts %llu; wrote %llu nodes, bound %llu\n",
            (unsigned)M, np, packed, (unsigned)ENG_INTERNAL_PC_CAP,
            (unsigned)ENG_PAYLOAD_CAP, (unsigned long long)s_leaf,
            (unsigned long long)s_int, (unsigned long long)s_pred,
            (unsigned long long)wrote, (unsigned long long)bound);
    STM_ASSERT_EQ(s_leaf, (uint64_t)M * 2u * EDGE);
    STM_ASSERT_TRUE(s_int >= 3u * (uint64_t)M);  /* each node, both halves */
    STM_ASSERT_TRUE(s_int <= s_pred);
    STM_ASSERT_TRUE(wrote <= bound);

    stm_btree_engine_destroy(e2);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* The longest pivot the debt reports follows the tree past the walk that
 * seeded it: an engine opened over a tree of short keys, then given keys
 * longer than any pivot it read, reports a pivot that long after the
 * commit that writes one, as a fresh walk of the new tree does. */
enum { AF3_KEY = STM_BTNODE_MSG_KEY_MAX };

STM_TEST(engine_debt_reports_the_longest_pivot_a_commit_wrote) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    static uint8_t val[1000];
    memset(val, 'v', sizeof val);
    char key[AF3_KEY];
    for (uint32_t i = 0; i < 200u; i++) {
        snprintf(key, sizeof key, "a%07u", i);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 8, val, sizeof val));
    }
    uint64_t rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    stm_btree_engine *e2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, 1, rc, &e2));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &d));
    STM_ASSERT_TRUE(d.height >= 2u);
    STM_ASSERT_EQ(d.max_key, 8u);

    memset(key, 'z', sizeof key);
    for (uint32_t i = 0; i < 60u; i++) {
        char head[16];
        snprintf(head, sizeof head, "%08u", i);
        memcpy(key, head, 8);
        STM_ASSERT_OK(stm_btree_engine_insert(e2, key, AF3_KEY,
                                              val, sizeof val));
    }
    STM_ASSERT_OK(stm_btree_engine_commit(e2, 2, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &d));
    stm_btree_engine *e3 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, 2, rc, &e3));
    stm_btree_engine_debt w;
    STM_ASSERT_OK(stm_btree_engine_debt_get(e3, &w));
    STM_ASSERT_EQ(w.max_key, (uint64_t)AF3_KEY);     /* a long key pivots */
    STM_ASSERT_EQ(d.max_key, w.max_key);

    stm_btree_engine_destroy(e3);
    stm_btree_engine_destroy(e2);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* Merges. A tree emptied key by key, a tenth at a time, gives its nodes
 * back: each commit merges the under-full nodes it rewrites into siblings
 * and collapses a root left with one child, so the height falls and the
 * tree ends as one root leaf -- through the clone arm (concurrent writes)
 * and the in-place arm (serial writes). After every commit the live nodes
 * (written minus freed) are exactly the debt's internal + leaves, no paddr
 * is freed twice, the kept debt equals a fresh walk, the clone arm writes
 * no more than its bound, and a reopen reads every key still present and
 * none deleted. */
enum { MRG_NK = 3000u };

/* Every MRG_SPILL_EVERY-th key's value spills, so leaves carrying spill
 * chains merge too: the chains move with their entries. */
enum { MRG_SPILL_EVERY = 50u, MRG_SPILL_LEN = 6000u };

static size_t mrg_vlen(uint32_t id)
{
    return id % MRG_SPILL_EVERY == 0 ? MRG_SPILL_LEN : 100u;
}

static void mrg_run(bool concurrent)
{
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    static uint8_t val[MRG_SPILL_LEN];
    memset(val, 'v', sizeof val);
    uint64_t chain = stm_btree_engine_spill_blocks(256, MRG_SPILL_LEN);
    STM_ASSERT_TRUE(chain >= 1u);
    static bool alive[MRG_NK];
    static uint32_t order[MRG_NK];
    char key[256];
    uint32_t rng = 0x1F2E3D4Cu;
    for (uint32_t i = 0; i < MRG_NK; i++) { alive[i] = true; order[i] = i; }
    for (uint32_t i = MRG_NK - 1u; i > 0; i--) {
        uint32_t j = bnd_rng(&rng) % (i + 1u);
        uint32_t t = order[i]; order[i] = order[j]; order[j] = t;
    }

    stm_ebr_enter(me);
    for (uint32_t i = 0; i < MRG_NK; i++) {
        bnd_key(key, i);
        if (concurrent)
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 256,
                                                             val, mrg_vlen(i)));
        else
            STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 256, val,
                                                  mrg_vlen(i)));
    }
    stm_ebr_exit(me);
    uint64_t gen = 1, rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    uint32_t height0 = st.height;
    STM_ASSERT_TRUE(height0 >= 3u);

    uint32_t next = 0, last_height = height0;
    bool fell = false;
    for (uint32_t round = 0; round < 10u; round++) {
        stm_ebr_enter(me);
        for (uint32_t k = 0; k < MRG_NK / 10u; k++, next++) {
            uint32_t id = order[next];
            bnd_key(key, id);
            bool found = false;
            if (concurrent)
                STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key,
                                                                 256));
            else
                STM_ASSERT_OK(stm_btree_engine_delete(eng, key, 256, &found));
            alive[id] = false;
        }
        stm_ebr_exit(me);

        stm_btree_engine_debt d;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        uint64_t bound = stm_btree_engine_commit_bound(&d, NULL);
        size_t before = ms.n;
        STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
        if (concurrent) STM_ASSERT_TRUE((uint64_t)(ms.n - before) <= bound);
        STM_ASSERT_OK(stm_btree_engine_verify(eng));

        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        uint64_t spilled = 0;
        for (uint32_t id = 0; id < MRG_NK; id += MRG_SPILL_EVERY)
            spilled += alive[id];
        STM_ASSERT_EQ((uint64_t)(ms.n - memstore_freed_count(&ms)),
                      d.internal + d.leaves + spilled * chain);
        STM_ASSERT_TRUE(memstore_no_double_free(&ms));
        STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
        STM_ASSERT_EQ(st.n_keys, (uint64_t)(MRG_NK - next));
        STM_ASSERT_EQ(d.height, (uint64_t)st.height);
        if (st.height < last_height) fell = true;
        STM_ASSERT_TRUE(st.height <= last_height);
        last_height = st.height;

        stm_btree_engine *e2 = NULL;
        STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                            rp, gen - 1u, rc, &e2));
        stm_btree_engine_debt w;
        STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &w));
        STM_ASSERT_EQ(w.internal, d.internal);
        STM_ASSERT_EQ(w.leaves, d.leaves);
        STM_ASSERT_EQ(w.height, d.height);
        for (uint32_t id = round; id < MRG_NK; id += 37u) {
            bnd_key(key, id);
            bool found = false; void *v = NULL; size_t vl = 0;
            STM_ASSERT_OK(stm_btree_engine_lookup(e2, key, 256, &found, &v,
                                                  &vl));
            STM_ASSERT_TRUE(found == alive[id]);
            if (found) {
                STM_ASSERT_EQ(vl, mrg_vlen(id));
                STM_ASSERT_MEM_EQ(v, val, vl);
            }
            free(v);
        }
        for (uint32_t id = 0; id < MRG_NK; id += MRG_SPILL_EVERY) {
            bnd_key(key, id);
            bool found = false; void *v = NULL; size_t vl = 0;
            STM_ASSERT_OK(stm_btree_engine_lookup(e2, key, 256, &found, &v,
                                                  &vl));
            STM_ASSERT_TRUE(found == alive[id]);
            if (found) STM_ASSERT_EQ(vl, (size_t)MRG_SPILL_LEN);
            free(v);
        }
        /* Carry on in the reopened engine: later merges then meet nodes
         * it read cold rather than nodes it built. */
        stm_btree_engine_destroy(eng);
        eng = e2;
    }
    STM_ASSERT_TRUE(fell);
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, 0u);
    STM_ASSERT_EQ(st.height, 1u);
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.internal, 0u);
    STM_ASSERT_EQ(d.leaves, 1u);
    STM_ASSERT_EQ((uint64_t)(ms.n - memstore_freed_count(&ms)), 1u);
    fprintf(stderr, "    merges (%s): height %u -> 1, %zu nodes written, "
            "%zu freed\n", concurrent ? "clone arm" : "in-place arm",
            height0, ms.n, memstore_freed_count(&ms));

    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

STM_TEST(engine_commit_merges_an_emptied_tree_to_a_root_leaf_in_a_clone) {
    mrg_run(true);
}

STM_TEST(engine_commit_merges_an_emptied_tree_to_a_root_leaf_in_place) {
    mrg_run(false);
}


/* An older tree's messages at rest are drained on the clone arm's shadow,
 * never in the PUBLISHED nodes a wait-free reader is walking. */
STM_TEST(engine_commit_drains_an_older_tree_off_the_published_nodes) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    static uint32_t ver[OLD_NK];
    uint64_t gen = 0, rp = 0, rg = 0;
    uint8_t rc[32];
    older_tree(&ms, &cx, me, ver, &gen, &rp, &rg, rc);

    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &eng));
    char key[256];
    bnd_key(key, 0);
    bool found = false; void *v = NULL; size_t vl = 0;
    /* A reader: pinned, it has loaded the published root and is about to
     * walk its buffer (lookup_concurrent_attempt -> buffer_resolve_for_key). */
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, key, 256,
                                                     &found, &v, &vl));
    free(v);
    eng_node *pub = atomic_load(&eng->mvcc_root);
    uint32_t  n0  = pub->buf_count;
    eng_msg  *b0  = pub->buf_msgs;
    uint32_t  np0 = pub->n_pivots;
    eng_child *ch0 = pub->children;
    uint64_t  seq0 = n0 ? b0[0].seq : 0;
    fprintf(stderr, "    published root %p: buf_count %u, n_pivots %u, "
            "latched %d\n", (void *)pub, n0, np0,
            (int)atomic_load(&eng->concurrent_regime));

    uint64_t nrp = 0, nrg = 0; uint8_t nrc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, gen, &nrp, &nrg, nrc));
    eng_node *pub2 = atomic_load(&eng->mvcc_root);
    fprintf(stderr, "    after flush (window open): mvcc_root %s; old "
            "root buf_count %u (was %u), buf_msgs %p (was %p), n_pivots %u "
            "(was %u), children %p (was %p); old chain sealed %d\n",
            pub2 == pub ? "unchanged" : "REPLACED", pub->buf_count, n0,
            (void *)pub->buf_msgs, (void *)b0, pub->n_pivots, np0,
            (void *)pub->children, (void *)ch0,
            (int)(atomic_load(&pub->chain_head) == ENG_CHAIN_SEALED));
    if (n0) {
        /* What the pinned reader reads next: the freed array (MallocScribble
         * fills freed memory with 0x55). */
        fprintf(stderr, "    reader's buf_msgs[0].seq now %llx (was %llx)\n",
                (unsigned long long)b0[0].seq, (unsigned long long)seq0);
    }
    /* The binding obligation (lookup_concurrent_attempt): a published
     * node's buffer is immutable until it is superseded and retired. */
    STM_ASSERT_EQ(pub->buf_count, n0);
    STM_ASSERT_TRUE(pub->buf_msgs == b0);
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}


/* Random shapes, ranged claims, at-rest phases; every commit
 * checked against the bound read before its ops (with the claim) and
 * debt_after's prediction checked against the kept debt. */
static size_t ra_klen(uint32_t id)
{
    uint32_t h = id * 2654435761u;
    h ^= h >> 15;
    return 9u + (h % 248u);
}

static void ra_key(char key[256], uint32_t id)
{
    memset(key, 'k', 256);
    char head[16];
    snprintf(head, sizeof head, "%08x", id);
    memcpy(key, head, 8);
}

static size_t ra_vlen(uint32_t *rng, uint32_t mode)
{
    uint32_t r = bnd_rng(rng) % 100u;
    switch (mode % 4u) {
    case 0:  return r < 90 ? bnd_rng(rng) % 64u : 1000u + bnd_rng(rng) % 4000u;
    case 1:  return r < 50 ? 3000u + bnd_rng(rng) % 2300u : bnd_rng(rng) % 400u;
    case 2:  return r < 10 ? 6000u + bnd_rng(rng) % 40000u : bnd_rng(rng) % 2000u;
    default: return bnd_rng(rng) % 16u;
    }
}

STM_TEST(engine_commit_bound_holds_over_random_shapes) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    const char *se = getenv("RA_SEED");
    uint32_t rng = se ? (uint32_t)strtoul(se, NULL, 0) : 0x1234567u;
    const char *re = getenv("RA_ROUNDS");
    uint32_t rounds = re ? (uint32_t)strtoul(re, NULL, 0) : 200u;
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    static uint8_t val[48000];
    memset(val, 'v', sizeof val);
    char key[256];
    uint32_t keyspace = 3000u + bnd_rng(&rng) % 20000u;
    uint32_t vmode = bnd_rng(&rng);
    uint64_t gen = 1, worst_a = 0, worst_b = 1, maxh = 0, maxint = 0;
    uint64_t rp = 0; uint8_t rc[32];
    for (uint32_t round = 0; round < rounds; round++) {
        if (round % 50u == 0) vmode = bnd_rng(&rng);
        bool old_rule = (round % 60u) >= 40u && (round % 60u) < 47u;
        stm_btree_engine_set_partial_flush_for_test(old_rule);
        stm_btree_engine_debt d0;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d0));
        uint32_t pick = bnd_rng(&rng) % 10u;
        uint32_t batch = pick < 3 ? 1u + bnd_rng(&rng) % 4u :
                         pick < 8 ? 1u + bnd_rng(&rng) % 300u :
                                    500u + bnd_rng(&rng) % 2500u;
        bool ranged = bnd_rng(&rng) % 2u;
        uint32_t span = ranged ? 1u + bnd_rng(&rng) % 200u : keyspace;
        uint32_t lo_id = ranged ? bnd_rng(&rng) % keyspace : 0u;
        uint32_t delpct = (round / 25u) % 3u == 2u ? 70u : 25u;
        stm_btree_engine_claim c = { 0 };
        if (ranged) {
            char lo[8], hi[256];
            snprintf(key, sizeof key, "%08x", lo_id);
            memcpy(lo, key, 8);
            memset(hi, 'k', 256);
            snprintf(key, sizeof key, "%08x", lo_id + span - 1u);
            memcpy(hi, key, 8);
            STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, lo, 8, hi, 256,
                                                           batch, &c.reach));
        }
        stm_ebr_enter(me);
        for (uint32_t i = 0; i < batch; i++) {
            uint32_t id = lo_id + bnd_rng(&rng) % span;
            ra_key(key, id);
            size_t kl = ra_klen(id);
            if (bnd_rng(&rng) % 100u < delpct) {
                STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key, kl));
                c.dels++;
            } else {
                size_t vl = ra_vlen(&rng, vmode);
                STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, kl,
                                                                 val, vl));
                c.puts++;
                c.put_bytes += stm_btree_engine_leaf_bytes(kl, vl);
                c.spill += stm_btree_engine_spill_blocks(kl, vl);
            }
        }
        stm_ebr_exit(me);
        uint64_t bc = stm_btree_engine_commit_bound(&d0, &c);
        stm_btree_engine_debt da;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &da));
        uint64_t bd = stm_btree_engine_commit_bound(&da, NULL);
        stm_btree_engine_debt pc, pd;
        stm_btree_engine_debt_after(&d0, &c, &pc);
        stm_btree_engine_debt_after(&da, NULL, &pd);
        size_t before = ms.n;
        STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
        stm_btree_engine_set_partial_flush_for_test(false);
        uint64_t actual = (uint64_t)(ms.n - before);
        if (actual > bc || actual > bd)
            fprintf(stderr, "    round %u: actual %llu, claim-bound %llu, "
                    "debt-bound %llu (h %llu int %llu leaves %llu msgs %llu "
                    "reach %llu puts %llu dels %llu)\n", round,
                    (unsigned long long)actual, (unsigned long long)bc,
                    (unsigned long long)bd, (unsigned long long)d0.height,
                    (unsigned long long)d0.internal,
                    (unsigned long long)d0.leaves, (unsigned long long)d0.msgs,
                    (unsigned long long)c.reach, (unsigned long long)c.puts,
                    (unsigned long long)c.dels);
        STM_ASSERT_TRUE(actual <= bc);
        STM_ASSERT_TRUE(actual <= bd);
        if (bc && actual * worst_b > worst_a * bc) { worst_a = actual; worst_b = bc; }
        stm_btree_engine_debt d1;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d1));
        if (d1.height > pc.height || d1.internal > pc.internal ||
            d1.leaves > pc.leaves || d1.height > pd.height ||
            d1.internal > pd.internal || d1.leaves > pd.leaves)
            fprintf(stderr, "    round %u: kept h %llu int %llu lv %llu; "
                    "pred(claim) %llu %llu %llu; pred(debt) %llu %llu %llu\n",
                    round, (unsigned long long)d1.height,
                    (unsigned long long)d1.internal, (unsigned long long)d1.leaves,
                    (unsigned long long)pc.height, (unsigned long long)pc.internal,
                    (unsigned long long)pc.leaves, (unsigned long long)pd.height,
                    (unsigned long long)pd.internal, (unsigned long long)pd.leaves);
        STM_ASSERT_TRUE(d1.height <= pc.height && d1.height <= pd.height);
        STM_ASSERT_TRUE(d1.internal <= pc.internal && d1.internal <= pd.internal);
        STM_ASSERT_TRUE(d1.leaves <= pc.leaves && d1.leaves <= pd.leaves);
        if (d1.height > maxh) maxh = d1.height;
        if (d1.internal > maxint) maxint = d1.internal;
        if (round % 25u == 24u) {
            uint64_t rg = 0;
            STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
            stm_btree_engine *e2 = NULL;
            STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                                rp, rg, rc, &e2));
            stm_btree_engine_debt w;
            STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &w));
            STM_ASSERT_EQ(w.internal, d1.internal);
            STM_ASSERT_EQ(w.leaves, d1.leaves);
            STM_ASSERT_EQ(w.height, d1.height);
            STM_ASSERT_EQ(w.msgs, d1.msgs);
            stm_btree_engine_destroy(eng);
            eng = e2;
        }
    }
    fprintf(stderr, "    seed %u: worst %llu of %llu, max height %llu, "
            "max internal %llu, %zu nodes\n", se ? (unsigned)strtoul(se, NULL, 0) : 0u,
            (unsigned long long)worst_a, (unsigned long long)worst_b,
            (unsigned long long)maxh, (unsigned long long)maxint, ms.n);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}


/* An older tree whose root buffers deletes at rest: the first commit
 * after a reopen (unlatched) drains them, merges the emptied leaves and
 * collapses the root. A first writer that loaded the old root before
 * that commit publishes CASes onto its chain and is acknowledged; its
 * key must be readable after the finalize. */
STM_TEST(engine_commit_collapsing_an_older_tree_keeps_a_racing_prepend) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    static uint8_t big[1300];
    memset(big, 'b', sizeof big);
    char key[256];
    uint64_t gen = 1, rp = 0, rg = 0; uint8_t rc[32];
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 12u; i++) {
        bnd_key(key, i);
        STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 256,
                                                         big, sizeof big));
    }
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    fprintf(stderr, "    built height %u\n", (unsigned)st.height);
    /* Deletes buffered at rest in the root, the old way. */
    stm_btree_engine_set_partial_flush_for_test(true);
    stm_ebr_enter(me);
    for (uint32_t i = 0; i < 11u; i++) {
        bnd_key(key, i);
        STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key, 256));
    }
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
    stm_btree_engine_set_partial_flush_for_test(false);
    STM_ASSERT_OK(stm_btree_engine_get_root(eng, &rp, &rg, rc));
    stm_btree_engine_destroy(eng);

    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, rg, rc, &eng));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    fprintf(stderr, "    reopened: height %llu, %llu buffered at rest\n",
            (unsigned long long)d.height, (unsigned long long)d.msgs);
    /* A reader publishes the root. */
    bnd_key(key, 11u);
    bool found = false; void *v = NULL; size_t vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, key, 256,
                                                     &found, &v, &vl));
    free(v);
    STM_ASSERT_TRUE(found);
    /* Writer A: latches, then loads the published root (engine_prepend_op's
     * first two steps); the commit read the regime before the latch. */
    eng_node *pub = atomic_load(&eng->mvcc_root);
    uint64_t nrp = 0, nrg = 0; uint8_t nrc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, gen, &nrp, &nrg, nrc));
    eng_node *now = atomic_load(&eng->mvcc_root);
    eng_delta *h = atomic_load(&pub->chain_head);
    fprintf(stderr, "    in-place flush: mvcc_root %s, old root's chain "
            "%s\n", now == pub ? "unchanged" : "REPLACED",
            h == ENG_CHAIN_SEALED ? "sealed" : "NOT sealed");
    atomic_store(&eng->concurrent_regime, true);
    uint64_t seq = atomic_fetch_add(&eng->next_delta_seq, 1u) + 1u;
    eng_delta *dl = eng_delta_new(ENG_DELTA_INSERT, seq, "late-key", 8,
                                  "late-val", 8);
    STM_ASSERT_TRUE(dl != NULL);
    dl->next = h;
    bool cas = h != ENG_CHAIN_SEALED &&
               atomic_compare_exchange_strong(&pub->chain_head, &h, dl);
    fprintf(stderr, "    writer A's CAS onto the root it loaded: %s\n",
            cas ? "SUCCEEDS (acknowledged)" : "fails (retries)");
    if (!cas) eng_delta_free(dl);
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    stm_ebr_exit(me);
    /* The acknowledged write must be readable and must commit. */
    found = false; v = NULL; vl = 0;
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_lookup_concurrent(eng, me, "late-key", 8,
                                                     &found, &v, &vl));
    stm_ebr_exit(me);
    free(v);
    fprintf(stderr, "    acknowledged key readable after finalize: %s\n",
            found ? "yes" : "NO");
    STM_ASSERT_TRUE(!cas || found);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* A commit with nothing written reads no node of its tree: with every
 * node of the durable tree unreadable, the root among them, it keeps the
 * triple and writes nothing, through commit_flush + abort and through
 * commit; an op that reaches the tree fails on it. */
static void idle_tree(memstore *ms, const stm_btree_crypt_ctx *cx,
                      uint64_t *rp, uint8_t rc[32])
{
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, ms, cx, 0, &eng));
    static uint8_t val[50];
    memset(val, 'v', sizeof val);
    char key[200];
    memset(key, 'k', sizeof key);
    for (uint32_t i = 0; i < 4000u; i++) {
        char head[16];
        snprintf(head, sizeof head, "%08u", i);
        memcpy(key, head, 8);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key,
                                              val, sizeof val));
    }
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, rp, rc));
    stm_btree_engine_destroy(eng);
}

/* Reads after this fail; the count left says whether one came. */
static void fail_reads(memstore *ms, uint32_t n)
{
    ms->read_fail = STM_EIO;
    ms->read_fail_left = n;
}

/* A walk's nodes stay until the next commit: the second question about
 * the same tree reads nothing, one after a commit reads the new tree, and
 * neither a commit, written or idle, nor the engine's end keeps any. */
STM_TEST(engine_a_range_walk_reads_its_nodes_once_a_commit) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, gen = 1;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, gen, rc, &eng));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.height >= 3u && d.internal < 60u);

    uint64_t all = 0, some = 0, again = 0, ents = 0;
    char key[200];
    memset(key, 'k', sizeof key);
    for (int round = 0; round < 3; round++) {
        STM_ASSERT_EQ(stm_btree_engine_walk_nodes_for_test(eng, &ents), 0u);
        for (int leg = 0; leg < 2; leg++) {     /* the root's read, a child's */
            fail_reads(&ms, 1u);
            STM_ASSERT_EQ(stm_btree_engine_leaves_in_range(
                              eng, "0", 1, "z", 1, UINT64_MAX, &all), STM_EIO);
            STM_ASSERT_EQ(ms.read_fail_left, 0u);
            STM_ASSERT_OK(stm_btree_engine_leaves_in_range(
                eng, "0", 1, "z", 1, 3u, &some));
            STM_ASSERT_EQ(some, 3u);
        }
        STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "0", 1, "z", 1,
                                                       UINT64_MAX, &all));
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_EQ(all, d.leaves);
        STM_ASSERT_EQ((uint64_t)stm_btree_engine_walk_nodes_for_test(eng,
                                                                     &ents),
                      d.internal);

        fail_reads(&ms, 1u);
        STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "0", 1, "z", 1,
                                                       UINT64_MAX, &again));
        STM_ASSERT_EQ(again, all);
        STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "00001000", 8,
                                                       "00001000z", 9,
                                                       UINT64_MAX, &some));
        STM_ASSERT_TRUE(some >= 1u && some <= 2u);
        STM_ASSERT_EQ(ms.read_fail_left, 1u);
        fail_reads(&ms, 0u);

        if (round == 0) {                       /* a commit that writes */
            stm_ebr_enter(me);
            for (uint32_t i = 0; i < 600u; i++) {
                char head[16];
                snprintf(head, sizeof head, "%08u", 100000u + i);
                memcpy(key, head, 8);
                STM_ASSERT_OK(stm_btree_engine_insert_concurrent(
                    eng, me, key, sizeof key, "w", 1));
            }
            stm_ebr_exit(me);
        }                                       /* and one that does not */
        STM_ASSERT_OK(stm_btree_engine_commit(eng, ++gen, &rp, rc));
        uint64_t was = d.leaves;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_TRUE(round == 0 ? d.leaves > was : d.leaves == was);
    }
    STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "0", 1, "z", 1,
                                                   UINT64_MAX, &again));
    stm_btree_engine_destroy(eng);              /* the sanitizer's to check */
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* A tree with more internal nodes than a walk keeps: each question still
 * counts every leaf, so no node on the path is replaced under it. */
STM_TEST(engine_a_range_walk_keeps_its_path_in_a_wide_tree) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    static uint8_t val[2400];
    memset(val, 'v', sizeof val);
    char key[256];
    memset(key, 'k', sizeof key);
    uint64_t rp = 0;
    uint8_t rc[32];
    /* Descending keys leave the leaves half full, so the tree is tall. */
    for (uint32_t i = 0; i < 8000u; i++) {
        char head[16];
        snprintf(head, sizeof head, "%08u", 7999u - i);
        memcpy(key, head, 8);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key,
                                              val, sizeof val));
    }
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.internal > 100u && d.height >= 3u);
    for (int i = 0; i < 3; i++) {
        uint64_t all = 0;
        STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "0", 1, "z", 1,
                                                       UINT64_MAX, &all));
        STM_ASSERT_EQ(all, d.leaves);
    }
    uint64_t ents = 0;
    STM_ASSERT_EQ(stm_btree_engine_walk_nodes_for_test(eng, &ents), 64u);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "z", 1, val, sizeof val));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    STM_ASSERT_EQ(stm_btree_engine_walk_nodes_for_test(eng, &ents), 0u);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* A tree of one leaf: the walk keeps that it is a leaf, not its entries
 * or the large value beside them. */
STM_TEST(engine_a_range_walk_keeps_no_entry_of_a_root_leaf) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    static uint8_t val[40000];
    memset(val, 'v', sizeof val);
    uint64_t rp = 0, n = 0, ents = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "a", 1, val, sizeof val));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, "b", 1, "w", 1));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "0", 1, "z", 1,
                                                   UINT64_MAX, &n));
    STM_ASSERT_EQ(n, 1u);
    STM_ASSERT_EQ(stm_btree_engine_walk_nodes_for_test(eng, &ents), 1u);
    STM_ASSERT_EQ(ents, 0u);
    fail_reads(&ms, 1u);
    STM_ASSERT_OK(stm_btree_engine_leaves_in_range(eng, "0", 1, "z", 1,
                                                   UINT64_MAX, &n));
    STM_ASSERT_EQ(n, 1u);
    STM_ASSERT_EQ(ms.read_fail_left, 1u);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

STM_TEST(engine_a_commit_with_nothing_written_reads_no_node) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);

    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, 1, rc, &eng));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.height >= 3u);
    stm_btree_engine_destroy(eng);

    for (uint64_t p = 1; p <= (uint64_t)ms.n; p++) {
        uint8_t *b = memstore_buf(&ms, p);
        if (b) b[64] ^= 0x40;
    }
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, 1, rc, &eng));
    size_t before = ms.n;
    uint64_t np = 0, ng = 0;
    uint8_t nc[32];
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 2, &np, &ng, nc));
    STM_ASSERT_EQ(np, rp);
    STM_ASSERT_EQ(ng, 1u);
    STM_ASSERT_TRUE(memcmp(nc, rc, sizeof nc) == 0);
    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3, &np, nc));
    STM_ASSERT_EQ(np, rp);
    STM_ASSERT_EQ((uint64_t)ms.n, (uint64_t)before);

    /* The same engine fails each op that reads the tree. */
    stm_btree_engine_debt k;
    STM_ASSERT_TRUE(stm_btree_engine_debt_get(eng, &k) != STM_OK);
    char key[200];
    memset(key, 'k', sizeof key);
    memcpy(key, "00000007", 8);
    bool found = false;
    void *v = NULL;
    size_t vl = 0;
    STM_ASSERT_TRUE(stm_btree_engine_lookup(eng, key, sizeof key, &found,
                                            &v, &vl) != STM_OK);
    free(v);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* Both write paths refuse a key one byte past the message cap and take
 * one at it, so every leaf key is within the cap the commit bound prices
 * a split's separator at. */
STM_TEST(engine_both_write_paths_refuse_a_key_past_the_message_cap) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    static char key[STM_BTNODE_MSG_KEY_MAX + 1u];
    memset(key, 'k', sizeof key);
    STM_ASSERT_ERR(stm_btree_engine_insert(eng, key, sizeof key, "v", 1),
                   STM_ERANGE);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key - 1u, "v", 1));
    uint64_t rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
    key[0] = 'j';
    stm_ebr_enter(me);
    STM_ASSERT_ERR(stm_btree_engine_insert_concurrent(eng, me, key, sizeof key,
                                                      "v", 1), STM_ERANGE);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key,
                                                     sizeof key - 1u, "v", 1));
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

/* Leaves of `lk`-byte keys under 8-byte pivots, every leaf one entry from
 * its split, its parent near its pivot budget: one insert per leaf splits
 * each on a leaf key, so every splice carries a key as long as the
 * leaves' while the debt's longest pivot is 8 bytes, and each parent
 * splits several times over. Asserts the bound on the commit. */
static void leaf_key_splits(uint32_t lk)
{
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));

    enum { M = 4, NC = 140, SLOT = 64, LV = 10, SK = 200, SV = 800 };
    static uint8_t lval[LV], sval[SV];
    memset(lval, 'v', sizeof lval);
    memset(sval, 's', sizeof sval);
    static char lkey[1000];
    char skey[SK];
    char head[16];
    uint64_t eb = stm_btree_engine_leaf_bytes(lk, LV);
    uint32_t per_leaf = (uint32_t)(ENG_PAYLOAD_CAP / eb);
    STM_ASSERT_TRUE(lk <= sizeof lkey);
    STM_ASSERT_TRUE(per_leaf + 1u < SLOT);
    STM_ASSERT_TRUE(per_leaf * eb + stm_btree_engine_leaf_bytes(SK, SV) >
                    ENG_PAYLOAD_CAP);

    eng_node *root = eng_node_new_internal_sized(M - 1u, M);
    STM_ASSERT(root != NULL);
    for (uint32_t g = 0; g < M; g++) {
        eng_node *n = eng_node_new_internal_sized(NC - 1u, NC);
        STM_ASSERT(n != NULL);
        for (uint32_t j = 0; j < NC; j++) {
            uint32_t base = (g * NC + j) * SLOT;
            eng_node *l = eng_node_new_leaf();
            STM_ASSERT(l != NULL);
            for (uint32_t t = 1; t <= per_leaf; t++) {
                memset(lkey, 'a', lk);
                snprintf(head, sizeof head, "%08u", base + t);
                memcpy(lkey, head, 8);
                STM_ASSERT_OK(eng_leaf_put(l, lkey, lk, lval, LV));
            }
            l->dirty = true;
            if (j > 0u) {
                snprintf(head, sizeof head, "%08u", base);
                STM_ASSERT_OK(eng_internal_set_pivot(n, j - 1u, head, 8));
            }
            n->children[j] = (eng_child){ .mem = l, .is_leaf = true };
        }
        n->dirty = true;
        STM_ASSERT_TRUE(eng_internal_payload_bytes(n) <= ENG_INTERNAL_PC_CAP);
        if (g > 0u) {
            snprintf(head, sizeof head, "%08u", g * NC * SLOT);
            STM_ASSERT_OK(eng_internal_set_pivot(root, g - 1u, head, 8));
        }
        root->children[g] = (eng_child){ .mem = n, .is_leaf = false };
    }
    root->dirty = true;
    forge_root(eng, root);
    uint64_t rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));

    stm_btree_engine *e2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, &ms, &cx, 0,
                                        rp, 1, rc, &e2));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &d));
    STM_ASSERT_EQ(d.height, 3u);
    STM_ASSERT_EQ(d.max_key, 8u);

    stm_ebr_enter(me);
    for (uint32_t g = 0; g < M; g++) {
        for (uint32_t j = 0; j < NC; j++) {
            uint32_t base = (g * NC + j) * SLOT;
            memset(skey, 'z', sizeof skey);
            snprintf(head, sizeof head, "%08u", base + SLOT - 1u);
            memcpy(skey, head, 8);
            STM_ASSERT_OK(stm_btree_engine_insert_concurrent(e2, me, skey, SK,
                                                             sval, SV));
        }
    }
    stm_ebr_exit(me);
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &d));
    stm_btree_engine_debt pred, w;
    stm_btree_engine_debt_after(&d, NULL, &pred);
    uint64_t bound = stm_btree_engine_commit_bound(&d, NULL);
    size_t before = ms.n;
    STM_ASSERT_OK(stm_btree_engine_commit(e2, 2, &rp, rc));
    uint64_t wrote = (uint64_t)(ms.n - before);
    STM_ASSERT_OK(stm_btree_engine_debt_get(e2, &w));
    fprintf(stderr, "    %u-byte leaf keys: wrote %llu nodes of bound %llu; "
            "internal %llu -> %llu (debt_after %llu)\n", lk,
            (unsigned long long)wrote, (unsigned long long)bound,
            (unsigned long long)d.internal, (unsigned long long)w.internal,
            (unsigned long long)pred.internal);
    STM_ASSERT_TRUE(wrote >= (uint64_t)(M * NC));   /* every leaf split */
    STM_ASSERT_TRUE(w.internal <= pred.internal);
    STM_ASSERT_TRUE(wrote <= bound);

    stm_btree_engine_destroy(e2);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

STM_TEST(engine_commit_bound_holds_when_every_split_promotes_a_key_at_the_cap) {
    leaf_key_splits(STM_BTNODE_MSG_KEY_MAX);
}

/* The pin check's write legs and its serial (engine.c): a concurrent insert
 * or delete under no pin is reported; one on an engine this thread noted,
 * under a later pin than the note's, is reported; one whose note names
 * another serial (a later engine at the same address) or was dropped by a
 * locked resolve is not. */
typedef struct {
    int  n;
    char what[4][96];
} pin_breaches;

static void pin_breach_cb(const stm_btree_engine *eng, const char *what,
                          void *arg)
{
    pin_breaches *b = arg;
    if (!eng) return;
    if (b->n < 4) snprintf(b->what[b->n], sizeof b->what[0], "%s", what);
    b->n++;
}

STM_TEST(engine_concurrent_writes_outside_their_pin_are_reported) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    static pin_breaches b;
    memset(&b, 0, sizeof b);
    int n[7];
    stm_status st[7];
    stm_btree_engine_set_pin_breach_hook_for_test(pin_breach_cb, &b);
    st[0] = stm_btree_engine_insert_concurrent(eng, me, "a", 1, "1", 1);
    n[0] = b.n;                                   /* no pin */
    st[1] = stm_btree_engine_delete_concurrent(eng, me, "a", 1);
    n[1] = b.n;                                   /* no pin */
    stm_ebr_enter(me);
    stm_btree_engine_note_pinned_resolve(eng, me);
    st[2] = stm_btree_engine_insert_concurrent(eng, me, "b", 1, "2", 1);
    n[2] = b.n;                                   /* the note's pin: none */
    stm_ebr_heartbeat(me);
    st[3] = stm_btree_engine_insert_concurrent(eng, me, "c", 1, "3", 1);
    n[3] = b.n;                                   /* later pin */
    st[4] = stm_btree_engine_delete_concurrent(eng, me, "c", 1);
    n[4] = b.n;                                   /* later pin */
    eng->serial++;                                /* as a later engine here */
    st[5] = stm_btree_engine_insert_concurrent(eng, me, "d", 1, "4", 1);
    n[5] = b.n;                                   /* another serial: none */
    eng->serial--;
    stm_btree_engine_note_unpinned_resolve(eng);
    st[6] = stm_btree_engine_insert_concurrent(eng, me, "e", 1, "5", 1);
    n[6] = b.n;                                   /* note dropped: none */
    stm_ebr_exit(me);
    stm_btree_engine_set_pin_breach_hook_for_test(NULL, NULL);
    stm_test_info("breaches %d %d %d %d %d %d %d", n[0], n[1], n[2], n[3],
                  n[4], n[5], n[6]);
    for (int i = 0; i < 7; i++) STM_ASSERT_OK(st[i]);
    STM_ASSERT_EQ(n[0], 1);
    STM_ASSERT(strstr(b.what[0], "no EBR pin") != NULL);
    STM_ASSERT_EQ(n[1], 2);
    STM_ASSERT(strstr(b.what[1], "no EBR pin") != NULL);
    STM_ASSERT_EQ(n[2], 2);
    STM_ASSERT_EQ(n[3], 3);
    STM_ASSERT(strstr(b.what[2], "later pin") != NULL);
    STM_ASSERT_EQ(n[4], 4);
    STM_ASSERT(strstr(b.what[3], "later pin") != NULL);
    STM_ASSERT_EQ(n[5], 4);
    STM_ASSERT_EQ(n[6], 4);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* Each engine carries its own serial, so a note a destroyed engine left is
 * not taken for a later engine the allocator puts at the same address. */
STM_TEST(engine_a_stale_note_at_a_reused_address_is_not_reported) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *other = NULL, *e1 = NULL, *e2 = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &other));
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &e1));
    static pin_breaches b;
    memset(&b, 0, sizeof b);
    stm_btree_engine_set_pin_breach_hook_for_test(pin_breach_cb, &b);
    stm_ebr_enter(me);
    stm_btree_engine_note_pinned_resolve(e1, me);
    stm_ebr_exit(me);
    uintptr_t a1 = (uintptr_t)e1;
    uint64_t s1 = e1->serial;
    stm_btree_engine_destroy(e1);
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &e2));
    bool same = (uintptr_t)e2 == a1;
    stm_ebr_enter(me);
    stm_status st = stm_btree_engine_insert_concurrent(e2, me, "z", 1, "9", 1);
    stm_ebr_exit(me);
    stm_btree_engine_set_pin_breach_hook_for_test(NULL, NULL);
    stm_test_info("serials %llu %llu %llu, same address %d, breaches %d%s%s",
                  (unsigned long long)other->serial, (unsigned long long)s1,
                  (unsigned long long)e2->serial, (int)same, b.n,
                  b.n ? ": " : "", b.n ? b.what[0] : "");
    STM_ASSERT_OK(st);
    STM_ASSERT(other->serial != 0 && s1 != 0 && e2->serial != 0);
    STM_ASSERT(other->serial != s1 && s1 != e2->serial &&
               other->serial != e2->serial);
    STM_ASSERT_EQ(b.n, 0);
    stm_btree_engine_note_unpinned_resolve(e2);
    stm_btree_engine_destroy(e2);
    stm_btree_engine_destroy(other);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
}

/* ========================================================================= */
/* The cut at the tree's end (eng_split_leaf, at_tail).                       */
/* ========================================================================= */

#define TAIL_VAL   16u
#define TAIL_BYTES 33u          /* a leaf entry: header, key 8, tag, value 16 */
#define TAIL_CAP   (STM_BTREE_ENGINE_NODE_SIZE - STM_BTNODE_HDR_SIZE - \
                    STM_BTNODE_CSUM_SIZE)
#define TAIL_MAX   (TAIL_CAP / TAIL_BYTES)               /* a full leaf  */
#define TAIL_LEFT  ((TAIL_CAP / 10u * 9u) / TAIL_BYTES)  /* a cut's left */

/* One insert: through the messages when `me`, else the serial way. */
static void tail_put(stm_btree_engine *eng, stm_ebr_thread *me, uint64_t id)
{
    uint8_t key[8], val[TAIL_VAL];
    for (unsigned i = 0; i < 8u; i++) key[i] = (uint8_t)(id >> (56u - 8u * i));
    memset(val, (int)(id & 0xffu), sizeof val);
    if (!me) {
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, 8, val, sizeof val));
        return;
    }
    stm_ebr_enter(me);
    STM_ASSERT_OK(stm_btree_engine_insert_concurrent(eng, me, key, 8, val,
                                                     sizeof val));
    stm_ebr_exit(me);
}

static uint64_t tail_leaves(stm_btree_engine *eng)
{
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    return d.leaves;
}

/* Ascending keys fill their leaves, by every way an entry reaches a leaf:
 * serial, a message flushed at the commit, a message flushed when a buffer
 * is full. Descending keys do not: the cut is made at the end alone. */
STM_TEST(engine_ascending_keys_fill_their_leaves) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    static const struct { bool msgs; uint32_t n, every; } way[] = {
        { false, 30000u, 30000u }, { false, 30000u, 700u },
        { true,  30000u, 30000u }, { true,  30000u, 700u },
        { true,  3000u,  40u },
    };
    for (size_t w = 0; w < sizeof way / sizeof way[0]; w++) {
        for (unsigned down = 0; down < 2u; down++) {
            memstore ms; memstore_init(&ms);
            stm_btree_crypt_ctx cx = test_cx();
            stm_btree_engine *eng = NULL;
            STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0,
                                                  &eng));
            uint64_t gen = 1, rp = 0; uint8_t rc[32];
            for (uint32_t i = 0; i < way[w].n; i++) {
                tail_put(eng, way[w].msgs ? me : NULL,
                         down ? way[w].n - i : i);
                if ((i + 1u) % way[w].every == 0 || i + 1u == way[w].n)
                    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen++, &rp, rc));
            }
            uint64_t leaves = tail_leaves(eng);
            uint64_t cut = 1;
            for (uint32_t left = way[w].n; left > TAIL_MAX; left -= TAIL_LEFT)
                cut++;
            if (!down) STM_ASSERT_EQ(leaves, cut);
            else       STM_ASSERT_TRUE(leaves >= cut + cut / 2u);
            STM_ASSERT_OK(stm_btree_engine_verify(eng));
            stm_btree_engine_stats st;
            STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
            STM_ASSERT_EQ(st.n_keys, (uint64_t)way[w].n);
            stm_btree_engine_destroy(eng);
            memstore_destroy(&ms);
        }
    }
    stm_ebr_thread_free(me);
}

/* The bound against a leaf that is cut nearly full. A tree of full leaves
 * is durable; then blocks of a tenth of a leaf go in right behind the last
 * key of one leaf, each block below the one before and ascending inside, so
 * the key that overfills the leaf is always its last. In the tree's last
 * leaf the first block pays for the cut and the second for the split of
 * what it left. */
STM_TEST(engine_commit_bound_holds_behind_a_nearly_full_leaf) {
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    const uint32_t base = 6u * TAIL_LEFT, block = TAIL_MAX - TAIL_LEFT + 1u;
    for (unsigned msgs = 0; msgs < 2u; msgs++) {
        for (uint32_t leaf = 2; leaf < 6u; leaf += 3u) {
            for (uint32_t blocks = 1; blocks <= 128u; blocks *= 2u) {
                memstore ms; memstore_init(&ms);
                stm_btree_crypt_ctx cx = test_cx();
                stm_btree_engine *eng = NULL;
                STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx,
                                                      0, &eng));
                for (uint32_t i = 0; i < base; i++)
                    tail_put(eng, NULL, (uint64_t)(i + 1u) << 32);
                uint64_t rp = 0; uint8_t rc[32];
                STM_ASSERT_OK(stm_btree_engine_commit(eng, 1, &rp, rc));
                STM_ASSERT_EQ(tail_leaves(eng), 6u);

                uint64_t last = (uint64_t)((leaf + 1u) * TAIL_LEFT) << 32;
                for (uint32_t b = 0; b < blocks; b++)
                    for (uint32_t i = 0; i < block; i++)
                        tail_put(eng, msgs ? me : NULL,
                                 last + (uint64_t)(blocks - b) * 1000u + i);
                /* The engine counts messages; serial inserts are claimed. */
                stm_btree_engine_claim c = {
                    .puts = msgs ? 0u : (uint64_t)blocks * block,
                    .put_bytes = msgs ? 0u
                                      : (uint64_t)blocks * block * TAIL_BYTES,
                    .reach = msgs ? 0u : 1u,
                };
                stm_btree_engine_debt d;
                STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
                uint64_t bound = stm_btree_engine_commit_bound(&d, &c);
                stm_btree_engine_debt after;
                stm_btree_engine_debt_after(&d, &c, &after);
                size_t before = ms.n;
                STM_ASSERT_OK(stm_btree_engine_commit(eng, 2, &rp, rc));
                if ((uint64_t)(ms.n - before) > bound ||
                    tail_leaves(eng) > after.leaves)
                    fprintf(stderr, "    msgs %u leaf %u blocks %u: wrote %zu, "
                            "bound %llu; leaves %llu, bound %llu\n", msgs, leaf,
                            blocks, ms.n - before, (unsigned long long)bound,
                            (unsigned long long)tail_leaves(eng),
                            (unsigned long long)after.leaves);
                STM_ASSERT_TRUE((uint64_t)(ms.n - before) <= bound);
                STM_ASSERT_TRUE(tail_leaves(eng) <= after.leaves);
                STM_ASSERT_OK(stm_btree_engine_verify(eng));
                stm_btree_engine_destroy(eng);
                memstore_destroy(&ms);
            }
        }
    }
    stm_ebr_thread_free(me);
}

/* Only the last key cuts the last leaf: one full leaf whose first key came
 * last is halved, and both halves have room for more. */
STM_TEST(engine_only_the_last_key_of_the_tree_cuts_its_leaf) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0, &eng));
    const uint32_t more = TAIL_MAX / 4u;
    for (uint32_t i = 0; i < TAIL_MAX + 1u + more; i++)
        tail_put(eng, NULL, 100000u - i);
    /* In memory: a commit's merges would hide a cut-off piece. */
    STM_ASSERT_FALSE(eng->root->is_leaf);
    STM_ASSERT_EQ(eng->root->n_pivots, 1u);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* A run of ascending keys inside the tree halves its leaves as any other
 * order does, wherever it lies: also when the root splits in the middle of
 * the flush and the run is then at the end of the left part, which is not
 * the end of the tree. One flush of one buffer; counted in memory. */
STM_TEST(engine_a_run_inside_the_tree_splits_in_halves) {
    const uint32_t base = 156u, run = 3000u;
    uint64_t want = 0;
    for (uint32_t leaf = 66; leaf <= 90u; leaf++) {
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        stm_btree_engine *eng = NULL;
        STM_ASSERT_OK(stm_btree_engine_create(&g_memstore_vt, &ms, &cx, 0,
                                              &eng));
        for (uint32_t i = 0; i < base * TAIL_LEFT; i++)
            tail_put(eng, NULL, (uint64_t)(i + 1u) << 32);
        eng_node *root = eng->root;
        STM_ASSERT_EQ(root->n_pivots + 1u, base);
        STM_ASSERT_TRUE(root->children[0].is_leaf);

        eng_msg *msgs = calloc(run, sizeof *msgs);
        STM_ASSERT(msgs != NULL);
        uint64_t first = ((uint64_t)((leaf + 1u) * TAIL_LEFT) << 32) + 1u;
        for (uint32_t i = 0; i < run; i++) {
            eng_msg *m = &msgs[i];
            m->op  = ENG_DELTA_INSERT;
            m->seq = 1u + i;
            m->key = malloc(8);
            m->value = calloc(1, TAIL_VAL);
            STM_ASSERT(m->key != NULL && m->value != NULL);
            for (unsigned b = 0; b < 8u; b++)
                m->key[b] = (uint8_t)((first + i) >> (56u - 8u * b));
            m->key_len   = 8;
            m->value_len = TAIL_VAL;
        }
        root->buf_msgs  = msgs;
        root->buf_count = run;
        eng_split_vec vec = { 0 };
        STM_ASSERT_OK(eng_flush_node(eng, root, 0, true, &vec, NULL));
        STM_ASSERT_EQ(vec.n, 1u);                   /* the root did split */
        uint64_t leaves = root->n_pivots + 1u;
        for (uint32_t i = 0; i < vec.n; i++)
            leaves += vec.v[i].right->n_pivots + 1u;
        if (want == 0) want = leaves;
        STM_ASSERT_EQ(leaves, want);
        STM_ASSERT_TRUE(leaves - base >= run / (TAIL_MAX / 2u + 1u));
        eng_split_vec_free_deep(&vec);
        stm_btree_engine_destroy(eng);
        memstore_destroy(&ms);
    }
}

/* ---- A tree with a node that does not read. ------------------------------ */

enum { UNR_NK = 4000u };        /* idle_tree's */

static void unr_key(char key[200], uint32_t id)
{
    memset(key, 'k', 200);
    char head[16];
    snprintf(head, sizeof head, "%08u", id);
    memcpy(key, head, 8);
}

typedef struct { uint64_t v[1024]; size_t n; } unr_nodes;

static int unr_node_cb(uint64_t paddr, void *ctx)
{
    unr_nodes *l = ctx;
    STM_ASSERT_TRUE(l->n < 1024u);
    l->v[l->n++] = paddr;
    return 0;
}

static void unr_flip(memstore *ms, uint64_t paddr)
{
    ((uint8_t *)ms->slots[paddr - 1u])[5000] ^= 0x40u;
}

static bool unr_damage(stm_status s)
{
    return s == STM_ECORRUPT || s == STM_EBADTAG;
}

static stm_btree_engine *unr_open(memstore *ms, const stm_btree_crypt_ctx *cx,
                                  uint64_t rp, uint64_t gen, const uint8_t rc[32],
                                  bool past)
{
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_btree_engine_open(&g_memstore_vt, ms, cx, 0, rp, gen, rc,
                                        &eng));
    if (past) stm_btree_engine_go_past_unreadable(eng);
    return eng;
}

/* The two cuts; t_again: the nodes of the last one that read after all. */
static uint64_t t_again;

static stm_status t_cut_range(stm_btree_engine *eng, const void *lo, size_t lo_len,
                              const void *hi, size_t hi_len, uint64_t most,
                              uint64_t *cut)
{
    return stm_btree_engine_cut_unreadable(eng, lo, lo_len, hi, hi_len, most, cut,
                                           &t_again);
}

/* Whether a damaged node is noted that no cut has looked at. */
static bool t_leaves_out(stm_btree_engine *eng)
{
    uint64_t since = 0;
    return stm_btree_engine_left_out(eng, &since) + since != 0u;
}

static stm_status t_cut_found(stm_btree_engine *eng, uint64_t most, uint64_t *cut)
{
    return stm_btree_engine_cut_left_out(eng, most, cut, &t_again);
}

/* A commit with nothing to write: what was found up to here may go after it. */
static void t_idle_commit(stm_btree_engine *eng, uint64_t gen)
{
    uint64_t rp = 0;
    uint8_t rc[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, gen, &rp, rc));
}

/* A commit does without the merge that would need a neighbour it cannot read: every
 * leaf in turn, with everything else deleted. What the leaf holds is there once it
 * reads again. */
static void unr_delete_beside(bool concurrent)
{
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *me = stm_ebr_register();
    STM_ASSERT_TRUE(me != NULL);
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    unr_nodes l = { .n = 0 };
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_destroy(eng);
    size_t leaves = 0;
    char key[200];
    for (size_t i = 0; i < l.n; i += 5u) {
        unr_flip(&ms, l.v[i]);
        eng = unr_open(&ms, &cx, rp, 1u, rc, false);
        stm_btree_engine_debt d;
        const stm_status ds = stm_btree_engine_debt_get(eng, &d);
        if (ds != STM_OK) {             /* no leaf: such a tree takes no commit */
            STM_ASSERT_TRUE(unr_damage(ds));
            stm_btree_engine_destroy(eng);
            unr_flip(&ms, l.v[i]);
            continue;
        }
        leaves++;
        uint32_t held = 0;
        stm_ebr_enter(me);
        for (uint32_t id = 0; id < UNR_NK; id++) {
            unr_key(key, id);
            bool found = false;
            void *v = NULL;
            size_t vl = 0;
            stm_status s = stm_btree_engine_lookup(eng, key, sizeof key, &found,
                                                   &v, &vl);
            free(v);
            if (s != STM_OK) {
                STM_ASSERT_TRUE(unr_damage(s));
                held++;
                continue;
            }
            STM_ASSERT_TRUE(found);
            if (concurrent)
                STM_ASSERT_OK(stm_btree_engine_delete_concurrent(eng, me, key,
                                                                 sizeof key));
            else
                STM_ASSERT_OK(stm_btree_engine_delete(eng, key, sizeof key,
                                                      &found));
        }
        stm_ebr_exit(me);
        STM_ASSERT_TRUE(held != 0u && held < 200u);
        uint64_t rp2 = 0;
        uint8_t rc2[32];
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 2u, &rp2, rc2));
        stm_btree_engine_destroy(eng);
        unr_flip(&ms, l.v[i]);
        eng = unr_open(&ms, &cx, rp2, 2u, rc2, false);
        STM_ASSERT_OK(stm_btree_engine_verify(eng));
        stm_btree_engine_stats st;
        STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
        STM_ASSERT_EQ(st.n_keys, (uint64_t)held);
        stm_btree_engine_destroy(eng);
    }
    STM_ASSERT_TRUE(leaves >= 10u);
    memstore_destroy(&ms);
    stm_ebr_thread_free(me);
    while (stm_ebr_try_advance() > 0) { }
}

STM_TEST(engine_a_commit_goes_past_a_neighbour_that_does_not_read) {
    unr_delete_beside(false);
}

STM_TEST(engine_a_commit_goes_past_such_a_neighbour_in_a_clone) {
    unr_delete_beside(true);
}

/* Every node in turn, the root among them, goes out with what is under it: the tree
 * reads whole again, has every other key and takes those that went, and its commit
 * keeps to the bound of one delete. */
STM_TEST(engine_a_cut_takes_out_what_does_not_read) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    unr_nodes l = { .n = 0 };
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_debt whole;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    STM_ASSERT_TRUE(whole.height >= 3u &&
                    l.n == (size_t)(whole.internal + whole.leaves));
    uint64_t cut = 9u;
    STM_ASSERT_ERR(t_cut_range(eng, "0", 1, "z", 1, 1u, &cut),
                   STM_ENOTSUPPORTED);
    STM_ASSERT_EQ(cut, 0u);
    STM_ASSERT_ERR(t_cut_range(eng, "0", 1, "z", 1, 0u, &cut),
                   STM_EINVAL);
    stm_btree_engine_destroy(eng);

    size_t inner = 0;
    char key[200];
    for (size_t i = 0; i < l.n; i++) {
        unr_flip(&ms, l.v[i]);
        eng = unr_open(&ms, &cx, rp, 1u, rc, true);
        stm_btree_engine_debt d;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        const bool leaf = d.internal == whole.internal;
        if (!leaf) inner++;
        STM_ASSERT_TRUE(d.internal + d.leaves < whole.internal + whole.leaves ||
                        leaf);
        STM_ASSERT_OK(t_cut_range(eng, "0", 1, "z", 1,
                                                      UINT64_MAX, &cut));
        STM_ASSERT_EQ(cut, 1u);
        STM_ASSERT_OK(t_cut_range(eng, "0", 1, "z", 1,
                                                      UINT64_MAX, &cut));
        STM_ASSERT_EQ(cut, 0u);
        const stm_btree_engine_claim one = { .dels = 1u };
        const size_t before = ms.n;
        uint64_t rp2 = 0;
        uint8_t rc2[32];
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 2u, &rp2, rc2));
        STM_ASSERT_TRUE(ms.n > before &&
                        (uint64_t)(ms.n - before) <=
                            stm_btree_engine_commit_bound(&d, &one));
        stm_btree_engine_debt after, anew;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &after));
        stm_btree_engine_destroy(eng);

        /* Nothing of the damage is left: the medium stays as it is. */
        eng = unr_open(&ms, &cx, rp2, 2u, rc2, false);
        STM_ASSERT_OK(stm_btree_engine_verify(eng));
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &anew));
        STM_ASSERT_TRUE(after.internal == anew.internal &&
                        after.leaves == anew.leaves && after.height == anew.height);
        uint32_t lost = 0, first = UNR_NK;
        for (uint32_t id = 0; id < UNR_NK; id++) {
            unr_key(key, id);
            bool found = false;
            void *v = NULL;
            size_t vl = 0;
            STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v,
                                                  &vl));
            free(v);
            if (found) continue;
            if (first == UNR_NK) first = id;
            STM_ASSERT_EQ(id, first + lost);            /* one stretch */
            lost++;
        }
        STM_ASSERT_TRUE(lost != 0u && (leaf ? lost < 200u : lost > 200u));
        STM_ASSERT_TRUE((i == 0u) == (lost == UNR_NK));
        unr_key(key, first);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key, "x", 1));
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 3u, &rp2, rc2));
        STM_ASSERT_OK(stm_btree_engine_verify(eng));
        stm_btree_engine_destroy(eng);
        unr_flip(&ms, l.v[i]);
    }
    STM_ASSERT_EQ((uint64_t)inner, whole.internal);
    memstore_destroy(&ms);
}

/* Every child of the root is damaged, and one goes with each commit: the root is left
 * with one child that does not read, which cannot take its place yet, and the commit
 * goes on all the same. */
STM_TEST(engine_a_root_keeps_an_only_child_that_does_not_read) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, gen = 1u, cut = 0;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    unr_nodes l = { .n = 0 };
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, gen, rc, false);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_debt whole, d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    STM_ASSERT_EQ(whole.height, 3u);
    stm_btree_engine_destroy(eng);
    unr_nodes child = { .n = 0 };
    for (size_t i = 1; i < l.n; i++) {              /* the root is the first */
        unr_flip(&ms, l.v[i]);
        eng = unr_open(&ms, &cx, rp, gen, rc, false);
        if (stm_btree_engine_debt_get(eng, &d) != STM_OK) child.v[child.n++] = l.v[i];
        stm_btree_engine_destroy(eng);
        unr_flip(&ms, l.v[i]);
    }
    const uint64_t children = child.n;
    STM_ASSERT_TRUE(children >= 2u && children == whole.internal - 1u);
    for (size_t i = 0; i < child.n; i++) unr_flip(&ms, child.v[i]);
    eng = unr_open(&ms, &cx, rp, gen, rc, true);
    for (uint64_t left = children; left != 0u; left--) {
        STM_ASSERT_OK(t_cut_range(eng, "0", 1, "z", 1, 1u, &cut));
        STM_ASSERT_EQ(cut, 1u);
        STM_ASSERT_OK(stm_btree_engine_commit(eng, ++gen, &rp, rc));
    }
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.n_keys == 0u && st.height == 1u);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* Node by node, and up: where every child of a node goes, so does the node. */
STM_TEST(engine_a_cut_of_every_leaf_leaves_an_empty_tree) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, rp2 = 0, cut = 0, n = 0;
    uint8_t rc[32], rc2[32];
    idle_tree(&ms, &cx, &rp, rc);
    unr_nodes l = { .n = 0 };
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_destroy(eng);
    for (size_t i = 0; i < l.n; i++) {
        unr_flip(&ms, l.v[i]);
        eng = unr_open(&ms, &cx, rp, 1u, rc, true);
        stm_btree_engine_debt d;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        stm_btree_engine_destroy(eng);
        eng = unr_open(&ms, &cx, rp, 1u, rc, false);
        if (stm_btree_engine_debt_get(eng, &d) != STM_OK)
            unr_flip(&ms, l.v[i]);                      /* the leaves only */
        else
            n++;
        stm_btree_engine_destroy(eng);
    }
    eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    for (uint64_t left = n; left != 0u; left -= cut) {
        STM_ASSERT_OK(t_cut_range(eng, "0", 1, "z", 1, 7u,
                                                      &cut));
        STM_ASSERT_EQ(cut, left < 7u ? left : 7u);
    }
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2u, &rp2, rc2));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_TRUE(st.n_keys == 0u && st.height == 1u);
    /* And an abort takes a cut back: the durable tree is as it was. */
    stm_btree_engine_destroy(eng);
    eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    uint64_t rg = 0;
    STM_ASSERT_OK(t_cut_range(eng, "0", 1, "z", 1, 1u, &cut));
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, 3u, &rp2, &rg, rc2));
    STM_ASSERT_TRUE(rp2 != rp);
    STM_ASSERT_OK(stm_btree_engine_commit_abort(eng));
    STM_ASSERT_OK(t_cut_range(eng, "0", 1, "z", 1,
                                                  UINT64_MAX, &cut));
    STM_ASSERT_EQ(cut, n);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* A node damaged at two readings stays out of reach, though the medium reads again,
 * and what was counted without it holds over commits, until a cut has taken it out.
 * One bad reading says nothing of the node, nor does an error that is no damage. */
STM_TEST(engine_what_the_debt_left_out_stays_out_of_reach) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, cut = 9u;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    stm_btree_engine_debt whole, d, d2;
    unr_nodes all = { .n = 0 };                 /* the root, and its first child */
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &all));
    stm_btree_engine_destroy(eng);
    eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    fail_reads(&ms, 1u);
    STM_ASSERT_ERR(stm_btree_engine_debt_get(eng, &whole), STM_EIO);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    STM_ASSERT_FALSE(t_leaves_out(eng));
    STM_ASSERT_ERR(t_cut_found(eng, 1u, &cut), STM_ENOTSUPPORTED);
    stm_btree_engine_destroy(eng);
    STM_ASSERT_FALSE(t_leaves_out(NULL));

    char key[200], last[200];
    unr_key(key, 0u);
    unr_key(last, UNR_NK - 1u);
    /* The second reading has it. */
    eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    bool found = false;
    void *v = NULL;
    size_t vl = 0;
    fail_reads(&ms, 1u);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl));
    STM_ASSERT_TRUE(found && ms.read_fail_left == 0u);
    free(v);
    v = NULL;
    STM_ASSERT_FALSE(t_leaves_out(eng));
    stm_btree_engine_destroy(eng);

    for (int child = 0; child < 2; child++) {           /* or the root */
        eng = unr_open(&ms, &cx, rp, 1u, rc, true);
        /* A device's busy is the engine's try-again (btnode_io.c). */
        static const struct { stm_status dev, told; } others[] = {
            { STM_EBUSY, STM_EAGAIN }, { STM_EAGAIN, STM_EAGAIN },
            { STM_ENOMEM, STM_ENOMEM },
        };
        for (size_t i = 0; i < 3u; i++) {
            ms.read_skip = child ? 1u : 0u;
            fail_reads(&ms, 1u);
            ms.read_fail = others[i].dev;
            STM_ASSERT_ERR(stm_btree_engine_debt_get(eng, &d), others[i].told);
            STM_ASSERT_EQ(ms.read_fail_left, 0u);
            STM_ASSERT_FALSE(t_leaves_out(eng));
        }
        ms.read_skip = child ? 1u : 0u;
        fail_reads(&ms, 2u);
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_EQ(ms.read_fail_left, 0u);
        STM_ASSERT_TRUE(t_leaves_out(eng));
        if (!child)
            STM_ASSERT_TRUE(d.internal == 0u && d.leaves == 1u && d.height == 1u);
        else
            STM_ASSERT_TRUE(d.internal == whole.internal - 1u && d.leaves != 0u &&
                            d.leaves < whole.leaves && d.height == whole.height);
        STM_ASSERT_ERR(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v,
                                               &vl), STM_ECORRUPT);
        STM_ASSERT_ERR(stm_btree_engine_insert(eng, key, sizeof key, "x", 1),
                       STM_ECORRUPT);
        uint64_t rp2 = 0;
        uint8_t rc2[32];
        if (child) {
            STM_ASSERT_OK(stm_btree_engine_insert(eng, last, sizeof last, "x", 1));
            STM_ASSERT_OK(stm_btree_engine_commit(eng, 2u, &rp2, rc2));
        }
        /* No reading of the medium, and the answers of before. */
        fail_reads(&ms, 1u);
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d2));
        STM_ASSERT_TRUE(d2.internal == d.internal && d2.leaves == d.leaves &&
                        d2.height == d.height);
        STM_ASSERT_ERR(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v,
                                               &vl), STM_ECORRUPT);
        STM_ASSERT_EQ(ms.read_fail_left, 1u);
        fail_reads(&ms, 0u);
        unr_nodes l = { .n = 0 };
        STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l), STM_ECORRUPT);

        STM_ASSERT_ERR(t_cut_found(eng, 0u, &cut), STM_EINVAL);
        STM_ASSERT_ERR(t_cut_found(NULL, 1u, &cut), STM_EINVAL);
        STM_ASSERT_ERR(stm_btree_engine_cut_left_out(eng, 1u, &cut, NULL), STM_EINVAL);
        STM_ASSERT_TRUE(t_leaves_out(eng));
        unr_flip(&ms, all.v[child]);            /* it is bad now, and stays so */
        if (!child) {
            /* No commit since it was found: not yet. */
            STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
            STM_ASSERT_TRUE(cut == 0u && t_again == 0u &&
                            t_leaves_out(eng));
            t_idle_commit(eng, 2u);
        }
        STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
        STM_ASSERT_TRUE(cut == 1u && t_again == 0u);
        STM_ASSERT_FALSE(t_leaves_out(eng));
        unr_flip(&ms, all.v[child]);
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl));
        STM_ASSERT_FALSE(found);
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key, "x", 1));
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 3u, &rp2, rc2));
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d2));
        stm_btree_engine_destroy(eng);
        eng = unr_open(&ms, &cx, rp2, 3u, rc2, false);
        STM_ASSERT_OK(stm_btree_engine_verify(eng));
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_TRUE(d2.internal == d.internal && d2.leaves == d.leaves &&
                        d2.height == d.height);
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, last, sizeof last, &found, &v, &vl));
        STM_ASSERT_TRUE(found == (child != 0));
        free(v);
        stm_btree_engine_destroy(eng);
    }
    memstore_destroy(&ms);
}

/* A tree that goes past damage is counted from memory as far as it stands there. The
 * root and the first child are read, then go bad on the medium: an op still comes to
 * both, so nobody notes them, neither before a cut elsewhere nor after its commit. */
STM_TEST(engine_what_is_in_memory_is_counted_from_there) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, rp2 = 0, cut = 9u;
    uint8_t rc[32], rc2[32];
    idle_tree(&ms, &cx, &rp, rc);
    stm_btree_engine_debt whole, d;
    unr_nodes l = { .n = 0 };
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    STM_ASSERT_TRUE(whole.internal >= 3u && whole.height == 3u);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_destroy(eng);

    char key[200];
    unr_key(key, 0u);
    bool found = false;
    void *v = NULL;
    size_t vl = 0;
    for (int bad = 0; bad < 2; bad++) {         /* the third node reads, or not */
        eng = unr_open(&ms, &cx, rp, 1u, rc, true);
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl));
        free(v);
        v = NULL;
        unr_flip(&ms, l.v[0]);
        unr_flip(&ms, l.v[1]);
        fail_reads(&ms, bad ? 2u : 0u);
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_EQ(ms.read_fail_left, 0u);
        STM_ASSERT_EQ(t_leaves_out(eng), bad != 0);
        if (!bad) {
            STM_ASSERT_TRUE(d.internal == whole.internal && d.leaves == whole.leaves);
        } else {
            STM_ASSERT_TRUE(d.internal == whole.internal - 1u && d.leaves > 1u &&
                            d.leaves < whole.leaves);
            const uint64_t left = d.leaves;
            t_idle_commit(eng, 2u);
            fail_reads(&ms, 2u);
            STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
            STM_ASSERT_TRUE(cut == 1u && ms.read_fail_left == 0u &&
                            !t_leaves_out(eng));
            STM_ASSERT_OK(stm_btree_engine_commit(eng, 3u, &rp2, rc2));
            STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
            STM_ASSERT_FALSE(t_leaves_out(eng));
            STM_ASSERT_TRUE(d.internal == whole.internal - 1u && d.leaves == left);
        }
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl));
        STM_ASSERT_TRUE(found);
        free(v);
        v = NULL;
        stm_btree_engine_destroy(eng);
        unr_flip(&ms, l.v[0]);
        unr_flip(&ms, l.v[1]);
    }
    memstore_destroy(&ms);
}

/* A cut that meets an error which is no damage ends with it and takes nothing out for
 * it, neither the root nor a child; what it took out before is told. */
STM_TEST(engine_a_cut_ends_with_an_error_that_is_no_damage) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, cut = 9u;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    char key[200], last[200];
    unr_key(key, 0u);
    unr_key(last, UNR_NK - 1u);
    bool found = false;
    void *v = NULL;
    size_t vl = 0;
    stm_btree_engine_debt whole, d;
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    for (int known = 0; known < 2; known++) {
        fail_reads(&ms, 1u);
        ms.read_fail = STM_ENOMEM;
        STM_ASSERT_ERR(known ? t_cut_found(eng, UINT64_MAX, &cut)
                             : t_cut_range(eng, key, sizeof key, last,
                                                               sizeof last, UINT64_MAX,
                                                               &cut),
                       STM_ENOMEM);
        STM_ASSERT_TRUE(cut == 0u && ms.read_fail_left == 0u);
    }
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    STM_ASSERT_TRUE(whole.internal >= 3u);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl));
    STM_ASSERT_TRUE(found);
    free(v);
    v = NULL;
    stm_btree_engine_destroy(eng);

    /* The first child is known to be bad, the second cannot be read just now. */
    unr_nodes l = { .n = 0 };
    eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_destroy(eng);
    unr_flip(&ms, l.v[1]);
    eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(t_leaves_out(eng));
    t_idle_commit(eng, 2u);
    /* Nor the first one, when it is looked at once more. */
    ms.read_skip = 1u;
    fail_reads(&ms, 1u);
    ms.read_fail = STM_ENOMEM;
    STM_ASSERT_ERR(t_cut_found(eng, UINT64_MAX, &cut), STM_ENOMEM);
    STM_ASSERT_TRUE(cut == 0u && t_again == 0u && t_leaves_out(eng));
    ms.read_skip = 2u;                          /* the root is in memory */
    fail_reads(&ms, 1u);
    ms.read_fail = STM_ENOMEM;
    STM_ASSERT_ERR(t_cut_found(eng, UINT64_MAX, &cut), STM_ENOMEM);
    STM_ASSERT_TRUE(cut == 1u && !t_leaves_out(eng));
    STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
    STM_ASSERT_TRUE(cut == 0u && !t_leaves_out(eng));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3u, &rp, rc));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    STM_ASSERT_TRUE(whole.internal == d.internal && whole.leaves == d.leaves);
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, last, sizeof last, &found, &v, &vl));
    STM_ASSERT_TRUE(found);
    free(v);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* A node that is in memory with changes when the walk finds its place on the medium
 * damaged is written elsewhere by the commit. The cut finds nothing to take out, and
 * the tree is counted anew, for it was counted without the node. */
STM_TEST(engine_a_note_of_a_node_in_memory_is_no_loss) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, cut = 9u;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    stm_btree_engine_debt whole, d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    stm_btree_engine_destroy(eng);
    char key[200];
    unr_key(key, 0u);
    eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key, "x", 1));
    ms.read_skip = 1u;
    fail_reads(&ms, 2u);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.internal, whole.internal - 1u);
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2u, &rp, rc));
    STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
    STM_ASSERT_TRUE(cut == 0u && t_again == 0u);
    STM_ASSERT_FALSE(t_leaves_out(eng));
    t_idle_commit(eng, 3u);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.internal == whole.internal && d.leaves == whole.leaves);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_stats st;
    STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
    STM_ASSERT_EQ(st.n_keys, (uint64_t)UNR_NK);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* The cut that went through the whole tree drops such a note, and only what was noted
 * before the last commit: a leaf that was found since keeps its note, and goes after the
 * next one. */
STM_TEST(engine_a_young_note_outlives_the_cut_that_drops_an_old_one) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, cut = 9u, since = 9u;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    char key[200];
    unr_key(key, 0u);
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key, "x", 1));
    ms.read_skip = 1u;
    fail_reads(&ms, 2u);
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 2u, &rp, rc));
    STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 1u && since == 0u);

    unr_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    unr_flip(&ms, l.v[l.n - 1u]);               /* the last leaf, which nothing changed */
    l.n = 0;
    STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l), STM_ECORRUPT);
    STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 1u && since == 1u);
    STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
    STM_ASSERT_TRUE(cut == 0u && t_again == 0u);
    STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 0u && since == 1u);
    t_idle_commit(eng, 3u);
    STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
    STM_ASSERT_TRUE(cut == 1u && t_again == 0u && !t_leaves_out(eng));
    t_idle_commit(eng, 4u);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* One walk finds every damaged node, the leaves among them; the cut of those reads no
 * leaf but them, and takes as many at a time as it may. */
STM_TEST(engine_one_walk_finds_all_that_is_damaged) {
    enum { BAD = 5 };
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, cut = 9u;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    unr_nodes l = { .n = 0 }, seen = { .n = 0 };
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_debt whole, d;
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    stm_btree_engine_destroy(eng);
    /* Leaves only: a tree that does not go past damage counts without reading them. */
    size_t bad = 0;
    for (size_t i = l.n; i-- > 0u && bad < (size_t)BAD; ) {
        unr_flip(&ms, l.v[i]);
        eng = unr_open(&ms, &cx, rp, 1u, rc, false);
        if (stm_btree_engine_debt_get(eng, &d) == STM_OK) bad++;
        else                                              unr_flip(&ms, l.v[i]);
        stm_btree_engine_destroy(eng);
        i -= i > 3u ? 3u : 0u;
    }
    STM_ASSERT_EQ(bad, (size_t)BAD);
    eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_TRUE(unr_damage(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &seen)));
    STM_ASSERT_FALSE(t_leaves_out(eng));
    stm_btree_engine_destroy(eng);

    eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    seen.n = 0;
    STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &seen), STM_ECORRUPT);
    STM_ASSERT_TRUE(t_leaves_out(eng));
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_TRUE(d.internal == whole.internal && d.leaves == whole.leaves);
    t_idle_commit(eng, 2u);
    /* No leaf is read for it but what is noted, and that twice. */
    ms.read_skip = (uint32_t)whole.internal + 2u * 2u;
    fail_reads(&ms, 1u);
    STM_ASSERT_OK(t_cut_found(eng, 2u, &cut));
    STM_ASSERT_TRUE(cut == 2u && t_leaves_out(eng));
    STM_ASSERT_EQ(ms.read_fail_left, 1u);
    ms.read_skip = 0u;
    fail_reads(&ms, 0u);
    STM_ASSERT_OK(t_cut_found(eng, (uint64_t)BAD - 2u, &cut));
    STM_ASSERT_TRUE(cut == (uint64_t)BAD - 2u && !t_leaves_out(eng));
    /* Every internal node is in memory now: what it still read would be a leaf. */
    fail_reads(&ms, 1u);
    STM_ASSERT_OK(t_cut_found(eng, 1u, &cut));
    STM_ASSERT_TRUE(cut == 0u && !t_leaves_out(eng));
    STM_ASSERT_EQ(ms.read_fail_left, 1u);
    fail_reads(&ms, 0u);
    uint64_t rp2 = 0;
    uint8_t rc2[32];
    STM_ASSERT_OK(stm_btree_engine_commit(eng, 3u, &rp2, rc2));
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
    STM_ASSERT_EQ(d.leaves, whole.leaves - (uint64_t)BAD);
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* A node that failed two readings and reads when a cut looks at it is no loss: the
 * root, a node under it and a leaf, by either cut. It stays, and in memory, so that who
 * asked for the cut gets there though the device goes away again; every key is there,
 * and from the next commit on the tree is counted whole. */
STM_TEST(engine_a_node_that_reads_again_is_not_cut) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, cut = 9u;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    char key[200];
    unr_key(key, 0u);
    stm_btree_engine_debt whole, d;
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &whole));
    STM_ASSERT_EQ(whole.height, 3u);
    stm_btree_engine_destroy(eng);
    for (unsigned at = 0; at < 6u; at++) {      /* down the path to the first key */
        const uint32_t depth = at / 2u;
        const bool found_cut = at % 2u != 0u;
        bool found = false;
        void *v = NULL;
        size_t vl = 0;
        eng = unr_open(&ms, &cx, rp, 1u, rc, true);
        ms.read_skip = depth;
        fail_reads(&ms, 2u);
        STM_ASSERT_ERR(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl),
                       STM_ECORRUPT);
        STM_ASSERT_TRUE(ms.read_fail_left == 0u && t_leaves_out(eng));
        if (found_cut) {
            STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
            STM_ASSERT_TRUE(cut == 0u && t_again == 0u &&
                            t_leaves_out(eng));
            t_idle_commit(eng, 2u);
            STM_ASSERT_OK(t_cut_found(eng, 1u, &cut));
        } else {
            STM_ASSERT_OK(t_cut_range(eng, key, sizeof key, key, sizeof key, 1u, &cut));
        }
        STM_ASSERT_TRUE(cut == 0u && t_again == 1u && !t_leaves_out(eng));
        ms.read_skip = 2u - depth;
        fail_reads(&ms, 1u);
        STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl));
        STM_ASSERT_TRUE(found && ms.read_fail_left == 1u && ms.read_skip == 0u);
        free(v);
        fail_reads(&ms, 0u);
        t_idle_commit(eng, 3u);
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_TRUE(d.internal == whole.internal && d.leaves == whole.leaves &&
                        d.height == whole.height);
        stm_btree_engine_stats st;
        STM_ASSERT_OK(stm_btree_engine_stats_get(eng, &st));
        STM_ASSERT_EQ(st.n_keys, (uint64_t)UNR_NK);
        stm_btree_engine_destroy(eng);
    }
    memstore_destroy(&ms);
}

/* What was found since the last commit waits, and what was found before it goes, of two
 * nodes of one tree; the one that waits is still left out, and goes after the next. */
STM_TEST(engine_a_cut_waits_for_a_commit_after_the_find) {
    memstore ms; memstore_init(&ms);
    stm_btree_crypt_ctx cx = test_cx();
    uint64_t rp = 0, cut = 9u;
    uint8_t rc[32];
    idle_tree(&ms, &cx, &rp, rc);
    unr_nodes l = { .n = 0 };
    stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
    stm_btree_engine_destroy(eng);
    char key[200], last[200];
    unr_key(key, 0u);
    unr_key(last, UNR_NK - 1u);
    bool found = false;
    void *v = NULL;
    size_t vl = 0;
    unr_flip(&ms, l.v[2]);                      /* the first leaf, and the last */
    unr_flip(&ms, l.v[l.n - 1u]);
    eng = unr_open(&ms, &cx, rp, 1u, rc, true);
    STM_ASSERT_ERR(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl),
                   STM_ECORRUPT);
    t_idle_commit(eng, 2u);
    STM_ASSERT_ERR(stm_btree_engine_lookup(eng, last, sizeof last, &found, &v, &vl),
                   STM_ECORRUPT);
    STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
    STM_ASSERT_TRUE(cut == 1u && t_again == 0u && t_leaves_out(eng));
    STM_ASSERT_OK(stm_btree_engine_lookup(eng, key, sizeof key, &found, &v, &vl));
    STM_ASSERT_FALSE(found);
    STM_ASSERT_ERR(stm_btree_engine_lookup(eng, last, sizeof last, &found, &v, &vl),
                   STM_ECORRUPT);
    STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
    STM_ASSERT_TRUE(cut == 0u && t_leaves_out(eng));
    t_idle_commit(eng, 3u);
    STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
    STM_ASSERT_TRUE(cut == 1u && !t_leaves_out(eng));
    t_idle_commit(eng, 4u);
    STM_ASSERT_OK(stm_btree_engine_verify(eng));
    stm_btree_engine_destroy(eng);
    memstore_destroy(&ms);
}

/* An internal node that does not read just then is passed over with all that is under it,
 * so a leaf there that was found before keeps its note. The look that has the node back
 * goes no further: nobody has counted what is under it, and the way down to a leaf that
 * goes is written. That leaf goes after the next commit. The same under the root. */
STM_TEST(engine_a_note_under_a_node_passed_over_stays) {
    for (size_t over = 0; over < 2u; over++) {
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        uint64_t rp = 0, cut = 9u, since = 9u;
        uint8_t rc[32];
        idle_tree(&ms, &cx, &rp, rc);
        unr_nodes l = { .n = 0 };
        stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
        STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
        stm_btree_engine_destroy(eng);
        unr_flip(&ms, l.v[2]);                  /* the first leaf */
        eng = unr_open(&ms, &cx, rp, 1u, rc, true);
        unr_nodes seen = { .n = 0 };
        STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &seen), STM_ECORRUPT);
        STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 0u && since == 1u);
        t_idle_commit(eng, 2u);
        STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 1u && since == 0u);

        unr_flip(&ms, l.v[over]);               /* the root, or the one under it */
        STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
        STM_ASSERT_TRUE(cut == 0u && t_again == 0u);
        STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 1u && since == 1u);
        t_idle_commit(eng, 3u);
        unr_flip(&ms, l.v[over]);
        STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
        STM_ASSERT_TRUE(cut == 0u && t_again == 1u);
        STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 1u && since == 0u);
        t_idle_commit(eng, 4u);
        stm_btree_engine_debt d;
        STM_ASSERT_OK(stm_btree_engine_debt_get(eng, &d));
        STM_ASSERT_TRUE(d.internal > 1u);
        STM_ASSERT_OK(t_cut_found(eng, UINT64_MAX, &cut));
        STM_ASSERT_TRUE(cut == 1u && t_again == 0u && !t_leaves_out(eng));
        t_idle_commit(eng, 5u);
        STM_ASSERT_OK(stm_btree_engine_verify(eng));
        stm_btree_engine_destroy(eng);
        memstore_destroy(&ms);
    }
}

/* An op that is on its way to a key cannot wait: its cut goes on under a node that reads
 * again, the root or the one under it, and takes the damaged leaf below in the same call. */
STM_TEST(engine_a_cut_on_the_way_goes_on_under_what_reads_again) {
    for (size_t over = 0; over < 2u; over++) {
        memstore ms; memstore_init(&ms);
        stm_btree_crypt_ctx cx = test_cx();
        uint64_t rp = 0, cut = 9u, since = 9u;
        uint8_t rc[32];
        idle_tree(&ms, &cx, &rp, rc);
        unr_nodes l = { .n = 0 }, seen = { .n = 0 };
        stm_btree_engine *eng = unr_open(&ms, &cx, rp, 1u, rc, false);
        STM_ASSERT_OK(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &l));
        stm_btree_engine_destroy(eng);
        unr_flip(&ms, l.v[over]);
        unr_flip(&ms, l.v[2]);                  /* the first leaf */
        eng = unr_open(&ms, &cx, rp, 1u, rc, true);
        STM_ASSERT_ERR(stm_btree_engine_walk_paddrs(eng, unr_node_cb, &seen), STM_ECORRUPT);
        STM_ASSERT_TRUE(stm_btree_engine_left_out(eng, &since) == 0u && since == 1u);
        unr_flip(&ms, l.v[over]);
        char key[200];
        unr_key(key, 0u);
        STM_ASSERT_OK(t_cut_range(eng, key, sizeof key, key, sizeof key, UINT64_MAX, &cut));
        STM_ASSERT_TRUE(cut == 1u && t_again == 1u && !t_leaves_out(eng));
        STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key, "x", 1));
        STM_ASSERT_OK(stm_btree_engine_commit(eng, 2u, &rp, rc));
        STM_ASSERT_OK(stm_btree_engine_verify(eng));
        stm_btree_engine_destroy(eng);
        memstore_destroy(&ms);
    }
}

STM_TEST_MAIN("btree_engine")
