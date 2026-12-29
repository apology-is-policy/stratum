/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * CAS-tier index tests (P7-CAS, v18).
 *
 *   see include/stratum/cas.h -- public API.
 *   see src/cas/cas_index.c -- implementation.
 *   see specs/cas.tla -- formal model.
 *
 * Coverage corresponds 1:1 to cas.tla's invariants + actions:
 *   - CASIndexUnique (one entry per hash; insert refuses dup).
 *   - LengthPositive (length ≥ 1).
 *   - BirthTxgBound (gen ≤ current_txg).
 *   - PaddrFreshness (within-set + cross-set distinct paddrs).
 *   - CASReplicasDisjoint (cross-entry paddr collision refused).
 *   - RefcountConsistent (refcount tracks live cold-extent refs).
 *
 * Plus action-level: Insert / Ref / Deref / GC / Lookup / Iter / Count
 * + AdvanceTxg + lifecycle, and the index's tree on the disk.
 */
#include "tharness.h"
#include "test_cx.h"

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/cas.h>
#include <stratum/crypto.h>
#include <stratum/types.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Convenience: build a 32-byte hash with a single byte set + zero rest.
 * Used to generate distinct test hashes deterministically. */
static void mkhash(uint8_t out[STM_CAS_HASH_LEN], uint8_t marker) {
    memset(out, 0, STM_CAS_HASH_LEN);
    out[0] = marker;
    /* Trailing bytes vary too so adjacent markers' hashes differ in
     * more than one bit (helps catch byte-shift errors). */
    out[STM_CAS_HASH_LEN - 1] = (uint8_t)(0xFFu - marker);
}

/* ------------------------------------------------------------------ */
/* Lifecycle.                                                          */
/* ------------------------------------------------------------------ */

STM_TEST(cas_index_create_initial_state) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(0, &idx));
    STM_ASSERT_TRUE(idx != NULL);

    size_t n = 999;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    uint64_t txg = 999;
    STM_ASSERT_OK(stm_cas_index_current_txg(idx, &txg));
    STM_ASSERT_EQ(txg, (uint64_t)0);

    stm_cas_index_close(idx);
}

STM_TEST(cas_index_create_rejects_null) {
    STM_ASSERT_ERR(stm_cas_index_create(0, NULL), STM_EINVAL);
}

STM_TEST(cas_index_close_handles_null) {
    stm_cas_index_close(NULL);
}

STM_TEST(cas_index_advance_txg) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(10, &idx));
    STM_ASSERT_OK(stm_cas_index_advance_txg(idx, 15));
    uint64_t t = 0;
    STM_ASSERT_OK(stm_cas_index_current_txg(idx, &t));
    STM_ASSERT_EQ(t, (uint64_t)15);
    /* Equal-value advance: no-op. */
    STM_ASSERT_OK(stm_cas_index_advance_txg(idx, 15));
    /* Regression refused. */
    STM_ASSERT_ERR(stm_cas_index_advance_txg(idx, 14), STM_EINVAL);
    STM_ASSERT_OK(stm_cas_index_current_txg(idx, &t));
    STM_ASSERT_EQ(t, (uint64_t)15);
    STM_ASSERT_ERR(stm_cas_index_advance_txg(NULL, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_index_current_txg(NULL, &t), STM_EINVAL);
    stm_cas_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Insert (cas.tla::MigrateToCold's CAS-miss branch).                  */
/* ------------------------------------------------------------------ */

STM_TEST(cas_insert_basic) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x01);
    uint64_t paddrs[2] = { 100u, 200u };
    STM_ASSERT_OK(stm_cas_insert(idx, h, paddrs, 2, /*length=*/4096, /*gen=*/3));

    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    stm_cas_record r;
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.refcount,   1u);
    STM_ASSERT_EQ(r.length,     (uint64_t)4096);
    STM_ASSERT_EQ(r.gen,        (uint64_t)3);
    STM_ASSERT_EQ(r.n_replicas, (uint8_t)2);
    STM_ASSERT_EQ(r.paddrs[0],  (uint64_t)100);
    STM_ASSERT_EQ(r.paddrs[1],  (uint64_t)200);
    /* Trailing slots zero. */
    STM_ASSERT_EQ(r.paddrs[2],  (uint64_t)0);
    STM_ASSERT_EQ(r.paddrs[3],  (uint64_t)0);

    stm_cas_index_close(idx);
}

STM_TEST(cas_insert_rejects_invalid_args) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x42);
    uint64_t paddrs[1] = { 100u };

    STM_ASSERT_ERR(stm_cas_insert(NULL, h, paddrs, 1, 1, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_insert(idx, NULL, paddrs, 1, 1, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_insert(idx, h, NULL, 1, 1, 0), STM_EINVAL);
    /* length == 0 — LengthPositive. */
    STM_ASSERT_ERR(stm_cas_insert(idx, h, paddrs, 1, 0, 0), STM_EINVAL);
    /* n_paddrs out of bounds. */
    STM_ASSERT_ERR(stm_cas_insert(idx, h, paddrs, 0, 1, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_insert(idx, h, paddrs, STM_CAS_MAX_REPLICAS + 1u,
                                    1, 0), STM_EINVAL);
    /* paddr == 0. */
    {
        uint64_t bad[1] = { 0 };
        STM_ASSERT_ERR(stm_cas_insert(idx, h, bad, 1, 1, 0), STM_EINVAL);
    }
    /* Within-set duplicate. */
    {
        uint64_t bad[2] = { 100u, 100u };
        STM_ASSERT_ERR(stm_cas_insert(idx, h, bad, 2, 1, 0), STM_EINVAL);
    }
    /* gen > current_txg. */
    STM_ASSERT_ERR(stm_cas_insert(idx, h, paddrs, 1, 1, /*gen=*/6), STM_EINVAL);
    /* Hash all-zero — sentinel. */
    {
        uint8_t zeros[STM_CAS_HASH_LEN] = {0};
        STM_ASSERT_ERR(stm_cas_insert(idx, zeros, paddrs, 1, 1, 0), STM_EINVAL);
    }
    /* Index is still empty. */
    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    stm_cas_index_close(idx);
}

STM_TEST(cas_insert_refuses_duplicate_hash) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x01);
    uint64_t paddrs1[1] = { 100u };
    uint64_t paddrs2[1] = { 200u };
    STM_ASSERT_OK(stm_cas_insert(idx, h, paddrs1, 1, 4096, 0));
    /* Same hash, different paddrs — caller must use _ref instead. */
    STM_ASSERT_ERR(stm_cas_insert(idx, h, paddrs2, 1, 4096, 0), STM_EEXIST);

    /* The original entry is still intact. */
    stm_cas_record r;
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.paddrs[0], (uint64_t)100);
    STM_ASSERT_EQ(r.refcount,  1u);

    stm_cas_index_close(idx);
}

STM_TEST(cas_insert_refuses_paddr_collision_across_entries) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h1[STM_CAS_HASH_LEN]; mkhash(h1, 0x01);
    uint8_t h2[STM_CAS_HASH_LEN]; mkhash(h2, 0x02);
    uint64_t paddrs1[2] = { 100u, 200u };
    uint64_t paddrs2[2] = { 200u, 300u };  /* shares 200 with entry 1 */
    STM_ASSERT_OK(stm_cas_insert(idx, h1, paddrs1, 2, 4096, 0));
    STM_ASSERT_ERR(stm_cas_insert(idx, h2, paddrs2, 2, 4096, 0), STM_EEXIST);

    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    stm_cas_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Ref / Deref (cas.tla refcount maintenance).                         */
/* ------------------------------------------------------------------ */

STM_TEST(cas_ref_bumps_refcount) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x01);
    uint64_t paddrs[1] = { 100u };
    STM_ASSERT_OK(stm_cas_insert(idx, h, paddrs, 1, 4096, 0));

    STM_ASSERT_OK(stm_cas_ref(idx, h));
    stm_cas_record r;
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.refcount, 2u);

    STM_ASSERT_OK(stm_cas_ref(idx, h));
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.refcount, 3u);

    stm_cas_index_close(idx);
}

STM_TEST(cas_ref_refuses_missing_hash) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));
    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x42);
    STM_ASSERT_ERR(stm_cas_ref(idx, h), STM_ENOENT);
    STM_ASSERT_ERR(stm_cas_ref(NULL, h), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_ref(idx, NULL), STM_EINVAL);
    stm_cas_index_close(idx);
}

STM_TEST(cas_deref_decrements_refcount) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x01);
    uint64_t paddrs[1] = { 100u };
    STM_ASSERT_OK(stm_cas_insert(idx, h, paddrs, 1, 4096, 0));
    STM_ASSERT_OK(stm_cas_ref(idx, h));    /* refcount=2 */

    STM_ASSERT_OK(stm_cas_deref(idx, h));
    stm_cas_record r;
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.refcount, 1u);

    STM_ASSERT_OK(stm_cas_deref(idx, h));
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.refcount, 0u);
    /* Entry stays in the index — explicit GC required. */
    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    /* Decrementing past 0 — caller bug. */
    STM_ASSERT_ERR(stm_cas_deref(idx, h), STM_EINVAL);

    /* Several at once: all of them, or none where there are not so many. */
    for (int i = 0; i < 5; i++) STM_ASSERT_OK(stm_cas_ref(idx, h));
    STM_ASSERT_ERR(stm_cas_deref_many(idx, h, 6u), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_deref_many(idx, h, UINT64_C(1) << 32), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_deref_many(idx, h, 0u), STM_EINVAL);
    STM_ASSERT_OK(stm_cas_deref_many(idx, h, 3u));
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.refcount, 2u);
    STM_ASSERT_OK(stm_cas_deref_many(idx, h, 2u));
    STM_ASSERT_OK(stm_cas_lookup(idx, h, &r));
    STM_ASSERT_EQ(r.refcount, 0u);

    stm_cas_index_close(idx);
}

STM_TEST(cas_deref_refuses_missing_hash) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));
    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x42);
    STM_ASSERT_ERR(stm_cas_deref(idx, h), STM_ENOENT);
    stm_cas_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* GC (cas.tla::GC).                                                   */
/* ------------------------------------------------------------------ */

STM_TEST(cas_gc_removes_zero_refcount_entry) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x01);
    uint64_t paddrs[2] = { 100u, 200u };
    STM_ASSERT_OK(stm_cas_insert(idx, h, paddrs, 2, 4096, 0));
    STM_ASSERT_OK(stm_cas_deref(idx, h));      /* refcount → 0 */

    uint64_t out_paddrs[STM_CAS_MAX_REPLICAS] = {0};
    size_t n_paddrs = 0;
    STM_ASSERT_OK(stm_cas_gc(idx, h, out_paddrs, STM_CAS_MAX_REPLICAS, &n_paddrs));
    STM_ASSERT_EQ(n_paddrs, (size_t)2);
    STM_ASSERT_EQ(out_paddrs[0], (uint64_t)100);
    STM_ASSERT_EQ(out_paddrs[1], (uint64_t)200);

    /* Entry gone. */
    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    stm_cas_record r;
    STM_ASSERT_ERR(stm_cas_lookup(idx, h, &r), STM_ENOENT);

    stm_cas_index_close(idx);
}

STM_TEST(cas_gc_refuses_busy_entry) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x01);
    uint64_t paddrs[1] = { 100u };
    STM_ASSERT_OK(stm_cas_insert(idx, h, paddrs, 1, 4096, 0));
    /* refcount=1; GC must refuse. */
    uint64_t out_paddrs[STM_CAS_MAX_REPLICAS] = {0};
    size_t n_paddrs = 0;
    STM_ASSERT_ERR(stm_cas_gc(idx, h, out_paddrs, STM_CAS_MAX_REPLICAS,
                                &n_paddrs), STM_EBUSY);

    /* Entry still there. */
    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    stm_cas_index_close(idx);
}

STM_TEST(cas_gc_refuses_missing_hash) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));
    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x42);
    uint64_t out_paddrs[STM_CAS_MAX_REPLICAS] = {0};
    size_t n_paddrs = 0;
    STM_ASSERT_ERR(stm_cas_gc(idx, h, out_paddrs, STM_CAS_MAX_REPLICAS,
                                &n_paddrs), STM_ENOENT);
    stm_cas_index_close(idx);
}

STM_TEST(cas_gc_refuses_undersized_buffer) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));
    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x01);
    uint64_t paddrs[2] = { 100u, 200u };
    STM_ASSERT_OK(stm_cas_insert(idx, h, paddrs, 2, 4096, 0));
    STM_ASSERT_OK(stm_cas_deref(idx, h));

    uint64_t out_paddrs[1] = {0};
    size_t n_paddrs = 0;
    STM_ASSERT_ERR(stm_cas_gc(idx, h, out_paddrs, 1, &n_paddrs),
                    STM_ERANGE);

    /* Entry stays — atomic. */
    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    stm_cas_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Iter + Lookup.                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    int   count;
    uint8_t hashes[8][STM_CAS_HASH_LEN];
} iter_ctx;

static bool iter_collect(const stm_cas_record *r, void *ctx_) {
    iter_ctx *ctx = ctx_;
    if (ctx->count < 8) {
        memcpy(ctx->hashes[ctx->count], r->content_hash, STM_CAS_HASH_LEN);
    }
    ctx->count++;
    return true;
}

STM_TEST(cas_iter_visits_all_entries_in_hash_order) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    /* Insert in non-sorted order: 0x03, 0x01, 0x02. Iter must return
     * 0x01, 0x02, 0x03. */
    uint8_t h1[STM_CAS_HASH_LEN]; mkhash(h1, 0x01);
    uint8_t h2[STM_CAS_HASH_LEN]; mkhash(h2, 0x02);
    uint8_t h3[STM_CAS_HASH_LEN]; mkhash(h3, 0x03);
    uint64_t p1[1] = { 100u };
    uint64_t p2[1] = { 200u };
    uint64_t p3[1] = { 300u };
    STM_ASSERT_OK(stm_cas_insert(idx, h3, p3, 1, 4096, 0));
    STM_ASSERT_OK(stm_cas_insert(idx, h1, p1, 1, 4096, 0));
    STM_ASSERT_OK(stm_cas_insert(idx, h2, p2, 1, 4096, 0));

    iter_ctx ctx = {0};
    STM_ASSERT_OK(stm_cas_iter(idx, iter_collect, &ctx));
    STM_ASSERT_EQ(ctx.count, 3);
    STM_ASSERT_EQ(ctx.hashes[0][0], 0x01);
    STM_ASSERT_EQ(ctx.hashes[1][0], 0x02);
    STM_ASSERT_EQ(ctx.hashes[2][0], 0x03);

    stm_cas_index_close(idx);
}

STM_TEST(cas_iter_empty_index) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));
    iter_ctx ctx = {0};
    STM_ASSERT_OK(stm_cas_iter(idx, iter_collect, &ctx));
    STM_ASSERT_EQ(ctx.count, 0);
    stm_cas_index_close(idx);
}

STM_TEST(cas_lookup_misses_return_enoent) {
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));
    uint8_t h[STM_CAS_HASH_LEN]; mkhash(h, 0x42);
    stm_cas_record r;
    STM_ASSERT_ERR(stm_cas_lookup(idx, h, &r), STM_ENOENT);
    STM_ASSERT_ERR(stm_cas_lookup(NULL, h, &r), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_lookup(idx, NULL, &r), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_lookup(idx, h, NULL), STM_EINVAL);
    stm_cas_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Multi-step dedup composition (mirrors cas.tla scenarios).           */
/* ------------------------------------------------------------------ */

STM_TEST(cas_three_chunks_with_dedup_hit) {
    /* Models: 3 cold extents at hash H1 + 2 cold extents at hash H2.
     * The CAS index has 2 entries with refcounts 3 and 2. */
    stm_cas_index *idx = NULL;
    STM_ASSERT_OK(stm_cas_index_create(5, &idx));

    uint8_t h1[STM_CAS_HASH_LEN]; mkhash(h1, 0x10);
    uint8_t h2[STM_CAS_HASH_LEN]; mkhash(h2, 0x20);
    uint64_t p1[2] = { 100u, 101u };
    uint64_t p2[2] = { 200u, 201u };

    /* Insert first occurrence of each. */
    STM_ASSERT_OK(stm_cas_insert(idx, h1, p1, 2, 4096, 0));
    STM_ASSERT_OK(stm_cas_insert(idx, h2, p2, 2, 4096, 0));

    /* Two more references to H1 (dedup hits) and one more to H2. */
    STM_ASSERT_OK(stm_cas_ref(idx, h1));
    STM_ASSERT_OK(stm_cas_ref(idx, h1));
    STM_ASSERT_OK(stm_cas_ref(idx, h2));

    stm_cas_record r1, r2;
    STM_ASSERT_OK(stm_cas_lookup(idx, h1, &r1));
    STM_ASSERT_OK(stm_cas_lookup(idx, h2, &r2));
    STM_ASSERT_EQ(r1.refcount, 3u);
    STM_ASSERT_EQ(r2.refcount, 2u);

    /* Drop two H1 refs and one H2 ref (mirrors RehydrateOnWrite). */
    STM_ASSERT_OK(stm_cas_deref(idx, h1));
    STM_ASSERT_OK(stm_cas_deref(idx, h1));
    STM_ASSERT_OK(stm_cas_deref(idx, h2));

    STM_ASSERT_OK(stm_cas_lookup(idx, h1, &r1));
    STM_ASSERT_OK(stm_cas_lookup(idx, h2, &r2));
    STM_ASSERT_EQ(r1.refcount, 1u);
    STM_ASSERT_EQ(r2.refcount, 1u);

    /* Final dec + GC for h1. h2 still has refcount 1. */
    STM_ASSERT_OK(stm_cas_deref(idx, h1));
    uint64_t out_p[STM_CAS_MAX_REPLICAS] = {0};
    size_t n_p = 0;
    STM_ASSERT_OK(stm_cas_gc(idx, h1, out_p, STM_CAS_MAX_REPLICAS, &n_p));
    STM_ASSERT_EQ(n_p, (size_t)2);
    STM_ASSERT_EQ(out_p[0], (uint64_t)100);
    STM_ASSERT_EQ(out_p[1], (uint64_t)101);

    /* h1 is gone; h2 still there. */
    size_t n;
    STM_ASSERT_OK(stm_cas_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_OK(stm_cas_lookup(idx, h2, &r2));
    STM_ASSERT_EQ(r2.refcount, 1u);

    /* h1 reuse: insert at h1 again is now legal (entry was GC'd). The
     * "old" paddrs (100, 101) are owned by the caller post-GC and not
     * tracked by the CAS index. We can re-insert at h1 with FRESH
     * paddrs (e.g. 102, 103). */
    uint64_t p1_again[2] = { 102u, 103u };
    STM_ASSERT_OK(stm_cas_insert(idx, h1, p1_again, 2, 4096, 0));
    STM_ASSERT_OK(stm_cas_lookup(idx, h1, &r1));
    STM_ASSERT_EQ(r1.refcount, 1u);

    stm_cas_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* On the disk.                                                        */
/* ------------------------------------------------------------------ */

#define CD_DEVICE_BYTES     (UINT64_C(96) * 1024u * 1024u)
#define CD_BOOTSTRAP_BYTES  (UINT64_C(64) * 1024u * 1024u)

static const uint8_t  CD_KEY[32]  = { 0xCA, 0x5C, 0xA5, 0x01, 0x02, 0x03 };
static const uint64_t CD_POOL[2]  = { 0xCA501122AABBCCDDULL, 0x99AABBCC11223344ULL };
static const uint64_t CD_DEV[2]   = { 0xCA50DEADBEEFFACEULL, 0x4321876500FFAA11ULL };

typedef struct {
    stm_bdev           *d;
    stm_bootstrap      *b;
    stm_cas_index      *x;
    stm_tree_image_root named;      /* what the last commit named */
    uint64_t            gen;
} cd_env;

static char cd_path[256];

static void cd_index(cd_env *e)
{
    STM_ASSERT_OK(stm_cas_index_create(10, &e->x));
    STM_ASSERT_OK(stm_cas_index_set_storage(e->x, e->d, e->b));
    STM_ASSERT_OK(stm_cas_index_set_crypt_ctx(e->x, T_CX(CD_KEY, CD_POOL, CD_DEV)));
}

static void cd_open(cd_env *e, const char *tag)
{
    *e = (cd_env){ .gen = 1 };
    snprintf(cd_path, sizeof cd_path, "%s/stm_v2_cas_index_%s_%d.bin",
             stm_test_dir(), tag, (int)getpid());
    unlink(cd_path);
    STM_ASSERT_OK(stm_crypto_init());
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(cd_path, &bo, &e->d));
    STM_ASSERT_OK(stm_bdev_resize(e->d, CD_DEVICE_BYTES));
    STM_ASSERT_OK(stm_bootstrap_create(e->d, CD_POOL, CD_DEV, CD_BOOTSTRAP_BYTES,
                                       &e->b));
    cd_index(e);
}

static void cd_close(cd_env *e)
{
    stm_cas_index_close(e->x);
    stm_bootstrap_close(e->b);
    stm_bdev_close(e->d);
    unlink(cd_path);
}

/* A commit of the index alone, with every record compared after it. Answers
 * whether it wrote. */
static bool cd_commit(cd_env *e)
{
    const uint64_t was = e->named.paddr;
    bool same = false;
    STM_ASSERT_OK(stm_cas_index_flush(e->x, e->gen, &e->named));
    STM_ASSERT_OK(stm_bootstrap_commit(e->b, e->gen++));
    STM_ASSERT_OK(stm_cas_index_finalize(e->x));
    STM_ASSERT_OK(stm_cas_index_check(e->x, &same));
    STM_ASSERT_TRUE(same);
    return e->named.paddr != was;
}

/* As a pool that takes writes loads it, or one that is only read. */
static stm_status cd_again_as(cd_env *e, bool written)
{
    stm_cas_index_close(e->x);
    cd_index(e);
    return stm_cas_index_load(e->x, &e->named, written);
}

static stm_status cd_again(cd_env *e) { return cd_again_as(e, true); }

static uint32_t cd_refs(const stm_cas_index *x, const uint8_t hash[STM_CAS_HASH_LEN])
{
    stm_cas_record r;
    stm_status s = stm_cas_lookup(x, hash, &r);
    if (s == STM_ENOENT) return UINT32_MAX;
    STM_ASSERT_OK(s);
    return r.refcount;
}

STM_TEST(cas_disk_round_trip) {
    cd_env e;
    cd_open(&e, "rt");
    stm_cas_index *bare = NULL;
    stm_tree_image_root none = { 0 };
    STM_ASSERT_OK(stm_cas_index_create(0, &bare));
    STM_ASSERT_ERR(stm_cas_index_flush(bare, 1u, &none), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_index_verify(bare), STM_EINVAL);
    STM_ASSERT_ERR(stm_cas_index_load(e.x, &none, true), STM_EINVAL);
    STM_ASSERT_OK(stm_cas_index_verify(e.x));

    /* No entry at all: a tree all the same, and an empty index out of it. */
    STM_ASSERT_TRUE(cd_commit(&e));
    STM_ASSERT_ERR(stm_cas_index_load(bare, &e.named, true), STM_EINVAL);
    stm_cas_index_close(bare);
    STM_ASSERT_OK(cd_again(&e));
    size_t n = 9;
    STM_ASSERT_OK(stm_cas_count(e.x, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    uint8_t h[4][STM_CAS_HASH_LEN];
    uint64_t p = 1000;
    for (uint8_t i = 0; i < 4u; i++) {
        uint64_t v[4] = { p, p + 1u, p + 2u, p + 3u };
        p += 4u;
        mkhash(h[i], (uint8_t)(0x90u - 0x20u * i));
        STM_ASSERT_OK(stm_cas_index_advance_txg(e.x, 40));
        STM_ASSERT_OK(stm_cas_insert(e.x, h[i], v, i + 1u, UINT64_C(5000000000) + i,
                                     30u + i));
    }
    for (uint32_t i = 0; i < 300u; i++) STM_ASSERT_OK(stm_cas_ref(e.x, h[2]));
    STM_ASSERT_TRUE(cd_commit(&e));
    STM_ASSERT_OK(cd_again(&e));
    STM_ASSERT_OK(stm_cas_index_verify(e.x));
    p = 1000;
    for (uint8_t i = 0; i < 4u; i++) {
        stm_cas_record r;
        STM_ASSERT_OK(stm_cas_lookup(e.x, h[i], &r));
        STM_ASSERT_MEM_EQ(r.content_hash, h[i], STM_CAS_HASH_LEN);
        STM_ASSERT_EQ(r.n_replicas, (uint8_t)(i + 1u));
        for (uint8_t k = 0; k < 4u; k++)
            STM_ASSERT_EQ(r.paddrs[k], k <= i ? p + k : 0u);
        p += 4u;
        STM_ASSERT_EQ(r.refcount, i == 2u ? 301u : 1u);
        STM_ASSERT_EQ(r.length, UINT64_C(5000000000) + i);
        STM_ASSERT_EQ(r.gen, 30u + i);
    }
    /* No entry is younger than the index. */
    uint64_t txg = 0;
    STM_ASSERT_OK(stm_cas_index_current_txg(e.x, &txg));
    STM_ASSERT_EQ(txg, (uint64_t)33);

    /* A load that fails leaves the index what it held, and none of it written. */
    stm_tree_image_root bad = e.named;
    bad.csum[7] ^= 1u;
    STM_ASSERT_ERR(stm_cas_index_load(e.x, &bad, true), STM_ECORRUPT);
    STM_ASSERT_OK(stm_cas_count(e.x, &n));
    STM_ASSERT_EQ(n, (size_t)4);
    STM_ASSERT_TRUE(cd_commit(&e));

    uint8_t other[32];
    memcpy(other, CD_KEY, sizeof other);
    other[31] ^= 1u;
    stm_cas_index_close(e.x);
    cd_index(&e);
    STM_ASSERT_OK(stm_cas_index_set_crypt_ctx(e.x, T_CX(other, CD_POOL, CD_DEV)));
    STM_ASSERT_ERR(stm_cas_index_load(e.x, &e.named, true), STM_EBADTAG);
    cd_close(&e);
}

/* With no memory to note which entries changed, the next commit holds the tree
 * against all there are; an entry without a reference is none of them. The two
 * halves of the setup come in either order. */
STM_TEST(cas_disk_all_over_the_tree_there_is) {
    enum { N = 200 };
    cd_env e;
    cd_open(&e, "all");
    stm_cas_index_close(e.x);
    STM_ASSERT_OK(stm_cas_index_create(10, &e.x));
    STM_ASSERT_OK(stm_cas_index_set_crypt_ctx(e.x, T_CX(CD_KEY, CD_POOL, CD_DEV)));
    STM_ASSERT_OK(stm_cas_index_set_storage(e.x, e.d, e.b));
    static uint8_t h[N][STM_CAS_HASH_LEN];
    stm_tree_image_size z;
    uint64_t unref = 0;
    for (unsigned i = 0; i < (unsigned)N; i++) {
        const uint64_t p = 1000u + i;
        mkhash(h[i], 0x31u);
        h[i][5] = (uint8_t)i;
        STM_ASSERT_OK(stm_cas_insert(e.x, h[i], &p, 1, 4096, 5));
        if (i == (unsigned)N / 4u) STM_ASSERT_TRUE(cd_commit(&e));
    }
    STM_ASSERT_TRUE(cd_commit(&e));
    STM_ASSERT_OK(stm_cas_deref(e.x, h[40]));
    stm_tree_image_fail_alloc_for_test(0);
    for (unsigned r = 0; r < 4u; r++)
        for (unsigned i = 0; i < (unsigned)N; i++)
            if (i != 40u) STM_ASSERT_OK(stm_cas_ref(e.x, h[i]));
    /* As many keys as there was room for do not do; new ones have none. */
    for (unsigned i = 0; i < 4u * (unsigned)N; i++) {
        const uint64_t p = 9000u + i;
        uint8_t g[STM_CAS_HASH_LEN];
        mkhash(g, 0x32u);
        g[5] = (uint8_t)i;
        g[6] = (uint8_t)(i >> 8);
        STM_ASSERT_OK(stm_cas_insert(e.x, g, &p, 1, 4096, 5));
    }
    stm_tree_image_fail_alloc_for_test(-1);
    STM_ASSERT_OK(stm_cas_index_measure(e.x, &z, &unref));
    STM_ASSERT_TRUE(z.all && unref == 1u);
    STM_ASSERT_EQ(z.records, (uint64_t)(5 * N - 1));
    STM_ASSERT_TRUE(cd_commit(&e));
    STM_ASSERT_OK(cd_again(&e));
    size_t n = 0;
    STM_ASSERT_OK(stm_cas_count(e.x, &n));
    STM_ASSERT_EQ(n, (size_t)(5 * N - 1));
    STM_ASSERT_EQ(cd_refs(e.x, h[40]), UINT32_MAX);
    STM_ASSERT_EQ(cd_refs(e.x, h[41]), 5u);
    cd_close(&e);
}

/* What waits for the sweep is counted as references go and come, whole or many at
 * once, and none is left after the sweep or a mount. */
STM_TEST(cas_unreferenced_counts_what_the_sweep_would_take) {
    cd_env e;
    cd_open(&e, "unref");
    uint8_t h[3][STM_CAS_HASH_LEN];
    uint64_t out[4];
    size_t n = 0;
    for (unsigned i = 0; i < 3u; i++) {
        const uint64_t p = 50u + i;
        mkhash(h[i], (uint8_t)(0x21u + 0x10u * i));
        STM_ASSERT_OK(stm_cas_insert(e.x, h[i], &p, 1, 4096, i == 0u ? 6u : i == 1u ? 5u : 7u));
    }
    STM_ASSERT_EQ(stm_cas_unreferenced(NULL), 0u);
    STM_ASSERT_EQ(stm_cas_unreferenced_before(NULL, UINT64_MAX), 0u);
    STM_ASSERT_EQ(stm_cas_unreferenced_before(e.x, UINT64_MAX), 0u);
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 0u);
    STM_ASSERT_OK(stm_cas_ref(e.x, h[0]));
    STM_ASSERT_OK(stm_cas_deref(e.x, h[0]));
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 0u);
    STM_ASSERT_OK(stm_cas_deref(e.x, h[0]));
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 1u);
    STM_ASSERT_ERR(stm_cas_deref(e.x, h[0]), STM_EINVAL);
    STM_ASSERT_OK(stm_cas_ref(e.x, h[1]));
    STM_ASSERT_OK(stm_cas_deref_many(e.x, h[1], 2u));
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 2u);
    for (uint64_t g = 4; g < 9u; g++)
        STM_ASSERT_EQ(stm_cas_unreferenced_before(e.x, g), (g > 5u) + (uint64_t)(g > 6u));
    STM_ASSERT_EQ(stm_cas_unreferenced_before(e.x, UINT64_MAX), 2u);
    STM_ASSERT_OK(stm_cas_ref(e.x, h[1]));
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 1u);
    STM_ASSERT_ERR(stm_cas_gc(e.x, h[1], out, 4, &n), STM_EBUSY);
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 1u);
    STM_ASSERT_OK(stm_cas_gc(e.x, h[0], out, 4, &n));
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 0u);
    STM_ASSERT_OK(stm_cas_deref(e.x, h[2]));
    STM_ASSERT_EQ(stm_cas_unreferenced_before(e.x, 7), 0u);
    STM_ASSERT_EQ(stm_cas_unreferenced_before(e.x, 8), 1u);
    STM_ASSERT_TRUE(cd_commit(&e));
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 1u);
    STM_ASSERT_OK(cd_again(&e));
    STM_ASSERT_EQ(stm_cas_unreferenced(e.x), 0u);
    STM_ASSERT_OK(stm_cas_count(e.x, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    cd_close(&e);
}

/* Each kind of change alone in its commit, after which every record is compared
 * with the tree. An entry whose last reference went has no record from then on:
 * the sweep that takes it out writes nothing. */
STM_TEST(cas_disk_every_change_reaches_the_tree) {
    cd_env e;
    cd_open(&e, "touch");
    uint8_t a[STM_CAS_HASH_LEN], b[STM_CAS_HASH_LEN], c[STM_CAS_HASH_LEN];
    mkhash(a, 0x40); mkhash(b, 0x20); mkhash(c, 0x60);
    const uint64_t pa[2] = { 11, 12 }, pb[1] = { 21 }, pc[1] = { 31 };
    uint64_t out[4];
    size_t n = 0;
    STM_ASSERT_TRUE(cd_commit(&e));

    bool more = true;
    for (uint32_t step = 0; more; step++) {
        stm_status s = STM_OK, want = STM_OK;
        bool writes = true;
        uint32_t ra = 0, rb = 0;        /* after a mount; UINT32_MAX: no entry */
        switch (step) {
        case 0:  s = stm_cas_insert(e.x, a, pa, 2, 4096, 1);
                 ra = 1; rb = UINT32_MAX; break;
        case 1:  s = stm_cas_insert(e.x, b, pb, 1, 4096, 1); ra = rb = 1; break;
        case 2:  s = stm_cas_ref(e.x, a); ra = 2; rb = 1; break;
        case 3:  s = stm_cas_deref(e.x, a); ra = rb = 1; break;
        case 4:  s = stm_cas_deref(e.x, a); ra = UINT32_MAX; rb = 1; break;
        case 5:  s = stm_cas_ref(e.x, a); ra = rb = 1; break;
        case 6:  s = stm_cas_deref(e.x, a); ra = UINT32_MAX; rb = 1; break;
        case 7:  s = stm_cas_gc(e.x, a, out, 4, &n); writes = false;
                 ra = UINT32_MAX; rb = 1; break;
        case 8:  s = stm_cas_insert(e.x, a, pa, 2, 8192, 2); ra = rb = 1; break;
        /* The last reference and the entry go in one commit. */
        case 9:  s = stm_cas_deref(e.x, b);
                 if (s == STM_OK) s = stm_cas_gc(e.x, b, out, 4, &n);
                 ra = 1; rb = UINT32_MAX; break;
        /* What is refused, and what no record holds. */
        case 10: s = stm_cas_insert(e.x, a, pc, 1, 4096, 1); want = STM_EEXIST;
                 writes = false; ra = 1; rb = UINT32_MAX; break;
        case 11: s = stm_cas_insert(e.x, c, pa, 1, 4096, 1); want = STM_EEXIST;
                 writes = false; ra = 1; rb = UINT32_MAX; break;
        case 12: s = stm_cas_gc(e.x, a, out, 4, &n); want = STM_EBUSY;
                 writes = false; ra = 1; rb = UINT32_MAX; break;
        case 13: s = stm_cas_index_advance_txg(e.x, 77); writes = false;
                 ra = 1; rb = UINT32_MAX; break;
        case 14: s = stm_cas_deref(e.x, a); ra = rb = UINT32_MAX; break;
        default: writes = more = false; ra = rb = UINT32_MAX; break;
        }
        if (s != want) printf("  info: step %u\n", step);
        STM_ASSERT_EQ(s, want);
        const bool wrote = cd_commit(&e);
        if (wrote != writes) printf("  info: step %u\n", step);
        STM_ASSERT_EQ(wrote, writes);
        /* What a mount would find, beside the index that goes on. */
        cd_env m = e;
        cd_index(&m);
        STM_ASSERT_OK(stm_cas_index_load(m.x, &m.named, true));
        STM_ASSERT_EQ(cd_refs(m.x, a), ra);
        STM_ASSERT_EQ(cd_refs(m.x, b), rb);
        STM_ASSERT_EQ(cd_refs(m.x, c), UINT32_MAX);
        stm_cas_index_close(m.x);
    }
    cd_close(&e);
}

/* What the index is to hold: for each chunk its references, -1 for no entry. */
enum { CD_CHUNKS = 700 };

static void cd_chunk(uint32_t i, uint8_t hash[STM_CAS_HASH_LEN])
{
    /* Hash order is not the order of the numbers, and many share a prefix. */
    const uint32_t v = i * 0x9e3779b1u;
    memset(hash, 0x5a, STM_CAS_HASH_LEN);
    hash[0] = (uint8_t)(v >> 30);
    for (uint32_t k = 0; k < 4u; k++) hash[20u + k] = (uint8_t)(v >> (24u - 8u * k));
}

typedef struct {
    const int32_t *refs;
    uint8_t        last[STM_CAS_HASH_LEN];
    size_t         n;
    bool           ok;
} cd_walk;

static bool cd_walk_one(const stm_cas_record *r, void *ctx)
{
    cd_walk *w = ctx;
    if (w->n++ > 0 && memcmp(w->last, r->content_hash, sizeof w->last) >= 0)
        w->ok = false;
    memcpy(w->last, r->content_hash, sizeof w->last);
    /* The block names the chunk. */
    const uint32_t i = (uint32_t)(r->paddrs[0] - 5000u);
    uint8_t h[STM_CAS_HASH_LEN];
    if (i >= CD_CHUNKS) { w->ok = false; return false; }
    cd_chunk(i, h);
    if (memcmp(h, r->content_hash, sizeof h) != 0 ||
        w->refs[i] != (int32_t)r->refcount || r->length != i + 1u) w->ok = false;
    return w->ok;
}

static void cd_same(const stm_cas_index *x, const int32_t *refs)
{
    cd_walk w = { .refs = refs, .ok = true };
    size_t want = 0, n = 0;
    for (uint32_t i = 0; i < CD_CHUNKS; i++) want += refs[i] >= 0;
    STM_ASSERT_OK(stm_cas_iter(x, cd_walk_one, &w));
    STM_ASSERT_TRUE(w.ok);
    STM_ASSERT_EQ(w.n, want);
    STM_ASSERT_OK(stm_cas_count(x, &n));
    STM_ASSERT_EQ(n, want);
}

/* Any changes in any number, commits and mounts between them, against a plain
 * list. The entries come in hash order from every walk, and a mount finds what
 * the last commit held of them with a reference. */
STM_TEST(cas_disk_any_changes_against_a_list) {
    static int32_t refs[CD_CHUNKS], durable[CD_CHUNKS];
    cd_env e;
    cd_open(&e, "any");
    for (uint32_t i = 0; i < CD_CHUNKS; i++) refs[i] = durable[i] = -1;
    uint32_t rng = 12345;
    for (uint32_t round = 0; round < 120u; round++) {
        /* Rounds that mostly add, then rounds that mostly take away. */
        const bool grow = round / 15u % 2u == 0;
        const uint32_t ops = 1u + (round * 37u) % 400u;
        for (uint32_t k = 0; k < ops; k++) {
            rng = rng * 1664525u + 1013904223u;
            const uint32_t i = (rng >> 8) % CD_CHUNKS, how = (rng >> 24) % 8u;
            uint8_t h[STM_CAS_HASH_LEN];
            uint64_t p = 5000u + i, out[4];
            size_t n = 0;
            stm_status s, want;
            cd_chunk(i, h);
            if (how < (grow ? 3u : 1u)) {
                s = stm_cas_insert(e.x, h, &p, 1, i + 1u, 3);
                want = refs[i] < 0 ? STM_OK : STM_EEXIST;
                if (refs[i] < 0) refs[i] = 1;
            } else if (how < 4u) {
                s = stm_cas_ref(e.x, h);
                want = refs[i] < 0 ? STM_ENOENT : STM_OK;
                if (refs[i] >= 0) refs[i]++;
            } else if (how < 7u) {
                s = stm_cas_deref(e.x, h);
                want = refs[i] < 0 ? STM_ENOENT : refs[i] == 0 ? STM_EINVAL : STM_OK;
                if (refs[i] > 0) refs[i]--;
            } else {
                s = stm_cas_gc(e.x, h, out, 4, &n);
                want = refs[i] < 0 ? STM_ENOENT : refs[i] > 0 ? STM_EBUSY : STM_OK;
                if (refs[i] == 0) refs[i] = -1;
            }
            STM_ASSERT_EQ(s, want);
        }
        cd_same(e.x, refs);
        if (round % 7u != 3u) {
            (void)cd_commit(&e);
            for (uint32_t i = 0; i < CD_CHUNKS; i++)
                durable[i] = refs[i] > 0 ? refs[i] : -1;
        }
        if (round % 5u == 4u) {
            STM_ASSERT_OK(cd_again(&e));
            memcpy(refs, durable, sizeof refs);
            cd_same(e.x, refs);
        }
    }
    cd_close(&e);
}

/* ---- A tree some other program wrote, sealed with the pool's key. ---- */

typedef struct { size_t len; uint8_t key; uint8_t val[72]; } cd_entry;
typedef struct { const cd_entry *v; size_t n; } cd_forgery;

static stm_status forged_record(void *owner, const uint8_t *key,
                                const void **out_val, size_t *out_len)
{
    const cd_forgery *f = owner;
    for (size_t i = 0; i < f->n; i++) {
        if (f->v[i].key != key[0]) continue;
        *out_val = f->v[i].val;
        *out_len = f->v[i].len;
        return STM_OK;
    }
    return STM_ENOENT;
}

static stm_status forged_each(void *owner,
                              stm_status (*put)(void *ctx, const uint8_t *key),
                              void *ctx)
{
    const cd_forgery *f = owner;
    stm_status s = STM_OK;
    for (size_t i = 0; s == STM_OK && i < f->n; i++) {
        uint8_t key[STM_CAS_HASH_LEN] = { f->v[i].key };
        s = put(ctx, key);
    }
    return s;
}

static uint64_t forged_count(void *owner) { return ((const cd_forgery *)owner)->n; }

static void cd_put64(cd_entry *f, size_t at, uint64_t v)
{
    le64 x = stm_store_le64(v);
    memcpy(f->val + at, x.v, 8);
}

/* A sound entry of `n` replicas from block `p` on. */
static cd_entry cd_sound(uint8_t key, uint8_t n, uint64_t p)
{
    cd_entry f = { .key = key, .len = 64u };
    f.val[0] = n;
    for (uint8_t i = 0; i < n; i++) cd_put64(&f, 8u + 8u * i, p + i);
    cd_put64(&f, 40, 1);
    cd_put64(&f, 48, 4096);
    cd_put64(&f, 56, 3);
    return f;
}

static stm_status cd_load_forged(cd_env *e, const cd_entry *v, size_t n, bool written)
{
    static const stm_tree_image_source src = {
        .key_len = STM_CAS_HASH_LEN, .record = forged_record, .each = forged_each,
        .count = forged_count,
    };
    cd_forgery f = { v, n };
    stm_btree_crypt_ctx cx = { .metadata_key = CD_KEY, .mode = t_mode() };
    memcpy(cx.pool_uuid, CD_POOL, sizeof CD_POOL);
    memcpy(cx.device_uuid, CD_DEV, sizeof CD_DEV);
    stm_tree_image im;
    stm_tree_image_init(&im, &src, &f, STM_TREE_IMAGE_ID_CAS);
    stm_tree_image_place(&im, e->b, e->d, 0, &cx);
    STM_ASSERT_OK(stm_tree_image_flush(&im, e->gen++, &e->named));
    STM_ASSERT_OK(stm_tree_image_finalize(&im));
    stm_tree_image_close(&im);
    return cd_again_as(e, written);
}

/* A load takes sound entries with no first block in two of them, and nothing else; for a pool
 * that is only read, those too. */
STM_TEST(cas_disk_load_takes_sound_entries_and_nothing_else) {
    cd_env e;
    cd_open(&e, "forged");
    for (uint32_t leg = 0; ; leg++) {
        const uint32_t c = leg / 2u;
        const bool written = leg % 2u == 0;
        cd_entry v[4] = { cd_sound(1, 4, 100), cd_sound(2, 1, 200),
                          cd_sound(3, 2, 300), cd_sound(9, 3, 400) };
        stm_status want = STM_ECORRUPT;
        bool more = true;
        switch (c) {
        case 0:  want = STM_OK; break;
        case 1:  v[0].key = 0; break;                       /* the zero hash */
        case 2:  v[1].val[0] = 0; cd_put64(&v[1], 8, 0); break;
        case 3:  v[0].val[0] = 5; break;
        case 4:  v[1].val[7] = 1; break;                    /* reserved */
        case 5:  cd_put64(&v[1], 16, 999); break;           /* past its replicas */
        case 6:  cd_put64(&v[2], 16, 0); break;
        case 7:  cd_put64(&v[3], 24, 400); break;           /* twice in one set */
        case 8:  cd_put64(&v[3], 24, 102); if (!written) want = STM_OK; break;     /* in the first's too */
        case 9:  cd_put64(&v[1], 40, 0); break;             /* no reference */
        case 10: cd_put64(&v[1], 40, UINT64_C(1) << 32); break;
        case 11: cd_put64(&v[1], 40, UINT32_MAX); want = STM_OK; break;
        case 12: cd_put64(&v[1], 48, 0); break;             /* no byte */
        case 13: v[1].len = 63u; break;
        case 14: v[1].len = 65u; break;
        default: more = false; want = STM_OK; break;
        }
        stm_status s = cd_load_forged(&e, v, 4, written);
        if (s != want) printf("  info: forgery %u, written %d\n", c, written);
        STM_ASSERT_EQ(s, want);
        size_t n = 9;
        STM_ASSERT_OK(stm_cas_count(e.x, &n));
        STM_ASSERT_EQ(n, want == STM_OK ? (size_t)4 : (size_t)0);
        /* A tree refused is not taken for the index's: its next commit writes
         * all it holds. */
        STM_ASSERT_EQ(cd_commit(&e), want != STM_OK);
        if (!more && !written) break;
    }
    cd_close(&e);
}

STM_TEST_MAIN("test_cas_index")
