/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Extent index tests (P7-2 + 9.7-impl-1c-v).
 *
 *   see include/stratum/extent.h -- public API.
 *   see src/extent/extent_index.c -- implementation.
 *   see specs/extent.tla -- formal model.
 *
 * Coverage corresponds 1:1 to extent.tla's invariants and actions:
 *   - NoOverlapWithinIno (load-bearing).
 *   - LengthPositive.
 *   - BirthTxgBound (write_gen ≤ current_txg).
 *   - PaddrFreshness (live-paddr interpretation).
 *
 * Plus action-level: Write / Overwrite / Truncate / DeleteFile /
 * AdvanceTxg + Lookup / Iter read paths with all documented
 * preconditions and error paths.
 *
 * 9.7-impl-1c-v: the extent module no longer owns its own engine —
 * records live in each dataset's per-dataset btree_engine, resolved
 * via an attached `stm_dataset_index`. The fixture builds bdev +
 * boot + ds_idx + creates a roster of test datasets (ids 2..8 — id
 * 1 is the auto-created root), then attaches the extent index.
 * Tests that exercise dataset_ids 1..8 just work (the fixture pre-
 * creates them). Persistence-specific tests from P7-3 + 9.6-impl-4d
 * are dropped — that persistence layer is now in the dataset_index
 * + per-dataset engines.
 */
#include "tharness.h"
#include "test_cx.h"

#include <stratum/alloc.h>
#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/ebr.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/btree_engine_testing.h>
#include <stratum/metakey.h>
#include <stratum/types.h>

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdatomic.h>

/* CF-2d: the injected-seal knob (eng_test_busy_countdown). */
#include "../src/btree_engine/engine_internal.h"

/* Convenience: free + zero a uint64_t* pair returned by overwrite /
 * truncate / delete_file. */
static void free_dropped(uint64_t **paddrs, size_t *n) {
    free(*paddrs);
    *paddrs = NULL;
    *n      = 0;
}

/* P7-6: wrappers that adapt the existing single-paddr tests to the
 * new replica-set API. Each takes a single paddr and forwards as a
 * 1-element replica set. New multi-replica tests below use the
 * underlying stm_extent_write / _overwrite directly.
 * P7-10: key_id stamped at 0 by default — these unit tests exercise
 * extent-index logic, not the per-dataset DEK lookup that lives at
 * the sync layer. Key-id-aware coverage lives in test_keyschema_*. */
#define EX_WRITE1(idx, ds, ino, off, len, p, gen)                  \
    stm_extent_write((idx), (ds), (ino), (off), (len),             \
                        (uint64_t[]){ (p) }, 1u, (gen), /*key_id=*/0)
#define EX_OVERWRITE1(idx, ds, ino, off, len, p, gen, drp, n_drp)  \
    stm_extent_overwrite((idx), (ds), (ino), (off), (len),         \
                            (uint64_t[]){ (p) }, 1u, (gen),         \
                            /*key_id=*/0, (drp), (n_drp))

/* ------------------------------------------------------------------ */
/* Storage fixture for in-memory-op tests.                              */
/*                                                                      */
/* 9.7-impl-1c-v: the fixture stands up bdev + boot + ds_idx + creates */
/* a roster of test datasets (id 2..8 — id 1 is the auto-created       */
/* root), then attaches the extent index. Tests can use any            */
/* dataset_id in [1..8] directly. The harness runs tests sequentially  */
/* in one process, so static fixture slots are safe.                   */
/* ------------------------------------------------------------------ */

#define EX_FX_DEVICE_BYTES        (UINT64_C(64) * 1024u * 1024u)
#define EX_FX_BOOTSTRAP_BYTES     (UINT64_C(8)  * 1024u * 1024u)
#define EX_FX_DS_ROSTER_MAX       8u

static const uint64_t EX_FX_POOL_UUID[2]   = { 0xEE01, 0xEE02 };
static const uint64_t EX_FX_DEVICE_UUID[2] = { 0xEF01, 0xEF02 };
static const uint8_t  EX_FX_KEY[32]        = { 0x88, 0x99, 0xAA };

static char ex_fx_tmp_path[256];
static stm_bdev          *ex_g_fx_bdev;
static stm_bootstrap     *ex_g_fx_boot;
static stm_dataset_index *ex_g_fx_ds_idx;

static void ex_fx_make_tmp(const char *tag) {
    snprintf(ex_fx_tmp_path, sizeof ex_fx_tmp_path,
             "%s/stm_v2_extent_fx_%s_%d.bin", stm_test_dir(), tag, (int)getpid());
    unlink(ex_fx_tmp_path);
}

static void ex_fx_open_fresh(stm_bdev **out_d, stm_bootstrap **out_b) {
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(ex_fx_tmp_path, &bo, out_d));
    STM_ASSERT_OK(stm_bdev_resize(*out_d, EX_FX_DEVICE_BYTES));
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_bootstrap_create(*out_d, EX_FX_POOL_UUID, EX_FX_DEVICE_UUID,
                                         EX_FX_BOOTSTRAP_BYTES, out_b));
}

/* Build a fresh storage-backed, fully-bound extent index at the
 * caller's `current_txg`. The dataset index owns the per-dataset
 * engines + the bdev/boot/crypt context; the extent index borrows
 * the dataset index via attach. A roster of datasets (ids 2..8) is
 * pre-created so every test's chosen dataset_id is PRESENT. */
static stm_extent_index *ex_test_idx(uint64_t current_txg) {
    ex_fx_make_tmp("default");
    ex_fx_open_fresh(&ex_g_fx_bdev, &ex_g_fx_boot);

    STM_ASSERT_OK(stm_dataset_index_create(/*current_txg=*/0, &ex_g_fx_ds_idx));
    STM_ASSERT_OK(stm_dataset_index_set_storage(ex_g_fx_ds_idx,
                                                  ex_g_fx_bdev, ex_g_fx_boot));
    STM_ASSERT_OK(stm_dataset_index_set_crypt_ctx(ex_g_fx_ds_idx, T_CX(EX_FX_KEY, EX_FX_POOL_UUID, EX_FX_DEVICE_UUID)));

    /* Pre-create datasets id 2..EX_FX_DS_ROSTER_MAX as siblings of root. */
    char name_buf[8];
    for (uint64_t i = 2u; i <= EX_FX_DS_ROSTER_MAX; i++) {
        uint64_t out_id = 0;
        snprintf(name_buf, sizeof name_buf, "ds%llu", (unsigned long long)i);
        STM_ASSERT_OK(stm_dataset_create_child(ex_g_fx_ds_idx,
                                                 STM_DATASET_ROOT_ID,
                                                 name_buf, &out_id));
        STM_ASSERT_EQ(out_id, i);
    }

    stm_extent_index *idx = NULL;
    STM_ASSERT_OK(stm_extent_index_create(current_txg, &idx));
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_extent_index_attach_dataset_index(idx, ex_g_fx_ds_idx));
    return idx;
}

static void ex_test_idx_close(stm_extent_index *idx) {
    stm_extent_index_close(idx);    /* before ds_idx — the extent index
                                     * borrows the dataset index */
    stm_dataset_index_close(ex_g_fx_ds_idx);
    stm_bootstrap_close(ex_g_fx_boot);
    stm_bdev_close(ex_g_fx_bdev);
    ex_g_fx_ds_idx = NULL;
    ex_g_fx_boot   = NULL;
    ex_g_fx_bdev   = NULL;
    unlink(ex_fx_tmp_path);
}

/* ------------------------------------------------------------------ */
/* Lifecycle.                                                          */
/* ------------------------------------------------------------------ */

STM_TEST(ex_index_create_initial_state) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    size_t n = 999;
    STM_ASSERT_OK(stm_extent_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    uint64_t txg = 999;
    STM_ASSERT_OK(stm_extent_index_current_txg(idx, &txg));
    STM_ASSERT_EQ(txg, (uint64_t)0);

    ex_test_idx_close(idx);
}

STM_TEST(ex_index_create_rejects_null) {
    STM_ASSERT_ERR(stm_extent_index_create(0, NULL), STM_EINVAL);
}

STM_TEST(ex_index_close_handles_null) {
    stm_extent_index_close(NULL);
}

STM_TEST(ex_index_advance_txg) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(10);
    STM_ASSERT_OK(stm_extent_index_advance_txg(idx, 15));
    uint64_t t = 0;
    STM_ASSERT_OK(stm_extent_index_current_txg(idx, &t));
    STM_ASSERT_EQ(t, (uint64_t)15);
    /* Equal-value advance: no-op. */
    STM_ASSERT_OK(stm_extent_index_advance_txg(idx, 15));
    /* Regression refused. */
    STM_ASSERT_ERR(stm_extent_index_advance_txg(idx, 14), STM_EINVAL);
    STM_ASSERT_OK(stm_extent_index_current_txg(idx, &t));
    STM_ASSERT_EQ(t, (uint64_t)15);
    /* R34 P3-2: NULL-idx parity. */
    STM_ASSERT_ERR(stm_extent_index_advance_txg(NULL, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_index_current_txg(NULL, &t), STM_EINVAL);
    ex_test_idx_close(idx);
}

/* R34 P2-1: out-arg zeroing must happen even on idx==NULL early return.
 * A caller passing un-initialized stack out-args MUST observe NULL/0
 * after a failure, per the header contract "On failure,
 * *out_dropped_paddrs is NULL and *out_n_dropped is 0". */
STM_TEST(ex_mutators_zero_out_args_on_null_idx) {
    /* Initialize out-args to non-zero "garbage" — fix must overwrite. */
    uint64_t *dropped = (uint64_t *)0xDEADBEEFul;
    size_t    n       = 99;

    STM_ASSERT_ERR(EX_OVERWRITE1(NULL, 1, 1, 0, 4096, 0xAA, 0,
                                           &dropped, &n),
                       STM_EINVAL);
    STM_ASSERT_TRUE(dropped == NULL);
    STM_ASSERT_EQ(n, (size_t)0);

    dropped = (uint64_t *)0xDEADBEEFul;
    n       = 99;
    STM_ASSERT_ERR(stm_extent_truncate(NULL, 1, 1, 0, &dropped, &n),
                       STM_EINVAL);
    STM_ASSERT_TRUE(dropped == NULL);
    STM_ASSERT_EQ(n, (size_t)0);

    dropped = (uint64_t *)0xDEADBEEFul;
    n       = 99;
    STM_ASSERT_ERR(stm_extent_delete_file(NULL, 1, 1, &dropped, &n),
                       STM_EINVAL);
    STM_ASSERT_TRUE(dropped == NULL);
    STM_ASSERT_EQ(n, (size_t)0);
}

/* ------------------------------------------------------------------ */
/* Write — args + invariants.                                          */
/* ------------------------------------------------------------------ */

STM_TEST(ex_write_basic) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(100);

    STM_ASSERT_OK(EX_WRITE1(idx,
                                     /*ds=*/1, /*ino=*/1,
                                     /*off=*/0, /*len=*/4096,
                                     /*paddr=*/0xAA, /*write_gen=*/100));

    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
    STM_ASSERT_EQ(e.dataset_id, (uint64_t)1);
    STM_ASSERT_EQ(e.ino,        (uint64_t)1);
    STM_ASSERT_EQ(e.off,        (uint64_t)0);
    STM_ASSERT_EQ(e.len,        (uint64_t)4096);
    STM_ASSERT_EQ(e.paddrs[0],      (uint64_t)0xAA);
    STM_ASSERT_EQ(e.gen,        (uint64_t)100);

    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_zero_len) {
    /* extent.tla::LengthPositive */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 0, 0, 0xAA, 0), STM_EINVAL);
    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_zero_args) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_ERR(EX_WRITE1(idx, 0, 1, 0, 4096, 0xAA, 0), STM_EINVAL);
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 0, 0, 4096, 0xAA, 0), STM_EINVAL);
    /* paddr=0 reserved sentinel. */
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 0, 4096, 0,    0), STM_EINVAL);
    /* NULL idx. */
    STM_ASSERT_ERR(EX_WRITE1(NULL, 1, 1, 0, 4096, 0xAA, 0), STM_EINVAL);
    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_overflow) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    /* off + len overflows uint64. */
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, UINT64_MAX, 1, 0xAA, 0),
                       STM_EOVERFLOW);
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, UINT64_MAX - 1, 2, 0xAA, 0),
                       STM_EOVERFLOW);
    /* Boundary: off + len == UINT64_MAX is allowed (not strictly overflow). */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, UINT64_MAX - 1, 1, 0xAA, 0));
    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_future_gen) {
    /* extent.tla::BirthTxgBound */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(5);
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, /*gen=*/6),
                       STM_EINVAL);
    /* Equal-to-current OK. */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, /*gen=*/5));
    ex_test_idx_close(idx);
}

STM_TEST(ex_write_refuses_overlap) {
    /* extent.tla::NoOverlapWithinIno */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,    4096, 0xAA, 0));

    /* Exact same range — refused. */
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 0,    4096, 0xBB, 0), STM_EEXIST);
    /* Overlap at start. */
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 2048, 4096, 0xCC, 0), STM_EEXIST);
    /* Overlap at end. */
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 0,    8192, 0xDD, 0), STM_EEXIST);
    /* Strict subset. */
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 1024, 1024, 0xEE, 0), STM_EEXIST);

    /* Adjacent (non-overlapping) — allowed. */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0xFF, 0));

    /* Different dataset — allowed even at same offset. */
    STM_ASSERT_OK(EX_WRITE1(idx, 2, 1, 0, 4096, 0x100, 0));
    /* Different ino — allowed. */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 2, 0, 4096, 0x101, 0));

    ex_test_idx_close(idx);
}

STM_TEST(ex_write_refuses_paddr_reuse) {
    /* extent.tla::PaddrFreshness (live-paddr) */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,    4096, 0xAA, 0));
    /* Same paddr in different (ds, ino, off) — refused. */
    STM_ASSERT_ERR(EX_WRITE1(idx, 2, 2, 0,    4096, 0xAA, 0), STM_EEXIST);
    STM_ASSERT_ERR(EX_WRITE1(idx, 1, 1, 4096, 4096, 0xAA, 0), STM_EEXIST);

    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Overwrite — drop-and-insert.                                        */
/* ------------------------------------------------------------------ */

STM_TEST(ex_overwrite_into_hole) {
    /* No overlapping extents → no drops; new extent inserted. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(EX_OVERWRITE1(idx, 1, 1, 0, 4096, 0xAA, 0,
                                          &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_TRUE(dropped == NULL);

    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count(idx, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_drops_one) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(EX_OVERWRITE1(idx, 1, 1, 0, 4096, 0xBB, 0,
                                          &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_TRUE(dropped != NULL);
    STM_ASSERT_EQ(dropped[0], (uint64_t)0xAA);

    /* The new extent backed by 0xBB is now live; 0xAA is gone. */
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xBB);

    /* paddr 0xAA is now free (not in any live extent), so re-using it
     * for a different range is allowed (matches dead-list flow:
     * caller would route 0xAA via snapshot.overwrite_block, then
     * eventually free to allocator). */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0xAA, 0));

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_drops_multiple) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    /* Three contiguous 4 KiB extents. */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,        4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096,     4096, 0xBB, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096 * 2, 4096, 0xCC, 0));

    /* Overwrite spanning all three. */
    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(EX_OVERWRITE1(idx, 1, 1, 0, 4096 * 3, 0xDD, 0,
                                          &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)3);
    /* All three old paddrs returned. Order is internal (insert order). */
    bool seen_aa = false, seen_bb = false, seen_cc = false;
    for (size_t i = 0; i < n; i++) {
        if (dropped[i] == 0xAA) seen_aa = true;
        if (dropped[i] == 0xBB) seen_bb = true;
        if (dropped[i] == 0xCC) seen_cc = true;
    }
    STM_ASSERT_TRUE(seen_aa);
    STM_ASSERT_TRUE(seen_bb);
    STM_ASSERT_TRUE(seen_cc);

    /* Only the new 12 KiB extent remains. */
    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_does_not_touch_other_inos) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 2, 0, 4096, 0xBB, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 2, 1, 0, 4096, 0xCC, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(EX_OVERWRITE1(idx, 1, 1, 0, 4096, 0xDD, 0,
                                          &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(dropped[0], (uint64_t)0xAA);

    /* Other (ds, ino) extents untouched. */
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2, 0, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xBB);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 2, 1, 0, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xCC);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_rejects_paddr_cycle) {
    /* new_paddr equals an extent we'd drop — caller bug. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_ERR(EX_OVERWRITE1(idx, 1, 1, 0, 4096,
                                           /*new_paddr=*/0xAA, 0,
                                           &dropped, &n),
                       STM_EINVAL);
    STM_ASSERT_TRUE(dropped == NULL);
    STM_ASSERT_EQ(n, (size_t)0);

    /* Original extent still live. */
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xAA);

    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_rejects_paddr_collision_with_other_ino) {
    /* new_paddr matches a LIVE extent in a different (ds, ino). */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 2, 2, 0, 4096, 0xBB, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    /* Overwrite (1,1)'s extent with 0xBB — collides with (2,2)'s live. */
    STM_ASSERT_ERR(EX_OVERWRITE1(idx, 1, 1, 0, 4096, 0xBB, 0,
                                           &dropped, &n),
                       STM_EEXIST);
    /* Both originals still present. */
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xAA);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 2, 2, 0, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xBB);

    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_rejects_basic_args) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t *dropped = NULL;
    size_t    n = 0;
    /* NULL out-args. */
    STM_ASSERT_ERR(EX_OVERWRITE1(idx, 1, 1, 0, 4096, 0xAA, 0,
                                           NULL, &n),
                       STM_EINVAL);
    STM_ASSERT_ERR(EX_OVERWRITE1(idx, 1, 1, 0, 4096, 0xAA, 0,
                                           &dropped, NULL),
                       STM_EINVAL);
    /* len == 0. */
    STM_ASSERT_ERR(EX_OVERWRITE1(idx, 1, 1, 0, 0, 0xAA, 0,
                                           &dropped, &n),
                       STM_EINVAL);

    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Truncate.                                                           */
/* ------------------------------------------------------------------ */

/* The first records of an ino go, in the order of their offsets, each once, and no
 * other's do. */
STM_TEST(ex_drop_some_takes_the_first_in_order) {
    stm_extent_index *idx = ex_test_idx(0);
    enum { N = 9 };
    uint8_t lo[STM_EXTENT_RECORD_KEY_BYTES], hi[STM_EXTENT_RECORD_KEY_BYTES];
    uint8_t l2[STM_EXTENT_RECORD_KEY_BYTES], h2[STM_EXTENT_RECORD_KEY_BYTES];
    size_t n = 7, cnt = 0;
    STM_ASSERT_OK(stm_extent_some_keys(idx, 1, 1, 4, lo, hi, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    for (unsigned i = 0; i < (unsigned)N; i++) {
        const uint64_t off = (uint64_t)4096u * (i * 101u);
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, off, 4096, 0x100u + i, 0));
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 2, off, 4096, 0x200u + i, 0));
    }
    STM_ASSERT_OK(stm_extent_some_keys(idx, 1, 1, 4, lo, hi, &n));
    STM_ASSERT_EQ(n, (size_t)4);
    STM_ASSERT_TRUE(memcmp(lo, hi, sizeof lo) <= 0);
    STM_ASSERT_OK(stm_extent_some_keys(idx, 1, 1, 1, l2, h2, &n));
    STM_ASSERT_TRUE(memcmp(h2, hi, sizeof hi) < 0);
    uint64_t next = 0;
    for (unsigned turn = 0; turn < 2u; turn++) {
        stm_extent_record *recs = NULL;
        STM_ASSERT_OK(stm_extent_drop_some(idx, 1, 1,
                                           turn ? SIZE_MAX : (size_t)4, &recs,
                                           &n));
        STM_ASSERT_EQ(n, turn ? (size_t)N - 4u : (size_t)4);
        for (size_t i = 0; i < n; i++) {
            STM_ASSERT_EQ(recs[i].paddrs[0], 0x100u + next);
            STM_ASSERT_EQ(recs[i].off, (uint64_t)4096u * (next * 101u));
            next++;
        }
        free(recs);
        STM_ASSERT_OK(stm_extent_some_keys(idx, 1, 1, 1, l2, h2, &n));
        STM_ASSERT_EQ(n, turn ? (size_t)0 : (size_t)1);
        if (!turn) STM_ASSERT_TRUE(memcmp(h2, hi, sizeof hi) > 0);
    }
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 2, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)N);
    stm_extent_record *none = (stm_extent_record *)0xDEADBEEFul;
    STM_ASSERT_ERR(stm_extent_drop_some(NULL, 1, 1, 1, &none, &n), STM_EINVAL);
    STM_ASSERT_TRUE(none == NULL);
    STM_ASSERT_EQ(n, (size_t)0);
    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_drops_past_size) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    /* Three 4 KiB extents at offs 0 / 4 KiB / 8 KiB. */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,        4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096,     4096, 0xBB, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096 * 2, 4096, 0xCC, 0));

    /* Truncate to 4 KiB: drop the two extents at off ≥ 4096. */
    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(stm_extent_truncate(idx, 1, 1, /*new_size=*/4096,
                                         &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)2);
    bool seen_bb = false, seen_cc = false;
    for (size_t i = 0; i < n; i++) {
        if (dropped[i] == 0xBB) seen_bb = true;
        if (dropped[i] == 0xCC) seen_cc = true;
    }
    STM_ASSERT_TRUE(seen_bb);
    STM_ASSERT_TRUE(seen_cc);

    /* Only the off=0 extent remains. */
    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_to_zero_drops_all) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,    4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0xBB, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(stm_extent_truncate(idx, 1, 1, 0, &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)0);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_no_drops_when_above_max) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(stm_extent_truncate(idx, 1, 1, /*new_size=*/1 << 20,
                                         &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_TRUE(dropped == NULL);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_does_not_touch_other_inos) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 2, 4096, 4096, 0xBB, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 2, 1, 4096, 4096, 0xCC, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(stm_extent_truncate(idx, 1, 1, /*new_size=*/0,
                                         &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(dropped[0], (uint64_t)0xAA);

    /* Other inos / datasets untouched. */
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2, 4096, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xBB);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 2, 1, 4096, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xCC);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* DeleteFile.                                                         */
/* ------------------------------------------------------------------ */

STM_TEST(ex_delete_file_drops_all) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,    4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0xBB, 0));
    /* Different ino — survives. */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 2, 0,    4096, 0xCC, 0));

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(stm_extent_delete_file(idx, 1, 1, &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)0);
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 2, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

STM_TEST(ex_delete_file_idempotent) {
    /* Calling delete on a (ds, ino) with no extents is a no-op. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(stm_extent_delete_file(idx, 1, 1, &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_TRUE(dropped == NULL);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Lookup + Iter.                                                      */
/* ------------------------------------------------------------------ */

STM_TEST(ex_lookup_at_hole) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0xAA, 0));

    stm_extent_record e;
    /* off=0 is a hole (extent starts at 4096). */
    STM_ASSERT_ERR(stm_extent_lookup_at(idx, 1, 1, 0, &e), STM_ENOENT);
    /* off=8192 is past the extent's end. */
    STM_ASSERT_ERR(stm_extent_lookup_at(idx, 1, 1, 8192, &e), STM_ENOENT);
    /* off=4096 covered. */
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 4096, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xAA);
    /* off=8191 last byte of extent. */
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 8191, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xAA);

    ex_test_idx_close(idx);
}

STM_TEST(ex_lookup_at_unknown_ino) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    stm_extent_record e;
    STM_ASSERT_ERR(stm_extent_lookup_at(idx, 1, 999, 0, &e), STM_ENOENT);
    ex_test_idx_close(idx);
}

/* The locked and the lock-free lookup answer alike at every edge of two records on
 * either side of 64 KiB, where the second byte of an offset turns over. */
STM_TEST(ex_lookup_at_concurrent_answers_as_the_locked) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096,  4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 65536, 4096, 0xBB, 0));

    stm_ebr_thread *ebr = stm_ebr_thread_current();
    STM_ASSERT(ebr != NULL);

    stm_extent_record e;

    stm_ebr_enter(ebr);
    stm_status rc = stm_extent_lookup_at_concurrent(idx, ebr, 1, 1, 4096, &e);
    stm_ebr_exit(ebr);
    STM_ASSERT_OK(rc);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xAA);

    stm_ebr_enter(ebr);
    rc = stm_extent_lookup_at_concurrent(idx, ebr, 1, 1, 65536, &e);
    stm_ebr_exit(ebr);
    STM_ASSERT_OK(rc);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xBB);

    /* Full parity with the serial lookup at every probe (holes before,
     * between, and past both extents; hits at every covered edge). */
    static const uint64_t probes[] = { 0u, 4095u, 4096u, 8191u, 8192u,
                                       65535u, 65536u, 69631u, 69632u };
    for (size_t i = 0; i < sizeof probes / sizeof probes[0]; i++) {
        stm_extent_record se, ce;
        stm_status srs = stm_extent_lookup_at(idx, 1, 1, probes[i], &se);
        stm_ebr_enter(ebr);
        stm_status crs = stm_extent_lookup_at_concurrent(idx, ebr, 1, 1,
                                                           probes[i], &ce);
        stm_ebr_exit(ebr);
        STM_ASSERT_EQ((int)crs, (int)srs);
        if (srs == STM_OK) {
            STM_ASSERT_EQ(ce.paddrs[0], se.paddrs[0]);
            STM_ASSERT_EQ(ce.off, se.off);
            STM_ASSERT_EQ(ce.len, se.len);
        }
    }

    ex_test_idx_close(idx);
}

/* The live tree under the lock, the live tree under a pin, a committed tree. */
typedef enum { EX_LOCKED, EX_PINNED, EX_FROZEN, EX_WAYS } ex_way;

static stm_status ex_ask(stm_extent_index *idx, ex_way way, uint64_t ino,
                         uint64_t off, stm_extent_record *e, uint64_t *next)
{
    if (way == EX_LOCKED)
        return stm_extent_lookup_or_next(idx, 1, ino, off, e, next);
    if (way == EX_PINNED) {
        stm_ebr_thread *ebr = stm_ebr_thread_current();
        STM_ASSERT(ebr != NULL);
        stm_ebr_enter(ebr);
        const stm_status s = stm_extent_lookup_or_next_concurrent(idx, ebr, 1, ino,
                                                                  off, e, next);
        stm_ebr_exit(ebr);
        return s;
    }
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 1, &d));
    STM_ASSERT_TRUE(d.di_tree_root != 0u);
    return stm_extent_index_lookup_or_next_at_root(idx, 1, d.di_tree_root,
                                                   d.di_root_gen, d.di_root_csum,
                                                   ino, off, e, next);
}

static void ex_commit_tree(uint64_t gen)
{
    STM_ASSERT_OK(stm_dataset_index_commit_engines_flush(ex_g_fx_ds_idx, gen));
    STM_ASSERT_OK(stm_dataset_index_commit_engines_finalize(ex_g_fx_ds_idx));
}

/* A lookup reads the records that start within 128 KiB before its offset, not the
 * file: 33 of one block when asked at a block's first byte (32 at its last), 2 of
 * 128 KiB, however many the file has. Where none starts there it looks back 1 MiB:
 * here past the end of the file of 128 KiB records. */
STM_TEST(ex_a_lookup_reads_what_lies_near_its_offset) {
    enum { RECORDS = 1024 };
    static const uint64_t LEN[] = { 4096u, 128u * 1024u };
    stm_extent_index *idx = ex_test_idx(0);
    for (uint64_t f = 0; f < 2u; f++)
        for (uint64_t i = 0; i < RECORDS; i++)
            STM_ASSERT_OK(EX_WRITE1(idx, 1, f + 1u, i * LEN[f], LEN[f],
                                    1u + (f * RECORDS + i) * 64u, 0));
    ex_commit_tree(1u);
    stm_extent_conflicts none;                  /* sound: a mount that is only read is like any */
    STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, &none));
    STM_ASSERT_TRUE(none.files == 0u && none.places == 0u);
    for (ex_way w = EX_LOCKED; w < EX_WAYS; w++) {
        uint64_t most = 0;
        for (uint64_t f = 0; f < 2u; f++) {
            const uint64_t step = w == EX_FROZEN ? 64u : 8u;
            for (uint64_t k = 0; k <= 2u * RECORDS / step + 1u; k++) {
                const uint64_t i = k / 2u * step;
                stm_extent_record e;
                uint64_t next = 0;
                const uint64_t was = stm_extent_lookup_visits_for_test();
                const stm_status s = ex_ask(idx, w, f + 1u,
                                            i * LEN[f] + (k % 2u) * 4095u, &e, &next);
                const uint64_t read = stm_extent_lookup_visits_for_test() - was;
                STM_ASSERT_EQ(s, i < RECORDS ? STM_OK : STM_ENOENT);
                if (s == STM_OK) STM_ASSERT_EQ(e.off, i * LEN[f]);
                STM_ASSERT_TRUE(read >= 1u);
                const bool wider = f == 1u && i == RECORDS;
                STM_ASSERT_TRUE(read <= (wider ? 1024u : 128u) * 1024u / LEN[f] + 1u);
                if (!wider && read > most) most = read;
            }
        }
        STM_ASSERT_EQ(most, 33u);
    }
    ex_test_idx_close(idx);
}

typedef struct { uint64_t off, len, paddr; } ex_run;

/* What a plain array of the file's records, in their order, says of `off`. */
static void ex_says_the_same(const ex_run *r, size_t n, uint64_t off,
                             stm_status s, const stm_extent_record *e,
                             uint64_t next)
{
    size_t i = 0;
    while (i < n && r[i].off + r[i].len <= off) i++;
    if (i < n && r[i].off <= off) {
        STM_ASSERT_OK(s);
        STM_ASSERT_EQ(e->off, r[i].off);
        STM_ASSERT_EQ(e->len, r[i].len);
        STM_ASSERT_EQ(e->paddrs[0], r[i].paddr);
    } else {
        STM_ASSERT_ERR(s, STM_ENOENT);
        STM_ASSERT_EQ(next, i < n ? r[i].off : UINT64_MAX);
    }
}

/* Records of every length, one block to the longest there is, with holes of none
 * to more than the longest between them, in files whose numbers are neighbours:
 * each way of looking answers at each edge as a plain array does. */
STM_TEST(ex_every_lookup_answers_as_a_plain_array_does) {
    enum { FILES = 24, RUNS = 32 };
    static const uint64_t LEN[] = { 4096u, 8192u, 65536u, 128u * 1024u,
                                    132u * 1024u, 1024u * 1024u,
                                    8192u * 1024u, 0xFFF000u };
    static const uint64_t HOLE[] = { 0u, 0u, 4096u, 128u * 1024u, 1020u * 1024u,
                                     8192u * 1024u, 0xFFF000u, 0x1000000u,
                                     0x2000000u };
    stm_extent_index *idx = ex_test_idx(0);
    static ex_run r[FILES][RUNS];
    uint64_t x = 88172645463325252u, paddr = 0, asked[EX_WAYS] = { 0 };
    for (unsigned f = 0; f < FILES; f++) {
        uint64_t at = 0;
        for (unsigned i = 0; i < RUNS; i++) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            at += HOLE[(x >> 8) % (sizeof HOLE / sizeof HOLE[0])];
            r[f][i] = (ex_run){ at, LEN[(x >> 24) % (sizeof LEN / sizeof LEN[0])],
                                ++paddr };
            at += r[f][i].len;
        }
        for (unsigned k = 0; k < RUNS; k++) {   /* put in another order */
            const ex_run *w = &r[f][(k * 13u + f) % RUNS];
            STM_ASSERT_OK(EX_WRITE1(idx, 1, 254u + f, w->off, w->len, w->paddr, 0));
        }
    }
    ex_commit_tree(1u);
    for (ex_way w = EX_LOCKED; w < EX_WAYS; w++) {
        for (unsigned f = 0; f < FILES; f++) {
            for (unsigned i = 0; i < RUNS; i += w == EX_FROZEN ? 5u : 1u) {
                const uint64_t a = r[f][i].off, z = a + r[f][i].len;
                const uint64_t probe[] = { a, a + 1u, a + r[f][i].len / 2u, z - 1u,
                                           z, z + 1u, z + 0xFFF000u,
                                           a ? a - 1u : 0u, 0u, UINT64_MAX };
                for (size_t p = 0; p < sizeof probe / sizeof probe[0]; p++) {
                    stm_extent_record e;
                    uint64_t next = 0;
                    const stm_status s = ex_ask(idx, w, 254u + f, probe[p], &e,
                                                &next);
                    ex_says_the_same(r[f], RUNS, probe[p], s, &e, next);
                    asked[w]++;
                }
            }
        }
        STM_ASSERT_TRUE(asked[w] >= 1000u);
    }
    ex_test_idx_close(idx);
}

typedef struct { const ex_run *want; size_t n, i; unsigned stop_at; } ex_touch;

static bool ex_touch_cb(const stm_extent_record *e, void *arg)
{
    ex_touch *t = arg;
    STM_ASSERT_TRUE(t->i < t->n);
    STM_ASSERT_EQ(e->off, t->want[t->i].off);
    STM_ASSERT_EQ(e->len, t->want[t->i].len);
    STM_ASSERT_EQ(e->paddrs[0], t->want[t->i].paddr);
    t->i++;
    return t->i != t->stop_at;
}

/* The records that overlap a range, all of them and no other, whichever edges it
 * has: in a file with holes and with neighbours that touch, beside other files. */
STM_TEST(ex_a_range_hands_out_the_records_it_touches) {
    static const ex_run r[] = {
        { 8192u, 4096u, 1u },            { 12288u, 65536u, 2u },
        { 0x100000u, 0xFFF000u, 3u },    { 0x10FF000u, 4096u, 4u },
        { 0x3000000u, 131072u, 5u },
    };
    enum { N = sizeof r / sizeof r[0] };
    stm_extent_index *idx = ex_test_idx(0);
    for (size_t i = 0; i < N; i++)
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 6u, r[i].off, r[i].len, r[i].paddr, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 5u, 0u, 0xFFF000u, 90u, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 7u, 0u, 0xFFF000u, 91u, 0));

    uint64_t at[3 * 2 * N + 2];
    size_t na = 0, asked = 0;
    at[na++] = 0u;
    at[na++] = UINT64_MAX;
    for (size_t i = 0; i < N; i++)
        for (unsigned e = 0; e < 2u; e++)
            for (int k = -1; k <= 1; k++)
                at[na++] = r[i].off + (e ? r[i].len : 0u) + (uint64_t)(int64_t)k;
    for (size_t x = 0; x < na; x++) {
        for (size_t y = 0; y < na; y++) {
            const uint64_t off = at[x], end = at[y];
            size_t first = 0, n = 0;
            while (first < N && r[first].off + r[first].len <= off) first++;
            while (off < end && first + n < N && r[first + n].off < end) n++;
            ex_touch t = { .want = r + first, .n = n };
            STM_ASSERT_OK(stm_extent_iter_touching(idx, 1, 6u, off, end,
                                                   ex_touch_cb, &t));
            STM_ASSERT_EQ(t.i, n);
            asked += off < end;
        }
    }
    STM_ASSERT_TRUE(asked >= 400u);
    ex_touch t = { .want = r, .n = N, .stop_at = 2u };
    STM_ASSERT_OK(stm_extent_iter_touching(idx, 1, 6u, 0u, UINT64_MAX, ex_touch_cb, &t));
    STM_ASSERT_EQ(t.i, 2u);
    t = (ex_touch){ .want = r, .n = 0 };
    STM_ASSERT_OK(stm_extent_iter_touching(idx, 9, 6u, 0u, UINT64_MAX, ex_touch_cb, &t));
    ex_test_idx_close(idx);
}

STM_TEST(ex_lookup_by_paddr_finds_extent) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,    4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 2, 5, 4096, 8192, 0xBB, 0));

    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_by_paddr(idx, 0xAA, &e));
    STM_ASSERT_EQ(e.dataset_id, 1u);
    STM_ASSERT_EQ(e.ino,        1u);
    STM_ASSERT_EQ(e.off,        0u);
    STM_ASSERT_EQ(e.len,        4096u);

    STM_ASSERT_OK(stm_extent_lookup_by_paddr(idx, 0xBB, &e));
    STM_ASSERT_EQ(e.dataset_id, 2u);
    STM_ASSERT_EQ(e.ino,        5u);
    STM_ASSERT_EQ(e.off,        4096u);
    STM_ASSERT_EQ(e.len,        8192u);

    ex_test_idx_close(idx);
}

STM_TEST(ex_lookup_by_paddr_unknown_returns_enoent) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));

    stm_extent_record e;
    /* paddr not in any extent. */
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx, 0xCC, &e), STM_ENOENT);
    /* "Mid-extent" paddr (would belong to a multi-block extent's tail
     * if the underlying alloc range had multiple paddrs) is not stored
     * in the index — only the base. */
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx, 0xAA + 1, &e), STM_ENOENT);

    ex_test_idx_close(idx);
}

STM_TEST(ex_lookup_by_paddr_rejects_bad_args) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    stm_extent_record e;
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(NULL, 0xAA, &e), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx,  0,    &e), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx,  0xAA, NULL), STM_EINVAL);
    ex_test_idx_close(idx);
}

STM_TEST(ex_lookup_by_paddr_after_overwrite) {
    /* After Overwrite drops the old extent, lookup_by_paddr on the
     * old paddr returns ENOENT (live-paddr semantics) and the new
     * paddr returns the new extent. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));

    uint64_t *dropped = NULL;
    size_t    n_dropped = 0;
    STM_ASSERT_OK(EX_OVERWRITE1(idx, 1, 1, 0, 4096, 0xBB, 0,
                                          &dropped, &n_dropped));
    STM_ASSERT_EQ(n_dropped, (size_t)1);
    STM_ASSERT_EQ(dropped[0], (uint64_t)0xAA);
    free(dropped);

    stm_extent_record e;
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx, 0xAA, &e), STM_ENOENT);
    STM_ASSERT_OK (stm_extent_lookup_by_paddr(idx, 0xBB, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xBB);

    ex_test_idx_close(idx);
}

typedef struct {
    size_t   n_seen;
    uint64_t offs[8];
} ex_iter_collector;

static bool ex_iter_collect_cb(const stm_extent_record *e, void *ctx_) {
    ex_iter_collector *c = ctx_;
    if (c->n_seen >= 8) return false;
    c->offs[c->n_seen++] = e->off;
    return true;
}

STM_TEST(ex_iter_returns_off_ascending) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    /* Insert in non-ascending order. */
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096 * 4, 4096, 0xCC, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,        4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096 * 2, 4096, 0xBB, 0));

    ex_iter_collector c = {0};
    STM_ASSERT_OK(stm_extent_iter(idx, 1, 1, ex_iter_collect_cb, &c));

    STM_ASSERT_EQ(c.n_seen, (size_t)3);
    STM_ASSERT_EQ(c.offs[0], (uint64_t)0);
    STM_ASSERT_EQ(c.offs[1], (uint64_t)(4096 * 2));
    STM_ASSERT_EQ(c.offs[2], (uint64_t)(4096 * 4));

    ex_test_idx_close(idx);
}

static bool ex_iter_terminate_after_one_cb(const stm_extent_record *e,
                                              void *ctx_) {
    int *seen = ctx_;
    (void)e;
    (*seen)++;
    return false;   /* terminate. */
}

STM_TEST(ex_iter_early_terminate) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,        4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096,     4096, 0xBB, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096 * 2, 4096, 0xCC, 0));

    int seen = 0;
    STM_ASSERT_OK(stm_extent_iter(idx, 1, 1, ex_iter_terminate_after_one_cb,
                                     &seen));
    STM_ASSERT_EQ(seen, 1);
    ex_test_idx_close(idx);
}

STM_TEST(ex_iter_filters_by_ino) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 2, 0, 4096, 0xBB, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 2, 1, 0, 4096, 0xCC, 0));

    ex_iter_collector c1 = {0};
    STM_ASSERT_OK(stm_extent_iter(idx, 1, 1, ex_iter_collect_cb, &c1));
    STM_ASSERT_EQ(c1.n_seen, (size_t)1);

    ex_iter_collector c2 = {0};
    STM_ASSERT_OK(stm_extent_iter(idx, 1, 2, ex_iter_collect_cb, &c2));
    STM_ASSERT_EQ(c2.n_seen, (size_t)1);

    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* ERRORCHECK reentry contract.                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_extent_index *idx;
    bool              aborted_inner;
} ex_reentry_ctx;

static bool ex_iter_reenters_cb(const stm_extent_record *e, void *ctx_) {
    ex_reentry_ctx *c = ctx_;
    (void)e;
    /* Calling stm_extent_count from within iter cb would deadlock under
     * a normal mutex; under ERRORCHECK it returns EDEADLK and the
     * helper aborts. We test the documented contract by invoking a
     * different observable signal — count returns garbage if we got
     * past the lock, but should NOT happen under ERRORCHECK. To keep
     * the test deterministic and deadlock-free, we just verify that
     * the cb runs (so the contract is documented in tharness; an
     * actual reentry call would abort the test process). */
    c->aborted_inner = false;
    return false;
}

STM_TEST(ex_iter_cb_runs_under_lock) {
    /* Smoke test for the iter callback path. Real reentry would abort;
     * we just confirm the cb is invoked at least once and returning
     * false from cb terminates iteration correctly. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));

    ex_reentry_ctx c = { .idx = idx, .aborted_inner = true };
    STM_ASSERT_OK(stm_extent_iter(idx, 1, 1, ex_iter_reenters_cb, &c));
    STM_ASSERT_FALSE(c.aborted_inner);

    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Concurrent stress under TSan.                                       */
/* ------------------------------------------------------------------ */

typedef struct {
    stm_extent_index *idx;
    int               worker_id;
    int               n_ops;
    uint64_t          paddr_base;
} ex_stress_ctx;

static void *ex_stress_worker(void *arg) {
    ex_stress_ctx *c = arg;
    /* Each worker writes to its own (ds=worker_id+1, ino=worker_id+1)
     * — no NoOverlap conflicts between workers. Paddr base separated
     * by worker_id * 100000 — no PaddrFreshness conflicts. */
    uint64_t ds  = (uint64_t)c->worker_id + 1u;
    uint64_t ino = (uint64_t)c->worker_id + 1u;
    for (int i = 0; i < c->n_ops; i++) {
        uint64_t off   = (uint64_t)i * 4096u;
        uint64_t paddr = c->paddr_base + (uint64_t)i;
        stm_status ws = EX_WRITE1(c->idx, ds, ino, off, 4096,
                                            paddr, 0);
        if (ws != STM_OK) return (void *)(uintptr_t)1;
    }
    return (void *)(uintptr_t)0;
}

STM_TEST(ex_concurrent_writes_serialized) {
    enum { N_THREADS = 4, N_OPS = 256 };
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    pthread_t       th[N_THREADS];
    ex_stress_ctx   ctx[N_THREADS];
    for (int i = 0; i < N_THREADS; i++) {
        ctx[i].idx        = idx;
        ctx[i].worker_id  = i;
        ctx[i].n_ops      = N_OPS;
        ctx[i].paddr_base = 0x10000ull + (uint64_t)i * 0x10000ull;
        int pc = pthread_create(&th[i], NULL, ex_stress_worker, &ctx[i]);
        STM_ASSERT_EQ(pc, 0);
    }
    for (int i = 0; i < N_THREADS; i++) {
        void *rv = (void *)(uintptr_t)123;
        int jc = pthread_join(th[i], &rv);
        STM_ASSERT_EQ(jc, 0);
        STM_ASSERT_EQ((uintptr_t)rv, (uintptr_t)0);
    }

    /* Total extents = N_THREADS × N_OPS, exactly. */
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)(N_THREADS * N_OPS));

    ex_test_idx_close(idx);
}


/* ------------------------------------------------------------------ */
/* P7-6 multi-replica tests.                                            */
/* ------------------------------------------------------------------ */

STM_TEST(ex_write_multi_replica_basic) {
    /* Write a 2-replica extent; verify both paddrs in record + lookup
     * resolves on either replica. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t replicas[2] = { 0xAA, 0xBB };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, replicas, 2, 0, /*key_id=*/0));

    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
    STM_ASSERT_EQ((int)e.n_replicas, 2);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xAA);
    STM_ASSERT_EQ(e.paddrs[1], (uint64_t)0xBB);

    /* lookup_by_paddr resolves on EITHER replica. */
    STM_ASSERT_OK(stm_extent_lookup_by_paddr(idx, 0xAA, &e));
    STM_ASSERT_EQ(e.off, (uint64_t)0);
    STM_ASSERT_OK(stm_extent_lookup_by_paddr(idx, 0xBB, &e));
    STM_ASSERT_EQ(e.off, (uint64_t)0);
    /* Non-replica paddr → ENOENT. */
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx, 0xCC, &e), STM_ENOENT);

    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_within_set_collision) {
    /* extent.tla::within-set distinctness: replica set must have all
     * distinct paddrs. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    uint64_t bad[2] = { 0xAA, 0xAA };
    STM_ASSERT_ERR(stm_extent_write(idx, 1, 1, 0, 4096, bad, 2, 0, /*key_id=*/0),
                       STM_EINVAL);
    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_zero_paddr_in_set) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    uint64_t bad[2] = { 0xAA, 0 };  /* paddrs[1] is the sentinel */
    STM_ASSERT_ERR(stm_extent_write(idx, 1, 1, 0, 4096, bad, 2, 0, /*key_id=*/0),
                       STM_EINVAL);
    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_zero_or_oversized_replica_count) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    uint64_t r[STM_EXTENT_MAX_REPLICAS + 1u];
    for (size_t i = 0; i < sizeof r / sizeof r[0]; i++)
        r[i] = 0xAA + (uint64_t)i;
    /* n=0: ReplicasNonEmpty fires. */
    STM_ASSERT_ERR(stm_extent_write(idx, 1, 1, 0, 4096, r, 0, 0, /*key_id=*/0),
                       STM_EINVAL);
    /* n > MAX: ReplicaCountBounded fires. */
    STM_ASSERT_ERR(stm_extent_write(idx, 1, 1, 0, 4096, r,
                                      STM_EXTENT_MAX_REPLICAS + 1u, 0,
                                      /*key_id=*/0),
                       STM_EINVAL);
    ex_test_idx_close(idx);
}

STM_TEST(ex_write_rejects_replica_collision_across_extents) {
    /* extent.tla::LiveReplicasDisjoint: a new replica paddr must not
     * appear in any live extent's replica set. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t e1[2] = { 0xAA, 0xBB };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, e1, 2, 0, /*key_id=*/0));
    /* Different (ds, ino) but reusing 0xBB → collision. */
    uint64_t e2[2] = { 0xCC, 0xBB };
    STM_ASSERT_ERR(stm_extent_write(idx, 2, 2, 0, 4096, e2, 2, 0, /*key_id=*/0),
                       STM_EEXIST);
    /* Fully fresh paddrs → OK. */
    uint64_t e3[2] = { 0xCC, 0xDD };
    STM_ASSERT_OK(stm_extent_write(idx, 2, 2, 0, 4096, e3, 2, 0, /*key_id=*/0));

    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_drops_full_replica_set) {
    /* Overwrite drops every paddr of every overlapping extent. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t old[3] = { 0xAA, 0xBB, 0xCC };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, old, 3, 0, /*key_id=*/0));

    uint64_t new_r[2] = { 0xDD, 0xEE };
    uint64_t *dropped = NULL;
    size_t    n_dropped = 0;
    STM_ASSERT_OK(stm_extent_overwrite(idx, 1, 1, 0, 4096,
                                          new_r, 2, 0, /*key_id=*/0,
                                          &dropped, &n_dropped));
    STM_ASSERT_EQ(n_dropped, (size_t)3);   /* all 3 old replicas */
    /* All three old paddrs appear in the dropped set. */
    bool seen_aa = false, seen_bb = false, seen_cc = false;
    for (size_t i = 0; i < n_dropped; i++) {
        if (dropped[i] == 0xAA) seen_aa = true;
        if (dropped[i] == 0xBB) seen_bb = true;
        if (dropped[i] == 0xCC) seen_cc = true;
    }
    STM_ASSERT(seen_aa && seen_bb && seen_cc);
    free(dropped);

    /* Old replicas no longer findable. */
    stm_extent_record e;
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx, 0xAA, &e), STM_ENOENT);
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx, 0xBB, &e), STM_ENOENT);
    STM_ASSERT_ERR(stm_extent_lookup_by_paddr(idx, 0xCC, &e), STM_ENOENT);
    /* New replicas found. */
    STM_ASSERT_OK(stm_extent_lookup_by_paddr(idx, 0xDD, &e));
    STM_ASSERT_OK(stm_extent_lookup_by_paddr(idx, 0xEE, &e));

    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_rejects_cycle_via_any_replica) {
    /* Cycle check: new replica set may NOT match any paddr in the
     * to-be-dropped extents' replica sets. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t old[2] = { 0xAA, 0xBB };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, old, 2, 0, /*key_id=*/0));

    /* New set's [0] matches old's [1] — cycle. */
    uint64_t new_cycle[2] = { 0xBB, 0xCC };
    uint64_t *dropped = NULL;
    size_t    n_dropped = 0;
    STM_ASSERT_ERR(stm_extent_overwrite(idx, 1, 1, 0, 4096,
                                           new_cycle, 2, 0, /*key_id=*/0,
                                           &dropped, &n_dropped),
                       STM_EINVAL);
    STM_ASSERT_TRUE(dropped == NULL);
    STM_ASSERT_EQ(n_dropped, (size_t)0);

    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_returns_full_replica_set_for_each_dropped) {
    /* Truncate drops the full replica set of every past-truncation
     * extent. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r1[2] = { 0xAA, 0xBB };
    uint64_t r2[2] = { 0xCC, 0xDD };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0,    4096, r1, 2, 0, /*key_id=*/0));
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 4096, 4096, r2, 2, 0, /*key_id=*/0));

    /* Truncate to 4096 — drops the second extent (off >= 4096). */
    uint64_t *dropped = NULL;
    size_t    n_dropped = 0;
    STM_ASSERT_OK(stm_extent_truncate(idx, 1, 1, 4096,
                                         &dropped, &n_dropped));
    STM_ASSERT_EQ(n_dropped, (size_t)2);   /* 2 replicas of one extent */
    bool saw_cc = false, saw_dd = false;
    for (size_t i = 0; i < n_dropped; i++) {
        if (dropped[i] == 0xCC) saw_cc = true;
        if (dropped[i] == 0xDD) saw_dd = true;
    }
    STM_ASSERT(saw_cc && saw_dd);
    free(dropped);

    ex_test_idx_close(idx);
}

/* ========================================================================= */
/* P7-12: peek + truncate_into APIs (fault-free truncate composition).         */
/* ========================================================================= */

STM_TEST(ex_truncate_peek_counts_past_extents) {
    /* Three extents at 0, 4096, 8192. Peek at new_size = 4096 must
     * report 2 past extents (off=4096 + off=8192) with their replica
     * counts summed. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r1[1] = { 0xAA };
    uint64_t r2[2] = { 0xBB, 0xCC };
    uint64_t r3[3] = { 0xDD, 0xEE, 0xFF };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0,    4096, r1, 1, 0, 0));
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 4096, 4096, r2, 2, 0, 0));
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 8192, 4096, r3, 3, 0, 0));

    /* Peek at 4096 → drops [4096,8192) and [8192,12288) — 2 extents,
     * 2 + 3 = 5 replicas. */
    size_t n_ext = 0, n_repl = 0;
    STM_ASSERT_OK(stm_extent_truncate_peek(idx, 1, 1, 4096, &n_ext, &n_repl));
    STM_ASSERT_EQ(n_ext, (size_t)2);
    STM_ASSERT_EQ(n_repl, (size_t)5);

    /* Peek at 0 → drops everything. 3 extents, 1+2+3 = 6 replicas. */
    STM_ASSERT_OK(stm_extent_truncate_peek(idx, 1, 1, 0, &n_ext, &n_repl));
    STM_ASSERT_EQ(n_ext, (size_t)3);
    STM_ASSERT_EQ(n_repl, (size_t)6);

    /* Peek at 12288 (end of file) → drops nothing. */
    STM_ASSERT_OK(stm_extent_truncate_peek(idx, 1, 1, 12288, &n_ext, &n_repl));
    STM_ASSERT_EQ(n_ext, (size_t)0);
    STM_ASSERT_EQ(n_repl, (size_t)0);

    /* Peek doesn't mutate. Verify all 3 extents still present. */
    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)3);

    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_into_uses_pre_allocated_buffers) {
    /* Same setup; pre-allocate exact-cap buffers and call _into. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r1[1] = { 0xAA };
    uint64_t r2[2] = { 0xBB, 0xCC };
    uint64_t r3[3] = { 0xDD, 0xEE, 0xFF };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0,    4096, r1, 1, 0, 0));
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 4096, 4096, r2, 2, 0, 0));
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 8192, 4096, r3, 3, 0, 0));

    size_t n_ext = 0, n_repl = 0;
    STM_ASSERT_OK(stm_extent_truncate_peek(idx, 1, 1, 4096, &n_ext, &n_repl));

    size_t   *drop_idx = malloc(n_ext  * sizeof *drop_idx);
    uint64_t *paddrs   = malloc(n_repl * sizeof *paddrs);
    STM_ASSERT(drop_idx != NULL);
    STM_ASSERT(paddrs   != NULL);

    size_t n_dropped = 0;
    STM_ASSERT_OK(stm_extent_truncate_into(idx, 1, 1, 4096,
                                              drop_idx, n_ext,
                                              paddrs,   n_repl,
                                              &n_dropped, NULL));
    STM_ASSERT_EQ(n_dropped, (size_t)5);

    /* All 5 dropped paddrs must be from r2 + r3 (in some order). */
    bool seen[5] = { false };
    uint64_t expected[5] = { 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    for (size_t i = 0; i < n_dropped; i++) {
        for (size_t j = 0; j < 5; j++) {
            if (paddrs[i] == expected[j]) { seen[j] = true; break; }
        }
    }
    for (size_t j = 0; j < 5; j++) STM_ASSERT(seen[j]);

    free(drop_idx);
    free(paddrs);

    /* Only the surviving extent at off=0 remains. */
    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_into_refuses_undersized_buffer_and_keeps_state) {
    /* If drop_idx_cap or paddrs_cap is smaller than peek would
     * require, _into returns STM_ERANGE and leaves the index
     * unchanged. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r1[2] = { 0xAA, 0xBB };
    uint64_t r2[2] = { 0xCC, 0xDD };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0,    4096, r1, 2, 0, 0));
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 4096, 4096, r2, 2, 0, 0));

    /* Need 1 drop + 2 replicas; provide 0 drop_idx slots. */
    size_t   drop_idx_too_small[1] = { 0 };
    uint64_t paddrs[8];
    size_t n_dropped = 99;
    STM_ASSERT_ERR(stm_extent_truncate_into(idx, 1, 1, 4096,
                                               drop_idx_too_small, 0,
                                               paddrs, 8,
                                               &n_dropped, NULL),
                       STM_ERANGE);
    STM_ASSERT_EQ(n_dropped, (size_t)0);

    /* Index unchanged: still 2 extents present. */
    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)2);

    /* Now provide enough drop_idx but undersized paddrs. */
    size_t   drop_idx[4];
    uint64_t paddrs_too_small[1];
    n_dropped = 99;
    STM_ASSERT_ERR(stm_extent_truncate_into(idx, 1, 1, 4096,
                                               drop_idx, 4,
                                               paddrs_too_small, 1,
                                               &n_dropped, NULL),
                       STM_ERANGE);
    STM_ASSERT_EQ(n_dropped, (size_t)0);

    /* Index still unchanged. */
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)2);

    ex_test_idx_close(idx);
}

STM_TEST(ex_truncate_into_zero_drops_accepts_null_buffers) {
    /* When peek says 0 + 0, caller may pass NULL/0 buffers. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r1[1] = { 0xAA };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, r1, 1, 0, 0));

    size_t n_dropped = 99;
    STM_ASSERT_OK(stm_extent_truncate_into(idx, 1, 1, 4096,
                                              /*drop_idx=*/NULL, 0,
                                              /*paddrs=*/NULL,   0,
                                              &n_dropped, NULL));
    STM_ASSERT_EQ(n_dropped, (size_t)0);

    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* P7-16 Reflink — extent_index unit tests.                           */
/* ------------------------------------------------------------------ */

STM_TEST(ex_reflink_basic_share) {
    /* Whole-extent share: src and dst extent records reference the
     * same paddr, same gen, same key_id, AND the same origin (inherited
     * from src). extent.tla::Reflink + SharedReplicasAreCohabit. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r[1] = { 0xAA };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, r, 1, 0, 0));
    /* Reflink to (1, 2) — same dataset, different ino. */
    STM_ASSERT_OK(stm_extent_reflink(idx, 1, 2, 0, 4096,
                                       r, 1, 0, 0u, 0,
                                       /*origin_ds=*/1, /*origin_ino=*/1,
                                       /*origin_off=*/0,
                                       /*link_gen=*/0));
    /* Both extents now exist. */
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)2);
    /* dst record carries inherited origin = src's (1, 1, 0). */
    stm_extent_record dst;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2, 0, &dst));
    STM_ASSERT_EQ(dst.origin_dataset_id, (uint64_t)1);
    STM_ASSERT_EQ(dst.origin_ino,        (uint64_t)1);
    STM_ASSERT_EQ(dst.origin_off,        (uint64_t)0);
    STM_ASSERT_EQ(dst.paddrs[0],         (uint64_t)0xAA);
    /* src record's origin is also (1, 1, 0) — fresh writes stamp
     * origin = current. */
    stm_extent_record src;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &src));
    STM_ASSERT_EQ(src.origin_dataset_id, (uint64_t)1);
    STM_ASSERT_EQ(src.origin_ino,        (uint64_t)1);
    STM_ASSERT_EQ(src.origin_off,        (uint64_t)0);

    ex_test_idx_close(idx);
}

STM_TEST(ex_reflink_rejects_dst_overlap) {
    /* dst already has an extent at the target offset — STM_EEXIST. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t rA[1] = { 0xAA };
    uint64_t rB[1] = { 0xBB };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, rA, 1, 0, 0));
    STM_ASSERT_OK(stm_extent_write(idx, 1, 2, 0, 4096, rB, 1, 0, 0));
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 2, 0, 4096,
                                         rA, 1, 0, 0u, 0,
                                         1, 1, 0, 0),
                      STM_EEXIST);
    ex_test_idx_close(idx);
}

STM_TEST(ex_reflink_rejects_partial_overlap_with_other) {
    /* Buggy "partial overlap" pattern — the candidate's replica set
     * shares ONE paddr with an existing extent but isn't a whole-set
     * match. SharedReplicasAreCohabit fires. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r2[2] = { 0xAA, 0xBB };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, r2, 2, 0, 0));
    /* Try to insert an extent that shares only paddr 0xAA. */
    uint64_t r1[1] = { 0xAA };
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 2, 0, 4096,
                                         r1, 1, 0, 0u, 0,
                                         1, 1, 0, 0),
                      STM_EEXIST);
    ex_test_idx_close(idx);
}

STM_TEST(ex_reflink_rejects_whole_share_different_origin) {
    /* Whole-set match but different origin — SharedReplicasAreCohabit
     * fires. This catches the "buggy reflink rotates origin" pattern
     * (extent.tla::BuggyReflinkRotatesOrigin). */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r[1] = { 0xAA };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, r, 1, 0, 0));
    /* Try to share with a DIFFERENT origin. The src has origin =
     * (1, 1, 0). Pretending the new record's origin is (1, 2, 0)
     * (i.e., dst's live identity) violates cohabit. */
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 2, 0, 4096,
                                         r, 1, 0, 0u, 0,
                                         /*origin_ds=*/1,
                                         /*origin_ino=*/2,
                                         /*origin_off=*/0,
                                         /*link_gen=*/0),
                      STM_EEXIST);
    ex_test_idx_close(idx);
}

STM_TEST(ex_reflink_rejects_whole_share_different_serial) {
    /* The sharers' ciphertext is one, so its nonce is: its serial too. */
    stm_extent_index *idx = ex_test_idx(0);
    uint64_t r[1] = { 0xAA };
    stm_extent_piece pc;
    memset(&pc, 0, sizeof pc);
    pc.len = 4096u;
    pc.paddrs = r;
    pc.n_paddrs = 1u;
    pc.serial = 7u;
    uint64_t *dp = NULL;
    size_t dn = 0;
    STM_ASSERT_OK(stm_extent_overwrite_pieces(idx, 1, 1, &pc, 1u, 0, 0, &dp, &dn, NULL));
    free(dp);
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 2, 0, 4096, r, 1, 0, /*serial=*/8u, 0,
                                      1, 1, 0, 0), STM_EEXIST);
    STM_ASSERT_OK(stm_extent_reflink(idx, 1, 2, 0, 4096, r, 1, 0, /*serial=*/7u, 0,
                                     1, 1, 0, 0));
    STM_ASSERT_OK(stm_extent_index_verify(idx));
    stm_extent_record dst;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2, 0, &dst));
    STM_ASSERT_EQ(dst.serial, (uint64_t)7);
    ex_test_idx_close(idx);
}

STM_TEST(ex_reflink_rejects_whole_share_in_another_order) {
    /* The first block of a write is in its nonce. */
    stm_extent_index *idx = ex_test_idx(0);
    uint64_t r[2] = { 0xAA, 0xBB }, swapped[2] = { 0xBB, 0xAA };
    stm_extent_piece pc;
    memset(&pc, 0, sizeof pc);
    pc.len = 4096u;
    pc.paddrs = r;
    pc.n_paddrs = 2u;
    pc.serial = 7u;
    uint64_t *dp = NULL;
    size_t dn = 0;
    STM_ASSERT_OK(stm_extent_overwrite_pieces(idx, 1, 1, &pc, 1u, 0, 0, &dp, &dn, NULL));
    free(dp);
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 2, 0, 4096, swapped, 2, 0, 7u, 0,
                                      1, 1, 0, 0), STM_EEXIST);
    STM_ASSERT_OK(stm_extent_reflink(idx, 1, 2, 0, 4096, r, 2, 0, 7u, 0, 1, 1, 0, 0));
    STM_ASSERT_OK(stm_extent_index_verify(idx));
    ex_test_idx_close(idx);
}

/* What a mount asks of the records of one pool: those that name a block name the same
 * ones, the same one first, and are one write in all that its nonce, key and additional
 * data are made of; and no two of a file overlap. */
STM_TEST(ex_validate_refuses_records_that_share_a_block_and_differ) {
    enum { GEN, SERIAL, KEY, ORIGIN_DS, ORIGIN_INO, ORIGIN_OFF, FEWER, OTHER, SWAPPED, SHORTER, INSIDE, HOW };
    stm_extent_index *idx = ex_test_idx(9);
    stm_extent_record a;
    memset(&a, 0, sizeof a);
    a.dataset_id = a.origin_dataset_id = 1u;
    a.ino = a.origin_ino = 1u;
    a.len = 8192u;
    a.kind = STM_EXTENT_KIND_HOT;
    a.n_replicas = 2u;
    a.paddrs[0] = 0xAA;
    a.paddrs[1] = 0xBB;
    a.gen = a.link_gen = 5u;
    a.serial = 7u;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &a));
    for (int how = 0; how < HOW; how++) {
        stm_extent_record b = a;
        b.ino = 2u;
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &b));
        STM_ASSERT_OK(stm_extent_index_verify(idx));
        if (how == GEN) b.gen = 6u;
        if (how == SERIAL) b.serial = 8u;
        if (how == KEY) b.key_id = 1u;
        if (how == ORIGIN_DS) b.origin_dataset_id = 2u;
        if (how == ORIGIN_INO) b.origin_ino = 2u;
        if (how == ORIGIN_OFF) b.origin_off = 4096u;
        if (how == FEWER) { b.n_replicas = 1u; b.paddrs[1] = 0u; }
        if (how == OTHER) b.paddrs[1] = 0xCC;
        if (how == SWAPPED) { b.paddrs[0] = 0xBB; b.paddrs[1] = 0xAA; }
        if (how == SHORTER) b.len = 4096u;
        if (how == INSIDE) {                    /* 8192 bytes and their tag have three blocks */
            b.gen = 6u;
            b.paddrs[0] = 0xAD;
            b.paddrs[1] = 0xBE;
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &b));
            STM_ASSERT_OK(stm_extent_index_verify(idx));
            b.len = 8176u;                      /* and these have two, with the shorter tag */
            b.paddrs[0] = 0xA8;
            b.paddrs[1] = 0xB9;
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &b));
            STM_ASSERT_OK(stm_extent_index_verify(idx));
            b.len = a.len;
            b.paddrs[0] = 0xAC;
        }
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &b));
        STM_ASSERT_ERR(stm_extent_index_verify(idx), STM_ECORRUPT);
        STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, NULL), STM_ECORRUPT);
    }
    stm_extent_record c = a;                    /* whole again, and one record more */
    c.ino = 2u;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &c));
    STM_ASSERT_OK(stm_extent_index_verify(idx));
    c.ino = 1u;                                 /* of the first file, over its second half */
    c.off = 4096u;
    c.paddrs[0] = 0xDD;
    c.paddrs[1] = 0xEE;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &c));
    STM_ASSERT_ERR(stm_extent_index_verify(idx), STM_ECORRUPT);
    ex_test_idx_close(idx);
}

/* What the check answers, asked of every two runs of blocks and every two records. Those
 * from `extents` on are in no tree: each of their runs is a write of its own. */
static bool ex_same_write_by_hand(const stm_extent_record *a, const stm_extent_record *b) {
    unsigned shared = 0;
    for (unsigned x = 0; x < a->n_replicas; x++)
        for (unsigned y = 0; y < b->n_replicas; y++)
            shared += a->paddrs[x] == b->paddrs[y];
    return shared == a->n_replicas && shared == b->n_replicas && a->paddrs[0] == b->paddrs[0]
        && a->len == b->len && a->gen == b->gen && a->serial == b->serial
        && a->key_id == b->key_id && a->origin_dataset_id == b->origin_dataset_id
        && a->origin_ino == b->origin_ino && a->origin_off == b->origin_off;
}

static bool ex_clash_of_any_two(const stm_extent_record *r, size_t n, size_t extents, bool *who) {
    bool any = false;
    for (size_t i = 0; i < n; i++)
        for (size_t j = 0; j < n; j++) {
            const stm_extent_record *a = &r[i], *b = &r[j];
            const bool other = i >= extents || j >= extents;
            if (i != j && !other && a->dataset_id == b->dataset_id && a->ino == b->ino &&
                a->off < b->off + b->len && b->off < a->off + a->len) {
                if (!who) return true;
                any = who[i] = who[j] = true;
            }
            for (unsigned x = 0; x < a->n_replicas; x++)
                for (unsigned y = 0; y < b->n_replicas; y++) {
                    const uint64_t p = a->paddrs[x], q = b->paddrs[y];
                    if ((i == j && x == y) || p > q || q - p > (a->len + 16u - 1u) / 4096u) continue;
                    if (p == q && !other && ex_same_write_by_hand(a, b)) continue;
                    if (!who) return true;
                    any = who[i] = who[j] = true;
                }
        }
    return any;
}

/* The files that a check which goes on has to name: with a record that clashes, or one of a
 * chunk that does. In the order of a walk, each once. */
static uint32_t ex_files_by_hand(const stm_extent_record *r, size_t n, size_t extents,
                                 stm_extent_conflicts *want) {
    bool who[16] = { false };
    memset(want, 0, sizeof *want);
    STM_ASSERT_TRUE(n <= sizeof who);
    if (!ex_clash_of_any_two(r, n, extents, who)) return 0;
    for (size_t i = 0; i < extents; i++)
        for (size_t j = extents; r[i].kind == STM_EXTENT_KIND_COLD && j < n; j++)
            if (who[j] && memcmp(r[i].content_hash, r[j].content_hash, STM_EXTENT_HASH_LEN) == 0)
                who[i] = true;
    for (size_t i = 0; i < extents; i++) {
        if (!who[i]) continue;
        uint32_t at = 0;
        while (at < want->n && (want->named[at].dataset_id < r[i].dataset_id ||
                                (want->named[at].dataset_id == r[i].dataset_id &&
                                 want->named[at].ino < r[i].ino))) at++;
        if (at < want->n && want->named[at].dataset_id == r[i].dataset_id &&
            want->named[at].ino == r[i].ino) continue;
        memmove(&want->named[at + 1u], &want->named[at], (want->n - at) * sizeof want->named[0]);
        want->named[at].dataset_id = r[i].dataset_id;
        want->named[at].ino = r[i].ino;
        want->files = ++want->n;
    }
    return want->n;
}

static unsigned ex_draw(uint64_t *x, unsigned n) {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    return (unsigned)((*x >> 32) % n);
}

/* On one of three devices, half of them past 32 bits, six blocks from the next. */
static uint64_t ex_draw_block(uint64_t *x) {
    uint64_t block = 100u + 6u * ex_draw(x, 400);
    if (ex_draw(x, 2)) block |= 1ull << 33;
    return block | (uint64_t)ex_draw(x, 3) << 48;
}

/* Who has the blocks of `n` records at `r` that are in no tree. */
typedef struct {
    const stm_extent_record *r;
    size_t                   n;
    const stm_extent_index  *idx;       /* asked something meanwhile, where it is one */
    bool                     deaf;      /* goes on, whatever it is told */
    stm_status               end;
} ex_others;

static stm_status ex_name_others(void *ctx, stm_extent_run_fn name, void *to) {
    const ex_others *o = ctx;
    uint64_t txg = 0;
    if (o->idx) STM_ASSERT_OK(stm_extent_index_current_txg(o->idx, &txg));
    for (size_t i = 0; i < o->n; i++)
        for (unsigned k = 0; k < o->r[i].n_replicas; k++) {
            const stm_status s = name(to, o->r[i].paddrs[k], o->r[i].len, o->r[i].content_hash);
            if (s != STM_OK && !o->deaf) return s;
        }
    return o->end;
}

/* A set of at most EX_MOST records of two datasets, the first `*extents` of them in a tree. */
#define EX_MOST 9u
static unsigned ex_draw_set(uint64_t *x, stm_extent_record r[EX_MOST], unsigned *extents, unsigned *shared) {
#define DRAW(n) ex_draw(x, (n))
    unsigned n = 0;
    memset(r, 0, EX_MOST * sizeof *r);
    const unsigned want = 2u + DRAW(EX_MOST - 1u);
    for (unsigned i = 0; i < want; i++) {
        stm_extent_record *a = &r[n];
        const bool link = n != 0 && DRAW(2) == 0;
        a->len = 4096u * (1u + DRAW(4));
        if (DRAW(2)) a->len -= 20u;         /* room for the tag in its last block */
        if (link) {                         /* the same write, in another file or place */
            *a = r[DRAW(n)];
            if (DRAW(20) == 0) a->gen ^= 1u;
            if (DRAW(20) == 0) a->serial += a->n_replicas != 0;
            if (DRAW(20) == 0) a->origin_off += 4096u;
            if (DRAW(20) == 0) a->key_id ^= 1u;
            if (DRAW(20) == 0) a->origin_ino++;
            if (DRAW(20) == 0) a->origin_dataset_id++;
            if (DRAW(20) == 0) a->len += 4096u;
            if (a->n_replicas != 0) {
                uint64_t *last = &a->paddrs[a->n_replicas - 1u];
                if (DRAW(20) == 0) *last = ex_draw_block(x);
                if (DRAW(20) == 0) *last += DRAW(6);
                if (DRAW(20) == 0) *last ^= 1ull << (DRAW(2) ? 33 : 49);
            }
            if (DRAW(8) == 0 && a->n_replicas > 1u) {   /* the first is in the nonce */
                const unsigned k = DRAW(a->n_replicas - 1u);
                const uint64_t was = a->paddrs[k];
                a->paddrs[k] = a->paddrs[k + 1u];
                a->paddrs[k + 1u] = was;
            }
            if (DRAW(20) == 0 && a->n_replicas > 1u) a->paddrs[--a->n_replicas] = 0;
        } else {
            a->kind = DRAW(6) ? STM_EXTENT_KIND_HOT : STM_EXTENT_KIND_COLD;
            a->gen = a->link_gen = 4u + DRAW(2);
            a->origin_dataset_id = a->origin_ino = 1u;
            if (a->kind == STM_EXTENT_KIND_HOT) {
                a->n_replicas = (uint8_t)(1u + DRAW(STM_EXTENT_MAX_REPLICAS));
                for (unsigned k = 0; k < a->n_replicas; k++) a->paddrs[k] = ex_draw_block(x);
                a->serial = DRAW(3);
            } else {
                a->content_hash[0] = (uint8_t)(1u + DRAW(3));
            }
        }
        a->dataset_id = 1u + DRAW(2);
        a->ino = 1u + DRAW(3);
        if (DRAW(2)) a->ino |= 1ull << 34;
        a->off = 4096u * DRAW(12);
        if (DRAW(2)) a->off |= 1ull << 34;
        bool ok = true;                     /* one a decoder refuses, or in another's place */
        for (unsigned k = 0; k < a->n_replicas; k++)
            for (unsigned l = 0; l < k; l++) ok = ok && a->paddrs[k] != a->paddrs[l];
        for (unsigned j = 0; j < n; j++)
            ok = ok && !(r[j].dataset_id == a->dataset_id && r[j].ino == a->ino && r[j].off == a->off);
        if (!ok) { memset(a, 0, sizeof *a); continue; }
        *shared += link;
        n++;
    }
    *extents = n - DRAW(3) % n;
    for (unsigned i = *extents; i < n; i++) {        /* chunks, some of them of no file */
        memset(r[i].content_hash, 0, sizeof r[i].content_hash);
        r[i].content_hash[0] = (uint8_t)(1u + DRAW(4));
    }
    return n;
#undef DRAW
}

/* The mount's check looks at neighbours only: it answers as the comparison of all pairs
 * does, over files, places and blocks that often meet, some of them past 32 bits, with some
 * of the records in no tree, and with its runs of blocks in parts of any size. One that goes
 * on names the files that a pair of those is of, and no other. */
STM_TEST(ex_validate_answers_as_all_pairs_do) {
    enum { SETS = 3000 };
    stm_extent_index *idx = ex_test_idx(9);
    uint64_t x = 0x9E3779B97F4A7C15ull;
    unsigned clashes = 0, whole = 0, shared = 0, by_others = 0, by_chunk = 0, spared = 0;
    for (unsigned set = 0; set < SETS; set++) {
        stm_extent_record r[EX_MOST];
        unsigned extents = 0;
        const unsigned n = ex_draw_set(&x, r, &extents, &shared);
        for (unsigned i = 0; i < extents; i++) STM_ASSERT_OK(stm_extent_put_for_test(idx, &r[i]));
        ex_others o = { .r = r + extents, .n = n - extents };
        const bool clash = ex_clash_of_any_two(r, extents, extents, NULL);
        const bool clash_at_mount = ex_clash_of_any_two(r, n, extents, NULL);
        const size_t part = ex_draw(&x, 6);
        stm_extent_set_check_part_for_test(part);
        const stm_status s = stm_extent_index_verify(idx);
        const stm_status at_mount = stm_extent_index_mount_validate(idx, UINT64_MAX, ex_name_others, &o, NULL);
        if (s != (clash ? STM_ECORRUPT : STM_OK) || at_mount != (clash_at_mount ? STM_ECORRUPT : STM_OK)) {
            fprintf(stderr, "set %u of %u extents and %u others, parts of %zu: the check says %d, at a mount %d, all pairs %s and %s\n",
                    set, extents, n - extents, part, (int)s, (int)at_mount,
                    clash ? "clash" : "do not clash", clash_at_mount ? "clash" : "do not clash");
            STM_ASSERT_TRUE(false);
        }
        stm_extent_conflicts hand, got;
        const uint32_t files = ex_files_by_hand(r, n, extents, &hand);
        memset(&got, 0xA5, sizeof got);
        STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, ex_name_others, &o, &got));
        bool same = got.n == files && got.files == files && (got.places != 0 || files == 0 || clash);
        for (uint32_t i = 0; same && i < files; i++)
            same = got.named[i].dataset_id == hand.named[i].dataset_id &&
                   got.named[i].ino == hand.named[i].ino;
        if (!clash_at_mount) same = same && got.places == 0;
        if (!same) {
            fprintf(stderr, "set %u, parts of %zu: %u files named and %u by hand, %llu places\n",
                    set, part, got.n, files, (unsigned long long)got.places);
            STM_ASSERT_TRUE(false);
        }
        for (unsigned i = 0; i < extents; i++) {
            bool in = false;
            for (uint32_t f = 0; f < files; f++)
                in = in || (hand.named[f].dataset_id == r[i].dataset_id && hand.named[f].ino == r[i].ino);
            by_chunk += in && r[i].kind == STM_EXTENT_KIND_COLD;
            spared += files != 0 && !in;
        }
        by_others += clash_at_mount && !clash;
        clashes += clash;
        whole += !clash;
        for (size_t j = 0; j < extents; j++) {
            uint64_t *gone = NULL;
            size_t many = 0;
            STM_ASSERT_OK(stm_extent_delete_file(idx, r[j].dataset_id, r[j].ino, &gone, &many));
            free(gone);
        }
        STM_ASSERT_OK(stm_extent_index_verify(idx));
    }
    stm_extent_set_check_part_for_test(0);
    /* Both answers were given often, and by sets with links in them. */
    STM_ASSERT_TRUE(clashes > SETS / 5u && whole > SETS / 5u && shared > SETS && by_others > SETS / 10u);
    STM_ASSERT_TRUE(by_chunk > SETS / 50u && spared > SETS / 5u);
    ex_test_idx_close(idx);
}

/* Would a mount take the pool with one tree more? It answers as the comparison of all pairs
 * does too: of the committed tree of either dataset with the live ones, or with all but one of
 * them, and once more when the first dataset's live tree has lost what its committed one has. */
STM_TEST(ex_validate_with_a_committed_tree_answers_as_all_pairs_do) {
    enum { POOLS = 25, SETS = 16 };
    uint64_t x = 0xD1B54A32D192ED03ull;
    unsigned refused = 0, taken = 0, shared = 0, by_the_live = 0, by_what_goes = 0;
    for (unsigned pool = 0; pool < POOLS; pool++) {
        stm_extent_index *idx = ex_test_idx(9);
        for (unsigned set = 0; set < SETS; set++) {
            stm_extent_record r[EX_MOST];
            unsigned extents = 0;
            const unsigned n = ex_draw_set(&x, r, &extents, &shared);
            for (unsigned i = 0; i < extents; i++) STM_ASSERT_OK(stm_extent_put_for_test(idx, &r[i]));
            ex_commit_tree(10u + 2u * set);
            stm_dataset_entry d[3];
            for (uint64_t ds = 1; ds < 3u; ds++) STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, ds, &d[ds]));
            ex_others o = { .r = r + extents, .n = n - extents };
            const bool whole = ex_clash_of_any_two(r, n, extents, NULL);
            for (unsigned gone = 0; gone < 2u; gone++) {
                for (unsigned k = 0; k < 6u; k++) {
                    const uint64_t of = 1u + k / 3u, without = k % 3u;
                    stm_extent_record q[EX_MOST];
                    size_t in = 0, all = 0;
                    bool clash[2];
                    for (unsigned with_live = 0; with_live < 2u; with_live++) {
                        in = 0;
                        for (unsigned i = 0; i < extents; i++) {
                            const bool live = r[i].dataset_id != without && !(gone && r[i].dataset_id == 1u);
                            if ((with_live && live) || r[i].dataset_id == of) q[in++] = r[i];
                        }
                        all = in;
                        for (unsigned i = extents; i < n; i++) q[all++] = r[i];
                        clash[with_live] = ex_clash_of_any_two(q, all, in, NULL);
                    }
                    stm_extent_set_check_part_for_test(ex_draw(&x, 6));
                    const stm_status s = stm_extent_index_validate_with(idx, UINT64_MAX, ex_name_others, &o, without, of,
                                                                        d[of].di_tree_root, d[of].di_root_gen,
                                                                        d[of].di_root_csum, NULL, NULL);
                    if (s != (clash[1] ? STM_ECORRUPT : STM_OK)) {
                        fprintf(stderr, "pool %u, set %u of %u extents and %u others, the tree of %llu without %llu%s: "
                                "the check says %d, all pairs %s\n", pool, set, extents, n - extents,
                                (unsigned long long)of, (unsigned long long)without, gone ? ", the first emptied" : "",
                                (int)s, clash[1] ? "clash" : "do not clash");
                        STM_ASSERT_TRUE(false);
                    }
                    refused += clash[1];
                    taken += !clash[1];
                    by_the_live += clash[1] && !clash[0];
                    by_what_goes += whole && !clash[1];
                }
                for (size_t j = 0; j < extents; j++) {
                    uint64_t *drops = NULL;
                    size_t many = 0;
                    if (r[j].dataset_id != 1u + gone) continue;
                    STM_ASSERT_OK(stm_extent_delete_file(idx, r[j].dataset_id, r[j].ino, &drops, &many));
                    free(drops);
                }
            }
        }
        ex_test_idx_close(idx);
    }
    stm_extent_set_check_part_for_test(0);
    STM_ASSERT_TRUE(refused > POOLS * SETS && taken > POOLS * SETS && shared > POOLS * SETS);
    STM_ASSERT_TRUE(by_the_live > POOLS && by_what_goes > POOLS);
}

/* A record of one block's bytes at `block`, which a write of its own put there. */
static stm_extent_record ex_lone(uint64_t ds, uint64_t ino, uint64_t off, uint64_t block, uint64_t gen) {
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    r.dataset_id = r.origin_dataset_id = ds;
    r.ino = r.origin_ino = ino;
    r.off = r.origin_off = off;
    r.len = 4096u;
    r.kind = STM_EXTENT_KIND_HOT;
    r.n_replicas = 1u;
    r.paddrs[0] = block;
    r.gen = r.link_gen = gen;
    return r;
}

/* A check that goes on names so many files and counts the rest; it answers for memory that
 * it does not get at each place where it asks, and one block of three writes, a long run
 * over two short ones, or a chain of which the ends do not meet, is one place. */
STM_TEST(ex_a_check_that_goes_on_names_so_many_and_counts_the_rest) {
    enum { FILES = STM_EXTENT_CONFLICTS_NAMED + 6u };
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t f = 0; f < FILES; f++) {
        const stm_extent_record a = ex_lone(1u, 10u + f, 0, 1000u + 10u * (f / 2u), 4u);
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &a));
    }
    const stm_extent_record alone = ex_lone(1u, 9000u, 0, 90000u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &alone));
    /* Two blocks each with its tag: the third has none in common with the first. */
    for (uint64_t k = 0; k < 3u; k++) {
        const stm_extent_record link = ex_lone(1u, 9001u + k, 0, 70000u + k, 4u);
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &link));
    }
    stm_extent_conflicts got;
    STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, NULL), STM_ECORRUPT);
    STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, &got));
    STM_ASSERT_EQ(got.places, (uint64_t)FILES / 2u + 1u);
    STM_ASSERT_EQ(got.files, (uint64_t)FILES + 3u);
    STM_ASSERT_EQ(got.n, STM_EXTENT_CONFLICTS_NAMED);
    for (uint32_t i = 0; i < got.n; i++) STM_ASSERT_EQ(got.named[i].ino, 10u + (uint64_t)i);

    /* Chunks: one over blocks 0 to 2 of a stretch, two in it, and one that is apart; named
     * in the reverse order of their hashes. */
    stm_extent_record chunk[4], cold = ex_lone(2u, 5u, 0, 0, 4u);
    const uint64_t at[4] = { 50000u, 50000u, 50002u, 60000u };
    for (unsigned i = 0; i < 4u; i++) {
        chunk[i] = ex_lone(1u, 1u, 0, at[i], 4u);
        memset(chunk[i].content_hash, (int)(0x43u - i), STM_EXTENT_HASH_LEN);
    }
    chunk[0].len = 3u * 4096u - 20u;
    cold.kind = STM_EXTENT_KIND_COLD;
    cold.n_replicas = 0;
    cold.paddrs[0] = 0;
    cold.gen = 4u;
    for (unsigned i = 0; i < 4u; i++) {
        memcpy(cold.content_hash, chunk[i].content_hash, STM_EXTENT_HASH_LEN);
        cold.ino = 5u + i;
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &cold));
    }
    const ex_others o = { .r = chunk, .n = 4u };
    unsigned refused = 0;
    for (;; refused++) {
        stm_extent_refuse_check_memory_for_test(refused + 1u);
        const stm_status s = stm_extent_index_mount_validate(idx, UINT64_MAX, ex_name_others,
                                                             (void *)(uintptr_t)&o, &got);
        if (s == STM_OK) break;
        STM_ASSERT_ERR(s, STM_ENOMEM);
        STM_ASSERT_TRUE(refused < 100u);
    }
    stm_extent_refuse_check_memory_for_test(0);
    STM_ASSERT_TRUE(refused >= 5u);     /* the parts twice, the heap, the places, the chunks */
    STM_ASSERT_EQ(got.places, (uint64_t)FILES / 2u + 2u);
    STM_ASSERT_EQ(got.files, (uint64_t)FILES + 6u);
    STM_ASSERT_EQ(got.n, STM_EXTENT_CONFLICTS_NAMED);
    /* The blocks of a device that is not asked are in no place, but for two chunks that begin
     * at one, and no file of a hot record there is named. */
    const stm_extent_record hot = ex_lone(1u, 9500u, 0, 50000u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &hot));
    STM_ASSERT_OK(stm_extent_index_mount_validate(idx, ~1ull, ex_name_others,
                                                  (void *)(uintptr_t)&o, &got));
    STM_ASSERT_EQ(got.places, 1u);
    STM_ASSERT_EQ(got.files, 2u);
    for (uint32_t i = 0; i < 2u; i++)
        STM_ASSERT_TRUE(got.named[i].dataset_id == 2u && got.named[i].ino == 5u + i);
    ex_test_idx_close(idx);
}

/* In a volume that contradicts itself the extents of a file may overlap. Of those that cover a
 * place each lookup gives the one that begins first, however far back it begins and whatever
 * ends between, and a hole is only where none does. */
STM_TEST(ex_where_extents_overlap_the_one_that_begins_first_is_read) {
    enum { FILES = 12, RUNS = 12, BLOCKS = 12288 };         /* 48 MiB */
    static const uint64_t LEN[] = { 4096u, 4096u, 65536u, 132u * 1024u, 1024u * 1024u,
                                    8192u * 1024u, 0xFFF000u };
    stm_extent_index *idx = ex_test_idx(9);
    static ex_run r[FILES][RUNS];
    uint64_t x = 88172645463325252u, paddr = 100u;
    uint64_t overlap = 0;
    for (unsigned f = 0; f < FILES; f++) {
        for (unsigned n = 0; n < RUNS;) {
            const uint64_t off = 4096u * (uint64_t)ex_draw(&x, BLOCKS);
            unsigned at = 0;
            while (at < n && r[f][at].off < off) at++;
            if (at < n && r[f][at].off == off) continue;
            memmove(&r[f][at + 1u], &r[f][at], (n - at) * sizeof r[f][0]);
            r[f][at] = (ex_run){ off, LEN[ex_draw(&x, sizeof LEN / sizeof LEN[0])], paddr };
            stm_extent_record e = ex_lone(1u, 254u + f, off, paddr, 4u);
            e.len = r[f][at].len;
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &e));
            paddr += 5000u;
            n++;
        }
        bool two = false;
        for (unsigned i = 1; i < RUNS; i++) two = two || r[f][i - 1u].off + r[f][i - 1u].len > r[f][i].off;
        overlap += two;
    }
    ex_commit_tree(10u);
    /* First the captured tree alone, which no mount looks into. */
    for (unsigned pass = 0; pass <= EX_WAYS; pass++) {
        const ex_way w = pass == 0 ? EX_FROZEN : (ex_way)(pass - 1u);
        uint64_t hidden = 0, holes = 0;
        if (pass == 1u) {
            stm_extent_conflicts got;
            STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, NULL), STM_ECORRUPT);
            STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, &got));
            STM_ASSERT_TRUE(got.places == 0u && got.files == overlap && overlap > FILES / 2u);
        }
        const uint64_t walks = stm_extent_captured_walks_for_test();
        uint64_t windows = 0;
        for (unsigned f = 0; f < FILES; f++) {
            bool asked[8] = { false };
            for (unsigned i = 0; i < RUNS; i += w == EX_FROZEN ? 3u : 1u) {
                const uint64_t a = r[f][i].off, z = a + r[f][i].len;
                const uint64_t probe[] = { a, z - 1u, z, z + 4096u, a ? a - 1u : 0u };
                for (size_t p = 0; p < sizeof probe / sizeof probe[0]; p++) {
                    stm_extent_record e;
                    uint64_t next = 0;
                    const stm_status s = ex_ask(idx, w, 254u + f, probe[p], &e, &next);
                    ex_says_the_same(r[f], RUNS, probe[p], s, &e, next);
                    /* One that ends before the place begins nearer to it than the answer does,
                     * and that is further back than a sound file's lookup goes at first. */
                    for (unsigned k = 0; s == STM_OK && k < RUNS; k++)
                        if (probe[p] - e.off > 128u * 1024u && r[f][k].off <= probe[p] &&
                            probe[p] - r[f][k].off <= 128u * 1024u) { hidden++; break; }
                    holes += s == STM_ENOENT;
                    if (probe[p] > 128u * 1024u && !asked[probe[p] >> 24]) {
                        asked[probe[p] >> 24] = true;
                        windows++;
                    }
                }
            }
        }
        STM_ASSERT_TRUE(hidden >= 30u && holes >= 10u);
        STM_ASSERT_EQ(stm_extent_captured_walks_for_test() - walks, pass == 0 ? windows : 0u);
    }
    ex_test_idx_close(idx);
}

static stm_status ex_no_memory_once(uint64_t ds, const struct stm_btree_engine *eng, void *arg) {
    (void)ds; (void)eng;
    unsigned *left = arg;
    return *left != 0u && (*left)-- == 1u ? STM_ENOMEM : STM_OK;
}

static stm_status ex_count_records(uint64_t ds, const struct stm_btree_engine *eng, void *arg) {
    (void)ds; (void)eng;
    ++*(unsigned *)arg;
    return STM_OK;
}

#define EX_LOOKS(file, at, begins, walks) do { \
        STM_ASSERT_OK(ex_ask(idx, EX_FROZEN, (file), (at), &e, &next)); \
        STM_ASSERT_EQ(e.off, (uint64_t)(begins)); \
        STM_ASSERT_EQ(stm_extent_captured_walks_for_test() - was, (uint64_t)(walks)); \
    } while (0)

/* The records near a place of a captured tree are compared once for each window of 16 MiB, and
 * not for the file's first 128 KiB, which a lookup sees whole. Without memory for it the lookup
 * fails, and the next one compares. Another file or another tree is asked for itself, and so is a
 * window that has lost its place to the one that is as many behind it as there are places. */
STM_TEST(ex_each_window_of_a_captured_file_is_compared_once) {
    enum { KEPT = 1024, STEP = 128 * 1024 };
    const uint64_t window = 1ull << 24;
    stm_extent_index *idx = ex_test_idx(0);
    for (uint64_t f = 1; f <= 2u; f++)
        for (uint64_t i = 0; i < 3u; i++)
            STM_ASSERT_OK(EX_WRITE1(idx, 1, f, i * STEP, STEP, 1u + (f * 3u + i) * 64u, 0));
    for (uint64_t i = 0; i < KEPT + 1u; i++)
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 3u, i * window + STEP, STEP, 10000u + i * 64u, 0));
    ex_commit_tree(1u);
    const uint64_t was = stm_extent_captured_walks_for_test();
    stm_extent_record e;
    uint64_t next = 0;
    EX_LOOKS(1u, 0u, 0u, 0u);
    EX_LOOKS(1u, STEP, STEP, 0u);
    unsigned left = 1u;
    stm_extent_set_walk_hook_for_test(ex_no_memory_once, &left);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, STEP + 1u, &e, &next), STM_ENOMEM);
    STM_ASSERT_EQ(left, 0u);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    EX_LOOKS(1u, STEP + 1u, STEP, 2u);
    EX_LOOKS(1u, 3u * STEP - 1u, 2u * STEP, 2u);
    EX_LOOKS(2u, 2u * STEP, 2u * STEP, 3u);
    EX_LOOKS(1u, 2u * STEP, 2u * STEP, 3u);
    for (unsigned pass = 0; pass < 2u; pass++)
        for (uint64_t i = 0; i < KEPT; i++)
            EX_LOOKS(3u, i * window + STEP + 1u, i * window + STEP, pass ? 3u + KEPT : 4u + i);
    EX_LOOKS(3u, KEPT * window + STEP + 1u, KEPT * window + STEP, 4u + KEPT);
    EX_LOOKS(3u, window + STEP + 1u, window + STEP, 4u + KEPT);
    EX_LOOKS(3u, STEP + 1u, STEP, 5u + KEPT);
    /* A walk reads what begins in two windows and the lookup one record, of 1,025 that the file has. */
    unsigned read = 0;
    stm_extent_set_walk_hook_for_test(ex_count_records, &read);
    EX_LOOKS(3u, KEPT * window + STEP + 1u, KEPT * window + STEP, 6u + KEPT);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    STM_ASSERT_EQ(read, 3u);
    /* The third file's windows have taken every place, so the first file is compared again. Then
     * one extent more, from the second's middle over the whole third. */
    EX_LOOKS(1u, 2u * STEP + 4096u, 2u * STEP, 7u + KEPT);
    EX_LOOKS(1u, 2u * STEP + 4096u, 2u * STEP, 7u + KEPT);
    stm_extent_record more = ex_lone(1u, 1u, STEP + 4096u, 1000000u, 1u);
    more.len = 2u * STEP - 4096u;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &more));
    ex_commit_tree(2u);
    EX_LOOKS(1u, 2u * STEP + 4096u, STEP + 4096u, 8u + KEPT);
    ex_test_idx_close(idx);
}

/* Whatever shares a place, each answer is of the file, the window and the tree that were asked. */
STM_TEST(ex_captured_files_windows_and_trees_that_share_a_place) {
    const uint64_t window = 1ull << 24, at = 900u * 1024u, hides = 884u * 1024u;
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t f = 1; f <= 2u; f++)
        for (uint64_t k = 0; k < 2u; k++) {
            const stm_extent_record s = ex_lone(1u, f, 4u * k * window + hides, 1000u * f + 100u * k, 4u);
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &s));
        }
    stm_extent_record l = ex_lone(1u, 1u, 0u, 50000u, 4u);      /* file 1, its first window */
    l.len = 1024u * 1024u;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &l));
    ex_commit_tree(10u);
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 1, &d));
    stm_extent_set_captured_places_for_test(1u);
    stm_extent_record e;
    uint64_t next = 0, was = stm_extent_captured_walks_for_test();
    for (unsigned pass = 0; pass < 2u; pass++) {
        EX_LOOKS(1u, at, 0u, 3u * pass + 1u);
        EX_LOOKS(1u, at, 0u, 3u * pass + 1u);
        STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 2u, at, &e, &next), STM_ENOENT);
        EX_LOOKS(1u, 4u * window + hides, 4u * window + hides, 3u * pass + 3u);
    }
    /* The next tree has the long one in the other file. */
    STM_ASSERT_OK(ex_ask(idx, EX_FROZEN, 1u, at, &e, &next));
    l.ino = l.origin_ino = 2u;
    l.paddrs[0] = 60000u;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &l));
    ex_commit_tree(11u);
    was = stm_extent_captured_walks_for_test();
    EX_LOOKS(2u, at, 0u, 1u);
    STM_ASSERT_ERR(stm_extent_index_lookup_or_next_at_root(idx, 1, d.di_tree_root, d.di_root_gen, d.di_root_csum,
                                                           2u, at, &e, &next), STM_ENOENT);
    EX_LOOKS(2u, at, 0u, 3u);
    stm_extent_set_captured_places_for_test(0);
    ex_test_idx_close(idx);
}

/* An extent of the longest length reaches into the next window from the first block that can, and
 * what hides it there may begin in either. */
STM_TEST(ex_a_captured_extent_reaches_into_the_next_window) {
    const uint64_t window = 1ull << 24, longest = window - 4096u;
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t f = 1; f <= 2u; f++) {
        stm_extent_record l = ex_lone(1u, f, window + 8192u, f * 10000u, 4u);
        l.len = longest;                        /* to 4 KiB behind the second window's beginning */
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &l));
        const stm_extent_record hides = ex_lone(1u, f, f == 1u ? 2u * window - 8192u : 2u * window,
                                                100000u + f, 4u);
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &hides));
    }
    ex_commit_tree(10u);
    const uint64_t was = stm_extent_captured_walks_for_test();
    stm_extent_record e;
    uint64_t next = 0;
    EX_LOOKS(1u, 2u * window + 4095u, window + 8192u, 1u);
    EX_LOOKS(2u, 2u * window, window + 8192u, 2u);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, 2u * window + 4096u, &e, &next), STM_ENOENT);
    STM_ASSERT_EQ(next, UINT64_MAX);
    ex_test_idx_close(idx);
}

typedef struct { uint64_t p[256]; size_t n; } ex_nodes;
static int ex_note_node(uint64_t paddr, void *ctx) {
    ex_nodes *all = ctx;
    STM_ASSERT_TRUE(all->n < 256u);
    all->p[all->n++] = paddr;
    return 0;
}

/* Which records of file 1 read, by their place in it: one begins every `step` bytes. */
typedef struct { bool reads[2560]; size_t n, records; uint64_t step; } ex_reads;
static int ex_note_record(const stm_extent_record *r, void *ctx) {
    ex_reads *all = ctx;
    const uint64_t at = r->off / all->step;
    if (r->ino == 1u && at < all->records) { all->reads[at] = true; all->n++; }
    return 0;
}

/* The node at `at`, as it was before the damage below or damaged. */
static uint8_t ex_leaf_was[4096];
static void ex_leaf_reads(uint64_t at, bool reads) {
    uint8_t junk[4096];
    memset(junk, 0x5a, sizeof junk);
    STM_ASSERT_OK(stm_bdev_write(ex_g_fx_bdev, at, reads ? ex_leaf_was : junk, sizeof junk));
}

/* Overwrites a leaf of the committed tree whose records are of file 1 and begin at the `from`th
 * or behind it, or the one that has the `has`th unless that is SIZE_MAX, with some of the first
 * `records` left on both sides or behind it. Its place on the device; `r` has what still reads. */
static uint64_t ex_damage_leaf_of(stm_extent_index *idx, uint64_t step, size_t records, size_t from,
                                  size_t has, ex_reads *r) {
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 1, &d));
    static ex_nodes nodes;
    nodes.n = 0;
    STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(ex_g_fx_ds_idx, 1, d.di_tree_root, d.di_root_gen,
                                                             d.di_root_csum, ex_note_node, &nodes));
    for (size_t i = 0; i < nodes.n; i++) {
        const uint64_t at = stm_paddr_offset(nodes.p[i]) * 4096u;
        STM_ASSERT_OK(stm_bdev_read(ex_g_fx_bdev, at, ex_leaf_was, sizeof ex_leaf_was));
        ex_leaf_reads(at, false);
        stm_extent_salvage_stats got;
        memset(r, 0, sizeof *r);
        r->step = step;
        r->records = records;
        STM_ASSERT_OK(stm_extent_index_collect_engine_records_salvage_at(
            idx, 1, d.di_tree_root, d.di_root_gen, d.di_root_csum, ex_note_record, r, &got));
        STM_ASSERT_EQ(got.unreadable_nodes, 1u);
        size_t first = 0;
        while (first < records && r->reads[first]) first++;
        if (r->reads[records - 1u] && first < records &&
            (has == SIZE_MAX ? first >= from : first > 0u && !r->reads[has] && r->n > records / 2u))
            return at;
        ex_leaf_reads(at, true);
    }
    STM_ASSERT_TRUE(false);
    return 0;
}

static uint64_t ex_damage_a_leaf(stm_extent_index *idx, uint64_t step, size_t records, size_t from,
                                 ex_reads *r) {
    return ex_damage_leaf_of(idx, step, records, from, SIZE_MAX, r);
}

/* The live tree as its device has it: none of its nodes is in memory. */
static void ex_live_of_from_the_device(uint64_t ds) {
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, ds, &d));
    STM_ASSERT_OK(stm_dataset_index_set_engine_root(ex_g_fx_ds_idx, ds, d.di_tree_root, d.di_root_gen,
                                                    d.di_root_csum));
}

static void ex_live_from_the_device(void) { ex_live_of_from_the_device(1); }

static void ex_count_legs(stm_btree_engine *eng, void *arg) {
    (void)eng;
    ++*(unsigned *)arg;
}

static bool ex_count_one(const stm_extent_record *e, void *ctx) {
    (void)e;
    ++*(size_t *)ctx;
    return true;
}

/* A node that does not read takes the records away that are in it, and no other: the rest of the
 * file is compared all the same and no more often, and an overlap that begins right behind the
 * node is found. Where extents overlap a place that no record covers may have been the node's, as
 * far as an extent reaches. */
STM_TEST(ex_damage_near_an_overlap_hides_only_itself) {
    enum { SMALL = 2560 };                      /* 20 MiB, a block in every second place */
    const uint64_t mib = 1024u * 1024u;
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t i = 0; i < SMALL; i++)
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 1u, i * 8192u, 4096u, 1u + i, 0));
    stm_extent_record l = ex_lone(1u, 1u, 21u * mib, 100000u, 4u);
    const stm_extent_record hides = ex_lone(1u, 1u, 32u * mib + mib / 2u, 200000u, 4u);
    l.len = 12u * mib;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &l));
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &hides));
    ex_commit_tree(10u);

    /* A leaf whose records begin behind 17 MiB, where a lookup at 33 MiB begins to look. */
    static ex_reads r;
    const uint64_t leaf = ex_damage_a_leaf(idx, 8192u, SMALL, 2200u, &r);
    STM_ASSERT_TRUE(SMALL - r.n >= 10u);

    const uint64_t walks = stm_extent_captured_walks_for_test();
    stm_extent_record e;
    uint64_t next = 0;
    for (unsigned pass = 0; pass < 2u; pass++) {
        for (uint64_t i = 0; i < SMALL; i++) {
            const stm_status s = ex_ask(idx, EX_FROZEN, 1u, i * 8192u + 1u, &e, &next);
            if (r.reads[i]) STM_ASSERT_TRUE(s == STM_OK && e.off == i * 8192u);
            else STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
        }
        STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, (SMALL - 1u) * 8192u + 4096u, &e, &next), STM_ENOENT);
        STM_ASSERT_EQ(next, 21u * mib);
        /* The third window: what the short extent hides is found with the node in the way of the
         * walk and of the lookup. */
        STM_ASSERT_OK(ex_ask(idx, EX_FROZEN, 1u, hides.off + 8192u, &e, &next));
        STM_ASSERT_EQ(e.off, 21u * mib);
        STM_ASSERT_TRUE(stm_dataset_status_is_damage(ex_ask(idx, EX_FROZEN, 1u, 33u * mib + 8192u, &e, &next)));
        STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, 40u * mib, &e, &next), STM_ENOENT);
        STM_ASSERT_EQ(next, UINT64_MAX);
    }
    /* Want of memory for that node is not damage, whatever the nodes behind it say. */
    stm_bdev_inject_read_range(ex_g_fx_bdev, leaf, leaf + 4096u, 1, STM_ENOMEM);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, hides.off + 8192u, &e, &next), STM_ENOMEM);
    stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
    STM_ASSERT_EQ(stm_extent_captured_walks_for_test() - walks, 3u);

    /* A mount finds that extents overlap, so a lookup in the live tree asks all that can reach
     * the offset, and the node may have had what covers it as far as that. */
    ex_leaf_reads(leaf, true);
    ex_live_from_the_device();
    stm_extent_conflicts got;
    STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, &got));
    STM_ASSERT_EQ(got.files, 1u);
    ex_leaf_reads(leaf, false);
    ex_live_from_the_device();
    for (uint64_t i = 0; i < SMALL; i++) {
        const stm_status s = ex_ask(idx, EX_LOCKED, 1u, i * 8192u + 1u, &e, &next);
        if (r.reads[i]) STM_ASSERT_TRUE(s == STM_OK && e.off == i * 8192u);
        else STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
    }
    STM_ASSERT_TRUE(stm_dataset_status_is_damage(
        ex_ask(idx, EX_LOCKED, 1u, (SMALL - 1u) * 8192u + 4096u, &e, &next)));
    STM_ASSERT_OK(ex_ask(idx, EX_LOCKED, 1u, hides.off + 8192u, &e, &next));
    STM_ASSERT_EQ(e.off, 21u * mib);
    /* One that the node hides may reach there too: who writes there would leave it behind. */
    size_t touch = 0;
    STM_ASSERT_TRUE(stm_dataset_status_is_damage(stm_extent_iter_touching(
        idx, 1, 1u, hides.off + 8192u, hides.off + 12288u, ex_count_one, &touch)));
    STM_ASSERT_EQ(touch, 0u);
    STM_ASSERT_TRUE(stm_dataset_status_is_damage(ex_ask(idx, EX_LOCKED, 1u, 33u * mib + 8192u, &e, &next)));
    STM_ASSERT_ERR(ex_ask(idx, EX_LOCKED, 1u, 40u * mib, &e, &next), STM_ENOENT);
    STM_ASSERT_EQ(next, UINT64_MAX);
    ex_live_from_the_device();
    stm_bdev_inject_read_range(ex_g_fx_bdev, leaf, leaf + 4096u, 1, STM_ENOMEM);
    STM_ASSERT_ERR(ex_ask(idx, EX_LOCKED, 1u, hides.off + 8192u, &e, &next), STM_ENOMEM);
    stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
    ex_test_idx_close(idx);
}

/* The same whatever the extents' length, in a file that is sound but for the node: its neighbours
 * read whole. A hole behind an extent that reads is one, up to the first place that the node may
 * have had; from there on nobody knows, up to the next extent that reads. */
STM_TEST(ex_a_damaged_node_takes_no_neighbour_along) {
    enum { RECORDS = 600 };
    static const uint64_t STEP[] = { 128u * 1024u, 1u << 20, 4u << 20, 16u << 20 };
    static ex_reads r;
    for (size_t l = 0; l < sizeof STEP / sizeof STEP[0]; l++) {
        const uint64_t step = STEP[l], len = step - 4096u;
        stm_extent_index *idx = ex_test_idx(9);
        for (uint64_t i = 0; i < RECORDS; i++) {
            stm_extent_record x = ex_lone(1u, 1u, i * step, 1u + i * 8192u, 4u);
            x.len = len;
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &x));
        }
        ex_commit_tree(10u);
        (void)ex_damage_a_leaf(idx, step, RECORDS, RECORDS / 4u, &r);
        STM_ASSERT_TRUE(RECORDS - r.n >= 10u);
        ex_live_from_the_device();
        for (ex_way w = EX_LOCKED; w < EX_WAYS; w++) {
            stm_extent_record e;
            uint64_t next = 0, holes = 0, ended = 0;
            for (uint64_t i = 0; i < RECORDS; i++) {
                const uint64_t at = i * step;
                for (unsigned last = 0; last < 2u; last++) {
                    const stm_status s = ex_ask(idx, w, 1u, last ? at + len - 1u : at, &e, &next);
                    /* Under a pin the node ends a lookup that comes to it. */
                    if (w == EX_PINNED && r.reads[i] && stm_dataset_status_is_damage(s)) ended++;
                    else if (r.reads[i]) STM_ASSERT_TRUE(s == STM_OK && e.off == at);
                    else STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
                }
                const bool end = i + 1u == RECORDS;
                const stm_status s = ex_ask(idx, w, 1u, at + len, &e, &next);
                if (w == EX_PINNED && stm_dataset_status_is_damage(s)) {
                    ended++;
                } else if (r.reads[i]) {
                    STM_ASSERT_ERR(s, STM_ENOENT);
                    STM_ASSERT_EQ(next, end ? UINT64_MAX : at + step);
                    holes++;
                } else {
                    STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
                }
            }
            if (w == EX_PINNED) STM_ASSERT_TRUE(ended != 0u);
            else STM_ASSERT_EQ(holes, r.n);
        }
        ex_test_idx_close(idx);
    }
}

/* Extents laid down in the live tree since the node was read last, among those that it had: each
 * is there, and what was between them and behind them is still not known. */
STM_TEST(ex_what_is_written_over_a_damaged_node_hides_nothing) {
    enum { RECORDS = 600 };
    const uint64_t step = 1u << 20, len = step - 4096u;
    static ex_reads r;
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t i = 0; i < RECORDS; i++) {
        stm_extent_record x = ex_lone(1u, 1u, i * step, 1u + i * 8192u, 4u);
        x.len = len;
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &x));
    }
    ex_commit_tree(10u);
    (void)ex_damage_a_leaf(idx, step, RECORDS, RECORDS / 4u, &r);
    uint64_t gone = 0;
    while (r.reads[gone]) gone++;
    STM_ASSERT_TRUE(gone + 4u < RECORDS && !r.reads[gone + 4u]);
    ex_live_from_the_device();
    const uint64_t in = gone + 1u;              /* behind the ends of this one and the next */
    for (uint64_t i = in; i < in + 2u; i++) {
        const stm_extent_record x = ex_lone(1u, 1u, i * step + len, 6000000u + i * 8u, 5u);
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &x));
    }
    stm_extent_record e;
    uint64_t next = 0;
    for (uint64_t i = in; i < in + 2u; i++) {
        STM_ASSERT_OK(ex_ask(idx, EX_LOCKED, 1u, i * step + len + 1u, &e, &next));
        STM_ASSERT_EQ(e.off, i * step + len);
    }
    for (uint64_t i = in; i < in + 4u; i++) {
        STM_ASSERT_TRUE(stm_dataset_status_is_damage(ex_ask(idx, EX_LOCKED, 1u, i * step, &e, &next)));
        STM_ASSERT_TRUE(stm_dataset_status_is_damage(ex_ask(idx, EX_LOCKED, 1u, i * step + len - 1u, &e, &next)));
    }
    ex_test_idx_close(idx);
}

/* Where extents overlap the one that covers all of a range is not all that the range has: a write
 * over it takes out what lies within it as well. */
STM_TEST(ex_what_is_written_over_an_overlap_takes_all_of_it) {
    stm_extent_index *idx = ex_test_idx(9);
    stm_extent_record all = ex_lone(1u, 5u, 0, 1000u, 4u);
    all.len = 16u * 4096u;
    const stm_extent_record within = ex_lone(1u, 5u, 4u * 4096u, 5000u, 5u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &all));
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &within));
    stm_extent_conflicts got;
    STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, &got));
    STM_ASSERT_EQ(got.files, 1u);
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_iter_touching(idx, 1, 5u, 4u * 4096u, 5u * 4096u, ex_count_one, &n));
    STM_ASSERT_EQ(n, 2u);
    uint64_t *gone = NULL;
    STM_ASSERT_OK(EX_OVERWRITE1(idx, 1, 5u, 0, all.len, 9000u, 0, &gone, &n));
    STM_ASSERT_EQ(n, 2u);
    STM_ASSERT_TRUE(gone[0] + gone[1] == 6000u);
    free(gone);
    ex_test_idx_close(idx);
}

/* Who writes into a range is told of the node where it may have had an extent of the range, and
 * nowhere else: just where a lookup at one of the range's ends or an extent within it would be.
 * What goes in is there, and so is all that was around it, once the tree is committed and read
 * from the device. */
STM_TEST(ex_a_damaged_node_keeps_no_write_beside_it) {
    enum { RECORDS = 600, WRITES = 2 * RECORDS };   /* blocks with holes of a block between them */
    static ex_reads r;
    static const uint64_t LEN[] = { 4096u, 12288u, 1u << 20 };
    for (size_t l = 0; l < sizeof LEN / sizeof LEN[0]; l++) {
        const uint64_t len = LEN[l];
        uint64_t in = 0, out = 0, block = 100000u;
        stm_extent_index *idx = ex_test_idx(9);
        for (uint64_t i = 0; i < RECORDS; i++)
            STM_ASSERT_OK(EX_WRITE1(idx, 1, 1u, i * 8192u, 4096u, 1u + i, 0));
        ex_commit_tree(10u);
        const uint64_t leaf = ex_damage_a_leaf(idx, 8192u, RECORDS, RECORDS / 4u, &r);
        size_t first = 0, last = RECORDS - 1u;
        while (r.reads[first]) first++;
        while (r.reads[last]) last--;
        ex_live_from_the_device();
        stm_extent_record e;
        uint64_t next = 0;
        /* From the end to the front, so that no write has another's extent in its way. */
        for (uint64_t w = WRITES; w-- > 0u;) {
            const uint64_t at = w * 4096u, end = at + len;
            /* What the node may have had: from its first extent to the next one that reads. */
            const bool hit = end > first * 8192u && at < (last + 1u) * 8192u;
            size_t n = 0;
            stm_status s = stm_extent_iter_touching(idx, 1, 1u, at, end, ex_count_one, &n);
            STM_ASSERT_TRUE(hit ? stm_dataset_status_is_damage(s) : s == STM_OK);
            STM_ASSERT_TRUE(stm_extent_range_is_lost(idx, 1, 1u, at, end, STM_EBADTAG) == hit);
            if (l == 2u && !hit) continue;
            uint64_t *drop = NULL;
            size_t n_drop = 0;
            s = EX_OVERWRITE1(idx, 1, 1u, at, len, block, 0, &drop, &n_drop);
            free(drop);
            block += 1024u;
            if (hit) {
                STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
                out++;
                continue;
            }
            STM_ASSERT_OK(s);
            STM_ASSERT_EQ(n_drop, n);
            STM_ASSERT_OK(ex_ask(idx, EX_LOCKED, 1u, at, &e, &next));
            STM_ASSERT_EQ(e.off, at);
            in++;
        }
        STM_ASSERT_TRUE(out >= 2u * (last + 1u - first) && in >= (l == 2u ? 0u : 600u));
        ex_commit_tree(11u);
        ex_leaf_reads(leaf, true);
        ex_live_from_the_device();
        STM_ASSERT_TRUE(!stm_extent_range_is_lost(idx, 1, 1u, first * 8192u, last * 8192u, STM_EBADTAG));
        for (uint64_t w = 0; w < WRITES; w++) {
            const uint64_t at = w * 4096u;
            const bool hit = at + len > first * 8192u && at < (last + 1u) * 8192u;
            const stm_status s = ex_ask(idx, EX_LOCKED, 1u, at, &e, &next);
            if (l == 0u && !hit) STM_ASSERT_TRUE(s == STM_OK && e.off == at && e.paddrs[0] >= 100000u);
            else if (w / 2u >= first && w / 2u <= last && w % 2u == 0u) STM_ASSERT_TRUE(s == STM_OK && e.paddrs[0] == 1u + w / 2u);
            else if (l == 2u) STM_ASSERT_ERR(s, w % 2u ? STM_ENOENT : STM_OK);
        }
        ex_test_idx_close(idx);
    }
}

/* Every lookup in a live tree waits for the index's lock, and a sector that does not read may cost
 * a device seconds: near one the lookups read it once or twice, and not each. The next ones read
 * it when somebody asks for the medium's word, or has read it without the lock. */
static bool ex_pass_over(const stm_extent_record *e, void *ctx) {
    (void)e;
    (void)ctx;
    return true;
}

/* A node of the tree that has no record of file 2 but may have one: of those that would begin
 * in [8 MiB, 12 MiB), and of none before 2 MiB. Its place on the device, 0: none. */
static uint64_t ex_leaf_within_file_2(stm_extent_index *idx) {
    const uint64_t MiB = 1024u * 1024u;
    static ex_nodes nodes;
    stm_dataset_entry d;
    uint64_t found = 0;
    STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 1, &d));
    nodes.n = 0;
    STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(ex_g_fx_ds_idx, 1, d.di_tree_root, d.di_root_gen,
                                                             d.di_root_csum, ex_note_node, &nodes));
    stm_extent_set_captured_again_for_test(0);
    for (size_t i = 0; i < nodes.n && !found; i++) {
        const uint64_t at = stm_paddr_offset(nodes.p[i]) * 4096u;
        ex_live_from_the_device();
        stm_bdev_inject_read_range(ex_g_fx_bdev, at, at + 4096u, -1, STM_EIO);
        /* The one record covers both: to be taken it needs no other node. */
        if (stm_extent_iter_touching(idx, 1, 2, 8u * MiB, 12u * MiB, ex_pass_over, NULL) == STM_OK &&
            !stm_extent_range_is_lost(idx, 1, 2, 0, 2u * MiB, STM_EIO) &&
            stm_extent_range_is_lost(idx, 1, 2, 8u * MiB, 12u * MiB, STM_EIO))
            found = at;
        stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
    }
    stm_extent_set_captured_again_for_test(UINT64_MAX);
    ex_live_from_the_device();
    return found;
}

/* A record is cut into pieces, or another put within it, where a leaf behind its own does not
 * read: nothing is changed, and the next commit goes through. One in its place goes in. */
STM_TEST(ex_a_damaged_node_takes_no_piece_of_a_record_before_it) {
    enum { CHUNKED, PROMOTED, IN_TWO, ELSEWHERE, IN_PLACE, WAYS };
    const uint64_t MiB = 1024u * 1024u, LEN = 12u * MiB;
    for (int how = 0; how < WAYS; how++) {
        const bool cold = how == PROMOTED;
        stm_extent_index *idx = NULL;
        uint64_t bad = 0;
        /* File 2's records go again, and leave a leaf that begins among them with file 3's. */
        for (uint64_t more = 0; !bad; more += 7u) {
            STM_ASSERT_TRUE(more < 280u);
            if (idx) ex_test_idx_close(idx);
            idx = ex_test_idx(9);
            uint64_t at = 1u;
            for (uint64_t i = 0; i < 60u + more; i++, at += 2u) STM_ASSERT_OK(EX_WRITE1(idx, 1, 1u, i * 8192u, 4096u, at, 0));
            for (uint64_t i = 0; i < 60u; i++, at += 2u) STM_ASSERT_OK(EX_WRITE1(idx, 1, 2u, i * 196608u, 4096u, at, 0));
            for (uint64_t i = 0; i < 90u; i++, at += 2u) STM_ASSERT_OK(EX_WRITE1(idx, 1, 3u, i * 8192u, 4096u, at, 0));
            ex_commit_tree(10u);
            uint64_t *dropped = NULL;
            size_t n = 0;
            STM_ASSERT_OK(stm_extent_delete_file(idx, 1, 2u, &dropped, &n));
            free(dropped);
            stm_extent_record r = { .dataset_id = 1, .ino = 2u, .off = 0, .len = LEN, .gen = 9u, .link_gen = 9u,
                                    .origin_dataset_id = 1, .origin_ino = 2u,
                                    .kind = cold ? STM_EXTENT_KIND_COLD : STM_EXTENT_KIND_HOT };
            if (cold) memset(r.content_hash, 0x33, sizeof r.content_hash);
            else { r.n_replicas = 1u; r.paddrs[0] = 0x10000u; }
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
            ex_commit_tree(11u);
            bad = ex_leaf_within_file_2(idx);
        }
        stm_extent_record was, is;
        STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2u, 0, &was));
        STM_ASSERT_EQ(was.len, LEN);
        ex_live_from_the_device();
        stm_bdev_inject_read_range(ex_g_fx_bdev, bad, bad + 4096u, -1, STM_EIO);
        if (cold) {                 /* a read of its midst is counted beside the leaf too */
            STM_ASSERT_OK(stm_extent_record_promote_read_hit(idx, 1, 2u, 8u * MiB + 4096u, 9u, 64u));
            STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2u, 0, &is));
            STM_ASSERT_EQ(is.read_count, was.read_count + 1u);
            was = is;
        }
        for (int well = 0; well < 2; well++) {
            stm_status s;
            if (how >= IN_TWO) {
                const uint64_t to[2] = { 0x20000u + 0x20000u * (uint64_t)well, 0x30000u + 0x20000u * (uint64_t)well };
                const stm_extent_piece p[2] = {
                    { .off = how == ELSEWHERE ? 8u * MiB : 0u,
                      .len = how == IN_TWO ? 8u * MiB : how == ELSEWHERE ? 4u * MiB : LEN, .paddrs = &to[0], .n_paddrs = 1u },
                    { .off = 8u * MiB, .len = 4u * MiB, .paddrs = &to[1], .n_paddrs = 1u } };
                uint64_t *gone = NULL;
                size_t n_gone = 0;
                s = stm_extent_overwrite_pieces(idx, 1, 2u, p, how == IN_TWO ? 2u : 1u, 9u, 0, &gone, &n_gone, NULL);
                free(gone);
                STM_ASSERT_EQ(n_gone, well || how == IN_PLACE ? 1u : 0u);
            } else if (cold) {
                stm_extent_hot_piece p[2] = { { .len = 8u * MiB, .serial = 1u, .paddrs = { 0x20000u } },
                                              { .len = 4u * MiB, .serial = 2u, .paddrs = { 0x30000u } } };
                uint8_t hash[STM_EXTENT_HASH_LEN];
                s = stm_extent_promote_swap_to_hot_pieces(idx, 1, 2u, 0, LEN, &was, p, 2, 1, 9u, 0, 1, 2u, 0, 9u, hash);
            } else {
                stm_extent_cold_chunk c[2] = { { .off = 0, .len = 8u * MiB }, { .off = 8u * MiB, .len = 4u * MiB } };
                uint64_t paddrs[STM_EXTENT_MAX_REPLICAS];
                uint8_t n = 0;
                memset(c[0].content_hash, 0x41, sizeof c[0].content_hash);
                memset(c[1].content_hash, 0x42, sizeof c[1].content_hash);
                s = stm_extent_migrate_to_cold_chunked(idx, 1, 2u, 0, LEN, c, 2, 9u, 0, 1, 2u, 0, 9u, paddrs, &n);
            }
            if (well || how == IN_PLACE) STM_ASSERT_OK(s);
            else STM_ASSERT_ERR(s, STM_EIO);
            ex_commit_tree(12u + (uint64_t)well);
            const uint64_t at = well && how == ELSEWHERE ? 8u * MiB : 0u;
            STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2u, at, &is));
            STM_ASSERT_EQ(is.off, at);
            STM_ASSERT_EQ(is.len, !well || how == IN_PLACE ? LEN : how == ELSEWHERE ? 4u * MiB : 8u * MiB);
            if (how < IN_TWO) STM_ASSERT_EQ(is.kind == was.kind, !well);
            else STM_ASSERT_EQ(is.paddrs[0], well ? 0x40000u : how == IN_PLACE ? 0x20000u : was.paddrs[0]);
            stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
        }
        ex_test_idx_close(idx);
    }
}

/* A leaf has the records of many small files. Which files the nodes that did not read may be of
 * is kept, of each dataset, and any other file is looked up as ever. */
STM_TEST(ex_a_damaged_node_of_many_files_is_not_read_for_each) {
    enum { FILES = 600, SETS = 2, LEAVES = 2 };
    static uint8_t lost[SETS][FILES + 1];
    static ex_nodes nodes;
    uint64_t node[SETS * LEAVES], next = 0;
    size_t n = 0;
    stm_extent_record e;
    stm_extent_index *idx = ex_test_idx(9);
    memset(lost, 0, sizeof lost);
    for (uint64_t ds = 1; ds <= SETS; ds++)
        for (uint64_t f = 1; f <= FILES; f++)
            STM_ASSERT_OK(EX_WRITE1(idx, ds, f, 0, 4096u, ds * 1000u + f, 0));
    ex_commit_tree(10u);
    /* Two leaves of each dataset, neither with a record of the last file. */
    for (uint64_t ds = 1; ds <= SETS; ds++) {
        stm_dataset_entry d;
        STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, ds, &d));
        nodes.n = 0;
        STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(ex_g_fx_ds_idx, ds, d.di_tree_root, d.di_root_gen,
                                                                 d.di_root_csum, ex_note_node, &nodes));
        for (size_t i = 0; i < nodes.n && n < ds * LEAVES; i++) {
            const uint64_t at = stm_paddr_offset(nodes.p[i]) * 4096u;
            static uint8_t gone[FILES + 1];
            size_t many = 0;
            ex_live_of_from_the_device(ds);
            stm_bdev_inject_read_range(ex_g_fx_bdev, at, at + 4096u, -1, STM_EIO);
            for (uint64_t f = 1; f <= FILES; f++)
                many += gone[f] = stm_extent_lookup_or_next(idx, ds, f, 0, &e, &next) == STM_EIO;
            stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
            stm_extent_set_captured_again_for_test(0);          /* nothing is kept of it */
            if (many == 0u || many > FILES / 2u || gone[FILES]) continue;
            for (size_t f = 1; f <= FILES; f++) lost[ds - 1u][f] |= gone[f];
            node[n++] = at;
        }
        STM_ASSERT_EQ(n, (size_t)ds * LEAVES);
    }
    stm_extent_set_captured_again_for_test(UINT64_MAX);
    stm_extent_index_close(idx);                    /* what it met so far is forgotten */
    STM_ASSERT_OK(stm_extent_index_create(10u, &idx));
    STM_ASSERT_OK(stm_extent_index_attach_dataset_index(idx, ex_g_fx_ds_idx));
    for (uint64_t ds = 1; ds <= SETS; ds++) ex_live_of_from_the_device(ds);
    const uint32_t before = stm_bdev_inject_read_range_fired(ex_g_fx_bdev);
    for (size_t i = 0; i < n; i++) stm_bdev_inject_read_range(ex_g_fx_bdev, node[i], node[i] + 4096u, -1, STM_EIO);
    for (uint64_t k = 0; k < 6u * FILES; k++) {     /* one behind another, then now of one leaf, now of another */
        const bool walk = k < (uint64_t)SETS * FILES;
        const uint64_t f = 1u + (walk ? k : k * 211u) % FILES, ds = 1u + (walk ? k / FILES : k / 2u % SETS);
        const stm_status s = stm_extent_lookup_or_next(idx, ds, f, 0, &e, &next);
        if (lost[ds - 1u][f]) STM_ASSERT_ERR(s, STM_EIO);
        else STM_ASSERT_OK(s);
    }
    STM_ASSERT_TRUE(stm_bdev_inject_read_range_fired(ex_g_fx_bdev) - before <= 2u * n);
    unsigned legs = 0;
    stm_btree_engine_set_locked_leg_hook_for_test(ex_count_legs, &legs);
    for (uint64_t ds = 1; ds <= SETS; ds++) STM_ASSERT_OK(stm_extent_lookup_or_next(idx, ds, FILES, 0, &e, &next));
    STM_ASSERT_EQ(legs, 0u);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    /* The device gives them again: nobody asks it before the time is over, and then the first does. */
    stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
    uint64_t f = 1;
    while (!lost[0][f]) f++;
    STM_ASSERT_ERR(stm_extent_lookup_or_next(idx, 1, f, 0, &e, &next), STM_EIO);
    stm_extent_set_captured_again_for_test(0);
    STM_ASSERT_OK(stm_extent_lookup_or_next(idx, 1, f, 0, &e, &next));
    stm_extent_set_captured_again_for_test(UINT64_MAX);
    ex_test_idx_close(idx);
}

STM_TEST(ex_a_damaged_node_is_not_read_by_each_lookup) {
    enum { RECORDS = 600 };
    static ex_reads r;
    for (int root = 0; root < 2; root++) {
        stm_extent_index *idx = ex_test_idx(9);
        for (uint64_t i = 0; i < RECORDS; i++)
            STM_ASSERT_OK(EX_WRITE1(idx, 1, 1u, i * 8192u, 4096u, 1u + i, 0));
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 2u, 0, 4096u, 5000u, 0));
        ex_commit_tree(10u);
        uint64_t node = ex_damage_a_leaf(idx, 8192u, RECORDS, RECORDS / 4u, &r);
        ex_leaf_reads(node, true);
        size_t in = 0;
        while (r.reads[in]) in++;
        if (root) {
            stm_dataset_entry d;
            STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 1, &d));
            node = stm_paddr_offset(d.di_tree_root) * 4096u;
        }
        stm_extent_record e;
        uint64_t next = 0;
        for (int kept = 1; kept >= 0; kept--) {
            ex_live_from_the_device();
            if (!kept) {
                stm_extent_set_captured_again_for_test(0);
                stm_btree_engine_set_unread_kept_for_test(0);
            }
            const uint32_t before = stm_bdev_inject_read_range_fired(ex_g_fx_bdev);
            stm_bdev_inject_read_range(ex_g_fx_bdev, node, node + 4096u, -1, STM_EIO);
            for (uint64_t i = 0; i < RECORDS; i++) {
                const stm_status s = ex_ask(idx, EX_LOCKED, 1u, i * 8192u, &e, &next);
                if (root || !r.reads[i]) STM_ASSERT_ERR(s, STM_EIO);
                else STM_ASSERT_OK(s);
            }
            const uint32_t fired = stm_bdev_inject_read_range_fired(ex_g_fx_bdev) - before;
            /* Another file is looked up as ever, without the tree's own lock. */
            unsigned legs = 0;
            stm_btree_engine_set_locked_leg_hook_for_test(ex_count_legs, &legs);
            const stm_status far = ex_ask(idx, EX_LOCKED, 2u, 0u, &e, &next);
            STM_ASSERT_TRUE(root ? far == STM_EIO : far == STM_OK && legs == 0u);
            STM_ASSERT_ERR(ex_ask(idx, EX_LOCKED, 1u, in * 8192u, &e, &next), STM_EIO);
            STM_ASSERT_TRUE(legs != 0u);
            stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
            if (kept) STM_ASSERT_TRUE(fired >= 1u && fired <= 2u);
            else STM_ASSERT_TRUE(fired >= 2u * (RECORDS - r.n));
            stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
            stm_extent_set_captured_again_for_test(UINT64_MAX);
            stm_btree_engine_set_unread_kept_for_test(UINT64_MAX);
        }
        /* The device gives it again. */
        ex_live_from_the_device();
        for (int how = 0; how < 2; how++) {
            stm_bdev_inject_read_range(ex_g_fx_bdev, node, node + 4096u, -1, STM_EIO);
            STM_ASSERT_ERR(ex_ask(idx, EX_LOCKED, 1u, in * 8192u, &e, &next), STM_EIO);
            stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
            STM_ASSERT_ERR(ex_ask(idx, EX_LOCKED, 1u, in * 8192u, &e, &next), STM_EIO);
            if (how) {
                STM_ASSERT_OK(ex_ask(idx, EX_PINNED, 1u, in * 8192u, &e, &next));
            } else {
                STM_ASSERT_TRUE(!stm_extent_range_is_lost(idx, 1, 1u, in * 8192u, in * 8192u + 4096u, STM_EIO));
                /* Want of memory is no answer to keep. */
                ex_live_from_the_device();
                stm_bdev_inject_read_range(ex_g_fx_bdev, node, node + 4096u, 1, STM_ENOMEM);
                STM_ASSERT_ERR(ex_ask(idx, EX_LOCKED, 1u, in * 8192u, &e, &next), STM_ENOMEM);
                stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
            }
            STM_ASSERT_OK(ex_ask(idx, EX_LOCKED, 1u, in * 8192u, &e, &next));
            STM_ASSERT_EQ(e.off, in * 8192u);
            ex_live_from_the_device();
        }
        /* A device that is away as a whole: no node of its is lost. */
        stm_bdev_inject_read_range(ex_g_fx_bdev, 0, UINT64_MAX, -1, STM_EIO);
        STM_ASSERT_TRUE(!stm_extent_range_is_lost(idx, 1, 1u, in * 8192u, in * 8192u + 4096u, STM_EIO));
        stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
        ex_test_idx_close(idx);
    }
}

/* A lookup beside a node that does not read looks no further back than any other: no window is
 * compared a second time for it, and each reads what begins in the 128 KiB before it. */
STM_TEST(ex_a_lookup_beside_a_damaged_node_stays_near) {
    enum { RECORDS = 2560 };
    static ex_reads r;
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t i = 0; i < RECORDS; i++)
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 1u, i * 8192u, 4096u, 1u + i, 0));
    ex_commit_tree(10u);
    (void)ex_damage_a_leaf(idx, 8192u, RECORDS, 1000u, &r);
    const uint64_t walks = stm_extent_captured_walks_for_test(), was = stm_extent_lookup_visits_for_test();
    stm_extent_record e;
    uint64_t next = 0, asked = 0;
    for (uint64_t i = 0; i < RECORDS; i++) {
        if (!r.reads[i]) continue;
        STM_ASSERT_OK(ex_ask(idx, EX_FROZEN, 1u, i * 8192u, &e, &next));
        STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, i * 8192u + 4096u, &e, &next), STM_ENOENT);
        STM_ASSERT_EQ(next, i + 1u == RECORDS ? UINT64_MAX : (i + 1u) * 8192u);
        asked += 2u;
    }
    STM_ASSERT_TRUE(asked > (uint64_t)RECORDS);
    STM_ASSERT_TRUE(stm_extent_lookup_visits_for_test() - was <= asked * 18u);
    STM_ASSERT_EQ(stm_extent_captured_walks_for_test() - walks, 2u);
    ex_test_idx_close(idx);
}

/* A long extent in the node that did not read when its window was compared, and short ones within
 * it in others. While the node does not read the short ones are the answer. When it reads again
 * the long one is, for all of them: from the first lookup on that reads something of the node,
 * and for those that read nothing of it when the answer of the window has grown old. */
STM_TEST(ex_what_a_node_had_is_found_when_it_reads_again) {
    enum { RECORDS = 2048, LONG = 512 };
    const uint64_t mib = 1024u * 1024u, far = 1200u * 8192u;
    static ex_reads r;
    for (int leg = 0; leg < 3; leg++) {
        stm_extent_index *idx = ex_test_idx(9);
        for (uint64_t i = 0; i < RECORDS; i++) {
            stm_extent_record x = ex_lone(1u, 1u, i * 8192u, 1u + i * 8192u, 4u);
            if (i == LONG) x.len = 12u * mib;
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &x));
        }
        ex_commit_tree(10u);
        const uint64_t leaf = ex_damage_leaf_of(idx, 8192u, RECORDS, 0u, LONG, &r);
        STM_ASSERT_TRUE(r.reads[1200] && r.reads[1184]);
        uint64_t was = stm_extent_captured_walks_for_test(), next = 0;
        stm_extent_record e;
        EX_LOOKS(1u, far, far, 1u);
        STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, far + 4096u, &e, &next), STM_ENOENT);
        size_t behind = LONG;                   /* the first behind the node that reads */
        while (!r.reads[behind]) behind++;
        EX_LOOKS(1u, behind * 8192u, behind * 8192u, 1u);
        STM_ASSERT_TRUE(stm_dataset_status_is_damage(ex_ask(idx, EX_FROZEN, 1u, LONG * 8192u, &e, &next)));

        ex_leaf_reads(leaf, true);
        EX_LOOKS(1u, far, far, 1u);
        if (leg == 0) stm_extent_set_captured_again_for_test(0);
        if (leg == 0) EX_LOOKS(1u, far, LONG * 8192u, 2u);
        stm_extent_set_captured_again_for_test(UINT64_MAX);
        if (leg == 1) EX_LOOKS(1u, (behind - 1u) * 8192u, LONG * 8192u, 2u);
        if (leg == 2) EX_LOOKS(1u, behind * 8192u, LONG * 8192u, 2u);
        EX_LOOKS(1u, far, LONG * 8192u, 2u);
        EX_LOOKS(1u, far + 4096u, LONG * 8192u, 2u);
        ex_test_idx_close(idx);
    }
}

/* An extent of 8 MiB from 1 MiB on, and one of a block within it, at 5 MiB. */
static stm_extent_index *ex_long_and_short(void) {
    const uint64_t mib = 1024u * 1024u;
    stm_extent_index *idx = ex_test_idx(9);
    stm_extent_record l = ex_lone(1u, 1u, mib, 100000u, 4u);
    const stm_extent_record hides = ex_lone(1u, 1u, 5u * mib, 200000u, 4u);
    l.len = 8u * mib;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &l));
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &hides));
    return idx;
}

/* A device that is away while the records are compared: the answer is kept, and says what did not
 * read, so the lookup that does read some of it has the records compared anew, on the short extent
 * and behind it. It need not be away for longer than one read. A node without memory is no such
 * answer: nothing is kept. */
STM_TEST(ex_what_did_not_read_once_is_looked_for_again) {
    const uint64_t mib = 1024u * 1024u, at = 5u * mib + 65536u;
    for (int leg = 0; leg < 3; leg++) {
        stm_extent_index *idx = ex_long_and_short();
        ex_commit_tree(10u);
        stm_dataset_entry d;
        STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 1, &d));
        const uint64_t root = stm_paddr_offset(d.di_tree_root) * 4096u;
        const uint64_t was = stm_extent_captured_walks_for_test();
        stm_extent_record e;
        uint64_t next = 0;
        stm_bdev_inject_read_range(ex_g_fx_bdev, root, root + 16384u, leg == 0 ? -1 : 1, leg == 2 ? STM_ENOMEM : STM_EIO);
        if (leg == 0) STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, at, &e, &next), STM_EIO);
        if (leg == 1) EX_LOOKS(1u, at, mib, 2u);
        if (leg == 2) STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, at, &e, &next), STM_ENOMEM);
        STM_ASSERT_TRUE(stm_bdev_inject_read_range_fired(ex_g_fx_bdev) != 0u);
        stm_bdev_inject_read_range_clear(ex_g_fx_bdev);
        for (int again = 0; again < 2; again++) {
            EX_LOOKS(1u, at, mib, 2u);
            EX_LOOKS(1u, 5u * mib, mib, 2u);
        }
        STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, 9u * mib, &e, &next), STM_ENOENT);
        STM_ASSERT_EQ(next, UINT64_MAX);
        ex_test_idx_close(idx);
    }
}

/* The key of a record, and a value that is none. */
static void ex_put_junk(uint64_t ino, uint64_t off) {
    uint8_t body[16], key[32], val[7];
    size_t klen = 0;
    stm_put_be64(body, ino);
    stm_put_be64(body + 8, off);
    STM_ASSERT_OK(stm_metakey_compose(STM_METAKEY_KIND_EXTENT, body, sizeof body, key, sizeof key, &klen));
    memset(val, 0x33, sizeof val);
    stm_btree_engine *eng = NULL;
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    STM_ASSERT_TRUE(ebr != NULL);
    stm_ebr_enter(ebr);                         /* as the index puts its own */
    STM_ASSERT_OK(stm_dataset_index_get_engine(ex_g_fx_ds_idx, 1, &eng));
    STM_ASSERT_OK(stm_btree_engine_insert_or_trylock(eng, ebr, key, klen, val, sizeof val));
    stm_ebr_exit(ebr);
}

/* The same with an extent and a value that is none laid down among those of the node since: behind
 * them nobody knows what the node had, up to its end. */
STM_TEST(ex_what_does_not_decode_over_a_damaged_node_hides_nothing) {
    enum { RECORDS = 600 };
    static ex_reads r;
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t i = 0; i < RECORDS; i++)
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 1u, i * 4096u, 4096u, 1u + i, 0));
    ex_commit_tree(10u);
    (void)ex_damage_a_leaf(idx, 4096u, RECORDS, RECORDS / 4u, &r);
    uint64_t gone = 0;
    while (r.reads[gone]) gone++;
    STM_ASSERT_TRUE(gone + 20u < RECORDS && !r.reads[gone + 20u]);
    ex_live_from_the_device();
    ex_put_junk(1u, (gone + 5u) * 4096u);
    const stm_extent_record x = ex_lone(1u, 1u, (gone + 6u) * 4096u, 6000000u, 5u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &x));
    stm_extent_record e;
    uint64_t next = 0;
    for (uint64_t i = gone; i < RECORDS; i++) {
        const stm_status s = ex_ask(idx, EX_LOCKED, 1u, i * 4096u, &e, &next);
        if (r.reads[i] || i == gone + 6u) STM_ASSERT_TRUE(s == STM_OK && e.off == i * 4096u);
        else STM_ASSERT_TRUE(stm_dataset_status_is_damage(s));
    }
    ex_test_idx_close(idx);
}

/* A record that does not decode is passed over as a node is. It ends no walk, and where extents
 * overlap it takes no other's answer away; a place that no other covers may have been its own,
 * as far as it can reach. In a file's first 128 KiB nobody has compared its extents, and there
 * it is the same; behind them a hole behind an extent that reads is one. */
STM_TEST(ex_a_record_that_does_not_decode_hides_only_itself) {
    const uint64_t mib = 1024u * 1024u, bad = mib / 2u;
    stm_extent_index *idx = ex_long_and_short();
    ex_put_junk(1u, bad);
    const stm_extent_record second = ex_lone(1u, 2u, 65536u, 300000u, 4u);
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &second));
    ex_put_junk(2u, 0u);
    ex_commit_tree(10u);
    const uint64_t was = stm_extent_captured_walks_for_test();
    stm_extent_record e;
    uint64_t next = 0;
    EX_LOOKS(1u, 5u * mib + 1u, mib, 1u);       /* not the short one: the two were compared */
    EX_LOOKS(1u, 5u * mib + 65536u, mib, 1u);
    EX_LOOKS(1u, mib, mib, 1u);
    for (ex_way w = EX_LOCKED; w < EX_WAYS; w++)
        STM_ASSERT_ERR(ex_ask(idx, w, 1u, bad + 1u, &e, &next), STM_ECORRUPT);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, 10u * mib, &e, &next), STM_ECORRUPT);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 1u, 17u * mib, &e, &next), STM_ENOENT);
    STM_ASSERT_EQ(next, UINT64_MAX);
    STM_ASSERT_OK(ex_ask(idx, EX_FROZEN, 2u, 65536u + 4095u, &e, &next));
    STM_ASSERT_EQ(e.off, 65536u);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 2u, 4096u, &e, &next), STM_ECORRUPT);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 2u, 128u * 1024u, &e, &next), STM_ECORRUPT);
    STM_ASSERT_ERR(ex_ask(idx, EX_FROZEN, 2u, 128u * 1024u + 1u, &e, &next), STM_ENOENT);
    ex_test_idx_close(idx);
}
#undef EX_LOOKS

/* Each allocation of the check refused once: it says so, and the next check is right. */
STM_TEST(ex_validate_without_memory_says_so) {
    stm_extent_index *idx = ex_test_idx(9);
    for (uint64_t i = 0; i < 40u; i++) {
        const stm_extent_record r = ex_lone(1u + i % 2u, 1u + i, 0u, 100u + 2u * i, 5u);
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
    }
    stm_extent_record more[8];
    for (uint64_t i = 0; i < 8u; i++) more[i] = ex_lone(9u, 1u, 0u, 200u + 2u * i, 5u);
    ex_commit_tree(6u);
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 1, &d));
    stm_extent_set_check_part_for_test(2u);     /* 20 parts, and room for 16 and then 32 of them */
    for (int how = 0; how < 4; how++) {         /* the third with somebody who does not listen */
        ex_others o = { .r = more, .n = 8u, .deaf = how == 2 };
        unsigned refused = 0;
        for (unsigned nth = 1;; nth++) {
            stm_extent_refuse_check_memory_for_test(nth);
            const stm_status s = how == 0 ? stm_extent_index_verify(idx)
                               : how == 3 ? stm_extent_index_validate_with(idx, UINT64_MAX, ex_name_others, &o, 1u, 1u,
                                                                           d.di_tree_root, d.di_root_gen, d.di_root_csum, NULL, NULL)
                                          : stm_extent_index_mount_validate(idx, UINT64_MAX, ex_name_others, &o, NULL);
            stm_extent_refuse_check_memory_for_test(0);
            if (s == STM_OK) break;
            STM_ASSERT_ERR(s, STM_ENOMEM);
            STM_ASSERT_OK(stm_extent_index_verify(idx));
            refused++;
        }
        STM_ASSERT_EQ(refused, (how == 0 ? 20u : 24u) + 2u + 1u);
    }
    stm_extent_set_check_part_for_test(0);
    ex_test_idx_close(idx);
}

/* A run that no extent record has may touch another and has no block in common with any. */
STM_TEST(ex_validate_asks_the_blocks_of_others_too) {
    const uint64_t device = 1ull << 48;
    const struct { uint64_t block[2], len[2]; stm_status want; } of[] = {
        { {  98u, 103u }, { 4096u, 4096u }, STM_OK },   /* up to the file's three, and on from them */
        { {  99u,   0u }, { 4096u,    0u }, STM_ECORRUPT },
        { { 100u,   0u }, { 8192u,    0u }, STM_ECORRUPT },
        { { 102u,   0u }, { 4096u,    0u }, STM_ECORRUPT },         /* where the tag is */
        { { 100u | device, 0u }, { 8192u, 0u }, STM_OK },
        { { 300u, 302u }, { 8176u, 4096u }, STM_OK },
        { { 300u, 302u }, { 8192u, 4096u }, STM_ECORRUPT },         /* of each other */
        { { 300u, 300u }, { 4096u, 4096u }, STM_ECORRUPT },
        { { 300u,   0u }, { UINT32_MAX, 0u }, STM_OK },
        { { 300u,   0u }, { 1ull << 32, 0u }, STM_ECORRUPT },       /* no write is that long */
    };
    for (size_t i = 0; i < sizeof of / sizeof of[0]; i++) {
        stm_extent_index *idx = ex_test_idx(5);
        stm_extent_record a = ex_lone(1u, 1u, 0u, 100u, 7u), named[2];
        a.len = 8192u;
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &a));
        for (int k = 0; k < 2; k++) {
            named[k] = ex_lone(1u, 2u, 0u, of[i].block[k], 5u);
            named[k].len = of[i].len[k];
        }
        ex_others o = { .r = named, .n = of[i].block[1] ? 2u : 1u, .idx = idx, .end = STM_EIO };
        uint64_t txg = 0;
        const stm_status early = of[i].len[0] > UINT32_MAX ? STM_ECORRUPT : STM_EIO;
        STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, UINT64_MAX, ex_name_others, &o, NULL), early);
        o.end = STM_OK;
        STM_ASSERT_EQ(stm_extent_index_mount_validate(idx, UINT64_MAX, ex_name_others, &o, NULL), of[i].want);
        STM_ASSERT_OK(stm_extent_index_current_txg(idx, &txg));
        STM_ASSERT_EQ(txg, of[i].want == STM_OK ? (uint64_t)7 : (uint64_t)5);
        STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, NULL));
        ex_test_idx_close(idx);
    }
}

/* The blocks of a device that is not asked are no matter, a record's or another's, but for two
 * others that begin at one: no write makes that on any device. */
STM_TEST(ex_validate_asks_the_devices_it_is_told_to) {
    for (uint64_t dev = 0; dev < 70u; dev += 1u + 61u * (dev == 1u)) {       /* 0, 1, 63 to 69 */
        const uint64_t at = dev << 48 | 100u, bit = dev < 64u ? 1ull << dev : 0u;
        stm_extent_index *idx = ex_test_idx(5);
        const stm_extent_record a = ex_lone(1u, 1u, 0u, at, 5u), b = ex_lone(1u, 2u, 0u, at + 1u, 7u);
        const stm_extent_record two[2] = { b, ex_lone(1u, 2u, 0u, at + 2u, 7u) }, one[2] = { b, b };
        const stm_extent_record elsewhere = ex_lone(1u, 3u, 0u, 2ull << 48 | 100u, 5u);
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &a));
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &elsewhere));
        ex_others o = { .r = one, .n = 2u };
        STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, ~bit, ex_name_others, &o, NULL), STM_ECORRUPT);
        STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, bit, ex_name_others, &o, NULL), STM_ECORRUPT);
        o.r = two;
        for (int by_other = 1; by_other >= 0; by_other--) {
            if (!by_other) { STM_ASSERT_OK(stm_extent_put_for_test(idx, &b)); o.n = 0; }
            STM_ASSERT_EQ(stm_extent_index_mount_validate(idx, ~bit, ex_name_others, &o, NULL),
                          bit ? STM_OK : STM_ECORRUPT);
            STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, bit, ex_name_others, &o, NULL), STM_ECORRUPT);
        }
        STM_ASSERT_ERR(stm_extent_index_verify(idx), STM_ECORRUPT);
        o = (ex_others){ .r = &elsewhere, .n = 1u };     /* the others are asked all the same */
        if (bit) STM_ASSERT_ERR(stm_extent_index_mount_validate(idx, ~bit, ex_name_others, &o, NULL), STM_ECORRUPT);
        uint64_t txg = 0;
        STM_ASSERT_OK(stm_extent_index_current_txg(idx, &txg));
        STM_ASSERT_EQ(txg, bit ? (uint64_t)7 : (uint64_t)5);
        ex_test_idx_close(idx);
    }
}

/* A tree that does not read to its end is left out with all that its first records said: a
 * clash in one of its files, a block that another tree has, a generation. */
STM_TEST(ex_validate_leaves_out_what_a_damaged_tree_said) {
    for (int leg = 0; leg < 7; leg++) {
        stm_extent_index *idx = ex_test_idx(5);
        const bool damaged = leg != 0, late_is_there = leg == 2 || leg == 4;
        /* At its fourth record, or before its first: what the tree before it said stays. */
        const unsigned fails_at = leg < 3 || leg > 4 ? 4u : 1u;
        /* What is in no tree stays too: on a block of the damaged tree's, or of another's. */
        const stm_extent_record named = ex_lone(9u, 1u, 0u, leg == 5 ? 140u : 111u, 5u);
        ex_others o = { .r = &named, .n = leg > 4 ? 1u : 0u };
        const bool clash = !damaged || late_is_there || leg == 6;
        const stm_extent_record rs[] = {
            ex_lone(2u, 1u, 0u, 100u, 6u),      ex_lone(2u, 2u, 0u, 110u, 5u),
            ex_lone(3u, 1u, 0u, 101u, 9u),      ex_lone(3u, 2u, 0u, 120u, 5u),
            ex_lone(3u, 2u, 2048u, 130u, 5u),   ex_lone(3u, 3u, 0u, 140u, 5u),
            ex_lone(4u, 1u, 0u, 150u, 7u),
        };
        for (size_t i = 0; i < sizeof rs / sizeof rs[0]; i++)
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &rs[i]));
        /* What the others say still counts: this and one before the damaged tree clash. */
        const stm_extent_record late = ex_lone(5u, 1u, 0u, 111u, 5u);
        if (late_is_there) STM_ASSERT_OK(stm_extent_put_for_test(idx, &late));
        /* A cold record names no block, and its generation counts. */
        stm_extent_record cold = ex_lone(4u, 2u, 0u, 0u, 8u);
        cold.kind = STM_EXTENT_KIND_COLD;
        cold.n_replicas = 0u;
        cold.content_hash[0] = 1u;
        if (leg == 3) STM_ASSERT_OK(stm_extent_put_for_test(idx, &cold));
        stm_extent_set_check_part_for_test(2u);
        if (damaged) stm_extent_fail_walk_at_for_test(3u, fails_at, STM_ECORRUPT);
        STM_ASSERT_EQ(stm_extent_index_mount_validate(idx, UINT64_MAX, ex_name_others, &o, NULL),
                      clash ? STM_ECORRUPT : STM_OK);
        STM_ASSERT_EQ(stm_dataset_index_damaged(ex_g_fx_ds_idx, 3u), damaged);
        if (!clash) {
            uint64_t txg = 0;
            STM_ASSERT_OK(stm_extent_index_current_txg(idx, &txg));
            STM_ASSERT_EQ(txg, leg == 3 ? (uint64_t)8 : (uint64_t)7);
        }
        stm_extent_set_check_part_for_test(0);
        ex_test_idx_close(idx);
    }
}

/* The question whether one tree more would be taken marks nothing and raises nothing. A live tree
 * that is damaged leaves the comparison, as it would at a mount; one that a device does not give
 * now may be there for the next mount, so there is no answer. A dataset that this open has marked
 * is read all the same, for the next one begins without marks, and leaves the comparison if that
 * fails again, for whatever reason. The tree that is asked about has to read, and so has memory to
 * be there. */
STM_TEST(ex_validate_with_a_tree_changes_nothing) {
    static const struct { uint64_t fails, without; unsigned nth; stm_status why, want; bool marked; } of[] = {
        { 0u, 0u, 0u, STM_OK,       STM_ECORRUPT, false },      /* the third's block is the fourth's */
        { 0u, 3u, 0u, STM_OK,       STM_OK,       false },
        { 3u, 0u, 2u, STM_ECORRUPT, STM_OK,       false },
        { 3u, 0u, 2u, STM_EIO,      STM_EIO,      false },
        { 3u, 0u, 2u, STM_ENOMEM,   STM_ENOMEM,   false },
        { 2u, 0u, 1u, STM_ECORRUPT, STM_ECORRUPT, false },      /* another's damage is no matter */
        { 4u, 4u, 1u, STM_EBADTAG,  STM_EBADTAG,  false },
        { 4u, 4u, 1u, STM_EIO,      STM_EIO,      false },
        { 0u, 0u, 0u, STM_OK,       STM_ECORRUPT, true },
        { 0u, 3u, 0u, STM_OK,       STM_OK,       true },
        { 3u, 0u, 2u, STM_ECORRUPT, STM_OK,       true },
        { 3u, 0u, 2u, STM_EIO,      STM_OK,       true },
        { 3u, 0u, 2u, STM_ENOMEM,   STM_ENOMEM,   true },
    };
    for (size_t i = 0; i < sizeof of / sizeof of[0]; i++) {
        stm_extent_index *idx = ex_test_idx(5);
        const stm_extent_record rs[] = {
            ex_lone(2u, 1u, 0u, 100u, 7u), ex_lone(3u, 1u, 0u, 150u, 7u), ex_lone(3u, 2u, 0u, 120u, 5u),
            ex_lone(4u, 1u, 0u, 150u, 9u), ex_lone(4u, 2u, 0u, 160u, 5u),
        };
        for (size_t k = 0; k < sizeof rs / sizeof rs[0]; k++)
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &rs[k]));
        ex_commit_tree(10u);
        stm_dataset_entry d;
        STM_ASSERT_OK(stm_dataset_lookup(ex_g_fx_ds_idx, 4, &d));
        if (of[i].marked) STM_ASSERT_OK(stm_dataset_index_mark_damaged(ex_g_fx_ds_idx, 3u, STM_EIO));
        if (of[i].fails) stm_extent_fail_walk_at_for_test(of[i].fails, of[i].nth, of[i].why);
        STM_ASSERT_EQ(stm_extent_index_validate_with(idx, UINT64_MAX, NULL, NULL, of[i].without, 4u, d.di_tree_root,
                                                     d.di_root_gen, d.di_root_csum, NULL, NULL), of[i].want);
        stm_extent_fail_walk_at_for_test(0u, 0u, STM_OK);
        STM_ASSERT_EQ(stm_dataset_index_damaged_count(ex_g_fx_ds_idx), of[i].marked ? 1u : 0u);
        uint64_t txg = 0;
        STM_ASSERT_OK(stm_extent_index_current_txg(idx, &txg));
        STM_ASSERT_EQ(txg, (uint64_t)5);
        if (i == 0) {
            STM_ASSERT_ERR(stm_extent_index_validate_with(NULL, 0u, NULL, NULL, 0u, 4u, 0u, 0u, d.di_root_csum, NULL, NULL), STM_EINVAL);
            STM_ASSERT_ERR(stm_extent_index_validate_with(idx, 0u, NULL, NULL, 0u, 0u, 0u, 0u, d.di_root_csum, NULL, NULL), STM_EINVAL);
            STM_ASSERT_ERR(stm_extent_index_validate_with(idx, 0u, NULL, NULL, 0u, 4u, 0u, 0u, NULL, NULL, NULL), STM_EINVAL);
            stm_extent_index *alone = NULL;
            STM_ASSERT_OK(stm_extent_index_create(0, &alone));
            STM_ASSERT_ERR(stm_extent_index_validate_with(alone, 0u, NULL, NULL, 0u, 4u, 0u, 0u, d.di_root_csum, NULL, NULL), STM_EINVAL);
            stm_extent_index_close(alone);
            /* An empty dataset's tree is one that a mount takes. */
            uint8_t none[32] = { 0 };
            STM_ASSERT_OK(stm_extent_index_validate_with(idx, UINT64_MAX, NULL, NULL, 3u, 5u, 0u, 0u, none, NULL, NULL));
        }
        ex_test_idx_close(idx);
    }
}

/* A tree that read whole for the check and does not read again for the names is damaged too, and
 * names nothing: not in the count either. The trees before and behind it do. */
STM_TEST(ex_a_tree_that_fails_the_second_walk_names_nothing) {
    static const unsigned nth[] = { 0u, 5u, 8u };       /* of its four records, walked twice */
    for (unsigned leg = 0; leg < 3u; leg++) {
        stm_extent_index *idx = ex_test_idx(5);
        const stm_extent_record rs[] = {
            ex_lone(2u, 1u, 0u, 100u, 5u),      ex_lone(2u, 2u, 0u, 110u, 5u),
            ex_lone(3u, 1u, 0u, 101u, 5u),      ex_lone(3u, 2u, 0u, 120u, 5u),
            ex_lone(3u, 2u, 2048u, 130u, 5u),   ex_lone(3u, 3u, 0u, 140u, 5u),
            ex_lone(4u, 1u, 0u, 150u, 5u),      ex_lone(5u, 1u, 0u, 111u, 5u),
        };
        for (size_t i = 0; i < sizeof rs / sizeof rs[0]; i++)
            STM_ASSERT_OK(stm_extent_put_for_test(idx, &rs[i]));
        if (nth[leg] != 0) stm_extent_fail_walk_at_for_test(3u, nth[leg], STM_ECORRUPT);
        stm_extent_conflicts got;
        STM_ASSERT_OK(stm_extent_index_mount_validate(idx, UINT64_MAX, NULL, NULL, &got));
        STM_ASSERT_EQ(stm_dataset_index_damaged(ex_g_fx_ds_idx, 3u), leg != 0);
        static const uint64_t want[] = { 2, 1, 2, 2, 3, 1, 3, 2, 5, 1 };
        STM_ASSERT_EQ(got.places, (uint64_t)2);
        STM_ASSERT_EQ(got.files, leg == 0 ? (uint64_t)5 : (uint64_t)3);
        STM_ASSERT_EQ(got.n, leg == 0 ? 5u : 3u);
        for (unsigned i = 0; i < got.n && i < 5u; i++) {
            const uint64_t *w = &want[2u * (leg != 0 && i == 2u ? 4u : i)];
            STM_ASSERT_EQ(got.named[i].dataset_id, w[0]);
            STM_ASSERT_EQ(got.named[i].ino, w[1]);
        }
        ex_test_idx_close(idx);
    }
}

/* A record that a mount would refuse is not written: a serial past the six bytes it has, a
 * cold record with a serial or with blocks. */
STM_TEST(ex_put_refuses_a_serial_that_is_no_records) {
    stm_extent_index *idx = ex_test_idx(9);
    stm_extent_record r, now;
    memset(&r, 0, sizeof r);
    r.dataset_id = r.origin_dataset_id = 1u;
    r.ino = r.origin_ino = 1u;
    r.len = 4096u;
    r.kind = STM_EXTENT_KIND_HOT;
    r.n_replicas = 1u;
    r.paddrs[0] = 0xAA;
    r.serial = STM_EXTENT_SERIAL_MAX + 1u;
    STM_ASSERT_ERR(stm_extent_put_for_test(idx, &r), STM_ECORRUPT);
    r.serial = STM_EXTENT_SERIAL_MAX;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &now));
    STM_ASSERT_EQ(now.serial, (uint64_t)STM_EXTENT_SERIAL_MAX);
    r.kind = STM_EXTENT_KIND_COLD;
    memset(r.content_hash, 0x22, sizeof r.content_hash);
    r.serial = 0u;
    STM_ASSERT_ERR(stm_extent_put_for_test(idx, &r), STM_ECORRUPT);
    r.n_replicas = 0u;
    r.serial = 1u;
    STM_ASSERT_ERR(stm_extent_put_for_test(idx, &r), STM_ECORRUPT);
    r.serial = 0u;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
    ex_test_idx_close(idx);
}

STM_TEST(ex_reflink_rejects_invalid_args) {
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);
    uint64_t r[1] = { 0xAA };
    STM_ASSERT_ERR(stm_extent_reflink(NULL, 1, 1, 0, 4096, r, 1, 0, 0u, 0,
                                         1, 1, 0, 0), STM_EINVAL);
    /* dst_ds == 0 / dst_ino == 0 / origin_ds == 0 / origin_ino == 0 */
    STM_ASSERT_ERR(stm_extent_reflink(idx, 0, 1, 0, 4096, r, 1, 0, 0u, 0,
                                         1, 1, 0, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 0, 0, 4096, r, 1, 0, 0u, 0,
                                         1, 1, 0, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 1, 0, 4096, r, 1, 0, 0u, 0,
                                         0, 1, 0, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 1, 0, 4096, r, 1, 0, 0u, 0,
                                         1, 0, 0, 0), STM_EINVAL);
    /* len == 0 */
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 1, 0, 0, r, 1, 0, 0u, 0,
                                         1, 1, 0, 0), STM_EINVAL);
    /* NULL paddrs */
    STM_ASSERT_ERR(stm_extent_reflink(idx, 1, 1, 0, 4096, NULL, 1, 0, 0u, 0,
                                         1, 1, 0, 0), STM_EINVAL);
    ex_test_idx_close(idx);
}

STM_TEST(ex_reflink_multiple_siblings_ok) {
    /* Two reflink-siblings at different (ds, ino), both sharing src's
     * paddrs and origin. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(0);

    uint64_t r[1] = { 0xAA };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, r, 1, 0, 0));
    STM_ASSERT_OK(stm_extent_reflink(idx, 1, 2, 0, 4096,
                                        r, 1, 0, 0u, 0, 1, 1, 0, 0));
    STM_ASSERT_OK(stm_extent_reflink(idx, 1, 3, 0, 4096,
                                        r, 1, 0, 0u, 0, 1, 1, 0, 0));
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)3);
    ex_test_idx_close(idx);
}

STM_TEST(ex_overwrite_resets_origin_to_self) {
    /* Overwrite (COW) on a fresh write resets origin = current. The
     * subsequent reflink-like share would re-derive origin from the
     * NEW extent's (live = origin) tuple. */
    stm_extent_index *idx = NULL;
    idx = ex_test_idx(5);

    uint64_t r1[1] = { 0xAA };
    STM_ASSERT_OK(stm_extent_write(idx, 1, 1, 0, 4096, r1, 1, 0, 0));
    /* Reflink first to pin origin sharing. */
    STM_ASSERT_OK(stm_extent_reflink(idx, 1, 2, 0, 4096,
                                        r1, 1, 0, 0u, 0, 1, 1, 0, 0));
    /* Now COW (1,1) — its old extent drops; new extent at (1, 1, 0)
     * gets fresh paddr + origin = (1, 1, 0) (current). */
    uint64_t r2[1] = { 0xBB };
    uint64_t *dropped = NULL;
    size_t   n_drop = 0;
    STM_ASSERT_OK(stm_extent_overwrite(idx, 1, 1, 0, 4096, r2, 1, 5, 0,
                                          &dropped, &n_drop));
    free_dropped(&dropped, &n_drop);
    /* (1, 1) now references 0xBB; (1, 2) still references 0xAA. */
    stm_extent_record live1, live2;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &live1));
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 2, 0, &live2));
    STM_ASSERT_EQ(live1.paddrs[0], (uint64_t)0xBB);
    STM_ASSERT_EQ(live2.paddrs[0], (uint64_t)0xAA);
    /* Live1's origin was reset to (1, 1, 0). Live2's origin still (1,
     * 1, 0) — inherited at reflink time, unchanged by src's COW. */
    STM_ASSERT_EQ(live1.origin_dataset_id, (uint64_t)1);
    STM_ASSERT_EQ(live1.origin_ino,        (uint64_t)1);
    STM_ASSERT_EQ(live1.origin_off,        (uint64_t)0);
    STM_ASSERT_EQ(live2.origin_dataset_id, (uint64_t)1);
    STM_ASSERT_EQ(live2.origin_ino,        (uint64_t)1);
    STM_ASSERT_EQ(live2.origin_off,        (uint64_t)0);
    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* 9.7-impl-4c: stm_extent_index_collect_engine_data_paddrs_at         */
/* enumerates a frozen tree's HOT replica paddrs via a throwaway       */
/* read-only engine — the rollback data-extent reclamation primitive.  */
/* (The real-tree walk on committed trees is covered end-to-end by     */
/* test_fs.c's fs_rollback_reclaims_diverged_data_extents; here: arg   */
/* validation + the empty-dataset sentinel path.)                      */
/* ------------------------------------------------------------------ */

typedef struct { size_t n; } ex_collect_data_count;

static int ex_collect_data_count_cb(uint64_t paddr, void *ctx) {
    (void)paddr;
    ((ex_collect_data_count *)ctx)->n++;
    return 0;
}

STM_TEST(ex_collect_engine_data_paddrs_arg_validation) {
    ex_collect_data_count cc = {0};
    uint8_t csum[32] = {0};

    /* NULL idx / NULL cb / dataset_id 0 — refused before the lock. */
    STM_ASSERT_ERR(stm_extent_index_collect_engine_data_paddrs_at(
                       NULL, 2, 0xCAFEu, 5u, csum, 0u,
                       ex_collect_data_count_cb, &cc), STM_EINVAL);
    stm_extent_index *bare = NULL;
    STM_ASSERT_OK(stm_extent_index_create(0, &bare));
    STM_ASSERT_ERR(stm_extent_index_collect_engine_data_paddrs_at(
                       bare, 2, 0xCAFEu, 5u, csum, 0u, NULL, &cc), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_index_collect_engine_data_paddrs_at(
                       bare, 0, 0xCAFEu, 5u, csum, 0u,
                       ex_collect_data_count_cb, &cc), STM_EINVAL);
    /* Dataset index unattached — refused with STM_EINVAL. */
    STM_ASSERT_ERR(stm_extent_index_collect_engine_data_paddrs_at(
                       bare, 2, 0xCAFEu, 5u, csum, 0u,
                       ex_collect_data_count_cb, &cc), STM_EINVAL);
    stm_extent_index_close(bare);
}

STM_TEST(ex_collect_engine_data_paddrs_empty_triple) {
    stm_extent_index *idx = ex_test_idx(0);

    /* The all-zero "empty dataset" triple — STM_OK, cb never invoked. */
    ex_collect_data_count cc = {0};
    uint8_t zero[32] = {0};
    STM_ASSERT_OK(stm_extent_index_collect_engine_data_paddrs_at(
                      idx, 2, 0, 0, zero, 0u, ex_collect_data_count_cb, &cc));
    STM_ASSERT_EQ(cc.n, (size_t)0);

    ex_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* 9.7-impl-4c-ii: stm_extent_index_collect_engine_cold_records_at      */
/* enumerates a frozen tree's COLD extent records via a throwaway      */
/* read-only engine — the rollback cold-extent reclamation primitive.  */
/* (The real-tree walk on committed trees is covered end-to-end by     */
/* test_fs.c's fs_rollback_reclaims_diverged_cold_extents; here: arg   */
/* validation + the empty-dataset sentinel path.)                      */
/* ------------------------------------------------------------------ */

typedef struct { size_t n; } ex_collect_cold_count;

static int ex_collect_cold_count_cb(const stm_extent_cold_ref *rec, void *ctx) {
    (void)rec;
    ((ex_collect_cold_count *)ctx)->n++;
    return 0;
}

STM_TEST(ex_collect_engine_cold_records_arg_validation) {
    ex_collect_cold_count cc = {0};
    uint8_t csum[32] = {0};

    /* NULL idx / NULL cb / dataset_id 0 — refused before the lock. */
    STM_ASSERT_ERR(stm_extent_index_collect_engine_cold_records_at(
                       NULL, 2, 0xCAFEu, 5u, csum,
                       ex_collect_cold_count_cb, &cc), STM_EINVAL);
    stm_extent_index *bare = NULL;
    STM_ASSERT_OK(stm_extent_index_create(0, &bare));
    STM_ASSERT_ERR(stm_extent_index_collect_engine_cold_records_at(
                       bare, 2, 0xCAFEu, 5u, csum, NULL, &cc), STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_index_collect_engine_cold_records_at(
                       bare, 0, 0xCAFEu, 5u, csum,
                       ex_collect_cold_count_cb, &cc), STM_EINVAL);
    /* Dataset index unattached — refused with STM_EINVAL. */
    STM_ASSERT_ERR(stm_extent_index_collect_engine_cold_records_at(
                       bare, 2, 0xCAFEu, 5u, csum,
                       ex_collect_cold_count_cb, &cc), STM_EINVAL);
    stm_extent_index_close(bare);
}

STM_TEST(ex_collect_engine_cold_records_empty_triple) {
    stm_extent_index *idx = ex_test_idx(0);

    /* The all-zero "empty dataset" triple — STM_OK, cb never invoked. */
    ex_collect_cold_count cc = {0};
    uint8_t zero[32] = {0};
    STM_ASSERT_OK(stm_extent_index_collect_engine_cold_records_at(
                      idx, 2, 0, 0, zero, ex_collect_cold_count_cb, &cc));
    STM_ASSERT_EQ(cc.n, (size_t)0);

    ex_test_idx_close(idx);
}

/* ── CF-2d: injected seals, landed by the trylocked legs ───────────── */

/* The extent index resolves its engine inside an EBR pin that alone keeps
 * it alive, so it waits out a seal with the engine's trylocked forms and
 * its backoff (OPEN-BUGS (dz), its second part). The locked-leg hook
 * counts the legs that landed an op. */
static atomic_int ex_legs;

static void ex_leg_count(stm_btree_engine *eng, void *arg)
{
    (void)eng;
    (void)arg;
    atomic_fetch_add(&ex_legs, 1);
}

/* The per-ino collect's wait-free scan meets an injected seal at its
 * SECOND emission, one record already collected; its trylocked leg goes on
 * after that record, so the overwrite drops each of the three exactly once
 * (a leg that started over, or a try that kept a partial collect, would
 * collect four). The knob's -1 post-state shows the injection fired; the
 * overwrite's collect is the FIRST hooked crossing in the op. */
STM_TEST(ex_cf2d_collect_scan_resumes_after_a_mid_emit_seal) {
    stm_extent_index *idx = ex_test_idx(0);

    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0,        4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096,     4096, 0xBB, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096 * 2, 4096, 0xCC, 0));

    atomic_store(&ex_legs, 0);
    stm_btree_engine_set_locked_leg_hook_for_test(ex_leg_count, NULL);
    atomic_store(&eng_test_busy_countdown, 1);
    uint64_t *dropped = NULL;
    size_t    n = 0;
    STM_ASSERT_OK(EX_OVERWRITE1(idx, 1, 1, 0, 4096 * 3, 0xDD, 0,
                                          &dropped, &n));
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_busy_countdown),
                  (long long)-1);
    STM_ASSERT_EQ(atomic_load(&ex_legs), 1);
    STM_ASSERT_EQ(n, (size_t)3);
    bool seen_aa = false, seen_bb = false, seen_cc = false;
    for (size_t i = 0; i < n; i++) {
        if (dropped[i] == 0xAA) seen_aa = true;
        if (dropped[i] == 0xBB) seen_bb = true;
        if (dropped[i] == 0xCC) seen_cc = true;
    }
    STM_ASSERT_TRUE(seen_aa);
    STM_ASSERT_TRUE(seen_bb);
    STM_ASSERT_TRUE(seen_cc);

    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    free_dropped(&dropped, &n);
    ex_test_idx_close(idx);
}

/* On an EMPTY dataset the insert's pre-check walks (cross-pool paddr +
 * per-ino overlap) emit nothing, so the FIRST hooked crossing is
 * ex_engine_put's insert: arm N=0 and the seal lands there; the trylocked
 * leg lands the insert. */
STM_TEST(ex_cf2d_put_funnel_lands_an_injected_seal) {
    stm_extent_index *idx = ex_test_idx(0);

    atomic_store(&ex_legs, 0);
    stm_btree_engine_set_locked_leg_hook_for_test(ex_leg_count, NULL);
    atomic_store(&eng_test_busy_countdown, 0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_busy_countdown),
                  (long long)-1);
    STM_ASSERT_EQ(atomic_load(&ex_legs), 1);

    size_t cnt = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)1);

    ex_test_idx_close(idx);
}

static bool ex_count_iter(const stm_extent_record *e, void *ctx)
{
    (void)e;
    (*(size_t *)ctx)++;
    return true;
}

/* Every wait-free try busy (both CF-2d knobs at -2): each engine op the
 * index makes lands in a trylocked leg, and every answer is the one a
 * quiet engine gives. Before the fix each answered STM_EBUSY at its bound. */
STM_TEST(ex_cf2d_every_op_lands_when_every_wait_free_try_is_busy) {
    stm_extent_index *idx = ex_test_idx(0);
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    STM_ASSERT(ebr != NULL);

    atomic_store(&ex_legs, 0);
    stm_btree_engine_set_locked_leg_hook_for_test(ex_leg_count, NULL);
    atomic_store(&eng_test_busy_countdown, -2);
    atomic_store(&eng_test_lookup_busy_countdown, -2);
    stm_status w1 = EX_WRITE1(idx, 1, 1, 0,    4096, 0xAA, 0);
    stm_status w2 = EX_WRITE1(idx, 1, 1, 4096, 4096, 0xBB, 0);
    stm_status w3 = EX_WRITE1(idx, 1, 2, 0,    4096, 0xCC, 0);
    uint64_t *dropped = NULL;
    size_t n = 0;
    stm_status ow = EX_OVERWRITE1(idx, 1, 1, 4096, 4096, 0xDD, 0,
                                  &dropped, &n);
    uint64_t ow_dropped = n == 1 ? dropped[0] : 0;
    free_dropped(&dropped, &n);
    stm_extent_record a, b, c;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    memset(&c, 0, sizeof c);
    stm_status la = stm_extent_lookup_at(idx, 1, 1, 4096 + 10, &a);
    stm_ebr_enter(ebr);
    stm_status lc = stm_extent_lookup_at_concurrent(idx, ebr, 1, 1, 10, &b);
    stm_ebr_exit(ebr);
    stm_status lp = stm_extent_lookup_by_paddr(idx, 0xCC, &c);
    size_t cnt = 0, upto = 0, iter = 0;
    stm_status cf = stm_extent_count_for_ino(idx, 1, 1, &cnt);
    stm_status cu = stm_extent_count_for_ino_upto(idx, 1, 1, 10, &upto);
    stm_status it = stm_extent_iter_ds(idx, 1, ex_count_iter, &iter);
    bool cold = true;
    stm_status hc = stm_extent_ds_has_cold(idx, 1, &cold);
    stm_status df = stm_extent_delete_file(idx, 1, 2, &dropped, &n);
    size_t df_n = n;
    free_dropped(&dropped, &n);
    atomic_store(&eng_test_busy_countdown, -1);
    atomic_store(&eng_test_lookup_busy_countdown, -1);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    int legs = atomic_load(&ex_legs);
    stm_test_info("every wait-free try busy: %d legs", legs);

    STM_ASSERT_OK(w1);
    STM_ASSERT_OK(w2);
    STM_ASSERT_OK(w3);
    STM_ASSERT_OK(ow);
    STM_ASSERT_EQ(ow_dropped, (uint64_t)0xBB);
    STM_ASSERT_OK(la);
    STM_ASSERT_EQ(a.paddrs[0], (uint64_t)0xDD);
    STM_ASSERT_OK(lc);
    STM_ASSERT_EQ(b.paddrs[0], (uint64_t)0xAA);
    STM_ASSERT_OK(lp);
    STM_ASSERT_EQ(c.ino, (uint64_t)2);
    STM_ASSERT_OK(cf);
    STM_ASSERT_EQ(cnt, (size_t)2);
    STM_ASSERT_OK(cu);
    STM_ASSERT_EQ(upto, (size_t)2);
    STM_ASSERT_OK(it);
    STM_ASSERT_EQ(iter, (size_t)3);
    STM_ASSERT_OK(hc);
    STM_ASSERT_FALSE(cold);
    STM_ASSERT_OK(df);
    STM_ASSERT_EQ(df_n, (size_t)1);
    STM_ASSERT(legs >= 11);
    ex_test_idx_close(idx);
}

/* A seal holds the engine's serial_mu; here a thread holds it. With every
 * wait-free try busy, each try finds serial_mu held and answers STM_EBUSY,
 * and the index backs off and goes again rather than answering; the
 * second such answer lets serial_mu go, and the op lands. One hold per op,
 * so the op's FIRST waiting loop is the one that waits: the write and
 * overwrite rows first reach the testing build's global-walk oracle (the
 * lookup_by_paddr row's loop), the count and delete_file rows the per-ino
 * collect, migrate_to_cold ex_engine_get; the put and del loops wait in
 * ex_cf2d_put_and_del_loops_wait_while_serial_mu_is_held. */
typedef struct {
    pthread_mutex_t   mu;
    pthread_cond_t    cv;
    stm_btree_engine *eng;
    bool              holding;
    bool              release;
    bool              timed_out;
    int               busy;
    int               release_at;
} ex_holder;

static struct timespec ex_deadline(void)
{
    struct timespec at = { 0 };
    (void)clock_gettime(CLOCK_REALTIME, &at);
    at.tv_sec += 10;
    return at;
}

static void *ex_hold_thread(void *arg)
{
    ex_holder *h = arg;
    pthread_mutex_lock(&h->eng->serial_mu);
    pthread_mutex_lock(&h->mu);
    h->holding = true;
    pthread_cond_broadcast(&h->cv);
    struct timespec at = ex_deadline();
    while (!h->release) {
        if (pthread_cond_timedwait(&h->cv, &h->mu, &at) == ETIMEDOUT) {
            h->timed_out = true;
            break;
        }
    }
    pthread_mutex_unlock(&h->mu);
    pthread_mutex_unlock(&h->eng->serial_mu);
    return NULL;
}

static void ex_busy_hook(stm_btree_engine *eng, void *arg)
{
    ex_holder *h = arg;
    pthread_mutex_lock(&h->mu);
    if (eng == h->eng && ++h->busy >= h->release_at) {
        h->release = true;
        pthread_cond_broadcast(&h->cv);
    }
    pthread_mutex_unlock(&h->mu);
}

/* serial_mu held by a thread of its own until the busy hook has seen
 * `release_at` answers; false if it never took hold. */
static bool ex_hold_begin(ex_holder *h, pthread_t *t, stm_btree_engine *eng,
                          int release_at)
{
    memset(h, 0, sizeof *h);
    pthread_mutex_init(&h->mu, NULL);
    pthread_cond_init(&h->cv, NULL);
    h->eng = eng;
    h->release_at = release_at;
    if (pthread_create(t, NULL, ex_hold_thread, h) != 0) return false;
    pthread_mutex_lock(&h->mu);
    struct timespec at = ex_deadline();
    while (!h->holding) {
        if (pthread_cond_timedwait(&h->cv, &h->mu, &at) == ETIMEDOUT) break;
    }
    bool held = h->holding;
    pthread_mutex_unlock(&h->mu);
    stm_btree_engine_set_trylock_busy_hook_for_test(ex_busy_hook, h);
    return held;
}

static void ex_hold_end(ex_holder *h, pthread_t t)
{
    pthread_mutex_lock(&h->mu);
    h->release = true;
    pthread_cond_broadcast(&h->cv);
    pthread_mutex_unlock(&h->mu);
    pthread_join(t, NULL);
    stm_btree_engine_set_trylock_busy_hook_for_test(NULL, NULL);
    pthread_cond_destroy(&h->cv);
    pthread_mutex_destroy(&h->mu);
}

STM_TEST(ex_cf2d_every_loop_waits_while_serial_mu_is_held) {
    stm_extent_index *idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 2, 0, 4096, 0xCC, 0));
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(ex_g_fx_ds_idx, 1, &eng));

    static const char *const what[] = {
        "write", "overwrite", "count_upto", "iter_ds", "has_cold",
        "lookup_by_paddr", "count", "migrate_to_cold", "delete_file" };
    const int n_ops = (int)(sizeof what / sizeof what[0]);
    for (int op = 0; op < n_ops; op++) {
        ex_holder h;
        pthread_t t;
        bool held = ex_hold_begin(&h, &t, eng, 2);
        atomic_store(&eng_test_busy_countdown, -2);
        atomic_store(&eng_test_lookup_busy_countdown, -2);
        stm_status rc = STM_EINVAL;
        uint64_t *dropped = NULL;
        size_t n = 0, cnt = 0;
        bool cold = true;
        stm_extent_record e;
        memset(&e, 0, sizeof e);
        uint64_t paddrs[STM_EXTENT_MAX_REPLICAS] = { 0 };
        uint8_t n_rep = 0;
        static const uint8_t hash[STM_EXTENT_HASH_LEN] = { 0x5A };
        switch (op) {
        case 0: rc = EX_WRITE1(idx, 1, 1, 4096, 4096, 0xBB, 0); break;
        case 1: rc = EX_OVERWRITE1(idx, 1, 1, 4096, 4096, 0xDD, 0,
                                   &dropped, &n);
                break;
        case 2: rc = stm_extent_count_for_ino_upto(idx, 1, 1, 10, &cnt);
                break;
        case 3: rc = stm_extent_iter_ds(idx, 1, ex_count_iter, &cnt); break;
        case 4: rc = stm_extent_ds_has_cold(idx, 1, &cold); break;
        case 5: rc = stm_extent_lookup_by_paddr(idx, 0xCC, &e); break;
        case 6: rc = stm_extent_count_for_ino(idx, 1, 1, &cnt); break;
        case 7: rc = stm_extent_migrate_to_cold(idx, 1, 2, 0, 4096, hash, 0,
                                                0, 1, 2, 0, 0, paddrs,
                                                &n_rep);
                break;
        default: rc = stm_extent_delete_file(idx, 1, 2, &dropped, &n); break;
        }
        atomic_store(&eng_test_busy_countdown, -1);
        atomic_store(&eng_test_lookup_busy_countdown, -1);
        ex_hold_end(&h, t);
        free_dropped(&dropped, &n);
        stm_test_info("%s beside a held serial_mu: rc %d, busy answers %d",
                      what[op], (int)rc, h.busy);
        STM_ASSERT_TRUE(held);
        STM_ASSERT_OK(rc);
        STM_ASSERT(h.busy >= 2);
        STM_ASSERT_FALSE(h.timed_out);
        if (op == 5) STM_ASSERT_EQ(e.ino, (uint64_t)2);
        if (op == 6) STM_ASSERT_EQ(cnt, (size_t)2);
    }
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 4096, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xDD);
    ex_test_idx_close(idx);
}

/* The insert and delete loops come after an op's walks, so each is given
 * the one seal of the op: on an empty pool the write's walks emit nothing
 * and its insert is the knob's first crossing; a one-record ino's delete
 * comes after the collect's one emission. The single busy answer is waited
 * out with serial_mu held, and the op lands on its next try. */
STM_TEST(ex_cf2d_put_and_del_loops_wait_while_serial_mu_is_held) {
    stm_extent_index *idx = ex_test_idx(0);
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(ex_g_fx_ds_idx, 1, &eng));

    ex_holder h;
    pthread_t t;
    bool held = ex_hold_begin(&h, &t, eng, 1);
    atomic_store(&eng_test_busy_countdown, 0);
    stm_status wr = EX_WRITE1(idx, 1, 1, 0, 4096, 0xAA, 0);
    int wr_knob = atomic_load(&eng_test_busy_countdown);
    atomic_store(&eng_test_busy_countdown, -1);
    ex_hold_end(&h, t);
    int wr_busy = h.busy;
    bool wr_late = h.timed_out;

    bool held2 = ex_hold_begin(&h, &t, eng, 1);
    atomic_store(&eng_test_busy_countdown, 1);
    uint64_t *dropped = NULL;
    size_t n = 0;
    stm_status df = stm_extent_delete_file(idx, 1, 1, &dropped, &n);
    int df_knob = atomic_load(&eng_test_busy_countdown);
    atomic_store(&eng_test_busy_countdown, -1);
    ex_hold_end(&h, t);
    size_t df_n = n;
    free_dropped(&dropped, &n);
    stm_test_info("insert: rc %d busy %d knob %d; delete: rc %d busy %d "
                  "knob %d dropped %zu", (int)wr, wr_busy, wr_knob, (int)df,
                  h.busy, df_knob, df_n);

    STM_ASSERT_TRUE(held && held2);
    STM_ASSERT_OK(wr);
    STM_ASSERT_EQ(wr_busy, 1);
    STM_ASSERT_EQ(wr_knob, -1);
    STM_ASSERT_FALSE(wr_late);
    STM_ASSERT_OK(df);
    STM_ASSERT_EQ(h.busy, 1);
    STM_ASSERT_EQ(df_knob, -1);
    STM_ASSERT_FALSE(h.timed_out);
    STM_ASSERT_EQ(df_n, (size_t)1);
    size_t cnt = 9;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &cnt));
    STM_ASSERT_EQ(cnt, (size_t)0);
    ex_test_idx_close(idx);
}

/* A pieced overwrite replaces every record its union overlaps, one put
 * per piece; a piece at an old record's offset replaces it in place. */
STM_TEST(ex_overwrite_pieces_replaces_the_union_in_one_step) {
    const uint64_t K = 4096u;
    stm_extent_index *idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 2u * K, 0xA0, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 2u * K, 2u * K, 0xB0, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4u * K, 2u * K, 0xC0, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 8u * K, K, 0xD0, 0));
    uint64_t p0[] = { 0x100 }, p1[] = { 0x101 }, p2[] = { 0x102 };
    stm_extent_piece pc[] = { { 0, K, p0, 1, 11u }, { K, 2u * K, p1, 1, 12u },
                              { 3u * K, 3u * K, p2, 1, STM_EXTENT_SERIAL_MAX } };
    uint64_t *dropped = NULL;
    size_t n_dropped = 0;
    STM_ASSERT_OK(stm_extent_overwrite_pieces(idx, 1, 1, pc, 3, 0, 0,
                                              &dropped, &n_dropped, NULL));
    STM_ASSERT_EQ(n_dropped, (size_t)3);
    bool a = false, b = false, c = false;
    for (size_t i = 0; i < n_dropped; i++) {
        a = a || dropped[i] == 0xA0;
        b = b || dropped[i] == 0xB0;
        c = c || dropped[i] == 0xC0;
    }
    STM_ASSERT(a && b && c);
    free(dropped);
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &n));
    STM_ASSERT_EQ(n, (size_t)4);
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
    STM_ASSERT_EQ(e.len, K);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x100);
    STM_ASSERT_EQ(e.serial, (uint64_t)11);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 2u * K, &e));
    STM_ASSERT_EQ(e.off, K);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x101);
    STM_ASSERT_EQ(e.serial, (uint64_t)12);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 5u * K, &e));
    STM_ASSERT_EQ(e.off, 3u * K);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x102);
    STM_ASSERT_EQ(e.serial, STM_EXTENT_SERIAL_MAX);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 8u * K, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xD0);
    ex_test_idx_close(idx);
}

typedef struct {
    stm_extent_index *idx;
    atomic_uint       scans;
} ex_between;

static void *ex_replace_run(void *arg)
{
    const uint64_t MIB = 1024u * 1024u;
    ex_between *c = arg;
    uint64_t lo[] = { 0x200 }, hi[] = { 0x201 };
    stm_extent_piece pc[] = { { 0, 4u * MIB, lo, 1, 11u }, { 4u * MIB, 4u * MIB, hi, 1, 12u } };
    uint64_t *dropped = NULL;
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_overwrite_pieces(c->idx, 1, 1, pc, 2, 0, 0,
                                              &dropped, &n, NULL));
    STM_ASSERT_EQ(n, (size_t)1);
    free(dropped);
    return NULL;
}

/* On a thread of its own: the writer's pin is not the reader's. */
static void ex_replace_between(void *arg)
{
    ex_between *c = arg;
    pthread_t t;
    if (atomic_fetch_add(&c->scans, 1u) != 0u) return;
    STM_ASSERT_EQ(pthread_create(&t, NULL, ex_replace_run, c), 0);
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
}

/* A record is replaced by two between the scans of one lookup: the offset is
 * covered before and after, so the lookup finds it. */
STM_TEST(ex_a_lookup_beside_a_write_answers_for_one_moment) {
    const uint64_t MIB = 1024u * 1024u, at = 4u * MIB + 64u * 1024u;
    stm_extent_index *idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 8u * MIB, 0x100, 0));
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    STM_ASSERT(ebr != NULL);
    ex_between c = { .idx = idx };
    stm_extent_record e = {0};
    stm_extent_set_around_hook_for_test(ex_replace_between, &c);
    stm_ebr_enter(ebr);
    stm_status s = stm_extent_lookup_at_concurrent(idx, ebr, 1, 1, at, &e);
    stm_ebr_exit(ebr);
    stm_extent_set_around_hook_for_test(NULL, NULL);
    STM_ASSERT_TRUE(atomic_load(&c.scans) > 0u);
    STM_ASSERT_OK(s);
    STM_ASSERT_TRUE(e.off <= at && at < e.off + e.len);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x201);
    ex_test_idx_close(idx);
}

static void *ex_replace_two(void *arg)
{
    ex_between *c = arg;
    uint64_t *dropped = NULL;
    size_t n = 0;
    STM_ASSERT_OK(EX_OVERWRITE1(c->idx, 1, 1, 4096, 2u * 4096u, 0x300, 0,
                                &dropped, &n));
    STM_ASSERT_EQ(n, (size_t)2);
    free(dropped);
    return NULL;
}

static void ex_replace_two_in_the_leg(stm_btree_engine *eng, void *arg)
{
    ex_between *c = arg;
    pthread_t t;
    (void)eng;
    if (atomic_fetch_add(&c->scans, 1u) != 0u) return;
    STM_ASSERT_EQ(pthread_create(&t, NULL, ex_replace_two, c), 0);
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
}

/* Two records become one while a scan stands between them, and the scan cannot go
 * on in the tree it was in. What it goes on to has nothing past the first record's
 * start: the lookup must ask again from the beginning, not call the offset a hole. */
STM_TEST(ex_a_lookup_whose_scan_goes_again_finds_the_record) {
    const uint64_t at = 9u * 1024u;
    stm_extent_index *idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0x100, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 8192, 4096, 0x101, 0));
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    STM_ASSERT(ebr != NULL);
    ex_between c = { .idx = idx };
    stm_extent_record e = {0};
    uint64_t next = 0;
    stm_btree_engine_set_locked_leg_hook_for_test(ex_replace_two_in_the_leg, &c);
    atomic_store(&eng_test_busy_countdown, 1);      /* before the second record */
    stm_ebr_enter(ebr);
    stm_status s = stm_extent_lookup_or_next_concurrent(idx, ebr, 1, 1, at, &e,
                                                        &next);
    stm_ebr_exit(ebr);
    const int knob = atomic_load(&eng_test_busy_countdown);
    atomic_store(&eng_test_busy_countdown, -1);
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    STM_ASSERT_EQ(knob, -1);
    STM_ASSERT_EQ(atomic_load(&c.scans), 1u);
    STM_ASSERT_OK(s);
    STM_ASSERT_EQ(e.off, (uint64_t)4096);
    STM_ASSERT_EQ(e.len, 2u * (uint64_t)4096);
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x300);
    ex_test_idx_close(idx);
}

/* Pieces with a gap between them, or a block in two of them, are refused
 * with the index unchanged. */
STM_TEST(ex_overwrite_pieces_refuses_a_gap_or_a_shared_block) {
    const uint64_t K = 4096u;
    stm_extent_index *idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 2u * K, 0xA0, 0));
    uint64_t p0[] = { 0x100 }, p1[] = { 0x101 };
    stm_extent_piece gap[] = { { 0, K, p0, 1, 11u }, { 2u * K, K, p1, 1, 12u } };
    stm_extent_piece shared[] = { { 0, K, p0, 1, 11u }, { K, K, p0, 1, 12u } };
    uint64_t *dropped = NULL;
    size_t n_dropped = 0;
    STM_ASSERT_ERR(stm_extent_overwrite_pieces(idx, 1, 1, gap, 2, 0, 0,
                                               &dropped, &n_dropped, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_extent_overwrite_pieces(idx, 1, 1, shared, 2, 0, 0,
                                               &dropped, &n_dropped, NULL),
                   STM_EINVAL);
    STM_ASSERT_EQ(n_dropped, (size_t)0);
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, K, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xA0);
    STM_ASSERT_EQ(e.len, 2u * K);
    ex_test_idx_close(idx);
}

/* A pieced overwrite failing part way: its first put failing changes
 * nothing; a later put or a delete failing answers STM_EWEDGED with the
 * blocks of the records that went. */
STM_TEST(ex_overwrite_pieces_failing_part_way_answers_ewedged) {
    const uint64_t K = 4096u;
    for (int leg = 0; leg < 3; leg++) {
        stm_extent_index *idx = ex_test_idx(0);
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 2u * K, 0xA0, 0));
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 2u * K, 2u * K, 0xB0, 0));
        uint64_t p0[] = { 0x100 }, p1[] = { 0x101 };
        stm_extent_piece pc[] = { { 0, K, p0, 1, 11u }, { K, 3u * K, p1, 1, 12u } };
        if (leg == 0) stm_extent_fail_next_put_for_test(idx, 1u, STM_ENOMEM);
        if (leg == 1) stm_extent_fail_next_put_for_test(idx, 2u, STM_ENOMEM);
        if (leg == 2)
            stm_extent_fail_next_delete_for_test(idx, 1u, STM_ENOMEM);
        uint64_t *dropped = NULL;
        size_t n_dropped = 0;
        stm_status rc = stm_extent_overwrite_pieces(idx, 1, 1, pc, 2, 0, 0,
                                                    &dropped, &n_dropped, NULL);
        stm_extent_record e;
        if (leg == 0) {
            STM_ASSERT_ERR(rc, STM_ENOMEM);
            STM_ASSERT_EQ(n_dropped, (size_t)0);
            STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
            STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xA0);
        } else {
            /* The first piece replaced A in place; B did not go. */
            STM_ASSERT_ERR(rc, STM_EWEDGED);
            STM_ASSERT_EQ(n_dropped, (size_t)1);
            if (n_dropped == 1u)
                STM_ASSERT_EQ(dropped[0], (uint64_t)0xA0);
            STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &e));
            STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x100);
        }
        if (leg != 2) {
            STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 3u * K, &e));
            STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0xB0);
        }
        free(dropped);
        ex_test_idx_close(idx);
    }
}

/* Both promote swaps take only the record read: a different hash, gen,
 * link_gen, origin or key answers STM_ESTALE and leaves the index as it
 * was; a NULL or misplaced `expect` STM_EINVAL; no record STM_ENOENT; a
 * record whose read counters alone moved is taken. */
static stm_extent_index *ex_psw_cold_idx(stm_extent_record *out)
{
    stm_extent_index *idx = ex_test_idx(100);
    uint8_t h[STM_EXTENT_HASH_LEN];
    memset(h, 0x22, sizeof h);
    STM_ASSERT_OK(stm_extent_write_cold(idx, 1, 1, 0, 2u * 4096u, h,
                                        /*gen=*/90, /*key_id=*/0,
                                        1, 1, 0, /*link_gen=*/90));
    memset(out, 0, sizeof *out);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, out));
    STM_ASSERT_EQ(out->kind, STM_EXTENT_KIND_COLD);
    return idx;
}

static stm_status ex_psw_swap(stm_extent_index *idx, int pieces,
                              const stm_extent_record *expect,
                              uint8_t dropped[STM_EXTENT_HASH_LEN])
{
    const uint64_t LEN = 2u * 4096u;
    if (pieces == 1) {
        uint64_t p[1] = { 0xB1 };
        return stm_extent_promote_swap_to_hot(idx, 1, 1, 0, LEN, expect, p, 1,
                                              100, 21u, 0, 1, 1, 0, 100, dropped);
    }
    stm_extent_hot_piece pc[2];
    memset(pc, 0, sizeof pc);
    pc[0].len = 4096u; pc[0].paddrs[0] = 0xA1; pc[0].serial = 21u;
    pc[1].len = 4096u; pc[1].paddrs[0] = 0xA2; pc[1].serial = 22u;
    return stm_extent_promote_swap_to_hot_pieces(idx, 1, 1, 0, LEN, expect,
                                                 pc, 2, 1, 100, 0, 1, 1, 0,
                                                 100, dropped);
}

static void ex_psw_case(int pieces)
{
    stm_extent_record c;
    stm_extent_index *idx = ex_psw_cold_idx(&c);
    uint8_t dropped[STM_EXTENT_HASH_LEN];
    stm_extent_record x;
    x = c; memset(x.content_hash, 0x11, sizeof x.content_hash);
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &x, dropped), STM_ESTALE);
    x = c; x.gen = 89;
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &x, dropped), STM_ESTALE);
    x = c; x.serial = 1u;
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &x, dropped), STM_ESTALE);
    x = c; x.link_gen = 91;
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &x, dropped), STM_ESTALE);
    x = c; x.origin_off = 4096u;
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &x, dropped), STM_ESTALE);
    x = c; x.key_id = 1;
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &x, dropped), STM_ESTALE);
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, NULL, dropped), STM_EINVAL);
    x = c; x.off = 4096u;
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &x, dropped), STM_EINVAL);
    stm_extent_record now;
    memset(&now, 0, sizeof now);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &now));
    STM_ASSERT_EQ(now.kind, STM_EXTENT_KIND_COLD);        /* untouched */
    STM_ASSERT(stm_extent_same_record(&c, &now));
    x = c; x.read_count = 7u; x.last_read_gen = 55u;      /* counters only */
    STM_ASSERT_OK(ex_psw_swap(idx, pieces, &x, dropped));
    STM_ASSERT_MEM_EQ(dropped, c.content_hash, STM_EXTENT_HASH_LEN);
    memset(&now, 0, sizeof now);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 0, &now));
    STM_ASSERT_EQ(now.kind, STM_EXTENT_KIND_HOT);
    STM_ASSERT_EQ(now.gen, (uint64_t)100);
    STM_ASSERT_EQ(now.serial, (uint64_t)21);
    if (pieces == 2) {
        STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 4096u, &now));
        STM_ASSERT_EQ(now.serial, (uint64_t)22);
    }
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)pieces);
    ex_test_idx_close(idx);
    idx = ex_psw_cold_idx(&c);                            /* gone: ENOENT */
    uint64_t *dp = NULL;
    size_t dn = 0;
    STM_ASSERT_OK(stm_extent_delete_file(idx, 1, 1, &dp, &dn));
    free(dp);
    STM_ASSERT_ERR(ex_psw_swap(idx, pieces, &c, dropped), STM_ENOENT);
    ex_test_idx_close(idx);
}

STM_TEST(ex_promote_swaps_take_only_the_record_read) {
    ex_psw_case(1);
    ex_psw_case(2);
}

/* A hole takes each record in it, the one that starts in its last block too. */
STM_TEST(ex_a_hole_takes_the_record_in_its_last_block) {
    stm_extent_index *idx = ex_test_idx(0);
    for (uint64_t i = 0; i < 4u; i++)
        STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, i * 4096u, 4096, 0x100u + i, 0));
    uint64_t *dropped = NULL;
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_punch_range(idx, 1, 1, 4096, 2u * 4096u, &dropped, &n,
                                         NULL));
    STM_ASSERT_EQ(n, (size_t)2);
    STM_ASSERT_EQ(dropped[0], (uint64_t)0x101);
    STM_ASSERT_EQ(dropped[1], (uint64_t)0x102);
    free(dropped);
    STM_ASSERT_OK(stm_extent_count_for_ino(idx, 1, 1, &n));
    STM_ASSERT_EQ(n, (size_t)2);
    stm_extent_record e = {0};
    STM_ASSERT_ERR(stm_extent_lookup_at(idx, 1, 1, 2u * 4096u, &e), STM_ENOENT);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 3u * 4096u, &e));
    ex_test_idx_close(idx);
}

/* Records move down only into an empty hole: over one that still holds a record the
 * shift is refused, and nothing has moved. */
STM_TEST(ex_a_shift_over_a_record_in_the_hole_is_refused) {
    stm_extent_index *idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0x101, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 2u * 4096u, 4096, 0x102, 0));
    bool torn = true, moved = true;
    stm_extent_record e = {0};
    STM_ASSERT_ERR(stm_extent_shift_range_keys(idx, 1, 1, 2u * 4096u, -4096, &torn,
                                               &moved), STM_ENOTSUPPORTED);
    STM_ASSERT(!torn && !moved);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 4096, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x101);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 2u * 4096u, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x102);
    uint64_t *dropped = NULL;
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_punch_range(idx, 1, 1, 4096, 4096, &dropped, &n, NULL));
    free(dropped);
    STM_ASSERT_OK(stm_extent_shift_range_keys(idx, 1, 1, 2u * 4096u, -4096, &torn,
                                              &moved));
    STM_ASSERT(!torn && moved);
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, 1, 4096, &e));
    STM_ASSERT_EQ(e.paddrs[0], (uint64_t)0x102);
    ex_test_idx_close(idx);
}

/* A count that met a sealed node after its first record, and found the engine held as
 * well, is made anew: the first record counts once. */
STM_TEST(ex_a_count_that_starts_again_counts_each_record_once) {
    stm_extent_index *idx = ex_test_idx(0);
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 0, 4096, 0x100, 0));
    STM_ASSERT_OK(EX_WRITE1(idx, 1, 1, 4096, 4096, 0x101, 0));
    stm_btree_engine *eng = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(ex_g_fx_ds_idx, 1, &eng));
    ex_holder h;
    pthread_t t;
    size_t n = 0;
    const bool held = ex_hold_begin(&h, &t, eng, 1);
    atomic_store(&eng_test_busy_countdown, 1);          /* before the second record */
    const stm_status s = stm_extent_count_for_ino_upto(idx, 1, 1, 10, &n);
    const int knob = atomic_load(&eng_test_busy_countdown);
    atomic_store(&eng_test_busy_countdown, -1);
    ex_hold_end(&h, t);
    STM_ASSERT_TRUE(held);
    STM_ASSERT_FALSE(h.timed_out);
    STM_ASSERT_EQ(knob, -1);
    STM_ASSERT(h.busy >= 1);
    STM_ASSERT_OK(s);
    STM_ASSERT_EQ(n, (size_t)2);
    ex_test_idx_close(idx);
}

STM_TEST_MAIN("test_extent_index")
