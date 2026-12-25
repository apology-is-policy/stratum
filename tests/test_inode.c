/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Tests for the inode allocator + value store (P8-POSIX-1 +
 * P8-POSIX-1b + 9.6-impl-4b-ii + 9.7-impl-1c-ii).
 *
 * Spec: specs/inode.tla.
 *
 * 9.7-impl-1c-ii: the inode module no longer owns its own engine —
 * records live in each dataset's per-dataset btree_engine, resolved
 * via an attached `stm_dataset_index`. The fixture builds bdev +
 * boot + ds_idx + creates a roster of test datasets, then attaches
 * the inode index. Tests that exercise dataset_ids 1..16 just work
 * (the fixture pre-creates them). Persistence-specific tests from
 * P8-POSIX-1b + 9.6-impl-4b-ii are dropped — that persistence layer
 * is now in the dataset_index + per-dataset engines.
 *
 * Coverage:
 *   - Lifecycle: create / close / null-tolerance / attach.
 *   - alloc: returns ino=1 first; monotonic; per-dataset isolation;
 *     AllocReused with gen bump.
 *   - free: flips FREED; subsequent lookup returns ENOENT.
 *   - lookup / set / count_for_ds / next_ino.
 *   - per-inode locks (pin / unpin / pin_two / pin_many).
 *   - per-dataset engine routing (D1 invariant from inode side).
 */

#include "tharness.h"

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/ebr.h>
#include <stratum/inode.h>
#include <stratum/inode_testing.h>
#include <stratum/types.h>

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdatomic.h>

/* CF-2d: the injected-seal knob (eng_test_busy_countdown). */
#include "../src/btree_engine/engine_internal.h"
#include <stratum/btree_engine_testing.h>

/* ------------------------------------------------------------------ */
/* Storage fixture.                                                    */
/*                                                                      */
/* 9.7-impl-1c-ii: the fixture now stands up bdev + boot + ds_idx +    */
/* creates a roster of test datasets (id 2..16 — id 1 is the auto-     */
/* created root), then attaches the inode index. Tests can use any     */
/* dataset_id in [1..16] directly. Tests that intentionally use a      */
/* non-present dataset id (e.g., 9999) expect STM_ENOENT. The harness  */
/* runs tests sequentially in one process, so static fixture slots     */
/* (g_fx_*) are safe — the same posture the prior persistence tests'   */
/* static inp_tmp_path already relied on.                              */
/* ------------------------------------------------------------------ */

#define INP_DEVICE_BYTES     (UINT64_C(8)  * 1024u * 1024u)
#define INP_BOOTSTRAP_BYTES  (UINT64_C(2)  * 1024u * 1024u)
#define INP_DS_ROSTER_MAX    16u

static const uint64_t INP_POOL_UUID[2]   = { 0xAA00, 0xBB00 };
static const uint64_t INP_DEVICE_UUID[2] = { 0xCC00, 0xDD00 };
static const uint8_t  INP_KEY[32]        = { 0x42, 0x43, 0x44 };

static char inp_tmp_path[256];

static void inp_make_tmp(const char *tag) {
    snprintf(inp_tmp_path, sizeof inp_tmp_path,
             "%s/stm_v2_inode_persist_%s_%d.bin", stm_test_dir(), tag, (int)getpid());
    unlink(inp_tmp_path);
}

static void inp_open_fresh(stm_bdev **out_d, stm_bootstrap **out_b) {
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(inp_tmp_path, &bo, out_d));
    STM_ASSERT_OK(stm_bdev_resize(*out_d, INP_DEVICE_BYTES));
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_bootstrap_create(*out_d, INP_POOL_UUID, INP_DEVICE_UUID,
                                         INP_BOOTSTRAP_BYTES, out_b));
}

/* Single static fixture slot — see the comment block above. */
static stm_bdev          *g_fx_bdev;
static stm_bootstrap     *g_fx_boot;
static stm_dataset_index *g_fx_ds_idx;

/* Build a fresh storage-backed, fully-bound inode index. The dataset
 * index owns the per-dataset engines + the bdev/boot/crypt context;
 * the inode index borrows the dataset index via attach. A roster of
 * datasets (ids 2..STM_INP_DS_ROSTER_MAX) is pre-created so every
 * test's chosen dataset_id is PRESENT. */
static stm_inode_index *inode_test_idx(void) {
    inp_make_tmp("fx");
    inp_open_fresh(&g_fx_bdev, &g_fx_boot);

    STM_ASSERT_OK(stm_dataset_index_create(/*current_txg=*/0, &g_fx_ds_idx));
    STM_ASSERT_OK(stm_dataset_index_set_storage(g_fx_ds_idx,
                                                  g_fx_bdev, g_fx_boot));
    STM_ASSERT_OK(stm_dataset_index_set_crypt_ctx(g_fx_ds_idx, INP_KEY,
                                                    INP_POOL_UUID,
                                                    INP_DEVICE_UUID));

    /* Pre-create datasets id 2..INP_DS_ROSTER_MAX as siblings of root.
     * Each stm_dataset_create_child returns a monotonic id; we discard
     * the returned id and rely on the monotonic assignment (root=1,
     * first child=2, second child=3, ...). */
    char name_buf[8];
    for (uint64_t i = 2u; i <= INP_DS_ROSTER_MAX; i++) {
        uint64_t out_id = 0;
        snprintf(name_buf, sizeof name_buf, "ds%llu", (unsigned long long)i);
        STM_ASSERT_OK(stm_dataset_create_child(g_fx_ds_idx,
                                                 STM_DATASET_ROOT_ID,
                                                 name_buf, &out_id));
        STM_ASSERT_EQ(out_id, i);
    }

    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_inode_index_attach_dataset_index(idx, g_fx_ds_idx));
    return idx;
}

static void inode_test_idx_close(stm_inode_index *idx) {
    stm_inode_index_close(idx);     /* before ds_idx — the inode index
                                     * borrows the dataset index */
    stm_dataset_index_close(g_fx_ds_idx);
    stm_bootstrap_close(g_fx_boot);
    stm_bdev_close(g_fx_bdev);
    g_fx_ds_idx = NULL;
    g_fx_boot   = NULL;
    g_fx_bdev   = NULL;
    unlink(inp_tmp_path);
}

/* ------------------------------------------------------------------ */
/* Lifecycle.                                                          */
/* ------------------------------------------------------------------ */

STM_TEST(inode_create_close_roundtrip) {
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);
    stm_inode_index_close(idx);
}

STM_TEST(inode_close_handles_null) {
    stm_inode_index_close(NULL);  /* no abort */
}

/* ------------------------------------------------------------------ */
/* Alloc-fresh path — inode.tla AllocFresh.                           */
/* ------------------------------------------------------------------ */

STM_TEST(inode_alloc_returns_ino_one_first) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, /*ds=*/1, /*mode=*/0100644,
                                       /*uid=*/0, /*gid=*/0, &ino));
    STM_ASSERT_EQ(ino, (uint64_t)1);

    inode_test_idx_close(idx);
}

STM_TEST(inode_alloc_monotonic) {
    stm_inode_index *idx = inode_test_idx();

    for (uint64_t i = 1; i <= 8; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
        STM_ASSERT_EQ(ino, i);
    }

    inode_test_idx_close(idx);
}

STM_TEST(inode_alloc_per_dataset_isolated) {
    stm_inode_index *idx = inode_test_idx();

    /* Allocate 3 in dataset 1, 2 in dataset 2. Each dataset's
     * next_ino is independent. */
    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &b));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &c));
    STM_ASSERT_EQ(a, (uint64_t)1);
    STM_ASSERT_EQ(b, (uint64_t)2);
    STM_ASSERT_EQ(c, (uint64_t)3);

    uint64_t x = 0, y = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 2, 0100644, 0, 0, &x));
    STM_ASSERT_OK(stm_inode_alloc(idx, 2, 0100644, 0, 0, &y));
    STM_ASSERT_EQ(x, (uint64_t)1);
    STM_ASSERT_EQ(y, (uint64_t)2);

    inode_test_idx_close(idx);
}

STM_TEST(inode_alloc_initial_value_correct) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 7, 0100755, 1000, 1001, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 7, ino, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_ino), ino);
    STM_ASSERT_EQ(stm_load_le64(v.si_dataset_id), (uint64_t)7);
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)0);  /* P8-POSIX-1 contract */
    STM_ASSERT_EQ(stm_load_le32(v.si_mode), (uint32_t)0100755);
    STM_ASSERT_EQ(stm_load_le32(v.si_uid), (uint32_t)1000);
    STM_ASSERT_EQ(stm_load_le32(v.si_gid), (uint32_t)1001);
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), (uint32_t)1);
    STM_ASSERT_EQ(v.si_data_kind, (uint8_t)STM_DATA_INLINE);
    STM_ASSERT_EQ(v.si_data_len, (uint8_t)0);

    inode_test_idx_close(idx);
}

STM_TEST(inode_alloc_arg_validation) {
    /* Arg-invalid calls refuse before the engine is reached, so a
     * bare index (no storage bound) is sufficient. */
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    uint64_t ino = 0;
    STM_ASSERT_ERR(stm_inode_alloc(NULL, 1, 0100644, 0, 0, &ino), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_alloc(idx,  0, 0100644, 0, 0, &ino), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_alloc(idx,  1, 0,        0, 0, &ino), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_alloc(idx,  1, 0100644, 0, 0, NULL), STM_EINVAL);

    stm_inode_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Free path — inode.tla Free.                                        */
/* ------------------------------------------------------------------ */

STM_TEST(inode_free_then_lookup_returns_enoent) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_ERR(stm_inode_lookup(idx, 1, ino, &v), STM_ENOENT);

    inode_test_idx_close(idx);
}

STM_TEST(inode_free_unknown_returns_enoent) {
    stm_inode_index *idx = inode_test_idx();

    STM_ASSERT_ERR(stm_inode_free(idx, 1, 12345), STM_ENOENT);

    inode_test_idx_close(idx);
}

STM_TEST(inode_double_free_refused) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_ERR(stm_inode_free(idx, 1, ino), STM_ENOENT);

    inode_test_idx_close(idx);
}

STM_TEST(inode_alloc_prefers_reuse_with_gen_bump) {
    /* AllocReused on the anchor: the highest record, freed, stays FREED
     * and the next alloc takes it back with si_gen += 1, leaving next_ino
     * alone; then alloc falls back to fresh at next_ino. A free below the
     * highest record may be retired (vote 186; inode.tla Retire). */
    stm_inode_index *idx = inode_test_idx();

    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &b));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &c));
    STM_ASSERT_OK(stm_inode_free(idx, 1, c));

    uint64_t next = 0;
    STM_ASSERT_OK(stm_inode_next_ino(idx, 1, &next));
    STM_ASSERT_EQ(next, (uint64_t)4);

    uint64_t d = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &d));
    STM_ASSERT_EQ(d, (uint64_t)3);
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, d, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)1);

    uint64_t e = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &e));
    STM_ASSERT_EQ(e, (uint64_t)4);
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, e, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)0);  /* fresh → gen=0 */

    /* b is below the highest record: retired, not reused. */
    STM_ASSERT_OK(stm_inode_free(idx, 1, b));
    STM_ASSERT_OK(stm_inode_retire(idx, 1, b));
    uint64_t f = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &f));
    STM_ASSERT_EQ(f, (uint64_t)5);

    inode_test_idx_close(idx);
}

/* P8-POSIX-1b: free + reuse + free + reuse → gen monotonically
 * increases at the same ino. inode.tla's GenMonotonicAcrossAllocations
 * pinned at the impl level. */
STM_TEST(inode_reuse_gen_monotonic_across_cycles) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    /* First alloc: gen = 0. */
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)0);

    for (uint64_t cycle = 1; cycle <= 5; cycle++) {
        STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
        uint64_t reused = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &reused));
        STM_ASSERT_EQ(reused, ino);  /* same ino reused */
        STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
        STM_ASSERT_EQ(stm_load_le64(v.si_gen), cycle);  /* gen monotonic */
    }

    inode_test_idx_close(idx);
}

/* Area S (S-1/S-1b): the freed_count scan-gate + freed_scan_lo cursor that make
 * alloc O(1) must preserve AllocReused semantics EXACTLY -- reuse the LOWEST
 * freed ino first (gen-bumped), fall through to a fresh ino once the freed set
 * drains (gate off), and still find a freed ino that appears BELOW the advanced
 * cursor. A broken gate would skip a reuse (hand back a fresh ino instead of
 * the freed one); a broken cursor would skip a freed ino or never find one
 * freed behind it. */
STM_TEST(inode_reuse_scattered_lowest_first) {
    stm_inode_index *idx = inode_test_idx();
    /* Freed and not retired: FREED records, reused by the scan. */

    /* Fresh inos 1..10 (gen 0). */
    for (unsigned i = 0; i < 10u; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
        STM_ASSERT_EQ(ino, (uint64_t)(i + 1u));
    }

    /* Free a scattered, out-of-order subset. */
    STM_ASSERT_OK(stm_inode_free(idx, 1, 5u));
    STM_ASSERT_OK(stm_inode_free(idx, 1, 3u));
    STM_ASSERT_OK(stm_inode_free(idx, 1, 8u));
    STM_ASSERT_OK(stm_inode_free(idx, 1, 1u));

    /* AllocReused returns the lowest freed first: 1, 3, 5, 8 -- each gen-bumped
     * from 0 to 1. */
    const uint64_t expect[4] = { 1u, 3u, 5u, 8u };
    for (unsigned i = 0; i < 4u; i++) {
        uint64_t got = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &got));
        STM_ASSERT_EQ(got, expect[i]);
        struct stm_inode_value v = {0};
        STM_ASSERT_OK(stm_inode_lookup(idx, 1, got, &v));
        STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)1);
    }

    /* Freed set drained -> the gate is off -> a fresh ino (11). */
    uint64_t fresh = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &fresh));
    STM_ASSERT_EQ(fresh, (uint64_t)11);

    /* A free BELOW the advanced cursor must still be found: free 2, realloc
     * returns 2 (the cursor lowers to it). */
    STM_ASSERT_OK(stm_inode_free(idx, 1, 2u));
    uint64_t reused2 = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &reused2));
    STM_ASSERT_EQ(reused2, (uint64_t)2);

    inode_test_idx_close(idx);
}

/* P8-POSIX-1b: stm_inode_set rejects an in_value with the FREED
 * flag set in si_flags. The flag is the allocator's internal
 * lifecycle marker; callers reach FREED via stm_inode_free. */
STM_TEST(inode_set_rejects_freed_flag) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    /* Caller flags FREED → reject. */
    v.si_flags = stm_store_le32(STM_INO_FLAG_FREED);
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &v), STM_EINVAL);

    /* Caller flags FREED + IMMUTABLE → reject (FREED bit dominates). */
    v.si_flags = stm_store_le32(STM_INO_FLAG_FREED | STM_INO_FLAG_IMMUTABLE);
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &v), STM_EINVAL);

    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Set path — caller-driven value updates.                             */
/* ------------------------------------------------------------------ */

STM_TEST(inode_set_then_lookup_roundtrip) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    /* Stamp some timestamps + size + flags. R172 P1-2: setting
     * si_size = 4096 on a regular file requires data_kind = EXTENT
     * (INLINE-kind inodes must have si_size <= STM_INODE_INLINE_MAX
     * per the validator's INLINE/SYMLINK invariant — closes the OOB
     * stack-read window where torn data_kind=INLINE + si_size > 100
     * would feed stm_fs_read's INLINE memcpy past inline_data[]'s
     * end). The stm_inode_alloc default is INLINE; flip to EXTENT
     * before persisting a >100-byte size. */
    v.si_data_kind  = STM_DATA_EXTENT;
    v.si_data_len   = 0;
    memset(&v.si_data, 0, sizeof v.si_data);
    v.si_btime_sec  = stm_store_le64(1700000000ULL);
    v.si_btime_nsec = stm_store_le32(123456789u);
    v.si_size       = stm_store_le64(4096ULL);
    v.si_flags      = stm_store_le32(STM_INO_FLAG_IMMUTABLE);

    STM_ASSERT_OK(stm_inode_set(idx, 1, ino, &v));

    struct stm_inode_value out = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &out));
    STM_ASSERT_EQ(stm_load_le64(out.si_btime_sec), (uint64_t)1700000000ULL);
    STM_ASSERT_EQ(stm_load_le32(out.si_btime_nsec), (uint32_t)123456789u);
    STM_ASSERT_EQ(stm_load_le64(out.si_size), (uint64_t)4096);
    STM_ASSERT_EQ(stm_load_le32(out.si_flags), (uint32_t)STM_INO_FLAG_IMMUTABLE);

    inode_test_idx_close(idx);
}

STM_TEST(inode_set_refuses_identity_mismatch) {
    /* Set with a value claiming a different ino / dataset_id /
     * gen MUST be refused with STM_EINVAL — protects the
     * (ino, gen) tuple uniqueness invariant from caller error. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    /* Wrong ino in the value. */
    {
        struct stm_inode_value bad = v;
        bad.si_ino = stm_store_le64(ino + 1);
        STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &bad), STM_EINVAL);
    }
    /* Wrong dataset_id. */
    {
        struct stm_inode_value bad = v;
        bad.si_dataset_id = stm_store_le64(2);
        STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &bad), STM_EINVAL);
    }
    /* Wrong gen — protects the (ino, gen) uniqueness invariant. */
    {
        struct stm_inode_value bad = v;
        bad.si_gen = stm_store_le64(1);
        STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &bad), STM_EINVAL);
    }

    inode_test_idx_close(idx);
}

STM_TEST(inode_set_on_freed_returns_enoent) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));

    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &v), STM_ENOENT);

    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Count + next_ino accessors.                                         */
/* ------------------------------------------------------------------ */

STM_TEST(inode_count_for_ds_excludes_freed) {
    stm_inode_index *idx = inode_test_idx();

    size_t n = 999;
    STM_ASSERT_OK(stm_inode_count_for_ds(idx, 1, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &b));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &c));

    STM_ASSERT_OK(stm_inode_count_for_ds(idx, 1, &n));
    STM_ASSERT_EQ(n, (size_t)3);

    STM_ASSERT_OK(stm_inode_free(idx, 1, b));
    STM_ASSERT_OK(stm_inode_count_for_ds(idx, 1, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    /* Other dataset still empty. */
    STM_ASSERT_OK(stm_inode_count_for_ds(idx, 2, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    inode_test_idx_close(idx);
}

STM_TEST(inode_next_ino_initial_zero) {
    /* next_ino reads dsstate only — no engine needed. */
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    uint64_t next = 999;
    STM_ASSERT_OK(stm_inode_next_ino(idx, 1, &next));
    STM_ASSERT_EQ(next, (uint64_t)0);

    stm_inode_index_close(idx);
}

STM_TEST(inode_next_ino_advances_with_alloc) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0, next = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_OK(stm_inode_next_ino(idx, 1, &next));
    STM_ASSERT_EQ(next, (uint64_t)2);

    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_OK(stm_inode_next_ino(idx, 1, &next));
    STM_ASSERT_EQ(next, (uint64_t)3);

    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Lookup arg validation.                                              */
/* ------------------------------------------------------------------ */

STM_TEST(inode_lookup_arg_validation) {
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    struct stm_inode_value v = {0};
    STM_ASSERT_ERR(stm_inode_lookup(NULL, 1, 1, &v), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_lookup(idx,  0, 1, &v), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_lookup(idx,  1, 0, &v), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_lookup(idx,  1, 1, NULL), STM_EINVAL);

    stm_inode_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* R69 P3-7: arg validation tests for the remaining mutators.          */
/* ------------------------------------------------------------------ */

STM_TEST(inode_set_arg_validation) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    STM_ASSERT_ERR(stm_inode_set(NULL, 1, ino, &v),  STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_set(idx,  1, ino, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_set(idx,  0, ino, &v),  STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_set(idx,  1, 0,   &v),  STM_EINVAL);

    inode_test_idx_close(idx);
}

STM_TEST(inode_free_arg_validation) {
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_ERR(stm_inode_free(NULL, 1, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_free(idx,  0, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_free(idx,  1, 0), STM_EINVAL);

    stm_inode_index_close(idx);
}

STM_TEST(inode_count_for_ds_arg_validation) {
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    size_t n = 0;
    STM_ASSERT_ERR(stm_inode_count_for_ds(NULL, 1, &n),   STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_count_for_ds(idx,  0, &n),   STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_count_for_ds(idx,  1, NULL), STM_EINVAL);

    stm_inode_index_close(idx);
}

STM_TEST(inode_next_ino_arg_validation) {
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    uint64_t next = 0;
    STM_ASSERT_ERR(stm_inode_next_ino(NULL, 1, &next), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_next_ino(idx,  0, &next), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_next_ino(idx,  1, NULL),  STM_EINVAL);

    stm_inode_index_close(idx);
}

/* R69 P3-3: stm_inode_set rejects unknown si_data_kind. */
STM_TEST(inode_set_refuses_unknown_data_kind) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    /* Try every byte value other than the known {1, 2, 3, 4}. */
    for (unsigned k = 0; k < 256u; k++) {
        if (k == STM_DATA_EXTENT || k == STM_DATA_INLINE ||
            k == STM_DATA_SYMLINK || k == STM_DATA_DEVICE) continue;
        struct stm_inode_value bad = v;
        bad.si_data_kind = (uint8_t)k;
        STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &bad), STM_EINVAL);
    }

    /* R71b P3-2: state-preservation post-rejection — the rejected
     * Set must not have mutated the record. A regression that
     * reorders validation after the assignment would not be caught
     * by the loop above because every iteration writes a different
     * invalid kind; the lookup-after assertion pins the original. */
    struct stm_inode_value after = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &after));
    STM_ASSERT_EQ(after.si_data_kind, (uint8_t)STM_DATA_INLINE);

    inode_test_idx_close(idx);
}

/* R71 P1-1: stm_inode_set rejects writing nlink=0 on an ALLOCATED
 * record (the FREED ⇔ nlink≥1 invariant the decoder pins on the
 * READ side). Without this guard a buggy or hostile caller could
 * commit a corrupt record that wedges the pool on next mount. */
STM_TEST(inode_r71_p1_1_set_rejects_nlink_zero) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), (uint32_t)1);

    v.si_nlink = stm_store_le32(0);
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &v), STM_EINVAL);

    /* State preservation: rejected Set must not mutate the record. */
    struct stm_inode_value after = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &after));
    STM_ASSERT_EQ(stm_load_le32(after.si_nlink), (uint32_t)1);

    inode_test_idx_close(idx);
}

/* R82 P2-2: stm_inode_set rejects writes that clear seal bits.
 * The fs.c::stm_fs_add_seals seam already enforces SEAL_SEAL gating
 * + sticky-additive semantics for the public API; the inode-layer
 * guard catches any future or test-only path that builds an `iv`
 * from scratch (rather than via lookup-modify-set) and would
 * otherwise silently defeat the whole sealing surface. Same shape
 * as R71 P1-1's writer/decoder symmetry — a write that clears any
 * seal bit is rejected here regardless of caller. */
STM_TEST(inode_r82_p2_2_set_rejects_clearing_seal_bits) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    /* Set SEAL_WRITE | SEAL_GROW on the record via a legitimate
     * Set (callers add seals through fs_add_seals; here we simulate
     * the same effect with a direct read-modify-write). */
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    uint32_t flags0 = stm_load_le32(v.si_flags);
    v.si_flags = stm_store_le32(flags0 | STM_INO_FLAG_SEAL_WRITE |
                                          STM_INO_FLAG_SEAL_GROW);
    STM_ASSERT_OK(stm_inode_set(idx, 1, ino, &v));

    /* Build a candidate that clears SEAL_WRITE — should refuse. */
    struct stm_inode_value cv = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &cv));
    uint32_t cur = stm_load_le32(cv.si_flags);
    cv.si_flags = stm_store_le32(cur & ~(uint32_t)STM_INO_FLAG_SEAL_WRITE);
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &cv), STM_EINVAL);

    /* State preservation: rejected Set must not mutate the record. */
    struct stm_inode_value after = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &after));
    uint32_t after_flags = stm_load_le32(after.si_flags) &
                           (uint32_t)STM_INO_FLAG_SEAL_MASK;
    STM_ASSERT_EQ(after_flags, (uint32_t)(STM_INO_FLAG_SEAL_WRITE |
                                          STM_INO_FLAG_SEAL_GROW));

    /* Adding a NEW seal bit while preserving the existing ones
     * is OK — that's the legitimate stm_fs_add_seals path's shape. */
    cv = after;
    uint32_t cur2 = stm_load_le32(cv.si_flags);
    cv.si_flags = stm_store_le32(cur2 | STM_INO_FLAG_SEAL_SHRINK);
    STM_ASSERT_OK(stm_inode_set(idx, 1, ino, &cv));

    /* Clearing ALL seal bits also rejected (cur != 0 forbids any
     * regression to a less-sealed state). */
    cv.si_flags = stm_store_le32(0);
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &cv), STM_EINVAL);

    inode_test_idx_close(idx);
}

/* R69 P3-2: stm_inode_set zeroes si_reserved on every successful Set
 * — protects against caller-controlled bytes leaking into a future
 * format extension that reads from this region. */
STM_TEST(inode_set_zeroes_reserved_bytes) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    /* Caller fills reserved with non-zero noise. */
    memset(v.si_reserved, 0xCD, sizeof v.si_reserved);
    STM_ASSERT_OK(stm_inode_set(idx, 1, ino, &v));

    /* Read back: reserved must be zero. */
    struct stm_inode_value out = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &out));
    for (size_t i = 0; i < sizeof out.si_reserved; i++) {
        STM_ASSERT_EQ(out.si_reserved[i], (uint8_t)0);
    }

    inode_test_idx_close(idx);
}

/* R69 P3-8: pin the alloc-initial state across all zero-init fields,
 * not just the ones the prior test hit. Catches a future "helpful"
 * non-zero initializer regression. */
STM_TEST(inode_alloc_zero_inits_all_passive_fields) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));

    /* Timestamps. */
    STM_ASSERT_EQ(stm_load_le64(v.si_btime_sec), (uint64_t)0);
    STM_ASSERT_EQ(stm_load_le32(v.si_btime_nsec), (uint32_t)0);
    STM_ASSERT_EQ(stm_load_le64(v.si_atime_sec), (uint64_t)0);
    STM_ASSERT_EQ(stm_load_le32(v.si_atime_nsec), (uint32_t)0);
    STM_ASSERT_EQ(stm_load_le64(v.si_mtime_sec), (uint64_t)0);
    STM_ASSERT_EQ(stm_load_le32(v.si_mtime_nsec), (uint32_t)0);
    STM_ASSERT_EQ(stm_load_le64(v.si_ctime_sec), (uint64_t)0);
    STM_ASSERT_EQ(stm_load_le32(v.si_ctime_nsec), (uint32_t)0);

    /* Size + flags. */
    STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)0);
    STM_ASSERT_EQ(stm_load_le64(v.si_allocated), (uint64_t)0);
    STM_ASSERT_EQ(stm_load_le16(v.si_xattr_count), (uint16_t)0);
    STM_ASSERT_EQ(stm_load_le32(v.si_flags), (uint32_t)0);

    /* Data union — every byte is zero in the inline shape (no inline
     * data written yet). */
    for (size_t i = 0; i < STM_INODE_INLINE_MAX; i++) {
        STM_ASSERT_EQ(v.si_data.inline_data[i], (uint8_t)0);
    }

    /* Reserved. */
    for (size_t i = 0; i < sizeof v.si_reserved; i++) {
        STM_ASSERT_EQ(v.si_reserved[i], (uint8_t)0);
    }

    inode_test_idx_close(idx);
}

STM_TEST(inode_struct_size_is_256_bytes) {
    /* Compile-time _Static_assert in the header already enforces this;
     * the runtime check pins it as a regression test if the static
     * assertion is ever weakened. */
    STM_ASSERT_EQ(sizeof(struct stm_inode_value), (size_t)256);
    STM_ASSERT_EQ(sizeof(struct stm_inode_value), (size_t)STM_INODE_SIZE_BYTES);
}

/* P8-POSIX-3: stm_inode_link / stm_inode_unlink with cascade-free. */
STM_TEST(inode_p3_link_increments_nlink) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), (uint32_t)1);

    STM_ASSERT_OK(stm_inode_link(idx, 1, ino));
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), (uint32_t)2);

    STM_ASSERT_OK(stm_inode_link(idx, 1, ino));
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), (uint32_t)3);

    inode_test_idx_close(idx);
}

STM_TEST(inode_p3_unlink_cascade_freed_only_at_zero) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_OK(stm_inode_link(idx, 1, ino));    /* nlink=2 */
    STM_ASSERT_OK(stm_inode_link(idx, 1, ino));    /* nlink=3 */

    bool freed = true;
    STM_ASSERT_OK(stm_inode_unlink(idx, 1, ino, &freed));
    STM_ASSERT_EQ(freed, false);     /* nlink=2 after */

    STM_ASSERT_OK(stm_inode_unlink(idx, 1, ino, &freed));
    STM_ASSERT_EQ(freed, false);     /* nlink=1 after */

    STM_ASSERT_OK(stm_inode_unlink(idx, 1, ino, &freed));
    STM_ASSERT_EQ(freed, true);      /* nlink=0 → cascade */

    /* Post-cascade: lookup returns ENOENT (FREED). */
    struct stm_inode_value v = {0};
    STM_ASSERT_ERR(stm_inode_lookup(idx, 1, ino, &v), STM_ENOENT);

    inode_test_idx_close(idx);
}

STM_TEST(inode_p3_link_refuses_freed) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));

    STM_ASSERT_ERR(stm_inode_link(idx, 1, ino), STM_ENOENT);

    inode_test_idx_close(idx);
}

STM_TEST(inode_p3_link_unlink_arg_validation) {
    stm_inode_index *idx = inode_test_idx();
    bool freed = false;
    STM_ASSERT_ERR(stm_inode_link(NULL, 1, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_link(idx, 0, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_link(idx, 1, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_unlink(NULL, 1, 1, &freed), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_unlink(idx, 0, 1, &freed), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_unlink(idx, 1, 0, &freed), STM_EINVAL);
    /* out_freed optional. */
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_OK(stm_inode_unlink(idx, 1, ino, NULL));
    inode_test_idx_close(idx);
}

/* ========================================================================= */
/* P8-POSIX-7a-anon: orphan inode + Materialize.                              */
/* ========================================================================= */

STM_TEST(inode_alloc_anon_starts_orphan_nlink_zero) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_TRUE(ino > 0);

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), 0u);
    STM_ASSERT_TRUE((stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN) != 0);
    /* gen starts at 0 for fresh AllocAnon. */
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), 0u);

    inode_test_idx_close(idx);
}

STM_TEST(inode_materialize_clears_orphan_bumps_nlink) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));

    /* Capture pre-materialize gen — must be preserved
     * (TupleUniqueAllTime). */
    struct stm_inode_value v0 = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v0));
    uint64_t pre_gen = stm_load_le64(v0.si_gen);

    STM_ASSERT_OK(stm_inode_materialize(idx, 1, ino));

    struct stm_inode_value v1 = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v1));
    STM_ASSERT_EQ(stm_load_le32(v1.si_nlink), 1u);
    STM_ASSERT_EQ(stm_load_le32(v1.si_flags) & STM_INO_FLAG_ORPHAN, 0u);
    STM_ASSERT_EQ(stm_load_le64(v1.si_gen), pre_gen);

    inode_test_idx_close(idx);
}

STM_TEST(inode_materialize_refuses_non_orphan) {
    stm_inode_index *idx = inode_test_idx();

    /* Linked inode (not orphan) → materialize refused. */
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_ERR(stm_inode_materialize(idx, 1, ino), STM_EINVAL);

    /* Non-existent ino → ENOENT. */
    STM_ASSERT_ERR(stm_inode_materialize(idx, 1, 99999u), STM_ENOENT);

    /* FREED ino → ENOENT. */
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_ERR(stm_inode_materialize(idx, 1, ino), STM_ENOENT);

    /* Arg validation. */
    uint64_t ino2 = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino2));
    STM_ASSERT_ERR(stm_inode_materialize(NULL, 1, ino2), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_materialize(idx, 0, ino2), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_materialize(idx, 1, 0), STM_EINVAL);

    inode_test_idx_close(idx);
}

STM_TEST(inode_link_refuses_orphan) {
    /* Direct stm_inode_link on an orphan must refuse —
     * the materialize path is the only legal way to bump
     * nlink 0→1 on an orphan. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));

    STM_ASSERT_ERR(stm_inode_link(idx, 1, ino), STM_EINVAL);
    /* State preserved. */
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), 0u);
    STM_ASSERT_TRUE((stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN) != 0);

    inode_test_idx_close(idx);
}

STM_TEST(inode_unlink_refuses_orphan) {
    /* Direct stm_inode_unlink on an orphan must refuse —
     * caller must use stm_inode_free (via stm_fs_unlink_anon). */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));

    bool freed = false;
    STM_ASSERT_ERR(stm_inode_unlink(idx, 1, ino, &freed), STM_EINVAL);
    STM_ASSERT_EQ(freed, false);

    inode_test_idx_close(idx);
}

STM_TEST(inode_set_refuses_orphan_bit_change) {
    /* stm_inode_set must refuse a candidate that toggles the ORPHAN
     * flag — orphan-state transitions go through alloc_anon /
     * materialize, not through Set. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    /* Non-orphan record. Try setting ORPHAN via Set → refused. */
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    uint32_t flags0 = stm_load_le32(v.si_flags);
    v.si_flags = stm_store_le32(flags0 | STM_INO_FLAG_ORPHAN);
    /* Setting ORPHAN bit + nlink remains 1 → orphan/nlink mismatch
     * also fires the dual rejection (orphan+nlink>0). Either path
     * rejects with STM_EINVAL. */
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &v), STM_EINVAL);

    /* Orphan record. Try clearing ORPHAN via Set → refused. */
    uint64_t ino2 = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino2));
    struct stm_inode_value v2 = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino2, &v2));
    uint32_t flags2 = stm_load_le32(v2.si_flags);
    v2.si_flags = stm_store_le32(flags2 & ~(uint32_t)STM_INO_FLAG_ORPHAN);
    /* Clearing ORPHAN with nlink=0 → ORPHAN-mismatch + nlink=0
     * non-orphan check fires. STM_EINVAL either way. */
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino2, &v2), STM_EINVAL);

    inode_test_idx_close(idx);
}

STM_TEST(inode_set_orphan_with_nlink_nonzero_rejected) {
    /* stm_inode_set must enforce ORPHAN ⇒ nlink=0 (writer-side
     * mirror of decoder's R70 P3-3). A candidate with ORPHAN flag
     * + nlink > 0 violates the dual invariant. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    /* Try ORPHAN + nlink=5. Should refuse. */
    v.si_nlink = stm_store_le32(5u);
    STM_ASSERT_ERR(stm_inode_set(idx, 1, ino, &v), STM_EINVAL);

    inode_test_idx_close(idx);
}

STM_TEST(inode_alloc_anon_after_free_bumps_gen) {
    /* AllocAnon on a previously-FREED slot bumps gen — same
     * TupleUniqueAllTime invariant as regular AllocReused. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino1 = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino1));
    /* Free it. */
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino1));
    /* Alloc anon again — should reuse the slot with bumped gen. */
    uint64_t ino2 = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino2));
    STM_ASSERT_EQ(ino2, ino1);   /* AllocReused returns same ino */

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino2, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), 1u);   /* bumped */
    STM_ASSERT_EQ(stm_load_le32(v.si_nlink), 0u);
    STM_ASSERT_TRUE((stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN) != 0);

    inode_test_idx_close(idx);
}

STM_TEST(inode_alloc_anon_arg_validation) {
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    uint64_t ino = 0;
    STM_ASSERT_ERR(stm_inode_alloc_anon(NULL, 1, 0100644, 0, 0, &ino),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_alloc_anon(idx, 0, 0100644, 0, 0, &ino),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_alloc_anon(idx, 1, 0, 0, 0, &ino),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, NULL),
                   STM_EINVAL);

    stm_inode_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Per-inode locks — P9.5-PARALLEL-3 impl-1.                          */
/*                                                                     */
/* Single-threaded tests on the pin/unpin surface. Cross-thread        */
/* concurrency (two writers + disjoint inodes proceed in parallel; same*/
/* inode serializes) is exercised by test_compound_ops_concurrent.c.   */
/* ------------------------------------------------------------------ */

STM_TEST(inode_pin_roundtrip) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    stm_inode_handle *h = NULL;
    STM_ASSERT_OK(stm_inode_pin(idx, 1, ino, &h));
    STM_ASSERT_TRUE(h != NULL);
    stm_inode_unpin(idx, h);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_missing_returns_enoent) {
    stm_inode_index *idx = inode_test_idx();

    stm_inode_handle *h = NULL;
    STM_ASSERT_ERR(stm_inode_pin(idx, 1, 42, &h), STM_ENOENT);
    STM_ASSERT_TRUE(h == NULL);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_freed_returns_enoent) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));

    stm_inode_handle *h = NULL;
    STM_ASSERT_ERR(stm_inode_pin(idx, 1, ino, &h), STM_ENOENT);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_arg_validation) {
    /* Arg-invalid pins refuse before the engine is reached. */
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    stm_inode_handle *h = NULL;
    /* NULL idx. */
    STM_ASSERT_ERR(stm_inode_pin(NULL, 1, 1, &h), STM_EINVAL);
    /* NULL out_handle. */
    STM_ASSERT_ERR(stm_inode_pin(idx, 1, 1, NULL), STM_EINVAL);
    /* dataset_id == 0 reserved. */
    STM_ASSERT_ERR(stm_inode_pin(idx, 0, 1, &h), STM_EINVAL);
    /* ino == 0 reserved. */
    STM_ASSERT_ERR(stm_inode_pin(idx, 1, 0, &h), STM_EINVAL);

    /* unpin is NULL-safe (no abort). */
    stm_inode_unpin(idx, NULL);
    stm_inode_unpin(NULL, NULL);

    stm_inode_index_close(idx);
}

STM_TEST(inode_pin_disjoint_inodes_independent) {
    /* Two different inodes can be pinned by the same thread without
     * deadlock — the per-inode locks are independent. (A single-thread
     * smoke test for the spec's WriterAtomicPerInode invariant: at most
     * one writer per inode; different inodes are different writers'
     * domains.) */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino1 = 0, ino2 = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino1));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino2));
    STM_ASSERT_TRUE(ino1 != ino2);

    stm_inode_handle *h1 = NULL, *h2 = NULL;
    STM_ASSERT_OK(stm_inode_pin(idx, 1, ino1, &h1));
    STM_ASSERT_OK(stm_inode_pin(idx, 1, ino2, &h2));
    stm_inode_unpin(idx, h2);
    stm_inode_unpin(idx, h1);

    /* Re-pin in opposite order — fresh slot allocs after release. */
    STM_ASSERT_OK(stm_inode_pin(idx, 1, ino2, &h2));
    STM_ASSERT_OK(stm_inode_pin(idx, 1, ino1, &h1));
    stm_inode_unpin(idx, h1);
    stm_inode_unpin(idx, h2);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_per_dataset_isolated) {
    /* The lock key is (dataset_id, ino). Different datasets with the
     * same ino are distinct lock slots; pinning both in the same thread
     * proves they don't collide on the bucket. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino_ds1 = 0, ino_ds2 = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino_ds1));
    STM_ASSERT_OK(stm_inode_alloc(idx, 2, 0100644, 0, 0, &ino_ds2));
    STM_ASSERT_EQ(ino_ds1, ino_ds2);   /* both freshly = 1 per dataset */

    stm_inode_handle *h1 = NULL, *h2 = NULL;
    STM_ASSERT_OK(stm_inode_pin(idx, 1, ino_ds1, &h1));
    STM_ASSERT_OK(stm_inode_pin(idx, 2, ino_ds2, &h2));
    stm_inode_unpin(idx, h1);
    stm_inode_unpin(idx, h2);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_slot_reused_after_unpin) {
    /* After unpin drops refcount to 0, the slot is freed. A subsequent
     * pin on the same (ds, ino) gets a FRESH slot. We can't observe
     * the slot pointer directly, but we can verify the lifecycle
     * produces no leaks (close runs the drain). */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    for (int i = 0; i < 8; i++) {
        stm_inode_handle *h = NULL;
        STM_ASSERT_OK(stm_inode_pin(idx, 1, ino, &h));
        stm_inode_unpin(idx, h);
    }

    inode_test_idx_close(idx);
}

/* stm_inode_pin_try takes a free lock and refuses a held one, in either
 * mode, without waiting and without keeping the slot. */
typedef struct {
    stm_inode_index *idx;
    uint64_t         ino;
    bool             shared;
    pthread_mutex_t  mu;
    pthread_cond_t   cv;
    bool             held, release;
} pin_try_holder;

static void *pin_try_holder_run(void *arg)
{
    pin_try_holder *h = arg;
    stm_inode_handle *ih = NULL;
    stm_status s = h->shared ? stm_inode_pin_shared(h->idx, 1, h->ino, &ih)
                             : stm_inode_pin(h->idx, 1, h->ino, &ih);
    pthread_mutex_lock(&h->mu);
    h->held = (s == STM_OK);
    pthread_cond_broadcast(&h->cv);
    while (!h->release) pthread_cond_wait(&h->cv, &h->mu);
    pthread_mutex_unlock(&h->mu);
    if (s == STM_OK) stm_inode_unpin(h->idx, ih);
    return NULL;
}

static void pin_try_against_holder(stm_inode_index *idx, uint64_t ino,
                                   bool shared)
{
    pin_try_holder h = { .idx = idx, .ino = ino, .shared = shared };
    alarm(30);     /* a try that waits never returns */
    pthread_mutex_init(&h.mu, NULL);
    pthread_cond_init(&h.cv, NULL);
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, pin_try_holder_run, &h), 0);
    pthread_mutex_lock(&h.mu);
    while (!h.held) pthread_cond_wait(&h.cv, &h.mu);
    pthread_mutex_unlock(&h.mu);

    stm_inode_handle *t = NULL;
    STM_ASSERT_ERR(stm_inode_pin_try(idx, 1, ino, &t), STM_EBUSY);
    STM_ASSERT_TRUE(t == NULL);

    pthread_mutex_lock(&h.mu);
    h.release = true;
    pthread_cond_broadcast(&h.cv);
    pthread_mutex_unlock(&h.mu);
    pthread_join(th, NULL);
    pthread_cond_destroy(&h.cv);
    pthread_mutex_destroy(&h.mu);

    alarm(0);
    STM_ASSERT_OK(stm_inode_pin_try(idx, 1, ino, &t));
    STM_ASSERT_TRUE(t != NULL);
    stm_inode_unpin(idx, t);
}

STM_TEST(inode_pin_try_refuses_a_held_lock_without_waiting) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    pin_try_against_holder(idx, ino, false);
    pin_try_against_holder(idx, ino, true);

    /* Its other refusals are stm_inode_pin's. */
    stm_inode_handle *t = NULL;
    STM_ASSERT_ERR(stm_inode_pin_try(idx, 1, 42, &t), STM_ENOENT);
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_ERR(stm_inode_pin_try(idx, 1, ino, &t), STM_ENOENT);
    STM_ASSERT_ERR(stm_inode_pin_try(idx, 0, ino, &t), STM_EINVAL);
    STM_ASSERT_TRUE(t == NULL);

    inode_test_idx_close(idx);
}

/* ── pin_many unit tests (R134 P2-2 close) ─────────────────────────── */

STM_TEST(inode_pin_many_arg_validation) {
    /* Every case here refuses (STM_EINVAL) before any real pin, so a
     * bare index is sufficient. */
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);

    struct stm_inode_pin_request reqs[1] = { { 1u, 1u } };
    stm_inode_handle *outs[1] = { NULL };

    /* NULL idx. */
    STM_ASSERT_ERR(stm_inode_pin_many(NULL, reqs, 1, outs), STM_EINVAL);
    /* NULL requests. */
    STM_ASSERT_ERR(stm_inode_pin_many(idx, NULL, 1, outs), STM_EINVAL);
    /* NULL out_handles. */
    STM_ASSERT_ERR(stm_inode_pin_many(idx, reqs, 1, NULL), STM_EINVAL);
    /* n == 0. */
    STM_ASSERT_ERR(stm_inode_pin_many(idx, reqs, 0, outs), STM_EINVAL);
    /* n > STM_INODE_PIN_MANY_MAX. */
    struct stm_inode_pin_request big[STM_INODE_PIN_MANY_MAX + 1u];
    for (size_t i = 0; i <= STM_INODE_PIN_MANY_MAX; i++) {
        big[i].dataset_id = 1u;
        big[i].ino = i + 1u;
    }
    stm_inode_handle *big_outs[STM_INODE_PIN_MANY_MAX + 1u] = { NULL };
    STM_ASSERT_ERR(stm_inode_pin_many(idx, big, STM_INODE_PIN_MANY_MAX + 1u,
                                          big_outs), STM_EINVAL);

    /* Zero ds in first slot. */
    reqs[0].dataset_id = 0u; reqs[0].ino = 1u;
    STM_ASSERT_ERR(stm_inode_pin_many(idx, reqs, 1, outs), STM_EINVAL);
    /* Zero ino in first slot. */
    reqs[0].dataset_id = 1u; reqs[0].ino = 0u;
    STM_ASSERT_ERR(stm_inode_pin_many(idx, reqs, 1, outs), STM_EINVAL);

    /* Zero ino in a middle slot — must fail; per-slot check runs across all
     * requests. */
    struct stm_inode_pin_request mid[3] = {
        { 1u, 1u }, { 1u, 0u }, { 1u, 3u }
    };
    stm_inode_handle *mid_outs[3] = { NULL };
    STM_ASSERT_ERR(stm_inode_pin_many(idx, mid, 3, mid_outs), STM_EINVAL);
    STM_ASSERT_TRUE(mid_outs[0] == NULL);
    STM_ASSERT_TRUE(mid_outs[2] == NULL);

    stm_inode_index_close(idx);
}

STM_TEST(inode_pin_many_duplicate_refused) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino_a = 0, ino_b = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino_a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino_b));

    /* Two identical requests — refused upfront with STM_EINVAL. */
    struct stm_inode_pin_request reqs[2] = {
        { 1u, ino_a }, { 1u, ino_a }
    };
    stm_inode_handle *outs[2] = { NULL, NULL };
    STM_ASSERT_ERR(stm_inode_pin_many(idx, reqs, 2, outs), STM_EINVAL);
    STM_ASSERT_TRUE(outs[0] == NULL);
    STM_ASSERT_TRUE(outs[1] == NULL);

    /* Duplicate detection survives non-adjacent caller order: after sort,
     * adjacent-equal scan catches it. */
    struct stm_inode_pin_request reqs2[3] = {
        { 1u, ino_a }, { 1u, ino_b }, { 1u, ino_a }
    };
    stm_inode_handle *outs2[3] = { NULL, NULL, NULL };
    STM_ASSERT_ERR(stm_inode_pin_many(idx, reqs2, 3, outs2), STM_EINVAL);
    STM_ASSERT_TRUE(outs2[0] == NULL);
    STM_ASSERT_TRUE(outs2[1] == NULL);
    STM_ASSERT_TRUE(outs2[2] == NULL);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_many_roundtrip_n1) {
    /* N=1 — pin_many degenerates to a single pin. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));

    struct stm_inode_pin_request reqs[1] = { { 1u, ino } };
    stm_inode_handle *outs[1] = { NULL };
    STM_ASSERT_OK(stm_inode_pin_many(idx, reqs, 1, outs));
    STM_ASSERT_TRUE(outs[0] != NULL);
    stm_inode_unpin(idx, outs[0]);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_many_roundtrip_n4_reverse_caller_order) {
    /* N=4 — pass in REVERSE-ino caller order; verify handles are mapped
     * back to caller slots (not sort slots). */
    stm_inode_index *idx = inode_test_idx();

    uint64_t inos[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &inos[i]));
    }
    /* Allocator gives monotonically increasing inos; pass them
     * REVERSED so sort must permute. */
    struct stm_inode_pin_request reqs[4] = {
        { 1u, inos[3] },
        { 1u, inos[2] },
        { 1u, inos[1] },
        { 1u, inos[0] }
    };
    stm_inode_handle *outs[4] = { NULL };
    STM_ASSERT_OK(stm_inode_pin_many(idx, reqs, 4, outs));
    for (int i = 0; i < 4; i++) {
        STM_ASSERT_TRUE(outs[i] != NULL);
    }
    /* Handles must distinct (each pin acquired a different slot). */
    for (int i = 0; i < 4; i++) {
        for (int j = i + 1; j < 4; j++) {
            STM_ASSERT_TRUE(outs[i] != outs[j]);
        }
    }
    for (int i = 0; i < 4; i++) {
        stm_inode_unpin(idx, outs[i]);
    }

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_many_roundtrip_n16) {
    /* N=16 — full capacity; sort + pin all + unpin all without leak. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t inos[STM_INODE_PIN_MANY_MAX] = { 0 };
    for (size_t i = 0; i < STM_INODE_PIN_MANY_MAX; i++) {
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &inos[i]));
    }
    /* Caller order: alternate high/low (zigzag) so sort is non-trivial. */
    struct stm_inode_pin_request reqs[STM_INODE_PIN_MANY_MAX];
    for (size_t i = 0; i < STM_INODE_PIN_MANY_MAX; i++) {
        size_t pick = (i % 2u == 0u) ? (i / 2u)
                                     : (STM_INODE_PIN_MANY_MAX - 1u - (i / 2u));
        reqs[i].dataset_id = 1u;
        reqs[i].ino = inos[pick];
    }
    stm_inode_handle *outs[STM_INODE_PIN_MANY_MAX] = { NULL };
    STM_ASSERT_OK(stm_inode_pin_many(idx, reqs, STM_INODE_PIN_MANY_MAX, outs));
    for (size_t i = 0; i < STM_INODE_PIN_MANY_MAX; i++) {
        STM_ASSERT_TRUE(outs[i] != NULL);
    }
    for (size_t i = 0; i < STM_INODE_PIN_MANY_MAX; i++) {
        stm_inode_unpin(idx, outs[i]);
    }

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_many_rollback_on_missing) {
    /* Request 4 inodes; mid-list one doesn't exist. pin_many must release
     * any pins acquired before the failure point. We verify the rollback
     * by re-pinning the surviving inos individually — which would fail
     * (or hang on the ERRORCHECK mutex's double-lock) if pin_many had
     * left them locked from this thread. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t inos[3] = { 0 };
    for (int i = 0; i < 3; i++) {
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &inos[i]));
    }
    uint64_t bogus = 99999u;  /* never allocated */

    /* Mix the bogus ino in the middle so two pre-pins succeed before
     * failure. */
    struct stm_inode_pin_request reqs[4] = {
        { 1u, inos[0] },
        { 1u, inos[1] },
        { 1u, bogus },
        { 1u, inos[2] }
    };
    stm_inode_handle *outs[4] = { NULL };
    STM_ASSERT_ERR(stm_inode_pin_many(idx, reqs, 4, outs), STM_ENOENT);
    /* Per docstring, all outputs NULL on non-OK return. */
    for (int i = 0; i < 4; i++) {
        STM_ASSERT_TRUE(outs[i] == NULL);
    }

    /* Surviving inos must be unpinned. If pin_many had failed to roll
     * back, the next pin would either deadlock (ERRORCHECK abort) or
     * see a non-zero refcount. We re-pin individually to verify clean
     * state. */
    stm_inode_handle *h0 = NULL, *h1 = NULL, *h2 = NULL;
    STM_ASSERT_OK(stm_inode_pin(idx, 1, inos[0], &h0));
    STM_ASSERT_OK(stm_inode_pin(idx, 1, inos[1], &h1));
    STM_ASSERT_OK(stm_inode_pin(idx, 1, inos[2], &h2));
    stm_inode_unpin(idx, h2);
    stm_inode_unpin(idx, h1);
    stm_inode_unpin(idx, h0);

    inode_test_idx_close(idx);
}

STM_TEST(inode_pin_many_cross_dataset) {
    /* pin_many supports cross-dataset pins (dataset_id varies across
     * requests). Verify the sort key is (ds, ino) lex order: ds=1, ino=5
     * sorts BEFORE ds=2, ino=1. */
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino_ds1 = 0, ino_ds2 = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino_ds1));
    STM_ASSERT_OK(stm_inode_alloc(idx, 2, 0100644, 0, 0, &ino_ds2));

    /* Caller order: ds=2 first, then ds=1 — sort must invert. */
    struct stm_inode_pin_request reqs[2] = {
        { 2u, ino_ds2 },
        { 1u, ino_ds1 }
    };
    stm_inode_handle *outs[2] = { NULL };
    STM_ASSERT_OK(stm_inode_pin_many(idx, reqs, 2, outs));
    STM_ASSERT_TRUE(outs[0] != NULL);
    STM_ASSERT_TRUE(outs[1] != NULL);
    STM_ASSERT_TRUE(outs[0] != outs[1]);
    stm_inode_unpin(idx, outs[0]);
    stm_inode_unpin(idx, outs[1]);

    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* 9.7-impl-1c-ii: per-dataset engine routing.                          */
/* ------------------------------------------------------------------ */

/* The D1 invariant from the inode side: allocations on dataset A and
 * dataset B land in DISTINCT btree_engine handles. Verifies the
 * cutover wired keys via the per-dataset engine and not via a
 * pool-global engine that would otherwise alias.
 *
 * The test inserts records via stm_inode_alloc (which routes through
 * the attached ds_idx) for dataset 1 and dataset 2, then verifies the
 * engine returned by stm_dataset_index_get_engine for each dataset is
 * a different handle. Cross-dataset lookups via the inode index AT
 * the SAME ino value succeed independently — each dataset has its own
 * keyspace under the engine. */
STM_TEST(inode_routes_via_dataset_engine) {
    stm_inode_index *idx = inode_test_idx();

    /* Allocate one inode in dataset 1 and one in dataset 2; both
     * receive ino=1 because next_ino is per-dataset. */
    uint64_t a = 0, b = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 100, 100, &a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 2, 0100644, 200, 200, &b));
    STM_ASSERT_EQ(a, (uint64_t)1);
    STM_ASSERT_EQ(b, (uint64_t)1);

    /* Distinct engines per dataset. */
    stm_btree_engine *eng_a = NULL;
    stm_btree_engine *eng_b = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(g_fx_ds_idx, 1, &eng_a));
    STM_ASSERT_OK(stm_dataset_index_get_engine(g_fx_ds_idx, 2, &eng_b));
    STM_ASSERT_TRUE(eng_a != NULL);
    STM_ASSERT_TRUE(eng_b != NULL);
    STM_ASSERT_TRUE(eng_a != eng_b);

    /* Lookups at the same ino across datasets see DIFFERENT values
     * (uid 100 vs 200) — confirming no key collision across engines. */
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, a, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_uid), (uint32_t)100);
    STM_ASSERT_OK(stm_inode_lookup(idx, 2, b, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_uid), (uint32_t)200);

    inode_test_idx_close(idx);
}

/* Attaching twice is refused — the borrow is one-time. */
STM_TEST(inode_attach_dataset_index_refuses_rebind) {
    inp_make_tmp("attach");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    inp_open_fresh(&d, &b);

    stm_dataset_index *ds = NULL;
    STM_ASSERT_OK(stm_dataset_index_create(0, &ds));
    STM_ASSERT_OK(stm_dataset_index_set_storage(ds, d, b));
    STM_ASSERT_OK(stm_dataset_index_set_crypt_ctx(ds, INP_KEY,
                                                    INP_POOL_UUID,
                                                    INP_DEVICE_UUID));

    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_inode_index_attach_dataset_index(idx, ds));
    STM_ASSERT_ERR(stm_inode_index_attach_dataset_index(idx, ds), STM_EINVAL);

    stm_inode_index_close(idx);
    stm_dataset_index_close(ds);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(inp_tmp_path);
}

/* Attach with NULL args refused. */
STM_TEST(inode_attach_dataset_index_null_args) {
    stm_inode_index *idx = stm_inode_index_create();
    STM_ASSERT_ERR(stm_inode_index_attach_dataset_index(NULL, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_index_attach_dataset_index(idx,  NULL),
                   STM_EINVAL);
    /* idx-NULL + ds-non-NULL also refuses; build a throwaway ds to
     * exercise it without needing storage. */
    stm_dataset_index *ds = NULL;
    STM_ASSERT_OK(stm_dataset_index_create(0, &ds));
    STM_ASSERT_ERR(stm_inode_index_attach_dataset_index(NULL, ds),
                   STM_EINVAL);
    stm_dataset_index_close(ds);
    stm_inode_index_close(idx);
}

/* Op on an inode index with no attach refused. */
STM_TEST(inode_op_without_attach_refused) {
    stm_inode_index *idx = stm_inode_index_create();
    uint64_t ino = 0;
    STM_ASSERT_ERR(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino), STM_EINVAL);
    stm_inode_index_close(idx);
}

/* ── CF-2d: the injected seal (the deterministic EBUSY legs) ───────── */

/* Locked legs the blocking forms have started since leg_count_arm(). */
static atomic_int g_legs;

static void leg_count_hook(stm_btree_engine *eng, void *arg)
{
    (void)eng; (void)arg;
    atomic_fetch_add(&g_legs, 1);
}

static void leg_count_arm(void)
{
    atomic_store(&g_legs, 0);
    stm_btree_engine_set_locked_leg_hook_for_test(leg_count_hook, NULL);
}

static int leg_count_disarm(void)
{
    stm_btree_engine_set_locked_leg_hook_for_test(NULL, NULL);
    return atomic_load(&g_legs);
}

/* The PUT funnel lands an op whose wait-free try meets an injected seal:
 * arm N=0 so in_engine_put's FIRST insert_concurrent returns EBUSY; the
 * blocking form runs it again under serial_mu and it lands. The knob's -1
 * post-state proves the injection fired (a vacuous run leaves it at 0);
 * one locked leg, not one per op, shows the wait-free try came first. */
STM_TEST(inode_cf2d_put_funnel_lands_an_injected_seal) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t a = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, a, &v));
    /* R172 P1-2: a >inline size needs data_kind = EXTENT. */
    v.si_data_kind = STM_DATA_EXTENT;
    v.si_data_len  = 0;
    memset(&v.si_data, 0, sizeof v.si_data);
    v.si_size      = stm_store_le64(4096ULL);

    leg_count_arm();
    atomic_store(&eng_test_busy_countdown, 0);
    STM_ASSERT_OK(stm_inode_set(idx, 1, a, &v));
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_busy_countdown),
                  (long long)-1);
    STM_ASSERT_EQ(leg_count_disarm(), 1);

    struct stm_inode_value back = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, a, &back));
    STM_ASSERT_EQ(stm_load_le64(back.si_size), (uint64_t)4096u);

    inode_test_idx_close(idx);
}

/* -2 fires on EVERY wait-free crossing: the funnel's write lands in its
 * locked leg, which no seal (and so no injection) can reach. */
STM_TEST(inode_cf2d_put_funnel_lands_when_every_wait_free_try_is_busy) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t a = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, a, &v));
    v.si_data_kind = STM_DATA_EXTENT;
    v.si_data_len  = 0;
    memset(&v.si_data, 0, sizeof v.si_data);
    v.si_size      = stm_store_le64(8192ULL);

    leg_count_arm();
    atomic_store(&eng_test_busy_countdown, -2);
    stm_status ss = stm_inode_set(idx, 1, a, &v);
    atomic_store(&eng_test_busy_countdown, -1);
    int legs = leg_count_disarm();
    STM_ASSERT_OK(ss);
    STM_ASSERT_TRUE(legs >= 1);

    struct stm_inode_value back = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, a, &back));
    STM_ASSERT_EQ(stm_load_le64(back.si_size), (uint64_t)8192u);

    inode_test_idx_close(idx);
}

/* The CF-2c find_freed scan meets an injected seal mid-walk: with a
 * FREED slot present, arm N=0 so the scan's FIRST emitted record returns
 * EBUSY; the blocking scan's locked leg resumes after the last key it
 * delivered (none yet), and the alloc still reuses the freed ino. */
STM_TEST(inode_cf2d_freed_scan_resumes_after_an_injected_seal) {
    stm_inode_index *idx = inode_test_idx();
    /* b freed and not retired; c, the anchor, is taken first by point
     * lookup, so b is left to the scan. */

    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &b));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &c));
    STM_ASSERT_OK(stm_inode_free(idx, 1, b));
    STM_ASSERT_OK(stm_inode_free(idx, 1, c));
    uint64_t again = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &again));
    STM_ASSERT_EQ(again, c);

    leg_count_arm();
    atomic_store(&eng_test_busy_countdown, 0);
    uint64_t d = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &d));
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_busy_countdown),
                  (long long)-1);
    STM_ASSERT_EQ(leg_count_disarm(), 1);
    STM_ASSERT_EQ(d, b);                    /* AllocReused survived the leg */

    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* L1/Larder — si_cvers content-version (spec: inode.tla cvers model). */
/* ------------------------------------------------------------------ */

/* A freshly-allocated inode starts at content-version 0 (also the
 * old-pool-compat proof: an old record's zeroed si_reserved region reads
 * si_cvers=0, byte-identical to a fresh inode's carved bytes). */
STM_TEST(inode_cvers_fresh_is_zero) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 3, 0100644, 0, 0, &ino));
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 3, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_cvers), (uint32_t)0);

    inode_test_idx_close(idx);
}

/* Every real (field-changing) stm_inode_set bumps si_cvers by one. The
 * caller-provided si_cvers is IGNORED — the write path owns it. */
STM_TEST(inode_cvers_set_bumps_on_real_write) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 4, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 4, ino, &v));
    v.si_mode  = stm_store_le32(0100600);   /* a real change */
    v.si_cvers = stm_store_le32(999);        /* caller's value must be ignored */
    STM_ASSERT_OK(stm_inode_set(idx, 4, ino, &v));
    STM_ASSERT_OK(stm_inode_lookup(idx, 4, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_cvers), (uint32_t)1);

    v.si_mode = stm_store_le32(0100640);     /* another real change */
    STM_ASSERT_OK(stm_inode_set(idx, 4, ino, &v));
    STM_ASSERT_OK(stm_inode_lookup(idx, 4, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_cvers), (uint32_t)2);

    inode_test_idx_close(idx);
}

/* A no-op stm_inode_set (byte-identical record) is elided and does NOT
 * bump si_cvers — the close-to-open coherence must not churn on re-persist. */
STM_TEST(inode_cvers_set_noop_does_not_bump) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 5, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 5, ino, &v));   /* cvers 0 */
    STM_ASSERT_OK(stm_inode_set(idx, 5, ino, &v));      /* identical -> elided */
    STM_ASSERT_OK(stm_inode_lookup(idx, 5, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_cvers), (uint32_t)0);

    inode_test_idx_close(idx);
}

/* Decoupling: a content write bumps si_cvers but leaves si_gen unchanged
 * (else a live 9P fid would ESTALE on the writer's own write). */
STM_TEST(inode_cvers_gen_unchanged_by_content_write) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 6, 0100644, 0, 0, &ino));

    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 6, ino, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)0);
    v.si_mode = stm_store_le32(0100600);
    STM_ASSERT_OK(stm_inode_set(idx, 6, ino, &v));
    STM_ASSERT_OK(stm_inode_lookup(idx, 6, ino, &v));
    STM_ASSERT_EQ(stm_load_le32(v.si_cvers), (uint32_t)1);   /* content bumped */
    STM_ASSERT_EQ(stm_load_le64(v.si_gen),   (uint64_t)0);   /* lifecycle NOT */

    inode_test_idx_close(idx);
}

/* Monotonic across ino reuse (the guest-cache collision guard): a reused
 * ino's cvers strictly exceeds the prior incarnation's final cvers, so no
 * (qid.path, qid.version) pair a guest cached for the prior file can alias
 * the reused one. si_gen also bumps (the independent lifecycle axis). */
STM_TEST(inode_cvers_reuse_is_monotonic) {
    stm_inode_index *idx = inode_test_idx();

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 8, 0100644, 0, 0, &ino));

    /* Bump the prior incarnation's cvers to 2. */
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 8, ino, &v));
    v.si_mode = stm_store_le32(0100600);
    STM_ASSERT_OK(stm_inode_set(idx, 8, ino, &v));      /* cvers 1 */
    STM_ASSERT_OK(stm_inode_lookup(idx, 8, ino, &v));
    v.si_mode = stm_store_le32(0100640);
    STM_ASSERT_OK(stm_inode_set(idx, 8, ino, &v));      /* cvers 2 */

    STM_ASSERT_OK(stm_inode_free(idx, 8, ino));

    uint64_t reused = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 8, 0100644, 0, 0, &reused));
    STM_ASSERT_EQ(reused, ino);                         /* the ino was recycled */

    struct stm_inode_value r = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 8, reused, &r));
    STM_ASSERT_EQ(stm_load_le32(r.si_cvers), (uint32_t)3);  /* prior 2 + 1 */
    STM_ASSERT_EQ(stm_load_le64(r.si_gen),   (uint64_t)1);  /* gen bumped too */

    inode_test_idx_close(idx);
}

/* The rollback floors hold at the reuse itself, before any stm_inode_set:
 * a reuse after stm_inode_dsstate_raise_floors starts past the largest gen
 * and cvers the scanned tree held, not at its own prior + 1. */
STM_TEST(inode_reuse_after_raise_floors_starts_past_both_floors) {
    stm_inode_index *idx = inode_test_idx();

    /* Each reuse here is of the anchor, the dataset's highest record
     * (vote 186): a cycles while it is the highest, then b, made after
     * it, is freed as the highest and reused. */
    uint64_t b = 0, a = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 4, 0100644, 0, 0, &a));
    for (int i = 0; i < 3; i++) {                       /* a: gen 3, cvers 3 */
        uint64_t again = 0;
        STM_ASSERT_OK(stm_inode_free(idx, 4, a));
        STM_ASSERT_OK(stm_inode_alloc(idx, 4, 0100644, 0, 0, &again));
        STM_ASSERT_EQ(again, a);
    }
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 4, a, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)3);
    for (int m = 0; m < 4; m++) {                       /* a: cvers 7 */
        v.si_mode = stm_store_le32((m & 1) ? 0100640u : 0100600u);
        STM_ASSERT_OK(stm_inode_set(idx, 4, a, &v));
        STM_ASSERT_OK(stm_inode_lookup(idx, 4, a, &v));
    }
    uint32_t a_cvers = stm_load_le32(v.si_cvers);
    STM_ASSERT_EQ(a_cvers, (uint32_t)7);
    STM_ASSERT_OK(stm_inode_alloc(idx, 4, 0100644, 0, 0, &b));
    STM_ASSERT_OK(stm_inode_free(idx, 4, b));           /* FREED, gen 0, cvers 0 */
    STM_ASSERT_OK(stm_inode_dsstate_raise_floors(idx, 4));

    uint64_t r = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 4, 0100644, 0, 0, &r));
    STM_ASSERT_EQ(r, b);
    struct stm_inode_value rv = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 4, r, &rv));
    STM_ASSERT_EQ(stm_load_le64(rv.si_gen), (uint64_t)4);
    STM_ASSERT_EQ(stm_load_le32(rv.si_cvers), a_cvers + 1u);

    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Vote 186 (OPEN-BUGS (bw); inode.tla Retire): a FREED record below   */
/* the dataset's highest is deleted by stm_inode_retire and its ino     */
/* never issued again; the highest stays FREED as the anchor, so the    */
/* next_ino a mount derives stays above every retired ino.              */
/* ------------------------------------------------------------------ */

static void bwi_records(stm_inode_index *idx, size_t want_total,
                        size_t want_freed)
{
    size_t total = 99, freed = 99;
    STM_ASSERT_OK(stm_inode_records_for_test(idx, 1, &total, &freed));
    STM_ASSERT_EQ(total, want_total);
    STM_ASSERT_EQ(freed, want_freed);
}

static void bwi_free_retire(stm_inode_index *idx, uint64_t ino)
{
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_OK(stm_inode_retire(idx, 1, ino));
}

STM_TEST(inode_retire_below_the_highest_record_deletes_it) {
    stm_inode_index *idx = inode_test_idx();
    for (uint64_t i = 1; i <= 10u; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
        STM_ASSERT_EQ(ino, i);
    }
    for (uint64_t i = 1; i <= 9u; i++)
        STM_ASSERT_OK(stm_inode_free(idx, 1, i));
    bwi_records(idx, 10, 9);                /* freed, not yet retired */
    for (uint64_t i = 1; i <= 9u; i++)
        STM_ASSERT_OK(stm_inode_retire(idx, 1, i));
    bwi_records(idx, 1, 0);
    bwi_free_retire(idx, 10u);              /* the highest: the anchor */
    bwi_records(idx, 1, 1);

    for (uint64_t i = 0; i < 20u; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
        STM_ASSERT_EQ(ino, 10u + i);
    }
    bwi_records(idx, 20, 0);
    inode_test_idx_close(idx);
}

STM_TEST(inode_retire_refuses_a_record_that_is_not_freed) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t a = 0, b = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &b));
    STM_ASSERT_ERR(stm_inode_retire(idx, 1, a), STM_ENOENT);
    STM_ASSERT_ERR(stm_inode_retire(idx, 1, 99u), STM_ENOENT);
    STM_ASSERT_ERR(stm_inode_retire(idx, 0, a), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_retire(NULL, 1, a), STM_EINVAL);
    bwi_free_retire(idx, a);
    STM_ASSERT_ERR(stm_inode_retire(idx, 1, a), STM_ENOENT);
    bwi_records(idx, 1, 0);
    inode_test_idx_close(idx);
}

/* The anchor is what keeps a retired ino from coming back after a
 * remount re-derives next_ino from the records left. */
STM_TEST(inode_retired_inos_stay_retired_across_a_remount) {
    stm_inode_index *idx = inode_test_idx();
    for (uint64_t i = 1; i <= 10u; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    }
    for (uint64_t i = 1; i <= 10u; i++)
        bwi_free_retire(idx, i);
    bwi_records(idx, 1, 1);
    stm_inode_dsstate_invalidate(idx, 1);

    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_EQ(ino, (uint64_t)10);
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)1);
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_EQ(ino, (uint64_t)11);

    /* Freed highest first: 11 anchors, then 10 retires below it. */
    bwi_free_retire(idx, 11u);
    bwi_free_retire(idx, 10u);
    bwi_records(idx, 1, 1);
    stm_inode_dsstate_invalidate(idx, 1);
    for (unsigned i = 0; i < 3u; i++) {
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
        STM_ASSERT_TRUE(ino >= 11u);
    }
    inode_test_idx_close(idx);
}

/* The last link's unlink frees the record; a retire then deletes it. */
STM_TEST(inode_unlink_to_zero_links_then_retire_deletes_it) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &a));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &b));
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &c));
    bool freed = false;
    STM_ASSERT_OK(stm_inode_unlink(idx, 1, b, &freed));
    STM_ASSERT_TRUE(freed);
    bwi_records(idx, 3, 1);
    STM_ASSERT_OK(stm_inode_retire(idx, 1, b));
    bwi_records(idx, 2, 0);
    struct stm_inode_value v = {0};
    STM_ASSERT_ERR(stm_inode_lookup(idx, 1, b, &v), STM_ENOENT);
    inode_test_idx_close(idx);
}

/* FREED records left unretired are found by the reuse scan in key
 * order. Keys are le64, so 256 sorts below 1: a cursor kept in numeric
 * order started the scan past 256 and never reused it. */
STM_TEST(inode_unretired_freed_records_are_all_reused) {
    stm_inode_index *idx = inode_test_idx();
    for (uint64_t i = 1; i <= 300u; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    }
    STM_ASSERT_OK(stm_inode_free(idx, 1, 1u));
    STM_ASSERT_OK(stm_inode_free(idx, 1, 256u));
    stm_inode_dsstate_invalidate(idx, 1);
    bwi_records(idx, 300, 2);

    bool got1 = false, got256 = false;
    for (unsigned i = 0; i < 2u; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
        if (ino == 1u) got1 = true;
        if (ino == 256u) got256 = true;
        struct stm_inode_value v = {0};
        STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
        STM_ASSERT_EQ(stm_load_le64(v.si_gen), (uint64_t)1);
    }
    STM_ASSERT_TRUE(got1 && got256);
    uint64_t fresh = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &fresh));
    STM_ASSERT_EQ(fresh, (uint64_t)301);
    bwi_records(idx, 301, 0);
    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Votes 189, 190, 191: 9P's qid.path carries 48 bits of the ino. No   */
/* ino above STM_INODE_INO_MAX is issued, and a FREED                   */
/* reserve sized from the live inodes keeps numbers for reuse.          */
/* ------------------------------------------------------------------ */

static uint64_t bwi_alloc(stm_inode_index *idx)
{
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    return ino;
}

/* Vote 190: retiring does not stop as next_ino nears the bound (a
 * dataset that kept every freed record there walled its pool shut). One
 * below STM_INODE_INO_MAX, a free below the highest is still deleted. */
STM_TEST(inode_retire_keeps_retiring_near_the_ino_bound) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t a = bwi_alloc(idx), b = bwi_alloc(idx);
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(idx, 1,
                                                  STM_INODE_INO_MAX - 1u));
    STM_ASSERT_EQ(bwi_alloc(idx), STM_INODE_INO_MAX - 1u);
    bwi_free_retire(idx, a);
    bwi_records(idx, 2, 0);                         /* a deleted */
    STM_ASSERT_EQ(bwi_alloc(idx), STM_INODE_INO_MAX);
    bwi_free_retire(idx, b);
    bwi_records(idx, 2, 0);                         /* b deleted */
    inode_test_idx_close(idx);
}

/* The last fresh ino is STM_INODE_INO_MAX; past it a create reuses a
 * FREED record or answers STM_ENOSPC, and the refusal changes nothing. */
STM_TEST(inode_no_fresh_ino_past_the_qid_path_range) {
    stm_inode_index *idx = inode_test_idx();
    STM_ASSERT_EQ(STM_INODE_INO_MAX, UINT64_C(0xFFFFFFFFFFFF));
    uint64_t a = bwi_alloc(idx);
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(idx, 1, STM_INODE_INO_MAX));
    uint64_t top = bwi_alloc(idx);
    STM_ASSERT_EQ(top, STM_INODE_INO_MAX);
    uint64_t ino = 77;
    STM_ASSERT_ERR(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino), STM_ENOSPC);
    STM_ASSERT_EQ(ino, (uint64_t)0);
    STM_ASSERT_ERR(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino),
                   STM_ENOSPC);
    bwi_records(idx, 2, 0);
    uint64_t next = 0;
    STM_ASSERT_OK(stm_inode_next_ino(idx, 1, &next));
    STM_ASSERT_EQ(next, STM_INODE_INO_MAX + 1u);

    /* Below 16 live inodes nothing is kept: a is retired, and with no
     * FREED record and no fresh number the create is refused. */
    bwi_free_retire(idx, a);
    bwi_records(idx, 1, 0);
    STM_ASSERT_ERR(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino), STM_ENOSPC);

    bwi_free_retire(idx, top);                      /* the anchor */
    STM_ASSERT_EQ(bwi_alloc(idx), top);
    STM_ASSERT_ERR(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino), STM_ENOSPC);
    inode_test_idx_close(idx);
}

/* A FREED record above STM_INODE_INO_MAX (none is written by Stratum; a
 * damaged or foreign pool) is never reused: not as the anchor, not by the
 * scan. */
STM_TEST(inode_a_freed_record_past_the_bound_is_never_reused) {
    stm_inode_index *idx = inode_test_idx();
    (void)bwi_alloc(idx);
    STM_ASSERT_OK(stm_inode_install_freed_for_test(idx, 1,
                                                   STM_INODE_INO_MAX + 2u, 3u));
    uint64_t ino = 77;
    STM_ASSERT_ERR(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino), STM_ENOSPC);
    STM_ASSERT_OK(stm_inode_install_freed_for_test(idx, 1,
                                                   STM_INODE_INO_MAX + 1u, 3u));
    STM_ASSERT_ERR(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino), STM_ENOSPC);
    bwi_records(idx, 3, 2);
    inode_test_idx_close(idx);
}

/* At the default cap, 40 live inodes keep 40 / 16 = 2 FREED records as
 * frees go below the highest; the rest are deleted. The next two creates
 * take the kept two back, the third is fresh. */
STM_TEST(inode_reserve_keeps_a_share_of_the_live_inodes) {
    stm_inode_index *idx = inode_test_idx();
    for (uint64_t i = 1; i <= 40u; i++) STM_ASSERT_EQ(bwi_alloc(idx), i);
    for (uint64_t i = 1; i <= 10u; i++) bwi_free_retire(idx, i);
    bwi_records(idx, 32, 2);
    STM_ASSERT_EQ(bwi_alloc(idx), (uint64_t)1);
    STM_ASSERT_EQ(bwi_alloc(idx), (uint64_t)2);
    STM_ASSERT_EQ(bwi_alloc(idx), (uint64_t)41);
    bwi_records(idx, 33, 0);
    inode_test_idx_close(idx);
}

/* The cap bounds the reserve however many inodes are live; a cap of 0
 * keeps nothing. */
STM_TEST(inode_reserve_never_outgrows_its_cap) {
    stm_inode_index *idx = inode_test_idx();
    stm_inode_set_freed_reserve_for_test(idx, 3u);
    for (uint64_t i = 1; i <= 200u; i++) STM_ASSERT_EQ(bwi_alloc(idx), i);
    for (uint64_t i = 1; i <= 10u; i++) bwi_free_retire(idx, i);
    bwi_records(idx, 193, 3);
    stm_inode_set_freed_reserve_for_test(idx, 0u);
    bwi_free_retire(idx, 11u);
    bwi_records(idx, 192, 3);                       /* 11 deleted */
    inode_test_idx_close(idx);
}

/* The bound's exact edges: a FREED anchor at STM_INODE_INO_MAX + 1 is
 * never taken, a FREED record at STM_INODE_INO_MAX is (2^32 would share
 * the dataset's .snaps qid.path). */
STM_TEST(inode_the_ino_bound_holds_at_its_exact_edges) {
    stm_inode_index *idx = inode_test_idx();
    (void)bwi_alloc(idx);
    STM_ASSERT_OK(stm_inode_install_freed_for_test(idx, 1,
                                                   STM_INODE_INO_MAX, 3u));
    STM_ASSERT_OK(stm_inode_install_freed_for_test(idx, 1,
                                                   STM_INODE_INO_MAX + 1u, 3u));
    STM_ASSERT_EQ(bwi_alloc(idx), STM_INODE_INO_MAX);
    uint64_t ino = 77;
    STM_ASSERT_ERR(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino), STM_ENOSPC);
    inode_test_idx_close(idx);
}

/* Vote 190: once the dataset holds more FREED records than its share, a
 * record the reserve kept while it was larger is offered as a free's
 * surplus -- never the anchor nor the ino the caller skips, and the one
 * offered last only when no other is left, so one that cannot go does
 * not stop the others and is offered again once it is alone. */
STM_TEST(inode_a_kept_record_is_offered_once_the_share_shrinks) {
    stm_inode_index *idx = inode_test_idx();
    for (uint64_t i = 1; i <= 40u; i++) STM_ASSERT_EQ(bwi_alloc(idx), i);
    bwi_free_retire(idx, 1u);
    bwi_free_retire(idx, 2u);                       /* 38 live: both kept */
    bwi_records(idx, 40, 2);
    uint64_t v = 99, w = 99;
    STM_ASSERT_OK(stm_inode_freed_surplus(idx, 1, 0, &v));
    STM_ASSERT_EQ(v, (uint64_t)0);                  /* within the share */
    for (uint64_t i = 3; i <= 24u; i++) bwi_free_retire(idx, i);
    bwi_records(idx, 18, 2);                        /* 16 live: share 1 */
    STM_ASSERT_OK(stm_inode_freed_surplus(idx, 1, 0, &v));
    STM_ASSERT_TRUE(v == 1u || v == 2u);
    STM_ASSERT_OK(stm_inode_freed_surplus(idx, 1, 0, &w));
    STM_ASSERT_TRUE((w == 1u || w == 2u) && w != v);
    uint64_t x = 99;
    STM_ASSERT_OK(stm_inode_freed_surplus(idx, 1, v, &x));
    STM_ASSERT_EQ(x, w);                /* v skipped: w, alone, again */
    STM_ASSERT_OK(stm_inode_retire(idx, 1, w));
    bwi_records(idx, 17, 1);
    STM_ASSERT_OK(stm_inode_freed_surplus(idx, 1, 0, &x));
    STM_ASSERT_EQ(x, (uint64_t)0);                  /* within it again */
    bwi_free_retire(idx, 40u);                      /* the anchor */
    bwi_records(idx, 17, 2);                        /* 15 live: share 0 */
    STM_ASSERT_OK(stm_inode_freed_surplus(idx, 1, 0, &x));
    STM_ASSERT_EQ(x, v);
    STM_ASSERT_OK(stm_inode_freed_surplus(idx, 1, v, &x));
    STM_ASSERT_EQ(x, (uint64_t)0);                  /* never the anchor */
    inode_test_idx_close(idx);
}

struct bwi_pin_try {
    stm_inode_index *idx;
    uint64_t         ino;
    stm_status       rc;
};

static void *bwi_pin_freed_try_thread(void *arg)
{
    struct bwi_pin_try *p = arg;
    stm_inode_handle *h = NULL;
    p->rc = stm_inode_pin_freed_try(p->idx, 1, p->ino, &h);
    if (p->rc == STM_OK) stm_inode_unpin(p->idx, h);
    return NULL;
}

/* The surplus retire's pin: held on a FREED record only, refused on an
 * allocated one or none, STM_EBUSY to another thread while held (the
 * holder's own retry is the platform's: EDEADLK on macOS); the usual pin
 * refuses a FREED record. */
STM_TEST(inode_pin_freed_try_holds_only_a_freed_record) {
    stm_inode_index *idx = inode_test_idx();
    STM_ASSERT_EQ(bwi_alloc(idx), (uint64_t)1);
    STM_ASSERT_EQ(bwi_alloc(idx), (uint64_t)2);
    STM_ASSERT_OK(stm_inode_free(idx, 1, 1u));
    stm_inode_handle *h = NULL, *h2 = NULL;
    STM_ASSERT_OK(stm_inode_pin_freed_try(idx, 1, 1u, &h));
    struct bwi_pin_try p = { .idx = idx, .ino = 1u, .rc = STM_OK };
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, bwi_pin_freed_try_thread, &p), 0);
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
    STM_ASSERT_ERR(p.rc, STM_EBUSY);
    STM_ASSERT_ERR(stm_inode_pin_freed_try(idx, 1, 2u, &h2), STM_ENOENT);
    STM_ASSERT_ERR(stm_inode_pin_freed_try(idx, 1, 77u, &h2), STM_ENOENT);
    STM_ASSERT_ERR(stm_inode_pin_try(idx, 1, 1u, &h2), STM_ENOENT);
    stm_inode_unpin(idx, h);
    STM_ASSERT_OK(stm_inode_pin_freed_try(idx, 1, 1u, &h));
    stm_inode_unpin(idx, h);
    inode_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* T0.28: open inodes. An orphan is freed only once nobody holds it     */
/* (fid.tla's open model); one nobody frees is listed for the sweep.    */
/* ------------------------------------------------------------------ */

static uint32_t oi_flags(stm_inode_index *idx, uint64_t ino, uint32_t *nlink,
                         uint64_t *gen)
{
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    if (nlink) *nlink = stm_load_le32(v.si_nlink);
    if (gen) *gen = stm_load_le64(v.si_gen);
    return stm_load_le32(v.si_flags);
}

static uint64_t oi_open(stm_inode_index *idx, uint64_t ino)
{
    uint64_t gen = 0;
    (void)oi_flags(idx, ino, NULL, &gen);
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_inode_open_ref(idx, stm_ebr_thread_current(), 1, ino,
                                     gen, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_ino), ino);
    return gen;
}

static bool oi_close(stm_inode_index *idx, uint64_t ino)
{
    return stm_inode_open_unref(idx, stm_ebr_thread_current(), 1, ino);
}

static stm_inode_fate oi_unlink(stm_inode_index *idx, uint64_t ino, bool keep)
{
    stm_inode_fate fate = STM_INODE_FATE_LINKED;
    STM_ASSERT_OK(stm_inode_unlink_open(idx, 1, ino, keep, &fate));
    return fate;
}

/* Whether anybody holds the ino's present incarnation, or, with no record,
 * the first one. */
static bool oi_held(stm_inode_index *idx, uint64_t ino)
{
    struct stm_inode_value v = {0};
    (void)stm_inode_lookup(idx, 1, ino, &v);
    return stm_inode_is_held(idx, 1, ino, stm_load_le64(v.si_gen));
}

static uint64_t oi_anon(stm_inode_index *idx, uint64_t *gen)
{
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_TRUE(stm_inode_anon_gen(idx, 1, ino, gen));
    uint64_t rec = 9;
    (void)oi_flags(idx, ino, NULL, &rec);
    STM_ASSERT_EQ(*gen, rec);
    return ino;
}

/* A free of it, begun and failed just now. */
static void oi_add(stm_inode_index *idx, uint64_t ds, uint64_t ino,
                   uint64_t epoch)
{
    stm_inode_left_add(idx, ds, ino, stm_inode_left_tick(idx), epoch);
}

static uint64_t oi_offer(stm_inode_index *idx, stm_inode_left_sweep *sw)
{
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_left_next(idx, 1, sw, &ino));
    stm_inode_left_settle(idx, sw, STM_INODE_LEFT_PASSED, 0u);
    return ino;
}

/* What a sweep of its own is offered first. */
static uint64_t oi_next(stm_inode_index *idx, bool full)
{
    stm_inode_left_sweep sw = { .full = full };
    return oi_offer(idx, &sw);
}

/* Every hold was let go of, and its slot with it. */
static void oi_down(stm_inode_index *idx)
{
    STM_ASSERT_EQ(stm_inode_handles_for_test(idx), (size_t)0);
    inode_test_idx_close(idx);
}

STM_TEST(inode_unlinked_while_open_stays_until_the_last_close) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t ino = bwi_alloc(idx);
    uint64_t gen = oi_open(idx, ino);
    (void)oi_open(idx, ino);
    STM_ASSERT_TRUE(oi_held(idx, ino));

    STM_ASSERT_EQ(oi_unlink(idx, ino, false), STM_INODE_FATE_ORPHANED);
    uint32_t nlink = 9;
    uint64_t gen2 = 9;
    STM_ASSERT_TRUE(oi_flags(idx, ino, &nlink, &gen2) & STM_INO_FLAG_ORPHAN);
    STM_ASSERT_EQ(nlink, 0u);
    STM_ASSERT_EQ(gen2, gen);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));  /* its last close's to free */

    (void)oi_open(idx, ino);                    /* an orphan opens again */
    STM_ASSERT_FALSE(oi_close(idx, ino));
    STM_ASSERT_FALSE(oi_close(idx, ino));
    STM_ASSERT_ERR(stm_inode_free_orphan(idx, 1, ino, NULL), STM_EBUSY);
    STM_ASSERT_TRUE(oi_flags(idx, ino, NULL, NULL) & STM_INO_FLAG_ORPHAN);
    STM_ASSERT_TRUE(oi_close(idx, ino));
    STM_ASSERT_FALSE(oi_held(idx, ino));
    STM_ASSERT_FALSE(oi_close(idx, ino));       /* no open left to end */
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, NULL));

    struct stm_inode_value v = {0};
    STM_ASSERT_ERR(stm_inode_lookup(idx, 1, ino, &v), STM_ENOENT);
    STM_ASSERT_ERR(stm_inode_free_orphan(idx, 1, ino, NULL), STM_ENOENT);
    oi_down(idx);
}

STM_TEST(inode_unlink_open_answers_each_fate) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t a = bwi_alloc(idx), b = bwi_alloc(idx), c = bwi_alloc(idx);
    uint32_t nlink = 0;

    STM_ASSERT_OK(stm_inode_link(idx, 1, a));
    (void)oi_open(idx, a);
    STM_ASSERT_EQ(oi_unlink(idx, a, false), STM_INODE_FATE_LINKED);
    STM_ASSERT_EQ(oi_flags(idx, a, &nlink, NULL) & STM_INO_FLAG_ORPHAN, 0u);
    STM_ASSERT_EQ(nlink, 1u);
    STM_ASSERT_EQ(oi_unlink(idx, a, true), STM_INODE_FATE_ORPHANED);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));          /* somebody holds it */

    STM_ASSERT_EQ(oi_unlink(idx, b, false), STM_INODE_FATE_FREED);

    /* The caller took no free's claims, and nobody holds it any more. */
    STM_ASSERT_EQ(oi_unlink(idx, c, true), STM_INODE_FATE_ORPHANED);
    STM_ASSERT_TRUE(stm_inode_left_any(idx));
    STM_ASSERT_EQ(oi_next(idx, false), c);
    STM_ASSERT_EQ(oi_next(idx, false), (uint64_t)0);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));

    stm_inode_fate f = STM_INODE_FATE_FREED;
    STM_ASSERT_ERR(stm_inode_unlink_open(idx, 1, c, false, &f), STM_EINVAL);
    STM_ASSERT_EQ(f, STM_INODE_FATE_LINKED);
    STM_ASSERT_ERR(stm_inode_unlink_open(idx, 1, b, false, &f), STM_ENOENT);
    STM_ASSERT_ERR(stm_inode_unlink_open(idx, 1, a, false, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_inode_free_orphan(idx, 1, bwi_alloc(idx), NULL),
                   STM_EINVAL);
    STM_ASSERT_TRUE(oi_close(idx, a));
    oi_down(idx);
}

STM_TEST(inode_open_ref_refuses_and_then_holds_nothing) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t ino = bwi_alloc(idx);
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    struct stm_inode_value v = {0};
    for (int locked = 0; locked < 2; locked++) {
#define OI_TRY(ino_, gen_) \
    (locked ? stm_inode_open_ref_locked(idx, 1, (ino_), (gen_), &v) \
            : stm_inode_open_ref(idx, ebr, 1, (ino_), (gen_), &v))
        STM_ASSERT_ERR(OI_TRY(ino, 7u), STM_ESTALE);
        STM_ASSERT_ERR(OI_TRY(777u, 0u), STM_ENOENT);
        STM_ASSERT_ERR(OI_TRY(0u, 0u), STM_EINVAL);
        STM_ASSERT_FALSE(oi_held(idx, ino));
        STM_ASSERT_OK(OI_TRY(ino, 0u));
        STM_ASSERT_TRUE(oi_held(idx, ino));
        STM_ASSERT_FALSE(oi_close(idx, ino));   /* it still has its name */
        STM_ASSERT_FALSE(oi_held(idx, ino));
    }
    STM_ASSERT_EQ(oi_unlink(idx, ino, false), STM_INODE_FATE_FREED);
    for (int locked = 0; locked < 2; locked++) {
        STM_ASSERT_ERR(OI_TRY(ino, 0u), STM_ENOENT);
        STM_ASSERT_ERR(stm_inode_open_ref(NULL, ebr, 1, ino, 0u, &v),
                       STM_EINVAL);
    }
#undef OI_TRY
    oi_down(idx);
}

/* A rollback or the dataset's destruction takes the record of an open
 * inode: the close finds its open, and nothing to free. */
STM_TEST(inode_close_of_an_inode_that_is_gone_frees_nothing) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t ino = bwi_alloc(idx);
    (void)oi_open(idx, ino);
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_TRUE(oi_held(idx, ino));

    /* The ino's next inode: the stale open's end must not end this one's. */
    STM_ASSERT_EQ(bwi_alloc(idx), ino);
    (void)oi_open(idx, ino);
    STM_ASSERT_FALSE(oi_close(idx, ino));
    STM_ASSERT_TRUE(oi_held(idx, ino));
    STM_ASSERT_EQ(oi_unlink(idx, ino, false), STM_INODE_FATE_ORPHANED);
    STM_ASSERT_TRUE(oi_close(idx, ino));
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, NULL));

    ino = bwi_alloc(idx);
    (void)oi_open(idx, ino);
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_FALSE(oi_close(idx, ino));
    STM_ASSERT_FALSE(oi_held(idx, ino));
    oi_down(idx);
}

STM_TEST(inode_an_anonymous_inode_is_held_by_its_creator) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t gen = 0, none = 0;
    uint64_t ino = oi_anon(idx, &gen);
    STM_ASSERT_TRUE(oi_held(idx, ino));
    STM_ASSERT_ERR(stm_inode_free_orphan(idx, 1, ino, NULL), STM_EBUSY);

    /* Open elsewhere: the creator ends its own hold only. */
    (void)oi_open(idx, ino);
    STM_ASSERT_ERR(stm_inode_free_orphan(idx, 1, ino, &gen), STM_EBUSY);
    STM_ASSERT_FALSE(oi_close(idx, ino));               /* the creator's */
    (void)oi_open(idx, ino);
    stm_inode_anon_release(idx, 1, ino, gen);
    stm_inode_anon_release(idx, 1, ino, gen);
    STM_ASSERT_TRUE(oi_held(idx, ino));
    STM_ASSERT_FALSE(stm_inode_anon_gen(idx, 1, ino, &none));
    STM_ASSERT_TRUE(oi_close(idx, ino));
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, NULL));

    /* Its own free. */
    ino = oi_anon(idx, &gen);
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, &gen));
    STM_ASSERT_EQ(stm_inode_handles_for_test(idx), (size_t)0);

    /* Its first name: from then on only opens hold it. */
    ino = oi_anon(idx, &gen);
    STM_ASSERT_OK(stm_inode_materialize(idx, 1, ino));
    STM_ASSERT_FALSE(oi_held(idx, ino));
    STM_ASSERT_EQ(oi_unlink(idx, ino, false), STM_INODE_FATE_FREED);
    oi_down(idx);
}

/* Doomed: nobody opens it by the number it had, its creator's hold is over,
 * and it is an orphan still. Refused as its free is. */
STM_TEST(inode_a_doomed_orphan_is_nobodys_by_the_number_it_had) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t gen = 0, none = 0;
    uint64_t ino = oi_anon(idx, &gen);
    const uint64_t other = gen + 7u;
    struct stm_inode_value v = {0};
    STM_ASSERT_ERR(stm_inode_orphan_doom(idx, 1, ino, NULL), STM_EBUSY);
    STM_ASSERT_ERR(stm_inode_orphan_doom(idx, 1, ino, &other), STM_ENOENT);
    (void)oi_open(idx, ino);
    STM_ASSERT_ERR(stm_inode_orphan_doom(idx, 1, ino, &gen), STM_EBUSY);
    STM_ASSERT_FALSE(oi_close(idx, ino));
    STM_ASSERT_TRUE(stm_inode_anon_gen(idx, 1, ino, &none));

    const uint64_t freed = stm_inode_left_freed(idx);
    STM_ASSERT_OK(stm_inode_orphan_doom(idx, 1, ino, &gen));
    STM_ASSERT_EQ(stm_inode_left_freed(idx), freed);    /* no room by itself */
    stm_inode_left_went(idx);
    STM_ASSERT_EQ(stm_inode_left_freed(idx), freed + 1u);
    STM_ASSERT_FALSE(stm_inode_anon_gen(idx, 1, ino, &none));
    STM_ASSERT_EQ(stm_inode_handles_for_test(idx), (size_t)0);
    STM_ASSERT_ERR(stm_inode_open_ref_locked(idx, 1, ino, gen, &v), STM_ESTALE);
    STM_ASSERT_OK(stm_inode_lookup(idx, 1, ino, &v));
    STM_ASSERT_TRUE(stm_load_le64(v.si_gen) > gen);
    STM_ASSERT_TRUE(stm_load_le32(v.si_flags) & STM_INO_FLAG_ORPHAN);
    STM_ASSERT_ERR(stm_inode_orphan_doom(idx, 1, ino, &gen), STM_ENOENT);
    STM_ASSERT_OK(stm_inode_orphan_doom(idx, 1, ino, NULL));
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, NULL));
    STM_ASSERT_ERR(stm_inode_orphan_doom(idx, 1, ino, NULL), STM_ENOENT);

    /* A named one is no orphan. */
    const uint64_t named = bwi_alloc(idx);
    STM_ASSERT_ERR(stm_inode_orphan_doom(idx, 1, named, NULL), STM_EINVAL);
    oi_down(idx);
}

/* The number of a file a rollback took away while it was open, reused by
 * an anonymous one: the stale open and the creator's hold are two. */
STM_TEST(inode_an_anonymous_inode_made_on_an_ino_still_open) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t ino = bwi_alloc(idx), gen = 0;
    (void)oi_open(idx, ino);
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_EQ(oi_anon(idx, &gen), ino);
    STM_ASSERT_EQ(stm_inode_handles_for_test(idx), (size_t)1);
    STM_ASSERT_FALSE(oi_close(idx, ino));
    STM_ASSERT_TRUE(oi_held(idx, ino));
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, &gen));
    oi_down(idx);
}

/* The creator holds what it made and nothing else: another incarnation at
 * its ino, which only a rollback puts there, is not its to hold or end. */
STM_TEST(inode_a_creators_hold_is_of_one_incarnation) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t gen = 0, now = 0;
    uint64_t ino = bwi_alloc(idx);
    STM_ASSERT_OK(stm_inode_free(idx, 1, ino));
    STM_ASSERT_EQ(oi_anon(idx, &gen), ino);
    STM_ASSERT_EQ(gen, (uint64_t)1);
    const uint64_t was = gen - 1u;
    STM_ASSERT_FALSE(stm_inode_is_held(idx, 1, ino, was));
    STM_ASSERT_TRUE(stm_inode_is_held(idx, 1, ino, gen));
    STM_ASSERT_ERR(stm_inode_free_orphan(idx, 1, ino, &was), STM_ENOENT);
    stm_inode_anon_release(idx, 1, ino, was);
    STM_ASSERT_TRUE(stm_inode_anon_gen(idx, 1, ino, &now));
    STM_ASSERT_EQ(now, gen);
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, &gen));
    STM_ASSERT_FALSE(stm_inode_anon_gen(idx, 1, ino, &now));
    oi_down(idx);
}

/* A new index over the same records: what a mount after a crash sees. */
static stm_inode_index *oi_remount(stm_inode_index *idx)
{
    stm_inode_index_close(idx);
    idx = stm_inode_index_create();
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_inode_index_attach_dataset_index(idx, g_fx_ds_idx));
    return idx;
}

STM_TEST(inode_the_seed_lists_what_a_crash_left) {
    stm_inode_index *idx = inode_test_idx();
    uint64_t a = bwi_alloc(idx), named = bwi_alloc(idx), b = 0;
    (void)oi_open(idx, a);
    STM_ASSERT_EQ(oi_unlink(idx, a, false), STM_INODE_FATE_ORPHANED);
    STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &b));

    idx = oi_remount(idx);
    STM_ASSERT_FALSE(oi_held(idx, a));
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    STM_ASSERT_EQ(oi_next(idx, false), (uint64_t)0);    /* nothing seeded it */
    uint64_t x = oi_next(idx, true);
    STM_ASSERT_TRUE(stm_inode_left_any(idx));
    uint64_t y = oi_next(idx, false);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    STM_ASSERT_TRUE((x == a && y == b) || (x == b && y == a));
    STM_ASSERT_EQ(oi_next(idx, true), (uint64_t)0);
    STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, a, NULL));

    /* An allocation seeds too, and so does the one after a rollback; an
     * orphan somebody holds is on that list, and stays. */
    idx = oi_remount(idx);
    (void)oi_open(idx, b);
    (void)bwi_alloc(idx);
    STM_ASSERT_TRUE(stm_inode_left_any(idx));
    STM_ASSERT_EQ(oi_next(idx, false), b);
    stm_inode_dsstate_invalidate(idx, 1);
    (void)bwi_alloc(idx);
    STM_ASSERT_EQ(oi_next(idx, false), b);
    STM_ASSERT_ERR(stm_inode_free_orphan(idx, 1, b, NULL), STM_EBUSY);
    STM_ASSERT_TRUE(oi_close(idx, b));

    oi_add(idx, 1, b, 0u);
    STM_ASSERT_TRUE(stm_inode_left_any(idx));
    stm_inode_dsstate_forget(idx, 1);                   /* dataset destroyed */
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    STM_ASSERT_EQ(oi_flags(idx, named, NULL, NULL) & STM_INO_FLAG_ORPHAN, 0u);
    oi_down(idx);
}

/* More orphans than one list holds: each is offered, once, whether it is
 * freed or stays; so is one whose failed free found the list full. */
STM_TEST(inode_more_orphans_than_the_list_holds_are_all_offered) {
    enum { N = 150 };
    for (int freed = 0; freed < 2; freed++) {
        stm_inode_index *idx = inode_test_idx();
        bool seen[N + 8] = { false };
        for (unsigned i = 0; i < N; i++) {
            uint64_t ino = 0;
            STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));
            STM_ASSERT_TRUE(ino < N + 8u);
        }
        idx = oi_remount(idx);
        unsigned n = 0;
        for (uint64_t ino; (ino = oi_next(idx, true)) != 0u; n++) {
            STM_ASSERT_TRUE(ino < N + 8u);
            STM_ASSERT_FALSE(seen[ino]);
            seen[ino] = true;
            if (freed) STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, NULL));
            STM_ASSERT_TRUE(n < N);
        }
        STM_ASSERT_EQ(n, (unsigned)N);
        STM_ASSERT_FALSE(stm_inode_left_any(idx));

        if (!freed) {
            oi_add(idx, 1, 1u, 0u);
            for (uint64_t ino = 1; ino <= N; ino++)     /* 1 is there */
                oi_add(idx, 1, ino, 0u);
            unsigned found = 0;
            for (uint64_t ino; (ino = oi_next(idx, false)) != 0u; found++) {
                STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, NULL));
                STM_ASSERT_TRUE(found < N);
            }
            STM_ASSERT_EQ(found, (unsigned)N);
        }
        oi_down(idx);
    }
}

/* N orphans and nobody to hold them, as a mount finds them; their inos are
 * 1 to N, which is their key order while they fit a byte. */
static stm_inode_index *oi_left(unsigned n)
{
    stm_inode_index *idx = inode_test_idx();
    STM_ASSERT_TRUE(n < 256u);
    for (unsigned i = 0; i < n; i++) {
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_inode_alloc_anon(idx, 1, 0100644, 0, 0, &ino));
        STM_ASSERT_EQ(ino, (uint64_t)i + 1u);
    }
    return oi_remount(idx);
}

/* One sweep as the fs does it: ino i cannot go while stays[i], and `most`
 * of those end it. *offered counts the tries of each. Returns how many
 * went. */
static unsigned oi_sweep(stm_inode_index *idx, bool full, unsigned most,
                         const bool *stays, unsigned *offered)
{
    stm_inode_left_sweep sw = { .full = full };
    unsigned went = 0, stayed = 0;
    for (uint64_t ino; stayed < most && (ino = oi_offer(idx, &sw)) != 0u;) {
        STM_ASSERT_TRUE(ino < 256u);
        offered[ino]++;
        if (stays[ino]) {
            oi_add(idx, 1, ino, 0u);
            stayed++;
        } else {
            STM_ASSERT_OK(stm_inode_free_orphan(idx, 1, ino, NULL));
            went++;
        }
    }
    return went;
}

/* One that cannot go does not stand before the others, wherever in the
 * list it is met, and a sweep tries it once. */
STM_TEST(inode_an_orphan_that_stays_hides_no_other) {
    enum { N = 150 };
    static const uint64_t where[] = { 1u, 64u, 65u, 150u };
    for (unsigned w = 0; w < 4u; w++) {
        stm_inode_index *idx = oi_left(N);
        bool stays[256] = { false };
        unsigned offered[256] = { 0 };
        stays[where[w]] = true;
        STM_ASSERT_EQ(oi_sweep(idx, true, 64u, stays, offered), N - 1u);
        STM_ASSERT_EQ(offered[where[w]], 1u);
        STM_ASSERT_TRUE(stm_inode_left_any(idx));
        STM_ASSERT_EQ(oi_sweep(idx, true, 64u, stays, offered), 0u);
        STM_ASSERT_EQ(oi_sweep(idx, false, 64u, stays, offered), 0u);
        STM_ASSERT_EQ(offered[where[w]], 3u);
        stays[where[w]] = false;
        STM_ASSERT_EQ(oi_sweep(idx, false, 64u, stays, offered), 1u);
        STM_ASSERT_FALSE(stm_inode_left_any(idx));
        oi_down(idx);
    }
}

/* More of them than the list holds: the next sweeps go on past them, and
 * those there was no room for are met again. */
STM_TEST(inode_more_stay_than_the_list_holds) {
    enum { N = 200 };
    stm_inode_index *idx = oi_left(N);
    bool stays[256];
    unsigned offered[256] = { 0 };
    for (unsigned i = 0; i < 256u; i++) stays[i] = i != N;
    unsigned went = 0, sweeps = 0;
    for (; went == 0u; sweeps++) {
        STM_ASSERT_TRUE(sweeps < 4u);
        went = oi_sweep(idx, true, 64u, stays, offered);
    }
    STM_ASSERT_EQ(sweeps, 4u);                  /* 64, 64, 64, the rest */
    for (unsigned i = 1; i <= N; i++) STM_ASSERT_TRUE(offered[i] >= 1u);

    /* A sweep nothing else ends scans from the start once, and ends. */
    memset(offered, 0, sizeof offered);
    STM_ASSERT_EQ(oi_sweep(idx, true, 1000u, stays, offered), 0u);
    unsigned total = 0;
    for (unsigned i = 1; i <= N; i++) total += offered[i];
    STM_ASSERT_TRUE(total < 1000u);

    /* Small ones end the scan that runs, and start none for those the list
     * lost as long as it has others. */
    (void)oi_sweep(idx, false, 256u, stays, offered);
    memset(offered, 0, sizeof offered);
    STM_ASSERT_EQ(oi_sweep(idx, false, 256u, stays, offered), 0u);
    unsigned listed = 0;
    for (unsigned i = 1; i <= N; i++) listed += offered[i];
    STM_ASSERT_EQ(listed, 64u);

    /* Every one of them is tried again, however many stay. */
    memset(offered, 0, sizeof offered);
    for (unsigned k = 0; k < 4u; k++)
        STM_ASSERT_EQ(oi_sweep(idx, true, 64u, stays, offered), 0u);
    for (unsigned i = 1; i < N; i++) STM_ASSERT_TRUE(offered[i] >= 1u);

    memset(stays, 0, sizeof stays);
    went = 0;
    for (unsigned k = 0; k < 4u && stm_inode_left_any(idx); k++)
        went += oi_sweep(idx, false, 64u, stays, offered);
    STM_ASSERT_EQ(went, (unsigned)N - 1u);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    oi_down(idx);
}

/* An orphan that joins the list as a sweep runs is the next one's; so a
 * sweep ends. */
STM_TEST(inode_an_orphan_listed_during_a_sweep_waits_for_the_next) {
    stm_inode_index *idx = oi_left(3u);
    stm_inode_left_sweep sw = { .full = true };
    STM_ASSERT_EQ(oi_offer(idx, &sw), (uint64_t)1);
    oi_add(idx, 1, 1u, 0u);
    oi_add(idx, 1, 1u, 0u);             /* listed once */
    oi_add(idx, 1, 3u, 0u);             /* the scan has it already */
    STM_ASSERT_EQ(oi_offer(idx, &sw), (uint64_t)2);
    STM_ASSERT_EQ(oi_offer(idx, &sw), (uint64_t)3);
    STM_ASSERT_EQ(oi_offer(idx, &sw), (uint64_t)0);
    STM_ASSERT_EQ(oi_offer(idx, &sw), (uint64_t)0);
    stm_inode_left_sweep next = { .full = false };
    STM_ASSERT_EQ(oi_offer(idx, &next), (uint64_t)1);
    STM_ASSERT_EQ(oi_offer(idx, &next), (uint64_t)0);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    STM_ASSERT_ERR(stm_inode_left_next(idx, 1, NULL, &(uint64_t){0}),
                   STM_EINVAL);
    oi_down(idx);
}

/* The scan that runs meets nothing more, and closes have pushed the one
 * orphan this sweep has not tried off the list: it scans from the start. */
STM_TEST(inode_a_scan_that_meets_nothing_does_not_end_the_sweep) {
    stm_inode_index *idx = oi_left(65u);
    stm_inode_left_sweep a = { .full = true }, b = { .full = true };
    STM_ASSERT_EQ(oi_offer(idx, &a), (uint64_t)1);
    oi_add(idx, 1, 1u, 0u);
    for (uint64_t i = 2; i <= 64u; i++) STM_ASSERT_EQ(oi_offer(idx, &b), i);
    for (uint64_t i = 65; i <= 128u; i++) oi_add(idx, 1, i, 0u);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)1);
    oi_down(idx);
}

/* The next one, in the sweep's hand till oi_settle. */
static uint64_t oi_take(stm_inode_index *idx, stm_inode_left_sweep *sw)
{
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_left_next(idx, 1, sw, &ino));
    return ino;
}

static void oi_settle(stm_inode_index *idx, stm_inode_left_sweep *sw,
                      stm_inode_left_fate fate)
{
    stm_inode_left_settle(idx, sw, fate, 0u);
}

/* An orphan another sweep has in hand is on no list, and its room may be on
 * the way: a full sweep with nothing else is offered it, once. */
STM_TEST(inode_a_full_sweep_is_offered_what_others_have_in_hand) {
    stm_inode_index *idx = oi_left(3u);
    stm_inode_left_sweep a = { .full = true }, c = { .full = false },
                         b = { .full = true }, d = { .full = false };
    uint64_t none = 9;
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)1);
    STM_ASSERT_ERR(stm_inode_left_next(idx, 1, &a, &none), STM_EINVAL);
    STM_ASSERT_EQ(oi_take(idx, &c), (uint64_t)2);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)3);
    oi_settle(idx, &b, STM_INODE_LEFT_GONE);
    STM_ASSERT_EQ(stm_inode_left_freed(idx), (uint64_t)1);
    STM_ASSERT_EQ(oi_offer(idx, &d), (uint64_t)0);      /* not full: no wait */
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)1);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)2);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)0);

    /* Its free failed since `b` began: not for `b` any more. */
    oi_settle(idx, &a, STM_INODE_LEFT_PASSED);
    oi_add(idx, 1, 1u, 0u);
    stm_inode_left_sweep e = { .full = false }, f = { .full = true };
    STM_ASSERT_EQ(oi_take(idx, &e), (uint64_t)1);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)0);
    STM_ASSERT_EQ(oi_offer(idx, &f), (uint64_t)2);
    STM_ASSERT_EQ(oi_offer(idx, &f), (uint64_t)1);

    /* Another dataset's is that dataset's ops' to wait for. */
    stm_inode_left_sweep g = { .full = false }, h = { .full = true };
    oi_add(idx, 2, 7u, 0u);
    STM_ASSERT_OK(stm_inode_left_next(idx, 2, &g, &none));
    STM_ASSERT_EQ(none, (uint64_t)7);
    oi_settle(idx, &c, STM_INODE_LEFT_PASSED);
    STM_ASSERT_EQ(oi_offer(idx, &h), (uint64_t)1);
    STM_ASSERT_EQ(oi_offer(idx, &h), (uint64_t)0);
    oi_settle(idx, &e, STM_INODE_LEFT_PASSED);
    oi_settle(idx, &g, STM_INODE_LEFT_PASSED);
    oi_settle(idx, &g, STM_INODE_LEFT_GONE);            /* none in hand */
    STM_ASSERT_EQ(stm_inode_left_freed(idx), (uint64_t)1);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    oi_down(idx);
}

/* One that stayed since a sweep began is no more that sweep's, in a hand as on
 * the list; one put back untried is. */
STM_TEST(inode_a_sweep_is_offered_none_that_stayed_since_it_began) {
    stm_inode_index *idx = oi_left(2u);
    stm_inode_left_sweep s = { .full = true }, b = { .full = true },
                         a = { .full = false }, c = { .full = false };
    for (uint64_t i = 1; i <= 2u; i++) {
        STM_ASSERT_EQ(oi_take(idx, &s), i);
        oi_settle(idx, &s, STM_INODE_LEFT_STAYS);
    }
    STM_ASSERT_EQ(oi_take(idx, &s), (uint64_t)0);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)1);
    oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)2);
    oi_settle(idx, &a, STM_INODE_LEFT_LATER);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)1);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)2);       /* `a` did not try it */
    oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)0);       /* 1 is in a hand */
    oi_settle(idx, &a, STM_INODE_LEFT_LATER);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)0);       /* ... on the list */
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);       /* `a` put both back */
    STM_ASSERT_EQ(oi_take(idx, &c), (uint64_t)2);
    oi_settle(idx, &c, STM_INODE_LEFT_LATER);
    STM_ASSERT_EQ(oi_take(idx, &c), (uint64_t)1);
    oi_settle(idx, &c, STM_INODE_LEFT_PASSED);
    STM_ASSERT_EQ(oi_take(idx, &c), (uint64_t)0);
    oi_down(idx);
}

/* What found no room in an epoch finds none before its commit: only an op
 * that has no room itself tries it again. */
STM_TEST(inode_no_small_sweep_tries_again_in_an_epoch) {
    stm_inode_index *idx = oi_left(1u);
    STM_ASSERT_EQ(oi_next(idx, true), (uint64_t)1);
    oi_add(idx, 1, 5u, 3u);
    oi_add(idx, 1, 6u, 0u);
    stm_inode_left_sweep a = { .epoch = 3u }, b = { .full = true, .epoch = 3u },
                         c = { .epoch = 4u };
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)6);
    stm_inode_left_settle(idx, &a, STM_INODE_LEFT_LATER, 3u);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)5);
    stm_inode_left_settle(idx, &b, STM_INODE_LEFT_STAYS, 3u);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)6);
    stm_inode_left_settle(idx, &b, STM_INODE_LEFT_STAYS, 4u);
    STM_ASSERT_EQ(oi_offer(idx, &c), (uint64_t)5);
    STM_ASSERT_EQ(oi_offer(idx, &c), (uint64_t)0);
    STM_ASSERT_TRUE(stm_inode_left_any(idx));
    oi_down(idx);
}

/* A rollback has the list made anew: what a sweep had tried is on it as if
 * nobody had. Each is offered once all the same. */
STM_TEST(inode_a_list_made_anew_offers_each_once) {
    stm_inode_index *idx = oi_left(1u);
    stm_inode_left_sweep a = { .full = true }, b = { .full = true };
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)1);
    oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_offer(idx, &a), (uint64_t)0);
    stm_inode_dsstate_invalidate(idx, 1);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)1);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)0);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    oi_down(idx);
}

/* As oi_left, once a create has made the list for small sweeps to work from. */
static stm_inode_index *oi_listed(unsigned n)
{
    stm_inode_index *idx = oi_left(n);
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_inode_alloc(idx, 1, 0100644, 0, 0, &ino));
    STM_ASSERT_TRUE(stm_inode_left_any(idx));
    return idx;
}

/* left_two_upto_buggy.cfg: a small sweep puts one back untried, and another
 * takes it as a refused op's has nothing else left: that is still to be
 * tried for the op. */
STM_TEST(inode_one_put_back_and_taken_again_is_offered_too) {
    stm_inode_index *idx = oi_listed(2u);
    stm_inode_left_sweep s = { .full = false }, t = { .full = false },
                         b = { .full = true };
    STM_ASSERT_EQ(oi_take(idx, &s), (uint64_t)1);
    STM_ASSERT_EQ(oi_take(idx, &t), (uint64_t)2);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)1);       /* s has it */
    oi_settle(idx, &t, STM_INODE_LEFT_LATER);
    oi_settle(idx, &s, STM_INODE_LEFT_PASSED);
    STM_ASSERT_EQ(oi_take(idx, &s), (uint64_t)2);
    oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)2);
    oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)0);
    oi_settle(idx, &s, STM_INODE_LEFT_PASSED);
    oi_down(idx);
}

/* left_two_settle_tick_buggy.cfg: a free that began before the op was refused
 * says nothing of the room there is since. */
STM_TEST(inode_a_free_begun_before_a_sweep_does_not_count_for_it) {
    stm_inode_index *idx = oi_left(2u);
    stm_inode_left_sweep a = { .full = true }, b = { .full = true };
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)1);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)2);
    oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
    oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)1);
    STM_ASSERT_EQ(oi_offer(idx, &a), (uint64_t)0);      /* b's began since */
    oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)0);
    oi_down(idx);
}

/* Two had it in hand, and one did not try it: whichever puts it back first,
 * it is listed as the other's try left it. */
STM_TEST(inode_one_listed_twice_keeps_the_later_try) {
    for (unsigned first = 0; first < 2u; first++) {
        stm_inode_index *idx = oi_listed(1u);
        stm_inode_left_sweep s = { .full = false }, b = { .full = true },
                             c = { .full = true };
        STM_ASSERT_EQ(oi_take(idx, &s), (uint64_t)1);
        STM_ASSERT_EQ(oi_take(idx, &b), (uint64_t)1);
        if (first == 0u) oi_settle(idx, &s, STM_INODE_LEFT_LATER);
        oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
        if (first == 1u) oi_settle(idx, &s, STM_INODE_LEFT_LATER);
        STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)0);
        STM_ASSERT_EQ(oi_offer(idx, &c), (uint64_t)1);
        STM_ASSERT_EQ(oi_offer(idx, &c), (uint64_t)0);
        oi_down(idx);
    }
}

static stm_status oi_scan_fails(uint64_t ds, void *arg)
{
    STM_ASSERT_EQ(ds, (uint64_t)1);
    (*(unsigned *)arg)++;
    return STM_EIO;
}

/* A scan that fails is given up, or each op would pay for the next: only one
 * the list had no room for brings another, from the start. */
STM_TEST(inode_a_scan_that_fails_is_given_up) {
    stm_inode_index *idx = oi_left(70u);
    stm_inode_left_sweep a = { .full = true };
    unsigned scans = 0;
    uint64_t ino = 0;
    for (uint64_t i = 1; i <= 64u; i++) STM_ASSERT_EQ(oi_offer(idx, &a), i);
    stm_inode_set_left_scan_hook_for_test(oi_scan_fails, &scans);
    STM_ASSERT_ERR(stm_inode_left_next(idx, 1, &a, &ino), STM_EIO);
    STM_ASSERT_EQ(ino, (uint64_t)0);
    for (unsigned i = 0; i < 4u; i++)
        STM_ASSERT_EQ(oi_next(idx, i % 2u == 0u), (uint64_t)0);
    STM_ASSERT_EQ(scans, 1u);
    STM_ASSERT_FALSE(stm_inode_left_any(idx));
    stm_inode_set_left_scan_hook_for_test(NULL, NULL);
    for (uint64_t i = 1; i <= 65u; i++) oi_add(idx, 1, i, 0u);
    stm_inode_left_sweep b = { .full = true };
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)1);
    for (uint64_t i = 66; i <= 70u; i++) STM_ASSERT_EQ(oi_offer(idx, &b), i);
    for (uint64_t i = 2; i <= 65u; i++) STM_ASSERT_EQ(oi_offer(idx, &b), i);
    STM_ASSERT_EQ(oi_offer(idx, &b), (uint64_t)0);
    oi_down(idx);
}

/* A close says when its free of an orphan began, not when it came to list it:
 * a sweep that began in between tries it, as it does one no free was tried
 * of. */
STM_TEST(inode_a_close_counts_from_the_start_of_its_free) {
    stm_inode_index *idx = inode_test_idx();
    const uint64_t began = stm_inode_left_tick(idx);
    stm_inode_left_sweep a = { .full = true };
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
    STM_ASSERT_TRUE(stm_inode_left_tick(idx) > began);
    stm_inode_left_add(idx, 1, 5u, began, 0u);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)5);
    oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
    oi_add(idx, 1, 6u, 0u);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
    stm_inode_left_add(idx, 1, 7u, 0u, 0u);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)7);
    oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
    STM_ASSERT_EQ(stm_inode_left_tick(NULL), (uint64_t)0);
    oi_down(idx);
}

/* Two refused ops at once and more orphans that stay than the list holds:
 * what one of them adds pushes off what neither has tried, and each goes on
 * until none of those is left. */
STM_TEST(inode_two_sweeps_push_off_none_nobody_tried) {
    enum { N = 65 };
    stm_inode_index *idx = oi_left(N);
    /* An op refused before them tried 64, and the next the last one: the
     * list is full, and has lost one. */
    stm_inode_left_sweep s = { .full = true }, t = { .full = true };
    for (unsigned k = 0; k < 64u; k++) {
        STM_ASSERT_TRUE(oi_take(idx, &s) != 0u);
        oi_settle(idx, &s, STM_INODE_LEFT_STAYS);
    }
    STM_ASSERT_TRUE(oi_take(idx, &t) != 0u);
    oi_settle(idx, &t, STM_INODE_LEFT_STAYS);

    stm_inode_left_sweep a = { .full = true }, b = { .full = true };
    bool tried[N + 1u] = { false };
    unsigned na = 0, nb = 0;
    for (uint64_t i; na < 200u && (i = oi_take(idx, &a)) != 0u; na++) {
        tried[i] = true;
        const uint64_t j = nb < 30u ? oi_take(idx, &b) : 0u;
        if (j != 0u) {
            tried[j] = true;
            nb++;
            oi_settle(idx, &b, STM_INODE_LEFT_STAYS);
        }
        oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
    }
    STM_ASSERT_TRUE(na < 200u);
    STM_ASSERT_EQ(nb, 30u);
    for (uint64_t i = 1; i <= N; i++) STM_ASSERT_TRUE(tried[i]);
    oi_down(idx);
}

static stm_status oi_count_scan(uint64_t ds, void *arg)
{
    (void)ds;
    (*(unsigned *)arg)++;
    return STM_OK;
}

/* However many stay, a refused op reads the dataset's records twice at most,
 * and each that stays is tried by one of any few in a row. */
STM_TEST(inode_a_full_sweep_scans_twice_at_most) {
    static const unsigned stay[] = { 1, 63, 64, 65, 66, 80, 127, 128 };
    for (unsigned k = 0; k < sizeof stay / sizeof stay[0]; k++) {
        const unsigned n = stay[k];
        stm_inode_index *idx = oi_left(n);
        unsigned scans = 0;
        unsigned last[129] = { 0 };
        stm_inode_set_left_scan_hook_for_test(oi_count_scan, &scans);
        for (unsigned op = 0; op < 24u; op++) {
            stm_inode_left_sweep a = { .full = true };
            bool tried[129] = { false };
            scans = 0;
            unsigned at = 0;
            for (uint64_t i; at < 64u && (i = oi_take(idx, &a)) != 0u; at++) {
                STM_ASSERT_TRUE(i <= n && !tried[i]);
                tried[i] = true;
                oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
            }
            STM_ASSERT_EQ(at, n < 64u ? n : 64u);
            STM_ASSERT_TRUE(scans <= 2u);
            for (unsigned i = 1; i <= n; i++) {
                if (tried[i]) last[i] = op + 1u;
                STM_ASSERT_TRUE(op + 1u - last[i] <= 3u);
            }
        }
        stm_inode_set_left_scan_hook_for_test(NULL, NULL);
        oi_down(idx);
    }
}

/* An orphan whose last name goes as a sweep runs, and which is left to a
 * sweep: this one tries it. */
STM_TEST(inode_a_running_sweep_tries_one_whose_name_goes_now) {
    stm_inode_index *idx = inode_test_idx();
    const uint64_t ino = bwi_alloc(idx);
    stm_inode_left_sweep a = { .full = true };
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
    STM_ASSERT_EQ(oi_unlink(idx, ino, true), STM_INODE_FATE_ORPHANED);
    STM_ASSERT_EQ(oi_take(idx, &a), ino);
    oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
    STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
    oi_down(idx);
}

/* Of what was pushed off, the one tried longest ago is what a sweep scans
 * again for, whether it went first or last. */
STM_TEST(inode_a_sweep_scans_for_the_oldest_pushed_off) {
    for (unsigned at = 0; at < 2u; at++) {
        stm_inode_index *idx = oi_left(1u);
        STM_ASSERT_EQ(oi_next(idx, true), (uint64_t)1);
        const uint64_t before = stm_inode_left_tick(idx);
        stm_inode_left_sweep a = { .full = true };
        STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
        for (uint64_t i = 0; i < 66u; i++) {        /* the first two go */
            if (i == at) stm_inode_left_add(idx, 1, 1u, before, 0u);
            else         oi_add(idx, 1, 100u + i, 0u);
        }
        STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)1);
        oi_settle(idx, &a, STM_INODE_LEFT_STAYS);
        STM_ASSERT_EQ(oi_take(idx, &a), (uint64_t)0);
        oi_down(idx);
    }
}

STM_TEST_MAIN("test_inode")
