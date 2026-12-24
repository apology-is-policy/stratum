/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_dirent.c — P8-POSIX-2 + 9.7-impl-1c-iii.
 *
 * Exercises the dirent index per `specs/dirent.tla`:
 *
 *   - Lifecycle (create / close / attach).
 *   - Alloc / lookup / unlink / count_for_dir basic paths.
 *   - Chain integrity: tombstone-after-unlink preserves reachability of
 *     a colliding name at a higher probe index (the canonical
 *     dirent.tla::BuggyUnlinkUsesEmpty failure mode that this impl
 *     pins via `Unlink leaves TOMBSTONE marker`).
 *   - Argument validation matrix: every documented refusal in dirent.h
 *     is exercised and asserted symmetric with the on-disk decoder
 *     (R71 P1-1 lesson — writer-side guards mirror decoder-side guards).
 *   - D1 invariant from dirent's side: per-dataset engines distinct;
 *     same-key lookups across datasets see independent values.
 *
 * 9.7-impl-1c-iii: the dirent module no longer owns its own engine —
 * records live in each dataset's per-dataset btree_engine, resolved
 * via an attached `stm_dataset_index`. The fixture builds bdev +
 * boot + ds_idx + creates a roster of test datasets, then attaches
 * the dirent index. Tests that exercise dataset_ids 1..16 just work
 * (the fixture pre-creates them). Persistence-specific tests from
 * P8-POSIX-2 + 9.6-impl-4c are dropped — that persistence layer is
 * now in the dataset_index + per-dataset engines.
 */
#include "tharness.h"

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btree_engine.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/dirent.h>
#include <stratum/dirent_testing.h>
#include <stratum/ebr.h>
#include <stratum/super.h>
#include <stratum/types.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdatomic.h>

/* CF-2d: the injected-seal knob (eng_test_busy_countdown). */
#include "../src/btree_engine/engine_internal.h"
#include <stratum/btree_engine_testing.h>

#define DI_DEVICE_BYTES        (UINT64_C(64) * 1024u * 1024u)
#define DI_BOOTSTRAP_BYTES     (UINT64_C(8)  * 1024u * 1024u)
#define DI_DS_ROSTER_MAX       16u

static const uint64_t DI_POOL_UUID[2]   = { 0xAA01, 0xBB01 };
static const uint64_t DI_DEVICE_UUID[2] = { 0xCC01, 0xDD01 };
static const uint8_t  DI_KEY[32]        = { 0x55, 0x66, 0x77 };

/* ------------------------------------------------------------------ */
/* Storage fixture.                                                    */
/*                                                                      */
/* 9.7-impl-1c-iii: the fixture stands up bdev + boot + ds_idx +       */
/* creates a roster of test datasets (id 2..16 — id 1 is the auto-     */
/* created root), then attaches the dirent index. Tests can use any    */
/* dataset_id in [1..16] directly. The harness runs tests sequentially */
/* in one process, so static fixture slots (g_fx_*) are safe.          */
/* ------------------------------------------------------------------ */

static char di_tmp_path[256];

static void di_make_tmp(const char *tag) {
    snprintf(di_tmp_path, sizeof di_tmp_path,
             "%s/stm_v2_dirent_persist_%s_%d.bin", stm_test_dir(), tag, (int)getpid());
    unlink(di_tmp_path);
}

static void di_open_fresh(stm_bdev **out_d, stm_bootstrap **out_b) {
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(di_tmp_path, &bo, out_d));
    STM_ASSERT_OK(stm_bdev_resize(*out_d, DI_DEVICE_BYTES));
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_bootstrap_create(*out_d, DI_POOL_UUID, DI_DEVICE_UUID,
                                         DI_BOOTSTRAP_BYTES, out_b));
}

/* Single static fixture slot — sequential tests share it. */
static stm_bdev          *di_g_fx_bdev;
static stm_bootstrap     *di_g_fx_boot;
static stm_dataset_index *di_g_fx_ds_idx;

/* Build a fresh storage-backed, fully-bound dirent index. The dataset
 * index owns the per-dataset engines + the bdev/boot/crypt context;
 * the dirent index borrows the dataset index via attach. A roster of
 * datasets (ids 2..DI_DS_ROSTER_MAX) is pre-created so every test's
 * chosen dataset_id is PRESENT. */
static stm_dirent_index *di_test_idx(void) {
    di_make_tmp("fx");
    di_open_fresh(&di_g_fx_bdev, &di_g_fx_boot);

    STM_ASSERT_OK(stm_dataset_index_create(/*current_txg=*/0, &di_g_fx_ds_idx));
    STM_ASSERT_OK(stm_dataset_index_set_storage(di_g_fx_ds_idx,
                                                  di_g_fx_bdev, di_g_fx_boot));
    STM_ASSERT_OK(stm_dataset_index_set_crypt_ctx(di_g_fx_ds_idx, DI_KEY,
                                                    DI_POOL_UUID,
                                                    DI_DEVICE_UUID));

    /* Pre-create datasets id 2..DI_DS_ROSTER_MAX as siblings of root.
     * Each stm_dataset_create_child returns a monotonic id; we discard
     * the returned id and rely on the monotonic assignment (root=1,
     * first child=2, second child=3, ...). */
    char name_buf[8];
    for (uint64_t i = 2u; i <= DI_DS_ROSTER_MAX; i++) {
        uint64_t out_id = 0;
        snprintf(name_buf, sizeof name_buf, "ds%llu", (unsigned long long)i);
        STM_ASSERT_OK(stm_dataset_create_child(di_g_fx_ds_idx,
                                                 STM_DATASET_ROOT_ID,
                                                 name_buf, &out_id));
        STM_ASSERT_EQ(out_id, i);
    }

    stm_dirent_index *idx = stm_dirent_index_create();
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_dirent_index_attach_dataset_index(idx, di_g_fx_ds_idx));
    return idx;
}

static void di_test_idx_close(stm_dirent_index *idx) {
    stm_dirent_index_close(idx);    /* before ds_idx — the dirent index
                                     * borrows the dataset index */
    stm_dataset_index_close(di_g_fx_ds_idx);
    stm_bootstrap_close(di_g_fx_boot);
    stm_bdev_close(di_g_fx_bdev);
    di_g_fx_ds_idx = NULL;
    di_g_fx_boot   = NULL;
    di_g_fx_bdev   = NULL;
    unlink(di_tmp_path);
}

/* ------------------------------------------------------------------ */
/* In-memory ops — chain integrity + arg validation.                    */
/* ------------------------------------------------------------------ */

STM_TEST(dirent_lifecycle_create_close) {
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);
    di_test_idx_close(idx);
    /* Closing NULL is safe. */
    stm_dirent_index_close(NULL);
}

STM_TEST(dirent_alloc_lookup_basic) {
    stm_dirent_index *idx = di_test_idx();

    const uint8_t name[] = "foo";
    STM_ASSERT_OK(stm_dirent_alloc(idx, /*ds=*/1, /*dir=*/2,
                                       name, (uint8_t)(sizeof name - 1u),
                                       /*child_ino=*/100, /*child_gen=*/0,
                                       STM_DT_REG));

    uint64_t child_ino = 0, child_gen = 0;
    uint8_t  child_type = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                       &child_ino, &child_gen, &child_type));
    STM_ASSERT_EQ(child_ino, (uint64_t)100);
    STM_ASSERT_EQ(child_gen, (uint64_t)0);
    STM_ASSERT_EQ(child_type, (uint8_t)STM_DT_REG);

    /* Lookup on a name that doesn't exist returns STM_ENOENT. */
    const uint8_t bar[] = "bar";
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 2, bar, (uint8_t)(sizeof bar - 1u),
                                        &child_ino, NULL, NULL),
                   STM_ENOENT);
    STM_ASSERT_EQ(child_ino, (uint64_t)0);

    di_test_idx_close(idx);
}

STM_TEST(dirent_alloc_refuses_duplicate) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t name[] = "x";
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, name, 1, 100, 0, STM_DT_REG));
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, name, 1, 200, 0, STM_DT_REG),
                   STM_EEXIST);
    di_test_idx_close(idx);
}

STM_TEST(dirent_unlink_basic) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t name[] = "to-unlink";
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, name, (uint8_t)(sizeof name - 1u)));
    /* After unlink, lookup returns ENOENT. */
    uint64_t child_ino = 0;
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                        &child_ino, NULL, NULL),
                   STM_ENOENT);
    /* Unlink of an absent name returns ENOENT. */
    STM_ASSERT_ERR(stm_dirent_unlink(idx, 1, 2, name, (uint8_t)(sizeof name - 1u)),
                   STM_ENOENT);
    di_test_idx_close(idx);
}

STM_TEST(dirent_per_dir_isolation) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t name[] = "shared-name";
    /* Same name in different (ds, dir) pairs is not a conflict. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 3, name, (uint8_t)(sizeof name - 1u),
                                       200, 0, STM_DT_DIR));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 2, 2, name, (uint8_t)(sizeof name - 1u),
                                       300, 0, STM_DT_LNK));

    uint64_t child_ino = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                       &child_ino, NULL, NULL));
    STM_ASSERT_EQ(child_ino, (uint64_t)100);
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 3, name, (uint8_t)(sizeof name - 1u),
                                       &child_ino, NULL, NULL));
    STM_ASSERT_EQ(child_ino, (uint64_t)200);
    STM_ASSERT_OK(stm_dirent_lookup(idx, 2, 2, name, (uint8_t)(sizeof name - 1u),
                                       &child_ino, NULL, NULL));
    STM_ASSERT_EQ(child_ino, (uint64_t)300);
    di_test_idx_close(idx);
}

STM_TEST(dirent_count_for_dir) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t a[] = "a";
    const uint8_t b[] = "b";
    const uint8_t c[] = "c";
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, a, 1, 100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, b, 1, 101, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, c, 1, 102, 0, STM_DT_REG));

    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 2, &n));
    STM_ASSERT_EQ(n, (size_t)3);

    /* Tombstones don't count. */
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, b, 1));
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 2, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    /* Different directory. */
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 3, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

/* Empty means no live record: tombstones and whiteouts do not count, and
 * a dataset the index does not hold has no records at all. */
STM_TEST(dirent_dir_is_empty_counts_only_live_records) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t a[] = "a";
    const uint8_t b[] = "b";
    const uint8_t w[] = "w";
    bool empty = false;
    STM_ASSERT_OK(stm_dirent_dir_is_empty(idx, 1, 2, &empty));
    STM_ASSERT_TRUE(empty);
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, a, 1, 100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, b, 1, 101, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_dir_is_empty(idx, 1, 2, &empty));
    STM_ASSERT_TRUE(!empty);
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, a, 1));
    STM_ASSERT_OK(stm_dirent_dir_is_empty(idx, 1, 2, &empty));
    STM_ASSERT_TRUE(!empty);
    /* tombstones only */
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, b, 1));
    STM_ASSERT_OK(stm_dirent_dir_is_empty(idx, 1, 2, &empty));
    STM_ASSERT_TRUE(empty);
    /* a whiteout (it replaces a live name) beside the tombstones */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, w, 1, 102, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_dir_is_empty(idx, 1, 2, &empty));
    STM_ASSERT_TRUE(!empty);
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 2, w, 1));
    STM_ASSERT_OK(stm_dirent_dir_is_empty(idx, 1, 2, &empty));
    STM_ASSERT_TRUE(empty);
    /* a dataset the index does not hold */
    empty = false;
    STM_ASSERT_OK(stm_dirent_dir_is_empty(idx, 77, 2, &empty));
    STM_ASSERT_TRUE(empty);
    di_test_idx_close(idx);
}

/* dirent.tla::BuggyUnlinkUsesEmpty — the canonical chain-integrity
 * failure mode. This test pins the IMPL'S correct behavior:
 * after Unlink leaves a TOMBSTONE, a colliding name at a higher
 * probe index remains reachable. The test deliberately uses names
 * crafted so they share fnv1a64 prefix bytes — but since FNV
 * collisions are rare in practice, the more reliable shape is to
 * exercise the chain via the TWO-STEP test:
 *
 *   1. Alloc many names that probe-overlap by coincidence at high N.
 *   2. Unlink one and confirm the rest stay reachable.
 *
 * For deterministic coverage: alloc N names, unlink half, confirm
 * the live half still resolves. The test passes regardless of
 * collision pattern because TOMBSTONE preservation is symmetric. */
STM_TEST(dirent_unlink_preserves_chain_integrity) {
    stm_dirent_index *idx = di_test_idx();

    /* Alloc 32 distinct names with a shared prefix (fnv1a will
     * spread their hashes; but the test doesn't need a forced
     * collision — it pins the property that no live name becomes
     * unreachable after any of the others is unlinked). */
    enum { N = 32u };
    char names[N][8];
    for (size_t i = 0; i < N; i++) {
        snprintf(names[i], sizeof names[i], "f%zu", i);
        STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2,
                                           (const uint8_t *)names[i],
                                           (uint8_t)strlen(names[i]),
                                           /*child_ino=*/100u + i, 0,
                                           STM_DT_REG));
    }

    /* Unlink every other name. */
    for (size_t i = 0; i < N; i += 2u) {
        STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2,
                                            (const uint8_t *)names[i],
                                            (uint8_t)strlen(names[i])));
    }

    /* Surviving names (odd indices) must still be reachable —
     * walking past tombstones in the chain. */
    for (size_t i = 1; i < N; i += 2u) {
        uint64_t child_ino = 0;
        STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 2,
                                            (const uint8_t *)names[i],
                                            (uint8_t)strlen(names[i]),
                                            &child_ino, NULL, NULL));
        STM_ASSERT_EQ(child_ino, (uint64_t)(100u + i));
    }
    /* Removed names lookup as ENOENT. */
    for (size_t i = 0; i < N; i += 2u) {
        uint64_t child_ino = 0;
        STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 2,
                                             (const uint8_t *)names[i],
                                             (uint8_t)strlen(names[i]),
                                             &child_ino, NULL, NULL),
                       STM_ENOENT);
    }

    di_test_idx_close(idx);
}

/* Re-create a previously-unlinked name. The TOMBSTONE slot must be
 * reusable for the new alloc — chain stays compact. */
STM_TEST(dirent_realloc_after_unlink) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t name[] = "rotated";
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, name, (uint8_t)(sizeof name - 1u)));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                       200, 0, STM_DT_DIR));
    uint64_t child_ino = 0;
    uint8_t  child_type = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 2, name, (uint8_t)(sizeof name - 1u),
                                        &child_ino, NULL, &child_type));
    STM_ASSERT_EQ(child_ino, (uint64_t)200);
    STM_ASSERT_EQ(child_type, (uint8_t)STM_DT_DIR);
    di_test_idx_close(idx);
}

/* R71 P1-1 lesson — symmetric writer-side guards. Each documented
 * refusal in dirent.h is exercised explicitly. */
STM_TEST(dirent_arg_validation) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t name[] = "x";

    /* alloc */
    STM_ASSERT_ERR(stm_dirent_alloc(NULL, 1, 2, name, 1, 100, 0, STM_DT_REG),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 0, 2, name, 1, 100, 0, STM_DT_REG),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 0, name, 1, 100, 0, STM_DT_REG),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, NULL, 1, 100, 0, STM_DT_REG),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, name, 0, 100, 0, STM_DT_REG),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, name, 1, 0, 0, STM_DT_REG),
                   STM_EINVAL);
    /* invalid types: 0 (UNKNOWN), 3, 5, 7, 9, 11, 13, 14, 15 are not in the valid set */
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, name, 1, 100, 0, STM_DT_UNKNOWN),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, name, 1, 100, 0, 3),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, name, 1, 100, 0, 14),
                   STM_EINVAL);

    /* lookup */
    uint64_t ci = 0;
    STM_ASSERT_ERR(stm_dirent_lookup(NULL, 1, 2, name, 1, &ci, NULL, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 2, name, 1, NULL, NULL, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 0, 2, name, 1, &ci, NULL, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 0, name, 1, &ci, NULL, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 2, NULL, 1, &ci, NULL, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 2, name, 0, &ci, NULL, NULL),
                   STM_EINVAL);

    /* unlink */
    STM_ASSERT_ERR(stm_dirent_unlink(NULL, 1, 2, name, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_unlink(idx, 0, 2, name, 1),  STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_unlink(idx, 1, 0, name, 1),  STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_unlink(idx, 1, 2, NULL, 1),  STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_unlink(idx, 1, 2, name, 0),  STM_EINVAL);

    /* count_for_dir */
    size_t n = 0;
    STM_ASSERT_ERR(stm_dirent_count_for_dir(NULL, 1, 2, &n), STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_count_for_dir(idx, 1, 2, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_count_for_dir(idx, 0, 2, &n),   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_count_for_dir(idx, 1, 0, &n),   STM_EINVAL);

    /* dir_is_empty */
    bool empty = true;
    STM_ASSERT_ERR(stm_dirent_dir_is_empty(NULL, 1, 2, &empty), STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_dir_is_empty(idx, 1, 2, NULL),    STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_dir_is_empty(idx, 0, 2, &empty),  STM_EINVAL);
    STM_ASSERT_TRUE(!empty);
    empty = true;
    STM_ASSERT_ERR(stm_dirent_dir_is_empty(idx, 1, 0, &empty),  STM_EINVAL);
    STM_ASSERT_TRUE(!empty);

    di_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Persistence — handled now by the dataset_index + per-dataset       */
/* engines (9.7-impl-1c-iii). The legacy persistence-roundtrip tests   */
/* were dropped at the cutover; the M-engine cascade roundtrip is      */
/* covered at the sync layer (test_sync) and end-to-end through        */
/* test_fs.                                                            */
/* ------------------------------------------------------------------ */

/* R73 P2-1: stm_dirent_drop_for_dir bulk-removes every record keyed
 * under (ds, dir_ino, *), including tombstones from prior unlinks. */
STM_TEST(dirent_r73_p2_1_drop_for_dir_clears_records_and_tombstones) {
    stm_dirent_index *idx = di_test_idx();

    /* Three live + one tombstone in dir=2, plus one live in dir=3
     * (must survive — drop_for_dir is scoped). */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"a", 1,
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"b", 1,
                                       101, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"c", 1,
                                       102, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, (const uint8_t *)"b", 1));
    /* An unlink deletes now (vote 186); the tombstone at b's home is one
     * a pool written before it holds. */
    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
            idx, 1, 2, stm_dirent_fnv1a64_for_test((const uint8_t *)"b", 1),
            NULL, 0, 0, 0, 0, STM_DIRENT_FLAG_TOMBSTONE));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 3, (const uint8_t *)"x", 1,
                                       200, 0, STM_DT_REG));

    /* Drop dir=2: removes 3 records (a + b-tombstone + c). */
    size_t dropped = 0;
    STM_ASSERT_OK(stm_dirent_drop_for_dir(idx, 1, 2, &dropped));
    STM_ASSERT_EQ(dropped, (size_t)3);

    /* dir=2 is fully empty (no live, no tombstone). */
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 2, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    /* Lookup of any prior name is ENOENT. */
    uint64_t ci = 0;
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 2, (const uint8_t *)"a", 1,
                                         &ci, NULL, NULL),
                   STM_ENOENT);

    /* dir=3's record survives. */
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 3, (const uint8_t *)"x", 1,
                                        &ci, NULL, NULL));
    STM_ASSERT_EQ(ci, (uint64_t)200);

    /* Reuse the cleared dir: alloc into dir=2 succeeds with the
     * SAME name `b` that was previously tombstoned — proving the
     * tombstone is gone (not reused). The test seam: post-drop, the
     * chain at fnv1a64("b") starts EMPTY, install at probe 0. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"b", 1,
                                       300, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 2, (const uint8_t *)"b", 1,
                                        &ci, NULL, NULL));
    STM_ASSERT_EQ(ci, (uint64_t)300);

    di_test_idx_close(idx);
}

STM_TEST(dirent_r73_p2_1_drop_for_dir_arg_validation) {
    stm_dirent_index *idx = di_test_idx();
    size_t n = 0;
    STM_ASSERT_ERR(stm_dirent_drop_for_dir(NULL, 1, 2, &n), STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_drop_for_dir(idx, 0, 2, &n),  STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_drop_for_dir(idx, 1, 0, &n),  STM_EINVAL);
    /* out_dropped optional — STM_OK with NULL. */
    STM_ASSERT_OK(stm_dirent_drop_for_dir(idx, 1, 2, NULL));
    di_test_idx_close(idx);
}

/* The first records of a directory go, in the key order their range was
 * read in, and no other's do. */
STM_TEST(dirent_drop_some_takes_the_first_in_key_order) {
    stm_dirent_index *idx = di_test_idx();
    enum { N = 9 };
    uint8_t lo[STM_DIRENT_RECORD_KEY_BYTES], hi[STM_DIRENT_RECORD_KEY_BYTES];
    uint8_t l2[STM_DIRENT_RECORD_KEY_BYTES], h2[STM_DIRENT_RECORD_KEY_BYTES];
    size_t n = 7, went = 7;
    STM_ASSERT_OK(stm_dirent_some_keys(idx, 1, 2, 4, lo, hi, &n));
    STM_ASSERT_EQ(n, (size_t)0);                /* a dataset with no tree */
    for (unsigned i = 0; i < (unsigned)N; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "e%u", i);
        for (uint64_t dir = 2; dir <= 3u; dir++)
            STM_ASSERT_OK(stm_dirent_alloc(idx, 1, dir, (const uint8_t *)nm,
                                           (uint8_t)strlen(nm), 100u + i, 0,
                                           STM_DT_REG));
    }
    STM_ASSERT_OK(stm_dirent_some_keys(idx, 1, 2, 4, lo, hi, &n));
    STM_ASSERT_EQ(n, (size_t)4);
    STM_ASSERT_TRUE(memcmp(lo, hi, sizeof lo) <= 0);
    STM_ASSERT_OK(stm_dirent_some_keys(idx, 1, 2, 1, l2, h2, &n));
    STM_ASSERT_TRUE(memcmp(h2, hi, sizeof hi) < 0);
    STM_ASSERT_OK(stm_dirent_drop_some(idx, 1, 2, 4, &went));
    STM_ASSERT_EQ(went, (size_t)4);
    STM_ASSERT_OK(stm_dirent_some_keys(idx, 1, 2, 1, l2, h2, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_TRUE(memcmp(h2, hi, sizeof hi) > 0);
    STM_ASSERT_OK(stm_dirent_some_keys(idx, 1, 2, SIZE_MAX, l2, h2, &n));
    STM_ASSERT_EQ(n, (size_t)N - 4u);
    STM_ASSERT_OK(stm_dirent_drop_some(idx, 1, 2, SIZE_MAX, &went));
    STM_ASSERT_EQ(went, (size_t)N - 4u);
    STM_ASSERT_OK(stm_dirent_records_for_dir(idx, 1, 2, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_OK(stm_dirent_records_for_dir(idx, 1, 3, &n));
    STM_ASSERT_EQ(n, (size_t)N);
    STM_ASSERT_ERR(stm_dirent_some_keys(idx, 1, 0, 1, lo, hi, &n), STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_some_keys(NULL, 1, 2, 1, lo, hi, &n), STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_drop_some(NULL, 1, 2, 1, &went), STM_EINVAL);
    di_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* P8-POSIX-4 readdir tests.                                            */
/* ------------------------------------------------------------------ */

STM_TEST(dirent_readdir_empty_dir) {
    stm_dirent_index *idx = di_test_idx();
    /* Empty directory: readdir returns 0 entries, cursor unchanged. */
    uint64_t cursor = 0;
    stm_dirent_entry batch[16];
    size_t n = 999;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_EQ(cursor, (uint64_t)0);
    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_single_entry) {
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"foo", 3,
                                       100, 7, STM_DT_REG));

    uint64_t cursor = 0;
    stm_dirent_entry batch[16];
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(batch[0].child_ino, (uint64_t)100);
    STM_ASSERT_EQ(batch[0].child_gen, (uint64_t)7);
    STM_ASSERT_EQ(batch[0].child_type, (uint8_t)STM_DT_REG);
    STM_ASSERT_EQ(batch[0].name_len, (uint8_t)3);
    STM_ASSERT_TRUE(memcmp(batch[0].name, "foo", 3) == 0);
    /* cursor advanced past the entry's hash_probe. */
    STM_ASSERT_TRUE(cursor > batch[0].hash_probe);

    /* Second call: no more entries. */
    n = 999;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_multiple_entries_hash_order) {
    stm_dirent_index *idx = di_test_idx();
    /* Insert 5 entries; readdir returns them in hash_probe-ascending
     * order regardless of insertion order. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"alpha", 5,
                                       1, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"beta", 4,
                                       2, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"gamma", 5,
                                       3, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"delta", 5,
                                       4, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"epsilon", 7,
                                       5, 0, STM_DT_REG));

    uint64_t cursor = 0;
    stm_dirent_entry batch[16];
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)5);

    /* Verify hash_probe-ascending order. */
    for (size_t i = 1; i < n; i++) {
        STM_ASSERT_TRUE(batch[i - 1].hash_probe < batch[i].hash_probe);
    }

    /* All five inos are present. Track via bitmap; probe-order is
     * hash-determined. */
    uint8_t seen[6] = {0};
    for (size_t i = 0; i < n; i++) {
        STM_ASSERT_TRUE(batch[i].child_ino >= 1 && batch[i].child_ino <= 5);
        seen[batch[i].child_ino] = 1;
    }
    for (size_t i = 1; i <= 5; i++) STM_ASSERT_TRUE(seen[i]);

    /* Second call: 0 entries. */
    n = 999;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_skips_tombstones) {
    /* Models dirent.tla::ReaddirNoTombstoneEmitted — tombstones from
     * prior unlinks are NEVER returned. Forced FNV collision: "n_a"
     * and "n_b" hash differently here (not the spec's collision pair),
     * but the principle is the same — unlink one, readdir returns the
     * other but never the tombstone. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"keep1", 5,
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"drop", 4,
                                       101, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"keep2", 5,
                                       102, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, (const uint8_t *)"drop", 4));

    uint64_t cursor = 0;
    stm_dirent_entry batch[16];
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    /* Neither returned entry is the tombstone (101). */
    for (size_t i = 0; i < n; i++) {
        STM_ASSERT_TRUE(batch[i].child_ino != (uint64_t)101);
        STM_ASSERT_TRUE(batch[i].name_len > 0u);
    }
    /* Both 100 and 102 are present. */
    bool saw_100 = false, saw_102 = false;
    for (size_t i = 0; i < n; i++) {
        if (batch[i].child_ino == 100u) saw_100 = true;
        if (batch[i].child_ino == 102u) saw_102 = true;
    }
    STM_ASSERT_TRUE(saw_100 && saw_102);

    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_pagination_max_entries_one) {
    /* Models dirent.tla::ReaddirNoDuplicateProbeInLog — strict cursor
     * advance prevents same-probe re-emit. With max_entries=1, a full
     * iteration emits each record exactly once. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"e1", 2,
                                       1, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"e2", 2,
                                       2, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"e3", 2,
                                       3, 0, STM_DT_REG));

    uint64_t cursor = 0;
    uint64_t seen_inos[3] = {0};
    size_t total = 0;
    for (int iter = 0; iter < 10; iter++) {
        stm_dirent_entry batch[1];
        size_t n = 0;
        STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 1, &n));
        if (n == 0) break;
        STM_ASSERT_EQ(n, (size_t)1);
        STM_ASSERT_TRUE(total < 3);
        seen_inos[total++] = batch[0].child_ino;
    }
    STM_ASSERT_EQ(total, (size_t)3);

    /* All three inos returned exactly once. */
    bool s1 = false, s2 = false, s3 = false;
    for (size_t i = 0; i < 3; i++) {
        if (seen_inos[i] == 1u) s1 = true;
        if (seen_inos[i] == 2u) s2 = true;
        if (seen_inos[i] == 3u) s3 = true;
    }
    STM_ASSERT_TRUE(s1 && s2 && s3);

    di_test_idx_close(idx);
}

/* A page of a listing reads the records it hands out and no others, so a listing
 * reads a directory once, not once a page. */
STM_TEST(dirent_readdir_reads_a_page_for_a_page) {
    enum { NAMES = 1000, PAGE = 10 };
    stm_dirent_index *idx = di_test_idx();
    for (uint64_t dir = 1u; dir <= 3u; dir++) {
        for (unsigned i = 0; i < (dir == 2u ? NAMES : PAGE); i++) {
            char nm[16];
            const int l = snprintf(nm, sizeof nm, "n%u", i);
            STM_ASSERT_OK(stm_dirent_alloc(idx, 1, dir, (const uint8_t *)nm,
                                           (uint8_t)l, i + 1u, 0, STM_DT_REG));
        }
    }
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    STM_ASSERT(ebr != NULL);
    for (unsigned way = 0; way < 2u; way++) {
        static bool seen[NAMES + 1u];
        memset(seen, 0, sizeof seen);
        uint64_t cursor = 0, was = stm_dirent_records_listed_for_test();
        const uint64_t first = was;
        for (unsigned page = 0; page < NAMES / PAGE; page++) {
            stm_dirent_entry e[PAGE];
            size_t n = 0;
            stm_ebr_enter(ebr);
            const stm_status s = way == 0u
                ? stm_dirent_readdir(idx, 1, 2, &cursor, e, PAGE, &n)
                : stm_dirent_readdir_concurrent(idx, ebr, 1, 2, &cursor, e, PAGE,
                                                &n);
            stm_ebr_exit(ebr);
            STM_ASSERT_OK(s);
            STM_ASSERT_EQ(n, (size_t)PAGE);
            for (size_t i = 0; i < n; i++) {
                STM_ASSERT_TRUE(e[i].child_ino <= NAMES && !seen[e[i].child_ino]);
                seen[e[i].child_ino] = true;
            }
            const uint64_t now = stm_dirent_records_listed_for_test();
            STM_ASSERT_EQ(now - was, (uint64_t)PAGE);
            was = now;
        }
        stm_dirent_entry e[PAGE];
        size_t n = 1;
        STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, e, PAGE, &n));
        STM_ASSERT_EQ(n, (size_t)0);
        STM_ASSERT_EQ(stm_dirent_records_listed_for_test() - first,
                      (uint64_t)NAMES);
    }
    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_per_dir_isolation) {
    stm_dirent_index *idx = di_test_idx();
    /* Same name in three different (ds, dir) pairs. readdir on each
     * sees only its own. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"name", 4,
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 3, (const uint8_t *)"name", 4,
                                       200, 0, STM_DT_DIR));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 2, 2, (const uint8_t *)"name", 4,
                                       300, 0, STM_DT_LNK));

    stm_dirent_entry batch[16];
    uint64_t cursor;
    size_t n;

    /* readdir(ds=1, dir=2) → only child_ino=100. */
    cursor = 0; n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(batch[0].child_ino, (uint64_t)100);

    /* readdir(ds=1, dir=3) → only child_ino=200. */
    cursor = 0; n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 3, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(batch[0].child_ino, (uint64_t)200);

    /* readdir(ds=2, dir=2) → only child_ino=300. */
    cursor = 0; n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 2, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(batch[0].child_ino, (uint64_t)300);

    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_resume_after_create_past_cursor) {
    /* Verify between-call concurrent-Create semantics: a Create that
     * lands at a probe ≥ remaining-cursor is visible to the next
     * readdir step; one that lands at probe < cursor is invisible.
     *
     * Concrete: paginate 1 entry at a time. After the first call,
     * insert a NEW entry. If its hash_probe lands ≥ cursor, the
     * next call returns it; otherwise not. We don't predict the
     * hash, but we verify that whichever happens, the returned set
     * is consistent (no probe-duplicates, no original entry returned
     * twice).
     */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"alpha", 5,
                                       1, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"beta", 4,
                                       2, 0, STM_DT_REG));

    /* First call: emits one of {1, 2}. */
    uint64_t cursor = 0;
    stm_dirent_entry first[1];
    size_t fn = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, first, 1, &fn));
    STM_ASSERT_EQ(fn, (size_t)1);
    uint64_t cursor_after_first = cursor;

    /* Insert a new entry. Its probe is FNV-determined (we don't
     * predict). */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"gamma", 5,
                                       3, 0, STM_DT_REG));

    /* Continue iterating. We may see 2 entries (other original + new)
     * or 1 entry (just other original) depending on where "gamma"
     * landed. In either case, we never see the FIRST returned entry
     * again — that's the cursor-monotone-advance guarantee. */
    uint64_t seen_inos[3] = { first[0].child_ino, 0, 0 };
    size_t   total = 1;
    for (int iter = 0; iter < 10; iter++) {
        stm_dirent_entry batch[1];
        size_t n = 0;
        STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 1, &n));
        if (n == 0) break;
        STM_ASSERT_EQ(n, (size_t)1);
        /* Returned entry must not equal the first. */
        STM_ASSERT_TRUE(batch[0].child_ino != first[0].child_ino);
        STM_ASSERT_TRUE(total < 3);
        seen_inos[total++] = batch[0].child_ino;
    }
    /* No duplicates among seen_inos. */
    if (total >= 2) STM_ASSERT_TRUE(seen_inos[0] != seen_inos[1]);
    if (total >= 3) {
        STM_ASSERT_TRUE(seen_inos[0] != seen_inos[2]);
        STM_ASSERT_TRUE(seen_inos[1] != seen_inos[2]);
    }
    /* Cursor monotonically advanced. */
    STM_ASSERT_TRUE(cursor >= cursor_after_first);

    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_arg_validation) {
    stm_dirent_index *idx = di_test_idx();
    uint64_t cursor = 0;
    stm_dirent_entry batch[4];
    size_t n = 0;

    /* NULL idx. */
    STM_ASSERT_ERR(stm_dirent_readdir(NULL, 1, 2, &cursor, batch, 4, &n),
                   STM_EINVAL);
    /* NULL cursor. */
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 1, 2, NULL, batch, 4, &n),
                   STM_EINVAL);
    /* NULL out_entries. */
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 1, 2, &cursor, NULL, 4, &n),
                   STM_EINVAL);
    /* NULL out_returned. */
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 4, NULL),
                   STM_EINVAL);
    /* dataset_id == 0. */
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 0, 2, &cursor, batch, 4, &n),
                   STM_EINVAL);
    /* dir_ino == 0. */
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 1, 0, &cursor, batch, 4, &n),
                   STM_EINVAL);
    /* max_entries == 0. */
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 0, &n),
                   STM_EINVAL);

    di_test_idx_close(idx);
}

/* R75 P2-1: cursor saturation sentinel. When the caller passes
 * cursor=UINT64_MAX (either organically from a prior emit's
 * saturation, or from caller error), readdir short-circuits and
 * returns 0 entries. Without this guard, a record at probe=UINT64_MAX
 * would re-emit forever because the strict-less-than filter
 * `r->hash_probe < UINT64_MAX` is false at probe=UINT64_MAX. */
STM_TEST(dirent_readdir_r75_p2_1_cursor_saturation_terminates) {
    stm_dirent_index *idx = di_test_idx();
    /* Even with a live record present, cursor=UINT64_MAX returns 0. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"foo", 3,
                                       100, 0, STM_DT_REG));
    uint64_t cursor = UINT64_MAX;
    stm_dirent_entry batch[16];
    size_t n = 999;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_EQ(cursor, (uint64_t)UINT64_MAX);

    /* Empty dir + saturated cursor also returns 0 (no infinite loop). */
    cursor = UINT64_MAX; n = 999;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 999, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

/* R75 P3-1: out-param zero-init contract. *out_returned must be
 * zero-init'd BEFORE arg validation, so callers observing on
 * STM_EINVAL see a defined value (0) regardless of which validation
 * step rejected. */
STM_TEST(dirent_readdir_r75_p3_1_out_param_zero_init_on_einval) {
    stm_dirent_index *idx = di_test_idx();
    uint64_t cursor = 0;
    stm_dirent_entry batch[4];

    /* Pre-fill with sentinel; STM_EINVAL must overwrite to 0. */
    size_t n = 0xDEADBEEFu;
    STM_ASSERT_ERR(stm_dirent_readdir(idx, /*ds=*/0, 2, &cursor, batch, 4, &n),
                   STM_EINVAL);
    STM_ASSERT_EQ(n, (size_t)0);

    /* dir_ino = 0 — same contract. */
    n = 0xDEADBEEFu;
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 1, /*dir=*/0, &cursor, batch, 4, &n),
                   STM_EINVAL);
    STM_ASSERT_EQ(n, (size_t)0);

    /* max_entries = 0 — same. */
    n = 0xDEADBEEFu;
    STM_ASSERT_ERR(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 0, &n),
                   STM_EINVAL);
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

STM_TEST(dirent_readdir_after_drop_for_dir) {
    /* drop_for_dir wipes records[]; subsequent readdir on the dir
     * returns 0 entries. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"a", 1, 1, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"b", 1, 2, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 2, (const uint8_t *)"a", 1));
    /* Pre-drop: readdir returns "b" (one live + one tombstone). */
    uint64_t cursor = 0;
    stm_dirent_entry batch[16];
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(batch[0].child_ino, (uint64_t)2);
    /* drop the dir. */
    STM_ASSERT_OK(stm_dirent_drop_for_dir(idx, 1, 2, NULL));
    /* Post-drop: readdir from cursor=0 returns 0. */
    cursor = 0; n = 999;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 2, &cursor, batch, 16, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

/* ========================================================================= */
/* P8-POSIX-9b: stm_dirent_swap_two — RENAME_EXCHANGE primitive.              */
/* ========================================================================= */

STM_TEST(dirent_swap_two_same_dir) {
    bool torn = false;
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    /* Two distinct dirents in the same directory. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"a", 1,
                                        10, 1, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"b", 1,
                                        20, 2, STM_DT_DIR));

    STM_ASSERT_OK(stm_dirent_swap_two(idx, 1,
                                            100, (const uint8_t *)"a", 1,
                                            100, (const uint8_t *)"b", 1, &torn));

    /* a → 20/2/DIR, b → 10/1/REG. */
    uint64_t ino = 0, gen = 0; uint8_t typ = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"a", 1,
                                          &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 20u);
    STM_ASSERT_EQ(gen, 2u);
    STM_ASSERT_EQ(typ, (uint8_t)STM_DT_DIR);

    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"b", 1,
                                          &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 10u);
    STM_ASSERT_EQ(gen, 1u);
    STM_ASSERT_EQ(typ, (uint8_t)STM_DT_REG);

    di_test_idx_close(idx);
}

STM_TEST(dirent_swap_two_cross_dir) {
    bool torn = false;
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"x", 1,
                                        10, 1, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 200,
                                        (const uint8_t *)"y", 1,
                                        20, 2, STM_DT_REG));

    STM_ASSERT_OK(stm_dirent_swap_two(idx, 1,
                                            100, (const uint8_t *)"x", 1,
                                            200, (const uint8_t *)"y", 1, &torn));

    uint64_t ino = 0, gen = 0; uint8_t typ = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"x", 1,
                                          &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 20u);
    STM_ASSERT_EQ(gen, 2u);
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 200, (const uint8_t *)"y", 1,
                                          &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 10u);
    STM_ASSERT_EQ(gen, 1u);

    di_test_idx_close(idx);
}

STM_TEST(dirent_swap_two_is_self_inverse) {
    bool torn = false;
    /* Swap is its own inverse: swap(a,b) twice restores identity. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"a", 1,
                                        10, 1, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"b", 1,
                                        20, 2, STM_DT_DIR));

    STM_ASSERT_OK(stm_dirent_swap_two(idx, 1,
                                            100, (const uint8_t *)"a", 1,
                                            100, (const uint8_t *)"b", 1, &torn));
    STM_ASSERT_OK(stm_dirent_swap_two(idx, 1,
                                            100, (const uint8_t *)"a", 1,
                                            100, (const uint8_t *)"b", 1, &torn));

    uint64_t ino = 0, gen = 0; uint8_t typ = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"a", 1,
                                          &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 10u);
    STM_ASSERT_EQ(gen, 1u);
    STM_ASSERT_EQ(typ, (uint8_t)STM_DT_REG);
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"b", 1,
                                          &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 20u);
    STM_ASSERT_EQ(gen, 2u);
    STM_ASSERT_EQ(typ, (uint8_t)STM_DT_DIR);

    di_test_idx_close(idx);
}

STM_TEST(dirent_swap_two_self_swap_refused) {
    bool torn = false;
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"a", 1,
                                        10, 1, STM_DT_REG));

    /* Same dir, same name → STM_EINVAL. */
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             100, (const uint8_t *)"a", 1,
                                             100, (const uint8_t *)"a", 1, &torn),
                   STM_EINVAL);

    di_test_idx_close(idx);
}

STM_TEST(dirent_swap_two_missing_either_returns_enoent) {
    bool torn = false;
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"a", 1,
                                        10, 1, STM_DT_REG));

    /* Missing src → ENOENT. */
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             100, (const uint8_t *)"missing", 7,
                                             100, (const uint8_t *)"a", 1, &torn),
                   STM_ENOENT);
    /* Missing dst → ENOENT. */
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             100, (const uint8_t *)"a", 1,
                                             100, (const uint8_t *)"missing", 7, &torn),
                   STM_ENOENT);

    di_test_idx_close(idx);
}

STM_TEST(dirent_swap_two_arg_validation) {
    bool torn = false;
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"a", 1,
                                        10, 1, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                        (const uint8_t *)"b", 1,
                                        20, 2, STM_DT_REG));

    /* NULL idx. */
    STM_ASSERT_ERR(stm_dirent_swap_two(NULL, 1,
                                             100, (const uint8_t *)"a", 1,
                                             100, (const uint8_t *)"b", 1, &torn),
                   STM_EINVAL);
    /* Zero ds / dir. */
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 0,
                                             100, (const uint8_t *)"a", 1,
                                             100, (const uint8_t *)"b", 1, &torn),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             0,   (const uint8_t *)"a", 1,
                                             100, (const uint8_t *)"b", 1, &torn),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             100, (const uint8_t *)"a", 1,
                                             0,   (const uint8_t *)"b", 1, &torn),
                   STM_EINVAL);
    /* NULL name / zero name_len. */
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             100, NULL, 1,
                                             100, (const uint8_t *)"b", 1, &torn),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             100, (const uint8_t *)"a", 0,
                                             100, (const uint8_t *)"b", 1, &torn),
                   STM_EINVAL);
    /* NULL out_torn. */
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                             100, (const uint8_t *)"a", 1,
                                             100, (const uint8_t *)"b", 1, NULL),
                   STM_EINVAL);
    STM_ASSERT_TRUE(!torn);

    di_test_idx_close(idx);
}

/* A swap whose second put fails puts the first name back; only when that
 * fails too is the swap left half done, and then the caller is told. */
static void swap_fail_leg(unsigned mask, bool want_torn)
{
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                      10, 1, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 200, (const uint8_t *)"b", 1,
                                      20, 2, STM_DT_DIR));
    bool torn = !want_torn;
    stm_dirent_fail_next_swap_puts_for_test(idx, mask, STM_EIO);
    STM_ASSERT_ERR(stm_dirent_swap_two(idx, 1,
                                          100, (const uint8_t *)"a", 1,
                                          200, (const uint8_t *)"b", 1, &torn),
                   STM_EIO);
    STM_ASSERT_EQ(torn, want_torn);
    uint64_t ino = 0, gen = 0; uint8_t typ = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"a", 1,
                                       &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, want_torn ? 20u : 10u);
    STM_ASSERT_EQ(gen, want_torn ? 2u : 1u);
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 200, (const uint8_t *)"b", 1,
                                       &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 20u);
    STM_ASSERT_EQ(gen, 2u);
    if (!want_torn) {
        /* one-shot: the next swap lands whole */
        STM_ASSERT_OK(stm_dirent_swap_two(idx, 1,
                                             100, (const uint8_t *)"a", 1,
                                             200, (const uint8_t *)"b", 1,
                                             &torn));
        STM_ASSERT_TRUE(!torn);
        STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"a", 1,
                                           &ino, &gen, &typ));
        STM_ASSERT_EQ(ino, 20u);
        STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 200, (const uint8_t *)"b", 1,
                                           &ino, &gen, &typ));
        STM_ASSERT_EQ(ino, 10u);
    }
    di_test_idx_close(idx);
}

STM_TEST(dirent_swap_two_failure_keeps_both_names_or_reports_torn) {
    swap_fail_leg(1u, false);
    swap_fail_leg(2u, false);
    swap_fail_leg(2u | 4u, true);
}

/* ========================================================================= */
/* P8-POSIX-9b WHITEOUT (renameat2 RENAME_WHITEOUT) — dirent.tla::Whiteout. */
/* ========================================================================= */

STM_TEST(dirent_whiteout_basic_lookup_returns_enoent) {
    /* Create a name, whiteout it, lookup returns ENOENT (the
     * whiteout hides the name from lookup view). */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                         42, 0, STM_DT_REG));

    /* Lookup before whiteout: returns ino=42. */
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"a", 1,
                                          &ino, NULL, NULL));
    STM_ASSERT_EQ(ino, (uint64_t)42);

    /* Whiteout. */
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"a", 1));

    /* Lookup after whiteout: ENOENT. */
    ino = 99;
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"a", 1,
                                           &ino, NULL, NULL),
                   STM_ENOENT);
    STM_ASSERT_EQ(ino, (uint64_t)0);  /* zero-init contract */

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_emitted_in_readdir) {
    /* Whiteout slots ARE emitted in readdir output (with
     * child_ino=0 + child_type=STM_DT_WHITEOUT). The name is
     * preserved so overlayfs userspace can interpret it. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    /* Live entry "a" + a soon-to-be-whiteout "b" + live "c". */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                         11, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"b", 1,
                                         22, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"c", 1,
                                         33, 0, STM_DT_REG));

    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"b", 1));

    uint64_t cursor = 0;
    stm_dirent_entry batch[8];
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 100, &cursor, batch, 8, &n));
    STM_ASSERT_EQ(n, (size_t)3);

    /* Find the whiteout entry by name "b". */
    bool saw_a = false, saw_b_whiteout = false, saw_c = false;
    for (size_t i = 0; i < n; i++) {
        if (batch[i].name_len == 1 && batch[i].name[0] == 'a') {
            STM_ASSERT_EQ(batch[i].child_ino, (uint64_t)11);
            STM_ASSERT_EQ((int)batch[i].child_type, (int)STM_DT_REG);
            saw_a = true;
        } else if (batch[i].name_len == 1 && batch[i].name[0] == 'b') {
            STM_ASSERT_EQ(batch[i].child_ino, (uint64_t)0);
            STM_ASSERT_EQ((int)batch[i].child_type, (int)STM_DT_WHITEOUT);
            saw_b_whiteout = true;
        } else if (batch[i].name_len == 1 && batch[i].name[0] == 'c') {
            STM_ASSERT_EQ(batch[i].child_ino, (uint64_t)33);
            STM_ASSERT_EQ((int)batch[i].child_type, (int)STM_DT_REG);
            saw_c = true;
        }
    }
    STM_ASSERT_TRUE(saw_a && saw_b_whiteout && saw_c);

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_then_create_overwrites_slot) {
    /* Whiteout a name, then alloc a fresh record at the same name —
     * the new record overwrites the whiteout slot (chain
     * integrity preserved). Subsequent lookup returns the NEW
     * ino (not the whiteout). */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                         42, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"a", 1));

    /* Re-create. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                         77, 1, STM_DT_DIR));

    /* Lookup returns the new (ino=77, type=DIR). */
    uint64_t ino = 0, gen = 0;
    uint8_t  type = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"a", 1,
                                          &ino, &gen, &type));
    STM_ASSERT_EQ(ino, (uint64_t)77);
    STM_ASSERT_EQ(gen, (uint64_t)1);
    STM_ASSERT_EQ((int)type, (int)STM_DT_DIR);

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_preserves_chain_integrity_for_collision) {
    /* Forced FNV collision — names that hash to the same probe must
     * remain reachable through whiteouts in the chain. Same shape
     * as the tombstone chain-integrity test but with a whiteout
     * instead of a tombstone in the middle of the chain. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    /* Alloc 4 names; the second gets whiteouted; the third + fourth
     * must still be findable. The chain is implicit in the FNV
     * hash + open-addressing — we don't need to control collisions
     * directly because dirent_alloc handles probing. */
    char nm[8];
    for (int i = 0; i < 4; i++) {
        snprintf(nm, sizeof nm, "f%d", i);
        STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100,
                                             (const uint8_t *)nm,
                                             (uint8_t)strlen(nm),
                                             100u + (uint64_t)i, 0,
                                             STM_DT_REG));
    }

    /* Whiteout f1. */
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 100,
                                            (const uint8_t *)"f1", 2));

    /* f0, f2, f3 still findable. f1 is hidden. */
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"f0", 2,
                                          &ino, NULL, NULL));
    STM_ASSERT_EQ(ino, (uint64_t)100);
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"f1", 2,
                                           &ino, NULL, NULL),
                   STM_ENOENT);
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"f2", 2,
                                          &ino, NULL, NULL));
    STM_ASSERT_EQ(ino, (uint64_t)102);
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"f3", 2,
                                          &ino, NULL, NULL));
    STM_ASSERT_EQ(ino, (uint64_t)103);

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_unlink_returns_enoent) {
    /* unlink on a whiteout-named slot returns ENOENT (no live
     * record to remove). */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                         42, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"a", 1));
    STM_ASSERT_ERR(stm_dirent_unlink(idx, 1, 100, (const uint8_t *)"a", 1),
                   STM_ENOENT);

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_count_excludes_whiteouts) {
    /* count_for_dir counts only LIVE records — whiteouts and
     * tombstones don't contribute. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                         11, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"b", 1,
                                         22, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"c", 1,
                                         33, 0, STM_DT_REG));

    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 100, &n));
    STM_ASSERT_EQ(n, (size_t)3);

    /* Whiteout b. count drops to 2. */
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"b", 1));
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 100, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    /* Tombstone c (unlink). count drops to 1. */
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 100, (const uint8_t *)"c", 1));
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 100, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_on_missing_returns_enoent) {
    /* whiteout on a name that doesn't exist (or is already a
     * whiteout / tombstone) returns ENOENT. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    /* No record at "z" — whiteout returns ENOENT. */
    STM_ASSERT_ERR(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"z", 1),
                   STM_ENOENT);

    /* whiteout an existing name, then try to whiteout it again —
     * the second call sees no live record + returns ENOENT. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"a", 1,
                                         42, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"a", 1));
    STM_ASSERT_ERR(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"a", 1),
                   STM_ENOENT);

    /* whiteout-then-unlink: same shape — the unlink sees the
     * whiteout's matching name + returns ENOENT (no live record). */
    STM_ASSERT_ERR(stm_dirent_unlink(idx, 1, 100, (const uint8_t *)"a", 1),
                   STM_ENOENT);

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_arg_validation) {
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    /* NULL idx. */
    STM_ASSERT_ERR(stm_dirent_whiteout(NULL, 1, 100, (const uint8_t *)"a", 1),
                   STM_EINVAL);
    /* NULL name. */
    STM_ASSERT_ERR(stm_dirent_whiteout(idx, 1, 100, NULL, 1),
                   STM_EINVAL);
    /* dataset_id == 0. */
    STM_ASSERT_ERR(stm_dirent_whiteout(idx, 0, 100, (const uint8_t *)"a", 1),
                   STM_EINVAL);
    /* dir_ino == 0. */
    STM_ASSERT_ERR(stm_dirent_whiteout(idx, 1, 0, (const uint8_t *)"a", 1),
                   STM_EINVAL);
    /* name_len == 0. */
    STM_ASSERT_ERR(stm_dirent_whiteout(idx, 1, 100, (const uint8_t *)"a", 0),
                   STM_EINVAL);

    di_test_idx_close(idx);
}

/* A create that meets a tombstone before its own name's whiteout puts
 * the name back where the whiteout is. Installing at the tombstone would
 * leave the directory holding the file and its whiteout at once, and an
 * unlink would then bring the whiteout back. Forced layout: a tombstone
 * at baz's first probe, baz's whiteout at the next. */
static size_t readdir_count(stm_dirent_index *idx, stm_dirent_entry *batch,
                            size_t cap)
{
    uint64_t cursor = 0;
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 100, &cursor, batch, cap, &n));
    return n;
}

STM_TEST(dirent_create_reuses_its_own_whiteout_past_a_tombstone) {
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);
    uint64_t h = stm_dirent_fnv1a64_for_test((const uint8_t *)"baz", 3);
    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
            idx, 1, 100, h, NULL, 0, 0, 0, 0, STM_DIRENT_FLAG_TOMBSTONE));
    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
            idx, 1, 100, h + 1u, (const uint8_t *)"baz", 3, 0, 0,
            STM_DT_WHITEOUT, STM_DIRENT_FLAG_WHITEOUT));
    stm_dirent_entry batch[8];
    STM_ASSERT_EQ(readdir_count(idx, batch, 8), (size_t)1);
    STM_ASSERT_EQ(batch[0].child_type, (uint8_t)STM_DT_WHITEOUT);

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"baz", 3,
                                      99, 0, STM_DT_REG));
    STM_ASSERT_EQ(readdir_count(idx, batch, 8), (size_t)1);
    STM_ASSERT_EQ(batch[0].child_type, (uint8_t)STM_DT_REG);
    STM_ASSERT_EQ(batch[0].child_ino, 99u);
    uint64_t ino = 0, gen = 0; uint8_t typ = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"baz", 3,
                                       &ino, &gen, &typ));
    STM_ASSERT_EQ(ino, 99u);

    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 100, (const uint8_t *)"baz", 3));
    STM_ASSERT_EQ(readdir_count(idx, batch, 8), (size_t)0);
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"baz", 3,
                                        &ino, &gen, &typ),
                   STM_ENOENT);
    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_preserved_under_hash_collision) {
    /* R88 P2-1 regression: a different-name alloc whose chain
     * walk visits a non-matching whiteout slot MUST NOT overwrite
     * the whiteout marker. Pre-fix, stm_dirent_alloc treated EVERY
     * whiteout (regardless of name) as install candidate; the
     * collision case silently destroyed the marker.
     *
     * Forced-collision construction: install a whiteout for
     * "foo" at the EXACT starting probe of "baz"'s chain (using
     * the test-only stm_dirent_install_at_probe_for_test). Then
     * alloc("baz"). Pre-fix outcome: chain walks from baz's hash,
     * sees the whiteout, treats it as install candidate, walks
     * past, hits EMPTY, installs at the whiteout's slot — whiteout
     * for "foo" gone. Post-fix outcome: chain walks past the
     * different-name whiteout (treats it like a colliding live
     * record), installs at the next EMPTY probe — whiteout for
     * "foo" preserved.
     *
     * Verification via readdir output: post-alloc, both "baz"
     * (live REG) and "foo" (WHITEOUT) MUST be present. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    uint64_t baz_hash =
            stm_dirent_fnv1a64_for_test((const uint8_t *)"baz", 3);

    /* Install a whiteout for "foo" at baz's starting probe. The
     * test seam bypasses the chain walk so we don't need names
     * that actually fnv-1a-collide. */
    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
            idx, 1, 100, baz_hash,
            (const uint8_t *)"foo", 3,
            /* child_ino = */ 0, /* child_gen = */ 0,
            STM_DT_WHITEOUT, STM_DIRENT_FLAG_WHITEOUT));

    /* Now alloc("baz") — the chain walks from baz_hash + 0,
     * sees the whiteout for "foo" first, MUST walk past
     * (different name), and install at the next EMPTY probe. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"baz", 3,
                                         /* child_ino = */ 99, 0,
                                         STM_DT_REG));

    /* Verify via readdir that BOTH the whiteout and the live
     * record are present. */
    uint64_t cursor = 0;
    stm_dirent_entry batch[8];
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 100, &cursor, batch, 8, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    bool saw_foo_whiteout = false, saw_baz_live = false;
    for (size_t i = 0; i < n; i++) {
        if (batch[i].name_len == 3 &&
            memcmp(batch[i].name, "foo", 3) == 0 &&
            batch[i].child_type == STM_DT_WHITEOUT &&
            batch[i].child_ino == 0u) {
            saw_foo_whiteout = true;
        }
        if (batch[i].name_len == 3 &&
            memcmp(batch[i].name, "baz", 3) == 0 &&
            batch[i].child_type == STM_DT_REG &&
            batch[i].child_ino == 99u) {
            saw_baz_live = true;
        }
    }
    STM_ASSERT_TRUE(saw_foo_whiteout);   /* fires under R88 P2-1 bug */
    STM_ASSERT_TRUE(saw_baz_live);

    /* Also verify that the live "baz" record landed at a probe
     * STRICTLY GREATER than baz_hash (the whiteout's slot at
     * baz_hash is preserved + occupied). */
    bool found_baz_record = false;
    for (size_t i = 0; i < n; i++) {
        if (batch[i].name_len == 3 &&
            memcmp(batch[i].name, "baz", 3) == 0) {
            STM_ASSERT_TRUE(batch[i].hash_probe > baz_hash);
            found_baz_record = true;
        }
    }
    STM_ASSERT_TRUE(found_baz_record);

    di_test_idx_close(idx);
}

STM_TEST(dirent_whiteout_same_name_create_overwrites_under_collision) {
    /* Sibling test to R88 P2-1: the SAME-NAME alloc-after-whiteout
     * IS expected to overwrite the whiteout slot (the overlayfs
     * "promote name from lower to upper layer" semantic). The fix
     * preserves this behavior — only DIFFERENT-name whiteouts are
     * skipped past as install candidates.
     *
     * Test: install whiteout for "foo" at foo's starting probe;
     * alloc("foo") MUST overwrite the slot, not install at a new
     * probe. */
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);

    uint64_t foo_hash =
            stm_dirent_fnv1a64_for_test((const uint8_t *)"foo", 3);

    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
            idx, 1, 100, foo_hash,
            (const uint8_t *)"foo", 3,
            0, 0, STM_DT_WHITEOUT, STM_DIRENT_FLAG_WHITEOUT));

    /* alloc("foo", ino=42) — same-name promote: should land at
     * the whiteout's slot (foo_hash), not at foo_hash+1. */
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"foo", 3,
                                         42, 0, STM_DT_REG));

    /* Lookup returns the live record; readdir sees only one entry
     * (no whiteout, no double slot). */
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"foo", 3,
                                          &ino, NULL, NULL));
    STM_ASSERT_EQ(ino, (uint64_t)42);

    uint64_t cursor = 0;
    stm_dirent_entry batch[4];
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 100, &cursor, batch, 4, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ((int)batch[0].child_type, (int)STM_DT_REG);
    STM_ASSERT_EQ(batch[0].hash_probe, foo_hash);  /* same slot */

    di_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* 9.7-impl-1c-iii — D1 invariant + attach behavior.                  */
/* ------------------------------------------------------------------ */

/* D1 invariant from the dirent side: distinct datasets get distinct
 * engine handles. The dirent index resolves the engine via
 * stm_dataset_index_get_engine; this test confirms the underlying
 * engines returned for two different datasets are different handles,
 * and a chain in one dataset is invisible from the other. */
STM_TEST(dirent_routes_via_dataset_engine) {
    stm_dirent_index *idx = di_test_idx();

    /* Alloc the SAME name in dataset 1 and dataset 2 — they must NOT
     * collide because the engines have independent keyspaces. The
     * child_inos differ so a lookup verifies the cross-dataset
     * boundary holds. */
    const uint8_t name[] = "shared";
    STM_ASSERT_OK(stm_dirent_alloc(idx, /*ds=*/1, /*dir=*/2,
                                       name, (uint8_t)(sizeof name - 1u),
                                       /*child_ino=*/111, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, /*ds=*/2, /*dir=*/2,
                                       name, (uint8_t)(sizeof name - 1u),
                                       /*child_ino=*/222, 0, STM_DT_DIR));

    stm_btree_engine *eng_a = NULL;
    stm_btree_engine *eng_b = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(di_g_fx_ds_idx, 1, &eng_a));
    STM_ASSERT_OK(stm_dataset_index_get_engine(di_g_fx_ds_idx, 2, &eng_b));
    STM_ASSERT_TRUE(eng_a != NULL);
    STM_ASSERT_TRUE(eng_b != NULL);
    STM_ASSERT_TRUE(eng_a != eng_b);

    /* Same name, same dir_ino, distinct datasets → distinct values. */
    uint64_t ci = 0;
    uint8_t  ct = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 2,
                                        name, (uint8_t)(sizeof name - 1u),
                                        &ci, NULL, &ct));
    STM_ASSERT_EQ(ci, (uint64_t)111);
    STM_ASSERT_EQ(ct, (uint8_t)STM_DT_REG);

    STM_ASSERT_OK(stm_dirent_lookup(idx, 2, 2,
                                        name, (uint8_t)(sizeof name - 1u),
                                        &ci, NULL, &ct));
    STM_ASSERT_EQ(ci, (uint64_t)222);
    STM_ASSERT_EQ(ct, (uint8_t)STM_DT_DIR);

    di_test_idx_close(idx);
}

/* Attaching twice is refused — the borrow is one-time. */
STM_TEST(dirent_attach_dataset_index_refuses_rebind) {
    di_make_tmp("attach");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    di_open_fresh(&d, &b);

    stm_dataset_index *ds = NULL;
    STM_ASSERT_OK(stm_dataset_index_create(0, &ds));
    STM_ASSERT_OK(stm_dataset_index_set_storage(ds, d, b));
    STM_ASSERT_OK(stm_dataset_index_set_crypt_ctx(ds, DI_KEY,
                                                    DI_POOL_UUID,
                                                    DI_DEVICE_UUID));

    stm_dirent_index *idx = stm_dirent_index_create();
    STM_ASSERT_TRUE(idx != NULL);
    STM_ASSERT_OK(stm_dirent_index_attach_dataset_index(idx, ds));
    STM_ASSERT_ERR(stm_dirent_index_attach_dataset_index(idx, ds), STM_EINVAL);

    stm_dirent_index_close(idx);
    stm_dataset_index_close(ds);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(di_tmp_path);
}

/* Attach with NULL args refused. */
STM_TEST(dirent_attach_dataset_index_null_args) {
    stm_dirent_index *idx = stm_dirent_index_create();
    STM_ASSERT_ERR(stm_dirent_index_attach_dataset_index(NULL, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_dirent_index_attach_dataset_index(idx,  NULL),
                   STM_EINVAL);
    /* idx-NULL + ds-non-NULL also refuses; build a throwaway ds to
     * exercise it without needing storage. */
    stm_dataset_index *ds = NULL;
    STM_ASSERT_OK(stm_dataset_index_create(0, &ds));
    STM_ASSERT_ERR(stm_dirent_index_attach_dataset_index(NULL, ds),
                   STM_EINVAL);
    stm_dataset_index_close(ds);
    stm_dirent_index_close(idx);
}

/* Op on a dirent index with no attach refused. */
STM_TEST(dirent_op_without_attach_refused) {
    stm_dirent_index *idx = stm_dirent_index_create();
    const uint8_t name[] = "x";
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, name, 1, 100, 0, STM_DT_REG),
                   STM_EINVAL);
    stm_dirent_index_close(idx);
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

/* The CF-2c drop_for_dir phase-1 collect meets an injected seal MID-WALK
 * with the probe list PARTIALLY FILLED: arm N=1 so the SECOND emitted
 * record fires (1 probe already collected). The blocking scan's locked
 * leg resumes after the last key it delivered, so each record reaches the
 * collector once; a re-delivery would carry a probe twice (4 collected ->
 * a double delete + dropped == 4). out_dropped == 3 EXACT, the knob's -1
 * post-state and one locked leg are the asserts. */
STM_TEST(dirent_cf2d_drop_scan_resumes_after_a_mid_emit_seal) {
    stm_dirent_index *idx = di_test_idx();

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"a", 1,
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"b", 1,
                                       101, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"c", 1,
                                       102, 0, STM_DT_REG));

    leg_count_arm();
    atomic_store(&eng_test_busy_countdown, 1);
    size_t dropped = 0;
    STM_ASSERT_OK(stm_dirent_drop_for_dir(idx, 1, 2, &dropped));
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_busy_countdown),
                  (long long)-1);
    STM_ASSERT_EQ(leg_count_disarm(), 1);
    STM_ASSERT_EQ(dropped, (size_t)3);

    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 2, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

/* The DELETE funnel: arm N=3 so the drop's phase-1 collect consumes
 * crossings 1..3 (its three emits) and the fire lands on crossing 4 —
 * the FIRST di_engine_del. Its locked leg lands the delete; the drop
 * completes exactly. */
STM_TEST(dirent_cf2d_del_funnel_lands_an_injected_seal) {
    stm_dirent_index *idx = di_test_idx();

    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"a", 1,
                                       100, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"b", 1,
                                       101, 0, STM_DT_REG));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"c", 1,
                                       102, 0, STM_DT_REG));

    leg_count_arm();
    atomic_store(&eng_test_busy_countdown, 3);
    size_t dropped = 0;
    STM_ASSERT_OK(stm_dirent_drop_for_dir(idx, 1, 2, &dropped));
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_busy_countdown),
                  (long long)-1);
    STM_ASSERT_EQ(leg_count_disarm(), 1);
    STM_ASSERT_EQ(dropped, (size_t)3);

    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_count_for_dir(idx, 1, 2, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    di_test_idx_close(idx);
}

/* The INSERT funnel: arm N=0 so di_engine_put's first insert_concurrent
 * meets the injected seal; the locked leg lands the alloc and it
 * resolves. */
STM_TEST(dirent_cf2d_put_funnel_lands_an_injected_seal) {
    stm_dirent_index *idx = di_test_idx();

    leg_count_arm();
    atomic_store(&eng_test_busy_countdown, 0);
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 2, (const uint8_t *)"z", 1,
                                       900, 0, STM_DT_REG));
    STM_ASSERT_EQ((long long)atomic_load(&eng_test_busy_countdown),
                  (long long)-1);
    STM_ASSERT_EQ(leg_count_disarm(), 1);

    uint64_t ci = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 2, (const uint8_t *)"z", 1,
                                        &ci, NULL, NULL));
    STM_ASSERT_EQ(ci, (uint64_t)900);

    di_test_idx_close(idx);
}

/* A chain holding two whiteouts of one name (a pool written before a
 * create took its own whiteout, plus a collision): the create takes the
 * first, where lookup stops, as dirent.tla's OwnWhiteoutSlot does. */
STM_TEST(dirent_a_create_takes_the_first_of_its_own_whiteouts) {
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);
    uint64_t h = stm_dirent_fnv1a64_for_test((const uint8_t *)"baz", 3);
    for (uint64_t k = 0; k < 2u; k++)
        STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
                idx, 1, 100, h + k, (const uint8_t *)"baz", 3, 0, 0,
                STM_DT_WHITEOUT, STM_DIRENT_FLAG_WHITEOUT));
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"baz", 3,
                                   99, 0, STM_DT_REG));
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"baz", 3,
                                    &ino, NULL, NULL));
    STM_ASSERT_EQ(ino, 99u);
    di_test_idx_close(idx);
}

/* A create over three of the name's own whiteouts leaves the name one
 * slot: readdir lists it once, and after an unlink nothing of it is
 * listed. */
static size_t di_count_named(stm_dirent_index *idx, const char *nm,
                             uint8_t *out_type)
{
    stm_dirent_entry e[16];
    uint64_t cursor = 0;
    size_t n = 0, hits = 0;
    STM_ASSERT_OK(stm_dirent_readdir(idx, 1, 100, &cursor, e, 16, &n));
    for (size_t i = 0; i < n; i++)
        if (e[i].name_len == strlen(nm) &&
            memcmp(e[i].name, nm, e[i].name_len) == 0) {
            hits++;
            if (out_type) *out_type = e[i].child_type;
        }
    return hits;
}

STM_TEST(dirent_a_create_over_its_own_whiteouts_leaves_one_slot) {
    stm_dirent_index *idx = di_test_idx();
    STM_ASSERT_TRUE(idx != NULL);
    uint64_t h = stm_dirent_fnv1a64_for_test((const uint8_t *)"baz", 3);
    for (uint64_t k = 0; k < 3u; k++)
        STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
                idx, 1, 100, h + k, (const uint8_t *)"baz", 3, 0, 0,
                STM_DT_WHITEOUT, STM_DIRENT_FLAG_WHITEOUT));
    STM_ASSERT_EQ(di_count_named(idx, "baz", NULL), (size_t)3);
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, 100, (const uint8_t *)"baz", 3,
                                   99, 0, STM_DT_REG));
    uint8_t type = 0;
    STM_ASSERT_EQ(di_count_named(idx, "baz", &type), (size_t)1);
    STM_ASSERT_EQ(type, STM_DT_REG);
    STM_ASSERT_OK(stm_dirent_unlink(idx, 1, 100, (const uint8_t *)"baz", 3));
    STM_ASSERT_EQ(di_count_named(idx, "baz", NULL), (size_t)0);
    uint64_t ino = 0;
    STM_ASSERT_ERR(stm_dirent_lookup(idx, 1, 100, (const uint8_t *)"baz", 3,
                                     &ino, NULL, NULL), STM_ENOENT);
    di_test_idx_close(idx);
}

/* ------------------------------------------------------------------ */
/* Vote 186 (OPEN-BUGS (bw)): an unlink deletes its record, keeping a  */
/* tombstone only where a record past it is reached through it, and   */
/* trims the tombstones its delete leaves dead (dirent.tla Unlink).    */
/* Collision chains use the forced hash, as dirent_collide3.cfg's      */
/* HashABC_0, whose low byte carries at the second name.                */
/* ------------------------------------------------------------------ */

#define BW_H 0x12345678abcdefffull

static stm_dirent_slot bw_slot(stm_dirent_index *idx, uint64_t dir,
                               uint64_t probe)
{
    stm_dirent_slot k = STM_DIRENT_SLOT_EMPTY;
    STM_ASSERT_OK(stm_dirent_slot_for_test(idx, 1, dir, probe, &k));
    return k;
}

static void bw_alloc(stm_dirent_index *idx, uint64_t dir, const char *nm,
                     uint64_t ino)
{
    STM_ASSERT_OK(stm_dirent_alloc(idx, 1, dir, (const uint8_t *)nm,
                                   (uint8_t)strlen(nm), ino, 0, STM_DT_REG));
}

static stm_status bw_unlink(stm_dirent_index *idx, uint64_t dir,
                            const char *nm)
{
    return stm_dirent_unlink(idx, 1, dir, (const uint8_t *)nm,
                             (uint8_t)strlen(nm));
}

static uint64_t bw_lookup(stm_dirent_index *idx, uint64_t dir, const char *nm)
{
    uint64_t ino = 0;
    stm_status s = stm_dirent_lookup(idx, 1, dir, (const uint8_t *)nm,
                                     (uint8_t)strlen(nm), &ino, NULL, NULL);
    return s == STM_OK ? ino : 0u;
}

static size_t bw_records(stm_dirent_index *idx, uint64_t dir)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_dirent_records_for_dir(idx, 1, dir, &n));
    return n;
}

/* a, b, c on one chain, then a and b unlinked: two guarding tombstones
 * before c. */
static void bw_two_tombstones_then_c(stm_dirent_index *idx, uint64_t dir)
{
    bw_alloc(idx, dir, "a", 11);
    bw_alloc(idx, dir, "b", 12);
    bw_alloc(idx, dir, "c", 13);
    STM_ASSERT_OK(bw_unlink(idx, dir, "a"));
    STM_ASSERT_OK(bw_unlink(idx, dir, "b"));
    STM_ASSERT_EQ(bw_slot(idx, dir, BW_H),      STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, dir, BW_H + 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, dir, BW_H + 2u), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_EQ(bw_lookup(idx, dir, "c"), (uint64_t)13);
}

/* The leak itself: create-and-unlink of unique names left one tombstone
 * per name, so a long-lived directory grew without bound. */
STM_TEST(dirent_unique_name_churn_leaves_no_records) {
    stm_dirent_index *idx = di_test_idx();
    char nm[32];
    for (unsigned i = 0; i < 8u; i++) {
        snprintf(nm, sizeof nm, "keep%u", i);
        bw_alloc(idx, 2, nm, 100u + i);
    }
    for (unsigned i = 0; i < 512u; i++) {
        snprintf(nm, sizeof nm, "churn-%u", i);
        bw_alloc(idx, 2, nm, 1000u + i);
        STM_ASSERT_OK(bw_unlink(idx, 2, nm));
    }
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)8);
    for (unsigned i = 0; i < 8u; i++) {
        snprintf(nm, sizeof nm, "keep%u", i);
        STM_ASSERT_EQ(bw_lookup(idx, 2, nm), (uint64_t)(100u + i));
    }
    di_test_idx_close(idx);
}

/* dirent_collide3: the last unlink of a chain deletes its record and the
 * two tombstones before it, which nothing reaches any more. */
STM_TEST(dirent_unlinking_a_whole_chain_empties_it) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_two_tombstones_then_c(idx, 2);
    STM_ASSERT_OK(bw_unlink(idx, 2, "c"));
    for (uint64_t k = 0; k < 3u; k++)
        STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + k), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)0);
    STM_ASSERT_EQ(stm_dirent_trims_abandoned_for_test(idx), (uint64_t)0);
    di_test_idx_close(idx);
}

/* A tombstone that guards c stays, and so does the one before it: the
 * unlink of b becomes a tombstone and trims nothing
 * (dirent_trim_when_guarded_buggy.cfg). */
STM_TEST(dirent_a_guarding_tombstone_survives_the_next_unlink) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_two_tombstones_then_c(idx, 2);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)3);
    di_test_idx_close(idx);
}

/* The names listed one a call from the start, in order. */
static void bw_list(stm_dirent_index *idx, uint64_t dir, char *out, size_t cap)
{
    uint64_t cursor = 0;
    out[0] = '\0';
    for (unsigned calls = 0; calls < 64u; calls++) {
        stm_dirent_entry e;
        size_t got = 0;
        STM_ASSERT_OK(stm_dirent_readdir(idx, 1, dir, &cursor, &e, 1, &got));
        if (got == 0) return;
        const size_t have = strlen(out);
        snprintf(out + have, cap - have, "%.*s ", (int)e.name_len,
                 (const char *)e.name);
    }
}

/* A create gives no probe past STM_DIRENT_PROBE_LAST, where a listing's
 * cursor could not tell one entry from the next
 * (dirent_create_past_last_buggy.cfg). */
STM_TEST(dirent_a_create_stops_at_the_last_probe_a_listing_can_name) {
    stm_dirent_index *idx = di_test_idx();
    const uint64_t last = STM_DIRENT_PROBE_LAST;
    const uint8_t *c = (const uint8_t *)"c";
    char names[64];
    uint32_t puts = 0;

    stm_dirent_force_hash_for_test(idx, true, last - 1u);
    bw_alloc(idx, 2, "a", 11);
    bw_alloc(idx, 2, "b", 12);
    STM_ASSERT_ERR(stm_dirent_alloc_peek(idx, 1, 2, c, 1, &puts), STM_ENOSPC);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, c, 1, 13, 1, STM_DT_REG),
                   STM_ENOSPC);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)2);
    /* A slot freed below it is taken again. */
    STM_ASSERT_OK(bw_unlink(idx, 2, "a"));
    STM_ASSERT_OK(stm_dirent_alloc_peek(idx, 1, 2, c, 1, &puts));
    bw_alloc(idx, 2, "c", 13);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "c"), (uint64_t)13);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "b"), (uint64_t)12);
    bw_list(idx, 2, names, sizeof names);
    STM_ASSERT_TRUE(strcmp(names, "c b ") == 0);
    for (uint64_t h = last + 1u; h != 0; h++) {
        stm_dirent_force_hash_for_test(idx, true, h);
        STM_ASSERT_ERR(stm_dirent_alloc_peek(idx, 1, 3, c, 1, &puts),
                       STM_ENOSPC);
        STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 3, c, 1, 13, 1, STM_DT_REG),
                       STM_ENOSPC);
    }
    STM_ASSERT_EQ(bw_records(idx, 3), (size_t)0);
    di_test_idx_close(idx);
}

/* Entries an older build put past it are found, refused as duplicates and
 * unlinked, and a name behind them is reached. */
STM_TEST(dirent_entries_past_the_last_probe_still_serve) {
    stm_dirent_index *idx = di_test_idx();
    const uint8_t *old = (const uint8_t *)"old", *n = (const uint8_t *)"new";
    uint32_t puts = 0;
    stm_dirent_force_hash_for_test(idx, true, UINT64_MAX - 1u);
    stm_dirent_take_past_last_for_test(idx, true);
    bw_alloc(idx, 2, "old", 11);
    bw_alloc(idx, 2, "old2", 12);
    bw_alloc(idx, 4, "old", 11);
    bw_alloc(idx, 5, "old", 11);
    bw_alloc(idx, 5, "old2", 12);
    bw_alloc(idx, 6, "old", 11);
    bw_alloc(idx, 6, "old2", 12);
    stm_dirent_take_past_last_for_test(idx, false);
    STM_ASSERT_EQ(bw_slot(idx, 2, UINT64_MAX), STM_DIRENT_SLOT_LIVE);

    STM_ASSERT_EQ(bw_lookup(idx, 2, "old2"), (uint64_t)12);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 2, old, 3, 13, 1, STM_DT_REG),
                   STM_EEXIST);
    /* A name there keeps its slot when it is replaced, the peek says so, and
     * a create of it once it is gone does not get one there. */
    STM_ASSERT_OK(stm_dirent_alloc_peek(idx, 1, 4, old, 3, &puts));
    STM_ASSERT_EQ(puts, 1u);
    STM_ASSERT_OK(bw_unlink(idx, 4, "old"));
    STM_ASSERT_ERR(stm_dirent_alloc_peek(idx, 1, 4, old, 3, &puts), STM_ENOSPC);
    STM_ASSERT_ERR(stm_dirent_alloc(idx, 1, 4, old, 3, 21, 1, STM_DT_REG),
                   STM_ENOSPC);
    STM_ASSERT_OK(stm_dirent_alloc_replacing(idx, 1, 4, old, 3, 21, 1,
                                             STM_DT_REG));
    STM_ASSERT_EQ(bw_slot(idx, 4, UINT64_MAX - 1u), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_EQ(bw_lookup(idx, 4, "old"), (uint64_t)21);
    /* The last probe of all: emptied, it ends the chain. */
    STM_ASSERT_OK(stm_dirent_alloc_peek(idx, 1, 5, (const uint8_t *)"old2", 4,
                                        &puts));
    STM_ASSERT_OK(bw_unlink(idx, 5, "old2"));
    STM_ASSERT_OK(stm_dirent_alloc_replacing(idx, 1, 5,
                                             (const uint8_t *)"old2", 4, 22, 1,
                                             STM_DT_REG));
    STM_ASSERT_EQ(bw_slot(idx, 5, UINT64_MAX), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_ERR(stm_dirent_alloc_replacing(idx, 1, 5, old, 3, 23, 1,
                                              STM_DT_REG), STM_EEXIST);
    /* An earlier slot of the chain is taken first. */
    STM_ASSERT_OK(bw_unlink(idx, 5, "old"));
    STM_ASSERT_EQ(bw_slot(idx, 5, UINT64_MAX - 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_OK(bw_unlink(idx, 5, "old2"));
    STM_ASSERT_OK(stm_dirent_alloc_replacing(idx, 1, 5,
                                             (const uint8_t *)"old2", 4, 24, 1,
                                             STM_DT_REG));
    STM_ASSERT_EQ(bw_slot(idx, 5, UINT64_MAX - 1u), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_EQ(bw_records(idx, 5), (size_t)1);
    /* A slot its entry left dead, one behind it still there, is its again. */
    STM_ASSERT_OK(bw_unlink(idx, 6, "old"));
    STM_ASSERT_EQ(bw_slot(idx, 6, UINT64_MAX - 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_OK(stm_dirent_alloc_replacing(idx, 1, 6, old, 3, 25, 1,
                                             STM_DT_REG));
    STM_ASSERT_EQ(bw_slot(idx, 6, UINT64_MAX - 1u), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_EQ(bw_records(idx, 6), (size_t)2);
    /* Past both the chain comes round to probe 0, which a create may take. */
    STM_ASSERT_OK(stm_dirent_alloc_peek(idx, 1, 2, n, 3, &puts));
    bw_alloc(idx, 2, "new", 14);
    STM_ASSERT_EQ(bw_slot(idx, 2, 0), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_OK(bw_unlink(idx, 2, "old"));
    STM_ASSERT_EQ(bw_slot(idx, 2, UINT64_MAX - 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "old2"), (uint64_t)12);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "new"), (uint64_t)14);
    /* The dead slot past the last probe is not given again. */
    bw_alloc(idx, 2, "old", 15);
    STM_ASSERT_EQ(bw_slot(idx, 2, UINT64_MAX - 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, 2, 1), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_OK(bw_unlink(idx, 2, "old"));
    STM_ASSERT_OK(bw_unlink(idx, 2, "new"));
    STM_ASSERT_OK(bw_unlink(idx, 2, "old2"));
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)0);
    di_test_idx_close(idx);
}

/* The record's own delete goes first. When it fails the name is intact:
 * the tombstones before it, which it is reached through, are untouched
 * (dirent_trim_before_delete_buggy.cfg). */
STM_TEST(dirent_a_failed_unlink_leaves_the_name_reachable) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_two_tombstones_then_c(idx, 2);
    stm_dirent_fail_next_unlink_for_test(idx, STM_EIO, 0, STM_OK);
    STM_ASSERT_ERR(bw_unlink(idx, 2, "c"), STM_EIO);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "c"), (uint64_t)13);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H),      STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 2u), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_OK(bw_unlink(idx, 2, "c"));
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)0);
    di_test_idx_close(idx);
}

/* A trim that fails after the name is gone answers OK and leaves a dead
 * tombstone, counted; the trims go nearest first; a later unlink whose
 * walk reaches a dead tombstone clears it. */
STM_TEST(dirent_a_failed_trim_leaves_a_counted_dead_tombstone) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);

    bw_two_tombstones_then_c(idx, 2);
    stm_dirent_fail_next_unlink_for_test(idx, STM_OK, 0, STM_EIO);
    STM_ASSERT_OK(bw_unlink(idx, 2, "c"));
    STM_ASSERT_EQ(bw_lookup(idx, 2, "c"), (uint64_t)0);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 2u), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H),      STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(stm_dirent_trims_abandoned_for_test(idx), (uint64_t)2);

    bw_two_tombstones_then_c(idx, 3);
    stm_dirent_fail_next_unlink_for_test(idx, STM_OK, 1, STM_EIO);
    STM_ASSERT_OK(bw_unlink(idx, 3, "c"));
    STM_ASSERT_EQ(bw_slot(idx, 3, BW_H + 2u), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_slot(idx, 3, BW_H + 1u), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_slot(idx, 3, BW_H),      STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(stm_dirent_trims_abandoned_for_test(idx), (uint64_t)3);

    /* d reuses the dead tombstone at the head; its unlink then empties
     * the chain. */
    bw_alloc(idx, 3, "d", 14);
    STM_ASSERT_EQ(bw_slot(idx, 3, BW_H), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_OK(bw_unlink(idx, 3, "d"));
    STM_ASSERT_EQ(bw_records(idx, 3), (size_t)0);
    di_test_idx_close(idx);
}

/* Tombstones an older writer left past the record, before an EMPTY,
 * guard nothing: the unlink trims them too. */
STM_TEST(dirent_unlink_trims_dead_tombstones_after_it) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_alloc(idx, 2, "a", 11);
    for (uint64_t k = 1; k <= 2u; k++)
        STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
                idx, 1, 2, BW_H + k, NULL, 0, 0, 0, 0,
                STM_DIRENT_FLAG_TOMBSTONE));
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)3);
    STM_ASSERT_OK(bw_unlink(idx, 2, "a"));
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)0);
    di_test_idx_close(idx);
}

/* A run of tombstones that fills the rest of the window may guard past
 * it: the record goes, the run stays. */
STM_TEST(dirent_unlink_keeps_a_full_window_of_tombstones) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_alloc(idx, 2, "a", 11);
    for (uint64_t k = 1; k < STM_DIRENT_PROBE_MAX; k++)
        STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
                idx, 1, 2, BW_H + k, NULL, 0, 0, 0, 0,
                STM_DIRENT_FLAG_TOMBSTONE));
    STM_ASSERT_OK(bw_unlink(idx, 2, "a"));
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)(STM_DIRENT_PROBE_MAX - 1u));
    di_test_idx_close(idx);
}

/* The run that stays may be the only way to a record past the window:
 * "far" hashes one past the record and sits at its last probe, behind 63
 * tombstones, one past the record's own window. */
STM_TEST(dirent_a_full_window_of_tombstones_still_reaches_past_it) {
    stm_dirent_index *idx = di_test_idx();
    const uint64_t far_slot = BW_H + STM_DIRENT_PROBE_MAX;
    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
            idx, 1, 2, far_slot, (const uint8_t *)"far", 3, 77, 0,
            STM_DT_REG, 0));
    for (uint64_t k = 1; k < STM_DIRENT_PROBE_MAX; k++)
        STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
                idx, 1, 2, BW_H + k, NULL, 0, 0, 0, 0,
                STM_DIRENT_FLAG_TOMBSTONE));
    stm_dirent_force_hash_for_test(idx, true, BW_H + 1u);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "far"), (uint64_t)77);
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_alloc(idx, 2, "a", 11);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H), STM_DIRENT_SLOT_LIVE);
    STM_ASSERT_OK(bw_unlink(idx, 2, "a"));
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)STM_DIRENT_PROBE_MAX);
    stm_dirent_force_hash_for_test(idx, true, BW_H + 1u);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "far"), (uint64_t)77);
    di_test_idx_close(idx);
}

/* The bounded unlink spends its trims on the run before the record
 * first, then after it; the rest stay, dead and harmless. */
STM_TEST(dirent_bounded_unlink_trims_at_most_its_cap) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);

    bw_two_tombstones_then_c(idx, 2);
    for (uint64_t k = 3; k <= 4u; k++)
        STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
                idx, 1, 2, BW_H + k, NULL, 0, 0, 0, 0,
                STM_DIRENT_FLAG_TOMBSTONE));
    STM_ASSERT_OK(stm_dirent_unlink_bounded(idx, 1, 2,
                                            (const uint8_t *)"c", 1, 2));
    for (uint64_t k = 0; k < 3u; k++)
        STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + k), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 3u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 4u), STM_DIRENT_SLOT_TOMBSTONE);

    bw_two_tombstones_then_c(idx, 3);
    STM_ASSERT_OK(stm_dirent_unlink_bounded(idx, 1, 3,
                                            (const uint8_t *)"c", 1, 0));
    STM_ASSERT_EQ(bw_slot(idx, 3, BW_H + 2u), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_records(idx, 3), (size_t)2);
    STM_ASSERT_EQ(stm_dirent_trims_abandoned_for_test(idx), (uint64_t)0);
    di_test_idx_close(idx);
}

/* Whiteouts guard like live records and are never trimmed. */
STM_TEST(dirent_whiteouts_guard_and_are_never_trimmed) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);

    bw_alloc(idx, 2, "a", 11);
    bw_alloc(idx, 2, "b", 12);
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 2, (const uint8_t *)"b", 1));
    STM_ASSERT_OK(bw_unlink(idx, 2, "a"));
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H),      STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 1u), STM_DIRENT_SLOT_WHITEOUT);

    bw_alloc(idx, 3, "a", 11);
    bw_alloc(idx, 3, "b", 12);
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 3, (const uint8_t *)"a", 1));
    STM_ASSERT_OK(bw_unlink(idx, 3, "b"));
    STM_ASSERT_EQ(bw_slot(idx, 3, BW_H),      STM_DIRENT_SLOT_WHITEOUT);
    STM_ASSERT_EQ(bw_slot(idx, 3, BW_H + 1u), STM_DIRENT_SLOT_EMPTY);
    di_test_idx_close(idx);
}

/* A name hidden by its whiteout has no live record to unlink, even one
 * of the same name past the whiteout. */
STM_TEST(dirent_unlink_of_a_whited_out_name_is_enoent) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_alloc(idx, 2, "a", 11);
    STM_ASSERT_OK(stm_dirent_whiteout(idx, 1, 2, (const uint8_t *)"a", 1));
    STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
            idx, 1, 2, BW_H + 1u, (const uint8_t *)"a", 1, 12, 0, STM_DT_REG,
            0));
    STM_ASSERT_ERR(bw_unlink(idx, 2, "a"), STM_ENOENT);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H), STM_DIRENT_SLOT_WHITEOUT);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 1u), STM_DIRENT_SLOT_LIVE);
    di_test_idx_close(idx);
}

/* The slots around the record only decide whether it can go: one that
 * cannot be read counts as one that guards. Ahead of the record it leaves
 * a tombstone; behind it, it ends the run of trims. Either way the unlink
 * answers OK, whatever another name's record holds. */
STM_TEST(dirent_an_unreadable_slot_ahead_leaves_a_tombstone) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_alloc(idx, 2, "a", 11);
    stm_dirent_fail_get_at_for_test(idx, 2, BW_H + 1u, STM_EIO);
    STM_ASSERT_OK(bw_unlink(idx, 2, "a"));
    stm_dirent_fail_get_at_for_test(idx, 2, BW_H + 1u, STM_OK);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_lookup(idx, 2, "a"), (uint64_t)0);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)1);
    STM_ASSERT_EQ(stm_dirent_trims_abandoned_for_test(idx), (uint64_t)1);
    di_test_idx_close(idx);
}

/* Back-pressure is waited out, not taken for an unreadable slot: every
 * wait-free read is busy, the reads under serial_mu find the EMPTY slot,
 * and the record goes. */
STM_TEST(dirent_a_busy_slot_ahead_is_waited_out) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H);
    bw_alloc(idx, 2, "a", 11);
    leg_count_arm();
    atomic_store(&eng_test_lookup_busy_countdown, -2);
    stm_status us = bw_unlink(idx, 2, "a");
    atomic_store(&eng_test_lookup_busy_countdown, -1);
    int legs = leg_count_disarm();
    STM_ASSERT_OK(us);
    STM_ASSERT_TRUE(legs >= 1);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)0);
    STM_ASSERT_EQ(stm_dirent_trims_abandoned_for_test(idx), (uint64_t)0);
    di_test_idx_close(idx);
}

STM_TEST(dirent_an_unreadable_slot_behind_ends_the_trims) {
    stm_dirent_index *idx = di_test_idx();
    stm_dirent_force_hash_for_test(idx, true, BW_H + 2u);
    bw_alloc(idx, 2, "c", 13);                       /* its own chain */
    for (uint64_t k = 0; k < 2u; k++)
        STM_ASSERT_OK(stm_dirent_install_at_probe_for_test(
                idx, 1, 2, BW_H + k, NULL, 0, 0, 0, 0,
                STM_DIRENT_FLAG_TOMBSTONE));
    stm_dirent_fail_get_at_for_test(idx, 2, BW_H + 1u, STM_EIO);
    STM_ASSERT_OK(bw_unlink(idx, 2, "c"));
    stm_dirent_fail_get_at_for_test(idx, 2, BW_H + 1u, STM_OK);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 2u), STM_DIRENT_SLOT_EMPTY);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H + 1u), STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_slot(idx, 2, BW_H),      STM_DIRENT_SLOT_TOMBSTONE);
    STM_ASSERT_EQ(bw_records(idx, 2), (size_t)2);
    STM_ASSERT_EQ(stm_dirent_trims_abandoned_for_test(idx), (uint64_t)0);
    di_test_idx_close(idx);
}

STM_TEST_MAIN("test_dirent")
