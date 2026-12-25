/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Snapshot index tests.
 *
 *   see include/stratum/snapshot.h -- public API.
 *   see src/snapshot/snapshot.c -- implementation.
 *   see specs/snapshot.tla -- formal model.
 *
 * Coverage corresponds 1:1 to snapshot.tla's invariants and actions:
 *   - SnapIdMonotonic, BirthTxgMonotonic, ChainTxgOrdered, ChainAcyclic.
 *   - HoldPreventsDelete: held snaps refuse Delete.
 *   - TreeRootImmutable: snap's tree_root_paddr captured at Create
 *     never mutates.
 *
 * Plus action-level: Create / Delete / Hold / Release with all
 * documented preconditions and error paths.
 */
#include "tharness.h"
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/ebr.h>
#include <stratum/engine_store.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* P6-deadlist + P7-CAS-4c: stm_snapshot_delete now returns BOTH the
 * freed-paddr list AND the freed-cold-hash list via out-args. Tests
 * that don't exercise the dead-lists use this thin wrapper to retain
 * the single-arg ergonomics. */
static stm_status snap_delete_simple(stm_snapshot_index *idx, uint64_t id) {
    uint64_t *freed       = NULL;
    size_t    n           = 0;
    uint8_t  *cold_hashes = NULL;
    size_t    cold_n      = 0;
    stm_status rs = stm_snapshot_delete(idx, id, &freed, &n,
                                          &cold_hashes, &cold_n,
                                          /*out_boot_paddrs=*/NULL,
                                          /*out_boot_count=*/NULL);
    free(freed);
    free(cold_hashes);
    return rs;
}

/* ------------------------------------------------------------------ */
/* Lifecycle.                                                         */
/* ------------------------------------------------------------------ */

STM_TEST(snap_index_create_initial_state) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_TRUE(idx != NULL);

    size_t n = 999;
    STM_ASSERT_OK(stm_snapshot_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    uint64_t txg = 999;
    STM_ASSERT_OK(stm_snapshot_index_current_txg(idx, &txg));
    STM_ASSERT_EQ(txg, (uint64_t)0);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_index_create_rejects_null) {
    STM_ASSERT_ERR(stm_snapshot_index_create(0, NULL), STM_EINVAL);
}

STM_TEST(snap_index_close_handles_null) {
    stm_snapshot_index_close(NULL);
}

/* ------------------------------------------------------------------ */
/* Create — args + sibling uniqueness.                                */
/* ------------------------------------------------------------------ */

STM_TEST(snap_create_basic) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(100, &idx));

    uint64_t snap_id = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 42 /* dataset */, "daily-1",
                                         0xCAFEBABE, 0, NULL, 0, &snap_id));
    STM_ASSERT_EQ(snap_id, (uint64_t)1);

    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, snap_id, &e));
    STM_ASSERT_EQ(e.snapshot_id, snap_id);
    STM_ASSERT_EQ(e.dataset_id, (uint64_t)42);
    STM_ASSERT_EQ(e.name_len, (uint32_t)7);
    STM_ASSERT_TRUE(memcmp(e.name, "daily-1", 7) == 0);
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0xCAFEBABE);
    /* Each Create bumps current_txg. */
    STM_ASSERT_EQ(e.created_txg, (uint64_t)101);
    STM_ASSERT_EQ(e.prev_snap_id, STM_SNAP_NO_PREV);
    STM_ASSERT_EQ(e.hold_count, (uint32_t)0);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_create_arg_validation) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t out = 0;
    STM_ASSERT_ERR(stm_snapshot_create(NULL, 1, "x", 0, 0, NULL, 0, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 0, "x", 0, 0, NULL, 0, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, NULL, 0, 0, NULL, 0, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, "x", 0, 0, NULL, 0, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, "", 0, 0, NULL, 0, &out), STM_EINVAL);
    char too_long[STM_SNAP_NAME_MAX + 2];
    memset(too_long, 'a', sizeof too_long);
    too_long[sizeof too_long - 1] = '\0';
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, too_long, 0, 0, NULL, 0, &out), STM_EINVAL);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_create_chain_links_prev) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0xa1, 0, NULL, 0, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0xa2, 0, NULL, 0, &s2));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "c", 0xa3, 0, NULL, 0, &s3));

    /* Each new snap's prev = previous. */
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s1, &e));
    STM_ASSERT_EQ(e.prev_snap_id, STM_SNAP_NO_PREV);
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s2, &e));
    STM_ASSERT_EQ(e.prev_snap_id, s1);
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s3, &e));
    STM_ASSERT_EQ(e.prev_snap_id, s2);

    /* Different dataset gets independent chain. */
    uint64_t t1 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 7, "alpha", 0xb1, 0, NULL, 0, &t1));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, t1, &e));
    STM_ASSERT_EQ(e.prev_snap_id, STM_SNAP_NO_PREV);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_create_rejects_duplicate_name_in_dataset) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "daily", 0, 0, NULL, 0, &s1));
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, "daily", 0, 0, NULL, 0, &s2), STM_EEXIST);
    /* Same name in DIFFERENT dataset is fine. */
    STM_ASSERT_OK(stm_snapshot_create(idx, 2, "daily", 0, 0, NULL, 0, &s2));
    STM_ASSERT_NE(s1, s2);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_chain_txg_strictly_increases) {
    /* snapshot.tla::ChainTxgOrdered: each new snap has greater
     * created_txg than its prev_snap. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 0, &s2));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "c", 0, 0, NULL, 0, &s3));
    stm_snapshot_entry e1, e2, e3;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s1, &e1));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s2, &e2));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s3, &e3));
    STM_ASSERT_TRUE(e1.created_txg < e2.created_txg);
    STM_ASSERT_TRUE(e2.created_txg < e3.created_txg);
    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Delete + hold-prevents-delete.                                     */
/* ------------------------------------------------------------------ */

STM_TEST(snap_delete_basic) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    STM_ASSERT_OK(snap_delete_simple(idx, s));

    stm_snapshot_entry e;
    STM_ASSERT_ERR(stm_snapshot_lookup(idx, s, &e), STM_ENOENT);
    /* Re-delete returns ENOENT (already absent). */
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_ENOENT);
    /* Unknown id returns ENOENT. */
    STM_ASSERT_ERR(snap_delete_simple(idx, 9999u), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_delete_refused_while_held) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    STM_ASSERT_OK(stm_snapshot_hold(idx, s));
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_EBUSY);

    /* Release allows delete. */
    STM_ASSERT_OK(stm_snapshot_release(idx, s));
    STM_ASSERT_OK(snap_delete_simple(idx, s));
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_multiple_holds_each_must_release) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    STM_ASSERT_OK(stm_snapshot_hold(idx, s));
    STM_ASSERT_OK(stm_snapshot_hold(idx, s));
    STM_ASSERT_OK(stm_snapshot_hold(idx, s));
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_EBUSY);

    STM_ASSERT_OK(stm_snapshot_release(idx, s));
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_EBUSY);
    STM_ASSERT_OK(stm_snapshot_release(idx, s));
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_EBUSY);
    STM_ASSERT_OK(stm_snapshot_release(idx, s));

    /* Now no holds → delete OK. */
    STM_ASSERT_OK(snap_delete_simple(idx, s));
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_release_without_hold_rejected) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    STM_ASSERT_ERR(stm_snapshot_release(idx, s), STM_EINVAL);
    /* And on unknown id. */
    STM_ASSERT_ERR(stm_snapshot_release(idx, 9999u), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_hold_on_unknown_id_rejected) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_ERR(stm_snapshot_hold(idx, 9999u), STM_ENOENT);
    /* And on already-deleted id. */
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    STM_ASSERT_OK(snap_delete_simple(idx, s));
    STM_ASSERT_ERR(stm_snapshot_hold(idx, s), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

/* A long hold refuses both deletes as a hold does, counts as holds do, and
 * shows in the entry beside hold_count, which it leaves alone. */
static stm_status snap_delete_past_rollback_simple(stm_snapshot_index *idx,
                                                   uint64_t id) {
    uint64_t *freed = NULL, *boot = NULL;
    uint8_t  *cold = NULL;
    size_t    n = 0, cold_n = 0, boot_n = 0;
    stm_status rs = stm_snapshot_delete_past_rollback(idx, id, &freed, &n,
                                                      &cold, &cold_n,
                                                      &boot, &boot_n);
    free(freed);
    free(cold);
    free(boot);
    return rs;
}

STM_TEST(snap_long_hold_refuses_both_deletes) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, s));
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, s));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT_EQ(e.long_holds, 2u);
    STM_ASSERT_EQ(e.hold_count, 0u);
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_EBUSY);
    STM_ASSERT_ERR(snap_delete_past_rollback_simple(idx, s), STM_EBUSY);
    STM_ASSERT_OK(stm_snapshot_long_release(idx, s));
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_EBUSY);
    STM_ASSERT_OK(stm_snapshot_long_release(idx, s));
    STM_ASSERT_ERR(stm_snapshot_long_release(idx, s), STM_EINVAL);
    STM_ASSERT_OK(snap_delete_simple(idx, s));
    STM_ASSERT_ERR(stm_snapshot_long_hold(idx, s), STM_ENOENT);
    STM_ASSERT_ERR(stm_snapshot_long_release(idx, s), STM_ENOENT);
    STM_ASSERT_ERR(stm_snapshot_long_hold(idx, 9999u), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

/* A claim checks every id unheld and marks them all, or marks none; while
 * marked a hold of either kind answers STM_EBUSY, and the delete of a
 * rollback still goes through. */
STM_TEST(snap_claim_is_all_or_none_and_turns_holds_away) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t ids[2] = {0, 0};
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &ids[0]));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 0, &ids[1]));

    /* Either kind of hold on one refuses the claim, and leaves the other
     * unmarked. */
    STM_ASSERT_OK(stm_snapshot_hold(idx, ids[1]));
    STM_ASSERT_ERR(stm_snapshot_claim(idx, ids, 2), STM_EBUSY);
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, ids[0]));
    STM_ASSERT_OK(stm_snapshot_long_release(idx, ids[0]));
    STM_ASSERT_OK(stm_snapshot_release(idx, ids[1]));
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, ids[1]));
    STM_ASSERT_ERR(stm_snapshot_claim(idx, ids, 2), STM_EBUSY);
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, ids[0]));
    STM_ASSERT_OK(stm_snapshot_long_release(idx, ids[0]));
    STM_ASSERT_OK(stm_snapshot_long_release(idx, ids[1]));

    STM_ASSERT_OK(stm_snapshot_claim(idx, ids, 2));
    STM_ASSERT_ERR(stm_snapshot_long_hold(idx, ids[0]), STM_EBUSY);
    STM_ASSERT_ERR(stm_snapshot_hold(idx, ids[1]), STM_EBUSY);
    STM_ASSERT_ERR(stm_snapshot_claim(idx, ids, 1), STM_EBUSY);
    STM_ASSERT_OK(snap_delete_past_rollback_simple(idx, ids[0]));
    stm_snapshot_unclaim(idx, ids, 2);
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, ids[1]));
    STM_ASSERT_OK(stm_snapshot_long_release(idx, ids[1]));
    STM_ASSERT_OK(stm_snapshot_hold(idx, ids[1]));
    STM_ASSERT_OK(stm_snapshot_release(idx, ids[1]));
    STM_ASSERT_ERR(stm_snapshot_claim(idx, ids, 2), STM_ENOENT);
    STM_ASSERT_OK(stm_snapshot_claim(idx, NULL, 0));
    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* TLY-A5 — rollback-compromised marker.                               */
/* ------------------------------------------------------------------ */

STM_TEST(snap_mark_compromised_roundtrip) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));

    stm_snapshot_entry e;
    /* Fresh snap: not compromised. */
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT_EQ(e.flags & STM_SNAP_FLAG_ROLLBACK_COMPROMISED, 0u);

    /* Mark → flag set. */
    STM_ASSERT_OK(stm_snapshot_mark_compromised(idx, s));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT(e.flags & STM_SNAP_FLAG_ROLLBACK_COMPROMISED);

    /* Idempotent re-mark — still STM_OK, flag still set. */
    STM_ASSERT_OK(stm_snapshot_mark_compromised(idx, s));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT(e.flags & STM_SNAP_FLAG_ROLLBACK_COMPROMISED);

    /* Unmark → flag clear. */
    STM_ASSERT_OK(stm_snapshot_unmark_compromised(idx, s));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT_EQ(e.flags & STM_SNAP_FLAG_ROLLBACK_COMPROMISED, 0u);

    /* Idempotent re-unmark. */
    STM_ASSERT_OK(stm_snapshot_unmark_compromised(idx, s));

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_mark_compromised_unknown_id_rejected) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_ERR(stm_snapshot_mark_compromised(idx, 9999u), STM_ENOENT);
    STM_ASSERT_ERR(stm_snapshot_unmark_compromised(idx, 9999u), STM_ENOENT);
    /* And on an already-deleted snap. */
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    STM_ASSERT_OK(snap_delete_simple(idx, s));
    STM_ASSERT_ERR(stm_snapshot_mark_compromised(idx, s), STM_ENOENT);
    STM_ASSERT_ERR(stm_snapshot_unmark_compromised(idx, s), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* TreeRootImmutable — captured value never changes.                   */
/* ------------------------------------------------------------------ */

STM_TEST(snap_tree_root_is_immutable) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0xDEADBEEF, 0, NULL, 0, &s));

    stm_snapshot_entry e1, e2;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e1));
    STM_ASSERT_EQ(e1.tree_root_paddr, (uint64_t)0xDEADBEEF);

    /* Hold/release/etc. don't perturb tree_root. */
    STM_ASSERT_OK(stm_snapshot_hold(idx, s));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e2));
    STM_ASSERT_EQ(e2.tree_root_paddr, e1.tree_root_paddr);

    STM_ASSERT_OK(stm_snapshot_release(idx, s));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e2));
    STM_ASSERT_EQ(e2.tree_root_paddr, e1.tree_root_paddr);

    /* Even after creating other snaps in same dataset, this snap's
     * tree_root is unaffected. */
    uint64_t s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0xBADCAB1E, 0, NULL, 0, &s2));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e2));
    STM_ASSERT_EQ(e2.tree_root_paddr, e1.tree_root_paddr);

    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Id monotonicity — ids never recycle even after delete.              */
/* ------------------------------------------------------------------ */

STM_TEST(snap_id_never_recycled) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &a));
    STM_ASSERT_OK(snap_delete_simple(idx, a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 0, &b));
    STM_ASSERT_TRUE(b > a);
    STM_ASSERT_OK(snap_delete_simple(idx, b));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &c));
    /* Re-using name "a" in same dataset is fine after the original was
     * deleted; new id is still monotonic. */
    STM_ASSERT_TRUE(c > b);
    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Helpers + iter.                                                    */
/* ------------------------------------------------------------------ */

STM_TEST(snap_dataset_count_basic) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 0, &b));
    STM_ASSERT_OK(stm_snapshot_create(idx, 7, "x", 0, 0, NULL, 0, &c));

    size_t n = 0;
    STM_ASSERT_OK(stm_snapshot_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)3);
    STM_ASSERT_OK(stm_snapshot_dataset_count(idx, 1, &n));
    STM_ASSERT_EQ(n, (size_t)2);
    STM_ASSERT_OK(stm_snapshot_dataset_count(idx, 7, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_OK(stm_snapshot_dataset_count(idx, 99, &n));
    STM_ASSERT_EQ(n, (size_t)0);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_most_recent_basic) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    uint64_t latest = 999;
    /* No snaps for dataset → NO_PREV. */
    STM_ASSERT_OK(stm_snapshot_most_recent(idx, 1, &latest));
    STM_ASSERT_EQ(latest, STM_SNAP_NO_PREV);

    uint64_t a = 0, b = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &a));
    STM_ASSERT_OK(stm_snapshot_most_recent(idx, 1, &latest));
    STM_ASSERT_EQ(latest, a);
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 0, &b));
    STM_ASSERT_OK(stm_snapshot_most_recent(idx, 1, &latest));
    STM_ASSERT_EQ(latest, b);
    /* After deleting most-recent, latest falls back to previous. */
    STM_ASSERT_OK(snap_delete_simple(idx, b));
    STM_ASSERT_OK(stm_snapshot_most_recent(idx, 1, &latest));
    STM_ASSERT_EQ(latest, a);

    stm_snapshot_index_close(idx);
}

static bool snap_count_iter_cb(const stm_snapshot_entry *e, void *ctx) {
    (void)e;
    (*(size_t *)ctx)++;
    return true;
}

STM_TEST(snap_iter_visits_all_present) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 0, &b));
    STM_ASSERT_OK(stm_snapshot_create(idx, 7, "c", 0, 0, NULL, 0, &c));
    STM_ASSERT_OK(snap_delete_simple(idx, b));   /* ABSENT → not visited */

    size_t count = 0;
    STM_ASSERT_OK(stm_snapshot_iter(idx, snap_count_iter_cb, &count));
    STM_ASSERT_EQ(count, (size_t)2);
    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Birth-txg monotonicity.                                            */
/* ------------------------------------------------------------------ */

STM_TEST(snap_advance_txg_refuses_regression) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(100, &idx));

    /* Equal-value advance is no-op. */
    STM_ASSERT_OK(stm_snapshot_index_advance_txg(idx, 100));
    STM_ASSERT_OK(stm_snapshot_index_advance_txg(idx, 200));
    STM_ASSERT_ERR(stm_snapshot_index_advance_txg(idx, 100), STM_EINVAL);

    /* Created snap stamps the new txg+1. */
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &s));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT_EQ(e.created_txg, (uint64_t)201);

    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Realloc-grow path.                                                 */
/* ------------------------------------------------------------------ */

STM_TEST(snap_grows_past_initial_capacity) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    enum { N = 32 };
    uint64_t ids[N];
    for (int i = 0; i < N; i++) {
        char name[16];
        snprintf(name, sizeof name, "s_%d", i);
        STM_ASSERT_OK(stm_snapshot_create(idx, 1, name, (uint64_t)i, 0, NULL, 0, &ids[i]));
    }
    size_t n = 0;
    STM_ASSERT_OK(stm_snapshot_count(idx, &n));
    STM_ASSERT_EQ(n, (size_t)N);
    /* Lookup an early id created when cap was 8. */
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, ids[0], &e));
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0);
    STM_ASSERT_TRUE(memcmp(e.name, "s_0", 3) == 0);
    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* Concurrent create stress (TSan-meaningful).                         */
/* ------------------------------------------------------------------ */

#define SNAP_THREADS  8
#define SNAP_PER_THR  100

typedef struct {
    stm_snapshot_index *idx;
    int tid;
    int fail_count;
    uint64_t ids[SNAP_PER_THR];
} snap_concurrent_ctx;

static void *snap_concurrent_creator(void *arg) {
    snap_concurrent_ctx *c = arg;
    for (int i = 0; i < SNAP_PER_THR; i++) {
        char name[32];
        snprintf(name, sizeof name, "thr%d_%d", c->tid, i);
        /* Use a different dataset per thread so name collisions
         * don't interfere — we want to test pure id-allocation
         * + slot-array race, not name-uniqueness. */
        stm_status s = stm_snapshot_create(c->idx, (uint64_t)(c->tid + 1),
                                              name, (uint64_t)i, 0, NULL, 0, &c->ids[i]);
        if (s != STM_OK) c->fail_count++;
    }
    return NULL;
}

STM_TEST(snap_concurrent_create_distinct_ids) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    pthread_t threads[SNAP_THREADS];
    snap_concurrent_ctx ctxs[SNAP_THREADS] = { 0 };
    for (int t = 0; t < SNAP_THREADS; t++) {
        ctxs[t].idx = idx;
        ctxs[t].tid = t;
        STM_ASSERT_EQ(pthread_create(&threads[t], NULL,
                                        snap_concurrent_creator, &ctxs[t]), 0);
    }
    for (int t = 0; t < SNAP_THREADS; t++) {
        pthread_join(threads[t], NULL);
    }
    int total_failures = 0;
    for (int t = 0; t < SNAP_THREADS; t++) total_failures += ctxs[t].fail_count;
    STM_ASSERT_EQ(total_failures, 0);

    enum { N = SNAP_THREADS * SNAP_PER_THR };
    uint64_t all_ids[N];
    int k = 0;
    for (int t = 0; t < SNAP_THREADS; t++) {
        for (int i = 0; i < SNAP_PER_THR; i++) {
            all_ids[k++] = ctxs[t].ids[i];
        }
    }
    /* Distinct check — O(N²). */
    for (int i = 0; i < N; i++) {
        for (int j = i + 1; j < N; j++) {
            STM_ASSERT_NE(all_ids[i], all_ids[j]);
        }
    }

    size_t total = 0;
    STM_ASSERT_OK(stm_snapshot_count(idx, &total));
    STM_ASSERT_EQ(total, (size_t)N);

    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* R29 P2-2: same-dataset concurrent creates exercise the chain-     */
/* integrity path under contention (name uniqueness, most_recent,    */
/* next_id, prev_snap_id linking all atomic).                        */
/* ------------------------------------------------------------------ */

static void *snap_same_dataset_creator(void *arg) {
    snap_concurrent_ctx *c = arg;
    for (int i = 0; i < SNAP_PER_THR; i++) {
        char name[32];
        snprintf(name, sizeof name, "thr%d_%d", c->tid, i);
        /* Same dataset_id = 1 across all threads → contention on the
         * per-dataset chain (most_recent + name uniqueness within the
         * dataset). */
        stm_status s = stm_snapshot_create(c->idx, 1, name,
                                              (uint64_t)i, 0, NULL, 0, &c->ids[i]);
        if (s != STM_OK) c->fail_count++;
    }
    return NULL;
}

STM_TEST(snap_concurrent_create_same_dataset) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    pthread_t threads[SNAP_THREADS];
    snap_concurrent_ctx ctxs[SNAP_THREADS] = { 0 };
    for (int t = 0; t < SNAP_THREADS; t++) {
        ctxs[t].idx = idx;
        ctxs[t].tid = t;
        STM_ASSERT_EQ(pthread_create(&threads[t], NULL,
                                        snap_same_dataset_creator,
                                        &ctxs[t]), 0);
    }
    for (int t = 0; t < SNAP_THREADS; t++) {
        pthread_join(threads[t], NULL);
    }
    int total_failures = 0;
    for (int t = 0; t < SNAP_THREADS; t++) total_failures += ctxs[t].fail_count;
    STM_ASSERT_EQ(total_failures, 0);

    enum { N = SNAP_THREADS * SNAP_PER_THR };
    uint64_t all_ids[N];
    int k = 0;
    for (int t = 0; t < SNAP_THREADS; t++) {
        for (int i = 0; i < SNAP_PER_THR; i++) {
            all_ids[k++] = ctxs[t].ids[i];
        }
    }
    /* Distinct ids. */
    for (int i = 0; i < N; i++) {
        for (int j = i + 1; j < N; j++) {
            STM_ASSERT_NE(all_ids[i], all_ids[j]);
        }
    }
    /* All N + 0 snaps belong to dataset 1. */
    size_t ds_count = 0;
    STM_ASSERT_OK(stm_snapshot_dataset_count(idx, 1, &ds_count));
    STM_ASSERT_EQ(ds_count, (size_t)N);

    /* Chain integrity: each snap (except the very first) has a
     * prev_snap_id pointing at a strictly-lower id within the same
     * dataset. Chain walking from any id eventually reaches NO_PREV. */
    for (int i = 0; i < N; i++) {
        stm_snapshot_entry e;
        STM_ASSERT_OK(stm_snapshot_lookup(idx, all_ids[i], &e));
        STM_ASSERT_EQ(e.dataset_id, (uint64_t)1);
        if (e.prev_snap_id != STM_SNAP_NO_PREV) {
            STM_ASSERT_TRUE(e.prev_snap_id < all_ids[i]);
        }
    }
    /* Exactly one snap should have prev = NO_PREV (the first one
     * created across all threads — id 1). */
    int with_no_prev = 0;
    for (int i = 0; i < N; i++) {
        stm_snapshot_entry e;
        STM_ASSERT_OK(stm_snapshot_lookup(idx, all_ids[i], &e));
        if (e.prev_snap_id == STM_SNAP_NO_PREV) with_no_prev++;
    }
    STM_ASSERT_EQ(with_no_prev, 1);

    stm_snapshot_index_close(idx);
}

/* ====================================================================== */
/* Persistence (P6-persist).                                                */
/* ====================================================================== */

#define SPP_DEVICE_BYTES      (UINT64_C(16) * 1024u * 1024u)
#define SPP_BOOTSTRAP_BYTES   (UINT64_C(8)  * 1024u * 1024u)

static const uint64_t SPP_POOL_UUID[2]   = {
    0x4422664488aa00ccULL, 0xeeff112233445566ULL };
static const uint64_t SPP_DEVICE_UUID[2] = {
    0xfeedfaceabad1deaULL, 0x55aa33cc77bb99ddULL };
static const uint8_t  SPP_KEY[32] = {
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60,
};

static char spp_tmp_path[256];

static stm_status snap_delete_helper_links(stm_snapshot_index *idx, uint64_t id) {
    uint64_t *freed = NULL;
    size_t    n = 0, cold_n = 0;
    uint8_t  *cold = NULL;
    stm_status rs = stm_snapshot_delete(idx, id, &freed, &n, &cold, &cold_n, NULL, NULL);
    free(freed);
    free(cold);
    return rs;
}

static void spp_make_tmp(const char *tag) {
    snprintf(spp_tmp_path, sizeof spp_tmp_path,
             "%s/stm_v2_snapshot_persist_%s_%d.bin", stm_test_dir(), tag, (int)getpid());
    unlink(spp_tmp_path);
}

static void spp_open_fresh(stm_bdev **out_d, stm_bootstrap **out_b) {
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(spp_tmp_path, &bo, out_d));
    STM_ASSERT_OK(stm_bdev_resize(*out_d, SPP_DEVICE_BYTES));
    STM_ASSERT_OK(stm_crypto_init());
    STM_ASSERT_OK(stm_bootstrap_create(*out_d, SPP_POOL_UUID, SPP_DEVICE_UUID,
                                         SPP_BOOTSTRAP_BYTES, out_b));
}

static void spp_reopen(stm_bdev **out_d, stm_bootstrap **out_b) {
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(spp_tmp_path, &bo, out_d));
    STM_ASSERT_OK(stm_bootstrap_open(*out_d, out_b));
}

static stm_snapshot_index *spp_index(stm_bdev *d, stm_bootstrap *b)
{
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY, SPP_POOL_UUID,
                                                   SPP_DEVICE_UUID));
    return idx;
}

/* A commit of the index alone, with every record compared after it. */
static stm_status spp_commit(stm_snapshot_index *idx, uint64_t gen,
                             uint64_t *paddr, uint8_t csum[32])
{
    stm_tree_image_root root;
    stm_status s = stm_snapshot_index_flush(idx, gen, &root);
    if (s == STM_OK) s = stm_snapshot_index_finalize(idx);
    if (s != STM_OK) return s;
    bool same = false;
    STM_ASSERT_OK(stm_snapshot_index_check(idx, &same));
    STM_ASSERT_TRUE(same);
    *paddr = root.paddr;
    memcpy(csum, root.csum, 32);
    return STM_OK;
}

static stm_status spp_load(stm_snapshot_index *idx, uint64_t paddr, uint64_t gen,
                           const uint8_t csum[32])
{
    stm_tree_image_root root = { .paddr = paddr, .gen = gen };
    memcpy(root.csum, csum, 32);
    return stm_snapshot_index_load(idx, &root);
}

STM_TEST(snapshot_persist_set_storage_required_for_commit) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_ERR(spp_commit(idx, 1u, &paddr, cs), STM_EINVAL);
    stm_snapshot_index_close(idx);
}

STM_TEST(snapshot_persist_commit_load_roundtrip) {
    spp_make_tmp("rt");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(/*current_txg=*/100, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));

    /* Snap two datasets. R40 P3-2: stamp distinct extent_txg
     * values so the persist-roundtrip exercises every byte of the
     * new field's encoding (regression-catches an off-by-8 in the
     * v14 layout). Per-dataset chain ordering: snap_alpha's
     * extent_txg ≤ snap_beta's (same ds=1); snap_gamma is on ds=2,
     * unconstrained. */
    uint64_t a = 0, b1 = 0, c = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/ 1, "snap_alpha", 0xfeed01,
                                          0, NULL, /*extent_txg=*/0x1111111111111111ull, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/ 1, "snap_beta",  0xfeed02,
                                          0, NULL, /*extent_txg=*/0x2222222222222222ull, &b1));
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/ 2, "snap_gamma", 0xfeed03,
                                          0, NULL, /*extent_txg=*/0x3333333333333333ull, &c));

    /* Hold snap_alpha twice (should persist). */
    STM_ASSERT_OK(stm_snapshot_hold(idx, a));
    STM_ASSERT_OK(stm_snapshot_hold(idx, a));

    /* Delete snap_beta (releases ABSENT slot through encode). */
    STM_ASSERT_OK(snap_delete_simple(idx, b1));

    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));
    STM_ASSERT(paddr != 0);
    STM_ASSERT_OK(stm_snapshot_index_verify(idx));

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    STM_ASSERT_OK(spp_load(idx2, paddr, 1u, cs));

    /* alpha + gamma present (beta gone). */
    size_t n = 0;
    STM_ASSERT_OK(stm_snapshot_count(idx2, &n));
    STM_ASSERT_EQ(n, (size_t)2);

    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx2, a, &e));
    STM_ASSERT_EQ(e.dataset_id, (uint64_t)1);
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0xfeed01);
    STM_ASSERT_EQ(e.hold_count, (uint32_t)2);   /* persisted holds */
    STM_ASSERT_EQ(e.name_len, (uint32_t)10);
    STM_ASSERT_EQ(memcmp(e.name, "snap_alpha", 10), 0);
    /* R40 P3-2: extent_txg roundtrip. */
    STM_ASSERT_EQ(e.extent_txg, (uint64_t)0x1111111111111111ull);

    STM_ASSERT_OK(stm_snapshot_lookup(idx2, c, &e));
    STM_ASSERT_EQ(e.dataset_id, (uint64_t)2);
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0xfeed03);
    STM_ASSERT_EQ(e.extent_txg, (uint64_t)0x3333333333333333ull);

    STM_ASSERT_ERR(stm_snapshot_lookup(idx2, b1, &e), STM_ENOENT);

    /* Held alpha refuses Delete. */
    STM_ASSERT_ERR(snap_delete_simple(idx2, a), STM_EBUSY);

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* 9.7-impl-3: stm_snapshot_create captures the per-dataset engine
 * root triple (tree_root_paddr, root_gen, root_csum) verbatim. The
 * snapshot module stores it opaquely — no semantic validation; a
 * NULL root_csum is treated as a 32-byte all-zero csum. */
STM_TEST(snap_create_captures_root_triple) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    uint8_t csum[32];
    for (size_t i = 0; i < 32; i++) csum[i] = (uint8_t)(0xA0u + i);
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/1, "withroot",
                                         /*paddr*/0xC0FFEEull,
                                         /*root_gen*/777ull, csum,
                                         /*extent_txg*/0, &s));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0xC0FFEEull);
    STM_ASSERT_EQ(e.root_gen,        (uint64_t)777ull);
    STM_ASSERT_EQ(memcmp(e.root_csum, csum, 32), 0);

    /* root_csum NULL ⇒ all-zero csum stored. */
    uint64_t s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/1, "nullcsum",
                                         0, 0, NULL, 0, &s2));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s2, &e));
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0);
    STM_ASSERT_EQ(e.root_gen,        (uint64_t)0);
    uint8_t zero[32];
    memset(zero, 0, sizeof zero);
    STM_ASSERT_EQ(memcmp(e.root_csum, zero, 32), 0);

    stm_snapshot_index_close(idx);
}

/* 9.7-impl-3: the captured root triple survives the v32 on-disk
 * encode/decode (SP_VAL_FIXED grew 52→92 for root_gen @ 52 +
 * root_csum @ 60). Regression-catches an off-by-N in the new
 * fixed-prefix layout. */
STM_TEST(snapshot_persist_tree_root_triple_roundtrip) {
    spp_make_tmp("triple");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(/*current_txg=*/50, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));

    uint8_t csum[32];
    for (size_t i = 0; i < 32; i++) csum[i] = (uint8_t)(i * 7u + 3u);
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/1, "rooted",
                                         /*paddr*/0xABCDEF0123ull,
                                         /*root_gen*/0x9090909090909090ull,
                                         csum, /*extent_txg*/0x55ull, &s));

    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));
    STM_ASSERT(paddr != 0);

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    STM_ASSERT_OK(spp_load(idx2, paddr, 1u, cs));

    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx2, s, &e));
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0xABCDEF0123ull);
    STM_ASSERT_EQ(e.root_gen,        (uint64_t)0x9090909090909090ull);
    STM_ASSERT_EQ(memcmp(e.root_csum, csum, 32), 0);
    STM_ASSERT_EQ(e.extent_txg,      (uint64_t)0x55ull);

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST(snapshot_persist_commit_idempotent_on_clean) {
    spp_make_tmp("idem");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "snap1", 0x1000, 0, NULL, 0, &a));

    uint64_t paddr1 = 0; uint8_t cs1[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr1, cs1));

    uint64_t paddr2 = 0; uint8_t cs2[32];
    STM_ASSERT_OK(spp_commit(idx, 2u, &paddr2, cs2));
    STM_ASSERT_EQ(paddr2, paddr1);
    STM_ASSERT_EQ(memcmp(cs2, cs1, 32), 0);

    /* A hold is written → the next commit emits a new paddr. */
    STM_ASSERT_OK(stm_snapshot_hold(idx, a));
    uint64_t paddr3 = 0; uint8_t cs3[32];
    STM_ASSERT_OK(spp_commit(idx, 3u, &paddr3, cs3));
    STM_ASSERT(paddr3 != paddr1);

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* A long hold touches no record and is never written: a commit after
 * one alone writes nothing new, and an index loaded from a commit made with
 * one held, beside a hold that persists, comes back without it. */
STM_TEST(snapshot_persist_long_hold_is_never_written) {
    spp_make_tmp("lh");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "snap1", 0x1000, 0, NULL, 0, &a));
    uint64_t paddr1 = 0; uint8_t cs1[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr1, cs1));

    STM_ASSERT_OK(stm_snapshot_long_hold(idx, a));
    uint64_t paddr2 = 0; uint8_t cs2[32];
    STM_ASSERT_OK(spp_commit(idx, 2u, &paddr2, cs2));
    STM_ASSERT_EQ(paddr2, paddr1);
    STM_ASSERT_EQ(memcmp(cs2, cs1, 32), 0);

    /* The control, one variable away: a hold is written. */
    STM_ASSERT_OK(stm_snapshot_hold(idx, a));
    uint64_t paddr3 = 0; uint8_t cs3[32];
    STM_ASSERT_OK(spp_commit(idx, 3u, &paddr3, cs3));
    STM_ASSERT(paddr3 != paddr1);
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    STM_ASSERT_OK(spp_load(idx2, paddr3, 3u, cs3));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx2, a, &e));
    STM_ASSERT_EQ(e.hold_count, 1u);
    STM_ASSERT_EQ(e.long_holds, 0u);
    STM_ASSERT_OK(stm_snapshot_release(idx2, a));
    STM_ASSERT_OK(snap_delete_simple(idx2, a));
    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST(snapshot_persist_load_wrong_csum_rejected) {
    spp_make_tmp("merkle");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s", 0x100, 0, NULL, 0, &a));
    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    uint8_t wrong[32]; memcpy(wrong, cs, 32); wrong[0] ^= 1;
    STM_ASSERT_ERR(spp_load(idx2, paddr, 1u, wrong),
                    STM_ECORRUPT);

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST(snapshot_persist_load_wrong_key_rejected) {
    spp_make_tmp("aead_key");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s", 0x100, 0, NULL, 0, &a));
    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    uint8_t wrong_key[32];
    memcpy(wrong_key, SPP_KEY, 32);
    wrong_key[0] ^= 1;
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, wrong_key,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    STM_ASSERT_ERR(spp_load(idx2, paddr, 1u, cs),
                    STM_EBADTAG);

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST(snapshot_persist_current_txg_seeded_from_max_created) {
    /* R31 P2-1: load_at must advance current_txg past
     * max(created_txg) of loaded slots
     * (snapshot.tla::BirthTxgMonotonic). */
    spp_make_tmp("txg_seed");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(/*current_txg=*/50, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "snap1", 0x100, 0, NULL, 0, &a));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, a, &e));
    STM_ASSERT_EQ(e.created_txg, (uint64_t)51);

    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(/*current_txg=*/0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    STM_ASSERT_OK(spp_load(idx2, paddr, 1u, cs));

    uint64_t txg_after = 0;
    STM_ASSERT_OK(stm_snapshot_index_current_txg(idx2, &txg_after));
    STM_ASSERT(txg_after >= 51u);

    uint64_t b1 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx2, 1, "snap2", 0x200, 0, NULL, 0, &b1));
    STM_ASSERT_OK(stm_snapshot_lookup(idx2, b1, &e));
    STM_ASSERT(e.created_txg > 51u);

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST(snapshot_persist_next_id_seeded_after_load) {
    spp_make_tmp("nextid");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t a, c, e;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "x", 1, 0, NULL, 0, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "y", 2, 0, NULL, 0, &c));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "z", 3, 0, NULL, 0, &e));
    STM_ASSERT_EQ(a, (uint64_t)1);
    STM_ASSERT_EQ(e, (uint64_t)3);

    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    STM_ASSERT_OK(spp_load(idx2, paddr, 1u, cs));

    uint64_t post_next = 0;
    STM_ASSERT_OK(stm_snapshot_index_get_next_id(idx2, &post_next));
    STM_ASSERT_EQ(post_next, (uint64_t)4);

    /* New Create gets id=4. */
    uint64_t newer = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx2, 1, "newer", 4, 0, NULL, 0, &newer));
    STM_ASSERT_EQ(newer, (uint64_t)4);

    STM_ASSERT_ERR(stm_snapshot_index_set_next_id(idx2, 2u), STM_EINVAL);
    /* Nor to a deleted one's id: the slots stay in id order. */
    uint64_t *f1 = NULL, *f3 = NULL;
    uint8_t *f2 = NULL;
    size_t n1 = 0, n2 = 0, n3 = 0;
    STM_ASSERT_OK(stm_snapshot_delete(idx2, newer, &f1, &n1, &f2, &n2, &f3,
                                      &n3));
    free(f1);
    free(f2);
    free(f3);
    STM_ASSERT_ERR(stm_snapshot_index_set_next_id(idx2, newer), STM_EINVAL);
    STM_ASSERT_OK(stm_snapshot_index_set_next_id(idx2, 100u));

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* ------------------------------------------------------------------ */
/* P6-deadlist: dead_list.tla::OverwriteBlock + SnapDelete C impl.    */
/* ------------------------------------------------------------------ */

STM_TEST(snap_overwrite_no_snap_signals_caller_to_free) {
    /* dead_list.tla: most_recent_snap = 0 ⇒ OverwriteBlock frees the
     * paddr immediately (no snap holds it). */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    bool should_free = false;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, /*ds*/1, 0xCAFE,
                                                        &should_free));
    STM_ASSERT_TRUE(should_free);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_appends_to_most_recent) {
    /* dead_list.tla: most_recent_snap > 0 ⇒ b is appended to that
     * snap's dead-list. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    uint64_t s1 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/1, "snap1", 0, 0, NULL, 0, &s1));

    bool should_free = true;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0x1000,
                                                        &should_free));
    STM_ASSERT_FALSE(should_free);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0x2000,
                                                        &should_free));
    STM_ASSERT_FALSE(should_free);

    size_t dc = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s1, &dc));
    STM_ASSERT_EQ(dc, (size_t)2);

    /* Different dataset's overwrite is independent. */
    bool sf2 = false;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, /*ds*/2, 0x3000,
                                                        &sf2));
    STM_ASSERT_TRUE(sf2);  /* ds=2 has no snap yet */

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_appends_to_latest_snap) {
    /* Two snaps in same dataset: overwrite goes to the highest-id
     * (most_recent) one. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "first",  0, 0, NULL, 0, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "second", 0, 0, NULL, 0, &s2));

    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xAAAA, &sf));
    STM_ASSERT_FALSE(sf);

    size_t dc1 = 99, dc2 = 99;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s1, &dc1));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s2, &dc2));
    STM_ASSERT_EQ(dc1, (size_t)0);   /* old snap unaffected */
    STM_ASSERT_EQ(dc2, (size_t)1);   /* most-recent receives it */

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_arg_validation) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    bool sf = false;
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(NULL, 1, 0x1, &sf),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(idx, 1, 0x1, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(idx, 0, 0x1, &sf),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(idx, 1, 0,   &sf),
                   STM_EINVAL);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_refuses_duplicate_paddr) {
    /* R33 P2: single-ownership defense-in-depth. A paddr already
     * tracked by some snap's dead_list cannot be appended again. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "first",  0, 0, NULL, 0, &s1));

    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xABCD, &sf));
    /* Same paddr again → EINVAL (would be in the same slot). */
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(idx, 1, 0xABCD, &sf),
                   STM_EINVAL);

    /* Create a second snap; same paddr in OTHER snap also refused
     * (cross-snap defense). */
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "second", 0, 0, NULL, 0, &s2));
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(idx, 1, 0xABCD, &sf),
                   STM_EINVAL);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_caps_at_max) {
    /* dead_list.tla doesn't model a cap, but the C impl bounds the
     * in-line tail at STM_SNAP_DEAD_LIST_MAX. Beyond that, OverwriteBlock
     * returns STM_ENOSPC. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "fill", 0, 0, NULL, 0, &s));

    bool sf;
    for (uint32_t i = 0; i < STM_SNAP_DEAD_LIST_MAX; i++) {
        uint64_t paddr = (uint64_t)0x1000 + i;
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, paddr, &sf));
        STM_ASSERT_FALSE(sf);
    }
    /* Cap reached. */
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(idx, 1, 0xDEAD, &sf),
                   STM_ENOSPC);

    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* R158 P2-2: targeted unit tests for the new bootstrap-tier APIs     */
/* (stm_snapshot_index_overwrite_bootstrap_block +                     */
/*  stm_snapshot_bootstrap_dead_list_count + stm_snapshot_delete's     */
/*  new bootstrap pair output + mismatched-NULL atomicity).            */
/* ------------------------------------------------------------------ */

STM_TEST(snap_overwrite_boot_no_snap_signals_caller_to_free) {
    /* No PRESENT snap in chain → should_free=true; caller frees via
     * stm_bootstrap_free directly. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    bool should_free = false;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, /*ds*/1, 0xCAFE, &should_free));
    STM_ASSERT_TRUE(should_free);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_boot_appends_to_most_recent) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/1, "snap1", 0, 0, NULL, 0, &s1));

    bool should_free = true;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0x1000, &should_free));
    STM_ASSERT_FALSE(should_free);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0x2000, &should_free));
    STM_ASSERT_FALSE(should_free);

    size_t bc = 0;
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, s1, &bc));
    STM_ASSERT_EQ(bc, (size_t)2);

    /* Cross-dataset isolation: dataset 2's overwrite is unaffected by
     * dataset 1's snap. */
    bool sf2 = false;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, /*ds*/2, 0x3000, &sf2));
    STM_ASSERT_TRUE(sf2);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_boot_arg_validation) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    bool sf = false;
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(NULL, 1, 0x1, &sf),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(idx, 1, 0x1, NULL),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(idx, 0, 0x1, &sf),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(idx, 1, 0,   &sf),
                   STM_EINVAL);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_boot_refuses_duplicate_paddr) {
    /* R33 P2 doctrine carry: single-ownership scoped to boot-tier list. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "first", 0, 0, NULL, 0, &s1));
    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0xABCD, &sf));
    /* Same paddr again → EINVAL within the most-recent snap. */
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0xABCD, &sf), STM_EINVAL);
    /* Cross-snap defense: create another snap; same paddr still refused. */
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "second", 0, 0, NULL, 0, &s2));
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0xABCD, &sf), STM_EINVAL);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_boot_paddr_collisions_across_tiers_permitted) {
    /* Cross-list (paddr-tier vs boot-tier) collisions are NOT defended
     * against — different allocators may legitimately produce the same
     * bit pattern. Single-ownership is scoped per list. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "shared", 0, 0, NULL, 0, &s1));
    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xBEEF, &sf));
    STM_ASSERT_FALSE(sf);
    /* Same paddr value in boot-tier list IS permitted. */
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0xBEEF, &sf));
    STM_ASSERT_FALSE(sf);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_overwrite_boot_caps_at_max) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "fill", 0, 0, NULL, 0, &s));
    bool sf;
    for (uint32_t i = 0; i < STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX; i++) {
        uint64_t paddr = (uint64_t)0x1000 + i;
        STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
            idx, 1, paddr, &sf));
        STM_ASSERT_FALSE(sf);
    }
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0xDEAD, &sf), STM_ENOSPC);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_boot_dead_list_count_arg_validation) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    size_t c = 99;
    STM_ASSERT_ERR(stm_snapshot_bootstrap_dead_list_count(NULL, 1, &c),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_bootstrap_dead_list_count(idx, 1, NULL),
                   STM_EINVAL);
    /* Unknown snap → ENOENT. */
    STM_ASSERT_ERR(stm_snapshot_bootstrap_dead_list_count(idx, 999, &c),
                   STM_ENOENT);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_delete_mismatched_null_boot_pair_refused) {
    /* The bootstrap output pair is atomic: both NULL OR both non-NULL.
     * Mismatched NULL → STM_EINVAL refused at function entry, leaving
     * the existing pair outputs zero/NULL per the documented contract. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "victim", 0, 0, NULL, 0, &s));

    uint64_t *freed = (uint64_t *)0xDEADBEEF;
    size_t n = 99;
    uint8_t *cold = (uint8_t *)0xCAFEBABE;
    size_t cn = 99;
    uint64_t *bp = NULL;
    /* bp NULL but bc non-NULL → EINVAL. */
    size_t bn = 99;
    STM_ASSERT_ERR(stm_snapshot_delete(idx, s, &freed, &n, &cold, &cn,
                                          NULL, &bn),
                   STM_EINVAL);
    STM_ASSERT_TRUE(freed == NULL);
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_TRUE(cold == NULL);
    STM_ASSERT_EQ(cn, (size_t)0);

    /* The other half: bp non-NULL but count NULL → also EINVAL. */
    freed = (uint64_t *)0xDEADBEEF;
    n = 99; cold = (uint8_t *)0xCAFEBABE; cn = 99;
    STM_ASSERT_ERR(stm_snapshot_delete(idx, s, &freed, &n, &cold, &cn,
                                          &bp, NULL),
                   STM_EINVAL);
    STM_ASSERT_TRUE(freed == NULL);
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_TRUE(cold == NULL);
    STM_ASSERT_EQ(cn, (size_t)0);

    /* Snap is STILL present — refusal was atomic. */
    size_t bc = 0;
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, s, &bc));
    STM_ASSERT_EQ(bc, (size_t)0);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_delete_transfers_boot_dead_list) {
    /* Happy path: non-NULL boot pair receives transferred ownership. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "src", 0, 0, NULL, 0, &s));
    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0xB001, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
        idx, 1, 0xB002, &sf));

    uint64_t *freed = NULL; size_t fn = 0;
    uint8_t  *cold  = NULL; size_t cn = 0;
    uint64_t *boot  = NULL; size_t bn = 0;
    STM_ASSERT_OK(stm_snapshot_delete(idx, s, &freed, &fn, &cold, &cn,
                                         &boot, &bn));
    STM_ASSERT_EQ(fn, (size_t)0);
    STM_ASSERT_TRUE(freed == NULL);
    STM_ASSERT_EQ(cn, (size_t)0);
    STM_ASSERT_TRUE(cold == NULL);
    STM_ASSERT_EQ(bn, (size_t)2);
    STM_ASSERT_TRUE(boot != NULL);
    STM_ASSERT_EQ(boot[0], (uint64_t)0xB001);
    STM_ASSERT_EQ(boot[1], (uint64_t)0xB002);
    free(boot);

    stm_snapshot_index_close(idx);
}

/* The capture's own gen is the boundary: strictly below it is in the view. */
STM_TEST(snap_view_boundaries_at_the_capture) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s", 0, 0, NULL, 100u, &s));
    STM_ASSERT_FALSE(stm_snapshot_index_outside_view(idx, s, 99u));
    STM_ASSERT_TRUE(stm_snapshot_index_outside_view(idx, s, 100u));
    STM_ASSERT_TRUE(stm_snapshot_index_outside_view(idx, s, 101u));
    STM_ASSERT_FALSE(stm_snapshot_index_outside_view(idx, s, 0u));
    STM_ASSERT_FALSE(stm_snapshot_index_outside_view(idx, s + 1u, 101u));
    STM_ASSERT_FALSE(stm_snapshot_index_born_after_most_recent(idx, 1, 99u));
    STM_ASSERT_TRUE(stm_snapshot_index_born_after_most_recent(idx, 1, 100u));
    STM_ASSERT_TRUE(stm_snapshot_index_born_after_most_recent(idx, 1, 101u));
    STM_ASSERT_FALSE(stm_snapshot_index_born_after_most_recent(idx, 1, 0u));
    STM_ASSERT_FALSE(stm_snapshot_index_born_after_most_recent(idx, 2, 101u));
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_delete_returns_dead_list) {
    /* dead_list.tla::SnapDelete: all paddrs in s.dead are returned to
     * the caller; s.dead is cleared; slot is ABSENT. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "doomed", 0, 0, NULL, 0, &s));

    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xA001, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xA002, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xA003, &sf));

    uint64_t *freed = NULL;
    size_t    n     = 0;
    uint8_t  *cold_hashes = NULL;
    size_t    cold_n      = 0;
    STM_ASSERT_OK(stm_snapshot_delete(idx, s, &freed, &n,
                                          &cold_hashes, &cold_n,
                                          /*out_boot_paddrs=*/NULL,
                                          /*out_boot_count=*/NULL));
    STM_ASSERT_EQ(n, (size_t)3);
    STM_ASSERT_TRUE(freed != NULL);
    STM_ASSERT_EQ(freed[0], (uint64_t)0xA001);
    STM_ASSERT_EQ(freed[1], (uint64_t)0xA002);
    STM_ASSERT_EQ(freed[2], (uint64_t)0xA003);
    STM_ASSERT_EQ(cold_n, (size_t)0);
    STM_ASSERT_TRUE(cold_hashes == NULL);
    free(freed);
    free(cold_hashes);

    /* Slot is ABSENT now. */
    stm_snapshot_entry e;
    STM_ASSERT_ERR(stm_snapshot_lookup(idx, s, &e), STM_ENOENT);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_delete_clean_returns_null_zero) {
    /* No overwrites ⇒ NULL/0 returned, caller MUST tolerate. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "clean", 0, 0, NULL, 0, &s));

    uint64_t *freed = (uint64_t *)0xDEADBEEF;  /* will be cleared */
    size_t    n     = 99;
    uint8_t  *cold_hashes = (uint8_t *)0xDEADBEEF;
    size_t    cold_n      = 99;
    STM_ASSERT_OK(stm_snapshot_delete(idx, s, &freed, &n,
                                          &cold_hashes, &cold_n,
                                          /*out_boot_paddrs=*/NULL,
                                          /*out_boot_count=*/NULL));
    STM_ASSERT_TRUE(freed == NULL);
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_TRUE(cold_hashes == NULL);
    STM_ASSERT_EQ(cold_n, (size_t)0);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_delete_refused_held_keeps_dead_list) {
    /* Refused delete leaves dead_list intact; out-args set to NULL/0. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "held", 0, 0, NULL, 0, &s));
    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xB001, &sf));

    STM_ASSERT_OK(stm_snapshot_hold(idx, s));

    uint64_t *freed = NULL;
    size_t    n     = 99;
    uint8_t  *cold_hashes = NULL;
    size_t    cold_n      = 99;
    STM_ASSERT_ERR(stm_snapshot_delete(idx, s, &freed, &n,
                                           &cold_hashes, &cold_n,
                                           /*out_boot_paddrs=*/NULL,
                                           /*out_boot_count=*/NULL),
                       STM_EBUSY);
    STM_ASSERT_TRUE(freed == NULL);
    STM_ASSERT_EQ(n, (size_t)0);
    STM_ASSERT_TRUE(cold_hashes == NULL);
    STM_ASSERT_EQ(cold_n, (size_t)0);

    /* Dead-list still attached. */
    size_t dc = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s, &dc));
    STM_ASSERT_EQ(dc, (size_t)1);

    /* After release, delete succeeds and yields the paddr. */
    STM_ASSERT_OK(stm_snapshot_release(idx, s));
    STM_ASSERT_OK(stm_snapshot_delete(idx, s, &freed, &n,
                                          &cold_hashes, &cold_n,
                                          /*out_boot_paddrs=*/NULL,
                                          /*out_boot_count=*/NULL));
    STM_ASSERT_EQ(n, (size_t)1);
    STM_ASSERT_EQ(freed[0], (uint64_t)0xB001);
    STM_ASSERT_EQ(cold_n, (size_t)0);
    free(freed);
    free(cold_hashes);

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_dead_list_count_arg_validation) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    size_t out = 0;
    STM_ASSERT_ERR(stm_snapshot_dead_list_count(NULL, 1u, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_dead_list_count(idx, 1u, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_dead_list_count(idx, 9999u, &out), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

/* ------------------------------------------------------------------ */
/* P6-deadlist persistence: dead-list survives commit/load roundtrip. */
/* ------------------------------------------------------------------ */

STM_TEST(snapshot_persist_dead_list_roundtrip) {
    spp_make_tmp("dead_rt");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(100, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "with-dead", 0xA, 0, NULL, 0, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 2, "no-dead",   0xB, 0, NULL, 0, &s2));

    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0x1000, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0x2000, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0x3000, &sf));
    /* ds=2's snap stays clean. */

    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    /* Reopen + load. */
    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
    STM_ASSERT_OK(spp_load(idx2, paddr, 1u, cs));

    size_t dc1 = 0, dc2 = 99;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx2, s1, &dc1));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx2, s2, &dc2));
    STM_ASSERT_EQ(dc1, (size_t)3);
    STM_ASSERT_EQ(dc2, (size_t)0);

    /* Delete s1 and verify the persisted paddrs come back. */
    uint64_t *freed = NULL; size_t n = 0;
    uint8_t  *cold_hashes = NULL; size_t cold_n = 0;
    STM_ASSERT_OK(stm_snapshot_delete(idx2, s1, &freed, &n,
                                           &cold_hashes, &cold_n,
                                          /*out_boot_paddrs=*/NULL,
                                          /*out_boot_count=*/NULL));
    STM_ASSERT_EQ(n, (size_t)3);
    STM_ASSERT_EQ(cold_n, (size_t)0);
    STM_ASSERT_TRUE(cold_hashes == NULL);
    STM_ASSERT_EQ(freed[0], (uint64_t)0x1000);
    STM_ASSERT_EQ(freed[1], (uint64_t)0x2000);
    STM_ASSERT_EQ(freed[2], (uint64_t)0x3000);
    free(freed);

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST(snapshot_persist_dead_list_idempotent_commit) {
    /* Two back-to-back commits with no mutation between produce
     * byte-identical durable state (R31-style idempotency under a
     * non-empty dead-list). */
    spp_make_tmp("dead_idem");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);

    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                      SPP_POOL_UUID,
                                                      SPP_DEVICE_UUID));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "x", 1, 0, NULL, 0, &s));
    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xC1, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xC2, &sf));

    uint64_t p1 = 0, p2 = 0;
    uint8_t  c1[32], c2[32];
    STM_ASSERT_OK(spp_commit(idx, 5u, &p1, c1));
    STM_ASSERT_OK(spp_commit(idx, 7u, &p2, c2));
    STM_ASSERT_EQ(p1, p2);
    STM_ASSERT_EQ(memcmp(c1, c2, 32), 0);

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* P7-14: in-process chain-ordering check (R40 P2-1). */

STM_TEST(snap_create_in_process_chain_ordering_refused) {
    /* R40 P2-1: stm_snapshot_create refuses STM_EINVAL when
     * extent_txg < prev's extent_txg on the same dataset. The
     * test creates snap1 with extent_txg=10, then attempts
     * snap2 with extent_txg=5 — the in-process check fires
     * BEFORE any on-disk validator runs. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds=*/1, "s1",
                                          /*tree_root=*/0xAABBu,
                                          0, NULL,
                                          /*extent_txg=*/10, &s1));
    /* Chain inversion within same dataset: refused. */
    STM_ASSERT_ERR(stm_snapshot_create(idx, /*ds=*/1, "s2",
                                          /*tree_root=*/0xCCDDu,
                                          0, NULL,
                                          /*extent_txg=*/5, &s2),
                       STM_EINVAL);
    STM_ASSERT_EQ(s2, 0u);

    /* Different dataset bypasses the check (chain is per-dataset). */
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds=*/2, "s2_other_ds",
                                          /*tree_root=*/0xCCDDu,
                                          0, NULL,
                                          /*extent_txg=*/5, &s2));
    STM_ASSERT(s2 > s1);

    /* Equal extent_txg on the same dataset is permitted (the
     * spec uses non-strict ≤; tolerates the equality case of
     * back-to-back snap_creates with no intervening Write). */
    uint64_t s3 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds=*/1, "s3",
                                          /*tree_root=*/0xEEFFu,
                                          0, NULL,
                                          /*extent_txg=*/10, &s3));

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_create_for_test_bypasses_chain_ordering_check) {
    /* P7-14: stm_snapshot_create_for_test accepts the chain-
     * inverted shape that stm_snapshot_create refuses. The
     * resulting in-RAM index now contains a chain whose
     * sp_validate_shadow would refuse on disk-load. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));

    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s1", 0xAABBu, 0, NULL, 10, &s1));
    STM_ASSERT_OK(stm_snapshot_create_for_test(idx, 1, "s2",
                                                   0xCCDDu, 0, NULL, 5, &s2));
    STM_ASSERT(s2 > s1);

    stm_snapshot_entry e2;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s2, &e2));
    STM_ASSERT_EQ(e2.extent_txg, 5u);
    STM_ASSERT_EQ(e2.prev_snap_id, s1);

    /* R46 P3-3: confirm the for_test variant runs every prelude
     * check that stm_snapshot_create runs. After R46 P3-2's
     * consolidation both functions share a single inner helper,
     * so every check below is "the same code path"; the test
     * pins that contract so a future drift doesn't silently
     * weaken the test seam. */
    uint64_t junk = 0;
    STM_ASSERT_ERR(stm_snapshot_create_for_test(NULL, 1, "x", 0, 0, NULL, 0, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, NULL, 0, 0, NULL, 0, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, "x", 0, 0, NULL, 0, NULL),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 0, "x", 0, 0, NULL, 0, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, "", 0, 0, NULL, 0, &junk),
                       STM_EINVAL);
    /* Oversize name: STM_SNAP_NAME_MAX + 1 'a's. */
    char too_long[STM_SNAP_NAME_MAX + 2];
    memset(too_long, 'a', sizeof too_long - 1);
    too_long[sizeof too_long - 1] = '\0';
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, too_long, 0, 0, NULL, 0, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, "s1",
                                                   0xAABBu, 0, NULL, 99, &junk),
                       STM_EEXIST);

    stm_snapshot_index_close(idx);
}

/* 9.7-impl-4: stm_snapshot_clear_dead_lists empties the paddr-tier,
 * cold-tier, AND bootstrap-tier dead-lists of a PRESENT snapshot in
 * place; the snapshot stays PRESENT. The rollback mechanism relies on
 * this to reset the rolled-back-to snapshot's dead-lists. */
STM_TEST(snap_clear_dead_lists_empties_all_three) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "rb", 0, 0, NULL, 0, &s));

    bool sf;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xA001, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1, 0xA002, &sf));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(idx, 1,
                                                                  0xB001, &sf));
    uint8_t hash[32];
    memset(hash, 0x5A, sizeof hash);
    bool should_deref;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(idx, 1, hash,
                                                             &should_deref));

    size_t pc = 0, cc = 0, bc = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s, &pc));
    STM_ASSERT_OK(stm_snapshot_cold_dead_list_count(idx, s, &cc));
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, s, &bc));
    STM_ASSERT_EQ(pc, (size_t)2);
    STM_ASSERT_EQ(cc, (size_t)1);
    STM_ASSERT_EQ(bc, (size_t)1);

    /* Clear: all three counts drop to 0; the snapshot stays PRESENT. */
    STM_ASSERT_OK(stm_snapshot_clear_dead_lists(idx, s));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s, &pc));
    STM_ASSERT_OK(stm_snapshot_cold_dead_list_count(idx, s, &cc));
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, s, &bc));
    STM_ASSERT_EQ(pc, (size_t)0);
    STM_ASSERT_EQ(cc, (size_t)0);
    STM_ASSERT_EQ(bc, (size_t)0);

    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));   /* still PRESENT */

    /* Idempotent: clearing an already-clear snapshot is a STM_OK no-op. */
    STM_ASSERT_OK(stm_snapshot_clear_dead_lists(idx, s));

    stm_snapshot_index_close(idx);
}

STM_TEST(snap_clear_dead_lists_arg_validation) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_ERR(stm_snapshot_clear_dead_lists(NULL, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_clear_dead_lists(idx, 0), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_clear_dead_lists(idx, 9999), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

/* With no memory to note which entries changed, the next commit holds the tree
 * against all there are: the new ones join it, and one deleted, of which only its
 * number is left, leaves it. The two halves of the setup come in either order. */
STM_TEST(snapshot_persist_all_over_the_tree_there_is) {
    enum { FIRST = 100, MORE = 200 };
    spp_make_tmp("all");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY, SPP_POOL_UUID,
                                                   SPP_DEVICE_UUID));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    uint64_t id[FIRST + MORE], paddr = 0;
    uint8_t cs[32];
    char nm[16];
    stm_tree_image_size z;
    bool same = false;
    for (unsigned i = 0; i < (unsigned)(FIRST + MORE); i++) {
        if (i == (unsigned)FIRST) {
            STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));
            STM_ASSERT_OK(snap_delete_helper_links(idx, id[40]));
            stm_tree_image_fail_alloc_for_test(0);
        }
        snprintf(nm, sizeof nm, "s%u", i);
        STM_ASSERT_OK(stm_snapshot_create(idx, 1, nm, 0, 0, NULL, 10u + i, &id[i]));
    }
    stm_tree_image_fail_alloc_for_test(-1);
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z));
    STM_ASSERT_TRUE(z.all);
    STM_ASSERT_OK(spp_commit(idx, 2u, &paddr, cs));
    STM_ASSERT_OK(stm_snapshot_index_check(idx, &same));
    STM_ASSERT_TRUE(same);
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z));
    STM_ASSERT_TRUE(!z.all && z.records == (uint64_t)(FIRST + MORE - 1));
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* The link a delete re-points, and the one it used to leave behind: a pool written
 * then holds it for good and has to load. A link that resolves is still checked, so
 * the validator goes on refusing a forward link beside it. */
STM_TEST(snapshot_persist_a_delete_repoints_the_next_link) {
    spp_make_tmp("links");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY, SPP_POOL_UUID,
                                                   SPP_DEVICE_UUID));
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s1", 0, 0, NULL, 10u, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s2", 0, 0, NULL, 20u, &s2));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s3", 0, 0, NULL, 30u, &s3));

    stm_snapshot_entry e;
    STM_ASSERT_OK(snap_delete_helper_links(idx, s2));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s3, &e));
    STM_ASSERT_EQ(e.prev_snap_id, s1);
    STM_ASSERT_OK(snap_delete_helper_links(idx, s1));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s3, &e));
    STM_ASSERT_EQ(e.prev_snap_id, STM_SNAP_NO_PREV);

    /* What a delete used to leave on disk. */
    STM_ASSERT_OK(stm_snapshot_set_prev_for_test(idx, s3, s1));
    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY, SPP_POOL_UUID,
                                                   SPP_DEVICE_UUID));
    STM_ASSERT_OK(spp_load(idx, paddr, 1u, cs));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s3, &e));
    STM_ASSERT_EQ(e.prev_snap_id, s1);

    /* The control, one variable away: forward of itself is still corruption. */
    STM_ASSERT_OK(stm_snapshot_set_prev_for_test(idx, s3, s3 + 1u));
    STM_ASSERT_OK(spp_commit(idx, 2u, &paddr, cs));
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY, SPP_POOL_UUID,
                                                   SPP_DEVICE_UUID));
    STM_ASSERT_ERR(spp_load(idx, paddr, 2u, cs), STM_ECORRUPT);
    /* A tree refused is not taken for the index's: its next commit writes all
     * it holds, which is nothing. */
    STM_ASSERT_OK(spp_commit(idx, 3u, &paddr, cs));
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

typedef struct { uint64_t v[32]; size_t n; } spp_ids;

static bool spp_ids_cb(const stm_snapshot_entry *e, void *ctx)
{
    spp_ids *l = ctx;
    if (l->n < 32u) l->v[l->n] = e->snapshot_id;
    l->n++;
    return true;
}

/* A load keeps the slots in id order, past the byte where a key written low
 * byte first would not (256 before 250): an iteration, and the snapshots newer
 * than one, come ascending on both sides of it. */
STM_TEST(snapshot_ids_come_in_order_after_a_load) {
    spp_make_tmp("order");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(100, &idx));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                   SPP_POOL_UUID,
                                                   SPP_DEVICE_UUID));
    char name[16];
    for (uint64_t i = 1; i <= 260; i++) {
        uint64_t id = 0;
        snprintf(name, sizeof name, "s%u", (unsigned)i);
        STM_ASSERT_OK(stm_snapshot_create(idx, 1, name, 0xfeed00u + i, 0, NULL,
                                          i, &id));
        STM_ASSERT_EQ(id, i);
    }
    for (uint64_t i = 1; i < 250; i++)
        STM_ASSERT_OK(snap_delete_simple(idx, i));
    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));

    for (int loaded = 0; loaded < 2; loaded++) {
        spp_ids l = { .n = 0 };
        STM_ASSERT_OK(stm_snapshot_iter(idx, spp_ids_cb, &l));
        STM_ASSERT_EQ(l.n, (size_t)11);
        for (size_t i = 0; i < l.n && i < 32u; i++)
            STM_ASSERT_EQ(l.v[i], 250u + i);
        uint64_t *newer = NULL;
        size_t n = 0;
        STM_ASSERT_OK(stm_snapshot_collect_newer(idx, 1, 252, &newer, &n));
        STM_ASSERT_EQ(n, (size_t)8);
        for (size_t i = 0; i < n; i++) STM_ASSERT_EQ(newer[i], 253u + i);
        free(newer);
        if (loaded) break;
        stm_snapshot_index_close(idx);
        stm_bootstrap_close(b);
        stm_bdev_close(d);
        spp_reopen(&d, &b);
        idx = NULL;
        STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
        STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
        STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, SPP_KEY,
                                                       SPP_POOL_UUID,
                                                       SPP_DEVICE_UUID));
        STM_ASSERT_OK(spp_load(idx, paddr, 1u, cs));
    }
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* Fill the lists of dataset 1's newest snapshot; `at` keeps the entries apart. */
static void sl_fill(stm_snapshot_index *idx, uint32_t at)
{
    stm_status p = STM_OK, b = STM_OK, c = STM_OK;
    bool sf = false;
    for (uint32_t i = 0; i <= 256u; i++) {
        uint8_t h[STM_SNAP_HASH_LEN] = {0};
        const uint32_t k = at + i;
        memcpy(h, &k, sizeof k);
        if (p == STM_OK)
            p = stm_snapshot_index_overwrite_block(idx, 1, k, &sf);
        if (b == STM_OK)
            b = stm_snapshot_index_overwrite_bootstrap_block(idx, 1,
                                                             k + 0x10000u, &sf);
        if (c == STM_OK)
            c = stm_snapshot_index_overwrite_cold_block(idx, 1, h, &sf);
    }
    STM_ASSERT_ERR(p, STM_ENOSPC);
    STM_ASSERT_ERR(b, STM_ENOSPC);
    STM_ASSERT_ERR(c, STM_ENOSPC);
}

/* However much goes on a dataset's lists between two commits, it is one record of
 * the store that gets longer: the newest snapshot's. The room asked for one covers
 * all three lists filled, and after a delete of that snapshot the older one's. */
STM_TEST(snapshot_full_lists_cost_what_one_record_does) {
    const stm_tree_image_claim one = { .adds = 1u }, two = { .adds = 1u,
                                                             .edits = 1u };
    spp_make_tmp("price");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_snapshot_index *idx = spp_index(d, b);
    uint64_t a = 0, c = 0, paddr = 0;
    uint8_t cs[32];
    bool sf = false;
    stm_tree_image_size z, now;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 0, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "c", 0, 0, NULL, 0, &c));
    STM_ASSERT_OK(spp_commit(idx, 1, &paddr, cs));

    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z));
    STM_ASSERT_TRUE(z.records == 2u && z.due == 0u && !z.all);
    /* A dataset with no snapshot keeps nothing: the caller frees it. */
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 2, 0xD001, &sf));
    STM_ASSERT_TRUE(sf);
    sl_fill(idx, 0x1000u);
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &now));
    STM_ASSERT_EQ(now.due, 1u);
    STM_ASSERT_OK(spp_commit(idx, 2, &paddr, cs));
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &now));
    STM_ASSERT_EQ(now.last_keys, 1u);
    STM_ASSERT_TRUE(now.last_nodes > 0u &&
                    now.last_nodes <= stm_tree_image_size_bound(&z, &one));

    z = now;
    uint64_t *f = NULL, *bf = NULL;
    uint8_t *cf = NULL;
    size_t fn = 0, cn = 0, bn = 0;
    STM_ASSERT_OK(stm_snapshot_delete(idx, c, &f, &fn, &cf, &cn, &bf, &bn));
    free(f); free(cf); free(bf);
    sl_fill(idx, 0x100000u);
    STM_ASSERT_OK(spp_commit(idx, 3, &paddr, cs));
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &now));
    STM_ASSERT_TRUE(now.records == 1u && now.last_keys == 2u);
    STM_ASSERT_TRUE(now.last_nodes <= stm_tree_image_size_bound(&z, &two));
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* The longest record there is lies outside its leaf. It is written, rewritten,
 * read back and taken away, and the tree that is left has no record at all. */
STM_TEST(snapshot_persist_full_lists_and_none) {
    spp_make_tmp("full");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_snapshot_index *idx = spp_index(d, b);
    uint64_t one = 0, paddr = 0, gen = 1u;
    uint8_t cs[32];
    char name[STM_SNAP_NAME_MAX + 1u];
    memset(name, 'n', STM_SNAP_NAME_MAX);
    name[STM_SNAP_NAME_MAX] = '\0';
    STM_ASSERT_OK(spp_commit(idx, gen, &paddr, cs));
    STM_ASSERT(paddr != 0);
    for (int life = 0; life < 2; life++) {
        size_t n = 9;
        stm_snapshot_index_close(idx);
        idx = spp_index(d, b);
        STM_ASSERT_OK(spp_load(idx, paddr, gen, cs));
        STM_ASSERT_OK(stm_snapshot_count(idx, &n));
        STM_ASSERT_EQ(n, 0u);

        STM_ASSERT_OK(stm_snapshot_create(idx, 1, name, 0x77, 0, NULL, 0, &one));
        sl_fill(idx, 0x100000u);
        STM_ASSERT_OK(spp_commit(idx, ++gen, &paddr, cs));
        STM_ASSERT_OK(stm_snapshot_hold(idx, one));
        STM_ASSERT_OK(spp_commit(idx, ++gen, &paddr, cs));
        stm_snapshot_index_close(idx);

        idx = spp_index(d, b);
        STM_ASSERT_OK(spp_load(idx, paddr, gen, cs));
        STM_ASSERT_OK(stm_snapshot_index_verify(idx));
        STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, one, &n));
        STM_ASSERT_EQ(n, (size_t)STM_SNAP_DEAD_LIST_MAX);
        STM_ASSERT_OK(stm_snapshot_cold_dead_list_count(idx, one, &n));
        STM_ASSERT_EQ(n, (size_t)STM_SNAP_COLD_DEAD_LIST_MAX);
        STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, one, &n));
        STM_ASSERT_EQ(n, (size_t)STM_SNAP_BOOTSTRAP_DEAD_LIST_MAX);

        /* Loaded and not changed: nothing is written. */
        uint64_t same = 0;
        STM_ASSERT_OK(spp_commit(idx, gen + 1u, &same, cs));
        STM_ASSERT_EQ(same, paddr);
        STM_ASSERT_OK(stm_snapshot_release(idx, one));
        STM_ASSERT_OK(snap_delete_simple(idx, one));
        STM_ASSERT_OK(spp_commit(idx, ++gen, &paddr, cs));
        STM_ASSERT(paddr != same);
    }
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

static void spp_mark(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(ctx, paddr, nblocks));
}

static stm_status spp_reconcile(stm_snapshot_index *idx, stm_bootstrap *b)
{
    uint64_t freed = 0;
    stm_status s = stm_bootstrap_reconcile_begin(b);
    if (s == STM_OK) s = stm_snapshot_index_reconcile_mark(idx, b, spp_mark, b);
    return s == STM_OK ? stm_bootstrap_reconcile_end(b, &freed) : s;
}

/* A tree of one record, as a dataset's engine would leave it. */
static stm_tree_image_root spp_engine(stm_bdev *d, stm_bootstrap *b, uint64_t gen)
{
    stm_engine_store_ctx at = { .boot = b, .bdev = d, .dataset_id = 1u };
    stm_btree_crypt_ctx cx = { .metadata_key = SPP_KEY };
    memcpy(cx.pool_uuid, SPP_POOL_UUID, sizeof SPP_POOL_UUID);
    memcpy(cx.device_uuid, SPP_DEVICE_UUID, sizeof SPP_DEVICE_UUID);
    static const uint8_t key[16] = { 1, [15] = 0x42 };
    stm_btree_engine *eng = NULL;
    stm_tree_image_root r = { 0 };
    STM_ASSERT_OK(stm_btree_engine_create(&STM_ENGINE_STORE_VT, &at, &cx, 1u, &eng));
    STM_ASSERT_OK(stm_btree_engine_insert(eng, key, sizeof key, "v", 1u));
    STM_ASSERT_OK(stm_btree_engine_commit_flush(eng, gen, &r.paddr, &r.gen, r.csum));
    STM_ASSERT_OK(stm_btree_engine_commit_finalize(eng));
    stm_btree_engine_destroy(eng);
    return r;
}

/* Each kind of change alone in its commit, after which every record is compared
 * with the tree: two in one commit, and the touch of one could stand in for
 * the other's. And what changes nothing writes nothing. */
STM_TEST(snapshot_every_change_reaches_the_tree) {
    spp_make_tmp("touch");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_snapshot_index *idx = spp_index(d, b);
    uint8_t hash[STM_SNAP_HASH_LEN] = { 0x33 }, cs[32];
    uint64_t s1 = 0, s2 = 0, s3 = 0, s4 = 0, s5 = 0, was = 0, now = 0, freed = 0;
    stm_tree_image_root r = { 0 };
    stm_snapshot_entry e;
    size_t n = 0;
    bool sf = false;

    /* A node nobody holds, for a list of an older mount to name. */
    STM_ASSERT_OK(stm_bootstrap_reserve(b, STM_BOOTSTRAP_NODE_BLOCKS, 0, &freed));
    STM_ASSERT_OK(stm_bootstrap_free(b, freed, STM_BOOTSTRAP_NODE_BLOCKS, 1u));
    STM_ASSERT_OK(stm_bootstrap_commit(b, 1u));
    STM_ASSERT_OK(stm_bootstrap_commit(b, 2u));
    STM_ASSERT_OK(spp_commit(idx, 3u, &was, cs));

    bool more = true;
    for (uint32_t step = 0; more; step++) {
        const uint64_t gen = step + 4u;
        bool writes = true;
        stm_status s = STM_OK;
        switch (step) {
        case 0:  s = stm_snapshot_create(idx, 1, "s1", 0, 0, NULL, 0, &s1); break;
        case 1:  s = stm_snapshot_create(idx, 1, "s2", 0, 0, NULL, 0, &s2); break;
        case 2:  s = stm_snapshot_create(idx, 1, "s3", 0, 0, NULL, 0, &s3); break;
        case 3:  s = stm_snapshot_hold(idx, s2); break;
        case 4:  s = stm_snapshot_release(idx, s2); break;
        case 5:  s = stm_snapshot_mark_compromised(idx, s2); break;
        case 6:  s = stm_snapshot_mark_compromised(idx, s2); writes = false; break;
        case 7:  s = stm_snapshot_unmark_compromised(idx, s2); break;
        case 8:  s = stm_snapshot_index_overwrite_block(idx, 1, 0xA1, &sf); break;
        case 9:  s = stm_snapshot_index_overwrite_bootstrap_block(idx, 1, 0xB1,
                                                                  &sf); break;
        case 10: s = stm_snapshot_index_overwrite_cold_block(idx, 1, hash, &sf);
                 break;
        case 11: s = stm_snapshot_long_hold(idx, s3); writes = false; break;
        case 12: s = stm_snapshot_long_release(idx, s3); writes = false; break;
        case 13: s = stm_snapshot_create(idx, 1, "s4", 0, 0, NULL, 0, &s4); break;
        /* Its lists go to s2, and s4's link to s2. */
        case 14: s = snap_delete_simple(idx, s3); break;
        case 15: s = stm_snapshot_clear_dead_lists(idx, s2); break;
        case 16: s = stm_snapshot_clear_dead_lists(idx, s2); writes = false; break;
        /* An entry for a free node goes at the next mount. */
        case 17: s = stm_snapshot_index_overwrite_bootstrap_block(idx, 1, freed,
                                                                  &sf); break;
        case 18: s = spp_reconcile(idx, b); break;
        case 19: s = spp_reconcile(idx, b); writes = false; break;
        /* And one for a node that a newer snapshot's view holds. */
        case 20: r = spp_engine(d, b, gen);
                 s = stm_snapshot_index_overwrite_bootstrap_block(idx, 1, r.paddr,
                                                                  &sf); break;
        case 21: s = stm_snapshot_create(idx, 1, "s5", r.paddr, r.gen, r.csum, 0,
                                         &s5); break;
        case 22: s = spp_reconcile(idx, b); break;
        case 23: s = spp_reconcile(idx, b); writes = false; break;
        case 24: s = stm_snapshot_index_set_next_id(idx, 99u); writes = false; break;
        case 25: s = stm_snapshot_index_advance_txg(idx, 50u); writes = false; break;
        case 26: s = snap_delete_simple(idx, s1); break;
        default: writes = more = false; break;
        }
        STM_ASSERT_OK(s);
        STM_ASSERT_OK(spp_commit(idx, gen, &now, cs));
        if ((now != was) != writes) printf("  info: step %u\n", step);
        STM_ASSERT_EQ(now != was, writes);
        if (step == 14u) {
            STM_ASSERT_OK(stm_snapshot_lookup(idx, s4, &e));
            STM_ASSERT_EQ(e.prev_snap_id, s2);
            STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s2, &n));
            STM_ASSERT_EQ(n, (size_t)1);
        }
        if (step == 18u || step == 22u) {
            STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, s4, &n));
            STM_ASSERT_EQ(n, (size_t)0);
        }
        was = now;
    }
    stm_snapshot_index_close(idx);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST_MAIN("snapshot")
