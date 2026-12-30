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
#include "test_cx.h"
#include "snapshot_lists.h"
#include "../src/snapshot/dead_tree.h"
#include "../src/btree_engine/engine_internal.h"
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/ebr.h>
#include <stratum/engine_store.h>
#include <stratum/block_inject.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>
#include <stratum/super.h>

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The delete and all it owes, of which this test wants to know nothing. */
static stm_status snap_delete_simple(stm_snapshot_index *idx, uint64_t id) {
    t_given g = { 0 };
    stm_status s = t_snap_delete(idx, id, &g);
    t_given_free(&g);
    return s;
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
                                         0xCAFEBABE, 0, NULL, 1, &snap_id));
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
    STM_ASSERT_ERR(stm_snapshot_create(NULL, 1, "x", 0, 0, NULL, 1, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 0, "x", 0, 0, NULL, 1, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, NULL, 0, 0, NULL, 1, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, "x", 0, 0, NULL, 0, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, "", 0, 0, NULL, 1, &out), STM_EINVAL);
    char too_long[STM_SNAP_NAME_MAX + 2];
    memset(too_long, 'a', sizeof too_long);
    too_long[sizeof too_long - 1] = '\0';
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, too_long, 0, 0, NULL, 1, &out), STM_EINVAL);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_create_chain_links_prev) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0xa1, 0, NULL, 1, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0xa2, 0, NULL, 1, &s2));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "c", 0xa3, 0, NULL, 1, &s3));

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
    STM_ASSERT_OK(stm_snapshot_create(idx, 7, "alpha", 0xb1, 0, NULL, 1, &t1));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, t1, &e));
    STM_ASSERT_EQ(e.prev_snap_id, STM_SNAP_NO_PREV);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_create_rejects_duplicate_name_in_dataset) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "daily", 0, 0, NULL, 1, &s1));
    STM_ASSERT_ERR(stm_snapshot_create(idx, 1, "daily", 0, 0, NULL, 1, &s2), STM_EEXIST);
    /* Same name in DIFFERENT dataset is fine. */
    STM_ASSERT_OK(stm_snapshot_create(idx, 2, "daily", 0, 0, NULL, 1, &s2));
    STM_ASSERT_NE(s1, s2);
    stm_snapshot_index_close(idx);
}

STM_TEST(snap_chain_txg_strictly_increases) {
    /* snapshot.tla::ChainTxgOrdered: each new snap has greater
     * created_txg than its prev_snap. */
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 1, &s2));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "c", 0, 0, NULL, 1, &s3));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
    STM_ASSERT_OK(snap_delete_simple(idx, s));
    STM_ASSERT_ERR(stm_snapshot_hold(idx, s), STM_ENOENT);
    stm_snapshot_index_close(idx);
}

/* A long hold refuses both deletes as a hold does, counts as holds do, and
 * shows in the entry beside hold_count, which it leaves alone. */
STM_TEST(snap_long_hold_refuses_both_deletes) {
    stm_snapshot_index *idx = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx));
    uint64_t s = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, s));
    STM_ASSERT_OK(stm_snapshot_long_hold(idx, s));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT_EQ(e.long_holds, 2u);
    STM_ASSERT_EQ(e.hold_count, 0u);
    STM_ASSERT_ERR(snap_delete_simple(idx, s), STM_EBUSY);
    STM_ASSERT_ERR(stm_snapshot_forget_past_rollback(idx, s), STM_EBUSY);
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &ids[0]));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 1, &ids[1]));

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
    STM_ASSERT_OK(stm_snapshot_forget_past_rollback(idx, ids[0]));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));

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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0xDEADBEEF, 0, NULL, 1, &s));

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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0xBADCAB1E, 0, NULL, 1, &s2));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &a));
    STM_ASSERT_OK(snap_delete_simple(idx, a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 1, &b));
    STM_ASSERT_TRUE(b > a);
    STM_ASSERT_OK(snap_delete_simple(idx, b));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &c));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 1, &b));
    STM_ASSERT_OK(stm_snapshot_create(idx, 7, "x", 0, 0, NULL, 1, &c));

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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &a));
    STM_ASSERT_OK(stm_snapshot_most_recent(idx, 1, &latest));
    STM_ASSERT_EQ(latest, a);
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 1, &b));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "b", 0, 0, NULL, 1, &b));
    STM_ASSERT_OK(stm_snapshot_create(idx, 7, "c", 0, 0, NULL, 1, &c));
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
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 1, &s));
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
        STM_ASSERT_OK(stm_snapshot_create(idx, 1, name, (uint64_t)i, 0, NULL, 1, &ids[i]));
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
                                              name, (uint64_t)i, 0, NULL, 1, &c->ids[i]);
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
                                              (uint64_t)i, 0, NULL, 1, &c->ids[i]);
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    return idx;
}

/* A commit of the index alone, with every record compared after it. A commit
 * that finds nothing changed leaves the root as it was, with its older
 * generation: whoever loads it again needs `*root` whole. */
static stm_status spp_commit_root(stm_snapshot_index *idx, uint64_t gen,
                                  stm_tree_image_root *root)
{
    stm_status s = stm_snapshot_index_flush(idx, gen, root);
    if (s == STM_OK) s = stm_snapshot_index_finalize(idx, true);
    if (s != STM_OK) return s;
    bool same = false;
    STM_ASSERT_OK(stm_snapshot_index_check(idx, &same));
    STM_ASSERT_TRUE(same);
    return STM_OK;
}

static stm_status spp_commit(stm_snapshot_index *idx, uint64_t gen,
                             uint64_t *paddr, uint8_t csum[32])
{
    stm_tree_image_root root;
    stm_status s = spp_commit_root(idx, gen, &root);
    if (s != STM_OK) return s;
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));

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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
                                         /*extent_txg*/1, &s));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s, &e));
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0xC0FFEEull);
    STM_ASSERT_EQ(e.root_gen,        (uint64_t)777ull);
    STM_ASSERT_EQ(memcmp(e.root_csum, csum, 32), 0);

    /* root_csum NULL ⇒ all-zero csum stored. */
    uint64_t s2 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, /*ds*/1, "nullcsum",
                                         0, 0, NULL, 1, &s2));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));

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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "snap1", 0x1000, 0, NULL, 1, &a));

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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "snap1", 0x1000, 0, NULL, 1, &a));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s", 0x100, 0, NULL, 1, &a));
    uint64_t paddr = 0; uint8_t cs[32];
    STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));

    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);

    spp_reopen(&d, &b);
    stm_snapshot_index *idx2 = NULL;
    STM_ASSERT_OK(stm_snapshot_index_create(0, &idx2));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx2, d, b));
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s", 0x100, 0, NULL, 1, &a));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, T_CX(wrong_key, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    uint64_t a = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "snap1", 0x100, 0, NULL, 1, &a));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    STM_ASSERT_OK(spp_load(idx2, paddr, 1u, cs));

    uint64_t txg_after = 0;
    STM_ASSERT_OK(stm_snapshot_index_current_txg(idx2, &txg_after));
    STM_ASSERT(txg_after >= 51u);

    uint64_t b1 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx2, 1, "snap2", 0x200, 0, NULL, 1, &b1));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    uint64_t a, c, e;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "x", 1, 0, NULL, 1, &a));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "y", 2, 0, NULL, 1, &c));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "z", 3, 0, NULL, 1, &e));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx2, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    STM_ASSERT_OK(spp_load(idx2, paddr, 1u, cs));

    uint64_t post_next = 0;
    STM_ASSERT_OK(stm_snapshot_index_get_next_id(idx2, &post_next));
    STM_ASSERT_EQ(post_next, (uint64_t)4);

    /* New Create gets id=4. */
    uint64_t newer = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx2, 1, "newer", 4, 0, NULL, 1, &newer));
    STM_ASSERT_EQ(newer, (uint64_t)4);

    STM_ASSERT_ERR(stm_snapshot_index_set_next_id(idx2, 2u), STM_EINVAL);
    /* Nor to a deleted one's id: the slots stay in id order. */
    STM_ASSERT_OK(snap_delete_simple(idx2, newer));
    STM_ASSERT_ERR(stm_snapshot_index_set_next_id(idx2, newer), STM_EINVAL);
    STM_ASSERT_OK(stm_snapshot_index_set_next_id(idx2, 100u));

    stm_snapshot_index_close(idx2);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* ------------------------------------------------------------------ */
/* What only snapshots name (dead_tree.tla).                           */
/* ------------------------------------------------------------------ */

static void sl_hash(uint32_t k, uint8_t h[STM_SNAP_HASH_LEN])
{
    memset(h, 0, STM_SNAP_HASH_LEN);
    memcpy(h, &k, sizeof k);
}

/* Drop one of each kind, `k` in its address or hash; all three answer alike. */
static bool sl_drop3(stm_snapshot_index *idx, uint64_t ds, uint32_t k,
                     uint64_t born, uint64_t died)
{
    uint8_t h[STM_SNAP_HASH_LEN];
    bool a = false, b = false, c = false;
    sl_hash(k, h);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, ds, k, born, died, &a));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(idx, ds, k, born,
                                                               died, &b));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(idx, ds, h, born, died,
                                                          &c));
    STM_ASSERT_TRUE(a == b && b == c);
    return a;
}

/* The list of `s` has `want` entries of each kind. */
static void sl_count(stm_snapshot_index *idx, uint64_t s, size_t want)
{
    size_t n = 0;
    STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, s, &n));
    STM_ASSERT_EQ(n, want);
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(idx, s, &n));
    STM_ASSERT_EQ(n, want);
    STM_ASSERT_OK(stm_snapshot_cold_dead_list_count(idx, s, &n));
    STM_ASSERT_EQ(n, want);
}

typedef struct { stm_bdev *d; stm_bootstrap *b; stm_snapshot_index *idx; } sl_fix;

static sl_fix sl_open(const char *tag)
{
    sl_fix f = { 0 };
    spp_make_tmp(tag);
    spp_open_fresh(&f.d, &f.b);
    f.idx = spp_index(f.d, f.b);
    return f;
}

static void sl_close(sl_fix *f)
{
    stm_snapshot_index_close(f->idx);
    stm_ebr_drain();
    stm_bootstrap_close(f->b);
    stm_bdev_close(f->d);
    unlink(spp_tmp_path);
}

/* Which snapshot names a drop, at each boundary: born before the capture, and
 * dead at or after it. With none, and in another dataset, it is freed. */
STM_TEST(snap_drop_is_kept_iff_a_snapshot_names_it) {
    sl_fix f = sl_open("names");
    uint64_t a = 0, b = 0;
    STM_ASSERT_TRUE(sl_drop3(f.idx, 1, 1u, 3u, 5u));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_TRUE(sl_drop3(f.idx, 2, 2u, 3u, 12u));
    STM_ASSERT_TRUE(sl_drop3(f.idx, 1, 3u, 10u, 12u));   /* the first write after */
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 4u, 9u, 12u));   /* the last one before */
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 5u, 9u, 10u));   /* dropped at once */
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 6u, 0u, 12u));   /* older than all */
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "b", 0, 0, NULL, 20u, &b));
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 7u, 9u, 20u));
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 8u, 19u, 20u));
    STM_ASSERT_TRUE(sl_drop3(f.idx, 1, 9u, 20u, 21u));
    sl_count(f.idx, a, 3u);
    sl_count(f.idx, b, 2u);
    sl_close(&f);
}

/* A delete gives back what neither neighbour names, and leaves what one does where
 * it is, for that one's delete. */
STM_TEST(snap_delete_gives_back_what_no_other_names) {
    sl_fix f = sl_open("between");
    uint64_t a = 0, b = 0, c = 0;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "b", 0, 0, NULL, 20u, &b));
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 1u, 9u, 21u));    /* a's and b's */
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 2u, 10u, 29u));   /* b's alone */
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "c", 0, 0, NULL, 30u, &c));
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 3u, 15u, 30u));   /* b's and c's */
    STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 4u, 9u, 31u));    /* everybody's */

    t_given g = { 0 };
    STM_ASSERT_OK(t_snap_delete(f.idx, b, &g));
    STM_ASSERT_TRUE(g.n_blocks == 1u && g.n_nodes == 1u && g.n_chunks == 1u);
    STM_ASSERT_TRUE(g.blocks[0] == 2u && g.nodes[0] == 2u && g.chunks[0][0] == 2u);
    sl_count(f.idx, a, 1u);
    sl_count(f.idx, c, 2u);
    t_given_free(&g);
    STM_ASSERT_OK(t_snap_delete(f.idx, a, &g));
    STM_ASSERT_TRUE(g.n_blocks == 1u && g.blocks[0] == 1u);
    sl_count(f.idx, c, 2u);
    t_given_free(&g);
    STM_ASSERT_OK(t_snap_delete(f.idx, c, &g));
    STM_ASSERT_TRUE(g.n_blocks == 2u && g.n_nodes == 2u && g.n_chunks == 2u);
    STM_ASSERT_TRUE(t_has(g.blocks, 2u, 3u) && t_has(g.blocks, 2u, 4u));
    t_given_free(&g);
    sl_close(&f);
}

/* Records of one chunk let go in one generation are one entry that counts them,
 * and each reference comes back. */
STM_TEST(snap_chunk_dropped_twice_comes_back_twice) {
    sl_fix f = sl_open("twice");
    uint64_t a = 0;
    uint8_t h[STM_SNAP_HASH_LEN];
    bool gone = true;
    sl_hash(7u, h);
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (unsigned i = 0; i < 3u; i++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(f.idx, 1, h, 5u, 12u,
                                                              &gone));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(f.idx, 1, h, 6u, 12u,
                                                          &gone));
    STM_ASSERT_FALSE(gone);
    size_t n = 0;
    STM_ASSERT_OK(stm_snapshot_cold_dead_list_count(f.idx, a, &n));
    STM_ASSERT_EQ(n, (size_t)4);
    t_given g = { 0 };
    STM_ASSERT_OK(t_snap_delete(f.idx, a, &g));
    STM_ASSERT_EQ(g.n_chunks, (size_t)4);
    t_given_free(&g);
    sl_close(&f);
}

/* No entry for what cannot be: and a block or a node has one owner, which lets go
 * of it once. The same address may be a node's and a block's. */
STM_TEST(snap_drop_refuses_what_cannot_be) {
    sl_fix f = sl_open("args");
    uint64_t a = 0;
    const uint8_t zero[STM_SNAP_HASH_LEN] = { 0 }, h[STM_SNAP_HASH_LEN] = { 1 };
    bool go = false;
    size_t n = 0;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_ERR(stm_snapshot_create(f.idx, 1, "z", 0, 0, NULL, 0u, &a), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(NULL, 1, 1, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(f.idx, 0, 1, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(f.idx, 1, 0, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(f.idx, 1, 1, 5u, 12u, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(f.idx, 1, 0, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_cold_block(f.idx, 1, zero, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_cold_block(f.idx, 1, NULL, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, 1, 5u, 12u, &go));
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(f.idx, 1, 1, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(f.idx, 1, 1, 5u, 12u, &go));
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_bootstrap_block(f.idx, 1, 1, 5u, 12u, &go), STM_EINVAL);
    STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(f.idx, 1, h, 5u, 12u, &go));
    sl_count(f.idx, a, 1u);
    STM_ASSERT_ERR(stm_snapshot_dead_list_count(f.idx, 99u, &n), STM_ENOENT);

    t_given g = { 0 };
    uint64_t e = 0;
    STM_ASSERT_ERR(stm_snapshot_delete(NULL, a), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_delete(f.idx, 99u), STM_ENOENT);
    STM_ASSERT_ERR(stm_snapshot_collect(NULL, 1u, &T_GIVEN_OPS, &g, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_collect(f.idx, 1u, NULL, &g, NULL), STM_EINVAL);
    STM_ASSERT_FALSE(stm_snapshot_index_owes(NULL));
    STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
    STM_ASSERT_ERR(stm_snapshot_rollback_measure(f.idx, 99u, &e), STM_ENOENT);
    STM_ASSERT_ERR(stm_snapshot_rollback_lists(f.idx, 99u, &T_GIVEN_OPS, &g), STM_ENOENT);
    STM_ASSERT_EQ(t_given_n(&g), (size_t)0);
    sl_close(&f);
}

/* Held, a snapshot keeps what it names; let go, it gives it back in steps of the
 * size asked for, each once, and the mark counts as one that is not done. */
STM_TEST(snap_delete_owes_until_the_last_step) {
    enum { N = 500 };
    sl_fix f = sl_open("steps");
    uint64_t a = 0, freed = 0;
    stm_snapshot_lists_stats st;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= (uint32_t)N; k++)
        STM_ASSERT_FALSE(sl_drop3(f.idx, 1, k, 5u, 10u + k / 7u));
    STM_ASSERT_OK(stm_snapshot_hold(f.idx, a));
    STM_ASSERT_ERR(stm_snapshot_delete(f.idx, a), STM_EBUSY);
    STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
    sl_count(f.idx, a, (size_t)N);
    STM_ASSERT_OK(stm_snapshot_release(f.idx, a));

    t_given g = { 0 };
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
    STM_ASSERT_ERR(stm_snapshot_delete(f.idx, a), STM_ENOENT);
    stm_snapshot_index_lists_stats(f.idx, &st);
    STM_ASSERT_EQ(st.deleting, 1u);
    unsigned steps = 0;
    for (size_t had = 0; stm_snapshot_index_owes(f.idx); had = t_given_n(&g)) {
        STM_ASSERT_TRUE(++steps < 200u);
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 50u, &T_GIVEN_OPS, &g, &freed));
        STM_ASSERT_EQ(t_given_n(&g) - had, (size_t)freed);
        STM_ASSERT_TRUE(freed <= 50u);
    }
    /* Of one kind they lie side by side, so nearly every step is a full one. */
    STM_ASSERT_TRUE(steps >= 30u && steps <= 48u);
    STM_ASSERT_TRUE(g.n_blocks == (size_t)N && g.n_nodes == (size_t)N &&
                    g.n_chunks == (size_t)N);
    for (uint32_t k = 1; k <= (uint32_t)N; k++)
        STM_ASSERT_TRUE(t_has(g.blocks, g.n_blocks, k) &&
                        t_has(g.nodes, g.n_nodes, k));
    stm_snapshot_index_lists_stats(f.idx, &st);
    STM_ASSERT_EQ(st.deleting, 0u);
    t_given_free(&g);

    /* Where an older snapshot names every other one, each death is a place of its
     * own, and a step looks at no more places than it may. */
    uint64_t b = 0, c = 0;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "b", 0, 0, NULL, 1000u, &b));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "c", 0, 0, NULL, 2000u, &c));
    for (uint32_t k = 1; k <= 200u; k++) {
        STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 2u * k, 999u, 2000u + k));
        STM_ASSERT_FALSE(sl_drop3(f.idx, 1, 2u * k + 1u, 1500u, 2000u + k));
    }
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, c));
    for (steps = 0; stm_snapshot_index_owes(f.idx); steps++) {
        STM_ASSERT_TRUE(steps < 1000u);
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 64u, &T_GIVEN_OPS, &g, &freed));
        STM_ASSERT_TRUE(freed <= 1u + 64u / STM_SNAP_COLLECT_PLACE);
    }
    STM_ASSERT_TRUE(g.n_blocks == 200u && g.n_nodes == 200u && g.n_chunks == 200u);
    for (size_t i = 0; i < g.n_blocks; i++) STM_ASSERT_EQ(g.blocks[i] % 2u, 1u);
    sl_count(f.idx, b, 200u);
    t_given_free(&g);
    sl_close(&f);
}

/* An entry that cannot be put is told, and nothing is there. A reading that fails
 * leaves the delete where it was, and it goes on the next time. */
STM_TEST(snap_lists_failures_leave_them_right) {
    sl_fix f = sl_open("fail");
    uint64_t a = 0, b = 0, freed = 9, e = 0;
    bool go = true;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 2, "b", 0, 0, NULL, 10u, &b));
    STM_ASSERT_FALSE(sl_drop3(f.idx, 2, 101u, 5u, 12u));
    stm_snapshot_lists_fail_for_test(f.idx, STM_ENOMEM, STM_OK);
    STM_ASSERT_ERR(stm_snapshot_index_overwrite_block(f.idx, 1, 1u, 5u, 12u, &go), STM_ENOMEM);
    for (uint32_t k = 1; k <= 100u; k++)
        STM_ASSERT_FALSE(sl_drop3(f.idx, 1, k, 5u, 12u));
    stm_snapshot_lists_fail_for_test(f.idx, STM_OK, STM_EAGAIN);
    STM_ASSERT_ERR(stm_snapshot_rollback_measure(f.idx, a, &e), STM_EAGAIN);
    STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
    STM_ASSERT_EQ(e, 300u);

    t_given g = { 0 };
    uint8_t kind = 0, was_kind = 0;
    uint64_t died = 0, was = 0;
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 30u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_TRUE(freed != 0u);
    STM_ASSERT_OK(stm_snapshot_owed_for_test(f.idx, a, &was_kind, &was));
    stm_snapshot_lists_fail_for_test(f.idx, STM_OK, STM_EAGAIN);
    STM_ASSERT_ERR(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed), STM_EAGAIN);
    STM_ASSERT_EQ(freed, 0u);
    /* The one that cannot be read keeps its place, and the next one goes. */
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, b));
    stm_snapshot_lists_fail_for_test(f.idx, STM_OK, STM_EAGAIN);
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_EQ(freed, 3u);
    STM_ASSERT_OK(stm_snapshot_owed_for_test(f.idx, a, &kind, &died));
    STM_ASSERT_TRUE(kind == was_kind && died == was);
    /* What was taken before one that could not be goes back, that one does not. */
    const size_t had = t_given_n(&g);
    stm_snapshot_take_fails_for_test(f.idx, 5u, STM_ENOMEM);
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 30u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_TRUE(freed == 4u && t_given_n(&g) == had + 4u);
    stm_snapshot_take_fails_for_test(f.idx, 1u, STM_ENOMEM);
    STM_ASSERT_ERR(stm_snapshot_collect(f.idx, 30u, &T_GIVEN_OPS, &g, &freed), STM_ENOMEM);
    STM_ASSERT_TRUE(freed == 0u && t_given_n(&g) == had + 4u);
    /* One whose place moves with nothing to give back has got on: all that died in
     * `c`'s time is the older one's too. */
    uint64_t o = 0, c = 0;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 3, "o", 0, 0, NULL, 10u, &o));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 3, "c", 0, 0, NULL, 20u, &c));
    STM_ASSERT_FALSE(sl_drop3(f.idx, 3, 700u, 5u, 25u));
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, c));
    stm_snapshot_lists_fail_for_test(f.idx, STM_OK, STM_EAGAIN);
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_EQ(freed, 0u);
    STM_ASSERT_OK(stm_snapshot_owed_for_test(f.idx, c, &kind, &died));
    STM_ASSERT_EQ(kind, 0u);
    t_snap_collect_all(f.idx, &g);
    STM_ASSERT_TRUE(g.n_blocks == 101u && g.n_nodes == 101u && g.n_chunks == 101u);
    for (uint32_t k = 1; k <= 101u; k++)
        STM_ASSERT_TRUE(t_has(g.blocks, 101u, k) && t_has(g.nodes, 101u, k));
    t_given_free(&g);
    sl_close(&f);
}

typedef struct { uint64_t v[256]; size_t n; } sl_nodes;

static void sl_node_cb(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    sl_nodes *l = ctx;
    STM_ASSERT_TRUE(nblocks == STM_BOOTSTRAP_NODE_BLOCKS && l->n < 256u);
    l->v[l->n++] = paddr;
}

static void sl_flip(uint64_t paddr)
{
    const off_t at = (off_t)(stm_paddr_offset(paddr) * 4096u + 5000u);
    uint8_t c = 0;
    int fd = open(spp_tmp_path, O_RDWR);
    STM_ASSERT_TRUE(fd >= 0 && pread(fd, &c, 1, at) == 1);
    c ^= 0x40u;
    STM_ASSERT_TRUE(pwrite(fd, &c, 1, at) == 1 && close(fd) == 0);
}

/* A byte of the node turned over, or a sector of it that fails every read. */
static void sl_hurt(sl_fix *f, uint64_t paddr, bool sector, bool on)
{
    const uint64_t at = stm_paddr_offset(paddr) * 4096u + 5000u;
    if (!sector) sl_flip(paddr);
    else if (on) stm_bdev_inject_read_range(f->d, at, at + 1u, -1, STM_EIO);
    else         stm_bdev_inject_read_range_clear(f->d);
}

static stm_status sl_again(sl_fix *f, const stm_tree_image_root *root)
{
    stm_snapshot_index_close(f->idx);
    f->idx = spp_index(f->d, f->b);
    return stm_snapshot_index_load(f->idx, root);
}

/* Steps until nothing is owed, each with its commit (generations from `gen` on), as a
 * file system takes them: a damaged node goes no sooner. How many there were. */
static unsigned sl_settle(sl_fix *f, uint64_t gen, t_given *g)
{
    unsigned n = 0;
    stm_tree_image_root root;
    for (; stm_snapshot_index_owes(f->idx); n++) {
        STM_ASSERT_TRUE(n < 64u);
        const stm_status s = stm_snapshot_collect(f->idx, 100000u, &T_GIVEN_OPS, g, NULL);
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ECORRUPT);
        STM_ASSERT_OK(spp_commit_root(f->idx, gen + n, &root));
    }
    return n;
}

/* The first nodes of the store and each `step`th damaged in turn, under `n` blocks in
 * `deaths` deaths. One of the records' tree and the load refuses. One of the entries' goes
 * out of the tree once something came to it, for a delete after a commit, for a rollback
 * and a drop at once: what it held is lost and the rest is there, it is counted once, and
 * from the next commit on the tree reads whole, for the mount's sweep too. */
static void sl_damaged(const char *tag, uint32_t n, uint32_t deaths, size_t step,
                       unsigned least_above, bool sector)
{
    const uint32_t apart = deaths > 10u ? deaths / 5u : 1u;
    sl_fix f = sl_open(tag);
    uint64_t a = 0, e = 0;
    bool go = false;
    stm_tree_image_root root, root2;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 0; k < n; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
            f.idx, 1, k + 1u, 5u, 11u + (uint64_t)k * deaths / n, &go));
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
    unsigned refused = 0, leaves = 0, above = 0, met = 0;
    for (size_t i = 0; i < l.n * 3u; i++) {
        const unsigned leg = (unsigned)(i % 3u);
        if (i / 3u > 4u && (i / 3u) % step != 0u) continue;
        sl_hurt(&f, l.v[i / 3u], sector, true);
        if (sl_again(&f, &root) != STM_OK) {
            refused++;
            sl_hurt(&f, l.v[i / 3u], sector, false);
            continue;
        }
        t_given g = { 0 };
        size_t had = 0;
        stm_snapshot_lists_stats st;
        if (leg == 0) {
            STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
            STM_ASSERT_TRUE(sl_settle(&f, 100u, &g) >= 2u);
            STM_ASSERT_TRUE(g.n_blocks < (size_t)n);
            for (size_t k = 1; k < g.n_blocks; k++)
                STM_ASSERT_TRUE(g.blocks[k] > g.blocks[k - 1u]);
            if (g.n_blocks > (size_t)n - 1000u) leaves++;
            else above++;
        } else if (leg == 1) {
            STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
            STM_ASSERT_TRUE(e != 0u && e < (uint64_t)n);
            stm_snapshot_index_lists_stats(f.idx, &st);
            STM_ASSERT_EQ(st.unread, 0u);
            STM_ASSERT_OK(stm_snapshot_rollback_lists(f.idx, a, &T_GIVEN_OPS, &g));
            STM_ASSERT_EQ(t_given_n(&g), 0u);
        } else {
            for (uint32_t k = 0; k < deaths; k += apart) {
                STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
                    f.idx, 1, n + 1u + k, 5u, 11u + k, &go));
                STM_ASSERT_FALSE(go);
            }
        }
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_EQ(st.retained_blocks, 0u);
        STM_ASSERT_TRUE(st.unread == 1u || (leg == 2u && st.unread == 0u));
        const bool out = st.unread != 0u;
        STM_ASSERT_OK(spp_commit_root(f.idx, 200u, &root2));
        STM_ASSERT_OK(sl_again(&f, &root2));
        if (out) {
            STM_ASSERT_OK(stm_snapshot_index_verify(f.idx));
            sl_nodes m = { .n = 0 };
            STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &m));
        }
        if (leg == 1) {
            STM_ASSERT_OK(stm_snapshot_dead_list_count(f.idx, a, &had));
            STM_ASSERT_EQ(had, 0u);
        } else if (leg == 2) {
            if (out) met++;
            STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
            (void)sl_settle(&f, 201u, &g);
            for (uint32_t k = 0; k < deaths; k += apart)
                STM_ASSERT_TRUE(t_has(g.blocks, g.n_blocks, n + 1u + k));
            STM_ASSERT_TRUE(g.n_blocks < (size_t)(n + deaths));
        }
        t_given_free(&g);
        sl_hurt(&f, l.v[i / 3u], sector, false);
    }
    stm_test_info("%zu nodes: %u of the records', %u leaves and %u above them damaged, "
                  "%u met by a drop", l.n, refused / 3u, leaves, above, met);
    STM_ASSERT_TRUE(refused >= 1u && leaves >= 3u && above >= least_above && met != 0u);
    /* The control: whole again, it all comes back. */
    STM_ASSERT_OK(sl_again(&f, &root));
    STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
    STM_ASSERT_EQ(e, (uint64_t)n);
    t_given g = { 0 };
    STM_ASSERT_OK(t_snap_delete(f.idx, a, &g));
    STM_ASSERT_EQ(g.n_blocks, (size_t)n);
    t_given_free(&g);
    sl_close(&f);
}

STM_TEST(snap_a_damaged_node_of_the_lists_goes_out_of_the_tree) {
    sl_damaged("damage", 3000u, 10u, 1u, 1u, false);
}

STM_TEST(snap_a_damaged_node_goes_out_of_a_tree_of_one_death) {
    sl_damaged("damage1", 3000u, 1u, 1u, 1u, false);
}

STM_TEST(snap_a_damaged_node_goes_out_of_a_tree_of_three_levels) {
    sl_damaged("damage3", 70000u, 60u, 37u, 2u, false);
}

/* A drop that comes to it is listed as ever, and so are all the later ones. */
STM_TEST(snap_a_sector_that_never_reads_costs_its_node_alone) {
    sl_damaged("sector", 3000u, 10u, 1u, 1u, true);
}

/* Damage where nothing is deleted: whoever meets it, the index owes a step, whose cost
 * the measure has, and that step takes out all that one look found. Then a mount has
 * the whole tree again. */
STM_TEST(snap_damage_is_owed_until_a_step_took_it_out) {
    enum { BLOCKS = 3000 };
    sl_fix f = sl_open("owed");
    uint64_t a = 0, e = 0, leaf[16];
    size_t leaves = 0;
    bool go = false;
    stm_tree_image_root root, root2;
    stm_tree_image_size size;
    stm_snapshot_lists_stats st;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= BLOCKS; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
            f.idx, 1, k, 5u, 11u + (uint64_t)k * 10u / BLOCKS, &go));
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
    for (size_t i = 0; i < l.n; i++) {
        sl_flip(l.v[i]);
        if (sl_again(&f, &root) == STM_OK) {
            STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
            /* Without the root there is nothing left to count. */
            if (e > BLOCKS / 2u && leaves < 16u) leaf[leaves++] = l.v[i];
        }
        sl_flip(l.v[i]);
    }
    STM_ASSERT_TRUE(leaves >= 3u);
    for (int leg = 0; leg < 6; leg++) {
        const bool sector = leg >= 3;
        const int  met = leg % 3;               /* the mount's walk, a rollback, both */
        uint64_t views = 0, freed = 9u;
        unsigned steps = 0;
        sl_hurt(&f, leaf[0], sector, true);
        sl_hurt(&f, leaf[leaves - 1u], sector, true);
        STM_ASSERT_OK(sl_again(&f, &root));
        STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
        STM_ASSERT_OK(stm_snapshot_index_measure(f.idx, &size, &views));
        STM_ASSERT_EQ(views, 1u);
        if (met != 1) {
            l.n = 0;
            STM_ASSERT_ERR(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l),
                           STM_ECORRUPT);
        }
        if (met != 0) STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
        STM_ASSERT_TRUE(stm_snapshot_index_owes(f.idx));
        STM_ASSERT_OK(stm_snapshot_index_measure(f.idx, &size, &views));
        STM_ASSERT_EQ(views, 2u);
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(st.unread == 0u && st.deleting == 0u && st.failed == 0u);
        t_given g = { 0 };
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 0u, &T_GIVEN_OPS, &g, &freed));
        STM_ASSERT_TRUE(freed == 0u && stm_snapshot_index_owes(f.idx));
        const uint64_t most = met == 2 ? 1u : 2u * STM_SNAP_COLLECT_PLACE;
        /* Not before a commit: the device may only have been away. */
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, most, &T_GIVEN_OPS, &g, &freed));
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(freed == 0u && st.unread == 0u && st.failed == 0u &&
                        stm_snapshot_index_owes(f.idx));
        STM_ASSERT_OK(spp_commit_root(f.idx, 91u, &root2));
        for (; stm_snapshot_index_owes(f.idx); steps++) {
            STM_ASSERT_TRUE(steps < 9u);
            STM_ASSERT_OK(stm_snapshot_collect(f.idx, most, &T_GIVEN_OPS, &g, &freed));
            STM_ASSERT_EQ(freed, 0u);
        }
        STM_ASSERT_EQ(steps, met == 2 ? 2u : 1u);
        stm_snapshot_index_lists_stats(f.idx, &st);
        stm_test_info("leg %d: %zu nodes, %zu of them leaves, %llu cut, %llu failed", leg,
                      l.n, leaves, (unsigned long long)st.unread,
                      (unsigned long long)st.failed);
        STM_ASSERT_TRUE(st.unread == 2u && st.failed == 0u && st.again == 0u);
        STM_ASSERT_OK(stm_snapshot_index_measure(f.idx, &size, &views));
        STM_ASSERT_EQ(views, 1u);
        STM_ASSERT_OK(spp_commit_root(f.idx, 92u, &root2));
        STM_ASSERT_OK(sl_again(&f, &root2));
        l.n = 0;
        STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
        STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
        STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
        STM_ASSERT_TRUE(e > 0u && e < (uint64_t)BLOCKS);
        STM_ASSERT_OK(t_snap_delete(f.idx, a, &g));
        STM_ASSERT_EQ(g.n_blocks, (size_t)e);
        t_given_free(&g);
        sl_hurt(&f, leaf[0], sector, false);
        if (!sector) sl_hurt(&f, leaf[leaves - 1u], sector, false);
    }
    sl_close(&f);
}

/* A step that got nowhere is counted: a delete that never ends shows. One that got on
 * with one of two is none. */
STM_TEST(snap_a_step_that_gets_nowhere_is_told) {
    sl_fix f = sl_open("nowhere");
    uint64_t a = 0, b = 0, freed = 9u;
    stm_snapshot_lists_stats st;
    t_given g = { 0 };
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 2, "b", 0, 0, NULL, 10u, &b));
    for (uint32_t k = 1; k <= 20u; k++)
        STM_ASSERT_FALSE(sl_drop3(f.idx, 1u + k % 2u, k, 5u, 12u));
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, b));
    stm_snapshot_lists_stay_unread_for_test(f.idx, STM_EAGAIN);
    for (uint64_t i = 1; i <= 3u; i++) {
        STM_ASSERT_ERR(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed),
                       STM_EAGAIN);
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(freed == 0u && st.failed == i && st.deleting == 2u);
    }
    stm_snapshot_lists_stay_unread_for_test(f.idx, STM_OK);
    stm_snapshot_lists_fail_for_test(f.idx, STM_OK, STM_EAGAIN);
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_TRUE(freed != 0u);
    t_snap_collect_all(f.idx, &g);
    stm_snapshot_index_lists_stats(f.idx, &st);
    STM_ASSERT_TRUE(st.failed == 3u && st.deleting == 0u && st.unread == 0u);
    STM_ASSERT_TRUE(g.n_blocks == 20u && g.n_nodes == 20u && g.n_chunks == 20u);
    t_given_free(&g);
    sl_close(&f);
}

/* A flush of the entries' tree that fails takes what was put and taken since the
 * last commit with it, and says so: blocks have gone back for some of it. */
STM_TEST(snap_a_failed_flush_of_the_lists_is_told) {
    for (int leg = 0; leg < 3; leg++) {     /* put, taken, neither */
        sl_fix f = sl_open("flushfail");
        uint64_t a = 0, b = 0;
        size_t n = 0;
        bool go = false;
        stm_tree_image_root root;
        STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
        for (uint32_t k = 1; k <= 5u; k++)
            STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, k, 5u, 12u, &go));
        STM_ASSERT_OK(spp_commit_root(f.idx, 12u, &root));
        t_given g = { 0 };
        if (leg == 0)
            STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, 6u, 5u, 14u, &go));
        else if (leg == 1)
            STM_ASSERT_OK(t_snap_delete(f.idx, a, &g));
        else
            STM_ASSERT_OK(stm_snapshot_create(f.idx, 2, "b", 0, 0, NULL, 14u, &b));
        STM_ASSERT_EQ(g.n_blocks, leg == 1 ? 5u : 0u);
        stm_bdev_inject_fail_after(f.d, 1);
        STM_ASSERT_TRUE(stm_snapshot_index_flush(f.idx, 14u, &root) != STM_OK);
        stm_snapshot_index_abort(f.idx);
        STM_ASSERT_EQ(stm_snapshot_index_lists_lost(f.idx), leg != 2);
        if (leg != 1) {
            STM_ASSERT_OK(stm_snapshot_dead_list_count(f.idx, a, &n));
            STM_ASSERT_EQ(n, (size_t)5);
        }
        t_given_free(&g);
        sl_close(&f);
    }
}

/* An abort past the flush loses what was put and taken since the last commit, and
 * says so; one before it, with no node among them, loses nothing. */
STM_TEST(snap_lists_abort_tells_what_is_lost) {
    sl_fix f = sl_open("abort");
    uint64_t a = 0, paddr = 0;
    uint8_t cs[32];
    bool go = false;
    size_t n = 0;
    stm_tree_image_root root;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, 1u, 5u, 12u, &go));
    stm_snapshot_index_abort(f.idx);
    STM_ASSERT_FALSE(stm_snapshot_index_lists_lost(f.idx));
    STM_ASSERT_OK(spp_commit(f.idx, 12u, &paddr, cs));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(f.idx, a, &n));
    STM_ASSERT_EQ(n, (size_t)1);

    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, 2u, 5u, 14u, &go));
    STM_ASSERT_OK(stm_snapshot_index_flush(f.idx, 14u, &root));
    stm_snapshot_index_abort(f.idx);
    STM_ASSERT_TRUE(stm_snapshot_index_lists_lost(f.idx));
    STM_ASSERT_OK(stm_snapshot_dead_list_count(f.idx, a, &n));
    STM_ASSERT_EQ(n, (size_t)1);
    sl_close(&f);

    f = sl_open("abortnode");
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(f.idx, 1, 1u, 5u,
                                                               12u, &go));
    stm_snapshot_index_abort(f.idx);
    STM_ASSERT_TRUE(stm_snapshot_index_lists_lost(f.idx));
    /* The tree that let go of it names it again. */
    STM_ASSERT_OK(stm_snapshot_bootstrap_dead_list_count(f.idx, a, &n));
    STM_ASSERT_EQ(n, (size_t)0);
    sl_close(&f);
}

/* A mount hears of every node the entries name, however many batches that takes, and
 * of none that is data. */
STM_TEST(snap_every_node_of_the_lists_is_marked) {
    enum { NODES = 150 };
    sl_fix f = sl_open("marks");
    uint64_t a = 0, b = 0;
    bool go = false;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 2, "b", 0, 0, NULL, 10u, &b));
    for (uint32_t k = 1; k <= NODES; k++) {
        STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(
            f.idx, 1u + k % 2u, 1000u + k, 5u, 11u + k % 7u, &go));
        STM_ASSERT_FALSE(go);
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, 5000u + k, 5u, 12u,
                                                         &go));
        STM_ASSERT_FALSE(go);
    }
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
    size_t named = 0;
    for (size_t i = 0; i < l.n; i++) named += l.v[i] > 1000u && l.v[i] <= 1000u + NODES;
    STM_ASSERT_EQ(l.n, (size_t)NODES);          /* nothing is written yet */
    STM_ASSERT_EQ(named, (size_t)NODES);
    for (uint32_t k = 1; k <= NODES; k++) STM_ASSERT_TRUE(t_has(l.v, l.n, 1000u + k));
    sl_close(&f);
}

/* One read the device failed is no damage: the second one has the node, and nobody is
 * told. */
STM_TEST(snap_a_read_the_device_failed_takes_nothing_from_the_lists) {
    enum { BLOCKS = 3000 };
    unsigned fired = 0;
    for (int what = 0; what < 3; what++) {      /* a rollback's look, a delete, a drop */
        for (int64_t nth = 1;; nth++) {
            sl_fix f = sl_open("eio");
            uint64_t a = 0, e = 0, freed = 0;
            bool go = false;
            stm_tree_image_root root;
            stm_snapshot_lists_stats st;
            t_given g = { 0 };
            STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
            for (uint32_t k = 1; k <= BLOCKS; k++)
                STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
                    f.idx, 1, k, 5u, 11u + (uint64_t)k * 10u / BLOCKS, &go));
            STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
            stm_snapshot_index_close(f.idx);
            f.idx = spp_index(f.d, f.b);
            STM_ASSERT_OK(stm_snapshot_index_load(f.idx, &root));
            if (what == 1) STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
            const uint32_t was = stm_bdev_inject_read_fired_count(f.d);
            stm_bdev_inject_read_fail_after(f.d, nth);
            stm_status s = STM_OK;
            if (what == 0)
                s = stm_snapshot_rollback_measure(f.idx, a, &e);
            else if (what == 1)
                for (unsigned i = 0; i < 100u && s == STM_OK; i++)
                    s = stm_snapshot_collect(f.idx, 500u, &T_GIVEN_OPS, &g, &freed);
            else
                s = stm_snapshot_index_overwrite_block(f.idx, 1, BLOCKS + 1u, 5u, 15u, &go);
            const bool hit = stm_bdev_inject_read_fired_count(f.d) != was;
            stm_bdev_inject_read_fail_after(f.d, 0);
            fired += hit;
            STM_ASSERT_OK(s);
            stm_snapshot_index_lists_stats(f.idx, &st);
            STM_ASSERT_TRUE(st.unread == 0u && st.retained_blocks == 0u &&
                            st.failed == 0u);
            STM_ASSERT_TRUE(stm_snapshot_index_owes(f.idx) == (st.deleting != 0u));
            const uint32_t put = what == 2;
            if (what == 1) {
                t_snap_collect_all(f.idx, &g);
            } else {
                STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
                STM_ASSERT_EQ(e, (uint64_t)BLOCKS + put);
                STM_ASSERT_OK(t_snap_delete(f.idx, a, &g));
            }
            STM_ASSERT_EQ(g.n_blocks, (size_t)BLOCKS + put);
            stm_snapshot_index_lists_stats(f.idx, &st);
            STM_ASSERT_EQ(st.unread, 0u);
            t_given_free(&g);
            sl_close(&f);
            if (!hit) break;
        }
    }
    stm_test_info("%u reads failed, one at a time", fired);
    STM_ASSERT_TRUE(fired >= 10u);
}

/* Whoever takes an entry has just read it: one that is not there is damage. */
STM_TEST(snap_dead_tree_gives_only_what_it_has) {
    spp_make_tmp("take");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_dead_tree t = {0};
    stm_dead_tree_place(&t, b, d, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID));
    const stm_dead_entry one = { .kind = STM_DEAD_BLOCK, .dataset_id = 1, .died = 9u,
                                 .born = 3u, .paddr = 77u, .count = 1u };
    stm_dead_entry other = one;
    other.born = 4u;
    STM_ASSERT_ERR(stm_dead_tree_take(&t, &one), STM_ECORRUPT);
    STM_ASSERT_OK(stm_dead_tree_put(&t, &one));
    STM_ASSERT_ERR(stm_dead_tree_take(&t, &other), STM_ECORRUPT);
    STM_ASSERT_OK(stm_dead_tree_take(&t, &one));
    STM_ASSERT_ERR(stm_dead_tree_take(&t, &one), STM_ECORRUPT);
    stm_dead_tree_close(&t);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

static size_t dt_forged_key(uint8_t *k, const stm_dead_entry *e)
{
    k[0] = e->kind;
    stm_tree_image_key_put(k + 1, e->dataset_id, 8);
    stm_tree_image_key_put(k + 9, e->died, 8);
    stm_tree_image_key_put(k + 17, e->born, 8);
    if (e->kind == STM_DEAD_COLD) {
        memcpy(k + 25, e->hash, sizeof e->hash);
        return 25u + sizeof e->hash;
    }
    stm_tree_image_key_put(k + 25, e->paddr, 8);
    return 33u;
}

/* What no drop can have made is damage, in a node that reads well: it ends a reading,
 * is passed over by one, or goes out of the tree alone. */
STM_TEST(snap_dead_tree_refuses_an_entry_that_cannot_be) {
    enum { BLOCK = STM_DEAD_BLOCK, NODE = STM_DEAD_NODE, COLD = STM_DEAD_COLD };
    static const struct { stm_dead_entry e; stm_status want; } leg[] = {
        { { .kind = BLOCK, .dataset_id = 1, .died = 9, .born = 3, .paddr = 7 }, STM_OK },
        { { .kind = NODE,  .dataset_id = 1, .died = 9, .born = 3, .paddr = 7 }, STM_OK },
        { { .kind = COLD,  .dataset_id = 1, .died = 9, .born = 3, .hash = { 7 },
            .count = 2 }, STM_OK },
        { { .kind = BLOCK, .dataset_id = 1, .died = 9, .born = 9, .paddr = 7 },
          STM_ECORRUPT },
        { { .kind = BLOCK, .dataset_id = 0, .died = 9, .born = 3, .paddr = 7 },
          STM_ECORRUPT },
        { { .kind = BLOCK, .dataset_id = 1, .died = 9, .born = 3, .paddr = 0 },
          STM_ECORRUPT },
        { { .kind = NODE,  .dataset_id = 1, .died = 9, .born = 3,
            .paddr = UINT64_C(1) << 48 }, STM_ECORRUPT },
        { { .kind = COLD,  .dataset_id = 1, .died = 9, .born = 3, .hash = { 7 },
            .count = 0 }, STM_ECORRUPT },
        { { .kind = COLD,  .dataset_id = 1, .died = 9, .born = 3, .count = 2 },
          STM_ECORRUPT },
        { { .kind = COLD + 1, .dataset_id = 1, .died = 9, .born = 3, .paddr = 7 },
          STM_ECORRUPT },
    };
    STM_ASSERT_EQ(stm_paddr_device(UINT64_C(1) << 48), 1u);
    for (size_t i = 0; i < sizeof leg / sizeof leg[0]; i++) {
        spp_make_tmp("forged");
        stm_bdev *d = NULL; stm_bootstrap *b = NULL;
        spp_open_fresh(&d, &b);
        stm_dead_tree t = {0};
        stm_dead_tree_place(&t, b, d, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID));
        const stm_dead_entry one = { .kind = BLOCK, .dataset_id = 5, .died = 9u,
                                     .born = 3u, .paddr = 77u, .count = 1u };
        STM_ASSERT_OK(stm_dead_tree_put(&t, &one));         /* its engine is there */
        const stm_dead_entry *e = &leg[i].e;
        uint8_t k[STM_DEAD_KEY_MAX];
        const size_t klen = dt_forged_key(k, e);
        const le64 count = stm_store_le64(e->count);
        STM_ASSERT_OK(stm_btree_engine_insert(t.eng, k, klen,
                                              e->kind == COLD ? count.v : NULL,
                                              e->kind == COLD ? sizeof count : 0));
        const stm_dead_range r = { .kind = e->kind, .dataset_id = e->dataset_id,
                                   .died_lo = 1u, .died_hi = 100u };
        for (int how = STM_DEAD_STOP; how <= STM_DEAD_CUT; how++) {
            stm_dead_place at;
            stm_dead_place_first(&r, &at);
            uint64_t seeks = 4u, passed = 0;
            stm_dead_entry got[4];
            size_t n = 9;
            const bool good = leg[i].want == STM_OK;
            STM_ASSERT_EQ(stm_dead_tree_read(&t, &r, &at, &seeks, (stm_dead_damage)how,
                                             &passed, got, 4u, &n),
                          how == STM_DEAD_STOP ? leg[i].want : STM_OK);
            STM_ASSERT_EQ(n, good ? 1u : 0u);
            STM_ASSERT_EQ(passed, !good && how == STM_DEAD_PASS ? 1u : 0u);
            STM_ASSERT_EQ(t.damaged, !good && how >= STM_DEAD_STRIKE ? 1u : 0u);
            /* Passed over it is the next mend's; struck out it is nobody's. */
            STM_ASSERT_EQ(stm_dead_tree_broken(&t), !good && how == STM_DEAD_PASS);
            if (n == 1u)
                STM_ASSERT_TRUE(got[0].paddr == e->paddr && got[0].born == e->born &&
                                got[0].count == (e->kind == COLD ? e->count : 1u));
        }
        /* Its neighbour is there, it is not, and no node is noted for it. */
        bool found = true;
        void *v = NULL;
        size_t vlen = 0;
        STM_ASSERT_OK(stm_btree_engine_lookup(t.eng, k, klen, &found, &v, &vlen));
        free(v);
        STM_ASSERT_EQ(found, leg[i].want == STM_OK);
        STM_ASSERT_FALSE(stm_dead_tree_broken(&t));
        STM_ASSERT_OK(stm_dead_tree_take(&t, &one));
        stm_dead_tree_close(&t);
        stm_ebr_drain();
        stm_bootstrap_close(b);
        stm_bdev_close(d);
        unlink(spp_tmp_path);
    }
}

typedef struct { uint64_t v[256]; size_t n; } dt_nodes;

static int dt_node_cb(uint64_t paddr, void *ctx)
{
    dt_nodes *l = ctx;
    STM_ASSERT_TRUE(l->n < sizeof l->v / sizeof l->v[0]);
    l->v[l->n++] = paddr;
    return 0;
}

/* A batch that meets a damaged leaf when it is partly full: the ones before the leaf and
 * those behind it come once each, whether the leaf is passed over or goes. A step's
 * reading ends there, and the leaf is still in the tree. */
STM_TEST(snap_a_reading_past_damage_gives_each_entry_once) {
    enum { N = 2000, CAP = 64 };
    spp_make_tmp("once");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_dead_tree t = {0};
    stm_dead_tree_place(&t, b, d, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID));
    for (uint32_t k = 1; k <= N; k++) {
        const stm_dead_entry e = { .kind = STM_DEAD_BLOCK, .dataset_id = 1, .died = 9u,
                                   .born = 3u, .paddr = k, .count = 1u };
        STM_ASSERT_OK(stm_dead_tree_put(&t, &e));
    }
    stm_tree_image_root root;
    STM_ASSERT_OK(stm_dead_tree_flush(&t, 9u, &root));
    STM_ASSERT_OK(stm_dead_tree_finalize(&t, true));
    dt_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_dead_tree_walk_nodes(&t, dt_node_cb, &l));
    STM_ASSERT_TRUE(l.n >= 6u);
    sl_flip(l.v[3]);                                /* the root, and two leaves before */
    const stm_dead_range r = { .kind = STM_DEAD_BLOCK, .dataset_id = 1u, .died_lo = 1u,
                               .died_hi = 100u };
    size_t whole = 0;
    for (int how = STM_DEAD_STOP; how <= STM_DEAD_CUT; how++) {
        stm_dead_tree_load(&t, &root);
        stm_dead_place at;
        stm_dead_place_first(&r, &at);
        stm_dead_entry got[CAP];
        uint64_t last = 0, passed = 0;
        size_t total = 0, n = 0;
        stm_status s = STM_OK;
        while (s == STM_OK && !at.end) {
            uint64_t seeks = 4u;
            s = stm_dead_tree_read(&t, &r, &at, &seeks, (stm_dead_damage)how, &passed,
                                   got, CAP, &n);
            for (size_t i = 0; i < n; i++) {
                STM_ASSERT_TRUE(got[i].paddr > last);
                last = got[i].paddr;
            }
            total += n;
            STM_ASSERT_TRUE(total <= (size_t)N);
        }
        if (how == STM_DEAD_STOP || how == STM_DEAD_STRIKE) {
            STM_ASSERT_EQ(s, STM_ECORRUPT);
            STM_ASSERT_TRUE(n == 0u && total != 0u && t.damaged == 0u &&
                            stm_dead_tree_broken(&t));
            continue;
        }
        STM_ASSERT_OK(s);
        STM_ASSERT_TRUE(last == (uint64_t)N && total < (size_t)N && total > (size_t)N / 2u);
        STM_ASSERT_EQ(passed, how == STM_DEAD_PASS ? 1u : 0u);
        STM_ASSERT_EQ(t.damaged, how == STM_DEAD_CUT ? 1u : 0u);
        if (how == STM_DEAD_PASS) whole = total;
        else                      STM_ASSERT_EQ(total, whole);
    }
    stm_dead_tree_close(&t);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* Every block on a list is given once, with its dataset and both generations, however many batches
 * that takes, and no node or chunk is. An answer ends it. What a damaged node had is passed over;
 * a device that is away ends it, for the entries are there. */
enum { SL_BLOCKS = 20000 };
typedef struct {
    uint8_t   seen[SL_BLOCKS + 1];
    size_t    n, end;           /* the call that ends it, 0 for none */
    stm_bdev *leaves;           /* this device answers no read from the 500th on */
    const stm_dead_tree *tree;  /* how many of its leaves are in memory is noted */
    size_t    held;
} sl_blocks;

static size_t sl_leaves_held(const eng_node *n)
{
    if (!n) return 0;
    if (n->is_leaf) return 1u;
    size_t k = 0;
    for (uint32_t i = 0; i <= n->n_pivots; i++) k += sl_leaves_held(n->children[i].mem);
    return k;
}

static stm_status sl_block_cb(void *ctx, uint64_t ds, uint64_t paddr, uint64_t born, uint64_t died)
{
    sl_blocks *l = ctx;
    const uint64_t k = paddr - 5000u;
    STM_ASSERT_TRUE(k >= 1u && k <= (uint64_t)SL_BLOCKS && l->seen[k]++ == 0u);
    STM_ASSERT_TRUE(ds == 1u + k % 2u && born == 1u + k % 9u && died == 11u + k % 7u);
    if (l->leaves && l->n == 499u) stm_bdev_inject_read_range(l->leaves, 0, UINT64_MAX, -1, STM_EIO);
    if (l->tree) {
        const size_t held = sl_leaves_held(l->tree->eng->root);
        if (held > l->held) l->held = held;
    }
    return ++l->n == l->end ? STM_EBUSY : STM_OK;
}

STM_TEST(snap_each_block_of_the_lists_is_given_once) {
    enum { BLOCKS = SL_BLOCKS };
    static sl_blocks l;
    sl_fix f = sl_open("eachblock");
    uint64_t a = 0, b = 0;
    bool go = false;
    memset(&l, 0, sizeof l);
    STM_ASSERT_ERR(stm_snapshot_index_each_block(NULL, sl_block_cb, &l), STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_index_each_block(f.idx, NULL, &l), STM_EINVAL);
    STM_ASSERT_OK(stm_snapshot_index_each_block(f.idx, sl_block_cb, &l));
    STM_ASSERT_EQ(l.n, (size_t)0);
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 2, "b", 0, 0, NULL, 10u, &b));
    for (uint32_t k = 1; k <= BLOCKS; k++) {
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1u + k % 2u, 5000u + k,
                                                         1u + k % 9u, 11u + k % 7u, &go));
        STM_ASSERT_FALSE(go);
        if (k % 10u != 0) continue;
        uint8_t hash[STM_SNAP_HASH_LEN] = { (uint8_t)k, (uint8_t)(k >> 8), 1u };
        STM_ASSERT_OK(stm_snapshot_index_overwrite_bootstrap_block(f.idx, 1, 100u + k, 5u, 12u, &go));
        STM_ASSERT_FALSE(go);
        STM_ASSERT_OK(stm_snapshot_index_overwrite_cold_block(f.idx, 1, hash, 5u, 12u, &go));
        STM_ASSERT_FALSE(go);
    }
    STM_ASSERT_OK(stm_snapshot_index_each_block(f.idx, sl_block_cb, &l));
    STM_ASSERT_EQ(l.n, (size_t)BLOCKS);
    memset(&l, 0, sizeof l);
    l.end = 100u;
    STM_ASSERT_ERR(stm_snapshot_index_each_block(f.idx, sl_block_cb, &l), STM_EBUSY);
    STM_ASSERT_EQ(l.n, (size_t)100);

    stm_tree_image_root root;
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    dt_nodes nodes = { .n = 0 };
    STM_ASSERT_OK(stm_dead_tree_walk_nodes(stm_snapshot_dead_tree_for_test(f.idx), dt_node_cb, &nodes));
    STM_ASSERT_TRUE(nodes.n >= 8u);
    for (int away = 1; away >= 0; away--) {
        stm_snapshot_index_close(f.idx);
        f.idx = spp_index(f.d, f.b);
        STM_ASSERT_OK(stm_snapshot_index_load(f.idx, &root));
        memset(&l, 0, sizeof l);
        if (away == 1) l.leaves = f.d;
        else           sl_hurt(&f, nodes.v[nodes.n / 2u], false, true);
        const stm_status s = stm_snapshot_index_each_block(f.idx, sl_block_cb, &l);
        if (away == 1) stm_bdev_inject_read_range_clear(f.d);
        else           sl_hurt(&f, nodes.v[nodes.n / 2u], false, false);
        STM_ASSERT_EQ(s, away == 1 ? STM_EIO : STM_OK);
        STM_ASSERT_TRUE(l.n < (size_t)BLOCKS && l.n >= (away == 1 ? 500u : (size_t)BLOCKS / 2u));
    }
    /* The walk holds a part of the leaves at a time, and none behind it. */
    stm_snapshot_index_close(f.idx);
    f.idx = spp_index(f.d, f.b);
    STM_ASSERT_OK(stm_snapshot_index_load(f.idx, &root));
    memset(&l, 0, sizeof l);
    l.tree = stm_snapshot_dead_tree_for_test(f.idx);
    STM_ASSERT_OK(stm_snapshot_index_each_block(f.idx, sl_block_cb, &l));
    STM_ASSERT_EQ(l.n, (size_t)BLOCKS);
    STM_ASSERT_TRUE(l.held > 1u && l.held < nodes.n / 2u);
    STM_ASSERT_EQ(sl_leaves_held(l.tree->eng->root), (size_t)0);
    sl_close(&f);
}

/* A value that cannot be under a key that can: the next entry there takes its place,
 * and it is counted as damage. */
STM_TEST(snap_dead_tree_puts_over_a_value_that_cannot_be) {
    spp_make_tmp("nonsense");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_dead_tree t = {0};
    stm_dead_tree_place(&t, b, d, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID));
    static const stm_dead_entry put[] = {
        { .kind = STM_DEAD_BLOCK, .dataset_id = 1, .died = 9, .born = 3, .paddr = 7,
          .count = 1 },
        { .kind = STM_DEAD_NODE,  .dataset_id = 1, .died = 9, .born = 3, .paddr = 7,
          .count = 1 },
        { .kind = STM_DEAD_COLD,  .dataset_id = 1, .died = 9, .born = 3, .hash = { 7 },
          .count = 2 },
    };
    const stm_dead_entry one = { .kind = STM_DEAD_BLOCK, .dataset_id = 5, .died = 9u,
                                 .born = 3u, .paddr = 77u, .count = 1u };
    STM_ASSERT_OK(stm_dead_tree_put(&t, &one));             /* its engine is there */
    for (size_t i = 0; i < sizeof put / sizeof put[0]; i++) {
        uint8_t k[STM_DEAD_KEY_MAX];
        const size_t klen = dt_forged_key(k, &put[i]);
        STM_ASSERT_OK(stm_btree_engine_insert(t.eng, k, klen, "not it", 6));
        const stm_dead_range r = { .kind = put[i].kind, .dataset_id = 1u,
                                   .died_lo = 1u, .died_hi = 100u };
        stm_dead_place at;
        stm_dead_place_first(&r, &at);
        uint64_t seeks = 4u, passed = 0, cut = 9u, again = 9u;
        stm_dead_entry got[4];
        size_t n = 9;
        STM_ASSERT_OK(stm_dead_tree_read(&t, &r, &at, &seeks, STM_DEAD_PASS, &passed,
                                         got, 4u, &n));
        STM_ASSERT_TRUE(n == 0u && passed == 1u && stm_dead_tree_broken(&t));
        STM_ASSERT_OK(stm_dead_tree_put(&t, &put[i]));
        STM_ASSERT_EQ(t.damaged, (uint64_t)i + 1u);
        /* The mend that was owed leaves the new one alone. */
        STM_ASSERT_FALSE(stm_dead_tree_broken(&t));
        STM_ASSERT_OK(stm_dead_tree_mend(&t, 9u, &cut, &again));
        STM_ASSERT_TRUE(cut == 0u && again == 0u);
        stm_dead_place_first(&r, &at);
        seeks = 4u;
        STM_ASSERT_OK(stm_dead_tree_read(&t, &r, &at, &seeks, STM_DEAD_STOP, NULL, got,
                                         4u, &n));
        STM_ASSERT_TRUE(n == 1u && got[0].count == put[i].count);
        /* And one that can be is no nonsense: a second owner, or two more. */
        STM_ASSERT_EQ(stm_dead_tree_put(&t, &put[i]),
                      put[i].kind == STM_DEAD_COLD ? STM_OK : STM_EINVAL);
        STM_ASSERT_EQ(t.damaged, (uint64_t)i + 1u);
    }
    stm_dead_tree_close(&t);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* An entry that cannot be and stands where its key does not lead: nothing can strike it
 * out, and the reading that tried is told, each time. A mend only drops its note. */
STM_TEST(snap_dead_tree_owns_up_to_an_entry_it_cannot_reach) {
    spp_make_tmp("astray");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_dead_tree t = {0};
    stm_dead_tree_place(&t, b, d, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID));
    stm_dead_entry e = { .kind = STM_DEAD_BLOCK, .dataset_id = 1, .died = 9u, .born = 3u,
                         .count = 1u };
    for (e.paddr = 1u; e.paddr <= 3u; e.paddr++) STM_ASSERT_OK(stm_dead_tree_put(&t, &e));
    eng_node *leaf = t.eng->root;
    STM_ASSERT_TRUE(leaf != NULL && leaf->is_leaf && leaf->n_entries == 3u &&
                    leaf->entries[0].key_len == 33u);
    stm_tree_image_key_put(leaf->entries[0].key + 17, UINT64_MAX, 8);   /* its birth */
    const stm_dead_range r = { .kind = STM_DEAD_BLOCK, .dataset_id = 1u, .died_lo = 1u,
                               .died_hi = 100u };
    for (int how = STM_DEAD_STOP; how <= STM_DEAD_CUT; how++) {
        stm_dead_place at;
        stm_dead_place_first(&r, &at);
        uint64_t seeks = 1000u, passed = 0, cut = 9u, again = 9u;
        stm_dead_entry got[4];
        size_t n = 9;
        STM_ASSERT_EQ(stm_dead_tree_read(&t, &r, &at, &seeks, (stm_dead_damage)how,
                                         &passed, got, 4u, &n),
                      how == STM_DEAD_PASS ? STM_OK : STM_ECORRUPT);
        STM_ASSERT_EQ(n, how == STM_DEAD_PASS ? 2u : 0u);
        STM_ASSERT_TRUE(seeks >= 998u);
        STM_ASSERT_EQ(stm_dead_tree_broken(&t), how == STM_DEAD_PASS);
        STM_ASSERT_OK(stm_dead_tree_mend(&t, 9u, &cut, &again));
        STM_ASSERT_EQ(cut, how == STM_DEAD_PASS ? 1u : 0u);
        STM_ASSERT_FALSE(stm_dead_tree_broken(&t));
    }
    STM_ASSERT_EQ(t.damaged, 0u);
    stm_dead_tree_close(&t);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* The same under a step, which gets nowhere and says so, and under a rollback, which
 * ends. */
STM_TEST(snap_an_entry_that_cannot_be_reached_ends_what_meets_it) {
    sl_fix f = sl_open("astray2");
    uint64_t a = 0, freed = 9u;
    stm_snapshot_lists_stats st;
    t_given g = { 0 };
    bool go = false;
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint64_t k = 1; k <= 3u; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, k, 5u, 12u, &go));
    eng_node *leaf = stm_snapshot_dead_tree_for_test(f.idx)->eng->root;
    STM_ASSERT_TRUE(leaf != NULL && leaf->is_leaf && leaf->n_entries == 3u);
    stm_tree_image_key_put(leaf->entries[0].key + 17, UINT64_MAX, 8);   /* its birth */
    STM_ASSERT_ERR(stm_snapshot_rollback_lists(f.idx, a, &T_GIVEN_OPS, &g), STM_ECORRUPT);
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
    /* The first step still gets past the nodes, of which there are none. */
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_EQ(freed, 0u);
    for (uint64_t i = 1; i <= 3u; i++) {
        STM_ASSERT_ERR(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed),
                       STM_ECORRUPT);
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(freed == 0u && st.failed == i && st.deleting == 1u &&
                        st.unread == 0u);
    }
    STM_ASSERT_EQ(t_given_n(&g), 0u);
    sl_close(&f);
}

/* Entries that cannot be, in nodes that read: nobody knows what they meant, so the mount
 * that meets them sweeps nothing and owes their end. The next step strikes them out,
 * as many as were noted, and once they are gone a mount reads the lists whole. */
STM_TEST(snap_an_entry_that_cannot_be_costs_a_mount_its_sweep) {
    enum { MANY = 70, NOTED = 64 };
    for (int leg = 0; leg < 3; leg++) {
        const uint32_t forged = leg == 2 ? (uint32_t)MANY : 1u;
        const uint8_t  kind   = leg == 1 ? STM_DEAD_BLOCK : STM_DEAD_NODE;
        sl_fix f = sl_open("forged2");
        uint64_t a = 0, e = 0, views = 0, freed = 9u;
        stm_tree_image_root root;
        stm_tree_image_size size;
        stm_snapshot_lists_stats st;
        sl_nodes l = { .n = 0 };
        t_given g = { 0 };
        STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
        for (uint32_t k = 1; k <= 20u; k++)
            STM_ASSERT_FALSE(sl_drop3(f.idx, 1u, k, 5u, 12u));
        for (uint32_t k = 0; k < forged; k++) {
            const stm_dead_entry bad = { .kind = kind, .dataset_id = 1, .died = 12u,
                                         .born = 5u, .paddr = (UINT64_C(1) << 48) + k };
            uint8_t key[STM_DEAD_KEY_MAX];
            const size_t klen = dt_forged_key(key, &bad);
            /* Past the first an address can be; a value is what no node has. */
            STM_ASSERT_OK(stm_btree_engine_insert(
                stm_snapshot_dead_tree_for_test(f.idx)->eng, key, klen, "x", 1));
        }
        STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
        unsigned mounts = 0;
        for (uint32_t left = forged; left != 0u; mounts++) {
            const uint32_t noted = left < (uint32_t)NOTED ? left : (uint32_t)NOTED;
            STM_ASSERT_OK(sl_again(&f, &root));
            STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
            for (int again = 0; again < 2; again++) {
                l.n = 0;
                const stm_status s = stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb,
                                                                       &l);
                STM_ASSERT_EQ(s, kind == STM_DEAD_NODE ? STM_ECORRUPT : STM_OK);
                STM_ASSERT_TRUE(l.n >= 20u);
                STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
                STM_ASSERT_EQ(e, 60u + left);           /* and what it passes over */
            }
            STM_ASSERT_TRUE(stm_snapshot_index_owes(f.idx));
            STM_ASSERT_OK(stm_snapshot_index_measure(f.idx, &size, &views));
            STM_ASSERT_EQ(views, 2u);
            STM_ASSERT_OK(stm_snapshot_collect(f.idx, 4096u, &T_GIVEN_OPS, &g, &freed));
            stm_snapshot_index_lists_stats(f.idx, &st);
            STM_ASSERT_TRUE(freed == 0u && st.unread == noted && st.failed == 0u);
            STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
            left -= noted;
            STM_ASSERT_OK(spp_commit_root(f.idx, 91u + mounts, &root));
        }
        STM_ASSERT_EQ(mounts, leg == 2 ? 2u : 1u);
        STM_ASSERT_OK(sl_again(&f, &root));
        l.n = 0;
        STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
        STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
        STM_ASSERT_OK(t_snap_delete(f.idx, a, &g));
        STM_ASSERT_TRUE(g.n_blocks == 20u && g.n_nodes == 20u && g.n_chunks == 20u);
        t_given_free(&g);
        sl_close(&f);
    }
}

/* A mend takes out no more than it is asked for, bad entries first and then damaged
 * nodes, and those only after a commit; it is owed until it is through. One mount finds
 * both. A note of an entry that is gone by then is no error of the step, however many
 * there are. */
STM_TEST(snap_dead_tree_mends_as_much_as_it_is_asked) {
    enum { BLOCKS = 3000, FORGED = 3 };
    sl_fix f = sl_open("mends");
    uint64_t a = 0;
    bool go = false;
    stm_tree_image_root root;
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= BLOCKS; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, k, 5u, 11u, &go));
    uint8_t key[FORGED][STM_DEAD_KEY_MAX];
    size_t klen = 0;
    for (uint32_t k = 0; k < FORGED; k++) {
        const stm_dead_entry bad = { .kind = STM_DEAD_NODE, .dataset_id = 1, .died = 12u,
                                     .born = 5u, .paddr = k + 1u };
        klen = dt_forged_key(key[k], &bad);
        STM_ASSERT_OK(stm_btree_engine_insert(
            stm_snapshot_dead_tree_for_test(f.idx)->eng, key[k], klen, "x", 1));
    }
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    STM_ASSERT_ERR(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l), STM_ECORRUPT);
    STM_ASSERT_TRUE(l.n >= 6u);
    /* As it is; and with one entry gone behind the note of it. */
    for (int astray = 0; astray < 2; astray++) {
        STM_ASSERT_OK(sl_again(&f, &root));
        stm_dead_tree *t = stm_snapshot_dead_tree_for_test(f.idx);
        sl_hurt(&f, l.v[l.n - 1u], false, true);
        for (int once = 0; once < 2; once++) {      /* a second look notes none again */
            sl_nodes seen = { .n = 0 };
            STM_ASSERT_ERR(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &seen),
                           STM_ECORRUPT);
            STM_ASSERT_EQ(t->n_bad, (size_t)FORGED);
        }
        uint64_t cut = 9u, again = 9u;
        bool found = false;
        stm_tree_image_root next;
        if (astray) {
            STM_ASSERT_OK(stm_btree_engine_delete(t->eng, key[0], klen, &found));
            STM_ASSERT_TRUE(found);
        }
        static const uint64_t most[] = { 2u, 1u, 9u, 9u }, want[] = { 2u, 1u, 0u, 1u };
        for (size_t i = 0; i < 4u; i++) {
            STM_ASSERT_TRUE(stm_dead_tree_broken(t));
            if (i == 3u) STM_ASSERT_OK(spp_commit_root(f.idx, 91u, &next));
            STM_ASSERT_OK(stm_dead_tree_mend(t, most[i], &cut, &again));
            STM_ASSERT_TRUE(cut == want[i] && again == 0u);
        }
        STM_ASSERT_FALSE(stm_dead_tree_broken(t));
        STM_ASSERT_EQ(t->damaged, (uint64_t)FORGED + (astray ? 0u : 1u));
        STM_ASSERT_EQ(t->again, 0u);
        sl_hurt(&f, l.v[l.n - 1u], false, false);
    }
    sl_close(&f);
}

/* A device that answers no read from the `from`th on, and what was asked of it. */
typedef struct { stm_bdev *d; unsigned seen, from, drops; uint64_t but; } sl_outage;

static void sl_outage_fn(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    sl_outage *o = ctx;
    (void)offset;
    if (is_write) return;
    if (len == 0u) { o->drops++; return; }
    if (o->seen++ != o->from) return;
    /* All of it, or all but the one block a cache below still answers. */
    if (o->but != 0u)
        stm_bdev_inject_read_range(o->d, 0, o->but, -1, STM_EIO);
    stm_bdev_inject_read_range(o->d, o->but != 0u ? o->but + 4096u : 0u, UINT64_MAX, -1,
                               STM_EIO);
}

/* What `leg` reads of the lists, under an outage from read `from` on: a mount's walk, a
 * rollback's count, a step. */
static stm_status sl_under_outage(sl_fix *f, int leg, uint64_t a, unsigned from,
                                  t_given *g, sl_outage *o)
{
    sl_nodes l = { .n = 0 };
    uint64_t e = 0;
    const stm_bdev_io_observer ob = { .fn = sl_outage_fn, .ctx = o };
    *o = (sl_outage){ .d = f->d, .from = from, .but = o->but };
    stm_bdev_set_io_observer_for_test(f->d, &ob);
    const stm_status s =
        leg == 0 ? stm_snapshot_index_reconcile_mark(f->idx, sl_node_cb, &l)
      : leg == 1 ? stm_snapshot_rollback_measure(f->idx, a, &e)
                 : stm_snapshot_collect(f->idx, 100000u, &T_GIVEN_OPS, g, NULL);
    stm_bdev_set_io_observer_for_test(f->d, NULL);
    stm_bdev_inject_read_range_clear(f->d);
    return s;
}

/* A device that is away is not a tree that is damaged. Wherever an outage begins, who
 * reads the lists gets its error and notes nothing; once the device answers again every
 * entry is there. A node that is bad by itself is read twice, and the second time not
 * from the page cache. */
STM_TEST(snap_an_outage_is_no_damage) {
    enum { BLOCKS = 3000 };
    sl_fix f = sl_open("outage");
    uint64_t a = 0, e = 0;
    bool go = false;
    stm_tree_image_root root;
    stm_snapshot_lists_stats st;
    sl_outage o = { 0 };
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= BLOCKS; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
            f.idx, 1, k, 5u, 11u + (uint64_t)k * 10u / BLOCKS, &go));
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    for (int leg = 0; leg < 3; leg++) {
        t_given g = { 0 };
        STM_ASSERT_OK(sl_again(&f, &root));
        if (leg == 2) STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
        STM_ASSERT_OK(sl_under_outage(&f, leg, a, UINT32_MAX, &g, &o));
        t_given_free(&g);
        const unsigned reads = o.seen;
        stm_test_info("leg %d: %u reads", leg, reads);
        STM_ASSERT_TRUE(reads >= 6u && o.drops == 0u);
        for (unsigned from = 0; from < reads; from++) {
            STM_ASSERT_OK(sl_again(&f, &root));
            if (leg == 2) STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
            const stm_status s = sl_under_outage(&f, leg, a, from, &g, &o);
            /* A step that got somewhere is one that went on. */
            if (leg != 2 || g.n_blocks == 0u) STM_ASSERT_ERR(s, STM_EIO);
            STM_ASSERT_TRUE(o.seen > from);
            if (leg != 2) {
                STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
                STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
                STM_ASSERT_EQ(e, (uint64_t)BLOCKS);
                STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
            }
            t_snap_collect_all(f.idx, &g);
            STM_ASSERT_EQ(g.n_blocks, (size_t)BLOCKS);
            stm_snapshot_index_lists_stats(f.idx, &st);
            STM_ASSERT_EQ(st.unread, 0u);
            t_given_free(&g);
        }
    }
    STM_ASSERT_OK(sl_again(&f, &root));
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
    STM_ASSERT_TRUE(l.n >= 6u);
    uint64_t label[STM_LABELS_PER_DEVICE], at = 0;
    STM_ASSERT_OK(stm_label_offsets(stm_bdev_layout_bytes(f.d), label));
    /* The bytes, the sector, the sector and every label but one, and every label. */
    for (int leg = 0; leg < 4; leg++) {
        const bool sector = leg != 0, away = leg == 3;
        STM_ASSERT_OK(sl_again(&f, &root));
        sl_hurt(&f, l.v[l.n - 1u], sector, true);
        for (unsigned i = 0; leg >= 2 && i < STM_LABELS_PER_DEVICE - (away ? 0u : 1u); i++) {
            STM_ASSERT_OK(stm_ub_slot_offset(label[i], STM_UB_MIRROR_SLOT, &at));
            stm_bdev_inject_read_range(f.d, at, at + 1u, -1, STM_EIO);
        }
        t_given g = { 0 };
        /* sl_under_outage clears what sl_hurt armed only once it is through. */
        STM_ASSERT_ERR(sl_under_outage(&f, 0, a, UINT32_MAX, &g, &o),
                       away ? STM_EIO : STM_ECORRUPT);
        STM_ASSERT_EQ(stm_snapshot_index_owes(f.idx), !away);
        STM_ASSERT_EQ(o.drops, away ? 1u : 2u);
        sl_hurt(&f, l.v[l.n - 1u], sector, false);
    }
    sl_close(&f);
}

/* The same where a cache below the device still answers for the label (a guest's disk
 * with cache=writeback, or macOS): now the outage does look like damage, and every node
 * that is come to is noted. Nothing goes for it all the same: the commit after says the
 * device is back, and then each of them reads. */
STM_TEST(snap_an_outage_a_cache_hides_costs_no_entry) {
    enum { BLOCKS = 3000 };
    sl_fix f = sl_open("hidden");
    uint64_t a = 0, e = 0;
    bool go = false;
    stm_tree_image_root root, next;
    stm_snapshot_lists_stats st;
    sl_outage o = { 0 };
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= BLOCKS; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
            f.idx, 1, k, 5u, 11u + (uint64_t)k * 10u / BLOCKS, &go));
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    uint64_t label[STM_LABELS_PER_DEVICE], but = 0;
    STM_ASSERT_OK(stm_label_offsets(stm_bdev_layout_bytes(f.d), label));
    STM_ASSERT_OK(stm_ub_slot_offset(label[0], STM_UB_MIRROR_SLOT, &but));
    STM_ASSERT_TRUE(but != 0u);
    unsigned noted = 0;
    for (int leg = 0; leg < 3; leg++) {
        t_given g = { 0 };
        o.but = 0u;
        STM_ASSERT_OK(sl_again(&f, &root));
        if (leg == 2) STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
        STM_ASSERT_OK(sl_under_outage(&f, leg, a, UINT32_MAX, &g, &o));
        t_given_free(&g);
        const unsigned reads = o.seen;
        for (unsigned from = 0; from < reads; from++) {
            o.but = but;
            STM_ASSERT_OK(sl_again(&f, &root));
            if (leg == 2) STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
            const stm_status s = sl_under_outage(&f, leg, a, from, &g, &o);
            /* A step that got somewhere is one that went on, a count passes over it. */
            if (leg == 0 || (leg == 2 && g.n_blocks == 0u)) STM_ASSERT_ERR(s, STM_ECORRUPT);
            STM_ASSERT_TRUE(o.seen > from && stm_snapshot_index_owes(f.idx));
            noted++;
            STM_ASSERT_OK(spp_commit_root(f.idx, 91u, &next));
            if (leg != 2) {
                (void)sl_settle(&f, 100u, &g);
                STM_ASSERT_EQ(t_given_n(&g), 0u);
                STM_ASSERT_OK(stm_snapshot_rollback_measure(f.idx, a, &e));
                STM_ASSERT_EQ(e, (uint64_t)BLOCKS);
                STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
            }
            (void)sl_settle(&f, 200u, &g);
            STM_ASSERT_EQ(g.n_blocks, (size_t)BLOCKS);
            stm_snapshot_index_lists_stats(f.idx, &st);
            STM_ASSERT_TRUE(st.unread == 0u && st.again != 0u && st.retained_blocks == 0u);
            t_given_free(&g);
        }
    }
    stm_test_info("%u outages", noted);
    sl_close(&f);
}

static int sl_entries_cb(uint64_t paddr, void *ctx)
{
    sl_node_cb(ctx, paddr, STM_BOOTSTRAP_NODE_BLOCKS);
    return 0;
}

/* The nodes of the entries' tree: its root, then its leaves in order. */
static sl_nodes sl_entries_nodes(sl_fix *f)
{
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_btree_engine_walk_paddrs(
        stm_snapshot_dead_tree_for_test(f->idx)->eng, sl_entries_cb, &l));
    stm_btree_engine_debt d;
    STM_ASSERT_OK(stm_dead_tree_debt(stm_snapshot_dead_tree_for_test(f->idx), &d));
    STM_ASSERT_TRUE(l.n <= STM_BDEV_INJECT_READ_RANGES && d.leaves + 1u == l.n);
    return l;
}

static void sl_all_away(sl_fix *f, const sl_nodes *l)
{
    for (size_t k = 0; k < l->n; k++) {
        const uint64_t at = stm_paddr_offset(l->v[k]) * 4096u;
        stm_bdev_inject_read_range(f->d, at, at + 1u, -1, STM_EIO);
    }
}

/* Every node of the lists is away while a rollback to `snap` is measured, which reads
 * all that died since. How many nodes that noted. */
static uint64_t sl_away(sl_fix *f, const sl_nodes *l, uint64_t snap)
{
    sl_all_away(f, l);
    uint64_t since = 0;
    uint64_t entries = 0;
    (void)stm_snapshot_rollback_measure(f->idx, snap, &entries);
    stm_bdev_inject_read_range_clear(f->d);
    (void)stm_btree_engine_left_out(stm_snapshot_dead_tree_for_test(f->idx)->eng, &since);
    return since;
}

/* A device that comes and goes: a step finds nodes that read after all, and the reading
 * after it fails again. The first such step is one that went on, the second in a row is
 * none, so that who waits for room is told. Nothing is given up for it, and once the
 * device stays every entry comes back. */
STM_TEST(snap_a_device_that_comes_and_goes_keeps_nobody) {
    enum { BLOCKS = 3000 };
    sl_fix f = sl_open("flaps");
    uint64_t a = 0, freed = 9u, gen = 91u;
    bool go = false;
    stm_tree_image_root root, next;
    stm_snapshot_lists_stats st;
    t_given g = { 0 };
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= BLOCKS; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, k, 5u, 11u, &go));
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
    STM_ASSERT_TRUE(l.n >= 6u && l.n <= STM_BDEV_INJECT_READ_RANGES);
    STM_ASSERT_OK(sl_again(&f, &root));
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
    for (unsigned i = 0; i < 2u; i++) {
        const uint64_t had = i;
        sl_all_away(&f, &l);
        const stm_status s = stm_snapshot_collect(f.idx, 100000u, &T_GIVEN_OPS, &g,
                                                  &freed);
        /* The very first gets past the nodes, of which there are none. */
        if (i != 0u) STM_ASSERT_ERR(s, STM_ECORRUPT);
        stm_bdev_inject_read_range_clear(f.d);
        STM_ASSERT_TRUE(freed == 0u && stm_snapshot_index_owes(f.idx));
        STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
        stm_snapshot_index_lists_stats(f.idx, &st);
        const uint64_t failed = st.failed;
        STM_ASSERT_EQ(stm_snapshot_collect(f.idx, 100000u, &T_GIVEN_OPS, &g, &freed),
                      i == 0u ? STM_OK : STM_EAGAIN);
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(freed == 0u && st.unread == 0u && st.again > had &&
                        st.failed == failed + i);
        STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    }
    (void)sl_settle(&f, gen, &g);
    STM_ASSERT_EQ(g.n_blocks, (size_t)BLOCKS);
    t_given_free(&g);
    sl_close(&f);
}

/* What is told is one such step after the other with nothing between: not where entries
 * came back in the meantime, nor where the second took a node out as well, for then the
 * pool did go on. Where it takes several steps to look at what the second noted, each of
 * them is told, not the last alone: an op would wait for ever for a device that is away
 * for every reading and there for every look. */
STM_TEST(snap_a_device_that_comes_and_goes_is_told_only_twice_in_a_row) {
    enum { BLOCKS = 3000 };
    for (int leg = 0; leg < 3; leg++) {
        sl_fix f = sl_open("flaps_apart");
        uint64_t a = 0, b = 0, freed = 9u, gen = 91u;
        bool go = false;
        stm_tree_image_root root, next;
        stm_snapshot_lists_stats st;
        t_given g = { 0 };
        STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
        STM_ASSERT_OK(stm_snapshot_create(f.idx, 2, "b", 0, 0, NULL, 10u, &b));
        for (uint32_t k = 1; k <= 2u * BLOCKS; k++)
            STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1u + k / (BLOCKS + 1u),
                                                             k, 5u, 11u, &go));
        STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
        const sl_nodes l = sl_entries_nodes(&f);
        STM_ASSERT_OK(sl_again(&f, &root));
        STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));

        /* The root alone, for nothing under it is known yet. */
        STM_ASSERT_EQ(sl_away(&f, &l, b), 1u);
        STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100000u, &T_GIVEN_OPS, &g, &freed));
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(freed == 0u && st.again == 1u && st.unread == 0u);
        STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));

        if (leg == 0) {
            STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
            STM_ASSERT_TRUE(freed != 0u);
            STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
        }
        const uint64_t noted = sl_away(&f, &l, b);
        STM_ASSERT_TRUE(noted >= 5u);
        if (leg == 1) sl_flip(l.v[l.n - 1u]);
        for (; leg == 2 && st.again < 1u + noted; stm_snapshot_index_lists_stats(f.idx, &st)) {
            STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
            STM_ASSERT_ERR(stm_snapshot_collect(f.idx, 16u, &T_GIVEN_OPS, &g, &freed),
                           STM_EAGAIN);
            STM_ASSERT_EQ(freed, 0u);
        }
        STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
        if (leg != 2)
            STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100000u, &T_GIVEN_OPS, &g, &freed));
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(freed == 0u && st.unread == (leg == 1 ? 1u : 0u));
        STM_ASSERT_EQ(st.again, 1u + noted - st.unread);
        STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
        (void)sl_settle(&f, gen, &g);
        STM_ASSERT_EQ(g.n_blocks, (size_t)BLOCKS);
        t_given_free(&g);
        sl_close(&f);
    }
}

/* In a pool of several devices the one of the lists may miss commit after commit. A step
 * that has nothing to look at for it is told, each time: an op that waits for room would
 * go round for ever. The commit that it takes is the end of that. */
STM_TEST(snap_a_find_whose_device_takes_no_commit_is_no_step) {
    sl_fix f = sl_open("untaken");
    uint64_t a = 0, freed = 9u, gen = 91u;
    bool go = false;
    stm_tree_image_root root, next;
    stm_snapshot_lists_stats st;
    t_given g = { 0 };
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= 1000u; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, k, 5u, 11u, &go));
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    const sl_nodes l = sl_entries_nodes(&f);
    STM_ASSERT_OK(sl_again(&f, &root));
    for (int found = 0; found < 2; found++) {
        /* What was found in this very epoch waits for its first commit as any does. */
        if (found) STM_ASSERT_EQ(sl_away(&f, &l, a), 1u);
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
        for (unsigned i = 0; i < 3u; i++) {
            STM_ASSERT_OK(stm_snapshot_index_flush(f.idx, gen++, &next));
            STM_ASSERT_OK(stm_snapshot_index_finalize(f.idx, false));
            STM_ASSERT_EQ(stm_snapshot_index_wants_commit(f.idx), found != 0);
            STM_ASSERT_EQ(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed),
                          found ? STM_EAGAIN : STM_OK);
        }
    }
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    stm_snapshot_index_lists_stats(f.idx, &st);
    STM_ASSERT_TRUE(st.again == 1u && st.unread == 0u);
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_FALSE(stm_snapshot_index_owes(f.idx));
    t_given_free(&g);
    sl_close(&f);
}

/* Past a damaged leaf a step looks for more among the next 4,096 entries, and no further:
 * a list may have millions. The leaf before the damaged one gives back what it has. */
STM_TEST(snap_a_step_looks_only_so_far_past_damage) {
    for (int leg = 0; leg < 2; leg++) {
        const uint32_t blocks = leg == 0 ? 3000u : 9000u;
        sl_fix f = sl_open("ahead");
        uint64_t a = 0, since = 9u, freed = 9u;
        bool go = false;
        stm_tree_image_root root;
        t_given g = { 0 };
        STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
        for (uint32_t k = 1; k <= blocks; k++)
            STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, k, 5u, 11u, &go));
        STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
        const sl_nodes l = sl_entries_nodes(&f);
        STM_ASSERT_TRUE(l.n >= 4u);
        sl_flip(l.v[2]);
        sl_flip(l.v[l.n - 1u]);
        STM_ASSERT_OK(sl_again(&f, &root));
        STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100000u, &T_GIVEN_OPS, &g, &freed));
        STM_ASSERT_TRUE(freed != 0u && freed < 1000u);
        (void)stm_btree_engine_left_out(stm_snapshot_dead_tree_for_test(f.idx)->eng, &since);
        STM_ASSERT_EQ(since, leg == 0 ? 2u : 1u);
        t_given_free(&g);
        sl_close(&f);
    }
}

/* A stock of nodes that read again is looked at a few at a time, and each such step went
 * on: the device is well, and who waits for room must not be told that it is not. Nothing
 * is given back before the commit after them, in no step and after no drop, for nobody
 * has counted what is under them. An affair that is over is not held against the next
 * snapshot that is deleted. */
STM_TEST(snap_what_reads_again_is_gone_on_with_after_a_commit) {
    enum { BLOCKS = 9000 };
    sl_fix f = sl_open("stock");
    uint64_t a = 0, b = 0, freed = 9u, gen = 91u;
    bool go = false;
    stm_tree_image_root root, next;
    stm_snapshot_lists_stats st;
    t_given g = { 0 };
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "a", 0, 0, NULL, 10u, &a));
    for (uint32_t k = 1; k <= BLOCKS; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, k, 5u, 11u, &go));
    STM_ASSERT_OK(spp_commit_root(f.idx, 90u, &root));
    sl_nodes l = { .n = 0 };
    STM_ASSERT_OK(stm_snapshot_index_reconcile_mark(f.idx, sl_node_cb, &l));
    STM_ASSERT_TRUE(l.n >= 12u && l.n <= STM_BDEV_INJECT_READ_RANGES);
    STM_ASSERT_OK(sl_again(&f, &root));

    /* With nothing owed: the root alone, for nothing under it is known then. */
    STM_ASSERT_EQ(sl_away(&f, &l, a), 1u);
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100000u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    stm_snapshot_index_lists_stats(f.idx, &st);
    STM_ASSERT_TRUE(st.again == 1u && !stm_snapshot_index_owes(f.idx));

    const uint64_t noted = sl_away(&f, &l, a);
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, a));
    STM_ASSERT_TRUE(noted >= 5u);
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    unsigned steps = 0;
    for (; st.again < 1u + noted; steps++) {
        const uint64_t had = st.again;
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 16u, &T_GIVEN_OPS, &g, &freed));
        stm_snapshot_index_lists_stats(f.idx, &st);
        const uint64_t now = st.again;
        STM_ASSERT_TRUE(freed == 0u && now > had && st.failed == 0u);
        /* Nor does a second step of the epoch look at more. */
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 16u, &T_GIVEN_OPS, &g, &freed));
        stm_snapshot_index_lists_stats(f.idx, &st);
        STM_ASSERT_TRUE(freed == 0u && st.again == now && st.failed == 0u);
        if (now < 1u + noted) STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    }
    STM_ASSERT_TRUE(steps >= 3u);
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100000u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_EQ(freed, 0u);
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_TRUE(freed != 0u);
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &root));

    /* And where a drop came to one. */
    STM_ASSERT_OK(sl_again(&f, &root));
    STM_ASSERT_OK(stm_snapshot_create(f.idx, 1, "b", 0, 0, NULL, 20u, &b));
    STM_ASSERT_EQ(sl_away(&f, &l, b), 1u);
    stm_snapshot_index_lists_stats(f.idx, &st);
    const uint64_t had = st.again;
    STM_ASSERT_OK(stm_snapshot_index_overwrite_block(f.idx, 1, BLOCKS + 1u, 15u, 21u, &go));
    stm_snapshot_index_lists_stats(f.idx, &st);
    STM_ASSERT_TRUE(st.again == had + 1u && st.unread == 0u);
    STM_ASSERT_OK(stm_snapshot_collect(f.idx, 100u, &T_GIVEN_OPS, &g, &freed));
    STM_ASSERT_EQ(freed, 0u);
    STM_ASSERT_OK(spp_commit_root(f.idx, gen++, &next));
    STM_ASSERT_OK(stm_snapshot_delete(f.idx, b));
    (void)sl_settle(&f, gen, &g);
    STM_ASSERT_EQ(g.n_blocks, (size_t)BLOCKS + 1u);
    stm_snapshot_index_lists_stats(f.idx, &st);
    STM_ASSERT_EQ(st.unread, 0u);
    t_given_free(&g);
    sl_close(&f);
}

/* ---- Everything at once, against a list a child could keep. ---- */

enum { LM_THINGS = 700, LM_SNAPS = 64 };
enum { LM_LIVE, LM_KEPT, LM_GONE };
typedef struct { uint8_t kind, state; uint64_t ds, what, born, died; } lm_thing;
typedef struct { uint64_t id, ds, txg; bool present; } lm_snap;
typedef struct {
    lm_thing t[LM_THINGS];
    lm_snap  s[LM_SNAPS];
    unsigned nt, ns, wrong;
    stm_snapshot_index *idx;
} lm_model;

static bool lm_named(const lm_model *m, const lm_thing *t)
{
    for (unsigned i = 0; i < m->ns; i++)
        if (m->s[i].present && m->s[i].ds == t->ds && t->born < m->s[i].txg &&
            m->s[i].txg <= t->died) return true;
    return false;
}

/* `what` comes back: something kept that no snapshot names any more. */
static void lm_back(lm_model *m, uint8_t kind, uint64_t what)
{
    for (unsigned i = 0; i < m->nt; i++) {
        lm_thing *t = &m->t[i];
        if (t->kind != kind || t->what != what || t->state != LM_KEPT ||
            lm_named(m, t)) continue;
        t->state = LM_GONE;
        return;
    }
    m->wrong++;
}

static void lm_block(void *m, uint64_t p) { lm_back(m, 0, p); }
static void lm_node(void *m, uint64_t p)  { lm_back(m, 1, p); }

/* One entry of the lists: the records of a chunk that came and went together. */
static bool lm_together(const lm_thing *a, const lm_thing *b)
{
    return a->kind == 2 && b->kind == 2 && a->state == b->state && a->ds == b->ds &&
           a->what == b->what && a->born == b->born && a->died == b->died;
}

/* A hash does not say whose records come back, and several entries may have it: they
 * are those of one the lists have no longer, all of them. */
static void lm_chunk(void *ctx, const uint8_t h[STM_SNAP_HASH_LEN], uint64_t n)
{
    lm_model *m = ctx;
    uint32_t k;
    memcpy(&k, h, sizeof k);
    for (unsigned i = 0; i < m->nt; i++) {
        const lm_thing e = m->t[i];
        if (e.kind != 2 || e.what != k || e.state != LM_KEPT || lm_named(m, &e))
            continue;
        uint64_t still = 1u, all = 0;
        STM_ASSERT_OK(stm_snapshot_cold_records_for_test(m->idx, e.ds, h, e.born,
                                                         e.died, &still));
        for (unsigned j = 0; j < m->nt; j++) all += lm_together(&m->t[j], &e);
        if (still != 0u || all != n) continue;
        for (unsigned j = 0; j < m->nt; j++)
            if (lm_together(&m->t[j], &e)) m->t[j].state = LM_GONE;
        return;
    }
    m->wrong++;
}

static const stm_snapshot_reclaim_ops LM_OPS = {
    .free_block = lm_block, .free_node = lm_node, .deref_cold = lm_chunk,
};

static uint64_t lm_rand(uint64_t *s, uint64_t n)
{
    *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17;
    return *s % n;
}

static void lm_drop(stm_snapshot_index *idx, lm_model *m, lm_thing *t, uint64_t gen)
{
    bool free_now = false;
    stm_status s;
    uint8_t h[STM_SNAP_HASH_LEN];
    t->died = gen;
    if (t->kind == 0)
        s = stm_snapshot_index_overwrite_block(idx, t->ds, t->what, t->born, gen,
                                               &free_now);
    else if (t->kind == 1)
        s = stm_snapshot_index_overwrite_bootstrap_block(idx, t->ds, t->what,
                                                         t->born, gen, &free_now);
    else {
        sl_hash((uint32_t)t->what, h);
        s = stm_snapshot_index_overwrite_cold_block(idx, t->ds, h, t->born, gen,
                                                    &free_now);
    }
    STM_ASSERT_OK(s);
    STM_ASSERT_EQ(free_now, !lm_named(m, t));
    t->state = free_now ? LM_GONE : LM_KEPT;
}

static void lm_rollback(stm_snapshot_index *idx, lm_model *m, unsigned at)
{
    const lm_snap to = m->s[at];
    uint64_t want = 0, got = 0;
    for (unsigned i = 0; i < m->nt; i++) {
        const lm_thing *t = &m->t[i];
        if (t->state != LM_KEPT || t->ds != to.ds || t->died < to.txg) continue;
        bool again = false;             /* one entry counts such chunks */
        for (unsigned k = 0; k < i; k++) again |= lm_together(&m->t[k], t);
        want += !again;
    }
    STM_ASSERT_OK(stm_snapshot_rollback_measure(idx, to.id, &got));
    STM_ASSERT_EQ(got, want);
    for (unsigned i = 0; i < m->ns; i++) {
        if (!m->s[i].present || m->s[i].ds != to.ds || m->s[i].id <= to.id) continue;
        STM_ASSERT_OK(stm_snapshot_forget_past_rollback(idx, m->s[i].id));
        m->s[i].present = false;
    }
    for (unsigned i = 0; i < m->nt; i++) {
        lm_thing *t = &m->t[i];
        if (t->ds != to.ds) continue;
        if (t->state == LM_LIVE && t->born >= to.txg) t->state = LM_GONE;
        else if (t->state == LM_KEPT && t->died >= to.txg && t->born < to.txg)
            t->state = LM_LIVE;
    }
    STM_ASSERT_OK(stm_snapshot_rollback_lists(idx, to.id, &LM_OPS, m));
    STM_ASSERT_OK(stm_snapshot_rollback_measure(idx, to.id, &got));
    STM_ASSERT_EQ(got, 0u);
}

/* Two datasets are written, snapshotted, rolled back, committed and cut off at
 * random, with deletes that go in steps of any size between. Whatever comes back
 * was kept and no snapshot names it, and once nothing is owed that is all there
 * was. */
static void lm_run(uint64_t seed)
{
    static lm_model m, disk;
    memset(&m, 0, sizeof m);
    sl_fix f = sl_open("model");
    m.idx = f.idx;
    uint64_t r = seed * UINT64_C(0x9E3779B97F4A7C15) | 1u, gen = 3u, next = 1u;
    uint64_t disk_next = 1u;
    stm_tree_image_root root;
    char name[24];
    STM_ASSERT_OK(spp_commit_root(f.idx, 1u, &root));
    STM_ASSERT_OK(stm_bootstrap_commit(f.b, 1u));
    disk = m;
    for (unsigned op = 0; op < 900u; op++) {
        const uint64_t what = lm_rand(&r, 100u);
        const uint64_t ds = 1u + lm_rand(&r, 2u);
        const unsigned some = m.nt ? (unsigned)lm_rand(&r, m.nt) : 0u;
        const unsigned snap = m.ns ? (unsigned)lm_rand(&r, m.ns) : 0u;
        if (what < 30u && m.nt < (unsigned)LM_THINGS) {
            const uint8_t kind = (uint8_t)lm_rand(&r, 3u);
            m.t[m.nt] = (lm_thing){
                .kind = kind, .state = LM_LIVE, .ds = ds, .born = gen,
                .what = kind == 2 ? 1u + lm_rand(&r, 5u) : 1000u + m.nt,
            };
            m.nt++;
        } else if (what < 58u && m.nt) {
            for (unsigned i = 0; i < 6u; i++) {
                lm_thing *t = &m.t[(some + i) % m.nt];
                if (t->state == LM_LIVE) lm_drop(f.idx, &m, t, gen);
            }
        } else if (what < 68u && m.nt) {
            STM_ASSERT_OK(stm_snapshot_collect(f.idx, 1u + lm_rand(&r, 60u),
                                               &LM_OPS, &m, NULL));
        } else if (what < 80u || (what < 86u && m.ns < (unsigned)LM_SNAPS)) {
            /* A commit, and maybe a capture upon it. */
            STM_ASSERT_OK(spp_commit_root(f.idx, gen, &root));
            STM_ASSERT_OK(stm_bootstrap_commit(f.b, gen));
            gen += 2u;
            disk = m;
            disk_next = next;
            if (what >= 80u) {
                lm_snap *s = &m.s[m.ns++];
                snprintf(name, sizeof name, "s%u", op);
                *s = (lm_snap){ .ds = ds, .txg = gen, .present = true };
                STM_ASSERT_OK(stm_snapshot_create(f.idx, ds, name, 0, 0, NULL, gen,
                                                  &s->id));
                next = s->id + 1u;
            }
        } else if (what < 92u && m.ns) {
            if (m.s[snap].present) {
                STM_ASSERT_OK(stm_snapshot_delete(f.idx, m.s[snap].id));
                m.s[snap].present = false;
            }
        } else if (what < 95u && m.ns) {
            if (m.s[snap].present) lm_rollback(f.idx, &m, snap);
        } else if (what < 98u) {
            /* Cut off: what the last commit left is all there is. */
            const unsigned wrong = m.wrong;
            stm_snapshot_index_close(f.idx);
            stm_ebr_drain();
            stm_bootstrap_close(f.b);
            stm_bdev_close(f.d);
            spp_reopen(&f.d, &f.b);
            f.idx = spp_index(f.d, f.b);
            STM_ASSERT_OK(stm_snapshot_index_load(f.idx, &root));
            STM_ASSERT_OK(stm_snapshot_index_verify(f.idx));
            m = disk;
            m.idx = f.idx;
            m.wrong = wrong;
            next = disk_next;
            STM_ASSERT_OK(stm_snapshot_index_set_next_id(f.idx, next));
            gen += 2u;
        }
        STM_ASSERT_EQ(m.wrong, 0u);
        if (stm_snapshot_index_owes(f.idx)) continue;
        for (unsigned i = 0; i < m.nt; i++)
            STM_ASSERT_TRUE(m.t[i].state != LM_KEPT || lm_named(&m, &m.t[i]));
    }
    for (unsigned i = 0; i < m.ns; i++)
        if (m.s[i].present) {
            STM_ASSERT_OK(stm_snapshot_delete(f.idx, m.s[i].id));
            m.s[i].present = false;
        }
    while (stm_snapshot_index_owes(f.idx))
        STM_ASSERT_OK(stm_snapshot_collect(f.idx, 200u, &LM_OPS, &m, NULL));
    STM_ASSERT_EQ(m.wrong, 0u);
    for (unsigned i = 0; i < m.nt; i++) STM_ASSERT_TRUE(m.t[i].state != LM_KEPT);
    sl_close(&f);
}

STM_TEST(snap_lists_are_what_a_plain_model_says) {
    const uint64_t from = stm_test_seed();
    for (uint64_t seed = from; seed < from + 24u; seed++) lm_run(seed);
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
    stm_snapshot_index_close(idx);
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
    STM_ASSERT_ERR(stm_snapshot_create_for_test(NULL, 1, "x", 0, 0, NULL, 1, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, NULL, 0, 0, NULL, 1, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, "x", 0, 0, NULL, 0, NULL),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 0, "x", 0, 0, NULL, 1, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, "", 0, 0, NULL, 1, &junk),
                       STM_EINVAL);
    /* Oversize name: STM_SNAP_NAME_MAX + 1 'a's. */
    char too_long[STM_SNAP_NAME_MAX + 2];
    memset(too_long, 'a', sizeof too_long - 1);
    too_long[sizeof too_long - 1] = '\0';
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, too_long, 0, 0, NULL, 1, &junk),
                       STM_EINVAL);
    STM_ASSERT_ERR(stm_snapshot_create_for_test(idx, 1, "s1",
                                                   0xAABBu, 0, NULL, 99, &junk),
                       STM_EEXIST);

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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    STM_ASSERT_OK(stm_snapshot_index_set_storage(idx, d, b));
    uint64_t id[FIRST + MORE], paddr = 0;
    uint8_t cs[32];
    char nm[16];
    stm_tree_image_size z;
    bool same = false;
    for (unsigned i = 0; i < (unsigned)(FIRST + MORE); i++) {
        if (i == (unsigned)FIRST) {
            STM_ASSERT_OK(spp_commit(idx, 1u, &paddr, cs));
            STM_ASSERT_OK(snap_delete_simple(idx, id[40]));
            stm_tree_image_fail_alloc_for_test(0);
        }
        snprintf(nm, sizeof nm, "s%u", i);
        STM_ASSERT_OK(stm_snapshot_create(idx, 1, nm, 0, 0, NULL, 10u + i, &id[i]));
    }
    stm_tree_image_fail_alloc_for_test(-1);
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z, NULL));
    STM_ASSERT_TRUE(z.all);
    STM_ASSERT_OK(spp_commit(idx, 2u, &paddr, cs));
    STM_ASSERT_OK(stm_snapshot_index_check(idx, &same));
    STM_ASSERT_TRUE(same);
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z, NULL));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s1", 0, 0, NULL, 10u, &s1));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s2", 0, 0, NULL, 20u, &s2));
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "s3", 0, 0, NULL, 30u, &s3));

    stm_snapshot_entry e;
    STM_ASSERT_OK(snap_delete_simple(idx, s2));
    STM_ASSERT_OK(stm_snapshot_lookup(idx, s3, &e));
    STM_ASSERT_EQ(e.prev_snap_id, s1);
    STM_ASSERT_OK(snap_delete_simple(idx, s1));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
    STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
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
        STM_ASSERT_OK(stm_snapshot_index_set_crypt_ctx(idx, T_CX(SPP_KEY, SPP_POOL_UUID, SPP_DEVICE_UUID)));
        STM_ASSERT_OK(spp_load(idx, paddr, 1u, cs));
    }
    stm_snapshot_index_close(idx);
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* What a commit writes of the entries is no more than was asked for, and of the
 * records one changes: the one that says where their tree is. */
STM_TEST(snapshot_lists_cost_what_was_asked_for) {
    spp_make_tmp("price");
    stm_bdev *d = NULL; stm_bootstrap *b = NULL;
    spp_open_fresh(&d, &b);
    stm_snapshot_index *idx = spp_index(d, b);
    const uint64_t each = stm_snapshot_list_entry_bytes();
    const stm_tree_image_claim one = { .adds = 1u };
    uint64_t a = 0, paddr = 0, k = 1u;
    uint8_t cs[32];
    bool go = false;
    STM_ASSERT_OK(stm_snapshot_create(idx, 1, "a", 0, 0, NULL, 2u, &a));
    STM_ASSERT_OK(spp_commit(idx, 2u, &paddr, cs));
    for (uint64_t round = 0; round < 12u; round++) {
        const uint64_t n = round % 4u == 3u ? 1u : 1u + 157u * round;
        stm_tree_image_size z, now;
        stm_btree_engine_debt lists;
        STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z, NULL));
        STM_ASSERT_TRUE(z.due == 0u && !z.all);
        STM_ASSERT_OK(stm_snapshot_index_lists_debt(idx, &lists));
        (void)stm_snapshot_lists_reserves_for_test(idx);
        for (uint64_t i = 0; i < n; i++, k++)
            STM_ASSERT_OK(stm_snapshot_index_overwrite_block(
                idx, 1, k, 1u, 4u + 2u * round, &go));
        const stm_btree_engine_claim c = { .puts = n, .put_bytes = n * each,
                                           .reach = 1u };
        STM_ASSERT_OK(spp_commit(idx, 4u + 2u * round, &paddr, cs));
        const uint64_t took = stm_snapshot_lists_reserves_for_test(idx);
        STM_ASSERT_TRUE(took != 0u && took <= stm_btree_engine_commit_bound(&lists, &c));
        STM_ASSERT_OK(stm_snapshot_index_measure(idx, &now, NULL));
        STM_ASSERT_EQ(now.last_keys, 1u);
        STM_ASSERT_TRUE(now.last_nodes != 0u &&
                        now.last_nodes <= stm_tree_image_size_bound(&z, &one));
    }
    /* A deleted one counts until it owes nothing, and then the root alone is left. */
    stm_tree_image_size z;
    uint64_t views = 9u;
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z, &views));
    STM_ASSERT_TRUE(views == 1u && z.records == 2u);
    STM_ASSERT_OK(stm_snapshot_delete(idx, a));
    t_given back = {0};
    STM_ASSERT_OK(stm_snapshot_collect(idx, 1u, &T_GIVEN_OPS, &back, NULL));
    STM_ASSERT_TRUE(stm_snapshot_index_owes(idx));
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z, &views));
    STM_ASSERT_EQ(views, 1u);
    t_snap_collect_all(idx, &back);
    t_given_free(&back);
    STM_ASSERT_OK(spp_commit(idx, 100u, &paddr, cs));
    STM_ASSERT_OK(stm_snapshot_index_measure(idx, &z, &views));
    STM_ASSERT_TRUE(views == 0u && z.records == 1u);
    stm_snapshot_index_close(idx);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

/* A record of the longest name with entries of several leaves: written, rewritten,
 * read back and taken away, twice over. */
STM_TEST(snapshot_persist_many_entries_and_none) {
    enum { N = 1000 };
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

        STM_ASSERT_OK(stm_snapshot_create(idx, 1, name, 0x77, 0, NULL, gen + 1u, &one));
        for (uint32_t k = 1; k <= (uint32_t)N; k++)
            STM_ASSERT_FALSE(sl_drop3(idx, 1, k, gen, gen + 1u));
        STM_ASSERT_OK(spp_commit(idx, ++gen, &paddr, cs));
        STM_ASSERT_OK(stm_snapshot_hold(idx, one));
        STM_ASSERT_OK(spp_commit(idx, ++gen, &paddr, cs));
        stm_snapshot_index_close(idx);

        idx = spp_index(d, b);
        STM_ASSERT_OK(spp_load(idx, paddr, gen, cs));
        STM_ASSERT_OK(stm_snapshot_index_verify(idx));
        sl_count(idx, one, (size_t)N);

        /* Loaded and not changed: nothing is written. */
        uint64_t same = 0;
        STM_ASSERT_OK(spp_commit(idx, gen + 1u, &same, cs));
        STM_ASSERT_EQ(same, paddr);
        STM_ASSERT_OK(stm_snapshot_release(idx, one));
        STM_ASSERT_OK(snap_delete_simple(idx, one));
        gen += 2u;
        STM_ASSERT_OK(spp_commit(idx, gen, &paddr, cs));
        STM_ASSERT(paddr != same);
    }
    stm_snapshot_index_close(idx);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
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
    uint64_t s1 = 0, s2 = 0, s3 = 0, s4 = 0, was = 0, now = 0;
    stm_snapshot_entry e;
    t_given g = { 0 };
    bool sf = false;
    STM_ASSERT_OK(spp_commit(idx, 3u, &was, cs));

    bool more = true;
    for (uint32_t step = 0; more; step++) {
        const uint64_t gen = 100u + step;
        bool writes = true;
        stm_status s = STM_OK;
        switch (step) {
        case 0:  s = stm_snapshot_create(idx, 1, "s1", 0, 0, NULL, 10u, &s1); break;
        case 1:  s = stm_snapshot_create(idx, 1, "s2", 0, 0, NULL, 20u, &s2); break;
        case 2:  s = stm_snapshot_create(idx, 1, "s3", 0, 0, NULL, 30u, &s3); break;
        case 3:  s = stm_snapshot_hold(idx, s2); break;
        case 4:  s = stm_snapshot_release(idx, s2); break;
        case 5:  s = stm_snapshot_mark_compromised(idx, s2); break;
        case 6:  s = stm_snapshot_mark_compromised(idx, s2); writes = false; break;
        case 7:  s = stm_snapshot_unmark_compromised(idx, s2); break;
        case 8:  s = stm_snapshot_index_overwrite_block(idx, 1, 0xA1, 5u, 31u,
                                                        &sf); break;
        case 9:  s = stm_snapshot_index_overwrite_bootstrap_block(idx, 1, 0xB1, 5u,
                                                                  31u, &sf); break;
        case 10: s = stm_snapshot_index_overwrite_cold_block(idx, 1, hash, 5u, 31u,
                                                             &sf); break;
        case 11: s = stm_snapshot_long_hold(idx, s3); writes = false; break;
        case 12: s = stm_snapshot_long_release(idx, s3); writes = false; break;
        case 13: s = stm_snapshot_create(idx, 1, "s4", 0, 0, NULL, 40u, &s4); break;
        case 14: s = stm_snapshot_index_overwrite_block(idx, 1, 0xA2, 25u, 41u,
                                                        &sf); break;
        case 15: s = stm_snapshot_delete(idx, s3); break;       /* s4's link too */
        case 16: s = stm_snapshot_collect(idx, 1u, &T_GIVEN_OPS, &g, NULL); break;
        case 17: t_snap_collect_all(idx, &g); break;
        case 18: s = stm_snapshot_collect(idx, 9u, &T_GIVEN_OPS, &g, NULL);
                 writes = false; break;
        case 19: s = stm_snapshot_delete(idx, s4); break;
        case 20: STM_ASSERT_EQ(t_given_n(&g), (size_t)0);
                 t_snap_collect_all(idx, &g); break;
        case 21: STM_ASSERT_TRUE(g.n_blocks == 1u && t_given_n(&g) == 1u &&
                                 g.blocks[0] == 0xA2);
                 sl_count(idx, s2, 1u);
                 s = stm_snapshot_rollback_lists(idx, s2, &T_GIVEN_OPS, &g); break;
        case 22: STM_ASSERT_EQ(t_given_n(&g), (size_t)1);
                 sl_count(idx, s2, 0u);
                 s = stm_snapshot_rollback_lists(idx, s2, &T_GIVEN_OPS, &g);
                 writes = false; break;
        case 23: s = stm_snapshot_index_set_next_id(idx, 99u); writes = false; break;
        case 24: s = stm_snapshot_index_advance_txg(idx, 50u); writes = false; break;
        case 25: s = stm_snapshot_forget_past_rollback(idx, s2); break;
        case 26: s = snap_delete_simple(idx, s1); break;
        default: writes = more = false; break;
        }
        STM_ASSERT_OK(s);
        STM_ASSERT_OK(spp_commit(idx, gen, &now, cs));
        if ((now != was) != writes) printf("  info: step %u\n", step);
        STM_ASSERT_EQ(now != was, writes);
        if (step == 15u) {
            STM_ASSERT_OK(stm_snapshot_lookup(idx, s4, &e));
            STM_ASSERT_EQ(e.prev_snap_id, s2);
        }
        was = now;
    }
    t_given_free(&g);
    stm_snapshot_index_close(idx);
    stm_ebr_drain();
    stm_bootstrap_close(b);
    stm_bdev_close(d);
    unlink(spp_tmp_path);
}

STM_TEST_MAIN("snapshot")
