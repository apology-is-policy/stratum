/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_btree_engine — test-only accessors.
 *
 * This header exposes internal hooks useful ONLY for tests. Production
 * binaries have no legitimate reason to pierce these abstractions;
 * callers outside the test tree should not include this header.
 *
 * Same gate convention as <stratum/dataset_testing.h>: every symbol is
 * behind the STRATUM_BUILD_TESTING_HOOKS compile flag, set PUBLIC on
 * stm_btree_engine by the test build.
 */
#ifndef STRATUM_V2_BTREE_ENGINE_TESTING_H
#define STRATUM_V2_BTREE_ENGINE_TESTING_H

#include <stratum/btree_engine.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
/*
 * Called by a wait-free descent that found no published root, before it
 * tries for commit_mu, so a test can line a warm and a held lock up
 * behind it. NULL clears it. Set it only while no descent is running.
 */
typedef void (*stm_btree_engine_cold_root_hook)(stm_btree_engine *eng,
                                                void *arg);
void stm_btree_engine_set_cold_root_hook_for_test(
    stm_btree_engine_cold_root_hook fn, void *arg);

/* Called by a wait-free range scan each time it goes again, with the
 * lower bound the next attempt starts from. */
typedef void (*stm_btree_engine_resume_hook)(stm_btree_engine *eng,
                                             const void *lo, size_t lo_len,
                                             void *arg);
void stm_btree_engine_set_resume_hook_for_test(
    stm_btree_engine_resume_hook fn, void *arg);

/* Called when a wait-free lookup or scan goes again because a node it read
 * failed its Merkle gate after a commit published (a reused node). */
typedef void (*stm_btree_engine_heal_hook)(stm_btree_engine *eng, void *arg);
void stm_btree_engine_set_heal_hook_for_test(stm_btree_engine_heal_hook fn,
                                             void *arg);

/* Replaces STM_BTREE_ENGINE_WINDOW_WAIT_MS for every engine with `ns`
 * nanoseconds; 0 restores it. */
void stm_btree_engine_set_window_wait_for_test(uint64_t ns);

/* Called as an engine is retired (`freed` false) and again as EBR frees
 * it (`freed` true, from whichever thread reclaims it). NULL clears it. */
typedef void (*stm_btree_engine_lifecycle_hook)(const stm_btree_engine *eng,
                                                bool freed, void *arg);
void stm_btree_engine_set_lifecycle_hook_for_test(
    stm_btree_engine_lifecycle_hook fn, void *arg);

/* Called by a serial op each time it is about to wait for a commit window
 * to close, holding serial_mu (which the wait then gives up). */
typedef void (*stm_btree_engine_window_wait_hook)(stm_btree_engine *eng,
                                                  void *arg);
void stm_btree_engine_set_window_wait_hook_for_test(
    stm_btree_engine_window_wait_hook fn, void *arg);

/* Called by a clone-arm finalize after it seals the old root and before it
 * copies the residue; a status other than STM_OK fails the finalize there,
 * as the copy running out of memory does. NULL clears it. */
typedef stm_status (*stm_btree_engine_finalize_hook)(stm_btree_engine *eng,
                                                     void *arg);
void stm_btree_engine_set_finalize_hook_for_test(
    stm_btree_engine_finalize_hook fn, void *arg);

/* Called by a concurrent write between its CAS onto the chain and its
 * count in the totals a commit reads before its head. NULL clears it. */
typedef void (*stm_btree_engine_prepend_hook)(stm_btree_engine *eng,
                                              void *arg);
void stm_btree_engine_set_prepend_hook_for_test(
    stm_btree_engine_prepend_hook fn, void *arg);

/* While on, a commit flushes only the buffers over the region cap and
 * leaves the rest at rest, as commits did before every commit drained:
 * it writes the trees an older pool holds. */
void stm_btree_engine_set_partial_flush_for_test(bool on);

/* Node and spill reserves of the commits finalized since the last call
 * (and resets the count). */
uint64_t stm_btree_engine_take_commit_reserves_for_test(stm_btree_engine *eng);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_BTREE_ENGINE_TESTING_H */
