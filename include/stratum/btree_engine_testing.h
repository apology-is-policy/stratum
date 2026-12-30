/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_btree_engine — test-only accessors.
 *
 * This header exposes internal hooks useful ONLY for tests. Production
 * binaries have no legitimate reason to pierce these abstractions;
 * callers outside the test tree should not include this header (the one
 * exception is the dataset index, which feeds the pin check below in a
 * testing build).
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

/* For how long a trylocked salvage scan takes the last answer of a node that did not read
 * (UINT64_MAX: as built). */
void stm_btree_engine_set_unread_kept_for_test(uint64_t ns);

/* The pin check (engine.c). An engine stm_dataset_index_get_engine_pinned
 * resolved may be read only under the EBR pin it was resolved under; every
 * concurrent entry point (lookup, insert, delete, scan) reports a call
 * under no pin, a call by a handle that noted the engine under an earlier
 * pin than the calling one (notes are per handle), a call for a retired
 * engine under a pin whose epoch is later than the epoch read at the
 * retire (a pin begun in the retire's own epoch is not caught), and a scan
 * whose callback ends or renews its pin. A breach calls
 * `fn` with what was wrong; with no hook it prints and aborts. NULL
 * restores the abort.
 *
 * The dataset index calls the two note functions from library code in a
 * testing build (and only there): a pinned resolve notes (engine, handle,
 * pin); a resolve under the index's lock drops the engine's note. */
typedef void (*stm_btree_engine_pin_breach_hook)(const stm_btree_engine *eng,
                                                 const char *what, void *arg);
void stm_btree_engine_set_pin_breach_hook_for_test(
    stm_btree_engine_pin_breach_hook fn, void *arg);
void stm_btree_engine_note_pinned_resolve(const stm_btree_engine *eng,
                                          const stm_ebr_thread *ebr);
void stm_btree_engine_note_unpinned_resolve(const stm_btree_engine *eng);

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

/* Called by a serial read that meets an open commit window and reads on
 * through it, holding serial_mu. */
void stm_btree_engine_set_window_read_hook_for_test(
    stm_btree_engine_window_wait_hook fn, void *arg);

/* Called by a finalize that has something to publish, before it does; a status
 * other than STM_OK fails the finalize there. The clone arm calls it after it
 * seals the old root and before it copies the residue, where running out of
 * memory fails it. The in-place arm (every image's) has no step that can fail:
 * there the hook shows what a caller does with the status. NULL clears it. */
typedef stm_status (*stm_btree_engine_finalize_hook)(stm_btree_engine *eng,
                                                     void *arg);
void stm_btree_engine_set_finalize_hook_for_test(
    stm_btree_engine_finalize_hook fn, void *arg);

/* The mini seal hook is called by a mini-consolidation inside its seal
 * window (the root's chain sealed, serial_mu and commit_mu held); the
 * locked-leg hook by a blocking form as it starts its locked leg, before it
 * takes serial_mu. NULL clears either. */
typedef void (*stm_btree_engine_seal_hook)(stm_btree_engine *eng, void *arg);
void stm_btree_engine_set_mini_seal_hook_for_test(
    stm_btree_engine_seal_hook fn, void *arg);
void stm_btree_engine_set_locked_leg_hook_for_test(
    stm_btree_engine_seal_hook fn, void *arg);
/* The trylock-busy hook is called by a trylocked form that finds serial_mu
 * held, before it answers STM_EBUSY; a trylocked form that takes serial_mu
 * calls the locked-leg hook while holding it. NULL clears it. */
void stm_btree_engine_set_trylock_busy_hook_for_test(
    stm_btree_engine_seal_hook fn, void *arg);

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

/* Nodes stm_btree_engine_leaves_in_range keeps for its next walk, and
 * the leaf entries in them. */
uint32_t stm_btree_engine_walk_nodes_for_test(stm_btree_engine *eng,
                                              uint64_t *out_entries);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_BTREE_ENGINE_TESTING_H */
