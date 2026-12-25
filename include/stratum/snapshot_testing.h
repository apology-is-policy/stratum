/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_snapshot — test-only accessors.
 *
 * This header exposes internal hooks useful ONLY for tests.
 * Production binaries have no legitimate reason to pierce these
 * abstractions; callers outside the test tree should not include
 * this header.
 *
 * P7-14: closes R40 P3-3 (regression test gap on the on-disk
 * snapshot.tla::ChainExtentTxgOrdered validator). The R40 P2-1
 * fix added an in-process check at `stm_snapshot_create` that
 * refuses to install a snapshot whose `extent_txg` is smaller
 * than its prev's — but the on-disk structural validator at
 * `sp_validate_shadow` (run on every mount) is the second line
 * of defense for cases where a buggy producer or tampered disk
 * sneaks past the in-process check. To exercise that path in a
 * regression test we need a producer that bypasses the
 * in-process check; this header exposes
 * `stm_snapshot_create_for_test` for exactly that purpose.
 *
 * R46 P2-1: every symbol in this header is gated behind the
 * `STRATUM_BUILD_TESTING_HOOKS` compile flag. The CMake test
 * build sets it PUBLIC on the underlying `stm_snapshot` library
 * so test sources see the prototype AND the symbol exists in
 * the linked archive. A production build with
 * `-DSTRATUM_BUILD_TESTING_HOOKS=OFF` compiles neither
 * prototype nor definition: production code can't even
 * mistakenly extern-declare `stm_snapshot_create_for_test`
 * because the compile-time guard makes it absent from the
 * archive. The chain-inversion shape this function produces is
 * unmountable post-commit — the gate exists because that's a
 * higher-stakes failure mode than the read-only seams in
 * `<stratum/fs_testing.h>` and `<stratum/block_inject.h>`,
 * which intentionally remain ungated per established precedent.
 */
#ifndef STRATUM_V2_SNAPSHOT_TESTING_H
#define STRATUM_V2_SNAPSHOT_TESTING_H

#include <stddef.h>
#include <stdint.h>

#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_snapshot_index;
typedef struct stm_snapshot_index stm_snapshot_index;

#ifdef STRATUM_BUILD_TESTING_HOOKS
/*
 * Create a snapshot bypassing the R40 P2-1 in-process
 * chain-ordering check. All other validation runs (NULL args,
 * dataset_id != 0, name length, name collision, EOVERFLOW
 * saturation guard). Used to construct chain-inverted
 * `extent_txg` shapes for testing the on-disk validator at
 * `sp_validate_shadow`.
 *
 * Production callers MUST use `stm_snapshot_create` instead —
 * bypassing the chain-ordering check writes a snapshot that the
 * next mount's structural validator will reject with
 * STM_ECORRUPT, leaving the pool unmountable until the bad
 * snapshot is repaired offline.
 *
 * Same return shape as `stm_snapshot_create` minus the
 * STM_EINVAL on chain inversion (the bypassed case).
 */
STM_MUST_USE
stm_status stm_snapshot_create_for_test(stm_snapshot_index *idx,
                                          uint64_t dataset_id,
                                          const char *name,
                                          uint64_t tree_root_paddr,
                                          uint64_t root_gen,
                                          const uint8_t root_csum[32],
                                          uint64_t extent_txg,
                                          uint64_t *out_id);

/*
 * Rewrites a snapshot's prev link, to reach the shape a delete used to leave on
 * disk: a link naming an absent snapshot.
 */
STM_MUST_USE
stm_status stm_snapshot_set_prev_for_test(stm_snapshot_index *idx,
                                          uint64_t snapshot_id,
                                          uint64_t prev_snap_id);
/*
 * The entries of `snapshot_id`'s list in one kind: what died since its capture
 * and before the next PRESENT one's. _get returns a malloc'd copy the caller
 * frees, NULL for none. STM_ENOENT if not PRESENT.
 */
STM_MUST_USE
stm_status stm_snapshot_dead_list_count(stm_snapshot_index *idx,
                                        uint64_t snapshot_id, size_t *out_count);
STM_MUST_USE
stm_status stm_snapshot_dead_list_get(stm_snapshot_index *idx,
                                      uint64_t snapshot_id, uint64_t **out_paddrs,
                                      size_t *out_count);
STM_MUST_USE
stm_status stm_snapshot_bootstrap_dead_list_count(stm_snapshot_index *idx,
                                                  uint64_t snapshot_id,
                                                  size_t *out_count);
STM_MUST_USE
stm_status stm_snapshot_bootstrap_dead_list_get(stm_snapshot_index *idx,
                                                uint64_t snapshot_id,
                                                uint64_t **out_paddrs,
                                                size_t *out_count);
STM_MUST_USE
stm_status stm_snapshot_cold_dead_list_count(stm_snapshot_index *idx,
                                             uint64_t snapshot_id,
                                             size_t *out_count);
STM_MUST_USE
stm_status stm_snapshot_cold_dead_list_get(stm_snapshot_index *idx,
                                           uint64_t snapshot_id,
                                           uint8_t **out_hashes,
                                           size_t *out_count);

/* The records of `hash` in dataset `ds` taken at `taken` and dropped at `died` that
 * the lists still have. */
STM_MUST_USE
stm_status stm_snapshot_cold_records_for_test(stm_snapshot_index *idx, uint64_t ds,
                                              const uint8_t hash[STM_SNAP_HASH_LEN],
                                              uint64_t taken, uint64_t died,
                                              uint64_t *out_n);

/* The next entry put, the next reading of entries fail with these (STM_OK: do
 * not). */
void stm_snapshot_lists_fail_for_test(stm_snapshot_index *idx, stm_status put,
                                      stm_status read);

/* Every reading of entries fails with `why`, until this is asked for STM_OK. */
void stm_snapshot_lists_stay_unread_for_test(stm_snapshot_index *idx, stm_status why);

/* The entries' tree itself (src/snapshot/dead_tree.h), for what no drop can put into
 * it. Nothing else uses `idx` meanwhile. */
struct stm_dead_tree;
struct stm_dead_tree *stm_snapshot_dead_tree_for_test(stm_snapshot_index *idx);

/* The `nth` entry a step takes out from now on is not taken, for `why`. */
void stm_snapshot_take_fails_for_test(stm_snapshot_index *idx, uint64_t nth,
                                      stm_status why);

/* Nodes the lists' tree has reserved since the last call. */
uint64_t stm_snapshot_lists_reserves_for_test(stm_snapshot_index *idx);

/* Where the collector stands with a deleted snapshot: kind 0 when nothing is
 * owed. */
STM_MUST_USE
stm_status stm_snapshot_owed_for_test(stm_snapshot_index *idx,
                                      uint64_t snapshot_id, uint8_t *out_kind,
                                      uint64_t *out_died);
#endif /* STRATUM_BUILD_TESTING_HOOKS */

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_SNAPSHOT_TESTING_H */
