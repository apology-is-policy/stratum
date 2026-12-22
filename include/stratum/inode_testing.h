/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_inode -- test-only accessors.
 *
 * Every symbol here is behind the STRATUM_BUILD_TESTING_HOOKS compile
 * flag (set PUBLIC on stm_inode by the test build), as in
 * <stratum/dirent_testing.h>. Production code must not include it.
 */
#ifndef STRATUM_V2_INODE_TESTING_H
#define STRATUM_V2_INODE_TESTING_H

#include <stratum/types.h>
#include <stratum/inode.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
/*
 * Called by the inode index's dsstate scan (the lazy seed, and the floors
 * a rollback raises) just after it resolves the dataset's live engine,
 * before it reads it: idx->lock held, and the engine borrowed from the
 * dataset index on the strength of the caller's fs->global. `engine` is
 * the engine about to be read. NULL clears it. Set it only while no scan
 * runs.
 */
struct stm_btree_engine;
typedef void (*stm_inode_seed_hook)(uint64_t dataset_id,
                                    const struct stm_btree_engine *engine,
                                    void *arg);
void stm_inode_set_seed_hook_for_test(stm_inode_seed_hook fn, void *arg);

/* Called as each scan for more left orphans ends (stm_inode_left_next, but not
 * the first after a mount), idx->lock held; anything but STM_OK is the scan's
 * answer, with nothing listed. NULL clears it. */
typedef stm_status (*stm_inode_left_scan_hook)(uint64_t dataset_id, void *arg);
void stm_inode_set_left_scan_hook_for_test(stm_inode_left_scan_hook fn,
                                           void *arg);

/* Change the cap on how many FREED records each dataset keeps before
 * stm_inode_retire deletes any (STM_INODE_FREED_RESERVE; the live-inode
 * share still applies). 0: every retire below the highest record
 * deletes. */
void stm_inode_set_freed_reserve_for_test(stm_inode_index *idx,
                                          uint64_t reserve);

/* Write a FREED record for `ino` at `gen` directly, whatever its number
 * (as a damaged or foreign pool might hold), then drop the dataset's
 * cached seed so the next alloc reads it. */
stm_status stm_inode_install_freed_for_test(stm_inode_index *idx,
                                            uint64_t dataset_id,
                                            uint64_t ino, uint64_t gen);

/* Seed the dataset's allocator if it is not, then raise its next_ino to
 * `next_ino`, as if that many inos had been issued. STM_EINVAL if that
 * would lower it; the seed's errors verbatim. */
stm_status stm_inode_set_next_ino_for_test(stm_inode_index *idx,
                                           uint64_t dataset_id,
                                           uint64_t next_ino);

/* How many datasets hold allocator state (a dsstate slot). */
size_t stm_inode_dsstate_count_for_test(stm_inode_index *idx);

/* How many inodes hold a lock slot: those pinned, waited for, or held
 * (stm_inode_is_held). */
size_t stm_inode_handles_for_test(stm_inode_index *idx);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_INODE_TESTING_H */
