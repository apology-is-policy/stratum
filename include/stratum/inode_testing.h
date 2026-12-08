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
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_INODE_TESTING_H */
