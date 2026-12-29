/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_cas -- test-only accessors. Same gate convention as
 * <stratum/extent_testing.h>.
 */
#ifndef STRATUM_V2_CAS_TESTING_H
#define STRATUM_V2_CAS_TESTING_H

#include <stdint.h>

#include <stratum/cas.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
/*
 * Move one replica of a chunk on to block `paddr`, which may be another chunk's
 * already: no insert takes that. STM_ENOENT where there is no such chunk or replica.
 */
stm_status stm_cas_move_for_test(stm_cas_index *idx, const uint8_t content_hash[STM_CAS_HASH_LEN],
                                 uint8_t replica, uint64_t paddr);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_CAS_TESTING_H */
