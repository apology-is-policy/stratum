/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Testing hooks for the in-memory trees. Compiled in only with
 * STRATUM_BUILD_TESTING_HOOKS.
 */
#ifndef STRATUM_V2_BTREE_TESTING_H
#define STRATUM_V2_BTREE_TESTING_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* How often the trees' nodes have asked for memory, of every tree. */
uint64_t stm_btree_allocations_for_test(void);

/* Refuse `n` of those requests, once the next `after` of them have been met.
 * n = 0 refuses none. */
void stm_btree_refuse_allocations_for_test(uint64_t after, uint64_t n);
#endif

#ifdef __cplusplus
}
#endif

#endif
