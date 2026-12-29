/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Testing seams of the epoch-based reclamation. Compiled in only with
 * STRATUM_BUILD_TESTING_HOOKS.
 */
#ifndef STRATUM_V2_EBR_TESTING_H
#define STRATUM_V2_EBR_TESTING_H

#include <stratum/ebr.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Called by stm_ebr_retire between its two steps, the count and the push into
 * the bucket: another thread may retire, advance and free just there. NULL
 * takes it away. */
void stm_ebr_set_retire_hook_for_test(void (*hook)(void));

/* Called by stm_ebr_try_advance once the epoch has moved and before it takes
 * the bucket: what another thread retires just there goes into that bucket. */
void stm_ebr_set_advance_hook_for_test(void (*hook)(void));

/* Called by stm_ebr_settle between its look at the epoch and that at whether
 * a thread is in the destructors. */
void stm_ebr_set_settled_hook_for_test(void (*hook)(void));
#endif

#ifdef __cplusplus
}
#endif

#endif
