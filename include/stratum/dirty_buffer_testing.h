/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Testing hooks for the write buffer. Compiled in only with
 * STRATUM_BUILD_TESTING_HOOKS.
 */
#ifndef STRATUM_V2_DIRTY_BUFFER_TESTING_H
#define STRATUM_V2_DIRTY_BUFFER_TESTING_H

#include <stdbool.h>
#include <stdint.h>

#include <stratum/dirty_buffer.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Whether a thread waits for the buffer, or a drain is about to take it. */
bool stm_dirty_buffer_is_waited_for_for_test(stm_dirty_buffer *buf);

/* The part an inode's entry is in (stm_dirty_buffer_inos). */
uint32_t stm_dirty_buffer_part_for_test(uint64_t dataset_id, uint64_t ino);
#endif

#ifdef __cplusplus
}
#endif

#endif
