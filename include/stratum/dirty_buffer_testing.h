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

/* Called for each buffer that is let go of, to the shelf or the heap: `data`
 * as it then is, `len` the bytes of it that were a file's. Set while no
 * buffer is in use. */
void stm_dirty_buffer_set_let_go_hook_for_test(
    void (*hook)(void *arg, const uint8_t *data, size_t len), void *arg);

/* The part an inode's entry is in (stm_dirty_buffer_inos). */
uint32_t stm_dirty_buffer_part_for_test(uint64_t dataset_id, uint64_t ino);
#endif

#ifdef __cplusplus
}
#endif

#endif
