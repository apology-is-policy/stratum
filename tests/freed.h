/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * freed.h - a free that looks into what it is given.
 *
 * A source that is compiled into a test with this header in front of it and
 * STM_WATCH_FREES (stm_watch_frees in tests/CMakeLists.txt) gives its memory
 * back through stm_freed_free. That looks through the whole allocation for a
 * run of the byte which the test fills its files with: found there, a file's
 * bytes would stay in the heap when nobody has the file's key any more. What
 * goes through stm_ct_free is wiped and does not come here.
 */
#ifndef STM_TEST_FREED_H
#define STM_TEST_FREED_H

#include <stdint.h>
#include <stdlib.h>

void  stm_freed_free(void *p, const char *file, int line);
void *stm_freed_realloc(void *p, size_t n, const char *file, int line);

/* Look for runs of `byte` from now on, and count anew; 0: for nothing. */
void     stm_freed_look_for(uint8_t byte);
/* The allocations looked into since, and those of them with a run in them,
 * each of which was said on stderr with its place. */
unsigned stm_freed_looked_into(void);
unsigned stm_freed_dirty(void);

#ifdef STM_WATCH_FREES
#define free(p)       stm_freed_free((p), __FILE__, __LINE__)
#define realloc(p, n) stm_freed_realloc((p), (n), __FILE__, __LINE__)
#endif

#endif
