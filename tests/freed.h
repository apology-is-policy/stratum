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
 *
 * With STM_FREED_WRAPS (not on macOS, whose linker has no --wrap) the frees of
 * all the other sources in the program are looked into as well, and one with a
 * run in it is named by its place in the program, for addr2line.
 *
 * An inode with a file's bytes in it is no such secret: it lies under the pool's
 * key, and the B-tree frees it as it is. So either a test's files keep none there
 * (stm_fs_set_nothing_inline_for_test), as those of a user-sealed dataset, or the
 * watched sources alone are looked into (stm_freed_look_for_in_watched).
 */
#ifndef STM_TEST_FREED_H
#define STM_TEST_FREED_H

#include <stdint.h>
#include <stdlib.h>

void  stm_freed_free(void *p, const char *file, int line);
void *stm_freed_realloc(void *p, size_t n, const char *file, int line);

/* Look for runs of `byte` from now on, and count anew; 0: for nothing. */
void     stm_freed_look_for(uint8_t byte);
#ifdef STM_FREED_WRAPS
/* The same in the watched sources alone. What any other frees is wiped, so that a
 * watched one's allocation has in it only what came there while it was its own. */
void     stm_freed_look_for_in_watched(uint8_t byte);
#endif
/* The allocations of the watched sources looked into since, and those of
 * anybody's with a run in them, each of which was said on stderr with its place. */
unsigned stm_freed_looked_into(void);
unsigned stm_freed_dirty(void);

#ifdef STM_WATCH_FREES
#define free(p)       stm_freed_free((p), __FILE__, __LINE__)
#define realloc(p, n) stm_freed_realloc((p), (n), __FILE__, __LINE__)
#endif

#endif
