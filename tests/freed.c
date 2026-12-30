/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "freed.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#if defined(__APPLE__)
#include <malloc/malloc.h>
#define ROOM_OF(p) malloc_size(p)
#else
#include <malloc.h>
#define ROOM_OF(p) malloc_usable_size(p)
#endif

/* As many in a row are no accident of a length or a pointer. */
enum { A_RUN = 16 };

static _Atomic uint8_t g_byte;
static atomic_uint     g_looked, g_dirty;

void stm_freed_look_for(uint8_t byte)
{
    atomic_store(&g_looked, 0u);
    atomic_store(&g_dirty, 0u);
    atomic_store(&g_byte, byte);
}

unsigned stm_freed_looked_into(void) { return atomic_load(&g_looked); }
unsigned stm_freed_dirty(void)       { return atomic_load(&g_dirty); }

#ifdef STM_FREED_WRAPS
#include <execinfo.h>
#include <unistd.h>
/* The linker's names: --wrap leads each free of the program to the second. */
void  __real_free(void *p);
void *__real_realloc(void *p, size_t n);
void  __wrap_free(void *p);
void *__wrap_realloc(void *p, size_t n);
#define REAL_FREE    __real_free
#define REAL_REALLOC __real_realloc
#else
#define REAL_FREE    free
#define REAL_REALLOC realloc
#endif

/* The room behind the bytes asked for is looked into too: what is there was
 * left by an earlier owner. Whether this one has a run, and is to be named. */
static bool is_dirty(const void *p, const char *file, int line)
{
    const uint8_t byte = atomic_load(&g_byte);
    if (!p || byte == 0u) return false;
    const uint8_t *b = p;
    const size_t room = ROOM_OF((void *)(uintptr_t)p);
    size_t run = 0, at = 0;
    for (; at < room && run < A_RUN; at++) run = b[at] == byte ? run + 1u : 0u;
    if (file) atomic_fetch_add(&g_looked, 1u);
    if (run < A_RUN) return false;
    if (atomic_fetch_add(&g_dirty, 1u) >= 20u) return false;
    fprintf(stderr, "    %s:%d frees %zu bytes with a file's in them, from byte %zu on\n",
            file ? file : "somebody else", line, room, at - run);
    return true;
}

void stm_freed_free(void *p, const char *file, int line)
{
    (void)is_dirty(p, file, line);
    REAL_FREE(p);
}

/* One that grows may leave its old bytes where they were. */
void *stm_freed_realloc(void *p, size_t n, const char *file, int line)
{
    (void)is_dirty(p, file, line);
    return REAL_REALLOC(p, n);
}

#ifdef STM_FREED_WRAPS
void __wrap_free(void *p)
{
    void *by = __builtin_return_address(0);
    if (is_dirty(p, NULL, 0)) backtrace_symbols_fd(&by, 1, STDERR_FILENO);
    REAL_FREE(p);
}

void *__wrap_realloc(void *p, size_t n)
{
    void *by = __builtin_return_address(0);
    if (is_dirty(p, NULL, 0)) backtrace_symbols_fd(&by, 1, STDERR_FILENO);
    return REAL_REALLOC(p, n);
}
#endif
