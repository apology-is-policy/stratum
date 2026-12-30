/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "freed.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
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
static atomic_bool     g_wipes;

void stm_freed_look_for(uint8_t byte)
{
    atomic_store(&g_looked, 0u);
    atomic_store(&g_dirty, 0u);
    atomic_store(&g_wipes, false);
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
void stm_freed_look_for_in_watched(uint8_t byte)
{
    stm_freed_look_for(byte);
    atomic_store(&g_wipes, true);
}

static void free_of_another(void *p, void *by)
{
    if (atomic_load(&g_wipes)) {
        if (p) memset(p, 0, ROOM_OF(p));
    } else if (is_dirty(p, NULL, 0)) {
        backtrace_symbols_fd(&by, 1, STDERR_FILENO);
    }
}

void __wrap_free(void *p)
{
    free_of_another(p, __builtin_return_address(0));
    REAL_FREE(p);
}

void *__wrap_realloc(void *p, size_t n)
{
    if (!p || n == 0u || !atomic_load(&g_wipes)) {
        free_of_another(p, __builtin_return_address(0));
        return REAL_REALLOC(p, n);
    }
    /* The old bytes are wiped once the new allocation has them. */
    void *q = malloc(n);
    if (!q) return NULL;
    const size_t had = ROOM_OF(p);
    memcpy(q, p, had < n ? had : n);
    free_of_another(p, NULL);
    REAL_FREE(p);
    return q;
}
#endif
