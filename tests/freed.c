/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "freed.h"

#include <stdatomic.h>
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

/* The room behind the bytes asked for is looked into too: what is there was
 * left by an earlier owner, who may be in a source that nobody watches. */
static void look_into(void *p, const char *file, int line)
{
    const uint8_t byte = atomic_load(&g_byte);
    if (!p || byte == 0u) return;
    const uint8_t *b = p;
    const size_t room = ROOM_OF(p);
    size_t run = 0, at = 0;
    for (; at < room && run < A_RUN; at++) run = b[at] == byte ? run + 1u : 0u;
    atomic_fetch_add(&g_looked, 1u);
    if (run < A_RUN) return;
    if (atomic_fetch_add(&g_dirty, 1u) < 20u)
        fprintf(stderr, "    %s:%d frees %zu bytes with a file's in them, from byte %zu on\n",
                file, line, room, at - run);
}

void stm_freed_free(void *p, const char *file, int line)
{
    look_into(p, file, line);
    free(p);
}

/* One that grows may leave its old bytes where they were. */
void *stm_freed_realloc(void *p, size_t n, const char *file, int line)
{
    look_into(p, file, line);
    return realloc(p, n);
}
