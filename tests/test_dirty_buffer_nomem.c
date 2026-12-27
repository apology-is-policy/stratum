/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_dirty_buffer_nomem — the dirty buffer when an allocation fails.
 *
 * dirty_buffer.c is compiled into this program with allocators that fail
 * when told to. Every insert of a random sequence is tried with its first
 * allocation refused, then its second, and so on until it needs no more. A
 * refused one leaves the bytes, the charges, the pool's hold and what a read
 * sees as they were. After each try the arrays, the covers' counts and the
 * sums are looked at from inside.
 */
#include "tharness.h"

#include <stratum/dirty_buffer.h>
#include <stratum/super.h>
#include <stratum/types.h>

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static long     g_left = -1;    /* allocations until one fails; -1: none does */
static unsigned g_denied;

static bool denied(void)
{
    if (g_left < 0 || g_left-- > 0) return false;
    g_denied++;
    return true;
}

static void *some_malloc(size_t n)           { return denied() ? NULL : malloc(n); }
static void *some_calloc(size_t n, size_t s) { return denied() ? NULL : calloc(n, s); }
static void *some_realloc(void *p, size_t n) { return denied() ? NULL : realloc(p, n); }

#define malloc  some_malloc
#define calloc  some_calloc
#define realloc some_realloc
#include "../src/dirty_buffer/dirty_buffer.c"
#undef malloc
#undef calloc
#undef realloc

#define SPACE (256u * 1024u)
#define STEPS 2500

typedef struct {
    stm_dirty_buffer *b;
    uint64_t held;                 /* by the pool */
    uint64_t extra, lo, hi;        /* what admit answers */
    uint64_t x;
    uint8_t  file[SPACE];
    const char *bad;
} nm_state;

static uint64_t nm_rnd(nm_state *s, uint64_t below)
{
    s->x ^= s->x << 13; s->x ^= s->x >> 7; s->x ^= s->x << 17;
    return s->x % below;
}

static stm_status nm_reserve(void *user, uint64_t blocks)
{
    ((nm_state *)user)->held += blocks;
    return STM_OK;
}

static void nm_release(void *user, uint64_t blocks)
{
    nm_state *s = user;
    if (blocks > s->held) s->bad = "the pool gets back more than it gave";
    s->held -= blocks;
}

static stm_status nm_admit(void *user, uint64_t ds, uint64_t ino, uint64_t off, uint64_t len,
                           uint64_t *extra, uint64_t *lo, uint64_t *hi)
{
    (void)ds; (void)ino; (void)off; (void)len;
    const nm_state *s = user;
    *extra = s->extra; *lo = s->lo; *hi = s->hi;
    return STM_OK;
}

static stm_status nm_drain_cb(void *user, uint64_t ds, uint64_t ino, uint64_t off, uint64_t len,
                              const void *data, const stm_dirty_buffer_drain_view *view,
                              uint64_t *out_end)
{
    (void)ds; (void)ino; (void)view; (void)out_end;
    nm_state *s = user;
    if (memcmp(s->file + off, data, (size_t)len) != 0) s->bad = "a run has other bytes";
    return STM_OK;
}

static void nm_look(nm_state *s)
{
    const stm_dirty_buffer *b = s->b;
    uint64_t blocks = 0;
    size_t bytes = 0;
    for (uint32_t k = 0; k < STM_DBUF_BUCKETS; k++) {
        for (const stm_dbuf_inode *e = b->buckets[k]; e; e = e->bucket_next) {
            uint64_t own = 0, end = 0;
            size_t n = 0;
            for (size_t i = 0; i < e->ranges.n; i++) {
                const stm_dbuf_range *r = range_at(e, i);
                if (r->len == 0 || r->cap < r->len || (i > 0 && r->off < end)) s->bad = "the ranges";
                end = r->off + r->len;
                own += r->charge;
                n += r->len;
            }
            for (size_t i = 0; i < e->covers.n; i++) {
                const stm_dbuf_cover *c = cover_at(e, i);
                uint32_t refs = 0;
                for (size_t j = 0; j < e->ranges.n; j++) refs += range_at(e, j)->cover == c;
                if (refs == 0 || refs != c->refs || c->hi - c->lo > e->cover_span
                    || (i > 0 && cover_at(e, i - 1u)->lo > c->lo)) s->bad = "the covers";
                own += c->charge;
            }
            if (e->ranges.n == 0 || own != e->footprint_blocks || n != e->bytes) s->bad = "an entry";
            blocks += own;
            bytes += n;
        }
    }
    if (blocks != b->total_footprint_blocks || bytes != b->total_bytes || blocks != s->held)
        s->bad = "the sums";
}

STM_TEST(dbuf_an_insert_without_memory_changes_nothing)
{
    static uint8_t in[SPACE], was[SPACE], is[SPACE];
    nm_state *s = calloc(1, sizeof *s);
    STM_ASSERT_TRUE(s != NULL);
    s->x = 88172645463325252u;
    STM_ASSERT_OK(stm_dirty_buffer_create(SPACE, 4u * SPACE, &s->b));
    stm_dirty_buffer_set_reservation(s->b, nm_reserve, nm_release, s);
    uint64_t cursor = 0;
    unsigned refused = 0, went_without = 0, first_ones = 0;
    for (int step = 0; step < STEPS && !s->bad; step++) {
        uint64_t len = nm_rnd(s, 10) < 8u ? 1u + nm_rnd(s, 200) : 1u + nm_rnd(s, 40000);
        uint64_t off = nm_rnd(s, 10) < 6u ? cursor : nm_rnd(s, SPACE);
        if (off >= SPACE) off = 0;
        if (len > SPACE - off) len = SPACE - off;
        cursor = off + len;
        for (uint64_t i = 0; i < len; i++) in[i] = (uint8_t)nm_rnd(s, 256);
        s->extra = nm_rnd(s, 3) != 0 ? 0u : 5u;
        s->lo = off / 65536u * 65536u;
        s->hi = (off + len + 65535u) / 65536u * 65536u;
        stm_status got = STM_ENOMEM;
        for (long k = 0; got == STM_ENOMEM && !s->bad; k++) {
            const size_t bytes = s->b->total_bytes;
            const uint64_t blocks = s->b->total_footprint_blocks;
            const bool has = stm_dirty_buffer_has_ino(s->b, 1, 1);
            memset(was, 7, SPACE);
            (void)stm_dirty_buffer_overlay(s->b, 1, 1, 0, SPACE, was);
            const unsigned before = g_denied;
            g_left = k;
            got = stm_dirty_buffer_insert_admitted(s->b, 1, 1, off, len, in, nm_admit, s);
            g_left = -1;
            nm_look(s);
            if (got == STM_OK) { went_without += g_denied != before; break; }
            refused++;
            first_ones += !has;
            memset(is, 7, SPACE);
            (void)stm_dirty_buffer_overlay(s->b, 1, 1, 0, SPACE, is);
            if (got != STM_ENOMEM || bytes != s->b->total_bytes || blocks != s->b->total_footprint_blocks
                || has != stm_dirty_buffer_has_ino(s->b, 1, 1) || memcmp(was, is, SPACE) != 0)
                s->bad = "a refused insert changes something";
        }
        memcpy(s->file + off, in, (size_t)len);
        if (nm_rnd(s, 30) == 0) {
            /* A drain without memory for a run writes range by range. */
            g_left = nm_rnd(s, 2) != 0 ? 0 : -1;
            const stm_status d = stm_dirty_buffer_drain_ino(s->b, 1, 1, nm_drain_cb, s);
            g_left = -1;
            if (d != STM_OK) s->bad = "a drain fails";
            nm_look(s);
        }
        if (s->bad) fprintf(stderr, "step %d: %s\n", step, s->bad);
    }
    STM_ASSERT_TRUE(s->bad == NULL);
    STM_ASSERT_OK(stm_dirty_buffer_drain_all(s->b, nm_drain_cb, s));
    STM_ASSERT_TRUE(s->bad == NULL);
    STM_ASSERT_EQ(s->held, (uint64_t)0);
    STM_ASSERT_TRUE(refused > 1000u && went_without > 20u && first_ones > 20u);
    stm_dirty_buffer_destroy(s->b);
    free(s);
}

STM_TEST_MAIN("test_dirty_buffer_nomem")
