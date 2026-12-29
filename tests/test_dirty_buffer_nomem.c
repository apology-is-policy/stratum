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
 *
 * What it frees is looked at too, whole: a file's bytes, all 0x5a in the
 * second test, are in none of it, whatever failed before.
 */
#include "tharness.h"

#include <stratum/dirty_buffer.h>
#include <stratum/super.h>
#include <stratum/types.h>

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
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

typedef union { size_t n; max_align_t whatever; } nm_head;

static unsigned g_freed, g_freed_dirty;

static void *some_calloc(size_t n, size_t s)
{
    if (denied() || (s != 0 && n > (SIZE_MAX - sizeof(nm_head)) / s)) return NULL;
    nm_head *h = calloc(1, sizeof *h + n * s);
    if (!h) return NULL;
    h->n = n * s;
    return h + 1;
}

static void *some_malloc(size_t n) { return some_calloc(1, n); }

static void some_free(void *p)
{
    if (!p) return;
    nm_head *h = (nm_head *)p - 1;
    const uint8_t *b = p;
    size_t run = 0;
    for (size_t i = 0; i < h->n && run < 8u; i++) run = b[i] == 0x5a ? run + 1u : 0u;
    g_freed_dirty += run == 8u;
    g_freed++;
    free(h);
}

#define malloc  some_malloc
#define calloc  some_calloc
#define free    some_free
#include "../src/dirty_buffer/dirty_buffer.c"
#undef malloc
#undef calloc
#undef free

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
    static nm_state state;
    nm_state *s = &state;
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
}

/* A drain that fails now and then, and at other times says that it wrote on
 * past the run. */
static stm_status nm_fails_at_times(void *user, uint64_t ds, uint64_t ino, uint64_t off,
                                    uint64_t len, const void *data,
                                    const stm_dirty_buffer_drain_view *view, uint64_t *out_end)
{
    (void)ds; (void)ino; (void)data; (void)view;
    nm_state *s = user;
    const uint64_t k = nm_rnd(s, 8);
    if (k == 0) return STM_EIO;
    if (k < 4u) *out_end = off + len + nm_rnd(s, 70000);
    return STM_OK;
}

STM_TEST(dbuf_nothing_it_frees_has_a_files_bytes_in_it)
{
    enum { INOS = 4, MOST = 512 * 1024, DROPPED = 3 * STM_DBUF_BUCKETS };
    static uint8_t in[MOST];
    static nm_state state;
    nm_state *s = &state;
    memset(in, 0x5a, sizeof in);
    s->x = 88172645463325252u;
    STM_ASSERT_OK(stm_dirty_buffer_create(8u << 20, 64u << 20, &s->b));
    g_freed = g_freed_dirty = 0;
    uint64_t tail[2][INOS] = {{0}};
    unsigned refused = 0, failed = 0;
    for (int step = 0; step < 8000; step++) {
        const uint64_t d = nm_rnd(s, 2), i = nm_rnd(s, INOS), ds = 7u + d, ino = 1u + i;
        const uint64_t what = nm_rnd(s, 100);
        stm_status got = STM_OK;
        if (nm_rnd(s, 10) == 0) g_left = (long)nm_rnd(s, 7);
        if (what < 55) {                               /* lines behind each other */
            const uint64_t len = 1u + nm_rnd(s, 200);
            got = stm_dirty_buffer_insert(s->b, ds, ino, tail[d][i], len, in);
            tail[d][i] += len;
        } else if (what < 85) {
            const uint64_t len = 1u + nm_rnd(s, nm_rnd(s, 8) != 0 ? 9000u : MOST);
            /* Most of them over each other, for the copies of what sticks out. */
            const uint64_t off = nm_rnd(s, nm_rnd(s, 4) != 0 ? 65536u : 6u << 20);
            s->extra = nm_rnd(s, 3) != 0 ? 0u : 5u;
            s->lo = off / 65536u * 65536u;
            s->hi = (off + len + 65535u) / 65536u * 65536u;
            got = stm_dirty_buffer_insert_admitted(s->b, ds, ino, off, len, in, nm_admit, s);
        } else if (what < 94) {
            failed += stm_dirty_buffer_drain_ino(s->b, ds, ino, nm_fails_at_times, s) != STM_OK;
        } else if (what < 96) {
            failed += stm_dirty_buffer_drain_dataset(s->b, ds, nm_fails_at_times, s) != STM_OK;
        } else if (what < 98) {
            stm_dirty_buffer_drop_ino(s->b, ds, ino);
        } else {
            stm_dirty_buffer_drop_dataset(s->b, ds);
        }
        refused += got == STM_ENOMEM;
        g_left = -1;
    }
    STM_ASSERT_TRUE(refused > 50u && failed > 50u && g_freed > 5000u);
    STM_ASSERT_EQ(g_freed_dirty, 0u);

    /* More files of a dataset than there are buckets: a drop takes them all. */
    for (uint64_t ino = 1; ino <= DROPPED; ino++) {
        STM_ASSERT_OK(stm_dirty_buffer_insert(s->b, 9, ino, 0, 64, in));
        STM_ASSERT_OK(stm_dirty_buffer_insert(s->b, 10, ino, 0, 64, in));
    }
    stm_dirty_buffer_drop_dataset(s->b, 9);
    unsigned left = 0, others = 0;
    for (uint64_t ino = 1; ino <= DROPPED; ino++) {
        left += stm_dirty_buffer_has_ino(s->b, 9, ino);
        others += stm_dirty_buffer_has_ino(s->b, 10, ino);
    }
    STM_ASSERT_EQ(left, 0u);
    STM_ASSERT_EQ(others, (unsigned)DROPPED);
    stm_dirty_buffer_destroy(s->b);
    STM_ASSERT_EQ(g_freed_dirty, 0u);
}

STM_TEST_MAIN("test_dirty_buffer_nomem")
