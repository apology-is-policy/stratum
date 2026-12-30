/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The map of the free runs (src/alloc/free_map.h) beside a plain array of blocks. */
#include "tharness.h"

#include "../src/alloc/free_map.h"

#include <stdlib.h>
#include <string.h>

/* len[b]: the length of the range that begins at block b of the area, or 0; in[b]: whether b is
 * in a range. */
typedef struct {
    uint64_t  first, blocks;
    uint32_t *len;
    bool     *in;
    uint64_t  ranges;
    uint64_t  given;            /* ranges handed on, by all calls */
    unsigned  fail_after;       /* the call that comes after so many more fails; 0: none */
} area;

static uint64_t rnd(uint64_t *s, uint64_t n)
{
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return (*s >> 11) % n;
}

static stm_status area_source(void *owner, uint64_t from, uint64_t to,
                              stm_free_map_range_fn fn, void *ctx)
{
    area *a = owner;
    if (a->fail_after != 0u && --a->fail_after == 0u) return STM_ENOMEM;
    for (uint64_t b = from - a->first; b < to - a->first && b < a->blocks; ) {
        if (a->len[b] == 0u) {
            b++;
            continue;
        }
        a->given++;
        if (fn(a->first + b, a->len[b], ctx) != 0) return STM_OK;
        b += a->len[b];
    }
    return STM_OK;
}

static area area_new(uint64_t first, uint64_t blocks)
{
    area a = { .first = first, .blocks = blocks,
               .len = calloc(blocks, sizeof *a.len), .in = calloc(blocks, sizeof *a.in) };
    STM_ASSERT_TRUE(a.len && a.in);
    return a;
}

static void area_free(area *a)
{
    free(a->len);
    free(a->in);
}

static void area_take(area *a, uint64_t b, uint64_t len)
{
    a->len[b] = (uint32_t)len;
    for (uint64_t i = 0; i < len; i++) a->in[b + i] = true;
    a->ranges++;
}

static uint64_t area_give(area *a, uint64_t b)
{
    const uint64_t len = a->len[b];
    a->len[b] = 0u;
    for (uint64_t i = 0; i < len; i++) a->in[b + i] = false;
    a->ranges--;
    return len;
}

static uint64_t area_run_end(const area *a, uint64_t b)
{
    while (b < a->blocks && !a->in[b]) b++;
    return b;
}

static bool wanted(stm_free_map_want w, uint64_t len)
{
    return w.skips && len == w.least + 1u ? false : len >= w.least;
}

/* The answer of a search from block `at` of the area on. */
static bool area_first(const area *a, uint64_t at, stm_free_map_want w, stm_free_run *out)
{
    for (uint64_t b = 0; b < a->blocks; ) {
        const uint64_t end = area_run_end(a, b);
        if (end > b && b >= at && wanted(w, end - b)) {
            *out = (stm_free_run){ a->first + b, end - b };
            return true;
        }
        b = end + 1u;
    }
    return false;
}

static void same_first(stm_free_map *m, const area *a, uint64_t at, stm_free_map_want w)
{
    stm_free_run is = { 0, 0 }, should = { 0, 0 };
    const bool there = area_first(a, at, w, &should);
    const stm_status s = stm_free_map_first(m, a->first + at, w, &is);
    if (s == (there ? STM_OK : STM_ENOENT) && is.start == should.start && is.len == should.len) return;
    fprintf(stderr, "from %llu, %llu or more%s: %s, %llu+%llu and not %llu+%llu\n",
            (unsigned long long)at, (unsigned long long)w.least, w.skips ? " but not one more" : "",
            stm_strerror(s), (unsigned long long)is.start, (unsigned long long)is.len,
            (unsigned long long)should.start, (unsigned long long)should.len);
    STM_ASSERT(false);
}

static void same_runs(stm_free_map *m, const area *a)
{
    uint64_t runs = 0, n = 0;
    for (uint64_t b = 0; b < a->blocks; ) {
        const uint64_t end = area_run_end(a, b);
        runs += end > b;
        b = end + 1u;
    }
    STM_ASSERT_OK(stm_free_map_runs(m, &n));
    STM_ASSERT_EQ(n, runs);
}

static void same_blocks(stm_free_map *m, const area *a, uint64_t *seed, bool all)
{
    for (uint64_t i = 0; i < (all ? a->blocks : 4u); i++) {
        const uint64_t b = all ? i : rnd(seed, a->blocks);
        stm_free_run is = { 0, 0 };
        const stm_status s = stm_free_map_run_of(m, a->first + b, &is);
        STM_ASSERT_EQ(s, a->in[b] ? STM_ENOENT : STM_OK);
        if (s != STM_OK) continue;
        uint64_t from = b;
        while (from > 0u && !a->in[from - 1u]) from--;
        STM_ASSERT_EQ(is.start, a->first + from);
        STM_ASSERT_EQ(is.len, area_run_end(a, b) - from);
    }
}

static void same_firsts(stm_free_map *m, const area *a, uint64_t *seed, bool all)
{
    for (unsigned i = 0; i < (all ? 24u : 6u); i++) {
        const uint64_t at = rnd(seed, 3u) == 0u ? 0u : rnd(seed, a->blocks), l = 1u + rnd(seed, 12u);
        const uint64_t any = 1u + rnd(seed, a->blocks);
        const stm_free_map_want w[4] = { { l, false }, { l, true }, { any, false }, { any, true } };
        for (unsigned k = 0; k < 4u; k++) same_first(m, a, at, w[k]);
    }
}

/* Any of the three may be the first to be asked behind a change. */
static void same_everywhere(stm_free_map *m, const area *a, uint64_t *seed, bool all)
{
    const uint64_t o = rnd(seed, 3u);
    if (o == 0u) same_runs(m, a);
    if (o <= 1u) same_blocks(m, a, seed, all);
    same_firsts(m, a, seed, all);
    if (o == 2u) same_blocks(m, a, seed, all);
    if (o != 0u) same_runs(m, a);
}

/* Every range is given back and others are taken; the map hears of none. */
static void area_others(area *a, uint64_t *seed, uint64_t longest)
{
    for (uint64_t b = 0; b < a->blocks; b++)
        if (a->len[b] != 0u) (void)area_give(a, b);
    for (uint64_t b = rnd(seed, 9u); b < a->blocks; b += 1u + rnd(seed, 9u)) {
        uint64_t len = 1u + rnd(seed, longest);
        if (len > a->blocks - b) len = a->blocks - b;
        area_take(a, b, len);
        b += len - 1u;
    }
}

/* An area of up to a few hundred blocks, in regions of 1 to 64, is filled, thinned out and
 * filled again; after each change each question is asked. */
static void one_walk(uint64_t seed, unsigned bits, uint64_t blocks, uint64_t longest, unsigned steps,
                     bool failing)
{
    area a = area_new(1000u + rnd(&seed, 100u), blocks);
    stm_free_map *m = stm_free_map_new(a.first, a.first + blocks - 1u, bits, area_source, &a);
    STM_ASSERT_TRUE(m != NULL);
    if (!m) return;
    same_everywhere(m, &a, &seed, true);
    unsigned fill = 70u;
    for (unsigned i = 0; i < steps; i++) {
        if (i % 60u == 0u) fill = 20u + (unsigned)rnd(&seed, 70u);
        /* Several changes between two questions, now and then. */
        for (uint64_t k = rnd(&seed, 4u) == 0u ? 1u + rnd(&seed, 9u) : 1u; k > 0u; k--) {
            const uint64_t b = rnd(&seed, blocks);
            if (rnd(&seed, 100u) < fill) {
                const uint64_t end = area_run_end(&a, b);
                if (end == b) continue;
                uint64_t len = 1u + rnd(&seed, longest);
                if (len > end - b || rnd(&seed, 5u) == 0u) len = end - b;
                area_take(&a, b, len);
                stm_free_map_taken(m, a.first + b, len);
            } else {
                uint64_t from = b;
                while (from < blocks && a.len[from] == 0u) from++;
                if (from == blocks) continue;
                stm_free_map_given(m, a.first + from, area_give(&a, from));
            }
        }
        if (rnd(&seed, 30u) == 0u) {
            area_others(&a, &seed, longest);
            stm_free_map_reset(m);
        }
        if (failing && rnd(&seed, 3u) == 0u) {
            /* A search that cannot read says so, and the next one is right. */
            stm_free_run is;
            const stm_free_map_want any = { 1u, false };
            a.fail_after = 1u + (unsigned)rnd(&seed, 3u);
            const stm_status s = stm_free_map_first(m, a.first, any, &is);
            STM_ASSERT_TRUE(s == STM_ENOMEM || a.fail_after != 0u);
            a.fail_after = 0u;
        }
        same_everywhere(m, &a, &seed, i % 16u == 0u);
    }
    stm_free_map_free(m);
    area_free(&a);
}

STM_TEST(free_map_answers_as_the_blocks_do)
{
    for (uint64_t s = 1; s <= 260u; s++)
        one_walk(s * UINT64_C(0x9E3779B97F4A7C15), (unsigned)(s % 7u), 1u + s * 37u % 300u,
                 1u + s * 13u % 40u, 120u, s % 3u == 0u);
}

/* Runs of about the same length, longer than a region or not, and some over many regions. */
STM_TEST(free_map_long_runs)
{
    for (uint64_t s = 1; s <= 12u; s++) {
        uint64_t seed = s * UINT64_C(0xD1B54A32D192ED03);
        area a = area_new(77u, 6000u);
        stm_free_map *m = stm_free_map_new(77u, 77u + 5999u, (unsigned)(s % 6u) + 1u, area_source, &a);
        STM_ASSERT_TRUE(m != NULL);
        if (!m) return;
        for (uint64_t b = 0; b + 90u < a.blocks; ) {
            const uint64_t gap = rnd(&seed, 4u) == 0u ? rnd(&seed, 900u) : 58u + rnd(&seed, 10u);
            const uint64_t len = 1u + rnd(&seed, rnd(&seed, 6u) == 0u ? 300u : 4u);
            if (b + gap + len > a.blocks) break;
            area_take(&a, b + gap, len);
            stm_free_map_taken(m, 77u + b + gap, len);
            b += gap + len;
        }
        for (uint64_t l = 55u; l < 72u; l++)
            for (uint64_t at = 0; at < a.blocks; at += 1u + rnd(&seed, 400u)) {
                const stm_free_map_want least = { l, false }, but_one = { l, true };
                same_first(m, &a, at, least);
                same_first(m, &a, at, but_one);
            }
        stm_free_map_free(m);
        area_free(&a);
    }
}

/* What a search costs does not grow with the ranges: it reads the regions that have changed, the one
 * it begins inside of and the one that has the run. */
STM_TEST(free_map_a_search_reads_a_few_regions)
{
    enum { BITS = 10, BLOCKS = 1 << 20 };
    area a = area_new(256u, BLOCKS);
    stm_free_map *m = stm_free_map_new(256u, 256u + BLOCKS - 1u, BITS, area_source, &a);
    STM_ASSERT_TRUE(m != NULL);
    if (!m) return;
    /* 209,000 ranges of 4 blocks with 1 free between them, and one place for 5. */
    const uint64_t hole = BLOCKS / 5u * 4u / 5u * 5u;
    for (uint64_t b = 0; b + 5u <= BLOCKS; b += 5u)
        if (b != hole) area_take(&a, b, 4u);
    stm_free_run is;
    const stm_free_map_want five = { 5u, true };
    STM_ASSERT_ERR(stm_free_map_first(m, 256u, five, &is), STM_ENOENT);
    const stm_free_map_want six = { 6u, true };
    for (unsigned i = 0; i < 50u; i++) {
        const uint64_t before = a.given;
        STM_ASSERT_OK(stm_free_map_first(m, 256u, six, &is));
        STM_ASSERT_EQ(is.start, 256u + hole - 1u);
        STM_ASSERT_EQ(is.len, 6u);
        area_take(&a, hole, 4u);
        stm_free_map_taken(m, 256u + hole, 4u);
        STM_ASSERT_ERR(stm_free_map_first(m, 256u, six, &is), STM_ENOENT);
        stm_free_map_given(m, 256u + hole, area_give(&a, hole));
        STM_ASSERT_TRUE(a.given - before < 5u * (1u << BITS) / 5u + 5u);
    }
    stm_free_map_free(m);
    area_free(&a);
}

/* As many runs of 1 block too many as there are ranges cost a search nothing, whatever the length. */
STM_TEST(free_map_a_search_passes_over_what_is_one_too_long)
{
    enum { BITS = 10, BLOCKS = 1 << 20 };
    for (uint64_t n = 3u; n <= 300u; n = n * 3u + 7u) {
        area a = area_new(256u, BLOCKS);
        stm_free_map *m = stm_free_map_new(256u, 256u + BLOCKS - 1u, BITS, area_source, &a);
        STM_ASSERT_TRUE(m != NULL);
        if (!m) return;
        /* Gaps of n + 1, with no other in the area but the one that a test makes in its last part. */
        const uint64_t each = n + 2u, all = BLOCKS / each;
        for (uint64_t i = 0; i < all; i++) area_take(&a, i * each, 1u);
        if (all * each < BLOCKS) area_take(&a, all * each, BLOCKS - all * each);
        const stm_free_map_want exact = { n, true }, more = { n + 1u, false }, longer = { n + 2u, false };
        stm_free_run is;
        STM_ASSERT_ERR(stm_free_map_first(m, 0u, exact, &is), STM_ENOENT);
        const uint64_t before = a.given, last = 256u + (all - 1u) * each;
        STM_ASSERT_ERR(stm_free_map_first(m, 0u, exact, &is), STM_ENOENT);
        STM_ASSERT_ERR(stm_free_map_first(m, 0u, longer, &is), STM_ENOENT);
        STM_ASSERT_EQ(a.given, before);
        STM_ASSERT_OK(stm_free_map_first(m, 0u, more, &is));
        STM_ASSERT_TRUE(is.start == 257u && is.len == n + 1u);
        /* One of n behind them all, and then one of n + 2. */
        const uint64_t b = (all - 2u) * each;
        area_take(&a, b + 1u, 1u);
        stm_free_map_taken(m, 256u + b + 1u, 1u);
        STM_ASSERT_OK(stm_free_map_first(m, 0u, exact, &is));
        STM_ASSERT_TRUE(is.start == 256u + b + 2u && is.len == n);
        stm_free_map_given(m, 256u + b + 1u, area_give(&a, b + 1u));
        stm_free_map_given(m, last, area_give(&a, (all - 1u) * each));
        STM_ASSERT_OK(stm_free_map_first(m, 0u, exact, &is));
        STM_ASSERT_TRUE(is.start == 256u + b + 1u && is.len == 2u * (n + 1u) + 1u);
        STM_ASSERT_TRUE(a.given - before < 12u * (1u << BITS) / each + 40u);
        stm_free_map_free(m);
        area_free(&a);
    }
}

/* Runs of n - 2, n - 1 and n + 1 blocks, in each order, three to a region or one: a node knows that none
 * of them has n, so nothing is read, wherever the search begins. */
STM_TEST(free_map_a_search_reads_nothing_in_vain)
{
    enum { BITS = 6, REGION = 1 << BITS, REGIONS = 12, N = 6 };
    static const unsigned len[6][3] = { { 4, 5, 7 }, { 4, 7, 5 }, { 5, 4, 7 }, { 5, 7, 4 }, { 7, 4, 5 }, { 7, 5, 4 } };
    for (unsigned i = 0; i < 12u; i++) {
        area a = area_new(256u, REGIONS * REGION);
        stm_free_map *m = stm_free_map_new(256u, 256u + REGIONS * REGION - 1u, BITS, area_source, &a);
        STM_ASSERT_TRUE(m != NULL);
        if (!m) return;
        for (unsigned r = 0; r < REGIONS; r++) {
            uint64_t b = r * REGION;
            for (unsigned k = i < 6u ? 0u : r % 3u; k < (i < 6u ? 3u : r % 3u + 1u); k++) {
                area_take(&a, b, 1u);
                b += 1u + len[i % 6u][k];
            }
            area_take(&a, b, (r + 1u) * REGION - b);
        }
        const stm_free_map_want exact = { N, true }, longer = { N + 2u, false }, any = { N, false };
        stm_free_run is;
        STM_ASSERT_ERR(stm_free_map_first(m, 0u, exact, &is), STM_ENOENT);
        const uint64_t before = a.given;
        for (uint64_t at = 256u; at < 256u + REGIONS * REGION; at++) {
            STM_ASSERT_ERR(stm_free_map_first(m, at, exact, &is), STM_ENOENT);
            STM_ASSERT_ERR(stm_free_map_first(m, at, longer, &is), STM_ENOENT);
        }
        STM_ASSERT_EQ(a.given, before);
        STM_ASSERT_OK(stm_free_map_first(m, 0u, any, &is));
        STM_ASSERT_EQ(is.len, (uint64_t)N + 1u);
        stm_free_map_free(m);
        area_free(&a);
    }
}

typedef struct {
    const stm_free_run *r;
    size_t              n;
    unsigned            asked;
} few;

static stm_status few_source(void *owner, uint64_t from, uint64_t to, stm_free_map_range_fn fn, void *ctx)
{
    few *f = owner;
    f->asked++;
    for (size_t i = 0; i < f->n; i++)
        if (f->r[i].start >= from && f->r[i].start < to && fn(f->r[i].start, f->r[i].len, ctx) != 0) break;
    return STM_OK;
}

/* 4 PiB: the regions are larger than was asked for, so that they are no more than 65,536. */
STM_TEST(free_map_of_a_large_area)
{
    const uint64_t k = UINT64_C(1) << 40, first = 99u, last = first + k + 6u;
    const stm_free_run taken[] = { { first + 7u, 1u }, { first + 12u, UINT32_MAX }, { first + (k >> 1), 30u },
                                   { first + (k >> 1) + 90u, 3u }, { last - 4u, 1u } };
    few f = { taken, sizeof taken / sizeof *taken, 0u };
    stm_free_map *m = stm_free_map_new(first, last, 20u, few_source, &f);
    STM_ASSERT_TRUE(m != NULL);
    if (!m) return;
    uint64_t n = 0;
    STM_ASSERT_OK(stm_free_map_runs(m, &n));
    STM_ASSERT_EQ(n, 6u);
    STM_ASSERT_TRUE(f.asked <= (1u << 16) + 1u);        /* each region once, and all for the covers */
    uint64_t at = first;
    for (size_t i = 0; i <= f.n; i++) {
        const uint64_t end = i < f.n ? taken[i].start : last + 1u;
        const stm_free_map_want any = { 1u, false }, all = { end - at, false };
        stm_free_run is;
        STM_ASSERT_OK(stm_free_map_first(m, at, any, &is));
        STM_ASSERT_TRUE(is.start == at && is.len == end - at);
        STM_ASSERT_OK(stm_free_map_first(m, at, all, &is));
        STM_ASSERT_TRUE(is.start == at && is.len == end - at);
        STM_ASSERT_OK(stm_free_map_run_of(m, at + (end - at) / 2u, &is));
        STM_ASSERT_TRUE(is.start == at && is.len == end - at);
        if (i < f.n) at = end + taken[i].len;
    }
    const stm_free_map_want four = { 4u, true }, sixty = { 60u, true };
    stm_free_run is;
    STM_ASSERT_OK(stm_free_map_first(m, first + 1u, four, &is));
    STM_ASSERT_TRUE(is.start == first + 8u && is.len == 4u);
    STM_ASSERT_OK(stm_free_map_first(m, first + 9u, four, &is));
    STM_ASSERT_TRUE(is.start == first + 12u + UINT32_MAX && is.len == (k >> 1) - 12u - UINT32_MAX);
    STM_ASSERT_OK(stm_free_map_first(m, last - 4u, four, &is));
    STM_ASSERT_TRUE(is.start == last - 3u && is.len == 4u);
    STM_ASSERT_OK(stm_free_map_first(m, first + (k >> 1) + 1u, sixty, &is));
    STM_ASSERT_TRUE(is.start == first + (k >> 1) + 30u && is.len == 60u);
    stm_free_map_free(m);
}

STM_TEST(free_map_of_nothing)
{
    area a = area_new(5u, 1u);
    STM_ASSERT_TRUE(stm_free_map_new(6u, 5u, 0u, area_source, &a) == NULL);
    STM_ASSERT_TRUE(stm_free_map_new(5u, UINT64_MAX, 0u, area_source, &a) == NULL);
    STM_ASSERT_TRUE(stm_free_map_new(5u, 5u, 0u, NULL, &a) == NULL);
    stm_free_map *m = stm_free_map_new(5u, 5u, 0u, area_source, &a);
    STM_ASSERT_TRUE(m != NULL);
    if (!m) return;
    /* What lies outside the area is nobody's, also where a range reaches out of it. */
    stm_free_map_taken(m, 0u, 5u);
    stm_free_map_taken(m, 6u, 9u);
    stm_free_run is;
    const stm_free_map_want one = { 1u, false };
    STM_ASSERT_OK(stm_free_map_first(m, 0u, one, &is));
    STM_ASSERT_TRUE(is.start == 5u && is.len == 1u);
    for (uint64_t at = 6u; at != 0u; at = at < UINT64_MAX / 3u ? at * 3u : at == UINT64_MAX ? 0u : UINT64_MAX)
        STM_ASSERT_ERR(stm_free_map_first(m, at, one, &is), STM_ENOENT);
    STM_ASSERT_ERR(stm_free_map_run_of(m, 4u, &is), STM_ENOENT);
    STM_ASSERT_ERR(stm_free_map_run_of(m, 6u, &is), STM_ENOENT);
    stm_free_map_free(m);
    stm_free_map_free(NULL);
    area_free(&a);
}

STM_TEST_MAIN("free_map")
