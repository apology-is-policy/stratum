/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The map of the free runs (free_map.h). */
#include "free_map.h"

#include <stdlib.h>
#include <string.h>

/* At most this many regions, whatever the size of the area. */
#define FM_REGIONS_MAX (UINT64_C(1) << 16)

/* Of the blocks under a node. One that is all free is `full`, and touches both edges. A node with
 * no region under it is all zero: no free block, like a wall behind the last region. */
typedef struct {
    uint64_t pre, suf;      /* free blocks at its beginning and at its end */
    uint64_t max;           /* of the runs that touch neither: the longest */
    uint64_t n;             /* how many they are */
    bool     below;         /* one of max - 1 blocks is among them; says nothing where max is 1 */
    bool     full;
} fm_node;

struct stm_free_map {
    uint64_t             first, end;    /* the area is [first, end) */
    unsigned             bits;          /* a region has 2^bits blocks, the last one maybe fewer */
    uint32_t             regions;
    uint32_t             leaves;        /* the next power of two */
    fm_node             *node;          /* [1] the root, [i]'s halves [2i] and [2i + 1] */
    uint64_t            *cover;         /* of each region: how many blocks from its first one on a
                                         * range has that begins before it; also past its end */
    uint32_t            *marked;        /* the regions that have changed since they were read */
    uint32_t             n_marked;
    bool                *is_marked;
    bool                 others;        /* since a reset no range has been read: no cover is right */
    stm_free_map_source  source;
    void                *owner;
};

/* ------------------------------------------------------------------ */
/* The tree.                                                           */
/* ------------------------------------------------------------------ */

static uint64_t fm_region_start(const stm_free_map *m, uint64_t r)
{
    return m->first + (r << m->bits);
}

/* The end of the area for the last region and what would lie behind it. */
static uint64_t fm_region_end(const stm_free_map *m, uint64_t r)
{
    return r + 1u < m->regions ? fm_region_start(m, r + 1u) : m->end;
}

/* Among the runs that touch neither edge there is one of `len` blocks too, and with `below` one of
 * len - 1. */
static void fm_inner_len(fm_node *n, uint64_t len, bool below)
{
    if (len > n->max) {
        n->below = below || n->max + 1u == len;
        n->max   = len;
    } else if (len == n->max) {
        n->below = n->below || below;
    } else if (len + 1u == n->max) {
        n->below = true;
    }
}

static void fm_inner_run(fm_node *n, uint64_t len)
{
    if (len == 0u) return;
    fm_inner_len(n, len, false);
    n->n++;
}

static fm_node fm_join(const fm_node *l, const fm_node *r)
{
    fm_node n = {
        .pre   = l->full ? l->pre + r->pre : l->pre,
        .suf   = r->full ? r->suf + l->suf : r->suf,
        .max   = l->max,
        .n     = l->n + r->n,
        .below = l->below,
        .full  = l->full && r->full,
    };
    fm_inner_len(&n, r->max, r->below);
    if (!l->full && !r->full) fm_inner_run(&n, l->suf + r->pre);
    return n;
}

/* Node `i` anew from its halves. */
static void fm_node_join(stm_free_map *m, uint32_t i)
{
    m->node[i] = fm_join(&m->node[2u * i], &m->node[2u * i + 1u]);
}

/* ------------------------------------------------------------------ */
/* What has changed.                                                   */
/* ------------------------------------------------------------------ */

static void fm_mark(stm_free_map *m, uint64_t r)
{
    if (m->is_marked[r]) return;
    m->is_marked[r] = true;
    m->marked[m->n_marked++] = (uint32_t)r;
}

/* What of [start, start + len) lies in the area; false: nothing. */
static bool fm_clip(const stm_free_map *m, uint64_t *start, uint64_t len, uint64_t *end)
{
    *end = len < m->end && *start < m->end - len ? *start + len : m->end;
    if (*start < m->first) *start = m->first;
    return *start < *end;
}

static void fm_change(stm_free_map *m, uint64_t start, uint64_t len, bool taken)
{
    uint64_t end = 0;
    if (!fm_clip(m, &start, len, &end)) return;
    const uint64_t r0 = (start - m->first) >> m->bits, r1 = (end - 1u - m->first) >> m->bits;
    fm_mark(m, r0);
    for (uint64_t r = r0 + 1u; r <= r1; r++) {
        m->cover[r] = taken ? end - fm_region_start(m, r) : 0u;
        fm_mark(m, r);
    }
}

void stm_free_map_taken(stm_free_map *m, uint64_t start, uint64_t len)
{
    fm_change(m, start, len, true);
}

void stm_free_map_given(stm_free_map *m, uint64_t start, uint64_t len)
{
    fm_change(m, start, len, false);
}

typedef struct {
    fm_node  n;
    uint64_t start, at;     /* the region's start; what is free next begins at `at` or behind */
    bool     any;           /* a block of the region is in a range */
} fm_region_ctx;

static int fm_region_range(uint64_t start, uint64_t len, void *ctx)
{
    fm_region_ctx *c = ctx;
    if (start > c->at) {
        if (c->any) fm_inner_run(&c->n, start - c->at);
        else c->n.pre = start - c->at;
    }
    c->any = true;
    if (start + len > c->at) c->at = start + len;
    return 0;
}

static stm_status fm_region_read(stm_free_map *m, uint64_t r)
{
    const uint64_t start = fm_region_start(m, r), end = fm_region_end(m, r);
    fm_region_ctx c = { .start = start, .at = start + m->cover[r], .any = m->cover[r] != 0u };
    stm_status s = c.at >= end ? STM_OK
                 : m->source(m->owner, start, end, fm_region_range, &c);
    if (s != STM_OK) return s;
    c.n.full = !c.any;
    c.n.suf  = c.at < end ? end - c.at : 0u;
    if (c.n.full) c.n.pre = c.n.suf;
    m->node[m->leaves + r] = c.n;
    return STM_OK;
}

static int fm_cover_range(uint64_t start, uint64_t len, void *ctx)
{
    fm_change(ctx, start, len, true);
    return 0;
}

/* Every marked region is read and the nodes above it are made anew. A region stays marked until
 * all that is above it is right, so an error leaves nothing wrong behind. */
static stm_status fm_fresh(stm_free_map *m)
{
    if (m->others) {
        memset(m->cover, 0, m->regions * sizeof *m->cover);
        stm_status s = m->source(m->owner, m->first, m->end, fm_cover_range, m);
        if (s != STM_OK) return s;
        m->others = false;
    }
    const uint32_t many = m->regions / 16u;
    if (m->n_marked > many && m->n_marked > 1u) {
        for (uint32_t i = 0; i < m->n_marked; i++) {
            stm_status s = fm_region_read(m, m->marked[i]);
            if (s != STM_OK) return s;
        }
        for (uint32_t i = m->leaves; --i != 0u; ) fm_node_join(m, i);
        while (m->n_marked != 0u) m->is_marked[m->marked[--m->n_marked]] = false;
        return STM_OK;
    }
    while (m->n_marked != 0u) {
        const uint32_t r = m->marked[m->n_marked - 1u];
        stm_status s = fm_region_read(m, r);
        if (s != STM_OK) return s;
        for (uint32_t i = (m->leaves + r) / 2u; i != 0u; i /= 2u) fm_node_join(m, i);
        m->is_marked[r] = false;
        m->n_marked--;
    }
    return STM_OK;
}

void stm_free_map_reset(stm_free_map *m)
{
    m->others = true;
    for (uint64_t r = 0; r < m->regions; r++) fm_mark(m, r);
}

stm_free_map *stm_free_map_new(uint64_t first, uint64_t last, unsigned bits,
                               stm_free_map_source source, void *owner)
{
    if (last < first || last == UINT64_MAX || !source) return NULL;
    const uint64_t blocks = last - first + 1u;
    while (bits < 63u && ((blocks - 1u) >> bits) >= FM_REGIONS_MAX) bits++;
    stm_free_map *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->first   = first;
    m->end     = last + 1u;
    m->bits    = bits;
    m->regions = (uint32_t)((blocks - 1u) >> bits) + 1u;
    m->leaves  = 1u;
    while (m->leaves < m->regions) m->leaves *= 2u;
    m->source  = source;
    m->owner   = owner;
    m->node      = calloc(2u * (size_t)m->leaves, sizeof *m->node);
    m->cover     = calloc(m->regions, sizeof *m->cover);
    m->marked    = calloc(m->regions, sizeof *m->marked);
    m->is_marked = calloc(m->regions, sizeof *m->is_marked);
    if (!m->node || !m->cover || !m->marked || !m->is_marked) {
        stm_free_map_free(m);
        return NULL;
    }
    stm_free_map_reset(m);
    return m;
}

void stm_free_map_free(stm_free_map *m)
{
    if (!m) return;
    free(m->node);
    free(m->cover);
    free(m->marked);
    free(m->is_marked);
    free(m);
}

/* ------------------------------------------------------------------ */
/* The search.                                                         */
/* ------------------------------------------------------------------ */

/* Goes from left to right. `run` is where the free run begins that reaches the place the search
 * stands at; at that place itself, if the block in front is taken. */
typedef struct {
    stm_free_map      *m;
    uint64_t           at;
    stm_free_map_want  want;
    uint64_t           run;
    bool               found;
    stm_free_run       is;
} fm_search;

static bool fm_wanted(const stm_free_map_want *w, uint64_t len)
{
    return len >= w->least && !(w->skips && len == w->least + 1u);
}

/* One that is longer than the length skipped is wanted, so only where that is the longest does it
 * matter whether there is one of 1 block less. */
static bool fm_has_wanted(const stm_free_map_want *w, const fm_node *n)
{
    return n->max >= w->least && (fm_wanted(w, n->max) || n->below);
}

/* The run that is open ends in front of block `end`. */
static bool fm_run_ends(fm_search *f, uint64_t end)
{
    if (end <= f->run || f->run < f->at || !fm_wanted(&f->want, end - f->run)) return false;
    f->is    = (stm_free_run){ .start = f->run, .len = end - f->run };
    f->found = true;
    return true;
}

static int fm_search_range(uint64_t start, uint64_t len, void *ctx)
{
    fm_search *f = ctx;
    if (fm_run_ends(f, start)) return 1;
    if (start + len > f->run) f->run = start + len;
    return 0;
}

/* Range by range through region `r`. */
static stm_status fm_search_region(fm_search *f, uint64_t r)
{
    const stm_free_map *m = f->m;
    const uint64_t start = fm_region_start(m, r), end = fm_region_end(m, r);
    if (m->cover[r] != 0u) f->run = start + m->cover[r];
    return f->run >= end ? STM_OK
         : m->source(m->owner, start, end, fm_search_range, f);
}

/* Node `i` over `count` regions from `r` on: stepped over, or gone into where a run lies that
 * is wanted. */
static stm_status fm_search_node(fm_search *f, uint32_t i, uint64_t r, uint64_t count)
{
    const stm_free_map *m = f->m;
    if (r >= m->regions) return STM_OK;
    const fm_node *n = &m->node[i];
    if (n->full) return STM_OK;
    if (fm_run_ends(f, fm_region_start(m, r) + n->pre)) return STM_OK;
    if (!fm_has_wanted(&f->want, n)) {
        f->run = (r + count < m->regions ? fm_region_start(m, r + count) : m->end) - n->suf;
        return STM_OK;
    }
    if (count == 1u) return fm_search_region(f, r);
    stm_status s = fm_search_node(f, 2u * i, r, count / 2u);
    if (s != STM_OK || f->found) return s;
    return fm_search_node(f, 2u * i + 1u, r + count / 2u, count / 2u);
}

/* How many free blocks lie in a row in front of region `r`, and from its end on. */
static uint64_t fm_free_before(const stm_free_map *m, uint64_t r)
{
    uint64_t n = 0;
    for (uint64_t i = m->leaves + r; i > 1u; i /= 2u) {
        if ((i & 1u) == 0u) continue;
        n += m->node[i - 1u].suf;
        if (!m->node[i - 1u].full) break;
    }
    return n;
}

static uint64_t fm_free_behind(const stm_free_map *m, uint64_t r)
{
    uint64_t n = 0;
    for (uint64_t i = m->leaves + r; i > 1u; i /= 2u) {
        if ((i & 1u) != 0u) continue;
        n += m->node[i + 1u].pre;
        if (!m->node[i + 1u].full) break;
    }
    return n;
}

stm_status stm_free_map_first(stm_free_map *m, uint64_t at, stm_free_map_want want,
                              stm_free_run *out)
{
    stm_status s = fm_fresh(m);
    if (s != STM_OK) return s;
    if (at < m->first) at = m->first;
    if (at >= m->end) return STM_ENOENT;
    const uint64_t r = (at - m->first) >> m->bits;
    fm_search f = { .m = m, .at = at, .want = want,
                    .run = fm_region_start(m, r) - fm_free_before(m, r) };
    /* What the first region has nowhere it has not behind `at` either. */
    s = fm_search_node(&f, m->leaves + (uint32_t)r, r, 1u);
    uint64_t first = r, count = 1u;
    for (uint32_t i = m->leaves + (uint32_t)r; s == STM_OK && !f.found && i > 1u; i /= 2u, count *= 2u) {
        if ((i & 1u) != 0u) first -= count;
        else s = fm_search_node(&f, i + 1u, first + count, count);
    }
    if (s != STM_OK) return s;
    if (!f.found && !fm_run_ends(&f, m->end)) return STM_ENOENT;
    *out = f.is;
    return STM_OK;
}

typedef struct {
    uint64_t block, from, to;   /* no range between them but one that has the block */
    bool     taken;
} fm_block_ctx;

static int fm_block_range(uint64_t start, uint64_t len, void *ctx)
{
    fm_block_ctx *c = ctx;
    if (start > c->block) {
        c->to = start;
        return 1;
    }
    c->from  = start + len;
    c->taken = c->block - start < len;
    return c->taken;
}

stm_status stm_free_map_run_of(stm_free_map *m, uint64_t block, stm_free_run *out)
{
    stm_status s = fm_fresh(m);
    if (s != STM_OK) return s;
    if (block < m->first || block >= m->end) return STM_ENOENT;
    const uint64_t r = (block - m->first) >> m->bits;
    const uint64_t start = fm_region_start(m, r), end = fm_region_end(m, r);
    fm_block_ctx c = { .block = block, .from = start + m->cover[r], .to = end };
    if (block < c.from) return STM_ENOENT;
    s = m->source(m->owner, start, end, fm_block_range, &c);
    if (s != STM_OK) return s;
    if (c.taken) return STM_ENOENT;
    if (c.from == start) c.from -= fm_free_before(m, r);
    if (c.to == end) c.to += fm_free_behind(m, r);
    *out = (stm_free_run){ .start = c.from, .len = c.to - c.from };
    return STM_OK;
}

stm_status stm_free_map_runs(stm_free_map *m, uint64_t *out_n)
{
    stm_status s = fm_fresh(m);
    if (s != STM_OK) return s;
    const fm_node *n = &m->node[1];
    *out_n = n->full ? 1u : n->n + (n->pre != 0u) + (n->suf != 0u);
    return STM_OK;
}
