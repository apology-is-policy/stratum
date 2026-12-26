/* SPDX-License-Identifier: GPL-3.0-or-later */
/* What deleted snapshots give back, kept for a test to look at. */
#ifndef STRATUM_TESTS_SNAPSHOT_LISTS_H
#define STRATUM_TESTS_SNAPSHOT_LISTS_H

#include "tharness.h"
#include <stratum/snapshot.h>

#include <stdlib.h>
#include <string.h>

/* Each kind in the order it came. */
typedef struct {
    uint64_t *blocks, *nodes;
    uint8_t (*chunks)[STM_SNAP_HASH_LEN];
    size_t    n_blocks, n_nodes, n_chunks;
} t_given;

static inline void t_given_block(void *ctx, uint64_t paddr)
{
    t_given *g = ctx;
    g->blocks = realloc(g->blocks, (g->n_blocks + 1u) * sizeof *g->blocks);
    STM_ASSERT_TRUE(g->blocks != NULL);
    g->blocks[g->n_blocks++] = paddr;
}

static inline void t_given_node(void *ctx, uint64_t paddr)
{
    t_given *g = ctx;
    g->nodes = realloc(g->nodes, (g->n_nodes + 1u) * sizeof *g->nodes);
    STM_ASSERT_TRUE(g->nodes != NULL);
    g->nodes[g->n_nodes++] = paddr;
}

static inline void t_given_chunk(void *ctx, const uint8_t hash[STM_SNAP_HASH_LEN],
                          uint64_t n)
{
    t_given *g = ctx;
    STM_ASSERT_TRUE(n != 0u && n < 1000u);
    g->chunks = realloc(g->chunks, (g->n_chunks + (size_t)n) * sizeof *g->chunks);
    STM_ASSERT_TRUE(g->chunks != NULL);
    while (n-- != 0u) memcpy(g->chunks[g->n_chunks++], hash, STM_SNAP_HASH_LEN);
}

static const stm_snapshot_reclaim_ops T_GIVEN_OPS = {
    .free_block = t_given_block,
    .free_node  = t_given_node,
    .deref_cold = t_given_chunk,
};

static inline size_t t_given_n(const t_given *g)
{
    return g->n_blocks + g->n_nodes + g->n_chunks;
}

static inline void t_given_free(t_given *g)
{
    free(g->blocks);
    free(g->nodes);
    free(g->chunks);
    memset(g, 0, sizeof *g);
}

static inline bool t_has(const uint64_t *v, size_t n, uint64_t p)
{
    for (size_t i = 0; i < n; i++)
        if (v[i] == p) return true;
    return false;
}

/* Steps until nothing is owed. */
static inline void t_snap_collect_all(stm_snapshot_index *idx, t_given *g)
{
    for (unsigned i = 0; stm_snapshot_index_owes(idx); i++) {
        STM_ASSERT_TRUE(i < 100000u);
        STM_ASSERT_OK(stm_snapshot_collect(idx, 256u, &T_GIVEN_OPS, g, NULL));
    }
}

/* The delete and all it owes. */
static inline stm_status t_snap_delete(stm_snapshot_index *idx, uint64_t id,
                                       t_given *g)
{
    stm_status s = stm_snapshot_delete(idx, id);
    if (s == STM_OK) t_snap_collect_all(idx, g);
    return s;
}

#endif /* STRATUM_TESTS_SNAPSHOT_LISTS_H */
