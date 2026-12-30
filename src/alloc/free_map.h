/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_free_map: where the free runs of a data area lie, for the first one that takes a request
 * in O(log n) and not by a scan of every range (05-bootstrap-alloc.md, "The map of the free
 * runs"). It holds no range itself: the owner's tree has them, and gives those of one region
 * when something in it has changed.
 *
 * The area is cut into regions of equal size, and over them stands a binary tree. A node says
 * of its blocks how many are free at its two edges, and of the runs that touch neither edge
 * the longest, whether there is one of 1 block less, and how many they are. That is exact, and
 * a node follows from its two halves.
 *
 * The memory is taken when the map is made: no change of it can fail. A question reads what
 * has changed first; where that fails, the error is its answer and the next one reads it.
 * The owner's lock is the map's.
 */
#ifndef STRATUM_ALLOC_FREE_MAP_H
#define STRATUM_ALLOC_FREE_MAP_H

#include <stratum/types.h>

#include <stdbool.h>
#include <stdint.h>

typedef struct stm_free_map stm_free_map;

/* One range of the owner's; nonzero ends the walk. */
typedef int (*stm_free_map_range_fn)(uint64_t start, uint64_t len, void *ctx);

/* The owner's ranges that begin in [from, to), in the order of their starts, to `fn`. */
typedef stm_status (*stm_free_map_source)(void *owner, uint64_t from, uint64_t to,
                                          stm_free_map_range_fn fn, void *ctx);

/* Of the blocks [first, last]. `bits`: a region has at least 2^bits blocks. NULL: no memory, or
 * no area. */
stm_free_map *stm_free_map_new(uint64_t first, uint64_t last, unsigned bits,
                               stm_free_map_source source, void *owner);
void stm_free_map_free(stm_free_map *m);

/* The owner has this range now, or has it no more. */
void stm_free_map_taken(stm_free_map *m, uint64_t start, uint64_t len);
void stm_free_map_given(stm_free_map *m, uint64_t start, uint64_t len);

/* All of the owner's ranges are others. The next question reads them. */
void stm_free_map_reset(stm_free_map *m);

/* The length of a run that is looked for: `least` blocks (1 or more) or any more than that, but,
 * where it `skips` one, not `least` + 1. */
typedef struct {
    uint64_t least;
    bool     skips;
} stm_free_map_want;

typedef struct {
    uint64_t start, len;
} stm_free_run;

/* The first whole free run that begins at or behind `at` and has a length that is wanted;
 * STM_ENOENT if there is none. This and the calls below: any other error is the source's. */
STM_MUST_USE
stm_status stm_free_map_first(stm_free_map *m, uint64_t at, stm_free_map_want want,
                              stm_free_run *out);

/* The whole free run that `block` lies in; STM_ENOENT if it is in a range or not of the area. */
STM_MUST_USE
stm_status stm_free_map_run_of(stm_free_map *m, uint64_t block, stm_free_run *out);

/* How many free runs there are. */
STM_MUST_USE
stm_status stm_free_map_runs(stm_free_map *m, uint64_t *out_n);

#endif /* STRATUM_ALLOC_FREE_MAP_H */
