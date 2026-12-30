/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Main allocator (Phase 3 chunk 4b).
 *
 *   see ARCHITECTURE §6 (Allocator model)
 *   see specs/allocator.tla (refcount + deferred-free)
 *
 * Layer diagram:
 *
 *        ┌──────────────────────────────────────────────────┐
 *        │  stm_alloc          (this file)                  │
 *        │    - data-area Bε-tree (stm_btree)               │
 *        │    - PENDING list for deferred-free              │
 *        │    - reserve / free / ref / commit               │
 *        └────┬─────────────────────────────────────────┬───┘
 *             │                                         │
 *             ▼                                         ▼
 *     ┌──────────────────────┐              ┌──────────────────────┐
 *     │  stm_bootstrap       │              │  stm_btree            │
 *     │  (chunk 4a, §6.5)    │              │  (Phase 2)            │
 *     │  bitmap-managed      │              │  in-memory Bε-tree,   │
 *     │  bootstrap pool      │              │  opaque keys and      │
 *     │  for tree nodes      │              │  values               │
 *     └──────────────────────┘              └──────────────────────┘
 *
 * Tree encoding:
 *
 *   Keys:   u64 start_block encoded as big-endian 8 bytes so
 *           stm_btree's lexicographic byte-string ordering matches
 *           numeric block ordering.
 *
 *   Values: 8 bytes, packed: le32 length_blocks || le32 refcount.
 *           Refcount ≥ 1 means ALLOCATED; refcount = 0 means PENDING
 *           (awaiting commit-sweep).
 *
 * Data-area geometry (single-device MVP):
 *
 *   data_first_block = (STM_BOOTSTRAP_OFFSET + bootstrap_size_bytes) / 4096
 *   data_last_block  = (layout_bytes - 2 x STM_LABEL_SIZE) / 4096 - 1
 *
 * The two tail labels sit at the end of the device's layout (ARCH 5.3.1),
 * the size its roster entry recorded when it joined the pool
 * (stm_bdev_layout_bytes), so the data area is bounded above by
 * `layout_bytes - 2 x STM_LABEL_SIZE`; space a device gained since stays
 * unused.
 *
 * Thread safety: one mutex per stm_alloc protects its trees and the PENDING
 * list. The trees have no lock of their own: a flush hands every record to
 * the image inside a scan of `tree`, and the image asks for records inside a
 * scan of its own, so a second lock here would be taken in both orders.
 */

#include <stratum/alloc.h>
#include <stratum/alloc_testing.h>
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree.h>
#include <stratum/btree_store.h>
#include <stratum/tree_image.h>
#include <stratum/crypto.h>
#include <stratum/sdarray.h>
#include <stratum/super.h>
#include <stratum/xor_filter.h>

#include "free_map.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ========================================================================= */
/* In-RAM state.                                                              */
/* ========================================================================= */

typedef struct pending_entry pending_entry;
struct pending_entry {
    uint64_t       start_block;     /* device block of the freed range   */
    uint64_t       length_blocks;
    uint64_t       free_gen;
    uint64_t       seq;             /* order it went PENDING, for barriers */
    bool           unnamed;         /* given up before a record named it, since the mount */
    pending_entry *next;
};

typedef struct alloc_barrier alloc_barrier;
struct alloc_barrier {
    uint64_t       token;
    uint64_t       seq;             /* first pending seq it keeps */
    alloc_barrier *next;
};

/* What stm_alloc_stats_get reports of the data area. */
typedef struct {
    uint64_t allocated_blocks, pending_blocks;
    uint64_t allocated_ranges, pending_ranges;
    uint64_t dirty_reserved, avail_blocks;
} alloc_pub;

struct stm_alloc {
    pthread_mutex_t lock;

    /* A copy of what the stats report as of the last release of `lock`, so
     * that reading them waits for no commit, which holds `lock` while it
     * writes the tree. Written under both locks by alloc_unlock, the only
     * release; pub_lock is a leaf held for the copy alone. */
    pthread_mutex_t pub_lock;
    alloc_pub       pub;

    stm_bdev       *bdev;           /* device underlying boot + tree I/O */
    stm_bootstrap  *boot;           /* internal node storage             */
    stm_btree   *tree;           /* data-area allocation tracker      */
    stm_free_map *map;           /* where the free runs between them lie */

    /* P5-3c: pool-level device_id this alloc belongs to. Stamped into
     * the top 16 bits of every paddr returned by stm_alloc_reserve,
     * and validated in the top 16 bits of every paddr passed to free /
     * ref / lookup. Defaults to 0 on create (legacy single-device
     * semantics). Set via stm_alloc_set_device_id BEFORE any reserve.
     * Multi-device pools (P5-3c+) call the setter on each additional
     * device's alloc; device 0 stays at the default. */
    uint16_t        device_id;

    uint64_t        data_first_block;  /* inclusive                      */
    uint64_t        data_last_block;   /* inclusive                      */
    uint64_t        data_total_blocks;

    pending_entry  *pending_head;
    uint64_t        pending_count;
    uint64_t        pending_blocks;
    uint64_t        pending_seq;    /* next seq a free stamps */

    /* Holds (stm_alloc_pin, stm_alloc_barrier_raise): in RAM only. pins
     * maps a run's start block to its pin count; created with the tree. */
    stm_btree   *pins;
    uint64_t        n_pinned;       /* distinct pinned starts */
    alloc_barrier  *barriers;
    uint64_t        next_barrier_token;
    uint64_t        serial;         /* unique per allocator in the process */
    /* O(1) mirror of the sum of refcount>=1 range lengths, so the free-block
     * count (total - allocated - pending) is a counter read, not a B-tree
     * scan. Maintained at reserve (+), unref-to-0 (-), recovery-rebuild, init.
     * allocated_ranges counts those ranges at the same places. */
    uint64_t        allocated_blocks;
    uint64_t        allocated_ranges;

    /* The dirty reservation (stm_alloc_dirty_reserve): blocks the dirty
     * buffer's drains will spend, held out of every other allocation once
     * guarded. drain_inflight counts what the drain allocated since the
     * last release: still inside dirty_reserved, already out of free. */
    bool            guarded;
    uint64_t        dirty_reserved;
    uint64_t        drain_inflight;

    /* The 1-block gaps and 1-block ranges the tree held at load: a bound
     * on the free blocks no allocation can use, since none takes fewer
     * than 2 and none since leaves such a gap. Kept out of the room. */
    uint64_t        singletons;

    /* `tree` on the disk, record for record, in the device's own bootstrap
     * pool. What inserts, changes or deletes an entry of `tree` touches its
     * key here. */
    stm_tree_image      image;
    uint64_t            last_swept;     /* entries the last flush's sweep took */
    uint64_t            swept_blocks;   /* blocks every sweep so far gave back */
    uint64_t            sweep_from;     /* where one with no room for all goes on */
    stm_btree_crypt_ctx cx;         /* metadata_key is NULL until set */
    uint8_t             crypt_key[32];
    const uint8_t      *each_val;   /* the entry alloc_each stands at */
    uint8_t             rec[8];     /* alloc_record's answer */

    /* Starts of ranges reserved this commit as a whole free run: giving
     * one back restores a run, which no unreserve may otherwise cut. */
    uint64_t       *whole_starts;
    size_t          whole_n, whole_cap;

    /* Where the drain looks for a place until the next flush (stm_alloc_drain_pass):
     * 0, or behind one that took no write. A range placed there leaves the free
     * blocks in front of it as a run of their own. pass_open: such a run is admitted,
     * and none stands; pass_start: the range that made the last, or 0. pass_row: the
     * block behind the first of the places passed by since the drain last wrote to
     * one, or 0; pass_step: how far behind the last of them the mark stands;
     * pass_lapped: the search has started again from the front since. */
    uint64_t        pass_from, pass_start, pass_row, pass_step;
    bool            pass_open, pass_lapped;

    /* Chunk 4e: in-RAM acceleration over the data-area tree's set of
     * entry start_blocks (both ALLOCATED + PENDING). Lazy rebuild —
     * reserve/commit invalidate; the next query rebuilds under
     * `lock`. Free() and ref() don't invalidate: they change
     * refcount, not the set of start_blocks.
     *
     *   accel_sda       — Elias-Fano sorted set over start_blocks.
     *   accel_xor       — xor8 filter over start_blocks (fast
     *                     negative lookup: "is paddr X a start of
     *                     any tree entry?").
     *   accel_lengths   — parallel array of length_blocks, indexed
     *                     by sorted position (same ordering as
     *                     accel_sda). Enables range-containment via
     *                     sdarray rank + length comparison.
     *   accel_count     — size of both structures (m).
     *   accel_dirty     — structures may be stale; rebuild before
     *                     any query.
     */
    stm_sdarray    *accel_sda;
    stm_xor_filter *accel_xor;
    uint32_t       *accel_lengths;
    size_t          accel_count;
    bool            accel_dirty;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    unsigned        free_fail_n;
    stm_status      free_fail;
    unsigned        ref_fail_n;
    stm_status      ref_fail;
    uint64_t        accel_builds;
    bool            map_untold;      /* a reserve is kept from the map */
#endif
};

static uint64_t alloc_avail_locked(const stm_alloc *a);

static void alloc_publish_locked(stm_alloc *a)
{
    const alloc_pub p = {
        .allocated_blocks = a->allocated_blocks,
        .pending_blocks   = a->pending_blocks,
        .allocated_ranges = a->allocated_ranges,
        .pending_ranges   = a->pending_count,
        .dirty_reserved   = a->dirty_reserved,
        .avail_blocks     = alloc_avail_locked(a),
    };
    if (memcmp(&p, &a->pub, sizeof p) == 0) return;
    pthread_mutex_lock(&a->pub_lock);
    a->pub = p;
    pthread_mutex_unlock(&a->pub_lock);
}

/* Every release of a->lock: a change made under it cannot leave the stats
 * behind. */
static void alloc_unlock(stm_alloc *a)
{
    alloc_publish_locked(a);
    pthread_mutex_unlock(&a->lock);
}

/* ========================================================================= */
/* Key / value codec.                                                         */
/* ========================================================================= */

/* Encode u64 as big-endian 8 bytes so that lex byte-string comparison
 * matches numeric comparison (stm_btree uses memcmp-style ordering). */
static inline void encode_key(uint64_t start_block, uint8_t out[8])
{
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)(start_block >> ((7 - i) * 8));
    }
}

static inline uint64_t decode_key(const uint8_t in[8])
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | in[i];
    return v;
}

/* Value: packed le32 length_blocks || le32 refcount. */
static inline void encode_val(uint32_t length_blocks, uint32_t refcount,
                               uint8_t out[8])
{
    le32 l = stm_store_le32(length_blocks);
    le32 r = stm_store_le32(refcount);
    memcpy(out,     l.v, 4);
    memcpy(out + 4, r.v, 4);
}

static inline void decode_val(const uint8_t in[8],
                               uint32_t *out_length, uint32_t *out_refcount)
{
    le32 l, r;
    memcpy(l.v, in,     4);
    memcpy(r.v, in + 4, 4);
    *out_length   = stm_load_le32(l);
    *out_refcount = stm_load_le32(r);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* ========================================================================= */
/* The counters' oracle: the tree they count.                                 */
/* ========================================================================= */

typedef struct {
    uint64_t allocated_blocks;
    uint64_t pending_blocks;
    uint64_t n_allocated;
    uint64_t n_pending;
    uint64_t cursor, runs;      /* free runs in front of `cursor` */
    bool     saw_bad_entry;
} stats_ctx;

static int stats_scan_cb(const void *key, size_t key_len,
                          const void *value, size_t value_len, void *ctx_)
{
    stats_ctx *ctx = ctx_;
    if (key_len != 8 || value_len != 8) {
        ctx->saw_bad_entry = true;
        return 1;
    }
    uint32_t length = 0, refcount = 0;
    decode_val(value, &length, &refcount);
    const uint64_t start = decode_key(key);
    if (start > ctx->cursor) ctx->runs++;
    ctx->cursor = start + length;
    if (refcount > 0) {
        ctx->allocated_blocks += length;
        ctx->n_allocated++;
    } else {
        ctx->pending_blocks += length;
        ctx->n_pending++;
    }
    return 0;
}

static void alloc_check_counters_locked(stm_alloc *a, const char *at)
{
    stats_ctx sc = { .cursor = a->data_first_block };
    if (stm_btree_scan(a->tree, NULL, 0, NULL, 0, stats_scan_cb, &sc)
            != STM_OK || sc.saw_bad_entry)
        return;
    uint64_t runs = 0;
    if (stm_free_map_runs(a->map, &runs) != STM_OK) return;
    if (sc.cursor <= a->data_last_block) sc.runs++;
    if (sc.runs != runs) {
        fprintf(stderr, "the map of the free runs drifted at a %s: %llu of them, tree %llu\n", at,
                (unsigned long long)runs, (unsigned long long)sc.runs);
        abort();
    }
    if (sc.allocated_blocks == a->allocated_blocks &&
        sc.pending_blocks == a->pending_blocks &&
        sc.n_allocated == a->allocated_ranges &&
        sc.n_pending == a->pending_count)
        return;
    fprintf(stderr, "allocator counters drifted at a %s: allocated %llu in "
            "%llu ranges, tree %llu in %llu; pending %llu in %llu, tree %llu "
            "in %llu\n", at,
            (unsigned long long)a->allocated_blocks,
            (unsigned long long)a->allocated_ranges,
            (unsigned long long)sc.allocated_blocks,
            (unsigned long long)sc.n_allocated,
            (unsigned long long)a->pending_blocks,
            (unsigned long long)a->pending_count,
            (unsigned long long)sc.pending_blocks,
            (unsigned long long)sc.n_pending);
    abort();
}

void stm_alloc_keep_reserves_from_the_map_for_test(stm_alloc *a)
{
    pthread_mutex_lock(&a->lock);
    a->map_untold = true;
    alloc_unlock(a);
}

stm_status stm_alloc_stats_scan_for_test(const stm_alloc *a,
                                         stm_alloc_stats *out)
{
    if (!a || !out) return STM_EINVAL;
    memset(out, 0, sizeof *out);
    stm_alloc *ma = (stm_alloc *)a;
    stats_ctx sc = { 0 };
    pthread_mutex_lock(&ma->lock);
    stm_status s = stm_btree_scan(ma->tree, NULL, 0, NULL, 0,
                                     stats_scan_cb, &sc);
    alloc_unlock(ma);
    if (s != STM_OK) return s;
    if (sc.saw_bad_entry) return STM_ECORRUPT;
    out->data_total_blocks     = a->data_total_blocks;
    out->data_allocated_blocks = sc.allocated_blocks;
    out->data_pending_blocks   = sc.pending_blocks;
    out->data_free_blocks      = a->data_total_blocks - sc.allocated_blocks -
                                 sc.pending_blocks;
    out->n_allocated_ranges    = sc.n_allocated;
    out->n_pending_ranges      = sc.n_pending;
    return STM_OK;
}
#endif

/* The bootstrap's 256-byte user_data slot is currently unused. Chunk 5d
 * stored an allocator-tree root there; R7d's P0-1 fix retired that
 * because ub_alloc_root (set by stm_sync_commit) is the sole
 * authoritative source. The slot remains in the bootstrap format for
 * future allocator metadata that doesn't belong in the uberblock. */

/* ========================================================================= */
/* Chunk 4e: in-RAM acceleration over the tree.                               */
/* ========================================================================= */

/* Release accel structures. Safe to call when accel_* are already
 * NULL (e.g. before the first rebuild). Caller discipline: either
 * holds a->lock, or is the close path (which holds the
 * single-threaded-close contract from R7b-P3-6). No _locked suffix
 * since both call sites are legitimate. */
static const stm_tree_image_source ALLOC_SRC;

static void accel_free(stm_alloc *a)
{
    stm_sdarray_free(a->accel_sda);
    stm_xor_filter_free(a->accel_xor);
    free(a->accel_lengths);
    a->accel_sda     = NULL;
    a->accel_xor     = NULL;
    a->accel_lengths = NULL;
    a->accel_count   = 0u;
}

/* Mark accel structures as needing rebuild. Does NOT free them
 * eagerly — the old structures stay valid and queryable on a
 * last-commit-accurate basis until the next query rebuilds. Callers
 * who want the current state MUST go through accel_ensure_fresh_locked.
 *
 * Why not free eagerly? Callers may issue a burst of reserves / frees
 * before querying; keeping the previous structures alive means we
 * don't pay repeated alloc/free churn inside the mutation path. */
static inline void accel_invalidate_locked(stm_alloc *a)
{
    a->accel_dirty = true;
}

/* Scan callback: populate a packed array of (start, length) pairs
 * in the order the tree yields them — which is sorted ascending by
 * start_block thanks to our big-endian key encoding. Caller pre-
 * allocates the buffers sized by n_allocated_ranges + n_pending_ranges. */
typedef struct {
    uint64_t *starts;
    uint32_t *lengths;
    size_t    cap;
    size_t    count;
    bool      saw_bad_entry;   /* R7b-style corruption flag     */
} accel_scan_ctx;

static int accel_scan_cb(const void *key, size_t key_len,
                          const void *value, size_t value_len,
                          void *ctx_)
{
    accel_scan_ctx *ctx = ctx_;
    if (key_len != 8 || value_len != 8) {
        ctx->saw_bad_entry = true;
        return 1;
    }
    if (ctx->count >= ctx->cap) {
        /* Tree grew between the count scan and this rebuild. Abort
         * and let the next query retry. Shouldn't happen under the
         * mutex, but defensive. */
        return 1;
    }
    uint64_t start = decode_key(key);
    uint32_t length = 0, refcount = 0;
    decode_val(value, &length, &refcount);

    /* Include BOTH ALLOCATED (refcount >= 1) AND PENDING (refcount == 0).
     * Both occupy blocks. */
    ctx->starts [ctx->count] = start;
    ctx->lengths[ctx->count] = length;
    ctx->count++;
    return 0;
}

/* Counter callback: just counts entries. Used to pre-size the buffers
 * before a real scan. */
static int accel_count_cb(const void *key,   size_t key_len,
                           const void *value, size_t value_len,
                           void *ctx_)
{
    (void)key; (void)value;
    if (key_len != 8 || value_len != 8) return 1;  /* corruption */
    (*(size_t *)ctx_)++;
    return 0;
}

/* Rebuild the in-RAM accel structures from the current tree contents.
 * Atomic-on-success: either both SDArray and xor filter are fresh, or
 * the previous (stale) structures are preserved. The `dirty` flag is
 * cleared only on full success.
 *
 * Called from query paths under a->lock. */
static stm_status accel_ensure_fresh_locked(stm_alloc *a)
{
    if (!a->accel_dirty) return STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    a->accel_builds++;
#endif

    /* Size first. */
    size_t n = 0u;
    stm_status s = stm_btree_scan(a->tree, NULL, 0, NULL, 0,
                                      accel_count_cb, &n);
    if (s != STM_OK) return s;

    /* Allocate scratch with +1 headroom so a tree that grew by one
     * entry between count and scan doesn't trip the cap guard. */
    uint64_t *starts  = NULL;
    uint32_t *lengths = NULL;
    if (n > 0u) {
        starts  = malloc((n + 1u) * sizeof *starts);
        lengths = malloc((n + 1u) * sizeof *lengths);
        if (!starts || !lengths) {
            free(starts); free(lengths);
            return STM_ENOMEM;
        }
    }

    accel_scan_ctx ctx = {
        .starts        = starts,
        .lengths       = lengths,
        .cap           = n,
        .count         = 0u,
        .saw_bad_entry = false,
    };
    s = stm_btree_scan(a->tree, NULL, 0, NULL, 0,
                          accel_scan_cb, &ctx);
    if (s != STM_OK || ctx.saw_bad_entry) {
        free(starts); free(lengths);
        return (ctx.saw_bad_entry) ? STM_ECORRUPT : s;
    }

    /* Build new structures. Both sdarray_build and xor_filter_build
     * copy the input, so it's safe to free starts/lengths after. The
     * SDArray domain is [0, data_last + 1) — enough to encode every
     * start_block in the data area. */
    stm_sdarray    *new_sda = NULL;
    stm_xor_filter *new_xor = NULL;
    uint32_t       *new_len = NULL;

    /* R7-P3-2: guard the +1 on data_last_block (unreachable in
     * practice since data_last <= device_size / block_size, but
     * defense-in-depth). If adding 1 would wrap to 0, clamp to
     * UINT64_MAX — the allocator-tree universe is bounded above
     * by this anyway. */
    uint64_t universe = a->data_last_block;
    if (universe < UINT64_MAX) universe += 1u;
    if (universe < a->data_first_block) universe = a->data_first_block + 1u;

    s = stm_sdarray_build(starts, ctx.count, universe, &new_sda);
    if (s != STM_OK) {
        free(starts); free(lengths);
        return s;
    }
    s = stm_xor_filter_build(starts, ctx.count, &new_xor);
    if (s != STM_OK) {
        stm_sdarray_free(new_sda);
        free(starts); free(lengths);
        return s;
    }
    if (ctx.count > 0u) {
        new_len = malloc(ctx.count * sizeof *new_len);
        if (!new_len) {
            stm_sdarray_free(new_sda);
            stm_xor_filter_free(new_xor);
            free(starts); free(lengths);
            return STM_ENOMEM;
        }
        memcpy(new_len, lengths, ctx.count * sizeof *new_len);
    }

    /* Commit: swap in new structures, free old. */
    accel_free(a);
    a->accel_sda     = new_sda;
    a->accel_xor     = new_xor;
    a->accel_lengths = new_len;
    a->accel_count   = ctx.count;
    a->accel_dirty   = false;

    free(starts);
    free(lengths);
    return STM_OK;
}

/* ========================================================================= */
/* Data-area geometry.                                                        */
/* ========================================================================= */

static stm_status data_area_for(uint64_t layout, uint64_t bootstrap_size_bytes,
                                 uint64_t *out_first_block,
                                 uint64_t *out_last_block)
{
    if (layout < (uint64_t)STM_LABEL_SIZE * 2u) return STM_ENOSPC;

    uint64_t head_end = STM_BOOTSTRAP_OFFSET + bootstrap_size_bytes;
    uint64_t tail_start = layout - (uint64_t)STM_LABEL_SIZE * 2u;
    if (head_end >= tail_start) return STM_ENOSPC;

    /* Round head_end UP to a block boundary (should already be aligned
     * since bootstrap_size is a multiple of 4 KiB and STM_BOOTSTRAP_OFFSET
     * is 1 MiB; belt-and-suspenders). */
    uint64_t first_block = (head_end + STM_UB_SIZE - 1) / STM_UB_SIZE;
    uint64_t last_block  = tail_start / STM_UB_SIZE;
    if (last_block == 0) return STM_ENOSPC;
    last_block -= 1;
    if (first_block > last_block) return STM_ENOSPC;

    *out_first_block = first_block;
    *out_last_block  = last_block;
    return STM_OK;
}

static stm_status compute_data_area(const stm_bdev *d, uint64_t bootstrap_size_bytes,
                                     uint64_t *out_first_block,
                                     uint64_t *out_last_block)
{
    if (!d) return STM_EINVAL;
    return data_area_for(stm_bdev_layout_bytes(d), bootstrap_size_bytes,
                         out_first_block, out_last_block);
}

stm_status stm_alloc_check_geometry(uint64_t layout_bytes,
                                    uint64_t bootstrap_size_bytes,
                                    uint64_t *out_bootstrap_bytes)
{
    uint64_t lo[STM_LABELS_PER_DEVICE];
    stm_status s = stm_label_offsets(layout_bytes, lo);
    uint64_t boot = 0;
    if (s == STM_OK)
        s = stm_bootstrap_size_for(layout_bytes, bootstrap_size_bytes, &boot);
    uint64_t first = 0, last = 0;
    if (s == STM_OK)
        s = data_area_for(layout_bytes, boot, &first, &last);
    if (s == STM_OK && out_bootstrap_bytes) *out_bootstrap_bytes = boot;
    return s;
}

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

typedef struct {
    stm_free_map_range_fn fn;
    void                 *ctx;
    bool                  saw_bad_entry;
} alloc_ranges_ctx;

static int alloc_ranges_cb(const void *key, size_t key_len, const void *value, size_t value_len,
                           void *ctx_)
{
    alloc_ranges_ctx *ctx = ctx_;
    if (key_len != 8 || value_len != 8) {
        ctx->saw_bad_entry = true;
        return 1;
    }
    uint32_t length = 0, refcount = 0;
    decode_val(value, &length, &refcount);
    (void)refcount;   /* PENDING (refcount=0) entries still occupy space */
    return ctx->fn(decode_key(key), length, ctx->ctx);
}

/* The tree's ranges, for the map of what is free between them. */
static stm_status alloc_ranges(void *owner, uint64_t from, uint64_t to,
                               stm_free_map_range_fn fn, void *ctx)
{
    const stm_alloc *a = owner;
    uint8_t lo[8], hi[8];
    encode_key(from, lo);
    encode_key(to, hi);
    alloc_ranges_ctx c = { .fn = fn, .ctx = ctx };
    stm_status s = stm_btree_scan(a->tree, lo, 8, hi, 8, alloc_ranges_cb, &c);
    return s == STM_OK && c.saw_bad_entry ? STM_ECORRUPT : s;
}

typedef struct {
    uint64_t start, end;
    bool     before;   /* a range begins in front of the place */
    bool     taken;    /* a range has a block of it */
} alloc_place;

static int alloc_place_cb(uint64_t start, uint64_t len, void *place_)
{
    alloc_place *p = place_;
    if (start < p->start) p->before = true;
    if (start < p->end && (start >= p->start || len > p->start - start)) p->taken = true;
    return p->taken;
}

/* STM_ECORRUPT when a range has a block of the `len` from `start`: one that begins there, or the last
 * one in front, which may reach in. That one is looked for in steps, since the tree has no way back: what
 * is read is the ranges in twice as many blocks as it begins in front of the place, or in 64. */
static stm_status alloc_place_is_free(stm_alloc *a, uint64_t start, uint64_t len)
{
    alloc_place p = { .start = start, .end = start + len };
    uint64_t to = p.end, step = 64u;
    do {
        const uint64_t behind = to < start ? to : start;
        const uint64_t from = behind > step ? behind - step : 0u;
        stm_status s = alloc_ranges(a, from, to, alloc_place_cb, &p);
        if (s != STM_OK) return s;
        to = from;
        step *= 2u;
    } while (to != 0u && !p.before && !p.taken);
    return p.taken ? STM_ECORRUPT : STM_OK;
}

/* A region of the map has 1,024 blocks at least: some hundred ranges are read again where one
 * has changed. */
#define MAP_REGION_BITS 10u

static stm_alloc *alloc_new(stm_bdev *d,
                             uint64_t data_first, uint64_t data_last,
                             stm_bootstrap *boot)
{
    /* P4-3b: ensure libsodium is initialized before any commit tries
     * to encrypt. Idempotent — real cost is paid once per process. */
    if (stm_crypto_init() != STM_OK) return NULL;

    stm_alloc *a = calloc(1, sizeof *a);
    if (!a) return NULL;
    a->bdev = d;

    if (pthread_mutex_init(&a->lock, NULL) != 0) {
        free(a);
        return NULL;
    }
    if (pthread_mutex_init(&a->pub_lock, NULL) != 0) {
        pthread_mutex_destroy(&a->lock);
        free(a);
        return NULL;
    }

    /* Chunk 4b MVP uses stm_btree's default opts. Production sizing
     * (ARCH §6.3.1 targets ~5000 entries per 128 KiB node) will be set
     * by chunk 5 once the on-disk node format exists and node sizes
     * are meaningful. */
    stm_btree_opts opts = stm_btree_opts_default();
    stm_btree *tree = NULL;
    if (stm_btree_new(&opts, &tree) != STM_OK) {
        pthread_mutex_destroy(&a->pub_lock);
        pthread_mutex_destroy(&a->lock);
        free(a);
        return NULL;
    }

    stm_btree *pins = NULL;
    if (stm_btree_new(&opts, &pins) != STM_OK) {
        stm_btree_free(tree);
        pthread_mutex_destroy(&a->pub_lock);
        pthread_mutex_destroy(&a->lock);
        free(a);
        return NULL;
    }
    stm_free_map *map = stm_free_map_new(data_first, data_last, MAP_REGION_BITS, alloc_ranges, a);
    if (!map) {
        stm_btree_free(pins);
        stm_btree_free(tree);
        pthread_mutex_destroy(&a->pub_lock);
        pthread_mutex_destroy(&a->lock);
        free(a);
        return NULL;
    }
    static _Atomic uint64_t next_serial = 1;

    a->map               = map;
    a->boot              = boot;
    a->tree              = tree;
    a->pins              = pins;
    a->serial            = atomic_fetch_add_explicit(&next_serial, 1,
                                                     memory_order_relaxed);
    a->next_barrier_token = 1;
    stm_tree_image_init(&a->image, &ALLOC_SRC, a, STM_TREE_IMAGE_ID_ALLOC);
    a->data_first_block  = data_first;
    a->data_last_block   = data_last;
    a->data_total_blocks = data_last - data_first + 1;
    alloc_publish_locked(a);
    return a;
}

stm_status stm_alloc_create(stm_bdev *d,
                             const uint64_t pool_uuid[2],
                             const uint64_t device_uuid[2],
                             uint64_t bootstrap_size_bytes,
                             stm_alloc **out_alloc)
{
    if (!d || !pool_uuid || !device_uuid || !out_alloc) return STM_EINVAL;

    /* Asked before the bootstrap pool is written: a refusal after it would
     * leave the device holding neither its old pool nor this one. */
    stm_status s = stm_alloc_check_geometry(stm_bdev_layout_bytes(d),
                                            bootstrap_size_bytes, NULL);
    if (s != STM_OK) return s;

    stm_bootstrap *boot = NULL;
    s = stm_bootstrap_create(d, pool_uuid, device_uuid,
                             bootstrap_size_bytes, &boot);
    if (s != STM_OK) return s;

    /* Recover the actual bootstrap size (it may differ from the
     * requested value because of defaulting). */
    stm_bootstrap_stats bstats;
    s = stm_bootstrap_stats_get(boot, &bstats);
    if (s != STM_OK) {
        stm_bootstrap_close(boot);
        return s;
    }
    uint64_t actual_boot_bytes = bstats.bootstrap_size_blocks * STM_UB_SIZE;

    uint64_t data_first = 0, data_last = 0;
    s = compute_data_area(d, actual_boot_bytes, &data_first, &data_last);
    if (s != STM_OK) {
        stm_bootstrap_close(boot);
        return s;
    }

    stm_alloc *a = alloc_new(d, data_first, data_last, boot);
    if (!a) {
        stm_bootstrap_close(boot);
        return STM_ENOMEM;
    }

    *out_alloc = a;
    return STM_OK;
}

/* Shared helper for both stm_alloc_open and stm_alloc_open_blank —
 * opens the bootstrap pool + computes data-area geometry + allocates
 * the stm_alloc handle with an empty tree. Does NOT touch user_data
 * or deserialize anything. */
static stm_status open_handle_bare(stm_bdev *d, stm_alloc **out_alloc)
{
    if (!d || !out_alloc) return STM_EINVAL;

    stm_bootstrap *boot = NULL;
    stm_status s = stm_bootstrap_open(d, &boot);
    if (s != STM_OK) return s;

    stm_bootstrap_stats bstats;
    s = stm_bootstrap_stats_get(boot, &bstats);
    if (s != STM_OK) {
        stm_bootstrap_close(boot);
        return s;
    }
    uint64_t actual_boot_bytes = bstats.bootstrap_size_blocks * STM_UB_SIZE;

    uint64_t data_first = 0, data_last = 0;
    s = compute_data_area(d, actual_boot_bytes, &data_first, &data_last);
    if (s != STM_OK) {
        stm_bootstrap_close(boot);
        return s;
    }

    stm_alloc *a = alloc_new(d, data_first, data_last, boot);
    if (!a) {
        stm_bootstrap_close(boot);
        return STM_ENOMEM;
    }

    *out_alloc = a;
    return STM_OK;
}

stm_status stm_alloc_open_blank(stm_bdev *d, stm_alloc **out_alloc)
{
    return open_handle_bare(d, out_alloc);
}

/* No flush is open, and a crypt context is set or nothing has been written. */
static void alloc_place_locked(stm_alloc *a)
{
    stm_tree_image_place(&a->image, a->boot, a->bdev, a->device_id, &a->cx);
}

stm_status stm_alloc_set_crypt_ctx(stm_alloc *a,
                                   const stm_btree_crypt_ctx *cx)
{
    if (!a || !stm_btree_crypt_ctx_keyed(cx)) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    /* A flush that a session before this one left open ends here. */
    stm_tree_image_abort(&a->image);
    memcpy(a->crypt_key, cx->metadata_key, sizeof a->crypt_key);
    a->cx = *cx;
    a->cx.metadata_key = a->crypt_key;
    alloc_place_locked(a);
    alloc_unlock(a);
    return STM_OK;
}

/* ---- What the image asks (caller holds a->lock). ---- */

static stm_status alloc_record(void *owner, const uint8_t *key,
                               const void **out_val, size_t *out_len)
{
    stm_alloc *a = owner;
    *out_len = sizeof a->rec;
    if (a->each_val) {              /* alloc_each stands at this record */
        *out_val = a->each_val;
        return STM_OK;
    }
    size_t len = 0;
    *out_val = a->rec;
    stm_status s = stm_btree_lookup(a->tree, key, 8, a->rec, sizeof a->rec,
                                       &len);
    return s == STM_OK && len != sizeof a->rec ? STM_ECORRUPT : s;
}

typedef struct {
    stm_alloc  *a;
    stm_status (*put)(void *ctx, const uint8_t *key);
    void       *ctx;
    stm_status  rc;
} alloc_each_ctx;

static int alloc_each_one(const void *key, size_t key_len, const void *value,
                          size_t value_len, void *ctx_)
{
    alloc_each_ctx *c = ctx_;
    if (key_len != 8 || value_len != sizeof c->a->rec) {
        c->rc = STM_ECORRUPT;
        return 1;
    }
    c->a->each_val = value;
    c->rc = c->put(c->ctx, key);
    c->a->each_val = NULL;
    return c->rc != STM_OK;
}

static stm_status alloc_each(void *owner,
                             stm_status (*put)(void *ctx, const uint8_t *key),
                             void *ctx)
{
    alloc_each_ctx c = { .a = owner, .put = put, .ctx = ctx, .rc = STM_OK };
    stm_status s = stm_btree_scan(c.a->tree, NULL, 0, NULL, 0,
                                     alloc_each_one, &c);
    return s != STM_OK ? s : c.rc;
}

static uint64_t alloc_records(void *owner)
{
    const stm_alloc *a = owner;
    return a->allocated_ranges + a->pending_count;
}

static const stm_tree_image_source ALLOC_SRC = {
    .key_len = 8, .record = alloc_record, .each = alloc_each,
    .count = alloc_records,
};

/* P7-CAS-3 R51 P1-1: callback used by a load to rebuild the
 * in-RAM pending_head from on-disk refcount=0 entries. Each tree
 * entry with refcount=0 is a PENDING range that was freed in some
 * prior gen but never swept (e.g., last cycle's auto-GC of a
 * refcount=0 CAS entry — the alloc_free landed PENDING in RAM,
 * the commit persisted the tree state with refcount=0, but the
 * pending_head entry was lost on unmount). Without this rebuild
 * pass, `stm_alloc_flush`'s sweep walks an empty pending_head and
 * never reclaims the on-disk PENDING entries — a cross-mount leak.
 *
 * `free_gen = root_gen` is the natural choice: the entry was at
 * refcount=0 by the time the tree was serialized at root_gen, so
 * `free_gen <= root_gen`. The next commit at gen >= root_gen+1
 * sweeps via the predicate `free_gen < committed_gen`. Conservative
 * vs storing the actual original free_gen (which we don't have on
 * disk; the tree value layout is just `length_blocks || refcount`).
 *
 * Caller holds a->lock. */
typedef struct {
    pending_entry **head;          /* the pending list */
    uint64_t        root_gen;      /* free_gen to stamp on emitted entries */
    uint64_t       *count_out;     /* its entries */
    uint64_t       *blocks_out;    /* and their blocks */
    uint64_t       *seq_io;        /* &a->pending_seq */
    uint64_t       *allocated_out; /* blocks of the refcount>=1 entries */
    uint64_t       *ranges_out;    /* and how many there are */
    uint64_t        cursor;        /* first block past the previous entry */
    uint64_t        singletons;    /* 1-block gaps + 1-block entries */
    stm_status      err;
} alloc_pending_rebuild_ctx;

static int alloc_pending_rebuild_cb(const void *key, size_t key_len,
                                       const void *value, size_t value_len,
                                       void *ctx_)
{
    alloc_pending_rebuild_ctx *ctx = ctx_;
    if (key_len != 8 || value_len != 8) {
        ctx->err = STM_ECORRUPT;
        return 1;
    }
    uint32_t length_blocks = 0, refcount = 0;
    decode_val(value, &length_blocks, &refcount);
    /* #40: the length==0 check now precedes the refcount branch, so a
     * length==0 LIVE (refcount>=1) entry fails the mount (STM_ECORRUPT) where
     * it was previously silently skipped. Fail-CLOSED improvement: a length==0
     * entry is genuinely corrupt (reserve rejects nblocks==0), and skipping it
     * would let a later reserve take the blocks it stands on -> data
     * corruption. Refusing to mount is safer. */
    if (length_blocks == 0) {
        ctx->err = STM_ECORRUPT;
        return 1;
    }
    uint64_t start = decode_key(key);
    if (start > ctx->cursor && start - ctx->cursor == 1u) ctx->singletons++;
    if (length_blocks == 1u) ctx->singletons++;
    ctx->cursor = start + length_blocks;
    if (refcount != 0) {               /* live (allocated) entry */
        *ctx->allocated_out += length_blocks;
        *ctx->ranges_out    += 1;
        return 0;
    }

    pending_entry *e = malloc(sizeof *e);
    if (!e) { ctx->err = STM_ENOMEM; return 1; }
    e->start_block   = decode_key(key);
    e->length_blocks = length_blocks;
    e->free_gen      = ctx->root_gen;
    e->seq           = (*ctx->seq_io)++;
    e->unnamed       = false;
    e->next          = *ctx->head;
    *ctx->head       = e;
    *ctx->count_out  += 1;
    *ctx->blocks_out += length_blocks;
    return 0;
}

static void pending_entries_free(pending_entry *e)
{
    while (e) {
        pending_entry *next = e->next;
        free(e);
        e = next;
    }
}

typedef struct {
    stm_btree *tree;
    stm_status    err;      /* what refused a record, if not the image */
} alloc_load_ctx;

static int alloc_load_one(const void *key, size_t key_len, const void *value,
                          size_t value_len, void *ctx)
{
    alloc_load_ctx *c = ctx;
    c->err = stm_btree_insert(c->tree, key, key_len, value, value_len);
    return c->err != STM_OK;
}

/* A range of the drain's holds none of what is buffered after all: that needs as
 * many blocks as before. */
static void alloc_drained_less_locked(stm_alloc *a, uint64_t length)
{
    a->drain_inflight = a->drain_inflight > length ? a->drain_inflight - length : 0;
}

/* What the drain passed by, and the run admitted for it, are the epoch's. */
static void alloc_pass_forget_locked(stm_alloc *a)
{
    a->pass_from = a->pass_start = a->pass_row = a->pass_step = 0u;
    a->pass_open = a->pass_lapped = false;
}

stm_status stm_alloc_load(stm_alloc *a, const stm_tree_image_root *root)
{
    if (!a || !root || root->paddr == 0) return STM_EINVAL;

    pthread_mutex_lock(&a->lock);
    if (!a->cx.metadata_key) {
        alloc_unlock(a);
        return STM_EINVAL;    /* no key installed — mandatory in v2 */
    }
    /* The tree read is the whole content. A handle attached or opened again
     * still has its last session's, and read on top of that each range would
     * be counted twice, with one pending entry more. */
    stm_btree *loaded = NULL;
    stm_btree_opts opts = stm_btree_opts_default();
    stm_status s = stm_btree_new(&opts, &loaded);
    if (s != STM_OK) {
        alloc_unlock(a);
        return s;
    }
    alloc_load_ctx lctx = { .tree = loaded, .err = STM_OK };
    s = stm_tree_image_load(&a->image, root, alloc_load_one, &lctx);
    if (lctx.err != STM_OK) s = lctx.err;
    /* The pending list and the counters are taken from the tree read before
     * anything of the handle's is replaced: an entry that cannot be right, or
     * no memory for one more, fails the load and changes nothing.
     *
     * P7-CAS-3 R51 P1-1: the pending ranges are the refcount=0 entries.
     * The flush's sweep walks the list only, and could not reclaim a range
     * that survived a prior unmount (one freed by that cycle's auto-GC sweep,
     * persisted as refcount=0, its in-RAM entry lost). */
    pending_entry *pending = NULL;
    uint64_t n_pending = 0, pending_blocks = 0;
    uint64_t allocated_blocks = 0, allocated_ranges = 0;
    alloc_pending_rebuild_ctx rctx = {
        .head       = &pending,
        .root_gen   = root->gen,
        .count_out  = &n_pending,
        .blocks_out = &pending_blocks,
        .seq_io     = &a->pending_seq,
        .allocated_out = &allocated_blocks,
        .ranges_out = &allocated_ranges,
        .cursor     = a->data_first_block,
        .singletons = 0,
        .err        = STM_OK,
    };
    if (s == STM_OK)
        s = stm_btree_scan(loaded, NULL, 0, NULL, 0,
                              alloc_pending_rebuild_cb, &rctx);
    if (s == STM_OK) s = rctx.err;
    if (s != STM_OK) {
        /* A tree refused is not the image of what the handle holds. */
        stm_tree_image_close(&a->image);
        alloc_place_locked(a);
        pending_entries_free(pending);
        stm_btree_free(loaded);
        alloc_unlock(a);
        return s;
    }

    stm_btree_free(a->tree);
    a->tree = loaded;
    stm_free_map_reset(a->map);
    pending_entries_free(a->pending_head);
    a->pending_head     = pending;
    a->pending_count    = n_pending;
    a->pending_blocks   = pending_blocks;
    a->allocated_blocks = allocated_blocks;
    a->allocated_ranges = allocated_ranges;
    if (rctx.cursor <= a->data_last_block &&
        a->data_last_block - rctx.cursor == 0u)
        rctx.singletons++;
    a->singletons = rctx.singletons;
    a->whole_n    = 0;      /* reserves the tree read does not have */
    alloc_pass_forget_locked(a);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    alloc_check_counters_locked(a, "load");
#endif
    /* Rebuilt on first query. */
    accel_invalidate_locked(a);
    alloc_unlock(a);
    return STM_OK;
}

stm_status stm_alloc_get_tree_root(const stm_alloc *a, stm_tree_image_root *out)
{
    if (!a || !out) return STM_EINVAL;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    *out = a->image.durable;
    alloc_unlock(ma);
    return STM_OK;
}

/* #791: report every bootstrap node the durable data-allocator tree occupies,
 * so the mount reconcile keeps it (vs sweeping it as an orphan). */
stm_status stm_alloc_reconcile_mark(stm_alloc *a,
                                       stm_reconcile_mark_fn fn, void *ctx)
{
    if (!a || !fn) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    stm_tree_image_mark(&a->image, fn, ctx);
    alloc_unlock(a);
    return STM_OK;
}

stm_status stm_alloc_open(stm_bdev *d, stm_alloc **out_alloc)
{
    /* R7d P0-1: `stm_alloc_open` is now an alias for
     * `stm_alloc_open_blank`. The previous auto-load-from-user_data
     * path created a divergence window — a crash between
     * the allocator's commit (which wrote user_data) and stm_sync_commit
     * (which writes ub_alloc_root) would leave the two sources
     * disagreeing on "which tree is live." stm_alloc_open reading
     * user_data would then return an un-published tree.
     *
     * All production callers use stm_sync_open (which reads
     * ub_alloc_root from the uberblock and calls
     * stm_alloc_load). Tests that want a rehydrated
     * allocator without going through stm_sync must call
     * stm_alloc_load explicitly. */
    return open_handle_bare(d, out_alloc);
}

stm_bootstrap *stm_alloc_bootstrap(stm_alloc *a)
{
    return a ? a->boot : NULL;
}

stm_status stm_alloc_set_device_id(stm_alloc *a, uint16_t device_id)
{
    if (!a) return STM_EINVAL;
    if (device_id >= STM_POOL_DEVICES_MAX) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    /* R15 F3 P1: refuse once an entry is there, or a tree of this handle's was
     * written or read. Every paddr handed out has the id in its top 16 bits,
     * and free, ref and lookup refuse one that has another: an entry made
     * under the old id could not be given back. */
    if (a->allocated_ranges != 0 || a->pending_count != 0 || a->image.open ||
        a->image.durable.paddr != 0) {
        alloc_unlock(a);
        return STM_EBUSY;
    }
    a->device_id = device_id;
    alloc_place_locked(a);
    alloc_unlock(a);
    return STM_OK;
}

stm_status stm_alloc_get_device_id(const stm_alloc *a, uint16_t *out_device_id)
{
    if (!a || !out_device_id) return STM_EINVAL;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    *out_device_id = a->device_id;
    alloc_unlock(ma);
    return STM_OK;
}

stm_status stm_alloc_check_layout(const stm_alloc *a, const stm_bdev *dev)
{
    if (!a) return STM_EINVAL;
    if (!dev) dev = a->bdev;
    const stm_bdev_caps *caps = stm_bdev_caps_of(dev);
    if (!caps) return STM_EINVAL;
    if (stm_bdev_layout_bytes(dev) > caps->size_bytes) return STM_ERANGE;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    stm_bootstrap_stats bstats;
    stm_status s = stm_bootstrap_stats_get(a->boot, &bstats);
    uint64_t first = 0, last = 0;
    if (s == STM_OK)
        s = compute_data_area(dev, bstats.bootstrap_size_blocks * STM_UB_SIZE,
                              &first, &last);
    if (s == STM_OK)
        s = first == a->data_first_block && last == a->data_last_block
                ? STM_OK : STM_EINVAL;
    alloc_unlock(ma);
    return s;
}

void stm_alloc_close(stm_alloc *a)
{
    if (!a) return;
    pending_entry *e = a->pending_head;
    while (e) {
        pending_entry *next = e->next;
        free(e);
        e = next;
    }
    alloc_barrier *b = a->barriers;
    while (b) {
        alloc_barrier *next = b->next;
        free(b);
        b = next;
    }
    accel_free(a);
    stm_free_map_free(a->map);
    free(a->whole_starts);
    if (a->pins) stm_btree_free(a->pins);
    if (a->tree) stm_btree_free(a->tree);
    stm_tree_image_close(&a->image);
    if (a->boot) stm_bootstrap_close(a->boot);
    /* P4-3b: wipe key material. stm_ct_memzero is the compiler-
     * cannot-optimize-away variant; uuids are public so ordinary
     * memset is fine. */
    stm_ct_memzero(a->crypt_key, sizeof a->crypt_key);
    pthread_mutex_destroy(&a->pub_lock);
    pthread_mutex_destroy(&a->lock);
    free(a);
}

/* ========================================================================= */
/* Reserve.                                                                   */
/* ========================================================================= */

typedef struct {
    uint64_t nblocks;       /* exactly; up to, with `upto` */
    bool     upto;
    bool     first_fit;     /* the pre-gap-rule placement (testing) */
    uint64_t room;
    uint64_t cursor;
    uint64_t data_last;     /* inclusive */
    uint64_t hint_start;    /* 0 if none */
    uint64_t from;          /* 0, or where the search starts */
    bool     may_cut;       /* also inside a gap, whose front becomes a run */
    bool     found;
    uint64_t found_start;
    uint64_t found_len;
    bool     found_whole;   /* the range is all of its gap, or of its rest */
    bool     have_spare;    /* a gap 1 block longer than nblocks */
    uint64_t spare_start;
    bool     cut;           /* the range found leaves the front of its gap */
    bool     spare_cut;     /* so does the spare */
    bool     saw_bad_entry; /* R7b P1-3: malformed tree entry observed */
} reserve_ctx;

/* Whether the free gap [start, start + len) takes the request, and which
 * part: none leaves a 1-block gap, which no allocation could use. A gap 1
 * block longer than an exact request is only the fallback (taken whole,
 * it spends that block), so the first one is remembered. */
static bool reserve_gap_fits(reserve_ctx *ctx, uint64_t start, uint64_t len)
{
    uint64_t n = ctx->nblocks;
    if (ctx->first_fit) {
        if (len < n) return false;
        ctx->found_start = start;
        ctx->found_len   = n;
        ctx->found_whole = len == n;
        return true;
    }
    if (ctx->upto) {
        uint64_t k = len < n ? len : n;
        if (k > ctx->room) k = ctx->room;
        if (k < 2u) return false;
        if (len - k == 1u) {
            if (k == n && k < ctx->room && k < UINT32_MAX) k++;
            else if (k > 2u) k--;
            else return false;
        }
        ctx->found_start = start;
        ctx->found_len   = k;
        ctx->found_whole = len == k;
        return true;
    }
    if (ctx->hint_start != 0 && ctx->hint_start >= start &&
        ctx->hint_start - start < len) {
        uint64_t h = ctx->hint_start - start;
        if (h != 1u && len - h >= n && len - h - n != 1u) {
            ctx->found_start = ctx->hint_start;
            ctx->found_len   = n;
            ctx->found_whole = h == 0u && len == n;
            return true;
        }
    }
    if (len == n || (len > n && len - n >= 2u)) {
        ctx->found_start = start;
        ctx->found_len   = n;
        ctx->found_whole = len == n;
        return true;
    }
    if (len == n + 1u && !ctx->have_spare && n < UINT32_MAX) {
        ctx->have_spare  = true;
        ctx->spare_start = start;
    }
    return false;
}

/* The same for a search that starts at ctx->from: of a gap that lies across it
 * only the rest behind it is seen, and only where the front may become a run of
 * its own (never of 1 block). */
static bool reserve_gap_from(reserve_ctx *ctx, uint64_t start, uint64_t len)
{
    uint64_t front = ctx->from > start ? ctx->from - start : 0u;
    if (front == 1u) front = 2u;
    if (front >= len || (front != 0u && !ctx->may_cut)) return false;
    const bool had_spare = ctx->have_spare;
    const bool fits = reserve_gap_fits(ctx, start + front, len - front);
    if (front != 0u && ctx->have_spare && !had_spare) ctx->spare_cut = true;
    if (!fits) return false;
    ctx->cut = front != 0u;
    return true;
}

/* Nothing found that fits: the first gap 1 block longer, if there is room for that block. */
static void reserve_take_spare(reserve_ctx *ctx)
{
    if (ctx->found || !ctx->have_spare || ctx->room <= ctx->nblocks) return;
    ctx->found       = true;
    ctx->found_start = ctx->spare_start;
    ctx->found_len   = ctx->nblocks + 1u;
    ctx->found_whole = true;
    ctx->cut         = ctx->spare_cut;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static int reserve_scan_cb(const void *key, size_t key_len,
                            const void *value, size_t value_len,
                            void *ctx_)
{
    reserve_ctx *ctx = ctx_;
    if (key_len != 8 || value_len != 8) {
        /* R7b P1-3: record the corruption AND abort so the outer
         * stm_alloc_reserve refuses to allocate (not relying on a
         * stale cursor from pre-malformed entries). */
        ctx->saw_bad_entry = true;
        return 1;
    }

    uint64_t start = decode_key(key);
    uint32_t length = 0, refcount = 0;
    decode_val(value, &length, &refcount);
    (void)refcount;   /* PENDING (refcount=0) entries still occupy space */

    if (start > ctx->cursor &&
        reserve_gap_from(ctx, ctx->cursor, start - ctx->cursor)) {
        ctx->found = true;
        return 1;
    }

    ctx->cursor = start + length;
    return 0;
}

/* What `ctx`, as it was before the search, finds by a walk over every range from the first one on:
 * the same as the map found, or the program ends. */
static void reserve_check_by_scan_locked(const stm_alloc *a, reserve_ctx ctx, const reserve_ctx *is)
{
    if (stm_btree_scan(a->tree, NULL, 0, NULL, 0, reserve_scan_cb, &ctx) != STM_OK) return;
    if (!ctx.found && ctx.cursor <= ctx.data_last &&
        reserve_gap_from(&ctx, ctx.cursor, ctx.data_last - ctx.cursor + 1u))
        ctx.found = true;
    reserve_take_spare(&ctx);
    if (!ctx.saw_bad_entry && ctx.found == is->found &&
        (!ctx.found || (ctx.found_start == is->found_start && ctx.found_len == is->found_len &&
                        ctx.found_whole == is->found_whole && ctx.cut == is->cut)))
        return;
    fprintf(stderr, "a reserve of %s%llu from %llu: the map finds %llu+%llu, a scan %llu+%llu\n",
            ctx.upto ? "up to " : "", (unsigned long long)ctx.nblocks,
            (unsigned long long)ctx.from,
            (unsigned long long)(is->found ? is->found_start : 0u),
            (unsigned long long)(is->found ? is->found_len : 0u),
            (unsigned long long)(ctx.found ? ctx.found_start : 0u),
            (unsigned long long)(ctx.found ? ctx.found_len : 0u));
    abort();
}
#endif

static uint64_t alloc_free_locked(const stm_alloc *a)
{
    uint64_t used = a->allocated_blocks + a->pending_blocks;
    return used <= a->data_total_blocks ? a->data_total_blocks - used : 0;
}

static uint64_t alloc_slop_locked(const stm_alloc *a)
{
    uint64_t slop = a->data_total_blocks / 50u;
    return slop > 4096u ? 4096u : slop;
}

enum alloc_class { ALLOC_ORDINARY, ALLOC_NETFREE, ALLOC_DRAIN };

/* Free blocks an allocation of class `cls` may take: the drain all of
 * them, a net-free one all but the reservation and half the slop, any
 * other all but the reservation and the slop. */
static uint64_t alloc_room_locked(const stm_alloc *a, enum alloc_class cls)
{
    uint64_t f = alloc_free_locked(a);
    if (!a->guarded || cls == ALLOC_DRAIN) return f;
    uint64_t held = a->dirty_reserved > a->drain_inflight
                  ? a->dirty_reserved - a->drain_inflight : 0;
    uint64_t slop = alloc_slop_locked(a);
    uint64_t keep = held + a->singletons
                  + (cls == ALLOC_NETFREE ? slop / 2u : slop);
    return f > keep ? f - keep : 0;
}

/* Free blocks an allocation outside the drain may take. */
static uint64_t alloc_avail_locked(const stm_alloc *a)
{
    return alloc_room_locked(a, ALLOC_ORDINARY);
}

/* The gaps that reserve_gap_fits takes: their length alone says it. An exact request takes one of its
 * own length or of 2 blocks more. What takes up to so many takes any of 2 blocks, but one of 3 only
 * with room for 3. */
static stm_free_map_want reserve_want(const reserve_ctx *ctx)
{
    if (ctx->first_fit) return (stm_free_map_want){ .least = ctx->nblocks };
    if (ctx->upto) return (stm_free_map_want){ .least = 2u, .skips = ctx->room <= 2u };
    return (stm_free_map_want){ .least = ctx->nblocks, .skips = true };
}

/* The first gap from `at` on that has a wanted length, if there is one: taken, or remembered. */
static stm_status reserve_look_locked(stm_alloc *a, reserve_ctx *ctx, uint64_t at,
                                      stm_free_map_want want)
{
    stm_free_run gap;
    stm_status s = stm_free_map_first(a->map, at, want, &gap);
    if (s == STM_OK) ctx->found = reserve_gap_from(ctx, gap.start, gap.len);
    return s == STM_ENOENT ? STM_OK : s;
}

/* The first place of the data area that takes the request, or none: the first gap from the start of
 * the area on, or from ctx->from, that reserve_gap_from takes. The map says where the next one lies
 * that is long enough, so what this costs does not grow with the number of ranges. */
static stm_status reserve_find_locked(stm_alloc *a, reserve_ctx *ctx)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    const reserve_ctx before = *ctx;
#endif
    uint64_t at = a->data_first_block;
    stm_status s = STM_OK;
    if (ctx->from > at) {
        /* The gap that lies across it comes first. */
        stm_free_run gap;
        at = ctx->from;
        s = stm_free_map_run_of(a->map, at, &gap);
        if (s == STM_OK) {
            ctx->found = reserve_gap_from(ctx, gap.start, gap.len);
            at = gap.start + gap.len;
        }
        if (s == STM_ENOENT) s = STM_OK;
    }
    if (s == STM_OK && !ctx->found) s = reserve_look_locked(a, ctx, at, reserve_want(ctx));
    /* None of its length, nor any of 2 blocks more: what is as long as that or longer is 1 block
     * longer. */
    if (s == STM_OK && !ctx->found && !ctx->upto && !ctx->first_fit && !ctx->have_spare)
        s = reserve_look_locked(a, ctx, at, (stm_free_map_want){ .least = ctx->nblocks + 1u });
    if (s != STM_OK) return s;
    reserve_take_spare(ctx);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (!a->map_untold) reserve_check_by_scan_locked(a, before, ctx);
#endif
    return STM_OK;
}

/* Reserve `nblocks` (up to that many, with `upto`) of class `cls`; the
 * length taken in *out_got. */
static stm_status alloc_take_or_peek(stm_alloc *a, uint64_t nblocks,
                                     bool upto, bool first_fit,
                                     uint64_t hint_paddr, uint64_t *out_paddr,
                                     uint64_t *out_got, enum alloc_class cls,
                                     bool peek)
{
    if (!a || (!out_paddr && !peek)) return STM_EINVAL;
    if (nblocks == 0) return STM_EINVAL;
    /* R7b P1-1: tree entry's length_blocks is le32. Reject u64 inputs
     * that would silently truncate to u32 and produce length=0 entries
     * (which don't advance the scan cursor → subsequent reserves
     * overlap). */
    if (nblocks > UINT32_MAX) return STM_ERANGE;
    if (nblocks < 2u && !first_fit) nblocks = 2u;

    pthread_mutex_lock(&a->lock);
    uint64_t room = alloc_room_locked(a, cls);
    if (room < (upto ? 2u : nblocks)) {
        alloc_unlock(a);
        return STM_ENOSPC;
    }

    uint64_t hint_start = 0;
    if (hint_paddr != 0 && stm_paddr_device(hint_paddr) == a->device_id) {
        uint64_t hs = stm_paddr_offset(hint_paddr);
        if (hs >= a->data_first_block && hs <= a->data_last_block) {
            hint_start = hs;
        }
    }

    const reserve_ctx front = {
        .nblocks       = nblocks,
        .upto          = upto,
        .first_fit     = first_fit,
        .room          = room,
        .cursor        = a->data_first_block,
        .data_last     = a->data_last_block,
        .hint_start    = hint_start,
    };
    reserve_ctx ctx = front;
    if (cls == ALLOC_DRAIN) {
        ctx.from    = a->pass_from;
        ctx.may_cut = a->pass_open;
    }
    reserve_ctx behind = ctx;
    stm_status s = reserve_find_locked(a, &ctx);
    /* Nothing behind what was passed by: what lies there is all there is. A request
     * for one longer run is refused as long as a shorter one lies behind: its caller
     * can have pieces from there. */
    if (s == STM_OK && !ctx.found && ctx.from != 0u) {
        behind.upto = true;
        if (!upto && nblocks > 2u) s = reserve_find_locked(a, &behind);
        if (s == STM_OK && !behind.found) {
            ctx = front;
            s = reserve_find_locked(a, &ctx);
        }
    }
    if (s != STM_OK) {
        alloc_unlock(a);
        return s;
    }

    if (!ctx.found) {
        alloc_unlock(a);
        return STM_ENOSPC;
    }
    if (peek) {
        if (out_got) *out_got = ctx.found_len;
        alloc_unlock(a);
        return STM_OK;
    }

    /* The map says that the place is free. The tree is asked too, for all of it: a block that is
     * given out twice is data lost. */
    s = alloc_place_is_free(a, ctx.found_start, ctx.found_len);
    if (s != STM_OK) {
        alloc_unlock(a);
        return s;
    }

    uint8_t key_buf[8];
    encode_key(ctx.found_start, key_buf);
    uint8_t val_buf[8];
    encode_val((uint32_t)ctx.found_len, 1u, val_buf);

    s = stm_btree_insert(a->tree, key_buf, 8, val_buf, 8);
    if (s != STM_OK) {
        alloc_unlock(a);
        return s;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (!a->map_untold)
#endif
    stm_free_map_taken(a->map, ctx.found_start, ctx.found_len);
    a->allocated_blocks += ctx.found_len;   /* new refcount=1 range enters allocated */
    a->allocated_ranges += 1;
    if (cls == ALLOC_DRAIN) a->drain_inflight += ctx.found_len;
    if (ctx.cut) {
        a->pass_open  = false;
        a->pass_start = ctx.found_start;
    }

    /* P5-3c: stamp this alloc's device_id into the top 16 bits of
     * the returned paddr. Callers that dereference this paddr (bdev
     * I/O, AEAD nonce construction, mirror-replica coordination) can
     * read the device_id straight out. In-tree key encoding stays the
     * low 48 bits (start_block offset) so the existing lookup/free
     * paths are device-id-symmetric. */
    *out_paddr = stm_paddr_make(a->device_id, ctx.found_start);
    if (out_got) *out_got = ctx.found_len;
    if (ctx.found_whole) {
        /* Unrecorded (no memory), its give-back goes PENDING instead. */
        if (a->whole_n == a->whole_cap) {
            size_t cap = a->whole_cap ? a->whole_cap * 2u : 16u;
            uint64_t *nw = realloc(a->whole_starts, cap * sizeof *nw);
            if (nw) {
                a->whole_starts = nw;
                a->whole_cap = cap;
            }
        }
        if (a->whole_n < a->whole_cap)
            a->whole_starts[a->whole_n++] = ctx.found_start;
    }
    stm_tree_image_touch(&a->image, key_buf);
    accel_invalidate_locked(a);    /* new start_block added to the set */
    alloc_unlock(a);
    return STM_OK;
}

static stm_status alloc_take(stm_alloc *a, uint64_t nblocks, bool upto,
                             bool first_fit, uint64_t hint_paddr,
                             uint64_t *out_paddr, uint64_t *out_got,
                             enum alloc_class cls)
{
    return alloc_take_or_peek(a, nblocks, upto, first_fit, hint_paddr,
                              out_paddr, out_got, cls, false);
}

stm_status stm_alloc_peek_upto(stm_alloc *a, uint64_t max_nblocks,
                               bool cls_netfree, bool cls_drain,
                               uint64_t *out_nblocks)
{
    if (!out_nblocks) return STM_EINVAL;
    enum alloc_class cls = cls_netfree ? ALLOC_NETFREE
                         : cls_drain   ? ALLOC_DRAIN : ALLOC_ORDINARY;
    return alloc_take_or_peek(a, max_nblocks, true, false, 0, NULL,
                              out_nblocks, cls, true);
}

static stm_status alloc_reserve(stm_alloc *a, uint64_t nblocks,
                                uint64_t hint_paddr, uint64_t *out_paddr,
                                enum alloc_class cls)
{
    return alloc_take(a, nblocks, false, false, hint_paddr, out_paddr, NULL,
                      cls);
}

static stm_status alloc_reserve_upto(stm_alloc *a, uint64_t max_nblocks,
                                     uint64_t *out_paddr,
                                     uint64_t *out_nblocks,
                                     enum alloc_class cls)
{
    if (!out_nblocks) return STM_EINVAL;
    return alloc_take(a, max_nblocks, true, false, 0, out_paddr, out_nblocks,
                      cls);
}

stm_status stm_alloc_reserve_upto(stm_alloc *a, uint64_t max_nblocks,
                                  uint64_t *out_paddr, uint64_t *out_nblocks)
{
    return alloc_reserve_upto(a, max_nblocks, out_paddr, out_nblocks,
                              ALLOC_ORDINARY);
}

stm_status stm_alloc_reserve_upto_for_drain(stm_alloc *a, uint64_t max_nblocks,
                                            uint64_t *out_paddr,
                                            uint64_t *out_nblocks)
{
    return alloc_reserve_upto(a, max_nblocks, out_paddr, out_nblocks,
                              ALLOC_DRAIN);
}

stm_status stm_alloc_reserve_upto_netfree(stm_alloc *a, uint64_t max_nblocks,
                                          uint64_t *out_paddr,
                                          uint64_t *out_nblocks)
{
    return alloc_reserve_upto(a, max_nblocks, out_paddr, out_nblocks,
                              ALLOC_NETFREE);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
stm_status stm_alloc_reserve_first_fit_for_test(stm_alloc *a, uint64_t nblocks,
                                                uint64_t *out_paddr)
{
    return alloc_take(a, nblocks, false, true, 0, out_paddr, NULL,
                      ALLOC_ORDINARY);
}

void stm_alloc_fail_next_free_for_test(stm_alloc *a, unsigned n,
                                       stm_status fail)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->free_fail_n = n;
    a->free_fail = fail;
    alloc_unlock(a);
}

uint64_t stm_alloc_accel_builds_for_test(stm_alloc *a)
{
    pthread_mutex_lock(&a->lock);
    const uint64_t n = a->accel_builds;
    alloc_unlock(a);
    return n;
}

void stm_alloc_fail_next_ref_for_test(stm_alloc *a, unsigned n,
                                      stm_status fail)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->ref_fail_n = n;
    a->ref_fail = fail;
    alloc_unlock(a);
}
#endif

/* The range at `paddr`, reserved and never written, leaves the tree: the
 * gap it came from is whole again, with nothing PENDING. */
/* Whether block `b` of the data area lies in a range. Caller holds lock. */
static stm_status alloc_block_taken_locked(stm_alloc *a, uint64_t b,
                                           bool *out)
{
    *out = false;
    stm_free_run gap;
    stm_status s = stm_free_map_run_of(a->map, b, &gap);
    if (s != STM_ENOENT) return s;
    *out = true;
    return STM_OK;
}

static stm_status alloc_unreserve(stm_alloc *a, uint64_t paddr, bool drain,
                                  bool joining)
{
    if (!a) return STM_EINVAL;
    if (stm_paddr_device(paddr) != a->device_id) return STM_EINVAL;
    uint8_t key_buf[8];
    uint8_t val_buf[8] = { 0 };
    size_t  val_len    = 0;
    encode_key(stm_paddr_offset(paddr), key_buf);

    pthread_mutex_lock(&a->lock);
    stm_status s = stm_btree_lookup(a->tree, key_buf, 8,
                                        val_buf, sizeof val_buf, &val_len);
    if (s != STM_OK) {
        alloc_unlock(a);
        return s == STM_ERANGE ? STM_ECORRUPT : s;
    }
    if (val_len != 8) {
        alloc_unlock(a);
        return STM_ECORRUPT;
    }
    uint32_t length = 0, refcount = 0;
    decode_val(val_buf, &length, &refcount);
    if (refcount != 1u) {
        alloc_unlock(a);
        return STM_EINVAL;
    }
    const uint64_t start = stm_paddr_offset(paddr);
    size_t whole = 0;
    while (whole < a->whole_n && a->whole_starts[whole] != start) whole++;
    const bool cut = a->pass_start != 0u && a->pass_start == start;
    bool left = true;
    if (joining || cut) {
        uint64_t end = start + (uint64_t)length;
        bool right = true;
        if (start > a->data_first_block)
            s = alloc_block_taken_locked(a, start - 1u, &left);
        if (s == STM_OK && end <= a->data_last_block)
            s = alloc_block_taken_locked(a, end, &right);
        if (s != STM_OK) {
            alloc_unlock(a);
            return s;
        }
        if (joining && left && right && whole == a->whole_n) {
            alloc_unlock(a);
            return STM_EBUSY;
        }
    }
    s = stm_btree_delete(a->tree, key_buf, 8);
    if (s != STM_OK) {
        alloc_unlock(a);
        return s;
    }
    stm_free_map_given(a->map, start, length);
    /* One again with the front it was cut from, unless that was taken since: then
     * the run admitted for the cut is used. */
    if (cut && !left) {
        a->pass_open  = true;
        a->pass_start = 0u;
    }
    /* A shorter range that starts here next is no whole run. */
    if (whole < a->whole_n) a->whole_starts[whole] = a->whole_starts[--a->whole_n];
    a->allocated_blocks -= length;
    a->allocated_ranges -= 1;
    if (drain) alloc_drained_less_locked(a, length);
    stm_tree_image_touch(&a->image, key_buf);
    accel_invalidate_locked(a);
    alloc_unlock(a);
    return STM_OK;
}

stm_status stm_alloc_unreserve(stm_alloc *a, uint64_t paddr)
{
    return alloc_unreserve(a, paddr, false, false);
}

stm_status stm_alloc_unreserve_for_drain(stm_alloc *a, uint64_t paddr)
{
    return alloc_unreserve(a, paddr, true, false);
}

stm_status stm_alloc_unreserve_joining(stm_alloc *a, uint64_t paddr)
{
    return alloc_unreserve(a, paddr, false, true);
}

stm_status stm_alloc_unreserve_joining_for_drain(stm_alloc *a, uint64_t paddr)
{
    return alloc_unreserve(a, paddr, true, true);
}

stm_status stm_alloc_reserve(stm_alloc *a, uint64_t nblocks,
                              uint64_t hint_paddr,
                              uint64_t *out_paddr)
{
    return alloc_reserve(a, nblocks, hint_paddr, out_paddr, ALLOC_ORDINARY);
}

stm_status stm_alloc_reserve_for_drain(stm_alloc *a, uint64_t nblocks,
                                       uint64_t hint_paddr,
                                       uint64_t *out_paddr)
{
    return alloc_reserve(a, nblocks, hint_paddr, out_paddr, ALLOC_DRAIN);
}

stm_status stm_alloc_reserve_netfree(stm_alloc *a, uint64_t nblocks,
                                     uint64_t hint_paddr,
                                     uint64_t *out_paddr)
{
    return alloc_reserve(a, nblocks, hint_paddr, out_paddr, ALLOC_NETFREE);
}

bool stm_alloc_drain_pass(stm_alloc *a, uint64_t from, uint64_t to)
{
    if (!a || stm_paddr_device(to) != a->device_id) return false;
    const uint64_t end = stm_paddr_offset(to);
    pthread_mutex_lock(&a->lock);
    /* A place before the row's first starts a row of its own: what the steps reached
     * says nothing about the blocks in front of it. */
    if (a->pass_row == 0u || end < a->pass_row) {
        a->pass_row    = end;
        a->pass_step   = 0u;
        a->pass_lapped = false;
    } else if (stm_paddr_offset(from) < a->pass_from) {
        /* The step that led past the last free block was longer than half of what
         * is free from the row on. Each lap halves it: a good stretch that one lap
         * jumps is met by a later one. */
        a->pass_lapped = true;
        a->pass_step  /= 2u;
    } else if (!a->pass_lapped) {
        a->pass_step = end - a->pass_row;
    }
    a->pass_from = end + a->pass_step;
    const bool open = a->pass_open;
    alloc_unlock(a);
    return open;
}

void stm_alloc_drain_cut(stm_alloc *a)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->pass_open  = true;
    a->pass_start = 0u;
    alloc_unlock(a);
}

void stm_alloc_drain_landed(stm_alloc *a)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->pass_row = 0u;
    alloc_unlock(a);
}

void stm_alloc_set_guarded(stm_alloc *a, bool guarded)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->guarded = guarded;
    alloc_unlock(a);
}

stm_status stm_alloc_dirty_reserve(stm_alloc *a, uint64_t nblocks)
{
    if (!a) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    stm_status s = STM_OK;
    if (a->guarded && alloc_avail_locked(a) < nblocks) s = STM_ENOSPC;
    else a->dirty_reserved += nblocks;
    alloc_unlock(a);
    return s;
}

void stm_alloc_dirty_release(stm_alloc *a, uint64_t nblocks)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->dirty_reserved = nblocks < a->dirty_reserved
                      ? a->dirty_reserved - nblocks : 0;
    a->drain_inflight = 0;
    alloc_unlock(a);
}

void stm_alloc_dirty_set(stm_alloc *a, uint64_t nblocks)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->dirty_reserved = nblocks;
    a->drain_inflight = 0;
    alloc_unlock(a);
}

uint64_t stm_alloc_dirty_reserved(const stm_alloc *a)
{
    if (!a) return 0;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    uint64_t n = ma->dirty_reserved;
    alloc_unlock(ma);
    return n;
}

uint64_t stm_alloc_slop_blocks(const stm_alloc *a)
{
    if (!a) return 0;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    uint64_t n = alloc_slop_locked(ma);
    alloc_unlock(ma);
    return n;
}

uint64_t stm_alloc_avail_blocks(const stm_alloc *a)
{
    if (!a) return 0;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    uint64_t n = alloc_avail_locked(ma);
    alloc_unlock(ma);
    return n;
}

uint64_t stm_alloc_avail_netfree_blocks(const stm_alloc *a)
{
    if (!a) return 0;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    uint64_t n = alloc_room_locked(ma, ALLOC_NETFREE);
    alloc_unlock(ma);
    return n;
}

/* ========================================================================= */
/* Free / ref / commit.                                                       */
/* ========================================================================= */

static stm_status alloc_free_range(stm_alloc *a, uint64_t paddr, uint64_t free_gen,
                                   bool drain, bool unnamed)
{
    if (!a) return STM_EINVAL;
    /* P5-3c: paddrs are device-tagged; reject paddrs from other
     * devices' allocators. */
    if (stm_paddr_device(paddr) != a->device_id) return STM_EINVAL;
    uint64_t start_block = stm_paddr_offset(paddr);

    pthread_mutex_lock(&a->lock);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (a->free_fail_n != 0u && --a->free_fail_n == 0u) {
        stm_status f = a->free_fail;
        alloc_unlock(a);
        return f;
    }
#endif

    uint8_t key_buf[8];
    uint8_t val_buf[8] = { 0 };
    size_t  val_len    = 0;
    encode_key(start_block, key_buf);

    stm_status s = stm_btree_lookup(a->tree, key_buf, 8,
                                        val_buf, sizeof val_buf, &val_len);
    if (s != STM_OK) {
        alloc_unlock(a);
        /* R7b P3-3: btree returned STM_ERANGE only if the stored value
         * exceeded our 8-byte buffer — impossible for well-formed
         * allocator entries. Surface as corruption. */
        return s == STM_ERANGE ? STM_ECORRUPT : s;
    }
    if (val_len != 8) {
        alloc_unlock(a);
        return STM_ECORRUPT;
    }

    uint32_t length = 0, refcount = 0;
    decode_val(val_buf, &length, &refcount);
    if (refcount == 0) {
        /* Already PENDING → double free. */
        alloc_unlock(a);
        return STM_EINVAL;
    }

    uint32_t new_refcount = refcount - 1;

    /* R7b P1-2: pre-allocate the PENDING entry BEFORE mutating the
     * tree so an OOM doesn't wedge the range at refcount=0 with no
     * sweeper to reclaim it. On tree-insert failure we free the
     * pre-allocated entry; on OOM we abort before any mutation. */
    pending_entry *new_entry = NULL;
    if (new_refcount == 0) {
        new_entry = calloc(1, sizeof *new_entry);
        if (!new_entry) {
            alloc_unlock(a);
            return STM_ENOMEM;
        }
    }

    encode_val(length, new_refcount, val_buf);
    s = stm_btree_insert(a->tree, key_buf, 8, val_buf, 8);
    if (s != STM_OK) {
        free(new_entry);
        alloc_unlock(a);
        return s;
    }

    if (new_refcount == 0) {
        new_entry->start_block   = start_block;
        new_entry->length_blocks = length;
        new_entry->free_gen      = free_gen;
        new_entry->seq           = a->pending_seq++;
        new_entry->unnamed       = unnamed;
        new_entry->next          = a->pending_head;
        a->pending_head          = new_entry;
        a->pending_count++;
        a->pending_blocks += length;
        a->allocated_blocks -= length;   /* refcount hit 0: allocated -> pending */
        a->allocated_ranges -= 1;
        if (drain) alloc_drained_less_locked(a, length);
    }

    stm_tree_image_touch(&a->image, key_buf);
    alloc_unlock(a);
    return STM_OK;
}

stm_status stm_alloc_free(stm_alloc *a, uint64_t paddr, uint64_t free_gen)
{
    return alloc_free_range(a, paddr, free_gen, false, false);
}

stm_status stm_alloc_free_unnamed(stm_alloc *a, uint64_t paddr, uint64_t free_gen)
{
    return alloc_free_range(a, paddr, free_gen, false, true);
}

stm_status stm_alloc_free_for_drain(stm_alloc *a, uint64_t paddr, uint64_t free_gen)
{
    return alloc_free_range(a, paddr, free_gen, true, true);
}

stm_status stm_alloc_ref(stm_alloc *a, uint64_t paddr)
{
    if (!a) return STM_EINVAL;
    if (stm_paddr_device(paddr) != a->device_id) return STM_EINVAL;
    uint64_t start_block = stm_paddr_offset(paddr);

    pthread_mutex_lock(&a->lock);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (a->ref_fail_n != 0u && --a->ref_fail_n == 0u) {
        stm_status f = a->ref_fail;
        alloc_unlock(a);
        return f;
    }
#endif

    uint8_t key_buf[8];
    uint8_t val_buf[8] = { 0 };
    size_t  val_len    = 0;
    encode_key(start_block, key_buf);

    stm_status s = stm_btree_lookup(a->tree, key_buf, 8,
                                        val_buf, sizeof val_buf, &val_len);
    if (s != STM_OK) {
        alloc_unlock(a);
        return s == STM_ERANGE ? STM_ECORRUPT : s;   /* R7b P3-3 */
    }
    if (val_len != 8) {
        alloc_unlock(a);
        return STM_ECORRUPT;
    }

    uint32_t length = 0, refcount = 0;
    decode_val(val_buf, &length, &refcount);
    if (refcount == 0) {
        /* Can't Ref a PENDING entry — its owners have all unref'd. */
        alloc_unlock(a);
        return STM_EINVAL;
    }
    /* R7b P2-3: saturate at UINT32_MAX - 1 so UINT32_MAX stays free
     * for the ARCH §6.4.2 sentinel. Inputs at or above the penultimate
     * value refuse the Ref rather than encoding the sentinel. */
    if (refcount >= UINT32_MAX - 1u) {
        alloc_unlock(a);
        return STM_ERANGE;
    }

    encode_val(length, refcount + 1, val_buf);
    s = stm_btree_insert(a->tree, key_buf, 8, val_buf, 8);
    if (s == STM_OK) stm_tree_image_touch(&a->image, key_buf);

    alloc_unlock(a);
    return s;
}

/* ========================================================================= */
/* Holds.                                                                     */
/* ========================================================================= */

static bool alloc_pin_count_locked(stm_alloc *a, uint64_t start_block,
                                   uint32_t *out_count)
{
    uint8_t key_buf[8], val_buf[8];
    size_t  val_len = 0;
    encode_key(start_block, key_buf);
    *out_count = 0;
    if (stm_btree_lookup(a->pins, key_buf, 8, val_buf, sizeof val_buf,
                            &val_len) != STM_OK || val_len != 8)
        return false;
    uint32_t length = 0;
    decode_val(val_buf, &length, out_count);
    return *out_count != 0;
}

/* A barrier keeps every entry that went PENDING after it was raised:
 * the free's own order under a->lock, not its free_gen, which some
 * callers stamp with the authoritative gen, below a barrier's. */
static bool alloc_held_locked(stm_alloc *a, const pending_entry *e)
{
    for (const alloc_barrier *b = a->barriers; b; b = b->next)
        if (e->seq >= b->seq) return true;
    if (a->n_pinned == 0) return false;
    uint32_t count = 0;
    return alloc_pin_count_locked(a, e->start_block, &count);
}

stm_status stm_alloc_barrier_raise(stm_alloc *a, uint64_t *out_token)
{
    if (!a || !out_token) return STM_EINVAL;
    alloc_barrier *b = calloc(1, sizeof *b);
    if (!b) return STM_ENOMEM;
    pthread_mutex_lock(&a->lock);
    b->token = a->next_barrier_token++;
    b->seq   = a->pending_seq;
    b->next  = a->barriers;
    a->barriers = b;
    *out_token = b->token;
    alloc_unlock(a);
    return STM_OK;
}

stm_status stm_alloc_barrier_drop(stm_alloc *a, uint64_t token)
{
    if (!a) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    for (alloc_barrier **link = &a->barriers; *link; link = &(*link)->next) {
        alloc_barrier *b = *link;
        if (b->token != token) continue;
        *link = b->next;
        alloc_unlock(a);
        free(b);
        return STM_OK;
    }
    alloc_unlock(a);
    return STM_ENOENT;
}

stm_status stm_alloc_pin(stm_alloc *a, uint64_t paddr)
{
    if (!a) return STM_EINVAL;
    if (stm_paddr_device(paddr) != a->device_id) return STM_EINVAL;
    uint64_t start_block = stm_paddr_offset(paddr);
    uint8_t key_buf[8], val_buf[8];
    size_t  val_len = 0;
    encode_key(start_block, key_buf);

    pthread_mutex_lock(&a->lock);
    stm_status s = stm_btree_lookup(a->tree, key_buf, 8, val_buf,
                                       sizeof val_buf, &val_len);
    if (s != STM_OK || val_len != 8) {
        alloc_unlock(a);
        if (s == STM_OK || s == STM_ERANGE) return STM_ECORRUPT;
        return s;
    }
    uint32_t count = 0;
    bool was_pinned = alloc_pin_count_locked(a, start_block, &count);
    if (count >= UINT32_MAX - 1u) {
        alloc_unlock(a);
        return STM_ERANGE;
    }
    encode_val(0, count + 1, val_buf);
    s = stm_btree_insert(a->pins, key_buf, 8, val_buf, 8);
    if (s == STM_OK && !was_pinned) a->n_pinned++;
    alloc_unlock(a);
    return s;
}

stm_status stm_alloc_unpin(stm_alloc *a, uint64_t paddr)
{
    if (!a) return STM_EINVAL;
    if (stm_paddr_device(paddr) != a->device_id) return STM_EINVAL;
    uint64_t start_block = stm_paddr_offset(paddr);
    uint8_t key_buf[8], val_buf[8];
    encode_key(start_block, key_buf);

    pthread_mutex_lock(&a->lock);
    uint32_t count = 0;
    if (!alloc_pin_count_locked(a, start_block, &count)) {
        alloc_unlock(a);
        return STM_ENOENT;
    }
    stm_status s;
    if (count == 1) {
        s = stm_btree_delete(a->pins, key_buf, 8);
        if (s == STM_OK) a->n_pinned--;
    } else {
        encode_val(0, count - 1, val_buf);
        s = stm_btree_insert(a->pins, key_buf, 8, val_buf, 8);
    }
    alloc_unlock(a);
    return s;
}

uint64_t stm_alloc_serial(const stm_alloc *a)
{
    return a ? a->serial : 0;
}

static uint64_t alloc_pending_by(const stm_alloc *a, uint64_t gen, bool unnamed)
{
    if (!a) return 0;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    uint64_t n = ma->pending_blocks;
    if (gen != UINT64_MAX || !unnamed || ma->barriers || ma->n_pinned) {
        n = 0;
        for (const pending_entry *e = ma->pending_head; e; e = e->next)
            if (e->free_gen <= gen && (unnamed || !e->unnamed) &&
                !alloc_held_locked(ma, e))
                n += e->length_blocks;
    }
    alloc_unlock(ma);
    return n;
}

uint64_t stm_alloc_pending_freed_by(const stm_alloc *a, uint64_t gen)
{
    return alloc_pending_by(a, gen, true);
}

uint64_t stm_alloc_pending_named_by(const stm_alloc *a, uint64_t gen)
{
    return alloc_pending_by(a, gen, false);
}

uint64_t stm_alloc_pending_unheld_blocks(const stm_alloc *a)
{
    return stm_alloc_pending_freed_by(a, UINT64_MAX);
}

uint64_t stm_alloc_swept_blocks(const stm_alloc *a)
{
    if (!a) return 0;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    const uint64_t n = ma->swept_blocks;
    alloc_unlock(ma);
    return n;
}

static pending_entry *pending_merge(pending_entry *x, pending_entry *y)
{
    pending_entry *head = NULL, **end = &head;
    while (x && y) {
        pending_entry **low = x->start_block < y->start_block ? &x : &y;
        *end = *low;
        end  = &(*low)->next;
        *low = *end;
    }
    *end = x ? x : y;
    return head;
}

/* The list by address, in place: a sweep must not fail for memory. */
static pending_entry *pending_sorted(pending_entry *list)
{
    pending_entry *run[64] = { 0 };             /* run[i]: 2^i entries or none */
    while (list) {
        pending_entry *one = list;
        list      = one->next;
        one->next = NULL;
        unsigned i = 0;
        for (; run[i]; i++) {
            one    = pending_merge(run[i], one);
            run[i] = NULL;
        }
        run[i] = one;
    }
    for (unsigned i = 0; i < 64u; i++) list = pending_merge(run[i], list);
    return list;
}

/* The nodes this commit's sweep may write (stm_alloc_flush), and what it has taken
 * so far. An entry less is an edit: it adds no node to the tree, and what it writes
 * is free again for the next commit. */
typedef struct {
    bool                 all;           /* there is room for every entry */
    uint64_t             spare;
    stm_tree_image_size  size;
    stm_tree_image_claim took;
} sweep_room;

static stm_status sweep_room_locked(stm_alloc *a, uint64_t leave, sweep_room *r)
{
    const uint64_t spare = stm_bootstrap_commit_spare(a->boot);
    *r = (sweep_room){ .all = true, .spare = spare > leave ? spare - leave : 0u };
    if (a->pending_count == 0 || spare == UINT64_MAX) return STM_OK;
    stm_status s = stm_tree_image_measure(&a->image, sizeof a->rec, &r->size);
    if (s != STM_OK) return s;
    const stm_tree_image_claim every = { .edits = a->pending_count };
    r->all = stm_tree_image_size_bound(&r->size, &every) <= r->spare;
    return STM_OK;
}

/* Delete the PENDING entries whose free_gen < committed_gen (allocator.tla's
 * Commit rule), but for those a hold keeps. Without room for all, as many as there
 * is room for in the order of their addresses, where a leaf's entries stand side by
 * side and cost it once; the next sweep goes on from there, round and round, so none
 * waits for more than one lap of them. */
static stm_status alloc_sweep_locked(stm_alloc *a, uint64_t committed_gen,
                                     uint64_t leave)
{
    if (a->image.open) return STM_OK;
    a->last_swept = 0;
    sweep_room r;
    stm_status s = sweep_room_locked(a, leave, &r);
    if (s != STM_OK) return s;
    if (!r.all) a->pending_head = pending_sorted(a->pending_head);
    const uint64_t from = r.all ? 0u : a->sweep_from;
    bool any = false, full = false;
    for (unsigned lap = 0; lap < (from != 0u ? 2u : 1u) && !full; lap++) {
        uint8_t before[8];
        bool    first = true;
        for (pending_entry **link = &a->pending_head; *link; ) {
            pending_entry *e = *link;
            if ((e->start_block < from) != (lap != 0u) ||
                e->free_gen >= committed_gen || alloc_held_locked(a, e)) {
                link = &e->next;
                continue;
            }
            uint8_t key_buf[8];
            encode_key(e->start_block, key_buf);
            if (!r.all) {
                r.took.edits++;
                if (first || !stm_tree_image_one_leaf(&a->image, before, key_buf))
                    r.took.leaves++;
                if (stm_tree_image_size_bound(&r.size, &r.took) > r.spare) {
                    a->sweep_from = e->start_block;
                    full = true;
                    break;
                }
                memcpy(before, key_buf, sizeof before);
                first = false;
            }
            s = stm_btree_delete(a->tree, key_buf, 8);
            if (s == STM_ENOENT) s = STM_OK;
            if (s != STM_OK) { full = true; break; }  /* the list still has it */
            stm_tree_image_touch(&a->image, key_buf);
            stm_free_map_given(a->map, e->start_block, e->length_blocks);
            *link = e->next;
            a->pending_count--;
            a->pending_blocks -= e->length_blocks;
            a->swept_blocks   += e->length_blocks;
            free(e);
            any = true;
            a->last_swept++;
        }
    }
    /* After a sweep that failed too, or lookups would answer for the set of
     * starts it had (R7-P1-1). */
    if (any) accel_invalidate_locked(a);
    return s;
}

stm_status stm_alloc_flush(stm_alloc *a, uint64_t committed_gen,
                           uint64_t leave, stm_tree_image_root *out)
{
    if (!a || !out) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    if (!a->cx.metadata_key) {
        alloc_unlock(a);
        return STM_EINVAL;
    }
    a->whole_n = 0;
    alloc_pass_forget_locked(a);
    stm_status s = alloc_sweep_locked(a, committed_gen, leave);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s == STM_OK) alloc_check_counters_locked(a, "commit");
#endif
    if (s == STM_OK) s = stm_tree_image_flush(&a->image, committed_gen, out);
    alloc_unlock(a);
    return s;
}

stm_status stm_alloc_finalize(stm_alloc *a)
{
    if (!a) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    /* A device left out of the commit has none open. */
    stm_status s = a->image.open ? stm_tree_image_finalize(&a->image) : STM_OK;
    alloc_unlock(a);
    return s;
}

void stm_alloc_abort(stm_alloc *a)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    /* A device that misses a commit starts the new epoch as every other. */
    alloc_pass_forget_locked(a);
    stm_tree_image_abort(&a->image);
    alloc_unlock(a);
}

void stm_alloc_keep(stm_alloc *a, bool durable)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    stm_tree_image_keep(&a->image, durable);
    alloc_unlock(a);
}

/* ========================================================================= */
/* Inspection.                                                                */
/* ========================================================================= */

uint64_t stm_alloc_pending_blocks(const stm_alloc *a)
{
    if (!a) return 0;
    /* Cast away const for the mutex: pending_blocks is an O(1) counter
     * maintained under a->lock (stm_alloc_free ++, stm_alloc_flush
     * sweep --). We read it, we do not mutate. */
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    uint64_t n = ma->pending_blocks;
    alloc_unlock(ma);
    return n;
}

uint64_t stm_alloc_data_free_blocks(const stm_alloc *a)
{
    if (!a) return 0;
    /* O(1) free-block count: total - allocated - pending, all counter reads
     * under a->lock. allocated_blocks + pending_blocks
     * are maintained at the same reserve / unref-to-0 / commit-sweep sites, so
     * this is the tree's own count (alloc_check_counters_locked, in a test
     * build, compares them at each load and commit). It waits out a commit,
     * whose sweep frees blocks: the admission asks for what is free after it.
     * The subtraction is clamped defensively; a healthy allocator never wraps. */
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);
    uint64_t used = ma->allocated_blocks + ma->pending_blocks;
    uint64_t n = (used <= ma->data_total_blocks)
               ? (ma->data_total_blocks - used) : 0;
    alloc_unlock(ma);
    return n;
}

stm_status stm_alloc_stats_get(const stm_alloc *a, stm_alloc_stats *out)
{
    if (!a || !out) return STM_EINVAL;

    stm_bootstrap_stats bstats;
    stm_status s = stm_bootstrap_stats_get(a->boot, &bstats);
    if (s != STM_OK) return s;

    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->pub_lock);
    const alloc_pub p = ma->pub;
    pthread_mutex_unlock(&ma->pub_lock);

    out->bootstrap_size_blocks      = bstats.bootstrap_size_blocks;
    out->bootstrap_total_nodes      = bstats.total_nodes;
    out->bootstrap_allocated_nodes  = bstats.allocated_nodes;
    out->bootstrap_bitmap_gen       = bstats.bitmap_gen;

    out->data_first_block       = a->data_first_block;
    out->data_last_block        = a->data_last_block;
    out->data_total_blocks      = a->data_total_blocks;
    out->data_allocated_blocks  = p.allocated_blocks;
    out->data_pending_blocks    = p.pending_blocks;
    out->data_free_blocks       = a->data_total_blocks -
                                  p.allocated_blocks -
                                  p.pending_blocks;
    out->n_allocated_ranges     = p.allocated_ranges;
    out->n_pending_ranges       = p.pending_ranges;
    out->data_dirty_reserved_blocks = p.dirty_reserved;
    out->data_avail_blocks          = p.avail_blocks;
    return STM_OK;
}

stm_status stm_alloc_lookup(const stm_alloc *a, uint64_t paddr,
                             uint64_t *out_length_blocks,
                             uint32_t *out_refcount)
{
    if (!a) return STM_EINVAL;
    if (stm_paddr_device(paddr) != a->device_id) return STM_EINVAL;
    uint64_t start_block = stm_paddr_offset(paddr);

    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);

    /* A filter as old as the tree answers for a block no range starts at (it
     * has no false negatives). One older than the last change is worth nothing,
     * and is not built anew for one block: that reads every range there is,
     * and a write asks for each block it drops. The tree answers then. */
    if (!ma->accel_dirty &&
        (ma->accel_count == 0u ||
         (ma->accel_xor &&
          !stm_xor_filter_contains(ma->accel_xor, start_block)))) {
        alloc_unlock(ma);
        return STM_ENOENT;
    }

    uint8_t key_buf[8];
    uint8_t val_buf[8] = { 0 };
    size_t  val_len    = 0;
    encode_key(start_block, key_buf);

    stm_status s = stm_btree_lookup(ma->tree, key_buf, 8,
                                        val_buf, sizeof val_buf, &val_len);
    if (s != STM_OK) {
        alloc_unlock(ma);
        return s == STM_ERANGE ? STM_ECORRUPT : s;   /* R7b P3-3 */
    }
    if (val_len != 8) {
        alloc_unlock(ma);
        return STM_ECORRUPT;
    }

    uint32_t length = 0, refcount = 0;
    decode_val(val_buf, &length, &refcount);
    if (out_length_blocks) *out_length_blocks = length;
    if (out_refcount)      *out_refcount      = refcount;

    alloc_unlock(ma);
    return STM_OK;
}

/* ========================================================================= */
/* Chunk 4e: range-containment query.                                         */
/* ========================================================================= */

stm_status stm_alloc_verify(const stm_alloc *a)
{
    if (!a) return STM_EINVAL;
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);

    stm_status s = a->cx.metadata_key ? stm_tree_image_verify(&a->image)
                 : a->image.durable.paddr == 0 ? STM_OK : STM_EINVAL;
    alloc_unlock(ma);
    return s;
}

stm_status stm_alloc_check(stm_alloc *a, bool *out_same)
{
    if (!a || !out_same) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    stm_status s = a->cx.metadata_key ? stm_tree_image_check(&a->image, out_same)
                                      : STM_EINVAL;
    alloc_unlock(a);
    return s;
}

/* P5-4b-ii-α: first-allocated scan context. stm_btree_scan delivers
 * entries in ascending start_block order (big-endian key encoding
 * makes lex order = numeric order). We capture the first entry whose
 * refcount >= 1 and return 1 from the cb to stop iteration. PENDING
 * entries (refcount == 0) continue the scan. */
typedef struct {
    bool     found;
    uint64_t start_block;
    uint32_t length;
    bool     saw_corruption;
} first_allocated_ctx;

static int first_allocated_cb(const void *key, size_t key_len,
                               const void *value, size_t value_len,
                               void *ctx_)
{
    first_allocated_ctx *ctx = ctx_;
    if (key_len != 8 || value_len != 8) {
        ctx->saw_corruption = true;
        return 1;
    }
    uint32_t length = 0, refcount = 0;
    decode_val(value, &length, &refcount);
    if (refcount == 0u) {
        return 0;   /* PENDING — keep scanning for a live entry */
    }
    ctx->found       = true;
    ctx->start_block = decode_key(key);
    ctx->length      = length;
    return 1;       /* stop */
}

stm_status stm_alloc_first_allocated(const stm_alloc *a,
                                        uint64_t *out_paddr,
                                        uint64_t *out_length_blocks)
{
    if (!a || !out_paddr || !out_length_blocks) return STM_EINVAL;
    *out_paddr = 0;
    *out_length_blocks = 0;

    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);

    first_allocated_ctx ctx = { 0 };
    stm_status s = stm_btree_scan(ma->tree, NULL, 0, NULL, 0,
                                      first_allocated_cb, &ctx);
    alloc_unlock(ma);

    if (s != STM_OK) return s;
    if (ctx.saw_corruption) return STM_ECORRUPT;
    if (!ctx.found) return STM_ENOENT;

    *out_paddr         = stm_paddr_make(ma->device_id, ctx.start_block);
    *out_length_blocks = (uint64_t)ctx.length;
    return STM_OK;
}

/* P5-5-α: scrub cursor scan. lo_key is inclusive (stm_btree_scan uses
 * `lower_bound` internally), so passing min_start_block as the key
 * returns the first entry whose start_block >= min_start_block. */
stm_status stm_alloc_first_allocated_from(const stm_alloc *a,
                                              uint64_t min_start_block,
                                              uint64_t *out_paddr,
                                              uint64_t *out_length_blocks)
{
    if (!a || !out_paddr || !out_length_blocks) return STM_EINVAL;
    if (min_start_block >= (UINT64_C(1) << 48)) return STM_EINVAL;
    *out_paddr = 0;
    *out_length_blocks = 0;

    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);

    uint8_t lo[8];
    encode_key(min_start_block, lo);

    first_allocated_ctx ctx = { 0 };
    stm_status s = stm_btree_scan(ma->tree, lo, 8, NULL, 0,
                                      first_allocated_cb, &ctx);
    alloc_unlock(ma);

    if (s != STM_OK) return s;
    if (ctx.saw_corruption) return STM_ECORRUPT;
    if (!ctx.found) return STM_ENOENT;

    *out_paddr         = stm_paddr_make(ma->device_id, ctx.start_block);
    *out_length_blocks = (uint64_t)ctx.length;
    return STM_OK;
}

stm_status stm_alloc_is_allocated(const stm_alloc *a, uint64_t paddr,
                                    bool *out_allocated)
{
    if (!a || !out_allocated) return STM_EINVAL;
    *out_allocated = false;
    if (stm_paddr_device(paddr) != a->device_id) return STM_EINVAL;

    uint64_t block = stm_paddr_offset(paddr);
    stm_alloc *ma = (stm_alloc *)a;
    pthread_mutex_lock(&ma->lock);

    stm_status s = accel_ensure_fresh_locked(ma);
    if (s != STM_OK) {
        alloc_unlock(ma);
        return s;
    }
    if (ma->accel_count == 0u) {
        alloc_unlock(ma);
        return STM_OK;  /* *out_allocated stays false */
    }

    /* Find predecessor range: largest i with start_block[i] <= block.
     * rank(block) = count of entries strictly less than block. If
     * rank == 0, no predecessor. Else predecessor is at rank-1 — OR
     * at rank itself if select(rank) == block (exact start match). */
    size_t   r     = stm_sdarray_rank(ma->accel_sda, block);
    size_t   idx;
    if (r < ma->accel_count &&
        stm_sdarray_select(ma->accel_sda, r) == block) {
        idx = r;    /* block IS a start of range idx */
    } else if (r > 0u) {
        idx = r - 1u;
    } else {
        alloc_unlock(ma);
        return STM_OK;  /* no predecessor; not allocated */
    }

    uint64_t start  = stm_sdarray_select(ma->accel_sda, idx);
    uint32_t length = ma->accel_lengths[idx];
    if (block < start + (uint64_t)length) {
        *out_allocated = true;
    }

    alloc_unlock(ma);
    return STM_OK;
}

stm_status stm_alloc_free_runs(stm_alloc *a, uint64_t *out_n)
{
    if (!a || !out_n) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    stm_status s = stm_free_map_runs(a->map, out_n);
    alloc_unlock(a);
    return s;
}

stm_status stm_alloc_measure(stm_alloc *a, stm_tree_image_size *out,
                             uint64_t *out_swept)
{
    if (!a || !out || !out_swept) return STM_EINVAL;
    pthread_mutex_lock(&a->lock);
    *out_swept = a->last_swept;
    stm_status s = a->cx.metadata_key
                 ? stm_tree_image_measure(&a->image, sizeof a->rec, out)
                 : STM_EINVAL;
    alloc_unlock(a);
    return s;
}
