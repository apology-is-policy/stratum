/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Block allocator — public API (chunk 4b).
 *
 *   see ARCHITECTURE §6 (Allocator model)
 *   see specs/allocator.tla (refcount + deferred-free)
 *
 * The allocator has two storage regions on each device:
 *
 *   1. Bootstrap pool (ARCH §6.5, chunk 4a):
 *      a bitmap-managed region hosting the allocator-tree's own nodes.
 *      Accessed internally via `stm_bootstrap` and never needs an
 *      allocator-tree entry (no recursion).
 *   2. Data area (ARCH §6.3):
 *      everything else — user extents + btree nodes + CAS chunks. A
 *      Bε-tree keyed by `u64 start_block` with value
 *      `{le32 length_blocks; le32 refcount}` (8 bytes/entry) tracks
 *      the allocated ranges; free space is implicit (gaps between
 *      entries).
 *
 * This header exposes the unified data-area API. The bootstrap pool is
 * an internal detail (see `<stratum/bootstrap.h>` if you need direct
 * access, e.g. from the future node-serialization layer).
 *
 *   stm_alloc_reserve(a, nblocks, ...) — allocate a run in the data area.
 *   stm_alloc_free   (a, paddr, free_gen) — Unref per allocator.tla.
 *                                           If refcount reaches 0 the
 *                                           range is marked PENDING.
 *   stm_alloc_ref    (a, paddr) — bump refcount (future: snapshot).
 *   stm_alloc_flush  (a, committed_gen) — sweep PENDING entries with
 *                                          free_gen < committed_gen →
 *                                          delete tree entry. Then write
 *                                          what changed since the last
 *                                          commit.
 *
 * Phase 3 chunk 4b MVP scope:
 *   - Tree is in-RAM; on the device is its image (tree_image.h).
 *   - Single-device: paddrs use device = 0.
 *   - Linear gap-scan reserve (no succinct-bitmap accelerator — that's
 *     chunk 4c).
 *   - Thread-safe via an internal mutex.
 */
#ifndef STRATUM_V2_ALLOC_H
#define STRATUM_V2_ALLOC_H

#include <stratum/types.h>
#include <stratum/pool.h>
#include <stratum/tree_image.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;      typedef struct stm_bdev      stm_bdev;
struct stm_bootstrap; typedef struct stm_bootstrap stm_bootstrap;

/* ========================================================================= */
/* Opaque handle + stats.                                                     */
/* ========================================================================= */

typedef struct stm_alloc stm_alloc;

typedef struct {
    /* Bootstrap pool totals (ARCH §6.5). */
    uint64_t bootstrap_size_blocks;
    uint64_t bootstrap_total_nodes;
    uint64_t bootstrap_allocated_nodes;
    uint64_t bootstrap_bitmap_gen;

    /* Data-area geometry. */
    uint64_t data_first_block;          /* inclusive                         */
    uint64_t data_last_block;           /* inclusive                         */
    uint64_t data_total_blocks;         /* = last - first + 1                */

    /* Data-area allocation state, one moment's. */
    uint64_t data_allocated_blocks;     /* Σ length_blocks (refcount ≥ 1)    */
    uint64_t data_pending_blocks;       /* Σ length_blocks (refcount = 0)    */
    uint64_t data_free_blocks;          /* total - allocated - pending       */
    uint64_t n_allocated_ranges;        /* entries with refcount ≥ 1         */
    uint64_t n_pending_ranges;          /* entries with refcount = 0         */
    uint64_t data_dirty_reserved_blocks; /* held for the dirty buffer        */
    uint64_t data_avail_blocks;         /* an ordinary allocation's room     */
} stm_alloc_stats;

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

/*
 * Create a fresh allocator on `d`. Internally formats the bootstrap pool
 * via `stm_bootstrap_create` and initializes an empty allocator tree.
 *
 * `bootstrap_size_bytes` follows `stm_bootstrap_create` rules: 0 for the
 * ARCH-default `max(64 MiB, device_size / 1024)`, or an explicit size
 * (multiple of 4 KiB). It writes nothing unless stm_alloc_check_geometry
 * admits the device's layout.
 */
STM_MUST_USE
stm_status stm_alloc_create(stm_bdev *d,
                             const uint64_t pool_uuid[2],
                             const uint64_t device_uuid[2],
                             uint64_t bootstrap_size_bytes,
                             stm_alloc **out_alloc);

/*
 * Whether a pool can be laid out on a device of `layout_bytes` with
 * `bootstrap_size_bytes` asked (as stm_alloc_create takes it): the labels'
 * rule (stm_label_offsets), the bootstrap pool's (stm_bootstrap_size_for)
 * and a data area of at least one block between them, asked with no I/O.
 * STM_OK sets *out_bootstrap_bytes, when not NULL, to the bootstrap pool's
 * size; otherwise the status stm_alloc_create would refuse with.
 */
STM_MUST_USE
stm_status stm_alloc_check_geometry(uint64_t layout_bytes,
                                    uint64_t bootstrap_size_bytes,
                                    uint64_t *out_bootstrap_bytes);

/*
 * Open the bootstrap pool and return an allocator handle with an
 * EMPTY data-area tree. Production callers should use
 * `stm_sync_open`, which (via ub_alloc_root in the uberblock) calls
 * `stm_alloc_load` to populate the tree. Callers bypassing
 * stm_sync must call stm_alloc_load directly.
 *
 * R7d P0-1: this function formerly auto-loaded the tree from a
 * bootstrap user_data slot. That path was deleted because a crash
 * between the allocator's commit and `stm_sync_commit` could leave
 * user_data and ub_alloc_root disagreeing about the live root —
 * the two-sources-of-truth hazard. The uberblock is now the sole
 * authority.
 *
 * `stm_alloc_open` is preserved as an alias for `stm_alloc_open_blank`
 * so existing call sites compile unchanged.
 */
STM_MUST_USE
stm_status stm_alloc_open(stm_bdev *d, stm_alloc **out_alloc);

/* Same as stm_alloc_open — retained for clarity of intent. */
STM_MUST_USE
stm_status stm_alloc_open_blank(stm_bdev *d, stm_alloc **out_alloc);

/*
 * Fill the handle from the tree at `root`, in place of all it held. A load that
 * fails leaves what it held, and nothing of that counts as written.
 *
 * STM_ECORRUPT for a node with another checksum or a malformed entry (a range
 * of no length), STM_EBADTAG for one that does not decrypt, STM_EINVAL without
 * a crypt context or a root.
 */
STM_MUST_USE
stm_status stm_alloc_load(stm_alloc *a, const stm_tree_image_root *root);

/*
 * Install what every metadata node is sealed with (P4-3b): the pool's key, its
 * cipher and the UUIDs. The key is copied.
 * Safe to call before any commit / load; required before calling
 * `stm_alloc_load` or `stm_alloc_flush`. It begins a session: a flush
 * the last one left open is given up.
 *
 * Production callers: `stm_sync_create` / `stm_sync_open` install
 * this from the uberblock's ub_key_schema before the first commit /
 * tree load.
 */
STM_MUST_USE
stm_status stm_alloc_set_crypt_ctx(stm_alloc *a,
                                   const stm_btree_crypt_ctx *cx);

/*
 * The root of the tree the last commit landed with, or that was loaded; paddr 0
 * before. A flush answers the root it would have: this one stands until its
 * finalize, and all its nodes with it.
 */
STM_MUST_USE
stm_status stm_alloc_get_tree_root(const stm_alloc *a, stm_tree_image_root *out);

/* #791 mount reconcile: report every live bootstrap node the durable data-
 * allocator tree occupies via `fn`. See the reconcile API in stratum/bootstrap.h. */
STM_MUST_USE
stm_status stm_alloc_reconcile_mark(stm_alloc *a,
                                       stm_reconcile_mark_fn fn, void *ctx);

/* For the admission (stm_tree_image_measure). The runs PENDING are not in it: a
 * commit sweeps those it has the room for (stm_alloc_flush), *out_swept of them at
 * the last flush. */
STM_MUST_USE
stm_status stm_alloc_measure(stm_alloc *a, stm_tree_image_size *out,
                             uint64_t *out_swept);

/* Maximal free runs of the data area (gaps between ranges, PENDING ones
 * occupying). No reserve here splits one: each takes a run's start or
 * all of it, unless a hint places it inside one. */
STM_MUST_USE
stm_status stm_alloc_free_runs(stm_alloc *a, uint64_t *out_n);

/*
 * Release the handle and its sub-handles (bootstrap + tree). Callers
 * must ensure no other thread is using `a` at close time; close does
 * not self-quiesce and destroys the internal mutex (per POSIX,
 * destroying a locked mutex is undefined behavior).
 */
void stm_alloc_close(stm_alloc *a);

/*
 * P5-3c: set the pool-level device_id this alloc belongs to. Stamped
 * into the top 16 bits of every paddr returned by stm_alloc_reserve,
 * and validated in the top 16 bits of every paddr passed to free /
 * ref / lookup / is_allocated.
 *
 * Default at create is 0 (legacy single-device semantics). Multi-
 * device pools call this for each additional device's alloc (device
 * 0's alloc stays at the default).
 *
 * MUST be called before any reserve on this alloc; pre-reserve
 * invariant keeps the returned-paddr stream internally consistent
 * (every paddr returned by reserve has the same top 16 bits, matching
 * what free / lookup expect).
 *
 * R15 F3 P1: refuses (STM_EBUSY) if the tree has an entry, or one was
 * written or loaded, since paddrs stamped under the OLD device_id would be rejected
 * at free/lookup under the NEW device_id. The correct call order
 * is: stm_alloc_create → stm_alloc_set_device_id → (crypt ctx) →
 * first reserve / load.
 *
 * Returns STM_EINVAL on a NULL handle, STM_EBUSY if the tree is
 * already in use. Accepts any device_id in [0, STM_POOL_DEVICES_MAX)
 * — the upper bound comes from pool.h.
 */
STM_MUST_USE
stm_status stm_alloc_set_device_id(stm_alloc *a, uint16_t device_id);

/* P5-3c: read back the device_id set via stm_alloc_set_device_id.
 * 0 by default (legacy single-device). */
STM_MUST_USE
stm_status stm_alloc_get_device_id(const stm_alloc *a, uint16_t *out_device_id);

/* Whether the allocator's data area is the one `dev`'s layout gives now
 * (stm_bdev_layout_bytes; `dev` the pool's handle on the allocator's
 * device, NULL for the allocator's own): STM_EINVAL when it was opened
 * before the layout was set on a device that has grown, and would place
 * data where the device's tail labels are; STM_ERANGE when the device is
 * smaller than its layout. */
STM_MUST_USE
stm_status stm_alloc_check_layout(const stm_alloc *a, const stm_bdev *dev);

/*
 * Borrow the allocator's bootstrap handle. Used by higher layers
 * (stm_sync / stm_keyschema) that need to reserve node-sized paddrs
 * for their own persistent state from the same pool. The returned
 * pointer is valid for the lifetime of `a`.
 *
 * P4-4a: stm_sync holds a stm_keyschema that stores its sub-tree
 * nodes in the bootstrap pool alongside allocator-tree nodes.
 */
stm_bootstrap *stm_alloc_bootstrap(stm_alloc *a);

/* ========================================================================= */
/* Reserve / free / commit.                                                   */
/* ========================================================================= */

/*
 * Reserve a run of `nblocks` consecutive blocks in the data area. Scans
 * the tree for the first gap ≥ `nblocks` and inserts an entry there
 * with refcount = 1.
 *
 * `nblocks` must be ≥ 1. `hint_paddr` is advisory — if it lies in an
 * available gap the allocator prefers it; otherwise it's ignored. 0
 * means "no hint".
 *
 * No allocation leaves a 1-block gap, which no extent could use (one
 * block of data takes two with its tag): a request takes at least 2
 * blocks, prefers a gap of exactly `nblocks` or at least 2 longer, and
 * takes a gap 1 longer whole only when no other gap fits. A hint that
 * would leave a 1-block gap on either side is ignored.
 *
 * `*out_paddr` returns the absolute paddr of the first block.
 *
 * Returns STM_ENOSPC if no gap of the requested size exists.
 */
STM_MUST_USE
stm_status stm_alloc_reserve(stm_alloc *a, uint64_t nblocks,
                              uint64_t hint_paddr,
                              uint64_t *out_paddr);

/*
 * The dirty reservation: the blocks the dirty buffer's drains will spend
 * (ext4's dirty-cluster counter). On a guarded allocator (the fs guards
 * every allocator it mounts) stm_alloc_reserve and stm_alloc_dirty_reserve
 * refuse with STM_ENOSPC unless the reservation and the slop stay free
 * after them: free - reserved - slop >= nblocks, free counting allocated
 * and PENDING blocks as used. The slop (stm_alloc_slop_blocks) is 2% of the
 * data area, at most 4096 blocks (ext4's reserved clusters): the drain's
 * margin, half of which an allocation made to free space may spend. An
 * unguarded allocator checks only for a gap, as before.
 *
 * stm_alloc_reserve_for_drain is the drain's own allocation: it spends the
 * reservation, so it checks only for a gap, and its blocks count in flight
 * (still inside `reserved`, already out of `free`, so no other allocation
 * counts them twice) until stm_alloc_dirty_release settles them.
 */
STM_MUST_USE
stm_status stm_alloc_reserve_for_drain(stm_alloc *a, uint64_t nblocks,
                                       uint64_t hint_paddr,
                                       uint64_t *out_paddr);
/* An allocation made to free space (the block a truncate rewrites) may spend
 * half the slop, never the reservation, so a full pool can still be cut down:
 * ZFS's net-free transactions. It is an allowance, not a proof: an extent that
 * is shared or held by a snapshot frees nothing when it goes. */
STM_MUST_USE
stm_status stm_alloc_reserve_netfree(stm_alloc *a, uint64_t nblocks,
                                     uint64_t hint_paddr,
                                     uint64_t *out_paddr);

/*
 * As the three reserves above, but take the first free run of at least 2
 * blocks, up to `max_nblocks` of it (all of a run 1 block longer, which no
 * allocation could use alone, or 1 block less where the room is short),
 * and report the length taken in *out_nblocks. STM_ENOSPC: the room holds
 * fewer than 2 blocks, or no free run of 2 does. A write too long for any
 * free run takes its pieces this way.
 */
STM_MUST_USE
stm_status stm_alloc_reserve_upto(stm_alloc *a, uint64_t max_nblocks,
                                  uint64_t *out_paddr, uint64_t *out_nblocks);
STM_MUST_USE
stm_status stm_alloc_reserve_upto_for_drain(stm_alloc *a, uint64_t max_nblocks,
                                            uint64_t *out_paddr,
                                            uint64_t *out_nblocks);
STM_MUST_USE
stm_status stm_alloc_reserve_upto_netfree(stm_alloc *a, uint64_t max_nblocks,
                                          uint64_t *out_paddr,
                                          uint64_t *out_nblocks);

/* The length the matching reserve_upto would take now, reserving nothing.
 * `cls_netfree` / `cls_drain` pick its room as those forms do. */
STM_MUST_USE
stm_status stm_alloc_peek_upto(stm_alloc *a, uint64_t max_nblocks,
                               bool cls_netfree, bool cls_drain,
                               uint64_t *out_nblocks);

/*
 * Give back a range reserved here that no record names: it is free at once,
 * not PENDING, and the gap it came from is whole again. For one that was
 * written to only where each write has a nonce of its own whatever its
 * address, as data has (extent.h) and a metadata node or a cold chunk has
 * not. STM_ENOENT: no range starts at `paddr`; STM_EINVAL: the range is not
 * at refcount 1. The drain gives back its own with the _for_drain form, which
 * also takes them out of its blocks in flight, and frees one that has to go
 * PENDING with stm_alloc_free_for_drain, for the same reason: what the range
 * was to hold is still buffered, and needs others.
 */
STM_MUST_USE
stm_status stm_alloc_unreserve(stm_alloc *a, uint64_t paddr);
STM_MUST_USE
stm_status stm_alloc_unreserve_for_drain(stm_alloc *a, uint64_t paddr);

/*
 * As the two above, but only where the range joins free space on a side:
 * one fenced by ranges (or the area's ends) on both would cut a new free
 * run, which a later write could take as a piece no claim counted, and is
 * refused STM_EBUSY, to be freed PENDING until the commit instead.
 */
STM_MUST_USE
stm_status stm_alloc_unreserve_joining(stm_alloc *a, uint64_t paddr);
STM_MUST_USE
stm_status stm_alloc_unreserve_joining_for_drain(stm_alloc *a, uint64_t paddr);

/*
 * A range of the drain's that begins at `from` took no write before `to`: until the
 * next flush the drain's places are looked for behind that. The first time from `to`
 * on, then as far behind it as the places refused in a row reach, so that a patch of
 * the device costs about the logarithm of its length. Each time the search has started
 * again from the front, half as far as in the lap before; where that is in front of the
 * row's first range, a new row begins. stm_alloc_drain_landed ends the row.
 * Where nothing is free behind the mark a reserve starts at the front again; one of
 * more than 2 blocks answers STM_ENOSPC as long as a shorter run lies behind, for its
 * caller can have pieces.
 *
 * A range cut out of a gap at the mark leaves the free blocks in front of it as a free
 * run that was none before, and a later write could take that as a piece no claim
 * counted. False says that no such run is admitted: then a gap across the mark is left
 * out, unless the caller admits one and says so (stm_alloc_drain_cut). It serves until
 * a range has made it, and again once that range is given back and joins the front.
 */
STM_MUST_USE
bool stm_alloc_drain_pass(stm_alloc *a, uint64_t from, uint64_t to);
void stm_alloc_drain_cut(stm_alloc *a);
void stm_alloc_drain_landed(stm_alloc *a);

void stm_alloc_set_guarded(stm_alloc *a, bool guarded);
STM_MUST_USE
stm_status stm_alloc_dirty_reserve(stm_alloc *a, uint64_t nblocks);
/* Gives back `nblocks` of the reservation and settles the drain's blocks
 * in flight: what it allocated is allocated, and what it popped is no
 * longer reserved. Called with no drain write running. */
void stm_alloc_dirty_release(stm_alloc *a, uint64_t nblocks);
/* Sets the reservation outright, for a device attached while writes are
 * buffered: it carries the pool's whole reservation. */
void stm_alloc_dirty_set(stm_alloc *a, uint64_t nblocks);
uint64_t stm_alloc_dirty_reserved(const stm_alloc *a);
uint64_t stm_alloc_slop_blocks(const stm_alloc *a);
/* What an allocation outside the drain can still get: free less the
 * reservation (net of the drain's blocks in flight), the slop, and every
 * block the tree held at load that no allocation could use (a 1-block gap,
 * or a 1-block range, which leaves one when freed); free on an unguarded
 * allocator. */
uint64_t stm_alloc_avail_blocks(const stm_alloc *a);
/* What a net-free allocation (stm_alloc_reserve_netfree) can still get:
 * as stm_alloc_avail_blocks, but it keeps only half the slop. */
uint64_t stm_alloc_avail_netfree_blocks(const stm_alloc *a);

/*
 * Free a previously-reserved range (matched by its starting paddr).
 * Models `allocator.tla`'s `Unref` with the main owner:
 *
 *   - refcount > 1: decrement, entry stays ALLOCATED.
 *   - refcount = 1: entry transitions to PENDING (tree value keeps
 *     refcount = 0; paddr added to the PENDING list stamped with
 *     `free_gen`; bits stay reserved against reuse until sweep).
 *   - refcount = 0 (already PENDING): STM_EINVAL (double-free).
 *
 * free_gen contract (CF-4 B): the free itself mutates the alloc tree,
 * so the NEXT commit always runs. A commit sweeps the entries with
 * `free_gen < committed_gen`, and does so before it asks whether
 * anything changed: a sweep is itself a change that commit writes.
 * So a free stamped with a gen <= the authoritative gen is reclaimed
 * (swept to FREE) by the next commit, its PENDING entry never made
 * durable; and one stamped with the gen current at the free is made
 * durable as PENDING by the next commit and reclaimed by the commit
 * after that one, with nothing else changed in between: the second
 * of two commits made one after the other (tests/test_rc2_concurrent.c,
 * rc2_read_outlives_its_records_block). So it is where the metadata area
 * has the nodes: a commit sweeps no more than it has room to write
 * (stm_alloc_flush), and the rest waits for the ones after it. A commit
 * of an unchanged pool stops short (the clean-commit short-circuit) when
 * it swept nothing. The evacuation paths stamp the
 * authoritative gen; the sync layer's drops of replaced blocks stamp
 * the current one.
 *
 * Returns STM_ENOENT if no entry starts at `paddr`.
 */
STM_MUST_USE
stm_status stm_alloc_free(stm_alloc *a, uint64_t paddr, uint64_t free_gen);
/* As that, a range that stm_alloc_reserve_for_drain took and nothing names. */
STM_MUST_USE
stm_status stm_alloc_free_for_drain(stm_alloc *a, uint64_t paddr, uint64_t free_gen);
/* As stm_alloc_free, a range that a device would not write: it waits as any other, and
 * stm_alloc_pending_unrefused_by leaves it out. A mount forgets which those were. */
STM_MUST_USE
stm_status stm_alloc_free_refused(stm_alloc *a, uint64_t paddr, uint64_t free_gen);

/*
 * Bump refcount on an allocated range. Models `allocator.tla`'s `Ref`.
 * Chunk 4b exposes this for future snapshot support; chunk 4b tests
 * cover the API but the filesystem's snapshot path doesn't call it
 * yet.
 *
 * Returns STM_ENOENT if no entry starts at `paddr`, STM_EINVAL if the
 * entry is PENDING (refcount = 0).
 */
STM_MUST_USE
stm_status stm_alloc_ref(stm_alloc *a, uint64_t paddr);

/*
 * The allocator's part of a commit, in the steps tree_image.h has them. The
 * flush first sweeps the PENDING entries with `free_gen < committed_gen` (the
 * allocator.tla strict-less-than criterion): each one's tree entry and list
 * entry go. The sweep stands whatever becomes of the commit. The bootstrap
 * pool's bitmap is the caller's to commit, after the flush.
 *
 * In an armed commit the sweep takes no more entries than there are nodes for,
 * beside the tree's other changes and the `leave` nodes the caller still needs of
 * the pool: the others wait for the next one, which goes on where this one
 * stopped. So nobody's room is spent on it, and it fails no commit. A flush kept for the commit's retry sweeps nothing: the retry
 * would write another tree.
 *
 * A finalize with no flush open is STM_OK: a device can be left out of a commit
 * (FAULTED), and its allocator goes on answering the root it had.
 */
STM_MUST_USE
stm_status stm_alloc_flush(stm_alloc *a, uint64_t committed_gen,
                           uint64_t leave, stm_tree_image_root *out);
STM_MUST_USE
stm_status stm_alloc_finalize(stm_alloc *a);
void stm_alloc_abort(stm_alloc *a);
void stm_alloc_keep(stm_alloc *a, bool durable);

/*
 * Holds, in RAM only: a reader that copied records outside the sync lock
 * (a send) keeps their runs from the sweep while it reads them. Neither
 * kind changes a refcount, the tree or anything durable: a held run stays
 * PENDING (refcount 0) and is swept as it would have been without the
 * hold, at the earliest by the later of the second commit after its free
 * and the first after its last hold goes; a crash drops every hold.
 *
 * A barrier keeps every run that goes PENDING after it is raised, by the
 * order of the frees under the allocator's lock (not by their free_gen,
 * which the evacuation paths stamp below the current gen), until it is
 * dropped. A pin keeps the run that starts at `paddr` while its count is
 * above zero; two readers can pin one run. A pin keeps whatever run
 * starts there: it cannot tell the run a reader's record named from a
 * later write's at the same start.
 *
 * stm_alloc_pin: STM_EINVAL for a NULL allocator or a paddr on another
 * device; STM_ENOENT if no run starts at `paddr` (a PENDING run can be
 * pinned); STM_ECORRUPT for a malformed tree entry; STM_ERANGE at the
 * count's ceiling.
 * stm_alloc_unpin: STM_ENOENT if the run is not pinned.
 * stm_alloc_barrier_drop: STM_ENOENT for a token not raised here.
 */
STM_MUST_USE
stm_status stm_alloc_barrier_raise(stm_alloc *a, uint64_t *out_token);
STM_MUST_USE
stm_status stm_alloc_barrier_drop(stm_alloc *a, uint64_t token);
STM_MUST_USE
stm_status stm_alloc_pin(stm_alloc *a, uint64_t paddr);
STM_MUST_USE
stm_status stm_alloc_unpin(stm_alloc *a, uint64_t paddr);

/* Unique per allocator in the process, never 0: tells a replaced
 * allocator from the one a hold was taken on. */
uint64_t stm_alloc_serial(const stm_alloc *a);

/* The PENDING blocks no hold keeps: what commits can sweep. And of those the ones
 * freed at generation `gen` or before. */
uint64_t stm_alloc_pending_unheld_blocks(const stm_alloc *a);
uint64_t stm_alloc_pending_freed_by(const stm_alloc *a, uint64_t gen);
/* Of the latter, all but what a device refused (stm_alloc_free_refused). */
uint64_t stm_alloc_pending_unrefused_by(const stm_alloc *a, uint64_t gen);

/* The blocks the sweeps of this handle have given back so far. */
uint64_t stm_alloc_swept_blocks(const stm_alloc *a);

/* ========================================================================= */
/* Inspection.                                                                */
/* ========================================================================= */

/*
 * Counter reads (no tree scan), the data area's all of one moment: as the
 * last op on `a` to finish left them. Waits for no op and no commit, so a
 * commit's own sweep shows once stm_alloc_flush returns.
 */
STM_MUST_USE
stm_status stm_alloc_stats_get(const stm_alloc *a, stm_alloc_stats *out);

/* O(1) total blocks currently on the PENDING free-list (refcount=0,
 * awaiting a commit whose committed_gen exceeds their free_gen), read
 * under a->lock: it waits out a commit under way, unlike
 * stm_alloc_stats_get. The reclaim-on-ENOSPC gate (CF-4 C): non-zero
 * means an allocation that hit ENOSPC may be able to recover space by
 * committing to sweep the PENDING list. Returns 0 for a NULL alloc. */
uint64_t stm_alloc_pending_blocks(const stm_alloc *a);

/* O(1) free data-block count: total - allocated - pending, read under
 * a->lock: it waits out a commit under way, unlike
 * stm_alloc_stats_get(...).data_free_blocks, and agrees with it otherwise.
 * The admission fast-path read for the #40 pool-aware dirty-buffer check.
 * Returns 0 for a NULL alloc. */
uint64_t stm_alloc_data_free_blocks(const stm_alloc *a);

/*
 * Query the entry at `paddr`. On success `*out_length_blocks` (if
 * non-NULL) gets the range's length and `*out_refcount` (if non-NULL)
 * gets the current refcount. A returned `*out_refcount == 0` means the
 * entry is PENDING (awaiting commit-sweep); `STM_ENOENT` means no
 * entry exists at that start_block.
 */
STM_MUST_USE
stm_status stm_alloc_lookup(const stm_alloc *a, uint64_t paddr,
                             uint64_t *out_length_blocks,
                             uint32_t *out_refcount);

/*
 * Scrubber (P4-2): re-read every node of the on-disk allocator
 * tree and verify the full Merkle chain + AEAD tags. Does NOT
 * mutate the in-RAM tree. Returns STM_OK if the on-disk tree is
 * sound. STM_ECORRUPT on Merkle mismatch, STM_EBADTAG on AEAD failure.
 *
 * With no tree ever committed returns STM_OK trivially.
 *
 * Intended for admin-invoked scrubs and for regression-testing the
 * read path end-to-end.
 */
STM_MUST_USE
stm_status stm_alloc_verify(const stm_alloc *a);

/* Whether the durable tree is the image of what the handle holds, for tests:
 * stm_tree_image_check. */
STM_MUST_USE
stm_status stm_alloc_check(stm_alloc *a, bool *out_same);

/*
 * Range-containment query (chunk 4e). Answers "does `paddr` fall
 * within any tree entry (allocated or pending)?" in O(log m) via the
 * in-RAM SDArray + parallel length array.
 *
 * This is distinct from stm_alloc_lookup, which asks "is `paddr` the
 * START of an entry?" (exact start match). stm_alloc_is_allocated
 * handles the more common "is this block reserved" question without
 * requiring the caller to know the range's start.
 *
 * Returns STM_OK with *out_allocated = true/false on a successful
 * query. STM_ECORRUPT / STM_ENOMEM if the accel structures couldn't
 * be rebuilt from a dirty state.
 */
STM_MUST_USE
stm_status stm_alloc_is_allocated(const stm_alloc *a, uint64_t paddr,
                                    bool *out_allocated);

/*
 * P5-4b-ii-α: lowest-paddr ALLOCATED entry in the tree.
 *
 * Returns the entry with the smallest `start_block` whose refcount is
 * >= 1 — i.e., the "first" allocated range in iteration order. PENDING
 * entries (refcount = 0) are skipped; they occupy space in the tree
 * until the next sync_commit sweeps them, but are not live from the
 * evacuation POV.
 *
 * On STM_OK, `*out_paddr` gets the entry's full paddr (device_id in
 * top 16 bits, start_block in low 48) and `*out_length_blocks` gets
 * its length.
 *
 * Evacuation drives this by repeatedly calling until STM_ENOENT —
 * each call yields the current-lowest allocated range, which is then
 * read + mirrored + freed, shrinking the tree until empty.
 *
 *   STM_OK        — *out_paddr / *out_length_blocks populated.
 *   STM_ENOENT    — no allocated entries remain (tree empty or all
 *                    PENDING). Caller transitions to finish_evacuation.
 *   STM_ECORRUPT  — malformed tree entry (key_len != 8 or val_len != 8).
 */
STM_MUST_USE
stm_status stm_alloc_first_allocated(const stm_alloc *a,
                                        uint64_t *out_paddr,
                                        uint64_t *out_length_blocks);

/*
 * P5-5-α: scrub cursor support. Same as `stm_alloc_first_allocated` but
 * resumes scanning at `min_start_block` (inclusive). Returns the first
 * entry whose `start_block >= min_start_block` AND `refcount >= 1`,
 * skipping any PENDING entries in between.
 *
 * Used by scrub to advance through a device's alloc tree one range at a
 * time: after processing a range at `(paddr, length)`, caller passes
 * `min_start_block = stm_paddr_offset(paddr) + length` to get the next
 * one. When the tree has no further live entries at or after
 * `min_start_block`, returns STM_ENOENT — signals the device is drained
 * from the cursor's POV.
 *
 *   STM_OK        — *out_paddr / *out_length_blocks populated.
 *   STM_ENOENT    — no live entries at or after `min_start_block`.
 *   STM_ECORRUPT  — malformed tree entry (key_len != 8 or val_len != 8).
 *   STM_EINVAL    — NULL args or `min_start_block > UINT48_MAX`.
 */
STM_MUST_USE
stm_status stm_alloc_first_allocated_from(const stm_alloc *a,
                                             uint64_t min_start_block,
                                             uint64_t *out_paddr,
                                             uint64_t *out_length_blocks);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_ALLOC_H */
