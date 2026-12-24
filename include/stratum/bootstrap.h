/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Block allocator — public API.
 *
 *   see ARCHITECTURE §6 (Allocator model)
 *   see specs/allocator.tla (refcount + deferred-free spec)
 *
 * This header is the allocator's external surface. Phase 3 chunk 4a lands
 * the bootstrap-pool-only path: a per-device bitmap-managed region that
 * hosts (in 4b) the allocator Bε-tree's own nodes. The Bε-tree allocator
 * itself (tracking user-data ranges via tree entries) arrives in chunk 4b
 * and reuses this same `stm_bootstrap` abstraction.
 *
 * Layout on disk:
 *
 *    [Label 0 | Label 1 | margin | Bootstrap pool | data area | Label 2 | Label 3]
 *    ^        ^         ^        ^               ^           ^         ^
 *    0        256K      512K     1 MiB           1 MiB+size  end-512K  end-256K
 *
 * The 512 KiB margin between Label 1 and the bootstrap pool is a
 * reservation for format growth (ARCH §5.3.1 / §6.5.1).
 *
 * Bootstrap pool layout (within the pool itself):
 *
 *    [hdr A | hdr B | bitmap A (14 blk) | bitmap B (14 blk) | pad | data...]
 *    block  0       1   2 .. 15           16 .. 29           30-31  32 ..
 *
 * Header slots A/B (one block each) ping-pong for torn-write safety;
 * bitmap slots A/B (STM_BOOTSTRAP_BITMAP_BLOCKS = 14 blocks each) likewise.
 * The bitmap tracks data NODES at 16-KiB (4-block) granularity — each bit
 * = 1 if its node is allocated (or deferred-free / PENDING), 0 if free.
 * The data area starts at block 32 (STM_BOOTSTRAP_DATA_START_BLOCK);
 * blocks 30..31 are reserved. One bitmap slot's 14 x 4 KiB = 458752 bits
 * cap the pool at 458752 nodes x 16 KiB ~= 7 GiB; larger devices return
 * STM_ENOTSUPPORTED on create until a dynamically sized bitmap lands.
 *
 * A NODE (STM_BOOTSTRAP_NODE_BLOCKS = 4 blocks, 16 KiB) is the bitmap
 * quantum and the minimum reservation — the COW B+tree node size from
 * Phase 9.6 §3.4. The 128-KiB btnode reservation used by btree_store /
 * keyschema / repair_log is STM_BOOTSTRAP_UNIT_BLOCKS = 8 nodes — still a
 * valid reservation multiple, no longer the bitmap granularity.
 *
 * Deferred-free semantics mirror `specs/allocator.tla` exactly:
 *
 *    - stm_bootstrap_free(paddr, nblocks, free_gen) stamps a PENDING entry.
 *      Bitmap bit stays set (the range is reserved against any concurrent
 *      reserve) but an in-RAM list remembers free_gen.
 *    - stm_bootstrap_commit(committed_gen) sweeps all PENDING with
 *      free_gen < committed_gen → clears the bitmap bit, drops the entry.
 *      It then COWs the bitmap to the other slot and writes a new header
 *      to the other header slot, fsyncing before returning.
 *
 * One refinement the model does not have: under stm_sync_commit's defer
 * window the sweep is promoted only after the barrier, so a commit's own
 * COW cannot see it. A reserve that finds no free run therefore reuses the
 * PENDING entries below the armed target generation early (see
 * stm_bootstrap_reserve). They are exactly the entries that commit's stage
 * would sweep, freed while building a generation at or before the
 * authoritative one, so no durable uberblock names them; the reuse moves
 * them from after the commit's promotion to its flush, which is where the
 * per-component commits before CF-4 B swept them. The model's FREE also
 * stands for "no reader holds it", which the generation alone does not
 * give a commit that runs beside readers (CF-4 C's reclaim-on-ENOSPC
 * commits hold fs->global SH; wait-free lookups hold no lock at all), so
 * an early reuse also waits until EBR would free an object retired when
 * the entry was freed (stm_ebr_epoch_reclaimable).
 *
 * Caller-supplied `free_gen` is the current commit's generation at the
 * time of free; caller-supplied `committed_gen` is the highest generation
 * whose pre-commit state is no longer referenced by any reader. In Phase 3
 * chunks 4+ the commit protocol drives these; for chunk 4a they are
 * driven directly by tests.
 */
#ifndef STRATUM_V2_BOOTSTRAP_H
#define STRATUM_V2_BOOTSTRAP_H

#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;
typedef struct stm_bdev stm_bdev;   /* forward from block.h */

/* ========================================================================= */
/* Constants.                                                                 */
/* ========================================================================= */

/* Byte offset at which the bootstrap pool begins on every device. After
 * Label 0 + Label 1 (2 × 256 KiB at the head) plus a 512 KiB margin. */
#define STM_BOOTSTRAP_OFFSET          (UINT64_C(1) * 1024u * 1024u)

/* Bitmap-bit granularity: a metadata-tree NODE, in 4 KiB blocks.
 * 4 × 4 KiB = 16 KiB — the COW B+tree node size (Phase 9.6 §3.4). This is
 * the minimum reservation quantum: every stm_bootstrap_reserve / _free
 * `nblocks` argument must be a nonzero multiple of STM_BOOTSTRAP_NODE_BLOCKS. */
#define STM_BOOTSTRAP_NODE_BLOCKS     4u

/* The 128-KiB btnode reservation size = 8 nodes. The whole-tree-rebuild
 * btree_store (the keyschema with it) and the single-node repair_log reserve
 * one STM_BOOTSTRAP_UNIT_BLOCKS run per 128-KiB btnode. It is no longer the
 * bitmap granularity — that is STM_BOOTSTRAP_NODE_BLOCKS — but remains a
 * valid (8-node) reservation multiple. */
#define STM_BOOTSTRAP_UNIT_BLOCKS     (8u * STM_BOOTSTRAP_NODE_BLOCKS)

/* Default bootstrap pool size: max(64 MiB, device_size / 1024). ARCH §6.5.1. */
#define STM_BOOTSTRAP_MIN_SIZE_BYTES  (UINT64_C(64) * 1024u * 1024u)
#define STM_BOOTSTRAP_SIZE_DIVISOR    1024u

/* Header slots (one 4 KiB block each) inside the bootstrap pool. */
#define STM_BOOTSTRAP_HDR_SLOT_A          0u
#define STM_BOOTSTRAP_HDR_SLOT_B          1u

/* Blocks per bitmap slot. 14 × 4 KiB = 56 KiB = 458752 bits. The two
 * bitmap slots (A at block 2, B at block 16) plus the two header slots
 * fill blocks 0..29; blocks 30..31 are reserved before the data area. */
#define STM_BOOTSTRAP_BITMAP_BLOCKS       14u
#define STM_BOOTSTRAP_BITMAP_SLOT_A       2u
#define STM_BOOTSTRAP_BITMAP_SLOT_B       (STM_BOOTSTRAP_BITMAP_SLOT_A + \
                                           STM_BOOTSTRAP_BITMAP_BLOCKS)

/* Maximum node count: one bitmap slot's bits (14 blocks × 4096 bytes ×
 * 8 bits). 458752 nodes × 16 KiB ≈ 7 GiB max bootstrap pool. Devices
 * needing more return STM_ENOTSUPPORTED on create until a dynamically
 * sized (multi-region) bitmap lands. */
#define STM_BOOTSTRAP_MAX_NODES       (STM_BOOTSTRAP_BITMAP_BLOCKS * 4096u * 8u)

/* First block (within the bootstrap pool) of the data area. Equal to
 * STM_BOOTSTRAP_UNIT_BLOCKS — a multiple of STM_BOOTSTRAP_NODE_BLOCKS, so
 * node 0 starts at a natural alignment and 128-KiB consumers stay aligned. */
#define STM_BOOTSTRAP_DATA_START_BLOCK    STM_BOOTSTRAP_UNIT_BLOCKS

/* On-disk format version of the bootstrap-pool header. v2: 16-KiB-node
 * bitmap granularity + a 14-block bitmap region (was v1: 128-KiB units,
 * single-block bitmap). v2 is a clean break — a v1 header is rejected at
 * the version check (v2 is pre-release; dev pools re-format). */
#define STM_BOOTSTRAP_HDR_VERSION         2u

/* Size (bytes) of the opaque user-data region stashed in each bootstrap
 * header slot. Layers above the bootstrap pool (e.g. the allocator)
 * use this to persist a small amount of state atomically with the
 * bootstrap commit — matching format life-cycle without adding their
 * own header slot. 256 bytes is enough for a bptr (64 B) plus room
 * for small counters. */
#define STM_BOOTSTRAP_USER_DATA_SIZE      256u

/* ========================================================================= */
/* Opaque handle + stats.                                                     */
/* ========================================================================= */

typedef struct stm_bootstrap stm_bootstrap;

typedef struct {
    /* Bootstrap pool geometry. */
    uint64_t bootstrap_size_blocks;   /* total blocks in the bootstrap region   */
    uint64_t data_node_blocks;        /* = STM_BOOTSTRAP_NODE_BLOCKS            */
    uint64_t total_nodes;             /* data-node count                        */

    /* Accounting (per the in-RAM bitmap + PENDING list). */
    uint64_t allocated_nodes;         /* bitmap bits set, PENDING included      */
    uint64_t pending_nodes;           /* pending-free nodes                     */
    uint64_t free_nodes;              /* total - allocated                      */

    /* Header / bitmap state. */
    uint64_t header_slot_live;        /* 0 or 1                                 */
    uint64_t bitmap_slot_live;        /* 0 or 1                                 */
    uint64_t bitmap_gen;              /* monotonic on each commit               */
    uint64_t early_reclaimed_nodes;   /* PENDING nodes a full reserve took back
                                         before their sweep (monotone)         */
    uint64_t early_filled_nodes;      /* of those, taken for a commit told to
                                         fill (stm_bootstrap_commit_fill)      */
    uint64_t early_forced_nodes;      /* of those, taken while a pinned reader
                                         still held them back (monotone)       */
    uint64_t restored_nodes;          /* free nodes a mount found a tree naming
                                         and took back (monotone)              */
} stm_bootstrap_stats;

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

/*
 * Format a fresh bootstrap pool on `d`. Writes header slot A + bitmap
 * slot A, both with bitmap_gen = 0 (subsequent commits increment); slot
 * B is left zero so mount-time selection falls unambiguously to A.
 * Returns an open handle via `*out_alloc`.
 *
 * `bootstrap_size_bytes` is the caller-specified pool size. 0 means
 * "use the ARCH default": max(STM_BOOTSTRAP_MIN_SIZE_BYTES,
 *                              device_size / STM_BOOTSTRAP_SIZE_DIVISOR).
 * Must be a multiple of STM_UB_SIZE (4 KiB). Must fit the device along
 * with the head/tail labels.
 *
 * Returns STM_EINVAL on argument errors, STM_ENOSPC when the bootstrap
 * pool doesn't fit the device, STM_ENOTSUPPORTED when the pool's data
 * node count exceeds STM_BOOTSTRAP_MAX_NODES.
 */
STM_MUST_USE
stm_status stm_bootstrap_create(stm_bdev *d,
                             const uint64_t pool_uuid[2],
                             const uint64_t device_uuid[2],
                             uint64_t bootstrap_size_bytes,
                             stm_bootstrap **out_alloc);

/*
 * The size stm_bootstrap_create gives the bootstrap pool of a device laid
 * out at `layout_bytes` when asked for `bootstrap_size_bytes`, or the
 * status it refuses with: the same rules, and no I/O.
 */
STM_MUST_USE
stm_status stm_bootstrap_size_for(uint64_t layout_bytes,
                                  uint64_t bootstrap_size_bytes,
                                  uint64_t *out_size_bytes);

/*
 * Open an existing bootstrap pool. Reads both header slots; picks the
 * one with the highest bitmap_gen that validates (magic, version,
 * self-csum, bitmap csum). Loads that header's bitmap into RAM.
 *
 * Returns STM_ENOENT if neither header is valid, STM_EBADVERSION if the
 * format version doesn't match, STM_ECORRUPT if both headers csum-fail
 * or the designated bitmap doesn't csum-match the header's record.
 */
STM_MUST_USE
stm_status stm_bootstrap_open(stm_bdev *d, stm_bootstrap **out_alloc);

/*
 * Flush in-RAM state (if dirty) and release the handle. Does NOT fsync
 * on its own — callers who need durability must `stm_bootstrap_commit`
 * first. The release itself is inert on the device side.
 */
void stm_bootstrap_close(stm_bootstrap *a);

/* ========================================================================= */
/* Reserve / free / commit.                                                   */
/* ========================================================================= */

/*
 * Reserve a run of `nblocks` consecutive blocks from the bootstrap pool.
 * `nblocks` must be a nonzero multiple of STM_BOOTSTRAP_NODE_BLOCKS; the
 * allocator serves in node-sized (16 KiB) chunks.
 *
 * `hint_paddr` is an optional allocation hint: if it points into the
 * bootstrap pool's data area and the node there is free, allocation
 * starts there; otherwise the hint is ignored and a roving cursor picks
 * up where it left off. 0 means "no hint". The hint is advisory only;
 * a successful reserve may return a different paddr.
 *
 * On success, `*out_paddr` gets the absolute paddr of the first block
 * of the reserved run (device 0 for single-device MVP; the device
 * field will be filled in once stm_bootstrap is parameterized per-device).
 * Returned paddrs are node-aligned (a multiple of STM_BOOTSTRAP_NODE_BLOCKS
 * from the data start) — not necessarily 128-KiB unit-aligned.
 *
 * When no run is free, PENDING entries freed below the armed commit's
 * target generation (see stm_bootstrap_commit_defer_begin) are returned to
 * the free set first: no durable uberblock names their nodes, so this
 * commit's own COW may reuse them rather than fail. An entry whose EBR
 * epoch a pinned reader has not yet left is waited for: the reserve
 * advances EBR (stm_ebr_try_advance) and naps for up to 50 ms on the
 * monotonic clock, then takes it anyway. A descent still pinned past that
 * (a long live walk, a stopped thread) reads the rewritten node, fails its
 * Merkle gate and goes again from the current root (a lookup restarts, a
 * scan resumes after its last key), so the wait only spares it that
 * restart. There is no wait when even the held-back nodes could not
 * complete a contiguous run of the requested size.
 *
 * Inside an armed commit a one-node reserve takes a free node from a group
 * (eight aligned nodes, one bitmap byte) already partly in use before it
 * breaks a group whose eight nodes are all available, and an eight-node
 * reserve takes a run across two partly used groups, then an aligned
 * group, before any other run, so the units the commit still needs stay
 * placeable; the reserve also holds the floor set
 * by stm_bootstrap_commit_set_floor.
 *
 * Returns STM_ENOSPC if no run of the requested size is free or the run
 * would cross the commit's floor, STM_ECORRUPT if the commit's view of
 * the available nodes disagrees with the bitmap, and STM_EBUSY between
 * stm_bootstrap_commit_defer_stage and _finalize, where the staged bitmap
 * is about to replace the live one.
 */
STM_MUST_USE
stm_status stm_bootstrap_reserve(stm_bootstrap *a, uint32_t nblocks,
                              uint64_t hint_paddr,
                              uint64_t *out_paddr);

/*
 * Mark `paddr .. paddr+nblocks` as PENDING. `nblocks` must be a multiple
 * of STM_BOOTSTRAP_NODE_BLOCKS; `paddr` must be node-aligned and within
 * the bootstrap pool's data area; the bits must currently be set (i.e.
 * the range was returned by a prior reserve and not yet freed).
 *
 * `free_gen` is stamped onto the PENDING entry. A subsequent
 * stm_bootstrap_commit(committed_gen) with `free_gen < committed_gen` will
 * transition the entry to FREE (clearing the bitmap bits).
 *
 * free_gen contract: stamp the generation whose build made the node
 * unreferenced -- the armed commit's target inside stm_sync_commit,
 * stm_sync_current_gen outside it -- never an older one. A full reserve
 * in a commit reuses entries stamped below that commit's target before
 * the commit's uberblock lands, so a node stamped with the authoritative
 * generation while that uberblock still names it would be overwritten
 * live, and a crash would mount a corrupt tree. Under the clean-commit
 * short-circuit (CF-4 B) a bare free may wait for the next MUTATING
 * commit to be swept; that is a delay only, and a full reserve takes it
 * early. Every in-tree caller stamps this way. The entry is in-RAM only;
 * a crash loses it and the still-set bits are reclaimed by the mount
 * reconcile (#791).
 *
 * Returns STM_EINVAL for alignment/range errors, and for a free_gen below
 * the last armed target (the part of the contract this pool can see).
 */
STM_MUST_USE
stm_status stm_bootstrap_free(stm_bootstrap *a, uint64_t paddr, uint32_t nblocks,
                           uint64_t free_gen);

/*
 * Take back the PENDING free of `paddr .. paddr+nblocks`, if there is one of
 * exactly that range: a tree that holds it was loaded, so the commit that
 * freed it is not the one the pool stands at. The range is allocated again as
 * if never freed, but for the list of units held (stm_bootstrap_free took it
 * off; stm_bootstrap_hold_unit puts it back). Outside an armed commit; or in one armed at the
 * very gen the free is stamped with, a failed commit tried again, which takes no
 * such unit for free (above).
 */
void stm_bootstrap_unfree(stm_bootstrap *a, uint64_t paddr, uint32_t nblocks);

/*
 * Sweep PENDING entries with `free_gen < committed_gen`, clear their
 * bitmap bits, and persist the resulting bitmap + header to the
 * currently-unused slots (COW).
 *
 * Write order:
 *   1. Pick the non-live bitmap slot; write new bitmap + csum → fsync.
 *   2. Pick the non-live header slot; write new header (with new
 *      bitmap_gen, new bitmap_block pointer, updated bitmap_csum) →
 *      fsync.
 * After both fsyncs complete, the new slots become live. A crash between
 * steps 1 and 2 leaves the old header pointing at the old (still valid)
 * bitmap, so recovery picks the old state cleanly. (The two fsyncs are
 * belt-and-braces even standalone: the header's bitmap csum detects a
 * header-durable-bitmap-torn reorder and open falls back to the other
 * pair — the R7a fallback the CF-4 B defer window leans on.)
 *
 * CF-4 B clean short-circuit: when the bitmap + user_data are unchanged
 * since the last persisted COW AND no PENDING entry is sweepable at
 * `committed_gen`, commit returns STM_OK without I/O and WITHOUT
 * advancing bitmap_gen (a byte-identical region re-write is
 * unobservable at open; bitmap_gen exists solely as the dual-slot
 * tiebreak). Callers that mutated state always get a real COW — every
 * mutator taints the dirty flag.
 *
 * Returns STM_OK on success. Device-level I/O errors propagate.
 */
STM_MUST_USE
stm_status stm_bootstrap_commit(stm_bootstrap *a, uint64_t committed_gen);

/* ========================================================================= */
/* CF-4 B commit-defer window (see docs/cf-4-design.md §4).                    */
/* ========================================================================= */

/*
 * Collapse the N per-component stm_bootstrap_commit calls inside one
 * stm_sync_commit into ONE staged slot-pair COW. While armed (_begin),
 * stm_bootstrap_commit records max(committed_gen) and returns STM_OK
 * without I/O or in-RAM mutation. `target_gen` is the generation the
 * commit will write; _begin also raises the bound below which a full
 * stm_bootstrap_reserve may reuse PENDING nodes early. The window is then
 * driven in three steps:
 *
 *   _stage:    run the scan + write the staged (bitmap, header) pair to
 *              the non-live slots at the recorded gen — its two fsyncs
 *              ride the caller's bdev barrier-defer window. NO in-RAM
 *              promotion. Clean short-circuits to a no-op. Idempotent
 *              on retry (rewrites the same non-live pair).
 *   _finalize: promote in-RAM state (live-slot swap, bitmap adopt,
 *              pending sweep, dirty clear). Call ONLY after the bdev
 *              barrier made the staged pair durable — promoting an
 *              undurable COW would let a later clean short-circuit
 *              skip a re-write the disk never saw.
 *   _cancel:   drop the window + staged bookkeeping without promotion;
 *              the dirty flag survives, so a retry re-runs the COW into
 *              the same (still non-live) pair — exactly the pre-CF-4-B
 *              failed-commit semantics.
 *
 * WHY single-COW is load-bearing (not just fewer fsyncs): two COWs in
 * one un-barriered window would ping-pong onto BOTH slot pairs — the
 * second scribbling the pre-commit durable pair — and a crash could
 * then tear both headers = unmountable bootstrap. One staged COW leaves
 * the pre-window pair untouched; the R7a self-csum fallback covers
 * every torn/partial staged outcome.
 *
 * Single-armer contract: stm_sync_commit only, under s->lock (same
 * envelope as the barrier-defer window). fs->global is EX for a commit and
 * SH for CF-4 C's reclaim-on-ENOSPC commits, so readers may run beside the
 * window: see the early reuse in stm_bootstrap_reserve.
 */
void       stm_bootstrap_commit_defer_begin   (stm_bootstrap *a,
                                               uint64_t target_gen);
STM_MUST_USE
stm_status stm_bootstrap_commit_defer_stage   (stm_bootstrap *a);
void       stm_bootstrap_commit_defer_finalize(stm_bootstrap *a);
void       stm_bootstrap_commit_defer_cancel  (stm_bootstrap *a);

/*
 * The armed commit's floor: a reserve that would leave fewer than `nodes`
 * available nodes, or fewer than `groups` groups with all eight available,
 * refuses with STM_ENOSPC. A node is available to the commit when its bit
 * is clear or it is PENDING below the commit's target. _begin, _finalize
 * and _cancel reset it to 0; a no-op outside an armed window.
 */
void stm_bootstrap_commit_set_floor(stm_bootstrap *a, uint64_t nodes,
                                    uint64_t groups);

/*
 * The armed commit's one-node reserves take the PENDING nodes of groups not
 * whole before they break a whole group, and wait for the readers that pin
 * them as a full reserve does. For a commit with too few whole groups for
 * less: the others leave what the last commit freed alone for one more, as
 * the uberblock before it names those nodes still. Reset as the floor is; a
 * no-op outside an armed window.
 */
void stm_bootstrap_commit_fill(stm_bootstrap *a);

/*
 * The nodes and whole groups available: inside an armed window, what the
 * commit may still reserve (its floor not subtracted); outside one, what a
 * commit targeting `next_target_gen` would start with (PENDING entries
 * below it, or below the last armed target if that is later). Outside a
 * window it rebuilds the view in place, so the caller excludes commits and
 * every other caller, as for stm_bootstrap_reserve.
 *
 * `out_holes` (may be NULL): the nodes clear in the bitmap in groups not
 * whole. A commit's one-node reserves take these before they break a whole
 * group, and each whole group one breaks then serves eight; an eight-node
 * reserve takes eight such nodes or one whole group. So `s` one-node and
 * `u` eight-node reserves break at most u + ceil(max(0, s - holes) / 8)
 * whole groups. In a commit that fills (stm_bootstrap_commit_fill) every
 * node of a group not whole is such a hole: nodes - 8 * groups of them.
 */
STM_MUST_USE
stm_status stm_bootstrap_avail(stm_bootstrap *a, uint64_t next_target_gen,
                               uint64_t *out_nodes, uint64_t *out_groups,
                               uint64_t *out_holes);

/*
 * What freeing the one-node reservations at `paddrs` (duplicates allowed)
 * would give the commit after the one that frees them, beyond what it has
 * anyway: the nodes allocated now and in no PENDING entry, and the whole
 * groups all eight of whose nodes are such nodes. The commit doing the
 * freeing cannot take any of them (its frees are stamped at its own
 * target), so they add to what it leaves. A group that would also need a
 * node available now is not counted, as that commit's own reserves may take
 * the node. Changes nothing; STM_ENOMEM leaves both counts 0. The caller
 * excludes commits, as for stm_bootstrap_avail.
 */
STM_MUST_USE
stm_status stm_bootstrap_free_credit(const stm_bootstrap *a,
                                     const uint64_t *paddrs, size_t n,
                                     uint64_t *out_nodes, uint64_t *out_groups);

/*
 * What freeing the one-node reservations at `paddrs` (duplicates allowed)
 * at `free_gen` gave: the nodes now in a PENDING entry stamped free_gen,
 * which the commit targeting free_gen cannot take and the one after finds
 * available, and the whole groups all eight of whose nodes are such nodes.
 * After the frees, the counterpart of stm_bootstrap_free_credit before
 * them. Changes nothing; STM_ENOMEM leaves both counts 0. The caller
 * excludes commits.
 */
STM_MUST_USE
stm_status stm_bootstrap_freed_gain(const stm_bootstrap *a, uint64_t free_gen,
                                    const uint64_t *paddrs, size_t n,
                                    uint64_t *out_nodes, uint64_t *out_groups);

/*
 * The unit at `paddr` is a store's copy, loaded or gone back to: it counts as
 * one a commit window reserved (stm_bootstrap_held_units). Nothing where it is
 * counted already or is not allocated whole.
 */
void stm_bootstrap_hold_unit(stm_bootstrap *a, uint64_t paddr);

/*
 * The units (eight-node runs) commit windows have reserved since open, or a
 * load found (stm_bootstrap_hold_unit), and still hold, and how many of them
 * are aligned groups: store copies, each freed by the commit that next
 * rewrites its store. A cancelled window empties its own; a unit reserved
 * outside a window and never held so is not in it.
 * Asked outside a window. The caller excludes commits.
 */
void stm_bootstrap_held_units(const stm_bootstrap *a, uint64_t *out_units,
                              uint64_t *out_aligned);

/* The data nodes of the area; fixed at create. */
uint64_t stm_bootstrap_total_nodes(const stm_bootstrap *a);

/* ========================================================================= */
/* #791 mount-time reconcile (rollback / crash orphan reclamation).           */
/* ========================================================================= */

/* Mark-sweep rooted at the durable uberblock. After mount loads every
 * bootstrap-backed tree, the caller marks every LIVE node paddr (walk each
 * tree via stm_btree_engine_walk_paddrs and feed every paddr to _mark; non-
 * bootstrap paddrs are ignored), then _end frees every ALLOCATED-but-UNMARKED
 * node -- rolled-back orphan allocations AND unswept-pending frees, both
 * unreachable from the durable UB (#791: these otherwise accumulate ~9
 * nodes/boot under a crash-loop and brick the pool). Freed bits become durable
 * on the next stm_bootstrap_commit.
 *
 * COMPLETENESS IS THE CALLER'S OBLIGATION: a live node left unmarked is freed
 * -> corruption. The bootstrap-backed trees that MUST all be walked: alloc
 * (per device) + alloc_roots + dataset-index + snapshot-index + cas (images,
 * tree_image.h, marked at NODE_BLOCKS) + keyschema + repair_log (btree_store
 * and single-node, marked at UNIT_BLOCKS) +
 * every present dataset's current content engine root AND every snapshot's
 * content engine root (btree_engine, marked at NODE_BLOCKS). Run the pass
 * before any reserve: the sweep cannot tell one made since the last commit
 * from an orphan. A free made since is pending, and _end keeps its nodes
 * allocated for the commit that releases it. Sequence: begin -> mark* -> end.
 *
 * A handle kept over an earlier session can hold frees of a commit the pool
 * does not stand at: one that failed, or one that answered so and is what the
 * mount found. A mark takes back the pending free of exactly its range: a
 * durable tree names it, and the next commit would release it.
 *
 * `nblocks` is the reserve span of the node at `paddr` -- a reserve sets
 * nblocks/NODE_BLOCKS consecutive bits and returns the FIRST node's paddr, so
 * mark must pass the SAME span the node was reserved at (UNIT_BLOCKS for the
 * btree_store/single-node trees, NODE_BLOCKS for engine nodes), symmetric with
 * stm_bootstrap_free. Passing too small a span leaves the live tail unmarked
 * -> _end frees it -> corruption. Must be a nonzero multiple of NODE_BLOCKS. */
STM_MUST_USE
stm_status stm_bootstrap_reconcile_begin(stm_bootstrap *a);
STM_MUST_USE
stm_status stm_bootstrap_reconcile_mark(stm_bootstrap *a, uint64_t paddr,
                                        uint32_t nblocks);
/* The marks so far are the live trees'; the marks from here on are the snapshots'. A
 * node either set marks stays, as ever. */
STM_MUST_USE
stm_status stm_bootstrap_reconcile_split(stm_bootstrap *a);

/* Past the split: a snapshot's list entry for this node names nothing it may free, since
 * the node is free already, or a live tree holds it and no view does. A clone's live tree
 * reaches what its snapshot names, so being live alone says nothing. */
bool stm_bootstrap_reconcile_entry_stale(const stm_bootstrap *a, uint64_t paddr);

/* Past the split: whether a snapshot's walk has marked this node. */
bool stm_bootstrap_reconcile_view_holds(const stm_bootstrap *a, uint64_t paddr);

STM_MUST_USE
stm_status stm_bootstrap_reconcile_end(stm_bootstrap *a, uint64_t *out_freed_nodes);

/* Abort an open reconcile pass: drop the marked-bitmap WITHOUT sweeping. The
 * fail-safe when a mark walk could not complete (an integrity error, a missing
 * handle) -- the allocated bitmap is left exactly as found, so an incomplete
 * mark can never free a live node. NULL-safe; a no-op outside a pass. */
void stm_bootstrap_reconcile_abort(stm_bootstrap *a);

/* The reconcile sink the subsystem reconcile-mark accessors report through is
 * stm_reconcile_mark_fn (defined in stratum/types.h so every subsystem header
 * can declare its accessor). `nblocks` is the node's reserve span -- UNIT_BLOCKS
 * for the btree_store / single-node trees (keyschema / repair_log), NODE_BLOCKS
 * for engine nodes (per-dataset + per-snapshot content trees, the images of the
 * allocators, alloc_roots and the dataset, snapshot and cas indices). The
 * sync-layer driver implements it, routing each (paddr, nblocks) to the owning
 * device's bootstrap
 * via stm_bootstrap_reconcile_mark. */

/* ========================================================================= */
/* Inspection.                                                                */
/* ========================================================================= */

/* Takes no lock and may run beside the pool's writers: it is called under
 * the allocator's mutex, which a commit takes inside sync->lock, so it cannot
 * take the locks that serialize them. Each field is a value it held during
 * the call; two fields need not be from the same instant, but free_nodes is
 * always total_nodes - allocated_nodes. */
STM_MUST_USE
stm_status stm_bootstrap_stats_get(const stm_bootstrap *a, stm_bootstrap_stats *out);

/* True when open could not confirm it took the newest header + bitmap
 * pair: a header slot did not read or decode, or the newer header's bitmap
 * failed and open took the older pair. The bitmap may then be a commit
 * older than the trees the mount takes, and marks free nodes they hold:
 * the mount's reconcile must complete before the first reserve. */
bool stm_bootstrap_bitmap_unconfirmed(const stm_bootstrap *a);

/* Report whether a given paddr's data node is currently allocated (bitmap
 * bit set, includes PENDING). For tests and diagnostics. */
STM_MUST_USE
stm_status stm_bootstrap_is_allocated(const stm_bootstrap *a, uint64_t paddr,
                                   bool *out_allocated);

/* ========================================================================= */
/* Opaque user-data region (chunk 5d).                                        */
/* ========================================================================= */

/*
 * Overwrite the bootstrap's in-RAM user-data region with `data` (up to
 * STM_BOOTSTRAP_USER_DATA_SIZE bytes). The new bytes become durable on
 * the next stm_bootstrap_commit. `len` must be ≤ STM_BOOTSTRAP_USER_DATA_SIZE;
 * the stored region is zero-padded on the right.
 *
 * This slot is intended for a SMALL amount of state whose lifecycle is
 * bound to the bootstrap header (e.g. the allocator-tree root paddr).
 * Users that need more storage should serialize to the data area and
 * keep only a pointer here.
 */
STM_MUST_USE
stm_status stm_bootstrap_set_user_data(stm_bootstrap *a,
                                        const void *data, size_t len);

/*
 * Copy the bootstrap's user-data region into `out_data` (at most
 * STM_BOOTSTRAP_USER_DATA_SIZE bytes). If `len < STM_BOOTSTRAP_USER_DATA_SIZE`
 * only the first `len` bytes are returned.
 */
STM_MUST_USE
stm_status stm_bootstrap_get_user_data(const stm_bootstrap *a,
                                        void *out_data, size_t len);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_BOOTSTRAP_H */
