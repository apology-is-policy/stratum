/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Bootstrap pool allocator (Phase 3 chunk 4a).
 *
 *   see ARCHITECTURE §6.5 (Bootstrap pool: no recursion)
 *   see specs/allocator.tla (refcount + deferred-free spec)
 *
 *   Revised 9.6-impl-1a (2026-05-17): the bitmap quantum dropped from a
 *   128-KiB unit to a 16-KiB NODE (STM_BOOTSTRAP_NODE_BLOCKS), and the
 *   bitmap region grew from one 4 KiB block to STM_BOOTSTRAP_BITMAP_BLOCKS.
 *   On-disk header format → v2 (clean break; v2 is pre-release).
 *
 * On-disk layout inside the bootstrap pool:
 *
 *   block 0       hdr slot A         (4 KiB)
 *   block 1       hdr slot B         (4 KiB)      ping-pong torn-write safety
 *   block 2..15   bitmap slot A      (14 × 4 KiB)
 *   block 16..29  bitmap slot B      (14 × 4 KiB) ping-pong torn-write safety
 *   block 30..31  padding            (2 × 4 KiB)  reserved
 *   block 32..    data area; allocated in 4-block nodes (16 KiB each)
 *
 * The header records which bitmap slot is "live" (slot A or B) by its
 * first-block index, along with a BLAKE3-256 csum of the bitmap region's
 * full payload (STM_BOOTSTRAP_BITMAP_BLOCKS blocks). Commits COW:
 *
 *   1. Build the new bitmap region in RAM, write it to the non-live
 *      bitmap slot, fsync.
 *   2. Build the new header (bitmap_gen+1, pointing at the new bitmap
 *      slot, with its csum), write to the non-live header slot, fsync.
 *
 * A crash between steps 1 and 2 leaves the old header still live — mount
 * picks it, reads the old (still valid) bitmap, and proceeds. A crash
 * mid-write in either slot is defeated by the self-csum: the half-written
 * slot's csum mismatches, so mount falls back to the other slot.
 */

#include <stratum/bootstrap.h>
#include <stratum/block.h>
#include <stratum/ebr.h>
#include <stratum/hash.h>
#include <stratum/super.h>       /* STM_UB_SIZE = 4096 */

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The on-disk bitmap region: STM_BOOTSTRAP_BITMAP_BLOCKS contiguous 4 KiB
 * blocks. 14 × 4096 = 57344 bytes = 458752 bits = STM_BOOTSTRAP_MAX_NODES. */
#define BITMAP_REGION_BYTES  ((size_t)STM_BOOTSTRAP_BITMAP_BLOCKS * STM_UB_SIZE)

_Static_assert(BITMAP_REGION_BYTES * 8u == STM_BOOTSTRAP_MAX_NODES,
               "bitmap region must hold exactly STM_BOOTSTRAP_MAX_NODES bits");
_Static_assert(STM_BOOTSTRAP_BITMAP_SLOT_B + STM_BOOTSTRAP_BITMAP_BLOCKS
               <= STM_BOOTSTRAP_DATA_START_BLOCK,
               "the two bitmap slots must fit before the data area");
_Static_assert(STM_BOOTSTRAP_DATA_START_BLOCK % STM_BOOTSTRAP_NODE_BLOCKS == 0,
               "the data area must start at a node-aligned block");
_Static_assert(STM_BOOTSTRAP_UNIT_BLOCKS % STM_BOOTSTRAP_NODE_BLOCKS == 0,
               "the 128-KiB unit must be a whole number of nodes");

/* ========================================================================= */
/* On-disk header.                                                            */
/* ========================================================================= */

/* Magic "STMALOC1" read as a little-endian uint64. */
#define STM_BOOTSTRAP_HDR_MAGIC    UINT64_C(0x31434F4C414D5453)

typedef struct {
    le64    h_magic;                 /*    0 :  8 */
    le32    h_version;               /*    8 :  4 */
    le32    h_flags;                 /*   12 :  4 */
    le64    h_pool_uuid[2];          /*   16 : 16 */
    le64    h_device_uuid[2];        /*   32 : 16 */
    le64    h_bitmap_gen;            /*   48 :  8 */
    le64    h_bitmap_block;          /*   56 :  8 — first block of live bitmap slot */
    le64    h_bitmap_bit_count;      /*   64 :  8 — node count                      */
    le64    h_bootstrap_size_blocks; /*   72 :  8 */
    le64    h_data_node_blocks;      /*   80 :  8 — 4 KiB blocks per node            */
    le64    h_data_start_block;      /*   88 :  8 */
    le64    h_bitmap_block_count;    /*   96 :  8 — 4 KiB blocks per bitmap slot     */
    uint8_t h_bitmap_csum[32];       /*  104 : 32 */
    uint8_t h_user_data[STM_BOOTSTRAP_USER_DATA_SIZE]; /*  136 : 256 */
    uint8_t h_reserved[3672];        /*  392 : 3672 */
    uint8_t h_csum[32];              /* 4064 : 32 */
} stm_bootstrap_hdr;

_Static_assert(sizeof(stm_bootstrap_hdr) == 4096,
               "stm_bootstrap_hdr must be exactly one 4 KiB block");

/* ========================================================================= */
/* In-RAM state.                                                              */
/* ========================================================================= */

typedef struct pending_entry pending_entry;
struct pending_entry {
    uint64_t       paddr;       /* absolute device paddr of first block */
    uint32_t       nblocks;     /* multiple of STM_BOOTSTRAP_NODE_BLOCKS */
    uint64_t       free_gen;    /* free_gen stamp */
    uint64_t       free_epoch;  /* stm_ebr_current_epoch() at the free */
    pending_entry *next;
};

struct stm_bootstrap {
    stm_bdev  *d;
    uint64_t   bootstrap_size_blocks;
    uint64_t   total_nodes;
    uint64_t   data_start_block;    /* in-pool block index of node 0 */
    uint64_t   pool_uuid[2];
    uint64_t   device_uuid[2];

    /* The writers are a commit, under sync->lock with fs->global held (EX,
     * or SH plus fs->txn WR), and fs.c's snapshot, rollback and destroy
     * frees, under fs->global EX; fs->global keeps the two apart.
     * stm_bootstrap_stats_get runs under the allocator's mutex, which a
     * commit takes inside sync->lock, so it cannot take its writers' locks:
     * what it reports is atomic, written relaxed, and each field read is a
     * value it held during the call. */

    /* Which slots are live. A commit flips to the other slot. */
    _Atomic uint32_t hdr_slot_live;    /* 0 or 1 (STM_BOOTSTRAP_HDR_SLOT_A/B) */
    _Atomic uint32_t bitmap_slot_live; /* 0 or 1                              */
    _Atomic uint64_t bitmap_gen;
    bool       bitmap_unconfirmed;  /* stm_bootstrap_bitmap_unconfirmed */

    /* In-RAM bitmap: bit i = 1 iff node i is allocated (or PENDING). */
    uint8_t   *bitmap;
    size_t     bitmap_bytes;        /* = ceil(total_nodes / 8)           */
    _Atomic uint64_t allocated_nodes;  /* bits set below total_nodes      */

    /* Deferred-free list. Head is the most-recently-freed entry. */
    pending_entry *pending_head;
    uint64_t       pending_count;   /* #entries                          */
    _Atomic uint64_t pending_nodes; /* total nodes across all entries    */

    /* Roving allocation cursor (in nodes). */
    uint64_t   rove_next_node;

    /* #791 mount-time reconcile: a transient "marked-live" bitmap, allocated
     * by stm_bootstrap_reconcile_begin and freed by _end. NULL outside a
     * reconcile pass. See the reconcile section below. */
    uint8_t   *reconcile_marked;
    uint8_t   *reconcile_live;     /* the marks made before the split */

    /* Chunk 5d: opaque user-data region stored in the header. Persisted
     * atomically with the bootstrap commit. */
    uint8_t    user_data[STM_BOOTSTRAP_USER_DATA_SIZE];

    /* CF-4 B: monotone taint — bitmap bits or user_data changed since the
     * last persisted COW. Set by reserve / reconcile-sweep / set_user_data;
     * cleared at COW finalize. Relaxed atomic: mutators are serialized
     * against commit by the callers' locks; the atomic is visibility
     * belt-and-braces, not a concurrency license. */
    atomic_bool dirty;

    /* CF-4 B commit-defer window (bootstrap.h). Armed/driven only from
     * stm_sync_commit under its lock envelope — single-threaded state. */
    bool       defer_armed;
    bool       defer_recorded;      /* any stm_bootstrap_commit landed?    */
    uint64_t   defer_gen;           /* max recorded committed_gen          */
    uint8_t   *staged_region;       /* non-NULL iff a staged COW is open   */
    uint32_t   staged_bitmap_slot;
    uint32_t   staged_hdr_slot;
    uint64_t   staged_gen;
    uint64_t   staged_swept_count;
    uint64_t   staged_swept_nodes;

    /* A PENDING entry with free_gen below this names a node no durable
     * uberblock can reach: it was freed while building a generation at or
     * before the authoritative one. The sync layer raises it to each
     * commit's target at stm_bootstrap_commit_defer_begin; it never falls,
     * because the target only grows. 0 = no commit armed yet, nothing is
     * reusable early. */
    uint64_t   reuse_below_gen;
    _Atomic uint64_t early_reclaimed_nodes;   /* monotone; stats */
    _Atomic uint64_t early_filled_nodes;      /* monotone; stats */
    _Atomic uint64_t early_forced_nodes;      /* monotone; stats */
    _Atomic uint64_t restored_nodes;          /* monotone; stats */

    /* What an armed commit may still reserve: a node is available when its
     * bit is clear or it is PENDING below the armed target, which the
     * commit's own reserve reuses early. One bitmap byte is one group, eight
     * aligned nodes, the placement of a STM_BOOTSTRAP_UNIT_BLOCKS run. Built
     * at stm_bootstrap_commit_defer_begin; every reserve in the window keeps
     * it in step. A free in the window stamps the target, so it adds
     * nothing. Sized with the bitmap at open, so arming cannot fail. */
    uint8_t   *avail;
    bool       avail_live;          /* the view describes this window */
    uint64_t   avail_nodes;
    uint64_t   avail_groups;        /* groups with all eight available */
    uint64_t   avail_partial;       /* groups with a clear bit, not whole */
    uint64_t   floor_nodes;         /* stm_bootstrap_commit_set_floor */
    uint64_t   floor_groups;
    bool       fill;                /* stm_bootstrap_commit_fill */
    /* The units (eight-node runs) finalized commit windows reserved since
     * open and still held, by first node: store copies, each freed by the
     * commit that next rewrites its store (stm_bootstrap_held_units); and
     * those the open window reserved, which join them at its finalize and
     * are dropped at its cancel. An entry that cannot be recorded empties
     * both; a unit reserved outside a window is in neither. */
    uint64_t  *held_units, *win_units;
    size_t     held_n, held_cap, win_n, win_cap;
};

/* ========================================================================= */
/* Helpers.                                                                   */
/* ========================================================================= */

/* STM_BOOTSTRAP_OFFSET in 4 KiB blocks. */
static inline uint64_t bootstrap_start_block(void)
{
    return STM_BOOTSTRAP_OFFSET / STM_UB_SIZE;
}

/* Device-level byte offset of a given in-pool block. */
static inline uint64_t device_byte_offset(uint64_t pool_block_idx)
{
    return STM_BOOTSTRAP_OFFSET + pool_block_idx * (uint64_t)STM_UB_SIZE;
}

/* Byte offset of header slot A/B (pool block 0 or 1). */
static inline uint64_t hdr_slot_offset(uint32_t slot)
{
    return device_byte_offset((slot == 0) ? STM_BOOTSTRAP_HDR_SLOT_A
                                           : STM_BOOTSTRAP_HDR_SLOT_B);
}

/* In-pool first-block index of bitmap slot A/B. */
static inline uint64_t bitmap_slot_block(uint32_t slot)
{
    return (slot == 0) ? STM_BOOTSTRAP_BITMAP_SLOT_A
                       : STM_BOOTSTRAP_BITMAP_SLOT_B;
}

/* Byte offset of bitmap slot A/B's first block. */
static inline uint64_t bitmap_slot_offset(uint32_t slot)
{
    return device_byte_offset(bitmap_slot_block(slot));
}

/* Map a bitmap-slot first-block index back to slot 0/1. The caller must
 * have validated `block` is one of the two slot block indices (which
 * load_bitmap_for_hdr does before the chosen header is used). */
static inline uint32_t block_to_bitmap_slot(uint64_t block)
{
    return (block == STM_BOOTSTRAP_BITMAP_SLOT_A) ? 0u : 1u;
}

/* Node index → absolute device paddr of the first block. */
static inline uint64_t node_to_paddr(const stm_bootstrap *a, uint64_t node_idx)
{
    uint64_t pool_block = a->data_start_block +
                          node_idx * (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
    return stm_paddr_make(0, bootstrap_start_block() + pool_block);
}

/* paddr → node index. Returns true on a valid, node-aligned, in-range paddr. */
static bool paddr_to_node(const stm_bootstrap *a, uint64_t paddr,
                          uint64_t *out_node_idx)
{
    if (stm_paddr_device(paddr) != 0) return false;
    uint64_t block = stm_paddr_offset(paddr);
    uint64_t bootstrap_first = bootstrap_start_block();
    if (block < bootstrap_first + a->data_start_block) return false;

    uint64_t pool_block = block - bootstrap_first;
    if ((pool_block - a->data_start_block) %
            (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS != 0) return false;

    uint64_t node = (pool_block - a->data_start_block) /
                    (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
    if (node >= a->total_nodes) return false;

    *out_node_idx = node;
    return true;
}

/* Bitmap bit accessors. */
static inline bool bit_is_set(const uint8_t *bm, uint64_t idx)
{
    return (bm[idx >> 3] & (uint8_t)(1u << (idx & 7u))) != 0;
}
static inline void bit_set(uint8_t *bm, uint64_t idx)
{
    bm[idx >> 3] |= (uint8_t)(1u << (idx & 7u));
}
static inline void bit_clear(uint8_t *bm, uint64_t idx)
{
    bm[idx >> 3] &= (uint8_t)~(1u << (idx & 7u));
}

/* The live bitmap's accessors keep allocated_nodes equal to its count. */
static inline void live_set(stm_bootstrap *a, uint64_t idx)
{
    if (bit_is_set(a->bitmap, idx)) return;
    bit_set(a->bitmap, idx);
    atomic_fetch_add_explicit(&a->allocated_nodes, 1u, memory_order_relaxed);
}
static inline void live_clear(stm_bootstrap *a, uint64_t idx)
{
    if (!bit_is_set(a->bitmap, idx)) return;
    bit_clear(a->bitmap, idx);
    atomic_fetch_sub_explicit(&a->allocated_nodes, 1u, memory_order_relaxed);
}

/* Bits past total_nodes in the last byte are not nodes. */
static uint64_t live_count(const stm_bootstrap *a)
{
    uint64_t n = 0;
    uint64_t whole = a->total_nodes / 8u;
    for (uint64_t i = 0; i < whole; i++)
        n += (uint64_t)__builtin_popcount(a->bitmap[i]);
    for (uint64_t i = whole * 8u; i < a->total_nodes; i++)
        if (bit_is_set(a->bitmap, i)) n++;
    return n;
}

/* After the live bitmap is replaced whole. */
static void live_recount(stm_bootstrap *a)
{
    atomic_store_explicit(&a->allocated_nodes, live_count(a),
                          memory_order_relaxed);
}

/* A recount would heal a write that bypassed live_set / live_clear before
 * any test saw it, so a test build checks the counter first. */
static void live_check(const stm_bootstrap *a, const char *where)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    uint64_t n = live_count(a);
    uint64_t c = atomic_load_explicit(&a->allocated_nodes, memory_order_relaxed);
    if (n != c) {
        fprintf(stderr, "bootstrap: allocated_nodes %llu, bitmap %llu at %s\n",
                (unsigned long long)c, (unsigned long long)n, where);
        abort();
    }
#else
    (void)a;
    (void)where;
#endif
}

/* BLAKE3 of the full bitmap region (STM_BOOTSTRAP_BITMAP_BLOCKS × 4 KiB). */
static void compute_bitmap_csum(const uint8_t *bitmap_region, uint8_t out[32])
{
    stm_blake3_hash h;
    stm_blake3(bitmap_region, BITMAP_REGION_BYTES, &h);
    memcpy(out, h.bytes, 32);
}

/*
 * Build the on-disk bitmap region from the in-RAM bitmap (zero-padded to
 * BITMAP_REGION_BYTES), csum it, and write it to bitmap slot `slot`. Does
 * NOT fsync — the caller fsyncs at the point its COW discipline requires.
 * `region` is a caller-owned BITMAP_REGION_BYTES scratch buffer (heap, to
 * keep 56 KiB off the stack).
 */
static stm_status write_bitmap_region(stm_bdev *d, uint32_t slot,
                                       const uint8_t *bitmap, size_t bitmap_bytes,
                                       uint8_t *region, uint8_t out_csum[32])
{
    memset(region, 0, BITMAP_REGION_BYTES);
    memcpy(region, bitmap, bitmap_bytes);   /* bitmap_bytes ≤ BITMAP_REGION_BYTES */
    compute_bitmap_csum(region, out_csum);
    return stm_bdev_write(d, bitmap_slot_offset(slot), region,
                          BITMAP_REGION_BYTES);
}

/* ========================================================================= */
/* Header encode / decode.                                                    */
/* ========================================================================= */

/*
 * Serialize `hdr_in` into a 4 KiB buffer suitable for direct bdev write.
 * Populates h_csum as BLAKE3-256 over bytes [0, 4064).
 */
static void encode_hdr(const stm_bootstrap_hdr *hdr_in, uint8_t buf[STM_UB_SIZE])
{
    memcpy(buf, hdr_in, sizeof *hdr_in);

    /* Zero the csum field before hashing. */
    memset(buf + offsetof(stm_bootstrap_hdr, h_csum), 0, 32);

    stm_blake3_hash h;
    stm_blake3(buf, STM_UB_SIZE - 32, &h);
    memcpy(buf + offsetof(stm_bootstrap_hdr, h_csum), h.bytes, 32);
}

/*
 * Deserialize a 4 KiB header buffer. Validates magic, version, self-csum.
 * Returns STM_ENOENT on a bad magic (nothing there), STM_EBADVERSION on a
 * version mismatch, STM_ECORRUPT on csum.
 */
static stm_status decode_hdr(const uint8_t buf[STM_UB_SIZE],
                              stm_bootstrap_hdr *out_hdr)
{
    const stm_bootstrap_hdr *on_disk = (const stm_bootstrap_hdr *)buf;

    uint64_t magic = stm_load_le64(on_disk->h_magic);
    if (magic != STM_BOOTSTRAP_HDR_MAGIC) return STM_ENOENT;
    uint32_t version = stm_load_le32(on_disk->h_version);
    if (version != STM_BOOTSTRAP_HDR_VERSION) return STM_EBADVERSION;

    /* Recompute csum with the field zeroed. */
    uint8_t staged[STM_UB_SIZE];
    memcpy(staged, buf, STM_UB_SIZE);
    memset(staged + offsetof(stm_bootstrap_hdr, h_csum), 0, 32);

    uint8_t expected[32];
    stm_blake3_hash h;
    stm_blake3(staged, STM_UB_SIZE - 32, &h);
    memcpy(expected, h.bytes, 32);

    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint8_t)(expected[i] ^ on_disk->h_csum[i]);
    }
    if (diff != 0) return STM_ECORRUPT;

    memcpy(out_hdr, buf, sizeof *out_hdr);
    return STM_OK;
}

/* ========================================================================= */
/* Bootstrap-size computation.                                                */
/* ========================================================================= */

stm_status stm_bootstrap_size_for(uint64_t layout,
                                  uint64_t requested_bytes,
                                  uint64_t *out_size_bytes)
{
    if (!out_size_bytes) return STM_EINVAL;

    /* Head labels (2 × 256K) + margin (512K) = 1 MiB before pool.
     * Tail labels (2 × 256K) = 512K after pool. */
    const uint64_t overhead = STM_BOOTSTRAP_OFFSET +
                              (uint64_t)STM_LABEL_SIZE * 2u;
    if (layout <= overhead) return STM_ENOSPC;
    uint64_t max_bootstrap = layout - overhead;

    uint64_t size = requested_bytes;
    bool     size_explicit = (requested_bytes != 0);
    if (!size_explicit) {
        /* Default formula from ARCH §6.5.1: max(MIN, device / DIVISOR).
         * Explicit callers (tests, dev scenarios) can bypass the MIN
         * floor below by passing a specific size. */
        uint64_t div_size = layout / STM_BOOTSTRAP_SIZE_DIVISOR;
        size = STM_BOOTSTRAP_MIN_SIZE_BYTES > div_size ?
                    STM_BOOTSTRAP_MIN_SIZE_BYTES : div_size;
    }

    if (size % STM_UB_SIZE != 0) return STM_EINVAL;

    /* The ARCH-mandated minimum only applies to the default path.
     * Explicit sizes down to one data node plus reserved blocks are
     * permitted (useful for tests that don't want to allocate 64 MiB
     * files). */
    if (!size_explicit && size < STM_BOOTSTRAP_MIN_SIZE_BYTES)
        return STM_EINVAL;
    if (size > max_bootstrap) return STM_ENOSPC;

    /* Node count check (single-region bitmap MVP: STM_BOOTSTRAP_MAX_NODES
     * is one 14-block bitmap slot's worth of bits, ≈ 7 GiB of pool). */
    uint64_t size_blocks = size / STM_UB_SIZE;
    if (size_blocks <= STM_BOOTSTRAP_DATA_START_BLOCK) return STM_ENOSPC;
    uint64_t data_blocks = size_blocks - STM_BOOTSTRAP_DATA_START_BLOCK;
    uint64_t num_nodes = data_blocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
    if (num_nodes == 0) return STM_ENOSPC;
    if (num_nodes > STM_BOOTSTRAP_MAX_NODES) return STM_ENOTSUPPORTED;

    *out_size_bytes = size;
    return STM_OK;
}

/* ========================================================================= */
/* Lifecycle: create, open, close.                                            */
/* ========================================================================= */

static stm_bootstrap *alloc_new(stm_bdev *d, uint64_t size_bytes,
                             const uint64_t pool_uuid[2],
                             const uint64_t device_uuid[2])
{
    stm_bootstrap *a = calloc(1, sizeof *a);
    if (!a) return NULL;

    a->d = d;
    a->bootstrap_size_blocks = size_bytes / STM_UB_SIZE;
    a->data_start_block = STM_BOOTSTRAP_DATA_START_BLOCK;
    a->total_nodes =
        (a->bootstrap_size_blocks - a->data_start_block) /
        (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;

    memcpy(a->pool_uuid,   pool_uuid,   sizeof a->pool_uuid);
    memcpy(a->device_uuid, device_uuid, sizeof a->device_uuid);

    /* Bitmap sized to exactly hold total_nodes bits, rounded up to a
     * byte. Zero-initialized = all nodes free. */
    a->bitmap_bytes = (size_t)((a->total_nodes + 7u) / 8u);
    a->bitmap = calloc(1, a->bitmap_bytes);
    a->avail  = calloc(1, a->bitmap_bytes);
    if (!a->bitmap || !a->avail) {
        free(a->bitmap);
        free(a->avail);
        free(a);
        return NULL;
    }

    return a;
}

stm_status stm_bootstrap_create(stm_bdev *d,
                             const uint64_t pool_uuid[2],
                             const uint64_t device_uuid[2],
                             uint64_t bootstrap_size_bytes,
                             stm_bootstrap **out_alloc)
{
    if (!d || !pool_uuid || !device_uuid || !out_alloc) return STM_EINVAL;

    uint64_t size_bytes = 0;
    stm_status s = stm_bootstrap_size_for(stm_bdev_layout_bytes(d),
                                          bootstrap_size_bytes, &size_bytes);
    if (s != STM_OK) return s;

    stm_bootstrap *a = alloc_new(d, size_bytes, pool_uuid, device_uuid);
    if (!a) return STM_ENOMEM;

    /* The bitmap region is 56 KiB — heap, not stack. */
    uint8_t *region = malloc(BITMAP_REGION_BYTES);
    if (!region) {
        free(a->bitmap);
        free(a->avail);
        free(a);
        return STM_ENOMEM;
    }

    /* Fresh pool: bitmap is all zeros (all nodes free), gen starts at 0.
     * The initial live slots are slot-0 (hdr A, bitmap A). Slot-1 is
     * explicitly overwritten with zeros below so any stale state from a
     * prior pool formatted on this device (which could otherwise
     * out-gen slot 0 and get mis-selected by mount) is invalidated. */
    atomic_store_explicit(&a->bitmap_gen, 0u, memory_order_relaxed);
    atomic_store_explicit(&a->hdr_slot_live, 0u, memory_order_relaxed);
    atomic_store_explicit(&a->bitmap_slot_live, 0u, memory_order_relaxed);

    /* Step 1 of the COW discipline: write the live bitmap slot. */
    uint8_t bitmap_csum[32];
    s = write_bitmap_region(d, a->bitmap_slot_live, a->bitmap, a->bitmap_bytes,
                            region, bitmap_csum);
    if (s != STM_OK) goto fail;

    /* Invalidate slot 1's bitmap region with zeros (R7a P1-1). Any
     * stale bytes there from a prior pool must not outlive this reformat. */
    memset(region, 0, BITMAP_REGION_BYTES);
    s = stm_bdev_write(d, bitmap_slot_offset(1u), region, BITMAP_REGION_BYTES);
    if (s != STM_OK) goto fail;

    s = stm_bdev_fsync(d);
    if (s != STM_OK) goto fail;

    /* Step 2 — the header. */
    stm_bootstrap_hdr hdr = { 0 };
    hdr.h_magic                 = stm_store_le64(STM_BOOTSTRAP_HDR_MAGIC);
    hdr.h_version               = stm_store_le32(STM_BOOTSTRAP_HDR_VERSION);
    hdr.h_flags                 = stm_store_le32(0);
    hdr.h_pool_uuid[0]          = stm_store_le64(pool_uuid[0]);
    hdr.h_pool_uuid[1]          = stm_store_le64(pool_uuid[1]);
    hdr.h_device_uuid[0]        = stm_store_le64(device_uuid[0]);
    hdr.h_device_uuid[1]        = stm_store_le64(device_uuid[1]);
    hdr.h_bitmap_gen            = stm_store_le64(a->bitmap_gen);
    hdr.h_bitmap_block          = stm_store_le64(bitmap_slot_block(a->bitmap_slot_live));
    hdr.h_bitmap_bit_count      = stm_store_le64(a->total_nodes);
    hdr.h_bootstrap_size_blocks = stm_store_le64(a->bootstrap_size_blocks);
    hdr.h_data_node_blocks      = stm_store_le64(STM_BOOTSTRAP_NODE_BLOCKS);
    hdr.h_data_start_block      = stm_store_le64(a->data_start_block);
    hdr.h_bitmap_block_count    = stm_store_le64(STM_BOOTSTRAP_BITMAP_BLOCKS);
    memcpy(hdr.h_bitmap_csum, bitmap_csum, 32);
    /* User data starts zero in a fresh pool; caller can set via
     * stm_bootstrap_set_user_data and it'll persist on next commit. */
    memcpy(hdr.h_user_data, a->user_data, STM_BOOTSTRAP_USER_DATA_SIZE);

    uint8_t hdr_buf[STM_UB_SIZE];
    encode_hdr(&hdr, hdr_buf);

    s = stm_bdev_write(d, hdr_slot_offset(a->hdr_slot_live),
                       hdr_buf, sizeof hdr_buf);
    if (s != STM_OK) goto fail;

    /* Invalidate header slot 1 (R7a P1-1). */
    uint8_t zero_block[STM_UB_SIZE] = { 0 };
    s = stm_bdev_write(d, hdr_slot_offset(1u), zero_block, sizeof zero_block);
    if (s != STM_OK) goto fail;

    s = stm_bdev_fsync(d);
    if (s != STM_OK) goto fail;

    free(region);
    *out_alloc = a;
    return STM_OK;

fail:
    free(region);
    free(a->bitmap);
    free(a->avail);
    free(a);
    return s;
}

/* Try to read + csum-verify the bitmap region designated by `hdr`. On
 * success fills `out_region` (BITMAP_REGION_BYTES) and returns STM_OK. On
 * failure returns an error suitable for the caller to fall back to a
 * different header. */
static stm_status load_bitmap_for_hdr(stm_bdev *d, const stm_bootstrap_hdr *hdr,
                                       uint8_t *out_region)
{
    uint64_t idx = stm_load_le64(hdr->h_bitmap_block);
    if (idx != STM_BOOTSTRAP_BITMAP_SLOT_A && idx != STM_BOOTSTRAP_BITMAP_SLOT_B)
        return STM_ECORRUPT;

    stm_status s = stm_bdev_read(d, device_byte_offset(idx),
                                  out_region, BITMAP_REGION_BYTES);
    if (s != STM_OK) return s;

    uint8_t expected[32];
    compute_bitmap_csum(out_region, expected);
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint8_t)(expected[i] ^ hdr->h_bitmap_csum[i]);
    }
    return diff == 0 ? STM_OK : STM_ECORRUPT;
}

stm_status stm_bootstrap_open(stm_bdev *d, stm_bootstrap **out_alloc)
{
    if (!d || !out_alloc) return STM_EINVAL;
    /* The pair taken for live here is the one no commit writes: it has to be
     * on the medium. */
    stm_bdev_settle(d);

    /* Read both header slots. */
    uint8_t hdr_buf_a[STM_UB_SIZE];
    uint8_t hdr_buf_b[STM_UB_SIZE];

    /* A slot the device cannot read is like one that does not decode: the
     * other slot alone can be a valid header. */
    stm_status r_a = stm_bdev_read(d, hdr_slot_offset(0),
                                    hdr_buf_a, sizeof hdr_buf_a);
    stm_status r_b = stm_bdev_read(d, hdr_slot_offset(1),
                                    hdr_buf_b, sizeof hdr_buf_b);

    stm_bootstrap_hdr hdr_a, hdr_b;
    stm_status s_a = (r_a == STM_OK) ? decode_hdr(hdr_buf_a, &hdr_a) : r_a;
    stm_status s_b = (r_b == STM_OK) ? decode_hdr(hdr_buf_b, &hdr_b) : r_b;

    bool have_a = (s_a == STM_OK);
    bool have_b = (s_b == STM_OK);
    if (!have_a && !have_b) {
        /* If either slot is STM_EBADVERSION (a header at another
         * version), the operator needs to know the format isn't what we
         * expected; a device that failed a slot's read answers its own
         * error; otherwise (blank or failing its csum, under a pool's
         * uberblock) report corruption. */
        if (s_a == STM_EBADVERSION || s_b == STM_EBADVERSION) {
            return STM_EBADVERSION;
        }
        if (r_a != STM_OK) return r_a;
        if (r_b != STM_OK) return r_b;
        return STM_ECORRUPT;
    }

    /* Build candidate list in highest-gen-first order. R7a P2-1: if the
     * top candidate's bitmap fails csum (e.g. a single bad sector in
     * the live bitmap slot) we fall back to the other valid header's
     * bitmap so the pool can mount at the prior gen rather than being
     * wedged. */
    stm_bootstrap_hdr *cand_hdr[2]  = { NULL, NULL };
    uint32_t       cand_slot[2] = { 0, 0 };
    int            ncand        = 0;

    if (have_a && have_b) {
        uint64_t ga = stm_load_le64(hdr_a.h_bitmap_gen);
        uint64_t gb = stm_load_le64(hdr_b.h_bitmap_gen);
        if (gb > ga) {
            cand_hdr[0] = &hdr_b; cand_slot[0] = 1;
            cand_hdr[1] = &hdr_a; cand_slot[1] = 0;
        } else {
            cand_hdr[0] = &hdr_a; cand_slot[0] = 0;
            cand_hdr[1] = &hdr_b; cand_slot[1] = 1;
        }
        ncand = 2;
    } else if (have_a) {
        cand_hdr[0] = &hdr_a; cand_slot[0] = 0; ncand = 1;
    } else {
        cand_hdr[0] = &hdr_b; cand_slot[0] = 1; ncand = 1;
    }

    /* The bitmap region is 56 KiB — heap, not stack (open may run on
     * threads with modest stacks). One scratch buffer threads from the
     * candidate loop through the final memcpy into the in-RAM bitmap. */
    uint8_t *bitmap_region = malloc(BITMAP_REGION_BYTES);
    if (!bitmap_region) return STM_ENOMEM;

    stm_bootstrap     *a  = NULL;
    stm_status         rc = STM_OK;

    stm_bootstrap_hdr *chosen_hdr  = NULL;
    uint32_t        chosen_slot = 0;
    stm_status      read_err    = STM_OK;   /* a bitmap the device failed */
    for (int i = 0; i < ncand; i++) {
        stm_status cs = load_bitmap_for_hdr(d, cand_hdr[i], bitmap_region);
        if (cs == STM_OK) {
            chosen_hdr  = cand_hdr[i];
            chosen_slot = cand_slot[i];
            break;
        }
        if (cs != STM_ECORRUPT) read_err = cs;
    }
    if (!chosen_hdr) {
        rc = (read_err != STM_OK) ? read_err : STM_ECORRUPT;
        goto done;
    }

    /* Validate bounds on decoded sizes before using them (R7a P2-2):
     * an attacker-controlled header with a valid csum must not drive
     * arithmetic overflow or geometry drift. */
    uint64_t size_blocks = stm_load_le64(chosen_hdr->h_bootstrap_size_blocks);
    uint64_t node_blocks = stm_load_le64(chosen_hdr->h_data_node_blocks);
    uint64_t data_start  = stm_load_le64(chosen_hdr->h_data_start_block);
    uint64_t bit_count   = stm_load_le64(chosen_hdr->h_bitmap_bit_count);
    uint64_t bm_blocks   = stm_load_le64(chosen_hdr->h_bitmap_block_count);

    if (node_blocks != STM_BOOTSTRAP_NODE_BLOCKS) { rc = STM_EBADVERSION; goto done; }
    if (bm_blocks   != STM_BOOTSTRAP_BITMAP_BLOCKS) { rc = STM_EBADVERSION; goto done; }
    if (data_start  != STM_BOOTSTRAP_DATA_START_BLOCK) { rc = STM_EBADVERSION; goto done; }
    if (bit_count == 0 || bit_count > STM_BOOTSTRAP_MAX_NODES) {
        rc = STM_ECORRUPT; goto done;
    }

    /* Overflow: size_blocks * STM_UB_SIZE must fit in uint64_t. */
    if (size_blocks > UINT64_MAX / (uint64_t)STM_UB_SIZE) {
        rc = STM_ECORRUPT; goto done;
    }
    /* Overflow: data_start + bit_count * node_blocks. */
    if (bit_count > (UINT64_MAX - data_start) / node_blocks) {
        rc = STM_ECORRUPT; goto done;
    }
    if (data_start + bit_count * node_blocks > size_blocks) {
        rc = STM_ECORRUPT; goto done;
    }

    /* The pool must physically fit on the device. */
    const stm_bdev_caps *caps = stm_bdev_caps_of(d);
    if (!caps) { rc = STM_EINVAL; goto done; }
    uint64_t size_bytes = size_blocks * (uint64_t)STM_UB_SIZE;
    if (STM_BOOTSTRAP_OFFSET > caps->size_bytes) { rc = STM_ECORRUPT; goto done; }
    if (size_bytes > caps->size_bytes - STM_BOOTSTRAP_OFFSET) {
        rc = STM_ECORRUPT; goto done;
    }

    uint64_t pool_uuid[2]   = {
        stm_load_le64(chosen_hdr->h_pool_uuid[0]),
        stm_load_le64(chosen_hdr->h_pool_uuid[1]),
    };
    uint64_t device_uuid[2] = {
        stm_load_le64(chosen_hdr->h_device_uuid[0]),
        stm_load_le64(chosen_hdr->h_device_uuid[1]),
    };

    a = alloc_new(d, size_bytes, pool_uuid, device_uuid);
    if (!a) { rc = STM_ENOMEM; goto done; }

    atomic_store_explicit(&a->bitmap_gen,
                          stm_load_le64(chosen_hdr->h_bitmap_gen), memory_order_relaxed);
    atomic_store_explicit(&a->hdr_slot_live, chosen_slot, memory_order_relaxed);
    /* Confirmed newest only when both slots decoded and the newer one's
     * bitmap loaded: a slot that did not read or decode may have held the
     * newer header (a fresh pool's never-written slot B too, until its
     * second commit). */
    a->bitmap_unconfirmed = !(have_a && have_b && chosen_hdr == cand_hdr[0]);
    atomic_store_explicit(&a->bitmap_slot_live,
        block_to_bitmap_slot(stm_load_le64(chosen_hdr->h_bitmap_block)), memory_order_relaxed);

    /* Header's bit_count and our computed total_nodes must agree. */
    if (bit_count != a->total_nodes) { rc = STM_ECORRUPT; goto done; }

    memcpy(a->bitmap, bitmap_region, a->bitmap_bytes);
    live_recount(a);
    memcpy(a->user_data, chosen_hdr->h_user_data,
           STM_BOOTSTRAP_USER_DATA_SIZE);

done:
    free(bitmap_region);
    if (rc != STM_OK) {
        if (a) { free(a->bitmap); free(a->avail); free(a); }
        return rc;
    }
    *out_alloc = a;
    return STM_OK;
}

void stm_bootstrap_close(stm_bootstrap *a)
{
    if (!a) return;
    pending_entry *e = a->pending_head;
    while (e) {
        pending_entry *next = e->next;
        free(e);
        e = next;
    }
    free(a->reconcile_marked);   /* #791: defensive -- frees an abandoned pass */
    free(a->reconcile_live);
    free(a->staged_region);      /* CF-4 B: defensive -- an abandoned window */
    free(a->bitmap);
    free(a->avail);
    free(a->held_units);
    free(a->win_units);
    free(a);
}

static bool units_push(uint64_t **v, size_t *n, size_t *cap, uint64_t first)
{
    if (*n == *cap) {
        size_t c = *cap ? *cap * 2u : 16u;
        uint64_t *nv = realloc(*v, c * sizeof *nv);
        if (!nv) return false;
        *v = nv;
        *cap = c;
    }
    (*v)[(*n)++] = first;
    return true;
}

static bool units_drop(uint64_t *v, size_t *n, uint64_t first)
{
    for (size_t i = 0; i < *n; i++) {
        if (v[i] == first) {
            v[i] = v[--*n];
            return true;
        }
    }
    return false;
}

/* An entry that cannot be recorded empties both lists: a unit they hold
 * may then be freed unseen, which empty lists cannot over-count. */
static void held_add(stm_bootstrap *a, uint64_t first)
{
    if (!units_push(&a->win_units, &a->win_n, &a->win_cap, first))
        a->held_n = a->win_n = 0;
}

static void held_drop(stm_bootstrap *a, uint64_t first)
{
    if (!units_drop(a->win_units, &a->win_n, first))
        (void)units_drop(a->held_units, &a->held_n, first);
}

static bool units_has(const uint64_t *v, size_t n, uint64_t first)
{
    for (size_t i = 0; i < n; i++)
        if (v[i] == first) return true;
    return false;
}

void stm_bootstrap_hold_unit(stm_bootstrap *a, uint64_t paddr)
{
    uint64_t first = 0;
    if (!a || !paddr_to_node(a, paddr, &first) || a->total_nodes < 8u ||
        first > a->total_nodes - 8u)
        return;
    for (uint64_t i = first; i < first + 8u; i++)
        if (!bit_is_set(a->bitmap, i)) return;
    if (units_has(a->win_units, a->win_n, first) ||
        units_has(a->held_units, a->held_n, first))
        return;
    if (!units_push(&a->held_units, &a->held_n, &a->held_cap, first))
        a->held_n = a->win_n = 0;
}

/* Units the mount's sweep found nobody names are no store's copy. */
static void held_recheck(stm_bootstrap *a)
{
    size_t n = 0;
    for (size_t i = 0; i < a->held_n; i++) {
        bool whole = true;
        for (uint64_t k = 0; k < 8u; k++)
            if (!bit_is_set(a->bitmap, a->held_units[i] + k)) whole = false;
        if (whole) a->held_units[n++] = a->held_units[i];
    }
    a->held_n = n;
}

/* ========================================================================= */
/* Reserve / free / commit.                                                   */
/* ========================================================================= */

/* Scan for a run of `nnodes` consecutive free nodes starting at `start`.
 * Returns true + *out_first_node on success; false on no-fit. */
static bool find_free_run_in(const uint8_t *bitmap, uint64_t total_nodes,
                              uint64_t start, uint64_t nnodes,
                              uint64_t *out_first_node)
{
    if (nnodes == 0 || nnodes > total_nodes) return false;

    uint64_t scanned = 0;
    uint64_t cursor  = start % total_nodes;

    while (scanned < total_nodes) {
        if (bit_is_set(bitmap, cursor)) {
            cursor = (cursor + 1) % total_nodes;
            scanned++;
            continue;
        }

        /* Candidate run starts at `cursor`. Confirm nnodes free. */
        uint64_t end = cursor + nnodes;
        if (end > total_nodes) {
            /* Wrap-around not allowed for a contiguous run. Skip past
             * the end and retry from 0. */
            uint64_t skip = total_nodes - cursor;
            scanned += skip;
            cursor = 0;
            continue;
        }

        bool     ok    = true;
        uint64_t advance = nnodes;   /* nodes scanned forward this iter */
        for (uint64_t i = cursor; i < end; i++) {
            if (bit_is_set(bitmap, i)) {
                ok = false;
                advance = (i + 1) - cursor;
                cursor  = i + 1;
                break;
            }
        }
        if (ok) {
            *out_first_node = cursor;
            return true;
        }
        scanned += advance;
    }
    return false;
}

static bool find_free_run(const stm_bootstrap *a, uint64_t start, uint64_t nnodes,
                          uint64_t *out_first_node)
{
    return find_free_run_in(a->bitmap, a->total_nodes, start, nnodes,
                            out_first_node);
}

/* Return every PENDING entry below reuse_below_gen to the in-RAM bitmap so
 * a reserve can hand it out before the commit that would sweep it. Only a
 * reserve that found no free run calls this, so a pool with room keeps the
 * sweep's normal delay. The durable bitmap still has the bits set; a crash
 * before the next staged COW leaves them allocated-but-unreachable, which
 * the #791 mount-time reconcile frees. Returns the nodes returned, and sets
 * *out_gated to the nodes below the bound still held back by a reader.
 *
 * The generation bound keeps every durable uberblock off the node; it says
 * nothing about readers. A descent pinned in EBR before the previous
 * commit published can still be on its way to the node's paddr (a
 * wait-free lookup beside an EX commit, or beside CF-4 C's
 * reclaim-on-ENOSPC commits, which run under SH), so an entry is reused
 * once EBR would free an object retired when it was, or, with `force`,
 * at once: a descent that then reads the rewritten node fails its Merkle
 * gate and goes again from the current root (the btree engine's
 * engine_published_since). */
static uint64_t bootstrap_reclaim_settled(stm_bootstrap *a, bool force,
                                          uint64_t *out_gated)
{
    *out_gated = 0;
    uint64_t reclaimed = 0, forced = 0;
    pending_entry **link = &a->pending_head;
    pending_entry  *e    = a->pending_head;
    while (e) {
        pending_entry *next = e->next;
        uint64_t first_node = 0;
        uint64_t nnodes = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
        bool settled = e->free_gen < a->reuse_below_gen;
        bool held    = settled && !stm_ebr_epoch_reclaimable(e->free_epoch);
        if (held && !force) {
            *out_gated += nnodes;
            settled = false;
        }
        /* A link that fails to map is left for the stage, which reports
         * it as STM_ECORRUPT. */
        if (settled && paddr_to_node(a, e->paddr, &first_node)) {
            for (uint64_t i = 0; i < nnodes; i++)
                live_clear(a, first_node + i);
            a->pending_count--;
            atomic_fetch_sub_explicit(&a->pending_nodes, nnodes, memory_order_relaxed);
            reclaimed += nnodes;
            if (held) forced += nnodes;
            *link = next;
            free(e);
        } else {
            link = &e->next;
        }
        e = next;
    }
    if (reclaimed) {
        atomic_fetch_add_explicit(&a->early_reclaimed_nodes, reclaimed, memory_order_relaxed);
        atomic_fetch_add_explicit(&a->early_forced_nodes, forced, memory_order_relaxed);
        atomic_store_explicit(&a->dirty, true, memory_order_relaxed);
    }
    return reclaimed;
}

/* Whether reusing every settled entry, held ones included, would leave a
 * run of nnodes free. A reserve runs under the commit's lock, so nothing
 * else changes the pool while it waits and this is asked once. Without
 * memory for the scratch bitmap it answers yes, which costs only the
 * wait. */
static bool bootstrap_run_possible(const stm_bootstrap *a, uint64_t start,
                                   uint64_t nnodes)
{
    uint8_t *bm = malloc(a->bitmap_bytes);
    if (!bm) return true;
    memcpy(bm, a->bitmap, a->bitmap_bytes);
    for (const pending_entry *e = a->pending_head; e; e = e->next) {
        uint64_t first = 0;
        if (e->free_gen >= a->reuse_below_gen ||
            !paddr_to_node(a, e->paddr, &first))
            continue;
        uint64_t n = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
        for (uint64_t i = 0; i < n; i++) bit_clear(bm, first + i);
    }
    uint64_t first = 0;
    bool ok = find_free_run_in(bm, a->total_nodes, start, nnodes, &first);
    free(bm);
    return ok;
}

/* False when the clock cannot be read; the caller stops waiting. */
static bool boot_now_ns(uint64_t *out)
{
    struct timespec ts = { 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return false;
    *out = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    return true;
}

/* How long a full reserve waits, on the monotonic clock, for pinned
 * readers before it reuses their nodes anyway. A reader still pinned past
 * it (a long live walk, a stopped thread) reads a rewritten node and goes
 * again from the current root, so the wait only spares it that restart,
 * while the commit making the reserve stalls every writer for its length. */
#define BOOT_REUSE_WAIT_NS       50000000ull
#define BOOT_REUSE_NAP_MIN_NS       10000ull
#define BOOT_REUSE_NAP_MAX_NS     1000000ull

/* A reserve found no free run: reuse the settled PENDING entries, advancing
 * EBR and napping while pinned readers hold some back, until a run of
 * nnodes is free or the wait is spent; then reuse the held-back entries
 * too. No wait when even they could not complete a run of nnodes. True,
 * with *out_first set, once a run of nnodes is free. */
static bool bootstrap_reuse_settled(stm_bootstrap *a, uint64_t start,
                                    uint64_t nnodes, uint64_t *out_first)
{
    uint64_t deadline = 0, nap = BOOT_REUSE_NAP_MIN_NS;
    for (;;) {
        for (int i = 0; i < 3; i++) (void)stm_ebr_try_advance();
        uint64_t gated = 0;
        if (bootstrap_reclaim_settled(a, false, &gated) != 0 &&
            find_free_run(a, start, nnodes, out_first))
            return true;
        if (gated == 0) return false;
        if (deadline == 0 && !bootstrap_run_possible(a, start, nnodes))
            return false;
        uint64_t now = 0;
        bool timed = boot_now_ns(&now);
        if (timed && deadline == 0) deadline = now + BOOT_REUSE_WAIT_NS;
        if (!timed || now >= deadline) {
            (void)bootstrap_reclaim_settled(a, true, &gated);
            return find_free_run(a, start, nnodes, out_first);
        }
        uint64_t left = deadline - now;
        uint64_t ns   = nap < left ? nap : left;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)ns };
        (void)nanosleep(&ts, NULL);
        nap = nap * 2u < BOOT_REUSE_NAP_MAX_NS ? nap * 2u : BOOT_REUSE_NAP_MAX_NS;
    }
}

/* Reuse every settled PENDING entry, waiting for pinned readers as
 * bootstrap_reuse_settled does and then reusing their nodes anyway. */
static void bootstrap_reclaim_all_settled(stm_bootstrap *a)
{
    uint64_t deadline = 0, nap = BOOT_REUSE_NAP_MIN_NS;
    for (;;) {
        for (int i = 0; i < 3; i++) (void)stm_ebr_try_advance();
        uint64_t gated = 0;
        (void)bootstrap_reclaim_settled(a, false, &gated);
        if (gated == 0) return;
        uint64_t now = 0;
        bool timed = boot_now_ns(&now);
        if (timed && deadline == 0) deadline = now + BOOT_REUSE_WAIT_NS;
        if (!timed || now >= deadline) {
            (void)bootstrap_reclaim_settled(a, true, &gated);
            return;
        }
        uint64_t left = deadline - now;
        uint64_t ns   = nap < left ? nap : left;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)ns };
        (void)nanosleep(&ts, NULL);
        nap = nap * 2u < BOOT_REUSE_NAP_MAX_NS ? nap * 2u : BOOT_REUSE_NAP_MAX_NS;
    }
}

/* The bits of group g that name nodes: all eight but in a short last group. */
static uint8_t group_mask(const stm_bootstrap *a, size_t g)
{
    uint64_t tail = a->total_nodes & 7u;
    if (tail && g == a->bitmap_bytes - 1u)
        return (uint8_t)((1u << tail) - 1u);
    return 0xFFu;
}

/* A short last group can hold no unit, so it never counts as a whole one. */
static bool group_whole(const stm_bootstrap *a, size_t g)
{
    return group_mask(a, g) == 0xFFu && a->avail[g] == 0xFFu;
}

/* A group a one-node reserve may fill without breaking a whole one. */
static bool group_partial(const stm_bootstrap *a, size_t g)
{
    return (~a->bitmap[g] & group_mask(a, g)) != 0u && !group_whole(a, g);
}

static void avail_count_partial(stm_bootstrap *a)
{
    a->avail_partial = 0;
    for (size_t g = 0; g < a->bitmap_bytes; g++)
        if (group_partial(a, g)) a->avail_partial++;
}

/* Build the commit's view: clear bits plus PENDING entries freed below
 * `reuse_below`, and count it. */
static void avail_build(stm_bootstrap *a, uint64_t reuse_below)
{
    for (size_t g = 0; g < a->bitmap_bytes; g++)
        a->avail[g] = (uint8_t)(~a->bitmap[g] & group_mask(a, g));
    for (const pending_entry *e = a->pending_head; e; e = e->next) {
        uint64_t first = 0;
        if (e->free_gen >= reuse_below || !paddr_to_node(a, e->paddr, &first))
            continue;
        uint64_t n = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
        for (uint64_t i = 0; i < n && first + i < a->total_nodes; i++)
            bit_set(a->avail, first + i);
    }
    a->avail_nodes  = 0;
    a->avail_groups = 0;
    for (size_t g = 0; g < a->bitmap_bytes; g++) {
        a->avail_nodes += (uint64_t)__builtin_popcount(a->avail[g]);
        if (group_whole(a, g)) a->avail_groups++;
    }
    avail_count_partial(a);
}

/* One node, placed so that it breaks no whole group while a group not
 * whole has a clear node: such a group first; else a whole group whose
 * eight nodes are clear in the bitmap, so that its other seven take the
 * next seven singles. False when every whole group left still holds
 * PENDING nodes: the caller reuses them before it breaks one. */
static bool pick_single(const stm_bootstrap *a, uint64_t start_node,
                        uint64_t *out_node)
{
    size_t nb = a->bitmap_bytes;
    size_t g0 = (size_t)((start_node / 8u) % nb);
    if (a->avail_partial != 0u) {
        /* The start's group, then the last reserve's, which is usually
         * the one still filling, before a scan. */
        size_t last = (size_t)(((a->rove_next_node + a->total_nodes - 1u) %
                                a->total_nodes) / 8u);
        size_t first_choice[2] = { g0, last };
        for (size_t k = 0; k < 2u; k++) {
            size_t g = first_choice[k];
            if (group_partial(a, g)) {
                uint8_t clear = (uint8_t)(~a->bitmap[g] & group_mask(a, g));
                *out_node = (uint64_t)g * 8u + (uint64_t)__builtin_ctz(clear);
                return true;
            }
        }
        for (size_t k = 0; k < nb; k++) {
            size_t g = (g0 + k) % nb;
            if (group_partial(a, g)) {
                uint8_t clear = (uint8_t)(~a->bitmap[g] & group_mask(a, g));
                *out_node = (uint64_t)g * 8u + (uint64_t)__builtin_ctz(clear);
                return true;
            }
        }
    }
    for (size_t k = 0; k < nb; k++) {
        size_t g = (g0 + k) % nb;
        if (group_whole(a, g) && a->bitmap[g] == 0u) {
            *out_node = (uint64_t)g * 8u;
            return true;
        }
    }
    return false;
}

/* Eight clear nodes across two adjacent groups, neither of them whole: the
 * clear top of group g and the clear bottom of g + 1. Such a run breaks no
 * whole group. */
static bool pick_split_run(const stm_bootstrap *a, uint64_t start_node,
                           uint64_t *out_node)
{
    size_t nb = a->bitmap_bytes;
    /* Both groups of such a run are partly used with a clear bit. */
    if (nb < 2u || a->avail_partial < 2u) return false;
    size_t g0 = (size_t)((start_node / 8u) % nb);
    for (size_t k = 0; k < nb; k++) {
        size_t g = (g0 + k) % nb;
        if (g + 1u >= nb) continue;
        if (group_whole(a, g) || group_whole(a, g + 1u)) continue;
        uint8_t lo = (uint8_t)(~a->bitmap[g] & group_mask(a, g));
        uint8_t hi = (uint8_t)(~a->bitmap[g + 1u] & group_mask(a, g + 1u));
        unsigned top = 0, bottom = 0;
        while (top < 8u && (lo & (0x80u >> top)))  top++;
        while (bottom < 8u && (hi & (1u << bottom))) bottom++;
        if (top + bottom >= 8u) {
            *out_node = (uint64_t)(g + 1u) * 8u - top;
            return true;
        }
    }
    return false;
}

/* An aligned group whose eight bits are all clear. */
static bool pick_group(const stm_bootstrap *a, uint64_t start_node,
                       uint64_t *out_node)
{
    size_t nb = a->bitmap_bytes;
    size_t g0 = (size_t)((start_node / 8u) % nb);
    for (size_t k = 0; k < nb; k++) {
        size_t g = (g0 + k) % nb;
        if (a->bitmap[g] == 0u && group_mask(a, g) == 0xFFu) {
            *out_node = (uint64_t)g * 8u;
            return true;
        }
    }
    return false;
}

/* Whether a whole group of the view still holds a PENDING node. */
static bool whole_group_held(const stm_bootstrap *a)
{
    for (size_t g = 0; g < a->bitmap_bytes; g++)
        if (group_whole(a, g) && a->bitmap[g] != 0u) return true;
    return false;
}

/* Clear nodes of the groups not whole: the singles a commit places before
 * it breaks a whole group (pick_single). */
static uint64_t avail_holes(const stm_bootstrap *a)
{
    uint64_t h = 0;
    for (size_t g = 0; g < a->bitmap_bytes; g++)
        if (!group_whole(a, g))
            h += (uint64_t)__builtin_popcount(
                (unsigned)(~a->bitmap[g] & group_mask(a, g)));
    return h;
}

/* A placement that keeps the view's count: a single breaks a whole group
 * only for the eight singles it then serves, and a unit takes eight clear
 * nodes of groups not whole or one whole group -- a run of clear nodes
 * only once no whole group is left, as it could break two. */
static bool pick_placed(const stm_bootstrap *a, uint64_t start,
                        uint64_t nnodes, uint64_t *out_first)
{
    if (nnodes == 1u)
        return pick_single(a, start, out_first);
    if (nnodes == 8u)
        return pick_split_run(a, start, out_first) ||
               pick_group(a, start, out_first) ||
               (a->avail_groups == 0u &&
                find_free_run(a, start, nnodes, out_first));
    return find_free_run(a, start, nnodes, out_first);
}

/* Whole groups a run of nnodes from `first` would break, or UINT64_MAX when
 * a node of it is not in the view (an inconsistent view, never expected). */
static uint64_t avail_cost_groups(const stm_bootstrap *a, uint64_t first,
                                  uint64_t nnodes)
{
    uint64_t broken = 0;
    size_t last_g = SIZE_MAX;
    for (uint64_t i = first; i < first + nnodes; i++) {
        if (!bit_is_set(a->avail, i)) return UINT64_MAX;
        size_t g = (size_t)(i >> 3);
        if (g != last_g && group_whole(a, g)) broken++;
        last_g = g;
    }
    return broken;
}

/* Allocate the run in the bitmap and take it out of the view. */
static void avail_take(stm_bootstrap *a, uint64_t first, uint64_t nnodes)
{
    uint64_t end = first + nnodes;
    for (uint64_t i = first; i < end; ) {
        size_t g = (size_t)(i >> 3);
        uint64_t gend = ((uint64_t)g + 1u) * 8u;
        if (gend > end) gend = end;
        bool was_partial = group_partial(a, g);
        if (group_whole(a, g)) a->avail_groups--;
        for (; i < gend; i++) {
            live_set(a, i);
            bit_clear(a->avail, i);
            a->avail_nodes--;
        }
        bool partial = group_partial(a, g);
        if (was_partial && !partial) a->avail_partial--;
        else if (!was_partial && partial) a->avail_partial++;
    }
}

/* A reserve inside an armed commit: place by group, then hold the floor.
 * A refusal leaves the bitmap as found, except that settled PENDING
 * entries the search reused stay clear -- this commit's stage would sweep
 * them anyway. */
static stm_status reserve_in_window(stm_bootstrap *a, uint64_t start,
                                    uint64_t nnodes, uint64_t *out_first)
{
    /* Refuse what the floor decides before any search reuses an entry. */
    if (a->avail_nodes < nnodes || a->avail_nodes - nnodes < a->floor_nodes ||
        a->avail_groups < a->floor_groups)
        return STM_ENOSPC;
    uint64_t first = 0;
    /* No group not whole has a clear node, and some have PENDING ones. */
    if (a->fill && nnodes == 1u && a->avail_partial == 0u &&
        a->avail_nodes > 8u * a->avail_groups) {
        const uint64_t was = atomic_load_explicit(&a->early_reclaimed_nodes,
                                                  memory_order_relaxed);
        bootstrap_reclaim_all_settled(a);
        avail_count_partial(a);
        atomic_fetch_add_explicit(
            &a->early_filled_nodes,
            atomic_load_explicit(&a->early_reclaimed_nodes,
                                 memory_order_relaxed) - was,
            memory_order_relaxed);
    }
    bool ok = pick_placed(a, start, nnodes, &first);
    if (!ok && whole_group_held(a)) {
        /* Each whole group left holds PENDING nodes, so breaking one would
         * serve fewer singles than the eight admission counts on (or a run
         * would break two): clear them first, as a full reserve does. */
        bootstrap_reclaim_all_settled(a);
        avail_count_partial(a);
        ok = pick_placed(a, start, nnodes, &first);
    }
    if (!ok) {
        bool reused = bootstrap_reuse_settled(a, start, nnodes, &first);
        avail_count_partial(a);         /* the reuse cleared bits */
        if (!reused)
            return STM_ENOSPC;
        (void)pick_placed(a, start, nnodes, &first);
    }
    uint64_t broken = avail_cost_groups(a, first, nnodes);
    if (broken == UINT64_MAX) return STM_ECORRUPT;
    if (a->avail_groups < broken || a->avail_groups - broken < a->floor_groups)
        return STM_ENOSPC;
    *out_first = first;
    return STM_OK;
}

stm_status stm_bootstrap_reserve(stm_bootstrap *a, uint32_t nblocks,
                              uint64_t hint_paddr,
                              uint64_t *out_paddr)
{
    if (!a || !out_paddr) return STM_EINVAL;
    if (nblocks == 0) return STM_EINVAL;
    if (nblocks % STM_BOOTSTRAP_NODE_BLOCKS != 0) return STM_EINVAL;
    /* Between _stage and _finalize the staged bitmap is promoted wholesale
     * and the staged sweep counts are subtracted, so a bit set or an entry
     * reclaimed here would be lost or counted twice. */
    if (a->staged_region) return STM_EBUSY;

    uint64_t nnodes = nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
    if (nnodes > a->total_nodes) return STM_ENOSPC;

    /* Determine start node from hint + rove. */
    uint64_t start = a->rove_next_node;
    if (hint_paddr != 0) {
        uint64_t hint_node = 0;
        if (paddr_to_node(a, hint_paddr, &hint_node) &&
            !bit_is_set(a->bitmap, hint_node)) {
            start = hint_node;
        }
    }

    uint64_t first_node = 0;
    if (a->avail_live) {
        stm_status ws = reserve_in_window(a, start, nnodes, &first_node);
        if (ws != STM_OK) return ws;
        avail_take(a, first_node, nnodes);
        if (nnodes == 8u) held_add(a, first_node);
    } else {
        if (!find_free_run(a, start, nnodes, &first_node) &&
            !bootstrap_reuse_settled(a, start, nnodes, &first_node))
            return STM_ENOSPC;
        for (uint64_t i = 0; i < nnodes; i++)
            live_set(a, first_node + i);
    }
    atomic_store_explicit(&a->dirty, true, memory_order_relaxed);

    a->rove_next_node = (first_node + nnodes) % a->total_nodes;
    *out_paddr = node_to_paddr(a, first_node);
    return STM_OK;
}

static void free_note_unit(stm_bootstrap *a, uint64_t first, uint64_t nnodes)
{
    if (nnodes == 8u) held_drop(a, first);
}

stm_status stm_bootstrap_free(stm_bootstrap *a, uint64_t paddr, uint32_t nblocks,
                           uint64_t free_gen)
{
    if (!a) return STM_EINVAL;
    if (nblocks == 0) return STM_EINVAL;
    if (nblocks % STM_BOOTSTRAP_NODE_BLOCKS != 0) return STM_EINVAL;

    /* An older stamp would let the armed commit's full reserve reuse the
     * node before its uberblock lands (see the free_gen contract). */
    if (free_gen < a->reuse_below_gen) return STM_EINVAL;

    uint64_t nnodes = nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
    uint64_t first_node = 0;
    if (!paddr_to_node(a, paddr, &first_node)) return STM_EINVAL;
    if (first_node + nnodes > a->total_nodes) return STM_EINVAL;

    /* Verify every node is currently allocated (bit set).
     *
     * The PENDING scan below is O(N) per free and thus O(N^2) for a
     * burst of N frees between commits (R7a P2-3). The single-region
     * bitmap cap of STM_BOOTSTRAP_MAX_NODES nodes keeps this bounded; a
     * future upgrade to a sorted-interval structure could make it
     * O(log N) if the pattern becomes hot. */
    for (uint64_t i = 0; i < nnodes; i++) {
        if (!bit_is_set(a->bitmap, first_node + i)) return STM_EINVAL;
    }

    /* R7c P1-1/P2-2: idempotent retry — if the exact same (paddr,
     * nblocks) is already in PENDING, this is a commit-retry after a
     * transient failure. Update the free_gen stamp to the max (so the
     * later retry's gen wins) and return STM_OK. Callers that emitted
     * partial frees of a tree can safely free all of it again.
     *
     * Non-identical overlap (different paddr/nblocks but intersecting
     * range) remains a caller bug → STM_EINVAL. */
    for (pending_entry *e = a->pending_head; e; e = e->next) {
        uint64_t e_first = 0;
        bool ok = paddr_to_node(a, e->paddr, &e_first);
        if (!ok) return STM_ECORRUPT;
        uint64_t e_nnodes = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;

        if (e->paddr == paddr && e->nblocks == nblocks) {
            /* Exact match: retry semantics. */
            if (free_gen > e->free_gen) e->free_gen = free_gen;
            e->free_epoch = stm_ebr_current_epoch();
            free_note_unit(a, first_node, nnodes);
            return STM_OK;
        }
        if (first_node < e_first + e_nnodes && e_first < first_node + nnodes) {
            return STM_EINVAL;
        }
    }

    pending_entry *ent = calloc(1, sizeof *ent);
    if (!ent) return STM_ENOMEM;
    ent->paddr    = paddr;
    ent->nblocks  = nblocks;
    ent->free_gen = free_gen;
    ent->free_epoch = stm_ebr_current_epoch();
    ent->next     = a->pending_head;
    a->pending_head = ent;
    a->pending_count++;
    atomic_fetch_add_explicit(&a->pending_nodes, nnodes, memory_order_relaxed);
    free_note_unit(a, first_node, nnodes);
    return STM_OK;
}

void stm_bootstrap_unfree(stm_bootstrap *a, uint64_t paddr, uint32_t nblocks)
{
    if (!a) return;
    for (pending_entry **at = &a->pending_head; *at; at = &(*at)->next) {
        pending_entry *e = *at;
        if (e->paddr != paddr || e->nblocks != nblocks) continue;
        *at = e->next;
        a->pending_count--;
        atomic_fetch_sub_explicit(&a->pending_nodes,
                                  nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS,
                                  memory_order_relaxed);
        free(e);
        return;
    }
}

/* Any PENDING entry sweepable at `committed_gen`? (The clean check's
 * second axis: a sweep mutates the bitmap even when nothing reserved.) */
static bool bootstrap_has_sweepable(const stm_bootstrap *a,
                                     uint64_t committed_gen)
{
    for (const pending_entry *e = a->pending_head; e; e = e->next)
        if (e->free_gen < committed_gen) return true;
    return false;
}

/*
 * Phases 1+2 of the three-phase commit (R7a P1-2 fix): scan + compute
 * the new bitmap into a->staged_region and write the staged (bitmap,
 * header) pair to the NON-live slots. NO in-RAM promotion — the caller
 * pairs this with bootstrap_cow_finalize (promote) or discards the
 * staged state (bootstrap_cow_drop). Idempotent on retry: promote never
 * ran, so a re-stage rewrites the same non-live pair.
 *
 * A failed stage leaves the caller's view of the allocator exactly as
 * it was. The on-disk new-slot write may partially succeed, but the old
 * slot is still live and mount recovers the pre-commit state (the R7a
 * header-csum fallback also covers a torn/unsynced pair when the fsyncs
 * ride a CF-4 B barrier-defer window).
 */
static stm_status bootstrap_cow_stage(stm_bootstrap *a, uint64_t committed_gen)
{
    /* The bitmap region is 56 KiB — heap, not stack. Reuse a staged
     * region left by a previous failed attempt. */
    if (!a->staged_region) {
        a->staged_region = malloc(BITMAP_REGION_BYTES);
        if (!a->staged_region) return STM_ENOMEM;
    }
    uint8_t *new_region = a->staged_region;

    stm_status s = STM_OK;

    /* Phase 1 — scan + compute new bitmap region. */
    memset(new_region, 0, BITMAP_REGION_BYTES);
    memcpy(new_region, a->bitmap, a->bitmap_bytes);

    uint64_t swept_count = 0;
    uint64_t swept_nodes = 0;
    for (const pending_entry *e = a->pending_head; e; e = e->next) {
        if (e->free_gen >= committed_gen) continue;

        uint64_t first_node = 0;
        bool ok = paddr_to_node(a, e->paddr, &first_node);
        /* Invariant: every PENDING entry's paddr was validated on free().
         * A failure here means a pending_head link was corrupted — fatal. */
        if (!ok) { s = STM_ECORRUPT; goto out_fail; }

        uint64_t nnodes = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
        for (uint64_t i = 0; i < nnodes; i++) {
            bit_clear(new_region, first_node + i);
        }
        swept_nodes += nnodes;
        swept_count++;
    }

    uint8_t bitmap_csum[32];
    compute_bitmap_csum(new_region, bitmap_csum);

    /* Phase 2 — I/O. */
    uint32_t new_bitmap_slot = 1u - a->bitmap_slot_live;
    s = stm_bdev_write(a->d, bitmap_slot_offset(new_bitmap_slot),
                       new_region, BITMAP_REGION_BYTES);
    if (s != STM_OK) goto out_fail;
    s = stm_bdev_fsync(a->d);
    if (s != STM_OK) goto out_fail;

    stm_bootstrap_hdr hdr = { 0 };
    hdr.h_magic                 = stm_store_le64(STM_BOOTSTRAP_HDR_MAGIC);
    hdr.h_version               = stm_store_le32(STM_BOOTSTRAP_HDR_VERSION);
    hdr.h_flags                 = stm_store_le32(0);
    hdr.h_pool_uuid[0]          = stm_store_le64(a->pool_uuid[0]);
    hdr.h_pool_uuid[1]          = stm_store_le64(a->pool_uuid[1]);
    hdr.h_device_uuid[0]        = stm_store_le64(a->device_uuid[0]);
    hdr.h_device_uuid[1]        = stm_store_le64(a->device_uuid[1]);
    hdr.h_bitmap_gen            = stm_store_le64(a->bitmap_gen + 1);
    hdr.h_bitmap_block          = stm_store_le64(bitmap_slot_block(new_bitmap_slot));
    hdr.h_bitmap_bit_count      = stm_store_le64(a->total_nodes);
    hdr.h_bootstrap_size_blocks = stm_store_le64(a->bootstrap_size_blocks);
    hdr.h_data_node_blocks      = stm_store_le64(STM_BOOTSTRAP_NODE_BLOCKS);
    hdr.h_data_start_block      = stm_store_le64(a->data_start_block);
    hdr.h_bitmap_block_count    = stm_store_le64(STM_BOOTSTRAP_BITMAP_BLOCKS);
    memcpy(hdr.h_bitmap_csum, bitmap_csum, 32);
    memcpy(hdr.h_user_data, a->user_data, STM_BOOTSTRAP_USER_DATA_SIZE);

    uint8_t hdr_buf[STM_UB_SIZE];
    encode_hdr(&hdr, hdr_buf);

    uint32_t new_hdr_slot = 1u - a->hdr_slot_live;
    s = stm_bdev_write(a->d, hdr_slot_offset(new_hdr_slot),
                       hdr_buf, sizeof hdr_buf);
    if (s != STM_OK) goto out_fail;
    s = stm_bdev_fsync(a->d);
    if (s != STM_OK) goto out_fail;

    a->staged_bitmap_slot = new_bitmap_slot;
    a->staged_hdr_slot    = new_hdr_slot;
    a->staged_gen         = committed_gen;
    a->staged_swept_count = swept_count;
    a->staged_swept_nodes = swept_nodes;
    return STM_OK;

out_fail:
    free(a->staged_region);
    a->staged_region = NULL;
    return s;
}

/* Phase 3 — finalize: the staged pair's durability is established, so
 * promote in-RAM state (sweep the pending list, adopt the bitmap, swap
 * live slots, clear the dirty taint). */
static void bootstrap_cow_finalize(stm_bootstrap *a)
{
    pending_entry **link = &a->pending_head;
    pending_entry  *e    = a->pending_head;
    while (e) {
        pending_entry *next = e->next;
        if (e->free_gen < a->staged_gen) {
            *link = next;
            free(e);
        } else {
            link = &e->next;
        }
        e = next;
    }

    live_check(a, "finalize");
    memcpy(a->bitmap, a->staged_region, a->bitmap_bytes);
    live_recount(a);
    atomic_store_explicit(&a->bitmap_slot_live, a->staged_bitmap_slot, memory_order_relaxed);
    atomic_store_explicit(&a->hdr_slot_live, a->staged_hdr_slot, memory_order_relaxed);
    atomic_fetch_add_explicit(&a->bitmap_gen, 1u, memory_order_relaxed);
    a->pending_count   -= a->staged_swept_count;
    atomic_fetch_sub_explicit(&a->pending_nodes, a->staged_swept_nodes, memory_order_relaxed);
    atomic_store_explicit(&a->dirty, false, memory_order_relaxed);

    free(a->staged_region);
    a->staged_region = NULL;
}

static void bootstrap_cow_drop(stm_bootstrap *a)
{
    free(a->staged_region);
    a->staged_region = NULL;
}

stm_status stm_bootstrap_commit(stm_bootstrap *a, uint64_t committed_gen)
{
    if (!a) return STM_EINVAL;

    /* CF-4 B defer window: record + return. The single staged COW runs
     * at stm_bootstrap_commit_defer_stage. */
    if (a->defer_armed) {
        if (committed_gen > a->defer_gen) a->defer_gen = committed_gen;
        a->defer_recorded = true;
        return STM_OK;
    }

    /* CF-4 B clean short-circuit: byte-identical bitmap + user_data and
     * nothing sweepable — a re-COW would be unobservable at open. */
    if (!atomic_load_explicit(&a->dirty, memory_order_relaxed) &&
        !bootstrap_has_sweepable(a, committed_gen))
        return STM_OK;

    /* Contract defense: a caller who armed the bdev barrier-defer window
     * MUST also arm this bootstrap's defer mode (stm_sync_commit arms
     * both together). A plain commit inside the window would promote an
     * UNDURABLE COW — a later clean short-circuit could then skip a
     * re-write the disk never saw. Fail loudly instead. */
    if (stm_bdev_barrier_defer_armed(a->d)) return STM_EINVAL;

    stm_status s = bootstrap_cow_stage(a, committed_gen);
    if (s != STM_OK) return s;
    /* Standalone caller: the stage's two fsyncs were real (the window is
     * not armed), so durability is established here. */
    bootstrap_cow_finalize(a);
    return STM_OK;
}

void stm_bootstrap_commit_defer_begin(stm_bootstrap *a, uint64_t target_gen)
{
    if (!a) return;
    if (target_gen > a->reuse_below_gen) a->reuse_below_gen = target_gen;
    a->defer_armed    = true;
    a->defer_recorded = false;
    a->defer_gen      = 0;
    avail_build(a, a->reuse_below_gen);
    a->avail_live   = true;
    a->floor_nodes  = 0;
    a->floor_groups = 0;
    a->fill         = false;
}

void stm_bootstrap_commit_set_floor(stm_bootstrap *a, uint64_t nodes,
                                    uint64_t groups)
{
    if (!a || !a->defer_armed) return;
    a->floor_nodes  = nodes;
    a->floor_groups = groups;
}

void stm_bootstrap_commit_fill(stm_bootstrap *a)
{
    if (a && a->defer_armed) a->fill = true;
}

stm_status stm_bootstrap_avail(stm_bootstrap *a, uint64_t next_target_gen,
                               uint64_t *out_nodes, uint64_t *out_groups,
                               uint64_t *out_holes)
{
    if (!a || !out_nodes || !out_groups) return STM_EINVAL;
    if (!a->avail_live)
        avail_build(a, next_target_gen > a->reuse_below_gen ? next_target_gen
                                                            : a->reuse_below_gen);
    *out_nodes  = a->avail_nodes;
    *out_groups = a->avail_groups;
    if (out_holes) *out_holes = avail_holes(a);
    return STM_OK;
}

uint64_t stm_bootstrap_total_nodes(const stm_bootstrap *a)
{
    return a ? a->total_nodes : 0;
}

stm_status stm_bootstrap_free_credit(const stm_bootstrap *a,
                                     const uint64_t *paddrs, size_t n,
                                     uint64_t *out_nodes, uint64_t *out_groups)
{
    if (!a || !out_nodes || !out_groups || (n && !paddrs)) return STM_EINVAL;
    *out_nodes = *out_groups = 0;
    if (n == 0 || a->bitmap_bytes == 0) return STM_OK;
    uint8_t *pend = calloc(a->bitmap_bytes, 1);
    uint8_t *gain = calloc(a->bitmap_bytes, 1);
    if (!pend || !gain) {
        free(pend);
        free(gain);
        return STM_ENOMEM;
    }
    /* A PENDING node is out of the reckoning whatever its stamp: one freed
     * below the commit's target the commit may take itself, and freeing it
     * again adds nothing. */
    for (const pending_entry *e = a->pending_head; e; e = e->next) {
        uint64_t first = 0;
        if (!paddr_to_node(a, e->paddr, &first)) continue;
        uint64_t k = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
        for (uint64_t i = 0; i < k && first + i < a->total_nodes; i++)
            bit_set(pend, first + i);
    }
    uint64_t nodes = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t node = 0;
        if (!paddr_to_node(a, paddrs[i], &node)) continue;
        if (!bit_is_set(a->bitmap, node) || bit_is_set(pend, node) ||
            bit_is_set(gain, node))
            continue;
        bit_set(gain, node);
        nodes++;
    }
    /* Only a group every node of which the frees give: one that also needs
     * a node available now may lose that node to the commit's own unit
     * reserves, which take holes before they break a whole group. */
    uint64_t groups = 0;
    for (size_t g = 0; g < a->bitmap_bytes; g++)
        if (group_mask(a, g) == 0xFFu && gain[g] == 0xFFu) groups++;
    free(pend);
    free(gain);
    *out_nodes  = nodes;
    *out_groups = groups;
    return STM_OK;
}

stm_status stm_bootstrap_freed_gain(const stm_bootstrap *a, uint64_t free_gen,
                                    const uint64_t *paddrs, size_t n,
                                    uint64_t *out_nodes, uint64_t *out_groups)
{
    if (!a || !out_nodes || !out_groups || (n && !paddrs)) return STM_EINVAL;
    *out_nodes = *out_groups = 0;
    if (n == 0 || a->bitmap_bytes == 0) return STM_OK;
    uint8_t *at  = calloc(a->bitmap_bytes, 1);
    uint8_t *got = calloc(a->bitmap_bytes, 1);
    if (!at || !got) {
        free(at);
        free(got);
        return STM_ENOMEM;
    }
    for (const pending_entry *e = a->pending_head; e; e = e->next) {
        if (e->free_gen != free_gen) continue;
        uint64_t first = 0;
        if (!paddr_to_node(a, e->paddr, &first)) continue;
        uint64_t k = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
        for (uint64_t i = 0; i < k && first + i < a->total_nodes; i++)
            bit_set(at, first + i);
    }
    uint64_t nodes = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t node = 0;
        if (!paddr_to_node(a, paddrs[i], &node)) continue;
        if (!bit_is_set(at, node) || bit_is_set(got, node)) continue;
        bit_set(got, node);
        nodes++;
    }
    uint64_t groups = 0;
    for (size_t g = 0; g < a->bitmap_bytes; g++)
        if (group_mask(a, g) == 0xFFu && got[g] == 0xFFu) groups++;
    free(at);
    free(got);
    *out_nodes  = nodes;
    *out_groups = groups;
    return STM_OK;
}

static void avail_end(stm_bootstrap *a)
{
    a->avail_live   = false;
    a->floor_nodes  = 0;
    a->floor_groups = 0;
    a->fill         = false;
}

stm_status stm_bootstrap_commit_defer_stage(stm_bootstrap *a)
{
    if (!a) return STM_EINVAL;
    if (!a->defer_armed) return STM_EINVAL;
    /* The recorder today is stm_sync_commit's own stm_bootstrap_commit,
     * right after each device's stm_alloc_flush, reached for every
     * armed+staged bootstrap because the stage loop and the allocator loop
     * share the same REMOVED/FAULTED skip set. The dirty disjunct below
     * makes INV-1 independent of that cross-file convention (CF-4 B audit
     * F1): engine reserves taint `dirty` but never call
     * stm_bootstrap_commit themselves, so if a future change made that call
     * conditional, a dirty bitmap still stages here -- rather than the final
     * UB naming nodes whose bitmap bits were never made durable (the 4b-iii
     * corruption class). */
    if (!a->defer_recorded &&
        !atomic_load_explicit(&a->dirty, memory_order_relaxed))
        return STM_OK;
    if (!atomic_load_explicit(&a->dirty, memory_order_relaxed) &&
        !bootstrap_has_sweepable(a, a->defer_gen))
        return STM_OK;
    return bootstrap_cow_stage(a, a->defer_gen);
}

void stm_bootstrap_commit_defer_finalize(stm_bootstrap *a)
{
    if (!a) return;
    if (a->staged_region) bootstrap_cow_finalize(a);
    a->defer_armed    = false;
    a->defer_recorded = false;
    a->defer_gen      = 0;
    avail_end(a);
    for (size_t i = 0; i < a->win_n; i++) {
        if (!units_push(&a->held_units, &a->held_n, &a->held_cap,
                        a->win_units[i])) {
            a->held_n = 0;
            break;
        }
    }
    a->win_n = 0;
}

void stm_bootstrap_commit_defer_cancel(stm_bootstrap *a)
{
    if (!a) return;
    /* A cancelled window's units may stay reserved unreferenced; the
     * held ones stay the stores' copies or were freed (their frees left
     * the list). */
    a->win_n = 0;
    bootstrap_cow_drop(a);
    a->defer_armed    = false;
    a->defer_recorded = false;
    a->defer_gen      = 0;
    avail_end(a);
}

void stm_bootstrap_held_units(const stm_bootstrap *a, uint64_t *out_units,
                              uint64_t *out_aligned)
{
    uint64_t n = 0, al = 0;
    for (size_t i = 0; a && i < a->held_n; i++) {
        n++;
        if (a->held_units[i] % 8u == 0u) al++;
    }
    *out_units   = n;
    *out_aligned = al;
}

/* ========================================================================= */
/* #791 mount-time reconcile (rollback / crash orphan reclamation).           */
/*                                                                            */
/* Deferred-free (R50 / P7-CAS-3): a CoW commit frees metadata nodes as       */
/* PENDING(free_gen=committed_gen), NOT swept until the NEXT commit; and the   */
/* final bootstrap commit precedes the UB write, so a crash in that window     */
/* "leaks the freshly-flushed nodes" (sync.c 9.6-impl-4b). Across repeated     */
/* crashes (a reboot loop) these orphans accumulate and exhaust the bootstrap  */
/* pool (#791: ~9 nodes/boot -> brick at ~boot 50). The 1-bit allocated bitmap */
/* can't tell an orphan from a live node, so reclamation needs the LIVE set.   */
/*                                                                            */
/* Mark-sweep rooted at the durable uberblock: after mount loads every         */
/* bootstrap-backed tree, the caller walks each (stm_btree_engine_walk_paddrs) */
/* and marks every reachable node; the sweep frees every ALLOCATED-but-        */
/* UNMARKED node -- both rolled-back orphan allocs AND unswept-pending frees   */
/* are, by definition, unreachable from the durable UB. Freed bits become      */
/* durable on the next stm_bootstrap_commit.                                   */
/*                                                                            */
/* COMPLETENESS IS THE CALLER'S OBLIGATION: every node reachable from the      */
/* durable UB MUST be marked, or the sweep frees a live node -> corruption.    */
/* The bootstrap-backed trees to walk (the completeness checklist for the      */
/* sync-layer driver, a separate chunk): alloc (per device) + alloc_roots +    */
/* keyschema + repair_log + cas + dataset + snapshot + engine_store. The pass  */
/* runs before any reserve: the sweep cannot tell a reserve made since the     */
/* last commit from an orphan. A free made since is a pending entry, and _end  */
/* counts its nodes named: the commit that releases the entry clears them,     */
/* and cleared here first the entry would name free nodes, which the next      */
/* stage clears again under whatever reserve took them meanwhile.              */
/* ========================================================================= */

stm_status stm_bootstrap_reconcile_begin(stm_bootstrap *a)
{
    if (!a) return STM_EINVAL;
    if (a->reconcile_marked) return STM_EBUSY;   /* a pass is already open */
    uint8_t *marked = calloc(1, a->bitmap_bytes);
    if (!marked) return STM_ENOMEM;
    a->reconcile_marked = marked;
    return STM_OK;
}

stm_status stm_bootstrap_reconcile_mark(stm_bootstrap *a, uint64_t paddr,
                                        uint32_t nblocks)
{
    if (!a || !a->reconcile_marked) return STM_EINVAL;
    if (nblocks == 0 || nblocks % STM_BOOTSTRAP_NODE_BLOCKS != 0) return STM_EINVAL;
    /* Filter: only paddrs that land in THIS bootstrap's node space are marks.
     * The caller may pass every paddr a tree walk yields (data-area blocks,
     * other devices' paddrs); paddr_to_node rejects those and we ignore them. */
    uint64_t node = 0;
    if (!paddr_to_node(a, paddr, &node)) return STM_OK;
    /* A reserve sets nblocks/NODE_BLOCKS CONSECUTIVE bits and returns only the
     * FIRST node's paddr (stm_bootstrap_reserve); a tree walk likewise yields
     * one paddr per on-disk node. So mark must cover the WHOLE run -- a
     * UNIT_BLOCKS btree_store node is 8 bits; marking only the first would let
     * _end free the live 7-bit tail -> metadata corruption. Symmetric with
     * stm_bootstrap_free's (paddr, nblocks) span. */
    uint64_t nnodes = nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
    if (node + nnodes > a->total_nodes) return STM_EINVAL;
    for (uint64_t i = 0; i < nnodes; i++)
        bit_set(a->reconcile_marked, node + i);
    stm_bootstrap_unfree(a, paddr, nblocks);
    return STM_OK;
}

stm_status stm_bootstrap_reconcile_split(stm_bootstrap *a)
{
    if (!a || !a->reconcile_marked || a->reconcile_live) return STM_EINVAL;
    uint8_t *after = calloc(1, a->bitmap_bytes);
    if (!after) return STM_ENOMEM;
    a->reconcile_live = a->reconcile_marked;
    a->reconcile_marked = after;
    return STM_OK;
}

bool stm_bootstrap_reconcile_view_holds(const stm_bootstrap *a, uint64_t paddr)
{
    uint64_t node = 0;
    if (!a || !a->reconcile_live || !paddr_to_node(a, paddr, &node)) return false;
    return bit_is_set(a->reconcile_marked, node);
}

bool stm_bootstrap_reconcile_entry_stale(const stm_bootstrap *a, uint64_t paddr)
{
    uint64_t node = 0;
    if (!a || !a->reconcile_live || !paddr_to_node(a, paddr, &node)) return false;
    if (!bit_is_set(a->bitmap, node)) return true;
    return bit_is_set(a->reconcile_live, node) && !bit_is_set(a->reconcile_marked, node);
}

stm_status stm_bootstrap_reconcile_end(stm_bootstrap *a, uint64_t *out_freed_nodes)
{
    if (!a || !a->reconcile_marked) return STM_EINVAL;
    for (const pending_entry *e = a->pending_head; e; e = e->next) {
        uint64_t first = 0;
        if (!paddr_to_node(a, e->paddr, &first)) {
            stm_bootstrap_reconcile_abort(a);
            return STM_ECORRUPT;
        }
        uint64_t nnodes = e->nblocks / (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS;
        for (uint64_t i = 0; i < nnodes; i++)
            bit_set(a->reconcile_marked, first + i);
    }
    uint64_t freed = 0, restored = 0;
    for (uint64_t node = 0; node < a->total_nodes; node++) {
        bool named = bit_is_set(a->reconcile_marked, node) ||
                     (a->reconcile_live && bit_is_set(a->reconcile_live, node));
        if (bit_is_set(a->bitmap, node) && !named) {
            live_clear(a, node);   /* orphan -> free; durable on next commit */
            freed++;
        } else if (!bit_is_set(a->bitmap, node) && named) {
            /* A durable tree never names a free node on this code. An older mount's sweep
             * and an older delete could leave one, its bytes whole until the allocator
             * comes round. A wrong guess here costs a node until the next pass. */
            live_set(a, node);
            restored++;
        }
    }
    atomic_fetch_add_explicit(&a->restored_nodes, restored, memory_order_relaxed);
    held_recheck(a);
    live_check(a, "reconcile");
    if (freed > 0 || restored > 0)
        atomic_store_explicit(&a->dirty, true, memory_order_relaxed);
    free(a->reconcile_marked);
    a->reconcile_marked = NULL;
    free(a->reconcile_live);
    a->reconcile_live = NULL;
    if (out_freed_nodes) *out_freed_nodes = freed;
    return STM_OK;
}

void stm_bootstrap_reconcile_abort(stm_bootstrap *a)
{
    if (!a || !a->reconcile_marked) return;
    /* Drop the marked-bitmap WITHOUT sweeping. The fail-safe for an
     * incomplete mark pass: if any tree walk errored (a node failed integrity,
     * a handle was missing) the live set is unknown, so sweeping could free a
     * live node. Abort leaves the allocated bitmap exactly as found -- the
     * reconcile is a best-effort reclaimer, never a corruptor. */
    free(a->reconcile_marked);
    a->reconcile_marked = NULL;
    free(a->reconcile_live);
    a->reconcile_live = NULL;
}

/* ========================================================================= */
/* Inspection.                                                                */
/* ========================================================================= */

bool stm_bootstrap_bitmap_unconfirmed(const stm_bootstrap *a)
{
    return a && a->bitmap_unconfirmed;
}

stm_status stm_bootstrap_stats_get(const stm_bootstrap *a, stm_bootstrap_stats *out)
{
    if (!a || !out) return STM_EINVAL;

    /* No lock: see the struct. The geometry is fixed at open. */
    uint64_t allocated = atomic_load_explicit(&a->allocated_nodes, memory_order_relaxed);

    out->bootstrap_size_blocks = a->bootstrap_size_blocks;
    out->data_node_blocks      = STM_BOOTSTRAP_NODE_BLOCKS;
    out->total_nodes           = a->total_nodes;
    out->allocated_nodes       = allocated;
    out->pending_nodes         = atomic_load_explicit(&a->pending_nodes, memory_order_relaxed);
    out->free_nodes            = a->total_nodes - allocated;
    out->header_slot_live      = atomic_load_explicit(&a->hdr_slot_live, memory_order_relaxed);
    out->bitmap_slot_live      = atomic_load_explicit(&a->bitmap_slot_live, memory_order_relaxed);
    out->bitmap_gen            = atomic_load_explicit(&a->bitmap_gen, memory_order_relaxed);
    out->early_reclaimed_nodes = atomic_load_explicit(&a->early_reclaimed_nodes,
                                                      memory_order_relaxed);
    out->early_filled_nodes    = atomic_load_explicit(&a->early_filled_nodes,
                                                      memory_order_relaxed);
    out->early_forced_nodes    = atomic_load_explicit(&a->early_forced_nodes,
                                                      memory_order_relaxed);
    out->restored_nodes        = atomic_load_explicit(&a->restored_nodes, memory_order_relaxed);
    return STM_OK;
}

stm_status stm_bootstrap_is_allocated(const stm_bootstrap *a, uint64_t paddr,
                                   bool *out_allocated)
{
    if (!a || !out_allocated) return STM_EINVAL;
    uint64_t node = 0;
    if (!paddr_to_node(a, paddr, &node)) return STM_EINVAL;
    *out_allocated = bit_is_set(a->bitmap, node);
    return STM_OK;
}

/* ========================================================================= */
/* User-data slot (chunk 5d).                                                 */
/* ========================================================================= */

stm_status stm_bootstrap_set_user_data(stm_bootstrap *a,
                                        const void *data, size_t len)
{
    if (!a) return STM_EINVAL;
    if (len > STM_BOOTSTRAP_USER_DATA_SIZE) return STM_ERANGE;
    if (len > 0 && !data) return STM_EINVAL;

    memset(a->user_data, 0, STM_BOOTSTRAP_USER_DATA_SIZE);
    if (len) memcpy(a->user_data, data, len);
    atomic_store_explicit(&a->dirty, true, memory_order_relaxed);
    return STM_OK;
}

stm_status stm_bootstrap_get_user_data(const stm_bootstrap *a,
                                        void *out_data, size_t len)
{
    if (!a || (len > 0 && !out_data)) return STM_EINVAL;
    if (len > STM_BOOTSTRAP_USER_DATA_SIZE) return STM_ERANGE;

    if (len) memcpy(out_data, a->user_data, len);
    return STM_OK;
}
