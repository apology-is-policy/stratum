/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Bootstrap-pool allocator tests (Phase 3 chunk 4a; reworked 9.6-impl-1a).
 *
 *   - create + reopen round-trip
 *   - reserve / free / commit cycle at 16-KiB NODE granularity
 *   - reserving a STM_BOOTSTRAP_UNIT (8-node, 128-KiB) run still works
 *   - PENDING deferred-free sweeps only at commit with gen > free_gen
 *   - bitmap + header survive unmount/remount
 *   - reserving past capacity returns STM_ENOSPC
 *   - torn-write: stomping the live header falls back to the other slot
 *   - bitmap corruption is detected and rejected
 *   - input validation (misaligned paddr, non-node-multiple nblocks)
 *   - 9.6-impl-1a: the widened 14-block bitmap region carries a pool
 *     larger than the old single-block (32768-node) cap; a pool past
 *     STM_BOOTSTRAP_MAX_NODES is refused with STM_ENOTSUPPORTED
 *
 * Most tests use a small 8 MiB loopback file with a 2 MiB bootstrap pool
 * (120 nodes): small enough to be fast, big enough to exercise every
 * path. The widened-bitmap test uses a 640 MiB device (sparse) and the
 * max-nodes test a 7600 MiB device (sparse — create fails before any I/O).
 */
#include "tharness.h"
#include <stratum/bootstrap.h>
#include <stratum/block.h>
#include <stratum/ebr.h>
#include <stratum/super.h>

#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Standard test geometry: 8 MiB device, 2 MiB bootstrap → 2 MiB - 128 KiB
 * (reserved head region) = 1920 KiB / 16 KiB = 120 data nodes. */
#define TEST_DEVICE_BYTES     (UINT64_C(8)  * 1024u * 1024u)
#define TEST_BOOTSTRAP_BYTES  (UINT64_C(2)  * 1024u * 1024u)
#define TEST_EXPECTED_NODES   120u
#define TEST_NODE_BLOCKS      STM_BOOTSTRAP_NODE_BLOCKS   /* = 4  (16 KiB) */
#define TEST_UNIT_BLOCKS      STM_BOOTSTRAP_UNIT_BLOCKS   /* = 32 (128 KiB, 8 nodes) */

/* Widened-bitmap test: 625 MiB bootstrap → (625 MiB/4 KiB - 32) / 4
 * = 39992 nodes. 39992 > 32768 (a single 4 KiB bitmap block's bit count),
 * so this pool can only be carried by the 14-block bitmap region. */
#define TEST_BIG_DEVICE_BYTES     (UINT64_C(640) * 1024u * 1024u)
#define TEST_BIG_BOOTSTRAP_BYTES  (UINT64_C(625) * 1024u * 1024u)
#define TEST_BIG_EXPECTED_NODES   39992u
#define TEST_ONE_BITMAP_BLOCK_BITS 32768u   /* old single-block bitmap cap */

/* Past-the-cap test: a bootstrap pool whose node count exceeds
 * STM_BOOTSTRAP_MAX_NODES (458752). 7456 MiB → (7456 MiB/4 KiB - 32) / 4
 * = 477176 nodes > 458752. The device is sized just over so the size
 * check passes and the node-count check is the one that fires. */
#define TEST_HUGE_DEVICE_BYTES     (UINT64_C(7600) * 1024u * 1024u)
#define TEST_HUGE_BOOTSTRAP_BYTES  (UINT64_C(7456) * 1024u * 1024u)

static char g_tmp_path[256];

static void make_tmp(const char *tag)
{
    snprintf(g_tmp_path, sizeof g_tmp_path, "%s/stm_v2_bootstrap_%s_%d.bin", stm_test_dir(),
             tag, (int)getpid());
    unlink(g_tmp_path);
}

static stm_bdev *open_device_sized(uint64_t bytes)
{
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT(d != NULL);
    if (!d) return NULL;
    STM_ASSERT_OK(stm_bdev_resize(d, bytes));   /* ftruncate — sparse */
    return d;
}

static stm_bdev *open_fresh_device(void)
{
    return open_device_sized(TEST_DEVICE_BYTES);
}

static stm_bdev *reopen_device(void)
{
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    return d;
}

static stm_bootstrap *make_alloc_sized(stm_bdev *d, uint64_t bootstrap_bytes)
{
    uint64_t pool_uuid[2]   = { 0xAAAAAAAAAAAAAAAAULL, 0xBBBBBBBBBBBBBBBBULL };
    uint64_t device_uuid[2] = { 0xCCCCCCCCCCCCCCCCULL, 0xDDDDDDDDDDDDDDDDULL };
    stm_bootstrap *a = NULL;
    STM_ASSERT_OK(stm_bootstrap_create(d, pool_uuid, device_uuid,
                                    bootstrap_bytes, &a));
    return a;
}

static stm_bootstrap *make_fresh_alloc(stm_bdev *d)
{
    return make_alloc_sized(d, TEST_BOOTSTRAP_BYTES);
}

/* ========================================================================= */

STM_TEST(bootstrap_create_basic_geometry) {
    make_tmp("geom");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.total_nodes, TEST_EXPECTED_NODES);
    STM_ASSERT_EQ(st.data_node_blocks, (uint64_t)TEST_NODE_BLOCKS);
    STM_ASSERT_EQ(st.allocated_nodes, 0u);
    STM_ASSERT_EQ(st.pending_nodes, 0u);
    STM_ASSERT_EQ(st.free_nodes, TEST_EXPECTED_NODES);
    STM_ASSERT_EQ(st.bitmap_gen, 0u);
    STM_ASSERT_EQ(st.header_slot_live, 0u);
    STM_ASSERT_EQ(st.bitmap_slot_live, 0u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_reserve_one_node) {
    make_tmp("resv1");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t paddr = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &paddr));

    /* Node 0 sits at bootstrap_start + data_start_block.
     * bootstrap_start_block = 1 MiB / 4 KiB = 256; data_start_block = 32. */
    uint64_t expected_block = 256u + 32u;
    STM_ASSERT_EQ(stm_paddr_offset(paddr), expected_block);
    STM_ASSERT_EQ(stm_paddr_device(paddr), 0u);

    bool is_alloc = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, paddr, &is_alloc));
    STM_ASSERT_TRUE(is_alloc);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 1u);
    STM_ASSERT_EQ(st.pending_nodes, 0u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* #791: the mount-time reconcile mechanism in isolation. Reserve 4 nodes, mark
 * 2 live, sweep -> exactly the 2 unmarked nodes free; the freed bits are
 * genuinely reusable. (The cross-layer driver that supplies the live marks by
 * walking every bootstrap-backed tree is a separate chunk; this proves the
 * leaf mechanism + the non-bootstrap-paddr filter.) */
STM_TEST(bootstrap_reconcile_frees_unmarked) {
    make_tmp("recon");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p3));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p4));

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 4u);

    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
    /* A second begin while a pass is open is rejected. */
    STM_ASSERT(stm_bootstrap_reconcile_begin(a) != STM_OK);
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, p1, TEST_NODE_BLOCKS));
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, p2, TEST_NODE_BLOCKS));
    /* A non-bootstrap paddr (wrong device) is silently ignored, not an error. */
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, stm_paddr_make(1, 0),
                                               TEST_NODE_BLOCKS));
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
    STM_ASSERT_EQ(freed, 2u);

    bool al = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, p1, &al)); STM_ASSERT(al);
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, p2, &al)); STM_ASSERT(al);
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, p3, &al)); STM_ASSERT(!al);
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, p4, &al)); STM_ASSERT(!al);

    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 2u);

    /* The reclaimed nodes are genuinely free -> re-reservable. The roving
     * cursor would pick a fresh node past p4 (also correct), so use the hint
     * to pin the reuse check onto the just-reclaimed p3. */
    uint64_t q = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, p3, &q));
    STM_ASSERT_EQ(q, p3);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* #791: marking every allocated node frees nothing (no over-free). */
STM_TEST(bootstrap_reconcile_mark_all_keeps_all) {
    make_tmp("recon_all");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, 2u * TEST_NODE_BLOCKS, 0, &p1));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));

    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
    /* p1 is a 2-node run. A walk yields only its FIRST paddr; mark must cover
     * the whole run from that single paddr + span (the driver's situation). */
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, p1, 2u * TEST_NODE_BLOCKS));
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, p2, TEST_NODE_BLOCKS));
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
    STM_ASSERT_EQ(freed, 0u);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 3u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* #791 regression: a UNIT_BLOCKS node is 8 bitmap bits but a walk yields ONE
 * paddr for it. Marking that single paddr at the UNIT_BLOCKS span must protect
 * all 8 bits. Pre-fix (mark set only the first bit) _end freed the live 7-bit
 * tail -> metadata corruption; this asserts freed==0 + all 8 bits retained. */
STM_TEST(bootstrap_reconcile_marks_full_unit_run) {
    make_tmp("recon_unit");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    /* One legacy btree_store node = UNIT_BLOCKS = 8 consecutive bitmap nodes. */
    uint64_t unit = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &unit));
    /* A trailing single engine node, to prove the run mark stops at the run. */
    uint64_t tail = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &tail));

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 9u);   /* 8 + 1 */

    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
    /* Mark ONLY the unit's first paddr, at its reserve span: covers all 8. */
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, unit, TEST_UNIT_BLOCKS));
    /* `tail` deliberately left unmarked -> it is the lone orphan. */
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
    STM_ASSERT_EQ(freed, 1u);                /* only `tail`, not the unit tail */

    /* Every one of the unit's 8 nodes survives. */
    for (uint32_t i = 0; i < 8u; i++) {
        bool al = false;
        uint64_t pa = stm_paddr_make(0, stm_paddr_offset(unit) +
                                        (uint64_t)i * TEST_NODE_BLOCKS);
        STM_ASSERT_OK(stm_bootstrap_is_allocated(a, pa, &al));
        STM_ASSERT(al);
    }
    bool tal = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, tail, &tal));
    STM_ASSERT(!tal);

    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 8u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_reserve_multi_node) {
    make_tmp("resv_m");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    /* Two nodes = 8 blocks at once. */
    STM_ASSERT_OK(stm_bootstrap_reserve(a, 2u * TEST_NODE_BLOCKS, 0, &p1));
    /* Single node follows. */
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));

    /* p2 should come immediately after the two-node run. */
    STM_ASSERT_EQ(stm_paddr_offset(p2),
                  stm_paddr_offset(p1) + 2u * TEST_NODE_BLOCKS);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 3u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_reserve_unit_is_eight_nodes) {
    /* A STM_BOOTSTRAP_UNIT_BLOCKS reservation — the 128-KiB btnode path
     * used by btree_store / keyschema / repair_log — is exactly 8 nodes. */
    make_tmp("resv_u");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &p1));
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 8u);

    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &p2));
    STM_ASSERT_EQ(stm_paddr_offset(p2),
                  stm_paddr_offset(p1) + TEST_UNIT_BLOCKS);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 16u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_reserve_exhaust) {
    make_tmp("exh");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t last = 0;
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &last));
    }

    uint64_t overflow = 0;
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &overflow),
                   STM_ENOSPC);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_reserve_misuse) {
    make_tmp("misuse");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, 0, 0, &p), STM_EINVAL);
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, 2, 0, &p), STM_EINVAL);   /* not node(4)-aligned */
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, 17, 0, &p), STM_EINVAL);  /* not node(4)-aligned */
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, NULL), STM_EINVAL);
    /* A bare node multiple is accepted. */
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p));

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_free_misuse) {
    make_tmp("fm");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t paddr = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &paddr));

    /* Non-node-multiple nblocks. */
    STM_ASSERT_ERR(stm_bootstrap_free(a, paddr, 2, 1), STM_EINVAL);
    /* Zero nblocks. */
    STM_ASSERT_ERR(stm_bootstrap_free(a, paddr, 0, 1), STM_EINVAL);
    /* Misaligned paddr (shifted by 1 block — no longer node-aligned). */
    STM_ASSERT_ERR(stm_bootstrap_free(a, paddr + 4096, TEST_NODE_BLOCKS, 1),
                   STM_EINVAL);
    /* Valid free. */
    STM_ASSERT_OK(stm_bootstrap_free(a, paddr, TEST_NODE_BLOCKS, 1));
    /* R7c P1-1: re-freeing the exact same (paddr, nblocks) is now
     * idempotent — this is the commit-retry case after a transient
     * failure. The free_gen updates to the max (here 2 > 1), but no
     * new PENDING entry is added. */
    STM_ASSERT_OK(stm_bootstrap_free(a, paddr, TEST_NODE_BLOCKS, 2));
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 1u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_pending_drain) {
    /* allocator.tla's Commit rule: sweep PENDING where free_gen < committed_gen.
     * free at gen 1 → sweep requires commit(committed_gen >= 2).
     * commit(1) does NOT sweep. */
    make_tmp("pend");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t paddr = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &paddr));

    /* Free at gen 1. */
    STM_ASSERT_OK(stm_bootstrap_free(a, paddr, TEST_NODE_BLOCKS, /*free_gen=*/ 1));

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 1u);   /* bit still set — PENDING */
    STM_ASSERT_EQ(st.pending_nodes,   1u);

    /* Commit committed_gen=1: does NOT sweep free_gen=1 (rule is strict <). */
    STM_ASSERT_OK(stm_bootstrap_commit(a, /*committed_gen=*/ 1));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 1u);
    STM_ASSERT_EQ(st.pending_nodes,   1u);
    STM_ASSERT_EQ(st.bitmap_gen,      1u);

    /* Commit committed_gen=2: sweeps. */
    STM_ASSERT_OK(stm_bootstrap_commit(a, /*committed_gen=*/ 2));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 0u);
    STM_ASSERT_EQ(st.pending_nodes,   0u);
    STM_ASSERT_EQ(st.bitmap_gen,      2u);

    /* Freed node can now be re-reserved. */
    uint64_t p2 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));
    /* It may or may not be the same paddr depending on rove cursor;
     * what matters is the allocation succeeded. */
    (void)p2;

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_commit_ping_pong_slots) {
    /* Each DIRTY commit flips hdr and bitmap slots between 0 and 1.
     * CF-4 B: a CLEAN commit (nothing reserved/swept/user_data'd since
     * the last COW) short-circuits and does NOT flip. */
    make_tmp("pp");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.header_slot_live, 0u);
    STM_ASSERT_EQ(st.bitmap_slot_live, 0u);

    uint64_t pp = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &pp));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.header_slot_live, 1u);
    STM_ASSERT_EQ(st.bitmap_slot_live, 1u);

    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &pp));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 2));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.header_slot_live, 0u);
    STM_ASSERT_EQ(st.bitmap_slot_live, 0u);

    /* CF-4 B clean short-circuit: no mutation since the last COW --
     * commit returns STM_OK without flipping slots or advancing gen. */
    uint64_t gen_before = st.bitmap_gen;
    STM_ASSERT_OK(stm_bootstrap_commit(a, 3));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.header_slot_live, 0u);
    STM_ASSERT_EQ(st.bitmap_slot_live, 0u);
    STM_ASSERT_EQ(st.bitmap_gen, gen_before);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_unmount_remount_preserves_state) {
    make_tmp("rm");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t paddrs[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &paddrs[i]));
    }
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));     /* persist */

    stm_bootstrap_close(a);
    stm_bdev_close(d);

    /* Remount. */
    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 4u);
    STM_ASSERT_EQ(st.pending_nodes,   0u);
    STM_ASSERT_EQ(st.total_nodes,     TEST_EXPECTED_NODES);
    STM_ASSERT_EQ(st.bitmap_gen,      1u);

    /* Every reserved paddr still shows as allocated. */
    for (int i = 0; i < 4; i++) {
        bool is_alloc = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, paddrs[i], &is_alloc));
        STM_ASSERT_TRUE(is_alloc);
    }

    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_pending_is_not_durable) {
    /* Un-committed PENDING entries are in-RAM only. A crash before the
     * sweeping commit means the free "didn't happen" for durability
     * purposes. This matches allocator.tla: PENDING is not a durable
     * state — it's only visible post-Commit, and Commit is what
     * makes the state observable to a mount. */
    make_tmp("pnd_nd");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t paddr = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &paddr));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));     /* persist alloc */

    STM_ASSERT_OK(stm_bootstrap_free(a, paddr, TEST_NODE_BLOCKS, 2));
    /* Simulate crash by closing without commit. */
    stm_bootstrap_close(a);
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));

    /* The node is still allocated on-disk (the free was not durable). */
    bool is_alloc = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, paddr, &is_alloc));
    STM_ASSERT_TRUE(is_alloc);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 1u);
    STM_ASSERT_EQ(st.pending_nodes,   0u);

    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_torn_header_fallback) {
    /* Stomp the live header slot; open() must fall back to the other slot. */
    make_tmp("torn");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));   /* hdr slot → 1, bitmap slot → 1 */

    /* After commit 1, live hdr slot is 1 (block 1); slot 0 still holds the
     * post-create state (gen=0, no allocations). Stomp slot 1. */
    uint8_t garbage[STM_UB_SIZE];
    memset(garbage, 0xEE, sizeof garbage);
    STM_ASSERT_OK(stm_bdev_write(d,
        STM_BOOTSTRAP_OFFSET + (uint64_t)STM_BOOTSTRAP_HDR_SLOT_B * STM_UB_SIZE,
        garbage, sizeof garbage));
    STM_ASSERT_OK(stm_bdev_fsync(d));

    stm_bootstrap_close(a);
    stm_bdev_close(d);

    /* Reopen — should fall back to slot 0 (the post-create snapshot, no
     * allocations). */
    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 0u);   /* rolled back */
    STM_ASSERT_EQ(st.bitmap_gen,      0u);   /* initial gen */

    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_open_rejects_no_valid_header) {
    /* Both header slots damaged → open returns an error. */
    make_tmp("nohdr");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    stm_bootstrap_close(a);

    /* Stomp both slot 0 and slot 1. */
    uint8_t garbage[STM_UB_SIZE];
    memset(garbage, 0xBB, sizeof garbage);
    for (uint32_t slot = 0; slot < 2; slot++) {
        STM_ASSERT_OK(stm_bdev_write(d,
            STM_BOOTSTRAP_OFFSET + (uint64_t)slot * STM_UB_SIZE,
            garbage, sizeof garbage));
    }
    STM_ASSERT_OK(stm_bdev_fsync(d));
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    stm_status s = stm_bootstrap_open(d, &a2);
    STM_ASSERT(s != STM_OK);   /* any error is fine; expect EBADVERSION or ECORRUPT */

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_bitmap_corruption_both_slots_rejects) {
    /* After the P2-1 fallback, open() tolerates one corrupt bitmap by
     * falling back to the other header's bitmap. When BOTH are bad,
     * open() must hard-fail with STM_ECORRUPT. The csum spans the whole
     * 14-block region — flipping any byte in slot A (block 2) or slot B
     * (block 16) breaks it. */
    make_tmp("bm");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));   /* bitmap slot → 1 */
    stm_bootstrap_close(a);

    /* Flip a bit in both bitmap regions (slot A first block + slot B
     * first block). */
    uint64_t slot_block[2] = {
        STM_BOOTSTRAP_BITMAP_SLOT_A, STM_BOOTSTRAP_BITMAP_SLOT_B,
    };
    for (int i = 0; i < 2; i++) {
        uint8_t byte = 0;
        uint64_t off = STM_BOOTSTRAP_OFFSET + slot_block[i] * STM_UB_SIZE;
        STM_ASSERT_OK(stm_bdev_read(d, off, &byte, 1));
        byte ^= 0x80;
        STM_ASSERT_OK(stm_bdev_write(d, off, &byte, 1));
    }
    STM_ASSERT_OK(stm_bdev_fsync(d));
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_ERR(stm_bootstrap_open(d, &a2), STM_ECORRUPT);

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_reserve_hint_honored) {
    /* Free a node then reserve with that node's paddr as a hint;
     * allocation should land back on the freed node. */
    make_tmp("hint");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p3));

    /* Free p2 and commit past its free_gen so it's reusable. */
    STM_ASSERT_OK(stm_bootstrap_free(a, p2, TEST_NODE_BLOCKS, 1));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 2));

    uint64_t p_hint = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, p2, &p_hint));
    STM_ASSERT_EQ(p_hint, p2);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_commit_idempotent_for_empty_pending) {
    /* CF-4 B contract: a commit with no PENDING entries AND no bitmap /
     * user_data mutation since the last COW is a clean no-op -- STM_OK,
     * no COW, no bitmap_gen advance (a byte-identical region re-write
     * is unobservable at open; bitmap_gen exists solely as the
     * dual-slot tiebreak). A commit with a fresh mutation but still no
     * sweepable PENDING COWs exactly once. */
    make_tmp("idem");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    stm_bootstrap_stats before;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &before));

    /* Clean: no-op. */
    STM_ASSERT_OK(stm_bootstrap_commit(a, 42));
    stm_bootstrap_stats after;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &after));
    STM_ASSERT_EQ(after.bitmap_gen,       before.bitmap_gen);
    STM_ASSERT_EQ(after.header_slot_live, before.header_slot_live);
    STM_ASSERT_EQ(after.allocated_nodes,  before.allocated_nodes);

    /* Dirty (a reserve), still empty pending: exactly one COW. */
    uint64_t pp = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &pp));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 43));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &after));
    STM_ASSERT_EQ(after.bitmap_gen,       before.bitmap_gen + 1);
    STM_ASSERT_EQ(after.header_slot_live, 1u - before.header_slot_live);
    STM_ASSERT_EQ(after.allocated_nodes,  before.allocated_nodes + 1);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_reformat_invalidates_slot1_r7a_p1_1) {
    /* R7a P1-1: a previous pool's slot-1 header must not outlive a
     * reformat. Scenario: create + commit twice (hdr slot 1 becomes live
     * at gen=2) → close → create again → open must see the fresh (gen=0)
     * state, not the stale gen=2 state. */
    make_tmp("reformat");
    stm_bdev *d = open_fresh_device();

    stm_bootstrap *a = make_fresh_alloc(d);
    /* Commit twice so slot 1 holds a valid gen=2 header. */
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));   /* hdr slot → 1 */
    STM_ASSERT_OK(stm_bootstrap_commit(a, 2));   /* hdr slot → 0, gen=2 lives in slot 1 still */
    /* Reserve something so the slot-0-at-gen-2 state is distinct from
     * the fresh state. */
    uint64_t p = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 3));   /* hdr slot → 1 live, gen=3 */
    stm_bootstrap_close(a);

    /* Reformat. Slot 1 currently holds a valid gen=3 header + bitmap. */
    stm_bootstrap *a2 = make_fresh_alloc(d);
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    /* The fresh pool has gen=0 and no allocations. */
    STM_ASSERT_EQ(st.bitmap_gen,      0u);
    STM_ASSERT_EQ(st.allocated_nodes, 0u);
    stm_bootstrap_close(a2);

    /* Now close + reopen. Open must pick the new slot-0 state, not any
     * leftover slot-1 state. Without the fix, slot 1's gen=3 would win. */
    stm_bdev_close(d);
    d = reopen_device();
    stm_bootstrap *a3 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a3));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a3, &st));
    STM_ASSERT_EQ(st.bitmap_gen,      0u);
    STM_ASSERT_EQ(st.allocated_nodes, 0u);
    stm_bootstrap_close(a3);

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_bitmap_fallback_on_csum_fail_r7a_p2_1) {
    /* R7a P2-1: stomping just the live bitmap payload should let open()
     * fall back to the other valid header's bitmap. Previously this
     * returned STM_ECORRUPT. */
    make_tmp("bm_fb");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));   /* bitmap slot → 1, gen=1 */
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 2));   /* bitmap slot → 0, gen=2.
                                              * Slot 1 still holds gen=1
                                              * bitmap (1 node allocated). */
    stm_bootstrap_close(a);

    /* Stomp slot-0 bitmap (the live one at gen=2). Slot-1 bitmap (gen=1)
     * is intact and references 1 allocated node. Open should fall back. */
    uint8_t byte = 0;
    uint64_t bm0_off = STM_BOOTSTRAP_OFFSET +
                       (uint64_t)STM_BOOTSTRAP_BITMAP_SLOT_A * STM_UB_SIZE;
    STM_ASSERT_OK(stm_bdev_read(d, bm0_off, &byte, 1));
    byte ^= 0x80;
    STM_ASSERT_OK(stm_bdev_write(d, bm0_off, &byte, 1));
    STM_ASSERT_OK(stm_bdev_fsync(d));
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));

    /* Fallback landed on slot-1 bitmap → gen=1 state, 1 node allocated. */
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.bitmap_gen,      1u);
    STM_ASSERT_EQ(st.allocated_nodes, 1u);

    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_device_too_small_rejected) {
    make_tmp("tiny");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    /* 1 MiB device: too small for labels + bootstrap. */
    STM_ASSERT_OK(stm_bdev_resize(d, 1u * 1024u * 1024u));

    uint64_t pool_uuid[2]   = { 1, 2 };
    uint64_t device_uuid[2] = { 3, 4 };
    stm_bootstrap *a = NULL;
    stm_status s = stm_bootstrap_create(d, pool_uuid, device_uuid,
                                     TEST_BOOTSTRAP_BYTES, &a);
    STM_ASSERT(s != STM_OK);
    STM_ASSERT(a == NULL);

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_widened_bitmap_large_pool) {
    /* 9.6-impl-1a: the 14-block bitmap region carries a pool whose node
     * count (39992) exceeds what a single 4 KiB bitmap block (32768
     * bits) could index. Create → reserve → commit → remount must all
     * work, exercising the multi-block bitmap region end to end —
     * including a node whose bitmap bit lives past the first 4 KiB. */
    make_tmp("big");
    stm_bdev *d = open_device_sized(TEST_BIG_DEVICE_BYTES);
    stm_bootstrap *a = make_alloc_sized(d, TEST_BIG_BOOTSTRAP_BYTES);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.total_nodes, TEST_BIG_EXPECTED_NODES);
    /* The whole point: more nodes than one 4 KiB bitmap block (32768
     * bits) could index. */
    STM_ASSERT(st.total_nodes > TEST_ONE_BITMAP_BLOCK_BITS);

    /* Reserve a 35000-node run, then one more node. Node index 35000's
     * bitmap bit sits at byte 4375 — the SECOND 4 KiB block of the
     * region, beyond what the old single-block bitmap could track. */
    uint64_t p_run = 0, p_hi = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, 35000u * TEST_NODE_BLOCKS, 0, &p_run));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p_hi));

    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.allocated_nodes, 35001u);

    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));
    stm_bootstrap_close(a);
    stm_bdev_close(d);

    /* Remount: the 14-block bitmap region round-trips, high bit included. */
    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.total_nodes,     TEST_BIG_EXPECTED_NODES);
    STM_ASSERT_EQ(st.allocated_nodes, 35001u);
    STM_ASSERT_EQ(st.bitmap_gen,      1u);
    bool is_alloc = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, p_run, &is_alloc));
    STM_ASSERT_TRUE(is_alloc);                       /* node 0 — first block */
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, p_hi, &is_alloc));
    STM_ASSERT_TRUE(is_alloc);                       /* node 35000 — 2nd block */

    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_exceeds_max_nodes_rejected) {
    /* 9.6-impl-1a: a bootstrap pool whose node count exceeds
     * STM_BOOTSTRAP_MAX_NODES is refused with STM_ENOTSUPPORTED — the
     * single-region bitmap can index at most one slot's worth of bits.
     * The device is sized just over the requested pool so the size
     * check passes and the node-count check is the one that fires.
     * create() fails inside compute_bootstrap_size — no I/O. */
    make_tmp("huge");
    stm_bdev *d = open_device_sized(TEST_HUGE_DEVICE_BYTES);

    uint64_t pool_uuid[2]   = { 5, 6 };
    uint64_t device_uuid[2] = { 7, 8 };
    stm_bootstrap *a = NULL;
    STM_ASSERT_ERR(stm_bootstrap_create(d, pool_uuid, device_uuid,
                                     TEST_HUGE_BOOTSTRAP_BYTES, &a),
                   STM_ENOTSUPPORTED);
    STM_ASSERT(a == NULL);

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_bitmap_corruption_late_block_rejects) {
    /* R149 P3-3: the bitmap csum (compute_bitmap_csum) spans all
     * STM_BOOTSTRAP_BITMAP_BLOCKS (14) blocks of a slot region. Flipping
     * a byte in the LAST block of each region — not just the first —
     * must still be caught, pinning full-region csum coverage. */
    make_tmp("bm_late");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));   /* bitmap slot → 1 */
    stm_bootstrap_close(a);

    /* Flip the final byte of each 14-block bitmap region (slot A region
     * is blocks 2..15, slot B region 16..29). */
    uint64_t slot_block[2] = {
        STM_BOOTSTRAP_BITMAP_SLOT_A, STM_BOOTSTRAP_BITMAP_SLOT_B,
    };
    for (int i = 0; i < 2; i++) {
        uint8_t byte = 0;
        uint64_t off = STM_BOOTSTRAP_OFFSET
            + slot_block[i] * STM_UB_SIZE
            + (uint64_t)STM_BOOTSTRAP_BITMAP_BLOCKS * STM_UB_SIZE - 1u;
        STM_ASSERT_OK(stm_bdev_read(d, off, &byte, 1));
        byte ^= 0x80;
        STM_ASSERT_OK(stm_bdev_write(d, off, &byte, 1));
    }
    STM_ASSERT_OK(stm_bdev_fsync(d));
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_ERR(stm_bootstrap_open(d, &a2), STM_ECORRUPT);

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* ========================================================================= */
/* CF-4 B: the commit-defer window + the R7a torn-staged-pair fallback       */
/* (docs/cf-4-design.md section 4).                                          */
/* ========================================================================= */

/* Device byte offset of an in-pool block (mirrors pool.c's private
 * helper via the public layout constants). */
static uint64_t bs_block_off(uint64_t pool_block)
{
    return STM_BOOTSTRAP_OFFSET + pool_block * (uint64_t)STM_UB_SIZE;
}

/* The defer window collapses N recorded commits into ONE staged COW:
 * begin -> commit(record) x2 -> stage (writes, no promote) -> finalize
 * (promote). Durability proven by reopen. */
STM_TEST(bootstrap_cf4b_defer_single_cow) {
    make_tmp("defer");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));

    stm_bootstrap_commit_defer_begin(a, 5);
    /* Two recorded commits (the multi-component shape). */
    STM_ASSERT_OK(stm_bootstrap_commit(a, 5));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 5));

    /* Nothing promoted yet: gen unchanged, slots unchanged. */
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 0u);
    STM_ASSERT_EQ(st.header_slot_live, 0u);

    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    /* Stage wrote but did not promote. */
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 0u);

    stm_bootstrap_commit_defer_finalize(a);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 1u);          /* exactly ONE COW */
    STM_ASSERT_EQ(st.header_slot_live, 1u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);

    /* Reopen: both reserves durable at gen 1. */
    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 1u);
    bool alloc1 = false, alloc2 = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, p1, &alloc1));
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, p2, &alloc2));
    STM_ASSERT_TRUE(alloc1);
    STM_ASSERT_TRUE(alloc2);
    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Cancel drops the window WITHOUT promotion; the dirty taint survives,
 * so a subsequent plain commit re-COWs into the same non-live pair and
 * everything persists (the failed-commit retry semantics). */
STM_TEST(bootstrap_cf4b_defer_cancel_then_retry) {
    make_tmp("cancel");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));

    stm_bootstrap_commit_defer_begin(a, 7);
    STM_ASSERT_OK(stm_bootstrap_commit(a, 7));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    /* Simulated later-step failure: cancel without finalize. */
    stm_bootstrap_commit_defer_cancel(a);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 0u);           /* no promote */

    /* The retry (plain path) must still persist the reserve. */
    STM_ASSERT_OK(stm_bootstrap_commit(a, 7));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 1u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));
    bool alloc1 = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, p1, &alloc1));
    STM_ASSERT_TRUE(alloc1);
    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Contract defense: a plain stm_bootstrap_commit inside an armed bdev
 * barrier-defer window (without the bootstrap defer) would promote an
 * UNDURABLE COW -- it must refuse with STM_EINVAL. */
STM_TEST(bootstrap_cf4b_plain_commit_inside_bdev_window_refused) {
    make_tmp("window_guard");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p1 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));

    stm_bdev_barrier_defer_begin(d);
    STM_ASSERT_ERR(stm_bootstrap_commit(a, 3), STM_EINVAL);
    stm_bdev_barrier_defer_cancel(d);

    /* Outside the window it works. */
    STM_ASSERT_OK(stm_bootstrap_commit(a, 3));

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The R7a fallback under the CF-4 B crash matrix (design section 5.2):
 * a crash can leave the STAGED (non-live) pair torn in any combination
 * -- open must fall back to the durable live pair. Simulate each torn
 * outcome by scribbling the non-live slots directly. */
STM_TEST(bootstrap_cf4b_torn_staged_pair_falls_back) {
    make_tmp("torn");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    /* Two dirty commits: live pair = slot 0 pair at gen 2 (the second
     * commit flipped back), non-live = slot 1 pair at gen 1. */
    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p2));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 2));
    stm_bootstrap_stats live;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &live));
    STM_ASSERT_EQ(live.header_slot_live, 0u);
    STM_ASSERT_EQ(live.bitmap_gen, 2u);
    stm_bootstrap_close(a);

    uint8_t junk[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof junk; i++) junk[i] = (uint8_t)(0xA5u ^ i);

    /* Case 1: torn staged HEADER (slot B = block 1). */
    STM_ASSERT_OK(stm_bdev_write(d, bs_block_off(STM_BOOTSTRAP_HDR_SLOT_B),
                                   junk, sizeof junk));
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 2u);           /* live pair mounted */
    stm_bootstrap_close(a2);

    /* Case 2: valid-looking staged header, torn staged BITMAP. Rebuild
     * a real gen-3 state in the non-live pair via a dirty commit, then
     * scribble ONLY its bitmap region -- open must reject the higher-
     * gen header on h_bitmap_csum mismatch and fall back. */
    stm_bootstrap *a3 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a3));
    uint64_t p3 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a3, TEST_NODE_BLOCKS, 0, &p3));
    STM_ASSERT_OK(stm_bootstrap_commit(a3, 3)); /* live now slot 1, gen 3 */
    STM_ASSERT_OK(stm_bootstrap_stats_get(a3, &st));
    STM_ASSERT_EQ(st.header_slot_live, 1u);
    STM_ASSERT_EQ(st.bitmap_gen, 3u);
    stm_bootstrap_close(a3);
    /* Scribble the slot-B BITMAP region the gen-3 header points at. */
    for (uint32_t b = 0; b < STM_BOOTSTRAP_BITMAP_BLOCKS; b++) {
        STM_ASSERT_OK(stm_bdev_write(d,
            bs_block_off(STM_BOOTSTRAP_BITMAP_SLOT_B + b), junk, sizeof junk));
    }
    stm_bootstrap *a4 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a4));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a4, &st));
    /* Fell back to the gen-2 pair (slot A). */
    STM_ASSERT_EQ(st.bitmap_gen, 2u);
    STM_ASSERT_EQ(st.header_slot_live, 0u);
    bool alloc1 = false, alloc2 = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a4, p1, &alloc1));
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a4, p2, &alloc2));
    STM_ASSERT_TRUE(alloc1);
    STM_ASSERT_TRUE(alloc2);
    stm_bootstrap_close(a4);

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A full reserve reuses the PENDING nodes no durable uberblock can name:
 * entries freed below the armed commit's target generation. An entry freed
 * at the target is still named by the authoritative state and stays
 * PENDING, and before any commit is armed nothing is reused early. The
 * staged COW persists the reuse. */
STM_TEST(bootstrap_full_reserve_reuses_settled_pending) {
    make_tmp("settled");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p[TEST_EXPECTED_NODES];
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[0], TEST_NODE_BLOCKS, 3));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[1], TEST_NODE_BLOCKS, 3));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[2], TEST_NODE_BLOCKS, 5));

    uint64_t q = 0;
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q),
                   STM_ENOSPC);

    stm_bootstrap_commit_defer_begin(a, 5);
    uint64_t q1 = 0, q2 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q1));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q2));
    STM_ASSERT_TRUE((q1 == p[0] && q2 == p[1]) || (q1 == p[1] && q2 == p[0]));
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q),
                   STM_ENOSPC);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 1u);
    STM_ASSERT_EQ(st.free_nodes, 0u);

    STM_ASSERT_OK(stm_bootstrap_commit(a, 5));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    stm_bootstrap_commit_defer_finalize(a);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 1u);
    STM_ASSERT_EQ(st.free_nodes, 0u);
    stm_bootstrap_close(a);
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));
    for (uint32_t i = 0; i < 3; i++) {
        bool alloc = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, p[i], &alloc));
        STM_ASSERT_TRUE(alloc);
    }
    STM_ASSERT_OK(stm_bootstrap_stats_get(a2, &st));
    STM_ASSERT_EQ(st.free_nodes, 0u);
    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

static uint64_t test_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* The reserve's wait for pinned readers (pool.c BOOT_REUSE_WAIT_NS). */
#define TEST_REUSE_WAIT_NS 50000000ull

/* A descent pinned in EBR before the free may still read the node's paddr
 * from disk. A full reserve waits for it, then takes the node anyway: the
 * descent that reads the rewritten node fails its Merkle gate and goes
 * again from the current root. A request that the held nodes could not
 * satisfy fails at once instead of waiting. */
STM_TEST(bootstrap_early_reuse_takes_a_held_node_after_the_wait) {
    make_tmp("pinned");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *reader = stm_ebr_register();
    STM_ASSERT_TRUE(reader != NULL);

    uint64_t p[TEST_EXPECTED_NODES];
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    stm_ebr_enter(reader);
    STM_ASSERT_OK(stm_bootstrap_free(a, p[0], TEST_NODE_BLOCKS, 3));
    stm_bootstrap_commit_defer_begin(a, 5);

    /* One held node cannot make a two-node run: no wait, no reuse. */
    uint64_t q = 0;
    uint64_t t0 = test_now_ns();
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, 2u * TEST_NODE_BLOCKS, 0, &q),
                   STM_ENOSPC);
    uint64_t short_ns = test_now_ns() - t0;
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_TRUE(short_ns < TEST_REUSE_WAIT_NS / 2u);
    STM_ASSERT_EQ(st.pending_nodes, 1u);
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 0u);

    /* One node: waited for, then taken while the reader still pins. */
    t0 = test_now_ns();
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    uint64_t waited_ns = test_now_ns() - t0;
    STM_ASSERT_EQ(q, p[0]);
    STM_ASSERT_TRUE(waited_ns >= TEST_REUSE_WAIT_NS);
    STM_ASSERT_TRUE(waited_ns < 10u * TEST_REUSE_WAIT_NS);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 0u);
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 1u);
    STM_ASSERT_EQ(st.early_forced_nodes, 1u);

    stm_ebr_exit(reader);
    stm_ebr_thread_free(reader);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A reader pinned for a moment is waited out: the full reserve advances
 * EBR and naps until the reader leaves, rather than taking the node from
 * under it. The reader leaves as soon as the reserve's first advance
 * moves the epoch, so it is gone long before the deadline. */
typedef struct {
    atomic_int pinned;
    atomic_int leaving;
} short_reader;

static void *short_reader_thread(void *arg)
{
    short_reader *r = arg;
    stm_ebr_thread *t = stm_ebr_register();
    if (!t) { atomic_store(&r->pinned, -1); return NULL; }
    stm_ebr_enter(t);
    uint64_t entered = stm_ebr_current_epoch();
    atomic_store(&r->pinned, 1);
    for (int i = 0; i < 1000000 && stm_ebr_current_epoch() == entered; i++)
        usleep(10);
    atomic_store(&r->leaving, 1);
    stm_ebr_exit(t);
    stm_ebr_thread_free(t);
    return NULL;
}

STM_TEST(bootstrap_early_reuse_waits_out_a_short_reader) {
    make_tmp("shortreader");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    STM_ASSERT_OK(stm_ebr_init());

    uint64_t p[TEST_EXPECTED_NODES];
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    short_reader r;
    atomic_init(&r.pinned, 0);
    atomic_init(&r.leaving, 0);
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, short_reader_thread, &r), 0);
    for (int i = 0; i < 5000 && atomic_load(&r.pinned) == 0; i++) usleep(1000);
    int pinned = atomic_load(&r.pinned);
    STM_ASSERT_OK(stm_bootstrap_free(a, p[0], TEST_NODE_BLOCKS, 3));
    stm_bootstrap_commit_defer_begin(a, 5);

    uint64_t q = 0;
    stm_status rs = stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q);
    bool left_first = atomic_load(&r.leaving) != 0;
    pthread_join(th, NULL);
    STM_ASSERT_EQ(pinned, 1);
    STM_ASSERT_OK(rs);
    STM_ASSERT_EQ(q, p[0]);
    STM_ASSERT_TRUE(left_first);
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 0u);
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 1u);
    STM_ASSERT_EQ(st.early_forced_nodes, 0u);

    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Two held nodes that are not adjacent cannot make a two-node run, though
 * there are two of them: the reserve fails at once rather than waiting
 * out the deadline and taking them from under the reader for nothing. */
STM_TEST(bootstrap_early_reuse_skips_the_wait_when_no_run_can_form) {
    make_tmp("norun");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    STM_ASSERT_OK(stm_ebr_init());
    stm_ebr_thread *reader = stm_ebr_register();
    STM_ASSERT_TRUE(reader != NULL);

    uint64_t p[TEST_EXPECTED_NODES];
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    /* p[1], still allocated, sits between the two nodes freed below. */
    STM_ASSERT_TRUE(p[0] < p[1] && p[1] < p[2] && p[1] - p[0] == p[2] - p[1]);
    stm_ebr_enter(reader);
    STM_ASSERT_OK(stm_bootstrap_free(a, p[0], TEST_NODE_BLOCKS, 3));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[2], TEST_NODE_BLOCKS, 3));
    stm_bootstrap_commit_defer_begin(a, 5);

    uint64_t q = 0;
    uint64_t t0 = test_now_ns();
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, 2u * TEST_NODE_BLOCKS, 0, &q),
                   STM_ENOSPC);
    uint64_t ns = test_now_ns() - t0;
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_TRUE(ns < TEST_REUSE_WAIT_NS / 2u);
    STM_ASSERT_EQ(st.pending_nodes, 2u);
    STM_ASSERT_EQ(st.early_forced_nodes, 0u);

    /* Control: one node is a run, so the same pool waits and takes it. */
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_TRUE(q == p[0] || q == p[2]);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_TRUE(st.early_forced_nodes >= 1u);

    stm_ebr_exit(reader);
    stm_ebr_thread_free(reader);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A window cancelled after an early reuse keeps the in-RAM reuse and the
 * dirty taint, so the next commit's COW makes the cleared bits durable. */
STM_TEST(bootstrap_cancel_after_early_reuse_persists_on_next_commit) {
    make_tmp("cancelreuse");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p[TEST_EXPECTED_NODES];
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[0], TEST_NODE_BLOCKS, 3));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[1], TEST_NODE_BLOCKS, 3));

    stm_bootstrap_commit_defer_begin(a, 5);
    uint64_t q = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_TRUE(q == p[0] || q == p[1]);
    uint64_t unused = (q == p[0]) ? p[1] : p[0];
    stm_bootstrap_commit_defer_cancel(a);

    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 0u);
    STM_ASSERT_EQ(st.free_nodes, 1u);
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 2u);

    STM_ASSERT_OK(stm_bootstrap_commit(a, 7));
    stm_bootstrap_close(a);
    stm_bdev_close(d);

    d = reopen_device();
    stm_bootstrap *a2 = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a2));
    bool alloc = true;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, unused, &alloc));
    STM_ASSERT_TRUE(!alloc);
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a2, q, &alloc));
    STM_ASSERT_TRUE(alloc);
    stm_bootstrap_close(a2);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The pool refuses the part of the free_gen contract it can see: a stamp
 * below the armed target would be reused before that commit's uberblock
 * lands, while the authoritative one may still name the node. */
STM_TEST(bootstrap_free_below_armed_target_refused) {
    make_tmp("freebelow");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p0 = 0, p1 = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p0));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p1));
    stm_bootstrap_commit_defer_begin(a, 5);
    STM_ASSERT_ERR(stm_bootstrap_free(a, p0, TEST_NODE_BLOCKS, 3), STM_EINVAL);
    STM_ASSERT_OK(stm_bootstrap_free(a, p1, TEST_NODE_BLOCKS, 5));
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 1u);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Between _stage and _finalize the staged bitmap replaces the live one
 * wholesale, so a reserve there is refused rather than lost. An oversized
 * request fails before it can take anything back early. */
STM_TEST(bootstrap_reserve_refused_while_staged_and_oversized) {
    make_tmp("staged");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p[TEST_EXPECTED_NODES];
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[0], TEST_NODE_BLOCKS, 3));
    stm_bootstrap_commit_defer_begin(a, 5);

    uint64_t q = 0;
    STM_ASSERT_ERR(stm_bootstrap_reserve(a,
                       (uint32_t)(TEST_EXPECTED_NODES + 1u) * TEST_NODE_BLOCKS,
                       0, &q), STM_ENOSPC);
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 1u);
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 0u);

    STM_ASSERT_OK(stm_bootstrap_commit(a, 5));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q),
                   STM_EBUSY);
    stm_bootstrap_commit_defer_finalize(a);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 0u);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_EQ(q, p[0]);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Round 2 F5: a free made before the pass is a pending entry. _end keeps
 * its node allocated and frees the unmarked orphan beside it; a reserve
 * pinned at the freed node gets another, and the commit that releases the
 * entry frees the node without touching that reserve. Swept, the freed
 * node went to the reserve and the releasing commit cleared it under it.
 * Control, one variable away: not freed, the same unmarked node is an
 * orphan, swept, and the pinned reserve takes it. */
STM_TEST(bootstrap_reconcile_keeps_a_pending_free) {
    for (int pend = 0; pend < 2; pend++) {
        make_tmp("recon_pend");
        stm_bdev *d = open_fresh_device();
        stm_bootstrap *a = make_fresh_alloc(d);
        uint64_t live = 0, orphan = 0, gone = 0;
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &live));
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &orphan));
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &gone));
        STM_ASSERT_OK(stm_bootstrap_commit(a, 1));
        if (pend)
            STM_ASSERT_OK(stm_bootstrap_free(a, gone, TEST_NODE_BLOCKS, 2));
        STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
        STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, live, TEST_NODE_BLOCKS));
        uint64_t freed = 0;
        STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
        STM_ASSERT_EQ(freed, pend ? 1u : 2u);
        stm_bootstrap_stats st;
        STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
        STM_ASSERT_EQ(st.pending_nodes, pend ? 1u : 0u);
        STM_ASSERT_EQ(st.allocated_nodes, pend ? 2u : 1u);
        uint64_t q = 0;
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, gone, &q));
        STM_ASSERT_EQ(q == gone, pend == 0);
        STM_ASSERT_OK(stm_bootstrap_commit(a, 3));
        bool al = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(a, q, &al));
        STM_ASSERT(al);
        STM_ASSERT_OK(stm_bootstrap_is_allocated(a, gone, &al));
        STM_ASSERT_EQ(al, pend == 0);
        STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
        STM_ASSERT_EQ(st.pending_nodes, 0u);
        STM_ASSERT_EQ(st.allocated_nodes, 2u);
        stm_bootstrap_close(a);
        stm_bdev_close(d);
        unlink(g_tmp_path);
    }
}

/* A handle kept over a session holds frees, and a tree the mount found names one
 * of the nodes: its mark takes that free back, and that one alone. */
STM_TEST(bootstrap_reconcile_takes_back_the_free_of_what_it_marks) {
    make_tmp("markfree");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[3], freed = 9;
    for (int i = 0; i < 3; i++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 1));
    }
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, p[1], TEST_NODE_BLOCKS));
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
    STM_ASSERT_EQ(freed, 0u);
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 2u);
    STM_ASSERT_OK(stm_bootstrap_commit(a, 2));
    for (int i = 0; i < 3; i++) {
        bool al = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(a, p[i], &al));
        STM_ASSERT_EQ(al, i == 1);
    }
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A free taken back: the commits that would have released its range leave it
 * allocated, and it can be freed again. Only the entry of that very range goes:
 * one of another length at the same place, and one beside it, stay. */
STM_TEST(bootstrap_unfree_takes_back_one_free) {
    make_tmp("unfree");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[3];
    for (int i = 0; i < 3; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, STM_BOOTSTRAP_UNIT_BLOCKS, 0, &p[i]));
    for (int i = 0; i < 3; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], STM_BOOTSTRAP_UNIT_BLOCKS, 1));
    const uint64_t unit = STM_BOOTSTRAP_UNIT_BLOCKS / TEST_NODE_BLOCKS;
    stm_bootstrap_stats st;
    stm_bootstrap_unfree(a, p[1], TEST_NODE_BLOCKS);
    stm_bootstrap_unfree(a, p[1] + TEST_NODE_BLOCKS, STM_BOOTSTRAP_UNIT_BLOCKS);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 3u * unit);
    stm_bootstrap_unfree(a, p[1], STM_BOOTSTRAP_UNIT_BLOCKS);
    stm_bootstrap_unfree(a, p[1], STM_BOOTSTRAP_UNIT_BLOCKS);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 2u * unit);
    STM_ASSERT_EQ(st.allocated_nodes, 3u * unit);
    STM_ASSERT_OK(stm_bootstrap_commit(a, 2));
    for (int i = 0; i < 3; i++) {
        bool al = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(a, p[i], &al));
        STM_ASSERT_EQ(al, i == 1);
    }
    STM_ASSERT_OK(stm_bootstrap_free(a, p[1], STM_BOOTSTRAP_UNIT_BLOCKS, 2));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 3));
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.pending_nodes, 0u);
    STM_ASSERT_EQ(st.allocated_nodes, 0u);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* ---- A commit's available view, group placement and floor (OPEN-BUGS (bn)). ---- */

static uint64_t node_of(uint64_t paddr, uint64_t base)
{
    return (paddr - base) / TEST_NODE_BLOCKS;
}

static void commit_window(stm_bootstrap *a, uint64_t gen)
{
    stm_bootstrap_commit_defer_begin(a, gen);
    STM_ASSERT_OK(stm_bootstrap_commit(a, gen));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    stm_bootstrap_commit_defer_finalize(a);
}

/* A store's copy a mount loads counts as held as one a window reserved does:
 * once, while it is allocated whole, and until it is freed. */
STM_TEST(bootstrap_a_loaded_unit_is_held) {
    make_tmp("bn_loaded");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t u[2] = {0}, one = 0, n = 9, al = 9;
    stm_bootstrap_commit_defer_begin(a, 1);
    for (size_t i = 0; i < 2u; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, STM_BOOTSTRAP_UNIT_BLOCKS, 0, &u[i]));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &one));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    stm_bootstrap_commit_defer_finalize(a);
    stm_bootstrap_held_units(a, &n, &al);
    STM_ASSERT_TRUE(n == 2u && al == 2u);
    stm_bootstrap_hold_unit(a, u[0]);           /* counted already */
    stm_bootstrap_held_units(a, &n, &al);
    STM_ASSERT_EQ(n, 2u);
    stm_bootstrap_close(a);

    STM_ASSERT_OK(stm_bootstrap_open(d, &a));
    stm_bootstrap_held_units(a, &n, &al);
    STM_ASSERT_EQ(n, 0u);
    for (size_t i = 0; i < 4u; i++) stm_bootstrap_hold_unit(a, u[i & 1u]);
    stm_bootstrap_hold_unit(a, one);            /* seven of its eight are free */
    stm_bootstrap_hold_unit(a, u[1] + 64u * STM_BOOTSTRAP_UNIT_BLOCKS);
    stm_bootstrap_held_units(a, &n, &al);
    STM_ASSERT_TRUE(n == 2u && al == 2u);
    STM_ASSERT_OK(stm_bootstrap_free(a, u[0], STM_BOOTSTRAP_UNIT_BLOCKS, 2));
    stm_bootstrap_held_units(a, &n, &al);
    STM_ASSERT_EQ(n, 1u);

    /* The mount's sweep frees the other: nobody names it. */
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
    STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, one, TEST_NODE_BLOCKS));
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
    STM_ASSERT_EQ(freed, 8u);
    stm_bootstrap_held_units(a, &n, &al);
    STM_ASSERT_EQ(n, 0u);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Nodes the last commit freed in groups not whole, no other there clear: a
 * commit leaves them alone and breaks a whole group; one that fills takes them
 * all first, and breaks one only then. */
static void window_fill_leg(bool fill)
{
    make_tmp(fill ? "bn_fill" : "bn_no_fill");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[16];
    for (uint32_t i = 0; i < 16; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    const uint32_t freed[] = { 2u, 5u, 9u };
    commit_window(a, 1);
    for (size_t i = 0; i < 3u; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[freed[i]], TEST_NODE_BLOCKS, 1));

    uint64_t n0 = 0, g0 = 0, n = 0, g = 0, h = 99, q = 0;
    stm_bootstrap_commit_fill(a);               /* no window: nothing */
    stm_bootstrap_commit_defer_begin(a, 2);
    if (fill) stm_bootstrap_commit_fill(a);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 2, &n0, &g0, &h));
    const uint64_t tail = (uint64_t)TEST_EXPECTED_NODES % 8u;
    STM_ASSERT_EQ(h, tail);
    STM_ASSERT_EQ(n0 - 8u * g0, tail + 3u);
    unsigned got = 0;
    for (uint64_t i = 0; i < tail + 3u; i++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
        for (size_t k = 0; k < 3u; k++)
            if (q == p[freed[k]]) got |= 1u << k;
        STM_ASSERT_OK(stm_bootstrap_avail(a, 2, &n, &g, &h));
        STM_ASSERT_EQ(n, n0 - 1u - i);
        STM_ASSERT_EQ(g, fill || i < tail ? g0 : g0 - 1u);
    }
    STM_ASSERT_EQ(got, fill ? 7u : 0u);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_OK(stm_bootstrap_avail(a, 2, &n, &g, &h));
    STM_ASSERT_EQ(g, g0 - 1u);

    /* It is one window's: the next one leaves such a node alone again. */
    stm_bootstrap_commit_defer_cancel(a);
    STM_ASSERT_OK(stm_bootstrap_free(a, p[12], TEST_NODE_BLOCKS, 2));
    stm_bootstrap_commit_defer_begin(a, 3);
    for (uint64_t i = 0; i < 16u; i++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
        STM_ASSERT_TRUE(q != p[12]);
    }
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_window_fill_takes_the_last_commits_frees_first) {
    window_fill_leg(false);
    window_fill_leg(true);
}

/* Inside a commit a one-node reserve fills a group already in use before it
 * breaks a whole one: with the roving cursor at a whole group, the node
 * freed in group 0 is taken, and the whole-group count does not move. */
STM_TEST(bootstrap_window_single_fills_a_used_group_first) {
    make_tmp("bn_single");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[16];
    for (uint32_t i = 0; i < 16; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    uint64_t base = p[0];
    STM_ASSERT_OK(stm_bootstrap_free(a, p[2], TEST_NODE_BLOCKS, 1));
    commit_window(a, 2);                      /* sweeps node 2 to free */

    stm_bootstrap_commit_defer_begin(a, 3);
    uint64_t n0 = 0, g0 = 0, n1 = 0, g1 = 0, h = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n0, &g0, &h));
    STM_ASSERT_EQ(h, 1u);                     /* node 2, in group 0 */
    STM_ASSERT_EQ(n0, (uint64_t)TEST_EXPECTED_NODES - 15u);
    STM_ASSERT_EQ(g0, (uint64_t)TEST_EXPECTED_NODES / 8u - 2u);
    uint64_t q = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_EQ(node_of(q, base), 2u);      /* not node 16, the cursor's */
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n1, &g1, &h));
    STM_ASSERT_EQ(h, 0u);
    STM_ASSERT_EQ(n1, n0 - 1u);
    STM_ASSERT_EQ(g1, g0);
    /* No used group has room now: the next breaks exactly one group. */
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_EQ(node_of(q, base), 16u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n1, &g1, &h));
    STM_ASSERT_EQ(g1, g0 - 1u);
    STM_ASSERT_EQ(h, 7u);                     /* the rest of group 2 */
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A short last group (an area of 123 nodes: fifteen groups and three
 * nodes) holds no unit, so it never counts as whole, and a one-node reserve
 * fills it before it breaks a whole group; a unit never lands in it. The
 * counts kept through the window equal a rebuild after it. */
STM_TEST(bootstrap_window_short_last_group) {
    make_tmp("bn_short");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_alloc_sized(d, TEST_BOOTSTRAP_BYTES +
                                           3u * TEST_NODE_BLOCKS * 4096u);
    STM_ASSERT_TRUE(a != NULL);
    if (!a) return;
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.total_nodes, 123u);
    STM_ASSERT_EQ(stm_bootstrap_total_nodes(a), 123u);

    stm_bootstrap_commit_defer_begin(a, 1);
    uint64_t n = 0, g = 0, q = 0, base = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 1, &n, &g, NULL));
    STM_ASSERT_EQ(n, 123u);
    STM_ASSERT_EQ(g, 15u);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    base = q - 120u * TEST_NODE_BLOCKS;       /* the short group's first node */
    for (uint64_t k = 1; k < 3u; k++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
        STM_ASSERT_EQ(node_of(q, base), 120u + k);
    }
    STM_ASSERT_OK(stm_bootstrap_avail(a, 1, &n, &g, NULL));
    STM_ASSERT_EQ(n, 120u);
    STM_ASSERT_EQ(g, 15u);                  /* the short group took all three */
    /* A unit would break a whole group: refused at a floor of 15 groups,
     * with nothing changed; placed at 14. */
    stm_bootstrap_commit_set_floor(a, 0, 15);
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &q), STM_ENOSPC);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 1, &n, &g, NULL));
    STM_ASSERT_EQ(n, 120u);
    STM_ASSERT_EQ(g, 15u);
    stm_bootstrap_commit_set_floor(a, 0, 14);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &q));
    STM_ASSERT_EQ(node_of(q, base), 0u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 1, &n, &g, NULL));
    STM_ASSERT_EQ(n, 112u);
    STM_ASSERT_EQ(g, 14u);
    /* A single breaks group 1; the next, though its hint names group 8,
     * fills group 1 rather than break another. */
    stm_bootstrap_commit_set_floor(a, 0, 0);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_EQ(node_of(q, base), 8u);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS,
                                        base + 64u * TEST_NODE_BLOCKS, &q));
    STM_ASSERT_EQ(node_of(q, base), 9u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 1, &n, &g, NULL));
    STM_ASSERT_EQ(n, 110u);
    STM_ASSERT_EQ(g, 13u);
    /* A floor too large to add to the request refuses; it does not wrap. */
    stm_bootstrap_commit_set_floor(a, UINT64_MAX, 0);
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q), STM_ENOSPC);
    stm_bootstrap_commit_set_floor(a, 0, UINT64_MAX);
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q), STM_ENOSPC);
    stm_bootstrap_commit_defer_cancel(a);
    uint64_t n2 = 0, g2 = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 1, &n2, &g2, NULL));
    STM_ASSERT_EQ(n2, n);
    STM_ASSERT_EQ(g2, g);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* ---- What freeing a set gives the commit after the freeing one (OPEN-BUGS (ce)). ---- */

/* The freeing commit targets generation 2 and stamps its frees 2; the next
 * targets 3. Group 0 has node 2 PENDING from generation 1 (available to the
 * freeing commit) and the other seven in the set; group 1 is all in the
 * set, node 8 twice; group 2 has seven in the set and node 23 allocated;
 * group 4 is a unit PENDING from generation 1 with one node in the set; the
 * set also names a clear node, a paddr inside a node, one on another device
 * and one past the area. The credit counts each of the 22 allocated,
 * unpended nodes once -- exactly the nodes the next commit's view gains --
 * and only group 1: the view gains group 0 as well, but only if the
 * freeing commit leaves node 2, which it may take. Asking changes nothing. */
STM_TEST(bootstrap_free_credit_counts_what_the_next_commit_gains) {
    make_tmp("ce_credit");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[32], u = 0;
    for (uint32_t i = 0; i < 32; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u));
    uint64_t base = p[0];
    for (uint32_t i = 0; i < 32; i++) STM_ASSERT_EQ(node_of(p[i], base), i);
    STM_ASSERT_EQ(node_of(u, base), 32u);
    STM_ASSERT_OK(stm_bootstrap_free(a, p[2], TEST_NODE_BLOCKS, 1));
    STM_ASSERT_OK(stm_bootstrap_free(a, u, TEST_UNIT_BLOCKS, 1));

    uint64_t set[40];
    size_t n = 0;
    for (uint32_t i = 0; i < 23; i++) set[n++] = p[i];
    set[n++] = p[8];
    set[n++] = u + 3u * TEST_NODE_BLOCKS;
    set[n++] = base + 48u * TEST_NODE_BLOCKS;
    set[n++] = p[9] + 1u;
    set[n++] = stm_paddr_make(1, stm_paddr_offset(p[24]));
    set[n++] = base + (uint64_t)TEST_EXPECTED_NODES * TEST_NODE_BLOCKS;

    uint64_t n0 = 0, g0 = 0, h0 = 0, n1 = 0, g1 = 0, h1 = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n0, &g0, &h0));
    uint64_t cn = 0, cg = 0;
    STM_ASSERT_OK(stm_bootstrap_free_credit(a, set, n, &cn, &cg));
    STM_ASSERT_EQ(cn, 22u);
    STM_ASSERT_EQ(cg, 1u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n1, &g1, &h1));
    STM_ASSERT_EQ(n1, n0);
    STM_ASSERT_EQ(g1, g0);
    STM_ASSERT_EQ(h1, h0);

    uint64_t gn = 7, gg = 7;
    STM_ASSERT_OK(stm_bootstrap_freed_gain(a, 2, set, n, &gn, &gg));
    STM_ASSERT_EQ(gn, 0u);
    STM_ASSERT_EQ(gg, 0u);
    for (uint32_t i = 0; i < 23; i++)
        if (i != 2u)
            STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 2));
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n1, &g1, &h1));
    STM_ASSERT_EQ(n1 - n0, cn);
    STM_ASSERT_EQ(g1 - g0, cg + 1u);          /* group 0, node 2 kept */
    /* Freed, the set gave at generation 2 exactly what the credit said:
     * group 0's node 2 went PENDING at generation 1, so group 0 is not one
     * of them; at generation 1 the set gave node 2 and one node of the
     * unit, and no group. */
    STM_ASSERT_OK(stm_bootstrap_freed_gain(a, 2, set, n, &gn, &gg));
    STM_ASSERT_EQ(gn, cn);
    STM_ASSERT_EQ(gg, cg);
    STM_ASSERT_OK(stm_bootstrap_freed_gain(a, 1, set, n, &gn, &gg));
    STM_ASSERT_EQ(gn, 2u);
    STM_ASSERT_EQ(gg, 0u);
    STM_ASSERT_ERR(stm_bootstrap_freed_gain(a, 2, NULL, 1, &gn, &gg),
                   STM_EINVAL);
    /* Freed, the set gives nothing more. */
    STM_ASSERT_OK(stm_bootstrap_free_credit(a, set, n, &cn, &cg));
    STM_ASSERT_EQ(cn, 0u);
    STM_ASSERT_EQ(cg, 0u);

    STM_ASSERT_OK(stm_bootstrap_free_credit(a, NULL, 0, &cn, &cg));
    STM_ASSERT_EQ(cn, 0u);
    STM_ASSERT_ERR(stm_bootstrap_free_credit(NULL, set, n, &cn, &cg),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_bootstrap_free_credit(a, NULL, 1, &cn, &cg),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_bootstrap_free_credit(a, set, n, NULL, &cg),
                   STM_EINVAL);
    STM_ASSERT_ERR(stm_bootstrap_free_credit(a, set, n, &cn, NULL),
                   STM_EINVAL);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A short last group (123 nodes: fifteen groups and three) never counts as
 * a group the frees give, though every node of it is in the set; a whole
 * group of eight does. */
STM_TEST(bootstrap_free_credit_counts_no_short_group) {
    make_tmp("ce_credit_short");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_alloc_sized(d, TEST_BOOTSTRAP_BYTES +
                                           3u * TEST_NODE_BLOCKS * 4096u);
    STM_ASSERT_TRUE(a != NULL);
    if (!a) return;
    STM_ASSERT_EQ(stm_bootstrap_total_nodes(a), 123u);
    uint64_t base = UINT64_MAX, r = 0;
    for (uint32_t i = 0; i < 123; i++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &r));
        if (r < base) base = r;
    }
    uint64_t q[11];
    for (uint32_t i = 0; i < 3; i++) q[i] = base + (120u + i) * TEST_NODE_BLOCKS;
    for (uint32_t i = 3; i < 11; i++) q[i] = base + (i - 3u) * TEST_NODE_BLOCKS;
    uint64_t cn = 0, cg = 0;
    STM_ASSERT_OK(stm_bootstrap_free_credit(a, q, 3, &cn, &cg));
    STM_ASSERT_EQ(cn, 3u);
    STM_ASSERT_EQ(cg, 0u);
    STM_ASSERT_OK(stm_bootstrap_free_credit(a, q, 11, &cn, &cg));
    STM_ASSERT_EQ(cn, 11u);
    STM_ASSERT_EQ(cg, 1u);
    for (uint32_t i = 0; i < 11; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, q[i], TEST_NODE_BLOCKS, 5));
    STM_ASSERT_OK(stm_bootstrap_freed_gain(a, 5, q, 11, &cn, &cg));
    STM_ASSERT_EQ(cn, 11u);
    STM_ASSERT_EQ(cg, 1u);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Every node of the area reserved one by one, so p[i] is node i. */
static void reserve_every_node(stm_bootstrap *a, uint64_t *p)
{
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
}

/* OPEN-BUGS (bx): the commit's view counts a group whole when each of its
 * nodes is clear or held by a settled PENDING entry, and admission counts
 * eight singles to each whole group a single breaks. Groups 3 and 5 here
 * each have one clear node and seven PENDING: eight singles under a floor
 * of one group all land, in one group. (Taking the clear node of each
 * breaks both groups for two singles.) */
STM_TEST(bootstrap_window_singles_break_one_group_per_eight) {
    make_tmp("bx_single");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[TEST_EXPECTED_NODES];
    reserve_every_node(a, p);
    uint64_t base = p[0];
    STM_ASSERT_OK(stm_bootstrap_free(a, p[24], TEST_NODE_BLOCKS, 1));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[40], TEST_NODE_BLOCKS, 1));
    commit_window(a, 2);                      /* nodes 24 and 40 clear */
    for (uint32_t i = 1; i < 8u; i++) {
        STM_ASSERT_OK(stm_bootstrap_free(a, p[24 + i], TEST_NODE_BLOCKS, 2));
        STM_ASSERT_OK(stm_bootstrap_free(a, p[40 + i], TEST_NODE_BLOCKS, 2));
    }
    stm_bootstrap_commit_defer_begin(a, 3);
    uint64_t n = 0, g = 0, h = 0, q = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n, &g, &h));
    STM_ASSERT_EQ(n, 16u);
    STM_ASSERT_EQ(g, 2u);
    STM_ASSERT_EQ(h, 0u);                     /* whole groups hold no hole */
    stm_bootstrap_commit_set_floor(a, 8, 1);
    uint64_t group = UINT64_MAX;
    for (uint32_t i = 0; i < 8u; i++) {
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
        uint64_t gq = node_of(q, base) / 8u;
        if (group == UINT64_MAX) group = gq;
        STM_ASSERT_EQ(gq, group);
    }
    STM_ASSERT_TRUE(group == 3u || group == 5u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n, &g, NULL));
    STM_ASSERT_EQ(n, 8u);
    STM_ASSERT_EQ(g, 1u);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* OPEN-BUGS (bx): an eight-node reserve breaks at most one whole group.
 * Nodes 25..32 are clear and 24 and 33..39 PENDING, so groups 3 and 4 are
 * whole in the view and neither is clear in the bitmap: the run of clear
 * nodes would break both. Under a floor of one group the unit lands in
 * one group. */
STM_TEST(bootstrap_window_unit_breaks_one_group_past_pending) {
    make_tmp("bx_unit");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[TEST_EXPECTED_NODES];
    reserve_every_node(a, p);
    uint64_t base = p[0];
    for (uint32_t i = 25; i <= 32u; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 1));
    commit_window(a, 2);
    STM_ASSERT_OK(stm_bootstrap_free(a, p[24], TEST_NODE_BLOCKS, 2));
    for (uint32_t i = 33; i < 40u; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 2));
    stm_bootstrap_commit_defer_begin(a, 3);
    uint64_t n = 0, g = 0, h = 0, q = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n, &g, &h));
    STM_ASSERT_EQ(n, 16u);
    STM_ASSERT_EQ(g, 2u);
    STM_ASSERT_EQ(h, 0u);                     /* whole groups hold no hole */
    stm_bootstrap_commit_set_floor(a, 8, 1);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &q));
    uint64_t first = node_of(q, base);
    STM_ASSERT_TRUE(first == 24u || first == 32u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n, &g, NULL));
    STM_ASSERT_EQ(n, 8u);
    STM_ASSERT_EQ(g, 1u);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The units finalized commit windows reserved and still hold -- store
 * copies, each freed by the commit that next rewrites its store -- and
 * how many are aligned groups (a split run is not). A unit freed, in a
 * window or out of one, leaves the count; a window that writes none keeps
 * it; a cancelled window drops its own; a unit reserved outside a window
 * is not counted. */
STM_TEST(bootstrap_window_counts_the_units_it_holds) {
    make_tmp("bn_units");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[24], u[3], q = 0, units = 0, aligned = 0;
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 0u);
    for (uint32_t i = 0; i < 24u; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    uint64_t base = p[0];
    for (uint32_t i = 12; i < 20u; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 1));
    commit_window(a, 2);        /* 12..15 clear atop group 1, 16..19 below 2 */

    stm_bootstrap_commit_defer_begin(a, 3);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u[0]));
    STM_ASSERT_EQ(node_of(u[0], base), 12u);  /* the split run */
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u[1]));
    STM_ASSERT_EQ(node_of(u[1], base) % 8u, 0u);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u[2]));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_OK(stm_bootstrap_free(a, u[2], TEST_UNIT_BLOCKS, 3));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 3));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    stm_bootstrap_commit_defer_finalize(a);
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 2u);
    STM_ASSERT_EQ(aligned, 1u);

    /* The next window frees the last one's units and writes one. */
    stm_bootstrap_commit_defer_begin(a, 4);
    STM_ASSERT_OK(stm_bootstrap_free(a, u[0], TEST_UNIT_BLOCKS, 4));
    STM_ASSERT_OK(stm_bootstrap_free(a, u[1], TEST_UNIT_BLOCKS, 4));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u[0]));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 4));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    stm_bootstrap_commit_defer_finalize(a);
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 1u);
    STM_ASSERT_EQ(aligned, 1u);

    /* A window that writes no unit keeps the count, and so does a cancel
     * of the closed window (a commit's exit ladder ends with one); a
     * cancelled window drops the units it reserved. */
    commit_window(a, 5);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 1u);
    STM_ASSERT_EQ(aligned, 1u);
    stm_bootstrap_commit_defer_begin(a, 6);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u[1]));
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 1u);                 /* only the window's goes */
    STM_ASSERT_EQ(aligned, 1u);
    STM_ASSERT_OK(stm_bootstrap_free(a, u[0], TEST_UNIT_BLOCKS, 6));
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 0u);

    /* A unit reserved outside a window is not counted; one freed outside
     * a window leaves the count. */
    stm_bootstrap_commit_defer_begin(a, 6);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u[1]));
    STM_ASSERT_OK(stm_bootstrap_commit(a, 6));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    stm_bootstrap_commit_defer_finalize(a);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u[2]));
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 1u);
    STM_ASSERT_OK(stm_bootstrap_free(a, u[1], TEST_UNIT_BLOCKS, 7));
    stm_bootstrap_held_units(a, &units, &aligned);
    STM_ASSERT_EQ(units, 0u);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bootstrap_window_free_adds_nothing_to_its_view) {
    make_tmp("bn_wfree");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[16];
    for (uint32_t i = 0; i < 16; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    uint64_t base = p[0];
    STM_ASSERT_OK(stm_bootstrap_free(a, p[4], TEST_NODE_BLOCKS, 1));
    stm_bootstrap_commit_defer_begin(a, 2);
    uint64_t n0 = 0, g0 = 0, n = 0, g = 0, h = 0, q = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 2, &n0, &g0, &h));
    STM_ASSERT_EQ(n0, (uint64_t)TEST_EXPECTED_NODES - 15u);   /* node 4 counts */
    STM_ASSERT_EQ(h, 0u);           /* but is no hole: still set in the bitmap */
    STM_ASSERT_OK(stm_bootstrap_free(a, p[3], TEST_NODE_BLOCKS, 2));
    STM_ASSERT_OK(stm_bootstrap_avail(a, 2, &n, &g, NULL));
    STM_ASSERT_EQ(n, n0);
    STM_ASSERT_EQ(g, g0);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_EQ(node_of(q, base), 16u);     /* not node 3, nor 4 */
    STM_ASSERT_OK(stm_bootstrap_avail(a, 2, &n, &g, NULL));
    STM_ASSERT_EQ(n, n0 - 1u);
    stm_bootstrap_commit_defer_cancel(a);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n, &g, NULL));
    STM_ASSERT_EQ(n, n0);                     /* -1 reserved, +1 node 3 */
    /* Asked for an older target than the last armed one, it answers for
     * the later: node 4 (freed at 1) counts, as it did in the window. */
    STM_ASSERT_OK(stm_bootstrap_avail(a, 1, &n, &g, NULL));
    STM_ASSERT_EQ(n, n0 - 1u);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Inside a commit an eight-node reserve takes an aligned whole group even
 * when an unaligned run starts nearer the cursor: nodes 12..19 would break
 * two groups, group 1 (nodes 8..15) breaks one. */
STM_TEST(bootstrap_window_unit_takes_an_aligned_group) {
    make_tmp("bn_unit");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[12];
    for (uint32_t i = 0; i < 12; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    uint64_t base = p[0];
    for (uint32_t i = 8; i < 12; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 1));
    commit_window(a, 2);                      /* nodes 8..11 free, cursor 12 */

    stm_bootstrap_commit_defer_begin(a, 3);
    uint64_t n0 = 0, g0 = 0, n1 = 0, g1 = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n0, &g0, NULL));
    uint64_t u = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u));
    STM_ASSERT_EQ(node_of(u, base), 8u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n1, &g1, NULL));
    STM_ASSERT_EQ(n1, n0 - 8u);
    STM_ASSERT_EQ(g1, g0 - 1u);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* An eight-node reserve that fits across two partly used groups takes them
 * and breaks no whole group: nodes 5..7 of group 0 and 8..12 of group 1,
 * not the whole group 2 at the cursor. */
STM_TEST(bootstrap_window_unit_fills_two_used_groups_first) {
    make_tmp("bn_split");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[16];
    for (uint32_t i = 0; i < 16; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    uint64_t base = p[0];
    for (uint32_t i = 5; i < 13; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 1));
    commit_window(a, 2);

    stm_bootstrap_commit_defer_begin(a, 3);
    uint64_t n0 = 0, g0 = 0, n1 = 0, g1 = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n0, &g0, NULL));
    uint64_t u = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &u));
    STM_ASSERT_EQ(node_of(u, base), 5u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n1, &g1, NULL));
    STM_ASSERT_EQ(n1, n0 - 8u);
    STM_ASSERT_EQ(g1, g0);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The floor: a reserve that would leave fewer available nodes, or whole
 * groups, than the floor refuses and changes nothing; the same reserve
 * succeeds with the floor lowered, and the window's end clears it. */
STM_TEST(bootstrap_window_floor_refuses_and_changes_nothing) {
    make_tmp("bn_floor");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t first = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &first));
    uint64_t base = first;
    commit_window(a, 2);

    stm_bootstrap_commit_defer_begin(a, 3);
    uint64_t n0 = 0, g0 = 0, n1 = 0, g1 = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n0, &g0, NULL));
    STM_ASSERT_EQ(n0, (uint64_t)TEST_EXPECTED_NODES - 1u);
    /* Nodes: room for exactly two more. */
    stm_bootstrap_commit_set_floor(a, n0 - 2u, 0);
    uint64_t q = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q),
                   STM_ENOSPC);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n1, &g1, NULL));
    STM_ASSERT_EQ(n1, n0 - 2u);
    bool alloc = true;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, base + 3u * TEST_NODE_BLOCKS,
                                             &alloc));
    STM_ASSERT_FALSE(alloc);
    /* Groups: group 0 has room (nodes 3..7), a unit would break a group. */
    stm_bootstrap_commit_set_floor(a, 0, g1);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_EQ(node_of(q, base), 3u);
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &q),
                   STM_ENOSPC);
    stm_bootstrap_commit_set_floor(a, 0, g1 - 1u);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &q));
    STM_ASSERT_EQ(node_of(q, base) % 8u, 0u);
    stm_bootstrap_commit_defer_cancel(a);

    /* Re-armed: the floor is gone. */
    stm_bootstrap_commit_defer_begin(a, 3);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &q));
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* What a commit may reserve counts the PENDING nodes freed below its
 * target and not the ones freed at it, and the in-window count follows
 * every reserve, early reuse included, down to zero. */
STM_TEST(bootstrap_avail_counts_pending_below_the_target) {
    make_tmp("bn_avail");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);
    uint64_t p[TEST_EXPECTED_NODES];
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    for (uint32_t i = 0; i < 8; i++)       /* group 0, freed at gen 3 */
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 3));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[8], TEST_NODE_BLOCKS, 5));

    uint64_t n = 0, g = 0;
    STM_ASSERT_OK(stm_bootstrap_avail(a, 3, &n, &g, NULL));
    STM_ASSERT_EQ(n, 0u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 5, &n, &g, NULL));
    STM_ASSERT_EQ(n, 8u);
    STM_ASSERT_EQ(g, 1u);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 6, &n, &g, NULL));
    STM_ASSERT_EQ(n, 9u);
    STM_ASSERT_EQ(g, 1u);

    stm_bootstrap_commit_defer_begin(a, 5);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 99, &n, &g, NULL));   /* armed: the window's */
    STM_ASSERT_EQ(n, 8u);
    uint64_t q = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &q));
    STM_ASSERT_EQ(q, p[0]);
    STM_ASSERT_OK(stm_bootstrap_avail(a, 5, &n, &g, NULL));
    STM_ASSERT_EQ(n, 0u);
    STM_ASSERT_EQ(g, 0u);
    STM_ASSERT_ERR(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q),
                   STM_ENOSPC);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Node 0's paddr, from the public layout. */
static uint64_t test_node0(void)
{
    return stm_paddr_make(0, STM_BOOTSTRAP_OFFSET / STM_UB_SIZE +
                             STM_BOOTSTRAP_DATA_START_BLOCK);
}

/* The bitmap's own count over all `nodes`: a node past the pool fails. */
static uint64_t count_bitmap(stm_bootstrap *a, uint64_t nodes)
{
    uint64_t n = 0;
    for (uint64_t i = 0; i < nodes; i++) {
        bool al = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(
            a, test_node0() + i * TEST_NODE_BLOCKS, &al));
        if (al) n++;
    }
    return n;
}

/* The stats count allocated nodes without reading the bitmap. */
static void expect_count_of(stm_bootstrap *a, uint64_t nodes, uint64_t want)
{
    uint64_t n = count_bitmap(a, nodes);
    STM_ASSERT_EQ(n, want);
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.total_nodes, nodes);
    STM_ASSERT_EQ(st.allocated_nodes, n);
    STM_ASSERT_EQ(st.free_nodes, nodes - n);
}

static void expect_count_matches_bitmap(stm_bootstrap *a, uint64_t base,
                                        uint64_t want)
{
    STM_ASSERT_EQ(base, test_node0());
    expect_count_of(a, TEST_EXPECTED_NODES, want);
}

/* Each way the live bitmap changes: a reserve outside and inside a commit
 * window, a commit's sweep, an early reuse, an open, and a reconcile that
 * frees one node and restores another. */
STM_TEST(bootstrap_stats_count_follows_every_bitmap_change) {
    make_tmp("count");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    uint64_t p[TEST_EXPECTED_NODES];
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[0]));
    uint64_t base = p[0];
    for (uint32_t i = 1; i < 10; i++)
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &p[i]));
    expect_count_matches_bitmap(a, base, 10);

    for (uint32_t i = 0; i < 3; i++)
        STM_ASSERT_OK(stm_bootstrap_free(a, p[i], TEST_NODE_BLOCKS, 3));
    expect_count_matches_bitmap(a, base, 10);   /* PENDING keeps its bits */

    stm_bootstrap_commit_defer_begin(a, 5);
    uint64_t w = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_UNIT_BLOCKS, 0, &w));
    expect_count_matches_bitmap(a, base, 18);
    STM_ASSERT_OK(stm_bootstrap_commit(a, 5));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
    stm_bootstrap_commit_defer_finalize(a);
    expect_count_matches_bitmap(a, base, 15);   /* the sweep */

    uint32_t filled = 0;
    uint64_t q = 0;
    while (stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q) == STM_OK)
        filled++;
    STM_ASSERT_EQ(filled, TEST_EXPECTED_NODES - 15u);
    expect_count_matches_bitmap(a, base, TEST_EXPECTED_NODES);
    STM_ASSERT_OK(stm_bootstrap_free(a, p[3], TEST_NODE_BLOCKS, 6));
    STM_ASSERT_OK(stm_bootstrap_free(a, p[4], TEST_NODE_BLOCKS, 6));
    stm_bootstrap_commit_defer_begin(a, 7);
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_TRUE(q == p[3] || q == p[4]);
    expect_count_matches_bitmap(a, base, TEST_EXPECTED_NODES - 1u);
    stm_bootstrap_commit_defer_cancel(a);
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 2u);

    STM_ASSERT_OK(stm_bootstrap_commit(a, 8));
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    d = reopen_device();
    a = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a));
    expect_count_matches_bitmap(a, base, TEST_EXPECTED_NODES - 1u);

    /* Two orphans freed and one free node restored, so neither direction
     * can hide behind the other. */
    uint64_t gone = (q == p[3]) ? p[4] : p[3];
    STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
    for (uint32_t i = 0; i < TEST_EXPECTED_NODES; i++) {
        uint64_t pi = base + (uint64_t)i * TEST_NODE_BLOCKS;
        if (pi != p[5] && pi != p[6])
            STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, pi, TEST_NODE_BLOCKS));
    }
    uint64_t freed = 0;
    STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
    STM_ASSERT_EQ(freed, 2u);
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.restored_nodes, 1u);   /* `gone`, free but marked */
    bool al = false;
    STM_ASSERT_OK(stm_bootstrap_is_allocated(a, gone, &al));
    STM_ASSERT_TRUE(al);
    expect_count_matches_bitmap(a, base, TEST_EXPECTED_NODES - 2u);

    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A pool whose last bitmap byte is short: the recount at a commit and at
 * an open must count the nodes in it. */
STM_TEST(bootstrap_stats_count_covers_a_short_last_byte) {
    make_tmp("counttail");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_alloc_sized(d, TEST_BOOTSTRAP_BYTES +
                                           3u * TEST_NODE_BLOCKS * 4096u);
    STM_ASSERT_TRUE(a != NULL);
    if (!a) return;
    const uint64_t nodes = 123u;
    uint64_t q = 0;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
    STM_ASSERT_EQ(q, test_node0());
    uint64_t tail = test_node0() + 121u * TEST_NODE_BLOCKS;
    STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, tail, &q));
    STM_ASSERT_EQ(q, tail);
    expect_count_of(a, nodes, 2);
    STM_ASSERT_OK(stm_bootstrap_commit(a, 1));
    expect_count_of(a, nodes, 2);
    stm_bootstrap_close(a);
    stm_bdev_close(d);

    d = reopen_device();
    a = NULL;
    STM_ASSERT_OK(stm_bootstrap_open(d, &a));
    expect_count_of(a, nodes, 2);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

typedef struct {
    stm_bootstrap   *a;
    atomic_bool      stop;
    atomic_uint_fast64_t reads;
    atomic_int       bad;
} stats_reader;

/* stm_fs_stats_get reads the pool's stats holding none of the locks that
 * serialize its writers. */
static void *stats_reader_thread(void *arg)
{
    stats_reader *r = arg;
    uint64_t last_gen = 0;
    while (!atomic_load(&r->stop)) {
        stm_bootstrap_stats st;
        if (stm_bootstrap_stats_get(r->a, &st) != STM_OK ||
            st.allocated_nodes > st.total_nodes ||
            st.allocated_nodes + st.free_nodes != st.total_nodes ||
            st.header_slot_live > 1u || st.bitmap_slot_live > 1u ||
            st.bitmap_gen < last_gen)
            atomic_fetch_add(&r->bad, 1);
        last_gen = st.bitmap_gen;
        atomic_fetch_add(&r->reads, 1u);
        stm_test_race_pause();
    }
    return NULL;
}

/* Under a thread sanitizer this is the witness: the reader must not race
 * the writer's reserve, free and commit. */
STM_TEST(bootstrap_stats_read_beside_its_writer) {
    make_tmp("statsrace");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *a = make_fresh_alloc(d);

    stats_reader r = { .a = a };
    atomic_init(&r.stop, false);
    atomic_init(&r.reads, 0u);
    atomic_init(&r.bad, 0);
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, stats_reader_thread, &r), 0);
    while (atomic_load(&r.reads) == 0u) sched_yield();

    uint64_t before = atomic_load(&r.reads);
    /* Every writer of what stats_get reports: a reserve in a commit window
     * (avail_take, as every metadata reserve on a mount is), a free, a
     * finalize, an early reuse and a reconcile. */
    uint64_t gen = 2;
    for (int round = 0; round < 30; round++, gen += 2) {
        stm_bootstrap_commit_defer_begin(a, gen);
        uint64_t q[4];
        for (int i = 0; i < 4; i++)
            STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q[i]));
        for (int i = 0; i < 4; i++)
            STM_ASSERT_OK(stm_bootstrap_free(a, q[i], TEST_NODE_BLOCKS, gen));
        STM_ASSERT_OK(stm_bootstrap_commit(a, gen));
        STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
        stm_bootstrap_commit_defer_finalize(a);
    }
    STM_ASSERT_OK(stm_bootstrap_commit(a, gen));   /* sweeps the last round */
    /* A sanitizer sees a race only when the reader's access is in its shadow
     * at the write, so each rare writer runs eight times. */
    for (int round = 0; round < 8; round++, gen += 2) {
        uint64_t q = 0, first = 0, second = 0;
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &first));
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &second));
        while (stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q) == STM_OK) {}
        STM_ASSERT_OK(stm_bootstrap_free(a, first, TEST_NODE_BLOCKS, gen));
        STM_ASSERT_OK(stm_bootstrap_free(a, second, TEST_NODE_BLOCKS, gen));
        stm_bootstrap_commit_defer_begin(a, gen + 1);
        STM_ASSERT_OK(stm_bootstrap_reserve(a, TEST_NODE_BLOCKS, 0, &q));
        STM_ASSERT_OK(stm_bootstrap_commit(a, gen + 1));
        STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(a));
        stm_bootstrap_commit_defer_finalize(a);
        STM_ASSERT_OK(stm_bootstrap_reconcile_begin(a));
        STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, q, TEST_NODE_BLOCKS));
        STM_ASSERT_OK(stm_bootstrap_reconcile_mark(a, first == q ? second : first,
                                                   TEST_NODE_BLOCKS));
        uint64_t freed = 0;
        STM_ASSERT_OK(stm_bootstrap_reconcile_end(a, &freed));
        STM_ASSERT_EQ(freed, TEST_EXPECTED_NODES - 2u);
    }
    uint64_t after = atomic_load(&r.reads);
    atomic_store(&r.stop, true);
    pthread_join(t, NULL);

    STM_ASSERT_TRUE(after > before);
    STM_ASSERT_EQ(atomic_load(&r.bad), 0);
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_bootstrap_stats_get(a, &st));
    STM_ASSERT_EQ(st.bitmap_gen, 39u);
    STM_ASSERT_EQ(st.early_reclaimed_nodes, 16u);
    STM_ASSERT_EQ(st.restored_nodes, 8u);
    expect_count_of(a, TEST_EXPECTED_NODES, 2);
    stm_bootstrap_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST_MAIN("bootstrap")
