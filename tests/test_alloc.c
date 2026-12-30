/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Main allocator tests (Phase 3 chunk 4b).
 *
 *   - create / close round-trip; data-area geometry is the expected
 *     [(1 MiB + bootstrap_size), end − 2×LABEL_SIZE).
 *   - reserve lays down ranges contiguously from data_first_block.
 *   - reserve finds the first-fit gap between existing ranges.
 *   - reserve past capacity returns STM_ENOSPC.
 *   - reserve honors hint when the hinted gap is big enough.
 *   - free decrements refcount; reaches 0 → PENDING.
 *   - commit sweep matches allocator.tla: `free_gen < committed_gen`.
 *     Before sweep, PENDING ranges are not reservable.
 *   - ref bumps refcount; multi-owner ranges need multiple frees to
 *     hit PENDING.
 *   - lookup returns length + refcount for an allocated range.
 *   - double-free (free of refcount=0 entry) rejected STM_EINVAL.
 *
 * Device: 16 MiB loopback with 8 MiB bootstrap; data area is ~7 MiB,
 * enough for a few thousand blocks of reserve/free without stressing
 * either bootstrap geometry or btree scan cost.
 */
#include "tharness.h"
#include "test_cx.h"
#include <stratum/alloc.h>
#include <stratum/alloc_testing.h>
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btree.h>
#include <stratum/btree_testing.h>
#include <stratum/btree_store.h>
#include <stratum/tree_image.h>
#include <stratum/super.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* 16 MiB device, 8 MiB bootstrap pool. */
#define TEST_DEVICE_BYTES         (UINT64_C(16) * 1024u * 1024u)
#define TEST_BOOTSTRAP_BYTES      (UINT64_C(8)  * 1024u * 1024u)

/* Data area size in blocks: TEST_DEVICE_BYTES / 4096 − first − tail_labels
 * = 4096 − 256 − 2304 − 128 = 1408 blocks = 5.5 MiB. Actually compute:
 *   first = (1 MiB + 8 MiB) / 4 KiB = 9 MiB / 4 KiB = 2304
 *   last  = (16 MiB − 512 KiB) / 4 KiB − 1 = (15.5 MiB / 4 KiB) − 1
 *         = 3968 − 1 = 3967
 *   total = 3967 − 2304 + 1 = 1664 blocks = 6.5 MiB. */
#define TEST_DATA_FIRST_BLOCK     2304u
#define TEST_DATA_LAST_BLOCK      3967u
#define TEST_DATA_TOTAL_BLOCKS    1664u

static char g_tmp_path[256];

static void make_tmp(const char *tag)
{
    snprintf(g_tmp_path, sizeof g_tmp_path, "%s/stm_v2_alloc_%s_%d.bin", stm_test_dir(),
             tag, (int)getpid());
    unlink(g_tmp_path);
}

static stm_bdev *open_fresh_device(void)
{
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT(d != NULL);
    if (d) {
        STM_ASSERT_OK(stm_bdev_resize(d, TEST_DEVICE_BYTES));
    }
    return d;
}

/* P4-3b: the alloc-level tests commit trees directly without going
 * through stm_sync, so they must install a crypt ctx themselves (sync
 * does this automatically for production callers). */
static const uint8_t TEST_ALLOC_KEY[32] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
};

static stm_alloc *make_fresh_alloc(stm_bdev *d)
{
    uint64_t pool_uuid[2]   = { 0xA1A1A1A1A1A1A1A1ULL, 0xB2B2B2B2B2B2B2B2ULL };
    uint64_t device_uuid[2] = { 0xC3C3C3C3C3C3C3C3ULL, 0xD4D4D4D4D4D4D4D4ULL };
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(d, pool_uuid, device_uuid,
                                    TEST_BOOTSTRAP_BYTES, &a));
    STM_ASSERT_OK(stm_alloc_set_crypt_ctx(a, T_CX(TEST_ALLOC_KEY, pool_uuid, device_uuid)));
    return a;
}

/* The root as two values, which the tests below pass around. */
static stm_status ta_root(const stm_alloc *a, uint64_t *paddr, uint8_t csum[32])
{
    stm_tree_image_root r;
    stm_status s = stm_alloc_get_tree_root(a, &r);
    if (s != STM_OK) return s;
    *paddr = r.paddr;
    if (csum) memcpy(csum, r.csum, 32);
    return STM_OK;
}

static stm_status ta_load(stm_alloc *a, uint64_t paddr, uint64_t gen,
                          const uint8_t csum[32])
{
    stm_tree_image_root r = { .paddr = paddr, .gen = gen };
    memcpy(r.csum, csum, 32);
    return stm_alloc_load(a, &r);
}

/* A commit of the allocator alone, with every record compared after it. */
static stm_status ta_commit(stm_alloc *a, uint64_t gen)
{
    stm_tree_image_root r;
    stm_status s = stm_alloc_flush(a, gen, 0, &r);
    if (s == STM_OK) s = stm_bootstrap_commit(stm_alloc_bootstrap(a), gen);
    if (s == STM_OK) s = stm_alloc_finalize(a);
    if (s != STM_OK) return s;
    bool same = false;
    STM_ASSERT_OK(stm_alloc_check(a, &same));
    STM_ASSERT_TRUE(same);
    return STM_OK;
}


/* ========================================================================= */

STM_TEST(alloc_create_data_geometry) {
    make_tmp("geom");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.data_first_block,     TEST_DATA_FIRST_BLOCK);
    STM_ASSERT_EQ(st.data_last_block,      TEST_DATA_LAST_BLOCK);
    STM_ASSERT_EQ(st.data_total_blocks,    TEST_DATA_TOTAL_BLOCKS);
    STM_ASSERT_EQ(st.data_allocated_blocks, 0u);
    STM_ASSERT_EQ(st.data_pending_blocks,   0u);
    STM_ASSERT_EQ(st.data_free_blocks,     TEST_DATA_TOTAL_BLOCKS);
    STM_ASSERT_EQ(st.n_allocated_ranges,   0u);
    STM_ASSERT_EQ(st.n_pending_ranges,     0u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_reserve_contiguous_runs) {
    make_tmp("contig");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    /* Three reservations: 8, 16, 4 blocks. They should land contiguously
     * starting at data_first_block. */
    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &p2));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p3));

    STM_ASSERT_EQ(stm_paddr_offset(p1), TEST_DATA_FIRST_BLOCK);
    STM_ASSERT_EQ(stm_paddr_offset(p2), TEST_DATA_FIRST_BLOCK + 8u);
    STM_ASSERT_EQ(stm_paddr_offset(p3), TEST_DATA_FIRST_BLOCK + 8u + 16u);

    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.data_allocated_blocks, 28u);
    STM_ASSERT_EQ(st.n_allocated_ranges,     3u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* #40 A-F1: the O(1) stm_alloc_data_free_blocks counter must agree with the
 * scanned stm_alloc_stats_get(...).data_free_blocks across EVERY transition --
 * reserve, ref (refcount stays >=1), free-not-to-zero, free-to-pending,
 * commit-sweep, re-reserve into the freed gap -- or the admission fast path
 * drifts from ground truth. Non-vacuous: it compares the COUNTER to the SCAN,
 * so any missed maintenance site diverges. */
STM_TEST(alloc_free_blocks_counter_matches_scan) {
    make_tmp("freeblk");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    /* The counters, as published and as the admission reads them, against
     * the tree's own entries. */
#define CHECK_MATCHES()                                                        \
    do {                                                                       \
        stm_alloc_stats _st, _tr;                                              \
        STM_ASSERT_OK(stm_alloc_stats_get(a, &_st));                           \
        STM_ASSERT_OK(stm_alloc_stats_scan_for_test(a, &_tr));                 \
        STM_ASSERT_EQ(_st.data_allocated_blocks, _tr.data_allocated_blocks);   \
        STM_ASSERT_EQ(_st.data_pending_blocks, _tr.data_pending_blocks);       \
        STM_ASSERT_EQ(_st.data_free_blocks, _tr.data_free_blocks);             \
        STM_ASSERT_EQ(_st.n_allocated_ranges, _tr.n_allocated_ranges);         \
        STM_ASSERT_EQ(_st.n_pending_ranges, _tr.n_pending_ranges);             \
        STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), _tr.data_free_blocks);    \
        STM_ASSERT_EQ(stm_alloc_avail_blocks(a), _st.data_avail_blocks);       \
        STM_ASSERT_EQ(stm_alloc_dirty_reserved(a),                             \
                      _st.data_dirty_reserved_blocks);                         \
    } while (0)

    CHECK_MATCHES();                                        /* fresh: free==total */

    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p1));   CHECK_MATCHES();  /* alloc + */
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &p2));  CHECK_MATCHES();
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p3));   CHECK_MATCHES();

    STM_ASSERT_OK(stm_alloc_ref(a, p1));               CHECK_MATCHES();  /* rc 1->2: no change */
    STM_ASSERT_OK(stm_alloc_free(a, p1, 1));           CHECK_MATCHES();  /* rc 2->1: still allocated */

    STM_ASSERT_OK(stm_alloc_free(a, p2, 1));           CHECK_MATCHES();  /* rc->0: alloc -> pending */
    STM_ASSERT_OK(ta_commit(a, 2));             CHECK_MATCHES();  /* pending swept */

    uint64_t p4 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &p4));  CHECK_MATCHES();  /* fills the gap: alloc + */

    STM_ASSERT_OK(stm_alloc_free(a, p1, 3));           CHECK_MATCHES();  /* rc 1->0 */
    STM_ASSERT_OK(stm_alloc_free(a, p3, 3));           CHECK_MATCHES();
    STM_ASSERT_OK(stm_alloc_free(a, p4, 3));           CHECK_MATCHES();
    STM_ASSERT_OK(ta_commit(a, 4));             CHECK_MATCHES();  /* all swept: free==total */

#undef CHECK_MATCHES

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_reserve_fills_gap) {
    make_tmp("gap");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    /* Layout a hole: reserve → reserve → free middle → reserve (smaller). */
    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p1));   /* blocks [first,     first+8)   */
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &p2));  /* blocks [first+8,   first+24)  */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p3));   /* blocks [first+24,  first+28)  */

    /* Free p2 and sweep it (commit past free_gen). Gap of 16 blocks. */
    STM_ASSERT_OK(stm_alloc_free(a, p2, /*free_gen=*/ 1));
    STM_ASSERT_OK(ta_commit(a, /*committed_gen=*/ 2));

    /* Request 16 blocks → should fill the gap exactly. */
    uint64_t p4 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &p4));
    STM_ASSERT_EQ(stm_paddr_offset(p4), TEST_DATA_FIRST_BLOCK + 8u);

    /* Request 4 more → appends after p3. */
    uint64_t p5 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p5));
    STM_ASSERT_EQ(stm_paddr_offset(p5), TEST_DATA_FIRST_BLOCK + 28u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_reserve_exhaust_returns_enospc) {
    make_tmp("enospc");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    /* Reserve everything. */
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS, 0, &p));
    STM_ASSERT_EQ(stm_paddr_offset(p), TEST_DATA_FIRST_BLOCK);

    /* One more byte → ENOSPC. */
    uint64_t q = 0;
    STM_ASSERT_ERR(stm_alloc_reserve(a, 1u, 0, &q), STM_ENOSPC);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A guarded allocator keeps the dirty reservation and the slop out of every
 * allocation but the drain's; an unguarded one only looks for a gap. */
STM_TEST(alloc_a_guarded_reserve_leaves_the_reservation_and_the_slop) {
    make_tmp("guarded");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t total = TEST_DATA_TOTAL_BLOCKS;
    uint64_t slop = stm_alloc_slop_blocks(a);
    STM_ASSERT_EQ(slop, total / 50u > 4096u ? (uint64_t)4096u : total / 50u);
    STM_ASSERT_TRUE(slop > 0u);
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, 100u));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), total);
    STM_ASSERT_EQ(stm_alloc_avail_netfree_blocks(a), total);
    stm_alloc_dirty_release(a, 100u);
    STM_ASSERT_EQ(stm_alloc_dirty_reserved(a), (uint64_t)0);

    stm_alloc_set_guarded(a, true);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), total - slop);
    STM_ASSERT_ERR(stm_alloc_dirty_reserve(a, total - slop + 1u), STM_ENOSPC);
    STM_ASSERT_EQ(stm_alloc_dirty_reserved(a), (uint64_t)0);
    const uint64_t R = 100u;
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, R));
    const uint64_t room = total - R - slop;
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room);
    /* a net-free allocation keeps only half the slop */
    STM_ASSERT_EQ(stm_alloc_avail_netfree_blocks(a), room + slop - slop / 2u);
    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_ERR(stm_alloc_reserve(a, room + 1u, 0, &p1), STM_ENOSPC);
    STM_ASSERT_OK(stm_alloc_reserve(a, room, 0, &p1));
    STM_ASSERT_ERR(stm_alloc_reserve(a, 1u, 0, &p2), STM_ENOSPC);
    STM_ASSERT_ERR(stm_alloc_dirty_reserve(a, 1u), STM_ENOSPC);
    /* the drain spends the reservation, and the slop past it */
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, R + slop, 0, &p3));
    stm_alloc_dirty_release(a, R);
    STM_ASSERT_EQ(stm_alloc_dirty_reserved(a), (uint64_t)0);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), (uint64_t)0);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The drain's blocks are inside the reservation until the release settles
 * them: another allocation sees each block once, in flight or after. */
STM_TEST(alloc_a_drains_blocks_count_once) {
    make_tmp("drain_once");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    stm_alloc_set_guarded(a, true);
    const uint64_t total = TEST_DATA_TOTAL_BLOCKS;
    const uint64_t slop = stm_alloc_slop_blocks(a), R = 100u;
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, R));
    const uint64_t room = total - R - slop;
    uint64_t pd = 0, p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 60u, 0, &pd));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room);
    STM_ASSERT_OK(stm_alloc_reserve(a, room, 0, &p1));
    STM_ASSERT_ERR(stm_alloc_reserve(a, 1u, 0, &p2), STM_ENOSPC);
    /* the drain popped ranges holding all of R: the 40 it did not spend
     * come back */
    stm_alloc_dirty_release(a, R);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), (uint64_t)40);
    STM_ASSERT_OK(stm_alloc_reserve(a, 40u, 0, &p2));
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A net-free allocation may spend half the slop, never the reservation. */
STM_TEST(alloc_a_net_free_reserve_spends_half_the_slop) {
    make_tmp("netfree");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    stm_alloc_set_guarded(a, true);
    const uint64_t total = TEST_DATA_TOTAL_BLOCKS;
    const uint64_t slop = stm_alloc_slop_blocks(a), R = 100u;
    const uint64_t half = slop - slop / 2u;
    STM_ASSERT_TRUE(slop >= 4u);
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, R));
    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, total - R - slop, 0, &p1));
    STM_ASSERT_ERR(stm_alloc_reserve(a, 1u, 0, &p2), STM_ENOSPC);
    STM_ASSERT_ERR(stm_alloc_reserve_netfree(a, half + 1u, 0, &p2), STM_ENOSPC);
    STM_ASSERT_OK(stm_alloc_reserve_netfree(a, half, 0, &p2));
    STM_ASSERT_ERR(stm_alloc_reserve_netfree(a, 1u, 0, &p3), STM_ENOSPC);
    /* the reservation and the other half are still there for the drain */
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, R + slop / 2u, 0, &p3));
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_pending_not_reservable_until_sweep) {
    /* allocator.tla: a PENDING range can't be reallocated until Commit
     * sweeps it. The bitmap bit (here: tree entry) stays set. */
    make_tmp("pendres");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p1 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_free(a, p1, /*free_gen=*/ 5));
    STM_ASSERT_OK(ta_commit(a, /*committed_gen=*/ 5));  /* 5 < 5 is false → no sweep */

    /* The range is still PENDING (refcount=0). A new reserve for 8 blocks
     * lands AFTER it. */
    uint64_t p2 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p2));
    STM_ASSERT_EQ(stm_paddr_offset(p2), TEST_DATA_FIRST_BLOCK + 8u);

    /* Now commit with a bigger gen. The sweep runs. */
    STM_ASSERT_OK(ta_commit(a, /*committed_gen=*/ 6));

    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.n_pending_ranges, 0u);
    STM_ASSERT_EQ(st.data_pending_blocks, 0u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_ref_and_multi_free) {
    /* A range with refcount=3 takes 3 frees to reach PENDING. */
    make_tmp("ref");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p));

    /* Bump refcount twice → total 3. */
    STM_ASSERT_OK(stm_alloc_ref(a, p));
    STM_ASSERT_OK(stm_alloc_ref(a, p));

    uint64_t len = 0;
    uint32_t rc  = 0;
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &len, &rc));
    STM_ASSERT_EQ(len, 8u);
    STM_ASSERT_EQ(rc,  3u);

    /* First two frees: refcount drops to 2 then 1, NOT yet PENDING. */
    STM_ASSERT_OK(stm_alloc_free(a, p, /*free_gen=*/ 1));
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &len, &rc));
    STM_ASSERT_EQ(rc, 2u);
    STM_ASSERT_OK(stm_alloc_free(a, p, /*free_gen=*/ 1));
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &len, &rc));
    STM_ASSERT_EQ(rc, 1u);

    /* Third free: PENDING. */
    STM_ASSERT_OK(stm_alloc_free(a, p, /*free_gen=*/ 1));
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &len, &rc));
    STM_ASSERT_EQ(rc, 0u);

    /* Commit sweeps the PENDING. */
    STM_ASSERT_OK(ta_commit(a, /*committed_gen=*/ 2));
    STM_ASSERT_ERR(stm_alloc_lookup(a, p, &len, &rc), STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_double_free_rejected) {
    make_tmp("dblfree");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p));
    STM_ASSERT_OK(stm_alloc_free(a, p, 1));          /* refcount → 0, PENDING */
    /* Next free on the same paddr: refcount is already 0. */
    STM_ASSERT_ERR(stm_alloc_free(a, p, 1), STM_EINVAL);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_free_unknown_paddr_enoent) {
    make_tmp("nope");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    /* No reservations yet. Any paddr returns STM_ENOENT. */
    uint64_t fake = stm_paddr_make(0, TEST_DATA_FIRST_BLOCK + 100u);
    STM_ASSERT_ERR(stm_alloc_free(a, fake, 1), STM_ENOENT);

    /* paddr that doesn't match a range-start also fails. */
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p));
    uint64_t mid = stm_paddr_make(0, stm_paddr_offset(p) + 2u);
    STM_ASSERT_ERR(stm_alloc_free(a, mid, 1), STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_ref_rejects_pending) {
    make_tmp("refpend");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p));
    STM_ASSERT_OK(stm_alloc_free(a, p, 1));
    /* Range is PENDING. Ref on it should be rejected. */
    STM_ASSERT_ERR(stm_alloc_ref(a, p), STM_EINVAL);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A reservation given up waits as any other range does, and is told from it until then. */
STM_TEST(alloc_a_reservation_given_up_waits_and_is_told_apart) {
    make_tmp("given_up");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p[3] = { 0 }, q = 0;
    for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, 4u << i, 0, &p[i]));
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 32u, 0, &q));
    STM_ASSERT_OK(stm_alloc_free_for_drain(a, q, 1));
    STM_ASSERT_EQ(stm_alloc_pending_freed_by(a, UINT64_MAX), 32u);
    STM_ASSERT_EQ(stm_alloc_pending_named_by(a, UINT64_MAX), 0u);
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_EQ(stm_alloc_pending_blocks(a), 0u);
    STM_ASSERT_OK(stm_alloc_free(a, p[0], 1));
    STM_ASSERT_OK(stm_alloc_free_unnamed(a, p[1], 1));
    STM_ASSERT_OK(stm_alloc_free_unnamed(a, p[2], 2));
    STM_ASSERT_ERR(stm_alloc_free_unnamed(a, p[1], 1), STM_EINVAL);
    STM_ASSERT_EQ(stm_alloc_pending_blocks(a), 28u);
    STM_ASSERT_EQ(stm_alloc_pending_freed_by(a, UINT64_MAX), 28u);
    STM_ASSERT_EQ(stm_alloc_pending_freed_by(a, 1u), 12u);
    STM_ASSERT_EQ(stm_alloc_pending_named_by(a, UINT64_MAX), 4u);
    STM_ASSERT_EQ(stm_alloc_pending_named_by(a, 0u), 0u);
    STM_ASSERT_EQ(stm_alloc_pending_named_by(NULL, 1u), 0u);
    STM_ASSERT_OK(ta_commit(a, 3));
    STM_ASSERT_EQ(stm_alloc_pending_blocks(a), 0u);
    STM_ASSERT_EQ(stm_alloc_pending_named_by(a, UINT64_MAX), 0u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_reserve_hint_honored_in_gap) {
    make_tmp("hint");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    /* Create two ranges with a 64-block gap. */
    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p1));
    /* Skip 64 blocks (intentionally leave a gap by first_block + 8 + 64). */
    uint64_t forced_start = stm_paddr_make(0,
        TEST_DATA_FIRST_BLOCK + 8u + 64u);
    (void)forced_start;
    /* Easier: reserve-free-reserve the gap as a tombstone. */
    STM_ASSERT_OK(stm_alloc_reserve(a, 64u, 0, &p2));    /* [first+8, first+72) */
    uint64_t p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p3));     /* [first+72, first+80) */

    STM_ASSERT_OK(stm_alloc_free(a, p2, 1));
    STM_ASSERT_OK(ta_commit(a, 2));                /* sweep → gap of 64 blocks */

    /* Hint inside the gap with alignment. */
    uint64_t hint = stm_paddr_make(0, TEST_DATA_FIRST_BLOCK + 8u + 32u);
    uint64_t p4 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, hint, &p4));
    STM_ASSERT_EQ(stm_paddr_offset(p4),
                  TEST_DATA_FIRST_BLOCK + 8u + 32u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_lookup_reports_length_and_refcount) {
    make_tmp("lookup");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 37u, 0, &p));

    uint64_t len = 0;
    uint32_t rc  = 0;
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &len, &rc));
    STM_ASSERT_EQ(len, 37u);
    STM_ASSERT_EQ(rc, 1u);

    /* NULL out params permitted. */
    STM_ASSERT_OK(stm_alloc_lookup(a, p, NULL, NULL));

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_commit_strict_inequality) {
    /* Matches allocator.tla's Commit rule: sweep free_gen < committed_gen.
     * free_gen = 5:
     *   commit(5) does NOT sweep.
     *   commit(6) DOES sweep. */
    make_tmp("strict");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p));
    STM_ASSERT_OK(stm_alloc_free(a, p, /*free_gen=*/ 5));

    STM_ASSERT_OK(ta_commit(a, /*committed_gen=*/ 5));
    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.n_pending_ranges, 1u);

    STM_ASSERT_OK(ta_commit(a, /*committed_gen=*/ 6));
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.n_pending_ranges, 0u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_reserve_misuse) {
    make_tmp("resmis");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_ERR(stm_alloc_reserve(a, 0, 0, &p), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_reserve(a, 1u, 0, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_reserve(NULL, 1u, 0, &p), STM_EINVAL);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_reserve_rejects_over_u32_r7b_p1_1) {
    /* R7b P1-1: the tree entry's length_blocks is le32. Reserve must
     * refuse u64 inputs that would silently truncate and produce
     * length=0 entries (causing the scan cursor not to advance past
     * the new allocation). */
    make_tmp("u32");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    /* UINT32_MAX fits (nominally). UINT32_MAX + 1 must fail. */
    STM_ASSERT_ERR(stm_alloc_reserve(a, (uint64_t)UINT32_MAX + 1u, 0, &p),
                   STM_ERANGE);
    /* Astronomic request rejected loudly rather than truncating. */
    STM_ASSERT_ERR(stm_alloc_reserve(a, UINT64_MAX, 0, &p), STM_ERANGE);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Persistence-via-stm_alloc_open tests moved to test_sync.c (R7d P0-1).
 * stm_alloc_open no longer auto-loads the tree from user_data; the
 * canonical way to rehydrate is stm_sync_open which reads
 * ub_alloc_root from the uberblock and calls stm_alloc_load. */

STM_TEST(alloc_open_after_commit_is_blank) {
    /* R7d P0-1: confirm stm_alloc_open returns an empty tree even
     * after a commit wrote one. Callers must use stm_sync_open
     * (or call stm_alloc_load directly) to rehydrate. */
    make_tmp("open_blank");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p));
    STM_ASSERT_OK(ta_commit(a, 1));

    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(ta_root(a, &root, root_csum));
    STM_ASSERT(root != 0);

    stm_alloc_close(a);
    stm_bdev_close(d);

    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d2 = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d2));
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open(d2, &a2));

    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a2, &st));
    STM_ASSERT_EQ(st.n_allocated_ranges, 0u);
    STM_ASSERT_EQ(st.data_allocated_blocks, 0u);

    uint64_t got_root = 0;
    STM_ASSERT_OK(ta_root(a2, &got_root, NULL));
    STM_ASSERT_EQ(got_root, 0u);

    /* P4-3b: re-install the crypt ctx on the fresh handle so
     * a load can decrypt nodes the prior session wrote. */
    uint64_t pool_uuid[2]   = { 0xA1A1A1A1A1A1A1A1ULL, 0xB2B2B2B2B2B2B2B2ULL };
    uint64_t device_uuid[2] = { 0xC3C3C3C3C3C3C3C3ULL, 0xD4D4D4D4D4D4D4D4ULL };
    STM_ASSERT_OK(stm_alloc_set_crypt_ctx(a2, T_CX(TEST_ALLOC_KEY, pool_uuid, device_uuid)));

    /* An explicit load WORKS with the known root + csum + gen —
     * shows that the data is actually there, just not auto-loaded.
     * Gen = 1 (what the commit above stamped the tree with). */
    STM_ASSERT_OK(ta_load(a2, root, /*gen=*/ 1, root_csum));
    STM_ASSERT_OK(stm_alloc_stats_get(a2, &st));
    STM_ASSERT_EQ(st.n_allocated_ranges, 1u);
    /* #40: the O(1) allocated_blocks counter is REBUILT from disk here
     * (alloc_pending_rebuild_cb sums refcount>=1 lengths) -- a load-bearing
     * production path (every remount of a non-empty pool feeds the admission
     * counter). Assert the rebuilt O(1) free-block count matches the scan. */
    STM_ASSERT_EQ(stm_alloc_data_free_blocks(a2), st.data_free_blocks);

    stm_alloc_close(a2);
    stm_bdev_close(d2);
    unlink(g_tmp_path);
}

/* ========================================================================= */
/* Chunk 4e: accel integration — stm_alloc_is_allocated + lookup fast-path.   */
/* ========================================================================= */

STM_TEST(alloc_is_allocated_empty_pool_is_false) {
    make_tmp("isempty");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    bool in = true;
    STM_ASSERT_OK(stm_alloc_is_allocated(a, stm_paddr_make(0, 256u), &in));
    STM_ASSERT_EQ(in, false);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_is_allocated_basic_range_containment) {
    make_tmp("isbasic");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t paddr = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &paddr));
    uint64_t start = stm_paddr_offset(paddr);

    bool in = false;
    /* Start block: allocated. */
    STM_ASSERT_OK(stm_alloc_is_allocated(a, paddr, &in));
    STM_ASSERT_EQ(in, true);
    /* Middle block. */
    STM_ASSERT_OK(stm_alloc_is_allocated(a, stm_paddr_make(0, start + 5u), &in));
    STM_ASSERT_EQ(in, true);
    /* Last block of range. */
    STM_ASSERT_OK(stm_alloc_is_allocated(a, stm_paddr_make(0, start + 15u), &in));
    STM_ASSERT_EQ(in, true);
    /* One past end: free. */
    STM_ASSERT_OK(stm_alloc_is_allocated(a, stm_paddr_make(0, start + 16u), &in));
    STM_ASSERT_EQ(in, false);
    /* Way before start: free. */
    if (start > 10u) {
        STM_ASSERT_OK(stm_alloc_is_allocated(a, stm_paddr_make(0, start - 10u), &in));
        STM_ASSERT_EQ(in, false);
    }

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_is_allocated_pending_still_occupies_blocks) {
    make_tmp("ispending");
    /* A PENDING range (refcount=0 awaiting commit-sweep) still
     * reserves its blocks — stm_alloc_is_allocated must report true
     * so the allocator's "no reuse across MVCC snapshots" invariant
     * holds. After commit-sweep, it becomes free. */
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t paddr = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &paddr));
    STM_ASSERT_OK(stm_alloc_free(a, paddr, /*free_gen=*/5u));

    bool in = false;
    STM_ASSERT_OK(stm_alloc_is_allocated(a, paddr, &in));
    STM_ASSERT_EQ(in, true);
    STM_ASSERT_OK(stm_alloc_is_allocated(a,
                    stm_paddr_make(0, stm_paddr_offset(paddr) + 3u), &in));
    STM_ASSERT_EQ(in, true);

    /* Commit at gen=6 > free_gen=5 → sweeps. Accel invalidated. */
    STM_ASSERT_OK(ta_commit(a, /*committed_gen=*/6u));

    in = true;
    STM_ASSERT_OK(stm_alloc_is_allocated(a, paddr, &in));
    STM_ASSERT_EQ(in, false);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_is_allocated_spans_many_ranges) {
    make_tmp("isspans");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    enum { N = 64 };
    uint64_t paddrs[N];
    uint64_t last_start = 0u;
    for (int i = 0; i < N; i++) {
        uint64_t len = (uint64_t)(i % 8) + 1u;
        STM_ASSERT_OK(stm_alloc_reserve(a, len, 0, &paddrs[i]));
        uint64_t s = stm_paddr_offset(paddrs[i]);
        if (s > last_start) last_start = s;
    }
    for (int i = 0; i < N; i++) {
        uint64_t len = (uint64_t)(i % 8) + 1u;
        uint64_t start = stm_paddr_offset(paddrs[i]);
        for (uint64_t k = 0; k < len; k++) {
            bool in = false;
            STM_ASSERT_OK(stm_alloc_is_allocated(a,
                            stm_paddr_make(0, start + k), &in));
            STM_ASSERT_EQ(in, true);
        }
    }
    bool in = true;
    STM_ASSERT_OK(stm_alloc_is_allocated(a,
                    stm_paddr_make(0, last_start + 1000u), &in));
    STM_ASSERT_EQ(in, false);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_lookup_fast_path_stays_correct) {
    make_tmp("fastpath");
    /* Positive lookups (real starts) must return length + refcount.
     * Negative lookups (non-starts) must return STM_ENOENT — the
     * filter fast-path shortcuts the tree walk. Covers both branches. */
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p2));
    STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &p3));

    uint64_t len = 0; uint32_t rc = 0;
    STM_ASSERT_OK(stm_alloc_lookup(a, p1, &len, &rc));
    STM_ASSERT_EQ(len, 4u); STM_ASSERT_EQ(rc, 1u);
    STM_ASSERT_OK(stm_alloc_lookup(a, p2, &len, &rc));
    STM_ASSERT_EQ(len, 8u); STM_ASSERT_EQ(rc, 1u);
    STM_ASSERT_OK(stm_alloc_lookup(a, p3, &len, &rc));
    STM_ASSERT_EQ(len, 2u); STM_ASSERT_EQ(rc, 1u);

    STM_ASSERT_ERR(stm_alloc_lookup(a, stm_paddr_make(0, 0xDEADu), NULL, NULL),
                   STM_ENOENT);
    STM_ASSERT_ERR(stm_alloc_lookup(a,
                    stm_paddr_make(0, stm_paddr_offset(p1) + 1u), NULL, NULL),
                   STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A lookup reads no range but its own: beside changes the tree answers it, with
 * the filter left as old as it is, and an old filter says nothing. */
STM_TEST(alloc_a_lookup_beside_changes_builds_no_filter) {
    enum { RUNS = 64 };
    make_tmp("lookchg");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[2 * RUNS];
    for (unsigned i = 0; i < RUNS; i++)
        STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &p[i]));
    bool in = false;
    STM_ASSERT_OK(stm_alloc_is_allocated(a, p[0], &in));
    STM_ASSERT_TRUE(in);
    STM_ASSERT_EQ(stm_alloc_accel_builds_for_test(a), 1u);

    uint64_t len = 0;
    uint32_t rc = 0;
    for (unsigned i = 0; i < RUNS; i++) {
        STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &p[RUNS + i]));
        STM_ASSERT_OK(stm_alloc_lookup(a, p[RUNS + i], &len, &rc));
        STM_ASSERT_EQ(len, 2u);
        STM_ASSERT_EQ(rc, 1u);
        STM_ASSERT_OK(stm_alloc_free(a, p[i], 5u));
        STM_ASSERT_OK(stm_alloc_lookup(a, p[i], &len, &rc));
        STM_ASSERT_EQ(rc, 0u);
        STM_ASSERT_ERR(stm_alloc_lookup(a, p[i] + 1u, NULL, NULL), STM_ENOENT);
    }
    STM_ASSERT_OK(ta_commit(a, 6u));
    for (unsigned i = 0; i < 2u * RUNS; i++)
        STM_ASSERT_EQ(stm_alloc_lookup(a, p[i], &len, &rc),
                      i < RUNS ? STM_ENOENT : STM_OK);
    STM_ASSERT_EQ(stm_alloc_accel_builds_for_test(a), 1u);

    STM_ASSERT_OK(stm_alloc_is_allocated(a, p[0], &in));
    STM_ASSERT_TRUE(!in);
    for (unsigned i = 0; i < 2u * RUNS; i++) {
        STM_ASSERT_EQ(stm_alloc_lookup(a, p[i], &len, &rc),
                      i < RUNS ? STM_ENOENT : STM_OK);
        STM_ASSERT_ERR(stm_alloc_lookup(a, p[i] + 1u, NULL, NULL), STM_ENOENT);
    }
    STM_ASSERT_EQ(stm_alloc_accel_builds_for_test(a), 2u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_is_allocated_null_args) {
    make_tmp("isnull");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    bool in = false;
    STM_ASSERT_ERR(stm_alloc_is_allocated(NULL, 0, &in),  STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_is_allocated(a,    0, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_is_allocated(a,
                    stm_paddr_make(7, 100u), &in), STM_EINVAL);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* ========================================================================= */
/* P5-4b-ii-α: stm_alloc_first_allocated.                                     */
/* ========================================================================= */

/* Empty tree / tree with only PENDING entries → STM_ENOENT. */
STM_TEST(alloc_first_allocated_empty_returns_enoent) {
    make_tmp("first_empty");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t paddr = 0, length = 0;
    STM_ASSERT_ERR(stm_alloc_first_allocated(a, &paddr, &length),
                    STM_ENOENT);
    STM_ASSERT_EQ(paddr, 0u);
    STM_ASSERT_EQ(length, 0u);

    /* Tree with ONE PENDING entry is still "no live allocations". */
    uint64_t p1 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_free(a, p1, /*free_gen=*/ 1));
    /* Before sweep: tree still has the entry with refcount=0 (PENDING). */
    STM_ASSERT_ERR(stm_alloc_first_allocated(a, &paddr, &length),
                    STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Returns the lowest-start entry with refcount >= 1 (scan walks in
 * ascending start_block order). PENDING entries are skipped. */
STM_TEST(alloc_first_allocated_picks_lowest_live) {
    make_tmp("first_pick");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    /* Reserve three ranges. Free the FIRST (makes it PENDING).
     * first_allocated must then pick the second (lowest live). */
    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p2));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p3));
    STM_ASSERT_OK(stm_alloc_free(a, p1, /*free_gen=*/ 1));

    uint64_t first_paddr = 0, first_length = 0;
    STM_ASSERT_OK(stm_alloc_first_allocated(a, &first_paddr, &first_length));
    /* Picks p2 — skips p1 (PENDING). */
    STM_ASSERT_EQ(first_paddr, p2);
    STM_ASSERT_EQ(first_length, 4u);

    /* Free p2 too — still PENDING, next pick is p3. */
    STM_ASSERT_OK(stm_alloc_free(a, p2, /*free_gen=*/ 1));
    STM_ASSERT_OK(stm_alloc_first_allocated(a, &first_paddr, &first_length));
    STM_ASSERT_EQ(first_paddr, p3);
    STM_ASSERT_EQ(first_length, 4u);

    /* Free p3 — tree has only PENDING entries. ENOENT. */
    STM_ASSERT_OK(stm_alloc_free(a, p3, /*free_gen=*/ 1));
    STM_ASSERT_ERR(stm_alloc_first_allocated(a, &first_paddr, &first_length),
                    STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_null_args) {
    make_tmp("firstnull");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0, l = 0;
    STM_ASSERT_ERR(stm_alloc_first_allocated(NULL, &p, &l), STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_first_allocated(a, NULL, &l),  STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_first_allocated(a, &p, NULL),  STM_EINVAL);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* ========================================================================= */
/* R20 P3-2: direct unit tests for stm_alloc_first_allocated_from. The
 * scrub α path uses this cursor extensively but only as a transitive
 * dependency. The tests here exercise it directly to pin boundary
 * cases without going through scrub.c.                                       */
/* ========================================================================= */

STM_TEST(alloc_first_allocated_from_null_args) {
    make_tmp("first_from_null");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0, l = 0;
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(NULL, 0, &p, &l),
                     STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a, 0, NULL, &l),
                     STM_EINVAL);
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a, 0, &p, NULL),
                     STM_EINVAL);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_from_min_at_uint48_returns_einval) {
    /* Boundary check: min_start_block must be < 2^48. The scrub
     * impl relies on this guard (when the cursor walks off the end,
     * it advances to (dev+1, 0) instead of passing UINT48_MAX in). */
    make_tmp("first_from_uint48");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0, l = 0;
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a,
                                                     UINT64_C(1) << 48,
                                                     &p, &l),
                     STM_EINVAL);
    /* Just below the bound is allowed (returns ENOENT on empty tree). */
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a,
                                                     (UINT64_C(1) << 48) - 1,
                                                     &p, &l),
                     STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_from_empty_tree_returns_enoent) {
    make_tmp("first_from_empty");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p = 0, l = 0;
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a, 0, &p, &l),
                     STM_ENOENT);
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a, 1024, &p, &l),
                     STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_from_inclusive_lower_bound) {
    /* Cursor exactly equal to a live entry's start_block must return
     * THAT entry — the lower bound is inclusive. */
    make_tmp("first_from_inclusive");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p2));

    uint64_t got_paddr = 0, got_length = 0;
    /* cursor = p1's start: returns p1 (4 blocks). */
    STM_ASSERT_OK(stm_alloc_first_allocated_from(a, stm_paddr_offset(p1),
                                                    &got_paddr,
                                                    &got_length));
    STM_ASSERT_EQ(stm_paddr_offset(got_paddr), stm_paddr_offset(p1));
    STM_ASSERT_EQ(got_length, 4u);

    /* cursor = p2's start: returns p2 (8 blocks). */
    STM_ASSERT_OK(stm_alloc_first_allocated_from(a, stm_paddr_offset(p2),
                                                    &got_paddr,
                                                    &got_length));
    STM_ASSERT_EQ(stm_paddr_offset(got_paddr), stm_paddr_offset(p2));
    STM_ASSERT_EQ(got_length, 8u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_from_skips_to_next_after_range) {
    /* Cursor positioned past p1's end (mimicking scrub's natural
     * advance: cursor = stm_paddr_offset(p1) + length) returns p2. */
    make_tmp("first_from_after");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p2));

    uint64_t got_paddr = 0, got_length = 0;
    uint64_t cursor = stm_paddr_offset(p1) + 4u;  /* past p1's end */
    STM_ASSERT_OK(stm_alloc_first_allocated_from(a, cursor,
                                                    &got_paddr,
                                                    &got_length));
    STM_ASSERT_EQ(stm_paddr_offset(got_paddr), stm_paddr_offset(p2));
    STM_ASSERT_EQ(got_length, 8u);

    /* Cursor past p2's end → ENOENT (no further entries). */
    cursor = stm_paddr_offset(p2) + 8u;
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a, cursor,
                                                     &got_paddr,
                                                     &got_length),
                     STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_from_in_middle_returns_next_entry) {
    /* Cursor in the middle of an entry's range: contract is
     * `start_block >= min_start_block`. The middle of an entry has
     * start_block < cursor, so that entry is skipped; the next entry
     * (whose start_block >= cursor) is returned.
     *
     * scrub never lands here in practice (it advances cursor to
     * end-of-range each step), but the contract is well-defined and
     * worth pinning. */
    make_tmp("first_from_middle");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p2));

    uint64_t got_paddr = 0, got_length = 0;
    /* Mid-range cursor inside p1: skip p1 (start < cursor), return p2. */
    uint64_t cursor = stm_paddr_offset(p1) + 4u;
    STM_ASSERT_OK(stm_alloc_first_allocated_from(a, cursor,
                                                    &got_paddr,
                                                    &got_length));
    STM_ASSERT_EQ(stm_paddr_offset(got_paddr), stm_paddr_offset(p2));
    STM_ASSERT_EQ(got_length, 4u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_from_skips_pending) {
    /* PENDING entries (refcount=0, awaiting commit-sweep) must be
     * skipped — same semantics as `_first_allocated`. */
    make_tmp("first_from_pending");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p1 = 0, p2 = 0, p3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p2));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p3));
    /* Free p2 — it transitions to PENDING (refcount=0, not yet
     * swept). p1 and p3 remain refcount>=1. */
    STM_ASSERT_OK(stm_alloc_free(a, p2, /*free_gen=*/ 1));

    uint64_t got_paddr = 0, got_length = 0;
    /* Cursor at p2's start_block: skip the PENDING p2, return p3. */
    STM_ASSERT_OK(stm_alloc_first_allocated_from(a, stm_paddr_offset(p2),
                                                    &got_paddr,
                                                    &got_length));
    STM_ASSERT_EQ(stm_paddr_offset(got_paddr), stm_paddr_offset(p3));
    STM_ASSERT_EQ(got_length, 4u);

    /* Free p3 too — only PENDING entries remain. ENOENT. */
    STM_ASSERT_OK(stm_alloc_free(a, p3, /*free_gen=*/ 1));
    STM_ASSERT_ERR(stm_alloc_first_allocated_from(a,
                                                     stm_paddr_offset(p2),
                                                     &got_paddr,
                                                     &got_length),
                     STM_ENOENT);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(alloc_first_allocated_from_below_first_entry) {
    /* Cursor below the first entry's start_block returns the first
     * entry. Validates that scrub starting from cursor=0 picks up
     * the leftmost live entry. */
    make_tmp("first_from_below");
    stm_bdev  *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);

    uint64_t p1 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p1));

    uint64_t got_paddr = 0, got_length = 0;
    /* Cursor=0 is well below TEST_DATA_FIRST_BLOCK (2304). */
    STM_ASSERT_OK(stm_alloc_first_allocated_from(a, 0,
                                                    &got_paddr,
                                                    &got_length));
    STM_ASSERT_EQ(stm_paddr_offset(got_paddr), stm_paddr_offset(p1));
    STM_ASSERT_EQ(got_length, 4u);

    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Lay out [3][3][3][3][3][3][3][3][the rest], free every second 3, and
 * sweep: four 3-block gaps. p[] gets the eight starts. */
static void three_block_gaps(stm_alloc *a, uint64_t p[8])
{
    uint64_t rest = 0;
    for (int i = 0; i < 8; i++)
        STM_ASSERT_OK(stm_alloc_reserve(a, 3u, 0, &p[i]));
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 24u, 0, &rest));
    for (int i = 1; i < 8; i += 2)
        STM_ASSERT_OK(stm_alloc_free(a, p[i], 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), (uint64_t)12);
}

static uint64_t alloc_len(stm_alloc *a, uint64_t paddr)
{
    uint64_t len = 0;
    uint32_t rc = 0;
    STM_ASSERT_OK(stm_alloc_lookup(a, paddr, &len, &rc));
    return len;
}

/* ------------------------------------------------------------------------- */
/* Every reserve beside a walk over every range: in this build the allocator   */
/* makes both and ends the program where they differ. Now and then the tree is */
/* refused memory: then nothing has changed, and the same is asked again.      */
/* ------------------------------------------------------------------------- */

enum { WK_RANGES = 4096 };

typedef struct {
    stm_alloc *a;
    uint64_t   seed;
    uint64_t   first, last;                 /* the data area */
    uint64_t   at[WK_RANGES];               /* the ranges that are held */
    bool       fresh[WK_RANGES];            /* reserved since the last commit */
    unsigned   n;
    uint64_t   gen;
    uint64_t   most;                        /* 0, or what the next request may be at most */
    unsigned   spares, full, passed, cuts, busy, joined, long_ones, short_of_room, loads;
    unsigned   refused, refused_drains, refused_gives;
} walk;

static uint64_t wk_rnd(walk *w, uint64_t n)
{
    w->seed ^= w->seed << 13;
    w->seed ^= w->seed >> 7;
    w->seed ^= w->seed << 17;
    return (w->seed >> 11) % n;
}

static bool wk_refuse(walk *w)
{
    if (wk_rnd(w, 4u) != 0u) return false;
    stm_btree_refuse_allocations_for_test(wk_rnd(w, 3u), 1u);
    return true;
}

static bool wk_taken(walk *w, uint64_t block)
{
    bool in = true;
    if (block >= w->first && block <= w->last)
        STM_ASSERT_OK(stm_alloc_is_allocated(w->a, stm_paddr_make(0, block), &in));
    return in;
}

static void wk_free_runs(walk *w)
{
    uint64_t runs = 0, n = 0;
    bool taken = true;
    for (uint64_t b = w->first; b <= w->last; b++) {
        const bool now = wk_taken(w, b);
        runs += taken && !now;
        taken = now;
    }
    STM_ASSERT_OK(stm_alloc_free_runs(w->a, &n));
    STM_ASSERT_EQ(n, runs);
}

static uint64_t wk_longest(walk *w)
{
    uint64_t longest = 0, len = 0;
    for (uint64_t b = w->first; b <= w->last; b++) {
        len = wk_taken(w, b) ? 0u : len + 1u;
        if (len > longest) longest = len;
    }
    return longest;
}

/* Asks for `n` blocks in one of its ways; from 11 on only what there would be. */
static stm_status wk_ask(stm_alloc *a, uint64_t kind, uint64_t n, uint64_t near, uint64_t *p)
{
    uint64_t got = 0;
    if (kind < 4u)   return stm_alloc_reserve(a, n, near, p);
    if (kind < 6u)   return stm_alloc_reserve_upto(a, n, p, &got);
    if (kind == 6u)  return stm_alloc_reserve_netfree(a, n, near, p);
    if (kind == 7u)  return stm_alloc_reserve_upto_netfree(a, n, p, &got);
    if (kind < 10u)  return stm_alloc_reserve_for_drain(a, n, 0, p);
    if (kind == 10u) return stm_alloc_reserve_upto_for_drain(a, n, p, &got);
    return stm_alloc_peek_upto(a, n, false, kind == 12u, &got);
}

static void wk_reserve(walk *w)
{
    if (w->n == WK_RANGES) return;
    stm_alloc *a = w->a;
    uint64_t kind = wk_rnd(w, 12u);
    if (kind == 11u) kind += wk_rnd(w, 2u);
    uint64_t n = wk_rnd(w, 3u) == 0u ? 1u + wk_rnd(w, 6u) : 2u + wk_rnd(w, 34u);
    if (wk_rnd(w, 20u) == 0u) n = 60u + wk_rnd(w, 8u);
    if (w->most != 0u && n > w->most) n = w->most;
    if (wk_rnd(w, 10u) == 0u) {
        /* One less than the longest gap has: mostly there is no better one for it. */
        const uint64_t longest = wk_longest(w);
        if (longest > 2u && longest < 200u) n = longest - 1u;
    }
    const uint64_t near = w->n != 0u && wk_rnd(w, 2u) == 0u
                        ? w->at[wk_rnd(w, w->n)] + wk_rnd(w, 40u) : 0u;
    const bool exact = kind < 4u || kind == 6u || kind == 8u || kind == 9u;
    const bool drain = kind >= 8u && kind < 11u, refuse = wk_refuse(w);
    uint64_t p = 0;
    stm_status s = wk_ask(a, kind, n, near, &p);
    stm_btree_refuse_allocations_for_test(0, 0);
    if (refuse && s == STM_ENOMEM) {
        w->refused++;
        w->refused_drains += drain;
        s = wk_ask(a, kind, n, near, &p);
    }
    if (kind > 10u) {
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOSPC);
        return;
    }
    if (s != STM_OK) {
        STM_ASSERT_ERR(s, STM_ENOSPC);
        w->full++;
        w->most = n > 4u ? n - 1u - wk_rnd(w, 3u) : 0u;     /* a shorter one next */
        if (stm_alloc_avail_blocks(a) == 2u) w->short_of_room++;
        return;
    }
    w->most = 0u;
    const uint64_t len = alloc_len(a, p);
    if (exact) STM_ASSERT_TRUE(len == n || len == n + 1u);
    w->spares    += exact && n > 1u && len == n + 1u;
    w->long_ones += len > 62u;
    if (stm_alloc_avail_blocks(a) <= 2u) w->short_of_room++;
    w->at[w->n]      = p;
    w->fresh[w->n++] = true;
    if (!drain || wk_rnd(w, 3u) != 0u) return;
    /* The drain passes by where it was, and gives the range back or not. */
    if (!stm_alloc_drain_pass(a, p, p + len) && wk_rnd(w, 2u) == 0u) {
        stm_alloc_drain_cut(a);
        w->cuts++;
    }
    w->passed++;
    if (wk_rnd(w, 4u) == 0u) stm_alloc_drain_landed(a);
    if (wk_rnd(w, 2u) == 0u) {
        STM_ASSERT_OK(stm_alloc_unreserve_for_drain(a, p));
        w->n--;
    }
}

static void wk_give(walk *w)
{
    if (w->n == 0u) return;
    const uint64_t i = wk_rnd(w, w->n);
    const uint64_t p = w->at[i];
    if (w->fresh[i] && wk_rnd(w, 3u) != 0u) {
        const uint64_t b = stm_paddr_offset(p), len = alloc_len(w->a, p);
        stm_status (*const give)(stm_alloc *, uint64_t) =
            wk_rnd(w, 2u) == 0u ? stm_alloc_unreserve : stm_alloc_unreserve_joining;
        const bool refuse = wk_refuse(w);
        stm_status s = give(w->a, p);
        stm_btree_refuse_allocations_for_test(0, 0);
        if (refuse && s == STM_ENOMEM) {
            w->refused_gives++;
            s = give(w->a, p);
        }
        if (s == STM_EBUSY) {
            STM_ASSERT_TRUE(wk_taken(w, b - 1u) && wk_taken(w, b + len));
            w->busy++;
            return;
        }
        STM_ASSERT_OK(s);
        w->joined++;
    } else {
        STM_ASSERT_OK(stm_alloc_free(w->a, p, w->gen));
    }
    w->n--;
    w->at[i]    = w->at[w->n];
    w->fresh[i] = w->fresh[w->n];
}

/* What the last commit holds is read again, on top of all that came after it. */
static void wk_load(walk *w)
{
    /* With its own generation: a commit that found nothing changed left the root of an older one. */
    stm_tree_image_root root;
    STM_ASSERT_OK(stm_alloc_get_tree_root(w->a, &root));
    if (root.paddr == 0u) return;
    STM_ASSERT_OK(stm_alloc_load(w->a, &root));
    w->n = 0;
    w->loads++;
    for (uint64_t from = w->first, p = 0, len = 0;
         stm_alloc_first_allocated_from(w->a, from, &p, &len) == STM_OK && w->n < WK_RANGES;
         from = stm_paddr_offset(p) + len) {
        w->fresh[w->n] = false;
        w->at[w->n++]  = p;
    }
}

STM_TEST(alloc_the_map_finds_what_a_scan_finds) {
    walk *w = calloc(1, sizeof *w);
    STM_ASSERT_TRUE(w != NULL);
    if (!w) return;
    for (uint64_t seed = 1; seed <= 4u; seed++) {
        make_tmp("walk");
        stm_bdev *d = open_fresh_device();
        STM_ASSERT_OK(stm_bdev_resize(d, TEST_DEVICE_BYTES + seed % 3u * (UINT64_C(5) << 20)));
        w->a     = make_fresh_alloc(d);
        w->seed  = seed * UINT64_C(0x9E3779B97F4A7C15);
        w->first = TEST_DATA_FIRST_BLOCK;
        w->n     = 0;
        w->gen   = 0;
        w->most  = 0;
        w->last  = w->first + stm_alloc_data_free_blocks(w->a) - 1u;
        stm_alloc_set_guarded(w->a, seed % 2u == 0u);
        for (unsigned i = 0; i < 4200u; i++) {
            /* Full for a while, then half empty, and so on; the room that is left is short in
             * between. */
            const uint64_t fill = i / 700u % 2u == 0u ? 65u : 42u;
            if (wk_rnd(w, 100u) < fill) wk_reserve(w);
            else wk_give(w);
            if (seed % 2u == 0u && wk_rnd(w, 40u) == 0u) {
                const uint64_t f = stm_alloc_data_free_blocks(w->a), held = wk_rnd(w, 90u);
                stm_alloc_dirty_set(w->a, wk_rnd(w, 2u) == 0u && f > held ? f - held : 0u);
            }
            if (wk_rnd(w, 60u) == 0u) {
                STM_ASSERT_OK(ta_commit(w->a, ++w->gen));
                for (unsigned k = 0; k < w->n; k++) w->fresh[k] = false;
            }
            if (wk_rnd(w, 400u) == 0u) wk_load(w);
            if (i % 250u == 0u) wk_free_runs(w);
        }
        stm_alloc_close(w->a);
        stm_bdev_close(d);
        unlink(g_tmp_path);
    }
    if (w->spares < 20u || w->full < 20u || w->passed < 20u || w->cuts < 20u || w->busy < 20u ||
        w->joined < 20u || w->long_ones < 20u || w->short_of_room < 5u || w->loads < 5u ||
        w->refused < 20u || w->refused_drains < 20u || w->refused_gives < 20u) {
        fprintf(stderr, "spares %u, full %u, passed %u, cuts %u, busy %u, joined %u, long %u, short of "
                "room %u, loads %u, refused %u, drains %u, gives %u\n", w->spares, w->full, w->passed,
                w->cuts, w->busy, w->joined, w->long_ones, w->short_of_room, w->loads, w->refused,
                w->refused_drains, w->refused_gives);
        STM_ASSERT(false);
    }
    free(w);
}

/* A place that the map calls free though a range lies in it is not given out, wherever in it the range
 * begins; nothing has changed then. The place goes over a region's edge: a search finds it by what the
 * map keeps of the two regions, and reads neither in the tree. */
STM_TEST(alloc_a_place_with_a_range_in_it_is_refused) {
    enum { REGION = 1024, NEXT = 6 };
    for (uint64_t in = 2u; in <= NEXT + 3u; in++) {
        /* At last one in the place's last block: the place begins 2 blocks behind the gap's start then. */
        const bool last = in == NEXT + 3u;
        const uint64_t GAP = last ? 14u : 12u, wide = last ? 3u : 2u, at = last ? 11u : in, from = last ? 2u : 0u;
        make_tmp("untold");
        stm_bdev *d = open_fresh_device();
        stm_alloc *a = make_fresh_alloc(d);
        uint64_t p[3], q = 0, r = 0, rest = 0;
        const uint64_t len[3] = { REGION - NEXT, GAP, 5u };
        for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, len[i], 0, &p[i]));
        STM_ASSERT_OK(stm_alloc_reserve(a, stm_alloc_data_free_blocks(a), 0, &rest));
        STM_ASSERT_OK(stm_alloc_unreserve(a, p[1]));
        stm_alloc_keep_reserves_from_the_map_for_test(a);
        STM_ASSERT_OK(stm_alloc_reserve(a, wide, p[1] + at, &q));
        STM_ASSERT_EQ(q, p[1] + at);
        STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), GAP - wide);
        STM_ASSERT_ERR(stm_alloc_reserve(a, 10u, from ? p[1] + from : 0u, &r), STM_ECORRUPT);
        STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), GAP - wide);
        stm_alloc_close(a);
        stm_bdev_close(d);
        unlink(g_tmp_path);
    }
}

/* Nor is one that a range reaches into which begins in front of it, however far. The region where it
 * begins is read again and is right; those behind it still have for free what it takes there. */
STM_TEST(alloc_a_place_that_a_range_reaches_into_is_refused) {
    enum { REGION = 1024, NEXT = 6 };
    const uint64_t front[8] = { 4u, 62u, 63u, 64u, 65u, 400u, 900u, 2040u };
    for (unsigned n = 0; n < 8u; n++) {
        make_tmp("reaches");
        stm_bdev *d = open_fresh_device();
        STM_ASSERT_OK(stm_bdev_resize(d, 2u * TEST_DEVICE_BYTES));
        stm_alloc *a = make_fresh_alloc(d);
        uint64_t p[4], q = 0, r = 0, rest = 0;
        const uint64_t gap = 2u + front[n] + NEXT;
        const uint64_t whole = (front[n] + 6u + REGION - 1u) / REGION * REGION;
        const uint64_t len[4] = { 4u, whole - 4u - 2u - front[n], gap, 5u };
        for (unsigned i = 0; i < 4u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, len[i], 0, &p[i]));
        STM_ASSERT_OK(stm_alloc_reserve(a, stm_alloc_data_free_blocks(a), 0, &rest));
        STM_ASSERT_OK(stm_alloc_unreserve(a, p[2]));
        uint64_t runs = 0;
        STM_ASSERT_OK(stm_alloc_free_runs(a, &runs));
        STM_ASSERT_EQ(runs, 1u);
        stm_alloc_keep_reserves_from_the_map_for_test(a);
        STM_ASSERT_OK(stm_alloc_reserve(a, front[n] + 2u, p[2] + 2u, &q));
        STM_ASSERT_EQ(q, p[2] + 2u);
        STM_ASSERT_OK(stm_alloc_unreserve(a, p[0]));
        const uint64_t left = stm_alloc_data_free_blocks(a);
        STM_ASSERT_ERR(stm_alloc_reserve(a, NEXT, p[0] + whole, &r), STM_ECORRUPT);
        STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), left);
        /* What is free in the region that is right is given out. */
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &r));
        STM_ASSERT_EQ(r, p[0]);
        stm_alloc_close(a);
        stm_bdev_close(d);
        unlink(g_tmp_path);
    }
}

/* With room for 2 blocks a gap of 3 is of no use, for 1 would stay; one of 4 is, and comes before a
 * longer one. */
STM_TEST(alloc_with_room_for_two_the_first_gap_of_four_is_cut) {
    make_tmp("roomtwo");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[6], q = 0, got = 0, rest = 0;
    const uint64_t len[6] = { 5u, 3u, 5u, 4u, 5u, 60u };
    for (unsigned i = 0; i < 6u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, len[i], 0, &p[i]));
    STM_ASSERT_OK(stm_alloc_reserve(a, stm_alloc_data_free_blocks(a), 0, &rest));
    for (unsigned i = 1; i < 6u; i += 2u) STM_ASSERT_OK(stm_alloc_unreserve(a, p[i]));
    stm_alloc_set_guarded(a, true);
    stm_alloc_dirty_set(a, stm_alloc_avail_blocks(a) - 2u);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), 2u);
    STM_ASSERT_OK(stm_alloc_reserve_upto(a, 8u, &q, &got));
    STM_ASSERT_EQ(q, p[3]);
    STM_ASSERT_EQ(got, 2u);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A gap 1 block longer than the request spends that block: with room for the request alone it is
 * refused, though the gap is there. */
STM_TEST(alloc_a_gap_a_block_longer_needs_the_room_too) {
    make_tmp("sparerm");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[12], q = 0, rest = 0;
    for (unsigned i = 0; i < 12u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, i % 2u == 0u ? 5u : 9u, 0, &p[i]));
    STM_ASSERT_OK(stm_alloc_reserve(a, stm_alloc_data_free_blocks(a), 0, &rest));
    for (unsigned i = 1; i < 12u; i += 2u) STM_ASSERT_OK(stm_alloc_unreserve(a, p[i]));
    stm_alloc_set_guarded(a, true);
    const uint64_t avail = stm_alloc_avail_blocks(a);
    STM_ASSERT_TRUE(avail > 9u);
    stm_alloc_dirty_set(a, avail - 8u);
    STM_ASSERT_ERR(stm_alloc_reserve(a, 8u, 0, &q), STM_ENOSPC);
    stm_alloc_dirty_set(a, avail - 9u);
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &q));
    STM_ASSERT_EQ(q, p[1]);
    STM_ASSERT_EQ(alloc_len(a, q), 9u);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A gap 1 block longer than the request is found, whatever the length, and comes behind one that
 * fits. */
STM_TEST(alloc_a_gap_a_block_longer_is_the_last_choice) {
    for (uint64_t n = 2u; n <= 600u; n += n < 5u || (n > 60u && n < 67u) ? 1u : n / 4u) {
        make_tmp("longer");
        stm_bdev *d = open_fresh_device();
        stm_alloc *a = make_fresh_alloc(d);
        uint64_t p[6], q = 0, rest = 0;
        const uint64_t len[6] = { 5u, n + 1u, 5u, n + 1u, 5u, n };
        for (unsigned i = 0; i < 6u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, len[i], 0, &p[i]));
        STM_ASSERT_OK(stm_alloc_reserve(a, stm_alloc_data_free_blocks(a), 0, &rest));
        for (unsigned i = 1; i < 6u; i += 2u) STM_ASSERT_OK(stm_alloc_unreserve(a, p[i]));
        const uint64_t want[3] = { p[5], p[1], p[3] };
        for (unsigned i = 0; i < 3u; i++) {
            STM_ASSERT_OK(stm_alloc_reserve(a, n, 0, &q));
            STM_ASSERT_EQ(q, want[i]);
            STM_ASSERT_EQ(alloc_len(a, q), i == 0u ? n : n + 1u);
        }
        STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), 0u);
        stm_alloc_close(a);
        stm_bdev_close(d);
        unlink(g_tmp_path);
    }
}

/* First fit takes the first gap that is long enough: one of just the length too. */
STM_TEST(alloc_first_fit_takes_a_gap_of_its_length) {
    make_tmp("firstfit");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[8], q = 0;
    three_block_gaps(a, p);
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_alloc_reserve_first_fit_for_test(a, 3u - i, &q));
        STM_ASSERT_EQ(q, p[1u + 2u * i]);
        STM_ASSERT_EQ(alloc_len(a, q), 3u - i);
    }
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* No allocation leaves a 1-block gap, which no extent could use: on 3-block
 * gaps a 2-block (or 1-block) request takes a whole gap, so every free
 * block stays usable and a 2-block request fails only once fewer than 2
 * are free. */
STM_TEST(alloc_no_request_leaves_a_one_block_gap) {
    make_tmp("nosingle");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[8], q[4];
    three_block_gaps(a, p);
    STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &q[0]));
    STM_ASSERT_EQ(q[0], p[1]);
    STM_ASSERT_EQ(alloc_len(a, q[0]), (uint64_t)3);
    STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &q[1]));
    STM_ASSERT_EQ(alloc_len(a, q[1]), (uint64_t)3);
    STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &q[2]));
    STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &q[3]));
    STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), (uint64_t)0);
    uint64_t r = 0;
    STM_ASSERT_ERR(stm_alloc_reserve(a, 2u, 0, &r), STM_ENOSPC);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A gap 1 block longer than the request is only the fallback: a gap of
 * the request's length, later, comes first. */
STM_TEST(alloc_an_exact_gap_comes_before_one_a_block_longer) {
    make_tmp("exactfirst");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[5], rest = 0, q = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p[0]));
    STM_ASSERT_OK(stm_alloc_reserve(a, 3u, 0, &p[1]));   /* gap of 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p[2]));
    STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &p[3]));   /* gap of 2 */
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 13u, 0, &rest));
    STM_ASSERT_OK(stm_alloc_free(a, p[1], 1));
    STM_ASSERT_OK(stm_alloc_free(a, p[3], 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_OK(stm_alloc_reserve(a, 2u, 0, &q));
    STM_ASSERT_EQ(q, p[3]);
    STM_ASSERT_EQ(alloc_len(a, q), (uint64_t)2);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The tail is a gap like the others: a request 1 block short of it takes
 * it all. */
STM_TEST(alloc_the_tail_keeps_no_single_block) {
    make_tmp("tail1");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0, q = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 1u, 0, &p));
    STM_ASSERT_EQ(alloc_len(a, p), (uint64_t)TEST_DATA_TOTAL_BLOCKS);
    STM_ASSERT_EQ(stm_alloc_data_free_blocks(a), (uint64_t)0);
    STM_ASSERT_ERR(stm_alloc_reserve(a, 1u, 0, &q), STM_ENOSPC);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A hint that would leave a 1-block gap on either side is ignored. */
STM_TEST(alloc_a_hint_leaving_one_block_is_ignored) {
    make_tmp("hint1");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t F = TEST_DATA_FIRST_BLOCK;
    uint64_t p1 = 0, p2 = 0, p3 = 0, q = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 64u, 0, &p2));    /* [F+8, F+72) */
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p3));
    STM_ASSERT_OK(stm_alloc_free(a, p2, 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, stm_paddr_make(0, F + 9u), &q));
    STM_ASSERT_EQ(stm_paddr_offset(q), (uint64_t)(F + 8u));
    STM_ASSERT_OK(stm_alloc_unreserve(a, q));
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, stm_paddr_make(0, F + 55u), &q));
    STM_ASSERT_EQ(stm_paddr_offset(q), (uint64_t)(F + 8u));
    STM_ASSERT_OK(stm_alloc_unreserve(a, q));
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, stm_paddr_make(0, F + 54u), &q));
    STM_ASSERT_EQ(stm_paddr_offset(q), (uint64_t)(F + 54u));
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* reserve_upto takes the first free run of 2 or more: all of it when it
 * is no longer than asked, what was asked when it is 2 longer or more,
 * and all of it when it is 1 longer. */
STM_TEST(alloc_reserve_upto_takes_the_first_run) {
    make_tmp("upto");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[4], rest = 0, q = 0, got = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p[0]));
    STM_ASSERT_OK(stm_alloc_reserve(a, 5u, 0, &p[1]));   /* gap of 5 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p[2]));
    STM_ASSERT_OK(stm_alloc_reserve(a, 10u, 0, &p[3]));  /* gap of 10 */
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 23u, 0, &rest));
    STM_ASSERT_OK(stm_alloc_free(a, p[1], 1));
    STM_ASSERT_OK(stm_alloc_free(a, p[3], 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_OK(stm_alloc_reserve_upto(a, 8u, &q, &got));
    STM_ASSERT_EQ(q, p[1]);
    STM_ASSERT_EQ(got, (uint64_t)5);
    STM_ASSERT_OK(stm_alloc_unreserve(a, q));
    STM_ASSERT_OK(stm_alloc_reserve_upto(a, 3u, &q, &got));
    STM_ASSERT_EQ(got, (uint64_t)3);
    STM_ASSERT_EQ(alloc_len(a, q), (uint64_t)3);
    STM_ASSERT_OK(stm_alloc_unreserve(a, q));
    STM_ASSERT_OK(stm_alloc_reserve_upto(a, 4u, &q, &got));
    STM_ASSERT_EQ(q, p[1]);
    STM_ASSERT_EQ(got, (uint64_t)5);
    STM_ASSERT_OK(stm_alloc_unreserve(a, q));
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Where the room is shorter than the first run, reserve_upto takes the
 * room, or 1 block less where the room would leave a 1-block gap, and
 * nothing once the room holds fewer than 2. */
STM_TEST(alloc_reserve_upto_keeps_to_the_room) {
    make_tmp("upto_room");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[3], q = 0, got = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p[0]));
    STM_ASSERT_OK(stm_alloc_reserve(a, 5u, 0, &p[1]));   /* gap of 5 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p[2]));
    STM_ASSERT_OK(stm_alloc_free(a, p[1], 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    stm_alloc_set_guarded(a, true);
    const uint64_t f = stm_alloc_data_free_blocks(a);
    const uint64_t slop = stm_alloc_slop_blocks(a);
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, f - slop - 4u));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), (uint64_t)4);
    STM_ASSERT_OK(stm_alloc_reserve_upto(a, 10u, &q, &got));
    STM_ASSERT_EQ(q, p[1]);
    STM_ASSERT_EQ(got, (uint64_t)3);
    STM_ASSERT_OK(stm_alloc_unreserve(a, q));
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, 3u));
    STM_ASSERT_ERR(stm_alloc_reserve_upto(a, 10u, &q, &got), STM_ENOSPC);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A reservation nothing was written to goes back free at once: the free
 * count is restored, nothing is PENDING, and the gap is whole again, so
 * the next reserve gets the same run. Only a range at refcount 1 can go
 * back that way. */
STM_TEST(alloc_unreserve_restores_the_gap) {
    make_tmp("unres");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0, q = 0, r = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &r));
    STM_ASSERT_OK(stm_alloc_unreserve(a, p));
    STM_ASSERT_EQ(stm_alloc_data_free_blocks(a),
                  (uint64_t)TEST_DATA_TOTAL_BLOCKS - 8u);
    STM_ASSERT_EQ(stm_alloc_pending_blocks(a), (uint64_t)0);
    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.n_allocated_ranges, 1u);
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &q));
    STM_ASSERT_EQ(q, p);
    STM_ASSERT_ERR(stm_alloc_unreserve(a, stm_paddr_make(0, stm_paddr_offset(p) + 1u)),
                   STM_ENOENT);
    STM_ASSERT_OK(stm_alloc_ref(a, q));
    STM_ASSERT_ERR(stm_alloc_unreserve(a, q), STM_EINVAL);
    STM_ASSERT_OK(stm_alloc_free(a, r, 1));
    STM_ASSERT_ERR(stm_alloc_unreserve(a, r), STM_EINVAL);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The drain gives back its own blocks out of its blocks in flight too:
 * the room the reservation leaves other allocations is unchanged. */
STM_TEST(alloc_the_drain_unreserves_its_blocks_in_flight) {
    make_tmp("unres_drain");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    stm_alloc_set_guarded(a, true);
    const uint64_t R = 100u;
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, R));
    const uint64_t room = stm_alloc_avail_blocks(a);
    uint64_t pd = 0;
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 60u, 0, &pd));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room);
    STM_ASSERT_OK(stm_alloc_unreserve_for_drain(a, pd));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

static uint64_t ta_free_runs(stm_alloc *a)
{
    uint64_t n = 0;
    STM_ASSERT_OK(stm_alloc_free_runs(a, &n));
    return n;
}

/* The first place of a row passed by: the mark stands right behind it. */
static bool ta_pass(stm_alloc *a, uint64_t to)
{
    stm_alloc_drain_landed(a);
    return stm_alloc_drain_pass(a, stm_paddr_make(0, to), stm_paddr_make(0, to));
}

static void ta_pass_cut(stm_alloc *a, uint64_t to)
{
    (void)ta_pass(a, to);
    stm_alloc_drain_cut(a);
}

/* A range of the drain's, given back at once: where it stood. */
static uint64_t ta_drain_place(stm_alloc *a, uint64_t n)
{
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, n, 0, &p));
    STM_ASSERT_OK(stm_alloc_unreserve_joining_for_drain(a, p));
    return stm_paddr_offset(p);
}

/* A drain passes by a place that takes no write: its next range stands behind it,
 * and what stays free in front is a free run more. That is asked for before, once:
 * the range given back, the two are one again, and the next cut needs no more. A
 * commit forgets the mark. Other allocations never heed it. */
STM_TEST(alloc_a_drain_passes_a_place_by) {
    make_tmp("pass");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t F = TEST_DATA_FIRST_BLOCK;
    uint64_t l = 0, p = 0, q = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &l));
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_EQ(ta_drain_place(a, 8u), F + 8u);
    STM_ASSERT_FALSE(stm_alloc_drain_pass(a, stm_paddr_make(1u, F + 8u),
                                          stm_paddr_make(1u, F + 16u)));
    STM_ASSERT_FALSE(ta_pass(a, F + 16u));
    STM_ASSERT_EQ(ta_drain_place(a, 8u), F + 8u);

    stm_alloc_drain_cut(a);
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)1);
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 8u, 0, &p));
    STM_ASSERT_EQ(stm_paddr_offset(p), F + 16u);
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)2);
    STM_ASSERT_FALSE(ta_pass(a, F + 24u));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &q));
    STM_ASSERT_EQ(stm_paddr_offset(q), F + 8u);
    STM_ASSERT_OK(stm_alloc_unreserve_joining(a, q));

    STM_ASSERT_OK(stm_alloc_unreserve_joining_for_drain(a, p));
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)1);
    STM_ASSERT_TRUE(ta_pass(a, F + 24u));
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 8u, 0, &p));
    STM_ASSERT_EQ(stm_paddr_offset(p), F + 24u);
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 8u, 0, &q));
    STM_ASSERT_EQ(stm_paddr_offset(q), F + 32u);
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)2);
    /* Not where it was cut: that one is still used. */
    STM_ASSERT_OK(stm_alloc_unreserve_joining_for_drain(a, q));
    STM_ASSERT_FALSE(ta_pass(a, F + 40u));

    stm_alloc_drain_cut(a);
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_EQ(ta_drain_place(a, 8u), F + 8u);
    STM_ASSERT_FALSE(ta_pass(a, F + 40u));
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A range of the drain's that a write was tried of is spent, and the bytes it was to
 * hold need others: nobody else may have the room for them meanwhile. One given back
 * unwritten is free again, and one that landed holds them. */
STM_TEST(alloc_a_drains_lost_range_leaves_its_bytes_their_room) {
    enum { RUN = 40 };
    make_tmp("drain_lost");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0, q = 0;
    stm_alloc_set_guarded(a, true);
    STM_ASSERT_OK(stm_alloc_dirty_reserve(a, 3u * (uint64_t)RUN));
    const uint64_t room = stm_alloc_avail_blocks(a);
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, RUN, 0, &p));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room);
    STM_ASSERT_OK(stm_alloc_free_for_drain(a, p, 1));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room - (uint64_t)RUN);
    STM_ASSERT_ERR(stm_alloc_free_for_drain(a, p, 1), STM_EINVAL);
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, RUN, 0, &p));
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, RUN, 0, &q));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room - (uint64_t)RUN);
    STM_ASSERT_OK(stm_alloc_unreserve_for_drain(a, q));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room - (uint64_t)RUN);
    stm_alloc_dirty_release(a, RUN);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room - (uint64_t)RUN);
    /* What was in the file before is no range of the drain's. */
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, RUN, 0, &q));
    STM_ASSERT_OK(stm_alloc_free(a, p, 1));
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a), room - (uint64_t)RUN);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The places a drain of 2 blocks tries until it stands in [lo, hi), all of the free
 * blocks from G on refusing it elsewhere. */
static unsigned ta_places_to(stm_alloc *a, uint64_t lo, uint64_t hi)
{
    unsigned places = 1;
    for (uint64_t p; (p = ta_drain_place(a, 2u)) < lo || p + 2u > hi; places++) {
        STM_ASSERT_TRUE(places < 1000u);
        STM_ASSERT_TRUE(stm_alloc_drain_pass(a, stm_paddr_make(0, p),
                                             stm_paddr_make(0, p + 2u)));
    }
    return places;
}

/* Wherever a good stretch lies, one as long as an eighth of what is free is found
 * within the places that the last drain tries, and a long one at the end, which the
 * first lap jumps, by the next lap. */
STM_TEST(alloc_a_drain_finds_a_good_stretch_its_steps_jumped) {
    enum { FREE = 1000, GOOD = FREE / 8, LAST_PLACES = 64 };
    make_tmp("pass_laps");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t r = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - (uint64_t)FREE, 0, &r));
    const uint64_t G = TEST_DATA_LAST_BLOCK + 1u - (uint64_t)FREE;
    stm_alloc_drain_cut(a);
    STM_ASSERT_EQ(ta_places_to(a, G + 600u, G + (uint64_t)FREE), 9u + 4u);
    unsigned most = 0;
    for (uint64_t at = 0; at <= (uint64_t)(FREE - GOOD); at += 7u) {
        STM_ASSERT_OK(ta_commit(a, 1u + at));
        stm_alloc_drain_cut(a);
        const unsigned n = ta_places_to(a, G + at, G + at + (uint64_t)GOOD);
        if (n > most) most = n;
    }
    STM_ASSERT_TRUE(most > 16u && most <= (unsigned)LAST_PLACES);
    /* Also where the row began near the end, an earlier run's mark: it says nothing
     * about the blocks in front. */
    uint64_t gen = 2u * (uint64_t)FREE;
    for (uint64_t first = (uint64_t)FREE - 30u; first < (uint64_t)FREE - 2u; first += 9u) {
        for (uint64_t at = 0; at + (uint64_t)GOOD <= first; at += 7u) {
            STM_ASSERT_OK(ta_commit(a, gen++));
            stm_alloc_drain_cut(a);
            STM_ASSERT_TRUE(stm_alloc_drain_pass(a, stm_paddr_make(0, G),
                                                 stm_paddr_make(0, G + first)));
            stm_alloc_drain_landed(a);
            STM_ASSERT_TRUE(ta_places_to(a, G + at, G + at + (uint64_t)GOOD) <=
                            (unsigned)LAST_PLACES);
        }
    }
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Places refused in a row are passed by with ever longer steps; a range written ends
 * the row. A good stretch that the steps jump is found by a later lap, whose steps are
 * half as long. */
STM_TEST(alloc_a_drains_steps_double) {
    make_tmp("pass_steps");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t F = TEST_DATA_FIRST_BLOCK;
    static const uint64_t at[7] = { 0, 2u, 6u, 14u, 30u, 62u, 126u };
    stm_alloc_drain_cut(a);
    for (unsigned i = 0; i < 7u; i++) {
        STM_ASSERT_EQ(ta_drain_place(a, 2u), F + at[i]);
        STM_ASSERT_TRUE(stm_alloc_drain_pass(a, stm_paddr_make(0, F + at[i]),
                                             stm_paddr_make(0, F + at[i] + 2u)));
    }
    stm_alloc_drain_landed(a);
    STM_ASSERT_TRUE(stm_alloc_drain_pass(a, stm_paddr_make(0, F + 300u),
                                         stm_paddr_make(0, F + 302u)));
    STM_ASSERT_EQ(ta_drain_place(a, 2u), F + 302u);

    uint64_t r = 0;
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 24u, 0, &r));
    const uint64_t G = F + TEST_DATA_TOTAL_BLOCKS - 24u;         /* 24 are free */
    stm_alloc_drain_cut(a);
    unsigned places = 1;
    for (uint64_t p; (p = ta_drain_place(a, 2u)) != G + 10u; places++) {
        STM_ASSERT_TRUE(places < 32u);
        STM_ASSERT_TRUE(stm_alloc_drain_pass(a, stm_paddr_make(0, p),
                                             stm_paddr_make(0, p + 2u)));
    }
    STM_ASSERT_EQ(places, 4u + 6u);
    /* A range written, and the next row is as the first was. */
    stm_alloc_drain_landed(a);
    for (unsigned i = 0; i < 4u; i++)
        STM_ASSERT_TRUE(stm_alloc_drain_pass(a, stm_paddr_make(0, G + at[i]),
                                             stm_paddr_make(0, G + at[i] + 2u)) &&
                        ta_drain_place(a, 2u) == (i < 3u ? G + at[i + 1u] : G));
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* With no run admitted the mark moves all the same: the gap across it is left out,
 * and the next one is taken whole or from its start. */
STM_TEST(alloc_a_drain_with_no_run_to_spare_goes_on_to_the_next_gap) {
    make_tmp("pass_uncut");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t F = TEST_DATA_FIRST_BLOCK;
    uint64_t p[5] = { 0 };
    for (unsigned i = 0; i < 4u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, 12u, 0, &p[i]));
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 48u, 0, &p[4]));
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_free(a, p[0], 1));
    STM_ASSERT_OK(stm_alloc_free(a, p[2], 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_EQ(ta_drain_place(a, 4u), F);
    STM_ASSERT_FALSE(ta_pass(a, F + 4u));
    STM_ASSERT_EQ(ta_drain_place(a, 4u), F + 24u);
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)2);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Where a gap 1 block longer is all there is, a drain has the one behind its mark, and the one in front
 * of it only when nothing is left behind. */
STM_TEST(alloc_a_drains_last_choice_lies_behind_its_mark) {
    make_tmp("pass_longer");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p[5] = { 0 }, q = 0;
    const uint64_t len[4] = { 5u, 9u, 5u, 9u };
    for (unsigned i = 0; i < 4u; i++) STM_ASSERT_OK(stm_alloc_reserve(a, len[i], 0, &p[i]));
    STM_ASSERT_OK(stm_alloc_reserve(a, stm_alloc_data_free_blocks(a), 0, &p[4]));
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_free(a, p[1], 1));
    STM_ASSERT_OK(stm_alloc_free(a, p[3], 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_FALSE(ta_pass(a, stm_paddr_offset(p[2])));
    const uint64_t want[2] = { p[3], p[1] };
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 8u, 0, &q));
        STM_ASSERT_EQ(q, want[i]);
        STM_ASSERT_EQ(alloc_len(a, q), 9u);
    }
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The mark and the run admitted for it are the epoch's: neither a tree read anew nor
 * a commit that leaves the device out keeps them. */
STM_TEST(alloc_a_drains_mark_ends_with_its_epoch) {
    make_tmp("pass_epoch");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t F = TEST_DATA_FIRST_BLOCK;
    uint64_t l = 0;
    stm_tree_image_root root;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &l));
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_get_tree_root(a, &root));
    for (int how = 0; how < 2; how++) {
        ta_pass_cut(a, F + 40u);
        STM_ASSERT_EQ(ta_drain_place(a, 8u), F + 40u);
        if (how) stm_alloc_abort(a);
        else STM_ASSERT_OK(stm_alloc_load(a, &root));
        STM_ASSERT_EQ(ta_drain_place(a, 8u), F + 8u);
        STM_ASSERT_FALSE(ta_pass(a, F + 40u));
    }
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The run admitted for a cut is used once another allocation has taken the front:
 * the range given back joins what is behind it, and no further cut is free. */
STM_TEST(alloc_a_front_taken_uses_the_cut_up) {
    for (int taken = 0; taken < 2; taken++) {
        make_tmp("pass_front");
        stm_bdev *d = open_fresh_device();
        stm_alloc *a = make_fresh_alloc(d);
        const uint64_t F = TEST_DATA_FIRST_BLOCK;
        uint64_t p = 0, q = 0;
        ta_pass_cut(a, F + 8u);
        STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 8u, 0, &p));
        STM_ASSERT_EQ(stm_paddr_offset(p), F + 8u);
        if (taken) {
            STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &q));
            STM_ASSERT_EQ(stm_paddr_offset(q), F);
        }
        STM_ASSERT_OK(stm_alloc_unreserve_joining_for_drain(a, p));
        STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)1);
        STM_ASSERT_EQ(ta_pass(a, F + 24u), !taken);
        stm_alloc_close(a);
        stm_bdev_close(d);
        unlink(g_tmp_path);
    }
}

/* Where nothing is free behind the mark, a drain takes what lies in front. One that
 * wants a longer run than any behind is refused, for it can have pieces from there. */
STM_TEST(alloc_a_drain_with_nothing_behind_starts_at_the_front) {
    make_tmp("pass_none");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t G = TEST_DATA_FIRST_BLOCK + 8u;       /* a gap of 12 */
    uint64_t l = 0, gap = 0, r = 0, p = 0, got = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &l));
    STM_ASSERT_OK(stm_alloc_reserve(a, 12u, 0, &gap));
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 20u, 0, &r));
    STM_ASSERT_EQ(stm_paddr_offset(gap), G);
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_free(a, gap, 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    ta_pass_cut(a, G + 8u);
    STM_ASSERT_ERR(stm_alloc_reserve_for_drain(a, 6u, 0, &p), STM_ENOSPC);
    STM_ASSERT_OK(stm_alloc_reserve_upto_for_drain(a, 6u, &p, &got));
    STM_ASSERT_EQ(stm_paddr_offset(p), G + 8u);
    STM_ASSERT_EQ(got, (uint64_t)4);
    STM_ASSERT_EQ(ta_drain_place(a, 6u), G);
    STM_ASSERT_ERR(stm_alloc_reserve_for_drain(a, 9u, 0, &p), STM_ENOSPC);
    STM_ASSERT_OK(stm_alloc_reserve_upto_for_drain(a, 6u, &p, &got));
    STM_ASSERT_EQ(stm_paddr_offset(p), G);
    STM_ASSERT_EQ(got, (uint64_t)6);
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 2u, 0, &p));
    STM_ASSERT_EQ(stm_paddr_offset(p), G + 6u);
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)0);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A cut leaves no single block in front, as no allocation leaves one behind; one
 * that takes a block more for that is a cut as well; and a range placed further on
 * by its hint leaves a gap that only one more admitted run may cut. */
STM_TEST(alloc_a_cut_leaves_no_single_block) {
    make_tmp("pass_one");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    const uint64_t F = TEST_DATA_FIRST_BLOCK;
    uint64_t p = 0, r = 0;
    ta_pass_cut(a, F + 1u);
    STM_ASSERT_EQ(ta_drain_place(a, 4u), F + 2u);

    STM_ASSERT_TRUE(ta_pass(a, F + 16u));
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 8u, stm_paddr_make(0, F + 40u), &p));
    STM_ASSERT_EQ(stm_paddr_offset(p), F + 40u);
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 8u, 0, &r));
    STM_ASSERT_EQ(stm_paddr_offset(r), F + 48u);
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)2);
    STM_ASSERT_OK(ta_commit(a, 1));

    STM_ASSERT_OK(stm_alloc_reserve(a, 40u, 0, &p));
    STM_ASSERT_OK(stm_alloc_reserve(a, TEST_DATA_TOTAL_BLOCKS - 56u - 12u, 0, &r));
    STM_ASSERT_EQ(ta_free_runs(a), (uint64_t)1);         /* the last 12 */
    const uint64_t G = F + TEST_DATA_TOTAL_BLOCKS - 12u;
    ta_pass_cut(a, G + 7u);
    STM_ASSERT_OK(stm_alloc_reserve_for_drain(a, 4u, 0, &p));
    STM_ASSERT_EQ(stm_paddr_offset(p), G + 7u);
    STM_ASSERT_EQ(alloc_len(a, p), (uint64_t)5);
    STM_ASSERT_FALSE(ta_pass(a, G + 7u));
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A tree written before allocations kept every gap at 2 blocks or more
 * may hold 1-block gaps and 1-block ranges; loaded, each is kept out of
 * the room, since no allocation can use one. */
STM_TEST(alloc_a_loaded_tree_keeps_its_single_blocks_out_of_the_room) {
    make_tmp("singles");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t r1 = 0, r2 = 0, r3 = 0, r4 = 0;
    STM_ASSERT_OK(stm_alloc_reserve_first_fit_for_test(a, 1u, &r1));
    STM_ASSERT_OK(stm_alloc_reserve_first_fit_for_test(a, 1u, &r2));
    STM_ASSERT_OK(stm_alloc_reserve_first_fit_for_test(a, 2u, &r3));
    STM_ASSERT_OK(stm_alloc_reserve_first_fit_for_test(a, 1u, &r4));
    STM_ASSERT_OK(stm_alloc_free(a, r2, 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(ta_root(a, &root, root_csum));
    stm_alloc_close(a);
    stm_bdev_close(d);

    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d2 = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d2));
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open(d2, &a2));
    uint64_t pool_uuid[2]   = { 0xA1A1A1A1A1A1A1A1ULL, 0xB2B2B2B2B2B2B2B2ULL };
    uint64_t device_uuid[2] = { 0xC3C3C3C3C3C3C3C3ULL, 0xD4D4D4D4D4D4D4D4ULL };
    STM_ASSERT_OK(stm_alloc_set_crypt_ctx(a2, T_CX(TEST_ALLOC_KEY, pool_uuid, device_uuid)));
    STM_ASSERT_OK(ta_load(a2, root, /*gen=*/ 2, root_csum));
    const uint64_t used = 4u;
    STM_ASSERT_EQ(stm_alloc_data_free_blocks(a2),
                  (uint64_t)TEST_DATA_TOTAL_BLOCKS - used);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a2),
                  (uint64_t)TEST_DATA_TOTAL_BLOCKS - used);
    stm_alloc_set_guarded(a2, true);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(a2),
                  (uint64_t)TEST_DATA_TOTAL_BLOCKS - used
                  - stm_alloc_slop_blocks(a2) - 3u);
    stm_alloc_close(a2);
    stm_bdev_close(d2);
    unlink(g_tmp_path);
}

/* A load replaces what the handle holds: one attached or opened again has its
 * last session's content still. One that fails changes nothing. */
STM_TEST(alloc_a_load_replaces_what_the_handle_holds) {
    make_tmp("reload");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t r1 = 0, r2 = 0, r3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &r1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &r2));
    STM_ASSERT_OK(stm_alloc_free(a, r2, 2));
    STM_ASSERT_OK(ta_commit(a, 1));
    uint64_t root = 0;
    uint8_t  root_csum[32] = { 0 };
    STM_ASSERT_OK(ta_root(a, &root, root_csum));
    stm_alloc_stats at_commit, st, tree;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &at_commit));
    STM_ASSERT_EQ(at_commit.data_allocated_blocks, 8u);
    STM_ASSERT_EQ(at_commit.data_pending_blocks, 16u);

    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &r3));     /* in no commit */
    uint8_t wrong[32];
    memset(wrong, 0x5A, sizeof wrong);
    STM_ASSERT(ta_load(a, root, /*gen=*/ 1, wrong) != STM_OK);
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.data_allocated_blocks, 12u);
    STM_ASSERT_EQ(st.data_pending_blocks, 16u);

    for (int i = 0; i < 2; i++) {
        STM_ASSERT_OK(ta_load(a, root, /*gen=*/ 1, root_csum));
        STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
        STM_ASSERT_OK(stm_alloc_stats_scan_for_test(a, &tree));
        STM_ASSERT_EQ(tree.data_allocated_blocks, 8u);
        STM_ASSERT_EQ(st.data_allocated_blocks, 8u);
        STM_ASSERT_EQ(st.data_pending_blocks, 16u);
        STM_ASSERT_EQ(st.n_allocated_ranges, 1u);
        STM_ASSERT_EQ(st.n_pending_ranges, 1u);
        STM_ASSERT_EQ(st.data_free_blocks, at_commit.data_free_blocks);
    }
    /* Listed once, the pending run is swept once. */
    STM_ASSERT_OK(ta_commit(a, 3));
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.data_pending_blocks, 0u);
    STM_ASSERT_EQ(st.data_free_blocks, (uint64_t)TEST_DATA_TOTAL_BLOCKS - 8u);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

typedef struct { uint64_t start; uint32_t len, refs; } ta_range;
typedef struct { const ta_range *v; size_t n; size_t short_at; uint8_t val[8]; } ta_forgery;

static stm_status forged_record(void *owner, const uint8_t *key,
                                const void **out_val, size_t *out_len)
{
    ta_forgery *f = owner;
    for (size_t i = 0; i < f->n; i++) {
        if (f->v[i].start != stm_tree_image_key_get(key, 8)) continue;
        le32 l = stm_store_le32(f->v[i].len), r = stm_store_le32(f->v[i].refs);
        memcpy(f->val, l.v, 4);
        memcpy(f->val + 4, r.v, 4);
        *out_val = f->val;
        *out_len = i == f->short_at ? 7u : 8u;
        return STM_OK;
    }
    return STM_ENOENT;
}

static stm_status forged_each(void *owner,
                              stm_status (*put)(void *ctx, const uint8_t *key),
                              void *ctx)
{
    const ta_forgery *f = owner;
    stm_status s = STM_OK;
    for (size_t i = 0; s == STM_OK && i < f->n; i++) {
        uint8_t key[8];
        stm_tree_image_key_put(key, f->v[i].start, 8);
        s = put(ctx, key);
    }
    return s;
}

static uint64_t forged_count(void *owner) { return ((const ta_forgery *)owner)->n; }

/* An allocator tree that seals and reads, of these ranges. The value of the one
 * at `short_at` lacks a byte. */
static stm_tree_image_root ta_forge(stm_alloc *a, stm_bdev *d, uint64_t gen,
                                    const ta_range *v, size_t n, size_t short_at)
{
    static const stm_tree_image_source src = {
        .key_len = 8, .record = forged_record, .each = forged_each,
        .count = forged_count,
    };
    ta_forgery f = { .v = v, .n = n, .short_at = short_at };
    const stm_btree_crypt_ctx cx = {
        .metadata_key = TEST_ALLOC_KEY,
        .mode         = t_mode(),
        .pool_uuid    = { 0xA1A1A1A1A1A1A1A1ULL, 0xB2B2B2B2B2B2B2B2ULL },
        .device_uuid  = { 0xC3C3C3C3C3C3C3C3ULL, 0xD4D4D4D4D4D4D4D4ULL },
    };
    stm_tree_image im;
    stm_tree_image_root r;
    stm_tree_image_init(&im, &src, &f, STM_TREE_IMAGE_ID_ALLOC);
    stm_tree_image_place(&im, stm_alloc_bootstrap(a), d, 0, &cx);
    STM_ASSERT_OK(stm_tree_image_flush(&im, gen, &r));
    STM_ASSERT_OK(stm_tree_image_finalize(&im));
    stm_tree_image_close(&im);
    return r;
}

/* A tree whose entries cannot all be right fails the load after its nodes were
 * read, and the handle has what it had: the ranges, the pending run, the
 * counters. None of that counts as written: its next commit writes it all. */
STM_TEST(alloc_a_load_that_meets_a_bad_entry_changes_nothing) {
    make_tmp("badload");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t r1 = 0, r2 = 0, r3 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &r1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 16u, 0, &r2));
    STM_ASSERT_OK(stm_alloc_free(a, r2, 2));
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &r3));     /* in no commit */
    const ta_range e[] = {
        { TEST_DATA_FIRST_BLOCK + 100u, 4u, 1u },
        { TEST_DATA_FIRST_BLOCK + 200u, 8u, 0u },
        { TEST_DATA_FIRST_BLOCK + 300u, 0u, 0u },   /* no reserve writes it */
    };
    const stm_tree_image_root none = ta_forge(a, d, 1, e, 3, SIZE_MAX),
                              cut = ta_forge(a, d, 1, e, 2, 1),
                              sound = ta_forge(a, d, 1, e, 2, SIZE_MAX);
    STM_ASSERT_ERR(stm_alloc_load(a, &none), STM_ECORRUPT);
    STM_ASSERT_ERR(stm_alloc_load(a, &cut), STM_ECORRUPT);

    stm_alloc_stats st, tree;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_OK(stm_alloc_stats_scan_for_test(a, &tree));
    STM_ASSERT_EQ(st.data_allocated_blocks, 12u);
    STM_ASSERT_EQ(st.data_pending_blocks, 16u);
    STM_ASSERT_EQ(st.n_allocated_ranges, 2u);
    STM_ASSERT_EQ(st.n_pending_ranges, 1u);
    STM_ASSERT_EQ(tree.data_allocated_blocks, 12u);
    STM_ASSERT_EQ(tree.data_pending_blocks, 16u);
    STM_ASSERT_OK(ta_commit(a, 3));
    STM_ASSERT_OK(stm_alloc_verify(a));
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.data_allocated_blocks, 12u);
    STM_ASSERT_EQ(st.data_pending_blocks, 0u);
    STM_ASSERT_OK(stm_alloc_load(a, &sound));
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.data_allocated_blocks, 4u);
    STM_ASSERT_EQ(st.data_pending_blocks, 8u);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A reserve that took a whole free run may be given back though it is fenced
 * on both sides (stm_alloc_unreserve_joining), until its commit. A load ends
 * that: the range at the same place is another one, and giving it back would
 * cut a run. Control: without the load, the run's own reserve is given back. */
STM_TEST(alloc_a_load_forgets_the_whole_runs_reserved) {
    for (int load = 0; load < 2; load++) {
        make_tmp("wholes");
        stm_bdev *d = open_fresh_device();
        stm_alloc *a = make_fresh_alloc(d);
        uint64_t l = 0, gap = 0, r = 0, p = 0, q = 0, root = 0;
        uint8_t csum[32] = { 0 };
        STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &l));
        STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &gap));
        STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &r));
        STM_ASSERT_OK(ta_commit(a, 1));
        STM_ASSERT_OK(stm_alloc_free(a, gap, 1));
        STM_ASSERT_OK(ta_commit(a, 2));
        STM_ASSERT_OK(ta_root(a, &root, csum));
        STM_ASSERT_OK(stm_alloc_reserve(a, 8u, gap, &p));
        STM_ASSERT_EQ(p, gap);
        if (!load) {
            STM_ASSERT_OK(stm_alloc_unreserve_joining(a, p));
        } else {
            STM_ASSERT_OK(ta_load(a, root, 2, csum));
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, gap, &p));
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, gap + 4u, &q));
            STM_ASSERT(p == gap && q == gap + 4u);
            STM_ASSERT_ERR(stm_alloc_unreserve_joining(a, p), STM_EBUSY);
        }
        stm_alloc_close(a);
        stm_bdev_close(d);
        unlink(g_tmp_path);
    }
}

/* So does giving it back: a shorter range that starts there next is part of the
 * run, and given back between two others it would cut the rest off. */
STM_TEST(alloc_a_run_given_back_is_no_longer_reserved_whole) {
    make_tmp("wholeb");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t l = 0, gap = 0, r = 0, p = 0, q = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &l));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &gap));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &r));
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_free(a, gap, 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    for (int whole = 0; whole < 3; whole++) {
        STM_ASSERT_OK(stm_alloc_reserve(a, 8u, gap, &p));
        STM_ASSERT_EQ(p, gap);
        STM_ASSERT_OK(whole == 2 ? stm_alloc_unreserve(a, p)
                                 : stm_alloc_unreserve_joining(a, p));
    }
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, gap, &p));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, gap + 4u, &q));
    STM_ASSERT(p == gap && q == gap + 4u);
    STM_ASSERT_ERR(stm_alloc_unreserve_joining(a, p), STM_EBUSY);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The commit ends it too: the run is on the medium then, and what is given back
 * fenced on both sides must wait for the next one. */
STM_TEST(alloc_a_commit_forgets_the_whole_runs_reserved) {
    make_tmp("wholec");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t l = 0, gap = 0, r = 0, p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &l));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &gap));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &r));
    STM_ASSERT_OK(ta_commit(a, 1));
    STM_ASSERT_OK(stm_alloc_free(a, gap, 1));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, gap, &p));
    STM_ASSERT_EQ(p, gap);
    STM_ASSERT_OK(ta_commit(a, 3));
    STM_ASSERT_ERR(stm_alloc_unreserve_joining(a, p), STM_EBUSY);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Holds (stm_alloc_pin, stm_alloc_barrier_raise). A pin keeps a PENDING
 * run from the sweep until its last unpin; the first commit after that
 * sweeps it. */
STM_TEST(alloc_a_pinned_run_waits_for_its_last_unpin) {
    make_tmp("pin");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0, q = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &q));
    STM_ASSERT_OK(stm_alloc_pin(a, p));
    STM_ASSERT_OK(stm_alloc_pin(a, p));
    STM_ASSERT_OK(stm_alloc_free(a, p, 1));
    STM_ASSERT_OK(stm_alloc_free(a, q, 1));
    STM_ASSERT_EQ(stm_alloc_pending_blocks(a), (uint64_t)16);
    STM_ASSERT_EQ(stm_alloc_pending_unheld_blocks(a), (uint64_t)8);
    STM_ASSERT_OK(ta_commit(a, 5));
    uint64_t len = 0;
    uint32_t rc = 7;
    STM_ASSERT_OK(stm_alloc_lookup(a, p, &len, &rc));
    STM_ASSERT_EQ(len, (uint64_t)8);
    STM_ASSERT_EQ(rc, 0u);
    STM_ASSERT_ERR(stm_alloc_lookup(a, q, NULL, NULL), STM_ENOENT);
    uint64_t r = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, p, &r));
    STM_ASSERT(r != p);

    STM_ASSERT_OK(stm_alloc_unpin(a, p));
    STM_ASSERT_OK(ta_commit(a, 6));
    STM_ASSERT_OK(stm_alloc_lookup(a, p, NULL, NULL));
    STM_ASSERT_OK(stm_alloc_unpin(a, p));
    STM_ASSERT_ERR(stm_alloc_unpin(a, p), STM_ENOENT);
    STM_ASSERT_OK(ta_commit(a, 7));
    STM_ASSERT_ERR(stm_alloc_lookup(a, p, NULL, NULL), STM_ENOENT);
    uint64_t t = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, p, &t));
    STM_ASSERT_EQ(t, p);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A pin needs a run starting at its block; a PENDING one will do. */
STM_TEST(alloc_a_pin_needs_a_run_at_its_block) {
    make_tmp("pin_run");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p));
    STM_ASSERT_ERR(stm_alloc_pin(a, stm_paddr_make(0, stm_paddr_offset(p) + 1u)),
                   STM_ENOENT);
    STM_ASSERT_ERR(stm_alloc_pin(a, stm_paddr_make(1, stm_paddr_offset(p))),
                   STM_EINVAL);
    STM_ASSERT_OK(stm_alloc_free(a, p, 1));
    STM_ASSERT_OK(stm_alloc_pin(a, p));
    STM_ASSERT_OK(ta_commit(a, 5));
    STM_ASSERT_OK(stm_alloc_lookup(a, p, NULL, NULL));
    STM_ASSERT_OK(stm_alloc_unpin(a, p));
    STM_ASSERT_OK(ta_commit(a, 6));
    STM_ASSERT_ERR(stm_alloc_pin(a, p), STM_ENOENT);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A barrier keeps what goes PENDING after it, by the order of the frees,
 * whatever gen a free is stamped with (the evacuation paths stamp the
 * authoritative one, here 1 against commits at 5); what went PENDING
 * before it is swept as ever. */
STM_TEST(alloc_a_barrier_keeps_what_goes_pending_after_it) {
    make_tmp("barrier");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t before = 0, after = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &before));
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &after));
    STM_ASSERT_OK(stm_alloc_free(a, before, 1));
    uint64_t t1 = 0, t2 = 0;
    STM_ASSERT_OK(stm_alloc_barrier_raise(a, &t1));
    STM_ASSERT_OK(stm_alloc_barrier_raise(a, &t2));
    STM_ASSERT(t1 != t2);
    STM_ASSERT_OK(stm_alloc_free(a, after, 1));
    STM_ASSERT_EQ(stm_alloc_pending_unheld_blocks(a), (uint64_t)8);
    STM_ASSERT_OK(ta_commit(a, 5));
    STM_ASSERT_ERR(stm_alloc_lookup(a, before, NULL, NULL), STM_ENOENT);
    uint32_t rc = 7;
    STM_ASSERT_OK(stm_alloc_lookup(a, after, NULL, &rc));
    STM_ASSERT_EQ(rc, 0u);

    STM_ASSERT_OK(stm_alloc_barrier_drop(a, t1));
    STM_ASSERT_ERR(stm_alloc_barrier_drop(a, t1), STM_ENOENT);
    STM_ASSERT_OK(ta_commit(a, 6));
    STM_ASSERT_OK(stm_alloc_lookup(a, after, NULL, NULL));
    STM_ASSERT_OK(stm_alloc_barrier_drop(a, t2));
    STM_ASSERT_EQ(stm_alloc_pending_unheld_blocks(a), (uint64_t)8);
    STM_ASSERT_OK(ta_commit(a, 7));
    STM_ASSERT_ERR(stm_alloc_lookup(a, after, NULL, NULL), STM_ENOENT);
    STM_ASSERT_EQ(stm_alloc_pending_blocks(a), (uint64_t)0);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Allocators tell themselves apart. */
STM_TEST(alloc_serials_differ) {
    make_tmp("serial");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t sa = stm_alloc_serial(a);
    stm_alloc_close(a);
    stm_alloc *b = make_fresh_alloc(d);
    STM_ASSERT(sa != 0);
    STM_ASSERT(stm_alloc_serial(b) != 0);
    STM_ASSERT(stm_alloc_serial(b) != sa);
    STM_ASSERT_EQ(stm_alloc_serial(NULL), (uint64_t)0);
    stm_alloc_close(b);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A device of `bytes` holding nothing but `byte`. */
static void fill_device(const char *path, uint64_t bytes, uint8_t byte)
{
    FILE *f = fopen(path, "wb");
    STM_ASSERT(f != NULL);
    if (!f) return;
    static uint8_t chunk[65536];
    memset(chunk, byte, sizeof chunk);
    for (uint64_t done = 0; done < bytes; ) {
        size_t n = bytes - done < sizeof chunk ? (size_t)(bytes - done) : sizeof chunk;
        STM_ASSERT_EQ(fwrite(chunk, 1, n, f), n);
        done += n;
    }
    STM_ASSERT_EQ(fclose(f), 0);
}

static bool device_holds_only(const char *path, uint64_t bytes, uint8_t byte)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    static uint8_t chunk[65536];
    uint64_t seen = 0;
    bool same = true;
    size_t n;
    while (same && (n = fread(chunk, 1, sizeof chunk, f)) > 0) {
        for (size_t i = 0; i < n; i++)
            if (chunk[i] != byte) { same = false; break; }
        seen += n;
    }
    fclose(f);
    return same && seen == bytes;
}

/* The geometry check answers what stm_alloc_create does on a device laid
 * out at that size, at each rule's edge, and a create it refuses leaves the
 * device as it was: before the check the data-area rule refused only after
 * the bootstrap pool was written. */
STM_TEST(alloc_check_geometry_agrees_with_create) {
    const uint64_t K = STM_UB_SIZE, M = UINT64_C(1024) * 1024u;
    const uint64_t L = STM_DEVICE_MIN_BYTES;
    /* Bootstrap pool + data area: the layout less 1 MiB ahead, 512 KiB behind. */
    const uint64_t room = L - STM_BOOTSTRAP_OFFSET - 2u * (uint64_t)STM_LABEL_SIZE;
    const uint64_t node0 = (uint64_t)STM_BOOTSTRAP_DATA_START_BLOCK * K;
    const uint64_t node = (uint64_t)STM_BOOTSTRAP_NODE_BLOCKS * K;
    const struct { uint64_t layout, boot; stm_status want; } cases[] = {
        { L,        room - K,         STM_OK     },  /* one data block */
        { L,        room,             STM_ENOSPC },  /* none: the bootstrap rule admits it */
        { L,        room + K,         STM_ENOSPC },
        { L,        4u * M + 512u,    STM_EINVAL },  /* not whole 4 KiB blocks */
        { L,        0,                STM_ENOSPC },  /* the default, 64 MiB */
        { L,        node0 + node,     STM_OK     },  /* one node */
        { L,        node0 + node - K, STM_ENOSPC },  /* no node */
        { L,        node0,            STM_ENOSPC },
        { L - K,    4u * M,           STM_EINVAL },  /* under the labels' minimum */
        { L + 6000, room,             STM_OK     },  /* a layout not whole blocks */
        { L + 6000, room + K,         STM_ENOSPC },
        { 66u * M,  0,                STM_OK     },  /* the default, with room */
        { 65u * M + M / 2u, 0,        STM_ENOSPC },  /* the default, filling it */
    };
    uint64_t pool_uuid[2]   = { 0xA1A1A1A1A1A1A1A1ULL, 0xB2B2B2B2B2B2B2B2ULL };
    uint64_t device_uuid[2] = { 0xC3C3C3C3C3C3C3C3ULL, 0xD4D4D4D4D4D4D4D4ULL };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint64_t boot = 0;
        STM_ASSERT_ERR(stm_alloc_check_geometry(cases[i].layout, cases[i].boot, &boot),
                       cases[i].want);
        make_tmp("ckgeom");
        fill_device(g_tmp_path, cases[i].layout, 0x5A);
        stm_bdev_open_opts opts = stm_bdev_open_opts_default();
        stm_bdev *d = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
        if (!d) continue;
        STM_ASSERT_EQ(stm_bdev_layout_bytes(d), cases[i].layout);
        stm_alloc *a = NULL;
        stm_status s = stm_alloc_create(d, pool_uuid, device_uuid, cases[i].boot, &a);
        if (s != (stm_status)cases[i].want)
            fprintf(stderr, "case %zu: layout %llu boot %llu: create %d, want %d\n", i,
                    (unsigned long long)cases[i].layout,
                    (unsigned long long)cases[i].boot, (int)s, (int)cases[i].want);
        STM_ASSERT_ERR(s, cases[i].want);
        if (s == STM_OK && a) {
            stm_alloc_stats st;
            STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
            STM_ASSERT_EQ(st.data_first_block, (STM_BOOTSTRAP_OFFSET + boot) / K);
            stm_alloc_close(a);
        }
        stm_bdev_close(d);
        if (s != STM_OK)
            STM_ASSERT_TRUE(device_holds_only(g_tmp_path, cases[i].layout, 0x5A));
        unlink(g_tmp_path);
    }

    /* The node bound, asked of the arithmetic alone (a device past 7 GiB). */
    const uint64_t big = UINT64_C(16) * 1024u * M;
    const uint64_t most = node0 + (uint64_t)STM_BOOTSTRAP_MAX_NODES * node;
    STM_ASSERT_OK(stm_alloc_check_geometry(big, most, NULL));
    STM_ASSERT_OK(stm_alloc_check_geometry(big, most + node - K, NULL));
    STM_ASSERT_ERR(stm_alloc_check_geometry(big, most + node, NULL), STM_ENOTSUPPORTED);
}

/* Each kind of change alone in its commit, after which every record is compared
 * with the tree, and what changes no record writes nothing. */
STM_TEST(alloc_every_change_reaches_the_tree) {
    make_tmp("touch");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0, q = 0, r = 0, was = 0, now = 0, token = 0;
    STM_ASSERT_OK(ta_commit(a, 10));
    STM_ASSERT_OK(ta_root(a, &was, NULL));
    STM_ASSERT(was != 0);
    bool more = true;
    for (uint32_t step = 0; more; step++) {
        const uint64_t gen = 12u + 2u * step;
        bool writes = true;
        stm_status s = STM_OK;
        switch (step) {
        case 0:  s = stm_alloc_reserve(a, 8u, 0, &p); break;
        case 1:  s = stm_alloc_reserve(a, 4u, 0, &q); break;
        case 2:  s = stm_alloc_ref(a, p); break;
        case 3:  s = stm_alloc_free(a, p, gen); break;          /* 2 -> 1 */
        case 4:  s = stm_alloc_pin(a, p); writes = false; break;
        case 5:  s = stm_alloc_free(a, p, gen); break;          /* pending */
        case 6:  writes = false; break;                         /* held: no sweep */
        case 7:  s = stm_alloc_unpin(a, p); break;              /* swept */
        case 8:  writes = false; break;
        case 9:  s = stm_alloc_reserve(a, 2u, 0, &r); break;
        case 10: s = stm_alloc_unreserve(a, r); break;
        case 11: s = stm_alloc_barrier_raise(a, &token); writes = false; break;
        case 12: s = stm_alloc_free(a, q, gen); break;
        case 13: writes = false; break;
        case 14: s = stm_alloc_barrier_drop(a, token); break;   /* swept */
        case 15: s = stm_alloc_dirty_reserve(a, 4u); writes = false; break;
        case 16: s = stm_alloc_ref(a, q) == STM_ENOENT ? STM_OK : STM_EIO;
                 writes = false; break;
        default: writes = more = false; break;
        }
        STM_ASSERT_OK(s);
        STM_ASSERT_OK(ta_commit(a, gen));
        STM_ASSERT_OK(ta_root(a, &now, NULL));
        if ((now != was) != writes) printf("  info: step %u\n", step);
        STM_ASSERT_EQ(now != was, writes);
        was = now;
    }
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Every record of a written tree names the device's number, and so does the seal
 * of its nodes: with the last run gone the number still stays. */
STM_TEST(alloc_a_written_tree_keeps_the_device_number) {
    make_tmp("number");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    STM_ASSERT_OK(stm_alloc_set_device_id(a, 0));                /* nothing yet */
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &p));
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_OK(stm_alloc_free(a, p, 4));
    STM_ASSERT_OK(ta_commit(a, 4));
    STM_ASSERT_OK(ta_commit(a, 6));
    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.n_allocated_ranges, 0u);
    STM_ASSERT_EQ(st.n_pending_ranges, 0u);
    STM_ASSERT_ERR(stm_alloc_set_device_id(a, 1), STM_EBUSY);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The places of the tree's nodes have the device's number, as its records do, also
 * where it is told after the key. */
STM_TEST(alloc_a_number_told_after_the_key_is_in_the_trees_places) {
    make_tmp("told_after");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    STM_ASSERT_OK(stm_alloc_set_device_id(a, 3));
    uint64_t p = 0, root = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &p));
    STM_ASSERT_EQ(stm_paddr_device(p), 3u);
    STM_ASSERT_OK(ta_commit(a, 2));
    STM_ASSERT_OK(ta_root(a, &root, NULL));
    STM_ASSERT_EQ(stm_paddr_device(root), 3u);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A commit at `gen` that leaves the sweep `room` nodes of the pool, UINT64_MAX: all
 * there are. The nodes it took, those of what was due with them. ta_commit_in holds
 * it to the room. */
static uint64_t ta_commit_leaving(stm_alloc *a, uint64_t gen, uint64_t room)
{
    stm_bootstrap *b = stm_alloc_bootstrap(a);
    stm_tree_image_root r;
    stm_bootstrap_commit_defer_begin(b, gen);
    const uint64_t spare = stm_bootstrap_commit_spare(b);
    STM_ASSERT(spare > 8u && spare != UINT64_MAX);
    STM_ASSERT_OK(stm_alloc_flush(a, gen, room < spare ? spare - room : 0u, &r));
    const uint64_t took = spare - stm_bootstrap_commit_spare(b);
    STM_ASSERT_OK(stm_bootstrap_commit(b, gen));
    STM_ASSERT_OK(stm_bootstrap_commit_defer_stage(b));
    stm_bootstrap_commit_defer_finalize(b);
    STM_ASSERT_OK(stm_alloc_finalize(a));
    return took;
}

static void ta_commit_in(stm_alloc *a, uint64_t gen, uint64_t room)
{
    const uint64_t took = ta_commit_leaving(a, gen, room);
    STM_ASSERT_TRUE(room == UINT64_MAX || took <= room);
}

/* With room for two leaves only, each sweep goes on where the last one stopped: a
 * run at the top of the device comes back though a hold lets go of others in the
 * two lowest leaves before every commit, which are all a sweep that began at the
 * bottom would ever take. And what lies below the place it stopped at goes in the
 * lap after. */
STM_TEST(alloc_a_sweep_goes_round) {
    enum { RUNS = 2600, LOW = 2, APART = 700, MOST = 32 };
    make_tmp("round");
    stm_bdev *d = open_fresh_device();
    STM_ASSERT_OK(stm_bdev_resize(d, 2u * TEST_DEVICE_BYTES));    /* a run is two blocks */
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t *p = calloc(RUNS, sizeof *p);
    STM_ASSERT(p != NULL);
    for (unsigned i = 0; i < RUNS; i++)
        STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &p[i]));
    STM_ASSERT_OK(ta_commit(a, 2));
    for (unsigned i = 0; i < MOST * LOW; i++) {
        const uint64_t at = p[i / LOW + i % LOW * APART];
        STM_ASSERT_OK(stm_alloc_pin(a, at));
        STM_ASSERT_OK(stm_alloc_free(a, at, 4));
    }
    for (unsigned i = RUNS / 2u; i < RUNS; i += 2u)
        STM_ASSERT_OK(stm_alloc_free(a, p[i], 4));
    STM_ASSERT_OK(ta_commit(a, 4));
    uint64_t gen = 6;
    unsigned commits = 0, low = 0;
    uint64_t blocks = stm_alloc_swept_blocks(a), was = 0;
    for (bool there = true; there && commits < MOST; commits++, gen += 2u) {
        for (unsigned k = 0; k < LOW; k++, low++)
            STM_ASSERT_OK(stm_alloc_unpin(a, p[low / LOW + low % LOW * APART]));
        stm_alloc_stats st, now;
        STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
        ta_commit_in(a, gen, 3u);
        STM_ASSERT_OK(stm_alloc_stats_get(a, &now));
        STM_ASSERT_TRUE(now.n_pending_ranges < st.n_pending_ranges);
        was    = blocks;
        blocks = stm_alloc_swept_blocks(a);
        STM_ASSERT_EQ(blocks - was, st.data_pending_blocks - now.data_pending_blocks);
        uint32_t refs = 0;
        uint64_t len = 0;
        const stm_status s = stm_alloc_lookup(a, p[RUNS - 2u], &len, &refs);
        STM_ASSERT_TRUE(s == STM_OK || s == STM_ENOENT);
        there = s == STM_OK;
    }
    stm_test_info("the last run went with commit %u", commits);
    STM_ASSERT_TRUE(commits > 1u && commits < 8u);
    for (; low < MOST * LOW; low++)
        STM_ASSERT_OK(stm_alloc_unpin(a, p[low / LOW + low % LOW * APART]));
    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_TRUE(st.n_pending_ranges > 8u);
    for (commits = 0; st.n_pending_ranges != 0u; commits++, gen += 2u) {
        STM_ASSERT_TRUE(commits < 8u);
        ta_commit_in(a, gen, 3u);
        STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    }
    free(p);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A commit's sweep takes the nodes it is left and no more: with few of them some
 * entries go and the others wait, with none all of them, and the flush fails in
 * neither. In whatever order they were freed, those that go lie side by side, and a
 * leaf is paid for once. A flush kept for the retry sweeps nothing: a run let go of meanwhile
 * stays, and the retry has the tree of the attempt. */
STM_TEST(alloc_a_sweep_takes_the_room_it_is_left) {
    enum { RUNS = 2600 };
    make_tmp("room");
    stm_bdev *d = open_fresh_device();
    STM_ASSERT_OK(stm_bdev_resize(d, 2u * TEST_DEVICE_BYTES));    /* a run is two blocks */
    stm_alloc *a = make_fresh_alloc(d);
    stm_bootstrap *b = stm_alloc_bootstrap(a);
    uint64_t *p = calloc(RUNS, sizeof *p);
    STM_ASSERT(p != NULL);
    for (unsigned i = 0; i < RUNS; i++)
        STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &p[i]));
    STM_ASSERT_OK(ta_commit(a, 2));
    for (unsigned i = 0; i < RUNS / 2u; i++)
        STM_ASSERT_OK(stm_alloc_free(a, p[2u * (i * 577u % (RUNS / 2u))], 4));
    (void)ta_commit_leaving(a, 4, 0);       /* a sweep with room for all needs no order */
    stm_alloc_stats st;
    uint64_t gen = 6, left = RUNS / 2u;
    static const uint64_t room[] = { 0, 2, 3, UINT64_MAX };
    for (size_t leg = 0; leg < sizeof room / sizeof room[0]; leg++, gen += 2u) {
        bool same = false;
        ta_commit_in(a, gen, room[leg]);
        STM_ASSERT_OK(stm_alloc_check(a, &same));
        STM_ASSERT_TRUE(same);
        STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
        stm_test_info("with %lld nodes left %llu of %llu went", (long long)room[leg],
                      (unsigned long long)(left - st.n_pending_ranges),
                      (unsigned long long)left);
        STM_ASSERT_EQ(st.n_pending_ranges == left, leg == 0u);
        STM_ASSERT_TRUE(leg == 0u || left - st.n_pending_ranges >= 32u);
        STM_ASSERT_EQ(st.n_pending_ranges == 0u, room[leg] == UINT64_MAX);
        left = st.n_pending_ranges;
    }
    stm_tree_image_root one, two;
    STM_ASSERT_OK(stm_alloc_pin(a, p[1]));
    STM_ASSERT_OK(stm_alloc_free(a, p[1], gen));
    STM_ASSERT_OK(ta_commit(a, gen));
    gen += 2u;
    STM_ASSERT_OK(stm_alloc_free(a, p[3], gen));
    STM_ASSERT_OK(stm_alloc_flush(a, gen, 0, &one));
    stm_alloc_keep(a, true);
    STM_ASSERT_OK(stm_alloc_unpin(a, p[1]));
    STM_ASSERT_OK(stm_alloc_flush(a, gen, 0, &two));
    STM_ASSERT(one.paddr == two.paddr && one.gen == two.gen &&
               memcmp(one.csum, two.csum, sizeof one.csum) == 0);
    STM_ASSERT_OK(stm_bootstrap_commit(b, gen));
    STM_ASSERT_OK(stm_alloc_finalize(a));
    STM_ASSERT_OK(ta_commit(a, gen + 2u));
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.n_pending_ranges, 0u);
    free(p);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* What a commit that failed leaves: the sweep it did, and the tree of the commit
 * before it, which is the one to name for a device that is left out. The next
 * commit writes what this one would have. */
STM_TEST(alloc_a_flush_given_up_leaves_the_tree_before) {
    make_tmp("abort");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    uint64_t p = 0, q = 0, live = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &p));
    STM_ASSERT_OK(ta_commit(a, 1));
    stm_tree_image_root was, now, next;
    stm_bootstrap_stats st;
    STM_ASSERT_OK(stm_alloc_get_tree_root(a, &was));
    STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(a), &st));
    live = st.allocated_nodes - st.pending_nodes;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &q));
    STM_ASSERT_OK(stm_alloc_free(a, p, 2));
    for (uint64_t gen = 3; gen < 6u; gen++) {
        STM_ASSERT_OK(stm_alloc_flush(a, gen, 0, &next));
        STM_ASSERT(next.paddr != was.paddr);
        STM_ASSERT_OK(stm_alloc_get_tree_root(a, &now));
        STM_ASSERT_MEM_EQ(&now, &was, sizeof was);
        stm_alloc_abort(a);
        STM_ASSERT_OK(stm_alloc_verify(a));
        STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(a), &st));
        STM_ASSERT_EQ(st.allocated_nodes - st.pending_nodes, live);
        STM_ASSERT_OK(stm_alloc_finalize(a));           /* nothing is open */
    }
    STM_ASSERT_OK(ta_commit(a, 7));
    STM_ASSERT_OK(stm_alloc_get_tree_root(a, &now));
    STM_ASSERT(now.paddr != was.paddr);
    STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(a), &st));
    STM_ASSERT_EQ(st.allocated_nodes - st.pending_nodes, live);
    STM_ASSERT_OK(stm_alloc_load(a, &now));
    uint32_t refs = 0;
    uint64_t len = 0;
    STM_ASSERT_ERR(stm_alloc_lookup(a, p, &len, &refs), STM_ENOENT);
    STM_ASSERT_OK(stm_alloc_lookup(a, q, &len, &refs));
    STM_ASSERT_EQ(len, 4u);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

enum { REFUSE_RUNS = 900 };

typedef struct {
    uint64_t at;
    uint32_t refs;                      /* 0: freed */
} refused_range;

/* The allocator holds what the model does: its counts, a scan's and each range. */
static void refused_compare(stm_alloc *a, const refused_range *r, unsigned n)
{
    stm_alloc_stats st, scan;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_OK(stm_alloc_stats_scan_for_test(a, &scan));
    STM_ASSERT_EQ(scan.n_allocated_ranges, st.n_allocated_ranges);
    STM_ASSERT_EQ(scan.n_pending_ranges, st.n_pending_ranges);
    STM_ASSERT_EQ(scan.data_allocated_blocks, st.data_allocated_blocks);
    STM_ASSERT_EQ(scan.data_pending_blocks, st.data_pending_blocks);
    unsigned live = 0, wrong = 0;
    for (unsigned i = 0; i < n; i++) {
        uint64_t len = 0;
        uint32_t refs = 0;
        if (r[i].refs == 0u) continue;
        live++;
        if (stm_alloc_lookup(a, r[i].at, &len, &refs) != STM_OK ||
            refs != r[i].refs)
            wrong++;
    }
    STM_ASSERT_EQ(wrong, 0u);
    STM_ASSERT_EQ(st.n_allocated_ranges, (uint64_t)live);
}

/* Reservations, references, frees, commits with their sweeps and a load, with
 * memory refused to the tree now and then: each one done is counted, each one
 * refused changed nothing, and no block is given out twice. */
STM_TEST(alloc_refused_memory_loses_no_run) {
    make_tmp("refused");
    stm_bdev *d = open_fresh_device();
    stm_alloc *a = make_fresh_alloc(d);
    refused_range *r = calloc(REFUSE_RUNS, sizeof *r);
    STM_ASSERT(r != NULL);
    enum { RESERVE, REF, FREE, COMMIT, OPS };
    unsigned got = 0, done[OPS] = { 0 }, refused[OPS] = { 0 }, twice = 0;
    uint64_t gen = 2;
    for (unsigned i = 0; i < 2u * REFUSE_RUNS; i++) {
        const unsigned op = i % 50u == 49u ? COMMIT
                          : i % 2u == 0u ? RESERVE : i % 5u == 1u ? REF : FREE;
        const unsigned k = got ? i * 7u % got : 0u;
        stm_tree_image_root root;
        uint64_t at = 0;
        stm_status s = STM_OK;
        if ((op == REF || op == FREE) && (!got || r[k].refs == 0u)) continue;
        stm_btree_refuse_allocations_for_test(i % 11u, 1u + i % 3u);
        if (op == RESERVE) s = stm_alloc_reserve(a, 1u, 0, &at);
        if (op == REF)     s = stm_alloc_ref(a, r[k].at);
        if (op == FREE)    s = stm_alloc_free(a, r[k].at, gen - 1u);
        if (op == COMMIT)  s = stm_alloc_flush(a, gen, 0, &root);
        stm_btree_refuse_allocations_for_test(0, 0);
        if (s != STM_OK) {
            STM_ASSERT_ERR(s, STM_ENOMEM);
            refused[op]++;
            if (op == COMMIT) {
                stm_alloc_abort(a);
                refused_compare(a, r, got);
            }
            continue;
        }
        done[op]++;
        if (op == RESERVE) {
            for (unsigned j = 0; j < got; j++)
                if (r[j].refs != 0u && r[j].at == at) twice++;
            r[got++] = (refused_range){ .at = at, .refs = 1u };
        }
        if (op == REF)  r[k].refs++;
        if (op == FREE) r[k].refs--;
        if (op == COMMIT) {
            STM_ASSERT_OK(stm_bootstrap_commit(stm_alloc_bootstrap(a), gen));
            STM_ASSERT_OK(stm_alloc_finalize(a));
            gen++;
            refused_compare(a, r, got);
        }
    }
    STM_ASSERT_EQ(twice, 0u);
    for (unsigned op = 0; op < OPS; op++)
        STM_ASSERT_TRUE(done[op] > 0u && refused[op] > 0u);
    refused_compare(a, r, got);

    /* With no memory refused two commits sweep the last frees, and a load of what
     * they wrote changes nothing, however often it is refused first. */
    STM_ASSERT_OK(ta_commit(a, gen));
    STM_ASSERT_OK(ta_commit(a, gen + 1u));
    stm_alloc_stats st;
    STM_ASSERT_OK(stm_alloc_stats_get(a, &st));
    STM_ASSERT_EQ(st.n_pending_ranges, 0u);
    stm_tree_image_root now;
    STM_ASSERT_OK(stm_alloc_get_tree_root(a, &now));
    unsigned loads = 0;
    for (uint64_t after = 0;; after = after * 2u + 1u, loads++) {
        stm_btree_refuse_allocations_for_test(after, 1u);
        const stm_status s = stm_alloc_load(a, &now);
        stm_btree_refuse_allocations_for_test(0, 0);
        refused_compare(a, r, got);
        if (s == STM_OK) break;
        STM_ASSERT_ERR(s, STM_ENOMEM);
    }
    STM_ASSERT_TRUE(loads > 3u);
    free(r);
    stm_alloc_close(a);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST_MAIN("alloc")
