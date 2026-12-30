/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Multi-device commit + quorum tests (Phase 5 chunk P5-2).
 *
 *   see specs/quorum.tla             -- formal spec.
 *   see docs/ARCHITECTURE.md section 5.5-section 5.8 -- quorum semantics.
 *
 * Each test constructs an N=3 pool (three tmp files backing three
 * stm_bdevs), drives the sync-layer 2-phase commit protocol across
 * them, and asserts the key properties:
 *
 *   - happy-path roundtrip: commit → close → reopen → state persists.
 *   - quorum fault tolerance: corrupt 1 of 3 devices' UBs; mount
 *     still succeeds via the remaining 2 devices' quorum.
 *   - sub-quorum refusal: corrupt 2 of 3; mount fails cleanly with
 *     STM_EQUORUM.
 *   - orphan-ahead-of-quorum (quorum.tla OrphansNotAuthoritative):
 *     simulate a partial Phase 3 where only 1 of 3 devices took the
 *     final write; mount sees the reservation gen (on 3 devices) as
 *     authoritative and the ahead-of-quorum device's final UB as an
 *     orphan that gets overwritten on the next commit.
 */

#include "tharness.h"
#include "test_cx.h"
#include "../src/snapshot/dead_tree.h"

#include <stratum/alloc.h>
#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/bootstrap.h>
#include <stratum/btree_engine.h>
#include <stratum/btree_store.h>
#include <stratum/cas.h>
#include <stratum/cas_testing.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/hash.h>
#include <stratum/keyfile.h>
#include <stratum/pool.h>
#include <stratum/scrub.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TEST_DEVICE_BYTES      (UINT64_C(16) * 1024u * 1024u)
/* The device ops stm_sb_join_device makes (four label clears, a flush,
 * four identity copies, a flush), ahead of anything an add's commit does
 * to the added device. */
#define JOIN_DEVICE_OPS 10
#define TEST_BOOTSTRAP_BYTES   (UINT64_C(8)  * 1024u * 1024u)
#define NDEV                    3

static const uint64_t POOL_UUID[2] = { 0xabcd1234, 0x5678ef01 };

/* No opener clears its out pointer on failure: a test that reopens into
 * the variable of a handle it closed would, on a failed reopen, close the
 * freed handle again and crash the suite instead of naming the test. */
static void drop_sync(stm_sync **s)   { stm_sync_close(*s);  *s = NULL; }
static void drop_alloc(stm_alloc **a) { stm_alloc_close(*a); *a = NULL; }
static void drop_pool(stm_pool **p)   { stm_pool_close(*p);  *p = NULL; }

/* Per-device UUIDs (base + device index). */
static const uint64_t DEV_UUID_LO[NDEV] = {
    0x0001, 0x0002, 0x0003
};
static const uint64_t DEV_UUID_HI = 0xfedcba9876543210ULL;

static char g_paths[NDEV][256];

/* The size open_bdevs, open_multi_allocs and make_multi_pool give each
 * device; a test that needs more sets it and puts it back. */
static uint64_t g_dev_bytes = TEST_DEVICE_BYTES;

static void make_paths(const char *tag)
{
    for (size_t i = 0; i < NDEV; i++) {
        snprintf(g_paths[i], sizeof g_paths[i],
                 "%s/stm_v2_sync_multi_%s_%d_%zu.bin", stm_test_dir(),
                 tag, (int)getpid(), i);
        unlink(g_paths[i]);
    }
}

static void unlink_paths(void)
{
    for (size_t i = 0; i < NDEV; i++) unlink(g_paths[i]);
}

static void open_bdevs(stm_bdev *out[NDEV])
{
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &out[i]));
        STM_ASSERT_OK(stm_bdev_resize(out[i], g_dev_bytes));
    }
}

static void close_bdevs(stm_bdev *bds[NDEV])
{
    for (size_t i = 0; i < NDEV; i++) stm_bdev_close(bds[i]);
}

/* The state that make_multi_pool gives device 1. */
static stm_device_state g_second_state = STM_DEV_STATE_ONLINE;

static stm_pool *make_multi_pool(stm_bdev *bds[NDEV])
{
    stm_pool_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.pool_uuid[0] = POOL_UUID[0];
    opts.pool_uuid[1] = POOL_UUID[1];
    opts.device_count = NDEV;
    for (size_t i = 0; i < NDEV; i++) {
        opts.devices[i].uuid[0]    = DEV_UUID_LO[i];
        opts.devices[i].uuid[1]    = DEV_UUID_HI;
        opts.devices[i].size_bytes = g_dev_bytes;
        opts.devices[i].role       = STM_DEV_ROLE_DATA;
        opts.devices[i].class_     = STM_DEV_CLASS_SSD;
        opts.devices[i].state      = i == 1 ? g_second_state : STM_DEV_STATE_ONLINE;
        opts.devices[i].bdev       = bds[i];
    }
    stm_pool *p = NULL;
    STM_ASSERT_OK(stm_pool_open(&opts, &p));
    return p;
}

static stm_hybrid_keys g_wk;
static bool g_wk_initialized = false;

static const stm_hybrid_keys *make_wk(void)
{
    if (!g_wk_initialized) {
        STM_ASSERT_OK(stm_crypto_init());
        STM_ASSERT_OK(stm_hybrid_keygen(g_wk.pk, g_wk.sk));
        g_wk_initialized = true;
    }
    return &g_wk;
}

/* ========================================================================= */
/* Happy path.                                                                */
/* ========================================================================= */

STM_TEST(sync_multi_3dev_roundtrip) {
    make_paths("roundtrip");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    /* Fresh pool: create + first commit. Final UB at gen=1 on all 3
     * devices (1-phase for the fresh case). Quorum = 2/3 confirmations
     * required; all 3 online, so quorum trivially met. */
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));

    /* Reserve + commit. Post-commit: auth=1, current_gen=3. */
    uint64_t paddr = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &paddr));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen,    1u);
    STM_ASSERT_EQ(info.current_gen, 3u);

    /* Second commit is 2-phase. Reservation at 2, final at 3. auth=3. */
    STM_ASSERT_OK(stm_alloc_reserve(a, 8u, 0, &paddr));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen,    3u);
    STM_ASSERT_EQ(info.current_gen, 5u);

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Remount: every device should have a UB at gen=3 (final). Scan
     * picks that as auth. Claim writes to gen=4, auth_gen=4. */
    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));
    STM_ASSERT_OK(stm_sync_info_get(s2, &info));
    STM_ASSERT_EQ(info.mount_max_durable_gen, 3u);
    STM_ASSERT_EQ(info.auth_gen,              4u);
    STM_ASSERT_EQ(info.current_gen,           6u);

    stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* ========================================================================= */
/* Quorum fault tolerance.                                                    */
/* ========================================================================= */

/* Overwrite every label region on one device with zeros: its ring and
 * its identity record are gone, mount_scan returns STM_ENOENT for it and
 * stm_sb_identity_read STM_ENOENT. */
static void wipe_device_labels(const char *path)
{
    FILE *f = fopen(path, "rb+");
    STM_ASSERT(f != NULL);
    if (!f) return;
    uint64_t offsets[STM_LABELS_PER_DEVICE];
    STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, offsets));
    void *zeros = calloc(1, STM_LABEL_SIZE);
    STM_ASSERT(zeros != NULL);
    for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++) {
        STM_ASSERT_EQ(fseeko(f, (off_t)offsets[li], SEEK_SET), 0);
        STM_ASSERT_EQ(fwrite(zeros, 1, STM_LABEL_SIZE, f),
                      (size_t)STM_LABEL_SIZE);
    }
    free(zeros);
    fclose(f);
}

static uint64_t total_writes1(stm_bdev *d);
static uint64_t total_writes(stm_bdev *bds[NDEV]);

/* A device that lost its labels lost its identity with them (vote 165):
 * nothing places it, so its slot is missing whatever it held, and the
 * writable open refuses STM_EROFS, writing nothing (a session writing a
 * device no later open places would count confirmations no open keeps).
 * Opened read-only, every device then read-only, the pool mounts at the
 * last committed final from the quorum of the other two. Control, one
 * variable away: no wipe, the writable open claims gen 4. */
STM_TEST(sync_multi_mount_survives_single_device_loss_read_only) {
    for (int wipe = 0; wipe < 2; wipe++) {
        make_paths(wipe ? "1loss" : "1lossc");
        stm_bdev *bds[NDEV] = {0};
        open_bdevs(bds);
        stm_pool *pool = make_multi_pool(bds);

        stm_alloc *a = NULL;
        STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                         (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                         TEST_BOOTSTRAP_BYTES, &a));
        stm_sync *s = NULL;
        STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
        STM_ASSERT_OK(stm_sync_commit(s));
        /* CF-4 B: a content-identical commit clean-skips, so DIRTY the
         * second commit (a reserve) for a real 2-phase at auth=3. */
        { uint64_t dp = 0; STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp)); }
        STM_ASSERT_OK(stm_sync_commit(s));   /* 2-phase. auth=3 post-commit. */

        stm_sync_close(s);
        stm_alloc_close(a);
        stm_pool_close(pool);
        close_bdevs(bds);

        if (wipe) wipe_device_labels(g_paths[2]);

        open_bdevs(bds);
        pool = make_multi_pool(bds);
        stm_alloc *a2 = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
        stm_sync *s2 = NULL;
        uint64_t w0 = 0, w1 = 0;
        for (size_t i = 0; i < NDEV; i++) w0 += total_writes1(bds[i]);
        stm_status os = stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2);
        for (size_t i = 0; i < NDEV; i++) w1 += total_writes1(bds[i]);
        stm_sync_info info;
        if (!wipe) {
            STM_ASSERT_OK(os);
            if (s2) {
                STM_ASSERT_OK(stm_sync_info_get(s2, &info));
                STM_ASSERT_EQ(info.mount_max_durable_gen, 3u);
                STM_ASSERT_EQ(info.auth_gen,              4u);
            }
        } else {
            STM_ASSERT_ERR(os, STM_EROFS);
            STM_ASSERT(s2 == NULL);
            STM_ASSERT_EQ(w1 - w0, 0u);
        }
        drop_sync(&s2);
        drop_alloc(&a2);
        drop_pool(&pool);
        close_bdevs(bds);

        if (wipe) {
            for (size_t i = 0; i < NDEV; i++) {
                stm_bdev_open_opts bo = stm_bdev_open_opts_default();
                bo.read_only = true;
                STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &bds[i]));
            }
            pool = make_multi_pool(bds);
            STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
            STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));
            if (s2) {
                STM_ASSERT_OK(stm_sync_info_get(s2, &info));
                STM_ASSERT(info.read_only);
                STM_ASSERT_EQ(info.mount_max_durable_gen, 3u);
            }
            drop_sync(&s2);
            drop_alloc(&a2);
            drop_pool(&pool);
            close_bdevs(bds);
        }
        unlink_paths();
    }
}

STM_TEST(sync_multi_mount_refuses_sub_quorum) {
    /* Lose 2 of 3 devices. Only 1 device has valid UBs — below
     * quorum=2. Mount must refuse with STM_EQUORUM. */
    make_paths("2loss");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Wipe devices 1 AND 2. */
    wipe_device_labels(g_paths[1]);
    wipe_device_labels(g_paths[2]);

    /* Remount: quorum = 2; only dev 0 has valid UB (1 device). Fails. */
    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_ERR(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2), STM_EQUORUM);
    STM_ASSERT(s2 == NULL);

    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

STM_TEST(sync_multi_mount_all_blank_returns_enoent) {
    /* Pool where every device has a bootstrap but no committed UB:
     * e.g., a format crashed before the first sync_commit landed.
     * Scan returns STM_ENOENT per device; sync_open returns STM_ENOENT
     * (caller must format fresh). */
    make_paths("blank");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    /* alloc_create on device 0 lays down the bootstrap, but we don't
     * call sync_commit, so no UB is written. */
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_ERR(stm_sync_open(pool, a, make_wk(), NULL, NULL, &s), STM_ENOENT);
    STM_ASSERT(s == NULL);

    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

STM_TEST(sync_multi_commit_writes_every_device_ub) {
    /* After a commit, each device's ring should carry the final UB
     * at the commit's target_gen. Directly verify via stm_sb_label_read
     * on each bdev. */
    make_paths("every");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Scan each device: each should have UB at gen=1 (fresh first
     * commit, 1-phase). */
    for (size_t i = 0; i < NDEV; i++) {
        stm_uberblock ub;
        uint32_t lbl = 0, slot = 0;
        STM_ASSERT_OK(stm_sb_mount_scan(bds[i], &ub, &lbl, &slot));
        STM_ASSERT_EQ(stm_load_le64(ub.ub_gen), 1u);
        STM_ASSERT_EQ(stm_load_le16(ub.ub_device_id), (uint16_t)i);
        /* Device-specific: device_uuid matches this slot. */
        STM_ASSERT_EQ(stm_load_le64(ub.ub_device_uuid[0]), DEV_UUID_LO[i]);
        STM_ASSERT_EQ(stm_load_le64(ub.ub_device_uuid[1]), DEV_UUID_HI);
        /* Shared: pool_uuid, device_count, roster_hash identical. */
        STM_ASSERT_EQ(stm_load_le64(ub.ub_pool_uuid[0]), POOL_UUID[0]);
        STM_ASSERT_EQ(stm_load_le16(ub.ub_device_count), (uint16_t)NDEV);
    }

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

STM_TEST(sync_multi_orphan_ahead_of_quorum_ignored_on_mount) {
    /* quorum.tla OrphansNotAuthoritative: a device ahead of quorum
     * (partial Phase 3 wrote to fewer than quorum devices) is
     * ignored at mount; the quorum gen (reservation) is authoritative.
     *
     * Setup: after a normal commit at gen=1 (fresh 1-phase), simulate
     * a commit attempt that reached reservation quorum at gen=2 but
     * only 1 of 3 devices got the final write at gen=3. Mount should
     * pick auth_gen based on the quorum-held reservation.
     *
     * Concretely we stage this by:
     *   1. Fresh pool, commit #1 (fresh 1-phase) → UB at gen=1 on all
     *      3 devices.
     *   2. Manually write a "reservation UB" at gen=2 to devices 0+1
     *      (2 of 3 = quorum) -- using stm_sb_ub_write_copies with a
     *      prototype from the in-RAM sync state.
     *   3. Manually write a "final UB" at gen=3 to device 0 only
     *      (orphan, below quorum).
     *   4. Remount. Expected: auth=2 (quorum at res), device 0's
     *      gen=3 UB is an orphan. Claim at 3 overwrites device 0's
     *      orphan (same gen). current_gen=5.
     *
     * This is a simplified version of the full fault-injection story
     * — good enough to validate the quorum computation and orphan
     * handling. */
    make_paths("orphan");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));    /* auth=1 on all 3 devices. */

    /* Read the gen=1 UB from device 0 — this will be our prototype
     * for synthetic gen-2 and gen-3 writes. */
    stm_uberblock proto;
    uint32_t dummy_lbl = 0, dummy_slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(bds[0], &proto, &dummy_lbl, &dummy_slot));
    STM_ASSERT_EQ(stm_load_le64(proto.ub_gen), 1u);

    /* Write "reservation" at gen=2 to devices 0 and 1 (quorum). */
    {
        stm_uberblock ub = proto;
        ub.ub_gen = stm_store_le64(2u);
        uint32_t slot = (uint32_t)(2u % STM_UB_SLOTS_PER_LABEL);
        /* Per-device fields filled in below */
        for (size_t i = 0; i < 2; i++) {
            stm_uberblock per = ub;
            per.ub_device_id = stm_store_le16((uint16_t)i);
            per.ub_device_uuid[0] = stm_store_le64(DEV_UUID_LO[i]);
            per.ub_device_uuid[1] = stm_store_le64(DEV_UUID_HI);
            STM_ASSERT_OK(stm_sb_ub_write_copies(bds[i], slot, &per));
        }
    }

    /* Write "final" at gen=3 to device 0 only (orphan; below quorum). */
    {
        stm_uberblock ub = proto;
        ub.ub_gen = stm_store_le64(3u);
        ub.ub_device_id = stm_store_le16(0);
        uint32_t slot = (uint32_t)(3u % STM_UB_SLOTS_PER_LABEL);
        STM_ASSERT_OK(stm_sb_ub_write_copies(bds[0], slot, &ub));
    }

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Remount. Per-device highest gens: dev0=3, dev1=2, dev2=1.
     * Valid gens sorted desc: [3, 2, 1]. Quorum=2. auth_gen = 2nd
     * largest = 2. Device 0 at gen=3 is an orphan. */
    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s2, &info));
    STM_ASSERT_EQ(info.mount_max_durable_gen, 2u);    /* reservation gen */
    STM_ASSERT_EQ(info.auth_gen,              3u);    /* post-claim at auth+1 */

    stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

STM_TEST(sync_multi_mount_tolerates_minority_content_divergence) {
    /* R14 P1 / ContentQuorumAtGen: one device diverges at auth_gen
     * while two agree. The majority is canonical; the minority is
     * treated as an orphan that the next commit will reconcile.
     * Mount must SUCCEED with the majority's content. */
    make_paths("minor");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Tamper device 1's alloc_root csum at the gen=1 slot so its
     * shared content diverges from devices 0+2. Recompute ub_csum so
     * the UB still decodes (stm_sb_ub_write_copies handles that), in
     * every copy. */
    {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        stm_bdev *d = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_paths[1], &bo, &d));
        stm_uberblock ub;
        uint32_t lbl, slot;
        STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &lbl, &slot));
        ub.ub_alloc_root.bp_csum[0] ^= 0xffu;
        (void)lbl;
        STM_ASSERT_OK(stm_sb_ub_write_copies(d, slot, &ub));
        stm_bdev_close(d);
    }

    /* Mount succeeds: 2-of-3 devices agree on original content, that's
     * content-quorum. Device 1's diverged UB is a minority orphan that
     * will be overwritten by the next commit. */
    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));
    STM_ASSERT(s2 != NULL);

    stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* A device whose own uberblock records another size for it than the
 * pool's roster does is laid out there by its own scan; the pool writes
 * it at the size the canonical roster records (vote 161), so the claim
 * lands at the recorded tail, and nothing at the tail the dissenting
 * copy names, which lies in the device's data area. */
STM_TEST(sync_multi_a_dissenting_copys_size_does_not_place_the_pools_writes) {
    make_paths("dissize");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    const uint64_t forged = TEST_DEVICE_BYTES - UINT64_C(1024) * 1024u;
    {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        stm_bdev *d = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_paths[2], &bo, &d));
        stm_uberblock ub;
        uint32_t lbl, slot;
        STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &lbl, &slot));
        (void)lbl;
        le64 sz = stm_store_le64(forged);
        memcpy(ub.ub_roster + 2u * STM_UB_ROSTER_SLOT_BYTES +
                   STM_UB_ROSTER_SIZE_OFF, sz.v, sizeof sz.v);
        STM_ASSERT_OK(stm_sb_ub_write_copies(d, slot, &ub));
        stm_bdev_set_layout_bytes(d, 0);
        STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &lbl, &slot));
        STM_ASSERT_EQ(stm_bdev_layout_bytes(d), forged);
        stm_bdev_close(d);
    }

    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));
    STM_ASSERT_EQ(stm_bdev_layout_bytes(bds[2]), TEST_DEVICE_BYTES);
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s2, &info));
    uint32_t cs = stm_sb_ring_slot_for_gen(info.auth_gen);
    uint64_t lo[STM_LABELS_PER_DEVICE], off = 0;
    uint8_t buf[STM_UB_SIZE];
    stm_uberblock got;
    STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
    STM_ASSERT_OK(stm_ub_slot_offset(lo[2], cs, &off));
    STM_ASSERT_OK(stm_bdev_read(bds[2], off, buf, sizeof buf));
    STM_ASSERT_OK(stm_ub_decode(buf, sizeof buf, &got));
    STM_ASSERT_EQ(stm_load_le64(got.ub_gen), info.auth_gen);
    STM_ASSERT_OK(stm_label_offsets(forged, lo));
    STM_ASSERT_OK(stm_ub_slot_offset(lo[2], cs, &off));
    STM_ASSERT_OK(stm_bdev_read(bds[2], off, buf, sizeof buf));
    STM_ASSERT_ERR(stm_ub_decode(buf, sizeof buf, &got), STM_ENOENT);

    stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* A device truncated below the size the pool recorded for it: the other two
 * make quorum, the pool writes it no uberblock (not even its head labels'
 * copies), so its file keeps the size it was cut to, and it never counts
 * toward a commit's quorum: with one more device failing a write, the
 * commit fails. */
STM_TEST(sync_multi_a_device_smaller_than_recorded_is_not_regrown) {
    make_paths("shrunk");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    const uint64_t shrunk = TEST_DEVICE_BYTES - UINT64_C(4) * 1024u * 1024u;
    STM_ASSERT_EQ(truncate(g_paths[2], (off_t)shrunk), 0);
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &bds[i]));
    }
    STM_ASSERT_EQ(stm_bdev_caps_of(bds[2])->size_bytes, shrunk);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));
    STM_ASSERT_EQ(stm_bdev_layout_bytes(bds[2]), TEST_DEVICE_BYTES);
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s2, &info));
    uint64_t lo[STM_LABELS_PER_DEVICE], off = 0;
    uint8_t buf[STM_UB_SIZE];
    stm_uberblock got;
    STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
    STM_ASSERT_OK(stm_ub_slot_offset(lo[0],
                                     stm_sb_ring_slot_for_gen(info.auth_gen), &off));
    STM_ASSERT_OK(stm_bdev_read(bds[0], off, buf, sizeof buf));
    STM_ASSERT_OK(stm_ub_decode(buf, sizeof buf, &got));
    STM_ASSERT_EQ(stm_load_le64(got.ub_gen), info.auth_gen);
    STM_ASSERT_OK(stm_bdev_read(bds[2], off, buf, sizeof buf));
    bool claim_on_2 = stm_ub_decode(buf, sizeof buf, &got) == STM_OK &&
                      stm_load_le64(got.ub_gen) == info.auth_gen;
    STM_ASSERT(!claim_on_2);

    { uint64_t dp = 0; STM_ASSERT_OK(stm_alloc_reserve(a2, 4u, 0, &dp)); }
    STM_ASSERT_OK(stm_sync_commit(s2));
    struct stat st;
    STM_ASSERT_EQ(stat(g_paths[2], &st), 0);
    STM_ASSERT_EQ((uint64_t)st.st_size, shrunk);
    STM_ASSERT_EQ(stm_bdev_caps_of(bds[2])->size_bytes, shrunk);

    stm_bdev_inject_fail_after(bds[1], 1);
    { uint64_t dp = 0; STM_ASSERT_OK(stm_alloc_reserve(a2, 4u, 0, &dp)); }
    STM_ASSERT_ERR(stm_sync_commit(s2), STM_EQUORUM);
    STM_ASSERT_EQ(stm_bdev_inject_fired_count(bds[1]), 1u);

    stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

STM_TEST(sync_multi_mount_detects_alloc_root_gen_tamper) {
    /* R14 P2 regression: ub_alloc_root_gen is a SHARED field (same
     * across all devices' UBs for a given commit). The byte-level
     * shared-bytes comparison catches a tamper of ub_alloc_root_gen
     * on a minority of devices — the majority's content wins, and
     * mount succeeds with the canonical. Tampering 2 of 3 makes it
     * the majority, shifting which content is canonical. Verifies
     * the agreement check actually considers ub_alloc_root_gen
     * (pre-R14 P2 the strict cross-check omitted it, a DoS vector). */
    make_paths("arg_tamper");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Tamper ub_alloc_root_gen on devices 1 AND 2 with the same
     * non-original value. That makes the TAMPERED content the
     * majority (2/3). Mount picks the tampered content as canonical;
     * since alloc_root_gen doesn't match the actual tree's encryption
     * gen, stm_alloc_load fails with STM_EBADTAG. That's the
     * "DoS via alloc_root_gen tamper" path P2 flagged. Under the
     * current content-quorum check the tamper is DETECTED (majority
     * diverges from device 0's original), and STM_EBADTAG surfaces
     * as the specific "can't decrypt" error. */
    for (size_t i = 1; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        stm_bdev *d = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &d));
        stm_uberblock ub;
        uint32_t lbl, slot;
        STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &lbl, &slot));
        /* Set to a value that definitely doesn't match the real
         * encryption gen (fresh pool's commit ran at gen=1, so
         * 999 is guaranteed wrong). */
        ub.ub_alloc_root_gen = stm_store_le64(999);
        (void)lbl;
        STM_ASSERT_OK(stm_sb_ub_write_copies(d, slot, &ub));
        stm_bdev_close(d);
    }

    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    /* Majority (devs 1,2) has tampered alloc_root_gen=999. Mount
     * picks majority's content as canonical. Loads tree with gen=999;
     * AEAD fails (real tree encrypted at gen=1). STM_EBADTAG. */
    stm_status ms = stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2);
    STM_ASSERT(ms != STM_OK);
    STM_ASSERT(s2 == NULL);

    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

STM_TEST(sync_multi_mount_refuses_when_nothing_in_the_ring_could_have_been_acknowledged) {
    /* Three devices at auth_gen, the pool's first gen, three contents (two
     * devices' alloc root csums flipped, each another way). Every device
     * was read and each holds its own content there, so a content
     * acknowledged there would hold a quorum of them: none was, and no gen
     * below holds anything, so nothing the ring holds could have been
     * acknowledged and the open refuses STM_EIO (vote 207; quorum.tla
     * TreeGen). It took the largest group, the lowest device index on a
     * tie (OPEN-BUGS (ah)), whose tree need not be whole (OPEN-BUGS (ej)),
     * and before that refused STM_EQUORUM (R14 P1). Control, one variable
     * away: device 2 untampered, devices 0 and 2 are a quorum at the gen,
     * and the open mounts it and claims the next. */
    for (int flips = 1; flips <= 2; flips++) {
        make_paths(flips == 2 ? "noq" : "noqc");
        stm_bdev *bds[NDEV] = {0};
        open_bdevs(bds);
        stm_pool *pool = make_multi_pool(bds);

        stm_alloc *a = NULL;
        STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                         (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                         TEST_BOOTSTRAP_BYTES, &a));
        stm_sync *s = NULL;
        STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
        STM_ASSERT_OK(stm_sync_commit(s));
        stm_sync_close(s);
        stm_alloc_close(a);
        stm_pool_close(pool);
        close_bdevs(bds);

        /* Device i's alloc root csum xor i, for i in 1..flips. */
        for (size_t i = 1; i <= (size_t)flips; i++) {
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            stm_bdev *d = NULL;
            STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &d));
            stm_uberblock ub;
            uint32_t lbl, slot;
            STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &lbl, &slot));
            ub.ub_alloc_root.bp_csum[0] ^= (uint8_t)i;
            (void)lbl;
            STM_ASSERT_OK(stm_sb_ub_write_copies(d, slot, &ub));
            stm_bdev_close(d);
        }

        open_bdevs(bds);
        pool = make_multi_pool(bds);
        stm_alloc *a2 = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
        stm_sync *s2 = NULL;
        stm_status st = stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2);
        if (flips == 2) {
            STM_ASSERT_ERR(st, STM_EIO);
        } else {
            STM_ASSERT_OK(st);
            stm_sync_info si;
            STM_ASSERT_OK(stm_sync_info_get(s2, &si));
            STM_ASSERT_EQ(si.auth_gen, 2u);
            stm_sync_close(s2);
        }

        stm_alloc_close(a2);
        stm_pool_close(pool);
        close_bdevs(bds);
        unlink_paths();
    }
}

STM_TEST(sync_multi_keyschema_commit_idempotent_on_clean) {
    /* R14b P2-1 regression: consecutive stm_sync_commit calls with
     * NO schema mutation between them must produce BYTE-IDENTICAL
     * ub_key_schema bytes. If the keyschema_commit weren't idempotent
     * (i.e., allocated a fresh paddr on every call regardless of
     * dirty state), commit N and commit N+1 would have different
     * ks_root paddrs, causing content divergence across devices
     * under retry patterns.
     *
     * This test is the direct in-impl witness of the spec's
     * IdempotentRetry=TRUE invariant: commit → commit (no retry
     * triggering in between) must preserve ub_key_schema bytes. */
    make_paths("ks_idem");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));

    /* Commit #1 (fresh 1-phase). Schema was dirty (fresh handle);
     * commit persists, clears dirty. */
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_uberblock ub1;
    uint32_t lbl1 = 0, slot1 = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(bds[0], &ub1, &lbl1, &slot1));

    /* Commit #2 with no intervening SCHEMA mutation (a non-keyschema
     * alloc reserve dirties the commit so it really writes -- CF-4 B
     * clean-skips a fully-identical commit, which would make this
     * test vacuous). ks stays clean; keyschema_commit short-circuits
     * and returns the SAME (ks_root_paddr, ks_root_csum):
     * ub_key_schema bytes identical across genuinely-written UBs. */
    { uint64_t dp = 0; STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp)); }
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_uberblock ub2;
    uint32_t lbl2 = 0, slot2 = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(bds[0], &ub2, &lbl2, &slot2));

    /* Commit #2 is at higher gen (different slot). Verify the KEY
     * SCHEMA BYTES (ub_key_schema[512]) are IDENTICAL across the
     * two commits — proves idempotent persistence. */
    STM_ASSERT_EQ(memcmp(ub1.ub_key_schema, ub2.ub_key_schema,
                          sizeof ub1.ub_key_schema), 0);

    /* Sanity: the UBs ARE otherwise different (ub_gen bumped). */
    STM_ASSERT(stm_load_le64(ub1.ub_gen) !=
                stm_load_le64(ub2.ub_gen));

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* ========================================================================= */
/* P5-3a: redundancy profile plumbing.                                        */
/* ========================================================================= */

/*
 * Format a fresh pool under mirror(n), commit, close, and re-mount —
 * the decoded profile should match byte-for-byte. Also verifies the
 * profile is stamped on every device's UB (read back via
 * stm_sb_label_read).
 */
STM_TEST(sync_multi_redundancy_mirror_roundtrip) {
    make_paths("red_roundtrip");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));

    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), &prof, 0, &s));

    stm_redundancy_profile got;
    STM_ASSERT_OK(stm_sync_redundancy_get(s, &got));
    STM_ASSERT_EQ(got.kind, STM_RED_MIRROR);
    STM_ASSERT_EQ(got.mirror_n, 2u);

    /* First commit lands UBs on all 3 devs; each should carry the
     * profile bytes. */
    STM_ASSERT_OK(stm_sync_commit(s));

    for (size_t i = 0; i < NDEV; i++) {
        stm_uberblock ub_i;
        STM_ASSERT_OK(stm_sb_label_read(bds[i], 1u, 1u, &ub_i));
        STM_ASSERT_EQ(ub_i.ub_redundancy_kind, STM_RED_MIRROR);
        STM_ASSERT_EQ(ub_i.ub_redundancy_params[0], 2u);
        for (size_t j = 1; j < 15; j++)
            STM_ASSERT_EQ(ub_i.ub_redundancy_params[j], 0u);
    }

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Remount: profile should survive a round-trip through disk. */
    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));

    stm_redundancy_profile got2;
    STM_ASSERT_OK(stm_sync_redundancy_get(s2, &got2));
    STM_ASSERT_EQ(got2.kind, STM_RED_MIRROR);
    STM_ASSERT_EQ(got2.mirror_n, 2u);

    stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* Create with NONE profile (via NULL) — on-disk bytes must be all zero
 * and decode must round-trip clean. */
STM_TEST(sync_multi_redundancy_none_when_null) {
    make_paths("red_none");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));

    stm_redundancy_profile got;
    STM_ASSERT_OK(stm_sync_redundancy_get(s, &got));
    STM_ASSERT_EQ(got.kind, STM_RED_NONE);
    STM_ASSERT_EQ(got.mirror_n, 0u);

    STM_ASSERT_OK(stm_sync_commit(s));
    stm_uberblock ub0;
    STM_ASSERT_OK(stm_sb_label_read(bds[0], 1u, 1u, &ub0));
    STM_ASSERT_EQ(ub0.ub_redundancy_kind, STM_RED_NONE);
    for (size_t j = 0; j < 15; j++)
        STM_ASSERT_EQ(ub0.ub_redundancy_params[j], 0u);

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* Reject malformed profile inputs at create time, BEFORE any on-disk
 * state materializes. */
STM_TEST(sync_multi_redundancy_create_rejects_malformed) {
    make_paths("red_reject");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));

    stm_sync *s = NULL;

    /* mirror(0) — invalid. */
    stm_redundancy_profile p_zero = { .kind = STM_RED_MIRROR, .mirror_n = 0 };
    STM_ASSERT_EQ(stm_sync_create(pool, a, make_wk(), &p_zero, 0, &s), STM_EINVAL);
    STM_ASSERT(s == NULL);

    /* mirror(n > device_count) — invalid. NDEV=3 here. */
    stm_redundancy_profile p_big = { .kind = STM_RED_MIRROR, .mirror_n = 4 };
    STM_ASSERT_EQ(stm_sync_create(pool, a, make_wk(), &p_big, 0, &s), STM_EINVAL);
    STM_ASSERT(s == NULL);

    /* NONE with nonzero mirror_n — invalid (determinism guard). */
    stm_redundancy_profile p_none_n = { .kind = STM_RED_NONE, .mirror_n = 2 };
    STM_ASSERT_EQ(stm_sync_create(pool, a, make_wk(), &p_none_n, 0, &s), STM_EINVAL);
    STM_ASSERT(s == NULL);

    /* Unknown kind — invalid. */
    stm_redundancy_profile p_bogus = { .kind = 99, .mirror_n = 0 };
    STM_ASSERT_EQ(stm_sync_create(pool, a, make_wk(), &p_bogus, 0, &s), STM_EINVAL);

    /* RS/LRC — STM_ENOTSUPPORTED, not STM_EINVAL. */
    stm_redundancy_profile p_rs = { .kind = STM_RED_RS, .mirror_n = 0 };
    STM_ASSERT_EQ(stm_sync_create(pool, a, make_wk(), &p_rs, 0, &s),
                  STM_ENOTSUPPORTED);
    stm_redundancy_profile p_lrc = { .kind = STM_RED_LRC, .mirror_n = 0 };
    STM_ASSERT_EQ(stm_sync_create(pool, a, make_wk(), &p_lrc, 0, &s),
                  STM_ENOTSUPPORTED);

    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* Tamper the redundancy bytes on every device's canonical UB and verify
 * mount fails STM_ECORRUPT (with a fix-up to ub_csum so only the
 * redundancy-field check fires, not the global csum check). */
STM_TEST(sync_multi_redundancy_mount_rejects_nonzero_tail_on_none) {
    make_paths("red_tamper_none_tail");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Directly munge on-disk bytes: for every copy of every device's
     * final UB (gen 1: slot 1 of every label), set params[1]=1 (invalid
     * on NONE: tail must be zero) and rebuild ub_csum. */
    for (size_t i = 0; i < NDEV; i++) {
        FILE *f = fopen(g_paths[i], "rb+");
        STM_ASSERT(f != NULL);
        uint64_t offsets[STM_LABELS_PER_DEVICE];
        STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, offsets));
        for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
            uint64_t slot_off = 0;
            STM_ASSERT_OK(stm_ub_slot_offset(offsets[li], 1u, &slot_off));
            uint8_t buf[STM_UB_SIZE];
            STM_ASSERT_EQ(fseeko(f, (off_t)slot_off, SEEK_SET), 0);
            STM_ASSERT_EQ(fread(buf, 1, STM_UB_SIZE, f), (size_t)STM_UB_SIZE);
            /* params field is at offset 425, size 15. Flip params[1]. */
            buf[425 + 1] ^= 0x01;
            /* Recompute ub_csum over bytes [0, STM_UB_SIZE-32). */
            stm_ub_csum(buf, STM_UB_SIZE, buf + (STM_UB_SIZE - 32));
            STM_ASSERT_EQ(fseeko(f, (off_t)slot_off, SEEK_SET), 0);
            STM_ASSERT_EQ(fwrite(buf, 1, STM_UB_SIZE, f), (size_t)STM_UB_SIZE);
        }
        fclose(f);
    }

    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_EQ(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2), STM_ECORRUPT);
    STM_ASSERT(s2 == NULL);

    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* ========================================================================= */
/* P5-3c: mirror reservation + write fan-out + read fallback.                 */
/* ========================================================================= */

/*
 * Full multi-device fixture: bdev + bootstrap + alloc per device, +
 * a pool aggregating the bdevs. Output arrays are caller-owned; each
 * alloc has device_id set to its index.
 */
static void open_multi_allocs(stm_bdev *bds_out[NDEV], stm_alloc *allocs_out[NDEV])
{
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &bds_out[i]));
        STM_ASSERT_OK(stm_bdev_resize(bds_out[i], g_dev_bytes));

        uint64_t dev_uuid[2] = { DEV_UUID_LO[i], DEV_UUID_HI };
        STM_ASSERT_OK(stm_alloc_create(bds_out[i], POOL_UUID, dev_uuid,
                                         TEST_BOOTSTRAP_BYTES, &allocs_out[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(allocs_out[i], (uint16_t)i));
    }
}

static void close_multi_allocs(stm_alloc *allocs[NDEV])
{
    for (size_t i = 0; i < NDEV; i++) stm_alloc_close(allocs[i]);
}

/*
 * Build a 3-device pool + 3 per-device allocs + sync with mirror(mn)
 * profile. Attaches allocs 1..NDEV-1 to sync. Returns handles via
 * out params; setup_mirror_pool commits an initial UB as well.
 */
static void mirror_pool_unsaved_of(uint8_t mn, stm_aead_mode cipher,
                                   const char *tag,
                                   stm_bdev *bds_out[NDEV],
                                   stm_alloc *allocs_out[NDEV],
                                   stm_pool **pool_out,
                                   stm_sync **sync_out)
{
    make_paths(tag);
    open_multi_allocs(bds_out, allocs_out);

    *pool_out = make_multi_pool(bds_out);

    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = mn };
    STM_ASSERT_OK(stm_sync_create(*pool_out, allocs_out[0], make_wk(),
                                     &prof, cipher, sync_out));

    /* Attach additional allocs. Primary (device 0) is already set
     * by stm_sync_create. */
    for (size_t i = 1; i < NDEV; i++) {
        STM_ASSERT_OK(stm_sync_attach_alloc(*sync_out, (uint16_t)i,
                                              allocs_out[i]));
    }
}

static void mirror_pool_unsaved(uint8_t mn, const char *tag,
                                stm_bdev *bds_out[NDEV],
                                stm_alloc *allocs_out[NDEV],
                                stm_pool **pool_out,
                                stm_sync **sync_out)
{
    mirror_pool_unsaved_of(mn, STM_AEAD_INVALID, tag, bds_out, allocs_out,
                           pool_out, sync_out);
}

static void setup_mirror_pool(uint8_t mn, const char *tag,
                               stm_bdev *bds_out[NDEV],
                               stm_alloc *allocs_out[NDEV],
                               stm_pool **pool_out,
                               stm_sync **sync_out)
{
    mirror_pool_unsaved(mn, tag, bds_out, allocs_out, pool_out, sync_out);
    /* First commit on a fresh pool — lays down device-0, device-1,
     * device-2 alloc trees, roots object with all N entries, and
     * the first UB. */
    STM_ASSERT_OK(stm_sync_commit(*sync_out));
}

static void teardown_mirror_pool_keep(stm_bdev *bds[NDEV],
                                      stm_alloc *allocs[NDEV],
                                      stm_pool *pool, stm_sync *s)
{
    stm_sync_close(s);
    close_multi_allocs(allocs);
    stm_pool_close(pool);
    close_bdevs(bds);
}

static void teardown_mirror_pool(stm_bdev *bds[NDEV],
                                   stm_alloc *allocs[NDEV],
                                   stm_pool *pool, stm_sync *s)
{
    stm_sync_close(s);
    close_multi_allocs(allocs);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* The bitmap on each device's medium is the one the commit's trees stand in. A
 * mount goes over the trees and would mend an older one, but it serves the pool
 * also when that pass does not come to its end. And each commit gives back what
 * the one before it freed: the same change made again leaves no more waiting. */
STM_TEST(sync_multi_a_commit_writes_each_devices_bitmap) {
    stm_bdev *bds[NDEV];
    stm_alloc *as[NDEV];
    stm_pool *pool = NULL;
    stm_sync *s = NULL;
    uint64_t held[NDEV], was[NDEV], waits[NDEV] = { 0 };
    stm_bootstrap_stats st;
    mirror_pool_unsaved(2, "bitmaps", bds, as, &pool, &s);
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(as[i]), &st));
        was[i] = st.allocated_nodes;
    }
    for (int round = 0; round < 8; round++) {
        for (size_t i = 0; i < NDEV; i++) {
            uint64_t p = 0;
            STM_ASSERT_OK(stm_alloc_reserve(as[i], 4u, 0, &p));
        }
        STM_ASSERT_OK(stm_sync_commit(s));
        for (size_t i = 0; i < NDEV; i++) {
            STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(as[i]), &st));
            STM_ASSERT_TRUE(round < 4 || st.pending_nodes == waits[i]);
            waits[i] = st.pending_nodes;
        }
    }
    STM_ASSERT_TRUE(waits[1] > 0);
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(as[i]), &st));
        held[i] = st.allocated_nodes;
        STM_ASSERT_TRUE(held[i] > was[i]);
    }
    teardown_mirror_pool_keep(bds, as, pool, s);

    open_bdevs(bds);
    for (size_t i = 0; i < NDEV; i++) {
        stm_bootstrap *b = NULL;
        STM_ASSERT_OK(stm_bootstrap_open(bds[i], &b));
        STM_ASSERT_OK(stm_bootstrap_stats_get(b, &st));
        STM_ASSERT_EQ(st.allocated_nodes, held[i]);
        STM_ASSERT_FALSE(stm_bootstrap_bitmap_unconfirmed(b));
        stm_bootstrap_close(b);
    }
    close_bdevs(bds);
    unlink_paths();
}

/* The dirty reservation holds on every attached device: a reserve one
 * device cannot hold takes nothing on any, and a device attached later
 * carries what is held. */
STM_TEST(sync_multi_the_dirty_reservation_holds_on_every_device) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "dirty_res", bds, as, &pool, &s);
    stm_sync_set_dirty_guard(s, true);
    uint64_t avail1 = stm_alloc_avail_blocks(as[1]), p = 0;
    STM_ASSERT_TRUE(avail1 > 10u);
    STM_ASSERT_OK(stm_alloc_reserve(as[1], avail1 - 10u, 0, &p));
    STM_ASSERT_ERR(stm_sync_dirty_reserve(s, 11u), STM_ENOSPC);
    for (size_t i = 0; i < NDEV; i++)
        STM_ASSERT_EQ(stm_alloc_dirty_reserved(as[i]), (uint64_t)0);
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), (uint64_t)0);
    STM_ASSERT_OK(stm_sync_dirty_reserve(s, 10u));
    for (size_t i = 0; i < NDEV; i++)
        STM_ASSERT_EQ(stm_alloc_dirty_reserved(as[i]), (uint64_t)10);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(as[1]), (uint64_t)0);
    stm_sync_dirty_release(s, 4u);
    for (size_t i = 0; i < NDEV; i++)
        STM_ASSERT_EQ(stm_alloc_dirty_reserved(as[i]), (uint64_t)6);
    STM_ASSERT_EQ(stm_sync_dirty_reserved(s), (uint64_t)6);
    teardown_mirror_pool(bds, as, pool, s);
}

STM_TEST(sync_multi_an_attached_device_carries_the_dirty_reservation) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    make_paths("dirty_attach");
    open_multi_allocs(bds, as);
    stm_pool *pool = make_multi_pool(bds);
    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, as[0], make_wk(), &prof, 0, &s));
    stm_sync_set_dirty_guard(s, true);
    STM_ASSERT_OK(stm_sync_dirty_reserve(s, 7u));
    uint64_t free1 = stm_alloc_data_free_blocks(as[1]);
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1u, as[1]));
    STM_ASSERT_EQ(stm_alloc_dirty_reserved(as[1]), (uint64_t)7);
    STM_ASSERT_EQ(stm_alloc_avail_blocks(as[1]),
                  free1 - 7u - stm_alloc_slop_blocks(as[1]));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 2u, as[2]));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_dirty_release(s, 7u);
    for (size_t i = 0; i < NDEV; i++)
        STM_ASSERT_EQ(stm_alloc_dirty_reserved(as[i]), (uint64_t)0);
    teardown_mirror_pool(bds, as, pool, s);
}

/* Happy path: mirror(2) on a 3-device pool. Reserve 1 block mirror →
 * 2 paddrs on 2 distinct devices. Write same content to both. Read
 * from either paddr verifies. */
STM_TEST(sync_multi_mirror_write_read_roundtrip) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "mirror_rt", bds, as, &pool, &s);

    uint64_t paddrs[2] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    /* Each paddr lands on a distinct device (devs 0 and 1). */
    STM_ASSERT_EQ(stm_paddr_device(paddrs[0]), 0u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs[1]), 1u);

    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)(i & 0xff);

    size_t n_confirmed = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u,
                                            payload, sizeof payload,
                                            &n_confirmed));
    STM_ASSERT_EQ(n_confirmed, 2u);

    /* Read back via mirror_read with the plaintext's BLAKE3 csum. */
    stm_blake3_hash expected;
    stm_blake3(payload, sizeof payload, &expected);

    uint8_t readback[STM_UB_SIZE] = { 0 };
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs, 2u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    teardown_mirror_pool(bds, as, pool, s);
}

/* A mirrored record that only a snapshot names has an entry for each copy, and the price
 * of a drop counts as many as there can be: one a device. */
STM_TEST(sync_multi_a_drop_lists_an_entry_a_copy) {
    static uint8_t b[4096];
    for (uint8_t mn = 2; mn <= NDEV; mn++) {
        stm_bdev  *bds[NDEV];
        stm_alloc *as[NDEV];
        stm_pool  *pool = NULL;
        stm_sync  *s    = NULL;
        setup_mirror_pool(mn, "mirror_drops", bds, as, &pool, &s);
        stm_snapshot_index *idx = stm_sync_snapshot_index(s);
        uint64_t snap = 0;
        size_t n = 0;
        memset(b, mn, sizeof b);
        STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 7u, 0u, b, sizeof b));
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_snapshot_create(idx, 1u, "s", 0, 0, NULL,
                                          stm_sync_current_gen(s), &snap));
        STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 7u, 0u, b, sizeof b));
        STM_ASSERT_OK(stm_snapshot_dead_list_count(idx, snap, &n));
        STM_ASSERT_EQ(n, (size_t)mn);
        stm_sync_stores z;
        STM_ASSERT_OK(stm_sync_meta_stores(s, &z));
        STM_ASSERT_EQ(z.copies, (uint64_t)NDEV);
        STM_ASSERT_OK(stm_sync_commit(s));
        teardown_mirror_pool(bds, as, pool, s);
    }
}

/* Mirror(3): exercise all three devices. */
STM_TEST(sync_multi_mirror_write_read_n3) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(3, "mirror_n3", bds, as, &pool, &s);

    uint64_t paddrs[3] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 2u, 3u, paddrs));
    STM_ASSERT_EQ(stm_paddr_device(paddrs[0]), 0u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs[1]), 1u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs[2]), 2u);

    const size_t len = 2u * STM_UB_SIZE;
    uint8_t *payload = malloc(len);
    STM_ASSERT(payload != NULL);
    for (size_t i = 0; i < len; i++) payload[i] = (uint8_t)((i * 31) & 0xff);

    size_t n_confirmed = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 3u,
                                            payload, len, &n_confirmed));
    STM_ASSERT_EQ(n_confirmed, 3u);

    stm_blake3_hash expected;
    stm_blake3(payload, len, &expected);

    uint8_t *readback = malloc(len);
    STM_ASSERT(readback != NULL);
    memset(readback, 0, len);
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs, 3u, readback, len,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, len), 0);

    free(payload);
    free(readback);
    teardown_mirror_pool(bds, as, pool, s);
}

/* Corrupt primary replica; mirror_read falls back to the surviving
 * replica. Mirror(3) so we have two survivors — test both ordering
 * scenarios. */
STM_TEST(sync_multi_mirror_read_falls_back_on_tamper) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(3, "mirror_fb", bds, as, &pool, &s);

    uint64_t paddrs[3] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 3u, paddrs));

    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)(0xa5 ^ (i & 0xff));
    size_t nc = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 3u,
                                            payload, sizeof payload, &nc));

    stm_blake3_hash expected;
    stm_blake3(payload, sizeof payload, &expected);

    /* Tamper replica 0 on-disk: overwrite with garbage at the paddr's
     * device-0 offset. bdev_write corrupts it. */
    uint8_t garbage[STM_UB_SIZE];
    memset(garbage, 0x5a, sizeof garbage);
    uint64_t off0 = stm_paddr_offset(paddrs[0]) * (uint64_t)STM_UB_SIZE;
    STM_ASSERT_OK(stm_bdev_write(bds[0], off0, garbage, sizeof garbage));
    STM_ASSERT_OK(stm_bdev_fsync(bds[0]));

    /* mirror_read tries paddrs in order: 0 (tampered, csum mismatch,
     * skip) → 1 (good, returns). */
    uint8_t readback[STM_UB_SIZE] = { 0 };
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs, 3u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    /* Tamper replica 1 too; still fallback to replica 2. */
    uint64_t off1 = stm_paddr_offset(paddrs[1]) * (uint64_t)STM_UB_SIZE;
    STM_ASSERT_OK(stm_bdev_write(bds[1], off1, garbage, sizeof garbage));
    STM_ASSERT_OK(stm_bdev_fsync(bds[1]));

    memset(readback, 0, sizeof readback);
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs, 3u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    /* Tamper replica 2 too → no valid replica → STM_ECORRUPT. */
    uint64_t off2 = stm_paddr_offset(paddrs[2]) * (uint64_t)STM_UB_SIZE;
    STM_ASSERT_OK(stm_bdev_write(bds[2], off2, garbage, sizeof garbage));
    STM_ASSERT_OK(stm_bdev_fsync(bds[2]));

    STM_ASSERT_ERR(stm_sync_mirror_read(s, paddrs, 3u,
                                          readback, sizeof readback,
                                          expected.bytes),
                    STM_ECORRUPT);

    teardown_mirror_pool(bds, as, pool, s);
}

/* reserve_mirror on a pool with no MIRROR profile returns STM_EINVAL. */
STM_TEST(sync_multi_reserve_mirror_refuses_none_profile) {
    make_paths("mirror_noprof");
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    open_multi_allocs(bds, as);
    stm_pool *pool = make_multi_pool(bds);

    stm_sync *s = NULL;
    /* NULL profile → NONE. */
    STM_ASSERT_OK(stm_sync_create(pool, as[0], make_wk(), NULL, 0, &s));
    for (size_t i = 1; i < NDEV; i++)
        STM_ASSERT_OK(stm_sync_attach_alloc(s, (uint16_t)i, as[i]));
    STM_ASSERT_OK(stm_sync_commit(s));

    uint64_t paddrs[2] = { 0 };
    /* NONE profile → reserve_mirror refuses. */
    STM_ASSERT_ERR(stm_sync_reserve_mirror(s, 1u, 2u, paddrs), STM_EINVAL);

    teardown_mirror_pool(bds, as, pool, s);
}

/* attach_alloc refuses device_id == 0 (primary already attached), an
 * allocator whose data area runs past its device's layout, and a second
 * attach for the same device_id. */
STM_TEST(sync_multi_attach_alloc_arg_validation) {
    make_paths("attach_val");
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    open_multi_allocs(bds, as);
    stm_pool *pool = make_multi_pool(bds);

    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, as[0], make_wk(), &prof, 0, &s));

    /* device_id 0 already attached. */
    STM_ASSERT_ERR(stm_sync_attach_alloc(s, 0, as[1]), STM_EINVAL);

    /* mismatched device_id on alloc (as[2] has id=2; try to attach at 1). */
    STM_ASSERT_ERR(stm_sync_attach_alloc(s, 1, as[2]), STM_EINVAL);

    /* An allocator spanning past its device's tail labels: the device
     * laid out 1 MiB shorter than the allocator was opened at, as a scan
     * of a device that grew leaves it (vote 161). */
    const stm_bdev_caps *caps1 = stm_bdev_caps_of(bds[1]);
    STM_ASSERT(caps1 != NULL);
    if (caps1)
        stm_bdev_set_layout_bytes(bds[1], caps1->size_bytes - UINT64_C(1024) * 1024u);
    STM_ASSERT_ERR(stm_sync_attach_alloc(s, 1, as[1]), STM_EINVAL);
    /* A device smaller than its layout, as a scan of one that shrank
     * leaves it: STM_ERANGE, not the geometry mismatch. */
    stm_bdev_set_layout_bytes(bds[1], TEST_DEVICE_BYTES + UINT64_C(1024) * 1024u);
    STM_ASSERT_ERR(stm_sync_attach_alloc(s, 1, as[1]), STM_ERANGE);
    stm_bdev_set_layout_bytes(bds[1], 0);

    /* Normal: attach as[1] at device_id=1. */
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, as[1]));
    /* Second attach at same device_id → EEXIST. */
    STM_ASSERT_ERR(stm_sync_attach_alloc(s, 1, as[1]), STM_EEXIST);

    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* Full roundtrip: mirror(2), reserve + write + unmount + remount +
 * attach_alloc loads per-device alloc trees from disk + mirror_read
 * still succeeds. Validates the attach-loads-from-roots path. */
STM_TEST(sync_multi_mirror_survives_unmount_remount) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "mirror_mnt", bds, as, &pool, &s);

    uint64_t paddrs[2] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));

    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)(0x33 + (i & 0xff));
    size_t nc = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u,
                                            payload, sizeof payload, &nc));

    /* Commit so the on-disk alloc trees record the reservations. */
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Unmount chain: sync → allocs → pool → bdevs. */
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Remount. stm_alloc_open_blank on each device — same API as
     * single-device, just invoked once per device. */
    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2s[NDEV] = {0};
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &a2s[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(a2s[i], (uint16_t)i));
    }

    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2s[0], make_wk(), NULL, NULL, &s2));
    /* attach_alloc with a mounted sync auto-loads each device's alloc
     * tree from the roots object. */
    for (size_t i = 1; i < NDEV; i++)
        STM_ASSERT_OK(stm_sync_attach_alloc(s2, (uint16_t)i, a2s[i]));

    /* Re-read via the remounted pool. */
    stm_blake3_hash expected;
    stm_blake3(payload, sizeof payload, &expected);
    uint8_t readback[STM_UB_SIZE] = { 0 };
    STM_ASSERT_OK(stm_sync_mirror_read(s2, paddrs, 2u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    teardown_mirror_pool(bds, a2s, pool, s2);
}

/* ========================================================================= */
/* P5-3b: allocator-roots object integration.                                 */
/* ========================================================================= */

/* First commit on a fresh pool writes a UB whose ub_alloc_root points
 * at the allocator-roots object (kind == STM_BPTR_KIND_ALLOC_ROOTS),
 * not at the per-device alloc tree (kind == STM_BPTR_KIND_ALLOC). */
STM_TEST(sync_multi_ub_points_at_alloc_roots) {
    make_paths("roots_kind");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Fresh-pool first commit lands the final UB at gen=1 (1-phase);
     * its ring location is (label=1, slot=1). Every device should
     * carry an identical shared-bytes UB pointing at the roots
     * object. */
    for (size_t i = 0; i < NDEV; i++) {
        stm_uberblock ub;
        STM_ASSERT_OK(stm_sb_label_read(bds[i], 1u, 1u, &ub));
        STM_ASSERT_EQ(ub.ub_alloc_root.bp_kind, STM_BPTR_KIND_ALLOC_ROOTS);
        STM_ASSERT(stm_load_le64(ub.ub_alloc_root.bp_paddr) != 0);
        /* Tree's actual paddr is embedded inside the roots object;
         * the pool-level alloc_root_paddr is the roots object itself. */
    }

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* Multi-cycle commit + remount: verifies that across several
 * reserve→commit→remount cycles, the roots object tracks each
 * commit's alloc tree root correctly and the pool remains mountable.
 * Every commit but the first frees the roots tree before it. */
STM_TEST(sync_multi_alloc_roots_multi_commit_cycle) {
    make_paths("roots_multi");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));

    /* 5 reserve+commit cycles. Each commit frees the prior roots
     * object's node and writes a new one; the remount below reads the
     * last, and fails on a wrong gen or key. */
    for (int i = 0; i < 5; i++) {
        uint64_t p = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u + (uint64_t)i, 0, &p));
        STM_ASSERT_OK(stm_sync_commit(s));
    }

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Remount, reserve once more, commit — the roots-object's load_at
     * chain must succeed; the subsequent commit frees the just-loaded
     * roots root, at the gen after the mount's claim. */
    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2));

    uint64_t p2 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a2, 9u, 0, &p2));
    STM_ASSERT_OK(stm_sync_commit(s2));

    stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* Every UB slot at version 5 (pre-P5-3b format) is refused at mount
 * as STM_EBADVERSION. The v5 → v6 → v7 → v8 → v9 → v10 → v11 → v12
 * bumps guard against earlier pools being mis-interpreted by later
 * code. R15 F6 P2 promoted the intermediate v6 → v7 bump (roots-
 * object leaf value layout); P5-durable-cursors promoted v7 → v8
 * (ub_scrub_state[64] carved from ub_reserved); P6-persist promoted
 * v8 → v9 (ub_main_root_gen + ub_snap_root_gen carved from
 * ub_reserved); P6-clone promoted v9 → v10 (dataset value layout
 * grows by 8 bytes for origin_snap_id); P6-deadlist promoted v10 →
 * v11 (snapshot value layout grows by dead_count + paddrs[] tail);
 * P7-3 promoted v11 → v12 (ub_extent_root + ub_extent_root_gen
 * carved from ub_reserved). The version mismatch test below
 * exercises one prior version (v5) but the impl rejects ALL
 * non-STM_UB_VERSION values uniformly. */
STM_TEST(sync_multi_mount_refuses_v5_ub) {
    make_paths("v5_refuse");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);

    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));

    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Rewrite every copy of every device's live UB (gen 1: slot 1 of
     * every label) with ub_version=5 (preserving ub_csum via recompute so
     * only the version check fires, not the global csum check). */
    for (size_t i = 0; i < NDEV; i++) {
        FILE *f = fopen(g_paths[i], "rb+");
        STM_ASSERT(f != NULL);
        uint64_t offsets[STM_LABELS_PER_DEVICE];
        STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, offsets));
        for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
            uint64_t slot_off = 0;
            STM_ASSERT_OK(stm_ub_slot_offset(offsets[li], 1u, &slot_off));
            uint8_t buf[STM_UB_SIZE];
            STM_ASSERT_EQ(fseeko(f, (off_t)slot_off, SEEK_SET), 0);
            STM_ASSERT_EQ(fread(buf, 1, STM_UB_SIZE, f), (size_t)STM_UB_SIZE);
            /* ub_version is le32 at offset 8. */
            buf[8] = 5;
            buf[9] = 0; buf[10] = 0; buf[11] = 0;
            stm_ub_csum(buf, STM_UB_SIZE, buf + (STM_UB_SIZE - 32));
            STM_ASSERT_EQ(fseeko(f, (off_t)slot_off, SEEK_SET), 0);
            STM_ASSERT_EQ(fwrite(buf, 1, STM_UB_SIZE, f), (size_t)STM_UB_SIZE);
        }
        fclose(f);
    }

    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    STM_ASSERT_ERR(stm_sync_open(pool, a2, make_wk(), NULL, NULL, &s2),
                    STM_EBADVERSION);
    STM_ASSERT(s2 == NULL);

    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);
    unlink_paths();
}

/* ========================================================================= */
/* R15 regression tests.                                                       */
/* ========================================================================= */

/* R15 F1 P0 regression: metadata-node AEAD nonce uniqueness across
 * per-device alloc trees. Pre-fix, the first tree-node paddr on
 * each device would be IDENTICAL (bootstrap stamps device=0
 * unconditionally), producing (paddr, gen, pool_uuid) nonce reuse
 * under the shared metadata_key. Post-fix, the tree's own reserve
 * stamps device_id into the top 16 paddr bits. This test verifies
 * the on-disk bootstrap bitmaps on different devices are reachable
 * by their own device-stamped paddrs and that the alloc trees
 * load correctly after remount — the canary case is a second
 * commit that reads back each device's tree, which exercises the
 * AEAD decrypt path with per-device paddrs. */
STM_TEST(sync_multi_mirror_per_device_nonce_differentiation) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(3, "nonce_diff", bds, as, &pool, &s);

    /* Two commits with divergent per-device reservations. Each
     * device's tree ends up with different contents — the stress
     * case that would trip nonce reuse if paddrs collided. */
    uint64_t paddrs[3] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 3u, paddrs));
    STM_ASSERT_OK(stm_sync_commit(s));

    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 4u, 3u, paddrs));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Remount and verify every device's tree still decrypts. If
     * nonces had collided, at least one device's tree would fail
     * AEAD tag verification (the decrypt-with-same-nonce-against-
     * different-ciphertext produces garbage that won't match the
     * plaintext self-csum). */
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);

    open_bdevs(bds);
    pool = make_multi_pool(bds);
    stm_alloc *a2s[NDEV] = {0};
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &a2s[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(a2s[i], (uint16_t)i));
    }
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, a2s[0], make_wk(), NULL, NULL, &s2));
    for (size_t i = 1; i < NDEV; i++)
        STM_ASSERT_OK(stm_sync_attach_alloc(s2, (uint16_t)i, a2s[i]));

    /* All three per-device trees loaded successfully — nonce
     * uniqueness holds. */
    teardown_mirror_pool(bds, a2s, pool, s2);
}

/* R15 F3 P1 regression: stm_alloc_set_device_id refuses after any
 * tree activity. Pre-fix, a set after reserves silently succeeded
 * and left in-tree paddrs stamped under the OLD device_id,
 * causing free/ref to reject them downstream. */
STM_TEST(sync_multi_set_device_id_refuses_after_reserve) {
    make_paths("setdev_busy");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_alloc *a = NULL;
    uint64_t dev_uuid[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID, dev_uuid,
                                     TEST_BOOTSTRAP_BYTES, &a));
    /* Set is fine pre-reserve. */
    STM_ASSERT_OK(stm_alloc_set_device_id(a, 0));

    /* Need crypt ctx before reserve; use a throwaway ctx since
     * this test doesn't exercise commit. */
    uint8_t throwaway_key[32] = { 0 };
    STM_ASSERT_OK(stm_alloc_set_crypt_ctx(a, T_CX(throwaway_key, POOL_UUID, dev_uuid)));

    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &p));

    /* Post-reserve set_device_id must refuse. */
    STM_ASSERT_ERR(stm_alloc_set_device_id(a, 1), STM_EBUSY);

    stm_alloc_close(a);
    close_bdevs(bds);
    unlink_paths();
}

/* R15 F5 P2 regression: mirror_write on a read-only sync refuses
 * at the API boundary, not after partial bdev writes. Previously
 * sync had no RO flag; mirror_write would call bdev_write which
 * returned STM_EROFS per device, surfacing as STM_EROFS but only
 * after the partial write attempts. */
STM_TEST(sync_multi_mirror_write_refuses_read_only) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "ro_refuse", bds, as, &pool, &s);

    uint64_t paddrs[2] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Close and reopen the bdevs read-only, then remount sync. */
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);

    stm_bdev *ro_bds[NDEV] = {0};
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        bo.read_only = true;
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &ro_bds[i]));
    }
    stm_pool *ro_pool = make_multi_pool(ro_bds);
    stm_alloc *ro_as[NDEV] = {0};
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_open_blank(ro_bds[i], &ro_as[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(ro_as[i], (uint16_t)i));
    }
    stm_sync *ro_s = NULL;
    STM_ASSERT_OK(stm_sync_open(ro_pool, ro_as[0], make_wk(), NULL, NULL, &ro_s));
    for (size_t i = 1; i < NDEV; i++)
        STM_ASSERT_OK(stm_sync_attach_alloc(ro_s, (uint16_t)i, ro_as[i]));

    /* reserve_mirror must refuse. */
    uint64_t ro_paddrs[2] = { 0 };
    STM_ASSERT_ERR(stm_sync_reserve_mirror(ro_s, 1u, 2u, ro_paddrs),
                    STM_EROFS);

    /* mirror_write on the previously-reserved paddrs must refuse. */
    uint8_t payload[STM_UB_SIZE] = { 0 };
    STM_ASSERT_ERR(stm_sync_mirror_write(ro_s, paddrs, 2u,
                                            payload, sizeof payload, NULL),
                    STM_EROFS);

    /* commit must refuse. */
    STM_ASSERT_ERR(stm_sync_commit(ro_s), STM_EROFS);

    /* mirror_read still works on RO (it's the point of RO mount). */
    stm_blake3_hash expected;
    stm_blake3(payload, sizeof payload, &expected);
    /* No data was written here (RO pool), but the refusal we want
     * to verify is that the API path doesn't refuse reads. Any
     * non-EROFS outcome is acceptable evidence — either STM_OK if
     * a prior write happened to succeed elsewhere, or STM_ECORRUPT
     * if no replica has matching content. EROFS would indicate
     * mirror_read is (incorrectly) treating itself as mutating. */
    uint8_t readback[STM_UB_SIZE];
    stm_status rd = stm_sync_mirror_read(ro_s, paddrs, 2u,
                                             readback, sizeof readback,
                                             expected.bytes);
    STM_ASSERT(rd != STM_EROFS);

    stm_sync_close(ro_s);
    for (size_t i = 0; i < NDEV; i++) stm_alloc_close(ro_as[i]);
    stm_pool_close(ro_pool);
    close_bdevs(ro_bds);
    unlink_paths();
}

static void fault_gen_copies(stm_bdev *d, uint64_t gen);

/* Reopen the pool at g_paths from device `roster_dev`'s roster, as a
 * remount does: every slot not REMOVED gets its device, read-only when
 * `ro`, and a REMOVED slot none (its bds[] entry stays NULL), nor a slot in
 * the `gone` mask (a device no longer there). unreadable_gen != 0: every
 * copy of that generation's slot on device 0 fails for good, read after
 * the roster. A device in the `unattached` mask gets no allocator. Answers
 * stm_sync_open's status; the handles are out either way (*s only on
 * STM_OK). */
static stm_status reopen_ex(bool ro, uint64_t unreadable_gen, size_t roster_dev,
                            unsigned gone, unsigned unattached,
                            stm_bdev *bds[NDEV], stm_alloc *as[NDEV],
                            stm_pool **pool, stm_sync **s)
{
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        bo.read_only = ro;
        bds[i] = NULL;
        as[i] = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &bds[i]));
    }
    stm_uberblock ub;
    uint32_t lbl = 0, slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(bds[roster_dev], &ub, &lbl, &slot));
    uint16_t count = stm_load_le16(ub.ub_device_count);
    STM_ASSERT_EQ(count, (uint16_t)NDEV);
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    memset(dev, 0, sizeof dev);
    STM_ASSERT_OK(stm_pool_roster_decode(ub.ub_roster, count, dev));
    if (unreadable_gen != 0) fault_gen_copies(bds[0], unreadable_gen);
    stm_pool_open_opts po;
    memset(&po, 0, sizeof po);
    po.pool_uuid[0] = POOL_UUID[0];
    po.pool_uuid[1] = POOL_UUID[1];
    po.device_count = NDEV;
    for (size_t i = 0; i < NDEV; i++) {
        if (dev[i].state == STM_DEV_STATE_REMOVED || (gone & (1u << i))) {
            stm_bdev_close(bds[i]);
            bds[i] = NULL;
        }
        dev[i].bdev = bds[i];
        po.devices[i] = dev[i];
    }
    *pool = NULL;
    STM_ASSERT_OK(stm_pool_open(&po, pool));
    for (size_t i = 0; i < NDEV; i++) {
        if (!bds[i] || (i != 0 && (unattached & (1u << i)))) continue;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &as[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(as[i], (uint16_t)i));
    }
    *s = NULL;
    stm_status st = stm_sync_open(*pool, as[0], make_wk(), NULL, NULL, s);
    if (st != STM_OK) return st;
    for (size_t i = 1; i < NDEV; i++)
        if (as[i]) STM_ASSERT_OK(stm_sync_attach_alloc(*s, (uint16_t)i, as[i]));
    return STM_OK;
}

static stm_status reopen_from_roster(bool ro, uint64_t unreadable_gen,
                                     stm_bdev *bds[NDEV],
                                     stm_alloc *as[NDEV], stm_pool **pool,
                                     stm_sync **s)
{
    return reopen_ex(ro, unreadable_gen, 0, 0, 0, bds, as, pool, s);
}

static void close_reopened(stm_bdev *bds[NDEV], stm_alloc *as[NDEV],
                           stm_pool *pool, stm_sync *s)
{
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);
}

/* A read-only open of a pool holding a REMOVED slot (`removed`) or a
 * FAULTED one mounts read-only and reads a block committed before: the
 * claim is refused by every device it is written to, and the slot is not
 * one. Read-write, the same roster opens and claims (the fixture is a
 * pool that opens; read-only is the one variable). */
static void ro_open_with_a_slot_not_written(bool removed, const char *tag)
{
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, tag, bds, as, &pool, &s);
    if (removed) {
        STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 2, /*floor=*/2));
        STM_ASSERT_OK(stm_sync_commit(s));
        uint64_t op = 0, np = 0;
        STM_ASSERT_ERR(stm_sync_evacuation_step(s, 2, 0, &op, &np), STM_ENOENT);
        STM_ASSERT_OK(stm_sync_finish_evacuation(s, 2));
    } else {
        STM_ASSERT_OK(stm_pool_fail_device(pool, 1));
    }
    uint64_t paddrs[2] = { 0 };
    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)(i * 7u + 1u);
    stm_blake3_hash want;
    stm_blake3(payload, sizeof payload, &want);
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u, payload, sizeof payload, NULL));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info before;
    STM_ASSERT_OK(stm_sync_info_get(s, &before));
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);

    stm_bdev *rb[NDEV] = {0};
    stm_alloc *ra[NDEV] = {0};
    stm_pool *rp = NULL; stm_sync *rs = NULL;
    STM_ASSERT_OK(reopen_from_roster(true, 0, rb, ra, &rp, &rs));
    const stm_pool_device *slot = stm_pool_device_info(rp, removed ? 2 : 1);
    STM_ASSERT(slot != NULL);
    if (slot) STM_ASSERT_EQ((int)slot->state,
                            (int)(removed ? STM_DEV_STATE_REMOVED
                                          : STM_DEV_STATE_FAULTED));
    STM_ASSERT_EQ(rb[2] == NULL, removed);
    if (rs) {
        stm_sync_info ri;
        STM_ASSERT_OK(stm_sync_info_get(rs, &ri));
        STM_ASSERT_EQ(ri.auth_gen, before.auth_gen);
        STM_ASSERT_TRUE(ri.read_only);
        STM_ASSERT_ERR(stm_sync_commit(rs), STM_EROFS);
        uint8_t back[STM_UB_SIZE];
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_mirror_read(rs, paddrs, 2u, back, sizeof back,
                                           want.bytes));
        STM_ASSERT_EQ(memcmp(back, payload, sizeof back), 0);
    }
    close_reopened(rb, ra, rp, rs);

    STM_ASSERT_OK(reopen_from_roster(false, 0, rb, ra, &rp, &rs));
    if (rs) {
        stm_sync_info wi;
        STM_ASSERT_OK(stm_sync_info_get(rs, &wi));
        STM_ASSERT_EQ(wi.auth_gen, before.auth_gen + 1u);
        STM_ASSERT_FALSE(wi.read_only);
        STM_ASSERT_OK(stm_sync_commit(rs));
    }
    close_reopened(rb, ra, rp, rs);
    unlink_paths();
}

STM_TEST(sync_multi_a_read_only_open_with_a_removed_slot_mounts) {
    ro_open_with_a_slot_not_written(true, "q_ro_rm");
}

STM_TEST(sync_multi_a_read_only_open_with_a_faulted_slot_mounts) {
    ro_open_with_a_slot_not_written(false, "q_ro_flt");
}

/* A commit that fewer than quorum of the devices it writes confirm, none
 * of them read-only, fails STM_EQUORUM: two FAULTED slots of three leave
 * one device written, short of the two the live count's quorum asks. */
STM_TEST(sync_multi_a_commit_short_of_quorum_with_two_faulted_slots_fails) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "q_two_flt", bds, as, &pool, &s);
    STM_ASSERT_OK(stm_pool_fail_device(pool, 1));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info before;
    STM_ASSERT_OK(stm_sync_info_get(s, &before));
    STM_ASSERT_OK(stm_pool_fail_device(pool, 2));
    STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
    stm_sync_info after;
    STM_ASSERT_OK(stm_sync_info_get(s, &after));
    STM_ASSERT_EQ(after.auth_gen, before.auth_gen);
    teardown_mirror_pool(bds, as, pool, s);
}

/* ========================================================================= */
/* P5-4a: device lifecycle — add_device integration with sync.                */
/* ========================================================================= */

/* Build a 2-device pool + run 1 commit. Then add a 3rd device mid-
 * session, commit again. Verify every device's UB carries the
 * expanded roster (device_count=3, new roster_hash, new device's
 * uuid/class/role stamped into its slot). Remount and confirm the
 * decoded roster matches.
 *
 * This is the P5-4a integration story: membership expansion is
 * picked up by the next sync_commit automatically; mount reconstructs
 * the expanded pool from the UB's roster blob. */
STM_TEST(sync_multi_add_device_mid_session_survives_remount) {
    make_paths("add_dev_mid");
    /* Start with 2 devices, add a 3rd later. NDEV=3 fixture opens 3
     * bdev files up-front; we only insert the 3rd into the pool via
     * stm_pool_add_device. */
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);

    /* Two-device pool. */
    stm_pool_open_opts popts;
    memset(&popts, 0, sizeof popts);
    popts.pool_uuid[0] = POOL_UUID[0];
    popts.pool_uuid[1] = POOL_UUID[1];
    popts.device_count = 2;
    for (size_t i = 0; i < 2; i++) {
        popts.devices[i].uuid[0]    = DEV_UUID_LO[i];
        popts.devices[i].uuid[1]    = DEV_UUID_HI;
        popts.devices[i].size_bytes = TEST_DEVICE_BYTES;
        popts.devices[i].role       = STM_DEV_ROLE_DATA;
        popts.devices[i].class_     = STM_DEV_CLASS_SSD;
        popts.devices[i].state      = STM_DEV_STATE_ONLINE;
        popts.devices[i].bdev       = bds[i];
    }
    stm_pool *pool = NULL;
    STM_ASSERT_OK(stm_pool_open(&popts, &pool));

    stm_alloc *a0 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a0));
    /* device 0 keeps device_id=0 by default. */
    stm_alloc *a1 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[1], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[1], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a1));
    STM_ASSERT_OK(stm_alloc_set_device_id(a1, 1));

    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a0, make_wk(), &prof, 0, &s));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, a1));

    /* First commit — 2-device pool. */
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Record the pre-add roster_hash on device 0's latest UB. */
    stm_uberblock ub_pre;
    STM_ASSERT_OK(stm_sb_label_read(bds[0], 1u, 1u, &ub_pre));
    STM_ASSERT_EQ(stm_load_le16(ub_pre.ub_device_count), 2u);
    uint64_t hash_pre = stm_load_le64(ub_pre.ub_roster_hash);

    /* Add device 2 to the pool. */
    stm_pool_device add_dev = {
        .uuid       = { DEV_UUID_LO[2], DEV_UUID_HI },
        .size_bytes = TEST_DEVICE_BYTES,
        .role       = STM_DEV_ROLE_DATA,
        .class_     = STM_DEV_CLASS_SSD,
        .state      = STM_DEV_STATE_ONLINE,
        .bdev       = bds[2],
    };
    STM_ASSERT_OK(stm_pool_add_device(pool, &add_dev));
    STM_ASSERT_EQ(stm_pool_device_count(pool), 3u);

    /* Create an alloc for device 2 and attach it so its tree gets
     * committed alongside. */
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[2], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[2], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a2));
    STM_ASSERT_OK(stm_alloc_set_device_id(a2, 2));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 2, a2));

    /* Second commit — 3-device pool. target_gen lands at auth+2=3. */
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Every device's new UB carries device_count=3 + advanced roster
     * hash. Final gen is 3, in slot 3 of every label; read label 3's. */
    for (size_t i = 0; i < NDEV; i++) {
        stm_uberblock ub_post;
        STM_ASSERT_OK(stm_sb_label_read(bds[i], 3u, 3u, &ub_post));
        STM_ASSERT_EQ(stm_load_le16(ub_post.ub_device_count), 3u);
        uint64_t hash_post = stm_load_le64(ub_post.ub_roster_hash);
        STM_ASSERT(hash_post != hash_pre);
    }

    /* Teardown. */
    stm_sync_close(s);
    stm_alloc_close(a0);
    stm_alloc_close(a1);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Remount. Mount chain reads the UB's roster (device_count=3),
     * reconstructs a 3-device pool, hands to sync. */
    open_bdevs(bds);
    stm_uberblock mount_ub;
    uint32_t lbl = 0, slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(bds[0], &mount_ub, &lbl, &slot));
    STM_ASSERT_EQ(stm_load_le16(mount_ub.ub_device_count), 3u);

    /* Decode the roster and build the pool from it. */
    stm_pool_device decoded[STM_POOL_DEVICES_MAX];
    memset(decoded, 0, sizeof decoded);
    STM_ASSERT_OK(stm_pool_roster_decode(mount_ub.ub_roster, 3u, decoded));
    /* Bind decoded bdevs. */
    for (size_t i = 0; i < 3; i++) decoded[i].bdev = bds[i];

    stm_pool_open_opts mopts;
    memset(&mopts, 0, sizeof mopts);
    mopts.pool_uuid[0] = POOL_UUID[0];
    mopts.pool_uuid[1] = POOL_UUID[1];
    mopts.device_count = 3;
    for (size_t i = 0; i < 3; i++) mopts.devices[i] = decoded[i];
    stm_pool *pool2 = NULL;
    STM_ASSERT_OK(stm_pool_open(&mopts, &pool2));

    stm_alloc *a2s[3] = {0};
    for (size_t i = 0; i < 3; i++) {
        STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &a2s[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(a2s[i], (uint16_t)i));
    }
    stm_sync *s2 = NULL;
    STM_ASSERT_OK(stm_sync_open(pool2, a2s[0], make_wk(), NULL, NULL, &s2));
    STM_ASSERT_OK(stm_sync_attach_alloc(s2, 1, a2s[1]));
    STM_ASSERT_OK(stm_sync_attach_alloc(s2, 2, a2s[2]));

    /* All three alloc trees loaded successfully on remount. */
    stm_sync_close(s2);
    for (size_t i = 0; i < 3; i++) stm_alloc_close(a2s[i]);
    stm_pool_close(pool2);
    close_bdevs(bds);
    unlink_paths();
}

/* ========================================================================= */
/* P5-4b-ii-α: evacuation happy path.                                         */
/* ========================================================================= */

/* The device out and back: what a flush of it lost is stale content from here
 * on, which the replicas answer for. */
static void out_and_back(stm_pool *pool, uint16_t dev)
{
    STM_ASSERT_OK(stm_pool_fail_device(pool, dev));
    STM_ASSERT_OK(stm_pool_rejoin_device(pool, dev));
}

/* An evacuation's step flushes the survivor itself. An error that flush got
 * can be of a write before it, which no barrier after it says anything of: no
 * commit is acknowledged from then on (OPEN-BUGS (eu), (ev)), nor after a
 * barrier of a commit's own that failed, until the device has been out. But one
 * with nothing to write answers for nothing: the step gave back what it had
 * taken, and that commit finds the pool as the last one left it. A
 * flush that lost uberblocks alone is the quorum's to answer for: the next
 * commit stands. */
STM_TEST(sync_multi_a_flush_that_failed_before_a_commit_fails_it) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "lost_flush", bds, as, &pool, &s);
    uint64_t pa[2] = { 0 };
    uint8_t w[STM_UB_SIZE];
    memset(w, 0x5A, sizeof w);
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, pa));
    STM_ASSERT_OK(stm_sync_mirror_write(s, pa, 2u, w, sizeof w, NULL));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 1, /*floor=*/2));
    STM_ASSERT_OK(stm_sync_commit(s));

    uint64_t from = 0, to = 0;
    stm_bdev_inject_fail_after(bds[2], 2);      /* its write, then its flush */
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 1, 2, &from, &to), STM_EIO);
    STM_ASSERT_EQ(stm_bdev_inject_fired_count(bds[2]), 1u);
    const uint64_t w0 = total_writes(bds);
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_EQ(total_writes(bds), w0);
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, pa));
    STM_ASSERT_ERR(stm_sync_commit(s), STM_EIO);
    STM_ASSERT_ERR(stm_sync_commit(s), STM_EIO);
    out_and_back(pool, 2);
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_evacuation_step(s, 1, 2, &from, &to));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Device 2 fails each write and flush of a commit in turn. */
    unsigned taken = 0, refused = 0, lost = 0;
    for (int64_t n = 1;; n++) {
        const uint32_t fired = stm_bdev_inject_fired_count(bds[2]);
        STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, pa));
        stm_bdev_inject_fail_after(bds[2], n);
        const stm_status c = stm_sync_commit(s);
        stm_bdev_inject_fail_after(bds[2], 0);
        if (stm_bdev_inject_fired_count(bds[2]) == fired) {
            STM_ASSERT_OK(c);
            break;
        }
        if (c == STM_OK) taken++;
        else refused++;
        STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, pa));
        const stm_status again = stm_sync_commit(s);
        if (again != STM_OK) {
            STM_ASSERT_ERR(c, STM_EIO);
            STM_ASSERT_ERR(again, STM_EIO);
            STM_ASSERT_ERR(stm_sync_commit(s), STM_EIO);
            out_and_back(pool, 2);
            STM_ASSERT_OK(stm_sync_commit(s));
            lost++;
        }
        STM_ASSERT(n < 200);
    }
    stm_test_info("a commit with one write or flush lost: %u taken, %u refused, "
                  "%u of those for good", taken, refused, lost);
    /* The reservation's four copies, the final's four, their two flushes. */
    STM_ASSERT_EQ(taken, 10u);
    STM_ASSERT(refused > lost);
    STM_ASSERT_EQ(lost, 1u);                                /* the barrier */
    teardown_mirror_pool(bds, as, pool, s);
}

/*
 * Mirror(2) × 3-device pool. Write two blocks via mirror(2), landing
 * replicas on devs 0 + 1. Commit. Evacuate dev 1: each evacuation_step
 * migrates the dev-1 replica to survivor dev 2, freeing the entry
 * from dev 1's alloc tree. After the drain completes, the safe wrapper
 * stm_sync_finish_evacuation verifies drain + flips dev 1 to REMOVED +
 * detaches the alloc handle. The pool continues as a 2-live-device
 * mirror(2) with data readable via (dev_0, dev_2).
 *
 * Exercises EvacuateAtomic from specs/evac.tla: each step is an
 * atomic remove-d + add-s transition on replicas[b]. Dev 0 is the
 * metadata primary and can't be evacuated per R17 P1-1 (device-0
 * guard in pool.c) — this test picks dev 1 as target, dev 2 as
 * survivor.
 */
STM_TEST(sync_multi_evacuate_migrates_to_survivor) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "evac_happy", bds, as, &pool, &s);

    /* Two mirrored writes — exercise multiple alloc entries on dev 1. */
    uint64_t paddrs_a[2] = { 0 }, paddrs_b[2] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs_a));
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs_b));
    STM_ASSERT_EQ(stm_paddr_device(paddrs_a[0]), 0u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs_a[1]), 1u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs_b[0]), 0u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs_b[1]), 1u);

    uint8_t payload_a[STM_UB_SIZE], payload_b[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload_a; i++)
        payload_a[i] = (uint8_t)((i ^ 0xaa) & 0xff);
    for (size_t i = 0; i < sizeof payload_b; i++)
        payload_b[i] = (uint8_t)((i ^ 0x55) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs_a, 2u,
                                            payload_a, sizeof payload_a, &n_conf));
    STM_ASSERT_EQ(n_conf, 2u);
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs_b, 2u,
                                            payload_b, sizeof payload_b, &n_conf));
    STM_ASSERT_EQ(n_conf, 2u);
    /* Persist the mirrored writes + allocator state. */
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Begin evacuation on dev 1. Floor=2: we had 3 live devices, so
     * (live-1)=2 >= floor=2. */
    STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 1, /*floor=*/2));
    const stm_pool_device *d1 = stm_pool_device_info(pool, 1);
    STM_ASSERT(d1 != NULL);
    STM_ASSERT_EQ(d1->state, STM_DEV_STATE_EVACUATING);

    /* Persist EVACUATING state. Quorum still 2 (live=3 incl.
     * EVACUATING). */
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Drain step-by-step. Caller picks survivor=2: dev 0 already holds
     * the other replicas, so picking it would collapse replicas onto
     * one device. Each step migrates one range and returns old/new
     * paddrs for the caller's bptr update. */
    uint64_t old_p = 0, new_p = 0;

    /* Step 1: migrates one of the two dev-1 entries. */
    STM_ASSERT_OK(stm_sync_evacuation_step(s, 1, 2, &old_p, &new_p));
    STM_ASSERT_EQ(stm_paddr_device(old_p), 1u);
    STM_ASSERT_EQ(stm_paddr_device(new_p), 2u);
    if (paddrs_a[1] == old_p) paddrs_a[1] = new_p;
    else if (paddrs_b[1] == old_p) paddrs_b[1] = new_p;
    else STM_ASSERT(false);  /* step returned a paddr we didn't write */

    /* Step 2: migrates the remaining entry. */
    STM_ASSERT_OK(stm_sync_evacuation_step(s, 1, 2, &old_p, &new_p));
    STM_ASSERT_EQ(stm_paddr_device(old_p), 1u);
    STM_ASSERT_EQ(stm_paddr_device(new_p), 2u);
    if (paddrs_a[1] == old_p) paddrs_a[1] = new_p;
    else if (paddrs_b[1] == old_p) paddrs_b[1] = new_p;
    else STM_ASSERT(false);

    /* Step 3: tree drained → STM_ENOENT. Caller proceeds to finish. */
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 1, 2, &old_p, &new_p),
                    STM_ENOENT);

    /* Persist the migrations (survivor reserves + target frees). */
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Finalize via the safe wrapper — verifies drain, flips dev 1 to
     * REMOVED, detaches s->allocs[1] so future commits skip. */
    STM_ASSERT_OK(stm_sync_finish_evacuation(s, 1));
    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 2u);
    STM_ASSERT(stm_pool_device_bdev(pool, 1) == NULL);

    /* Persist REMOVED state. Commit loop now skips dev 1 (state = REMOVED
     * AND allocs[1] is NULL post-detach). */
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Read back via the updated paddrs — one replica on dev 0, the
     * other on dev 2. */
    STM_ASSERT_EQ(stm_paddr_device(paddrs_a[0]), 0u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs_a[1]), 2u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs_b[0]), 0u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs_b[1]), 2u);

    stm_blake3_hash exp_a, exp_b;
    stm_blake3(payload_a, sizeof payload_a, &exp_a);
    stm_blake3(payload_b, sizeof payload_b, &exp_b);

    uint8_t readback[STM_UB_SIZE] = {0};
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs_a, 2u,
                                          readback, sizeof readback,
                                          exp_a.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload_a, sizeof payload_a), 0);

    memset(readback, 0, sizeof readback);
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs_b, 2u,
                                          readback, sizeof readback,
                                          exp_b.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload_b, sizeof payload_b), 0);

    teardown_mirror_pool(bds, as, pool, s);
}

/* R17 P1-2 / P2-5: safe wrappers refuse non-drained devices.
 *   stm_sync_remove_device on a dev with allocated data → STM_EBUSY.
 *   stm_sync_finish_evacuation with data still on target → STM_EBUSY. */
STM_TEST(sync_multi_safe_removal_refuses_non_drained) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "safe_remove", bds, as, &pool, &s);

    /* Seed data on devs 0 + 1. */
    uint64_t paddrs[2] = { 0 };
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)((i ^ 0x33) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u,
                                            payload, sizeof payload, &n_conf));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Dev 1 has allocated data. Safe remove refuses with EBUSY. */
    STM_ASSERT_ERR(stm_sync_remove_device(s, 1, /*floor=*/1), STM_EBUSY);

    /* Begin evacuation, don't drain yet. finish refuses with EBUSY. */
    STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 1, /*floor=*/2));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_ERR(stm_sync_finish_evacuation(s, 1), STM_EBUSY);

    /* Drain + finish via safe wrapper succeeds. */
    uint64_t op = 0, np = 0;
    STM_ASSERT_OK(stm_sync_evacuation_step(s, 1, 2, &op, &np));
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 1, 2, &op, &np),
                    STM_ENOENT);
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_finish_evacuation(s, 1));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 2u);

    teardown_mirror_pool(bds, as, pool, s);
}

/* Guard: evacuation_step on a non-EVACUATING slot refused. Ensures the
 * state byte is the load-bearing signal (not accidentally allowed via
 * other paths). */
STM_TEST(sync_multi_evacuation_step_refuses_non_evacuating) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "evac_guard", bds, as, &pool, &s);

    /* Dev 0 is ONLINE; evac_step refuses. */
    uint64_t op = 0, np = 0;
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 0, 1, &op, &np), STM_EINVAL);
    /* Out-of-range target. */
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 99, 1, &op, &np), STM_EINVAL);
    /* Out-of-range survivor. */
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 0, 99, &op, &np), STM_EINVAL);
    /* Survivor == target. */
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 0, 0, &op, &np), STM_EINVAL);
    /* NULL outputs rejected. */
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 0, 1, NULL, &np), STM_EINVAL);
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 0, 1, &op, NULL), STM_EINVAL);

    teardown_mirror_pool(bds, as, pool, s);
}

/* Empty-target evacuation: begin → step → STM_ENOENT → finish — a
 * device with no allocated data drains in zero steps. */
STM_TEST(sync_multi_evacuate_empty_device_skips_steps) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "evac_empty", bds, as, &pool, &s);

    /* Evacuate dev 2 — nothing reserved there (reserve_mirror(2) used
     * devs 0 + 1 for the setup commit's seed writes). */
    STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 2, /*floor=*/2));
    STM_ASSERT_OK(stm_sync_commit(s));

    uint64_t op = 0, np = 0;
    /* Survivor choice is irrelevant for ENOENT — use dev 0 arbitrarily. */
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 2, 0, &op, &np), STM_ENOENT);

    STM_ASSERT_OK(stm_pool_finish_evacuation(pool, 2));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 2u);

    teardown_mirror_pool(bds, as, pool, s);
}

/* ========================================================================= */
/* P5-4c-α: stm_sync_replace_device_online — ONLINE → ONLINE replace.         */
/* ========================================================================= */

/*
 * Mirror(2) × 3-device pool. Seed two blocks on devs 0 + 1. Add a 4th
 * device and REPLACE device 1 via stm_sync_replace_device_online. Data
 * previously on device 1 migrates to device 3; device 1 transitions
 * to REMOVED. Verify:
 *   - live device count stays at 3 (one-out-one-in).
 *   - old dev's replicas are readable via the new paddrs (post-migration).
 *   - device 1's UUID is burned (R16 F3).
 *   - readback from the updated paddr list returns the original payload.
 */
STM_TEST(sync_multi_replace_device_online_happy_path) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "replace_happy", bds, as, &pool, &s);

    /* Seed two mirrored blocks. Replicas land on devs 0 + 1. */
    uint64_t paddrs_a[2] = {0}, paddrs_b[2] = {0};
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs_a));
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs_b));
    STM_ASSERT_EQ(stm_paddr_device(paddrs_a[1]), 1u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs_b[1]), 1u);

    uint8_t payload_a[STM_UB_SIZE], payload_b[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload_a; i++)
        payload_a[i] = (uint8_t)((i ^ 0xaa) & 0xff);
    for (size_t i = 0; i < sizeof payload_b; i++)
        payload_b[i] = (uint8_t)((i ^ 0x55) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs_a, 2u,
                                            payload_a, sizeof payload_a, &n_conf));
    STM_ASSERT_EQ(n_conf, 2u);
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs_b, 2u,
                                            payload_b, sizeof payload_b, &n_conf));
    STM_ASSERT_EQ(n_conf, 2u);
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Prepare a 4th device: new bdev + new alloc. Fresh UUID. */
    char path4[256];
    snprintf(path4, sizeof path4, "%s/stm_v2_sync_multi_replace_happy_%d_3.bin", stm_test_dir(),
             (int)getpid());
    unlink(path4);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *bd4 = NULL;
    STM_ASSERT_OK(stm_bdev_open(path4, &bo, &bd4));
    STM_ASSERT_OK(stm_bdev_resize(bd4, TEST_DEVICE_BYTES));
    uint64_t uuid4[2] = { 0xfadeULL, DEV_UUID_HI };
    stm_alloc *a4 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bd4, POOL_UUID, uuid4,
                                      TEST_BOOTSTRAP_BYTES, &a4));
    /* Note: caller does NOT pre-set device_id. The wrapper stamps it
     * to the actual slot post-add (which is only knowable inside the
     * pool's wrlock critical section — R19 self-find). */

    stm_pool_device new_dev = {
        .uuid   = { uuid4[0], uuid4[1] },
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
        .bdev   = bd4,
    };

    uint16_t new_slot = UINT16_MAX;
    STM_ASSERT_OK(stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &new_slot));
    STM_ASSERT_EQ(new_slot, 3u);

    /* Device 1 is REMOVED; new device 3 is ONLINE. live=3. */
    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 3u);
    STM_ASSERT_EQ(stm_pool_device_count(pool), 4u);
    const stm_pool_device *dev1 = stm_pool_device_info(pool, 1);
    STM_ASSERT(dev1 != NULL);
    STM_ASSERT_EQ(dev1->state, STM_DEV_STATE_REMOVED);
    STM_ASSERT(dev1->bdev == NULL);
    /* UUID of dev 1 is preserved (burned). */
    STM_ASSERT_EQ(dev1->uuid[0], DEV_UUID_LO[1]);
    const stm_pool_device *dev3 = stm_pool_device_info(pool, 3);
    STM_ASSERT(dev3 != NULL);
    STM_ASSERT_EQ(dev3->state, STM_DEV_STATE_ONLINE);

    /* Replicas that used to be on dev 1 are now on dev 3. Since the
     * caller (this test) doesn't track bptrs, we enumerate dev 3's
     * alloc tree via first_allocated and verify the data is
     * readable. */
    uint64_t alive_paddr = 0, alive_length = 0;
    STM_ASSERT_OK(stm_alloc_first_allocated(a4, &alive_paddr, &alive_length));
    STM_ASSERT_EQ(stm_paddr_device(alive_paddr), 3u);
    /* the 1-block reservation took 2: no allocation leaves a 1-block gap */
    STM_ASSERT_EQ(alive_length, 2u);

    /* Dev 1 UUID can't be re-added (burned). */
    stm_pool_device clash = {
        .uuid   = { DEV_UUID_LO[1], DEV_UUID_HI },
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
        .bdev   = bd4,   /* any non-NULL bdev */
    };
    STM_ASSERT_ERR(stm_pool_add_device(pool, &clash), STM_EEXIST);

    /* Cleanup: detach a4 is the caller's responsibility — finish did it. */
    teardown_mirror_pool(bds, as, pool, s);
    stm_alloc_close(a4);
    stm_bdev_close(bd4);
    unlink(path4);
}

/* ========================================================================= */
/* P5-4d-α: mirror_read skips FAULTED replicas.                              */
/* ========================================================================= */

/* Setup mirror(2) × 3-dev. Write one block to (dev 0, dev 1). Fail
 * dev 1. mirror_read over (paddr_on_0, paddr_on_1) must succeed via
 * dev 0 only — FAULTED dev 1 is skipped, its on-disk bytes NOT
 * read. Rejoin dev 1 and verify read succeeds via either replica. */
STM_TEST(sync_multi_mirror_read_skips_faulted_replica) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "mirror_read_faulted", bds, as, &pool, &s);

    uint64_t paddrs[2] = {0};
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    STM_ASSERT_EQ(stm_paddr_device(paddrs[0]), 0u);
    STM_ASSERT_EQ(stm_paddr_device(paddrs[1]), 1u);

    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)((i ^ 0x77) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u,
                                            payload, sizeof payload, &n_conf));

    stm_blake3_hash expected;
    stm_blake3(payload, sizeof payload, &expected);
    uint8_t readback[STM_UB_SIZE] = {0};

    /* Pre-fail: both replicas serve the read. */
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs, 2u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    /* Fail dev 1. */
    STM_ASSERT_OK(stm_pool_fail_device(pool, 1));

    /* mirror_read still succeeds via dev 0. The iteration tries dev 0
     * first (paddrs[0]); it's ONLINE, bytes match csum, return OK
     * before even touching dev 1. If we flip the order so FAULTED is
     * tried first, the skip path kicks in and we fall through to
     * dev 0. */
    memset(readback, 0, sizeof readback);
    STM_ASSERT_OK(stm_sync_mirror_read(s, paddrs, 2u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    /* Explicit FAULTED-first ordering. Reverse paddrs so dev 1 is
     * tried before dev 0. */
    uint64_t rev_paddrs[2] = { paddrs[1], paddrs[0] };
    memset(readback, 0, sizeof readback);
    STM_ASSERT_OK(stm_sync_mirror_read(s, rev_paddrs, 2u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    /* Rejoin dev 1. Reads work from either replica. */
    STM_ASSERT_OK(stm_pool_rejoin_device(pool, 1));
    memset(readback, 0, sizeof readback);
    STM_ASSERT_OK(stm_sync_mirror_read(s, rev_paddrs, 2u,
                                          readback, sizeof readback,
                                          expected.bytes));
    STM_ASSERT_EQ(memcmp(readback, payload, sizeof payload), 0);

    teardown_mirror_pool(bds, as, pool, s);
}

/* R22 (P5-6 P2-1) regression: replace_device_online resumes cleanly
 * after step-3 (first sync_commit) failure.
 *
 * The previous EVACUATING-resume covered step-5+ failures but NOT the
 * step-3 gap: if the FIRST commit (which persists the ADD) fails, the
 * in-RAM pool has the new slot at ONLINE with new_alloc attached but
 * the durable state is pre-add and old_device stays ONLINE. Retry
 * would hit STM_EEXIST at add_device's UUID uniqueness walk.
 *
 * This test exercises the ADDED-ONLINE resume path via a deterministic
 * injected I/O failure during step 3's bootstrap-pool write on the
 * new device's bdev. */
STM_TEST(sync_multi_replace_resumes_after_step3_commit_failure) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "replace_resume_s3", bds, as, &pool, &s);

    /* Seed one mirrored block so there's something for the drain loop
     * to actually evacuate once the replace completes. */
    uint64_t paddrs[2] = {0};
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)((i ^ 0x9a) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u, payload,
                                           sizeof payload, &n_conf));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Prepare a 4th device, fresh UUID. */
    char path4[256];
    snprintf(path4, sizeof path4,
             "%s/stm_v2_sync_multi_replace_resume_s3_%d_3.bin", stm_test_dir(),
             (int)getpid());
    unlink(path4);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *bd4 = NULL;
    STM_ASSERT_OK(stm_bdev_open(path4, &bo, &bd4));
    STM_ASSERT_OK(stm_bdev_resize(bd4, TEST_DEVICE_BYTES));

    uint64_t uuid4[2] = { 0xc0ffeeULL, DEV_UUID_HI };
    stm_alloc *a4 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bd4, POOL_UUID, uuid4,
                                      TEST_BOOTSTRAP_BYTES, &a4));

    stm_pool_device new_dev = {
        .uuid   = { uuid4[0], uuid4[1] },
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
        .bdev   = bd4,
    };

    /* Arm a one-shot injection on the NEW device. CF-4 B moved the
     * reservation-UB write after phase 2, so the first state-changing
     * op on bd4 inside step 3's commit is the fresh alloc's tree
     * serialize (current_tree_root == 0 always persists) -- failing it
     * fails the commit deterministically before any UB lands, which is
     * exactly the R22 scenario: new roster entry + attached alloc in
     * RAM, no durable progress. (Pre-CF-4-B this test also armed
     * bds[2] to prove a phase-1 quorum loss; the quorum machinery is
     * covered by write_ub_to_all_devices tests -- the resume path only
     * needs SOME step-3 commit failure.) The add's join takes bd4's first
     * JOIN_DEVICE_OPS ops. */
    stm_bdev_inject_fail_after(bd4, JOIN_DEVICE_OPS + 1);

    uint16_t new_slot1 = UINT16_MAX;
    stm_status r1 = stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &new_slot1);
    /* Step 3's sync_commit fails at Phase 1 quorum → STM_EQUORUM
     * bubbles through the replace wrapper.  The in-RAM state at
     * this point has the new roster entry + attached alloc but no
     * durable progress — the scenario R22 targets. */
    STM_ASSERT_NE((int)r1, (int)STM_OK);
    /* Confirm the injection fired. */
    STM_ASSERT(stm_bdev_inject_fired_count(bd4)    >= 1);

    /* Partial-state check: pool has the new slot in RAM at ONLINE with
     * new_alloc attached; dev 1 is still ONLINE (begin_evacuation
     * never ran). This is the exact state the audit flagged — pre-fix
     * the retry below would return STM_EEXIST. */
    STM_ASSERT_EQ(stm_pool_device_count(pool), 4u);
    const stm_pool_device *probe = stm_pool_device_info(pool, 3);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_ONLINE);
    STM_ASSERT_EQ(probe->uuid[0], uuid4[0]);
    probe = stm_pool_device_info(pool, 1);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_ONLINE);

    /* Retry: inject is now disarmed (fired its one shot). Call replace
     * with the SAME args. The resume-from-ONLINE path detects
     * new_device.uuid at an ONLINE slot with new_alloc attached,
     * skips step 1+2+2b, proceeds to step 3. */
    uint16_t new_slot2 = UINT16_MAX;
    STM_ASSERT_OK(stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &new_slot2));
    STM_ASSERT_EQ(new_slot2, 3u);
    STM_ASSERT_EQ(new_slot2, (uint16_t)(new_slot1 == UINT16_MAX ? 3 : new_slot1));

    /* Verify final state: live=3 (dev 1 REMOVED, dev 3 ONLINE), data
     * moved to dev 3's alloc tree. Same end-state as the happy-path
     * test, just via the resume route. */
    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 3u);
    probe = stm_pool_device_info(pool, 1);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_REMOVED);
    STM_ASSERT(probe->bdev == NULL);
    probe = stm_pool_device_info(pool, 3);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_ONLINE);

    uint64_t dev3_paddr = 0, dev3_len = 0;
    STM_ASSERT_OK(stm_alloc_first_allocated(a4, &dev3_paddr, &dev3_len));
    STM_ASSERT_EQ(stm_paddr_device(dev3_paddr), 3u);

    teardown_mirror_pool(bds, as, pool, s);
    stm_alloc_close(a4);
    stm_bdev_close(bd4);
    unlink(path4);
}

/* The retry after a failure past step 5 takes its own route, straight to the
 * drain, and must still release the claim it took at the end. Moving the
 * failure later one write at a time finds that state without knowing how many
 * writes each earlier step makes. */
/* A mirror pool holding one committed write, and a fresh device to replace device 1. */
static void replace_resume_setup(stm_bdev **bds, stm_alloc **as, stm_pool **pool,
                                 stm_sync **s, const char *path4,
                                 stm_bdev **bd4, stm_alloc **a4)
{
    setup_mirror_pool(2, "replace_resume_drain", bds, as, pool, s);
    uint64_t paddrs[2] = {0};
    STM_ASSERT_OK(stm_sync_reserve_mirror(*s, 1u, 2u, paddrs));
    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)((i ^ 0x3c) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(*s, paddrs, 2u, payload,
                                           sizeof payload, &n_conf));
    STM_ASSERT_OK(stm_sync_commit(*s));
    unlink(path4);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(path4, &bo, bd4));
    STM_ASSERT_OK(stm_bdev_resize(*bd4, TEST_DEVICE_BYTES));
    uint64_t uuid4[2] = { 0x7e57eeULL, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(*bd4, POOL_UUID, uuid4,
                                      TEST_BOOTSTRAP_BYTES, a4));
}

STM_TEST(sync_multi_replace_resumed_at_its_drain_releases_its_claim) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    stm_bdev *bd4 = NULL; stm_alloc *a4 = NULL;
    char path4[256];
    snprintf(path4, sizeof path4,
             "%s/stm_v2_sync_multi_replace_resume_drain_%d_3.bin", stm_test_dir(),
             (int)getpid());
    stm_pool_device new_dev = {
        .uuid   = { 0x7e57eeULL, DEV_UUID_HI },
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
    };

    /* One failure on the new device, on a fresh pool, at each place in turn, until one
     * leaves the old device EVACUATING with the claim held: the drain's write. A failure
     * the quorum carries (an uberblock write) lets the replace finish, which shows
     * nothing either way, so that place is passed over. */
    uint16_t slot = UINT16_MAX;
    bool evacuating = false;
    for (int64_t after = 1; after < 512 && !evacuating; after++) {
        if (s) {
            teardown_mirror_pool(bds, as, pool, s);
            stm_alloc_close(a4);
            stm_bdev_close(bd4);
            unlink(path4);
            for (int i = 0; i < NDEV; i++) { bds[i] = NULL; as[i] = NULL; }
            pool = NULL; s = NULL; bd4 = NULL; a4 = NULL;
        }
        replace_resume_setup(bds, as, &pool, &s, path4, &bd4, &a4);
        if (!s || !bd4 || !a4) break;
        new_dev.bdev = bd4;
        stm_bdev_inject_fail_after(bd4, after);
        stm_status r = stm_sync_replace_device_online(
            s, /*old=*/1, &new_dev, a4, /*floor=*/2, &slot);
        if (r == STM_OK) continue;
        const stm_pool_device *old = stm_pool_device_info(pool, 1);
        evacuating = old && old->state == STM_DEV_STATE_EVACUATING;
    }
    STM_ASSERT(evacuating);
    if (evacuating) {
        STM_ASSERT_EQ((int)stm_pool_replace_claim(pool), 3);
        stm_bdev_inject_fail_after(bd4, 0);

        /* That place is a barrier with the half of a reservation alone in
         * flight on the new device: no loss, for the retry writes it again. */
        STM_ASSERT_EQ(stm_bdev_flush_losses(bd4), 0u);
        slot = UINT16_MAX;
        STM_ASSERT_OK(stm_sync_replace_device_online(
            s, /*old=*/1, &new_dev, a4, /*floor=*/2, &slot));
        STM_ASSERT_EQ(slot, 3u);
        STM_ASSERT_EQ((int)stm_pool_replace_claim(pool),
                       (int)STM_POOL_REPLACE_CLAIM_NONE);
        const stm_pool_device *probe = stm_pool_device_info(pool, 1);
        STM_ASSERT(probe != NULL);
        if (probe) STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_REMOVED);
    }

    if (s) {
        teardown_mirror_pool(bds, as, pool, s);
        stm_alloc_close(a4);
        stm_bdev_close(bd4);
        unlink(path4);
    }
}

/* P5-8 regression: while a replace is in flight (stuck after step-3
 * failure, holding the new slot at ONLINE in RAM), an external caller
 * cannot fire begin_evacuation / fail_device / remove_device on the
 * new slot — it's claimed by the in-flight replace.  Pre-P5-8, R22
 * P3-3/P3-4 documented these as adversarial wedge scenarios. */
STM_TEST(sync_multi_replace_claim_blocks_concurrent_mutators) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "replace_claim_blocks", bds, as, &pool, &s);

    char path4[256];
    snprintf(path4, sizeof path4,
             "%s/stm_v2_sync_multi_replace_claim_blocks_%d_3.bin", stm_test_dir(),
             (int)getpid());
    unlink(path4);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *bd4 = NULL;
    STM_ASSERT_OK(stm_bdev_open(path4, &bo, &bd4));
    STM_ASSERT_OK(stm_bdev_resize(bd4, TEST_DEVICE_BYTES));
    uint64_t uuid4[2] = { 0xa5a5a5ULL, DEV_UUID_HI };
    stm_alloc *a4 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bd4, POOL_UUID, uuid4,
                                      TEST_BOOTSTRAP_BYTES, &a4));
    stm_pool_device new_dev = {
        .uuid   = { uuid4[0], uuid4[1] },
        .role   = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE, .bdev = bd4,
    };

    /* Force step-3 commit failure → partial state with claim held on
     * slot 3 (the newly added slot).  Inject on 2 of 4 post-add
     * devices so quorum (3) is starved. */
    stm_bdev_inject_fail_after(bd4, JOIN_DEVICE_OPS + 1);  /* past the add's join */
    stm_bdev_inject_fail_after(bds[2], 1);
    uint16_t slot = UINT16_MAX;
    STM_ASSERT_NE((int)stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &slot), (int)STM_OK);

    /* Confirm: claim is held on slot 3. */
    STM_ASSERT_EQ((int)stm_pool_replace_claim(pool), 3);

    /* External pool-layer mutators on slot 3 refuse STM_EBUSY: */
    STM_ASSERT_ERR(stm_pool_fail_device(pool, 3), STM_EBUSY);
    STM_ASSERT_ERR(stm_pool_begin_evacuation(pool, 3, /*floor=*/2),
                     STM_EBUSY);
    STM_ASSERT_ERR(stm_pool_remove_device(pool, 3, /*floor=*/2),
                     STM_EBUSY);
    STM_ASSERT_ERR(stm_pool_finish_evacuation(pool, 3), STM_EBUSY);

    /* R23 P3-4: external sync-layer wrappers (which use _locked pool
     * primitives that bypass the pool-level claim check) ALSO refuse
     * STM_EBUSY via the explicit claim check at the sync boundary. */
    STM_ASSERT_ERR(stm_sync_remove_device(s, 3, /*floor=*/2), STM_EBUSY);
    STM_ASSERT_ERR(stm_sync_finish_evacuation(s, 3), STM_EBUSY);

    /* Mutators on slot 1 (the OLD device, still ONLINE; not claimed)
     * are unaffected — but they go through their own state-machine
     * checks. fail_device(1) succeeds. */
    STM_ASSERT_OK(stm_pool_fail_device(pool, 1));
    STM_ASSERT_OK(stm_pool_rejoin_device(pool, 1));

    /* Retry: replaces should clear + re-acquire claim cleanly. */
    STM_ASSERT_OK(stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &slot));
    STM_ASSERT_EQ(slot, 3u);

    /* On success the claim is released. */
    STM_ASSERT_EQ((int)stm_pool_replace_claim(pool),
                   (int)STM_POOL_REPLACE_CLAIM_NONE);

    teardown_mirror_pool(bds, as, pool, s);
    stm_alloc_close(a4);
    stm_bdev_close(bd4);
    unlink(path4);
}

/* R22 (P5-7) regression: two consecutive step-3 failures followed by
 * a successful third attempt. Covers the "multi-retry works" claim
 * that the idempotent-commit short-circuits (R7c P2-5 alloc +
 * R14b P2-1 keyschema + alloc_roots idempotency) hold across
 * repeated resume attempts. */
STM_TEST(sync_multi_replace_multi_retry_converges) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "replace_multi_retry", bds, as, &pool, &s);

    uint64_t paddrs[2] = {0};
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)((i ^ 0xd7) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u, payload,
                                           sizeof payload, &n_conf));
    STM_ASSERT_OK(stm_sync_commit(s));

    char path4[256];
    snprintf(path4, sizeof path4,
             "%s/stm_v2_sync_multi_replace_multi_retry_%d_3.bin", stm_test_dir(),
             (int)getpid());
    unlink(path4);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *bd4 = NULL;
    STM_ASSERT_OK(stm_bdev_open(path4, &bo, &bd4));
    STM_ASSERT_OK(stm_bdev_resize(bd4, TEST_DEVICE_BYTES));
    uint64_t uuid4[2] = { 0x7e57edULL, DEV_UUID_HI };
    stm_alloc *a4 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bd4, POOL_UUID, uuid4,
                                      TEST_BOOTSTRAP_BYTES, &a4));

    stm_pool_device new_dev = {
        .uuid   = { uuid4[0], uuid4[1] },
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
        .bdev   = bd4,
    };

    /* First attempt: fail step 3 quorum via 2-device inject. */
    stm_bdev_inject_fail_after(bd4, JOIN_DEVICE_OPS + 1);  /* past the add's join */
    stm_bdev_inject_fail_after(bds[2], 1);
    uint16_t slot = UINT16_MAX;
    STM_ASSERT_NE((int)stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &slot), (int)STM_OK);

    /* Partial state confirmed. */
    const stm_pool_device *probe = stm_pool_device_info(pool, 3);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_ONLINE);
    /* R23 P3-3: claim must be held throughout failure window. */
    STM_ASSERT_EQ((int)stm_pool_replace_claim(pool), 3);

    /* Second attempt: also fail via another 2-device inject. This
     * exercises the resume path running + failing AGAIN without
     * corrupting in-RAM state. */
    stm_bdev_inject_fail_after(bd4, 1);
    stm_bdev_inject_fail_after(bds[2], 1);
    STM_ASSERT_NE((int)stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &slot), (int)STM_OK);

    probe = stm_pool_device_info(pool, 3);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_ONLINE);
    probe = stm_pool_device_info(pool, 1);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_ONLINE);
    /* R23 P3-3: still held after second failure (idempotent reclaim). */
    STM_ASSERT_EQ((int)stm_pool_replace_claim(pool), 3);

    /* Third attempt: no inject → resume path drives the replace to
     * completion. Idempotent commits write byte-identical UBs. */
    STM_ASSERT_OK(stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4, /*floor=*/2, &slot));
    STM_ASSERT_EQ(slot, 3u);
    /* R23 P3-3: claim released on full success. */
    STM_ASSERT_EQ((int)stm_pool_replace_claim(pool),
                   (int)STM_POOL_REPLACE_CLAIM_NONE);

    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 3u);
    probe = stm_pool_device_info(pool, 1);
    STM_ASSERT(probe != NULL);
    STM_ASSERT_EQ((int)probe->state, (int)STM_DEV_STATE_REMOVED);

    teardown_mirror_pool(bds, as, pool, s);
    stm_alloc_close(a4);
    stm_bdev_close(bd4);
    unlink(path4);
}

/* R22 (P5-7) P3-1 regression: resume refuses to target slot 0 (the
 * metadata primary), matching stm_sync_attach_alloc's "primary is
 * fixed" rule. Without this guard a caller whose new_device.uuid
 * happens to equal device 0's UUID could drain data onto the
 * primary, violating the fixed-primary invariant. */
STM_TEST(sync_multi_replace_refuses_resume_into_slot_zero) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "replace_resume_slot0", bds, as, &pool, &s);

    /* Construct a fake new_device struct whose UUID coincides with
     * device 0's. Pair with as[0] (the primary alloc) to satisfy
     * alloc-identity + belt checks — every condition except the new
     * slot-0 refusal passes. */
    stm_pool_device fake_new = {
        .uuid   = { DEV_UUID_LO[0], DEV_UUID_HI },   /* = dev 0's uuid */
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
        .bdev   = bds[0],                             /* any non-NULL bdev */
    };

    uint16_t slot = UINT16_MAX;
    /* The direct call would hit old_device_id=1's path, find
     * new_device.uuid at slot 0 (ONLINE, primary), alloc-identity
     * matches (as[0]), and would slip through to goto added_ready
     * without the guard. With the P3-1 guard, the slot-0 refusal
     * fires and returns STM_EEXIST. */
    STM_ASSERT_ERR(stm_sync_replace_device_online(
        s, /*old=*/1, &fake_new, as[0], /*floor=*/2, &slot),
        STM_EEXIST);

    /* Pool state unchanged. */
    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 3u);
    STM_ASSERT_EQ(stm_pool_device_count(pool), 3u);

    teardown_mirror_pool(bds, as, pool, s);
}

/* R22 (P5-6 P2-1) negative regression: same-UUID-but-different-alloc
 * is a genuine conflict, not a resume. The resume path MUST NOT
 * accept a caller that passes the same new_device.uuid but a fresh
 * alloc object — that would silently forget the first alloc. */
STM_TEST(sync_multi_replace_refuses_same_uuid_different_alloc) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "replace_resume_uuid_conflict", bds, as, &pool, &s);

    /* Prepare a 4th device. Force the first replace to fail at step 3
     * via inject, so we reach the "UUID already in roster" path. */
    char path4[256];
    snprintf(path4, sizeof path4,
             "%s/stm_v2_sync_multi_replace_resume_conflict_%d_3.bin", stm_test_dir(),
             (int)getpid());
    unlink(path4);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *bd4 = NULL;
    STM_ASSERT_OK(stm_bdev_open(path4, &bo, &bd4));
    STM_ASSERT_OK(stm_bdev_resize(bd4, TEST_DEVICE_BYTES));
    uint64_t uuid4[2] = { 0xd00d1eULL, DEV_UUID_HI };
    stm_alloc *a4a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bd4, POOL_UUID, uuid4,
                                      TEST_BOOTSTRAP_BYTES, &a4a));

    stm_pool_device new_dev = {
        .uuid   = { uuid4[0], uuid4[1] },
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
        .bdev   = bd4,
    };

    stm_bdev_inject_fail_after(bd4, JOIN_DEVICE_OPS + 1);  /* past the add's join */
    stm_bdev_inject_fail_after(bds[2], 1);
    uint16_t slot = UINT16_MAX;
    stm_status r1 = stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4a, /*floor=*/2, &slot);
    STM_ASSERT_NE((int)r1, (int)STM_OK);

    /* Now create a DIFFERENT alloc with the same UUID claim.
     * This simulates a bug / misuse where the caller forgets they
     * already have a4a attached and passes a fresh alloc.
     * Re-using the same bdev is OK for the test — stm_alloc_create
     * on the same bdev would overwrite its bootstrap, but we don't
     * call it; we exercise the replace entry path's rejection. */
    stm_alloc *a4b_placeholder = NULL;
    /* For the regression we just need a non-NULL alloc pointer
     * different from a4a. A second stm_alloc_create would clobber
     * the bootstrap so we use a different in-RAM alloc handle by
     * creating one on a throwaway bdev — even cleaner, just pass
     * as[0] (the primary alloc) which is definitely NOT attached
     * at slot 3. The function should reject STM_EEXIST because
     * s->allocs[3] == a4a != as[0]. */
    a4b_placeholder = as[0];

    STM_ASSERT_ERR(stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4b_placeholder, /*floor=*/2, &slot),
        STM_EEXIST);

    /* Sanity: retrying with the ORIGINAL a4a still works (the resume
     * path accepts). */
    STM_ASSERT_OK(stm_sync_replace_device_online(
        s, /*old=*/1, &new_dev, a4a, /*floor=*/2, &slot));
    STM_ASSERT_EQ(slot, 3u);

    teardown_mirror_pool(bds, as, pool, s);
    stm_alloc_close(a4a);
    stm_bdev_close(bd4);
    unlink(path4);
}

/* A replace whose new device fails its setup rolls the add back. When the
 * floor lets the rollback remove the new slot, the replace answers the
 * setup's error and the sync goes on; when the floor keeps the slot, the
 * sync wedges and the replace answers the wedge. */
static void replace_rollback_leg(const char *tag, size_t floor,
                                 stm_status want)
{
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, tag, bds, as, &pool, &s);
    char path4[256];
    snprintf(path4, sizeof path4, "%s/stm_v2_sync_multi_%s_%d_3.bin", stm_test_dir(), tag,
             (int)getpid());
    unlink(path4);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *bd4 = NULL;
    STM_ASSERT_OK(stm_bdev_open(path4, &bo, &bd4));
    STM_ASSERT_OK(stm_bdev_resize(bd4, TEST_DEVICE_BYTES));
    uint64_t uuid4[2] = { 0xbac4ULL, DEV_UUID_HI };
    stm_alloc *a4 = NULL;
    STM_ASSERT_OK(stm_alloc_create(bd4, POOL_UUID, uuid4,
                                   TEST_BOOTSTRAP_BYTES, &a4));
    /* a reserve fixes the alloc's device id, so the replace cannot stamp
     * the new slot's */
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a4, 1u, 0, &p));
    stm_pool_device new_dev = {
        .uuid   = { uuid4[0], uuid4[1] },
        .role   = STM_DEV_ROLE_DATA,
        .class_ = STM_DEV_CLASS_SSD,
        .state  = STM_DEV_STATE_ONLINE,
        .bdev   = bd4,
    };
    uint16_t slot = UINT16_MAX;
    STM_ASSERT_ERR(stm_sync_replace_device_online(s, /*old=*/1, &new_dev, a4,
                                                  floor, &slot), want);
    if (want == STM_EWEDGED) {
        /* premise: the rollback's remove refused, so the new slot is live */
        STM_ASSERT_EQ(stm_pool_live_device_count(pool), 4u);
        STM_ASSERT_ERR(stm_sync_commit(s), STM_EWEDGED);
    } else {
        STM_ASSERT_EQ(stm_pool_live_device_count(pool), 3u);
        STM_ASSERT_OK(stm_sync_commit(s));
    }
    teardown_mirror_pool(bds, as, pool, s);
    stm_alloc_close(a4);
    stm_bdev_close(bd4);
    unlink(path4);
}

STM_TEST(sync_multi_replace_whose_rollback_fails_answers_the_wedge) {
    replace_rollback_leg("replace_back_ok", 2u, STM_EBUSY);
    replace_rollback_leg("replace_back_wedge", 4u, STM_EWEDGED);
}

/* R21 (P5-6 P1) regression: sync_commit must succeed with one FAULTED
 * device on a 3-device mirror(2). Before the fix, the commit's per-alloc
 * loop and write_ub_to_all_devices would try to write through the
 * FAULTED bdev and either hang or propagate STM_EIO, starving quorum
 * even though 2/3 = quorum threshold. Post-fix they skip FAULTED
 * entirely — symmetric with mirror_read's P5-4d-α behavior. */
STM_TEST(sync_multi_commit_succeeds_with_one_faulted) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "commit_faulted", bds, as, &pool, &s);

    /* Reserve-mirror + write so there's real per-device data to commit. */
    uint64_t paddrs[2] = {0};
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 2u, 2u, paddrs));
    uint8_t payload[2u * STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)((i ^ 0x33) & 0xff);
    size_t n_conf = 0;
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u,
                                           payload, sizeof payload, &n_conf));
    STM_ASSERT_OK(stm_sync_commit(s));

    /* Record auth gen before the fail. */
    stm_sync_info before;
    STM_ASSERT_OK(stm_sync_info_get(s, &before));

    /* Fail dev 1. bdev pointer preserved (P5-4d-α) so the write paths
     * would still try to use it without the skip. */
    STM_ASSERT_OK(stm_pool_fail_device(pool, 1));

    /* Commit MUST still succeed using dev 0 + dev 2 for quorum on the
     * reservation + final UBs; the FAULTED dev 1 is skipped in both
     * the per-alloc loop and write_ub_to_all_devices. auth advances by 2. */
    STM_ASSERT_OK(stm_sync_commit(s));

    stm_sync_info after;
    STM_ASSERT_OK(stm_sync_info_get(s, &after));
    STM_ASSERT_EQ(after.auth_gen, before.auth_gen + 2u);

    /* Rejoin dev 1. Subsequent commits include it again. mirror_read's
     * csum-fallback (pre-P5-4d-β reconcile) masks any stale content. */
    STM_ASSERT_OK(stm_pool_rejoin_device(pool, 1));
    STM_ASSERT_OK(stm_sync_commit(s));

    stm_sync_info after_rejoin;
    STM_ASSERT_OK(stm_sync_info_get(s, &after_rejoin));
    STM_ASSERT_EQ(after_rejoin.auth_gen, after.auth_gen + 2u);

    teardown_mirror_pool(bds, as, pool, s);
}

/* FAULTED source → STM_ENOTSUPPORTED (P5-4c-β reconstruct path not yet
 * implemented). device_id=0 also STM_ENOTSUPPORTED (metadata primary).
 * R19 P3-3: actually exercise the FAULTED branch using
 * stm_pool_fail_device (P5-4d-α). */
STM_TEST(sync_multi_replace_device_refuses_unsupported_paths) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "replace_refuse", bds, as, &pool, &s);

    /* Arg-shape validation. Skip bdev / alloc open for these — the
     * function's pre-checks fire before any mutation. */
    stm_pool_device placeholder_dev = {
        .uuid = { 0xcafeULL, 0xbabeULL },
        .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
        .state = STM_DEV_STATE_ONLINE, .bdev = bds[0],  /* borrowed */
    };

    /* Device 0 guard: STM_ENOTSUPPORTED. */
    stm_status r0 = stm_sync_replace_device_online(
        s, 0, &placeholder_dev, as[0], 1, NULL);
    STM_ASSERT_ERR(r0, STM_ENOTSUPPORTED);

    /* NULL args. */
    STM_ASSERT_ERR(stm_sync_replace_device_online(NULL, 1,
                     &placeholder_dev, as[0], 1, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_sync_replace_device_online(s, 1, NULL,
                     as[0], 1, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_sync_replace_device_online(s, 1,
                     &placeholder_dev, NULL, 1, NULL), STM_EINVAL);

    /* R19 P3-3: fail dev 1, then try to replace it — must refuse
     * with STM_ENOTSUPPORTED (reconstruct path is P5-4c-β). */
    STM_ASSERT_OK(stm_pool_fail_device(pool, 1));
    stm_status rf = stm_sync_replace_device_online(
        s, 1, &placeholder_dev, as[0], 1, NULL);
    STM_ASSERT_ERR(rf, STM_ENOTSUPPORTED);
    /* Rejoin to leave the pool in a clean state for teardown. */
    STM_ASSERT_OK(stm_pool_rejoin_device(pool, 1));

    teardown_mirror_pool(bds, as, pool, s);
}

/* ========================================================================= */
/* P5-4b-ii-β: per-pool lock stress (R16 F4 discharge).                      */
/* ========================================================================= */

/* Shared state for the stress test. */
typedef struct {
    stm_sync           *s;
    atomic_int          stop;
    atomic_uint_fast64_t commits;   /* commits completed by reader thread */
    atomic_uint_fast64_t reserves;  /* reserves completed by writer thread */
} stress_ctx;

static void *stress_commit_thread(void *arg) {
    stress_ctx *c = arg;
    while (!atomic_load(&c->stop)) {
        stm_status s = stm_sync_commit(c->s);
        if (s == STM_OK) {
            atomic_fetch_add(&c->commits, 1);
        } else if (s != STM_EQUORUM && s != STM_EROFS && s != STM_EWEDGED) {
            /* Other errors are unexpected under stress — fail loudly. */
            STM_ASSERT_OK(s);
        }
    }
    return NULL;
}

static void *stress_reserve_thread(void *arg) {
    stress_ctx *c = arg;
    while (!atomic_load(&c->stop)) {
        uint64_t paddrs[2] = { 0 };
        stm_status rs = stm_sync_reserve_mirror(c->s, 1u, 2u, paddrs);
        if (rs == STM_OK) {
            /* Don't write — just exercise reserve + free. free_gen=0
             * so the next commit sweeps the entries. */
            (void)paddrs;
            atomic_fetch_add(&c->reserves, 1);
        }
        /* Some errors (ENOSPC if we exhaust the device, EROFS, etc.)
         * are acceptable under stress; only data races are what this
         * test catches under TSan. */
    }
    return NULL;
}

/* Concurrent sync_commit + sync_reserve_mirror for ~200ms. Under
 * TSan, any data race between the pool-read phase of commit and the
 * pool-read phase of reserve would fire. With pool.rdlock held by
 * both (shared), they proceed concurrently without racing. */
STM_TEST(sync_multi_pool_lock_rwlock_concurrent_readers) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "beta_stress_rd", bds, as, &pool, &s);

    stress_ctx c = { .s = s, .stop = 0, .commits = 0, .reserves = 0 };

    pthread_t t_commit, t_reserve;
    STM_ASSERT_EQ(pthread_create(&t_commit, NULL,
                                    stress_commit_thread, &c), 0);
    STM_ASSERT_EQ(pthread_create(&t_reserve, NULL,
                                    stress_reserve_thread, &c), 0);

    /* Burn ~200ms — enough cycles to surface race hazards under TSan. */
    usleep(200 * 1000);

    atomic_store(&c.stop, 1);
    pthread_join(t_commit, NULL);
    pthread_join(t_reserve, NULL);

    /* Both threads made progress — proves the lock doesn't deadlock
     * and shared readers compose correctly. */
    STM_ASSERT(atomic_load(&c.commits) > 0);
    STM_ASSERT(atomic_load(&c.reserves) > 0);

    teardown_mirror_pool(bds, as, pool, s);
}

/* Concurrent sync_commit + begin_evacuation/finish_evacuation. The
 * mutators take the exclusive lock; sync_commit takes shared. They
 * serialize cleanly with no data races (TSan clean) and no deadlock. */
STM_TEST(sync_multi_pool_lock_writer_serializes_with_readers) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "beta_stress_wr", bds, as, &pool, &s);

    stress_ctx c = { .s = s, .stop = 0, .commits = 0, .reserves = 0 };

    pthread_t t_commit;
    STM_ASSERT_EQ(pthread_create(&t_commit, NULL,
                                    stress_commit_thread, &c), 0);

    /* Brief warm-up so the commit thread is in flight. */
    usleep(50 * 1000);

    /* Mutator path — exclusive lock. Each begin/finish cycle races
     * with whatever commits are in flight; the pool's wrlock
     * serializes them. TSan watches for any pool-state read that
     * escaped the shared lock. Dev 2 is ONLINE, has no data, and is
     * not the metadata primary (R17 P1-1 allows it). Subsequent
     * iterations evacuate the freshly-appended slot. A commit follows
     * each remove and each add: a roster change is one device (vote 164),
     * and the commit thread need not land one in between. */
    uint16_t evac_target = 2;
    stm_bdev *added[5] = {0};
    for (int i = 0; i < 5; i++) {
        STM_ASSERT_OK(stm_pool_begin_evacuation(pool, evac_target,
                                                   /*floor=*/2));
        STM_ASSERT_OK(stm_sync_finish_evacuation(s, evac_target));
        STM_ASSERT_OK(stm_sync_commit(s));
        /* Re-add so the loop can repeat. UUID must be fresh per add
         * (REMOVED-slot UUIDs are burned). */
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        char path[256];
        snprintf(path, sizeof path,
                 "%s/stm_v2_sync_multi_beta_wr_readd_%d_%d.bin", stm_test_dir(),
                 (int)getpid(), i);
        unlink(path);
        stm_bdev *new_bd = NULL;
        STM_ASSERT_OK(stm_bdev_open(path, &bo, &new_bd));
        added[i] = new_bd;
        /* The handle keeps the file; no path outlives the run. */
        unlink(path);
        STM_ASSERT_OK(stm_bdev_resize(new_bd, TEST_DEVICE_BYTES));
        stm_pool_device add = {
            .uuid   = { 0xb00bULL + i, 0xdeadULL + i },
            .role   = STM_DEV_ROLE_DATA,
            .class_ = STM_DEV_CLASS_SSD,
            .state  = STM_DEV_STATE_ONLINE,
            .bdev   = new_bd,
        };
        STM_ASSERT_OK(stm_pool_add_device(pool, &add));
        STM_ASSERT_OK(stm_sync_commit(s));
        /* The new device lands at the tail — that's our next evac
         * target. device_count grows by 1 each iteration since
         * REMOVED slots persist (P5-4b-i). Its handle is closed once
         * the pool is: a REMOVED slot's or the last one's. */
        evac_target = (uint16_t)(stm_pool_device_count(pool) - 1);
        usleep(10 * 1000);
    }

    atomic_store(&c.stop, 1);
    pthread_join(t_commit, NULL);

    /* Reader made progress despite the writer churn. */
    STM_ASSERT(atomic_load(&c.commits) > 0);

    teardown_mirror_pool(bds, as, pool, s);
    for (int i = 0; i < 5; i++)
        if (added[i]) stm_bdev_close(added[i]);
}

/* On a mirror, a device with no run as long as a piece makes the piece as
 * short as its first free run: with device 1's free space all 3-block
 * gaps, 12 blocks of data go in pieces of 2, 3 blocks a piece on each
 * device, and read back. */
STM_TEST(sync_multi_a_mirror_piece_fits_the_other_device) {
    const uint64_t K = 4096u, D = 12u;
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "mirror_pieces", bds, as, &pool, &s);
    uint64_t runs[1024];
    size_t nr = 0;
    while (nr < 1024u && stm_alloc_reserve(as[1], 3u, 0, &runs[nr]) == STM_OK)
        nr++;
    STM_ASSERT_TRUE(nr > 16u && nr < 1024u);
    for (size_t i = 1; i + 1 < nr; i += 2)
        STM_ASSERT_OK(stm_alloc_free(as[1], runs[i], 1));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_commit(s));
    uint64_t pa = 0;
    STM_ASSERT_ERR(stm_alloc_reserve(as[1], 4u, 0, &pa), STM_ENOSPC);
    uint8_t buf[12u * 4096u], back[12u * 4096u];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)(i * 7u + 3u);
    const uint64_t f0 = stm_alloc_data_free_blocks(as[0]);
    const uint64_t f1 = stm_alloc_data_free_blocks(as[1]);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1, 9u, 0, buf, (size_t)(D * K)));
    STM_ASSERT_EQ(f0 - stm_alloc_data_free_blocks(as[0]), (uint64_t)(3u * D / 2u));
    STM_ASSERT_EQ(f1 - stm_alloc_data_free_blocks(as[1]), (uint64_t)(3u * D / 2u));
    size_t n_rec = 0;
    STM_ASSERT_OK(stm_extent_count_for_ino(stm_sync_extent_index(s), 1, 9u,
                                           &n_rec));
    STM_ASSERT_EQ(n_rec, (size_t)(D / 2u));
    size_t got = 0;
    while (got < sizeof back) {
        size_t n = 0;
        STM_ASSERT_OK(stm_sync_read_extent(s, 1, 9u, got, back + got,
                                           sizeof back - got, &n));
        if (n == 0) break;
        got += n;
    }
    STM_ASSERT_EQ(got, sizeof back);
    STM_ASSERT_EQ(memcmp(back, buf, sizeof buf), 0);
    teardown_mirror_pool(bds, as, pool, s);
}

/* A mirror's second device asks for one run as long as the first one's. Its mark at
 * the end of its free space, a drain finds that in front of it, as the first device
 * would: refused, every run of the pool longer than a block would wait for a mount. */
STM_TEST(sync_multi_a_mirrors_drain_starts_at_the_front_again) {
    enum { RUN = 65536 / 4096 + 1 };
    static uint8_t buf[65536], back[65536];
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "mirror_mark", bds, as, &pool, &s);
    uint64_t gap = 0, p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(as[1], 2u * (uint64_t)RUN, 0, &gap));
    for (uint64_t n = 4096u; n > 1u; n /= 2u)
        while (stm_alloc_reserve(as[1], n, 0, &p) == STM_OK) { }
    STM_ASSERT_OK(stm_alloc_free(as[1], gap, 1));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_EQ(stm_alloc_data_free_blocks(as[1]), 2u * (uint64_t)RUN);
    memset(buf, 0x4d, sizeof buf);
    const uint64_t lo = stm_paddr_offset(gap);
    for (unsigned i = 0; i < 3u; i++) {
        stm_bdev_inject_write_range(bds[1], lo * 4096u,
                                    i < 2u ? (lo + 2u * (uint64_t)RUN) * 4096u : 0);
        stm_sync_drain_begin(s);
        const stm_status ws = stm_sync_write_extent(s, 1, 9u, 0, buf, sizeof buf);
        stm_sync_drain_end(s);
        STM_ASSERT_EQ(ws, i < 2u ? STM_EIO : STM_OK);
        STM_ASSERT_EQ(stm_sync_drain_spent(s), 0u);
        STM_ASSERT_EQ(stm_sync_drain_pass(s), i == 0u ? STM_ENOSPC : i == 1u ? STM_OK : STM_ENOENT);
        if (i == 0u) stm_sync_drain_cut(s);
    }
    size_t got = 0;
    STM_ASSERT_OK(stm_sync_read_extent(s, 1, 9u, 0, back, sizeof back, &got));
    STM_ASSERT_EQ(got, sizeof back);
    STM_ASSERT_EQ(memcmp(back, buf, sizeof buf), 0);
    teardown_mirror_pool(bds, as, pool, s);
}

typedef struct { stm_bdev *d; unsigned nth; } mm_breaks;

/* From the nth write on the device takes none. */
static void mm_break(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    mm_breaks *w = ctx;
    (void)offset;
    (void)len;
    if (is_write && w->nth != 0u && --w->nth == 0u)
        stm_bdev_inject_write_range(w->d, 0, UINT64_MAX);
}

/* The pieces of a run that a device refused are free again, those that landed too. */
STM_TEST(sync_multi_a_drain_gives_back_every_piece_of_a_run_refused) {
    enum { GAP = 6 };
    static uint8_t buf[65536];
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "mirror_pieces", bds, as, &pool, &s);
    for (unsigned d = 0; d < 2u; d++) {
        uint64_t at[2] = { 0 };
        for (unsigned i = 0; stm_alloc_reserve(as[d], GAP, 0, &at[i & 1u]) == STM_OK; i++)
            if ((i & 1u) != 0u) STM_ASSERT_OK(stm_alloc_free(as[d], at[1], 1));
    }
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_commit(s));
    const uint64_t free0 = stm_alloc_data_free_blocks(as[0]),
                   free1 = stm_alloc_data_free_blocks(as[1]);
    for (unsigned nth = 1; nth < 4u; nth++) {
        mm_breaks w = { bds[1], nth };
        const stm_bdev_io_observer ob = { mm_break, &w };
        stm_bdev_set_io_observer_for_test(bds[1], &ob);
        stm_sync_drain_begin(s);
        STM_ASSERT_ERR(stm_sync_write_extent(s, 1, 9u, 0, buf, sizeof buf), STM_EIO);
        stm_sync_drain_end(s);
        stm_bdev_set_io_observer_for_test(bds[1], NULL);
        stm_bdev_inject_write_range(bds[1], 0, 0);
        STM_ASSERT_EQ(stm_sync_drain_spent(s), 0u);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
        STM_ASSERT_EQ(stm_alloc_data_free_blocks(as[0]), free0);
        STM_ASSERT_EQ(stm_alloc_data_free_blocks(as[1]), free1);
    }
    teardown_mirror_pool(bds, as, pool, s);
}

typedef struct { stm_alloc *a; unsigned at; } mm_fence;

/* Takes the first free blocks, which lie behind all that is reserved. */
static void mm_fence_in(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    mm_fence *w = ctx;
    uint64_t got = 0;
    (void)offset;
    (void)len;
    if (is_write && w->at++ == 0u) STM_ASSERT_OK(stm_alloc_reserve(w->a, 2u, 0, &got));
}

/* What peers have fenced in meanwhile waits for a commit, and each piece leaves an entry,
 * whatever number of its replicas waits: one of the two, both, or in pieces as long as the
 * other device's gaps, which are free again whole. */
STM_TEST(sync_multi_a_drain_counts_the_pieces_that_peers_fenced_in) {
    enum { ONE, BOTH, PIECES, HOW, GAP = 6, RUN = 65536 / 4096 + 1 };
    static uint8_t buf[65536];
    for (int how = 0; how < HOW; how++) {
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        stm_pool *pool = NULL; stm_sync *s = NULL;
        setup_mirror_pool(2, "mirror_fenced", bds, as, &pool, &s);
        uint64_t at[2] = { 0 };
        for (unsigned i = 0; how == PIECES &&
                             stm_alloc_reserve(as[1], GAP, 0, &at[i & 1u]) == STM_OK; i++)
            if ((i & 1u) != 0u) STM_ASSERT_OK(stm_alloc_free(as[1], at[1], 1));
        for (unsigned i = 0; i < 3u; i++) STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s), 0u);
        mm_fence w[2] = { { .a = as[0] }, { .a = as[1], .at = how != BOTH } };
        const stm_bdev_io_observer ob[2] = { { mm_fence_in, &w[0] }, { mm_fence_in, &w[1] } };
        for (unsigned d = 0; d < 2u; d++) stm_bdev_set_io_observer_for_test(bds[d], &ob[d]);
        stm_bdev_inject_write_range(bds[1], 0, UINT64_MAX);
        stm_sync_drain_begin(s);
        STM_ASSERT_ERR(stm_sync_write_extent(s, 1, 9u, 65536u, buf, sizeof buf), STM_EIO);
        stm_sync_drain_end(s);
        stm_bdev_inject_write_range(bds[1], 0, 0);
        for (unsigned d = 0; d < 2u; d++) stm_bdev_set_io_observer_for_test(bds[d], NULL);
        /* A gap holds five blocks of data: three gaps and a piece of one. */
        STM_ASSERT_EQ(stm_sync_drain_spent(s), how == PIECES ? 4u : 1u);
        STM_ASSERT_EQ(stm_sync_pending_free_blocks(s),
                      how == PIECES ? 3u * (uint64_t)GAP + 2u
                                    : (how == BOTH ? 2u : 1u) * (uint64_t)RUN);
        STM_ASSERT_OK(stm_sync_commit(s));
        teardown_mirror_pool(bds, as, pool, s);
    }
}

/* A send's hold (stm_sync_send_hold_*): a record is held if one of its
 * replicas is. Here replica 1's block was freed under the record (as an
 * evacuation step frees what it moved) and swept: the pin holds replica
 * 0 alone, which then outlasts an overwrite and two commits; a record
 * with no replica held is refused. */
STM_TEST(sync_multi_a_send_hold_needs_one_replica_held) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "sendhold", bds, as, &pool, &s);
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 3u);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
    STM_ASSERT_EQ((int)e.n_replicas, 2);
    stm_alloc *a0 = stm_sync_alloc(s, stm_paddr_device(e.paddrs[0]));
    stm_alloc *a1 = stm_sync_alloc(s, stm_paddr_device(e.paddrs[1]));
    STM_ASSERT(a0 != NULL && a1 != NULL && a0 != a1);
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_alloc_free(a1, e.paddrs[1], 0u));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_ERR(stm_alloc_lookup(a1, e.paddrs[1], NULL, NULL), STM_ENOENT);

    stm_sync_send_hold *h = NULL;
    STM_ASSERT_OK(stm_sync_send_hold_begin(s, &h));
    STM_ASSERT_OK(stm_sync_send_hold_pin(s, h, e.paddrs, e.n_replicas));
    STM_ASSERT_ERR(stm_sync_send_hold_pin(s, h, &e.paddrs[1], 1u), STM_ECORRUPT);
    stm_sync_send_hold_settle(s, h);
    /* Out of the way of the overwrite: the record still names replica 1's
     * block, and the write would be given it. */
    uint64_t took = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a1, 2u, e.paddrs[1], &took));
    STM_ASSERT_EQ(took, e.paddrs[1]);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_commit(s));
    uint32_t rc = 7;
    STM_ASSERT_OK(stm_alloc_lookup(a0, e.paddrs[0], NULL, &rc));
    STM_ASSERT_EQ(rc, 0u);
    stm_sync_send_hold_end(s, h);
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_ERR(stm_alloc_lookup(a0, e.paddrs[0], NULL, NULL), STM_ENOENT);
    teardown_mirror_pool(bds, as, pool, s);
}


/* Replica 1 fails its check. Device 0 failing one read of replica 0 costs
 * a drain's reader nothing (it reads every replica twice) and a plain
 * read its EIO; a device error that may clear (ENOMEM) is the pool's on
 * every read; EIO on every read of replica 0 is the record's own, as is
 * every replica read and bad. */
STM_TEST(sync_multi_read_answers_a_device_error_over_a_bad_replica) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "r4rep", bds, as, &pool, &s);
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 7u);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
    STM_ASSERT_EQ((int)e.n_replicas, 2);
    const uint16_t d0 = stm_paddr_device(e.paddrs[0]);
    const uint16_t d1 = stm_paddr_device(e.paddrs[1]);
    uint8_t junk[2u * STM_UB_SIZE];
    memset(junk, 0x5a, sizeof junk);
    STM_ASSERT_OK(stm_bdev_write(bds[d1], stm_paddr_offset(e.paddrs[1]) *
                                 (uint64_t)STM_UB_SIZE, junk, sizeof junk));
    STM_ASSERT_OK(stm_bdev_fsync(bds[d1]));
    stm_sync_force_locked_read_for_test(s, true);
    uint8_t back[4096];
    size_t got = 0;
    bool bad = true;
    stm_sync_dcache_drain_for_test(s);
    STM_ASSERT_OK(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                          &got, &bad));
    STM_ASSERT(!bad);
    STM_ASSERT(memcmp(back, plain, sizeof plain) == 0);
    stm_sync_dcache_drain_for_test(s);
    stm_bdev_inject_read_fail_after(bds[d0], 1);
    memset(back, 0, sizeof back);
    bad = true;
    STM_ASSERT_OK(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                          &got, &bad));
    STM_ASSERT(!bad);
    STM_ASSERT(memcmp(back, plain, sizeof plain) == 0);
    STM_ASSERT_EQ(stm_bdev_inject_read_fired_count(bds[d0]), 1u);
    stm_sync_dcache_drain_for_test(s);
    stm_bdev_inject_read_fail_after(bds[d0], 1);
    STM_ASSERT_ERR(stm_sync_read_extent(s, 1u, 1u, 0u, back, sizeof back,
                                        &got), STM_EIO);
    STM_ASSERT_EQ(stm_bdev_inject_read_fired_count(bds[d0]), 2u);
    const uint64_t r0 = stm_paddr_offset(e.paddrs[0]) * (uint64_t)STM_UB_SIZE;
    stm_bdev_inject_read_range(bds[d0], r0, r0 + 4096u, -1, STM_ENOMEM);
    stm_sync_dcache_drain_for_test(s);
    bad = true;
    STM_ASSERT_ERR(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                           &got, &bad), STM_ENOMEM);
    STM_ASSERT(!bad);
    stm_bdev_inject_read_range_clear(bds[d0]);
    const uint32_t f0 = stm_bdev_inject_read_range_fired(bds[d0]);
    stm_bdev_inject_read_range(bds[d0], r0, r0 + 4096u, -1, STM_EIO);
    stm_sync_dcache_drain_for_test(s);
    bad = false;
    STM_ASSERT_ERR(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                           &got, &bad), STM_EIO);
    STM_ASSERT(bad);
    STM_ASSERT_EQ(stm_bdev_inject_read_range_fired(bds[d0]) - f0, 2u);
    stm_bdev_inject_read_range_clear(bds[d0]);
    STM_ASSERT_OK(stm_bdev_write(bds[d0], stm_paddr_offset(e.paddrs[0]) *
                                 (uint64_t)STM_UB_SIZE, junk, sizeof junk));
    STM_ASSERT_OK(stm_bdev_fsync(bds[d0]));
    stm_sync_dcache_drain_for_test(s);
    STM_ASSERT_ERR(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                           &got, &bad), STM_EBADTAG);
    STM_ASSERT(bad);
    stm_sync_force_locked_read_for_test(s, false);
    teardown_mirror_pool(bds, as, pool, s);
}

/* A COLD record's chunk, read and promoted, its replica 1's tag failing:
 * one failed read of replica 0 costs a drain's reader nothing; a device
 * error that may clear (ENOMEM) on every read is the pool's; EIO on every
 * read of replica 0 is the record's own, as is both tags failing. */
STM_TEST(sync_multi_cold_read_and_promote_answer_a_device_error_over_a_bad_replica) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "r4crep", bds, as, &pool, &s);
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 5u + 1u);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_migrate_to_cold(s, 1u, 1u));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
    STM_ASSERT_EQ(e.kind, STM_EXTENT_KIND_COLD);
    stm_cas_record cr;
    memset(&cr, 0, sizeof cr);
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), e.content_hash, &cr));
    STM_ASSERT_EQ((int)cr.n_replicas, 2);
    if (cr.n_replicas != 2u) { teardown_mirror_pool(bds, as, pool, s); return; }
    const uint16_t d0 = stm_paddr_device(cr.paddrs[0]);
    const uint16_t d1 = stm_paddr_device(cr.paddrs[1]);
    uint8_t junk[2u * STM_UB_SIZE];
    memset(junk, 0x5a, sizeof junk);
    STM_ASSERT_OK(stm_bdev_write(bds[d1], stm_paddr_offset(cr.paddrs[1]) *
                                 (uint64_t)STM_UB_SIZE, junk, sizeof junk));
    STM_ASSERT_OK(stm_bdev_fsync(bds[d1]));
    stm_sync_force_locked_read_for_test(s, true);
    uint8_t back[4096];
    size_t got = 0;
    bool bad = true;
    stm_sync_dcache_drain_for_test(s);
    STM_ASSERT_OK(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                          &got, &bad));
    STM_ASSERT(!bad);
    STM_ASSERT(memcmp(back, plain, sizeof plain) == 0);
    stm_sync_dcache_drain_for_test(s);
    stm_bdev_inject_read_fail_after(bds[d0], 1);
    memset(back, 0, sizeof back);
    bad = true;
    STM_ASSERT_OK(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                          &got, &bad));
    STM_ASSERT(!bad);
    STM_ASSERT(memcmp(back, plain, sizeof plain) == 0);
    STM_ASSERT_EQ(stm_bdev_inject_read_fired_count(bds[d0]), 1u);
    const uint64_t r0 = stm_paddr_offset(cr.paddrs[0]) * (uint64_t)STM_UB_SIZE;
    stm_bdev_inject_read_range(bds[d0], r0, r0 + 4096u, -1, STM_ENOMEM);
    stm_sync_dcache_drain_for_test(s);
    bad = true;
    STM_ASSERT_ERR(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                           &got, &bad), STM_ENOMEM);
    STM_ASSERT(!bad);
    bad = true;
    STM_ASSERT_ERR(stm_sync_promote_cold_at(s, 1u, 1u, 0u, &bad), STM_ENOMEM);
    STM_ASSERT(!bad);
    stm_bdev_inject_read_range_clear(bds[d0]);
    stm_bdev_inject_read_range(bds[d0], r0, r0 + 4096u, -1, STM_EIO);
    stm_sync_dcache_drain_for_test(s);
    bad = false;
    STM_ASSERT_ERR(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                           &got, &bad), STM_EIO);
    STM_ASSERT(bad);
    bad = false;
    STM_ASSERT_ERR(stm_sync_promote_cold_at(s, 1u, 1u, 0u, &bad), STM_EIO);
    STM_ASSERT(bad);
    stm_bdev_inject_read_range_clear(bds[d0]);
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
    STM_ASSERT_EQ(e.kind, STM_EXTENT_KIND_COLD);
    STM_ASSERT_OK(stm_bdev_write(bds[d0], stm_paddr_offset(cr.paddrs[0]) *
                                 (uint64_t)STM_UB_SIZE, junk, sizeof junk));
    STM_ASSERT_OK(stm_bdev_fsync(bds[d0]));
    stm_sync_dcache_drain_for_test(s);
    STM_ASSERT_ERR(stm_sync_read_extent_ex(s, 1u, 1u, 0u, back, sizeof back,
                                           &got, &bad), STM_EBADTAG);
    STM_ASSERT(bad);
    bad = false;
    stm_status ps = stm_sync_promote_cold_at(s, 1u, 1u, 0u, &bad);
    STM_ASSERT(ps == STM_EBADTAG || ps == STM_ECORRUPT);
    STM_ASSERT(bad);
    stm_sync_force_locked_read_for_test(s, false);
    teardown_mirror_pool(bds, as, pool, s);
}


/* One classifying read (or promote) with replica 1's tag failing and
 * replica 0 faulted per pass by two ranges: its first pass's read answers
 * a1, every later one a2 (STM_OK: read and garbled). */
static stm_status pass2_try(stm_sync *s, stm_bdev *b0, uint64_t r0, stm_status a1,
                            stm_status a2, uint64_t ino, bool promote,
                            bool *bad)
{
    stm_bdev_inject_read_range_clear(b0);
    /* A promote's unlocked try reads each replica once before the
     * classifying passes: a1 outlasts it to reach the first pass. */
    stm_bdev_inject_read_range(b0, r0, r0 + 4096u, promote ? 2 : 1, a1);
    stm_bdev_inject_read_range(b0, r0, r0 + 4096u, -1, a2);
    stm_sync_dcache_drain_for_test(s);
    uint8_t back[4096];
    size_t got = 0;
    *bad = false;
    stm_status rc = promote ? stm_sync_promote_cold_at(s, 1u, ino, 0u, bad)
                            : stm_sync_read_extent_ex(s, 1u, ino, 0u, back,
                                                      sizeof back, &got, bad);
    stm_bdev_inject_read_range_clear(b0);
    return rc;
}

/* What is said of a record is its second pass's: each pass over the
 * replicas starts clean. Replica 1's tag fails throughout; replica 0
 * answers ENOMEM on the first pass and EIO on the second (the record's
 * own, EIO), or EIO and then a garbled read (the record's own, a bad tag).
 * For a HOT record's read, a COLD record's read and its promote. */
STM_TEST(sync_multi_a_bad_record_is_judged_on_its_second_pass) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "o1pass2", bds, as, &pool, &s);
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 3u + 2u);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 2u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_migrate_to_cold(s, 1u, 2u));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_extent_record h, c;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &h));
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 2u, 0u, &c));
    STM_ASSERT_EQ((int)h.n_replicas, 2);
    STM_ASSERT_EQ(c.kind, STM_EXTENT_KIND_COLD);
    stm_cas_record cr;
    memset(&cr, 0, sizeof cr);
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), c.content_hash, &cr));
    STM_ASSERT_EQ((int)cr.n_replicas, 2);
    if (h.n_replicas != 2u || cr.n_replicas != 2u) {
        teardown_mirror_pool(bds, as, pool, s);
        return;
    }
    uint8_t junk[2u * STM_UB_SIZE];
    memset(junk, 0x5a, sizeof junk);
    const uint64_t hp[2] = { h.paddrs[0], h.paddrs[1] };
    const uint64_t cp[2] = { cr.paddrs[0], cr.paddrs[1] };
    STM_ASSERT_OK(stm_bdev_write(bds[stm_paddr_device(hp[1])],
                                 stm_paddr_offset(hp[1]) * (uint64_t)STM_UB_SIZE,
                                 junk, sizeof junk));
    STM_ASSERT_OK(stm_bdev_write(bds[stm_paddr_device(cp[1])],
                                 stm_paddr_offset(cp[1]) * (uint64_t)STM_UB_SIZE,
                                 junk, sizeof junk));
    stm_sync_force_locked_read_for_test(s, true);
    for (int k = 0; k < 3; k++) {
        const bool promote = (k == 2);
        const uint64_t ino = (k == 0) ? 1u : 2u;
        const uint64_t p0 = (k == 0) ? hp[0] : cp[0];
        stm_bdev *b0 = bds[stm_paddr_device(p0)];
        const uint64_t r0 = stm_paddr_offset(p0) * (uint64_t)STM_UB_SIZE;
        bool bad = false;
        stm_status a = pass2_try(s, b0, r0, STM_ENOMEM, STM_EIO, ino, promote,
                                 &bad);
        fprintf(stderr, "  info: pass2 case %d ENOMEM then EIO: %d bad %d\n", k,
                (int)a, (int)bad);
        STM_ASSERT_ERR(a, STM_EIO);
        STM_ASSERT(bad);
        stm_status b = pass2_try(s, b0, r0, STM_EIO, STM_OK, ino, promote, &bad);
        fprintf(stderr, "  info: pass2 case %d EIO then garbled: %d bad %d\n", k,
                (int)b, (int)bad);
        STM_ASSERT_ERR(b, STM_EBADTAG);
        STM_ASSERT(bad);
    }
    stm_sync_force_locked_read_for_test(s, false);
    teardown_mirror_pool(bds, as, pool, s);
}

/* A replica on a device gone from the pool (the pool's removal leaves the
 * record's paddr naming a slot with no bdev), the other replica junked: a
 * classifying read answers EIO and calls it the record's own, a plain read
 * answers EIO. For a HOT record, a COLD record and the promote. */
STM_TEST(sync_multi_a_replica_on_a_removed_device_is_the_records_own) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "o1rmdev", bds, as, &pool, &s);
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 11u + 3u);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 2u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_migrate_to_cold(s, 1u, 2u));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_extent_record h, c;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &h));
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 2u, 0u, &c));
    stm_cas_record cr;
    memset(&cr, 0, sizeof cr);
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), c.content_hash, &cr));
    /* A device (not 0) holding a replica of both records. */
    uint16_t dr = 0;
    for (int k = 0; k < 2 && dr == 0; k++) {
        uint16_t hd = stm_paddr_device(h.paddrs[k]);
        if (hd == 0) continue;
        for (int m = 0; m < 2; m++)
            if (stm_paddr_device(cr.paddrs[m]) == hd) dr = hd;
    }
    STM_ASSERT(dr != 0);
    if (dr == 0) { teardown_mirror_pool(bds, as, pool, s); return; }
    uint8_t junk[2u * STM_UB_SIZE];
    memset(junk, 0x5a, sizeof junk);
    for (int k = 0; k < 2; k++) {
        if (stm_paddr_device(h.paddrs[k]) != dr)
            STM_ASSERT_OK(stm_bdev_write(bds[stm_paddr_device(h.paddrs[k])],
                                         stm_paddr_offset(h.paddrs[k]) * (uint64_t)STM_UB_SIZE,
                                         junk, sizeof junk));
        if (stm_paddr_device(cr.paddrs[k]) != dr)
            STM_ASSERT_OK(stm_bdev_write(bds[stm_paddr_device(cr.paddrs[k])],
                                         stm_paddr_offset(cr.paddrs[k]) * (uint64_t)STM_UB_SIZE,
                                         junk, sizeof junk));
    }
    STM_ASSERT_OK(stm_pool_remove_device(pool, dr, 1u));
    STM_ASSERT(stm_pool_device_bdev(pool, dr) == NULL);
    stm_sync_force_locked_read_for_test(s, true);
    uint8_t back[4096];
    size_t got = 0;
    bool bad = false;
    for (uint64_t ino = 1u; ino <= 2u; ino++) {
        stm_sync_dcache_drain_for_test(s);
        bad = false;
        stm_status a = stm_sync_read_extent_ex(s, 1u, ino, 0u, back, sizeof back,
                                               &got, &bad);
        stm_sync_dcache_drain_for_test(s);
        stm_status b = stm_sync_read_extent(s, 1u, ino, 0u, back, sizeof back, &got);
        fprintf(stderr, "  info: removed device, ino %llu: classifying %d bad %d, "
                "plain %d\n", (unsigned long long)ino, (int)a, (int)bad, (int)b);
        STM_ASSERT_ERR(a, STM_EIO);
        STM_ASSERT(bad);
        STM_ASSERT_ERR(b, STM_EIO);
    }
    stm_sync_dcache_drain_for_test(s);
    bad = false;
    stm_status p = stm_sync_promote_cold_at(s, 1u, 2u, 0u, &bad);
    fprintf(stderr, "  info: removed device, promote %d bad %d\n", (int)p, (int)bad);
    STM_ASSERT_ERR(p, STM_EIO);
    STM_ASSERT(bad);
    stm_sync_force_locked_read_for_test(s, false);
    teardown_mirror_pool(bds, as, pool, s);
}

/* Replica 0's sectors answer EIO on every read, replica 1's tag fails.
 * With replica 0's device reading none of its labels (deaf), the EIO is
 * the device's, so the pool's: EIO, not the record's. With the labels
 * reading, the same EIO is the record's own. For a HOT record's read, a
 * COLD record's read and its promote. */
STM_TEST(sync_multi_eio_from_a_device_that_reads_no_label_is_the_pools) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "o1deaf", bds, as, &pool, &s);
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 5u + 1u);
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 2u, 0u, plain, sizeof plain));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_migrate_to_cold(s, 1u, 2u));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_extent_record h, c;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &h));
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 2u, 0u, &c));
    stm_cas_record cr;
    memset(&cr, 0, sizeof cr);
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), c.content_hash, &cr));
    STM_ASSERT_EQ((int)h.n_replicas, 2);
    STM_ASSERT_EQ((int)cr.n_replicas, 2);
    if (h.n_replicas != 2u || cr.n_replicas != 2u) {
        teardown_mirror_pool(bds, as, pool, s);
        return;
    }
    uint8_t junk[2u * STM_UB_SIZE];
    memset(junk, 0x5a, sizeof junk);
    STM_ASSERT_OK(stm_bdev_write(bds[stm_paddr_device(h.paddrs[1])],
                                 stm_paddr_offset(h.paddrs[1]) * (uint64_t)STM_UB_SIZE,
                                 junk, sizeof junk));
    STM_ASSERT_OK(stm_bdev_write(bds[stm_paddr_device(cr.paddrs[1])],
                                 stm_paddr_offset(cr.paddrs[1]) * (uint64_t)STM_UB_SIZE,
                                 junk, sizeof junk));
    stm_sync_force_locked_read_for_test(s, true);
    for (int k = 0; k < 3; k++) {
        const bool promote = (k == 2);
        const uint64_t ino = (k == 0) ? 1u : 2u;
        const uint64_t p0 = (k == 0) ? h.paddrs[0] : cr.paddrs[0];
        stm_bdev *b0 = bds[stm_paddr_device(p0)];
        const uint64_t r0 = stm_paddr_offset(p0) * (uint64_t)STM_UB_SIZE;
        const stm_bdev_caps *caps = stm_bdev_caps_of(b0);
        uint64_t lo[STM_LABELS_PER_DEVICE];
        STM_ASSERT(caps != NULL);
        if (!caps) break;
        STM_ASSERT_OK(stm_label_offsets(caps->size_bytes, lo));
        STM_ASSERT(lo[0] < lo[1] && lo[1] < lo[2] && lo[2] < lo[3]);
        for (int deaf = 1; deaf >= 0; deaf--) {
            stm_bdev_inject_read_range_clear(b0);
            stm_bdev_inject_read_range(b0, r0, r0 + 4096u, -1, STM_EIO);
            if (deaf) {
                stm_bdev_inject_read_range(b0, lo[0], lo[1] + STM_LABEL_SIZE,
                                           -1, STM_EIO);
                stm_bdev_inject_read_range(b0, lo[2], lo[3] + STM_LABEL_SIZE,
                                           -1, STM_EIO);
            }
            stm_sync_dcache_drain_for_test(s);
            uint8_t back[4096];
            size_t got = 0;
            bool bad = (deaf != 0);
            stm_status rc = promote
                ? stm_sync_promote_cold_at(s, 1u, ino, 0u, &bad)
                : stm_sync_read_extent_ex(s, 1u, ino, 0u, back, sizeof back,
                                          &got, &bad);
            fprintf(stderr, "  info: case %d %s: %d bad %d\n", k,
                    deaf ? "no label reads" : "labels read", (int)rc, (int)bad);
            STM_ASSERT_ERR(rc, STM_EIO);
            STM_ASSERT(bad == (deaf == 0));
        }
        stm_bdev_inject_read_range_clear(b0);
    }
    stm_sync_force_locked_read_for_test(s, false);
    teardown_mirror_pool(bds, as, pool, s);
}

/* o1c round 3: a device whose scan refuses is not a vote for the older
 * generation it read. Three devices, quorum 2: commit 2 (reservation 4,
 * final 5) reached devices 1 and 2; on device 0 the reservation's slot is
 * unreadable and the final's never landed (zero). Device 1 is then lost.
 * Device 0's one-device verdict would be gen 3 (a final, best+2 blank),
 * and gen 3 with device 2's gen 5 would make a quorum of the older gen:
 * the strict rule refuses device 0's vote and the open fails closed. */
STM_TEST(sync_multi_a_device_that_refuses_is_not_a_stale_vote) {
    make_paths("r3vote");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                     (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                     TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                       /* gen 1 */
    { uint64_t dp = 0; STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp)); }
    STM_ASSERT_OK(stm_sync_commit(s));                       /* 2, 3 */
    { uint64_t dp = 0; STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp)); }
    STM_ASSERT_OK(stm_sync_commit(s));                       /* 4, 5 */
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen, 5u);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Device 0 never got gen 5; device 1 is gone. */
    {
        FILE *f = fopen(g_paths[0], "rb+");
        STM_ASSERT(f != NULL);
        if (!f) return;
        uint64_t lo[STM_LABELS_PER_DEVICE];
        STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
        uint8_t zeros[STM_UB_SIZE];
        memset(zeros, 0, sizeof zeros);
        for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
            STM_ASSERT_EQ(fseeko(f, (off_t)(lo[li] + 5u * STM_UB_SIZE),
                                 SEEK_SET), 0);
            STM_ASSERT_EQ(fwrite(zeros, 1, sizeof zeros, f), sizeof zeros);
        }
        fclose(f);
    }
    wipe_device_labels(g_paths[1]);

    open_bdevs(bds);
    uint64_t lo[STM_LABELS_PER_DEVICE];
    STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        uint64_t off4 = lo[li] + 4u * (uint64_t)STM_UB_SIZE;
        stm_bdev_inject_read_range(bds[0], off4, off4 + STM_UB_SIZE, -1,
                                   STM_EIO);
    }
    /* The premise, device by device. */
    stm_uberblock ub;
    STM_ASSERT_ERR(stm_sb_mount_scan(bds[0], &ub, NULL, NULL), STM_EIO);
    STM_ASSERT_OK(stm_sb_mount_scan_ex(bds[0], true, &ub, NULL, NULL, NULL));
    STM_ASSERT_EQ(stm_load_le64(ub.ub_gen), 3u);
    STM_ASSERT_ERR(stm_sb_mount_scan(bds[1], &ub, NULL, NULL), STM_ENOENT);
    STM_ASSERT_OK(stm_sb_mount_scan(bds[2], &ub, NULL, NULL));
    STM_ASSERT_EQ(stm_load_le64(ub.ub_gen), 5u);

    pool = make_multi_pool(bds);
    stm_alloc *a2 = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
    stm_sync *s2 = NULL;
    stm_sb_scan_refusal why;
    memset(&why, 0xab, sizeof why);
    stm_status os = stm_sync_open_ex(pool, a2, make_wk(), NULL, NULL, &why,
                                     &s2);
    STM_ASSERT_ERR(os, STM_EQUORUM);
    /* A pool of three names no one device's slot. */
    STM_ASSERT_EQ(why.gen, 0u);
    if (os == STM_OK) stm_sync_close(s2);
    stm_alloc_close(a2);
    stm_pool_close(pool);
    stm_bdev_inject_read_range_clear(bds[0]);
    close_bdevs(bds);
    unlink_paths();
}

/* A newer build's uberblock on one device of three refuses the open
 * (STM_EBADVERSION) though the other two hold a quorum, and `why` names
 * its slot. Control, one variable away: the same uberblock torn, the
 * pool opens. */
STM_TEST(sync_multi_a_newer_builds_uberblock_on_one_device_refuses_the_open) {
    for (int torn = 0; torn < 2; torn++) {
        make_paths(torn ? "o1mtorn" : "o1mnewer");
        stm_bdev *bds[NDEV] = {0};
        open_bdevs(bds);
        stm_pool *pool = make_multi_pool(bds);
        stm_alloc *a = NULL;
        STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                         (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                         TEST_BOOTSTRAP_BYTES, &a));
        stm_sync *s = NULL;
        STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
        STM_ASSERT_OK(stm_sync_commit(s));
        drop_sync(&s);
        drop_alloc(&a);
        stm_pool_close(pool);
        close_bdevs(bds);

        /* Device 1's newest uberblock, as a newer build's, in gen 40's
         * slot. */
        open_bdevs(bds);
        stm_uberblock ub;
        STM_ASSERT_OK(stm_sb_mount_scan(bds[1], &ub, NULL, NULL));
        uint64_t newest = stm_load_le64(ub.ub_gen);
        STM_ASSERT(newest < 38u);
        ub.ub_gen = stm_store_le64(40u);
        ub.ub_version = stm_store_le32(STM_UB_VERSION + 1u);
        uint8_t buf[STM_UB_SIZE];
        STM_ASSERT_OK(stm_ub_encode(&ub, buf, sizeof buf));
        if (torn) buf[384] ^= 0xffu;
        uint64_t lo[STM_LABELS_PER_DEVICE];
        STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
        uint64_t off = lo[40u % 4u] + 40u * (uint64_t)STM_UB_SIZE;
        STM_ASSERT_OK(stm_bdev_write(bds[1], off, buf, sizeof buf));
        STM_ASSERT_OK(stm_bdev_fsync(bds[1]));

        pool = make_multi_pool(bds);
        stm_alloc *a2 = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a2));
        stm_sync *s2 = NULL;
        stm_sb_scan_refusal why;
        memset(&why, 0xab, sizeof why);
        stm_status os = stm_sync_open_ex(pool, a2, make_wk(), NULL, NULL,
                                         &why, &s2);
        printf("  %s: open %d, refusal version %u\n",
               torn ? "torn" : "newer", (int)os, why.version);
        if (torn) {
            STM_ASSERT_OK(os);
            STM_ASSERT_EQ(why.version, 0u);
        } else {
            STM_ASSERT_ERR(os, STM_EBADVERSION);
            STM_ASSERT_EQ(why.version, STM_UB_VERSION + 1u);
            STM_ASSERT_EQ(why.gen, 0u);
            STM_ASSERT_EQ(why.label_idx, 0u);
            STM_ASSERT_EQ(why.slot_idx, 40u);
            STM_ASSERT_EQ(why.byte_offset, off);
            STM_ASSERT_EQ(why.best_gen, newest);
        }
        if (os == STM_OK) stm_sync_close(s2);
        stm_alloc_close(a2);
        stm_pool_close(pool);
        close_bdevs(bds);
        unlink_paths();
    }
}

/* ========================================================================= */
/* Vote 153 + OPEN-BUGS (r): what a multi-device open may mount.              */
/* ========================================================================= */

/* Where gen's copy in label li is, on a device of TEST_DEVICE_BYTES. */
static uint64_t gen_copy_off(uint64_t gen, uint32_t li)
{
    uint64_t lo[STM_LABELS_PER_DEVICE];
    STM_ASSERT_OK(stm_label_offsets(g_dev_bytes, lo));
    return lo[li] + (gen % STM_UB_SLOTS_PER_LABEL) * (uint64_t)STM_UB_SIZE;
}

/* Every copy of gen's ring slot on `d` fails every read. */
static void fault_gen_copies(stm_bdev *d, uint64_t gen)
{
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        uint64_t off = gen_copy_off(gen, li);
        stm_bdev_inject_read_range(d, off, off + STM_UB_SIZE, -1, STM_EIO);
    }
}

/* The first n copies of gen's slot torn: a write there that failed. */
static void tear_copies(stm_bdev *d, uint64_t gen, uint32_t n)
{
    uint8_t junk[STM_UB_SIZE];
    memset(junk, 0xA7, sizeof junk);
    for (uint32_t li = 0; li < n; li++)
        STM_ASSERT_OK(stm_bdev_write(d, gen_copy_off(gen, li), junk, sizeof junk));
    STM_ASSERT_OK(stm_bdev_fsync(d));
}

/* d's slot of gen neither reads nor settles, while its scan settles past
 * it: copy 0 blank, the others unreadable. With every copy unreadable the
 * slot could hold a newer gen and the whole device is an unknown vote. */
static void hide_gen(stm_bdev *d, uint64_t gen)
{
    uint8_t z[STM_UB_SIZE];
    memset(z, 0, sizeof z);
    STM_ASSERT_OK(stm_bdev_write(d, gen_copy_off(gen, 0), z, sizeof z));
    for (uint32_t li = 1; li < STM_UB_COPIES; li++)
        stm_bdev_inject_read_range(d, gen_copy_off(gen, li),
                                   gen_copy_off(gen, li) + STM_UB_SIZE, -1,
                                   STM_EIO);
}

static uint64_t total_writes(stm_bdev *bds[NDEV])
{
    uint64_t sum = 0;
    for (size_t i = 0; i < NDEV; i++) {
        uint64_t w = 0;
        stm_bdev_io_stats(bds[i], &w, NULL, NULL);
        sum += w;
    }
    return sum;
}

/* Three devices, device 0's allocator: gen 1, then a commit (reservation
 * 2, final 3) acknowledged by every device; `dev2_missed` zeroes device
 * 2's copies of gen 3, the state write_ub_to_all_devices leaves when one
 * device fails a write while quorum holds. */
static void quorum_build(bool dev2_missed)
{
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    uint64_t dev_uuid[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID, dev_uuid,
                                   TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                       /* gen 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                       /* 2, 3 */
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen, 3u);
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(pool);
    if (dev2_missed) {
        uint8_t zeros[STM_UB_SIZE];
        memset(zeros, 0, sizeof zeros);
        for (uint32_t li = 0; li < STM_UB_COPIES; li++)
            STM_ASSERT_OK(stm_bdev_write(bds[2], gen_copy_off(3, li), zeros,
                                         sizeof zeros));
    }
    close_bdevs(bds);
}

typedef struct {
    stm_status open;
    uint64_t   mounted;      /* mount_max_durable_gen, on STM_OK */
    uint64_t   writes;       /* device writes the open made */
    uint64_t   dev1_root;    /* device 1's gen-3 alloc_root afterwards */
} quorum_mount_result;

/* Open the pool, device 0's slot of gen 3 unreadable when `fault0`, and
 * when `zero1` device 1's every ring copy read back zero once; every
 * device opened read-only when `ro`. */
static void quorum_mount(bool fault0, bool zero1, bool ro,
                         quorum_mount_result *r)
{
    memset(r, 0, sizeof *r);
    stm_bdev *bds[NDEV] = {0};
    if (ro) {
        for (size_t i = 0; i < NDEV; i++) {
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = true;
            STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &bds[i]));
        }
    } else {
        open_bdevs(bds);
    }
    if (fault0) fault_gen_copies(bds[0], 3);
    for (uint32_t li = 0; zero1 && li < STM_UB_COPIES; li++) {
        uint64_t lo = gen_copy_off(0, li);
        stm_bdev_inject_read_range_zero(bds[1], lo,
            lo + (uint64_t)STM_UB_SLOTS_PER_LABEL * STM_UB_SIZE,
            STM_UB_SLOTS_PER_LABEL);
    }
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a));
    uint64_t w0 = total_writes(bds);
    stm_sync *s = NULL;
    r->open = stm_sync_open(pool, a, make_wk(), NULL, NULL, &s);
    r->writes = total_writes(bds) - w0;
    if (r->open == STM_OK) {
        stm_sync_info info;
        STM_ASSERT_OK(stm_sync_info_get(s, &info));
        r->mounted = info.mount_max_durable_gen;
        stm_sync_close(s);
    }
    stm_alloc_close(a);
    stm_pool_close(pool);
    stm_bdev_inject_read_range_clear(bds[1]);
    stm_uberblock u;
    if (stm_sb_label_read(bds[1], 0u, 3u, &u) == STM_OK &&
        stm_load_le64(u.ub_gen) == 3u)
        r->dev1_root = stm_load_le64(u.ub_alloc_root.bp_paddr);
    close_bdevs(bds);
}

/* Vote 153 (o1c round 2 F3, measured there): gen 3 acknowledged by
 * devices 0 and 1, device 2 missed it, and device 0's slot of it is
 * unreadable at the next open. Device 0 is an unknown vote that may hold
 * gen 3, which device 1 and it make a quorum; counted nothing, the open
 * mounted gen 2 and wrote its claim over device 1's copy. Vote 166: gen 3
 * is the newest gen at which a content could have been acknowledged, and
 * only device 1's, so the open takes it, above the gen 2 a quorum of the
 * devices read reaches: it leans on the unknown vote and is read-only.
 * Writable it refuses STM_EROFS and writes nothing (vote 153 refused
 * STM_EIO); read-only it mounts gen 3. A healthy open then mounts gen 3.
 * With device 2 at gen 3 too, device 0's vote cannot change the gen: the
 * open mounts it. */
STM_TEST(sync_multi_open_refuses_while_an_unread_device_could_hold_the_newest) {
    quorum_mount_result r;
    make_paths("v153a");
    quorum_build(true);
    uint64_t root3 = 0;
    {
        stm_bdev *bds[NDEV] = {0};
        open_bdevs(bds);
        stm_uberblock u;
        STM_ASSERT_OK(stm_sb_label_read(bds[1], 0u, 3u, &u));
        STM_ASSERT_EQ(stm_load_le64(u.ub_gen), 3u);
        root3 = stm_load_le64(u.ub_alloc_root.bp_paddr);
        close_bdevs(bds);
    }
    quorum_mount(true, false, false, &r);
    STM_ASSERT_ERR(r.open, STM_EROFS);
    STM_ASSERT_EQ(r.writes, 0u);
    STM_ASSERT(root3 != 0);
    STM_ASSERT_EQ(r.dev1_root, root3);
    quorum_mount(true, false, true, &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.mounted, 3u);
    STM_ASSERT_EQ(r.writes, 0u);
    STM_ASSERT_EQ(r.dev1_root, root3);
    quorum_mount(false, false, false, &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.mounted, 3u);
    unlink_paths();

    make_paths("v153b");
    quorum_build(false);
    quorum_mount(true, false, false, &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.mounted, 3u);
    unlink_paths();
}

/* OPEN-BUGS (r): device `cut`'s image is cut under the open pool, its
 * tail labels gone. Device 0, the metadata primary: its uberblock write
 * answers STM_ERANGE while devices 1 and 2 confirm, and the commit fails
 * STM_ERANGE and wedges the handle rather than acknowledge a generation
 * no later open can mount (it refuses device 0's layout). Device 2: the
 * commit is acknowledged by devices 0 and 1, and the next open mounts it. */
static void primary_cut_leg(size_t cut, const char *tag)
{
    make_paths(tag);
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    uint64_t dev_uuid[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID, dev_uuid,
                                   TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info before;
    STM_ASSERT_OK(stm_sync_info_get(s, &before));

    const uint64_t to = TEST_DEVICE_BYTES - UINT64_C(300) * 1024u;
    STM_ASSERT_EQ(truncate(g_paths[cut], (off_t)to), 0);
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    stm_status cs = stm_sync_commit(s);
    stm_sync_info after;
    STM_ASSERT_OK(stm_sync_info_get(s, &after));
    if (cut == 0) {
        STM_ASSERT_ERR(cs, STM_ERANGE);
        STM_ASSERT_EQ(after.auth_gen, before.auth_gen);
        STM_ASSERT_ERR(stm_sync_commit(s), STM_EWEDGED);
    } else {
        STM_ASSERT_OK(cs);
        STM_ASSERT_EQ(after.auth_gen, before.auth_gen + 2u);
    }
    struct stat st;
    STM_ASSERT_EQ(stat(g_paths[cut], &st), 0);
    STM_ASSERT_EQ((uint64_t)st.st_size, to);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    close_bdevs(bds);

    if (cut != 0) {
        stm_bdev *rb[NDEV] = {0};
        for (size_t i = 0; i < NDEV; i++) {
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &rb[i]));
        }
        stm_pool *rp = make_multi_pool(rb);
        stm_alloc *ra = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(rb[0], &ra));
        stm_sync *rs = NULL;
        STM_ASSERT_OK(stm_sync_open(rp, ra, make_wk(), NULL, NULL, &rs));
        if (rs) {
            stm_sync_info ri;
            STM_ASSERT_OK(stm_sync_info_get(rs, &ri));
            STM_ASSERT_EQ(ri.mount_max_durable_gen, after.auth_gen);
            stm_sync_close(rs);
        }
        stm_alloc_close(ra);
        stm_pool_close(rp);
        close_bdevs(rb);
    }
    unlink_paths();
}

/* Round 1 F1: device 1's every ring copy reads back zero once at the open
 * (a lost mapping, no error). Its scan reads them again and finds gen 3:
 * the open mounts gen 3 and leaves device 1's copy of it alone. Taken as
 * blank (a known vote of nothing), the votes were {3, 2}: the open mounted
 * gen 2 and wrote its claim over the acknowledged final on every device. */
STM_TEST(sync_multi_open_settles_a_device_read_back_zero_once) {
    quorum_mount_result r;
    make_paths("f1zero");
    quorum_build(true);
    uint64_t root3 = 0;
    {
        stm_bdev *bds[NDEV] = {0};
        open_bdevs(bds);
        stm_uberblock u;
        STM_ASSERT_OK(stm_sb_label_read(bds[1], 0u, 3u, &u));
        STM_ASSERT_EQ(stm_load_le64(u.ub_gen), 3u);
        root3 = stm_load_le64(u.ub_alloc_root.bp_paddr);
        close_bdevs(bds);
    }
    quorum_mount(false, true, false, &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.mounted, 3u);
    STM_ASSERT(root3 != 0);
    STM_ASSERT_EQ(r.dev1_root, root3);
    unlink_paths();
}

STM_TEST(sync_multi_commit_wedges_when_the_metadata_primary_is_cut) {
    primary_cut_leg(0, "r_cut0");
    primary_cut_leg(2, "r_cut2");
}

static uint64_t g_tree_paddrs[1024];
static size_t   g_tree_n;
static uint64_t g_tree_units;   /* bootstrap nodes the tree's nodes cover */
static void collect_tree_paddr(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    (void)ctx;
    if (g_tree_n < sizeof g_tree_paddrs / sizeof g_tree_paddrs[0])
        g_tree_paddrs[g_tree_n++] = paddr;
    g_tree_units += nblocks / STM_BOOTSTRAP_NODE_BLOCKS;
}

/* Nodes of the collected tree the bootstrap holds free. */
static size_t tree_nodes_free(stm_alloc *a)
{
    size_t n = 0;
    for (size_t i = 0; i < g_tree_n; i++) {
        bool held = false;
        STM_ASSERT_OK(stm_bootstrap_is_allocated(stm_alloc_bootstrap(a),
            stm_paddr_make(0, stm_paddr_offset(g_tree_paddrs[i])), &held));
        if (!held) n++;
    }
    return n;
}

/* Device 1's allocator tree, grown past one node (some 5400 entries to a
 * node: the devices must be larger than TEST_DEVICE_BYTES), then one more
 * commit. The alloc writes its tree whole at a commit that changes it
 * (stm_alloc_flush). */
static void grow_dev1_tree(stm_alloc *a1, stm_sync *s)
{
    for (int round = 0; round < 40; round++) {
        for (int i = 0; i < 400; i++) {
            uint64_t p = 0;
            STM_ASSERT_OK(stm_alloc_reserve(a1, 1u, 0, &p));
        }
        STM_ASSERT_OK(stm_sync_commit(s));
        g_tree_n = 0;
        STM_ASSERT_OK(stm_alloc_reconcile_mark(a1, collect_tree_paddr, NULL));
        if (g_tree_n >= 3) break;
    }
    STM_ASSERT(g_tree_n >= 3);
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a1, 1u, 0, &p));
    STM_ASSERT_OK(stm_sync_commit(s));
}

/* The root of each device's allocator tree, read from that device, opens in
 * `cipher` with the pool's key. */
static void each_device_is_sealed_in(stm_aead_mode cipher, stm_sync *s,
                                     stm_bdev *bds[NDEV], stm_alloc *as[NDEV])
{
    static uint8_t node[STM_BTREE_ENGINE_NODE_SIZE];
    uint8_t key[32];
    STM_ASSERT_OK(stm_sync_get_dek(s, 0, 0, key));
    for (size_t i = 0; i < NDEV; i++) {
        const stm_btree_crypt_ctx cx = {
            .metadata_key = key, .mode = cipher,
            .pool_uuid    = { POOL_UUID[0], POOL_UUID[1] },
            .device_uuid  = { DEV_UUID_LO[i], DEV_UUID_HI },
        };
        stm_tree_image_root r;
        STM_ASSERT_OK(stm_alloc_get_tree_root(as[i], &r));
        STM_ASSERT_EQ(stm_paddr_device(r.paddr), i);
        STM_ASSERT_OK(stm_bdev_read(bds[i], stm_paddr_offset(r.paddr) * STM_UB_SIZE,
                                    node, sizeof node));
        STM_ASSERT_OK(stm_btree_node_decrypt(&cx, r.paddr, r.gen, node, sizeof node));
    }
}

/* Every device's allocator tree is sealed in the pool's cipher, whichever of the two
 * this machine would choose: the devices attached to a new pool, and those attached
 * to one opened again. */
STM_TEST(sync_multi_attached_devices_are_sealed_in_the_pools_cipher) {
    const stm_aead_mode modes[] = { STM_AEAD_AEGIS256, STM_AEAD_XCHACHA20_SIV };
    for (size_t m = 0; m < 2u; m++) {
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        stm_pool *pool = NULL; stm_sync *s = NULL;
        mirror_pool_unsaved_of(2, modes[m], "att_cipher", bds, as, &pool, &s);
        STM_ASSERT_OK(stm_sync_commit(s));
        each_device_is_sealed_in(modes[m], s, bds, as);
        teardown_mirror_pool_keep(bds, as, pool, s);

        stm_bdev *rb[NDEV] = {0};
        stm_alloc *ra[NDEV] = {0};
        stm_pool *rp = NULL; stm_sync *rs = NULL;
        STM_ASSERT_OK(reopen_from_roster(false, 0, rb, ra, &rp, &rs));
        for (size_t i = 0; i < NDEV; i++) {
            uint64_t p = 0;
            STM_ASSERT_OK(stm_alloc_reserve(ra[i], 4u, 0, &p));
        }
        STM_ASSERT_OK(stm_sync_commit(rs));
        each_device_is_sealed_in(modes[m], rs, rb, ra);
        close_reopened(rb, ra, rp, rs);
        unlink_paths();
    }
}

/* Vote 153 (o1c round 2 F3 (b)): device 1's allocator opens on the older
 * of its bootstrap's two bitmaps (the newer fails a read), which holds
 * free nodes of the alloc tree device 1 committed last. The attach
 * reconciles that bitmap (marking the tree, converting each node's
 * device-1 paddr to the bootstrap's form) before any reserve, as the open
 * does device 0's: after it every node of the tree is held, and a commit
 * and a remount after it load the tree. */
STM_TEST(sync_multi_attach_reconciles_an_unconfirmed_bitmap) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    /* Round 1 F4: a tree of more than one level, written whole by the
     * last commit, so the older bitmap holds every node of it free: a
     * mark that missed a node, the root's children among them, would
     * leave it free. */
    g_dev_bytes = UINT64_C(128) * 1024u * 1024u;
    setup_mirror_pool(2, "v153att", bds, as, &pool, &s);
    grow_dev1_tree(as[1], s);
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);

    /* Healthy: the tree's nodes, and which bitmap is the newer. */
    stm_bdev *rb[NDEV] = {0};
    stm_alloc *ra[NDEV] = {0};
    stm_pool *rp = NULL; stm_sync *rs = NULL;
    STM_ASSERT_OK(reopen_from_roster(false, 0, rb, ra, &rp, &rs));
    STM_ASSERT(!stm_bootstrap_bitmap_unconfirmed(stm_alloc_bootstrap(ra[1])));
    g_tree_n = 0;
    STM_ASSERT_OK(stm_alloc_reconcile_mark(ra[1], collect_tree_paddr, NULL));
    STM_ASSERT(g_tree_n >= 3);
    STM_ASSERT_EQ(tree_nodes_free(ra[1]), 0u);
    stm_bootstrap_stats bst;
    STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(ra[1]), &bst));
    close_reopened(rb, ra, rp, rs);

    /* The newer bitmap fails one read: device 1 opens on the older. */
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &rb[i]));
    }
    uint64_t blk = bst.bitmap_slot_live ? STM_BOOTSTRAP_BITMAP_SLOT_B
                                        : STM_BOOTSTRAP_BITMAP_SLOT_A;
    uint64_t off = STM_BOOTSTRAP_OFFSET + blk * STM_UB_SIZE;
    stm_bdev_inject_read_range(rb[1], off,
        off + STM_BOOTSTRAP_BITMAP_BLOCKS * (uint64_t)STM_UB_SIZE, 1, STM_EIO);
    rp = make_multi_pool(rb);
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_open_blank(rb[i], &ra[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(ra[i], (uint16_t)i));
    }
    STM_ASSERT(stm_bootstrap_bitmap_unconfirmed(stm_alloc_bootstrap(ra[1])));
    size_t stale = tree_nodes_free(ra[1]);
    fprintf(stderr, "  info: %zu of the %zu tree nodes free in the older bitmap\n",
            stale, g_tree_n);
    STM_ASSERT(stale >= 2);
    rs = NULL;
    STM_ASSERT_OK(stm_sync_open(rp, ra[0], make_wk(), NULL, NULL, &rs));
    STM_ASSERT_OK(stm_sync_attach_alloc(rs, 1u, ra[1]));
    STM_ASSERT_EQ(tree_nodes_free(ra[1]), 0u);
    STM_ASSERT_OK(stm_sync_attach_alloc(rs, 2u, ra[2]));
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(ra[1], 4u, 0, &p));
    STM_ASSERT_OK(stm_sync_commit(rs));
    close_reopened(rb, ra, rp, rs);

    STM_ASSERT_OK(reopen_from_roster(false, 0, rb, ra, &rp, &rs));
    STM_ASSERT_OK(stm_sync_commit(rs));
    close_reopened(rb, ra, rp, rs);
    unlink_paths();
    g_dev_bytes = TEST_DEVICE_BYTES;
}

/* Round 1 O3: an attached device's bitmap the alloc's open confirmed still
 * holds allocated the nodes its last commit freed (a pending free is not
 * rebuilt on open) and any a crash orphaned (#791). The attach reconciles
 * it too, as the open does device 0's: after it the bootstrap holds the
 * tree's nodes and no other, and a commit and a remount load the tree.
 * The tree has more than one level and the bitmap holds every node of it:
 * a mark that missed one would sweep it. */
STM_TEST(sync_multi_attach_reclaims_a_confirmed_bitmaps_orphans) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    g_dev_bytes = UINT64_C(128) * 1024u * 1024u;
    setup_mirror_pool(2, "o3att", bds, as, &pool, &s);
    grow_dev1_tree(as[1], s);
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);

    stm_bdev *rb[NDEV] = {0};
    stm_alloc *ra[NDEV] = {0};
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &rb[i]));
    }
    stm_pool *rp = make_multi_pool(rb);
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_open_blank(rb[i], &ra[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(ra[i], (uint16_t)i));
    }
    STM_ASSERT(!stm_bootstrap_bitmap_unconfirmed(stm_alloc_bootstrap(ra[1])));
    stm_bootstrap_stats before, after;
    STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(ra[1]), &before));
    stm_sync *rs = NULL;
    STM_ASSERT_OK(stm_sync_open(rp, ra[0], make_wk(), NULL, NULL, &rs));
    STM_ASSERT_OK(stm_sync_attach_alloc(rs, 1u, ra[1]));
    g_tree_n = 0;
    g_tree_units = 0;
    STM_ASSERT_OK(stm_alloc_reconcile_mark(ra[1], collect_tree_paddr, NULL));
    STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(ra[1]), &after));
    fprintf(stderr, "  info: device 1's bootstrap held %llu nodes, %llu after "
            "the attach; the tree's %zu cover %llu\n",
            (unsigned long long)before.allocated_nodes,
            (unsigned long long)after.allocated_nodes, g_tree_n,
            (unsigned long long)g_tree_units);
    STM_ASSERT(g_tree_n >= 3);
    STM_ASSERT(before.allocated_nodes > g_tree_units);
    STM_ASSERT_EQ(after.allocated_nodes, g_tree_units);
    STM_ASSERT_EQ(tree_nodes_free(ra[1]), 0u);
    STM_ASSERT_OK(stm_sync_attach_alloc(rs, 2u, ra[2]));
    uint64_t p = 0;
    STM_ASSERT_OK(stm_alloc_reserve(ra[1], 4u, 0, &p));
    STM_ASSERT_OK(stm_sync_commit(rs));
    close_reopened(rb, ra, rp, rs);

    STM_ASSERT_OK(reopen_from_roster(false, 0, rb, ra, &rp, &rs));
    STM_ASSERT_OK(stm_sync_commit(rs));
    close_reopened(rb, ra, rp, rs);
    unlink_paths();
    g_dev_bytes = TEST_DEVICE_BYTES;
}

/* Vote 153: a pool whose removes left device 0 its only live device. Its
 * generations need not be contiguous (it may have missed writes while
 * the others were there), so its scan keeps the multi-device rule: a slot
 * unreadable for good past best+2 refuses the open (STM_EIO), where the
 * one-device rule would mount. Control: the same pool, healthy, opens. */
STM_TEST(sync_multi_a_device_removes_left_alone_keeps_the_strict_scan) {
    make_paths("v153one");
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    open_multi_allocs(bds, as);
    stm_pool *pool = make_multi_pool(bds);
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, as[0], make_wk(), NULL, 0, &s));
    for (size_t i = 1; i < NDEV; i++)
        STM_ASSERT_OK(stm_sync_attach_alloc(s, (uint16_t)i, as[i]));
    STM_ASSERT_OK(stm_sync_commit(s));
    for (uint16_t dev = 2; dev >= 1; dev--) {
        STM_ASSERT_OK(stm_pool_begin_evacuation(pool, dev, /*floor=*/1));
        STM_ASSERT_OK(stm_sync_commit(s));
        uint64_t op = 0, np = 0;
        STM_ASSERT_ERR(stm_sync_evacuation_step(s, dev, 0, &op, &np), STM_ENOENT);
        STM_ASSERT_OK(stm_sync_finish_evacuation(s, dev));
    }
    STM_ASSERT_EQ(stm_pool_live_device_count(pool), 1u);
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    drop_sync(&s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);

    stm_bdev *rb[NDEV] = {0};
    stm_alloc *ra[NDEV] = {0};
    stm_pool *rp = NULL; stm_sync *rs = NULL;
    STM_ASSERT_ERR(reopen_from_roster(false, info.auth_gen + 20u, rb, ra,
                                      &rp, &rs), STM_EIO);
    close_reopened(rb, ra, rp, rs);
    STM_ASSERT_OK(reopen_from_roster(false, 0, rb, ra, &rp, &rs));
    close_reopened(rb, ra, rp, rs);
    unlink_paths();
}

/* ========================================================================= */
/* Round 1 F2: the content pick, four devices (quorum 3).                     */
/* ========================================================================= */

#define Q4 4
static char g_q4_paths[Q4][256];

static void q4_open(stm_bdev *b[Q4])
{
    for (int i = 0; i < Q4; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_q4_paths[i], &bo, &b[i]));
        STM_ASSERT_OK(stm_bdev_resize(b[i], TEST_DEVICE_BYTES));
    }
}

static void q4_close(stm_bdev *b[Q4])
{
    for (int i = 0; i < Q4; i++) stm_bdev_close(b[i]);
}

static stm_pool *q4_pool(stm_bdev *b[Q4])
{
    stm_pool_open_opts o;
    memset(&o, 0, sizeof o);
    o.pool_uuid[0] = POOL_UUID[0];
    o.pool_uuid[1] = POOL_UUID[1];
    o.device_count = Q4;
    for (int i = 0; i < Q4; i++) {
        o.devices[i].uuid[0]    = (uint64_t)(i + 1);
        o.devices[i].uuid[1]    = DEV_UUID_HI;
        o.devices[i].size_bytes = TEST_DEVICE_BYTES;
        o.devices[i].role       = STM_DEV_ROLE_DATA;
        o.devices[i].class_     = STM_DEV_CLASS_SSD;
        o.devices[i].state      = STM_DEV_STATE_ONLINE;
        o.devices[i].bdev       = b[i];
    }
    stm_pool *p = NULL;
    STM_ASSERT_OK(stm_pool_open(&o, &p));
    return p;
}

static void q4_zero_gen(stm_bdev *d, uint64_t gen)
{
    uint8_t z[STM_UB_SIZE];
    memset(z, 0, sizeof z);
    for (uint32_t li = 0; li < STM_UB_COPIES; li++)
        STM_ASSERT_OK(stm_bdev_write(d, gen_copy_off(gen, li), z, sizeof z));
}

static void q4_copy_gen(stm_bdev *d, uint64_t gen, bool save,
                        uint8_t buf[STM_UB_COPIES][STM_UB_SIZE])
{
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        if (save)
            STM_ASSERT_OK(stm_bdev_read(d, gen_copy_off(gen, li), buf[li],
                                        STM_UB_SIZE));
        else
            STM_ASSERT_OK(stm_bdev_write(d, gen_copy_off(gen, li), buf[li],
                                         STM_UB_SIZE));
    }
}

static uint64_t q4_root(stm_bdev *d, uint64_t gen)
{
    stm_uberblock u;
    if (stm_sb_label_read(d, 0u, (uint32_t)(gen % STM_UB_SLOTS_PER_LABEL),
                          &u) != STM_OK ||
        stm_load_le64(u.ub_gen) != gen)
        return 0;
    return stm_load_le64(u.ub_alloc_root.bp_paddr);
}

typedef struct {
    stm_status open;
    uint64_t   took;          /* the alloc root the open mounted */
    uint64_t   orphan_root;   /* device x's gen-5 root, the orphan final */
    uint64_t   claim_root;    /* device c's gen-5 root, the claim */
    uint64_t   writes;        /* device writes the open made */
} q4_result;

/* Every copy of gen's slot on `d` torn: read back, not one decodes. */
static void tear_gen(stm_bdev *d, uint64_t gen)
{
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        uint8_t b[STM_UB_SIZE];
        STM_ASSERT_OK(stm_bdev_read(d, gen_copy_off(gen, li), b, sizeof b));
        b[384] ^= 0xffu;
        STM_ASSERT_OK(stm_bdev_write(d, gen_copy_off(gen, li), b, sizeof b));
    }
}

/* A commit's final at 5 reaches device x alone (session A). The next open
 * (B) mounts 4, claims 5 on all four, and commits: its reservation at 6
 * reaches every device but x and c, so its final at 7 is never written.
 * With `orphan`, x's claim write failed and x keeps the orphan final. The
 * open after (C) sees devices at {6, 6, 5, 5}: auth_gen 5, two devices at
 * it, fewer than quorum. `reuse`: B reserves before its commit, taking
 * nodes the orphan's tree holds (B's sweep handed them back). `torn`: that many of the devices that
 * moved past 5 have their slot of 5 torn. */
static void q4_leg(int x, int c, bool orphan, bool reuse, int torn,
                   const char *tag, q4_result *r)
{
    memset(r, 0, sizeof *r);
    for (int i = 0; i < Q4; i++) {
        snprintf(g_q4_paths[i], sizeof g_q4_paths[i],
                 "%s/stm_v2_sync_multi_q4_%s_%d_%d.bin", stm_test_dir(), tag, (int)getpid(),
                 i);
        unlink(g_q4_paths[i]);
    }
    stm_bdev *b[Q4] = {0};
    uint8_t saved[STM_UB_COPIES][STM_UB_SIZE];
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 5u);
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(p);
    q4_copy_gen(b[x], 5, true, saved);
    for (int i = 0; i < Q4; i++) if (i != x) q4_zero_gen(b[i], 5);
    r->orphan_root = q4_root(b[x], 5);
    q4_close(b);

    q4_open(b);
    p = q4_pool(b);
    a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    s = NULL;
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    if (reuse) STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 6, 7 */
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 7u);
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(p);
    r->claim_root = q4_root(b[c], 5);
    if (orphan) q4_copy_gen(b[x], 5, false, saved);
    q4_zero_gen(b[x], 6); q4_zero_gen(b[x], 7);
    q4_zero_gen(b[c], 6); q4_zero_gen(b[c], 7);
    for (int i = 0; i < Q4; i++) if (i != x && i != c) q4_zero_gen(b[i], 7);
    for (int i = 0, t = 0; i < Q4 && t < torn; i++)
        if (i != x && i != c) { tear_gen(b[i], 5); t++; }
    q4_close(b);

    q4_open(b);
    p = q4_pool(b);
    a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    uint64_t w0 = 0, w1 = 0;
    for (int i = 0; i < Q4; i++) {
        uint64_t w = 0;
        stm_bdev_io_stats(b[i], &w, NULL, NULL);
        w0 += w;
    }
    s = NULL;
    r->open = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    for (int i = 0; i < Q4; i++) {
        uint64_t w = 0;
        stm_bdev_io_stats(b[i], &w, NULL, NULL);
        w1 += w;
    }
    r->writes = w1 - w0;
    if (r->open == STM_OK) {
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        r->took = si.alloc_root_paddr;
        stm_sync_close(s);
    }
    stm_alloc_close(a);
    stm_pool_close(p);
    q4_close(b);
    for (int i = 0; i < Q4; i++) unlink(g_q4_paths[i]);
}

/* Two devices at exactly auth_gen, fewer than quorum, disagree: the
 * orphan final of a commit that failed, and the claim the next open
 * acknowledged on three devices, two of which then moved past it and hold
 * it in their slot of auth_gen. The open reads those slots (OPEN-BUGS
 * (ah)): three holders of the claim, a quorum, and it mounts the claim, by
 * either device order and with or without reuse. It refused STM_EQUORUM
 * (Stratum (r)), and before that took the lower device index's: the
 * orphan when x = 2, whose nodes the claim's commit reused. Control: x's
 * claim write succeeded. With one moved-on device's slot torn the claim
 * has two holders, beside the orphan's one, and is still the one content
 * that could have been acknowledged (two holders and the torn slot reach
 * quorum; the orphan's one and the torn slot do not): it mounts. With both
 * torn, either could have been: STM_EIO, nothing written. */
STM_TEST(sync_multi_open_reads_the_slots_a_minority_moved_past) {
    q4_result r;
    q4_leg(2, 3, false, true, 0, "ctl", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT(r.claim_root != 0);
    STM_ASSERT_EQ(r.took, r.claim_root);
    q4_leg(2, 3, true, true, 0, "xlow", &r);
    STM_ASSERT(r.orphan_root != 0 && r.claim_root != 0);
    STM_ASSERT(r.orphan_root != r.claim_root);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    q4_leg(3, 2, true, true, 0, "clow", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    q4_leg(2, 3, true, false, 0, "xlow_noreuse", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    q4_leg(2, 3, true, true, 1, "torn1", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    q4_leg(2, 3, true, true, 2, "torn2", &r);
    STM_ASSERT_ERR(r.open, STM_EIO);
    STM_ASSERT_EQ(r.writes, 0u);
}

/* Three devices. Session A commits to 5, and its final at 5 reaches device
 * x alone. Session B opens at 4 and claims 5; with `commit` it commits
 * (reservation 6, final 7), reserving first, taking nodes of the orphan's
 * tree its sweep handed back. The state the next open sees: x kept the
 * orphan final (its claim write failed), the claim at 5 reached the
 * devices of `claimed`, the reservation at 6 those of `moved`, the final
 * at 7 none; then `f` on device m. */
typedef enum {
    T3_NONE,
    T3_TORN,        /* m's slot of 5 torn */
    T3_UNREADABLE,  /* m's slot of 5 unreadable: its scan refuses */
    T3_WRAP,        /* m's newest is gen 68, in slot(5): the ring came round */
    T3_NOWRAP,      /* m's newest is gen 67, in slot(4) */
    T3_NEWER,       /* m's copy 0 of slot(5) holds a newer build's uberblock,
                     * read back zero twice by the scan */
    T3_AHEAD,       /* m's newest is gen 6, its slot(5) never written: an
                     * open's claim at 6 that reached m alone */
    T3_ZERO0,       /* m's copy 0 of slot(5) reads back zero, the rest
                     * intact */
    T3_ZERO1,       /* m's copy 0 of slot(5) reads back zero, copies 1-3
                     * unreadable: a fault on each copy */
    T3_ZERO1_AHEAD, /* T3_ZERO1, m moved past 5 by its gen-5 uberblock
                     * written as 6 */
    T3_LAG3,        /* m's slots of 4 and 5 never written: newest 3 */
    T3_ZSCAN        /* every copy of m's slot(5) reads back zero twice (its
                     * scan settles it blank: newest 4), then reads true */
} t3_fault;

typedef struct {
    stm_status open;
    uint64_t   took;          /* the alloc root the open mounted */
    uint64_t   orphan_root;   /* x's gen-5 root */
    uint64_t   claim_root;    /* the claim's gen-5 root */
    uint64_t   writes;        /* device writes the open made */
    stm_sb_scan_refusal why;  /* stm_sync_open_ex's */
} t3_result;

/* Device d's uberblock of gen `from`, written as gen `to`. */
static void t3_regen(stm_bdev *d, uint64_t from, uint64_t to)
{
    stm_uberblock u;
    STM_ASSERT_OK(stm_sb_gen_read(d, from, &u, NULL));
    u.ub_gen = stm_store_le64(to);
    STM_ASSERT_OK(stm_sb_ub_write_copies(d, stm_sb_ring_slot_for_gen(to), &u));
}

static void t3_leg(int x, unsigned claimed, unsigned moved, bool commit,
                   int m, t3_fault f, const char *tag, t3_result *r)
{
    memset(r, 0, sizeof *r);
    make_paths(tag);
    stm_bdev *b[NDEV] = {0};
    uint8_t saved[STM_UB_COPIES][STM_UB_SIZE];
    open_bdevs(b);
    stm_pool *p = make_multi_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(p);
    q4_copy_gen(b[x], 5, true, saved);
    for (int i = 0; i < NDEV; i++) if (i != x) q4_zero_gen(b[i], 5);
    r->orphan_root = q4_root(b[x], 5);
    close_bdevs(b);

    open_bdevs(b);
    p = make_multi_pool(b);
    a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    s = NULL;
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    if (commit) {
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 6, 7 */
    }
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(p);
    for (int i = 0; i < NDEV; i++)
        if (claimed & (1u << i)) r->claim_root = q4_root(b[i], 5);
    q4_copy_gen(b[x], 5, false, saved);
    for (int i = 0; i < NDEV; i++) {
        if (i != x && !(claimed & (1u << i))) q4_zero_gen(b[i], 5);
        if (!(moved & (1u << i))) q4_zero_gen(b[i], 6);
        q4_zero_gen(b[i], 7);
    }
    if (f == T3_TORN) tear_gen(b[m], 5);
    if (f == T3_WRAP) t3_regen(b[m], 6, 68);
    if (f == T3_NOWRAP) t3_regen(b[m], 6, 67);
    if (f == T3_AHEAD) t3_regen(b[m], 4, 6);
    if (f == T3_ZERO1_AHEAD) t3_regen(b[m], 5, 6);
    if (f == T3_ZERO0 || f == T3_ZERO1 || f == T3_ZERO1_AHEAD) {
        uint8_t z[STM_UB_SIZE];
        memset(z, 0, sizeof z);
        STM_ASSERT_OK(stm_bdev_write(b[m], gen_copy_off(5, 0), z, sizeof z));
    }
    if (f == T3_LAG3) {
        STM_ASSERT(m != x && !(claimed & (1u << m)));
        q4_zero_gen(b[m], 4);
    }
    if (f == T3_NEWER) {
        stm_uberblock u;
        STM_ASSERT_OK(stm_sb_gen_read(b[m], 5, &u, NULL));
        u.ub_version = stm_store_le32(STM_UB_VERSION + 1u);
        uint8_t buf[STM_UB_SIZE];
        STM_ASSERT_OK(stm_ub_encode(&u, buf, sizeof buf));
        STM_ASSERT_OK(stm_bdev_write(b[m], gen_copy_off(5, 0), buf,
                                     sizeof buf));
    }
    close_bdevs(b);

    open_bdevs(b);
    if (f == T3_UNREADABLE) fault_gen_copies(b[m], 5);
    if (f == T3_ZSCAN)
        for (uint32_t li = 0; li < STM_UB_COPIES; li++)
            stm_bdev_inject_read_range_zero(b[m], gen_copy_off(5, li),
                                            gen_copy_off(5, li) + STM_UB_SIZE,
                                            2);
    if (f == T3_ZERO1 || f == T3_ZERO1_AHEAD)
        for (uint32_t li = 1; li < STM_UB_COPIES; li++)
            stm_bdev_inject_read_range(b[m], gen_copy_off(5, li),
                                       gen_copy_off(5, li) + STM_UB_SIZE, -1,
                                       STM_EIO);
    if (f == T3_NEWER)
        stm_bdev_inject_read_range_zero(b[m], gen_copy_off(5, 0),
                                        gen_copy_off(5, 0) + STM_UB_SIZE, 2);
    p = make_multi_pool(b);
    a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    uint64_t w0 = total_writes(b);
    s = NULL;
    r->open = stm_sync_open_ex(p, a, make_wk(), NULL, NULL, &r->why, &s);
    r->writes = total_writes(b) - w0;
    if (r->open == STM_OK) {
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        r->took = si.alloc_root_paddr;
        stm_sync_close(s);
    }
    stm_alloc_close(a);
    stm_pool_close(p);
    stm_bdev_inject_read_range_clear(b[m]);
    close_bdevs(b);
    unlink_paths();
}

/* OPEN-BUGS (ah), three devices, every one online: the claim at 5
 * acknowledged on devices 1 and 2, device 2 moved on to 6 (the next
 * commit's reservation reached it alone), device 0 kept the orphan final
 * of the commit before (its claim write failed). Two devices at exactly
 * 5 disagree and the open refused STM_EQUORUM, every open, for ever: no
 * write could change the pool. Device 2's slot of 5 holds the claim, a
 * quorum of holders: the open mounts it (the orphan's tree was swept and
 * reused by the commit). Then one of the claim's holders made unreadable,
 * device 2's slot torn or its scan refused (an unknown vote): the orphan and
 * the claim could each have been acknowledged, and an orphan beside a claim
 * was not (OPEN-BUGS (ex)): the open mounts the claim, where it refused for
 * good. And a device newest more than one gen past auth_gen (68, its
 * ring come round past slot(5), or 67, not): no write path puts one there
 * (quorum.tla NewestNearAuth), the state is synthetic, and the open
 * refuses it STM_EIO, writing nothing. */
STM_TEST(sync_multi_open_reads_a_claim_a_device_moved_past) {
    t3_result r;
    t3_leg(0, 0x6u, 0x4u, true, 2, T3_NONE, "ahclaim", &r);
    STM_ASSERT(r.orphan_root != 0 && r.claim_root != 0);
    STM_ASSERT(r.orphan_root != r.claim_root);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    static const t3_fault fault[] = { T3_TORN, T3_UNREADABLE, T3_WRAP, T3_NOWRAP };
    static const char *const tags[] = { "ahtorn", "ahunread", "ahwrap", "ahnowrap" };
    for (size_t k = 0; k < 4; k++) {
        t3_leg(0, 0x6u, 0x4u, true, 2, fault[k], tags[k], &r);
        if (k < 2) {
            STM_ASSERT_OK(r.open);
            STM_ASSERT_EQ(r.took, r.claim_root);
            continue;
        }
        STM_ASSERT_ERR(r.open, STM_EIO);
        STM_ASSERT_EQ(r.writes, 0u);
    }
}

/* A commit's final reached device x alone, then an open's claim reached
 * device c alone and the open failed; the third device holds neither.
 * Every device online, the two at auth_gen disagree, and neither was
 * acknowledged (two holders of one each, every device read): the open
 * mounts the tree of 4, where one could have been (vote 207), the tree the
 * claim names, by either device order. quorum_ring_buggy.cfg's shortest
 * trace. It refused STM_EQUORUM, every open, then took the largest group,
 * the lowest device index on a tie: x's orphan when x = 0 (OPEN-BUGS (ej):
 * such a pick can name a freed tree). And with the third device moved past
 * 5 by an open's claim at 6 that reached it alone, its slot of 5 never
 * written: it confirmed nothing at 5 and counts nothing, and the open
 * still mounts 4's tree. And with device 0 lagging at 3 (it missed 4 and
 * 5), x = 1: its slots of 4 and 5 blank, it counts nothing, and devices 1
 * and 2 hold 4, a quorum: 4's tree mounts. */
STM_TEST(sync_multi_open_takes_a_content_when_none_was_acknowledged) {
    t3_result r;
    t3_leg(0, 0x2u, 0x0u, false, 2, T3_NONE, "ahnone0", &r);
    STM_ASSERT(r.orphan_root != 0 && r.claim_root != 0);
    STM_ASSERT(r.orphan_root != r.claim_root);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    t3_leg(1, 0x1u, 0x0u, false, 2, T3_NONE, "ahnone1", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    t3_leg(0, 0x2u, 0x0u, false, 2, T3_AHEAD, "ahskip", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    t3_leg(1, 0x4u, 0x0u, false, 0, T3_LAG3, "ahlag", &r);
    STM_ASSERT(r.orphan_root != 0 && r.claim_root != 0);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
}

/* Review round 1 F1: the claim at 5 acknowledged on devices 1 and 2,
 * device 0 kept the orphan final. A fault on every copy of one confirmer's
 * slot of 5 must not drop it: device 1's slot torn, so that its scan reads
 * 4 (OPEN-BUGS (ai)), or device 2, moved past 5, reading one copy back
 * zero and the other three unreadable. Counted as nothing, the orphan and
 * the claim each had one holder, none could have been acknowledged, and
 * the open mounted the orphan (the lower index) and claimed 6 over it, or
 * failed STM_ECORRUPT on nodes the claim's commit reused. Counted hidden,
 * either could have been, and the claim is the one: an orphan beside it was
 * not acknowledged (OPEN-BUGS (ex)). Controls: device 1's
 * slot intact; device 2's copy 0 zero and the other three holding the
 * claim; device 1's slot read back zero by its scan (newest 4) and true
 * after, a holder below auth_gen: the claim's quorum, it mounts. */
STM_TEST(sync_multi_open_counts_a_confirmers_damaged_slot_hidden) {
    t3_result r;
    t3_leg(0, 0x6u, 0x0u, false, 1, T3_NONE, "dmgctl", &r);
    STM_ASSERT(r.orphan_root != 0 && r.claim_root != 0);
    STM_ASSERT(r.orphan_root != r.claim_root);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    t3_leg(0, 0x6u, 0x4u, true, 2, T3_ZERO0, "dmgz0", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    t3_leg(0, 0x6u, 0x0u, false, 1, T3_ZSCAN, "dmgzscan", &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, r.claim_root);
    static const struct { unsigned moved; bool commit; int m; t3_fault f;
                          const char *tag; } leg[] = {
        { 0x0u, false, 1, T3_TORN,        "dmglag" },
        { 0x4u, true,  1, T3_TORN,        "dmglagre" },
        { 0x4u, true,  2, T3_ZERO1,       "dmgz1" },
        { 0x0u, false, 2, T3_ZERO1_AHEAD, "dmgz1a" },
    };
    for (size_t k = 0; k < sizeof leg / sizeof leg[0]; k++) {
        t3_leg(0, 0x6u, leg[k].moved, leg[k].commit, leg[k].m, leg[k].f,
               leg[k].tag, &r);
        STM_ASSERT_OK(r.open);
        STM_ASSERT_EQ(r.took, r.claim_root);
    }
}

/* A newer build's uberblock in the slot the open reads past the scan (its
 * copy read back zero twice there, so the scan settled it blank) refuses
 * STM_EBADVERSION, as at any slot the scan reads, nothing written; `why`
 * names the copy, its version and the device's newest. */
STM_TEST(sync_multi_open_refuses_a_newer_build_in_the_slot_it_reads) {
    t3_result r;
    t3_leg(0, 0x6u, 0x4u, true, 2, T3_NEWER, "ahnewer", &r);
    STM_ASSERT_ERR(r.open, STM_EBADVERSION);
    STM_ASSERT_EQ(r.writes, 0u);
    STM_ASSERT_EQ(r.why.gen, 0u);
    STM_ASSERT_EQ(r.why.label_idx, 0u);
    STM_ASSERT_EQ(r.why.slot_idx, 5u);
    STM_ASSERT_EQ(r.why.byte_offset, gen_copy_off(5, 0));
    STM_ASSERT_EQ(r.why.best_gen, 6u);
    STM_ASSERT_EQ(r.why.version, STM_UB_VERSION + 1u);
}

/* Round 2 F1: device 1's every ring copy reads back zero once, then fails
 * for ever. It settles unreadable, an unknown vote, so the writable open
 * refuses (STM_EROFS: its labels unreadable, its slot is missing, and the
 * gen the pick takes, 3, leans on its vote; vote 153 refused STM_EIO) and
 * writes nothing, and device 1's acknowledged gen 3 stays. Counted a known
 * vote of nothing, the votes {3, 2} gave auth 2 and the claim overwrote
 * gen 3. */
STM_TEST(sync_multi_open_counts_a_device_read_zero_then_unreadable_unknown) {
    make_paths("zfailopen");
    quorum_build(true);
    uint64_t root3 = 0;
    {
        stm_bdev *bds[NDEV] = {0};
        open_bdevs(bds);
        stm_uberblock u;
        STM_ASSERT_OK(stm_sb_label_read(bds[1], 0u, 3u, &u));
        root3 = stm_load_le64(u.ub_alloc_root.bp_paddr);
        close_bdevs(bds);
    }
    STM_ASSERT(root3 != 0);
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        uint64_t lo = gen_copy_off(0, li);
        uint64_t hi = lo + (uint64_t)STM_UB_SLOTS_PER_LABEL * STM_UB_SIZE;
        stm_bdev_inject_read_range_zero(bds[1], lo, hi, STM_UB_SLOTS_PER_LABEL);
        stm_bdev_inject_read_range(bds[1], lo, hi, -1, STM_EIO);
    }
    stm_pool *pool = make_multi_pool(bds);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a));
    uint64_t w0 = total_writes(bds);
    stm_sync *s = NULL;
    stm_status op = stm_sync_open(pool, a, make_wk(), NULL, NULL, &s);
    uint64_t writes = total_writes(bds) - w0;
    if (op == STM_OK) stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(pool);
    stm_bdev_inject_read_range_clear(bds[1]);
    uint64_t after = 0;
    stm_uberblock u;
    if (stm_sb_label_read(bds[1], 0u, 3u, &u) == STM_OK &&
        stm_load_le64(u.ub_gen) == 3u)
        after = stm_load_le64(u.ub_alloc_root.bp_paddr);
    close_bdevs(bds);
    STM_ASSERT_ERR(op, STM_EROFS);
    STM_ASSERT_EQ(writes, 0u);
    STM_ASSERT_EQ(after, root3);
    unlink_paths();
}

/* Round 2 F5: an alloc carried over from an earlier session, not
 * reopened, holds the frees its last commits left pending when the attach
 * reconciles it. The sweep keeps their nodes allocated for the commit
 * that releases them: the attach changes nothing on its bootstrap, the
 * commits after it keep every node of the tree allocated, and the pool
 * remounts and commits. Swept, the entries named free nodes that the next
 * stage cleared again under whatever reserve took them. Control, one
 * variable away: the alloc reopened blank, whose open never saw those
 * frees, has them reclaimed.
 *
 * And carried over a commit that failed at its final: its frees are of the
 * nodes it wrote, and nothing of the tree the pool still names is among them.
 *
 * And over one that failed when every medium had its final (the flush after it
 * answered with an error): the pool stands at that commit, and the frees are of
 * the very nodes its trees are made of. The open and the attach take them back;
 * left, the next commit would release them. Here device 0's allocator is kept
 * as well, with every tree of the pool on its bootstrap. */
static stm_status rr_commit_failing(stm_sync *s, stm_bdev *b[NDEV],
                                    bool reservation, unsigned mask);
typedef struct { uint64_t gen; uint32_t seen; stm_bdev *d; } co_obs_ctx;
static void co_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)len;
    co_obs_ctx *c = ctx_;
    if (!is_write) return;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++)
        if (off == gen_copy_off(c->gen, li) && ++c->seen == STM_UB_COPIES)
            stm_bdev_inject_fail_after(c->d, 2);    /* this write passes */
}
/* A commit of s whose final is on every device, and answered as failed. */
static void co_commit_unanswered(stm_sync *s, stm_bdev *b[NDEV])
{
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    co_obs_ctx c[NDEV];
    stm_bdev_io_observer o[NDEV];
    uint32_t fired[NDEV];
    for (int i = 0; i < NDEV; i++) {
        c[i] = (co_obs_ctx){ si.current_gen, 0, b[i] };
        o[i] = (stm_bdev_io_observer){ co_obs, &c[i] };
        fired[i] = stm_bdev_inject_fired_count(b[i]);
        stm_bdev_set_io_observer_for_test(b[i], &o[i]);
    }
    STM_ASSERT(stm_sync_commit(s) != STM_OK);
    for (int i = 0; i < NDEV; i++) {
        stm_bdev_set_io_observer_for_test(b[i], NULL);
        STM_ASSERT_EQ(c[i].seen, STM_UB_COPIES);
        STM_ASSERT_EQ(stm_bdev_inject_fired_count(b[i]), fired[i] + 1u);
    }
}
typedef enum {
    CO_REOPENED, CO_CARRIED, CO_OVER_A_FAILURE, CO_OVER_A_LOST_ANSWER
} co_leg;
static void attach_carried_over_leg(co_leg leg, const char *tag)
{
    const bool reopen = leg == CO_REOPENED;
    uint64_t last = 0;
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL;
    stm_sync *s = NULL;
    g_dev_bytes = UINT64_C(128) * 1024u * 1024u;
    setup_mirror_pool(2, tag, bds, as, &pool, &s);
    grow_dev1_tree(as[1], s);
    if (leg == CO_OVER_A_FAILURE) {
        uint64_t p = 0;
        STM_ASSERT_OK(stm_alloc_reserve(as[1], 1u, 0, &p));
        STM_ASSERT(rr_commit_failing(s, bds, false, 0x7u) != STM_OK);
    }
    if (leg == CO_OVER_A_LOST_ANSWER) {
        STM_ASSERT_OK(stm_alloc_reserve(as[1], 1u, 0, &last));
        co_commit_unanswered(s, bds);
    }
    /* A final begun keeps what the commit wrote for its retry, until the close. */
    stm_sync_close(s);
    stm_bootstrap_stats before, after;
    STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(as[1]), &before));
    STM_ASSERT(before.pending_nodes > 0);
    if (leg != CO_OVER_A_LOST_ANSWER) {
        stm_alloc_close(as[0]);
        STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &as[0]));
        STM_ASSERT_OK(stm_alloc_set_device_id(as[0], 0));
    }
    for (size_t i = 1; reopen && i < NDEV; i++) {
        stm_alloc_close(as[i]);
        STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &as[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(as[i], (uint16_t)i));
    }
    stm_sync *rs = NULL;
    STM_ASSERT_OK(stm_sync_open(pool, as[0], make_wk(), NULL, NULL, &rs));
    STM_ASSERT_OK(stm_sync_attach_alloc(rs, 1u, as[1]));
    STM_ASSERT_OK(stm_sync_attach_alloc(rs, 2u, as[2]));
    STM_ASSERT_OK(stm_bootstrap_stats_get(stm_alloc_bootstrap(as[1]), &after));
    if (reopen) {
        STM_ASSERT_EQ(after.pending_nodes, 0u);
        STM_ASSERT(after.allocated_nodes < before.allocated_nodes);
    } else if (leg == CO_OVER_A_FAILURE || leg == CO_OVER_A_LOST_ANSWER) {
        if (leg == CO_OVER_A_FAILURE) {
            STM_ASSERT_EQ(after.pending_nodes, before.pending_nodes);
        } else {
            bool there = false;
            STM_ASSERT_OK(stm_alloc_is_allocated(as[1], last, &there));
            STM_ASSERT(there);          /* the pool stands at that commit */
            STM_ASSERT(after.pending_nodes < before.pending_nodes);
        }
        uint64_t p = 0;
        STM_ASSERT_OK(stm_alloc_reserve(as[0], 1u, 0, &p));
        STM_ASSERT_OK(stm_sync_commit(rs));
        g_tree_n = 0;
        g_tree_units = 0;
        STM_ASSERT_OK(stm_alloc_reconcile_mark(as[1], collect_tree_paddr, NULL));
        STM_ASSERT(g_tree_n > 0);
        STM_ASSERT_EQ(tree_nodes_free(as[1]), 0u);
    } else {
        STM_ASSERT_EQ(after.pending_nodes, before.pending_nodes);
        STM_ASSERT_EQ(after.allocated_nodes, before.allocated_nodes);
    }
    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < 300; i++) {
            uint64_t p = 0;
            if (stm_alloc_reserve(as[1], 1u, 0, &p) != STM_OK) break;
        }
        STM_ASSERT_OK(stm_sync_commit(rs));
        g_tree_n = 0;
        g_tree_units = 0;
        STM_ASSERT_OK(stm_alloc_reconcile_mark(as[1], collect_tree_paddr, NULL));
        STM_ASSERT(g_tree_n > 0);
        STM_ASSERT_EQ(tree_nodes_free(as[1]), 0u);
    }
    stm_sync_close(rs);
    close_multi_allocs(as);
    stm_pool_close(pool);
    close_bdevs(bds);
    stm_bdev *rb[NDEV] = {0};
    stm_alloc *ra[NDEV] = {0};
    stm_pool *rp = NULL;
    stm_sync *rs2 = NULL;
    STM_ASSERT_OK(reopen_from_roster(false, 0, rb, ra, &rp, &rs2));
    if (rs2) {
        STM_ASSERT_OK(stm_sync_commit(rs2));
        close_reopened(rb, ra, rp, rs2);
    }
    unlink_paths();
    g_dev_bytes = TEST_DEVICE_BYTES;
}

STM_TEST(sync_multi_attach_keeps_a_carried_over_allocs_pending_frees) {
    attach_carried_over_leg(CO_REOPENED, "cofresh");
    attach_carried_over_leg(CO_CARRIED, "cocarry");
}

STM_TEST(sync_multi_attach_takes_back_the_frees_of_a_failed_commit) {
    attach_carried_over_leg(CO_OVER_A_FAILURE, "cofailed");
    attach_carried_over_leg(CO_OVER_A_LOST_ANSWER, "colost");
}

/* ========================================================================= */
/* Round 2 F1: a commit retried after its final failed writes its            */
/* reservation's bytes again.                                                 */
/* ========================================================================= */

/* Every write to gen's slot on d fails, `armed` copies' worth. A device
 * written in halves stops at the first that fails, and HALF_LEFT stay armed. */
enum { HALF_LEFT = STM_UB_COPIES / 2 };
typedef struct { uint64_t gen; int armed; stm_bdev *d; } rr_obs_ctx;
static void rr_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)len;
    rr_obs_ctx *c = ctx_;
    if (!is_write || c->armed <= 0) return;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++)
        if (off == gen_copy_off(c->gen, li)) {
            stm_bdev_inject_fail_after(c->d, 1);
            c->armed--;
            return;
        }
}

/* A commit of s whose writes to one slot fail on the devices in `mask`:
 * its final's slot (s's current gen), or with `reservation` its
 * reservation's. */
static stm_status rr_commit_failing(stm_sync *s, stm_bdev *b[NDEV],
                                    bool reservation, unsigned mask)
{
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    const uint64_t g = si.current_gen - (reservation ? 1u : 0u);
    rr_obs_ctx c[NDEV];
    stm_bdev_io_observer o[NDEV];
    for (int i = 0; i < NDEV; i++) {
        c[i] = (rr_obs_ctx){ g, ((mask >> i) & 1u) ? STM_UB_COPIES : 0, b[i] };
        o[i] = (stm_bdev_io_observer){ rr_obs, &c[i] };
        if ((mask >> i) & 1u) stm_bdev_set_io_observer_for_test(b[i], &o[i]);
    }
    stm_status st = stm_sync_commit(s);
    for (int i = 0; i < NDEV; i++) {
        if ((mask >> i) & 1u) stm_bdev_set_io_observer_for_test(b[i], NULL);
        STM_ASSERT(c[i].armed == 0 || c[i].armed == HALF_LEFT);
    }
    return st;
}

static stm_status rr_open(stm_bdev *b[NDEV], uint64_t *took, uint64_t *writes)
{
    stm_pool *p = make_multi_pool(b);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    uint64_t w0 = total_writes(b);
    stm_sync *s = NULL;
    stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    *writes = total_writes(b) - w0;
    *took = 0;
    if (st == STM_OK) {
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        *took = si.alloc_root_paddr;
        drop_sync(&s);
    }
    drop_alloc(&a);
    drop_pool(&p);
    return st;
}

/* Commits 1 and (2, 3); the commit at (4, 5) has its final reach device 0
 * alone, so the session's current gen stays 5 and its retry reserves at 4
 * again, where all three devices confirmed the first attempt's
 * reservation. RR_RESERVE: a data reserve before the retry moves the
 * allocator's free count, which the reservation records. RR_NOTHING: the
 * control, nothing between the attempts (the bytes were already the same).
 * RR_FAIL: the device that failed the final is failed before the retry,
 * which changes the roster's state bytes and nothing the stash names. */
enum { RR_RESERVE, RR_NOTHING, RR_FAIL };
static void rr_leg(const char *tag, int mode)
{
    make_paths(tag);
    stm_bdev *b[NDEV] = {0};
    open_bdevs(b);
    stm_pool *p = make_multi_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(rr_commit_failing(s, b, false, 6u), STM_EQUORUM);
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 3u);
    STM_ASSERT_EQ(si.current_gen, 5u);
    STM_ASSERT(q4_root(b[0], 5) != 0);
    STM_ASSERT_EQ(q4_root(b[1], 5), 0u);
    STM_ASSERT_EQ(q4_root(b[2], 5), 0u);

    uint8_t r1[NDEV][STM_UB_COPIES][STM_UB_SIZE];
    uint8_t f1d0[STM_UB_COPIES][STM_UB_SIZE];
    for (int i = 0; i < NDEV; i++) q4_copy_gen(b[i], 4, true, r1[i]);
    q4_copy_gen(b[0], 5, true, f1d0);
    stm_uberblock R1;
    STM_ASSERT_OK(stm_ub_decode(r1[0][0], STM_UB_SIZE, &R1));
    STM_ASSERT_EQ(stm_load_le64(R1.ub_gen), 4u);

    if (mode == RR_RESERVE) STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    if (mode == RR_FAIL) STM_ASSERT_OK(stm_pool_fail_device(p, 2));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    uint8_t r2[NDEV][STM_UB_COPIES][STM_UB_SIZE];
    for (int i = 0; i < NDEV; i++) q4_copy_gen(b[i], 4, true, r2[i]);
    stm_uberblock R2;
    STM_ASSERT_OK(stm_ub_decode(r2[0][0], STM_UB_SIZE, &R2));
    stm_test_info("[%s] free blocks at the reservation: R1 %llu, R2 %llu",
                  tag, (unsigned long long)stm_load_le64(R1.ub_free_blocks),
                  (unsigned long long)stm_load_le64(R2.ub_free_blocks));
    bool same = true;
    for (int i = 0; i < NDEV; i++)
        same = same && memcmp(r2[i], r1[i], sizeof r1[i]) == 0;
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);

    /* A power loss in the retry's reservation barrier: device 0's copy
     * durable (it keeps the first attempt's final at 5), device 1's torn on
     * every copy, device 2's lost (it keeps the first attempt's). */
    for (int i = 0; i < NDEV; i++) q4_zero_gen(b[i], 5);
    q4_copy_gen(b[0], 5, false, f1d0);
    q4_copy_gen(b[0], 4, false, r2[0]);
    q4_copy_gen(b[1], 4, false, r1[1]);
    q4_copy_gen(b[2], 4, false, r1[2]);
    tear_gen(b[1], 4);
    close_bdevs(b);
    open_bdevs(b);
    uint64_t took = 0, w = 0;
    stm_status st = rr_open(b, &took, &w);
    stm_test_info("[%s] retry bytes the same %d; torn-retry open %d, "
                  "took %llu, writes %llu", tag, (int)same, (int)st,
                  (unsigned long long)took, (unsigned long long)w);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(took, stm_load_le64(R1.ub_alloc_root.bp_paddr));
    STM_ASSERT_EQ(w, (uint64_t)2u * NDEV * STM_UB_COPIES);  /* level, claim */
    STM_ASSERT(same);
    close_bdevs(b);
    unlink_paths();
}

/* The first attempt's reservation write fails on devices 0 and 1 (device
 * 2 takes it; the cancelled barrier syncs nothing, but the bytes may
 * stay), a reserve moves the free count, and the retry's barrier loses
 * power: device 0 keeps the retry's copy, device 1's is torn, device 2
 * keeps the first attempt's. The retry wrote the bytes it tried. */
static void rr_res_leg(const char *tag)
{
    make_paths(tag);
    stm_bdev *b[NDEV] = {0};
    open_bdevs(b);
    stm_pool *p = make_multi_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(rr_commit_failing(s, b, true, 3u), STM_EQUORUM);
    STM_ASSERT_EQ(q4_root(b[0], 4), 0u);
    STM_ASSERT_EQ(q4_root(b[1], 4), 0u);
    STM_ASSERT(q4_root(b[2], 4) != 0);
    uint8_t r1[STM_UB_COPIES][STM_UB_SIZE];
    q4_copy_gen(b[2], 4, true, r1);
    stm_uberblock R1;
    STM_ASSERT_OK(stm_ub_decode(r1[0], STM_UB_SIZE, &R1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    uint8_t r2[NDEV][STM_UB_COPIES][STM_UB_SIZE];
    for (int i = 0; i < NDEV; i++) q4_copy_gen(b[i], 4, true, r2[i]);
    /* The first attempt got to a half on device 2. */
    unsigned held = 0;
    bool same = true;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        stm_uberblock u;
        if (stm_ub_decode(r1[li], STM_UB_SIZE, &u) != STM_OK) continue;
        held++;
        same = same && memcmp(r2[2][li], r1[li], STM_UB_SIZE) == 0;
    }
    STM_ASSERT_EQ(held, 2u);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    for (int i = 0; i < NDEV; i++) q4_zero_gen(b[i], 5);
    q4_copy_gen(b[1], 4, false, r2[1]);
    q4_copy_gen(b[2], 4, false, r1);
    tear_gen(b[1], 4);
    close_bdevs(b);
    open_bdevs(b);
    uint64_t took = 0, w = 0;
    stm_status st = rr_open(b, &took, &w);
    stm_test_info("[%s] retry bytes the same %d; torn-retry open %d, "
                  "took %llu, writes %llu", tag, (int)same, (int)st,
                  (unsigned long long)took, (unsigned long long)w);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(took, stm_load_le64(R1.ub_alloc_root.bp_paddr));
    STM_ASSERT_EQ(w, (uint64_t)2u * NDEV * STM_UB_COPIES);  /* level, claim */
    STM_ASSERT(same);
    close_bdevs(b);
    unlink_paths();
}

/* Two devices; the final at 5 fails on device 1, then device 2 is added
 * (stm_pool_add_device). The stashed reservation's roster does not name
 * it, and a rebuilt reservation acknowledged by the three-device quorum
 * need not hold a quorum of the two-device roster, whose own pick then
 * takes the first attempt's writes (review (s)(t)(u)(v) round 6 F1: an
 * open from device 0's roster mounted 4 and claimed over the acknowledged
 * 5). The retry writes nothing and wedges; the two-device pool reopens at
 * the reservation, gen 3's trees. */
static void rr_add_leg(const char *tag)
{
    make_paths(tag);
    stm_bdev *b[NDEV] = {0};
    open_bdevs(b);
    stm_pool_open_opts po;
    memset(&po, 0, sizeof po);
    po.pool_uuid[0] = POOL_UUID[0];
    po.pool_uuid[1] = POOL_UUID[1];
    po.device_count = 2;
    for (int i = 0; i < 2; i++) {
        po.devices[i].uuid[0]    = DEV_UUID_LO[i];
        po.devices[i].uuid[1]    = DEV_UUID_HI;
        po.devices[i].size_bytes = TEST_DEVICE_BYTES;
        po.devices[i].role       = STM_DEV_ROLE_DATA;
        po.devices[i].class_     = STM_DEV_CLASS_SSD;
        po.devices[i].state      = STM_DEV_STATE_ONLINE;
        po.devices[i].bdev       = b[i];
    }
    stm_pool *p = NULL;
    STM_ASSERT_OK(stm_pool_open(&po, &p));
    stm_alloc *a = NULL;
    uint64_t du[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(rr_commit_failing(s, b, false, 2u), STM_EQUORUM);
    const uint64_t root4 = q4_root(b[0], 4);
    STM_ASSERT(root4 != 0);
    stm_pool_device add = {
        .uuid       = { DEV_UUID_LO[2], DEV_UUID_HI },
        .size_bytes = TEST_DEVICE_BYTES,
        .role       = STM_DEV_ROLE_DATA,
        .class_     = STM_DEV_CLASS_SSD,
        .state      = STM_DEV_STATE_ONLINE,
        .bdev       = b[2],
    };
    STM_ASSERT_OK(stm_pool_add_device(p, &add));
    uint64_t w0 = total_writes(b);
    stm_status cs = stm_sync_commit(s);
    uint64_t w = total_writes(b) - w0;
    stm_test_info("[%s] retry after the add: %d, %llu writes", tag, (int)cs,
                  (unsigned long long)w);
    STM_ASSERT_ERR(cs, STM_EWEDGED);
    STM_ASSERT_EQ(w, 0u);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    close_bdevs(b);

    open_bdevs(b);
    for (int i = 0; i < 2; i++) po.devices[i].bdev = b[i];
    p = NULL;
    STM_ASSERT_OK(stm_pool_open(&po, &p));
    a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    s = NULL;
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.alloc_root_paddr, root4);
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(p);
    close_bdevs(b);
    unlink_paths();
}

/* The retry at once, nothing between the attempts: the first commit
 * after an open sweeps the frees the session before it left pending, and
 * the free count the retry would read has moved by then. */
static void rr_open_leg(const char *tag)
{
    make_paths(tag);
    stm_bdev *b[NDEV] = {0};
    open_bdevs(b);
    stm_pool *p = make_multi_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_OK(stm_alloc_free(a, dp, si.current_gen));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(p);
    close_bdevs(b);
    open_bdevs(b);
    p = make_multi_pool(b);
    a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    s = NULL;
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s)); /* 6 */
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    const uint64_t rg = si.current_gen - 1;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(rr_commit_failing(s, b, false, 6u), STM_EQUORUM);
    uint8_t r1[NDEV][STM_UB_COPIES][STM_UB_SIZE];
    for (int i = 0; i < NDEV; i++) q4_copy_gen(b[i], rg, true, r1[i]);
    STM_ASSERT_EQ(q4_root(b[1], rg), q4_root(b[0], rg));
    STM_ASSERT(q4_root(b[0], rg) != 0);
    STM_ASSERT_OK(stm_sync_commit(s));
    for (int i = 0; i < NDEV; i++) {
        uint8_t r2[STM_UB_COPIES][STM_UB_SIZE];
        q4_copy_gen(b[i], rg, true, r2);
        STM_ASSERT(memcmp(r2, r1[i], sizeof r2) == 0);
    }
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    close_bdevs(b);
    unlink_paths();
}

STM_TEST(sync_multi_commit_retry_writes_its_reservation_again) {
    rr_leg("rrdirty", RR_RESERVE);
    rr_leg("rrsame", RR_NOTHING);
    rr_leg("rrfail", RR_FAIL);
    rr_res_leg("rrres");
    rr_add_leg("rradd");
    rr_open_leg("rropen");
}

/* A commit whose final reached device 0 alone, tried again with nothing changed
 * between: it writes the same final, byte for byte, so its generation holds one
 * content. Legs: at once; and after a try whose reservation failed, before any
 * node of its own was durable. The control: a reserve between changes it. */
STM_TEST(sync_multi_a_retry_with_nothing_changed_writes_the_same_final) {
    for (unsigned leg = 0; leg < 3u; leg++) {
        make_paths("rrfinal");
        stm_bdev *b[NDEV] = {0};
        open_bdevs(b);
        stm_pool *p = make_multi_pool(b);
        stm_alloc *a = NULL;
        uint64_t du[2] = { DEV_UUID_LO[0], DEV_UUID_HI };
        STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du,
                                       TEST_BOOTSTRAP_BYTES, &a));
        stm_sync *s = NULL;
        STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_ERR(rr_commit_failing(s, b, false, 6u), STM_EQUORUM);
        STM_ASSERT(q4_root(b[0], 5) != 0);
        uint8_t first[STM_UB_COPIES][STM_UB_SIZE], then[STM_UB_COPIES][STM_UB_SIZE];
        q4_copy_gen(b[0], 5, true, first);
        if (leg == 1u)
            STM_ASSERT_ERR(rr_commit_failing(s, b, true, 6u), STM_EQUORUM);
        if (leg == 2u) STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 4, 5 */
        q4_copy_gen(b[0], 5, true, then);
        STM_ASSERT_EQ(memcmp(first, then, sizeof first) == 0, leg != 2u);
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 6, 7 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        uint64_t took = 0, w = 0;
        STM_ASSERT_OK(rr_open(b, &took, &w));
        STM_ASSERT(took != 0);
        close_bdevs(b);
        unlink_paths();
    }
}

/* ========================================================================= */
/* (s)(t)(u)(v) round 4 F1: a removal waits for a failed commit's retry.     */
/* ========================================================================= */

/* rr_commit_failing over four devices: the final's slot fails on `mask`. */
static stm_status rq_commit_failing(stm_sync *s, stm_bdev *b[Q4], unsigned mask)
{
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    rr_obs_ctx c[Q4];
    stm_bdev_io_observer o[Q4];
    for (int i = 0; i < Q4; i++) {
        c[i] = (rr_obs_ctx){ si.current_gen,
                             ((mask >> i) & 1u) ? STM_UB_COPIES : 0, b[i] };
        o[i] = (stm_bdev_io_observer){ rr_obs, &c[i] };
        if ((mask >> i) & 1u) stm_bdev_set_io_observer_for_test(b[i], &o[i]);
    }
    stm_status st = stm_sync_commit(s);
    for (int i = 0; i < Q4; i++) {
        if ((mask >> i) & 1u) stm_bdev_set_io_observer_for_test(b[i], NULL);
        STM_ASSERT(c[i].armed == 0 || c[i].armed == HALF_LEFT);
    }
    return st;
}

/* A commit with every copy of gen's uberblock failing on the devices of
 * `mask` (bit i: b[i]): a crash after the writes the others took, in the
 * order the commit writes them. */
static stm_status commit_failing_on(stm_sync *s, stm_bdev *const b[], size_t n,
                                    uint64_t gen, unsigned mask)
{
    rr_obs_ctx c[8];
    stm_bdev_io_observer o[8];
    STM_ASSERT(n <= 8);
    for (size_t i = 0; i < n; i++) {
        c[i] = (rr_obs_ctx){ gen, ((mask >> i) & 1u) ? STM_UB_COPIES : 0,
                             b[i] };
        o[i] = (stm_bdev_io_observer){ rr_obs, &c[i] };
        if ((mask >> i) & 1u) stm_bdev_set_io_observer_for_test(b[i], &o[i]);
    }
    stm_status st = stm_sync_commit(s);
    for (size_t i = 0; i < n; i++)
        if ((mask >> i) & 1u) stm_bdev_set_io_observer_for_test(b[i], NULL);
    return st;
}

/* Whether d holds an uberblock of gen in that gen's ring slot. */
static bool holds_gen(stm_bdev *d, uint64_t gen)
{
    stm_uberblock ub;
    return stm_sb_gen_read(d, gen, &ub, NULL) == STM_OK;
}

static uint64_t total_writes1(stm_bdev *d)
{
    uint64_t w = 0;
    stm_bdev_io_stats(d, &w, NULL, NULL);
    return w;
}

static uint64_t q4_writes(stm_bdev *b[Q4])
{
    uint64_t sum = 0;
    for (int i = 0; i < Q4; i++) {
        uint64_t w = 0;
        stm_bdev_io_stats(b[i], &w, NULL, NULL);
        sum += w;
    }
    return sum;
}

static void q4_paths(const char *tag)
{
    for (int i = 0; i < Q4; i++) {
        snprintf(g_q4_paths[i], sizeof g_q4_paths[i],
                 "%s/stm_v2_sync_multi_q4_%s_%d_%d.bin", stm_test_dir(), tag, (int)getpid(),
                 i);
        unlink(g_q4_paths[i]);
    }
}

static void q4_unlink(void)
{
    for (int i = 0; i < Q4; i++) unlink(g_q4_paths[i]);
}

/* ========================================================================= */
/* OPEN-BUGS (ej): the pick where nothing it sees could have been            */
/* acknowledged (vote 207), and where unreadable slots could hold what was   */
/* (vote 208). Four devices, quorum 3.                                       */
/* ========================================================================= */

/* Each device's copies of the uberblocks the traces place, as written. */
static struct {
    uint8_t f3[Q4][STM_UB_COPIES][STM_UB_SIZE];  /* K's final at 3 (tree t2) */
    uint8_t x4[Q4][STM_UB_COPIES][STM_UB_SIZE];  /* X's claim at 4, of f3 */
    uint8_t c3[Q4][STM_UB_COPIES][STM_UB_SIZE];  /* Y's claim at 3 (tree t1) */
    uint8_t r4[Q4][STM_UB_COPIES][STM_UB_SIZE];  /* Y's reservation at 4 */
    uint8_t z4[Q4][STM_UB_COPIES][STM_UB_SIZE];  /* Z's claim at 4, of c3 */
    uint64_t t1, t2;                              /* their alloc roots */
} g_ej;

static stm_sync *ej_open(stm_bdev *b[Q4], stm_pool **p, stm_alloc **a,
                         uint64_t want_auth)
{
    *p = q4_pool(b);
    *a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_open(*p, *a, make_wk(), NULL, NULL, &s));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, want_auth);
    return s;
}

static void ej_close(stm_sync *s, stm_pool *p, stm_alloc *a)
{
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
}

static void ej_save(stm_bdev *b[Q4], uint64_t gen,
                    uint8_t dst[Q4][STM_UB_COPIES][STM_UB_SIZE])
{
    for (int i = 0; i < Q4; i++) q4_copy_gen(b[i], gen, true, dst[i]);
}

/* The uberblocks of g_ej, made by real sessions on devices b (open on
 * return, every device holding gens 1-3 with c3 at 3): commit K reserves
 * and writes its reservation at 2 and final at 3; X opens f3 and claims
 * at 4; Y, with 3 and 4 wiped, opens K's reservation, claims at 3, frees
 * t2 and commits a reservation at 4 (its final at 5 wiped), taking blocks
 * t2's sweep handed back; Z, with 4 wiped, opens c3 and claims at 4. */
static void ej_build(const char *tag, stm_bdev *b[Q4])
{
    q4_paths(tag);
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 3u);
    ej_close(s, p, a);
    ej_save(b, 3, g_ej.f3);
    g_ej.t2 = q4_root(b[0], 3);

    s = ej_open(b, &p, &a, 4u);                                    /* X */
    ej_close(s, p, a);
    ej_save(b, 4, g_ej.x4);
    STM_ASSERT_EQ(q4_root(b[0], 4), g_ej.t2);
    for (int i = 0; i < Q4; i++) {
        q4_zero_gen(b[i], 4);
        q4_zero_gen(b[i], 3);
    }

    s = ej_open(b, &p, &a, 3u);                                    /* Y */
    ej_save(b, 3, g_ej.c3);
    g_ej.t1 = q4_root(b[0], 3);
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    ej_close(s, p, a);
    ej_save(b, 4, g_ej.r4);
    STM_ASSERT_EQ(q4_root(b[0], 4), g_ej.t1);
    for (int i = 0; i < Q4; i++) {
        q4_zero_gen(b[i], 5);
        q4_zero_gen(b[i], 4);
    }

    s = ej_open(b, &p, &a, 4u);                                    /* Z */
    ej_close(s, p, a);
    ej_save(b, 4, g_ej.z4);
    STM_ASSERT_EQ(q4_root(b[0], 4), g_ej.t1);
    for (int i = 0; i < Q4; i++) q4_zero_gen(b[i], 4);
    STM_ASSERT(g_ej.t1 != 0 && g_ej.t2 != 0 && g_ej.t1 != g_ej.t2);
}

typedef struct {
    stm_status open;
    uint64_t   took;          /* the alloc root the open mounted */
    uint64_t   auth;          /* its auth_gen once open */
    uint64_t   claimed[Q4];   /* each device's gen-5 root (0: none) */
    uint64_t   writes;        /* device writes the open made */
    uint64_t   committed;     /* with commit: the auth_gen after it */
    uint64_t   final_root;    /* and its final's alloc root */
    stm_status reopen;        /* the open after that session */
    uint64_t   reopen_took;   /* the alloc root it mounted */
    uint64_t   reopen_auth;   /* its auth_gen once open */
} ej_result;

/* The open of b after the arrangement, device 1's slot of 3 unreadable
 * for good when `unseen` (its scan refuses: an unknown vote). With
 * `commit`, the session reserves and commits, and the pool is opened
 * again. */
static void ej_open_final(stm_bdev *b[Q4], bool unseen, bool commit,
                          ej_result *r)
{
    memset(r, 0, sizeof *r);
    q4_close(b);
    q4_open(b);
    if (unseen) {
        fault_gen_copies(b[1], 3);
        stm_uberblock u;
        STM_ASSERT(stm_sb_mount_scan_ex(b[1], false, &u, NULL, NULL, NULL)
                   != STM_OK);
        STM_ASSERT_ERR(stm_sb_gen_read(b[1], 3, &u, NULL), STM_EIO);
    }
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    uint64_t w0 = q4_writes(b);
    stm_sync *s = NULL;
    r->open = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    r->writes = q4_writes(b) - w0;
    if (r->open == STM_OK) {
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        r->took = si.alloc_root_paddr;
        r->auth = si.auth_gen;
        if (commit) {
            uint64_t dp = 0;
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            r->committed = si.auth_gen;
            r->final_root = q4_root(b[0], si.auth_gen);
        }
        stm_sync_close(s);
    }
    if (unseen) stm_bdev_inject_read_range_clear(b[1]);
    stm_alloc_close(a);
    stm_pool_close(p);
    for (int i = 0; i < Q4; i++) r->claimed[i] = q4_root(b[i], 5);
    if (commit && r->open == STM_OK) {
        q4_close(b);
        q4_open(b);
        p = q4_pool(b);
        a = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
        s = NULL;
        r->reopen = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        if (r->reopen == STM_OK) {
            stm_sync_info si;
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            r->reopen_took = si.alloc_root_paddr;
            r->reopen_auth = si.auth_gen;
            stm_sync_close(s);
        }
        stm_alloc_close(a);
        stm_pool_close(p);
    }
    q4_close(b);
    q4_unlink();
}

/* Vote 207: at 4, X's claim of f3 (device 0), Y's reservation (device 1)
 * and Z's claim (device 2), the others' one-device writes; at 3 device 0
 * holds f3 and devices 1-3 Y's claim, acknowledged, which freed t2. Every
 * device read: nothing at 4 could have been acknowledged. The pick took
 * the largest group there, device 0's on the tie: X's claim of the freed
 * t2, whose claim would have made t2 the pool's. It mounts the content of
 * 3, the newest gen where one could have been, and claims at 5 naming t1
 * on all four. A reservation's bytes are not a claim's of its tree here
 * (it stamps the session's allocator statistics, and Y allocated), so Y's
 * reservation and Z's claim at 4 are two groups. The session then
 * commits (reservation 6, final 7) on the tree it stepped down to, and
 * the next open mounts that final (review (ej) F5). */
STM_TEST(sync_multi_open_steps_down_past_a_gen_nothing_acknowledged) {
    stm_bdev *b[Q4] = {0};
    ej_build("ejfree", b);
    q4_copy_gen(b[0], 3, false, g_ej.f3[0]);
    q4_copy_gen(b[0], 4, false, g_ej.x4[0]);
    q4_copy_gen(b[1], 4, false, g_ej.r4[1]);
    q4_copy_gen(b[2], 4, false, g_ej.z4[2]);
    ej_result r;
    ej_open_final(b, false, true, &r);
    STM_ASSERT_OK(r.open);
    STM_ASSERT_EQ(r.took, g_ej.t1);
    STM_ASSERT_EQ(r.auth, 5u);
    for (int i = 0; i < Q4; i++) STM_ASSERT_EQ(r.claimed[i], g_ej.t1);
    STM_ASSERT_EQ(r.committed, 7u);
    STM_ASSERT(r.final_root != 0 && r.final_root != g_ej.t1);
    STM_ASSERT_OK(r.reopen);
    STM_ASSERT_EQ(r.reopen_took, r.final_root);
    STM_ASSERT_EQ(r.reopen_auth, 8u);
}

/* Votes 210 and 213: at 3 device 0 holds f3 and devices 1-3 Y's claim,
 * acknowledged, which freed t2; at 4 device 0 holds X's claim of f3 and
 * devices 1 and 2 Y's reservation, which they moved past: a claim at 5 of
 * t1. Every copy of the slots of 4 on devices 1 and 2 is torn (hidden),
 * one slot more than four devices tolerate. The pick takes 4, where the
 * one content it reads is X's claim, possible only by counting both hidden
 * slots: it mounted the freed t2 and claimed it. STM_EIO, nothing written.
 * Controls: device 2's slot alone torn (within the tolerance), X's claim
 * could not have been, nor Y's reservation, and the open mounts t1 from 3;
 * neither torn, the same. */
STM_TEST(sync_multi_open_refuses_where_unreadable_slots_decide_past_the_tolerance) {
    for (int torn = 0; torn < 3; torn++) {
        stm_bdev *b[Q4] = {0};
        ej_build(torn == 0 ? "ejsure" : torn == 1 ? "ejsure1" : "ejunsure", b);
        q4_copy_gen(b[0], 3, false, g_ej.f3[0]);
        q4_copy_gen(b[0], 4, false, g_ej.x4[0]);
        for (int i = 1; i <= 2; i++) {
            q4_copy_gen(b[i], 4, false, g_ej.z4[i]);
            t3_regen(b[i], 4, 5);
            q4_copy_gen(b[i], 4, false, g_ej.r4[i]);
        }
        if (torn >= 1) tear_gen(b[2], 4);
        if (torn == 2) tear_gen(b[1], 4);
        ej_result r;
        ej_open_final(b, false, false, &r);
        stm_test_info("[ejunsure] %d torn: open %d, took %s, %llu writes", torn,
                      (int)r.open, r.took == g_ej.t2 ? "the freed tree" :
                      r.took == g_ej.t1 ? "t1" : "none",
                      (unsigned long long)r.writes);
        if (torn == 2) {
            STM_ASSERT_ERR(r.open, STM_EIO);
            STM_ASSERT_EQ(r.writes, 0u);
        } else {
            STM_ASSERT_OK(r.open);
            STM_ASSERT_EQ(r.took, g_ej.t1);
        }
    }
}

/* Vote 208: device 1's ring does not read (an unknown vote); at 3 device
 * 0 holds f3 and devices 2 and 3 Y's claim, acknowledged with device 1's,
 * which freed t2, but every copy of their slots of 3 is torn (hidden); at
 * 4 device 2 holds Y's reservation. Nothing at 4 could have been
 * acknowledged (one holder and one unknown vote), so the pick takes 3, where
 * the only content it reads is f3, which could have been (one holder, two
 * hidden slots, one unknown vote): it mounted t2. The hidden slots and the
 * unknown vote make a quorum, so the content acknowledged there may be one it
 * cannot read: STM_EIO, nothing written. Control, one variable away: the
 * slots of 3 on devices 2 and 3 not torn, Y's claim has two holders and the
 * unknown vote, and mounts. And with Z's claim at 4 on device 3 as well, the
 * reservation and the claim name one tree and count as one (OPEN-BUGS (ex)):
 * with the unknown vote a quorum may have acknowledged it, the pick leans on
 * that vote, and a writable open refuses until it is read or declared dead. */
STM_TEST(sync_multi_open_refuses_where_unreadable_slots_could_hold_the_acknowledged) {
    for (int leg = 0; leg < 3; leg++) {
        const bool torn = leg == 1;
        stm_bdev *b[Q4] = {0};
        ej_build(torn ? "ejunseen" : leg ? "ejunseenz" : "ejunseenc", b);
        q4_copy_gen(b[0], 3, false, g_ej.f3[0]);
        q4_copy_gen(b[2], 4, false, g_ej.r4[2]);
        if (leg == 2) q4_copy_gen(b[3], 4, false, g_ej.z4[3]);
        if (torn) {
            tear_gen(b[2], 3);
            tear_gen(b[3], 3);
        }
        for (size_t i = 2; i < Q4; i++) {
            stm_uberblock u;
            stm_status gs = stm_sb_gen_read(b[i], 3, &u, NULL);
            if (torn) STM_ASSERT_ERR(gs, STM_EIO);
            else STM_ASSERT_OK(gs);
        }
        ej_result r;
        ej_open_final(b, true, false, &r);
        if (leg != 0) {
            STM_ASSERT_ERR(r.open, torn ? STM_EIO : STM_EROFS);
            STM_ASSERT_EQ(r.writes, 0u);
        } else {
            STM_ASSERT_OK(r.open);
            STM_ASSERT_EQ(r.took, g_ej.t1);
            STM_ASSERT_EQ(r.auth, 4u);
        }
    }
}

/* The alloc root d holds at gen g (0: none). */
static uint64_t gen_root(stm_bdev *d, uint64_t g)
{
    stm_uberblock u;
    if (stm_sb_gen_read(d, g, &u, NULL) != STM_OK) return 0;
    return stm_load_le64(u.ub_alloc_root.bp_paddr);
}

/* Review (ej) F5: the step-down reads no lower than every device's ring
 * still holds. Three devices; one commit, then opens whose claims take
 * the pool to gen 69, every gen naming one tree. Device 2 put back as it
 * was at gen 6 (its slot of 6 as then, 7-68 wiped), device 1 as if it
 * missed 69 (its slot of 69, gen 6's, as at gen 6: its newest is 68), and
 * device 1's gens from 8 to 68 split from device 0's (an alloc root csum
 * flipped): nothing from 8 to 69 could have been acknowledged. Gen 7
 * intact: the open steps down to it and claims at 69. Gen 7 split too:
 * STM_EIO, writing nothing. Reading on, gen 6 would hold devices 1 and
 * 2's uberblocks, possible (2 of 3), while device 0's slot there, a later
 * lap, reads as none. (Review (ej) r2 F1: a torn slot of 69 made device
 * 1's newest read 68 only through OPEN-BUGS (ai)'s wrong-low vote.) */
STM_TEST(sync_multi_open_steps_down_no_lower_than_the_ring_holds) {
    static uint8_t gen6[STM_UB_COPIES][STM_UB_SIZE];
    static uint8_t gen6b[STM_UB_COPIES][STM_UB_SIZE];
    for (int leg = 0; leg < 2; leg++) {
        uint64_t from = leg ? 7u : 8u;
        make_paths(leg ? "ejlow" : "ejlowc");
        stm_bdev *bds[NDEV] = {0};
        open_bdevs(bds);
        stm_pool *pool = make_multi_pool(bds);
        stm_alloc *a = NULL;
        STM_ASSERT_OK(stm_alloc_create(bds[0], POOL_UUID,
                                       (uint64_t[]){ DEV_UUID_LO[0], DEV_UUID_HI },
                                       TEST_BOOTSTRAP_BYTES, &a));
        stm_sync *s = NULL;
        STM_ASSERT_OK(stm_sync_create(pool, a, make_wk(), NULL, 0, &s));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 1 */
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        stm_sync_close(s);
        stm_alloc_close(a);
        stm_pool_close(pool);
        close_bdevs(bds);
        while (si.auth_gen < 69u) {                                /* +1 */
            open_bdevs(bds);
            pool = make_multi_pool(bds);
            a = NULL;
            STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a));
            s = NULL;
            STM_ASSERT_OK(stm_sync_open(pool, a, make_wk(), NULL, NULL, &s));
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            stm_sync_close(s);
            stm_alloc_close(a);
            stm_pool_close(pool);
            if (si.auth_gen == 6u) {
                q4_copy_gen(bds[2], 6, true, gen6);
                q4_copy_gen(bds[1], 6, true, gen6b);
            }
            close_bdevs(bds);
        }
        STM_ASSERT_EQ(si.auth_gen, 69u);
        open_bdevs(bds);
        uint64_t tree = gen_root(bds[0], 7);
        STM_ASSERT(tree != 0);
        STM_ASSERT_EQ(gen_root(bds[0], 69), tree);
        q4_copy_gen(bds[2], 6, false, gen6);
        for (uint64_t g = 7; g <= 68u; g++) q4_zero_gen(bds[2], g);
        STM_ASSERT_EQ(gen_root(bds[2], 6), tree);
        q4_copy_gen(bds[1], 6, false, gen6b);
        STM_ASSERT_EQ(gen_root(bds[1], 6), tree);
        {
            stm_uberblock nub;
            STM_ASSERT_OK(stm_sb_mount_scan_ex(bds[1], false, &nub, NULL,
                                               NULL, NULL));
            STM_ASSERT_EQ(stm_load_le64(nub.ub_gen), 68u);
            STM_ASSERT_ERR(stm_sb_gen_read(bds[1], 69, &nub, NULL),
                           STM_ENOENT);
        }
        for (uint64_t g = from; g <= 68u; g++) {
            stm_uberblock ub;
            STM_ASSERT_OK(stm_sb_gen_read(bds[1], g, &ub, NULL));
            ub.ub_alloc_root.bp_csum[0] ^= 0x01u;
            STM_ASSERT_OK(stm_sb_ub_write_copies(
                bds[1], stm_sb_ring_slot_for_gen(g), &ub));
        }
        close_bdevs(bds);

        open_bdevs(bds);
        pool = make_multi_pool(bds);
        a = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a));
        uint64_t w0 = 0, w1 = 0;
        for (size_t i = 0; i < NDEV; i++) w0 += total_writes1(bds[i]);
        s = NULL;
        stm_status st = stm_sync_open(pool, a, make_wk(), NULL, NULL, &s);
        for (size_t i = 0; i < NDEV; i++) w1 += total_writes1(bds[i]);
        if (leg) {
            STM_ASSERT_ERR(st, STM_EIO);
            STM_ASSERT_EQ(w1 - w0, 0u);
        } else {
            STM_ASSERT_OK(st);
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            STM_ASSERT_EQ(si.alloc_root_paddr, tree);
            STM_ASSERT_EQ(si.auth_gen, 69u);
            stm_sync_close(s);
        }
        stm_alloc_close(a);
        stm_pool_close(pool);
        close_bdevs(bds);
        unlink_paths();
    }
}

/* Four devices (quorum 3) acknowledge gen 3; then a commit whose
 * reservation at 4 reaches all four and whose final at 5 reaches device 0
 * alone (STM_EQUORUM). Its retry writes that reservation's bytes again,
 * with the four-device roster's quorum. RW_REMOVE: stm_sync_remove_device
 * of device 3 refuses STM_EBUSY until the retry is acknowledged, then
 * removes it; the retry's final misses device 2, so a quorum of the
 * four-device roster holds it (removed first, device 2's own roster's
 * open mounted the reservation at 4 under the acknowledged 5 and claimed
 * over it). RW_FINISH: the same for stm_sync_finish_evacuation (the
 * evacuation's start, state bytes only, is not refused). RW_POOL: the
 * pool primitive removes device 3 in between anyway, and the retry writes
 * nothing, wedges and answers STM_EWEDGED, and the sync's remove and
 * finish then answer the wedge; `pending` false is the control, the same
 * removal after the retry, and the next commit rebuilds. With `add`, a
 * fifth device is added first and devices 3 and 2 are removed: the retry
 * wedges too (review round 5 F1: the wedge waited on an equal count, the
 * retry rebuilt for the larger one, and with device 1 missing the rebuilt
 * reservation the stashed roster held its reservation at 4 on three of
 * four, an open from device 2's roster mounting 4 under the acknowledged
 * 5); the control commits after the retry, and after each of those
 * changes, one device per roster change (vote 164). */
enum { RW_REMOVE, RW_FINISH, RW_POOL };
static char g_q4_fifth[256];
static void rw_leg(const char *tag, int mode, bool pending, bool add)
{
    q4_paths(tag);
    stm_bdev *b[Q4] = {0};
    stm_bdev *b4 = NULL;
    stm_alloc *a4 = NULL;
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(rq_commit_failing(s, b, 0xEu), STM_EQUORUM);
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 3u);
    STM_ASSERT_EQ(si.current_gen, 5u);
    for (int i = 0; i < Q4; i++) STM_ASSERT(q4_root(b[i], 4) != 0);

    if (mode == RW_POOL) {
        if (!pending) STM_ASSERT_OK(stm_sync_commit(s));          /* 4, 5 */
        if (add) {
            snprintf(g_q4_fifth, sizeof g_q4_fifth,
                     "%s/stm_v2_sync_multi_q4_%s_%d_4.bin", stm_test_dir(), tag, (int)getpid());
            unlink(g_q4_fifth);
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            STM_ASSERT_OK(stm_bdev_open(g_q4_fifth, &bo, &b4));
            STM_ASSERT_OK(stm_bdev_resize(b4, TEST_DEVICE_BYTES));
            uint64_t du4[2] = { 5, DEV_UUID_HI };
            STM_ASSERT_OK(stm_alloc_create(b4, POOL_UUID, du4,
                                           TEST_BOOTSTRAP_BYTES, &a4));
            STM_ASSERT_OK(stm_alloc_set_device_id(a4, 4));
            stm_pool_device ad = {
                .uuid = { 5, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
                .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
                .state = STM_DEV_STATE_ONLINE, .bdev = b4,
            };
            STM_ASSERT_OK(stm_pool_add_device(p, &ad));
            STM_ASSERT_OK(stm_sync_attach_alloc(s, 4, a4));
            if (!pending) STM_ASSERT_OK(stm_sync_commit(s));      /* 6, 7 */
        }
        STM_ASSERT_OK(stm_pool_remove_device(p, 3, 1));
        if (add && !pending) STM_ASSERT_OK(stm_sync_commit(s));   /* 8, 9 */
        if (add) STM_ASSERT_OK(stm_pool_remove_device(p, 2, 1));
        uint64_t w0 = q4_writes(b) + (b4 ? total_writes1(b4) : 0);
        stm_status cs = stm_sync_commit(s);
        uint64_t w = q4_writes(b) + (b4 ? total_writes1(b4) : 0) - w0;
        stm_test_info("[%s] commit after the pool's removal: %d, %llu writes",
                      tag, (int)cs, (unsigned long long)w);
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        if (pending) {
            STM_ASSERT_ERR(cs, STM_EWEDGED);
            STM_ASSERT_EQ(w, 0u);
            STM_ASSERT_ERR(stm_sync_commit(s), STM_EWEDGED);
            STM_ASSERT_ERR(stm_sync_remove_device(s, 1, 1), STM_EWEDGED);
            STM_ASSERT_ERR(stm_sync_finish_evacuation(s, 1), STM_EWEDGED);
            STM_ASSERT_EQ(si.auth_gen, 3u);
        } else {
            STM_ASSERT_OK(cs);                         /* 6, 7 (add: 10, 11) */
            STM_ASSERT_EQ(si.auth_gen, add ? 11u : 7u);
        }
        drop_sync(&s);
        drop_alloc(&a);
        if (a4) stm_alloc_close(a4);
        drop_pool(&p);
        q4_close(b);
        if (b4) stm_bdev_close(b4);
        if (add) unlink(g_q4_fifth);
        q4_unlink();
        return;
    }

    if (mode == RW_FINISH) {
        STM_ASSERT_OK(stm_pool_begin_evacuation(p, 3, 1));
        STM_ASSERT_ERR(stm_sync_finish_evacuation(s, 3), STM_EBUSY);
        STM_ASSERT_EQ(stm_pool_device_info(p, 3)->state,
                      STM_DEV_STATE_EVACUATING);
    } else {
        STM_ASSERT_ERR(stm_sync_remove_device(s, 3, 1), STM_EBUSY);
        STM_ASSERT_EQ(stm_pool_device_info(p, 3)->state, STM_DEV_STATE_ONLINE);
    }
    STM_ASSERT_OK(rq_commit_failing(s, b, 0x4u));                  /* 4, 5 */
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 5u);
    const uint64_t root5 = q4_root(b[0], 5);
    STM_ASSERT(root5 != 0);
    STM_ASSERT(root5 != q4_root(b[0], 4));
    STM_ASSERT_EQ(q4_root(b[2], 5), 0u);
    STM_ASSERT(!stm_sync_slot_left(s, 3));
    if (mode == RW_FINISH) STM_ASSERT_OK(stm_sync_finish_evacuation(s, 3));
    else                   STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
    STM_ASSERT_EQ(stm_pool_device_info(p, 3)->state, STM_DEV_STATE_REMOVED);
    STM_ASSERT(stm_sync_slot_left(s, 3));
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    q4_close(b);

    /* The removal was never committed. The scan answers the roster the
     * retry's final carries at 5 (device 3 EVACUATING after RW_FINISH),
     * and the pool opens from it at 5. Device 2's newest is the
     * reservation at 4: an open from its roster (four devices ONLINE)
     * mounts the acknowledged 5 (RW_REMOVE), or refuses STM_ECORRUPT,
     * writing nothing, when 5 carries the evacuation's start. */
    q4_open(b);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, Q4, NULL, &po, &auth));
    STM_ASSERT_EQ(auth, 5u);
    STM_ASSERT_EQ(po.device_count, 4u);
    for (int i = 0; i < Q4; i++) {
        STM_ASSERT_EQ(po.devices[i].state,
                      mode == RW_FINISH && i == 3 ? STM_DEV_STATE_EVACUATING
                                                  : STM_DEV_STATE_ONLINE);
        po.devices[i].bdev = b[i];
    }
    for (int from2 = 0; from2 < 2; from2++) {
        p = NULL;
        if (from2) p = q4_pool(b);
        else       STM_ASSERT_OK(stm_pool_open(&po, &p));
        a = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
        s = NULL;
        uint64_t w0 = q4_writes(b);
        stm_status os = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        stm_test_info("[%s] open from %s roster: %d", tag,
                      from2 ? "device 2's" : "the scan's", (int)os);
        if (from2 && mode == RW_FINISH) {
            STM_ASSERT_ERR(os, STM_ECORRUPT);
            STM_ASSERT_EQ(q4_writes(b) - w0, 0u);
        } else {
            STM_ASSERT_OK(os);
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            STM_ASSERT_EQ(si.alloc_root_paddr, root5);
            drop_sync(&s);
        }
        drop_alloc(&a);
        stm_pool_close(p);
    }
    q4_close(b);
    q4_unlink();
}

/* Round 5 F2: device 2 failed, a commit (its roster carries device 2
 * FAULTED, so not clean) whose final fails on devices 1 and 3, device 2
 * rejoined: the roster is again the last acknowledged final's and nothing
 * else changed. The commit still writes the retry (it answered STM_OK
 * writing nothing, the failed attempt's reservation the newest on disk,
 * and the removal guard held for good); the removal then proceeds, and the
 * pool opens at 5 from the all-ONLINE roster. */
static void rw_rejoin_leg(const char *tag)
{
    q4_paths(tag);
    stm_bdev *b[Q4] = {0};
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_pool_fail_device(p, 2));
    STM_ASSERT_ERR(rq_commit_failing(s, b, 0xAu), STM_EQUORUM);
    STM_ASSERT_OK(stm_pool_rejoin_device(p, 2));
    uint64_t w0 = q4_writes(b);
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    uint64_t w = q4_writes(b) - w0;
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    stm_test_info("[%s] commit after the rejoin: auth %llu, %llu writes", tag,
                  (unsigned long long)si.auth_gen, (unsigned long long)w);
    STM_ASSERT_EQ(si.auth_gen, 5u);
    STM_ASSERT(w > 0);
    STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
    drop_sync(&s);
    drop_alloc(&a);
    stm_pool_close(p);
    q4_close(b);

    q4_open(b);
    p = q4_pool(b);
    a = NULL;
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    s = NULL;
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.alloc_root_paddr, q4_root(b[0], 5));
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    q4_close(b);
    q4_unlink();
}

/* Round 6 F1: stm_sync_replace_device_online's add waits for a failed
 * commit's retry too, refusing STM_EBUSY and adding nothing; after the
 * retry the same replace of device 3 by a fifth device completes. */
static void rw_replace_leg(const char *tag)
{
    q4_paths(tag);
    stm_bdev *b[Q4] = {0};
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(rq_commit_failing(s, b, 0xEu), STM_EQUORUM);
    snprintf(g_q4_fifth, sizeof g_q4_fifth,
             "%s/stm_v2_sync_multi_q4_%s_%d_4.bin", stm_test_dir(), tag, (int)getpid());
    unlink(g_q4_fifth);
    stm_bdev *b4 = NULL;
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(g_q4_fifth, &bo, &b4));
    STM_ASSERT_OK(stm_bdev_resize(b4, TEST_DEVICE_BYTES));
    uint64_t du4[2] = { 5, DEV_UUID_HI };
    stm_alloc *a4 = NULL;
    STM_ASSERT_OK(stm_alloc_create(b4, POOL_UUID, du4, TEST_BOOTSTRAP_BYTES,
                                   &a4));
    stm_pool_device nd = {
        .uuid = { 5, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
        .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
        .state = STM_DEV_STATE_ONLINE, .bdev = b4,
    };
    uint16_t nid = 0;
    STM_ASSERT_ERR(stm_sync_replace_device_online(s, 3, &nd, a4, 1, &nid),
                   STM_EBUSY);
    STM_ASSERT_EQ(stm_pool_device_count(p), 4u);
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 4, 5 */
    stm_status rs = stm_sync_replace_device_online(s, 3, &nd, a4, 1, &nid);
    stm_test_info("[%s] replace after the retry: %d, new slot %u", tag,
                  (int)rs, (unsigned)nid);
    STM_ASSERT_OK(rs);
    STM_ASSERT_EQ(nid, 4u);
    STM_ASSERT_EQ(stm_pool_device_info(p, 3)->state, STM_DEV_STATE_REMOVED);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_alloc_close(a4);
    stm_pool_close(p);
    q4_close(b);
    stm_bdev_close(b4);
    unlink(g_q4_fifth);
    q4_unlink();
}

/* Round 7 F1: a fresh pool's first commit, its final at 1 failing on
 * devices 1 to 3 (STM_EQUORUM), waits for its retry as a reservation's
 * does: stm_sync_remove_device refuses STM_EBUSY; after an add through
 * the pool (`add`) the retry writes nothing and wedges (without the
 * stash it was acknowledged under the five-device roster while an open
 * from the four-device one took the first attempt's final at 1 and
 * claimed over it). Control: no add, the retry is acknowledged at 1 and
 * the removal proceeds. */
static void rw_fresh_leg(const char *tag, bool add)
{
    q4_paths(tag);
    stm_bdev *b[Q4] = {0};
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_ERR(rq_commit_failing(s, b, 0xEu), STM_EQUORUM);
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 0u);
    STM_ASSERT(q4_root(b[0], 1) != 0);
    STM_ASSERT_ERR(stm_sync_remove_device(s, 3, 1), STM_EBUSY);
    stm_bdev *b4 = NULL;
    if (add) {
        snprintf(g_q4_fifth, sizeof g_q4_fifth,
                 "%s/stm_v2_sync_multi_q4_%s_%d_4.bin", stm_test_dir(), tag, (int)getpid());
        unlink(g_q4_fifth);
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_q4_fifth, &bo, &b4));
        STM_ASSERT_OK(stm_bdev_resize(b4, TEST_DEVICE_BYTES));
        stm_pool_device ad = {
            .uuid = { 5, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
            .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
            .state = STM_DEV_STATE_ONLINE, .bdev = b4,
        };
        STM_ASSERT_OK(stm_pool_add_device(p, &ad));
    }
    uint64_t w0 = q4_writes(b) + (b4 ? total_writes1(b4) : 0);
    stm_status cs = stm_sync_commit(s);
    uint64_t w = q4_writes(b) + (b4 ? total_writes1(b4) : 0) - w0;
    stm_test_info("[%s] first commit's retry: %d, %llu writes", tag, (int)cs,
                  (unsigned long long)w);
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    if (add) {
        STM_ASSERT_ERR(cs, STM_EWEDGED);
        STM_ASSERT_EQ(w, 0u);
        STM_ASSERT_EQ(si.auth_gen, 0u);
    } else {
        STM_ASSERT_OK(cs);
        STM_ASSERT_EQ(si.auth_gen, 1u);
        STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
    }
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    q4_close(b);
    if (b4) stm_bdev_close(b4);
    if (add) unlink(g_q4_fifth);
    q4_unlink();
}

STM_TEST(sync_multi_removal_waits_for_a_failed_commits_retry) {
    rw_leg("rwrm", RW_REMOVE, true, false);
    rw_leg("rwfe", RW_FINISH, true, false);
    rw_leg("rwpool", RW_POOL, true, false);
    rw_leg("rwpoolc", RW_POOL, false, false);
    rw_leg("rwadd", RW_POOL, true, true);
    rw_leg("rwaddc", RW_POOL, false, true);
    rw_rejoin_leg("rwrj");
    rw_replace_leg("rwrp");
    rw_fresh_leg("rwfr", true);
    rw_fresh_leg("rwfrc", false);
}

typedef struct { uint64_t v[16]; size_t n; } lists_nodes;

static int lists_node_cb(uint64_t paddr, void *ctx)
{
    lists_nodes *l = ctx;
    STM_ASSERT_TRUE(l->n < 16u && stm_paddr_device(paddr) == 0u);
    l->v[l->n++] = stm_paddr_offset(paddr) * 4096u;
    return 0;
}

/* The commit after leaves of the lists were found damaged, taken by device 0 or by the
 * others alone, and the one after that. With a change of the roster in it device 0 takes
 * it or nobody does: it writes a node there. */
static void lists_proof_leg(bool change, bool refuses)
{
    q4_paths("lists_proof");
    stm_bdev *b[Q4] = {0};
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_snapshot_index *idx = stm_sync_snapshot_index(s);
    uint64_t snap = 0, since = 9u, entries = 0;
    bool go = false;
    const uint64_t at = stm_sync_current_gen(s);
    STM_ASSERT_OK(stm_snapshot_create(idx, 1u, "s", 0, 0, NULL, at, &snap));
    for (uint64_t k = 0; k < 1000u; k++)
        STM_ASSERT_OK(stm_snapshot_index_overwrite_block(idx, 1u, 5000u + k, at - 1u, at,
                                                         &go));
    STM_ASSERT_OK(stm_sync_commit(s));
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);

    p = q4_pool(b);
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    STM_ASSERT_OK(stm_sync_commit(s));          /* a session's first always writes */
    idx = stm_sync_snapshot_index(s);
    stm_dead_tree *t = stm_snapshot_dead_tree_for_test(idx);
    lists_nodes l = { .n = 0 };                 /* the root, and its leaves */
    STM_ASSERT_OK(stm_dead_tree_walk_nodes(t, lists_node_cb, &l));
    STM_ASSERT_TRUE(l.n >= 3u);
    for (size_t i = 1; i < l.n; i++)
        stm_bdev_inject_read_range(b[0], l.v[i], l.v[i] + 1u, -1, STM_EIO);
    (void)stm_snapshot_rollback_measure(idx, snap, &entries);
    STM_ASSERT_EQ(stm_btree_engine_left_out(t->eng, &since), 0u);
    const uint64_t found = since;
    STM_ASSERT_TRUE(found != 0u && found < l.n);

    stm_bdev *b4 = NULL;
    stm_alloc *a4 = NULL;
    if (change) {
        snprintf(g_q4_fifth, sizeof g_q4_fifth, "%s/stm_v2_sync_multi_lists_proof_%d_4.bin",
                 stm_test_dir(), (int)getpid());
        unlink(g_q4_fifth);
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_q4_fifth, &bo, &b4));
        STM_ASSERT_OK(stm_bdev_resize(b4, TEST_DEVICE_BYTES));
        uint64_t du4[2] = { 5, DEV_UUID_HI };
        STM_ASSERT_OK(stm_alloc_create(b4, POOL_UUID, du4, TEST_BOOTSTRAP_BYTES, &a4));
        STM_ASSERT_OK(stm_alloc_set_device_id(a4, 4));
        const stm_pool_device ad = {
            .uuid = { 5, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
            .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
            .state = STM_DEV_STATE_ONLINE, .bdev = b4,
        };
        STM_ASSERT_OK(stm_pool_add_device(p, &ad));
        STM_ASSERT_OK(stm_sync_attach_alloc(s, 4, a4));
    }
    stm_bdev_inject_writes_read_only(b[0], refuses);
    for (int n = 0; n < 2; n++) {
        const uint64_t gen = stm_sync_current_gen(s);
        STM_ASSERT_OK(stm_sync_commit(s));
        /* The second of two that device 0 took has nothing to write, nor to prove. */
        STM_ASSERT_EQ(stm_sync_current_gen(s) > gen, n == 0 || refuses);
        const bool proven = n != 0 || !refuses;
        STM_ASSERT_EQ(stm_btree_engine_left_out(t->eng, &since), proven ? found : 0u);
        STM_ASSERT_EQ(since, proven ? 0u : found);
        stm_bdev_inject_writes_read_only(b[0], false);
    }
    stm_bdev_inject_read_range_clear(b[0]);
    drop_sync(&s);
    drop_alloc(&a);
    if (a4) stm_alloc_close(a4);
    drop_pool(&p);
    q4_close(b);
    if (b4) stm_bdev_close(b4);
    if (change) unlink(g_q4_fifth);
    q4_unlink();
}

/* The lists lie on device 0. A commit that a quorum of the other devices acknowledged
 * says nothing of it, also where its flush answers without the medium: what was found
 * damaged there stays until a commit it took itself. */
STM_TEST(sync_multi_a_commit_device_0_did_not_take_proves_nothing_of_the_lists) {
    lists_proof_leg(false, false);
    lists_proof_leg(false, true);
    lists_proof_leg(true, false);
}

/* Device d's newest uberblock: its gen, its slot count and its live count. */
static void q4_newest(stm_bdev *d, uint64_t *gen, uint16_t *count, size_t *live)
{
    stm_uberblock ub;
    uint32_t lbl = 0, slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, &lbl, &slot));
    *gen = stm_load_le64(ub.ub_gen);
    *count = stm_load_le16(ub.ub_device_count);
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    memset(dev, 0, sizeof dev);
    STM_ASSERT_OK(stm_pool_roster_decode(ub.ub_roster, *count, dev));
    *live = 0;
    for (uint16_t i = 0; i < *count; i++)
        if (dev[i].state != STM_DEV_STATE_REMOVED) (*live)++;
}

/* Round 4 F2, vote 164, vote 166: a remove's final read without one
 * device. Four devices acknowledge gen 3 (R4); stm_sync_remove_device
 * takes device 3 out: the reservation at 4 carries R4 to all four, the
 * final at 5 carries R3 (slot 3 REMOVED) to devices 0, 1, 2, then to
 * device 3 once two of them hold it, acknowledged by three of R4 and two
 * of R3. P_ACKED: device 2 misses the final, which is acknowledged at 5
 * (devices 0, 1 and the leaver). P_POISON: devices 2 and 3 miss the
 * final, which devices 0 and 1 hold, not acknowledged (R4 needs three).
 * With every device the scan answers R3 at 5 in both, and without device
 * 1 too: R3's pick takes the final at 5, the newest gen at which a
 * content could have been acknowledged (device 0 holds it, device 1 is
 * unknown), where vote 153's rule refused while device 1 could raise the
 * gen; in P_ACKED, R4's pick takes it too (device 0 and the leaver hold
 * it). Then R3's pick refused, and in P_ACKED so did R4's: nothing
 * answered, STM_EIO (passing R3 over answered R4 at 4 under the
 * acknowledged 5); in P_POISON R4's pick took 4 and the poison (roster.tla
 * "acknamed") refused it. P_ONE: the final on device 0 alone; every
 * device handed in, R3's pick takes R4's reservation at 4, refusing
 * nothing, and the scan answers R4 at 4. */
enum { P_ACKED, P_POISON, P_ONE };
static void poison_leg(int mode)
{
    static const char *const tag[] = { "s_packed", "s_poison", "s_pone" };
    static const unsigned fail[] = { 0x4u, 0xCu, 0xEu };
    q4_paths(tag[mode]);
    stm_bdev *b[Q4] = {0};
    q4_open(b);
    stm_pool *p = q4_pool(b);
    stm_alloc *a = NULL;
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    stm_status cs = commit_failing_on(s, b, Q4, 5, fail[mode]);    /* 4, 5 */
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    stm_test_info("[%s] the remove's commit: %d, auth %llu", tag[mode],
                  (int)cs, (unsigned long long)si.auth_gen);
    STM_ASSERT_EQ(si.auth_gen, mode == P_ACKED ? 5u : 3u);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    static const uint64_t want_gen[3][Q4] = {
        { 5, 5, 4, 5 }, { 5, 5, 4, 4 }, { 5, 4, 4, 4 },
    };
    for (int i = 0; i < Q4; i++) {
        uint64_t g = 0; uint16_t c = 0; size_t live = 0;
        q4_newest(b[i], &g, &c, &live);
        STM_ASSERT_EQ(g, want_gen[mode][i]);
        STM_ASSERT_EQ(c, 4u);
        STM_ASSERT_EQ(live, g == 5 ? 3u : 4u);
    }

    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st;
    if (mode != P_ONE) {
        stm_bdev *h023[3] = { b[0], b[2], b[3] };
        st = stm_sync_scan_roster(h023, 3, NULL, &po, &auth);
        stm_test_info("[%s] device 1 not handed in: scan %d, auth %llu",
                      tag[mode], (int)st, (unsigned long long)auth);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth, 5u);
        STM_ASSERT_EQ(po.device_count, 4u);
        STM_ASSERT_EQ((int)po.devices[3].state, (int)STM_DEV_STATE_REMOVED);
        STM_ASSERT(po.devices[1].bdev == NULL);
    }
    st = stm_sync_scan_roster(b, Q4, NULL, &po, &auth);
    stm_test_info("[%s] every device: scan %d, auth %llu", tag[mode], (int)st,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(po.device_count, 4u);
    STM_ASSERT_EQ(auth, mode == P_ONE ? 4u : 5u);
    STM_ASSERT_EQ((int)po.devices[3].state,
                  (int)(mode == P_ONE ? STM_DEV_STATE_ONLINE
                                      : STM_DEV_STATE_REMOVED));
    q4_close(b);
    q4_unlink();
}

STM_TEST(sync_multi_scan_roster_reads_a_remove_without_a_device) {
    poison_leg(P_ACKED);
    poison_leg(P_POISON);
    poison_leg(P_ONE);
}

/* Vote 166 (roster.tla OwnRoster): a content could have been acknowledged
 * only by a quorum of the roster it carries. Four devices; device 3 is
 * removed (acknowledged at 5), leaving R3 (slots 0-2 live, quorum 2). The
 * remove of device 2 then writes its reservation at 6 (R3) to devices 0-2
 * and its final at 7 (R2: slots 0, 1 live) to device 0 alone. Handed
 * devices 0 and 1, device 2 missing: counted in R3, the final could have
 * been acknowledged (device 0 and the missing vote), so R3's pick took it
 * and refused (it carries R2), and R2's pick took the reservation (R3):
 * nothing answered. In R2 the final has one holder of two and no unknown
 * vote, so R3's pick takes the reservation at 6. Control, one variable
 * away: device 2 handed in, the same answer. */
STM_TEST(sync_multi_scan_roster_counts_a_content_in_its_own_roster) {
    for (int miss = 0; miss < 2; miss++) {
        q4_paths(miss ? "s_own1" : "s_own0");
        stm_bdev *b[Q4] = {0};
        q4_open(b);
        stm_pool *p = q4_pool(b);
        stm_alloc *a = NULL;
        uint64_t du[2] = { 1, DEV_UUID_HI };
        STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du,
                                       TEST_BOOTSTRAP_BYTES, &a));
        stm_sync *s = NULL;
        STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 4, 5 */
        STM_ASSERT_OK(stm_sync_remove_device(s, 2, 1));
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        stm_status cs = commit_failing_on(s, b, Q4, 7, 0x6u);      /* 6, 7 */
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        stm_test_info("[own%d] the remove's commit: %d, auth %llu", miss,
                      (int)cs, (unsigned long long)si.auth_gen);
        STM_ASSERT(cs != STM_OK);
        STM_ASSERT_EQ(si.auth_gen, 5u);
        stm_sync_close(s);
        stm_alloc_close(a);
        stm_pool_close(p);
        static const uint64_t want_gen[Q4] = { 7, 6, 6, 5 };
        static const size_t want_live[Q4] = { 2, 3, 3, 3 };
        for (int i = 0; i < Q4; i++) {
            uint64_t g = 0; uint16_t c = 0; size_t live = 0;
            q4_newest(b[i], &g, &c, &live);
            STM_ASSERT_EQ(g, want_gen[i]);
            STM_ASSERT_EQ(c, 4u);
            STM_ASSERT_EQ(live, want_live[i]);
        }
        stm_bdev *h[3] = { b[0], b[1], b[2] };
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status st = stm_sync_scan_roster(h, miss ? 2u : 3u, NULL, &po,
                                             &auth);
        stm_test_info("[own%d] scan %d, auth %llu", miss, (int)st,
                      (unsigned long long)auth);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth, 6u);
        STM_ASSERT_EQ(po.device_count, 4u);
        STM_ASSERT_EQ((int)po.devices[2].state,
                      (int)(miss ? STM_DEV_STATE_FAULTED
                                 : STM_DEV_STATE_ONLINE));
        STM_ASSERT_EQ((int)po.devices[3].state, (int)STM_DEV_STATE_REMOVED);
        STM_ASSERT(miss ? po.devices[2].bdev == NULL
                        : po.devices[2].bdev == b[2]);
        q4_close(b);
        q4_unlink();
    }
}

/* OPEN-BUGS (t): device 2 failed (gens 2 and 3 on devices 0 and 1),
 * rejoined, and gens 4 and 5 were acknowledged by devices 1 and 2 while
 * device 0 missed them, so device 0's roster still shows device 2 FAULTED.
 * With device 2 gone, an open from that roster counts it an unknown vote
 * that may hold gen 5: its pick takes gen 5 (vote 166), leaning on that
 * vote, and the writable open refuses STM_EROFS (vote 153 refused
 * STM_EIO), writing nothing; counting it nothing, it mounted gen 3, past
 * the acknowledged gen 5, and claimed over device 1's gen 4. With device 2 there it is read: gen 5 is the quorum's
 * and its roster is not the one presented, STM_ECORRUPT. From device 1's
 * roster with every device there, gen 5 mounts. */
STM_TEST(sync_multi_open_counts_a_gone_device_an_unknown_vote) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "t_unk", bds, as, &pool, &s);
    STM_ASSERT_OK(stm_pool_fail_device(pool, 2));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_pool_rejoin_device(pool, 2));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen, 5u);
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    uint8_t zeros[STM_UB_SIZE];
    memset(zeros, 0, sizeof zeros);
    for (uint64_t g = 4; g <= 5; g++)
        for (uint32_t li = 0; li < STM_UB_COPIES; li++)
            STM_ASSERT_OK(stm_bdev_write(bds[0], gen_copy_off(g, li), zeros,
                                         sizeof zeros));
    stm_uberblock before4;
    STM_ASSERT_OK(stm_sb_label_read(bds[1], 0u, 4u, &before4));
    STM_ASSERT_EQ(stm_load_le64(before4.ub_gen), 4u);
    close_bdevs(bds);

    stm_bdev *rb[NDEV] = {0};
    stm_alloc *ra[NDEV] = {0};
    stm_pool *rp = NULL; stm_sync *rs = NULL;
    stm_status st = reopen_ex(false, 0, 0, 1u << 2, 0, rb, ra, &rp, &rs);
    if (st == STM_OK && rs) {
        stm_sync_info ri;
        STM_ASSERT_OK(stm_sync_info_get(rs, &ri));
        fprintf(stderr, "  gone: mounted gen %llu\n",
                (unsigned long long)ri.mount_max_durable_gen);
    }
    STM_ASSERT_ERR(st, STM_EROFS);
    close_reopened(rb, ra, rp, rs);
    {
        stm_bdev *b1 = NULL;
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_paths[1], &bo, &b1));
        stm_uberblock after4;
        STM_ASSERT_OK(stm_sb_label_read(b1, 0u, 4u, &after4));
        STM_ASSERT_EQ(memcmp(&after4, &before4, sizeof after4), 0);
        stm_bdev_close(b1);
    }

    STM_ASSERT_ERR(reopen_ex(false, 0, 0, 0, 0, rb, ra, &rp, &rs), STM_ECORRUPT);
    close_reopened(rb, ra, rp, rs);

    STM_ASSERT_OK(reopen_ex(false, 0, 1, 0, 0, rb, ra, &rp, &rs));
    if (rs) {
        stm_sync_info ri;
        STM_ASSERT_OK(stm_sync_info_get(rs, &ri));
        STM_ASSERT_EQ(ri.mount_max_durable_gen, 5u);
    }
    close_reopened(rb, ra, rp, rs);
    unlink_paths();
}

/* OPEN-BUGS (t): a pool whose FAULTED device is gone opens without it
 * read-only, reads a block mirrored before and refuses a commit
 * (STM_EROFS); before, stm_pool_open refused the slot and nothing opened
 * the pool. Read-write it refuses STM_EROFS, writing nothing (the
 * read-only open after mounts the same gen): the write paths still take
 * every live slot to have an allocator (OPEN-BUGS (ao)). The gone slot
 * cannot rejoin, start an evacuation or take an allocator (STM_ENODEV). A
 * device there whose allocator was not attached holds a tree the pool
 * records, and is not removed (STM_EBUSY), nor called drained by an
 * evacuation step; attached, its tree empty, it is removed (the control). */
STM_TEST(sync_multi_degraded_pool_opens_without_a_gone_device) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "t_gone", bds, as, &pool, &s);
    STM_ASSERT_OK(stm_pool_fail_device(pool, 2));
    uint64_t paddrs[2] = { 0 };
    uint8_t payload[STM_UB_SIZE];
    for (size_t i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)(i * 5u + 3u);
    stm_blake3_hash want;
    stm_blake3(payload, sizeof payload, &want);
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u, payload, sizeof payload, NULL));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info before;
    STM_ASSERT_OK(stm_sync_info_get(s, &before));
    teardown_mirror_pool_keep(bds, as, pool, s);

    for (int ro = 0; ro <= 1; ro++) {
        stm_bdev *rb[NDEV] = {0};
        stm_alloc *ra[NDEV] = {0};
        stm_pool *rp = NULL; stm_sync *rs = NULL;
        stm_status st = reopen_ex(ro != 0, 0, 0, 1u << 2, 0, rb, ra, &rp, &rs);
        if (!ro) {
            STM_ASSERT_ERR(st, STM_EROFS);
            close_reopened(rb, ra, rp, rs);
            continue;
        }
        STM_ASSERT_OK(st);
        if (rs) {
            stm_sync_info ri;
            STM_ASSERT_OK(stm_sync_info_get(rs, &ri));
            STM_ASSERT_EQ(ri.mount_max_durable_gen, before.auth_gen);
            STM_ASSERT_TRUE(ri.read_only);
            uint8_t back[STM_UB_SIZE];
            memset(back, 0, sizeof back);
            STM_ASSERT_OK(stm_sync_mirror_read(rs, paddrs, 2u, back, sizeof back,
                                               want.bytes));
            STM_ASSERT_EQ(memcmp(back, payload, sizeof back), 0);
            STM_ASSERT_ERR(stm_sync_commit(rs), STM_EROFS);
            STM_ASSERT_ERR(stm_pool_rejoin_device(rp, 2), STM_ENODEV);
            STM_ASSERT_ERR(stm_pool_begin_evacuation(rp, 2, 1), STM_ENODEV);
            /* An allocator that says it is device 2's, on another device. */
            char xpath[300];
            snprintf(xpath, sizeof xpath, "%s.x", g_paths[2]);
            unlink(xpath);
            stm_bdev *xb = NULL;
            stm_alloc *xa = NULL;
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            STM_ASSERT_OK(stm_bdev_open(xpath, &bo, &xb));
            STM_ASSERT_OK(stm_bdev_resize(xb, g_dev_bytes));
            uint64_t xu[2] = { DEV_UUID_LO[2], DEV_UUID_HI };
            STM_ASSERT_OK(stm_alloc_create(xb, POOL_UUID, xu, TEST_BOOTSTRAP_BYTES, &xa));
            STM_ASSERT_OK(stm_alloc_set_device_id(xa, 2));
            STM_ASSERT_ERR(stm_sync_attach_alloc(rs, 2, xa), STM_ENODEV);
            stm_alloc_close(xa);
            stm_bdev_close(xb);
            unlink(xpath);
            const stm_pool_device *slot = stm_pool_device_info(rp, 2);
            STM_ASSERT(slot && slot->state == STM_DEV_STATE_FAULTED);
        }
        close_reopened(rb, ra, rp, rs);
    }

    unlink_paths();

    /* A device there but not attached holds a tree the pool records. */
    setup_mirror_pool(2, "t_unatt", bds, as, &pool, &s);
    STM_ASSERT_OK(stm_sync_commit(s));
    teardown_mirror_pool_keep(bds, as, pool, s);
    {
        stm_bdev *rb[NDEV] = {0};
        stm_alloc *ra[NDEV] = {0};
        stm_pool *rp = NULL; stm_sync *rs = NULL;
        STM_ASSERT_OK(reopen_ex(false, 0, 0, 0, 1u << 2, rb, ra, &rp, &rs));
        if (rs) {
            STM_ASSERT_ERR(stm_sync_remove_device(rs, 2, 1), STM_EBUSY);
            STM_ASSERT_OK(stm_pool_begin_evacuation(rp, 2, 1));
            uint64_t op = 0, np = 0;
            STM_ASSERT_ERR(stm_sync_evacuation_step(rs, 2, 1, &op, &np), STM_EBUSY);
        }
        close_reopened(rb, ra, rp, rs);
        STM_ASSERT_OK(reopen_ex(false, 0, 0, 0, 0, rb, ra, &rp, &rs));
        if (rs) {
            STM_ASSERT_OK(stm_sync_remove_device(rs, 2, 1));
            STM_ASSERT_OK(stm_sync_commit(rs));
        }
        close_reopened(rb, ra, rp, rs);
    }
    unlink_paths();

    /* A device never attached holds no tree the pool records: the step
     * answers STM_ENOENT and the evacuation finishes (the control). */
    make_paths("t_noatt");
    open_multi_allocs(bds, as);
    pool = make_multi_pool(bds);
    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
    s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, as[0], make_wk(), &prof, 0, &s));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, as[1]));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 2, 1));
    uint64_t nop = 0, nnp = 0;
    STM_ASSERT_ERR(stm_sync_evacuation_step(s, 2, 1, &nop, &nnp), STM_ENOENT);
    STM_ASSERT_OK(stm_sync_finish_evacuation(s, 2));
    STM_ASSERT_OK(stm_sync_commit(s));
    teardown_mirror_pool(bds, as, pool, s);
}

/* A create writes every live slot's identity, so it refuses before
 * writing anything where it cannot: a FAULTED slot whose device is gone
 * STM_ENODEV, one whose device is there STM_EIO, an ONLINE one opened
 * read-only STM_EROFS. Control, one variable away: the slot ONLINE and
 * writable, the create writes each device's identity and its first commit
 * reaches all three. */
STM_TEST(sync_multi_create_refuses_a_gone_faulted_slot) {
    static const char *const tags[] = { "c_gone", "c_gone_flt", "c_gone_ok", "c_gone_ro" };
    static const stm_status want[] = { STM_ENODEV, STM_EIO, STM_OK, STM_EROFS };
    for (int mode = 0; mode <= 3; mode++) {
        make_paths(tags[mode]);
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        open_multi_allocs(bds, as);
        stm_bdev *ro = NULL;
        if (mode == 3) {
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = true;
            STM_ASSERT_OK(stm_bdev_open(g_paths[2], &bo, &ro));
        }
        stm_pool_open_opts opts;
        memset(&opts, 0, sizeof opts);
        opts.pool_uuid[0] = POOL_UUID[0];
        opts.pool_uuid[1] = POOL_UUID[1];
        opts.device_count = NDEV;
        for (size_t i = 0; i < NDEV; i++) {
            opts.devices[i].uuid[0]    = DEV_UUID_LO[i];
            opts.devices[i].uuid[1]    = DEV_UUID_HI;
            opts.devices[i].size_bytes = g_dev_bytes;
            opts.devices[i].role       = STM_DEV_ROLE_DATA;
            opts.devices[i].class_     = STM_DEV_CLASS_SSD;
            opts.devices[i].state      = (i == 2 && mode < 2) ? STM_DEV_STATE_FAULTED
                                                              : STM_DEV_STATE_ONLINE;
            opts.devices[i].bdev       = i != 2 ? bds[i] : mode == 0 ? NULL
                                       : mode == 3 ? ro : bds[i];
        }
        stm_pool *p = NULL;
        STM_ASSERT_OK(stm_pool_open(&opts, &p));
        stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
        stm_sync *s = NULL;
        uint64_t w0 = 0;
        for (size_t i = 0; i < NDEV; i++) w0 += total_writes1(bds[i]);
        stm_status cs = stm_sync_create(p, as[0], make_wk(), &prof, 0, &s);
        uint64_t w1 = 0;
        for (size_t i = 0; i < NDEV; i++) w1 += total_writes1(bds[i]);
        stm_dev_identity id;
        if (mode == 2) {
            STM_ASSERT_OK(cs);
            for (size_t i = 0; i < NDEV; i++) {
                STM_ASSERT_OK(stm_sb_identity_read(bds[i], &id));
                STM_ASSERT_EQ(stm_load_le64(id.id_device_uuid[0]), DEV_UUID_LO[i]);
                STM_ASSERT_EQ(stm_load_le64(id.id_pool_uuid[0]), POOL_UUID[0]);
            }
            STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, as[1]));
            STM_ASSERT_OK(stm_sync_attach_alloc(s, 2, as[2]));
            STM_ASSERT_OK(stm_sync_commit(s));
            for (size_t i = 0; i < NDEV; i++) STM_ASSERT(holds_gen(bds[i], 1));
            drop_sync(&s);
        } else {
            STM_ASSERT_ERR(cs, want[mode]);
            STM_ASSERT(s == NULL);
            STM_ASSERT_EQ(w1 - w0, 0u);
            for (size_t i = 0; i < NDEV; i++)
                if (bds[i]) STM_ASSERT_ERR(stm_sb_identity_read(bds[i], &id), STM_ENOENT);
        }
        if (ro) stm_bdev_close(ro);
        close_multi_allocs(as);
        drop_pool(&p);
        close_bdevs(bds);
        unlink_paths();
    }
}

/* ========================================================================= */
/* OPEN-BUGS (s): stm_sync_scan_roster.                                       */
/* ========================================================================= */

static void open_paths(stm_bdev *h[NDEV])
{
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        h[i] = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &h[i]));
    }
}

/* Open the pool a scan answered, each slot's allocator on its handle, and
 * commit unless it opened read-only; answers the gen the open mounted (0 if
 * it did not open) and the open's status in *ost. */
static uint64_t open_scanned_st(const stm_pool_open_opts *po, stm_status *ost)
{
    stm_pool *p = NULL;
    STM_ASSERT_OK(stm_pool_open(po, &p));
    stm_alloc *as[STM_POOL_DEVICES_MAX] = {0};
    for (size_t i = 0; p && i < po->device_count; i++) {
        if (!po->devices[i].bdev) continue;
        STM_ASSERT_OK(stm_alloc_open_blank(po->devices[i].bdev, &as[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(as[i], (uint16_t)i));
    }
    uint64_t mounted = 0;
    stm_sync *s = NULL;
    *ost = STM_EINVAL;
    if (p && as[0]) {
        *ost = stm_sync_open(p, as[0], make_wk(), NULL, NULL, &s);
        for (size_t i = 1; s && i < po->device_count; i++)
            if (as[i]) STM_ASSERT_OK(stm_sync_attach_alloc(s, (uint16_t)i, as[i]));
        if (s) {
            stm_sync_info si;
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            mounted = si.mount_max_durable_gen;
            if (!si.read_only) STM_ASSERT_OK(stm_sync_commit(s));
            stm_sync_close(s);
        }
    }
    for (size_t i = 0; i < STM_POOL_DEVICES_MAX; i++)
        if (as[i]) stm_alloc_close(as[i]);
    stm_pool_close(p);
    return mounted;
}

static uint64_t open_scanned(const stm_pool_open_opts *po)
{
    stm_status ost = STM_OK;
    uint64_t mounted = open_scanned_st(po, &ost);
    STM_ASSERT_OK(ost);
    return mounted;
}

/* The scan answered device order h[i] for slot i, and the states of the
 * roster `ub` carries, a live slot with no device presented FAULTED
 * (OPEN-BUGS (an)). */
static void assert_scanned_roster(const stm_pool_open_opts *po,
                                  const stm_uberblock *ub, stm_bdev *h[NDEV])
{
    stm_pool_device want[STM_POOL_DEVICES_MAX];
    memset(want, 0, sizeof want);
    STM_ASSERT_OK(stm_pool_roster_decode(ub->ub_roster, NDEV, want));
    STM_ASSERT_EQ(po->pool_uuid[0], POOL_UUID[0]);
    STM_ASSERT_EQ(po->pool_uuid[1], POOL_UUID[1]);
    STM_ASSERT_EQ(po->device_count, (size_t)NDEV);
    STM_ASSERT_FALSE(po->read_only);
    for (size_t i = 0; i < NDEV; i++) {
        stm_device_state st = want[i].state;
        if (!h[i] && st != STM_DEV_STATE_REMOVED) st = STM_DEV_STATE_FAULTED;
        STM_ASSERT_EQ((int)po->devices[i].state, (int)st);
        STM_ASSERT_EQ(po->devices[i].uuid[0], DEV_UUID_LO[i]);
        STM_ASSERT(po->devices[i].bdev == h[i]);
    }
}

/* Device 1 failed, a commit, device 2 failed, a commit that failed:
 * device 0 holds that commit's reservation, whose roster shows both
 * FAULTED; the quorum holds the commit before, device 1 FAULTED. The open
 * from device 0's roster refuses STM_ECORRUPT. The scan answers the
 * quorum's roster in any order of the handles, and the pool opens from it
 * at the last commit acknowledged, and commits. */
STM_TEST(sync_multi_scan_roster_answers_the_quorums_roster) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "s_probe", bds, as, &pool, &s);
    STM_ASSERT_OK(stm_pool_fail_device(pool, 1));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info before;
    STM_ASSERT_OK(stm_sync_info_get(s, &before));
    STM_ASSERT_OK(stm_pool_fail_device(pool, 2));
    STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
    teardown_mirror_pool_keep(bds, as, pool, s);

    stm_bdev *rb[NDEV] = {0};
    stm_alloc *ra[NDEV] = {0};
    stm_pool *rp = NULL; stm_sync *rs = NULL;
    STM_ASSERT_ERR(reopen_ex(false, 0, 0, 0, 0, rb, ra, &rp, &rs), STM_ECORRUPT);
    close_reopened(rb, ra, rp, rs);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_uberblock newest0, quorum;
    uint32_t lbl = 0, slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(h[0], &newest0, &lbl, &slot));
    STM_ASSERT_OK(stm_sb_mount_scan(h[2], &quorum, &lbl, &slot));
    STM_ASSERT_EQ(stm_load_le64(newest0.ub_gen), before.auth_gen + 1u);
    STM_ASSERT_EQ(stm_load_le64(quorum.ub_gen), before.auth_gen);
    STM_ASSERT(stm_load_le64(newest0.ub_roster_hash) !=
               stm_load_le64(quorum.ub_roster_hash));
    static const size_t orders[2][NDEV] = { { 0, 1, 2 }, { 2, 0, 1 } };
    stm_pool_open_opts po;
    for (size_t o = 0; o < 2; o++) {
        stm_bdev *in[NDEV];
        for (size_t k = 0; k < NDEV; k++) in[k] = h[orders[o][k]];
        uint64_t auth = 0;
        memset(&po, 0xa5, sizeof po);
        STM_ASSERT_OK(stm_sync_scan_roster(in, NDEV, NULL, &po, &auth));
        STM_ASSERT_EQ(auth, before.auth_gen);
        assert_scanned_roster(&po, &quorum, h);
        STM_ASSERT_EQ((int)po.devices[1].state, (int)STM_DEV_STATE_FAULTED);
        STM_ASSERT_EQ((int)po.devices[2].state, (int)STM_DEV_STATE_ONLINE);
    }
    STM_ASSERT_EQ(open_scanned(&po), before.auth_gen);
    close_bdevs(h);
    unlink_paths();
}

/* Device 2 failed and rejoined, and the gens after its rejoin (4, 5)
 * never reached device 0, whose roster still shows it FAULTED. The scan
 * answers device 1's roster at gen 5, and the pool opens from it at 5.
 * With device 2 gone, each roster's pick counts it an unknown vote that
 * may hold gen 5 and takes gen 5, the newest gen at which a content could
 * have been acknowledged (vote 166): the scan answers the same (vote 153
 * refused STM_EIO). */
STM_TEST(sync_multi_scan_roster_reads_past_a_roster_a_device_missed) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "s_rejoin", bds, as, &pool, &s);
    STM_ASSERT_OK(stm_pool_fail_device(pool, 2));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_pool_rejoin_device(pool, 2));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen, 5u);
    stm_sync_close(s);
    close_multi_allocs(as);
    stm_pool_close(pool);
    uint8_t zeros[STM_UB_SIZE];
    memset(zeros, 0, sizeof zeros);
    for (uint64_t g = 4; g <= 5; g++)
        for (uint32_t li = 0; li < STM_UB_COPIES; li++)
            STM_ASSERT_OK(stm_bdev_write(bds[0], gen_copy_off(g, li), zeros,
                                         sizeof zeros));
    close_bdevs(bds);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_uberblock newest1;
    uint32_t lbl = 0, slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(h[1], &newest1, &lbl, &slot));
    STM_ASSERT_EQ(stm_load_le64(newest1.ub_gen), 5u);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(h, NDEV, NULL, &po, &auth));
    STM_ASSERT_EQ(auth, 5u);
    assert_scanned_roster(&po, &newest1, h);
    STM_ASSERT_EQ((int)po.devices[2].state, (int)STM_DEV_STATE_ONLINE);
    stm_pool_open_opts gone;
    uint64_t gone_auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(h, 2, NULL, &gone, &gone_auth));
    STM_ASSERT_EQ(gone_auth, 5u);
    stm_bdev *h01[NDEV] = { h[0], h[1], NULL };
    assert_scanned_roster(&gone, &newest1, h01);
    STM_ASSERT_EQ((int)gone.devices[2].state, (int)STM_DEV_STATE_FAULTED);
    STM_ASSERT_EQ(open_scanned(&po), 5u);
    close_bdevs(h);
    unlink_paths();
}

/* With device 2 FAULTED and gone, the scan answers the roster with its
 * slot FAULTED and no device, and the pool opens from it without device 2:
 * read-only ((t)); read-write it refuses STM_EROFS. */
STM_TEST(sync_multi_scan_roster_leaves_a_gone_faulted_slot_empty) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "s_gone", bds, as, &pool, &s);
    STM_ASSERT_OK(stm_pool_fail_device(pool, 2));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info before;
    STM_ASSERT_OK(stm_sync_info_get(s, &before));
    teardown_mirror_pool_keep(bds, as, pool, s);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(h, 2, NULL, &po, &auth));
    STM_ASSERT_EQ(auth, before.auth_gen);
    STM_ASSERT_EQ(po.device_count, (size_t)NDEV);
    STM_ASSERT(po.devices[0].bdev == h[0]);
    STM_ASSERT(po.devices[1].bdev == h[1]);
    STM_ASSERT(po.devices[2].bdev == NULL);
    STM_ASSERT_EQ((int)po.devices[2].state, (int)STM_DEV_STATE_FAULTED);
    stm_status ost = STM_OK;
    STM_ASSERT_EQ(open_scanned_st(&po, &ost), 0u);
    STM_ASSERT_ERR(ost, STM_EROFS);
    close_bdevs(h);
    for (size_t i = 0; i < NDEV; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        bo.read_only = true;
        h[i] = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &h[i]));
    }
    STM_ASSERT_OK(stm_sync_scan_roster(h, 2, NULL, &po, &auth));
    STM_ASSERT_EQ(open_scanned_st(&po, &ost), before.auth_gen);
    STM_ASSERT_OK(ost);
    close_bdevs(h);
    unlink_paths();
}

/* The roster device `dev`'s newest uberblock carries, on the handles `h`
 * (none for a REMOVED slot). */
static void roster_of_device(stm_bdev *h[NDEV], size_t dev,
                             stm_pool_open_opts *po, uint64_t *gen)
{
    stm_uberblock ub;
    uint32_t lbl = 0, slot = 0;
    STM_ASSERT_OK(stm_sb_mount_scan(h[dev], &ub, &lbl, &slot));
    uint16_t count = stm_load_le16(ub.ub_device_count);
    STM_ASSERT(count >= 1 && count <= NDEV);
    memset(po, 0, sizeof *po);
    po->pool_uuid[0] = POOL_UUID[0];
    po->pool_uuid[1] = POOL_UUID[1];
    po->device_count = count;
    STM_ASSERT_OK(stm_pool_roster_decode(ub.ub_roster, count, po->devices));
    for (size_t i = 0; i < count; i++)
        po->devices[i].bdev =
            po->devices[i].state == STM_DEV_STATE_REMOVED ? NULL : h[i];
    *gen = stm_load_le64(ub.ub_gen);
}

/* A pool of two devices takes a third (vote 164): the add's reservation
 * at 2 carries the two-device roster and goes to devices 0 and 1, its
 * final at 3 carries the three-device roster and goes to device 2 first.
 * Every write landed (ADD_ALL): the scan answers the three-device roster
 * at 3. The final on device 2 alone (ADD_FIN_ADDED), the commit failing
 * after it: nothing above gen 1 was acknowledged, the three-device
 * roster's pick takes the reservation, which carries the two-device
 * roster, and that roster answers at 2 (old devices first, the old
 * roster's pick took a final whose own roster, the added device missing,
 * landed below: roster_oldfirst_buggy.cfg). The final failing on device 2
 * (ADD_FIN_MISSED_ADDED): no other device takes it, and the two-device
 * roster answers at 2. The final missing device 1 (ADD_FIN_MISSED_1):
 * devices 0 and 2 hold it, the newest, and the three-device roster
 * answers at 3; without device 2, which could hold it, that roster's pick
 * takes it at 3 all the same, the newest gen at which a content could
 * have been acknowledged (vote 166; vote 153's rule refused, and so did
 * the scan, roster.tla Poison), and the scan answers it. The plain open
 * from device 1's own roster refuses STM_EIO, writing nothing
 * (PlainChecks). Each failed change wedges the handle. */
enum { ADD_ALL, ADD_FIN_ADDED, ADD_FIN_MISSED_ADDED, ADD_FIN_MISSED_1 };
/* Two devices acknowledge gen 1; a third is added, the add's commit (2,
 * 3) failing on every copy of gen 3 on the devices of `fail`; a failed
 * change wedges the handle. Answers the add's commit's status. */
static stm_status add_third(stm_bdev *bds[NDEV], unsigned fail)
{
    stm_pool_open_opts popts;
    memset(&popts, 0, sizeof popts);
    popts.pool_uuid[0] = POOL_UUID[0];
    popts.pool_uuid[1] = POOL_UUID[1];
    popts.device_count = 2;
    for (size_t i = 0; i < 2; i++) {
        popts.devices[i].uuid[0]    = DEV_UUID_LO[i];
        popts.devices[i].uuid[1]    = DEV_UUID_HI;
        popts.devices[i].size_bytes = g_dev_bytes;
        popts.devices[i].role       = STM_DEV_ROLE_DATA;
        popts.devices[i].class_     = STM_DEV_CLASS_SSD;
        popts.devices[i].state      = STM_DEV_STATE_ONLINE;
        popts.devices[i].bdev       = bds[i];
    }
    stm_pool *pool = NULL;
    STM_ASSERT_OK(stm_pool_open(&popts, &pool));
    stm_alloc *a[NDEV] = {0};
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_create(bds[i], POOL_UUID,
                                       (uint64_t[]){ DEV_UUID_LO[i], DEV_UUID_HI },
                                       TEST_BOOTSTRAP_BYTES, &a[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(a[i], (uint16_t)i));
    }
    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a[0], make_wk(), &prof, 0, &s));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, a[1]));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_pool_device add_dev = {
        .uuid       = { DEV_UUID_LO[2], DEV_UUID_HI },
        .size_bytes = g_dev_bytes,
        .role       = STM_DEV_ROLE_DATA,
        .class_     = STM_DEV_CLASS_SSD,
        .state      = STM_DEV_STATE_ONLINE,
        .bdev       = bds[2],
    };
    STM_ASSERT_OK(stm_pool_add_device(pool, &add_dev));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 2, a[2]));
    stm_status cs = commit_failing_on(s, bds, NDEV, 3, fail);
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen, cs == STM_OK ? 3u : 1u);
    if (cs != STM_OK) STM_ASSERT_ERR(stm_sync_commit(s), STM_EWEDGED);
    stm_sync_close(s);
    for (size_t i = 0; i < NDEV; i++) stm_alloc_close(a[i]);
    stm_pool_close(pool);
    return cs;
}

static void scan_add_leg(int mode)
{
    static const char *const tag[] = { "s_add", "s_add_a", "s_add_x", "s_add_m" };
    static const unsigned fail[] = { 0u, 0x3u, 0x4u, 0x2u };
    make_paths(tag[mode]);
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_status cs = add_third(bds, fail[mode]);
    stm_test_info("[%s] the add's commit: %d", tag[mode], (int)cs);
    if (mode == ADD_ALL) STM_ASSERT_OK(cs);
    else STM_ASSERT(cs != STM_OK);
    /* The reservation went to the old devices alone; the final to the
     * added device before any other. */
    STM_ASSERT(holds_gen(bds[0], 2) && holds_gen(bds[1], 2));
    STM_ASSERT(!holds_gen(bds[2], 2));
    STM_ASSERT_EQ(holds_gen(bds[2], 3), mode != ADD_FIN_MISSED_ADDED);
    STM_ASSERT_EQ(holds_gen(bds[0], 3), mode == ADD_ALL || mode == ADD_FIN_MISSED_1);
    STM_ASSERT_EQ(holds_gen(bds[1], 3), mode == ADD_ALL);
    close_bdevs(bds);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(h, NDEV, NULL, &po, &auth);
    stm_test_info("[%s] scan: %d, %zu devices, gen %llu", tag[mode], (int)st,
                  po.device_count, (unsigned long long)auth);
    STM_ASSERT_OK(st);
    bool three = mode == ADD_ALL || mode == ADD_FIN_MISSED_1;
    STM_ASSERT_EQ(auth, three ? 3u : 2u);
    STM_ASSERT_EQ(po.device_count, three ? (size_t)NDEV : (size_t)2);
    for (size_t i = 0; i < po.device_count; i++)
        STM_ASSERT(po.devices[i].bdev == h[i]);
    if (mode == ADD_FIN_MISSED_1) {
        stm_pool_open_opts own, two;
        uint64_t own_gen = 0, auth2 = 0;
        roster_of_device(h, 1, &own, &own_gen);
        STM_ASSERT_EQ(own_gen, 2u);
        STM_ASSERT_EQ(own.device_count, (size_t)2);
        uint64_t w0 = total_writes1(h[0]) + total_writes1(h[1]);
        stm_status ost = STM_OK;
        /* Device 2 not handed in may hold the final device 0 shows, which
         * carries the three: the two are not the pool's roster. */
        STM_ASSERT_EQ(open_scanned_st(&own, &ost), 0u);
        STM_ASSERT_ERR(ost, STM_ECORRUPT);
        STM_ASSERT_EQ(total_writes1(h[0]) + total_writes1(h[1]) - w0, 0u);
        st = stm_sync_scan_roster(h, 2, NULL, &two, &auth2);
        stm_test_info("[%s] scan without device 2: %d", tag[mode], (int)st);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth2, 3u);
        STM_ASSERT_EQ(two.device_count, (size_t)NDEV);
    }
    STM_ASSERT_EQ(open_scanned(&po), three ? 3u : 2u);
    close_bdevs(h);
    unlink_paths();
}

STM_TEST(sync_multi_scan_roster_around_an_add) {
    scan_add_leg(ADD_ALL);
    scan_add_leg(ADD_FIN_ADDED);
    scan_add_leg(ADD_FIN_MISSED_ADDED);
    scan_add_leg(ADD_FIN_MISSED_1);
}

/* Three devices (two, then a third added: gens 2, 3); stm_sync_remove_
 * device takes device 2 out (vote 164): the remove's reservation at 4
 * carries the three-device roster and goes to all three, the leaver too;
 * its final at 5 carries the roster with slot 2 REMOVED and goes to
 * devices 0 and 1, then to device 2 once both hold it. Every write landed
 * (RM_ALL): the scan answers the new roster at 5, and the leaver holds
 * the final. The final missing device 1 (RM_FIN_MISSED_1): the leaver
 * never takes it (roster.tla LeaverLast: holding it beside the
 * reservation, the leaver made each roster's pick take the other's,
 * roster_leaverfirst_buggy.cfg), nothing was acknowledged above 3, and
 * the scan answers the three-device roster at 4, its reservation. The
 * final missing the leaver alone (RM_FIN_MISSED_LEAVER): devices 0 and 1
 * are a quorum of both rosters, the remove is acknowledged at 5, and the
 * scan answers it. */
enum { RM_ALL, RM_FIN_MISSED_1, RM_FIN_MISSED_LEAVER };
static void scan_rm_leg(int mode)
{
    static const char *const tag[] = { "s_rm", "s_rm_m", "s_rm_l" };
    static const unsigned fail[] = { 0u, 0x2u, 0x4u };
    make_paths(tag[mode]);
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool_open_opts popts;
    memset(&popts, 0, sizeof popts);
    popts.pool_uuid[0] = POOL_UUID[0];
    popts.pool_uuid[1] = POOL_UUID[1];
    popts.device_count = 2;
    for (size_t i = 0; i < 2; i++) {
        popts.devices[i].uuid[0]    = DEV_UUID_LO[i];
        popts.devices[i].uuid[1]    = DEV_UUID_HI;
        popts.devices[i].size_bytes = g_dev_bytes;
        popts.devices[i].role       = STM_DEV_ROLE_DATA;
        popts.devices[i].class_     = STM_DEV_CLASS_SSD;
        popts.devices[i].state      = STM_DEV_STATE_ONLINE;
        popts.devices[i].bdev       = bds[i];
    }
    stm_pool *pool = NULL;
    STM_ASSERT_OK(stm_pool_open(&popts, &pool));
    stm_alloc *a[NDEV] = {0};
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_create(bds[i], POOL_UUID,
                                       (uint64_t[]){ DEV_UUID_LO[i], DEV_UUID_HI },
                                       TEST_BOOTSTRAP_BYTES, &a[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(a[i], (uint16_t)i));
    }
    stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a[0], make_wk(), &prof, 0, &s));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, a[1]));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_pool_device add_dev = {
        .uuid       = { DEV_UUID_LO[2], DEV_UUID_HI },
        .size_bytes = g_dev_bytes,
        .role       = STM_DEV_ROLE_DATA,
        .class_     = STM_DEV_CLASS_SSD,
        .state      = STM_DEV_STATE_ONLINE,
        .bdev       = bds[2],
    };
    STM_ASSERT_OK(stm_pool_add_device(pool, &add_dev));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 2, a[2]));
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT_OK(stm_sync_remove_device(s, 2, 2));
    stm_status cs = commit_failing_on(s, bds, NDEV, 5, fail[mode]);
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    if (mode == RM_FIN_MISSED_1) {
        stm_test_info("[%s] the remove's commit: %d", tag[mode], (int)cs);
        STM_ASSERT(cs != STM_OK);
        STM_ASSERT_EQ(info.auth_gen, 3u);
        STM_ASSERT_ERR(stm_sync_commit(s), STM_EWEDGED);
    } else {
        STM_ASSERT_OK(cs);
        STM_ASSERT_EQ(info.auth_gen, 5u);
    }
    stm_sync_close(s);
    for (size_t i = 0; i < NDEV; i++) stm_alloc_close(a[i]);
    drop_pool(&pool);
    for (size_t i = 0; i < NDEV; i++) STM_ASSERT(holds_gen(bds[i], 4));
    STM_ASSERT(holds_gen(bds[0], 5));
    STM_ASSERT_EQ(holds_gen(bds[1], 5), mode != RM_FIN_MISSED_1);
    STM_ASSERT_EQ(holds_gen(bds[2], 5), mode == RM_ALL);
    close_bdevs(bds);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(h, NDEV, NULL, &po, &auth);
    stm_test_info("[%s] scan: %d, %zu devices, gen %llu", tag[mode], (int)st,
                  po.device_count, (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(po.device_count, (size_t)NDEV);
    bool removed = mode != RM_FIN_MISSED_1;
    STM_ASSERT_EQ(auth, removed ? 5u : 4u);
    STM_ASSERT_EQ((int)po.devices[2].state,
                  (int)(removed ? STM_DEV_STATE_REMOVED : STM_DEV_STATE_ONLINE));
    STM_ASSERT(po.devices[2].bdev == (removed ? NULL : h[2]));
    STM_ASSERT_EQ(open_scanned(&po), removed ? 5u : 4u);
    close_bdevs(h);
    unlink_paths();
}

/* A one-device pool takes a second device: the add's reservation at 2
 * carries the one-device roster and goes to device 0, its final at 3 to
 * device 1 first. The final missing device 0 (RM1_FIN_MISSED_0): nothing
 * above 1 was acknowledged; the two-device roster's pick takes device 0's
 * reservation, carrying the one-device roster, which answers at 2 from
 * its one device, read as the pool's only one ever; the plain open from
 * that roster, one device read, does not run the scan, and mounts 2 too.
 * The final failing on device 1 (RM1_FIN_MISSED_ADDED, OPEN-BUGS (aq)
 * probe C: the add's reservation, carrying the two-device roster, on
 * device 0 alone, and nothing opened the pool): device 1 stays blank,
 * and the one-device roster answers at 2 and mounts. Every write landed:
 * the two-device roster at 3 (the control). */
enum { RM1_ALL, RM1_FIN_MISSED_0, RM1_FIN_MISSED_ADDED };
static void scan_rm1_leg(int mode)
{
    bool missed = mode != RM1_ALL;
    static const char *const tag[] = { "s_rm1", "s_rm1_m", "s_rm1_a" };
    make_paths(tag[mode]);
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool_open_opts popts;
    memset(&popts, 0, sizeof popts);
    popts.pool_uuid[0] = POOL_UUID[0];
    popts.pool_uuid[1] = POOL_UUID[1];
    popts.device_count = 1;
    popts.devices[0].uuid[0]    = DEV_UUID_LO[0];
    popts.devices[0].uuid[1]    = DEV_UUID_HI;
    popts.devices[0].size_bytes = g_dev_bytes;
    popts.devices[0].role       = STM_DEV_ROLE_DATA;
    popts.devices[0].class_     = STM_DEV_CLASS_SSD;
    popts.devices[0].state      = STM_DEV_STATE_ONLINE;
    popts.devices[0].bdev       = bds[0];
    stm_pool *pool = NULL;
    STM_ASSERT_OK(stm_pool_open(&popts, &pool));
    stm_alloc *a[2] = {0};
    for (size_t i = 0; i < 2; i++) {
        STM_ASSERT_OK(stm_alloc_create(bds[i], POOL_UUID,
                                       (uint64_t[]){ DEV_UUID_LO[i], DEV_UUID_HI },
                                       TEST_BOOTSTRAP_BYTES, &a[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(a[i], (uint16_t)i));
    }
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a[0], make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_pool_device add_dev = {
        .uuid       = { DEV_UUID_LO[1], DEV_UUID_HI },
        .size_bytes = g_dev_bytes,
        .role       = STM_DEV_ROLE_DATA,
        .class_     = STM_DEV_CLASS_SSD,
        .state      = STM_DEV_STATE_ONLINE,
        .bdev       = bds[1],
    };
    STM_ASSERT_OK(stm_pool_add_device(pool, &add_dev));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, a[1]));
    stm_status cs = commit_failing_on(s, bds, 2, 3,
                                      mode == RM1_FIN_MISSED_0 ? 0x1u
                                      : mode == RM1_FIN_MISSED_ADDED ? 0x2u : 0u);
    if (missed) STM_ASSERT(cs != STM_OK);
    else STM_ASSERT_OK(cs);
    stm_sync_close(s);
    for (size_t i = 0; i < 2; i++) stm_alloc_close(a[i]);
    stm_pool_close(pool);
    STM_ASSERT_EQ(holds_gen(bds[1], 3), mode != RM1_FIN_MISSED_ADDED);
    STM_ASSERT_EQ(holds_gen(bds[0], 3), mode == RM1_ALL);
    close_bdevs(bds);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts own;
    uint64_t own_gen = 0;
    roster_of_device(h, 0, &own, &own_gen);
    STM_ASSERT_EQ(own_gen, missed ? 2u : 3u);
    STM_ASSERT_EQ(own.device_count, missed ? (size_t)1 : (size_t)2);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(h, 2, NULL, &po, &auth);
    stm_test_info("[%s] scan: %d, %zu devices, gen %llu",
                  tag[mode], (int)st, po.device_count,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(auth, missed ? 2u : 3u);
    STM_ASSERT_EQ(po.device_count, missed ? (size_t)1 : (size_t)2);
    if (missed) STM_ASSERT_EQ(open_scanned(&own), 2u);
    else STM_ASSERT_EQ(open_scanned(&po), 3u);
    close_bdevs(h);
    unlink_paths();
}

STM_TEST(sync_multi_scan_roster_around_a_remove_a_device_missed) {
    scan_rm_leg(RM_ALL);
    scan_rm_leg(RM_FIN_MISSED_1);
    scan_rm_leg(RM_FIN_MISSED_LEAVER);
    scan_rm1_leg(RM1_ALL);
    scan_rm1_leg(RM1_FIN_MISSED_0);
    scan_rm1_leg(RM1_FIN_MISSED_ADDED);
}

/* The add's final on device 2 alone (add_third: device 2 holds the
 * three-device roster at 3, devices 0 and 1 the reservation, carrying the
 * two-device roster, at 2): the scan answers the two-device roster at 2.
 * With device 1's slot of 2 lost (`lost`, every copy), that roster's pick
 * takes 1, two below device 2, which it does not name: device 2's write
 * of 3 came from a session that took 2, so mounting 1 could claim over a
 * gen a quorum of some roster holds; the scan refuses STM_EIO. */
static void scan_lost_leg(bool lost)
{
    make_paths(lost ? "s_lost_m" : "s_lost");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    STM_ASSERT(add_third(bds, 0x3u) != STM_OK);
    if (lost) {
        uint8_t zeros[STM_UB_SIZE];
        memset(zeros, 0, sizeof zeros);
        for (uint32_t li = 0; li < STM_UB_COPIES; li++)
            STM_ASSERT_OK(stm_bdev_write(bds[1], gen_copy_off(2, li), zeros,
                                         sizeof zeros));
    }
    close_bdevs(bds);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts own;
    uint64_t own_gen = 0;
    roster_of_device(h, 2, &own, &own_gen);
    STM_ASSERT_EQ(own_gen, 3u);
    STM_ASSERT_EQ(own.device_count, (size_t)NDEV);
    roster_of_device(h, 1, &own, &own_gen);
    STM_ASSERT_EQ(own_gen, lost ? 1u : 2u);
    STM_ASSERT_EQ(own.device_count, (size_t)2);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(h, NDEV, NULL, &po, &auth);
    if (lost) {
        if (st == STM_OK)
            fprintf(stderr, "  gen 2 lost: scan took %zu devices, gen %llu\n",
                    po.device_count, (unsigned long long)auth);
        STM_ASSERT_ERR(st, STM_EIO);
    } else {
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth, 2u);
        STM_ASSERT_EQ(po.device_count, (size_t)2);
        STM_ASSERT_EQ(open_scanned(&po), 2u);
    }
    close_bdevs(h);
    unlink_paths();
}

STM_TEST(sync_multi_scan_roster_refuses_below_a_device_it_leaves_out) {
    scan_lost_leg(false);
    scan_lost_leg(true);
}

/* A one-device pool took a second device, and the add's final (gen 3,
 * the two-device roster) reached device 1 alone, device 0 missing it: the
 * pool is the one-device roster at gen 2 (the add's reservation, which
 * carries it), opened and committed after. Device 1, left attached,
 * names the two-device roster, whose pick refuses device 0 once device 0
 * is two past it, and which no handle names near the answer's gen: the
 * scan answers the one-device roster each time (it refused every scan
 * after the first while that pick's refusal refused the scan). */
STM_TEST(sync_multi_scan_roster_passes_over_a_disk_a_failed_add_left) {
    make_paths("s_left");
    stm_bdev *bds[NDEV] = {0};
    open_bdevs(bds);
    stm_pool_open_opts popts;
    memset(&popts, 0, sizeof popts);
    popts.pool_uuid[0] = POOL_UUID[0];
    popts.pool_uuid[1] = POOL_UUID[1];
    popts.device_count = 1;
    popts.devices[0].uuid[0]    = DEV_UUID_LO[0];
    popts.devices[0].uuid[1]    = DEV_UUID_HI;
    popts.devices[0].size_bytes = g_dev_bytes;
    popts.devices[0].role       = STM_DEV_ROLE_DATA;
    popts.devices[0].class_     = STM_DEV_CLASS_SSD;
    popts.devices[0].state      = STM_DEV_STATE_ONLINE;
    popts.devices[0].bdev       = bds[0];
    stm_pool *pool = NULL;
    STM_ASSERT_OK(stm_pool_open(&popts, &pool));
    stm_alloc *a[2] = {0};
    for (size_t i = 0; i < 2; i++) {
        STM_ASSERT_OK(stm_alloc_create(bds[i], POOL_UUID,
                                       (uint64_t[]){ DEV_UUID_LO[i], DEV_UUID_HI },
                                       TEST_BOOTSTRAP_BYTES, &a[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(a[i], (uint16_t)i));
    }
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(pool, a[0], make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_pool_device add_dev = {
        .uuid       = { DEV_UUID_LO[1], DEV_UUID_HI },
        .size_bytes = g_dev_bytes,
        .role       = STM_DEV_ROLE_DATA,
        .class_     = STM_DEV_CLASS_SSD,
        .state      = STM_DEV_STATE_ONLINE,
        .bdev       = bds[1],
    };
    STM_ASSERT_OK(stm_pool_add_device(pool, &add_dev));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 1, a[1]));
    STM_ASSERT(commit_failing_on(s, bds, 2, 3, 0x1u) != STM_OK);
    stm_sync_close(s);
    for (size_t i = 0; i < 2; i++) stm_alloc_close(a[i]);
    stm_pool_close(pool);
    close_bdevs(bds);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts own;
    uint64_t gen0 = 0, gen1 = 0;
    roster_of_device(h, 1, &own, &gen1);
    STM_ASSERT_EQ(gen1, 3u);
    STM_ASSERT_EQ(own.device_count, (size_t)2);
    for (int k = 0; k < 3; k++) {
        roster_of_device(h, 0, &own, &gen0);
        STM_ASSERT_EQ(own.device_count, (size_t)1);
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status st = stm_sync_scan_roster(h, 2, NULL, &po, &auth);
        if (st != STM_OK)
            fprintf(stderr, "  scan %d of both: %d (device 0 at %llu)\n", k, (int)st,
                    (unsigned long long)gen0);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth, gen0);
        STM_ASSERT_EQ(po.device_count, (size_t)1);
        STM_ASSERT(po.devices[0].bdev == h[0]);
        STM_ASSERT_EQ(open_scanned(&po), gen0);
    }
    roster_of_device(h, 0, &own, &gen0);
    STM_ASSERT(gen0 > 3u);
    roster_of_device(h, 1, &own, &gen1);
    STM_ASSERT_EQ(gen1, 3u);
    close_bdevs(h);
    unlink_paths();
}

/* The roster of `h` with the slots in `faulted` FAULTED, encoded, and its
 * hash. */
static void roster_variant(stm_bdev *h[NDEV], unsigned faulted,
                           uint8_t out[STM_POOL_ROSTER_BYTES], uint64_t *hash)
{
    stm_pool_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.pool_uuid[0] = POOL_UUID[0];
    opts.pool_uuid[1] = POOL_UUID[1];
    opts.device_count = NDEV;
    for (size_t i = 0; i < NDEV; i++) {
        opts.devices[i].uuid[0]    = DEV_UUID_LO[i];
        opts.devices[i].uuid[1]    = DEV_UUID_HI;
        opts.devices[i].size_bytes = g_dev_bytes;
        opts.devices[i].role       = STM_DEV_ROLE_DATA;
        opts.devices[i].class_     = STM_DEV_CLASS_SSD;
        opts.devices[i].state      = (faulted & (1u << i)) ? STM_DEV_STATE_FAULTED
                                                           : STM_DEV_STATE_ONLINE;
        opts.devices[i].bdev       = h[i];
    }
    stm_pool *p = NULL;
    STM_ASSERT_OK(stm_pool_open(&opts, &p));
    stm_pool_roster_encode(p, out);
    *hash = stm_pool_roster_hash(p);
    stm_pool_close(p);
}

/* d's uberblock of gen `from`, its roster the variant `faulted`, written
 * as gen `to` (every copy of that gen's slot). */
static void restamp(stm_bdev *h[NDEV], size_t d, uint64_t from, uint64_t to,
                    unsigned faulted)
{
    stm_uberblock ub;
    STM_ASSERT_OK(stm_sb_label_read(h[d], 0u, stm_sb_ring_slot_for_gen(from), &ub));
    STM_ASSERT_EQ(stm_load_le64(ub.ub_gen), from);
    uint64_t hash = 0;
    roster_variant(h, faulted, ub.ub_roster, &hash);
    ub.ub_roster_hash = stm_store_le64(hash);
    ub.ub_gen = stm_store_le64(to);
    STM_ASSERT_OK(stm_sb_ub_write_copies(h[d], stm_sb_ring_slot_for_gen(to), &ub));
}

/* The roster the pick takes may be no device's newest. Gen 3 on every
 * device under roster R (all ONLINE); then device 0's newest made a gen 4
 * under another roster, and devices 1 and 2's gen 3 rewritten under two
 * more: no gen-3 content has a quorum, and the pick takes device 0's (the
 * lowest index), whose roster R no device's newest names. The scan tries
 * R from the pick and answers it; the pool opens from it at gen 3. */
STM_TEST(sync_multi_scan_roster_tries_the_roster_its_pick_takes) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "s_clos", bds, as, &pool, &s);
    uint64_t paddrs[2] = { 0 };
    uint8_t payload[STM_UB_SIZE];
    memset(payload, 0x5c, sizeof payload);
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, 2u, paddrs));
    STM_ASSERT_OK(stm_sync_mirror_write(s, paddrs, 2u, payload, sizeof payload, NULL));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_info info;
    STM_ASSERT_OK(stm_sync_info_get(s, &info));
    STM_ASSERT_EQ(info.auth_gen, 3u);
    teardown_mirror_pool_keep(bds, as, pool, s);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_uberblock r;
    STM_ASSERT_OK(stm_sb_label_read(h[0], 0u, stm_sb_ring_slot_for_gen(3), &r));
    restamp(h, 0, 3, 4, 1u << 1);
    restamp(h, 1, 3, 3, 1u << 2);
    restamp(h, 2, 3, 3, (1u << 1) | (1u << 2));
    for (size_t d = 0; d < NDEV; d++) {
        stm_uberblock nb;
        uint32_t lbl = 0, slot = 0;
        STM_ASSERT_OK(stm_sb_mount_scan(h[d], &nb, &lbl, &slot));
        STM_ASSERT(stm_load_le64(nb.ub_roster_hash) != stm_load_le64(r.ub_roster_hash));
    }
    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(h, NDEV, NULL, &po, &auth));
    STM_ASSERT_EQ(auth, 3u);
    assert_scanned_roster(&po, &r, h);
    STM_ASSERT_EQ(open_scanned(&po), 3u);
    close_bdevs(h);
    unlink_paths();
}

/* Every device's newest uberblock re-written naming device 0 in slot 1
 * too: the scan refuses STM_ECORRUPT rather than give device 0 two votes. */
STM_TEST(sync_multi_scan_roster_refuses_a_roster_naming_a_device_twice) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "s_twice", bds, as, &pool, &s);
    teardown_mirror_pool_keep(bds, as, pool, s);
    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts po;
    STM_ASSERT_OK(stm_sync_scan_roster(h, NDEV, NULL, &po, NULL));
    for (size_t d = 0; d < NDEV; d++) {
        stm_uberblock ub;
        STM_ASSERT_OK(stm_sb_label_read(h[d], 0u, stm_sb_ring_slot_for_gen(1), &ub));
        STM_ASSERT_EQ(stm_load_le64(ub.ub_gen), 1u);
        memcpy(ub.ub_roster + STM_POOL_ROSTER_SLOT_SIZE, ub.ub_roster,
               STM_POOL_ROSTER_SLOT_SIZE);
        ub.ub_roster_hash = stm_store_le64(stm_pool_roster_hash_of_bytes(ub.ub_roster));
        STM_ASSERT_OK(stm_sb_ub_write_copies(h[d], stm_sb_ring_slot_for_gen(1), &ub));
    }
    STM_ASSERT_ERR(stm_sync_scan_roster(h, NDEV, NULL, &po, NULL), STM_ECORRUPT);
    close_bdevs(h);
    unlink_paths();
}

/* A one-device pool of another pool uuid on `path`. */
static stm_bdev *other_pool_device(const char *path)
{
    static const uint64_t other[2] = { 0x1111u, 0x2222u };
    uint64_t du[2] = { 0x77u, DEV_UUID_HI };
    unlink(path);
    stm_bdev *b = NULL;
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(path, &bo, &b));
    STM_ASSERT_OK(stm_bdev_resize(b, g_dev_bytes));
    stm_pool_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.pool_uuid[0] = other[0];
    opts.pool_uuid[1] = other[1];
    opts.device_count = 1;
    opts.devices[0].uuid[0]    = du[0];
    opts.devices[0].uuid[1]    = du[1];
    opts.devices[0].size_bytes = g_dev_bytes;
    opts.devices[0].role       = STM_DEV_ROLE_DATA;
    opts.devices[0].class_     = STM_DEV_CLASS_SSD;
    opts.devices[0].state      = STM_DEV_STATE_ONLINE;
    opts.devices[0].bdev       = b;
    stm_pool *p = NULL;
    STM_ASSERT_OK(stm_pool_open(&opts, &p));
    stm_alloc *a = NULL;
    STM_ASSERT_OK(stm_alloc_create(b, other, du, TEST_BOOTSTRAP_BYTES, &a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(p, a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    return b;
}

/* The scan's refusals of what is not one pool: STM_EINVAL for no handles,
 * too many, a NULL one, no out, one device twice, devices of two pools
 * (each beside its control, device 1's handle in its place; the other
 * pool's device alone scans as its own one-device pool); STM_ENOENT for
 * blank devices only. */
STM_TEST(sync_multi_scan_roster_refuses_what_is_not_one_pool) {
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "s_inval", bds, as, &pool, &s);
    teardown_mirror_pool_keep(bds, as, pool, s);

    stm_bdev *h[NDEV] = {0};
    open_paths(h);
    stm_pool_open_opts po;
    STM_ASSERT_ERR(stm_sync_scan_roster(NULL, 1, NULL, &po, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_sync_scan_roster(h, 0, NULL, &po, NULL), STM_EINVAL);
    STM_ASSERT_ERR(stm_sync_scan_roster(h, NDEV, NULL, NULL, NULL), STM_EINVAL);
    stm_bdev *withnull[2] = { h[0], NULL };
    STM_ASSERT_ERR(stm_sync_scan_roster(withnull, 2, NULL, &po, NULL), STM_EINVAL);
    stm_bdev *many[STM_POOL_DEVICES_MAX + 1];
    for (size_t i = 0; i < STM_POOL_DEVICES_MAX + 1; i++) many[i] = h[i % NDEV];
    STM_ASSERT_ERR(stm_sync_scan_roster(many, STM_POOL_DEVICES_MAX + 1, NULL, &po,
                                        NULL), STM_EINVAL);

    stm_bdev *pair[2] = { h[0], h[1] };
    STM_ASSERT_OK(stm_sync_scan_roster(pair, 2, NULL, &po, NULL));
    STM_ASSERT(po.devices[0].bdev == h[0] && po.devices[1].bdev == h[1]);
    stm_bdev *dup = NULL;
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(g_paths[0], &bo, &dup));
    pair[1] = dup;
    STM_ASSERT_ERR(stm_sync_scan_roster(pair, 2, NULL, &po, NULL), STM_EINVAL);
    stm_bdev_close(dup);
    char opath[300];
    snprintf(opath, sizeof opath, "%s.other", g_paths[0]);
    stm_bdev *ob = other_pool_device(opath);
    stm_bdev *one[1] = { ob };
    STM_ASSERT_OK(stm_sync_scan_roster(one, 1, NULL, &po, NULL));
    STM_ASSERT_EQ(po.device_count, (size_t)1);
    STM_ASSERT(po.devices[0].bdev == ob);
    pair[1] = ob;
    STM_ASSERT_ERR(stm_sync_scan_roster(pair, 2, NULL, &po, NULL), STM_EINVAL);
    stm_bdev_close(ob);
    unlink(opath);
    /* Every device's only uberblock unreadable: no roster, and the scan
     * answers the first device's refusal, not STM_ENOENT. */
    for (size_t d = 0; d < NDEV; d++) fault_gen_copies(h[d], 1);
    stm_uberblock tub;
    uint32_t tl = 0, ts = 0;
    stm_sb_scan_refusal twhy;
    stm_status tst = stm_sb_mount_scan_ex(h[0], false, &tub, &tl, &ts, &twhy);
    STM_ASSERT(tst != STM_OK && tst != STM_ENOENT);
    STM_ASSERT_ERR(stm_sync_scan_roster(h, NDEV, NULL, &po, NULL), tst);
    close_bdevs(h);
    unlink_paths();

    make_paths("s_blank");
    open_bdevs(h);
    STM_ASSERT_ERR(stm_sync_scan_roster(h, NDEV, NULL, &po, NULL), STM_ENOENT);
    close_bdevs(h);
    unlink_paths();
}

/* ========================================================================= */
/* Vote 164: a roster change commits as specs/roster.tla's.                   */
/* ========================================================================= */

static char g_v5_paths[6][256];

static void v5_open(const char *tag, size_t nd, stm_bdev *b[])
{
    for (size_t i = 0; i < nd; i++) {
        snprintf(g_v5_paths[i], sizeof g_v5_paths[i],
                 "%s/stm_v2_sync_multi_v5_%s_%d_%zu.bin", stm_test_dir(), tag, (int)getpid(),
                 i);
        unlink(g_v5_paths[i]);
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
        STM_ASSERT_OK(stm_bdev_resize(b[i], TEST_DEVICE_BYTES));
    }
}

static void v5_close(size_t nd, stm_bdev *b[])
{
    for (size_t i = 0; i < nd; i++) {
        stm_bdev_close(b[i]);
        unlink(g_v5_paths[i]);
    }
}

/* A pool of devices b[0..nd), device i's uuid i + 1, and a sync over it
 * whose first commit (gen 1) is acknowledged. */
static stm_sync *v5_sync(size_t nd, stm_bdev *b[], stm_pool **out_p,
                         stm_alloc **out_a)
{
    stm_pool_open_opts o;
    memset(&o, 0, sizeof o);
    o.pool_uuid[0] = POOL_UUID[0];
    o.pool_uuid[1] = POOL_UUID[1];
    o.device_count = (uint16_t)nd;
    for (size_t i = 0; i < nd; i++) {
        o.devices[i].uuid[0]    = (uint64_t)(i + 1);
        o.devices[i].uuid[1]    = DEV_UUID_HI;
        o.devices[i].size_bytes = TEST_DEVICE_BYTES;
        o.devices[i].role       = STM_DEV_ROLE_DATA;
        o.devices[i].class_     = STM_DEV_CLASS_SSD;
        o.devices[i].state      = STM_DEV_STATE_ONLINE;
        o.devices[i].bdev       = b[i];
    }
    STM_ASSERT_OK(stm_pool_open(&o, out_p));
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   out_a));
    stm_sync *s = NULL;
    STM_ASSERT_OK(stm_sync_create(*out_p, *out_a, make_wk(), NULL, 0, &s));
    STM_ASSERT_OK(stm_sync_commit(s));
    return s;
}

static uint64_t v5_writes(size_t nd, stm_bdev *b[])
{
    uint64_t w = 0;
    for (size_t i = 0; i < nd; i++) w += total_writes1(b[i]);
    return w;
}

/* Every write of a copy of a gen in lo..hi fails on d. */
typedef struct { uint64_t lo, hi; stm_bdev *d; } gens_obs_ctx;
static void gens_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)len;
    gens_obs_ctx *c = ctx_;
    if (!is_write) return;
    for (uint64_t g = c->lo; g <= c->hi; g++)
        for (uint32_t li = 0; li < STM_UB_COPIES; li++)
            if (off == gen_copy_off(g, li)) {
                stm_bdev_inject_fail_after(c->d, 1);
                return;
            }
}

/* Vote 166: the newest gen at which a content could have been acknowledged
 * counts a slot that does not read. Five devices (quorum 3) acknowledge
 * gen 3; the next commit's reservation at 4 reaches all five and its final
 * at 5 device 2 alone; devices 3 and 4 then lose their slot of 4 (they
 * missed the reservation). Handed all but device 0, an unknown vote, with
 * device 2's slot of 4 unreadable: the reservation could have been
 * acknowledged at 4 (device 1, device 2's hidden slot and device 0), the
 * final at 5 could not (device 2 and device 0), so the scan answers gen 4.
 * Counting the hidden slot nothing, the pick took gen 3, two below device
 * 2's newest, and refused STM_EIO. Control, one variable away: device 2's
 * slot of 4 reads, and the scan answers gen 4.
 *
 * Vote 213: the same on four devices, which tolerate one slot unread, not
 * the two here: whether the reservation could have been acknowledged turns
 * on the hidden slot, and the scan refuses STM_EIO. Its control answers 4. */
STM_TEST(sync_multi_scan_roster_counts_a_hidden_slot_at_the_newest_possible_gen) {
    for (int leg = 0; leg < 4; leg++) {
        const bool hide = leg & 1;
        const size_t nd = leg < 2 ? 5u : 4u;
        char tag[16];
        snprintf(tag, sizeof tag, "s_hid%d", leg);
        stm_bdev *b[5] = {0};
        v5_open(tag, nd, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(nd, b, &p, &a);                      /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_ERR(commit_failing_on(s, b, nd, 5, 0x1Bu), STM_EQUORUM);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        for (size_t i = 3; i < nd; i++) q4_zero_gen(b[i], 4);
        STM_ASSERT(holds_gen(b[1], 4) && !holds_gen(b[1], 5));
        STM_ASSERT(holds_gen(b[2], 4) && holds_gen(b[2], 5));
        for (size_t i = 3; i < nd; i++)
            STM_ASSERT(holds_gen(b[i], 3) && !holds_gen(b[i], 4));
        if (hide) {
            /* Copy 0 blank, the others unreadable: device 2's scan settles
             * at 5 and its slot of 4 is hidden (as T3_ZERO1). */
            uint8_t z[STM_UB_SIZE];
            memset(z, 0, sizeof z);
            STM_ASSERT_OK(stm_bdev_write(b[2], gen_copy_off(4, 0), z,
                                         sizeof z));
            for (uint32_t li = 1; li < STM_UB_COPIES; li++)
                stm_bdev_inject_read_range(b[2], gen_copy_off(4, li),
                                           gen_copy_off(4, li) + STM_UB_SIZE,
                                           -1, STM_EIO);
            STM_ASSERT(!holds_gen(b[2], 4));
        }
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status st = stm_sync_scan_roster(b + 1, nd - 1u, NULL, &po, &auth);
        stm_test_info("[%zu devices, hide %d] scan %d, auth %llu", nd,
                      (int)hide, (int)st, (unsigned long long)auth);
        if (nd == 4 && hide) {
            STM_ASSERT_ERR(st, STM_EIO);
        } else {
            STM_ASSERT_OK(st);
            STM_ASSERT_EQ(auth, 4u);
            STM_ASSERT_EQ(po.device_count, nd);
            STM_ASSERT(po.devices[0].bdev == NULL);
        }
        stm_bdev_inject_read_range_clear(b[2]);
        v5_close(nd, b);
    }
}

/* roster.tla AddMany FALSE (vote 164): a roster change is one device. The
 * sync's remove refuses a second before a commit; two the pool primitives
 * made anyway refuse the commit STM_EBUSY, writing nothing (an add of two
 * at once, acknowledged by the new roster's quorum, left the old roster's
 * pick a quorum of its own below it: roster_k2_buggy.cfg). */
STM_TEST(sync_multi_roster_change_is_one_device) {
    stm_bdev *b[4] = {0};
    v5_open("one", 4, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(4, b, &p, &a);                           /* 1 */
    STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
    STM_ASSERT_ERR(stm_sync_remove_device(s, 2, 1), STM_EBUSY);
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_pool_remove_device(p, 2, 1));
    STM_ASSERT_OK(stm_pool_remove_device(p, 1, 1));
    uint64_t w0 = v5_writes(4, b);
    STM_ASSERT_ERR(stm_sync_commit(s), STM_EBUSY);
    STM_ASSERT_EQ(v5_writes(4, b) - w0, 0u);
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 3u);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    v5_close(4, b);
}

/* OPEN-BUGS (as), review round 4 O2: five devices remove device 4, then
 * 3, 2 and 1, each acknowledged (gens 2 to 9). Handed device 0 and device
 * 4, the four-device roster device 4's newest carries has three unknown
 * votes, a quorum of it, so its pick refuses: refusing the scan on that
 * (STM_EQUORUM, the "ack" rule alone) threw the pool away for a disk a
 * remove left behind. Device 4 names that roster at 3, far below the
 * answer's 9 (roster.tla Poison "acknamed"), and the scan answers device
 * 0's roster at 9; device 0 alone and all five answer it too. No TLC bound
 * reaches five devices: argued by hand (design memo, vote 164). */
STM_TEST(sync_multi_scan_roster_answers_a_pool_that_removed_four) {
    stm_bdev *b[5] = {0};
    v5_open("four", 5, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(5, b, &p, &a);
    for (uint16_t d = 4; d >= 1; d--) {
        STM_ASSERT_OK(stm_sync_remove_device(s, d, 1));
        STM_ASSERT_OK(stm_sync_commit(s));
    }
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 9u);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    uint64_t g = 0; uint16_t c = 0; size_t live = 0;
    q4_newest(b[4], &g, &c, &live);
    STM_ASSERT_EQ(g, 3u);
    STM_ASSERT_EQ(live, 4u);

    /* Handed device 4 last with its slots around gen 9 torn: it was the pool's until
     * gen 3, and with devices 1 to 3 gone the four it names cannot answer. That is no
     * roster the pool had at gen 8 (review ex r5; roster_left_names_buggy.cfg). Last,
     * device 0's own slot of 8 torn, a reservation 9 has replaced: nothing shows the gen
     * under the final, and device 0 is a quorum that holds it. */
    stm_bdev *const sets[5][5] = { { b[0], b[4] }, { b[0] },
                                   { b[0], b[1], b[2], b[3], b[4] }, { b[0], b[4] },
                                   { b[0], b[4] } };
    const size_t nset[5] = { 2, 1, 5, 2, 2 };
    for (int k = 0; k < 5; k++) {
        for (uint64_t t = 8; k == 3 && t <= 11; t++) tear_copies(b[4], t, STM_UB_COPIES);
        if (k == 4) tear_copies(b[0], 8, STM_UB_COPIES);
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status st = stm_sync_scan_roster(sets[k], nset[k], NULL, &po, &auth);
        stm_test_info("handed %zu devices: scan %d, auth %llu", nset[k],
                      (int)st, (unsigned long long)auth);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth, 9u);
        STM_ASSERT_EQ(po.device_count, 5u);
        STM_ASSERT(po.devices[0].bdev == b[0]);
        for (int i = 1; i < 5; i++)
            STM_ASSERT_EQ((int)po.devices[i].state, (int)STM_DEV_STATE_REMOVED);
    }
    v5_close(5, b);
}

/* roster.tla PreferOwn (roster_largest_buggy.cfg's trace, vote 164): three
 * devices remove device 1. The reservation at 2 reaches devices 0 and 1
 * (device 2 fails), the final at 3 device 0 alone (device 2 fails, so the
 * leaver never takes it): the commit fails. The scan answers the
 * three-device roster at 2; its open's claim at 3 reaches device 1 alone.
 * Now at 3 device 0 holds the final, carrying the remove's roster, and
 * device 1 the claim, carrying the three-device one: neither could have
 * been acknowledged, and the remove's roster refuses device 0, past its
 * pick. Taking the largest group, the lowest device on a tie, the
 * three-device roster's pick took the final and nothing answered; taking
 * the largest carrying its own roster, it takes the claim, and the scan
 * answers it at 3. */
STM_TEST(sync_multi_pick_prefers_its_own_roster) {
    stm_bdev *b[3] = {0};
    v5_open("own", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    STM_ASSERT_OK(stm_sync_remove_device(s, 1, 1));
    gens_obs_ctx c2 = { 2, 3, b[2] };
    stm_bdev_io_observer o2 = { gens_obs, &c2 };
    stm_bdev_set_io_observer_for_test(b[2], &o2);
    stm_status cs = stm_sync_commit(s);
    stm_bdev_set_io_observer_for_test(b[2], NULL);
    stm_test_info("the remove's commit: %d", (int)cs);
    STM_ASSERT(cs != STM_OK);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    STM_ASSERT(holds_gen(b[0], 2) && holds_gen(b[1], 2) && !holds_gen(b[2], 2));
    STM_ASSERT(holds_gen(b[0], 3) && !holds_gen(b[1], 3) && !holds_gen(b[2], 3));

    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &po, &auth));
    STM_ASSERT_EQ(auth, 2u);
    STM_ASSERT_EQ((int)po.devices[1].state, (int)STM_DEV_STATE_ONLINE);
    {
        stm_pool *rp = NULL;
        STM_ASSERT_OK(stm_pool_open(&po, &rp));
        stm_alloc *ra = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(b[0], &ra));
        STM_ASSERT_OK(stm_alloc_set_device_id(ra, 0));
        gens_obs_ctx k0 = { 3, 3, b[0] }, k2 = { 3, 3, b[2] };
        stm_bdev_io_observer q0 = { gens_obs, &k0 }, q2 = { gens_obs, &k2 };
        stm_bdev_set_io_observer_for_test(b[0], &q0);
        stm_bdev_set_io_observer_for_test(b[2], &q2);
        stm_sync *rs = NULL;
        stm_status os = stm_sync_open(rp, ra, make_wk(), NULL, NULL, &rs);
        stm_bdev_set_io_observer_for_test(b[0], NULL);
        stm_bdev_set_io_observer_for_test(b[2], NULL);
        stm_test_info("the open whose claim reaches device 1 alone: %d",
                      (int)os);
        STM_ASSERT(os != STM_OK);
        if (rs) drop_sync(&rs);
        drop_alloc(&ra);
        drop_pool(&rp);
    }
    STM_ASSERT(holds_gen(b[1], 3));
    stm_status st = stm_sync_scan_roster(b, 3, NULL, &po, &auth);
    stm_test_info("final beside claim at 3: scan %d, auth %llu", (int)st,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(auth, 3u);
    STM_ASSERT_EQ(po.device_count, 3u);
    STM_ASSERT_EQ((int)po.devices[1].state, (int)STM_DEV_STATE_ONLINE);
    {
        stm_pool *rp = NULL;
        STM_ASSERT_OK(stm_pool_open(&po, &rp));
        stm_alloc *ra = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(b[0], &ra));
        STM_ASSERT_OK(stm_alloc_set_device_id(ra, 0));
        stm_sync *rs = NULL;
        STM_ASSERT_OK(stm_sync_open(rp, ra, make_wk(), NULL, NULL, &rs));
        stm_sync_info ri;
        STM_ASSERT_OK(stm_sync_info_get(rs, &ri));
        STM_ASSERT_EQ(ri.mount_max_durable_gen, 3u);
        stm_sync_close(rs);
        stm_alloc_close(ra);
        stm_pool_close(rp);
    }
    v5_close(3, b);
}

/* roster.tla writes one reservation and one final per roster change and
 * models no retry (vote 164): a change commit that fails after a write
 * wedges, at once. Three devices remove device 2: the reservation at 2
 * reaches all three, the final at 3 device 0 alone (device 1 fails, so
 * the leaver is not written). Every call then answers STM_EWEDGED (a
 * retry would find its stashed reservation's roster, the old one, unlike
 * the pool's slots and wedge too, but only at the next commit). Control,
 * one variable away: the same failure on a commit that changes no slot
 * (device 2 FAULTED keeps its vote) leaves a retry pending, which a
 * remove waits for and the next commit completes. */
STM_TEST(sync_multi_a_roster_change_failing_after_a_write_wedges) {
    stm_bdev *b[3] = {0};
    v5_open("wedge", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    STM_ASSERT_OK(stm_sync_remove_device(s, 2, 1));
    STM_ASSERT_ERR(commit_failing_on(s, b, 3, 3, 0x2u), STM_EQUORUM);
    STM_ASSERT(holds_gen(b[0], 2) && holds_gen(b[1], 2) && holds_gen(b[2], 2));
    STM_ASSERT(holds_gen(b[0], 3) && !holds_gen(b[1], 3) && !holds_gen(b[2], 3));
    STM_ASSERT_ERR(stm_sync_remove_device(s, 1, 1), STM_EWEDGED);
    STM_ASSERT_ERR(stm_sync_commit(s), STM_EWEDGED);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    v5_close(3, b);

    v5_open("wedge_ctl", 3, b);
    s = v5_sync(3, b, &p, &a);                                     /* 1 */
    STM_ASSERT_OK(stm_pool_fail_device(p, 2));
    STM_ASSERT_ERR(commit_failing_on(s, b, 3, 3, 0x2u), STM_EQUORUM);
    STM_ASSERT(holds_gen(b[0], 2) && holds_gen(b[1], 2) && !holds_gen(b[2], 2));
    STM_ASSERT(holds_gen(b[0], 3) && !holds_gen(b[1], 3));
    STM_ASSERT_ERR(stm_sync_remove_device(s, 1, 1), STM_EBUSY);
    STM_ASSERT_OK(stm_sync_commit(s));
    STM_ASSERT(holds_gen(b[1], 3));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 3u);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    v5_close(3, b);
}

/* The roster a change's reservation carries is the one last acknowledged,
 * and after an open that is the claim's (vote 164 AddOldRes,
 * RemoveLikeAdd). Three devices commit gen 1; a reopen claims 2 and
 * removes device 2. The reservation at 3 carries the claim's three-device
 * roster to all three devices, the leaver among them; the final at 4
 * carries the two-device roster, to all three. */
STM_TEST(sync_multi_a_change_after_a_reopen_reserves_the_claims_roster) {
    stm_bdev *b[3] = {0};
    v5_open("reopen", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);

    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &po, &auth));
    STM_ASSERT_EQ(auth, 1u);
    STM_ASSERT_OK(stm_pool_open(&po, &p));
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    STM_ASSERT_OK(stm_alloc_set_device_id(a, 0));
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));  /* 2 */
    stm_uberblock claim, res, fin;
    STM_ASSERT_OK(stm_sb_gen_read(b[0], 2, &claim, NULL));
    STM_ASSERT_OK(stm_sync_remove_device(s, 2, 1));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 3, 4 */
    for (int i = 0; i < 3; i++) {
        STM_ASSERT_OK(stm_sb_gen_read(b[i], 3, &res, NULL));
        STM_ASSERT_EQ(stm_load_le64(res.ub_roster_hash),
                      stm_load_le64(claim.ub_roster_hash));
        STM_ASSERT_OK(stm_sb_gen_read(b[i], 4, &fin, NULL));
        STM_ASSERT(stm_load_le64(fin.ub_roster_hash) !=
                   stm_load_le64(claim.ub_roster_hash));
    }
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 4u);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    v5_close(3, b);
}

/* An add's final reaches the added device first and goes no further if
 * that fails (vote 164 FinalNewFirst): an added device the commit cannot
 * write (FAULTED, or no bdev) could never hold it, so the commit refuses
 * STM_EIO before writing anything. Control, one variable away: the same
 * add, the device rejoined, commits. */
STM_TEST(sync_multi_an_added_device_it_cannot_write_refuses_the_add) {
    stm_bdev *b[4] = {0};
    v5_open("addf", 4, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    stm_pool_device nd;
    memset(&nd, 0, sizeof nd);
    nd.uuid[0]    = 4;
    nd.uuid[1]    = DEV_UUID_HI;
    nd.size_bytes = TEST_DEVICE_BYTES;
    nd.role       = STM_DEV_ROLE_DATA;
    nd.class_     = STM_DEV_CLASS_SSD;
    nd.state      = STM_DEV_STATE_ONLINE;
    nd.bdev       = b[3];
    STM_ASSERT_OK(stm_pool_add_device(p, &nd));
    STM_ASSERT_OK(stm_pool_fail_device(p, 3));
    uint64_t w0 = v5_writes(4, b);
    STM_ASSERT_ERR(stm_sync_commit(s), STM_EIO);
    STM_ASSERT_EQ(v5_writes(4, b) - w0, 0u);
    STM_ASSERT_OK(stm_pool_rejoin_device(p, 3));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT(holds_gen(b[3], 3) && !holds_gen(b[3], 2));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 3u);
    stm_sync_close(s);
    stm_alloc_close(a);
    stm_pool_close(p);
    v5_close(4, b);
}

/* A three-device pool made fresh, its first commit not yet tried. */
static void fresh_pool3(const char *tag, stm_bdev *b[3], stm_pool_open_opts *o,
                        stm_pool **p, stm_alloc **a, stm_sync **s)
{
    v5_open(tag, 3, b);
    memset(o, 0, sizeof *o);
    o->pool_uuid[0] = POOL_UUID[0];
    o->pool_uuid[1] = POOL_UUID[1];
    o->device_count = 3;
    for (size_t i = 0; i < 3; i++) {
        o->devices[i].uuid[0]    = (uint64_t)(i + 1);
        o->devices[i].uuid[1]    = DEV_UUID_HI;
        o->devices[i].size_bytes = TEST_DEVICE_BYTES;
        o->devices[i].role       = STM_DEV_ROLE_DATA;
        o->devices[i].class_     = STM_DEV_CLASS_SSD;
        o->devices[i].state      = STM_DEV_STATE_ONLINE;
        o->devices[i].bdev       = b[i];
    }
    STM_ASSERT_OK(stm_pool_open(o, p));
    uint64_t du[2] = { 1, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[0], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                   a));
    STM_ASSERT_OK(stm_sync_create(*p, *a, make_wk(), NULL, 0, s));
}

/* A pool whose first commit missed device 2: acknowledged at the quorum of
 * devices 0 and 1, device 2 holding its identity and no uberblock. */
static void missed_member_pool3(const char *tag, stm_bdev *b[3],
                                stm_pool_open_opts *o)
{
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    fresh_pool3(tag, b, o, &p, &a, &s);
    gens_obs_ctx c = { 1, 1, b[2] };
    stm_bdev_io_observer ob = { gens_obs, &c };
    stm_bdev_set_io_observer_for_test(b[2], &ob);
    STM_ASSERT_OK(stm_sync_commit(s));
    stm_bdev_set_io_observer_for_test(b[2], NULL);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(holds_gen(b[0], 1) && holds_gen(b[1], 1) && !holds_gen(b[2], 1));
}

/* Three devices of uuids 1..3, slot 2 in state st2. */
static void opts3(stm_pool_open_opts *o, stm_bdev *b[3], stm_device_state st2)
{
    memset(o, 0, sizeof *o);
    o->pool_uuid[0] = POOL_UUID[0];
    o->pool_uuid[1] = POOL_UUID[1];
    o->device_count = 3;
    for (size_t i = 0; i < 3; i++) {
        o->devices[i].uuid[0]    = (uint64_t)(i + 1);
        o->devices[i].uuid[1]    = DEV_UUID_HI;
        o->devices[i].size_bytes = TEST_DEVICE_BYTES;
        o->devices[i].role       = STM_DEV_ROLE_DATA;
        o->devices[i].class_     = STM_DEV_CLASS_SSD;
        o->devices[i].state      = i == 2 ? st2 : STM_DEV_STATE_ONLINE;
        o->devices[i].bdev       = b[i];
    }
}

/* Device i's file made anew: a blank disk at its path. */
static void blank_device(stm_bdev *b[], size_t i)
{
    stm_bdev_close(b[i]);
    unlink(g_v5_paths[i]);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
    STM_ASSERT_OK(stm_bdev_resize(b[i], TEST_DEVICE_BYTES));
}

/* Device i reopened read-only, its contents as they are. */
static void device_again(stm_bdev *b[], size_t i, bool read_only)
{
    stm_bdev_close(b[i]);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    bo.read_only = read_only;
    STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
}

static void read_only_device(stm_bdev *b[], size_t i)
{
    device_again(b, i, true);
}

/* The pool of o reopened: its devices, and device 0's allocator. */
static void reopen_pool(stm_pool_open_opts *o, stm_pool **p, stm_alloc **a)
{
    STM_ASSERT_OK(stm_pool_open(o, p));
    STM_ASSERT_OK(stm_alloc_open_blank(o->devices[0].bdev, a));
    STM_ASSERT_OK(stm_alloc_set_device_id(*a, 0));
}

/* Vote 165: a fresh pool's first commit is acknowledged at a quorum, like
 * any commit. The create wrote every device's identity, so a member the
 * commit missed is a known vote of nothing (specs/roster.tla's Init) that
 * the reopen places and claims to. Device 2's writes failing, the first
 * commit answers STM_OK from devices 0 and 1; device 2 holds its identity
 * and no uberblock; the writable reopen claims gen 2 on all three.
 * Control, one variable away: devices 1 and 2 failing, the final lands on
 * device 0 alone, short of the quorum: STM_EQUORUM. */
STM_TEST(sync_multi_a_fresh_pools_first_commit_is_acknowledged_at_a_quorum) {
    for (int two = 0; two < 2; two++) {
        stm_bdev *b[3] = {0};
        stm_pool_open_opts o;
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        fresh_pool3(two ? "fresh2" : "fresh1", b, &o, &p, &a, &s);
        gens_obs_ctx c[3] = { { 1, 1, b[0] }, { 1, 1, b[1] }, { 1, 1, b[2] } };
        stm_bdev_io_observer ob[3] = { { gens_obs, &c[0] }, { gens_obs, &c[1] },
                                       { gens_obs, &c[2] } };
        for (size_t i = two ? 1 : 2; i < 3; i++)
            stm_bdev_set_io_observer_for_test(b[i], &ob[i]);
        stm_status cs = stm_sync_commit(s);
        for (size_t i = 0; i < 3; i++) stm_bdev_set_io_observer_for_test(b[i], NULL);
        STM_ASSERT(holds_gen(b[0], 1) && !holds_gen(b[2], 1));
        stm_sync_info si;
        if (two) {
            STM_ASSERT_ERR(cs, STM_EQUORUM);
            STM_ASSERT(!holds_gen(b[1], 1));
        } else {
            STM_ASSERT_OK(cs);                                     /* 1 */
            STM_ASSERT(holds_gen(b[1], 1));
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            STM_ASSERT_EQ(si.auth_gen, 1u);
            stm_dev_identity id;
            STM_ASSERT_OK(stm_sb_identity_read(b[2], &id));
            STM_ASSERT_EQ(stm_load_le64(id.id_device_uuid[0]), 3u);
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            reopen_pool(&o, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));  /* 2 */
            STM_ASSERT(holds_gen(b[0], 2) && holds_gen(b[1], 2) &&
                       holds_gen(b[2], 2));
            if (s) {
                STM_ASSERT_OK(stm_sync_info_get(s, &si));
                STM_ASSERT(!si.read_only);
                STM_ASSERT_EQ(si.auth_gen, 2u);
            }
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Review round 1 F3: a roster change whose devices cannot reach the old
 * roster's quorum, or the new one's, refuses STM_EQUORUM before writing
 * (sync_change_reachable), and the handle stays usable; having written,
 * the commit could only fail and wedge. Two devices, device 1 FAULTED:
 * adding device 2 (the reservation needs both of the old roster's), then
 * removing device 1 (its leaver write is skipped, FAULTED). Controls, one
 * variable away: device 1 rejoined, the add commits; device 1 not
 * FAULTED, the remove commits. */
STM_TEST(sync_multi_a_change_short_of_a_quorum_refuses_before_writing) {
    for (int mode = 0; mode < 3; mode++) {
        stm_bdev *b[3] = {0};
        v5_open(mode == 0 ? "shorta" : mode == 1 ? "shortr" : "shortc", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(2, b, &p, &a);                       /* 1 */
        if (mode == 2) {
            STM_ASSERT_OK(stm_sync_remove_device(s, 1, 1));
            STM_ASSERT_OK(stm_sync_commit(s));                     /* 2, 3 */
            STM_ASSERT(holds_gen(b[0], 3) && holds_gen(b[1], 3));
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            v5_close(3, b);
            continue;
        }
        STM_ASSERT_OK(stm_pool_fail_device(p, 1));
        if (mode == 0) {
            stm_pool_device nd;
            memset(&nd, 0, sizeof nd);
            nd.uuid[0]    = 3;
            nd.uuid[1]    = DEV_UUID_HI;
            nd.size_bytes = TEST_DEVICE_BYTES;
            nd.role       = STM_DEV_ROLE_DATA;
            nd.class_     = STM_DEV_CLASS_SSD;
            nd.state      = STM_DEV_STATE_ONLINE;
            nd.bdev       = b[2];
            STM_ASSERT_OK(stm_pool_add_device(p, &nd));
        } else {
            STM_ASSERT_OK(stm_sync_remove_device(s, 1, 1));
        }
        uint64_t w0 = v5_writes(3, b);
        STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
        STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
        STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
        if (mode == 0) {
            STM_ASSERT_OK(stm_pool_rejoin_device(p, 1));
            STM_ASSERT_OK(stm_sync_commit(s));                     /* 2, 3 */
            STM_ASSERT(holds_gen(b[2], 3) && holds_gen(b[1], 2));
        }
        stm_sync_close(s);
        stm_alloc_close(a);
        stm_pool_close(p);
        v5_close(3, b);
    }
}

/* Vote 165: a member holding its identity and no uberblock is placed, a
 * known vote of nothing (gen 0), not an unknown one. The first commit
 * missed device 2, and the next one's reservation at 2 reached device 0
 * alone (devices 1 and 2 failing it): device 0 at 2, device 1 at 1,
 * device 2 at none. Gen 2 sits on one device of three, never
 * acknowledged: the scan and the reopen answer gen 1, and the claim at 2
 * reaches all three, device 2 among them. Control, one variable away:
 * device 2's identity gone (a blank disk in its place), its slot is
 * missing, an unknown vote that could hold gen 2: the scan answers gen 2
 * (vote 166: device 0's reservation could have been acknowledged there,
 * and nothing else) and the writable open refuses STM_EROFS, writing
 * nothing (vote 153 refused both STM_EIO). */
STM_TEST(sync_multi_a_reopen_claims_to_a_member_holding_no_uberblock) {
    for (int gone = 0; gone < 2; gone++) {
        stm_bdev *b[3] = {0};
        stm_pool_open_opts o;
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        fresh_pool3(gone ? "blankg" : "blank", b, &o, &p, &a, &s);
        gens_obs_ctx c2 = { 1, 99, b[2] };
        stm_bdev_io_observer o2 = { gens_obs, &c2 };
        stm_bdev_set_io_observer_for_test(b[2], &o2);
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_ERR(commit_failing_on(s, b, 3, 2, 0x2u), STM_EQUORUM);
        stm_bdev_set_io_observer_for_test(b[2], NULL);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT(holds_gen(b[0], 2) && holds_gen(b[1], 1) &&
                   !holds_gen(b[1], 2));
        STM_ASSERT(!holds_gen(b[2], 1) && !holds_gen(b[2], 2));
        if (gone) {
            blank_device(b, 2);
            o.devices[2].bdev = b[2];
        }
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status ss = stm_sync_scan_roster(b, 3, NULL, &po, &auth);
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(3, b);
        stm_status os = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        uint64_t w1 = v5_writes(3, b);
        if (gone) {
            STM_ASSERT_ERR(os, STM_EROFS);
            STM_ASSERT(s == NULL);
            STM_ASSERT_EQ(w1 - w0, 0u);
            STM_ASSERT_OK(ss);
            STM_ASSERT_EQ(auth, 2u);
        } else {
            STM_ASSERT_OK(ss);
            STM_ASSERT_EQ(auth, 1u);
            STM_ASSERT_OK(os);                                     /* 2 */
            STM_ASSERT(holds_gen(b[0], 2) && holds_gen(b[1], 2) &&
                       holds_gen(b[2], 2));
            stm_sync_info si;
            if (s) {
                STM_ASSERT_OK(stm_sync_info_get(s, &si));
                STM_ASSERT(!si.read_only);
                STM_ASSERT_EQ(si.mount_max_durable_gen, 1u);
                STM_ASSERT_EQ(si.auth_gen, 2u);
            }
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Vote 165: a slot the roster records FAULTED whose device, handed in, is
 * a blank disk put in for it holds no identity, so the slot is missing:
 * the writable open refuses STM_EROFS before any write. Control, one
 * variable away: the FAULTED device still holding its identity and its
 * uberblocks opens writable, the claim at a quorum of the others (a
 * FAULTED device takes no write). Mode 2: the same blank, every device
 * opened read-only: the read-only open mounts gen 3, writing nothing (it
 * is the only open such a pool has). */
STM_TEST(sync_multi_a_faulted_slot_handed_a_blank_disk_opens_read_only) {
    for (int mode = 0; mode < 3; mode++) {
        bool blank = mode != 0;
        stm_bdev *b[3] = {0};
        v5_open(mode == 0 ? "blankfc" : mode == 1 ? "blankf" : "blankfr", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        STM_ASSERT_OK(stm_pool_fail_device(p, 2));
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (blank) blank_device(b, 2);
        if (mode == 2)
            for (size_t i = 0; i < 3; i++) read_only_device(b, i);
        stm_pool_open_opts o;
        opts3(&o, b, STM_DEV_STATE_FAULTED);
        STM_ASSERT_OK(stm_pool_open(&o, &p));
        STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
        STM_ASSERT_OK(stm_alloc_set_device_id(a, 0));
        uint64_t w0 = v5_writes(3, b);
        stm_status os = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        if (mode == 2) {
            STM_ASSERT_OK(os);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
            stm_sync_info si;
            if (s) {
                STM_ASSERT_OK(stm_sync_info_get(s, &si));
                STM_ASSERT(si.read_only);
                STM_ASSERT_EQ(si.mount_max_durable_gen, 3u);
            }
        } else if (blank) {
            STM_ASSERT_ERR(os, STM_EROFS);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
            STM_ASSERT(s == NULL);
        } else {
            STM_ASSERT_OK(os);                                     /* 4 */
            STM_ASSERT(holds_gen(b[0], 4) && holds_gen(b[1], 4) &&
                       !holds_gen(b[2], 4));
            stm_sync_info si;
            if (s) {
                STM_ASSERT_OK(stm_sync_info_get(s, &si));
                STM_ASSERT(!si.read_only);
                STM_ASSERT_EQ(si.auth_gen, 4u);
            }
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Review round 2 F2: a fresh pool's failed first commit may have left its
 * final on some devices with no older generation beneath it; the first
 * commit fails only short of its quorum (vote 165), so devices 1 and 2
 * fail its writes and the final lands on device 0 alone. A retry after a
 * state change would write another content at gen 1 beside it, and a
 * crash between could leave a pool every open refuses. The retry wedges
 * before writing an uberblock (device 0 keeps the first final's bytes,
 * devices 1 and 2 take nothing); gen 1, on one device of three, was never
 * acknowledged, so the scan and the reopen refuse STM_EQUORUM, writing
 * nothing. Control, one variable away: no change, the retry rewrites the
 * same bytes and commits on all three. */
STM_TEST(sync_multi_a_fresh_retry_after_a_state_change_wedges) {
    for (int dirty = 0; dirty < 2; dirty++) {
        stm_bdev *b[3] = {0};
        stm_pool_open_opts o;
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        fresh_pool3(dirty ? "fretryd" : "fretryc", b, &o, &p, &a, &s);
        gens_obs_ctx c[2] = { { 1, 1, b[1] }, { 1, 1, b[2] } };
        stm_bdev_io_observer ob[2] = { { gens_obs, &c[0] }, { gens_obs, &c[1] } };
        stm_bdev_set_io_observer_for_test(b[1], &ob[0]);
        stm_bdev_set_io_observer_for_test(b[2], &ob[1]);
        STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
        stm_bdev_set_io_observer_for_test(b[1], NULL);
        stm_bdev_set_io_observer_for_test(b[2], NULL);
        STM_ASSERT(holds_gen(b[0], 1) && !holds_gen(b[1], 1) &&
                   !holds_gen(b[2], 1));
        uint8_t first[STM_UB_COPIES][STM_UB_SIZE];
        uint8_t again[STM_UB_COPIES][STM_UB_SIZE];
        q4_copy_gen(b[0], 1, true, first);
        uint64_t dp = 0;
        if (dirty) STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        stm_status rs = stm_sync_commit(s);
        q4_copy_gen(b[0], 1, true, again);
        STM_ASSERT(memcmp(first, again, sizeof first) == 0);
        if (dirty) {
            STM_ASSERT_ERR(rs, STM_EWEDGED);
            STM_ASSERT(!holds_gen(b[1], 1) && !holds_gen(b[2], 1));
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            stm_pool_open_opts po;
            uint64_t auth = 0;
            STM_ASSERT_ERR(stm_sync_scan_roster(b, 3, NULL, &po, &auth),
                           STM_EQUORUM);
            reopen_pool(&o, &p, &a);
            uint64_t w0 = v5_writes(3, b);
            STM_ASSERT_ERR(stm_sync_open(p, a, make_wk(), NULL, NULL, &s),
                           STM_EQUORUM);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
            STM_ASSERT(s == NULL);
        } else {
            STM_ASSERT_OK(rs);                                     /* 1 */
            STM_ASSERT(holds_gen(b[1], 1) && holds_gen(b[2], 1));
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Review round 2 F3: the change pre-check counts no device opened
 * read-only. Three devices, device 2 read-only (the claim confirms on 0
 * and 1: a writable session). Removing device 1 leaves a roster of devices
 * 0 and 2 whose quorum (both) device 2 cannot give: the commit refuses
 * STM_EQUORUM writing nothing, twice, the handle not wedged. Control, one
 * variable away: device 2 writable, the remove commits. */
STM_TEST(sync_multi_a_change_counts_no_read_only_device) {
    for (int ro = 0; ro < 2; ro++) {
        stm_bdev *b[3] = {0};
        v5_open(ro ? "chro" : "chrw", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (ro) read_only_device(b, 2);
        stm_pool_open_opts o;
        opts3(&o, b, STM_DEV_STATE_ONLINE);
        STM_ASSERT_OK(stm_pool_open(&o, &p));
        STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
        STM_ASSERT_OK(stm_alloc_set_device_id(a, 0));
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));  /* 2 */
        STM_ASSERT_OK(stm_sync_remove_device(s, 1, 1));
        uint64_t w0 = v5_writes(3, b);
        if (ro) {
            STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
            STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
        } else {
            STM_ASSERT_OK(stm_sync_commit(s));                     /* 3, 4 */
            STM_ASSERT(holds_gen(b[0], 4) && holds_gen(b[2], 4));
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Every read and every write of the device fails: a device off the bus. */
static void dead_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)off; (void)len;
    stm_bdev *d = ctx_;
    if (is_write) stm_bdev_inject_fail_after(d, 1);
    else stm_bdev_inject_read_fail_after(d, 1);
}

/* Every read of the device fails, counted; its writes land. */
typedef struct { stm_bdev *d; unsigned reads; } rdfail_ctx;
static void rdfail_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)off; (void)len;
    rdfail_ctx *c = ctx_;
    if (is_write) return;
    c->reads++;
    stm_bdev_inject_read_fail_after(c->d, 1);
}

/* Vote 165: a member whose labels cannot be read has no identity the open
 * can read, so its slot is missing at every gen (the gen-1 rule, a claim
 * that needed such a member, is retired): the writable open refuses
 * STM_EROFS, writing nothing. Device 2 failing every read and write: mode
 * 0, a pool whose first commit missed device 2; mode 1, the first commit
 * on all three; mode 2, after a clean reopen (gen 2 the newest); mode 4,
 * device 2's reads failing while its writes land. Control for each, one
 * variable away: device 2 readable again, the reopen is writable and its
 * claim reaches all three. Mode 3: mode 1's pool with every device opened
 * read-only mounts read-only at gen 1, writing nothing. */
STM_TEST(sync_multi_a_member_whose_labels_cannot_be_read_is_missing) {
    static const char *const tags[5] = { "unrd0", "unrd1", "unrd2", "unrd3",
                                         "unrd4" };
    for (int mode = 0; mode < 5; mode++) {
        stm_bdev *b[3] = {0};
        stm_pool_open_opts o;
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        uint64_t newest = 1;
        if (mode == 0) {
            missed_member_pool3(tags[mode], b, &o);
        } else {
            v5_open(tags[mode], 3, b);
            s = v5_sync(3, b, &p, &a);                             /* 1 */
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            if (mode == 3)
                for (size_t i = 0; i < 3; i++) read_only_device(b, i);
            opts3(&o, b, STM_DEV_STATE_ONLINE);
        }
        if (mode == 2) {
            reopen_pool(&o, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s)); /* 2 */
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            newest = 2;
        }
        rdfail_ctx rc = { b[2], 0 };
        stm_bdev_io_observer od = mode == 4
            ? (stm_bdev_io_observer){ rdfail_obs, &rc }
            : (stm_bdev_io_observer){ dead_obs, b[2] };
        stm_bdev_set_io_observer_for_test(b[2], &od);
        stm_dev_identity id;
        STM_ASSERT_ERR(stm_sb_identity_read(b[2], &id), STM_EIO);
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(3, b);
        unsigned r0 = rc.reads;
        stm_status os = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        uint64_t w1 = v5_writes(3, b);
        stm_bdev_set_io_observer_for_test(b[2], NULL);
        if (mode == 4) STM_ASSERT(rc.reads > r0);
        if (mode == 3) {
            STM_ASSERT_OK(os);
            STM_ASSERT_EQ(w1 - w0, 0u);
            stm_sync_info si;
            if (s) {
                STM_ASSERT_OK(stm_sync_info_get(s, &si));
                STM_ASSERT(si.read_only);
                STM_ASSERT_EQ(si.mount_max_durable_gen, 1u);
            }
        } else {
            STM_ASSERT_ERR(os, STM_EROFS);
            STM_ASSERT(s == NULL);
            STM_ASSERT_EQ(w1 - w0, 0u);
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            STM_ASSERT(!holds_gen(b[0], newest + 1) &&
                       !holds_gen(b[1], newest + 1) &&
                       !holds_gen(b[2], newest + 1));
            reopen_pool(&o, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
            STM_ASSERT(holds_gen(b[0], newest + 1) &&
                       holds_gen(b[1], newest + 1) &&
                       holds_gen(b[2], newest + 1));
            stm_sync_info si;
            if (s) {
                STM_ASSERT_OK(stm_sync_info_get(s, &si));
                STM_ASSERT(!si.read_only);
                STM_ASSERT_EQ(si.auth_gen, newest + 1);
            }
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* An added device opened read-only refuses the add STM_EROFS, writing
 * nothing: its identity cannot be written (stm_sb_join_device), so the
 * roster does not change and the next commit is an ordinary one (review
 * round 3 F2 had the add's commit refuse it; before that the reservation
 * went out and the final wedged the handle). Control, one variable away:
 * the added device writable joins with its identity and the add commits on
 * all three. */
STM_TEST(sync_multi_an_added_read_only_device_refuses_the_add) {
    for (int ro = 0; ro < 2; ro++) {
        stm_bdev *b[3] = {0};
        v5_open(ro ? "addro" : "addrw", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(2, b, &p, &a);                       /* 1 */
        if (ro) read_only_device(b, 2);
        stm_pool_device nd;
        memset(&nd, 0, sizeof nd);
        nd.uuid[0]    = 3;
        nd.uuid[1]    = DEV_UUID_HI;
        nd.size_bytes = TEST_DEVICE_BYTES;
        nd.role       = STM_DEV_ROLE_DATA;
        nd.class_     = STM_DEV_CLASS_SSD;
        nd.state      = STM_DEV_STATE_ONLINE;
        nd.bdev       = b[2];
        uint64_t w0 = v5_writes(3, b);
        stm_status ad = stm_pool_add_device(p, &nd);
        stm_dev_identity id;
        if (ro) {
            STM_ASSERT_ERR(ad, STM_EROFS);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
            STM_ASSERT_EQ(stm_pool_device_count(p), 2u);
            STM_ASSERT_ERR(stm_sb_identity_read(b[2], &id), STM_ENOENT);
            /* Nothing changed: the commit writes nothing. */
            STM_ASSERT_OK(stm_sync_commit(s));
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
            STM_ASSERT(holds_gen(b[0], 1) && holds_gen(b[1], 1) &&
                       !holds_gen(b[0], 3) && !holds_gen(b[2], 1));
        } else {
            STM_ASSERT_OK(ad);
            STM_ASSERT_OK(stm_sb_identity_read(b[2], &id));
            STM_ASSERT_EQ(stm_load_le64(id.id_device_uuid[0]), 3u);
            STM_ASSERT_OK(stm_sync_commit(s));                     /* 2, 3 */
            STM_ASSERT(holds_gen(b[0], 3) && holds_gen(b[1], 3) &&
                       holds_gen(b[2], 3));
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Review round 3 F3: the change pre-check counts no read-only leaver. Four
 * devices, device 3 read-only at the reopen (the claim confirms on 0..2: a
 * writable session), device 2 then FAULTED, device 3 removed: the old
 * roster's quorum (3 of 4) needs the leaver, which cannot be written. The
 * commit refuses STM_EQUORUM writing nothing, twice, not wedged. Control,
 * one variable away: device 3 writable, the remove commits on devices 0
 * and 1 with the leaver. Three devices cannot show it: a remove's old
 * quorum exceeds its new one only when the old live count is even. */
STM_TEST(sync_multi_a_read_only_leaver_counts_no_vote) {
    for (int ro = 0; ro < 2; ro++) {
        stm_bdev *b[4] = {0};
        v5_open(ro ? "lvro" : "lvrw", 4, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(4, b, &p, &a);                       /* 1 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (ro) read_only_device(b, 3);
        stm_pool_open_opts o;
        memset(&o, 0, sizeof o);
        o.pool_uuid[0] = POOL_UUID[0];
        o.pool_uuid[1] = POOL_UUID[1];
        o.device_count = 4;
        for (size_t i = 0; i < 4; i++) {
            o.devices[i].uuid[0]    = (uint64_t)(i + 1);
            o.devices[i].uuid[1]    = DEV_UUID_HI;
            o.devices[i].size_bytes = TEST_DEVICE_BYTES;
            o.devices[i].role       = STM_DEV_ROLE_DATA;
            o.devices[i].class_     = STM_DEV_CLASS_SSD;
            o.devices[i].state      = STM_DEV_STATE_ONLINE;
            o.devices[i].bdev       = b[i];
        }
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));  /* 2 */
        STM_ASSERT_OK(stm_pool_fail_device(p, 2));
        STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
        uint64_t w0 = v5_writes(4, b);
        stm_status c1 = stm_sync_commit(s);
        if (ro) {
            STM_ASSERT_ERR(c1, STM_EQUORUM);
            STM_ASSERT_ERR(stm_sync_commit(s), STM_EQUORUM);
            STM_ASSERT_EQ(v5_writes(4, b) - w0, 0u);
        } else {
            STM_ASSERT_OK(c1);                                     /* 3, 4 */
            STM_ASSERT(holds_gen(b[0], 4) && holds_gen(b[1], 4));
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(4, b);
    }
}

/* Review round 3 F4: a fresh pool's failed first commit that flushed a
 * dataset engine leaves its retry a different final (the abort frees the
 * flushed nodes, which gen 1 cannot reuse, so the retry writes them anew),
 * and the retry wedges with no caller change. The first commit fails only
 * short of its quorum (vote 165), so devices 1 and 2 fail its writes. Leg
 * 0: the final on device 0 alone, never acknowledged: the scan and the
 * reopen refuse STM_EQUORUM. Leg 1: no device took the final: the scan
 * and the reopen answer STM_ENOENT, and the pool is made again. Control,
 * one variable away from leg 0: no engine data written, the retry
 * rewrites the same final and commits on all three. */
STM_TEST(sync_multi_a_fresh_retry_after_engine_data_wedges) {
    static const char *const tags[3] = { "fdata0", "fdata1", "fdatac" };
    for (int leg = 0; leg < 3; leg++) {
        bool none = leg == 1, data = leg != 2;
        stm_bdev *b[3] = {0};
        stm_pool_open_opts o;
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        fresh_pool3(tags[leg], b, &o, &p, &a, &s);
        uint8_t plain[4096];
        for (size_t i = 0; i < sizeof plain; i++)
            plain[i] = (uint8_t)(i * 7u + 1u);
        if (data)
            STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain,
                                                sizeof plain));
        gens_obs_ctx c[3] = { { 1, 1, b[0] }, { 1, 1, b[1] }, { 1, 1, b[2] } };
        stm_bdev_io_observer ob[3] = { { gens_obs, &c[0] }, { gens_obs, &c[1] },
                                       { gens_obs, &c[2] } };
        for (size_t i = none ? 0 : 1; i < 3; i++)
            stm_bdev_set_io_observer_for_test(b[i], &ob[i]);
        stm_status r1 = stm_sync_commit(s);
        for (size_t i = 0; i < 3; i++) stm_bdev_set_io_observer_for_test(b[i], NULL);
        STM_ASSERT(r1 != STM_OK);
        STM_ASSERT_EQ(holds_gen(b[0], 1), !none);
        STM_ASSERT(!holds_gen(b[1], 1) && !holds_gen(b[2], 1));
        uint8_t first[STM_UB_COPIES][STM_UB_SIZE];
        uint8_t again[STM_UB_COPIES][STM_UB_SIZE];
        if (!none) q4_copy_gen(b[0], 1, true, first);
        stm_status r2 = stm_sync_commit(s);
        if (!none) {
            q4_copy_gen(b[0], 1, true, again);
            STM_ASSERT(memcmp(first, again, sizeof first) == 0);
        }
        if (!data) {
            STM_ASSERT_OK(r2);                                     /* 1 */
            STM_ASSERT(holds_gen(b[1], 1) && holds_gen(b[2], 1));
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            v5_close(3, b);
            continue;
        }
        STM_ASSERT_ERR(r2, STM_EWEDGED);
        STM_ASSERT(!holds_gen(b[1], 1) && !holds_gen(b[2], 1));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status ss = stm_sync_scan_roster(b, 3, NULL, &po, &auth);
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(3, b);
        stm_status os = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
        STM_ASSERT(s == NULL);
        STM_ASSERT_ERR(ss, none ? STM_ENOENT : STM_EQUORUM);
        STM_ASSERT_ERR(os, none ? STM_ENOENT : STM_EQUORUM);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Device 2 made anew: a blank disk, then (identity) joined to slot 2 as
 * create does, then (stray) one gen-1 uberblock copy with slot 2's uuid
 * written at label 0, slot 5 (gen 1's ring slot is 1): a misdirected
 * write. Returns device 2's scan status. */
static stm_status misplaced_member(stm_bdev *b[3], int identity, int stray)
{
    stm_uberblock ub;
    STM_ASSERT_OK(stm_sb_gen_read(b[0], 1, &ub, NULL));
    blank_device(b, 2);
    if (identity) {
        uint64_t du[2] = { 3, DEV_UUID_HI };
        STM_ASSERT_OK(stm_sb_join_device(b[2], POOL_UUID, du));
    }
    if (stray) {
        ub.ub_device_uuid[0] = stm_store_le64(3);
        ub.ub_device_uuid[1] = stm_store_le64(DEV_UUID_HI);
        ub.ub_device_id = stm_store_le16(2);
        STM_ASSERT_OK(stm_sb_label_write(b[2], 0, 5, &ub));
    }
    stm_uberblock sub;
    return stm_sb_mount_scan(b[2], &sub, NULL, NULL);
}

/* Vote 165: at gen 1, a member the first commit missed whose only
 * uberblock bytes are a copy outside its slot is placed by its identity.
 * Its scan answers STM_ECORRUPT with no uberblock decoded in place, so it
 * is an unknown vote, not missing: with devices 0 and 1 agreeing the
 * unknown vote moves no quorum (vote 153), and the writable open claims
 * gen 2. Mode 0: the claim reaches device 2. Mode 1: device 2's writes
 * failing, the claim confirms at the quorum of the others and the open is
 * writable (the claim needs no member). Control, one variable away from
 * mode 0: the same stray copy on a disk without the identity, its slot
 * missing: the writable open refuses STM_EROFS, writing nothing. The
 * premise asserted: device 2 scans STM_ECORRUPT in each. */
STM_TEST(sync_multi_a_member_holding_only_a_misplaced_copy_is_placed_at_gen_1) {
    static const char *const tags[3] = { "stray", "strayf", "strayc" };
    for (int mode = 0; mode < 3; mode++) {
        stm_bdev *b[3] = {0};
        stm_pool_open_opts o;
        missed_member_pool3(tags[mode], b, &o);
        STM_ASSERT_ERR(misplaced_member(b, mode != 2, 1), STM_ECORRUPT);
        o.devices[2].bdev = b[2];
        gens_obs_ctx cw = { 1, 99, b[2] };
        stm_bdev_io_observer ow = { gens_obs, &cw };
        if (mode == 1) stm_bdev_set_io_observer_for_test(b[2], &ow);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(3, b);
        stm_status os = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        uint64_t w1 = v5_writes(3, b);
        stm_bdev_set_io_observer_for_test(b[2], NULL);
        stm_sync_info si;
        if (mode == 2) {
            STM_ASSERT_ERR(os, STM_EROFS);
            STM_ASSERT(s == NULL);
            STM_ASSERT_EQ(w1 - w0, 0u);
            STM_ASSERT(!holds_gen(b[0], 2) && !holds_gen(b[1], 2));
        } else {
            STM_ASSERT_OK(os);                                     /* 2 */
            STM_ASSERT(holds_gen(b[0], 2) && holds_gen(b[1], 2));
            STM_ASSERT_EQ(holds_gen(b[2], 2), mode == 0);
            if (s) {
                STM_ASSERT_OK(stm_sync_info_get(s, &si));
                STM_ASSERT(!si.read_only);
                STM_ASSERT_EQ(si.auth_gen, 2u);
            }
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* The scan, the plain open (the writes it made) and the read-only open
 * (every device then reopened read-only), every device of o handed in. */
typedef struct {
    stm_status scan, plain, ro;
    uint64_t auth, plain_gen, plain_writes, ro_gen;
} verdicts3;
static verdicts3 open_verdicts(stm_bdev *b[3], stm_pool_open_opts *o)
{
    verdicts3 v;
    memset(&v, 0, sizeof v);
    stm_pool_open_opts po;
    v.scan = stm_sync_scan_roster(b, 3, NULL, &po, &v.auth);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    stm_sync_info si;
    reopen_pool(o, &p, &a);
    uint64_t w0 = v5_writes(3, b);
    v.plain = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    v.plain_writes = v5_writes(3, b) - w0;
    if (s && stm_sync_info_get(s, &si) == STM_OK)
        v.plain_gen = si.mount_max_durable_gen;
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    for (size_t i = 0; i < 3; i++) {
        read_only_device(b, i);
        o->devices[i].bdev = b[i];
    }
    reopen_pool(o, &p, &a);
    v.ro = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    if (s && stm_sync_info_get(s, &si) == STM_OK)
        v.ro_gen = si.mount_max_durable_gen;
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    return v;
}

/* Vote 165: a blank disk put in a slot (an in-place swap) holds no
 * identity, so its slot is missing whatever the pool's state. Gen 3 is
 * acknowledged with slot 2 ONLINE (kind 0) or FAULTED in the session
 * (kind 1); then (split) a reservation at 4 reaches device 0 alone, a
 * crash. Then slot 2's disk is swapped for a blank. No split: the
 * writable open refuses STM_EROFS, writing nothing, and the read-only open
 * mounts gen 3 from the quorum of devices 0 and 1. Split: the missing slot
 * is an unknown vote that could hold gen 4 (the same handles fit a pool
 * whose real device 2, absent, took device 0's reservation with it), and
 * device 0's reservation is the only content that could have been
 * acknowledged there: the scan answers gen 4 and the read-only open mounts
 * it (vote 166; vote 153 refused every open STM_EIO, and an open mounting
 * gen 3 could roll an acknowledged commit back); the writable open
 * refuses STM_EROFS, writing nothing. No open mounts below gen 3.
 * Control for each, one variable away: slot 2 keeps its own disk, and
 * every open answers gen 3. Replace a disk through
 * stm_sync_replace_device_online. */
STM_TEST(sync_multi_a_blank_disk_swapped_in_is_missing) {
    for (int kind = 0; kind < 2; kind++) {
        for (int split = 0; split < 2; split++) {
            for (int ctl = 0; ctl < 2; ctl++) {
                char tag[32];
                snprintf(tag, sizeof tag, "swap%d%d%d", kind, split, ctl);
                stm_bdev *b[3] = {0};
                v5_open(tag, 3, b);
                stm_pool *p = NULL;
                stm_alloc *a = NULL;
                stm_sync *s = v5_sync(3, b, &p, &a);               /* 1 */
                if (kind == 1) STM_ASSERT_OK(stm_pool_fail_device(p, 2));
                uint64_t dp = 0;
                STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
                STM_ASSERT_OK(stm_sync_commit(s));                 /* 2, 3 */
                if (split) {
                    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
                    STM_ASSERT_ERR(commit_failing_on(s, b, 3, 4, 0x6u),
                                   STM_EQUORUM);
                }
                drop_sync(&s);
                drop_alloc(&a);
                drop_pool(&p);
                STM_ASSERT(holds_gen(b[0], 3) && holds_gen(b[1], 3));
                STM_ASSERT_EQ(holds_gen(b[0], 4), split != 0);
                STM_ASSERT(!holds_gen(b[1], 4) && !holds_gen(b[2], 4));
                if (!ctl) blank_device(b, 2);
                stm_pool_open_opts o;
                opts3(&o, b, kind ? STM_DEV_STATE_FAULTED : STM_DEV_STATE_ONLINE);
                verdicts3 v = open_verdicts(b, &o);
                if (ctl) {
                    STM_ASSERT_OK(v.scan);
                    STM_ASSERT_EQ(v.auth, 3u);
                    STM_ASSERT_OK(v.plain);
                    STM_ASSERT_EQ(v.plain_gen, 3u);
                    STM_ASSERT_OK(v.ro);
                    STM_ASSERT_EQ(v.ro_gen, 4u);   /* the plain open's claim */
                } else if (!split) {
                    STM_ASSERT_OK(v.scan);
                    STM_ASSERT_EQ(v.auth, 3u);
                    STM_ASSERT_ERR(v.plain, STM_EROFS);
                    STM_ASSERT_EQ(v.plain_writes, 0u);
                    STM_ASSERT_OK(v.ro);
                    STM_ASSERT_EQ(v.ro_gen, 3u);
                } else {
                    STM_ASSERT_OK(v.scan);
                    STM_ASSERT_EQ(v.auth, 4u);
                    STM_ASSERT_ERR(v.plain, STM_EROFS);
                    STM_ASSERT_EQ(v.plain_writes, 0u);
                    STM_ASSERT_OK(v.ro);
                    STM_ASSERT_EQ(v.ro_gen, 4u);
                }
                v5_close(3, b);
            }
        }
    }
}

/* A pool of nd devices of uuids 1..nd, every slot ONLINE on b[i]. */
static void optsn(stm_pool_open_opts *o, stm_bdev *b[], size_t nd)
{
    memset(o, 0, sizeof *o);
    o->pool_uuid[0] = POOL_UUID[0];
    o->pool_uuid[1] = POOL_UUID[1];
    o->device_count = (uint16_t)nd;
    for (size_t i = 0; i < nd; i++) {
        o->devices[i].uuid[0]    = (uint64_t)(i + 1);
        o->devices[i].uuid[1]    = DEV_UUID_HI;
        o->devices[i].size_bytes = TEST_DEVICE_BYTES;
        o->devices[i].role       = STM_DEV_ROLE_DATA;
        o->devices[i].class_     = STM_DEV_CLASS_SSD;
        o->devices[i].state      = STM_DEV_STATE_ONLINE;
        o->devices[i].bdev       = b[i];
    }
}

/* Vote 163 Q1 ((ap)), roster.tla DeadOpen: a missing device declared dead
 * leaves the pool, and the pool is writable again. Three devices; gen 3
 * acknowledged; (split) a reservation at 4 on device 0 alone. Then slot 2's
 * device goes: its handle absent (gone) or a blank disk in its place. The
 * plain writable open refuses STM_EROFS, writing nothing. The dead open of
 * slot 2 mounts what the read-only open would (3; split: 4, above the gen a
 * quorum of the devices read reaches, vote 166), claims, removes slot 2 and
 * commits: auth 6 (split 7), slot 2 REMOVED, and the blank disk never
 * written. A commit after it lands; the scan over devices 0 and 1 then
 * answers that commit with slot 2 REMOVED, and the plain open of that
 * roster is writable. */
STM_TEST(sync_multi_a_dead_open_removes_a_missing_device) {
    for (int blank = 0; blank < 2; blank++) {
        for (int split = 0; split < 2; split++) {
            char tag[32];
            snprintf(tag, sizeof tag, "dead%d%d", blank, split);
            stm_bdev *b[3] = {0};
            v5_open(tag, 3, b);
            stm_pool *p = NULL;
            stm_alloc *a = NULL;
            stm_sync *s = v5_sync(3, b, &p, &a);                   /* 1 */
            uint64_t dp = 0;
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));                     /* 2, 3 */
            if (split) {
                STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
                STM_ASSERT_ERR(commit_failing_on(s, b, 3, 4, 0x6u),
                               STM_EQUORUM);
            }
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            if (blank) blank_device(b, 2);
            stm_pool_open_opts o;
            optsn(&o, b, 3);
            if (!blank) {
                o.devices[2].bdev = NULL;
                o.devices[2].state = STM_DEV_STATE_FAULTED;
            }

            reopen_pool(&o, &p, &a);
            uint64_t w0 = v5_writes(3, b);
            STM_ASSERT_ERR(stm_sync_open(p, a, make_wk(), NULL, NULL, &s),
                           STM_EROFS);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
            drop_alloc(&a);
            drop_pool(&p);

            reopen_pool(&o, &p, &a);
            stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                               UINT64_C(1) << 2, 1, NULL, &s);
            stm_test_info("[%s] dead open %d", tag, (int)st);
            STM_ASSERT_OK(st);
            stm_sync_info si;
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            STM_ASSERT_EQ(si.auth_gen, split ? 7u : 6u);
            STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                          (int)STM_DEV_STATE_REMOVED);
            STM_ASSERT(stm_sync_slot_left(s, 2));
            STM_ASSERT(!stm_sync_slot_left(s, 1));
            STM_ASSERT(!stm_sync_slot_left(s, 0));
            if (blank) STM_ASSERT_EQ(v5_writes(1, &b[2]), 0u);
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            uint64_t last = si.auth_gen;
            STM_ASSERT_EQ(last, split ? 9u : 8u);
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);

            stm_bdev *h[2] = { b[0], b[1] };
            stm_pool_open_opts po;
            uint64_t auth = 0;
            STM_ASSERT_OK(stm_sync_scan_roster(h, 2, NULL, &po, &auth));
            STM_ASSERT_EQ(auth, last);
            STM_ASSERT_EQ(po.device_count, 3u);
            STM_ASSERT_EQ((int)po.devices[2].state,
                          (int)STM_DEV_STATE_REMOVED);
            reopen_pool(&po, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
            STM_ASSERT(stm_sync_slot_left(s, 2));
            STM_ASSERT(!stm_sync_slot_left(s, 1));
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            v5_close(3, b);
        }
    }
}

/* The dead open's refusals, each writing nothing. Five devices (quorum
 * 3), slots 3 and 4 missing: no slot named (STM_EINVAL), slot 0
 * (STM_ENOTSUPPORTED), a slot past the roster or one present (STM_EINVAL),
 * slot 3 alone, slot 4 missing undeclared (STM_EROFS). Both declared, the
 * open removes both (three live); declaring slot 3 again then refuses
 * STM_EINVAL (REMOVED). Two devices, slot 1 missing: STM_EQUORUM (one of
 * two read decides nothing). Three devices, slot 2 missing, the others
 * read-only: STM_EROFS. */
STM_TEST(sync_multi_a_dead_open_refuses_what_it_cannot_declare) {
    stm_bdev *b[5] = {0};
    v5_open("deadr", 5, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(5, b, &p, &a);                           /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    stm_pool_open_opts o;
    optsn(&o, b, 5);
    for (size_t i = 3; i < 5; i++) {
        o.devices[i].bdev = NULL;
        o.devices[i].state = STM_DEV_STATE_FAULTED;
    }
    static const struct { uint64_t dead; stm_status want; } cases[] = {
        { 0,                STM_EINVAL },
        { UINT64_C(1) << 0, STM_ENOTSUPPORTED },
        { UINT64_C(1) << 5, STM_EINVAL },
        { UINT64_C(1) << 1, STM_EINVAL },
        { UINT64_C(1) << 3, STM_EROFS },
    };
    for (size_t k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(5, b);
        stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                           cases[k].dead, 1, NULL, &s);
        stm_test_info("[deadr] case %zu: %d", k, (int)st);
        STM_ASSERT_ERR(st, cases[k].want);
        STM_ASSERT_EQ(v5_writes(5, b) - w0, 0u);
        drop_alloc(&a);
        drop_pool(&p);
    }
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                     (UINT64_C(1) << 3) | (UINT64_C(1) << 4),
                                     1, NULL, &s));
    STM_ASSERT_EQ(stm_pool_live_device_count(p), 3u);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &po, &auth));
    STM_ASSERT_EQ((int)po.devices[3].state, (int)STM_DEV_STATE_REMOVED);
    STM_ASSERT_EQ((int)po.devices[4].state, (int)STM_DEV_STATE_REMOVED);
    reopen_pool(&po, &p, &a);
    STM_ASSERT_ERR(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                      UINT64_C(1) << 3, 1, NULL, &s),
                   STM_EINVAL);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(5, b);

    stm_bdev *c[3] = {0};
    v5_open("deadr2", 2, c);
    s = v5_sync(2, c, &p, &a);                                     /* 1 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    optsn(&o, c, 2);
    o.devices[1].bdev = NULL;
    o.devices[1].state = STM_DEV_STATE_FAULTED;
    reopen_pool(&o, &p, &a);
    STM_ASSERT_ERR(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                      UINT64_C(1) << 1, 1, NULL, &s),
                   STM_EQUORUM);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(2, c);

    v5_open("deadr3", 3, c);
    s = v5_sync(3, c, &p, &a);                                     /* 1 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    read_only_device(c, 0);
    read_only_device(c, 1);
    optsn(&o, c, 3);
    o.devices[2].bdev = NULL;
    o.devices[2].state = STM_DEV_STATE_FAULTED;
    reopen_pool(&o, &p, &a);
    uint64_t w0 = v5_writes(3, c);
    STM_ASSERT_ERR(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                      UINT64_C(1) << 2, 1, NULL, &s),
                   STM_EROFS);
    STM_ASSERT_EQ(v5_writes(3, c) - w0, 0u);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, c);
}

/* roster.tla OwnRoster with a dead device: the dead open's removal crashes
 * with its final (slot 2 REMOVED) on device 0 alone (device 1's write of
 * gen 6 fails): STM_EQUORUM, the session closed. Handed devices 0 and 1,
 * the scan answers the removal's reservation at 5: the final has one
 * holder of the two its roster keeps. Counted in the roster with slot 2,
 * the missing vote made the final possible, that roster's pick took it
 * and refused, the other roster's took the reservation, and the pool
 * never opened again (roster_dead_ownx_buggy.cfg). The dead open again
 * then claims at 6 and removes slot 2: auth 8. */
STM_TEST(sync_multi_a_dead_open_reopens_after_its_removal_crashed) {
    stm_bdev *b[3] = {0};
    v5_open("deadc", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    stm_pool_open_opts o;
    optsn(&o, b, 3);
    o.devices[2].bdev = NULL;
    o.devices[2].state = STM_DEV_STATE_FAULTED;
    reopen_pool(&o, &p, &a);
    rr_obs_ctx c = { 6, STM_UB_COPIES, b[1] };
    stm_bdev_io_observer ob = { rr_obs, &c };
    stm_bdev_set_io_observer_for_test(b[1], &ob);
    stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                       UINT64_C(1) << 2, 1, NULL, &s);
    stm_bdev_set_io_observer_for_test(b[1], NULL);
    stm_test_info("[deadc] the dead open, final failing on device 1: %d",
                  (int)st);
    STM_ASSERT_ERR(st, STM_EQUORUM);
    drop_alloc(&a);
    drop_pool(&p);
    uint64_t g0 = 0, g1 = 0; uint16_t c0 = 0, c1 = 0; size_t l0 = 0, l1 = 0;
    q4_newest(b[0], &g0, &c0, &l0);
    q4_newest(b[1], &g1, &c1, &l1);
    STM_ASSERT_EQ(g0, 6u);
    STM_ASSERT_EQ(l0, 2u);
    STM_ASSERT_EQ(g1, 5u);
    STM_ASSERT_EQ(l1, 3u);

    stm_bdev *h[2] = { b[0], b[1] };
    stm_pool_open_opts po;
    uint64_t auth = 0;
    st = stm_sync_scan_roster(h, 2, NULL, &po, &auth);
    stm_test_info("[deadc] scan without device 2: %d, auth %llu", (int)st,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(auth, 5u);
    STM_ASSERT_EQ((int)po.devices[2].state, (int)STM_DEV_STATE_FAULTED);
    STM_ASSERT(po.devices[2].bdev == NULL);
    reopen_pool(&po, &p, &a);
    STM_ASSERT_OK(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                     UINT64_C(1) << 2, 1, NULL, &s));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 8u);
    STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                  (int)STM_DEV_STATE_REMOVED);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);
}

/* Vote 165: after gen 1, a member holding its identity whose only
 * uberblock bytes are a copy outside its slot is placed, and its scan
 * (STM_ECORRUPT, no uberblock decoded in place) makes it an unknown vote,
 * not a known vote of nothing. Gen 3 acknowledged on all three, then
 * (split) a reservation at 4 reaching device 0 alone; device 2 then
 * rejoined (its labels cleared, its identity written) and the stray copy
 * put on it. No split: the unknown vote moves no quorum (vote 153) and the
 * writable open claims gen 4 on all three, device 2 among them; control,
 * one variable away: the same stray copy on a disk without the identity,
 * its slot missing: STM_EROFS, writing nothing. Split: the unknown vote
 * could hold gen 4, and device 0's reservation is the only content that
 * could have been acknowledged there: the scan answers gen 4, and the
 * open, leaning on the unknown vote though no slot is missing, refuses
 * writable STM_EROFS, writing nothing (vote 166; vote 153 refused both
 * STM_EIO); control, one variable away: no stray copy, device 2 a known vote of
 * nothing, gen 4 sits on one device of three and the open mounts gen 3,
 * its claim at 4 reaching all three. The premise asserted: device 2
 * scans STM_ECORRUPT with the stray copy, STM_ENOENT without. */
STM_TEST(sync_multi_a_member_holding_only_a_misplaced_copy_is_an_unknown_vote) {
    for (int split = 0; split < 2; split++) {
        for (int ctl = 0; ctl < 2; ctl++) {
            char tag[32];
            snprintf(tag, sizeof tag, "mis%d%d", split, ctl);
            stm_bdev *b[3] = {0};
            v5_open(tag, 3, b);
            stm_pool *p = NULL;
            stm_alloc *a = NULL;
            stm_sync *s = v5_sync(3, b, &p, &a);                   /* 1 */
            uint64_t dp = 0;
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));                     /* 2, 3 */
            if (split) {
                STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
                STM_ASSERT_ERR(commit_failing_on(s, b, 3, 4, 0x6u),
                               STM_EQUORUM);
            }
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            STM_ASSERT_EQ(holds_gen(b[0], 4), split != 0);
            STM_ASSERT(holds_gen(b[1], 3) && !holds_gen(b[1], 4));
            int identity = split || !ctl, stray = !split || !ctl;
            STM_ASSERT_ERR(misplaced_member(b, identity, stray),
                           stray ? STM_ECORRUPT : STM_ENOENT);
            stm_pool_open_opts o;
            opts3(&o, b, STM_DEV_STATE_ONLINE);
            stm_pool_open_opts po;
            uint64_t auth = 0;
            stm_status ss = stm_sync_scan_roster(b, 3, NULL, &po, &auth);
            reopen_pool(&o, &p, &a);
            uint64_t w0 = v5_writes(3, b);
            stm_status os = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
            uint64_t w1 = v5_writes(3, b);
            bool opens = split ? ctl != 0 : !ctl;
            if (opens) {
                STM_ASSERT_OK(ss);
                STM_ASSERT_EQ(auth, 3u);
                STM_ASSERT_OK(os);                                 /* 4 */
                STM_ASSERT(holds_gen(b[0], 4) && holds_gen(b[1], 4) &&
                           holds_gen(b[2], 4));
                stm_sync_info si;
                if (s) {
                    STM_ASSERT_OK(stm_sync_info_get(s, &si));
                    STM_ASSERT(!si.read_only);
                    STM_ASSERT_EQ(si.mount_max_durable_gen, 3u);
                    STM_ASSERT_EQ(si.auth_gen, 4u);
                }
            } else {
                STM_ASSERT_ERR(os, STM_EROFS);
                STM_ASSERT(s == NULL);
                STM_ASSERT_EQ(w1 - w0, 0u);
                STM_ASSERT(!holds_gen(b[1], 4) && !holds_gen(b[2], 4));
                STM_ASSERT_OK(ss);
                STM_ASSERT_EQ(auth, split ? 4u : 3u);
            }
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            v5_close(3, b);
        }
    }
}

/* OPEN-BUGS (be): a new block's replicas go to the slots holding an
 * allocator and a device, not replica i to slot i. Three devices,
 * mirror(2): once device 1 leaves, by evacuation and
 * stm_sync_finish_evacuation (way 0, how an online replace ends) or by
 * stm_sync_remove_device of a drained device (way 1), a write lands on
 * devices 0 and 2, commits and reads back, as does its chunk migrated
 * cold (content-addressed); it answered STM_EINVAL.
 * Device 1 present but its allocator never attached (way 3) takes none
 * either. Control, one variable away (way 2): device 1 stays, and the
 * same write lands on devices 0 and 1. */
STM_TEST(sync_multi_a_device_that_left_takes_no_replica) {
    for (int way = 0; way < 4; way++) {
        static const char *const tag[4] = { "left_ev", "left_rm", "left_no",
                                            "left_na" };
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        stm_pool *pool = NULL; stm_sync *s = NULL;
        if (way == 3) {
            make_paths(tag[way]);
            open_multi_allocs(bds, as);
            pool = make_multi_pool(bds);
            stm_redundancy_profile prof = { .kind = STM_RED_MIRROR, .mirror_n = 2 };
            STM_ASSERT_OK(stm_sync_create(pool, as[0], make_wk(), &prof, 0, &s));
            STM_ASSERT_OK(stm_sync_attach_alloc(s, 2, as[2]));
        } else {
            setup_mirror_pool(2, tag[way], bds, as, &pool, &s);
        }
        STM_ASSERT_OK(stm_sync_commit(s));
        if (way == 0) {
            STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 1, 2));
            STM_ASSERT_OK(stm_sync_commit(s));
            uint64_t o = 0, nw = 0;
            STM_ASSERT_ERR(stm_sync_evacuation_step(s, 1, 2, &o, &nw), STM_ENOENT);
            STM_ASSERT_OK(stm_sync_commit(s));
            STM_ASSERT_OK(stm_sync_finish_evacuation(s, 1));
            STM_ASSERT_OK(stm_sync_commit(s));
        } else if (way == 1) {
            STM_ASSERT_OK(stm_sync_remove_device(s, 1, 2));
            STM_ASSERT_OK(stm_sync_commit(s));
        }
        uint8_t plain[4096], back[4096];
        for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)(i * 7u);
        STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
        stm_extent_record e;
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
        STM_ASSERT_EQ((int)e.n_replicas, 2);
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[0]), 0u);
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[1]), way == 2 ? 1u : 2u);
        STM_ASSERT_OK(stm_sync_commit(s));
        size_t got = 0;
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_read_extent(s, 1u, 1u, 0u, back, sizeof back, &got));
        STM_ASSERT_EQ(got, sizeof back);
        STM_ASSERT_EQ(memcmp(back, plain, sizeof plain), 0);
        /* A content-addressed chunk is placed the same way. */
        STM_ASSERT_OK(stm_sync_migrate_to_cold(s, 1u, 1u));
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
        STM_ASSERT_EQ(e.kind, STM_EXTENT_KIND_COLD);
        stm_cas_record cr;
        memset(&cr, 0, sizeof cr);
        STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), e.content_hash, &cr));
        STM_ASSERT_EQ((int)cr.n_replicas, 2);
        STM_ASSERT_EQ(stm_paddr_device(cr.paddrs[0]), 0u);
        STM_ASSERT_EQ(stm_paddr_device(cr.paddrs[1]), way == 2 ? 1u : 2u);
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_read_extent(s, 1u, 1u, 0u, back, sizeof back, &got));
        STM_ASSERT_EQ(memcmp(back, plain, sizeof plain), 0);
        teardown_mirror_pool(bds, as, pool, s);
    }
}

/* OPEN-BUGS (bf), vote 166 Q2: a block on a slot that left is a ghost.
 * Three devices, mirror(2): a file written (replicas on devices 0 and 1),
 * then device 1 evacuated to device 2 and finished, as
 * stm_sync_replace_device_online ends: its record still names device 1
 * (the premise asserted). The file reads (device 0's copy); its reflink,
 * a scrub and an overwrite pass device 1's block over, and every commit
 * answers STM_OK, the scrub charging nothing. Before: the overwrite and
 * every commit after it answered STM_EWEDGED (sync_drop_paddr_locked
 * refused the slot with no allocator STM_EINVAL), the reflink STM_ECORRUPT,
 * and the scrub charged the extent unrepairable. Control, one variable
 * away: device 1 stays, and the same steps count its block. */
STM_TEST(sync_multi_a_block_on_a_slot_that_left_is_a_ghost) {
    for (int left = 0; left < 2; left++) {
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        stm_pool *pool = NULL; stm_sync *s = NULL;
        setup_mirror_pool(2, left ? "ghost1" : "ghost0", bds, as, &pool, &s);
        STM_ASSERT_OK(stm_sync_commit(s));
        uint8_t plain[4096], next[4096], back[4096];
        for (size_t i = 0; i < sizeof plain; i++) {
            plain[i] = (uint8_t)(i * 7u);
            next[i] = (uint8_t)(i * 11u + 3u);
        }
        STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
        STM_ASSERT_OK(stm_sync_commit(s));
        if (left) {
            STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 1, 2));
            STM_ASSERT_OK(stm_sync_commit(s));
            size_t steps = 0;
            for (;;) {
                uint64_t o = 0, nw = 0;
                stm_status es = stm_sync_evacuation_step(s, 1, 2, &o, &nw);
                if (es == STM_ENOENT) break;
                STM_ASSERT_OK(es);
                steps++;
            }
            STM_ASSERT(steps > 0);
            STM_ASSERT_OK(stm_sync_commit(s));
            STM_ASSERT_OK(stm_sync_finish_evacuation(s, 1));
            STM_ASSERT_OK(stm_sync_commit(s));
        }
        stm_extent_record e;
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
        STM_ASSERT_EQ((int)e.n_replicas, 2);
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[0]), 0u);
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[1]), 1u);
        size_t got = 0;
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_read_extent(s, 1u, 1u, 0u, back, sizeof back, &got));
        STM_ASSERT_EQ(memcmp(back, plain, sizeof plain), 0);

        bool changed = false;
        STM_ASSERT_OK(stm_sync_reflink(s, 1u, 1u, 1u, 2u, &changed));
        STM_ASSERT(changed);
        STM_ASSERT_OK(stm_sync_commit(s));

        stm_scrub *sc = NULL;
        STM_ASSERT_OK(stm_scrub_create(s, &sc));
        STM_ASSERT_OK(stm_sync_scrub_install_production_cb(s, sc));
        STM_ASSERT_OK(stm_scrub_start(sc));
        stm_scrub_status st;
        memset(&st, 0, sizeof st);
        for (int i = 0; i < 65536; i++) {
            STM_ASSERT_OK(stm_scrub_step(sc));
            STM_ASSERT_OK(stm_scrub_status_get(sc, &st));
            if (st.state == STM_SCRUB_STATE_COMPLETED) break;
        }
        STM_ASSERT_EQ((int)st.state, (int)STM_SCRUB_STATE_COMPLETED);
        STM_ASSERT(st.blocks_verified > 0);
        STM_ASSERT_EQ(st.blocks_unrepairable, 0u);
        STM_ASSERT_EQ(st.blocks_repaired, 0u);
        stm_scrub_close(sc);
        STM_ASSERT_OK(stm_sync_commit(s));

        STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, next, sizeof next));
        STM_ASSERT_OK(stm_sync_commit(s));
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_read_extent(s, 1u, 1u, 0u, back, sizeof back, &got));
        STM_ASSERT_EQ(memcmp(back, next, sizeof next), 0);
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_read_extent(s, 1u, 2u, 0u, back, sizeof back, &got));
        STM_ASSERT_EQ(memcmp(back, plain, sizeof plain), 0);
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[1]), left ? 2u : 1u);
        teardown_mirror_pool(bds, as, pool, s);
    }
}

/* OPEN-BUGS (bg): a removal keeps the pool's mirror width. Three devices,
 * mirror(3): stm_sync_remove_device of device 2 with floor 1 refuses
 * STM_EINVAL, writing nothing, and so does stm_sync_finish_evacuation of
 * it (its evacuation begun by the pool primitive at floor 1). Before, the
 * remove and its commit answered STM_OK and every open after refused
 * STM_ECORRUPT (sync_redundancy_decode: a mirror wider than the live
 * devices). Control, one variable away: mirror(2), the remove commits and
 * the scan's pool over devices 0 and 1 opens writable. */
STM_TEST(sync_multi_a_removal_keeps_the_mirror_width) {
    for (int mn = 2; mn <= 3; mn++) {
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        stm_pool *pool = NULL; stm_sync *s = NULL;
        setup_mirror_pool((uint8_t)mn, mn == 2 ? "mw2" : "mw3", bds, as,
                          &pool, &s);
        uint64_t w0 = total_writes1(bds[0]) + total_writes1(bds[1]) +
                      total_writes1(bds[2]);
        stm_status rm = stm_sync_remove_device(s, 2, 1);
        stm_test_info("[mirror(%d)] remove: %d", mn, (int)rm);
        if (mn == 3) {
            STM_ASSERT_ERR(rm, STM_EINVAL);
            STM_ASSERT_EQ(total_writes1(bds[0]) + total_writes1(bds[1]) +
                          total_writes1(bds[2]) - w0, 0u);
            STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 2, 1));
            STM_ASSERT_ERR(stm_sync_finish_evacuation(s, 2), STM_EINVAL);
            teardown_mirror_pool(bds, as, pool, s);
            continue;
        }
        STM_ASSERT_OK(rm);
        STM_ASSERT_OK(stm_sync_commit(s));
        teardown_mirror_pool_keep(bds, as, pool, s);
        open_bdevs(bds);
        stm_bdev *h[2] = { bds[0], bds[1] };
        stm_pool_open_opts po;
        uint64_t auth = 0;
        STM_ASSERT_OK(stm_sync_scan_roster(h, 2, NULL, &po, &auth));
        stm_pool *p2 = NULL; stm_alloc *a2 = NULL; stm_sync *s2 = NULL;
        reopen_pool(&po, &p2, &a2);
        STM_ASSERT_OK(stm_sync_open(p2, a2, make_wk(), NULL, NULL, &s2));
        drop_sync(&s2);
        drop_alloc(&a2);
        drop_pool(&p2);
        close_bdevs(bds);
        unlink_paths();
    }
}

/* The pool of make_multi_pool with slot `gone` FAULTED and no device. */
static stm_pool *multi_pool_without(stm_bdev *bds[NDEV], size_t gone)
{
    stm_pool_open_opts o;
    memset(&o, 0, sizeof o);
    o.pool_uuid[0] = POOL_UUID[0];
    o.pool_uuid[1] = POOL_UUID[1];
    o.device_count = NDEV;
    for (size_t i = 0; i < NDEV; i++) {
        o.devices[i].uuid[0]    = DEV_UUID_LO[i];
        o.devices[i].uuid[1]    = DEV_UUID_HI;
        o.devices[i].size_bytes = g_dev_bytes;
        o.devices[i].role       = STM_DEV_ROLE_DATA;
        o.devices[i].class_     = STM_DEV_CLASS_SSD;
        o.devices[i].state      = i == gone ? STM_DEV_STATE_FAULTED
                                            : STM_DEV_STATE_ONLINE;
        o.devices[i].bdev       = i == gone ? NULL : bds[i];
    }
    stm_pool *p = NULL;
    STM_ASSERT_OK(stm_pool_open(&o, &p));
    return p;
}

/* Vote 166 Q2 with the dead open: the dead device's blocks are ghosts.
 * Three devices, mirror(2): a file written (replicas on devices 0 and 1).
 * Device 1 then gone, declared dead: the open removes it and drops its
 * tree from the roots object (device 2's stays), the file reads (device
 * 0's copy) while its record still names device 1, an overwrite and its
 * commit land (the old block on device 1 passed over), its new replicas
 * go to devices 0 and 2, and a scrub completes charging nothing; the
 * scan's pool over devices 0 and 2 then opens writable and reads the
 * overwrite. Mirror(3), device 2 gone: the dead open refuses STM_EINVAL,
 * writing nothing: two live devices cannot hold a mirror of three
 * (OPEN-BUGS (bg)). */
STM_TEST(sync_multi_a_dead_open_leaves_ghosts_of_the_dead_devices_blocks) {
    for (int mn = 2; mn <= 3; mn++) {
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        stm_pool *pool = NULL; stm_sync *s = NULL;
        setup_mirror_pool((uint8_t)mn, mn == 2 ? "deadg2" : "deadg3", bds,
                          as, &pool, &s);
        uint8_t plain[4096], next[4096], back[4096];
        for (size_t i = 0; i < sizeof plain; i++) {
            plain[i] = (uint8_t)(i * 7u);
            next[i] = (uint8_t)(i * 11u + 3u);
        }
        STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, plain, sizeof plain));
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT(stm_sync_roots_has_for_test(s, 1));
        STM_ASSERT(stm_sync_roots_has_for_test(s, 2));
        teardown_mirror_pool_keep(bds, as, pool, s);
        s = NULL;

        size_t gone = mn == 2 ? 1u : 2u;
        open_bdevs(bds);
        pool = multi_pool_without(bds, gone);
        stm_alloc *a0 = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[0], &a0));
        STM_ASSERT_OK(stm_alloc_set_device_id(a0, 0));
        uint64_t w0 = total_writes1(bds[0]) + total_writes1(bds[1]) +
                      total_writes1(bds[2]);
        stm_status st = stm_sync_open_dead(pool, a0, make_wk(), NULL, NULL,
                                           UINT64_C(1) << gone, 1, NULL, &s);
        stm_test_info("[mirror(%d)] dead open of slot %zu: %d", mn, gone,
                      (int)st);
        if (mn == 3) {
            STM_ASSERT_ERR(st, STM_EINVAL);
            STM_ASSERT_EQ(total_writes1(bds[0]) + total_writes1(bds[1]) +
                          total_writes1(bds[2]) - w0, 0u);
            stm_alloc_close(a0);
            stm_pool_close(pool);
            close_bdevs(bds);
            unlink_paths();
            continue;
        }
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ((int)stm_pool_device_info(pool, 1)->state,
                      (int)STM_DEV_STATE_REMOVED);
        STM_ASSERT(!stm_sync_roots_has_for_test(s, 1));
        STM_ASSERT(stm_sync_roots_has_for_test(s, 2));
        stm_alloc *a2 = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[2], &a2));
        STM_ASSERT_OK(stm_alloc_set_device_id(a2, 2));
        STM_ASSERT_OK(stm_sync_attach_alloc(s, 2, a2));

        stm_extent_record e;
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[1]), 1u);
        size_t got = 0;
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_read_extent(s, 1u, 1u, 0u, back, sizeof back, &got));
        STM_ASSERT_EQ(memcmp(back, plain, sizeof plain), 0);
        STM_ASSERT_OK(stm_sync_write_extent(s, 1u, 1u, 0u, next, sizeof next));
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1u, 1u, 0u, &e));
        STM_ASSERT_EQ((int)e.n_replicas, 2);
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[0]), 0u);
        STM_ASSERT_EQ(stm_paddr_device(e.paddrs[1]), 2u);

        stm_scrub *sc = NULL;
        STM_ASSERT_OK(stm_scrub_create(s, &sc));
        STM_ASSERT_OK(stm_sync_scrub_install_production_cb(s, sc));
        STM_ASSERT_OK(stm_scrub_start(sc));
        stm_scrub_status ss;
        memset(&ss, 0, sizeof ss);
        for (int i = 0; i < 65536; i++) {
            STM_ASSERT_OK(stm_scrub_step(sc));
            STM_ASSERT_OK(stm_scrub_status_get(sc, &ss));
            if (ss.state == STM_SCRUB_STATE_COMPLETED) break;
        }
        STM_ASSERT_EQ((int)ss.state, (int)STM_SCRUB_STATE_COMPLETED);
        STM_ASSERT(ss.blocks_verified > 0);
        STM_ASSERT_EQ(ss.blocks_unrepairable, 0u);
        stm_scrub_close(sc);
        STM_ASSERT_OK(stm_sync_commit(s));
        stm_sync_close(s);
        stm_alloc_close(a2);
        stm_alloc_close(a0);
        stm_pool_close(pool);
        close_bdevs(bds);

        open_bdevs(bds);
        stm_bdev *h[2] = { bds[0], bds[2] };
        stm_pool_open_opts po;
        uint64_t auth = 0;
        STM_ASSERT_OK(stm_sync_scan_roster(h, 2, NULL, &po, &auth));
        STM_ASSERT_EQ((int)po.devices[1].state, (int)STM_DEV_STATE_REMOVED);
        stm_pool *p2 = NULL; stm_alloc *b0 = NULL; stm_sync *s2 = NULL;
        reopen_pool(&po, &p2, &b0);
        STM_ASSERT_OK(stm_sync_open(p2, b0, make_wk(), NULL, NULL, &s2));
        stm_alloc *b2 = NULL;
        STM_ASSERT_OK(stm_alloc_open_blank(bds[2], &b2));
        STM_ASSERT_OK(stm_alloc_set_device_id(b2, 2));
        STM_ASSERT_OK(stm_sync_attach_alloc(s2, 2, b2));
        memset(back, 0, sizeof back);
        STM_ASSERT_OK(stm_sync_read_extent(s2, 1u, 1u, 0u, back, sizeof back, &got));
        STM_ASSERT_EQ(memcmp(back, next, sizeof next), 0);
        drop_sync(&s2);
        stm_alloc_close(b2);
        drop_alloc(&b0);
        drop_pool(&p2);
        close_bdevs(bds);
        unlink_paths();
    }
}

/* Every write of the device fails; its reads land. */
static void wrfail_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)off; (void)len;
    stm_bdev *d = ctx_;
    if (is_write) stm_bdev_inject_fail_after(d, 1);
}

/* Every ring slot of every label of d fails its reads; slot 63, the
 * identity, reads: a device placed whose ring the scan cannot read. */
static void ring_unreadable(stm_bdev *d)
{
    uint64_t lo[STM_LABELS_PER_DEVICE];
    STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
    for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++)
        stm_bdev_inject_read_range(d, lo[li],
                                   lo[li] + (uint64_t)STM_UB_MIRROR_SLOT * STM_UB_SIZE,
                                   -1, STM_EIO);
}

/* A pool of nd devices whose gen 3 every device holds and whose gen 4, a
 * reservation, device 0 alone. */
static void level_fixture(const char *tag, size_t nd, stm_bdev *b[])
{
    v5_open(tag, nd, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(nd, b, &p, &a);                          /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(commit_failing_on(s, b, nd, 4, (1u << nd) - 2u),
                   STM_EQUORUM);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(holds_gen(b[0], 4));
    for (size_t i = 1; i < nd; i++) STM_ASSERT(!holds_gen(b[i], 4));
}

/* Review round 1 F1, roster.tla DeadLevels: a dead open whose pick takes a
 * gen above the one a quorum of the devices read reaches (4, on the vote
 * of the slot it declares) first writes that content at its own gen to
 * the live devices until a quorum holds it, and claims only then. A
 * declared device may come back (nothing records the declaration before
 * its removal), so a claim cut on device 0 alone, written straight above, left device 0 two
 * past every gen a quorum held when the declared device came back, and
 * every open refused STM_EIO. Three devices, slot 2 missing; device 1's
 * writes failing (a power cut after device 0's): the dead open answers
 * STM_EQUORUM and device 0 holds no gen 5. Device 2 back: the scan answers
 * gen 3 and the plain open is writable. Control, one variable away, the
 * same dead open with device 1 writable: it levels gen 4 onto device 1,
 * claims at 5, removes slot 2 and commits (auth 7). */
STM_TEST(sync_multi_a_dead_open_levels_before_it_claims_above) {
    stm_bdev *b[3] = {0};
    level_fixture("lvl3", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    stm_pool_open_opts o;
    optsn(&o, b, 3);
    o.devices[2].bdev = NULL;
    o.devices[2].state = STM_DEV_STATE_FAULTED;
    stm_bdev_io_observer wo = { wrfail_obs, b[1] };
    stm_bdev_set_io_observer_for_test(b[1], &wo);
    reopen_pool(&o, &p, &a);
    STM_ASSERT_ERR(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                      UINT64_C(1) << 2, 1, NULL, &s),
                   STM_EQUORUM);
    stm_bdev_set_io_observer_for_test(b[1], NULL);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(!holds_gen(b[0], 5));

    stm_bdev *h[3] = { b[0], b[1], b[2] };
    stm_pool_open_opts po;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(h, 3, NULL, &po, &auth));
    STM_ASSERT_EQ(auth, 3u);
    optsn(&o, b, 3);
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);

    level_fixture("lvl3c", 3, b);
    optsn(&o, b, 3);
    o.devices[2].bdev = NULL;
    o.devices[2].state = STM_DEV_STATE_FAULTED;
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                     UINT64_C(1) << 2, 1, NULL, &s));
    STM_ASSERT(holds_gen(b[1], 4));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, 7u);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);
}

/* The same over five devices, slot 4 missing and declared, the writes of
 * devices 1 to 3 failing at the dead open: (undeclared) device 3 placed by
 * its identity, its ring unreadable, an unknown vote the dead open does
 * not declare; (both) slot 3 missing too and declared with 4, then back.
 * The dead open answers STM_EQUORUM, device 0 holds no gen 5; with device
 * 3 reading again the scan over devices 0 to 3 answers gen 3 and the dead
 * open of slot 4 alone removes it. */
STM_TEST(sync_multi_a_dead_open_levels_past_votes_that_come_back) {
    for (int both = 0; both < 2; both++) {
        char tag[32];
        snprintf(tag, sizeof tag, "lvl5%d", both);
        stm_bdev *b[5] = {0};
        level_fixture(tag, 5, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        stm_pool_open_opts o;
        optsn(&o, b, 5);
        uint64_t dead = UINT64_C(1) << 4;
        o.devices[4].bdev = NULL;
        o.devices[4].state = STM_DEV_STATE_FAULTED;
        if (both) {
            o.devices[3].bdev = NULL;
            o.devices[3].state = STM_DEV_STATE_FAULTED;
            dead |= UINT64_C(1) << 3;
        } else {
            ring_unreadable(b[3]);
        }
        stm_bdev_io_observer wo[4];
        for (int i = 1; i <= 3; i++) {
            wo[i] = (stm_bdev_io_observer){ wrfail_obs, b[i] };
            stm_bdev_set_io_observer_for_test(b[i], &wo[i]);
        }
        reopen_pool(&o, &p, &a);
        STM_ASSERT_ERR(stm_sync_open_dead(p, a, make_wk(), NULL, NULL, dead,
                                          1, NULL, &s),
                       STM_EQUORUM);
        for (int i = 1; i <= 3; i++)
            stm_bdev_set_io_observer_for_test(b[i], NULL);
        stm_bdev_inject_read_range_clear(b[3]);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT(!holds_gen(b[0], 5));

        stm_bdev *h[4] = { b[0], b[1], b[2], b[3] };
        stm_pool_open_opts po;
        uint64_t auth = 0;
        STM_ASSERT_OK(stm_sync_scan_roster(h, 4, NULL, &po, &auth));
        STM_ASSERT_EQ(auth, 3u);
        optsn(&o, b, 5);
        o.devices[4].bdev = NULL;
        o.devices[4].state = STM_DEV_STATE_FAULTED;
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                         UINT64_C(1) << 4, 1, NULL, &s));
        STM_ASSERT_EQ((int)stm_pool_device_info(p, 4)->state,
                      (int)STM_DEV_STATE_REMOVED);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(5, b);
    }
}

/* A dead open refuses a read-only survivor before writing anything: its
 * claim could not reach that device, and a claim acknowledged short of it
 * (or refused STM_EROFS after it landed on the others) leaves a gen no
 * quorum holds once the declared device comes back. Three devices, gen 4
 * on device 0 alone, slot 2 missing, device 1 read-only: STM_EROFS and no
 * write. Control: device 1 writable, the dead open removes slot 2. A
 * device never written counts no survivor (the next test). */
STM_TEST(sync_multi_a_dead_open_refuses_a_read_only_survivor) {
    stm_bdev *b[3] = {0};
    level_fixture("rosurv", 3, b);
    for (int ro = 1; ro >= 0; ro--) {
        stm_bdev_close(b[1]);
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        bo.read_only = ro != 0;
        STM_ASSERT_OK(stm_bdev_open(g_v5_paths[1], &bo, &b[1]));
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        stm_pool_open_opts o;
        optsn(&o, b, 3);
        o.devices[2].bdev = NULL;
        o.devices[2].state = STM_DEV_STATE_FAULTED;
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(2, b);
        stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                           UINT64_C(1) << 2, 1, NULL, &s);
        if (ro) {
            STM_ASSERT_ERR(st, STM_EROFS);
            STM_ASSERT_EQ(v5_writes(2, b) - w0, 0u);
            STM_ASSERT(!holds_gen(b[0], 5));
        } else {
            STM_ASSERT_OK(st);
            STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                          (int)STM_DEV_STATE_REMOVED);
            drop_sync(&s);
        }
        drop_alloc(&a);
        drop_pool(&p);
    }
    v5_close(3, b);
}

/* Devices the dead open never writes need not take writes: (blank) the
 * declared slot handed a read-only blank disk; (faulted) five devices,
 * slot 1 failed and committed FAULTED, then handed its device read-only,
 * slot 4 missing and declared. Each dead open removes the declared slot. */
STM_TEST(sync_multi_a_dead_open_counts_no_unwritten_read_only_device) {
    for (int leg = 0; leg < 2; leg++) {
        char tag[32];
        snprintf(tag, sizeof tag, "rounw%d", leg);
        size_t nd = leg ? 5 : 3;
        uint16_t dd = (uint16_t)(nd - 1);
        stm_bdev *b[5] = {0};
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        if (leg == 0) {
            level_fixture(tag, nd, b);
        } else {
            v5_open(tag, nd, b);
            s = v5_sync(nd, b, &p, &a);                             /* 1 */
            STM_ASSERT_OK(stm_pool_fail_device(p, 1));
            STM_ASSERT_OK(stm_sync_commit(s));                      /* 2, 3 */
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
        }
        stm_pool_open_opts o;
        if (leg == 0) {
            blank_device(b, dd);
            read_only_device(b, dd);
            optsn(&o, b, nd);
        } else {
            read_only_device(b, 1);
            optsn(&o, b, nd);
            o.devices[1].state = STM_DEV_STATE_FAULTED;
            o.devices[dd].bdev = NULL;
            o.devices[dd].state = STM_DEV_STATE_FAULTED;
        }
        reopen_pool(&o, &p, &a);
        stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                           UINT64_C(1) << dd, 1, NULL, &s);
        stm_test_info("[%s] dead open {%u}: %d", tag, (unsigned)dd, (int)st);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ((int)stm_pool_device_info(p, dd)->state,
                      (int)STM_DEV_STATE_REMOVED);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(nd, b);
    }
}

/* Review round 1 F2: a dead open beside an evacuation in flight. Finishing
 * an evacuation needs a writable session, which the missing slot denies
 * every open but the dead one, so the dead removal goes on beside it,
 * counting the evacuating slot as leaving. Four devices, slot 3
 * EVACUATING: (gone) slot 2 missing and declared: the dead open removes
 * it, and the evacuation then drains and finishes; (blank) slot 3 itself
 * dead, a blank disk in its place: the dead open removes it. Three
 * devices, slot 2 EVACUATING, slot 1 missing, floor 2: one device would
 * stay, so STM_EINVAL and no write. */
STM_TEST(sync_multi_a_dead_open_beside_an_evacuation) {
    for (int leg = 0; leg < 3; leg++) {
        char tag[32];
        snprintf(tag, sizeof tag, "evdead%d", leg);
        size_t nd = leg == 2 ? 3 : 4;
        uint16_t ev = (uint16_t)(nd - 1);
        uint16_t dd = leg == 1 ? ev : (uint16_t)(leg == 2 ? 1 : 2);
        stm_bdev *b[4] = {0};
        v5_open(tag, nd, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(nd, b, &p, &a);                       /* 1 */
        STM_ASSERT_OK(stm_pool_begin_evacuation(p, ev, 1));
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                          /* 2, 3 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        stm_pool_open_opts o;
        optsn(&o, b, nd);
        o.devices[ev].state = STM_DEV_STATE_EVACUATING;
        if (leg == 1) {
            blank_device(b, dd);
            o.devices[dd].bdev = b[dd];
        } else {
            o.devices[dd].bdev = NULL;
            o.devices[dd].state = STM_DEV_STATE_FAULTED;
        }
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(nd, b);
        stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                           UINT64_C(1) << dd, leg == 2 ? 2 : 1,
                                           NULL, &s);
        stm_test_info("[%s] dead open {%u}: %d", tag, (unsigned)dd, (int)st);
        if (leg == 2) {
            STM_ASSERT_ERR(st, STM_EINVAL);
            STM_ASSERT_EQ(v5_writes(nd, b) - w0, 0u);
        } else {
            STM_ASSERT_OK(st);
            STM_ASSERT_EQ((int)stm_pool_device_info(p, dd)->state,
                          (int)STM_DEV_STATE_REMOVED);
            if (leg == 1) {
                STM_ASSERT_EQ(v5_writes(1, &b[dd]), 0u);
            } else {
                STM_ASSERT_EQ((int)stm_pool_device_info(p, ev)->state,
                              (int)STM_DEV_STATE_EVACUATING);
                uint64_t op = 0, np = 0;
                STM_ASSERT_ERR(stm_sync_evacuation_step(s, ev, 0, &op, &np),
                               STM_ENOENT);
                STM_ASSERT_OK(stm_sync_finish_evacuation(s, ev));
            }
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));
            drop_sync(&s);
        }
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(nd, b);
    }
}

/* Device `from`'s commit ring (slots 0..62 of every label) written over
 * device `to`'s; to's identity (slot 63) kept. Same device size. */
static void copy_ring(stm_bdev *from, stm_bdev *to)
{
    uint64_t lo[STM_LABELS_PER_DEVICE];
    STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
    size_t len = (size_t)STM_UB_MIRROR_SLOT * STM_UB_SIZE;
    void *buf = malloc(len);
    STM_ASSERT(buf != NULL);
    for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++) {
        STM_ASSERT_OK(stm_bdev_read(from, lo[li], buf, len));
        STM_ASSERT_OK(stm_bdev_write(to, lo[li], buf, len));
    }
    STM_ASSERT_OK(stm_bdev_fsync(to));
    free(buf);
}

/* Vote 165: a device placed by its identity whose uberblocks name another
 * slot's device is counted for neither: device 2 keeps its identity and
 * takes device 1's ring (gen 3 on all three). The writable open refuses
 * STM_ECORRUPT, writing nothing, and so does the scan; counted, device 2
 * held device 1's contents as its own. Control, one variable away: device
 * 2's own ring, and the open claims. */
STM_TEST(sync_multi_a_device_whose_uberblocks_name_another_slot_is_refused) {
    for (int copy = 0; copy < 2; copy++) {
        char tag[32];
        snprintf(tag, sizeof tag, "otherslot%d", copy);
        stm_bdev *b[3] = {0};
        v5_open(tag, 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (copy) copy_ring(b[1], b[2]);
        stm_bdev *h[3] = { b[0], b[1], b[2] };
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status sc = stm_sync_scan_roster(h, 3, NULL, &po, &auth);
        stm_pool_open_opts o;
        optsn(&o, b, 3);
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(3, b);
        stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        stm_test_info("[%s] scan %d, open %d", tag, (int)sc, (int)st);
        if (copy) {
            STM_ASSERT_ERR(sc, STM_ECORRUPT);
            STM_ASSERT_ERR(st, STM_ECORRUPT);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
        } else {
            STM_ASSERT_OK(sc);
            STM_ASSERT_EQ(auth, 3u);
            STM_ASSERT_OK(st);
            drop_sync(&s);
        }
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Vote 165, roster.tla ScanH/Named0: a handle without an identity names
 * no roster and counts for no bound, whatever uberblocks it holds. Three
 * devices at gen 3, saved; the pool then commits to gen 7, and a disk
 * without an identity takes device 0's ring of then; devices 0 to 2 go
 * back to gen 3. The scan over the three and that disk answers gen 3, as
 * over the three alone (counted, the disk was four gens past the answer:
 * STM_EIO). */
STM_TEST(sync_multi_scan_roster_passes_over_uberblocks_without_an_identity) {
    stm_bdev *b[4] = {0};
    v5_open("noidub", 4, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    size_t len = (size_t)TEST_DEVICE_BYTES;
    uint8_t *saved[3];
    for (int i = 0; i < 3; i++) {
        saved[i] = malloc(len);
        STM_ASSERT(saved[i] != NULL);
        STM_ASSERT_OK(stm_bdev_read(b[i], 0, saved[i], len));
    }
    stm_pool_open_opts o;
    optsn(&o, b, 3);
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));  /* 4 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 5, 6 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 7, 8 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(holds_gen(b[0], 7));
    copy_ring(b[0], b[3]);
    for (int i = 0; i < 3; i++) {
        STM_ASSERT_OK(stm_bdev_write(b[i], 0, saved[i], len));
        STM_ASSERT_OK(stm_bdev_fsync(b[i]));
        free(saved[i]);
    }
    stm_bdev *h[4] = { b[0], b[1], b[2], b[3] };
    stm_pool_open_opts po;
    uint64_t auth = 0, auth3 = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(h, 3, NULL, &po, &auth3));
    STM_ASSERT_EQ(auth3, 3u);
    stm_status sc = stm_sync_scan_roster(h, 4, NULL, &po, &auth);
    stm_test_info("[noidub] scan with the disk: %d auth %llu", (int)sc,
                  (unsigned long long)auth);
    STM_ASSERT_OK(sc);
    STM_ASSERT_EQ(auth, 3u);
    STM_ASSERT_EQ(po.device_count, 3u);
    v5_close(4, b);
}

/* Review round 2 R2-F1: the declaration lives in the dead open's memory
 * alone. A claim recording the declared slot FAULTED, cut on one device,
 * was adopted by a later pick: the disk, back as itself, was presented
 * FAULTED, never written, and with another device lost no open could
 * level onto it (STM_EQUORUM) or hand it in ONLINE (STM_ECORRUPT), though
 * two devices of three were present. Three devices, gen 4 on device 0
 * alone; slot 2 missing, the dead open of {2} levels gen 4 onto devices 0
 * and 1 and its claim at 5 lands on device 0 alone (device 1's gen-5
 * writes failing). Device 2 back, device 1 lost: the scan over {0, 2}
 * answers the cut claim with slot 2 ONLINE, and the dead open of {1} on
 * that answer levels onto device 2, removes slot 1 and commits. Control,
 * one variable away: no earlier dead open (the scan answers gen 4). */
STM_TEST(sync_multi_a_cut_dead_claim_leaves_the_declared_disk_itself) {
    for (int cut = 1; cut >= 0; cut--) {
        char tag[32];
        snprintf(tag, sizeof tag, "cutdecl%d", cut);
        stm_bdev *b[3] = {0};
        level_fixture(tag, 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        stm_pool_open_opts o;
        if (cut) {
            optsn(&o, b, 3);
            o.devices[2].bdev = NULL;
            o.devices[2].state = STM_DEV_STATE_FAULTED;
            gens_obs_ctx gc = { 5, 5, b[1] };
            stm_bdev_io_observer go = { gens_obs, &gc };
            stm_bdev_set_io_observer_for_test(b[1], &go);
            reopen_pool(&o, &p, &a);
            stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                               UINT64_C(1) << 2, 1, NULL, &s);
            stm_bdev_set_io_observer_for_test(b[1], NULL);
            STM_ASSERT_ERR(st, STM_EQUORUM);
            STM_ASSERT(holds_gen(b[0], 5));
            STM_ASSERT(!holds_gen(b[1], 5));
            drop_alloc(&a);
            drop_pool(&p);
        }
        stm_bdev *h[2] = { b[0], b[2] };
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status sc = stm_sync_scan_roster(h, 2, NULL, &po, &auth);
        stm_test_info("[%s] scan over {0,2}: %d auth %llu; slot 2 state %d",
                      tag, (int)sc, (unsigned long long)auth,
                      (int)po.devices[2].state);
        STM_ASSERT_OK(sc);
        STM_ASSERT_EQ(auth, cut ? 5u : 4u);
        STM_ASSERT_EQ((int)po.devices[2].state, (int)STM_DEV_STATE_ONLINE);
        STM_ASSERT(po.devices[2].bdev == b[2]);
        reopen_pool(&po, &p, &a);
        stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                           UINT64_C(1) << 1, 1, NULL, &s);
        stm_test_info("[%s] dead open {1}: %d", tag, (int)st);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ((int)stm_pool_device_info(p, 1)->state,
                      (int)STM_DEV_STATE_REMOVED);
        STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                      (int)STM_DEV_STATE_ONLINE);
        STM_ASSERT(holds_gen(b[2], auth));
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* A dead open that fails once it declared a slot, or removed one, leaves
 * the pool handle's roster ahead of the disks; reused, the handle answered
 * a plain open with STM_ECORRUPT, a caller error read as corruption
 * (review round 3 R3-F4, probe R3-PA). Every later open on the handle
 * refuses STM_EBUSY, writing nothing. Three devices, slot 2 missing: (a)
 * the claim at 5 cut on device 1; (b) the removal's reservation and final
 * at 6 and 7 cut on device 1. Controls, one variable away: a fresh handle
 * over the same disks opens; and a dead open refused before it declares
 * (a replace in flight) leaves the handle usable once the claim clears. */
STM_TEST(sync_multi_a_handle_reused_after_a_failed_dead_open_is_refused) {
    for (int leg = 0; leg < 2; leg++) {
        char tag[32];
        snprintf(tag, sizeof tag, "spent%d", leg);
        stm_bdev *b[3] = {0};
        level_fixture(tag, 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        stm_pool_open_opts o;
        optsn(&o, b, 3);
        o.devices[2].bdev = NULL;
        o.devices[2].state = STM_DEV_STATE_FAULTED;
        gens_obs_ctx gc = { leg ? 6u : 5u, leg ? 7u : 5u, b[1] };
        stm_bdev_io_observer go = { gens_obs, &gc };
        stm_bdev_set_io_observer_for_test(b[1], &go);
        reopen_pool(&o, &p, &a);
        stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                           UINT64_C(1) << 2, 1, NULL, &s);
        stm_bdev_set_io_observer_for_test(b[1], NULL);
        stm_test_info("[%s] dead open {2}: %d; slot 2 state %d", tag,
                      (int)st, (int)stm_pool_device_info(p, 2)->state);
        STM_ASSERT(st != STM_OK);
        STM_ASSERT(s == NULL);
        STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                      leg ? (int)STM_DEV_STATE_REMOVED
                          : (int)STM_DEV_STATE_FAULTED);
        uint64_t w0 = v5_writes(2, b);
        st = stm_sync_open_ex(p, a, make_wk(), NULL, NULL, NULL, &s);
        stm_test_info("[%s] handle reused: plain open %d", tag, (int)st);
        STM_ASSERT_ERR(st, STM_EBUSY);
        STM_ASSERT_ERR(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                          UINT64_C(1) << 2, 1, NULL, &s),
                       STM_EBUSY);
        STM_ASSERT(s == NULL);
        STM_ASSERT_EQ(v5_writes(2, b) - w0, 0u);
        drop_alloc(&a);
        drop_pool(&p);
        optsn(&o, b, 3);
        o.devices[2].bdev = NULL;
        o.devices[2].state = STM_DEV_STATE_FAULTED;
        reopen_pool(&o, &p, &a);
        st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                UINT64_C(1) << 2, 1, NULL, &s);
        stm_test_info("[%s] fresh handle: dead open {2}: %d", tag, (int)st);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                      (int)STM_DEV_STATE_REMOVED);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
    stm_bdev *b[3] = {0};
    level_fixture("spentctl", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    stm_pool_open_opts o;
    optsn(&o, b, 3);
    o.devices[2].bdev = NULL;
    o.devices[2].state = STM_DEV_STATE_FAULTED;
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_pool_set_replace_claim(p, 1));
    STM_ASSERT_ERR(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                      UINT64_C(1) << 2, 1, NULL, &s),
                   STM_EBUSY);
    STM_ASSERT_OK(stm_pool_clear_replace_claim(p, 1));
    STM_ASSERT_OK(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                     UINT64_C(1) << 2, 1, NULL, &s));
    STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                  (int)STM_DEV_STATE_REMOVED);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);
}

/* A replace in flight on the pool handle holds a claim the dead open
 * cannot see past: declaring the replace's new slot would tear its
 * partial state down, and removing its old (evacuating) slot strands the
 * claim, since the replace's retry then refuses before releasing it
 * (review round 2 R2-F4, R2-F5). Any claim refuses STM_EBUSY before a
 * write: on the slot declared, and on another slot; the claim cleared, the
 * same dead open removes the slot. */
STM_TEST(sync_multi_a_dead_open_refuses_beside_a_replace_in_flight) {
    stm_bdev *b[3] = {0};
    level_fixture("deadrepl", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    stm_pool_open_opts o;
    for (uint16_t claim = 2; claim >= 1; claim--) {
        optsn(&o, b, 3);
        o.devices[2].bdev = NULL;
        o.devices[2].state = STM_DEV_STATE_FAULTED;
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_pool_set_replace_claim(p, claim));
        uint64_t w0 = v5_writes(2, b);
        stm_status st = stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                           UINT64_C(1) << 2, 1, NULL, &s);
        stm_test_info("[deadrepl] claim on %u: %d, writes %llu",
                      (unsigned)claim, (int)st,
                      (unsigned long long)(v5_writes(2, b) - w0));
        STM_ASSERT_ERR(st, STM_EBUSY);
        STM_ASSERT_EQ(v5_writes(2, b) - w0, 0u);
        drop_alloc(&a);
        drop_pool(&p);
    }
    optsn(&o, b, 3);
    o.devices[2].bdev = NULL;
    o.devices[2].state = STM_DEV_STATE_FAULTED;
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                     UINT64_C(1) << 2, 1, NULL, &s));
    STM_ASSERT_EQ((int)stm_pool_device_info(p, 2)->state,
                  (int)STM_DEV_STATE_REMOVED);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);
}

/* Vote 165 with one live slot (review round 2 R2-F4): the open runs no
 * scan check over a single handle, so the pick's own identity-versus-
 * uberblock check is the only guard. Two devices, device 1 removed; device
 * 0 keeps its identity and takes device 1's ring: the open refuses
 * STM_ECORRUPT, writing nothing. Control, one variable away: device 0's
 * own ring, and the open claims. */
STM_TEST(sync_multi_one_live_device_whose_uberblocks_name_another_slot_is_refused) {
    for (int copy = 0; copy < 2; copy++) {
        char tag[32];
        snprintf(tag, sizeof tag, "otherslot1h%d", copy);
        stm_bdev *b[2] = {0};
        v5_open(tag, 2, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(2, b, &p, &a);                       /* 1 */
        STM_ASSERT_OK(stm_sync_remove_device(s, 1, 0));
        STM_ASSERT_OK(stm_sync_commit(s));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        stm_bdev *h[1] = { b[0] };
        stm_pool_open_opts po;
        uint64_t auth = 0;
        STM_ASSERT_OK(stm_sync_scan_roster(h, 1, NULL, &po, &auth));
        STM_ASSERT_EQ((int)po.devices[1].state, (int)STM_DEV_STATE_REMOVED);
        if (copy) copy_ring(b[1], b[0]);
        reopen_pool(&po, &p, &a);
        uint64_t w0 = v5_writes(1, b);
        stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        stm_test_info("[%s] auth %llu, open %d", tag,
                      (unsigned long long)auth, (int)st);
        if (copy) {
            STM_ASSERT_ERR(st, STM_ECORRUPT);
            STM_ASSERT_EQ(v5_writes(1, b) - w0, 0u);
        } else {
            STM_ASSERT_OK(st);
            drop_sync(&s);
        }
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(2, b);
    }
}

/* The writes of up to five devices in the order they were made, each with the
 * bytes it replaced and every device's flushes before it. A write of fail_gen's
 * copies fails on the devices of fail_mask, from each one's fail_from-th (0 the
 * first), fail_times of them (0: every one). `late`: logged from the first write
 * of from_gen's on. */
enum { CUT_DEVS = 6, CUT_WRITES = 1024, CUT_GENS = 16 };
typedef struct {
    size_t   dev, len;
    uint64_t off, gen;                 /* the gen of a copy's slot, else 0 */
    uint32_t li;
    uint64_t flushes[CUT_DEVS];
    uint8_t *was, *now;
} cut_write;
typedef struct {
    stm_bdev *const *b;
    size_t    nd, n, made;             /* logged; of those, in the files now */
    cut_write w[CUT_WRITES];
    uint64_t  start[CUT_DEVS], end[CUT_DEVS];
    uint64_t  from_gen;                /* cut_each: once this gen is begun */
    uint64_t  fail_gen;
    unsigned  fail_mask, fail_from, fail_times, met[CUT_DEVS];
    bool      late, full;
} cut_log;
typedef struct { cut_log *l; size_t dev; } cut_dev;

static void cut_flushes(const cut_log *l, uint64_t f[CUT_DEVS])
{
    for (size_t i = 0; i < CUT_DEVS; i++) {
        f[i] = 0;
        if (i < l->nd && l->b[i]) stm_bdev_io_stats(l->b[i], NULL, NULL, &f[i]);
    }
}

static void cut_seen(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    const cut_dev *c = ctx_;
    cut_log *l = c->l;
    if (!is_write) return;
    uint64_t gen = 0;
    uint32_t at = 0;
    for (uint64_t g = 1; g < CUT_GENS; g++)
        for (uint32_t li = 0; li < STM_UB_COPIES; li++)
            if (off == gen_copy_off(g, li)) {
                gen = g;
                at = li;
            }
    if (gen != 0 && gen == l->fail_gen && (l->fail_mask >> c->dev & 1u)) {
        const unsigned nth = l->met[c->dev]++;
        if (nth >= l->fail_from &&
            (l->fail_times == 0 || nth - l->fail_from < l->fail_times)) {
            stm_bdev_inject_fail_after(l->b[c->dev], 1);
            return;
        }
    }
    if (l->late && l->n == 0 && gen != l->from_gen) return;
    if (l->n == CUT_WRITES) {
        l->full = true;
        return;
    }
    cut_write *w = &l->w[l->n++];
    *w = (cut_write){ .dev = c->dev, .len = len, .off = off, .gen = gen, .li = at };
    cut_flushes(l, w->flushes);
    w->was = malloc(len);
    w->now = malloc(len);
    STM_ASSERT(w->was && w->now);
    STM_ASSERT_OK(stm_bdev_read(l->b[c->dev], off, w->was, len));
}

static void cut_log_begin(cut_log *l, stm_bdev *const b[], size_t nd,
                          cut_dev c[CUT_DEVS], stm_bdev_io_observer o[CUT_DEVS])
{
    l->b = b;
    l->nd = nd;
    l->n = l->made = 0;
    l->full = false;
    STM_ASSERT(nd <= CUT_DEVS);
    cut_flushes(l, l->start);
    for (size_t i = 0; i < nd; i++) {
        c[i] = (cut_dev){ l, i };
        o[i] = (stm_bdev_io_observer){ cut_seen, &c[i] };
        if (b[i]) stm_bdev_set_io_observer_for_test(b[i], &o[i]);
    }
}

static void cut_log_end(cut_log *l)
{
    for (size_t i = 0; i < l->nd; i++)
        if (l->b[i]) stm_bdev_set_io_observer_for_test(l->b[i], NULL);
    cut_flushes(l, l->end);
    l->made = l->n;
    STM_ASSERT(!l->full);
}

static void cut_log_free(cut_log *l)
{
    for (size_t j = 0; j < l->n; j++) {
        free(l->w[j].was);
        free(l->w[j].now);
    }
    l->n = l->made = 0;
}

static void cut_unwrite(cut_log *l, cut_write *w)
{
    STM_ASSERT_OK(stm_bdev_read(l->b[w->dev], w->off, w->now, w->len));
    STM_ASSERT_OK(stm_bdev_write(l->b[w->dev], w->off, w->was, w->len));
}

/* An open of o's pool, then closed, that a crash cut in its claim, at `gen`: the
 * claim is on the devices out of `mask` (bit i: b[i]) alone, and nothing it wrote
 * after is on any. An open writes the devices in an order of its own and stops
 * where no quorum is left; one of a build before that did neither, and pools it
 * left are about. So it is let through, and what a crash took is put back. Gen 0:
 * an open that no crash cut. `dead`: a dead open of those slots. */
static stm_status cut_open_dead(stm_pool_open_opts *o, stm_bdev *b[], size_t nd,
                                uint64_t gen, unsigned mask, uint64_t dead)
{
    static cut_log l;
    memset(&l, 0, sizeof l);
    l.late = true;
    l.from_gen = gen;
    cut_dev d[CUT_DEVS];
    stm_bdev_io_observer ob[CUT_DEVS];
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(o, &p, &a);
    if (gen != 0) cut_log_begin(&l, b, nd, d, ob);
    stm_status st = dead
        ? stm_sync_open_dead(p, a, make_wk(), NULL, NULL, dead, 1, NULL, &s)
        : stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    if (gen == 0) return st;
    cut_log_end(&l);
    STM_ASSERT_EQ(l.n >= nd * STM_UB_COPIES, st == STM_OK);     /* or it refused */
    for (size_t j = l.n; j-- > 0;)
        if (l.w[j].gen != gen || ((mask >> l.w[j].dev) & 1u)) cut_unwrite(&l, &l.w[j]);
    cut_log_free(&l);
    return st;
}

static stm_status cut_open(stm_pool_open_opts *o, stm_bdev *b[], size_t nd,
                           uint64_t gen, unsigned mask)
{
    return cut_open_dead(o, b, nd, gen, mask, 0);
}

/* Four devices add device 4 and crash with the final (gen 3) on devices 1
 * and 4 alone; the old roster's open then crashes with its claim, gen 3
 * too, on device 2 alone. */
static void cut_add_ex(const char *tag, stm_bdev *b[5], unsigned claim_fail)
{
    v5_open(tag, 5, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL, *a4 = NULL;
    stm_sync *s = v5_sync(4, b, &p, &a);                           /* 1 */
    uint64_t du4[2] = { 5, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[4], POOL_UUID, du4, TEST_BOOTSTRAP_BYTES,
                                   &a4));
    STM_ASSERT_OK(stm_alloc_set_device_id(a4, 4));
    stm_pool_device ad = {
        .uuid = { 5, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
        .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
        .state = STM_DEV_STATE_ONLINE, .bdev = b[4],
    };
    STM_ASSERT_OK(stm_pool_add_device(p, &ad));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 4, a4));
    STM_ASSERT(commit_failing_on(s, b, 5, 3, 0xDu) != STM_OK);     /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_alloc(&a4);
    drop_pool(&p);
    for (size_t i = 0; i < 4; i++) STM_ASSERT(holds_gen(b[i], 2));
    for (size_t i = 0; i < 5; i++)
        STM_ASSERT_EQ(holds_gen(b[i], 3), i == 1 || i == 4);
    stm_pool_open_opts old;
    optsn(&old, b, 4);
    STM_ASSERT_OK(cut_open(&old, b, 4, 3, claim_fail));
    for (size_t i = 0; i < 4; i++)
        STM_ASSERT_EQ(holds_gen(b[i], 3), i == 1 || !((claim_fail >> i) & 1u));
}

static void cut_add(const char *tag, stm_bdev *b[5])
{
    cut_add_ex(tag, b, 0xBu);
}

/* The same add, the old roster's claim on device 2 alone or (!claimed) on none,
 * and then a dead open of the five without devices 2 and 3, which may have taken
 * the final: it crashes with its claim, gen 4, on device 4 alone. */
static void cut_add_dead_open(const char *tag, stm_bdev *b[5], bool claimed)
{
    cut_add_ex(tag, b, claimed ? 0xBu : 0xFu);
    stm_pool_open_opts o;
    optsn(&o, b, 5);
    o.devices[2].bdev  = o.devices[3].bdev  = NULL;
    o.devices[2].state = o.devices[3].state = STM_DEV_STATE_FAULTED;
    STM_ASSERT_OK(cut_open_dead(&o, b, 5, 4, 0xFu, 0xCu));
    for (size_t i = 0; i < 5; i++) STM_ASSERT_EQ(holds_gen(b[i], 4), i == 4);
}

/* OPEN-BUGS (ej), roster_4p1.cfg: with every device handed in and readable
 * the scan answers. After cut_add_dead_open devices 2 and 3 are back. Claimed at
 * once, the claim on device 4 alone was two gens past the old roster's pick (2),
 * and the new roster's stepped down onto the reservation, which carries the old
 * one: every open refused STM_EIO, for good. The final written to a quorum first,
 * the five answer; it stands though the old roster's claim is beside it, back on
 * device 2 (OPEN-BUGS (ex)). Passed over there, the old four answered, and their
 * claim and the five's were two trees at gen 4. */
STM_TEST(sync_multi_a_cut_add_and_two_cut_claims_leave_a_pool_that_opens) {
    stm_bdev *b[5] = {0};
    cut_add_dead_open("forkstall", b, true);
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(b, 5, NULL, &po, &auth);
    stm_test_info("[forkstall] the scan %d, %zu devices, gen %llu", (int)st,
                  st == STM_OK ? po.device_count : 0u,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(po.device_count, 5u);
    v5_close(5, b);
}

/* Five devices whose commit crashed with its content of gen g (3 its final, 2 its
 * reservation) on devices 1 and 2; with `claimed` the next open's claim of g then
 * went over device 1's and no further. *dp: a block of that commit. */
static void five_cut(stm_bdev *b[5], uint64_t g, bool claimed, uint64_t *dp)
{
    v5_open("fivegone", 5, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(5, b, &p, &a);                           /* 1 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, dp));
    if (g == 2) {
        /* All that a reservation may have changed since the last final. */
        uint8_t scrub[64];
        memset(scrub, 0x5A, sizeof scrub);
        STM_ASSERT_OK(stm_sync_set_scrub_durable_bytes(s, scrub));
        STM_ASSERT_OK(stm_pool_fail_device(p, 4));
    }
    STM_ASSERT_ERR(commit_failing_on(s, b, 5, g, 0x19u), STM_EQUORUM);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    if (claimed) {
        stm_pool_open_opts o;
        optsn(&o, b, 5);
        STM_ASSERT_OK(cut_open(&o, b, 5, g, 0x1Du));
        stm_uberblock u1, u2;
        STM_ASSERT_OK(stm_sb_gen_read(b[1], g, &u1, NULL));
        STM_ASSERT_OK(stm_sb_gen_read(b[2], g, &u2, NULL));
        STM_ASSERT(g == 3 ? stm_load_le64(u1.ub_final_gen) != g &&
                            stm_load_le64(u2.ub_final_gen) == g
                          : stm_load_le64(u1.ub_free_blocks) !=
                            stm_load_le64(u2.ub_free_blocks) &&
                            memcmp(u1.ub_scrub_state, u2.ub_scrub_state, 64) != 0 &&
                            memcmp(u1.ub_roster, u2.ub_roster,
                                   sizeof u1.ub_roster) != 0);
    }
    for (size_t i = 0; i < 5; i++)
        STM_ASSERT_EQ(holds_gen(b[i], g), i == 1 || i == 2);
}

/* The pool of b[0..5) without the devices of `gone`: opened read-only (dead 0) or
 * by a dead open, which must answer; the gen it took, and whether it holds dp. */
static bool five_without(stm_bdev *b[5], unsigned gone, bool dead, uint64_t dp,
                         uint64_t *out_gen)
{
    stm_pool_open_opts o;
    optsn(&o, b, 5);
    for (size_t i = 0; i < 5; i++) {
        if ((gone >> i) & 1u) {
            o.devices[i].bdev  = NULL;
            o.devices[i].state = STM_DEV_STATE_FAULTED;
            continue;
        }
        stm_bdev_close(b[i]);
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        bo.read_only = !dead;
        STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
        o.devices[i].bdev = b[i];
    }
    o.read_only = !dead;
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(&o, &p, &a);
    const stm_status st = dead
        ? stm_sync_open_dead(p, a, make_wk(), NULL, NULL, gone, 1, NULL, &s)
        : stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    stm_test_info("without %#x the %s open: %d", gone,
                  dead ? "dead" : "read-only", (int)st);
    STM_ASSERT_OK(st);
    bool has = false;
    if (st == STM_OK) {
        STM_ASSERT_OK(stm_alloc_is_allocated(a, dp, &has));
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        *out_gen = si.auth_gen;
        if (dead) STM_ASSERT_OK(stm_sync_commit(s));
    }
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    return has;
}

/* OPEN-BUGS (ex): five devices, two crashes, then two devices gone for good. A
 * commit's final, or its reservation, is on devices 1 and 2 when the first
 * crash comes; the next open dies with its claim of that gen on device 1 alone.
 * Without devices 3 and 4 each content has one holder and two votes unread, a
 * quorum of five, so the pick refused every open, for good. A final beside a
 * claim was never acknowledged, and a reservation and a claim name one tree: an
 * open reads the pool as before that commit, and a dead open writes it.
 * (Without the claim the final is one a quorum may have confirmed, and is
 * mounted.) */
STM_TEST(sync_multi_five_devices_two_crashes_and_two_gone_still_open) {
    for (uint64_t g = 2; g <= 3; g++) {
        for (int claimed = 0; claimed < 2; claimed++) {
            stm_bdev *b[5] = {0};
            uint64_t dp = 0, at = 0;
            five_cut(b, g, claimed, &dp);
            stm_test_info("[%s%s]", g == 3 ? "final" : "reservation",
                          claimed ? ", a claim" : "");
            for (int dead = 0; dead < 2; dead++) {
                STM_ASSERT_EQ(five_without(b, 0x18u, dead, dp, &at),
                              g == 3 && !claimed);
                STM_ASSERT(dead ? at > g : at == g);
            }
            stm_pool_open_opts now;
            uint64_t auth = 0;
            STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &now, &auth));
            STM_ASSERT(auth > g);
            v5_close(5, b);
        }
    }
}

/* The same pool, and a dead open of devices 1 and 3 that reads no claim: it takes
 * the final, puts it on the three devices left and dies with its claim on
 * devices 0 and 2. All five are back, and the next open dies with its claim on
 * device 0. It must have gone on from that final, which a quorum holds beside the
 * old claim: from the older tree, its claim and the dead open's were two trees at
 * one gen that no open tells apart, and without two more devices none answered. */
STM_TEST(sync_multi_a_final_a_dead_open_levelled_stands) {
    stm_bdev *b[5] = {0};
    uint64_t dp = 0, at = 0;
    five_cut(b, 3, true, &dp);
    stm_pool_open_opts o;
    optsn(&o, b, 5);
    o.devices[1].bdev  = o.devices[3].bdev  = NULL;
    o.devices[1].state = o.devices[3].state = STM_DEV_STATE_FAULTED;
    STM_ASSERT_OK(cut_open_dead(&o, b, 5, 4, 0x1Au, 0xAu));
    for (size_t i = 0; i < 5; i++) {
        STM_ASSERT_EQ(holds_gen(b[i], 4), i == 0 || i == 2);
        STM_ASSERT_EQ(holds_gen(b[i], 3), i != 3);
    }
    optsn(&o, b, 5);
    STM_ASSERT_OK(cut_open(&o, b, 5, 4, 0x1Eu));
    const unsigned gone[] = { 0xAu, 0x18u, 0x12u };
    for (size_t k = 0; k < 3; k++) {
        STM_ASSERT(five_without(b, gone[k], false, dp, &at));
        STM_ASSERT_EQ(at, 4u);
    }
    v5_close(5, b);
}

/* And before that open claims, one of the three that hold the final is away: short of
 * its quorum as read, beside the claim on device 1, the final still stands, for only
 * another roster's content puts such a one out (sync_ub_cuts). */
STM_TEST(sync_multi_a_final_short_of_a_holder_stands_beside_its_own_rosters_claim) {
    stm_bdev *b[5] = {0};
    uint64_t dp = 0, at = 0;
    five_cut(b, 3, true, &dp);
    stm_pool_open_opts o;
    optsn(&o, b, 5);
    o.devices[1].bdev  = o.devices[3].bdev  = NULL;
    o.devices[1].state = o.devices[3].state = STM_DEV_STATE_FAULTED;
    STM_ASSERT_OK(cut_open_dead(&o, b, 5, 4, 0x1Fu, 0xAu));
    for (size_t i = 0; i < 5; i++) {
        STM_ASSERT(!holds_gen(b[i], 4));
        STM_ASSERT_EQ(holds_gen(b[i], 3), i != 3);
    }
    STM_ASSERT(five_without(b, 0x10u, false, dp, &at));
    STM_ASSERT_EQ(at, 3u);
    v5_close(5, b);
}

/* A writable open of the five by the scanned roster, which must take gen g though
 * three devices no longer read their slots of the gen below: what they hold of g
 * is enough. The scrub bytes it took. */
static void five_take(stm_bdev *b[5], uint64_t g, uint8_t scrub[64])
{
    for (size_t i = 1; i < 4; i++) tear_gen(b[i], g - 1);
    stm_pool_open_opts o;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 5, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, g);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    stm_sync_get_scrub_durable_bytes(s, scrub);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
}

/* A claim a quorum acknowledged outlasts a level cut over part of it. A commit's
 * reservation is on device 1 and the claim acknowledged over it on 2, 3 and 4.
 * Without 3 and 4 the two are a tie of one tree, so a dead open takes the
 * reservation and dies once it is on device 2 as well. Counted apart, two and two
 * of five, neither had been acknowledged: the next open went below that gen, to
 * slots three devices no longer read, and refused, though four hold the tree. */
STM_TEST(sync_multi_a_claim_and_a_reservation_of_one_tree_count_as_one) {
    stm_bdev *b[5] = {0};
    uint64_t dp = 0;
    five_cut(b, 2, false, &dp);
    stm_pool_open_opts o;
    optsn(&o, b, 5);
    STM_ASSERT_OK(cut_open(&o, b, 5, 2, 0x03u));
    for (size_t i = 0; i < 5; i++) STM_ASSERT_EQ(holds_gen(b[i], 2), i != 0);
    /* The bytes most of them hold stand for them: the claim's, whose slot 4 is
     * ONLINE; the reservation, first of them on a device, has it FAULTED. */
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 5, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, 2u);
    STM_ASSERT_EQ((int)o.devices[4].state, (int)STM_DEV_STATE_ONLINE);
    optsn(&o, b, 5);
    o.devices[3].bdev  = o.devices[4].bdev  = NULL;
    o.devices[3].state = o.devices[4].state = STM_DEV_STATE_FAULTED;
    STM_ASSERT_OK(cut_open_dead(&o, b, 5, 2, 0x1Bu, 0x18u));
    stm_uberblock u[5];
    for (size_t i = 1; i < 5; i++)
        STM_ASSERT_OK(stm_sb_gen_read(b[i], 2, &u[i], NULL));
    STM_ASSERT_MEM_EQ(u[1].ub_scrub_state, u[2].ub_scrub_state, 64);
    STM_ASSERT_MEM_EQ(u[3].ub_scrub_state, u[4].ub_scrub_state, 64);
    STM_ASSERT(memcmp(u[2].ub_scrub_state, u[3].ub_scrub_state, 64) != 0);
    STM_ASSERT(!holds_gen(b[0], 2));

    uint8_t scrub[64];
    five_take(b, 2, scrub);
    STM_ASSERT_MEM_EQ(scrub, u[1].ub_scrub_state, 64);
    v5_close(5, b);
}

/* A level is one content with a claim of its tree too. A commit's final is on
 * device 2, and claims of the next two opens, each cut, on 1 and 3: three devices
 * at that gen and nothing there acknowledged. The open after steps down to the
 * reservation below and dies with it re-stamped on device 4 alone. The three are a
 * quorum of one tree, though the level has the reservation's allocator totals. */
STM_TEST(sync_multi_a_level_and_a_claim_of_one_tree_count_as_one) {
    stm_bdev *b[5] = {0};
    uint64_t dp = 0;
    five_cut(b, 3, true, &dp);
    const unsigned cut[] = { 0x17u, 0x0Fu };
    stm_pool_open_opts o;
    for (size_t k = 0; k < 2; k++) {
        optsn(&o, b, 5);
        STM_ASSERT_OK(cut_open(&o, b, 5, 3, cut[k]));
        STM_ASSERT(holds_gen(b[3], 3) && holds_gen(b[4], 3) == (k == 1));
    }
    stm_uberblock c, l, below;
    STM_ASSERT_OK(stm_sb_gen_read(b[3], 3, &c, NULL));
    STM_ASSERT_OK(stm_sb_gen_read(b[4], 3, &l, NULL));
    STM_ASSERT_OK(stm_sb_gen_read(b[4], 2, &below, NULL));
    STM_ASSERT(stm_load_le64(l.ub_free_blocks) ==
               stm_load_le64(below.ub_free_blocks));
    STM_ASSERT(stm_load_le64(l.ub_free_blocks) !=
               stm_load_le64(c.ub_free_blocks));
    uint8_t scrub[64];
    five_take(b, 3, scrub);
    v5_close(5, b);
}

/* The nd devices b, the last of them added by a commit, or removed by it, whose
 * final (gen 3) the devices of `miss` do not take; closed, the commit's status
 * answered. *dp: a block of that commit. */
static stm_status roster_change(const char *tag, stm_bdev *b[6], size_t nd, bool add,
                                unsigned miss, uint64_t *dp)
{
    v5_open(tag, nd, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL, *a2 = NULL;
    stm_sync *s = v5_sync(add ? nd - 1 : nd, b, &p, &a);           /* 1 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, dp));
    if (add) {
        uint64_t du[2] = { nd, DEV_UUID_HI };
        STM_ASSERT_OK(stm_alloc_create(b[nd - 1], POOL_UUID, du,
                                       TEST_BOOTSTRAP_BYTES, &a2));
        STM_ASSERT_OK(stm_alloc_set_device_id(a2, (uint16_t)(nd - 1)));
        stm_pool_device ad = {
            .uuid = { nd, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
            .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
            .state = STM_DEV_STATE_ONLINE, .bdev = b[nd - 1],
        };
        STM_ASSERT_OK(stm_pool_add_device(p, &ad));
        STM_ASSERT_OK(stm_sync_attach_alloc(s, (uint16_t)(nd - 1), a2));
    } else {
        STM_ASSERT_OK(stm_sync_remove_device(s, (uint16_t)(nd - 1), 1));
    }
    const stm_status st = commit_failing_on(s, b, nd, 3, miss);    /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_alloc(&a2);
    drop_pool(&p);
    return st;
}

/* Such a change cut with its final on devices 0 and 1, an added device's too;
 * then the old roster's open died with its claim of gen 3 over device 0's final
 * and no further. */
static void roster_cut(stm_bdev *b[6], size_t nd, bool add, uint64_t *dp)
{
    const size_t old = add ? nd - 1 : nd;
    const unsigned took = add ? 3u | 1u << (nd - 1) : 3u, all = (1u << nd) - 1u;
    STM_ASSERT(roster_change("rostergone", b, nd, add, all & ~took, dp) != STM_OK);
    stm_pool_open_opts o;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, old, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, 2u);
    STM_ASSERT_OK(cut_open(&o, b, old, 3, all & ~1u));
    for (size_t i = 0; i < nd; i++) {
        stm_uberblock u;
        STM_ASSERT_EQ(holds_gen(b[i], 3), ((took >> i) & 1u) != 0);
        if (!((took >> i) & 1u)) continue;
        STM_ASSERT_OK(stm_sb_gen_read(b[i], 3, &u, NULL));
        STM_ASSERT_EQ(stm_load_le64(u.ub_final_gen) == 3u, i != 0);
    }
}

/* What the devices of b out of `gone` answer: the roster of a scan of them, opened
 * (read-only, or by a dead open of the gone). *has: whether the tree holds dp. */
static stm_status rest_open(stm_bdev *b[6], size_t nd, unsigned gone, bool dead,
                            uint64_t dp, stm_pool_open_opts *o, bool *has)
{
    stm_bdev *h[6];
    size_t nh = 0;
    for (size_t i = 0; i < nd; i++) {
        if ((gone >> i) & 1u) continue;
        stm_bdev_close(b[i]);
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        bo.read_only = !dead;
        STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
        h[nh++] = b[i];
    }
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(h, nh, NULL, o, &auth);
    if (st != STM_OK) {
        stm_test_info("without %#x: the scan %d", gone, (int)st);
        return st;
    }
    o->read_only = !dead;
    uint64_t miss = 0;
    for (size_t i = 0; i < o->device_count; i++)
        if (!o->devices[i].bdev && o->devices[i].state != STM_DEV_STATE_REMOVED)
            miss |= UINT64_C(1) << i;
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(o, &p, &a);
    st = dead ? stm_sync_open_dead(p, a, make_wk(), NULL, NULL, miss, 1, NULL, &s)
              : stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    stm_test_info("without %#x: gen %llu, %zu slots, the open %d", gone,
                  (unsigned long long)auth, (size_t)o->device_count, (int)st);
    if (st == STM_OK) STM_ASSERT_OK(stm_alloc_is_allocated(a, dp, has));
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    return st;
}

/* OPEN-BUGS (ex), review r2 P2-1 (roster_cutrm.tla): two crashes in a roster change,
 * then two of the old roster's devices gone for good, any two but device 0. The
 * change was never acknowledged, so the old roster's devices answer, with the tree
 * before it. A remove of one of six: the device that leaves, read and without the
 * claim, counted as one that may hold it to the new roster's pick alone; the old
 * roster's took the final and the new one's the claim, neither its own, and every
 * open refused STM_ECORRUPT. Of one of five the old roster answered and the new
 * one, short of its quorum, refused the scan by that final (STM_EQUORUM); so did
 * the plain open of what the scan had answered, for an add to five. */
STM_TEST(sync_multi_a_cut_roster_change_and_two_gone_still_open) {
    static const struct { size_t nd; bool add; } leg[] = {
        { 6, false }, { 5, false }, { 6, true },
    };
    for (size_t l = 0; l < 3; l++) {
        const size_t nd = leg[l].nd, old = leg[l].add ? nd - 1 : nd;
        stm_bdev *b[6] = {0};
        uint64_t dp = 0;
        stm_test_info("[%s %zu]", leg[l].add ? "an add to" : "a remove from", old);
        roster_cut(b, nd, leg[l].add, &dp);
        for (int dead = 0; dead < 2; dead++) {
            for (size_t i = 1; i < old; i++) {
                for (size_t j = i + 1; j < old; j++) {
                    if (dead && (i != 2 || j != 3)) continue;
                    stm_pool_open_opts o;
                    bool has = true;
                    STM_ASSERT_OK(rest_open(b, nd, 1u << i | 1u << j, dead, dp, &o,
                                            &has));
                    STM_ASSERT(!has);
                    STM_ASSERT_EQ(o.device_count, old);
                    STM_ASSERT(o.devices[old - 1].state != STM_DEV_STATE_REMOVED);
                }
            }
        }
        v5_close(nd, b);
    }
}

/* The rosters' picks judge a content alike by every device handed in (sync_far;
 * review ex r2 P2-1). A remove of device 1 of five is cut with its final on devices
 * 0 and 2, and the five's claim, whose writes fail there, is on device 1 alone: no
 * slot of the four that stay. Without device 3 the final is short of the four's
 * quorum by that vote. The five's pick passes it over; the four's, blind to the
 * claim, took it at the same gen: two answers, and the scan refused STM_EIO with
 * four devices of five there.
 *
 * Its ring unread (a slot of it fails every read), device 1 is an unknown vote to
 * the five's pick, which then takes the final by device 3's vote and its own. Read
 * for the four's pick all the same, its claim put that final out there alone: no
 * roster answered (review ex r3 P2-1). */
STM_TEST(sync_multi_a_claim_on_the_device_that_leaves_counts_for_both_rosters) {
    stm_bdev *b[5] = {0};
    v5_open("farclaim", 5, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(5, b, &p, &a);                           /* 1 */
    STM_ASSERT_OK(stm_sync_remove_device(s, 1, 1));
    STM_ASSERT(commit_failing_on(s, b, 5, 3, 0x1Au) != STM_OK);    /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    stm_pool_open_opts o;
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 5, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, 2u);
    STM_ASSERT_OK(cut_open(&o, b, 5, 3, 0x1Du));
    for (size_t i = 0; i < 5; i++) STM_ASSERT_EQ(holds_gen(b[i], 3), i < 3);
    stm_bdev *h[4] = { b[0], b[1], b[2], b[4] };
    stm_status st = stm_sync_scan_roster(h, 4, NULL, &o, &auth);
    stm_test_info("without device 3: the scan %d, gen %llu", (int)st,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT(o.devices[1].state != STM_DEV_STATE_REMOVED);
    fault_gen_copies(b[1], 5);
    STM_ASSERT(holds_gen(b[1], 3));
    st = stm_sync_scan_roster(h, 4, NULL, &o, &auth);
    stm_test_info("device 1's ring unread too: the scan %d, gen %llu", (int)st,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(auth, 3u);
    STM_ASSERT_EQ((int)o.devices[1].state, (int)STM_DEV_STATE_REMOVED);
    v5_close(5, b);
}

/* A writable open of what a scan answered, which must hold dp and claim past gen g,
 * its own claim: *seen the gens of g its devices then hold (bit i: b[i]). */
static void damaged_opens(stm_pool_open_opts *o, stm_bdev *b[], size_t nd, uint64_t g,
                          uint64_t dp, unsigned *seen)
{
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(o, &p, &a);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.auth_gen, g + 1u);
    STM_ASSERT(!si.read_only);
    bool has = false;
    if (dp != 0) {
        STM_ASSERT_OK(stm_alloc_is_allocated(a, dp, &has));
        STM_ASSERT(has);
    }
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    *seen = 0;
    for (size_t i = 0; i < nd; i++)
        if (b[i] && holds_gen(b[i], g)) *seen |= 1u << i;
}

/* OPEN-BUGS (ez), quorum_hidtop_buggy.cfg. Three devices, a commit's final (3)
 * acknowledged by devices 0 and 1; device 1's slot of it is damaged after: on every
 * copy (torn), or one reads blank and the others not at all. Device 1 shows gen 2
 * then, as device 2 does, and every device is read: the open took gen 2, and its
 * claim went over device 0's final, the last of an acknowledged commit. It takes
 * the final, writes it to the three first and is writable. */
STM_TEST(sync_multi_an_open_never_passes_over_a_commit_one_slot_of_which_is_damaged) {
    for (int torn = 0; torn < 2; torn++) {
        stm_bdev *b[3] = {0};
        v5_open(torn ? "hidtop1" : "hidtop0", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        uint64_t dp = 0, auth = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(commit_failing_on(s, b, 3, 3, 0x4u));        /* 2, 3 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (torn) tear_gen(b[1], 3);
        else hide_gen(b[1], 3);
        STM_ASSERT(holds_gen(b[0], 3) && !holds_gen(b[1], 3) && !holds_gen(b[2], 3));
        STM_ASSERT(holds_gen(b[1], 2) && holds_gen(b[2], 2));
        stm_pool_open_opts o;
        stm_status st = stm_sync_scan_roster(b, 3, NULL, &o, &auth);
        stm_test_info("[%s] the scan %d, gen %llu", torn ? "torn" : "unread", (int)st,
                      (unsigned long long)auth);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth, 3u);
        optsn(&o, b, 3);
        unsigned seen = 0;
        damaged_opens(&o, b, 3, 3, dp, &seen);
        STM_ASSERT_EQ(seen, 0x7u);
        v5_close(3, b);
    }
}

/* Past the tolerance no device shows such a commit, and the open must not answer an
 * older one in its place (votes 208, 213; quorum_above_buggy.cfg). Of the two that
 * hold it, device 2 is away and device 1's slot damaged: a quorum of three that may
 * hold a commit of gen 3. The scan, a read-only open and a dead open refuse, writing
 * nothing; with device 2 back the open answers it. Control: device 1's slot reads. */
STM_TEST(sync_multi_an_open_refuses_where_a_commit_no_device_shows_could_be) {
    stm_bdev *b[3] = {0};
    v5_open("above", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    uint64_t dp = 0, auth = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(commit_failing_on(s, b, 3, 3, 0x1u));            /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    stm_pool_open_opts o;
    for (int torn = 0; torn < 2; torn++) {
        if (torn) {
            stm_bdev_close(b[1]);                       /* it was read-only */
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            STM_ASSERT_OK(stm_bdev_open(g_v5_paths[1], &bo, &b[1]));
            tear_gen(b[1], 3);
        }
        const uint64_t w0 = v5_writes(2, b);
        stm_status st = stm_sync_scan_roster(b, 2, NULL, &o, &auth);
        stm_test_info("without device 2, slot torn %d: the scan %d", torn, (int)st);
        if (torn) STM_ASSERT_ERR(st, STM_EIO);
        else STM_ASSERT(st == STM_OK && auth == 3u);
        STM_ASSERT_EQ(v5_writes(2, b), w0);
        for (int dead = 0; dead < 1 + torn; dead++) {
            for (size_t i = 0; i < 2; i++) {
                stm_bdev_close(b[i]);
                stm_bdev_open_opts bo = stm_bdev_open_opts_default();
                bo.read_only = !dead;
                STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
            }
            optsn(&o, b, 3);
            o.devices[2].bdev = NULL;
            o.devices[2].state = STM_DEV_STATE_FAULTED;
            o.read_only = !dead;
            reopen_pool(&o, &p, &a);
            st = dead ? stm_sync_open_dead(p, a, make_wk(), NULL, NULL, 4u, 1, NULL, &s)
                      : stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
            stm_test_info("the %s open %d", dead ? "dead" : "read-only", (int)st);
            STM_ASSERT_EQ((int)st, torn ? (int)STM_EIO : (int)STM_OK);
            STM_ASSERT_EQ(v5_writes(2, b), 0u);
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
        }
    }
    STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, 3u);
    unsigned seen = 0;
    damaged_opens(&o, b, 3, 3, dp, &seen);
    STM_ASSERT_EQ(seen, 0x7u);
    v5_close(3, b);
}

/* The same where a roster change was cut (review ex r3 P2-2). Five devices, 4 dead: a
 * dead open claims (2), reserves (3) and dies with the removal's final (4) on devices
 * 0 and 1; device 2's slot of 4 is damaged. The five's pick, device 4 its unknown
 * vote, counted that slot for the final and took it; the four's, with none, did not
 * look at gen 4 and took the five's reservation: no roster answered, four devices of
 * five there. */
STM_TEST(sync_multi_a_cut_remove_and_one_damaged_slot_still_open) {
    stm_bdev *b[5] = {0};
    v5_open("rmdamaged", 5, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(5, b, &p, &a);                           /* 1 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    stm_pool_open_opts o;
    optsn(&o, b, 5);
    o.devices[4].bdev = NULL;
    o.devices[4].state = STM_DEV_STATE_FAULTED;
    gens_obs_ctx gc[2] = { { 4, 4, b[2] }, { 4, 4, b[3] } };
    stm_bdev_io_observer go[2] = { { gens_obs, &gc[0] }, { gens_obs, &gc[1] } };
    for (int i = 0; i < 2; i++) stm_bdev_set_io_observer_for_test(b[2 + i], &go[i]);
    reopen_pool(&o, &p, &a);
    STM_ASSERT(stm_sync_open_dead(p, a, make_wk(), NULL, NULL, UINT64_C(1) << 4, 1,
                                  NULL, &s) != STM_OK);
    for (int i = 0; i < 2; i++) stm_bdev_set_io_observer_for_test(b[2 + i], NULL);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    for (size_t i = 0; i < 4; i++) {
        STM_ASSERT(holds_gen(b[i], 3));
        STM_ASSERT_EQ(holds_gen(b[i], 4), i < 2);
    }
    hide_gen(b[2], 4);
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(b, 4, NULL, &o, &auth);
    stm_test_info("the scan of the four %d, gen %llu", (int)st,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(auth, 4u);
    STM_ASSERT_EQ((int)o.devices[4].state, (int)STM_DEV_STATE_REMOVED);
    unsigned seen = 0;
    damaged_opens(&o, b, 4, 4, 0, &seen);
    STM_ASSERT_EQ(seen, 0xFu);
    v5_close(5, b);
}

/* And where the damaged slot is the only one the added device wrote, so that its
 * ring shows no uberblock at all. An add to five, or to three, is acknowledged on
 * every device but the last of the old ones (two of five). Each roster's pick counts
 * that slot for the final, the old one's as a device handed in that is no slot of
 * its own (far_hidden): counted for one of them, the scan had two answers or none. */
STM_TEST(sync_multi_an_added_device_whose_one_slot_is_damaged_leaves_a_pool_that_opens) {
    static const struct { size_t nd; unsigned miss; } leg[] = { { 6, 0x18u }, { 4, 0x4u } };
    for (size_t l = 0; l < 2; l++) {
        const size_t nd = leg[l].nd;
        stm_bdev *b[6] = {0};
        uint64_t dp = 0, auth = 0;
        STM_ASSERT_OK(roster_change("adddamaged", b, nd, true, leg[l].miss, &dp));
        tear_gen(b[nd - 1], 3);
        stm_pool_open_opts o;
        stm_status st = stm_sync_scan_roster(b, nd, NULL, &o, &auth);
        stm_test_info("an add to %zu: the scan %d, gen %llu, %zu slots", nd - 1, (int)st,
                      (unsigned long long)auth, st == STM_OK ? (size_t)o.device_count : 0u);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(auth, 3u);
        STM_ASSERT_EQ((size_t)o.device_count, nd);
        unsigned seen = 0;
        damaged_opens(&o, b, nd, 3, dp, &seen);
        STM_ASSERT_EQ(seen, (1u << nd) - 1u);
        v5_close(nd, b);
    }
}

/* A device beside the pool that a session adds after all. An add to three is cut with
 * its final on the added device alone; the scan answers the three and names that
 * device beside them. The session adds it again, as a new device, and the next open
 * on the same pool handle has it as a slot: it is not handed to that open's scan a
 * second time, which refuses one device in two handles (STM_EINVAL). */
STM_TEST(sync_multi_a_device_beside_the_pool_is_a_slot_once_added) {
    stm_bdev *b[6] = {0};
    uint64_t dp = 0, auth = 0;
    STM_ASSERT(roster_change("besideadded", b, 4, true, 0x7u, &dp) != STM_OK);
    STM_ASSERT(holds_gen(b[3], 3));
    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 4, NULL, &o, &auth));
    STM_ASSERT_EQ((size_t)o.device_count, 3u);
    STM_ASSERT_EQ(o.beside_count, 1u);
    STM_ASSERT(o.beside[0] == b[3]);
    stm_pool *p = NULL;
    stm_alloc *a = NULL, *a2 = NULL;
    stm_sync *s = NULL;
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    uint64_t du[2] = { 9, DEV_UUID_HI };
    STM_ASSERT_OK(stm_alloc_create(b[3], POOL_UUID, du, TEST_BOOTSTRAP_BYTES, &a2));
    STM_ASSERT_OK(stm_alloc_set_device_id(a2, 3));
    stm_pool_device ad = {
        .uuid = { 9, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
        .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
        .state = STM_DEV_STATE_ONLINE, .bdev = b[3],
    };
    STM_ASSERT_OK(stm_pool_add_device(p, &ad));
    STM_ASSERT_OK(stm_sync_attach_alloc(s, 3, a2));
    STM_ASSERT_OK(stm_sync_commit(s));
    drop_sync(&s);
    drop_alloc(&a);
    drop_alloc(&a2);
    STM_ASSERT_OK(stm_alloc_open_blank(b[0], &a));
    STM_ASSERT_OK(stm_alloc_set_device_id(a, 0));
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT(!si.read_only);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(4, b);
}

/* Slots that read again, a device gone after (review ex r3 P3-1): more devices
 * impaired by turns than the pool tolerates, and nothing acknowledged is lost. An add
 * to four is acknowledged, its final (3) on all but device 0. While devices 2 and 3
 * do not read their slots of 3, the next open, of what the scan answers, dies with
 * its claim on device 1 alone. They read again and device 3 goes. The open answered
 * the four at gen 2, its claim cut the final (sync_final_was_cut) to every pick, and
 * the four answered again: the commit was gone. */
STM_TEST(sync_multi_slots_that_read_again_never_cost_an_acknowledged_commit) {
    stm_bdev *b[6] = {0};
    uint64_t dp = 0, auth = 0;
    STM_ASSERT_OK(roster_change("readagain", b, 5, true, 0x1u, &dp));
    for (size_t i = 2; i < 4; i++) hide_gen(b[i], 3);
    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 5, NULL, &o, &auth));
    stm_test_info("two slots unread: gen %llu, %zu slots", (unsigned long long)auth,
                  (size_t)o.device_count);
    STM_ASSERT_OK(cut_open(&o, b, o.device_count, auth + 1u, 0x1Du));
    STM_ASSERT(holds_gen(b[1], auth + 1u));
    for (size_t i = 2; i < 4; i++) {
        stm_bdev_inject_read_range_clear(b[i]);
        STM_ASSERT(holds_gen(b[i], 3));
    }
    bool has = false;
    STM_ASSERT_OK(rest_open(b, 5, 0x8u, false, dp, &o, &has));
    STM_ASSERT(has);
    STM_ASSERT_EQ((size_t)o.device_count, 5u);
    v5_close(5, b);
}

/* Only a final is cut by another roster's content (sync_final_was_cut): two claims
 * of one gen under two rosters say nothing of each other. A remove of device 3 of
 * four is cut with its final (3) on device 0; the four's open dies with its claim of
 * 3 on device 1; without device 1 a dead open of the three puts the final on device 2
 * and dies with its claim (4) on device 0. Then device 0 takes no write and does not
 * read its slot of 3 while the four open again, and their claim of 4 is acknowledged
 * on the rest. Without device 1 each claim could have been: the scan refuses. Judged
 * cut by each other, both were passed over, the acknowledged one too. */
STM_TEST(sync_multi_claims_of_two_rosters_do_not_cut_each_other) {
    stm_bdev *b[6] = {0};
    uint64_t dp = 0, auth = 0;
    STM_ASSERT(roster_change("twoclaims", b, 4, false, 0xEu, &dp) != STM_OK);
    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 4, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, 2u);
    STM_ASSERT_OK(cut_open(&o, b, 4, 3, 0xDu));
    optsn(&o, b, 4);
    o.devices[1].bdev  = o.devices[3].bdev = NULL;
    o.devices[1].state = STM_DEV_STATE_FAULTED;
    o.devices[3].state = STM_DEV_STATE_REMOVED;
    STM_ASSERT_OK(cut_open_dead(&o, b, 3, 4, 0xEu, 0x2u));
    for (size_t i = 0; i < 4; i++) {
        STM_ASSERT_EQ(holds_gen(b[i], 3), i != 3);
        STM_ASSERT_EQ(holds_gen(b[i], 4), i == 0);
    }
    hide_gen(b[0], 3);
    gens_obs_ctx c = { 3, 4, b[0] };
    stm_bdev_io_observer ob = { gens_obs, &c };
    STM_ASSERT_OK(stm_sync_scan_roster(b, 4, NULL, &o, &auth));
    STM_ASSERT(auth == 3u && o.devices[3].state != STM_DEV_STATE_REMOVED);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(&o, &p, &a);
    stm_bdev_set_io_observer_for_test(b[0], &ob);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    stm_bdev_set_io_observer_for_test(b[0], NULL);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    stm_bdev_inject_read_range_clear(b[0]);
    for (size_t i = 0; i < 4; i++) STM_ASSERT(holds_gen(b[i], 3) && holds_gen(b[i], 4));

    stm_bdev *h[3] = { b[0], b[2], b[3] };
    stm_status st = stm_sync_scan_roster(h, 3, NULL, &o, &auth);
    stm_test_info("without device 1: the scan %d, gen %llu", (int)st,
                  st == STM_OK ? (unsigned long long)auth : 0ull);
    STM_ASSERT_ERR(st, STM_EIO);
    STM_ASSERT_OK(stm_sync_scan_roster(b, 4, NULL, &o, &auth));
    STM_ASSERT(auth == 4u && o.devices[3].state != STM_DEV_STATE_REMOVED);
    v5_close(4, b);
}

/* A roster whose pick refuses refuses the scan by a commit two gens above the answer
 * (sync_poisons). The same cut remove and cut claim; without device 1 a dead open of
 * the three puts the final (3) on device 2, has its claim (4) acknowledged there and
 * on device 0, and dies. Then device 0's slot of 4 is damaged and device 2 goes. The
 * three's pick refuses: 4 may be on both. The four's answers at 2, and at 3, one
 * above, the three show only their final, cut by the claim on device 1: it does not
 * count there, and the scan answered the four, below an acknowledged claim. */
STM_TEST(sync_multi_a_claim_made_on_a_cut_final_is_never_passed_over) {
    stm_bdev *b[6] = {0};
    uint64_t dp = 0, auth = 0;
    STM_ASSERT(roster_change("cutclaimed", b, 4, false, 0xEu, &dp) != STM_OK);
    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 4, NULL, &o, &auth));
    STM_ASSERT_OK(cut_open(&o, b, 4, 3, 0xDu));
    optsn(&o, b, 4);
    o.devices[1].bdev  = o.devices[3].bdev = NULL;
    o.devices[1].state = STM_DEV_STATE_FAULTED;
    o.devices[3].state = STM_DEV_STATE_REMOVED;
    STM_ASSERT_OK(cut_open_dead(&o, b, 3, 4, 0u, 0x2u));
    for (size_t i = 0; i < 4; i++) {
        STM_ASSERT_EQ(holds_gen(b[i], 3), i != 3);
        STM_ASSERT_EQ(holds_gen(b[i], 4), i == 0 || i == 2);
    }
    tear_gen(b[0], 4);
    stm_bdev *h[3] = { b[0], b[1], b[3] };
    stm_status st = stm_sync_scan_roster(h, 3, NULL, &o, &auth);
    stm_test_info("without device 2: the scan %d, gen %llu", (int)st,
                  st == STM_OK ? (unsigned long long)auth : 0ull);
    STM_ASSERT_ERR(st, STM_EIO);
    STM_ASSERT_OK(stm_sync_scan_roster(b, 4, NULL, &o, &auth));
    STM_ASSERT(auth == 4u && o.devices[3].state == STM_DEV_STATE_REMOVED);
    unsigned seen = 0;
    damaged_opens(&o, b, 4, 4, dp, &seen);
    STM_ASSERT_EQ(seen, 0x7u);
    v5_close(4, b);
}

/* OPEN-BUGS (em), guided/gT1: a claim is never acknowledged below a stale one.
 * After cut_add every device reads, and nothing of gen 3 could have been
 * acknowledged: the five's open does not take the add's final (vote 207), and
 * leaves no claim at 4 on device 4 for the old four's, which frees the add's tree,
 * to be acknowledged under. Handed devices 0, 1 and 4 the scan must not answer the
 * five on that tree. (With devices away they take it: the next test.) */
STM_TEST(sync_multi_a_scan_never_answers_a_tree_a_later_claim_freed) {
    stm_bdev *b[5] = {0};
    cut_add("forkfreed", b);
    stm_pool_open_opts now, old;
    optsn(&now, b, 5);
    stm_status two = cut_open(&now, b, 5, 4, 0xFu);
    bool stale = holds_gen(b[4], 4);
    optsn(&old, b, 4);
    stm_status three = cut_open(&old, b, 4, 0, 0u);
    STM_ASSERT_OK(three);
    stm_bdev *h[3] = { b[0], b[1], b[4] };
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(h, 3, NULL, &po, &auth);
    stm_test_info("[forkfreed] the five %d, device 4 at 4: %d; the four %d; "
                  "the scan of 0, 1, 4: %d, %zu devices, gen %llu", (int)two,
                  (int)stale, (int)three, (int)st,
                  st == STM_OK ? po.device_count : 0u,
                  (unsigned long long)auth);
    STM_ASSERT(two != STM_OK && !stale);
    STM_ASSERT(st != STM_OK || po.device_count == 4);
    v5_close(5, b);
}

/* The same freed tree by devices that were away while the five opened
 * (cut_add_dead_open) and are back: they could have held the add's final, so the
 * five mount it. Claimed at once, at 4 on device 4 alone, the old four's claim
 * at 3 is then acknowledged and frees the add's tree, and the scan of devices 0,
 * 1 and 4 answers the five on it. Written to a quorum at 3 first (roster.tla
 * LevelLeans), the final outlasts their absence: the old four refuse. */
STM_TEST(sync_multi_devices_that_come_back_never_bring_back_a_freed_tree) {
    stm_bdev *b[5] = {0};
    cut_add_dead_open("forkback", b, false);
    stm_pool_open_opts old;
    optsn(&old, b, 4);
    stm_status three = cut_open(&old, b, 4, 0, 0u);
    stm_bdev *h[3] = { b[0], b[1], b[4] };
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(h, 3, NULL, &po, &auth);
    stm_test_info("[forkback] the four %d; the scan of 0, 1, 4: %d, %zu "
                  "devices, gen %llu", (int)three, (int)st,
                  st == STM_OK ? po.device_count : 0u,
                  (unsigned long long)auth);
    STM_ASSERT(three != STM_OK || st != STM_OK || po.device_count == 4);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(po.device_count, 5u);
    v5_close(5, b);
}

/* A slot that does not read while the five open and reads again after (device 3's
 * of gen 3, blank). It could hold the add's final, but beside the old roster's
 * claim that final was not acknowledged (sync_final_was_cut): the five's open
 * refuses and leaves no claim, and the scan answers the old four, with the slot
 * unread and read. */
STM_TEST(sync_multi_a_slot_that_reads_again_leaves_a_pool_that_opens) {
    stm_bdev *b[5] = {0};
    cut_add("forkslot", b);
    stm_pool_open_opts now;
    optsn(&now, b, 5);
    fault_gen_copies(b[3], 3);
    stm_status two = cut_open(&now, b, 5, 4, 0xFu);
    STM_ASSERT(two != STM_OK && !holds_gen(b[4], 4));
    for (int again = 0; again < 2; again++) {
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_status st = stm_sync_scan_roster(b, 5, NULL, &po, &auth);
        stm_test_info("[forkslot] the five %d; the scan %d, %zu devices, gen %llu",
                      (int)two, (int)st, st == STM_OK ? po.device_count : 0u,
                      (unsigned long long)auth);
        STM_ASSERT_OK(st);
        STM_ASSERT_EQ(po.device_count, 4u);
        stm_bdev_inject_read_range_clear(b[3]);
    }
    v5_close(5, b);
}

/* OPEN-BUGS (en). Two power losses and no failing disk: the add's final on
 * devices 1 and 4, then the old roster's claim, gen 3 too, on devices 0
 * and 2, the power lost while device 3's first copy was written (torn;
 * its other copies as before). A device that confirmed gen 3 has it on
 * every copy, so device 3 did not, and neither content was acknowledged:
 * the scan answers. With three copies torn it cannot tell, and either could
 * have been: the claim is the one (OPEN-BUGS (ex)), the old roster's still. */
STM_TEST(sync_multi_one_torn_copy_and_no_failing_disk_leaves_a_pool_that_opens) {
    stm_bdev *b[5] = {0};
    cut_add_ex("forkcrash", b, 0xAu);
    uint8_t c[STM_UB_SIZE];
    STM_ASSERT_OK(stm_bdev_read(b[3], gen_copy_off(3, 0), c, sizeof c));
    c[384] ^= 0xffu;
    STM_ASSERT_OK(stm_bdev_write(b[3], gen_copy_off(3, 0), c, sizeof c));
    stm_pool_open_opts po;
    uint64_t auth = 0;
    stm_status st = stm_sync_scan_roster(b, 5, NULL, &po, &auth);
    stm_test_info("[forkcrash] the scan %d, %zu devices, gen %llu", (int)st,
                  st == STM_OK ? po.device_count : 0u,
                  (unsigned long long)auth);
    STM_ASSERT_OK(st);
    STM_ASSERT_EQ(po.device_count, 4u);
    for (uint32_t li = 1; li < 3; li++) {
        STM_ASSERT_OK(stm_bdev_read(b[3], gen_copy_off(3, li), c, sizeof c));
        c[384] ^= 0xffu;
        STM_ASSERT_OK(stm_bdev_write(b[3], gen_copy_off(3, li), c, sizeof c));
    }
    STM_ASSERT_OK(stm_sync_scan_roster(b, 5, NULL, &po, &auth));
    STM_ASSERT_EQ(po.device_count, 4u);
    v5_close(5, b);
}

/* Three devices, a commit's final at 3 on device 0 alone, device 1 at 4
 * with its slot of 3 torn, device 2 at 2: the final is possible with one
 * holder and one hidden slot, and the open levels it. */
static void level_state(const char *tag, stm_bdev *b[3])
{
    v5_open(tag, 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    uint64_t dp = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_ERR(commit_failing_on(s, b, 3, 3, 0x6u), STM_EQUORUM);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    t3_regen(b[1], 2, 4);
    tear_gen(b[1], 3);
    stm_uberblock u;
    STM_ASSERT(holds_gen(b[0], 3) && !holds_gen(b[2], 3));
    STM_ASSERT_ERR(stm_sb_gen_read(b[1], 3, &u, NULL), STM_EIO);
}

/* The level no quorum takes, some device read-only: a read-only session at
 * the gen taken, and no claim left on the device that takes writes.
 * Control, every device writable: a quorum holds 3, and the claim is 4. */
STM_TEST(sync_multi_a_level_no_quorum_takes_leaves_no_claim) {
    for (int ro = 0; ro < 2; ro++) {
        stm_bdev *b[3] = {0};
        level_state(ro ? "lvlro" : "lvlrw", b);
        for (int i = 1; i < 3 && ro; i++) {
            stm_bdev_close(b[i]);
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = true;
            STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
        }
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        stm_pool_open_opts o;
        optsn(&o, b, 3);
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        STM_ASSERT_EQ(si.auth_gen, ro ? 3u : 4u);
        STM_ASSERT_EQ(holds_gen(b[0], 4), ro == 0);
        STM_ASSERT_EQ(holds_gen(b[2], 3), ro == 0);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Writes of the copies of gen's slot on one device, each with the flushes made
 * before it since arming. fail_at > 0: the flush after the fail_at-th fails. */
typedef struct {
    stm_bdev *d;
    uint64_t  gen, f0;
    int       copies, fail_at;
    uint64_t  round[STM_UB_COPIES];
} count_obs_ctx;
static void count_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)len;
    count_obs_ctx *c = ctx_;
    if (!is_write) return;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        if (off != gen_copy_off(c->gen, li)) continue;
        uint64_t f = 0;
        stm_bdev_io_stats(c->d, NULL, NULL, &f);
        c->round[li] = f - c->f0;
        if (++c->copies == c->fail_at) stm_bdev_inject_fail_after(c->d, 2);
    }
}

/* The one device that holds the content levelled may hold the last copies of
 * an acknowledged one: the level flushes, then writes each copy of every device
 * once, two before a flush and two after it, and on a holder never all that
 * held it before that flush. */
STM_TEST(sync_multi_a_level_never_risks_every_copy_of_a_holder) {
    for (uint32_t torn = 0; torn < STM_UB_COPIES; torn++) {
        stm_bdev *b[3] = {0};
        level_state("lvlhold", b);
        for (uint32_t li = 0; li < torn; li++) {
            uint8_t c[STM_UB_SIZE];
            uint64_t off = gen_copy_off(3, li);
            STM_ASSERT_OK(stm_bdev_read(b[0], off, c, sizeof c));
            c[384] ^= 0xffu;
            STM_ASSERT_OK(stm_bdev_write(b[0], off, c, sizeof c));
        }
        count_obs_ctx c[3];
        stm_bdev_io_observer o[3];
        for (int i = 0; i < 3; i++) {
            c[i] = (count_obs_ctx){ .d = b[i], .gen = 3 };
            stm_bdev_io_stats(b[i], NULL, NULL, &c[i].f0);
            o[i] = (stm_bdev_io_observer){ count_obs, &c[i] };
            stm_bdev_set_io_observer_for_test(b[i], &o[i]);
        }
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        stm_pool_open_opts po;
        optsn(&po, b, 3);
        reopen_pool(&po, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        for (int i = 0; i < 3; i++) {
            stm_bdev_set_io_observer_for_test(b[i], NULL);
            STM_ASSERT_EQ(c[i].copies, (int)STM_UB_COPIES);
        }
        uint32_t held_first = 0, torn_first = 0;
        for (int i = 0; i < 3; i++) {
            uint32_t first = 0;
            for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
                STM_ASSERT(c[i].round[li] == 1u || c[i].round[li] == 2u);
                if (c[i].round[li] != 1u) continue;
                first++;
                if (i == 0 && li < torn) torn_first++;
                else if (i == 0) held_first++;
            }
            STM_ASSERT_EQ(first, STM_UB_COPIES / 2u);
        }
        stm_test_info("[%u torn] %u torn and %u of %u holding copies in the "
                      "first round", (unsigned)torn, (unsigned)torn_first,
                      (unsigned)held_first, (unsigned)(STM_UB_COPIES - torn));
        STM_ASSERT_EQ(torn_first, torn < 2u ? torn : 2u);
        STM_ASSERT(held_first < STM_UB_COPIES - torn);
        for (int i = 0; i < 3; i++)
            for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
                stm_uberblock u;
                STM_ASSERT_OK(stm_sb_label_read(b[i], li, 3u, &u));
                STM_ASSERT_EQ(stm_load_le64(u.ub_gen), 3u);
            }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* A device whose flush fails confirms nothing, though it reads every copy
 * back. Three healthy devices; the flush after the second or the fourth copy
 * of the level fails on those of `mask`. On one of them, the other two are a
 * quorum and the claim lands at 2; on two, the open fails STM_EQUORUM and no
 * device holds a claim. Asked again, it opens. */
STM_TEST(sync_multi_a_level_counts_only_what_it_flushed) {
    for (int leg = 0; leg < 4; leg++) {
        const unsigned mask = (leg & 1) ? 0x6u : 0x2u;
        const int at = (leg & 2) ? 4 : 2;
        stm_bdev *b[3] = {0};
        v5_open("lvlflush", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        count_obs_ctx c[3];
        stm_bdev_io_observer o[3];
        for (int i = 0; i < 3; i++) {
            c[i] = (count_obs_ctx){ .d = b[i], .gen = 1,
                                    .fail_at = ((mask >> i) & 1u) ? at : 0 };
            stm_bdev_io_stats(b[i], NULL, NULL, &c[i].f0);
            o[i] = (stm_bdev_io_observer){ count_obs, &c[i] };
            stm_bdev_set_io_observer_for_test(b[i], &o[i]);
        }
        stm_pool_open_opts po;
        optsn(&po, b, 3);
        reopen_pool(&po, &p, &a);
        stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        for (int i = 0; i < 3; i++) {
            stm_bdev_set_io_observer_for_test(b[i], NULL);
            STM_ASSERT_EQ(c[i].copies, ((mask >> i) & 1u) ? at : 4);
            STM_ASSERT_EQ(stm_bdev_inject_fired_count(b[i]),
                          (mask >> i) & 1u);
        }
        const bool two = (leg & 1) != 0;
        STM_ASSERT_EQ((int)st, two ? (int)STM_EQUORUM : (int)STM_OK);
        for (int i = 0; i < 3; i++) STM_ASSERT_EQ(holds_gen(b[i], 2), !two);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        reopen_pool(&po, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

static bool copy_file(const char *from, const char *to)
{
    FILE *in = fopen(from, "rb"), *out = fopen(to, "wb");
    char *buf = malloc(1u << 20);
    bool ok = in && out && buf;
    size_t n = 0;
    while (ok && (n = fread(buf, 1, 1u << 20, in)) > 0)
        ok = fwrite(buf, 1, n, out) == n;
    if (in) ok = !ferror(in) && ok;
    if (in) fclose(in);
    if (out) ok = fclose(out) == 0 && ok;
    free(buf);
    return ok;
}

/* The disks as a power loss leaves them at the first write of gen's copies on
 * d: each device flushed since the arming as it is, each other as its
 * platter file. */
typedef struct {
    stm_bdev *const *b;
    size_t    nd;
    uint64_t  gen, f0[5];
    char      platter[5][300], image[5][300];
    bool      taken, ok;
    unsigned  flushed;
} power_obs_ctx;
static void power_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    (void)len;
    power_obs_ctx *c = ctx_;
    if (!is_write || c->taken) return;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++)
        if (off == gen_copy_off(c->gen, li)) c->taken = true;
    if (!c->taken) return;
    c->ok = true;
    for (size_t i = 0; i < c->nd; i++) {
        uint64_t f = 0;
        stm_bdev_io_stats(c->b[i], NULL, NULL, &f);
        bool fl = f > c->f0[i];
        if (fl) c->flushed |= 1u << i;
        c->ok = copy_file(fl ? g_v5_paths[i] : c->platter[i], c->image[i]) &&
                c->ok;
    }
}

/* An open claims one past a gen a quorum of the disks has, not of their
 * caches. A commit's reservation at 2 reaches every device and the process is
 * killed before the barrier that flushes it: the gen reads back on all and is
 * on no medium. The next open takes it; the power fails once its claim at 3 is
 * durable on device 0 and before device 1 takes it. With the reservation then
 * on device 0 alone, that device is two gens past every other and every open
 * refuses, no disk having failed (quorum_power_buggy.cfg). */
STM_TEST(sync_multi_a_claim_waits_for_a_quorum_flushed) {
    static const size_t sizes[] = { 2, 3, 5 };
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; k++) {
        const size_t nd = sizes[k];
        stm_bdev *b[5] = {0};
        v5_open("lvlpower", nd, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(nd, b, &p, &a);                      /* 1 */
        static power_obs_ctx c;
        memset(&c, 0, sizeof c);
        c.b = b;
        c.nd = nd;
        c.gen = 3;
        for (size_t i = 0; i < nd; i++) {
            snprintf(c.platter[i], sizeof c.platter[i], "%.255s.platter",
                     g_v5_paths[i]);
            snprintf(c.image[i], sizeof c.image[i], "%.255s.image", g_v5_paths[i]);
            STM_ASSERT(copy_file(g_v5_paths[i], c.platter[i]));
        }
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT(commit_failing_on(s, b, nd, 3, 0x1fu) != STM_OK);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        for (size_t i = 0; i < nd; i++) {
            STM_ASSERT(holds_gen(b[i], 2) && !holds_gen(b[i], 3));
            stm_bdev_io_stats(b[i], NULL, NULL, &c.f0[i]);
        }
        stm_bdev_io_observer o = { power_obs, &c };
        stm_bdev_set_io_observer_for_test(b[1], &o);
        stm_pool_open_opts po;
        optsn(&po, b, nd);
        reopen_pool(&po, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        stm_bdev_set_io_observer_for_test(b[1], NULL);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT(c.taken && c.ok && (c.flushed & 1u));
        for (size_t i = 0; i < nd; i++) {
            stm_bdev_close(b[i]);
            STM_ASSERT(copy_file(c.image[i], g_v5_paths[i]));
            unlink(c.image[i]);
            unlink(c.platter[i]);
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
        }
        STM_ASSERT(holds_gen(b[0], 3) && !holds_gen(b[1], 3));
        optsn(&po, b, nd);
        reopen_pool(&po, &p, &a);
        stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        stm_test_info("[%zu devices] flushed before the claim 0x%x, the open "
                      "after the power loss %d", nd, c.flushed, (int)st);
        STM_ASSERT_OK(st);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(nd, b);
    }
}

/* A level of a tree taken below the gen: the state of
 * sync_multi_open_steps_down_past_a_gen_nothing_acknowledged with device
 * 1's slot of 3 torn, so Y's claim at 3 has two holders and one hidden slot
 * of quorum 3. The open writes it at 4 over the three contents one device
 * each holds there, then claims 5. Claimed at once, 4 kept X's claim of the
 * freed tree. */
STM_TEST(sync_multi_a_tree_taken_below_is_levelled_at_the_gen_taken) {
    stm_bdev *b[Q4] = {0};
    ej_build("ejlevel", b);
    q4_copy_gen(b[0], 3, false, g_ej.f3[0]);
    q4_copy_gen(b[0], 4, false, g_ej.x4[0]);
    q4_copy_gen(b[1], 4, false, g_ej.r4[1]);
    q4_copy_gen(b[2], 4, false, g_ej.z4[2]);
    tear_gen(b[1], 3);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = ej_open(b, &p, &a, 5u);
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    STM_ASSERT_EQ(si.alloc_root_paddr, g_ej.t1);
    ej_close(s, p, a);
    for (int i = 0; i < Q4; i++) {
        STM_ASSERT_EQ(q4_root(b[i], 4), g_ej.t1);
        STM_ASSERT_EQ(q4_root(b[i], 5), g_ej.t1);
    }
    q4_close(b);
    q4_unlink();
}

/* Vote 213's rule is not for a pool that tolerates no slot unread. Two
 * devices acknowledge gen 3; the next commit's reservation at 4 reaches
 * device 1 alone, whose slot of 3 is then torn. Gen 3 is possible by that
 * slot alone, and every open, a read-only one too, refused STM_EIO for good
 * though both devices read. The open mounts gen 3, writes it again on device
 * 1 and claims at 4. */
STM_TEST(sync_multi_two_devices_and_one_damaged_slot_open) {
    for (int ro = 1; ro >= 0; ro--) {
        stm_bdev *b[2] = {0};
        v5_open(ro ? "two_ro" : "two_rw", 2, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(2, b, &p, &a);                       /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_ERR(commit_failing_on(s, b, 2, 4, 0x1u), STM_EQUORUM);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        uint64_t root = q4_root(b[0], 3);
        tear_gen(b[1], 3);
        stm_uberblock u;
        STM_ASSERT(root != 0 && holds_gen(b[0], 3) && !holds_gen(b[0], 4));
        STM_ASSERT(holds_gen(b[1], 4));
        STM_ASSERT_ERR(stm_sb_gen_read(b[1], 3, &u, NULL), STM_EIO);
        for (int i = 0; i < 2 && ro; i++) {
            stm_bdev_close(b[i]);
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = true;
            STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
        }
        stm_pool_open_opts o;
        optsn(&o, b, 2);
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        STM_ASSERT_EQ(si.auth_gen, ro ? 3u : 4u);
        STM_ASSERT_EQ(si.alloc_root_paddr, root);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT_EQ(holds_gen(b[1], 3), ro == 0);
        STM_ASSERT_EQ(holds_gen(b[0], 4), ro == 0);
        v5_close(2, b);
    }
}

/* A pool of two tolerates no slot unread, and vote 213's rule is not asked of
 * it: within one roster no open there leaves an older claim above a freed
 * tree. Over two it can. A remove of device 2 is cut, its final at 3 (roster
 * of devices 0 and 1) on device 0 alone; the three then acknowledge a claim at
 * 3 on devices 1 and 2, which frees the final's tree, and the next reservation
 * at 4 reaches device 1 alone. Devices 0 and 1 handed in without 2, device 1's
 * slot of 3 hidden: the final has one holder and one hidden slot of a
 * quorum of two. The open must refuse, writing nothing: at 4 device 1 holds the
 * reservation of the three, which device 2 may hold too, so its pick takes that,
 * another roster's, device 0's slot of 4 read or not (hide4). (Looking no higher
 * than the gen both devices reach, the pick took the final, and the scan of its
 * handles refused it: roster_two_nopoison_buggy.cfg.) Control: the remove
 * acknowledged, the same two open. */
STM_TEST(sync_multi_two_devices_never_open_a_final_another_roster_freed) {
    for (int leg = 0; leg < 3; leg++) {
        const bool control = leg == 2, hide4 = leg == 1;
        stm_bdev *b[3] = {0};
        v5_open("tworoster", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_remove_device(s, 2, 1));
        stm_status rm = control ? stm_sync_commit(s)               /* 2, 3 */
                                : commit_failing_on(s, b, 3, 3, 0x6u);
        STM_ASSERT_EQ(rm == STM_OK, control);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT(holds_gen(b[0], 3) && holds_gen(b[1], 3) == control);
        stm_pool_open_opts o;
        if (!control) {
            gens_obs_ctx c = { 3, 3, b[0] };
            stm_bdev_io_observer ob = { gens_obs, &c };
            stm_bdev_set_io_observer_for_test(b[0], &ob);
            optsn(&o, b, 3);
            reopen_pool(&o, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
            stm_bdev_set_io_observer_for_test(b[0], NULL);
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT(commit_failing_on(s, b, 3, 4, 0x5u) != STM_OK);
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            STM_ASSERT(holds_gen(b[1], 3) && holds_gen(b[2], 3));
            STM_ASSERT(q4_root(b[0], 3) != q4_root(b[1], 3));
            STM_ASSERT(!holds_gen(b[0], 4) && holds_gen(b[1], 4) &&
                       !holds_gen(b[2], 4));
            hide_gen(b[1], 3);
            if (hide4) hide_gen(b[0], 4);
        }
        optsn(&o, b, 3);
        o.devices[2].state = STM_DEV_STATE_REMOVED;
        o.devices[2].bdev = NULL;
        reopen_pool(&o, &p, &a);
        uint64_t w0 = v5_writes(3, b);
        stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        stm_test_info("[leg %d] the two of three open %d", leg, (int)st);
        if (control) {
            STM_ASSERT_OK(st);
        } else {
            STM_ASSERT_ERR(st, STM_ECORRUPT);
            STM_ASSERT_EQ(v5_writes(3, b) - w0, 0u);
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* What a scan of h answers: its status, and its slots and gen when it does. */
static stm_status scan_says(const char *what, stm_bdev *const h[], size_t n,
                            size_t *slots, uint64_t *auth)
{
    stm_pool_open_opts o;
    memset(&o, 0, sizeof o);
    *auth = 0;
    const stm_status st = stm_sync_scan_roster(h, n, NULL, &o, auth);
    *slots = st == STM_OK ? o.device_count : 0;
    stm_test_info("%s: the scan %d, %zu slots, gen %llu", what, (int)st, *slots,
                  (unsigned long long)*auth);
    return st;
}

/* An add to a pool of one is cut with its final on the added device alone, and the
 * pool of one goes on: its claim takes that gen, and frees the add's tree. With the
 * claim's slot damaged the disks read as they would had the add been acknowledged,
 * and neither roster may answer (review ex r4 P2-2; roster_one_own_buggy.cfg).
 * The added device not handed in, nothing says that the pool of one was past the
 * gen it shows. Its other slots damaged too, one by one, nothing says any more that
 * there was a pool of one: refused all the same (review ex r6 P2-1;
 * roster_one_below_buggy.cfg). */
STM_TEST(sync_multi_a_pool_of_one_never_opens_a_cut_adds_freed_tree) {
    stm_bdev *b[6] = {0};
    uint64_t dp = 0, auth = 0;
    size_t slots = 0;
    STM_ASSERT(roster_change("onecut", b, 2, true, 0x1u, &dp) != STM_OK);
    STM_ASSERT(holds_gen(b[1], 3) && !holds_gen(b[0], 3));
    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 2, NULL, &o, &auth));
    STM_ASSERT_EQ((size_t)o.device_count, 1u);
    STM_ASSERT_EQ(auth, 2u);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));     /* 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(holds_gen(b[0], 3));
    STM_ASSERT(q4_root(b[0], 3) != q4_root(b[1], 3));
    STM_ASSERT_OK(scan_says("the claim there", b, 2, &slots, &auth));
    STM_ASSERT(slots == 1u && auth == 3u);
    tear_copies(b[0], 3, STM_UB_COPIES);
    STM_ASSERT_ERR(scan_says("its slot damaged", b, 2, &slots, &auth), STM_EIO);
    STM_ASSERT_OK(scan_says("alone", b, 1, &slots, &auth));
    STM_ASSERT(slots == 1u && auth == 2u);
    for (uint64_t g = 2; g > 0; g--) {
        tear_copies(b[0], g, STM_UB_COPIES);
        STM_ASSERT_ERR(scan_says(g == 2 ? "and the one below" : "every slot", b, 2,
                                 &slots, &auth), STM_EIO);
    }
    v5_close(2, b);
}

/* A remove from three to two is cut with its final on device 0 alone; the three
 * open, their claim of that gen acknowledged on devices 1 and 2, and the final's tree
 * is freed. Device 2 goes, and device 1's slot of the claim is damaged, or that and
 * the one before: past what three tolerate, and no open may mount that tree. By the
 * newest it shows, two gens below, device 1 did not name the three, and the two
 * answered (review ex r4 P2-3; roster_two_names_buggy.cfg). What does is the three's
 * reservation, still under the final on device 0; and where that slot does not read
 * either (BELOW), that nothing shows whose the gen under it was
 * (roster_two_below_buggy.cfg). RING: device 1's every slot damaged, it names nothing;
 * the reservation does. */
STM_TEST(sync_multi_the_gen_under_a_final_names_the_roster_before_it) {
    enum { CLAIM, BOTH, RING, BELOW, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        stm_bdev *b[6] = {0};
        uint64_t dp = 0, auth = 0;
        size_t slots = 0;
        STM_ASSERT(roster_change("unnamed", b, 3, false, 0x6u, &dp) != STM_OK);
        gens_obs_ctx c = { 3, 3, b[0] };
        stm_bdev_io_observer ob = { gens_obs, &c };
        stm_bdev_set_io_observer_for_test(b[0], &ob);
        stm_pool_open_opts o;
        optsn(&o, b, 3);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s)); /* 3 */
        stm_bdev_set_io_observer_for_test(b[0], NULL);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT(holds_gen(b[0], 3) && holds_gen(b[1], 3) && holds_gen(b[2], 3));
        STM_ASSERT(q4_root(b[0], 3) != q4_root(b[1], 3));
        tear_copies(b[1], 3, STM_UB_COPIES);
        if (leg != CLAIM) tear_copies(b[1], 2, STM_UB_COPIES);
        if (leg == RING) tear_copies(b[1], 1, STM_UB_COPIES);
        if (leg == BELOW) tear_copies(b[0], 2, STM_UB_COPIES);
        STM_ASSERT(scan_says(leg == CLAIM  ? "slot of 3 damaged"
                             : leg == BOTH ? "slots of 2 and 3 damaged"
                             : leg == RING ? "every slot damaged"
                                           : "and the final's of 2",
                             b, 2, &slots, &auth) != STM_OK);
        v5_close(3, b);
    }
}

/* The same with a remove before the cut one, which device 1 missed: its last slots
 * damaged, the newest it shows carries the roster of four, and the three, whose pool it
 * is, only the reservation under the final on device 0. Named by that and never tried,
 * they refused nothing (review ex r5 P2-2; roster_two_tried_buggy.cfg). */
STM_TEST(sync_multi_the_roster_under_a_cut_final_is_tried) {
    stm_bdev *b[4] = {0};
    size_t slots = 0;
    uint64_t auth = 0, dp = 0;
    v5_open("under", 4, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(4, b, &p, &a);                           /* 1 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    gens_obs_ctx c1 = { 2, 5, b[1] };
    stm_bdev_io_observer o1 = { gens_obs, &c1 };
    stm_bdev_set_io_observer_for_test(b[1], &o1);
    STM_ASSERT_OK(stm_sync_remove_device(s, 3, 1));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_remove_device(s, 2, 1));
    STM_ASSERT(stm_sync_commit(s) != STM_OK);                      /* 4, 5: device 0 */
    stm_bdev_set_io_observer_for_test(b[1], NULL);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(holds_gen(b[0], 5) && !holds_gen(b[2], 5) && !holds_gen(b[1], 2));

    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, 4u);
    reopen_pool(&o, &p, &a);
    gens_obs_ctx c0 = { 5, 5, b[0] };
    stm_bdev_io_observer o0 = { gens_obs, &c0 };
    stm_bdev_set_io_observer_for_test(b[0], &o0);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s)); /* 5: devices 1, 2 */
    stm_bdev_set_io_observer_for_test(b[0], NULL);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(holds_gen(b[1], 5) && holds_gen(b[2], 5));
    STM_ASSERT(q4_root(b[0], 5) != q4_root(b[1], 5));
    STM_ASSERT_OK(scan_says("the three", b, 3, &slots, &auth));

    tear_copies(b[1], 5, STM_UB_COPIES);
    tear_copies(b[1], 4, STM_UB_COPIES);
    uint64_t g = 0;
    uint16_t c = 0;
    size_t live = 0;
    q4_newest(b[1], &g, &c, &live);
    STM_ASSERT(g == 1u && live == 4u);
    STM_ASSERT(scan_says("device 2 gone, 1 back to gen 1", b, 2, &slots, &auth) != STM_OK);
    v5_close(4, b);
}

/* A pool of four that removed devices 3 and 2 and closed, at rest on devices 0 and 1
 * with the second remove's final; device 3 handed in, device 2 not. The slot of the
 * next gen, which nothing was written to, is damaged on either. The roster of three is
 * still named under the final, and its pick refuses; but both of the pool's devices
 * hold that final, so the three never went on, and the pool opens and writes over the
 * slot (review ex r5 P2-3; roster_left_stood_buggy.cfg). */
STM_TEST(sync_multi_a_final_its_quorum_holds_is_nobody_elses) {
    for (int leg = 0; leg < 2; leg++) {
        stm_bdev *b[4] = {0};
        uint64_t auth = 0;
        v5_open("stood", 4, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(4, b, &p, &a);                       /* 1 */
        for (uint16_t d = 3; d >= 2; d--) {
            STM_ASSERT_OK(stm_sync_remove_device(s, d, 1));
            STM_ASSERT_OK(stm_sync_commit(s));                     /* 2, 3; 4, 5 */
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT(holds_gen(b[0], 5) && holds_gen(b[1], 5) && !holds_gen(b[3], 4));
        tear_copies(b[leg], 6, STM_UB_COPIES);
        stm_bdev *const h[3] = { b[0], b[1], b[3] };
        stm_pool_open_opts o;
        STM_ASSERT_OK(stm_sync_scan_roster(h, 3, NULL, &o, &auth));
        STM_ASSERT_EQ(auth, 5u);
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        STM_ASSERT(holds_gen(b[0], 6) && holds_gen(b[1], 6));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(4, b);
    }
}

/* Device 1 of three is out of the session while device 3 is added and device 2, gone
 * for good since, is removed. Back, one of its slots about the last gen damaged, it
 * still shows the three it knew: two of those cannot be read there, and their pick
 * refuses. That is one bad device of the pool's three, which opens and writes
 * (review ex r5 P2-1; roster_left_names_buggy.cfg). */
STM_TEST(sync_multi_a_device_out_over_two_changes_holds_nothing_against_the_pool) {
    for (uint64_t torn = 4; torn <= 7; torn++) {
        stm_bdev *b[4] = {0};
        v5_open("out2", 4, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL, *a3 = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        STM_ASSERT_OK(stm_pool_fail_device(p, 1));
        uint64_t du[2] = { 4, DEV_UUID_HI };
        STM_ASSERT_OK(stm_alloc_create(b[3], POOL_UUID, du, TEST_BOOTSTRAP_BYTES,
                                       &a3));
        STM_ASSERT_OK(stm_alloc_set_device_id(a3, 3));
        stm_pool_device ad = {
            .uuid = { 4, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
            .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
            .state = STM_DEV_STATE_ONLINE, .bdev = b[3],
        };
        STM_ASSERT_OK(stm_pool_add_device(p, &ad));
        STM_ASSERT_OK(stm_sync_attach_alloc(s, 3, a3));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        STM_ASSERT_OK(stm_sync_remove_device(s, 2, 1));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 4, 5 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_alloc(&a3);
        drop_pool(&p);
        STM_ASSERT(holds_gen(b[0], 5) && holds_gen(b[3], 5));
        uint64_t g = 0;
        uint16_t c = 0;
        size_t live = 0;
        q4_newest(b[1], &g, &c, &live);
        STM_ASSERT(g == 1u && c == 3u && live == 3u);

        tear_copies(b[1], torn, STM_UB_COPIES);
        stm_bdev *const h[3] = { b[0], b[1], b[3] };
        stm_pool_open_opts o;
        uint64_t auth = 0;
        const stm_status st = stm_sync_scan_roster(h, 3, NULL, &o, &auth);
        stm_test_info("its slot of %llu torn: the scan %d, gen %llu",
                      (unsigned long long)torn, (int)st, (unsigned long long)auth);
        STM_ASSERT_OK(st);
        STM_ASSERT(auth == 5u && o.device_count == 4u);
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        STM_ASSERT(holds_gen(b[0], 6) && holds_gen(b[3], 6));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(4, b);
    }
}

/* A pool at rest: its newest gen is a final each device holds. The slots of the
 * next gen do not read on so many that a commit could have been acknowledged there
 * unseen, but only one of the final's own tree, so the pool opens (OPEN-BUGS (fa)).
 * An open that writes claims two gens. Refused still: where the slots of the gen two
 * above do not read either, and where the newest gen is a claim, which reads as a
 * reservation does, and after a reservation the next gen may be a final. REMOVED: the
 * pair is what a remove from three left, and the third device, which did not take the
 * final, is handed in too: the three's pick does not refuse either. TURNS: device 1's
 * slot of 4 was torn, an open that did without the device was cut with its claim of 4
 * on device 0 alone, and now 1 is back and 2 gone: that claim names the final's tree.
 * OTHER: what device 0 shows at 4 names another, which no session leaves there: refused. */
STM_TEST(sync_multi_a_pool_at_rest_opens_whatever_the_next_gen_reads) {
    enum { PAIR, REMOVED, GONE_RO, GONE_DEAD, TURNS, OTHER, TWO_ABOVE, CLAIM, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        const bool turns = leg == TURNS || leg == OTHER;
        const bool gone = leg == GONE_RO || leg == GONE_DEAD || turns;
        const size_t nd = gone || leg == REMOVED ? 3 : 2, nh = leg == REMOVED ? 3 : 2;
        stm_bdev *b[3] = {0};
        v5_open("rest", nd, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(nd, b, &p, &a);                      /* 1 */
        uint64_t dp = 0, auth = 0, n = 3;
        size_t slots = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        gens_obs_ctx c = { 3, 3, b[2] };
        stm_bdev_io_observer ob = { gens_obs, &c };
        if (leg == REMOVED) {
            stm_bdev_set_io_observer_for_test(b[2], &ob);
            STM_ASSERT_OK(stm_sync_remove_device(s, 2, 1));
        }
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 2, 3 */
        if (leg == REMOVED) {
            stm_bdev_set_io_observer_for_test(b[2], NULL);
            STM_ASSERT(holds_gen(b[2], 2) && !holds_gen(b[2], 3));
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        stm_pool_open_opts o;
        if (leg == CLAIM) {
            optsn(&o, b, nd);
            reopen_pool(&o, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));  /* 4 */
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            n = 4;
        }
        tear_copies(b[1], n + 1u, STM_UB_COPIES);
        if (!gone) tear_copies(b[0], n + 1u, STM_UB_COPIES);
        if (leg == TWO_ABOVE)
            for (size_t i = 0; i < 2; i++) tear_copies(b[i], n + 2u, STM_UB_COPIES);
        if (turns) {
            stm_bdev *const early[2] = { b[0], b[2] };
            STM_ASSERT_OK(stm_sync_scan_roster(early, 2, NULL, &o, &auth));
            (void)cut_open_dead(&o, b, 3, 4, 0x4u, UINT64_C(1) << 1);
            STM_ASSERT(holds_gen(b[0], 4) && !holds_gen(b[1], 4) && !holds_gen(b[2], 4));
        }
        if (leg == OTHER) {
            stm_uberblock u;
            STM_ASSERT_OK(stm_sb_gen_read(b[0], 4, &u, NULL));
            u.ub_main_root.bp_csum[0] ^= 1u;
            STM_ASSERT_OK(stm_sb_ub_write_copies(b[0], stm_sb_ring_slot_for_gen(4), &u));
        }
        const stm_status st = scan_says("at rest", b, nh, &slots, &auth);
        if (leg == OTHER || leg == TWO_ABOVE || leg == CLAIM) {
            STM_ASSERT_ERR(st, STM_EIO);
            v5_close(nd, b);
            continue;
        }
        STM_ASSERT_OK(st);
        STM_ASSERT(slots == nd && auth == 3u);
        if (leg == GONE_RO)
            for (size_t i = 0; i < 2; i++) read_only_device(b, i);
        STM_ASSERT_OK(stm_sync_scan_roster(b, nh, NULL, &o, &auth));
        reopen_pool(&o, &p, &a);
        const bool dead = leg == GONE_DEAD || leg == TURNS;
        if (dead) {
            STM_ASSERT_ERR(stm_sync_open(p, a, make_wk(), NULL, NULL, &s), STM_EROFS);
            drop_alloc(&a);
            drop_pool(&p);
            reopen_pool(&o, &p, &a);
        }
        STM_ASSERT_OK(dead
                          ? stm_sync_open_dead(p, a, make_wk(), NULL, NULL,
                                               UINT64_C(1) << 2, 1, NULL, &s)
                          : stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        STM_ASSERT_EQ(si.read_only, leg == GONE_RO);
        STM_ASSERT_EQ(si.auth_gen, leg == GONE_RO ? 3u : dead ? 7u : 5u);
        if (leg != GONE_RO) {
            for (size_t i = 0; i < 2; i++)
                STM_ASSERT(holds_gen(b[i], 4) && holds_gen(b[i], 5));
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(nd, b);
    }
}

/* No copy of d's identity decodes. */
static void lose_identity(stm_bdev *d)
{
    uint64_t lo[STM_LABELS_PER_DEVICE];
    uint8_t rec[STM_UB_SIZE];
    STM_ASSERT_OK(stm_label_offsets(stm_bdev_layout_bytes(d), lo));
    for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++) {
        uint64_t off = 0;
        STM_ASSERT_OK(stm_ub_slot_offset(lo[li], STM_UB_MIRROR_SLOT, &off));
        STM_ASSERT_OK(stm_bdev_read(d, off, rec, sizeof rec));
        for (size_t i = 64; i < 80; i++) rec[i] ^= 0xA5u;
        STM_ASSERT_OK(stm_bdev_write(d, off, rec, sizeof rec));
    }
    stm_dev_identity id;
    const stm_status st = stm_sb_identity_read(d, &id);
    STM_ASSERT(st != STM_OK && st != STM_ENOENT);
}

/* A pool of two adds device 2: the final, of 3, reaches devices 2 and 0 and the add is
 * cut. An open of the three goes on from it, device 1 taking no write: its claim of 4 on
 * 0 and 2 is acknowledged, and the tree of the two's reservation of 2, which device 1
 * shows, is freed. The slots of 3 and 4 damaged on 0 and 2, a quorum of the three does
 * not read, and one slot of the two: the scan refuses (OPEN-BUGS (fc);
 * roster_far_top_buggy.cfg). REST: the slots of 2 damaged too, so the two show
 * their final of 1 alone and could be at rest (review fa r1 F1;
 * roster_far_rest_buggy.cfg). RING: device 2's slot of 3 fails its reads, and its ring
 * with it. IDENT: its identity does not read, so it may be any device. ONE_ABOVE: the
 * claim of 4 is on the two, and device 2 has no slot of it. GONE: device 2 not handed
 * in, nothing tells the two from a pool with an old torn slot, and they answer. */
STM_TEST(sync_multi_an_added_devices_damaged_slot_counts) {
    enum { PICK, REST, RING, IDENT, ONE_ABOVE, GONE, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        stm_bdev *b[6] = {0};
        uint64_t dp = 0, auth = 0;
        size_t slots = 0;
        STM_ASSERT(roster_change("addslot", b, 3, true, 0x2u, &dp) != STM_OK);
        STM_ASSERT(holds_gen(b[0], 3) && !holds_gen(b[1], 3) && holds_gen(b[2], 3));
        stm_pool_open_opts o;
        STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &o, &auth));
        STM_ASSERT(auth == 3u && o.device_count == 3u);
        const size_t on = leg == ONE_ABOVE ? 1 : 2;     /* with device 0, the claim */
        gens_obs_ctx c[3] = { [1] = { 3, on == 1 ? 3 : 4, b[1] }, [2] = { 4, 4, b[2] } };
        stm_bdev_io_observer ob[3];
        for (size_t i = 1; i <= 3 - on; i++) {
            ob[i] = (stm_bdev_io_observer){ gens_obs, &c[i] };
            stm_bdev_set_io_observer_for_test(b[i], &ob[i]);
        }
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s)); /* 4 */
        for (size_t i = 1; i < 3; i++) stm_bdev_set_io_observer_for_test(b[i], NULL);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        STM_ASSERT(holds_gen(b[0], 4) && holds_gen(b[on], 4));
        STM_ASSERT(!holds_gen(b[1], 3) && !holds_gen(b[3 - on], 4));
        STM_ASSERT(q4_root(b[0], 4) != q4_root(b[1], 2));
        STM_ASSERT_OK(scan_says("every slot reads", b, 3, &slots, &auth));
        STM_ASSERT(slots == 3u && auth == 4u);
        for (uint64_t g = 3; g <= 4; g++) {
            tear_copies(b[0], g, STM_UB_COPIES);
            tear_copies(b[g == 4 ? on : 2], g, STM_UB_COPIES);
        }
        if (leg == REST)
            for (size_t i = 0; i < 2; i++) tear_copies(b[i], 2, STM_UB_COPIES);
        if (leg == RING)
            stm_bdev_inject_read_range(b[2], gen_copy_off(3, 0),
                                       gen_copy_off(3, 0) + STM_UB_SIZE, -1, STM_EIO);
        if (leg == IDENT) lose_identity(b[2]);
        const stm_status st = scan_says(leg == PICK        ? "the slots of 3 and 4 damaged"
                                        : leg == REST      ? "and those of 2"
                                        : leg == RING      ? "and its ring unread"
                                        : leg == IDENT     ? "and its identity"
                                        : leg == ONE_ABOVE ? "4 on the two"
                                                           : "the device added gone",
                                        b, leg == GONE ? 2 : 3, &slots, &auth);
        if (leg == GONE) {
            STM_ASSERT_OK(st);
            STM_ASSERT(slots == 2u && auth == 2u);
        } else {
            STM_ASSERT_ERR(st, STM_EIO);
        }
        stm_bdev_inject_read_range_clear(b[2]);
        v5_close(3, b);
    }
}

/* The same after a remove (OPEN-BUGS (fd)). Four remove device 3, the final, of 3, on
 * devices 0 and 1 alone; an open of the three goes on from it, device 2 taking no write:
 * its claim of 4 is acknowledged, a quorum of the three, and the tree of the four's
 * reservation of 2 is freed. The slots of 3 and 4 damaged on 0 and 1, the four miss
 * two votes and need three: refused (roster_less_top_buggy.cfg). REST: the slots of
 * 2 damaged on all, their final of 1 is all that shows (roster_less_rest_buggy.cfg). */
STM_TEST(sync_multi_a_cut_removes_damaged_slots_count) {
    enum { PICK, REST, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        stm_bdev *b[6] = {0};
        uint64_t dp = 0, auth = 0;
        size_t slots = 0;
        STM_ASSERT(roster_change("lessslot", b, 4, false, 0xCu, &dp) != STM_OK);
        for (size_t i = 0; i < 4; i++) STM_ASSERT_EQ(holds_gen(b[i], 3), i < 2);
        stm_pool_open_opts o;
        STM_ASSERT_OK(stm_sync_scan_roster(b, 4, NULL, &o, &auth));
        STM_ASSERT(auth == 3u && o.devices[3].bdev == NULL);
        gens_obs_ctx c = { 3, 4, b[2] };
        stm_bdev_io_observer ob = { gens_obs, &c };
        stm_bdev_set_io_observer_for_test(b[2], &ob);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s)); /* 4 */
        stm_bdev_set_io_observer_for_test(b[2], NULL);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        for (size_t i = 0; i < 4; i++) STM_ASSERT_EQ(holds_gen(b[i], 4), i < 2);
        STM_ASSERT(q4_root(b[0], 4) != q4_root(b[3], 2));
        STM_ASSERT_OK(scan_says("every slot reads", b, 4, &slots, &auth));
        STM_ASSERT_EQ(auth, 4u);
        for (uint64_t g = 3; g <= 4; g++)
            for (size_t i = 0; i < 2; i++) tear_copies(b[i], g, STM_UB_COPIES);
        if (leg == REST)
            for (size_t i = 0; i < 4; i++) tear_copies(b[i], 2, STM_UB_COPIES);
        STM_ASSERT_ERR(scan_says(leg == PICK ? "the slots of 3 and 4 damaged"
                                             : "and those of 2",
                                 b, 4, &slots, &auth), STM_EIO);
        v5_close(4, b);
    }
}

/* Such slots count where a change could have stood on them, and nowhere else. ODD:
 * three add device 3, the final on that one alone; its slots and one of the three's
 * damaged, the three answer, as a quorum of the four has two of the three in it. REMOVED:
 * the device a remove left holds nothing later than that, and its damaged slots beside
 * one of the two's leave the two their answer; REMOVED_RING: nor does it where its ring
 * does not scan. ONE_GEN: of four, two with their slot of
 * the next gen damaged and none of the gen after: no claim stood on another roster's
 * final there, and nothing was freed. */
STM_TEST(sync_multi_damaged_slots_count_only_where_a_change_could_stand) {
    enum { ODD, REMOVED, REMOVED_RING, ONE_GEN, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        stm_bdev *b[6] = {0};
        uint64_t dp = 0, auth = 0, n = 3;
        size_t slots = 0, nd = 3;
        if (leg == ODD) {
            nd = 4;
            n = 2;
            STM_ASSERT(roster_change("oneside", b, nd, true, 0x7u, &dp) != STM_OK);
            STM_ASSERT(holds_gen(b[3], 3) && !holds_gen(b[0], 3));
        } else if (leg == REMOVED || leg == REMOVED_RING) {
            STM_ASSERT_OK(roster_change("oneside", b, nd, false, 0, &dp));
            STM_ASSERT(holds_gen(b[0], 3) && holds_gen(b[2], 3));
        } else {
            nd = 4;
            v5_open("oneside", nd, b);
            stm_pool *p = NULL;
            stm_alloc *a = NULL;
            stm_sync *s = v5_sync(nd, b, &p, &a);                  /* 1 */
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            stm_pool_open_opts o;
            optsn(&o, b, nd);
            reopen_pool(&o, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s)); /* 2 */
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            n = 2;
        }
        const size_t other = leg == ONE_GEN ? 1 : nd - 1;
        for (uint64_t g = n + 1u; g <= n + (leg == ONE_GEN ? 1u : 3u); g++) {
            tear_copies(b[0], g, STM_UB_COPIES);
            tear_copies(b[other], g, STM_UB_COPIES);
        }
        if (leg == REMOVED_RING)
            stm_bdev_inject_read_range(b[2], gen_copy_off(4, 0),
                                       gen_copy_off(4, 0) + STM_UB_SIZE, -1, STM_EIO);
        STM_ASSERT_OK(scan_says(leg == ODD       ? "three, and the fourth's"
                                : leg == ONE_GEN ? "two of four, one gen"
                                : leg == REMOVED ? "two, and the one left"
                                                 : "two, and the one left unread",
                                b, nd, &slots, &auth));
        stm_bdev_inject_read_range_clear(b[2]);
        STM_ASSERT(slots == (leg == ONE_GEN ? 4u : 3u) && auth == n);
        v5_close(nd, b);
    }
}

/* A dead open of o's pool, then closed, that a crash cut before the commit that removes
 * its dead device wrote anything: the first of that is its reservation, of the gen after
 * the last claim, however many there were (from `from` on). Cut as cut_open_dead does. */
static void cut_open_before_removal(stm_pool_open_opts *o, stm_bdev *b[], size_t nd,
                                    uint64_t from, uint64_t dead)
{
    static cut_log l;
    memset(&l, 0, sizeof l);
    l.late = true;
    l.from_gen = from;
    cut_dev d[CUT_DEVS];
    stm_bdev_io_observer ob[CUT_DEVS];
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    reopen_pool(o, &p, &a);
    cut_log_begin(&l, b, nd, d, ob);
    STM_ASSERT_OK(stm_sync_open_dead(p, a, make_wk(), NULL, NULL, dead, 1, NULL, &s));
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    cut_log_end(&l);
    uint64_t final = 0;
    for (size_t j = 0; j < l.n; j++)
        if (l.w[j].gen > final) final = l.w[j].gen;
    size_t first = 0;
    while (first < l.n && l.w[first].gen != final - 1u) first++;
    STM_ASSERT(first > 0 && first < l.n);
    for (size_t j = l.n; j-- > first;) cut_unwrite(&l, &l.w[j]);
    cut_log_free(&l);
}

/* The pair above, whose own open was cut too, its claim of 3 on device 1 alone: beside
 * what is unseen there (device 0's slots of 3 and 4 and the added device's) that claim
 * could have been acknowledged, and names the tree the three's claim of 4 freed (review fa
 * r2 F1; roster_far_claim_buggy.cfg). */
STM_TEST(sync_multi_a_claim_beside_an_unseen_change_is_refused) {
    stm_bdev *b[6] = {0};
    uint64_t dp = 0, auth = 0;
    size_t slots = 0;
    STM_ASSERT(roster_change("claimbeside", b, 3, true, 0x3u, &dp) != STM_OK);
    STM_ASSERT(!holds_gen(b[0], 3) && !holds_gen(b[1], 3) && holds_gen(b[2], 3));
    tear_copies(b[1], 3, STM_UB_COPIES);        /* so its claim is written first */
    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 2, NULL, &o, &auth));
    STM_ASSERT(auth == 2u && o.device_count == 2u);
    STM_ASSERT_OK(cut_open(&o, b, 2, 3, 0x1u));
    STM_ASSERT(!holds_gen(b[0], 3) && holds_gen(b[1], 3));
    /* Without device 1, a dead open of it goes on from the add's final. */
    stm_bdev *const two[2] = { b[0], b[2] };
    STM_ASSERT_OK(stm_sync_scan_roster(two, 2, NULL, &o, &auth));
    STM_ASSERT(auth == 3u && o.device_count == 3u);
    cut_open_before_removal(&o, b, 3, 3, UINT64_C(1) << 1);
    STM_ASSERT(holds_gen(b[0], 4) && holds_gen(b[2], 4) && !holds_gen(b[1], 4));
    STM_ASSERT(q4_root(b[0], 4) != q4_root(b[1], 3));
    STM_ASSERT_OK(scan_says("every slot reads", b, 3, &slots, &auth));
    STM_ASSERT(slots == 3u && auth == 4u);
    for (uint64_t g = 3; g <= 4; g++) {
        tear_copies(b[0], g, STM_UB_COPIES);
        tear_copies(b[2], g, STM_UB_COPIES);
    }
    STM_ASSERT_ERR(scan_says("the slots of 3 and 4 damaged", b, 3, &slots, &auth),
                   STM_EIO);
    v5_close(3, b);
}

/* Four devices took the final of 3, acknowledged, and two lost their slot of it, with no
 * damage above: the look at the gen above leaves the pick where the final stands, which
 * may be more than the two show, and no commit is given up for the gen below. */
STM_TEST(sync_multi_a_final_half_unread_is_not_stepped_down_from) {
    stm_bdev *b[4] = {0};
    v5_open("halffinal", 4, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(4, b, &p, &a);                           /* 1 */
    uint64_t dp = 0, auth = 0;
    size_t slots = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    tear_copies(b[0], 3, STM_UB_COPIES);
    STM_ASSERT_OK(scan_says("one of four unread", b, 4, &slots, &auth));
    STM_ASSERT(slots == 4u && auth == 3u);
    tear_copies(b[1], 3, STM_UB_COPIES);
    STM_ASSERT_ERR(scan_says("two of four unread", b, 4, &slots, &auth), STM_EIO);
    v5_close(4, b);
}

/* Why it claims two. The session before it went on past the final at 3: its
 * reservation of 4 on all three devices, its next final, of 5, on device 2 alone.
 * Device 2 goes, the others' slots of 4 are damaged, and the two are at rest at 3. A
 * dead open claims, frees what that final of 5 names, and dies before it has written
 * any of device 2's removal. Device 2 comes back and device 1 goes: the open of the
 * two mounts no block of that final. Whichever devices are there, none does: beside
 * a claim of its own gen a final short of its quorum does not answer. */
STM_TEST(sync_multi_an_open_at_rest_claims_over_a_final_it_cannot_see) {
    stm_bdev *b[3] = {0};
    v5_open("restf", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    uint64_t dp = 0, auth = 0;
    size_t slots = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    STM_ASSERT_OK(stm_sync_commit(s));                             /* 2, 3 */
    uint64_t of5 = 0;
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &of5));
    STM_ASSERT(commit_failing_on(s, b, 3, 5, 0x3u) != STM_OK);     /* 4, 5 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    STM_ASSERT(!holds_gen(b[0], 5) && !holds_gen(b[1], 5) && holds_gen(b[2], 5));
    for (size_t i = 0; i < 2; i++) tear_copies(b[i], 4, STM_UB_COPIES);
    const uint64_t left = q4_root(b[2], 5);
    stm_pool_open_opts o;
    STM_ASSERT_OK(stm_sync_scan_roster(b, 2, NULL, &o, &auth));
    STM_ASSERT_EQ(auth, 3u);
    cut_open_before_removal(&o, b, 3, 4, UINT64_C(1) << 2);

    for (size_t i = 0; i < 3; i++) device_again(b, i, true);
    stm_bdev *const back[2] = { b[0], b[2] };
    STM_ASSERT_OK(stm_sync_scan_roster(back, 2, NULL, &o, &auth));
    reopen_pool(&o, &p, &a);
    STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
    bool has = true, had = false;
    STM_ASSERT_OK(stm_alloc_is_allocated(a, dp, &had));
    STM_ASSERT_OK(stm_alloc_is_allocated(a, of5, &has));
    STM_ASSERT(had && !has);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    for (size_t i = 0; i < 3; i++) device_again(b, i, false);

    STM_ASSERT(holds_gen(b[0], 5) && holds_gen(b[1], 5) && !holds_gen(b[0], 6));
    STM_ASSERT(q4_root(b[1], 5) != left && q4_root(b[2], 5) == left);
    stm_bdev *const sets[4][3] = { { b[0], b[1], NULL }, { b[0], b[2], NULL },
                                   { b[1], b[2], NULL }, { b[0], b[1], b[2] } };
    for (size_t k = 0; k < 4; k++) {
        STM_ASSERT_OK(scan_says("the final back", sets[k], k == 3 ? 3 : 2, &slots,
                                &auth));
        STM_ASSERT_EQ(auth, 5u);
    }
    /* Device 1's claim of 5 damaged too, with device 0 gone: no answer is right. */
    tear_copies(b[1], 5, STM_UB_COPIES);
    STM_ASSERT(scan_says("one claim of 5 damaged", sets[2], 2, &slots, &auth) != STM_OK);
    v5_close(3, b);
}

/* The devices beside a pool, read by its open. One another pool has taken since is
 * left as it is, also where its identity reads the second time only: settled, it
 * would forget a write its session lost, and that session's next barrier pass
 * (OPEN-BUGS (ev)). More of them than one scan takes with the pool's slots (a session
 * may have added some) refuse no open. */
STM_TEST(sync_multi_an_open_leaves_another_pools_device_unsettled) {
    stm_bdev *b[3] = {0};
    v5_open("taken", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(2, b, &p, &a);                           /* 1 */
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    const uint64_t other[2] = { POOL_UUID[0] ^ 1u, POOL_UUID[1] };
    uint64_t du[2] = { 7, DEV_UUID_HI };
    uint8_t data[4096] = { 1 };
    enum { TAKEN, READS_AGAIN, MANY, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        stm_pool_open_opts o;
        optsn(&o, b, 2);
        o.beside_count = leg != MANY ? 1u : STM_POOL_DEVICES_MAX;
        for (size_t i = 0; i < o.beside_count; i++) o.beside[i] = b[2];
        if (leg != MANY) {
            if (leg == TAKEN) STM_ASSERT_OK(stm_sb_join_device(b[2], other, du));
            stm_dev_identity id;
            STM_ASSERT_OK(stm_sb_identity_read(b[2], &id));
            STM_ASSERT_EQ(stm_load_le64(id.id_pool_uuid[0]), other[0]);
            STM_ASSERT_OK(stm_bdev_write(b[2], TEST_DEVICE_BYTES / 2u, data,
                                         sizeof data));
            stm_bdev_inject_fail_after(b[2], 1);
            STM_ASSERT(stm_bdev_fsync(b[2]) != STM_OK);
            /* Each of the four copies of one read of the identity. */
            if (leg == READS_AGAIN)
                stm_bdev_inject_read_range(b[2], 0, TEST_DEVICE_BYTES,
                                           STM_LABELS_PER_DEVICE, STM_EIO);
        } else {
            uint8_t *z = calloc(1, 1u << 20);
            STM_ASSERT(z != NULL);
            STM_ASSERT_OK(stm_bdev_write(b[2], 0, z, 1u << 20));
            STM_ASSERT_OK(stm_bdev_write(b[2], TEST_DEVICE_BYTES - (1u << 20), z,
                                         1u << 20));
            free(z);
            stm_dev_identity id;
            STM_ASSERT_ERR(stm_sb_identity_read(b[2], &id), STM_ENOENT);
        }
        reopen_pool(&o, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (leg == MANY) continue;
        if (leg == READS_AGAIN)
            STM_ASSERT_EQ(stm_bdev_inject_read_range_fired(b[2]),
                          STM_LABELS_PER_DEVICE);
        stm_bdev_inject_read_range_clear(b[2]);
        stm_bdev_barrier_defer_begin(b[2]);
        STM_ASSERT_OK(stm_bdev_fsync(b[2]));
        STM_ASSERT_ERR(stm_bdev_barrier_defer_end(b[2]), STM_EIO);
        stm_bdev_settle(b[2]);
        stm_bdev_barrier_defer_begin(b[2]);
        STM_ASSERT_OK(stm_bdev_fsync(b[2]));
        STM_ASSERT_OK(stm_bdev_barrier_defer_end(b[2]));
    }
    v5_close(3, b);
}

/* ========================================================================= */
/* OPEN-BUGS (eq), specs/ubcopies.tla: a slot's copies in flight.              */
/* ========================================================================= */

/* The files as they were after the log's first k writes. */
static void cut_back_to(cut_log *l, size_t k)
{
    while (l->made > k) cut_unwrite(l, &l->w[--l->made]);
}

/* Every state a power loss can leave of the operation logged (from its first
 * write of from_gen's slot on, where that is set), and the one it ended in: at
 * each moment before a flush, each slot in flight on a device whole on it, not at
 * all, or torn in every copy that was in flight; any other write in flight is
 * lost. `at` is called over each, and leaves the files as it
 * found them; `ended` when nothing was lost. Ends with the operation undone. */
static void cut_each(cut_log *l, void (*at)(void *, bool ended), void *ctx)
{
    enum { WHOLE, NONE, TORN, FATES, SLOTS = 6 };
    static const uint8_t junk = 0xA7;
    size_t first = 0;
    while (l->from_gen != 0 && first < l->n && l->w[first].gen != l->from_gen) first++;
    for (size_t k = l->n + 1; k-- > 0;) {
        if (l->from_gen != 0 && k <= first) break;
        const uint64_t *f = k == l->n ? l->end
                            : k > 0   ? l->w[k - 1].flushes
                                      : l->start;
        bool flushes_next = k == l->n;
        for (size_t i = 0; k > 0 && k < l->n && i < l->nd; i++)
            flushes_next |= l->w[k].flushes[i] != f[i];
        /* The moment before the last write's own flush, too. */
        for (int last = 0; last < (k == l->n && k > 0 ? 2 : 1); last++) {
            if (last) f = l->w[k - 1].flushes;
            if (!flushes_next && k != 0) continue;
            cut_back_to(l, k);
            size_t fly[CUT_WRITES], nf = 0;
            struct { size_t dev; uint64_t gen; } slot[SLOTS];
            size_t ns = 0;
            unsigned combos = 1;
            for (size_t j = 0; j < k; j++) {
                const cut_write *w = &l->w[j];
                if (w->flushes[w->dev] != f[w->dev]) continue;
                fly[nf++] = j;
                size_t s = 0;
                while (s < ns && (slot[s].dev != w->dev || slot[s].gen != w->gen)) s++;
                if (w->gen == 0 || s < ns) continue;
                STM_ASSERT(ns < SLOTS);
                slot[ns].dev = w->dev;
                slot[ns++].gen = w->gen;
                combos *= FATES;
            }
            for (size_t j = nf; j-- > 0;) cut_unwrite(l, &l->w[fly[j]]);
            for (unsigned c = 0; c < combos; c++) {
                for (size_t j = 0; j < nf; j++) {
                    const cut_write *w = &l->w[fly[j]];
                    unsigned fate = NONE, q = c;
                    for (size_t s = 0; s < ns; s++, q /= FATES)
                        if (slot[s].dev == w->dev && slot[s].gen == w->gen)
                            fate = q % FATES;
                    uint8_t torn[STM_UB_SIZE];
                    memset(torn, junk, sizeof torn);
                    STM_ASSERT_OK(stm_bdev_write(l->b[w->dev], w->off,
                                                 fate == WHOLE  ? w->now
                                                 : fate == TORN ? torn
                                                                : w->was, w->len));
                }
                at(ctx, k == l->n && nf == 0);
                for (size_t j = nf; j-- > 0;)
                    STM_ASSERT_OK(stm_bdev_write(l->b[l->w[fly[j]].dev],
                                                 l->w[fly[j]].off,
                                                 l->w[fly[j]].was,
                                                 l->w[fly[j]].len));
            }
            for (size_t j = 0; j < nf; j++)
                STM_ASSERT_OK(stm_bdev_write(l->b[l->w[fly[j]].dev],
                                             l->w[fly[j]].off,
                                             l->w[fly[j]].now, l->w[fly[j]].len));
        }
    }
    cut_back_to(l, 0);
}

/* Two cuts: any of the first operation's states, and any of an open's of it.
 * Each must have an answer (the scan of every device, by handles that write
 * nothing; after the first cut a read-only open of it as well, and of every
 * eighth state after the second), at no gen below
 * what was acknowledged; and so with devices of `lose` gone for good. */
typedef struct {
    stm_bdev *const *b;
    stm_bdev *ro[CUT_DEVS];
    size_t    nd;
    cut_log   open;                    /* its fail_gen and fail_mask as set */
    uint64_t  acked, then;             /* by the state; once the op ended */
    uint64_t  seen[1u << 15];
    unsigned  lose;                    /* the devices, one bit each */
    bool      twice;                   /* asked after the open's cut as well */
    unsigned  dead;                    /* gone for good before the open, which
                                        * declares them dead */
    unsigned  states, opens, refused, stuck, older, lost, lost_stuck;
} cut_ctx;

/* Whether the slots, as they are and with this gen acknowledged, are new. */
static bool cut_new_state(cut_ctx *c, uint64_t acked)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325) ^ acked;
    for (size_t i = 0; i < c->nd; i++)
        for (uint64_t g = 1; g < CUT_GENS; g++)
            for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
                uint64_t b[STM_UB_SIZE / 8u];
                STM_ASSERT_OK(stm_bdev_read(c->ro[i], gen_copy_off(g, li), b,
                                            sizeof b));
                for (size_t j = 0; j < sizeof b / sizeof b[0]; j++)
                    h = (h ^ b[j]) * UINT64_C(0x100000001b3);
            }
    if (h == 0) h = 1;
    const size_t m = sizeof c->seen / sizeof c->seen[0];
    size_t at = (size_t)(h >> 20) % m;
    for (size_t tries = 0; tries < m; tries++, at = (at + 1) % m) {
        if (c->seen[at] == h) return false;
        if (c->seen[at] == 0) {
            c->seen[at] = h;
            return true;
        }
    }
    const bool full = true;
    STM_ASSERT(!full);
    return false;
}

/* The scan of the devices but those `gone`; with `mount`, a read-only open of its
 * answer too, but of the pool without device 0, which has its metadata. */
static stm_status cut_answer_without(cut_ctx *c, unsigned gone, bool mount,
                                     uint64_t *auth)
{
    stm_bdev *left[CUT_DEVS];
    size_t n = 0;
    for (size_t i = 0; i < c->nd; i++)
        if (!(gone >> i & 1u)) left[n++] = c->ro[i];
    stm_pool_open_opts po;
    stm_status st = stm_sync_scan_roster(left, n, NULL, &po, auth);
    if (st != STM_OK || !mount || (gone & 1u)) return st;
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = NULL;
    po.read_only = true;
    reopen_pool(&po, &p, &a);
    st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
    if (st == STM_OK) {
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        *auth = si.auth_gen;
    }
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    return st;
}

static void cut_answers(cut_ctx *c, uint64_t acked, bool first)
{
    stm_status st = STM_OK;
    bool show = false;
    const bool mount = first || c->states % 8u == 0;
    c->states++;
    for (size_t i = 0; i <= c->nd; i++) {
        const unsigned gone = i == c->nd ? 0 : 1u << i;
        if (gone && !(c->lose & gone && (first || c->twice))) continue;
        uint64_t auth = 0;
        const stm_status now = cut_answer_without(c, gone, mount, &auth);
        if (gone) c->lost++;
        if (now == STM_OK && auth < acked) c->older++;
        unsigned *n = gone ? &c->lost_stuck : &c->stuck;
        if (now == STM_OK || (*n)++ != 0) continue;
        if (gone) stm_test_info("device %zu gone:", i);
        st = now;
        show = true;
    }
    if (show)
        for (size_t i = 0; i < c->nd; i++) {
            char line[256];
            int at = 0;
            for (uint64_t g = 1; g < 6; g++) {
                at += snprintf(line + at, sizeof line - (size_t)at, " %llu:",
                               (unsigned long long)g);
                for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
                    uint8_t b[STM_UB_SIZE];
                    stm_uberblock u;
                    STM_ASSERT_OK(stm_bdev_read(c->b[i], gen_copy_off(g, li), b,
                                                sizeof b));
                    const bool ok = stm_ub_decode(b, sizeof b, &u) == STM_OK;
                    at += snprintf(line + at, sizeof line - (size_t)at, "%02x",
                                   ok ? u.ub_csum[0] : b[0] == 0 ? 0 : 0xFF);
                }
            }
            stm_test_info("no answer (%d), device %zu:%s", (int)st, i, line);
        }
}

static void cut_after_open(void *ctx, bool ended)
{
    cut_ctx *c = ctx;
    const uint64_t acked = ended ? c->then : c->acked;
    if (cut_new_state(c, acked)) cut_answers(c, acked, false);
}

static void cut_after_op(void *ctx, bool ended)
{
    cut_ctx *c = ctx;
    const uint64_t acked0 = c->acked, then0 = c->then;
    if (ended) c->acked = c->then;
    if (cut_new_state(c, c->acked | UINT64_C(1) << 63)) {
        cut_answers(c, c->acked, true);
        cut_dev d[CUT_DEVS];
        stm_bdev_io_observer o[CUT_DEVS];
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = NULL;
        stm_pool_open_opts po;
        uint64_t auth = 0;
        stm_bdev *in[CUT_DEVS];
        size_t n = 0;
        for (size_t i = 0; i < c->nd; i++)
            if (!(c->dead >> i & 1u)) in[n++] = c->b[i];
        cut_log_begin(&c->open, c->b, c->nd, d, o);
        stm_status st = stm_sync_scan_roster(in, n, NULL, &po, &auth);
        if (st == STM_OK) {
            reopen_pool(&po, &p, &a);
            st = c->dead == 0
                ? stm_sync_open(p, a, make_wk(), NULL, NULL, &s)
                : stm_sync_open_dead(p, a, make_wk(), NULL, NULL, c->dead, 1,
                                     NULL, &s);
        }
        cut_log_end(&c->open);
        c->opens++;
        c->refused += st != STM_OK;
        c->then = c->acked;
        if (st == STM_OK) {
            stm_sync_info si;
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            c->then = si.auth_gen;
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        cut_each(&c->open, cut_after_open, c);
        cut_log_free(&c->open);
    }
    c->acked = acked0;
    c->then = then0;
}

enum { CUT_PLAIN, CUT_PLAIN_2, CUT_PLAIN_4, CUT_DEAD, CUT_FINAL_FAILS,
       CUT_FAULTED_1, CUT_LAP_1, CUT_LAP_2, CUT_LAP_FAULTED_1, CUT_PAIR_LAP,
       CUT_PAIR_BESIDE, CUT_ADD,
       CUT_ADD_FAILS, CUT_REMOVE_2, CUT_REMOVE_FAULTED_2, CUT_REMOVE_1_FINAL,
       CUT_REMOVE_1_RESERVATION, CUT_REMOVE_1_OF_5, CUT_LEGS };

/* The first operation is a commit, on two devices, three or four; on three, one
 * whose final fails on device 0, or one with device 1 FAULTED; or one whose
 * reservation comes to a slot a write that failed a lap of the ring ago left
 * torn, on device 1, on device 2, on device 1 FAULTED since. Or, on two devices, one
 * whose final comes to such a slot on device 1, or on a device beside the two, which
 * an add that was cut left with its final. Or an add of a third
 * device, device 1's slot of the final's gen torn, and there device 1 failing the
 * open's claim, so that no open of the two mounts until it takes writes. Or a
 * remove: of device 2, or of it with such a slot and FAULTED; of device 1, the
 * bad one being device 0, whose slot of the final's gen or of the reservation's
 * is torn and takes no write, in the commit or in the open after (the final on
 * device 2 may have been on both that stay, so an open must put it on a quorum of
 * the two, and refuses while device 0 takes none of it); of device 1 of
 * five, with that slot of the final's gen, from the final on. Or a commit, and
 * then device 2 is gone for good, and the open declares it dead and removes it.
 *
 * A power loss at any point of it, and one at any point of the open after, leave
 * a pool that answers. With a claim or a reservation written whole, or an open
 * that goes through the devices in slot order, one that no open ever answers
 * again. A pool that can do without a device answers without it too, the leg's
 * bad one or, where there is none, any but device 0, which has the pool's
 * metadata: with a final written whole, not where a cut tears that one and another
 * that has it is gone, and not of two devices, all there, one with a slot torn
 * before. Not asked of a remove that leaves two, of which none can
 * be spared, but for the device removed. */
static void cut_twice(int leg)
{
    /* The devices, those lost (bits), the first gen cut, and whether they are
     * lost after the open's cut too. */
    static const struct { uint8_t devs, lose, from; bool twice; uint8_t dead; }
    legs[CUT_LEGS] = {
        [CUT_PLAIN]            = { 3, 6, 0, true, 0 },
        [CUT_PLAIN_2]          = { 2, 0, 0, false, 0 },
        [CUT_PLAIN_4]          = { 4, 10, 3, true, 0 },
        [CUT_DEAD]             = { 3, 4, 0, true, 4 },
        [CUT_FINAL_FAILS]      = { 3, 1, 0, false, 0 },
        [CUT_FAULTED_1]        = { 3, 6, 0, false, 0 },
        [CUT_LAP_1]            = { 3, 2, 0, false, 0 },
        [CUT_LAP_2]            = { 3, 4, 0, false, 0 },
        [CUT_LAP_FAULTED_1]    = { 3, 2, 0, false, 0 },
        [CUT_PAIR_LAP]         = { 2, 0, 0, false, 0 },
        [CUT_PAIR_BESIDE]      = { 3, 0, 0, false, 0 },
        [CUT_ADD]              = { 3, 0, 0, false, 0 },
        [CUT_ADD_FAILS]        = { 3, 0, 0, false, 0 },
        [CUT_REMOVE_2]         = { 3, 4, 0, false, 0 },
        [CUT_REMOVE_FAULTED_2] = { 3, 4, 0, false, 0 },
        [CUT_REMOVE_1_FINAL]   = { 3, 0, 0, false, 0 },
        [CUT_REMOVE_1_RESERVATION] = { 3, 0, 0, false, 0 },
        [CUT_REMOVE_1_OF_5]    = { 5, 1, 3, false, 0 },
    };
    static cut_log op;
    static cut_ctx c;
    const size_t nd = legs[leg].devs;
    const bool adds = leg == CUT_ADD || leg == CUT_ADD_FAILS;
    stm_bdev *b[CUT_DEVS] = {0};
    uint64_t dp = 0;
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_alloc *added = NULL;
    stm_sync *s = NULL;
    if (leg == CUT_PAIR_BESIDE) {
        stm_pool_open_opts po;
        uint64_t auth = 0;
        STM_ASSERT(roster_change("cuts", b, nd, true, 0x3u, &dp) != STM_OK);
        STM_ASSERT_OK(stm_sync_scan_roster(b, nd, NULL, &po, &auth));
        STM_ASSERT(auth == 2u && po.device_count == 2u && po.beside_count == 1u);
        reopen_pool(&po, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));   /* 3 */
        tear_copies(b[2], 5, STM_UB_COPIES);
    } else {
        v5_open("cuts", nd, b);
        s = v5_sync(nd - adds, b, &p, &a);                     /* 1 */
    }
    memset(&c, 0, sizeof c);
    memset(&op, 0, sizeof op);
    c.b = b;
    c.nd = nd;
    c.lose = legs[leg].lose;
    c.twice = legs[leg].twice;
    c.dead = legs[leg].dead;
    c.acked = leg == CUT_PAIR_BESIDE ? 3u : 1u;
    for (size_t i = 0; i < nd; i++) {
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        bo.read_only = true;
        /* They only read, every slot of every state; under a sanitizer a queue
         * and its threads for each read are what takes the time. */
        bo.backend = STM_BDEV_BACKEND_POSIX;
        STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &c.ro[i]));
    }
    cut_dev d[CUT_DEVS];
    stm_bdev_io_observer o[CUT_DEVS];
    const bool by_0 = leg >= CUT_REMOVE_1_FINAL;
    op.fail_gen  = leg == CUT_REMOVE_1_RESERVATION   ? 2u
                   : by_0 || leg == CUT_FINAL_FAILS ? 3u : 0u;
    op.from_gen  = legs[leg].from;
    op.fail_mask = 1u;
    c.open.fail_mask = adds ? 2u : 1u;
    c.open.fail_gen  = leg == CUT_ADD_FAILS ? 3u : by_0 ? op.fail_gen : 0u;
    if (by_0) tear_copies(b[0], op.fail_gen, STM_UB_COPIES);
    else if (adds || leg == CUT_PAIR_LAP) tear_copies(b[1], 3, STM_UB_COPIES);
    else if (leg == CUT_PAIR_BESIDE) STM_ASSERT(holds_gen(b[2], 3));
    else if (leg >= CUT_LAP_1 && leg != CUT_REMOVE_2)
        tear_copies(b[leg == CUT_LAP_2 || leg == CUT_REMOVE_FAULTED_2 ? 2 : 1], 2,
                    STM_UB_COPIES);
    if (leg == CUT_FAULTED_1 || leg == CUT_LAP_FAULTED_1)
        STM_ASSERT_OK(stm_pool_fail_device(p, 1));
    if (leg == CUT_REMOVE_FAULTED_2) STM_ASSERT_OK(stm_pool_fail_device(p, 2));
    if (leg >= CUT_REMOVE_2)
        STM_ASSERT_OK(stm_sync_remove_device(s, by_0 ? 1 : 2, 1));
    if (adds) {
        uint64_t du[2] = { nd, DEV_UUID_HI };
        STM_ASSERT_OK(stm_alloc_create(b[nd - 1], POOL_UUID, du,
                                       TEST_BOOTSTRAP_BYTES, &added));
        STM_ASSERT_OK(stm_alloc_set_device_id(added, (uint16_t)(nd - 1)));
        stm_pool_device ad = {
            .uuid = { nd, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
            .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
            .state = STM_DEV_STATE_ONLINE, .bdev = b[nd - 1],
        };
        STM_ASSERT_OK(stm_pool_add_device(p, &ad));
        STM_ASSERT_OK(stm_sync_attach_alloc(s, (uint16_t)(nd - 1), added));
    }
    cut_log_begin(&op, b, nd, d, o);
    STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
    const stm_status done = stm_sync_commit(s);
    STM_ASSERT_EQ((int)done, leg == CUT_REMOVE_1_FINAL ? (int)STM_EQUORUM : (int)STM_OK);
    cut_log_end(&op);
    stm_sync_info si;
    STM_ASSERT_OK(stm_sync_info_get(s, &si));
    c.then = si.auth_gen;
    drop_sync(&s);
    drop_alloc(&a);
    drop_alloc(&added);
    drop_pool(&p);
    cut_each(&op, cut_after_op, &c);
    const size_t writes = op.n;
    cut_log_free(&op);
    stm_test_info("[leg %d] %zu writes, gen %llu; %u opens, %u refused, %u "
                  "states: %u without an answer, %u with one older than was "
                  "acknowledged; a device gone %u times, %u without an answer",
                  leg, writes, (unsigned long long)c.then, c.opens, c.refused,
                  c.states, c.stuck, c.older, c.lost, c.lost_stuck);
    STM_ASSERT(c.opens > 8u && c.states > 40u);
    STM_ASSERT_EQ(c.stuck, 0u);
    STM_ASSERT_EQ(c.refused != 0, leg == CUT_ADD_FAILS || leg == CUT_REMOVE_1_FINAL);
    STM_ASSERT_EQ(c.older, 0u);
    STM_ASSERT_EQ(c.lost_stuck, 0u);
    for (size_t i = 0; i < nd; i++) stm_bdev_close(c.ro[i]);
    v5_close(nd, b);
}

/* A test a leg: they share nothing. */
STM_TEST(sync_multi_two_power_losses_plain) { cut_twice(CUT_PLAIN); }
STM_TEST(sync_multi_two_power_losses_plain_2) { cut_twice(CUT_PLAIN_2); }
STM_TEST(sync_multi_two_power_losses_plain_4) { cut_twice(CUT_PLAIN_4); }
STM_TEST(sync_multi_two_power_losses_final_fails) { cut_twice(CUT_FINAL_FAILS); }
STM_TEST(sync_multi_two_power_losses_faulted_1) { cut_twice(CUT_FAULTED_1); }
STM_TEST(sync_multi_two_power_losses_lap_1) { cut_twice(CUT_LAP_1); }
STM_TEST(sync_multi_two_power_losses_lap_2) { cut_twice(CUT_LAP_2); }
STM_TEST(sync_multi_two_power_losses_lap_faulted_1) { cut_twice(CUT_LAP_FAULTED_1); }
STM_TEST(sync_multi_two_power_losses_pair_lap) { cut_twice(CUT_PAIR_LAP); }
STM_TEST(sync_multi_two_power_losses_pair_beside) { cut_twice(CUT_PAIR_BESIDE); }
STM_TEST(sync_multi_two_power_losses_add) { cut_twice(CUT_ADD); }
STM_TEST(sync_multi_two_power_losses_add_fails) { cut_twice(CUT_ADD_FAILS); }
STM_TEST(sync_multi_two_power_losses_remove_2) { cut_twice(CUT_REMOVE_2); }
STM_TEST(sync_multi_two_power_losses_remove_faulted_2) { cut_twice(CUT_REMOVE_FAULTED_2); }
STM_TEST(sync_multi_two_power_losses_remove_1_final) { cut_twice(CUT_REMOVE_1_FINAL); }
STM_TEST(sync_multi_two_power_losses_remove_1_reservation) { cut_twice(CUT_REMOVE_1_RESERVATION); }
STM_TEST(sync_multi_two_power_losses_remove_1_of_5) { cut_twice(CUT_REMOVE_1_OF_5); }
STM_TEST(sync_multi_two_power_losses_dead) { cut_twice(CUT_DEAD); }

/* One device's final fails at its at-th copy, or, past them, at the flush. */
typedef struct { stm_bdev *d; uint64_t gen; uint32_t at; } whole_ctx;
static void whole_obs(void *ctx, bool is_write, uint64_t off, size_t len)
{
    (void)len;
    const whole_ctx *c = ctx;
    const bool flush = c->at == STM_UB_COPIES;
    if (is_write && off == gen_copy_off(c->gen, flush ? STM_UB_COPIES - 1u : c->at))
        stm_bdev_inject_fail_after(c->d, flush ? 2 : 1);
}

/* An uberblock's copies are vouched for however they are written. On a pool of two
 * device 1, which has no allocator and so none of a commit's other writes, fails
 * each write and flush of a commit in turn. That commit is refused, for two devices
 * are both needed, and the next stands: no barrier fails for a lost uberblock. Of a
 * pool of one, whose final's four go under one flush (stm_sb_ub_write_copies), the
 * final's fail so. */
STM_TEST(sync_multi_copies_that_failed_fail_no_commit_after) {
    for (uint32_t at = 0; at <= STM_UB_COPIES; at++) {
        stm_bdev *one[1] = {0};
        v5_open("onefl", 1, one);
        stm_pool *p1 = NULL;
        stm_alloc *a1 = NULL;
        stm_sync *s1 = v5_sync(1, one, &p1, &a1);                  /* 1 */
        uint64_t dp1 = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a1, 1u, 0, &dp1));
        whole_ctx c = { one[0], 3, at };
        stm_bdev_io_observer o = { whole_obs, &c };
        const uint32_t fired = stm_bdev_inject_fired_count(one[0]);
        stm_bdev_set_io_observer_for_test(one[0], &o);
        const stm_status st = stm_sync_commit(s1);
        stm_bdev_set_io_observer_for_test(one[0], NULL);
        stm_test_info("one device, step %u of its final: the commit %d", at, (int)st);
        STM_ASSERT_EQ(stm_bdev_inject_fired_count(one[0]), fired + 1u);
        STM_ASSERT(st == STM_EQUORUM || st == STM_EIO);
        STM_ASSERT_OK(stm_sync_commit(s1));
        drop_sync(&s1);
        drop_alloc(&a1);
        drop_pool(&p1);
        v5_close(1, one);
    }
    stm_bdev *b[2] = {0};
    v5_open("onefl", 2, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(2, b, &p, &a);
    unsigned failed = 0;
    for (;; failed++) {
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 1u, 0, &dp));
        const uint32_t fired = stm_bdev_inject_fired_count(b[1]);
        stm_bdev_inject_fail_after(b[1], (int64_t)failed + 1);
        const stm_status c = stm_sync_commit(s);
        stm_bdev_inject_fail_after(b[1], 0);
        if (stm_bdev_inject_fired_count(b[1]) == fired) {
            STM_ASSERT_OK(c);
            break;
        }
        STM_ASSERT(c == STM_EQUORUM || c == STM_EIO);
        STM_ASSERT_OK(stm_sync_commit(s));
    }
    /* The reservation's four copies, the barrier, the final's four, two flushes. */
    STM_ASSERT_EQ(failed, 11u);
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(2, b);
}

/* Device 1 of three FAULTED, a commit without it, and device 2 gone for good:
 * the pick has its quorum (the FAULTED device is read), and one device is left to
 * write. The pool mounts read-only, as with device 2 there, and has the block of
 * that commit. */
STM_TEST(sync_multi_a_read_only_open_beside_a_faulted_device_and_a_gone_one_mounts) {
    for (size_t there = 3; there > 1; there--) {
        stm_bdev *b[3] = {0};
        v5_open("fltgone", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_pool_fail_device(p, 1));
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 3 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        for (size_t i = 0; i < 3; i++) {
            stm_bdev_close(b[i]);
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = true;
            STM_ASSERT_OK(stm_bdev_open(g_v5_paths[i], &bo, &b[i]));
        }
        stm_pool_open_opts po;
        uint64_t auth = 0;
        STM_ASSERT_OK(stm_sync_scan_roster(b, there, NULL, &po, &auth));
        STM_ASSERT_EQ(auth, 3u);
        STM_ASSERT_EQ((int)po.devices[1].state, (int)STM_DEV_STATE_FAULTED);
        po.read_only = true;
        reopen_pool(&po, &p, &a);
        const stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        stm_test_info("%zu devices there: the open %d", there, (int)st);
        STM_ASSERT_OK(st);
        if (st == STM_OK) {
            stm_sync_info si;
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            STM_ASSERT_EQ(si.auth_gen, 3u);
            bool has = false;
            STM_ASSERT_OK(stm_alloc_is_allocated(a, dp, &has));
            STM_ASSERT(has);
            STM_ASSERT_ERR(stm_sync_commit(s), STM_EROFS);
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* An open writes no device once those left cannot make a quorum: what it would
 * leave there no quorum could take, and beside the final of an add, which another
 * device holds, it is one more content to tell apart. Device 1 is FAULTED;
 * device 0 fails the write, and the open with it, or takes none, and the pool
 * mounts read-only. (Control: it takes it.) */
STM_TEST(sync_multi_an_open_stops_where_no_quorum_is_left) {
    enum { FAILS, READ_ONLY, TAKES, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        stm_bdev *b[3] = {0};
        v5_open("stops", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_pool_fail_device(p, 1));
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        STM_ASSERT_OK(stm_sync_commit(s));                         /* 3 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (leg == READ_ONLY) {
            stm_bdev_close(b[0]);
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = true;
            STM_ASSERT_OK(stm_bdev_open(g_v5_paths[0], &bo, &b[0]));
        }
        stm_pool_open_opts o;
        optsn(&o, b, 3);
        o.devices[1].state = STM_DEV_STATE_FAULTED;
        reopen_pool(&o, &p, &a);
        gens_obs_ctx c = { 3, 4, b[0] };
        stm_bdev_io_observer ob = { gens_obs, &c };
        if (leg == FAILS) stm_bdev_set_io_observer_for_test(b[0], &ob);
        const uint64_t w0 = total_writes1(b[2]);
        const stm_status st = stm_sync_open(p, a, make_wk(), NULL, NULL, &s);
        stm_bdev_set_io_observer_for_test(b[0], NULL);
        const uint64_t w = total_writes1(b[2]) - w0;
        stm_test_info("[leg %d] the open %d, %llu writes on device 2", leg, (int)st,
                      (unsigned long long)w);
        STM_ASSERT_EQ((int)st, leg == FAILS ? (int)STM_EIO : (int)STM_OK);
        if (st == STM_OK) {
            stm_sync_info si;
            STM_ASSERT_OK(stm_sync_info_get(s, &si));
            STM_ASSERT_EQ(si.read_only, leg != TAKES);
        }
        STM_ASSERT_EQ(w != 0, leg == TAKES);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* An open writes first where another content of the gen stands, next where a
 * slot may hide a vote, then the rest: its level, and its claim. (Of four: of
 * three those two could be a quorum, and the open would take that content.) */
STM_TEST(sync_multi_an_open_writes_first_where_another_content_stands) {
    static cut_log l;
    for (int planted = 0; planted < 2; planted++) {
        stm_bdev *b[4] = {0};
        v5_open("rival", 4, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(4, b, &p, &a);                       /* 1 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        if (planted) {
            stm_uberblock u;
            STM_ASSERT_OK(stm_sb_label_read(b[2], 0u, stm_sb_ring_slot_for_gen(1), &u));
            u.ub_merkle_root[0] ^= 1u;
            for (uint64_t g = 1; g < 3; g++) {
                u.ub_gen = stm_store_le64(g);
                STM_ASSERT_OK(stm_sb_ub_write_copies(b[2], stm_sb_ring_slot_for_gen(g), &u));
            }
            tear_copies(b[1], 2, STM_UB_COPIES);
        }
        memset(&l, 0, sizeof l);
        cut_dev d[CUT_DEVS];
        stm_bdev_io_observer o[CUT_DEVS];
        stm_pool_open_opts po;
        optsn(&po, b, 4);
        cut_log_begin(&l, b, 4, d, o);
        reopen_pool(&po, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        cut_log_end(&l);
        static const size_t want[2][2][4] = { { { 0, 1, 2, 3 }, { 0, 1, 2, 3 } },
                                              { { 2, 0, 1, 3 }, { 2, 1, 0, 3 } } };
        for (uint64_t g = 1; g < 3; g++) {
            size_t order[4] = {0}, n = 0;
            for (size_t j = 0; j < l.n; j++) {
                bool met = l.w[j].gen != g;
                for (size_t k = 0; k < n; k++) met |= order[k] == l.w[j].dev;
                if (!met) order[n++] = l.w[j].dev;
            }
            stm_test_info("[planted %d] gen %llu: devices %zu, %zu, %zu, %zu", planted,
                          (unsigned long long)g, order[0], order[1], order[2], order[3]);
            STM_ASSERT_EQ(n, 4u);
            for (size_t k = 0; k < 4; k++)
                STM_ASSERT_EQ(order[k], want[planted][g - 1][k]);
        }
        cut_log_free(&l);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(4, b);
    }
}

/* A commit whose barrier held and whose finals failed is tried again: the half
 * the barrier put on the medium is left alone, for the other two copies, which
 * went with the final, are the ones in doubt. */
STM_TEST(sync_multi_a_retry_leaves_a_half_its_barrier_kept) {
    static cut_log l;
    stm_bdev *b[3] = {0};
    v5_open("keephalf", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    cut_dev d[CUT_DEVS];
    stm_bdev_io_observer o[CUT_DEVS];
    unsigned wrote[2][CUT_DEVS] = {{0}}, half[CUT_DEVS] = {0};
    for (int go = 0; go < 2; go++) {
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        memset(&l, 0, sizeof l);
        l.fail_gen  = go == 0 ? 3u : 0u;
        l.fail_mask = 6u;
        cut_log_begin(&l, b, 3, d, o);
        const stm_status st = stm_sync_commit(s);
        cut_log_end(&l);
        STM_ASSERT_EQ((int)st, go == 0 ? (int)STM_EQUORUM : (int)STM_OK);
        for (size_t j = 0; j < l.n; j++) {
            const cut_write *w = &l.w[j];
            if (w->gen != 2) continue;
            wrote[go][w->dev] |= 1u << w->li;
            if (go == 0 && w->flushes[w->dev] == l.start[w->dev])
                half[w->dev] |= 1u << w->li;
        }
        for (size_t i = 0; go == 1 && i < 3; i++)
            STM_ASSERT_EQ(l.end[i] - l.start[i], 3u);
        cut_log_free(&l);
    }
    for (size_t i = 0; i < 3; i++) {
        STM_ASSERT_EQ(half[i], 5u);
        STM_ASSERT_EQ(wrote[0][i], 0xFu);
        STM_ASSERT_EQ(wrote[1][i], 0xFu & ~half[i]);
    }
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);
}

/* The flushes of its device before each copy of gen's slot on `dev`, from the
 * log's start; false unless each copy was written once. */
static bool cut_rounds(const cut_log *l, size_t dev, uint64_t gen,
                       uint64_t round[STM_UB_COPIES])
{
    unsigned n[STM_UB_COPIES] = {0};
    for (size_t j = 0; j < l->n; j++) {
        const cut_write *w = &l->w[j];
        if (w->dev != dev || w->gen != gen) continue;
        n[w->li]++;
        round[w->li] = w->flushes[dev] - l->start[dev];
    }
    for (uint32_t li = 0; li < STM_UB_COPIES; li++)
        if (n[li] != 1) return false;
    return true;
}

/* A commit of a block on each device. With *at 0 it stands, and *at is how many
 * writes device 1 took before its flush; else that flush fails, device 2's is
 * never asked for, and what the commit wrote on `gone` is on no medium: it is
 * undone here. */
static void commit_losing(stm_bdev *bds[NDEV], stm_sync *s, uint16_t gone,
                          size_t *at, uint64_t pa[NDEV])
{
    static cut_log l;
    const bool fails = *at != 0;
    const uint64_t losses = stm_bdev_flush_losses(bds[1]);
    STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, NDEV, pa));
    memset(&l, 0, sizeof l);
    cut_dev d[CUT_DEVS];
    stm_bdev_io_observer o[CUT_DEVS];
    if (fails) stm_bdev_inject_fail_after(bds[1], (int64_t)*at + 1);
    cut_log_begin(&l, bds, NDEV, d, o);
    const stm_status st = stm_sync_commit(s);
    cut_log_end(&l);
    STM_ASSERT_EQ((int)st, fails ? (int)STM_EIO : (int)STM_OK);
    STM_ASSERT_EQ(stm_bdev_flush_losses(bds[1]) - losses, fails ? 1u : 0u);
    if (!fails)
        for (size_t j = 0; j < l.n; j++)
            *at += l.w[j].dev == 1 && l.w[j].flushes[1] == l.start[1];
    else
        for (size_t j = l.n; j-- > 0;)
            if (l.w[j].dev == gone) cut_unwrite(&l, &l.w[j]);
    cut_log_free(&l);
}

/* The mirror pool closed and opened again, each device's allocator attached:
 * the answers in `at`, the roster it was opened with in `po`. */
static void reopen_mirror_pool(stm_bdev *bds[NDEV], stm_alloc *as[NDEV],
                               stm_pool **pool, stm_sync **s,
                               stm_pool_open_opts *po, stm_status at[NDEV])
{
    teardown_mirror_pool_keep(bds, as, *pool, *s);
    open_paths(bds);
    uint64_t auth = 0;
    STM_ASSERT_OK(stm_sync_scan_roster(bds, NDEV, NULL, po, &auth));
    STM_ASSERT_OK(stm_pool_open(po, pool));
    for (size_t i = 0; i < NDEV; i++) {
        STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &as[i]));
        STM_ASSERT_OK(stm_alloc_set_device_id(as[i], (uint16_t)i));
    }
    STM_ASSERT_OK(stm_sync_open(*pool, as[0], make_wk(), NULL, NULL, s));
    at[0] = STM_OK;
    for (size_t i = 1; i < NDEV; i++)
        at[i] = stm_sync_attach_alloc(*s, (uint16_t)i, as[i]);
}

/* An evacuation frees the blocks it has copied and rewrites no record, and writes go on to
 * the device meanwhile. So a record there, or a chunk, can name blocks that another file's
 * write has. The pool opens all the same, while the device is emptied and when it has left,
 * and both files read by their other replicas. On a device that stays, the same blocks in
 * two records refuse the pool; where that device is missing, nobody asks. So they do on one
 * that is DEGRADED, OFFLINE or in no state: it is written and committed as an ONLINE one. */
static stm_status evacuated_blocks_go_live(stm_sync *s) {
    stm_dataset_entry d;
    STM_ASSERT_OK(stm_dataset_lookup(stm_sync_dataset_index(s), 1, &d));
    STM_ASSERT_TRUE(d.di_tree_root != 0u);
    stm_snapshot_entry as_if = { .dataset_id = 1u, .tree_root_paddr = d.di_tree_root, .root_gen = d.di_root_gen,
                                 .extent_txg = UINT64_MAX };
    memcpy(as_if.root_csum, d.di_root_csum, sizeof as_if.root_csum);
    return stm_sync_may_go_live(s, &as_if, false);
}

static void evacuated_blocks_leg(const char *tag, bool cold, bool leaves, stm_device_state second) {
    enum { K = 4096 };
    static uint8_t e_was[K], f_was[5 * K], back[5 * K];
    const size_t f_len = cold ? 5u * K : 3u * K;
    memset(e_was, 'E', sizeof e_was);
    for (size_t i = 0; i < sizeof f_was; i++) f_was[i] = (uint8_t)(0x5Au ^ (i * 7u));
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    g_second_state = second;
    setup_mirror_pool(2, tag, bds, as, &pool, &s);
    g_second_state = STM_DEV_STATE_ONLINE;
    stm_extent_record e, f;
    STM_ASSERT_OK(stm_sync_write_extent(s, 1, 2, 0, f_was, K));     /* makes room before E */
    STM_ASSERT_OK(stm_sync_write_extent(s, 1, 1, 0, e_was, K));
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1, 1, 0, &e));
    uint64_t named = e.paddrs[1];
    if (cold) {
        stm_cas_record chunk;
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_sync_migrate_to_cold(s, 1, 1));
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1, 1, 0, &e));
        STM_ASSERT_EQ(e.kind, STM_EXTENT_KIND_COLD);
        STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), e.content_hash, &chunk));
        named = chunk.paddrs[1];
    }
    STM_ASSERT_EQ(stm_paddr_device(named), 1u);
    bool changed = false;
    STM_ASSERT_OK(stm_sync_truncate(s, 1, 2, 0, &changed));
    for (int i = 0; i < 3; i++) STM_ASSERT_OK(stm_sync_commit(s));
    uint64_t was = 0, is = 0;
    if (leaves) {
        STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 1, 2));
        STM_ASSERT_OK(stm_sync_commit(s));
        stm_status es;
        do es = stm_sync_evacuation_step(s, 1, 2, &was, &is); while (es == STM_OK);
        STM_ASSERT_ERR(es, STM_ENOENT);
        for (int i = 0; i < 2; i++) STM_ASSERT_OK(stm_sync_commit(s));
    }
    STM_ASSERT_OK(stm_sync_write_extent(s, 1, 3, 0, f_was, f_len));
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1, 3, 0, &f));
    if (!leaves) {
        f.paddrs[1] = named - 1u;
        STM_ASSERT_OK(stm_extent_put_for_test(stm_sync_extent_index(s), &f));
    }
    STM_ASSERT(f.paddrs[1] < named && named <= f.paddrs[1] + f_len / K);
    STM_ASSERT_OK(stm_sync_commit(s));
    /* Whether a tree may go live is asked of the same devices, and of their allocators. */
    STM_ASSERT_EQ(evacuated_blocks_go_live(s), leaves ? STM_OK : STM_ECORRUPT);

    for (int gone = 0; gone < 2; gone++) {
        stm_pool_open_opts po;
        uint64_t auth = 0;
        teardown_mirror_pool_keep(bds, as, pool, s);
        s = NULL;
        for (size_t i = 0; i < NDEV; i++) {
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = !leaves && gone;     /* nothing else opens without a device */
            STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &bds[i]));
        }
        STM_ASSERT_OK(stm_sync_scan_roster(bds, NDEV, NULL, &po, &auth));
        if (!leaves && gone) {
            po.devices[1].bdev = NULL;
            po.devices[1].state = STM_DEV_STATE_FAULTED;
        }
        STM_ASSERT_OK(stm_pool_open(&po, &pool));
        for (size_t i = 0; i < NDEV; i++) {
            STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &as[i]));
            STM_ASSERT_OK(stm_alloc_set_device_id(as[i], (uint16_t)i));
        }
        STM_ASSERT_EQ(stm_sync_open(pool, as[0], make_wk(), NULL, NULL, &s),
                      leaves || gone ? STM_OK : STM_ECORRUPT);
        STM_ASSERT_EQ(stm_pool_device_info(pool, 1)->state,
                      leaves ? (gone ? STM_DEV_STATE_REMOVED : STM_DEV_STATE_EVACUATING)
                             : (gone ? STM_DEV_STATE_FAULTED : second));
        if (!s) continue;
        size_t got = 0;
        STM_ASSERT_OK(stm_sync_read_extent(s, 1, 1, 0, back, sizeof back, &got));
        STM_ASSERT(got == K && memcmp(back, e_was, K) == 0);
        STM_ASSERT_OK(stm_sync_read_extent(s, 1, 3, 0, back, sizeof back, &got));
        STM_ASSERT(got == f_len && memcmp(back, f_was, f_len) == 0);
        STM_ASSERT_OK(evacuated_blocks_go_live(s));
        if (gone) break;
        for (uint16_t i = 1; i < NDEV; i++) STM_ASSERT_OK(stm_sync_attach_alloc(s, i, as[i]));
        STM_ASSERT_OK(evacuated_blocks_go_live(s));
        stm_status es;
        do es = stm_sync_evacuation_step(s, 1, 2, &was, &is); while (es == STM_OK);
        STM_ASSERT_ERR(es, STM_ENOENT);
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_sync_finish_evacuation(s, 1));
        STM_ASSERT_OK(stm_sync_commit(s));
    }
    teardown_mirror_pool(bds, as, pool, s);
}

STM_TEST(sync_multi_a_pool_opens_with_blocks_freed_by_an_evacuation_in_two_records) {
    evacuated_blocks_leg("evac_hot", false, true, STM_DEV_STATE_ONLINE);
}
STM_TEST(sync_multi_a_pool_opens_with_blocks_freed_by_an_evacuation_in_a_chunk_too) {
    evacuated_blocks_leg("evac_cold", true, true, STM_DEV_STATE_ONLINE);
}
STM_TEST(sync_multi_the_same_blocks_on_a_device_that_stays_refuse_the_pool) {
    evacuated_blocks_leg("evac_not", false, false, STM_DEV_STATE_ONLINE);
    evacuated_blocks_leg("evac_nocold", true, false, STM_DEV_STATE_ONLINE);
}
STM_TEST(sync_multi_the_same_blocks_on_a_degraded_device_refuse_the_pool) {
    evacuated_blocks_leg("evac_deg", false, false, STM_DEV_STATE_DEGRADED);
    evacuated_blocks_leg("evac_off", true, false, STM_DEV_STATE_OFFLINE);
    evacuated_blocks_leg("evac_unset", false, false, STM_DEV_STATE_UNSET);
}

/* No write makes two chunks with one first block, on a device that is being emptied neither,
 * where the check of all records asks for nothing else: a pool that takes writes is refused for
 * them there too, one that is only read names their files, and each reads by its other
 * replica. */
STM_TEST(sync_multi_two_chunks_on_one_first_block_refuse_a_pool_that_is_written) {
    enum { K = 4096 };
    static uint8_t was[2][K], back[K];
    stm_bdev *bds[NDEV] = {0};
    stm_alloc *as[NDEV] = {0};
    stm_pool *pool = NULL; stm_sync *s = NULL;
    setup_mirror_pool(2, "two_chunks", bds, as, &pool, &s);
    stm_cas_record chunk[2];
    for (uint64_t i = 0; i < 2; i++) {
        stm_extent_record r;
        memset(was[i], 'A' + (int)i, K);
        STM_ASSERT_OK(stm_sync_write_extent(s, 1, i + 1u, 0, was[i], K));
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_sync_migrate_to_cold(s, 1, i + 1u));
        STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1, i + 1u, 0, &r));
        STM_ASSERT_EQ(r.kind, STM_EXTENT_KIND_COLD);
        STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), r.content_hash, &chunk[i]));
        STM_ASSERT_EQ(stm_paddr_device(chunk[i].paddrs[1]), 1u);
    }
    STM_ASSERT_OK(stm_pool_begin_evacuation(pool, 1, 2));
    STM_ASSERT_OK(stm_cas_move_for_test(stm_sync_cas_index(s), chunk[1].content_hash, 1u,
                                        chunk[0].paddrs[1]));
    STM_ASSERT_OK(stm_sync_commit(s));
    for (int read_only = 0; read_only < 2; read_only++) {
        stm_pool_open_opts po;
        uint64_t auth = 0;
        teardown_mirror_pool_keep(bds, as, pool, s);
        s = NULL;
        for (size_t i = 0; i < NDEV; i++) {
            stm_bdev_open_opts bo = stm_bdev_open_opts_default();
            bo.read_only = read_only;
            STM_ASSERT_OK(stm_bdev_open(g_paths[i], &bo, &bds[i]));
        }
        STM_ASSERT_OK(stm_sync_scan_roster(bds, NDEV, NULL, &po, &auth));
        STM_ASSERT_OK(stm_pool_open(&po, &pool));
        STM_ASSERT_EQ(stm_pool_device_info(pool, 1)->state, STM_DEV_STATE_EVACUATING);
        for (size_t i = 0; i < NDEV; i++) {
            STM_ASSERT_OK(stm_alloc_open_blank(bds[i], &as[i]));
            STM_ASSERT_OK(stm_alloc_set_device_id(as[i], (uint16_t)i));
        }
        STM_ASSERT_EQ(stm_sync_open(pool, as[0], make_wk(), NULL, NULL, &s),
                      read_only ? STM_OK : STM_ECORRUPT);
    }
    if (s) {
        const stm_extent_conflicts *c = stm_sync_conflicts(s);
        STM_ASSERT_TRUE(c->places == 1u && c->files == 2u && c->n == 2u);
        for (uint64_t i = 0; i < 2; i++) {
            size_t got = 0;
            STM_ASSERT_TRUE(c->named[i].dataset_id == 1u && c->named[i].ino == i + 1u);
            STM_ASSERT_OK(stm_sync_read_extent(s, 1, i + 1u, 0, back, sizeof back, &got));
            STM_ASSERT(got == K && memcmp(back, was[i], K) == 0);
        }
    }
    teardown_mirror_pool(bds, as, pool, s);
}

/* A pool's roots name the one copy of a device's allocator tree. A commit that
 * failed at device 1's flush wrote that tree on each device, and neither on
 * device 1, whose flush lost it, nor on device 2, whose own was never asked for,
 * need it be on the medium. So no commit after may name it for the device that
 * lost it: whether that device came back at once, after a commit without it, or
 * not at all; after one such commit or two; whether the tree before was written
 * here or loaded by an open; or there was none, the pool's first commit having
 * been the one that failed, and one or two after it had to do without. Nor does
 * the loss fail the commits after a device taken out goes back in to be emptied.
 * Each time the pool opens again and the device's
 * allocator with it. It has the block of the commit before, and the failed one's
 * if the device was in a commit since. */
STM_TEST(sync_multi_a_device_is_named_with_a_tree_its_medium_has) {
    enum { AT_ONCE = 1, BACK = 2, NEVER_ASKED = 4, TWICE = 8, REOPENED = 16,
           FIRST = 32, TWO_WITHOUT = 64, TO_EMPTY = 128 };
    static const unsigned legs[] = { AT_ONCE | BACK, BACK, 0, NEVER_ASKED,
                                     NEVER_ASKED | TWICE, REOPENED, FIRST,
                                     FIRST | TWO_WITHOUT, BACK | TO_EMPTY };
    for (size_t leg = 0; leg < sizeof legs / sizeof legs[0]; leg++) {
        const unsigned how = legs[leg];
        const uint16_t gone = how & NEVER_ASKED ? 2 : 1;
        size_t at[2] = { 0 };
        for (int real = 0; real < 2; real++) {      /* the first to count writes */
            stm_bdev *bds[NDEV] = {0};
            stm_alloc *as[NDEV] = {0};
            stm_pool *pool = NULL; stm_sync *s = NULL;
            stm_pool_open_opts po;
            stm_status st[NDEV];
            uint64_t old[NDEV] = {0}, pa[NDEV] = {0};
            mirror_pool_unsaved(NDEV, "lost_tree", bds, as, &pool, &s);
            if (!(how & FIRST)) {
                STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, NDEV, old));
                STM_ASSERT_OK(stm_sync_commit(s));
            }
            if (how & REOPENED) {
                reopen_mirror_pool(bds, as, &pool, &s, &po, st);
                for (size_t i = 0; i < NDEV; i++) STM_ASSERT_OK(st[i]);
            }
            for (size_t k = 0; k < (how & TWICE ? 2u : 1u); k++) {
                commit_losing(bds, s, gone, &at[k], pa);
                if (real && gone != 1) out_and_back(pool, 1);
            }
            if (!real) {
                teardown_mirror_pool(bds, as, pool, s);
                continue;
            }
            if (how & AT_ONCE) {
                out_and_back(pool, gone);
            } else {
                STM_ASSERT_OK(stm_pool_fail_device(pool, gone));
                STM_ASSERT_OK(stm_sync_commit(s));
                if (how & TWO_WITHOUT) {
                    uint64_t more = 0;
                    STM_ASSERT_OK(stm_alloc_reserve(as[0], 1u, 0, &more));
                    STM_ASSERT_OK(stm_sync_commit(s));
                }
                if (how & BACK)
                    STM_ASSERT_OK(how & TO_EMPTY
                                      ? stm_pool_begin_evacuation(pool, gone, 2)
                                      : stm_pool_rejoin_device(pool, gone));
            }
            if (how & BACK) STM_ASSERT_OK(stm_sync_commit(s));

            reopen_mirror_pool(bds, as, &pool, &s, &po, st);
            STM_ASSERT_EQ(po.devices[gone].state == STM_DEV_STATE_FAULTED,
                          !(how & BACK));
            bool there = false, before = false;
            if (st[gone] == STM_OK) {
                STM_ASSERT_OK(stm_alloc_is_allocated(as[gone], pa[gone], &there));
                if (!(how & FIRST))
                    STM_ASSERT_OK(stm_alloc_is_allocated(as[gone], old[gone],
                                                         &before));
            }
            stm_test_info("[leg %zu] device %u's allocator %d, the failed "
                          "commit's block %s, the one before's %s", leg,
                          (unsigned)gone, (int)st[gone], there ? "there" : "not",
                          before ? "there" : "not");
            for (size_t i = 0; i < NDEV; i++) STM_ASSERT_OK(st[i]);
            STM_ASSERT_EQ(there, (how & BACK) != 0);
            STM_ASSERT_EQ(before, !(how & FIRST));
            teardown_mirror_pool(bds, as, pool, s);
        }
    }
}

/* The final misses its quorum, so each allocator's tree of that commit is kept for
 * the retry, and before that device 1 fails. The retry goes by without it: it names
 * the tree before, and the allocator may not take the kept one for its own, whose
 * landing would free nodes of the one that is named. Legs: it stays away; it is back
 * at once, and the retry has the kept tree; it is back a commit later, with the
 * change still due. An open finds for each device the tree its allocator had. */
STM_TEST(sync_multi_a_device_that_fails_before_the_retry_keeps_the_tree_before) {
    for (unsigned leg = 0; leg < 3u; leg++) {
        stm_bdev *bds[NDEV] = {0};
        stm_alloc *as[NDEV] = {0};
        stm_pool *pool = NULL; stm_sync *s = NULL;
        stm_pool_open_opts po;
        stm_status st[NDEV];
        uint64_t old[NDEV] = {0}, pa[NDEV] = {0}, more = 0;
        stm_tree_image_root had[NDEV], first, has;
        mirror_pool_unsaved(NDEV, "kept_tree", bds, as, &pool, &s);
        STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, NDEV, old));
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_alloc_get_tree_root(as[1], &first));
        STM_ASSERT_OK(stm_sync_reserve_mirror(s, 1u, NDEV, pa));
        STM_ASSERT_ERR(rr_commit_failing(s, bds, false, 6u), STM_EQUORUM);
        if (leg == 1u) out_and_back(pool, 1);
        else           STM_ASSERT_OK(stm_pool_fail_device(pool, 1));
        STM_ASSERT_OK(stm_sync_commit(s));
        STM_ASSERT_OK(stm_alloc_get_tree_root(as[1], &has));
        STM_ASSERT_EQ(has.paddr == first.paddr && has.gen == first.gen, leg != 1u);
        if (leg == 2u) STM_ASSERT_OK(stm_pool_rejoin_device(pool, 1));
        STM_ASSERT_OK(stm_alloc_reserve(as[0], 1u, 0, &more));
        STM_ASSERT_OK(stm_sync_commit(s));
        for (size_t i = 0; i < NDEV; i++)
            STM_ASSERT_OK(stm_alloc_get_tree_root(as[i], &had[i]));
        reopen_mirror_pool(bds, as, &pool, &s, &po, st);
        for (size_t i = 0; i < NDEV; i++) {
            bool there = false;
            STM_ASSERT_OK(st[i]);
            STM_ASSERT_OK(stm_alloc_get_tree_root(as[i], &has));
            STM_ASSERT(has.paddr == had[i].paddr && has.gen == had[i].gen &&
                       memcmp(has.csum, had[i].csum, sizeof has.csum) == 0);
            STM_ASSERT_OK(stm_alloc_is_allocated(as[i], old[i], &there));
            STM_ASSERT_TRUE(there);
            STM_ASSERT_OK(stm_alloc_is_allocated(as[i], pa[i], &there));
            STM_ASSERT_EQ(there, i != 1u || leg != 0u);
        }
        teardown_mirror_pool(bds, as, pool, s);
    }
}

/* Another thread opens an allocator on a device of the pool, to attach it, as a
 * commit writes that device: its settle flushes, and is told of the copies the
 * commit has written there. On two devices, before each copy of the reservation
 * and of the final: the commit may not take those copies for confirmed. The next
 * one stands. */
typedef struct { stm_bdev *d; uint64_t gen; unsigned at, met; bool fired; } beside_ctx;
static void beside_obs(void *ctx, bool is_write, uint64_t off, size_t len)
{
    (void)len;
    beside_ctx *c = ctx;
    if (!is_write || c->fired) return;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) {
        if (off != gen_copy_off(c->gen, li) || c->met++ != c->at) continue;
        c->fired = true;
        stm_bdev_inject_fail_after(c->d, 1);
        stm_bdev_settle(c->d);
        return;
    }
}

STM_TEST(sync_multi_a_flush_beside_a_commit_answers_for_its_copies) {
    for (unsigned at = 0; at < 2u * STM_UB_COPIES; at++) {
        stm_bdev *b[3] = {0};
        v5_open("beside", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        beside_ctx c[2];
        stm_bdev_io_observer o[2];
        for (size_t i = 0; i < 2; i++) {
            c[i] = (beside_ctx){ .d = b[i + 1], .gen = 2u + at / STM_UB_COPIES,
                                 .at = at % STM_UB_COPIES };
            o[i] = (stm_bdev_io_observer){ beside_obs, &c[i] };
            stm_bdev_set_io_observer_for_test(b[i + 1], &o[i]);
        }
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        const stm_status st = stm_sync_commit(s);
        for (size_t i = 0; i < 2; i++) stm_bdev_set_io_observer_for_test(b[i + 1], NULL);
        stm_test_info("copy %u of gen %u: the commit %d", at % STM_UB_COPIES,
                      2u + at / STM_UB_COPIES, (int)st);
        STM_ASSERT(c[0].fired || c[1].fired);
        STM_ASSERT(st == STM_EQUORUM || st == STM_EIO);
        STM_ASSERT_OK(stm_sync_commit(s));
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* How many of the copies had exactly r flushes before them. */
static unsigned cut_in_round(const uint64_t round[STM_UB_COPIES], uint64_t r)
{
    unsigned n = 0;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++) n += round[li] == r;
    return n;
}

/* A commit's reservation has two copies on a device before the data barrier and
 * the other two after it, beside the final's first two: three flushes a device,
 * whatever another device does (its writes of the final fail, it is FAULTED), and
 * on two devices, one removed, as on three. A pool of one device alone writes the
 * final's four at once, two flushes; not one with a device beside it. Every copy of
 * the reservation is that device's own. */
STM_TEST(sync_multi_a_commits_flushes_follow_the_roster) {
    enum { NO_GAP, FAILS, FAULTED, REMOVED, ONE, ONE_BESIDE, LEGS };
    static cut_log l;
    for (int leg = 0; leg < LEGS; leg++) {
        const size_t nd = leg >= ONE ? 1 : 3;
        const bool whole = leg == ONE;
        stm_bdev *b[3] = {0};
        v5_open("gap", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(nd, b, &p, &a);                      /* 1 */
        if (leg == ONE_BESIDE) {
            drop_sync(&s);
            drop_alloc(&a);
            drop_pool(&p);
            stm_pool_open_opts po;
            optsn(&po, b, 1);
            po.beside_count = 1;
            po.beside[0] = b[1];
            reopen_pool(&po, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        }
        /* The gap is at device 1: device 0 is before it. */
        if (leg == FAULTED) STM_ASSERT_OK(stm_pool_fail_device(p, 1));
        uint64_t dp = 0;
        if (leg == REMOVED) {
            STM_ASSERT_OK(stm_sync_remove_device(s, 1, 1));
            STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
            STM_ASSERT_OK(stm_sync_commit(s));
        }
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        const uint64_t res = si.auth_gen + 1u, fin = si.auth_gen + 2u;
        memset(&l, 0, sizeof l);
        l.fail_gen  = leg == FAILS ? fin : 0u;
        l.fail_mask = 2u;
        cut_dev d[CUT_DEVS];
        stm_bdev_io_observer o[CUT_DEVS];
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        cut_log_begin(&l, b, 3, d, o);
        STM_ASSERT_OK(stm_sync_commit(s));
        cut_log_end(&l);
        for (size_t i = 0; i < nd; i++) {
            if (i == 1 && leg != NO_GAP) continue;
            uint64_t r[STM_UB_COPIES], f[STM_UB_COPIES];
            STM_ASSERT(cut_rounds(&l, i, res, r) && cut_rounds(&l, i, fin, f));
            stm_test_info("[leg %d] device %zu: %llu flushes", leg, i,
                          (unsigned long long)(l.end[i] - l.start[i]));
            STM_ASSERT_EQ(cut_in_round(r, 0), 2u);
            STM_ASSERT_EQ(cut_in_round(r, 1), 2u);
            STM_ASSERT_EQ(cut_in_round(f, 1), whole ? 4u : 2u);
            STM_ASSERT_EQ(cut_in_round(f, 2), whole ? 0u : 2u);
            STM_ASSERT_EQ(l.end[i] - l.start[i], whole ? 2u : 3u);
            uint8_t one[STM_UB_SIZE], more[STM_UB_SIZE];
            stm_uberblock u;
            STM_ASSERT_OK(stm_bdev_read(b[i], gen_copy_off(res, 0), one,
                                        sizeof one));
            STM_ASSERT_OK(stm_ub_decode(one, sizeof one, &u));
            STM_ASSERT_EQ((size_t)stm_load_le16(u.ub_device_id), i);
            for (uint32_t li = 1; li < STM_UB_COPIES; li++) {
                STM_ASSERT_OK(stm_bdev_read(b[i], gen_copy_off(res, li), more,
                                            sizeof more));
                STM_ASSERT_MEM_EQ(one, more, sizeof one);
            }
        }
        cut_log_free(&l);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* The halves of a reservation stand and fall alone. A device whose first half
 * lost a copy is not written the other, or all four could be in flight at once;
 * the other two devices are a quorum. One that lost a copy of the other half
 * does not confirm the final beside it: on one device, the commit stands; on
 * two, STM_EQUORUM. */
STM_TEST(sync_multi_a_half_of_a_reservation_that_fails) {
    enum { FIRST, OTHER_ON_ONE, OTHER_ON_TWO, LEGS };
    static cut_log l;
    for (int leg = 0; leg < LEGS; leg++) {
        stm_bdev *b[3] = {0};
        v5_open("halffail", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        memset(&l, 0, sizeof l);
        l.fail_gen   = 2;
        l.fail_mask  = leg == OTHER_ON_TWO ? 6u : 2u;
        l.fail_from  = leg == FIRST ? 0 : 2;
        l.fail_times = 1;
        cut_dev d[CUT_DEVS];
        stm_bdev_io_observer o[CUT_DEVS];
        uint64_t dp = 0;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        cut_log_begin(&l, b, 3, d, o);
        stm_status st = stm_sync_commit(s);
        cut_log_end(&l);
        unsigned wrote = 0;
        for (size_t j = 0; j < l.n; j++)
            wrote += l.w[j].dev == 1 && l.w[j].gen == 2;
        stm_test_info("[leg %d] the commit %d; %u of the reservation's copies "
                      "written on device 1", leg, (int)st, wrote);
        STM_ASSERT_EQ((int)st, leg == OTHER_ON_TWO ? (int)STM_EQUORUM
                                                   : (int)STM_OK);
        STM_ASSERT_EQ(wrote, leg == FIRST ? 1u : 3u);
        /* The commit's data has its barrier there though the half failed. */
        unsigned before_final = UINT_MAX;            /* its first copy's */
        for (size_t j = l.n; j-- > 0;)
            if (l.w[j].dev == 1 && l.w[j].gen == 3)
                before_final = (unsigned)(l.w[j].flushes[1] - l.start[1]);
        STM_ASSERT_EQ(before_final, 1u);
        cut_log_free(&l);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* An open's claim has two copies in flight on a device at most, also where one
 * device is the pool and there is no level. */
STM_TEST(sync_multi_a_claim_is_written_in_halves) {
    static cut_log l;
    for (size_t nd = 1; nd <= 3; nd++) {
        stm_bdev *b[3] = {0};
        v5_open("claimhalf", nd, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(nd, b, &p, &a);                      /* 1 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        memset(&l, 0, sizeof l);
        cut_dev d[CUT_DEVS];
        stm_bdev_io_observer o[CUT_DEVS];
        stm_pool_open_opts po;
        optsn(&po, b, nd);
        cut_log_begin(&l, b, nd, d, o);
        reopen_pool(&po, &p, &a);
        STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        cut_log_end(&l);
        for (size_t i = 0; i < nd; i++) {
            uint64_t r[STM_UB_COPIES], lo = UINT64_MAX;
            STM_ASSERT(cut_rounds(&l, i, 2, r));
            for (uint32_t li = 0; li < STM_UB_COPIES; li++)
                if (r[li] < lo) lo = r[li];
            stm_test_info("[%zu devices] device %zu: %llu flushes in the open, "
                          "%llu before the claim", nd, i,
                          (unsigned long long)(l.end[i] - l.start[i]),
                          (unsigned long long)lo);
            STM_ASSERT_EQ(cut_in_round(r, lo), 2u);
            STM_ASSERT_EQ(cut_in_round(r, lo + 1u), 2u);
            STM_ASSERT_EQ(l.end[i] - l.start[i], lo + 2u);
        }
        cut_log_free(&l);
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(nd, b);
    }
}

/* A commit whose data barrier failed on device 1 may have left the half it
 * wrote off that medium, and no later flush writes those pages: the retry puts
 * the same copies down first, though they read right and the others lack the
 * reservation; and on device 2, whose barrier was never asked for. Device 0's
 * held, and its half is left alone. */
STM_TEST(sync_multi_a_retried_reservation_writes_the_same_half_first) {
    static cut_log l;
    stm_bdev *b[3] = {0};
    v5_open("samehalf", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    cut_dev d[CUT_DEVS];
    stm_bdev_io_observer o[CUT_DEVS];
    memset(&l, 0, sizeof l);
    int64_t at_barrier = 0;
    unsigned half[2][CUT_DEVS] = {{0}};
    for (int go = 0; go < 3; go++) {
        uint64_t dp = 0;
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        const uint64_t res = si.auth_gen + 1u;
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        /* The commit before said how many writes device 1 makes before its
         * barrier: the op after them is the flush. */
        if (go == 1) stm_bdev_inject_fail_after(b[1], at_barrier + 1);
        /* Nothing was lost: the injected failure flushed nothing, and the
         * retry's own flush takes it all. */
        if (go == 2) stm_bdev_flush_loss_known(b[1]);
        cut_log_begin(&l, b, 3, d, o);
        stm_status st = stm_sync_commit(s);
        cut_log_end(&l);
        if (go == 0) {
            for (size_t j = 0; j < l.n; j++)
                at_barrier += l.w[j].dev == 1 &&
                              l.w[j].flushes[1] == l.start[1];
        } else {
            for (size_t j = 0; j < l.n; j++) {
                const cut_write *w = &l.w[j];
                if (w->gen == res && w->flushes[w->dev] == l.start[w->dev])
                    half[go - 1][w->dev] |= 1u << w->li;
            }
        }
        stm_test_info("[commit %d] gen %llu: %d; device 1's first half 0x%x", go,
                      (unsigned long long)res, (int)st,
                      go ? half[go - 1][1] : 0u);
        STM_ASSERT_EQ(st == STM_OK, go != 1);
        STM_ASSERT_EQ(stm_bdev_inject_fired_count(b[1]), go == 0 ? 0u : 1u);
        if (go == 2)
            for (size_t i = 0; i < 3; i++) {
                uint64_t r[STM_UB_COPIES];
                unsigned wrote = 0;
                for (size_t j = 0; j < l.n; j++)
                    if (l.w[j].dev == i && l.w[j].gen == res)
                        wrote |= 1u << l.w[j].li;
                STM_ASSERT_EQ(cut_rounds(&l, i, res, r), i != 0);
                STM_ASSERT_EQ(wrote, i ? 0xFu : 0xFu & ~half[0][0]);
                STM_ASSERT_EQ(half[1][i], i ? half[0][i] : 0u);
            }
        cut_log_free(&l);
    }
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);
}

/* The two copies a reservation puts down first are chosen by what its own slot
 * holds, whatever the last one's held: where copies 1 and 3 are torn, those. */
STM_TEST(sync_multi_a_half_is_chosen_for_each_reservation) {
    static cut_log l;
    stm_bdev *b[3] = {0};
    v5_open("newhalf", 3, b);
    stm_pool *p = NULL;
    stm_alloc *a = NULL;
    stm_sync *s = v5_sync(3, b, &p, &a);                           /* 1 */
    cut_dev d[CUT_DEVS];
    stm_bdev_io_observer o[CUT_DEVS];
    for (int go = 0; go < 2; go++) {
        uint64_t dp = 0;
        stm_sync_info si;
        STM_ASSERT_OK(stm_sync_info_get(s, &si));
        const uint64_t res = si.auth_gen + 1u;
        uint8_t junk[STM_UB_SIZE];
        memset(junk, 0xA7, sizeof junk);
        for (uint32_t li = 1; go == 1 && li < STM_UB_COPIES; li += 2)
            STM_ASSERT_OK(stm_bdev_write(b[1], gen_copy_off(res, li), junk,
                                         sizeof junk));
        STM_ASSERT_OK(stm_alloc_reserve(a, 4u, 0, &dp));
        memset(&l, 0, sizeof l);
        cut_log_begin(&l, b, 3, d, o);
        STM_ASSERT_OK(stm_sync_commit(s));
        cut_log_end(&l);
        unsigned half[CUT_DEVS] = {0};
        for (size_t j = 0; j < l.n; j++)
            if (l.w[j].gen == res &&
                l.w[j].flushes[l.w[j].dev] == l.start[l.w[j].dev])
                half[l.w[j].dev] |= 1u << l.w[j].li;
        for (size_t i = 0; i < 3; i++)
            STM_ASSERT_EQ(half[i], go == 1 && i == 1 ? 0xAu : 0x5u);
        cut_log_free(&l);
    }
    drop_sync(&s);
    drop_alloc(&a);
    drop_pool(&p);
    v5_close(3, b);
}

/* What an open and a scan asked of a device: flushes, cache drops, anything
 * read before the first, and the copies of gen 1's slot read after the last. */
typedef struct {
    stm_bdev *d;
    uint64_t  f0, flushed_at_drop;
    unsigned  drops, wrote_before, read_before, read_after;
} medium_obs_ctx;
static void medium_obs(void *ctx_, bool is_write, uint64_t off, size_t len)
{
    medium_obs_ctx *c = ctx_;
    if (len == 0) {
        uint64_t f = 0;
        stm_bdev_io_stats(c->d, NULL, NULL, &f);
        c->flushed_at_drop = f - c->f0;
        c->drops++;
        c->read_after = 0;
        return;
    }
    bool copy = false;
    for (uint32_t li = 0; li < STM_UB_COPIES; li++)
        copy |= off == gen_copy_off(1, li);
    if (is_write) {
        c->wrote_before += c->drops == 0;
    } else {
        c->read_before += c->drops == 0;
        c->read_after += copy;
    }
}

/* An open for writing, and the scan before one, judge what the media hold: each
 * device flushed, then its cache dropped, then its slots read. Handles that
 * write nothing are asked for neither. */
STM_TEST(sync_multi_an_open_judges_the_medium_not_the_cache) {
    enum { OPENS, SCANS, SCANS_READ_ONLY, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        stm_bdev *b[3] = {0};
        v5_open("medium", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL;
        stm_sync *s = v5_sync(3, b, &p, &a);                       /* 1 */
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        medium_obs_ctx c[3];
        stm_bdev_io_observer o[3];
        for (size_t i = 0; i < 3; i++) {
            if (leg == SCANS_READ_ONLY) read_only_device(b, i);
            c[i] = (medium_obs_ctx){ .d = b[i] };
            stm_bdev_io_stats(b[i], NULL, NULL, &c[i].f0);
            o[i] = (stm_bdev_io_observer){ medium_obs, &c[i] };
            stm_bdev_set_io_observer_for_test(b[i], &o[i]);
        }
        stm_pool_open_opts po;
        if (leg == OPENS) {
            optsn(&po, b, 3);
            reopen_pool(&po, &p, &a);
            STM_ASSERT_OK(stm_sync_open(p, a, make_wk(), NULL, NULL, &s));
        } else {
            uint64_t auth = 0;
            STM_ASSERT_OK(stm_sync_scan_roster(b, 3, NULL, &po, &auth));
        }
        for (size_t i = 0; i < 3; i++) {
            stm_bdev_set_io_observer_for_test(b[i], NULL);
            stm_test_info("[leg %d] device %zu: %u drops, the last after %llu "
                          "flushes, %u copies read after it", leg, i, c[i].drops,
                          (unsigned long long)c[i].flushed_at_drop,
                          c[i].read_after);
            STM_ASSERT_EQ(c[i].wrote_before, 0u);
            STM_ASSERT(c[i].read_after > 0u);
            if (leg != SCANS_READ_ONLY) STM_ASSERT_EQ(c[i].read_before, 0u);
            STM_ASSERT_EQ(c[i].drops, leg == SCANS_READ_ONLY ? 0u : 1u);
            STM_ASSERT_EQ(c[i].flushed_at_drop, leg == SCANS_READ_ONLY ? 0u : 1u);
        }
        drop_sync(&s);
        drop_alloc(&a);
        drop_pool(&p);
        v5_close(3, b);
    }
}

/* Every final of a commit that changes the roster goes down two copies and a
 * flush at a time, that of a device added and that of the one leaving too: the
 * order such a commit writes in leaves another content beside it at its gen. */
STM_TEST(sync_multi_a_roster_change_writes_its_finals_in_halves) {
    static cut_log l;
    for (int adds = 0; adds < 2; adds++) {
        stm_bdev *b[3] = {0};
        v5_open("changehalf", 3, b);
        stm_pool *p = NULL;
        stm_alloc *a = NULL, *a2 = NULL;
        stm_sync *s = v5_sync(adds ? 2 : 3, b, &p, &a);            /* 1 */
        if (adds) {
            uint64_t du[2] = { 3, DEV_UUID_HI };
            STM_ASSERT_OK(stm_alloc_create(b[2], POOL_UUID, du,
                                           TEST_BOOTSTRAP_BYTES, &a2));
            STM_ASSERT_OK(stm_alloc_set_device_id(a2, 2));
            stm_pool_device ad = {
                .uuid = { 3, DEV_UUID_HI }, .size_bytes = TEST_DEVICE_BYTES,
                .role = STM_DEV_ROLE_DATA, .class_ = STM_DEV_CLASS_SSD,
                .state = STM_DEV_STATE_ONLINE, .bdev = b[2],
            };
            STM_ASSERT_OK(stm_pool_add_device(p, &ad));
            STM_ASSERT_OK(stm_sync_attach_alloc(s, 2, a2));
        } else {
            STM_ASSERT_OK(stm_sync_remove_device(s, 1, 1));
        }
        memset(&l, 0, sizeof l);
        cut_dev d[CUT_DEVS];
        stm_bdev_io_observer o[CUT_DEVS];
        cut_log_begin(&l, b, 3, d, o);
        STM_ASSERT_OK(stm_sync_commit(s));
        cut_log_end(&l);
        for (size_t i = 0; i < 3; i++) {
            uint64_t r[STM_UB_COPIES], lo = UINT64_MAX;
            STM_ASSERT(cut_rounds(&l, i, 3, r));
            for (uint32_t li = 0; li < STM_UB_COPIES; li++)
                if (r[li] < lo) lo = r[li];
            STM_ASSERT_EQ(cut_in_round(r, lo), 2u);
            STM_ASSERT_EQ(cut_in_round(r, lo + 1u), 2u);
        }
        cut_log_free(&l);
        drop_sync(&s);
        drop_alloc(&a);
        drop_alloc(&a2);
        drop_pool(&p);
        v5_close(3, b);
    }
}

STM_TEST_MAIN("sync_multi")
