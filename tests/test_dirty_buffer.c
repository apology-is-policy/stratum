/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_dirty_buffer — unit tests for the dirty buffer module
 * (SWISS-4q-flush). Verifies the C impl matches specs/writeback.tla.
 *
 * Coverage:
 *   - lifecycle (create / destroy)
 *   - insert + lookup roundtrip (single range)
 *   - lookup boundary: partial coverage stops at first gap
 *   - lookup against missing inode returns covered=0
 *   - overlap-replace: writeback.tla::BufferedWrite last-writer-wins,
 *     and what sticks out of the new write stays
 *   - writes that go on from one another grow one range
 *   - every byte, count and charge against a flat file, over thousands of
 *     writes, reads, drains and refusals drawn at random
 *     (an allocation that fails: test_dirty_buffer_nomem.c)
 *   - per-inode cap (BufferBoundedSize)
 *   - global cap
 *   - per-call cap rejection
 *   - drain_ino success path clears buffer
 *   - drain_ino on callback failure leaves buffer intact (writeback.tla
 *     "Flush all-or-nothing per call")
 *   - drain_all walks every inode
 *   - drop_ino removes without invoking the callback (unlink/truncate)
 *   - cross-inode isolation
 *   - arg validation
 */
#include "tharness.h"

#include <stratum/dirty_buffer.h>
#include <stratum/dirty_buffer_testing.h>
#include <stratum/types.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define INO_CAP_8MIB    (8u * 1024u * 1024u)
#define GLOBAL_CAP_64M  (64u * 1024u * 1024u)

/* ─── drain callback that records ranges + can simulate failure ─── */
typedef struct {
    int       count;
    uint64_t  off[16];
    uint64_t  len[16];
    uint8_t   data[16][64];
    int       fail_at;     /* fail on (count+1) == fail_at; 0 = never */
} drain_recorder;

static stm_status drain_record_cb(void *user, uint64_t ds, uint64_t ino,
                                    uint64_t off, uint64_t len,
                                    const void *data,
                                    const stm_dirty_buffer_drain_view *view,
                                    uint64_t *out_end)
{
    (void)ds; (void)ino; (void)view; (void)out_end;
    drain_recorder *r = user;
    if (r->fail_at != 0 && (r->count + 1) == r->fail_at) {
        return STM_EIO;
    }
    if (r->count >= 16) return STM_ENOMEM;
    r->off[r->count] = off;
    r->len[r->count] = len;
    size_t copy_len = (len > 64) ? 64 : (size_t)len;
    memcpy(r->data[r->count], data, copy_len);
    r->count++;
    return STM_OK;
}

STM_TEST(dbuf_create_destroy)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    STM_ASSERT_TRUE(b != NULL);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);
    stm_dirty_buffer_destroy(b);
    stm_dirty_buffer_destroy(NULL);  /* safe */
}

STM_TEST(dbuf_create_rejects_zero_or_inverted_cap)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_EQ((int)stm_dirty_buffer_create(0, 1, &b), (int)STM_EINVAL);
    STM_ASSERT_EQ((int)stm_dirty_buffer_create(1, 0, &b), (int)STM_EINVAL);
    STM_ASSERT_EQ((int)stm_dirty_buffer_create(2, 1, &b), (int)STM_EINVAL);
}

STM_TEST(dbuf_insert_lookup_roundtrip)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t payload[16];
    for (int i = 0; i < 16; i++) payload[i] = (uint8_t)i;
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 42, 100, 16, payload));
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 42).bytes, (size_t)16);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)16);
    STM_ASSERT_TRUE(stm_dirty_buffer_has_ino(b, 1, 42));

    uint8_t out[16] = {0};
    size_t covered = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 42, 100, 16, out, &covered));
    STM_ASSERT_EQ(covered, (size_t)16);
    STM_ASSERT_EQ(memcmp(out, payload, 16), 0);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_lookup_missing_inode_returns_zero_covered)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t out[16];
    size_t covered = 99;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 99, 99, 0, 16, out, &covered));
    STM_ASSERT_EQ(covered, (size_t)0);
    STM_ASSERT_FALSE(stm_dirty_buffer_has_ino(b, 99, 99));

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_lookup_stops_at_first_gap)
{
    /* Insert at [0, 10). Lookup [0, 20) covers 10 — gap from 10 onward.
     * The remaining 10 bytes are NOT in the buffer; caller falls through
     * to the extent layer. */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t payload[10] = {1,2,3,4,5,6,7,8,9,10};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 10, payload));

    uint8_t out[20] = {0};
    size_t covered = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 0, 20, out, &covered));
    STM_ASSERT_EQ(covered, (size_t)10);
    STM_ASSERT_EQ(memcmp(out, payload, 10), 0);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_overlap_split_salvages_head)
{
    /* Split-salvage semantics (the Thylacine #342 fix,
     * writeback.tla::BufferedWrite): a partial overlap supersedes only
     * the covered bytes; the overlapped range's sticking-out head is
     * preserved as a remnant. The pre-fix impl whole-dropped the range
     * (this test's ancestor ASSERTED that loss -- [0,50) as a gap).
     *
     * Test: insert [0, 100) of 1s, then [50, 120) of 2s. [0, 50) stays
     * 1s (the salvaged remnant), [50, 120) is 2s. */

    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t first[100];
    for (int i = 0; i < 100; i++) first[i] = (uint8_t)1;
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 100, first));

    uint8_t second[70];
    for (int i = 0; i < 70; i++) second[i] = (uint8_t)2;
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 50, 70, second));

    /* [0, 50) is the salvaged head remnant -- covered=50 with 1s. */
    uint8_t outA[50] = {0xff};
    size_t covA = 99;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 0, 50, outA, &covA));
    STM_ASSERT_EQ(covA, (size_t)50);
    STM_ASSERT_EQ(memcmp(outA, first, 50), 0);

    /* [50, 120) is the second range — covered=70 with 2s. */
    uint8_t outB[70] = {0};
    size_t covB = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 50, 70, outB, &covB));
    STM_ASSERT_EQ(covB, (size_t)70);
    STM_ASSERT_EQ(memcmp(outB, second, 70), 0);

    /* Per-inode bytes = 50 (remnant) + 70 (new). */
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 1).bytes, (size_t)120);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_overlap_split_salvages_head_and_tail)
{
    /* The #342 guest shape: a small stamp fully INSIDE a larger
     * buffered range must preserve both sides. Insert [100, 286) of
     * 1s (the 186-byte compiler flush), stamp [230, 271) of 2s (the
     * 41-byte buildid rewrite). [100,230) + [271,286) stay 1s. */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t flush[186];
    for (int i = 0; i < 186; i++) flush[i] = (uint8_t)1;
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 100, 186, flush));

    uint8_t stamp[41];
    for (int i = 0; i < 41; i++) stamp[i] = (uint8_t)2;
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 230, 41, stamp));

    uint8_t out[186] = {0};
    size_t cov = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 100, 186, out, &cov));
    STM_ASSERT_EQ(cov, (size_t)186);
    for (int i = 0; i < 130; i++) STM_ASSERT_EQ(out[i], (uint8_t)1);
    for (int i = 130; i < 171; i++) STM_ASSERT_EQ(out[i], (uint8_t)2);
    for (int i = 171; i < 186; i++) STM_ASSERT_EQ(out[i], (uint8_t)1);
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 1).bytes, (size_t)186);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_overlap_multi_range_remnants)
{
    /* A write spanning several buffered ranges: only the FIRST can
     * leave a head remnant and only the LAST a tail remnant; interior
     * ranges are fully superseded. Ranges [0,40) 1s, [40,80) 2s,
     * [80,120) 3s; write [20,100) of 9s. Expect [0,20)=1, [20,100)=9,
     * [100,120)=3. */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t v1[40], v2[40], v3[40], w[80];
    memset(v1, 1, sizeof v1); memset(v2, 2, sizeof v2);
    memset(v3, 3, sizeof v3); memset(w, 9, sizeof w);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1,  0, 40, v1));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 40, 40, v2));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 80, 40, v3));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 20, 80, w));

    uint8_t out[120] = {0};
    size_t cov = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 0, 120, out, &cov));
    STM_ASSERT_EQ(cov, (size_t)120);
    for (int i = 0;   i < 20;  i++) STM_ASSERT_EQ(out[i], (uint8_t)1);
    for (int i = 20;  i < 100; i++) STM_ASSERT_EQ(out[i], (uint8_t)9);
    for (int i = 100; i < 120; i++) STM_ASSERT_EQ(out[i], (uint8_t)3);
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 1).bytes, (size_t)120);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_per_inode_cap_enforced)
{
    /* Per-inode cap = 100, two non-overlapping 60-byte writes → 2nd ENOSPC. */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(100, 200, &b));

    uint8_t pad[60] = {0};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 60, pad));
    stm_status rc = stm_dirty_buffer_insert(b, 1, 1, 100, 60, pad);
    STM_ASSERT_EQ((int)rc, (int)STM_ENOSPC);
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 1).bytes, (size_t)60);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_global_cap_enforced)
{
    /* Global cap = 150; per-inode = 100. Two inodes at 60+60=120 ok;
     * third inode's 60-byte write must ENOSPC. */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(100, 150, &b));

    uint8_t pad[60] = {0};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 60, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, 0, 60, pad));
    stm_status rc = stm_dirty_buffer_insert(b, 1, 3, 0, 60, pad);
    STM_ASSERT_EQ((int)rc, (int)STM_ENOSPC);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)120);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_single_insert_larger_than_cap_returns_enospc)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(100, 200, &b));

    uint8_t pad[200] = {0};
    stm_status rc = stm_dirty_buffer_insert(b, 1, 1, 0, 200, pad);
    STM_ASSERT_EQ((int)rc, (int)STM_ENOSPC);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_drain_ino_full_drain_clears_buffer)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t pad[10] = {1};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 0, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 20, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 40, 10, pad));

    drain_recorder rec = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_ino(b, 1, 5, drain_record_cb, &rec));
    STM_ASSERT_EQ(rec.count, 3);
    /* Sorted by off: 0, 20, 40 */
    STM_ASSERT_EQ((unsigned long long)rec.off[0], 0ull);
    STM_ASSERT_EQ((unsigned long long)rec.off[1], 20ull);
    STM_ASSERT_EQ((unsigned long long)rec.off[2], 40ull);

    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 5).bytes, (size_t)0);
    STM_ASSERT_FALSE(stm_dirty_buffer_has_ino(b, 1, 5));
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_drain_ino_pops_succeeded_keeps_failed)
{
    /* SWISS-4q-flush bug-fix (post-c60b9e9): on callback failure
     * mid-drain, the SUCCEEDED ranges are popped from the buffer
     * (they're now on disk as extents) but the FAILED + UN-TRIED
     * ranges remain. Without this, the next drain attempt would
     * re-emit the succeeded ranges → duplicate extents → space
     * amplification (the user-reported "small file cycled to fill
     * the volume" symptom). */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t pad[10] = {1};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5,  0, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 20, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 40, 10, pad));

    drain_recorder rec = {0};
    rec.fail_at = 2;   /* 2nd callback returns STM_EIO */
    stm_status rc = stm_dirty_buffer_drain_ino(b, 1, 5,
                                                  drain_record_cb, &rec);
    STM_ASSERT_EQ((int)rc, (int)STM_EIO);
    STM_ASSERT_EQ(rec.count, 1);   /* 1st callback recorded; 2nd failed */

    /* Buffer keeps only the FAILED + UN-TRIED ranges: 2nd [20, 30)
     * and 3rd [40, 50). The 1st [0, 10) was POPPED. */
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 5).bytes, (size_t)20);
    STM_ASSERT_TRUE(stm_dirty_buffer_has_ino(b, 1, 5));

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_drain_retry_does_not_double_emit)
{
    /* Regression for the user-reported "small file cycled to 2.8 GB"
     * symptom. Insert N ranges. First drain succeeds on K, fails on
     * K+1. Retry drain. Total cb invocations across both attempts
     * should be N (or N+1 if K+1 fails again then succeeds on retry),
     * NOT 2*K. Pre-fix this test would observe K + N invocations
     * (the K succeeded ranges get re-emitted on retry → 2K + (N-K)). */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t pad[10] = {1};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5,  0, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 20, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 40, 10, pad));

    /* First drain: callback fails on 2nd call. 1st pops, 2nd stays. */
    drain_recorder rec1 = {0};
    rec1.fail_at = 2;
    STM_ASSERT_EQ((int)stm_dirty_buffer_drain_ino(b, 1, 5,
                                                     drain_record_cb, &rec1),
                    (int)STM_EIO);
    STM_ASSERT_EQ(rec1.count, 1);
    STM_ASSERT_EQ((unsigned long long)rec1.off[0], 0ull);

    /* Retry with success-always callback. Should emit ONLY the
     * remaining 2 ranges [20, 30) and [40, 50). The 1st range
     * [0, 10) was already popped → MUST NOT be re-emitted. */
    drain_recorder rec2 = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_ino(b, 1, 5,
                                                drain_record_cb, &rec2));
    STM_ASSERT_EQ(rec2.count, 2);
    STM_ASSERT_EQ((unsigned long long)rec2.off[0], 20ull);
    STM_ASSERT_EQ((unsigned long long)rec2.off[1], 40ull);

    /* Buffer is now empty. */
    STM_ASSERT_FALSE(stm_dirty_buffer_has_ino(b, 1, 5));
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_drain_all_walks_multiple_inodes)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t pad[10] = {1};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0,  10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, 0,  10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 2, 1, 0,  10, pad));

    drain_recorder rec = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, drain_record_cb, &rec));
    STM_ASSERT_EQ(rec.count, 3);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);

    stm_dirty_buffer_destroy(b);
}

typedef struct {
    unsigned calls, fail_at;    /* the call that fails; 0 = none */
    bool     ends;              /* and says that every other would */
} end_recorder;

static stm_status drain_end_cb(void *user, uint64_t ds, uint64_t ino, uint64_t off,
                               uint64_t len, const void *data,
                               const stm_dirty_buffer_drain_view *view,
                               uint64_t *out_end)
{
    (void)ds; (void)ino; (void)off; (void)len; (void)data; (void)out_end;
    end_recorder *r = user;
    if (++r->calls != r->fail_at) return STM_OK;
    if (r->ends) stm_dirty_buffer_view_end_pass(view);
    return STM_EIO;
}

/* One inode's failure is its own: the others are drained. Said to be everybody's, it
 * ends the drain, of all as of a dataset; what was not tried stays, and the next drain
 * takes it. */
STM_TEST(dbuf_a_failure_of_everybodys_ends_the_drain)
{
    enum { INOS = 1024, AT = 3 };       /* several in each bucket */
    for (unsigned k = 0; k < 4u; k++) {
        const bool one = (k & 1u) != 0u, ends = (k & 2u) != 0u;
        stm_dirty_buffer *b = NULL;
        STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
        uint8_t pad[10] = {1};
        for (uint64_t i = 1; i <= (uint64_t)INOS; i++)
            STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, i, 0, 10, pad));
        end_recorder rec = { .fail_at = AT, .ends = ends };
        STM_ASSERT_ERR(one ? stm_dirty_buffer_drain_dataset(b, 1, drain_end_cb, &rec)
                           : stm_dirty_buffer_drain_all(b, drain_end_cb, &rec),
                       STM_EIO);
        const unsigned kept = ends ? (unsigned)INOS - (unsigned)AT + 1u : 1u;
        STM_ASSERT_EQ(rec.calls, ends ? (unsigned)AT : (unsigned)INOS);
        STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)kept * 10u);
        rec = (end_recorder){ 0 };
        STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, drain_end_cb, &rec));
        STM_ASSERT_EQ(rec.calls, kept);
        STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);
        stm_dirty_buffer_destroy(b);
    }
}

/* A drain's write counts in the inode's mark whether it fails or not: a failed one
 * leaves the buffered bytes as they were. */
STM_TEST(dbuf_the_mark_tells_of_a_failed_drain_write)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    uint8_t pad[10] = {1}, out[10];
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0,  10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 20, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, 0,  10, pad));
    const stm_dirty_buffer_mark was = stm_dirty_buffer_inode_mark(b, 1, 1);
    const stm_dirty_buffer_mark other = stm_dirty_buffer_inode_mark(b, 1, 2);
    STM_ASSERT_EQ(was.bytes, (size_t)20);

    drain_recorder rec = { .fail_at = 1 };
    STM_ASSERT_ERR(stm_dirty_buffer_drain_ino(b, 1, 1, drain_record_cb, &rec),
                   STM_EIO);
    const stm_dirty_buffer_mark now = stm_dirty_buffer_overlay(b, 1, 1, 0, 10, out);
    STM_ASSERT_EQ(now.bytes, was.bytes);
    STM_ASSERT_TRUE(now.writes != was.writes);
    const stm_dirty_buffer_mark same = stm_dirty_buffer_inode_mark(b, 1, 1);
    STM_ASSERT_EQ(same.writes, now.writes);
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 2).writes, other.writes);

    rec.fail_at = 0;
    STM_ASSERT_OK(stm_dirty_buffer_drain_ino(b, 1, 1, drain_record_cb, &rec));
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 1).bytes, (size_t)0);
    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_drop_ino_removes_without_callback)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t pad[10] = {1};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 0, 10, pad));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 5, 20, 10, pad));

    stm_dirty_buffer_drop_ino(b, 1, 5);
    STM_ASSERT_FALSE(stm_dirty_buffer_has_ino(b, 1, 5));
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(b, 1, 5).bytes, (size_t)0);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);

    /* Drop on missing inode is a no-op. */
    stm_dirty_buffer_drop_ino(b, 99, 99);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_two_inodes_isolated)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t aa[8] = {1,1,1,1,1,1,1,1};
    uint8_t bb[8] = {2,2,2,2,2,2,2,2};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 8, aa));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, 0, 8, bb));

    uint8_t out[8] = {0};
    size_t cov = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 0, 8, out, &cov));
    STM_ASSERT_EQ(cov, (size_t)8);
    STM_ASSERT_EQ((int)out[0], 1);
    memset(out, 0, sizeof out);
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 2, 0, 8, out, &cov));
    STM_ASSERT_EQ(cov, (size_t)8);
    STM_ASSERT_EQ((int)out[0], 2);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_overlay_multiple_ranges)
{
    /* Read-overlay pattern: caller pre-fills out_buf with extent data,
     * then calls overlay to apply buffered writes on top. */
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    /* Two non-overlapping buffered ranges: [0, 5) and [10, 15). */
    uint8_t a[5] = {0xa1, 0xa2, 0xa3, 0xa4, 0xa5};
    uint8_t b2[5] = {0xb1, 0xb2, 0xb3, 0xb4, 0xb5};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 5, a));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 10, 5, b2));

    /* Pre-fill out_buf with placeholder "extent" data 0xff. */
    uint8_t out[20];
    memset(out, 0xff, sizeof out);

    /* Overlay req [0, 20). Expected:
     *   [0, 5)   = 0xa1..0xa5  (overlaid from buffer)
     *   [5, 10)  = 0xff x 5    (gap, unchanged)
     *   [10, 15) = 0xb1..0xb5  (overlaid)
     *   [15, 20) = 0xff x 5    (after end, unchanged) */
    stm_dirty_buffer_overlay(b, 1, 1, 0, 20, out);

    STM_ASSERT_EQ((int)out[0], 0xa1);
    STM_ASSERT_EQ((int)out[4], 0xa5);
    STM_ASSERT_EQ((int)out[5], 0xff);
    STM_ASSERT_EQ((int)out[9], 0xff);
    STM_ASSERT_EQ((int)out[10], 0xb1);
    STM_ASSERT_EQ((int)out[14], 0xb5);
    STM_ASSERT_EQ((int)out[15], 0xff);

    /* Partial-range overlay [3, 13): should overlay [3, 5) and [10, 13). */
    memset(out, 0xee, sizeof out);
    stm_dirty_buffer_overlay(b, 1, 1, 3, 10, out);
    STM_ASSERT_EQ((int)out[0], 0xa4);  /* offset 3 in src → 0xa4 */
    STM_ASSERT_EQ((int)out[1], 0xa5);
    STM_ASSERT_EQ((int)out[2], 0xee);  /* gap */
    STM_ASSERT_EQ((int)out[6], 0xee);
    STM_ASSERT_EQ((int)out[7], 0xb1);  /* offset 10 in src → 0xb1 */
    STM_ASSERT_EQ((int)out[9], 0xb3);

    /* Missing-inode overlay: no-op. */
    memset(out, 0x42, sizeof out);
    stm_dirty_buffer_overlay(b, 99, 99, 0, 20, out);
    STM_ASSERT_EQ((int)out[0], 0x42);
    STM_ASSERT_EQ((int)out[19], 0x42);

    stm_dirty_buffer_destroy(b);
}

STM_TEST(dbuf_arg_validation)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    uint8_t pad[4] = {0};
    STM_ASSERT_EQ((int)stm_dirty_buffer_insert(b, 1, 1, 0, 0, pad),
                    (int)STM_EINVAL);
    STM_ASSERT_EQ((int)stm_dirty_buffer_insert(b, 1, 1, 0, 4, NULL),
                    (int)STM_EINVAL);
    STM_ASSERT_EQ((int)stm_dirty_buffer_insert(b, 1, 1,
                                                  UINT64_MAX - 1, 4, pad),
                    (int)STM_EINVAL);

    size_t cov;
    uint8_t outb[4];
    STM_ASSERT_EQ((int)stm_dirty_buffer_lookup(b, 1, 1, 0, 4, NULL, &cov),
                    (int)STM_EINVAL);
    STM_ASSERT_EQ((int)stm_dirty_buffer_lookup(b, 1, 1, 0, 4, outb, NULL),
                    (int)STM_EINVAL);

    stm_dirty_buffer_destroy(b);
}

/* #40 A-F2: the admission counts BLOCK footprint, not logical bytes. N 1-byte
 * writes to distinct blocks are ~N bytes but N blocks -- the gap the old
 * logical-byte check missed (tiny bytes, many blocks -> pool overrun).
 * CHASE C-2 overhead hardening: each stored range additionally charges 1
 * reserve block per started RECORDSIZE piece (the drained extent's AEAD
 * tag + record-header rounding -- sync.c total_bytes = len + tag_len), so
 * a small range costs blocks_spanned + 1. */
STM_TEST(dbuf_footprint_counts_blocks_not_bytes)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    enum { BLK = 4096u, N = 5 };   /* BLK == STM_UB_SIZE */
    uint8_t one = 0x5a;
    for (uint64_t i = 0; i < N; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, i * BLK, 1, &one));
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)N);               /* N bytes */
    /* N ranges x (1 block + 1 overhead). */
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(2 * N));

    /* A write straddling a block boundary counts 2 blocks (+1 overhead). */
    uint8_t two[8] = {0};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, BLK - 2u, 4, two)); /* [4094,4098): blocks 0+1 */
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(2 * N + 3));

    stm_dirty_buffer_destroy(b);
}

/* #40 A-F3: insert_bounded admits up to the footprint bound, then refuses --
 * atomically with the insert (under buf->mu), so a stale free snapshot cannot
 * let it over-admit. An overwrite (footprint delta 0) still fits at the bound. */
STM_TEST(dbuf_insert_bounded_refuses_over_footprint)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    /* C-2 overhead hardening: a 1-byte range costs 2 (1 block + 1 reserve
     * overhead), so bound 3 ranges at MAXF = 6. */
    enum { BLK = 4096u, NR = 3, MAXF = 6 };
    uint8_t one = 0x11;
    for (uint64_t i = 0; i < NR; i++)   /* 3 ranges: footprint 2,4,6 -- all fit */
        STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 1, i * BLK, 1, &one, 0, MAXF));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)MAXF);

    /* A 4th distinct block would make footprint 8 > MAXF -> refused, no mutation. */
    stm_status rc = stm_dirty_buffer_insert_bounded(b, 1, 1,
                                                    (uint64_t)NR * BLK, 1, &one, 0,
                                                    MAXF);
    STM_ASSERT_EQ((int)rc, (int)STM_ENOSPC);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)MAXF);

    /* Overwriting an already-resident block (delta 0) is admitted at the bound. */
    uint8_t z = 0x22;
    STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 1, 0, 1, &z, 0, MAXF));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)MAXF);

    stm_dirty_buffer_destroy(b);
}

/* #40: the footprint counter is consistent -- inserts, an overwrite, a second
 * inode, and a full drain leave it at 0 (a missed maintenance site would
 * leave residue). */
STM_TEST(dbuf_footprint_zero_after_full_drain)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    enum { BLK = 4096u };
    uint8_t pad[64] = {0};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 10, pad));        /* block 0 */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, BLK, 10, pad));      /* block 1 */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 5, 20, pad));        /* overwrites into block 0 */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 2, 9, 3u * BLK, 8, pad));  /* 2nd inode, block 3 */
    STM_ASSERT_TRUE(stm_dirty_buffer_total_footprint_blocks(b) > 0);

    drain_recorder rec = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, drain_record_cb, &rec));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)0);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);

    stm_dirty_buffer_destroy(b);
}

/* A range's cover charge stays with it: the remnants an overlapping
 * insert leaves share the cover's charge, admission counts it once, and a
 * drain gives back exactly what was charged. */
STM_TEST(dbuf_a_ranges_cover_charge_stays_with_it)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    enum { BLK = 4096u };
    static uint8_t pad[3u * BLK];
    /* 3 blocks + 1 piece + 10 extra. */
    STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 1, 0, 3u * BLK, pad,
                                                  10, UINT64_MAX));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)14);
    /* A byte at BLK splits it: head [0, BLK) and tail [BLK + 1, 3 BLK) a
     * record each inside the cover (13), the byte 1 + its own cover of
     * 1 + 10; admitted at exactly that, since the range it splits gives
     * back its record and its cover stays. */
    STM_ASSERT_EQ((int)stm_dirty_buffer_insert_bounded(b, 1, 1, BLK, 1, pad,
                                                       10, 26),
                  (int)STM_ENOSPC);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)14);
    STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 1, BLK, 1, pad,
                                                  10, 27));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)27);
    /* A second run of the same inode: 1 + a cover of 1 + 3. */
    STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 1, 64u * BLK, 1, pad,
                                                  3, UINT64_MAX));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)32);
    /* Another inode's byte costs 2 + its extra: 5 does not fit in 38. */
    STM_ASSERT_EQ((int)stm_dirty_buffer_insert_bounded(b, 1, 2, 0, 1, pad,
                                                       5, 38),
                  (int)STM_ENOSPC);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)32);
    STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 2, 0, 1, pad, 4, 38));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)38);
    STM_ASSERT_EQ((int)stm_dirty_buffer_insert_bounded(
                      b, 1, 3, 0, 1, pad, (uint64_t)UINT32_MAX + 1u,
                      UINT64_MAX),
                  (int)STM_EINVAL);
    /* A drain that stops after the first run gives back just its charge. */
    drain_recorder rec = { .fail_at = 2 };
    STM_ASSERT_ERR(stm_dirty_buffer_drain_ino(b, 1, 1, drain_record_cb, &rec),
                   STM_EIO);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)11);
    drain_recorder all = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, drain_record_cb, &all));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)0);
    stm_dirty_buffer_destroy(b);
}

/* What the admit answers: the cover and the extra beyond the range. */
typedef struct {
    uint64_t extra, lo, hi;
} cover_answer;

static stm_status answer_cover(void *user, uint64_t ds, uint64_t ino,
                               uint64_t off, uint64_t len, uint64_t *extra,
                               uint64_t *lo, uint64_t *hi)
{
    (void)ds; (void)ino; (void)off; (void)len;
    const cover_answer *a = user;
    *extra = a->extra;
    *lo = a->lo;
    *hi = a->hi;
    return STM_OK;
}

/* Ranges inside one cover share its charge; a range whose cover reaches
 * past it charges its own; the shared charge stays until the last range
 * inside the cover goes. */
STM_TEST(dbuf_ranges_inside_one_cover_share_its_charge)
{
    enum { BLK = 4096u };
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    static uint8_t pad[3u * BLK];
    /* 64 blocks: 63 beyond a 1-block range and 2 for its record. */
    cover_answer in = { 63u + 2u, 0u, 64u * BLK };
    /* Its cover 66, and a record. */
    STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(b, 1, 1, 100, 200, pad,
                                                   answer_cover, &in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)67);
    /* Inside it: a record. */
    STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(b, 1, 1, 2u * BLK + 100,
                                                   200, pad, answer_cover,
                                                   &in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)68);
    /* A cover that overlaps it, but reaches past it: 97 + 1, and a record. */
    cover_answer past = { 95u + 2u, 32u * BLK, 128u * BLK };
    STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(b, 1, 1, 100u * BLK + 100,
                                                   200, pad, answer_cover,
                                                   &past));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)167);
    /* The first range rewritten with no cover (2): the cover stays for the
     * second. */
    cover_answer none = { 0u, 0u, 0u };
    STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(b, 1, 1, 100, 200, pad,
                                                   answer_cover, &none));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)168);
    /* One range over both, inside the cover: it gives back 2 and 1 and
     * charges 1. */
    STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(b, 1, 1, 100,
                                                   2u * BLK + 200, pad,
                                                   answer_cover, &in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)166);
    drain_recorder rec = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, drain_record_cb, &rec));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)0);
    stm_dirty_buffer_destroy(b);
}

/* A drain callback whose write takes in more than its run reports where
 * it ended: the buffer drops every byte below that, trims a range that
 * crosses it (keeping its charge), and the next run starts there. */
typedef struct {
    int       calls;
    uint64_t  off[4];
    uint64_t  len[4];
    uint8_t   span[4][4096];
    int       fail_at;     /* fail on (calls+1) == fail_at; 0 = never */
} cover_recorder;

static stm_status drain_cover_cb(void *user, uint64_t ds, uint64_t ino,
                                 uint64_t off, uint64_t len,
                                 const void *data,
                                 const stm_dirty_buffer_drain_view *view,
                                 uint64_t *out_end)
{
    (void)ds; (void)ino; (void)data;
    cover_recorder *r = user;
    if (r->fail_at != 0 && (r->calls + 1) == r->fail_at) return STM_EIO;
    if (r->calls >= 4) return STM_ENOMEM;
    uint64_t lo = off & ~(uint64_t)4095u;
    memset(r->span[r->calls], 0, 4096);
    stm_dirty_buffer_view_overlay(view, lo, 4096u, r->span[r->calls]);
    r->off[r->calls] = off;
    r->len[r->calls] = len;
    r->calls++;
    *out_end = (off + len + 4095u) & ~(uint64_t)4095u;
    return STM_OK;
}

/* A pool for the reservation hooks: it holds what it is asked to, up to a
 * limit, and counts releases. */
typedef struct {
    uint64_t held, limit;
    unsigned releases;
    bool underflow;
} dbuf_pool;

static stm_status dbuf_pool_reserve(void *user, uint64_t blocks)
{
    dbuf_pool *p = user;
    if (p->held + blocks > p->limit) return STM_ENOSPC;
    p->held += blocks;
    return STM_OK;
}

static void dbuf_pool_release(void *user, uint64_t blocks)
{
    dbuf_pool *p = user;
    if (blocks > p->held) p->underflow = true;
    p->held -= blocks > p->held ? p->held : blocks;
    p->releases++;
}

static stm_status dbuf_pool_drain_ok(void *user, uint64_t ds, uint64_t ino,
                                     uint64_t off, uint64_t len,
                                     const void *data,
                                     const stm_dirty_buffer_drain_view *view,
                                     uint64_t *out_end)
{
    (void)user; (void)ds; (void)ino; (void)off; (void)len; (void)data;
    (void)view; (void)out_end;
    return STM_OK;
}

static stm_status dbuf_pool_drain_fail(void *user, uint64_t ds, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       const void *data,
                                       const stm_dirty_buffer_drain_view *view,
                                       uint64_t *out_end)
{
    (void)user; (void)ds; (void)ino; (void)off; (void)len; (void)data;
    (void)view; (void)out_end;
    return STM_EIO;
}

/* The pool holds exactly the buffer's footprint through inserts, a
 * superseding insert, a refused insert, a failed and a good drain and a
 * drop; destroy gives nothing back (the pool goes first). */
STM_TEST(dbuf_the_pool_holds_what_the_buffer_charges) {
    stm_dirty_buffer *buf = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(1u << 20, 4u << 20, &buf));
    dbuf_pool p = { .limit = 64u };
    stm_dirty_buffer_set_reservation(buf, dbuf_pool_reserve,
                                     dbuf_pool_release, &p);
    static uint8_t b[16384];
    memset(b, 0x5C, sizeof b);
    for (uint64_t k = 0; k < 3u; k++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(buf, 1, 7, k * 4096u, 100u, b));
    STM_ASSERT_OK(stm_dirty_buffer_insert(buf, 1, 9, 0, 12288u, b));
    STM_ASSERT_EQ(p.held, stm_dirty_buffer_total_footprint_blocks(buf));
    STM_ASSERT_TRUE(p.held > 0u);
    /* one write over ino 7's three ranges, charged fewer blocks than they
     * were: the difference goes back */
    uint64_t before = p.held;
    STM_ASSERT_OK(stm_dirty_buffer_insert(buf, 1, 7, 0, 8292u, b));
    STM_ASSERT_EQ(p.held, stm_dirty_buffer_total_footprint_blocks(buf));
    STM_ASSERT_TRUE(p.held < before);
    /* refused: nothing changes */
    uint64_t held = p.held;
    size_t bytes7 = stm_dirty_buffer_inode_mark(buf, 1, 7).bytes;
    p.limit = held;
    STM_ASSERT_ERR(stm_dirty_buffer_insert(buf, 1, 7, 65536u, 4096u, b),
                   STM_ENOSPC);
    STM_ASSERT_EQ(p.held, held);
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(buf, 1, 7).bytes, bytes7);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(buf), held);
    p.limit = 64u;
    /* a failed drain keeps the ranges and their hold, and still settles */
    unsigned rel = p.releases;
    STM_ASSERT_ERR(stm_dirty_buffer_drain_ino(buf, 1, 7, dbuf_pool_drain_fail,
                                              NULL), STM_EIO);
    STM_ASSERT_EQ(p.held, held);
    STM_ASSERT_TRUE(p.releases > rel);
    STM_ASSERT_OK(stm_dirty_buffer_drain_ino(buf, 1, 7, dbuf_pool_drain_ok,
                                             NULL));
    STM_ASSERT_EQ(stm_dirty_buffer_inode_mark(buf, 1, 7).bytes, (size_t)0);
    STM_ASSERT_EQ(p.held, stm_dirty_buffer_total_footprint_blocks(buf));
    stm_dirty_buffer_drop_ino(buf, 1, 9);
    STM_ASSERT_EQ(p.held, (uint64_t)0);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(buf), (uint64_t)0);
    STM_ASSERT_OK(stm_dirty_buffer_insert(buf, 1, 11, 0, 4096u, b));
    held = p.held;
    rel = p.releases;
    stm_dirty_buffer_destroy(buf);
    STM_ASSERT_EQ(p.held, held);
    STM_ASSERT_EQ(p.releases, rel);
    STM_ASSERT_TRUE(!p.underflow);
}

STM_TEST(dbuf_a_drain_drops_what_its_write_took)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    static uint8_t pa[100], pb[100], pc[200], pd[100];
    memset(pa, 0xA1, sizeof pa);
    memset(pb, 0xB2, sizeof pb);
    for (size_t i = 0; i < sizeof pc; i++) pc[i] = (uint8_t)(i + 1u);
    memset(pd, 0xD4, sizeof pd);
    /* Charges: a block and a piece each, two blocks for c. */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 100, 100, pa));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 300, 100, pb));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 4000, 200, pc));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 9000, 100, pd));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)9);

    /* The first run's write takes block 0: a, b and c's head. */
    cover_recorder one = { .fail_at = 2 };
    STM_ASSERT_ERR(stm_dirty_buffer_drain_ino(b, 1, 1, drain_cover_cb, &one),
                   STM_EIO);
    STM_ASSERT_EQ(one.calls, 1);
    STM_ASSERT_EQ(one.off[0], (uint64_t)100);
    STM_ASSERT_EQ(one.span[0][100], 0xA1);
    STM_ASSERT_EQ(one.span[0][399], 0xB2);
    STM_ASSERT_EQ(one.span[0][4000], 1);
    STM_ASSERT_EQ(one.span[0][4095], 96);
    STM_ASSERT_EQ(one.span[0][250], 0x00);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)(104 + 100));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)5);

    /* c's tail is the next run, from the block boundary. */
    cover_recorder all = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, drain_cover_cb, &all));
    STM_ASSERT_EQ(all.calls, 2);
    STM_ASSERT_EQ(all.off[0], (uint64_t)4096);
    STM_ASSERT_EQ(all.len[0], (uint64_t)104);
    /* the trimmed range's data moved with its offset */
    STM_ASSERT_EQ(all.span[0][0], 97);
    STM_ASSERT_EQ(all.span[0][103], 200);
    STM_ASSERT_EQ(all.span[0][104], 0x00);
    STM_ASSERT_EQ(all.off[1], (uint64_t)9000);
    STM_ASSERT_EQ(all.span[1][9000 - 8192], 0xD4);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)0);
    stm_dirty_buffer_destroy(b);
}

/* T4-A-2: a drained range's data buffer is REUSED by a subsequent
 * big insert (the shelf: resident, TLB-warm pages instead of a fresh
 * demand-zero-faulting malloc), and the reused buffer serves the NEW
 * bytes exactly -- no stale-byte leak from the prior occupant. Fails
 * without the shelf: hits stays 0. */
STM_TEST(dbuf_shelf_reuses_drained_buffers)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));

    enum { BIG = 64u * 1024u };
    uint8_t *w1 = malloc(BIG), *w2 = malloc(BIG), *out = malloc(BIG);
    STM_ASSERT_TRUE(w1 && w2 && out);
    memset(w1, 0xA5, BIG);
    memset(w2, 0x3C, BIG);

    /* Insert a shelf-eligible range (>= DBUF_SHELF_MIN), drain it
     * (free_range shelves the buffer), then insert again at the same
     * size class: the second alloc must come from the shelf. */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 7, 0, BIG, w1));
    drain_recorder rec = {0};
    STM_ASSERT_OK(stm_dirty_buffer_drain_ino(b, 1, 7, drain_record_cb, &rec));

    uint64_t h0 = 0, m0 = 0;
    stm_dirty_buffer_shelf_stats(b, &h0, &m0);

    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 7, 0, BIG, w2));
    uint64_t h1 = 0, m1 = 0;
    stm_dirty_buffer_shelf_stats(b, &h1, &m1);
    STM_ASSERT_TRUE(h1 > h0);           /* the reuse actually happened */

    /* Byte-exactness on the reused buffer: only w2's bytes serve. */
    size_t covered = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 7, 0, BIG, out, &covered));
    STM_ASSERT_EQ(covered, (size_t)BIG);
    STM_ASSERT_EQ(memcmp(out, w2, BIG), 0);

    free(w1); free(w2); free(out);
    stm_dirty_buffer_destroy(b);
}

/* The charge factor scales every block a range spans, never the block per
 * record: with 2, a 1-byte write is charged 3 and a 3-block one 7; with 3,
 * a 1-byte write 4. */
STM_TEST(dbuf_the_charge_factor_scales_the_span)
{
    enum { BLK = 4096u };
    uint8_t pad[3u * BLK];
    memset(pad, 0, sizeof pad);
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    stm_dirty_buffer_set_charge_factor(b, 2u);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 1, pad));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)3);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 4u * BLK, 3u * BLK, pad));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)10);
    stm_dirty_buffer_destroy(b);
    b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    stm_dirty_buffer_set_charge_factor(b, 3u);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 1, pad));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)4);
    stm_dirty_buffer_destroy(b);
}

typedef struct {
    stm_dirty_buffer *b;
    atomic_bool       started, drained;
    bool              early;
    pthread_t         t;
} fill_beside;

static stm_status fill_drain_cb(void *user, uint64_t dataset_id, uint64_t ino,
                                uint64_t off, uint64_t len, const void *data,
                                const stm_dirty_buffer_drain_view *view,
                                uint64_t *out_end)
{
    (void)dataset_id; (void)ino; (void)off; (void)len; (void)data; (void)view; (void)out_end;
    atomic_store(&((fill_beside *)user)->drained, true);
    return STM_OK;
}

static void *fill_drainer(void *arg)
{
    fill_beside *f = arg;
    atomic_store(&f->started, true);
    (void)stm_dirty_buffer_drain_all(f->b, fill_drain_cb, f);
    return NULL;
}

/* Another thread drains while the fill runs: it gets nowhere before the bytes it
 * would take are on top of what the fill read. */
static stm_status fill_beside_a_drain(void *arg)
{
    fill_beside *f = arg;
    const struct timespec ms = { 0, 1000000L };
    if (pthread_create(&f->t, NULL, fill_drainer, f) != 0) return STM_ENOMEM;
    while (!atomic_load(&f->started)) (void)nanosleep(&ms, NULL);
    for (int i = 0; i < 200 && !atomic_load(&f->drained); i++) (void)nanosleep(&ms, NULL);
    f->early = atomic_load(&f->drained);
    return STM_OK;
}

STM_TEST(dbuf_fill_and_overlay_holds_the_drains_off)
{
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    uint8_t in[16], out[32] = {0};
    memset(in, 0xa5, sizeof in);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 42, 108, sizeof in, in));
    fill_beside f = { .b = b };
    STM_ASSERT_OK(stm_dirty_buffer_fill_and_overlay(b, 1, 42, 100, sizeof out, out,
                                                    fill_beside_a_drain, &f));
    STM_ASSERT_EQ(pthread_join(f.t, NULL), 0);
    STM_ASSERT_TRUE(!f.early);
    STM_ASSERT_TRUE(atomic_load(&f.drained));
    STM_ASSERT_EQ(memcmp(out + 8, in, sizeof in), 0);
    STM_ASSERT_EQ(out[7], 0);
    STM_ASSERT_EQ(out[24], 0);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)0);
    stm_dirty_buffer_destroy(b);
}

typedef struct {
    stm_dirty_buffer *b;
    pthread_t         t;
    bool              waited, first;
    atomic_bool       in;
} between;

/* Under the buffer's lock. */
static stm_status is_in(void *user, uint64_t ds, uint64_t ino, uint64_t off, uint64_t len,
                        uint64_t *extra, uint64_t *lo, uint64_t *hi)
{
    (void)ds; (void)ino; (void)off; (void)len;
    *extra = *lo = *hi = 0u;
    atomic_store(&((between *)user)->in, true);
    return STM_OK;
}

static void *inserts_one(void *arg)
{
    between *w = arg;
    const uint8_t x = 1;
    STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(w->b, 1, 3, 0, 1, &x, is_in, w));
    return NULL;
}

/* The first file's drain goes on until somebody waits for the buffer, and the second
 * one's begins at once behind it. */
static stm_status drains_two(void *user, uint64_t ds, uint64_t ino, uint64_t off, uint64_t len,
                             const void *data, const stm_dirty_buffer_drain_view *view,
                             uint64_t *out_end)
{
    between *w = user;
    (void)ds; (void)off; (void)data; (void)len; (void)view; (void)out_end;
    if (ino == 1u) {
        STM_ASSERT_EQ(pthread_create(&w->t, NULL, inserts_one, w), 0);
        for (int i = 0; i < 60000 && !w->waited; i++) {
            w->waited = stm_dirty_buffer_is_waited_for_for_test(w->b);
            if (!w->waited) (void)nanosleep(&(struct timespec){ .tv_nsec = 1000000 }, NULL);
        }
    } else if (ino == 2u) {
        w->first = !atomic_load(&w->in);
    }
    return STM_OK;
}

STM_TEST(dbuf_who_waits_for_a_drain_gets_in_before_the_next)
{
    /* Without the rule the second drain wins nearly always, and not always. */
    for (int i = 0; i < 20; i++) {
        between w = { 0 };
        const uint8_t x = 1;
        STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &w.b));
        STM_ASSERT_OK(stm_dirty_buffer_insert(w.b, 1, 1, 0, 1, &x));
        STM_ASSERT_OK(stm_dirty_buffer_insert(w.b, 1, 2, 0, 1, &x));
        STM_ASSERT_OK(stm_dirty_buffer_drain_ino(w.b, 1, 1, drains_two, &w));
        STM_ASSERT_OK(stm_dirty_buffer_drain_ino(w.b, 1, 2, drains_two, &w));
        STM_ASSERT_EQ(pthread_join(w.t, NULL), 0);
        STM_ASSERT_TRUE(w.waited);
        STM_ASSERT_TRUE(!w.first);
        stm_dirty_buffer_destroy(w.b);
    }
}

/* A row of calls names each of a part's inodes once, whatever leaves and comes meanwhile. */
STM_TEST(dbuf_a_part_is_named_once)
{
    enum { MANY = 50 };
    stm_dirty_buffer *b = NULL;
    uint64_t inos[MANY + 1];
    unsigned seen[MANY + 1] = { 0 }, n = 0, calls = 0;
    const uint8_t x = 1;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    for (uint64_t i = 1; n <= MANY; i++)
        if (stm_dirty_buffer_part_for_test(1, i) == stm_dirty_buffer_part_for_test(1, 1))
            inos[n++] = i;
    for (int i = 0; i < MANY; i++) STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, inos[i], 0, 1, &x));
    const uint32_t part = stm_dirty_buffer_part_for_test(1, 1);
    uint64_t before = UINT64_MAX;
    stm_dirty_buffer_ino of[7];
    size_t k;
    do {
        k = stm_dirty_buffer_inos(b, part, &before, of, 7);
        for (size_t i = 0; i < k; i++) {
            unsigned at = 0;
            while (at < MANY && inos[at] != of[i].ino) at++;
            STM_ASSERT_TRUE(at < MANY);
            seen[at]++;
            if (at % 3u == 0u) stm_dirty_buffer_drop_ino(b, 1, of[i].ino);
        }
        if (calls++ == 0u) STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, inos[MANY], 0, 1, &x));
    } while (k == 7u);
    for (int i = 0; i < MANY; i++) STM_ASSERT_EQ(seen[i], 1u);
    STM_ASSERT_EQ(stm_dirty_buffer_inos(b, part, NULL, of, 7), (size_t)0);
    stm_dirty_buffer_destroy(b);
}

typedef struct { stm_dirty_buffer *b; const uint64_t *inos; atomic_bool stop; } marker;

static void *marks_on(void *arg)
{
    marker *m = arg;
    for (unsigned i = 0; !atomic_load(&m->stop); i++)
        (void)stm_dirty_buffer_inode_mark(m->b, 1, m->inos[i % 16u]);
    return NULL;
}

/* Marks of files whose neighbours in the table come and go: what a thread sanitizer reads. */
STM_TEST(dbuf_marks_beside_changes_of_the_same_part)
{
    uint64_t inos[16];
    unsigned n = 0;
    const uint8_t x = 1;
    pthread_t t;
    marker m = { .inos = inos };
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &m.b));
    for (uint64_t i = 1; n < 16u; i++)
        if (stm_dirty_buffer_part_for_test(1, i) == stm_dirty_buffer_part_for_test(1, 1))
            inos[n++] = i;
    STM_ASSERT_EQ(pthread_create(&t, NULL, marks_on, &m), 0);
    for (unsigned i = 0; i < 20000u; i++) {
        STM_ASSERT_OK(stm_dirty_buffer_insert(m.b, 1, inos[i * 7u % 16u], 0, 1, &x));
        stm_dirty_buffer_drop_ino(m.b, 1, inos[i * 5u % 16u]);
    }
    atomic_store(&m.stop, true);
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
    stm_dirty_buffer_destroy(m.b);
}

/* A write of up to 32 KiB that goes on where a range ends grows it, up to
 * 256 KiB in whole blocks, and is charged as one longer write. */
STM_TEST(dbuf_a_write_that_goes_on_grows_its_range)
{
    enum { BLK = 4096u, KIB = 1024u };
    static uint8_t in[300u * KIB], out[300u * KIB];
    for (size_t i = 0; i < sizeof in; i++) in[i] = (uint8_t)(i * 7u + i / 251u);
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    /* 1000 lines of 6 bytes: 2 blocks and a record. */
    for (uint64_t i = 0; i < 1000u; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, i * 6u, 6, in + i * 6u));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)3);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)6000);
    size_t covered = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 0, 9000, out, &covered));
    STM_ASSERT_EQ(covered, (size_t)6000);
    STM_ASSERT_EQ(memcmp(out, in, 6000), 0);
    stm_dirty_buffer_drop_ino(b, 1, 1);
    /* 256 KiB is the most: the 65th block begins a range. */
    for (uint64_t i = 0; i < 65u; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, i * BLK, BLK, in + i * BLK));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(65 + 2));
    stm_dirty_buffer_drop_ino(b, 1, 1);
    /* So does one that starts inside a block, a block earlier. */
    for (uint64_t i = 0; i < 64u; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 100u + i * BLK, BLK, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(64 + 1 + 2 + 1));
    stm_dirty_buffer_drop_ino(b, 1, 1);
    /* 32 KiB joins, a byte more does not. */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, BLK, in));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, BLK, 32u * KIB, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(9 + 1));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 9u * BLK, 32u * KIB + 1u, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(10 + 9 + 1));
    /* Nor does a small one behind that. */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 9u * BLK + 32u * KIB + 1u, 1, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(10 + 9 + 1 + 2));
    stm_dirty_buffer_drop_ino(b, 1, 1);
    /* A range goes on growing past 32 KiB, in the room that its buffer, one
     * used before, has already. */
    uint64_t used = 0;
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 60u * KIB, in));
    stm_dirty_buffer_drop_ino(b, 1, 1);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 30u * KIB, in));
    stm_dirty_buffer_shelf_stats(b, &used, NULL);
    STM_ASSERT_EQ(used, (uint64_t)1);
    for (uint64_t i = 0; i < 5u; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, (30u + i * 6u) * KIB, 6u * KIB, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(15 + 1));
    stm_dirty_buffer_drop_ino(b, 1, 1);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)0);
    /* A buffer whose files hold less has shorter ranges. */
    stm_dirty_buffer_destroy(b);
    STM_ASSERT_OK(stm_dirty_buffer_create(4u * BLK, GLOBAL_CAP_64M, &b));
    for (uint64_t i = 0; i < 4u; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 8u * BLK + 2048u + i * 2048u, 2048, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(3 + 1));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 10u * BLK + 2048u, 4096u + 2048u, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(4 + 1));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 12u * BLK, 1, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(4 + 1 + 2));
    stm_dirty_buffer_destroy(b);
}

/* What bounds an insert bounds one that grows a range. */
STM_TEST(dbuf_a_growing_range_is_bounded)
{
    enum { BLK = 4096u };
    static uint8_t in[BLK];
    stm_dirty_buffer *b = NULL;
    /* The bytes of all files. */
    STM_ASSERT_OK(stm_dirty_buffer_create(2u * BLK, 2u * BLK, &b));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, BLK, in));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, 0, 4000, in));
    STM_ASSERT_ERR(stm_dirty_buffer_insert(b, 1, 2, 4000, 97, in), STM_ENOSPC);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)(BLK + 4000));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, 4000, 96, in));
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)(2 * BLK));
    stm_dirty_buffer_destroy(b);
    /* The blocks. */
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 1, 0, BLK, in, 0, 2));
    STM_ASSERT_ERR(stm_dirty_buffer_insert_bounded(b, 1, 1, BLK, 1, in, 0, 2), STM_ENOSPC);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)2);
    STM_ASSERT_OK(stm_dirty_buffer_insert_bounded(b, 1, 1, BLK, 1, in, 0, 3));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)3);
    stm_dirty_buffer_destroy(b);
}

/* Writes the first run and its last block whole, and nothing after it. */
static stm_status one_run_cb(void *user, uint64_t ds, uint64_t ino, uint64_t off, uint64_t len,
                             const void *data, const stm_dirty_buffer_drain_view *view,
                             uint64_t *out_end)
{
    (void)ds; (void)ino; (void)data; (void)view;
    int *runs = user;
    if ((*runs)++ > 0) return STM_EIO;
    *out_end = (off + len + 4095u) / 4096u * 4096u;
    return STM_OK;
}

/* A drain that takes the head of a range leaves it the whole charge. The
 * next write that grows it gives back what is too much. */
STM_TEST(dbuf_a_trimmed_range_that_grows_is_charged_what_it_spans)
{
    static uint8_t in[8192], out[8192];
    for (size_t i = 0; i < sizeof in; i++) in[i] = (uint8_t)(i * 7u + i / 251u);
    dbuf_pool p = { .limit = 100u };
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    stm_dirty_buffer_set_reservation(b, dbuf_pool_reserve, dbuf_pool_release, &p);
    stm_dirty_buffer_set_charge_factor(b, 2);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 100, in));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 200, 4800, in + 200));
    STM_ASSERT_EQ(p.held, (uint64_t)(2 + 1 + 4 + 1));
    int runs = 0;
    STM_ASSERT_ERR(stm_dirty_buffer_drain_ino(b, 1, 1, one_run_cb, &runs), STM_EIO);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)(5000 - 4096));
    STM_ASSERT_EQ(p.held, (uint64_t)(4 + 1));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 5000, 40, in + 5000));
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)(2 + 1));
    STM_ASSERT_EQ(p.held, (uint64_t)(2 + 1));
    size_t covered = 0;
    STM_ASSERT_OK(stm_dirty_buffer_lookup(b, 1, 1, 4096, 2000, out, &covered));
    STM_ASSERT_EQ(covered, (size_t)(5040 - 4096));
    STM_ASSERT_EQ(memcmp(out, in + 4096, covered), 0);
    stm_dirty_buffer_drop_ino(b, 1, 1);
    /* One that small writes have made longer than 32 KiB grows on after it. */
    static uint8_t more[20480];
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 0, 100, in));
    for (uint64_t i = 0; i < 2u; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 200u + i * sizeof more, sizeof more, more));
    runs = 0;
    STM_ASSERT_ERR(stm_dirty_buffer_drain_ino(b, 1, 1, one_run_cb, &runs), STM_EIO);
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), 200u + 2u * sizeof more - 4096u);
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, 200u + 2u * sizeof more, 40, in));
    STM_ASSERT_EQ(p.held, (uint64_t)(2 * 10 + 1));
    stm_dirty_buffer_destroy(b);
}

static stm_status takes_all_cb(void *user, uint64_t ds, uint64_t ino, uint64_t off, uint64_t len,
                               const void *data, const stm_dirty_buffer_drain_view *view,
                               uint64_t *out_end)
{
    (void)user; (void)ds; (void)ino; (void)off; (void)len; (void)data; (void)view; (void)out_end;
    return STM_OK;
}

/* The buffers kept for reuse are those of long writes: a file written line
 * by line does not fill their places with room that no such write fits. */
STM_TEST(dbuf_a_file_of_lines_leaves_the_shelf_to_long_writes)
{
    enum { LONG = 127u * 1024u, LINE = 512u };
    static uint8_t in[LONG];
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    for (uint64_t off = 0; off < 7u * 1024u * 1024u; off += LINE)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, off, LINE, in));
    STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, takes_all_cb, NULL));
    for (int round = 0; round < 3; round++) {
        uint64_t before = 0, after = 0;
        stm_dirty_buffer_shelf_stats(b, &before, NULL);
        for (uint64_t i = 0; i < 16u; i++)
            STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 2, i * LONG, LONG, in));
        STM_ASSERT_OK(stm_dirty_buffer_drain_all(b, takes_all_cb, NULL));
        stm_dirty_buffer_shelf_stats(b, &after, NULL);
        STM_ASSERT_EQ(after - before, (uint64_t)(round == 0 ? 0 : 16));
    }
    stm_dirty_buffer_destroy(b);
}

/* A model beside the buffer: a file of flat bytes, a plain list of what is
 * charged, and the extents under the file. A write that covers part of an
 * extent has a cover, as fs_cover_extra_blocks answers it; a drain writes
 * what it takes as new extents, as fs_drain_run does. */
#define MB_BLK     4096u
#define MB_BLOCKS  512u
#define MB_SPACE   (MB_BLOCKS * MB_BLK)
#define MB_CAP     (1024u * 1024u)
#define MB_RANGES  24000u
#define MB_STEPS   9000u

typedef struct {
    uint64_t off, end, charge;
    uint64_t lo, hi, whole;      /* its cover, and what that is charged */
    uint32_t cover;              /* 0: none */
    bool     grown;              /* a write was put behind it */
} mb_range;

typedef struct {
    stm_dirty_buffer *b;
    dbuf_pool  pool;
    uint32_t   factor;           /* blocks charged for each block */
    uint8_t    bytes[MB_SPACE];
    bool       there[MB_SPACE];
    size_t     count;
    uint32_t   ext_lo[MB_BLOCKS], ext_hi[MB_BLOCKS];   /* in blocks; equal: a hole */
    mb_range   r[MB_RANGES], old[MB_RANGES];
    size_t     n;
    uint64_t   writes, held;     /* the entry's: a drain's writes, the hold's end */
    uint64_t   needed;           /* blocks that this drain's writes took */
    uint32_t   covers;
    uint32_t   seen[MB_STEPS + 1u];
    uint32_t   stamp;
    uint64_t   x;
    const char *bad;
    unsigned   grown, split, shared, crossed, failed, landed, holds;
    unsigned   refused_pool, refused_cap;
} mb_model;

static uint64_t mb_rnd(mb_model *m, uint64_t below)
{
    m->x ^= m->x << 13; m->x ^= m->x >> 7; m->x ^= m->x << 17;
    return m->x % below;
}

static uint64_t mb_span(uint64_t off, uint64_t end)
{
    return (end - 1u) / MB_BLK - off / MB_BLK + 1u;
}

static uint64_t mb_alone(const mb_model *m, uint64_t off, uint64_t end)
{
    return m->factor * mb_span(off, end) + 1u;
}

static uint64_t mb_footprint(mb_model *m)
{
    uint64_t f = 0;
    m->stamp++;
    for (size_t i = 0; i < m->n; i++) {
        f += m->r[i].charge;
        if (m->r[i].cover && m->seen[m->r[i].cover] != m->stamp) {
            m->seen[m->r[i].cover] = m->stamp;
            f += m->r[i].whole;
        }
    }
    return f;
}

/* Extents and holes of up to 24 blocks. */
static void mb_lay(mb_model *m)
{
    for (uint32_t at = 0; at < MB_BLOCKS; ) {
        uint32_t z = at + 1u + (uint32_t)mb_rnd(m, 24);
        if (z > MB_BLOCKS) z = MB_BLOCKS;
        const bool hole = mb_rnd(m, 2) == 0;
        for (uint32_t i = at; i < z; i++) { m->ext_lo[i] = at; m->ext_hi[i] = hole ? at : z; }
        at = z;
    }
}

/* The blocks that a write of [off, end) writes: the extents that it covers
 * in part, whole. */
static void mb_reach(const mb_model *m, uint64_t off, uint64_t end, uint64_t *a, uint64_t *z)
{
    const uint64_t first = off / MB_BLK, last = (end - 1u) / MB_BLK;
    *a = m->ext_lo[first] != m->ext_hi[first] ? m->ext_lo[first] : first;
    *z = m->ext_lo[last] != m->ext_hi[last] ? m->ext_hi[last] : last + 1u;
}

static stm_status mb_admit(void *user, uint64_t ds, uint64_t ino, uint64_t off,
                           uint64_t len, uint64_t *extra, uint64_t *lo, uint64_t *hi)
{
    (void)ds; (void)ino;
    const mb_model *m = user;
    uint64_t a, z;
    mb_reach(m, off, off + len, &a, &z);
    *extra = *lo = *hi = 0;
    if (z - a == mb_span(off, off + len)) return STM_OK;
    *extra = (z - a - mb_span(off, off + len)) * m->factor + 2u;
    *lo = a * MB_BLK;
    *hi = z * MB_BLK;
    return STM_OK;
}

/* The list as the insert leaves it. */
static void mb_insert(mb_model *m, uint64_t off, uint64_t end)
{
    mb_range w = { .off = off, .end = end };
    uint64_t extra, lo, hi;
    (void)mb_admit(m, 0, 0, off, end - off, &extra, &lo, &hi);
    w.charge = extra ? 1u : mb_alone(m, off, end);
    if (extra) {
        /* It joins the cover that holds its own; of several the one that
         * begins last, and of these the newest. */
        for (size_t i = 0; i < m->n; i++) {
            const mb_range *c = &m->r[i];
            if (!c->cover || c->lo > lo || c->hi < hi) continue;
            if (w.cover && (c->lo < w.lo || (c->lo == w.lo && c->cover < w.cover))) continue;
            w.cover = c->cover; w.lo = c->lo; w.hi = c->hi; w.whole = c->whole;
        }
        if (w.cover) m->shared++;
        else {
            w.cover = ++m->covers; w.lo = lo; w.hi = hi;
            w.whole = extra + m->factor * mb_span(off, end);
        }
    }
    memcpy(m->old, m->r, m->n * sizeof m->r[0]);
    size_t k = 0, n = m->n, i = 0;
    for (; i < n && m->old[i].end <= off; i++) m->r[k++] = m->old[i];
    const bool overlaps = i < n && m->old[i].off < end;
    mb_range *b = k > 0 ? &m->r[k - 1u] : NULL;            /* the one before it */
    if (!extra && !overlaps && b && b->end == off && !b->cover && end - off <= 32768u
        && (b->grown || b->end - b->off <= 32768u) && mb_span(b->off, end) <= 64u) {
        b->end = end;
        b->charge = mb_alone(m, b->off, end);
        b->grown = true;
        m->grown++;
    } else {
        const mb_range *first = &m->old[i];
        if (overlaps && first->off < off) {
            m->r[k] = *first;
            m->r[k].end = off;
            m->r[k].charge = first->cover ? 1u : mb_alone(m, first->off, off);
            m->r[k].grown = false;
            k++;
            m->split++;
        }
        m->r[k++] = w;
        for (; i < n && m->old[i].off < end; i++) {
            if (m->old[i].end <= end) continue;
            m->r[k] = m->old[i];
            m->r[k].off = end;
            m->r[k].charge = m->old[i].cover ? 1u : mb_alone(m, end, m->old[i].end);
            m->r[k].grown = false;
            k++;
        }
    }
    for (; i < n; i++) m->r[k++] = m->old[i];
    m->n = k;
}

/* One write of a drain: the lowest bytes there are, as the file has them, and
 * as many as go into one. It writes new extents in the place of all that it
 * reaches, in pieces that end where an old one does, and can fail between
 * two of them. */
static stm_status mb_drain_cb(void *user, uint64_t ds, uint64_t ino, uint64_t off,
                              uint64_t len, const void *data,
                              const stm_dirty_buffer_drain_view *view, uint64_t *out_end)
{
    (void)ds; (void)ino;
    static uint8_t beside[MB_SPACE];
    mb_model *m = user;
    const uint64_t end = off + len;
    m->writes++;
    if (m->n == 0 || m->r[0].off != off || end > MB_SPACE) { m->bad = "a run begins elsewhere"; return STM_EIO; }
    for (uint64_t i = off; i < end; i++)
        if (!m->there[i]) { m->bad = "a run has bytes that nobody wrote"; return STM_EIO; }
    if (memcmp(data, m->bytes + off, (size_t)len) != 0) { m->bad = "a run has other bytes"; return STM_EIO; }
    size_t next = 0;
    while (next < m->n && m->r[next].end <= end) next++;
    if (mb_span(off, end) * MB_BLK > MB_CAP) { m->bad = "a run is too long"; return STM_EIO; }
    if (next < m->n && m->r[next].off <= end && mb_span(off, m->r[next].end) * MB_BLK <= MB_CAP) {
        m->bad = "a run ends too soon"; return STM_EIO;
    }
    if (stm_dirty_buffer_view_holds(view, off) != (off < m->held)
        || stm_dirty_buffer_view_holds(view, m->held)
        || (m->held > 0 && !stm_dirty_buffer_view_holds(view, m->held - 1u))) {
        m->bad = "another hold"; return STM_EIO;
    }
    if (off < m->held) m->holds++;
    uint64_t a, z;
    mb_reach(m, off, end, &a, &z);
    const uint64_t lo = a * MB_BLK, upto = z * MB_BLK;
    memset(beside, 0x5a, (size_t)(upto - lo));
    stm_dirty_buffer_view_overlay(view, lo, upto - lo, beside);
    for (uint64_t i = lo; i < upto; i++)
        if (beside[i - lo] != (m->there[i] ? m->bytes[i] : 0x5a)) { m->bad = "the view has other bytes"; return STM_EIO; }
    const bool fails = mb_rnd(m, 6) == 0;
    for (uint64_t at = a, to; at < z; at = to) {
        if (fails && mb_rnd(m, 2) == 0) { m->failed++; return STM_EIO; }
        to = at + 1u + mb_rnd(m, z - at);
        if (to < z && m->ext_lo[to] != m->ext_hi[to] && m->ext_lo[to] < to) to = m->ext_hi[to];
        for (uint64_t i = at; i < to; i++) { m->ext_lo[i] = (uint32_t)at; m->ext_hi[i] = (uint32_t)to; }
        if (fails) m->landed++;
    }
    if (fails) { m->failed++; return STM_EIO; }
    if (lo != off || upto != end) *out_end = upto;
    m->needed += m->factor * (z - a) + 1u;
    if (upto >= m->held) m->held = 0;
    size_t k = 0;
    for (size_t i = 0; i < m->n; i++) {
        if (m->r[i].end <= upto) continue;
        m->r[k] = m->r[i];
        if (m->r[k].off < upto) { m->r[k].off = upto; m->crossed++; }   /* its charge stays */
        k++;
    }
    m->n = k;
    for (uint64_t i = off; i < upto; i++)
        if (m->there[i]) { m->there[i] = false; m->count--; }
    return STM_OK;
}

static void mb_drain(mb_model *m)
{
    const uint64_t had = mb_footprint(m);
    m->needed = 0;
    if (stm_dirty_buffer_drain_ino(m->b, 1, 1, mb_drain_cb, m) == STM_OK) {
        if (m->n > 0) m->bad = "a drain leaves something";
        if (m->needed > had) m->bad = "a drain needs more blocks than were held for it";
    }
    if (m->n == 0) m->writes = m->held = 0;                 /* the entry is gone */
}

static void mb_write(mb_model *m, uint64_t off, uint64_t len)
{
    static uint8_t in[MB_SPACE];
    const uint64_t end = off + len, before = mb_footprint(m);
    const uint64_t hold = mb_rnd(m, 50) == 0 ? mb_rnd(m, MB_SPACE) : 0u;
    size_t over = 0;
    for (uint64_t i = off; i < end; i++) {
        over += m->there[i];
        in[i] = (uint8_t)mb_rnd(m, 256);
    }
    const size_t n = m->n;
    const uint32_t covers = m->covers;
    const unsigned grown = m->grown, split = m->split, shared = m->shared;
    const bool too_big = m->count - over + len > MB_CAP;
    mb_insert(m, off, end);
    const uint64_t after = mb_footprint(m);
    const bool too_dear = after > before && after > m->pool.limit;
    const stm_status want = too_big || too_dear ? STM_ENOSPC : STM_OK;
    const stm_status got = stm_dirty_buffer_insert_held(m->b, 1, 1, off, len, in + off,
                                                        mb_admit, m, hold);
    if (got != want) m->bad = "an insert has another answer";
    if (want == STM_OK) {
        memcpy(m->bytes + off, in + off, (size_t)len);
        memset(m->there + off, true, (size_t)len);
        m->count += (size_t)len - over;
        if (hold > m->held) m->held = hold;
        return;
    }
    memcpy(m->r, m->old, n * sizeof m->r[0]);
    m->n = n; m->covers = covers; m->grown = grown; m->split = split; m->shared = shared;
    if (too_big) m->refused_cap++; else m->refused_pool++;
}

static void mb_read(mb_model *m, uint64_t off, uint64_t len)
{
    static uint8_t out[MB_SPACE], want[MB_SPACE];
    size_t covered = 0, n = 0;
    if (stm_dirty_buffer_lookup(m->b, 1, 1, off, len, out, &covered) != STM_OK) m->bad = "a lookup fails";
    while (n < len && m->there[off + n]) n++;
    if (covered != n || memcmp(out, m->bytes + off, n) != 0) m->bad = "a lookup has other bytes";
    memset(out, 0x33, (size_t)len);
    for (uint64_t i = 0; i < len; i++) want[i] = m->there[off + i] ? m->bytes[off + i] : 0x33;
    (void)stm_dirty_buffer_overlay(m->b, 1, 1, off, (size_t)len, out);
    if (memcmp(out, want, (size_t)len) != 0) m->bad = "an overlay has other bytes";
}

static void mb_same(mb_model *m)
{
    const uint64_t f = mb_footprint(m);
    const stm_dirty_buffer_mark k = stm_dirty_buffer_inode_mark(m->b, 1, 1);
    if (stm_dirty_buffer_total_footprint_blocks(m->b) != f || m->pool.held != f) m->bad = "other charges";
    if (stm_dirty_buffer_total_bytes(m->b) != m->count) m->bad = "another number of bytes";
    if (stm_dirty_buffer_has_ino(m->b, 1, 1) != (m->n > 0)) m->bad = "an entry without ranges, or none with";
    if (k.bytes != m->count || k.writes != m->writes) m->bad = "another mark";
}

static void mb_run(uint64_t seed, uint32_t factor, uint64_t limit)
{
    mb_model *m = calloc(1, sizeof *m);
    STM_ASSERT_TRUE(m != NULL);
    m->x = seed;
    m->factor = factor;
    m->pool.limit = limit;
    STM_ASSERT_OK(stm_dirty_buffer_create(MB_CAP, 4u * MB_CAP, &m->b));
    stm_dirty_buffer_set_reservation(m->b, dbuf_pool_reserve, dbuf_pool_release, &m->pool);
    stm_dirty_buffer_set_charge_factor(m->b, factor);
    mb_lay(m);
    uint64_t cursor = 0;
    for (uint32_t step = 0; step < MB_STEPS && !m->bad; step++) {
        const uint64_t op = mb_rnd(m, 1000), kind = mb_rnd(m, 100), where = mb_rnd(m, 100);
        uint64_t len = kind < 75u ? 1u + mb_rnd(m, 100) : kind < 88u ? 1u + mb_rnd(m, 5000)
                     : kind < 96u ? MB_BLK * (1u + mb_rnd(m, 9)) : 1u + mb_rnd(m, 300000);
        uint64_t off = where < 62u ? cursor : where < 70u ? cursor + 1u + mb_rnd(m, 200)
                     : where < 80u && cursor > 50u ? cursor - 1u - mb_rnd(m, 50)
                     : where < 90u ? MB_BLK * mb_rnd(m, MB_BLOCKS) : mb_rnd(m, MB_SPACE);
        if (off >= MB_SPACE) off = mb_rnd(m, MB_SPACE);
        if (len > MB_SPACE - off) len = MB_SPACE - off;
        if (op < 900u) {
            const unsigned refused = m->refused_cap + m->refused_pool;
            mb_write(m, off, len);
            cursor = off + len;
            if (m->refused_cap + m->refused_pool != refused && mb_rnd(m, 4) == 0) mb_drain(m);
        } else if (op < 990u) {
            mb_read(m, off, len);
        } else if (op < 997u) {
            mb_drain(m);
        } else {
            stm_dirty_buffer_drop_ino(m->b, 1, 1);
            memset(m->there, 0, sizeof m->there);
            m->count = m->n = 0;
            m->writes = m->held = 0;
        }
        mb_same(m);
        if (m->n == 0) mb_lay(m);          /* whoever changes extents drains first */
        if (m->bad)
            fprintf(stderr, "seed %llu, factor %u, step %u: %s\n", (unsigned long long)seed, factor, step, m->bad);
    }
    STM_ASSERT_TRUE(m->bad == NULL);
    mb_read(m, 0, MB_SPACE);
    for (int i = 0; i < 4000 && m->n > 0 && !m->bad; i++) mb_drain(m);
    mb_same(m);
    STM_ASSERT_TRUE(m->bad == NULL && m->n == 0 && m->count == 0);
    STM_ASSERT_EQ(m->pool.held, (uint64_t)0);
    STM_ASSERT_TRUE(!m->pool.underflow);
    /* It went where it was meant to go. */
    STM_ASSERT_TRUE(m->grown > 300u && m->split > 300u && m->shared > 300u);
    STM_ASSERT_TRUE(m->crossed > 0u && m->failed > 0u && m->landed > 0u && m->holds > 0u);
    STM_ASSERT_TRUE(limit < 100000u ? m->refused_pool > 20u : m->refused_cap > 20u);
    stm_dirty_buffer_destroy(m->b);
    free(m);
}

STM_TEST(dbuf_agrees_with_a_flat_file_on_a_large_pool)
{
    for (uint32_t f = 1u; f <= 3u; f++) mb_run(88172645463325252u + f, f, UINT64_MAX / 2u);
}

STM_TEST(dbuf_agrees_with_a_flat_file_on_a_small_pool)
{
    for (uint32_t f = 1u; f <= 3u; f++) mb_run(2463534242u + f, f, 400u * f);
}

/* Many covers, taken in any order and given back by the ranges that go. */
STM_TEST(dbuf_covers_are_found_whatever_their_number)
{
    enum { BLK = 4096u, N = 3000 };
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    uint8_t in[100] = {0};
    for (uint64_t i = 0; i < N; i++) {
        const uint64_t at = (i * 1237u % N) * 4u * BLK;
        const cover_answer own = { 1u + 2u, at, at + 2u * BLK };
        STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(b, 1, 1, at + 8u, 8, in, answer_cover, (void *)(uintptr_t)&own));
        STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (i + 1u) * 5u);
    }
    for (uint64_t i = 0; i < N; i++) {          /* a second range in each: a record */
        const uint64_t at = (i * 2003u % N) * 4u * BLK;
        const cover_answer own = { 1u + 2u, at, at + 2u * BLK };
        STM_ASSERT_OK(stm_dirty_buffer_insert_admitted(b, 1, 1, at + 80u, 8, in, answer_cover, (void *)(uintptr_t)&own));
    }
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)N * 6u);
    for (uint64_t i = 0; i < N; i++) {          /* both overwritten, and the cover gone */
        const uint64_t at = (i * 1571u % N) * 4u * BLK;
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 1, 1, at, 100, in));
        STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)N * 6u - (i + 1u) * 4u);
    }
    stm_dirty_buffer_drop_ino(b, 1, 1);
    STM_ASSERT_EQ(stm_dirty_buffer_total_footprint_blocks(b), (uint64_t)0);
    stm_dirty_buffer_destroy(b);
}

/* What the buffer lets go of, to its shelf or to the heap, was a file's bytes
 * and is none of them any more. */
typedef struct {
    unsigned calls;
    size_t   bytes, dirty;
    size_t   whole;                /* look so far in the one of more than 100 bytes */
} seen_go;

static void see_it_go(void *arg, const uint8_t *data, size_t len)
{
    seen_go *s = arg;
    const size_t look = len > 100u && s->whole > len ? s->whole : len;
    s->calls++;
    s->bytes += len;
    for (size_t i = 0; i < look; i++) s->dirty += data[i] != 0u;
}

/* The write takes in the first bytes of a later range too. */
static stm_status take_more(void *user, uint64_t ds, uint64_t ino, uint64_t off, uint64_t len,
                            const void *data, const stm_dirty_buffer_drain_view *view, uint64_t *upto)
{
    (void)ds; (void)ino; (void)off; (void)len; (void)data; (void)view;
    const uint64_t to = *(const uint64_t *)user;
    if (to > *upto) *upto = to;
    return STM_OK;
}

STM_TEST(dbuf_what_it_lets_go_of_is_wiped)
{
    enum { PIECE = 127 * 1024, N = 30, LINES = 2000 };
    stm_dirty_buffer *b = NULL;
    STM_ASSERT_OK(stm_dirty_buffer_create(INO_CAP_8MIB, GLOBAL_CAP_64M, &b));
    uint8_t *in = malloc(PIECE);
    STM_ASSERT(in != NULL);
    memset(in, 0x5a, PIECE);
    uint64_t to = 0;

    /* A home's writes, and the logout's flush: the pieces and the copy that
     * joined them, some to the shelf and some to the heap. */
    seen_go s = {0};
    stm_dirty_buffer_set_let_go_hook_for_test(see_it_go, &s);
    for (uint64_t i = 0; i < N; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 7, 1, i * PIECE, PIECE, in));
    STM_ASSERT_EQ(s.calls, 0u);
    STM_ASSERT_OK(stm_dirty_buffer_drain_dataset(b, 7, take_more, &to));
    STM_ASSERT_EQ(s.calls, (unsigned)N + 1u);
    STM_ASSERT_EQ(s.bytes, (size_t)2 * N * PIECE);
    STM_ASSERT_EQ(s.dirty, (size_t)0);

    /* Lines put behind each other outgrow their buffer again and again. */
    s = (seen_go){0};
    for (uint64_t i = 0; i < LINES; i++)
        STM_ASSERT_OK(stm_dirty_buffer_insert(b, 7, 2, i * 8u, 8, in));
    STM_ASSERT(s.calls > 0u);
    STM_ASSERT_EQ(s.dirty, (size_t)0);

    /* A write over the middle of a piece. */
    s = (seen_go){0};
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 7, 3, 0, PIECE, in));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 7, 3, 5000, 100, in));
    STM_ASSERT_EQ(s.calls, 1u);
    STM_ASSERT_EQ(s.dirty, (size_t)0);

    /* A piece whose first bytes went with the write before it: what moved up
     * leaves none behind. */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 8, 4, 0, 100, in));
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 8, 4, 200, PIECE, in));
    s = (seen_go){0};
    s.whole = PIECE;
    to = 4096;
    STM_ASSERT_OK(stm_dirty_buffer_drain_ino(b, 8, 4, take_more, &to));
    STM_ASSERT_EQ(s.calls, 2u);
    STM_ASSERT_EQ(s.bytes, (size_t)100 + PIECE - (4096 - 200));
    STM_ASSERT_EQ(s.dirty, (size_t)0);

    /* And what is dropped with its dataset, which takes no other's along. */
    STM_ASSERT_OK(stm_dirty_buffer_insert(b, 8, 5, 0, PIECE, in));
    s = (seen_go){0};
    stm_dirty_buffer_drop_dataset(b, 7);
    STM_ASSERT(s.calls >= 4u);
    STM_ASSERT_EQ(s.bytes, (size_t)LINES * 8u + PIECE);
    STM_ASSERT_EQ(s.dirty, (size_t)0);
    STM_ASSERT(!stm_dirty_buffer_has_ino(b, 7, 2));
    STM_ASSERT(!stm_dirty_buffer_has_ino(b, 7, 3));
    STM_ASSERT_EQ(stm_dirty_buffer_total_bytes(b), (size_t)PIECE);
    STM_ASSERT(stm_dirty_buffer_has_ino(b, 8, 5));
    stm_dirty_buffer_destroy(b);
    STM_ASSERT_EQ(s.dirty, (size_t)0);
    stm_dirty_buffer_set_let_go_hook_for_test(NULL, NULL);
    free(in);
}

STM_TEST_MAIN("test_dirty_buffer")
