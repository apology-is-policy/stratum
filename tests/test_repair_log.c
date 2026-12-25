/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Repair-log sub-tree tests (Phase 7 chunk P7-15).
 *
 * Coverage:
 *   - Lifecycle: create → close.
 *   - Emit assigns monotonic seq_ids; first emit is 0.
 *   - Iterate yields entries in seq_id order with the expected fields.
 *   - Arg validation: NULL args, out-of-range type / result,
 *     equal target/source replica indices.
 *   - On the disk: what a mount finds, what a commit writes, a commit that
 *     failed, a counter set back, the log's end, and trees no log wrote.
 */

#include "tharness.h"
#include "test_cx.h"

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/crypto.h>
#include <stratum/repair_log.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TEST_DEVICE_BYTES     (UINT64_C(16) * 1024u * 1024u)
#define TEST_BOOTSTRAP_BYTES  (UINT64_C(8)  * 1024u * 1024u)

static const uint64_t POOL_UUID[2]   = { 0xCAFEu, 0xBABEu };
static const uint64_t DEVICE_UUID[2] = { 0xDEADu, 0xBEEFu };

static const uint8_t  RL_KEY[32]     = { 0x52, 0x4C, 0x01, 0x02, 0x03 };

static char g_tmp_path[256];

static stm_btree_crypt_ctx rl_cx(void)
{
    return (stm_btree_crypt_ctx){
        .metadata_key = RL_KEY,
        .mode         = t_mode(),
        .pool_uuid    = { POOL_UUID[0], POOL_UUID[1] },
        .device_uuid  = { DEVICE_UUID[0], DEVICE_UUID[1] },
    };
}

static stm_status rl_create(stm_bdev *d, stm_bootstrap *boot,
                            stm_repair_log_index **out)
{
    const stm_btree_crypt_ctx cx = rl_cx();
    return stm_repair_log_index_create(d, boot, &cx, out);
}

static void make_tmp(const char *tag)
{
    snprintf(g_tmp_path, sizeof g_tmp_path, "%s/stm_v2_rl_%s_%d.bin", stm_test_dir(),
             tag, (int)getpid());
    unlink(g_tmp_path);
}

static stm_bdev *open_fresh_device(void)
{
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, TEST_DEVICE_BYTES));
    return d;
}

static stm_bootstrap *create_fresh_bootstrap(stm_bdev *d)
{
    stm_bootstrap *b = NULL;
    STM_ASSERT_OK(stm_bootstrap_create(d, POOL_UUID, DEVICE_UUID,
                                          TEST_BOOTSTRAP_BYTES, &b));
    return b;
}

/* ========================================================================= */
/* In-RAM only — no bootstrap/persistence required.                            */
/* ========================================================================= */

STM_TEST(repair_log_emit_assigns_monotonic_seq_ids) {
    make_tmp("emit_seq");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *boot = create_fresh_bootstrap(d);

    stm_repair_log_index *rl = NULL;
    STM_ASSERT_OK(rl_create(d, boot, &rl));

    stm_repair_log_entry e1 = {
        .timestamp_ns = 1000, .target_paddr = 100, .source_paddr = 200,
        .target_replica_idx = 0, .source_replica_idx = 1,
        .type = STM_REPAIR_TYPE_CSUM_FAIL, .result = STM_REPAIR_RESULT_OK_VERIFIED,
    };
    stm_repair_log_entry e2 = {
        .timestamp_ns = 2000, .target_paddr = 101, .source_paddr = 201,
        .target_replica_idx = 1, .source_replica_idx = 2,
        .type = STM_REPAIR_TYPE_IO_ERR, .result = STM_REPAIR_RESULT_FAIL,
    };

    uint64_t s1 = 99, s2 = 99;
    STM_ASSERT_OK(stm_repair_log_index_emit(rl, &e1, &s1));
    STM_ASSERT_OK(stm_repair_log_index_emit(rl, &e2, &s2));
    STM_ASSERT_EQ(s1, 0u);
    STM_ASSERT_EQ(s2, 1u);
    STM_ASSERT_EQ(stm_repair_log_index_count(rl), 2u);

    stm_repair_log_index_close(rl);
    stm_bootstrap_close(boot);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(repair_log_arg_validation_rejects_invalid_inputs) {
    make_tmp("argval");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *boot = create_fresh_bootstrap(d);

    stm_repair_log_index *rl = NULL;
    STM_ASSERT_OK(rl_create(d, boot, &rl));

    stm_repair_log_entry good = {
        .timestamp_ns = 1000, .target_paddr = 100, .source_paddr = 200,
        .target_replica_idx = 0, .source_replica_idx = 1,
        .type = STM_REPAIR_TYPE_CSUM_FAIL, .result = STM_REPAIR_RESULT_OK_VERIFIED,
    };
    uint64_t out = 0;

    /* NULL args. */
    STM_ASSERT_ERR(stm_repair_log_index_emit(NULL, &good, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_repair_log_index_emit(rl, NULL, &out), STM_EINVAL);
    STM_ASSERT_ERR(stm_repair_log_index_emit(rl, &good, NULL), STM_EINVAL);

    /* Out-of-range type. */
    stm_repair_log_entry bad = good;
    bad.type = (stm_repair_type)0;   /* NONE */
    STM_ASSERT_ERR(stm_repair_log_index_emit(rl, &bad, &out), STM_EINVAL);
    bad.type = (stm_repair_type)99;
    STM_ASSERT_ERR(stm_repair_log_index_emit(rl, &bad, &out), STM_EINVAL);

    /* Out-of-range result. */
    bad = good;
    bad.result = (stm_repair_result)0;
    STM_ASSERT_ERR(stm_repair_log_index_emit(rl, &bad, &out), STM_EINVAL);
    bad.result = (stm_repair_result)99;
    STM_ASSERT_ERR(stm_repair_log_index_emit(rl, &bad, &out), STM_EINVAL);

    /* bptr.tla::LogIntegrity: target ≠ source. */
    bad = good;
    bad.target_replica_idx = 1;
    bad.source_replica_idx = 1;
    STM_ASSERT_ERR(stm_repair_log_index_emit(rl, &bad, &out), STM_EINVAL);

    /* No emit happened on any failure → count stays 0. */
    STM_ASSERT_EQ(stm_repair_log_index_count(rl), 0u);

    stm_repair_log_index_close(rl);
    stm_bootstrap_close(boot);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

typedef struct {
    size_t                   n;
    stm_repair_log_entry     entries[8];
} iter_collect_ctx;

static int iter_collect_cb(const stm_repair_log_entry *e, void *ctx_)
{
    iter_collect_ctx *c = ctx_;
    if (c->n >= sizeof c->entries / sizeof *c->entries) return 1;
    c->entries[c->n++] = *e;
    return 0;
}

STM_TEST(repair_log_iter_yields_entries_in_seq_order) {
    make_tmp("iter");
    stm_bdev *d = open_fresh_device();
    stm_bootstrap *boot = create_fresh_bootstrap(d);

    stm_repair_log_index *rl = NULL;
    STM_ASSERT_OK(rl_create(d, boot, &rl));

    for (int i = 0; i < 5; i++) {
        stm_repair_log_entry e = {
            .timestamp_ns = (uint64_t)(1000 + i),
            .target_paddr = (uint64_t)(100 + i),
            .source_paddr = (uint64_t)(200 + i),
            .target_replica_idx = (uint8_t)(i % 4),
            .source_replica_idx = (uint8_t)((i + 1) % 4),
            .type = (i & 1) ? STM_REPAIR_TYPE_IO_ERR
                            : STM_REPAIR_TYPE_CSUM_FAIL,
            .result = (i == 4) ? STM_REPAIR_RESULT_FAIL
                               : STM_REPAIR_RESULT_OK_VERIFIED,
        };
        uint64_t out = 0;
        STM_ASSERT_OK(stm_repair_log_index_emit(rl, &e, &out));
        STM_ASSERT_EQ(out, (uint64_t)i);
    }

    iter_collect_ctx c = {0};
    STM_ASSERT_OK(stm_repair_log_index_iter(rl, iter_collect_cb, &c));
    STM_ASSERT_EQ(c.n, 5u);
    for (size_t i = 0; i < c.n; i++) {
        STM_ASSERT_EQ(c.entries[i].seq_id,       (uint64_t)i);
        STM_ASSERT_EQ(c.entries[i].timestamp_ns, (uint64_t)(1000 + i));
        STM_ASSERT_EQ(c.entries[i].target_paddr, (uint64_t)(100 + i));
        STM_ASSERT_EQ(c.entries[i].source_paddr, (uint64_t)(200 + i));
    }

    stm_repair_log_index_close(rl);
    stm_bootstrap_close(boot);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* ========================================================================= */
/* On the disk.                                                               */
/* ========================================================================= */

typedef struct {
    stm_bdev             *d;
    stm_bootstrap        *b;
    stm_repair_log_index *rl;
    stm_tree_image_root   named;        /* the last commit's */
    uint64_t              next_seq;     /* and the counter beside it */
    uint64_t              gen;
} rl_env;

static void rl_begin(rl_env *e, const char *tag)
{
    *e = (rl_env){ .gen = 1 };
    make_tmp(tag);
    STM_ASSERT_OK(stm_crypto_init());
    e->d = open_fresh_device();
    e->b = create_fresh_bootstrap(e->d);
    STM_ASSERT_OK(rl_create(e->d, e->b, &e->rl));
}

static void rl_end(rl_env *e)
{
    stm_repair_log_index_close(e->rl);
    stm_bootstrap_close(e->b);
    stm_bdev_close(e->d);
    unlink(g_tmp_path);
}

/* The i-th event of every test here. */
static stm_repair_log_entry rl_event(uint64_t i)
{
    return (stm_repair_log_entry){
        .seq_id = i, .timestamp_ns = 7777u + i * UINT64_C(1000000007),
        .target_paddr = 0x1000u + i, .source_paddr = 0x2000000u + i * 3u,
        .target_replica_idx = (uint8_t)(i % 4u),
        .source_replica_idx = (uint8_t)((i + 1u) % 4u),
        .type = i % 3u ? STM_REPAIR_TYPE_CSUM_FAIL : STM_REPAIR_TYPE_IO_ERR,
        .result = i % 5u ? STM_REPAIR_RESULT_OK_VERIFIED : STM_REPAIR_RESULT_FAIL,
    };
}

static void rl_emit(rl_env *e, uint64_t i)
{
    stm_repair_log_entry ev = rl_event(i);
    uint64_t seq = UINT64_MAX;
    ev.seq_id = 0;
    STM_ASSERT_OK(stm_repair_log_index_emit(e->rl, &ev, &seq));
    STM_ASSERT_EQ(seq, i);
}

/* A commit of the log alone, every event compared after it. Answers whether it
 * wrote. */
static bool rl_commit(rl_env *e)
{
    const uint64_t was = e->named.paddr;
    bool same = false;
    STM_ASSERT_OK(stm_repair_log_index_flush(e->rl, e->gen, &e->named,
                                             &e->next_seq));
    STM_ASSERT_OK(stm_bootstrap_commit(e->b, e->gen++));
    STM_ASSERT_OK(stm_repair_log_index_finalize(e->rl));
    STM_ASSERT_OK(stm_repair_log_index_check(e->rl, &same));
    STM_ASSERT_TRUE(same);
    return e->named.paddr != was;
}

/* What a mount does: the bootstrap and the log read from the device. */
static stm_status rl_mount(rl_env *e)
{
    stm_repair_log_index_close(e->rl);
    stm_bootstrap_close(e->b);
    STM_ASSERT_OK(stm_bootstrap_open(e->d, &e->b));
    STM_ASSERT_OK(rl_create(e->d, e->b, &e->rl));
    return stm_repair_log_index_load(e->rl, &e->named, e->next_seq);
}

typedef struct { uint64_t n; bool ok; } rl_walk;

static int rl_walk_one(const stm_repair_log_entry *got, void *ctx)
{
    rl_walk *w = ctx;
    const stm_repair_log_entry want = rl_event(w->n++);
    if (got->seq_id != want.seq_id || got->timestamp_ns != want.timestamp_ns ||
        got->target_paddr != want.target_paddr ||
        got->source_paddr != want.source_paddr ||
        got->target_replica_idx != want.target_replica_idx ||
        got->source_replica_idx != want.source_replica_idx ||
        got->type != want.type || got->result != want.result) w->ok = false;
    return !w->ok;
}

static void rl_holds(const rl_env *e, uint64_t n)
{
    rl_walk w = { .ok = true };
    STM_ASSERT_OK(stm_repair_log_index_iter(e->rl, rl_walk_one, &w));
    STM_ASSERT_TRUE(w.ok);
    STM_ASSERT_EQ(w.n, n);
    STM_ASSERT_EQ(stm_repair_log_index_count(e->rl), (size_t)n);
}

static void rl_count_node(void *ctx, uint64_t paddr, uint32_t nblocks)
{
    (void)paddr;
    if (nblocks == STM_BOOTSTRAP_NODE_BLOCKS) ++*(size_t *)ctx;
}

STM_TEST(repair_log_comes_back_after_a_mount) {
    rl_env e;
    rl_begin(&e, "persist");
    /* No event at all: a tree all the same. */
    STM_ASSERT_TRUE(rl_commit(&e));
    STM_ASSERT_EQ(e.next_seq, 0u);
    STM_ASSERT_OK(rl_mount(&e));
    rl_holds(&e, 0);

    for (uint64_t i = 0; i < 3u; i++) rl_emit(&e, i);
    STM_ASSERT_TRUE(rl_commit(&e));
    STM_ASSERT_EQ(e.next_seq, 3u);
    STM_ASSERT_OK(rl_mount(&e));
    rl_holds(&e, 3);

    /* The numbers go on where they stood, and an event alone in its commit is
     * written with those before it. */
    rl_emit(&e, 3);
    STM_ASSERT_TRUE(rl_commit(&e));
    STM_ASSERT_EQ(e.next_seq, 4u);
    STM_ASSERT_OK(rl_mount(&e));
    rl_holds(&e, 4);
    rl_end(&e);
}

STM_TEST(repair_log_without_an_event_writes_nothing) {
    rl_env e;
    rl_begin(&e, "idempot");
    rl_emit(&e, 0);
    STM_ASSERT_TRUE(rl_commit(&e));
    const stm_tree_image_root was = e.named;
    STM_ASSERT_FALSE(rl_commit(&e));
    STM_ASSERT_EQ(memcmp(&was, &e.named, sizeof was), 0);
    STM_ASSERT_EQ(e.next_seq, 1u);
    rl_end(&e);
}

/* A flush that no uberblock confirmed is made again, and one kept for the
 * retry answers the root it had. */
STM_TEST(repair_log_of_a_commit_that_failed_is_written_again) {
    rl_env e;
    rl_begin(&e, "retry");
    STM_ASSERT_TRUE(rl_commit(&e));
    rl_emit(&e, 0);
    stm_tree_image_root r;
    uint64_t seq = 9;
    STM_ASSERT_OK(stm_repair_log_index_flush(e.rl, e.gen, &r, &seq));
    STM_ASSERT_EQ(seq, 1u);
    stm_repair_log_index_abort(e.rl);
    STM_ASSERT_TRUE(rl_commit(&e));
    STM_ASSERT_OK(rl_mount(&e));
    rl_holds(&e, 1);

    rl_emit(&e, 1);
    STM_ASSERT_OK(stm_repair_log_index_flush(e.rl, e.gen, &r, &seq));
    stm_repair_log_index_keep(e.rl, true);
    STM_ASSERT_TRUE(rl_commit(&e));
    STM_ASSERT_EQ(e.named.paddr, r.paddr);
    STM_ASSERT_EQ(e.next_seq, seq);
    STM_ASSERT_OK(rl_mount(&e));
    rl_holds(&e, 2);
    rl_end(&e);
}

/* A counter at or below an event's number would give it out twice. */
STM_TEST(repair_log_refuses_a_counter_set_back) {
    rl_env e;
    rl_begin(&e, "tamper");
    for (uint64_t i = 0; i < 3u; i++) rl_emit(&e, i);
    STM_ASSERT_TRUE(rl_commit(&e));
    for (uint64_t seq = 0; seq < 3u; seq++) {
        e.next_seq = seq;
        STM_ASSERT_ERR(rl_mount(&e), STM_ECORRUPT);
        rl_holds(&e, 0);
    }
    /* The handle that refused takes the right one. */
    STM_ASSERT_OK(stm_repair_log_index_load(e.rl, &e.named, 3));
    rl_holds(&e, 3);
    STM_ASSERT_ERR(stm_repair_log_index_load(e.rl, &e.named, 3), STM_EINVAL);
    rl_end(&e);
}

/* What was refused is not this log's tree: a commit after it writes the log's own
 * events and no other. */
STM_TEST(repair_log_that_refused_a_tree_is_an_empty_one) {
    rl_env e;
    rl_begin(&e, "refused");
    for (uint64_t i = 0; i < 3u; i++) rl_emit(&e, i);
    STM_ASSERT_TRUE(rl_commit(&e));
    e.next_seq = 1u;
    STM_ASSERT_ERR(rl_mount(&e), STM_ECORRUPT);
    rl_emit(&e, 0);
    STM_ASSERT_TRUE(rl_commit(&e));
    STM_ASSERT_EQ(e.next_seq, 1u);
    STM_ASSERT_OK(rl_mount(&e));
    rl_holds(&e, 1);
    rl_end(&e);
}

/* The counter is the uberblock's word, not the number of the events: one further on
 * stays there, through a commit without an event too, and the next event has it. */
STM_TEST(repair_log_keeps_a_counter_further_on) {
    rl_env e;
    rl_begin(&e, "further");
    for (uint64_t i = 0; i < 3u; i++) rl_emit(&e, i);
    STM_ASSERT_TRUE(rl_commit(&e));
    e.next_seq = 9u;
    STM_ASSERT_OK(rl_mount(&e));
    rl_holds(&e, 3);
    (void)rl_commit(&e);
    STM_ASSERT_EQ(e.next_seq, 9u);
    STM_ASSERT_OK(rl_mount(&e));
    rl_emit(&e, 9u);
    STM_ASSERT_TRUE(rl_commit(&e));
    STM_ASSERT_EQ(e.next_seq, 10u);
    STM_ASSERT_OK(rl_mount(&e));
    STM_ASSERT_EQ(stm_repair_log_index_count(e.rl), (size_t)4);
    rl_end(&e);
}

/* The log refuses the event past its last, not the commit after it. Whatever
 * the commits its events came in, it is no larger than an empty one is priced at
 * that takes them all at once, which is the room a pool keeps for it. */
STM_TEST(repair_log_past_its_end) {
    rl_env e;
    rl_begin(&e, "cap");
    uint64_t i = 0;
    stm_tree_image_size z;
    STM_ASSERT_OK(stm_repair_log_index_measure(e.rl, &z));
    const stm_tree_image_size  none = { .debt = { .fresh = true },
                                        .rec_bytes = z.rec_bytes,
                                        .rec_spill = z.rec_spill };
    const stm_tree_image_claim full = { .adds = STM_REPAIR_LOG_MAX_ENTRIES,
                                        .tail = true };
    const uint64_t most = stm_tree_image_size_bound(&none, &full);
    STM_ASSERT_TRUE(most < 20u);
    while (i < STM_REPAIR_LOG_MAX_ENTRIES) {
        const uint64_t batch = i % 2u == 0u ? 1u : 97u;
        for (uint32_t k = 0; k < batch && i < STM_REPAIR_LOG_MAX_ENTRIES; k++)
            rl_emit(&e, i++);
        STM_ASSERT_TRUE(rl_commit(&e));
        STM_ASSERT_OK(stm_repair_log_index_measure(e.rl, &z));
        STM_ASSERT_TRUE(z.debt.leaves + z.debt.internal <= most);
    }
    for (int mount = 0; mount < 2; mount++) {
        stm_repair_log_entry ev = rl_event(i);
        uint64_t seq = 0;
        STM_ASSERT_ERR(stm_repair_log_index_emit(e.rl, &ev, &seq), STM_ERANGE);
        rl_holds(&e, STM_REPAIR_LOG_MAX_ENTRIES);
        STM_ASSERT_FALSE(rl_commit(&e));
        STM_ASSERT_OK(rl_mount(&e));
    }
    size_t nodes = 0;
    STM_ASSERT_OK(stm_repair_log_index_reconcile_mark(e.rl, rl_count_node, &nodes));
    STM_ASSERT(nodes > 4u && nodes < 16u);
    rl_end(&e);
}

/* ---- A tree of one record that no log wrote. ---- */

typedef struct { uint8_t val[40]; size_t len; } rl_forged;

static stm_status rl_forged_record(void *owner, const uint8_t *key,
                                   const void **out, size_t *out_len)
{
    rl_forged *f = owner;
    if (stm_tree_image_key_get(key, 8) != 0) return STM_ENOENT;
    *out     = f->val;
    *out_len = f->len;
    return STM_OK;
}

static stm_status rl_forged_each(void *owner,
                                 stm_status (*put)(void *ctx, const uint8_t *key),
                                 void *ctx)
{
    static const uint8_t key[8];
    (void)owner;
    return put(ctx, key);
}

static uint64_t rl_forged_count(void *owner)
{
    (void)owner;
    return 1;
}

static const stm_tree_image_source RL_FORGED = {
    .key_len = 8, .record = rl_forged_record, .each = rl_forged_each,
    .count = rl_forged_count,
};

static void rl_forge(rl_env *e, rl_forged *f, uint64_t id, const uint8_t *key)
{
    stm_tree_image im;
    stm_btree_crypt_ctx cx = rl_cx();
    cx.metadata_key = key;
    stm_tree_image_init(&im, &RL_FORGED, f, id);
    stm_tree_image_place(&im, e->b, e->d, 0, &cx);
    STM_ASSERT_OK(stm_tree_image_flush(&im, e->gen, &e->named));
    STM_ASSERT_OK(stm_bootstrap_commit(e->b, e->gen++));
    STM_ASSERT_OK(stm_tree_image_finalize(&im));
    stm_tree_image_close(&im);
    e->next_seq = 1;
}

STM_TEST(repair_log_refuses_what_is_no_event) {
    rl_env e;
    rl_begin(&e, "forged");
    /* Of the target's index, the source's, the type and the result. */
    rl_forged good = { .val = { [24] = 1, [25] = 2, [26] = STM_REPAIR_TYPE_IO_ERR,
                                [27] = STM_REPAIR_RESULT_FAIL }, .len = 32 };
    rl_forge(&e, &good, STM_TREE_IMAGE_ID_REPAIR_LOG, RL_KEY);
    STM_ASSERT_OK(rl_mount(&e));
    STM_ASSERT_EQ(stm_repair_log_index_count(e.rl), (size_t)1);

    for (uint32_t i = 0; i < 8u; i++) {
        rl_forged f = good;
        switch (i) {
        case 0: f.len = 31; break;
        case 1: f.len = 33; break;
        case 2: f.val[25] = 1; break;           /* its own source */
        case 3: f.val[26] = STM_REPAIR_TYPE_NONE; break;
        case 4: f.val[26] = 3; break;
        case 5: f.val[27] = STM_REPAIR_RESULT_NONE; break;
        case 6: f.val[27] = 3; break;
        default: f.len = 0; break;
        }
        rl_forge(&e, &f, STM_TREE_IMAGE_ID_REPAIR_LOG, RL_KEY);
        stm_status s = rl_mount(&e);
        if (s != STM_ECORRUPT) printf("  info: case %u\n", i);
        STM_ASSERT_ERR(s, STM_ECORRUPT);
        STM_ASSERT_EQ(stm_repair_log_index_count(e.rl), (size_t)0);
    }
    /* A good event in another tree's node, and under another key. */
    rl_forge(&e, &good, STM_TREE_IMAGE_ID_KEYSCHEMA, RL_KEY);
    STM_ASSERT_ERR(rl_mount(&e), STM_ECORRUPT);
    static const uint8_t other[32] = { 0x77 };
    rl_forge(&e, &good, STM_TREE_IMAGE_ID_REPAIR_LOG, other);
    STM_ASSERT_ERR(rl_mount(&e), STM_EBADTAG);
    rl_end(&e);
}

STM_TEST_MAIN("repair_log")
