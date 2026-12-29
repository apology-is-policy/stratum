/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * EBR tests. Covers:
 *   - Register/enter/exit single-threaded.
 *   - Retire + advance: objects are freed exactly once, only after their
 *     epoch is two behind.
 *   - A "lagging" reader blocks advance; after the reader exits, advance
 *     proceeds.
 *   - Multi-threaded stress: mixed writers retiring + readers entering +
 *     a periodic advancer. Exercises the TSan check.
 *   - A record a thread leaves is the next register's, and no other's.
 */
#include "tharness.h"
#include <stratum/ebr.h>
#include <stratum/ebr_testing.h>
#include <stratum/monoclock.h>

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Global "freed" counter used by test destructors. Per-test reset. */
static _Atomic int g_freed;

static void count_destroy(void *ptr)
{
    atomic_fetch_add(&g_freed, 1);
    free(ptr);
}

/* Fully reset: shutdown any prior state, then re-init. Keeps tests
 * order-independent. */
static void reset_and_init(void)
{
    stm_ebr_shutdown();
    atomic_store(&g_freed, 0);
    STM_ASSERT_OK(stm_ebr_init());
}

/* Advance N times so retired-at-current-epoch items become reclaimable.
 * The 2-epoch safety margin means we need three advances after a retire:
 *   retire at epoch e → bucket e%3.
 *   advance e → e+1, e+1 → e+2: reclaim buckets (e-2)%3 and (e-1)%3 (not ours).
 *   advance e+2 → e+3: reclaim bucket (e+2-2)%3 = e%3 — ours. */
static int advance_until_reclaimed(int steps)
{
    int total = 0;
    for (int i = 0; i < steps; i++) total += stm_ebr_try_advance();
    return total;
}

STM_TEST(ebr_register_free) {
    reset_and_init();
    stm_ebr_thread *t = stm_ebr_register();
    STM_ASSERT(t != NULL);
    STM_ASSERT(stm_ebr_thread_count() >= 1);
    stm_ebr_thread_free(t);
}

STM_TEST(ebr_enter_exit) {
    reset_and_init();
    stm_ebr_thread *t = stm_ebr_register();
    stm_ebr_enter(t);
    stm_ebr_exit(t);
    stm_ebr_thread_free(t);
}

STM_TEST(ebr_pin_gen_names_each_pin) {
    reset_and_init();
    stm_ebr_thread *t = stm_ebr_register();
    STM_ASSERT_EQ(stm_ebr_pin_gen(t), 0u);
    stm_ebr_enter(t);
    uint64_t a = stm_ebr_pin_gen(t);
    STM_ASSERT_NE(a, 0u);
    STM_ASSERT_EQ(stm_ebr_pin_gen(t), a);
    stm_ebr_heartbeat(t);
    uint64_t b = stm_ebr_pin_gen(t);
    STM_ASSERT_NE(b, 0u);
    STM_ASSERT_NE(b, a);
    stm_ebr_exit(t);
    STM_ASSERT_EQ(stm_ebr_pin_gen(t), 0u);
    stm_ebr_enter(t);
    uint64_t c = stm_ebr_pin_gen(t);
    STM_ASSERT_NE(c, 0u);
    STM_ASSERT_NE(c, a);
    STM_ASSERT_NE(c, b);
    stm_ebr_exit(t);
    stm_ebr_thread_free(t);
}

STM_TEST(ebr_retire_single) {
    reset_and_init();
    stm_ebr_thread *t = stm_ebr_register();

    int *obj = malloc(sizeof *obj);
    *obj = 42;
    STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));

    /* 3 advances: retire at epoch 1 → bucket 1, reclaim when advancing
     * from 3 to 4 (old_epoch=3, reclaim (3-2)%3=1). */
    advance_until_reclaimed(3);
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);

    stm_ebr_thread_free(t);
}

/* A record retired before anything initialized EBR (an engine used
 * before any thread registers) is reclaimed like any other: the first
 * init must not drop it. */
STM_TEST(ebr_a_record_retired_before_the_first_init_is_reclaimed) {
    stm_ebr_shutdown();
    atomic_store(&g_freed, 0);
    int *obj = malloc(sizeof *obj);
    STM_ASSERT(obj != NULL);
    STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 1u);
    stm_ebr_thread *t = stm_ebr_register();
    STM_ASSERT(t != NULL);
    stm_ebr_drain();
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 0u);
    stm_ebr_thread_free(t);
}

STM_TEST(ebr_lagging_reader_blocks_advance) {
    reset_and_init();
    stm_ebr_thread *reader = stm_ebr_register();
    stm_ebr_thread *writer = stm_ebr_register();
    (void)writer;

    /* Reader enters at epoch 1, pinning it. */
    stm_ebr_enter(reader);
    uint64_t pinned = stm_ebr_current_epoch();   /* == 1 */

    /* A first advance (1→2) is still allowed because reader's
     * local_epoch == current_epoch at the time of the check (1 >= 1). */
    stm_ebr_try_advance();
    STM_ASSERT_EQ(stm_ebr_current_epoch(), pinned + 1);

    /* Writer retires something at epoch 2. */
    int *obj = malloc(sizeof *obj);
    STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));

    /* Now reader's local_epoch (1) < global_epoch (2). Further advances
     * are blocked until reader exits. */
    for (int i = 0; i < 5; i++) stm_ebr_try_advance();
    STM_ASSERT_EQ(stm_ebr_current_epoch(), pinned + 1);
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);

    /* Reader exits. Advances proceed; 3 more bring us to epoch 5, at
     * which point bucket (e-2)%3 = 2%3 = 2 is reclaimed. The retire
     * targeted bucket 2%3 = 2 too — match. */
    stm_ebr_exit(reader);
    advance_until_reclaimed(3);
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);

    stm_ebr_thread_free(reader);
    stm_ebr_thread_free(writer);
}

STM_TEST(ebr_many_retires_per_epoch) {
    reset_and_init();
    stm_ebr_thread *t = stm_ebr_register();

    enum { N = 100 };
    for (int i = 0; i < N; i++) {
        int *obj = malloc(sizeof *obj);
        *obj = i;
        STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));
    }

    /* All retires went into the same bucket (same epoch). Three advances
     * reclaim them. */
    advance_until_reclaimed(3);
    STM_ASSERT_EQ(atomic_load(&g_freed), N);

    stm_ebr_thread_free(t);
}

/* Terminal drain (stm_dataset_index_close's reclaim) frees everything a
 * quiescent teardown retired -- the objects a single try_advance leaves
 * behind (the 2-epoch distance), which previously leaked until process exit
 * because nothing drove the epoch after a final close. */
STM_TEST(ebr_drain_reclaims_all) {
    reset_and_init();
    stm_ebr_thread *t = stm_ebr_register();   /* registered but INACTIVE */

    enum { N = 8 };
    for (int i = 0; i < N; i++) {
        int *obj = malloc(sizeof *obj);
        *obj = i;
        STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));
    }

    /* A SINGLE try_advance -- exactly what stm_btree_engine_retire drives at
     * a close -- cannot reclaim what was just retired (the 2-epoch safety
     * distance). This is the residue that leaked at a final close. */
    stm_ebr_try_advance();
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);
    STM_ASSERT(stm_ebr_pending_retires() >= (uint64_t)N);

    /* stm_ebr_drain -- the bounded terminal reclaim index-close now runs --
     * clears the residue in one call. */
    stm_ebr_drain();
    STM_ASSERT_EQ(atomic_load(&g_freed), N);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 0u);

    stm_ebr_thread_free(t);
}

/* Between a retire's two steps another thread frees all there is to free. An
 * object is counted by then and not in a bucket yet; were it the other way
 * round, it would be freed here and counted behind that, one too many for
 * good. */
static uint64_t g_count_between;

static void free_all_in_between(void) {
    stm_ebr_set_retire_hook_for_test(NULL);
    stm_ebr_drain();
    g_count_between = stm_ebr_pending_retires();
}

STM_TEST(ebr_an_object_is_counted_before_it_can_be_freed) {
    reset_and_init();
    int *obj = malloc(sizeof *obj);
    g_count_between = 0;
    stm_ebr_set_retire_hook_for_test(free_all_in_between);
    STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));
    STM_ASSERT_EQ(g_count_between, 1u);
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);
    stm_ebr_drain();
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 0u);
}

/* What is retired once the epoch has moved goes into the bucket that this very
 * advance is about to free, and is not to go with it: a reader of the new
 * epoch may hold it. */
static void retire_behind_the_epoch(void) {
    stm_ebr_set_advance_hook_for_test(NULL);
    int *obj = malloc(sizeof *obj);
    STM_ASSERT(obj != NULL);
    STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));
}

STM_TEST(ebr_an_advance_leaves_what_was_retired_behind_its_epoch) {
    reset_and_init();
    stm_ebr_drain();                              /* an epoch with a bucket to free */
    stm_ebr_set_advance_hook_for_test(retire_behind_the_epoch);
    STM_ASSERT_EQ(stm_ebr_try_advance(), 0);
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 1u);
    stm_ebr_drain();
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 0u);
}

/* Several threads retire and advance at once. Behind them everything is freed,
 * and the count says so. Whether two of them ever meet between a retire's two
 * steps is chance; the test above makes them. */
enum { COUNT_THREADS = 4, COUNT_EACH = 100000 };

static void *retire_and_advance(void *arg) {
    (void)arg;
    for (int i = 0; i < COUNT_EACH; i++) {
        int *obj = malloc(sizeof *obj);
        if (!obj || stm_ebr_retire(obj, count_destroy) != STM_OK) return (void *)1;
        (void)stm_ebr_try_advance();
    }
    return NULL;
}

STM_TEST(ebr_the_count_is_exact_behind_racing_retires) {
    reset_and_init();
    pthread_t t[COUNT_THREADS];
    for (int i = 0; i < COUNT_THREADS; i++)
        STM_ASSERT_EQ(pthread_create(&t[i], NULL, retire_and_advance, NULL), 0);
    for (int i = 0; i < COUNT_THREADS; i++) {
        void *failed = NULL;
        STM_ASSERT_EQ(pthread_join(t[i], &failed), 0);
        STM_ASSERT(failed == NULL);
    }
    stm_ebr_drain();
    STM_ASSERT_EQ(atomic_load(&g_freed), COUNT_THREADS * COUNT_EACH);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 0u);
}

/* A pinned reader must still block drain (drain is bounded-advance, never a
 * force-free): a lagging reader's object stays reachable and unreclaimed. */
STM_TEST(ebr_drain_respects_pinned_reader) {
    reset_and_init();
    stm_ebr_thread *reader = stm_ebr_register();
    stm_ebr_thread *writer = stm_ebr_register();
    (void)writer;

    stm_ebr_enter(reader);                 /* pin epoch 1 */
    stm_ebr_try_advance();                 /* 1 -> 2 allowed (1 >= 1) */

    int *obj = malloc(sizeof *obj);
    STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));   /* retire at 2 */

    /* Reader pinned at 1 < 2: drain cannot advance past it, so the object is
     * NOT freed (force-free would be a UAF). */
    stm_ebr_drain();
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);

    /* Reader exits; a second drain reclaims it. */
    stm_ebr_exit(reader);
    stm_ebr_drain();
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);

    stm_ebr_thread_free(reader);
    stm_ebr_thread_free(writer);
}

/* ------------------------------------------------------------------------- */
/* Multi-threaded stress test.                                                */
/* ------------------------------------------------------------------------- */

typedef struct {
    int          id;
    int          ops;
    atomic_bool *stop;
    atomic_int  *enter_count;
    atomic_int  *exit_count;
    atomic_int  *retire_count;
} worker_arg;

static void *reader_worker(void *arg_)
{
    worker_arg *arg = arg_;
    stm_ebr_thread *me = stm_ebr_register();
    if (!me) return NULL;

    for (int i = 0; i < arg->ops && !atomic_load(arg->stop); i++) {
        stm_ebr_enter(me);
        atomic_fetch_add(arg->enter_count, 1);
        /* Pretend to do some read work. */
        for (volatile int s = 0; s < 10; s++) { }
        stm_ebr_exit(me);
        atomic_fetch_add(arg->exit_count, 1);
    }
    stm_ebr_thread_free(me);
    return NULL;
}

static void *writer_worker(void *arg_)
{
    worker_arg *arg = arg_;
    stm_ebr_thread *me = stm_ebr_register();
    if (!me) return NULL;

    for (int i = 0; i < arg->ops && !atomic_load(arg->stop); i++) {
        stm_ebr_enter(me);
        int *obj = malloc(sizeof *obj);
        if (obj) {
            *obj = arg->id * 10000 + i;
            stm_status s = stm_ebr_retire(obj, count_destroy);
            if (s == STM_OK) atomic_fetch_add(arg->retire_count, 1);
            else free(obj);
        }
        stm_ebr_exit(me);
        /* Occasionally drive advance from this thread. */
        if ((i & 0x3f) == 0) stm_ebr_try_advance();
    }
    stm_ebr_thread_free(me);
    return NULL;
}

static void *advancer_worker(void *arg_)
{
    worker_arg *arg = arg_;
    while (!atomic_load(arg->stop)) {
        stm_ebr_try_advance();
        usleep(100);
    }
    return NULL;
}

STM_TEST(ebr_concurrent_stress) {
    reset_and_init();

    enum { READERS = 4, WRITERS = 4, OPS = 200 };
    atomic_bool stop = false;
    atomic_int  enter_ct = 0, exit_ct = 0, retire_ct = 0;

    worker_arg r_args[READERS];
    worker_arg w_args[WRITERS];
    worker_arg adv_arg = { .stop = &stop };

    pthread_t readers[READERS], writers[WRITERS], advancer;

    for (int i = 0; i < READERS; i++) {
        r_args[i] = (worker_arg){
            .id = i, .ops = OPS, .stop = &stop,
            .enter_count = &enter_ct, .exit_count = &exit_ct,
            .retire_count = &retire_ct,
        };
        pthread_create(&readers[i], NULL, reader_worker, &r_args[i]);
    }
    for (int i = 0; i < WRITERS; i++) {
        w_args[i] = (worker_arg){
            .id = i + 100, .ops = OPS, .stop = &stop,
            .enter_count = &enter_ct, .exit_count = &exit_ct,
            .retire_count = &retire_ct,
        };
        pthread_create(&writers[i], NULL, writer_worker, &w_args[i]);
    }
    pthread_create(&advancer, NULL, advancer_worker, &adv_arg);

    for (int i = 0; i < READERS; i++) pthread_join(readers[i], NULL);
    for (int i = 0; i < WRITERS; i++) pthread_join(writers[i], NULL);

    atomic_store(&stop, true);
    pthread_join(advancer, NULL);

    /*
     * Drain any remaining retires. We keep advancing for a bounded number
     * of iterations rather than stopping when pending_retires goes flat —
     * the push-back path for records retired during an active advance
     * window shows no progress on a single iteration, but progress is
     * guaranteed over time as the epoch catches up. Bound to something
     * well past 3 × max_epoch_seen so any surviving records eventually
     * age into the reclaimable window.
     */
    for (int i = 0; i < 256; i++) {
        stm_ebr_try_advance();
        if (atomic_load(&g_freed) >= atomic_load(&retire_ct)) break;
    }

    int retires = atomic_load(&retire_ct);
    int frees   = atomic_load(&g_freed);
    stm_test_info("retires=%d frees=%d enters=%d exits=%d",
                  retires, frees, atomic_load(&enter_ct), atomic_load(&exit_ct));

    /* Every retire must eventually be freed. */
    STM_ASSERT_EQ(retires, frees);
}

/* stratumd starts a thread per connection: the records kept are as many as
 * the threads at once, not as many as there ever were. A record taken over
 * holds no pin, counts its pins on from its last owner's, and pins as a
 * new one does. */
STM_TEST(ebr_a_record_left_is_taken_over) {
    reset_and_init();
    stm_ebr_thread *stays = stm_ebr_register();
    stm_ebr_thread *goes  = stm_ebr_register();
    STM_ASSERT(stays && goes && stays != goes);
    STM_ASSERT_EQ(stm_ebr_thread_count(), 2u);
    uint64_t last = 0;
    for (int i = 0; i < 1000; i++) {
        stm_ebr_enter(goes);
        uint64_t now = stm_ebr_pin_gen(goes);
        STM_ASSERT(now > last);
        last = now;
        stm_ebr_exit(goes);
        stm_ebr_thread_free(goes);
        stm_ebr_thread *next = stm_ebr_register();
        STM_ASSERT(next == goes);
        STM_ASSERT_EQ(stm_ebr_pin_gen(next), 0u);
    }
    STM_ASSERT_EQ(stm_ebr_thread_count(), 2u);

    stm_ebr_enter(goes);
    int *obj = malloc(sizeof *obj);
    STM_ASSERT(obj != NULL);
    STM_ASSERT_OK(stm_ebr_retire(obj, count_destroy));
    advance_until_reclaimed(8);
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);
    stm_ebr_exit(goes);
    stm_ebr_thread_free(goes);
    /* A record nobody owns holds nothing back. */
    advance_until_reclaimed(8);
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);
    stm_ebr_thread_free(stays);
}

/* Threads that register at the same moment over records left behind each
 * get one of their own. */
enum { TAKERS = 8, TAKE_ROUNDS = 400 };

typedef struct {
    int               id;
    atomic_int       *met;
    stm_ebr_thread **got;
    atomic_int       *shared;
} taker_arg;

static void taker_meet(atomic_int *met)
{
    int round = atomic_fetch_add(met, 1) / TAKERS;
    while (atomic_load(met) / TAKERS == round) sched_yield();
}

static void *taker_worker(void *arg_)
{
    taker_arg *a = arg_;
    for (int r = 0; r < TAKE_ROUNDS; r++) {
        taker_meet(a->met);
        a->got[a->id] = stm_ebr_register();
        taker_meet(a->met);
        for (int i = 0; i < TAKERS; i++)
            if (!a->got[a->id] ||
                (i != a->id && a->got[i] == a->got[a->id]))
                atomic_fetch_add(a->shared, 1);
        taker_meet(a->met);
        stm_ebr_thread_free(a->got[a->id]);
    }
    return NULL;
}

STM_TEST(ebr_a_record_left_goes_to_one_thread) {
    reset_and_init();
    atomic_int met = 0, shared = 0;
    stm_ebr_thread *got[TAKERS] = { 0 };
    taker_arg args[TAKERS];
    pthread_t th[TAKERS];
    for (int i = 0; i < TAKERS; i++) {
        args[i] = (taker_arg){ .id = i, .met = &met, .got = got,
                               .shared = &shared };
        STM_ASSERT_EQ(pthread_create(&th[i], NULL, taker_worker, &args[i]), 0);
    }
    for (int i = 0; i < TAKERS; i++) pthread_join(th[i], NULL);
    STM_ASSERT_EQ(atomic_load(&shared), 0);
    /* No round starts before the last one's records are all left. */
    STM_ASSERT_EQ(stm_ebr_thread_count(), (uint32_t)TAKERS);
}

/* ------------------------------------------------------------------------- */
/* stm_ebr_settle.                                                            */
/* ------------------------------------------------------------------------- */

#define A_MINUTE 60000000000ull

/* Another thread's pin, held until it is told to leave and `linger_us` more. */
typedef struct {
    _Atomic bool pinned, leave;
    unsigned     linger_us;
} pin_holder;

static void *hold_a_pin(void *arg) {
    pin_holder *p = arg;
    stm_ebr_thread *t = stm_ebr_register();
    if (!t) return (void *)1;
    stm_ebr_enter(t);
    atomic_store(&p->pinned, true);
    while (!atomic_load(&p->leave)) usleep(200);
    usleep(p->linger_us);
    stm_ebr_exit(t);
    stm_ebr_thread_free(t);
    return NULL;
}

static uint64_t retire_some(int n, stm_ebr_destructor destroy) {
    for (int i = 0; i < n; i++) {
        int *obj = malloc(sizeof *obj);
        STM_ASSERT(obj != NULL);
        STM_ASSERT_OK(stm_ebr_retire(obj, destroy));
    }
    return stm_ebr_current_epoch();
}

STM_TEST(ebr_settle_waits_for_a_pinned_reader) {
    reset_and_init();
    STM_ASSERT(stm_ebr_settle(retire_some(3, count_destroy), 0u));    /* nobody pinned */
    STM_ASSERT_EQ(atomic_load(&g_freed), 3);

    pin_holder p = { .linger_us = 20000 };
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, hold_a_pin, &p), 0);
    while (!atomic_load(&p.pinned)) usleep(200);
    const uint64_t epoch = retire_some(5, count_destroy);
    STM_ASSERT(!stm_ebr_settle(epoch, 0u));
    const uint64_t begun = stm_mono_ns();
    STM_ASSERT(!stm_ebr_settle(epoch, 5000000u));            /* as long as it was told */
    STM_ASSERT(stm_mono_ns() - begun >= 5000000u);
    STM_ASSERT_EQ(atomic_load(&g_freed), 3);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 5u);

    atomic_store(&p.leave, true);                            /* in a while */
    STM_ASSERT(stm_ebr_settle(epoch, A_MINUTE));
    STM_ASSERT_EQ(atomic_load(&g_freed), 8);
    STM_ASSERT_EQ(stm_ebr_pending_retires(), 0u);
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
}

/* Readers come and go so that there is always one, and each look moves the
 * epoch by one. The looks add up, for they ask for the same epoch. */
STM_TEST(ebr_settle_gets_there_among_readers_that_come_and_go) {
    reset_and_init();
    stm_ebr_thread *t = stm_ebr_register();
    stm_ebr_enter(t);
    const uint64_t epoch = retire_some(1, count_destroy);
    STM_ASSERT(!stm_ebr_settle(epoch, 0u));
    stm_ebr_heartbeat(t);
    STM_ASSERT(!stm_ebr_settle(epoch, 0u));
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);
    stm_ebr_heartbeat(t);
    STM_ASSERT(stm_ebr_settle(epoch, 0u));
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);
    stm_ebr_exit(t);
    stm_ebr_thread_free(t);
}

static _Atomic bool g_destroying, g_destroy_on;

static void destroy_when_told(void *ptr) {
    atomic_store(&g_destroying, true);
    while (!atomic_load(&g_destroy_on)) usleep(200);
    count_destroy(ptr);
}

static void *advance_three_times(void *arg) {
    (void)arg;
    for (int i = 0; i < 3; i++) (void)stm_ebr_try_advance();
    return NULL;
}

/* The epoch is where it has to be before the last destructor has run, on
 * whichever thread. Settled is once that is over. */
STM_TEST(ebr_settle_is_true_only_behind_the_last_destructor) {
    reset_and_init();
    atomic_store(&g_destroying, false);
    atomic_store(&g_destroy_on, false);
    const uint64_t epoch = retire_some(1, destroy_when_told);
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, advance_three_times, NULL), 0);
    while (!atomic_load(&g_destroying)) usleep(200);
    STM_ASSERT(stm_ebr_epoch_reclaimable(epoch));
    STM_ASSERT(!stm_ebr_settle(epoch, 5000000u));
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);
    atomic_store(&g_destroy_on, true);
    STM_ASSERT(stm_ebr_settle(epoch, A_MINUTE));
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
}

static struct { pin_holder pin; pthread_t reader, other; } g_between;

/* Between settle's two looks the reader that held the epoch back goes, and
 * another thread moves it to where settle waits for it to be. */
static void another_gets_there(void) {
    stm_ebr_set_settled_hook_for_test(NULL);
    atomic_store(&g_between.pin.leave, true);
    STM_ASSERT_EQ(pthread_join(g_between.reader, NULL), 0);
    STM_ASSERT_EQ(pthread_create(&g_between.other, NULL, advance_three_times, NULL), 0);
    while (!atomic_load(&g_destroying)) usleep(200);
}

STM_TEST(ebr_settle_is_not_true_for_a_destructor_that_began_between_its_looks) {
    reset_and_init();
    atomic_store(&g_destroying, false);
    atomic_store(&g_destroy_on, false);
    memset(&g_between, 0, sizeof g_between);
    const uint64_t epoch = retire_some(1, destroy_when_told);
    (void)stm_ebr_try_advance();
    /* Pinned here, the reader lets one more advance through and no other. */
    STM_ASSERT_EQ(pthread_create(&g_between.reader, NULL, hold_a_pin, &g_between.pin), 0);
    while (!atomic_load(&g_between.pin.pinned)) usleep(200);
    stm_ebr_set_settled_hook_for_test(another_gets_there);
    STM_ASSERT(!stm_ebr_settle(epoch, 0u));
    STM_ASSERT(atomic_load(&g_destroying));              /* it did come between */
    STM_ASSERT_EQ(atomic_load(&g_freed), 0);
    atomic_store(&g_destroy_on, true);
    STM_ASSERT(stm_ebr_settle(epoch, A_MINUTE));
    STM_ASSERT_EQ(atomic_load(&g_freed), 1);
    STM_ASSERT_EQ(pthread_join(g_between.other, NULL), 0);
}

STM_TEST_MAIN("ebr")
