/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Epoch-based reclamation.
 *
 * Design (from ARCHITECTURE section 3.6, refined by specs/concurrency.tla):
 *
 *   global.current_epoch        atomic uint64, starts at 1
 *   global.threads              atomic head of thread_state linked list
 *   global.retired[3]           three Treiber stacks, keyed by (epoch % 3)
 *
 *   thread_state.local_epoch    atomic uint64; INACTIVE (0) when not in an op,
 *                               the global_epoch value they entered at, or
 *                               VACANT while no thread owns the record.
 *   thread_state.next           singly-linked next pointer; a record stays
 *                               listed, and the next thread takes it over.
 *
 *   retired_object.ptr          pointer to reclaim.
 *   retired_object.destructor   called once when reclamation fires.
 *   retired_object.next         next in the Treiber stack.
 *
 * Invariants (exercised by tests/test_ebr.c; proved at small scope by
 * specs/concurrency.tla):
 *
 *   (A) A thread inside its enter/exit window has local_epoch >= some past
 *       global_epoch. It observes a state no older than its snapshot.
 *
 *   (B) No retired object's destructor fires while any thread's local_epoch
 *       < the retirement epoch — the advance gate ensures this.
 *
 *   (C) Every retired object is freed at most once (Treiber stack is
 *       drained atomically into a thread-local list, then processed).
 *
 *   (D) One thread at a time advances the epoch and frees what that lets go
 *       (`advancing`), as AdvanceEpoch is one step in the models. So the
 *       epoch stands while a stolen list is being freed, and three advances
 *       from a retire, the last one over, have freed it (stm_ebr_settle).
 *
 * Memory model: we use seq_cst atomics throughout this initial
 * implementation. Phase 9 tuning will relax to acquire/release where
 * safe per ARCHITECTURE §3.6's memory-barrier remarks.
 */
#include <stratum/ebr.h>
#include <stratum/ebr_testing.h>
#include <stratum/monoclock.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define INACTIVE          0u
#define VACANT            (~(uint64_t)0)       /* above every epoch */

/* Bounded rounds for stm_ebr_drain. Each round's try_advance moves the epoch
 * +1 when quiescent and reclaims two epochs back, so a handful clears anything
 * retired at or before drain entry; the extra headroom absorbs the +2 reclaim
 * distance with margin. Cheap short thread-list walks. */
#define STM_EBR_DRAIN_ROUNDS 16

/* What is retired at epoch r is freed on the advance from r + 2 to r + 3. */
#define STM_EBR_GRACE 3u

/* stm_ebr_settle's naps between its looks at a pinned reader. */
#define STM_EBR_NAP_MIN_NS   10000ull
#define STM_EBR_NAP_MAX_NS 1000000ull

/* Each thread's record owns 128 bytes, so no two threads' records share a
 * line: an Apple M line is 128 bytes, and x86's adjacent-line prefetcher
 * pairs 64-byte lines (src/util/rwlock.c's stripes use the same size). */
#define STM_CACHELINE_PAD 128

struct stm_ebr_thread {
    _Atomic uint64_t  local_epoch;
    /* The owner's alone: no other thread reads it. It counts on from one
     * owner to the next, so a handle and a number never name two pins. */
    uint64_t          pin_gen;
    struct stm_ebr_thread *next;
    /* Pad to the full stride. */
    char _pad[STM_CACHELINE_PAD
              - sizeof(_Atomic uint64_t)
              - sizeof(uint64_t)
              - sizeof(struct stm_ebr_thread *)];
};
_Static_assert(sizeof(struct stm_ebr_thread) == STM_CACHELINE_PAD,
               "an EBR thread record fills its whole stride");

typedef struct retired_obj {
    void                  *ptr;
    stm_ebr_destructor     destructor;
    uint64_t               retire_epoch;   /* epoch at which this was retired */
    struct retired_obj    *next;
} retired_obj;

struct ebr_global {
    _Atomic uint64_t               current_epoch;
    _Atomic(struct stm_ebr_thread *) threads;        /* lock-free list head */
    _Atomic(retired_obj *)         retired[3];       /* Treiber stacks */
    _Atomic uint32_t               thread_count;
    _Atomic uint64_t               pending_retires;  /* those in the buckets, and those on
                                                        * their way in or out */
    _Atomic bool                   advancing;        /* a thread is in try_advance */
    _Atomic bool                   initialized;
};

static struct ebr_global g;
static pthread_once_t    g_init_once = PTHREAD_ONCE_INIT;

/* ========================================================================= */
/* Initialization.                                                            */
/* ========================================================================= */

static void init_once_impl(void)
{
    atomic_store(&g.current_epoch, 1);
    atomic_store(&g.threads, NULL);
    for (int i = 0; i < 3; i++) atomic_store(&g.retired[i], NULL);
    atomic_store(&g.thread_count, 0);
    atomic_store(&g.pending_retires, 0);
    atomic_store(&g.advancing, false);
    atomic_store(&g.initialized, true);
}

stm_status stm_ebr_init(void)
{
    pthread_once(&g_init_once, init_once_impl);
    return STM_OK;
}

/* ========================================================================= */
/* Thread registration.                                                       */
/* ========================================================================= */

stm_ebr_thread *stm_ebr_register(void)
{
    if (!atomic_load(&g.initialized)) {
        stm_status s = stm_ebr_init();
        if (s != STM_OK) return NULL;
    }

    /* A record a thread has left, if there is one: a daemon starts a thread
     * per connection, and each would otherwise leave its record on the list
     * every advance walks. */
    for (stm_ebr_thread *t = atomic_load(&g.threads); t; t = t->next) {
        uint64_t left = VACANT;
        if (atomic_load(&t->local_epoch) == VACANT &&
            atomic_compare_exchange_strong(&t->local_epoch, &left, INACTIVE))
            return t;
    }

    /* C11 aligned_alloc requires size to be a multiple of alignment; macOS
     * libc enforces this strictly. Use posix_memalign which has no such
     * constraint. */
    void *raw = NULL;
    if (posix_memalign(&raw, STM_CACHELINE_PAD, sizeof(stm_ebr_thread)) != 0)
        return NULL;
    stm_ebr_thread *t = raw;
    memset(t, 0, sizeof *t);
    atomic_init(&t->local_epoch, INACTIVE);

    /* CAS prepend onto g.threads. */
    stm_ebr_thread *old_head = atomic_load(&g.threads);
    do {
        t->next = old_head;
    } while (!atomic_compare_exchange_weak(&g.threads, &old_head, t));

    atomic_fetch_add(&g.thread_count, 1);
    return t;
}

void stm_ebr_thread_free(stm_ebr_thread *t)
{
    if (!t) return;
    /* The record stays listed (an unlink would race a try_advance walking
     * past it) for the next register: once this store is made it may be
     * another thread's, so nothing of it is touched after. */
    atomic_store(&t->local_epoch, VACANT);
}

/* ------------------------------------------------------------------------- */
/* Per-thread handle cache (moved here from fs.c so the subsystem write       */
/* funnels can grab the same handle the fs read ops use — one handle per      */
/* real thread). Lazily registers on first use; the key destructor releases   */
/* at thread exit (safe outside an enter/exit pair). The pthread_key leaks at  */
/* process exit, which is fine.                                               */
/* ------------------------------------------------------------------------- */

static pthread_key_t  g_current_key;
static pthread_once_t g_current_key_once = PTHREAD_ONCE_INIT;

static void current_key_destructor(void *handle)
{
    if (handle) stm_ebr_thread_free((stm_ebr_thread *)handle);
}

static void current_key_init(void)
{
    (void)pthread_key_create(&g_current_key, current_key_destructor);
}

stm_ebr_thread *stm_ebr_thread_current(void)
{
    pthread_once(&g_current_key_once, current_key_init);
    stm_ebr_thread *t = (stm_ebr_thread *)pthread_getspecific(g_current_key);
    if (t != NULL) return t;
    t = stm_ebr_register();
    if (t == NULL) return NULL;
    if (pthread_setspecific(g_current_key, t) != 0) {
        stm_ebr_thread_free(t);
        return NULL;
    }
    return t;
}

/* ========================================================================= */
/* Enter / exit.                                                              */
/* ========================================================================= */

void stm_ebr_enter(stm_ebr_thread *t)
{
    uint64_t e = atomic_load(&g.current_epoch);
    t->pin_gen++;
    /* Seq-cst store ensures a later retirer's load sees our local_epoch. */
    atomic_store(&t->local_epoch, e);
    /* RC-1 audit F1: the pin-publish is a same-thread StoreLoad edge --
     * the local_epoch store must be globally visible BEFORE this thread's
     * first subsequent shared load can observe a retirable object, or
     * can_advance() misses the pin and reclaims under the reader. A
     * consumer whose loads are seq_cst (LDAR on arm64 -- the engine's
     * idiom) gets that ordering from the STLR->LDAR RCsc pairing, but a
     * consumer using memory_order_acquire loads may get LDAPR on
     * FEAT_LRCPC cores (Apple M-series), and STLR->LDAPR is deliberately
     * UNORDERED. Fence here once so EVERY consumer is correct regardless
     * of its own load orderings; reclamation safety must not rest on
     * which load instruction a compiler picks. */
    atomic_thread_fence(memory_order_seq_cst);
}

void stm_ebr_exit(stm_ebr_thread *t)
{
    atomic_store(&t->local_epoch, INACTIVE);
}

void stm_ebr_heartbeat(stm_ebr_thread *t)
{
    stm_ebr_exit(t);
    stm_ebr_enter(t);
}

uint64_t stm_ebr_pin_gen(const stm_ebr_thread *t)
{
    if (atomic_load_explicit(&t->local_epoch, memory_order_relaxed) == INACTIVE)
        return 0;
    return t->pin_gen;
}

uint64_t stm_ebr_pin_epoch(const stm_ebr_thread *t)
{
    return atomic_load_explicit(&t->local_epoch, memory_order_relaxed);
}

/* ========================================================================= */
/* Retire + advance.                                                          */
/* ========================================================================= */

#ifdef STRATUM_BUILD_TESTING_HOOKS
static void (*retire_hook)(void);
static void (*advance_hook)(void);
static void (*settled_hook)(void);

void stm_ebr_set_retire_hook_for_test(void (*hook)(void)) { retire_hook = hook; }
void stm_ebr_set_advance_hook_for_test(void (*hook)(void)) { advance_hook = hook; }
void stm_ebr_set_settled_hook_for_test(void (*hook)(void)) { settled_hook = hook; }

#define EBR_RETIRE_SEAM() do { if (retire_hook) retire_hook(); } while (0)
#define EBR_ADVANCE_SEAM() do { if (advance_hook) advance_hook(); } while (0)
#define EBR_SETTLED_SEAM() do { if (settled_hook) settled_hook(); } while (0)
#else
#define EBR_RETIRE_SEAM() (void)0
#define EBR_ADVANCE_SEAM() (void)0
#define EBR_SETTLED_SEAM() (void)0
#endif

stm_status stm_ebr_retire(void *ptr, stm_ebr_destructor destructor)
{
    if (!ptr || !destructor) return STM_EINVAL;
    /* The first init resets the buckets: it runs before any record lands
     * in one. */
    if (!atomic_load(&g.initialized)) {
        stm_status s = stm_ebr_init();
        if (s != STM_OK) return s;
    }

    retired_obj *r = malloc(sizeof *r);
    if (!r) return STM_ENOMEM;
    r->ptr          = ptr;
    r->destructor   = destructor;

    uint64_t e = atomic_load(&g.current_epoch);
    r->retire_epoch = e;
    int bucket = (int)(e % 3);

    /* Counted first: once it is in the bucket another thread may free it and
     * take it off the count. */
    atomic_fetch_add(&g.pending_retires, 1);
    EBR_RETIRE_SEAM();

    /* CAS prepend. */
    retired_obj *old_head = atomic_load(&g.retired[bucket]);
    do {
        r->next = old_head;
    } while (!atomic_compare_exchange_weak(&g.retired[bucket], &old_head, r));
    return STM_OK;
}

/*
 * Examine all thread records; if every local_epoch is INACTIVE, VACANT or
 * ≥ global_epoch, it's safe to advance.
 *
 * Uses a single walk (no double-sampling). A thread entering during the
 * walk may publish local_epoch == current_epoch after we've read their
 * slot; that's fine because the advance is still safe (they would see the
 * current epoch's state, never an older retirement).
 */
static bool can_advance(uint64_t current)
{
    for (stm_ebr_thread *t = atomic_load(&g.threads); t; t = t->next) {
        uint64_t le = atomic_load(&t->local_epoch);
        if (le != INACTIVE && le < current) return false;
    }
    return true;
}

/*
 * Atomically snatch the retired list at bucket `b`. After this, the bucket
 * is empty; subsequent retires prepend to the cleared head (possibly
 * targeting the same bucket if another thread advances the epoch quickly).
 */
static retired_obj *steal_bucket(int b)
{
    retired_obj *head = atomic_exchange(&g.retired[b], NULL);
    return head;
}

/*
 * Drain stolen list `head`, freeing only records whose retire_epoch is
 * safe (< safe_before). Records not yet safe — retired in the epoch that
 * has just begun, whose bucket this is too — are pushed back onto the
 * bucket's stack for a future drain.
 */
static int drain_list_filtered(retired_obj *head, int bucket, uint64_t safe_before)
{
    int freed = 0;
    while (head) {
        retired_obj *next = head->next;
        if (head->retire_epoch < safe_before) {
            head->destructor(head->ptr);
            free(head);
            freed++;
        } else {
            /* Push back onto the bucket. Rare: it was retired between the
             * advance and the steal. */
            retired_obj *h = atomic_load(&g.retired[bucket]);
            do {
                head->next = h;
            } while (!atomic_compare_exchange_weak(&g.retired[bucket], &h, head));
        }
        head = next;
    }
    return freed;
}

/* Unfiltered drain for shutdown. */
static int drain_list_all(retired_obj *head)
{
    int n = 0;
    while (head) {
        retired_obj *next = head->next;
        head->destructor(head->ptr);
        free(head);
        head = next;
        n++;
    }
    return n;
}

/* One advance, if no reader lags. The caller has g.advancing. */
static int advance_once(void)
{
    uint64_t e = atomic_load(&g.current_epoch);

    if (!can_advance(e)) return 0;
    atomic_store(&g.current_epoch, e + 1);
    EBR_ADVANCE_SEAM();

    /* We advanced from e to e+1. Reclaim bucket (e - 2) mod 3 — two
     * epochs behind. When e < 2 there's nothing retired yet at that depth.
     * We use unsigned modular arithmetic: (e - 2) mod 3 for e >= 2. */
    if (e < 2) return 0;
    int bucket = (int)((e - 2) % 3);

    /* Only free records whose retire_epoch < e - 1 (i.e. records retired at
     * epoch e-2 or earlier). After the advance the current_epoch is e+1,
     * so objects retired at e-2 have satisfied the "2 epochs behind" rule.
     * One retired since then lands in this same bucket with retire_epoch
     * == e+1 and gets put back. */
    uint64_t safe_before = e - 1;
    retired_obj *to_free = steal_bucket(bucket);
    int freed = drain_list_filtered(to_free, bucket, safe_before);

    if (freed > 0) atomic_fetch_sub(&g.pending_retires, (uint64_t)freed);
    return freed;
}

int stm_ebr_try_advance(void)
{
    /* Another thread at it does what there is to do. */
    bool idle = false;
    if (atomic_load(&g.advancing) ||
        !atomic_compare_exchange_strong(&g.advancing, &idle, true))
        return 0;
    int freed = advance_once();
    atomic_store(&g.advancing, false);
    return freed;
}

/* Whether what was retired up to the epoch `until` - STM_EBR_GRACE is freed.
 * The advance to `until` frees the last of it behind its store of the epoch,
 * so at `until` itself nobody may be at that still; the next advance begins
 * only once it is done. */
static bool settled(uint64_t until)
{
    /* The epoch first. Another thread may get to `until` between the two looks
     * and be at the destructors: a flag seen down before that, and the epoch
     * after it, would pass for all of it freed. */
    uint64_t e = atomic_load(&g.current_epoch);
    EBR_SETTLED_SEAM();
    return e > until || (e == until && !atomic_load(&g.advancing));
}

bool stm_ebr_settle(uint64_t epoch, uint64_t wait_ns)
{
    if (!atomic_load(&g.initialized)) return true;
    const uint64_t until = epoch + STM_EBR_GRACE;
    const uint64_t begun = stm_mono_ns();
    for (uint64_t nap = STM_EBR_NAP_MIN_NS;;) {
        for (unsigned i = 0; i < STM_EBR_GRACE; i++) (void)stm_ebr_try_advance();
        if (settled(until)) return true;
        const uint64_t gone = stm_mono_ns() - begun;
        if (gone >= wait_ns) return false;
        const uint64_t left = wait_ns - gone;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)(nap < left ? nap : left) };
        (void)nanosleep(&ts, NULL);
        nap = 2u * nap < STM_EBR_NAP_MAX_NS ? 2u * nap : STM_EBR_NAP_MAX_NS;
    }
}

/*
 * Bounded terminal reclaim for a quiescent teardown (index close / unmount).
 *
 * Drives the ordinary try_advance path a fixed, bounded number of rounds.
 * Unlike stm_ebr_shutdown this is ALWAYS safe: try_advance never frees an
 * object a live reader could still reach -- a lagging reader simply leaves
 * its (still-reachable) object pending, and drain returns having reclaimed
 * only what was epoch-safe. Without this, the objects retired at the LAST
 * close have nothing left to drive the epoch forward, so they sit in the
 * global buckets until process exit (stm_ebr_shutdown, which has no
 * production caller) -- the trailing residue LSan flags at exit.
 *
 * Not a substitute for shutdown: it does not free thread registrations and
 * does not force-reclaim past a pinned reader. It closes the common
 * quiescent-teardown residue; a reader pinned exactly across the final close
 * (then a fully idle process) leaves a bounded remainder for shutdown.
 */
void stm_ebr_drain(void)
{
    for (int round = 0; round < STM_EBR_DRAIN_ROUNDS; round++)
        (void)stm_ebr_try_advance();
}

/* ========================================================================= */
/* Observability.                                                             */
/* ========================================================================= */

uint64_t stm_ebr_current_epoch(void)
{
    return atomic_load(&g.current_epoch);
}

bool stm_ebr_epoch_reclaimable(uint64_t retire_epoch)
{
    return atomic_load(&g.current_epoch) >= retire_epoch + STM_EBR_GRACE;
}

uint64_t stm_ebr_pending_retires(void)
{
    return atomic_load(&g.pending_retires);
}

uint32_t stm_ebr_thread_count(void)
{
    return atomic_load(&g.thread_count);
}

/* ========================================================================= */
/* Shutdown.                                                                  */
/* ========================================================================= */

void stm_ebr_shutdown(void)
{
    /* Drain all buckets unconditionally (caller promises no threads are
     * using EBR). */
    for (int b = 0; b < 3; b++) {
        retired_obj *head = steal_bucket(b);
        (void)drain_list_all(head);
    }

    /* Free EVERY thread entry, owned or vacant -- shutdown is
     * process-teardown-only (see ebr.h); there is no liveness check,
     * and a surviving thread's TLS-cached handle dangles after this
     * (R175 F6 / round-2 F1). */
    stm_ebr_thread *t = atomic_load(&g.threads);
    atomic_store(&g.threads, NULL);
    while (t) {
        stm_ebr_thread *next = t->next;
        free(t);
        t = next;
    }
    atomic_store(&g.thread_count, 0);
    atomic_store(&g.pending_retires, 0);
    atomic_store(&g.current_epoch, 1);
    atomic_store(&g.advancing, false);
    atomic_store(&g.initialized, false);
    /* Reset the pthread_once barrier so the next init actually runs. */
    static const pthread_once_t fresh_once = PTHREAD_ONCE_INIT;
    g_init_once = fresh_once;
}
