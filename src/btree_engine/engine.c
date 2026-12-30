/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * btree_engine — public API: lifecycle, descent, insert / split,
 * lookup, commit, scan, verify.
 *
 * See include/stratum/btree_engine.h for the contract and
 * docs/reference/24-btree-engine.md for the as-built reference.
 *
 * The B+tree mechanics:
 *  - descent routes a key through internal pivots to its leaf;
 *  - insert is bottom-up — node_insert recurses to the leaf, mutates
 *    it, and returns an optional (separator, right-sibling) split that
 *    the parent splices in, splitting in turn if it overflows;
 *  - a root split grows a fresh root level.
 *
 * Every node on a mutated root-to-leaf path is marked dirty; commit
 * walks bottom-up, writing each dirty node to a fresh paddr and
 * skipping clean subtrees entirely.
 *
 * Commit is incremental and three-phase (9.6-impl-2): a flush writes
 * the dirty nodes and records every node's superseded + fresh paddr;
 * a finalize publishes the new root and deferred-frees the superseded
 * paddrs; an abort discards the flush, deferred-frees the fresh
 * paddrs, and reverts to the previous durable root — the crash-revert
 * path. The model is specs/btree.tla (WriteNode / FinalCommit /
 * Crash + DurableTreeWellFormed / CommittedTreeMerkleConsistent /
 * FreedNodesNotReachable).
 */

#include "engine_internal.h"
#include <stratum/btree_engine_testing.h>

#include <stratum/ebr.h>
#include <stratum/monoclock.h>

#include <errno.h>
#include <sched.h>
#include <time.h>

#include <stratum/bootstrap.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The engine node is exactly one bootstrap-allocator node (4 × 4 KiB). */
_Static_assert(STM_BTREE_ENGINE_NODE_SIZE == STM_BOOTSTRAP_NODE_BLOCKS * 4096u,
               "engine node size must equal one bootstrap node");
_Static_assert(STM_BTREE_ENGINE_NODE_SIZE >= STM_BTNODE_MIN_SIZE,
               "engine node must fit a btnode header + csum");
_Static_assert(ENG_MAX_ITEM_BYTES > STM_BTNODE_ENTRY_HDR_SIZE,
               "max entry must admit at least a zero-length key + value");

/* Result of a node split bubbling up to its parent. */
typedef struct {
    bool      happened;
    eng_node *right;        /* the new right sibling */
    uint8_t  *sep_key;      /* owned — ownership passes to the splice */
    uint32_t  sep_len;
} split_result;

/* Pending-commit bookkeeping — defined in the Commit section below;
 * forward-declared so stm_btree_engine_destroy can implicitly abort a
 * flushed-but-unfinalized commit. */
static void pending_reset(eng_pending *p);
static void pending_free_paddrs(stm_btree_engine *eng,
                                 const paddr_vec *v, uint64_t free_gen);

/* 9.8-LF-2: load_root is the single materialisation chokepoint for
 * eng->root + eng->mvcc_root; forward-declared so stm_btree_engine_open
 * can eager-warm post-engine_alloc. Defined in the Node loading section. */
static stm_status load_root(stm_btree_engine *eng, eng_node **out);
/* Commit-bound debt -- defined at the end of the file. */
static stm_status engine_debt_get_locked(stm_btree_engine *eng,
                                         stm_btree_engine_debt *out);
static void acct_adopt(stm_btree_engine *eng, const eng_pending *acct);
static void acct_left_out(stm_btree_engine *eng);
/* 9.8-BE (chunk 7b): the on-disk-buffer read consult — defined with the
 * concurrent-lookup block; the serial lookup above it also calls it. */
static stm_status buffer_resolve_for_key(const eng_node *n,
                                          const void *key, size_t key_len,
                                          uint32_t *out_kind,
                                          void **out_value,
                                          size_t *out_value_len);
/* 9.8-BE-prepend: the chain read consult (SEALED-aware) + the cache
 * drop — both defined later; the serial lookup / the mini-
 * consolidation call them from above. */
static stm_status chain_resolve_for_key(const eng_node *n,
                                         const void *key, size_t key_len,
                                         uint32_t *out_kind,
                                         void **out_value,
                                         size_t *out_value_len,
                                         bool *out_sealed);
static void cache_reset(stm_btree_engine *eng);
static void walk_drop(stm_btree_engine *eng);
static void node_free_recursive_cb(void *p);

/* Where `paddr` stands among what is left out; left_out.n: it does not. */
static uint32_t left_out_at(const stm_btree_engine *eng, uint64_t paddr)
{
    uint32_t i = 0;
    while (i < eng->left_out.n && eng->left_out.v[i] != paddr) i++;
    return i;
}

static bool is_left_out(const stm_btree_engine *eng, uint64_t paddr)
{
    return left_out_at(eng, paddr) < eng->left_out.n;
}

static stm_status leave_out(stm_btree_engine *eng, uint64_t paddr, uint64_t gen)
{
    if (is_left_out(eng, paddr)) return STM_ECORRUPT;
    const stm_status s = paddr_vec_push(&eng->left_out, paddr, gen);
    return s == STM_OK ? STM_ECORRUPT : s;
}

/* `n` of them from `i` on are left out no more. */
static void left_out_drop(stm_btree_engine *eng, uint32_t i, uint32_t n)
{
    paddr_vec *l = &eng->left_out;
    if (i >= l->n || n == 0u) return;
    memmove(l->v + i, l->v + i + n, (size_t)(l->n - i - n) * sizeof *l->v);
    memmove(l->born + i, l->born + i + n, (size_t)(l->n - i - n) * sizeof *l->born);
    l->n -= n;
    if (i < eng->left_ripe)
        eng->left_ripe -= n < eng->left_ripe - i ? n : eng->left_ripe - i;
}

/* A sector that cannot be read is damage too, on a device that reads. */
static bool read_is_damage(stm_status s)
{
    return s == STM_ECORRUPT || s == STM_EBADTAG || s == STM_EIO;
}

/* eng_node_read; for a tree that goes past what does not read, a node damaged at two
 * readings is left out from then on (STM_ECORRUPT), whatever the medium says later:
 * what is counted, claimed and measured without it has to hold until a cut takes
 * it out. A cut is for good, so a device that answers no read decides nothing: its
 * STM_EIO is the op's. It is asked after each reading, and the second one so comes
 * from a device that had read something since the first. */
static stm_status node_read(stm_btree_engine *eng, uint64_t paddr, uint64_t gen,
                            const uint8_t csum[STM_BTNODE_CSUM_SIZE],
                            eng_node **out)
{
    if (!eng->past) return eng_node_read(eng, paddr, gen, csum, out);
    if (paddr != eng->looks && is_left_out(eng, paddr)) return STM_ECORRUPT;
    for (int reading = 0; reading < 2; reading++) {
        const stm_status r = eng_node_read(eng, paddr, gen, csum, out);
        if (!read_is_damage(r)) return r;
        if (eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) return r;
    }
    return leave_out(eng, paddr, gen);
}

#define ENG_UNREAD_NS (UINT64_C(10) * 1000000000u)

#ifdef STRATUM_BUILD_TESTING_HOOKS
static _Atomic(uint64_t) unread_ns = ENG_UNREAD_NS;

void stm_btree_engine_set_unread_kept_for_test(uint64_t ns)
{
    atomic_store_explicit(&unread_ns, ns != UINT64_MAX ? ns : ENG_UNREAD_NS,
                          memory_order_relaxed);
}
#endif

/* Why the node did not read a moment ago, or STM_OK. Caller holds serial_mu. */
static stm_status unread_why(const stm_btree_engine *eng, uint64_t paddr, uint64_t gen)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    const uint64_t kept = atomic_load_explicit(&unread_ns, memory_order_relaxed);
#else
    const uint64_t kept = ENG_UNREAD_NS;
#endif
    for (uint32_t i = 0; i < ENG_UNREAD_KEPT; i++) {
        const eng_unread *u = &eng->unread[i];
        if (u->why == STM_OK || u->paddr != paddr || u->gen != gen) continue;
        if (u->at > atomic_load_explicit(&eng->unread_since, memory_order_acquire) &&
            stm_mono_ns() - u->at < kept) return u->why;
    }
    return STM_OK;
}

/* Caller holds serial_mu. */
static void unread_note(stm_btree_engine *eng, uint64_t paddr, uint64_t gen, stm_status why)
{
    if (!read_is_damage(why)) return;
    uint32_t at = eng->unread_next;
    for (uint32_t i = 0; i < ENG_UNREAD_KEPT; i++)
        if (eng->unread[i].paddr == paddr) at = i;
    if (at == eng->unread_next) eng->unread_next = (at + 1u) % ENG_UNREAD_KEPT;
    eng->unread[at] = (eng_unread){ .paddr = paddr, .gen = gen, .at = stm_mono_ns(), .why = why };
}

bool stm_btree_engine_asks_again(stm_btree_engine *eng, stm_status why)
{
    if (!eng || !read_is_damage(why)) return false;
    atomic_store_explicit(&eng->unread_since, stm_mono_ns(), memory_order_release);
    return !eng->vt->ask_again || eng->vt->ask_again(eng->vt_ctx, 0u, why);
}

/* Window waits run on CLOCK_MONOTONIC, so a step of the wall clock neither
 * stretches nor cuts them; macOS has no condattr clock and takes a
 * relative timeout instead (serial_wait_window). */
static int window_cv_init(pthread_cond_t *cv)
{
#if defined(__APPLE__)
    return pthread_cond_init(cv, NULL);
#else
    pthread_condattr_t a;
    int rc = pthread_condattr_init(&a);
    if (rc != 0) return rc;
    rc = pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    if (rc == 0) rc = pthread_cond_init(cv, &a);
    (void)pthread_condattr_destroy(&a);
    return rc;
#endif
}

/* ========================================================================= */
/* Lifecycle.                                                                  */
/* ========================================================================= */

#ifdef STRATUM_BUILD_TESTING_HOOKS
static _Atomic(uint64_t) engine_serial_next;   /* the pin check's serials */
#endif

static stm_status engine_alloc(const stm_btree_store_vtable *vt, void *vt_ctx,
                                const stm_btree_crypt_ctx *cx, uint64_t tree_id,
                                stm_btree_engine **out)
{
    if (!vt || !vt->reserve || !vt->write || !vt->read) return STM_EINVAL;
    if (!stm_btree_crypt_ctx_ok(cx))                    return STM_EINVAL;
    if (!out)                                           return STM_EINVAL;

    stm_btree_engine *eng = calloc(1, sizeof *eng);
    if (!eng) return STM_ENOMEM;
    eng->vt      = vt;
    eng->vt_ctx  = vt_ctx;
    eng->cx      = *cx;          /* metadata_key pointer borrowed */
    eng->tree_id = tree_id;
    eng_cache_init(&eng->cache);
    /* 9.8-LF-1: concurrency substrate. commit_mu serialises future
     * three-phase commits (LF-2 wires it around the mvcc_root CAS);
     * next_delta_seq is the engine-wide monotonic source for delta
     * seq numbers (LF-BE-prepend's CAS-prepend site reads it). */
    if (pthread_mutex_init(&eng->commit_mu, NULL) != 0) {
        eng_cache_destroy(&eng->cache);
        free(eng);
        return STM_ENOMEM;
    }
    /* P9.5-PARALLEL-3 fix: serial-path mutual exclusion (see engine_internal.h). */
    if (pthread_mutex_init(&eng->serial_mu, NULL) != 0) {
        pthread_mutex_destroy(&eng->commit_mu);
        eng_cache_destroy(&eng->cache);
        free(eng);
        return STM_ENOMEM;
    }
    if (window_cv_init(&eng->window_cv) != 0) {
        pthread_mutex_destroy(&eng->serial_mu);
        pthread_mutex_destroy(&eng->commit_mu);
        eng_cache_destroy(&eng->cache);
        free(eng);
        return STM_ENOMEM;
    }
    atomic_init(&eng->next_delta_seq, (uint64_t)0);
    /* 9.8-LF-2: mvcc_root is NULL until the in-memory root materialises.
     * engine_create publishes the empty leaf immediately; engine_open
     * leaves it NULL and the first descent — serial-path (load_root via
     * lookup/insert/etc.) OR concurrent-path (slow-warm path inside
     * stm_btree_engine_lookup_concurrent) — publishes via load_root. */
    atomic_init(&eng->mvcc_root, (eng_node *)NULL);
    atomic_init(&eng->publish_seq, (uint64_t)0);
    atomic_init(&eng->retired, false);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    eng->serial = atomic_fetch_add_explicit(&engine_serial_next, 1,
                                            memory_order_relaxed) + 1;
#endif
    /* 9.8-BE-prepend: the sticky concurrent-regime latch (see
     * engine_internal.h). */
    atomic_init(&eng->concurrent_regime, false);
    *out = eng;
    return STM_OK;
}

stm_status stm_btree_engine_create(const stm_btree_store_vtable *vt,
                                    void *vt_ctx,
                                    const stm_btree_crypt_ctx *cx,
                                    uint64_t tree_id,
                                    stm_btree_engine **out_eng)
{
    stm_btree_engine *eng = NULL;
    stm_status s = engine_alloc(vt, vt_ctx, cx, tree_id, &eng);
    if (s != STM_OK) return s;

    eng->root = eng_node_new_leaf();       /* fresh empty-leaf root, dirty */
    if (!eng->root) {
        /* engine_alloc initialised the cache + commit_mu; full teardown
         * required to symmetric-destroy both. NULL-safe + partial-init
         * tolerant (R169 P1-1). */
        stm_btree_engine_destroy(eng);
        return STM_ENOMEM;
    }
    eng->has_durable_root = false;
    /* 9.8-LF-2: publish for concurrent readers. The empty leaf is
     * reachable immediately — a stm_btree_engine_lookup_concurrent
     * issued right after engine_create returns a miss for any key
     * (well-defined behaviour). */
    atomic_store_explicit(&eng->mvcc_root, eng->root, memory_order_release);
    *out_eng = eng;
    return STM_OK;
}

stm_status stm_btree_engine_open(const stm_btree_store_vtable *vt,
                                  void *vt_ctx,
                                  const stm_btree_crypt_ctx *cx,
                                  uint64_t tree_id,
                                  uint64_t root_paddr, uint64_t root_gen,
                                  const uint8_t root_csum[32],
                                  stm_btree_engine **out_eng)
{
    if (!root_csum) return STM_EINVAL;
    stm_btree_engine *eng = NULL;
    stm_status s = engine_alloc(vt, vt_ctx, cx, tree_id, &eng);
    if (s != STM_OK) return s;

    eng->root             = NULL;          /* lazy — loaded on first descent */
    eng->root_paddr       = root_paddr;
    eng->root_gen         = root_gen;
    memcpy(eng->root_csum, root_csum, STM_BTNODE_CSUM_SIZE);
    eng->has_durable_root = true;

    /* 9.8-LF-2: mvcc_root left NULL post-open. The first call to either
     * a serial-path op (lookup / insert / etc.) OR
     * stm_btree_engine_lookup_concurrent will materialise the durable
     * root via load_root which publishes mvcc_root release-store.
     *
     * Why lazy + not eager: corruption (tampered ciphertext, wrong
     * csum) is detected at first descent — established contract
     * (engine_ciphertext_tamper_detected + engine_wrong_csum_open_rejected
     * regression tests). An eager warm would surface STM_ECORRUPT at
     * open and is a strictly-more-aggressive failure-surface contract;
     * not worth the contract change for the 1 disk-read amortisation.
     *
     * Concurrent-path first call without a prior serial-path op:
     * stm_btree_engine_lookup_concurrent's slow warm under `commit_mu`
     * single-shot materialises (double-checked locking pattern). */
    *out_eng = eng;
    return STM_OK;
}

void stm_btree_engine_own_nodes_only(stm_btree_engine *eng)
{
    eng->own_only = true;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* An engine stm_dataset_index_get_engine_pinned resolved may be read under
 * that resolve's EBR pin only: once the pin ends, nothing keeps a retire of
 * the engine from being freed. (An engine taken under the dataset index's
 * lock, stm_dataset_index_get_engine, is kept by the caller's fs lock
 * instead, and may be read under any pin.) Each thread notes its last few
 * pinned resolves; every concurrent entry point then reports a call
 *  - under no pin;
 *  - for a noted engine, by the noting handle, under a later pin than the
 *    resolve's (a locked resolve of the engine drops its note);
 *  - for a retired engine, under a pin whose epoch is later than the epoch
 *    read at the retire: such a pin does not hold the engine (a reader that
 *    resolved it published entered no later than that read). A pin begun
 *    in the retire's own epoch is not caught;
 * and a scan whose callback ends or renews the pin it scans under. */
#define PIN_NOTES 8
typedef struct {
    const stm_btree_engine *eng;
    uint64_t                serial;
    const stm_ebr_thread   *ebr;
    uint64_t                gen;
    uint64_t                used;
} pin_note;
static _Thread_local pin_note pin_notes[PIN_NOTES];
static _Thread_local uint64_t pin_note_clock;
static _Atomic(stm_btree_engine_pin_breach_hook) pin_breach_hook;
static _Atomic(void *) pin_breach_hook_arg;

void stm_btree_engine_set_pin_breach_hook_for_test(
    stm_btree_engine_pin_breach_hook fn, void *arg)
{
    if (fn) {
        atomic_store(&pin_breach_hook_arg, arg);
        atomic_store(&pin_breach_hook, fn);
    } else {
        atomic_store(&pin_breach_hook, fn);
        atomic_store(&pin_breach_hook_arg, arg);
    }
}

static pin_note *pin_note_find(const stm_btree_engine *eng)
{
    for (size_t i = 0; i < PIN_NOTES; i++)
        if (pin_notes[i].eng == eng) return &pin_notes[i];
    return NULL;
}

void stm_btree_engine_note_pinned_resolve(const stm_btree_engine *eng,
                                          const stm_ebr_thread *ebr)
{
    if (!eng) return;
    pin_note *n = pin_note_find(eng);
    if (!n) {
        n = &pin_notes[0];
        for (size_t i = 1; i < PIN_NOTES; i++)
            if (pin_notes[i].used < n->used) n = &pin_notes[i];
    }
    n->eng    = eng;
    n->serial = eng->serial;
    n->ebr    = ebr;
    n->gen    = stm_ebr_pin_gen(ebr);
    n->used   = ++pin_note_clock;
}

void stm_btree_engine_note_unpinned_resolve(const stm_btree_engine *eng)
{
    pin_note *n = eng ? pin_note_find(eng) : NULL;
    if (n) memset(n, 0, sizeof *n);
}

static void engine_pin_breach(const stm_btree_engine *eng, const char *what,
                              const char *entry)
{
    stm_btree_engine_pin_breach_hook fn = atomic_load(&pin_breach_hook);
    if (fn) {
        fn(eng, what, atomic_load(&pin_breach_hook_arg));
        return;
    }
    fprintf(stderr, "%s: engine %p read %s\n", entry, (const void *)eng, what);
    abort();
}

/* In a real breach `eng` may already be freed, and the reads below are then
 * the first use after free (an ASan build reports it there); the pin legs
 * report without a retire, so most breaches are caught before any free. */
static void engine_pin_check(const stm_btree_engine *eng,
                             const stm_ebr_thread *ebr, const char *entry)
{
    uint64_t g = stm_ebr_pin_gen(ebr);
    if (g == 0) {
        engine_pin_breach(eng, "with no EBR pin", entry);
        return;
    }
    const pin_note *n = pin_note_find(eng);
    if (n && n->serial == eng->serial && n->ebr == ebr && n->gen != g) {
        engine_pin_breach(eng, "under a later pin than the one it was "
                          "resolved under", entry);
        return;
    }
    if (atomic_load(&eng->retired) && stm_ebr_pin_epoch(ebr) > eng->retire_epoch)
        engine_pin_breach(eng, "under a pin that began after its retire", entry);
}
#define ENGINE_PIN_CHECK(eng, ebr) engine_pin_check((eng), (ebr), __func__)
#else
#define ENGINE_PIN_CHECK(eng, ebr) ((void)0)
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
static _Atomic(stm_btree_engine_lifecycle_hook) lifecycle_hook;
static _Atomic(void *) lifecycle_hook_arg;

void stm_btree_engine_set_lifecycle_hook_for_test(
    stm_btree_engine_lifecycle_hook fn, void *arg)
{
    atomic_store(&lifecycle_hook_arg, arg);
    atomic_store(&lifecycle_hook, fn);
}

static void lifecycle_note(const stm_btree_engine *eng, bool freed)
{
    stm_btree_engine_lifecycle_hook fn = atomic_load(&lifecycle_hook);
    if (fn) fn(eng, freed, atomic_load(&lifecycle_hook_arg));
}
#endif

/* The pure-RAM half of engine teardown — everything a pinned concurrent
 * reader may still be touching (the published tree + its delta chains,
 * commit_mu on the slow-warm path) plus the engine-private allocations.
 * Touches NO store/pool state and takes no locks, so it is safe as an
 * EBR destructor invoked from any thread at any later time
 * (9.8-BE-engine-retire, chunk 9b). */
static void engine_free_ram_cb(void *eng_)
{
    stm_btree_engine *eng = eng_;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    lifecycle_note(eng, true);
#endif
    eng_node_free_recursive(eng->root);    /* frees every in-memory node */
    eng_cache_destroy(&eng->cache);        /* frees the index, not nodes */
    walk_drop(eng);
    paddr_vec_free(&eng->orphaned_spill_blocks);
    paddr_vec_free(&eng->left_out);
    pthread_cond_destroy(&eng->window_cv);
    pthread_mutex_destroy(&eng->serial_mu);
    pthread_mutex_destroy(&eng->commit_mu);
    free(eng);
}

/* A commit flushed but never finalized/aborted: hand the
 * flushed-but-unrooted paddrs back to the allocator (deferred-free)
 * so they do not leak on disk — an implicit abort. The pending
 * tracking arrays themselves are freed by pending_reset; when no
 * commit is pending those arrays are already NULL.
 *
 * Runs synchronously in the tearing-down thread for BOTH destroy and
 * retire: the pending state is commit-private (a concurrent reader can
 * never reach it — commits mutate only the un-published shadow), and
 * the paddr hand-back calls into the store vtable, which must not
 * outlive the pool the way an EBR-deferred callback could. */
static void engine_implicit_abort_pending(stm_btree_engine *eng)
{
    if (!eng->pending.active) return;
    pending_free_paddrs(eng, &eng->pending.fresh, eng->pending.gen);
    if (eng->pending.clone)
        eng_node_free_recursive(eng->pending.shadow_root);
    pending_reset(&eng->pending);
}

void stm_btree_engine_destroy(stm_btree_engine *eng)
{
    if (!eng) return;
    engine_implicit_abort_pending(eng);
    engine_free_ram_cb(eng);
}

void stm_btree_engine_retire(stm_btree_engine *eng)
{
    if (!eng) return;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    lifecycle_note(eng, false);
    /* Read after the unpublish: every reader that resolved the engine
     * published pinned no later than this (the pin check's bound). */
    eng->retire_epoch = stm_ebr_current_epoch();
#endif
    atomic_store_explicit(&eng->retired, true, memory_order_seq_cst);
    engine_implicit_abort_pending(eng);
    if (stm_ebr_retire(eng, engine_free_ram_cb) != STM_OK) {
        /* Retire-record OOM (~32 bytes): leak the engine rather than
         * free under a possibly-pinned reader — the invalidate_memtree
         * posture. Strictly safer, once, on an already-OOM path. */
        return;
    }
    (void)stm_ebr_try_advance();
}

/* The fence orders the caller's device read before the load, as
 * engine_published_since's does. */
bool stm_btree_engine_retired(const stm_btree_engine *eng)
{
    if (!eng) return false;
    atomic_thread_fence(memory_order_seq_cst);
    return atomic_load_explicit(&eng->retired, memory_order_acquire);
}

/* ========================================================================= */
/* Node loading.                                                               */
/* ========================================================================= */

/* Resolve the root node, reading it from disk on the first descent of
 * an opened tree.
 *
 * Threading (9.8-LF-2 R170 P2-4): load_root mutates `eng->root`
 * non-atomically; callers must ensure no concurrent execution of
 * load_root against the same engine. Three caller classes today:
 *   - The serial ops (lookup / insert / delete / scan / stats) reach
 *     it through load_root_locked, which takes commit_mu around it
 *     (they hold serial_mu: serial_mu OUTER -> commit_mu INNER).
 *   - commit_flush calls it holding serial_mu and commit_mu.
 *   - The slow warm in concurrent_root holds commit_mu across it, so
 *     concurrent readers don't trip each other.
 * R171 update post-LF-3 (statuses as of 9.8-BE-prepend, chunk 9):
 * serial-path writers hold `fs->global` SH (PARALLEL-3 impl-5/6) and
 * wait-free readers hold NO `fs->global` lock at all. The family:
 *   - R171 P0-1 (leaf-value UAF: the in-place `free(old) → assign`
 *     upsert under a reader's memcpy) — ENGINE-CLOSED at chunk 9:
 *     `insert/delete_concurrent` route mutations through CAS-
 *     prepended deltas, and a latched engine's commits mutate only a
 *     private shadow (published nodes immutable; supersedes EBR-
 *     retire). The SERIAL write path is unchanged, so unported fs.c
 *     writers keep the R171 P1-1 SH-fallback stopgap envelope until
 *     chunk 10 ports them onto the `_concurrent` APIs.
 *   - R171 P0-2 (the ENGINE STRUCT freed under a reader by rollback /
 *     dataset_destroy / sync_close) — CLOSED at chunk 9b
 *     (9.8-BE-engine-retire): stm_btree_engine_retire defers the RAM
 *     teardown through EBR; dataset_engine_close_locked unpublishes
 *     then retires (phase-9.8-design.md 5.1.1).
 *   - R171 P0-4 (invalidate_memtree freeing the tree under a pinned
 *     reader) — CLOSED at chunk 9: invalidate publishes NULL then
 *     EBR-retires the tree; the clone-commit failure paths never
 *     invalidate at all (the published tree is byte-untouched).
 * Thylacine reachability (Stratum Stabilization Area D, 2026-06-25):
 * the family needs a concurrent reader+writer on ONE engine, which a
 * single serial stratumd connection never produces -- unreachable at
 * v1.0, reachable under A-5b multi-connection-same-dataset (and under
 * CF-2's worker pool, which is why CF-1 lands the closure first).
 * Chunk 9 realised the concurrent-commit discipline: commit_flush /
 * finalize / abort hold commit_mu for their whole span; any new
 * load_root caller MUST follow it.
 *
 * 9.8-LF-2: every code path that sets eng->root to a non-NULL node
 * MUST atomic-store-release that pointer into eng->mvcc_root — this
 * is the single source of root materialisations, so publishing here
 * keeps the (eng->root, eng->mvcc_root) invariant: mvcc_root mirrors
 * eng->root, except briefly inside invalidate_memtree where mvcc_root
 * is cleared FIRST. The OTHER write sites to the pair (chunk 9): the
 * serial root-grow in `stm_btree_engine_insert` (R170 P2-3), the
 * legacy-arm grow_root_absorb (publish-at-quiescence, R173 F2), the
 * mini-consolidation's clone publish, and commit_finalize_clone's
 * shadow swap — the latter two under commit_mu (+ serial_mu for the
 * mini). */
static stm_status load_root(stm_btree_engine *eng, eng_node **out)
{
    if (eng->root) { *out = eng->root; return STM_OK; }

    /* No in-memory root and no durable root: a never-committed tree
     * whose in-memory root a failed flush / commit_abort dropped (see
     * invalidate_memtree). Re-create the empty-leaf root that
     * stm_btree_engine_create starts from — the tree is empty again,
     * which is the correct post-crash state of an uncommitted tree. */
    if (!eng->has_durable_root) {
        eng_node *e = eng_node_new_leaf();
        if (!e) return STM_ENOMEM;
        eng->root = e;
        atomic_store_explicit(&eng->mvcc_root, e, memory_order_release);
        *out = e;
        return STM_OK;
    }

    eng_node *r = NULL;
    stm_status s = node_read(eng, eng->root_paddr, eng->root_gen, eng->root_csum, &r);
    if (s != STM_OK) return s;
    /* 9.8-BE-prepend: seed the delta-seq counter from the root's
     * persisted high water (btnode.h n_seq_hw) so seqs minted this
     * process-lifetime stay strictly above every message persisted by
     * a prior one — per-key newest-wins must not invert across a
     * restart. Safe as a plain max here: this runs before mvcc_root
     * publishes the materialised root, and prepends only reach a root
     * through mvcc_root, so no fetch_add can race the seed. */
    if (r->seq_hw > atomic_load_explicit(&eng->next_delta_seq,
                                         memory_order_relaxed))
        atomic_store_explicit(&eng->next_delta_seq, r->seq_hw,
                              memory_order_relaxed);
    (void)eng_cache_put(&eng->cache, eng->root_paddr, r);   /* best-effort */
    eng->root = r;
    atomic_store_explicit(&eng->mvcc_root, r, memory_order_release);
    *out = r;
    return STM_OK;
}

/*
 * Single-flight materialisation front for the SERIAL entry points
 * (R174 F1). The serial ops hold only serial_mu and the concurrent
 * slow-warm holds only commit_mu — disjoint — so two bare load_root
 * bodies could race an engine's FIRST materialisation (lazy open, or
 * post-invalidate): both read the disk root, both plain-store
 * eng->root and publish, the loser's tree leaks unreachable, an
 * acknowledged prepend CAS'd onto the loser's chain is silently
 * lost, and the loser's late seq seed can clobber the counter back
 * below already-minted seqs. The miss path therefore serialises with
 * every other materialiser and publisher on commit_mu (double-checked
 * on eng->root inside the lock). Lock order: the callers hold
 * serial_mu, so this realises serial_mu OUTER -> commit_mu INNER —
 * the documented order the mini also uses. The fast path reads the
 * published mirror: the concurrent slow warm can materialise the root
 * under commit_mu alone while a serial op runs, storing eng->root and
 * then publishing mvcc_root with release, so only the acquire load sees
 * the root and its contents together. Once non-NULL the root can only
 * be swapped by the mini or a commit publish, and both take serial_mu.
 */
static stm_status load_root_locked(stm_btree_engine *eng, eng_node **out)
{
    eng_node *r = atomic_load_explicit(&eng->mvcc_root, memory_order_acquire);
    if (r) { *out = r; return STM_OK; }
    pthread_mutex_lock(&eng->commit_mu);
    stm_status s = STM_OK;
    if (eng->root) *out = eng->root;
    else           s = load_root(eng, out);
    pthread_mutex_unlock(&eng->commit_mu);
    return s;
}

/* It reads, and is not what its parent says. Left out as one that does not read. */
static stm_status child_is_wrong(stm_btree_engine *eng, const eng_child *ch)
{
    return eng->past ? leave_out(eng, ch->paddr, ch->gen) : STM_ECORRUPT;
}

/*
 * Resolve child `idx` of an internal node, reading it from disk if it
 * is not yet resident.
 *
 * The in-memory structure MUST stay a strict tree — eng_node_free_recursive
 * and commit_node descend child.mem assuming every node has exactly one
 * parent. The node cache makes that an enforced invariant: every cached
 * node is one already linked into the tree (load_root, or a prior
 * load_child, cached it and then linked it). So a cache hit here — for a
 * paddr this slot has not itself linked — means the on-disk tree points
 * at one paddr from two parent slots: a DAG, or a cycle when the paddr
 * is an ancestor's. That is corruption; reject it rather than build a
 * DAG (which would double-free, or stack-overflow on a cycle, at
 * destroy). A node is cached only AFTER it passes every gate below, so
 * a rejected freshly-read node is never left dangling in the cache.
 *
 * 9.8-BE-prepend concurrency: the slot resolve + link go through the
 * eng_child_mem helpers so a cold WAIT-FREE descent can link safely —
 * two racing descents CAS the same slot; the loser frees its copy and
 * adopts the winner (strict tree preserved: one linked node, one
 * parent). `use_cache = false` on the wait-free path (and the shadow
 * flush): the cache is a plain hash table mutated with no lock — only
 * caller-serialized contexts (serial descents, the legacy commit) may
 * touch it, and the shadow flush must not consult it at all (old-tree
 * nodes sit there under the same paddrs the shadow re-loads — a false
 * duplicate-paddr hit). An uncached descent loses the early DAG gate;
 * on-disk cycles remain caught by the descent depth caps, and a
 * double-loaded DAG node yields two singly-parented copies — degraded
 * detection, never unsafety. A pinned reader can also race the paddr's
 * DISK lifecycle (superseded at a commit it overlapped, then reclaimed
 * and rewritten): the bptr csum carried here makes that a Merkle-gate
 * STM_ECORRUPT, and the wait-free entry points go again from the current
 * root when publish_seq shows a commit published under the descent
 * (engine_published_since).
 */
static stm_status load_child(stm_btree_engine *eng, eng_node *node,
                              uint32_t idx, bool use_cache,
                              eng_node **out, bool *out_stale)
{
    eng_child *ch = &node->children[idx];
    eng_node *mem = eng_child_mem_acquire(ch);
    if (mem == ENG_CHILD_TOMBSTONE) {
        /* The node was superseded and swept (mini-consolidation) —
         * only a wait-free descent pinned on the husk can see this;
         * it restarts from mvcc_root. Impossible for the tombstone-
         * blind callers (private shadows, serial trees under the
         * exclusion contract) — corrupt if it happens there. */
        if (!out_stale) return STM_ECORRUPT;
        *out_stale = true;
        return STM_OK;
    }
    if (mem) { *out = mem; return STM_OK; }

    if (use_cache && eng_cache_get(&eng->cache, ch->paddr) != NULL)
        return child_is_wrong(eng, ch); /* duplicate child paddr / cycle */

    eng_node *child = NULL;
    stm_status s = node_read(eng, ch->paddr, ch->gen, ch->csum, &child);
    if (s != STM_OK) return s;

    /* The parent's bptr kind must agree with the decoded node kind. */
    if (child->is_leaf != ch->is_leaf) {
        eng_node_free(child);           /* not yet linked/cached — safe */
        return child_is_wrong(eng, ch);
    }

    eng_node *expected = NULL;
    if (!eng_child_mem_cas_link(ch, &expected, child)) {
        /* A racing wait-free descent linked this slot first (adopt its
         * child), or a consolidator swept the husk under us (restart).
         * Ours was never reachable — plain free. */
        eng_node_free(child);
        if (expected == ENG_CHILD_TOMBSTONE) {
            if (!out_stale) return STM_ECORRUPT;
            *out_stale = true;
            return STM_OK;
        }
        *out = expected;
        return STM_OK;
    }
    if (use_cache)
        (void)eng_cache_put(&eng->cache, ch->paddr, child); /* after the gate */
    *out = child;
    return STM_OK;
}

/* ========================================================================= */
/* The commit window, as the serial ops see it.                                */
/* ========================================================================= */

#ifdef STRATUM_BUILD_TESTING_HOOKS
static bool partial_flush_for_test;

void stm_btree_engine_set_partial_flush_for_test(bool on)
{
    partial_flush_for_test = on;
}

static stm_btree_engine_prepend_hook prepend_hook;
static void *prepend_hook_arg;

void stm_btree_engine_set_prepend_hook_for_test(
    stm_btree_engine_prepend_hook fn, void *arg)
{
    prepend_hook = fn;
    prepend_hook_arg = arg;
}

static uint64_t window_wait_ns_for_test;
static stm_btree_engine_window_wait_hook window_wait_hook;
static void *window_wait_hook_arg;

void stm_btree_engine_set_window_wait_for_test(uint64_t ns)
{
    window_wait_ns_for_test = ns;
}

void stm_btree_engine_set_window_wait_hook_for_test(
    stm_btree_engine_window_wait_hook fn, void *arg)
{
    window_wait_hook = fn;
    window_wait_hook_arg = arg;
}

static stm_btree_engine_window_wait_hook window_read_hook;
static void *window_read_hook_arg;

void stm_btree_engine_set_window_read_hook_for_test(
    stm_btree_engine_window_wait_hook fn, void *arg)
{
    window_read_hook = fn;
    window_read_hook_arg = arg;
}

static stm_btree_engine_finalize_hook finalize_hook;
static void *finalize_hook_arg;

void stm_btree_engine_set_finalize_hook_for_test(
    stm_btree_engine_finalize_hook fn, void *arg)
{
    finalize_hook = fn;
    finalize_hook_arg = arg;
}

static stm_btree_engine_seal_hook mini_seal_hook;
static void *mini_seal_hook_arg;

void stm_btree_engine_set_mini_seal_hook_for_test(
    stm_btree_engine_seal_hook fn, void *arg)
{
    mini_seal_hook = fn;
    mini_seal_hook_arg = arg;
}

static stm_btree_engine_seal_hook locked_leg_hook;
static void *locked_leg_hook_arg;

void stm_btree_engine_set_locked_leg_hook_for_test(
    stm_btree_engine_seal_hook fn, void *arg)
{
    locked_leg_hook = fn;
    locked_leg_hook_arg = arg;
}

static stm_btree_engine_seal_hook trylock_busy_hook;
static void *trylock_busy_hook_arg;

void stm_btree_engine_set_trylock_busy_hook_for_test(
    stm_btree_engine_seal_hook fn, void *arg)
{
    trylock_busy_hook = fn;
    trylock_busy_hook_arg = arg;
}

uint64_t stm_btree_engine_take_commit_reserves_for_test(stm_btree_engine *eng)
{
    return eng ? atomic_exchange_explicit(&eng->test_commit_reserves, 0u,
                                          memory_order_relaxed)
               : 0u;
}

uint32_t stm_btree_engine_walk_nodes_for_test(stm_btree_engine *eng,
                                              uint64_t *out_entries)
{
    uint32_t n = 0;
    *out_entries = 0u;
    if (!eng) return 0u;
    pthread_mutex_lock(&eng->commit_mu);
    for (uint32_t i = 0; eng->walk && i < ENG_WALK_SLOTS; i++)
        if (eng->walk[i].node) {
            n++;
            *out_entries += eng->walk[i].node->n_entries;
        }
    pthread_mutex_unlock(&eng->commit_mu);
    return n;
}
#endif

static bool window_now_ns(uint64_t *out)
{
    struct timespec ts = { 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return false;
    *out = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    return true;
}

/*
 * A serial WRITE that meets an open commit window (flushed, not yet
 * finalized or aborted) waits for it to close rather than refuse: under
 * fs->global SH the window is a CF-4 C reclaim commit beside the caller,
 * and a refusal would reach the 9P client. STM_EBUSY past the bound, when
 * the clock or the wait itself fails, and at once for a window whose
 * finalize failed, which nothing may ever close (eng_pending). The caller
 * holds serial_mu and nothing the thread closing the window takes first
 * (btree_engine.h, commit_flush). The serial READS go on through the
 * window, as the wait-free ones do: a flush changes only paddr, gen, csum,
 * dirty and the spill bookkeeping of the nodes a reader walks (the clone
 * arm only a private shadow), and both window ends run under serial_mu.
 */
static stm_status serial_wait_window(stm_btree_engine *eng)
{
    if (!eng->pending.active) return STM_OK;
    uint64_t bound = (uint64_t)STM_BTREE_ENGINE_WINDOW_WAIT_MS * 1000000ull;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (window_wait_ns_for_test != 0) bound = window_wait_ns_for_test;
#endif
    uint64_t now = 0;
    if (!window_now_ns(&now)) return STM_EBUSY;
    uint64_t deadline = now + bound;
    while (eng->pending.active && !eng->pending.finalize_failed &&
           now < deadline) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (window_wait_hook) window_wait_hook(eng, window_wait_hook_arg);
#endif
#if defined(__APPLE__)
        uint64_t left = deadline - now;
        struct timespec rel = { .tv_sec  = (time_t)(left / 1000000000ull),
                                .tv_nsec = (long)(left % 1000000000ull) };
        int rc = pthread_cond_timedwait_relative_np(&eng->window_cv,
                                                    &eng->serial_mu, &rel);
#else
        struct timespec at = { .tv_sec  = (time_t)(deadline / 1000000000ull),
                               .tv_nsec = (long)(deadline % 1000000000ull) };
        int rc = pthread_cond_timedwait(&eng->window_cv, &eng->serial_mu, &at);
#endif
        if (rc != 0 && rc != ETIMEDOUT && rc != EINTR) break;
        if (!window_now_ns(&now)) break;
    }
    return eng->pending.active ? STM_EBUSY : STM_OK;
}

/* A serial read reads on through an open window (above); the test hook
 * counts the windows it met. */
static void serial_read_window(stm_btree_engine *eng)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (eng->pending.active && window_read_hook)
        window_read_hook(eng, window_read_hook_arg);
#else
    (void)eng;
#endif
}

/* ========================================================================= */
/* Insert.                                                                     */
/* ========================================================================= */

/*
 * Recursively insert (key, value) under `node`. On return: STM_OK with
 * out_split->happened == FALSE (absorbed), STM_OK with happened == TRUE
 * (node split — the parent must splice (sep_key, right) in), or an
 * error with out_split untouched. See the reference doc §"Failure
 * atomicity" for the ENOMEM contract. `last`: `node` is the rightmost
 * node of its level.
 */
static stm_status node_insert(stm_btree_engine *eng, eng_node *node,
                               const void *key, size_t key_len,
                               const void *val, size_t val_len,
                               uint32_t depth, bool last,
                               split_result *out_split)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    /* 9.8-BE (chunk 8): the serial write path may not mutate THROUGH
     * a buffered node — a direct leaf write racing pending messages
     * for the same key breaks newest-wins (an older buffered DELETE
     * would later flush over a newer direct INSERT). One engine never
     * mixes regimes (today's serial fs.c writers have no message
     * producer; chunk 10's ported writers go through messages), so a
     * buffered node on a serial write descent is misuse — refused
     * loudly rather than silently corrupting. */
    if (node->buf_count) return STM_ENOTSUPPORTED;
    node->dirty = true;

    if (node->is_leaf) {
        stm_status s = eng_leaf_put(node, key, key_len, val, val_len);
        if (s != STM_OK) return s;
        if (eng_leaf_payload_bytes(node) > ENG_PAYLOAD_CAP) {
            s = eng_split_leaf(node,
                               last && eng_leaf_ends_with(node, key, key_len),
                               &out_split->right,
                               &out_split->sep_key, &out_split->sep_len);
            if (s != STM_OK) return s;     /* leaf left over-cap but complete */
            out_split->happened = true;
        }
        return STM_OK;
    }

    /* Reserve splice capacity BEFORE descending: a child split that
     * bubbles back up must splice without an allocation that could
     * fail and strand the split half. */
    stm_status s = eng_internal_reserve_splice(node);
    if (s != STM_OK) return s;

    uint32_t idx = eng_pivot_child_for(node, key, key_len);
    eng_node *child = NULL;
    s = load_child(eng, node, idx, /*use_cache=*/true, &child, NULL);
    if (s != STM_OK) return s;

    split_result cs = { 0 };
    s = node_insert(eng, child, key, key_len, val, val_len, depth + 1u,
                    last && idx == node->n_pivots, &cs);
    if (s != STM_OK) return s;             /* cs untouched on the error path */

    if (cs.happened) {
        eng_internal_splice(node, idx, cs.sep_key, cs.sep_len, cs.right);
        /* 9.8-BE (chunk 7b): internal pivot/child bytes budget against
         * the CARVED cap (payload minus the ε buffer region, §5.3) so
         * a full buffer can never displace pivot capacity. Pre-9.8
         * nodes packed past the carve split here on first touch. */
        if (eng_internal_payload_bytes(node) > ENG_INTERNAL_PC_CAP) {
            s = eng_split_internal(node, &out_split->right,
                                   &out_split->sep_key, &out_split->sep_len);
            if (s != STM_OK) return s;     /* node left over-cap but complete */
            out_split->happened = true;
        }
    }
    return STM_OK;
}

static stm_status engine_insert_locked(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    const void *value, size_t value_len)
{
    if (!eng)                       return STM_EINVAL;
    if (key_len   && !key)          return STM_EINVAL;
    if (value_len && !value)        return STM_EINVAL;

    /* Value- and key-size bounds (9.6-impl-3). A large value spills
     * out-of-line — only a value over the cap, or a key so large the
     * entry could not fit even as a spilled indirection, is refused.
     * The arg-shape checks above pre-empt STM_EBUSY (R135 doctrine). */
    if (value_len > STM_BTREE_ENGINE_MAX_VALUE_BYTES) return STM_ERANGE;
    /* The message path's key cap, so every leaf key is within it: a leaf
     * split promotes a leaf key, and the commit bound prices a splice at
     * the longer of this cap and the longest pivot the debt read. */
    if (key_len > STM_BTNODE_MSG_KEY_MAX) return STM_ERANGE;
    size_t spilled_entry = (size_t)STM_BTNODE_ENTRY_HDR_SIZE + key_len +
                           ENG_VAL_TAG_SIZE + ENG_SPILL_INDIRECT_SIZE;
    if (spilled_entry > ENG_MAX_ITEM_BYTES) return STM_ERANGE;  /* key too big */

    /* No mutation inside a flushed-but-unfinalized commit window. */
    if (serial_wait_window(eng) != STM_OK) return STM_EBUSY;

    eng_node *root = NULL;
    stm_status s = load_root_locked(eng, &root);
    if (s != STM_OK) return s;

    /* 9.8-BE-prepend regime purity: one engine never mixes write
     * regimes, and the STICKY LATCH is the guard (#367). The old
     * chain-head test is no longer sufficient — the mini's
     * size-triggered flush routinely leaves a latched engine with an
     * EMPTY chain and a DRAINED root while deeper nodes carry
     * messages, and an in-place serial descent would then mutate
     * mvcc-published nodes under wait-free readers (R172 F1). The
     * per-node buf_count refuse in node_insert stays as the
     * unlatched-tree belt (a reloaded pre-latch tree with on-disk
     * buffers). */
    if (atomic_load_explicit(&eng->concurrent_regime,
                             memory_order_acquire))
        return STM_ENOTSUPPORTED;

    /* Pre-allocate the node a root split would need, so a root split
     * is itself infallible (the descent's keys can never be stranded). */
    eng_node *spare = eng_node_new_internal_sized(1, 2);
    if (!spare) return STM_ENOMEM;

    split_result rs = { 0 };
    s = node_insert(eng, root, key, key_len, value, value_len, 0,
                    /*last=*/true, &rs);
    if (s != STM_OK) { eng_node_free(spare); return s; }

    if (rs.happened) {
        /* Grow a new root level: [ old root | rs.right ], pivot rs.sep. */
        spare->is_leaf  = false;
        spare->dirty    = true;
        spare->n_pivots = 1;
        spare->pivots[0].key     = rs.sep_key;       /* ownership transfers */
        spare->pivots[0].key_len = rs.sep_len;
        spare->children[0] = (eng_child){ .mem = root, .is_leaf = root->is_leaf };
        spare->children[1] = (eng_child){ .mem = rs.right,
                                          .is_leaf = rs.right->is_leaf };
        eng->root = spare;
        /* 9.8-LF-2 (R170 P2-3): every eng->root reassignment publishes
         * mvcc_root release-store. The invariant from engine_internal.h
         * (mvcc_root mirrors eng->root except briefly inside
         * invalidate_memtree) holds across root-grow too. At LF-2
         * production callers hold fs->global EX so concurrent readers
         * can't be racing here, but the publish keeps the invariant
         * intact for LF-3+ and for the test surface that bypasses
         * fs->global. The PRIOR root pointer is now `spare->children[0].mem`
         * — still alive in the tree, no EBR retire needed. */
        atomic_store_explicit(&eng->mvcc_root, spare, memory_order_release);
    } else {
        eng_node_free(spare);
    }
    return STM_OK;
}

stm_status stm_btree_engine_insert(stm_btree_engine *eng,
                                   const void *key, size_t key_len,
                                   const void *value, size_t value_len)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = engine_insert_locked(eng, key, key_len, value, value_len);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/* ========================================================================= */
/* Lookup.                                                                     */
/* ========================================================================= */

static stm_status engine_lookup_locked(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    bool *out_found,
                                    void **out_value, size_t *out_value_len)
{
    if (!eng || !out_found || !out_value || !out_value_len) return STM_EINVAL;
    if (key_len && !key) return STM_EINVAL;
    *out_found     = false;
    *out_value     = NULL;
    *out_value_len = 0;
    serial_read_window(eng);

    eng_node *node = NULL;
    stm_status s = load_root_locked(eng, &node);
    if (s != STM_OK) return s;

    for (uint32_t depth = 0; ; depth++) {
        if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
        /* 9.8-BE-prepend: pending chain deltas resolve first (their
         * seqs are strictly above every buffered message). Root-only
         * in practice — deeper chains stay empty — but the consult is
         * uniform. A SEALED head is impossible in legal serial use
         * (the mini holds serial_mu; the finalize seal is excluded by
         * the caller's commit-vs-serial contract) — refuse EBUSY
         * rather than read around acknowledged mutations. */
        uint32_t kind = 0;
        bool sealed = false;
        s = chain_resolve_for_key(node, key, key_len, &kind,
                                  out_value, out_value_len, &sealed);
        if (s != STM_OK) return s;
        if (sealed) return STM_EBUSY;
        if (kind == ENG_DELTA_INSERT) { *out_found = true;  return STM_OK; }
        if (kind == ENG_DELTA_DELETE) { *out_found = false; return STM_OK; }
        if (node->is_leaf) break;
        /* 9.8-BE (chunk 7b): a persisted message on the descent path
         * resolves the key before the leaf does (newest-wins; the
         * design-§5.2 read protocol). Serial lookups see buffered
         * nodes exactly like concurrent ones — a node read from disk
         * carries its buffer regardless of which path reads it. */
        uint32_t bkind = 0;
        s = buffer_resolve_for_key(node, key, key_len, &bkind,
                                   out_value, out_value_len);
        if (s != STM_OK) return s;
        if (bkind == ENG_DELTA_INSERT) { *out_found = true;  return STM_OK; }
        if (bkind == ENG_DELTA_DELETE) { *out_found = false; return STM_OK; }
        uint32_t idx = eng_pivot_child_for(node, key, key_len);
        s = load_child(eng, node, idx, /*use_cache=*/true, &node, NULL);
        if (s != STM_OK) return s;
    }

    bool found = false;
    uint32_t i = eng_leaf_lower_bound(node, key, key_len, &found);
    if (!found) return STM_OK;             /* miss — outs already cleared */

    *out_found = true;
    uint32_t vl = node->entries[i].val_len;
    if (vl) {
        void *v = malloc(vl);
        if (!v) return STM_ENOMEM;
        memcpy(v, node->entries[i].val, vl);
        *out_value = v;
    }
    *out_value_len = vl;
    return STM_OK;
}

stm_status stm_btree_engine_lookup(stm_btree_engine *eng,
                                   const void *key, size_t key_len,
                                   bool *out_found,
                                   void **out_value, size_t *out_value_len)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = engine_lookup_locked(eng, key, key_len, out_found,
                                        out_value, out_value_len);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/* ========================================================================= */
/* 9.8-LF-1: concurrent (EBR-pinned) lookup.                                   */
/* ========================================================================= */

/*
 * Walk node `n`'s in-memory delta chain newest-first looking for an
 * applicable message for `key`. On a hit, populate `*out_kind` with
 * the delta op (INSERT / DELETE) and — for INSERT — copy the value
 * into a freshly malloc'd buffer at (*out_value, *out_value_len);
 * the caller frees *out_value. On a miss, *out_kind = 0 and the value
 * outs are left untouched.
 *
 * Memory ordering:
 *   - Head load is `acquire` so that the (currently absent) writer's
 *     CAS-release publish at LF-BE-prepend synchronises-with the
 *     reader's chain traversal — the reader sees every byte of every
 *     delta that's reachable from `head`.
 *   - `next` pointers are stable for the EBR epoch duration (a delta
 *     ever made reachable stays alive until at least one EBR advance
 *     past the consolidator's retire). The reader is inside an EBR
 *     epoch (caller contract), so the walk is wait-free + safe.
 *
 * Spec composition: realizes bepsilon.tla::PerKeyNewestWins (LIFO
 * walk; first applicable delta wins) and the chain-side of
 * concurrency_mvcc.tla::ReaderObservesCoherentTree (the EBR epoch
 * bounds delta lifetime).
 *
 * Returns STM_OK with *out_kind == 0 when the chain has no message
 * for `key`. STM_ENOMEM when an INSERT's value copy fails.
 *
 * 9.8-BE-prepend: a SEALED head means a consolidator is superseding
 * this node right now — the caller must re-load mvcc_root and restart
 * (*out_sealed set; the outs untouched). Treating a seal as an empty
 * chain would drop acknowledged mutations from the read for the seal
 * window.
 */
static stm_status chain_resolve_for_key(const eng_node *n,
                                         const void *key, size_t key_len,
                                         uint32_t *out_kind,
                                         void **out_value,
                                         size_t *out_value_len,
                                         bool *out_sealed)
{
    *out_kind   = 0;
    *out_sealed = false;
    eng_delta *d = atomic_load_explicit(&n->chain_head, memory_order_acquire);
    if (d == ENG_CHAIN_SEALED) {
        *out_sealed = true;
        return STM_OK;
    }
    while (d) {
        if (eng_key_cmp(d->key, d->key_len, key, key_len) == 0) {
            if (d->op == ENG_DELTA_DELETE) {
                *out_kind = ENG_DELTA_DELETE;
                return STM_OK;
            }
            /* ENG_DELTA_INSERT — newest wins; copy the value out. */
            *out_kind = ENG_DELTA_INSERT;
            if (d->value_len) {
                void *v = malloc(d->value_len);
                if (!v) return STM_ENOMEM;
                memcpy(v, d->value, d->value_len);
                *out_value     = v;
                *out_value_len = d->value_len;
            } else {
                *out_value     = NULL;
                *out_value_len = 0;
            }
            return STM_OK;
        }
        d = d->next;
    }
    return STM_OK;                          /* miss — chain has no msg */
}

/*
 * 9.8-BE (chunk 7b): consult an internal node's DECODED on-disk
 * message buffer for `key` — the design-§5.2 read step between the
 * chain (whose seqs are strictly greater by construction) and the
 * pivot descent. Same out contract as chain_resolve_for_key.
 *
 * Deliberately ORDER-INDEPENDENT (tracks the max-seq match) — the
 * in-memory array's order can rot when a pivot splice re-routes
 * targets (the on-disk order is re-normalised at eng_node_write), so
 * the resolver must not lean on it. buf_count is bounded by the
 * region cap (~tens) on any RELOADED node; on the LIVE root of a
 * latched engine each mini-consolidation appends ~threshold more
 * between commits, so the linear pass grows with the write burst
 * until the next commit flushes (R174 F4 — the caller's commit
 * cadence is the bound; see the reference doc's caveat).
 */
static stm_status buffer_resolve_for_key(const eng_node *n,
                                          const void *key, size_t key_len,
                                          uint32_t *out_kind,
                                          void **out_value,
                                          size_t *out_value_len)
{
    *out_kind = 0;
    const eng_msg *best = NULL;
    for (uint32_t i = 0; i < n->buf_count; i++) {
        const eng_msg *m = &n->buf_msgs[i];
        if (eng_key_cmp(m->key, m->key_len, key, key_len) != 0) continue;
        if (!best || m->seq > best->seq) best = m;
    }
    if (!best) return STM_OK;
    if (best->op == ENG_DELTA_DELETE) {
        *out_kind = ENG_DELTA_DELETE;
        return STM_OK;
    }
    *out_kind = ENG_DELTA_INSERT;
    if (best->value_len) {
        void *v = malloc(best->value_len);
        if (!v) return STM_ENOMEM;
        memcpy(v, best->value, best->value_len);
        *out_value     = v;
        *out_value_len = best->value_len;
    } else {
        *out_value     = NULL;
        *out_value_len = 0;
    }
    return STM_OK;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static stm_btree_engine_cold_root_hook cold_root_hook;
static void *cold_root_hook_arg;
static stm_btree_engine_resume_hook resume_hook;
static void *resume_hook_arg;
static stm_btree_engine_heal_hook heal_hook;
static void *heal_hook_arg;

void stm_btree_engine_set_cold_root_hook_for_test(
    stm_btree_engine_cold_root_hook fn, void *arg)
{
    cold_root_hook = fn;
    cold_root_hook_arg = arg;
}

void stm_btree_engine_set_resume_hook_for_test(
    stm_btree_engine_resume_hook fn, void *arg)
{
    resume_hook = fn;
    resume_hook_arg = arg;
}

void stm_btree_engine_set_heal_hook_for_test(stm_btree_engine_heal_hook fn,
                                             void *arg)
{
    heal_hook = fn;
    heal_hook_arg = arg;
}
#endif

/*
 * Shared entry for the wait-free paths (lookup / scan / prepend): an
 * mvcc_root acquire-load, slow-warming via load_root under commit_mu
 * (double-checked locking; load_root publishes on success).
 *
 * 9.8-LF-2 slow-warm rationale: the first descent after engine_open
 * (lazy) or after invalidate_memtree materialises eng->root under
 * commit_mu so concurrent warmers serialise against each other and
 * against commits (which hold commit_mu for their whole span since
 * 9.8-BE-prepend). The caller is pinned, so it only ever trylocks:
 * a commit flush warms the root itself and then keeps commit_mu
 * through its writes and the pool's reserve, which may wait for this
 * very pin. On contention the warmer re-reads mvcc_root and yields:
 * a holder that leaves the root unpublished either reads it and
 * publishes (a warm, the flush's own load_root) or does RAM work only
 * (an abort's invalidate), so the yield loop is short.
 *
 * Spec composition: concurrency_mvcc.tla::ReaderEnter — the
 * acquire-load models the reader's "atomically pin the current
 * published root" step; EBR (caller responsibility) keeps the
 * reachable set alive.
 */
static stm_status concurrent_root(stm_btree_engine *eng, eng_node **out)
{
    eng_node *node = atomic_load_explicit(&eng->mvcc_root,
                                          memory_order_acquire);
    if (node) { *out = node; return STM_OK; }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (cold_root_hook) cold_root_hook(eng, cold_root_hook_arg);
#endif
    while (pthread_mutex_trylock(&eng->commit_mu) != 0) {
        node = atomic_load_explicit(&eng->mvcc_root, memory_order_acquire);
        if (node) { *out = node; return STM_OK; }
        sched_yield();
    }
    node = atomic_load_explicit(&eng->mvcc_root, memory_order_acquire);
    stm_status s = STM_OK;
    if (!node) s = load_root(eng, &node);
    pthread_mutex_unlock(&eng->commit_mu);
    if (s != STM_OK) return s;
    *out = node;
    return STM_OK;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Set while this thread runs a blocking form's locked leg. The CF-2d knobs
 * stand for a seal, and none can be seen under serial_mu. */
static _Thread_local bool eng_in_locked_leg;

static bool eng_test_fire(_Atomic(int) *knob)
{
    if (eng_in_locked_leg) return false;
    int v = atomic_load_explicit(knob, memory_order_relaxed);
    if (v == -2) return true;
    if (v >= 0 &&
        atomic_fetch_sub_explicit(knob, 1, memory_order_relaxed) == 0)
        return true;
    return false;
}

_Atomic(int) eng_test_lookup_busy_countdown = -1;
#endif

static bool eng_test_lookup_busy_fire(void)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return eng_test_fire(&eng_test_lookup_busy_countdown);
#else
    return false;
#endif
}

/* Bound on published-root reloads when a seal is observed. A seal
 * window does no I/O and is bounded by the deltas that arrived during
 * one unsealed fold pass (the mini) or one commit flush (the finalize
 * residue migration) — zero-to-few in the common case, but NOT "a few
 * instructions" under an adversarial burst, so the spin yields the
 * CPU every ENG_SEAL_YIELD_EVERY attempts (the sealer may be
 * preempted on this very core) and surfaces STM_EBUSY only past the
 * cap: a transient contention signal, not corruption. The cap counts
 * attempts, not the sealer's progress, so a caller that may block takes
 * the blocking forms, which wait the sealer out under serial_mu. */
#define ENG_SEAL_RETRY_MAX   65536u
#define ENG_SEAL_YIELD_EVERY 1024u

/* A wait-free descent pinned on an older root reads a cold child by the
 * (paddr, csum) its RAM parent holds. A commit that superseded the child
 * frees the paddr after it publishes, and the bootstrap pool may hand the
 * paddr out and rewrite it before the descent gets there; the read then
 * fails the Merkle gate. That can happen only if publish_seq moved since
 * the descent took `seq`, and then the descent goes again from the
 * current root, which never references a freed paddr. With an unmoved
 * count the failure is corruption as far as this engine can tell: the
 * only frees that skip the count are a retired engine's (a rollback's
 * diverged nodes, a dataset destroy), and a descent pinned on a retired
 * engine is left to its caller's fallback, which resolves the engine
 * again. The fence orders the device read before the reload. */
static bool engine_published_since(stm_btree_engine *eng, uint64_t seq)
{
    atomic_thread_fence(memory_order_seq_cst);
    return atomic_load_explicit(&eng->publish_seq, memory_order_acquire)
           != seq;
}

/*
 * One EBR-pinned descent attempt (the body of
 * stm_btree_engine_lookup_concurrent). *retry is set — with the outs
 * cleared and STM_OK returned — when a SEALED chain head was observed:
 * the pinned root is being superseded mid-read and the caller restarts
 * from the fresh mvcc_root.
 *
 * No `pending.active` check — between commit_flush and
 * commit_finalize the published tree is untouched: the legacy arm runs
 * only for an engine with no message at rest and no _concurrent write
 * since mount, so in production it writes a fresh empty root and
 * mutates only reader-irrelevant fields on resident nodes
 * (paddr/gen/csum/dirty) -- it drains, splits and merges in place only
 * a tree the serial API built, which mutates the live tree in place
 * itself -- and the 9.8-BE-prepend clone arm mutates only the private
 * shadow. The publish at commit_finalize is the release-store
 * synchronisation point.
 */
static stm_status lookup_concurrent_attempt(stm_btree_engine *eng,
                                            const void *key, size_t key_len,
                                            bool *out_found,
                                            void **out_value,
                                            size_t *out_value_len,
                                            bool *retry)
{
    *out_found     = false;
    *out_value     = NULL;
    *out_value_len = 0;
    *retry         = false;
    eng_node *node = NULL;
    stm_status s = concurrent_root(eng, &node);
    if (s != STM_OK) return s;
    bool sealed = false;

    /* Descent — walk the chain at every node before consulting the
     * base (root-only carries deltas in practice; the walk is
     * uniform). */
    for (uint32_t depth = 0; !node->is_leaf; depth++) {
        if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;

        uint32_t kind = 0;
        s = chain_resolve_for_key(node, key, key_len, &kind,
                                  out_value, out_value_len, &sealed);
        if (s != STM_OK) return s;
        if (sealed) break;
        if (kind == ENG_DELTA_INSERT) { *out_found = true;  return STM_OK; }
        if (kind == ENG_DELTA_DELETE) { *out_found = false; return STM_OK; }

        /* 9.8-BE (chunk 7b; doctrine corrected per R172 F1): the
         * on-disk buffer sits BELOW the chain (chain seqs strictly
         * greater by construction, §5.2) and ABOVE the descent.
         * Reader-safety under EBR rests on COW, NOT writer exclusion:
         * this wait-free reader holds NO rwlock (fs.c PARALLEL-3), so
         * fs->global EX excludes nothing here. The binding obligation
         * — on chunk 8/9's flush/prepend and on every existing
         * mutator (eng_node_write's in-place normalise,
         * eng_split_internal's partition + free) — is that buf_msgs
         * is MUTATED only on a node that is not mvcc-published (a
         * dirty COW copy no reader can reach); a published node's
         * buffer is immutable until the node is superseded and
         * EBR-retired. Dormant at chunk 7 (no production writer). */
        uint32_t bkind = 0;
        s = buffer_resolve_for_key(node, key, key_len, &bkind,
                                   out_value, out_value_len);
        if (s != STM_OK) return s;
        if (bkind == ENG_DELTA_INSERT) { *out_found = true;  return STM_OK; }
        if (bkind == ENG_DELTA_DELETE) { *out_found = false; return STM_OK; }

        uint32_t idx = eng_pivot_child_for(node, key, key_len);
        s = load_child(eng, node, idx, /*use_cache=*/false, &node, &sealed);
        if (s != STM_OK) return s;
        if (sealed) break;                 /* tombstoned slot — restart */
    }
    if (sealed) { *retry = true; return STM_OK; }

    /* Leaf — consult the leaf's chain first, then its sorted entries.
     * (The leaf-side chain hosts the same message vocabulary; useful
     * once a flush cascades messages all the way to leaves, 9.8-BE.) */
    uint32_t kind = 0;
    s = chain_resolve_for_key(node, key, key_len, &kind,
                              out_value, out_value_len, &sealed);
    if (s != STM_OK) return s;
    if (sealed) { *retry = true; return STM_OK; }
    if (kind == ENG_DELTA_INSERT) { *out_found = true;  return STM_OK; }
    if (kind == ENG_DELTA_DELETE) { *out_found = false; return STM_OK; }

    bool found = false;
    uint32_t i = eng_leaf_lower_bound(node, key, key_len, &found);
    if (!found) return STM_OK;             /* miss — outs already cleared */

    *out_found = true;
    uint32_t vl = node->entries[i].val_len;
    if (vl) {
        void *v = malloc(vl);
        if (!v) return STM_ENOMEM;
        memcpy(v, node->entries[i].val, vl);
        *out_value = v;
    }
    *out_value_len = vl;
    return STM_OK;
}

stm_status stm_btree_engine_lookup_concurrent(stm_btree_engine *eng,
                                               stm_ebr_thread *ebr,
                                               const void *key, size_t key_len,
                                               bool *out_found,
                                               void **out_value,
                                               size_t *out_value_len)
{
    if (!eng || !ebr || !out_found || !out_value || !out_value_len)
        return STM_EINVAL;
    if (key_len && !key) return STM_EINVAL;
    /* The caller's pin keeps every node we touch alive; the testing
     * build checks the call (the pin check above). */
    (void)ebr;
    ENGINE_PIN_CHECK(eng, ebr);
    if (eng_test_lookup_busy_fire())
        return STM_EBUSY;                  /* CF-2d injection */

    /* 9.8-LF-2: enter via the atomically-published mvcc_root; restart
     * on a seal (9.8-BE-prepend — the replacement root is published
     * within a few RAM instructions of any seal). */
    for (uint32_t attempt = 0; attempt < ENG_SEAL_RETRY_MAX; attempt++) {
        uint64_t seq = atomic_load_explicit(&eng->publish_seq,
                                            memory_order_acquire);
        bool retry = false;
        stm_status s = lookup_concurrent_attempt(eng, key, key_len,
                                                 out_found, out_value,
                                                 out_value_len, &retry);
        if (s == STM_ECORRUPT && engine_published_since(eng, seq)) {
            retry = true;                  /* a reused node — go again */
#ifdef STRATUM_BUILD_TESTING_HOOKS
            if (heal_hook) heal_hook(eng, heal_hook_arg);
#endif
        } else if (s != STM_OK || !retry) {
            return s;
        }
        if ((attempt + 1u) % ENG_SEAL_YIELD_EVERY == 0u)
            sched_yield();
    }
    return STM_EBUSY;                      /* see ENG_SEAL_RETRY_MAX */
}

/* ========================================================================= */
/* Delete (9.6-impl-4a).                                                        */
/* ========================================================================= */

/*
 * Recursively delete `key` under `node`. On a hit the leaf entry is
 * removed and every node on the root-to-leaf path is marked dirty (so
 * commit COWs the path, sharing the unchanged subtrees); *removed is
 * set TRUE. On a miss nothing is mutated and *removed is FALSE.
 *
 * Delete-without-merge: no node is merged or structurally removed, so
 * — unlike node_insert — there is no split / splice to bubble up, and
 * a failed delete (STM_ENOMEM from eng_leaf_remove's orphan-sink
 * reserve) mutates nothing at all.
 */
static stm_status node_delete(stm_btree_engine *eng, eng_node *node,
                               const void *key, size_t key_len,
                               uint32_t depth, bool *removed)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    /* Serial-writes-through-a-buffered-node guard — see node_insert.
     * (A direct remove racing a buffered INSERT for the same key would
     * be resurrected by the later flush.) */
    if (node->buf_count) return STM_ENOTSUPPORTED;

    if (node->is_leaf) {
        bool found = false;
        uint32_t i = eng_leaf_lower_bound(node, key, key_len, &found);
        if (!found) { *removed = false; return STM_OK; }
        stm_status s = eng_leaf_remove(node, i, &eng->orphaned_spill_blocks);
        if (s != STM_OK) return s;          /* leaf intact on failure */
        node->dirty = true;
        *removed = true;
        return STM_OK;
    }

    uint32_t idx = eng_pivot_child_for(node, key, key_len);
    eng_node *child = NULL;
    stm_status s = load_child(eng, node, idx, /*use_cache=*/true, &child,
                              NULL);
    if (s != STM_OK) return s;
    s = node_delete(eng, child, key, key_len, depth + 1u, removed);
    if (s != STM_OK) return s;
    if (*removed) node->dirty = true;       /* this ancestor is COWed too */
    return STM_OK;
}

static stm_status engine_delete_locked(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    bool *out_found)
{
    if (!eng)            return STM_EINVAL;
    if (key_len && !key) return STM_EINVAL;
    if (out_found) *out_found = false;
    /* The arg-shape checks above pre-empt STM_EBUSY (R135 doctrine). */
    if (serial_wait_window(eng) != STM_OK) return STM_EBUSY;

    eng_node *root = NULL;
    stm_status s = load_root_locked(eng, &root);
    if (s != STM_OK) return s;

    /* Serial-write regime guard (sticky latch) — see
     * engine_insert_locked. */
    if (atomic_load_explicit(&eng->concurrent_regime,
                             memory_order_acquire))
        return STM_ENOTSUPPORTED;

    bool removed = false;
    s = node_delete(eng, root, key, key_len, 0, &removed);
    if (s != STM_OK) return s;
    if (out_found) *out_found = removed;
    return STM_OK;
}

stm_status stm_btree_engine_delete(stm_btree_engine *eng,
                                   const void *key, size_t key_len,
                                   bool *out_found)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = engine_delete_locked(eng, key, key_len, out_found);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/* ========================================================================= */
/* Taking out what does not read.                                              */
/* ========================================================================= */

void stm_btree_engine_go_past_unreadable(stm_btree_engine *eng)
{
    if (eng) eng->past = true;
}

typedef struct {
    const void *lo, *hi;
    size_t      lo_len, hi_len;
    uint64_t    most, n;
    uint64_t    again;                  /* read after all, and are left out no more */
    bool        known;                  /* everywhere, but only what was left out
                                         * before the last commit */
    bool        passed;                 /* a node was, with all that is under it */
} eng_cut;

/* `node`'s child `i`, or the root (NULL), did not read. A cut is for good, so before
 * it the node is read once more, and what reads stays in the tree and in memory:
 * whoever comes to it next gets there. STM_ECORRUPT: it is damaged still, or it is
 * not its turn yet (*later). Any other error is the op's. */
static stm_status cut_looks(stm_btree_engine *eng, eng_node *node, uint32_t i,
                            eng_cut *c, eng_node **out, bool *later)
{
    const uint64_t paddr = node ? node->children[i].paddr : eng->root_paddr;
    *later = c->known && left_out_at(eng, paddr) >= eng->left_ripe;
    if (*later) return STM_ECORRUPT;
    eng->looks = paddr;
    const stm_status s = node ? load_child(eng, node, i, /*use_cache=*/true, out, NULL)
                              : load_root_locked(eng, out);
    eng->looks = 0;
    if (s != STM_OK && s != STM_ECORRUPT) return s;
    left_out_drop(eng, left_out_at(eng, paddr), 1u);
    eng->was_cut = true;                /* one way or the other */
    if (s == STM_OK) c->again++;
    return s;
}

/* *gone: no child is left to `node`, which the caller has to take out too. */
static stm_status cut_walk(stm_btree_engine *eng, eng_node *node, eng_cut *c,
                           uint32_t depth, bool *gone)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    if (node->buf_count) return STM_ENOTSUPPORTED;      /* see node_insert */
    if (node->is_leaf) return STM_OK;
    uint32_t i = c->known ? 0 : eng_pivot_child_for(node, c->lo, c->lo_len);
    while (c->n + c->again < c->most &&
           i <= (c->known ? node->n_pivots
                          : eng_pivot_child_for(node, c->hi, c->hi_len))) {
        const uint64_t before = c->n;
        if (c->known && node->children[i].is_leaf &&
            !is_left_out(eng, node->children[i].paddr)) { i++; continue; }
        eng_node *child = NULL;
        bool out = false, later = false;
        stm_status s = load_child(eng, node, i, /*use_cache=*/true, &child, NULL);
        const bool found = s == STM_ECORRUPT;
        if (found) s = cut_looks(eng, node, i, c, &child, &later);
        /* Not its turn yet; or it reads again, and what is under it is in nobody's
         * count, nor the way to it, before the next commit. */
        if (later || (c->known && found && s == STM_OK)) {
            if (!node->children[i].is_leaf) c->passed = true;
            i++;
            continue;
        }
        if (s == STM_ECORRUPT) {
            c->n++;
            out = true;
            s = STM_OK;
        } else if (s == STM_OK) {
            s = cut_walk(eng, child, c, depth + 1u, &out);
        }
        if (c->n != before) node->dirty = true;
        if (s != STM_OK) return s;
        if (!out) { i++; continue; }
        if (child) {
            cache_reset(eng);                   /* it names this one */
            node->children[i].mem = NULL;
            eng_node_free(child);
        }
        if (node->n_pivots == 0) { *gone = true; return STM_OK; }
        /* Its keys go to the neighbour before it, the first child's to the
         * second. */
        uint32_t len = 0;
        if (i == 0) node->children[0] = node->children[1];
        free(eng_internal_unsplice(node, i == 0 ? 0 : i - 1u, &len));
    }
    return STM_OK;
}

static stm_status engine_cut(stm_btree_engine *eng, eng_cut c, uint64_t *out_cut,
                             uint64_t *out_again)
{
    *out_cut = *out_again = 0;
    eng_node *leaf = eng_node_new_leaf();       /* dirty; for a tree that empties */
    if (!leaf) return STM_ENOMEM;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = STM_OK;
    if (serial_wait_window(eng) != STM_OK)
        s = STM_EBUSY;
    else if (!eng->past || atomic_load_explicit(&eng->concurrent_regime,
                                                memory_order_acquire))
        s = STM_ENOTSUPPORTED;
    eng_node *root = NULL;
    bool gone = false, later = false;
    if (s == STM_OK) {
        s = load_root_locked(eng, &root);
        const bool found = s == STM_ECORRUPT;
        if (found) s = cut_looks(eng, NULL, 0u, &c, &root, &later);
        if (s == STM_ECORRUPT) {
            c.n      = later ? 0u : 1u;
            c.passed = later;
            gone     = !later;
            s        = STM_OK;
        } else if (s == STM_OK && found && c.known) {
            c.passed = true;
        } else if (s == STM_OK) {
            s = cut_walk(eng, root, &c, 0, &gone);
        }
    }
    if (gone) {
        cache_reset(eng);
        eng->root = leaf;
        atomic_store_explicit(&eng->mvcc_root, leaf, memory_order_release);
        leaf = NULL;
        if (root && stm_ebr_retire(root, node_free_recursive_cb) != STM_OK) {
            /* leak: strictly safer than freeing under a pinned reader */
        }
    }
    if (c.known && s == STM_OK && !c.passed && c.n + c.again < c.most &&
        eng->left_ripe != 0u) {
        /* It went through the whole tree: what was found before the last commit and
         * is noted still is in it no more, or was in memory all the while and may
         * never have been counted. */
        eng->was_cut = true;
        left_out_drop(eng, 0u, eng->left_ripe);
    }
    *out_cut   = c.n;
    *out_again = c.again;
    pthread_mutex_unlock(&eng->serial_mu);
    if (leaf) eng_node_free(leaf);
    return s;
}

stm_status stm_btree_engine_cut_unreadable(stm_btree_engine *eng,
                                           const void *lo_key, size_t lo_key_len,
                                           const void *hi_key, size_t hi_key_len,
                                           uint64_t most, uint64_t *out_cut,
                                           uint64_t *out_again)
{
    if (!eng || !out_cut || !out_again || most == 0u) return STM_EINVAL;
    if ((lo_key_len && !lo_key) || (hi_key_len && !hi_key)) return STM_EINVAL;
    return engine_cut(eng, (eng_cut){ .lo = lo_key, .lo_len = lo_key_len,
                                      .hi = hi_key, .hi_len = hi_key_len,
                                      .most = most }, out_cut, out_again);
}

stm_status stm_btree_engine_cut_left_out(stm_btree_engine *eng, uint64_t most,
                                         uint64_t *out_cut, uint64_t *out_again)
{
    if (!eng || !out_cut || !out_again || most == 0u) return STM_EINVAL;
    return engine_cut(eng, (eng_cut){ .most = most, .known = true }, out_cut,
                      out_again);
}

uint64_t stm_btree_engine_left_out(stm_btree_engine *eng, uint64_t *out_since)
{
    *out_since = 0;
    if (!eng) return 0;
    pthread_mutex_lock(&eng->serial_mu);
    const uint64_t before = eng->left_ripe;
    *out_since = eng->left_out.n - before;
    pthread_mutex_unlock(&eng->serial_mu);
    return before;
}

/* ========================================================================= */
/* 9.8-BE-prepend (chunk 9): the lock-free writer path.                        */
/* ========================================================================= */

/* stm_ebr_destructor adapters. */
static void node_free_recursive_cb(void *p) { eng_node_free_recursive(p); }
static void node_free_single_cb(void *p)    { eng_node_free(p); }

/*
 * CAS-prepend `d` onto the published root's chain
 * (concurrency.tla::WriterPrependDelta). The caller is EBR-pinned, so
 * a root superseded between the mvcc_root load and the CAS is a husk
 * whose memory is grace-protected: the CAS then observes SEALED (every
 * supersede seals first) and the loop re-loads mvcc_root. One
 * unsealed-supersede exception exists — invalidate_memtree retires
 * the tree without sealing — and a prepend that lands on the dying
 * root linearises before the invalidation: the delta dies with the
 * tree exactly like every other uncommitted mutation the invalidate
 * reverts (the retire destructor drains it; no leak, no UAF).
 *
 * On success *out_depth carries the post-prepend chain depth (the
 * mini-consolidation trigger).
 */
static stm_status chain_prepend(stm_btree_engine *eng, eng_delta *d,
                                uint32_t *out_depth)
{
    for (uint32_t attempt = 0; attempt < ENG_SEAL_RETRY_MAX; attempt++) {
        eng_node *root = NULL;
        stm_status s = concurrent_root(eng, &root);
        if (s != STM_OK) return s;

        eng_delta *h = atomic_load_explicit(&root->chain_head,
                                            memory_order_acquire);
        while (h != ENG_CHAIN_SEALED) {
            d->next = h;
            if (atomic_compare_exchange_weak_explicit(
                    &root->chain_head, &h, d,
                    memory_order_release, memory_order_acquire)) {
                *out_depth = atomic_fetch_add_explicit(&root->chain_depth,
                                                       1u,
                                                       memory_order_relaxed)
                             + 1u;
                return STM_OK;
            }
            /* h reloaded by the failed CAS; re-check the seal. */
        }
        /* Sealed: re-load mvcc_root and retry; yield periodically so
         * a preempted sealer can finish its window. */
        if ((attempt + 1u) % ENG_SEAL_YIELD_EVERY == 0u)
            sched_yield();
    }
    return STM_EBUSY;                      /* see ENG_SEAL_RETRY_MAX */
}

/*
 * Fold a detached chain (LIFO, newest-first) into `clone`'s message
 * buffer as deep-copied msgs in ASCENDING seq order, appended after
 * the existing buffer content (in-memory order may rot; the resolver
 * is order-independent and eng_node_write re-normalises). On OOM the
 * clone keeps whatever was appended (the caller frees it wholesale)
 * and the chain is untouched — restorable.
 */
/* Reverse the LIFO segment [head..stop) into an ascending-seq pointer
 * scratch (v[0] = oldest; stop == NULL walks the whole chain). *out_k
 * = length; NULL scratch iff empty. */
static stm_status chain_to_ascending(eng_delta *head, eng_delta *stop,
                                     eng_delta ***out_v, uint32_t *out_k)
{
    uint32_t k = 0;
    for (eng_delta *d = head; d != stop; d = d->next) {
        if (k == UINT32_MAX) return STM_ECORRUPT;   /* defensive */
        k++;
    }
    *out_v = NULL;
    *out_k = k;
    if (!k) return STM_OK;
    eng_delta **v = eng_buf_alloc((size_t)k * sizeof *v);
    if (!v) return STM_ENOMEM;
    uint32_t i = k;
    for (eng_delta *d = head; d != stop; d = d->next) v[--i] = d;
    *out_v = v;
    return STM_OK;
}

/* Append deltas v[from..k) (ascending seq) to `node`'s message buffer
 * as deep copies. buf_count always covers exactly the fully-owned
 * slots, so a partial-OOM node frees cleanly. */
static stm_status msgs_append_deltas(eng_node *node,
                                     eng_delta *const *v,
                                     uint32_t from, uint32_t k)
{
    if (from >= k) return STM_OK;
    eng_msg *g = eng_buf_realloc(node->buf_msgs,
                                 ((size_t)node->buf_count + (k - from))
                                 * sizeof *g);
    if (!g) return STM_ENOMEM;
    node->buf_msgs = g;

    for (uint32_t i = from; i < k; i++) {
        const eng_delta *d = v[i];
        eng_msg m = { 0 };
        m.op  = (uint8_t)d->op;
        m.seq = d->seq;
        if (d->key_len) {
            m.key = eng_buf_alloc(d->key_len);
            if (!m.key) return STM_ENOMEM;
            memcpy(m.key, d->key, d->key_len);
            m.key_len = d->key_len;
        }
        if (d->value_len) {
            m.value = eng_buf_alloc(d->value_len);
            if (!m.value) { free(m.key); return STM_ENOMEM; }
            memcpy(m.value, d->value, d->value_len);
            m.value_len = d->value_len;
        }
        node->buf_msgs[node->buf_count] = m;
        node->buf_count++;
    }
    return STM_OK;
}

/*
 * The mini-flush round context (design §5.3.1). `round` is the set of
 * nodes CREATED this round — the clone, COW'd children, split
 * products, grow roots — i.e. the R172-F1 privacy discriminator: a
 * node in the round set is unpublished and mutable; anything else
 * reachable from the flush is (or may be) published and immutable.
 * `replaced` records the published nodes superseded by a COW copy;
 * they retire SINGLE-node at publish (their subtrees are shared with
 * the replacement) and are NEVER freed on failure (still published).
 *
 * Ownership rule (failure atomicity): every node the flush family
 * creates under a non-NULL cow ctx is tracked IMMEDIATELY at creation
 * (on track-OOM the creator frees it and fails), and no local error
 * path frees a tracked node — mini_ctx_free_round() is the single
 * owner on the discard path (single-node frees: round products never
 * own each other's arrays, only child POINTERS, which eng_node_free
 * ignores). Separator keys stay locally owned until spliced.
 */
struct eng_mini_ctx {            /* typedef'd in engine_internal.h */
    eng_node **round;
    uint32_t   n_round, cap_round;
    eng_node **replaced;
    uint32_t   n_repl, cap_repl;
};

static stm_status mini_vec_push(eng_node ***v, uint32_t *n, uint32_t *cap,
                                eng_node *node)
{
    if (*n == *cap) {
        uint32_t nc = *cap ? *cap * 2u : 8u;
        eng_node **nv = eng_buf_realloc(*v, (size_t)nc * sizeof *nv);
        if (!nv) return STM_ENOMEM;
        *v   = nv;
        *cap = nc;
    }
    (*v)[(*n)++] = node;
    return STM_OK;
}

/* Track a round-created node. On OOM the node is freed HERE (single —
 * at track time it is never linked anywhere yet) so the caller just
 * propagates the error. */
static stm_status mini_ctx_track(eng_mini_ctx *ctx, eng_node *node)
{
    stm_status s = mini_vec_push(&ctx->round, &ctx->n_round,
                                 &ctx->cap_round, node);
    if (s != STM_OK) eng_node_free(node);
    return s;
}

static bool mini_ctx_is_private(const eng_mini_ctx *ctx, const eng_node *n)
{
    for (uint32_t i = 0; i < ctx->n_round; i++)
        if (ctx->round[i] == n) return true;
    return false;
}

static bool mini_ctx_is_replaced(const eng_mini_ctx *ctx, const eng_node *n)
{
    for (uint32_t i = 0; i < ctx->n_repl; i++)
        if (ctx->replaced[i] == n) return true;
    return false;
}

/* Discard the round: single-free every round node (their child
 * pointers reference published nodes or round siblings — never owned)
 * and drop the vectors. Replaced nodes are NOT touched — they are
 * still the published tree. */
static void mini_ctx_free_round(eng_mini_ctx *ctx)
{
    for (uint32_t i = 0; i < ctx->n_round; i++)
        eng_node_free(ctx->round[i]);
    free(ctx->round);
    free(ctx->replaced);
    *ctx = (eng_mini_ctx){ 0 };
}

/* Publish-path teardown: the round nodes now ARE the published tree —
 * drop only the tracking vectors. (The replaced nodes were EBR-retired
 * by the caller.) */
static void mini_ctx_free_vectors(eng_mini_ctx *ctx)
{
    free(ctx->round);
    free(ctx->replaced);
    *ctx = (eng_mini_ctx){ 0 };
}

/* Does any round node reference `n` as a direct child? The flushed-
 * round husk sweep's transfer test: a husk child that the round family
 * still references (at ANY index — splices shift slots, splits move
 * children to peel-rights) has its ownership transferred to the
 * published family and must NOT be retired. The scan reads slots with
 * acquire — the round nodes are published by the time the sweep runs,
 * so a cold reader may be CAS-linking a slot concurrently (its fresh
 * load is a different allocation and can never equal `n`). */
static bool mini_ctx_family_references(const eng_mini_ctx *ctx,
                                       const eng_node *n)
{
    for (uint32_t i = 0; i < ctx->n_round; i++) {
        const eng_node *r = ctx->round[i];
        if (r->is_leaf || !r->children) continue;
        for (uint32_t j = 0; j < r->n_pivots + 1u; j++)
            if (eng_child_mem_acquire(&r->children[j]) == n) return true;
    }
    return false;
}

/*
 * Tombstone-sweep one superseded internal node's child slots and
 * dispose of each occupant by IDENTITY (R177 F1). Applies to BOTH
 * single-retired classes of a flushed round — the husk root and every
 * COW-replaced node: a pinned wait-free descent can CAS-link a fresh
 * cold load into a superseded node's NULL slot right up to grace end,
 * and the single-node free would leak it (the exact late-link class
 * ENG_CHILD_TOMBSTONE exists for). Dispositions: NULL — nothing;
 * COW-replaced this round — single-retired by the caller's replaced
 * loop; still referenced anywhere in the round family — ownership
 * transferred, leave it; otherwise a reader's late link (a disjoint
 * fresh-load subtree) — recursive retire. No index adoption ever (a
 * shifted slot could bind it to the wrong key range). A reader that
 * hits the tombstone mid-descent restarts from mvcc_root
 * (load_child's out_stale arm).
 */
static void mini_sweep_node_slots(eng_mini_ctx *ctx, eng_node *n)
{
    if (n->is_leaf || !n->children) return;
    for (uint32_t i = 0; i < n->n_pivots + 1u; i++) {
        eng_node *late = __atomic_exchange_n(&n->children[i].mem,
                                             ENG_CHILD_TOMBSTONE,
                                             __ATOMIC_ACQ_REL);
        if (!late) continue;
        if (mini_ctx_is_replaced(ctx, late)) continue;
        if (mini_ctx_family_references(ctx, late)) continue;
        if (stm_ebr_retire(late, node_free_recursive_cb) != STM_OK) {
            /* leak — safer than freeing under a pinned reader */
        }
    }
}

/* Free a peel vector's separator keys + backing array WITHOUT touching
 * the right nodes — the cow-mode counterpart of
 * eng_split_vec_free_deep (rights are round-tracked; the round sweep
 * owns them). */
static void split_vec_free_cow(eng_split_vec *vec)
{
    for (uint32_t i = 0; i < vec->n; i++)
        free(vec->v[i].sep_key);
    free(vec->v);
    *vec = (eng_split_vec){ 0 };
}

/* Defined with the flush family / commit clone arm below; the mini
 * (which lexically precedes them) drives all three. */
static stm_status shadow_consolidate(stm_btree_engine *eng,
                                     eng_node **shadowp,
                                     eng_delta *head, eng_delta *stop,
                                     eng_mini_ctx *cow);
static stm_status grow_root_absorb(stm_btree_engine *eng, eng_node **rootp,
                                   eng_split_vec *vec, bool publish,
                                   eng_mini_ctx *cow);

/*
 * Inline mini-consolidation (design 2.2 / 5.3 / 5.3.1, the btree_lf
 * consolidate analog): drain the root chain into a COW clone, bound
 * the clone's buffer with a size-triggered Bε flush (#367), publish,
 * EBR-retire the superseded nodes and the detached chain.
 * Trylock-only — a running commit, another mini, or any serial op
 * just leaves the chain long until a later prepend retries (bounded
 * reader cost, never blocked writers).
 *
 * Lock order: serial_mu OUTER -> commit_mu INNER (the documented
 * future-co-holder order from engine_internal.h, realised here).
 * serial_mu excludes serial descents mutating the tree under the
 * clone; commit_mu excludes commits and other minis, and makes the
 * (eng->root, mvcc_root) swap atomic against slow-warm readers.
 *
 * An INTERNAL root clones shallow: the clone SHARES the subtree
 * (children[].mem pointers copied) — sound because the husk retires
 * with the SINGLE-node destructor: ownership of the shared children
 * transfers atomically to the clone at publish; a reader pinned on
 * the husk still descends them (immutable, alive) until its epoch
 * exits. A LEAF root (#367 — pre-5.3.1 the mini bailed and the chain
 * grew unboundedly between commits) clones RESIDENT (a deep entry
 * copy, bounded by the payload cap) and has the segment APPLIED,
 * splitting + growing to an internal root on overflow — the
 * shadow_consolidate leaf arm the commit clone path already uses.
 *
 * #367 phase order (design §5.3.1). Everything fallible — the clone,
 * the round-1 bulk fold, the size-triggered COW flush (which may READ
 * child nodes from the pool) — runs UNSEALED, with the live chain
 * serving readers and absorbing writers; the seal window stays
 * allocation-only (suffix fold + publish + sweep), preserving the
 * chain_prepend spinners' "a seal window does no I/O" bound. Failure
 * anywhere before publish discards the round: every round-created
 * node is freed single (mini_ctx_free_round), the published tree and
 * the live chain are byte-untouched.
 */
static void engine_try_mini_consolidate(stm_btree_engine *eng)
{
    if (pthread_mutex_trylock(&eng->serial_mu) != 0) return;
    if (pthread_mutex_trylock(&eng->commit_mu) != 0) {
        pthread_mutex_unlock(&eng->serial_mu);
        return;
    }

    eng_node *root = eng->root;            /* mirror of mvcc_root here */
    eng_delta *detached = NULL;
    eng_node  *clone    = NULL;   /* the direct copy of root (sweep pair) */
    eng_node  *top      = NULL;   /* the round's outgoing root (may grow) */
    bool       published = false;
    eng_mini_ctx  ctx  = { 0 };
    eng_split_vec rvec = { 0 };
    /* Leaf applies route tombstoned spill chains into the commit
     * bookkeeping; a DISCARDED round must truncate them back or the
     * next commit frees spill blocks the published tree still
     * references (the commit_flush_clone orphan_base discipline). */
    uint32_t orphan_base = eng->orphaned_spill_blocks.n;

    if (eng->pending.active) goto out;     /* commit window open */
    if (!root) goto out;
    if (atomic_load_explicit(&root->chain_depth, memory_order_relaxed) <
        ENG_CONSOLIDATE_THRESHOLD)
        goto out;                          /* raced a prior mini */

    /* Build the clone BEFORE sealing — the live chain keeps serving
     * readers and writers across the fallible part. */
    clone = root->is_leaf ? eng_node_clone_resident(root)
                          : eng_node_clone_shallow(root);
    if (!clone) goto out;
    if (mini_ctx_track(&ctx, clone) != STM_OK) {   /* frees clone on OOM */
        clone = NULL;
        goto out;
    }
    top = clone;

    /* Round 1 — UNSEALED bulk fold (R174 F2): the segment below a
     * captured head is immutable (prepend-only; ->next never mutated),
     * so the O(chain) alloc+copy work runs with readers and writers
     * fully live. A fold failure here just discards the round — the
     * live chain was never touched. Internal top: append to the
     * buffer; leaf top: apply + split + grow (§5.3.1). */
    eng_delta *snap = atomic_load_explicit(&root->chain_head,
                                           memory_order_acquire);
    if (!snap) goto out;                   /* raced empty */
    if (shadow_consolidate(eng, &top, snap, NULL, &ctx) != STM_OK)
        goto out;

    /* #367: the size-triggered COW flush. Still UNSEALED — the flush
     * may read cold children from the pool, which must never sit in
     * the spinners' seal window. Each pass fully drains the top's
     * buffer (detach-up-front); root-level peels grow the tree; the
     * grown root's buffer is empty, so the loop terminates — the cap
     * is defensive (corrupt-shape backstop, the commit loop's twin). */
    bool flushed = false;
    for (uint32_t round = 0; ; round++) {
        if (round > ENG_FLUSH_MAX_RECURSION) goto out;
        if (top->is_leaf || !top->buf_count ||
            eng_msgs_region_bytes(top->buf_msgs, top->buf_count) <=
                ENG_BUFFER_REGION_MAX)
            break;
        flushed = true;
        if (eng_flush_node(eng, top, 0, /*last=*/true, &rvec, &ctx) !=
            STM_OK)
            goto out;
        if (rvec.n &&
            grow_root_absorb(eng, &top, &rvec, /*publish=*/false,
                             &ctx) != STM_OK) {
            rvec = (eng_split_vec){ 0 };   /* freed inside on failure */
            goto out;
        }
    }

    /* Seal + the suffix: only the deltas that arrived DURING the fold
     * + flush window — bounded by the arrival rate over one pass,
     * zero-to-few in practice. Allocation-only (an internal top
     * appends; a still-leaf top applies in memory). */
    detached = atomic_exchange_explicit(&root->chain_head, ENG_CHAIN_SEALED,
                                        memory_order_acq_rel);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (mini_seal_hook) mini_seal_hook(eng, mini_seal_hook_arg);
#endif
    if (detached != snap &&
        shadow_consolidate(eng, &top, detached, snap, &ctx) != STM_OK) {
        /* Failure mid-suffix: restore the detached chain (no other
         * sealer exists under commit_mu; spinners CAS onto the
         * restored head) — nothing lost, nothing published. */
        atomic_store_explicit(&root->chain_head, detached,
                              memory_order_release);
        detached = NULL;
        goto out;
    }
    top->dirty = true;

    eng->root = top;
    atomic_store_explicit(&eng->mvcc_root, top, memory_order_release);
    published = true;

    /* Tombstone sweep (see ENG_CHILD_TOMBSTONE): claim every husk
     * child slot so a pinned descent can no longer link into a node
     * whose retire is NON-recursive. A LEAF husk has no child slots —
     * no sweep.
     *
     * FOLD-ONLY round (the pre-#367 shape — clone structure identical
     * to the husk, index pairing exact): a link that landed between
     * the shallow copy and this xchg is adopted into the clone's
     * still-cold slot — or, if a reader already linked the clone's
     * slot independently, retired (recursively: deeper links may hang
     * off it by the time grace ends).
     *
     * FLUSHED round (#367): splices SHIFT the clone's child slots and
     * splits MOVE children into peel-rights, so index pairing is
     * unsound for both the adopt and the retire — a slot-i mismatch
     * proves nothing about slot-i's OLD child, which may live on
     * elsewhere in the family (retiring it recursively would free
     * live, published-reachable nodes: the UAF this comment is the
     * scar of). Instead: claim the slot, then dispose `late` by
     * IDENTITY — COW-replaced this round -> single-retired below;
     * still referenced anywhere in the round family -> ownership
     * transferred, leave it; otherwise it is a reader's late link
     * under the husk (a disjoint fresh load) -> recursive retire. No
     * adoption — a shifted slot could bind it to the wrong key range. */
    if (!root->is_leaf) {
        if (!flushed) {
            for (uint32_t i = 0; i < root->n_pivots + 1u; i++) {
                eng_node *late = __atomic_exchange_n(
                    &root->children[i].mem, ENG_CHILD_TOMBSTONE,
                    __ATOMIC_ACQ_REL);
                /* Acquire: the published clone's slot may be
                 * CAS-linked by a cold descent at this instant (R174
                 * F3 — the CAS below is authoritative either way; the
                 * atomic read keeps the module race-free formally,
                 * not just behaviorally). */
                if (late == eng_child_mem_acquire(&clone->children[i]))
                    continue;                           /* shared/NULL */
                eng_node *expect = NULL;
                if (!eng_child_mem_cas_link(&clone->children[i], &expect,
                                            late)) {
                    if (stm_ebr_retire(late, node_free_recursive_cb)
                        != STM_OK) {
                        /* leak — safer than freeing under a pinned
                         * reader (late == NULL lands here harmlessly:
                         * retire rejects it with EINVAL) */
                    }
                }
            }
        } else {
            mini_sweep_node_slots(&ctx, root);
        }
    }

    /* R177 F1: every COW-replaced node retires SINGLE below, so its
     * slots need the same tombstone discipline as the husk root — a
     * reader pinned on the OLD tree can cold-CAS a fresh load into a
     * replaced node's NULL slot until grace ends, and without the
     * sweep the single free would leak that whole fresh subtree.
     * (Replaced nodes exist only on flushed rounds; internal ones
     * only — the helper no-ops on leaves.) */
    for (uint32_t i = 0; i < ctx.n_repl; i++)
        mini_sweep_node_slots(&ctx, ctx.replaced[i]);

    /* The husk's cache entry (keyed by its paddr) must not outlive it;
     * safe to reset wholesale — readers never touch the cache and both
     * serialising mutexes are held. */
    cache_reset(eng);

    /* Grace-deferred reclamation; a retire-record OOM leaks (strictly
     * safer than freeing under a pinned reader). The COW-replaced
     * nodes retire SINGLE — each one's subtree lives on, shared with
     * its round replacement (deeper replaced nodes never appear in
     * the husk sweep; this loop is their only retire site). */
    if (stm_ebr_retire(root, node_free_single_cb) != STM_OK) { /* leak */ }
    if (stm_ebr_retire(detached, eng_delta_chain_free) != STM_OK) { /* leak */ }
    for (uint32_t i = 0; i < ctx.n_repl; i++) {
        if (stm_ebr_retire(ctx.replaced[i], node_free_single_cb)
            != STM_OK) { /* leak */ }
    }
    (void)stm_ebr_try_advance();

out:
    if (published) {
        mini_ctx_free_vectors(&ctx);   /* nodes ARE the published tree */
    } else {
        /* Discard the round: single-free every round-created node
         * (clone, COW children, split products, grow roots — child
         * POINTERS are never owned); free any peel seps + vec array
         * (the rights are round nodes); truncate the stale orphan
         * pushes. The published tree and the live chain are
         * byte-untouched. */
        eng->orphaned_spill_blocks.n = orphan_base;
        split_vec_free_cow(&rvec);
        mini_ctx_free_round(&ctx);
    }
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_mutex_unlock(&eng->serial_mu);
}

/*
 * Common validated writer entry: latch the concurrent regime, mint a
 * seq, deep-copy the mutation into a delta, prepend, maybe mini-
 * consolidate. The caller is inside an EBR epoch (public contract).
 */
/* Adds (or takes back) one prepend in the mint_* or the tot_* totals. */
static void acct_count(stm_btree_engine *eng, bool mint, bool ins,
                       uint64_t bytes, uint64_t sp, bool add)
{
    _Atomic(uint64_t) *put = mint ? &eng->acct_mint_put : &eng->acct_tot_put;
    _Atomic(uint64_t) *pb  = mint ? &eng->acct_mint_put_bytes
                                  : &eng->acct_tot_put_bytes;
    _Atomic(uint64_t) *spl = mint ? &eng->acct_mint_spill
                                  : &eng->acct_tot_spill;
    _Atomic(uint64_t) *del = mint ? &eng->acct_mint_del : &eng->acct_tot_del;
    if (add) {
        if (ins) {
            atomic_fetch_add_explicit(pb, bytes, memory_order_release);
            atomic_fetch_add_explicit(put, 1u, memory_order_release);
            if (sp) atomic_fetch_add_explicit(spl, sp, memory_order_release);
        } else {
            atomic_fetch_add_explicit(del, 1u, memory_order_release);
        }
    } else {
        if (ins) {
            atomic_fetch_sub_explicit(put, 1u, memory_order_release);
            atomic_fetch_sub_explicit(pb, bytes, memory_order_release);
            if (sp) atomic_fetch_sub_explicit(spl, sp, memory_order_release);
        } else {
            atomic_fetch_sub_explicit(del, 1u, memory_order_release);
        }
    }
}

static stm_status engine_prepend_op(stm_btree_engine *eng, eng_delta_op op,
                                    const void *key, size_t key_len,
                                    const void *value, size_t value_len)
{
    /* Latch BEFORE the delta can become visible: any commit that can
     * observe the delta (chain load-acquire) then also observes the
     * latch (it is sequenced before the publishing CAS-release). The
     * FIRST _concurrent op can race an in-flight legacy-arm commit
     * (CF-4 C's reclaim pair commits under fs->global SH beside SH
     * writers), and that is benign: every production write is a
     * _concurrent prepend, so a never-latched engine has no dirty node
     * but a fresh empty root leaf, whose write touches nothing a reader
     * reads (one holding messages at rest commits through the clone arm,
     * whose drain and merges stay on the shadow); the legacy finalize
     * republishes the same root and leaves chain_head alone, so the
     * delta reaches the next (clone) commit. A
     * failed legacy commit drops the chain with the in-memory tree, but
     * a failed sync commit wedges the filesystem: a crash's loss. */
    atomic_store_explicit(&eng->concurrent_regime, true,
                          memory_order_release);

    /* Resolve the root BEFORE minting the seq: on a lazily-opened
     * engine the slow-warm inside concurrent_root runs load_root,
     * which SEEDS next_delta_seq from the persisted high water — a
     * seq minted first would order below already-persisted messages
     * and invert newest-wins after the next consolidation. */
    eng_node *seed_root = NULL;
    stm_status rs = concurrent_root(eng, &seed_root);
    if (rs != STM_OK) return rs;

    uint64_t seq = atomic_fetch_add_explicit(&eng->next_delta_seq, 1u,
                                             memory_order_relaxed) + 1u;
    if (seq > STM_BTNODE_MSG_SEQ_MAX)
        return STM_ERANGE;                 /* 48-bit wire bound */

    eng_delta *d = eng_delta_new(op, seq, key, (uint32_t)key_len,
                                 value, (uint32_t)value_len);
    if (!d) return STM_ENOMEM;

    /* Minted before the CAS, so a debt read after a commit loads its
     * head counts every delta that head carries; landed after it, so
     * the totals a commit reads before its head count only deltas it
     * consumes (they become the next base). */
    bool     ins   = op == ENG_DELTA_INSERT;
    uint64_t bytes = ins ? eng_leaf_entry_bytes(key_len, value_len) : 0u;
    uint64_t sp    = ins ? stm_btree_engine_spill_blocks(key_len, value_len)
                         : 0u;
    acct_count(eng, true, ins, bytes, sp, true);

    uint32_t depth = 0;
    stm_status s = chain_prepend(eng, d, &depth);
    if (s != STM_OK) {
        acct_count(eng, true, ins, bytes, sp, false);
        eng_delta_free(d);
        return s;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (prepend_hook) prepend_hook(eng, prepend_hook_arg);
#endif
    acct_count(eng, false, ins, bytes, sp, true);

    if (depth >= ENG_CONSOLIDATE_THRESHOLD)
        engine_try_mini_consolidate(eng);
    return STM_OK;
}

/* CF-2d: the injected-seal test knob — see the engine_internal.h
 * contract. Same countdown idiom as eng_test_oom_countdown (the
 * fetch_sub that returns 0 fires AND lands the value on -1 =
 * disabled, so skip-N-fire-once needs no explicit re-arm), plus the
 * -2 fire-always sentinel: every wait-free attempt busy, so only a
 * blocking form's locked leg lands the op. */
#ifdef STRATUM_BUILD_TESTING_HOOKS
_Atomic(int) eng_test_busy_countdown = -1;
#endif

static bool eng_test_busy_fire(void)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return eng_test_fire(&eng_test_busy_countdown);
#else
    return false;
#endif
}

stm_status stm_btree_engine_insert_concurrent(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len,
                                              const void *value,
                                              size_t value_len)
{
    if (!eng || !ebr)               return STM_EINVAL;
    if (key_len   && !key)          return STM_EINVAL;
    if (value_len && !value)        return STM_EINVAL;
    (void)ebr;                             /* caller's pre-enter contract */
    ENGINE_PIN_CHECK(eng, ebr);

    /* The serial insert's bounds, its key cap among them (a delta must
     * be expressible as an on-disk message — key_len:2 on the wire,
     * STM_METAKEY-scale by policy). */
    if (value_len > STM_BTREE_ENGINE_MAX_VALUE_BYTES) return STM_ERANGE;
    if (key_len > STM_BTNODE_MSG_KEY_MAX)             return STM_ERANGE;
    size_t spilled_entry = (size_t)STM_BTNODE_ENTRY_HDR_SIZE + key_len +
                           ENG_VAL_TAG_SIZE + ENG_SPILL_INDIRECT_SIZE;
    if (spilled_entry > ENG_MAX_ITEM_BYTES) return STM_ERANGE;

    if (eng_test_busy_fire()) return STM_EBUSY;   /* CF-2d injection */

    return engine_prepend_op(eng, ENG_DELTA_INSERT, key, key_len,
                             value, value_len);
}

stm_status stm_btree_engine_delete_concurrent(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len)
{
    if (!eng || !ebr)      return STM_EINVAL;
    if (key_len && !key)   return STM_EINVAL;
    (void)ebr;
    ENGINE_PIN_CHECK(eng, ebr);
    if (key_len > STM_BTNODE_MSG_KEY_MAX) return STM_ERANGE;

    if (eng_test_busy_fire()) return STM_EBUSY;   /* CF-2d injection */

    return engine_prepend_op(eng, ENG_DELTA_DELETE, key, key_len, NULL, 0);
}

/* ========================================================================= */
/* Bε flush (9.8-BE-flush, chunk 8).                                           */
/* ========================================================================= */

/*
 * The flush moves an internal node's buffered messages exactly one
 * tree level down (design §5.2): an internal child absorbs them into
 * its own buffer (recursing when that buffer crosses the region cap);
 * a leaf child has them APPLIED. Splits are handled EAGERLY — the
 * over-cap check runs after every single splice, so every
 * eng_split_internal call sees a total at most one splice past
 * ENG_INTERNAL_PC_CAP — within the chooser's feasible band
 * T <= 2 x PC_CAP - max_pivot (the band argument in the reference
 * doc's chunk-8 section; R173 F3 — NOT R172 F4's narrower 4/3-cap
 * proof). Because one flush can peel a node more than once, peels
 * accumulate in an eng_split_vec instead of a single split_result;
 * message routing mid-flush goes through the FAMILY (the node plus
 * its peels so far) so a peel's key range keeps receiving its
 * messages after the split.
 *
 * R172 F1 (BINDING): everything here mutates buf_msgs and node
 * structure. It may only run on a subtree no wait-free reader can be
 * traversing — reader safety is COW, never writer exclusion. Two
 * callers satisfy that differently: the commit path runs on a fully
 * private shadow / the caller-serialized legacy memtree (cow == NULL —
 * no per-node discrimination needed), and the #367 mini-flush (design
 * §5.3.1) runs on the LIVE tree's node graph with a round context
 * (cow != NULL) that COWs every published node before mutating it.
 */

static int msg_seq_cmp(const void *a, const void *b)
{
    const eng_msg *ma = a, *mb = b;
    if (ma->seq < mb->seq) return -1;
    if (ma->seq > mb->seq) return 1;
    return 0;
}

static stm_status split_vec_push(eng_split_vec *vec,
                                 uint8_t *sep_key, uint32_t sep_len,
                                 eng_node *right)
{
    if (vec->n == vec->cap) {
        uint32_t nc = vec->cap ? vec->cap * 2u : 4u;
        eng_split_ent *nv = eng_buf_realloc(vec->v, (size_t)nc * sizeof *nv);
        if (!nv) return STM_ENOMEM;        /* caller frees sep_key/right */
        vec->v   = nv;
        vec->cap = nc;
    }
    vec->v[vec->n++] = (eng_split_ent){ .sep_key = sep_key,
                                        .sep_len = sep_len,
                                        .right   = right };
    return STM_OK;
}

/*
 * Route `key` across the flush family: `node` plus the siblings
 * peeled off it so far. A peel covers [its separator, the next-higher
 * separator); node keeps (-inf, min separator) — so the member with
 * the LARGEST separator <= key covers key (key == sep routes to the
 * peel, matching the split partition's `>= sep -> right`).
 */
static eng_node *flush_family_route(eng_node *node, const eng_split_vec *vec,
                                    const void *key, size_t key_len)
{
    eng_node            *best = node;
    const eng_split_ent *bs   = NULL;
    for (uint32_t i = 0; i < vec->n; i++) {
        const eng_split_ent *e = &vec->v[i];
        if (eng_key_cmp(e->sep_key, e->sep_len, key, key_len) <= 0 &&
            (!bs || eng_key_cmp(e->sep_key, e->sep_len,
                                bs->sep_key, bs->sep_len) > 0)) {
            best = e->right;
            bs   = e;
        }
    }
    return best;
}

/*
 * Eager self-split of family member `t`, run immediately after every
 * splice into it. The while is defensive — the eager discipline keeps
 * the total within one splice of the cap, so one split always
 * suffices (and strictly reduces the byte count, so the loop
 * terminates regardless).
 *
 * cow (§5.3.1): a split right is round-tracked at creation; on any
 * later failure it is the round sweep's to free — never freed here
 * (and never RECURSIVELY: under cow its moved-over child pointers are
 * published nodes).
 */
static stm_status flush_eager_split(eng_node *t, eng_split_vec *out_vec,
                                    eng_mini_ctx *cow)
{
    while (eng_internal_payload_bytes(t) > ENG_INTERNAL_PC_CAP) {
        eng_node *right = NULL;
        uint8_t  *sep   = NULL;
        uint32_t  sl    = 0;
        stm_status s = eng_split_internal(t, &right, &sep, &sl);
        if (s != STM_OK) return s;
        if (cow) {
            s = mini_ctx_track(cow, right);    /* frees right on OOM */
            if (s != STM_OK) { free(sep); return s; }
        }
        s = split_vec_push(out_vec, sep, sl, right);
        if (s != STM_OK) {
            free(sep);
            /* The moved-out half is no longer reachable from t —
             * freeing it here cannot double-free with the caller's
             * memtree invalidation. Under cow the round sweep owns
             * it instead. */
            if (!cow) eng_node_free_recursive(right);
            return s;
        }
    }
    return STM_OK;
}

/*
 * Splice one child-level peel (sep, right) into the family member
 * covering sep, then eagerly re-split that member. Owns (sep, right):
 * on failure the sep is freed, and right too UNLESS a cow ctx owns it
 * (round-tracked by the split that created it).
 */
static stm_status flush_absorb_peel(eng_node *node, eng_split_vec *out_vec,
                                    uint8_t *sep, uint32_t sep_len,
                                    eng_node *right, eng_mini_ctx *cow)
{
    eng_node *t = flush_family_route(node, out_vec, sep, sep_len);
    stm_status s = eng_internal_reserve_splice(t);
    if (s != STM_OK) {
        free(sep);
        if (!cow) eng_node_free_recursive(right);
        return s;
    }
    eng_internal_splice(t, eng_pivot_child_for(t, sep, sep_len),
                        sep, sep_len, right);
    /* The splice mutated t's structure — commit_node must rewrite it.
     * flush_walk's absorb target need not be otherwise dirty (its own
     * buffer may be under-cap): R173 F1. */
    t->dirty = true;
    return flush_eager_split(t, out_vec, cow);
}

/* Move message *m into an internal child's buffer (struct copy — the
 * key/value heap transfers; the caller zeroes the source slot). Exact
 * realloc per append: counts are bounded by the region cap plus the
 * in-flight batch, both small. */
static stm_status flush_buf_append(eng_node *child, const eng_msg *m)
{
    eng_msg *g = eng_buf_realloc(child->buf_msgs,
                                 ((size_t)child->buf_count + 1u) * sizeof *g);
    if (!g) return STM_ENOMEM;
    child->buf_msgs = g;
    g[child->buf_count++] = *m;
    return STM_OK;
}

/*
 * Apply one message to a leaf child. INSERT upserts (a message value
 * is wire-bounded far below the spill threshold, but eng_leaf_put
 * handles any size uniformly — spill is decided downstream by
 * leaf_sync_spill at commit, which runs AFTER the flush). DELETE
 * removes if present, routing an orphaned spill chain to the commit
 * bookkeeping; a DELETE for an absent key is a no-op.
 */
static stm_status flush_leaf_apply(stm_btree_engine *eng, eng_node *leaf,
                                   const eng_msg *m)
{
    if (m->op == ENG_DELTA_INSERT)
        return eng_leaf_put(leaf, m->key, m->key_len,
                            m->value, m->value_len);
    bool found = false;
    uint32_t i = eng_leaf_lower_bound(leaf, m->key, m->key_len, &found);
    if (!found) return STM_OK;
    return eng_leaf_remove(leaf, i, &eng->orphaned_spill_blocks);
}

/*
 * Resolve child `idx` of round-private `parent` for MUTATION under the
 * mini-flush ctx (design §5.3.1). Only private nodes are ever flushed
 * under cow, so the slot is plainly accessible (no reader can reach
 * an unpublished parent). Three cases:
 *
 *  - resident + round-private: already ours — return it;
 *  - resident + published (inherited by the shallow clone, or a COW
 *    survivor of an earlier round now reachable from the published
 *    tree): COW single-node — a leaf child deep (it owns its entries),
 *    an internal child shallow (deep pivots + deep buffer, shared
 *    grandchildren) — replace the slot, record the old node for a
 *    SINGLE-node retire at publish (its subtree is shared with the
 *    replacement);
 *  - cold: read from disk straight into the private slot (fresh
 *    memory is private by construction). Same kind gate as
 *    load_child; no cache consult (the mini resets it at publish, and
 *    old-tree nodes sit there under the same paddrs — the shadow-
 *    flush rationale at load_child applies verbatim).
 *
 * The bptr identity (paddr/gen/csum) is untouched — the COW copies it,
 * and the next commit rewrites the dirty node + rebinds the bptr as
 * for any dirty node.
 */
static stm_status cow_load_child(stm_btree_engine *eng, eng_mini_ctx *cow,
                                 eng_node *parent, uint32_t idx,
                                 eng_node **out)
{
    eng_child *ch  = &parent->children[idx];
    eng_node  *mem = ch->mem;              /* private parent — plain */

    if (mem == ENG_CHILD_TOMBSTONE)
        return STM_ECORRUPT;               /* private slots are never swept */

    if (mem && mini_ctx_is_private(cow, mem)) {
        *out = mem;
        return STM_OK;
    }

    if (mem) {
        eng_node *copy = mem->is_leaf ? eng_node_clone_resident(mem)
                                      : eng_node_clone_shallow(mem);
        if (!copy) return STM_ENOMEM;
        stm_status s = mini_ctx_track(cow, copy);   /* frees copy on OOM */
        if (s != STM_OK) return s;
        s = mini_vec_push(&cow->replaced, &cow->n_repl, &cow->cap_repl,
                          mem);
        if (s != STM_OK) return s;         /* copy is round-owned — swept */
        ch->mem = copy;
        *out = copy;
        return STM_OK;
    }

    eng_node *child = NULL;
    stm_status s = eng_node_read(eng, ch->paddr, ch->gen, ch->csum, &child);
    if (s != STM_OK) return s;
    if (child->is_leaf != ch->is_leaf) {
        eng_node_free(child);              /* never linked — plain free */
        return STM_ECORRUPT;
    }
    s = mini_ctx_track(cow, child);        /* frees child on OOM */
    if (s != STM_OK) return s;
    ch->mem = child;
    *out = child;
    return STM_OK;
}

/* The rightmost of `node` and the siblings split off it so far. */
static const eng_node *flush_family_last(const eng_node *node,
                                         const eng_split_vec *vec)
{
    const eng_split_ent *best = NULL;
    for (uint32_t i = 0; i < vec->n; i++) {
        const eng_split_ent *e = &vec->v[i];
        if (!best || eng_key_cmp(e->sep_key, e->sep_len,
                                 best->sep_key, best->sep_len) > 0)
            best = e;
    }
    return best ? best->right : node;
}

stm_status eng_flush_node(stm_btree_engine *eng, eng_node *node,
                           uint32_t depth, bool last, eng_split_vec *vec,
                           eng_mini_ctx *cow)
{
    if (depth >= ENG_FLUSH_MAX_RECURSION) return STM_ECORRUPT;
    if (node->is_leaf || !node->buf_count) return STM_OK;

    /* Detach the WHOLE buffer up front (design §5.2 step 5's clear) —
     * a split of `node` mid-delivery then partitions an empty buffer.
     * From here every exit leaves the buffer detached and node dirty;
     * an error mid-delivery leaves the memtree half-mutated and the
     * caller MUST drop it (the durable tree still holds every
     * message — nothing is lost or duplicated). */
    eng_msg  *msgs = node->buf_msgs;
    uint32_t  n    = node->buf_count;
    node->buf_msgs  = NULL;
    node->buf_count = 0;
    node->dirty     = true;

    /* Deliver in ascending-seq order so per-key newest-wins holds at
     * every recipient (bepsilon.tla::FlushPreservesNewestWins) — the
     * in-memory array order is not trustworthy (chunk 7b). */
    qsort(msgs, n, sizeof *msgs, msg_seq_cmp);

    stm_status s = STM_OK;
    for (uint32_t i = 0; i < n && s == STM_OK; i++) {
        eng_msg  *m   = &msgs[i];
        eng_node *f   = flush_family_route(node, vec, m->key, m->key_len);
        uint32_t  idx = eng_pivot_child_for(f, m->key, m->key_len);
        eng_node *child = NULL;
        s = cow ? cow_load_child(eng, cow, f, idx, &child)
                : load_child(eng, f, idx, /*use_cache=*/false, &child, NULL);
        if (s != STM_OK) break;

        if (!child->is_leaf) {
            s = flush_buf_append(child, m);
            if (s != STM_OK) break;
            /* Heap ownership moved into the child; keep the source
             * slot inert for the final array free. */
            m->key = NULL;  m->value = NULL;
            m->key_len = 0; m->value_len = 0;
            child->dirty = true;
            if (eng_msgs_region_bytes(child->buf_msgs, child->buf_count) >
                ENG_BUFFER_REGION_MAX) {
                /* The child's buffer crossed the region cap — flush it
                 * in turn. Its peels sit at THIS node's level: splice
                 * each into the family. */
                eng_split_vec cvec = { 0 };
                bool clast = last && idx == f->n_pivots &&
                             f == flush_family_last(node, vec);
                s = eng_flush_node(eng, child, depth + 1u, clast, &cvec, cow);
                for (uint32_t j = 0; s == STM_OK && j < cvec.n; j++) {
                    eng_split_ent *e = &cvec.v[j];
                    s = flush_absorb_peel(node, vec, e->sep_key, e->sep_len,
                                          e->right, cow);
                    e->sep_key = NULL;      /* consumed (or freed) */
                    e->right   = NULL;
                }
                /* Un-spliced remainder: under cow the rights are
                 * round-tracked — free the seps + array only. */
                if (cow) split_vec_free_cow(&cvec);
                else     eng_split_vec_free_deep(&cvec);
            }
        } else {
            s = flush_leaf_apply(eng, child, m);
            if (s != STM_OK) break;
            child->dirty = true;
            if (eng_leaf_payload_bytes(child) > ENG_PAYLOAD_CAP) {
                s = eng_internal_reserve_splice(f);
                if (s != STM_OK) break;
                eng_node *right = NULL;
                uint8_t  *sep   = NULL;
                uint32_t  sl    = 0;
                bool tail = last && idx == f->n_pivots &&
                            f == flush_family_last(node, vec) &&
                            eng_leaf_ends_with(child, m->key, m->key_len);
                s = eng_split_leaf(child, tail, &right, &sep, &sl);
                if (s != STM_OK) break;
                if (cow) {
                    s = mini_ctx_track(cow, right);  /* frees right on OOM */
                    if (s != STM_OK) { free(sep); break; }
                }
                eng_internal_splice(f, idx, sep, sl, right);
                s = flush_eager_split(f, vec, cow);
            }
        }
    }

    eng_msg_array_free(msgs, n);
    return s;
}

/*
 * Commit-time flush (design §3.4 step 2): every commit drains every
 * internal node's buffer to the leaves, so a durable tree holds no
 * buffered message and the next commit's bound owes nothing for one.
 * Top-down: a node drains before its children are visited, and a
 * message only moves down, so each child is visited after the last
 * delivery to it. A node's peels splice into its parent's family; the
 * root's peels bubble to the commit wrapper for the root grow. Children
 * are read at a live bound — splices from a child's flush grow the
 * count, and the freshly spliced siblings re-check. A child not in
 * memory holds no buffer unless the durable tree predates the drain:
 * `cold` loads every internal one then, and on a `private_tree` (the
 * clone arm's shadow, which no reader can reach) a loaded subtree that
 * stays clean is dropped again.
 */
static stm_status flush_walk(stm_btree_engine *eng, eng_node *node,
                             uint32_t depth, bool last, bool cold,
                             bool private_tree, eng_split_vec *vec)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    if (node->is_leaf) return STM_OK;

    bool drain = node->buf_count != 0;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (partial_flush_for_test)          /* the rule before every commit drained */
        drain = drain && eng_msgs_region_bytes(node->buf_msgs, node->buf_count) >
                             ENG_BUFFER_REGION_MAX;
#endif
    stm_status s = STM_OK;
    if (drain) s = eng_flush_node(eng, node, depth, last, vec, NULL);

    for (uint32_t i = 0; s == STM_OK && i < node->n_pivots + 1u; i++) {
        eng_node *c = node->children[i].mem;
        bool loaded = false;
        if (!c) {
            if (!cold || node->children[i].is_leaf) continue;
            s = load_child(eng, node, i, /*use_cache=*/false, &c, NULL);
            if (s != STM_OK) break;
            loaded = true;
        }
        if (c->is_leaf) continue;
        eng_split_vec cvec = { 0 };
        bool clast = last && i == node->n_pivots &&
                     node == flush_family_last(node, vec);
        s = flush_walk(eng, c, depth + 1u, clast, cold, private_tree, &cvec);
        for (uint32_t j = 0; s == STM_OK && j < cvec.n; j++) {
            eng_split_ent *e = &cvec.v[j];
            s = flush_absorb_peel(node, vec, e->sep_key, e->sep_len,
                                  e->right, NULL);
            e->sep_key = NULL;
            e->right   = NULL;
        }
        eng_split_vec_free_deep(&cvec);
        /* A dirtied descendant re-binds its parent's child bptr at
         * commit — but commit_node only visits children of DIRTY
         * nodes, so the dirtiness must bubble to the commit root or
         * the rewritten subtree is never reached and the "successful"
         * commit persists nothing of it (R173 F1: acked-commit data
         * loss; proven by reproduction against a clean ancestor). */
        if (s == STM_OK && c->dirty) {
            node->dirty = true;
        } else if (s == STM_OK && loaded && private_tree) {
            /* Clean throughout: no peel came of it, so slot i is c. */
            node->children[i].mem = NULL;
            eng_node_free_recursive(c);
        }
    }
    return s;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Messages still buffered anywhere in the in-memory tree. */
static uint64_t resident_buffered(const eng_node *n, uint32_t depth)
{
    if (!n || n->is_leaf || depth > ENG_MAX_DEPTH) return 0;
    uint64_t k = n->buf_count;
    for (uint32_t i = 0; i < n->n_pivots + 1u; i++)
        k += resident_buffered(n->children[i].mem, depth + 1u);
    return k;
}

static void assert_drained(const eng_node *root)
{
    if (partial_flush_for_test) return;
    uint64_t k = resident_buffered(root, 0);
    if (k != 0) {
        fprintf(stderr, "engine commit left %llu messages buffered\n",
                (unsigned long long)k);
        abort();
    }
}
#endif

/*
 * Absorb root-level peels by growing the tree upward: a fresh
 * internal root takes the old root as child 0 and splices every peel
 * at its routed position (peel ranges are disjoint, so any splice
 * order lands sorted). Splicing can push the new root over the cap —
 * its own eager peels feed the next round. Consumes *vec.
 *
 * mvcc_root is published ONCE, after the last peel is spliced (R173
 * F2): a mid-construction root (0 pivots, half its ranges still in
 * un-spliced peels) must never be reader-visible — a wait-free
 * reader holds no lock, so a per-round publish would route peeled
 * ranges into the wrong remaining subtree. The brief eng->root /
 * mvcc_root divergence during the grow matches invalidate_memtree's
 * documented exception to the R170 P2-3 mirror invariant; the error
 * arms leave the unpublished half-built root for the caller's
 * invalidate_memtree — or, under a cow ctx (§5.3.1), for the round
 * sweep (every fresh root is round-tracked; peel rights already are;
 * the vec frees drop only seps + arrays).
 */
static stm_status grow_root_absorb(stm_btree_engine *eng, eng_node **rootp,
                                   eng_split_vec *vec, bool publish,
                                   eng_mini_ctx *cow)
{
    uint32_t rounds = 0;
    while (vec->n) {
        if (++rounds > ENG_FLUSH_MAX_RECURSION) {
            if (cow) split_vec_free_cow(vec);
            else     eng_split_vec_free_deep(vec);
            return STM_ECORRUPT;
        }
        eng_node *nr = eng_node_new_internal_sized(vec->n, vec->n + 1u);
        if (!nr) {
            if (cow) split_vec_free_cow(vec);
            else     eng_split_vec_free_deep(vec);
            return STM_ENOMEM;
        }
        if (cow) {
            stm_status ts = mini_ctx_track(cow, nr);  /* frees nr on OOM */
            if (ts != STM_OK) {
                split_vec_free_cow(vec);
                return ts;
            }
        }
        nr->dirty       = true;
        /* Carry the seq high water with the root identity (the stamp
         * site reads the CURRENT root's field — 9.8-BE-prepend). */
        nr->seq_hw      = (*rootp)->seq_hw;
        nr->children[0] = (eng_child){ .mem     = *rootp,
                                       .is_leaf = (*rootp)->is_leaf };
        *rootp = nr;           /* prior root reachable as children[0].mem */

        eng_split_vec next = { 0 };
        stm_status    s    = STM_OK;
        for (uint32_t i = 0; s == STM_OK && i < vec->n; i++) {
            eng_split_ent *e = &vec->v[i];
            s = flush_absorb_peel(nr, &next, e->sep_key, e->sep_len,
                                  e->right, cow);
            e->sep_key = NULL;
            e->right   = NULL;
        }
        /* Un-consumed remainder (error mid-splices). */
        if (cow) split_vec_free_cow(vec);
        else     eng_split_vec_free_deep(vec);
        *vec = next;
        if (s != STM_OK) {
            if (cow) split_vec_free_cow(vec);
            else     eng_split_vec_free_deep(vec);
            return s;
        }
    }
    if (publish)
        atomic_store_explicit(&eng->mvcc_root, *rootp,
                              memory_order_release);
    return STM_OK;
}

/* ========================================================================= */
/* Commit — incremental COW, three-phase (flush / finalize / abort).            */
/* ========================================================================= */

/* ---- paddr_vec — the growable commit superseded / fresh sets. -------------- */

/* Free the backing store and zero the vector. */
void paddr_vec_free(paddr_vec *v)
{
    free(v->v);
    free(v->born);
    v->v = NULL;
    v->born = NULL;
    v->n = 0;
    v->cap = 0;
}

/* Ensure room for `additional` more entries beyond the current count.
 * Callers that must record a paddr AFTER an irreversible device write
 * reserve first, so the subsequent push cannot fail and leak it. */
STM_MUST_USE
stm_status paddr_vec_reserve(paddr_vec *v, uint32_t additional)
{
    if ((uint32_t)(v->cap - v->n) >= additional) return STM_OK;
    uint64_t want = (uint64_t)v->n + additional;
    if (want > UINT32_MAX) return STM_ENOMEM;
    uint32_t nc = v->cap ? v->cap : 8u;
    while (nc < want) {
        if (nc > UINT32_MAX / 2u) { nc = (uint32_t)want; break; }
        nc *= 2u;
    }
    uint64_t *nv = realloc(v->v, (size_t)nc * sizeof *nv);
    if (!nv) return STM_ENOMEM;
    v->v   = nv;
    uint64_t *nb = realloc(v->born, (size_t)nc * sizeof *nb);
    if (!nb) return STM_ENOMEM;
    v->born = nb;
    v->cap  = nc;
    return STM_OK;
}

/* Append `p`. Grows on demand — fallible. */
STM_MUST_USE
stm_status paddr_vec_push(paddr_vec *v, uint64_t p, uint64_t born)
{
    stm_status s = paddr_vec_reserve(v, 1u);
    if (s != STM_OK) return s;
    v->born[v->n] = born;
    v->v[v->n++] = p;
    return STM_OK;
}

/* Free both paddr vectors and zero the pending record. */
static void pending_reset(eng_pending *p)
{
    paddr_vec_free(&p->superseded);
    paddr_vec_free(&p->fresh);
    *p = (eng_pending){ 0 };
}

/*
 * Hand a set of paddrs back to the allocator (deferred-free, stamped
 * `free_gen`). Best-effort: a vt->free failure is a (rare) reclaim
 * miss, never a correctness fault, and must not fail a finalize/abort
 * whose primary effect — publish the new root, or revert to the old —
 * is already decided.
 */
static void pending_free_paddrs(stm_btree_engine *eng,
                                 const paddr_vec *v, uint64_t free_gen)
{
    if (!eng->vt->free) return;
    for (uint32_t i = 0; i < v->n; i++)
        (void)eng->vt->free(eng->vt_ctx, v->v[i], free_gen);
}

/*
 * Drop every node-cache entry. The cache is non-owning — it never frees
 * a node — so this releases only the index structs; node lifetime is
 * the in-memory tree. Called wherever the set of live paddrs shifts out
 * from under the cache: commit_finalize (the superseded paddrs are now
 * freed) and invalidate_memtree. Without the finalize reset the cache
 * would keep entries keyed by freed paddrs, and once the allocator
 * recycles a freed paddr (impl-4) a stale hit would mis-fire
 * load_child's duplicate-paddr gate (R151 P3-1).
 */
static void cache_reset(stm_btree_engine *eng)
{
    eng_cache_destroy(&eng->cache);
    eng_cache_init(&eng->cache);
}

/*
 * Drop the in-memory tree and the node cache. The durable root triple
 * is left untouched, so the next descent reloads it from disk — or, for
 * a never-committed tree, load_root lazily re-creates an empty leaf.
 * Called on commit_abort and on a failed flush: both are the
 * in-process realisation of btree.tla's Crash — the in-flight nodes
 * are reclaimed and the last durable root is what survives.
 */
static void invalidate_memtree(stm_btree_engine *eng)
{
    /* Clear mvcc_root FIRST, then EBR-retire the tree (9.8-BE-prepend
     * — the R171 P0-4 closure): a reader that acquire-loaded the root
     * before the clear keeps a grace-protected coherent tree; a
     * fresh reader slow-warms the durable root under commit_mu. The
     * pre-chunk-9 free-without-retire here was the documented LF-2
     * UAF window. The root's residual chain (deltas an aborted commit
     * reverts) dies with the tree — the recursive destructor drains
     * per node. A retire-record OOM leaks the tree: strictly safer
     * than freeing under a possibly-pinned reader, once, on an
     * already-OOM failure path. */
    atomic_store_explicit(&eng->mvcc_root, (eng_node *)NULL,
                          memory_order_release);
    if (eng->root) {
        if (stm_ebr_retire(eng->root, node_free_recursive_cb) != STM_OK) {
            /* leak (see above) */
        }
        eng->root = NULL;
        (void)stm_ebr_try_advance();
    }
    cache_reset(eng);
    /* A delete's orphaned spill-chain paddrs are in-memory mutation
     * bookkeeping — they go with the dropped tree. The durable tree
     * still references those chains, so they must NOT be freed; just
     * clear the list (keep its backing store for reuse). */
    eng->orphaned_spill_blocks.n = 0u;
    eng->was_cut = false;
}

/*
 * Count the dirty nodes reachable from `node` through dirty ancestors —
 * exactly the set commit_node will rewrite. A clean node short-circuits
 * (node_insert dirties every ancestor of a mutation, so a clean node
 * implies a wholly-clean subtree). The count is commit_flush's
 * initial-capacity hint for the superseded / fresh paddr vectors.
 */
static stm_status count_dirty(const eng_node *node, uint32_t depth,
                               uint32_t *n)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    if (!node->dirty)          return STM_OK;
    if (*n == UINT32_MAX)      return STM_ECORRUPT;   /* defensive */
    (*n)++;
    if (!node->is_leaf) {
        uint32_t nc = node->n_pivots + 1u;
        for (uint32_t i = 0; i < nc; i++) {
            if (!node->children[i].mem) continue;
            stm_status s = count_dirty(node->children[i].mem, depth + 1u, n);
            if (s != STM_OK) return s;
        }
    }
    return STM_OK;
}

/*
 * Sync a dirty leaf's spilled values to disk BEFORE the leaf node is
 * written (phase-9.6-impl-3-spill-design.md §6). A spill chain is
 * rewritten only when its value changed:
 *
 *  - value still spills, chain dirty  -> free the old chain (superseded)
 *    and write a fresh one (fresh);
 *  - value still spills, chain clean  -> reuse the existing chain;
 *  - value now fits inline            -> free the old chain (superseded),
 *    drop the eng_spill;
 *  - value newly spills               -> allocate eng_spill, write a chain.
 *
 * The superseded slots are reserved up front so the record cannot fail
 * after a chain is logically gone. On any failure the partial state is
 * left for commit_flush's failed-flush handler: every fresh block paddr
 * is already in pending.fresh; every in-memory eng_spill is freed by
 * invalidate_memtree.
 */
static stm_status leaf_sync_spill(stm_btree_engine *eng, eng_node *leaf,
                                   uint64_t gen)
{
    for (uint32_t i = 0; i < leaf->n_entries; i++) {
        eng_entry *e = &leaf->entries[i];
        size_t inline_entry = (size_t)STM_BTNODE_ENTRY_HDR_SIZE +
                              e->key_len + ENG_VAL_TAG_SIZE + e->val_len;
        bool spilled = inline_entry > ENG_MAX_ITEM_BYTES;

        if (!spilled) {
            if (!e->spill) continue;            /* inline -> inline */
            /* The value shrank below the inline bound — free the stale
             * on-disk chain, drop the spill record. */
            stm_status s = paddr_vec_reserve(&eng->pending.superseded,
                                             e->spill->n_blocks);
            if (s != STM_OK) return s;
            for (uint32_t j = 0; j < e->spill->n_blocks; j++)
                (void)paddr_vec_push(&eng->pending.superseded,
                                     e->spill->blocks[j], e->spill->head_gen);
            free(e->spill->blocks);
            free(e->spill);
            e->spill = NULL;
            continue;
        }

        /* Spilled. Ensure the spill record exists (a value that newly
         * crossed the inline bound has none yet). */
        if (!e->spill) {
            e->spill = calloc(1, sizeof *e->spill);
            if (!e->spill) return STM_ENOMEM;
            e->spill->dirty = true;
        }
        if (!e->spill->dirty) continue;         /* clean — reuse the chain */

        /* Free the stale chain (superseded), then write a fresh one. */
        stm_status s = paddr_vec_reserve(&eng->pending.superseded,
                                         e->spill->n_blocks);
        if (s != STM_OK) return s;
        for (uint32_t j = 0; j < e->spill->n_blocks; j++)
            (void)paddr_vec_push(&eng->pending.superseded,
                                 e->spill->blocks[j], e->spill->head_gen);
        free(e->spill->blocks);
        e->spill->blocks   = NULL;
        e->spill->n_blocks = 0;

        s = eng_spill_chain_write(eng, e->val, e->val_len, gen,
                                  e->spill, &eng->pending.fresh);
        if (s != STM_OK) return s;     /* reserved fresh blocks already logged */
    }
    return STM_OK;
}

/*
 * Commit `node` and its dirty descendants bottom-up. A clean node (and
 * therefore its wholly-clean subtree — node_insert dirties every
 * ancestor of a mutation) short-circuits with its existing durable
 * paddr / csum, so only dirty root-to-leaf paths are rewritten.
 *
 * For a dirty leaf, leaf_sync_spill first writes / frees the entries'
 * spill chains. Each rewritten node's PRIOR paddr is recorded into
 * pending.superseded and its FRESH paddr into pending.fresh — finalize
 * frees the superseded set, abort frees the fresh set. A RAM-fresh node
 * (a split product, a grown root) has prior paddr 0 — nothing to
 * supersede. A clean (shared) subtree is never recorded, so a freed
 * paddr is never reachable from the new durable root
 * (btree.tla::FreedNodesNotReachable).
 *
 * The fresh / superseded slots are reserved BEFORE the device write so
 * the post-write record cannot fail and leak the just-written node.
 * The depth cap is defence in depth: the in-memory tree is built by
 * node_insert (depth-capped) and load_child (which rejects DAGs /
 * cycles), so it is always a strict tree of depth <= ENG_MAX_DEPTH.
 */
static stm_status commit_node(stm_btree_engine *eng, eng_node *node,
                               uint64_t gen, uint32_t depth,
                               uint64_t *out_paddr,
                               uint8_t out_csum[STM_BTNODE_CSUM_SIZE])
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;

    if (!node->dirty) {
        *out_paddr = node->paddr;
        memcpy(out_csum, node->csum, STM_BTNODE_CSUM_SIZE);
        return STM_OK;
    }

    if (!node->is_leaf) {
        uint32_t nc = node->n_pivots + 1u;
        for (uint32_t i = 0; i < nc; i++) {
            eng_child *ch = &node->children[i];
            if (!ch->mem) continue;        /* on-disk clean — slot current */
            uint64_t cp = 0;
            uint8_t  cc[STM_BTNODE_CSUM_SIZE];
            stm_status s = commit_node(eng, ch->mem, gen, depth + 1u, &cp, cc);
            if (s != STM_OK) return s;
            ch->paddr   = cp;
            ch->gen     = ch->mem->gen;
            ch->is_leaf = ch->mem->is_leaf;
            memcpy(ch->csum, cc, STM_BTNODE_CSUM_SIZE);
        }
    } else {
        /* Write / free the leaf's spilled-value chains first, so
         * eng_node_write encodes each spilled entry's indirection from
         * the now-current eng_spill. */
        stm_status s = leaf_sync_spill(eng, node, gen);
        if (s != STM_OK) return s;
    }

    /* Reserve the pending slots BEFORE the irreversible device write —
     * one fresh paddr always, one superseded iff this node had a prior
     * on-disk location — so the post-write pushes cannot fail. */
    uint64_t old_paddr = node->paddr;          /* 0 for a RAM-fresh node */
    uint64_t old_gen   = node->gen;
    stm_status s = paddr_vec_reserve(&eng->pending.fresh, 1u);
    if (s != STM_OK) return s;
    if (old_paddr != 0) {
        s = paddr_vec_reserve(&eng->pending.superseded, 1u);
        if (s != STM_OK) return s;
    }

    uint32_t puts = node->is_leaf ? 0u
                                  : eng_msgs_count_puts(node->buf_msgs,
                                                        node->buf_count);
    uint32_t put_bytes = node->is_leaf ? 0u
        : (uint32_t)eng_msgs_put_bytes(node->buf_msgs, node->buf_count);
    s = eng_node_write(eng, node, gen);        /* assigns a fresh paddr */
    if (s != STM_OK) return s;

    eng_pending *pa = &eng->pending;
    if (old_paddr == 0) {
        if (node->is_leaf) pa->acct_d_leaves++;
        else               pa->acct_d_internal++;
    }
    if (node->is_leaf) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (pa->acct_height != 0 && pa->acct_height != depth + 1u) {
            fprintf(stderr, "engine commit wrote leaves at two levels\n");
            abort();
        }
#endif
        pa->acct_height = depth + 1u;
    }
    if (!node->is_leaf) {
        for (uint32_t i = 0; i < node->n_pivots; i++)
            if (node->pivots[i].key_len > pa->acct_max_key)
                pa->acct_max_key = node->pivots[i].key_len;
        pa->acct_d_msgs += (int64_t)node->buf_count - (int64_t)node->acct_msgs;
        pa->acct_d_puts += (int64_t)puts - (int64_t)node->acct_puts;
        pa->acct_d_put_bytes += (int64_t)put_bytes -
                                (int64_t)node->acct_put_bytes;
        node->acct_msgs = node->buf_count;
        node->acct_puts = puts;
        node->acct_put_bytes = put_bytes;
    }

    (void)paddr_vec_push(&eng->pending.fresh, node->paddr, gen);  /* reserved */
    if (old_paddr != 0)
        (void)paddr_vec_push(&eng->pending.superseded, old_paddr, old_gen); /* reserved */

    *out_paddr = node->paddr;
    memcpy(out_csum, node->csum, STM_BTNODE_CSUM_SIZE);
    return STM_OK;
}

/* ---- Commit-time merges. -------------------------------------------------- */

/*
 * After the drain, a node the commit rewrites that holds less than a
 * quarter of its capacity merges into an adjacent sibling under the same
 * parent, when the two fit in three quarters (an empty node folds into any
 * sibling it fits); a root left with one child gives way to it. So deletes
 * give nodes back and a tree's node count and height fall with its keys.
 *
 * Merges never add to what the commit writes: the merged node is written
 * in place of the under-full node, which the commit was writing anyway (a
 * clean sibling it absorbs is freed, not written), and its parent is on a
 * written path already; a collapsed root is not written at all. So the
 * commit bound holds as it stands. Only a node whose buffer is empty
 * merges, and only children of a node whose buffer is empty: a message
 * still buffered is routed by the pivots a merge removes (a commit drains
 * every buffer, so this holds every pair back only under the test hook
 * that forges an older pool's commit).
 *
 * A merged-away node's durable paddr joins the commit's superseded set
 * and its kind's count drops, so the debt kept across commits stays equal
 * to a fresh walk. On the clone arm's shadow it is freed at once (no reader
 * can reach it); on the in-place arm it is retired through EBR.
 */
#define ENG_MERGE_LEAF_LOW   (ENG_PAYLOAD_CAP / 4u)
#define ENG_MERGE_LEAF_FILL  (ENG_PAYLOAD_CAP / 4u * 3u)
#define ENG_MERGE_INT_LOW    (ENG_INTERNAL_PC_CAP / 4u)
#define ENG_MERGE_INT_FILL   (ENG_INTERNAL_PC_CAP / 4u * 3u)

typedef struct {
    paddr_vec freed;            /* durable paddrs of nodes merged away */
    int64_t   d_leaves;
    int64_t   d_internal;
    int64_t   d_msgs;
    int64_t   d_puts;
    int64_t   d_put_bytes;
    bool      private_tree;     /* the clone arm's shadow */
} eng_merge_ctx;

static bool merge_low(const eng_node *n)
{
    if (n->is_leaf) return eng_leaf_payload_bytes(n) < ENG_MERGE_LEAF_LOW;
    return n->buf_count == 0 &&
           eng_internal_payload_bytes(n) < ENG_MERGE_INT_LOW;
}

/* Whether children `lo` and lo+1 of `p` (both resident) make one node. */
static bool merge_fits(const eng_node *p, uint32_t lo)
{
    const eng_node *l = p->children[lo].mem;
    const eng_node *r = p->children[lo + 1u].mem;
    if (l->is_leaf != r->is_leaf) return false;
    if (l->is_leaf) {
        size_t sum = eng_leaf_payload_bytes(l) + eng_leaf_payload_bytes(r);
        bool empty = l->n_entries == 0 || r->n_entries == 0;
        return sum <= ENG_MERGE_LEAF_FILL ||
               (empty && sum <= ENG_PAYLOAD_CAP);
    }
    if (l->buf_count || r->buf_count) return false;
    size_t sum = eng_internal_payload_bytes(l) + eng_internal_payload_bytes(r) +
                 4u + p->pivots[lo].key_len;
    bool empty = l->n_pivots == 0 || r->n_pivots == 0;
    return sum <= ENG_MERGE_INT_FILL ||
           (empty && sum <= ENG_INTERNAL_PC_CAP);
}

/* Account for and release a node taken out of the tree. Its own payload
 * has moved; what is left is freed alone. */
static void merge_drop(eng_merge_ctx *mc, eng_node *gone)
{
    if (gone->paddr != 0) {
        (void)paddr_vec_push(&mc->freed, gone->paddr, gone->gen); /* reserved */
        if (gone->is_leaf) mc->d_leaves--;
        else               mc->d_internal--;
    }
    if (!gone->is_leaf) {
        mc->d_msgs      -= (int64_t)gone->acct_msgs;
        mc->d_puts      -= (int64_t)gone->acct_puts;
        mc->d_put_bytes -= (int64_t)gone->acct_put_bytes;
    }
    if (mc->private_tree)
        eng_node_free(gone);
    else if (stm_ebr_retire(gone, node_free_single_cb) != STM_OK) {
        /* leak: strictly safer than freeing under a pinned reader */
    }
}

/* Merge children `lo` and lo+1 of `p` into child lo. */
static stm_status merge_pair(eng_merge_ctx *mc, eng_node *p, uint32_t lo)
{
    eng_node *l = p->children[lo].mem;
    eng_node *r = p->children[lo + 1u].mem;
    stm_status s = paddr_vec_reserve(&mc->freed, 1u);
    if (s != STM_OK) return s;
    if (l->is_leaf) {
        s = eng_leaf_absorb(l, r);
        if (s != STM_OK) return s;
        uint32_t sl = 0;
        free(eng_internal_unsplice(p, lo, &sl));
    } else {
        s = eng_internal_absorb(l, p->pivots[lo].key, p->pivots[lo].key_len, r);
        if (s != STM_OK) return s;
        uint32_t sl = 0;
        (void)eng_internal_unsplice(p, lo, &sl);   /* the key moved into l */
    }
    merge_drop(mc, r);
    return STM_OK;
}

static stm_status merge_walk(stm_btree_engine *eng, eng_merge_ctx *mc,
                             eng_node *p, uint32_t depth)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    if (p->is_leaf || !p->dirty) return STM_OK;

    /* Bottom-up: a child's own merges settle its size first. */
    for (uint32_t i = 0; i <= p->n_pivots; i++) {
        eng_node *c = p->children[i].mem;
        if (c && !c->is_leaf && c->dirty) {
            stm_status s = merge_walk(eng, mc, c, depth + 1u);
            if (s != STM_OK) return s;
        }
    }
    if (p->buf_count) return STM_OK;

    uint32_t i = 0;
    while (p->n_pivots > 0 && i <= p->n_pivots) {
        eng_node *c = p->children[i].mem;
        if (!c || !c->dirty || !merge_low(c)) { i++; continue; }
        bool merged = false;
        for (uint32_t side = 0; side < 2u && !merged; side++) {
            if (side == 0 && i == 0) continue;
            if (side == 1 && i == p->n_pivots) continue;
            uint32_t j  = side == 0 ? i - 1u : i + 1u;
            uint32_t lo = side == 0 ? j : i;
            bool loaded = p->children[j].mem == NULL;
            eng_node *sib = NULL;
            /* A merge saves room and no more: beside a node that cannot be read
             * the child stays as it is, and the commit goes on. */
            if (load_child(eng, p, j, /*use_cache=*/false, &sib, NULL) != STM_OK)
                continue;
            if (merge_fits(p, lo)) {
                stm_status s = merge_pair(mc, p, lo);
                if (s != STM_OK) return s;
                merged = true;
                i = lo;            /* the product may take another sibling */
            } else if (loaded && mc->private_tree) {
                p->children[j].mem = NULL;   /* read only to be measured */
                eng_node_free_recursive(sib);
            }
        }
        if (!merged) i++;
    }
    return STM_OK;
}

/* A root with one child and nothing buffered gives way to the child. */
static stm_status merge_collapse_root(stm_btree_engine *eng, eng_merge_ctx *mc,
                                      eng_node **rootp, bool publish)
{
    for (uint32_t rounds = 0; ; rounds++) {
        eng_node *old = *rootp;
        if (old->is_leaf || old->n_pivots != 0 || old->buf_count != 0)
            return STM_OK;
        if (rounds > ENG_MAX_DEPTH) return STM_ECORRUPT;
        eng_node *c = NULL;
        if (load_child(eng, old, 0, /*use_cache=*/false, &c, NULL) != STM_OK)
            return STM_OK;                      /* as above */
        stm_status s = paddr_vec_reserve(&mc->freed, 1u);
        if (s != STM_OK) return s;
        /* The new root carries the seq high water and is rewritten with
         * it, in place of the old root, which the commit would have
         * written. */
        if (old->seq_hw > c->seq_hw) c->seq_hw = old->seq_hw;
        c->dirty = true;
        old->children[0].mem = NULL;
        *rootp = c;
        if (publish)
            atomic_store_explicit(&eng->mvcc_root, c, memory_order_release);
        merge_drop(mc, old);
    }
}

/* The commit's pending set takes the merges once its slots are reserved. */
static stm_status merge_adopt(eng_pending *p, eng_merge_ctx *mc)
{
    stm_status s = paddr_vec_reserve(&p->superseded, mc->freed.n);
    if (s != STM_OK) return s;
    for (uint32_t i = 0; i < mc->freed.n; i++)
        (void)paddr_vec_push(&p->superseded, mc->freed.v[i],
                             mc->freed.born[i]);         /* reserved */
    p->acct_d_leaves    += mc->d_leaves;
    p->acct_d_internal  += mc->d_internal;
    p->acct_d_msgs      += mc->d_msgs;
    p->acct_d_puts      += mc->d_puts;
    p->acct_d_put_bytes += mc->d_put_bytes;
    paddr_vec_free(&mc->freed);
    return STM_OK;
}

/*
 * Consolidate the chain segment [head..stop) into the private shadow
 * (9.8-BE-prepend): an internal shadow root absorbs the deltas as
 * buffered messages (the RAM buffer is unbounded; the flush loop
 * distributes anything over-cap); a LEAF shadow root has them APPLIED
 * ascending, splitting + growing to an internal root the moment the
 * leaf overflows — the remaining deltas then buffer on the fresh
 * internal root. *shadowp may be replaced by the grow. Every failure
 * leaves a coherent (possibly half-consolidated) PRIVATE tree the
 * caller frees wholesale; the live tree and the chain are untouched.
 *
 * The commit clone arm passes stop = NULL (the whole consumed chain)
 * and cow = NULL (the shadow is wholly private). The #367 mini
 * (§5.3.1) uses the same body for its round-1 bulk fold and the
 * sealed-suffix fold, with the round ctx tracking any grow products.
 */
static stm_status shadow_consolidate(stm_btree_engine *eng,
                                     eng_node **shadowp,
                                     eng_delta *head, eng_delta *stop,
                                     eng_mini_ctx *cow)
{
    if (!head || head == stop) return STM_OK;

    eng_delta **v = NULL;
    uint32_t    k = 0;
    stm_status s = chain_to_ascending(head, stop, &v, &k);
    if (s != STM_OK) return s;

    eng_node *shadow = *shadowp;
    if (!shadow->is_leaf) {
        s = msgs_append_deltas(shadow, v, 0, k);
        if (s == STM_OK) shadow->dirty = true;
        free(v);
        return s;
    }

    /* Leaf root: apply ascending; grow on overflow. */
    for (uint32_t i = 0; i < k; i++) {
        const eng_delta *d = v[i];
        eng_msg view = {
            .op        = (uint8_t)d->op,
            .seq       = d->seq,
            .key       = d->key,
            .key_len   = d->key_len,
            .value     = d->value,
            .value_len = d->value_len,
        };
        s = flush_leaf_apply(eng, shadow, &view);
        if (s != STM_OK) { free(v); return s; }
        shadow->dirty = true;

        if (eng_leaf_payload_bytes(shadow) > ENG_PAYLOAD_CAP) {
            eng_node *right = NULL;
            uint8_t  *sep   = NULL;
            uint32_t  sl    = 0;
            s = eng_split_leaf(shadow,
                               eng_leaf_ends_with(shadow, d->key, d->key_len),
                               &right, &sep, &sl);
            if (s != STM_OK) { free(v); return s; }
            if (cow) {
                s = mini_ctx_track(cow, right);   /* frees right on OOM */
                if (s != STM_OK) { free(sep); free(v); return s; }
            }
            eng_node *nr = eng_node_new_internal_sized(1, 2);
            if (!nr) {
                free(sep);
                /* Under cow the round sweep owns right (a fresh leaf —
                 * recursive == single there anyway). */
                if (!cow) eng_node_free_recursive(right);
                free(v);
                return STM_ENOMEM;
            }
            if (cow) {
                s = mini_ctx_track(cow, nr);      /* frees nr on OOM */
                if (s != STM_OK) { free(sep); free(v); return s; }
            }
            nr->dirty            = true;
            nr->seq_hw           = shadow->seq_hw;
            nr->n_pivots         = 1;
            nr->pivots[0].key     = sep;           /* ownership transfers */
            nr->pivots[0].key_len = sl;
            nr->children[0] = (eng_child){ .mem = shadow, .is_leaf = true };
            nr->children[1] = (eng_child){ .mem = right,  .is_leaf = true };
            *shadowp = nr;

            /* The remainder buffers on the fresh internal root; the
             * flush loop distributes it. */
            s = msgs_append_deltas(nr, v, i + 1u, k);
            free(v);
            return s;
        }
    }
    free(v);
    return STM_OK;
}

/* The 9.8-BE-prepend CLONE arm of commit_flush — see the dispatch in
 * commit_flush_locked. Consolidates the live root's chain into a
 * private deep clone (the shadow), runs the chunk-8 Bε flush and the
 * COW node rewrite entirely on the shadow, and stashes it in
 * eng->pending for finalize to adopt. The published tree is BYTE-
 * UNTOUCHED on every path — success, OOM, I/O failure — so wait-free
 * readers stay coherent and no failure needs invalidate_memtree
 * (contrast the legacy arm, which mutates in place and must drop the
 * memtree on failure). */
static stm_status commit_flush_clone(stm_btree_engine *eng, uint64_t gen,
                                     eng_node *root, bool cold,
                                     uint64_t *out_root_paddr,
                                     uint64_t *out_root_gen,
                                     uint8_t out_root_csum[32])
{
    eng_pending *p = &eng->pending;
    uint32_t orphan_base = eng->orphaned_spill_blocks.n;
    stm_status s;

    /* The chain head consumed by this commit. The chain STAYS in place
     * serving readers for the whole flush; deltas prepended during it
     * sit strictly above `consumed` and migrate onto the shadow at
     * finalize. Under commit_mu the head cannot be SEALED (sealers
     * hold it too). */
    eng_delta *consumed = atomic_load_explicit(&root->chain_head,
                                               memory_order_acquire);
    if (consumed == ENG_CHAIN_SEALED) return STM_ECORRUPT;

#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* The oracle's bound, read after the head: the minted totals count
     * every delta it carries, folded since or not. */
    {
        stm_btree_engine_debt d;
        s = engine_debt_get_locked(eng, &d);
        if (s != STM_OK) return s;
        p->acct_bound   = stm_btree_engine_commit_bound(&d, NULL);
        p->acct_checked = true;
    }
#endif

    eng_node *shadow = eng_node_clone_resident(root);
    if (!shadow) return STM_ENOMEM;

    s = shadow_consolidate(eng, &shadow, consumed, NULL, NULL);
    if (s != STM_OK) goto fail_shadow;

    /* The commit-time Bε flush (chunk 8) on the private shadow —
     * design 3.4 step 2, re-run to quiescence; root-level peels grow
     * the shadow locally (NO publish — finalize publishes). A round
     * without peels has drained every buffer it reached. */
    for (uint32_t round = 0; ; round++) {
        if (round > ENG_FLUSH_MAX_RECURSION) {
            s = STM_ECORRUPT;
            goto fail_shadow;
        }
        eng_split_vec rvec = { 0 };
        s = flush_walk(eng, shadow, 0, /*last=*/true, cold, /*private_tree=*/true,
                       &rvec);
        if (s != STM_OK) {
            eng_split_vec_free_deep(&rvec);
            goto fail_shadow;
        }
        if (!rvec.n) break;
        s = grow_root_absorb(eng, &shadow, &rvec, /*publish=*/false, NULL);
        if (s != STM_OK) goto fail_shadow;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    assert_drained(shadow);
#endif

    eng_merge_ctx mc = { .private_tree = true };
    s = merge_walk(eng, &mc, shadow, 0);
    if (s == STM_OK)
        s = merge_collapse_root(eng, &mc, &shadow, /*publish=*/false);
    if (s != STM_OK) {
        paddr_vec_free(&mc.freed);
        goto fail_shadow;
    }

    /* Stamp the seq high water on the outgoing root (see btnode.h):
     * an upper bound on every message seq this tree can carry — the
     * counter covers chain-minted seqs; the buffer max covers forged /
     * inherited content. Only a dirty root is rewritten, and any
     * consolidated delta dirtied it. */
    if (shadow->dirty) {
        uint64_t hw = atomic_load_explicit(&eng->next_delta_seq,
                                           memory_order_relaxed);
        if (shadow->seq_hw > hw) hw = shadow->seq_hw;
        for (uint32_t i = 0; i < shadow->buf_count; i++)
            if (shadow->buf_msgs[i].seq > hw) hw = shadow->buf_msgs[i].seq;
        shadow->seq_hw = hw;
    }

    uint32_t n_dirty = 0;
    s = count_dirty(shadow, 0, &n_dirty);
    if (s != STM_OK) {
        paddr_vec_free(&mc.freed);
        goto fail_shadow;
    }

    s = paddr_vec_reserve(&p->superseded, n_dirty);
    if (s == STM_OK) s = paddr_vec_reserve(&p->fresh, n_dirty);
    if (s == STM_OK) s = merge_adopt(p, &mc);
    paddr_vec_free(&mc.freed);             /* empty once adopted */
    if (s != STM_OK) goto fail_pending;
    p->gen = gen;

    /* COPY (not drain) the orphaned spill paddrs into the superseded
     * set — the engine list stays intact so abort / failure can
     * truncate back to orphan_base (see eng_pending). Finalize zeroes
     * it. */
    s = paddr_vec_reserve(&p->superseded, eng->orphaned_spill_blocks.n);
    if (s != STM_OK) goto fail_pending;
    for (uint32_t i = 0; i < eng->orphaned_spill_blocks.n; i++)
        (void)paddr_vec_push(&p->superseded, eng->orphaned_spill_blocks.v[i],
                             eng->orphaned_spill_blocks.born[i]);

    uint64_t rp = 0;
    uint8_t  rc[STM_BTNODE_CSUM_SIZE];
    s = commit_node(eng, shadow, gen, 0, &rp, rc);
    if (s != STM_OK) {
        /* Reclaim whatever shadow nodes were written (never durably
         * rooted); the published tree needs NO invalidate — it was
         * never touched. */
        pending_free_paddrs(eng, &p->fresh, gen);
        goto fail_pending;
    }

#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (p->acct_checked && p->fresh.n > p->acct_bound) {
        fprintf(stderr, "engine commit bound broken: %u reserves > bound "
                "%llu\n", p->fresh.n, (unsigned long long)p->acct_bound);
        abort();
    }
#endif

    p->new_root_paddr = rp;
    p->new_root_gen   = shadow->gen;
    memcpy(p->new_root_csum, rc, STM_BTNODE_CSUM_SIZE);
    p->active        = true;
    p->clone         = true;
    p->shadow_root   = shadow;
    p->consumed_head = consumed;
    p->orphan_base   = orphan_base;

    *out_root_paddr = rp;
    *out_root_gen   = shadow->gen;
    memcpy(out_root_csum, rc, STM_BTNODE_CSUM_SIZE);
    return STM_OK;

fail_pending:
    pending_reset(p);
fail_shadow:
    eng->orphaned_spill_blocks.n = orphan_base;
    eng_node_free_recursive(shadow);
    return s;
}

/* Nothing for a commit to consume or write: a durable tree, no delta
 * minted past what the last finalized commit consumed (a prepend mints
 * before its CAS), the resident tree clean (dirtiness reaches the root),
 * no spill chain orphaned. Caller holds serial_mu and commit_mu. */
static bool engine_idle_locked(stm_btree_engine *eng)
{
    if (!eng->has_durable_root || eng->orphaned_spill_blocks.n != 0u)
        return false;
    if (eng->root && eng->root->dirty) return false;
    return atomic_load_explicit(&eng->acct_mint_put, memory_order_acquire) ==
               atomic_load_explicit(&eng->acct_base_put, memory_order_acquire) &&
           atomic_load_explicit(&eng->acct_mint_del, memory_order_acquire) ==
               atomic_load_explicit(&eng->acct_base_del, memory_order_acquire) &&
           atomic_load_explicit(&eng->acct_mint_spill, memory_order_acquire) ==
               atomic_load_explicit(&eng->acct_base_spill, memory_order_acquire);
}

static stm_status commit_flush_locked(stm_btree_engine *eng, uint64_t gen,
                                      uint64_t *out_root_paddr,
                                      uint64_t *out_root_gen,
                                      uint8_t out_root_csum[32])
{
    if (eng->pending.active) return STM_EBUSY;
    /* The commit gen must strictly increase across FINALIZED commits —
     * node birth-gens (n_gen) are an ordering Phase 9.7's snapshot
     * retention keys on (design §3.9). It is NOT the source of
     * AEAD-nonce uniqueness: that rests on the allocator's
     * free_gen < committed_gen deferred-free discipline (a freed paddr
     * stays PENDING — un-reclaimable — until an allocator commit past
     * its free_gen; see commit_finalize / commit_abort and
     * reference/24 §Commit). An aborted commit does not consume its
     * gen, so the same gen may be reused by the retried commit. */
    if (eng->has_durable_root && gen <= eng->root_gen) return STM_EINVAL;

    /* An idle engine commits nothing and reads nothing, so a tree that
     * was opened (a debt read, a lookup) but never written costs its
     * commit no node read: a node of it that does not read fails only
     * the ops that reach it. Messages an older pool left at rest stay
     * there until a commit that writes the tree; the debt counts them. */
    if (engine_idle_locked(eng)) {
        eng_pending *p = &eng->pending;
        p->gen            = gen;
        p->idle           = true;
        p->new_root_paddr = eng->root_paddr;
        p->new_root_gen   = eng->root_gen;
        memcpy(p->new_root_csum, eng->root_csum, STM_BTNODE_CSUM_SIZE);
        p->active         = true;
        *out_root_paddr = eng->root_paddr;
        *out_root_gen   = eng->root_gen;
        memcpy(out_root_csum, eng->root_csum, STM_BTNODE_CSUM_SIZE);
        return STM_OK;
    }

    /* Before the consumed head is loaded (see acct_tot_*). */
    eng->pending.acct_snap_put =
        atomic_load_explicit(&eng->acct_tot_put, memory_order_acquire);
    eng->pending.acct_snap_put_bytes =
        atomic_load_explicit(&eng->acct_tot_put_bytes, memory_order_acquire);
    eng->pending.acct_snap_del =
        atomic_load_explicit(&eng->acct_tot_del, memory_order_acquire);
    eng->pending.acct_snap_spill =
        atomic_load_explicit(&eng->acct_tot_spill, memory_order_acquire);
    /* A durable tree written before every commit drained may still
     * hold buffered messages, in nodes not in memory: the flush must
     * load them. The debt counts them (its first read walks the tree). */
    stm_btree_engine_debt d;
    stm_status ds = engine_debt_get_locked(eng, &d);
    if (ds != STM_OK) return ds;
    bool cold = d.msgs != 0;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (partial_flush_for_test) cold = false;
#endif

    eng_node *root = NULL;
    stm_status s = load_root(eng, &root);
    if (s != STM_OK) return s;             /* no pending window opened */

    /* 9.8-BE-prepend: a latched engine commits through the CLONE arm —
     * every reader-relevant mutation (consolidation, flush, node
     * rewrite) happens on a private shadow, and finalize publishes +
     * retires. The latch is sticky (see engine_internal.h): even an
     * empty chain leaves message state in PUBLISHED buffers that the
     * legacy in-place arm would scramble under wait-free readers. So
     * do messages at rest: their drain (and the merges after it)
     * restructures the published tree, so an unlatched engine holding
     * any takes the clone arm too. */
    if (cold ||
        atomic_load_explicit(&eng->concurrent_regime, memory_order_acquire))
        return commit_flush_clone(eng, gen, root, cold, out_root_paddr,
                                  out_root_gen, out_root_csum);

    /* 9.8-BE-flush (chunk 8): commit-time Bε flush — every buffered
     * message drains to its leaf (design §3.4 step 2). Runs BEFORE
     * count_dirty (a flush
     * dirties more nodes) and before the pending window opens, so a
     * failure needs no pending rollback. Root-level peels grow the
     * tree upward; the walk re-runs until quiescent so subtrees under
     * fresh peels are covered too. On any failure the half-flushed
     * memtree is dropped — the durable tree still holds every message
     * (bepsilon.tla::FlushPreservesMessages via full-clear delivery +
     * COW failure atomicity). */
    for (uint32_t round = 0; ; round++) {
        if (round > ENG_FLUSH_MAX_RECURSION) {
            invalidate_memtree(eng);
            return STM_ECORRUPT;
        }
        eng_split_vec rvec = { 0 };
        s = flush_walk(eng, root, 0, /*last=*/true, cold, /*private_tree=*/false,
                       &rvec);
        if (s != STM_OK) {
            eng_split_vec_free_deep(&rvec);
            invalidate_memtree(eng);
            return s;
        }
        if (!rvec.n) break;                /* quiescent — no peels */
        s = grow_root_absorb(eng, &eng->root, &rvec, /*publish=*/true,
                             NULL);
        if (s != STM_OK) {
            invalidate_memtree(eng);
            return s;
        }
        root = eng->root;                  /* the tree grew a level */
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    assert_drained(root);
#endif

    eng_merge_ctx mc = { .private_tree = false };
    s = merge_walk(eng, &mc, root, 0);
    if (s == STM_OK)
        s = merge_collapse_root(eng, &mc, &eng->root, /*publish=*/true);
    root = eng->root;
    if (s != STM_OK) {
        paddr_vec_free(&mc.freed);
        invalidate_memtree(eng);
        return s;
    }

    /* Seq-high-water stamp — the legacy-arm twin of the clone arm's
     * (forged buffered trees committed through this arm must reload
     * with a covering hw; see btnode.h). */
    if (root->dirty && !root->is_leaf) {
        uint64_t hw = atomic_load_explicit(&eng->next_delta_seq,
                                           memory_order_relaxed);
        if (root->seq_hw > hw) hw = root->seq_hw;
        for (uint32_t i = 0; i < root->buf_count; i++)
            if (root->buf_msgs[i].seq > hw) hw = root->buf_msgs[i].seq;
        root->seq_hw = hw;
    }

    /* count_dirty gives the initial-capacity hint for the paddr vectors
     * (spill chains grow them further during the walk). p is zeroed —
     * calloc at create/open, pending_reset after every commit and after
     * every failed flush. */
    uint32_t n_dirty = 0;
    s = count_dirty(root, 0, &n_dirty);
    if (s != STM_OK) {
        paddr_vec_free(&mc.freed);
        /* A count_dirty failure means a malformed in-memory tree (the
         * depth cap — a cycle). Drop it, consistent with the
         * commit_node corrupt-tree exit below; the next descent reloads
         * the durable root. Unreachable in practice — node_insert and
         * load_child keep the in-memory tree a strict depth-capped
         * tree — so no pending window was opened either. */
        invalidate_memtree(eng);
        return s;
    }

    eng_pending *p = &eng->pending;
    s = paddr_vec_reserve(&p->superseded, n_dirty);
    if (s == STM_OK) s = paddr_vec_reserve(&p->fresh, n_dirty);
    if (s == STM_OK) s = merge_adopt(p, &mc);
    paddr_vec_free(&mc.freed);             /* empty once adopted */
    if (s != STM_OK) {
        pending_reset(p);                  /* no pending window opened */
        invalidate_memtree(eng);           /* merges changed the tree */
        return s;
    }
    p->gen = gen;

    /* Spill chains orphaned by stm_btree_engine_delete since the last
     * commit join the superseded set — finalize deferred-frees them.
     * Drained here, as the in-memory deletes are about to be made
     * durable; a failed flush below drops the in-memory tree (the
     * deletes revert) and this now-empty list stays consistent. */
    s = paddr_vec_reserve(&p->superseded, eng->orphaned_spill_blocks.n);
    if (s != STM_OK) {
        pending_reset(p);
        return s;
    }
    for (uint32_t i = 0; i < eng->orphaned_spill_blocks.n; i++)
        (void)paddr_vec_push(&p->superseded, eng->orphaned_spill_blocks.v[i],
                             eng->orphaned_spill_blocks.born[i]);
    eng->orphaned_spill_blocks.n = 0u;

    uint64_t rp = 0;
    uint8_t  rc[STM_BTNODE_CSUM_SIZE];
    s = commit_node(eng, root, gen, 0, &rp, rc);
    if (s != STM_OK) {
        /* Failed flush — the in-process Crash. Reclaim whatever nodes
         * were written (unrooted), drop the now-inconsistent in-memory
         * tree, leave the durable root naming the previous tree. */
        pending_free_paddrs(eng, &p->fresh, gen);
        pending_reset(p);
        invalidate_memtree(eng);
        return s;
    }

    /* Flush succeeded — record the PROSPECTIVE root. The durable triple
     * (eng->root_*) stays the previous tree until commit_finalize.
     * new_root_gen is the gen the ROOT NODE was actually written at
     * (root->gen): a no-op commit of an all-clean tree keeps the root's
     * prior gen, so the triple stays openable at that gen. */
    p->new_root_paddr = rp;
    p->new_root_gen   = root->gen;
    memcpy(p->new_root_csum, rc, STM_BTNODE_CSUM_SIZE);
    p->active = true;

    *out_root_paddr = rp;
    *out_root_gen   = root->gen;
    memcpy(out_root_csum, rc, STM_BTNODE_CSUM_SIZE);
    return STM_OK;
}

bool stm_btree_engine_untouched(stm_btree_engine *eng)
{
    if (!eng) return false;
    pthread_mutex_lock(&eng->serial_mu);
    pthread_mutex_lock(&eng->commit_mu);
    /* Every prepend is minted before its CAS (a failed one is taken
     * back), so no mint means no writer reached the chain. */
    eng_node *pub = atomic_load_explicit(&eng->mvcc_root, memory_order_acquire);
    bool u = !eng->has_durable_root && !eng->pending.active &&
             eng->orphaned_spill_blocks.n == 0 && eng->root != NULL &&
             pub == eng->root && eng->root->is_leaf &&
             eng->root->n_entries == 0 &&
             atomic_load_explicit(&pub->chain_head, memory_order_acquire) == NULL &&
             atomic_load_explicit(&eng->acct_mint_put, memory_order_acquire) == 0 &&
             atomic_load_explicit(&eng->acct_mint_del, memory_order_acquire) == 0;
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_mutex_unlock(&eng->serial_mu);
    return u;
}

stm_status stm_btree_engine_commit_flush(stm_btree_engine *eng, uint64_t gen,
                                          uint64_t *out_root_paddr,
                                          uint64_t *out_root_gen,
                                          uint8_t out_root_csum[32])
{
    if (!eng || !out_root_paddr || !out_root_gen || !out_root_csum)
        return STM_EINVAL;
    /* 9.8-BE-prepend: commits hold commit_mu for their whole span —
     * one commit per engine (design 3.4 step 1), mini-consolidations
     * excluded, slow-warm readers serialised. Lock order: commit_mu
     * OUTER -> the store vtable I/O (R170 P3-2). serial_mu is taken
     * first (serial_mu OUTER -> commit_mu INNER): a commit can run
     * under fs->global SH beside a serial op, and the flush, finalize
     * and abort all touch the tree or the cache that op is walking. */
    pthread_mutex_lock(&eng->serial_mu);
    pthread_mutex_lock(&eng->commit_mu);
    stm_status s = commit_flush_locked(eng, gen, out_root_paddr,
                                       out_root_gen, out_root_csum);
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

stm_status stm_btree_engine_commit_offer(stm_btree_engine *eng,
                                         stm_btree_engine_take_cb take,
                                         void *ctx)
{
    if (!eng || !take) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    pthread_mutex_lock(&eng->commit_mu);
    stm_status s = eng->pending.active ? STM_OK : STM_EINVAL;
    paddr_vec *v = &eng->pending.superseded;
    uint32_t left = 0;
    for (uint32_t i = 0; i < v->n; i++) {
        bool taken = false;
        if (s == STM_OK) s = take(ctx, v->v[i], v->born[i], &taken);
        if (taken) continue;
        v->v[left]    = v->v[i];
        v->born[left] = v->born[i];
        left++;
    }
    v->n = left;
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/*
 * Copy the chain prefix (residue_head .. consumed_head) — the deltas
 * prepended DURING the flush — onto the (still-private) shadow's
 * chain, preserving LIFO order. The originals are NOT relinked: a
 * pinned reader may be mid-walk anywhere in the detached chain, so its
 * ->next pointers must never change; the whole detached chain retires
 * as one unit and the prefix crosses as fresh copies. Non-empty in
 * production whenever a commit runs under fs->global SH (CF-4 C's
 * reclaim pair) beside the writers' prepends.
 */
static stm_status migrate_residue(eng_node *shadow, eng_delta *residue,
                                  eng_delta *consumed)
{
    eng_delta *copies = NULL;                  /* newest-first, built tail-up */
    eng_delta *tail   = NULL;
    uint32_t   k      = 0;
    for (eng_delta *d = residue; d != consumed; d = d->next) {
        eng_delta *c = eng_delta_new(d->op, d->seq, d->key, d->key_len,
                                     d->value, d->value_len);
        if (!c) {
            eng_delta_chain_free(copies);
            return STM_ENOMEM;
        }
        if (tail) tail->next = c;
        else      copies     = c;
        tail = c;
        k++;
    }
    if (!k) return STM_OK;
    atomic_store_explicit(&shadow->chain_head, copies,
                          memory_order_relaxed);   /* private pre-publish */
    atomic_store_explicit(&shadow->chain_depth, k, memory_order_relaxed);
    return STM_OK;
}

/* The 9.8-BE-prepend CLONE arm of finalize: seal + detach the old
 * root's chain, migrate the flush-window prefix, publish the shadow,
 * EBR-retire the whole superseded tree + the detached chain —
 * concurrency_mvcc.tla::WriterCommit's correct branch (publish, THEN
 * retire; BuggyImmediateFree is the counterexample). */
static stm_status commit_finalize_clone(stm_btree_engine *eng)
{
    eng_pending *p      = &eng->pending;
    eng_node    *old    = eng->root;
    eng_node    *shadow = p->shadow_root;

    /* Seal first: prepends and readers observing the sentinel re-load
     * mvcc_root (the publish below lands within a few instructions).
     * Migration is the one fallible step — on OOM, restore the chain
     * and fail the finalize with the pending window intact
     * (retriable; nothing published, nothing lost). */
    eng_delta *residue = atomic_exchange_explicit(&old->chain_head,
                                                  ENG_CHAIN_SEALED,
                                                  memory_order_acq_rel);
    stm_status s = STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (finalize_hook) s = finalize_hook(eng, finalize_hook_arg);
#endif
    if (s == STM_OK) s = migrate_residue(shadow, residue, p->consumed_head);
    if (s != STM_OK) {
        atomic_store_explicit(&old->chain_head, residue,
                              memory_order_release);
        return s;
    }

    /* Durable triple publish (btree.tla's FinalCommit). */
    eng->root_paddr       = p->new_root_paddr;
    eng->root_gen         = p->new_root_gen;
    memcpy(eng->root_csum, p->new_root_csum, STM_BTNODE_CSUM_SIZE);
    eng->has_durable_root = true;

    /* RAM publish: the true pointer swap the LF-2 forward-note
     * reserved. Readers pinned on `old` keep a coherent immutable
     * tree until their epochs exit. */
    eng->root = shadow;
    atomic_store_explicit(&eng->mvcc_root, shadow, memory_order_release);
    /* The seal above precedes this store and the bump: a descent whose
     * count shows the bump also sees the old root's chain sealed and goes
     * again before it reads a node, whatever the order of the two. The
     * count is for a descent already past the chain, whose snapshot
     * predates the bump. */
    atomic_fetch_add_explicit(&eng->publish_seq, 1u, memory_order_release);

    /* Grace-deferred reclamation of the WHOLE superseded tree (the
     * recursive destructor also owns any child a pinned descent
     * late-links into it) + the detached chain. A retire-record OOM
     * leaks — strictly safer than freeing under a pinned reader. */
    if (stm_ebr_retire(old, node_free_recursive_cb) != STM_OK) { /* leak */ }
    if (residue &&
        stm_ebr_retire(residue, eng_delta_chain_free) != STM_OK) { /* leak */ }

    pending_free_paddrs(eng, &p->superseded, p->gen);
    eng->orphaned_spill_blocks.n = 0u;     /* copied at flush; now adopted */
    cache_reset(eng);                      /* old-tree entries die with it */
    walk_drop(eng);
    pending_reset(p);
    (void)stm_ebr_try_advance();
    return STM_OK;
}

static stm_status commit_finalize_locked(stm_btree_engine *eng)
{
    eng_pending *p = &eng->pending;
    if (!p->active) return STM_EINVAL;

    if (p->idle) {
        acct_left_out(eng);
        walk_drop(eng);
        pending_reset(p);
        return STM_OK;
    }
    eng_pending acct = *p;          /* the finalize bodies reset p */
    if (p->clone) {
        stm_status s = commit_finalize_clone(eng);
        if (s == STM_OK) acct_adopt(eng, &acct);
        return s;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (finalize_hook) {
        stm_status s = finalize_hook(eng, finalize_hook_arg);
        if (s != STM_OK) return s;
    }
#endif
    acct_adopt(eng, &acct);

    /* Publish: the flushed root becomes the durable root (btree.tla's
     * FinalCommit). The in-memory tree already matches it — every node
     * is clean at its new paddr — so it is kept, not invalidated. */
    eng->root_paddr       = p->new_root_paddr;
    eng->root_gen         = p->new_root_gen;
    memcpy(eng->root_csum, p->new_root_csum, STM_BTNODE_CSUM_SIZE);
    eng->has_durable_root = true;

    /* 9.8-LF-2: re-publish mvcc_root.
     *
     * At LF-2 commit_node mutates eng->root nodes in place (paddr/gen/
     * csum/dirty fields updated; entries/pivots/children-mem fields are
     * NOT touched on resident nodes), so the in-memory root POINTER
     * value is unchanged across a commit IF no root-grow happened
     * between commits. A root-grow during an insert (between this
     * commit and the previous one) reassigns eng->root to a fresh
     * internal node — `stm_btree_engine_insert` already publishes that
     * pointer change to mvcc_root at the root-grow site (R170 P2-3),
     * so this finalize republish is typically idempotent (same
     * pointer as the prior publish). The publish here is the
     * release-fence — a concurrent reader's subsequent acquire-load
     * synchronises-with this store, guaranteeing it observes every
     * byte commit_node mutated. At LF-2 there is no superseded
     * in-memory eng_node pointer to retire (the root-grow's prior
     * root stays alive as the new root's child[0].mem; in-place
     * commit mutation produces no superseded pointer either).
     *
     * LF-BE-prepend's consolidator will COW the dirty root-to-leaf
     * path producing a FRESH root pointer; at that point the
     * pre-publish acquire-load of old_root + the post-publish
     * stm_ebr_retire(old_root, eng_node_free_recursive) pair lands
     * HERE — the realisation of concurrency_mvcc.tla::WriterCommit's
     * correct branch (atomically publish new root, then retire
     * superseded). The forward-note is intentionally just before
     * pending_reset so the retire site is co-located with the
     * superseded-paddr free; both are the writer's "the prior tree
     * is gone" step.
     */
    atomic_store_explicit(&eng->mvcc_root, eng->root, memory_order_release);
    atomic_fetch_add_explicit(&eng->publish_seq, 1u, memory_order_release);

    /* Deferred-free the superseded paddrs — the previous tree's
     * rewritten nodes, now unreachable from the new durable root. The
     * free_gen stamp is the commit's write gen; the allocator reclaims
     * them on a later commit (free_gen < committed_gen — allocator.tla,
     * bootstrap.h). A clean/shared subtree is never in `superseded`, so
     * this never frees a node the new root still points at
     * (btree.tla::FreedNodesNotReachable). */
    pending_free_paddrs(eng, &p->superseded, p->gen);
    /* The superseded paddrs are now freed — drop the node cache so it
     * carries no entry keyed by a freed paddr. The in-memory tree is
     * kept (reached via eng->root + child.mem); the cache only indexes
     * purely-on-disk children and lazily refills (R151 P3-1). */
    cache_reset(eng);
    walk_drop(eng);
    pending_reset(p);
    return STM_OK;
}

void stm_btree_engine_commit_unproven(stm_btree_engine *eng)
{
    pthread_mutex_lock(&eng->serial_mu);
    eng->unproven = true;
    pthread_mutex_unlock(&eng->serial_mu);
}

stm_status stm_btree_engine_commit_finalize(stm_btree_engine *eng)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    pthread_mutex_lock(&eng->commit_mu);
    stm_status s = commit_finalize_locked(eng);
    if (s != STM_OK && eng->pending.active) eng->pending.finalize_failed = true;
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_cond_broadcast(&eng->window_cv);    /* serial ops waiting it out */
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

static stm_status commit_abort_locked(stm_btree_engine *eng)
{
    eng_pending *p = &eng->pending;
    if (!p->active) return STM_EINVAL;
    if (p->idle) {
        pending_reset(p);
        return STM_OK;
    }

    if (p->clone) {
        /* 9.8-BE-prepend clone arm: reclaim the shadow's written
         * paddrs and discard it (never published — plain recursive
         * free). The PUBLISHED tree and its chain were never touched:
         * unlike the legacy arm there is nothing to invalidate, and
         * the un-consumed deltas stay live for the next commit (an
         * aborted clone commit loses nothing in RAM — the strictly
         * safer semantic; the legacy arm's revert-everything comes
         * from its in-place flush having already scrambled the tree).
         * Orphan entries the SHADOW's message-applies pushed are
         * truncated away; the pre-flush prefix survives (its serial-
         * era deletes are still in the live tree). */
        pending_free_paddrs(eng, &p->fresh, p->gen);
        eng_node_free_recursive(p->shadow_root);
        eng->orphaned_spill_blocks.n = p->orphan_base;
        pending_reset(p);
        return STM_OK;
    }

    /* Discard the flush (btree.tla's Crash): the freshly-written nodes
     * were never durably rooted, so reclaim them; the durable root
     * triple is untouched. Drop the in-memory tree — it is now clean at
     * paddrs we just freed — so the next descent reloads the previous
     * durable root. */
    pending_free_paddrs(eng, &p->fresh, p->gen);
    pending_reset(p);
    invalidate_memtree(eng);
    return STM_OK;
}

stm_status stm_btree_engine_commit_abort(stm_btree_engine *eng)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    pthread_mutex_lock(&eng->commit_mu);
    stm_status s = commit_abort_locked(eng);
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_cond_broadcast(&eng->window_cv);    /* serial ops waiting it out */
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

static void drop_leaves_under(eng_node *n, uint64_t before_gen, uint32_t depth)
{
    if (depth > ENG_MAX_DEPTH) return;
    for (uint32_t i = 0; i < n->n_pivots + 1u; i++) {
        eng_node *c = n->children[i].mem;
        if (!c) continue;
        if (!c->is_leaf) {
            drop_leaves_under(c, before_gen, depth + 1u);
        } else if (!c->dirty && c->paddr != 0 && c->gen < before_gen) {
            n->children[i].mem = NULL;
            eng_node_free(c);
        }
    }
}

stm_status stm_btree_engine_drop_leaves(stm_btree_engine *eng,
                                        uint64_t before_gen)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    pthread_mutex_lock(&eng->commit_mu);
    stm_status s = STM_OK;
    if (eng->pending.active) {
        s = STM_EBUSY;
    } else if (atomic_load_explicit(&eng->concurrent_regime,
                                    memory_order_acquire)) {
        s = STM_ENOTSUPPORTED;
    } else if (eng->root && !eng->root->is_leaf) {
        cache_reset(eng);                   /* it may name a leaf that goes */
        drop_leaves_under(eng->root, before_gen, 0);
    }
    pthread_mutex_unlock(&eng->commit_mu);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

stm_status stm_btree_engine_commit(stm_btree_engine *eng, uint64_t gen,
                                    uint64_t *out_root_paddr,
                                    uint8_t out_root_csum[32])
{
    if (!eng || !out_root_paddr || !out_root_csum) return STM_EINVAL;
    if (eng->pending.active) return STM_EBUSY;

    uint64_t rp = 0, rg = 0;
    uint8_t  rc[STM_BTNODE_CSUM_SIZE];
    stm_status s = stm_btree_engine_commit_flush(eng, gen, &rp, &rg, rc);
    if (s != STM_OK) return s;             /* a failed flush reverts itself */

    /* A clone finalize can fail with nothing published; a one-shot commit
     * then leaves no window behind, as a failed flush does. */
    s = stm_btree_engine_commit_finalize(eng);
    if (s != STM_OK) {
        (void)stm_btree_engine_commit_abort(eng);
        return s;
    }
    *out_root_paddr = rp;
    memcpy(out_root_csum, rc, STM_BTNODE_CSUM_SIZE);
    return STM_OK;
}

stm_status stm_btree_engine_get_root(const stm_btree_engine *eng,
                                      uint64_t *out_root_paddr,
                                      uint64_t *out_root_gen,
                                      uint8_t out_root_csum[32])
{
    if (!eng || !out_root_paddr || !out_root_gen || !out_root_csum)
        return STM_EINVAL;
    if (eng->pending.active)    return STM_EBUSY;
    if (!eng->has_durable_root) return STM_EINVAL;
    *out_root_paddr = eng->root_paddr;
    *out_root_gen   = eng->root_gen;
    memcpy(out_root_csum, eng->root_csum, STM_BTNODE_CSUM_SIZE);
    return STM_OK;
}

stm_status stm_btree_engine_verify(stm_btree_engine *eng)
{
    if (!eng) return STM_EINVAL;
    if (eng->pending.active)    return STM_EBUSY;
    if (!eng->has_durable_root) return STM_EINVAL;
    return eng_verify_subtree(eng, eng->root_paddr, eng->root_gen,
                              eng->root_csum, 0);
}

/* ========================================================================= */
/* Paddr enumeration (9.7-impl-4b — rollback block reclamation).               */
/* ========================================================================= */

/*
 * Recursive node + spill-block paddr enumerator. Built on eng_node_read,
 * which does the read + Merkle + AEAD + decode and — for a leaf —
 * materialises every spilled value's chain into entry->spill->blocks; so
 * the walk inherits every integrity gate eng_node_read enforces. Mirrors
 * eng_verify_subtree's descent shape but emits each on-disk block paddr
 * via `cb` rather than only verifying it. A nonzero `cb` return aborts
 * the walk via `*stopped` (the established scan_node pattern).
 */
static stm_status engine_walk_paddrs_subtree(
        stm_btree_engine *eng, uint64_t paddr, uint64_t gen,
        const uint8_t csum[STM_BTNODE_CSUM_SIZE], uint32_t depth,
        stm_btree_engine_paddr_cb cb, void *ctx, bool *stopped)
{
    if (*stopped) return STM_OK;
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;

    eng_node *n = NULL;
    stm_status s = node_read(eng, paddr, gen, csum, &n);
    if (s != STM_OK) return s;

    /* Emit this node's own paddr. */
    if (cb(paddr, ctx) != 0) { *stopped = true; eng_node_free(n); return STM_OK; }

    if (n->is_leaf) {
        /* Each spilled value's chain blocks were materialised into
         * entry->spill->blocks by eng_node_read's leaf_load_cb. */
        for (uint32_t i = 0; i < n->n_entries; i++) {
            eng_spill *sp = n->entries[i].spill;
            if (!sp) continue;
            for (uint32_t j = 0; j < sp->n_blocks; j++) {
                if (cb(sp->blocks[j], ctx) != 0) {
                    *stopped = true; eng_node_free(n); return STM_OK;
                }
            }
        }
        eng_node_free(n);
        return STM_OK;
    }

    /* Internal: recurse through every child (children are not loaded
     * into n->children[i].mem by eng_node_read — the walk re-reads each
     * from its bptr, so eng_node_free of one node frees no subtree).
     * R161 P3-2: eng_node_read's child_load_cb already rejected any
     * child bptr whose kind byte is not LEAF/INTERNAL (STM_ECORRUPT at
     * decode), so this walk inherits eng_verify_subtree's explicit
     * child-kind gate transitively — a bad-kind parent never decodes. */
    uint32_t nc = n->n_pivots + 1u;
    bool bad = false;
    for (uint32_t i = 0; s == STM_OK && i < nc && !*stopped; i++) {
        s = engine_walk_paddrs_subtree(eng, n->children[i].paddr,
                                          n->children[i].gen,
                                          n->children[i].csum,
                                          depth + 1u, cb, ctx, stopped);
        /* It fails, but not before all that is damaged was found. */
        if (s == STM_ECORRUPT && eng->past) { bad = true; s = STM_OK; }
    }
    eng_node_free(n);
    return s == STM_OK && bad ? STM_ECORRUPT : s;
}

stm_status stm_btree_engine_walk_paddrs(stm_btree_engine *eng,
                                          stm_btree_engine_paddr_cb cb,
                                          void *ctx)
{
    if (!eng || !cb)            return STM_EINVAL;
    if (eng->pending.active)    return STM_EBUSY;
    if (!eng->has_durable_root) return STM_EINVAL;
    bool stopped = false;
    return engine_walk_paddrs_subtree(eng, eng->root_paddr, eng->root_gen,
                                         eng->root_csum, 0, cb, ctx, &stopped);
}

/* engine_walk_paddrs_subtree, putting a node that does not read to
 * `on_bad` instead of failing the walk. */
static stm_status engine_walk_paddrs_salvage_subtree(
        stm_btree_engine *eng, uint64_t paddr, uint64_t gen,
        const uint8_t csum[STM_BTNODE_CSUM_SIZE], uint32_t depth,
        stm_btree_engine_paddr_cb cb, stm_btree_engine_unreadable_cb on_bad,
        void *ctx, bool *stopped)
{
    if (*stopped) return STM_OK;
    eng_node *n = NULL;
    stm_status s = depth > ENG_MAX_DEPTH ? STM_ECORRUPT
                                         : eng_node_read(eng, paddr, gen, csum, &n);
    if (s != STM_OK) return on_bad(paddr, s, ctx) != 0 ? s : STM_OK;

    if (cb(paddr, ctx) != 0) { *stopped = true; eng_node_free(n); return STM_OK; }

    if (n->is_leaf) {
        for (uint32_t i = 0; i < n->n_entries; i++) {
            eng_spill *sp = n->entries[i].spill;
            if (!sp) continue;
            for (uint32_t j = 0; j < sp->n_blocks; j++) {
                if (cb(sp->blocks[j], ctx) != 0) {
                    *stopped = true; eng_node_free(n); return STM_OK;
                }
            }
        }
        eng_node_free(n);
        return STM_OK;
    }

    uint32_t nc = n->n_pivots + 1u;
    for (uint32_t i = 0; s == STM_OK && i < nc && !*stopped; i++) {
        s = engine_walk_paddrs_salvage_subtree(eng, n->children[i].paddr,
                                               n->children[i].gen,
                                               n->children[i].csum,
                                               depth + 1u, cb, on_bad, ctx,
                                               stopped);
    }
    eng_node_free(n);
    return s;
}

stm_status stm_btree_engine_walk_paddrs_salvage(stm_btree_engine *eng,
                                                stm_btree_engine_paddr_cb cb,
                                                stm_btree_engine_unreadable_cb on_bad,
                                                void *ctx)
{
    if (!eng || !cb || !on_bad) return STM_EINVAL;
    if (eng->pending.active)    return STM_EBUSY;
    if (!eng->has_durable_root) return STM_EINVAL;
    bool stopped = false;
    return engine_walk_paddrs_salvage_subtree(eng, eng->root_paddr,
                                              eng->root_gen, eng->root_csum, 0,
                                              cb, on_bad, ctx, &stopped);
}

/* ========================================================================= */
/* Scan + stats.                                                                */
/* ========================================================================= */

/* ---- Scan message overlay (9.8-BE-flush, chunk 8). ------------------------ */

/*
 * A scan descending through buffered internal nodes carries down an
 * OVERLAY window: per key, the newest (max-seq) pending message
 * applicable to the subtree. At the leaf the window merges with the
 * stored entries — an INSERT overrides or introduces its key, a
 * DELETE hides it — so the enumeration observes exactly what a
 * lookup would (bepsilon.tla::PerKeyNewestWins). READ-ONLY by design:
 * a scan never flushes (R172 F1 — a published node's buffer is
 * immutable under wait-free readers; a reader cannot COW), so the
 * concurrent walker gets the merge for free.
 *
 * The window is a key-sorted array of message POINTERS into the
 * nodes' buf_msgs arrays; those stay stable for the walk's lifetime
 * (the serial path holds serial_mu; the concurrent path is EBR-pinned
 * over immutable published buffers).
 */

static int msg_key_seq_cmp(const void *a, const void *b)
{
    const eng_msg *ma = *(const eng_msg *const *)a;
    const eng_msg *mb = *(const eng_msg *const *)b;
    int c = eng_key_cmp(ma->key, ma->key_len, mb->key, mb->key_len);
    if (c) return c;
    /* Newest first within a key. Equal (key, seq) cannot come from one
     * codec-validated node, but a hostile pool can stage the pair
     * across LEVELS — the tie must compare consistently or the qsort
     * is UB (R173 F5); dedupe then keeps whichever sorted first. */
    if (ma->seq != mb->seq) return (ma->seq > mb->seq) ? -1 : 1;
    return 0;
}

/*
 * Fold `node`'s buffered messages into the inherited window: clip to
 * [lo, hi] when bounded, dedupe to max-seq per key, and merge with
 * the (already unique-keyed) inherited entries — newest seq wins on a
 * key collision. *out gets a fresh array the caller frees; the
 * inherited window is never modified.
 */
static stm_status overlay_merge(const eng_node *node, bool bounded,
                                const void *lo, size_t lo_len,
                                const void *hi, size_t hi_len,
                                const eng_msg **win, uint32_t win_n,
                                const eng_msg ***out, uint32_t *out_n)
{
    const eng_msg **own = malloc((size_t)node->buf_count * sizeof *own);
    if (!own) return STM_ENOMEM;
    uint32_t on = 0;
    for (uint32_t i = 0; i < node->buf_count; i++) {
        const eng_msg *m = &node->buf_msgs[i];
        if (bounded &&
            (eng_key_cmp(m->key, m->key_len, lo, lo_len) < 0 ||
             eng_key_cmp(m->key, m->key_len, hi, hi_len) > 0))
            continue;
        own[on++] = m;
    }
    qsort(own, on, sizeof *own, msg_key_seq_cmp);
    uint32_t dn = 0;                       /* keep first per key = max seq */
    for (uint32_t i = 0; i < on; i++) {
        if (dn && eng_key_cmp(own[i]->key, own[i]->key_len,
                              own[dn - 1u]->key, own[dn - 1u]->key_len) == 0)
            continue;
        own[dn++] = own[i];
    }
    on = dn;

    /* Everything clipped out and nothing inherited — malloc(0) may
     * legally return NULL, which must not read as ENOMEM. */
    if (on + win_n == 0) {
        free(own);
        *out   = NULL;
        *out_n = 0;
        return STM_OK;
    }

    const eng_msg **mg = malloc(((size_t)on + win_n) * sizeof *mg);
    if (!mg) { free(own); return STM_ENOMEM; }
    uint32_t n = 0, a = 0, b = 0;
    while (a < on && b < win_n) {
        int c = eng_key_cmp(own[a]->key, own[a]->key_len,
                            win[b]->key, win[b]->key_len);
        if (c < 0)      mg[n++] = own[a++];
        else if (c > 0) mg[n++] = win[b++];
        else {
            /* Same key at two levels — newest wins. (An inherited
             * message is an ancestor's, strictly newer than any of
             * node's for that key; the seq comparison encodes that
             * without leaning on it.) */
            mg[n++] = (own[a]->seq > win[b]->seq) ? own[a] : win[b];
            a++; b++;
        }
    }
    while (a < on)    mg[n++] = own[a++];
    while (b < win_n) mg[n++] = win[b++];
    free(own);
    *out   = mg;
    *out_n = n;
    return STM_OK;
}

/*
 * Merge-emit a leaf's in-range entries with its overlay window. Both
 * sequences ascend by key; on a key match the overlay wins (a stored
 * entry predates every buffered message above it).
 */
static stm_status leaf_merge_emit(const eng_node *leaf, bool concurrent,
                                  bool bounded,
                                  const void *lo, size_t lo_len,
                                  const void *hi, size_t hi_len,
                                  const eng_msg **win, uint32_t win_n,
                                  stm_btree_engine_iter_cb cb, void *ctx,
                                  bool *stopped)
{
    uint32_t ei = 0;
    if (bounded) {
        bool dummy = false;
        ei = eng_leaf_lower_bound(leaf, lo, lo_len, &dummy);
    }
    uint32_t wi = 0;
    for (;;) {
        const eng_entry *e = (ei < leaf->n_entries) ? &leaf->entries[ei]
                                                    : NULL;
        if (e && bounded &&
            eng_key_cmp(e->key, e->key_len, hi, hi_len) > 0)
            e = NULL;                      /* sorted leaf — past hi */
        const eng_msg *m = (wi < win_n) ? win[wi] : NULL;
        if (!e && !m) break;

        int c;
        if (!e)      c = 1;                /* window only */
        else if (!m) c = -1;               /* entry only */
        else c = eng_key_cmp(e->key, e->key_len, m->key, m->key_len);

        if (c < 0) {
            /* CF-2d injection: land STM_EBUSY mid-emission on the
             * concurrent walk (the caller's ctx is partially filled
             * — exactly the mid-walk-seal shape). Never on the
             * serial walk (serial_mu excludes sealers; the serial
             * scan MUST NOT EBUSY). */
            if (concurrent && eng_test_busy_fire()) return STM_EBUSY;
            if (cb(e->key, e->key_len, e->val, e->val_len, ctx) != 0) {
                *stopped = true;
                return STM_OK;
            }
            ei++;
        } else {
            /* The window covers this key (c > 0: introduced; c == 0:
             * overrides the stored entry). A DELETE emits nothing. */
            if (m->op == ENG_DELTA_INSERT) {
                if (concurrent && eng_test_busy_fire()) return STM_EBUSY;
                if (cb(m->key, m->key_len, m->value, m->value_len,
                       ctx) != 0) {
                    *stopped = true;
                    return STM_OK;
                }
            }
            if (c == 0) ei++;
            wi++;
        }
    }
    return STM_OK;
}

/*
 * The unified subtree scan (full when !bounded, [lo, hi] otherwise;
 * both serial and concurrent walks run this body). `win` holds the
 * ancestors' pending messages routed into this subtree, key-sorted
 * and unique per key.
 */
/* A salvage scan's handler for a node that does not read (serial only), and the keys of
 * the node that is scanned. */
typedef struct {
    stm_btree_engine_unscanned_cb on_bad;
    void                         *ctx;
    bool                          kept;     /* a node's last answer will do (unread_why) */
    stm_btree_engine_keys         keys;
} eng_salvage;

/* The same for child `i` of `node`. */
static eng_salvage eng_salvage_under(const eng_salvage *salv, const eng_node *node,
                                     uint32_t i)
{
    eng_salvage c = *salv;
    if (i > 0) {
        c.keys.from     = node->pivots[i - 1u].key;
        c.keys.from_len = node->pivots[i - 1u].key_len;
    }
    if (i < node->n_pivots) {
        c.keys.to     = node->pivots[i].key;
        c.keys.to_len = node->pivots[i].key_len;
    }
    return c;
}

/* What a passed-over node's keys merge with: nothing, so the window the
 * ancestors carry for them is all that is known of them. */
static const eng_node eng_salvage_empty_leaf = { .is_leaf = true };

static stm_status scan_subtree(stm_btree_engine *eng, eng_node *node,
                               bool concurrent, bool bounded,
                               const void *lo, size_t lo_len,
                               const void *hi, size_t hi_len,
                               const eng_msg **win, uint32_t win_n,
                               stm_btree_engine_iter_cb cb, void *ctx,
                               const eng_salvage *salv,
                               uint32_t depth, bool *stopped, bool *stale)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;

    if (node->is_leaf)
        return leaf_merge_emit(node, concurrent, bounded,
                               lo, lo_len, hi, hi_len,
                               win, win_n, cb, ctx, stopped);

    /* Fold this node's buffered messages into the inherited window. */
    const eng_msg **merged   = NULL;
    uint32_t        merged_n = 0;
    stm_status s = STM_OK;
    if (node->buf_count) {
        s = overlay_merge(node, bounded, lo, lo_len, hi, hi_len,
                          win, win_n, &merged, &merged_n);
        if (s != STM_OK) return s;
        win   = merged;
        win_n = merged_n;
    }

    uint32_t c_lo = bounded ? eng_pivot_child_for(node, lo, lo_len) : 0;
    uint32_t c_hi = bounded ? eng_pivot_child_for(node, hi, hi_len)
                            : node->n_pivots;
    uint32_t w = 0;
    for (uint32_t i = c_lo; i <= c_hi; i++) {
        /* The window slice routing to child i — contiguous, since the
         * window is key-sorted and routing is monotone in the key. */
        uint32_t wbeg = w;
        while (w < win_n &&
               eng_pivot_child_for(node, win[w]->key, win[w]->key_len) == i)
            w++;
        eng_node *child = NULL;
        const eng_salvage under = salv ? eng_salvage_under(salv, node, i)
                                       : (eng_salvage){ 0 };
        const bool kept = salv && salv->kept && !eng_child_mem_acquire(&node->children[i]);
        s = kept ? unread_why(eng, node->children[i].paddr, node->children[i].gen) : STM_OK;
        if (s == STM_OK) {
            s = load_child(eng, node, i, /*use_cache=*/!concurrent, &child,
                           concurrent ? stale : NULL);
            if (kept) unread_note(eng, node->children[i].paddr, node->children[i].gen, s);
        }
        if (s != STM_OK && salv && !concurrent) {
            if (salv->on_bad(node->children[i].paddr, &under.keys, s, salv->ctx) != 0) break;
            s = leaf_merge_emit(&eng_salvage_empty_leaf, false, bounded,
                                lo, lo_len, hi, hi_len,
                                win ? win + wbeg : NULL, w - wbeg,
                                cb, ctx, stopped);
            if (s != STM_OK || *stopped) break;
            continue;
        }
        if (s != STM_OK) break;
        if (concurrent && *stale) break;   /* tombstoned slot — restart */
        s = scan_subtree(eng, child, concurrent, bounded,
                         lo, lo_len, hi, hi_len,
                         win ? win + wbeg : NULL, w - wbeg,
                         cb, ctx, salv ? &under : NULL, depth + 1u, stopped, stale);
        if (s != STM_OK || *stopped || (concurrent && *stale)) break;
    }
    free(merged);
    return s;
}

/*
 * Snapshot the root's delta chain into a scan window: a key-sorted,
 * per-key-newest array of eng_msg VIEWS aliasing the delta bytes
 * (read-only; the deltas outlive the scan — EBR pin on the concurrent
 * path, serial_mu + the regime contract on the serial path). *store
 * carries the backing msg structs, *win the sorted view pointers;
 * both freed by the caller (free(), never eng_msg_array_free — the
 * bytes are borrowed). A SEALED head sets *sealed. Chain seqs sit
 * strictly above every buffered seq PER KEY — that rests on the
 * _concurrent mutators' per-key caller obligation (R175 F4, see
 * btree_engine.h): seq is fetch_add'd BEFORE the CAS prepend, so
 * mint order can trail prepend order across KEYS, but same-key
 * writers are externally serialized (the subsystem idx->lock in
 * production), so per-key chain seqs stay above folded/buffered
 * seqs and overlay_merge's per-key newest-wins comparisons compose
 * unchanged.
 */
static stm_status chain_window_build(const eng_node *root, bool bounded,
                                     const void *lo, size_t lo_len,
                                     const void *hi, size_t hi_len,
                                     eng_msg **store, const eng_msg ***win,
                                     uint32_t *win_n, bool *sealed)
{
    *store  = NULL;
    *win    = NULL;
    *win_n  = 0;
    *sealed = false;

    eng_delta *head = atomic_load_explicit(&root->chain_head,
                                           memory_order_acquire);
    if (head == ENG_CHAIN_SEALED) {
        *sealed = true;
        return STM_OK;
    }
    if (!head) return STM_OK;

    uint32_t k = 0;
    for (eng_delta *d = head; d; d = d->next) {
        if (k == UINT32_MAX) return STM_ECORRUPT;
        k++;
    }
    eng_msg *st = malloc((size_t)k * sizeof *st);
    const eng_msg **vw = malloc((size_t)k * sizeof *vw);
    if (!st || !vw) { free(st); free(vw); return STM_ENOMEM; }

    uint32_t n = 0;
    for (eng_delta *d = head; d; d = d->next) {
        if (bounded &&
            (eng_key_cmp(d->key, d->key_len, lo, lo_len) < 0 ||
             eng_key_cmp(d->key, d->key_len, hi, hi_len) > 0))
            continue;
        st[n] = (eng_msg){ .op        = (uint8_t)d->op,
                           .seq       = d->seq,
                           .key       = d->key,
                           .key_len   = d->key_len,
                           .value     = d->value,
                           .value_len = d->value_len };
        vw[n] = &st[n];
        n++;
    }
    qsort(vw, n, sizeof *vw, msg_key_seq_cmp);
    uint32_t dn = 0;                       /* keep first per key = max seq */
    for (uint32_t i = 0; i < n; i++) {
        if (dn && eng_key_cmp(vw[i]->key, vw[i]->key_len,
                              vw[dn - 1u]->key, vw[dn - 1u]->key_len) == 0)
            continue;
        vw[dn++] = vw[i];
    }
    *store = st;
    *win   = vw;
    *win_n = dn;
    return STM_OK;
}

/*
 * One whole-tree merged scan attempt from `root`: chain window +
 * subtree walk. A SEALED chain observed at the window build — BEFORE
 * any callback fired — sets *restart (safe to re-run against the
 * fresh mvcc_root). A tombstoned slot observed MID-WALK sets it too:
 * the only walk that can meet one is the wait-free scan, which
 * resumes after the last key it delivered, so nothing is emitted
 * twice, or starts over and tells its caller to forget (`again`). Production serial callers can see neither (the exclusion
 * contracts).
 */
static stm_status scan_tree(stm_btree_engine *eng, eng_node *root,
                            bool concurrent, bool bounded,
                            const void *lo, size_t lo_len,
                            const void *hi, size_t hi_len,
                            stm_btree_engine_iter_cb cb, void *ctx,
                            const eng_salvage *salv, bool *restart)
{
    eng_msg        *store = NULL;
    const eng_msg **win   = NULL;
    uint32_t        win_n = 0;
    bool            sealed = false, stale = false, stopped = false;

    *restart = false;
    stm_status s = chain_window_build(root, bounded, lo, lo_len, hi, hi_len,
                                      &store, &win, &win_n, &sealed);
    if (s != STM_OK) return s;
    if (sealed) { *restart = true; return STM_OK; }

    s = scan_subtree(eng, root, concurrent, bounded, lo, lo_len, hi, hi_len,
                     win, win_n, cb, ctx, salv, 0, &stopped, &stale);
    free(store);
    free(win);
    if (s == STM_OK && stale) *restart = true;
    return s;
}

static stm_status engine_scan_locked(stm_btree_engine *eng,
                                  stm_btree_engine_iter_cb cb, void *ctx)
{
    if (!eng || !cb) return STM_EINVAL;
    serial_read_window(eng);
    eng_node *root = NULL;
    stm_status s = load_root_locked(eng, &root);
    if (s != STM_OK) return s;
    bool restart = false;
    s = scan_tree(eng, root, /*concurrent=*/false, /*bounded=*/false,
                  NULL, 0, NULL, 0, cb, ctx, NULL, &restart);
    if (s == STM_OK && restart) return STM_EBUSY;   /* misuse — see lookup */
    return s;
}

stm_status stm_btree_engine_scan(stm_btree_engine *eng,
                                 stm_btree_engine_iter_cb cb, void *ctx)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = engine_scan_locked(eng, cb, ctx);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

static stm_status engine_scan_range_locked(stm_btree_engine *eng,
                                        const void *lo_key, size_t lo_key_len,
                                        const void *hi_key, size_t hi_key_len,
                                        stm_btree_engine_iter_cb cb, void *ctx)
{
    if (!eng || !cb)            return STM_EINVAL;
    if (lo_key_len && !lo_key)  return STM_EINVAL;
    if (hi_key_len && !hi_key)  return STM_EINVAL;
    serial_read_window(eng);

    eng_node *root = NULL;
    stm_status s = load_root_locked(eng, &root);
    if (s != STM_OK) return s;
    bool restart = false;
    s = scan_tree(eng, root, /*concurrent=*/false, /*bounded=*/true,
                  lo_key, lo_key_len, hi_key, hi_key_len, cb, ctx, NULL, &restart);
    if (s == STM_OK && restart) return STM_EBUSY;   /* misuse — see lookup */
    return s;
}

stm_status stm_btree_engine_scan_range(stm_btree_engine *eng,
                                       const void *lo_key, size_t lo_key_len,
                                       const void *hi_key, size_t hi_key_len,
                                       stm_btree_engine_iter_cb cb, void *ctx)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = engine_scan_range_locked(eng, lo_key, lo_key_len,
                                            hi_key, hi_key_len, cb, ctx);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/* Caller holds serial_mu. */
static stm_status engine_scan_range_salvage_locked(stm_btree_engine *eng,
                                        const void *lo_key, size_t lo_key_len,
                                        const void *hi_key, size_t hi_key_len,
                                        stm_btree_engine_iter_cb cb,
                                        stm_btree_engine_unscanned_cb on_bad,
                                        void *ctx, bool kept)
{
    serial_read_window(eng);
    eng_node *root = NULL;
    kept = kept && eng->has_durable_root;
    const bool cold = atomic_load_explicit(&eng->mvcc_root, memory_order_acquire) == NULL;
    stm_status s = kept && cold ? unread_why(eng, eng->root_paddr, eng->root_gen) : STM_OK;
    if (s == STM_OK) {
        s = load_root_locked(eng, &root);
        if (kept) unread_note(eng, eng->root_paddr, eng->root_gen, s);
    }
    /* A root that does not read carries no chain: nothing of the tree is
     * known. */
    if (s != STM_OK && eng->has_durable_root)
        s = on_bad(eng->root_paddr, &(const stm_btree_engine_keys){ 0 }, s, ctx) != 0
                ? s : STM_OK;
    else if (s == STM_OK) {
        const eng_salvage salv = { .on_bad = on_bad, .ctx = ctx, .kept = kept };
        bool restart = false;
        s = scan_tree(eng, root, /*concurrent=*/false, /*bounded=*/true,
                      lo_key, lo_key_len, hi_key, hi_key_len, cb, ctx,
                      &salv, &restart);
        if (s == STM_OK && restart) s = STM_EBUSY;
    }
    return s;
}

stm_status stm_btree_engine_scan_range_salvage(stm_btree_engine *eng,
                                        const void *lo_key, size_t lo_key_len,
                                        const void *hi_key, size_t hi_key_len,
                                        stm_btree_engine_iter_cb cb,
                                        stm_btree_engine_unscanned_cb on_bad,
                                        void *ctx)
{
    if (!eng || !cb || !on_bad) return STM_EINVAL;
    if (lo_key_len && !lo_key)  return STM_EINVAL;
    if (hi_key_len && !hi_key)  return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = engine_scan_range_salvage_locked(eng, lo_key, lo_key_len,
                                                    hi_key, hi_key_len, cb,
                                                    on_bad, ctx, false);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/* A scan that met a reused node resumes from the current root at the
 * last key it delivered; this filter drops that key and every key before
 * it, so the caller still sees each key once, in order. */
typedef struct {
    stm_btree_engine_iter_cb cb;
    void                    *ctx;
    uint8_t                 *last;
    size_t                   last_len;
    size_t                   last_cap;
    bool                     have_last;
    bool                     oom;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    const stm_btree_engine  *eng;
    const stm_ebr_thread    *ebr;
    uint64_t                 pin_gen;
#endif
} scan_resume;

static int scan_resume_cb(const void *key, size_t key_len,
                          const void *val, size_t val_len, void *ctx_)
{
    scan_resume *r = ctx_;
    if (r->have_last &&
        eng_key_cmp(key, key_len, r->last, r->last_len) <= 0)
        return 0;
    if (key_len > r->last_cap) {
        uint8_t *p = realloc(r->last, key_len);
        if (!p) { r->oom = true; return 1; }
        r->last     = p;
        r->last_cap = key_len;
    }
    if (key_len) memcpy(r->last, key, key_len);
    r->last_len  = key_len;
    r->have_last = true;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    int rc = r->cb(key, key_len, val, val_len, r->ctx);
    if (stm_ebr_pin_gen(r->ebr) != r->pin_gen)
        engine_pin_breach(r->eng, "on after its scan's callback ended or "
                          "renewed the pin", "scan_resume_cb");
    return rc;
#else
    return r->cb(key, key_len, val, val_len, r->ctx);
#endif
}

/* 9.8-LF-3b: concurrent (EBR-pinned) range scan.
 *
 * Sibling of stm_btree_engine_lookup_concurrent — same slow-warm shape
 * (mvcc_root acquire-load + double-checked load_root under commit_mu)
 * and same LF-2 preconditions (no concurrent writer / commit_abort,
 * cache-warmed working set). The chain walk at every node is currently
 * a no-op (chain always empty at LF-2); the body is the shared
 * scan_subtree — buffered messages merge (chunk 8), and 9.8-BE-prepend
 * plugs delta-application in without rewriting callers. */
static stm_status scan_range_attempts(stm_btree_engine *eng,
                                      stm_ebr_thread *ebr,
                                      const void *lo_key, size_t lo_key_len,
                                      const void *hi_key, size_t hi_key_len,
                                      stm_btree_engine_iter_cb cb,
                                      void (*again)(void *ctx), void *ctx)
{
    if (!eng || !ebr || !cb)    return STM_EINVAL;
    if (lo_key_len && !lo_key)  return STM_EINVAL;
    if (hi_key_len && !hi_key)  return STM_EINVAL;
    /* The caller's pin keeps every node we touch alive (per the EBR
     * contract); the testing build checks the call (the pin check). */
    (void)ebr;
    ENGINE_PIN_CHECK(eng, ebr);

    /* Acquire-load the published root (slow-warm under commit_mu via
     * concurrent_root); merged view = chain window + buffers + base.
     * A seal, a tombstoned slot met mid-walk (a mini superseded the
     * node) and a reused node (engine_published_since) all go again
     * from the fresh root after the last delivered key: the filter
     * drops what was already delivered, and a scan longer than the gap
     * between minis or reusing commits still finishes. One attempt reads one
     * moment (the chain window is taken first, and no base node changes), so
     * a caller that wants the whole answer from one passes `again`: it is
     * called before each attempt, and each starts at the beginning. */
    scan_resume r = { .cb = cb, .ctx = ctx };
#ifdef STRATUM_BUILD_TESTING_HOOKS
    r.eng     = eng;
    r.ebr     = ebr;
    r.pin_gen = stm_ebr_pin_gen(ebr);
#endif
    uint8_t    *lo_buf = NULL;
    const void *lo     = lo_key;
    size_t      lo_len = lo_key_len;
    stm_status  s      = STM_EBUSY;        /* see ENG_SEAL_RETRY_MAX */
    for (uint32_t attempt = 0; attempt < ENG_SEAL_RETRY_MAX; attempt++) {
        uint64_t seq = atomic_load_explicit(&eng->publish_seq,
                                            memory_order_acquire);
        eng_node *root = NULL;
        s = concurrent_root(eng, &root);
        if (s != STM_OK) break;
        bool restart = false;
        if (again) {
            r.have_last = false;
            again(ctx);
        }
        s = scan_tree(eng, root, /*concurrent=*/true, /*bounded=*/true,
                      lo, lo_len, hi_key, hi_key_len,
                      scan_resume_cb, &r, NULL, &restart);
        if (r.oom) { s = STM_ENOMEM; break; }
        bool healed = s == STM_ECORRUPT && engine_published_since(eng, seq);
        if (!healed && (s != STM_OK || !restart)) break;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (healed && heal_hook) heal_hook(eng, heal_hook_arg);
#endif
        /* The bound gets its own copy: the filter's buffer can be
         * reallocated by the next attempt's callbacks. */
        if (r.have_last && !again) {
            uint8_t *nb = realloc(lo_buf, r.last_len ? r.last_len : 1u);
            if (!nb) { s = STM_ENOMEM; break; }
            lo_buf = nb;
            if (r.last_len) memcpy(lo_buf, r.last, r.last_len);
            lo     = lo_buf;
            lo_len = r.last_len;
        }
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (resume_hook) resume_hook(eng, lo, lo_len, resume_hook_arg);
#endif
        s = STM_EBUSY;
        if ((attempt + 1u) % ENG_SEAL_YIELD_EVERY == 0u)
            sched_yield();
    }
    free(lo_buf);
    free(r.last);
    return s;
}

stm_status stm_btree_engine_scan_range_concurrent(stm_btree_engine *eng,
                                                   stm_ebr_thread *ebr,
                                                   const void *lo_key, size_t lo_key_len,
                                                   const void *hi_key, size_t hi_key_len,
                                                   stm_btree_engine_iter_cb cb, void *ctx)
{
    return scan_range_attempts(eng, ebr, lo_key, lo_key_len, hi_key, hi_key_len,
                               cb, NULL, ctx);
}

/* ========================================================================= */
/* The blocking forms (OPEN-BUGS (dz)).                                      */
/* ========================================================================= */

/*
 * A wait-free op that keeps meeting seals gives up after ENG_SEAL_RETRY_MAX
 * attempts. That bound counts attempts, not the sealer's progress, so a
 * sealer preempted inside its seal window (no I/O there, but a scheduler
 * quantum or more off the CPU under load) runs it out. A caller that may
 * block runs the op again holding serial_mu, which the mini and the
 * finalize hold across every seal, and every publish, they make: it waits
 * for the sealer to finish and then cannot meet a seal. Linux pairs its
 * optimistic readers the same way (read_seqbegin_or_lock; path walk drops
 * from RCU-walk to REF-walk). An STM_EBUSY from the locked leg would mean
 * a seal made outside serial_mu, so it is answered as corruption.
 *
 * Lock order: serial_mu, then the EBR pin. The caller holds no pin (it is
 * the caller's own handle, entered and exited here), so no thread waits
 * for serial_mu while pinned; a commit holding serial_mu that waits for
 * pins to drain (the pool's reserve) cannot be waiting on this one.
 */
/* Returns the thread's previous in-leg state, for locked_leg_exit to put
 * back: a leg's scan callback may run another engine's blocking form. */
static bool locked_leg_enter(stm_btree_engine *eng)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (locked_leg_hook) locked_leg_hook(eng, locked_leg_hook_arg);
#endif
    pthread_mutex_lock(&eng->serial_mu);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    bool outer = eng_in_locked_leg;
    eng_in_locked_leg = true;
    return outer;
#else
    return false;
#endif
}

static stm_status locked_leg_exit(stm_btree_engine *eng, bool outer,
                                  stm_status s)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    eng_in_locked_leg = outer;
#else
    (void)outer;
#endif
    pthread_mutex_unlock(&eng->serial_mu);
    return s == STM_EBUSY ? STM_ECORRUPT : s;
}

stm_status stm_btree_engine_lookup_or_lock(stm_btree_engine *eng,
                                           stm_ebr_thread *ebr,
                                           const void *key, size_t key_len,
                                           bool *out_found,
                                           void **out_value,
                                           size_t *out_value_len)
{
    if (!eng || !ebr) return STM_EINVAL;
    stm_ebr_enter(ebr);
    stm_status s = stm_btree_engine_lookup_concurrent(eng, ebr, key, key_len,
                                                      out_found, out_value,
                                                      out_value_len);
    stm_ebr_exit(ebr);
    if (s != STM_EBUSY) return s;
    bool outer = locked_leg_enter(eng);
    stm_ebr_enter(ebr);
    s = stm_btree_engine_lookup_concurrent(eng, ebr, key, key_len, out_found,
                                           out_value, out_value_len);
    stm_ebr_exit(ebr);
    return locked_leg_exit(eng, outer, s);
}

stm_status stm_btree_engine_insert_or_lock(stm_btree_engine *eng,
                                           stm_ebr_thread *ebr,
                                           const void *key, size_t key_len,
                                           const void *value,
                                           size_t value_len)
{
    if (!eng || !ebr) return STM_EINVAL;
    stm_ebr_enter(ebr);
    stm_status s = stm_btree_engine_insert_concurrent(eng, ebr, key, key_len,
                                                      value, value_len);
    stm_ebr_exit(ebr);
    if (s != STM_EBUSY) return s;
    bool outer = locked_leg_enter(eng);
    stm_ebr_enter(ebr);
    s = stm_btree_engine_insert_concurrent(eng, ebr, key, key_len, value,
                                           value_len);
    stm_ebr_exit(ebr);
    return locked_leg_exit(eng, outer, s);
}

stm_status stm_btree_engine_delete_or_lock(stm_btree_engine *eng,
                                           stm_ebr_thread *ebr,
                                           const void *key, size_t key_len)
{
    if (!eng || !ebr) return STM_EINVAL;
    stm_ebr_enter(ebr);
    stm_status s = stm_btree_engine_delete_concurrent(eng, ebr, key, key_len);
    stm_ebr_exit(ebr);
    if (s != STM_EBUSY) return s;
    bool outer = locked_leg_enter(eng);
    stm_ebr_enter(ebr);
    s = stm_btree_engine_delete_concurrent(eng, ebr, key, key_len);
    stm_ebr_exit(ebr);
    return locked_leg_exit(eng, outer, s);
}

/* The outer filter remembers the last key the caller was given, so the
 * locked leg goes on after it and the caller sees each key once, in order,
 * as one wait-free scan's resumes already give it. */
stm_status stm_btree_engine_scan_range_or_lock(stm_btree_engine *eng,
                                               stm_ebr_thread *ebr,
                                               const void *lo_key,
                                               size_t lo_key_len,
                                               const void *hi_key,
                                               size_t hi_key_len,
                                               stm_btree_engine_iter_cb cb,
                                               void *ctx)
{
    if (!eng || !ebr || !cb) return STM_EINVAL;
    scan_resume out = { .cb = cb, .ctx = ctx };
#ifdef STRATUM_BUILD_TESTING_HOOKS
    out.eng = eng;
    out.ebr = ebr;
#endif
    stm_ebr_enter(ebr);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    out.pin_gen = stm_ebr_pin_gen(ebr);
#endif
    stm_status s = stm_btree_engine_scan_range_concurrent(
        eng, ebr, lo_key, lo_key_len, hi_key, hi_key_len, scan_resume_cb, &out);
    stm_ebr_exit(ebr);
    if (out.oom || s != STM_EBUSY) {
        free(out.last);
        return out.oom ? STM_ENOMEM : s;
    }
    /* The bound gets its own copy: the filter's buffer can be reallocated
     * by the locked leg's callbacks while the walk still reads the bound. */
    uint8_t    *lo_buf = NULL;
    const void *lo     = lo_key;
    size_t      lo_len = lo_key_len;
    if (out.have_last) {
        lo_buf = malloc(out.last_len ? out.last_len : 1u);
        if (!lo_buf) {
            free(out.last);
            return STM_ENOMEM;
        }
        if (out.last_len) memcpy(lo_buf, out.last, out.last_len);
        lo     = lo_buf;
        lo_len = out.last_len;
    }
    bool outer = locked_leg_enter(eng);
    stm_ebr_enter(ebr);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    out.pin_gen = stm_ebr_pin_gen(ebr);
#endif
    s = stm_btree_engine_scan_range_concurrent(eng, ebr, lo, lo_len, hi_key,
                                               hi_key_len, scan_resume_cb,
                                               &out);
    stm_ebr_exit(ebr);
    if (out.oom) s = STM_ENOMEM;
    free(lo_buf);
    free(out.last);
    return locked_leg_exit(eng, outer, s);
}

/* ========================================================================= */
/* The trylocked forms (OPEN-BUGS (dz), its second part).                    */
/* ========================================================================= */

/*
 * For a caller pinned around the call because only its pin keeps the
 * engine alive (btree_engine.h). Holding serial_mu while pinned is the
 * blocking forms' locked leg, reached in the other order; only WAITING for
 * serial_mu while pinned is barred, and a trylock never waits. False when
 * serial_mu is held: the caller backs off unpinned and goes again.
 */
static bool trylocked_leg_enter(stm_btree_engine *eng, bool *outer)
{
    if (pthread_mutex_trylock(&eng->serial_mu) != 0) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (trylock_busy_hook) trylock_busy_hook(eng, trylock_busy_hook_arg);
#endif
        return false;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    *outer = eng_in_locked_leg;
    eng_in_locked_leg = true;
    if (locked_leg_hook) locked_leg_hook(eng, locked_leg_hook_arg);
#else
    *outer = false;
#endif
    return true;
}

stm_status stm_btree_engine_lookup_or_trylock(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len,
                                              bool *out_found,
                                              void **out_value,
                                              size_t *out_value_len)
{
    if (!eng || !ebr) return STM_EINVAL;
    stm_status s = stm_btree_engine_lookup_concurrent(eng, ebr, key, key_len,
                                                      out_found, out_value,
                                                      out_value_len);
    if (s != STM_EBUSY) return s;
    bool outer = false;
    if (!trylocked_leg_enter(eng, &outer)) return STM_EBUSY;
    s = stm_btree_engine_lookup_concurrent(eng, ebr, key, key_len, out_found,
                                           out_value, out_value_len);
    return locked_leg_exit(eng, outer, s);
}

stm_status stm_btree_engine_insert_or_trylock(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len,
                                              const void *value,
                                              size_t value_len)
{
    if (!eng || !ebr) return STM_EINVAL;
    stm_status s = stm_btree_engine_insert_concurrent(eng, ebr, key, key_len,
                                                      value, value_len);
    if (s != STM_EBUSY) return s;
    bool outer = false;
    if (!trylocked_leg_enter(eng, &outer)) return STM_EBUSY;
    s = stm_btree_engine_insert_concurrent(eng, ebr, key, key_len, value,
                                           value_len);
    return locked_leg_exit(eng, outer, s);
}

stm_status stm_btree_engine_delete_or_trylock(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len)
{
    if (!eng || !ebr) return STM_EINVAL;
    stm_status s = stm_btree_engine_delete_concurrent(eng, ebr, key, key_len);
    if (s != STM_EBUSY) return s;
    bool outer = false;
    if (!trylocked_leg_enter(eng, &outer)) return STM_EBUSY;
    s = stm_btree_engine_delete_concurrent(eng, ebr, key, key_len);
    return locked_leg_exit(eng, outer, s);
}

stm_status stm_btree_engine_scan_range_salvage_or_trylock(
                                        stm_btree_engine *eng,
                                        const void *lo_key, size_t lo_key_len,
                                        const void *hi_key, size_t hi_key_len,
                                        stm_btree_engine_iter_cb cb,
                                        stm_btree_engine_unscanned_cb on_bad,
                                        void *ctx)
{
    if (!eng || !cb || !on_bad) return STM_EINVAL;
    if (lo_key_len && !lo_key)  return STM_EINVAL;
    if (hi_key_len && !hi_key)  return STM_EINVAL;
    bool outer = false;
    if (!trylocked_leg_enter(eng, &outer)) return STM_EBUSY;
    return locked_leg_exit(eng, outer,
                           engine_scan_range_salvage_locked(eng, lo_key, lo_key_len,
                                                            hi_key, hi_key_len, cb,
                                                            on_bad, ctx, true));
}

/* Both legs run under the caller's one pin, so the filter's pin check
 * holds the generation taken at the start. */
stm_status stm_btree_engine_scan_range_or_trylock(stm_btree_engine *eng,
                                                  stm_ebr_thread *ebr,
                                                  const void *lo_key,
                                                  size_t lo_key_len,
                                                  const void *hi_key,
                                                  size_t hi_key_len,
                                                  stm_btree_engine_iter_cb cb,
                                                  void *ctx)
{
    if (!eng || !ebr || !cb) return STM_EINVAL;
    scan_resume out = { .cb = cb, .ctx = ctx };
#ifdef STRATUM_BUILD_TESTING_HOOKS
    out.eng     = eng;
    out.ebr     = ebr;
    out.pin_gen = stm_ebr_pin_gen(ebr);
#endif
    stm_status s = stm_btree_engine_scan_range_concurrent(
        eng, ebr, lo_key, lo_key_len, hi_key, hi_key_len, scan_resume_cb, &out);
    if (out.oom || s != STM_EBUSY) {
        free(out.last);
        return out.oom ? STM_ENOMEM : s;
    }
    /* The bound gets its own copy: the filter's buffer can be reallocated
     * by the locked leg's callbacks while the walk still reads the bound. */
    uint8_t    *lo_buf = NULL;
    const void *lo     = lo_key;
    size_t      lo_len = lo_key_len;
    if (out.have_last) {
        lo_buf = malloc(out.last_len ? out.last_len : 1u);
        if (!lo_buf) {
            free(out.last);
            return STM_ENOMEM;
        }
        if (out.last_len) memcpy(lo_buf, out.last, out.last_len);
        lo     = lo_buf;
        lo_len = out.last_len;
    }
    bool outer = false;
    if (!trylocked_leg_enter(eng, &outer)) {
        free(lo_buf);
        free(out.last);
        return STM_EBUSY;
    }
    s = stm_btree_engine_scan_range_concurrent(eng, ebr, lo, lo_len, hi_key,
                                               hi_key_len, scan_resume_cb,
                                               &out);
    if (out.oom) s = STM_ENOMEM;
    free(lo_buf);
    free(out.last);
    return locked_leg_exit(eng, outer, s);
}

stm_status stm_btree_engine_scan_moment_or_trylock(stm_btree_engine *eng,
                                                   stm_ebr_thread *ebr,
                                                   const void *lo_key,
                                                   size_t lo_key_len,
                                                   const void *hi_key,
                                                   size_t hi_key_len,
                                                   stm_btree_engine_iter_cb cb,
                                                   void (*again)(void *ctx),
                                                   void *ctx)
{
    if (!again) return STM_EINVAL;
    stm_status s = scan_range_attempts(eng, ebr, lo_key, lo_key_len, hi_key,
                                       hi_key_len, cb, again, ctx);
    if (s != STM_EBUSY) return s;
    bool outer = false;
    if (!trylocked_leg_enter(eng, &outer)) return STM_EBUSY;
    s = scan_range_attempts(eng, ebr, lo_key, lo_key_len, hi_key, hi_key_len,
                            cb, again, ctx);
    return locked_leg_exit(eng, outer, s);
}

void stm_btree_engine_backoff(uint32_t *round)
{
    uint32_t r = *round;
    if (r < UINT32_MAX) *round = r + 1u;
    if (r == 0u) {
        sched_yield();
        return;
    }
    long ns = 50000L << (r - 1u < 5u ? r - 1u : 5u);
    if (ns > 1000000L) ns = 1000000L;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = ns };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

static int count_cb(const void *k, size_t kl, const void *v, size_t vl,
                     void *ctx)
{
    (void)k; (void)kl; (void)v; (void)vl;
    (*(uint64_t *)ctx)++;
    return 0;
}

static stm_status engine_stats_get_locked(stm_btree_engine *eng,
                                       stm_btree_engine_stats *out)
{
    if (!eng || !out) return STM_EINVAL;
    serial_read_window(eng);

    /* Snapshot the node-I/O counters BEFORE the walk below, so the
     * getter's own load_root/load_child/scan reads do not count into
     * the node_reads it returns (chunk 11). */
    out->node_writes      = atomic_load_explicit(&eng->stat_node_writes,
                                                 memory_order_relaxed);
    out->node_leaf_writes = atomic_load_explicit(&eng->stat_node_leaf_writes,
                                                 memory_order_relaxed);
    out->node_reads       = atomic_load_explicit(&eng->stat_node_reads,
                                                 memory_order_relaxed);

    eng_node *root = NULL;
    stm_status s = load_root_locked(eng, &root);
    if (s != STM_OK) return s;

    /* Height — descend the leftmost spine. */
    uint32_t height = 1;
    eng_node *node = root;
    while (!node->is_leaf) {
        if (height > ENG_MAX_DEPTH) return STM_ECORRUPT;
        s = load_child(eng, node, 0, /*use_cache=*/true, &node, NULL);
        if (s != STM_OK) return s;
        height++;
    }

    /* Key count — full scan (buffer-merged: counts the logical view,
     * so a buffered INSERT counts and a buffered DELETE does not). */
    uint64_t n_keys = 0;
    bool restart = false;
    s = scan_tree(eng, root, /*concurrent=*/false, /*bounded=*/false,
                  NULL, 0, NULL, 0, count_cb, &n_keys, NULL, &restart);
    if (s == STM_OK && restart) return STM_EBUSY;   /* misuse — see lookup */
    if (s != STM_OK) return s;

    out->n_keys = n_keys;
    out->height = height;
    return STM_OK;
}

stm_status stm_btree_engine_stats_get(stm_btree_engine *eng,
                                      stm_btree_engine_stats *out)
{
    if (!eng) return STM_EINVAL;
    pthread_mutex_lock(&eng->serial_mu);
    stm_status s = engine_stats_get_locked(eng, out);
    pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/* ========================================================================= */
/* Commit-bound debt.                                                         */
/* ========================================================================= */

static uint64_t sat_add(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static uint64_t sat_mul(uint64_t a, uint64_t b)
{
    return (b != 0 && a > UINT64_MAX / b) ? UINT64_MAX : a * b;
}

static uint64_t floor_log2(uint64_t v)
{
    uint64_t r = 0;
    while (v > 1) { v >>= 1; r++; }
    return r;
}

uint64_t stm_btree_engine_spill_blocks(size_t key_len, size_t value_len)
{
    size_t inline_entry = (size_t)STM_BTNODE_ENTRY_HDR_SIZE + key_len +
                          ENG_VAL_TAG_SIZE + value_len;
    if (inline_entry <= ENG_MAX_ITEM_BYTES) return 0;
    return ((uint64_t)value_len + ENG_SPILL_CHUNK_CAP - 1u) /
           ENG_SPILL_CHUNK_CAP;
}

uint64_t stm_btree_engine_leaf_bytes(size_t key_len, size_t value_len)
{
    return eng_leaf_entry_bytes(key_len, value_len);
}

/* A leaf takes one message at a time and splits once when it passes the
 * payload cap (eng_split_leaf); every entry is at most e =
 * ENG_MAX_ITEM_BYTES. So a leaf holds cap + x bytes when it splits, with
 * 0 < x <= e.
 *
 * A balanced split leaves at most (cap + e)/2 + x/2 in each product, so a
 * product splits again only after more than cap/2 - e bytes have been
 * added to it. The cut at the tree's end is not balanced: its left leaf is
 * nearly full and may split again after a tenth of a leaf. It was paid for
 * before. Let T = (cap + e)/2 and W = cap - T = (cap - e)/2, and give each
 * leaf the weight of its bytes beyond T, but the rightmost leaf that of its
 * bytes beyond C = cap/10 + e. An insert adds at most its own bytes. Every
 * split takes W or more away:
 *   - balanced, not the rightmost leaf: W + x before; the products hold
 *     2T - e + x together, so at most one is beyond T, by at most x/2.
 *   - balanced, the rightmost leaf, products l and r: cap + x - C before.
 *     After it l counts beyond T and r beyond C, so the split takes T
 *     (l > T), else at least l, and l >= (cap + x - e)/2; when r is within
 *     C, it takes cap + x - C, less l - T if l > T: more than W too.
 *   - the cut, cap*9/10 - e <= l <= cap*9/10: T when l > T and r > C; l
 *     when only r > C; at least cap + x - C - l + T >= x + W otherwise.
 * An original leaf weighs at most W at the start, the rightmost one less
 * than 2W. So the leaf splits are at most one per original leaf reached,
 * plus floor(q + bytes/W) with q < 1; that is within the round-up of
 * bytes/(cap/2 - e), because cap/2 - e is about W/2. */
#define ENG_LEAF_RESPLIT_BYTES (ENG_PAYLOAD_CAP / 2u - ENG_MAX_ITEM_BYTES)
_Static_assert(ENG_PAYLOAD_CAP / 2u > ENG_MAX_ITEM_BYTES,
               "a leaf product must have room to grow before it re-splits");
_Static_assert(ENG_LEAF_TAIL_FILL + ENG_PAYLOAD_CAP / 10u <= ENG_PAYLOAD_CAP &&
               ENG_LEAF_TAIL_FILL >= ENG_MAX_ITEM_BYTES +
                                     (ENG_PAYLOAD_CAP - ENG_MAX_ITEM_BYTES) / 2u,
               "the cut at the tree's end must take a leaf split's weight away");
_Static_assert(4u * ENG_LEAF_RESPLIT_BYTES <=
                   ENG_PAYLOAD_CAP - ENG_MAX_ITEM_BYTES + 2u,
               "the bound counts a leaf split per half a split's weight");

/*
 * Every node the next commit writes is an original (in the durable tree)
 * that receives a message or is the root, a split product, or a grown
 * root -- a node that absorbs a peel flushed first, and a merge writes its
 * product in place of an under-full node already written (merge_walk).
 *   - Originals: a leaf only when a message reaches it, an internal node
 *     only on the path from the root to such a leaf. A message buffered
 *     or prepended since reaches one leaf; a claim's messages reach at
 *     most its `reach` leaves. The internal originals one level's paths
 *     cross cover disjoint key ranges, each over a reached leaf, so with
 *     the height h known, R reached leaves cost at most 1 + R(h - 2)
 *     internal originals: the root, then R per level.
 *   - Leaf splits: at most one per insert applied (deletes never split),
 *     and at most one per original leaf reached plus one per
 *     ENG_LEAF_RESPLIT_BYTES of inserted bytes.
 *   - Inserts at the tail: only the rightmost leaf is reached, and every
 *     split of it is the cut at the tree's end. With each entry at most b
 *     bytes, that cut leaves more than ENG_LEAF_TAIL_FILL - b on the left:
 *     one entry more would have gone past the fill, or was the last. No
 *     insert comes to the left leaf again, and what all of them hold was in
 *     the leaf before, a payload cap at most, or came since.
 *   - Internal splits: a node splits only right after a splice into it,
 *     once per splice at most (node_insert, flush_eager_split), and a
 *     splice is a split one level down; so no level splits more often
 *     than the leaves do, and the internal levels that can split are all
 *     but the root the commit ends with, h + G - 2 of them (the depth cap
 *     when h is unknown). Also, a node splits holding at most one splice
 *     past the pivot budget, or past the whole payload for an older
 *     pool's node packed before the carve, and the chooser balances the
 *     halves to within one pivot: a product holds at most half the
 *     payload plus one pivot, so it splits again only after f more
 *     splices of at most e bytes each; an original may split once first.
 *     Per level S_k <= A_k + S_(k-1)/f with sum A_k <= internal, which
 *     sums to S_int <= (internal * f + S_leaf) / (f - 1).
 *   - Grown roots: each new level has at least two children per node,
 *     so G new levels need 2^G - 1 splits at the old top level, which
 *     splits no more often than the leaves.
 *   - A splice carries a leaf key a split promoted. Both write paths
 *     refuse a key over the message cap, so a splice costs at most e with
 *     the key priced at the longer of that cap and the longest pivot the
 *     debt read (a tree forged below the API with longer leaf keys is
 *     outside the bound). Pivots longer than the cap leave f < 2, where a
 *     product may hold a single child: one split per level per leaf split
 *     up to the depth cap, and G counted against every split.
 *   - Spill: each insert's value is written once, in whole blocks.
 */
typedef struct {
    uint64_t total;     /* every node the commit writes */
    uint64_t s_leaf;    /* leaf splits: the leaves it adds */
    uint64_t s_int;     /* internal splits */
    uint64_t grows;     /* new root levels */
} eng_bound_parts;

static void eng_commit_bound_parts(const stm_btree_engine_debt *d,
                                   const stm_btree_engine_claim *c,
                                   eng_bound_parts *out)
{
    static const stm_btree_engine_claim none;
    if (!c) c = &none;
    memset(out, 0, sizeof *out);
    uint64_t n_put = sat_add(d->n_put, c->puts);
    uint64_t n_del = sat_add(d->n_del, c->dels);
    uint64_t sp    = sat_add(d->spill, c->spill);
    uint64_t n     = sat_add(n_put, n_del);
    if (n == 0 && d->msgs == 0) {
        out->total = d->fresh ? 1u : 0u;
        return;
    }

    uint64_t c_msgs  = sat_add(c->puts, c->dels);
    uint64_t c_reach = (c->reach != 0 && c->reach < c_msgs) ? c->reach
                                                            : c_msgs;
    uint64_t reach     = sat_add(sat_add(d->msgs, sat_add(d->n_put, d->n_del)),
                                 c_reach);
    uint64_t leaf_recv = d->leaves < reach ? d->leaves : reach;
    uint64_t by_count  = sat_add(d->msg_puts, n_put);
    uint64_t bytes     = sat_add(sat_add(d->msg_put_bytes, d->n_put_bytes),
                                 c->put_bytes);
    uint64_t by_bytes  = sat_add(leaf_recv,
                                 bytes / ENG_LEAF_RESPLIT_BYTES +
                                 (bytes % ENG_LEAF_RESPLIT_BYTES != 0));
    uint64_t s_leaf    = by_count < by_bytes ? by_count : by_bytes;
    if (c->tail_bytes != 0 && c->tail_bytes <= ENG_MAX_ITEM_BYTES && n_del == 0) {
        const uint64_t held = sat_add(d->fresh ? 0u : ENG_PAYLOAD_CAP,
                                      sat_mul(by_count, c->tail_bytes));
        const uint64_t by_tail = held / (ENG_LEAF_TAIL_FILL - c->tail_bytes + 1u);
        if (leaf_recv > 1u) leaf_recv = 1u;
        if (by_tail < s_leaf) s_leaf = by_tail;
    }

    /* A fresh tree's first root is a leaf: height 1 before its splits. */
    bool     known = d->height != 0 || d->fresh;
    uint64_t h     = d->height != 0 ? d->height : 1u;

    uint64_t key  = d->max_key > STM_BTNODE_MSG_KEY_MAX ? d->max_key
                                                        : STM_BTNODE_MSG_KEY_MAX;
    uint64_t e    = 4u + key + STM_BTNODE_CHILD_BPTR_SIZE;
    uint64_t prod = ENG_PAYLOAD_CAP / 2u + e;
    uint64_t f    = ENG_INTERNAL_PC_CAP > prod
                        ? (ENG_INTERNAL_PC_CAP - prod) / e : 0u;
    uint64_t s_int, grows;
    if (f >= 2u) {
        grows = floor_log2(sat_add(1u, s_leaf));
        uint64_t levels = ENG_MAX_DEPTH - 1u;
        if (known) {
            uint64_t top = sat_add(h, grows);
            levels = top > 2u ? top - 2u : 0u;
        }
        s_int = sat_mul(s_leaf, levels);
        uint64_t num = sat_add(sat_mul(d->internal, f), s_leaf);
        uint64_t by_fill = num == UINT64_MAX ? UINT64_MAX
                                             : (num + f - 2u) / (f - 1u);
        if (by_fill < s_int) s_int = by_fill;
    } else {
        s_int = sat_mul(s_leaf, ENG_MAX_DEPTH - 1u);
        grows = floor_log2(sat_add(1u, sat_add(s_leaf, s_int)));
    }

    uint64_t inner = d->internal;
    if (known) {
        uint64_t paths = h >= 2u ? sat_add(1u, sat_mul(leaf_recv, h - 2u))
                                 : 0u;
        if (paths < inner) inner = paths;
    }

    uint64_t b = sat_add(inner, leaf_recv);
    b = sat_add(b, s_leaf);
    b = sat_add(b, s_int);
    b = sat_add(b, grows);
    b = sat_add(b, sp);
    out->total  = sat_add(b, d->fresh ? 1u : 0u);
    out->s_leaf = s_leaf;
    out->s_int  = s_int;
    out->grows  = grows;
}

uint64_t stm_btree_engine_commit_bound(const stm_btree_engine_debt *d,
                                        const stm_btree_engine_claim *c)
{
    eng_bound_parts p;
    eng_commit_bound_parts(d, c, &p);
    return p.total;
}

void stm_btree_engine_debt_after(const stm_btree_engine_debt *d,
                                 const stm_btree_engine_claim *c,
                                 stm_btree_engine_debt *out)
{
    eng_bound_parts p;
    eng_commit_bound_parts(d, c, &p);
    *out = *d;
    /* The commit drains every buffer. The tree gains at most what splits
     * and new roots add: leaves by the leaf splits, internal nodes by the
     * internal splits and grown levels, levels by the grown roots (a fresh
     * tree's first root is a leaf, one of the splits' products or the one
     * the bound adds for it). Merges only take nodes and levels away, so
     * these stay upper bounds. */
    out->msgs          = 0;
    out->msg_puts      = 0;
    out->msg_put_bytes = 0;
    out->internal      = sat_add(d->internal, sat_add(p.s_int, p.grows));
    out->leaves        = sat_add(sat_add(d->leaves, p.s_leaf),
                                 d->fresh ? 1u : 0u);
    if (d->height != 0 || d->fresh)
        out->height    = sat_add(d->height != 0 ? d->height : 1u, p.grows);
    out->n_put         = 0;
    out->n_put_bytes   = 0;
    out->n_del         = 0;
    out->spill         = 0;
    out->fresh         = false;
}

typedef struct {
    uint64_t internal, leaves, msgs, puts, put_bytes, max_key, height;
} acct_walk_t;

/* `mem`: the node as it stands in a clean tree; NULL where it has to be read. */
static stm_status acct_walk(stm_btree_engine *eng, const eng_node *mem,
                            uint64_t paddr, uint64_t gen,
                            const uint8_t csum[STM_BTNODE_CSUM_SIZE],
                            uint32_t depth, acct_walk_t *w)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    eng_node *own = NULL;
    stm_status s = mem ? STM_OK : node_read(eng, paddr, gen, csum, &own);
    const eng_node *n = mem ? mem : own;
    if (s != STM_OK && is_left_out(eng, paddr)) {
        /* In the root's place there is at most the leaf a cut puts there. */
        if (depth == 0) w->leaves = w->height = 1u;
        return STM_OK;
    }
    if (s != STM_OK) return s;
    if (n->is_leaf) {
        w->leaves++;
        if (depth + 1u > w->height) w->height = depth + 1u;
        if (own) eng_node_free(own);
        return STM_OK;
    }
    w->internal++;
    w->msgs += n->buf_count;
    w->puts += eng_msgs_count_puts(n->buf_msgs, n->buf_count);
    w->put_bytes += eng_msgs_put_bytes(n->buf_msgs, n->buf_count);
    for (uint32_t i = 0; i < n->n_pivots; i++)
        if (n->pivots[i].key_len > w->max_key) w->max_key = n->pivots[i].key_len;
    for (uint32_t i = 0; i <= n->n_pivots && s == STM_OK; i++) {
        const eng_child *c = &n->children[i];
        if (c->is_leaf) {
            w->leaves++;
            if (depth + 2u > w->height) w->height = depth + 2u;
            continue;
        }
        s = acct_walk(eng, mem ? c->mem : NULL, c->paddr, c->gen, c->csum,
                      depth + 1u, w);
    }
    if (own) eng_node_free(own);
    return s;
}

/* Whether the tree in memory is the durable one, as far as it is there. */
static bool engine_clean_locked(const stm_btree_engine *eng)
{
    return !eng->pending.active && !(eng->root && eng->root->dirty);
}

/* Caller holds commit_mu: the durable triple and the shape move only
 * under it. And serial_mu for an engine that goes past what does not read. */
static stm_status engine_debt_get_locked(stm_btree_engine *eng,
                                         stm_btree_engine_debt *out)
{
    if (!atomic_load_explicit(&eng->acct_seeded, memory_order_acquire)) {
        acct_walk_t w = { 0 };
        if (eng->has_durable_root) {
            /* Going past what does not read, what stands in memory is counted
             * from there: it is sound, whatever the medium says of it now, an op
             * comes to it, and what a commit just wrote is not read back. */
            const eng_node *mem =
                eng->past && engine_clean_locked(eng) ? eng->root : NULL;
            stm_status s = acct_walk(eng, mem, eng->root_paddr, eng->root_gen,
                                     eng->root_csum, 0, &w);
            if (s != STM_OK) return s;
        }
        atomic_store_explicit(&eng->acct_internal, w.internal, memory_order_relaxed);
        atomic_store_explicit(&eng->acct_leaves, w.leaves, memory_order_relaxed);
        atomic_store_explicit(&eng->acct_msgs, w.msgs, memory_order_relaxed);
        atomic_store_explicit(&eng->acct_puts, w.puts, memory_order_relaxed);
        atomic_store_explicit(&eng->acct_put_bytes, w.put_bytes,
                              memory_order_relaxed);
        atomic_store_explicit(&eng->acct_max_key, w.max_key, memory_order_relaxed);
        atomic_store_explicit(&eng->acct_height, w.height, memory_order_relaxed);
        atomic_store_explicit(&eng->acct_seeded, true, memory_order_release);
    }
    /* mint - base: a base is a tot_* value a commit read, and every
     * delta tot_* counts was minted first. */
    uint64_t bb = atomic_load_explicit(&eng->acct_base_put_bytes,
                                       memory_order_acquire);
    uint64_t bp = atomic_load_explicit(&eng->acct_base_put, memory_order_acquire);
    uint64_t bd = atomic_load_explicit(&eng->acct_base_del, memory_order_acquire);
    uint64_t bs = atomic_load_explicit(&eng->acct_base_spill, memory_order_acquire);
    uint64_t tp = atomic_load_explicit(&eng->acct_mint_put, memory_order_acquire);
    uint64_t td = atomic_load_explicit(&eng->acct_mint_del, memory_order_acquire);
    uint64_t ts = atomic_load_explicit(&eng->acct_mint_spill, memory_order_acquire);
    uint64_t tb = atomic_load_explicit(&eng->acct_mint_put_bytes,
                                       memory_order_acquire);
    out->internal = atomic_load_explicit(&eng->acct_internal, memory_order_relaxed);
    out->leaves   = atomic_load_explicit(&eng->acct_leaves, memory_order_relaxed);
    out->msgs     = atomic_load_explicit(&eng->acct_msgs, memory_order_relaxed);
    out->msg_puts = atomic_load_explicit(&eng->acct_puts, memory_order_relaxed);
    out->msg_put_bytes = atomic_load_explicit(&eng->acct_put_bytes,
                                              memory_order_relaxed);
    out->max_key  = atomic_load_explicit(&eng->acct_max_key, memory_order_relaxed);
    out->height   = atomic_load_explicit(&eng->acct_height, memory_order_relaxed);
    out->n_put    = tp - bp;
    out->n_del    = td - bd;
    out->spill    = ts - bs;
    out->n_put_bytes = tb - bb;
    out->fresh    = !eng->has_durable_root;
    return STM_OK;
}

stm_status stm_btree_engine_debt_get(stm_btree_engine *eng,
                                      stm_btree_engine_debt *out)
{
    if (!eng || !out) return STM_EINVAL;
    const bool past = eng->past;
    if (past) pthread_mutex_lock(&eng->serial_mu);
    pthread_mutex_lock(&eng->commit_mu);
    stm_status s = engine_debt_get_locked(eng, out);
    pthread_mutex_unlock(&eng->commit_mu);
    if (past) pthread_mutex_unlock(&eng->serial_mu);
    return s;
}

/* A commit is through. What was left out up to here may be cut from now on: one that
 * the device took, by the owner's care (stm_btree_engine_cut_left_out). And a cut took
 * nodes nobody counts, or found one that reads and was not counted: the next asking walks
 * the new tree. */
static void acct_left_out(stm_btree_engine *eng)
{
    if (!eng->unproven) eng->left_ripe = eng->left_out.n;
    eng->unproven = false;
    if (eng->was_cut)
        atomic_store_explicit(&eng->acct_seeded, false, memory_order_release);
    eng->was_cut = false;
}

/* A finalized commit's shape change, and the totals it consumed. Before
 * the first seed the walk will read the new durable tree itself. */
static void acct_adopt(stm_btree_engine *eng, const eng_pending *acct)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    atomic_fetch_add_explicit(&eng->test_commit_reserves, acct->fresh.n,
                              memory_order_relaxed);
#endif
    acct_left_out(eng);
    if (atomic_load_explicit(&eng->acct_seeded, memory_order_acquire)) {
        atomic_store_explicit(&eng->acct_internal,
            (uint64_t)((int64_t)atomic_load_explicit(&eng->acct_internal,
                memory_order_relaxed) + acct->acct_d_internal), memory_order_relaxed);
        atomic_store_explicit(&eng->acct_leaves,
            (uint64_t)((int64_t)atomic_load_explicit(&eng->acct_leaves,
                memory_order_relaxed) + acct->acct_d_leaves), memory_order_relaxed);
        atomic_store_explicit(&eng->acct_msgs,
            (uint64_t)((int64_t)atomic_load_explicit(&eng->acct_msgs,
                memory_order_relaxed) + acct->acct_d_msgs), memory_order_relaxed);
        atomic_store_explicit(&eng->acct_puts,
            (uint64_t)((int64_t)atomic_load_explicit(&eng->acct_puts,
                memory_order_relaxed) + acct->acct_d_puts), memory_order_relaxed);
        atomic_store_explicit(&eng->acct_put_bytes,
            (uint64_t)((int64_t)atomic_load_explicit(&eng->acct_put_bytes,
                memory_order_relaxed) + acct->acct_d_put_bytes),
            memory_order_relaxed);
        /* All leaves sit at one level, which a commit that rewrites one
         * names. A draining commit that writes anything rewrites a leaf
         * (a flush dirties every leaf it applies to); one held back by
         * the test hook may not, and did not grow the tree (a grow
         * starts at a leaf split, whose products it writes), so the old
         * height still bounds it. */
        if (acct->acct_height != 0)
            atomic_store_explicit(&eng->acct_height, acct->acct_height,
                                  memory_order_relaxed);
        /* Only raised: a pivot the commit dropped may stay counted, which
         * keeps the bound an upper one. */
        if (acct->acct_max_key >
            atomic_load_explicit(&eng->acct_max_key, memory_order_relaxed))
            atomic_store_explicit(&eng->acct_max_key, acct->acct_max_key,
                                  memory_order_relaxed);
    }
    atomic_store_explicit(&eng->acct_base_put, acct->acct_snap_put, memory_order_release);
    atomic_store_explicit(&eng->acct_base_del, acct->acct_snap_del, memory_order_release);
    atomic_store_explicit(&eng->acct_base_spill, acct->acct_snap_spill, memory_order_release);
    atomic_store_explicit(&eng->acct_base_put_bytes, acct->acct_snap_put_bytes,
                          memory_order_release);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (!partial_flush_for_test &&
        atomic_load_explicit(&eng->acct_seeded, memory_order_acquire) &&
        (atomic_load_explicit(&eng->acct_msgs, memory_order_relaxed) ||
         atomic_load_explicit(&eng->acct_puts, memory_order_relaxed) ||
         atomic_load_explicit(&eng->acct_put_bytes, memory_order_relaxed))) {
        fprintf(stderr, "engine commit adopted buffered messages\n");
        abort();
    }
#endif
}

/* Caller holds commit_mu, or is the engine's last user. */
static void walk_drop(stm_btree_engine *eng)
{
    if (!eng->walk) return;
    for (uint32_t i = 0; i < ENG_WALK_SLOTS; i++)
        eng_node_free(eng->walk[i].node);
    free(eng->walk);
    eng->walk = NULL;
}

/* The durable node named (paddr, gen, csum), pinned in its slot: from the
 * table, or read and put in place of the unpinned one used longest ago.
 * Caller holds commit_mu and unpins it. */
static stm_status walk_get(stm_btree_engine *eng, uint64_t paddr,
                           uint64_t gen,
                           const uint8_t csum[STM_BTNODE_CSUM_SIZE],
                           eng_walk_slot **out)
{
    if (!eng->walk) {
        eng->walk = calloc(ENG_WALK_SLOTS, sizeof *eng->walk);
        if (!eng->walk) return STM_ENOMEM;
    }
    eng_walk_slot *old = NULL;
    for (uint32_t i = 0; i < ENG_WALK_SLOTS; i++) {
        eng_walk_slot *w = &eng->walk[i];
        if (w->node && w->paddr == paddr && w->gen == gen &&
            memcmp(w->csum, csum, STM_BTNODE_CSUM_SIZE) == 0) {
            w->used = ++eng->walk_tick;
            w->pins++;
            *out = w;
            return STM_OK;
        }
        if (w->pins == 0 && (!old || w->used < old->used)) old = w;
    }
    if (!old) return STM_ECORRUPT;      /* a path longer than any tree's */
    eng_node *n = NULL;
    stm_status s = eng_node_read(eng, paddr, gen, csum, &n);
    if (s != STM_OK) return s;
    if (n->is_leaf) {
        /* A walk asks a root leaf only what it is; its entries, with the
         * large values read beside them, are not kept. */
        eng_node_free(n);
        n = eng_node_new_leaf();
        if (!n) return STM_ENOMEM;
    }
    eng_node_free(old->node);
    *old = (eng_walk_slot){ .paddr = paddr, .gen = gen, .node = n,
                            .used = ++eng->walk_tick, .pins = 1u };
    memcpy(old->csum, csum, STM_BTNODE_CSUM_SIZE);
    *out = old;
    return STM_OK;
}

/* Leaves of the tree under (paddr, gen, csum) whose key interval meets
 * [lo, hi], counted up to `limit`; no leaf is read but a root one. */
static stm_status range_walk(stm_btree_engine *eng, uint64_t paddr,
                             uint64_t gen,
                             const uint8_t csum[STM_BTNODE_CSUM_SIZE],
                             uint32_t depth, const void *lo, size_t lo_len,
                             const void *hi, size_t hi_len, uint64_t limit,
                             uint64_t *count)
{
    if (depth > ENG_MAX_DEPTH) return STM_ECORRUPT;
    eng_walk_slot *w = NULL;
    stm_status s = walk_get(eng, paddr, gen, csum, &w);
    if (s != STM_OK) return s;
    const eng_node *n = w->node;
    if (n->is_leaf) {
        (*count)++;
        w->pins--;
        return STM_OK;
    }
    uint32_t c_lo = eng_pivot_child_for(n, lo, lo_len);
    uint32_t c_hi = eng_pivot_child_for(n, hi, hi_len);
    for (uint32_t i = c_lo; i <= c_hi && s == STM_OK && *count < limit; i++) {
        const eng_child *c = &n->children[i];
        if (c->is_leaf) { (*count)++; continue; }
        s = range_walk(eng, c->paddr, c->gen, c->csum, depth + 1u, lo, lo_len,
                       hi, hi_len, limit, count);
    }
    w->pins--;
    return s;
}

stm_status stm_btree_engine_leaves_in_range(stm_btree_engine *eng,
                                             const void *lo, size_t lo_len,
                                             const void *hi, size_t hi_len,
                                             uint64_t limit, uint64_t *out)
{
    if (!eng || !out || (!lo && lo_len) || (!hi && hi_len)) return STM_EINVAL;
    if (limit == 0) { *out = 0; return STM_OK; }
    uint64_t count = 0;
    stm_status s = STM_OK;
    pthread_mutex_lock(&eng->commit_mu);
    if (eng->has_durable_root)
        s = range_walk(eng, eng->root_paddr, eng->root_gen, eng->root_csum, 0,
                       lo, lo_len, hi, hi_len, limit, &count);
    else
        count = 1;              /* the root leaf the commit writes new */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    for (uint32_t i = 0; eng->walk && i < ENG_WALK_SLOTS; i++) {
        if (eng->walk[i].pins != 0u) {
            fprintf(stderr, "engine range walk left a node pinned\n");
            abort();
        }
    }
#endif
    pthread_mutex_unlock(&eng->commit_mu);
    if (s != STM_OK) return s;
    *out = count;               /* the walk stops at the limit */
    return STM_OK;
}
