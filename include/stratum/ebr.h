/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Epoch-Based Reclamation (EBR) — safe lock-free memory reclamation for
 * the Bw-tree delta chains and tree-version handoff.
 *
 * See ARCHITECTURE section 3.6. Modeled in specs/concurrency.tla with the
 * invariants proved at small scope.
 *
 * Usage model:
 *
 *     stm_ebr_thread *me = stm_ebr_register();   // once per thread
 *     ...
 *     stm_ebr_enter(me);                         // before reading shared state
 *     ... walk tree / lookup / whatever ...
 *     stm_ebr_exit(me);                          // after
 *     ...
 *     // Writer replacing `old` with `new_`:
 *     atomic_store(&shared_ptr, new_);
 *     stm_ebr_retire(old, free_fn);              // schedules free
 *     ...
 *     stm_ebr_thread_free(me);                   // at thread shutdown
 *
 * A registration takes over the record of a thread that has gone, else
 * allocates one, and should happen once per real thread. Entering the
 * epoch is a single
 * atomic store; exiting likewise. Both are wait-free.
 *
 * Retire is lock-free (CAS prepend to a Treiber stack). Try-advance is
 * non-blocking — it walks the thread list, reads each local epoch, and
 * either advances + reclaims or bails out if any thread is lagging, or if
 * another is at it: one thread at a time advances and frees. No thread ever
 * waits on another for correctness; the worst case is reclamation pressure
 * building up. Only stm_ebr_settle waits, for a caller that has promised
 * that something is gone.
 */
#ifndef STRATUM_V2_EBR_H
#define STRATUM_V2_EBR_H

#include <stratum/types.h>

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque per-thread handle. Allocated by stm_ebr_register; a thread must
 * always pass the same handle to enter/exit during its lifetime. */
typedef struct stm_ebr_thread stm_ebr_thread;

/* Destructor signature for retired objects. */
typedef void (*stm_ebr_destructor)(void *ptr);

/* ------------------------------------------------------------------------- */
/* Per-thread registration.                                                   */
/* ------------------------------------------------------------------------- */

/*
 * Register the calling thread with the EBR system. Returns NULL on OOM.
 * The returned handle is tied to the global EBR state; calls from other
 * threads using this same handle are undefined.
 */
stm_ebr_thread *stm_ebr_register(void);

/*
 * Release a thread registration. The thread must not be inside an
 * enter/exit pair when this is called. The handle may be another thread's
 * as soon as this returns: a use of it after, a second free included, is
 * a use of that thread's.
 */
void stm_ebr_thread_free(stm_ebr_thread *t);

/*
 * Return the calling thread's cached EBR handle, lazily registering on
 * first use (via an internal pthread_key). Returns NULL only on OOM at
 * first registration. The handle is released by the key's destructor at
 * thread exit. This is the shared thread-current used by every engine
 * access site (the fs read ops and the subsystem funnels), so one real
 * thread maps to exactly one handle. Idempotent; wait-free after the
 * first call. The caller still stm_ebr_enter/_exits around the handle.
 */
stm_ebr_thread *stm_ebr_thread_current(void);

/* ------------------------------------------------------------------------- */
/* Epoch participation.                                                       */
/* ------------------------------------------------------------------------- */

/*
 * Enter the current epoch. Pairs with stm_ebr_exit. Nested enter calls on
 * the same thread are NOT supported (no recursive re-entry) — callers with
 * nested logical operations should enter once at the outermost.
 *
 * ORDERING GUARANTEE (RC-1 audit F1): on return, the pin is globally
 * visible BEFORE any of the caller's subsequent shared loads can observe
 * a retirable object — enter carries a trailing seq_cst fence, so callers
 * may read the protected structure with any ordering (acquire included);
 * the pin-before-observe StoreLoad edge is provided here, not by the
 * caller's load instructions.
 */
void stm_ebr_enter(stm_ebr_thread *t);

/*
 * Exit the epoch pinned by this thread.
 */
void stm_ebr_exit(stm_ebr_thread *t);

/*
 * Heartbeat: exit + immediately re-enter. Useful for long-running ops that
 * want to bound how long they hold an old epoch (scrub, send/recv).
 */
void stm_ebr_heartbeat(stm_ebr_thread *t);

/*
 * The calling thread's own pin, by number: 0 while `t` (a live handle)
 * holds none, and a number not used before at every stm_ebr_enter (a
 * heartbeat makes a new pin). An object reached under one pin may be used
 * only while that same pin lasts; comparing two readings tells whether it
 * did.
 */
uint64_t stm_ebr_pin_gen(const stm_ebr_thread *t);

/* The epoch the calling thread's pin holds (the one stm_ebr_enter read),
 * 0 while `t` (a live handle) holds none. */
uint64_t stm_ebr_pin_epoch(const stm_ebr_thread *t);

/* ------------------------------------------------------------------------- */
/* Retirement + reclamation.                                                  */
/* ------------------------------------------------------------------------- */

/*
 * Schedule `ptr` for destruction once every observer has moved past the
 * current epoch. The destructor is called exactly once, from a thread
 * inside stm_ebr_try_advance. Must be safe to call from any thread.
 *
 * DESTRUCTOR LOCK CONTRACT (RC-1 audit F2): stm_ebr_try_advance is driven
 * from paths that may hold subsystem locks (the dcache drives it from
 * extent paths that hold s->lock at RC-1), and it runs the destructors of
 * ALL epoch-safe retires globally on the calling thread. A destructor
 * must therefore be LOCK-FREE with respect to any lock a retiring or
 * advancing path may hold — in practice: memzero/free only; never acquire
 * s->lock, fs->global, or anything ordered above them.
 *
 * Returns STM_OK on success, STM_ENOMEM on retire-record allocation
 * failure (rare; the record is ~32 bytes).
 */
STM_MUST_USE
stm_status stm_ebr_retire(void *ptr, stm_ebr_destructor destructor);

/*
 * Attempt to advance the global epoch and reclaim objects from two epochs
 * ago. Returns the number of objects reclaimed (0 if advance was blocked
 * by a lagging reader or by another thread that is in here, or no retires
 * were due).
 *
 * This is non-blocking — it never waits on a lagging thread.
 *
 * Callers should invoke this periodically. Phase 2 drives it from the
 * tree layer's consolidation path; future phases may add a background
 * thread.
 */
int stm_ebr_try_advance(void);

/*
 * Free all that had been retired when stm_ebr_current_epoch() said `epoch`:
 * advance, and nap while a pinned reader holds that up, for `wait_ns` at the
 * longest (0: look once). True once it is freed, each destructor returned,
 * whichever thread ran it. False: a reader is pinned still, or another thread
 * is in the destructors, and some of it waits for later advances, which nobody
 * owes; the caller that must have it gone calls again, with the same epoch. No lock keeps readers from holding
 * it up but one that each of them takes before it pins.
 *
 * The caller holds no pin of its own, which would never let it finish, and
 * no lock that a pinned reader may want. The destructors' lock contract
 * above holds here too.
 */
STM_MUST_USE
bool stm_ebr_settle(uint64_t epoch, uint64_t wait_ns);

/*
 * Bounded terminal reclaim for a quiescent teardown (index close / unmount).
 * Drives try_advance a bounded number of rounds; ALWAYS safe (never
 * force-frees past a live reader, unlike stm_ebr_shutdown). Reclaims the
 * objects retired at a final close that would otherwise sit in the global
 * buckets until process exit. The rounds do not nap: beside a thread that is
 * advancing itself they may all be over with nothing freed. Does NOT free
 * thread registrations.
 */
void stm_ebr_drain(void);

/* ------------------------------------------------------------------------- */
/* Observability.                                                             */
/* ------------------------------------------------------------------------- */

uint64_t stm_ebr_current_epoch(void);

/*
 * Whether every reader that could have seen an object retired at
 * `retire_epoch` (a stm_ebr_current_epoch() read when it became
 * unreachable) has exited: the rule stm_ebr_try_advance applies before it
 * runs a destructor. For a resource EBR does not free itself, such as a
 * bootstrap node's paddr, which a pinned descent may still be about to
 * read from disk.
 */
bool stm_ebr_epoch_reclaimable(uint64_t retire_epoch);

/* Retired and not freed yet: never less than that, and exact while nobody
 * retires or advances. An advance takes what it frees off the count when it
 * has freed all of it. */
uint64_t stm_ebr_pending_retires(void);

/* Thread records allocated: about the most threads ever registered at
 * once, since each register takes over a record left behind. */
uint32_t stm_ebr_thread_count(void);

/* ------------------------------------------------------------------------- */
/* Global lifecycle.                                                          */
/* ------------------------------------------------------------------------- */

/*
 * Initialize the process-global EBR state. Idempotent; safe to call
 * multiple times. Must be called before any other stm_ebr_* function.
 */
STM_MUST_USE
stm_status stm_ebr_init(void);

/*
 * Teardown. Forces reclamation of all pending retires regardless of
 * active readers (only safe at shutdown). Frees every thread struct
 * on the registry, alive or dead -- there is no liveness check (R175
 * round-2 F1: an earlier "panics if still registered" claim was
 * never true of the code).
 *
 * Interaction with stm_ebr_thread_current (R175 F6): shutdown frees
 * every registered thread struct, but a surviving thread's pthread-TLS
 * cache still points at its (now freed) handle — a later
 * thread_current / enter on that thread is a UAF. Call shutdown only
 * when no thread will touch EBR again (process teardown). No
 * production caller exists today; a re-init-capable lifecycle needs a
 * generation check in thread_current first.
 */
void stm_ebr_shutdown(void);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_EBR_H */
