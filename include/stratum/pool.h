/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Pool layer (Phase 5 chunk P5-1).
 *
 *   see docs/ARCHITECTURE.md §4.3   — pool composition + device roster.
 *   see docs/ARCHITECTURE.md §5.13  — compact roster in uberblock.
 *   see specs/quorum.tla         -- multi-device commit model (P5-0).
 *
 * `stm_pool` is the top-level handle for a Stratum pool. It aggregates
 * up to STM_POOL_DEVICES_MAX block devices plus pool-wide identity
 * (UUID, roster hash, redundancy profile — though redundancy beyond
 * STM_RED_NONE only lands at P5-3).
 *
 * Phase 5 chunk P5-1 (this file) is the degenerate-N=1 foundation:
 * every existing single-device code path still works by wrapping one
 * `stm_bdev` in a pool with a 1-entry roster. Multi-device commit
 * semantics (quorum write + mount) land in P5-2. Device lifecycle
 * (add/remove/replace) lands in P5-4.
 *
 * Roster format (2048 bytes of ub_roster, up to 64 × 32-byte slots):
 *
 *   slot[i][ 0..15]  uuid                (le64 pair)
 *   slot[i][16..23]  size_bytes          (le64)
 *   slot[i][   24]   role                (stm_device_role)
 *   slot[i][   25]   class               (stm_device_class)
 *   slot[i][   26]   state               (stm_device_state)
 *   slot[i][27..31]  reserved (zero)
 *
 * Slot index == device_id. Populated slots pack at [0..device_count);
 * the rest is zero. `ub_roster_hash` (le64) is the first 8 bytes of
 * BLAKE3-256 over the full 2048-byte encoded roster, interpreted as
 * little-endian. This is a roster-state witness (per ARCH §4.3.2 it
 * advances on add/remove), NOT a tamper check — ub_csum already
 * covers the full UB cryptographically.
 *
 * Note on hash semantics: state transitions (ONLINE → DEGRADED, etc.)
 * change the encoded roster bytes and therefore the hash. ARCH §4.3.2
 * is most naturally read as "hash advances on add/remove"; for P5-1
 * MVP we fold state into the hash (simpler, no divergent encodings).
 * If multi-device reconciliation in P5-2+ wants an identity-only
 * hash, we'll split it then.
 */
#ifndef STRATUM_V2_POOL_H
#define STRATUM_V2_POOL_H

#include <stratum/types.h>
#include <stratum/super.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;
typedef struct stm_bdev stm_bdev;

/* Hard cap on devices in one pool. ARCH §5.13: 64-slot roster in the
 * uberblock; beyond that we'd need a spill-to-separate-object design.
 * The roster encoding below uses 32 bytes per slot × 64 slots = 2048
 * bytes, matching ub_roster[2048]. */
#define STM_POOL_DEVICES_MAX            64u

/* Per-slot size in ub_roster[2048]. */
#define STM_POOL_ROSTER_SLOT_SIZE       32u

/* Full encoded roster size (matches ub_roster[...]). */
#define STM_POOL_ROSTER_BYTES  (STM_POOL_DEVICES_MAX * STM_POOL_ROSTER_SLOT_SIZE)
_Static_assert(STM_POOL_ROSTER_BYTES == 2048u,
               "pool roster layout must match ub_roster[2048]");

/* ========================================================================= */
/* Per-device record (as held in RAM + as persisted in the roster).           */
/* ========================================================================= */

typedef struct {
    uint64_t         uuid[2];        /* stable device identity (ARCH §4.3.1) */
    uint64_t         size_bytes;     /* pool-join-time size                   */
    stm_device_role  role;
    stm_device_class class_;         /* `class` is a C++ keyword; trailing _  */
    stm_device_state state;
    stm_bdev        *bdev;           /* borrowed; caller owns the lifetime    */
} stm_pool_device;

/* ========================================================================= */
/* Opaque handle.                                                             */
/* ========================================================================= */

typedef struct stm_pool stm_pool;

/* ========================================================================= */
/* Open options.                                                              */
/* ========================================================================= */

typedef struct {
    uint64_t        pool_uuid[2];

    /* 1..STM_POOL_DEVICES_MAX entries. Slot index in the array ==
     * device_id that will land in the uberblock's paddr top-16-bits. */
    size_t          device_count;
    stm_pool_device devices[STM_POOL_DEVICES_MAX];

    /* R16 F5 P2: when true, the pool handle refuses structural
     * mutation APIs (add_device, future remove/replace) with
     * STM_EROFS. Mirrors `stm_sync.read_only` — fs_mount plumbs
     * its RO opt through to both. Pools mounted read/write leave
     * this false. */
    bool            read_only;

    /* The devices of the pool that are no slot of this roster, as
     * stm_sync_scan_roster found them: the one a remove leaves, one of an
     * add that was not acknowledged. The open only reads them, to judge by
     * all the scan judged by; without them it can refuse what the scan
     * answered. Borrowed, as devices[].bdev, until the pool is closed: one a
     * session adds and removes again is still read by the next open. */
    size_t          beside_count;
    stm_bdev       *beside[STM_POOL_DEVICES_MAX];
} stm_pool_open_opts;

/*
 * Construct a pool handle from `opts`. Validates:
 *   - device_count in [1, STM_POOL_DEVICES_MAX];
 *   - every LIVE device slot (state != REMOVED) has non-NULL bdev,
 *     but a FAULTED one may have none (its device is gone; the open
 *     counts it an unknown vote, and opens only read-only, every device
 *     there opened read-only: STM_EROFS otherwise);
 *   - REMOVED slots (P5-4b-i) have NULL bdev and keep their UUID
 *     for burned-UUID tracking;
 *   - every device's uuid is non-zero (all-zero is the reserved
 *     "unset" marker) and unique within the roster (live OR removed
 *     — burned UUIDs are still duplicates);
 *   - role / class / state are in range.
 *
 * On success, stm_pool_roster_hash(p) is finalized. The caller keeps
 * ownership of each stm_bdev; stm_pool_close does NOT close them.
 */
STM_MUST_USE
stm_status stm_pool_open(const stm_pool_open_opts *opts, stm_pool **out);

/*
 * Release the pool handle. Does NOT close the underlying stm_bdevs —
 * they are borrowed, caller owns their lifecycle.
 *
 * Lifetime contract (R13 P2-1): every stm_sync / stm_alloc handle
 * that borrowed this pool (via stm_sync_create / stm_sync_open)
 * MUST be closed BEFORE stm_pool_close. Those handles cache a
 * borrowed stm_pool * and dereference it on every commit; closing
 * the pool first produces a use-after-free on the next commit.
 * stm_fs_unmount respects this order (sync → alloc → pool → bdev);
 * direct callers should mirror it.
 */
void stm_pool_close(stm_pool *p);

/* ========================================================================= */
/* Accessors.                                                                 */
/* ========================================================================= */

/* Total roster size — INCLUDES REMOVED slots per P5-4b-i. Use this
 * when iterating by device_id [0, count) so REMOVED slots are
 * encountered (caller filters on state). For "how many devices can
 * accept I/O" use stm_pool_live_device_count. */
size_t                   stm_pool_device_count(const stm_pool *p);

/* Count of non-REMOVED devices in the roster (P5-4b-i). This is
 * the right denominator for quorum arithmetic: ⌊live/2⌋+1 quorum.
 * Equals stm_pool_device_count pre-any-remove; strictly less after
 * the first remove. */
size_t                   stm_pool_live_device_count(const stm_pool *p);

stm_bdev *               stm_pool_device_bdev(stm_pool *p, uint16_t device_id);
/* stm_pool_open_opts.beside: how many, and the i-th (NULL past the last). */
size_t                   stm_pool_beside_count(const stm_pool *p);
stm_bdev *               stm_pool_beside(const stm_pool *p, size_t i);
const stm_pool_device *  stm_pool_device_info(const stm_pool *p, uint16_t device_id);

/* Pool UUID (2× uint64, little-endian on disk). Pointer is valid for
 * the lifetime of `p`. */
const uint64_t *stm_pool_uuid(const stm_pool *p);

/* Whether the pool was opened read-only (stm_pool_open_opts.read_only): it is never written. */
bool stm_pool_is_read_only(const stm_pool *p);

/* Current roster hash (le64 truncation of BLAKE3-256 over the encoded
 * 2048-byte roster). Stable across the lifetime of `p` for MVP;
 * device add/remove/fault in P5-4 will mutate it. */
uint64_t stm_pool_roster_hash(const stm_pool *p);

/* ========================================================================= */
/* Roster encoding (on-disk format).                                          */
/* ========================================================================= */

/*
 * Write the pool's roster into the 2048-byte buffer. Populated slots
 * pack at slots [0 .. device_count), remaining bytes zeroed.
 * Deterministic: two pools with identical opts produce byte-identical
 * encodings, so two pool handles can compare roster_hash by equality.
 */
void stm_pool_roster_encode(const stm_pool *p,
                              uint8_t out[STM_POOL_ROSTER_BYTES]);

/*
 * Decode a roster blob into `out_devs` (length = device_count). `bdev`
 * slots in out_devs are left NULL (the decoder has no way to bind to
 * live bdevs — that's the mounter's job). Returns:
 *   - STM_EINVAL if expected_count is 0 or > STM_POOL_DEVICES_MAX;
 *   - STM_ECORRUPT if a populated slot has a zero UUID;
 *   - STM_ECORRUPT if slots >= expected_count carry non-zero bytes
 *     (stale roster slot remnants — indistinguishable from tampering
 *     at this layer; ub_csum would catch actual tampering).
 */
STM_MUST_USE
stm_status stm_pool_roster_decode(const uint8_t in[STM_POOL_ROSTER_BYTES],
                                    uint16_t expected_count,
                                    stm_pool_device out_devs[STM_POOL_DEVICES_MAX]);

/*
 * Standalone hash computation over an already-encoded roster blob.
 * Returns the le64 truncation of BLAKE3-256(in).
 */
uint64_t stm_pool_roster_hash_of_bytes(
    const uint8_t in[STM_POOL_ROSTER_BYTES]);

/* ========================================================================= */
/* Per-pool lock (P5-4b-ii-β — R16 F4 discharge).                            */
/*                                                                             */
/* Internally, `stm_pool` carries an stm_rwlock protecting the roster      */
/* (`devices[]`, `device_count`, `roster_hash`, per-slot `state`/`bdev`).   */
/* Mutating operations (add_device / remove_device / begin_evacuation /    */
/* finish_evacuation) acquire the exclusive side internally.                */
/*                                                                             */
/* Multi-field readers that need snapshot consistency across several pool  */
/* accesses (sync_commit's roster iteration, sync_reserve_mirror's device  */
/* selection loop, sync_evacuation_step's target + survivor lookups) take  */
/* the shared side via these APIs.                                         */
/*                                                                             */
/* Pointer-returning readers (`stm_pool_device_bdev`, `stm_pool_device_info`) */
/* require the caller to hold pool.rdlock while dereferencing the returned */
/* pointer — concurrent `stm_pool_finish_evacuation` (exclusive) writes      */
/* `slot->bdev = NULL` and `slot->state = REMOVED`. A lock-less read that   */
/* races with that write sees tearing.                                      */
/*                                                                             */
/* Scalar-returning readers (`stm_pool_device_count`, `stm_pool_roster_hash`,*/
/* `stm_pool_live_device_count`) are practically safe without external      */
/* locking on aligned 64-bit loads/stores (x86-64, aarch64). Under C11       */
/* they are still formally a data race; call them inside the shared lock   */
/* when composing with other pool reads, OR use them only from a thread    */
/* that is the sole pool-mutation caller. TSan may flag them — R18 P2-3.   */
/*                                                                             */
/* Lock order (global): POOL OUTER, SYNC INNER. Callers holding sync's     */
/* internal mutex MUST NOT acquire pool's lock; pool's lock is always      */
/* acquired first. Ordering reversal → deadlock.                           */
/*                                                                             */
/* Shared holders run together; a writer is exclusive and waits until      */
/* every shared holder releases. The lock is an stm_rwlock: a shared       */
/* request waits while a writer is queued, on every C library, so a thread */
/* holding it shared must not take it again, in either mode, nor wait on a */
/* thread that will take it shared (include/stratum/rwlock.h; hooks builds */
/* abort on a re-take).                                                    */
/*                                                                             */
/* The pool mutators do NOT require the caller to pre-lock; they manage    */
/* the exclusive side internally. Callers composing a shared-read with a   */
/* mutation (e.g., "check device count, then remove") must release the     */
/* shared lock BEFORE the mutator call: a write after a read on one thread */
/* deadlocks.                                                              */
/* ========================================================================= */

void stm_pool_lock_shared(stm_pool *p);
void stm_pool_unlock_shared(stm_pool *p);
void stm_pool_lock_exclusive(stm_pool *p);
void stm_pool_unlock_exclusive(stm_pool *p);

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Whether no thread holds p's lock right now (a trywrlock). */
bool stm_pool_lock_is_free_for_test(stm_pool *p);
#endif

/* ========================================================================= */
/* Device lifecycle (Phase 5 chunk P5-4).                                     */
/*                                                                             */
/* See docs/ARCHITECTURE.md §4.7.1 (add), §4.7.2 (remove), §4.7.3 (replace). */
/* Formal model: specs/device_lifecycle.tla + evac.tla.                    */
/*                                                                             */
/* Serialization (P5-4b-ii-β, R16 F4 discharge): the per-pool rwlock above   */
/* serializes mutators against concurrent sync_commit / reserve_mirror /    */
/* mirror_write / mirror_read / evacuation_step. Callers no longer need     */
/* external synchronization — the lock enforces it internally. sync holds  */
/* the SHARED side across its pool-iterating critical sections; each       */
/* mutator takes the EXCLUSIVE side for the duration of the state           */
/* transition. Lock order: POOL OUTER, SYNC INNER.                         */
/* ========================================================================= */

/*
 * Append `new_device` to the pool's roster (ARCH §4.7.1). The new
 * device joins at index = current device_count, advances
 * roster_hash, and is picked up by the NEXT sync_commit (the commit
 * writes an UB whose ub_roster / ub_device_count / ub_roster_hash
 * reflect the expanded membership).
 *
 * Preconditions:
 *   - `new_device->bdev` non-NULL.
 *   - `new_device->uuid` non-zero AND not already present in the
 *     roster (each device's UUID is unique per ARCH §4.3.1).
 *   - `new_device->role` / `class_` in range.
 *   - Current device_count < STM_POOL_DEVICES_MAX.
 *
 * State coercion (R16 F1): the spec's AddDevice(d) action transitions
 * the device to ONLINE unconditionally. This API IGNORES
 * `new_device->state` and installs STM_DEV_STATE_ONLINE. A caller
 * that wants to FAIL/DEGRADE a device after adding goes through the
 * FailDevice / DegradeDevice APIs (P5-4d).
 *
 * Size verification (R16 F2): `new_device->size_bytes` is IGNORED.
 * The pool reads the size from `stm_bdev_caps_of(new_device->bdev)`
 * directly. This avoids on-disk roster entries with size_bytes
 * disagreeing with the bdev's actual size.
 *
 * The caller retains ownership of new_device->bdev; the pool
 * borrows it for the pool's lifetime (symmetric with stm_pool_open).
 *
 * Writes the new device's identity record (stm_sb_join_device: its
 * labels cleared, then the pool's uuid and its own), at the size the
 * roster records, before any uberblock can name it (specs/roster.tla,
 * BeginAdd); a failed join adds nothing and returns its status (STM_EROFS
 * for a read-only device). Does NOT exercise any other device on the
 * pool (no reads, no writes). The new device is ONLINE but empty: a subsequent
 * mirror_write or rebalance populates its storage. Sync-layer:
 * attach a fresh stm_alloc for this device via stm_sync_attach_alloc
 * before the next commit that targets it for mirror reservations.
 *
 * **Serialization (P5-4b-ii-β)**: the pool's internal rwlock
 * enforces mutual exclusion against concurrent `stm_sync_commit` /
 * `stm_sync_reserve_mirror` / `stm_sync_mirror_write` /
 * `stm_sync_mirror_read` / `stm_sync_evacuation_step`. The caller
 * no longer needs to externally coordinate. The exclusive lock is
 * taken for the duration of this call — a concurrent sync-commit
 * will either complete fully before this mutator runs, or start
 * fully after it returns.
 *
 * **Burned-UUID tracking (R16 F3 — P5-4b precondition):** this
 * function's UUID uniqueness walk covers only the LIVE roster.
 * Once `stm_pool_remove_device` (P5-4b) lands, the same UUID must
 * stay rejected here even after remove — re-using a UUID that
 * previously identified a device in the pool would collide with
 * the AEAD nonce invariant (R15 F1) for any metadata written
 * under the historical device. P5-4b must persist REMOVED slots
 * in the roster AND this walk must iterate through them.
 *
 * With a sync attached, add only while no failed commit waits for its
 * retry: that retry then writes nothing and wedges the sync (see
 * stm_sync_commit).
 *
 * Returns:
 *   STM_OK           — device added; roster_hash advanced.
 *   STM_EROFS        — pool was opened read_only.
 *   STM_EINVAL       — shape violation on new_device.
 *   STM_ENOSPC       — roster is full (device_count == STM_POOL_DEVICES_MAX).
 *   STM_EEXIST       — new_device->uuid matches an existing roster entry.
 *   other            — the join's (stm_sb_join_device): STM_EROFS for a
 *                      read-only device, STM_ERANGE for one shorter than
 *                      its size, STM_EIO, STM_ENOMEM.
 */
STM_MUST_USE
stm_status stm_pool_add_device(stm_pool *p, const stm_pool_device *new_device);

/*
 * Mark device `device_id` as REMOVED (ARCH §4.7.2). Transitions the
 * roster slot to REMOVED, clears its `bdev` pointer, and preserves
 * the UUID so subsequent `stm_pool_add_device` walks refuse to
 * re-add it (burned-UUID; R16 F3).
 *
 * **WARNING — pool-level primitive; bypasses drain check (R18 P1-1).**
 * This function does NOT inspect the device's alloc tree. If the
 * device still holds allocated data when this call lands, every
 * block replicated on it is silently stripped from the pool's
 * replica set — violating evac.tla's NoTargetReplicasAfterComplete
 * and reproducing the bug demonstrated by
 * `specs/evac_remove_no_drain_buggy.cfg`.
 *
 * Callers with an attached `stm_sync` MUST use
 * `stm_sync_remove_device` instead. That wrapper probes
 * `stm_alloc_first_allocated` on the target and returns STM_EBUSY
 * if any live entries remain. The direct entry point below exists
 * for tests and for pool-only tooling that has no alloc state.
 *
 * Preconditions:
 *   - device_id != 0 (metadata primary; R17 P1-1 — returns
 *     STM_ENOTSUPPORTED).
 *   - device_id < stm_pool_device_count(p).
 *   - Slot state is ONLINE or FAULTED (already REMOVED → EINVAL).
 *     EVACUATING → EINVAL (must go through finish_evacuation).
 *   - No OTHER slot is EVACUATING (R17 P2-2 guard — returns
 *     STM_EBUSY; prevents live-count accounting hazard).
 *   - `stm_pool_live_device_count(p) - 1 >= redundancy_floor`
 *     (evac.tla RedundancyPreservedOnRemove). Caller supplies
 *     the floor from the sync handle's redundancy profile —
 *     typically `profile.mirror_n` for MIRROR, 1 for NONE.
 *
 * Post-condition: slot at `device_id` has state=REMOVED,
 * bdev=NULL, UUID preserved. `device_count` UNCHANGED (REMOVED
 * slots persist in the roster). `live_device_count` decremented.
 * `roster_hash` advances.
 *
 * Serialization (P5-4b-ii-β): the pool's internal rwlock serializes
 * against concurrent sync-side pool-iterating readers (sync_commit
 * etc.) and other pool mutators. Lock order is POOL OUTER. NOTE the
 * caveat above: the lock closes data-race / ordering hazards, NOT
 * the drain-check hazard — which is a sync-layer-only invariant.
 *
 * RO pools: returns STM_EROFS.
 *
 * Returns:
 *   STM_OK            — slot marked REMOVED; roster_hash advanced.
 *   STM_EROFS         — pool is read_only.
 *   STM_ENOTSUPPORTED — device_id == 0 (metadata primary).
 *   STM_EBUSY         — another slot is in EVACUATING state.
 *   STM_EINVAL        — device_id out of range, slot already REMOVED
 *                        or EVACUATING, or redundancy_floor would be
 *                        violated.
 */
STM_MUST_USE
stm_status stm_pool_remove_device(stm_pool *p, uint16_t device_id,
                                     size_t redundancy_floor);

/*
 * Begin evacuation of `device_id` (P5-4b-ii-α). Transitions the slot
 * from ONLINE/FAULTED to EVACUATING, clamped by two invariants from
 * specs/evac.tla:
 *
 *   * AtMostOneEvacuating — at most one slot is EVACUATING at a time.
 *     A second call while another slot is draining returns STM_EBUSY.
 *   * RedundancyPreservedDuringEvacuation — post-remove live count
 *     (live - 1) must still clear `redundancy_floor`. Arithmetic
 *     identical to stm_pool_remove_device.
 *
 * The caller drives the drain with `stm_sync_evacuation_step` until
 * STM_ENOENT, then finalizes with `stm_pool_finish_evacuation`. The
 * sequence must complete within one mount session: on crash recovery
 * during EVACUATING, the next mount sees the state byte in the
 * uberblock's roster and must decide whether to resume the drain or
 * abort-and-rollback. P5-4b-ii-α leaves that choice to the operator;
 * the recovery loop lands with P5-4d (reconcile / fail / rejoin).
 *
 * A FAULTED slot that goes back in to be emptied answers for what a flush of its
 * device that failed has lost (stm_bdev_flush_loss_known), as one that rejoins
 * does: it missed commits, so its content is not relied on unread.
 *
 * RO pools refuse (STM_EROFS). An already-EVACUATING slot refuses
 * (STM_EINVAL — use evacuation_step or finish_evacuation, not double
 * begin). A FAULTED slot whose device is gone refuses (STM_ENODEV). Same
 * caller-serialization contract as add_device / remove_device — serialize against concurrent sync_commit until
 * P5-4b-ii-β lands the per-pool lock.
 */
STM_MUST_USE
stm_status stm_pool_begin_evacuation(stm_pool *p, uint16_t device_id,
                                        size_t redundancy_floor);

/*
 * Finalize an evacuation (P5-4b-ii-α). Transitions EVACUATING to
 * REMOVED. No redundancy re-check — that happened at begin.
 *
 * **WARNING — pool-level primitive; bypasses drain check.**
 * Same caveat as `stm_pool_remove_device`: this function does not
 * probe the target's alloc tree. Callers with an attached
 * `stm_sync` MUST use `stm_sync_finish_evacuation` instead. That
 * wrapper enforces drain (via `stm_alloc_first_allocated`) AND
 * detaches `s->allocs[X]` atomically under the composite
 * pool.wrlock + sync.lock region.
 *
 * The spec's NoTargetReplicasAfterComplete encodes the drain
 * precondition; skipping it reproduces the same bug as the
 * non-drained remove path.
 *
 * Post: slot state = REMOVED, bdev = NULL, UUID preserved (burned).
 */
STM_MUST_USE
stm_status stm_pool_finish_evacuation(stm_pool *p, uint16_t device_id);

/*
 * P5-4d-α: ONLINE → FAULTED transition (ARCH §4.7.4). The device's
 * bdev pointer is PRESERVED — the slot is marked as unavailable but
 * the caller's ownership of the bdev is unchanged. Subsequent
 * reserve_mirror / mirror_write / mirror_read skip FAULTED slots.
 * On-disk data on the device is untouched; a later rejoin restores
 * it to ONLINE without destroying content.
 *
 * device_lifecycle.tla's FailDevice action models this: the content
 * gen freezes at the last ONLINE value; the pool continues writing
 * to the remaining ONLINE replicas; mirror quorum is recomputed
 * against live (non-REMOVED) devices only.
 *
 * Preconditions:
 *   - device_id != 0 (metadata primary guard — R17 P1-1).
 *   - Slot state is ONLINE. Any other state → EINVAL.
 *
 * Returns:
 *   STM_OK            — slot flipped to FAULTED; roster_hash advanced.
 *   STM_EROFS         — pool is read_only.
 *   STM_ENOTSUPPORTED — device_id == 0.
 *   STM_EINVAL        — slot not ONLINE, or out-of-range.
 */
STM_MUST_USE
stm_status stm_pool_fail_device(stm_pool *p, uint16_t device_id);

/*
 * P5-4d-α: FAULTED → ONLINE transition. The device rejoins the pool
 * as a live replica-carrier. Its on-disk content may LAG — writes
 * that landed on other devices during the fault window never
 * reached this one. Pre-β mirror_read fails csum on the stale
 * content and falls through to the up-to-date replicas; P5-4d-β
 * adds an explicit reconcile step that catches the rejoined device
 * up by copying current-auth content. What a failed flush of it lost is
 * stale content like any other from here on: the flush that failed fails no
 * commit any more (stm_bdev_flush_loss_known). Its allocator's tree, which no
 * replica has, is not among that: the pool names one that a commit landed
 * with (stm_alloc_flush).
 *
 * Preconditions:
 *   - Slot state is FAULTED.
 *
 * Returns:
 *   STM_OK     — slot flipped to ONLINE; roster_hash advanced.
 *   STM_EROFS  — pool is read_only.
 *   STM_EINVAL — slot not FAULTED, or out-of-range.
 *   STM_ENODEV -- the slot's device is gone (no bdev).
 */
STM_MUST_USE
stm_status stm_pool_rejoin_device(stm_pool *p, uint16_t device_id);

/* ========================================================================= */
/* _locked variants for sync-layer safe wrappers.                            */
/*                                                                             */
/* These perform the same state transition as the public functions above     */
/* but ASSUME the caller already holds pool's exclusive lock. Sync's safe   */
/* wrappers (stm_sync_remove_device, stm_sync_finish_evacuation) use these */
/* so they can compose pool.wrlock + sync.lock into one atomic critical   */
/* section — letting the drain check and the state transition happen      */
/* without a racy unlock-reacquire in between.                              */
/*                                                                             */
/* Calling a _locked variant without holding the exclusive lock is UB      */
/* (data races against concurrent readers).                                 */
/* ========================================================================= */

STM_MUST_USE
stm_status stm_pool_add_device_locked(stm_pool *p,
                                         const stm_pool_device *new_device);

STM_MUST_USE
stm_status stm_pool_remove_device_locked(stm_pool *p, uint16_t device_id,
                                             size_t redundancy_floor);

STM_MUST_USE
stm_status stm_pool_begin_evacuation_locked(stm_pool *p, uint16_t device_id,
                                                size_t redundancy_floor);

STM_MUST_USE
stm_status stm_pool_finish_evacuation_locked(stm_pool *p, uint16_t device_id);

STM_MUST_USE
stm_status stm_pool_fail_device_locked(stm_pool *p, uint16_t device_id);

STM_MUST_USE
stm_status stm_pool_rejoin_device_locked(stm_pool *p, uint16_t device_id);

/* The dead open's (stm_sync_open_dead) transitions. Declare: any live
 * state -> FAULTED in memory alone (an evacuation in flight is abandoned
 * only once the slot is removed): the roster this pool encodes and hashes
 * (every claim and commit) shows `recorded`, the slot's state in the
 * roster the open read (a missing slot is handed in FAULTED whatever that
 * roster says), until a remove records it REMOVED, and the slot refuses
 * begin_evacuation and rejoin (STM_EINVAL); STM_OK on a slot already
 * declared with the same `recorded`; STM_EINVAL on one declared with
 * another, on a REMOVED slot, or a `recorded` REMOVED or out of range
 * (UNSET is a state a roster may record). Remove: FAULTED ->
 * REMOVED, allowed beside an EVACUATING slot, which counts as leaving:
 * STM_EINVAL unless the slots neither REMOVED nor EVACUATING left keep
 * redundancy_floor. Both: STM_ENOTSUPPORTED for device 0, STM_EROFS on a
 * read-only pool. */
STM_MUST_USE
stm_status stm_pool_declare_dead_locked(stm_pool *p, uint16_t device_id,
                                        stm_device_state recorded);

STM_MUST_USE
stm_status stm_pool_remove_dead_locked(stm_pool *p, uint16_t device_id,
                                       size_t redundancy_floor);

/* A dead open that failed after it declared or removed a slot leaves this
 * handle's roster ahead of the disks: spent, every later sync open on the
 * handle refuses STM_EBUSY (close the pool and open it again). Spend marks
 * the handle when a slot is still declared, or always with `removed`.
 * Both take the pool lock. */
void stm_pool_spend(stm_pool *p, bool removed);
bool stm_pool_spent(const stm_pool *p);

/* ========================================================================= */
/* P5-8: replace-in-flight claim (R22 P3-3 / P3-4 closeout).                  */
/*                                                                             */
/* A claim marks a slot as "owned by an in-flight stm_sync_replace_device_   */
/* online call" so concurrent pool mutators on that slot fail cleanly with   */
/* STM_EBUSY instead of wedging the replace.  Pre-P5-8 the claim was         */
/* implicit (slot existed only inside one call's execution); P5-7's          */
/* resume-from-ADDED-ONLINE path exposed a window where the slot is          */
/* durably added but the replace isn't yet complete — external begin_       */
/* evacuation / remove_device / fail_device on that slot could wedge the     */
/* retry.                                                                     */
/*                                                                             */
/* Contract:                                                                  */
/*   * At most ONE claim is active at a time.  A second set_claim while a    */
/*     claim is held fails STM_EBUSY (even if the slot being claimed is      */
/*     the same — idempotent claim is refused to keep the ownership         */
/*     boundary clear).                                                       */
/*   * While a claim is held on slot S, non-locked mutators targeting S     */
/*     refuse STM_EBUSY.  The _locked variants skip the check — replace     */
/*     uses _locked for its own internal pool ops and so can proceed.       */
/*   * Claims are advisory: scalar readers (device_count, roster_hash) are   */
/*     unaffected; read paths (mirror_read / scrub) are unaffected.          */
/*   * Clearing an unheld claim is a no-op.  This simplifies replace's       */
/*     cleanup — every return path can call clear unconditionally.           */
/*                                                                             */
/* Lock discipline: set/clear_locked require pool.wrlock held by caller.     */
/* The public set/clear wrappers acquire wrlock internally.                  */
/* ========================================================================= */

#define STM_POOL_REPLACE_CLAIM_NONE   UINT16_MAX

/* Set the replace-in-flight claim to `slot`.
 *
 * Returns STM_OK if no claim was held (newly set) or if the claim was
 * already held on `slot` (idempotent same-slot reclaim — lets a
 * replace retry reacquire its own prior partial-state claim cleanly).
 *
 * Returns STM_EBUSY if a claim is held on a DIFFERENT slot (another
 * replace is in flight).  Returns STM_EINVAL if slot is out of roster
 * range.  _locked variant requires caller to hold pool.wrlock; public
 * wrapper acquires it internally.
 *
 * IMPORTANT (R23 doc-fix): mechanical idempotency only.  Two distinct
 * replace attempts that happen to converge on the same slot will both
 * see STM_OK from set_claim — caller-side serialization (one replace-
 * in-flight per old_device at the admin layer) is still required to
 * prevent overlapping replace operations.                              */
STM_MUST_USE
stm_status stm_pool_set_replace_claim       (stm_pool *p, uint16_t slot);
STM_MUST_USE
stm_status stm_pool_set_replace_claim_locked(stm_pool *p, uint16_t slot);

/* Clear the replace-in-flight claim, but ONLY if the current claim
 * matches `expected_slot` (R23 P2-2: authorization).
 *
 * If the claim is on `expected_slot`: cleared, returns STM_OK.
 * If the claim is on a DIFFERENT slot: no-op, returns STM_EBUSY (some
 * other in-flight replace owns the claim; we must not clear it).
 * If no claim is held: no-op, returns STM_OK (idempotent; safe to
 * call from cleanup paths that don't track whether the claim was set).
 * Returns STM_EINVAL if `expected_slot` is `STM_POOL_REPLACE_CLAIM_NONE`
 * or out of roster range.
 *
 * Pass the slot the caller's own replace originally claimed.  Random
 * callers that don't know the right slot get STM_EBUSY (harmless).
 * _locked variant requires pool.wrlock; public wrapper acquires it
 * internally.                                                           */
STM_MUST_USE
stm_status stm_pool_clear_replace_claim       (stm_pool *p, uint16_t expected_slot);
STM_MUST_USE
stm_status stm_pool_clear_replace_claim_locked(stm_pool *p, uint16_t expected_slot);

/* Inspect the current claim (returns STM_POOL_REPLACE_CLAIM_NONE if
 * unclaimed).  Primarily for tests.  Reads under pool.rdlock internally. */
uint16_t stm_pool_replace_claim(const stm_pool *p);

/* _locked variant: caller already holds pool.rdlock or pool.wrlock.
 * Used by sync's safe-removal wrappers to consult the claim under
 * their own composite (pool.wrlock + sync.lock) without recursive
 * rdlock-after-wrlock UB. */
uint16_t stm_pool_replace_claim_locked(const stm_pool *p);

/* R23 P1-1: claim a resume slot atomically with the UUID lookup.  Used
 * by stm_sync_replace_device_online's ADDED-ONLINE-resume path to
 * close the TOCTOU window where concurrent stm_sync_remove_device(S)
 * could land between the resume's UUID scan and its set_claim,
 * wedging the retry.
 *
 * Walks the roster for an ONLINE slot whose uuid equals `target_uuid`,
 * sets the claim on that slot, and returns the slot in `*out_slot` —
 * all under one pool.wrlock critical section.  The slot's other
 * properties (alloc attachment, alloc.device_id consistency) are NOT
 * checked here — caller validates after taking the claim.
 *
 * Returns:
 *   STM_OK           — slot found at ONLINE, claim acquired,
 *                       *out_slot populated.
 *   STM_ENOENT       — no roster slot matches target_uuid at any state.
 *   STM_EINVAL       — UUID matches a NON-ONLINE slot (REMOVED tombstone
 *                       / EVACUATING / FAULTED), OR matches slot 0
 *                       (metadata primary refusal).
 *   STM_EBUSY        — claim already held on a different slot.
 *
 * Caller must hold pool.wrlock; this is a `_locked` API.  No public
 * (auto-locking) wrapper exists — the only sensible caller is sync's
 * resume path, which takes its own composite lock.                    */
STM_MUST_USE
stm_status stm_pool_claim_resume_slot_locked(stm_pool *p,
                                                 const uint64_t target_uuid[2],
                                                 uint16_t *out_slot);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_POOL_H */
