/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Top-level filesystem handle (Phase 3 chunk 7).
 *
 *   see include/stratum/fs.h for the surface.
 *
 * `stm_fs` is a thin orchestrator over stm_bdev + stm_alloc + stm_sync.
 * Its jobs:
 *
 *   1. Lifecycle: stm_fs_format writes a fresh pool; stm_fs_mount opens
 *      an existing one; stm_fs_unmount tears down (committing first
 *      unless RO or wedged).
 *   2. Runtime guards: FS_GUARD_READ / _WRITE enforce wedged +
 *      read_only state at every public entry.
 *   3. Single-mutex serialization for mutating ops. Matches the
 *      stm_alloc / stm_sync shape below.
 *
 * This chunk does NOT yet auto-wedge on specific errors — callers
 * detecting consistency violations must call stm_fs_mark_wedged
 * themselves. Auto-wedging policy arrives alongside the crash fuzzer
 * (chunk 8).
 *
 * Lock hierarchy (held in this order, never reversed):
 *
 *   fs->global (rwlock, EX or SH; prefers writers on every C library,
 *               stm_rwlock, so sustained SH traffic cannot starve an
 *               EX taker, R133 P1-1) ->
 *      [per-inode handle->mu  →]      (PARALLEL-3 impl-1: SH path only)
 *      [fs->txn  →]                   (SH spans + the ENOSPC reclaim's and
 *                                      the periodic commit's EX;
 *                                      no blocking pin and no second span
 *                                      inside a span: struct stm_fs)
 *      sync->lock  →  alloc->lock  →  alloc's btree rwlock
 *
 * fs->werr_mu is a leaf below all of them (the drain takes it under
 * dbuf->mu): only the event sink's own lock is taken under it.
 * fs->promote_cur_mu is a leaf, taken with no other lock held.
 *
 * NEVER call stm_fs_mark_wedged from inside a held fs->global —
 * it takes the wrlock itself, and a recursive same-thread lock
 * deadlocks (hooks builds abort on it; R133 P1-2). A path that must
 * wedge while holding fs->global calls fs_mark_wedged_locked, the
 * in-place latch, BEFORE it unlocks: a wedge fired after the unlock
 * leaves a window in which a writer queued on fs->global (a commit
 * among them) runs on the state the wedge was meant to stop, and can
 * make it durable. Both wedge the sync as well: the ENOSPC reclaim
 * commits under SH, from an op that passed its wedge check before the
 * wedge, and only the sync's own latch stops that commit.
 *
 * Public stm_fs entries:
 *   - Pre-PARALLEL-3 ops (the residual EX surface): take fs->global EX
 *     (wrlock) and dispatch under PARALLEL-2's compound-op atomicity
 *     contract. Two such ops serialize on fs->global EX exactly as the
 *     pre-PARALLEL-3 big-fs-lock did. (PARALLEL-2 baseline preserved.)
 *   - PARALLEL-3 impl-1..5 mutators (the per-inode SH surface — chmod /
 *     chown / utimens / unlink / rename / reflink / truncate / write /
 *     ...): take fs->global SH (rdlock) PLUS the per-inode mutex for
 *     each target inode via stm_inode_pin/_unpin. Two such ops on
 *     disjoint inodes proceed concurrently; on the same inode they
 *     serialize on the per-inode mutex.
 *   - PARALLEL-3 impl-6 pure-read ops (the "v2 baseline" residual SH
 *     surface): take fs->global SH (rdlock) and NO per-inode pin.
 *
 *   - 9.8-LF-3 wait-free pure-read ops (stm_fs_read INLINE / stat /
 *     lookup / readlink / readdir / get_seals / getxattr / listxattr /
 *     fadvise / name_to_handle's resolve / open_by_handle / dataset
 *     getters / aggregate getters): take FS_GUARD_READ_LOCKLESS (atomic wedge
 *     check, NO rwlock) + per-thread EBR pin around the engine
 *     descent. A wait-free read issues a concurrent inode/dirent/xattr
 *     lookup that descends mvcc_root via atomic-acquire-load.
 *     R171 P1-1 SH-fallback: on transient STM_ECORRUPT (a torn-state
 *     observation under same-engine concurrent writer), the reader
 *     drops EBR + acquires fs->global SH + retries via the serial
 *     subsystem call (the idx-mutex excludes the writer's torn
 *     window). The user-visible result is a slow-path retry on
 *     contention, not propagation of a spurious STM_ECORRUPT.
 *     open_by_handle's miss also takes SH, for next_ino: its seed
 *     reads the dataset's engine borrowed unpinned. name_to_handle is
 *     not wait-free: after its resolve it takes SH and an fs->txn span
 *     to read the dataset's durable tree, and commits (EX) when that
 *     tree does not hold the file.
 *
 *     **R171 caller obligation** (P1-3): the wait-free path's atomic
 *     wedge gate does NOT exclude stm_fs_unmount. Embedded callers
 *     MUST quiesce all in-flight stm_fs_* read calls before invoking
 *     stm_fs_unmount; LF-3 wait-free readers do not synchronize
 *     against unmount. Stratumd's accept-loop shutdown drains workers
 *     before unmount, so the obligation is satisfied in production.

 *     R171 P0-2 (the engine struct freed under a reader by rollback /
 *     dataset_destroy / sync_close) CLOSED at chunk 9b
 *     (9.8-BE-engine-retire: dataset_engine_close_locked unpublishes
 *     then EBR-retires); P0-4 (invalidate_memtree free-under-reader)
 *     and P0-1's ENGINE half (in-place upsert) CLOSED at
 *     9.8-BE-prepend (chunk 9). P0-3 (task #1232, unmount drain)
 *     stays open — production-mitigated as above. The fs.c write-op
 *     port onto the `_concurrent` APIs is chunk 10; see
 *     phase-9.8-design.md §5.1.1. Unreachable at v1.0 Thylacine
 *     (serial single-session stratumd); A-5b prerequisite.
 *
 * stm_sync_commit nests stm_alloc_flush under sync->lock. Every reader-
 * path inside stm_fs (stats_get) acquires the same order. Do not add a
 * path that takes alloc->lock and then sync->lock — the commit path
 * already owns the reverse, and crossing lock orders deadlocks.
 */

#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/alloc.h>
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree_engine.h>
#ifdef STRATUM_BUILD_TESTING_HOOKS
#include <stratum/btree_engine_testing.h>
#endif
#include <stratum/dataset.h>
#include <stratum/dirent.h>
#include <stratum/dirty_buffer.h>
#include <stratum/ebr.h>             /* 9.8-LF-3: per-thread EBR handle */
#include <stratum/extent.h>
#include <stratum/inode.h>
#include <stratum/locks.h>
#include <stratum/monoclock.h>
#include <stratum/xattr.h>
#include <stratum/corvus_client.h>
#include <stratum/janus.h>
#include <stratum/keyfile.h>
#include <stratum/pool.h>
#include <stratum/quiet_thread.h>
#include <stratum/rwlock.h>
#include <stratum/super.h>
#include <stratum/cas.h>
#include <stratum/snapshot.h>
#include <stratum/crypto.h>          /* TLY-A1: stm_random_bytes */
#include <stratum/sync.h>

#include <sys/stat.h>            /* S_IFMT / S_IFREG / S_IFDIR */
#include <time.h>                /* clock_gettime / CLOCK_REALTIME */
#include <unistd.h>              /* geteuid (TLY-A3-keyslot token-mode gate) */

#include <pthread.h>
#include <stdatomic.h>           /* 9.8-LF-3: atomic wedged + read_only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/* ========================================================================= */
/* In-RAM state.                                                              */
/* ========================================================================= */

/* SWISS-4q-flush: dirty-buffer caps. Per-inode cap matches recordsize
 * (the natural upper bound on a single coalesced extent); global cap
 * sized for a daily-driver workstation. See dirty_buffer.h. */
#define STM_FLUSH_INODE_CAP_BYTES   (8u * 1024u * 1024u)
#define STM_FLUSH_GLOBAL_CAP_BYTES  (256u * 1024u * 1024u)

/* A coalesced flush run targets a single record: the dirty-buffer drain
 * extends a run up to the per-inode cap, and the extent layer's natural
 * write granularity is the recordsize. fs_write_covering_split_locked
 * would chunk a larger run at recordsize boundaries anyway, but keeping
 * the cap <= recordsize bounds one flush run to at most one cross-slot
 * pair rather than an arbitrary fan-out of tiny extents. */
_Static_assert(STM_FLUSH_INODE_CAP_BYTES <= STM_FS_RECORDSIZE_MAX,
               "dirty-buffer inode cap must not exceed the extent recordsize");

/* SWISS-4q-flush: direct-write threshold. Writes ≥ this size bypass
 * the dirty buffer and go straight to the extent layer — they're
 * already large enough that buffering adds a memcpy without a real
 * coalescing win. Sized just below recordsize so a fragment-aligned
 * 1 MiB chunk still buffers (rare but possible — gives the next
 * adjacent fragment a chance to merge with it).
 *
 * v2 forward-note: tunable via a per-fs setting once the mount-opts
 * surface gets one. */
#define STM_FLUSH_DIRECT_THRESHOLD_BYTES  (1u * 1024u * 1024u)
/* A direct write's admission unit (fs_write_regular_locked). */
#define FS_DIRECT_SEG  ((uint64_t)STM_FS_RECORDSIZE_MAX)

/* A file whose buffered run a flush dropped (fs_note_write_error_locked),
 * in the shape of Linux's errseq: seq numbers its latest drop (fs-wide,
 * they only grow), seen is whether an fsync has reported it since.
 * copy_unheard: no reflink or copy of the file has failed on its latest
 * drop yet (Linux's AS_EIO, which the remap prep tests and clears; an
 * fsync here leaves it, where Linux's clears it). save_unheard: no
 * stm_fs_commit_all has failed on it. gen is
 * the incarnation the run was written to, FS_WERR_NO_INODE for an ino the
 * inode index lacks. */
struct fs_write_error {
    uint64_t ds, ino, gen;
    uint64_t seq;
    bool     seen;
    bool     copy_unheard;
    bool     save_unheard;
};
#define FS_WRITE_ERRORS_MAX 256u
#define FS_WERR_NO_INODE    UINT64_MAX
#define FS_WERR_STDERR_MAX  32u   /* write-error lines stderr takes a mount */

/* Where a dataset's next login promote starts (stm_fs_promote_sealed_cold):
 * the first file at or past ino, at off in that file. */
struct fs_promote_cursor {
    uint64_t ds, ino, off;
};
#define FS_PROMOTE_CURSORS 64u

/* One dataset's engine in the admission epoch (fs_admit_*). */
typedef struct fs_admit_eng {
    uint64_t               ds;
    stm_btree_engine_debt  snap;    /* as the epoch began */
    stm_btree_engine_claim claims;  /* admitted this epoch; reach summed */
    uint64_t               frag;    /* extent pieces past a call's first */
    uint64_t               xdels;   /* extent deletes, as their inodes cap them */
    uint64_t               bound;   /* commit_bound of what they count */
    uint64_t               res;     /* a minimal delete's, after this commit */
    stm_status             err;     /* its debt's read this epoch, if failed */
} fs_admit_eng;

/* An op's extent messages on one inode. A write call puts one piece, or
 * more where each further piece is the whole of a free run
 * (sync_write_reserve_pieces_locked): `puts` and `pieces` count the
 * first ones (and records moved or shared), `frag` the further ones,
 * which an epoch can have no more of than the free runs it began with
 * and those admitted since (fs_admit_split_locked): no op makes another
 * within it (sync_alloc_unreserve_locked).
 * `dels` and `drops` remove records the inode had or gained: no more than
 * `recs`, its records as counted in epoch `recs_epoch` (0: not counted),
 * plus what was put on it since (fs_admit_ino_cap). */
typedef struct {
    uint64_t ds, ino;
    uint64_t puts, frag, pieces, dels, drops, reach;
    uint64_t recs, recs_epoch;
} fs_ext_claim;

/* One inode's extent claims this epoch. */
typedef struct {
    uint64_t ds, ino;
    bool     used;
    uint64_t recs0;                     /* UINT64_MAX: not known */
    uint64_t puts, frag, dels, drops;   /* claimed */
    uint64_t xdels, xdrops;             /* what they count */
} fs_admit_ino;

/* The datasets' trees in the epoch's commit: the nodes their engines may
 * write, and how many of the trees it writes at all. */
typedef struct {
    uint64_t nodes, trees;
} fs_admit_trees;

/* What buffered inserts of one inode admitted this epoch and its drains
 * have not yet spent (fs_iou_note_locked, fs_iou_spend). */
typedef struct {
    fs_ext_claim c;
    fs_ext_claim failed;    /* spent by drains that then wrote only in part */
} fs_iou;

/* What came of a covering write (fs_write_extent_aligned_locked). */
typedef struct {
    bool unwritable;        /* it failed on one of the file's own records */
    bool changed;           /* a piece landed, or a record was promoted */
    bool promoted;          /* the latter */
    uint64_t done;          /* where the pieces that landed end, or 0 */
} fs_cover_fate;

/* An inode's extent range in the durable tree: its leaves, counted up to
 * `limit`, read in `epoch`. */
typedef struct {
    uint64_t ds, ino, epoch, leaves, limit;
} fs_reach_ent;

#define FS_REACH_SLOTS 64u

/* What a failed drain of the whole buffer leaves: any commit's, bytes for the next one;
 * a halt's too, which was to be the last (stm_fs_commit_all); the unmount's, nothing. */
typedef enum { FS_DRAIN_ANY, FS_DRAIN_HALT, FS_DRAIN_UNMOUNT } fs_drain_kind;

struct stm_fs {
    /* P9.5-PARALLEL-3 impl-1: the big-fs-lock from PARALLEL-2 baseline
     * has been promoted to an rwlock. Existing call sites take it in
     * EXCLUSIVE mode (wrlock) — same semantics as the prior mutex.
     * Newly-ported per-inode ops (PARALLEL-3 impl-1: chmod / chown /
     * utimens) take it in SHARED mode (rdlock) and serialize on a
     * per-inode mutex via stm_inode_pin/_unpin instead. The contract:
     *
     *   - Per-inode ops take fs->global SH + their target inode lock(s).
     *   - Dataset-wide ops (snapshot, scrub, commit, mount/unmount) take
     *     fs->global EX.
     *   - Two per-inode ops on different inodes proceed concurrently
     *     (both hold fs->global SH, distinct per-inode mutexes).
     *   - A dataset-wide op blocks ALL per-inode ops by taking fs->global
     *     EX (waits for outstanding SH holders to drain).
     *
     * During impl-1 only chmod/chown/utimens are ported; the residual
     * 60+ EX call sites act as the "unported transitional EX" surface
     * per the design doc §3. impl-2..5 progressively port the remaining
     * ops; impl-5 drops the residual EX takes that were just the
     * big-fs-lock semantics. */
    stm_rwlock global;
    /* The transaction lock: what the reclaim-on-ENOSPC commit family,
     * and the periodic commit, the committers under fs->global SH, wait for
     * (stm_fs_commit / snapshot / unmount hold EX, which excludes every
     * SH op wholesale). Four kinds of span hold it SHARED, each a run of
     * steps no commit may land inside:
     *   - a writer's {dirty-buffer insert or extent write; inode iset}
     *     two-step (C-2-F2-audit R2-F1; the transition, buffered and
     *     direct arms, released across the ENOSPC dance): inside it a
     *     commit makes the kind=EXTENT flip durable WITHOUT its RAM-only
     *     bytes, or an extent durable that the inode does not know;
     *   - a namespace op's mutations, from its first to the release of
     *     fs->global (fs_txn): inside them a commit makes a half-done
     *     create, link, unlink or rename durable;
     *   - a data op's extent change and the inode update that completes
     *     it (fallocate's range ops, truncate, reflink, a write's sparse
     *     cutover; fs_txn): inside
     *     them a commit makes shifted, cut or shared extents durable
     *     under the old size or kind;
     *   - name_to_handle's read of a dataset's durable root and its lookup
     *     in that tree (no mutation; device reads under the dataset index
     *     lock): inside it a commit moves the root and frees the nodes
     *     being read.
     * One take of it SHARED is no span: an op refused for room waits there for a
     * commit that runs (fs_other_committed), and lets go at once.
     * Reclaim WRLOCKs its whole drain->commit sequence. Order:
     * fs->global -> per-inode pin -> txn -> dbuf->mu -> sync locks. No
     * span waits for a pin (a pinned writer waits for txn, and the lock
     * prefers writers, so a pin taken under a span closes a cycle with
     * any reclaim queued meanwhile), and none takes txn twice (the
     * nested RDLOCK waits behind that reclaim the same way); the drain
     * cbs + commits take no pins. */
    stm_rwlock txn;
    /* Held across any rename of a directory, from the check that the target is not under it to the
     * dirent update. Two moves that each pass alone can together make a cycle, so they take turns,
     * as Linux's s_vfs_rename_mutex does. A rename within one parent takes its turn too, unlike
     * Linux's, because a rename adds the new name before it drops the old, and a walk reading the
     * directory between the two would meet the child twice and report damage. Taken under the
     * rename's pins, and its holder waits for no pin. */
    pthread_mutex_t dir_move_mu;
    /* Guards werr[] and the event sink. */
    pthread_mutex_t werr_mu;
    struct fs_write_error werr[FS_WRITE_ERRORS_MAX];   /* oldest first */
    uint32_t werr_count;
    uint64_t werr_seq;   /* the last drop's number */
    uint64_t werr_lost;  /* unmade reports the table evicted */
    uint64_t werr_lost_unheard;  /* of those, the ones no stm_fs_commit_all has failed on */
    uint32_t werr_stderr_lines;  /* taken by stderr, with no sink */
    uint64_t held_told_gen;      /* fs_note_held */
    fs_drain_kind drain_kind;    /* what follows the drains that run now */
    uint64_t drain_left_gen;     /* fs_admit_left; under the buffer's mutex */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    bool left_unadmitted;        /* the unmount goes on past that: no check of the stores */
#endif
    pthread_mutex_t promote_cur_mu;
    struct fs_promote_cursor promote_cur[FS_PROMOTE_CURSORS];  /* oldest first */
    uint32_t promote_cur_count;
    stm_fs_event_sink event_sink;
    void *event_sink_ctx;

    stm_bdev  *bdev;         /* owned — closed at unmount */
    stm_pool  *pool;         /* owned — P5-1 N=1 wrapper over bdev */
    stm_alloc *alloc;        /* owned */
    stm_sync  *sync;         /* owned */
    stm_lock_table *locks;   /* P8-POSIX-7d: in-RAM advisory lock table */

    /* SWISS-4q-flush: per-inode plaintext write buffer. Realizes the
     * writeback.tla state machine — small writes land in this buffer
     * and emit as fewer/larger extents at flush time (= stm_fs_commit
     * + stm_fs_unmount). Reads check this overlay BEFORE consulting
     * the extent layer.
     *
     * This commit (SWISS-4q-flush-fs step 1) plumbs the buffer in
     * without activating it: create+destroy at lifecycle boundaries,
     * drop-on-unlink for safety. Write/read/commit hookup is the next
     * chunk. Until then this is a quiescent allocation.
     *
     * Caps: STM_FLUSH_INODE_CAP_BYTES per-inode + STM_FLUSH_GLOBAL_
     * CAP_BYTES global. See dirty_buffer.h for the spec-to-code
     * mapping. */
    stm_dirty_buffer *dirty_buffer;     /* owned */
    uint32_t          charge_factor;    /* the buffer's, for its covers */

    /* P7-13 R45 P2-1: mount-time wrap-key source. Exactly one is
     * non-NULL; both freed at unmount. Retained so
     * stm_fs_create_dataset uses the SAME wrap source as the rest of
     * the pool — passing a different keyfile/janus would silently
     * persist an unwrappable CURRENT entry that bricks the next
     * mount per R42 P1-1's hard-fail-on-CURRENT-unwrap-failure
     * policy. ARCH §7.7 frames wrap keys as pool-wide; per-call
     * overrides have no documented use case, so binding to the
     * mount source removes the footgun by construction. */
    char *keyfile_path;      /* owned */
    char *janus_socket;      /* owned */

    /* SWISS-4m1: cached UNWRAPPED hybrid wrap keys for any subsequent
     * stm_fs_create_dataset (or other future mutate-needing path).
     * Populated at mount AFTER the keyfile has been loaded + the
     * pool/sync layers have taken what they need; wiped + freed at
     * unmount. This replaces SWISS-4m's cached-passphrase posture:
     * the plaintext passphrase no longer lives past stm_fs_mount's
     * KDF call — only the (still-secret) hybrid keypair survives,
     * which the caller would have had to keep alive anyway. mlock'd
     * best-effort.
     *
     * The struct's storage is heap-allocated so the wipe + munlock
     * pair at unmount can target an exact extent. NULL when the fs
     * was mounted via janus (the daemon owns the unwrap path; no
     * keyfile-load reload is needed for create_dataset since the
     * janus client connects fresh each time). */
    stm_hybrid_keys *cached_keys;    /* owned (malloc + mlock) */

    /* 9.8-LF-3: wedged + read_only are atomic so 9.8 wait-free read ops
     * can check them without holding fs->global. `wedged` has two writers:
     * stm_fs_mark_wedged (takes fs->global EX; callers holding no fs lock)
     * and fs_mark_wedged_locked (every path that wedges while it holds
     * fs->global in SH or EX, before it unlocks). Both are sound because
     * `wedged` is a MONOTONE one-way latch (only ever false->true): the
     * release-store is atomic, so a concurrent SH-holder's store is an
     * idempotent same-value write -- no torn write, no lost update, and the
     * reader-side acquire pairing is preserved regardless of writer count.
     * (`read_only` keeps the single-EX-writer discipline.)
     *
     * R171 P3-3: stm_fs_unmount does NOT transition wedged/read_only;
     * it reads them only. Unmount tears the fs down without a wedge
     * transition + without quiescing wait-free readers — the caller
     * MUST ensure no concurrent stm_fs_* calls are in flight before
     * invoking stm_fs_unmount (R171 P0-3, forward-noted to task
     * #1232 R171-followup: "draining" flag + EBR-advance-until-empty
     * loop in unmount). Stratumd's accept-loop shutdown drain
     * provides this quiesce in production; embedded callers must
     * mirror that pattern.
     *
     * Race window vs mark_wedged: a reader's `atomic_load_explicit(
     * acquire)` can return `false` an instant before a wedge-firing
     * write does `store(true, release)`. The reader then proceeds,
     * may touch state about to be declared wedged, and either (a)
     * succeeds on data still coherent or (b) hits a downstream
     * subsystem error that surfaces as some other status. Both
     * outcomes are acceptable — the wedge transition only defines
     * behavior FORWARD from the store. POSIX precedent: stat()
     * concurrent with fs going read-only on disk error returns
     * whatever was true at the syscall boundary. */
    _Atomic(bool) read_only;
    _Atomic(bool) wedged;

    /* An op that can grow the metadata passed its write guard since the
     * last commit that cleared it: the next commit keeps the deletes'
     * reserve (fs_sync_commit). Only a commit under fs->global EX whose
     * caller changes nothing after it clears it -- under SH an op may pass
     * its guard beside a CF-4 C reclaim commit and mutate after it. */
    _Atomic(bool) meta_growing;

    /* (bn) part 2b: the admission epoch (fs_admit_*), under admit_mu.
     * admit_mu is taken under fs->global, inside a span, under the
     * sync's s->lock (the read-hit gate) and above the dataset index's
     * lock and an engine's commit_mu; never the sync's locks under it. */
    pthread_mutex_t        admit_mu;
    uint64_t               admit_epoch;
    bool                   admit_any;     /* a claim was admitted in it, or
                                           * nodes freed: a commit makes room */
    /* The periodic commit (stm_fs_set_commit_interval), under admit_mu.
     * dirty_since: when the oldest change no commit holds was admitted
     * (stm_mono_ns), 0 with none; early: this epoch's claims need more nodes
     * than early_from, so its commit is due at once; dirty_cv: either has
     * just come, or the timer is to stop, or wipe_epoch is set. wipe_epoch: a
     * logout was answered while a reader kept what had been retired up to
     * that EBR epoch from being wiped, which the timer goes on with; 0 with
     * none. */
    uint64_t               dirty_since;
    uint64_t               early_from;
    bool                   early;
    uint64_t               wipe_epoch;
    pthread_cond_t         dirty_cv;
    uint64_t               timer_ns;
    atomic_uint            nameless;      /* creates that wait outside their
                                           * span with an inode allocated that
                                           * nothing names (fs_txn_end_nameless) */
    pthread_t              timer_tid;
    bool                   timer_on, timer_stop;
    stm_status             admit_err;     /* the last epoch's failed read */
    uint64_t               admit_avail;   /* nodes, as the epoch began */
    /* What a rollback's commit frees, which the commit after it finds
     * available: credited against the reserve this epoch keeps. */
    uint64_t               admit_freed;
    stm_sync_stores        admit_stores;
    stm_sync_store_growth  admit_growth;
    fs_admit_trees         admit_engines; /* summed over the entries */
    fs_admit_eng          *admit_eng;
    uint32_t               admit_n, admit_cap;
    fs_iou                *admit_iou;
    uint32_t               admit_iou_n, admit_iou_cap;
    uint32_t              *admit_iou_at;  /* where an inode's lies, plus 1; open addressing,
                                           * twice admit_iou_cap slots, a power of 2 */
    fs_reach_ent           admit_reach[FS_REACH_SLOTS];
    fs_admit_ino          *admit_ino;     /* open addressing, a power of 2 */
    uint32_t               admit_ino_n, admit_ino_cap;
    uint64_t               admit_runs;    /* free runs as the epoch began */
    uint64_t               admit_frag;    /* the engines' frag summed */
    uint64_t               admit_xdrops;  /* the inodes' xdrops summed */
    /* The steps of what deleted snapshots owe that went on, and the generation
     * the last one freed in. Under what excludes a commit. */
    uint64_t               lists_steps, lists_step_gen;
    /* The blocks, sorted, of the tree that a rollback under way makes live: a step in the
     * commits it makes for room frees none of them; and its cold records, whose names a
     * step leaves their chunks. Under fs->global exclusive. */
    const uint64_t        *going_live;
    size_t                 n_going_live;
    const stm_extent_cold_ref *going_live_cold;
    size_t                 n_going_live_cold;

#ifdef STRATUM_BUILD_TESTING_HOOKS
    uint64_t               lists_step_most;     /* 0: as built */
    uint64_t               lists_step_fits;     /* for so many steps, no more */
    uint32_t               lists_step_rounds;
    _Atomic(uint64_t) floored_commits;    /* commits made keeping the reserve */
    /* The reserve a floored commit stood for, owed at the next epoch's
     * start (fs_admit_reset checks it). */
    bool              check_res_armed;
    uint64_t          check_res;
    uint64_t          check_res_stores;   /* of it, what the stores take */
    uint64_t          check_again;        /* nodes of the lists nobody had counted */
    /* The last epoch's whole deletes' reserve fit what it had available:
     * every commit since must keep it so (INV-2). */
    bool              check_inv2_held;
    /* A rollback's priced delete for dataset check_rb_ds, which the next
     * epoch's read of the restored tree must equal. */
    bool              check_rb_armed;
    uint64_t          check_rb_ds, check_rb_res;
    /* fs_testing.h's knobs; they die with the fs, so a test that fails
     * while one is armed cannot leave it to the next. */
    _Atomic(stm_status) free_fail_next;
    stm_fs_orphan_free_hook orphan_free_hook;
    void *orphan_free_hook_arg;
    stm_fs_orphan_step_hook orphan_step_hook;
    void *orphan_step_hook_arg;
    _Atomic(stm_status) name_back_fail_next;
    _Atomic(stm_status) reuse_drop_fail_next;
    _Atomic(stm_status) data_iset_fail_next;
    atomic_uint data_iset_failures;
    stm_fs_free_cleanup_hook free_cleanup_hook;
    void *free_cleanup_hook_arg;
    stm_fs_free_cleanup_hook surplus_hook;
    void *surplus_hook_arg;
    stm_fs_step_gap_hook step_gap_hook;
    void *step_gap_hook_arg;
    stm_fs_xattr_read_gap_hook xattr_read_gap_hook;
    void *xattr_read_gap_hook_arg;
    bool name_to_handle_locked_only;
    stm_fs_handle_commit_hook handle_commit_hook;
    void *handle_commit_hook_arg;
    stm_fs_handle_read_hook handle_read_hook;
    void *handle_read_hook_arg;
    bool listxattr_force_fallback;
    stm_fs_listxattr_fallback_hook listxattr_fallback_hook;
    void *listxattr_fallback_hook_arg;
    _Atomic(stm_status) rename_install_fail_next;
    _Atomic(stm_status) rename_src_drop_fail_next;
    stm_fs_rename_rollback_hook rename_rollback_hook;
    void *rename_rollback_hook_arg;
    stm_fs_rename_walk_hook rename_walk_hook;
    void *rename_walk_hook_arg;
    stm_fs_rollback_committed_hook rollback_committed_hook;
    void *rollback_committed_hook_arg;
    stm_fs_rollback_data_freed_hook rollback_data_freed_hook;
    void *rollback_data_freed_hook_arg;
    stm_fs_rollback_swap_hook rollback_swap_hook;
    void *rollback_swap_hook_arg;
    _Atomic(stm_status) rollback_swap_fail_next;
    stm_status rollback_node_free_fail;
    uint32_t   rollback_node_free_fail_n;  /* device-0 frees to fail */
    uint32_t   rollback_node_free_fail_every, rollback_node_free_seen;
    _Atomic(stm_status) rollback_floors_fail_next;
    uint64_t   rollback_credit;
    bool       rollback_gain_unread_next, rollback_gain_known;
    uint64_t   rollback_gain, rollback_settled;
    bool       rollback_credit_off;
    bool       retire_off;
    _Atomic(stm_status) destroy_commit_fail_next, destroy_drop_fail_next;
    void (*destroy_between_walks_hook)(void *arg);
    void *destroy_between_walks_hook_arg;
    void (*destroy_retire_hook)(void *arg);
    void *destroy_retire_hook_arg;
    stm_fs_write_guard_hook write_guard_hook;
    void *write_guard_hook_arg;
    stm_fs_write_admitted_hook write_admitted_hook;
    void *write_admitted_hook_arg;
    stm_fs_reclaim_hook reclaim_hook;
    void *reclaim_hook_arg;
    stm_fs_reclaim_hook pressure_hook;
    void *pressure_hook_arg;
    stm_fs_pressed_hook pressed_hook;
    void *pressed_hook_arg;
    stm_fs_pressed_hook refused_hook;
    void *refused_hook_arg;
    stm_fs_pressed_hook uncounted_hook;
    void *uncounted_hook_arg;
    stm_fs_pressed_hook none_due_hook;
    void *none_due_hook_arg;
    stm_fs_pressed_hook filled_hook;
    void *filled_hook_arg;
    atomic_uint reclaim_drains;
    stm_fs_fresh_pin_hook fresh_pin_hook;
    void *fresh_pin_hook_arg;
    stm_fs_unlink_judged_hook unlink_judged_hook;
    void *unlink_judged_hook_arg;
    stm_fs_anon_abandon_hook anon_abandon_hook;
    void *anon_abandon_hook_arg;
    stm_fs_name_read_hook name_read_hook;
    void *name_read_hook_arg;
    stm_fs_buffer_insert_hook buffer_insert_hook;
    void *buffer_insert_hook_arg;
    _Atomic(stm_status) fail_drains;
    atomic_uint fail_drains_skip;    /* drain writes run before it */
    _Atomic(uint64_t) fail_drains_ino;  /* 0: any inode's */
    atomic_uint timer_tries, timer_commits, timer_shut_out, timer_put_off, timer_left;
    atomic_uint timer_early, timer_drains;
    void (*drained_hook)(size_t files, void *arg);
    void *drained_hook_arg;
    void (*drains_hook)(void *arg);
    void *drains_hook_arg;
    void (*_Atomic wiped_hook)(void *arg);
    void *wiped_hook_arg;
    _Atomic(uint64_t) wipe_wait_ns;  /* 0: FS_WIPE_WAIT_NS */
    atomic_int  fail_new_root;       /* stm_status, once */
    atomic_uint refuse_admits;       /* admissions to refuse, each once */
    atomic_uint refuse_spends;       /* the same of drains that claim anew */
    atomic_uint refuse_ops;          /* ... and after the commit too */
    atomic_uint refuse_in_span;      /* ... of those made inside a span */
    atomic_uint refuse_migrate_asks; /* cold migrate gate asks to refuse */
    _Atomic(stm_status) fail_debt;   /* answer of dataset fail_debt_ds's debt reads */
    _Atomic(uint64_t) fail_debt_ds;
    void (*promote_step_hook)(uint64_t ino, uint64_t got, void *arg);
    void *promote_step_hook_arg;
    bool inline_in_sealed_for_test;
    bool nothing_inline_for_test;
    uint64_t iou_looks;              /* entries read by fs_iou_find; under admit_mu */
    bool clone_of_sealed_for_test;
#endif
};

/* Guard macros. The lock-holding variants (FS_GUARD_READ / FS_GUARD_WRITE)
 * MUST be called while holding fs->global (EX or SH). On the refusal path
 * they UNLOCK fs->global and return from the enclosing function. The
 * caller's happy path is responsible for its own unlock; the guard only
 * takes ownership of the unlock when it bails.
 *
 * The same stm_rwlock_unlock() call works for both SH and EX holders,
 * so the guard composes with EITHER the pre-PARALLEL-3 EX (wrlock) sites
 * or the new SH (rdlock) per-inode-op sites.
 *
 * R7e-P0-1: a prior revision returned without unlocking, which turned
 * the very next acquisition (from any API, including unmount) into a
 * deadlock — the bug that the removed RO/wedged end-to-end tests had
 * been tripping over and that was misdiagnosed as a POSIX-bdev thread-
 * pool hang.
 *
 * 9.8-LF-3 adds FS_GUARD_READ_LOCKLESS for the wait-free read path: no
 * rwlock acquired; checks fs->wedged via atomic acquire-load. Used by the
 * 21 pure-read ops that drop fs->global SH per the design doc §7.1.    */
#define FS_GUARD_READ(fs) do {                                             \
    if (atomic_load_explicit(&(fs)->wedged, memory_order_acquire)) {       \
        stm_rwlock_unlock(&(fs)->global);                              \
        return STM_EWEDGED;                                                \
    }                                                                      \
} while (0)

#define FS_GUARD_WRITE_NOGROW(fs) do {                                     \
    if (atomic_load_explicit(&(fs)->wedged, memory_order_acquire)) {       \
        stm_rwlock_unlock(&(fs)->global);                              \
        return STM_EWEDGED;                                                \
    }                                                                      \
    if (atomic_load_explicit(&(fs)->read_only, memory_order_acquire)) {    \
        stm_rwlock_unlock(&(fs)->global);                              \
        return STM_EROFS;                                                  \
    }                                                                      \
    fs_claim_begin(fs);                                                    \
} while (0)

/* The guard of an op that can grow the metadata. Only an op that cannot
 * (unlink, rmdir, removexattr, a free, a snapshot's delete, a release, a
 * dataset's destroy, a key's eviction, the commit itself) takes the _NOGROW form,
 * so an op not sorted defaults to keeping the deletes' reserve; a delete in a
 * dataset a snapshot shares still marks (fs_mark_if_shared), and an op that
 * writes its own guard calls fs_mark_growing. */
#define FS_GUARD_WRITE(fs) do {                                            \
    FS_GUARD_WRITE_NOGROW(fs);                                             \
    fs_mark_growing(fs);                                                   \
} while (0)

/* ------------------------------------------------------------------ */
/* (bn) part 2b: admission on device 0's bootstrap, where every        */
/* metadata tree reserves.                                              */
/*                                                                      */
/* Every op that writes engine messages or grows a store claims, before */
/* it mutates, an upper bound on what it adds (fs_claim, fs_claim_store)*/
/* and has it admitted (fs_txn_begin_claim, fs_admit) only while what   */
/* the next commit may then write -- each engine's                      */
/* stm_btree_engine_commit_bound over its debt as the epoch began plus  */
/* the epoch's claims, and each store's (stm_sync_meta_price) -- fits   */
/* what device 0's bootstrap had available when the epoch began, and    */
/* when the commit is a growing one leaves the deletes' reserve to the  */
/* commit after it. An epoch is the                                     */
/* span between two commits. A claim never straddles a commit: every    */
/* mutation sits in an fs->txn span, which a commit waits out, and a    */
/* claim is admitted when its span begins (or under fs->global EX); an  */
/* op whose later span finds the epoch moved claims its whole bound     */
/* again. A refused admission commits, which starts an epoch with the   */
/* debt flushed and the space it superseded back, and asks again; still */
/* refused, it commits on while freed runs of before wait for a sweep,  */
/* which gives nodes back; then the op answers STM_ENOSPC before it     */
/* mutates.                                                             */
/* ------------------------------------------------------------------ */

/* A minimal delete: unlinking a name whose inode has no xattr and no
 * extent writes its dirent tombstone, the inode's unlink and free, and
 * the parent's stamp (a survivor's stamp instead of the free). Since vote
 * 186 the tombstone is mostly a delete (the record goes) and a freed
 * inode's record is retired (deleted) after its free unless it is the
 * dataset's highest: a delete spends an unused put claim (fs_admit_check),
 * and a freed inode leaves the survivor's stamp unused, so the puts cover
 * them. */
#define FS_DELETE_MIN_PUTS   4u
/* The dead tombstones an fs unlink or xattr remove trims past its own
 * record's delete, claimed as deletes (stm_dirent_unlink_bounded). With
 * a 64-bit name hash a trim needs a collision; more than the cap stay,
 * dead and harmless. */
#define FS_UNLINK_TRIMS      2u
/* The left orphans an op in their dataset looks at after its own work
 * (fs_sweep_after), and how many one the pool had no room for frees, or
 * finds it cannot free, before each new try: each of the latter may have
 * cost a commit. */
#define FS_SWEEP_EACH        2u
#define FS_SWEEP_FULL        64u
_Static_assert(FS_SWEEP_FULL <= STM_INODE_LEFT_MAX,
               "a sweep that gives up would leave orphans it never tried");
/* A name's install: its record and a tombstone on every slot of its
 * probe chain the walk passed (stm_dirent_alloc). */
#define FS_DIRENT_ALLOC_PUTS STM_DIRENT_PROBE_MAX
/* Leaf bytes of one extent record insert, and an upper bound for every
 * other small record (an inode's 256 bytes, a dirent's at most 287, an
 * xattr tombstone) under any key the message path accepts. */
#define FS_EXTENT_PUT_BYTES \
    stm_btree_engine_leaf_bytes(STM_EXTENT_RECORD_KEY_BYTES, \
                                STM_EXTENT_RECORD_VALUE_BYTES)
#define FS_NS_PUT_BYTES \
    stm_btree_engine_leaf_bytes(STM_BTNODE_MSG_KEY_MAX, \
                                2u * STM_INODE_SIZE_BYTES)
#define FS_CLAIM_DS_MAX      4u
#define FS_CLAIM_INO_MAX     4u
#define FS_ADMIT_ENG_MAX     (FS_CLAIM_DS_MAX + FS_CLAIM_INO_MAX)

typedef struct {
    uint64_t               ds;
    stm_btree_engine_claim c;
} fs_claim_ent;

/* The calling op's claim; begun at its guard (fs_claim_begin). */
typedef struct {
    stm_fs               *fs;
    bool                  growing;
    uint64_t              epoch;          /* of its last admission; 0: none */
    uint64_t              reach_epoch;    /* its reaches were read in; 0: none */
    uint32_t              n;
    fs_claim_ent          total[FS_CLAIM_DS_MAX];
    fs_claim_ent          pending[FS_CLAIM_DS_MAX];
    uint32_t              nx;
    fs_ext_claim          xtotal[FS_CLAIM_INO_MAX];
    fs_ext_claim          xpending[FS_CLAIM_INO_MAX];
    stm_sync_store_growth store_total;
    stm_sync_store_growth store_pending;
} fs_op_claim;

static _Thread_local fs_op_claim fs_claim_here;

static uint64_t fs_sat_add(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static uint64_t fs_sat_mul(uint64_t a, uint64_t b)
{
    return (b != 0 && a > UINT64_MAX / b) ? UINT64_MAX : a * b;
}

static void fs_engine_claim_add(stm_btree_engine_claim *to,
                                const stm_btree_engine_claim *c)
{
    uint64_t msgs  = fs_sat_add(c->puts, c->dels);
    uint64_t reach = (c->reach != 0 && c->reach < msgs) ? c->reach : msgs;
    to->puts      = fs_sat_add(to->puts, c->puts);
    to->dels      = fs_sat_add(to->dels, c->dels);
    to->spill     = fs_sat_add(to->spill, c->spill);
    to->put_bytes = fs_sat_add(to->put_bytes, c->put_bytes);
    to->reach     = fs_sat_add(to->reach, reach);
}

static void fs_store_growth_add(stm_sync_store_growth *to,
                                const stm_sync_store_growth *g)
{
    to->data_pieces    = fs_sat_add(to->data_pieces, g->data_pieces);
    to->data_drops     = fs_sat_add(to->data_drops, g->data_drops);
    to->data_frees     = fs_sat_add(to->data_frees, g->data_frees);
    to->chunks         = fs_sat_add(to->chunks, g->chunks);
    to->trees          = fs_sat_add(to->trees, g->trees);
    to->tree_drops     = fs_sat_add(to->tree_drops, g->tree_drops);
    to->datasets       = fs_sat_add(to->datasets, g->datasets);
    to->dataset_edits  = fs_sat_add(to->dataset_edits, g->dataset_edits);
    to->clones         = fs_sat_add(to->clones, g->clones);
    to->snapshots      = fs_sat_add(to->snapshots, g->snapshots);
    to->snapshot_edits = fs_sat_add(to->snapshot_edits, g->snapshot_edits);
    to->list_takes     = fs_sat_add(to->list_takes, g->list_takes);
    to->list_leaves    = fs_sat_add(to->list_leaves, g->list_leaves);
    to->keys           = fs_sat_add(to->keys, g->keys);
    to->key_edits      = fs_sat_add(to->key_edits, g->key_edits);
}

static void fs_claim_begin(stm_fs *fs)
{
    memset(&fs_claim_here, 0, sizeof fs_claim_here);
    fs_claim_here.fs = fs;
}

/* Drop what the op claimed, as after a commit it waited for: what it
 * goes on to do claims afresh. */
static void fs_claim_restart(stm_fs *fs)
{
    bool growing = fs_claim_here.fs == fs && fs_claim_here.growing;
    fs_claim_begin(fs);
    fs_claim_here.growing = growing;
}

/* The op may grow the metadata: its admissions keep the deletes' reserve. */
static inline void fs_mark_growing(stm_fs *fs)
{
    if (fs_claim_here.fs != fs) fs_claim_begin(fs);
    fs_claim_here.growing = true;
}

static fs_op_claim *fs_claim_mine(stm_fs *fs)
{
    if (fs_claim_here.fs != fs) fs_claim_begin(fs);
    return &fs_claim_here;
}

/* Record that the op may add `c` to dataset `ds`'s engine. */
static stm_status fs_claim(stm_fs *fs, uint64_t ds,
                           const stm_btree_engine_claim *c)
{
    fs_op_claim *oc = fs_claim_mine(fs);
    uint32_t i = 0;
    while (i < oc->n && oc->total[i].ds != ds) i++;
    if (i == oc->n) {
        if (oc->n == FS_CLAIM_DS_MAX) return STM_ERANGE;
        memset(&oc->total[i], 0, sizeof oc->total[i]);
        memset(&oc->pending[i], 0, sizeof oc->pending[i]);
        oc->total[i].ds = oc->pending[i].ds = ds;
        oc->n++;
    }
    fs_engine_claim_add(&oc->total[i].c, c);
    fs_engine_claim_add(&oc->pending[i].c, c);
    return STM_OK;
}

static void fs_claim_store(stm_fs *fs, const stm_sync_store_growth *g)
{
    fs_op_claim *oc = fs_claim_mine(fs);
    fs_store_growth_add(&oc->store_total, g);
    fs_store_growth_add(&oc->store_pending, g);
}

/* The spill blocks one xattr record can have: a replaced or removed one lets go
 * of them beside the nodes of its tree. */
static uint64_t fs_xattr_spill_most(void)
{
    return stm_btree_engine_spill_blocks(
        STM_XATTR_RECORD_KEY_BYTES,
        STM_XATTR_RECORD_FIXED_BYTES + STM_XATTR_NAME_MAX + STM_XATTR_VALUE_MAX);
}

/* Record that the op may replace or remove `n` xattr records. */
static void fs_claim_xattrs_gone(stm_fs *fs, uint64_t n)
{
    const stm_sync_store_growth g = {
        .tree_drops = fs_sat_mul(n, fs_xattr_spill_most()),
    };
    fs_claim_store(fs, &g);
}

/* Whether the op claimed anything since its last admission. */
static bool fs_claim_pending(const fs_op_claim *oc)
{
    static const stm_btree_engine_claim zc;
    static const stm_sync_store_growth zg;
    for (uint32_t i = 0; i < oc->n; i++)
        if (memcmp(&oc->pending[i].c, &zc, sizeof zc) != 0) return true;
    for (uint32_t i = 0; i < oc->nx; i++) {
        const fs_ext_claim *x = &oc->xpending[i];
        if (x->puts || x->frag || x->pieces || x->dels || x->drops)
            return true;
    }
    return memcmp(&oc->store_pending, &zg, sizeof zg) != 0;
}

/* Add extent claim x to `to` (same inode): its reach at most its
 * messages, its record count the least of one epoch's. */
static void fs_ext_add(fs_ext_claim *to, const fs_ext_claim *x)
{
    uint64_t msgs = fs_sat_add(fs_sat_add(x->puts, x->frag), x->dels);
    uint64_t reach = (x->reach != 0u && x->reach < msgs) ? x->reach : msgs;
    to->puts   = fs_sat_add(to->puts, x->puts);
    to->frag   = fs_sat_add(to->frag, x->frag);
    to->pieces = fs_sat_add(to->pieces, x->pieces);
    to->dels   = fs_sat_add(to->dels, x->dels);
    to->drops  = fs_sat_add(to->drops, x->drops);
    to->reach  = fs_sat_add(to->reach, reach);
    if (x->recs_epoch != 0u) {
        if (to->recs_epoch != x->recs_epoch) {
            to->recs = x->recs;
            to->recs_epoch = x->recs_epoch;
        } else if (x->recs < to->recs) {
            to->recs = x->recs;
        }
    }
}

static void fs_delete_min_claim(stm_btree_engine_claim *c)
{
    memset(c, 0, sizeof *c);
    c->puts      = FS_DELETE_MIN_PUTS;
    c->dels      = FS_UNLINK_TRIMS;
    c->put_bytes = FS_DELETE_MIN_PUTS * FS_NS_PUT_BYTES;
}

/* Of `frag` claimed pieces past a call's first, the most that can land:
 * each takes a whole free run, and an epoch makes none that was not
 * admitted (fs_admit_split_locked). Caller holds admit_mu. */
static uint64_t fs_admit_frag_eff(const stm_fs *fs, uint64_t frag)
{
    return frag < fs->admit_runs ? frag : fs->admit_runs;
}

/* What engine e's claims can add: its extent pieces past the first
 * capped by the free runs, its extent deletes by their inodes' records.
 * Caller holds admit_mu. */
static stm_btree_engine_claim fs_admit_eng_eff(const stm_fs *fs,
                                               const fs_admit_eng *e)
{
    stm_btree_engine_claim c = e->claims;
    uint64_t f = fs_admit_frag_eff(fs, e->frag);
    c.puts      = fs_sat_add(c.puts, f);
    c.put_bytes = fs_sat_add(c.put_bytes, fs_sat_mul(f, FS_EXTENT_PUT_BYTES));
    c.dels      = fs_sat_add(c.dels, e->xdels);
    uint64_t msgs = fs_sat_add(c.puts, c.dels);
    if (c.reach > msgs) c.reach = msgs;
    return c;
}

/* A minimal delete's nodes in a tree of debt `snap` after a commit of
 * claims `c`. A tree no op of the epoch writes commits nothing (an idle
 * engine), so messages an older pool left at rest are still there after:
 * the delete then pays their drain too. */
static uint64_t fs_delete_price(const stm_btree_engine_debt *snap,
                                const stm_btree_engine_claim *c)
{
    stm_btree_engine_claim mn;
    stm_btree_engine_debt after;
    fs_delete_min_claim(&mn);
    stm_btree_engine_debt_after(snap, c, &after);
    uint64_t res = stm_btree_engine_commit_bound(&after, &mn);
    uint64_t kept = stm_btree_engine_commit_bound(snap, &mn);
    return kept > res ? kept : res;
}

/* An entry whose debt did not read admits nothing, so no op writes its
 * tree and its engine commits idle: no node read, none written. So does
 * a tree nothing wrote since its last commit and no op of the epoch
 * claims (messages an older pool left at rest stay there), and an
 * unrooted tree no op writes stays unrooted (the dataset index skips it
 * at commit, stm_btree_engine_untouched): either costs the commit no
 * node. Caller holds admit_mu. */
static void fs_admit_eng_refresh(const stm_fs *fs, fs_admit_eng *e)
{
    if (e->err != STM_OK) {
        e->bound = 0;           /* res: what fs_admit_reset carried */
        return;
    }
    stm_btree_engine_claim c = fs_admit_eng_eff(fs, e);
    e->bound = stm_btree_engine_commit_bound(&e->snap, &c);
    if (c.puts == 0 && c.dels == 0 && c.spill == 0 && e->snap.n_put == 0 &&
        e->snap.n_del == 0 && e->snap.spill == 0)
        e->bound = 0;
    e->res = fs_delete_price(&e->snap, &c);
}

/* The delete of a snapshot marks its record and gives the one after it another
 * predecessor. It adds nothing, so it may use the deletes' reserve. */
static const stm_sync_store_growth fs_snap_delete_growth = {
    .snapshot_edits = 2u,
};

/* A step of at most `most` entries deleted snapshots owe (stm_snapshot_collect):
 * what lies in one place of the tree lies in leaves side by side, and each place
 * may be the last of another snapshot. It adds nothing either. */
static stm_sync_store_growth fs_lists_step_growth(uint64_t most)
{
    const uint64_t places = 1u + most / STM_SNAP_COLLECT_PLACE;
    return (stm_sync_store_growth){
        .data_frees  = most, .snapshot_edits = places,
        .list_takes  = most, .list_leaves    = 2u * places,
    };
}

/* The most a commit's step takes, and the least, which the reserve holds. */
#define FS_LISTS_STEP_MOST   8192u
#define FS_LISTS_STEP_LEAST  64u

/* A clone's destroy drops any number of records, takes out its own and its keys,
 * and gives its origin snapshot's hold back. While it stands that snapshot
 * cannot go, and a delete in either dataset grows the area, so it may be all
 * that can give room back: the reserve holds it whatever it drops. */
static stm_sync_store_growth fs_clone_destroy_growth(const stm_sync_stores *z)
{
    return (stm_sync_store_growth){
        .data_frees = UINT64_MAX, .dataset_edits = 1u, .snapshot_edits = 1u,
        .key_edits = z->most_keys,
    };
}

/* What the trees let go of in a commit that writes at most `nodes` of theirs: each
 * node written takes the place of one, and of the neighbours it joins, one on each
 * side. (It goes on past those while it is low, over neighbours lower still; the
 * entry this is priced at is the longest there is, and a node's takes little more
 * than half of that.) */
static uint64_t fs_tree_drops(uint64_t nodes)
{
    return fs_sat_mul(nodes, 3u);
}

/* What the stores take of a minimal delete's commit over `z`: its tree's root,
 * the at most `nodes` nodes it writes there, and an extent record with each of
 * its deletes, as a step of an orphan's free drops. */
static uint64_t fs_delete_stores_price(const stm_sync_stores *z, uint64_t nodes)
{
    const stm_sync_store_growth g = {
        .data_drops = FS_UNLINK_TRIMS, .trees = 1u,
        .tree_drops = fs_tree_drops(nodes),
    };
    stm_sync_store_price p;
    stm_sync_meta_price(z, &g, &p);
    return p.writes;
}

/* The nodes a minimal delete writes in the dataset where it costs most. Caller
 * holds admit_mu. */
static uint64_t fs_admit_res_most(const stm_fs *fs)
{
    uint64_t worst = 0;
    for (uint32_t i = 0; i < fs->admit_n; i++)
        if (fs->admit_eng[i].res > worst) worst = fs->admit_eng[i].res;
    return worst;
}

/* The deletes' reserve, with the stores as `z`: what a commit takes that
 * makes a minimal delete in any dataset (an unrooted one writes nothing until
 * an op roots it), a snapshot's or the least step of what a deleted one owes
 * where there is one, or a clone's destroy where there is one. What may use it
 * adds nothing to a store, so however many go, the reserve is there for the
 * next. Caller holds admit_mu. */
static uint64_t fs_admit_reserve(const stm_fs *fs, const stm_sync_stores *z)
{
    uint64_t worst = fs_admit_res_most(fs);
    worst = fs_sat_add(worst, fs_delete_stores_price(z, worst));
    if (z->views != 0u) {
        const stm_sync_store_growth g = fs_lists_step_growth(FS_LISTS_STEP_LEAST);
        stm_sync_store_price p;
        stm_sync_meta_price(z, &fs_snap_delete_growth, &p);
        if (p.writes > worst) worst = p.writes;
        stm_sync_meta_price(z, &g, &p);
        if (p.writes > worst) worst = p.writes;
    }
    if (z->clones != 0u) {
        const stm_sync_store_growth g = fs_clone_destroy_growth(z);
        stm_sync_store_price p;
        stm_sync_meta_price(z, &g, &p);
        if (p.writes > worst) worst = p.writes;
    }
    return worst;
}

/* The stores' part of the commit that takes `g` and the trees `t`, beside the
 * extent pieces past the first and the drops as the epoch counts them. Caller
 * holds admit_mu. */
static void fs_admit_growth_all(const stm_fs *fs,
                                const stm_sync_store_growth *g,
                                const fs_admit_trees *t,
                                stm_sync_store_growth *out)
{
    *out = *g;
    out->data_pieces = fs_sat_add(out->data_pieces,
                                  fs_admit_frag_eff(fs, fs->admit_frag));
    out->data_drops  = fs_sat_add(out->data_drops, fs->admit_xdrops);
    out->trees       = fs_sat_add(out->trees, t->trees);
    out->tree_drops  = fs_sat_add(out->tree_drops, fs_tree_drops(t->nodes));
}

static void fs_admit_price(const stm_fs *fs, const stm_sync_store_growth *g,
                           const fs_admit_trees *t, stm_sync_store_price *out)
{
    stm_sync_store_growth all;
    fs_admit_growth_all(fs, g, t, &all);
    stm_sync_meta_price(&fs->admit_stores, &all, out);
}

/* The nodes that a commit which takes `g` and the trees `t` has to find
 * available, a growing one with the deletes' reserve that it leaves the next.
 * What it writes of a store in the place of a node, the next commit finds free
 * but for the growth; of the trees nothing is counted back, as a snapshot may
 * keep all of it. Off the reserve goes what a rollback's commit frees
 * (admit_freed), which it cannot take itself and the next one finds. Caller
 * holds admit_mu. */
static uint64_t fs_admit_need(const stm_fs *fs, const stm_sync_store_growth *g,
                              const fs_admit_trees *t, bool growing)
{
    stm_sync_store_price p;
    fs_admit_price(fs, g, t, &p);
    const uint64_t takes = fs_sat_add(t->nodes, p.writes);
    if (!growing) return takes;
    const uint64_t left = fs_sat_add(fs_sat_add(t->nodes, p.grows),
                                     fs_admit_reserve(fs, &p.after));
    const uint64_t keeps = left > fs->admit_freed ? left - fs->admit_freed : 0u;
    return keeps > takes ? keeps : takes;
}

static bool fs_admit_fits(const stm_fs *fs, const stm_sync_store_growth *g,
                          const fs_admit_trees *t, bool growing)
{
    return fs_admit_need(fs, g, t, growing) <= fs->admit_avail;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
#define FS_TIMER_COUNT(what) (void)atomic_fetch_add(&fs->what, 1u)
#else
#define FS_TIMER_COUNT(what) (void)0
#endif

/* The epoch's commit is due before its time once the claims need half of the
 * nodes that they may: so the timer makes the room beside the ops, before one
 * is refused and makes it with all others shut out. And once they need
 * FS_EARLY_NODES, 128 MiB (docs/ARCHITECTURE.md 3.7.1), which bounds what one
 * commit writes while others wait. Claims are the worst case, and an epoch's
 * first changes claim the most, so half of the nodes are fewer than half of
 * the changes: a third in a large pool. Where there are not even
 * FS_EARLY_LEAST nodes, some hundred new files fill an epoch: a refused op has
 * no more than those to write, and more commits would cost more than they
 * save. */
#define FS_EARLY_NODES (UINT64_C(128) * 1024u * 1024u / STM_BTREE_ENGINE_NODE_SIZE)
#define FS_EARLY_LEAST 1024u

/* Where that is, of an epoch without a claim. Caller holds admit_mu. */
static uint64_t fs_admit_early_from(const stm_fs *fs)
{
    const uint64_t none = fs_admit_need(fs, &fs->admit_growth, &fs->admit_engines, true);
    const uint64_t room = none < fs->admit_avail ? fs->admit_avail - none : 0u;
    if (room < FS_EARLY_LEAST) return UINT64_MAX;
    return fs_sat_add(none, room / 2u < FS_EARLY_NODES ? room / 2u : FS_EARLY_NODES);
}

/* `was` out of the sums and `now` in; either may be NULL. */
static void fs_admit_trees_move(fs_admit_trees *t, const fs_admit_eng *was,
                                const fs_admit_eng *now)
{
    if (was) {
        t->nodes -= was->bound;
        t->trees -= was->bound != 0u;
    }
    if (now) {
        t->nodes = fs_sat_add(t->nodes, now->bound);
        t->trees += now->bound != 0u;
    }
}

/* Caller holds admit_mu. */
static fs_admit_eng *fs_admit_find(stm_fs *fs, uint64_t ds)
{
    for (uint32_t i = 0; i < fs->admit_n; i++)
        if (fs->admit_eng[i].ds == ds) return &fs->admit_eng[i];
    return NULL;
}

/* Read dataset `ds`'s engine debt, opening the engine. */
static stm_status fs_admit_debt(stm_fs *fs, uint64_t ds,
                                stm_btree_engine_debt *out)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    stm_status fail = atomic_load_explicit(&fs->fail_debt, memory_order_acquire);
    if (fail != STM_OK && atomic_load_explicit(&fs->fail_debt_ds,
                                               memory_order_relaxed) == ds)
        return fail;
#endif
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    stm_btree_engine *eng = NULL;
    if (!didx) return STM_EINVAL;
    stm_status s = stm_dataset_index_get_engine(didx, ds, &eng);
    if (s != STM_OK) return s;
    return stm_btree_engine_debt_get(eng, out);
}

/* Caller holds admit_mu. A dataset no epoch has seen yet (created in
 * this one) gets its entry from its engine as it stands. */
static stm_status fs_admit_entry(stm_fs *fs, uint64_t ds, fs_admit_eng **out)
{
    fs_admit_eng *e = fs_admit_find(fs, ds);
    if (e) { *out = e; return STM_OK; }
    if (fs->admit_n == fs->admit_cap) {
        uint32_t cap = fs->admit_cap ? fs->admit_cap * 2u : 16u;
        fs_admit_eng *ne = realloc(fs->admit_eng, (size_t)cap * sizeof *ne);
        if (!ne) return STM_ENOMEM;
        fs->admit_eng = ne;
        fs->admit_cap = cap;
    }
    e = &fs->admit_eng[fs->admit_n];
    memset(e, 0, sizeof *e);
    e->ds = ds;
    stm_status s = fs_admit_debt(fs, ds, &e->snap);
    if (s != STM_OK) return s;
    fs_admit_eng_refresh(fs, e);
    fs_admit_trees_move(&fs->admit_engines, NULL, e);
    fs->admit_n++;
    *out = e;
    return STM_OK;
}

/* The inode table's home slot of (ds, ino) in `cap` (a power of 2). */
static size_t fs_admit_ino_slot(uint64_t ds, uint64_t ino, uint32_t cap)
{
    uint64_t h = (ds * UINT64_C(0x9E3779B97F4A7C15)) ^
                 (ino * UINT64_C(0xC2B2AE3D27D4EB4F));
    h ^= h >> 29;
    return (size_t)(h & (uint64_t)(cap - 1u));
}

/* The epoch holds a change that the next commit writes, and that the timer
 * commits where nobody asks for one. Caller holds admit_mu. */
static void fs_dirty_mark_locked(stm_fs *fs)
{
    if (fs->dirty_since != 0u) return;
    fs->dirty_since = stm_mono_ns() | 1u;       /* 0 says none */
    pthread_cond_signal(&fs->dirty_cv);
}

/* The same of a claim. */
static void fs_admit_mark_locked(stm_fs *fs)
{
    fs->admit_any = true;
    fs_dirty_mark_locked(fs);
}

/* Where no commit runs: one that has not taken the change would end its mark. */
void stm_fs_note_change(stm_fs *fs)
{
    if (!fs) return;
    stm_rwlock_rdlock(&fs->global);
    stm_rwlock_rdlock(&fs->txn);
    pthread_mutex_lock(&fs->admit_mu);
    fs_dirty_mark_locked(fs);
    pthread_mutex_unlock(&fs->admit_mu);
    stm_rwlock_unlock(&fs->txn);
    stm_rwlock_unlock(&fs->global);
}

/* Caller holds admit_mu. */
static fs_admit_ino *fs_admit_ino_find(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    if (fs->admit_ino_cap == 0u) return NULL;
    uint32_t mask = fs->admit_ino_cap - 1u;
    for (size_t i = fs_admit_ino_slot(ds, ino, fs->admit_ino_cap); ;
         i = (i + 1u) & mask) {
        fs_admit_ino *a = &fs->admit_ino[i];
        if (!a->used) return NULL;
        if (a->ds == ds && a->ino == ino) return a;
    }
}

/* Room for `more` new inodes with the table at most half full; it moves
 * only here. Caller holds admit_mu. */
static stm_status fs_admit_ino_room(stm_fs *fs, uint32_t more)
{
    if (more == 0u) return STM_OK;
    uint64_t want = (uint64_t)fs->admit_ino_n + more;
    if (fs->admit_ino_cap != 0u && want * 2u <= fs->admit_ino_cap)
        return STM_OK;
    uint64_t cap = fs->admit_ino_cap ? fs->admit_ino_cap : 64u;
    while (want * 2u > cap) cap *= 2u;
    if (cap > (uint64_t)UINT32_MAX / 2u) return STM_ENOMEM;
    fs_admit_ino *nt = calloc((size_t)cap, sizeof *nt);
    if (!nt) return STM_ENOMEM;
    for (uint32_t i = 0; i < fs->admit_ino_cap; i++) {
        const fs_admit_ino *a = &fs->admit_ino[i];
        if (!a->used) continue;
        size_t j = fs_admit_ino_slot(a->ds, a->ino, (uint32_t)cap);
        while (nt[j].used) j = (j + 1u) & (size_t)(cap - 1u);
        nt[j] = *a;
    }
    free(fs->admit_ino);
    fs->admit_ino = nt;
    fs->admit_ino_cap = (uint32_t)cap;
    return STM_OK;
}

/* The entry of x's inode, new (*fresh) if it has none: then its record
 * count is x's, when x counted them in this epoch. Counted before any
 * claim on the inode was admitted in it, they are every record it has as
 * this first one is: a record joins only by a put an admitted claim
 * names. Caller holds admit_mu and made room. */
static fs_admit_ino *fs_admit_ino_get(stm_fs *fs, const fs_ext_claim *x,
                                      bool *fresh)
{
    uint32_t mask = fs->admit_ino_cap - 1u;
    size_t i = fs_admit_ino_slot(x->ds, x->ino, fs->admit_ino_cap);
    for (; fs->admit_ino[i].used; i = (i + 1u) & mask) {
        if (fs->admit_ino[i].ds == x->ds && fs->admit_ino[i].ino == x->ino) {
            *fresh = false;
            return &fs->admit_ino[i];
        }
    }
    fs_admit_ino *a = &fs->admit_ino[i];
    memset(a, 0, sizeof *a);
    a->used  = true;
    a->ds    = x->ds;
    a->ino   = x->ino;
    a->recs0 = (x->recs_epoch != 0u && x->recs_epoch == fs->admit_epoch)
             ? x->recs : UINT64_MAX;
    fs->admit_ino_n++;
    *fresh = true;
    return a;
}

/* What inode a's extent deletes and drops count: each removes a record
 * it had as it was first admitted or one put on it since, of which the
 * pieces past a call's first are at most the free runs. Caller holds
 * admit_mu. */
static void fs_admit_ino_cap(const stm_fs *fs, fs_admit_ino *a)
{
    uint64_t cap = a->recs0 == UINT64_MAX ? UINT64_MAX
                 : fs_sat_add(fs_sat_add(a->recs0, a->puts),
                              fs_admit_frag_eff(fs, a->frag));
    a->xdels  = a->dels  < cap ? a->dels  : cap;
    a->xdrops = a->drops < cap ? a->drops : cap;
}

/* Recount everything the free runs cap, after they changed. Caller holds
 * admit_mu. */
static void fs_admit_recap_locked(stm_fs *fs)
{
    for (uint32_t i = 0; i < fs->admit_n; i++) fs->admit_eng[i].xdels = 0;
    fs->admit_xdrops = 0;
    for (uint32_t i = 0; i < fs->admit_ino_cap; i++) {
        fs_admit_ino *a = &fs->admit_ino[i];
        if (!a->used) continue;
        fs_admit_ino_cap(fs, a);
        fs_admit_eng *e = fs_admit_find(fs, a->ds);
        if (e) e->xdels = fs_sat_add(e->xdels, a->xdels);
        fs->admit_xdrops = fs_sat_add(fs->admit_xdrops, a->xdrops);
    }
    fs_admit_trees t = { 0 };
    for (uint32_t i = 0; i < fs->admit_n; i++) {
        fs_admit_eng_refresh(fs, &fs->admit_eng[i]);
        fs_admit_trees_move(&t, NULL, &fs->admit_eng[i]);
    }
    fs->admit_engines = t;
}

/* Admit plain claims src[0..n) (distinct datasets), extent claims
 * xs[0..nx) (distinct inodes) and store growth `sg` in this epoch, all
 * or none; a growing admission keeps the deletes' reserve, as does any
 * once one growing claim is in. stale_reach: the claims' reaches were
 * read in another epoch, so each message counts. Caller holds admit_mu. */
static stm_status fs_admit_claims_locked(stm_fs *fs, const fs_claim_ent *src,
                                         uint32_t n, const fs_ext_claim *xs,
                                         uint32_t nx,
                                         const stm_sync_store_growth *sg,
                                         bool growing, bool stale_reach)
{
    if (fs->admit_err != STM_OK) return fs->admit_err;
    growing = growing ||
        atomic_load_explicit(&fs->meta_growing, memory_order_relaxed);

    /* Every entry first: adding one may move its table. */
    uint64_t dss[FS_ADMIT_ENG_MAX];
    uint32_t nd = 0;
    for (uint32_t i = 0; i < n + nx; i++) {
        uint64_t ds = i < n ? src[i].ds : xs[i - n].ds;
        uint32_t k = 0;
        while (k < nd && dss[k] != ds) k++;
        if (k < nd) continue;
        fs_admit_eng *e = NULL;
        stm_status s = fs_admit_entry(fs, ds, &e);
        if (s == STM_OK) s = e->err;
        if (s != STM_OK) return s;
        dss[nd++] = ds;
    }
    stm_status s = fs_admit_ino_room(fs, nx);
    if (s != STM_OK) return s;

    /* Apply, keeping what to put back on a refusal. */
    fs_admit_eng *ents[FS_ADMIT_ENG_MAX], keep[FS_ADMIT_ENG_MAX];
    for (uint32_t k = 0; k < nd; k++) {
        ents[k] = fs_admit_find(fs, dss[k]);
        if (!ents[k]) return STM_EINVAL;    /* entered above */
        keep[k] = *ents[k];
    }
    fs_admit_eng *of[FS_ADMIT_ENG_MAX];     /* each claim's entry */
    for (uint32_t i = 0; i < n + nx; i++) {
        of[i] = fs_admit_find(fs, i < n ? src[i].ds : xs[i - n].ds);
        if (!of[i]) return STM_EINVAL;
    }
    fs_admit_ino *inos[FS_CLAIM_INO_MAX], ikeep[FS_CLAIM_INO_MAX];
    bool fresh[FS_CLAIM_INO_MAX];
    uint64_t keep_frag = fs->admit_frag, keep_xdrops = fs->admit_xdrops;
    stm_sync_store_growth g = fs->admit_growth;
    fs_store_growth_add(&g, sg);
    for (uint32_t i = 0; i < n; i++) {
        stm_btree_engine_claim c = src[i].c;
        if (stale_reach) c.reach = 0;
        fs_engine_claim_add(&of[i]->claims, &c);
    }
    for (uint32_t i = 0; i < nx; i++) {
        const fs_ext_claim *x = &xs[i];
        fs_admit_eng *e = of[n + i];
        fs_admit_ino *a = fs_admit_ino_get(fs, x, &fresh[i]);
        inos[i] = a;
        ikeep[i] = *a;
        a->puts  = fs_sat_add(a->puts, x->puts);
        a->frag  = fs_sat_add(a->frag, x->frag);
        a->dels  = fs_sat_add(a->dels, x->dels);
        a->drops = fs_sat_add(a->drops, x->drops);
        fs_admit_ino_cap(fs, a);
        /* The counts only grow with their claims and caps. */
        e->xdels = fs_sat_add(e->xdels, a->xdels - ikeep[i].xdels);
        fs->admit_xdrops = fs_sat_add(fs->admit_xdrops,
                                      a->xdrops - ikeep[i].xdrops);
        uint64_t msgs = fs_sat_add(fs_sat_add(x->puts, x->frag), x->dels);
        uint64_t reach = (!stale_reach && x->reach != 0u && x->reach < msgs)
                       ? x->reach : msgs;
        e->claims.puts      = fs_sat_add(e->claims.puts, x->puts);
        e->claims.put_bytes = fs_sat_add(e->claims.put_bytes,
                                         fs_sat_mul(x->puts,
                                                    FS_EXTENT_PUT_BYTES));
        e->claims.reach     = fs_sat_add(e->claims.reach, reach);
        e->frag             = fs_sat_add(e->frag, x->frag);
        fs->admit_frag      = fs_sat_add(fs->admit_frag, x->frag);
        g.data_pieces       = fs_sat_add(g.data_pieces, x->pieces);
    }
    fs_admit_trees t = fs->admit_engines;
    for (uint32_t k = 0; k < nd; k++) {
        fs_admit_eng_refresh(fs, ents[k]);
        fs_admit_trees_move(&t, &keep[k], ents[k]);
    }

    const uint64_t need = fs_admit_need(fs, &g, &t, growing);
    if (need > fs->admit_avail) {
        for (uint32_t k = 0; k < nd; k++) *ents[k] = keep[k];
        /* An entry new here goes: every other was placed before it. */
        for (uint32_t i = 0; i < nx; i++) {
            if (fresh[i]) {
                inos[i]->used = false;
                fs->admit_ino_n--;
            } else {
                *inos[i] = ikeep[i];
            }
        }
        fs->admit_frag   = keep_frag;
        fs->admit_xdrops = keep_xdrops;
        return STM_ENOSPC;
    }
    fs->admit_engines = t;
    fs->admit_growth  = g;
    fs_admit_mark_locked(fs);
    if (need > fs->early_from && !fs->early) {
        fs->early = true;
        FS_TIMER_COUNT(timer_early);
        pthread_cond_signal(&fs->dirty_cv);
    }
    if (growing)
        atomic_store_explicit(&fs->meta_growing, true, memory_order_release);
    return STM_OK;
}

/* Let the epoch's free runs grow by one, which the op is about to split
 * (a reservation placed inside one): every cap they set grows with them.
 * Caller holds admit_mu. */
static stm_status fs_admit_split_locked(stm_fs *fs)
{
    if (fs->admit_err != STM_OK) return fs->admit_err;
    fs->admit_runs = fs_sat_add(fs->admit_runs, 1u);
    fs_admit_recap_locked(fs);
    if (!fs_admit_fits(fs, &fs->admit_growth, &fs->admit_engines, true)) {
        fs->admit_runs--;
        fs_admit_recap_locked(fs);
        return STM_ENOSPC;
    }
    fs_admit_mark_locked(fs);
    atomic_store_explicit(&fs->meta_growing, true, memory_order_release);
    return STM_OK;
}

/* Admit the op's claim in this epoch: what it added since its last
 * admission, or all of it when the epoch has moved since. Caller holds
 * admit_mu. */
static stm_status fs_admit_try_locked(stm_fs *fs, fs_op_claim *oc)
{
    if (fs->admit_err != STM_OK) return fs->admit_err;
    bool whole = oc->epoch != fs->admit_epoch;
    if (!whole && !fs_claim_pending(oc)) return STM_OK;
    /* A reach counts the leaves of the tree as the epoch began; one read
     * in another epoch counts every message instead. */
    bool stale_reach = oc->reach_epoch != 0u &&
                       oc->reach_epoch != fs->admit_epoch;
    stm_status s = fs_admit_claims_locked(
        fs, whole ? oc->total : oc->pending, oc->n,
        whole ? oc->xtotal : oc->xpending, oc->nx,
        whole ? &oc->store_total : &oc->store_pending, oc->growing,
        stale_reach);
    if (s != STM_OK) return s;
    for (uint32_t i = 0; i < oc->n; i++)
        memset(&oc->pending[i].c, 0, sizeof oc->pending[i].c);
    for (uint32_t i = 0; i < oc->nx; i++) {
        fs_ext_claim *x = &oc->xpending[i];
        uint64_t ds = x->ds, ino = x->ino;
        memset(x, 0, sizeof *x);
        x->ds = ds;
        x->ino = ino;
    }
    memset(&oc->store_pending, 0, sizeof oc->store_pending);
    oc->epoch = fs->admit_epoch;
    return STM_OK;
}

static stm_status fs_admit_try(stm_fs *fs)
{
    fs_op_claim *oc = fs_claim_mine(fs);
    pthread_mutex_lock(&fs->admit_mu);
    stm_status s = fs_admit_try_locked(fs, oc);
    pthread_mutex_unlock(&fs->admit_mu);
    return s;
}

/* The metadata epoch, which every commit moves: what one had no room for is
 * worth another try only in the next. */
static uint64_t fs_admit_epoch(stm_fs *fs)
{
    pthread_mutex_lock(&fs->admit_mu);
    const uint64_t e = fs->admit_epoch;
    pthread_mutex_unlock(&fs->admit_mu);
    return e;
}

/* Whether nothing was admitted or freed since the last commit, so that
 * another makes no room for what this epoch refuses but by its sweep
 * (fs_press_sweep). Caller holds fs->txn exclusive. */
static bool fs_admit_idle(stm_fs *fs)
{
    pthread_mutex_lock(&fs->admit_mu);
    const bool idle = !fs->admit_any;
    pthread_mutex_unlock(&fs->admit_mu);
    return idle;
}

/* The commits this thread has run. */
static _Thread_local uint64_t fs_commits_here;

/* A point before a try. Refused, the try is worth another once somebody else
 * has committed: a commit of the op's own came before it asked again. `full`: what
 * stm_sync_device_full_here said. */
typedef struct {
    uint64_t epoch, own, full;
} fs_since;

static fs_since fs_since_now(stm_fs *fs)
{
    return (fs_since){ .epoch = fs_admit_epoch(fs), .own = fs_commits_here,
                       .full = stm_sync_device_full_here() };
}

/* A commit that runs has swept, and counts at its end: this waits for it.
 * The caller holds no span. */
static bool fs_other_committed(stm_fs *fs, fs_since since)
{
    stm_rwlock_rdlock(&fs->txn);
    const uint64_t epoch = fs_admit_epoch(fs);
    stm_rwlock_unlock(&fs->txn);
    return epoch - since.epoch != fs_commits_here - since.own;
}

static void fs_admit_reset(stm_fs *fs);
static bool fs_read_hit_gate(void *arg, uint64_t ds, bool enter);
static void fs_claim_remeasure(stm_fs *fs);


/* 9.8-LF-3: lock-free wedge gate for the 21 pure-read ops. Pairs with
 * stm_ebr_enter/exit at the caller — does NOT acquire fs->global. The
 * caller invokes this BEFORE stm_ebr_enter, so a wedge refusal returns
 * without entering an epoch (cheaper) and without unlocking anything.
 *
 * Atomic acquire-load synchronises with stm_fs_mark_wedged's release-
 * store. A reader that sees `wedged=false` is guaranteed to be ordered
 * before the wedge transition in modification order — any wedge fired
 * AFTER this load is the reader's race window, and the reader is allowed
 * to proceed (POSIX precedent — clause 9.8-LF-3 atomic-wedged comment
 * block on the struct). */
#define FS_GUARD_READ_LOCKLESS(fs) do {                                    \
    if (atomic_load_explicit(&(fs)->wedged, memory_order_acquire))         \
        return STM_EWEDGED;                                                \
} while (0)

/* A DAMAGED dataset -- its live tree failed its check at mount (OPEN-BUGS
 * (ca)) -- is refused whole with STM_ECORRUPT, as ZFS fails the mount of a
 * dataset whose objset does not read and serves the rest of the pool: its
 * records were not validated, and a buffered write into it would fail at
 * the commit's drain. Fixed for the mount; lock-free. To an op on its
 * files, a dataset both LOCKED and DAMAGED answers STM_ELOCKED, as the 9P
 * attach does; the dataset ops below (FS_REFUSE_DAMAGED) answer
 * STM_ECORRUPT, and stm_fs_dataset_damaged tells anyone.
 * A LOCKED dataset -- its CURRENT key sealed by its user and installed by
 * no session -- is refused whole, as ZFS refuses a dataset whose key is
 * not loaded: its names, small files, xattrs and symlinks sit in records
 * the pool's own key opens, so only this refusal keeps them from a caller
 * without the user's session. Lock-free, and it takes a short EBR pin, so
 * the caller holds none. A race with an evict orders the op before the
 * evict; the dirty-buffer insert asks again under fs->global, which the
 * evict's drain excludes. */
/* A dataset op that would read or write a DAMAGED dataset's tree (a
 * snapshot, a rollback, a migrate) refuses it whole, before any lock or
 * mutation: the set is fixed for the mount. */
#define FS_REFUSE_DAMAGED(fs, ds) do {                                     \
    if (stm_sync_dataset_damaged((fs)->sync, (ds)))                        \
        return STM_ECORRUPT;                                               \
} while (0)

/* Whether `ds` is known to be gone (destroyed, or never made). */
static bool fs_dataset_absent(stm_fs *fs, uint64_t ds)
{
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    stm_dataset_entry de;
    return didx && stm_dataset_lookup(didx, ds, &de) == STM_ENOENT;
}

#define FS_GUARD_DATASET_SERVES(fs, ds) do {                               \
    if (stm_sync_dataset_locked((fs)->sync, (ds)))                         \
        return STM_ELOCKED;                                                \
    if (stm_sync_dataset_damaged((fs)->sync, (ds)))                        \
        return STM_ECORRUPT;                                               \
} while (0)

/* CF-4 C: wedge the fs while ALREADY holding fs->global (SH or EX). The
 * public stm_fs_mark_wedged re-takes fs->global EX and MUST NOT be called
 * from a held lock (the lock-order note at the top); this variant does
 * only the monotonic release-store. Safe under either lock mode: `wedged`
 * is a one-way latch (only ever false->true), so a concurrent store from
 * another SH holder is an idempotent write of the same value -- no torn
 * write, no lost update. Every wedge under fs->global goes through it,
 * before the unlock, so the first holder after this section already sees
 * the wedge (the unlock orders the store before it). Caller holds
 * fs->global. */
static void fs_mark_wedged_locked(stm_fs *fs)
{
    atomic_store_explicit(&fs->wedged, true, memory_order_release);
    stm_sync_mark_wedged(fs->sync);
}

/* A namespace or data op's span of fs->txn: begun just before its first
 * mutation, after its last blocking pin, and ended where it drops
 * fs->global (or, for a reflink, where its inode update is done), so a
 * reclaim commit lands before the op's mutations or after them. Every
 * fs->global release in such an op goes through fs_txn_unlock_global,
 * whether or not the span began. */
typedef struct {
    bool held;
    bool nameless;      /* counted in fs->nameless until the op lets fs->global go */
} fs_txn;

/* The spans this thread holds. */
static _Thread_local unsigned fs_txn_depth_here;

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* The order fs->txn rests on, counted where the tests can see it: every
 * blocking pin or span taken inside a span, and every namespace or range
 * mutation or buffered insert made outside one (process-wide). */
static atomic_uint fs_txn_order_violations;

static void fs_txn_note_take(void)
{
    if (fs_txn_depth_here != 0u)
        atomic_fetch_add_explicit(&fs_txn_order_violations, 1u,
                                  memory_order_relaxed);
}

static void fs_txn_note_mutation(void)
{
    if (fs_txn_depth_here == 0u)
        atomic_fetch_add_explicit(&fs_txn_order_violations, 1u,
                                  memory_order_relaxed);
}

unsigned stm_fs_txn_order_violations_for_test(void)
{
    return atomic_load_explicit(&fs_txn_order_violations,
                                memory_order_relaxed);
}

unsigned stm_fs_txn_depth_for_test(void)
{
    return fs_txn_depth_here;
}

bool stm_fs_txn_writer_waiting_for_test(stm_fs *fs)
{
    if (!fs) return false;
    if (stm_rwlock_tryrdlock(&fs->txn) != 0) return true;
    (void)stm_rwlock_unlock(&fs->txn);
    return false;
}

bool stm_fs_global_on_rp_for_test(stm_fs *fs)
{
    return fs && fs->global.on_rp;
}

/* Every blocking pin below is counted, and the wait for one; stm_inode_pin_try
 * never waits. */
#define stm_inode_pin(...) \
    (fs_txn_note_take(), stm_inode_pin(__VA_ARGS__))
#define stm_inode_pin_shared(...) \
    (fs_txn_note_take(), stm_inode_pin_shared(__VA_ARGS__))
#define stm_inode_pin_two(...) \
    (fs_txn_note_take(), stm_inode_pin_two(__VA_ARGS__))
#define stm_inode_pin_many(...) \
    (fs_txn_note_take(), stm_inode_pin_many(__VA_ARGS__))
#define stm_inode_pin_wait(...) \
    (fs_txn_note_take(), stm_inode_pin_wait(__VA_ARGS__))

/* Every namespace or range mutation below is counted when no span covers
 * it. stm_sync_write_extent is not: most of its callers, a flush or the
 * EX write path, need no span. */
#define stm_dirent_alloc(...) \
    (fs_txn_note_mutation(), stm_dirent_alloc(__VA_ARGS__))
#define stm_dirent_alloc_replacing(...) \
    (fs_txn_note_mutation(), stm_dirent_alloc_replacing(__VA_ARGS__))
#define stm_dirent_unlink(...) \
    (fs_txn_note_mutation(), stm_dirent_unlink(__VA_ARGS__))
#define stm_dirent_unlink_bounded(...) \
    (fs_txn_note_mutation(), stm_dirent_unlink_bounded(__VA_ARGS__))
#define stm_dirent_whiteout(...) \
    (fs_txn_note_mutation(), stm_dirent_whiteout(__VA_ARGS__))
#define stm_dirent_swap_two(...) \
    (fs_txn_note_mutation(), stm_dirent_swap_two(__VA_ARGS__))
#define stm_dirent_drop_for_dir(...) \
    (fs_txn_note_mutation(), stm_dirent_drop_for_dir(__VA_ARGS__))
#define stm_inode_alloc(...) \
    (fs_txn_note_mutation(), stm_inode_alloc(__VA_ARGS__))
#define stm_inode_alloc_anon(...) \
    (fs_txn_note_mutation(), stm_inode_alloc_anon(__VA_ARGS__))
#define stm_inode_free(...) \
    (fs_txn_note_mutation(), stm_inode_free(__VA_ARGS__))
#define stm_inode_retire(...) \
    (fs_txn_note_mutation(), stm_inode_retire(__VA_ARGS__))
#define stm_inode_link(...) \
    (fs_txn_note_mutation(), stm_inode_link(__VA_ARGS__))
#define stm_inode_unlink(...) \
    (fs_txn_note_mutation(), stm_inode_unlink(__VA_ARGS__))
#define stm_inode_unlink_open(...) \
    (fs_txn_note_mutation(), stm_inode_unlink_open(__VA_ARGS__))
#define stm_inode_free_orphan(...) \
    (fs_txn_note_mutation(), stm_inode_free_orphan(__VA_ARGS__))
#define stm_inode_orphan_doom(...) \
    (fs_txn_note_mutation(), stm_inode_orphan_doom(__VA_ARGS__))
#define stm_xattr_drop_some(...) \
    (fs_txn_note_mutation(), stm_xattr_drop_some(__VA_ARGS__))
#define stm_dirent_drop_some(...) \
    (fs_txn_note_mutation(), stm_dirent_drop_some(__VA_ARGS__))
#define stm_sync_drop_some(...) \
    (fs_txn_note_mutation(), stm_sync_drop_some(__VA_ARGS__))
#define stm_inode_materialize(...) \
    (fs_txn_note_mutation(), stm_inode_materialize(__VA_ARGS__))
#define stm_sync_punch_range(...) \
    (fs_txn_note_mutation(), stm_sync_punch_range(__VA_ARGS__))
#define stm_extent_shift_range_keys(...) \
    (fs_txn_note_mutation(), stm_extent_shift_range_keys(__VA_ARGS__))
#define stm_sync_truncate(...) \
    (fs_txn_note_mutation(), stm_sync_truncate(__VA_ARGS__))
#define stm_sync_reflink(...) \
    (fs_txn_note_mutation(), stm_sync_reflink(__VA_ARGS__))
#endif

static void fs_txn_rd(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    fs_txn_note_take();
#endif
    fs_txn_depth_here++;
    stm_rwlock_rdlock(&fs->txn);
}

/* Make the exclusive fs->txn this thread holds its span (fs_press_admit):
 * a span is ended the same way whichever mode it is held in. */
static void fs_txn_keep(fs_txn *tx)
{
    fs_txn_depth_here++;
    tx->held = true;
}

/* And back to the caller's own, no span. */
static void fs_txn_unkeep(fs_txn *tx)
{
    fs_txn_depth_here--;
    tx->held = false;
}

static void fs_txn_rd_end(stm_fs *fs)
{
    fs_txn_depth_here--;
    stm_rwlock_unlock(&fs->txn);
}

static void fs_txn_begin(stm_fs *fs, fs_txn *tx)
{
    fs_txn_rd(fs);
    tx->held = true;
}

static void fs_txn_end(stm_fs *fs, fs_txn *tx)
{
    if (!tx->held) return;
    tx->held = false;
    fs_txn_rd_end(fs);
}

/* A create gives its span up with its child allocated and not named yet. A commit
 * now would make that durable, and a cut of the power would leave it for ever: the
 * periodic commit waits a little for such an op, one for room does not. */
static void fs_txn_end_nameless(stm_fs *fs, fs_txn *tx)
{
    if (!tx->nameless) atomic_fetch_add_explicit(&fs->nameless, 1u, memory_order_relaxed);
    tx->nameless = true;
    fs_txn_end(fs, tx);
}

static void fs_txn_unlock_global(stm_fs *fs, fs_txn *tx)
{
    fs_txn_end(fs, tx);
    if (tx->nameless) atomic_fetch_sub_explicit(&fs->nameless, 1u, memory_order_relaxed);
    tx->nameless = false;
    stm_rwlock_unlock(&fs->global);
}

/* Between a data op's first change and the inode update that completes
 * it (fs_testing.h). */
static void fs_step_gap(stm_fs *fs, uint64_t dataset_id, uint64_t ino)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->step_gap_hook)
        fs->step_gap_hook(dataset_id, ino, fs->step_gap_hook_arg);
#else
    (void)fs; (void)dataset_id; (void)ino;
#endif
}

/* Between a name op's read of its names and its pins (fs_testing.h). */
static void fs_name_read_gap(stm_fs *fs, uint64_t dataset_id)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->name_read_hook)
        fs->name_read_hook(dataset_id, fs->name_read_hook_arg);
#else
    (void)fs; (void)dataset_id;
#endif
}

/* Just before a buffered write's insert (fs_testing.h). */
static void fs_buffer_insert_gap(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t ino)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->buffer_insert_hook)
        fs->buffer_insert_hook(dataset_id, ino, fs->buffer_insert_hook_arg);
#else
    (void)fs; (void)dataset_id; (void)ino;
#endif
}

/* A regular file of a user-sealed dataset keeps no bytes in its inode: the
 * pool's metadata key seals inodes, and every mount unwraps it with no
 * session. Its bytes go to extents, under the dataset's own key. */
static stm_status fs_regular_bytes_sealed(stm_fs *fs, uint64_t ds, bool *out)
{
    *out = false;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->inline_in_sealed_for_test) return STM_OK;
    if (fs->nothing_inline_for_test) { *out = true; return STM_OK; }
#endif
    return stm_sync_dataset_key_user_sealed(fs->sync, ds, out);
}

/* An empty EXTENT-kind value, as the write path's cutover leaves it. */
static void fs_iv_make_extent(struct stm_inode_value *iv)
{
    iv->si_data_kind = STM_DATA_EXTENT;
    iv->si_data_len  = 0;
    memset(&iv->si_data, 0, sizeof iv->si_data);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* An armed failure, handed to one taker: ops under fs->global SH reach
 * the same knob at once. */
static stm_status fs_take_fail_next(_Atomic(stm_status) *f)
{
    return atomic_exchange_explicit(f, STM_OK, memory_order_relaxed);
}

/* One of the `*n` times a knob has left; false once none is. */
static bool fs_take_count(atomic_uint *n)
{
    unsigned left = atomic_load_explicit(n, memory_order_relaxed);
    while (left != 0u)
        if (atomic_compare_exchange_weak_explicit(n, &left, left - 1u,
                                                  memory_order_relaxed,
                                                  memory_order_relaxed))
            return true;
    return false;
}
#endif

/* The inode update that completes a data op. After the op changed
 * extents (extents_changed), a failure leaves them under the old inode, so
 * the fs wedges before the op's span ends and no commit makes that durable.
 * The caller holds fs->global and the inode's pin. */
static stm_status fs_data_iset_locked(stm_fs *fs, stm_inode_index *iidx,
                                      uint64_t ds, uint64_t ino,
                                      const struct stm_inode_value *iv,
                                      bool extents_changed)
{
    stm_status s = STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    s = fs_take_fail_next(&fs->data_iset_fail_next);
    if (s != STM_OK)
        atomic_fetch_add_explicit(&fs->data_iset_failures, 1u,
                                  memory_order_release);
#endif
    if (s == STM_OK) s = stm_inode_set(iidx, ds, ino, iv);
    if (s != STM_OK && extents_changed) fs_mark_wedged_locked(fs);
    return s;
}

static void fs_fresh_pin_event(stm_fs *fs, uint64_t ino, bool busy)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->fresh_pin_hook)
        fs->fresh_pin_hook(ino, busy, fs->fresh_pin_hook_arg);
#else
    (void)fs; (void)ino; (void)busy;
#endif
}

/* ========================================================================= */
/* 9.8-LF-3: per-thread EBR handle cache (pthread_getspecific).               */
/*                                                                            */
/* The 21 pure-read ops drop fs->global SH and instead pin EBR for memory    */
/* safety against retired engine nodes (the LF-2 substrate). EBR's contract  */
/* is one stm_ebr_register() per thread, NOT per call — register-per-call    */
/* would defeat the cost target (5 ns enter/exit vs ~500 ns alloc).          */
/*                                                                            */
/* We cache the handle in TLS via pthread_getspecific. First call on a       */
/* thread lazily registers; the pthread destructor releases at thread exit.  */
/* Initialization of the key is a one-shot pthread_once.                     */
/*                                                                            */
/* Caller contract: fs_ebr_thread_current() returns a stm_ebr_thread *      */
/* the caller MUST stm_ebr_enter / _exit around shared-data access. NULL on  */
/* allocation failure — caller refuses with STM_ENOMEM.                      */
/*                                                                            */
/* Lifecycle: stm_ebr_init() is called from stm_fs_mount on the first mount; */
/* it's idempotent. Per-thread registration is lazy on first use. The key's  */
/* destructor runs at thread exit and calls stm_ebr_thread_free, which is    */
/* safe to call outside an enter/exit pair. Process exit destroys the key    */
/* itself (pthread_key_create has no matching destroy — keys leak, which is  */
/* fine at process scope).                                                   */
/* ========================================================================= */

/* 9.8-BE-fs-port (chunk 10): the per-thread handle cache moved to the EBR
 * module (stm_ebr_thread_current) so the subsystem write funnels grab the
 * SAME handle these read ops use — one handle per real thread. This is now
 * a thin delegating wrapper; the read-op call sites are unchanged. */
static stm_ebr_thread *fs_ebr_thread_current(void)
{
    return stm_ebr_thread_current();
}

/* ========================================================================= */
/* 9.7-impl-5: synthetic inode encoding for .snaps/ mount surface.            */
/*                                                                            */
/* The .snaps/ namespace is a stateless namespace projection of frozen        */
/* snapshot trees onto the live mount. Synthetic inodes occupy the high      */
/* half of the 64-bit ino space (bit 63 = 1); live inodes always have bit    */
/* 63 = 0 because the allocator grows from 1 monotonically and would need    */
/* ~2^63 inodes per dataset before colliding with the synthetic range.       */
/*                                                                            */
/* Encoding (within bit 63 = 1):                                              */
/*   - The sentinel value `1ULL << 63` (i.e., snap_id=0 + frozen_ino=0) is   */
/*     SNAPS_PARENT — the synthetic ".snaps" dir at every dataset root.      */
/*     The dataset_id arg to the fs API call discriminates per-dataset.     */
/*   - All other synth values: bits 62..32 = snap_id (31 bits, range        */
/*     [1, 2^31)); bits 31..0 = frozen_ino (32 bits, range [1, 2^32)).      */
/*     This is a SNAP_VIEW inode in snap_id's frozen tree.                   */
/*                                                                            */
/* Saturation: snap_id ≥ 2^31 OR frozen_ino ≥ 2^32 cannot be projected;     */
/* synthesis returns STM_EOVERFLOW, and lookup and readdir answer it at     */
/* that entry. A frozen ino past 2^32 is reachable: a dataset issues inode  */
/* numbers up to STM_INODE_INO_MAX (2^48 - 1), and its newer files cannot   */
/* be reached through .snaps (an error, never an alias or a gap).           */
/*                                                                            */
/* Resolution: the fs.c layer recognizes synth inos at the top of each      */
/* public op, routes reads through throwaway-engine helpers against the     */
/* snapshot's captured (root_paddr, root_gen, root_csum) triple, and        */
/* refuses writes with STM_EROFS. v1.0 scope: lookup / stat / readdir /     */
/* readlink / INLINE read. EXTENT (regular-file) reads are deferred to     */
/* impl-5b. See docs/phase-9.7-design.md §8.                                 */
/* ========================================================================= */

/* The layout is public (fs.h STM_FS_SYNTH_*): the 9P server gives
 * snapshot views a qid space of their own from it. */
#define FS_SYNTH_TAG          STM_FS_SYNTH_TAG
#define FS_SYNTH_INO_MASK     STM_FS_SYNTH_INO_MASK
#define FS_SYNTH_SNAP_MASK    STM_FS_SYNTH_SNAP_MASK
#define FS_SYNTH_SNAP_SHIFT   STM_FS_SYNTH_SNAP_SHIFT

/* The SNAPS_PARENT sentinel — synth tag + snap_id=0 + frozen_ino=0.
 * Lookup at (dataset_root_ino, ".snaps") returns this; readdir on it
 * enumerates the dataset's PRESENT snaps. */
#define FS_SNAPS_PARENT_INO   STM_FS_SNAPS_PARENT_INO

/* The literal ".snaps" name we recognize at every dataset root. The
 * length is 6; longer / shorter names with the same prefix fall through
 * to regular dirent lookup as ordinary file names. */
static const uint8_t FS_SNAPS_NAME[6] = { '.', 's', 'n', 'a', 'p', 's' };
#define FS_SNAPS_NAME_LEN     6u

static inline bool fs_ino_is_synth(uint64_t ino) {
    return (ino & FS_SYNTH_TAG) != 0u;
}

static inline bool fs_ino_is_snaps_parent(uint64_t ino) {
    return ino == FS_SNAPS_PARENT_INO;
}

static inline uint64_t fs_synth_snap_id(uint64_t ino) {
    return (ino >> FS_SYNTH_SNAP_SHIFT) & FS_SYNTH_SNAP_MASK;
}

static inline uint64_t fs_synth_frozen_ino(uint64_t ino) {
    return ino & FS_SYNTH_INO_MASK;
}

/* Encode a (snap_id, frozen_ino) pair as a synthetic inode. Refuses
 * STM_EOVERFLOW on saturation; refuses STM_EINVAL on the zero-snap
 * AND zero-ino case (which would collide with FS_SNAPS_PARENT_INO).
 * The bits-31..0 result fits in `*out_ino`. */
static inline stm_status fs_synth_encode(uint64_t snap_id, uint64_t frozen_ino,
                                            uint64_t *out_ino) {
    if (!out_ino) return STM_EINVAL;
    *out_ino = 0;
    if (snap_id == 0u || frozen_ino == 0u) return STM_EINVAL;
    if (snap_id > FS_SYNTH_SNAP_MASK) return STM_EOVERFLOW;
    if (frozen_ino > FS_SYNTH_INO_MASK) return STM_EOVERFLOW;
    *out_ino = FS_SYNTH_TAG | (snap_id << FS_SYNTH_SNAP_SHIFT) | frozen_ino;
    return STM_OK;
}

/* Predicate matching ".snaps" exactly. A lookup with this name at
 * (live) ino=1 of any dataset returns FS_SNAPS_PARENT_INO; at any
 * other parent ino, it falls through to regular dirent lookup (in
 * which case it would normally STM_ENOENT — ".snaps" isn't a stored
 * dirent). */
static inline bool fs_name_eq_snaps(const uint8_t *name, uint8_t name_len) {
    return name_len == FS_SNAPS_NAME_LEN
        && memcmp(name, FS_SNAPS_NAME, FS_SNAPS_NAME_LEN) == 0;
}

/* Synthesize a stat value for the SNAPS_PARENT directory: a synthetic
 * dir with mode 0555 (r-xr-xr-x), root-owned, size 0. Timestamps are
 * stamped from CLOCK_REALTIME so callers don't see all-zero times. */
static void fs_synth_stat_snaps_parent(struct stm_inode_value *out_iv) {
    memset(out_iv, 0, sizeof *out_iv);
    out_iv->si_ino        = stm_store_le64(FS_SNAPS_PARENT_INO);
    out_iv->si_dataset_id = stm_store_le64(0u);
    out_iv->si_gen        = stm_store_le64(0u);
    out_iv->si_mode       = stm_store_le32((uint32_t)S_IFDIR | 0555u);
    out_iv->si_uid        = stm_store_le32(0u);
    out_iv->si_gid        = stm_store_le32(0u);
    out_iv->si_nlink      = stm_store_le32(2u);     /* "." + ".." */
    /* Timestamps left zero (epoch) — synthetic dir has no meaningful
     * mtime/btime; callers presenting the dir via stat(2) get
     * 1970-01-01 which is the conventional "synthetic" marker. A
     * future v1.x could stamp these from CLOCK_REALTIME for a more
     * natural display; deferred since the value is non-load-bearing. */
    out_iv->si_size       = stm_store_le64(0u);
    out_iv->si_allocated  = stm_store_le64(0u);
    out_iv->si_data_kind  = STM_DATA_EXTENT;        /* nominal — synth dir */
    out_iv->si_data_len   = 0u;
}

/* Lookup a snapshot by id AND verify it belongs to `dataset_id`.
 * Mirrors `stm_snapshot_lookup` plus the dataset-membership check.
 * Returns STM_ENOENT on missing OR on dataset mismatch (defense-in-
 * depth — a caller passing the wrong dataset_id with a valid snap_id
 * shouldn't expose the snap's data). */
static stm_status fs_synth_snap_lookup(stm_fs *fs,
                                          uint64_t dataset_id,
                                          uint64_t snap_id,
                                          stm_snapshot_entry *out_entry) {
    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) return STM_EINVAL;
    stm_status s = stm_snapshot_lookup(sidx, snap_id, out_entry);
    if (s != STM_OK) return s;
    if (out_entry->dataset_id != dataset_id) return STM_ENOENT;
    return STM_OK;
}

/* Stat a SNAP_VIEW inode: look up the frozen-tree inode value at
 * (snap.tree_root_*, frozen_ino) via the throwaway-engine path.
 * Returns the 256-byte inode value verbatim (frozen mode bits / size /
 * times) — the read-only contract is enforced at write entry, not by
 * masking the displayed mode bits. */
static stm_status fs_snap_view_stat(stm_fs *fs,
                                       uint64_t dataset_id,
                                       uint64_t synth_ino,
                                       struct stm_inode_value *out_iv) {
    if (!fs_ino_is_synth(synth_ino)) return STM_EINVAL;
    if (fs_ino_is_snaps_parent(synth_ino)) {
        fs_synth_stat_snaps_parent(out_iv);
        return STM_OK;
    }
    uint64_t snap_id    = fs_synth_snap_id(synth_ino);
    uint64_t frozen_ino = fs_synth_frozen_ino(synth_ino);
    if (snap_id == 0u || frozen_ino == 0u) return STM_EINVAL;

    stm_snapshot_entry e;
    stm_status ss = fs_synth_snap_lookup(fs, dataset_id, snap_id, &e);
    if (ss != STM_OK) return ss;

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;
    return stm_inode_lookup_at_root(iidx, dataset_id,
                                       e.tree_root_paddr, e.root_gen,
                                       e.root_csum,
                                       frozen_ino, out_iv);
}

/* Lookup `name` under SNAPS_PARENT for `dataset_id`: walks the snap
 * index, finds the PRESENT snap whose `name` matches, returns its
 * synthetic root inode. Mirrors the regular `stm_fs_lookup` shape
 * (out_child_ino on success; STM_ENOENT on miss). */
typedef struct {
    uint64_t        dataset_id;
    const uint8_t  *name;
    uint8_t         name_len;
    uint64_t        out_snap_id;
    bool            found;
} fs_snap_by_name_ctx;

static bool fs_snap_by_name_cb(const stm_snapshot_entry *e, void *ctx_) {
    fs_snap_by_name_ctx *c = ctx_;
    if (e->dataset_id != c->dataset_id) return true;     /* keep iterating */
    if (e->name_len != (uint32_t)c->name_len) return true;
    if (memcmp(e->name, c->name, c->name_len) != 0) return true;
    c->out_snap_id = e->snapshot_id;
    c->found = true;
    return false;                                          /* stop iteration */
}

static stm_status fs_snaps_parent_lookup_by_name(stm_fs *fs,
                                                    uint64_t dataset_id,
                                                    const uint8_t *name,
                                                    uint8_t name_len,
                                                    uint64_t *out_synth_ino) {
    *out_synth_ino = 0;
    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) return STM_EINVAL;

    fs_snap_by_name_ctx c = {
        .dataset_id  = dataset_id,
        .name        = name,
        .name_len    = name_len,
        .out_snap_id = 0,
        .found       = false,
    };
    stm_status s = stm_snapshot_iter(sidx, fs_snap_by_name_cb, &c);
    if (s != STM_OK) return s;
    if (!c.found) return STM_ENOENT;

    /* Snap root ino = frozen_ino = 1 (the dataset root) inside the
     * captured tree. */
    return fs_synth_encode(c.out_snap_id, 1u, out_synth_ino);
}

/* Whether a name's record, written for incarnation `child_gen`, names this
 * inode: its own incarnation, and one that has names (fs_name_live_locked). */
static bool fs_named_by(const struct stm_inode_value *iv, uint64_t child_gen)
{
    return stm_load_le64(iv->si_gen) == child_gen &&
           !(stm_load_le32(iv->si_flags) & STM_INO_FLAG_ORPHAN);
}

/* Lookup `name` inside a SNAP_VIEW directory (synth_parent_ino with
 * snap_id>0 + frozen_ino>0). Routes the dirent walk to the frozen
 * tree via stm_dirent_lookup_at_root. The result is encoded back as
 * SNAP_VIEW(snap_id, child_frozen_ino). */
static stm_status fs_snap_view_lookup(stm_fs *fs,
                                         uint64_t dataset_id,
                                         uint64_t synth_parent_ino,
                                         const uint8_t *name,
                                         uint8_t name_len,
                                         uint64_t *out_synth_child_ino) {
    *out_synth_child_ino = 0;
    uint64_t snap_id    = fs_synth_snap_id(synth_parent_ino);
    uint64_t parent_frozen = fs_synth_frozen_ino(synth_parent_ino);
    if (snap_id == 0u || parent_frozen == 0u) return STM_EINVAL;

    stm_snapshot_entry e;
    stm_status ss = fs_synth_snap_lookup(fs, dataset_id, snap_id, &e);
    if (ss != STM_OK) return ss;

    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!didx) return STM_EINVAL;

    uint64_t child_frozen = 0, child_gen = 0;
    stm_status ls = stm_dirent_lookup_at_root(didx, dataset_id,
                                                 e.tree_root_paddr, e.root_gen,
                                                 e.root_csum,
                                                 parent_frozen,
                                                 name, name_len,
                                                 &child_frozen, &child_gen,
                                                 NULL);
    if (ls != STM_OK) return ls;
    uint64_t synth = 0;
    ls = fs_synth_encode(snap_id, child_frozen, &synth);
    if (ls != STM_OK) return ls;
    /* A dead name captured in the snapshot is as absent as a live one's
     * (fs_name_live_locked): the frozen inode is not the record's. */
    struct stm_inode_value fiv;
    ls = fs_snap_view_stat(fs, dataset_id, synth, &fiv);
    if (ls != STM_OK) return ls;
    if (!fs_named_by(&fiv, child_gen)) return STM_ENOENT;
    *out_synth_child_ino = synth;
    return STM_OK;
}

/* Readdir of the SNAPS_PARENT dir: list PRESENT snaps of `dataset_id`.
 * Cursor is the next snap_id to emit (ascending). Each entry's child_ino
 * is SNAP_VIEW(snap_id, 1); name is the snap's name; type is DT_DIR. */
typedef struct {
    uint64_t                 dataset_id;
    uint64_t                 cursor;       /* min snap_id to emit */
    stm_fs_dirent_entry     *out;
    size_t                   out_max;
    size_t                   out_n;
    uint64_t                 last_emit_id; /* for next cursor */
    stm_status               err;
} fs_snaps_readdir_ctx;

static bool fs_snaps_readdir_cb(const stm_snapshot_entry *e, void *ctx_) {
    fs_snaps_readdir_ctx *c = ctx_;
    if (e->dataset_id != c->dataset_id) return true;        /* keep iterating */
    if (e->snapshot_id < c->cursor) return true;
    if (c->out_n >= c->out_max) return false;               /* batch full */

    /* R71 P1-1 defense-in-depth: refuse anomalous frozen records. The
     * snap name decoder already enforces these (see snapshot.c
     * stm_snap_name_chars_valid), but a buggy refactor could let
     * a record slip through with bytes outside [0x20, 0x7E]. */
    if (e->name_len == 0u || e->name_len > STM_DIRENT_NAME_MAX) {
        c->err = STM_ECORRUPT;
        return false;
    }

    uint64_t synth = 0;
    stm_status es = fs_synth_encode(e->snapshot_id, /*frozen_ino=*/1u, &synth);
    if (es != STM_OK) {
        /* A snapshot id of 2^31 or more has no synthetic number: an
         * error at this entry, as for a wide frozen ino. */
        c->err = es;
        return false;
    }

    stm_fs_dirent_entry *o = &c->out[c->out_n];
    memset(o, 0, sizeof *o);
    o->child_ino  = synth;
    o->child_gen  = 0u;          /* synth */
    o->child_type = STM_DT_DIR;
    o->name_len   = (uint8_t)e->name_len;
    memcpy(o->name, e->name, e->name_len);
    c->out_n++;
    c->last_emit_id = e->snapshot_id;
    return true;
}

/* One entry per call (max_entries 1), as fs_readdir's per-entry loop
 * calls it: an error leaves *cursor and *out_returned as they were. */
static stm_status fs_snaps_parent_readdir(stm_fs *fs,
                                             uint64_t dataset_id,
                                             uint64_t *cursor,
                                             stm_fs_dirent_entry *out_entries,
                                             size_t max_entries,
                                             size_t *out_returned) {
    *out_returned = 0;
    if (max_entries != 1u) return STM_EINVAL;
    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) return STM_EINVAL;

    fs_snaps_readdir_ctx c = {
        .dataset_id   = dataset_id,
        .cursor       = *cursor,
        .out          = out_entries,
        .out_max      = max_entries,
        .out_n        = 0,
        .last_emit_id = 0,
        .err          = STM_OK,
    };
    stm_status s = stm_snapshot_iter(sidx, fs_snaps_readdir_cb, &c);
    if (s != STM_OK) return s;
    if (c.err != STM_OK) return c.err;

    *out_returned = c.out_n;
    if (c.out_n > 0u) {
        /* Advance cursor past the last emitted id; saturate at UINT64_MAX
         * so callers can detect end-of-iteration via the same sentinel
         * the live readdir uses. */
        *cursor = (c.last_emit_id == UINT64_MAX)
                     ? UINT64_MAX
                     : (c.last_emit_id + 1u);
    }
    /* On empty batch we leave *cursor unchanged; the live readdir does
     * the same (returns STM_OK with out_returned=0 to signal done). */
    return STM_OK;
}

/* Readdir of a SNAP_VIEW dir, one entry per call (max_entries 1): route
 * the dirent_readdir to the frozen tree, translate the child_ino ->
 * SNAP_VIEW(snap_id, child_frozen_ino). The cursor semantics are
 * stm_dirent_readdir_at_root's, which advances *cursor past the entry
 * before it is translated: on STM_EOVERFLOW the caller keeps the cursor
 * it passed in (fs_readdir does). */
static stm_status fs_snap_view_readdir(stm_fs *fs,
                                          uint64_t dataset_id,
                                          uint64_t synth_dir_ino,
                                          uint64_t *cursor,
                                          stm_fs_dirent_entry *out_entries,
                                          size_t max_entries,
                                          size_t *out_returned) {
    *out_returned = 0;
    if (max_entries != 1u) return STM_EINVAL;
    uint64_t snap_id     = fs_synth_snap_id(synth_dir_ino);
    uint64_t dir_frozen  = fs_synth_frozen_ino(synth_dir_ino);
    if (snap_id == 0u || dir_frozen == 0u) return STM_EINVAL;

    stm_snapshot_entry e;
    stm_status ss = fs_synth_snap_lookup(fs, dataset_id, snap_id, &e);
    if (ss != STM_OK) return ss;

    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!didx) return STM_EINVAL;

    /* Borrow the caller's batch buffer for the underlying readdir,
     * then translate child_ino in place + copy into the fs_layer
     * dirent shape. */
    if (max_entries > SIZE_MAX / sizeof(stm_dirent_entry)) return STM_ENOMEM;
    stm_dirent_entry *batch = malloc(max_entries * sizeof *batch);
    if (!batch) return STM_ENOMEM;

    size_t got = 0;
    stm_status rs = stm_dirent_readdir_at_root(didx, dataset_id,
                                                  e.tree_root_paddr, e.root_gen,
                                                  e.root_csum,
                                                  dir_frozen, cursor,
                                                  batch, max_entries, &got);
    if (rs != STM_OK) {
        free(batch);
        return rs;
    }

    for (size_t k = 0; k < got; k++) {
        if (batch[k].name_len > STM_DIRENT_NAME_MAX) {
            free(batch);
            return STM_ECORRUPT;
        }
        uint64_t synth_child = 0;
        stm_status es = fs_synth_encode(snap_id, batch[k].child_ino,
                                            &synth_child);
        if (es == STM_EOVERFLOW) {
            /* A frozen ino of 2^32 or more has no synthetic number: the
             * listing answers an error at this entry, never leaves it out
             * (fs_readdir returns the entries before it first). */
            free(batch);
            return STM_EOVERFLOW;
        }
        if (es != STM_OK) {
            /* at_root drops whiteouts and the decoder refuses a live
             * record with ino 0, so only a corrupt record gets here. */
            free(batch);
            return STM_ECORRUPT;
        }
        stm_fs_dirent_entry *o = &out_entries[*out_returned];
        memset(o, 0, sizeof *o);
        o->child_ino  = synth_child;
        o->child_gen  = 0u;       /* not exposed for snap-view */
        o->child_type = batch[k].child_type;
        o->name_len   = batch[k].name_len;
        memcpy(o->name, batch[k].name, batch[k].name_len);
        (*out_returned)++;
    }
    free(batch);
    return STM_OK;
}

/* ========================================================================= */
/* P8-POSIX-7a: clock source + ctime/mtime/btime stamping discipline.        */
/*                                                                            */
/* Closes the P8-wide R78 P3-3 forward-noted gap. Pre-7a, every inode         */
/* came out of `stm_inode_alloc` with all timestamps zeroed and the various   */
/* fs ops (chmod / chown / link / unlink / write / truncate / setxattr) did   */
/* not touch ctime/mtime — `stm_fs_utimens` was the only stamping path,       */
/* and it required the caller to supply ctime explicitly. Post-7a, every      */
/* metadata-changing op auto-stamps ctime to "now" via CLOCK_REALTIME +       */
/* every content-changing op auto-stamps mtime + ctime, matching POSIX        */
/* semantics for ext4/XFS/APFS. btime is stamped exactly once at inode        */
/* creation (POSIX `creation time`; never modified thereafter).               */
/*                                                                            */
/* Atime-on-read is deliberately NOT stamped in this chunk (Linux `noatime`   */
/* default shape — every read becoming a write to the inode tree would        */
/* dominate the read path's cost). atime is stamped at create + via the      */
/* explicit `stm_fs_utimens` API. A future P8-POSIX-7a-relatime chunk could  */
/* add per-dataset opt-in via STM_PROP_*.                                     */
/*                                                                            */
/* Clock source: CLOCK_REALTIME via clock_gettime(2). The per-call cost is   */
/* a single VDSO syscall on Linux + macOS — negligible vs the inode_set      */
/* it bookends. Failure (extremely rare; bad arg only) leaves the timespec    */
/* at zero and stamps zero — degenerate but bounded.                          */
/*                                                                            */
/* Why CLOCK_REALTIME and not CLOCK_MONOTONIC: POSIX timestamps are wall-    */
/* clock; users compare them across reboots and across machines. A MONOTONIC */
/* source would survive clock skew but not be comparable across boots.       */
/* Future work: pin a max-skew invariant via scrub if NTP-monotonicity        */
/* becomes load-bearing (currently a soft property).                          */
/* ========================================================================= */

/* Capture CLOCK_REALTIME into LE seconds + LE nanoseconds. */
static inline void fs_clock_now_le(le64 *out_sec, le32 *out_nsec)
{
    struct timespec ts = { 0, 0 };
    /* clock_gettime errors only on bad arg / bad clock id; both are
     * compile-time wrong here. Defensive: ignore rv, ts stays zero. */
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    if (out_sec)  *out_sec  = stm_store_le64((uint64_t)ts.tv_sec);
    if (out_nsec) *out_nsec = stm_store_le32((uint32_t)ts.tv_nsec);
}

/* Stamp btime + atime + mtime + ctime to "now". Used at every inode
 * creation site so freshly-allocated inodes carry a defined creation
 * time + initial atime/mtime/ctime. POSIX requires btime be set at
 * create and never modified thereafter; subsequent stamping helpers
 * preserve btime. */
static inline void fs_stamp_create_times(struct stm_inode_value *iv)
{
    le64 sec; le32 nsec;
    fs_clock_now_le(&sec, &nsec);
    iv->si_btime_sec = sec; iv->si_btime_nsec = nsec;
    iv->si_atime_sec = sec; iv->si_atime_nsec = nsec;
    iv->si_mtime_sec = sec; iv->si_mtime_nsec = nsec;
    iv->si_ctime_sec = sec; iv->si_ctime_nsec = nsec;
}

/* Stamp mtime + ctime to "now". Used after content-change ops:
 * fs_write and fs_truncate (including same-size truncation). POSIX: mtime
 * captures content modification + ctime captures any inode
 * metadata change (which a size/content change implies). btime
 * is preserved (immutable post-create per POSIX). */
static inline void fs_stamp_mtime_ctime_now(struct stm_inode_value *iv)
{
    le64 sec; le32 nsec;
    fs_clock_now_le(&sec, &nsec);
    iv->si_mtime_sec = sec; iv->si_mtime_nsec = nsec;
    iv->si_ctime_sec = sec; iv->si_ctime_nsec = nsec;
}

/* stm_fs_utimens: an nsec is a stored value in [0, 999999999] or one of
 * the two sentinels. */
static inline bool fs_utime_nsec_ok(uint32_t nsec)
{
    return nsec < 1000000000u || nsec == STM_UTIME_NOW ||
           nsec == STM_UTIME_OMIT;
}

/* Apply one stm_fs_utimens field: NOW takes the shared clock read, OMIT
 * leaves the field, anything else is stored as given. */
static inline void fs_utime_apply(le64 *fsec, le32 *fnsec,
                                  uint64_t sec, uint32_t nsec,
                                  le64 now_sec, le32 now_nsec)
{
    if (nsec == STM_UTIME_OMIT) return;
    if (nsec == STM_UTIME_NOW) { *fsec = now_sec; *fnsec = now_nsec; return; }
    *fsec  = stm_store_le64(sec);
    *fnsec = stm_store_le32(nsec);
}

/* Stamp ctime to "now". Used after metadata-change ops: chmod,
 * chown, link, unlink (the linked/unlinked inode), setxattr,
 * removexattr, rename. POSIX: ctime captures any inode metadata
 * change without modifying mtime. btime preserved. */
static inline void fs_stamp_ctime_now(struct stm_inode_value *iv)
{
    le64 sec; le32 nsec;
    fs_clock_now_le(&sec, &nsec);
    iv->si_ctime_sec = sec; iv->si_ctime_nsec = nsec;
}

/* Stamp a directory's mtime + ctime after an entry was added to or removed
 * from it. POSIX: creating a file (open O_CREAT, mkdir, symlink, link) and
 * removing one (unlink, rmdir) mark the PARENT's st_mtime + st_ctime for
 * update; tools that cache a directory's listing (fontconfig, make) key on
 * that mtime. rename stamps its parents itself.
 *
 * `pv` is the parent's record as fs_load_parent_dir read it UNDER the
 * parent's pin, which the caller still holds; nothing between that load and
 * this call writes the parent's record (the entry change writes dirent and
 * child records only), so it is current, and no second lookup can fail
 * here. A non-directory is never stamped. Best-effort, as the other
 * post-publish stamps are: the entry change is already published, so a
 * failed write must not report the operation as failed. */
static void fs_stamp_parent_dir_locked(stm_inode_index *iidx,
                                       uint64_t dataset_id,
                                       uint64_t parent_ino,
                                       struct stm_inode_value *pv)
{
    uint32_t pmode = stm_load_le32(pv->si_mode);
    if ((pmode & (uint32_t)S_IFMT) != (uint32_t)S_IFDIR) return;
    fs_stamp_mtime_ctime_now(pv);
    (void)stm_inode_set(iidx, dataset_id, parent_ino, pv);
}

/* ========================================================================= */
/* Format.                                                                    */
/* ========================================================================= */

/* R7e-P1-1: zero every label region before the allocator writes its
 * bootstrap: a reformat over a pool leaves none of its uberblocks, also
 * when the format is refused after the bootstrap is written (they would
 * name a bootstrap the new allocator overwrote). stm_sync_create clears
 * the labels again when it writes the identity, and its fsync makes the
 * clear durable before the first uberblock. */
static stm_status format_wipe_labels(stm_bdev *d, uint64_t device_bytes)
{
    uint64_t label_offsets[STM_LABELS_PER_DEVICE];
    stm_status s = stm_label_offsets(device_bytes, label_offsets);
    if (s != STM_OK) return s;
    void *zeros = calloc(1, STM_LABEL_SIZE);
    if (!zeros) return STM_ENOMEM;
    for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++) {
        s = stm_bdev_write(d, label_offsets[li], zeros, STM_LABEL_SIZE);
        if (s != STM_OK) { free(zeros); return s; }
    }
    free(zeros);
    /* Durable before the bootstrap overwrites the old pool's trees: a
     * crash with the bootstrap on media and the wipe not would leave the
     * old uberblocks naming trees that are gone. */
    return stm_bdev_fsync(d);
}

stm_status stm_fs_format(const char *path, stm_fs_format_opts *opts)
{
    if (!path || !opts) return STM_EINVAL;
    /* P4-4a: keyfile is mandatory. */
    if (!opts->keyfile_path) return STM_EINVAL;
    /* stm_pool_open refuses a zero device uuid: asked before anything is written. */
    if (opts->device_uuid[0] == 0 && opts->device_uuid[1] == 0) return STM_EINVAL;
    /* So does stm_sync_create a cipher there is none of. */
    if (opts->cipher != STM_AEAD_INVALID && stm_aead_tag_len(opts->cipher) == 0)
        return STM_EINVAL;

    /* Load wrap keys up-front so an unreadable keyfile fails BEFORE
     * we touch the pool device. SWISS-4m: passphrase-aware variant
     * if caller supplied one (KFP1 keyfile). */
    stm_hybrid_keys wk;
    if (opts->wrap_keys) {
        wk = *opts->wrap_keys;
    } else {
        stm_status ks = (opts->keyfile_passphrase && opts->keyfile_passphrase_len > 0)
            ? stm_keyfile_load_passphrase(opts->keyfile_path,
                                              opts->keyfile_passphrase,
                                              opts->keyfile_passphrase_len,
                                              &wk)
            : stm_keyfile_load(opts->keyfile_path, &wk);
        if (ks != STM_OK) return ks;
    }

    stm_bdev_open_opts bopts = stm_bdev_open_opts_default();
    bopts.claimed_fd = opts->claimed_fd;
    stm_bdev *d = NULL;
    stm_status s = stm_bdev_open(path, &bopts, &d);
    if (s != STM_OK) { stm_hybrid_keys_wipe(&wk); return s; }

    /* Nothing is written, the resize included, until the layout is known
     * to take the pool: a refused format leaves the device as it was,
     * under --force too. */
    const stm_bdev_caps *caps = stm_bdev_caps_of(d);
    if (!caps) { stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return STM_EIO; }
    s = stm_alloc_check_geometry(opts->device_size_bytes > 0 ? opts->device_size_bytes
                                                             : caps->size_bytes,
                                 opts->bootstrap_size_bytes, NULL);
    if (s != STM_OK) { stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return s; }

    /* Resize if the caller asked for it (typical for loopback files
     * that start empty). */
    if (opts->device_size_bytes > 0) {
        s = stm_bdev_resize(d, opts->device_size_bytes);
        if (s != STM_OK) { stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return s; }
    }

    /* The bdev's actual size (post-resize), which the roster records
     * below and the layout follows; asked again of that size, should a
     * backend have sized the device otherwise. */
    s = stm_alloc_check_geometry(caps->size_bytes, opts->bootstrap_size_bytes, NULL);
    if (s != STM_OK) { stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return s; }
    stm_bdev_set_layout_bytes(d, caps->size_bytes);
    s = format_wipe_labels(d, caps->size_bytes);
    if (s != STM_OK) { stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return s; }

    stm_alloc *a = NULL;
    s = stm_alloc_create(d, opts->pool_uuid, opts->device_uuid,
                          opts->bootstrap_size_bytes, &a);
    if (s != STM_OK) { stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return s; }

    /* P5-1: degenerate 1-device pool. Role/class default to
     * DATA/SSD for MVP — P5-4 will surface these as admin knobs. */
    stm_pool_open_opts popts;
    memset(&popts, 0, sizeof popts);
    popts.pool_uuid[0] = opts->pool_uuid[0];
    popts.pool_uuid[1] = opts->pool_uuid[1];
    popts.device_count = 1;
    popts.devices[0].uuid[0]    = opts->device_uuid[0];
    popts.devices[0].uuid[1]    = opts->device_uuid[1];
    popts.devices[0].size_bytes = caps->size_bytes;
    popts.devices[0].role       = STM_DEV_ROLE_DATA;
    popts.devices[0].class_     = STM_DEV_CLASS_SSD;
    popts.devices[0].state      = STM_DEV_STATE_ONLINE;
    popts.devices[0].bdev       = d;
    stm_pool *pool = NULL;
    s = stm_pool_open(&popts, &pool);
    if (s != STM_OK) { stm_alloc_close(a); stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return s; }

    stm_sync *sync = NULL;
    s = stm_sync_create(pool, a, &wk, NULL, opts->cipher, &sync);
    if (s != STM_OK) { stm_pool_close(pool); stm_alloc_close(a); stm_bdev_close(d); stm_hybrid_keys_wipe(&wk); return s; }

    /* TLY-A1: bind the pool_serial BEFORE the first commit so it
     * lands in the initial uberblock. If caller passed all-zero (or
     * zero-init'd opts), CSPRNG-generate 16 bytes AND write them back
     * into `opts->pool_serial` so the caller can read the bound
     * value (the Thylacine-installer flow per §3.5 of the API spec).
     * Caller's explicit non-zero value passes through unchanged.
     *
     * R137 P2-3 close: `opts` is now non-const at the signature so
     * the write-back is documented in the type system. */
    {
        bool all_zero = true;
        for (int i = 0; i < 16; i++) {
            if (opts->pool_serial[i] != 0) { all_zero = false; break; }
        }
        if (all_zero) {
            stm_random_bytes(opts->pool_serial, 16);
        }
        stm_sync_set_pool_serial(sync, opts->pool_serial);
    }

    /* First commit: lays down the initial uberblock at gen=1 so a
     * subsequent stm_fs_mount finds something to read. */
    s = stm_sync_commit(sync);
    if (s != STM_OK) {
        stm_sync_close(sync);
        stm_pool_close(pool);
        stm_alloc_close(a);
        stm_bdev_close(d);
        stm_hybrid_keys_wipe(&wk);      /* R10 P1-1 */
        return s;
    }

    /* Tidy close. The format does NOT leave an open handle — caller
     * must stm_fs_mount afterward. */
    stm_sync_close(sync);
    stm_pool_close(pool);
    stm_alloc_close(a);
    stm_bdev_close(d);
    stm_hybrid_keys_wipe(&wk);
    return STM_OK;
}

/* ========================================================================= */
/* Mount.                                                                     */
/* ========================================================================= */

/* SWISS-4q-flush forward decls — referenced by stm_fs_commit /
 * stm_fs_unmount BEFORE the static definitions below. */
static stm_status fs_flush_ino_locked(stm_fs *fs, uint64_t ds, uint64_t ino);
static stm_status fs_flush_all_locked(stm_fs *fs);
/* R128 P1-1 + P1-2 helpers. The cleanup returns true iff it actually
 * truncated extents (i.e., reclaim work is pending). */
static bool fs_freed_inode_cleanup_locked(stm_fs *fs, uint64_t ds,
                                          uint64_t ino,
                                          const struct stm_inode_value *cv,
                                          size_t e_claimed);
static void fs_retire_freed_ino_locked(stm_fs *fs, uint64_t ds, uint64_t ino);
static stm_status fs_claim_free_drops(stm_fs *fs, uint64_t ds, uint64_t ino,
                                      const struct stm_inode_value *cv,
                                      size_t *out_e, bool *out_any);
static stm_status fs_free_left(stm_fs *fs, uint64_t ds, uint64_t ino);
static bool fs_free_stays(stm_status s);
static uint64_t fs_left_freed(stm_fs *fs);
static bool fs_sweep_after(stm_fs *fs, uint64_t ds, stm_status s,
                           uint64_t freed);
/* s = `op`, again as long as the sweep of dataset `ds` that follows an answer
 * `swept` takes says so (fs_sweep_after). Every op an orphan's room may serve
 * goes through here: the counter is read before each try, or what is freed
 * between the refusal and the reading is missed (left_two.tla, read_after). */
#define FS_SWEPT(fs, ds, s, op, swept) do {                                \
        uint64_t freed_;                                                   \
        do {                                                               \
            freed_ = fs_left_freed(fs);                                    \
            (s) = (op);                                                    \
        } while ((swept) && fs_sweep_after(fs, ds, s, freed_));            \
    } while (0)
static bool fs_post_inode_free_reclaim_locked(stm_fs *fs, uint64_t *swept);
/* CF-4 C: reclaim-on-ENOSPC backstop -- sweep deferred PENDING then signal
 * a retry (wedges in place on a crash-equivalent commit failure). Used by
 * the reserve-bearing paths (write, the flush helpers, commit). *due is
 * FS_DUE_ALL before an op's first round. */
#define FS_DUE_ALL UINT64_MAX
static bool fs_reclaim_on_enospc_locked(stm_fs *fs, fs_since since,
                                        uint64_t *due, stm_status *why);

/* The dirty buffer's hold on the pool: every attached device keeps the
 * buffered blocks out of every allocation but the drain's. */
static stm_status fs_dirty_reserve(void *user, uint64_t blocks)
{
    return stm_sync_dirty_reserve(((stm_fs *)user)->sync, blocks);
}

static void fs_dirty_release(void *user, uint64_t blocks)
{
    stm_sync_dirty_release(((stm_fs *)user)->sync, blocks);
}

/* The sync wedged itself (a commit, or a data op whose index change failed
 * part way): the fs refuses from then on too, so no later write is
 * acknowledged into a pool that can no longer commit. Runs under the
 * sync's lock. */
static void fs_sync_wedged(void *user)
{
    atomic_store_explicit(&((stm_fs *)user)->wedged, true,
                          memory_order_release);
}

/* fs_new's unwind of the locks it initialises first. */
static void fs_new_mutexes_destroy(stm_fs *fs)
{
    pthread_cond_destroy(&fs->dirty_cv);
    pthread_mutex_destroy(&fs->admit_mu);
    pthread_mutex_destroy(&fs->promote_cur_mu);
    pthread_mutex_destroy(&fs->werr_mu);
    pthread_mutex_destroy(&fs->dir_move_mu);
}

static stm_fs *fs_new(stm_bdev *d, stm_pool *pool,
                       stm_alloc *a, stm_sync *sync, bool ro,
                       const char *keyfile_path,
                       const char *janus_socket)
{
    stm_fs *fs = calloc(1, sizeof *fs);
    if (fs && pthread_mutex_init(&fs->dir_move_mu, NULL) != 0) {
        free(fs);
        return NULL;
    }
    if (!fs) return NULL;
    if (pthread_mutex_init(&fs->werr_mu, NULL) != 0) {
        pthread_mutex_destroy(&fs->dir_move_mu);
        free(fs);
        return NULL;
    }
    if (pthread_mutex_init(&fs->promote_cur_mu, NULL) != 0) {
        pthread_mutex_destroy(&fs->werr_mu);
        pthread_mutex_destroy(&fs->dir_move_mu);
        free(fs);
        return NULL;
    }
    if (pthread_mutex_init(&fs->admit_mu, NULL) != 0) {
        pthread_mutex_destroy(&fs->promote_cur_mu);
        pthread_mutex_destroy(&fs->werr_mu);
        pthread_mutex_destroy(&fs->dir_move_mu);
        free(fs);
        return NULL;
    }
    if (stm_mono_cv_init(&fs->dirty_cv) != 0) {
        pthread_mutex_destroy(&fs->admit_mu);
        pthread_mutex_destroy(&fs->promote_cur_mu);
        pthread_mutex_destroy(&fs->werr_mu);
        pthread_mutex_destroy(&fs->dir_move_mu);
        free(fs);
        return NULL;
    }
    /* Both prefer writers on every C library (stm_rwlock): a stream of
     * SH takers (the PARALLEL-3 ops) must not starve a queued EX taker
     * (stm_fs_unmount, stm_fs_commit, stm_fs_mark_wedged, every unported
     * op; R133 P1-1), nor the txn readers (sub-threshold writes on N
     * worker threads) the ENOSPC reclaim's wrlock at pool-full (R3-F1).
     * musl's and glibc's default locks prefer readers. */
    if (stm_rwlock_init(&fs->global) != 0) {
        fs_new_mutexes_destroy(fs);
        free(fs);
        return NULL;
    }
    if (stm_rwlock_init(&fs->txn) != 0) {
        stm_rwlock_destroy(&fs->global);
        fs_new_mutexes_destroy(fs);
        free(fs);
        return NULL;
    }
    if (keyfile_path) {
        fs->keyfile_path = strdup(keyfile_path);
        if (!fs->keyfile_path) {
            stm_rwlock_destroy(&fs->txn);
            stm_rwlock_destroy(&fs->global);
            fs_new_mutexes_destroy(fs);
            free(fs);
            return NULL;
        }
    }
    if (janus_socket) {
        fs->janus_socket = strdup(janus_socket);
        if (!fs->janus_socket) {
            free(fs->keyfile_path);
            stm_rwlock_destroy(&fs->txn);
            stm_rwlock_destroy(&fs->global);
            fs_new_mutexes_destroy(fs);
            free(fs);
            return NULL;
        }
    }
    fs->bdev      = d;
    /* fs->pool and fs->sync are SET ONCE here and IMMUTABLE for the
     * lifetime of the stm_fs handle (no rebind path — mount creates a
     * fresh stm_fs; remount via mount-bump runs at sync layer). This
     * is the no-lock contract that stm_fs_pool() and stm_fs_sync()
     * depend on (R129 P3-4 doc carry): concurrent /ctl/ threads and
     * 9P FS threads read these accessors without fs->lock because
     * the pointers can't move. Any future code path that would
     * mutate either pointer post-mount MUST take fs->lock AND lift
     * the no-lock claim from the accessors' headers (fs.h L2389+). */
    fs->pool      = pool;
    fs->alloc     = a;
    fs->sync      = sync;
    fs->locks     = stm_lock_table_create();
    if (!fs->locks) {
        free(fs->janus_socket);
        free(fs->keyfile_path);
        stm_rwlock_destroy(&fs->txn);
        stm_rwlock_destroy(&fs->global);
        fs_new_mutexes_destroy(fs);
        free(fs);
        return NULL;
    }
    /* SWISS-4q-flush: per-fs dirty buffer (writeback.tla state).
     * Quiescent at v1 step 1 — created here, drop_ino called on
     * unlink/truncate, destroyed at unmount, never inserted. Next
     * chunk activates writes + reads + commit-flush. */
    stm_status dbuf_rc = stm_dirty_buffer_create(STM_FLUSH_INODE_CAP_BYTES,
                                                  STM_FLUSH_GLOBAL_CAP_BYTES,
                                                  &fs->dirty_buffer);
    if (dbuf_rc != STM_OK) {
        stm_lock_table_close(fs->locks);
        free(fs->janus_socket);
        free(fs->keyfile_path);
        stm_rwlock_destroy(&fs->txn);
        stm_rwlock_destroy(&fs->global);
        fs_new_mutexes_destroy(fs);
        free(fs);
        return NULL;
    }
    fs->charge_factor = 1u;
    if (sync) {
        /* A drain may write a record in pieces as short as the free runs:
         * up to 2 blocks per block of data on one device, 3 on any device
         * of a mirror (sync_write_reserve_pieces_locked). */
        stm_redundancy_profile rp;
        fs->charge_factor = stm_sync_redundancy_get(sync, &rp) == STM_OK &&
                            rp.kind == STM_RED_MIRROR && rp.mirror_n > 1u
                          ? 3u : 2u;
        stm_dirty_buffer_set_charge_factor(fs->dirty_buffer,
                                           fs->charge_factor);
        stm_sync_set_dirty_guard(sync, true);
        stm_dirty_buffer_set_reservation(fs->dirty_buffer, fs_dirty_reserve,
                                         fs_dirty_release, fs);
    }
    /* 9.8-LF-3: atomic init at fs allocation (single-threaded — no race
     * with the wait-free readers, which never see fs until fs_new returns). */
    atomic_init(&fs->read_only, ro);
    atomic_init(&fs->wedged, false);
    if (sync) stm_sync_set_wedge_hook(sync, fs_sync_wedged, fs);
    return fs;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static stm_fs_mount_open_hook g_mount_open_hook;
static void *g_mount_open_hook_arg;
#endif

stm_status stm_fs_mount(const char *path,
                         const stm_fs_mount_opts *opts,
                         stm_fs **out_fs)
{
    if (opts && opts->scan_refusal)
        memset(opts->scan_refusal, 0, sizeof *opts->scan_refusal);
    if (!path || !opts || !out_fs) return STM_EINVAL;

    /* 9.8-LF-3: ensure EBR substrate is initialised before any code path
     * that might enter an epoch. Idempotent — safe to call on every mount.
     * The first mount after process start does the real init; subsequent
     * mounts are a noop. */
    stm_status ers = stm_ebr_init();
    if (ers != STM_OK) return ers;

    /* P4-4b: exactly one key source. */
    int have_kf = opts->keyfile_path != NULL;
    int have_jn = opts->janus_socket != NULL;
    if (have_kf == have_jn) return STM_EINVAL;
    /* Keys already loaded are a key file's. */
    if (opts->wrap_keys && !have_kf) return STM_EINVAL;

    stm_hybrid_keys   wk = {0};
    stm_janus_client *janus = NULL;

    if (opts->wrap_keys) {
        wk = *opts->wrap_keys;
    } else if (have_kf) {
        /* SWISS-4m: if caller supplied a passphrase, the keyfile is
         * KFP1-encrypted. Otherwise legacy plaintext path. */
        stm_status ks = (opts->keyfile_passphrase && opts->keyfile_passphrase_len > 0)
            ? stm_keyfile_load_passphrase(opts->keyfile_path,
                                              opts->keyfile_passphrase,
                                              opts->keyfile_passphrase_len,
                                              &wk)
            : stm_keyfile_load(opts->keyfile_path, &wk);
        if (ks != STM_OK) return ks;
    } else {
        stm_status js = stm_janus_client_connect(opts->janus_socket, &janus);
        if (js != STM_OK) return js;
    }

    stm_bdev_open_opts bopts = stm_bdev_open_opts_default();
    bopts.read_only = opts->read_only;
    bopts.claimed_fd = opts->claimed_fd;
    stm_bdev *d = NULL;
    stm_status s = stm_bdev_open(path, &bopts, &d);
    if (s != STM_OK) {
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    /* P5-1: peek the durable uberblock to discover the pool's
     * roster (pool_uuid, per-device uuid / role / class / state),
     * then construct an stm_pool handle that MATCHES the UB. Sync
     * will validate the match; a mismatch means either programmer
     * error here or tampered roster bytes in the UB. */
    stm_uberblock peek_ub;
    {
        uint32_t peek_lbl = 0, peek_slot = 0;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (g_mount_open_hook)
            g_mount_open_hook(d, STM_FS_MOUNT_HOOK_PEEK, g_mount_open_hook_arg);
#endif
        stm_bdev_settle(d);
        /* One device here; with more, stm_sync_open's strict scan rules. */
        s = stm_sb_mount_scan_ex(d, true, &peek_ub, &peek_lbl, &peek_slot,
                                 opts->scan_refusal);
        if (s != STM_OK) {
            stm_bdev_close(d);
            stm_hybrid_keys_wipe(&wk);
            if (janus) stm_janus_client_disconnect(janus);
            return s;
        }
    }

    /* TLY-A1: pool_serial binding check, before any further state
     * touches. STRATUM-API-V1.md §3.3 comparison matrix:
     *   - opts->expected_pool_serial == NULL:
     *       mount succeeds regardless of on-disk value (caller did
     *       not ask for binding).
     *   - both on-disk and expected all-zero:
     *       mount succeeds (legitimate unbound pool, caller passed
     *       all-zero — vacuously satisfied).
     *   - on-disk all-zero, expected non-zero:
     *       STM_ESERIAL (don't silently mount an unbound pool when
     *       binding was requested — the spec's explicit guarantee).
     *   - both non-zero, equal:
     *       mount succeeds.
     *   - both non-zero, unequal:
     *       STM_ESERIAL.
     *
     * Constant-time compare via stm_ct_memequal would be overkill —
     * this isn't a secret; the attacker model is "tampered device,"
     * not "side-channel on a running process." memcmp is fine. */
    if (opts->expected_pool_serial) {
        const uint8_t *exp = opts->expected_pool_serial;
        bool exp_zero  = true;
        bool disk_zero = true;
        for (int i = 0; i < 16; i++) {
            if (exp[i] != 0)                   exp_zero = false;
            if (peek_ub.ub_pool_serial[i] != 0) disk_zero = false;
        }
        bool refused = false;
        if (disk_zero && !exp_zero) {
            /* "on-disk all-zero but arg non-zero: mount fails with
             * STM_ESERIAL (don't silently mount an unbound pool
             * when binding was requested)" — §3.3 of the API spec. */
            refused = true;
        } else if (!disk_zero && !exp_zero) {
            if (memcmp(peek_ub.ub_pool_serial, exp, 16) != 0) {
                refused = true;
            }
        }
        /* (disk_zero && exp_zero) and (!disk_zero && exp_zero) both
         * succeed: the first is "unbound pool, caller didn't bind"
         * (vacuous OK); the second is "bound pool, caller didn't ask
         * to check" — but we got here via expected_pool_serial != NULL,
         * so we DO want to check. The all-zero arg case has to mean
         * something explicit. The spec's row "all-zero arg vs bound
         * pool: STM_ESERIAL" makes this concrete — caller's all-zero
         * is NOT a wildcard. */
        if (!disk_zero && exp_zero) {
            refused = true;
        }
        if (refused) {
            stm_bdev_close(d);
            stm_hybrid_keys_wipe(&wk);
            if (janus) stm_janus_client_disconnect(janus);
            return STM_ESERIAL;
        }
    }

    uint16_t peek_device_count = stm_load_le16(peek_ub.ub_device_count);
    uint16_t peek_device_id    = stm_load_le16(peek_ub.ub_device_id);
    if (peek_device_count == 0 ||
        peek_device_count > STM_POOL_DEVICES_MAX ||
        peek_device_id >= peek_device_count) {
        stm_bdev_close(d);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_ECORRUPT;
    }
    stm_pool_device peek_devs[STM_POOL_DEVICES_MAX];
    memset(peek_devs, 0, sizeof peek_devs);
    s = stm_pool_roster_decode(peek_ub.ub_roster, peek_device_count, peek_devs);
    if (s != STM_OK) {
        stm_bdev_close(d);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }
    /* Bind THIS bdev into the slot that matches its uuid (the UB's
     * ub_device_id). P5-2 generalizes this to multi-device path
     * resolution; P5-1 has only the one slot. */
    peek_devs[peek_device_id].bdev = d;

    stm_pool_open_opts popts;
    memset(&popts, 0, sizeof popts);
    popts.pool_uuid[0] = stm_load_le64(peek_ub.ub_pool_uuid[0]);
    popts.pool_uuid[1] = stm_load_le64(peek_ub.ub_pool_uuid[1]);
    popts.read_only    = opts->read_only;
    popts.device_count = peek_device_count;
    for (size_t i = 0; i < peek_device_count; i++) {
        popts.devices[i] = peek_devs[i];
    }
    /* P5-1 N=1: slots other than peek_device_id won't have bdevs
     * assigned, but there ARE none. For P5-2 multi-device, caller
     * supplies a path list and we bind each bdev in the loop above. */
    stm_pool *pool = NULL;
    s = stm_pool_open(&popts, &pool);
    if (s != STM_OK) {
        stm_bdev_close(d);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    stm_alloc *a = NULL;
    s = stm_alloc_open_blank(d, &a);
    if (s != STM_OK) {
        stm_pool_close(pool);
        stm_bdev_close(d);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    /* TLY-A3-keyslot: load the corvus session token (if configured)
     * into an mlock'd buffer for the mount-time unwrap of any
     * CORVUS-tagged keyschema slot. corvus is configured iff a token
     * file was given; the socket path defaults inside the corvus
     * client when NULL. */
    uint8_t *corvus_token = NULL;
    stm_corvus_mount_cfg corvus_cfg = {0};
    const stm_corvus_mount_cfg *corvus_cfg_p = NULL;
    if (opts->corvus_session_token_file) {
        /* R145 P2-1: the corvus session token is a bearer credential —
         * anyone who can read the file can unwrap every per-dataset
         * DEK over corvus. Refuse a token file that is not a regular
         * file owned by the caller with no group/other access bits
         * (0400/0600 posture). `stm_corvus_load_token` explicitly
         * defers this check to its caller; mirrors the `.key`
         * second-factor + SO_PEERCRED fail-closed doctrine. */
        struct stat tok_st;
        if (stat(opts->corvus_session_token_file, &tok_st) != 0) {
            stm_alloc_close(a);
            stm_pool_close(pool);
            stm_bdev_close(d);
            stm_hybrid_keys_wipe(&wk);
            if (janus) stm_janus_client_disconnect(janus);
            return STM_ENOENT;
        }
        if (!S_ISREG(tok_st.st_mode) ||
            tok_st.st_uid != geteuid() ||
            (tok_st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
            stm_alloc_close(a);
            stm_pool_close(pool);
            stm_bdev_close(d);
            stm_hybrid_keys_wipe(&wk);
            if (janus) stm_janus_client_disconnect(janus);
            return STM_EACCES;
        }
        corvus_token = malloc(STM_CORVUS_TOKEN_LEN);
        if (!corvus_token) {
            stm_alloc_close(a);
            stm_pool_close(pool);
            stm_bdev_close(d);
            stm_hybrid_keys_wipe(&wk);
            if (janus) stm_janus_client_disconnect(janus);
            return STM_ENOMEM;
        }
        (void)mlock(corvus_token, STM_CORVUS_TOKEN_LEN);
        stm_status ts = stm_corvus_load_token(opts->corvus_session_token_file,
                                                corvus_token);
        if (ts != STM_OK) {
            stm_ct_memzero(corvus_token, STM_CORVUS_TOKEN_LEN);
            (void)munlock(corvus_token, STM_CORVUS_TOKEN_LEN);
            free(corvus_token);
            stm_alloc_close(a);
            stm_pool_close(pool);
            stm_bdev_close(d);
            stm_hybrid_keys_wipe(&wk);
            if (janus) stm_janus_client_disconnect(janus);
            return ts;
        }
        corvus_cfg.socket_path   = opts->corvus_socket;
        corvus_cfg.session_token = corvus_token;
        /* Timeouts 0 → the corvus client substitutes its
         * production-safe defaults (R144 P2-1); n_retries 3 is the
         * full Q9 backoff schedule [100, 500, 2000] ms. */
        corvus_cfg.n_retries = 3;
        corvus_cfg_p = &corvus_cfg;
    }

    stm_sync *sync = NULL;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (g_mount_open_hook)
        g_mount_open_hook(d, STM_FS_MOUNT_HOOK_SYNC_OPEN, g_mount_open_hook_arg);
#endif
    s = stm_sync_open_ex(pool, a,
                         have_kf ? &wk : NULL,
                         have_jn ? janus : NULL,
                         corvus_cfg_p,
                         opts->scan_refusal,
                         &sync);
    /* The session token is needed only for the mount-time unwrap;
     * the resulting DEKs now live in the sync DEK map (zeroed at
     * unmount via sync_dek_wipe_all). Scrub + release the token
     * regardless of outcome — it is not retained past mount. */
    if (corvus_token) {
        stm_ct_memzero(corvus_token, STM_CORVUS_TOKEN_LEN);
        (void)munlock(corvus_token, STM_CORVUS_TOKEN_LEN);
        free(corvus_token);
        corvus_token = NULL;
    }
    /* A read-write ask whose claim met a medium refusing writes opened a
     * read-only sync: the mount refuses rather than serve a read-write fs
     * whose every write fails (the caller may mount read-only). */
    if (s == STM_OK && !opts->read_only) {
        stm_sync_info si;
        s = stm_sync_info_get(sync, &si);
        if (s == STM_OK && si.read_only) s = STM_EROFS;
        if (s != STM_OK) {
            stm_sync_close(sync);
            sync = NULL;
        }
    }
    if (s != STM_OK) {
        stm_alloc_close(a);
        stm_pool_close(pool);
        stm_bdev_close(d);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    stm_fs *fs = fs_new(d, pool, a, sync, opts->read_only,
                          opts->keyfile_path, opts->janus_socket);
    if (!fs) {
        stm_sync_close(sync);
        stm_alloc_close(a);
        stm_pool_close(pool);
        stm_bdev_close(d);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_ENOMEM;
    }

    /* 9.7-impl-6e: clone_check_cb wiring is ALREADY done by
     * stm_sync_open + stm_sync_create (sync.c::sync_clone_check_cb).
     * No fs.c install needed — the snapshot index in fs->sync already
     * has the cb bound to fs->sync's dataset_idx by the time we
     * return here. The design's "fs.c installs a callback at mount"
     * note (§9.1.5) was historical drift; sync.c got there first at
     * P6-clone time. clone.tla::SnapWithClonesUndeletable enforcement
     * is therefore live at mount with no impl-6e wiring required. */

    /* (bn) 2b: the first admission epoch, read from every present
     * dataset's engine; then the read path's advisory writes ask it. */
    fs_admit_reset(fs);
    stm_sync_set_read_hit_gate(fs->sync, fs_read_hit_gate, fs);

    /* SWISS-4m1: cache the UNWRAPPED hybrid keypair for later
     * stm_fs_create_dataset reloads. Eliminates the SWISS-4m cached-
     * passphrase posture — plaintext bytes no longer survive past the
     * mount's KDF call. The wrap keys are exactly as sensitive as
     * the dataset DEKs they wrap, so no new exposure here.
     * Best-effort mlock to keep the page out of swap.
     *
     * Skipped for janus-routed mounts: the janus client reconnects
     * fresh on each create_dataset call; no fs-side cache needed. */
    if (have_kf) {
        stm_hybrid_keys *cached = malloc(sizeof *cached);
        if (!cached) {
            (void)stm_fs_unmount(fs);
            stm_hybrid_keys_wipe(&wk);
            if (janus) stm_janus_client_disconnect(janus);
            return STM_ENOMEM;
        }
        (void)mlock(cached, sizeof *cached);
        memcpy(cached->pk, wk.pk, sizeof wk.pk);
        memcpy(cached->sk, wk.sk, sizeof wk.sk);
        fs->cached_keys = cached;
    }

    *out_fs = fs;
    /* The raw DEK is already installed in the allocator's crypt ctx —
     * the client is no longer needed. Disconnect after sync_open; the
     * keyfile's hybrid_sk is also wiped now that unwrap is done. */
    stm_hybrid_keys_wipe(&wk);
    if (janus) stm_janus_client_disconnect(janus);
    return STM_OK;
}

/* ========================================================================= */
/* Unmount.                                                                   */
/* ========================================================================= */

/* A write-error line: to the event sink, or with none installed to stderr,
 * so lost bytes are still told of at a shutdown that removed the sink.
 * The lines go out under the fs's locks, so stderr takes at most
 * FS_WERR_STDERR_MAX of them a mount and then one saying the rest go
 * untold, far less than a pipe holds: a reader that stalls cannot block
 * a lock holder on them. The unmount's count (always) goes regardless;
 * the fsyncs report each drop either way. Caller holds werr_mu. */
static void fs_werr_event_locked(stm_fs *fs, const char *line, bool always)
{
    if (fs->event_sink) {
        fs->event_sink(fs->event_sink_ctx, line);
        return;
    }
    if (!always) {
        if (fs->werr_stderr_lines > FS_WERR_STDERR_MAX) return;
        if (fs->werr_stderr_lines++ == FS_WERR_STDERR_MAX) {
            fputs("STRATUM-FS: write-error: later lines go untold (no event "
                  "sink); the fsyncs and the unmount still report\n", stderr);
            return;
        }
    }
    fprintf(stderr, "STRATUM-FS: %s\n", line);
}

/* Write out what is buffered: an inode's, a dataset's or all of it. `all`: for the room it
 * holds against its drain; one run that no place takes does not keep the others'. */
typedef enum { FS_DRAIN_INO, FS_DRAIN_DATASET, FS_DRAIN_POOL } fs_drain_of;
static stm_status fs_drain_once(stm_fs *fs, fs_drain_of of, uint64_t ds, uint64_t ino,
                                bool all);
/* Start an epoch: every present dataset's engine debt as it stands,
 * no claims, and device 0's available space and stores as this commit
 * left them. A dataset whose engine is closed keeps the worst case of
 * its last epoch (it cannot change while closed); one never seen is read
 * by opening its engine. The sync's locks are taken before admit_mu,
 * never under it (the read-hit gate takes admit_mu under s->lock). On a
 * failure every admission answers it until a later epoch reads cleanly.
 * Caller excludes every span (fs->global EX or fs->txn WRLOCK). */
static void fs_admit_reset(stm_fs *fs)
{
    uint64_t avail = 0, runs = 0;
    stm_sync_stores stores;
    stm_status s = stm_sync_meta_avail(fs->sync, &avail);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* The floored commit just made left the reserve it stood for. */
    bool check_stores = s == STM_OK && fs->check_res_armed;
    if (check_stores && avail < fs->check_res) {
        fprintf(stderr, "STRATUM-FS TESTING: after a floored commit %llu "
                "nodes are available, below the reserve %llu it kept\n",
                (unsigned long long)avail, (unsigned long long)fs->check_res);
        abort();
    }
    fs->check_res_armed = false;
    /* A node of the lists that reads again was in nobody's count. */
    stm_snapshot_lists_stats lists;
    stm_snapshot_index_lists_stats(stm_sync_snapshot_index(fs->sync), &lists);
    if (lists.again != fs->check_again) check_stores = false;
    fs->check_again = lists.again;
    fs->left_unadmitted = false;
#endif
    if (s == STM_OK) s = stm_sync_meta_stores(fs->sync, &stores);
    if (s == STM_OK) s = stm_sync_meta_free_runs(fs->sync, &runs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    uint64_t *ids = NULL;
    size_t n = 0;
    if (s == STM_OK && didx) {
        s = stm_dataset_index_present_engines(didx, NULL, 0, &n);
        if (s == STM_ERANGE) s = STM_OK;
        if (s == STM_OK && n) {
            ids = calloc(n, sizeof *ids);
            if (!ids) s = STM_ENOMEM;
            else s = stm_dataset_index_present_engines(didx, ids, n, &n);
        }
    }
    fs_admit_eng *tab = NULL;
    if (s == STM_OK && n) {
        tab = calloc(n, sizeof *tab);
        if (!tab) s = STM_ENOMEM;
    }
    /* Every present dataset's debt as its engine holds it: an engine a
     * rollback closed opens again at the snapshot's tree, whose shape
     * (and any messages an older pool left at rest) only a read of it
     * knows. A debt that does not read refuses its own dataset's claims
     * this epoch, not the pool's. Read before admit_mu, as a tree's first
     * read walks its internal nodes; the commit's exclusion keeps every
     * engine still. */
    for (size_t i = 0; s == STM_OK && i < n; i++) {
        tab[i].ds = ids[i];
        tab[i].err = fs_admit_debt(fs, ids[i], &tab[i].snap);
        if (tab[i].err != STM_OK)
            memset(&tab[i].snap, 0, sizeof tab[i].snap);
    }

    pthread_mutex_lock(&fs->admit_mu);
    fs_admit_trees t = { 0 };
#ifdef STRATUM_BUILD_TESTING_HOOKS
    bool first_read = false;
#endif
    for (size_t i = 0; s == STM_OK && i < n; i++) {
        fs_admit_eng_refresh(fs, &tab[i]);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (tab[i].err == STM_OK) {
            const fs_admit_eng *old = fs_admit_find(fs, tab[i].ds);
            if (old && old->err != STM_OK && old->res == 0u)
                first_read = true;
            if (fs->check_rb_armed && tab[i].ds == fs->check_rb_ds &&
                tab[i].res != fs->check_rb_res) {
                fprintf(stderr, "STRATUM-FS TESTING: a rollback priced "
                        "dataset %llu's delete at %llu nodes, its restored "
                        "tree reads %llu\n",
                        (unsigned long long)tab[i].ds,
                        (unsigned long long)fs->check_rb_res,
                        (unsigned long long)tab[i].res);
                abort();
            }
        }
#endif
        /* A dataset whose debt did not read commits idle, so its tree is
         * the one the last epoch's entry priced a delete in (a rollback
         * prices the tree it makes live there before its commit,
         * fs_admit_rollback). One no epoch read since mount keeps no
         * delete until one does; its ops are refused meanwhile. */
        if (tab[i].err != STM_OK) {
            const fs_admit_eng *old = fs_admit_find(fs, tab[i].ds);
            if (old) tab[i].res = old->res;
        }
        fs_admit_trees_move(&t, NULL, &tab[i]);
    }
    if (s == STM_OK) {
        free(fs->admit_eng);
        fs->admit_eng     = tab;
        fs->admit_n       = (uint32_t)n;
        fs->admit_cap     = (uint32_t)n;
        tab               = NULL;
        fs->admit_engines = t;
        fs->admit_avail   = avail;
        fs->admit_stores  = stores;
        fs->admit_runs    = runs;
        memset(&fs->admit_growth, 0, sizeof fs->admit_growth);
    }
    fs->admit_frag = fs->admit_xdrops = 0;
    fs->admit_freed = 0;
    if (fs->admit_ino_cap != 0u)
        memset(fs->admit_ino, 0, (size_t)fs->admit_ino_cap * sizeof *fs->admit_ino);
    fs->admit_ino_n = 0;
    if (fs->admit_iou_n != 0u)
        memset(fs->admit_iou_at, 0, (size_t)fs->admit_iou_cap * 2u * sizeof *fs->admit_iou_at);
    fs->admit_iou_n = 0;
    fs->admit_err = s;
    fs->admit_any = false;
    fs->admit_epoch++;
    fs->early = false;
    fs->early_from = s == STM_OK ? fs_admit_early_from(fs) : UINT64_MAX;
    atomic_store_explicit(&fs->meta_growing, false, memory_order_release);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* The stores are no larger than that commit's reserve took them to be. */
    if (check_stores && s == STM_OK && !first_read) {
        uint64_t need = fs_delete_stores_price(&fs->admit_stores,
                                               fs_admit_res_most(fs));
        if (need > fs->check_res_stores) {
            fprintf(stderr, "STRATUM-FS TESTING: a minimal delete after a "
                    "floored commit charges %llu nodes of the stores, past "
                    "the %llu its reserve held\n", (unsigned long long)need,
                    (unsigned long long)fs->check_res_stores);
            abort();
        }
    }
    fs->check_rb_armed = false;
    /* INV-2 as this epoch prices it, kept by every commit once it held: a
     * tree a commit made live (a rollback's) prices its delete afresh. A
     * pool mounted short of it (an older pool's state, not one admitted
     * ops reached) is held to it from the first epoch that has it, and so
     * is the epoch a dataset no epoch read since mount first reads in (it
     * kept no delete until then, 31.2.3). */
    if (s == STM_OK && first_read) {
        fs->check_inv2_held = false;
    } else if (s == STM_OK) {
        uint64_t need = fs_admit_reserve(fs, &fs->admit_stores);
        bool fits = need <= avail;
        if (fs->check_inv2_held && !fits) {
            fprintf(stderr, "STRATUM-FS TESTING: after a commit a minimal "
                    "delete needs %llu nodes, past the %llu available\n",
                    (unsigned long long)need, (unsigned long long)avail);
            abort();
        }
        fs->check_inv2_held = fits;
    } else {
        fs->check_inv2_held = false;
    }
#endif
    pthread_mutex_unlock(&fs->admit_mu);
    free(tab);
    free(ids);
}

/* The nodes a growing commit leaves available as it ends its reserves, so that
 * with what it frees of the stores, and of a rollback's tree, the next one has
 * the deletes' reserve: at most what admission found left. *out_res: that
 * reserve, *out_stores: the stores' part of it. */
static uint64_t fs_meta_floor(stm_fs *fs, uint64_t *out_res,
                              uint64_t *out_stores)
{
    stm_sync_store_price p;
    pthread_mutex_lock(&fs->admit_mu);
    fs_admit_price(fs, &fs->admit_growth, &fs->admit_engines, &p);
    const uint64_t res = fs_admit_reserve(fs, &p.after);
    const uint64_t back = fs_sat_add(p.writes > p.grows ? p.writes - p.grows : 0u,
                                     fs->admit_freed);
    *out_res    = res;
    *out_stores = fs_delete_stores_price(&p.after, fs_admit_res_most(fs));
    pthread_mutex_unlock(&fs->admit_mu);
    return res > back ? res - back : 0u;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* The suite-wide checks on admission: before a commit, every engine took
 * no more messages than its claims this epoch; after it, no engine
 * reserved more than its bound. An engine the epoch has no entry for
 * took and reserved nothing (every dataset an op creates gets one).
 * Caller excludes every span. */
static void fs_admit_check(stm_fs *fs, bool after)
{
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) return;
    uint64_t *ids = NULL;
    size_t n = 0;
    stm_status ps = stm_dataset_index_present_engines(didx, NULL, 0, &n);
    if ((ps == STM_OK || ps == STM_ERANGE) && n != 0u) {
        ids = calloc(n, sizeof *ids);
        if (!ids ||
            stm_dataset_index_present_engines(didx, ids, n, &n) != STM_OK)
            n = 0;
    } else {
        n = 0;
    }
    pthread_mutex_lock(&fs->admit_mu);
    for (uint32_t i = 0; fs->admit_err == STM_OK && i < fs->admit_n; i++) {
        const fs_admit_eng *e = &fs->admit_eng[i];
        stm_btree_engine *eng = NULL;
        if (stm_dataset_index_get_engine(didx, e->ds, &eng) != STM_OK)
            continue;
        if (after) {
            uint64_t r = stm_btree_engine_take_commit_reserves_for_test(eng);
            if (r > e->bound) {
                fprintf(stderr, "fs admission broken: dataset %llu reserved "
                        "%llu > bound %llu\n", (unsigned long long)e->ds,
                        (unsigned long long)r, (unsigned long long)e->bound);
                abort();
            }
            continue;
        }
        stm_btree_engine_debt d;
        if (e->err != STM_OK) continue;
        if (stm_btree_engine_debt_get(eng, &d) != STM_OK) continue;
        stm_btree_engine_claim c = fs_admit_eng_eff(fs, e);
        uint64_t puts  = d.n_put - e->snap.n_put;
        uint64_t dels  = d.n_del - e->snap.n_del;
        uint64_t bytes = d.n_put_bytes - e->snap.n_put_bytes;
        uint64_t spill = d.spill - e->snap.spill;
        /* A delete may spend a put the op claimed and did not make: in
         * stm_btree_engine_commit_bound a delete reaches a receiver as a
         * put does and adds no split, byte or spill, so the bound of the
         * claims covers it (vote 186: a free or an unlink claims the put
         * it makes when its record stays, and deletes it otherwise). */
        uint64_t spare = puts <= c.puts ? c.puts - puts : 0u;
        if (puts > c.puts || dels > fs_sat_add(c.dels, spare) ||
            bytes > c.put_bytes || spill > c.spill) {
            fprintf(stderr, "fs admission broken: dataset %llu took "
                    "%llu puts %llu dels %llu bytes %llu spill, claimed "
                    "%llu %llu %llu %llu\n", (unsigned long long)e->ds,
                    (unsigned long long)puts, (unsigned long long)dels,
                    (unsigned long long)bytes, (unsigned long long)spill,
                    (unsigned long long)c.puts,
                    (unsigned long long)c.dels,
                    (unsigned long long)c.put_bytes,
                    (unsigned long long)c.spill);
            abort();
        }
    }
    for (size_t k = 0; fs->admit_err == STM_OK && k < n; k++) {
        if (fs_admit_find(fs, ids[k])) continue;
        stm_btree_engine *eng = NULL;
        if (stm_dataset_index_get_engine(didx, ids[k], &eng) != STM_OK)
            continue;
        if (!after) {
            stm_btree_engine_debt d;
            if (stm_btree_engine_debt_get(eng, &d) == STM_OK &&
                (d.n_put != 0u || d.n_del != 0u || d.spill != 0u)) {
                fprintf(stderr, "fs admission broken: dataset %llu took "
                        "%llu puts %llu dels with no entry\n",
                        (unsigned long long)ids[k],
                        (unsigned long long)d.n_put,
                        (unsigned long long)d.n_del);
                abort();
            }
            continue;
        }
        uint64_t r = stm_btree_engine_take_commit_reserves_for_test(eng);
        if (r != 0u) {
            fprintf(stderr, "fs admission broken: dataset %llu reserved "
                    "%llu with no entry\n", (unsigned long long)ids[k],
                    (unsigned long long)r);
            abort();
        }
    }
    pthread_mutex_unlock(&fs->admit_mu);
    free(ids);
}

/* After a commit: it changed no key and wrote no node of a store beyond what
 * the epoch's claims say. What an op changes unclaimed shows here. Caller
 * excludes every span. */
static void fs_admit_check_stores(stm_fs *fs)
{
    stm_sync_stores now;
    if (stm_sync_meta_stores(fs->sync, &now) != STM_OK) return;
    char why[128] = "";
    pthread_mutex_lock(&fs->admit_mu);
    bool ok = fs->admit_err != STM_OK ||
              (fs->left_unadmitted && fs->drain_kind == FS_DRAIN_UNMOUNT);
    if (!ok) {
        stm_sync_store_growth g;
        fs_admit_growth_all(fs, &fs->admit_growth, &fs->admit_engines, &g);
        ok = stm_sync_stores_kept_for_test(&fs->admit_stores, &g, &now, why,
                                           sizeof why);
    }
    pthread_mutex_unlock(&fs->admit_mu);
    if (ok) return;
    fprintf(stderr, "fs admission broken: a store past its claims: %s\n", why);
    abort();
}
#endif

static int fs_rb_paddr_cmp(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* What only deleted snapshots named goes back by who allocated it, freed in the
 * generation being written. One that cannot go stays allocated, and is counted
 * (stm_snapshot_index_note_retained). */
typedef struct {
    stm_fs             *fs;
    stm_snapshot_index *idx;
    uint64_t            gen;
    const uint64_t     *view;       /* of a rollback: what is live again, sorted */
    size_t              n_view;
    const stm_extent_cold_ref *cold;    /* the same, of its cold records */
    size_t              n_cold;
} fs_reclaim;

static void fs_reclaim_block(void *ctx, uint64_t paddr)
{
    const fs_reclaim *c = ctx;
    /* No sound list has a block of the view born since: this entry is of another write, which
     * was given a block that the view has. The view's record is live now, with its count. */
    if (c->n_view != 0 && bsearch(&paddr, c->view, c->n_view, sizeof paddr, fs_rb_paddr_cmp))
        return;
    const uint16_t dev = stm_paddr_device(paddr);
    stm_alloc *a = stm_sync_alloc(c->fs->sync, dev);
    /* A device that left took its blocks along. */
    if (!a && stm_sync_slot_left(c->fs->sync, dev)) return;
    if (!a || stm_alloc_free(a, paddr, c->gen) != STM_OK)
        stm_snapshot_index_note_retained(c->idx, false);
}

static void fs_reclaim_node(void *ctx, uint64_t paddr)
{
    const fs_reclaim *c = ctx;
    stm_alloc *a = stm_sync_alloc(c->fs->sync, stm_paddr_device(paddr));
    stm_bootstrap *boot = a ? stm_alloc_bootstrap(a) : NULL;
    if (!boot || stm_bootstrap_free(boot, paddr, STM_BOOTSTRAP_NODE_BLOCKS,
                                    c->gen) != STM_OK)
        stm_snapshot_index_note_retained(c->idx, true);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static _Atomic(uint64_t) cold_looks;
uint64_t stm_fs_cold_looks_for_test(void)
{
    return atomic_load_explicit(&cold_looks, memory_order_relaxed);
}
#endif

/* Every comparison with a name of a view's: a test counts them. */
static int fs_cold_cmp(const stm_extent_cold_ref *v, size_t at,
                       const uint8_t hash[STM_CAS_HASH_LEN])
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    atomic_fetch_add_explicit(&cold_looks, 1u, memory_order_relaxed);
#endif
    return memcmp(v[at].content_hash, hash, STM_CAS_HASH_LEN);
}

/* Where the records of `hash` begin among `n` sorted by their hashes, or behind them (`past`). */
static size_t fs_cold_bound(const stm_extent_cold_ref *v, size_t n,
                            const uint8_t hash[STM_CAS_HASH_LEN], bool past)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2u;
        const int c = fs_cold_cmp(v, mid, hash);
        if (c < 0 || (past && c == 0)) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

/* Gives `n` names of a chunk back, but none of those that the records of `view`, sorted by
 * their hashes, have in it: a rollback makes them live, and where the count was short they
 * would go for others'. */
static stm_status fs_deref_beside(stm_cas_index *cidx, const uint8_t hash[STM_CAS_HASH_LEN],
                                  uint64_t n, const stm_extent_cold_ref *view, size_t n_view)
{
    const uint64_t keep = fs_cold_bound(view, n_view, hash, true) - fs_cold_bound(view, n_view, hash, false);
    if (keep != 0) {
        stm_cas_record chunk;
        const stm_status s = stm_cas_lookup(cidx, hash, &chunk);
        if (s != STM_OK) return s;
        const uint64_t rest = chunk.refcount > keep ? chunk.refcount - keep : 0u;
        if (n > rest) n = rest;
    }
    return n != 0 ? stm_cas_deref_many(cidx, hash, n) : STM_OK;
}

static void fs_reclaim_cold(void *ctx, const uint8_t hash[STM_SNAP_HASH_LEN],
                            uint64_t n)
{
    const fs_reclaim *c = ctx;
    stm_cas_index *cidx = stm_sync_cas_index(c->fs->sync);
    if (!cidx || fs_deref_beside(cidx, hash, n, c->cold, c->n_cold) != STM_OK)
        stm_snapshot_index_note_retained(c->idx, false);
}

static const stm_snapshot_reclaim_ops fs_reclaim_ops = {
    .free_block = fs_reclaim_block,
    .free_node  = fs_reclaim_node,
    .deref_cold = fs_reclaim_cold,
};

static bool fs_lists_owe(stm_fs *fs)
{
    return stm_snapshot_index_owes(stm_sync_snapshot_index(fs->sync));
}

/* Whether this epoch has room for a step of `most` entries. Caller holds
 * admit_mu. */
static stm_status fs_lists_step_ask(stm_fs *fs, uint64_t most)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->lists_step_rounds != 0u && most > fs->lists_step_fits) return STM_ENOSPC;
#endif
    const stm_sync_store_growth g = fs_lists_step_growth(most);
    return fs_admit_claims_locked(fs, NULL, 0, NULL, 0, &g, false, false);
}

/* A step of what deleted snapshots owe, for the commit that comes next: as much
 * as this epoch still has room for, and nothing in one too full, where the step
 * falls to the first commit of an epoch that holds nothing else, which has the
 * deletes' reserve. An error leaves the rest owed, for a later commit to try.
 * fs->lists_steps counts those that went on. The caller excludes every op's
 * mutation span. */
static uint64_t fs_lists_step(stm_fs *fs)
{
    if (!fs_lists_owe(fs)) return 0;
    stm_status s = STM_ENOSPC;
    uint64_t most = FS_LISTS_STEP_MOST;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->lists_step_most == STM_FS_LISTS_NO_STEP) return 0;
    if (fs->lists_step_most != 0u) most = fs->lists_step_most;
#endif
    pthread_mutex_lock(&fs->admit_mu);
    for (;;) {
        s = fs_lists_step_ask(fs, most);
        if (s != STM_ENOSPC || most / 2u < FS_LISTS_STEP_LEAST) break;
        most /= 2u;
    }
    pthread_mutex_unlock(&fs->admit_mu);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->lists_step_rounds != 0u) fs->lists_step_rounds--;
#endif
    if (s != STM_OK) return 0;
    fs_reclaim rc = {
        .fs = fs, .idx = stm_sync_snapshot_index(fs->sync),
        .gen = stm_sync_current_gen(fs->sync),
        .view = fs->going_live, .n_view = fs->n_going_live,
        .cold = fs->going_live_cold, .n_cold = fs->n_going_live_cold,
    };
    uint64_t freed = 0;
    s = stm_snapshot_collect(rc.idx, most, &fs_reclaim_ops, &rc, &freed);
    if (s == STM_OK) {
        fs->lists_steps++;
        fs->lists_step_gen = rc.gen;
    }
    return freed;
}

/* Commit, keeping the deletes' reserve when a growing claim was admitted
 * this epoch, and start the next epoch. The caller excludes every op's
 * mutation span -- fs->global EX, or fs->txn WRLOCK under SH (CF-4 C) --
 * so no message joins the commit after the reserve is read. */
static stm_status fs_sync_commit_only(stm_fs *fs)
{
    uint64_t floor = 0, res = 0, res_stores = 0;
    bool floored = atomic_load_explicit(&fs->meta_growing,
                                        memory_order_acquire);
    if (floored) floor = fs_meta_floor(fs, &res, &res_stores);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (floored)
        atomic_fetch_add_explicit(&fs->floored_commits, 1u,
                                  memory_order_relaxed);
    fs_admit_check(fs, false);
    if (stm_dirty_buffer_total_bytes(fs->dirty_buffer) != 0u) {
        fprintf(stderr, "STRATUM-FS TESTING: a commit with bytes still buffered\n");
        abort();
    }
#endif
    stm_status s = stm_sync_commit_floored(fs->sync, floor);
    if (s == STM_OK) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
        fs_admit_check(fs, true);
        fs_admit_check_stores(fs);
        fs->check_res_armed  = floored;
        fs->check_res        = res;
        fs->check_res_stores = res_stores;
        if (fs->uncounted_hook) fs->uncounted_hook(fs->uncounted_hook_arg);
#endif
        fs_admit_reset(fs);
        fs_commits_here++;
        pthread_mutex_lock(&fs->admit_mu);
        fs->dirty_since = 0;        /* no commit leaves bytes buffered */
        pthread_mutex_unlock(&fs->admit_mu);
    }
    return s;
}

/* As fs_sync_commit_only, with a step of what deleted snapshots owe. */
static stm_status fs_sync_commit(stm_fs *fs)
{
    (void)fs_lists_step(fs);
    return fs_sync_commit_only(fs);
}

/* Take fs->txn exclusive, to commit for a refused admission. Caller holds
 * fs->global (SH or EX) and no span. */
static void fs_press_lock(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_txn_depth_here != 0u) abort();
    if (fs->pressure_hook) fs->pressure_hook(false, fs->pressure_hook_arg);
#endif
    stm_rwlock_wrlock(&fs->txn);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->pressure_hook) fs->pressure_hook(true, fs->pressure_hook_arg);
#endif
}

/* Commit so a refused admission may be asked again: the next epoch
 * starts with the debt flushed and what this commit supersedes back.
 * Drains first, as every commit does (the buffer's claims are its
 * inserts'). Caller holds fs->global (SH or EX) and fs->txn exclusive. A
 * failed drain leaves the buffer to a later commit and answers its status;
 * a failed commit is crash-equivalent (R154) and wedges. */
static stm_status fs_drain_and_commit(stm_fs *fs)
{
    stm_status s = fs_drain_once(fs, FS_DRAIN_POOL, 0, 0, false);
    if (s != STM_OK) return s;
    s = fs_sync_commit(fs);
    if (s != STM_OK) {
        fs_mark_wedged_locked(fs);
        return STM_EWEDGED;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->pressed_hook) fs->pressed_hook(fs->pressed_hook_arg);
#endif
    return STM_OK;
}

/* For an op that wants room, a drain that failed made none, whatever it says. */
static stm_status fs_press_commit(stm_fs *fs)
{
    const stm_status s = fs_drain_and_commit(fs);
    return s == STM_OK || s == STM_EWEDGED ? s : STM_ENOSPC;
}

/* The next commit for an op that one bought nothing: the runs freed by generation
 * *by that wait for a sweep give nodes back as they go, where they lie together
 * whole leaves of the allocator's tree, and so does what deleted snapshots still
 * owe; what a step of it frees here waits for a sweep too, so *by goes on to it.
 * *more: some went, so the op may ask again; with none due nothing runs. Locks and
 * answers as fs_press_commit. */
static stm_status fs_press_sweep(stm_fs *fs, uint64_t *by, bool *more)
{
    uint64_t swept = 0;
    *more = false;
    if (stm_sync_pending_freed_by(fs->sync, *by) == 0u && !fs_lists_owe(fs))
        return STM_OK;
    if (fs_drain_once(fs, FS_DRAIN_POOL, 0, 0, false) != STM_OK) return STM_ENOSPC;
    const uint64_t steps = fs->lists_steps;
    if (fs_post_inode_free_reclaim_locked(fs, &swept)) {
        fs_mark_wedged_locked(fs);
        return STM_EWEDGED;
    }
    *more = swept != 0u || fs->lists_steps != steps;
    if (fs->lists_steps != steps) *by = fs->lists_step_gen;
    return STM_OK;
}

/* Whether an op refused with `s` asks again under fs->txn exclusive: a commit makes
 * room, and an epoch that could not be read as it began may be readable by now. */
static bool fs_admit_goes_on(stm_fs *fs, stm_status s)
{
    if (s == STM_ENOSPC) return true;
    pthread_mutex_lock(&fs->admit_mu);
    const bool unread = fs->admit_err != STM_OK;
    pthread_mutex_unlock(&fs->admit_mu);
    return unread;
}

/* Read such an epoch again. Nothing was admitted in it, so it begins anew without a
 * commit. The caller excludes every span, as for fs_admit_reset. */
static void fs_admit_reread(stm_fs *fs)
{
    if (fs->admit_err != STM_OK) fs_admit_reset(fs);
}

/* What an op refused for room asks again after each commit that makes some. */
typedef stm_status (*fs_ask)(stm_fs *fs, void *arg);

static stm_status fs_ask_claim(stm_fs *fs, void *arg)
{
    (void)arg;
    fs_claim_remeasure(fs);
    return fs_admit_try(fs);
}

/* Ask again for what was refused in `epoch`, under fs->txn exclusive, which
 * is the caller's when this answers STM_OK. An op admitted beside others
 * asks inside its span, so none is admitted between the commit here and the
 * asking: STM_ENOSPC then says that the claim does not fit an
 * epoch that holds nothing else, not that another op took the room the
 * commit made (specs/admit_room.tla); or that the buffer could not be
 * drained, so that none ran. Several ops refused in one epoch need
 * one commit: the first makes the room, and one that finds the epoch moved
 * asks before it commits again. And no run freed by then waits for a sweep any
 * more, nor does a deleted snapshot owe anything, which would have made some
 * (fs_press_sweep). Caller holds fs->global and no span. */
static stm_status fs_press_ask(stm_fs *fs, uint64_t epoch, fs_ask ask, void *arg)
{
    stm_status s = STM_ENOSPC;
    fs_press_lock(fs);
    fs_admit_reread(fs);
    if (fs_admit_epoch(fs) != epoch) s = ask(fs, arg);
    if (s == STM_ENOSPC) {
        uint64_t by = stm_sync_current_gen(fs->sync);
        bool more = true;
        stm_status c = fs_press_commit(fs);
        while (c == STM_OK && s == STM_ENOSPC && more) {
            s = ask(fs, arg);
            if (s == STM_ENOSPC) c = fs_press_sweep(fs, &by, &more);
        }
        if (c != STM_OK) s = c;
    }
    if (s != STM_OK) stm_rwlock_unlock(&fs->txn);
    return s;
}

/* The same of the op's claim. */
static stm_status fs_press_admit(stm_fs *fs, uint64_t epoch)
{
    return fs_press_ask(fs, epoch, fs_ask_claim, NULL);
}

/* The op's first asking. */
static stm_status fs_admit_ask(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_take_count(&fs->refuse_admits)) return STM_ENOSPC;
#endif
    return fs_admit_try(fs);
}

/* Admit the op's claim: refused, commit and ask again. Caller holds
 * fs->global EX, so no other op is admitted beside it, and no span. */
static stm_status fs_admit(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_take_count(&fs->refuse_ops)) return STM_ENOSPC;
#endif
    const uint64_t epoch = fs_admit_epoch(fs);
    stm_status s = fs_admit_ask(fs);
    if (s == STM_OK || !fs_admit_goes_on(fs, s)) return s;
    s = fs_press_admit(fs, epoch);
    if (s == STM_OK) stm_rwlock_unlock(&fs->txn);
    return s;
}

/* Admit the op's claim with dataset ds's minimal delete priced at no
 * less than `res`; a refusal puts the price back, so the pressure commit
 * keeps only the reserve its own epoch admitted. Caller holds fs->global
 * and no span. */
static stm_status fs_admit_priced_try(stm_fs *fs, uint64_t ds, uint64_t res,
                                      uint64_t freed, uint64_t *out_keep)
{
    fs_op_claim *oc = fs_claim_mine(fs);
    pthread_mutex_lock(&fs->admit_mu);
    fs_admit_eng *e = NULL;
    stm_status s = fs->admit_err;
    if (s == STM_OK) s = fs_admit_entry(fs, ds, &e);
    if (s == STM_OK) {
        uint64_t keep = e->res;
        *out_keep = keep;
        if (res > keep) e->res = res;
        fs->admit_freed = freed;
        s = fs_admit_try_locked(fs, oc);
        if (s != STM_OK) {
            e = fs_admit_find(fs, ds);
            if (e) e->res = keep;
            fs->admit_freed = 0;
        }
    }
    pthread_mutex_unlock(&fs->admit_mu);
    return s;
}

/* What freeing `freed` gives the commit after the one that frees it
 * (stm_sync_meta_free_credit); one that does not read counts nothing.
 * Taken before admit_mu, as every sync lock is. */
static uint64_t fs_admit_free_credit(stm_fs *fs, const uint64_t *freed, size_t n)
{
    uint64_t nodes = 0;
    if (n && stm_sync_meta_free_credit(fs->sync, freed, n, &nodes) != STM_OK)
        nodes = 0;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->rollback_credit_off) nodes = 0;
    fs->rollback_credit     = nodes;
    fs->rollback_gain_known = false;
    fs->rollback_gain       = 0;
    fs->rollback_settled    = nodes;
#endif
    return nodes;
}

/* Whether this epoch's reserve counts on a rollback's frees. */
static bool fs_admit_credited(stm_fs *fs)
{
    pthread_mutex_lock(&fs->admit_mu);
    bool c = fs->admit_freed != 0u;
    pthread_mutex_unlock(&fs->admit_mu);
    return c;
}

/* A rollback that stops after its admission and before its swap leaves
 * the tree it would discard live: its frees will not happen and a delete
 * there costs what it did, so the credit goes and dataset ds's price goes
 * back to `keep`. Left priced on the tree it did not restore, the epoch's
 * next commit could be floored on more than the pool holds, which the
 * credit admitted past. */
static void fs_admit_rollback_undo(stm_fs *fs, uint64_t ds, uint64_t keep)
{
    pthread_mutex_lock(&fs->admit_mu);
    fs->admit_freed = 0;
    fs_admit_eng *e = fs_admit_find(fs, ds);
    if (e) e->res = keep;
    pthread_mutex_unlock(&fs->admit_mu);
}

/* A credited rollback's frees, `fails` of which on device 0 answered an
 * error: when `known`, they gave `got` nodes to the commit after its own
 * (stm_sync_meta_freed_gain). Unread, the gain is the credit less one node per
 * failed free, which needs no allocation where one may just have failed; with
 * none failed, every counted node is PENDING at the commit's target and the
 * credit stands. Short of the credit, the credit drops to the gain and the
 * epoch's admission is asked again: false when it no longer fits, as the
 * commit would be floored on more than the pool can leave. */
static bool fs_admit_rollback_settle(stm_fs *fs, bool known, uint64_t got,
                                     uint64_t fails)
{
    pthread_mutex_lock(&fs->admit_mu);
    const uint64_t credit = fs->admit_freed;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (known && fails == 0u && got < credit) {
        fprintf(stderr, "STRATUM-FS TESTING: a rollback's frees all landed "
                "and gave %llu nodes, short of the %llu its admission "
                "credited\n", (unsigned long long)got,
                (unsigned long long)credit);
        abort();
    }
#endif
    if (!known) got = credit > fails ? credit - fails : 0;
    bool fits = true;
    if (got < credit) {
        fs->admit_freed = got;
        fits = fs->admit_err == STM_OK &&
               fs_admit_fits(fs, &fs->admit_growth, &fs->admit_engines, true);
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    fs->rollback_gain_known = known;
    fs->rollback_gain       = got;
    fs->rollback_settled    = fs->admit_freed;
#endif
    pthread_mutex_unlock(&fs->admit_mu);
    return fits;
}

/* A rollback's second commit writes no engine node (nothing writes a
 * tree between its two commits, so every engine commits idle); in the stores
 * it changes the dataset's record, those of the snapshots it takes out and of
 * its own, and any run or chunk (fs_rollback_claim). It keeps the deletes'
 * reserve, with the rolled
 * back dataset's minimal delete priced on the tree the swap makes live,
 * `res`: the next epoch reads that tree's debt and keeps its delete, and
 * this commit has to leave room for it -- less what freeing `freed` (the
 * old tree's nodes the reclaim frees) gives the commit after it, which
 * this commit cannot take (vote 174; an under-count only refuses). The
 * credit stays with the epoch, so the commit's floor counts it too; a
 * refusal takes it back before the pressure commit, which frees none of
 * them. One try (`first` the rollback's first): refused, the caller
 * commits and asks again, as fs_admit does (fs_rollback_admit). Caller
 * holds fs->global EX and no span. */
static stm_status fs_admit_rollback(stm_fs *fs, uint64_t ds, uint64_t res,
                                    const uint64_t *freed, size_t n_freed,
                                    bool first, uint64_t *out_keep)
{
    if (first) {
        fs_admit_reread(fs);
        fs_mark_growing(fs);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs_take_count(&fs->refuse_admits)) return STM_ENOSPC;
#endif
    }
    return fs_admit_priced_try(fs, ds, res,
                               fs_admit_free_credit(fs, freed, n_freed),
                               out_keep);
}

/* Admit `n` entries more in the allocator's tree than the epoch's claims count. */
static stm_status fs_admit_entries(stm_fs *fs, uint64_t n)
{
    const stm_sync_store_growth g = { .data_pieces = n };
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_take_count(&fs->refuse_admits)) return STM_ENOSPC;
#endif
    pthread_mutex_lock(&fs->admit_mu);
    const stm_status s = fs_admit_claims_locked(fs, NULL, 0u, NULL, 0u, &g, true, false);
    pthread_mutex_unlock(&fs->admit_mu);
    return s;
}

/* Let the epoch's free runs grow by one, as fs_admit_split_locked.
 * Caller holds fs->global EX. */
static stm_status fs_admit_split(stm_fs *fs)
{
    pthread_mutex_lock(&fs->admit_mu);
    stm_status s = fs_admit_split_locked(fs);
    pthread_mutex_unlock(&fs->admit_mu);
    return s;
}

/* Begin a mutation span on an admitted claim. The claim is asked for in the
 * span, which no commit runs beside, so it stands until the span ends.
 * Refused, with `commit`, the op makes room and asks again under fs->txn
 * exclusive (fs_press_admit) and keeps that as its span: let go in between,
 * another op could fill the new epoch first. On any error no span is held. */
static stm_status fs_txn_begin_claim_by(stm_fs *fs, fs_txn *tx, bool commit)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_txn_depth_here != 0u) abort();
    if (commit && fs_take_count(&fs->refuse_ops)) return STM_ENOSPC;
#endif
    fs_txn_begin(fs, tx);
    const uint64_t epoch = fs_admit_epoch(fs);
    stm_status s = commit ? fs_admit_ask(fs) : fs_admit_try(fs);
    if (s == STM_OK) return STM_OK;
    fs_txn_end(fs, tx);
    if (!commit || !fs_admit_goes_on(fs, s)) return s;
    s = fs_press_admit(fs, epoch);
    if (s == STM_OK) fs_txn_keep(tx);
    return s;
}

static stm_status fs_txn_begin_claim(stm_fs *fs, fs_txn *tx)
{
    return fs_txn_begin_claim_by(fs, tx, /*commit=*/true);
}

/* Admit what the op added inside its span: no commit can run, so a
 * refusal is final, and each caller says what a refusal leaves. One of them
 * gives its span up for a commit instead (fs_clean_reused_ino_locked). Two
 * run after the op mutated and wedge on a refusal, so their ENOSPC
 * is not clean: unlink's name-back and rename's restore
 * (fs_rename_restore_claimed). */
static stm_status fs_admit_in_span(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_take_count(&fs->refuse_in_span)) return STM_ENOSPC;
#endif
    return fs_admit_try(fs);
}

/* Admit entries added to (or lengthened in) the dataset and snapshot
 * stores and the key schema, each at most one store entry. Caller holds
 * fs->global EX and no span. */
static stm_status fs_admit_growth_ex(stm_fs *fs,
                                     const stm_sync_store_growth *g)
{
    fs_claim_store(fs, g);
    return fs_admit(fs);
}

static stm_status fs_admit_store_ex(stm_fs *fs, uint64_t datasets,
                                    uint64_t snapshots, uint64_t keys)
{
    stm_sync_store_growth sg = { .datasets = datasets,
                                 .snapshots = snapshots, .keys = keys };
    return fs_admit_growth_ex(fs, &sg);
}

/* Give a dataset the op has just created its entry. No op has written
 * its tree, so its commit writes no node (an unrooted tree stays
 * unrooted; a clone's, its origin's tree, commits idle); what the entry
 * can add is to the deletes' reserve: a minimal delete in it, which in a
 * clone also pays the drain of what its origin's tree holds buffered.
 * The caller undoes the creation on a refusal. Caller holds fs->global
 * EX and no span. */
static stm_status fs_admit_enter_new(stm_fs *fs, uint64_t ds)
{
    pthread_mutex_lock(&fs->admit_mu);
    stm_status s = fs->admit_err;
    if (s == STM_OK && fs_admit_find(fs, ds) == NULL) {
        const fs_admit_trees keep = fs->admit_engines;
        fs_admit_eng *e = NULL;
        s = fs_admit_entry(fs, ds, &e);
        if (s == STM_OK) {
            if (!fs_admit_fits(fs, &fs->admit_growth, &fs->admit_engines,
                               true)) {
                fs->admit_n--;          /* the entry just appended */
                fs->admit_engines = keep;
                s = STM_ENOSPC;
            } else {
                fs_admit_mark_locked(fs);
                atomic_store_explicit(&fs->meta_growing, true,
                                      memory_order_release);
            }
        }
    }
    pthread_mutex_unlock(&fs->admit_mu);
    return s;
}

/* The puts installing `name` in directory `dir` writes (stm_dirent_alloc):
 * its record and a tombstone on each later whiteout of the name. The
 * caller's pin of the directory holds its names still; a walk that
 * cannot say claims the most an install writes. */
static uint64_t fs_dirent_alloc_puts(stm_fs *fs, uint64_t ds, uint64_t dir,
                                     const uint8_t *name, uint8_t name_len)
{
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    uint32_t n = 0;
    if (!didx ||
        stm_dirent_alloc_peek(didx, ds, dir, name, name_len, &n) != STM_OK ||
        n == 0u || n > FS_DIRENT_ALLOC_PUTS)
        return FS_DIRENT_ALLOC_PUTS;
    return n;
}

/* Claim `puts` small records (inodes, dirents, tombstones) and `dels`
 * deletes on dataset `ds`'s engine. */
static stm_status fs_claim_ns(stm_fs *fs, uint64_t ds, uint64_t puts,
                              uint64_t dels)
{
    stm_btree_engine_claim c = {
        .puts = puts, .dels = dels,
        .put_bytes = fs_sat_mul(puts, FS_NS_PUT_BYTES),
    };
    return fs_claim(fs, ds, &c);
}

/* The leaves of inode `ino`'s extent range in the durable tree, counted
 * up to `msgs`, into *out_r, and the epoch they were read in. The tree
 * changes only when a commit finalizes, and the epoch only after that, so
 * a count read after the epoch was is good for any claim admitted in it;
 * each inode's is read once an epoch. False: not known. */
static bool fs_reach_get(stm_fs *fs, uint64_t ds, uint64_t ino, uint64_t msgs,
                         uint64_t *out_r, uint64_t *out_ep)
{
    size_t slot = (size_t)(((ds * UINT64_C(0x9E3779B97F4A7C15)) ^ ino) %
                           FS_REACH_SLOTS);
    pthread_mutex_lock(&fs->admit_mu);
    uint64_t ep = fs->admit_epoch;
    fs_reach_ent e = fs->admit_reach[slot];
    pthread_mutex_unlock(&fs->admit_mu);
    *out_ep = ep;
    if (e.epoch == ep && e.ds == ds && e.ino == ino &&
        (e.leaves < e.limit || msgs <= e.limit)) {
        *out_r = e.leaves < msgs ? e.leaves : msgs;
        return true;
    }
    uint8_t lo[STM_EXTENT_RECORD_KEY_BYTES], hi[STM_EXTENT_RECORD_KEY_BYTES];
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    stm_btree_engine *eng = NULL;
    uint64_t r = 0;
    if (!didx || stm_extent_ino_key_bounds(ino, lo, hi) != STM_OK ||
        stm_dataset_index_get_engine(didx, ds, &eng) != STM_OK ||
        stm_btree_engine_leaves_in_range(eng, lo, sizeof lo, hi, sizeof hi,
                                         msgs, &r) != STM_OK)
        return false;
    pthread_mutex_lock(&fs->admit_mu);
    if (fs->admit_epoch == ep)
        fs->admit_reach[slot] = (fs_reach_ent){
            .ds = ds, .ino = ino, .epoch = ep, .leaves = r, .limit = msgs,
        };
    pthread_mutex_unlock(&fs->admit_mu);
    *out_r = r;
    return true;
}

/* Count x's inode's records for its caps (fs_admit_ino_get), unless an
 * admitted claim on it this epoch already named them: whatever x drops,
 * the first admission sets the count for the epoch's later claims. Up to
 * a bound that keeps the count cheap, past which it is not known. */
#define FS_RECS_COUNT_MIN 8192u

static void fs_ext_measure(stm_fs *fs, fs_ext_claim *x)
{
    uint64_t want = x->dels > x->drops ? x->dels : x->drops;
    pthread_mutex_lock(&fs->admit_mu);
    uint64_t ep = fs->admit_epoch;
    bool known = fs_admit_ino_find(fs, x->ds, x->ino) != NULL;
    pthread_mutex_unlock(&fs->admit_mu);
    if (known) return;
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    size_t limit = want > FS_RECS_COUNT_MIN ? (size_t)want : FS_RECS_COUNT_MIN;
    size_t n = 0;
    if (!eidx ||
        stm_extent_count_for_ino_upto(eidx, x->ds, x->ino, limit, &n) != STM_OK ||
        n >= limit)
        return;
    x->recs = n;
    x->recs_epoch = ep;
}

/* Record that the op may add extent messages `x` to its inode, with the
 * leaves of the inode's key range as their reach. */
static stm_status fs_claim_ext(stm_fs *fs, fs_ext_claim x)
{
    uint64_t msgs = fs_sat_add(fs_sat_add(x.puts, x.frag), x.dels);
    uint64_t r = 0, ep = 0;
    fs_op_claim *oc = fs_claim_mine(fs);
    x.reach = 0;
    x.recs = x.recs_epoch = 0;
    if (msgs > 1u && fs_reach_get(fs, x.ds, x.ino, msgs, &r, &ep) &&
        r != 0u && r < msgs) {
        oc->reach_epoch = (oc->reach_epoch == 0u ||
                           oc->reach_epoch == ep) ? ep : UINT64_MAX;
        x.reach = r;
    }
    fs_ext_measure(fs, &x);
    uint32_t i = 0;
    while (i < oc->nx &&
           (oc->xtotal[i].ds != x.ds || oc->xtotal[i].ino != x.ino))
        i++;
    if (i == oc->nx) {
        if (oc->nx == FS_CLAIM_INO_MAX) return STM_ERANGE;
        memset(&oc->xtotal[i], 0, sizeof oc->xtotal[i]);
        memset(&oc->xpending[i], 0, sizeof oc->xpending[i]);
        oc->xtotal[i].ds  = oc->xpending[i].ds  = x.ds;
        oc->xtotal[i].ino = oc->xpending[i].ino = x.ino;
        oc->nx++;
    }
    fs_ext_add(&oc->xtotal[i], &x);
    fs_ext_add(&oc->xpending[i], &x);
    return STM_OK;
}

/* After a commit the op waited for, read its extent claims' reaches and
 * record counts again, for the epoch it is admitted in next. */
static void fs_claim_remeasure(stm_fs *fs)
{
    fs_op_claim *oc = fs_claim_mine(fs);
    uint64_t rep = 0;
    bool same = true;
    for (uint32_t i = 0; i < oc->nx; i++) {
        fs_ext_claim *x = &oc->xtotal[i];
        uint64_t msgs = fs_sat_add(fs_sat_add(x->puts, x->frag), x->dels);
        uint64_t r = 0, ep = 0;
        x->reach = 0;
        if (msgs > 1u && fs_reach_get(fs, x->ds, x->ino, msgs, &r, &ep) &&
            r != 0u && r < msgs) {
            if (rep == 0u) rep = ep;
            else if (rep != ep) same = false;
            x->reach = r;
        }
        x->recs = x->recs_epoch = 0;
        fs_ext_measure(fs, x);
    }
    oc->reach_epoch = same ? rep : UINT64_MAX;
}

/* One inode update as its own admitted span. Caller holds fs->global SH,
 * the inode's pin, and no span. */
static stm_status fs_inode_set_claimed(stm_fs *fs, stm_inode_index *iidx,
                                       uint64_t ds, uint64_t ino,
                                       const struct stm_inode_value *v)
{
    fs_txn tx = {0};
    stm_status s = fs_claim_ns(fs, ds, 1u, 0u);
    if (s == STM_OK) s = fs_txn_begin_claim(fs, &tx);
    if (s != STM_OK) return s;
    s = stm_inode_set(iidx, ds, ino, v);
    fs_txn_end(fs, &tx);
    return s;
}

/* The largest record a cover can meet: a COLD one the cold tier wrote
 * before it capped its chunks at the recordsize. */
#define FS_COVER_BIG_MAX  (16u * 1024u * 1024u)

/* The span a covering write of [off, off+len) can rewrite or promote, as
 * fs_write_extent_aligned_locked widens it: each edge, on the block grid,
 * takes in the record straddling it whole (a COLD one over the recordsize
 * is promoted whole before the cover takes its edge piece) until none
 * does. Read only; the caller keeps the inode's records still. An edge
 * that does not settle (records off the grid, which the write refuses
 * once its cover passes 4 recordsizes) gets the farthest such a write
 * reaches. */
static stm_status fs_cover_span_locked(stm_fs *fs, uint64_t ds, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       uint64_t *out_lo, uint64_t *out_hi)
{
    const uint64_t BLK = 4096u;
    const uint64_t FAR = 4u * (uint64_t)STM_FS_RECORDSIZE_MAX + FS_COVER_BIG_MAX;
    uint64_t lo = off & ~(BLK - 1u);
    uint64_t hi = (off + len + BLK - 1u) & ~(BLK - 1u);
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (eidx && len != 0u) {
        for (unsigned i = 0; ; i++) {
            if (i == 8u) {
                lo = off > FAR ? (off - FAR) & ~(BLK - 1u) : 0u;
                break;
            }
            stm_extent_record e;
            stm_status ls = stm_extent_lookup_at(eidx, ds, ino, lo, &e);
            if (ls == STM_ENOENT) break;
            if (ls != STM_OK) return ls;
            if (e.off >= lo) break;
            lo = e.off & ~(BLK - 1u);
        }
        for (unsigned i = 0; ; i++) {
            if (i == 8u) {
                hi = (off + len + FAR + BLK - 1u) & ~(BLK - 1u);
                break;
            }
            stm_extent_record e;
            stm_status ls = stm_extent_lookup_at(eidx, ds, ino, hi - 1u, &e);
            if (ls == STM_ENOENT) break;
            if (ls != STM_OK) return ls;
            if (e.off + e.len <= hi) break;
            hi = (e.off + e.len + BLK - 1u) & ~(BLK - 1u);
        }
    }
    *out_lo = lo;
    *out_hi = hi;
    return STM_OK;
}

/* What covering writes over [lo, hi) of inode `ino` add
 * (fs_write_covering_split_locked): a call per piece of at most a
 * recordsize, each pulled back to the start of a record it would bisect,
 * so two calls in a row pass a recordsize -- at most 2k - 1 calls for k
 * recordsizes; before them each record over the recordsize in the span
 * (a COLD one, longer than a recordsize) is promoted a call per
 * recordsize of it, at most 2k calls in all, and the cover then drops
 * what the promotes put. A call puts one piece, or more, each further one
 * a whole free run; every piece and every record dropped holds a block of
 * the span, the promotes' and the cover's each. */
static fs_ext_claim fs_span_ext(uint64_t ds, uint64_t ino, uint64_t lo,
                                uint64_t hi)
{
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    uint64_t len = hi - lo, blocks = len / 4096u;
    uint64_t k = len / REC + (len % REC != 0u);
    uint64_t calls = k ? 2u * k - 1u : 0u, all = blocks;
    if (len > REC) {
        calls = fs_sat_add(calls, fs_sat_mul(k, 2u));
        all = fs_sat_mul(blocks, 2u);
    }
    if (calls > all) calls = all;
    fs_ext_claim x = {
        .ds = ds, .ino = ino, .puts = calls, .frag = all - calls,
        .pieces = calls, .dels = all, .drops = all,
    };
    return x;
}

/* What a buffered insert over cover [lo, hi) claims for the drains that
 * write it. A drain writes each run of contiguous ranges as one covering
 * write over the run's cover, takes in every buffered byte of the inode
 * inside that cover and drops them (drain_inode_coalesced_locked), so the
 * covers of one pass are disjoint, each inside the union of its inserts'
 * covers on the records the pass began with. fs_span_ext is not
 * sub-additive (a merged run's further pieces, its calls past a
 * recordsize, its doubled branch), so an insert claims what is: every
 * field but the first pieces at most twice the cover's blocks; the first
 * pieces, a cover's calls, at most 1 + 6 * len / REC, and a pass has at
 * most two runs per insert (each run takes one buffered range whole, and
 * an insert adds one range and splits at most one). */
static fs_ext_claim fs_buffered_ext(uint64_t ds, uint64_t ino, uint64_t lo,
                                    uint64_t hi)
{
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    uint64_t len = hi - lo, six = fs_sat_mul(len, 6u);
    uint64_t firsts = fs_sat_add(2u, six / REC + (six % REC != 0u));
    uint64_t all = fs_sat_mul(len / 4096u, 2u);
    fs_ext_claim x = {
        .ds = ds, .ino = ino, .puts = firsts, .frag = all,
        .pieces = firsts, .dels = all, .drops = all,
    };
    return x;
}

/* Claim the covering writes of [off, off+len) of inode `ino`: their
 * extent messages, ranged, and the stores their pieces and drops grow. */
static stm_status fs_claim_data(stm_fs *fs, uint64_t ds, uint64_t ino,
                                uint64_t off, uint64_t len)
{
    uint64_t lo = 0, hi = 0;
    stm_status s = fs_cover_span_locked(fs, ds, ino, off, len, &lo, &hi);
    if (s != STM_OK) return s;
    return fs_claim_ext(fs, fs_span_ext(ds, ino, lo, hi));
}

/* Claim a buffered insert of [off, off+len) of inode `ino` for its drains,
 * on the records as they stand; *out is the claim, which the insert asks
 * again of the records under the buffer's lock (fs_buffer_admit). It
 * holds a direct write of the range too, field by field. */
static stm_status fs_claim_buffered(stm_fs *fs, uint64_t ds, uint64_t ino,
                                    uint64_t off, uint64_t len,
                                    fs_ext_claim *out)
{
    uint64_t lo = 0, hi = 0;
    stm_status s = fs_cover_span_locked(fs, ds, ino, off, len, &lo, &hi);
    if (s != STM_OK) return s;
    *out = fs_buffered_ext(ds, ino, lo, hi);
    return fs_claim_ext(fs, *out);
}

static uint64_t fs_sat_sub(uint64_t a, uint64_t b)
{
    return a > b ? a - b : 0u;
}

/* Caller holds admit_mu. */
static fs_iou *fs_iou_find(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    if (fs->admit_iou_n == 0u) return NULL;
    const uint32_t slots = fs->admit_iou_cap * 2u;
    for (size_t i = fs_admit_ino_slot(ds, ino, slots); fs->admit_iou_at[i] != 0u;
         i = (i + 1u) & (slots - 1u)) {
        fs_iou *u = &fs->admit_iou[fs->admit_iou_at[i] - 1u];
#ifdef STRATUM_BUILD_TESTING_HOOKS
        fs->iou_looks++;
#endif
        if (u->c.ds == ds && u->c.ino == ino) return u;
    }
    return NULL;
}

/* Into the first empty slot from its own on: `at` is never more than half full. */
static void fs_iou_place(const fs_iou *iou, uint32_t i, uint32_t *at, uint32_t slots)
{
    size_t k = fs_admit_ino_slot(iou[i].c.ds, iou[i].c.ino, slots);
    while (at[k] != 0u) k = (k + 1u) & (slots - 1u);
    at[k] = i + 1u;
}

/* Room for one more; what lies there may move. */
static bool fs_iou_room(stm_fs *fs)
{
    if (fs->admit_iou_n < fs->admit_iou_cap) return true;
    if (fs->admit_iou_cap > UINT32_MAX / 8u) return false;
    const uint32_t cap = fs->admit_iou_cap ? fs->admit_iou_cap * 2u : 64u;
    fs_iou *nt = realloc(fs->admit_iou, (size_t)cap * sizeof *nt);
    if (!nt) return false;
    fs->admit_iou = nt;
    uint32_t *at = calloc((size_t)cap * 2u, sizeof *at);
    if (!at) return false;
    for (uint32_t i = 0; i < fs->admit_iou_n; i++) fs_iou_place(nt, i, at, cap * 2u);
    free(fs->admit_iou_at);
    fs->admit_iou_at  = at;
    fs->admit_iou_cap = cap;
    return true;
}

/* Note that a buffered insert of inode x->ino has x admitted in this epoch,
 * for its drains to spend (fs_iou_spend). Every commit drains the buffer
 * first, so none is carried past one. false: no room to note it. Caller
 * holds admit_mu. */
static bool fs_iou_note_locked(stm_fs *fs, const fs_ext_claim *x)
{
    fs_iou *u = fs_iou_find(fs, x->ds, x->ino);
    if (!u) {
        if (!fs_iou_room(fs)) return false;
        u = &fs->admit_iou[fs->admit_iou_n];
        memset(u, 0, sizeof *u);
        u->c.ds = x->ds;
        u->c.ino = x->ino;
        fs_iou_place(fs->admit_iou, fs->admit_iou_n++, fs->admit_iou_at, fs->admit_iou_cap * 2u);
    }
    fs_ext_add(&u->c, x);
    return true;
}

/* Take back what fs_iou_note_locked noted for an insert that then failed.
 * A drain between them spent only for ranges their own notes hold.
 * Caller holds admit_mu. */
static void fs_iou_unnote_locked(stm_fs *fs, const fs_ext_claim *x)
{
    fs_iou *u = fs_iou_find(fs, x->ds, x->ino);
    if (!u) return;
    u->c.puts   = fs_sat_sub(u->c.puts, x->puts);
    u->c.frag   = fs_sat_sub(u->c.frag, x->frag);
    u->c.pieces = fs_sat_sub(u->c.pieces, x->pieces);
    u->c.dels   = fs_sat_sub(u->c.dels, x->dels);
    u->c.drops  = fs_sat_sub(u->c.drops, x->drops);
}

/* A drain spent `need` and then failed to write, keeping the run buffered. Where
 * no record changed, all of it is still admitted, and the next drain spends the same
 * again, however many fail: the blocks went back, and one that waits for a commit
 * all the same has its entry admitted apart (fs_admit_left). Where pieces landed,
 * from `lo` on, all is admitted still but what a write of those takes; a record
 * promoted may have taken any of it. The next spends again, short by at most what
 * this one took. */
static void fs_iou_unspent(stm_fs *fs, const fs_ext_claim *need, uint64_t lo,
                           const fs_cover_fate *fate)
{
    pthread_mutex_lock(&fs->admit_mu);
    if (fate->changed && !fate->promoted) {
        const fs_ext_claim used = fs_span_ext(need->ds, need->ino, lo, fate->done);
        fs_ext_claim back = *need;
        back.puts   = fs_sat_sub(back.puts, used.puts);
        back.frag   = fs_sat_sub(back.frag, used.frag);
        back.pieces = fs_sat_sub(back.pieces, used.pieces);
        back.dels   = fs_sat_sub(back.dels, used.dels);
        back.drops  = fs_sat_sub(back.drops, used.drops);
        (void)fs_iou_note_locked(fs, &back);
    } else if (!fate->changed) {
        (void)fs_iou_note_locked(fs, need);
    }
    if (fate->changed) {
        fs_iou *u = fs_iou_find(fs, need->ds, need->ino);
        if (u) fs_ext_add(&u->failed, need);
    }
    pthread_mutex_unlock(&fs->admit_mu);
}

/* A drain run of inode `ino` writes at most `need`: spend it from what the
 * inode's inserts admitted, which holds it (fs_buffered_ext) unless an
 * earlier drain of the run spent and failed, and admit any rest now. A
 * drain runs under the buffer's lock and every commit drains first, so it
 * cannot wait for one: a refusal answers STM_ENOSPC. The rest counts every
 * message as its own leaf: the inode's IOUs' reaches already count the leaves
 * its records lie on only for what they claimed. */
static stm_status fs_iou_spend(stm_fs *fs, const fs_ext_claim *need)
{
    static const stm_sync_store_growth zg;
    pthread_mutex_lock(&fs->admit_mu);
    fs_iou *u = fs_iou_find(fs, need->ds, need->ino);
    fs_ext_claim have = u ? u->c : (fs_ext_claim){0};
    fs_ext_claim rest = { .ds = need->ds, .ino = need->ino };
    rest.puts   = fs_sat_sub(need->puts, have.puts);
    rest.frag   = fs_sat_sub(need->frag, have.frag);
    rest.pieces = fs_sat_sub(need->pieces, have.pieces);
    rest.dels   = fs_sat_sub(need->dels, have.dels);
    rest.drops  = fs_sat_sub(need->drops, have.drops);
    bool short_of = rest.puts || rest.frag || rest.pieces || rest.dels ||
                    rest.drops;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* Only a retry's shortfall, up to what the failed drains spent, is
     * expected; a spend that goes through uses that excuse up. */
    fs_ext_claim excused = { .ds = need->ds, .ino = need->ino };
    fs_ext_claim unexcused = rest;
    if (u) {
        excused.puts   = rest.puts   < u->failed.puts   ? rest.puts   : u->failed.puts;
        excused.frag   = rest.frag   < u->failed.frag   ? rest.frag   : u->failed.frag;
        excused.pieces = rest.pieces < u->failed.pieces ? rest.pieces : u->failed.pieces;
        excused.dels   = rest.dels   < u->failed.dels   ? rest.dels   : u->failed.dels;
        excused.drops  = rest.drops  < u->failed.drops  ? rest.drops  : u->failed.drops;
        unexcused.puts   -= excused.puts;
        unexcused.frag   -= excused.frag;
        unexcused.pieces -= excused.pieces;
        unexcused.dels   -= excused.dels;
        unexcused.drops  -= excused.drops;
    }
    if (unexcused.puts || unexcused.frag || unexcused.pieces ||
        unexcused.dels || unexcused.drops) {
        fprintf(stderr, "STRATUM-FS TESTING: a drain of dataset %llu inode "
                "%llu needs more than its inserts admitted: puts %llu frag "
                "%llu pieces %llu dels %llu drops %llu over\n",
                (unsigned long long)need->ds, (unsigned long long)need->ino,
                (unsigned long long)unexcused.puts,
                (unsigned long long)unexcused.frag,
                (unsigned long long)unexcused.pieces,
                (unsigned long long)unexcused.dels,
                (unsigned long long)unexcused.drops);
        abort();
    }
#endif
    stm_status s = STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (short_of && fs_take_count(&fs->refuse_spends)) s = STM_ENOSPC;
#endif
    if (short_of && s == STM_OK)
        s = fs_admit_claims_locked(fs, NULL, 0u, &rest, 1u, &zg, true, false);
    if (s == STM_OK && u) {
        u->c.puts   = fs_sat_sub(u->c.puts, need->puts);
        u->c.frag   = fs_sat_sub(u->c.frag, need->frag);
        u->c.pieces = fs_sat_sub(u->c.pieces, need->pieces);
        u->c.dels   = fs_sat_sub(u->c.dels, need->dels);
        u->c.drops  = fs_sat_sub(u->c.drops, need->drops);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        u->failed.puts   -= excused.puts;
        u->failed.frag   -= excused.frag;
        u->failed.pieces -= excused.pieces;
        u->failed.dels   -= excused.dels;
        u->failed.drops  -= excused.drops;
#endif
    }
    pthread_mutex_unlock(&fs->admit_mu);
    return s;
}

/* fs_txn_rd on the op's admitted claim (fs_txn_begin_claim). */
static stm_status fs_txn_rd_claim(stm_fs *fs)
{
    fs_txn tx = {0};
    return fs_txn_begin_claim(fs, &tx);
}

/* One advisory read-hit insert into dataset `ds`'s engine, admitted
 * like any claim but never waited for: only inside the reader's own
 * span or one it takes without blocking, and only for a dataset the
 * epoch already knows; otherwise the heat is not recorded. */
static _Thread_local bool fs_read_hit_span;

static bool fs_read_hit_gate(void *arg, uint64_t ds, bool enter)
{
    stm_fs *fs = arg;
    if (!enter) {
        if (fs_read_hit_span) {
            fs_read_hit_span = false;
            stm_rwlock_unlock(&fs->txn);
        }
        return true;
    }
    if (fs_txn_depth_here == 0u) {
        if (stm_rwlock_tryrdlock(&fs->txn) != 0) return false;
        fs_read_hit_span = true;
    }
    stm_btree_engine_claim c = { .puts = 1u, .put_bytes = FS_EXTENT_PUT_BYTES };
    bool ok = false;
    pthread_mutex_lock(&fs->admit_mu);
    fs_admit_eng *e = fs->admit_err == STM_OK ? fs_admit_find(fs, ds) : NULL;
    if (e && e->err == STM_OK) {
        const fs_admit_eng keep = *e;
        fs_admit_trees t = fs->admit_engines;
        fs_engine_claim_add(&e->claims, &c);
        fs_admit_eng_refresh(fs, e);
        fs_admit_trees_move(&t, &keep, e);
        if (fs_admit_fits(fs, &fs->admit_growth, &t, true)) {
            fs->admit_engines = t;
            fs->admit_any     = true;   /* and no mark: a read starts no commit */
            atomic_store_explicit(&fs->meta_growing, true,
                                  memory_order_release);
            ok = true;
        } else {
            *e = keep;
        }
    }
    pthread_mutex_unlock(&fs->admit_mu);
    if (!ok && fs_read_hit_span) {
        fs_read_hit_span = false;
        stm_rwlock_unlock(&fs->txn);
    }
    return ok;
}

/* A delete in a dataset that a snapshot or a clone's origin shares nodes
 * with frees none of those it rewrites: each stays, held for the snapshot,
 * and its copy is new, so the delete grows the metadata. Called after the
 * guard and before the op's mutation span; an unknown answer marks. */
static void fs_mark_if_shared(stm_fs *fs, uint64_t dataset_id)
{
    stm_dataset_index  *didx = stm_sync_dataset_index(fs->sync);
    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    stm_dataset_entry de;
    uint64_t newest = STM_SNAP_NO_PREV;
    if (didx && sidx &&
        stm_dataset_lookup(didx, dataset_id, &de) == STM_OK &&
        de.origin_snap_id == STM_DATASET_NO_ORIGIN &&
        stm_snapshot_most_recent(sidx, dataset_id, &newest) == STM_OK &&
        newest == STM_SNAP_NO_PREV)
        return;
    fs_mark_growing(fs);
}

static void fs_commit_timer_stop(stm_fs *fs);

stm_status stm_fs_unmount(stm_fs *fs)
{
    if (!fs) return STM_EINVAL;

    /* First: it takes fs->global itself. */
    fs_commit_timer_stop(fs);
    stm_rwlock_wrlock(&fs->global);

    stm_status commit_status = STM_OK;
    /* 9.8-LF-3: read under fs->global EX; relaxed is sufficient (no
     * reader-thread synchronisation needed — the EX excludes everything
     * but ourselves). Acquire-load works too, just unnecessary. */
    if (!atomic_load_explicit(&fs->read_only, memory_order_relaxed) &&
        !atomic_load_explicit(&fs->wedged, memory_order_relaxed)) {
        /* SWISS-4q-flush: drain dirty buffer before final commit so
         * every buffered write becomes a committed extent in the
         * three-phase sync. If drain fails, propagate but skip
         * sync_commit — partial-flush state is the caller's signal
         * that not everything made it durable. */
        fs->drain_kind = FS_DRAIN_UNMOUNT;
        commit_status = fs_flush_all_locked(fs);
        if (commit_status == STM_OK) {
            /* Final commit makes everything durable. Propagate its
             * status so the caller knows if the unmount lost data. */
            commit_status = fs_sync_commit(fs);
        }
    }
    /* A dropped run no fsync reported (its report dies with the fs, and
     * the final flush may have made it), or whose report the table
     * evicted unmade: the unmount says data was lost. */
    if (commit_status == STM_OK) {
        uint64_t unseen = 0;
        pthread_mutex_lock(&fs->werr_mu);
        for (uint32_t i = 0; i < fs->werr_count; i++)
            if (!fs->werr[i].seen) unseen++;
        if (unseen != 0u || fs->werr_lost != 0u) {
            char line[200];
            snprintf(line, sizeof line,
                     "write-error unmount: %llu files hold a dropped run no "
                     "fsync reported, and %llu such reports were evicted",
                     (unsigned long long)unseen,
                     (unsigned long long)fs->werr_lost);
            fs_werr_event_locked(fs, line, true);
            commit_status = STM_EIO;
        }
        pthread_mutex_unlock(&fs->werr_mu);
    }

    /* The sync calls the read-hit gate into the fs until it is cleared. */
    stm_sync_set_read_hit_gate(fs->sync, NULL, NULL);
    /* Close the stack regardless of commit result. Order matters:
     * sync borrows pool; pool borrows bdev. Close inside-out. */
    stm_sync_close(fs->sync);
    stm_alloc_close(fs->alloc);
    stm_pool_close(fs->pool);
    stm_bdev_close(fs->bdev);
    stm_lock_table_close(fs->locks);
    /* SWISS-4q-flush: dirty buffer must outlive sync_commit (above)
     * because the flush callback writes through sync; but its plaintext
     * pages are pure RAM and don't touch the now-closed pool. Free
     * after sync_close — any remaining bytes are silently dropped.
     *
     * R128 P3-1 doc fix: prior comment claimed "failed → fs is wedged
     * and the data wasn't durable anyway". That's wrong:
     * `fs_flush_all_locked` failure does NOT auto-wedge the fs.
     * Accurate posture: either fs_flush_all_locked + sync_commit
     * succeeded (nothing buffered post-flush) OR one of them returned
     * non-OK (partially-drained ranges are gone from RAM; the caller's
     * commit_status return is the only signal of loss). The wedge
     * transition lives on a separate code path (`stm_fs_mark_wedged`)
     * that unmount does not invoke. */
    stm_dirty_buffer_destroy(fs->dirty_buffer);

    stm_rwlock_unlock(&fs->global);
    stm_rwlock_destroy(&fs->txn);
    stm_rwlock_destroy(&fs->global);
    pthread_mutex_destroy(&fs->dir_move_mu);
    pthread_mutex_destroy(&fs->werr_mu);
    pthread_mutex_destroy(&fs->promote_cur_mu);
    pthread_cond_destroy(&fs->dirty_cv);
    pthread_mutex_destroy(&fs->admit_mu);
    free(fs->admit_eng);
    free(fs->admit_iou);
    free(fs->admit_iou_at);
    free(fs->admit_ino);
    free(fs->keyfile_path);
    free(fs->janus_socket);
    /* SWISS-4m1: wipe + munlock + free the cached hybrid keys on
     * unmount. Wipe BEFORE munlock so memzero hits the still-pinned
     * page. */
    if (fs->cached_keys) {
        stm_hybrid_keys_wipe(fs->cached_keys);
        (void)munlock(fs->cached_keys, sizeof *fs->cached_keys);
        free(fs->cached_keys);
    }
    free(fs);

    return commit_status;
}

/* ========================================================================= */
/* Operations.                                                                */
/* ========================================================================= */

stm_status stm_fs_reserve(stm_fs *fs, uint64_t nblocks, uint64_t hint_paddr,
                           uint64_t *out_paddr)
{
    if (!fs) return STM_EINVAL;
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    /* Its entry, and the free run a hint may split in two (it places the
     * range where it says, inside a run, where any other reservation
     * takes a run's start or the whole run). */
    stm_sync_store_growth g = { .data_pieces = 1u };
    fs_claim_store(fs, &g);
    stm_status s = fs_admit(fs);
    if (s == STM_OK && hint_paddr != 0u) s = fs_admit_split(fs);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    /* CF-4 C (audit F1): the raw data-reserve API gets the same reclaim-on-
     * ENOSPC backstop as every other reserve choke, for uniformity. No
     * production caller today (the 9P/CLI paths reserve via write/create),
     * so this is future-proofing rather than a live gap. */
    for (uint64_t due = FS_DUE_ALL; s == STM_OK; ) {
        const fs_since since = fs_since_now(fs);
        s = stm_alloc_reserve(fs->alloc, nblocks, hint_paddr, out_paddr);
        if (s != STM_ENOSPC || !fs_reclaim_on_enospc_locked(fs, since, &due, NULL))
            break;
        s = fs_admit(fs);
        if (s == STM_OK && hint_paddr != 0u) s = fs_admit_split(fs);
    }
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_free(stm_fs *fs, uint64_t paddr, uint64_t free_gen)
{
    if (!fs) return STM_EINVAL;
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);
    static const stm_sync_store_growth g = { .data_drops = 1u };
    stm_status s = fs_admit_growth_ex(fs, &g);
    if (s == STM_OK) s = stm_alloc_free(fs->alloc, paddr, free_gen);
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* The file a stm_fs_fsync names, and the caller's errseq sample (NULL:
 * none, so an unseen report is the one made). */
struct fs_fsync_target {
    uint64_t ds, ino;
    const uint64_t *gen;
    uint64_t *since;
};
static stm_status stm_fs_commit_inner(stm_fs *fs,
                                      const struct fs_fsync_target *t,
                                      bool all);
stm_status stm_fs_commit(stm_fs *fs)
{
    stm_status crc = stm_fs_commit_inner(fs, NULL, false);
    return crc;
}

stm_status stm_fs_commit_all(stm_fs *fs)
{
    if (!fs) return STM_EINVAL;
    /* A read-only mount has nothing to save, and stays one. */
    if (atomic_load_explicit(&fs->read_only, memory_order_acquire)) return STM_OK;
    return stm_fs_commit_inner(fs, NULL, true);
}

stm_status stm_fs_fsync(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                        const uint64_t *gen)
{
    struct fs_fsync_target t = { dataset_id, ino, gen, NULL };
    return stm_fs_commit_inner(fs, &t, false);
}

stm_status stm_fs_fsync_since(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              const uint64_t *gen, uint64_t *since)
{
    if (!since) return STM_EINVAL;
    struct fs_fsync_target t = { dataset_id, ino, gen, since };
    return stm_fs_commit_inner(fs, &t, false);
}

uint64_t stm_fs_write_error_sample(stm_fs *fs, uint64_t dataset_id,
                                   uint64_t ino, uint64_t gen)
{
    if (!fs) return 0u;
    uint64_t at = 0u;
    pthread_mutex_lock(&fs->werr_mu);
    for (uint32_t i = 0; i < fs->werr_count; i++) {
        const struct fs_write_error *e = &fs->werr[i];
        if (e->ds != dataset_id || e->ino != ino || e->gen != gen) continue;
        /* Linux's errseq_sample: a report no fsync has seen is still
         * made to an opener after it. */
        if (e->seen) at = e->seq;
        break;
    }
    pthread_mutex_unlock(&fs->werr_mu);
    return at;
}

/* Whether the live incarnation of (ds, ino) dropped a run no reflink or
 * copy has failed on yet; it is then heard. */
static bool fs_take_copy_error(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    uint64_t gen = FS_WERR_NO_INODE;
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    struct stm_inode_value iv;
    if (iidx && stm_inode_lookup(iidx, ds, ino, &iv) == STM_OK)
        gen = stm_load_le64(iv.si_gen);
    bool unheard = false;
    pthread_mutex_lock(&fs->werr_mu);
    for (uint32_t i = 0; i < fs->werr_count; i++) {
        struct fs_write_error *e = &fs->werr[i];
        if (e->ds != ds || e->ino != ino || e->gen != gen) continue;
        unheard = e->copy_unheard;
        e->copy_unheard = false;
        break;
    }
    pthread_mutex_unlock(&fs->werr_mu);
    return unheard;
}

/* A reflink's or copy's flush of its source. Where a flush dropped a run
 * of the source, this one or an earlier one, the copy would take the old
 * bytes and the destination would hold no report: so the first copy after
 * each drop answers STM_EIO, as Linux's remap prep does on AS_EIO
 * (filemap_check_errors tests and clears it). The fsyncs keep their own
 * report, and an fsync's report leaves the copy's (Linux's fsync clears
 * AS_EIO): the destination hears of the drop from no one else. A report
 * the table evicted is no longer asked of. */
static stm_status fs_flush_source_locked(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    stm_status s = fs_flush_ino_locked(fs, ds, ino);
    if (s == STM_OK && fs_take_copy_error(fs, ds, ino)) s = STM_EIO;
    return s;
}

void stm_fs_set_event_sink(stm_fs *fs, stm_fs_event_sink fn, void *ctx)
{
    if (!fs) return;
    pthread_mutex_lock(&fs->werr_mu);
    if (fn) {
        fs->event_sink = fn;
        fs->event_sink_ctx = ctx;
    } else if (fs->event_sink_ctx == ctx) {
        fs->event_sink = NULL;
        fs->event_sink_ctx = NULL;
    }
    pthread_mutex_unlock(&fs->werr_mu);
}

/* t's report: STM_EIO if a flush dropped a run of the incarnation t names
 * that t's sample has not seen (with no sample, one no fsync has seen).
 * The report stays for every other sample until the table evicts it. Under
 * fs->global EX, so the live gen looked up is the one held. */
static stm_status fs_take_write_error_locked(stm_fs *fs,
                                             const struct fs_fsync_target *t)
{
    uint64_t gen = FS_WERR_NO_INODE;
    if (t->gen) {
        gen = *t->gen;
    } else {
        stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
        struct stm_inode_value iv;
        if (iidx && stm_inode_lookup(iidx, t->ds, t->ino, &iv) == STM_OK)
            gen = stm_load_le64(iv.si_gen);
    }
    stm_status s = STM_OK;
    pthread_mutex_lock(&fs->werr_mu);
    for (uint32_t i = 0; i < fs->werr_count; i++) {
        struct fs_write_error *e = &fs->werr[i];
        if (e->ds != t->ds || e->ino != t->ino || e->gen != gen) continue;
        if (t->since ? e->seq > *t->since : !e->seen) {
            e->seen = true;
            if (t->since) *t->since = e->seq;
            s = STM_EIO;
        }
        break;
    }
    pthread_mutex_unlock(&fs->werr_mu);
    return s;
}

/* Whether a run was dropped that neither an fsync nor a call of this has
 * reported. The fsyncs, the copies and the unmount keep their own reports. */
static bool fs_take_save_errors(stm_fs *fs)
{
    pthread_mutex_lock(&fs->werr_mu);
    bool any = fs->werr_lost_unheard != 0u;
    fs->werr_lost_unheard = 0u;
    for (uint32_t i = 0; i < fs->werr_count; i++) {
        struct fs_write_error *e = &fs->werr[i];
        if (!e->seen && e->save_unheard) any = true;
        e->save_unheard = false;
    }
    pthread_mutex_unlock(&fs->werr_mu);
    return any;
}

static stm_status stm_fs_commit_inner(stm_fs *fs,
                                      const struct fs_fsync_target *t,
                                      bool all)
{
    if (!fs) return STM_EINVAL;
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);
    if (t && fs_dataset_absent(fs, t->ds)) {
        stm_rwlock_unlock(&fs->global);
        return STM_ENOENT;
    }
    /* SWISS-4q-flush: drain the dirty buffer FIRST so every buffered
     * write becomes a committed extent before the three-phase sync
     * makes everything durable. Per writeback.tla::Commit, this is the
     * "flush all inodes then advance durability" sequence. If the
     * drain fails (e.g., allocator out of space mid-flush), the inode's
     * buffered ranges remain in-RAM for retry — the caller sees the
     * failure and can decide whether to fsync again. */
    /* CF-4 C: fs_flush_all_locked reclaims-on-ENOSPC internally (sweeps
     * deferred PENDING + re-drains), so a flush shortfall recoverable from
     * un-swept freed blocks is handled here without an extra retry. */
    fs->drain_kind = all ? FS_DRAIN_HALT : FS_DRAIN_ANY;
    stm_status fr = fs_flush_all_locked(fs);
    fs->drain_kind = FS_DRAIN_ANY;
    if (fr != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return fr;
    }
    stm_status s = fs_sync_commit(fs);
    /* R154 P2-1: a failed stm_sync_commit is crash-equivalent — the
     * inode engine's three-phase abort dropped the in-memory tree
     * (9.6-impl-4b design §5.5). Wedge so a retry (fsync IS retryable;
     * the 9P Tfsync / Tsync handlers + /ctl/'s seal-bit commit re-issue
     * it) is refused with STM_EWEDGED instead of silently committing
     * the reverted-to-previous-durable inode tree. In place, before the
     * unlock: a commit queued behind this one would otherwise take the
     * lock first and commit that tree. The fs_flush_all_locked failure
     * above is deliberately NOT wedged: it leaves the dirty buffer
     * intact for retry — only the inode-engine abort makes a failure
     * unrecoverable. */
    if (s != STM_OK) fs_mark_wedged_locked(fs);
    else if (t) s = fs_take_write_error_locked(fs, t);
    else if (all && fs_take_save_errors(fs)) s = STM_EIO;
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* The periodic commit (docs/ARCHITECTURE.md 3.7.1). A change is on the
 * device one interval after it was admitted, and what that commit takes,
 * whether or not somebody asks for one. The interval counts from the
 * oldest change no commit holds, so a pool that nobody writes to is not
 * written to, and one that somebody writes to all the time is not put off.
 *
 * It comes before its time where the changes need much of the room for
 * metadata (FS_EARLY_NODES), and up to a quarter of the interval before where
 * many files wait to be drained (FS_TIMER_FEW).
 *
 * First it drains the files one by one, each under its own pin, as a flush
 * of one does, and again what has come meanwhile (fs_timer_drain). Then, under
 * fs->global SH and fs->txn exclusive, as a refused op commits for room, what
 * is left or has come since, and the commit. Beside
 * the first part others go on, one that needs the buffer (a buffered write,
 * a read of a file with buffered bytes) behind the drain of one file; behind
 * the second waits whoever changes the pool, and such a read for as long as
 * its drain takes. A read of a file without buffered bytes waits for neither. */

/* How long the timer waits after a commit that failed, in intervals: twice
 * as long each time, up to this. One that began ahead of the change's time
 * comes again at that time first. Each try drains, and may commit, again. */
#define FS_TIMER_WAITS_MAX 16u

/* And before it looks again for a create that is between its spans
 * (fs_txn_end_nameless). */
#define FS_TIMER_SOON_NS 10000000ull

/* It commits all the same so long after it found such a create first, but not
 * before that is over from the change's own time, unless the commit is early;
 * or after one interval where that is less. */
#define FS_TIMER_PUT_OFF_NS 1000000000ull

/* So few files it leaves to the drain that shuts others out. With more it
 * begins ahead of its time, which leaves it that long to go on until there are
 * no more: in the last quarter of the interval, where it looks four times. */
#define FS_TIMER_FEW 64u

/* How long a logout waits for the readers that keep the key and the cleartext
 * it took out of reach from being wiped, and how long the timer naps before
 * it looks again, twice as long each time. */
#define FS_WIPE_WAIT_NS    1000000000ull
#define FS_WIPE_NAP_MIN_NS   10000000ull
#define FS_WIPE_NAP_MAX_NS 1000000000ull

/* How many files wait to be drained, `most` being as good as more. */
static size_t fs_timer_files(stm_fs *fs, size_t most)
{
    size_t n = 0;
    for (uint32_t part = 0; part < STM_DIRTY_BUFFER_PARTS && n < most; part++) {
        stm_dirty_buffer_ino of[16];
        uint64_t before = UINT64_MAX;
        size_t k;
        do n += k = stm_dirty_buffer_inos(fs->dirty_buffer, part, &before, of, 16);
        while (k == 16u && n < most);
    }
    return n;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
uint64_t stm_fs_claim_looks_for_test(stm_fs *fs)
{
    pthread_mutex_lock(&fs->admit_mu);
    const uint64_t n = fs->iou_looks;
    pthread_mutex_unlock(&fs->admit_mu);
    return n;
}

uint64_t stm_fs_dirty_since_for_test(stm_fs *fs)
{
    pthread_mutex_lock(&fs->admit_mu);
    const uint64_t since = fs->dirty_since;
    pthread_mutex_unlock(&fs->admit_mu);
    return since;
}

bool stm_fs_is_dirty_for_test(stm_fs *fs)
{
    return stm_fs_dirty_since_for_test(fs) != 0u;
}

bool stm_fs_has_commit_timer_for_test(stm_fs *fs)
{
    return fs->timer_on;
}

stm_fs_timer_counts stm_fs_timer_counts_for_test(stm_fs *fs)
{
    return (stm_fs_timer_counts){ .tries    = atomic_load(&fs->timer_tries),
                                  .commits  = atomic_load(&fs->timer_commits),
                                  .left     = atomic_load(&fs->timer_left),
                                  .nameless = atomic_load(&fs->nameless),
                                  .shut_out = atomic_load(&fs->timer_shut_out),
                                  .put_off  = atomic_load(&fs->timer_put_off),
                                  .early    = atomic_load(&fs->timer_early),
                                  .drains   = atomic_load(&fs->timer_drains) };
}

void stm_fs_fail_next_new_root_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store(&fs->fail_new_root, (int)fail);
}

/* The files that the drain which shuts others out finds buffered. */
static void fs_timer_left(stm_fs *fs)
{
    atomic_store(&fs->timer_left, (unsigned)fs_timer_files(fs, SIZE_MAX));
}

void stm_fs_set_wiped_hook_for_test(stm_fs *fs, void (*fn)(void *arg), void *arg)
{
    fs->wiped_hook_arg = arg;
    atomic_store(&fs->wiped_hook, fn);
}

void stm_fs_set_wipe_wait_for_test(stm_fs *fs, uint64_t ns)
{
    atomic_store(&fs->wipe_wait_ns, ns);
}

static uint64_t fs_wipe_wait(stm_fs *fs)
{
    const uint64_t ns = atomic_load(&fs->wipe_wait_ns);
    return ns != 0u ? ns : FS_WIPE_WAIT_NS;
}

void stm_fs_set_drained_hook_for_test(stm_fs *fs, void (*fn)(size_t files, void *arg), void *arg)
{
    fs->drained_hook_arg = arg;
    fs->drained_hook = fn;
}

void stm_fs_set_drains_hook_for_test(stm_fs *fs, void (*fn)(void *arg), void *arg)
{
    fs->drains_hook_arg = arg;
    fs->drains_hook = fn;
}

static void fs_timer_drains(stm_fs *fs)
{
    if (fs->drains_hook) fs->drains_hook(fs->drains_hook_arg);
}

static void fs_timer_drained(stm_fs *fs, size_t files)
{
    FS_TIMER_COUNT(timer_drains);
    if (fs->drained_hook) fs->drained_hook(files, fs->drained_hook_arg);
}

static void fs_timer_wiped(stm_fs *fs)
{
    void (*fn)(void *) = atomic_load(&fs->wiped_hook);
    if (fn) fn(fs->wiped_hook_arg);
}

#define FS_TIMER_DRAINS(fs) fs_timer_drains(fs)
#define FS_TIMER_DRAINED(fs, files) fs_timer_drained(fs, files)
#define FS_TIMER_LEFT(fs) fs_timer_left(fs)
#define FS_TIMER_WIPED(fs) fs_timer_wiped(fs)
#define FS_WIPE_WAIT(fs) fs_wipe_wait(fs)
#else
#define FS_TIMER_DRAINS(fs) (void)0
#define FS_TIMER_DRAINED(fs, files) (void)0
#define FS_TIMER_LEFT(fs) (void)0
#define FS_TIMER_WIPED(fs) (void)0
#define FS_WIPE_WAIT(fs) FS_WIPE_WAIT_NS
#endif

/* Whether the change of `since` still waits for the timer. */
static bool fs_timer_wanted(stm_fs *fs, uint64_t since)
{
    pthread_mutex_lock(&fs->admit_mu);
    const bool yes = !fs->timer_stop && fs->dirty_since == since;
    pthread_mutex_unlock(&fs->admit_mu);
    return yes;
}

/* Drain `of` as an op on it would. An inode that is gone took its bytes along. */
static stm_status fs_timer_drain_ino(stm_fs *fs, stm_dirty_buffer_ino of)
{
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    stm_inode_handle *h = NULL;
    stm_status s = STM_OK;
    if (iidx && stm_inode_pin(iidx, of.ds, of.ino, &h) == STM_OK) {
        s = fs_drain_once(fs, FS_DRAIN_INO, of.ds, of.ino, false);
        stm_inode_unpin(iidx, h);
    }
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* Drain the files one by one, while the change of `since` waits and until
 * `until`, 0 for no such time; *files: how many there were. A file without
 * room keeps no other from going: what is left then is drained with everybody
 * shut out. */
static stm_status fs_timer_drain_pass(stm_fs *fs, uint64_t since, uint64_t until, size_t *files)
{
    stm_status room = STM_OK;
    *files = 0;
    for (uint32_t part = 0; part < STM_DIRTY_BUFFER_PARTS; part++) {
        stm_dirty_buffer_ino of[16];
        const size_t cap = sizeof of / sizeof of[0];
        uint64_t before = UINT64_MAX;
        size_t n;
        do {
            n = stm_dirty_buffer_inos(fs->dirty_buffer, part, &before, of, cap);
            *files += n;
            for (size_t i = 0; i < n; i++) {
                if (!fs_timer_wanted(fs, since)) return STM_OK;
                if (until != 0u && stm_mono_ns() >= until) return room;
                FS_TIMER_DRAINS(fs);
                const stm_status s = fs_timer_drain_ino(fs, of[i]);
                if (s == STM_ENOSPC) room = s;
                else if (s != STM_OK) return s;
            }
        } while (n == cap);
    }
    return room;
}

/* What has come meanwhile is drained the same way, for the commit's own drain
 * shuts out whoever changes the pool. Not where that is few files; nor where it
 * is not a quarter fewer than the time before, as they come too fast then to be
 * caught up with; nor once the change has waited for its interval. */
static stm_status fs_timer_drain(stm_fs *fs, uint64_t since, uint64_t until)
{
    size_t files = SIZE_MAX, before;
    stm_status s;
    do {
        before = files;
        s = fs_timer_drain_pass(fs, since, until, &files);
        FS_TIMER_DRAINED(fs, files);
    } while (s == STM_OK && files > FS_TIMER_FEW && files < before - before / 4u &&
             stm_mono_ns() - since < fs->timer_ns);
    return s;
}

/* Commit the change of `since`, unless a commit has come since it was seen.
 * *soon, and nothing done: a create is between its spans, which puts it off
 * until *until, 0 before the first, counted from `due` where that is still to
 * come. No drain goes on behind that. */
static stm_status fs_commit_dirty(stm_fs *fs, uint64_t since, uint64_t due, uint64_t *until,
                                  bool *soon)
{
    FS_TIMER_COUNT(timer_tries);
    stm_status s = fs_timer_drain(fs, since, *until);
    if (s == STM_OK) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_WRITE_NOGROW(fs);
        fs_press_lock(fs);
        FS_TIMER_LEFT(fs);
        if (fs_timer_wanted(fs, since)) {
            const uint64_t more = fs->timer_ns < FS_TIMER_PUT_OFF_NS ? fs->timer_ns
                                                                     : FS_TIMER_PUT_OFF_NS;
            const uint64_t now = stm_mono_ns();
            const bool nameless = atomic_load_explicit(&fs->nameless, memory_order_relaxed) != 0u;
            if (nameless && *until == 0u) *until = (now < due ? due : now) + more;
            *soon = nameless && now < *until;
            if (*soon) FS_TIMER_COUNT(timer_put_off);
            else if ((s = fs_drain_and_commit(fs)) == STM_OK) FS_TIMER_COUNT(timer_commits);
        }
        stm_rwlock_unlock(&fs->txn);
        stm_rwlock_unlock(&fs->global);
    }
    /* No room for the buffered bytes: the ordinary commit makes some and tries
     * again, with everybody shut out. Nothing else is helped by that. */
    if (s != STM_ENOSPC) return s;
    FS_TIMER_COUNT(timer_shut_out);
    FS_TIMER_LEFT(fs);
    return stm_fs_commit_inner(fs, NULL, false);
}

static void *fs_commit_timer_main(void *arg)
{
    stm_fs *fs = arg;
    /* The change a commit has failed for: one of anybody's that succeeds
     * takes it, and the next change waits one interval again. */
    uint64_t failed = 0, again = 0, waits = 0;
    uint64_t until = 0;              /* so long a create puts it off */
    uint64_t seen = 0, ahead = 0;    /* when to look how many files wait */
    uint64_t look = 0, nap = 0;      /* when to look at wipe_epoch again */
    bool ended = false;              /* no commit can come: a wedged pool */
    pthread_mutex_lock(&fs->admit_mu);
    while (!fs->timer_stop) {
        const uint64_t epoch = fs->wipe_epoch;
        if (epoch != 0u && stm_mono_ns() >= look) {
            pthread_mutex_unlock(&fs->admit_mu);
            const bool wiped = stm_ebr_settle(epoch, 0u);
            if (wiped) FS_TIMER_WIPED(fs);
            pthread_mutex_lock(&fs->admit_mu);
            if (wiped && fs->wipe_epoch == epoch) fs->wipe_epoch = 0u;
            nap = wiped ? 0u : nap == 0u ? FS_WIPE_NAP_MIN_NS
                : 2u * nap < FS_WIPE_NAP_MAX_NS ? 2u * nap : FS_WIPE_NAP_MAX_NS;
            look = wiped ? 0u : stm_mono_ns() + nap;
            continue;
        }
        const uint64_t since = ended ? 0u : fs->dirty_since;
        if (since == 0u && epoch == 0u) {
            pthread_cond_wait(&fs->dirty_cv, &fs->admit_mu);
            continue;
        }
        const uint64_t end = since + fs->timer_ns;
        if (since != seen) ahead = end - fs->timer_ns / 4u;
        seen = since;
        const bool by_clock = since != 0u && since != failed && !fs->early;
        uint64_t due = since == 0u ? UINT64_MAX
                     : since == failed ? again : by_clock ? ahead : 1u;
        const bool looks = epoch != 0u && look < due;
        if (looks) due = look;
        if (stm_mono_cv_wait(&fs->dirty_cv, &fs->admit_mu, due) || looks) continue;
        pthread_mutex_unlock(&fs->admit_mu);
        if (by_clock && ahead < end && fs_timer_files(fs, FS_TIMER_FEW + 1u) <= FS_TIMER_FEW) {
            const uint64_t next = ahead + fs->timer_ns / 16u + 1u;
            ahead = next < end ? next : end;
            pthread_mutex_lock(&fs->admit_mu);
            continue;
        }
        bool soon = false;
        if (since != failed) until = 0;
        const stm_status s = fs_commit_dirty(fs, since, by_clock ? end : 0u, &until, &soon);
        if (s == STM_EWEDGED ||
            atomic_load_explicit(&fs->wedged, memory_order_acquire)) {
            pthread_mutex_lock(&fs->werr_mu);
            fs_werr_event_locked(fs, "periodic-commit: ends, the pool is wedged: "
                                 "what was written since the last commit is not "
                                 "on the device", true);
            pthread_mutex_unlock(&fs->werr_mu);
            ended = true;
            pthread_mutex_lock(&fs->admit_mu);
            continue;
        }
        pthread_mutex_lock(&fs->admit_mu);
        if (s == STM_OK && !soon) continue;
        const uint64_t now = stm_mono_ns();
        if (since != failed) waits = 0;
        failed = since;
        if (soon) {
            again = now + FS_TIMER_SOON_NS;
            continue;
        }
        /* With what is left of a put-off, the next drain would leave all to the
         * one that shuts others out. */
        until = 0;
        if (now < end) {                /* it began ahead of its time, which comes */
            again = end;
            continue;
        }
        waits = waits == 0u ? 1u : waits < FS_TIMER_WAITS_MAX ? 2u * waits : waits;
        again = now + waits * fs->timer_ns;
    }
    pthread_mutex_unlock(&fs->admit_mu);
    return NULL;
}

static void fs_commit_timer_stop(stm_fs *fs)
{
    if (!fs->timer_on) return;
    pthread_mutex_lock(&fs->admit_mu);
    fs->timer_stop = true;
    pthread_cond_signal(&fs->dirty_cv);
    pthread_mutex_unlock(&fs->admit_mu);
    (void)pthread_join(fs->timer_tid, NULL);
    fs->timer_on = fs->timer_stop = false;
}

stm_status stm_fs_set_commit_interval(stm_fs *fs, uint32_t ms)
{
    if (!fs) return STM_EINVAL;
    fs_commit_timer_stop(fs);
    if (ms == 0u || atomic_load_explicit(&fs->read_only, memory_order_acquire))
        return STM_OK;
    fs->timer_ns = (uint64_t)ms * 1000000ull;
    fs->timer_on = stm_quiet_thread_create(&fs->timer_tid, fs_commit_timer_main, fs) == 0;
    return fs->timer_on ? STM_OK : STM_ENOMEM;
}

/* P7-4: POSIX-shape extent write/read. Thin wrappers over the sync
 * layer's stm_sync_write_extent / stm_sync_read_extent.
 *
 * R36 P0-1 + P1-2: hold fs->lock through the inner sync call.
 * Releasing fs->lock between guard and sync invocation opened a
 * use-after-free race against concurrent stm_fs_unmount (which
 * destroys sync's mutex while the released-fs-lock window was
 * about to dereference it) and a wedge-state-guard race (a
 * stm_fs_mark_wedged in the released window let the write through).
 * Lock hierarchy fs.lock OUTER → sync.lock INNER (fs.c:25) permits
 * this; matches the existing reserve/free/commit pattern.
 *
 * P8-POSIX-5: extended with inline-data dispatch. When the (ds, ino)
 * names a regular file (S_IFREG) recorded in the inode index, the
 * write/read path branches on `iv.si_data_kind`:
 *   - STM_DATA_INLINE + write fits ≤ STM_INODE_INLINE_MAX:
 *       update si_inline_data + si_data_len + si_size in place.
 *   - STM_DATA_INLINE + write would grow past inline cap:
 *       transition to STM_DATA_EXTENT (one-way per inode.tla's
 *       OneWayInlineToExtent invariant) — flush existing inline
 *       prefix to the extent layer, then write new bytes through
 *       the extent layer, then update inode kind.
 *   - STM_DATA_EXTENT: delegate to stm_sync_write_extent + bump
 *       si_size if the write grew the file.
 * Reads invert the dispatch — INLINE reads memcpy from
 * si_inline_data, EXTENT reads delegate.
 *
 * For (ds, ino) tuples NOT in the inode index, OR for inodes with
 * `si_mode` not S_IFREG (directory / symlink / device / unknown),
 * the legacy direct-extent path is used. This keeps the older P7-era
 * tests (which write extent data at hardcoded ino numbers without
 * allocating an inode first) working.
 */

/* Update si_size if `end_off` (= write_off + write_len) extends the
 * file. Returns updated value. Caller persists via stm_inode_set. */
static void fs_inode_bump_size(struct stm_inode_value *iv, uint64_t end_off)
{
    uint64_t cur_size = stm_load_le64(iv->si_size);
    if (end_off > cur_size) iv->si_size = stm_store_le64(end_off);
}

/* Read [a_off, a_end) (both 4 KiB-aligned) into pre-zeroed `scratch`, a
 * piece per extent or hole, leaving holes zero (the right content for an
 * unallocated range).
 *
 * Why a loop and not one stm_sync_read_extent: that primitive answers one
 * extent's bytes or one hole's per call. A hole is stepped over whole, to
 * the next extent's start, which stm_extent_lookup_or_next names; so a
 * record that starts inside a block (a pool that received one before the
 * receive refused them may hold it) is read from its own start, not from
 * the next block. Each extent is read from cur to its end or a_end.
 *
 * `cover`: the span is a covering write's, which drops every record it
 * overlaps whole, so each must lie inside it (the caller widened it so);
 * one reaching outside answers STM_ECORRUPT rather than lose the part
 * outside. A read passes false: it may read part of an extent.
 *
 * Caller holds fs->lock. */
static stm_status fs_rmw_read_span_locked(stm_fs *fs, uint64_t ds, uint64_t ino,
                                            uint64_t a_off, uint64_t a_end,
                                            uint8_t *scratch, bool cover,
                                            bool *unw)
{
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (!eidx) return STM_OK;   /* no index reachable -> treat span as a hole */
    uint64_t cur = a_off;
    while (cur < a_end) {
        stm_extent_record e;
        uint64_t next = UINT64_MAX;
        stm_status ls = stm_extent_lookup_or_next(eidx, ds, ino, cur, &e,
                                                  &next);
        if (ls == STM_ENOENT) {                     /* a hole: stays zero */
            if (next <= cur) return STM_ECORRUPT;
            cur = next;
            continue;
        }
        if (ls != STM_OK) return ls;
        uint64_t ext_end = e.off + e.len;
        if (cover && (e.off < a_off || ext_end > a_end)) return STM_ECORRUPT;
        uint64_t want = (a_end < ext_end ? a_end : ext_end) - cur;
        size_t got = 0;
        bool bad = false;
        /* Only a drain (unw) drops a run, so only it asks for the
         * record's verdict and its second read of a failing replica. */
        stm_status rs = stm_sync_read_extent_ex(fs->sync, ds, ino, cur,
                                                scratch + (cur - a_off),
                                                (size_t)want, &got,
                                                unw ? &bad : NULL);
        if (rs != STM_OK) {
            if (bad && unw) *unw = true;
            return rs;
        }
        /* The extent covers cur, so the read answers a byte at least. */
        if (got == 0u) return STM_ECORRUPT;
        cur += (uint64_t)got;
    }
    return STM_OK;
}

/* Write [a_off, a_off+a_len) (both 4 KiB-aligned) as covering extents.
 *
 * A single stm_sync_write_extent is ATOMIC w.r.t. the extents it would drop:
 * it reserves blocks, writes + encrypts the payload, and only THEN runs
 * stm_extent_overwrite (which drops the overlapped records + immediately
 * frees their paddrs). Any failure -- ENOSPC on reserve, a bdev write error,
 * an encrypt error -- returns BEFORE the drop, leaving the old extents
 * intact. The covering write exploits that: when the whole cover fits one
 * record (a_len <= recordsize) it is written as ONE extent -- atomic, no
 * partial-failure window, and a cross-slot span is fine (stm_sync_write_extent
 * has no slot-alignment requirement, only len <= recordsize). This is the
 * common case and CLOSES the #352-arc partial-split-failure data loss (F1 /
 * SA-1): a mid-split ENOSPC on a near-full pool that drops a straddling extent
 * the failed piece can no longer re-cover, after which the dirty-buffer retry
 * reads the now-hole as zeros and makes the loss durable.
 *
 * Only a cover EXCEEDING the recordsize (a large direct write, or a legacy
 * double-straddle expansion) must split. There each piece is bounded to
 * <= recordsize AND its end is pulled back so it never BISECTS an existing
 * extent -- so each piece fully contains every extent it drops and stays
 * atomic; a failed piece drops nothing, and the dirty-buffer retry converges
 * (the not-yet-written extents are still intact in the index). *out_done is
 * where the pieces written so far end: a_end on success, the failed piece's
 * start on a failure. cur always
 * starts at an extent boundary or a hole (a_off is head.off or a gap), so by
 * induction it never lands inside an extent.
 *
 * Caller holds fs->lock. */
/* A record over the recordsize that a cover meets: a COLD one the cold
 * tier wrote before it capped its chunks at the recordsize (up to
 * 16 MiB - 4 KiB). Taken whole, two of them at a cover's edges make it
 * outgrow its 4 x recordsize bound, and a split could not end a piece
 * inside one; so it is promoted, to pieces of at most the recordsize, and
 * the caller looks again (*again). Anything else over the recordsize, or
 * one off the block grid, cannot be promoted: STM_ECORRUPT, which a drain
 * drops and reports (`unwritable`). A promote that fails on the record's own
 * bytes sets that too. */
static stm_status fs_cover_big_record_locked(stm_fs *fs, uint64_t ds,
                                             uint64_t ino,
                                             const stm_extent_record *e,
                                             uint64_t *promoted_at, bool *again,
                                             fs_cover_fate *fate)
{
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX, BLK = 4096u;
    *again = false;
    if (e->len <= REC) return STM_OK;
    if (e->kind != STM_EXTENT_KIND_COLD || *promoted_at == e->off ||
        (e->off % BLK) != 0u || (e->len % BLK) != 0u) {
        if (fate) fate->unwritable = true;
        return STM_ECORRUPT;
    }
    bool bad = false;
    stm_status pz = stm_sync_promote_cold_at(fs->sync, ds, ino, e->off,
                                             fate ? &bad : NULL);
    if (pz != STM_OK) {
        if (bad && fate) fate->unwritable = true;
        return pz;
    }
    if (fate) fate->changed = fate->promoted = true;
    *promoted_at = e->off;
    *again = true;
    return STM_OK;
}

static stm_status fs_write_covering_split_locked(stm_fs *fs, uint64_t ds,
                                                   uint64_t ino, uint64_t a_off,
                                                   const uint8_t *buf,
                                                   uint64_t a_len,
                                                   uint64_t *out_done,
                                                   fs_cover_fate *fate)
{
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    uint64_t a_end = a_off + a_len;
    uint64_t cur = a_off;
    uint64_t promoted_at = UINT64_MAX;
    *out_done = cur;
    while (cur < a_end) {
        uint64_t remain    = a_end - cur;
        uint64_t piece_end = (remain <= REC) ? a_end : (cur + REC);
        /* Don't bisect an existing extent straddling the split point: the
         * piece would partially overlap it, stm_extent_overwrite would
         * whole-drop it, and a later piece's failure would lose its far part
         * (F1). Pull the split back to that extent's start so it goes WHOLE
         * into the next piece. (Unreached when a_len <= recordsize:
         * piece_end == a_end already.) */
        if (eidx && piece_end < a_end) {
            stm_extent_record e;
            stm_status ls = stm_extent_lookup_at(eidx, ds, ino, piece_end, &e);
            if (ls == STM_OK) {
                /* F3: the no-bisection induction (a covering extent at
                 * cur+REC must have e.off > cur, else it would span >REC)
                 * rests on no extent exceeding the recordsize, which the
                 * index layer does not itself enforce: an older pool's
                 * COLD record over it is promoted and the split runs
                 * again over its pieces; anything else fails closed. */
                bool again = false;
                stm_status bs = fs_cover_big_record_locked(fs, ds, ino, &e,
                                                           &promoted_at,
                                                           &again, fate);
                if (bs != STM_OK) return bs;
                if (again) continue;
                if (e.off > cur && e.off < piece_end) {
                    /* A record off the block grid: no piece can end at
                     * its start (pieces are whole blocks), and none may
                     * bisect it. */
                    if ((e.off % 4096u) != 0u) {
                        if (fate) fate->unwritable = true;
                        return STM_ECORRUPT;
                    }
                    piece_end = e.off;
                }
            } else if (ls != STM_ENOENT) {
                return ls;
            }
        }
        stm_status ws = stm_sync_write_extent(fs->sync, ds, ino, cur,
                                                buf + (cur - a_off),
                                                (size_t)(piece_end - cur));
        if (ws != STM_OK) return ws;
        cur = piece_end;
        *out_done = cur;
        if (fate) {
            fate->changed = true;
            fate->done = cur;
        }
    }
    return STM_OK;
}

/* Write [off, off+len) at the extent layer, preserving every byte the write
 * does not itself cover. The #352-F1 / #355 fix, and the fix for the prior
 * deep fix's own F1 (slot clamp) + F2 (single-extent read).
 *
 * Does NOT update si_size or stamp timestamps -- the caller's responsibility
 * (differs for direct writes vs flush-callback writes). Used by both
 * fs_write_regular_locked's direct branch AND the dirty-buffer drain callback.
 * *out_written counts the caller's bytes, from off, that landed: all of them
 * on success; on a failure part way through a split cover, the ones the
 * pieces before it hold. A drain passes its view: every buffered byte of
 * the inode inside the cover goes in too, and *out_end reports the cover's
 * end, below which the drain then drops everything. `fate` (when non-NULL) says
 * on any answer whether the file's records changed, and on a failure whether it is
 * one of this file's records, which stay as they are (`unwritable`): an
 * off-grid dead end, or a record the cover must keep whose bytes fail
 * their check, whose content is gone or whose key is missing. No later
 * attempt gets past one of those; any other failure may clear. The
 * caller's own span, rounded to the block grid, is at most the recordsize
 * (a drain's run is; a direct write goes a chunk at a time,
 * fs_write_direct_locked).
 *
 * stm_extent_overwrite maintains extent.tla::NoOverlapWithinIno by
 * REPLACING a same-off record and WHOLE-DROPPING any other-off record that
 * overlaps the NEW record's [off, len) (extent_index.c) -- each extent is
 * one AEAD blob, so the index cannot split one. So a covering write must
 * FULLY contain every existing extent it overlaps, with scratch holding
 * those extents' live bytes; else a partially-overlapped extent is dropped
 * and its sticking-out head/tail is silently lost.
 *
 *   1. UNCLAMPED expansion: the only extents that can stick out beyond
 *      [off, end_off) are the two covering the ends (interior overlapped
 *      extents are fully contained, by NoOverlap), so a two-end lookup
 *      computes [exp_off, exp_end). It MUST NOT be clamped to a recordsize
 *      slot (the deep-fix F1 bug) -- a legacy cross-slot extent dropped
 *      against a clamped cover loses its far-slot tail.
 *   2. Fast path: nothing sticks out AND the write is block-aligned -> the
 *      write fully covers every extent it touches, nothing to preserve.
 *      Write directly (split at recordsize). Sequential dense fill takes
 *      this with no RMW read, preserving the coalescing amplification win.
 *   3. RMW: read the WHOLE [a_off, a_end) looping across every extent
 *      (fs_rmw_read_span_locked), overlay the new bytes, write the covering
 *      span (fs_write_covering_split_locked). Reading the whole span BEFORE
 *      any write is load-bearing: a >recordsize cover's later piece may
 *      re-cover an extent an earlier piece dropped -- the re-cover bytes must
 *      already be in scratch.
 *
 * F4 (v1.x seam): an interior hole inside the RMW cover is materialized as a
 * zero-filled extent (it joins the covering write rather than staying sparse)
 * -- a sparse-file space cost, never data loss (a hole and an explicit-zero
 * extent both read zero). Only on the RMW path; the dense fast path is sparse-
 * preserving.
 *
 * Caller holds fs->lock. */
static stm_status fs_write_extent_aligned_locked(stm_fs *fs,
                                                       uint64_t ds, uint64_t ino,
                                                       uint64_t off,
                                                       const void *buf,
                                                       size_t len,
                                                       size_t *out_written,
                                                       const stm_dirty_buffer_drain_view *view,
                                                       uint64_t *out_end,
                                                       fs_cover_fate *fate)
{
    *out_written = 0;
    if (fate) *fate = (fs_cover_fate){ 0 };
    if (len == 0u) return STM_OK;
    const uint64_t BLK = 4096u;
    const uint64_t BOUND = (uint64_t)STM_FS_RECORDSIZE_MAX * 4u;
    uint64_t end_off = off + (uint64_t)len;

    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    uint64_t exp_off = off, exp_end = end_off;
    uint64_t a_off = off & ~(BLK - 1u);
    uint64_t a_end = (end_off + BLK - 1u) & ~(BLK - 1u);
    if (a_end - a_off > (uint64_t)STM_FS_RECORDSIZE_MAX) return STM_ERANGE;
    if (eidx) {
        /* Each edge of the cover, rounded to the block grid, widens to the
         * record straddling it and is rounded again, until nothing
         * straddles it. A record on the grid that covers the write's edge
         * covers the rounded edge too, so the first look serves a pool
         * whose records are all on the grid; one that starts or ends
         * inside a block can straddle an edge only rounding reached. An
         * edge rounding leaves in place is a record's start or end, or the
         * write's own: nothing straddles it. A record over the recordsize
         * straddling an edge is promoted first (fs_cover_big_record_locked),
         * so each edge takes in at most a recordsize and a cover (the
         * caller's span is at most one) stays at most 3 recordsizes. The
         * edges move again only past records off the grid, which no
         * producer makes: a chain of them that takes the cover past the
         * bound is corrupt, checked at every step, the one an edge stops
         * at too. */
        uint64_t lo = a_off, promoted_at = UINT64_MAX;
        for (;;) {
            stm_extent_record e;
            stm_status ls = stm_extent_lookup_at(eidx, ds, ino, lo, &e);
            if (ls == STM_OK) {
                bool again = false;
                if (e.off < lo) {
                    stm_status bs = fs_cover_big_record_locked(fs, ds, ino, &e,
                                                               &promoted_at,
                                                               &again,
                                                               fate);
                    if (bs != STM_OK) return bs;
                }
                if (again) continue;
                if (e.off < exp_off) exp_off = e.off;
            } else if (ls != STM_ENOENT) {
                return ls;
            }
            a_off = exp_off & ~(BLK - 1u);
            if (a_end - a_off > BOUND) {
                if (fate) fate->unwritable = true;
                return STM_ECORRUPT;
            }
            if (a_off == exp_off || a_off == lo) break;
            lo = a_off;
        }
        uint64_t hi = a_end;
        for (;;) {
            stm_extent_record e;
            stm_status ls = stm_extent_lookup_at(eidx, ds, ino, hi - 1u, &e);
            if (ls == STM_OK) {
                bool again = false;
                if (e.off + e.len > hi) {
                    stm_status bs = fs_cover_big_record_locked(fs, ds, ino, &e,
                                                               &promoted_at,
                                                               &again,
                                                               fate);
                    if (bs != STM_OK) return bs;
                }
                if (again) continue;
                if (e.off + e.len > exp_end) exp_end = e.off + e.len;
            } else if (ls != STM_ENOENT) {
                return ls;
            }
            a_end = (exp_end + BLK - 1u) & ~(BLK - 1u);
            if (a_end - a_off > BOUND) {
                if (fate) fate->unwritable = true;
                return STM_ECORRUPT;
            }
            if (a_end == exp_end || a_end == hi) break;
            hi = a_end;
        }
    }

    /* Fast path: no existing extent sticks out beyond the write and the
     * write is block-aligned -> every overlapped extent is fully covered,
     * nothing to preserve. */
    if (a_off == off && a_end == end_off
            && (off % BLK == 0u) && ((uint64_t)len % BLK == 0u)) {
        uint64_t done = off;
        stm_status fs_ = fs_write_covering_split_locked(fs, ds, ino, off,
                                                (const uint8_t *)buf,
                                                (uint64_t)len, &done,
                                                fate);
        *out_written = (size_t)(done - off);
        return fs_;
    }

    uint64_t a_len = a_end - a_off;
    /* The RMW scratch: the widening bounds the cover at every step, so this
     * holds; it stays as the scratch's own guard. */
    if (a_len > BOUND) return STM_ERANGE;
    uint8_t *scratch = (uint8_t *)calloc(1, (size_t)a_len);
    if (!scratch) return STM_ENOMEM;
    stm_status rs = fs_rmw_read_span_locked(fs, ds, ino, a_off, a_end, scratch,
                                            true,
                                            fate ? &fate->unwritable : NULL);
    if (rs != STM_OK) { stm_ct_free(scratch, (size_t)a_len); return rs; }
    if (view) stm_dirty_buffer_view_overlay(view, a_off, a_len, scratch);
    memcpy(scratch + (off - a_off), buf, len);
    uint64_t done = a_off;
    stm_status ws = fs_write_covering_split_locked(fs, ds, ino, a_off,
                                                     scratch, a_len, &done,
                                                     fate);
    stm_ct_free(scratch, (size_t)a_len);
    /* The cover's bytes before off are ones the file already had. */
    if (done > off)
        *out_written = (size_t)((done < end_off ? done : end_off) - off);
    if (ws == STM_OK && out_end) *out_end = a_end;
    return ws;
}

/* Where a direct write's admitted segment from cur ends: a recordsize on
 * from cur's block, or sooner at the start of a record straddling that
 * point, as fs_write_direct_locked ends a chunk, so the next segment
 * starts at a record's edge and no record is rewritten by two. Only
 * looks: a record over the recordsize there is promoted inside the
 * segment's span, to pieces a recordsize apart from its start, so a
 * segment starting inside one ends at the last of those edges. */
static uint64_t fs_direct_seg_end(stm_fs *fs, uint64_t ds, uint64_t ino,
                                  uint64_t cur, uint64_t end,
                                  stm_status *out_err)
{
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX, BLK = 4096u;
    uint64_t se = (cur & ~(BLK - 1u)) + FS_DIRECT_SEG;
    *out_err = STM_OK;
    if (se >= end) return end;
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (!eidx) return se;
    stm_extent_record e;
    stm_status ls = stm_extent_lookup_at(eidx, ds, ino, se, &e);
    if (ls == STM_OK && e.off < se && (e.off % BLK) == 0u) {
        if (e.off > cur) return e.off;
        if (e.len > REC) {
            uint64_t pe = e.off + (se - e.off) / REC * REC;
            if (pe > cur) return pe;
        }
    }
    if (ls != STM_OK && ls != STM_ENOENT) *out_err = ls;
    return se;
}

/* A direct write, to the extent layer a chunk at a time: each chunk spans
 * at most a recordsize on the block grid and ends where no record
 * straddles (the split's rule: a record over the recordsize there is
 * promoted first, one off the grid left to the chunk's widening), so a
 * chunk's cover takes in at most a record at its first and last edge and
 * the next chunk starts at a record's edge, rewriting none twice.
 * *out_written counts what landed, a prefix: as the split's. Caller holds
 * the inode's pin. */
static stm_status fs_write_direct_locked(stm_fs *fs, uint64_t ds, uint64_t ino,
                                         uint64_t off, const uint8_t *buf,
                                         size_t len, size_t *out_written)
{
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX, BLK = 4096u;
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    const uint64_t end = off + (uint64_t)len;
    uint64_t cur = off, promoted_at = UINT64_MAX;
    *out_written = 0;
    while (cur < end) {
        uint64_t ce = (cur & ~(BLK - 1u)) + REC;
        if (ce >= end) {
            ce = end;
        } else if (eidx) {
            stm_extent_record e;
            stm_status ls = stm_extent_lookup_at(eidx, ds, ino, ce, &e);
            if (ls == STM_OK && e.off < ce) {
                bool again = false;
                stm_status bs = fs_cover_big_record_locked(fs, ds, ino, &e,
                                                           &promoted_at,
                                                           &again, NULL);
                if (bs != STM_OK) return bs;
                if (again) continue;
                if (e.off > cur && (e.off % BLK) == 0u) ce = e.off;
            } else if (ls != STM_OK && ls != STM_ENOENT) {
                return ls;
            }
        }
        size_t got = 0;
        stm_status ws = fs_write_extent_aligned_locked(fs, ds, ino, cur,
                                                       buf + (cur - off),
                                                       (size_t)(ce - cur),
                                                       &got, NULL, NULL, NULL);
        *out_written += got;
        if (ws != STM_OK) return ws;
        cur = ce;
    }
    return STM_OK;
}

/* One read piece from the live tree or, given snap, from that snapshot's
 * frozen tree. */
static stm_status fs_sync_read_piece(stm_fs *fs, const stm_snapshot_entry *snap,
                                     uint64_t ds, uint64_t ino, uint64_t off,
                                     void *buf, size_t len, size_t *out_read)
{
    if (snap)
        return stm_sync_read_extent_at_snap(fs->sync, ds,
                                            snap->tree_root_paddr,
                                            snap->root_gen, snap->root_csum,
                                            ino, off, buf, len, out_read);
    return stm_sync_read_extent(fs->sync, ds, ino, off, buf, len, out_read);
}

/* Pieces one stm_fs_read takes before it answers short. Each piece is a
 * lookup and a read of the device, all under one fs->global SH hold, so the
 * bound keeps a read of many small pieces from holding it long; the caller
 * reads on from the short count, as it does at any other. */
#define FS_READ_PIECES_MAX 64u

/* Read [off, off + want) of a file's committed extents into buf, a piece
 * per extent or hole (stm_sync_read_extent answers one at a time, from any
 * offset), until want is filled or FS_READ_PIECES_MAX pieces are read. An
 * error after the first piece answers the bytes read so far, as read(2)
 * does; the next call reports it. snap NULL reads the live tree, else
 * that snapshot's. Caller holds fs->lock. */
static stm_status fs_read_extents_locked(stm_fs *fs,
                                         const stm_snapshot_entry *snap,
                                         uint64_t ds, uint64_t ino,
                                         uint64_t off, uint8_t *buf,
                                         size_t want, size_t *out_read)
{
    size_t done = 0;
    for (unsigned piece = 0; done < want && piece < FS_READ_PIECES_MAX;
         piece++) {
        size_t n = want - done;
        size_t got = 0;
        stm_status rs = fs_sync_read_piece(fs, snap, ds, ino,
                                           off + (uint64_t)done,
                                           buf + done, n, &got);
        if (rs != STM_OK) {
            if (done == 0u) {
                if (out_read) *out_read = 0;
                return rs;
            }
            break;
        }
        /* A hole ends past its start and an extent covers it, so a piece
         * answers a byte at least; none is an index the read cannot
         * trust. */
        if (got == 0u) {
            if (done == 0u) {
                if (out_read) *out_read = 0;
                return STM_ECORRUPT;
            }
            break;
        }
        done += (got < n) ? got : n;
    }
    if (out_read) *out_read = done;
    return STM_OK;
}

/* Fill buf[0, want) with the committed extent content of [off, off+want),
 * looping across EVERY extent in the span (holes read as zeros). The
 * buffered read's counterpart to fs_read_extents_locked.
 *
 * Area B / F2: the buffered read path returns the FULL requested length
 * (so the dirty-buffer overlay can surface a buffer-only tail past the
 * extent edge), which defeats the caller's short-read loop -- so a read
 * spanning >=2 committed extents whose gap is not in the dirty buffer must
 * fill ALL of them HERE, or the 2nd+ extent reads back as zeros. Reuses the
 * write side's looped read (fs_rmw_read_span_locked), which reads each
 * extent to its end and steps each hole to the next extent's start.
 *
 * Contract: on STM_OK, buf[0, want) is FULLY written (the memcpy of the
 * calloc'd, hole-zeroed scratch). Returns STM_OK or a real error -- NEVER
 * STM_ENOENT (fs_rmw_read_span_locked consumes a hole-lookup as a zero run,
 * not a return). The buffered-read caller relies on this: it propagates any
 * non-OK and only overlays a fully-filled buf. Caller holds fs->lock. */
static stm_status fs_read_span_filled_locked(stm_fs *fs, uint64_t ds,
                                               uint64_t ino, uint64_t off,
                                               uint8_t *buf, size_t want)
{
    /* A piece at a time, each at most a recordsize of scratch. */
    const uint64_t BLK = 4096u, REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    const uint64_t end_off = off + (uint64_t)want;
    uint64_t at = off;
    while (at < end_off) {
        uint64_t a_off = at & ~(BLK - 1u);
        uint64_t pe = a_off + REC < end_off ? a_off + REC : end_off;
        uint64_t a_end = (pe + BLK - 1u) & ~(BLK - 1u);
        uint8_t *scratch = (uint8_t *)calloc(1, (size_t)(a_end - a_off));
        if (!scratch) return STM_ENOMEM;
        stm_status rs = fs_rmw_read_span_locked(fs, ds, ino, a_off, a_end,
                                                scratch, false, NULL);
        if (rs == STM_OK)
            memcpy(buf + (at - off), scratch + (at - a_off),
                   (size_t)(pe - at));
        stm_ct_free(scratch, (size_t)(a_end - a_off));
        if (rs != STM_OK) return rs;
        at = pe;
    }
    return STM_OK;
}

/* Record that a flush dropped [off, off + len) of (ds, ino), and tell the
 * event sink. Called by the drain under dbuf->mu inside the caller's fs
 * lock; the inode index takes its own lock. One entry per incarnation: a
 * second dropped run of it moves the entry to the newest end, and numbers
 * a new error when an fsync saw the last (errseq_set). */
static void fs_note_write_error_locked(stm_fs *fs, uint64_t ds, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       stm_status why)
{
    uint64_t gen = FS_WERR_NO_INODE;
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    struct stm_inode_value iv;
    if (iidx && stm_inode_lookup(iidx, ds, ino, &iv) == STM_OK)
        gen = stm_load_le64(iv.si_gen);
    char line[256];
    pthread_mutex_lock(&fs->werr_mu);
    uint32_t i = 0;
    while (i < fs->werr_count &&
           !(fs->werr[i].ds == ds && fs->werr[i].ino == ino &&
             fs->werr[i].gen == gen))
        i++;
    struct fs_write_error cur = { ds, ino, gen, 0u, true, false, false };
    if (i < fs->werr_count) {
        cur = fs->werr[i];
        memmove(&fs->werr[i], &fs->werr[i + 1u],
                (size_t)(fs->werr_count - i - 1u) * sizeof fs->werr[0]);
        fs->werr_count--;
        i = fs->werr_count;
    }
    if (cur.seen) {
        cur.seq = ++fs->werr_seq;
        cur.seen = false;
    }
    cur.copy_unheard = true;
    cur.save_unheard = true;
    {
        if (fs->werr_count == FS_WRITE_ERRORS_MAX) {
            /* The oldest report an fsync and a copy have both made goes
             * first, then the oldest an fsync made (of it, only a file
             * open since before the drop that has not synced, and the
             * file's next copy, lose word), else the oldest. */
            uint32_t k = 0;
            while (k < fs->werr_count &&
                   (!fs->werr[k].seen || fs->werr[k].copy_unheard))
                k++;
            if (k == fs->werr_count) {
                k = 0;
                while (k < fs->werr_count && !fs->werr[k].seen) k++;
            }
            if (k == fs->werr_count) k = 0;
            const struct fs_write_error *old = &fs->werr[k];
            if (!old->seen) {
                fs->werr_lost++;
                if (old->save_unheard) fs->werr_lost_unheard++;
            }
            snprintf(line, sizeof line,
                     "write-error dataset=%llu ino=%llu gen=%llu "
                     "report evicted %s: %u files hold one",
                     (unsigned long long)old->ds,
                     (unsigned long long)old->ino,
                     (unsigned long long)old->gen,
                     old->seen ? "after an fsync made it" : "unmade",
                     (unsigned)FS_WRITE_ERRORS_MAX);
            fs_werr_event_locked(fs, line, false);
            memmove(&fs->werr[k], &fs->werr[k + 1u],
                    (size_t)(FS_WRITE_ERRORS_MAX - k - 1u)
                        * sizeof fs->werr[0]);
            fs->werr_count--;
            i = fs->werr_count;
        }
        fs->werr[i] = cur;
        fs->werr_count++;
    }
    snprintf(line, sizeof line,
             "write-error dataset=%llu ino=%llu gen=%llu off=%llu "
             "len=%llu status=%d (%s): run dropped, fsync answers EIO",
             (unsigned long long)ds, (unsigned long long)ino,
             (unsigned long long)gen, (unsigned long long)off,
             (unsigned long long)len, (int)why, stm_strerror(why));
    fs_werr_event_locked(fs, line, false);
    pthread_mutex_unlock(&fs->werr_mu);
}

/* Tell the log, once a generation, that bytes which could not be written stay
 * buffered: until they go out nothing commits, and no op's own answer says so. A
 * wedged fs has said more already. */
static void fs_note_held(stm_fs *fs, uint64_t ds, uint64_t ino, uint64_t off,
                         uint64_t len, stm_status why)
{
    char line[288];
    const uint64_t gen = stm_sync_current_gen(fs->sync);
    if (why == STM_EWEDGED) return;
    pthread_mutex_lock(&fs->werr_mu);
    if (fs->held_told_gen != gen) {
        fs->held_told_gen = gen;
        snprintf(line, sizeof line,
                 "write-held dataset=%llu ino=%llu off=%llu len=%llu "
                 "status=%d (%s): bytes stay buffered, nothing commits until "
                 "they are written",
                 (unsigned long long)ds, (unsigned long long)ino,
                 (unsigned long long)off, (unsigned long long)len, (int)why,
                 stm_strerror(why));
        fs_werr_event_locked(fs, line, false);
    }
    pthread_mutex_unlock(&fs->werr_mu);
}

/* The places a run is offered in one drain, and in one that ends the machine
 * (fs_drain_kind). */
#define FS_DRAIN_PLACES      16u
#define FS_LAST_DRAIN_PLACES 64u

/* What follows a run's drain that failed: another place at once, or none, because no
 * other would help or because a device has refused enough of them. */
typedef enum { FS_DRAIN_GOES_ON, FS_DRAIN_FAILED, FS_DRAIN_REFUSED } fs_drain_next;

/* Whether the `left` entries that a refused write over `span` bytes left in the
 * allocator's tree have room: for pieces that peers fenced in since it took them, which
 * wait for a commit. An insert claims a piece for each block twice over (fs_buffered_ext),
 * where its drain needs that once, but for a span past a recordsize: so it holds the
 * generation's first such write, in however many pieces. */
static bool fs_admit_left(stm_fs *fs, uint64_t left, uint64_t span)
{
    const uint64_t gen = stm_sync_current_gen(fs->sync);
    if (left == 0u) return true;
    const bool held = fs->drain_left_gen != gen && span <= (uint64_t)STM_FS_RECORDSIZE_MAX;
    fs->drain_left_gen = gen;
    if (held || fs_admit_entries(fs, left) == STM_OK) return true;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    fs->left_unadmitted = true;
#endif
    return false;
}

/* Whether the run that failed is worth another place at once: a device refused it where it
 * was, and the next place lies behind that one. What else fails a drain (the index, the
 * room) fails it anywhere. A refused write costs its time alone, for its blocks are free
 * again and the next write there has a serial of its own (extent.h), but where peers fenced
 * them in (fs_admit_left).
 *
 * A place cut out of a gap leaves one free run more, which has to fit first; where it
 * does not, the next is one that needs no cut. */
static fs_drain_next fs_drain_goes_on(stm_fs *fs, bool room)
{
    const stm_status s = stm_sync_drain_pass(fs->sync);
    if (s == STM_ENOENT) return FS_DRAIN_FAILED;
    if (s == STM_ENOSPC) {
        pthread_mutex_lock(&fs->admit_mu);
        const stm_status as = fs_admit_split_locked(fs);
        pthread_mutex_unlock(&fs->admit_mu);
        if (as == STM_OK) stm_sync_drain_cut(fs->sync);
    }
    return room || fs->drain_kind == FS_DRAIN_UNMOUNT ? FS_DRAIN_GOES_ON : FS_DRAIN_REFUSED;
}

/* SWISS-4q-flush drain callback: each buffered range becomes one
 * stm_sync_write_extent via fs_write_extent_aligned_locked. The
 * callback runs under stm_dirty_buffer's internal mutex AND under
 * the caller's outer fs lock context. Post-PARALLEL-3 impl-5 the
 * outer can be either fs->global EX (pre-impl-1 ops; commit / sync
 * paths) OR fs->global SH + per-inode pin (impl-1..5 ports —
 * truncate/fallocate/migrate/promote/write call this UNDER the
 * target inode's pin). The aligned helper takes sync->lock
 * internally; lock order fs->global → per-inode-mutex → dbuf->mu
 * → sync->lock holds. See header doctrine block lines 23-39.
 *
 * `all`: a drain that makes room (fs_drain_room_once) goes on past a run no place takes. */
static stm_status fs_drain_run(stm_fs *fs, bool *refused, bool all,
                               uint64_t ds, uint64_t ino,
                               uint64_t off, uint64_t len, const void *data,
                               const stm_dirty_buffer_drain_view *view,
                               uint64_t *out_end)
{
    stm_status drc;
    bool spent = false;
    uint64_t at = off;          /* what lies before it, an earlier place holds */
    uint64_t from = 0, to = 0;  /* its cover */
    fs_cover_fate fate = { 0 };
    fs_ext_claim need = { .ds = ds, .ino = ino };
#ifdef STRATUM_BUILD_TESTING_HOOKS
    drc = atomic_load_explicit(&fs->fail_drains, memory_order_acquire);
    const uint64_t of = atomic_load_explicit(&fs->fail_drains_ino, memory_order_relaxed);
    if (drc != STM_OK && (of == 0u || of == ino) && !fs_take_count(&fs->fail_drains_skip)) {
        fate.unwritable = (drc == STM_EBADTAG || drc == STM_ECORRUPT);
    } else
#endif
    {
        const unsigned places = all && *refused                ? 1u
                              : fs->drain_kind != FS_DRAIN_ANY ? FS_LAST_DRAIN_PLACES
                                                               : FS_DRAIN_PLACES;
        bool over = false;
        for (unsigned place = 1u; ; place++) {
            /* The write spends what its inserts admitted, and the blocks its
             * ranges hold in the reservation. */
            uint64_t lo = 0, hi = 0;
            size_t landed = 0;
            const uint64_t left = off + len - at;
            fate = (fs_cover_fate){ 0 };
            spent = false;
            drc = fs_cover_span_locked(fs, ds, ino, at, left, &lo, &hi);
            from = drc == STM_OK ? lo : at;
            to = drc == STM_OK ? hi : at + left;
            if (drc != STM_OK) break;
            need = fs_span_ext(ds, ino, lo, hi);
            drc = fs_iou_spend(fs, &need);
            spent = drc == STM_OK;
            if (!spent) {
                /* The unmount's bytes are lost where it ends: it writes unadmitted. */
                if (fs->drain_kind != FS_DRAIN_UNMOUNT) break;
#ifdef STRATUM_BUILD_TESTING_HOOKS
                fs->left_unadmitted = true;
#endif
            }
            stm_sync_drain_begin(fs->sync);
            drc = fs_write_extent_aligned_locked(fs, ds, ino, at,
                                                 (const uint8_t *)data + (at - off),
                                                 (size_t)left, &landed, view,
                                                 out_end, &fate);
            stm_sync_drain_end(fs->sync);
            at += landed;
            const bool room = fs_admit_left(fs, stm_sync_drain_spent(fs->sync), hi - lo);
            if (drc == STM_OK) break;
            const fs_drain_next next = fs_drain_goes_on(fs, room);
            if (next == FS_DRAIN_GOES_ON && place < places) {
                if (spent) fs_iou_unspent(fs, &need, from, &fate);
                continue;
            }
            over = next != FS_DRAIN_FAILED;
            break;
        }
        if (!fate.unwritable && stm_dataset_status_is_damage(drc))
            fate.unwritable = stm_extent_range_is_lost(stm_sync_extent_index(fs->sync),
                                                       ds, ino, from, to, drc);
        /* A device refused the run, or a read that is not its file's alone: no commit
         * follows, whatever the others' runs would do. A drain that makes room has their
         * charges to gain, and asks one place each until a second is refused. */
        if (over || (drc == STM_EIO && !fate.unwritable)) {
            if (!all || *refused) stm_dirty_buffer_view_end_pass(view);
            *refused = true;
        }
    }
    /* A run whose write fails on one of its file's records (one off the
     * block grid, or one it must keep that no replica gives on a second
     * read -- its bytes fail their check, or its sector answers EIO on a
     * device that still reads its labels --,
     * whose content is gone or whose key is missing), or on a node of the
     * file's tree that is damaged in the same sense and may hold one of
     * them (stm_extent_range_is_lost), can never be
     * written: kept buffered, it would fail every later flush, and so
     * every commit of the pool. Drop exactly this run (a cover the write
     * widened is not taken) and report it at the file's fsync. A failure
     * of other metadata, a device write or flush, or the room keeps
     * the run and fails the flush. So does one of a run holding bytes the file's
     * committed state keeps nowhere else (an inline file's first write
     * past the inline cap moved them here): dropping it would lose bytes
     * the file had. */
    if ((drc == STM_EBADTAG || drc == STM_ECORRUPT || drc == STM_EIO) &&
        fate.unwritable &&
        !stm_dirty_buffer_view_holds(view, at)) {
        fs_note_write_error_locked(fs, ds, ino, at, off + len - at, drc);
        *out_end = off + len;
        return STM_OK;
    }
    if (drc != STM_OK) {
        if (spent) fs_iou_unspent(fs, &need, from, &fate);
        fs_note_held(fs, ds, ino, off, len, drc);
    }
    return drc;
}

typedef struct { stm_fs *fs; bool all, refused; } fs_drain_arg;

static stm_status fs_flush_drain_cb(void *user, uint64_t ds, uint64_t ino,
                                    uint64_t off, uint64_t len, const void *data,
                                    const stm_dirty_buffer_drain_view *view,
                                    uint64_t *out_end)
{
    fs_drain_arg *d = user;
    return fs_drain_run(d->fs, &d->refused, d->all, ds, ino, off, len, data, view, out_end);
}

static stm_status fs_drain_once(stm_fs *fs, fs_drain_of of, uint64_t ds, uint64_t ino,
                                bool all)
{
    fs_drain_arg d = { .fs = fs, .all = all };
    stm_dirty_buffer *b = fs->dirty_buffer;
    return of == FS_DRAIN_INO ? stm_dirty_buffer_drain_ino(b, ds, ino, fs_flush_drain_cb, &d)
         : of == FS_DRAIN_DATASET ? stm_dirty_buffer_drain_dataset(b, ds, fs_flush_drain_cb, &d)
                                  : stm_dirty_buffer_drain_all(b, fs_flush_drain_cb, &d);
}

static stm_status fs_drain_room_once(stm_fs *fs)
{
    return fs_drain_once(fs, FS_DRAIN_POOL, 0, 0, true);
}

/* Run `attempt`; out of room, again as long as a commit since it began may have
 * made some, or a round run now does (fs_reclaim_on_enospc_locked, whose locks
 * the caller holds). Where that round's drain failed, *why says with what. */
static stm_status fs_try_reclaiming(stm_fs *fs,
                                    stm_status (*attempt)(stm_fs *, void *),
                                    void *arg, stm_status *why)
{
    for (uint64_t due = FS_DUE_ALL;;) {
        const fs_since since = fs_since_now(fs);
        const stm_status s = attempt(fs, arg);
        if (s != STM_ENOSPC) return s;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->refused_hook) fs->refused_hook(fs->refused_hook_arg);
#endif
        if (!fs_reclaim_on_enospc_locked(fs, since, &due, why)) return s;
    }
}

/* So for a drain, whose bytes wait for that commit: what keeps it from running is what
 * keeps them, and the answer. */
static stm_status fs_drain_reclaiming(stm_fs *fs,
                                      stm_status (*drain)(stm_fs *, void *),
                                      void *arg)
{
    stm_status why = STM_ENOSPC;
    const stm_status s = fs_try_reclaiming(fs, drain, arg, &why);
    return s == STM_ENOSPC ? why : s;
}

static stm_status fs_drain_ino_once(stm_fs *fs, void *arg)
{
    const uint64_t *of = arg;                       /* the dataset, the ino */
    return fs_drain_once(fs, FS_DRAIN_INO, of[0], of[1], false);
}

/* Flush one inode's buffered ranges. Caller holds the outer fs lock
 * (fs->global EX, or fs->global SH + this (ds,ino)'s pin per impl-1..5
 * doctrine).
 *
 * CF-4 C: the drain reserves an extent per buffered range and can hit
 * STM_ENOSPC on a near-full pool holding deferred PENDING (from an
 * unlink/truncate/overwrite whose reclaim CF-4 C no longer eager-commits).
 * On ENOSPC, sweep the PENDING (reclaim-on-ENOSPC) and re-drain --
 * the drain is convergent (already-written ranges are gone from the
 * buffer, so a retry only re-attempts the un-drained tail). This is the
 * single choke that also covers the buffer-full flush (stm_fs_write), the
 * pre-flush of reflink/cfr/migrate/promote/truncate, and (via
 * fs_flush_all_locked) the commit flush. */
static stm_status fs_flush_ino_locked(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    uint64_t of[2] = { ds, ino };
    return fs_drain_reclaiming(fs, fs_drain_ino_once, of);
}

static stm_status fs_drain_all_once(stm_fs *fs, void *arg)
{
    (void)arg;
    return fs_drain_once(fs, FS_DRAIN_POOL, 0, 0, false);
}

/* Flush every inode's buffered ranges, for a caller that commits next. It holds fs->global
 * (EX or SH; SH callers do NOT need to pin every inode — dbuf->mu
 * serializes the drain itself, and the drained extents land at the
 * sync layer's own mutex). CF-4 C reclaim-on-ENOSPC as in
 * fs_flush_ino_locked. */
static stm_status fs_flush_all_locked(stm_fs *fs)
{
    return fs_drain_reclaiming(fs, fs_drain_all_once, NULL);
}

static stm_status fs_drain_for_room(stm_fs *fs, void *arg)
{
    (void)arg;
    return fs_drain_room_once(fs);
}

/* The same for an op out of room, which asks again also where a run stays behind. */
static stm_status fs_flush_room_locked(stm_fs *fs)
{
    return fs_drain_reclaiming(fs, fs_drain_for_room, NULL);
}

static stm_status fs_drain_dataset_once(stm_fs *fs, void *arg)
{
    const uint64_t *ds = arg;
    return fs_drain_once(fs, FS_DRAIN_DATASET, *ds, 0, false);
}

/* Flush one dataset's buffered ranges, as fs_flush_all_locked. */
static stm_status fs_flush_dataset_locked(stm_fs *fs, uint64_t ds)
{
    return fs_drain_reclaiming(fs, fs_drain_dataset_once, &ds);
}

/* The write path's sparse cutover, truncate's: keep only the inline prefix,
 * in one zero-padded block, and flip the inode to EXTENT; the write then
 * takes the EXTENT path. The dense transition writes every byte from 0 to
 * the write's end as one record, which a write ending past a recordsize
 * cannot fit and a write far from the prefix spends as zeros. The block and
 * the flip are one span: a commit between them would keep a block that an
 * INLINE inode does not know, which a later grow reads back; a flip that
 * fails after the block wedges the fs for the same reason. iv changes only
 * once the flip is stored, so on any failure it is still the stored inode. */
static stm_status fs_write_cutover_locked(stm_fs *fs, stm_inode_index *iidx,
                                          uint64_t ds, uint64_t ino,
                                          struct stm_inode_value *iv)
{
    const size_t BLK = 4096u;
    /* The prefix block and the kind flip. */
    stm_status s = iv->si_data_len > 0u
                 ? fs_claim_data(fs, ds, ino, 0u, BLK) : STM_OK;
    if (s == STM_OK) s = fs_claim_ns(fs, ds, 1u, 0u);
    if (s == STM_OK) s = fs_txn_rd_claim(fs);
    if (s != STM_OK) return s;
    if (iv->si_data_len > 0u) {
        uint8_t *prefix = calloc(1, BLK);
        if (!prefix) {
            fs_txn_rd_end(fs);
            return STM_ENOMEM;
        }
        memcpy(prefix, iv->si_data.inline_data, iv->si_data_len);
        s = stm_sync_write_extent(fs->sync, ds, ino, 0u, prefix, BLK);
        stm_ct_free(prefix, BLK);
        if (s != STM_OK) {
            fs_txn_rd_end(fs);
            return s;
        }
        fs_step_gap(fs, ds, ino);
    }
    struct stm_inode_value cv = *iv;
    cv.si_data_kind = STM_DATA_EXTENT;
    cv.si_data_len  = 0;
    memset(&cv.si_data, 0, sizeof cv.si_data);
    s = fs_data_iset_locked(fs, iidx, ds, ino, &cv, iv->si_data_len > 0u);
    fs_txn_rd_end(fs);
    if (s == STM_OK) *iv = cv;
    return s;
}

/* A COLD record over the recordsize sticking out of a range's cover is
 * promoted at the drain (fs_cover_big_record_locked): its bytes go out once
 * as pieces, which the span below charges, and then the cover rewrites the
 * piece at its edge, up to a recordsize more. */
static uint64_t fs_cover_promote_blocks(const stm_fs *fs,
                                        const stm_extent_record *e)
{
    const uint64_t BLK = 4096u, REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    if (e->len <= REC || e->kind != STM_EXTENT_KIND_COLD) return 0;
    return fs->charge_factor * (REC / BLK) + 2u * ((e->len + REC - 1u) / REC);
}

/* The blocks a drain's covering write of [off, off+len) reserves beyond the
 * range's own: it rewrites whole any extent the range only partly overlaps
 * (fs_write_extent_aligned_locked), in pieces whose pullback can each add a
 * block of overhead. 0 when the range's blocks are the whole cover. */
static stm_status fs_cover_extra_blocks(stm_fs *fs, uint64_t ds, uint64_t ino,
                                        uint64_t off, uint64_t len,
                                        uint64_t *out_extra, uint64_t *out_lo,
                                        uint64_t *out_hi)
{
    const uint64_t BLK = 4096u, REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    *out_extra = 0;
    *out_lo = *out_hi = 0;
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (!eidx || len == 0u) return STM_OK;
    uint64_t end = off + len, lo = off, hi = end, big = 0;
    stm_extent_record e;
    stm_status ls = stm_extent_lookup_at(eidx, ds, ino, off, &e);
    if (ls == STM_OK) {
        if (e.off < lo) lo = e.off;
        if (e.off < off) big += fs_cover_promote_blocks(fs, &e);
    } else if (ls != STM_ENOENT) {
        return ls;
    }
    ls = stm_extent_lookup_at(eidx, ds, ino, end - 1u, &e);
    if (ls == STM_OK) {
        if (e.off + e.len > hi) hi = e.off + e.len;
        if (e.off + e.len > end) big += fs_cover_promote_blocks(fs, &e);
    } else if (ls != STM_ENOENT) {
        return ls;
    }
    uint64_t c_lo = lo & ~(BLK - 1u), c_hi = (hi + BLK - 1u) & ~(BLK - 1u);
    uint64_t r_lo = off & ~(BLK - 1u), r_hi = (end + BLK - 1u) & ~(BLK - 1u);
    if (c_lo == r_lo && c_hi == r_hi) return STM_OK;
    uint64_t span = c_hi - c_lo;
    *out_extra = fs->charge_factor * ((span - (r_hi - r_lo)) / BLK)
               + 2u * ((span + REC - 1u) / REC) + big;
    *out_lo = c_lo;
    *out_hi = c_hi;
    return STM_OK;
}

/* One buffered insert's admission: `paid` the op's admitted claim for it
 * (fs_claim_buffered), `noted` what the insert noted for its drains. */
typedef struct {
    stm_fs             *fs;
    const fs_ext_claim *paid;
    fs_ext_claim        noted;
    bool                noted_any;
} fs_buf_admit;

/* The buffer asks this under its lock, so the extents the cover takes in
 * are read after any drain: a peer's drain (a writer of another inode
 * flushing every inode, which needs no pin of this one) can merge them. The
 * pool's bound is its reservation, taken with the insert. The insert's
 * drains are claimed here too, on the records as they now stand: what the
 * op's claim does not hold is admitted now (a refusal refuses the insert),
 * and the whole is noted for the drains in this hold, so none drains the
 * range before its note. The caller holds the op's span, so the op's
 * claim is of this epoch. */
static stm_status fs_buffer_admit(void *user, uint64_t ds, uint64_t ino,
                                  uint64_t off, uint64_t len,
                                  uint64_t *extra_blocks, uint64_t *cover_lo,
                                  uint64_t *cover_hi)
{
    static const stm_sync_store_growth zg;
    fs_buf_admit *ba = user;
    stm_fs *fs = ba->fs;
    stm_status s = fs_cover_extra_blocks(fs, ds, ino, off, len, extra_blocks,
                                         cover_lo, cover_hi);
    uint64_t lo = 0, hi = 0;
    if (s == STM_OK) s = fs_cover_span_locked(fs, ds, ino, off, len, &lo, &hi);
    if (s != STM_OK) return s;
    const fs_ext_claim *p = ba->paid;
    fs_ext_claim now = fs_buffered_ext(ds, ino, lo, hi);
    fs_ext_claim more = { .ds = ds, .ino = ino };
    more.puts   = fs_sat_sub(now.puts, p->puts);
    more.frag   = fs_sat_sub(now.frag, p->frag);
    more.pieces = fs_sat_sub(now.pieces, p->pieces);
    more.dels   = fs_sat_sub(now.dels, p->dels);
    more.drops  = fs_sat_sub(now.drops, p->drops);
    fs_ext_claim note = { .ds = ds, .ino = ino };
    note.puts   = fs_sat_add(p->puts, more.puts);
    note.frag   = fs_sat_add(p->frag, more.frag);
    note.pieces = fs_sat_add(p->pieces, more.pieces);
    note.dels   = fs_sat_add(p->dels, more.dels);
    note.drops  = fs_sat_add(p->drops, more.drops);
    pthread_mutex_lock(&fs->admit_mu);
    if (more.puts || more.frag || more.pieces || more.dels || more.drops)
        s = fs_admit_claims_locked(fs, NULL, 0u, &more, 1u, &zg, true, false);
    if (s == STM_OK && !fs_iou_note_locked(fs, &note)) s = STM_ENOMEM;
    pthread_mutex_unlock(&fs->admit_mu);
    if (s == STM_OK) {
        ba->noted = note;
        ba->noted_any = true;
    }
    return s;
}

/* A buffered insert, admitted on everything its drain will reserve. A
 * range of a locked dataset would need a key no one holds to drain, so
 * every whole-pool flush, and with it every commit, would fail; it is
 * refused here, under the fs->global the evict's drain excludes. */
/* hold_end: the inode's bytes below it are ones the file keeps nowhere
 * else (0: none). paid: the op's admitted claim for the insert
 * (fs_claim_buffered). */
static stm_status fs_buffer_insert_locked(stm_fs *fs, uint64_t ds,
                                          uint64_t ino, uint64_t off,
                                          uint64_t len, const void *data,
                                          uint64_t hold_end,
                                          const fs_ext_claim *paid)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    fs_txn_note_mutation();     /* the reclaim's drain-then-commit needs it */
#endif
    fs_buffer_insert_gap(fs, ds, ino);
    if (stm_sync_dataset_locked(fs->sync, ds)) return STM_ELOCKED;
    if (stm_sync_dataset_damaged(fs->sync, ds)) return STM_ECORRUPT;
    fs_buf_admit ba = { .fs = fs, .paid = paid };
    stm_status s = stm_dirty_buffer_insert_held(fs->dirty_buffer, ds, ino,
                                                off, len, data,
                                                fs_buffer_admit, &ba,
                                                hold_end);
    if (s != STM_OK && ba.noted_any) {
        pthread_mutex_lock(&fs->admit_mu);
        fs_iou_unnote_locked(fs, &ba.noted);
        pthread_mutex_unlock(&fs->admit_mu);
    }
    return s;
}

/* Inline-aware write for S_IFREG inode `iv` at (ds, ino). On entry:
 * caller holds fs->lock; iv has already been loaded. On STM_OK
 * return: inode + extent layer are in sync. */
static stm_status fs_write_regular_locked(stm_fs *fs, stm_inode_index *iidx,
                                                uint64_t ds, uint64_t ino,
                                                struct stm_inode_value *iv,
                                                uint64_t off,
                                                const void *buf, size_t len,
                                                size_t *out_written)
{
    *out_written = 0;
    /* R81 P3-3: zero-length write is a no-op; skip the stamp and the
     * inode_set entirely so spurious mtime/ctime bumps don't fool
     * `make` / build systems that probe via write(fd, buf, 0). The
     * EXTENT path's stm_sync_write_extent already rejects len==0 with
     * STM_EINVAL, so this short-circuit makes INLINE behavior
     * symmetric with EXTENT. Linux ext4/XFS short-circuit similarly. */
    if (len == 0u) return STM_OK;

    /* A file ends at or below STM_FS_FILE_MAX. That keeps end_off and the
     * extent path's block round-ups (a_end, of the write and of any extent
     * its cover takes in, which starts below the end and spans at most a
     * recordsize) far from wrapping, before the lookups and the scratch
     * sizing run on them. */
    if (off > STM_FS_FILE_MAX || (uint64_t)len > STM_FS_FILE_MAX - off)
        return STM_EOVERFLOW;

    uint8_t kind = iv->si_data_kind;
    uint64_t end_off = off + (uint64_t)len;

    /* P8-POSIX-7a-seals: refuse writes per the inode's seal mask BEFORE
     * any state mutation. SEAL_WRITE / SEAL_FUTURE_WRITE block all
     * writes (Linux fcntl(2) F_SEAL_WRITE / F_SEAL_FUTURE_WRITE);
     * SEAL_GROW blocks any write that would extend si_size past its
     * current value. Refusal is STM_EPERM (POSIX errno that Linux
     * returns for the same condition).
     *
     * R82 P3-1: ordering note — the zero-length short-circuit above
     * (line 611) returns STM_OK without checking seals, matching
     * Linux's `write(fd, buf, 0)` semantics on a sealed file (write(2)
     * with count=0 is a no-op even on read-only FDs / sealed files).
     * Past line 611 we know len > 0 and the seal check is meaningful. */
    uint32_t flags = stm_load_le32(iv->si_flags);
    if (flags & (STM_INO_FLAG_SEAL_WRITE | STM_INO_FLAG_SEAL_FUTURE_WRITE)) {
        return STM_EPERM;
    }
    if (flags & STM_INO_FLAG_SEAL_GROW) {
        uint64_t cur_size = stm_load_le64(iv->si_size);
        if (end_off > cur_size) return STM_EPERM;
    }

    /* R77 P1-1 defense-in-depth: bound si_data_len by inline cap on
     * the read of the existing inline prefix (memcpy at the inline
     * fast-path's zero-fill + the transition path's combined-buffer
     * build). Decoder + stm_inode_set both reject oversize already
     * — this is belt-and-suspenders for any layer that bypassed
     * either guard. */
    if (kind == STM_DATA_INLINE && iv->si_data_len > STM_INODE_INLINE_MAX) {
        return STM_ECORRUPT;
    }

    /* A write starting past the inline prefix's block, or ending past a
     * recordsize, cuts the file over sparsely and takes the EXTENT path.
     * So does any write to an inline file of a user-sealed dataset (made
     * before its files began EXTENT-kind, or by an O_TMPFILE create whose
     * stamp did not land): the prefix and the write go under its key.
     * After the cutover the only extent is the prefix block, which an
     * unaligned write starting in it covers anyway. */
    bool sealed_cut = false;
    if (kind == STM_DATA_INLINE) {
        stm_status ss = fs_regular_bytes_sealed(fs, ds, &sealed_cut);
        if (ss != STM_OK) return ss;
    }
    if (kind == STM_DATA_INLINE &&
        (sealed_cut || off >= 4096u ||
         end_off > (uint64_t)STM_FS_RECORDSIZE_MAX)) {
        stm_status cs = fs_write_cutover_locked(fs, iidx, ds, ino, iv);
        if (cs != STM_OK) return cs;
        kind = STM_DATA_EXTENT;
    }

    if (kind == STM_DATA_INLINE) {
        if (end_off <= (uint64_t)STM_INODE_INLINE_MAX) {
            /* Inline fast path. Zero-fill any gap from current
             * data_len up to off, then memcpy new bytes. */
            uint8_t cur_len = iv->si_data_len;
            if (off > cur_len) {
                memset(iv->si_data.inline_data + cur_len, 0,
                       (size_t)(off - cur_len));
            }
            if (len > 0u) {
                memcpy(iv->si_data.inline_data + off, buf, len);
            }
            uint8_t new_len = (uint8_t)((end_off > cur_len) ? end_off : cur_len);
            iv->si_data_len = new_len;
            fs_inode_bump_size(iv, end_off);
            /* P8-POSIX-7a: stamp mtime + ctime on the modified inode.
             * Every successful fs_write is a content change → both
             * mtime + ctime advance per POSIX. */
            fs_stamp_mtime_ctime_now(iv);
            stm_status isr = fs_inode_set_claimed(fs, iidx, ds, ino, iv);
            if (isr == STM_OK) *out_written = len;
            return isr;
        }

        /* Transition: build a single block-aligned combined buffer
         * (existing inline prefix + user's bytes overlaid + zero pad)
         * and write it as one stm_sync_write_extent call at offset 0.
         * This is necessary because the extent layer requires both
         * `off` and `len` to be 4 KiB aligned (sync.h §1042-1046),
         * which sub-block user writes typically aren't.
         *
         * aligned_size fits one sync_write_extent call (at most
         * STM_FS_RECORDSIZE_MAX): a write ending past it took the
         * sparse cutover above. */
        uint64_t cur_size = stm_load_le64(iv->si_size);
        uint64_t new_size = (end_off > cur_size) ? end_off : cur_size;

        const uint64_t BLK = 4096u;
        uint64_t aligned_size = (new_size + BLK - 1u) & ~(BLK - 1u);
        if (aligned_size == 0u) aligned_size = BLK;  /* always at least one block */

        uint8_t *combined = calloc(1, (size_t)aligned_size);
        if (!combined) return STM_ENOMEM;

        if (iv->si_data_len > 0u) {
            memcpy(combined, iv->si_data.inline_data, iv->si_data_len);
        }
        if (len > 0u) {
            memcpy(combined + off, buf, len);
        }

        /* CHASE C-2 F2 (task #46): the transition INSERTS the combined
         * buffer into the dirty buffer instead of synchronously writing
         * the extent -- the measured W-C band: 587 transitions/boot each
         * paying one ~508 us virtio-blk round-trip mid-RPC for bytes
         * that are not durable until commit anyway (commit drains the
         * buffer FIRST -- stm_fs_commit's flush-then-sync order -- so
         * every COMMITTED state still has its extents; crash pre-commit
         * loses buffer + in-memory inode together, the documented
         * posture). Reads of a transitioned-undrained file are already
         * correct: the EXTENT read arm zero-fills holes (never ENOENT)
         * then overlays the buffer (writeback.tla::ReadHidesFlushOrder).
         * The insert keeps the block-aligned geometry so the eventual
         * drain emits ONE aligned extent byte-identical to the old sync
         * write (no RMW). Same #40 bounded admission as the buffered
         * arm; on ENOSPC (RAM cap / pool footprint) fall back to the
         * pre-F2 sync extent write -- fail-safe, no new failure mode.
         * An INLINE-kind inode structurally has no prior buffered
         * ranges (the buffered arm requires kind==EXTENT), so the
         * insert cannot shadow stale data. */
        /* C-2-F2-audit F5: honor the direct-write threshold here exactly as
         * the steady-state EXTENT arm does -- a multi-MiB first write goes
         * straight to the extent layer (buffering it whole would eat the
         * per-inode cap + widen the undrained window for no measured need;
         * the 587 measured transitions are all small). */
        /* R2-F1: the {insert or extent write; iset} two-step below must be
         * atomic vs the reclaim commit family -- RDLOCK txn across it
         * (reclaim WRLOCKs its drain->commit sequence). A commit between
         * the fallback's extent and the kind flip would leave an extent
         * under an INLINE inode, which a later truncate to 0 and back up
         * reads as the file's content. */
        stm_status fs1 = STM_ENOSPC;
        bool buffered = false;
        /* The block-aligned write (buffered or not) and the kind flip. */
        bool try_buffer =
            aligned_size < (uint64_t)STM_FLUSH_DIRECT_THRESHOLD_BYTES;
        fs_ext_claim tc;
        stm_status cs = try_buffer
            ? fs_claim_buffered(fs, ds, ino, 0u, aligned_size, &tc)
            : fs_claim_data(fs, ds, ino, 0u, aligned_size);
        if (cs == STM_OK) cs = fs_claim_ns(fs, ds, 1u, 0u);
        if (cs == STM_OK) cs = fs_txn_rd_claim(fs);
        if (cs != STM_OK) {
            stm_ct_free(combined, (size_t)aligned_size);
            return cs;
        }
        if (try_buffer) {
            /* The inline bytes are only in the buffer once the flip below
             * empties the inode: no drain may drop them. The insert marks
             * them under the buffer's lock, as a peer's cross-inode flush
             * takes no pin of this inode. */
            fs1 = fs_buffer_insert_locked(fs, ds, ino, /*off=*/0u,
                                        (uint64_t)aligned_size, combined,
                                        (uint64_t)iv->si_data_len, &tc);
            buffered = fs1 == STM_OK;
        }
        if (fs1 != STM_OK) {
            /* Fallback: the pre-F2 synchronous extent write. */
            fs1 = stm_sync_write_extent(fs->sync, ds, ino,
                                            /*off=*/0u,
                                            combined,
                                            (size_t)aligned_size);
        }
        stm_ct_free(combined, (size_t)aligned_size);
        if (fs1 != STM_OK) {
            fs_txn_rd_end(fs);
            return fs1;
        }
        fs_step_gap(fs, ds, ino);

        /* Flip kind = EXTENT. The si_size stays at the LOGICAL value
         * (new_size, not the block-padded aligned_size) so reads past
         * the logical EOF return 0 bytes, matching POSIX semantics.
         *
         * R76 P3-1: `stm_inode_set`'s checks pass here (the value was
         * loaded under the pin; only the allocator and the free path
         * change gen, FREED or nlink), but its engine can still fail
         * (memory, I/O, corruption). The flip is
         * built in a copy that reaches *iv only once stored: after a
         * failure that does not wedge, the stored inode is still
         * INLINE, and fs_write's reclaim retry reuses iv. */
        struct stm_inode_value tv = *iv;
        tv.si_data_kind = STM_DATA_EXTENT;
        tv.si_data_len = 0;
        memset(&tv.si_data, 0, sizeof tv.si_data);
        tv.si_size = stm_store_le64(new_size);
        /* P8-POSIX-7a: stamp mtime + ctime on the transitioned inode.
         * The transition is both a content change (data moved into
         * extent) AND a kind transition (INLINE → EXTENT) — POSIX
         * stamps mtime + ctime on either alone. */
        fs_stamp_mtime_ctime_now(&tv);
        {
            stm_status trs = fs_data_iset_locked(fs, iidx, ds, ino, &tv,
                                                 !buffered);
            /* C-2-F2-audit F6: if the set fails the inode stays INLINE
             * while the buffer holds [0, aligned) -- and unlink's cleanup
             * drops ranges only for EXTENT inos, so a reused ino would
             * inherit the dead file's bytes through the overlay: a
             * cross-file leak. Drop the ghost ranges here. An extent at 0
             * is no more the INLINE inode's: a truncate to 0 and a cutover
             * with no prefix would read it back. The fallback writes one,
             * so the set above wedged the fs; a peer's drain of the
             * buffered range can write one too (a writer of another inode
             * flushing every inode takes no pin of this one). The drop
             * waits out a drain in flight, so an extent the index holds
             * after it is one, and the fs wedges on it; with none the
             * file is as it was. */
            if (trs != STM_OK) {
                stm_dirty_buffer_drop_ino(fs->dirty_buffer, ds, ino);
                if (buffered) {
                    size_t n = 0;
                    stm_status ns = stm_extent_count_for_ino(
                        stm_sync_extent_index(fs->sync), ds, ino, &n);
                    if (ns != STM_OK || n > 0u) fs_mark_wedged_locked(fs);
                }
            } else {
                *iv = tv;
                *out_written = len;
            }
            fs_txn_rd_end(fs);
            return trs;
        }
    }

    if (kind == STM_DATA_EXTENT) {
        /* SWISS-4q-flush activation: small writes (< STM_FLUSH_DIRECT_
         * THRESHOLD_BYTES) land in the dirty buffer. Large writes go
         * straight to the extent layer. Per writeback.tla, the buffer
         * absorbs many-small-writes (tarball unpack, code build, etc.)
         * and emits them as fewer/larger extents at flush time.
         *
         * Direct writes pre-flush the inode's buffered ranges so a
         * stale buffered range doesn't shadow newer direct data
         * post-overlay. */
        bool wb_txn_held = false;   /* R2-F1: txn RD held into the iset */
        stm_status part = STM_OK;   /* a direct write that landed a prefix */
        size_t wrote = len;
        bool direct = len >= STM_FLUSH_DIRECT_THRESHOLD_BYTES;
        if (!direct) {
            /* #40 pool-aware admission (atomic, block-granular): the insert
             * takes the buffered block FOOTPRINT in the pool's dirty
             * reservation, which holds it out of every other allocation
             * until the drain spends it -- so an accepted buffered write is
             * committable (no false write-success the commit then can't
             * flush) unless the free blocks hold no run long enough. The
             * footprint counts the drain's whole covering write, not just
             * the range (fs_buffer_insert_locked). The cover and the take
             * run under buf->mu WITH the insert (fs_buffer_admit), so
             * neither a concurrent SH writer nor a peer's drain of every
             * inode leaves them stale. On STM_ENOSPC (RAM cap OR the
             * reservation refused) run the writeback.tla::BufferBoundedSize
             * dance -- flush this inode, retry; still full -> flush every
             * inode, retry -- then a true ENOSPC only if the write alone
             * won't fit the drained pool. No sync (test seam) -> unbounded
             * by footprint, RAM caps still apply. */
            /* R2-F1: RDLOCK txn across each {insert; ...; iset} span
             * (the successful insert HOLDS through the epilogue iset below;
             * a failed attempt RELEASES across the flush dance, whose
             * reclaim takes the WRLOCK -- holding through it would
             * self-deadlock). */
            /* The insert's drain (its IOU) and the size update; each span
             * below asks again only if a commit ran since. */
            fs_ext_claim bc;
            stm_status ic = fs_claim_buffered(fs, ds, ino, off,
                                              (uint64_t)len, &bc);
            if (ic == STM_OK) ic = fs_claim_ns(fs, ds, 1u, 0u);
            if (ic == STM_OK) ic = fs_txn_rd_claim(fs);
            if (ic != STM_OK) return ic;
            wb_txn_held = true;
            ic = fs_buffer_insert_locked(fs, ds, ino, off,
                                        (uint64_t)len, buf, 0u, &bc);
            if (ic == STM_ENOSPC) {
                fs_txn_rd_end(fs);
                wb_txn_held = false;
                stm_status fr = fs_flush_ino_locked(fs, ds, ino);
                if (fr == STM_OK) fr = fs_txn_rd_claim(fs);
                if (fr == STM_OK) {
                    wb_txn_held = true;
                    ic = fs_buffer_insert_locked(fs, ds, ino, off,
                                        (uint64_t)len, buf, 0u, &bc);
                }
                if (ic == STM_ENOSPC) {
                    if (wb_txn_held) {
                        fs_txn_rd_end(fs);
                        wb_txn_held = false;
                    }
                    /* Also after one that failed: what went out gave room back. */
                    (void)fs_flush_room_locked(fs);
                    fr = fs_txn_rd_claim(fs);
                    if (fr == STM_OK) {
                        wb_txn_held = true;
                        ic = fs_buffer_insert_locked(fs, ds, ino, off,
                                        (uint64_t)len, buf, 0u, &bc);
                    }
                }
            }
            if (ic != STM_OK) {
                if (wb_txn_held) {
                    fs_txn_rd_end(fs);
                    wb_txn_held = false;
                }
                if (ic != STM_ENOSPC) return ic;
                /* The buffer charges a write the most its drain could
                 * spend; a pool too full for that may still hold what the
                 * write takes, so write it direct (ext4's fallback from
                 * delayed allocation near full). */
                direct = true;
            }
        }
        if (direct) {
            /* Direct path: pre-flush this inode's buffered ranges so
             * the overlay at read-after-direct-write doesn't shadow
             * the just-written direct extent. */
            stm_status fr = fs_flush_ino_locked(fs, ds, ino);
            if (fr != STM_OK) return fr;
            /* R2-F1 as above: a commit between the extent and the size
             * update below would leave bytes past the old EOF, which a
             * later grow reads as the file's content. So a recordsize at
             * most at a time, ending at a record's edge
             * (fs_direct_seg_end), each with its size update in one
             * admitted span: an epoch holds only what its commit can
             * write, so a write of any length may span several. */
            uint64_t cur = off;
            wrote = 0;
            for (;;) {
                stm_status es = STM_OK;
                uint64_t seg_end = fs_direct_seg_end(fs, ds, ino, cur,
                                                     end_off, &es);
                if (es != STM_OK) {
                    part = es;
                    break;
                }
                stm_status cs = fs_claim_data(fs, ds, ino, cur,
                                              seg_end - cur);
                if (cs == STM_OK) cs = fs_claim_ns(fs, ds, 1u, 0u);
                if (cs == STM_OK) cs = fs_txn_rd_claim(fs);
                if (cs != STM_OK) {
                    part = cs;
                    break;
                }
                wb_txn_held = true;
                size_t landed = 0;
                stm_status ws = fs_write_direct_locked(
                    fs, ds, ino, cur, (const uint8_t *)buf + (cur - off),
                    (size_t)(seg_end - cur), &landed);
                if (ws != STM_OK && landed == 0u) {
                    fs_txn_rd_end(fs);
                    wb_txn_held = false;
                    part = ws;
                    break;
                }
                fs_step_gap(fs, ds, ino);
                cur += (uint64_t)landed;
                wrote = (size_t)(cur - off);
                if (ws != STM_OK || cur == end_off) {
                    part = ws;
                    break;
                }
                if (cur > stm_load_le64(iv->si_size))
                    iv->si_size = stm_store_le64(cur);
                fs_stamp_mtime_ctime_now(iv);
                stm_status isr = fs_data_iset_locked(fs, iidx, ds, ino, iv,
                                                     true);
                fs_txn_rd_end(fs);
                wb_txn_held = false;
                if (isr != STM_OK) return isr;
            }
            /* The size and the count cover what landed. A split write
             * that failed part way keeps the pieces it wrote, as write(2)
             * keeps the bytes it counts, so none is left past EOF for a
             * later grow to read back, and the caller learns the count.
             * Segments already done stored their sizes. */
            if (wrote == 0u) return part;
            if (!wb_txn_held) {
                *out_written = wrote;
                return part;
            }
            end_off = off + (uint64_t)wrote;
        }
        /* Size + timestamp update — common to both buffered and direct
         * paths. The buffered write's bytes aren't on-disk yet, but
         * the inode metadata records the LOGICAL post-write state and
         * the buffer overlay surfaces those bytes on subsequent reads.
         * Crash before sync_commit loses both the buffer AND the
         * in-memory inode update; on remount, neither has happened. */
        uint64_t cur_size = stm_load_le64(iv->si_size);
        if (end_off > cur_size) {
            iv->si_size = stm_store_le64(end_off);
        }
        /* P8-POSIX-7a: stamp mtime + ctime on every successful extent
         * write — same posture for buffered + direct. */
        fs_stamp_mtime_ctime_now(iv);
        {
            stm_status isr = fs_data_iset_locked(fs, iidx, ds, ino, iv,
                                                 true);
            if (wb_txn_held)
                fs_txn_rd_end(fs);   /* R2-F1 */
            if (isr != STM_OK) return isr;
            *out_written = wrote;
            return part;
        }
    }

    /* SYMLINK / DEVICE / unknown: regular-file write rejected. The
     * caller (FUSE / 9P binding) maps this to an appropriate POSIX
     * errno at the syscall boundary. */
    return STM_ENOTSUPPORTED;
}

typedef struct {
    stm_fs  *fs;
    uint64_t ds, ino, off;
    uint8_t *buf;
    size_t   len;
} fs_fill;

static stm_status fs_fill_span(void *arg)
{
    const fs_fill *f = arg;
    return fs_read_span_filled_locked(f->fs, f->ds, f->ino, f->off, f->buf, f->len);
}

/* How often a buffered read reads the extents beside the drains before it reads
 * them with the drains held off. */
#define FS_READ_TURNS 4u

/* Inline-aware read for S_IFREG inode `iv`. */
static stm_status fs_read_regular_locked(stm_fs *fs,
                                              uint64_t ds, uint64_t ino,
                                              const struct stm_inode_value *iv,
                                              uint64_t off,
                                              void *buf, size_t len,
                                              size_t *out_read)
{
    uint8_t kind = iv->si_data_kind;
    uint64_t cur_size = stm_load_le64(iv->si_size);

    /* R77 P1-1 defense-in-depth: bound si_data_len by inline cap on
     * INLINE reads. */
    if (kind == STM_DATA_INLINE && iv->si_data_len > STM_INODE_INLINE_MAX) {
        return STM_ECORRUPT;
    }

    if (kind == STM_DATA_INLINE) {
        if (off >= cur_size) {
            if (out_read) *out_read = 0;
            return STM_OK;
        }
        size_t avail = (size_t)(cur_size - off);
        size_t copy_n = (len < avail) ? len : avail;
        if (copy_n > 0u) memcpy(buf, iv->si_data.inline_data + off, copy_n);
        if (out_read) *out_read = copy_n;
        return STM_OK;
    }
    if (kind == STM_DATA_EXTENT) {
        /* R76 P2-1: clamp the EXTENT-mode read by si_size. The
         * combined-buffer transition path block-pads writes up to
         * the next 4 KiB boundary, so the extent layer holds zero-
         * padded bytes past the logical EOF; without this clamp,
         * `stm_sync_read_extent` would surface those padding bytes
         * as if they were file content, diverging from the INLINE
         * path's POSIX-EOF semantics (and from `read(2)`'s
         * "returns up to EOF" contract). */
        if (off >= cur_size) {
            if (out_read) *out_read = 0;
            return STM_OK;
        }
        /* SWISS-4q-flush: probe the dirty buffer. If this inode has
         * buffered ranges, we take the buffered read path; otherwise
         * the committed extents, a piece at a time. */
        stm_dirty_buffer_mark mark =
            stm_dirty_buffer_inode_mark(fs->dirty_buffer, ds, ino);
        if (mark.bytes == 0) {
            uint64_t avail = cur_size - off;
            size_t want = ((uint64_t)len < avail) ? len : (size_t)avail;
            return fs_read_extents_locked(fs, NULL, ds, ino, off,
                                          (uint8_t *)buf, want, out_read);
        }
        /* Buffered path: zero-fill the effective range so holes +
         * buffer-only ranges read as zeros (POSIX hole semantics),
         * then read the extent layer (fills what it has, leaves the
         * rest zero), then overlay the buffer's newer bytes on top
         * (writeback.tla::ReadHidesFlushOrder). Always returns
         * effective_len so the caller's loop sees the full POSIX
         * range — a buffer-only range past the extent edge is
         * surfaced via overlay. */
        uint64_t logical_avail = cur_size - off;
        size_t effective_len = ((uint64_t)len < logical_avail)
                                  ? len : (size_t)logical_avail;
        /* F2: fill the WHOLE effective range across every committed extent
         * (fs_read_span_filled_locked zeros holes + pre-zeroes via calloc),
         * THEN overlay the buffer's newer bytes. Returning effective_len is
         * correct only because the fill is now multi-extent; the prior
         * single-extent read left a 2nd+ committed extent zero.
         *
         * C-2-F2-audit F2: a CROSS-inode fs_flush_all_locked holds no
         * per-inode pin, so it can drain THIS inode beside the fill: the
         * fill may miss what landed after it looked, and the overlay no
         * longer has what was popped. So both are done again while the mark
         * changed across them. A drain that failed counts too: the pieces it
         * laid down before may have moved records this fill was reading.
         * Our shared pin excludes same-ino inserts, so each turn more needs
         * another drain's write; with nothing buffered none can come, and
         * one last fill reads it all from the extents. Drains that fail take
         * nothing out and can come without end (each op refused for want of
         * room tries them all), so the turns are bounded: the last one holds
         * the drains off. */
        fs_fill fill = { fs, ds, ino, off, (uint8_t *)buf, effective_len };
        for (unsigned turn = 0; mark.bytes != 0; turn++) {
            if (turn == FS_READ_TURNS) {
                stm_status ls = stm_dirty_buffer_fill_and_overlay(
                    fs->dirty_buffer, ds, ino, off, effective_len, buf,
                    fs_fill_span, &fill);
                if (ls != STM_OK) return ls;
                break;
            }
            stm_status rs = fs_fill_span(&fill);
            /* fs_read_span_filled_locked never returns STM_ENOENT; any non-OK is a
             * real error -> propagate (the overlay only runs on a fully-filled buf). */
            if (rs != STM_OK) return rs;
#ifdef STRATUM_BUILD_TESTING_HOOKS
            if (fs->filled_hook) fs->filled_hook(fs->filled_hook_arg);
#endif
            const stm_dirty_buffer_mark after =
                stm_dirty_buffer_overlay(fs->dirty_buffer, ds, ino, off,
                                         effective_len, buf);
            if (after.bytes == mark.bytes && after.writes == mark.writes) break;
            mark = after;
        }
        if (mark.bytes == 0) {
            stm_status rs = fs_fill_span(&fill);
            if (rs != STM_OK) return rs;
        }
        if (out_read) *out_read = effective_len;
        return STM_OK;
    }
    return STM_ENOTSUPPORTED;
}

/* The *_if_gen entry points act only on the incarnation of an inode
 * the caller holds (a 9P fid's cached si_gen): each compares the
 * target's si_gen with *gen where the op holds the target against a
 * free, and answers STM_ESTALE on a mismatch or when it is gone. Every
 * free of a published inode holds its exclusive pin (a create's
 * rollback frees an inode it never published, whose gen no caller can
 * hold), and a rollback holds fs->global EX, so under the target's pin
 * (either mode) or under EX the incarnation checked is the one acted
 * on. A NULL gen checks nothing. */
static inline bool fs_gen_matches(const struct stm_inode_value *iv,
                                  const uint64_t *gen)
{
    return !gen || stm_load_le64(iv->si_gen) == *gen;
}

/* A gone target is a stale identity, not a missing file. */
static inline stm_status fs_gen_status(stm_status s, const uint64_t *gen)
{
    return (gen && s == STM_ENOENT) ? STM_ESTALE : s;
}

/* The live incarnation of (dataset_id, ino); call it under the
 * inode's pin or fs->global EX. */
static stm_status fs_live_gen_locked(stm_fs *fs, uint64_t dataset_id,
                                     uint64_t ino, const uint64_t *gen,
                                     uint64_t *out_gen)
{
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;
    struct stm_inode_value iv;
    stm_status s = stm_inode_lookup(iidx, dataset_id, ino, &iv);
    if (s != STM_OK) return fs_gen_status(s, gen);
    if (!fs_gen_matches(&iv, gen)) return STM_ESTALE;
    if (out_gen) *out_gen = stm_load_le64(iv.si_gen);
    return STM_OK;
}

static stm_status fs_gen_check_locked(stm_fs *fs, uint64_t dataset_id,
                                      uint64_t ino, const uint64_t *gen)
{
    return gen ? fs_live_gen_locked(fs, dataset_id, ino, gen, NULL) : STM_OK;
}

/* stm_inode_pin (or _shared), then the identity check under the pin; a
 * failed check leaves the inode unpinned. */
static stm_status fs_pin_mode_if_gen(stm_fs *fs, stm_inode_index *iidx,
                                     uint64_t dataset_id, uint64_t ino,
                                     const uint64_t *gen, bool shared,
                                     stm_inode_handle **out)
{
    stm_status s = shared ? stm_inode_pin_shared(iidx, dataset_id, ino, out)
                          : stm_inode_pin(iidx, dataset_id, ino, out);
    if (s != STM_OK) return fs_gen_status(s, gen);
    s = fs_gen_check_locked(fs, dataset_id, ino, gen);
    if (s != STM_OK) {
        stm_inode_unpin(iidx, *out);
        *out = NULL;
    }
    return s;
}

static stm_status fs_pin_if_gen(stm_fs *fs, stm_inode_index *iidx,
                                uint64_t dataset_id, uint64_t ino,
                                const uint64_t *gen, stm_inode_handle **out)
{
    return fs_pin_mode_if_gen(fs, iidx, dataset_id, ino, gen, false, out);
}

/* The read twins' route. A gen-checked read takes no lockless leg: those
 * read the target and then its records separately, under nothing a free
 * or a rollback waits for. It reads under fs->global SH and the target's
 * shared pin, which every free's exclusive pin excludes. A frozen view
 * (a synth ino) needs no check: its snapshot id is never reissued and
 * its content never changes. */
static stm_status fs_pin_shared_if_gen(stm_fs *fs, stm_inode_index *iidx,
                                       uint64_t dataset_id, uint64_t ino,
                                       const uint64_t *gen,
                                       stm_inode_handle **out)
{
    return fs_pin_mode_if_gen(fs, iidx, dataset_id, ino, gen, true, out);
}

/* Ends an SH section on a refusal met before the op's inodes were
 * pinned. When the caller's incarnation of either (a NULL gen names
 * none) is gone by now, the answer is STM_ESTALE: under SH a live
 * incarnation has been live since before the section began (gens are
 * never reissued and a rollback waits for SH), so a refusal it outlived
 * was its own. */
static stm_status fs_refuse_unlock(stm_fs *fs, uint64_t dataset_id,
                                   uint64_t a, const uint64_t *a_gen,
                                   uint64_t b, const uint64_t *b_gen,
                                   stm_status s)
{
    if (s != STM_OK) {
        stm_status g = fs_gen_check_locked(fs, dataset_id, a, a_gen);
        if (g == STM_OK) g = fs_gen_check_locked(fs, dataset_id, b, b_gen);
        if (g != STM_OK) s = g;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_txn_depth_here != 0u)       /* a span would outlive the op */
        atomic_fetch_add_explicit(&fs_txn_order_violations, 1u,
                                  memory_order_relaxed);
#endif
    stm_rwlock_unlock(&fs->global);
    return s;
}

typedef struct {
    stm_inode_index        *iidx;
    uint64_t                ds, ino;
    struct stm_inode_value *iv;
    uint64_t                off;
    const uint8_t          *buf;
    size_t                  len, done;
} fs_write_try;

/* The write, or the rest of it: a try with no room left may have written
 * some (CF-4 C). It reuses iv, for every path in fs_write_regular_locked that
 * answers ENOSPC leaves iv equal to the stored inode: the EXTENT path
 * reserves before the si_size update, a direct write that landed a prefix
 * stores the size over it first, the inline-to-EXTENT transition and the
 * sparse cutover change iv only once their flip is stored, and the inline
 * fast path, which does change iv, never reserves. */
static stm_status fs_write_on(stm_fs *fs, void *arg)
{
    fs_write_try *w = arg;
    size_t more = 0;
    fs_claim_restart(fs);
    stm_status s = fs_write_regular_locked(fs, w->iidx, w->ds, w->ino, w->iv,
                                           w->off, w->buf, w->len, &more);
    if (more != 0u) {                   /* the next try goes on from here */
        w->off  += more;
        w->buf  += more;
        w->len  -= more;
        w->done += more;
    }
    return s;
}

static stm_status fs_write_once(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                                const uint64_t *gen, bool append,
                                uint64_t off, const void *buf, size_t len,
                                size_t *out_written)
{
    *out_written = 0;
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->write_admitted_hook)
        fs->write_admitted_hook(dataset_id, ino, fs->write_admitted_hook_arg);
#endif

    /* 9.7-impl-5: write to a snap-view inode is structurally forbidden. */
    if (fs_ino_is_synth(ino)) return STM_EROFS;

    /* P9.5-PARALLEL-3 impl-5: SH (rdlock) + per-inode pin happy path
     * for regular files in the inode index. Falls back to EX (wrlock —
     * pre-impl-5 posture) on STM_ENOENT from pin OR on non-regular
     * inodes so legacy direct-extent callers (older tests + dataset
     * metadata test seam) and non-S_IFREG inode kinds keep going
     * through the unbuffered stm_sync_write_extent path verbatim. */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->write_guard_hook)
        fs->write_guard_hook(ino, fs->write_guard_hook_arg);
#endif
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (iidx) {
        stm_inode_handle *h = NULL;
        stm_status pp = fs_pin_if_gen(fs, iidx, dataset_id, ino, gen, &h);
        if (pp == STM_OK) {
            struct stm_inode_value iv = {0};
            stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
            if (ls == STM_OK) {
                uint32_t mode = stm_load_le32(iv.si_mode);
                if ((mode & (uint32_t)S_IFMT) == (uint32_t)S_IFREG) {
                    if (append) {
                        /* Read under the exclusive pin, so no other writer
                         * can move the end between this and the write. */
                        off = stm_load_le64(iv.si_size);
                        if (off < STM_FS_FILE_MAX && (uint64_t)len > STM_FS_FILE_MAX - off)
                            len = (size_t)(STM_FS_FILE_MAX - off);
                    }
                    fs_write_try w = { .iidx = iidx, .ds = dataset_id,
                                       .ino = ino, .iv = &iv, .off = off,
                                       .buf = buf, .len = len };
                    stm_status rs = fs_try_reclaiming(fs, fs_write_on, &w, NULL);
                    *out_written = w.done;
                    stm_inode_unpin(iidx, h);
                    stm_rwlock_unlock(&fs->global);
                    return rs;
                }
                /* Not a regular file — drop SH and fall through to EX. */
            }
            stm_inode_unpin(iidx, h);
        } else if (pp != STM_ENOENT) {
            stm_rwlock_unlock(&fs->global);
            return pp;
        }
        /* STM_ENOENT or non-S_IFREG — fall through to legacy EX path. */
    }
    /* The legacy path serves in-process callers; an identity-checked
     * write names a live regular file, checked under its pin above. */
    if (gen) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    /* Legacy direct-extent / non-regular fallback: release SH and
     * reacquire EX so concurrent unported writers still serialize.
     * Same shape as impl-4 reflink/cfr. */
    stm_rwlock_unlock(&fs->global);
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    if (off > STM_FS_FILE_MAX || (uint64_t)len > STM_FS_FILE_MAX - off) {
        stm_rwlock_unlock(&fs->global);
        return STM_EOVERFLOW;
    }
    stm_status s = fs_claim_data(fs, dataset_id, ino, off, len);
    for (uint64_t due = FS_DUE_ALL; s == STM_OK; ) {         /* CF-4 C */
        const fs_since since = fs_since_now(fs);
        s = fs_admit(fs);
        if (s == STM_OK)
            s = stm_sync_write_extent(fs->sync, dataset_id, ino, off, buf, len);
        if (s != STM_ENOSPC || !fs_reclaim_on_enospc_locked(fs, since, &due, NULL))
            break;
        s = STM_OK;
    }
    if (s == STM_OK) *out_written = len;
    stm_rwlock_unlock(&fs->global);
    return s;
}

static stm_status fs_read(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                          const uint64_t *gen,
                          uint64_t off, void *buf, size_t len,
                          size_t *out_read)
{
    /* R76 P3-3: zero-init out_read BEFORE arg validation per the
     * R57 P3-5 / R58 P3-1 uniform out-param contract. */
    if (out_read) *out_read = 0;
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);

    /* 9.8-LF-3 port (split-branch):
     *   - synth-ino reads stay on fs->global SH (throwaway-engine
     *     surface; impl-5/5b infrastructure).
     *   - Live-tree INLINE read goes wait-free via EBR + concurrent
     *     inode lookup — pure inode-value read, no extent/sync I/O.
     *   - Live-tree EXTENT read: fs->global SH + the SHARED per-inode
     *     pin (RC-2, discharging the pre-RC forward note). The sync
     *     layer's s->lock no longer serializes reads, so the pin is
     *     what excludes a same-inode truncate/write/punch (all SH +
     *     EXCLUSIVE pin) mid-read — the whole multi-extent span +
     *     dirty-buffer overlay observes either the pre-image or the
     *     post-image of any same-inode mutation, never a mix (RC-I2,
     *     docs/rc-design.md). Same-inode readers share the pin and
     *     proceed in parallel; pre-PARALLEL-3 EX mutators + commit
     *     are excluded by fs->global SH as before. */
    if (fs_ino_is_synth(ino)) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);

        if (fs_ino_is_snaps_parent(ino)) {
            stm_rwlock_unlock(&fs->global);
            return STM_EISDIR;
        }
        uint64_t snap_id    = fs_synth_snap_id(ino);
        uint64_t frozen_ino = fs_synth_frozen_ino(ino);
        if (snap_id == 0u || frozen_ino == 0u) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        stm_snapshot_entry e;
        stm_status ss = fs_synth_snap_lookup(fs, dataset_id, snap_id, &e);
        if (ss != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return ss;
        }
        stm_inode_index *snap_iidx = stm_sync_inode_index(fs->sync);
        if (!snap_iidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        struct stm_inode_value iv = {0};
        stm_status is = stm_inode_lookup_at_root(snap_iidx, dataset_id,
                                                    e.tree_root_paddr,
                                                    e.root_gen, e.root_csum,
                                                    frozen_ino, &iv);
        if (is != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return is;
        }
        uint32_t smode = stm_load_le32(iv.si_mode);
        if ((smode & (uint32_t)S_IFMT) == (uint32_t)S_IFDIR) {
            stm_rwlock_unlock(&fs->global);
            return STM_EISDIR;
        }
        if ((smode & (uint32_t)S_IFMT) != (uint32_t)S_IFREG) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        uint64_t cur_size = stm_load_le64(iv.si_size);
        if (off >= cur_size) {
            stm_rwlock_unlock(&fs->global);
            return STM_OK;
        }
        if (iv.si_data_kind == STM_DATA_INLINE) {
            if (iv.si_data_len > STM_INODE_INLINE_MAX) {
                stm_rwlock_unlock(&fs->global);
                return STM_ECORRUPT;
            }
            size_t avail = (size_t)(cur_size - off);
            size_t copy_n = (len < avail) ? len : avail;
            if (copy_n > 0u && buf) {
                memcpy(buf, iv.si_data.inline_data + off, copy_n);
            }
            if (out_read) *out_read = copy_n;
            stm_rwlock_unlock(&fs->global);
            return STM_OK;
        }
        if (iv.si_data_kind == STM_DATA_EXTENT) {
            /* The live read's piece loop, over the frozen tree. */
            uint64_t avail = cur_size - off;
            size_t want = ((uint64_t)len < avail) ? len : (size_t)avail;
            stm_status rs = fs_read_extents_locked(fs, &e, dataset_id,
                                                   frozen_ino, off,
                                                   (uint8_t *)buf, want,
                                                   out_read);
            stm_rwlock_unlock(&fs->global);
            return rs;
        }
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }

    if (gen) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
        if (!iidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        stm_inode_handle *h = NULL;
        stm_status gs = fs_pin_shared_if_gen(fs, iidx, dataset_id, ino, gen,
                                             &h);
        if (gs == STM_OK) {
            struct stm_inode_value iv = {0};
            gs = stm_inode_lookup(iidx, dataset_id, ino, &iv);
            if (gs == STM_OK) {
                uint32_t mode = stm_load_le32(iv.si_mode);
                gs = ((mode & (uint32_t)S_IFMT) == (uint32_t)S_IFREG)
                         ? fs_read_regular_locked(fs, dataset_id, ino, &iv,
                                                  off, buf, len, out_read)
                         : STM_EINVAL;
            }
            stm_inode_unpin(iidx, h);
        }
        stm_rwlock_unlock(&fs->global);
        return gs;
    }

    /* Live-tree branch. Probe via EBR + concurrent inode lookup; if
     * inode is INLINE-mode S_IFREG, serve from inode-value bytes
     * directly (wait-free). All other paths (EXTENT, non-REG, missing
     * from iidx) fall through to the SH-rdlock path. */
    {
        stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
        if (iidx) {
            FS_GUARD_READ_LOCKLESS(fs);

            stm_ebr_thread *ebr = fs_ebr_thread_current();
            if (!ebr) return STM_ENOMEM;
            stm_ebr_enter(ebr);

            struct stm_inode_value iv = {0};
            stm_status ls = stm_inode_lookup_concurrent(iidx, ebr,
                                                          dataset_id, ino, &iv);
            if (ls == STM_OK) {
                uint32_t mode = stm_load_le32(iv.si_mode);
                if ((mode & (uint32_t)S_IFMT) == (uint32_t)S_IFREG
                    && iv.si_data_kind == STM_DATA_INLINE) {
                    /* INLINE wait-free serve. R171 P2-6: a torn-state
                     * si_data_len > MAX read can come from a concurrent
                     * writer mid-stm_inode_set. Fall back to the SH
                     * path rather than propagating a spurious
                     * STM_ECORRUPT — the serial path re-reads under the
                     * idx mutex and either confirms or refutes the
                     * torn-state observation.
                     *
                     * R172 P1-2 / P2-5: ALSO check cur_size <=
                     * STM_INODE_INLINE_MAX. A torn read where bytes pass
                     * in_validate_value with (kind=INLINE,
                     * si_data_len <= 100, si_size > 100) — theoretically
                     * reachable via the R171 P0-1 UAF window if freed-
                     * buffer bytes happen to mix a current INLINE
                     * lifetime's small data_len with a prior EXTENT
                     * lifetime's large si_size — would otherwise memcpy
                     * (cur_size - off) bytes past the 100-byte
                     * inline_data[] array end into adjacent stack memory
                     * (an OOB-stack-read leaking caller-buffer-visible
                     * bytes). Gate the memcpy on BOTH bounds. */
                    uint64_t cur_size = stm_load_le64(iv.si_size);
                    if (iv.si_data_len <= STM_INODE_INLINE_MAX
                        && cur_size <= (uint64_t)STM_INODE_INLINE_MAX) {
                        if (off >= cur_size) {
                            stm_ebr_exit(ebr);
                            return STM_OK;
                        }
                        size_t avail = (size_t)(cur_size - off);
                        size_t copy_n = (len < avail) ? len : avail;
                        if (copy_n > 0u && buf) {
                            memcpy(buf, iv.si_data.inline_data + off, copy_n);
                        }
                        if (out_read) *out_read = copy_n;
                        stm_ebr_exit(ebr);
                        return STM_OK;
                    }
                    /* torn data_len > MAX OR torn si_size > MAX → fall
                     * through to SH path. R172 P1-2 closure. */
                }
            }
            stm_ebr_exit(ebr);
            /* Fall through to SH path for EXTENT / non-REG / missing /
             * R171 P2-6 torn-state. */
        }
    }

    /* EXTENT branch (and legacy direct-extent fallback): SH-rdlock +
     * the RC-2 SHARED per-inode pin around the regular-file read (see
     * the split-branch comment above). The legacy fallback needs no
     * pin: its only mutator (the legacy direct-extent write arm) takes
     * fs->global EX, which our SH already excludes. */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_READ(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (iidx) {
        struct stm_inode_value iv = {0};
        stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
        if (ls == STM_OK) {
            uint32_t mode = stm_load_le32(iv.si_mode);
            if ((mode & (uint32_t)S_IFMT) == (uint32_t)S_IFREG) {
                /* Pin BEFORE re-reading the inode value: the unpinned
                 * lookup above only routed us here; a same-inode
                 * mutator may land between it and the pin. Re-load
                 * under the pin so si_size / si_data_kind / the extent
                 * walk all belong to one coherent image (RC-I2). Pin
                 * ENOENT = raced unlink — honest ENOENT, the same
                 * result an instant-earlier read would have returned. */
                stm_inode_handle *h = NULL;
                stm_status pp = stm_inode_pin_shared(iidx, dataset_id,
                                                        ino, &h);
                if (pp != STM_OK) {
                    stm_rwlock_unlock(&fs->global);
                    return pp;
                }
                stm_status rs = stm_inode_lookup(iidx, dataset_id, ino, &iv);
                if (rs == STM_OK) {
                    mode = stm_load_le32(iv.si_mode);
                    if ((mode & (uint32_t)S_IFMT) == (uint32_t)S_IFREG) {
                        rs = fs_read_regular_locked(fs, dataset_id, ino,
                                                       &iv, off, buf, len,
                                                       out_read);
                    } else {
                        /* Mode changed under us pre-pin (unlink +
                         * recreate as non-REG) — fall to the legacy
                         * arm's contract via EINVAL-shape below is
                         * wrong; surface ENOENT like a raced unlink. */
                        rs = STM_ENOENT;
                    }
                }
                stm_inode_unpin(iidx, h);
                stm_rwlock_unlock(&fs->global);
                return rs;
            }
        } else if (ls != STM_ENOENT) {      /* its bytes may be in the inode that does not read */
            stm_rwlock_unlock(&fs->global);
            return ls;
        }
    }

    /* No inode answered. The extent layer reads a dataset that is gone
     * as a hole, so a destroyed dataset's file would read as zeros. */
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    stm_dataset_entry de;
    stm_status s = didx ? stm_dataset_lookup(didx, dataset_id, &de) : STM_EINVAL;
    if (s == STM_OK)
        s = stm_sync_read_extent(fs->sync, dataset_id, ino, off,
                                 buf, len, out_read);
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* ========================================================================= */
/* POSIX directory + file ops (P8-POSIX-2b).                                  */
/* ========================================================================= */

/* Validate a dirent name per POSIX:
 *   - non-empty, ≤ 255 bytes
 *   - no NUL or '/' byte
 *   - "." and ".." are reserved (synthesized at the path-walk layer,
 *     never stored as dirents)
 *
 * Returns STM_EINVAL on any rule violation; STM_OK if the name is a
 * legal dirent label. */
static stm_status fs_validate_dirent_name(const uint8_t *name, uint8_t name_len)
{
    if (!name) return STM_EINVAL;
    if (name_len == 0u || name_len > 255u) return STM_EINVAL;
    for (uint8_t i = 0; i < name_len; i++) {
        if (name[i] == '/' || name[i] == '\0') return STM_EINVAL;
    }
    if (name_len == 1u && name[0] == '.') return STM_EINVAL;
    if (name_len == 2u && name[0] == '.' && name[1] == '.') return STM_EINVAL;
    return STM_OK;
}

/* The checks on a directory a name op acts in: a directory, and not one
 * removed while it was open, which is empty and takes no new entry. */
static stm_status fs_parent_dir_check(const struct stm_inode_value *pv)
{
    if ((stm_load_le32(pv->si_mode) & (uint32_t)S_IFMT) != (uint32_t)S_IFDIR)
        return STM_ENOTDIR;
    return (stm_load_le32(pv->si_flags) & STM_INO_FLAG_ORPHAN) ? STM_ENOENT
                                                               : STM_OK;
}

/* Look up `parent_ino` and verify it's a directory (S_IFDIR). On
 * STM_OK, the parent's inode value is in *out_pv. Caller already
 * holds fs->lock. */
static stm_status fs_load_parent_dir(stm_inode_index *iidx,
                                          uint64_t dataset_id, uint64_t parent_ino,
                                          struct stm_inode_value *out_pv)
{
    stm_status ps = stm_inode_lookup(iidx, dataset_id, parent_ino, out_pv);
    if (ps != STM_OK) return ps;             /* STM_ENOENT if missing */
    return fs_parent_dir_check(out_pv);
}

/* 9.8-LF-3b: EBR-pinned variant of fs_load_parent_dir for ports that
 * drop fs->global SH. Same return shape as the serial helper; the
 * caller is responsible for the EBR enter/exit bracket. */
static stm_status fs_load_parent_dir_concurrent(stm_inode_index *iidx,
                                                   stm_ebr_thread *ebr,
                                                   uint64_t dataset_id,
                                                   uint64_t parent_ino,
                                                   struct stm_inode_value *out_pv)
{
    stm_status ps = stm_inode_lookup_concurrent(iidx, ebr, dataset_id,
                                                  parent_ino, out_pv);
    if (ps != STM_OK) return ps;
    return fs_parent_dir_check(out_pv);
}

/* A name is live while the inode its record names exists, is the
 * incarnation the record was written for (si_gen == the record's
 * child_gen) and counts names at all (fs_named_by). Otherwise it is dead
 * -- what a torn state or a bug leaves behind: a lookup answers it as
 * absent, a remove drops only its record, a rename onto it replaces only
 * its record, and the inode's current tenant, if any, is never touched. It is still an entry, as a dangling
 * symlink is: a create or a NOREPLACE rename onto it finds the name
 * taken. A verdict read before the pins can change before they are
 * taken: where nlink undercounts the names, another name's removal can
 * free the inode and a create reuse it. So a caller that pinned on a
 * verdict checks it again under its pins, where it holds (a live name's
 * inode is pinned; a dead one's gen never comes back). On a live name
 * *out_iv (when not NULL) is its inode. */
static stm_status fs_name_live_locked(stm_inode_index *iidx,
                                      uint64_t dataset_id, uint64_t ino,
                                      uint64_t child_gen, bool *out_live,
                                      struct stm_inode_value *out_iv)
{
    struct stm_inode_value iv;
    *out_live = false;
    stm_status s = stm_inode_lookup(iidx, dataset_id, ino, &iv);
    if (s == STM_ENOENT) return STM_OK;
    if (s != STM_OK) return s;
    *out_live = fs_named_by(&iv, child_gen);
    if (*out_live && out_iv) *out_iv = iv;
    return STM_OK;
}

static stm_status fs_lookup(stm_fs *fs, uint64_t dataset_id,
                            uint64_t parent_ino, const uint64_t *gen,
                            const uint8_t *name, uint8_t name_len,
                            uint64_t *out_child_ino,
                            struct stm_inode_value *out_child_iv)
{
    if (!fs || !out_child_ino) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || parent_ino == 0u) return STM_EINVAL;
    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;

    *out_child_ino = 0;

    /* 9.8-LF-3c: synth branches use throwaway engines + snapshot index
     * (still need fs->global SH); live-tree branch is wait-free via
     * EBR-pinned concurrent lookups.
     *
     * 9.7-impl-5 .snaps namespace cases (unchanged shape, routed lock
     * choice):
     * 1. Lookup of ".snaps" at the LIVE dataset-root inode (=1) returns
     *    the synthetic SNAPS_PARENT sentinel. R166 P2-4: verify the
     *    parent ino=1 actually exists as a directory in `dataset_id`
     *    before returning the sentinel — matches the "parent must be a
     *    dir" contract; refuses a "phantom .snaps" surface on uninit'd
     *    datasets.
     * 2. Lookup under SNAPS_PARENT resolves a snap name to the
     *    SNAP_VIEW root inode (snap_id, frozen_ino=1).
     * 3. Lookup under a SNAP_VIEW inode routes through the snapshot's
     *    frozen tree via stm_dirent_lookup_at_root. */
    if (parent_ino == 1u && fs_name_eq_snaps(name, name_len)) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        stm_inode_index *iidx_chk = stm_sync_inode_index(fs->sync);
        if (!iidx_chk) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        struct stm_inode_value pv = {0};
        stm_status pcs = fs_load_parent_dir(iidx_chk, dataset_id, 1u, &pv);
        if (pcs != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            /* STM_ENOENT for uninit'd dataset / freed root */
            return fs_gen_status(pcs, gen);
        }
        if (!fs_gen_matches(&pv, gen)) {
            stm_rwlock_unlock(&fs->global);
            return STM_ESTALE;
        }
        if (out_child_iv)
            pcs = fs_snap_view_stat(fs, dataset_id, FS_SNAPS_PARENT_INO,
                                    out_child_iv);
        if (pcs == STM_OK) *out_child_ino = FS_SNAPS_PARENT_INO;
        stm_rwlock_unlock(&fs->global);
        return pcs;
    }
    if (fs_ino_is_snaps_parent(parent_ino)) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        stm_status s = fs_snaps_parent_lookup_by_name(fs, dataset_id,
                                                          name, name_len,
                                                          out_child_ino);
        if (s == STM_OK && out_child_iv)
            s = fs_snap_view_stat(fs, dataset_id, *out_child_ino,
                                  out_child_iv);
        if (s != STM_OK) *out_child_ino = 0;
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    if (fs_ino_is_synth(parent_ino)) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        stm_status s = fs_snap_view_lookup(fs, dataset_id, parent_ino,
                                              name, name_len,
                                              out_child_ino);
        if (s == STM_OK && out_child_iv)
            s = fs_snap_view_stat(fs, dataset_id, *out_child_ino,
                                  out_child_iv);
        if (s != STM_OK) *out_child_ino = 0;
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    stm_inode_index  *iidx = NULL;
    stm_dirent_index *didx = NULL;
    if (gen || out_child_iv) goto lookup_fallback;

    /* Live-tree fast path — wait-free EBR. */
    FS_GUARD_READ_LOCKLESS(fs);

    iidx = stm_sync_inode_index(fs->sync);
    didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    struct stm_inode_value pv = {0};
    stm_ebr_enter(ebr);
    stm_status ps = stm_inode_lookup_concurrent(iidx, ebr, dataset_id,
                                                   parent_ino, &pv);
    if (ps == STM_OK) {
        uint32_t pmode = stm_load_le32(pv.si_mode);
        if ((pmode & (uint32_t)S_IFMT) != (uint32_t)S_IFDIR) {
            stm_ebr_exit(ebr);
            return STM_ENOTDIR;
        }
    } else if (ps != STM_ECORRUPT && ps != STM_EBUSY) {
        stm_ebr_exit(ebr);
        return ps;
    } else {
        /* fall through to SH-fallback below */
        stm_ebr_exit(ebr);
        goto lookup_fallback;
    }

    uint64_t child_ino = 0, child_gen = 0;
    stm_status ds = stm_dirent_lookup_concurrent(didx, ebr, dataset_id,
                                                     parent_ino,
                                                     name, name_len,
                                                     &child_ino, &child_gen,
                                                     NULL);
    if (ds == STM_OK) {
        /* A dead name is absent (fs_name_live_locked). A free and reuse
         * between the two reads reads as dead too: the lookup then falls
         * after the name's removal. */
        struct stm_inode_value cv;
        ds = stm_inode_lookup_concurrent(iidx, ebr, dataset_id, child_ino,
                                         &cv);
        if (ds == STM_OK && !fs_named_by(&cv, child_gen))
            ds = STM_ENOENT;
    }
    stm_ebr_exit(ebr);
    if (ds == STM_OK) {
        *out_child_ino = child_ino;
        return STM_OK;
    }
    if (ds != STM_ECORRUPT && ds != STM_EBUSY) return ds;

    /* R171 P1-1 SH-fallback (see stm_fs_stat), and the gen-checked
     * lookup's only route. The parent's shared pin holds the name to its
     * child: unlinking, renaming over or removing it takes the parent's
     * exclusive pin, and a child is freed only once no directory names
     * it, so a live name's child read here is the one the name names,
     * and a dead name (fs_name_live_locked) is absent. */
lookup_fallback:
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_READ(fs);
    iidx = stm_sync_inode_index(fs->sync);
    didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    {
        stm_inode_handle *h = NULL;
        stm_status ps2 = fs_pin_shared_if_gen(fs, iidx, dataset_id,
                                              parent_ino, gen, &h);
        if (ps2 != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return ps2;
        }
        struct stm_inode_value pv2 = {0};
        uint64_t ci = 0;
        stm_status ds2 = fs_load_parent_dir(iidx, dataset_id, parent_ino,
                                            &pv2);
        uint64_t cgen = 0;
        if (ds2 == STM_OK)
            ds2 = stm_dirent_lookup(didx, dataset_id, parent_ino,
                                    name, name_len, &ci, &cgen, NULL);
        if (ds2 == STM_OK) {
            bool live = false;
            struct stm_inode_value cv = {0};
            ds2 = fs_name_live_locked(iidx, dataset_id, ci, cgen, &live, &cv);
            if (ds2 == STM_OK && !live) ds2 = STM_ENOENT;
            if (ds2 == STM_OK && out_child_iv) *out_child_iv = cv;
        }
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        if (ds2 == STM_OK) *out_child_ino = ci;
        return ds2;
    }
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
stm_status stm_fs_claim_raw_for_test(stm_fs *fs, uint64_t ds, uint64_t puts,
                                     uint64_t dels,
                                     const stm_sync_store_growth *stores)
{
    if (!fs) return STM_EINVAL;
    stm_rwlock_wrlock(&fs->global);
    fs_claim_begin(fs);
    fs_mark_growing(fs);
    if (stores) fs_claim_store(fs, stores);
    stm_status s = ds != 0u ? fs_claim_ns(fs, ds, puts, dels) : STM_OK;
    if (s == STM_OK) s = fs_admit(fs);
    stm_rwlock_unlock(&fs->global);
    return s;
}

uint64_t stm_fs_floored_commits_for_test(stm_fs *fs)
{
    return fs ? atomic_load_explicit(&fs->floored_commits,
                                     memory_order_relaxed)
              : 0;
}

uint64_t stm_fs_deletes_reserve_nodes_for_test(stm_fs *fs)
{
    if (!fs) return 0;
    pthread_mutex_lock(&fs->admit_mu);
    uint64_t n = 0;
    for (uint32_t i = 0; i < fs->admit_n; i++)
        if (fs->admit_eng[i].res > n) n = fs->admit_eng[i].res;
    pthread_mutex_unlock(&fs->admit_mu);
    return n;
}

uint64_t stm_fs_dataset_delete_nodes_for_test(stm_fs *fs, uint64_t ds)
{
    if (!fs) return 0;
    pthread_mutex_lock(&fs->admit_mu);
    const fs_admit_eng *e = fs_admit_find(fs, ds);
    uint64_t n = e ? e->res : UINT64_MAX;
    pthread_mutex_unlock(&fs->admit_mu);
    return n;
}

void stm_fs_deletes_reserve_for_test(stm_fs *fs, uint64_t *reserve,
                                     uint64_t *avail)
{
    *reserve = *avail = 0;
    if (!fs) return;
    stm_sync_store_price p;
    pthread_mutex_lock(&fs->admit_mu);
    fs_admit_price(fs, &fs->admit_growth, &fs->admit_engines, &p);
    *reserve = fs_admit_reserve(fs, &p.after);
    *avail   = fs->admit_avail;
    pthread_mutex_unlock(&fs->admit_mu);
}

uint64_t stm_fs_admit_need_for_test(stm_fs *fs, uint64_t *avail)
{
    pthread_mutex_lock(&fs->admit_mu);
    const uint64_t need = fs_admit_need(fs, &fs->admit_growth, &fs->admit_engines, true);
    *avail = fs->admit_avail;
    pthread_mutex_unlock(&fs->admit_mu);
    return need;
}

uint64_t stm_fs_admit_least_for_test(stm_fs *fs, const stm_sync_store_growth *g,
                                     uint64_t nodes, uint64_t frag, bool growing,
                                     uint64_t *runs)
{
    if (!fs || !g || !runs) return 0;
    const fs_admit_trees t = { .nodes = nodes };
    pthread_mutex_lock(&fs->admit_mu);
    const uint64_t avail = fs->admit_avail, freed = fs->admit_freed;
    const uint64_t pieces = fs->admit_frag;
    *runs = fs->admit_runs;
    fs->admit_freed = 0;
    fs->admit_frag  = frag;
    uint64_t least = 0, most = UINT64_MAX;
    while (least < most) {
        const uint64_t mid = least + (most - least) / 2u;
        fs->admit_avail = mid;
        if (fs_admit_fits(fs, g, &t, growing)) most = mid;
        else least = mid + 1u;
    }
    fs->admit_avail = avail;
    fs->admit_freed = freed;
    fs->admit_frag  = pieces;
    pthread_mutex_unlock(&fs->admit_mu);
    return least;
}

void stm_fs_set_lists_step_for_test(stm_fs *fs, uint64_t most)
{
    if (!fs) return;
    stm_rwlock_wrlock(&fs->global);
    fs->lists_step_most = most;
    stm_rwlock_unlock(&fs->global);
}

void stm_fs_lists_step_fits_for_test(stm_fs *fs, uint64_t fits, uint32_t rounds)
{
    if (!fs) return;
    stm_rwlock_wrlock(&fs->global);
    fs->lists_step_fits   = fits;
    fs->lists_step_rounds = rounds;
    stm_rwlock_unlock(&fs->global);
}

size_t stm_fs_going_live_for_test(const stm_fs *fs)
{
    return fs->n_going_live + fs->n_going_live_cold;
}

uint64_t stm_fs_lists_steps_for_test(stm_fs *fs)
{
    if (!fs) return 0;
    stm_rwlock_wrlock(&fs->global);
    const uint64_t n = fs->lists_steps;
    stm_rwlock_unlock(&fs->global);
    return n;
}

uint64_t stm_fs_deletes_reserve_over_for_test(stm_fs *fs,
                                              const stm_sync_stores *stores)
{
    if (!fs || !stores) return 0;
    pthread_mutex_lock(&fs->admit_mu);
    const uint64_t n = fs_admit_reserve(fs, stores);
    pthread_mutex_unlock(&fs->admit_mu);
    return n;
}

void stm_fs_fail_next_inode_free_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->free_fail_next, fail, memory_order_relaxed);
}

void stm_fs_fail_next_name_back_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->name_back_fail_next, fail, memory_order_relaxed);
}

void stm_fs_fail_next_data_iset_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->data_iset_fail_next, fail, memory_order_relaxed);
}

unsigned stm_fs_data_iset_failures_for_test(stm_fs *fs)
{
    return atomic_load_explicit(&fs->data_iset_failures,
                                memory_order_acquire);
}

void stm_fs_fail_next_reused_ino_drop_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->reuse_drop_fail_next, fail, memory_order_relaxed);
}

void stm_fs_set_step_gap_hook_for_test(stm_fs *fs, stm_fs_step_gap_hook fn,
                                       void *arg)
{
    fs->step_gap_hook = fn;
    fs->step_gap_hook_arg = arg;
}

void stm_fs_set_free_cleanup_hook_for_test(stm_fs *fs,
                                           stm_fs_free_cleanup_hook fn,
                                           void *arg)
{
    fs->free_cleanup_hook = fn;
    fs->free_cleanup_hook_arg = arg;
}

void stm_fs_set_xattr_read_gap_hook_for_test(stm_fs *fs,
                                             stm_fs_xattr_read_gap_hook fn,
                                             void *arg)
{
    fs->xattr_read_gap_hook = fn;
    fs->xattr_read_gap_hook_arg = arg;
}

void stm_fs_force_name_to_handle_fallback_for_test(stm_fs *fs, bool force)
{
    fs->name_to_handle_locked_only = force;
}

void stm_fs_set_handle_commit_hook_for_test(stm_fs *fs,
                                            stm_fs_handle_commit_hook fn,
                                            void *arg)
{
    fs->handle_commit_hook = fn;
    fs->handle_commit_hook_arg = arg;
}

void stm_fs_set_handle_read_hook_for_test(stm_fs *fs,
                                          stm_fs_handle_read_hook fn,
                                          void *arg)
{
    fs->handle_read_hook = fn;
    fs->handle_read_hook_arg = arg;
}

void stm_fs_fail_next_rename_install_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->rename_install_fail_next, fail, memory_order_relaxed);
}

void stm_fs_fail_next_rename_src_drop_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->rename_src_drop_fail_next, fail, memory_order_relaxed);
}

void stm_fs_set_mount_open_hook_for_test(stm_fs_mount_open_hook fn, void *arg)
{
    g_mount_open_hook = fn;
    g_mount_open_hook_arg = arg;
}

void stm_fs_set_rename_walk_hook_for_test(stm_fs *fs,
                                          stm_fs_rename_walk_hook fn,
                                          void *arg)
{
    fs->rename_walk_hook = fn;
    fs->rename_walk_hook_arg = arg;
}

void stm_fs_set_rename_rollback_hook_for_test(stm_fs *fs,
                                              stm_fs_rename_rollback_hook fn,
                                              void *arg)
{
    fs->rename_rollback_hook = fn;
    fs->rename_rollback_hook_arg = arg;
}

void stm_fs_set_rollback_committed_hook_for_test(stm_fs *fs,
                                                 stm_fs_rollback_committed_hook fn,
                                                 void *arg)
{
    fs->rollback_committed_hook = fn;
    fs->rollback_committed_hook_arg = arg;
}

void stm_fs_set_rollback_data_freed_hook_for_test(stm_fs *fs,
                                                  stm_fs_rollback_data_freed_hook fn,
                                                  void *arg)
{
    fs->rollback_data_freed_hook = fn;
    fs->rollback_data_freed_hook_arg = arg;
}

void stm_fs_set_rollback_swap_hook_for_test(stm_fs *fs,
                                            stm_fs_rollback_swap_hook fn,
                                            void *arg)
{
    fs->rollback_swap_hook = fn;
    fs->rollback_swap_hook_arg = arg;
}

void stm_fs_fail_next_rollback_swap_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->rollback_swap_fail_next, fail, memory_order_relaxed);
}

void stm_fs_fail_rollback_node_frees_for_test(stm_fs *fs, stm_status fail,
                                              uint32_t n, uint32_t every)
{
    fs->rollback_node_free_fail = fail;
    fs->rollback_node_free_fail_n = fail == STM_OK ? 0u : n;
    fs->rollback_node_free_fail_every = every ? every : 1u;
    fs->rollback_node_free_seen = 0;
}

void stm_fs_fail_next_rollback_floors_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->rollback_floors_fail_next, fail, memory_order_relaxed);
}

void stm_fs_leave_next_rollback_gain_unread_for_test(stm_fs *fs)
{
    fs->rollback_gain_unread_next = true;
}

void stm_fs_rollback_settle_for_test(stm_fs *fs, bool *gain_known,
                                     uint64_t *gain, uint64_t *settled)
{
    *gain_known = fs->rollback_gain_known;
    *gain       = fs->rollback_gain;
    *settled    = fs->rollback_settled;
}

void stm_fs_set_rollback_credit_off_for_test(stm_fs *fs, bool off)
{
    fs->rollback_credit_off = off;
}

void stm_fs_set_retire_off_for_test(stm_fs *fs, bool off)
{
    fs->retire_off = off;
}

void stm_fs_set_surplus_hook_for_test(stm_fs *fs, stm_fs_free_cleanup_hook fn,
                                      void *arg)
{
    fs->surplus_hook = fn;
    fs->surplus_hook_arg = arg;
}

uint64_t stm_fs_rollback_credit_for_test(stm_fs *fs)
{
    return fs->rollback_credit;
}

void stm_fs_fail_next_destroy_commit_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->destroy_commit_fail_next, fail, memory_order_relaxed);
}

void stm_fs_fail_next_destroy_drop_for_test(stm_fs *fs, stm_status fail)
{
    atomic_store_explicit(&fs->destroy_drop_fail_next, fail, memory_order_relaxed);
}

void stm_fs_set_destroy_between_walks_hook_for_test(stm_fs *fs,
                                                    void (*fn)(void *arg),
                                                    void *arg)
{
    fs->destroy_between_walks_hook = fn;
    fs->destroy_between_walks_hook_arg = arg;
}

void stm_fs_set_destroy_retire_hook_for_test(stm_fs *fs,
                                             void (*fn)(void *arg),
                                             void *arg)
{
    fs->destroy_retire_hook = fn;
    fs->destroy_retire_hook_arg = arg;
}

void stm_fs_set_write_guard_hook_for_test(stm_fs *fs,
                                          stm_fs_write_guard_hook fn,
                                          void *arg)
{
    fs->write_guard_hook = fn;
    fs->write_guard_hook_arg = arg;
}

void stm_fs_set_write_admitted_hook_for_test(stm_fs *fs,
                                             stm_fs_write_admitted_hook fn,
                                             void *arg)
{
    fs->write_admitted_hook = fn;
    fs->write_admitted_hook_arg = arg;
}

void stm_fs_set_reclaim_hook_for_test(stm_fs *fs, stm_fs_reclaim_hook fn,
                                      void *arg)
{
    fs->reclaim_hook = fn;
    fs->reclaim_hook_arg = arg;
}

void stm_fs_set_pressure_hook_for_test(stm_fs *fs, stm_fs_reclaim_hook fn,
                                       void *arg)
{
    fs->pressure_hook = fn;
    fs->pressure_hook_arg = arg;
}

void stm_fs_set_pressed_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                      void *arg)
{
    fs->pressed_hook = fn;
    fs->pressed_hook_arg = arg;
}

void stm_fs_set_refused_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                      void *arg)
{
    fs->refused_hook = fn;
    fs->refused_hook_arg = arg;
}

void stm_fs_set_uncounted_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                        void *arg)
{
    fs->uncounted_hook = fn;
    fs->uncounted_hook_arg = arg;
}

void stm_fs_set_none_due_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                       void *arg)
{
    fs->none_due_hook = fn;
    fs->none_due_hook_arg = arg;
}

void stm_fs_set_filled_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                     void *arg)
{
    fs->filled_hook = fn;
    fs->filled_hook_arg = arg;
}

stm_status stm_fs_drain_for_test(stm_fs *fs)
{
    return fs_drain_once(fs, FS_DRAIN_POOL, 0, 0, false);
}

void stm_fs_refuse_span_admissions_for_test(stm_fs *fs, uint32_t n)
{
    atomic_store_explicit(&fs->refuse_in_span, n, memory_order_relaxed);
}

unsigned stm_fs_reclaim_drains_for_test(stm_fs *fs)
{
    return atomic_load_explicit(&fs->reclaim_drains, memory_order_relaxed);
}

void stm_fs_set_name_read_hook_for_test(stm_fs *fs, stm_fs_name_read_hook fn,
                                        void *arg)
{
    fs->name_read_hook = fn;
    fs->name_read_hook_arg = arg;
}

void stm_fs_set_buffer_insert_hook_for_test(stm_fs *fs,
                                            stm_fs_buffer_insert_hook fn,
                                            void *arg)
{
    fs->buffer_insert_hook = fn;
    fs->buffer_insert_hook_arg = arg;
}

void stm_fs_set_promote_step_hook_for_test(stm_fs *fs,
                                           void (*fn)(uint64_t ino,
                                                      uint64_t got,
                                                      void *arg),
                                           void *arg)
{
    if (!fs) return;
    fs->promote_step_hook = fn;
    fs->promote_step_hook_arg = arg;
}

void stm_fs_fail_drains_for_test(stm_fs *fs, stm_status fail)
{
    stm_fs_fail_drains_after_for_test(fs, fail, 0u);
}

void stm_fs_refuse_drain_claims_for_test(stm_fs *fs, uint32_t n)
{
    atomic_store_explicit(&fs->refuse_spends, n, memory_order_relaxed);
}

void stm_fs_refuse_admissions_for_test(stm_fs *fs, uint32_t n)
{
    atomic_store_explicit(&fs->refuse_admits, n, memory_order_relaxed);
}

void stm_fs_set_orphan_free_hook_for_test(stm_fs *fs,
                                          stm_fs_orphan_free_hook fn,
                                          void *arg)
{
    fs->orphan_free_hook = fn;
    fs->orphan_free_hook_arg = arg;
}

void stm_fs_set_orphan_step_hook_for_test(stm_fs *fs,
                                          stm_fs_orphan_step_hook fn,
                                          void *arg)
{
    fs->orphan_step_hook = fn;
    fs->orphan_step_hook_arg = arg;
}

void stm_fs_refuse_ops_for_test(stm_fs *fs, uint32_t n)
{
    atomic_store_explicit(&fs->refuse_ops, n, memory_order_relaxed);
}

void stm_fs_refuse_migrate_asks_for_test(stm_fs *fs, uint32_t n)
{
    atomic_store_explicit(&fs->refuse_migrate_asks, n, memory_order_relaxed);
}

void stm_fs_fail_debt_reads_for_test(stm_fs *fs, uint64_t ds,
                                     stm_status fail)
{
    atomic_store_explicit(&fs->fail_debt_ds, ds, memory_order_relaxed);
    atomic_store_explicit(&fs->fail_debt, fail, memory_order_release);
}

void stm_fs_fail_drains_after_for_test(stm_fs *fs, stm_status fail,
                                       uint32_t skip)
{
    atomic_store_explicit(&fs->fail_drains_skip, skip, memory_order_relaxed);
    atomic_store_explicit(&fs->fail_drains_ino, 0u, memory_order_relaxed);
    atomic_store_explicit(&fs->fail_drains, fail, memory_order_release);
}

void stm_fs_fail_drains_of_for_test(stm_fs *fs, uint64_t ino, stm_status fail)
{
    atomic_store_explicit(&fs->fail_drains_skip, 0u, memory_order_relaxed);
    atomic_store_explicit(&fs->fail_drains_ino, ino, memory_order_relaxed);
    atomic_store_explicit(&fs->fail_drains, fail, memory_order_release);
}

bool stm_fs_event_sink_for_test(stm_fs *fs)
{
    pthread_mutex_lock(&fs->werr_mu);
    bool on = fs->event_sink != NULL;
    pthread_mutex_unlock(&fs->werr_mu);
    return on;
}

void stm_fs_set_inline_in_sealed_for_test(stm_fs *fs, bool on)
{
    fs->inline_in_sealed_for_test = on;
}

void stm_fs_set_nothing_inline_for_test(stm_fs *fs, bool on)
{
    fs->nothing_inline_for_test = on;
}

void stm_fs_set_clone_of_sealed_for_test(stm_fs *fs, bool on)
{
    fs->clone_of_sealed_for_test = on;
}

void stm_fs_set_fresh_pin_hook_for_test(stm_fs *fs, stm_fs_fresh_pin_hook fn,
                                        void *arg)
{
    fs->fresh_pin_hook = fn;
    fs->fresh_pin_hook_arg = arg;
}
#endif

/* The status an armed test injects, once, in place of the inode free it
 * precedes; STM_OK otherwise. */
static stm_status fs_free_injected_failure(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return fs_take_fail_next(&fs->free_fail_next);
#else
    (void)fs;
    return STM_OK;
#endif
}

/* The same, in place of the dirent that gives a name back after a free
 * that failed. */
static stm_status fs_name_back_injected_failure(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return fs_take_fail_next(&fs->name_back_fail_next);
#else
    (void)fs;
    return STM_OK;
#endif
}

/* The same, in place of the drop of a reused ino's dirent records. */
static stm_status fs_reuse_drop_injected_failure(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return fs_take_fail_next(&fs->reuse_drop_fail_next);
#else
    (void)fs;
    return STM_OK;
#endif
}

/* The same, in place of the dirent a rename installs at dst, and of the
 * drop (or whiteout) of its src name. */
static stm_status fs_rename_install_injected_failure(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return fs_take_fail_next(&fs->rename_install_fail_next);
#else
    (void)fs;
    return STM_OK;
#endif
}

static stm_status fs_rename_src_drop_injected_failure(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    return fs_take_fail_next(&fs->rename_src_drop_fail_next);
#else
    (void)fs;
    return STM_OK;
#endif
}

/* Tells an armed test, as a rename's rollback ends and before it releases
 * its pins and fs->global, whether the fs is wedged. */
static void fs_rename_rollback_ends(stm_fs *fs)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->rename_rollback_hook)
        fs->rename_rollback_hook(
            atomic_load_explicit(&fs->wedged, memory_order_acquire),
            fs->rename_rollback_hook_arg);
#else
    (void)fs;
#endif
}

static void fs_rename_walk_gap(stm_fs *fs, stm_fs_rename_walk_point at)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->rename_walk_hook) fs->rename_walk_hook(at, fs->rename_walk_hook_arg);
#else
    (void)fs;
    (void)at;
#endif
}

/* Runs the test's hook between a lockless xattr read's existence check
 * and the read, outside the EBR section so the hook may write. */
static void fs_xattr_read_gap(stm_fs *fs, stm_ebr_thread *ebr)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->xattr_read_gap_hook) {
        stm_ebr_exit(ebr);
        fs->xattr_read_gap_hook(fs->xattr_read_gap_hook_arg);
        stm_ebr_enter(ebr);
    }
#else
    (void)fs;
    (void)ebr;
#endif
}

/* A reused ino (gen != 0; AllocFresh stamps 0) can still hold records of
 * a previous tenant, keyed by (ds, ino) with no gen: xattrs (a volume
 * written before the free path dropped them, a rollback to such a tree, a
 * free whose drop failed), a directory's dirent records (its tombstones,
 * whiteouts, or entries of a directory freed below the fs layer; a
 * directory on the ino would list them) and extents (a free whose
 * truncate failed; the extent AD binds no gen either, so they would read
 * back as the new file's data). They go before the new inode is linked,
 * whatever its type; a create that cannot clear them refuses rather than
 * hand them on. A failure that persists (a damaged tree under the ino) so
 * refuses every create in the dataset, the allocator handing the same
 * lowest freed ino back each time: fail-closed, by choice.
 * They may be more than the epoch has room for beside what other ops
 * wrote in it. The op then leaves its span and enters another with all it
 * claims asked for at once, as fs_txn_pin_fresh does, the child unnamed
 * meanwhile; refused again it holds none. */
static stm_status fs_clean_reused_ino_locked(stm_fs *fs, fs_txn *tx,
                                             uint64_t dataset_id,
                                             uint64_t ino, uint64_t gen)
{
    if (gen == 0u) return STM_OK;
    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (!xidx || !didx || !eidx) return STM_EINVAL;
    /* Its deletes, admitted inside the create's span before the first;
     * the ino's pin holds every count still. */
    size_t nx = 0, nd = 0, ne = 0;
    stm_status s = stm_xattr_records_for_ino(xidx, dataset_id, ino, &nx);
    if (s == STM_OK) s = stm_dirent_records_for_dir(didx, dataset_id, ino, &nd);
    if (s == STM_OK) s = stm_extent_count_for_ino(eidx, dataset_id, ino, &ne);
    if (s == STM_OK)
        s = fs_claim_ns(fs, dataset_id, 0u,
                        fs_sat_add(fs_sat_add(nx, nd), ne));
    if (s == STM_OK && nx != 0u) fs_claim_xattrs_gone(fs, nx);
    if (s == STM_OK && ne != 0u) {
        stm_sync_store_growth g = { .data_drops = ne };
        fs_claim_store(fs, &g);
    }
    if (s == STM_OK) s = fs_admit_in_span(fs);
    if (s == STM_ENOSPC) {
        fs_txn_end_nameless(fs, tx);
        s = fs_txn_begin_claim(fs, tx);
    }
    if (s != STM_OK) return s;
    s = stm_xattr_drop_for_ino(xidx, dataset_id, ino, NULL);
    if (s != STM_OK) return s;
    s = fs_reuse_drop_injected_failure(fs);
    if (s == STM_OK) s = stm_dirent_drop_for_dir(didx, dataset_id, ino, NULL);
    if (s != STM_OK) return s;
    size_t left = 0;
    s = stm_extent_count_for_ino(eidx, dataset_id, ino, &left);
    if (s != STM_OK || left == 0u) return s;
    /* A truncate can report a failed per-paddr drop after removing every
     * record (a leak, not a leftover), so the recount decides. */
    stm_status ts = stm_sync_truncate(fs->sync, dataset_id, ino, 0u, NULL);
    s = stm_extent_count_for_ino(eidx, dataset_id, ino, &left);
    if (s != STM_OK) return s;
    if (left == 0u) return STM_OK;
    return ts != STM_OK ? ts : STM_EIO;
}

/* #369 (R176 F1, CF-4 B rider): the create/link rollback's inode free.
 * The rollback path used to `(void)`-discard the free's status; when the
 * free fails as well as the forward op (out of memory, a read that fails)
 * the just-allocated child inode then leaks SILENTLY — an
 * unreferenced orphan no dirent names. The repair log cannot carry it
 * (its record is replica-rewrite-shaped: paddr pair + replica indices,
 * no dataset/inode fields — repair_log.h:94), so surface it loudly on
 * stderr instead (durable-visible for the daemon's lifetime since
 * Thylacine #370) and proceed with the original error return. The
 * orphan is leak-not-corruption (the dirent prepend is CAS-atomic, so
 * nothing references the child) and reclaimable by a future
 * orphan-record kind + scrub pass — the named seam in
 * docs/cf-4-design.md section 7. Caller holds the child's pin: a free
 * runs under it, so a by-number pin of the child never holds a record
 * freed under it. */
static void fs_rollback_inode_free(stm_inode_index *iidx, uint64_t dataset_id,
                                    uint64_t child_ino)
{
    stm_status s = stm_inode_free(iidx, dataset_id, child_ino);
    if (s != STM_OK) {
        fprintf(stderr,
                "STRATUM-FS: create rollback could not free inode "
                "ds=%llu ino=%llu (status %d) -- orphaned; "
                "unreferenced + scrub-reclaimable\n",
                (unsigned long long)dataset_id,
                (unsigned long long)child_ino, (int)s);
    }
}

/* Pins a create's freshly allocated child inside the op's txn span. No
 * dirent names the child yet, but its ino can still be pinned: by the op
 * that freed it, still cleaning up, or by a stale by-ino caller, which can
 * hold it while it waits for the parent the create holds (fs_link_by_ino
 * pins both in ino order and checks the gen after). So the pin is only
 * tried. When the try fails the op leaves its span and the parent, pins
 * both in order, re-checks the parent and enters a new span; the child
 * stays allocated and unnamed meanwhile, outside any span, so a reclaim
 * commit then makes it durable unnamed (a leak a crash leaves). h_parent
 * NULL: an anonymous create, which holds no other pin. On a failure the
 * child is unpinned and the parent, if *h_parent is not NULL, pinned. */
static stm_status fs_txn_pin_fresh(stm_fs *fs, fs_txn *tx,
                                   stm_inode_index *iidx, uint64_t dataset_id,
                                   uint64_t child_ino,
                                   stm_inode_handle **h_child,
                                   uint64_t parent_ino, const uint64_t *gen,
                                   stm_inode_handle **h_parent,
                                   struct stm_inode_value *pv)
{
    fs_fresh_pin_event(fs, child_ino, false);
    if (stm_inode_pin_try(iidx, dataset_id, child_ino, h_child) == STM_OK)
        return STM_OK;
    fs_fresh_pin_event(fs, child_ino, true);
    fs_txn_end_nameless(fs, tx);
    stm_status s;
    if (!h_parent) {
        s = stm_inode_pin(iidx, dataset_id, child_ino, h_child);
    } else {
        stm_inode_unpin(iidx, *h_parent);
        *h_parent = NULL;
        s = stm_inode_pin_two(iidx, dataset_id, parent_ino,
                              dataset_id, child_ino, h_parent, h_child);
        if (s != STM_OK) {
            s = fs_gen_status(s, gen);
        } else {
            s = fs_gen_check_locked(fs, dataset_id, parent_ino, gen);
            if (s == STM_OK)
                s = fs_load_parent_dir(iidx, dataset_id, parent_ino, pv);
            if (s != STM_OK) {
                stm_inode_unpin(iidx, *h_child);
                *h_child = NULL;
            }
        }
    }
    /* A commit may have run while the op held no span: the claim is
     * asked again before the op goes on. Refused, it leaves no span. */
    stm_status as = fs_txn_begin_claim(fs, tx);
    if (as != STM_OK && s == STM_OK) {
        stm_inode_unpin(iidx, *h_child);
        *h_child = NULL;
        s = as;
    }
    return s;
}

/* A create's rollback free of its unnamed child. In the op's span its
 * claim covers the free; with that span lost to a refused admission the
 * free is asked for alone, and a refusal leaves the child a leak, as a
 * crash in the span's gap would. */
static void fs_rollback_inode_free_tx(stm_fs *fs, fs_txn *tx,
                                      stm_inode_index *iidx,
                                      uint64_t dataset_id, uint64_t child_ino)
{
    if (!tx->held) {
        fs_claim_begin(fs);
        stm_status s = fs_claim_ns(fs, dataset_id, 1u, 0u);
        if (s == STM_OK) s = fs_txn_begin_claim(fs, tx);
        if (s != STM_OK) {
            fprintf(stderr,
                    "STRATUM-FS: create rollback could not free inode "
                    "ds=%llu ino=%llu (admission %d) -- orphaned; "
                    "unreferenced + scrub-reclaimable\n",
                    (unsigned long long)dataset_id,
                    (unsigned long long)child_ino, (int)s);
            return;
        }
    }
    fs_rollback_inode_free(iidx, dataset_id, child_ino);
}

/* Common path for create_file / mkdir. `child_mode_type` is S_IFREG
 * or S_IFDIR; `child_dt_type` is STM_DT_REG or STM_DT_DIR. Caller
 * has already validated the name + verified mode's S_IFMT bits are
 * either zero or match `child_mode_type`. */
static stm_status fs_create_inode_and_link_once(stm_fs *fs,
                                                uint64_t dataset_id,
                                                uint64_t parent_ino,
                                                const uint64_t *gen,
                                                const uint8_t *name,
                                                uint8_t name_len,
                                                uint32_t mode,
                                                uint32_t uid, uint32_t gid,
                                                uint32_t child_mode_type,
                                                uint8_t  child_dt_type,
                                                bool hold_open,
                                                uint64_t *out_child_ino,
                                                struct stm_inode_value *out_child_iv)
{
    /* PARALLEL-3 impl-2 CREATE-shape: SH + parent pin + fresh-child pin.
     * The new_ino isn't known until after alloc, so it is pinned after
     * the parent, out of ascending order: tried, never waited for while
     * the parent is held (fs_txn_pin_fresh). */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    /* Pin parent first so its type + dirent set are stable across
     * the alloc + dirent install. */
    stm_inode_handle *h_parent = NULL;
    stm_status pp = fs_pin_if_gen(fs, iidx, dataset_id, parent_ino, gen,
                                  &h_parent);
    if (pp != STM_OK) {
        fs_txn_unlock_global(fs, &tx);
        return pp;
    }

    struct stm_inode_value pv = {0};
    stm_status ps = fs_load_parent_dir(iidx, dataset_id, parent_ino, &pv);
    if (ps != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return ps;
    }

    /* Asked before the alloc, so a refusal has nothing to roll back. */
    bool sealed_bytes = false;
    if (child_mode_type == (uint32_t)S_IFREG) {
        stm_status ss = fs_regular_bytes_sealed(fs, dataset_id,
                                                &sealed_bytes);
        if (ss != STM_OK) {
            stm_inode_unpin(iidx, h_parent);
            fs_txn_unlock_global(fs, &tx);
            return ss;
        }
    }

    /* The alloc, its stamp, the name and the parent's stamp; a failure's
     * free takes the parent stamp's place. */
    stm_status cl = fs_claim_ns(fs, dataset_id,
                                3u + fs_dirent_alloc_puts(fs, dataset_id,
                                                          parent_ino, name,
                                                          name_len),
                                0u);
    if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    if (cl != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    /* Allocate the new inode. The wrapper composes file-type bits
     * over caller-supplied permission bits; if the caller passed
     * S_IFMT bits, they must agree with `child_mode_type`. */
    uint32_t full_mode = (mode & 07777u) | child_mode_type;
    uint64_t child_ino = 0;
    stm_status as = stm_inode_alloc(iidx, dataset_id, full_mode, uid, gid,
                                       &child_ino);
    if (as != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return as;
    }

    /* Pin the freshly-allocated inode. Until the dirent below
     * publishes it, no other op can resolve to it by name. */
    stm_inode_handle *h_child = NULL;
    stm_status cp = fs_txn_pin_fresh(fs, &tx, iidx, dataset_id, child_ino,
                                     &h_child, parent_ino, gen, &h_parent,
                                     &pv);
    if (cp != STM_OK) {
        fs_rollback_inode_free_tx(fs, &tx, iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return cp;
    }

    /* Read back the alloc'd inode's gen for the dirent's child_gen
     * field — `stm_inode_alloc` stamps gen via AllocFresh (=0) or
     * AllocReused (= prior_gen + 1); the dirent records this so
     * stale-fid detection works across the lifecycle. */
    struct stm_inode_value cv = {0};
    stm_status cs = stm_inode_lookup(iidx, dataset_id, child_ino, &cv);
    if (cs != STM_OK) {
        /* Defensive: should never happen right after alloc. Roll back. */
        fs_rollback_inode_free(iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return cs;
    }
    uint64_t child_gen = stm_load_le64(cv.si_gen);
    stm_status xd = fs_clean_reused_ino_locked(fs, &tx, dataset_id, child_ino,
                                               child_gen);
    if (xd != STM_OK) {
        fs_rollback_inode_free_tx(fs, &tx, iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return xd;
    }

    /* P8-POSIX-7a: stamp btime + atime + mtime + ctime at creation.
     * POSIX requires btime set at create and never modified thereafter.
     * The freshly-allocated inode comes out of stm_inode_alloc with
     * all timestamps zero — without this, statx would surface
     * (0, 0) as the creation time which downstream tools treat as
     * "1970-01-01 epoch" or as a sentinel for "never set". Stamp
     * BEFORE the dirent install so a successful create publishes
     * the inode with live timestamps; failed dirent rolls back the
     * inode entirely. Lock-posture infallibility: stm_inode_set
     * cannot fail here (R76 P3-1 / R78 P3-1 argument — every
     * STM_E* return presupposes a state mutation only the
     * alloc/free path can perform; under our parent + child pin
     * no other writer can race with the allocator's published state
     * for this child). */
    fs_stamp_create_times(&cv);
    if (sealed_bytes) fs_iv_make_extent(&cv);
    stm_status ts = stm_inode_set(iidx, dataset_id, child_ino, &cv);
    if (ts != STM_OK) {
        fs_rollback_inode_free(iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return ts;
    }

    /* Link in parent. Roll back the inode if the dirent fails. */
    stm_status ds = stm_dirent_alloc(didx, dataset_id, parent_ino,
                                          name, name_len,
                                          child_ino, child_gen, child_dt_type);
    if (ds != STM_OK) {
        fs_rollback_inode_free(iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return ds;
    }

    fs_stamp_parent_dir_locked(iidx, dataset_id, parent_ino, &pv);
    /* The child's value is read under its own pin: the incarnation just
     * linked, never one that replaced it. */
    stm_status out_s = out_child_iv
        ? stm_inode_lookup(iidx, dataset_id, child_ino, out_child_iv)
        : STM_OK;
    if (out_s == STM_OK) {
        *out_child_ino = child_ino;
        /* The name is there to be unlinked, and that takes the pin. */
        if (hold_open) stm_inode_open_pinned(iidx, h_child);
    }
    stm_inode_unpin(iidx, h_child);
    stm_inode_unpin(iidx, h_parent);
    fs_txn_unlock_global(fs, &tx);
    return out_s;
}

static stm_status fs_create_inode_and_link(stm_fs *fs, uint64_t dataset_id,
                                           uint64_t parent_ino,
                                           const uint64_t *gen,
                                           const uint8_t *name,
                                           uint8_t name_len, uint32_t mode,
                                           uint32_t uid, uint32_t gid,
                                           uint32_t child_mode_type,
                                           uint8_t child_dt_type,
                                           bool hold_open,
                                           uint64_t *out_child_ino,
                                           struct stm_inode_value *out_child_iv)
{
    stm_status s;
    FS_SWEPT(fs, dataset_id, s,
             fs_create_inode_and_link_once(fs, dataset_id, parent_ino, gen,
                                           name, name_len, mode, uid, gid,
                                           child_mode_type, child_dt_type,
                                           hold_open, out_child_ino,
                                           out_child_iv),
             true);
    return s;
}

static stm_status fs_create_file(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t parent_ino, const uint64_t *gen,
                                 const uint8_t *name, uint8_t name_len,
                                 uint32_t mode, uint32_t uid, uint32_t gid,
                                 bool hold_open,
                                 uint64_t *out_child_ino,
                                 struct stm_inode_value *out_child_iv)
{
    if (!fs || !out_child_ino) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || parent_ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(parent_ino)) return STM_EROFS;  /* 9.7-impl-5 */
    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;
    /* Caller's S_IFMT bits must be 0 or S_IFREG; any other type is a
     * mode/API mismatch. */
    uint32_t mtype = mode & (uint32_t)S_IFMT;
    if (mtype != 0u && mtype != (uint32_t)S_IFREG) return STM_EINVAL;
    *out_child_ino = 0;
    return fs_create_inode_and_link(fs, dataset_id, parent_ino, gen,
                                       name, name_len, mode, uid, gid,
                                       (uint32_t)S_IFREG, STM_DT_REG,
                                       hold_open, out_child_ino, out_child_iv);
}

/* P8-POSIX-7a-anon: stm_fs_create_anon — Linux O_TMPFILE shape.
 * Allocates an orphan inode (nlink=0 + STM_INO_FLAG_ORPHAN) and
 * does NOT install any dirent. The orphan persists until explicitly
 * materialized via stm_fs_linkat_anon or freed via stm_fs_unlink_anon.
 * Composes inode.tla::AllocAnon. */
/* P9-9P-1a: initialize a dataset's root inode. Allocates the
 * dataset's first inode (which the allocator returns as ino=1)
 * with mode S_IFDIR | (mode & 0777). Refuses if the dataset
 * already has an inode at ino=1 (returns STM_EEXIST). The 9P
 * server's Tattach handler binds the connection's root fid to
 * (dataset_id, 1); this wrapper closes the bootstrap gap.
 * Caller holds fs->global EX. `half_made`: the dataset may not be committed
 * as it stands, so a refusal is the caller's. */
static stm_status fs_init_dataset_root_locked(stm_fs *fs, uint64_t dataset_id,
                                              uint32_t mode, uint32_t uid,
                                              uint32_t gid, bool half_made)
{
    uint32_t effective_mode = (mode & 07777u) | (uint32_t)S_IFDIR;
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    const int fail = atomic_exchange(&fs->fail_new_root, (int)STM_OK);
    if (fail == (int)STM_ENOSPC) atomic_store(&fs->refuse_admits, 1u);
    else if (fail != (int)STM_OK) return (stm_status)fail;
#endif

    /* Refuse if dataset already has ino=1 — caller invoked twice or
     * the dataset was already initialized via the test seam. */
    struct stm_inode_value probe = {0};
    stm_status ps = stm_inode_lookup(iidx, dataset_id, /*ino=*/1u, &probe);
    if (ps == STM_OK) return STM_EEXIST;
    if (ps != STM_ENOENT) return ps;

    uint64_t new_ino = 0;
    /* The root's alloc and its stamp. */
    stm_status as = fs_claim_ns(fs, dataset_id, 2u, 0u);
    if (as == STM_OK) as = half_made ? fs_admit_ask(fs) : fs_admit(fs);
    if (as != STM_OK) return as;
    /* Under fs->global EX, which no reclaim runs beside: no txn span. */
    as = (stm_inode_alloc)(iidx, dataset_id, effective_mode,
                           uid, gid, &new_ino);
    if (as != STM_OK) return as;
    /* Allocator state on a fresh dataset MUST yield ino=1. If not,
     * the dataset was non-fresh in a way the EEXIST probe missed
     * (e.g., ino=2 exists but ino=1 doesn't — pathological). */
    if (new_ino != 1u) return STM_ECORRUPT;

    /* Stamp creation timestamps + persist (mirrors stm_fs_create_anon
     * + the regular create-stamp shape). */
    struct stm_inode_value iv = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, new_ino, &iv);
    if (ls == STM_OK) {
        fs_stamp_create_times(&iv);
        (void)stm_inode_set(iidx, dataset_id, new_ino, &iv);
    }
    return STM_OK;
}

stm_status stm_fs_init_dataset_root(stm_fs *fs, uint64_t dataset_id,
                                       uint32_t mode, uint32_t uid,
                                       uint32_t gid,
                                       uint64_t *out_root_ino)
{
    /* Uniform out-param contract: zero-init BEFORE arg validation. */
    if (out_root_ino) *out_root_ino = 0;
    if (!fs || !out_root_ino) return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    if (dataset_id == 0u) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    const stm_status s = fs_init_dataset_root_locked(fs, dataset_id, mode, uid, gid,
                                                     false);
    stm_rwlock_unlock(&fs->global);
    if (s == STM_OK) *out_root_ino = 1u;
    return s;
}

/* An anonymous create that fails tells nobody the ino, so what its free
 * could not take is the sweep's, not a creator's: `gen`, the incarnation it
 * made. Freed, the number may be another creator's by now. */
static void fs_anon_abandon(stm_fs *fs, stm_inode_index *iidx,
                            uint64_t dataset_id, uint64_t ino, uint64_t gen)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->anon_abandon_hook)
        fs->anon_abandon_hook(ino, gen, fs->anon_abandon_hook_arg);
#else
    (void)fs;
#endif
    if (stm_inode_anon_release(iidx, dataset_id, ino, gen))
        stm_inode_left_add(iidx, dataset_id, ino, 0u, 0u);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
void stm_fs_set_anon_abandon_hook_for_test(stm_fs *fs,
                                           stm_fs_anon_abandon_hook fn,
                                           void *arg)
{
    fs->anon_abandon_hook = fn;
    fs->anon_abandon_hook_arg = arg;
}
#endif

static stm_status fs_create_anon(stm_fs *fs, uint64_t dataset_id,
                                 uint32_t mode, uint32_t uid, uint32_t gid,
                                 uint64_t *out_child_ino)
{
    /* Uniform out-param contract: zero-init BEFORE arg validation. */
    if (out_child_ino) *out_child_ino = 0;
    if (!fs || !out_child_ino) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u) return STM_EINVAL;
    /* Same mode-bits contract as stm_fs_create_file. */
    uint32_t mtype = mode & (uint32_t)S_IFMT;
    if (mtype != 0u && mtype != (uint32_t)S_IFREG) return STM_EINVAL;
    uint32_t effective_mode = (mode & 07777u) | (uint32_t)S_IFREG;

    /* PARALLEL-3 impl-2: orphan-create is fundamentally just an
     * allocator action — no other inode is involved, and the new_ino
     * is unreachable to other writers until the caller publishes it.
     * SH is sufficient.
     *
     * R133 P2-1 (R133 close): defense-in-depth — also pin the
     * fresh new_ino across the stamp+set sequence. Matches the
     * design doc §3.4 posture used by every other CREATE-shape
     * port (fs_create_inode_and_link, stm_fs_symlink). No dirent
     * points to new_ino yet (fs_txn_pin_fresh says who can still
     * hold its pin); the pin keeps the per-
     * inode-mutex invariant uniform across the create surface so
     * a future feature that exposes new_ino mid-create (e.g., a
     * fid-bind hook for janus/9p before stamp completes) doesn't
     * become a latent race. */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    bool sealed_bytes = false;
    stm_status ss = fs_regular_bytes_sealed(fs, dataset_id, &sealed_bytes);
    if (ss != STM_OK) {
        fs_txn_unlock_global(fs, &tx);
        return ss;
    }

    /* The alloc, its stamp, and a failure's free. */
    ss = fs_claim_ns(fs, dataset_id, 3u, 0u);
    if (ss == STM_OK) ss = fs_txn_begin_claim(fs, &tx);
    if (ss != STM_OK) {
        fs_txn_unlock_global(fs, &tx);
        return ss;
    }
    uint64_t new_ino = 0;
    stm_status as = stm_inode_alloc_anon(iidx, dataset_id, effective_mode,
                                              uid, gid, &new_ino);
    if (as != STM_OK) {
        fs_txn_unlock_global(fs, &tx);
        return as;
    }

    uint64_t made = 0;                  /* ours until our hold ends */
    (void)stm_inode_anon_gen(iidx, dataset_id, new_ino, &made);

    /* Pin the freshly-allocated orphan inode (R133 P2-1). */
    stm_inode_handle *h_child = NULL;
    stm_status cp = fs_txn_pin_fresh(fs, &tx, iidx, dataset_id, new_ino,
                                     &h_child, 0u, NULL, NULL, NULL);
    if (cp != STM_OK) {
        fs_rollback_inode_free_tx(fs, &tx, iidx, dataset_id, new_ino);
        fs_anon_abandon(fs, iidx, dataset_id, new_ino, made);
        fs_txn_unlock_global(fs, &tx);
        return cp;
    }

    /* Stamp creation timestamps + persist. The fresh-allocated record
     * is read back, stamped, and committed via stm_inode_set so the
     * post-create state is consistent (mirrors the regular
     * fs_create_inode_and_link's create-stamp shape). */
    struct stm_inode_value iv = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, new_ino, &iv);
    if (ls == STM_OK) {
        fs_stamp_create_times(&iv);
        /* Should this set fail, the file stays INLINE, and its first
         * write cuts it over. */
        if (sealed_bytes) fs_iv_make_extent(&iv);
        /* stm_inode_set's writer-side guards exempt orphan records
         * (ORPHAN flag set + nlink=0) from the FREED⇔nlink≥1 check —
         * see the inode.c R71 P1-1 / P8-POSIX-7a-anon symmetry. */
        (void)stm_inode_set(iidx, dataset_id, new_ino, &iv);
    }
    /* An unreadable record gives no gen: drop as for a reuse. */
    stm_status xd = fs_clean_reused_ino_locked(
        fs, &tx, dataset_id, new_ino,
        ls == STM_OK ? stm_load_le64(iv.si_gen) : UINT64_MAX);
    if (xd != STM_OK) {
        /* Freed here, span or no span: left to a sweep it would be the one
         * this op runs for want of room, which would then find itself worth
         * another try, with the same ino and the same records. */
        if (fs_free_injected_failure(fs) == STM_OK)
            fs_rollback_inode_free_tx(fs, &tx, iidx, dataset_id, new_ino);
        fs_anon_abandon(fs, iidx, dataset_id, new_ino, made);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return xd;
    }

    *out_child_ino = new_ino;
    stm_inode_unpin(iidx, h_child);
    fs_txn_unlock_global(fs, &tx);
    return STM_OK;
}

/* P8-POSIX-7a-anon: stm_fs_linkat_anon — materialize an orphan inode
 * by installing the first dirent + flipping nlink 0→1 + clearing the
 * ORPHAN flag. Composes inode.tla::Materialize. */
static stm_status fs_linkat_anon(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t ino,
                                 uint64_t parent_ino,
                                 const uint8_t *name, uint8_t name_len)
{
    if (!fs || !name) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u || parent_ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5: refuse if either target is a snap-view inode. */
    if (fs_ino_is_synth(ino) || fs_ino_is_synth(parent_ino)) return STM_EROFS;
    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;

    /* PARALLEL-3 impl-2: 2-inode op (parent + existing orphan). Both
     * ids known upfront — use sorted pin to prevent the 2-cycle
     * deadlock with a concurrent linkat_anon on the swapped pair. */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    /* Refuse the degenerate ino == parent_ino case BEFORE pin_two
     * (which refuses it with STM_EINVAL anyway — keep the message
     * surface stable). */
    if (ino == parent_ino) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    stm_inode_handle *h_parent = NULL;
    stm_inode_handle *h_child  = NULL;
    stm_status ps2 = stm_inode_pin_two(iidx, dataset_id, parent_ino,
                                            dataset_id, ino,
                                            &h_parent, &h_child);
    if (ps2 != STM_OK) {
        fs_txn_unlock_global(fs, &tx);
        return ps2;
    }

    /* Validate parent is a directory. */
    struct stm_inode_value pv = {0};
    stm_status ps = fs_load_parent_dir(iidx, dataset_id, parent_ino, &pv);
    if (ps != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return ps;
    }

    /* Validate target inode exists + is in orphan state. The detailed
     * check happens inside stm_inode_materialize (which returns
     * STM_ENOENT if not found, STM_EINVAL if not orphan); we look up
     * here too for the dirent_alloc gen + child_type. */
    struct stm_inode_value iv = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
    if (ls != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return ls;
    }
    uint32_t flags = stm_load_le32(iv.si_flags);
    uint64_t child_gen = stm_load_le64(iv.si_gen);
    /* Its creator's to name, and nobody else's: a file whose last name went
     * gets no new one, and that may be a directory. */
    uint64_t made = 0;
    if (!(flags & STM_INO_FLAG_ORPHAN) ||
        !stm_inode_anon_gen(iidx, dataset_id, ino, &made) ||
        made != child_gen) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    /* Two-step atomicity: install the dirent FIRST (so a failed
     * dirent_alloc leaves the orphan unchanged + caller can retry).
     * On dirent_alloc success, materialize the inode (cannot fail
     * under our pin per R76 P3-1 / R78 P3-1 lock-posture argument).
     * On a hypothetical post-materialize-rollback we'd need to undo
     * the dirent — but materialize is provably infallible here (no
     * gen / nlink / FREED race), so no rollback path needed. */
    /* The name, the materialize (or a failure's unlink of the name), the
     * stamp, and the parent's stamp. */
    stm_status cl = fs_claim_ns(fs, dataset_id,
                                3u + fs_dirent_alloc_puts(fs, dataset_id,
                                                          parent_ino, name,
                                                          name_len),
                                0u);
    if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    if (cl != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    stm_status das = stm_dirent_alloc(didx, dataset_id, parent_ino,
                                          name, name_len,
                                          ino, child_gen, STM_DT_REG);
    if (das != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return das;
    }
    stm_status ms = stm_inode_materialize(iidx, dataset_id, ino);
    if (ms != STM_OK) {
        /* Defense-in-depth — best-effort rollback (should never fire). */
        (void)stm_dirent_unlink_bounded(didx, dataset_id, parent_ino,
                                        name, name_len, 0u);
        fs_mark_wedged_locked(fs);
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return ms;
    }

    /* Stamp ctime on the now-linked inode (the materialization is a
     * metadata change). Read back since materialize mutates si_flags
     * + si_nlink. */
    struct stm_inode_value iv2 = {0};
    stm_status ls2 = stm_inode_lookup(iidx, dataset_id, ino, &iv2);
    if (ls2 == STM_OK) {
        fs_stamp_ctime_now(&iv2);
        (void)stm_inode_set(iidx, dataset_id, ino, &iv2);
    }
    fs_stamp_parent_dir_locked(iidx, dataset_id, parent_ino, &pv);

    stm_inode_unpin(iidx, h_parent);
    stm_inode_unpin(iidx, h_child);
    fs_txn_unlock_global(fs, &tx);
    return STM_OK;
}

/* The records a step takes from an orphan: the first *n of one kind, in key
 * order. */
typedef struct {
    enum { FS_STEP_XATTR, FS_STEP_DIRENT, FS_STEP_EXTENT } kind;
    size_t n;                   /* 0: none is keyed to it */
} fs_orphan_part;

/* Claim the drop of at most `max` records keyed by orphan `ino` (its record
 * `iv`), with its own update. The range they lie in is one, so their reach
 * is its leaves: a drop of a thousand records in ten leaves claims ten.
 * Caller holds the inode's pin and fs->txn exclusive, so both stand until
 * it lets the lock go or commits. */
static stm_status fs_claim_orphan_part(stm_fs *fs, uint64_t ds, uint64_t ino,
                                       const struct stm_inode_value *iv,
                                       size_t max, fs_orphan_part *p)
{
    _Static_assert(STM_XATTR_RECORD_KEY_BYTES == STM_EXTENT_RECORD_KEY_BYTES &&
                   STM_DIRENT_RECORD_KEY_BYTES == STM_EXTENT_RECORD_KEY_BYTES,
                   "one buffer holds any of the three keys");
    uint8_t lo[STM_EXTENT_RECORD_KEY_BYTES], hi[STM_EXTENT_RECORD_KEY_BYTES];
    const uint32_t fmt = stm_load_le32(iv->si_mode) & (uint32_t)S_IFMT;
    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    *p = (fs_orphan_part){ .kind = FS_STEP_XATTR };
    stm_status s = xidx ? stm_xattr_some_keys(xidx, ds, ino, max, lo, hi, &p->n)
                        : STM_EINVAL;
    if (s == STM_OK && p->n == 0u && fmt == (uint32_t)S_IFDIR) {
        stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
        p->kind = FS_STEP_DIRENT;
        s = didx ? stm_dirent_some_keys(didx, ds, ino, max, lo, hi, &p->n)
                 : STM_EINVAL;
    }
    if (s == STM_OK && p->n == 0u && fmt == (uint32_t)S_IFREG &&
        iv->si_data_kind == STM_DATA_EXTENT) {
        stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
        p->kind = FS_STEP_EXTENT;
        s = eidx ? stm_extent_some_keys(eidx, ds, ino, max, lo, hi, &p->n)
                 : STM_EINVAL;
    }
    if (s != STM_OK || p->n == 0u) return s;

    stm_dataset_index *dsx = stm_sync_dataset_index(fs->sync);
    stm_btree_engine *eng = NULL;
    uint64_t leaves = 0;
    if (!dsx) return STM_EINVAL;
    s = stm_dataset_index_get_engine(dsx, ds, &eng);
    if (s == STM_OK)
        s = stm_btree_engine_leaves_in_range(eng, lo, sizeof lo, hi, sizeof hi,
                                             p->n, &leaves);
    if (s != STM_OK) return s;
    stm_btree_engine_claim c = {
        .puts = 1u, .put_bytes = FS_NS_PUT_BYTES, .dels = p->n,
        .reach = leaves != 0u ? leaves + 1u : 0u,
    };
    s = fs_claim(fs, ds, &c);
    if (s == STM_OK && p->kind == FS_STEP_EXTENT) {
        fs_ext_claim x = { .ds = ds, .ino = ino, .drops = p->n };
        s = fs_claim_ext(fs, x);
    }
    return s;
}

/* Drop at most `max` of the records of an orphan the pool has no room to free
 * whole, *out_n of them (0: it has none): as many as fit this epoch, or one
 * that holds nothing else, halving until they do. It
 * has no name and nobody holds it, so nobody can miss them, and one a crash
 * leaves with fewer is an orphan still, which the next scan lists. Its own
 * record goes last, in the free. STM_ENOSPC: not even one fits such an epoch, and
 * the orphan is as it was.
 * Caller holds fs->global SH, the pin, and no span; what it claimed before is
 * dropped. */
static stm_status fs_orphan_step(stm_fs *fs, stm_inode_index *iidx,
                                 uint64_t ds, uint64_t ino,
                                 const uint64_t *creator,
                                 const struct stm_inode_value *iv, size_t max,
                                 size_t *out_n)
{
    fs_txn tx = {0};
    fs_orphan_part p = { .n = 0 };
    stm_status s;
    *out_n = 0;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->orphan_free_hook) {
        s = fs->orphan_free_hook(ino, fs->orphan_free_hook_arg);
        if (s != STM_OK) return s;
    }
#endif
    fs_press_lock(fs);
    fs_admit_reread(fs);
    bool fresh = fs_admit_idle(fs);     /* this epoch holds nothing else */
    for (;;) {
        fs_claim_restart(fs);
        s = fs_claim_orphan_part(fs, ds, ino, iv, max, &p);
        if (s != STM_OK || p.n == 0u) break;
        s = fs_admit_ask(fs);
        if (s != STM_ENOSPC) break;
        if (!fresh) {
            s = fs_press_commit(fs);
            if (s != STM_OK) break;
            fresh = true;
        } else if (p.n == 1u) {
            break;
        } else {
            max = p.n / 2u;
        }
    }
    if (s != STM_OK || p.n == 0u) {
        stm_rwlock_unlock(&fs->txn);
        return s;
    }
    fs_txn_keep(&tx);
    s = stm_inode_orphan_doom(iidx, ds, ino, creator);
    if (s == STM_OK) {
        /* What a drain would still land for it goes too. */
        stm_dirty_buffer_drop_ino(fs->dirty_buffer, ds, ino);
        if (p.kind == FS_STEP_XATTR)
            s = stm_xattr_drop_some(stm_sync_xattr_index(fs->sync), ds, ino,
                                    p.n, out_n);
        else if (p.kind == FS_STEP_DIRENT)
            s = stm_dirent_drop_some(stm_sync_dirent_index(fs->sync), ds, ino,
                                     p.n, out_n);
        else
            s = stm_sync_drop_some(fs->sync, ds, ino, p.n, out_n);
        /* Room an op refused before this may find. */
        if (s == STM_OK) stm_inode_left_went(iidx);
    }
    fs_txn_end(fs, &tx);
    return s;
}

/* One try at freeing an orphan (fs_free_orphan): whole, or, with `commit`
 * and no room for that, one step of it, and then one after the other until it
 * has no records. *went: how many the last step dropped, 0 before the first;
 * how many this one did, 0 when the orphan is freed or this fails. After a
 * step its creator's hold has ended. */
static stm_status fs_free_orphan_try(stm_fs *fs, uint64_t dataset_id,
                                     uint64_t ino, const uint64_t *creator,
                                     bool commit, size_t *went)
{
    const size_t last = *went;
    *went = 0;
    FS_REFUSE_DAMAGED(fs, dataset_id);

    /* PARALLEL-3 impl-2: single-inode op (just the orphan). SH + pin. */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);
    fs_mark_if_shared(fs, dataset_id);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    stm_inode_handle *h = NULL;
    stm_status pp = stm_inode_pin(iidx, dataset_id, ino, &h);
    if (pp != STM_OK) {
        /* Gone, and maybe not over: an op refused for room asks no more once
         * the sweep that had it in hand says that it is freed. */
        if (pp == STM_ENOENT) stm_inode_pin_wait(iidx, dataset_id, ino);
        fs_txn_unlock_global(fs, &tx);
        return pp;
    }

    /* Validate the target is an orphan before freeing — a linked inode
     * goes with its last name. */
    struct stm_inode_value iv = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
    if (ls != STM_OK) {
        stm_inode_unpin(iidx, h);
        fs_txn_unlock_global(fs, &tx);
        return ls;
    }
    const uint64_t gen = stm_load_le64(iv.si_gen);
    stm_status os = creator && *creator != gen ? STM_ENOENT
        : !(stm_load_le32(iv.si_flags) & STM_INO_FLAG_ORPHAN) ? STM_EINVAL
        : !creator && stm_inode_is_held(iidx, dataset_id, ino, gen) ? STM_EBUSY
        : STM_OK;
    if (os != STM_OK) {
        stm_inode_unpin(iidx, h);
        fs_txn_unlock_global(fs, &tx);
        return os;
    }

    /* The records keyed by the ino go once it is freed, under its pin
     * (R128 P1-2); a free that fails keeps them with the orphan. */
    size_t e_claimed = 0;
    bool drops = false;
    stm_status cl = STM_OK;
    if (last != 0u)
        cl = fs_orphan_step(fs, iidx, dataset_id, ino, creator, &iv,
                            last <= SIZE_MAX / 2u ? last * 2u : SIZE_MAX, went);
    if (cl == STM_OK && *went == 0u) {
        cl = fs_claim_ns(fs, dataset_id, 1u, 1u);           /* free, retire */
        if (cl == STM_OK)
            cl = fs_claim_free_drops(fs, dataset_id, ino, &iv, &e_claimed,
                                     &drops);
        if (cl == STM_OK) cl = fs_txn_begin_claim_by(fs, &tx, commit);
        if (cl == STM_ENOSPC && commit && drops) {
            cl = fs_orphan_step(fs, iidx, dataset_id, ino, creator, &iv,
                                SIZE_MAX, went);
            /* No span is held: only a step that took some may go on. */
            if (cl == STM_OK && *went == 0u) cl = STM_ENOSPC;
        }
    }
    if (cl != STM_OK || *went != 0u) {
        stm_inode_unpin(iidx, h);
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    stm_status fs_free = fs_free_injected_failure(fs);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_free == STM_OK && fs->orphan_free_hook)
        fs_free = fs->orphan_free_hook(ino, fs->orphan_free_hook_arg);
#endif
    if (fs_free == STM_OK)
        fs_free = stm_inode_free_orphan(iidx, dataset_id, ino, creator);
    if (fs_free == STM_OK) {
        (void)fs_freed_inode_cleanup_locked(fs, dataset_id, ino, &iv,
                                            e_claimed);
        fs_retire_freed_ino_locked(fs, dataset_id, ino);
    }

    /* CF-4 C: no eager reclaim. The cleanup dropped this inode's
     * extents to PENDING (free_gen=current_gen); they return to FREE
     * lazily at the next commit's sweep, or on-demand via the
     * reserve-path reclaim-on-ENOSPC backstop (fs_reclaim_on_enospc_
     * locked). Pre-CF-4-C fired a double-commit here per orphan free;
     * that cost moved off this path onto the rare ENOSPC path. PENDING
     * is crash-safe (#791 reconcile rebuilds pending_head). */

    stm_inode_unpin(iidx, h);
    fs_txn_unlock_global(fs, &tx);
    return fs_free;
}

/* Free an orphan and what is keyed to it (inode.tla::FreeAnon): its last
 * close, the sweep, or with `creator`, the incarnation it made, the end of
 * an anonymous inode. STM_EBUSY: somebody holds it, and that hold's end
 * frees it. One whose records the pool has no room to drop at once goes a
 * few at a time, a commit between (fs_orphan_step); one that fails is an
 * orphan still, with what it had or less. Without `commit` one the pool has
 * no room for now fails, and costs no commit. Every step drops a record at
 * least, and the next one asks for twice as many. */
static stm_status fs_free_orphan(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t ino, const uint64_t *creator,
                                 bool commit)
{
    const bool made = creator != NULL;
    for (size_t went = 0;;) {
        stm_status s = fs_free_orphan_try(fs, dataset_id, ino, creator, commit,
                                          &went);
        /* A step ended the creator's hold: whoever takes the rest, a sweep or
         * somebody's last close, the creator's end of it is done. */
        if (made && !creator && !fs_free_stays(s)) s = STM_OK;
        if (s != STM_OK || went == 0u) return s;
        creator = NULL;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->orphan_step_hook) {
            s = fs->orphan_step_hook(ino, fs->orphan_step_hook_arg);
            if (s != STM_OK) return s;
        }
#endif
    }
}

static stm_status fs_unlink_anon(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t ino)
{
    if (!fs) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    uint64_t gen = 0;
    const bool made = stm_inode_anon_gen(iidx, dataset_id, ino, &gen);
    stm_status s = fs_free_orphan(fs, dataset_id, ino, made ? &gen : NULL,
                                  /*commit=*/true);
    if (made && fs_free_stays(s) &&
        !stm_inode_anon_gen(iidx, dataset_id, ino, &gen)) {
        /* A step ended the creator's hold, and the next one failed. */
        (void)fs_free_left(fs, dataset_id, ino);
        return STM_OK;
    }
    if (s != STM_EBUSY && s != STM_ENOENT && s != STM_EINVAL) return s;
    /* A rollback took it, or somebody else has it open: the creator's hold
     * ends all the same. Its last close is then the end of it, and one that
     * came in between left it to this free. */
    if (made) stm_inode_anon_release(iidx, dataset_id, ino, gen);
    if (s != STM_EBUSY) return s;
    if (made) (void)fs_free_left(fs, dataset_id, ino);
    return STM_OK;
}

static uint64_t fs_left_freed(stm_fs *fs)
{
    return fs ? stm_inode_left_freed(stm_sync_inode_index(fs->sync)) : 0u;
}

/* Whether a free that answered `s` leaves an orphan that is the sweep's:
 * not one that is gone, named, or somebody's, whose hold's end frees it. */
static bool fs_free_stays(stm_status s)
{
    return s != STM_OK && s != STM_ENOENT && s != STM_EINVAL && s != STM_EBUSY;
}

/* Free an orphan nobody is known to hold; one that stays is listed for a
 * later sweep. */
static stm_status fs_free_left(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    /* Both as it begins: what is freed meanwhile it may not have seen. */
    const uint64_t tick = stm_inode_left_tick(iidx);
    const uint64_t epoch = fs_admit_epoch(fs);
    stm_status s = fs_free_orphan(fs, ds, ino, NULL, /*commit=*/true);
    if (fs_free_stays(s))
        stm_inode_left_add(iidx, ds, ino, tick,
                           s == STM_ENOSPC ? epoch : 0u);
    return s;
}

/* The orphans a crash, or a free that failed, left in dataset `ds`
 * (inode.h stm_inode_left_next), a few after each create, unlink and
 * rename in it: never at a mount, nor for another dataset's op, because
 * the head of a dataset that only receives must not change by itself.
 * That sweep commits to free an orphan once, and tries it once an epoch:
 * beside one the pool has no room to free, every op would do both.
 * Any op of a client the pool had no room for (`s` STM_ENOSPC) looks for
 * them first if nothing in the dataset has yet, and is worth another try
 * when this returns true: a few small ones may give back no whole node, so
 * it goes on until it fits or a sweep frees none. Such a sweep was offered
 * every orphan there was, or FS_SWEEP_FULL that stayed; the next op's goes
 * on past those.
 * Many ops are refused at once where one large orphan holds the room: what
 * another's sweep frees meanwhile is worth a try too, the ones it has in
 * hand (this free of them waits for that) and those since the op began
 * (`freed`, fs_left_freed before it; specs/left_two.tla). A file whose last
 * close still runs is not: that close has not answered. A client that sent
 * the close first and did not wait is owed that room all the same, and its
 * connection sees to that (stratumd's fs_pool.c pool_handle).
 * Called with no lock held and no span. */
static bool fs_sweep_after(stm_fs *fs, uint64_t ds, stm_status s,
                           uint64_t freed)
{
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    stm_inode_left_sweep sw = { .full = s == STM_ENOSPC };
    if (!iidx || (!sw.full && !stm_inode_left_any(iidx))) return false;
    sw.epoch = fs_admit_epoch(fs);
    unsigned went = 0, stayed = 0, seen = 0;
    while (sw.full ? went < FS_SWEEP_FULL && stayed < FS_SWEEP_FULL
                   : seen < FS_SWEEP_EACH) {
        uint64_t ino = 0;
        stm_rwlock_rdlock(&fs->global);         /* for its scans */
        stm_status ls = stm_inode_left_next(iidx, ds, &sw, &ino);
        stm_rwlock_unlock(&fs->global);
        if (ls != STM_OK || ino == 0u) break;
        const bool commit = sw.full || !sw.added;
        const uint64_t epoch = fs_admit_epoch(fs);
        stm_status fr = fs_free_orphan(fs, ds, ino, NULL, commit);
        const bool stays = fs_free_stays(fr);
        const bool gone = !stays && fr != STM_EBUSY;    /* now, or before */
        stm_inode_left_settle(iidx, &sw,
                              gone     ? STM_INODE_LEFT_GONE
                              : !stays ? STM_INODE_LEFT_PASSED
                              : commit ? STM_INODE_LEFT_STAYS
                                       : STM_INODE_LEFT_LATER,
                              fr == STM_ENOSPC ? epoch : 0u);
        seen++;
        stayed += stays;
        went += gone;
    }
    return sw.full && stm_inode_left_freed(iidx) != freed;
}

stm_status stm_fs_open_ref(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           uint64_t gen, struct stm_inode_value *out_value)
{
    if (!fs || !out_value) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) {
        /* A snapshot's file is nobody's to unlink. */
        stm_status ss = stm_fs_stat(fs, dataset_id, ino, out_value);
        if (ss == STM_OK && stm_load_le64(out_value->si_gen) != gen)
            ss = STM_ESTALE;
        return ss;
    }
    FS_GUARD_READ_LOCKLESS(fs);
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;
    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    stm_status s = stm_inode_open_ref(iidx, ebr, dataset_id, ino, gen,
                                      out_value);
    if (s != STM_ECORRUPT && s != STM_EBUSY) return s;
    /* R171 P1-1 SH-fallback (see stm_fs_stat). */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_READ(fs);
    s = stm_inode_open_ref_locked(iidx, dataset_id, ino, gen, out_value);
    stm_rwlock_unlock(&fs->global);
    return s;
}

bool stm_fs_never_writable(const stm_fs *fs, uint64_t ino)
{
    return fs && (atomic_load_explicit(&fs->read_only, memory_order_acquire) ||
                  fs_ino_is_synth(ino));
}

void stm_fs_open_unref(stm_fs *fs, uint64_t dataset_id, uint64_t ino)
{
    if (!fs) return;                    /* a snapshot's file has no count */
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (iidx && stm_inode_open_unref(iidx, fs_ebr_thread_current(),
                                     dataset_id, ino))
        (void)fs_free_left(fs, dataset_id, ino);
}

static stm_status fs_mkdir(stm_fs *fs, uint64_t dataset_id,
                           uint64_t parent_ino, const uint64_t *gen,
                           const uint8_t *name, uint8_t name_len,
                           uint32_t mode, uint32_t uid, uint32_t gid,
                           uint64_t *out_child_ino,
                           struct stm_inode_value *out_child_iv)
{
    if (!fs || !out_child_ino) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || parent_ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(parent_ino)) return STM_EROFS;  /* 9.7-impl-5 */
    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;
    uint32_t mtype = mode & (uint32_t)S_IFMT;
    if (mtype != 0u && mtype != (uint32_t)S_IFDIR) return STM_EINVAL;
    *out_child_ino = 0;
    return fs_create_inode_and_link(fs, dataset_id, parent_ino, gen,
                                       name, name_len, mode, uid, gid,
                                       (uint32_t)S_IFDIR, STM_DT_DIR,
                                       /*hold_open=*/false,
                                       out_child_ino, out_child_iv);
}

/* R128 P1-1 + P1-2: freed-inode cleanup. Drops the inode's xattrs, its
 * lock records, a directory's dirent records, the dirty_buffer entry for
 * (ds, ino) AND truncates the inode's extents to 0. Caller holds
 * fs->global SH, looked `cv` up before the free, has just freed the inode
 * (stm_inode_unlink's cascade or stm_inode_free) and still holds its
 * EXCLUSIVE pin.
 *
 * Each of those records is keyed by (dataset_id, ino) with no si_gen, so
 * one that outlived the free would surface on the inode reusing the slot:
 * a buffered range as a write into it, xattrs and extents as its own.
 * They go AFTER the free, so that no reader sees the inode alive without
 * them and a free that fails keeps them. Nothing re-creates one in
 * between: a write, a per-inode drain or a truncate needs this pin; a
 * lock acquire, setxattr and removexattr need fs->global EX; a
 * cross-inode drain under SH may turn the buffered ranges into extents,
 * which the truncate below drops (neither reads the inode). A create that
 * reuses the ino allocates it before it pins it, so it waits on this pin
 * and runs its own reuse cleanup after this one.
 *
 * Best-effort: a stm_sync_truncate failure leaks paddrs, and a failed
 * xattr drop is reported; the create that reuses the ino retries both.
 */
static bool fs_freed_inode_cleanup_locked(stm_fs *fs,
                                          uint64_t dataset_id,
                                          uint64_t ino,
                                          const struct stm_inode_value *cv,
                                          size_t e_claimed)
{
    if (!cv) return false;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->free_cleanup_hook)
        fs->free_cleanup_hook(dataset_id, ino, fs->free_cleanup_hook_arg);
#endif
    /* xattr records are keyed by (ds, ino) alone, so any left here would
     * surface on whichever inode reuses the slot. A failure is reported
     * and left to the create that reuses the ino, which drops them again
     * and refuses if it cannot (fs_clean_reused_ino_locked). */
    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    stm_status xs = xidx ? stm_xattr_drop_for_ino(xidx, dataset_id, ino, NULL)
                         : STM_EINVAL;
    if (xs != STM_OK) {
        fprintf(stderr,
                "STRATUM-FS: could not drop the xattrs of freed inode "
                "ds=%llu ino=%llu (status %d); a create that reuses it "
                "drops them first\n",
                (unsigned long long)dataset_id, (unsigned long long)ino,
                (int)xs);
    }
    /* Advisory lock records are keyed by (ds, ino) alone as well. Every
     * fid that took one answers ESTALE once the inode is freed, so none
     * could release it, and it would refuse locks on the next tenant. */
    (void)stm_lock_release_ino(fs->locks, dataset_id, ino);
    uint32_t cmode = stm_load_le32(cv->si_mode);
    if ((cmode & (uint32_t)S_IFMT) == (uint32_t)S_IFDIR) {
        /* An empty directory still holds the tombstones of its former
         * entries and any whiteouts (readdir lists those), keyed by its
         * ino alone: a directory reusing the slot would inherit them.
         * Best-effort, as for rmdir since R73 P2-1: the create that
         * reuses the ino drops them again and refuses if it cannot. */
        stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
        if (didx) (void)stm_dirent_drop_for_dir(didx, dataset_id, ino, NULL);
        return false;
    }
    bool is_reg = ((cmode & (uint32_t)S_IFMT) == (uint32_t)S_IFREG);
    bool is_extent = (cv->si_data_kind == STM_DATA_EXTENT);
    if (is_reg && is_extent) {
        stm_dirty_buffer_drop_ino(fs->dirty_buffer, dataset_id, ino);
        /* The op claimed the records as they stood before its span; a
         * peer's drain may have landed more since, and none can land
         * now (the drop waited out any drain under the buffer's lock). */
        stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
        size_t e = 0;
        stm_status cs = eidx ? stm_extent_count_for_ino(eidx, dataset_id,
                                                        ino, &e)
                             : STM_EINVAL;
        if (cs == STM_OK && e > e_claimed) {
            fs_ext_claim x = { .ds = dataset_id, .ino = ino,
                               .dels = e - e_claimed,
                               .drops = e - e_claimed };
            cs = fs_claim_ext(fs, x);
            if (cs == STM_OK) cs = fs_admit_in_span(fs);
        }
        if (cs != STM_OK) {
            fprintf(stderr,
                    "STRATUM-FS: could not drop the extents of freed inode "
                    "ds=%llu ino=%llu (status %d); a create that reuses it "
                    "drops them first\n",
                    (unsigned long long)dataset_id, (unsigned long long)ino,
                    (int)cs);
            return false;
        }
        (void)stm_sync_truncate(fs->sync, dataset_id, ino, /*new_size=*/0u,
                                NULL);
        return true;
    }
    return false;
}

/* Whether no xattr, dirent or extent record is keyed to freed inode
 * `ino` -- what a create reusing it would clear
 * (fs_clean_reused_ino_locked). False when a count cannot be read. The
 * extents of a file whose drop was refused can be many, and a surplus
 * record is looked at again on later frees, so they are counted to one.
 * Caller holds the ino's pin. */
static bool fs_freed_ino_unkeyed(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (!xidx || !didx || !eidx) return false;
    size_t nx = 1, nd = 1, ne = 1;
    if (stm_xattr_records_for_ino(xidx, ds, ino, &nx) != STM_OK ||
        stm_dirent_records_for_dir(didx, ds, ino, &nd) != STM_OK ||
        stm_extent_count_for_ino_upto(eidx, ds, ino, 1u, &ne) != STM_OK)
        return false;
    return nx == 0u && nd == 0u && ne == 0u;
}

/* Vote 190: the reserve follows the live inodes down. While the dataset
 * holds more FREED records than its share, a free retires one more than
 * its own (stm_inode_freed_surplus): a record kept while the dataset was
 * larger would otherwise hold its space until that dataset creates
 * again, and emptied datasets would add up against the pool. Under the
 * record's pin, which a create reusing the ino waits for, and only once
 * nothing is keyed to it. Its delete is admitted on its own and skipped,
 * claim and all, when the epoch has no room for it: the op's own claims
 * cover what it must write, and this one can wait for the next free.
 * Caller holds the freed ino's pin (skipped here). */
static void fs_retire_surplus_locked(stm_fs *fs, uint64_t ds,
                                     uint64_t freed_ino)
{
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return;
    uint64_t v = 0;
    if (stm_inode_freed_surplus(iidx, ds, freed_ino, &v) != STM_OK ||
        v == 0u)
        return;
    stm_inode_handle *h = NULL;
    if (stm_inode_pin_freed_try(iidx, ds, v, &h) != STM_OK) return;
    if (fs_freed_ino_unkeyed(fs, ds, v)) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->surplus_hook) fs->surplus_hook(ds, v, fs->surplus_hook_arg);
#endif
        /* No caller admits again after this today; the restore keeps a
         * later admission in the op from carrying the refused delete. */
        fs_op_claim *oc = fs_claim_mine(fs);
        fs_op_claim keep = *oc;
        stm_status cs = fs_claim_ns(fs, ds, 0u, 1u);
        if (cs == STM_OK) cs = fs_admit_in_span(fs);
        if (cs == STM_OK) (void)stm_inode_retire(iidx, ds, v);
        else *oc = keep;
    }
    stm_inode_unpin(iidx, h);
}

/* Vote 186 (OPEN-BUGS (bw)): retire freed inode `ino` once nothing is
 * keyed to it any more. A cleanup that left any keeps the FREED record,
 * so the create that reuses the ino still clears them; a retire that
 * fails does the same. Its delete spends the claim the op made for the
 * survivor's stamp, which a freed inode does not get (fs_admit_check),
 * or its own. Then one surplus record, as the reserve shrinks. Caller
 * holds the ino's pin. */
static void fs_retire_freed_ino_locked(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->retire_off) return;
#endif
    if (fs_freed_ino_unkeyed(fs, ds, ino))
        (void)stm_inode_retire(iidx, ds, ino);
    fs_retire_surplus_locked(fs, ds, ino);
}

/* Whether taking a name from inode `ino` (its record `cv`, under its
 * exclusive pin) is to free it: the last one, and nobody has it open. The
 * op claims a free's drops only then, so an answer that no longer holds
 * when the record is written leaves an orphan (stm_inode_unlink_open). */
static bool fs_unlink_frees(stm_fs *fs, uint64_t ds, uint64_t ino,
                            const struct stm_inode_value *cv)
{
    const bool frees = stm_load_le32(cv->si_nlink) <= 1u &&
        !stm_inode_is_held(stm_sync_inode_index(fs->sync), ds, ino,
                           stm_load_le64(cv->si_gen));
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->unlink_judged_hook)
        fs->unlink_judged_hook(ds, ino, frees, fs->unlink_judged_hook_arg);
#endif
    return frees;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
void stm_fs_set_unlink_judged_hook_for_test(stm_fs *fs,
                                            stm_fs_unlink_judged_hook fn,
                                            void *arg)
{
    fs->unlink_judged_hook = fn;
    fs->unlink_judged_hook_arg = arg;
}
#endif

/* Claim what freeing inode `ino` (its record `cv`) drops: its xattrs, a
 * directory's dirent records, a regular file's extents as they stand
 * (*out_e; the cleanup claims any a drain adds before it runs). *out_any:
 * there are some. Caller holds the inode's exclusive pin, which holds the
 * first two still. */
static stm_status fs_claim_free_drops(stm_fs *fs, uint64_t ds, uint64_t ino,
                                      const struct stm_inode_value *cv,
                                      size_t *out_e, bool *out_any)
{
    *out_e = 0;
    *out_any = false;
    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    if (!xidx) return STM_EINVAL;
    size_t nx = 0;
    stm_status s = stm_xattr_records_for_ino(xidx, ds, ino, &nx);
    if (s == STM_OK && nx != 0u) fs_claim_xattrs_gone(fs, nx);
    uint32_t mode = stm_load_le32(cv->si_mode);
    if (s == STM_OK && (mode & (uint32_t)S_IFMT) == (uint32_t)S_IFDIR) {
        stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
        size_t nd = 0;
        s = didx ? stm_dirent_records_for_dir(didx, ds, ino, &nd)
                 : STM_EINVAL;
        nx = (size_t)fs_sat_add(nx, nd);
    }
    if (s == STM_OK && nx != 0u) s = fs_claim_ns(fs, ds, 0u, nx);
    *out_any = nx != 0u;
    if (s == STM_OK && (mode & (uint32_t)S_IFMT) == (uint32_t)S_IFREG &&
        cv->si_data_kind == STM_DATA_EXTENT) {
        stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
        size_t ne = 0;
        s = eidx ? stm_extent_count_for_ino(eidx, ds, ino, &ne) : STM_EINVAL;
        if (s == STM_OK && ne != 0u) {
            fs_ext_claim x = { .ds = ds, .ino = ino, .dels = ne, .drops = ne };
            s = fs_claim_ext(fs, x);
            *out_e = ne;
            *out_any = true;
        }
    }
    return s;
}

/* One round of giving PENDING data blocks back to the free set: a commit that
 * sweeps some, or, where the frees were not durable yet, the one after it
 * (allocator.tla: strictly less). A sweep takes as many as it has metadata nodes
 * for, so where that area is nearly full a round is not all of them. The second
 * comes also where the first had no room for a step of what deleted snapshots owe:
 * its epoch is empty, so it has. *swept: the blocks. The caller holds fs->global
 * and, under SH, fs->txn exclusive.
 *
 * R154 P1-1: `true` = the fs MUST be wedged. A failed stm_sync_commit is
 * crash-equivalent: its abort drops the engines' trees in RAM, and one more
 * commit would write the trees of before the frees while the extents are given
 * back. So it stops at the first that fails, and the caller wedges in place
 * (fs_mark_wedged_locked) before it releases anything. */
static bool fs_post_inode_free_reclaim_locked(stm_fs *fs, uint64_t *swept)
{
    const uint64_t before = stm_sync_swept_blocks(fs->sync);
    const uint64_t steps  = fs->lists_steps;
    for (unsigned k = 0; k < 2u; k++) {
        if (fs_sync_commit(fs) != STM_OK) return true;
        *swept = stm_sync_swept_blocks(fs->sync) - before;
        if (*swept != 0u && (!fs_lists_owe(fs) || fs->lists_steps != steps)) break;
    }
    return false;
}


/* Whether a round would give blocks back: some freed by generation `by` wait for a
 * sweep, deleted snapshots owe some, or a chunk without a reference holds some
 * still, which the round's first commit makes pending.
 *
 * To a try that a device had no room for (`full`) all that is worth a commit which a
 * record had named: such blocks have their room on the device, and an overwrite there
 * lives on what the last one freed. A chunk without a reference is of that kind where it
 * is older than this generation: every commit takes out those it finds, so the last one
 * found it referred to. A reservation given up is not, nor a chunk of this generation: the
 * try may have left them there itself. The commit would write to the full device for
 * them, and one that fails wedges the fs, as one for the others still can. */
static bool fs_reclaim_due(stm_fs *fs, uint64_t by, bool full)
{
    const uint64_t waits = full ? stm_sync_pending_named_by(fs->sync, by)
                                : stm_sync_pending_freed_by(fs->sync, by);
    if (waits != 0u || fs_lists_owe(fs)) return true;
    const stm_cas_index *cold = stm_sync_cas_index(fs->sync);
    return (full ? stm_cas_unreferenced_before(cold, stm_sync_current_gen(fs->sync))
                 : stm_cas_unreferenced(cold)) != 0u;
}

/* CF-4 C: the reclaim-on-ENOSPC backstop (cf-4c-design.md §4.2). A data-
 * block reserve that returned STM_ENOSPC may be able to recover space: an
 * unlink / truncate-shrink / overwrite deferred its freed blocks to
 * PENDING, and the sweep that returns them to FREE runs at commit. Run a
 * round of it (fs_post_inode_free_reclaim_locked), then tell the caller to
 * try its reserve again: it waits for no more rounds than it needs.
 *
 * Returns true iff the caller should RETRY: also with nothing PENDING when
 * another op committed after `since`, taken before the refused try
 * (fs_since_now): of two writers refused together, the reclaim of one
 * makes the room of both, also where that one's commit still runs: it has
 * swept, so nothing is PENDING, and it is waited for. A drain that fails is worth
 * the try for the charges it gave back, and commits nothing; *why (or NULL) is what
 * a round's failed with. On a failed
 * reclaim commit (crash-equivalent per R154: the engine three-phase abort
 * drops the in-memory tree), it wedges in place (fs_mark_wedged_locked)
 * and returns false -- the fs is going down; the caller propagates the
 * STM_ENOSPC (or the reserve's own error) and every subsequent op sees
 * STM_EWEDGED.
 * Its caller passed its wedge check before the reclaim ran, so a wedge
 * another op raised since then is not seen here: the sync's latch
 * (stm_sync_mark_wedged) makes these commits refuse instead.
 *
 * With nothing due it first writes out what peers have buffered, once per loop
 * of tries: the blocks those bytes replace are in use until then, and they hold
 * more room than their drain takes (fs_drain_room_once, as each round's drain).
 *
 * It ends: *due, FS_DUE_ALL before an op's first round, is that round's
 * generation while a run freed by then waits for a sweep that no hold keeps,
 * and 0 once there is none. What others free later does not count, and a sweep
 * goes on where the last one stopped. What deleted snapshots owe is due too, step
 * by step, and what each step frees: *due goes on to the last step's generation.
 * No snapshot is deleted meanwhile, and what is owed keeps no round due that took no
 * step: every round has room for one, so it failed, and what others free would
 * have the op wait for ever. A try refused with nothing due any more met a pool that is
 * full, or a device that is (fs_reclaim_due) -> STM_ENOSPC.
 *
 * Its commits run under whatever fs->global mode the caller holds
 * (SH for the per-inode write/truncate/flush paths, EX for commit). Under
 * SH other ops run beside it, so it commits only between their spans of
 * fs->txn: it takes txn exclusive, which waits out every writer's
 * {insert; iset} span and every namespace op's mutations and holds off
 * new ones. Caller holds fs->global and no txn span of its own. */
static bool fs_reclaim_on_enospc_locked(stm_fs *fs, fs_since since,
                                        uint64_t *due, stm_status *why)
{
    uint64_t by = *due;
    *due = 0;
    if (by == 0u) return false;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* Under the thread's own span neither lock below would ever come. */
    if (fs_txn_depth_here != 0u) abort();
#endif
    const bool full = stm_sync_device_full_here() != since.full;
    const bool flush = by == FS_DUE_ALL && !fs_reclaim_due(fs, by, full) &&
                       stm_sync_dirty_reserved(fs->sync) != 0u;
    /* No round after one that failed: its own drain would. */
    if (flush && fs_drain_room_once(fs) != STM_OK) return true;
    if (!fs_reclaim_due(fs, FS_DUE_ALL, full)) {
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->none_due_hook) fs->none_due_hook(fs->none_due_hook_arg);
#endif
        if (!fs_other_committed(fs, since)) return flush;
        /* That commit may have left what was freed beside it: due for one more
         * round, and nothing freed from here on. */
        if (by == FS_DUE_ALL) {
            by = stm_sync_current_gen(fs->sync);
            if (fs_reclaim_due(fs, by, full)) *due = by;
        }
        return true;
    }
    /* C-2-F2-audit F1: DRAIN-FIRST. stm_sync_commit persists the inode
     * index, so committing while the dirty buffer holds a transitioned
     * inode's bytes would make the kind=EXTENT flip durable WITHOUT its
     * extent -- a torn image (crash, or a commit#1-fails wedge whose
     * unmount skips the final flush, turns it into silent zeros INCLUDING
     * previously-committed inline content). Drain the buffer BEFORE the
     * round so the committed image is consistent. The RAW drain
     * (not fs_flush_*_locked) cannot re-enter reclaim -- its cb's ENOSPC
     * just propagates, keeping undrained ranges buffered (pop-on-success).
     * A drain that falls short leaves such bytes buffered, so no commit
     * follows it, as in fs_press_commit. The pool's reservation holds every
     * buffered block out of every other allocation, so the drain fits
     * unless the free blocks hold no run long enough, a device fails or
     * the charges undercount; committing over it was how 308 of 700
     * committed inline files read back as zeros. */
    /* R2-F1: the whole drain->commit sequence runs under txn WRLOCK,
     * excluding every writer's {insert; iset} two-step and every namespace
     * op's mutations (they RDLOCK it) -- else a PEER writer's transition
     * landing inside the ~20-100 ms commit window below makes its kind
     * flip durable without its RAM-only bytes (the R1-F1 tear via
     * concurrency), and a peer rename caught between its steps goes
     * durable half done. EX-mode callers of this function already exclude
     * both via fs->global; taking the wrlock there too is uncontended by
     * construction. */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->reclaim_hook) fs->reclaim_hook(false, fs->reclaim_hook_arg);
#endif
    stm_rwlock_wrlock(&fs->txn);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->reclaim_hook) fs->reclaim_hook(true, fs->reclaim_hook_arg);
#endif
    const stm_status predrain = fs_drain_room_once(fs);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    atomic_fetch_add_explicit(&fs->reclaim_drains, 1u, memory_order_relaxed);
#endif
    if (predrain != STM_OK) {
        stm_rwlock_unlock(&fs->txn);
        if (why) *why = predrain;
        return true;
    }
    uint64_t swept = 0;
    const uint64_t steps = fs->lists_steps;
    if (by == FS_DUE_ALL) by = stm_sync_current_gen(fs->sync);
    if (fs_post_inode_free_reclaim_locked(fs, &swept)) {
        fs_mark_wedged_locked(fs);
        stm_rwlock_unlock(&fs->txn);
        return false;
    }
    const bool stepped = fs->lists_steps != steps;
    if (stepped) by = fs->lists_step_gen;
    if ((swept != 0u && stm_sync_pending_freed_by(fs->sync, by) != 0u) ||
        (stepped && (stm_sync_pending_freed_by(fs->sync, by) != 0u ||
                     fs_lists_owe(fs))))
        *due = by;
    stm_rwlock_unlock(&fs->txn);
    return true;
}


/* Common path for unlink / rmdir. `expect_dir` selects the type
 * filter: true → child must be S_IFDIR (rmdir), false → child must
 * NOT be S_IFDIR (unlink). On the rmdir path the child must also be
 * empty (count_for_dir == 0). */
/* P9.5-PARALLEL-3 impl-2: bound retries for the TOCTOU re-validation
 * loop in fs_unlink_inode_and_dirent. Under high contention a racing
 * rename could repeatedly change which inode the dirent points at;
 * cap re-attempts to avoid livelock. 16 attempts is wildly conservative —
 * the canonical case completes on the first try. */
#define FS_UNLINK_MAX_ATTEMPTS  16

static stm_status fs_unlink_inode_and_dirent_once(stm_fs *fs,
                                                  uint64_t dataset_id,
                                                  uint64_t parent_ino,
                                                  const uint64_t *gen,
                                                  const uint8_t *name,
                                                  uint8_t name_len,
                                                  bool expect_dir,
                                                  uint64_t *out_big)
{
    *out_big = 0;
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);
    fs_mark_if_shared(fs, dataset_id);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    /* PARALLEL-3 impl-2 lookup-pin-reverify loop. We need to pin BOTH
     * parent AND child in ascending (ds, ino) order, but child_ino is
     * only discoverable via a dirent lookup. The pre-pin lookup is
     * advisory — between it and our pin, a concurrent writer (under
     * its own pin) could rename the entry to point elsewhere. We
     * therefore lookup-pin-reverify with bounded retries. */
    stm_inode_handle *h_parent = NULL;
    stm_inode_handle *h_child  = NULL;
    uint64_t child_ino = 0;
    uint64_t child_dgen = 0;            /* the dirent's, to give the name back */
    uint8_t  child_dtype = 0;
    struct stm_inode_value cv = {0};
    struct stm_inode_value pv = {0};    /* the parent, loaded under its pin */
    bool live = false;                  /* the name's, fs_name_live_locked */
    int attempts = 0;

    for (;;) {
        if (attempts++ >= FS_UNLINK_MAX_ATTEMPTS)
            return fs_refuse_unlock(fs, dataset_id, parent_ino, gen,
                                    parent_ino, NULL, STM_EAGAIN);

        /* Pre-pin lookup. */
        uint64_t observed_child = 0, observed_gen = 0;
        stm_status ds = stm_dirent_lookup(didx, dataset_id, parent_ino,
                                              name, name_len,
                                              &observed_child, &observed_gen,
                                              NULL);
        if (ds == STM_OK)
            ds = fs_name_live_locked(iidx, dataset_id, observed_child,
                                     observed_gen, &live, NULL);
        if (ds != STM_OK)       /* STM_ENOENT if not linked */
            return fs_refuse_unlock(fs, dataset_id, parent_ino, gen,
                                    parent_ino, NULL, ds);

        fs_name_read_gap(fs, dataset_id);
        /* Pin parent + child in ascending (ds, ino) order. A dead name's
         * inode is not its own (it may be freed), so only the parent. */
        stm_status ps = live
            ? stm_inode_pin_two(iidx, dataset_id, parent_ino,
                                dataset_id, observed_child,
                                &h_parent, &h_child)
            : stm_inode_pin(iidx, dataset_id, parent_ino, &h_parent);
        /* An inode freed since the read: read the name again; it may now
         * name no file, or another. */
        if (ps == STM_ENOENT) continue;
        if (ps != STM_OK)
            return fs_refuse_unlock(fs, dataset_id, parent_ino, gen,
                                    parent_ino, NULL, ps);

        /* Under the pins: the caller's directory, or none. */
        stm_status gs = fs_gen_check_locked(fs, dataset_id, parent_ino, gen);
        if (gs != STM_OK) {
            stm_inode_unpin(iidx, h_parent);
            stm_inode_unpin(iidx, h_child);
            fs_txn_unlock_global(fs, &tx);
            return gs;
        }

        /* Under the pins: re-validate parent is still a dir AND the
         * dirent still points to observed_child. */
        stm_status pls = fs_load_parent_dir(iidx, dataset_id, parent_ino, &pv);
        if (pls != STM_OK) {
            stm_inode_unpin(iidx, h_parent);
            stm_inode_unpin(iidx, h_child);
            fs_txn_unlock_global(fs, &tx);
            return pls;
        }

        uint64_t revalidated_child = 0;
        stm_status rds = stm_dirent_lookup(didx, dataset_id, parent_ino,
                                                name, name_len,
                                                &revalidated_child,
                                                &child_dgen, &child_dtype);
        if (rds != STM_OK || revalidated_child != observed_child ||
            child_dgen != observed_gen) {
            /* Dirent changed between pre-pin lookup and pin. Drop pins
             * and retry. Common cause: a racing rename swapped the
             * entry. */
            stm_inode_unpin(iidx, h_parent);
            stm_inode_unpin(iidx, h_child);
            h_parent = NULL;
            h_child  = NULL;
            if (rds != STM_OK) {
                fs_txn_unlock_global(fs, &tx);
                return rds;
            }
            continue;
        }

        child_ino = observed_child;
        /* The verdict again, under the pins; a live name loads cv, the
         * child (for type discrimination + empty-check). */
        bool live_now = false;
        stm_status cs = fs_name_live_locked(iidx, dataset_id, child_ino,
                                            child_dgen, &live_now, &cv);
        if (cs != STM_OK) {
            stm_inode_unpin(iidx, h_parent);
            stm_inode_unpin(iidx, h_child);
            fs_txn_unlock_global(fs, &tx);
            return cs;
        }
        if (live_now != live) {
            stm_inode_unpin(iidx, h_parent);
            stm_inode_unpin(iidx, h_child);
            h_parent = NULL;
            h_child  = NULL;
            continue;
        }
        break;  /* All locks held; cv loaded; proceed below. */
    }
    if (!live) {
        /* A dead name: only its record goes, its type is the record's,
         * and the inode it names is not touched. */
        stm_status ts = STM_OK;
        if (expect_dir && child_dtype != STM_DT_DIR) ts = STM_ENOTDIR;
        else if (!expect_dir && child_dtype == STM_DT_DIR) ts = STM_EISDIR;
        /* Its tombstone (or delete and trims) and the parent's stamp. */
        if (ts == STM_OK)
            ts = fs_claim_ns(fs, dataset_id, 2u, FS_UNLINK_TRIMS);
        if (ts == STM_OK) ts = fs_txn_begin_claim(fs, &tx);
        if (ts == STM_OK) {
            ts = stm_dirent_unlink_bounded(didx, dataset_id, parent_ino, name,
                                           name_len, FS_UNLINK_TRIMS);
            if (ts == STM_OK)
                fs_stamp_parent_dir_locked(iidx, dataset_id, parent_ino, &pv);
        }
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return ts;
    }
    uint32_t cmode = stm_load_le32(cv.si_mode);
    bool child_is_dir = ((cmode & (uint32_t)S_IFMT) == (uint32_t)S_IFDIR);
    if (expect_dir && !child_is_dir) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return STM_ENOTDIR;
    }
    if (!expect_dir && child_is_dir) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return STM_EISDIR;
    }
    if (expect_dir) {
        bool empty = false;
        stm_status cn = stm_dirent_dir_is_empty(didx, dataset_id, child_ino,
                                                &empty);
        if (cn != STM_OK) {
            stm_inode_unpin(iidx, h_parent);
            stm_inode_unpin(iidx, h_child);
            fs_txn_unlock_global(fs, &tx);
            return cn;
        }
        if (!empty) {
            stm_inode_unpin(iidx, h_parent);
            stm_inode_unpin(iidx, h_child);
            fs_txn_unlock_global(fs, &tx);
            return STM_ENOTEMPTY;
        }
    }

    /* The tombstone, the decrement, the survivor's stamp (or the freed
     * inode's drops) and the parent's stamp. */
    size_t e_claimed = 0;
    stm_status cl = fs_claim_ns(fs, dataset_id, FS_DELETE_MIN_PUTS,
                                FS_UNLINK_TRIMS);
    bool frees = fs_unlink_frees(fs, dataset_id, child_ino, &cv);
    bool drops = false;
    if (cl == STM_OK && frees)
        cl = fs_claim_free_drops(fs, dataset_id, child_ino, &cv, &e_claimed,
                                 &drops);
    if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    if (cl == STM_ENOSPC && drops) {
        /* No room to drop all its records at once: the name goes alone, and
         * leaves an orphan, which goes a few at a time (fs_free_orphan). */
        frees = false;
        *out_big = child_ino;
        fs_claim_restart(fs);
        cl = fs_claim_ns(fs, dataset_id, FS_DELETE_MIN_PUTS, FS_UNLINK_TRIMS);
        if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    }
    if (cl != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    /* Unlink the dirent first so a concurrent lookup can no longer
     * resolve to the about-to-be-freed inode. Then decrement nlink;
     * cascade-free fires only on the last reference.
     *
     * P8-POSIX-3: nlink-aware. stm_inode_unlink decrements si_nlink;
     * if it reaches 0, the inode atomically transitions to FREED
     * via the cascade path (per inode.tla::Unlink). Hard links
     * (stm_fs_link) bump nlink past 1; unlinking one dirent
     * decrements but keeps the inode reachable via the other
     * dirent(s) until they too unlink. */
    stm_status us = stm_dirent_unlink_bounded(didx, dataset_id, parent_ino,
                                              name, name_len, FS_UNLINK_TRIMS);
    if (us != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return us;
    }

    /* P8-POSIX-3: nlink-aware unlink. Decrement nlink; cascade-free
     * triggers atomically when nlink reaches 0 (hard links bump nlink
     * past 1; a directory never has more). An inode somebody has open
     * becomes an orphan instead and keeps everything: its last close
     * frees it (T0.28).
     *
     * Only a free drops the records keyed by the ino alone, and only
     * after it (fs_freed_inode_cleanup_locked): xattrs, lock records, a
     * directory's tombstones and whiteouts (R73 P2-1), the buffered
     * ranges (SWISS-4q-flush) and the extents (SWISS-4q P2:
     * stm_inode_unlink touches only the inode record, so without the
     * truncate every block the file owned leaks -- user-reported
     * 2026-05-10, "write 1.8 GB / rm" ENOSPC after one cycle). INLINE
     * data lives in the inode record and goes with it. A failed
     * decrement keeps the inode linked and every record, so the name
     * comes back: under the parent's pin the slot just tombstoned is
     * free to take it; a name that cannot come back leaves an orphan,
     * which wedges as rename's rollback does. The name-back is admitted
     * here, after the tombstone, not with the unlink: claimed up front,
     * its FS_DIRENT_ALLOC_PUTS would ride on every unlink, past the
     * minimal delete's reserve, so a full area could not be cut down. It
     * runs only when the engine failed the decrement, and a refusal
     * wedges as a failed name-back does, at the last good commit, where
     * the name still stands. */
    stm_inode_fate fate = STM_INODE_FATE_LINKED;
    stm_status ius = fs_free_injected_failure(fs);
    if (ius == STM_OK)
        ius = stm_inode_unlink_open(iidx, dataset_id, child_ino,
                                    /*keep=*/!frees, &fate);
    const bool freed = fate == STM_INODE_FATE_FREED;
    if (ius != STM_OK) {
        stm_status nb = fs_name_back_injected_failure(fs);
        if (nb == STM_OK)
            nb = fs_claim_ns(fs, dataset_id, FS_DIRENT_ALLOC_PUTS, 0u);
        if (nb == STM_OK) nb = fs_admit_in_span(fs);
        if (nb == STM_OK)
            nb = stm_dirent_alloc_replacing(didx, dataset_id, parent_ino,
                                            name, name_len, child_ino,
                                            child_dgen, child_dtype);
        if (nb != STM_OK) fs_mark_wedged_locked(fs);
        stm_inode_unpin(iidx, h_parent);
        stm_inode_unpin(iidx, h_child);
        fs_txn_unlock_global(fs, &tx);
        return ius;
    }
    if (freed) {
        (void)fs_freed_inode_cleanup_locked(fs, dataset_id, child_ino, &cv,
                                            e_claimed);
        fs_retire_freed_ino_locked(fs, dataset_id, child_ino);
    }

    /* P8-POSIX-7a: unlink that decrements nlink without cascade-freeing
     * is a metadata change → ctime auto-stamps to "now" on the
     * surviving inode, an orphan too. Cascade-freed inodes are no longer
     * ALLOCATED (FREED state), so stamping is skipped. */
    if (!freed) {
        struct stm_inode_value cv2 = {0};
        stm_status ls2 = stm_inode_lookup(iidx, dataset_id, child_ino, &cv2);
        if (ls2 == STM_OK) {
            fs_stamp_ctime_now(&cv2);
            (void)stm_inode_set(iidx, dataset_id, child_ino, &cv2);
        }
    }

    /* CF-4 C: no eager reclaim (cf-4c-design.md §4.1). The cleanup
     * dropped this inode's extents to PENDING (free_gen=current_gen);
     * the sweep predicate is strict `free_gen < committed_gen` (R50 P2-1
     * crash-safety), so reclaiming within-session needs a commit at a
     * later gen. Pre-CF-4-C fired that as an eager double-commit HERE, on
     * every extent unlink -- the go-build $WORK cleanup's 222 unlinks =
     * 444 commits (#374, 3.2 s/build). CF-4 C defers: the PENDING blocks
     * return to FREE lazily at the next commit's sweep (which rides a
     * commit that was happening anyway), or on-demand when a reserve
     * would otherwise ENOSPC (fs_reclaim_on_enospc_locked, the backstop
     * that preserves the "write-to-full / rm / rewrite" availability
     * guarantee -- user-reported 2026-05-10 "copy 1.8 GB, delete, repeat
     * -> ENOSPC after one cycle"). This aligns unlink with truncate-shrink
     * and COW-overwrite, which already deferred. PENDING is crash-safe
     * (#791 mount reconcile rebuilds pending_head; a later commit sweeps).
     * unlink is no longer durable-without-fsync -- POSIX-correct and
     * consistent with every other lazy-durable mutation. */

    fs_stamp_parent_dir_locked(iidx, dataset_id, parent_ino, &pv);
    stm_inode_unpin(iidx, h_parent);
    stm_inode_unpin(iidx, h_child);
    fs_txn_unlock_global(fs, &tx);
    return STM_OK;
}

static stm_status fs_unlink_inode_and_dirent(stm_fs *fs, uint64_t dataset_id,
                                             uint64_t parent_ino,
                                             const uint64_t *gen,
                                             const uint8_t *name,
                                             uint8_t name_len, bool expect_dir)
{
    stm_status s;
    uint64_t big = 0;
    FS_SWEPT(fs, dataset_id, s,
             fs_unlink_inode_and_dirent_once(fs, dataset_id, parent_ino, gen,
                                             name, name_len, expect_dir, &big),
             true);
    if (s == STM_OK && big != 0u) (void)fs_free_left(fs, dataset_id, big);
    return s;
}

static stm_status fs_unlink(stm_fs *fs, uint64_t dataset_id,
                            uint64_t parent_ino, const uint64_t *gen,
                            const uint8_t *name, uint8_t name_len)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || parent_ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(parent_ino)) return STM_EROFS;  /* 9.7-impl-5 */
    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;
    return fs_unlink_inode_and_dirent(fs, dataset_id, parent_ino, gen,
                                          name, name_len,
                                          /*expect_dir=*/false);
}

static stm_status fs_rmdir(stm_fs *fs, uint64_t dataset_id,
                           uint64_t parent_ino, const uint64_t *gen,
                           const uint8_t *name, uint8_t name_len)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (fs_ino_is_synth(parent_ino)) return STM_EROFS;  /* 9.7-impl-5 */
    if (dataset_id == 0u || parent_ino == 0u) return STM_EINVAL;
    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;
    return fs_unlink_inode_and_dirent(fs, dataset_id, parent_ino, gen,
                                          name, name_len,
                                          /*expect_dir=*/true);
}

/* ========================================================================= */
/* P8-POSIX-3: metadata ops + hard links.                                     */
/* ========================================================================= */

stm_status stm_fs_stat(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                          struct stm_inode_value *out_value)
{
    if (!fs || !out_value) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;

    /* 9.8-LF-3: wait-free read path. Atomic wedge check + EBR pin
     * around the engine descent. NO fs->global SH acquire. The 9.7-impl-5
     * synth-ino branch goes through fs_snap_view_stat which uses a
     * throwaway engine — that path still takes fs->global SH internally
     * (deferred to a follow-on LF-3 chunk; synth-ino reads are rare). */
    FS_GUARD_READ_LOCKLESS(fs);

    if (fs_ino_is_synth(ino)) {
        /* Throwaway-engine path. v1.0 keeps the rwlock path for this
         * branch; lift to EBR at LF-3 follow-on. */
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        stm_status s = fs_snap_view_stat(fs, dataset_id, ino, out_value);
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    stm_ebr_enter(ebr);
    stm_status s = stm_inode_lookup_concurrent(iidx, ebr, dataset_id, ino,
                                                out_value);
    stm_ebr_exit(ebr);
    if (s != STM_ECORRUPT && s != STM_EBUSY) return s;

    /* R171 P1-1 SH-fallback. A wait-free reader can observe a torn
     * inode-value decode (in_validate_value → STM_ECORRUPT) when a
     * concurrent writer is mid-stm_inode_set on the same record. The
     * underlying disk state is NOT corrupt; only the wait-free read
     * was torn. Re-read under fs->global SH so the writer's serial
     * idx-mutex excludes us from the torn window. The fallback turns
     * a transient STM_ECORRUPT into a coherent answer at the cost of
     * one round-trip on the slow path. BE-prepend (#1218) closes the
     * underlying race; this fallback becomes a no-op once it lands.
     *
     * R175 F2: STM_EBUSY joins the trigger set at EVERY wait-free
     * fallback (this comment is the canonical rationale). The
     * _concurrent engine ops surface transient seal/tombstone
     * back-pressure from the mini-consolidation as STM_EBUSY (the
     * R174-F2 retriable contract). What the SH fallback excludes
     * (round-2 F2 precision): the subsystem idx->lock excludes
     * SAME-subsystem writers and their inline minis; SH excludes no
     * commit (CF-4 C commits under SH). A CROSS-subsystem writer's mini
     * on the shared engine can still seal mid-fallback, so no fallback
     * leg may give up on a seal. The GET-shaped legs read through the
     * engine's blocking forms (stm_btree_engine_*_or_lock), which past
     * the wait-free budget run the op again under serial_mu, which
     * every seal is made under; the scan-shaped legs (readdir,
     * listxattr) take the serial scan, which holds serial_mu for the
     * whole walk. Either way the fallback waits for the sealer instead
     * of answering STM_EBUSY (OPEN-BUGS (dz); the 65536-attempt budget
     * counts attempts, which a sealer preempted in its window outlasts
     * under load). Unreachable single-connection (the mini runs inline
     * in the writer's own call); load-bearing under the CF-2 pool. */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_READ(fs);
    iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    s = stm_inode_lookup(iidx, dataset_id, ino, out_value);
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* ========================================================================= */
/* P9.5-PARALLEL-3 impl-1: per-inode-locked setattr-shape ops.               */
/*                                                                            */
/* These three ops (chmod / chown / utimens) are the proof-of-concept single- */
/* inode ports per the design doc §6 step 2. They take fs->global SH         */
/* (rdlock) + the target inode's mutex via stm_inode_pin. Two such ops on    */
/* DISJOINT inodes proceed concurrently; on the SAME inode they serialize on */
/* the per-inode mutex. An unported op (any other public stm_fs_* function)  */
/* takes fs->global EX (wrlock), which waits for outstanding SH holders to   */
/* drain — preserving PARALLEL-2's compound-op atomicity contract.           */
/*                                                                            */
/* Spec composition: realizes the "writer holds inode lock for its full      */
/* compound op body" discipline from compound_ops_per_inode.tla. Single-     */
/* inode ops trivially satisfy LockOrderPreserved (only one target) and      */
/* NoCircularWait (need ≥2 inodes for a cycle).                              */
/*                                                                            */
/* Lock-order: fs->global SH → handle->mu → idx internal mutex (taken by    */
/* stm_inode_lookup + stm_inode_set). The idx internal mutex is RELEASED    */
/* between lookup and set; another writer could re-acquire idx during that  */
/* window — but our per-inode lock excludes any other writer from looking   */
/* up THIS inode for mutation, so the lookup's value is still authoritative */
/* when we issue set. Other inodes' writers using idx concurrently is the   */
/* per-subsystem-linearizable design (PARALLEL-2 contract preserved).      */
/* ========================================================================= */

static stm_status fs_chmod(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           const uint64_t *gen, uint32_t mode)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;

    /* 9.7-impl-5: snap-view inodes are read-only. */
    if (fs_ino_is_synth(ino)) return STM_EROFS;

    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }

    stm_inode_handle *h = NULL;
    stm_status ps = fs_pin_if_gen(fs, iidx, dataset_id, ino, gen, &h);
    if (ps != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return ps;
    }

    struct stm_inode_value v = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &v);
    if (ls != STM_OK) {
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        return ls;
    }
    /* Preserve the existing file-type bits. Caller may pass either a
     * mode with type bits zeroed (preserve current) or a mode that
     * matches the existing type. Mismatched type bits are rejected. */
    uint32_t cur_mode = stm_load_le32(v.si_mode);
    uint32_t cur_type = cur_mode & (uint32_t)S_IFMT;
    uint32_t new_type = mode & (uint32_t)S_IFMT;
    if (new_type != 0u && new_type != cur_type) {
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    uint32_t new_mode = cur_type | (mode & 07777u);
    v.si_mode = stm_store_le32(new_mode);

    /* P8-POSIX-7a: chmod is a metadata change → ctime auto-stamps to
     * "now" per POSIX. mtime + btime preserved. */
    fs_stamp_ctime_now(&v);

    stm_status ss = fs_inode_set_claimed(fs, iidx, dataset_id, ino, &v);
    stm_inode_unpin(iidx, h);
    stm_rwlock_unlock(&fs->global);
    return ss;
}

static stm_status fs_chown(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           const uint64_t *gen, uint32_t uid, uint32_t gid)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */

    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }

    stm_inode_handle *h = NULL;
    stm_status ps = fs_pin_if_gen(fs, iidx, dataset_id, ino, gen, &h);
    if (ps != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return ps;
    }

    struct stm_inode_value v = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &v);
    if (ls != STM_OK) {
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        return ls;
    }
    /* POSIX chown(-1, ...) semantics: UINT32_MAX leaves the field
     * unchanged. Both UINT32_MAX is a no-op. */
    bool changed = false;
    if (uid != UINT32_MAX) { v.si_uid = stm_store_le32(uid); changed = true; }
    if (gid != UINT32_MAX) { v.si_gid = stm_store_le32(gid); changed = true; }

    /* P8-POSIX-7a: chown is a metadata change → ctime auto-stamps to
     * "now" per POSIX, but ONLY if at least one of uid / gid actually
     * changed. The (UINT32_MAX, UINT32_MAX) no-op path leaves ctime
     * unchanged so callers can probe via chown without bumping
     * ctime. mtime + btime preserved. */
    if (changed) fs_stamp_ctime_now(&v);

    stm_status ss = fs_inode_set_claimed(fs, iidx, dataset_id, ino, &v);
    stm_inode_unpin(iidx, h);
    stm_rwlock_unlock(&fs->global);
    return ss;
}

static stm_status fs_utimens(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              const uint64_t *gen,
                              uint64_t atime_sec, uint32_t atime_nsec,
                              uint64_t mtime_sec, uint32_t mtime_nsec,
                              uint64_t ctime_sec, uint32_t ctime_nsec)
{
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    /* R81 P3-6: ctime_nsec arg is now ignored (P8-POSIX-7a auto-stamps
     * ctime to "now"); skip its validation so weird values don't
     * spuriously reject. atime_nsec / mtime_nsec are stored or are one
     * of the two sentinels. */
    if (!fs_utime_nsec_ok(atime_nsec) || !fs_utime_nsec_ok(mtime_nsec))
        return STM_EINVAL;

    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }

    stm_inode_handle *h = NULL;
    stm_status ps = fs_pin_if_gen(fs, iidx, dataset_id, ino, gen, &h);
    if (ps != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return ps;
    }

    struct stm_inode_value v = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &v);
    if (ls != STM_OK) {
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        return ls;
    }
    /* Both omitted changes nothing, ctime included (utimensat(2)). */
    if (atime_nsec == STM_UTIME_OMIT && mtime_nsec == STM_UTIME_OMIT) {
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        return STM_OK;
    }
    /* One clock read serves a NOW field and ctime, so a NOW atime, a NOW
     * mtime and the ctime they imply are the same instant. An OMIT field
     * keeps the value read above, under the pin: a write or truncate that
     * stamped it since the caller last looked is not undone. */
    le64 now_sec; le32 now_nsec;
    fs_clock_now_le(&now_sec, &now_nsec);
    fs_utime_apply(&v.si_atime_sec, &v.si_atime_nsec,
                   atime_sec, atime_nsec, now_sec, now_nsec);
    fs_utime_apply(&v.si_mtime_sec, &v.si_mtime_nsec,
                   mtime_sec, mtime_nsec, now_sec, now_nsec);
    /* P8-POSIX-7a: ctime auto-stamps to "now" on every utimens call
     * that changes a time (POSIX utimensat semantics: setting atime/mtime
     * is a metadata change → ctime updates). The historical caller-supplied
     * ctime_sec/ctime_nsec args are IGNORED — kept in the signature for
     * API stability. */
    (void)ctime_sec; (void)ctime_nsec;
    v.si_ctime_sec = now_sec; v.si_ctime_nsec = now_nsec;

    stm_status ss = fs_inode_set_claimed(fs, iidx, dataset_id, ino, &v);
    stm_inode_unpin(iidx, h);
    stm_rwlock_unlock(&fs->global);
    return ss;
}

static stm_status fs_link(stm_fs *fs, uint64_t dataset_id,
                          uint64_t src_parent_ino,
                          const uint8_t *src_name, uint8_t src_name_len,
                          uint64_t dst_parent_ino,
                          const uint8_t *dst_name, uint8_t dst_name_len)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || src_parent_ino == 0u || dst_parent_ino == 0u)
        return STM_EINVAL;
    /* 9.7-impl-5: any synth ino in src/dst → EROFS. */
    if (fs_ino_is_synth(src_parent_ino) || fs_ino_is_synth(dst_parent_ino))
        return STM_EROFS;
    stm_status nv1 = fs_validate_dirent_name(src_name, src_name_len);
    if (nv1 != STM_OK) return nv1;
    stm_status nv2 = fs_validate_dirent_name(dst_name, dst_name_len);
    if (nv2 != STM_OK) return nv2;

    /* PARALLEL-3 impl-2: link is effectively a 2-inode mutation —
     * src_ino's nlink bumps, dst_parent_ino gets a new dirent.
     * src_parent_ino is only READ (dirent lookup) and stays under
     * its own dirent layer's internal mutex protection. Since
     * src_ino is discovered via dirent lookup, use the TOCTOU
     * re-verify loop pattern from fs_unlink_inode_and_dirent. */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    /* Both parents must be directories. Pre-pin check; re-verified
     * via dirent lookup under pin below. */
    struct stm_inode_value spv = {0};
    stm_status ps1 = fs_load_parent_dir(iidx, dataset_id, src_parent_ino, &spv);
    if (ps1 != STM_OK) {
        fs_txn_unlock_global(fs, &tx);
        return ps1;
    }
    /* If src and dst share parent, skip the second lookup; otherwise
     * verify dst parent is also a directory. */
    if (dst_parent_ino != src_parent_ino) {
        struct stm_inode_value dpv = {0};
        stm_status ps2 = fs_load_parent_dir(iidx, dataset_id, dst_parent_ino, &dpv);
        if (ps2 != STM_OK) {
            fs_txn_unlock_global(fs, &tx);
            return ps2;
        }
    }

    /* Lookup-pin-reverify: src_ino is discovered via dirent lookup,
     * so a racing rename could move the entry between the pre-pin
     * lookup and our pin. Bounded retries via the same MAX_ATTEMPTS
     * cap as fs_unlink_inode_and_dirent. */
    stm_inode_handle *h_child  = NULL;
    stm_inode_handle *h_dst_p  = NULL;
    uint64_t child_ino = 0;
    uint64_t child_gen = 0;
    uint8_t  child_type = 0;
    struct stm_inode_value dpv_pinned = {0};  /* dst parent, under its pin */
    int attempts = 0;

    for (;;) {
        if (attempts++ >= FS_UNLINK_MAX_ATTEMPTS) {
            fs_txn_unlock_global(fs, &tx);
            return STM_EAGAIN;
        }

        uint64_t observed_child = 0;
        uint64_t observed_gen = 0;
        uint8_t  observed_type = 0;
        stm_status ds = stm_dirent_lookup(didx, dataset_id, src_parent_ino,
                                              src_name, src_name_len,
                                              &observed_child, &observed_gen,
                                              &observed_type);
        if (ds != STM_OK) {
            fs_txn_unlock_global(fs, &tx);
            return ds;     /* STM_ENOENT if src not linked */
        }
        /* A dead source names no file, whatever its number now is. */
        bool live = false;
        stm_status lv = fs_name_live_locked(iidx, dataset_id, observed_child,
                                            observed_gen, &live, NULL);
        if (lv == STM_OK && !live) lv = STM_ENOENT;
        if (lv != STM_OK) {
            fs_txn_unlock_global(fs, &tx);
            return lv;
        }
        /* Degenerate self-link case (covered by EPERM below since src
         * would have to be a dir for src == dst_parent_ino to hold —
         * S_IFDIR refuses regardless). Refuse early so pin_two doesn't
         * trip on its duplicate guard. */
        if (observed_child == dst_parent_ino) {
            fs_txn_unlock_global(fs, &tx);
            return STM_EINVAL;
        }

        stm_status ps2 = stm_inode_pin_two(iidx,
                                                dataset_id, observed_child,
                                                dataset_id, dst_parent_ino,
                                                &h_child, &h_dst_p);
        if (ps2 != STM_OK) {
            fs_txn_unlock_global(fs, &tx);
            return ps2;
        }

        /* TOCTOU re-verify under pins. */
        uint64_t revalidated_child = 0;
        uint64_t revalidated_gen = 0;
        uint8_t  revalidated_type = 0;
        stm_status rds = stm_dirent_lookup(didx, dataset_id, src_parent_ino,
                                                src_name, src_name_len,
                                                &revalidated_child,
                                                &revalidated_gen,
                                                &revalidated_type);
        if (rds != STM_OK || revalidated_child != observed_child ||
            revalidated_gen != observed_gen ||
            revalidated_type != observed_type) {
            stm_inode_unpin(iidx, h_child);
            stm_inode_unpin(iidx, h_dst_p);
            h_child = NULL;
            h_dst_p = NULL;
            if (rds != STM_OK) {
                fs_txn_unlock_global(fs, &tx);
                return rds;
            }
            continue;
        }

        /* The destination parent was checked only before the pins; between
         * that check and pin_two it could be rmdir'd and its slot reused as
         * a regular file, which the pin accepts (the record is ALLOCATED).
         * Re-verify it is a directory under its pin, as rename does. */
        stm_status dp_chk = fs_load_parent_dir(iidx, dataset_id,
                                               dst_parent_ino, &dpv_pinned);
        if (dp_chk != STM_OK) {
            stm_inode_unpin(iidx, h_child);
            stm_inode_unpin(iidx, h_dst_p);
            h_child = NULL;
            h_dst_p = NULL;
            fs_txn_unlock_global(fs, &tx);
            return dp_chk;
        }

        /* Again under the child's pin: the name may have died since. */
        lv = fs_name_live_locked(iidx, dataset_id, observed_child,
                                 observed_gen, &live, NULL);
        if (lv == STM_OK && !live) lv = STM_ENOENT;
        if (lv != STM_OK) {
            stm_inode_unpin(iidx, h_child);
            stm_inode_unpin(iidx, h_dst_p);
            fs_txn_unlock_global(fs, &tx);
            return lv;
        }
        child_ino  = observed_child;
        child_gen  = observed_gen;
        child_type = observed_type;
        break;
    }

    /* POSIX forbids hard-link-on-directory; Linux link(2) returns EPERM.
     * Pre-R82, types.h didn't define STM_EPERM and STM_ENOTSUPPORTED was
     * the closest existing code (R74 P3-2). R82 P2-1 closes that gap:
     * P8-POSIX-7a-seals (de3a6b3) added STM_EPERM = -1 (POSIX-aligned)
     * for sealed-file rejection, and the same code is the natural fit
     * here too — both shapes are POSIX EPERM at the syscall layer. The
     * 9P/FUSE binding layer can now route the EPERM branch directly
     * without a translation hop. */
    if (child_type == STM_DT_DIR) {
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return STM_EPERM;
    }

    /* The link, the name (or a failure's unlink), the stamp and the
     * parent's stamp. */
    stm_status cl = fs_claim_ns(fs, dataset_id,
                                3u + fs_dirent_alloc_puts(fs, dataset_id,
                                                          dst_parent_ino,
                                                          dst_name, dst_name_len),
                                0u);
    if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    if (cl != STM_OK) {
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    /* Bump nlink first; rollback if dirent install fails. */
    stm_status ils = stm_inode_link(iidx, dataset_id, child_ino);
    if (ils != STM_OK) {
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return ils;
    }
    stm_status das = stm_dirent_alloc(didx, dataset_id, dst_parent_ino,
                                          dst_name, dst_name_len,
                                          child_ino, child_gen, child_type);
    if (das != STM_OK) {
        /* Rollback the nlink bump. The unlink path's cascade-free
         * doesn't fire here because nlink was just bumped above 1.
         * R74 P3-3 forward-note: the rollback's `(void)`-cast on
         * stm_inode_unlink could theoretically swallow a STM_ECORRUPT
         * (nlink underflow). Under child's pin held throughout, the
         * rollback can't actually fail — child_ino was just looked
         * up + linked above, so it's still ALLOCATED with nlink ≥ 2.
         * If the unreachable failure ever triggers, future-us should
         * stm_fs_mark_wedged the volume, since it indicates load-
         * bearing-invariant corruption (LinkedAllocatedHasPositiveNlink
         * from inode.tla). */
        bool freed_unused = false;
        (void)stm_inode_unlink(iidx, dataset_id, child_ino, &freed_unused);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return das;       /* STM_EEXIST if name already linked, etc. */
    }

    /* R81 P3-1: link bumps nlink → ctime auto-stamps to "now" per
     * POSIX (link(2) is a metadata change to the inode). Stamp ONLY
     * after the dirent_alloc has succeeded — pre-fix, the stamp
     * landed before dirent_alloc, and a failed dirent_alloc rolled
     * back nlink but left the bumped ctime persisted (POSIX divergence
     * — Linux ext4 doesn't bump ctime on failed link(2)). Lock-
     * posture infallibility applies (R76 P3-1 argument): under
     * child's pin the inode_lookup cannot fail. */
    {
        struct stm_inode_value cv2 = {0};
        stm_status ls2 = stm_inode_lookup(iidx, dataset_id, child_ino, &cv2);
        if (ls2 == STM_OK) {
            fs_stamp_ctime_now(&cv2);
            (void)stm_inode_set(iidx, dataset_id, child_ino, &cv2);
        }
    }
    fs_stamp_parent_dir_locked(iidx, dataset_id, dst_parent_ino, &dpv_pinned);

    stm_inode_unpin(iidx, h_child);
    stm_inode_unpin(iidx, h_dst_p);
    fs_txn_unlock_global(fs, &tx);
    return STM_OK;
}

/* P9-LIB-1d-link: stm_fs_link_by_ino — POSIX link(2) by source inode.
 *
 * Same invariants as stm_fs_link but takes the source inode directly
 * (as 9P2000.L Tlink provides via a fid). Skips the (parent, name) →
 * src_ino dirent resolution; otherwise structurally identical.
 *
 * Mirrors stm_fs_link's audit-derived posture (R74 P3-2: hardlink-on-dir
 * → STM_EPERM; R81 P3-1: ctime stamp AFTER successful dirent_alloc not
 * before; R74 P3-3: lock-posture infallibility for the rollback's
 * stm_inode_unlink (void)-cast).
 */
static stm_status fs_link_by_ino(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t src_ino, const uint64_t *gen_src,
                                 uint64_t dst_parent_ino,
                                 const uint64_t *gen_dir,
                                 const uint8_t *dst_name, uint8_t dst_name_len)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || src_ino == 0u || dst_parent_ino == 0u)
        return STM_EINVAL;
    /* 9.7-impl-5: any synth ino → EROFS. */
    if (fs_ino_is_synth(src_ino) || fs_ino_is_synth(dst_parent_ino))
        return STM_EROFS;
    stm_status nv = fs_validate_dirent_name(dst_name, dst_name_len);
    if (nv != STM_OK) return nv;

    /* PARALLEL-3 impl-2: 2-inode op (src + dst_parent) with both ids
     * known upfront. SH + sorted pin. */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    /* Same-inode case: src_ino == dst_parent_ino means linking an
     * inode into itself as a parent — directories are refused below
     * (S_IFDIR → STM_EPERM), and regular files / symlinks can't be
     * a parent dir, so this is degenerate. Refuse with STM_EINVAL
     * (pin_two would otherwise refuse the duplicate too). */
    if (src_ino == dst_parent_ino) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    stm_inode_handle *h_src   = NULL;
    stm_inode_handle *h_dst_p = NULL;
    stm_status ps2 = stm_inode_pin_two(iidx, dataset_id, src_ino,
                                            dataset_id, dst_parent_ino,
                                            &h_src, &h_dst_p);
    if (ps2 != STM_OK)
        return fs_refuse_unlock(fs, dataset_id, src_ino, gen_src,
                                dst_parent_ino, gen_dir, ps2);

    /* Under both pins: the caller's source and directory, or none. */
    stm_status gs = fs_gen_check_locked(fs, dataset_id, src_ino, gen_src);
    if (gs == STM_OK)
        gs = fs_gen_check_locked(fs, dataset_id, dst_parent_ino, gen_dir);
    if (gs != STM_OK) {
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return gs;
    }

    /* Verify dst_parent is a directory. */
    struct stm_inode_value dpv = {0};
    stm_status ps = fs_load_parent_dir(iidx, dataset_id, dst_parent_ino, &dpv);
    if (ps != STM_OK) {
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return ps;
    }

    /* Look up source inode + classify type. */
    struct stm_inode_value siv = {0};
    stm_status sl = stm_inode_lookup(iidx, dataset_id, src_ino, &siv);
    if (sl != STM_OK) {
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return sl;     /* STM_ENOENT */
    }
    uint32_t src_mode = stm_load_le32(siv.si_mode);
    uint64_t src_gen  = stm_load_le64(siv.si_gen);
    uint8_t  src_dt;
    /* POSIX forbids hard-link-on-directory; Linux link(2) → EPERM.
     * Mirrors stm_fs_link's R82 P2-1 STM_EPERM mapping. */
    if ((src_mode & 0170000u) == 0040000u) {       /* S_IFDIR */
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return STM_EPERM;
    } else if ((src_mode & 0170000u) == 0100000u) {/* S_IFREG */
        src_dt = STM_DT_REG;
    } else if ((src_mode & 0170000u) == 0120000u) {/* S_IFLNK */
        src_dt = STM_DT_LNK;
    } else {
        /* Other types (chr/blk/fifo/sock) are unreachable at v2.0 — the
         * fs API only creates regs / dirs / symlinks. Defense-in-depth:
         * refuse to link any unsupported type. */
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return STM_EPERM;
    }

    /* Linux gives a file whose last name is gone no new one. */
    if (stm_load_le32(siv.si_flags) & STM_INO_FLAG_ORPHAN) {
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return STM_ENOENT;
    }

    /* As stm_fs_link's. */
    stm_status cl = fs_claim_ns(fs, dataset_id,
                                3u + fs_dirent_alloc_puts(fs, dataset_id,
                                                          dst_parent_ino,
                                                          dst_name, dst_name_len),
                                0u);
    if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    if (cl != STM_OK) {
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    /* Bump nlink first; rollback if dirent install fails (mirror
     * stm_fs_link's order so the same R74 P3-3 lock-posture argument
     * applies). */
    stm_status ils = stm_inode_link(iidx, dataset_id, src_ino);
    if (ils != STM_OK) {
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return ils;     /* STM_EOVERFLOW on UINT32_MAX */
    }
    stm_status das = stm_dirent_alloc(didx, dataset_id, dst_parent_ino,
                                          dst_name, dst_name_len,
                                          src_ino, src_gen, src_dt);
    if (das != STM_OK) {
        bool freed_unused = false;
        (void)stm_inode_unlink(iidx, dataset_id, src_ino, &freed_unused);
        stm_inode_unpin(iidx, h_src);
        stm_inode_unpin(iidx, h_dst_p);
        fs_txn_unlock_global(fs, &tx);
        return das;       /* STM_EEXIST if name already linked, etc. */
    }

    /* R81 P3-1: stamp ctime to "now" AFTER dirent_alloc succeeds.
     * Lock-posture infallibility argument applies (R76 P3-1) — under
     * our src pin the inode_lookup cannot fail since src_ino was just
     * linked above. */
    {
        struct stm_inode_value cv2 = {0};
        stm_status ls2 = stm_inode_lookup(iidx, dataset_id, src_ino, &cv2);
        if (ls2 == STM_OK) {
            fs_stamp_ctime_now(&cv2);
            (void)stm_inode_set(iidx, dataset_id, src_ino, &cv2);
        }
    }
    fs_stamp_parent_dir_locked(iidx, dataset_id, dst_parent_ino, &dpv);

    stm_inode_unpin(iidx, h_src);
    stm_inode_unpin(iidx, h_dst_p);
    fs_txn_unlock_global(fs, &tx);
    return STM_OK;
}

/* ========================================================================= */
/* P8-POSIX-8: symlinks.                                                      */
/* ========================================================================= */

static stm_status fs_symlink_once(stm_fs *fs, uint64_t dataset_id,
                                  uint64_t parent_ino, const uint64_t *gen,
                                  const uint8_t *name, uint8_t name_len,
                                  const uint8_t *target, uint16_t target_len,
                                  uint32_t uid, uint32_t gid,
                                  uint64_t *out_child_ino,
                                  struct stm_inode_value *out_child_iv)
{
    /* R77 P3-1: zero-init out_child_ino BEFORE arg validation per
     * the R57 P3-5 / R76 P3-3 uniform out-param contract. */
    if (out_child_ino) *out_child_ino = 0;

    if (!fs || !out_child_ino) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || parent_ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(parent_ino)) return STM_EROFS;  /* 9.7-impl-5 */
    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;

    /* Validate target. Empty targets rejected per Linux symlink(2)
     * semantics ("symlink: target must be a non-empty string"). */
    if (!target) return STM_EINVAL;
    if (target_len == 0u) return STM_EINVAL;
    if (target_len > (uint16_t)STM_INODE_INLINE_MAX) return STM_ENAMETOOLONG;
    /* No NUL byte — symlink targets are paths (C-string-shaped); a
     * mid-string NUL would prematurely terminate them on read. */
    for (uint16_t i = 0; i < target_len; i++) {
        if (target[i] == 0u) return STM_EINVAL;
    }

    /* PARALLEL-3 impl-2: CREATE-shape — SH + parent pin + fresh-child pin
     * (same posture as fs_create_inode_and_link). */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        fs_txn_unlock_global(fs, &tx);
        return STM_EINVAL;
    }

    stm_inode_handle *h_parent = NULL;
    stm_status pp = fs_pin_if_gen(fs, iidx, dataset_id, parent_ino, gen,
                                  &h_parent);
    if (pp != STM_OK) {
        fs_txn_unlock_global(fs, &tx);
        return pp;
    }

    struct stm_inode_value pv = {0};
    stm_status ps = fs_load_parent_dir(iidx, dataset_id, parent_ino, &pv);
    if (ps != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return ps;
    }

    /* As a create's (fs_create_inode_and_link). */
    stm_status cl = fs_claim_ns(fs, dataset_id,
                                3u + fs_dirent_alloc_puts(fs, dataset_id,
                                                          parent_ino, name,
                                                          name_len),
                                0u);
    if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    if (cl != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    /* Allocate inode with mode = S_IFLNK | 0777 (POSIX convention —
     * symlink permission bits unused by the kernel; the resolved
     * target's perms gate access). */
    uint32_t full_mode = (uint32_t)S_IFLNK | 0777u;
    uint64_t child_ino = 0;
    stm_status as = stm_inode_alloc(iidx, dataset_id, full_mode, uid, gid,
                                       &child_ino);
    if (as != STM_OK) {
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return as;
    }

    stm_inode_handle *h_child = NULL;
    stm_status cp = fs_txn_pin_fresh(fs, &tx, iidx, dataset_id, child_ino,
                                     &h_child, parent_ino, gen, &h_parent,
                                     &pv);
    if (cp != STM_OK) {
        fs_rollback_inode_free_tx(fs, &tx, iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return cp;
    }

    /* Stamp the symlink target into the inode's data union. The
     * allocator left si_data_kind=STM_DATA_INLINE + si_data_len=0;
     * we override to SYMLINK + target_len + bytes. */
    struct stm_inode_value cv = {0};
    stm_status cs = stm_inode_lookup(iidx, dataset_id, child_ino, &cv);
    if (cs != STM_OK) {
        fs_rollback_inode_free(iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return cs;
    }
    stm_status xd = fs_clean_reused_ino_locked(fs, &tx, dataset_id, child_ino,
                                               stm_load_le64(cv.si_gen));
    if (xd != STM_OK) {
        fs_rollback_inode_free_tx(fs, &tx, iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return xd;
    }
    cv.si_data_kind = STM_DATA_SYMLINK;
    cv.si_data_len  = (uint8_t)target_len;
    memset(&cv.si_data, 0, sizeof cv.si_data);
    memcpy(cv.si_data.symlink_target, target, (size_t)target_len);
    cv.si_size = stm_store_le64((uint64_t)target_len);
    /* P8-POSIX-7a: stamp btime + atime + mtime + ctime at create. */
    fs_stamp_create_times(&cv);
    stm_status sse = stm_inode_set(iidx, dataset_id, child_ino, &cv);
    if (sse != STM_OK) {
        fs_rollback_inode_free(iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return sse;
    }

    uint64_t child_gen = stm_load_le64(cv.si_gen);

    /* Link in parent. Roll back on failure. */
    stm_status ds = stm_dirent_alloc(didx, dataset_id, parent_ino,
                                          name, name_len,
                                          child_ino, child_gen, STM_DT_LNK);
    if (ds != STM_OK) {
        fs_rollback_inode_free(iidx, dataset_id, child_ino);
        stm_inode_unpin(iidx, h_child);
        stm_inode_unpin(iidx, h_parent);
        fs_txn_unlock_global(fs, &tx);
        return ds;
    }

    fs_stamp_parent_dir_locked(iidx, dataset_id, parent_ino, &pv);
    /* The child's value is read under its own pin: the incarnation just
     * linked, never one that replaced it. */
    stm_status out_s = out_child_iv
        ? stm_inode_lookup(iidx, dataset_id, child_ino, out_child_iv)
        : STM_OK;
    if (out_s == STM_OK) *out_child_ino = child_ino;
    stm_inode_unpin(iidx, h_child);
    stm_inode_unpin(iidx, h_parent);
    fs_txn_unlock_global(fs, &tx);
    return out_s;
}

static stm_status fs_readlink(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              const uint64_t *gen,
                              uint8_t *target_buf, size_t target_max,
                              size_t *out_len)
{
    /* Uniform out-param contract (R57 P3-5 / R58 P3-1): zero-init
     * BEFORE arg validation. */
    if (out_len) *out_len = 0;

    if (!fs || !target_buf || !out_len) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (target_max == 0u) return STM_EINVAL;

    struct stm_inode_value iv = {0};

    /* 9.8-LF-3c: synth-ino branch uses throwaway engines (snap-view
     * stat), which still need fs->global SH; live-tree branch uses
     * the wait-free EBR path. */
    if (fs_ino_is_synth(ino)) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        stm_status vs = fs_snap_view_stat(fs, dataset_id, ino, &iv);
        stm_rwlock_unlock(&fs->global);
        if (vs != STM_OK) return vs;
    } else if (gen) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
        if (!iidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        stm_inode_handle *h = NULL;
        stm_status ls = fs_pin_shared_if_gen(fs, iidx, dataset_id, ino, gen,
                                             &h);
        if (ls == STM_OK) {
            ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
            stm_inode_unpin(iidx, h);
        }
        stm_rwlock_unlock(&fs->global);
        if (ls != STM_OK) return ls;
    } else {
        FS_GUARD_READ_LOCKLESS(fs);
        stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
        if (!iidx) return STM_EINVAL;
        stm_ebr_thread *ebr = fs_ebr_thread_current();
        if (!ebr) return STM_ENOMEM;
        stm_ebr_enter(ebr);
        stm_status ls = stm_inode_lookup_concurrent(iidx, ebr, dataset_id,
                                                       ino, &iv);
        stm_ebr_exit(ebr);
        if (ls == STM_ECORRUPT || ls == STM_EBUSY) {
            /* R171 P1-1 SH-fallback. See stm_fs_stat for rationale. */
            stm_rwlock_rdlock(&fs->global);
            FS_GUARD_READ(fs);
            iidx = stm_sync_inode_index(fs->sync);
            if (!iidx) {
                stm_rwlock_unlock(&fs->global);
                return STM_EINVAL;
            }
            ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
            stm_rwlock_unlock(&fs->global);
        }
        if (ls != STM_OK) return ls;       /* STM_ENOENT */
    }

    uint32_t mode = stm_load_le32(iv.si_mode);
    if ((mode & (uint32_t)S_IFMT) != (uint32_t)S_IFLNK) {
        return STM_EINVAL;       /* POSIX EINVAL on non-symlink readlink */
    }
    if (iv.si_data_kind != STM_DATA_SYMLINK) {
        /* Decoder-vs-mode mismatch: the inode says S_IFLNK but the
         * data union doesn't carry SYMLINK bytes. Treat as corrupt. */
        return STM_ECORRUPT;
    }
    /* R77 P1-1 defense-in-depth: even though `stm_inode_set` and
     * `in_decode_value` now both bound si_data_len ≤
     * STM_INODE_INLINE_MAX for SYMLINK records, the reader checks
     * before the memcpy so a hypothetical bypass at either layer
     * (test seam, future refactor) can't OOB-read the union. */
    if (iv.si_data_len > STM_INODE_INLINE_MAX) {
        return STM_ECORRUPT;
    }

    size_t actual_len = (size_t)iv.si_data_len;
    size_t copy_n = (target_max < actual_len) ? target_max : actual_len;
    if (copy_n > 0u) memcpy(target_buf, iv.si_data.symlink_target, copy_n);
    *out_len = actual_len;       /* full length, even if truncated */
    return STM_OK;
}

/* ========================================================================= */
/* P8-POSIX-10: stm_fs_truncate.                                              */
/* ========================================================================= */

/* A write inside fs_truncate's span answered ENOSPC with nothing changed. Peers'
 * buffered ranges hold room against their drains, and the last commit's frees
 * are pending: release both for a retry, the frees a round at a time and until
 * nothing is due (fs_reclaim_on_enospc_locked). The reclaim waits out every
 * span, so this runs outside ours; the pin keeps this inode as it was. A flush
 * that failed left its range buffered for a later commit to report, and the
 * reclaim would only repeat that drain, so it does not run after one. */
static stm_status fs_truncate_make_room_locked(stm_fs *fs, fs_txn *tx,
                                               fs_since since, uint64_t *due)
{
    fs_txn_end(fs, tx);
    if (fs_flush_room_locked(fs) != STM_OK) *due = 0;
    else (void)fs_reclaim_on_enospc_locked(fs, since, due, NULL);
    return fs_txn_begin_claim(fs, tx);
}

/* Claim a truncate of inode `ino`'s extents to new_size (stm_sync_truncate):
 * the record crossing it is promoted if it is a COLD one over the
 * recordsize and rewritten up to it, and every record past it goes. */
static stm_status fs_claim_truncate(stm_fs *fs, uint64_t ds, uint64_t ino,
                                    uint64_t new_size)
{
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (!eidx) return STM_EINVAL;
    size_t n = 0, reps = 0;
    stm_status s = stm_extent_truncate_peek(eidx, ds, ino, new_size, &n,
                                            &reps);
    if (s != STM_OK) return s;
    fs_ext_claim x = { .ds = ds, .ino = ino, .dels = n,
                       .drops = fs_sat_add(n, 1u) };
    if (new_size > 0u) {
        stm_extent_record e;
        s = stm_extent_lookup_at(eidx, ds, ino, new_size - 1u, &e);
        if (s == STM_OK && e.off + e.len > new_size) {
            /* Its rewrite is one call; the promote before it, a call per
             * recordsize, puts pieces the truncate drops past it. */
            const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
            uint64_t blocks = (e.len + 4095u) / 4096u;
            uint64_t calls = 1u, all = blocks;
            if (e.len > REC) {
                calls += e.len / REC + (e.len % REC != 0u);
                all = fs_sat_mul(blocks, 2u);
                x.dels  = fs_sat_add(x.dels, blocks);
                x.drops = fs_sat_add(x.drops, blocks);
            }
            if (calls > all) calls = all;
            x.puts = x.pieces = calls;
            x.frag = all - calls;
        } else if (s != STM_OK && s != STM_ENOENT) {
            return s;
        }
    }
    return fs_claim_ext(fs, x);
}

/* The bytes in an inode, cut or grown to n: what lies past the shorter of the
 * two lengths is zero, so no later growth shows what a cut took. */
static void fs_inline_resize(struct stm_inode_value *iv, uint8_t n)
{
    uint8_t keep = iv->si_data_len < n ? iv->si_data_len : n;
    memset(iv->si_data.inline_data + keep, 0, STM_INODE_INLINE_MAX - keep);
    iv->si_data_len = n;
    iv->si_size     = stm_store_le64(n);
}

/* A file whose bytes are in its inode grows past what an inode holds. Its bytes
 * go to offset `at`, on the block grid, in one zero-padded block, and the rest
 * of its `new_size` is a hole: recordsize bounds one data record, not a file's
 * logical length, and an empty file needs no extent. The pin serializes extent
 * readers and mutators; lock-free INLINE readers can still observe the old
 * inode value until inode_set. The inode update publishes kind + size only
 * after a successful prefix write; if it fails, the block is not the INLINE
 * inode's and the fs wedges. Caller holds the pin and the span `tx`, with the
 * inode's update and the block claimed. */
static stm_status fs_inline_grow_locked(stm_fs *fs, fs_txn *tx,
                                        stm_inode_index *iidx,
                                        uint64_t ds, uint64_t ino,
                                        struct stm_inode_value *iv,
                                        uint64_t at, uint64_t new_size)
{
    const bool prefixed = iv->si_data_len > 0u;
    if (prefixed) {
        const size_t block_size = 4096u;
        uint8_t *prefix = calloc(1, block_size);
        if (!prefix) return STM_ENOMEM;
        memcpy(prefix, iv->si_data.inline_data, iv->si_data_len);
        fs_since since = fs_since_now(fs);
        stm_status ws = stm_sync_write_extent(fs->sync, ds, ino, at, prefix,
                                              block_size);
        for (uint64_t due = FS_DUE_ALL; ws == STM_ENOSPC && due != 0u; ) {
            ws = fs_truncate_make_room_locked(fs, tx, since, &due);
            if (ws != STM_OK) break;
            since = fs_since_now(fs);
            ws = stm_sync_write_extent(fs->sync, ds, ino, at, prefix,
                                       block_size);
        }
        stm_ct_free(prefix, block_size);
        if (ws != STM_OK) return ws;
        fs_step_gap(fs, ds, ino);
    }
    iv->si_data_kind = STM_DATA_EXTENT;
    iv->si_data_len  = 0;
    memset(&iv->si_data, 0, sizeof iv->si_data);
    iv->si_size      = stm_store_le64(new_size);
    fs_stamp_mtime_ctime_now(iv);
    return fs_data_iset_locked(fs, iidx, ds, ino, iv, prefixed);
}

static stm_status fs_truncate(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              const uint64_t *gen, uint64_t new_size)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */
    if (new_size > STM_FS_FILE_MAX) return STM_EOVERFLOW;

    /* P9.5-PARALLEL-3 impl-5: SH (rdlock) + per-inode pin. truncate is
     * a single-inode mutator — the (load + size-check + flush + extent
     * mutate + inode_set) compound serializes per-inode on the pin
     * mutex; two truncates on disjoint inodes run in parallel. The
     * inode index is required (legacy direct-extent inodes can't be
     * truncated — they have no si_size to update). On STM_ENOENT from
     * pin, surface ENOENT (preserves the pre-impl-5 contract). */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }

    stm_inode_handle *h = NULL;
    stm_status pp = fs_pin_if_gen(fs, iidx, dataset_id, ino, gen, &h);
    if (pp != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return pp;       /* STM_ENOENT */
    }

    /* SWISS-4q-flush: truncate operates on the extent tree directly
     * (drops extents past new_size, may rewrite a crossing extent).
     * Pre-flush the inode's buffered ranges so the extent layer
     * reflects all issued writes before the truncate acts. */
    {
        stm_status fr = fs_flush_ino_locked(fs, dataset_id, ino);
        if (fr != STM_OK) {
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return fr;
        }
    }

    /* Single-exit pattern (impl-5): every path below sets `rs` and
     * jumps to `out` which unpins + unlocks. */
    stm_status rs = STM_OK;

    struct stm_inode_value iv = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
    if (ls != STM_OK) { rs = ls; goto out; }       /* STM_ENOENT */

    uint32_t mode = stm_load_le32(iv.si_mode);
    uint32_t ifmt = mode & (uint32_t)S_IFMT;
    if (ifmt == (uint32_t)S_IFDIR) { rs = STM_EISDIR; goto out; }
    if (ifmt != (uint32_t)S_IFREG) { rs = STM_EINVAL; goto out; }

    /* R77 P1-1 defense-in-depth — bound si_data_len. */
    if (iv.si_data_kind == STM_DATA_INLINE &&
        iv.si_data_len > STM_INODE_INLINE_MAX) {
        rs = STM_ECORRUPT; goto out;
    }

    uint64_t cur_size = stm_load_le64(iv.si_size);
    if (new_size == cur_size) {
        /* O_TRUNC on an already empty regular file still marks mtime and
         * ctime for update. Ninja, for example, timestamps build edges by
         * reopening an empty lock file. Keep same-size truncation allowed
         * under seals: no contents, length or seal bits change. Publish
         * metadata through the existing inode pin/set path (which also
         * advances cvers on an actual record change). */
        fs_stamp_mtime_ctime_now(&iv);
        rs = fs_inode_set_claimed(fs, iidx, dataset_id, ino, &iv);
        goto out;
    }

    /* P8-POSIX-7a-seals: refuse the truncate per the inode's seal mask
     * BEFORE any state mutation. SEAL_WRITE / SEAL_FUTURE_WRITE block
     * all size-changing truncate; SEAL_GROW blocks new_size > cur_size;
     * SEAL_SHRINK blocks new_size < cur_size. Refusal is STM_EPERM. */
    {
        uint32_t flags = stm_load_le32(iv.si_flags);
        if (flags & (STM_INO_FLAG_SEAL_WRITE | STM_INO_FLAG_SEAL_FUTURE_WRITE)) {
            rs = STM_EPERM; goto out;
        }
        if (new_size > cur_size && (flags & STM_INO_FLAG_SEAL_GROW)) {
            rs = STM_EPERM; goto out;
        }
        if (new_size < cur_size && (flags & STM_INO_FLAG_SEAL_SHRINK)) {
            rs = STM_EPERM; goto out;
        }
    }

    uint8_t kind = iv.si_data_kind;

    /* An extent change and the inode update that completes it are one step
     * for a commit (fs->txn): a peer's ENOSPC reclaim lands before or after
     * the pair, never between, so a crash never finds a shrunk file at its
     * old size or an inline file with a stray extent. Claimed: the inode
     * update, after an inline file's prefix block or an EXTENT file's
     * cut. */
    rs = fs_claim_ns(fs, dataset_id, 1u, 0u);
    if (rs == STM_OK && kind == STM_DATA_INLINE &&
        new_size > (uint64_t)STM_INODE_INLINE_MAX && iv.si_data_len > 0u)
        rs = fs_claim_data(fs, dataset_id, ino, 0u, 4096u);
    if (rs == STM_OK && kind == STM_DATA_EXTENT && new_size < cur_size)
        rs = fs_claim_truncate(fs, dataset_id, ino, new_size);
    if (rs == STM_OK) rs = fs_txn_begin_claim(fs, &tx);
    if (rs != STM_OK) goto out;
    if (kind == STM_DATA_INLINE) {
        if (new_size <= (uint64_t)STM_INODE_INLINE_MAX) {
            fs_inline_resize(&iv, (uint8_t)new_size);
            fs_stamp_mtime_ctime_now(&iv);
            /* R76 P3-1 / R78 P3-1: stm_inode_set infallible in this
             * lock posture (see fs_write_regular_locked's annotation). */
            rs = stm_inode_set(iidx, dataset_id, ino, &iv);
            goto out;
        }

        rs = fs_inline_grow_locked(fs, &tx, iidx, dataset_id, ino, &iv, 0u,
                                   new_size);
        goto out;
    }

    if (kind == STM_DATA_EXTENT) {
        /* EXTENT mode. Per ARCH §11.3.3 / inode.tla::OneWayInlineToExtent:
         * once EXTENT, stays EXTENT — even when new_size ≤ inline cap. */
        bool cut = false;
        if (new_size < cur_size) {
            fs_since since = fs_since_now(fs);
            stm_status ts = stm_sync_truncate(fs->sync, dataset_id, ino,
                                                 new_size, &cut);
            for (uint64_t due = FS_DUE_ALL; ts == STM_ENOSPC && due != 0u; ) {
                ts = fs_truncate_make_room_locked(fs, &tx, since, &due);
                if (ts != STM_OK) break;
                since = fs_since_now(fs);
                ts = stm_sync_truncate(fs->sync, dataset_id, ino, new_size,
                                       &cut);
            }
            if (ts != STM_OK) { rs = ts; goto out; }
            fs_step_gap(fs, dataset_id, ino);
        }
        /* Grow case: just update si_size. The extent layer's sparse-
         * read semantics return 0 for offsets in [cur_size, new_size)
         * that have no extent record — POSIX-correct zero-fill. */

        iv.si_size = stm_store_le64(new_size);
        fs_stamp_mtime_ctime_now(&iv);
        rs = fs_data_iset_locked(fs, iidx, dataset_id, ino, &iv, cut);
        goto out;
    }

    /* SYMLINK / DEVICE — not a regular-file kind; rejected. */
    rs = STM_ENOTSUPPORTED;

out:
    stm_inode_unpin(iidx, h);
    fs_txn_unlock_global(fs, &tx);
    return rs;
}

/* ========================================================================= */
/* P8-POSIX-7a-seals: file seals.                                             */
/* ========================================================================= */

/* R82 P3-3: drift guard between the public STM_FS_SEAL_* constants in
 * fs.h and the inode-internal STM_INO_FLAG_SEAL_* bits in inode.h.
 * The two must stay numerically identical or the seal mask check in
 * stm_fs_add_seals would let through bits that the enforcement seams
 * (fs_write_regular_locked + stm_fs_truncate) read directly off
 * si_flags. Catch any drift at compile time. */
_Static_assert(STM_FS_SEAL_MASK == STM_INO_FLAG_SEAL_MASK,
               "fs.h SEAL mask must match inode.h SEAL mask");
_Static_assert(STM_FS_SEAL_SEAL == STM_INO_FLAG_SEAL_SEAL,
               "STM_FS_SEAL_SEAL must match STM_INO_FLAG_SEAL_SEAL");
_Static_assert(STM_FS_SEAL_SHRINK == STM_INO_FLAG_SEAL_SHRINK,
               "STM_FS_SEAL_SHRINK must match STM_INO_FLAG_SEAL_SHRINK");
_Static_assert(STM_FS_SEAL_GROW == STM_INO_FLAG_SEAL_GROW,
               "STM_FS_SEAL_GROW must match STM_INO_FLAG_SEAL_GROW");
_Static_assert(STM_FS_SEAL_WRITE == STM_INO_FLAG_SEAL_WRITE,
               "STM_FS_SEAL_WRITE must match STM_INO_FLAG_SEAL_WRITE");
_Static_assert(STM_FS_SEAL_FUTURE_WRITE == STM_INO_FLAG_SEAL_FUTURE_WRITE,
               "STM_FS_SEAL_FUTURE_WRITE must match STM_INO_FLAG_SEAL_FUTURE_WRITE");

static stm_status fs_add_seals(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                               uint32_t seals)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */
    /* Reject any out-of-mask bit so future format extensions can rely
     * on every set bit being a known seal. */
    if ((seals & ~(uint32_t)STM_FS_SEAL_MASK) != 0u) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }

    struct stm_inode_value iv = {0};
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
    if (ls != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return ls;
    }

    uint32_t cur_flags = stm_load_le32(iv.si_flags);

    /* SEAL is sticky: once set, no further additions are accepted —
     * even no-op re-adds of already-set bits, per Linux fcntl(2)
     * behavior on a SEAL-sealed inode (every F_ADD_SEALS returns
     * EPERM regardless of the requested mask). The exception is
     * `seals == 0` which is a trivial no-op + allowed. */
    if ((cur_flags & STM_INO_FLAG_SEAL_SEAL) && seals != 0u) {
        stm_rwlock_unlock(&fs->global);
        return STM_EPERM;
    }

    /* No-op: every requested bit already set (or seals == 0).
     * Linux returns 0 with no inode mutation. We mirror — no ctime
     * bump, no inode_set call, no persistence churn. */
    uint32_t new_flags = cur_flags | seals;
    if (new_flags == cur_flags) {
        stm_rwlock_unlock(&fs->global);
        return STM_OK;
    }

    iv.si_flags = stm_store_le32(new_flags);
    /* Seals are inode metadata — bump ctime (matches Linux behavior:
     * `kernel/fs/inode.c::file_seals_change` unconditionally calls
     * `inode_inc_iversion + ctime stamp` on a successful F_ADD_SEALS).
     * R76 P3-1 / R78 P3-1 lock-posture infallibility: only fields
     * touched are si_flags + ctime. */
    fs_stamp_ctime_now(&iv);
    stm_status rs = fs_claim_ns(fs, dataset_id, 1u, 0u);
    if (rs == STM_OK) rs = fs_admit(fs);
    if (rs == STM_OK) rs = stm_inode_set(iidx, dataset_id, ino, &iv);
    stm_rwlock_unlock(&fs->global);
    return rs;
}

stm_status stm_fs_get_seals(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                                uint32_t *out_seals)
{
    /* Uniform out-param contract (R57 P3-5 / R58 P3-1): zero-init
     * BEFORE arg validation so callers observing on STM_EINVAL see a
     * defined value (0). */
    if (out_seals) *out_seals = 0;
    if (!fs || !out_seals) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5 R166 P2-1: seal reads on snap-view not surfaced at
     * v1.0 — explicit STM_ENOTSUPPORTED. */
    if (fs_ino_is_synth(ino)) return STM_ENOTSUPPORTED;

    /* 9.8-LF-3c: wait-free read — atomic wedge gate + EBR pin around
     * the concurrent inode lookup. No fs->global rwlock held. */
    FS_GUARD_READ_LOCKLESS(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    struct stm_inode_value iv = {0};
    stm_ebr_enter(ebr);
    stm_status ls = stm_inode_lookup_concurrent(iidx, ebr, dataset_id, ino, &iv);
    stm_ebr_exit(ebr);
    if (ls == STM_ECORRUPT || ls == STM_EBUSY) {
        /* R171 P1-1 SH-fallback. See stm_fs_stat for rationale. */
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        iidx = stm_sync_inode_index(fs->sync);
        if (!iidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        ls = stm_inode_lookup(iidx, dataset_id, ino, &iv);
        stm_rwlock_unlock(&fs->global);
    }
    if (ls != STM_OK) return ls;

    *out_seals = stm_load_le32(iv.si_flags) & (uint32_t)STM_FS_SEAL_MASK;
    return STM_OK;
}

/* ========================================================================= */
/* P8-POSIX-7c: file handles (name_to_handle_at + open_by_handle_at).         */
/* ========================================================================= */

static stm_status fs_name_to_handle_resolve(stm_fs *fs, uint64_t dataset_id,
                                            uint64_t parent_ino,
                                            const uint8_t *name,
                                            uint8_t name_len,
                                            stm_fs_file_handle *out_handle)
{
    /* Uniform out-param contract — zero-init BEFORE arg validation. */
    if (out_handle) memset(out_handle, 0, sizeof *out_handle);
    if (!fs || !name || !out_handle) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || parent_ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5 R166 P2-3: refuse synth parent up-front for clarity.
     * The downstream `fs_load_parent_dir` against the live iidx
     * returns STM_ENOENT for synth inos anyway; this gate documents
     * the intent ("file handles are for live-tree inodes only"). */
    if (fs_ino_is_synth(parent_ino)) return STM_ENOTSUPPORTED;

    stm_status nv = fs_validate_dirent_name(name, name_len);
    if (nv != STM_OK) return nv;

    /* 9.8-LF-3c: wait-free name-to-handle. All three subsystem reads
     * (parent inode, dirent lookup, child inode) under a single EBR
     * critical section. */
    FS_GUARD_READ_LOCKLESS(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    stm_ebr_enter(ebr);

    /* Validate parent is a directory + look up the child. */
    struct stm_inode_value pv = {0};
    uint64_t child_ino = 0, child_gen = 0;
    uint8_t  child_type = 0;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    bool need_fallback = fs->name_to_handle_locked_only;
#else
    bool need_fallback = false;
#endif
    stm_status sps = need_fallback
        ? STM_EBUSY
        : stm_inode_lookup_concurrent(iidx, ebr, dataset_id, parent_ino, &pv);
    if (sps == STM_ECORRUPT || sps == STM_EBUSY) {
        need_fallback = true;
    } else if (sps != STM_OK) {
        stm_ebr_exit(ebr);
        return sps;
    } else {
        uint32_t pmode = stm_load_le32(pv.si_mode);
        if ((pmode & (uint32_t)S_IFMT) != (uint32_t)S_IFDIR) {
            stm_ebr_exit(ebr);
            return STM_ENOTDIR;
        }
    }

    if (!need_fallback) {
        stm_status ds = stm_dirent_lookup_concurrent(didx, ebr, dataset_id,
                                                         parent_ino,
                                                         name, name_len,
                                                         &child_ino, &child_gen,
                                                         &child_type);
        if (ds == STM_ECORRUPT || ds == STM_EBUSY) {
            need_fallback = true;
        } else if (ds != STM_OK) {
            stm_ebr_exit(ebr);
            return ds;
        } else {
            struct stm_inode_value cv;
            stm_status cs = stm_inode_lookup_concurrent(iidx, ebr, dataset_id,
                                                        child_ino, &cv);
            if (cs == STM_ECORRUPT || cs == STM_EBUSY) {
                need_fallback = true;
            } else if (cs != STM_OK || !fs_named_by(&cv, child_gen)) {
                stm_ebr_exit(ebr);
                return cs != STM_OK ? cs : STM_ENOENT;
            }
        }
    }
    /* The gen is the one the name's record carries, read with the ino:
     * the handle names the file the name resolved to. The child's inode
     * is read only to tell a dead name (fs_name_live_locked), which has
     * no handle: nothing holds the child here, so that read can find a
     * later tenant (the file freed and its ino reused in between), whose
     * identity the handle must not take. */
    stm_ebr_exit(ebr);

    if (need_fallback) {
        /* R171 P1-1 SH-fallback. See stm_fs_stat for rationale. */
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        iidx = stm_sync_inode_index(fs->sync);
        didx = stm_sync_dirent_index(fs->sync);
        if (!iidx || !didx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        stm_status ps2 = fs_load_parent_dir(iidx, dataset_id, parent_ino, &pv);
        if (ps2 != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return ps2;
        }
        stm_status ds2 = stm_dirent_lookup(didx, dataset_id, parent_ino,
                                              name, name_len,
                                              &child_ino, &child_gen,
                                              &child_type);
        if (ds2 == STM_OK) {
            bool live = false;
            ds2 = fs_name_live_locked(iidx, dataset_id, child_ino, child_gen,
                                      &live, NULL);
            if (ds2 == STM_OK && !live) ds2 = STM_ENOENT;
        }
        stm_rwlock_unlock(&fs->global);
        if (ds2 != STM_OK) return ds2;
    }

    out_handle->h_magic      = stm_store_le32(STM_FS_HANDLE_MAGIC);
    out_handle->h_version    = stm_store_le32(STM_FS_HANDLE_VERSION);
    /* R83 P2-1: bind handle to pool_uuid for cross-pool isolation.
     * Two pools' independent ino allocators can produce identical
     * (ds=1, ino=N, gen=0) triples — without pool_uuid, a handle
     * from pool A presented to pool B would silently open a different
     * file. The structural fix forecloses this confused-deputy. */
    {
        const uint64_t *pu = stm_pool_uuid(fs->pool);
        out_handle->h_pool_uuid[0] = stm_store_le64(pu[0]);
        out_handle->h_pool_uuid[1] = stm_store_le64(pu[1]);
    }
    out_handle->h_dataset_id = stm_store_le64(dataset_id);
    out_handle->h_ino        = stm_store_le64(child_ino);
    out_handle->h_si_gen     = stm_store_le64(child_gen);
    return STM_OK;
}

/* Whether the dataset's last commit holds `ino` at `gen`. Inos and gens
 * issued since are lost by a crash and issued again after it, so only a
 * committed incarnation may be named by a handle. fs->global SH keeps out
 * the commits that take it EX, and an fs->txn span the reclaim commits
 * that run under SH (they take fs->txn WRLOCK), so the durable root and
 * its nodes stay put for the read. */
static stm_status fs_incarnation_committed(stm_fs *fs, uint64_t ds,
                                           uint64_t ino, uint64_t gen,
                                           bool *out_committed)
{
    *out_committed = false;
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_READ(fs);
    stm_inode_index   *iidx = stm_sync_inode_index(fs->sync);
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!iidx || !didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    fs_txn_rd(fs);
    stm_status rc = STM_OK;
    /* A dataset made since the last commit is lost by a crash with every
     * file in it, and its id is given out again. A clone's engine opens
     * at its origin snapshot's root, which the check below would read as
     * durable. */
    if (ds >= stm_sync_durable_next_dataset_id(fs->sync)) goto out;
    stm_btree_engine *eng = NULL;
    rc = stm_dataset_index_get_engine(didx, ds, &eng);
    uint64_t rp = 0, rg = 0;
    uint8_t rcs[32] = {0};
    if (rc == STM_OK) {
        rc = stm_btree_engine_get_root(eng, &rp, &rg, rcs);
        /* A tree never committed holds nothing a crash keeps. */
        if (rc == STM_EINVAL) {
            rc = STM_OK;
            goto out;
        }
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (rc == STM_OK && fs->handle_read_hook)
        fs->handle_read_hook(fs->handle_read_hook_arg);
#endif
    struct stm_inode_value v;
    if (rc == STM_OK)
        rc = stm_inode_lookup_at_root(iidx, ds, rp, rg, rcs, ino, &v);
    if (rc == STM_OK)
        *out_committed = stm_load_le64(v.si_gen) == gen;
    else if (rc == STM_ENOENT)
        rc = STM_OK;
out:
    fs_txn_rd_end(fs);
    stm_rwlock_unlock(&fs->global);
    return rc;
}

/* A name re-pointed at a newer file after each commit gives up here. */
#define FS_HANDLE_COMMITS_MAX 3u

stm_status stm_fs_name_to_handle(stm_fs *fs, uint64_t dataset_id,
                                       uint64_t parent_ino,
                                       const uint8_t *name, uint8_t name_len,
                                       stm_fs_file_handle *out_handle)
{
    stm_status rc = fs_name_to_handle_resolve(fs, dataset_id, parent_ino,
                                              name, name_len, out_handle);
    for (unsigned commits = 0; rc == STM_OK; commits++) {
        bool committed = false;
        rc = fs_incarnation_committed(fs, dataset_id,
                                      stm_load_le64(out_handle->h_ino),
                                      stm_load_le64(out_handle->h_si_gen),
                                      &committed);
        if (rc != STM_OK) break;
        if (committed) return STM_OK;
        if (commits == FS_HANDLE_COMMITS_MAX) {
            rc = STM_EBUSY;
            break;
        }
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->handle_commit_hook)
            fs->handle_commit_hook(fs, commits, false,
                                   fs->handle_commit_hook_arg);
#endif
        rc = stm_fs_commit(fs);
        if (rc != STM_OK) break;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->handle_commit_hook)
            fs->handle_commit_hook(fs, commits, true,
                                   fs->handle_commit_hook_arg);
#endif
        /* The file may have been freed before the commit took it, and the
         * name given to a newer one: resolve it again. */
        rc = fs_name_to_handle_resolve(fs, dataset_id, parent_ino,
                                       name, name_len, out_handle);
    }
    if (out_handle) memset(out_handle, 0, sizeof *out_handle);
    return rc;
}

stm_status stm_fs_open_by_handle(stm_fs *fs,
                                       const stm_fs_file_handle *handle,
                                       uint64_t *out_ino)
{
    /* Uniform out-param contract. */
    if (out_ino) *out_ino = 0;
    if (!fs || !handle || !out_ino) return STM_EINVAL;

    /* Validate the wire-format header BEFORE touching the inode index.
     * R83 P3-2: magic mismatch returns STM_EINVAL (was STM_EBADTAG in
     * the substantive); STM_EBADTAG's status string "aead tag mismatch"
     * doesn't fit handle-magic mismatch — that's structural validation
     * of caller-provided bytes, semantically EINVAL. Version mismatch
     * is STM_EBADVERSION (handle from a different v2 release; caller
     * must regenerate). */
    if (stm_load_le32(handle->h_magic) != STM_FS_HANDLE_MAGIC) {
        return STM_EINVAL;
    }
    if (stm_load_le32(handle->h_version) != STM_FS_HANDLE_VERSION) {
        return STM_EBADVERSION;
    }

    uint64_t ds = stm_load_le64(handle->h_dataset_id);
    uint64_t ino = stm_load_le64(handle->h_ino);
    uint64_t want_gen = stm_load_le64(handle->h_si_gen);
    if (ds == 0u || ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5 R166 P2-3: refuse synth-encoded handle. A forged
     * handle with bit 63 set would otherwise miss the live iidx +
     * surface STM_ENOENT; STM_ESTALE matches POSIX semantics for
     * "handle describes nothing under this mount". */
    if (fs_ino_is_synth(ino)) return STM_ESTALE;

    /* 9.8-LF-3c: wait-free open-by-handle. fs->pool is immutable
     * post-mount (set in fs_new + never reassigned), so pool_uuid can
     * be read outside any rwlock. */
    FS_GUARD_READ_LOCKLESS(fs);
    FS_GUARD_DATASET_SERVES(fs, ds);

    /* R83 P2-1: cross-pool isolation. */
    {
        const uint64_t *pu = stm_pool_uuid(fs->pool);
        if (stm_load_le64(handle->h_pool_uuid[0]) != pu[0] ||
            stm_load_le64(handle->h_pool_uuid[1]) != pu[1]) {
            return STM_ESTALE;
        }
    }

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    /* R83 P2-2: distinguish STM_ENOENT (never existed) from STM_ESTALE
     * (was here, gone now). stm_inode_lookup currently fuses both
     * cases (no record OR record FREED) into a single STM_ENOENT
     * return; we re-discriminate via the (ino < next_ino) heuristic. */
    struct stm_inode_value v = {0};
    stm_ebr_enter(ebr);
    stm_status ls = stm_inode_lookup_concurrent(iidx, ebr, ds, ino, &v);
    stm_ebr_exit(ebr);
    if (ls == STM_ECORRUPT || ls == STM_EBUSY) {
        /* R171 P1-1 SH-fallback. See stm_fs_stat for rationale. */
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        iidx = stm_sync_inode_index(fs->sync);
        if (!iidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        ls = stm_inode_lookup(iidx, ds, ino, &v);
        stm_rwlock_unlock(&fs->global);
    }
    if (ls == STM_ENOENT) {
        /* next_ino may seed the dataset with a scan of its live engine,
         * borrowed unpinned: fs->global SH keeps a rollback or destroy
         * from retiring it under the scan. */
        uint64_t next_ino = 0;
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        iidx = stm_sync_inode_index(fs->sync);
        if (!iidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        stm_status ns = stm_inode_next_ino(iidx, ds, &next_ino);
        stm_rwlock_unlock(&fs->global);
        if (ns != STM_OK) return ns;
        return ino < next_ino ? STM_ESTALE : STM_ENOENT;
    }
    if (ls != STM_OK) return ls;

    /* Stale-handle detection: gen must match. */
    uint64_t cur_gen = stm_load_le64(v.si_gen);
    if (cur_gen != want_gen) return STM_ESTALE;

    *out_ino = ino;
    return STM_OK;
}

/* ========================================================================= */
/* P8-POSIX-9: stm_fs_rename.                                                 */
/* ========================================================================= */

/* Admit a rollback's restore of dst's name and link, inside the rename's
 * span, after the rename mutated. Claimed up front, its
 * FS_DIRENT_ALLOC_PUTS would ride on every overwriting rename, refusing
 * renames near a full area that fit, for a path that runs only when the
 * engine fails a later step; the link back is paid by the stamps (and
 * src's tombstone, when the install failed) the rollback never writes.
 * Refused, the rename wedges as for a restore that failed, at the last
 * good commit, where dst's name still stands. */
static bool fs_rename_restore_claimed(stm_fs *fs, uint64_t dataset_id)
{
    return fs_claim_ns(fs, dataset_id, FS_DIRENT_ALLOC_PUTS, 0u) == STM_OK &&
           fs_admit_in_span(fs) == STM_OK;
}

/* Gives an overwriting rename's dst back its name and, for a live dst,
 * the link the rename took, under the pins and fs->global SH; false when
 * it cannot, and the caller wedges. A dead dst gets only its record back
 * (fs_name_live_locked). A dst the rename freed cannot come back: its
 * records are gone, and a name restored to (dst_ino, dst_gen) would
 * name whatever file reuses the ino next. One it left an orphan, because
 * it was open or had more records than could go with its name, is whole and
 * takes its name back. */
static bool fs_rename_restore_dst_locked(stm_inode_index *iidx,
                                         stm_dirent_index *didx,
                                         uint64_t dataset_id,
                                         uint64_t dst_parent_ino,
                                         const uint8_t *dst_name,
                                         uint8_t dst_name_len,
                                         uint64_t dst_ino, uint64_t dst_gen,
                                         uint8_t dst_type, bool dst_live,
                                         stm_inode_fate dst_fate)
{
    if (dst_fate == STM_INODE_FATE_FREED) return false;
    if (stm_dirent_alloc_replacing(didx, dataset_id, dst_parent_ino, dst_name,
                                   dst_name_len, dst_ino, dst_gen,
                                   dst_type) != STM_OK)
        return false;
    if (!dst_live) return true;
    return (dst_fate == STM_INODE_FATE_ORPHANED
                ? stm_inode_materialize(iidx, dataset_id, dst_ino)
                : stm_inode_link(iidx, dataset_id, dst_ino)) == STM_OK;
}

/* rename(d/a, d/a) moves nothing, but the name must exist and be live
 * (Linux: ENOENT; a dead name names no file) and NOREPLACE finds it in
 * place (Linux: EEXIST, checked
 * before the source == target return). The directory's shared pin
 * holds the name. */
static stm_status fs_rename_onto_itself(stm_fs *fs, uint64_t dataset_id,
                                        uint64_t parent_ino,
                                        const uint64_t *gen,
                                        const uint8_t *name,
                                        uint8_t name_len, uint32_t flags)
{
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);
    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    stm_inode_handle *h = NULL;
    stm_status s = fs_pin_shared_if_gen(fs, iidx, dataset_id, parent_ino,
                                        gen, &h);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    struct stm_inode_value pv = {0};
    s = fs_load_parent_dir(iidx, dataset_id, parent_ino, &pv);
    if (s == STM_OK) {
        uint64_t ino = 0, child_gen = 0;
        uint8_t  type = 0;
        s = stm_dirent_lookup(didx, dataset_id, parent_ino, name, name_len,
                              &ino, &child_gen, &type);
        bool live = false;
        if (s == STM_OK)
            s = fs_name_live_locked(iidx, dataset_id, ino, child_gen, &live,
                                    NULL);
        if (s == STM_OK && !live) s = STM_ENOENT;
    }
    if (s == STM_OK && (flags & STM_FS_RENAME_NOREPLACE)) s = STM_EEXIST;
    stm_inode_unpin(iidx, h);
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* One directory, as long as its name is live: a number is reused one generation on. */
typedef struct {
    uint64_t ino;
    uint64_t gen;
} fs_dir_id;

/* A set of those: open addressing, ino 0 for an empty slot, since no inode is number 0. */
typedef struct {
    fs_dir_id *slots;
    size_t     cap;
    size_t     n;
} fs_dir_set;

static void fs_dir_set_slot(const fs_dir_id *slots, size_t cap, fs_dir_id id, size_t *out)
{
    uint64_t h = (id.ino ^ (id.gen * 0xC2B2AE3D27D4EB4FULL)) * 0x9E3779B97F4A7C15ULL;
    size_t i = (size_t)(h >> 20) & (cap - 1u);
    while (slots[i].ino != 0u && (slots[i].ino != id.ino || slots[i].gen != id.gen))
        i = (i + 1u) & (cap - 1u);
    *out = i;
}

/* Adds id. *out_new says whether it was absent. */
static stm_status fs_dir_set_add(fs_dir_set *set, fs_dir_id id, bool *out_new)
{
    if ((set->n + 1u) * 2u > set->cap) {
        size_t cap = set->cap ? set->cap * 2u : 64u;
        fs_dir_id *grown = calloc(cap, sizeof *grown);
        if (!grown) return STM_ENOMEM;
        for (size_t i = 0; i < set->cap; i++) {
            if (set->slots[i].ino == 0u) continue;
            size_t at = 0;
            fs_dir_set_slot(grown, cap, set->slots[i], &at);
            grown[at] = set->slots[i];
        }
        free(set->slots);
        set->slots = grown;
        set->cap   = cap;
    }
    size_t at = 0;
    fs_dir_set_slot(set->slots, set->cap, id, &at);
    *out_new = set->slots[at].ino == 0u;
    if (*out_new) {
        set->slots[at] = id;
        set->n++;
    }
    return STM_OK;
}

/* Whether `target` is `top` or a directory under it. No inode records its parent, so this walks down, and
 * reads every directory in the subtree once, which costs the entries they hold. A directory met twice means the
 * namespace is already damaged: the walk reports that instead of going round. Directories can appear and
 * go while it runs, but none can move, since moves wait for dir_move_mu. */
static stm_status fs_dir_holds(stm_fs *fs, stm_inode_index *iidx, stm_dirent_index *didx,
                               uint64_t dataset_id, uint64_t top, uint64_t top_gen, uint64_t target,
                               bool *out_holds)
{
    *out_holds = (top == target);
    if (*out_holds) return STM_OK;

    fs_dir_set seen = { 0 };
    size_t todo_cap = 64u, todo_n = 0u;
    fs_dir_id *todo = malloc(todo_cap * sizeof *todo);
    bool added = false;
    stm_status s = todo ? fs_dir_set_add(&seen, (fs_dir_id){ .ino = top, .gen = top_gen }, &added)
                        : STM_ENOMEM;
    if (s == STM_OK) todo[todo_n++] = (fs_dir_id){ .ino = top, .gen = top_gen };

    while (s == STM_OK && todo_n > 0u && !*out_holds) {
        fs_dir_id dir = todo[--todo_n];
        stm_dirent_child *kids = NULL;
        size_t n = 0;
        s = stm_dirent_child_dirs(didx, dataset_id, dir.ino, &kids, &n);
        /* Asked after the read: a directory queued earlier may be gone, its number already another
         * directory's. A generation never returns, so one still live now was that directory throughout. */
        bool dir_live = false;
        if (s == STM_OK) s = fs_name_live_locked(iidx, dataset_id, dir.ino, dir.gen, &dir_live, NULL);
        for (size_t i = 0; s == STM_OK && dir_live && i < n; i++) {
            bool live = false;
            s = fs_name_live_locked(iidx, dataset_id, kids[i].ino, kids[i].gen, &live, NULL);
            if (s != STM_OK || !live) continue;
            if (kids[i].ino == target) {
                *out_holds = true;
                break;
            }
            s = fs_dir_set_add(&seen, (fs_dir_id){ .ino = kids[i].ino, .gen = kids[i].gen }, &added);
            if (s != STM_OK) break;
            if (!added) {
                s = STM_ECORRUPT;
                break;
            }
            if (todo_n == todo_cap) {
                fs_dir_id *grown = realloc(todo, todo_cap * 2u * sizeof *todo);
                if (!grown) {
                    s = STM_ENOMEM;
                    break;
                }
                todo = grown;
                todo_cap *= 2u;
            }
            todo[todo_n++] = (fs_dir_id){ .ino = kids[i].ino, .gen = kids[i].gen };
        }
        free(kids);
        if (s == STM_OK && !*out_holds) fs_rename_walk_gap(fs, STM_FS_RENAME_WALK_DIR);
    }
    free(todo);
    free(seen.slots);
    return s;
}

static stm_status fs_rename_once(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t src_parent_ino,
                                 const uint64_t *gen_src_dir,
                                 const uint8_t *src_name, uint8_t src_name_len,
                                 uint64_t dst_parent_ino,
                                 const uint64_t *gen_dst_dir,
                                 const uint8_t *dst_name, uint8_t dst_name_len,
                                 uint32_t flags, uint64_t *out_big)
{
    *out_big = 0;
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || src_parent_ino == 0u || dst_parent_ino == 0u) {
        return STM_EINVAL;
    }
    /* 9.7-impl-5: any synth parent → EROFS. */
    if (fs_ino_is_synth(src_parent_ino) || fs_ino_is_synth(dst_parent_ino))
        return STM_EROFS;
    if ((flags & ~(uint32_t)(STM_FS_RENAME_NOREPLACE |
                              STM_FS_RENAME_EXCHANGE  |
                              STM_FS_RENAME_WHITEOUT)) != 0u) return STM_EINVAL;
    /* RENAME_EXCHANGE + RENAME_NOREPLACE are mutually exclusive
     * (POSIX-aligned: Linux returns EINVAL on the combination). */
    if ((flags & STM_FS_RENAME_EXCHANGE) &&
        (flags & STM_FS_RENAME_NOREPLACE)) {
        return STM_EINVAL;
    }
    /* P8-POSIX-9b: RENAME_WHITEOUT cannot combine with EXCHANGE
     * (the EXCHANGE-then-whiteout combination is semantically
     * incoherent — EXCHANGE preserves both names, WHITEOUT
     * replaces src with a whiteout marker). Linux refuses with
     * EINVAL. RENAME_WHITEOUT | RENAME_NOREPLACE IS allowed
     * per Linux semantics ("rename with whiteout, refuse if dst
     * exists"). */
    if ((flags & STM_FS_RENAME_WHITEOUT) &&
        (flags & STM_FS_RENAME_EXCHANGE)) {
        return STM_EINVAL;
    }

    stm_status nv = fs_validate_dirent_name(src_name, src_name_len);
    if (nv != STM_OK) return nv;
    nv = fs_validate_dirent_name(dst_name, dst_name_len);
    if (nv != STM_OK) return nv;

    if (src_parent_ino == dst_parent_ino &&
        src_name_len == dst_name_len &&
        memcmp(src_name, dst_name, src_name_len) == 0) {
        return fs_rename_onto_itself(fs, dataset_id, src_parent_ino,
                                     gen_src_dir, src_name, src_name_len,
                                     flags);
    }

    /* A rollback that cannot restore what it undid wedges the fs in
     * place (fs_mark_wedged_locked), before it releases its pins and
     * fs->global: stm_fs_mark_wedged would take fs->global itself (a
     * self-deadlock under the held SH, R133 P1-2), and a wedge after the
     * unlock leaves a window in which a writer queued behind this section
     * (a commit takes EX, then checks the wedge) runs on, and can
     * persist, the half-undone state. */
    bool should_wedge = false;

    /* PARALLEL-3 impl-3: SH path. Pin up to four inodes
     * (src_parent + dst_parent + src_ino + dst_ino if overwrite/
     * EXCHANGE) in canonical ascending (dataset_id, ino) order via
     * stm_inode_pin_many — the first place NoCircularWait in
     * compound_ops_per_inode.tla becomes load-bearing under more
     * than 2 inodes. */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) {
        return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                dst_parent_ino, gen_dst_dir, STM_EINVAL);
    }

    /* Pre-pin parent validation — fast-path STM_ENOENT/STM_ENOTDIR
     * before pinning. Post-pin we re-load both parents under pin and
     * re-check si_mode (TOCTOU defense — between this load and the
     * pin acquisition a concurrent writer holding the parent's pin
     * could rmdir it). */
    struct stm_inode_value spv = {0};
    stm_status sps = fs_load_parent_dir(iidx, dataset_id, src_parent_ino, &spv);
    if (sps != STM_OK) {
        return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                dst_parent_ino, gen_dst_dir, sps);
    }
    if (src_parent_ino != dst_parent_ino) {
        struct stm_inode_value dpv = {0};
        stm_status dps = fs_load_parent_dir(iidx, dataset_id,
                                                dst_parent_ino, &dpv);
        if (dps != STM_OK) {
            return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                    dst_parent_ino, gen_dst_dir, dps);
        }
    }

    /* Retry-restart loop for TOCTOU re-verify of src + dst dirents
     * under pin. Matches fs_unlink_inode_and_dirent's discipline
     * (PARALLEL-3 impl-2 lookup-pin-reverify), generalised to the
     * two-dirent case. FS_UNLINK_MAX_ATTEMPTS bounds livelock
     * potential under high contention. */
    uint64_t src_ino = 0, src_gen = 0;
    uint8_t  src_type = 0;
    uint64_t dst_ino = 0, dst_gen = 0;
    uint8_t  dst_type = 0;
    bool dst_exists = false;
    bool dst_live = false;              /* fs_name_live_locked */
    stm_inode_handle *handles[4] = {0};
    size_t n_handles = 0;
    int attempts = 0;

    for (;;) {
        if (attempts++ >= FS_UNLINK_MAX_ATTEMPTS) {
            return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                    dst_parent_ino, gen_dst_dir, STM_EAGAIN);
        }

        /* Pre-pin lookup of src. */
        uint64_t src_ino_obs = 0, src_gen_obs = 0;
        uint8_t  src_type_obs = 0;
        stm_status srs = stm_dirent_lookup(didx, dataset_id, src_parent_ino,
                                                src_name, src_name_len,
                                                &src_ino_obs, &src_gen_obs,
                                                &src_type_obs);
        /* A dead src names no file. */
        bool src_live_obs = false;
        if (srs == STM_OK)
            srs = fs_name_live_locked(iidx, dataset_id, src_ino_obs,
                                      src_gen_obs, &src_live_obs, NULL);
        if (srs == STM_OK && !src_live_obs) srs = STM_ENOENT;
        if (srs != STM_OK) {
            return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                    dst_parent_ino, gen_dst_dir, srs);
        }

        /* Pre-pin lookup of dst. */
        uint64_t dst_ino_obs = 0, dst_gen_obs = 0;
        uint8_t  dst_type_obs = 0;
        stm_status drs = stm_dirent_lookup(didx, dataset_id, dst_parent_ino,
                                                dst_name, dst_name_len,
                                                &dst_ino_obs, &dst_gen_obs,
                                                &dst_type_obs);
        bool dst_exists_obs = (drs == STM_OK);
        if (drs != STM_OK && drs != STM_ENOENT) {
            return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                    dst_parent_ino, gen_dst_dir, drs);
        }
        /* A dead dst is still an entry (NOREPLACE finds it), but no file
         * to exchange with, and its inode is not its own: it is not
         * pinned, and an overwrite replaces only its record. */
        bool dst_live_obs = false;
        if (dst_exists_obs) {
            stm_status dls0 = fs_name_live_locked(iidx, dataset_id,
                                                  dst_ino_obs, dst_gen_obs,
                                                  &dst_live_obs, NULL);
            if (dls0 != STM_OK) {
                return fs_refuse_unlock(fs, dataset_id, src_parent_ino,
                                        gen_src_dir, dst_parent_ino,
                                        gen_dst_dir, dls0);
            }
        }

        /* Pre-pin flag checks that don't depend on inode state. */
        if (dst_exists_obs && (flags & STM_FS_RENAME_NOREPLACE)) {
            return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                    dst_parent_ino, gen_dst_dir, STM_EEXIST);
        }
        if ((flags & STM_FS_RENAME_EXCHANGE) && !dst_live_obs) {
            return fs_refuse_unlock(fs, dataset_id, src_parent_ino, gen_src_dir,
                                    dst_parent_ino, gen_dst_dir, STM_ENOENT);
        }

        /* Build the pin set, deduplicating against earlier entries.
         * In canonical-output ordering: src_parent, dst_parent (if
         * distinct), src_ino (if distinct from parents), dst_ino (if
         * dst_exists_obs && distinct). The pin_many helper sorts
         * internally; we only need correctness of the set + the
         * de-dup. We rely on caller-side dedup because pin_many
         * refuses duplicate (ds, ino) pairs with STM_EINVAL. */
        struct stm_inode_pin_request reqs[4];
        size_t n_reqs = 0;
        reqs[n_reqs].dataset_id = dataset_id;
        reqs[n_reqs].ino        = src_parent_ino;
        n_reqs++;
        if (dst_parent_ino != src_parent_ino) {
            reqs[n_reqs].dataset_id = dataset_id;
            reqs[n_reqs].ino        = dst_parent_ino;
            n_reqs++;
        }
        {
            bool seen = false;
            for (size_t i = 0u; i < n_reqs; i++) {
                if (reqs[i].ino == src_ino_obs) { seen = true; break; }
            }
            if (!seen) {
                reqs[n_reqs].dataset_id = dataset_id;
                reqs[n_reqs].ino        = src_ino_obs;
                n_reqs++;
            }
        }
        if (dst_live_obs) {
            bool seen = false;
            for (size_t i = 0u; i < n_reqs; i++) {
                if (reqs[i].ino == dst_ino_obs) { seen = true; break; }
            }
            if (!seen) {
                reqs[n_reqs].dataset_id = dataset_id;
                reqs[n_reqs].ino        = dst_ino_obs;
                n_reqs++;
            }
        }

        fs_name_read_gap(fs, dataset_id);
        stm_inode_handle *new_handles[4] = {0};
        stm_status pp = stm_inode_pin_many(iidx, reqs, n_reqs, new_handles);
        if (pp == STM_ENOENT) {
            /* Some target inode disappeared between lookup and pin —
             * retry from lookup (the dirent may now resolve to a
             * different inode, or src/dst may have moved). */
            continue;
        }
        if (pp != STM_OK)
            return fs_refuse_unlock(fs, dataset_id, src_parent_ino,
                                    gen_src_dir, dst_parent_ino, gen_dst_dir,
                                    pp);

        /* Under the pins: the caller's directories, or none. */
        stm_status gs = fs_gen_check_locked(fs, dataset_id, src_parent_ino,
                                            gen_src_dir);
        if (gs == STM_OK)
            gs = fs_gen_check_locked(fs, dataset_id, dst_parent_ino,
                                     gen_dst_dir);
        if (gs != STM_OK) {
            for (size_t i = 0u; i < n_reqs; i++) {
                stm_inode_unpin(iidx, new_handles[i]);
            }
            fs_txn_unlock_global(fs, &tx);
            return gs;
        }

        /* Re-verify under pin: re-lookup src + dst, confirm they
         * resolve to the same (ino, gen, type) we observed pre-pin.
         * Any divergence means a concurrent writer mutated between
         * our lookup + pin — unpin + retry. */
        uint64_t src_ino_chk = 0, src_gen_chk = 0;
        uint8_t  src_type_chk = 0;
        stm_status srs_chk = stm_dirent_lookup(didx, dataset_id,
                                                    src_parent_ino,
                                                    src_name, src_name_len,
                                                    &src_ino_chk, &src_gen_chk,
                                                    &src_type_chk);
        if (srs_chk != STM_OK || src_ino_chk != src_ino_obs ||
            src_gen_chk != src_gen_obs || src_type_chk != src_type_obs) {
            for (size_t i = 0u; i < n_reqs; i++) {
                stm_inode_unpin(iidx, new_handles[i]);
            }
            if (srs_chk != STM_OK && srs_chk != STM_ENOENT) {
                fs_txn_unlock_global(fs, &tx);
                return srs_chk;
            }
            continue;
        }
        uint64_t dst_ino_chk = 0, dst_gen_chk = 0;
        uint8_t  dst_type_chk = 0;
        stm_status drs_chk = stm_dirent_lookup(didx, dataset_id,
                                                    dst_parent_ino,
                                                    dst_name, dst_name_len,
                                                    &dst_ino_chk, &dst_gen_chk,
                                                    &dst_type_chk);
        bool dst_exists_chk = (drs_chk == STM_OK);
        if ((drs_chk != STM_OK && drs_chk != STM_ENOENT) ||
            dst_exists_chk != dst_exists_obs ||
            (dst_exists_chk && (dst_ino_chk != dst_ino_obs ||
                                 dst_gen_chk != dst_gen_obs ||
                                 dst_type_chk != dst_type_obs))) {
            for (size_t i = 0u; i < n_reqs; i++) {
                stm_inode_unpin(iidx, new_handles[i]);
            }
            if (drs_chk != STM_OK && drs_chk != STM_ENOENT) {
                fs_txn_unlock_global(fs, &tx);
                return drs_chk;
            }
            continue;
        }

        /* Re-verify parents are still dirs under their pins. */
        struct stm_inode_value spv_chk = {0};
        stm_status sp_chk = fs_load_parent_dir(iidx, dataset_id,
                                                    src_parent_ino, &spv_chk);
        if (sp_chk != STM_OK) {
            for (size_t i = 0u; i < n_reqs; i++) {
                stm_inode_unpin(iidx, new_handles[i]);
            }
            fs_txn_unlock_global(fs, &tx);
            return sp_chk;
        }
        if (src_parent_ino != dst_parent_ino) {
            struct stm_inode_value dpv_chk = {0};
            stm_status dp_chk = fs_load_parent_dir(iidx, dataset_id,
                                                        dst_parent_ino,
                                                        &dpv_chk);
            if (dp_chk != STM_OK) {
                for (size_t i = 0u; i < n_reqs; i++) {
                    stm_inode_unpin(iidx, new_handles[i]);
                }
                fs_txn_unlock_global(fs, &tx);
                return dp_chk;
            }
        }

        /* The verdicts again, under the pins; one that changed since
         * the look sends the rename round again. */
        bool src_live_chk = false, dst_live_chk = false;
        stm_status lv = fs_name_live_locked(iidx, dataset_id, src_ino_obs,
                                            src_gen_obs, &src_live_chk, NULL);
        if (lv == STM_OK && dst_exists_obs)
            lv = fs_name_live_locked(iidx, dataset_id, dst_ino_obs,
                                     dst_gen_obs, &dst_live_chk, NULL);
        if (lv != STM_OK || src_live_chk != src_live_obs ||
            dst_live_chk != dst_live_obs) {
            for (size_t i = 0u; i < n_reqs; i++) {
                stm_inode_unpin(iidx, new_handles[i]);
            }
            if (lv != STM_OK) {
                fs_txn_unlock_global(fs, &tx);
                return lv;
            }
            continue;
        }

        /* TOCTOU re-verify passed; commit to this set of pins. */
        src_ino    = src_ino_obs;
        src_gen    = src_gen_obs;
        src_type   = src_type_obs;
        dst_ino    = dst_ino_obs;
        dst_gen    = dst_gen_obs;
        dst_type   = dst_type_obs;
        dst_exists = dst_exists_obs;
        dst_live   = dst_live_obs;
        for (size_t i = 0u; i < n_reqs; i++) {
            handles[i] = new_handles[i];
        }
        n_handles = n_reqs;
        break;
    }

    /* Helper macro: unpin every successfully-acquired handle in
     * handles[0..n_handles). Defensive against duplicates: pin_many
     * refused them upfront, so each slot is unique. */
    bool dir_move_held = false;
    #define FS_RENAME_UNPIN_ALL()                              \
        do {                                                    \
            if (dir_move_held) {                                \
                pthread_mutex_unlock(&fs->dir_move_mu);         \
                dir_move_held = false;                          \
            }                                                   \
            for (size_t _i = 0u; _i < n_handles; _i++) {        \
                stm_inode_unpin(iidx, handles[_i]);             \
                handles[_i] = NULL;                             \
            }                                                   \
            n_handles = 0u;                                     \
        } while (0)

    /* Two names of one file: the rename moves nothing and both names
     * stay (POSIX; Linux's vfs_rename returns 0 when source == target,
     * whatever the flags, and NOREPLACE answered EEXIST above). Left to
     * the paths below, dst's name would go and the file would lose a
     * link it still has. */
    if (dst_exists && dst_ino == src_ino && dst_gen == src_gen) {
        FS_RENAME_UNPIN_ALL();
        fs_txn_unlock_global(fs, &tx);
        return STM_OK;
    }

    /* A directory cannot land under itself: nothing could reach it again, and every walk of the
     * tree would stop finding its end. An exchange moves both, so each is asked. Linux and POSIX
     * answer EINVAL. */
    bool moves_src = src_type == STM_DT_DIR;
    bool moves_dst = (flags & STM_FS_RENAME_EXCHANGE) && dst_type == STM_DT_DIR;
    if (moves_src || moves_dst) {
        pthread_mutex_lock(&fs->dir_move_mu);
        dir_move_held = true;
        if (src_parent_ino != dst_parent_ino) {
            bool under = false;
            stm_status hs = STM_OK;
            if (moves_src)
                hs = fs_dir_holds(fs, iidx, didx, dataset_id, src_ino, src_gen, dst_parent_ino, &under);
            if (hs == STM_OK && !under && moves_dst)
                hs = fs_dir_holds(fs, iidx, didx, dataset_id, dst_ino, dst_gen, src_parent_ino, &under);
            if (hs != STM_OK || under) {
                FS_RENAME_UNPIN_ALL();
                fs_txn_unlock_global(fs, &tx);
                return hs != STM_OK ? hs : STM_EINVAL;
            }
            fs_rename_walk_gap(fs, STM_FS_RENAME_WALK_CHECKED);
        }
    }

    /* An exchange: the swap and a revert, both inodes' stamps and both
     * parents'. Otherwise: dst's tombstone and decrement (with its drops
     * when that frees it), the install, src's tombstone and four
     * stamps (dst's own, when it survives), and each unlink's trims; a
     * rollback that restores dst claims its own. */
    struct stm_inode_value dcv = {0};
    size_t dst_e_claimed = 0;
    bool dst_frees = false, dst_drops = false;
    uint64_t puts = 7u, dels = 0u;
    stm_status cl;
    if (flags & STM_FS_RENAME_EXCHANGE) {
        cl = fs_claim_ns(fs, dataset_id, puts, dels);
    } else {
        puts += fs_dirent_alloc_puts(fs, dataset_id, dst_parent_ino, dst_name,
                                     dst_name_len);
        dels = 2u * FS_UNLINK_TRIMS + 1u;       /* + dst's retire */
        cl = fs_claim_ns(fs, dataset_id, puts, dels);
        /* R128 P1-1: dst's value, read under its pin (pin_many above),
         * for the cleanup that follows its free; a dst that cannot be
         * read refuses before anything changes. */
        if (cl == STM_OK && dst_exists && dst_live) {
            cl = stm_inode_lookup(iidx, dataset_id, dst_ino, &dcv);
            dst_frees = cl == STM_OK &&
                        fs_unlink_frees(fs, dataset_id, dst_ino, &dcv);
            if (dst_frees)
                cl = fs_claim_free_drops(fs, dataset_id, dst_ino, &dcv,
                                         &dst_e_claimed, &dst_drops);
        }
    }
    if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    if (cl == STM_ENOSPC && dst_drops) {
        /* dst's records go a few at a time, as an unlink's. */
        dst_frees = false;
        *out_big = dst_ino;
        fs_claim_restart(fs);
        cl = fs_claim_ns(fs, dataset_id, puts, dels);
        if (cl == STM_OK) cl = fs_txn_begin_claim(fs, &tx);
    }
    if (cl != STM_OK) {
        FS_RENAME_UNPIN_ALL();
        fs_txn_unlock_global(fs, &tx);
        return cl;
    }
    /* P8-POSIX-9b: RENAME_EXCHANGE — both src + dst MUST exist.
     * Atomically swap their (ino, gen, type) at the dirent layer
     * via stm_dirent_swap_two. NO inode is created or freed; nlink
     * unchanged on both sides. Composes over dirent.tla::Swap. */
    if (flags & STM_FS_RENAME_EXCHANGE) {
        /* R86 P2-1: the same parent never reaches the check above, and
         * still must not exchange a directory with its own parent. */
        bool src_is_dir = (src_type == STM_DT_DIR);
        bool dst_is_dir = (dst_type == STM_DT_DIR);
        if (src_is_dir && dst_is_dir) {
            if (src_ino == dst_parent_ino || dst_ino == src_parent_ino) {
                FS_RENAME_UNPIN_ALL();
                fs_txn_unlock_global(fs, &tx);
                return STM_EINVAL;
            }
        }
        bool torn = false;
        stm_status ws = stm_dirent_swap_two(didx, dataset_id,
                                                 src_parent_ino,
                                                 src_name, src_name_len,
                                                 dst_parent_ino,
                                                 dst_name, dst_name_len,
                                                 &torn);
        if (ws != STM_OK) {
            /* A half swap names one inode twice and the other not at
             * all: nothing may commit it. */
            if (torn) fs_mark_wedged_locked(fs);
            FS_RENAME_UNPIN_ALL();
            fs_txn_unlock_global(fs, &tx);
            return ws;
        }
        /* Stamp ctime on both inodes (post-swap). Best-effort under
         * R76 P3-1 / R78 P3-1 lock-posture infallibility — only
         * ctime mutates. Both inodes are pinned. */
        struct stm_inode_value siv2 = {0};
        if (stm_inode_lookup(iidx, dataset_id, src_ino, &siv2) == STM_OK) {
            fs_stamp_ctime_now(&siv2);
            (void)stm_inode_set(iidx, dataset_id, src_ino, &siv2);
        }
        struct stm_inode_value div2 = {0};
        if (stm_inode_lookup(iidx, dataset_id, dst_ino, &div2) == STM_OK) {
            fs_stamp_ctime_now(&div2);
            (void)stm_inode_set(iidx, dataset_id, dst_ino, &div2);
        }
        /* The swap rewrote an entry in each parent, so both directories'
         * mtime + ctime move, as on the non-exchange path below (once
         * when the parents are the same). All parents are pinned. */
        struct stm_inode_value spv3 = {0};
        if (stm_inode_lookup(iidx, dataset_id, src_parent_ino, &spv3) == STM_OK) {
            fs_stamp_mtime_ctime_now(&spv3);
            (void)stm_inode_set(iidx, dataset_id, src_parent_ino, &spv3);
        }
        if (src_parent_ino != dst_parent_ino) {
            struct stm_inode_value dpv3 = {0};
            if (stm_inode_lookup(iidx, dataset_id, dst_parent_ino,
                                       &dpv3) == STM_OK) {
                fs_stamp_mtime_ctime_now(&dpv3);
                (void)stm_inode_set(iidx, dataset_id, dst_parent_ino, &dpv3);
            }
        }
        FS_RENAME_UNPIN_ALL();
        fs_txn_unlock_global(fs, &tx);
        return STM_OK;
    }

    /* If dst exists, validate kind compatibility:
     *   - src is dir, dst is non-dir → STM_ENOTDIR (POSIX).
     *   - src is non-dir, dst is dir → STM_EISDIR.
     *   - src is dir, dst is dir AND dst non-empty → STM_ENOTEMPTY. */
    if (dst_exists) {
        bool src_is_dir = (src_type == STM_DT_DIR);
        bool dst_is_dir = (dst_type == STM_DT_DIR);
        if (src_is_dir && !dst_is_dir) {
            FS_RENAME_UNPIN_ALL();
            fs_txn_unlock_global(fs, &tx);
            return STM_ENOTDIR;
        }
        if (!src_is_dir && dst_is_dir) {
            FS_RENAME_UNPIN_ALL();
            fs_txn_unlock_global(fs, &tx);
            return STM_EISDIR;
        }
        if (src_is_dir && dst_is_dir && dst_live) {
            /* A dead dst holds nothing. A check that failed says nothing
             * about emptiness: refuse,
             * as rmdir does, rather than replace a directory that may
             * hold entries. */
            bool empty = false;
            stm_status cs = stm_dirent_dir_is_empty(didx, dataset_id,
                                                    dst_ino, &empty);
            if (cs != STM_OK || !empty) {
                FS_RENAME_UNPIN_ALL();
                fs_txn_unlock_global(fs, &tx);
                return cs != STM_OK ? cs : STM_ENOTEMPTY;
            }
        }
    }

    /* If dst exists: drop dst dirent + drop dst inode (cascade-free
     * if nlink reaches 0). The dirent_unlink empties the slot or turns it
     * into a tombstone in the chain (R79 P3-2: dirent_alloc below walks
     * the chain from Hash[dst_name] and may pick this slot OR an
     * earlier install-eligible slot — either is correct because
     * the chain probes deterministically by hash, so subsequent
     * lookups of dst_name will find the new record). */
    stm_inode_fate dst_fate = STM_INODE_FATE_LINKED;
    if (dst_exists && !dst_live) {
        stm_status du = stm_dirent_unlink_bounded(didx, dataset_id,
                                                  dst_parent_ino, dst_name,
                                                  dst_name_len,
                                                  FS_UNLINK_TRIMS);
        if (du != STM_OK) {
            FS_RENAME_UNPIN_ALL();
            fs_txn_unlock_global(fs, &tx);
            return du;
        }
    } else if (dst_exists) {
        stm_status du = stm_dirent_unlink_bounded(didx, dataset_id,
                                                  dst_parent_ino, dst_name,
                                                  dst_name_len,
                                                  FS_UNLINK_TRIMS);
        if (du != STM_OK) {
            /* Should not happen — we just looked up the entry under
             * the parent's pin AND re-verified it under pin. */
            FS_RENAME_UNPIN_ALL();
            fs_txn_unlock_global(fs, &tx);
            return du;
        }
        stm_status iu = fs_free_injected_failure(fs);
        if (iu == STM_OK)
            iu = stm_inode_unlink_open(iidx, dataset_id, dst_ino,
                                       /*keep=*/!dst_frees, &dst_fate);
        if (iu != STM_OK) {
            /* Rollback: re-create dst dirent. Under dst_parent's pin
             * its chain is as the unlink left it, so there is a slot (the
             * one it emptied or tombstoned, or an earlier one its trims
             * emptied). A name that cannot come back leaves dst an
             * orphan: wedge, as the rollbacks below do. */
            stm_status nb = fs_name_back_injected_failure(fs);
            if (nb == STM_OK)
                nb = stm_dirent_alloc_replacing(didx, dataset_id,
                                                dst_parent_ino, dst_name,
                                                dst_name_len, dst_ino,
                                                dst_gen, dst_type);
            if (nb != STM_OK) fs_mark_wedged_locked(fs);
            fs_rename_rollback_ends(fs);
            FS_RENAME_UNPIN_ALL();
            fs_txn_unlock_global(fs, &tx);
            return iu;
        }
        /* The records keyed by dst's ino go once it is freed, still under
         * its pin; the failed free above kept them, and a whole file. */
        if (dst_fate == STM_INODE_FATE_FREED) {
            (void)fs_freed_inode_cleanup_locked(fs, dataset_id, dst_ino,
                                                &dcv, dst_e_claimed);
            fs_retire_freed_ino_locked(fs, dataset_id, dst_ino);
        }
    }

    /* Install dirent at dst pointing at src_ino: over dst's own entry, the
     * slot that had it will do, wherever an older build put it. Refused
     * there, a rename that had freed dst could not be undone. */
    stm_status as = fs_rename_install_injected_failure(fs);
    if (as == STM_OK && dst_exists)
        as = stm_dirent_alloc_replacing(didx, dataset_id, dst_parent_ino,
                                        dst_name, dst_name_len,
                                        src_ino, src_gen, src_type);
    else if (as == STM_OK)
        as = stm_dirent_alloc(didx, dataset_id, dst_parent_ino,
                              dst_name, dst_name_len,
                              src_ino, src_gen, src_type);
    if (as != STM_OK) {
        /* Roll the overwrite back: dst's name and the link it held. */
        if (dst_exists)
            should_wedge = !fs_rename_restore_claimed(fs, dataset_id) ||
                           !fs_rename_restore_dst_locked(
                               iidx, didx, dataset_id, dst_parent_ino,
                               dst_name, dst_name_len, dst_ino, dst_gen,
                               dst_type, dst_live, dst_fate);
        if (should_wedge) fs_mark_wedged_locked(fs);
        fs_rename_rollback_ends(fs);
        FS_RENAME_UNPIN_ALL();
        fs_txn_unlock_global(fs, &tx);
        return as;
    }

    /* Drop src dirent (or convert to whiteout). Under src_parent's
     * pin this is the straightforward write to a tombstone — should
     * not fail.
     *
     * P8-POSIX-9b RENAME_WHITEOUT: instead of unlinking src (which
     * leaves a TOMBSTONE invisible to readdir), convert src to a
     * WHITEOUT marker. */
    stm_status su = fs_rename_src_drop_injected_failure(fs);
    if (su == STM_OK && (flags & STM_FS_RENAME_WHITEOUT)) {
        su = stm_dirent_whiteout(didx, dataset_id, src_parent_ino,
                                       src_name, src_name_len);
    } else if (su == STM_OK) {
        su = stm_dirent_unlink_bounded(didx, dataset_id, src_parent_ino,
                                       src_name, src_name_len,
                                       FS_UNLINK_TRIMS);
    }
    if (su != STM_OK) {
        /* Defensive rollback (R79 P3-1): drop the dst dirent just
         * installed, then restore the original dst as above. */
        stm_status r0 = stm_dirent_unlink_bounded(didx, dataset_id,
                                                  dst_parent_ino, dst_name,
                                                  dst_name_len, 0u);
        if (r0 != STM_OK) should_wedge = true;
        else if (dst_exists)
            should_wedge = !fs_rename_restore_claimed(fs, dataset_id) ||
                           !fs_rename_restore_dst_locked(
                               iidx, didx, dataset_id, dst_parent_ino,
                               dst_name, dst_name_len, dst_ino, dst_gen,
                               dst_type, dst_live, dst_fate);
        if (should_wedge) fs_mark_wedged_locked(fs);
        fs_rename_rollback_ends(fs);
        FS_RENAME_UNPIN_ALL();
        fs_txn_unlock_global(fs, &tx);
        return su;
    }

    /* P8-POSIX-7a: rename mutates the moved inode's parent + name,
     * which POSIX models as a metadata change → ctime auto-stamps to
     * "now" on src_ino. mtime + btime preserved.
     *
     * R86 P2-2 (P11 close): also stamp src_parent + dst_parent
     * directories' mtime + ctime — POSIX says rename modifies both
     * parent directories. For same-parent rename, stamp once. All
     * targets are pinned. */
    {
        struct stm_inode_value iv2 = {0};
        if (stm_inode_lookup(iidx, dataset_id, src_ino, &iv2) == STM_OK) {
            fs_stamp_ctime_now(&iv2);
            (void)stm_inode_set(iidx, dataset_id, src_ino, &iv2);
        }
        /* A dst that lives on, by another name or open, lost a link. */
        struct stm_inode_value div3 = {0};
        if (dst_exists && dst_live && dst_fate != STM_INODE_FATE_FREED &&
            stm_inode_lookup(iidx, dataset_id, dst_ino, &div3) == STM_OK) {
            fs_stamp_ctime_now(&div3);
            (void)stm_inode_set(iidx, dataset_id, dst_ino, &div3);
        }
        struct stm_inode_value spv2 = {0};
        if (stm_inode_lookup(iidx, dataset_id, src_parent_ino, &spv2) == STM_OK) {
            fs_stamp_mtime_ctime_now(&spv2);
            (void)stm_inode_set(iidx, dataset_id, src_parent_ino, &spv2);
        }
        if (src_parent_ino != dst_parent_ino) {
            struct stm_inode_value dpv2 = {0};
            if (stm_inode_lookup(iidx, dataset_id, dst_parent_ino,
                                       &dpv2) == STM_OK) {
                fs_stamp_mtime_ctime_now(&dpv2);
                (void)stm_inode_set(iidx, dataset_id, dst_parent_ino, &dpv2);
            }
        }
    }

    /* CF-4 C: no eager reclaim for the overwrite-cascade-free path
     * (cf-4c-design.md §4.1). If dst was overwritten + cascade-freed, its
     * extents were dropped to PENDING above via fs_freed_inode_cleanup_
     * locked; they return to FREE at the next commit's sweep or on-demand
     * via the reserve-path backstop (fs_reclaim_on_enospc_locked) -- same
     * deferral as unlink / truncate-shrink / COW-overwrite. Pre-CF-4-C
     * fired a double-commit here per overwriting rename. PENDING is
     * crash-safe (#791 reconcile). */

    FS_RENAME_UNPIN_ALL();
    fs_txn_unlock_global(fs, &tx);
    return STM_OK;
    #undef FS_RENAME_UNPIN_ALL
}

/* ========================================================================= */
/* P8-POSIX-4: stm_fs_readdir.                                                */
/* ========================================================================= */

/* Synthesize a "." or ".." entry into out_entries[idx]. dot_kind = 1
 * for "." (single dot), 2 for ".." (double dot). The synthesized
 * child_ino is caller-provided (`dir_ino` for ".", `parent_ino` for
 * ".."). child_gen = 0 (synth entries never go stale; the dir's own
 * inode owns the gen bump). child_type = STM_DT_DIR. next_cursor =
 * dot_kind — the post-dot fs cursor (phase 1 after ".", phase 2 after
 * ".."). */
static void fs_readdir_synth_dot(stm_fs_dirent_entry *out_entry,
                                      uint64_t child_ino, uint8_t dot_kind)
{
    memset(out_entry, 0, sizeof *out_entry);
    out_entry->child_ino   = child_ino;
    out_entry->child_gen   = 0;
    out_entry->next_cursor = dot_kind;
    out_entry->child_type  = STM_DT_DIR;
    out_entry->name_len    = dot_kind;
    out_entry->name[0]     = '.';
    if (dot_kind == 2u) out_entry->name[1] = '.';
}

/* Per-entry resume cursor for a stored dirent at hash_probe `p`: the
 * fs-level cursor immediately after that entry. Exactly composes the
 * two per-call advances (dirent layer: p -> p+1 saturating at
 * UINT64_MAX; fs layer: +2 saturating), so a batched call's per-entry
 * next_cursor values are byte-identical to the *cursor out-values the
 * equivalent max_entries==1 call sequence would have produced. */
static inline uint64_t fs_readdir_next_cursor(uint64_t p)
{
    _Static_assert(STM_DIRENT_PROBE_LAST + 3u == UINT64_MAX,
                   "every probe a create gives has a cursor of its own");
    return (p > UINT64_MAX - 3u) ? UINT64_MAX : p + 3u;
}

static stm_status fs_readdir(stm_fs *fs, uint64_t dataset_id,
                              uint64_t dir_ino, const uint64_t *gen,
                              uint64_t parent_ino,
                              uint32_t flags,
                              uint64_t *cursor,
                              stm_fs_dirent_entry *out_entries,
                              size_t max_entries,
                              size_t *out_returned)
{
    /* R75 P3-1: zero-init out-param BEFORE arg validation per the
     * uniform R57 P3-5 / R58 P3-1 out-param contract. */
    if (out_returned) *out_returned = 0;

    if (!fs || !cursor || !out_entries || !out_returned) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || dir_ino == 0u || parent_ino == 0u) return STM_EINVAL;
    if (max_entries == 0u) return STM_EINVAL;
    /* Reject unknown flag bits (forward-compat guard). */
    if ((flags & ~(uint32_t)STM_FS_READDIR_FLAG_NO_DOTS) != 0u) return STM_EINVAL;

    /* R75 P2-1: cursor saturation sentinel. Mirror of the dirent-layer
     * guard — short-circuit the call when the cursor has already
     * saturated to UINT64_MAX from a prior emit at the maximum
     * representable probe. Without this, the dirent-layer's
     * underlying filter would re-emit a hostile record at
     * UINT64_MAX. */
    if (*cursor == UINT64_MAX) return STM_OK;

    /* 9.8-LF-3 port: synth-namespace branches keep fs->global SH
     * (throwaway-engine surface); live-tree branch goes wait-free via
     * EBR + concurrent inode lookup + concurrent readdir.
     *
     * 9.7-impl-5 .snaps namespace readdir routes through SH because
     * the SNAPS_PARENT + SNAP_VIEW paths use snapshot index lookups +
     * throwaway-engine readdirs that are not yet on the LF path. */
    if (fs_ino_is_synth(dir_ino)) {
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);

        bool no_dots = (flags & STM_FS_READDIR_FLAG_NO_DOTS) != 0u;
        uint64_t local_cursor = *cursor;
        size_t emitted = 0;

        if (local_cursor == 0u) {
            if (!no_dots && emitted < max_entries) {
                fs_readdir_synth_dot(&out_entries[emitted], dir_ino, 1);
                emitted++;
            }
            local_cursor = 1u;
        }
        if (local_cursor == 1u && emitted < max_entries) {
            if (!no_dots) {
                fs_readdir_synth_dot(&out_entries[emitted], parent_ino, 2);
                emitted++;
            }
            local_cursor = 2u;
        }

        if (emitted < max_entries) {
            uint64_t inner_cursor = local_cursor - 2u;
            /* Per-entry inner calls so each entry's next_cursor is the
             * exact inner cursor after that entry (the +2 fs-phase
             * mapping). SNAPS_PARENT listings are small (bounded by
             * snapshot count); a SNAP_VIEW dir is a frozen copy of an
             * arbitrary directory, so its per-entry at_root re-scan
             * cost is an ACCEPTED fs-tier cost here (the sole
             * production consumer, h_readdir, previously called this
             * path one entry at a time anyway -- cost-identical; a
             * future batched at_root arm needs the at_root variant to
             * surface per-entry cursors, which it already does via
             * hash_probe). Both hold fs->global for the whole batch. */
            while (emitted < max_entries) {
                size_t got1 = 0;
                uint64_t pre = inner_cursor;
                stm_status s;
                if (fs_ino_is_snaps_parent(dir_ino)) {
                    s = fs_snaps_parent_readdir(fs, dataset_id, &inner_cursor,
                                                    out_entries + emitted,
                                                    1, &got1);
                } else {
                    s = fs_snap_view_readdir(fs, dataset_id, dir_ino,
                                                &inner_cursor,
                                                out_entries + emitted,
                                                1, &got1);
                }
                if (s == STM_EOVERFLOW && emitted > 0u) {
                    /* An entry with no synthetic number ends this call
                     * at it: the entries before it are returned, the
                     * cursor stays on it, and the next call answers
                     * STM_EOVERFLOW (as getdents gives what it has). */
                    inner_cursor = pre;
                    break;
                }
                if (s != STM_OK) {
                    stm_rwlock_unlock(&fs->global);
                    return s;
                }
                if (got1 == 0) {
                    /* Exhausted: neither helper moves the cursor
                     * without returning an entry or an error. A moved
                     * cursor would mean an entry skipped, a listing
                     * with a gap (audit C-3 F1), so refuse it. */
                    if (inner_cursor != pre) {
                        stm_rwlock_unlock(&fs->global);
                        return STM_ECORRUPT;
                    }
                    break;
                }
                out_entries[emitted].next_cursor =
                    (inner_cursor > UINT64_MAX - 2u)
                        ? UINT64_MAX : (inner_cursor + 2u);
                emitted++;
            }
            local_cursor = (inner_cursor > UINT64_MAX - 2u)
                              ? UINT64_MAX : (inner_cursor + 2u);
        }
        *cursor = local_cursor;
        *out_returned = emitted;
        stm_rwlock_unlock(&fs->global);
        return STM_OK;
    }

    /* Live-tree branch: wait-free path. Atomic wedge gate + EBR pin
     * for both the parent-dir-validation + the dirent readdir. */
    FS_GUARD_READ_LOCKLESS(fs);

    stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
    stm_dirent_index *didx = stm_sync_dirent_index(fs->sync);
    if (!iidx || !didx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    stm_ebr_enter(ebr);

    bool no_dots = (flags & STM_FS_READDIR_FLAG_NO_DOTS) != 0u;
    bool need_fallback = gen != NULL;
    struct stm_inode_value dv = {0};
    stm_status ds = STM_OK;
    if (!need_fallback)
        ds = fs_load_parent_dir_concurrent(iidx, ebr, dataset_id, dir_ino,
                                           &dv);
    if (ds == STM_ECORRUPT || ds == STM_EBUSY) need_fallback = true;
    else if (ds != STM_OK) {
        stm_ebr_exit(ebr);
        return ds;
    }

    uint64_t local_cursor = *cursor;
    size_t emitted = 0;

    if (!need_fallback) {
        if (local_cursor == 0u) {
            if (!no_dots) {
                if (emitted < max_entries) {
                    fs_readdir_synth_dot(&out_entries[emitted], dir_ino, 1);
                    emitted++;
                    local_cursor = 1u;
                }
            } else {
                local_cursor = 1u;
            }
        }

        if (local_cursor == 1u) {
            if (!no_dots) {
                if (emitted < max_entries) {
                    fs_readdir_synth_dot(&out_entries[emitted], parent_ino, 2);
                    emitted++;
                    local_cursor = 2u;
                }
            } else {
                local_cursor = 2u;
            }
        }

        if (local_cursor >= 2u && emitted < max_entries) {
            uint64_t dirent_cursor = local_cursor - 2u;
            size_t dirent_max = max_entries - emitted;

            if (dirent_max > SIZE_MAX / sizeof(stm_dirent_entry)) {
                stm_ebr_exit(ebr);
                return STM_ENOMEM;
            }
            stm_dirent_entry *batch = malloc(dirent_max * sizeof *batch);
            if (!batch) {
                stm_ebr_exit(ebr);
                return STM_ENOMEM;
            }

            size_t batch_n = 0;
            stm_status rs = stm_dirent_readdir_concurrent(didx, ebr, dataset_id,
                                                             dir_ino, &dirent_cursor,
                                                             batch, dirent_max,
                                                             &batch_n);
            if (rs == STM_ECORRUPT || rs == STM_EBUSY) {
                free(batch);
                need_fallback = true;
            } else if (rs != STM_OK) {
                free(batch);
                stm_ebr_exit(ebr);
                return rs;
            } else {
                for (size_t k = 0; k < batch_n; k++) {
                    /* R75 P3-4: defense-in-depth name_len bound. */
                    if (batch[k].name_len > STM_DIRENT_NAME_MAX) {
                        free(batch);
                        stm_ebr_exit(ebr);
                        return STM_ECORRUPT;
                    }
                    out_entries[emitted].child_ino  = batch[k].child_ino;
                    out_entries[emitted].child_gen  = batch[k].child_gen;
                    out_entries[emitted].next_cursor =
                        fs_readdir_next_cursor(batch[k].hash_probe);
                    out_entries[emitted].child_type = batch[k].child_type;
                    out_entries[emitted].name_len   = batch[k].name_len;
                    memset(out_entries[emitted].name, 0, sizeof out_entries[emitted].name);
                    if (batch[k].name_len > 0u)
                        memcpy(out_entries[emitted].name, batch[k].name,
                                  batch[k].name_len);
                    emitted++;
                }
                free(batch);

                if (dirent_cursor > UINT64_MAX - 2u) {
                    local_cursor = UINT64_MAX;
                } else {
                    local_cursor = dirent_cursor + 2u;
                }
            }
        }
    }
    stm_ebr_exit(ebr);

    if (need_fallback) {
        /* R171 P1-1 SH-fallback. See stm_fs_stat for rationale.
         * Reset emitted + local_cursor so the serial path replays
         * the synth-dot + scan from the caller's *cursor. */
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        iidx = stm_sync_inode_index(fs->sync);
        didx = stm_sync_dirent_index(fs->sync);
        if (!iidx || !didx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        /* The dir's shared pin keeps the listing within one
         * incarnation of it (a gen-checked readdir's only route). */
        stm_inode_handle *h = NULL;
        ds = fs_pin_shared_if_gen(fs, iidx, dataset_id, dir_ino, gen, &h);
        if (ds != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return ds;
        }
        memset(&dv, 0, sizeof dv);
        ds = fs_load_parent_dir(iidx, dataset_id, dir_ino, &dv);
        if (ds != STM_OK) goto fallback_out;
        local_cursor = *cursor;
        emitted = 0;
        if (local_cursor == 0u) {
            if (!no_dots) {
                if (emitted < max_entries) {
                    fs_readdir_synth_dot(&out_entries[emitted], dir_ino, 1);
                    emitted++;
                    local_cursor = 1u;
                }
            } else {
                local_cursor = 1u;
            }
        }
        if (local_cursor == 1u) {
            if (!no_dots) {
                if (emitted < max_entries) {
                    fs_readdir_synth_dot(&out_entries[emitted], parent_ino, 2);
                    emitted++;
                    local_cursor = 2u;
                }
            } else {
                local_cursor = 2u;
            }
        }
        if (local_cursor >= 2u && emitted < max_entries) {
            uint64_t dirent_cursor = local_cursor - 2u;
            size_t dirent_max = max_entries - emitted;
            if (dirent_max > SIZE_MAX / sizeof(stm_dirent_entry)) {
                ds = STM_ENOMEM;
                goto fallback_out;
            }
            stm_dirent_entry *batch = malloc(dirent_max * sizeof *batch);
            if (!batch) {
                ds = STM_ENOMEM;
                goto fallback_out;
            }
            size_t batch_n = 0;
            stm_status rs = stm_dirent_readdir(didx, dataset_id, dir_ino,
                                                  &dirent_cursor,
                                                  batch, dirent_max, &batch_n);
            if (rs != STM_OK) {
                free(batch);
                ds = rs;
                goto fallback_out;
            }
            for (size_t k = 0; k < batch_n; k++) {
                if (batch[k].name_len > STM_DIRENT_NAME_MAX) {
                    free(batch);
                    ds = STM_ECORRUPT;
                    goto fallback_out;
                }
                out_entries[emitted].child_ino  = batch[k].child_ino;
                out_entries[emitted].child_gen  = batch[k].child_gen;
                out_entries[emitted].next_cursor =
                    fs_readdir_next_cursor(batch[k].hash_probe);
                out_entries[emitted].child_type = batch[k].child_type;
                out_entries[emitted].name_len   = batch[k].name_len;
                memset(out_entries[emitted].name, 0, sizeof out_entries[emitted].name);
                if (batch[k].name_len > 0u)
                    memcpy(out_entries[emitted].name, batch[k].name,
                              batch[k].name_len);
                emitted++;
            }
            free(batch);
            if (dirent_cursor > UINT64_MAX - 2u) {
                local_cursor = UINT64_MAX;
            } else {
                local_cursor = dirent_cursor + 2u;
            }
        }
fallback_out:
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        if (ds != STM_OK) return ds;
    }

    *cursor = local_cursor;
    *out_returned = emitted;
    return STM_OK;
}

/* ========================================================================= */
/* P8-POSIX-6: extended attributes (setxattr/getxattr/listxattr/removexattr). */
/* ========================================================================= */

/* POSIX namespace prefixes per ARCH §11.5.1. The fs-layer setxattr /
 * removexattr (and getxattr, for symmetry) require name to start with
 * one of these. The xattr.c layer is namespace-agnostic — only the fs
 * wrapper enforces the prefix.
 *
 * Each entry is { prefix bytes, prefix length }. A name `n` of length
 * `nl` matches if `nl >= prefix_len` AND `memcmp(n, prefix, prefix_len) == 0`. */
static const struct { const char *prefix; uint8_t prefix_len; }
fs_xattr_namespaces[] = {
    { "user.",     5u },
    { "system.",   7u },
    { "security.", 9u },
    { "trusted.",  8u },
};

static bool fs_xattr_name_in_posix_namespace(const uint8_t *name,
                                                  uint8_t name_len) {
    if (!name || name_len == 0) return false;
    /* R80 P2-1: reject NUL bytes anywhere in the name. POSIX permits
     * arbitrary bytes in xattr names, but listxattr's NUL-separated
     * output convention means an embedded NUL would split the name
     * into a "ghost" entry on the caller side — confusion attack
     * shape. The fs-layer guard rejects pre-write so the on-disk
     * tree never carries such names. */
    for (uint8_t i = 0; i < name_len; i++) {
        if (name[i] == 0u) return false;
    }
    for (size_t i = 0;
            i < sizeof fs_xattr_namespaces / sizeof fs_xattr_namespaces[0];
            i++) {
        uint8_t pl = fs_xattr_namespaces[i].prefix_len;
        if (name_len >= pl &&
            memcmp(name, fs_xattr_namespaces[i].prefix, pl) == 0) {
            return true;
        }
    }
    return false;
}

/* Verify that an inode is present (live) at (dataset_id, ino). Returns
 * STM_OK if present + live, STM_ENOENT otherwise. Caller holds fs->lock.
 * Used by every xattr API as a precondition: xattr operations on a
 * non-existent inode must surface as ENOENT, not as an unrelated
 * xattr-layer error or a silent success that leaks records into
 * `(ds, ino, *)` for an unallocated ino. */
static stm_status fs_xattr_require_inode(stm_fs *fs,
                                              uint64_t dataset_id, uint64_t ino) {
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;
    struct stm_inode_value iv;
    memset(&iv, 0, sizeof iv);
    return stm_inode_lookup(iidx, dataset_id, ino, &iv);
}

static stm_status fs_setxattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              const uint64_t *gen,
                              const uint8_t *name, uint8_t name_len,
                              const uint8_t *value, uint32_t value_len,
                              uint32_t flags,
                              bool *out_replaced) {
    /* R75 P3-1-style zero-init: out_replaced BEFORE arg validation. */
    if (out_replaced) *out_replaced = false;

    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (!name) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */
    if (value_len > 0u && !value) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (name_len == 0u || name_len > STM_FS_XATTR_NAME_MAX) return STM_EINVAL;
    if (value_len > STM_FS_XATTR_VALUE_MAX) return STM_ERANGE;
    if (!fs_xattr_name_in_posix_namespace(name, name_len)) return STM_EINVAL;
    /* xattr.c re-validates flags, but reject unknown bits at the fs
     * boundary too so callers see a consistent error surface. */
    uint32_t known = STM_FS_XATTR_CREATE | STM_FS_XATTR_REPLACE;
    if ((flags & ~known) != 0u) return STM_EINVAL;
    if ((flags & STM_FS_XATTR_CREATE) &&
        (flags & STM_FS_XATTR_REPLACE)) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_status ps = fs_gen_check_locked(fs, dataset_id, ino, gen);
    if (ps == STM_OK) ps = fs_xattr_require_inode(fs, dataset_id, ino);
    if (ps != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return ps;
    }

    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    if (!xidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    /* Map fs flags to xattr flags. Values are the same (POSIX-aligned)
     * but go through an explicit mapping so the two layers stay
     * separable if either changes. */
    uint32_t xa_flags = 0;
    if (flags & STM_FS_XATTR_CREATE)  xa_flags |= STM_XATTR_FLAG_CREATE;
    if (flags & STM_FS_XATTR_REPLACE) xa_flags |= STM_XATTR_FLAG_REPLACE;

    /* The record and the inode's stamp. */
    size_t rec = STM_XATTR_RECORD_FIXED_BYTES + (size_t)name_len + value_len;
    stm_btree_engine_claim xc = {
        .puts      = 1u,
        .put_bytes = stm_btree_engine_leaf_bytes(STM_XATTR_RECORD_KEY_BYTES,
                                                 rec),
        .spill     = stm_btree_engine_spill_blocks(STM_XATTR_RECORD_KEY_BYTES,
                                                   rec),
    };
    stm_status s = fs_claim(fs, dataset_id, &xc);
    fs_claim_xattrs_gone(fs, 1u);
    if (s == STM_OK) s = fs_claim_ns(fs, dataset_id, 1u, 0u);
    if (s == STM_OK) s = fs_admit(fs);
    if (s == STM_OK)
        s = stm_xattr_set(xidx, dataset_id, ino, name, name_len, value,
                          value_len, xa_flags, out_replaced);
    /* P8-POSIX-7a: setxattr is a metadata change → ctime auto-stamps
     * to "now". Stamping is best-effort: if the lookup or set fails,
     * the xattr write already succeeded so we return STM_OK from the
     * primary op. The timestamp gap is bounded (worst case: ctime
     * stays at prior value while xattr is set). Lock-posture
     * infallibility argument applies (R76 P3-1) — under fs->lock
     * the inode_lookup + set cannot fail. */
    if (s == STM_OK) {
        stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
        if (iidx) {
            struct stm_inode_value iv2 = {0};
            if (stm_inode_lookup(iidx, dataset_id, ino, &iv2) == STM_OK) {
                fs_stamp_ctime_now(&iv2);
                (void)stm_inode_set(iidx, dataset_id, ino, &iv2);
            }
        }
    }
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* A lockless xattr read stands only if the incarnation its existence check
 * found is still there after the read: a free drops the inode's xattrs
 * record by record AFTER freeing it, so a read that saw any part of that
 * drop, an empty or a partial set, finds the free here. STM_ENOENT if the
 * inode went or the ino holds another incarnation; STM_ECORRUPT / STM_EBUSY
 * send the caller to its SH fallback. A rollback between the two lookups
 * is outside this, as for every lockless read. So is a free in steps
 * (fs_orphan_step) for a read by the number alone that begins after a step's
 * raise: both lookups find that generation. No 9P request reads so. */
static stm_status fs_xattr_read_stands_concurrent(stm_inode_index *iidx,
                                                  stm_ebr_thread *ebr,
                                                  uint64_t ds, uint64_t ino,
                                                  const struct stm_inode_value *seen)
{
    struct stm_inode_value now;
    memset(&now, 0, sizeof now);
    stm_status s = stm_inode_lookup_concurrent(iidx, ebr, ds, ino, &now);
    if (s != STM_OK) return s;
    return stm_load_le64(now.si_gen) == stm_load_le64(seen->si_gen)
        ? STM_OK : STM_ENOENT;
}

static stm_status fs_getxattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              const uint64_t *gen,
                              const uint8_t *name, uint8_t name_len,
                              uint8_t *value_buf, uint32_t value_max,
                              uint32_t *out_size) {
    if (out_size) *out_size = 0;

    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (!name || !out_size) return STM_EINVAL;
    if (value_max > 0u && !value_buf) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5 R166 P2-1: xattr reads on snap-view not surfaced
     * at v1.0 — explicit STM_ENOTSUPPORTED instead of a confusing
     * STM_ENOENT fall-through through the live xattr index. */
    if (fs_ino_is_synth(ino)) return STM_ENOTSUPPORTED;
    if (name_len == 0u || name_len > STM_FS_XATTR_NAME_MAX) return STM_EINVAL;
    if (!fs_xattr_name_in_posix_namespace(name, name_len)) return STM_EINVAL;

    stm_inode_index *iidx = NULL;
    stm_xattr_index *xidx = NULL;
    stm_status s = STM_ECORRUPT;
    if (gen) goto getxattr_locked;

    /* 9.8-LF-3c: wait-free getxattr — inode existence check + xattr
     * lookup both run under a single EBR critical section. No
     * fs->global rwlock. */
    FS_GUARD_READ_LOCKLESS(fs);

    iidx = stm_sync_inode_index(fs->sync);
    xidx = stm_sync_xattr_index(fs->sync);
    if (!iidx || !xidx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;

    stm_ebr_enter(ebr);

    /* Require the inode exists (POSIX getxattr on a freed inode is
     * ENOENT, NOT ENODATA). */
    struct stm_inode_value iv;
    memset(&iv, 0, sizeof iv);
    stm_status is = stm_inode_lookup_concurrent(iidx, ebr, dataset_id,
                                                   ino, &iv);
    if (is == STM_OK) {
        fs_xattr_read_gap(fs, ebr);
        s = stm_xattr_get_concurrent(xidx, ebr, dataset_id, ino,
                                        name, name_len,
                                        value_buf, value_max, out_size);
        if (s != STM_ECORRUPT && s != STM_EBUSY)
            is = fs_xattr_read_stands_concurrent(iidx, ebr, dataset_id, ino,
                                                 &iv);
    }
    stm_ebr_exit(ebr);
    if (is != STM_OK && is != STM_ECORRUPT && is != STM_EBUSY) {
        *out_size = 0;
        return is;
    }
    if (is == STM_OK && s != STM_ECORRUPT && s != STM_EBUSY) return s;

    /* R171 P1-1 SH-fallback (see stm_fs_stat), and the gen-checked
     * read's only route. The shared pin keeps the inode, and so its
     * xattrs, one incarnation: a free drops them under the exclusive
     * pin, and the xattr writers run under fs->global EX. */
getxattr_locked:
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_READ(fs);
    iidx = stm_sync_inode_index(fs->sync);
    xidx = stm_sync_xattr_index(fs->sync);
    if (!iidx || !xidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    stm_inode_handle *h = NULL;
    stm_status is2 = fs_pin_shared_if_gen(fs, iidx, dataset_id, ino, gen, &h);
    if (is2 != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return is2;
    }
    if (out_size) *out_size = 0;
    s = stm_xattr_get(xidx, dataset_id, ino, name, name_len,
                         value_buf, value_max, out_size);
    stm_inode_unpin(iidx, h);
    stm_rwlock_unlock(&fs->global);
    return s;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
void stm_fs_set_listxattr_fallback_for_test(stm_fs *fs, bool force,
                                            stm_fs_listxattr_fallback_hook fn,
                                            void *arg)
{
    fs->listxattr_force_fallback = force;
    fs->listxattr_fallback_hook = fn;
    fs->listxattr_fallback_hook_arg = arg;
}
#endif

static stm_status fs_listxattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                               const uint64_t *gen,
                               uint8_t *name_buf, size_t buf_max,
                               size_t *out_total_len) {
    if (out_total_len) *out_total_len = 0;

    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (!out_total_len) return STM_EINVAL;
    if (buf_max > 0u && !name_buf) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5 R166 P2-1: xattr reads on snap-view not surfaced
     * at v1.0 — explicit STM_ENOTSUPPORTED. */
    if (fs_ino_is_synth(ino)) return STM_ENOTSUPPORTED;

    /* 9.8-LF-3 port: drop fs->global SH; atomic wedge gate + one EBR
     * pin over the inode-existence check, the two xattr_list_concurrent
     * passes (probe count + materialise) and a second existence check.
     * The pin keeps alive every node those descents read; it does not
     * order them against a writer, which never waits for readers. A
     * count the materialise does not reproduce falls back to the SH path
     * below; a free during the passes answers ENOENT at the second check
     * (fs_xattr_read_stands_concurrent). */
    FS_GUARD_READ_LOCKLESS(fs);

    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!xidx || !iidx) return STM_EINVAL;

    stm_ebr_thread *ebr = fs_ebr_thread_current();
    if (!ebr) return STM_ENOMEM;
    stm_ebr_enter(ebr);

    bool need_fallback = gen != NULL;
    struct stm_inode_value iv;
    memset(&iv, 0, sizeof iv);
    stm_status ps = STM_OK;
    if (!need_fallback)
        ps = stm_inode_lookup_concurrent(iidx, ebr, dataset_id, ino, &iv);
    if (ps == STM_ECORRUPT || ps == STM_EBUSY) need_fallback = true;
    else if (ps != STM_OK) {
        stm_ebr_exit(ebr);
        return ps;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->listxattr_force_fallback) need_fallback = true;
#endif
    if (!need_fallback) fs_xattr_read_gap(fs, ebr);

    size_t n_total = 0;
    size_t got = 0;
    stm_xattr_entry *batch = NULL;
    if (!need_fallback) {
        /* First pass: probe the count. */
        stm_status ps0 = stm_xattr_list_concurrent(xidx, ebr, dataset_id, ino,
                                                      NULL, 0, &n_total);
        if (ps0 == STM_ECORRUPT || ps0 == STM_EBUSY) need_fallback = true;
        else if (ps0 != STM_OK) {
            stm_ebr_exit(ebr);
            return ps0;
        }
    }

    if (!need_fallback && n_total == 0) {
        stm_status rs = fs_xattr_read_stands_concurrent(iidx, ebr, dataset_id,
                                                        ino, &iv);
        if (rs != STM_ECORRUPT && rs != STM_EBUSY) {
            stm_ebr_exit(ebr);
            return rs;
        }
        need_fallback = true;
    }

    if (!need_fallback) {
        if (n_total > SIZE_MAX / sizeof(stm_xattr_entry)) {
            stm_ebr_exit(ebr);
            return STM_ENOMEM;
        }
        batch = malloc(n_total * sizeof *batch);
        if (!batch) {
            stm_ebr_exit(ebr);
            return STM_ENOMEM;
        }
        stm_status ls = stm_xattr_list_concurrent(xidx, ebr, dataset_id, ino,
                                                     batch, n_total, &got);
        /* R171 P1-2 / R172 P1-1: count-vs-materialize TOCTOU under
         * same-engine concurrent writer. THREE symptoms:
         *   - STM_ECORRUPT: writer mid-record-mutation → torn decode.
         *   - STM_OK + got != n_total: writer REMOVED an xattr between
         *     passes (materialize saw fewer).
         *   - STM_ERANGE: writer ADDED an xattr between passes; the
         *     materialize's xattr.c-level count saw n_total+1 >
         *     max_entries (sized to the wait-free pass-1 count) and
         *     refused. R172 P1-1: pre-R172 this propagated as a
         *     spurious "buffer too small" lie to the caller.
         *   - STM_EBUSY: transient seal/tombstone back-pressure from
         *     the mini-consolidation (R175 F2; see stm_fs_stat).
         * All four fall to the SH-fallback, where fs->global SH
         * excludes fs->global EX (writers) so the two passes see a
         * consistent index. */
        if (ls == STM_ECORRUPT || ls == STM_ERANGE || ls == STM_EBUSY
            || (ls == STM_OK && got != n_total)) {
            free(batch);
            batch = NULL;
            need_fallback = true;
        } else if (ls != STM_OK) {
            free(batch);
            stm_ebr_exit(ebr);
            return ls;
        }
    }
    if (!need_fallback) {
        stm_status rs = fs_xattr_read_stands_concurrent(iidx, ebr, dataset_id,
                                                        ino, &iv);
        if (rs == STM_ECORRUPT || rs == STM_EBUSY) {
            free(batch);
            batch = NULL;
            need_fallback = true;
        } else if (rs != STM_OK) {
            free(batch);
            stm_ebr_exit(ebr);
            return rs;
        }
    }
    stm_ebr_exit(ebr);

    if (need_fallback) {
        /* R171 P1-1/P1-2 + R172 P1-1 SH-fallback: a two-pass count +
         * materialize. fs->global SH excludes the EX xattr writers
         * (setxattr / removexattr), but not the drops that run under SH:
         * every inode free drops the inode's xattrs, and a create that
         * reuses an ino drops what the last tenant left. Each of those
         * holds the inode's EXCLUSIVE pin, so the shared pin taken here
         * keeps both passes consistent (the R172 P2-2 caveat, now live);
         * it also re-validates that the inode still exists, answering
         * ENOENT for one freed meanwhile. See stm_fs_stat for the
         * general SH-fallback rationale. */
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_READ(fs);
        iidx = stm_sync_inode_index(fs->sync);
        xidx = stm_sync_xattr_index(fs->sync);
        if (!iidx || !xidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        stm_inode_handle *h = NULL;
        stm_status pp = fs_pin_shared_if_gen(fs, iidx, dataset_id, ino, gen,
                                             &h);
        if (pp != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return pp;
        }
        memset(&iv, 0, sizeof iv);
        stm_status ps2 = stm_inode_lookup(iidx, dataset_id, ino, &iv);
        if (ps2 != STM_OK) {
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return ps2;
        }
        stm_status ls2 = stm_xattr_list(xidx, dataset_id, ino, NULL, 0,
                                             &n_total);
        if (ls2 != STM_OK) {
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return ls2;
        }
        if (n_total == 0) {
            *out_total_len = 0;
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return STM_OK;
        }
        if (n_total > SIZE_MAX / sizeof(stm_xattr_entry)) {
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return STM_ENOMEM;
        }
        batch = malloc(n_total * sizeof *batch);
        if (!batch) {
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return STM_ENOMEM;
        }
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->listxattr_fallback_hook)
            fs->listxattr_fallback_hook(fs->listxattr_fallback_hook_arg);
#endif
        ls2 = stm_xattr_list(xidx, dataset_id, ino, batch, n_total, &got);
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
        if (ls2 != STM_OK || got != n_total) {
            free(batch);
            return (ls2 != STM_OK) ? ls2 : STM_ECORRUPT;
        }
    }

    /* Compute total byte length (sum of (name_len + 1)). */
    size_t total_len = 0;
    for (size_t i = 0; i < got; i++) {
        /* R77 P1-1-style defense: cap name_len at the fs → xattr
         * trust boundary even though the xattr-layer + decoder both
         * enforce ≤ STM_XATTR_NAME_MAX. */
        if (batch[i].name_len == 0 ||
            batch[i].name_len > STM_FS_XATTR_NAME_MAX) {
            free(batch);
            return STM_ECORRUPT;
        }
        if (batch[i].value_len > STM_FS_XATTR_VALUE_MAX) {
            free(batch);
            return STM_ECORRUPT;
        }
        size_t entry_bytes = (size_t)batch[i].name_len + 1u;
        if (total_len > SIZE_MAX - entry_bytes) {
            free(batch);
            return STM_EOVERFLOW;
        }
        total_len += entry_bytes;
    }
    *out_total_len = total_len;

    if (buf_max == 0) {
        free(batch);
        return STM_OK;
    }
    if (buf_max < total_len) {
        free(batch);
        return STM_ERANGE;
    }

    size_t off = 0;
    for (size_t i = 0; i < got; i++) {
        memcpy(name_buf + off, batch[i].name, batch[i].name_len);
        off += batch[i].name_len;
        name_buf[off++] = 0;
    }

    free(batch);
    return STM_OK;
}

static stm_status fs_removexattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                                 const uint8_t *name, uint8_t name_len) {
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (!name) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */
    if (name_len == 0u || name_len > STM_FS_XATTR_NAME_MAX) return STM_EINVAL;
    if (!fs_xattr_name_in_posix_namespace(name, name_len)) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);
    fs_mark_if_shared(fs, dataset_id);

    stm_status ps = fs_xattr_require_inode(fs, dataset_id, ino);
    if (ps != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return ps;
    }

    stm_xattr_index *xidx = stm_sync_xattr_index(fs->sync);
    if (!xidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    /* Its tombstone (or delete and trims) and the inode's stamp. */
    stm_status s = fs_claim_ns(fs, dataset_id, 2u, FS_UNLINK_TRIMS);
    fs_claim_xattrs_gone(fs, 1u);
    if (s == STM_OK) s = fs_admit(fs);
    if (s == STM_OK)
        s = stm_xattr_remove_bounded(xidx, dataset_id, ino, name, name_len,
                                     FS_UNLINK_TRIMS);
    /* P8-POSIX-7a: removexattr is a metadata change → ctime auto-stamps
     * to "now". Best-effort, same shape as setxattr's stamp above. */
    if (s == STM_OK) {
        stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
        if (iidx) {
            struct stm_inode_value iv2 = {0};
            if (stm_inode_lookup(iidx, dataset_id, ino, &iv2) == STM_OK) {
                fs_stamp_ctime_now(&iv2);
                (void)stm_inode_set(iidx, dataset_id, ino, &iv2);
            }
        }
    }
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* P7-16 / P10b: shared inner reflink under caller's fs->lock.
 *
 * Held-fs->lock helper used by stm_fs_reflink + stm_fs_copy_file_range.
 * Centralizes the lookup → guards → sync_reflink → post-success
 * stamping pipeline so callers don't drop the lock mid-operation
 * (R84 P2-1 fix: prevents the size-probe TOCTOU between cfp's
 * size-assertion lookup and the inner reflink).
 *
 * R82 P0-1: seal enforcement on dst (SEAL_WRITE / FUTURE_WRITE
 * refuse all reflinks; SEAL_GROW refuses if src would extend dst).
 *
 * R84 P2-2 fix: refuse if src or dst is not S_IFREG (matches Linux
 * FICLONE / copy_file_range — non-regular files refuse with EINVAL).
 * Closes the corruption path where a directory / symlink / device
 * dst would receive si_size=src_size + INLINE-empty stamping.
 *
 * R84 P0-1 fix: refuse if src is any non-EXTENT kind with non-zero
 * size (was: only refused INLINE-with-content). SYMLINK-with-content
 * src would otherwise silently leave dst with si_size=src_size +
 * si_data_kind=INLINE + si_data_len=0; reads return src_size zero
 * bytes — data fabrication. Generalized guard catches SYMLINK,
 * DEVICE, and any future non-EXTENT kind.
 *
 * R84 P3-1 fix: src + dst lookups happen UNCONDITIONALLY (legacy
 * mixed-state callers — dst legacy + src INLINE — would otherwise
 * skip the inline-source guard).
 *
 * R81 P3-8 / P10b: post-success stamping aligns dst's si_size +
 * si_data_kind to src's + stamps mtime/ctime to "now" — only fires
 * when dst has an inode record in the index. */
static stm_status fs_reflink_locked(stm_fs *fs,
                                          uint64_t src_dataset_id,
                                          uint64_t src_ino,
                                          uint64_t dst_dataset_id,
                                          uint64_t dst_ino)
{
    /* Caller holds fs->lock + has applied FS_GUARD_WRITE. */

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    struct stm_inode_value div = {0};
    struct stm_inode_value siv = {0};
    bool dst_has_inode = false;
    bool src_has_inode = false;
    if (iidx) {
        /* R84 P3-1: lookups run independently — neither is gated on
         * the other's success. */
        stm_status sls = stm_inode_lookup(iidx, src_dataset_id,
                                               src_ino, &siv);
        if (sls == STM_OK) src_has_inode = true;
        else if (sls != STM_ENOENT) return sls;
        stm_status dls = stm_inode_lookup(iidx, dst_dataset_id,
                                               dst_ino, &div);
        if (dls == STM_OK) dst_has_inode = true;
        else if (dls != STM_ENOENT) return dls;
    }

    /* R84 P2-2: refuse if either side is not S_IFREG. POSIX
     * copy_file_range / Linux FICLONE both refuse non-regular files
     * (EINVAL). v2's stm_fs_reflink previously accepted any kind,
     * which combined with stamping left a corruption surface for
     * directory / symlink / device dst. */
    if (src_has_inode) {
        uint32_t smode = stm_load_le32(siv.si_mode);
        if ((smode & (uint32_t)S_IFMT) != (uint32_t)S_IFREG) {
            return STM_EINVAL;
        }
    }
    if (dst_has_inode) {
        uint32_t dmode = stm_load_le32(div.si_mode);
        if ((dmode & (uint32_t)S_IFMT) != (uint32_t)S_IFREG) {
            return STM_EINVAL;
        }
    }

    /* R82 P0-1: seal enforcement on dst. */
    if (dst_has_inode) {
        uint32_t dflags = stm_load_le32(div.si_flags);
        if (dflags & (STM_INO_FLAG_SEAL_WRITE |
                      STM_INO_FLAG_SEAL_FUTURE_WRITE)) {
            return STM_EPERM;
        }
        if (dflags & STM_INO_FLAG_SEAL_GROW) {
            /* SEAL_GROW refuses if reflink would extend dst's
             * si_size. POSIX-conservative: refuse on any source with
             * more bytes than dst, regardless of whether dst is
             * actually empty (sync_reflink also refuses dst with
             * extents via STM_EEXIST, so this only matters for
             * empty-dst cases). */
            if (src_has_inode) {
                uint64_t src_size = stm_load_le64(siv.si_size);
                uint64_t dst_size = stm_load_le64(div.si_size);
                if (src_size > dst_size) {
                    return STM_EPERM;
                }
            }
        }
    }

    /* R84 P0-1 + R84 P3-1: refuse non-EXTENT src with non-zero size
     * REGARDLESS of dst_has_inode. The pre-fix gate was conditioned
     * on dst_has_inode; legacy mixed-state callers would skip this
     * check and hit the silent-empty-dst data-loss path.
     *
     * Catches: STM_DATA_INLINE with content (src has inline_data
     * but no extents); STM_DATA_SYMLINK with content (src has
     * symlink_target but no extents); future STM_DATA_DEVICE with
     * size > 0; any future non-EXTENT kind. STM_DATA_EXTENT is the
     * only kind reflink can correctly share. */
    if (src_has_inode &&
        siv.si_data_kind != STM_DATA_EXTENT &&
        stm_load_le64(siv.si_size) > 0) {
        return STM_ENOTSUPPORTED;
    }

    /* The shared extents and dst's inode update are one step for a commit
     * (fs->txn), so a crash never finds dst's extents under an inode that
     * does not know them. */
    /* A record in dst per src record (or a rollback dropping each), and
     * dst's inode update. */
    fs_txn tx = {0};
    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    size_t n_src = 0;
    stm_status s = eidx ? stm_extent_count_for_ino(eidx, src_dataset_id,
                                                   src_ino, &n_src)
                        : STM_EINVAL;
    if (s == STM_OK) {
        /* Each shares a run or a chunk there is: a count that goes up, as
         * a drop's goes down. */
        fs_ext_claim x = { .ds = dst_dataset_id, .ino = dst_ino,
                           .puts = n_src, .dels = n_src, .drops = n_src };
        s = fs_claim_ext(fs, x);
    }
    if (s == STM_OK) s = fs_claim_ns(fs, dst_dataset_id, 1u, 0u);
    if (s == STM_OK) s = fs_txn_begin_claim(fs, &tx);
    if (s != STM_OK) return s;
    bool linked = false;
    s = stm_sync_reflink(fs->sync,
                                       src_dataset_id, src_ino,
                                       dst_dataset_id, dst_ino, &linked);
    if (s != STM_OK) {
        fs_txn_end(fs, &tx);
        return s;
    }
    fs_step_gap(fs, dst_dataset_id, dst_ino);

    /* R81 P3-8 / P10b: post-success stamping + size/kind sync. */
    if (dst_has_inode) {
        if (src_has_inode) {
            uint64_t src_size = stm_load_le64(siv.si_size);
            div.si_size = stm_store_le64(src_size);
            /* If src had extents (the only path past the non-EXTENT
             * guard), mirror on dst so subsequent reads dispatch to
             * the EXTENT path. inode.tla::OneWayInlineToExtent
             * permits this transition. */
            if (siv.si_data_kind == STM_DATA_EXTENT) {
                div.si_data_kind = STM_DATA_EXTENT;
                div.si_data_len = 0;
                memset(&div.si_data, 0, sizeof div.si_data);
            }
        }
        /* R84 P3-2 forward-note: when src_has_inode is FALSE (legacy
         * direct-extent src) but sync_reflink installed records on
         * dst, dst's si_data_kind stays at its loaded value (typically
         * INLINE). Today no production callsite mixes legacy src with
         * indexed dst, so this is latent. Future "extent-count probe"
         * fix would query stm_extent_count_for_ino post-success and
         * flip data_kind to EXTENT if non-zero. */
        fs_stamp_mtime_ctime_now(&div);
        s = fs_data_iset_locked(fs, iidx, dst_dataset_id, dst_ino, &div,
                                linked);
    }
    fs_txn_end(fs, &tx);
    return s;
}

/* P7-16: stm_fs_reflink. POSIX-shape FICLONE — replaces dst's empty
 * extent tree with a reflink-share of src's. Holds fs->lock across
 * the entire pipeline (lookup + guards + sync_reflink + stamping)
 * via fs_reflink_locked.
 *
 * Refuses non-regular files (R84 P2-2; matches Linux FICLONE) and
 * non-EXTENT-kind sources with non-zero size (R84 P0-1; would
 * otherwise silently leave dst empty with INLINE/SYMLINK src state
 * stamped onto a regular-file dst — a data-fabrication path).
 *
 * Errors propagate from stm_sync_reflink + the inode-layer guards
 * documented in fs_reflink_locked. */
static stm_status fs_reflink(stm_fs *fs,
                             uint64_t src_dataset_id, uint64_t src_ino,
                             const uint64_t *src_gen,
                             uint64_t dst_dataset_id, uint64_t dst_ino,
                             const uint64_t *dst_gen)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, src_dataset_id);
    FS_GUARD_DATASET_SERVES(fs, dst_dataset_id);
    if (src_dataset_id == 0u || src_ino == 0u) return STM_EINVAL;
    if (dst_dataset_id == 0u || dst_ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5: any synth ino → EROFS (dst write OR src read deferred). */
    if (fs_ino_is_synth(src_ino) || fs_ino_is_synth(dst_ino))
        return STM_EROFS;
    /* Same-(ds, ino) refused upfront with STM_EINVAL. Required to
     * preserve test_9p.c::p9_r94_p3_2_reflink_src_eq_dst_returns_einval
     * semantics + matches stm_sync_reflink's own guard. */
    if (src_dataset_id == dst_dataset_id && src_ino == dst_ino) {
        return STM_EINVAL;
    }

    /* P9.5-PARALLEL-3 impl-4: try SH (rdlock) + per-inode pin on (src,
     * dst). Falls back to EX (wrlock — pre-impl-4 posture) when either
     * inode has no index record (legacy direct-extent path: some tests
     * + some non-POSIX writers go through stm_sync_write_extent without
     * registering an inode record — see stm_fs_write's fall-through at
     * line 1227). pin_two requires both inodes to exist in the index;
     * absent that, the legacy mode still requires full big-lock
     * serialization because there's no per-inode mutex to acquire. */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    stm_status ps = STM_EINVAL;
    if (iidx) {
        stm_inode_handle *h_src = NULL, *h_dst = NULL;
        ps = stm_inode_pin_two(iidx,
                               src_dataset_id, src_ino,
                               dst_dataset_id, dst_ino,
                               &h_src, &h_dst);
        if (ps == STM_OK) {
            /* SH+pin happy path; each side the caller's incarnation. */
            stm_status s = fs_gen_check_locked(fs, src_dataset_id, src_ino,
                                               src_gen);
            if (s == STM_OK)
                s = fs_gen_check_locked(fs, dst_dataset_id, dst_ino,
                                        dst_gen);
            if (s == STM_OK)
                s = fs_flush_source_locked(fs, src_dataset_id, src_ino);
            if (s == STM_OK) {
                s = fs_flush_ino_locked(fs, dst_dataset_id, dst_ino);
            }
            if (s == STM_OK) {
                s = fs_reflink_locked(fs, src_dataset_id, src_ino,
                                          dst_dataset_id, dst_ino);
            }
            stm_inode_unpin(iidx, h_dst);
            stm_inode_unpin(iidx, h_src);
            stm_rwlock_unlock(&fs->global);
            return s;
        }
        /* STM_ENOENT (either inode missing from index) ⇒ legacy mode;
         * other errors propagate. */
        if (ps != STM_ENOENT) {
            stm_rwlock_unlock(&fs->global);
            return ps;
        }
    }
    /* A gen names an inode in the index: no legacy path. */
    if (src_gen || dst_gen) {
        stm_rwlock_unlock(&fs->global);
        return (src_gen && ps == STM_ENOENT) ? STM_ESTALE : ps;
    }
    /* Legacy / transitional EX path: release SH and reacquire EX. */
    stm_rwlock_unlock(&fs->global);
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    stm_status s = fs_flush_source_locked(fs, src_dataset_id, src_ino);
    if (s == STM_OK) {
        s = fs_flush_ino_locked(fs, dst_dataset_id, dst_ino);
    }
    if (s == STM_OK) {
        s = fs_reflink_locked(fs, src_dataset_id, src_ino,
                                  dst_dataset_id, dst_ino);
    }
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* P8-POSIX-10b: stm_fs_copy_file_range — POSIX copy_file_range(2)
 * shape. MVP scope: whole-file copy only — caller must request the
 * exact (0, src_size) range; non-zero src/dst offsets or partial
 * lengths refuse with STM_ENOTSUPPORTED. Caller can fall back to
 * read+write loops for arbitrary ranges (the binding layer typically
 * does this naturally via the EOPNOTSUPP-fallback pattern in glibc's
 * copy_file_range wrapper). `len == 0` is a legal POSIX no-op.
 *
 * R84 P2-1 fix: holds fs->lock across BOTH the size-validation
 * lookup AND the inner reflink — closes the size-probe TOCTOU
 * window where src could grow between probe + reflink, leaving
 * out_copied < dst's actual post-reflink size. */
static stm_status fs_copy_file_range(stm_fs *fs,
                                     uint64_t src_dataset_id, uint64_t src_ino,
                                     uint64_t src_off,
                                     uint64_t dst_dataset_id, uint64_t dst_ino,
                                     uint64_t dst_off,
                                     uint64_t len,
                                     uint64_t *out_copied)
{
    /* Uniform out-param contract. */
    if (out_copied) *out_copied = 0;
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, src_dataset_id);
    FS_GUARD_DATASET_SERVES(fs, dst_dataset_id);
    if (src_dataset_id == 0u || src_ino == 0u) return STM_EINVAL;
    if (dst_dataset_id == 0u || dst_ino == 0u) return STM_EINVAL;
    /* 9.7-impl-5: any synth ino → EROFS. */
    if (fs_ino_is_synth(src_ino) || fs_ino_is_synth(dst_ino))
        return STM_EROFS;

    /* MVP: whole-file copy only. Caller must pass (0, 0, src_size).
     * len == 0 is a legal POSIX no-op (out_copied = 0; STM_OK). */
    if (src_off != 0u || dst_off != 0u) return STM_ENOTSUPPORTED;
    if (len == 0u) return STM_OK;

    /* Same-(ds, ino) refused upfront — same posture as stm_fs_reflink. */
    if (src_dataset_id == dst_dataset_id && src_ino == dst_ino) {
        return STM_EINVAL;
    }

    /* P9.5-PARALLEL-3 impl-4: try SH+pin_two; fall back to EX for
     * legacy direct-extent inodes (see stm_fs_reflink for the same
     * pattern + rationale). */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    uint64_t src_size = 0;
    if (iidx) {
        stm_inode_handle *h_src = NULL, *h_dst = NULL;
        stm_status ps = stm_inode_pin_two(iidx,
                                              src_dataset_id, src_ino,
                                              dst_dataset_id, dst_ino,
                                              &h_src, &h_dst);
        if (ps == STM_OK) {
            /* SH+pin happy path. R128 P2-1 pre-flush + R84 P2-1 TOCTOU
             * size-check under the pins. */
            stm_status s = fs_flush_source_locked(fs, src_dataset_id, src_ino);
            if (s == STM_OK) {
                s = fs_flush_ino_locked(fs, dst_dataset_id, dst_ino);
            }
            if (s == STM_OK) {
                struct stm_inode_value siv = {0};
                s = stm_inode_lookup(iidx, src_dataset_id, src_ino, &siv);
                if (s == STM_OK) {
                    src_size = stm_load_le64(siv.si_size);
                    if (len != src_size) s = STM_ENOTSUPPORTED;
                }
            }
            if (s == STM_OK) {
                s = fs_reflink_locked(fs, src_dataset_id, src_ino,
                                          dst_dataset_id, dst_ino);
            }
            stm_inode_unpin(iidx, h_dst);
            stm_inode_unpin(iidx, h_src);
            stm_rwlock_unlock(&fs->global);
            if (s != STM_OK) return s;
            if (out_copied) *out_copied = src_size;
            return STM_OK;
        }
        if (ps != STM_ENOENT) {
            stm_rwlock_unlock(&fs->global);
            return ps;
        }
    }

    /* Legacy / transitional EX path. */
    stm_rwlock_unlock(&fs->global);
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_status s = fs_flush_source_locked(fs, src_dataset_id, src_ino);
    if (s == STM_OK) {
        s = fs_flush_ino_locked(fs, dst_dataset_id, dst_ino);
    }
    if (s == STM_OK) {
        iidx = stm_sync_inode_index(fs->sync);
        if (!iidx) {
            stm_rwlock_unlock(&fs->global);
            return STM_EINVAL;
        }
        struct stm_inode_value siv = {0};
        stm_status sls = stm_inode_lookup(iidx, src_dataset_id, src_ino, &siv);
        if (sls != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return sls;
        }
        src_size = stm_load_le64(siv.si_size);
        if (len != src_size) {
            stm_rwlock_unlock(&fs->global);
            return STM_ENOTSUPPORTED;
        }
        s = fs_reflink_locked(fs, src_dataset_id, src_ino,
                                  dst_dataset_id, dst_ino);
    }
    stm_rwlock_unlock(&fs->global);
    if (s != STM_OK) return s;
    if (out_copied) *out_copied = src_size;
    return STM_OK;
}

/* A migrate's admissions are asked under s->lock, inside the caller's
 * span or under fs->global EX, so no commit can come between one and its
 * records; a refusal stops the migrate where it is. */
typedef struct {
    stm_fs  *fs;
    uint64_t ds, ino;
    bool     fresh;     /* a commit came since the last refusal */
    bool     one;       /* fs->txn exclusive since it: one step, no more */
    bool     refused;
    bool     unread;    /* ... for an epoch that did not read as it began */
    uint64_t steps;     /* per-extent steps admitted */
} fs_migrate_gate_ctx;

/* A hot record's migrate replaces it by its chunks, each a cold record
 * and a CAS piece, and drops its replicas. The whole inode cut as one run
 * shares chunks across its records, which the per-extent path cannot: a
 * refused whole moves to that path only when it was refused just after a
 * commit, and otherwise ends the migrate, to commit and ask again. */
static stm_status fs_migrate_gate(void *arg, const stm_extent_record *recs,
                                  size_t n, uint64_t chunks)
{
    fs_migrate_gate_ctx *g = arg;
    stm_fs *fs = g->fs;
    (void)recs;
    if (g->one && n > 1u) return STM_ENOTSUPPORTED;
    if (g->one && g->steps != 0u) {
        g->refused = true;
        return STM_ENOSPC;
    }
    fs_ext_claim x = { .ds = g->ds, .ino = g->ino, .puts = chunks,
                       .pieces = chunks, .dels = n, .drops = n };
    const stm_sync_store_growth made = { .chunks = chunks };
    stm_status s = fs_claim_ext(fs, x);
    if (s == STM_OK) fs_claim_store(fs, &made);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s == STM_OK && fs_take_count(&fs->refuse_migrate_asks)) {
        s = STM_ENOSPC;
    } else
#endif
    if (s == STM_OK) s = fs_admit_try(fs);
    if (s != STM_OK && fs_admit_goes_on(fs, s)) {
        /* What was refused was never admitted. */
        fs_claim_restart(fs);
        g->unread = s != STM_ENOSPC;
        if (n > 1u && g->fresh && !g->unread) return STM_ENOTSUPPORTED;
        g->refused = true;
    } else if (s == STM_OK && n == 1u) {
        g->steps++;
    }
    return s;
}

/* The sync migrate, admitted step by step: a refused step, or a whole
 * refused before any commit made room, ends the span, commits and
 * resumes at the first hot extent left; one that buys no step, with no run
 * freed by then due for a sweep any more (fs_press_sweep),
 * answers STM_ENOSPC. In a span, other ops are admitted beside it, and may
 * take all the room a commit made: it then takes one step under the lock it
 * commits under (fs_press_admit), one so that no op waits for the whole
 * file, and only when that has no room is there none. Caller holds
 * fs->global (SH with the inode's pin, spanned, or EX) and no span. */
static stm_status fs_migrate_admitted(stm_fs *fs, uint64_t ds, uint64_t ino,
                                      bool spanned)
{
    bool fresh = false, one = false, reread = false;
    uint64_t by = 0;
    fs_txn tx = {0};
    for (;;) {
        fs_migrate_gate_ctx g = { .fs = fs, .ds = ds, .ino = ino,
                                  .fresh = fresh, .one = one };
        fs_claim_restart(fs);
        if (spanned && !one) fs_txn_begin(fs, &tx);
        stm_status s = stm_sync_migrate_to_cold_gated(fs->sync, ds, ino,
                                                      fs_migrate_gate, &g);
        const bool none = g.refused && fresh && g.steps == 0u;
        if (one && none) {
            fs_txn_unkeep(&tx);     /* locked still: what is due is as it was */
        } else {
            if (spanned) fs_txn_end(fs, &tx);
            if (!g.refused) return s;
            fs_press_lock(fs);
        }
        if (g.unread) {
            /* The epoch did not read as it began, and may by now. Once for each
             * commit, or a device that comes and goes would keep the file here. */
            if (!reread) {
                fs_admit_reread(fs);
                s = fs->admit_err;
            }
            reread = true;
            if (one && s == STM_OK) fs_txn_keep(&tx);
            else stm_rwlock_unlock(&fs->txn);
            if (s != STM_OK) return s;
            continue;
        }
        reread = false;
        if (none && (one || !spanned)) {
            bool more = false;
            s = fs_press_sweep(fs, &by, &more);
            if (s == STM_OK && !more) s = STM_ENOSPC;
        } else {
            by = stm_sync_current_gen(fs->sync);
            s = fs_press_commit(fs);
        }
        one = none && spanned;      /* fs->global EX keeps the others out */
        if (one && s == STM_OK) fs_txn_keep(&tx);
        else stm_rwlock_unlock(&fs->txn);
        if (s != STM_OK) return s;
        fresh = true;
    }
}

/* What a migrate or a promote tries: of which file, and beside other ops
 * (its inode's pin held) or alone (fs->global EX). */
typedef struct {
    uint64_t ds, ino;
    bool     spanned;
} fs_tier_try;

static stm_status fs_migrate_once(stm_fs *fs, void *arg)
{
    const fs_tier_try *t = arg;
    /* R128 P2-2 pre-flush: buffered ranges must reach the extent layer
     * before migrate-to-cold iterates extent_idx. */
    stm_status s = fs_flush_ino_locked(fs, t->ds, t->ino);
    return s != STM_OK ? s
                       : fs_migrate_admitted(fs, t->ds, t->ino, t->spanned);
}

/* P7-CAS-2: stm_fs_migrate_to_cold. Holds fs->lock across the inner
 * sync_migrate_to_cold so a concurrent observer never sees a partial
 * (some-hot-some-cold) state for the file. Errors propagate from
 * stm_sync_migrate_to_cold. */
stm_status stm_fs_migrate_to_cold(stm_fs *fs,
                                     uint64_t dataset_id, uint64_t ino)
{
    if (!fs) return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */

    /* P9.5-PARALLEL-3 impl-5: SH (rdlock) + per-inode pin. Migrate is
     * a single-inode mutator (extent-layer flip + per-extent rewrite).
     * Falls back to EX (wrlock — pre-impl-5 posture) on STM_ENOENT
     * from pin so legacy direct-extent inodes (no index record) keep
     * working — same shape as impl-4 reflink/cfr. */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (iidx) {
        stm_inode_handle *h = NULL;
        stm_status pp = stm_inode_pin(iidx, dataset_id, ino, &h);
        if (pp == STM_OK) {
            fs_tier_try t = { .ds = dataset_id, .ino = ino, .spanned = true };
            stm_status s = fs_try_reclaiming(fs, fs_migrate_once, &t, NULL);
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return s;
        }
        if (pp != STM_ENOENT) {
            stm_rwlock_unlock(&fs->global);
            return pp;
        }
    }
    /* Legacy / transitional EX path. */
    stm_rwlock_unlock(&fs->global);
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    if (fs_dataset_absent(fs, dataset_id)) {
        stm_rwlock_unlock(&fs->global);
        return STM_ENOENT;
    }
    fs_tier_try t = { .ds = dataset_id, .ino = ino };
    stm_status s = fs_try_reclaiming(fs, fs_migrate_once, &t, NULL);
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* P7-CAS-7: stm_fs_migrate_policy_step. v1 age-based migration-policy
 * primitive. Composes over stm_fs_migrate_to_cold — selects HOT inos
 * via stm_sync_migrate_policy_collect under fs->lock, drops fs->lock,
 * then calls stm_fs_migrate_to_cold per candidate (which re-takes the
 * lock fresh). The drop-between-candidates pattern means concurrent
 * writers / admin calls can interleave, which is intentional: a long
 * migration pass should not block the rest of the FS for its
 * duration.
 *
 * Concurrency drift between collect and per-ino migrate is benign:
 * already-migrated and deleted inos resolve to STM_OK no-ops. New
 * HOT writes between collect and migrate just mean the migrated set
 * is larger than the snapshot; bytes_migrated is approximate as
 * documented.
 *
 * Hard errors (STM_EWEDGED / STM_EROFS / STM_ENOMEM) abort the pass
 * and bubble up. Soft errors (STM_EBADTAG, STM_EIO, STM_ENOSPC,
 * STM_ECORRUPT) are recorded in last_err/last_err_ino and the pass
 * continues — a single corrupt file should not stall the whole tier.
 * The first soft error wins the last_err slot; subsequent errors are
 * silently swallowed (they're not the cause of the pass's outcome,
 * just incidental).
 */
stm_status stm_fs_migrate_policy_step(stm_fs *fs,
                                          uint64_t dataset_id,
                                          const stm_fs_migrate_policy_params *params,
                                          stm_fs_migrate_policy_stats *out_stats)
{
    /* R58 P3-1: zero-init out_stats BEFORE arg validation so a caller
     * observing on any STM_EINVAL early-return sees a defined value
     * (matches the documented contract). The previous order initted
     * AFTER the validation, leaving out_stats as garbage on the
     * dataset_id==0 path despite the comment claiming otherwise. */
    if (out_stats) *out_stats = (stm_fs_migrate_policy_stats){0};
    if (!fs || !params)         return STM_EINVAL;
    if (dataset_id == 0u)       return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    /* R58 P3-7: reject non-zero `_reserved0` so the field stays
     * exclusively owned by future-version semantics. A caller passing
     * uninitialized stack memory could otherwise pre-commit to
     * arbitrary new behavior the day this field becomes meaningful;
     * locking it down today keeps forward-compat clean. */
    if (params->_reserved0 != 0u) return STM_EINVAL;

    /* stm_sync_migrate_to_cold refuses a user-sealed dataset: it has no
     * candidates. */
    bool sealed = false;
    stm_status ss = stm_sync_dataset_key_user_sealed(fs->sync, dataset_id,
                                                     &sealed);
    if (ss != STM_OK) return ss;
    if (sealed) return STM_OK;

    stm_fs_migrate_policy_stats local_stats = {0};
    stm_fs_migrate_policy_stats *stats = out_stats ? out_stats : &local_stats;

    /* Step 1: take fs->lock, run the wedged/RO guards (RO is a hard
     * refusal — the policy mutates state), read current_gen, compute
     * cutoff, run the collect. Drop fs->lock. */
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    if (fs_dataset_absent(fs, dataset_id)) {
        stm_rwlock_unlock(&fs->global);
        return STM_ENOENT;
    }

    uint64_t cur_gen = stm_sync_current_gen(fs->sync);
    /* Saturating subtraction: if min_age >= cur_gen, no live extent's
     * link_gen (>= 1 for any real extent) qualifies. Use cutoff = 0
     * which excludes everything (link_gen >= 1 by the index's
     * BirthTxgBound). */
    uint64_t cutoff = (params->min_age_txgs >= cur_gen)
                        ? 0u
                        : (cur_gen - params->min_age_txgs);

    stm_sync_migrate_candidate *cands = NULL;
    size_t   n_cands       = 0u;
    uint64_t inos_visited  = 0u;
    stm_status cs = stm_sync_migrate_policy_collect(fs->sync, dataset_id,
                                                       cutoff,
                                                       &cands, &n_cands,
                                                       &inos_visited);
    stm_rwlock_unlock(&fs->global);

    if (cs != STM_OK) {
        /* On collect failure, stats reflect zero work — leave the
         * struct zeroed. cands is guaranteed NULL on failure per
         * the collect contract. */
        return cs;
    }

    stats->inos_visited  = inos_visited;
    stats->inos_eligible = (uint64_t)n_cands;

    /* Step 2: walk candidates, applying budgets. Each per-ino migrate
     * re-takes fs->lock fresh — interleaved writers / admin calls
     * may proceed between candidates. */
    for (size_t i = 0; i < n_cands; i++) {
        if (params->max_inos != 0u
            && stats->inos_migrated >= (uint64_t)params->max_inos) break;
        if (params->max_bytes != 0u
            && stats->bytes_migrated >= params->max_bytes) break;

        uint64_t ino   = cands[i].ino;
        uint64_t bytes = cands[i].bytes;
        stm_status one = stm_fs_migrate_to_cold(fs, dataset_id, ino);
        if (one == STM_OK) {
            stats->inos_migrated++;
            stats->bytes_migrated += bytes;
            continue;
        }
        /* Hard errors abort the pass — propagate to caller. R58 P3-4:
         * also stamp last_err / last_err_ino so the operator sees
         * which ino's migration triggered the abort. The hard-error
         * return overrides any prior soft-error recording. */
        if (one == STM_EWEDGED || one == STM_EROFS || one == STM_ENOMEM) {
            stats->last_err     = one;
            stats->last_err_ino = ino;
            free(cands);
            return one;
        }
        /* Soft error: record first, continue. */
        if (stats->last_err == STM_OK) {
            stats->last_err     = one;
            stats->last_err_ino = ino;
        }
    }

    free(cands);
    return STM_OK;
}

/* P7-CAS-8: dataset-id collector for the pass-all wrapper. Filled
 * during stm_dataset_iter (which holds the dataset_index mutex);
 * the cb cannot recurse into stm_dataset_*, so property resolution
 * happens AFTER the iter returns. Geometric-grow buffer matches the
 * P7-CAS-7 candidate-list pattern. */
typedef struct {
    uint64_t  *ids;
    size_t     n;
    size_t     cap;
    stm_status err;
} pass_all_id_collect_ctx;

static bool pass_all_id_collect_cb(const stm_dataset_entry *e, void *ctx) {
    pass_all_id_collect_ctx *c = ctx;
    if (c->n == c->cap) {
        size_t new_cap = (c->cap == 0u) ? 16u : c->cap * 2u;
        uint64_t *grown = realloc(c->ids, new_cap * sizeof *grown);
        if (!grown) { c->err = STM_ENOMEM; return false; }
        c->ids = grown;
        c->cap = new_cap;
    }
    c->ids[c->n++] = e->id;
    return true;
}

stm_status stm_fs_migrate_policy_pass_all(
        stm_fs *fs,
        const stm_fs_migrate_policy_params *params,
        stm_fs_migrate_policy_pass_all_stats *out_stats)
{
    /* Uniform out-param contract: zero-init BEFORE arg validation
     * (R57 P3-5 / R58 P3-1) so a caller observing on EINVAL sees
     * defined values. */
    if (out_stats) *out_stats = (stm_fs_migrate_policy_pass_all_stats){0};
    if (!fs || !params)              return STM_EINVAL;
    if (params->_reserved0 != 0u)    return STM_EINVAL;

    stm_fs_migrate_policy_pass_all_stats local_stats = {0};
    stm_fs_migrate_policy_pass_all_stats *stats = out_stats ? out_stats : &local_stats;

    /* Phase 1: under fs->lock, enumerate every PRESENT dataset id,
     * then resolve effective STM_PROP_TIERING per id. The iter
     * cb cannot call back into stm_dataset_*, so property
     * resolution runs AFTER iter returns (still under fs->lock so
     * the dataset_index handle stays stable). Filter compacts the
     * id array in-place: enabled ids occupy [0, enabled_n). */
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_dataset_index *idx = stm_sync_dataset_index(fs->sync);
    pass_all_id_collect_ctx ctx = { .err = STM_OK };
    stm_status its = stm_dataset_iter(idx, pass_all_id_collect_cb, &ctx);
    if (its != STM_OK || ctx.err != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        free(ctx.ids);
        return (ctx.err != STM_OK) ? ctx.err : its;
    }

    size_t enabled_n = 0;
    stm_status filter_err = STM_OK;
    for (size_t i = 0; i < ctx.n; i++) {
        uint64_t v = 0;
        stm_status pe = stm_dataset_effective_property(
                idx, ctx.ids[i], STM_PROP_TIERING, &v);
        if (pe != STM_OK) {
            /* A dataset destroyed between iter and this call would
             * surface as STM_ENOENT here; record once and continue. */
            if (filter_err == STM_OK) filter_err = pe;
            continue;
        }
        if (v != 0u) {
            ctx.ids[enabled_n++] = ctx.ids[i];
        }
    }
    stm_rwlock_unlock(&fs->global);

    stats->datasets_visited  = (uint64_t)ctx.n;
    stats->datasets_eligible = (uint64_t)enabled_n;
    if (filter_err != STM_OK) {
        stats->last_err = filter_err;
        /* No specific dataset id pinned — `last_err_dataset_id` stays
         * 0 to signal "phase-2 resolution error, not a per-step
         * error." */
    }

    /* Phase 2: per-dataset migrate, with SHARED budget. Adjust
     * per-step caps by the running total before each call. */
    for (size_t i = 0; i < enabled_n; i++) {
        if (params->max_inos != 0u
            && stats->inos_migrated >= (uint64_t)params->max_inos) break;
        if (params->max_bytes != 0u
            && stats->bytes_migrated >= params->max_bytes) break;

        stm_fs_migrate_policy_params adj = *params;
        if (adj.max_inos != 0u) {
            /* R59 P3-3: pre-loop check above guarantees
             * stats->inos_migrated < params->max_inos, so the
             * subtraction is positive and bounded by uint32_t —
             * no width-saturation needed. */
            adj.max_inos =
                    (uint32_t)((uint64_t)params->max_inos - stats->inos_migrated);
        }
        if (adj.max_bytes != 0u) {
            adj.max_bytes = params->max_bytes - stats->bytes_migrated;
        }

        uint64_t ds = ctx.ids[i];
        stm_fs_migrate_policy_stats per_stats = {0};
        stm_status rc = stm_fs_migrate_policy_step(fs, ds, &adj, &per_stats);

        stats->datasets_migrated++;
        stats->inos_visited   += per_stats.inos_visited;
        stats->inos_eligible  += per_stats.inos_eligible;
        stats->inos_migrated  += per_stats.inos_migrated;
        stats->bytes_migrated += per_stats.bytes_migrated;
        if (per_stats.last_err != STM_OK && stats->last_err == STM_OK) {
            stats->last_err            = per_stats.last_err;
            stats->last_err_dataset_id = ds;
            stats->last_err_ino        = per_stats.last_err_ino;
        }
        /* A step refused whole (a DAMAGED dataset: STM_ECORRUPT) names no
         * file of its own; the pass still says which dataset. */
        if (rc != STM_OK && per_stats.last_err == STM_OK
            && stats->last_err == STM_OK) {
            stats->last_err            = rc;
            stats->last_err_dataset_id = ds;
            stats->last_err_ino        = 0;
        }

        /* Hard errors abort. R59 P2-1: unconditionally override the
         * last_err slot — the hard error IS the proximate cause of
         * the abort and is what the operator most needs to see. The
         * per-step primitive (stm_fs_migrate_policy_step) follows
         * the same pattern under R58 P3-4 (overwrites any soft
         * last_err on hard return). The prior guarded version
         * silently retained an earlier soft error in the slot,
         * leaving the operator with stale dataset/ino info that
         * pointed at a different file than the one that actually
         * exhausted memory / wedged the handle. */
        if (rc == STM_EWEDGED || rc == STM_EROFS || rc == STM_ENOMEM) {
            stats->last_err            = rc;
            stats->last_err_dataset_id = ds;
            stats->last_err_ino        = per_stats.last_err_ino;
            free(ctx.ids);
            return rc;
        }
    }

    free(ctx.ids);
    return STM_OK;
}

/* ========================================================================= */
/* Promotion (cold → hot) heuristic — P7-CAS-11.                              */
/* ========================================================================= */

/* Between two extents of a spanned promote every block the first reserved
 * is indexed or given back (or, once the handle wedged, held by no
 * commit): a reclaim queued for the txn lock commits here, so it waits for
 * one extent, not the file -- the txn lock's gate holds the next span back
 * while the reclaim is queued (stm_rwlock prefers writers on every C
 * library). */
/* How a promote admits each COLD extent's pieces (fs_promote_gate). */
enum {
    FS_PROMOTE_YIELD,   /* a span per extent, a commit let in between */
    FS_PROMOTE_EX,      /* under fs->global EX */
    FS_PROMOTE_SPAN,    /* inside the caller's one span */
};

typedef struct {
    stm_fs  *fs;
    uint64_t ds, ino;
    int      mode;
    bool     held;
} fs_promote_gate_ctx;

/* An extent's promote writes its bytes back as HOT parts, one a
 * recordsize (promote_reserve_locked), each a piece or more, a block or
 * more each, each further one a whole free run; and drops its cold
 * chunk's reference. */
static stm_status fs_promote_gate(void *arg, const stm_extent_record *r)
{
    fs_promote_gate_ctx *g = arg;
    stm_fs *fs = g->fs;
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    uint64_t blocks = (r->len + 4095u) / 4096u;
    uint64_t calls = r->len / REC + (r->len % REC != 0u);
    if (calls > blocks) calls = blocks;
    fs_ext_claim x = { .ds = g->ds, .ino = g->ino, .puts = calls,
                       .frag = blocks - calls, .pieces = calls,
                       .drops = 1u };
    if (g->mode != FS_PROMOTE_SPAN) {
        if (g->held) {
            fs_txn_rd_end(fs);
            g->held = false;
        }
        fs_claim_restart(fs);
    }
    stm_status s = fs_claim_ext(fs, x);
    if (s != STM_OK) return s;
    if (g->mode == FS_PROMOTE_EX) return fs_admit(fs);
    if (g->mode == FS_PROMOTE_SPAN) return fs_admit_in_span(fs);
    s = fs_txn_rd_claim(fs);
    if (s == STM_OK) g->held = true;
    return s;
}

/* The sync promote under a txn span, one per extent. An extent's promote
 * holds blocks it reserved and no record names yet while s->lock is free,
 * and the ENOSPC reclaim commits under fs->global SH
 * (fs_reclaim_on_enospc_locked): it must wait, not persist them so (a
 * crash then would leave them allocated, named by nothing). The span ends
 * before any reclaim this thread runs. */
static stm_status fs_promote_spanned(stm_fs *fs, uint64_t ds, uint64_t ino)
{
    fs_promote_gate_ctx g = { .fs = fs, .ds = ds, .ino = ino,
                              .mode = FS_PROMOTE_YIELD };
    stm_status rc = stm_sync_promote_to_hot_yielding(fs->sync, ds, ino,
                                                     fs_promote_gate, &g);
    if (g.held) fs_txn_rd_end(fs);
    return rc;
}

static stm_status fs_promote_once(stm_fs *fs, void *arg)
{
    const fs_tier_try *t = arg;
    stm_status s = fs_flush_ino_locked(fs, t->ds, t->ino);
    if (s != STM_OK) return s;
    if (t->spanned) return fs_promote_spanned(fs, t->ds, t->ino);
    fs_promote_gate_ctx g = { .fs = fs, .ds = t->ds, .ino = t->ino,
                              .mode = FS_PROMOTE_EX };
    return stm_sync_promote_to_hot_yielding(fs->sync, t->ds, t->ino,
                                            fs_promote_gate, &g);
}

/* P7-CAS-11: stm_fs_promote_to_hot — wraps stm_sync_promote_to_hot
 * with the FS-layer guards (wedged/RO via FS_GUARD_WRITE) + the
 * standard fs->lock posture. The sync-layer primitive does its own
 * guards too; the FS-layer wrapper exists to (a) keep the public
 * surface symmetric with stm_fs_migrate_to_cold and (b) take fs->lock
 * so concurrent admin calls (mount/unmount path, etc.) serialize. */
stm_status stm_fs_promote_to_hot(stm_fs *fs,
                                    uint64_t dataset_id,
                                    uint64_t ino)
{
    if (!fs)                  return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    if (dataset_id == 0u)     return STM_EINVAL;
    if (ino == 0u)            return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */

    /* P9.5-PARALLEL-3 impl-5: SH (rdlock) + per-inode pin. Symmetric
     * with stm_fs_migrate_to_cold (clause 18 of CLAUDE.md inode-alloc
     * row carries; impl-5 adds the migrate/promote pair). Legacy EX
     * fallback on STM_ENOENT from pin. */
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (iidx) {
        stm_inode_handle *h = NULL;
        stm_status pp = stm_inode_pin(iidx, dataset_id, ino, &h);
        if (pp == STM_OK) {
            fs_tier_try t = { .ds = dataset_id, .ino = ino, .spanned = true };
            stm_status rc = fs_try_reclaiming(fs, fs_promote_once, &t, NULL);
            stm_inode_unpin(iidx, h);
            stm_rwlock_unlock(&fs->global);
            return rc;
        }
        if (pp != STM_ENOENT) {
            stm_rwlock_unlock(&fs->global);
            return pp;
        }
    }
    /* Legacy / transitional EX path. */
    stm_rwlock_unlock(&fs->global);
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    fs_tier_try t = { .ds = dataset_id, .ino = ino };
    stm_status rc = fs_try_reclaiming(fs, fs_promote_once, &t, NULL);
    stm_rwlock_unlock(&fs->global);
    return rc;
}

/* The most of one file tried per hold of fs->global and the pin (one
 * record at least). */
#define FS_PROMOTE_STEP_BYTES (UINT64_C(1) << 20)

/* The errors that stop the login promote's pass: the pool's or the
 * dataset's, which the next file would meet too. The promote reserves as a
 * write does (in pieces where no run holds a part), so its STM_ENOSPC is
 * the pool's room. STM_ENOMEM is a record's (a big one takes two buffers
 * its size): passed over, as any other failed record. */
static bool fs_promote_err_stops(stm_status e)
{
    return e == STM_ENOSPC || e == STM_ELOCKED || e == STM_EWEDGED ||
           e == STM_EROFS;
}

/* One file's COLD extents at or past `from` to HOT until `budget` bytes
 * are tried, a step at a time, under fs->global SH and the inode's pin. No
 * reclaim on STM_ENOSPC: it drains and commits the whole pool, which a
 * login must not do. *out_done is what moved, *out_spent what was tried (a
 * record that failed counts: the budget bounds the decrypts, and the next
 * step resumes past it rather than trying it again), *out_next where a
 * later pass resumes when *out_more. */
static stm_status fs_promote_ino_bounded(stm_fs *fs, uint64_t ds, uint64_t ino,
                                         uint64_t from, uint64_t budget,
                                         uint64_t *out_done,
                                         uint64_t *out_spent,
                                         uint64_t *out_next, bool *out_more)
{
    *out_done = 0;
    *out_spent = 0;
    *out_next = from;
    *out_more = false;
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;
    stm_status rc = STM_OK, soft = STM_OK;
    while (*out_spent < budget) {
        uint64_t step = budget - *out_spent;
        if (step > FS_PROMOTE_STEP_BYTES) step = FS_PROMOTE_STEP_BYTES;
        stm_sync_promote_step ps = { .next = from };
        /* fs->global SH, the pin and a txn span per step, so a commit, a
         * reclaim or a logout waits for one step, not the file's share.
         * A reused ino between steps is another file of the same dataset,
         * whose COLD extents past `from` the pass moves too (the ones
         * before it wait until a pass comes round to it again). */
        stm_rwlock_rdlock(&fs->global);
        FS_GUARD_WRITE(fs);
        stm_inode_handle *h = NULL;
        rc = stm_inode_pin(iidx, ds, ino, &h);
        if (rc != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            break;
        }
        /* The raw drain, not fs_flush_ino_locked: its reclaim on
         * STM_ENOSPC drains and commits the whole pool, which a login must
         * not do. Its ENOSPC stops the pass. */
        rc = fs_drain_once(fs, FS_DRAIN_INO, ds, ino, false);
        if (rc == STM_OK) {
            fs_promote_gate_ctx g = { .fs = fs, .ds = ds, .ino = ino,
                                      .mode = FS_PROMOTE_SPAN };
            fs_txn_rd(fs);                      /* as fs_promote_spanned */
            rc = stm_sync_promote_to_hot_bounded(fs->sync, ds, ino, from,
                                                 step, fs_promote_gate, &g,
                                                 &ps);
            fs_txn_rd_end(fs);
        }
        stm_inode_unpin(iidx, h);
        stm_rwlock_unlock(&fs->global);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->promote_step_hook)
            fs->promote_step_hook(ino, ps.bytes, fs->promote_step_hook_arg);
#endif
        *out_done += ps.bytes;
        *out_spent += ps.tried;
        *out_more = ps.more;
        from = ps.next;
        *out_next = from;
        if (rc != STM_OK && !fs_promote_err_stops(rc)) {
            /* An extent of this file failed and was passed over. */
            if (soft == STM_OK) soft = rc;
            rc = STM_OK;
        }
        if (rc != STM_OK || !ps.more || ps.tried == 0u) break;
    }
    return rc != STM_OK ? rc : soft;
}

static void fs_promote_cursor_get(stm_fs *fs, uint64_t ds, uint64_t *ino,
                                  uint64_t *off)
{
    *ino = *off = 0u;
    pthread_mutex_lock(&fs->promote_cur_mu);
    for (uint32_t i = 0; i < fs->promote_cur_count; i++) {
        if (fs->promote_cur[i].ds != ds) continue;
        *ino = fs->promote_cur[i].ino;
        *off = fs->promote_cur[i].off;
        break;
    }
    pthread_mutex_unlock(&fs->promote_cur_mu);
}

/* A full table forgets the dataset set longest ago: its next pass starts
 * at the first file. */
static void fs_promote_cursor_set(stm_fs *fs, uint64_t ds, uint64_t ino,
                                  uint64_t off)
{
    pthread_mutex_lock(&fs->promote_cur_mu);
    uint32_t i = 0;
    while (i < fs->promote_cur_count && fs->promote_cur[i].ds != ds) i++;
    if (i < fs->promote_cur_count) {
        memmove(&fs->promote_cur[i], &fs->promote_cur[i + 1u],
                (size_t)(fs->promote_cur_count - i - 1u) *
                    sizeof fs->promote_cur[0]);
        fs->promote_cur_count--;
    }
    if (fs->promote_cur_count == FS_PROMOTE_CURSORS) {
        memmove(&fs->promote_cur[0], &fs->promote_cur[1],
                (size_t)(FS_PROMOTE_CURSORS - 1u) * sizeof fs->promote_cur[0]);
        fs->promote_cur_count--;
    }
    fs->promote_cur[fs->promote_cur_count++] =
        (struct fs_promote_cursor){ .ds = ds, .ino = ino, .off = off };
    pthread_mutex_unlock(&fs->promote_cur_mu);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
void stm_fs_promote_cursor_set_for_test(stm_fs *fs, uint64_t ds, uint64_t ino,
                                        uint64_t off)
{
    if (fs) fs_promote_cursor_set(fs, ds, ino, off);
}

bool stm_fs_promote_cursor_for_test(stm_fs *fs, uint64_t ds, uint64_t *ino,
                                    uint64_t *off)
{
    bool found = false;
    if (!fs) return false;
    pthread_mutex_lock(&fs->promote_cur_mu);
    for (uint32_t i = 0; i < fs->promote_cur_count && !found; i++) {
        if (fs->promote_cur[i].ds != ds) continue;
        *ino = fs->promote_cur[i].ino;
        *off = fs->promote_cur[i].off;
        found = true;
    }
    pthread_mutex_unlock(&fs->promote_cur_mu);
    return found;
}
#endif

stm_status stm_fs_promote_sealed_cold(stm_fs *fs, uint64_t dataset_id,
                                      uint64_t max_bytes,
                                      stm_fs_promote_policy_stats *out_stats)
{
    if (out_stats) *out_stats = (stm_fs_promote_policy_stats){0};
    if (!fs || dataset_id == 0u || max_bytes == 0u) return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    if (fs_dataset_absent(fs, dataset_id)) return STM_ENOENT;
    stm_fs_promote_policy_stats local = {0};
    stm_fs_promote_policy_stats *st = out_stats ? out_stats : &local;

    bool sealed = false;
    stm_status rc = stm_sync_dataset_key_user_sealed(fs->sync, dataset_id,
                                                     &sealed);
    if (rc != STM_OK || !sealed) return rc;
    if (stm_sync_dataset_locked(fs->sync, dataset_id)) return STM_ELOCKED;
    /* No new COLD extent enters a sealed dataset, so a home holds one only
     * from an older pool: a scan that stops at the first spares the rest
     * the walk below. */
    bool has_cold = false;
    rc = stm_sync_dataset_has_cold(fs->sync, dataset_id, &has_cold);
    if (rc != STM_OK || !has_cold) return rc;

    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);
    stm_sync_promote_candidate *cands = NULL;
    size_t   n_cands = 0u;
    uint64_t visited = 0u;
    rc = stm_sync_promote_policy_collect(fs->sync, dataset_id, 0u, 0u,
                                         &cands, &n_cands, &visited);
    stm_rwlock_unlock(&fs->global);
    if (rc != STM_OK) return rc;
    st->inos_visited  = visited;
    st->inos_eligible = (uint64_t)n_cands;

    /* The pass starts where the last one on this dataset stopped, in ino
     * order (the collect's), and wraps: a record that fails counts against
     * the budget, so a file of them would otherwise keep every login from
     * the files after it. */
    uint64_t c_ino = 0u, c_off = 0u;
    fs_promote_cursor_get(fs, dataset_id, &c_ino, &c_off);
    size_t start = 0u;
    while (start < n_cands && cands[start].ino < c_ino) start++;
    if (start == n_cands) start = 0u;

    /* A deduplicated chunk becomes a copy per file, times the replicas:
     * leave a sixteenth of the pool free after twice this pass's bytes. */
    uint64_t due = 0u;
    for (size_t k = 0; k < n_cands && due < max_bytes; k++)
        due += cands[(start + k) % n_cands].bytes;
    if (due > max_bytes) due = max_bytes;
    /* The stats give the total; the room is asked for past a commit that is
     * under way: the stats would answer without what its sweep frees, and the
     * pass would refuse until another login. */
    stm_fs_stats fst;
    rc = stm_fs_stats_get(fs, &fst);
    if (rc == STM_OK && stm_sync_avail_blocks(fs->sync) <=
            fst.data_total_blocks / 16u + (due / 4096u + 1u) * 2u)
        rc = STM_ENOSPC;
    if (rc != STM_OK) {
        free(cands);
        return rc;
    }

    uint64_t spent = 0, n_ino = c_ino, n_off = c_off;
    for (size_t k = 0; k < n_cands && spent < max_bytes; k++) {
        uint64_t ino = cands[(start + k) % n_cands].ino;
        uint64_t from = (k == 0u && ino == c_ino) ? c_off : 0u;
        uint64_t done = 0, tried = 0, next = from;
        bool more = false;
        stm_status one = fs_promote_ino_bounded(fs, dataset_id, ino, from,
                                                max_bytes - spent, &done,
                                                &tried, &next, &more);
        st->bytes_promoted += done;
        spent += tried;
        if (done != 0u) st->inos_promoted++;
        /* The next pass starts inside this file (where its records stop,
         * or where an error the pool or the dataset gave stopped the
         * pass), or past it. */
        bool here = more || (one != STM_OK && fs_promote_err_stops(one));
        n_ino = here ? ino : (ino == UINT64_MAX ? 0u : ino + 1u);
        n_off = here ? next : 0u;
        if (one == STM_OK && !more) continue;
        if (one == STM_OK) break;          /* the budget ran out in this file */
        if (one == STM_ENOENT) continue;   /* unlinked since the collect */
        if (st->last_err == STM_OK) {
            st->last_err     = one;
            st->last_err_ino = ino;
        }
        if (fs_promote_err_stops(one)) {
            rc = one;
            break;
        }
    }
    if (n_cands != 0u) fs_promote_cursor_set(fs, dataset_id, n_ino, n_off);
    free(cands);
    return rc;
}

/* P7-CAS-11: stm_fs_promote_policy_step. v1 promote-policy primitive.
 * Composes over stm_sync_promote_policy_collect (candidate selection)
 * + stm_fs_promote_to_hot (per-ino data plane). Pass shape mirrors
 * stm_fs_migrate_policy_step's INTERRUPTIBLE pattern: drops fs->lock
 * between candidate collection and per-ino promote. */
stm_status stm_fs_promote_policy_step(stm_fs *fs,
                                         uint64_t dataset_id,
                                         const stm_fs_promote_policy_params *params,
                                         stm_fs_promote_policy_stats *out_stats)
{
    /* Uniform out-param contract (R57 P3-5 et al.). */
    if (out_stats) *out_stats = (stm_fs_promote_policy_stats){0};
    if (!fs || !params)              return STM_EINVAL;
    if (dataset_id == 0u)            return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    if (params->_reserved0 != 0u)    return STM_EINVAL;
    if (params->_reserved1 != 0u)    return STM_EINVAL;

    stm_fs_promote_policy_stats local_stats = {0};
    stm_fs_promote_policy_stats *stats = out_stats ? out_stats : &local_stats;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    if (fs_dataset_absent(fs, dataset_id)) {
        stm_rwlock_unlock(&fs->global);
        return STM_ENOENT;
    }

    uint64_t cur_gen = stm_sync_current_gen(fs->sync);
    /* min_recency_txgs == 0 is "no recency filter": cutoff 0, which any
     * last_read_gen, a never-read extent's 0 included, meets. Otherwise the
     * saturating cur_gen - min_recency_txgs. */
    uint64_t cutoff = (params->min_recency_txgs == 0u ||
                       params->min_recency_txgs >= cur_gen)
                        ? 0u
                        : (cur_gen - params->min_recency_txgs);

    stm_sync_promote_candidate *cands = NULL;
    size_t   n_cands       = 0u;
    uint64_t inos_visited  = 0u;
    stm_status cs = stm_sync_promote_policy_collect(fs->sync, dataset_id,
                                                       params->min_read_count,
                                                       cutoff,
                                                       &cands, &n_cands,
                                                       &inos_visited);
    stm_rwlock_unlock(&fs->global);
    if (cs != STM_OK) return cs;

    stats->inos_visited  = inos_visited;
    stats->inos_eligible = (uint64_t)n_cands;

    /* Per-ino promote loop. Each call re-takes fs->lock fresh — the
     * pass is INTERRUPTIBLE. */
    for (size_t i = 0; i < n_cands; i++) {
        if (params->max_inos != 0u
            && stats->inos_promoted >= (uint64_t)params->max_inos) break;
        if (params->max_bytes != 0u
            && stats->bytes_promoted >= params->max_bytes) break;

        uint64_t ino   = cands[i].ino;
        uint64_t bytes = cands[i].bytes;
        stm_status one = stm_fs_promote_to_hot(fs, dataset_id, ino);
        if (one == STM_OK) {
            stats->inos_promoted++;
            stats->bytes_promoted += bytes;
            continue;
        }
        /* Hard errors abort the pass; stamp last_err_ino. */
        if (one == STM_EWEDGED || one == STM_EROFS || one == STM_ENOMEM) {
            stats->last_err     = one;
            stats->last_err_ino = ino;
            free(cands);
            return one;
        }
        /* Soft error: record first, continue.
         *   - STM_ENOENT: the ino had no COLD extents at promote time
         *     (concurrent migrate / overwrite reclassified or removed).
         *     Benign — just count it as a failed candidate.
         *   - STM_EBADTAG / STM_EIO / STM_ECORRUPT / STM_ENOSPC: real
         *     per-ino issues that shouldn't stall the whole tier. */
        if (stats->last_err == STM_OK) {
            stats->last_err     = one;
            stats->last_err_ino = ino;
        }
    }

    free(cands);
    return STM_OK;
}

stm_status stm_fs_promote_policy_pass_all(
        stm_fs *fs,
        const stm_fs_promote_policy_params *params,
        stm_fs_promote_policy_pass_all_stats *out_stats)
{
    if (out_stats) *out_stats = (stm_fs_promote_policy_pass_all_stats){0};
    if (!fs || !params)              return STM_EINVAL;
    if (params->_reserved0 != 0u)    return STM_EINVAL;
    if (params->_reserved1 != 0u)    return STM_EINVAL;

    stm_fs_promote_policy_pass_all_stats local_stats = {0};
    stm_fs_promote_policy_pass_all_stats *stats = out_stats ? out_stats : &local_stats;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_dataset_index *idx = stm_sync_dataset_index(fs->sync);
    pass_all_id_collect_ctx ctx = { .err = STM_OK };
    stm_status its = stm_dataset_iter(idx, pass_all_id_collect_cb, &ctx);
    if (its != STM_OK || ctx.err != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        free(ctx.ids);
        return (ctx.err != STM_OK) ? ctx.err : its;
    }

    size_t enabled_n = 0;
    stm_status filter_err = STM_OK;
    for (size_t i = 0; i < ctx.n; i++) {
        uint64_t v = 0;
        stm_status pe = stm_dataset_effective_property(
                idx, ctx.ids[i], STM_PROP_TIERING, &v);
        if (pe != STM_OK) {
            if (filter_err == STM_OK) filter_err = pe;
            continue;
        }
        if (v != 0u) {
            ctx.ids[enabled_n++] = ctx.ids[i];
        }
    }
    stm_rwlock_unlock(&fs->global);

    stats->datasets_visited  = (uint64_t)ctx.n;
    stats->datasets_eligible = (uint64_t)enabled_n;
    if (filter_err != STM_OK) stats->last_err = filter_err;

    /* Per-dataset promote with SHARED budget. */
    for (size_t i = 0; i < enabled_n; i++) {
        if (params->max_inos != 0u
            && stats->inos_promoted >= (uint64_t)params->max_inos) break;
        if (params->max_bytes != 0u
            && stats->bytes_promoted >= params->max_bytes) break;

        stm_fs_promote_policy_params adj = *params;
        if (adj.max_inos != 0u) {
            adj.max_inos =
                    (uint32_t)((uint64_t)params->max_inos - stats->inos_promoted);
        }
        if (adj.max_bytes != 0u) {
            adj.max_bytes = params->max_bytes - stats->bytes_promoted;
        }

        uint64_t ds = ctx.ids[i];
        stm_fs_promote_policy_stats per_stats = {0};
        stm_status rc = stm_fs_promote_policy_step(fs, ds, &adj, &per_stats);

        stats->datasets_promoted++;
        stats->inos_visited   += per_stats.inos_visited;
        stats->inos_eligible  += per_stats.inos_eligible;
        stats->inos_promoted  += per_stats.inos_promoted;
        stats->bytes_promoted += per_stats.bytes_promoted;
        if (per_stats.last_err != STM_OK && stats->last_err == STM_OK) {
            stats->last_err            = per_stats.last_err;
            stats->last_err_dataset_id = ds;
            stats->last_err_ino        = per_stats.last_err_ino;
        }
        /* A step refused whole (a DAMAGED dataset: STM_ECORRUPT) names no
         * file of its own; the pass still says which dataset. */
        if (rc != STM_OK && per_stats.last_err == STM_OK
            && stats->last_err == STM_OK) {
            stats->last_err            = rc;
            stats->last_err_dataset_id = ds;
            stats->last_err_ino        = 0;
        }

        if (rc == STM_EWEDGED || rc == STM_EROFS || rc == STM_ENOMEM) {
            /* R59 P2-1 pattern: unconditional override on hard. */
            stats->last_err            = rc;
            stats->last_err_dataset_id = ds;
            stats->last_err_ino        = per_stats.last_err_ino;
            free(ctx.ids);
            return rc;
        }
    }

    free(ctx.ids);
    return STM_OK;
}

/* ========================================================================= */
/* Dataset creation (P7-13).                                                  */
/* ========================================================================= */

/* Undoes a create that failed after its entry was minted. The entry was
 * visible from the mint on: a walk outside every fs lock that reaches its
 * engine does so inside an EBR pin, so the retire frees the engine only
 * once that walk has left it. */
static void fs_unwind_new_dataset(stm_fs *fs, uint64_t id)
{
    stm_inode_dsstate_forget(stm_sync_inode_index(fs->sync), id);
    (void)stm_dataset_destroy(stm_sync_dataset_index(fs->sync), id);
}

/* Whose root a new dataset is born with (stm_fs_provision_corvus_dataset). */
typedef struct { uint32_t mode, uid, gid; } fs_new_root;

typedef struct {
    uint64_t           parent;
    const char        *name;
    const fs_new_root *root;    /* NULL: none */
    uint64_t           id;      /* out */
} fs_new_dataset;

/* Make the dataset as far as its key, or leave nothing of it. A refusal is
 * answered and no commit runs here: it would take the dataset without its
 * root and its key. */
static stm_status fs_ask_new_dataset(stm_fs *fs, void *arg)
{
    fs_new_dataset *d = arg;
    const stm_sync_store_growth g = { .datasets = 1u, .keys = 1u };
    fs_claim_restart(fs);       /* one refused named another id */
    fs_claim_store(fs, &g);
    stm_status s = fs_admit_ask(fs);
    if (s != STM_OK) return s;
    s = stm_dataset_create_child(stm_sync_dataset_index(fs->sync), d->parent,
                                 d->name, &d->id);
    if (s != STM_OK) return s;
    s = fs_admit_enter_new(fs, d->id);
    if (s == STM_OK && d->root)
        s = fs_init_dataset_root_locked(fs, d->id, d->root->mode, d->root->uid,
                                        d->root->gid, true);
    if (s != STM_OK) fs_unwind_new_dataset(fs, d->id);
    return s;
}

/* The same, asked again after a commit where room is what it lacks. Caller
 * holds fs->global EX and no span. */
static stm_status fs_make_dataset(stm_fs *fs, fs_new_dataset *d)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs_take_count(&fs->refuse_ops)) return STM_ENOSPC;
#endif
    const uint64_t epoch = fs_admit_epoch(fs);
    stm_status s = fs_ask_new_dataset(fs, d);
    if (s == STM_OK || !fs_admit_goes_on(fs, s)) return s;
    s = fs_press_ask(fs, epoch, fs_ask_new_dataset, d);
    if (s == STM_OK) stm_rwlock_unlock(&fs->txn);
    return s;
}

/*
 * Composes stm_dataset_create_child + stm_sync_add_dataset_key under
 * fs->lock so the FS observer never sees a half-created dataset
 * (entry minted with no DEK provisioned, or DEK provisioned with no
 * entry). On add_dataset_key failure, the dataset_create_child is
 * rolled back (fs_unwind_new_dataset). The freshly-created leaf is
 * non-root (new_id ≥ 2 since root is id=1), PRESENT (just inserted
 * under fs->lock), and has no children, so the destroy spec's three
 * documented failure modes (STM_EINVAL on root, STM_ENOENT on
 * not-PRESENT, STM_EBUSY on has-children) are all unreachable —
 * asserted post-call.
 *
 * Wrap-key lifecycle (R45 P2-1): the wrap source is the SAME source
 * used at mount, retained on the fs handle (`fs->keyfile_path` or
 * `fs->janus_socket`, exactly one). Loading + wipe / connect +
 * disconnect happens per-call. Binding to the mount source removes
 * a footgun where a caller could have passed a different keyfile/
 * janus and silently persisted an unwrappable CURRENT entry, which
 * R42 P1-1's hard-fail-on-CURRENT-unwrap-failure would turn into a
 * permanent mount refusal on the next mount. ARCH §7.7 frames wrap
 * keys as pool-wide, so per-call overrides have no documented use
 * case — implicit binding is the right shape.
 *
 * Loading the wrap source happens BEFORE fs->lock is taken so a
 * keyfile read or janus connect failure doesn't hold up other
 * writers. Wiped / disconnected on every exit path (success and
 * failure).
 */
stm_status stm_fs_create_dataset(stm_fs *fs, uint64_t parent_id,
                                    const char *name,
                                    uint64_t *out_id)
{
    if (!fs || !name || !out_id) return STM_EINVAL;
    /* R45 P2-1: bind to the mount-time wrap source. Exactly one of
     * keyfile_path / janus_socket is non-NULL post-mount (mount opts
     * enforce the XOR + at least one); confirm the post-mount
     * invariant defensively. */
    int have_kf = fs->keyfile_path != NULL;
    int have_jn = fs->janus_socket != NULL;
    if (have_kf == have_jn) return STM_ECORRUPT;

    stm_hybrid_keys   wk    = {0};
    stm_janus_client *janus = NULL;
    if (have_kf) {
        /* SWISS-4m1: use cached UNWRAPPED keypair installed at mount.
         * No reload-from-disk; no plaintext passphrase needed
         * post-mount. Falls back to plaintext keyfile load if the
         * cache is missing — defensive (cached_keys SHOULD always be
         * non-NULL post-mount when have_kf is true; this fallback
         * preserves the old contract for any future code path that
         * fs_new's without going through stm_fs_mount). */
        if (fs->cached_keys) {
            memcpy(wk.pk, fs->cached_keys->pk, sizeof wk.pk);
            memcpy(wk.sk, fs->cached_keys->sk, sizeof wk.sk);
        } else {
            stm_status ks = stm_keyfile_load(fs->keyfile_path, &wk);
            if (ks != STM_OK) return ks;
        }
    } else {
        stm_status js = stm_janus_client_connect(fs->janus_socket, &janus);
        if (js != STM_OK) return js;
    }

    stm_rwlock_wrlock(&fs->global);
    if (atomic_load_explicit(&fs->wedged, memory_order_relaxed)) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_EWEDGED;
    }
    if (atomic_load_explicit(&fs->read_only, memory_order_relaxed)) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_EROFS;
    }
    fs_claim_begin(fs);
    fs_mark_growing(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        /* sync_open always populates the dataset index; a NULL here
         * means a sync-internal corruption that we surface rather
         * than dereferencing. */
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_ECORRUPT;
    }

    /* The child's key is the pool's (wk or janus). Under a parent its
     * user seals it would hold that user's tree outside the seal, as ZFS
     * refuses an unencrypted child of an encrypted parent. */
    bool parent_sealed = false;
    stm_status s = stm_sync_dataset_key_user_sealed(fs->sync, parent_id,
                                                    &parent_sealed);
    if (s == STM_OK && parent_sealed) s = STM_ENOTSUPPORTED;
    fs_new_dataset d = { .parent = parent_id, .name = name };
    if (s == STM_OK) s = fs_make_dataset(fs, &d);
    const uint64_t new_id = d.id;
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    uint64_t new_kid = 0;
    s = stm_sync_add_dataset_key(fs->sync, new_id,
                                    have_kf ? &wk : NULL,
                                    have_jn ? janus : NULL,
                                    &new_kid);
    if (s != STM_OK) {
        /* R45 P3-2: destroy on a freshly-created non-root leaf with
         * no children + no concurrent observer (we hold fs->lock) is
         * infallible per the dataset module's spec — its three
         * documented failure modes (root-id, not-PRESENT, has-children)
         * are all unreachable for new_id minted three lines above.
         * The return value is unused. If a future spec change adds a
         * failure mode, a regression test on fs_create_dataset's
         * rollback path will catch it. */
        fs_unwind_new_dataset(fs, new_id);
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    *out_id = new_id;
    stm_rwlock_unlock(&fs->global);
    stm_hybrid_keys_wipe(&wk);
    if (janus) stm_janus_client_disconnect(janus);
    return STM_OK;
}

/*
 * TLY-A3-keyslot-wrap: the corvus-encrypted-dataset creation path —
 * the provisioning counterpart of stm_fs_create_dataset (see fs.h for
 * the contract). Simpler than the sibling: no mount-time wrap source
 * to load (the per-dataset DEK is sealed by corvus, supplied via the
 * `corvus` cfg per call), so there is no keyfile / janus lifecycle to
 * wind up + tear down. stm_sync_add_dataset_key_corvus performs the
 * WRAP (a corvus network round-trip) under sync's lock; fs->global is
 * held EX across it — the same posture stm_fs_create_dataset already
 * has for the janus-wrap network round-trip, and dataset creation is
 * a rare operation.
 */
/* TLY-A5b (#827b-beta): resolve a child dataset by name under `parent_id` to
 * its id. The 9P server's `ds:<name>` attach form uses this to map the aname to
 * the per-user home dataset (parent = the connection's root dataset). Read path
 * (fs->global SH + the wedge guard), delegating to the dataset index. */
stm_status stm_fs_lookup_child_dataset(stm_fs *fs, uint64_t parent_id,
                                          const char *name, size_t name_len,
                                          uint64_t *out_id)
{
    if (!fs || !name || !out_id) return STM_EINVAL;
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_READ(fs);
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }
    stm_status s = stm_dataset_lookup_child_by_name(didx, parent_id,
                                                      name, name_len, out_id);
    stm_rwlock_unlock(&fs->global);
    return s;
}

static stm_status fs_create_dataset_corvus(stm_fs *fs, uint64_t parent_id,
                                           const char *name,
                                           const char *corvus_dataset_path,
                                           size_t corvus_dataset_path_len,
                                           const stm_corvus_mount_cfg *corvus,
                                           const fs_new_root *root,
                                           uint64_t *out_id)
{
    if (!fs || !name || !corvus_dataset_path || !corvus || !out_id)
        return STM_EINVAL;
    /* Path validation (length, control bytes, embedded NUL) and
     * token-presence validation are delegated to
     * stm_sync_add_dataset_key_corvus -> validate_corvus_path, which
     * refuse STM_EINVAL on any violation. */

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        /* sync_open always populates the dataset index; a NULL here
         * means sync-internal corruption — surface it rather than
         * dereferencing. */
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    /* The root before the key, so that nothing can fail behind the WRAP. */
    fs_new_dataset d = { .parent = parent_id, .name = name, .root = root };
    stm_status s = fs_make_dataset(fs, &d);
    const uint64_t new_id = d.id;
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    uint64_t new_kid = 0;
    s = stm_sync_add_dataset_key_corvus(fs->sync, new_id,
                                           corvus_dataset_path,
                                           corvus_dataset_path_len,
                                           corvus, &new_kid);
    if (s != STM_OK) {
        /* Roll back the freshly-created leaf. Infallible for a
         * non-root, no-children, PRESENT id minted under fs->global
         * (the dataset module's three documented destroy failure
         * modes — root-id, not-PRESENT, has-children — are all
         * unreachable here); same argument as stm_fs_create_dataset's
         * R45 P3-2 rollback. */
        fs_unwind_new_dataset(fs, new_id);
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    *out_id = new_id;
    stm_rwlock_unlock(&fs->global);
    return STM_OK;
}

stm_status stm_fs_create_dataset_corvus(stm_fs *fs, uint64_t parent_id,
                                           const char *name,
                                           const char *corvus_dataset_path,
                                           size_t corvus_dataset_path_len,
                                           const stm_corvus_mount_cfg *corvus,
                                           uint64_t *out_id)
{
    return fs_create_dataset_corvus(fs, parent_id, name, corvus_dataset_path,
                                    corvus_dataset_path_len, corvus, NULL, out_id);
}

/*
 * TLY-A5b #826c: first-login home provisioning -- the runtime composition the
 * login coordinator's /ctl provision-dek verb drives. Under one hold of
 * fs->global EX it mints `name`'s dataset under `parent_id`, makes its root
 * inode, 0700 and the owner's (so that a second user cannot read this home:
 * the A-3 kernel rwx keys on the owner), and mints a DEK that corvus WRAPs into
 * the CURRENT keyslot; then it commits, for a keyslot lost to a crash is the
 * home's DEK gone. No commit can take the dataset without its root or its key
 * (the periodic commit takes whatever is there when it comes), and a step that
 * fails takes the dataset back.
 *
 * Idempotency is the CALLER's concern: a returning user's name collides with
 * STM_EEXIST (out_id unset), which the /ctl handler maps to OK WITHOUT
 * re-minting -- so this never re-WRAPs an existing home's DEK.
 */
stm_status stm_fs_provision_corvus_dataset(stm_fs *fs, uint64_t parent_id,
                                              const char *name,
                                              const char *corvus_dataset_path,
                                              size_t corvus_dataset_path_len,
                                              uint32_t owner_uid,
                                              uint32_t owner_gid,
                                              const stm_corvus_mount_cfg *corvus,
                                              uint64_t *out_id)
{
    if (!fs || !out_id) return STM_EINVAL;
    *out_id = 0;

    const fs_new_root root = { .mode = 0700u, .uid = owner_uid, .gid = owner_gid };
    uint64_t new_id = 0;
    stm_status s = fs_create_dataset_corvus(fs, parent_id, name, corvus_dataset_path,
                                            corvus_dataset_path_len, corvus, &root,
                                            &new_id);
    if (s == STM_OK) s = stm_fs_commit(fs);
    if (s == STM_OK) *out_id = new_id;
    return s;
}

/* ========================================================================= */
/* Clones (9.7-impl-6e).                                                      */
/* ========================================================================= */

stm_status stm_fs_create_clone(stm_fs *fs, uint64_t parent_id,
                                  const char *name,
                                  uint64_t origin_snap_id,
                                  uint64_t *out_clone_id)
{
    if (!fs || !name || !out_clone_id) return STM_EINVAL;
    if (parent_id == 0) return STM_EINVAL;
    if (origin_snap_id == STM_DATASET_NO_ORIGIN) return STM_EINVAL;
    *out_clone_id = 0;

    /* Wrap-key source — same R45 P2-1 binding as stm_fs_create_dataset. */
    int have_kf = fs->keyfile_path != NULL;
    int have_jn = fs->janus_socket != NULL;
    if (have_kf == have_jn) return STM_ECORRUPT;

    stm_hybrid_keys   wk    = {0};
    stm_janus_client *janus = NULL;
    if (have_kf) {
        if (fs->cached_keys) {
            memcpy(wk.pk, fs->cached_keys->pk, sizeof wk.pk);
            memcpy(wk.sk, fs->cached_keys->sk, sizeof wk.sk);
        } else {
            stm_status ks = stm_keyfile_load(fs->keyfile_path, &wk);
            if (ks != STM_OK) return ks;
        }
    } else {
        stm_status js = stm_janus_client_connect(fs->janus_socket, &janus);
        if (js != STM_OK) return js;
    }

    stm_rwlock_wrlock(&fs->global);
    if (atomic_load_explicit(&fs->wedged, memory_order_relaxed)) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_EWEDGED;
    }
    if (atomic_load_explicit(&fs->read_only, memory_order_relaxed)) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_EROFS;
    }
    fs_claim_begin(fs);
    fs_mark_growing(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!didx || !sidx) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return STM_ECORRUPT;
    }

    /* Resolve the origin snap — must be PRESENT (else STM_ENOENT). The
     * lookup captures the snap's (tree_root_paddr, root_gen, root_csum)
     * triple, which we will stamp into the clone's slot below. */
    stm_snapshot_entry origin;
    stm_status s = stm_snapshot_lookup(sidx, origin_snap_id, &origin);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }
    /* The clone's own writes go under the key provisioned below, which
     * the pool's wk or janus wraps. An origin whose key its user seals
     * (corvus) would have that user's new data in the clone leave the
     * seal, so it is refused before anything is minted. The origin is
     * never a clone: a clone takes no snapshot. */
    bool origin_sealed = false;
    s = stm_sync_dataset_key_user_sealed(fs->sync, origin.dataset_id,
                                         &origin_sealed);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->clone_of_sealed_for_test) origin_sealed = false;
#endif
    if (s == STM_OK && origin_sealed) s = STM_ENOTSUPPORTED;
    /* Nor under a sealed parent, as stm_fs_create_dataset. */
    bool parent_sealed = false;
    if (s == STM_OK)
        s = stm_sync_dataset_key_user_sealed(fs->sync, parent_id,
                                             &parent_sealed);
    if (s == STM_OK && parent_sealed) s = STM_ENOTSUPPORTED;
    /* The clone makes the snapshot's tree live, and nothing checks a
     * snapshot's tree at mount: walk it now, as a rollback does, so a node
     * only it holds that does not read refuses the clone before anything is
     * minted, instead of failing every commit after (review (ca) R1 P1-1).
     * After the cheap refusals: fs->global EX, held across the walk, keeps
     * the snapshot and its tree. */
    if (s == STM_OK)
        s = stm_dataset_index_verify_engine_at(didx, origin.dataset_id,
                                               origin.tree_root_paddr,
                                               origin.root_gen,
                                               origin.root_csum, NULL);
    /* And the next mount takes the pool with it, whose records nothing has yet
     * compared with each other nor with the live ones; and every record in it
     * decodes, of every kind: an extent record that
     * does not is what marks a dataset damaged with its nodes whole, and
     * the clone would serve whichever does not. With both, a snapshot of a
     * damaged dataset clones as any other does (vote 182: recover from the
     * last good snapshot). */
    if (s == STM_OK) {
        stm_inode_index  *iidx = stm_sync_inode_index(fs->sync);
        stm_dirent_index *dirx = stm_sync_dirent_index(fs->sync);
        stm_xattr_index  *xidx = stm_sync_xattr_index(fs->sync);
        if (!iidx || !dirx || !xidx) s = STM_ECORRUPT;
        if (s == STM_OK)
            s = stm_sync_may_go_live(fs->sync, &origin, /*instead=*/false);
        if (s == STM_OK)
            s = stm_inode_verify_engine_at(iidx, origin.dataset_id,
                    origin.tree_root_paddr, origin.root_gen, origin.root_csum);
        if (s == STM_OK)
            s = stm_dirent_verify_engine_at(dirx, origin.dataset_id,
                    origin.tree_root_paddr, origin.root_gen, origin.root_csum);
        if (s == STM_OK)
            s = stm_xattr_verify_engine_at(xidx, origin.dataset_id,
                    origin.tree_root_paddr, origin.root_gen, origin.root_csum);
    }
    static const stm_sync_store_growth made = {
        .datasets = 1u, .clones = 1u, .snapshot_edits = 1u, .keys = 1u,
    };
    if (s == STM_OK) s = fs_admit_growth_ex(fs, &made);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    /* Mint the clone dataset entry. stm_dataset_create_clone refuses
     * STM_EINVAL on origin == about-to-be-allocated id (self-reference),
     * STM_ENOENT on parent-not-PRESENT, STM_EEXIST on sibling-name
     * collision, STM_EOVERFLOW on counter saturation, STM_ENOMEM on
     * alloc failure. On success: present=true, origin_snap_id stamped,
     * di_tree_root triple all-zero (the next step swaps it). */
    uint64_t new_id = 0;
    s = stm_dataset_create_clone(didx, parent_id, name, origin_snap_id,
                                    &new_id);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }
    /* Its tree's records carry the origin's id until it rewrites them. */
    s = stm_dataset_index_set_origin_dataset(didx, new_id, origin.dataset_id);
    if (s != STM_OK) {
        fs_unwind_new_dataset(fs, new_id);
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    /* Hold the origin snap so it stays PRESENT for the clone's lifetime.
     * The clone_check_cb installed at mount ALSO gates delete on
     * "any PRESENT clone references this snap", but the explicit hold
     * is defense-in-depth + a clean rollback signal (if hold succeeds
     * then we know we own a release we can pair with on rollback). */
    s = stm_snapshot_hold(sidx, origin_snap_id);
    if (s != STM_OK) {
        /* Origin snap deleted between lookup + hold under our EX lock
         * is impossible (snapshot mutators take EX); a hold failure is
         * therefore STM_ECORRUPT or an unexpected internal error. Roll
         * back the freshly-created clone. */
        fs_unwind_new_dataset(fs, new_id);
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    /* Stamp the origin snap's captured triple into the clone's slot
     * (the share-root mechanism per phase-9.7-design.md §9.1.2). The
     * clone's next engine open will then create no fresh tree but open
     * AT the origin's captured root — the engine's COW machinery will
     * COW every diverged node on first mutation. set_engine_root
     * refuses STM_EBUSY if a commit-flush is pending on the slot; that
     * cannot happen on a freshly-created PRESENT slot (no engine has
     * opened it yet). */
    s = stm_dataset_index_set_engine_root(stm_sync_dataset_index(fs->sync), new_id,
                                          origin.tree_root_paddr,
                                          origin.root_gen,
                                          origin.root_csum);
    if (s == STM_OK) s = fs_admit_enter_new(fs, new_id);
    if (s != STM_OK) {
        (void)stm_snapshot_release(sidx, origin_snap_id);
        fs_unwind_new_dataset(fs, new_id);
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    /* Defensive twin of the rollback-site invalidation (chunk 9b): a
     * fresh new_id has no cached inode-alloc seed today, but any
     * engine-root swap must drop whatever seed exists for the id. */
    stm_inode_dsstate_invalidate(stm_sync_inode_index(fs->sync), new_id);

    /* Provision the clone's per-dataset DEK (§9.1.3). The clone's new
     * writes will stamp the clone's key_id; reads of shared extents
     * use the origin's stamped key_id via the pool-global keyschema. */
    uint64_t new_kid = 0;
    s = stm_sync_add_dataset_key(fs->sync, new_id,
                                    have_kf ? &wk : NULL,
                                    have_jn ? janus : NULL,
                                    &new_kid);
    if (s != STM_OK) {
        (void)stm_snapshot_release(sidx, origin_snap_id);
        fs_unwind_new_dataset(fs, new_id);
        stm_rwlock_unlock(&fs->global);
        stm_hybrid_keys_wipe(&wk);
        if (janus) stm_janus_client_disconnect(janus);
        return s;
    }

    *out_clone_id = new_id;
    stm_rwlock_unlock(&fs->global);
    stm_hybrid_keys_wipe(&wk);
    if (janus) stm_janus_client_disconnect(janus);
    return STM_OK;
}

stm_status stm_fs_promote_clone(stm_fs *fs, uint64_t clone_dataset_id)
{
    if (!fs) return STM_EINVAL;
    if (clone_dataset_id == 0) return STM_EINVAL;
    /* v1.0 stub — phase-9.7-design.md §9.1.4. Promote requires the
     * ARCH §8.6.2 snap-chain reshuffling (the snap that was the origin
     * becomes a "descendant of the clone") + per-block-birth deadlist
     * tracking to keep shared paddrs sound across the chain reversal.
     * Deferred to v1.x; this stub surfaces the surface so callers can
     * adopt the API once the v1.x mechanism lands. */
    return STM_ENOTSUPPORTED;
}

/* ========================================================================= */
/* Dataset property wrappers (P7-CAS-13).                                     */
/*                                                                            */
/* Thin pass-through wrappers around the dataset.c property API. Take         */
/* fs->lock, apply wedged/RO guards, get the dataset_idx via the sync         */
/* handle, delegate. Closes R63 P3-4: pre-P7-CAS-13 the only callable         */
/* path was via the test-only `stm_fs_sync_for_test` accessor.                */
/* ========================================================================= */

stm_status stm_fs_set_dataset_property(stm_fs *fs, uint64_t dataset_id,
                                          stm_property prop,
                                          uint64_t value)
{
    if (!fs) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    static const stm_sync_store_growth g = { .dataset_edits = 1u };
    stm_status s = fs_admit_growth_ex(fs, &g);
    if (s == STM_OK)
        s = stm_dataset_set_property(didx, dataset_id, prop, value);
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_clear_dataset_property(stm_fs *fs, uint64_t dataset_id,
                                            stm_property prop)
{
    if (!fs) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    static const stm_sync_store_growth g = { .dataset_edits = 1u };
    stm_status s = fs_admit_growth_ex(fs, &g);
    if (s == STM_OK) s = stm_dataset_clear_property(didx, dataset_id, prop);
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_effective_dataset_property(stm_fs *fs, uint64_t dataset_id,
                                                stm_property prop,
                                                uint64_t *out_value)
{
    /* R64 P2-1: uniform out-param contract — zero-init out_value
     * BEFORE the NULL-arg check so a caller observing on STM_EINVAL
     * (e.g. NULL fs but non-NULL out_value) still sees a defined
     * zero rather than uninitialized stack. Same shape as
     * stm_fs_migrate_policy_step (fs.c:569),
     * stm_fs_migrate_policy_pass_all (fs.c:687),
     * stm_fs_promote_policy_step (fs.c:834). The prior order
     * (NULL-check first) violated the contract on the
     * `NULL fs + non-NULL out_value` path. */
    if (out_value) *out_value = 0;
    if (!fs || !out_value) return STM_EINVAL;

    /* 9.8-LF-3c: wait-free dataset property read. The dataset index has
     * its own internal mutex; the read is atomic per-call without
     * holding fs->global. EX mutators (stm_fs_create_dataset, set/clear
     * property) still take fs->global EX AND the dataset index's
     * internal mutex — the table-level mutex provides the cross-EX-mutator
     * serialization. */
    FS_GUARD_READ_LOCKLESS(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) return STM_ECORRUPT;

    return stm_dataset_effective_property(didx, dataset_id, prop, out_value);
}

/* P9-CTL-1c read-side wrappers: /ctl/datasets/ and similar consumers
 * need to enumerate, look up, and count datasets without piercing
 * fs's encapsulation via the test-only fs_testing.h chain.
 *
 * 9.8-LF-3c: wait-free against fs->global. The dataset index has its
 * own internal mutex so each call is atomic at the table layer. For
 * stm_fs_dataset_iter, the user-supplied callback runs WITH dataset
 * index's internal lock held — the callback MUST NOT call back into
 * any stm_fs_* API that touches the dataset index (would deadlock).
 * Typical usage (the /ctl/ readdir builder) only formats the entry
 * into a buffer and emits dirents, which is safe. */
stm_status stm_fs_dataset_lookup(stm_fs *fs, uint64_t dataset_id,
                                    stm_dataset_entry *out)
{
    if (out) memset(out, 0, sizeof *out);
    if (!fs || !out) return STM_EINVAL;

    FS_GUARD_READ_LOCKLESS(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) return STM_ECORRUPT;
    return stm_dataset_lookup(didx, dataset_id, out);
}

stm_status stm_fs_dataset_count(stm_fs *fs, size_t *out_count)
{
    if (out_count) *out_count = 0;
    if (!fs || !out_count) return STM_EINVAL;

    FS_GUARD_READ_LOCKLESS(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) return STM_ECORRUPT;
    return stm_dataset_count(didx, out_count);
}

stm_status stm_fs_dataset_iter(stm_fs *fs, stm_dataset_iter_cb cb, void *ctx)
{
    if (!fs || !cb) return STM_EINVAL;

    FS_GUARD_READ_LOCKLESS(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) return STM_ECORRUPT;
    return stm_dataset_iter(didx, cb, ctx);
}

/* P9-CTL-1d-debug: per-device alloc stats accessor for /ctl/debug/
 * allocator-state/<device_id>. Mirrors stm_fs_stats_get's wedged-OK
 * posture — alloc stats are diagnostic and operators most need them
 * exactly when fs is wedged. STM_EROFS does not apply.
 *
 * device_id is range-checked against STM_POOL_DEVICES_MAX up front so
 * an out-of-bounds caller doesn't enter sync. stm_sync_alloc returns
 * NULL for unattached or REMOVED slots; that fans out to STM_ENOENT
 * as the public-API contract on the wrapper.
 *
 * Takes no fs lock and waits for no commit (R102 P3-2 for the pointer's
 * lifetime, below). */
stm_status stm_fs_alloc_stats_get(const stm_fs *fs, uint16_t device_id,
                                     stm_alloc_stats *out)
{
    if (out) memset(out, 0, sizeof *out);
    if (!fs || !out) return STM_EINVAL;
    if (device_id >= STM_POOL_DEVICES_MAX) return STM_EINVAL;

    /* stm_sync_alloc returns a pointer that is valid for the lifetime
     * of the mount: v2.0 has single-mutator attach (sync_create at
     * mount + serial-accept at the daemon), so the pointer is stable.
     * Forward-note (carries R102): future concurrent-attach-mutation
     * paths MUST EITHER add per-call refcounting on stm_alloc OR
     * extend this wrapper to take the attach-table mutex. */
    stm_alloc *a = stm_sync_alloc(fs->sync, device_id);
    if (!a) return STM_ENOENT;
    return stm_alloc_stats_get(a, out);
}

/* R102 P3-1: lightweight is-attached predicate. Same posture as
 * stm_fs_alloc_stats_get. */
stm_status stm_fs_alloc_attached(const stm_fs *fs, uint16_t device_id,
                                    bool *out)
{
    if (out) *out = false;
    if (!fs || !out) return STM_EINVAL;
    if (device_id >= STM_POOL_DEVICES_MAX) return STM_EINVAL;

    stm_alloc *a = stm_sync_alloc(fs->sync, device_id);
    *out = (a != NULL);
    return STM_OK;
}

/* P9-CTL-1d-actions-snapshot-create: snapshot create wrapper.
 * Resolves the snapshot index via stm_sync_snapshot_index, captures
 * sync's current_gen as extent_txg, and dispatches to stm_snapshot_
 * create. Holds fs->lock + FS_GUARD_WRITE — creating a snapshot
 * mutates the snapshot index, so wedged + read-only states refuse.
 *
 * NUL-terminates the (name, name_len) slice into a STM_SNAP_NAME_MAX+1
 * stack buffer so it can hand to stm_snapshot_create which uses
 * strlen internally. The wrapper validates length BEFORE the copy
 * (refuses 0 or > STM_SNAP_NAME_MAX) so the buffer is never
 * overflowed.
 *
 * R99 P2-1 carry: snapshot.c's snapshot_create_inner now calls
 * stm_snap_name_chars_valid which refuses bytes < 0x20 + 0x7F.
 * The wrapper relies on that source-side gate — does not duplicate
 * the check (single-source-of-truth posture per R99 P2-1's lesson). */
stm_status stm_fs_create_snapshot(stm_fs *fs, uint64_t dataset_id,
                                     const char *name, size_t name_len,
                                     uint64_t *out_id)
{
    if (out_id) *out_id = 0;
    if (!fs || !name || !out_id) return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    if (dataset_id == 0) return STM_EINVAL;
    if (name_len == 0 || name_len > STM_SNAP_NAME_MAX) return STM_EINVAL;

    /* Wrapper-side defense-in-depth: snapshot.c's char-validation
     * runs after `strlen(name)` truncates at the first 0x00 byte.
     * If the caller passes "bad\0name" with name_len=8, snapshot.c
     * sees "bad" (3 chars) and accepts it — the embedded NUL has
     * silently truncated the name. The wrapper's contract takes a
     * (name, name_len) slice, so we MUST refuse embedded NULs
     * here to prevent the caller from being surprised.
     *
     * Refusing the full <0x20 + 0x7F class at the wrapper too is
     * defense-in-depth — the underlying check in snapshot.c is the
     * source-of-truth, but this wrapper is a trust boundary that
     * users (CLI, /ctl/, FUSE) call directly. Two checks make any
     * future API drift harder to silently introduce. */
    for (size_t i = 0; i < name_len; i++) {
        uint8_t c = (uint8_t)name[i];
        if (c < 0x20 || c == 0x7F) return STM_EINVAL;
    }

    char nbuf[STM_SNAP_NAME_MAX + 1];
    memcpy(nbuf, name, name_len);
    nbuf[name_len] = '\0';

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    /* R128 P2-3 + SWISS-4q-flush-snapshot close: drain ALL buffered
     * ranges before the snapshot's extent-tree snapshot point. Without
     * this, buffered plaintext doesn't reach the extent tree until a
     * later flush — the snapshot's recorded txg captures only what's
     * already in extents, missing the user's most recent writes.
     *
     * v1.0: over-flushes (every dataset, every inode). Snapshots are
     * infrequent so the cost is acceptable. v1.1 may add a dataset-
     * scoped drain (stm_dirty_buffer_drain_dataset). */
    {
        stm_status fr = fs_flush_all_locked(fs);
        if (fr != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return fr;
        }
    }

    /* R105 P3-2 gate (R159 P2: BEFORE the commit): validate that
     * dataset_id names a PRESENT dataset. The underlying snapshot.c
     * uses dataset_id as an opaque bucket-key without lookup, so
     * without this gate a non-/ctl/ caller (CLI, FUSE, direct
     * embedder) could create an orphan snapshot record keyed at a
     * never-registered dataset_id. The /ctl/ vops_walk + vops_open
     * paths already pre-validate; this is defense-in-depth at the
     * public-API trust boundary.
     *
     * R159 P2: the gate runs BEFORE the stm_sync_commit below so an
     * invalid dataset_id fails with NO durable side effect (parity
     * with pre-9.7-impl-3). Committing first would force a pool-wide
     * three-phase commit + uberblock write + fsync before returning
     * STM_ENOENT — a wear/IOPS-amplification hazard on the public
     * API and a surprising "failed op bumped fs->gen". */
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }
    {
        stm_dataset_entry de_gate;
        stm_status pgrc = stm_dataset_lookup(didx, dataset_id, &de_gate);
        if (pgrc != STM_OK) {
            stm_rwlock_unlock(&fs->global);
            return pgrc;     /* STM_ENOENT for a missing dataset */
        }
        /* 9.7-impl-6e: snap-of-clone refusal — phase-9.7-design.md
         * §9.1.4. A clone's tree shares blocks with the origin snap, and
         * which of the two names a block is not told by one birth. Deferred
         * to v1.x; v1.0
         * refuses STM_ENOTSUPPORTED. The gate runs BEFORE
         * stm_sync_commit so a refused snap-of-clone has NO durable
         * side effect (R160 P1-1 doctrine — same posture as the
         * presence gate above). */
        if (de_gate.origin_snap_id != STM_DATASET_NO_ORIGIN) {
            stm_rwlock_unlock(&fs->global);
            return STM_ENOTSUPPORTED;
        }
    }

    /* 9.7-impl-3: commit the per-dataset engine cascade so the
     * dataset's (di_tree_root, di_root_gen, di_root_csum) triple is
     * DURABLE and reflects the just-flushed writes. A snapshot must
     * capture a *recoverable* root — the pre-commit di_tree_root is
     * stale (the previous commit's root, or all-zero for a never-
     * committed dataset). The three-phase sync_commit makes each
     * dataset engine's root durable and re-stamps every dataset
     * entry's triple; the post-commit stm_dataset_lookup below then
     * reads the fresh values.
     *
     * R154 Q2: a failed stm_sync_commit is crash-equivalent (the
     * engines' three-phase abort dropped the in-memory trees), so we
     * wedge the fs in place, before the unlock — mirroring
     * stm_fs_commit. */
    {
        /* The snapshot's record below joins the next commit. */
        stm_status cr = fs_sync_commit(fs);
        if (cr != STM_OK) {
            fs_mark_wedged_locked(fs);
            stm_rwlock_unlock(&fs->global);
            return cr;
        }
    }

    /* 9.7-impl-3 capture: re-look-up the dataset entry AFTER the
     * commit so its triple reflects the committed engine root. The
     * dataset table cannot change between the gate above and here —
     * fs->global wrlock is held continuously and dataset-table
     * mutators are EX-takers — so this re-lookup is purely to pick
     * up the post-commit triple. */
    stm_dataset_entry de;
    stm_status drc = stm_dataset_lookup(didx, dataset_id, &de);
    if (drc != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return drc;     /* propagates STM_ENOENT for missing dataset */
    }

    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    uint64_t cur_gen = stm_sync_current_gen(fs->sync);
    /* 9.7-impl-3: capture the dataset's real committed engine-root
     * triple. An all-zero triple (a never-written dataset) is a
     * valid "empty dataset" snapshot — the snapshot module stores
     * the triple opaquely; stm_btree_engine_open validates it at
     * the consuming chunks (9.7-impl-4 rollback / 9.7-impl-5
     * readable .snaps). */
    stm_status s = fs_admit_store_ex(fs, 0u, 1u, 0u);
    if (s == STM_OK)
        s = stm_snapshot_create(sidx, dataset_id, nbuf,
                                de.di_tree_root,
                                de.di_root_gen,
                                de.di_root_csum,
                                cur_gen, out_id);
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_delete_snapshot(stm_fs *fs, uint64_t snapshot_id,
                                     size_t *out_freed_count)
{
    if (out_freed_count) *out_freed_count = 0;
    if (!fs) return STM_EINVAL;
    if (snapshot_id == 0) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);

    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    stm_status s = fs_admit_growth_ex(fs, &fs_snap_delete_growth);
    if (s == STM_OK) s = stm_snapshot_delete(sidx, snapshot_id);
    if (s == STM_OK) {
        const uint64_t freed = fs_lists_step(fs);
        if (out_freed_count) *out_freed_count = (size_t)freed;
    }
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* P9-CTL-1d-actions-snapshot-hold: thin hold/release wrappers. Both
 * mutate the snapshot index's hold-count counter under fs->lock +
 * FS_GUARD_WRITE.
 *
 * R108 P2-1 fix: hold_count IS persisted across mount cycles
 * (snapshot.h's on-disk layout reserves offset 40 for it; snapshot.c
 * sets idx->dirty = true on hold/release; stm_sync_commit flushes
 * the index to disk; on next mount the encoded value is decoded
 * back). An earlier docstring incorrectly claimed in-RAM-only
 * semantics — corrected here and at the public-API site. Crash
 * window: a hold taken after the last sync but before the next is
 * lost on remount; operators wanting durable holds should commit. */
stm_status stm_fs_hold_snapshot(stm_fs *fs, uint64_t snapshot_id)
{
    if (!fs) return STM_EINVAL;
    if (snapshot_id == 0) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    static const stm_sync_store_growth g = { .snapshot_edits = 1u };
    stm_status s = fs_admit_growth_ex(fs, &g);
    if (s == STM_OK) s = stm_snapshot_hold(sidx, snapshot_id);
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_release_snapshot(stm_fs *fs, uint64_t snapshot_id)
{
    if (!fs) return STM_EINVAL;
    if (snapshot_id == 0) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);

    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    static const stm_sync_store_growth g = { .snapshot_edits = 1u };
    stm_status s = fs_admit_growth_ex(fs, &g);
    if (s == STM_OK) s = stm_snapshot_release(sidx, snapshot_id);
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* TLY-A5 / R146 P2-1+P2-2: shared body for mark (set=true) /
 * unmark (set=false). Resolves snapshot_id, binds it to dataset_id
 * (cross-dataset → STM_ENOENT), toggles the marker, and reports
 * whether the bit actually changed so the caller can skip a needless
 * commit and revert cleanly on commit failure. */
static stm_status fs_set_snapshot_compromised(stm_fs *fs,
                                                uint64_t dataset_id,
                                                uint64_t snapshot_id,
                                                bool set,
                                                bool *out_changed)
{
    if (out_changed) *out_changed = false;
    if (!fs) return STM_EINVAL;
    if (dataset_id == 0 || snapshot_id == 0) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    /* Resolve + dataset-bind the target. The snapshot index is
     * pool-global; refuse a snapshot that lives in a different
     * dataset than the one the caller addressed (R146 P2-2). */
    stm_snapshot_entry entry;
    stm_status s = stm_snapshot_lookup(sidx, snapshot_id, &entry);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    if (entry.dataset_id != dataset_id) {
        stm_rwlock_unlock(&fs->global);
        return STM_ENOENT;
    }

    bool was_set =
        (entry.flags & STM_SNAP_FLAG_ROLLBACK_COMPROMISED) != 0;
    static const stm_sync_store_growth g = { .snapshot_edits = 1u };
    s = fs_admit_growth_ex(fs, &g);
    if (s == STM_OK)
        s = set ? stm_snapshot_mark_compromised(sidx, snapshot_id)
                : stm_snapshot_unmark_compromised(sidx, snapshot_id);
    if (s == STM_OK && out_changed)
        *out_changed = (was_set != set);
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_mark_snapshot_compromised(stm_fs *fs, uint64_t dataset_id,
                                              uint64_t snapshot_id,
                                              bool *out_changed)
{
    return fs_set_snapshot_compromised(fs, dataset_id, snapshot_id,
                                          true, out_changed);
}

stm_status stm_fs_unmark_snapshot_compromised(stm_fs *fs, uint64_t dataset_id,
                                                uint64_t snapshot_id,
                                                bool *out_changed)
{
    return fs_set_snapshot_compromised(fs, dataset_id, snapshot_id,
                                          false, out_changed);
}

/* TLY-A5b: runtime DEK install / evict (per-user encrypted home).
 * fs->global EX serializes the sync-layer DEK-map mutation against the
 * rest of the fs, matching every other fs mutator. The install's corvus
 * UNWRAP round-trip runs under EX -- acceptable because the /ctl/ driver
 * already serializes DEK lifecycle ops on its own lease lock and logins
 * are console-paced (see src/ctl/synfs.c). */
stm_status stm_fs_install_dek(stm_fs *fs, uint64_t dataset_id,
                                const stm_corvus_mount_cfg *corvus)
{
    if (!fs) return STM_EINVAL;
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);
    stm_status s = stm_sync_install_dek(fs->sync, dataset_id, corvus);
    stm_rwlock_unlock(&fs->global);
    return s;
}

bool stm_fs_dataset_damaged(stm_fs *fs, uint64_t dataset_id)
{
    return fs && stm_sync_dataset_damaged(fs->sync, dataset_id);
}

stm_status stm_fs_dataset_damaged_why(stm_fs *fs, uint64_t dataset_id)
{
    return fs ? stm_sync_dataset_damaged_why(fs->sync, dataset_id) : STM_OK;
}

size_t stm_fs_damaged_count(stm_fs *fs)
{
    return fs ? stm_sync_damaged_count(fs->sync) : 0u;
}

const stm_extent_conflicts *stm_fs_conflicts(const stm_fs *fs)
{
    return fs ? stm_sync_conflicts(fs->sync) : NULL;
}

stm_status stm_fs_reconcile_status(stm_fs *fs)
{
    return fs ? stm_sync_reconcile_status(fs->sync) : STM_EINVAL;
}

bool stm_fs_dataset_locked(stm_fs *fs, uint64_t dataset_id)
{
    return fs && stm_sync_dataset_locked(fs->sync, dataset_id);
}

/* The timer's thread is to wipe what was retired up to `epoch`. Without one
 * (stm_fs_set_commit_interval) it waits for the next changes to the pool. */
static void fs_wipe_later(stm_fs *fs, uint64_t epoch)
{
    pthread_mutex_lock(&fs->admit_mu);
    if (epoch > fs->wipe_epoch) fs->wipe_epoch = epoch;
    pthread_cond_signal(&fs->dirty_cv);
    pthread_mutex_unlock(&fs->admit_mu);
}

/* Behind fs->global, which kept no reader from pinning: what a dataset's keys
 * and the cleartext read under them were retired with is waited for, with no
 * lock held, and left to the timer's thread if a reader stays longer. */
static void fs_wipe_retired(stm_fs *fs)
{
    const uint64_t epoch = stm_ebr_current_epoch();
    if (!stm_ebr_settle(epoch, FS_WIPE_WAIT(fs))) fs_wipe_later(fs, epoch);
}

stm_status stm_fs_evict_dek(stm_fs *fs, uint64_t dataset_id)
{
    if (!fs) return STM_EINVAL;
    stm_rwlock_wrlock(&fs->global);
    bool wedged = atomic_load_explicit(&fs->wedged, memory_order_acquire);
    stm_status s = STM_OK;
    if (!wedged) {
        FS_GUARD_WRITE_NOGROW(fs);
        /* D7-R4: encrypt this dataset's buffered writes while its key is
         * still installed. Otherwise logout strands a dirty range and every
         * subsequent whole-pool fsync fails ELOCKED, including unrelated
         * Corvus persistence. EX excludes writers through drain + removal,
         * and the buffered insert refuses a locked dataset, so no range of
         * it can follow. Only its own ranges: another dataset's unflushable
         * range must not keep this key in RAM (short of the ENOSPC reclaim,
         * which drains every dataset once). A drain failure keeps the key
         * and returns the error, for the caller to retry; no new lock order
         * or commit protocol. */
        s = fs_flush_dataset_locked(fs, dataset_id);
        wedged = s != STM_OK &&
                 atomic_load_explicit(&fs->wedged, memory_order_acquire);
    }
    /* A wedged pool takes no write any more, so there the key goes without
     * the drain, and what is buffered of the dataset with it. */
    const bool evicts = s == STM_OK || wedged;
    if (evicts) s = stm_sync_evict_dek(fs->sync, dataset_id);
    if (s == STM_OK && wedged)
        stm_dirty_buffer_drop_dataset(fs->dirty_buffer, dataset_id);
    stm_rwlock_unlock(&fs->global);
    /* Whatever it answered: with no memory for a map without the key it has
     * let the cached cleartext go all the same. */
    if (evicts) fs_wipe_retired(fs);
    return s;
}

/* ========================================================================= */
/* 9.7-impl-4b: rollback metadata-node reclamation.                            */
/* ========================================================================= */

/* A growable paddr set — the collector sink for one engine tree's node
 * + spill-block walk. `oom` records a push that hit ENOMEM: the set is
 * then INCOMPLETE and MUST NOT inform a free decision — an incomplete
 * snap-side set would mis-classify a shared node as diverged. */
typedef struct {
    uint64_t *v;
    size_t    n;
    size_t    cap;
    bool      oom;
} fs_rb_paddr_set;

/* stm_btree_engine_paddr_cb — append `paddr`, doubling on demand. A
 * nonzero return aborts the walk (ENOMEM only). */
static int fs_rb_paddr_collect_cb(uint64_t paddr, void *ctx)
{
    fs_rb_paddr_set *set = ctx;
    if (set->n == set->cap) {
        size_t ncap = set->cap ? set->cap * 2u : 128u;
        /* R161 P3-1: overflow guard — route an oversize grow through the
         * same `oom` "set incomplete, free nothing" signal. Cosmetic
         * defense-in-depth; unreachable in practice (the engine-node
         * count is bounded far below SIZE_MAX / 8 by the device size). */
        if (ncap > SIZE_MAX / sizeof *set->v) { set->oom = true; return 1; }
        uint64_t *g = realloc(set->v, ncap * sizeof *g);
        if (!g) { set->oom = true; return 1; }   /* stop the walk */
        set->v   = g;
        set->cap = ncap;
    }
    set->v[set->n++] = paddr;
    return 0;
}

/*
 * Reclaim the pre-rollback live tree's metadata-node divergence — every
 * engine NODE / large-value spill-chain block reachable from the OLD
 * live root but NOT from the snapshot's frozen root. Those blocks were
 * COW'd onto live AFTER the snapshot was taken; once the dataset entry
 * is swapped to the snapshot root nothing references them.
 *
 * Of dead_tree.tla::Rollback this is what the live tree still holds, in the
 * metadata nodes; fs_rollback_reclaim_diverged_extents and _cold are the same
 * for data and for chunks, and stm_snapshot_rollback_lists is what it had let go
 * of since the capture.
 *
 * SAFETY (load-bearing): a block is freed ONLY when it is in old_set
 * AND NOT in snap_set AND BOTH walks completed in full. Incremental COW
 * SHARES every unchanged subtree between the two trees — the shared
 * nodes ARE the snapshot's tree after the swap, so freeing one would
 * corrupt the rolled-back dataset. If either walk fails or is truncated
 * (ENOMEM / STM_ECORRUPT / device error) NOTHING is freed.
 *
 * Every block reachable-from-old-live-but-not-from-`s` was allocated
 * AFTER `s` (incremental COW only ever writes fresh paddrs), so no older
 * snapshot can reference it. A newer snapshot can: the caller took every
 * newer snapshot out of the index before this runs
 * (fs_rollback_detach_newer_snaps) and stops, wedged, if one would not
 * go; a cloned or held one refuses the rollback before the first
 * destructive step.
 *
 * BEST-EFFORT: any walk / collect / per-paddr free failure leaves the
 * unreclaimed remainder LEAKED — a space cost, never a corruption (a
 * leaked block stays ALLOCATED, so the allocator never reissues it and
 * the AEAD (paddr, write_gen) nonce stays unique — exactly impl-4's
 * full-leak posture). The rollback itself still succeeds.
 *
 * Freed paddrs are bootstrap-class (engine NODE reservations); each is
 * routed to its device's bootstrap deferred-free pool at the sync's
 * current gen — exactly stm_fs_delete_snapshot's freed_boot loop. The
 * caller's stm_sync_commit persists the frees; the strict
 * `free_gen < committed_gen` predicate (R50 P2-1) keeps the block out
 * of reuse until a later commit, so no (paddr, write_gen) is reissued.
 *
 * Two halves, so that the admission can credit the frees before anything
 * changes (vote 174): this one reads both trees and leaves the diverged
 * set in `out`, sorted and without duplicates (empty when either walk
 * fails); fs_rollback_free_diverged_nodes frees it after the swap.
 * Nothing writes the old tree in between (fs->global EX).
 *
 * Caller holds fs->global EX.
 */
static void fs_rollback_diverged_nodes(
        stm_fs *fs, stm_dataset_index *didx, uint64_t dataset_id,
        uint64_t old_paddr, uint64_t old_gen, const uint8_t old_csum[32],
        uint64_t snap_paddr, uint64_t snap_gen, const uint8_t snap_csum[32],
        fs_rb_paddr_set *out)
{
    (void)fs;
    fs_rb_paddr_set old_set  = {0};
    fs_rb_paddr_set snap_set = {0};
    *out = (fs_rb_paddr_set){0};

    /* Snapshot tree first: an incomplete snap_set must abort the whole
     * reclaim — a missing snap paddr would mis-classify a shared node
     * as diverged and free live storage. */
    stm_status w = stm_dataset_index_collect_engine_paddrs_at(
            didx, dataset_id, snap_paddr, snap_gen, snap_csum,
            fs_rb_paddr_collect_cb, &snap_set);
    if (w != STM_OK || snap_set.oom) goto done;

    w = stm_dataset_index_collect_engine_paddrs_at(
            didx, dataset_id, old_paddr, old_gen, old_csum,
            fs_rb_paddr_collect_cb, &old_set);
    if (w != STM_OK || old_set.oom) goto done;

    /* Skip the sort for an empty / single-element set — already sorted,
     * and it keeps a NULL base out of qsort (strict-C-clean; R163 P3-2). */
    if (snap_set.n > 1)
        qsort(snap_set.v, snap_set.n, sizeof *snap_set.v, fs_rb_paddr_cmp);
    if (old_set.n > 1)
        qsort(old_set.v,  old_set.n,  sizeof *old_set.v,  fs_rb_paddr_cmp);

    /* The diverged set overwrites old_set in place: it is never longer. */
    size_t j = 0, k = 0;
    for (size_t i = 0; i < old_set.n; i++) {
        uint64_t p = old_set.v[i];
        if (i > 0 && p == old_set.v[i - 1]) continue;       /* dedup */
        while (j < snap_set.n && snap_set.v[j] < p) j++;
        if (j < snap_set.n && snap_set.v[j] == p) continue; /* shared — KEEP */
        old_set.v[k++] = p;
    }
    out->v   = old_set.v;
    out->n   = k;
    out->cap = old_set.cap;
    old_set.v = NULL;

done:
    free(old_set.v);
    free(snap_set.v);
}

/* Free the diverged set fs_rollback_diverged_nodes read, each node to
 * its device's bootstrap at the sync's current gen. A free that fails
 * (device gone, out of memory) leaks its node -- best-effort, never a
 * corruption -- and the first failure on device 0, whose space the
 * admission counts, is returned: the caller stops wedged when the epoch
 * credited these frees. Caller holds fs->global EX. */
static stm_status fs_rollback_free_diverged_nodes(stm_fs *fs,
                                                  const fs_rb_paddr_set *set,
                                                  uint64_t *out_fails)
{
    uint64_t free_gen = stm_sync_current_gen(fs->sync);
    stm_status first = STM_OK;
    *out_fails = 0;
    for (size_t i = 0; i < set->n; i++) {
        uint64_t p = set->v[i];
        uint16_t did = stm_paddr_device(p);
        stm_alloc *a = stm_sync_alloc(fs->sync, did);
        stm_bootstrap *boot = a ? stm_alloc_bootstrap(a) : NULL;
        stm_status fr = STM_EINVAL;
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (did == 0u && fs->rollback_node_free_fail_n != 0u &&
            fs->rollback_node_free_seen++ %
                fs->rollback_node_free_fail_every == 0u) {
            fs->rollback_node_free_fail_n--;
            fr = fs->rollback_node_free_fail;
            boot = NULL;
        }
#endif
        if (boot)
            fr = stm_bootstrap_free(boot, p, STM_BOOTSTRAP_NODE_BLOCKS,
                                    free_gen);
        if (fr != STM_OK && did == 0u) {
            if (first == STM_OK) first = fr;
            (*out_fails)++;
        }
    }
    return first;
}

/* Dataset ds's live triple, read after a commit into *de_old, and the
 * nodes of that tree the snapshot's tree (snap_*) does not share, into
 * *out. False when the lookup misses: that only disables the reclaim (the
 * leak is nonce-safe); set_engine_root's is the presence refusal. */
static bool fs_rollback_read_diverged(
        stm_fs *fs, stm_dataset_index *didx, uint64_t ds,
        uint64_t snap_paddr, uint64_t snap_gen, const uint8_t snap_csum[32],
        stm_dataset_entry *de_old, fs_rb_paddr_set *out)
{
    free(out->v);
    *out = (fs_rb_paddr_set){0};
    if (stm_dataset_lookup(didx, ds, de_old) != STM_OK) return false;
    fs_rollback_diverged_nodes(fs, didx, ds, de_old->di_tree_root,
                               de_old->di_root_gen, de_old->di_root_csum,
                               snap_paddr, snap_gen, snap_csum, out);
    return true;
}

/* What a rollback's second commit changes in the stores: the dataset's record,
 * those of the `newer` snapshots it takes out and of deleted ones that need owe
 * nothing any more, the `entries` of what the live tree let go of since the
 * capture, and the count of any run or chunk. How many of the last only the walks
 * after the swap tell, so the claim is all there are. */
static void fs_rollback_claim(stm_fs *fs, size_t newer, uint64_t entries)
{
    stm_snapshot_lists_stats l;
    stm_snapshot_index_lists_stats(stm_sync_snapshot_index(fs->sync), &l);
    const stm_sync_store_growth g = {
        .data_frees = UINT64_MAX, .dataset_edits = 1u,
        .snapshot_edits = fs_sat_add(newer, l.deleting),
        .list_takes = entries, .list_leaves = entries,
    };
    fs_claim_store(fs, &g);
}

/* A growable COLD-extent-record set — the collector sink for one
 * engine tree's EXTENT-keyspace walk. `oom` records a push that hit
 * ENOMEM: the set is then INCOMPLETE and MUST NOT inform a deref
 * decision — an incomplete snap-side set would mis-classify a shared
 * cold record as diverged and OVER-deref its CAS hash. */
typedef struct {
    stm_extent_cold_ref *v;
    size_t               n;
    size_t               cap;
    bool                 oom;
} fs_rb_cold_set;

/* stm_extent_cold_record_cb — append `rec`, doubling on demand. A
 * nonzero return aborts the walk (ENOMEM only). */
static int fs_rb_cold_collect_cb(const stm_extent_cold_ref *rec, void *ctx)
{
    fs_rb_cold_set *set = ctx;
    if (set->n == set->cap) {
        size_t ncap = set->cap ? set->cap * 2u : 64u;
        if (ncap > SIZE_MAX / sizeof *set->v) { set->oom = true; return 1; }
        stm_extent_cold_ref *g = realloc(set->v, ncap * sizeof *g);
        if (!g) { set->oom = true; return 1; }   /* stop the walk */
        set->v   = g;
        set->cap = ncap;
    }
    set->v[set->n++] = *rec;
    return 0;
}

/* qsort comparator -- a cold record's identity, hash first. Its key is no part of it:
 * COLLAPSE and INSERT move a record and keep the rest. link_gen separates the eras:
 * every record of a view is below the capture and every record made since is not.
 * Each record holds a reference of its own, so which of two equal records pairs with
 * which does not matter. */
static int fs_rb_cold_cmp(const void *a, const void *b)
{
    const stm_extent_cold_ref *x = a, *y = b;
    int h = memcmp(x->content_hash, y->content_hash, STM_EXTENT_HASH_LEN);
    if (h != 0) return h;
    if (x->gen != y->gen) return (x->gen > y->gen) - (x->gen < y->gen);
    return (x->link_gen > y->link_gen) - (x->link_gen < y->link_gen);
}

/* What the tree that a rollback makes live names: its blocks, and its cold records,
 * each sorted. */
typedef struct {
    fs_rb_paddr_set data;
    fs_rb_cold_set  cold;
} fs_rb_view;

static void fs_rb_view_free(fs_rb_view *view)
{
    free(view->data.v);
    free(view->cold.v);
    memset(view, 0, sizeof *view);
}

/* Admit a rollback's second commit (fs_admit_rollback), counting the nodes
 * it frees, read here; refused, commit and ask again, reading them
 * afresh: the set the credit counts is the set the reclaim frees, read
 * from the tree as the epoch the commit joins has it. Such a commit takes
 * a step of the lists, and an entry that contradicts the view was let pass
 * for this rollback: it does not free the view's block. Caller holds
 * fs->global EX and no span; *diverged is the caller's to free on every
 * return. */
static stm_status fs_rollback_admit(
        stm_fs *fs, stm_dataset_index *didx, uint64_t ds,
        uint64_t snap_paddr, uint64_t snap_gen, const uint8_t snap_csum[32],
        uint64_t res, stm_dataset_entry *de_old, bool *have_old,
        const fs_rb_view *view, fs_rb_paddr_set *diverged, uint64_t *out_keep)
{
    *have_old = fs_rollback_read_diverged(fs, didx, ds, snap_paddr, snap_gen,
                                          snap_csum, de_old, diverged);
    stm_status s = fs_admit_rollback(fs, ds, res, diverged->v, diverged->n,
                                     true, out_keep);
    if (s != STM_ENOSPC) return s;
    uint64_t by = stm_sync_current_gen(fs->sync);
    bool more = true;
    fs_press_lock(fs);
    fs->going_live = view->data.v;
    fs->n_going_live = view->data.n;
    fs->going_live_cold = view->cold.v;
    fs->n_going_live_cold = view->cold.n;
    stm_status c = fs_press_commit(fs);
    while (c == STM_OK && s == STM_ENOSPC && more) {
        fs_claim_remeasure(fs);
        *have_old = fs_rollback_read_diverged(fs, didx, ds, snap_paddr, snap_gen,
                                              snap_csum, de_old, diverged);
        s = fs_admit_rollback(fs, ds, res, diverged->v, diverged->n, false,
                              out_keep);
        if (s == STM_ENOSPC) c = fs_press_sweep(fs, &by, &more);
    }
    fs->going_live = NULL;
    fs->n_going_live = 0;
    fs->going_live_cold = NULL;
    fs->n_going_live_cold = 0;
    stm_rwlock_unlock(&fs->txn);
    return c != STM_OK ? c : s;
}

/* Whether the epoch stands on what the reclaim's frees of `set` gave,
 * `fails` of them on device 0 having failed: the credit is held to it
 * (fs_admit_rollback_settle), read only when a free failed -- TESTING
 * builds read it always, to hold it to the credit. An epoch that credited
 * nothing counted on none of them. */
static bool fs_rollback_frees_stand(stm_fs *fs, const fs_rb_paddr_set *set,
                                    uint64_t fails)
{
    if (!fs_admit_credited(fs)) return true;
    uint64_t got = 0;
    bool read = fails != 0u;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    read = true;
#endif
    bool known = read &&
                 (set->n == 0 ||
                  stm_sync_meta_freed_gain(fs->sync, set->v, set->n, &got) ==
                      STM_OK);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->rollback_gain_unread_next) {
        fs->rollback_gain_unread_next = false;
        known = false;
    }
#endif
    return fs_admit_rollback_settle(fs, known, got, fails);
}

/*
 * The view's data blocks, one name per record, sorted. A rollback sets their counts
 * from this, and a block left a count short is freed under a record at its sibling's
 * next drop. So unlike what the reclaims read this cannot be best-effort: it is read
 * with the other refusals, before the first destructive step. A view naming a free
 * block is one no rollback can bring back: it refuses here too. Its cold records come
 * along, by their identity: the derefs leave them their names (fs_deref_beside).
 */
static stm_status fs_rollback_collect_view(
        stm_fs *fs, stm_extent_index *eidx, uint64_t dataset_id,
        uint64_t snap_paddr, uint64_t snap_gen, const uint8_t snap_csum[32],
        fs_rb_view *out)
{
    fs_rb_paddr_set *view = &out->data;
    stm_status w = stm_extent_index_collect_engine_data_paddrs_at(
            eidx, dataset_id, snap_paddr, snap_gen, snap_csum, 0u,
            fs_rb_paddr_collect_cb, view);
    if (w == STM_OK && view->oom) w = STM_ENOMEM;
    if (w == STM_OK)
        w = stm_extent_index_collect_engine_cold_records_at(
                eidx, dataset_id, snap_paddr, snap_gen, snap_csum,
                fs_rb_cold_collect_cb, &out->cold);
    if (w == STM_OK && out->cold.oom) w = STM_ENOMEM;
    if (w != STM_OK) {
        fs_rb_view_free(out);
        return w;
    }
    if (view->n > 1)
        qsort(view->v, view->n, sizeof *view->v, fs_rb_paddr_cmp);
    if (out->cold.n > 1)
        qsort(out->cold.v, out->cold.n, sizeof *out->cold.v, fs_rb_cold_cmp);
    for (size_t i = 0; i < view->n; i++) {
        uint64_t p = view->v[i];
        if (i > 0 && p == view->v[i - 1]) continue;
        stm_alloc *a = stm_sync_alloc(fs->sync, stm_paddr_device(p));
        uint64_t len = 0;
        uint32_t rc = 0;
        if (a && (stm_alloc_lookup(a, p, &len, &rc) != STM_OK || rc == 0)) {
            fs_rb_view_free(out);
            return STM_ECORRUPT;
        }
    }
    return STM_OK;
}

/*
 * After the swap a block's only holders are the view's records: a clone's hold no count,
 * and a clone has no snapshot of its own to roll back to. So a block the view names gets
 * a count of how many name it, whatever the old tree and the lists held. Left as it was,
 * a reflink pair both dropped before the rollback comes back on one count: the first
 * sibling's next drop frees the block under the second. A failure here is the caller's
 * wedge: the counts moved so far belong to a swap that is not durable.
 */
static stm_status fs_rollback_set_view_counts(stm_fs *fs, const fs_rb_paddr_set *view)
{
    uint64_t free_gen = stm_sync_current_gen(fs->sync);
    for (size_t i = 0, m; i < view->n; i += m) {
        uint64_t p = view->v[i];
        for (m = 1; i + m < view->n && view->v[i + m] == p; m++) {}
        stm_alloc *a = stm_sync_alloc(fs->sync, stm_paddr_device(p));
        uint64_t len = 0;
        uint32_t rc = 0;
        if (!a) continue;
        if (stm_alloc_lookup(a, p, &len, &rc) != STM_OK || rc == 0) return STM_ECORRUPT;
        for (; rc < m; rc++) {
            stm_status rs = stm_alloc_ref(a, p);
            if (rs != STM_OK) return rs;
        }
        for (; rc > m; rc--) (void)stm_alloc_free(a, p, free_gen);
    }
    return STM_OK;
}

/* The same for the chunks that the view's cold records name, as a floor: records of other datasets
 * may have the chunk too, and nobody knows how many. A sound chunk has a count for each. */
static stm_status fs_rollback_set_view_names(stm_fs *fs, const fs_rb_cold_set *cold)
{
    stm_cas_index *cidx = stm_sync_cas_index(fs->sync);
    if (!cidx) return STM_OK;
    for (size_t i = 0, m; i < cold->n; i += m) {
        const uint8_t *hash = cold->v[i].content_hash;
        m = fs_cold_bound(cold->v + i, cold->n - i, hash, true);
        stm_cas_record chunk = { 0 };
        stm_status s = stm_cas_lookup(cidx, hash, &chunk);
        for (uint64_t rc = chunk.refcount; s == STM_OK && rc < m; rc++) s = stm_cas_ref(cidx, hash);
        if (s != STM_OK) return s == STM_ENOENT ? STM_ECORRUPT : s;
    }
    return STM_OK;
}

/*
 * 9.7-impl-4c: reclaim the pre-rollback live tree's DATA-extent
 * divergence — every HOT-extent replica block (stm_alloc class)
 * referenced by the OLD live tree's EXTENT keyspace but NOT by the
 * snapshot's. Those data blocks were allocated for writes that landed
 * AFTER the snapshot was taken; once the dataset entry is swapped to
 * the snapshot root nothing references them.
 *
 * SAFETY (load-bearing): a paddr is freed ONLY when it is in old_set
 * AND NOT in `view`, which the caller read in full before the swap. A
 * paddr a HOT extent reflink-SHARES across the snapshot boundary is
 * referenced by a snapshot-tree extent, so it lands in `view` and is
 * excluded. If the old tree's walk fails or is truncated NOTHING is freed.
 * Nor is a block written before `since`, the capture, which every sound view
 * of that time names: where this one does not, an older snapshot may.
 * A diverged block loses every count it had: fs_rollback_set_view_counts
 * has the counts of the rest.
 *
 * Older and newer snapshots: see the matching note on
 * fs_rollback_free_diverged_nodes.
 *
 * BEST-EFFORT: any walk / collect / per-paddr free failure leaves the
 * unreclaimed remainder LEAKED — a space cost, never a corruption (a
 * leaked block stays ALLOCATED, so the allocator never reissues it and
 * the AEAD (paddr, write_gen) nonce stays unique).
 *
 * Freed paddrs are data-area (stm_alloc class) — each is routed to its
 * device's allocator deferred-free pool at the sync's current gen
 * (exactly stm_fs_delete_snapshot's paddr-tier free loop). The caller's
 * stm_sync_commit persists the frees; the strict
 * `free_gen < committed_gen` predicate (R50 P2-1) keeps the block out
 * of reuse until a later commit, so no (paddr, write_gen) is reissued.
 *
 * Caller holds fs->global EX.
 */
static void fs_rollback_reclaim_diverged_extents(
        stm_fs *fs, stm_extent_index *eidx, uint64_t dataset_id,
        uint64_t old_paddr, uint64_t old_gen, const uint8_t old_csum[32],
        uint64_t since, const fs_rb_paddr_set *view)
{
    fs_rb_paddr_set old_set = {0};

    stm_status w = stm_extent_index_collect_engine_data_paddrs_at(
            eidx, dataset_id, old_paddr, old_gen, old_csum, since,
            fs_rb_paddr_collect_cb, &old_set);
    if (w != STM_OK || old_set.oom) goto done;

    /* old \ view via a sorted merge. Sorting old_set dedups it: siblings in
     * the old tree share one paddr, whose whole count goes at once.
     * Skip the sort for an empty / single-element set -- already sorted,
     * and it keeps a NULL base out of qsort (strict-C-clean; R163 P3-2). */
    if (old_set.n > 1)
        qsort(old_set.v,  old_set.n,  sizeof *old_set.v,  fs_rb_paddr_cmp);

    uint64_t free_gen = stm_sync_current_gen(fs->sync);
    size_t j = 0;
    for (size_t i = 0; i < old_set.n; i++) {
        uint64_t p = old_set.v[i];
        if (i > 0 && p == old_set.v[i - 1]) continue;       /* its count is one walk */
        while (j < view->n && view->v[j] < p) j++;
        if (j < view->n && view->v[j] == p) continue;       /* the view's */

        /* p is diverged: data-area, per-device routed. A free failure
         * (device gone) leaks p — best-effort, continue. */
        uint16_t did = stm_paddr_device(p);
        stm_alloc *a = stm_sync_alloc(fs->sync, did);
        if (!a) continue;
        uint64_t len = 0;
        uint32_t rc = 0;
        if (stm_alloc_lookup(a, p, &len, &rc) != STM_OK) continue;
        for (; rc > 0; rc--) (void)stm_alloc_free(a, p, free_gen);
    }

done:
    free(old_set.v);
}

/* `a` minus `b` as multisets of identity, both sorted by fs_rb_cold_cmp: the hashes
 * of a's records with no partner in b, in hash order. False on ENOMEM. */
static bool fs_rb_cold_minus(const fs_rb_cold_set *a, const fs_rb_cold_set *b,
                             uint8_t **out_hashes, size_t *out_n)
{
    *out_hashes = NULL;
    *out_n = 0;
    if (a->n == 0) return true;
    uint8_t *v = malloc(a->n * STM_EXTENT_HASH_LEN);
    if (!v) return false;
    size_t n = 0, j = 0;
    for (size_t i = 0; i < a->n; i++) {
        int c = 1;
        while (j < b->n && (c = fs_rb_cold_cmp(&b->v[j], &a->v[i])) < 0) j++;
        if (j < b->n && c == 0) {
            j++;
            continue;
        }
        memcpy(&v[n * STM_EXTENT_HASH_LEN], a->v[i].content_hash, STM_EXTENT_HASH_LEN);
        n++;
    }
    *out_hashes = v;
    *out_n = n;
    return true;
}

/*
 * 9.7-impl-4c-ii: reclaim the pre-rollback live tree's COLD-extent
 * divergence — the CAS refcount every COLD extent record reachable
 * from the OLD live tree's EXTENT keyspace but NOT from the snapshot's
 * holds. Those cold records were created for migrations / cold writes
 * that landed AFTER the snapshot was taken; once the dataset entry is
 * swapped to the snapshot root nothing references them, so the one
 * stm_cas_ref each took at creation must be released.
 *
 * WHY RECORD IDENTITY, NOT A HASH-COUNT DIFFERENCE.
 * Content-defined dedup lets DISTINCT cold records share a content
 * hash. A reclaim that merely subtracted per-hash occurrence counts
 * ("deref H, max(0, count_old(H) - count_snap(H)) times") is WRONG: a
 * post-snapshot diverged record and an unrelated snapshot record that
 * happen to share hash H cancel each other in the subtraction, leaving
 * the diverged record's refcount un-released — a CAS-refcount leak
 * that compounds across every rollback. The correct unit is the
 * RECORD, by the identity fs_rb_cold_cmp orders.
 *
 * SAFETY (load-bearing): a cold record's hash is dereffed ONLY when the
 * record is in old_set, has no partner of its identity in the view, AND
 * the walk completed in full; the view's was before the swap. A record the view holds always has its
 * partner, wherever COLLAPSE or INSERT moved it, so this reclaim NEVER
 * over-derefs (which would prematurely GC live cold storage), and where a
 * count was short already the view's names stay (fs_deref_beside). If the
 * walk fails or is truncated NOTHING is dereffed.
 *
 * A record of a newer snapshot's view that the old tree no longer has was
 * dropped since, so its entry says so (stm_snapshot_rollback_lists).
 *
 * BEST-EFFORT: any walk / collect / per-record deref failure leaves
 * the unreleased remainder as a CAS-refcount leak — a space cost (the
 * cold chunk's storage is never GC'd), never a corruption. The
 * rollback itself still succeeds.
 *
 * The deref drops the CAS entry's refcount; the caller's
 * stm_sync_commit runs the auto-GC sweep that reclaims any entry whose
 * refcount reaches 0 (and routes its chunk paddrs through the
 * allocator) — exactly stm_fs_delete_snapshot's cold-hash path.
 *
 * Caller holds fs->global EX.
 */
static void fs_rollback_reclaim_diverged_cold(
        stm_fs *fs, stm_extent_index *eidx, uint64_t dataset_id,
        uint64_t old_paddr, uint64_t old_gen, const uint8_t old_csum[32],
        const fs_rb_cold_set *view)
{
    fs_rb_cold_set old_set  = {0};

    stm_status w = stm_extent_index_collect_engine_cold_records_at(
            eidx, dataset_id, old_paddr, old_gen, old_csum,
            fs_rb_cold_collect_cb, &old_set);
    if (w != STM_OK || old_set.oom) goto done;

    stm_cas_index *cidx = stm_sync_cas_index(fs->sync);
    if (!cidx) goto done;   /* no CAS index attached — nothing to deref */

    /* Skip the sort for an empty / single-element set — already sorted,
     * and it keeps a NULL base out of qsort (strict-C-clean; R163 P3-2). */
    if (old_set.n > 1)
        qsort(old_set.v,  old_set.n,  sizeof *old_set.v,  fs_rb_cold_cmp);

    /* What the old tree holds that the view does not: each is a post-snapshot
     * cold record, and gives back the one CAS refcount it took at creation. A
     * deref failure leaks the refcount -- best-effort, continue. */
    uint8_t *diverged = NULL;
    size_t   n_diverged = 0;
    if (!fs_rb_cold_minus(&old_set, view, &diverged, &n_diverged)) goto done;
    for (size_t i = 0; i < n_diverged; i++)
        (void)fs_deref_beside(cidx, &diverged[i * STM_EXTENT_HASH_LEN], 1u, view->v, view->n);
    free(diverged);

done:
    free(old_set.v);
}

/* Take every newer snapshot out of the index, before the rollback frees
 * anything. The reclaim frees blocks only the old tree and these snapshots
 * name, and a send finds a snapshot's records only while the snapshot is in
 * the index: a send that found one began its hold before this, so what the
 * reclaim frees waits for it (sync.h, send holds); one that looks after this
 * finds it gone. No send is reading one's tree here: the claim at the
 * pre-validate refused the rollback if a send held one, and turns away any
 * send after it. A keyschema sweep may be (it walks under the sync's lock,
 * not fs->global); its lock holds back the commit that would let the freed
 * nodes go out again. Returns whether every one went; if one did not, the caller
 * stops, wedged. Caller holds fs->global EX. */
static bool fs_rollback_detach_newer_snaps(stm_snapshot_index *sidx,
                                           const uint64_t *ids, size_t n)
{
    bool all = true;
    for (size_t i = 0; i < n; i++)
        if (stm_snapshot_forget_past_rollback(sidx, ids[i]) != STM_OK)
            all = false;
    return all;
}

/* An exit before every newer snapshot is deleted: gives back the claim on
 * those still in the index (stm_snapshot_claim) with the id list. */
static void fs_rollback_newer_release(stm_snapshot_index *sidx,
                                      uint64_t *ids, size_t n)
{
    stm_snapshot_unclaim(sidx, ids, n);
    free(ids);
}

stm_status stm_fs_rollback_snapshot(stm_fs *fs, uint64_t dataset_id,
                                      uint64_t snapshot_id, bool force)
{
    if (!fs) return STM_EINVAL;
    FS_REFUSE_DAMAGED(fs, dataset_id);
    if (dataset_id == 0 || snapshot_id == 0) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    if (!sidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    /* Resolve the target — STM_ENOENT for unknown/deleted snaps. */
    stm_snapshot_entry entry;
    stm_status s = stm_snapshot_lookup(sidx, snapshot_id, &entry);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    /* Dataset-bind: the rollback cannot cross the dataset boundary
     * the /ctl/ verb was addressed to (R146 P2-2). */
    if (entry.dataset_id != dataset_id) {
        stm_rwlock_unlock(&fs->global);
        return STM_ENOENT;
    }

    /* Consultation gate (snapshot.tla::RollbackBlockedIffCompromised):
     * a rollback to a corvus-flagged snapshot proceeds ONLY via the
     * operator's explicit `force`. The lookup + this check run under
     * fs->global EX, so a racing unmark either fully precedes (gate
     * sees clear) or fully follows (gate sees set) — never torn. */
    if ((entry.flags & STM_SNAP_FLAG_ROLLBACK_COMPROMISED) && !force) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECOMPROMISED;
    }

    /* ====================================================================
     * 9.7-impl-4: rollback mechanism — validate-then-swap.
     *
     * SPEC: snapshot.tla::Rollback (live_tree_root' = snap_tree_root[s])
     *       + dead_tree.tla::Rollback.
     *
     * The dataset's per-dataset btree_engine root is swapped to the
     * snapshot's captured triple (impl-3 made that triple REAL); after
     * the commit the dataset reads the snapshot's frozen view and the
     * post-snapshot live tree is discarded.
     *
     * Step order is LOAD-BEARING (R160 P1-1): every refusal — the
     * newer-snapshot gate, the snapshot-triple VALIDATION and the view's
     * data blocks -- runs BEFORE the destructive dirty-buffer drain. A
     * refused rollback is
     * therefore a true no-op: no buffered write is touched. Only after
     * validation passes does drain -> commit -> swap -> commit run; a
     * refusal after the first commit (the entries do not read, or the second
     * commit is not admitted: STM_ENOSPC) leaves only what a commit by the
     * caller would; a failed
     * commit is crash-equivalent and wedges (R154 Q2). Validating
     * after the drain would be silent data loss disguised as a clean
     * refusal — the drain pops buffered writes into the engine in-memory
     * tree, which the swap then destroys.
     *
     * What the snapshot does not name goes back in the same commit: what the
     * live tree still holds, by a walk of both trees for each kind
     * (fs_rollback_free_diverged_nodes, _reclaim_diverged_extents,
     * _reclaim_diverged_cold), and what it had let go of since the capture, by
     * its entries (stm_snapshot_rollback_lists): one older than the capture is
     * live again, and one since is freed. A walk that does not finish leaks, and
     * never frees: a leaked block stays ALLOCATED (its CAS entry's refcount
     * above 0), so the allocator never reissues it and the AEAD nonce
     * (paddr, write_gen) is never reused. An entry left behind would let a later
     * delete free a live block, so those are read in full before the second
     * commit is asked for: a tree of them that does not read refuses the
     * rollback, with no more done than its first commit. A clone of the snapshot
     * reads what the rollback would have made live.
     *
     * Every snapshot newer than the target goes with it, as in ZFS (operators
     * need not delete them first). What refuses the rollback (one of them held or
     * cloned: STM_EBUSY) is checked BEFORE the drain (R160 P1-1).
     * ==================================================================== */

    /* 9.7-impl-4d: collect every newer-than-target PRESENT snap. Then
     * pre-validate (R160 P1-1) that NONE is held — a held snap is a
     * refusable precondition; refuse with STM_EBUSY BEFORE the
     * destructive dirty-buffer drain.
     *
     * 9.7-impl-6e — phase-9.7-design.md §9.1.6: the gate ALSO refuses
     * when ANY newer snap has a PRESENT clone referencing it. Without
     * this, the cascade's stm_snapshot_delete on a cloned newer snap
     * would either fire the clone-check cb (STM_EBUSY post-drain — a
     * best-effort, space-only failure that leaves the rollback half-
     * done) OR (if the cb were skipped) leave a clone dangling with no
     * extant origin snap, breaking clone.tla::CloneOriginPresent. The
     * pre-validate is the load-bearing refusal: a refused rollback is
     * a true no-op (no destructive step taken). */
    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }
    uint64_t *newer_ids = NULL;
    size_t    n_newer   = 0;
    s = stm_snapshot_collect_newer(sidx, dataset_id, snapshot_id,
                                      &newer_ids, &n_newer);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    for (size_t i = 0; i < n_newer; i++) {
        stm_snapshot_entry ne;
        stm_status ls = stm_snapshot_lookup(sidx, newer_ids[i], &ne);
        if (ls != STM_OK) {
            /* Raced — collected ids were a snapshot under the lock; a
             * concurrent delete-before-our-rwlock-acquire is impossible
             * (we hold fs->global EX through both the collect and the
             * lookup), so a lookup miss here is STM_ECORRUPT. Refuse. */
            free(newer_ids);
            stm_rwlock_unlock(&fs->global);
            return ls == STM_ENOENT ? STM_ECORRUPT : ls;
        }
        /* 9.7-impl-6e clone-refusal: refuse if any PRESENT clone
         * references this newer snap. Fail-closed on count-lookup
         * error (STM_ECORRUPT propagates, NOT silent ALLOW — the
         * cascade itself would later observe the clone via the
         * clone_check_cb post-drain, where the refusal becomes
         * space-only). */
        size_t n_clones = 0;
        stm_status cs = stm_dataset_clones_count_for_snap(didx,
                                                             newer_ids[i],
                                                             &n_clones);
        if (cs != STM_OK) {
            free(newer_ids);
            stm_rwlock_unlock(&fs->global);
            return cs;
        }
        if (n_clones > 0) {
            free(newer_ids);
            stm_rwlock_unlock(&fs->global);
            return STM_EBUSY;
        }
    }
    /* A held newer snapshot refuses the rollback here, a true no-op. The
     * claim checks them all unheld and keeps any hold off them until the
     * detach below deletes them: a send takes its long hold with no fs
     * lock, and one landing after a bare check would stop the detach,
     * wedged. A send that comes after the claim answers STM_EBUSY, until
     * the detach deletes the snapshot (STM_ENOENT after) or an exit gives
     * the claim back: every exit before the detach does. */
    s = stm_snapshot_claim(sidx, newer_ids, n_newer);
    if (s != STM_OK) {
        free(newer_ids);
        stm_rwlock_unlock(&fs->global);
        return s == STM_ENOENT ? STM_ECORRUPT : s;
    }

    /* VALIDATE the snapshot's captured triple — BEFORE any destructive
     * step (R160 P1-1). impl-3 stores the triple OPAQUELY (faithful-
     * transport posture); this is the first chunk that interprets it.
     * stm_dataset_index_verify_engine_at opens a throwaway engine at the
     * triple, Merkle/AEAD-walks it, and destroys it — no dataset slot is
     * touched. An all-zero "empty dataset" triple verifies trivially. A
     * mismatch means the snapshot's frozen tree is unrecoverable: refuse
     * with the verify error, fs NOT wedged — a true no-op (the drain +
     * swap below have not run, so no caller data is at risk). This is the
     * impl realisation of what dead_tree.tla's NoUseAfterFree says of a
     * PRESENT snapshot (one whose tree references reclaimed storage cannot be
     * rolled back to). */
    stm_btree_engine_debt snap_debt;
    s = stm_dataset_index_verify_engine_at(didx, dataset_id,
                                              entry.tree_root_paddr,
                                              entry.root_gen,
                                              entry.root_csum, &snap_debt);
    if (s != STM_OK) {
        fs_rollback_newer_release(sidx, newer_ids, n_newer);
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    /* A delete in the dataset once the swap makes that tree live: what
     * the next epoch prices it at, from the same debt. */
    const stm_btree_engine_claim no_claim = { 0 };
    uint64_t restored_res = fs_delete_price(&snap_debt, &no_claim);

    fs_rb_view view = {0};
    stm_extent_index *eidx_view = stm_sync_extent_index(fs->sync);
    if (eidx_view) {
        s = fs_rollback_collect_view(fs, eidx_view, dataset_id,
                                     entry.tree_root_paddr, entry.root_gen,
                                     entry.root_csum, &view);
        if (s != STM_OK) {
            fs_rb_view_free(&view);
            fs_rollback_newer_release(sidx, newer_ids, n_newer);
            stm_rwlock_unlock(&fs->global);
            return s;
        }
    }

    /* R128 P2-3 carry: drain every dirty buffer before touching the
     * metadata tree. The post-snapshot buffered writes are exactly what
     * the rollback discards; draining empties the buffer so no stale
     * write can later flush into the rolled-back tree. (Over-flushes —
     * every dataset, every inode — mirroring create_snapshot; rollback
     * is rare, the cost is acceptable.) This is the FIRST destructive
     * step — every refusal above it was a true no-op. */
    {
        stm_status fr = fs_flush_all_locked(fs);
        if (fr != STM_OK) {
            fs_rb_view_free(&view);
            fs_rollback_newer_release(sidx, newer_ids, n_newer);
            stm_rwlock_unlock(&fs->global);
            return fr;
        }
    }

    /* Every drop so far is paid for: on a list, or freed. The walks below read the
     * old tree as "what is still held", so it has to be the tree after those drops,
     * and only a commit makes it one: read from the last committed root, a record
     * dropped since is still there, and the walks pay for it again, or count the
     * view's own record as the one that lived. R154 Q2: a failed commit is
     * crash-equivalent, wedge. A refusal below leaves only this: what was written
     * is durable, as if the caller had committed. */
    {
        /* The swap and the drops below join the second commit. */
        stm_status cr = fs_sync_commit(fs);
        if (cr != STM_OK) {
            fs_rb_view_free(&view);
            fs_rollback_newer_release(sidx, newer_ids, n_newer);
            fs_mark_wedged_locked(fs);
            stm_rwlock_unlock(&fs->global);
            return cr;
        }
    }

    /* What follows joins the second commit, admitted here: refused, the
     * rollback stops as the refusals below do, at the first commit. The
     * admission reads the pre-rollback live root triple (9.7-impl-4b: the
     * source tree of the metadata-node divergence walk) BEFORE the swap
     * below overwrites the dataset slot, and the nodes the second commit
     * frees from it, which it credits and the reclaim below frees. */
    stm_dataset_entry de_old;
    memset(&de_old, 0, sizeof de_old);
    bool have_old_root = false;
    fs_rb_paddr_set diverged = {0};
    uint64_t price_kept = 0;
    uint64_t entries = 0;
    /* And the next mount takes the pool with that tree in place of this one. Asked of what the
     * drain left: a drop in it may have freed what the view names, or put it on a list. */
    s = eidx_view ? stm_sync_may_go_live(fs->sync, &entry, /*instead=*/true) : STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s == STM_OK && fs->rollback_committed_hook)
        fs->rollback_committed_hook(fs->rollback_committed_hook_arg);
#endif
    if (s == STM_OK) s = stm_snapshot_rollback_measure(sidx, snapshot_id, &entries);
    if (s == STM_OK) {
        fs_rollback_claim(fs, n_newer, entries);
        s = fs_rollback_admit(fs, didx, dataset_id, entry.tree_root_paddr,
                              entry.root_gen, entry.root_csum, restored_res,
                              &de_old, &have_old_root, &view, &diverged,
                              &price_kept);
    }
    if (s != STM_OK) {
        free(diverged.v);
        fs_rb_view_free(&view);
        fs_rollback_newer_release(sidx, newer_ids, n_newer);
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    /* The tree the swap below discards issued every si_gen and si_cvers a
     * live fid or Larder entry may still hold, and the rolled-back tree
     * knows none of them: raise the dataset's floors past them while the
     * tree is still here, so no reuse or content bump after the rollback
     * issues one again. */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    s = fs_take_fail_next(&fs->rollback_floors_fail_next);
    if (s == STM_OK)
#endif
    s = stm_inode_dsstate_raise_floors(stm_sync_inode_index(fs->sync),
                                       dataset_id);
    if (s != STM_OK) {
        fs_admit_rollback_undo(fs, dataset_id, price_kept);
        free(diverged.v);
        fs_rb_view_free(&view);
        fs_rollback_newer_release(sidx, newer_ids, n_newer);
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    /* Swap the dataset entry's triple to the snapshot's (already
     * validated) captured triple. set_engine_root drops the live in-RAM
     * engine so (a) the next get_engine re-opens at the swapped triple
     * and (b) the M-cascade — which flushes only slots whose engine is
     * OPEN — skips this slot, so the stamped triple survives untouched
     * to the dataset_index_commit. The engine stays CLOSED until the
     * next post-rollback access opens it lazily at the swapped root. */
    /* The scrub or a login's has_cold may be reading this engine outside the fs,
     * inside an EBR pin, so the retire frees the engine only once the read has
     * left it. */
    s = STM_OK;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (fs->rollback_swap_hook)
        fs->rollback_swap_hook(fs->rollback_swap_hook_arg);
    s = fs_take_fail_next(&fs->rollback_swap_fail_next);
#endif
    if (s == STM_OK)
        s = stm_dataset_index_set_engine_root(didx, dataset_id,
                                              entry.tree_root_paddr,
                                              entry.root_gen,
                                              entry.root_csum);
    if (s != STM_OK) {
        /* set_engine_root fails here only with STM_ENOENT (the dataset
         * is not PRESENT) or STM_ECORRUPT (DAMAGED, which the entry
         * refused first) — and it refuses as a clean no-op (it bails
         * before mutating the slot). No wedge: the tree is as committed. */
        fs_admit_rollback_undo(fs, dataset_id, price_kept);
        free(diverged.v);
        fs_rb_view_free(&view);
        fs_rollback_newer_release(sidx, newer_ids, n_newer);
        stm_rwlock_unlock(&fs->global);
        return s;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* Armed once the restored tree is live: a refusal before the swap
     * leaves the old tree, which the next epoch reads at its own price;
     * a failure after it wedges, and no epoch follows. */
    pthread_mutex_lock(&fs->admit_mu);
    fs->check_rb_armed = true;
    fs->check_rb_ds    = dataset_id;
    fs->check_rb_res   = restored_res;
    pthread_mutex_unlock(&fs->admit_mu);
#endif

    /* The root swap just discarded the tree the cached inode-alloc seed
     * was derived from — drop it so the next alloc re-seeds from the
     * rolled-back tree (9.8-BE chunk 9b; the Area-S F1 closure). Runs
     * under fs->global EX, so no alloc races the invalidation. */
    stm_inode_dsstate_invalidate(stm_sync_inode_index(fs->sync), dataset_id);

    s = fs_rollback_set_view_counts(fs, &view.data);
    if (s == STM_OK) s = fs_rollback_set_view_names(fs, &view.cold);
    if (s != STM_OK) {
        free(diverged.v);
        fs_rb_view_free(&view);
        fs_rollback_newer_release(sidx, newer_ids, n_newer);
        fs_mark_wedged_locked(fs);
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    /* Every newer snapshot leaves the index before the first free below: its
     * frozen tree names blocks the reclaim frees (fs_rollback_detach_newer_snaps).
     * The counts above only went down to what the view names, never to zero.
     * If one would not go, stop here, wedged: what it names is freed below, and
     * only a hold or a clone refuses, which the checks above did. Nothing since the
     * first commit is durable and nothing above freed, so the wedge is
     * crash-equivalent: a remount finds the dataset and every snapshot as
     * that commit left them. */
    bool newer_gone = n_newer == 0
        || fs_rollback_detach_newer_snaps(sidx, newer_ids, n_newer);
    if (!newer_gone) {
        free(diverged.v);
        fs_rb_view_free(&view);
        fs_rollback_newer_release(sidx, newer_ids, n_newer);
        fs_mark_wedged_locked(fs);
        stm_rwlock_unlock(&fs->global);
        return STM_EBUSY;
    }

    /* What the live tree still holds and the snapshot does not name: nodes, data
     * and chunks. The frees are deferred and ride the SAME stm_sync_commit as the
     * swap, and the derefs feed that commit's CAS sweep: all or nothing on a
     * commit failure. */
    if (have_old_root) {
        /* A free that fails leaks its node. One the admission counted on
         * comes out of the credit; if the epoch no longer fits without
         * it, the next would be short of the reserve this commit is
         * floored on: stop wedged before that commit, crash-equivalent as
         * above. */
        uint64_t fails = 0;
        s = fs_rollback_free_diverged_nodes(fs, &diverged, &fails);
        bool stands = fs_rollback_frees_stand(fs, &diverged, fails);
        free(diverged.v);
        diverged.v = NULL;
        if (!stands) {
            fs_rb_view_free(&view);
            free(newer_ids);
            fs_mark_wedged_locked(fs);
            stm_rwlock_unlock(&fs->global);
            return s != STM_OK ? s : STM_ENOMEM;
        }
        s = STM_OK;

        /* The data-extent reclaim re-opens a throwaway engine at the
         * SAME de_old triple the node reclaim above just walked + freed
         * nodes from. Safe: stm_bootstrap_free is a DEFERRED free — the
         * bitmap bit stays set and the on-disk node bytes stay intact
         * until a commit sweep, so the Merkle/AEAD descent here still
         * verifies on the unchanged bytes. */
        stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
        if (eidx) {
            fs_rollback_reclaim_diverged_extents(fs, eidx, dataset_id,
                de_old.di_tree_root, de_old.di_root_gen, de_old.di_root_csum,
                entry.extent_txg, &view.data);
#ifdef STRATUM_BUILD_TESTING_HOOKS
            if (fs->rollback_data_freed_hook)
                fs->rollback_data_freed_hook(fs->rollback_data_freed_hook_arg);
#endif

            /* 9.7-impl-4c-ii: the COLD-extent (CAS) tier — release the
             * CAS refcount of every cold record reachable from the old
             * live tree but not the snapshot's. Same throwaway-engine
             * EXTENT-keyspace re-walk as the data reclaim above (the
             * deferred-free safety note there covers this third walk);
             * deref touches only the CAS index, never the allocator. */
            fs_rollback_reclaim_diverged_cold(fs, eidx, dataset_id,
                de_old.di_tree_root, de_old.di_root_gen, de_old.di_root_csum,
                &view.cold);
        }
    }
    free(newer_ids);

    /* What the live tree had let go of since the capture. */
    {
        fs_reclaim rc = {
            .fs = fs, .idx = sidx, .gen = stm_sync_current_gen(fs->sync),
            .view = view.data.v, .n_view = view.data.n,
            .cold = view.cold.v, .n_cold = view.cold.n,
        };
        s = stm_snapshot_rollback_lists(sidx, snapshot_id, &fs_reclaim_ops, &rc);
        fs_rb_view_free(&view);
        if (s != STM_OK) {
            /* Some entries are gone and some not: in RAM only, so the wedge is
             * crash-equivalent as above. */
            fs_mark_wedged_locked(fs);
            stm_rwlock_unlock(&fs->global);
            return s;
        }
    }

    /* Commit the swap. stm_sync_commit drives the three-phase cascade;
     * the dataset_index — marked dirty by set_engine_root — re-serialises
     * the slot with the swapped triple (the rolled-back dataset's engine
     * is closed, so the M-cascade skips it and cannot un-stamp it). The
     * commit advances the sync gen, so every post-rollback write lands at
     * a strictly-higher gen than any pre-rollback write — the AEAD-nonce
     * (paddr, write_gen) pair stays fresh even though the snapshot's
     * older paddrs are live again. (The v1 R9-1 "bump fs->gen before the
     * allocator swap" doctrine: v2's rollback does NOT roll back the
     * allocator, it frees the divergence block by block, so there is no
     * allocator swap to bump before; the commit's gen advance subsumes
     * it.)
     *
     * R154 Q2: a failed commit is crash-equivalent (the engines' three-
     * phase abort dropped the in-memory trees) — wedge the fs, in place
     * before the unlock. */
    {
        stm_status cr = fs_sync_commit_only(fs);
        if (cr != STM_OK) {
            fs_mark_wedged_locked(fs);
            stm_rwlock_unlock(&fs->global);
            return cr;
        }
    }

    stm_rwlock_unlock(&fs->global);
    return STM_OK;
}

/* ========================================================================= */
/* Dataset destroy (OPEN-BUGS (cj)+(cl); votes 178-180, 184, 185).           */
/* ========================================================================= */

typedef struct {
    fs_rb_paddr_set set;
    uint64_t        unreadable;
    bool            salvage;
} fs_destroy_nodes;

static int fs_destroy_node_cb(uint64_t paddr, void *ctx)
{
    fs_destroy_nodes *d = ctx;
    return fs_rb_paddr_collect_cb(paddr, &d->set);
}

/* A node that does not read is not freed, nor anything under it: a block
 * that fails its check may have been given out again and hold another
 * tree's node, so a later mount's sweep, which walks every tree, decides
 * (vote 180). Only a dataset the mount found damaged is salvaged; on one
 * it found whole a failed read is refused, and the destroy can be tried
 * again. Anything but damage stops it either way. */
static int fs_destroy_node_bad(uint64_t paddr, stm_status why, void *ctx)
{
    (void)paddr;
    fs_destroy_nodes *d = ctx;
    if (!d->salvage || !stm_dataset_status_is_damage(why)) return 1;
    d->unreadable++;
    return 0;
}

typedef struct {
    stm_sync_hot_ref    *hot;
    size_t               n_hot, cap_hot;
    stm_extent_cold_ref *cold;
    size_t               n_cold, cap_cold;
    bool                 oom;
} fs_destroy_recs;

static bool fs_destroy_grow(void **v, size_t *cap, size_t n, size_t elem)
{
    if (n < *cap) return true;
    size_t ncap = *cap ? *cap * 2u : 64u;
    if (ncap > SIZE_MAX / elem) return false;
    void *g = realloc(*v, ncap * elem);
    if (!g) return false;
    *v = g;
    *cap = ncap;
    return true;
}

static int fs_destroy_rec_cb(const stm_extent_record *r, void *ctx)
{
    fs_destroy_recs *d = ctx;
    if (r->kind == STM_EXTENT_KIND_HOT) {
        for (uint8_t i = 0; i < r->n_replicas; i++) {
            if (!fs_destroy_grow((void **)&d->hot, &d->cap_hot, d->n_hot,
                                 sizeof *d->hot)) {
                d->oom = true;
                return 1;
            }
            d->hot[d->n_hot++] = (stm_sync_hot_ref){ .paddr = r->paddrs[i],
                                                     .gen   = r->gen };
        }
    } else if (r->kind == STM_EXTENT_KIND_COLD) {
        if (!fs_destroy_grow((void **)&d->cold, &d->cap_cold, d->n_cold,
                             sizeof *d->cold)) {
            d->oom = true;
            return 1;
        }
        stm_extent_cold_ref *c = &d->cold[d->n_cold++];
        memset(c, 0, sizeof *c);
        c->ino      = r->ino;
        c->off      = r->off;
        memcpy(c->content_hash, r->content_hash, STM_EXTENT_HASH_LEN);
        c->gen      = r->gen;
        c->link_gen = r->link_gen;
    }
    return 0;
}

/*
 * See fs.h. The shape is the rollback's: every refusal first; a flush and
 * a commit, so the tree on disk holds every record (closing an engine
 * drops what it holds uncommitted); every read of the tree before the
 * first change; then the changes, all pending at one gen, and the commit
 * that makes them durable together with the entry's absence. Past the
 * first change nothing is durable until that commit, so a failure that is
 * not a counted leak wedges: a remount finds the dataset as the first
 * commit left it.
 */
stm_status stm_fs_destroy_dataset(stm_fs *fs, uint64_t dataset_id,
                                  stm_fs_destroy_report *out)
{
    stm_fs_destroy_report rep = {0};
    if (out) *out = rep;
    if (!fs || dataset_id == 0) return STM_EINVAL;
    if (dataset_id == STM_DATASET_ROOT_ID) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE_NOGROW(fs);

    stm_dataset_index  *didx = stm_sync_dataset_index(fs->sync);
    stm_snapshot_index *sidx = stm_sync_snapshot_index(fs->sync);
    stm_extent_index   *eidx = stm_sync_extent_index(fs->sync);
    if (!didx || !sidx || !eidx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    stm_dataset_entry de;
    stm_status s = stm_dataset_lookup(didx, dataset_id, &de);
    size_t n = 0;
    if (s == STM_OK) s = stm_dataset_children_count(didx, dataset_id, &n);
    if (s == STM_OK && n > 0) s = STM_EBUSY;
    /* Its snapshots go first (vote 180): a snapshot shares the tree's
     * nodes and blocks, and a clone of one holds it. */
    if (s == STM_OK) s = stm_snapshot_dataset_count(sidx, dataset_id, &n);
    if (s == STM_OK && n > 0) s = STM_EBUSY;
    /* A clone gives back the hold it took on its origin snapshot. */
    stm_snapshot_entry origin = {0};
    if (s == STM_OK && de.origin_snap_id != STM_DATASET_NO_ORIGIN) {
        s = stm_snapshot_lookup(sidx, de.origin_snap_id, &origin);
        if (s == STM_ENOENT || (s == STM_OK && origin.hold_count == 0))
            s = STM_ECORRUPT;
    }
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    s = fs_flush_all_locked(fs);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    s = fs_sync_commit(fs);
    if (s != STM_OK) {
        fs_mark_wedged_locked(fs);
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    s = stm_dataset_lookup(didx, dataset_id, &de);
    if (s != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return s == STM_ENOENT ? STM_ECORRUPT : s;
    }

    /* Read everything first. A damaged tree gives what reads (vote 178). */
    fs_destroy_nodes nodes = {0};
    nodes.salvage = stm_sync_dataset_damaged(fs->sync, dataset_id);
    fs_rb_paddr_set  view  = {0};
    fs_destroy_recs  recs  = {0};
    stm_extent_salvage_stats xs = {0};
    s = stm_dataset_index_collect_engine_paddrs_salvage_at(
            didx, dataset_id, de.di_tree_root, de.di_root_gen, de.di_root_csum,
            fs_destroy_node_cb, fs_destroy_node_bad, &nodes);
    if (nodes.set.oom) s = STM_ENOMEM;
    /* A clone's tree shares its origin snapshot's nodes until it rewrites
     * them: only the ones it wrote are its own. Without the whole view no
     * node can be told apart, so none is freed; a later mount's sweep
     * finds the clone's own unreached. */
    if (s == STM_OK && de.origin_snap_id != STM_DATASET_NO_ORIGIN) {
        stm_status vs = stm_dataset_index_collect_engine_paddrs_at(
                didx, origin.dataset_id, origin.tree_root_paddr,
                origin.root_gen, origin.root_csum, fs_rb_paddr_collect_cb, &view);
        if (vs == STM_ENOMEM || view.oom)          s = STM_ENOMEM;
        else if (stm_dataset_status_is_damage(vs)) rep.view_unread = true;
        else if (vs != STM_OK)                     s = vs;
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s == STM_OK && fs->destroy_between_walks_hook)
        fs->destroy_between_walks_hook(fs->destroy_between_walks_hook_arg);
#endif
    if (s == STM_OK)
        s = stm_extent_index_collect_engine_records_salvage_at(
                eidx, dataset_id, de.di_tree_root, de.di_root_gen,
                de.di_root_csum, fs_destroy_rec_cb, &recs, &xs);
    if (s == STM_OK && recs.oom) s = STM_ENOMEM;
    if (s == STM_OK && !nodes.salvage) {
        if (xs.unreadable_nodes > 0)         s = xs.first_unreadable;
        else if (xs.undecodable_records > 0) s = STM_ECORRUPT;
    }
    if (s != STM_OK) {
        free(nodes.set.v);
        free(view.v);
        free(recs.hot);
        free(recs.cold);
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    rep.unreadable_nodes    = nodes.unreadable;
    rep.unreadable_record_nodes = xs.unreadable_nodes;
    rep.undecodable_records = xs.undecodable_records;

    /* A run or a chunk per record, its own record, its keys, and the hold a
     * clone gives back. Nothing goes on a list: the dataset has no snapshot, and
     * what a clone's origin holds stays on its side. */
    const stm_sync_store_growth g = {
        .data_frees    = fs_sat_add(recs.n_hot, recs.n_cold),
        .dataset_edits = 1u,
        .snapshot_edits = de.origin_snap_id != STM_DATASET_NO_ORIGIN,
        .key_edits     = stm_sync_dataset_key_count(fs->sync, dataset_id),
    };
    s = fs_admit_growth_ex(fs, &g);
    if (s != STM_OK) {
        free(nodes.set.v);
        free(view.v);
        free(recs.hot);
        free(recs.cold);
        stm_rwlock_unlock(&fs->global);
        return s;
    }

    /* The keys first: the purge builds what it needs before it changes
     * anything, so running out of memory refuses with nothing changed.
     * Past it a failure wedges. */
    size_t purged = 0;
    s = stm_sync_purge_dataset_keys(fs->sync, dataset_id, &purged);
    if (s != STM_OK) {
        free(nodes.set.v);
        free(view.v);
        free(recs.hot);
        free(recs.cold);
        stm_rwlock_unlock(&fs->global);
        return s;
    }
    rep.keys_purged = purged;

    /* The records, while the entry still says whose clone it is. */
    stm_sync_drop_report dr;
    s = stm_sync_drop_dataset_records(fs->sync, dataset_id, recs.hot, recs.n_hot,
                                      recs.cold, recs.n_cold, &dr);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s == STM_OK) s = fs_take_fail_next(&fs->destroy_drop_fail_next);
#endif
    free(recs.hot);
    free(recs.cold);
    if (s != STM_OK) {
        free(nodes.set.v);
        free(view.v);
        fs_mark_wedged_locked(fs);
        stm_rwlock_unlock(&fs->global);
        fs_wipe_retired(fs);
        return s;
    }
    rep.blocks_dropped = dr.hot_dropped;
    rep.cold_dropped   = dr.cold_dropped;
    rep.drops_failed   = dr.hot_failed + dr.cold_failed;

    if (!rep.view_unread) {
        if (nodes.set.n > 1)
            qsort(nodes.set.v, nodes.set.n, sizeof *nodes.set.v, fs_rb_paddr_cmp);
        if (view.n > 1)
            qsort(view.v, view.n, sizeof *view.v, fs_rb_paddr_cmp);
        uint64_t free_gen = stm_sync_current_gen(fs->sync);
        size_t j = 0;
        for (size_t i = 0; i < nodes.set.n; i++) {
            uint64_t p = nodes.set.v[i];
            if (i > 0 && p == nodes.set.v[i - 1]) continue;
            while (j < view.n && view.v[j] < p) j++;
            if (j < view.n && view.v[j] == p) continue;      /* the origin's */
            stm_alloc *a = stm_sync_alloc(fs->sync, stm_paddr_device(p));
            stm_bootstrap *boot = a ? stm_alloc_bootstrap(a) : NULL;
            if (boot && stm_bootstrap_free(boot, p, STM_BOOTSTRAP_NODE_BLOCKS,
                                           free_gen) == STM_OK)
                rep.nodes_freed++;
            else
                rep.node_frees_failed++;
        }
    }
    free(nodes.set.v);
    free(view.v);

    if (de.origin_snap_id != STM_DATASET_NO_ORIGIN)
        s = stm_snapshot_release(sidx, de.origin_snap_id);
    if (s == STM_OK) {
        stm_inode_dsstate_forget(stm_sync_inode_index(fs->sync), dataset_id);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (fs->destroy_retire_hook)
            fs->destroy_retire_hook(fs->destroy_retire_hook_arg);
#endif
        s = stm_dataset_destroy(didx, dataset_id);
    }
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s == STM_OK) s = fs_take_fail_next(&fs->destroy_commit_fail_next);
#endif
    if (s == STM_OK) s = fs_sync_commit(fs);
    if (s != STM_OK) fs_mark_wedged_locked(fs);
    stm_rwlock_unlock(&fs->global);
    /* The keys on the disk are gone, so the copies in RAM are the last that
     * open the freed blocks. */
    fs_wipe_retired(fs);
    if (s == STM_OK && out) *out = rep;
    return s;
}

stm_status stm_fs_set_dataset_pool_default(stm_fs *fs, stm_property prop,
                                              uint64_t value)
{
    if (!fs) return STM_EINVAL;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_dataset_index *didx = stm_sync_dataset_index(fs->sync);
    if (!didx) {
        stm_rwlock_unlock(&fs->global);
        return STM_ECORRUPT;
    }

    static const stm_sync_store_growth g = { .dataset_edits = 1u };
    stm_status s = fs_admit_growth_ex(fs, &g);
    if (s == STM_OK) s = stm_dataset_set_pool_default(didx, prop, value);
    stm_rwlock_unlock(&fs->global);
    return s;
}

/* ========================================================================= */
/* P8-POSIX-7b: fallocate(2) — every FALLOC_FL_* flag.                        */
/* ========================================================================= */

/* Linux FALLOC_FL_* drift guards. Every STM_FS_FALLOC_FL_* constant
 * must match Linux's value verbatim so a 9P/FUSE binding can pass
 * the kernel's flags through. */
_Static_assert(STM_FS_FALLOC_FL_KEEP_SIZE      == 0x01u,
               "FALLOC_FL_KEEP_SIZE drift");
_Static_assert(STM_FS_FALLOC_FL_PUNCH_HOLE     == 0x02u,
               "FALLOC_FL_PUNCH_HOLE drift");
_Static_assert(STM_FS_FALLOC_FL_COLLAPSE_RANGE == 0x08u,
               "FALLOC_FL_COLLAPSE_RANGE drift");
_Static_assert(STM_FS_FALLOC_FL_ZERO_RANGE     == 0x10u,
               "FALLOC_FL_ZERO_RANGE drift");
_Static_assert(STM_FS_FALLOC_FL_INSERT_RANGE   == 0x20u,
               "FALLOC_FL_INSERT_RANGE drift");
_Static_assert(STM_FS_FALLOC_FL_UNSHARE_RANGE  == 0x40u,
               "FALLOC_FL_UNSHARE_RANGE drift");

/* R89 P3-2: alias to STM_UB_SIZE (the canonical 4 KiB block).
 * Drift-protected via Static_assert below. */
#define FS_FALLOC_BLOCK ((uint64_t)STM_UB_SIZE)
_Static_assert(STM_UB_SIZE == 4096u,
               "FS_FALLOC_BLOCK assumes STM_UB_SIZE == 4 KiB");

/* Look up the inode + verify it's a regular file. Returns the
 * inode_value via *out_iv. Caller MUST hold fs->lock. */
static stm_status fs_fallocate_validate_target(stm_fs *fs,
                                                    uint64_t dataset_id,
                                                    uint64_t ino,
                                                    struct stm_inode_value *out_iv) {
    stm_inode_index *iidx = stm_sync_inode_index(fs->sync);
    if (!iidx) return STM_EINVAL;
    stm_status ls = stm_inode_lookup(iidx, dataset_id, ino, out_iv);
    if (ls != STM_OK) return ls;
    uint32_t mode = stm_load_le32(out_iv->si_mode);
    if ((mode & (uint32_t)S_IFMT) != (uint32_t)S_IFREG) return STM_EINVAL;
    return STM_OK;
}

/* fallocate on a file whose bytes are in its inode, as every new file's are. A
 * range op's range is on the block grid, so it takes all of them or none, and an
 * insert moves them whole. Caller holds the pin; the seals are checked; the
 * span this begins in `tx` is the caller's to end. */
static stm_status fs_fallocate_inline_locked(stm_fs *fs, fs_txn *tx,
                                             stm_inode_index *iidx,
                                             uint64_t ds, uint64_t ino,
                                             struct stm_inode_value *iv,
                                             uint64_t off, uint64_t len,
                                             uint32_t flags)
{
    const bool keep   = (flags & STM_FS_FALLOC_FL_KEEP_SIZE) != 0u;
    const bool zeroes = (flags & (STM_FS_FALLOC_FL_PUNCH_HOLE |
                                  STM_FS_FALLOC_FL_ZERO_RANGE)) != 0u;
    const bool insert = (flags & STM_FS_FALLOC_FL_INSERT_RANGE) != 0u;
    const uint64_t size = stm_load_le64(iv->si_size);
    if (iv->si_data_len > STM_INODE_INLINE_MAX) return STM_ECORRUPT;
    if (flags & STM_FS_FALLOC_FL_UNSHARE_RANGE) return STM_OK;
    /* A collapse ends past the file's end, an insert may begin there. (On the
     * grid no insert into so small a file passes STM_FS_FILE_MAX.) */
    if ((flags & STM_FS_FALLOC_FL_COLLAPSE_RANGE) || (insert && off >= size))
        return STM_EINVAL;

    const uint64_t new_size = insert ? size + len
        : !keep && off + len > size ? off + len : size;
    if (!zeroes && new_size == size) return STM_OK;

    if (zeroes && off == 0u)
        memset(iv->si_data.inline_data, 0, iv->si_data_len);
    const bool moves = new_size > (uint64_t)STM_INODE_INLINE_MAX;
    const uint64_t at = insert ? len : 0u;
    stm_status s = fs_claim_ns(fs, ds, 1u, 0u);
    if (s == STM_OK && moves && iv->si_data_len > 0u)
        s = fs_claim_data(fs, ds, ino, at, 4096u);
    if (s == STM_OK) s = fs_txn_begin_claim(fs, tx);
    if (s != STM_OK) return s;
    if (moves)
        return fs_inline_grow_locked(fs, tx, iidx, ds, ino, iv, at, new_size);
    fs_inline_resize(iv, (uint8_t)new_size);
    fs_stamp_mtime_ctime_now(iv);
    return stm_inode_set(iidx, ds, ino, iv);
}

static stm_status fs_fallocate(stm_fs *fs,
                                  uint64_t dataset_id, uint64_t ino,
                                  const uint64_t *gen,
                                  uint64_t off, uint64_t len,
                                  uint32_t flags)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;
    if (fs_ino_is_synth(ino)) return STM_EROFS;        /* 9.7-impl-5 */
    if (len == 0u) return STM_EINVAL;
    if (off > STM_FS_FILE_MAX || len > STM_FS_FILE_MAX - off)
        return STM_EOVERFLOW;
    if ((flags & ~(uint32_t)STM_FS_FALLOC_MASK) != 0u) return STM_EINVAL;

    /* Flag-combination matrix.
     *   - PUNCH_HOLE requires KEEP_SIZE.
     *   - COLLAPSE / INSERT cannot combine with any other flag.
     *   - UNSHARE may combine with KEEP_SIZE only.
     *   - ZERO_RANGE may combine with KEEP_SIZE only.
     *   - KEEP_SIZE alone is legal.
     *   - 0 (default preallocate) is legal. */
    bool keep_size = (flags & STM_FS_FALLOC_FL_KEEP_SIZE) != 0u;
    bool punch     = (flags & STM_FS_FALLOC_FL_PUNCH_HOLE) != 0u;
    bool collapse  = (flags & STM_FS_FALLOC_FL_COLLAPSE_RANGE) != 0u;
    bool zero_r    = (flags & STM_FS_FALLOC_FL_ZERO_RANGE) != 0u;
    bool insert    = (flags & STM_FS_FALLOC_FL_INSERT_RANGE) != 0u;
    bool unshare   = (flags & STM_FS_FALLOC_FL_UNSHARE_RANGE) != 0u;

    /* At most ONE of {punch, collapse, zero_r, insert, unshare} set. */
    int n_op = (int)punch + (int)collapse + (int)zero_r + (int)insert +
               (int)unshare;
    if (n_op > 1) return STM_EINVAL;

    if (punch && !keep_size) return STM_EINVAL;
    if (collapse && (flags & ~(uint32_t)STM_FS_FALLOC_FL_COLLAPSE_RANGE) != 0u)
        return STM_EINVAL;
    if (insert && (flags & ~(uint32_t)STM_FS_FALLOC_FL_INSERT_RANGE) != 0u)
        return STM_EINVAL;

    /* Block-alignment: every range op requires block-aligned off + len. */
    bool any_range_op = punch || collapse || zero_r || insert || unshare;
    if (any_range_op) {
        if ((off % FS_FALLOC_BLOCK) != 0u) return STM_EINVAL;
        if ((len % FS_FALLOC_BLOCK) != 0u) return STM_EINVAL;
    }

    /* R89 P2-3: COLLAPSE / INSERT pass `(int64_t)len` to the
     * shift-keys primitive; refuse `len > INT64_MAX` upfront so
     * the cast never produces signed overflow (UB at
     * -fsanitize=signed-integer-overflow). */
    if ((collapse || insert) && len > (uint64_t)INT64_MAX) {
        return STM_EINVAL;
    }

    /* P9.5-PARALLEL-3 impl-5: SH (rdlock) + per-inode pin. fallocate is
     * a single-inode mutator — the (load + validate + flush + extent
     * mutate + inode_set) compound serializes per-inode on the pin
     * mutex; fallocate on disjoint inodes runs in parallel. iidx is
     * required (legacy direct-extent inodes have no si_size to update).
     *
     * UNSHARE_RANGE drops the lock + pin BEFORE chaining into
     * stm_fs_promote_to_hot — see that branch below. */
    fs_txn tx = {0};
    stm_rwlock_rdlock(&fs->global);
    FS_GUARD_WRITE(fs);

    stm_inode_index *iidx_pin = stm_sync_inode_index(fs->sync);
    if (!iidx_pin) {
        stm_rwlock_unlock(&fs->global);
        return STM_EINVAL;
    }
    stm_inode_handle *h_falloc = NULL;
    stm_status pp_falloc = fs_pin_if_gen(fs, iidx_pin, dataset_id, ino, gen,
                                         &h_falloc);
    if (pp_falloc != STM_OK) {
        stm_rwlock_unlock(&fs->global);
        return pp_falloc;       /* STM_ENOENT */
    }

    /* SWISS-4q-flush: fallocate operates on the extent tree directly
     * (PUNCH_HOLE drops extents, COLLAPSE/INSERT shifts extent keys,
     * etc.). Any buffered ranges for this inode are invisible to those
     * ops and would survive PUNCH_HOLE / get out of sync with shifted
     * extents. Pre-flush this inode so the extent layer reflects all
     * issued writes before fallocate acts. */
    {
        stm_status fr = fs_flush_ino_locked(fs, dataset_id, ino);
        if (fr != STM_OK) {
            stm_inode_unpin(iidx_pin, h_falloc);
            stm_rwlock_unlock(&fs->global);
            return fr;
        }
    }

    struct stm_inode_value iv = {0};
    stm_status vs = fs_fallocate_validate_target(fs, dataset_id, ino, &iv);
    if (vs != STM_OK) {
        stm_inode_unpin(iidx_pin, h_falloc);
        stm_rwlock_unlock(&fs->global);
        return vs;
    }

    /* impl-5 single-exit: every refusal below uses `goto falloc_out`
     * which unpins + unlocks (the labels live at end of function). */
    stm_status s = STM_OK;

    /* Sealed-file enforcement: F_SEAL_WRITE / FUTURE_WRITE block
     * every fallocate op (mutates content); F_SEAL_GROW blocks ops
     * that would extend the file; F_SEAL_SHRINK blocks ops that
     * would shrink. Match Linux fallocate(2)'s seal enforcement at
     * the kernel-VFS layer. */
    uint32_t cur_flags = stm_load_le32(iv.si_flags);

    if (cur_flags & (uint32_t)(STM_INO_FLAG_SEAL_WRITE |
                                STM_INO_FLAG_SEAL_FUTURE_WRITE)) {
        s = STM_EPERM; goto falloc_out;
    }
    uint64_t cur_size = stm_load_le64(iv.si_size);
    bool would_grow = false;
    if (!any_range_op && !keep_size) {
        if (off + len > cur_size) would_grow = true;
    } else if (insert) {
        would_grow = true;
    } else if (zero_r && !keep_size) {
        if (off + len > cur_size) would_grow = true;
    }
    bool would_shrink = collapse;
    if (would_grow && (cur_flags & (uint32_t)STM_INO_FLAG_SEAL_GROW)) {
        s = STM_EPERM; goto falloc_out;
    }
    if (would_shrink && (cur_flags & (uint32_t)STM_INO_FLAG_SEAL_SHRINK)) {
        s = STM_EPERM; goto falloc_out;
    }

    /* The branches below work on extents, which such a file has none of. */
    if (iv.si_data_kind == STM_DATA_INLINE) {
        s = fs_fallocate_inline_locked(fs, &tx, iidx_pin, dataset_id, ino,
                                       &iv, off, len, flags);
        goto falloc_out;
    }

    stm_extent_index *eidx = stm_sync_extent_index(fs->sync);
    if (!eidx) { s = STM_EINVAL; goto falloc_out; }

    /* A range op's extent change and its inode update are one step for a
     * commit (fs->txn), so a peer's ENOSPC reclaim lands before or after
     * the pair, never between: an insert's shifted tail never sits past
     * an un-grown size. Claimed: the inode update, after a punch's drops
     * (records wholly in the range, on the grid) or a shift's move of
     * every record past its cut (a delete and an insert each, an undo
     * within them). */
    s = fs_claim_ns(fs, dataset_id, 1u, 0u);
    if (s == STM_OK && (punch || zero_r)) {
        uint64_t d = len / FS_FALLOC_BLOCK + 2u;
        fs_ext_claim x = { .ds = dataset_id, .ino = ino,
                           .dels = d, .drops = d };
        s = fs_claim_ext(fs, x);
    } else if (s == STM_OK && (collapse || insert)) {
        size_t k = 0, reps = 0;
        s = stm_extent_truncate_peek(eidx, dataset_id, ino,
                                     collapse ? off + len : off, &k, &reps);
        if (s == STM_OK) {
            fs_ext_claim x = { .ds = dataset_id, .ino = ino,
                               .puts = k, .dels = k };
            s = fs_claim_ext(fs, x);
        }
    }
    if (s == STM_OK && !unshare) s = fs_txn_begin_claim(fs, &tx);
    if (s != STM_OK) goto falloc_out;
    if (punch) {
        /* PUNCH_HOLE | KEEP_SIZE: route through stm_sync_punch_range
         * which (R89 P0-4 fix) properly drops paddrs through the
         * snapshot index + alloc free pool. Refuses
         * STM_ENOTSUPPORTED on crossing or COLD extents. */
        bool punched = false;
        s = stm_sync_punch_range(fs->sync, dataset_id, ino, off, len,
                                 &punched);
        if (s == STM_OK) {
            fs_step_gap(fs, dataset_id, ino);
            fs_stamp_mtime_ctime_now(&iv);
            s = fs_data_iset_locked(fs, iidx_pin, dataset_id, ino, &iv,
                                    punched);
        }
    } else if (collapse) {
        /* COLLAPSE_RANGE: range must already be empty + no crossing
         * boundary extents (refuse STM_ENOTSUPPORTED). Shift
         * extents above off+len down by len. Shrink si_size by len.
         *
         * R89 P2-1: Linux fallocate(2) refuses with EINVAL when
         * `off + len >= cur_size` (collapse beyond EOF is undefined). */
        if (off + len > cur_size) { s = STM_EINVAL; goto falloc_out; }
        bool torn = false, moved = false;
        s = stm_extent_shift_range_keys(eidx, dataset_id, ino,
                                             off + len,
                                             -(int64_t)len, &torn, &moved);
        /* A shift that lost a record: nothing may commit it. */
        if (torn) fs_mark_wedged_locked(fs);
        if (s == STM_OK) {
            fs_step_gap(fs, dataset_id, ino);
            uint64_t new_size = cur_size - len;
            iv.si_size = stm_store_le64(new_size);
            fs_stamp_mtime_ctime_now(&iv);
            s = fs_data_iset_locked(fs, iidx_pin, dataset_id, ino, &iv,
                                    moved);
        }
    } else if (insert) {
        /* INSERT_RANGE: shift extents at off' >= off up by len.
         * Refuse if extent crosses off (STM_ENOTSUPPORTED).
         * si_size grows by len.
         *
         * R89 P2-2: Linux fallocate(2) refuses with EINVAL when
         * `off >= cur_size` (inserting past EOF is undefined). */
        if (off >= cur_size) { s = STM_EINVAL; goto falloc_out; }
        if (cur_size > STM_FS_FILE_MAX || len > STM_FS_FILE_MAX - cur_size) {
            s = STM_EOVERFLOW; goto falloc_out;
        }
        bool torn = false, moved = false;
        s = stm_extent_shift_range_keys(eidx, dataset_id, ino,
                                             off, (int64_t)len, &torn,
                                             &moved);
        /* A shift that lost a record: nothing may commit it. */
        if (torn) fs_mark_wedged_locked(fs);
        if (s == STM_OK) {
            fs_step_gap(fs, dataset_id, ino);
            iv.si_size = stm_store_le64(cur_size + len);
            fs_stamp_mtime_ctime_now(&iv);
            s = fs_data_iset_locked(fs, iidx_pin, dataset_id, ino, &iv,
                                    moved);
        }
    } else if (zero_r) {
        /* ZERO_RANGE: punch via stm_sync_punch_range (R89 P0-4
         * paddr-routing fix) + (if !keep_size and would_grow) bump
         * si_size. */
        bool punched = false;
        s = stm_sync_punch_range(fs->sync, dataset_id, ino, off, len,
                                 &punched);
        if (s == STM_OK) {
            fs_step_gap(fs, dataset_id, ino);
            if (!keep_size && (off + len) > cur_size) {
                iv.si_size = stm_store_le64(off + len);
            }
            fs_stamp_mtime_ctime_now(&iv);
            s = fs_data_iset_locked(fs, iidx_pin, dataset_id, ino, &iv,
                                    punched);
        }
    } else if (unshare) {
        /* UNSHARE_RANGE: composes via stm_fs_promote_to_hot —
         * promote_to_hot promotes EVERY COLD extent at the ino
         * (broader than POSIX requires for a partial range, but
         * correct + conservative). Drop pin + SH BEFORE chaining
         * since stm_fs_promote_to_hot takes both fresh. Promotion moves
         * extents between tiers without changing a byte, so it needs no
         * identity: run on a successor, it changes nothing it can see. */
        stm_inode_unpin(iidx_pin, h_falloc);
        fs_txn_unlock_global(fs, &tx);
        stm_status ps = stm_fs_promote_to_hot(fs, dataset_id, ino);
        /* STM_ENOENT is "no COLD extents to promote" — already
         * unshared, return OK. */
        if (ps == STM_ENOENT) return STM_OK;
        return ps;
    } else {
        /* Default preallocate (flags == 0 OR flags == KEEP_SIZE).
         * MVP: stratum is sparse-by-construction so "preallocate"
         * is a metadata-only op. Bump si_size to off+len if not
         * KEEP_SIZE and extending. */
        s = STM_OK;
        if (!keep_size) {
            if ((off + len) > cur_size) {
                iv.si_size = stm_store_le64(off + len);
                fs_stamp_mtime_ctime_now(&iv);
                s = fs_data_iset_locked(fs, iidx_pin, dataset_id, ino, &iv,
                                        false);
            }
        }
    }

falloc_out:
    stm_inode_unpin(iidx_pin, h_falloc);
    fs_txn_unlock_global(fs, &tx);
    return s;
}

/* ========================================================================= */
/* P8-POSIX-7d: advisory locks — flock(2) + fcntl(2) F_OFD_SETLK shape.       */
/* ========================================================================= */

/* Drift guards: STM_FS_LOCK_* in fs.h must match STM_LOCK_* in
 * locks.h numerically so callers can pass the fs.h alias straight
 * through. */
_Static_assert(STM_FS_LOCK_SHARED    == STM_LOCK_SHARED,
               "STM_FS_LOCK_SHARED drift");
_Static_assert(STM_FS_LOCK_EXCLUSIVE == STM_LOCK_EXCLUSIVE,
               "STM_FS_LOCK_EXCLUSIVE drift");

/* R90 P1-1 fix: every lock wrapper HOLDS fs->lock through the
 * inner stm_lock_* call. The earlier "drop fs->lock before
 * delegating" posture created a UAF window vs concurrent
 * stm_fs_unmount (which holds fs->lock through stm_lock_table_close
 * + free(fs)). Holding fs->lock serializes lock-table ops behind
 * other fs ops, which is the same posture every other v2 fs API
 * uses (stm_fs_reserve / stm_fs_lookup / etc). The lock-table's
 * own internal mutex is then a fast path under fs->lock — its
 * primary purpose post-fix is to guard the records[] array
 * against the (admittedly now-impossible) concurrent caller. */

static stm_status fs_lock(stm_fs *fs,
                          uint64_t dataset_id, uint64_t ino,
                          const uint64_t *gen,
                          uint64_t owner_id, uint64_t client, uint8_t type,
                          uint64_t off, uint64_t len)
{
    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    /* 9.7-impl-5 R166 P2-2: advisory locks on snap-view inodes have
     * no semantic meaning — the snap is frozen. Refuse STM_EROFS. */
    if (fs_ino_is_synth(ino)) return STM_EROFS;

    /* The record names the incarnation live under EX, so it can never
     * refuse a successor on the same ino, whatever frees this one (an
     * unlink drops it at once; a rollback leaves it inert until its
     * owner closes). */
    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_READ(fs);
    uint64_t live_gen = 0;
    stm_status s = fs_live_gen_locked(fs, dataset_id, ino, gen, &live_gen);
    if (s == STM_OK)
        s = stm_lock_acquire_as(fs->locks, dataset_id, ino, live_gen,
                                owner_id, client, type, off, len);
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_unlock(stm_fs *fs,
                                uint64_t dataset_id, uint64_t ino,
                                uint64_t owner_id,
                                uint64_t off, uint64_t len)
{
    if (!fs) return STM_EINVAL;
    /* 9.7-impl-5 R166 P2-2: symmetric to lock — synth ino refusal. */
    if (fs_ino_is_synth(ino)) return STM_EROFS;

    stm_rwlock_wrlock(&fs->global);
    FS_GUARD_READ(fs);
    stm_status s = stm_lock_release(fs->locks, dataset_id, ino,
                                          owner_id, off, len);
    stm_rwlock_unlock(&fs->global);
    return s;
}

static stm_status fs_lock_test(stm_fs *fs,
                               uint64_t dataset_id, uint64_t ino,
                               const uint64_t *gen,
                               uint64_t owner_id, uint8_t type,
                               uint64_t off, uint64_t len,
                               bool *out_would_grant,
                               stm_lock_conflict *out_conflict)
{
    /* Uniform out-param zero-init contract. */
    if (out_would_grant) *out_would_grant = false;
    if (out_conflict) memset(out_conflict, 0, sizeof *out_conflict);
    if (!fs || !out_would_grant) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    /* 9.7-impl-5 R166 P2-2: synth ino lock-test is meaningless. The
     * RO probe semantically is "would acquire succeed?" — and acquire
     * itself refuses STM_EROFS — so probe surfaces STM_EROFS too for
     * symmetry. */
    if (fs_ino_is_synth(ino)) return STM_EROFS;

    /* 9.8-LF-3c: stm_lock_test takes its own internal mutex; safe to
     * call without holding fs->global. fs->locks is set at mount + never
     * reassigned. Records name an incarnation, so the answer is about
     * the one read here even if it is freed meanwhile. */
    FS_GUARD_READ_LOCKLESS(fs);
    struct stm_inode_value iv;
    stm_status s = stm_fs_stat(fs, dataset_id, ino, &iv);
    if (s != STM_OK) return fs_gen_status(s, gen);
    if (!fs_gen_matches(&iv, gen)) return STM_ESTALE;
    return stm_lock_test(fs->locks, dataset_id, ino, stm_load_le64(iv.si_gen),
                            owner_id, type, off, len,
                            out_would_grant, out_conflict);
}

stm_status stm_fs_release_lock_owner(stm_fs *fs, uint64_t owner_id)
{
    if (!fs) return STM_EINVAL;

    /* (R92 P2-2) Lock release is RAM-only cleanup with no fs-durability
     * implications; tolerate wedged + RO state. The previous
     * FS_GUARD_READ gate refused on wedged, which silently dropped
     * lock-cleanup-on-clunk in the wedged window — DoS shape (lock-
     * table grows unbounded as long as the wedged fs stays mounted).
     * Take the lock to serialize against unmount, then release without
     * the wedge guard. */
    stm_rwlock_wrlock(&fs->global);
    stm_status s = stm_lock_release_owner(fs->locks, owner_id);
    stm_rwlock_unlock(&fs->global);
    return s;
}

stm_status stm_fs_lock_count(stm_fs *fs, size_t *out_count)
{
    if (out_count) *out_count = 0;
    if (!fs || !out_count) return STM_EINVAL;

    /* 9.8-LF-3c: stm_lock_count takes its own internal mutex. */
    FS_GUARD_READ_LOCKLESS(fs);
    return stm_lock_count(fs->locks, out_count);
}

/* ========================================================================= */
/* Public entry points: in-process callers act on whatever inode the number   */
/* names; the *_if_gen twins act only on the caller's incarnation.           */
/* ========================================================================= */

/* Do `op`, again as long as the pool has no room for it and the sweep of
 * dataset `ds` makes some (fs_sweep_after). Each such op answers
 * STM_ENOSPC before it has changed anything, or having done only what its
 * next try finds done. */
#define FS_RETURN_SWEPT(fs, ds, op) do {                                   \
        stm_status swept_;                                                 \
        FS_SWEPT(fs, ds, swept_, op, swept_ == STM_ENOSPC);                \
        return swept_;                                                     \
    } while (0)

/* A write with no room left at all may find some in what a crash left
 * (fs_sweep_after). */
static stm_status fs_write(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           const uint64_t *gen, bool append,
                           uint64_t off, const void *buf, size_t len,
                           size_t *out_written)
{
    stm_status s;
    FS_SWEPT(fs, dataset_id, s,
             fs_write_once(fs, dataset_id, ino, gen, append, off, buf, len,
                           out_written),
             s == STM_ENOSPC && *out_written == 0u);
    return s;
}

stm_status stm_fs_write(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                        uint64_t off, const void *buf, size_t len)
{
    size_t wrote = 0;
    return fs_write(fs, dataset_id, ino, NULL, false, off, buf, len, &wrote);
}

stm_status stm_fs_write_if_gen(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                               uint64_t gen,
                               uint64_t off, const void *buf, size_t len)
{
    size_t wrote = 0;
    return fs_write(fs, dataset_id, ino, &gen, false, off, buf, len, &wrote);
}

/* An error after some bytes landed is a short write, and so is a write
 * that passes the largest file size: it writes the part below it. Once the
 * fs is wedged it takes no further op, so the error stands and no count is
 * reported, even where a reclaim's commit took the prefix first. */
static stm_status fs_pwrite(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                            const uint64_t *gen, bool append, uint64_t off,
                            const void *buf, size_t len, size_t *out_written)
{
    if (!out_written) return STM_EINVAL;
    if (off < STM_FS_FILE_MAX && (uint64_t)len > STM_FS_FILE_MAX - off)
        len = (size_t)(STM_FS_FILE_MAX - off);
    stm_status s = fs_write(fs, dataset_id, ino, gen, append, off, buf, len,
                            out_written);
    if (s == STM_OK || *out_written == 0u) return s;
    if (atomic_load_explicit(&fs->wedged, memory_order_acquire)) {
        *out_written = 0;
        return s;
    }
    return STM_OK;
}

stm_status stm_fs_pwrite(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                         uint64_t off, const void *buf, size_t len,
                         size_t *out_written)
{
    return fs_pwrite(fs, dataset_id, ino, NULL, false, off, buf, len, out_written);
}

stm_status stm_fs_pwrite_if_gen(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                                uint64_t gen, uint64_t off, const void *buf,
                                size_t len, size_t *out_written)
{
    return fs_pwrite(fs, dataset_id, ino, &gen, false, off, buf, len, out_written);
}

stm_status stm_fs_append_if_gen(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                                uint64_t gen, const void *buf, size_t len,
                                size_t *out_written)
{
    return fs_pwrite(fs, dataset_id, ino, &gen, true, 0u, buf, len, out_written);
}

stm_status stm_fs_truncate(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           uint64_t new_size)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_truncate(fs, dataset_id, ino, NULL, new_size));
}

stm_status stm_fs_truncate_if_gen(stm_fs *fs, uint64_t dataset_id,
                                  uint64_t ino, uint64_t gen,
                                  uint64_t new_size)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_truncate(fs, dataset_id, ino, &gen, new_size));
}

stm_status stm_fs_chmod(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                        uint32_t mode)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_chmod(fs, dataset_id, ino, NULL, mode));
}

stm_status stm_fs_chmod_if_gen(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                               uint64_t gen, uint32_t mode)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_chmod(fs, dataset_id, ino, &gen, mode));
}

stm_status stm_fs_chown(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                        uint32_t uid, uint32_t gid)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_chown(fs, dataset_id, ino, NULL, uid, gid));
}

stm_status stm_fs_chown_if_gen(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                               uint64_t gen, uint32_t uid, uint32_t gid)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_chown(fs, dataset_id, ino, &gen, uid, gid));
}

stm_status stm_fs_utimens(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                          uint64_t atime_sec, uint32_t atime_nsec,
                          uint64_t mtime_sec, uint32_t mtime_nsec,
                          uint64_t ctime_sec, uint32_t ctime_nsec)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_utimens(fs, dataset_id, ino, NULL, atime_sec, atime_nsec,
                   mtime_sec, mtime_nsec, ctime_sec, ctime_nsec));
}

stm_status stm_fs_utimens_if_gen(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t ino, uint64_t gen,
                                 uint64_t atime_sec, uint32_t atime_nsec,
                                 uint64_t mtime_sec, uint32_t mtime_nsec,
                                 uint64_t ctime_sec, uint32_t ctime_nsec)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_utimens(fs, dataset_id, ino, &gen, atime_sec, atime_nsec,
                   mtime_sec, mtime_nsec, ctime_sec, ctime_nsec));
}

stm_status stm_fs_setxattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           const uint8_t *name, uint8_t name_len,
                           const uint8_t *value, uint32_t value_len,
                           uint32_t flags, bool *out_replaced)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_setxattr(fs, dataset_id, ino, NULL, name, name_len,
                    value, value_len, flags, out_replaced));
}

stm_status stm_fs_setxattr_if_gen(stm_fs *fs, uint64_t dataset_id,
                                  uint64_t ino, uint64_t gen,
                                  const uint8_t *name, uint8_t name_len,
                                  const uint8_t *value, uint32_t value_len,
                                  uint32_t flags, bool *out_replaced)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_setxattr(fs, dataset_id, ino, &gen, name, name_len,
                    value, value_len, flags, out_replaced));
}

stm_status stm_fs_fallocate(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                            uint64_t off, uint64_t len, uint32_t flags)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_fallocate(fs, dataset_id, ino, NULL, off, len, flags));
}

stm_status stm_fs_fallocate_if_gen(stm_fs *fs, uint64_t dataset_id,
                                   uint64_t ino, uint64_t gen,
                                   uint64_t off, uint64_t len, uint32_t flags)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_fallocate(fs, dataset_id, ino, &gen, off, len, flags));
}

stm_status stm_fs_lock(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                       uint64_t owner_id, uint8_t type,
                       uint64_t off, uint64_t len)
{
    return fs_lock(fs, dataset_id, ino, NULL, owner_id, 0u, type, off, len);
}

stm_status stm_fs_lock_if_gen(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              uint64_t gen, uint64_t owner_id,
                              uint64_t client, uint8_t type,
                              uint64_t off, uint64_t len)
{
    return fs_lock(fs, dataset_id, ino, &gen, owner_id, client, type, off, len);
}

stm_status stm_fs_lock_test(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                            uint64_t owner_id, uint8_t type,
                            uint64_t off, uint64_t len,
                            bool *out_would_grant,
                            stm_lock_conflict *out_conflict)
{
    return fs_lock_test(fs, dataset_id, ino, NULL, owner_id, type, off, len,
                        out_would_grant, out_conflict);
}

stm_status stm_fs_lock_test_if_gen(stm_fs *fs, uint64_t dataset_id,
                                   uint64_t ino, uint64_t gen,
                                   uint64_t owner_id, uint8_t type,
                                   uint64_t off, uint64_t len,
                                   bool *out_would_grant,
                                   stm_lock_conflict *out_conflict)
{
    return fs_lock_test(fs, dataset_id, ino, &gen, owner_id, type, off, len,
                        out_would_grant, out_conflict);
}

stm_status stm_fs_read(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                       uint64_t off, void *buf, size_t len, size_t *out_read)
{
    return fs_read(fs, dataset_id, ino, NULL, off, buf, len, out_read);
}

stm_status stm_fs_read_if_gen(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              uint64_t gen,
                              uint64_t off, void *buf, size_t len,
                              size_t *out_read)
{
    return fs_read(fs, dataset_id, ino, &gen, off, buf, len, out_read);
}

stm_status stm_fs_lookup(stm_fs *fs, uint64_t dataset_id,
                         uint64_t parent_ino,
                         const uint8_t *name, uint8_t name_len,
                         uint64_t *out_child_ino)
{
    return fs_lookup(fs, dataset_id, parent_ino, NULL, name, name_len,
                     out_child_ino, NULL);
}

stm_status stm_fs_lookup_if_gen(stm_fs *fs, uint64_t dataset_id,
                                uint64_t parent_ino, uint64_t gen,
                                const uint8_t *name, uint8_t name_len,
                                uint64_t *out_child_ino,
                                struct stm_inode_value *out_child_iv)
{
    return fs_lookup(fs, dataset_id, parent_ino, &gen, name, name_len,
                     out_child_ino, out_child_iv);
}

stm_status stm_fs_readlink(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           uint8_t *target_buf, size_t target_max,
                           size_t *out_len)
{
    return fs_readlink(fs, dataset_id, ino, NULL, target_buf, target_max,
                       out_len);
}

stm_status stm_fs_readlink_if_gen(stm_fs *fs, uint64_t dataset_id,
                                  uint64_t ino, uint64_t gen,
                                  uint8_t *target_buf, size_t target_max,
                                  size_t *out_len)
{
    return fs_readlink(fs, dataset_id, ino, &gen, target_buf, target_max,
                       out_len);
}

stm_status stm_fs_readdir(stm_fs *fs, uint64_t dataset_id,
                          uint64_t dir_ino, uint64_t parent_ino,
                          uint32_t flags, uint64_t *cursor,
                          stm_fs_dirent_entry *out_entries,
                          size_t max_entries, size_t *out_returned)
{
    return fs_readdir(fs, dataset_id, dir_ino, NULL, parent_ino, flags,
                      cursor, out_entries, max_entries, out_returned);
}

stm_status stm_fs_readdir_if_gen(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t dir_ino, uint64_t gen,
                                 uint64_t parent_ino,
                                 uint32_t flags, uint64_t *cursor,
                                 stm_fs_dirent_entry *out_entries,
                                 size_t max_entries, size_t *out_returned)
{
    return fs_readdir(fs, dataset_id, dir_ino, &gen, parent_ino, flags,
                      cursor, out_entries, max_entries, out_returned);
}

stm_status stm_fs_getxattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                           const uint8_t *name, uint8_t name_len,
                           uint8_t *value_buf, uint32_t value_max,
                           uint32_t *out_size)
{
    return fs_getxattr(fs, dataset_id, ino, NULL, name, name_len,
                       value_buf, value_max, out_size);
}

stm_status stm_fs_getxattr_if_gen(stm_fs *fs, uint64_t dataset_id,
                                  uint64_t ino, uint64_t gen,
                                  const uint8_t *name, uint8_t name_len,
                                  uint8_t *value_buf, uint32_t value_max,
                                  uint32_t *out_size)
{
    return fs_getxattr(fs, dataset_id, ino, &gen, name, name_len,
                       value_buf, value_max, out_size);
}

stm_status stm_fs_listxattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                            uint8_t *name_buf, size_t buf_max,
                            size_t *out_total_len)
{
    return fs_listxattr(fs, dataset_id, ino, NULL, name_buf, buf_max,
                        out_total_len);
}

stm_status stm_fs_listxattr_if_gen(stm_fs *fs, uint64_t dataset_id,
                                   uint64_t ino, uint64_t gen,
                                   uint8_t *name_buf, size_t buf_max,
                                   size_t *out_total_len)
{
    return fs_listxattr(fs, dataset_id, ino, &gen, name_buf, buf_max,
                        out_total_len);
}

stm_status stm_fs_create_file(stm_fs *fs, uint64_t dataset_id,
                              uint64_t parent_ino,
                              const uint8_t *name, uint8_t name_len,
                              uint32_t mode, uint32_t uid, uint32_t gid,
                              uint64_t *out_child_ino)
{
    return fs_create_file(fs, dataset_id, parent_ino, NULL, name, name_len,
                          mode, uid, gid, /*hold_open=*/false, out_child_ino, NULL);
}

stm_status stm_fs_create_file_if_gen(stm_fs *fs, uint64_t dataset_id,
                                     uint64_t parent_ino, uint64_t gen,
                                     const uint8_t *name, uint8_t name_len,
                                     uint32_t mode, uint32_t uid, uint32_t gid,
                                     uint64_t *out_child_ino,
                                     struct stm_inode_value *out_child_iv)
{
    return fs_create_file(fs, dataset_id, parent_ino, &gen, name, name_len,
                          mode, uid, gid, /*hold_open=*/false, out_child_ino,
                          out_child_iv);
}

stm_status stm_fs_create_open_if_gen(stm_fs *fs, uint64_t dataset_id,
                                     uint64_t parent_ino, uint64_t gen,
                                     const uint8_t *name, uint8_t name_len,
                                     uint32_t mode, uint32_t uid, uint32_t gid,
                                     uint64_t *out_child_ino,
                                     struct stm_inode_value *out_child_iv)
{
    return fs_create_file(fs, dataset_id, parent_ino, &gen, name, name_len,
                          mode, uid, gid, /*hold_open=*/true, out_child_ino,
                          out_child_iv);
}

stm_status stm_fs_mkdir(stm_fs *fs, uint64_t dataset_id,
                        uint64_t parent_ino,
                        const uint8_t *name, uint8_t name_len,
                        uint32_t mode, uint32_t uid, uint32_t gid,
                        uint64_t *out_child_ino)
{
    return fs_mkdir(fs, dataset_id, parent_ino, NULL, name, name_len,
                    mode, uid, gid, out_child_ino, NULL);
}

stm_status stm_fs_mkdir_if_gen(stm_fs *fs, uint64_t dataset_id,
                               uint64_t parent_ino, uint64_t gen,
                               const uint8_t *name, uint8_t name_len,
                               uint32_t mode, uint32_t uid, uint32_t gid,
                               uint64_t *out_child_ino,
                               struct stm_inode_value *out_child_iv)
{
    return fs_mkdir(fs, dataset_id, parent_ino, &gen, name, name_len,
                    mode, uid, gid, out_child_ino, out_child_iv);
}

static stm_status fs_symlink(stm_fs *fs, uint64_t dataset_id,
                             uint64_t parent_ino, const uint64_t *gen,
                             const uint8_t *name, uint8_t name_len,
                             const uint8_t *target, uint16_t target_len,
                             uint32_t uid, uint32_t gid,
                             uint64_t *out_child_ino,
                             struct stm_inode_value *out_child_iv)
{
    stm_status s;
    FS_SWEPT(fs, dataset_id, s,
             fs_symlink_once(fs, dataset_id, parent_ino, gen, name, name_len,
                             target, target_len, uid, gid, out_child_ino,
                             out_child_iv),
             fs != NULL);
    return s;
}

stm_status stm_fs_symlink(stm_fs *fs, uint64_t dataset_id,
                          uint64_t parent_ino,
                          const uint8_t *name, uint8_t name_len,
                          const uint8_t *target, uint16_t target_len,
                          uint32_t uid, uint32_t gid,
                          uint64_t *out_child_ino)
{
    return fs_symlink(fs, dataset_id, parent_ino, NULL, name, name_len,
                      target, target_len, uid, gid, out_child_ino, NULL);
}

stm_status stm_fs_symlink_if_gen(stm_fs *fs, uint64_t dataset_id,
                                 uint64_t parent_ino, uint64_t gen,
                                 const uint8_t *name, uint8_t name_len,
                                 const uint8_t *target, uint16_t target_len,
                                 uint32_t uid, uint32_t gid,
                                 uint64_t *out_child_ino,
                                 struct stm_inode_value *out_child_iv)
{
    return fs_symlink(fs, dataset_id, parent_ino, &gen, name, name_len,
                      target, target_len, uid, gid, out_child_ino,
                      out_child_iv);
}

stm_status stm_fs_unlink(stm_fs *fs, uint64_t dataset_id,
                         uint64_t parent_ino,
                         const uint8_t *name, uint8_t name_len)
{
    return fs_unlink(fs, dataset_id, parent_ino, NULL, name, name_len);
}

stm_status stm_fs_unlink_if_gen(stm_fs *fs, uint64_t dataset_id,
                                uint64_t parent_ino, uint64_t gen,
                                const uint8_t *name, uint8_t name_len)
{
    return fs_unlink(fs, dataset_id, parent_ino, &gen, name, name_len);
}

stm_status stm_fs_rmdir(stm_fs *fs, uint64_t dataset_id,
                        uint64_t parent_ino,
                        const uint8_t *name, uint8_t name_len)
{
    return fs_rmdir(fs, dataset_id, parent_ino, NULL, name, name_len);
}

stm_status stm_fs_rmdir_if_gen(stm_fs *fs, uint64_t dataset_id,
                               uint64_t parent_ino, uint64_t gen,
                               const uint8_t *name, uint8_t name_len)
{
    return fs_rmdir(fs, dataset_id, parent_ino, &gen, name, name_len);
}

stm_status stm_fs_link_by_ino(stm_fs *fs, uint64_t dataset_id,
                              uint64_t src_ino, uint64_t dst_parent_ino,
                              const uint8_t *dst_name, uint8_t dst_name_len)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_link_by_ino(fs, dataset_id, src_ino, NULL, dst_parent_ino,
                       NULL, dst_name, dst_name_len));
}

stm_status stm_fs_link_by_ino_if_gen(stm_fs *fs, uint64_t dataset_id,
                                     uint64_t src_ino, uint64_t src_gen,
                                     uint64_t dst_parent_ino,
                                     uint64_t dst_parent_gen,
                                     const uint8_t *dst_name,
                                     uint8_t dst_name_len)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_link_by_ino(fs, dataset_id, src_ino, &src_gen, dst_parent_ino,
                       &dst_parent_gen, dst_name, dst_name_len));
}

stm_status stm_fs_link(stm_fs *fs, uint64_t dataset_id,
                       uint64_t src_parent_ino,
                       const uint8_t *src_name, uint8_t src_name_len,
                       uint64_t dst_parent_ino,
                       const uint8_t *dst_name, uint8_t dst_name_len)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_link(fs, dataset_id, src_parent_ino, src_name, src_name_len,
                dst_parent_ino, dst_name, dst_name_len));
}

stm_status stm_fs_create_anon(stm_fs *fs, uint64_t dataset_id,
                              uint32_t mode, uint32_t uid, uint32_t gid,
                              uint64_t *out_child_ino)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_create_anon(fs, dataset_id, mode, uid, gid, out_child_ino));
}

stm_status stm_fs_linkat_anon(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              uint64_t parent_ino,
                              const uint8_t *name, uint8_t name_len)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_linkat_anon(fs, dataset_id, ino, parent_ino, name, name_len));
}

stm_status stm_fs_unlink_anon(stm_fs *fs, uint64_t dataset_id, uint64_t ino)
{
    FS_RETURN_SWEPT(fs, dataset_id, fs_unlink_anon(fs, dataset_id, ino));
}

stm_status stm_fs_add_seals(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                            uint32_t seals)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_add_seals(fs, dataset_id, ino, seals));
}

stm_status stm_fs_removexattr(stm_fs *fs, uint64_t dataset_id, uint64_t ino,
                              const uint8_t *name, uint8_t name_len)
{
    FS_RETURN_SWEPT(fs, dataset_id,
        fs_removexattr(fs, dataset_id, ino, name, name_len));
}

static stm_status fs_rename(stm_fs *fs, uint64_t dataset_id,
                            uint64_t src_parent_ino,
                            const uint64_t *gen_src_dir,
                            const uint8_t *src_name, uint8_t src_name_len,
                            uint64_t dst_parent_ino,
                            const uint64_t *gen_dst_dir,
                            const uint8_t *dst_name, uint8_t dst_name_len,
                            uint32_t flags)
{
    stm_status s;
    uint64_t big = 0;
    FS_SWEPT(fs, dataset_id, s,
             fs_rename_once(fs, dataset_id, src_parent_ino, gen_src_dir,
                            src_name, src_name_len, dst_parent_ino,
                            gen_dst_dir, dst_name, dst_name_len, flags, &big),
             fs != NULL);
    if (s == STM_OK && big != 0u) (void)fs_free_left(fs, dataset_id, big);
    return s;
}

stm_status stm_fs_rename(stm_fs *fs, uint64_t dataset_id,
                         uint64_t src_parent_ino,
                         const uint8_t *src_name, uint8_t src_name_len,
                         uint64_t dst_parent_ino,
                         const uint8_t *dst_name, uint8_t dst_name_len,
                         uint32_t flags)
{
    return fs_rename(fs, dataset_id, src_parent_ino, NULL,
                     src_name, src_name_len, dst_parent_ino, NULL,
                     dst_name, dst_name_len, flags);
}

stm_status stm_fs_rename_if_gen(stm_fs *fs, uint64_t dataset_id,
                                uint64_t src_parent_ino,
                                uint64_t src_parent_gen,
                                const uint8_t *src_name, uint8_t src_name_len,
                                uint64_t dst_parent_ino,
                                uint64_t dst_parent_gen,
                                const uint8_t *dst_name, uint8_t dst_name_len,
                                uint32_t flags)
{
    return fs_rename(fs, dataset_id, src_parent_ino, &src_parent_gen,
                     src_name, src_name_len, dst_parent_ino, &dst_parent_gen,
                     dst_name, dst_name_len, flags);
}

stm_status stm_fs_reflink(stm_fs *fs,
                          uint64_t src_dataset_id, uint64_t src_ino,
                          uint64_t dst_dataset_id, uint64_t dst_ino)
{
    FS_RETURN_SWEPT(fs, dst_dataset_id,
        fs_reflink(fs, src_dataset_id, src_ino, NULL,
                   dst_dataset_id, dst_ino, NULL));
}

stm_status stm_fs_reflink_if_gen(stm_fs *fs,
                                 uint64_t src_dataset_id, uint64_t src_ino,
                                 uint64_t src_gen,
                                 uint64_t dst_dataset_id, uint64_t dst_ino,
                                 uint64_t dst_gen)
{
    FS_RETURN_SWEPT(fs, dst_dataset_id,
        fs_reflink(fs, src_dataset_id, src_ino, &src_gen,
                   dst_dataset_id, dst_ino, &dst_gen));
}

stm_status stm_fs_copy_file_range(stm_fs *fs,
                                  uint64_t src_dataset_id, uint64_t src_ino,
                                  uint64_t src_off,
                                  uint64_t dst_dataset_id, uint64_t dst_ino,
                                  uint64_t dst_off,
                                  uint64_t len,
                                  uint64_t *out_copied)
{
    FS_RETURN_SWEPT(fs, dst_dataset_id,
        fs_copy_file_range(fs, src_dataset_id, src_ino, src_off,
                           dst_dataset_id, dst_ino, dst_off, len,
                           out_copied));
}

/* ========================================================================= */
/* P8-POSIX-7e: posix_fadvise(2) pass-through.                                */
/* ========================================================================= */

/* Drift guard between the public STM_FS_FADV_* constants and Linux's
 * POSIX_FADV_* values. They are numerically identical so a binding
 * layer (9P/FUSE) can pass the kernel's advice through untranslated.
 * See `man 2 posix_fadvise` — values are stable since Linux 2.5.60. */
_Static_assert(STM_FS_FADV_NORMAL     == 0u, "POSIX_FADV_NORMAL drift");
_Static_assert(STM_FS_FADV_RANDOM     == 1u, "POSIX_FADV_RANDOM drift");
_Static_assert(STM_FS_FADV_SEQUENTIAL == 2u, "POSIX_FADV_SEQUENTIAL drift");
_Static_assert(STM_FS_FADV_WILLNEED   == 3u, "POSIX_FADV_WILLNEED drift");
_Static_assert(STM_FS_FADV_DONTNEED   == 4u, "POSIX_FADV_DONTNEED drift");
_Static_assert(STM_FS_FADV_NOREUSE    == 5u, "POSIX_FADV_NOREUSE drift");

stm_status stm_fs_fadvise(stm_fs *fs,
                                  uint64_t dataset_id, uint64_t ino,
                                  uint64_t off, uint64_t len,
                                  uint32_t advice)
{
    (void)off;
    (void)len;

    if (!fs) return STM_EINVAL;
    FS_GUARD_DATASET_SERVES(fs, dataset_id);
    if (dataset_id == 0u || ino == 0u) return STM_EINVAL;

    switch (advice) {
    case STM_FS_FADV_NORMAL:
    case STM_FS_FADV_RANDOM:
    case STM_FS_FADV_SEQUENTIAL:
    case STM_FS_FADV_WILLNEED:
    case STM_FS_FADV_DONTNEED:
    case STM_FS_FADV_NOREUSE:
        break;
    default:
        return STM_EINVAL;
    }

    /* 9.8-LF-3: wedged check is now lockless via atomic acquire-load.
     * No EBR enter needed — this function does not descend any engine
     * (the WILLNEED / DONTNEED delegates take their own EX locks).
     * RO mounts pass — the delegate's own FS_GUARD_WRITE refuses with
     * STM_EROFS, which we SWALLOW (advisory). */
    FS_GUARD_READ_LOCKLESS(fs);

    /* Drop fs->lock BEFORE delegating — stm_fs_promote_to_hot /
     * stm_fs_migrate_to_cold take fs->lock + FS_GUARD_WRITE themselves;
     * holding it nested would deadlock.
     *
     * R87 P3-5 acknowledgment: the swallow contract intentionally
     * masks every inner status (STM_ENOENT for all-HOT inos on
     * WILLNEED, STM_EROFS on RO mounts, STM_EBADTAG/STM_EIO on
     * per-extent corruption, STM_ENOSPC on cold-tier exhaustion,
     * STM_EWEDGED if the FS becomes wedged after the front-check
     * unlock). No fault-injection test pins this — the dispatch
     * shape is a self-evident `(void)rc` discard, not a status-
     * dependent branch — but a future refactor that introduces
     * status-dependent behavior here MUST land with a fault-
     * injection regression test that pins the swallow surface. */
    switch (advice) {
    case STM_FS_FADV_WILLNEED: {
        stm_status rc = stm_fs_promote_to_hot(fs, dataset_id, ino);
        (void)rc;  /* advisory — swallow per POSIX posix_fadvise(2) */
        return STM_OK;
    }
    case STM_FS_FADV_DONTNEED: {
        stm_status rc = stm_fs_migrate_to_cold(fs, dataset_id, ino);
        (void)rc;  /* advisory — swallow */
        return STM_OK;
    }
    default:
        /* NORMAL / RANDOM / SEQUENTIAL / NOREUSE — no-op. Stratum has
         * no userspace page cache to bias by access pattern. */
        return STM_OK;
    }
}

/* ========================================================================= */
/* Inspection + control.                                                      */
/* ========================================================================= */

stm_status stm_fs_stats_get(const stm_fs *fs, stm_fs_stats *out)
{
    if (!fs || !out) return STM_EINVAL;

    /* R7e-P2-3: zero *out so an early error leaves the caller's
     * buffer deterministic, not partially-populated. */
    memset(out, 0, sizeof *out);

    /* Wedged-OK, and waits for no commit: fs->sync and fs->alloc are fixed
     * for the mount, and the sync's info and the allocator's stats are
     * published copies, each of one moment. */
    stm_sync_info sinfo;
    stm_status s = stm_sync_info_get(fs->sync, &sinfo);
    if (s != STM_OK) return s;

    stm_alloc_stats astats;
    s = stm_alloc_stats_get(fs->alloc, &astats);
    if (s != STM_OK) return s;

    out->data_total_blocks     = astats.data_total_blocks;
    out->data_allocated_blocks = astats.data_allocated_blocks;
    out->data_pending_blocks   = astats.data_pending_blocks;
    out->data_free_blocks      = astats.data_free_blocks;
    out->n_allocated_ranges    = astats.n_allocated_ranges;
    out->data_dirty_reserved_blocks = astats.data_dirty_reserved_blocks;
    out->data_avail_blocks          = astats.data_avail_blocks;

    out->current_gen       = sinfo.current_gen;
    out->alloc_root_paddr  = sinfo.alloc_root_paddr;

    /* Acquire-load for wedged/read_only pairs with the release-store
     * in stm_fs_mark_wedged + the EX-held flips in unmount paths. */
    out->read_only = atomic_load_explicit(&fs->read_only, memory_order_acquire);
    out->wedged    = atomic_load_explicit(&fs->wedged, memory_order_acquire);
    stm_snapshot_index_lists_stats(stm_sync_snapshot_index(fs->sync),
                                   &out->lists);
    out->cipher = stm_sync_cipher(fs->sync);

    return STM_OK;
}

void stm_fs_mark_wedged(stm_fs *fs)
{
    if (!fs) return;
    /* 9.8-LF-3: hold fs->global EX to serialise with other writers (e.g.,
     * a concurrent unmount), AND release-store the atomic flag so 9.8
     * wait-free readers (which check this WITHOUT taking fs->global)
     * synchronise via acquire-load. EX excludes other writers; the atomic
     * provides the reader-side pairing. */
    stm_rwlock_wrlock(&fs->global);
    fs_mark_wedged_locked(fs);
    stm_rwlock_unlock(&fs->global);
}

stm_status stm_fs_verify(const stm_fs *fs)
{
    if (!fs) return STM_EINVAL;
    /* 9.8-LF-3c: side-effect-free + wedged-OK. fs->alloc is immutable
     * post-mount and stm_alloc_verify takes the allocator's internal
     * mutex. No fs->global needed. */
    return stm_alloc_verify(fs->alloc);
}

/* ========================================================================= */
/* Test-only accessors.                                                       */
/* ========================================================================= */

/* Chunk 8: exposed to the crash-injection fuzzer. The caller must
 * not retain the pointer across stm_fs_unmount. */
stm_bdev *stm_fs_bdev_for_test(stm_fs *fs)
{
    return fs ? fs->bdev : NULL;
}

/* P7-4: tests that drive the snapshot/dataset/extent indices need
 * the sync handle. Same lifetime contract as the bdev accessor. */
stm_sync *stm_fs_sync_for_test(stm_fs *fs)
{
    return fs ? fs->sync : NULL;
}

/* TLY-A1 (R137 P2-2 close): zero the on-disk ub_pool_serial in every
 * committed slot at `path`, recomputing each slot's BLAKE3 csum so
 * the on-disk image still validates at mount. Used to fabricate the
 * "unbound pool" back-compat carve-out — production format-time
 * always CSPRNG-fills, so there's no other way to test the
 * (disk_zero && exp_zero) success path in the §3.3 matrix.
 *
 * Walks STM_LABELS_PER_DEVICE × STM_UB_SLOTS_PER_LABEL slots. Skips
 * the mirror slot (consistent with stm_sb_mount_scan). Slots that
 * fail to decode (blank / wrong-version / corrupt) are left alone —
 * we only rewrite slots that currently hold a valid UB. */
stm_status stm_fs_test_clear_pool_serial(const char *path)
{
    if (!path) return STM_EINVAL;
    stm_bdev_open_opts bopts = stm_bdev_open_opts_default();
    bopts.read_only = false;
    stm_bdev *d = NULL;
    stm_status s = stm_bdev_open(path, &bopts, &d);
    if (s != STM_OK) return s;

    for (uint32_t lbl = 0; lbl < STM_LABELS_PER_DEVICE; lbl++) {
        for (uint32_t slot = 0; slot < STM_UB_SLOTS_PER_LABEL; slot++) {
            stm_uberblock ub;
            stm_status rs = stm_sb_label_read(d, lbl, slot, &ub);
            if (rs == STM_ENOENT || rs == STM_EBADVERSION ||
                rs == STM_ECORRUPT) {
                continue;  /* blank / wrong-version / corrupt — skip. */
            }
            if (rs != STM_OK) {
                stm_bdev_close(d);
                return rs;
            }
            memset(ub.ub_pool_serial, 0, 16);
            /* stm_sb_label_write re-encodes (recomputes the csum)
             * before issuing the bdev write, so the on-disk slot
             * stays csum-valid after the field is zeroed. */
            rs = stm_sb_label_write(d, lbl, slot, &ub);
            if (rs != STM_OK) {
                stm_bdev_close(d);
                return rs;
            }
        }
    }

    stm_bdev_close(d);
    return STM_OK;
}

/* S5-PRE-A: production-shape pool accessor. Borrowed pointer, same
 * lifetime as the fs handle (set at mount, never rebound). Daemon
 * code (stratumd) uses this to call stm_ctl_attach_pool against the
 * /ctl/ instance it surfaces over the wire. */
stm_pool *stm_fs_pool(stm_fs *fs)
{
    return fs ? fs->pool : NULL;
}

/* S5-PRE-A: production-shape sync accessor. Counterpart to
 * stm_fs_sync_for_test. Daemon code uses this to construct a
 * sibling stm_scrub against the fs's sync handle for surface at
 * /ctl/pools/<uuid>/scrub. */
stm_sync *stm_fs_sync(stm_fs *fs)
{
    return fs ? fs->sync : NULL;
}

void stm_fs_pool_serial(stm_fs *fs, uint8_t out[16])
{
    /* TLY-A1 (R137 P3-2 close): public surface delegating to the
     * sync-level accessor. NULL fs/out are no-ops. */
    if (!fs || !out) return;
    stm_sync_pool_serial(fs->sync, out);
}
