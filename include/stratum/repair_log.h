/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Repair-log sub-tree (Phase 7 chunk P7-15, ARCH §7.15.4).
 *
 *   see ARCHITECTURE §7.15.4 for the design intent — every scrub-
 *   driven replica rewrite emits a log entry (timestamp, paddr,
 *   corruption type, redundancy source, verification result) so
 *   admins can review repair activity and infer imminent hardware
 *   failure.
 *   see specs/bptr.tla `LogIntegrity` invariant for the formal
 *   shape: "every emitted log entry corresponds to a rewrite that
 *   actually landed and carries the picked source's index."
 *
 * The log is append-only: an event is never changed or taken out, and its
 * seq_id, given at the emit, is never given again. In memory it is an array; on
 * the disk is the image of it (tree_image.h), sealed as every tree is, its root
 * in `ub_repair_log_root`.
 *
 * Locked inside.
 */
#ifndef STRATUM_V2_REPAIR_LOG_H
#define STRATUM_V2_REPAIR_LOG_H

#include <stratum/tree_image.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct stm_repair_log_index stm_repair_log_index;

/*
 * Type of corruption detected on the target replica that prompted
 * the rewrite. Maps to bptr.tla's `read_outcome` set, restricted
 * to the rewriting-eligible cases.
 */
typedef enum {
    STM_REPAIR_TYPE_NONE      = 0,
    STM_REPAIR_TYPE_CSUM_FAIL = 1,   /* AEAD/csum mismatch */
    STM_REPAIR_TYPE_IO_ERR    = 2,   /* bdev I/O error */
} stm_repair_type;

/*
 * Outcome of the rewrite + verify cycle. Maps to bptr.tla's
 * `rewrite_outcome` set.
 */
typedef enum {
    STM_REPAIR_RESULT_NONE        = 0,
    STM_REPAIR_RESULT_OK_VERIFIED = 1,   /* rewrite landed + verified */
    STM_REPAIR_RESULT_FAIL        = 2,   /* writeback failed verify */
} stm_repair_result;

/*
 * One logged repair event. `seq_id` is assigned by the index at
 * emit time (monotonic, never recycled — preserves audit-trail
 * semantics across rotations).
 */
typedef struct {
    uint64_t          seq_id;
    uint64_t          timestamp_ns;        /* CLOCK_REALTIME at emit */
    uint64_t          target_paddr;        /* the rewritten paddr */
    uint64_t          source_paddr;        /* the source replica's paddr */
    uint8_t           target_replica_idx;  /* index in extent's replicas[] */
    uint8_t           source_replica_idx;
    stm_repair_type   type;                /* u8 on disk */
    stm_repair_result result;              /* u8 on disk */
    uint8_t           reserved[4];         /* zero on emit; ignored on load */
} stm_repair_log_entry;

/* On-disk value length per entry, under an 8-byte key. */
#define STM_REPAIR_LOG_VAL_LEN  32u

/* The log only grows, so it needs an end, or a device that goes bad would fill
 * the metadata area with it. Past the last event `stm_repair_log_index_emit`
 * answers STM_ERANGE; the scrub's emit is best-effort, and the repair itself
 * lands all the same. */
#define STM_REPAIR_LOG_MAX_ENTRIES  2048u

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

/* An empty log, whose tree is on device 0. `cx` is copied, its key borrowed. */
STM_MUST_USE
stm_status stm_repair_log_index_create(stm_bdev *d, stm_bootstrap *boot,
                                         const stm_btree_crypt_ctx *cx,
                                         stm_repair_log_index **out_rl);

void stm_repair_log_index_close(stm_repair_log_index *rl);

/* ========================================================================= */
/* Persistence.                                                               */
/* ========================================================================= */

/* Read the log at `root` into an empty handle. `next_seq` is what the
 * uberblock beside it names (ub_repair_log_next_seq); one that is not above
 * every event's seq_id is STM_ECORRUPT, as a tree that does not read is. After
 * an error the log is empty. */
STM_MUST_USE
stm_status stm_repair_log_index_load(stm_repair_log_index *rl,
                                       const stm_tree_image_root *root,
                                       uint64_t next_seq);

/* The commit's steps, as stm_tree_image_flush, _finalize, _abort and _keep. The
 * flush answers the counter that belongs to its root as well. */
STM_MUST_USE
stm_status stm_repair_log_index_flush(stm_repair_log_index *rl, uint64_t gen,
                                        stm_tree_image_root *out,
                                        uint64_t *out_next_seq);
STM_MUST_USE
stm_status stm_repair_log_index_finalize(stm_repair_log_index *rl);
void stm_repair_log_index_abort(stm_repair_log_index *rl);
void stm_repair_log_index_keep(stm_repair_log_index *rl, bool durable);

/* For the admission (stm_tree_image_measure). */
STM_MUST_USE
stm_status stm_repair_log_index_measure(stm_repair_log_index *rl,
                                        stm_tree_image_size *out);

/* Whether the log on the disk is this one: stm_tree_image_check, for tests. */
STM_MUST_USE
stm_status stm_repair_log_index_check(stm_repair_log_index *rl, bool *out_same);

/* Each node of the durable tree, for the mount's reconcile (#791). */
STM_MUST_USE
stm_status stm_repair_log_index_reconcile_mark(stm_repair_log_index *rl,
                                                 stm_reconcile_mark_fn fn,
                                                 void *ctx);

/* ========================================================================= */
/* Entry append + read.                                                       */
/* ========================================================================= */

/*
 * Append `entry` to the log. The index assigns a
 * monotonic seq_id (returned via `*out_seq_id`); callers should
 * leave `entry->seq_id` at zero — any pre-set value is overwritten.
 *
 * Validation: `type` and `result` must be in their enum range
 * (else STM_EINVAL). target_replica_idx and source_replica_idx
 * must differ (per bptr.tla's LogIntegrity); equal indices are
 * STM_EINVAL — a rewrite never sources from itself.
 *
 * Persists on next commit.
 */
STM_MUST_USE
stm_status stm_repair_log_index_emit(stm_repair_log_index *rl,
                                       const stm_repair_log_entry *entry,
                                       uint64_t *out_seq_id);

/*
 * Number of entries currently in RAM. Test-facing.
 */
size_t stm_repair_log_index_count(const stm_repair_log_index *rl);

/*
 * Iterate every entry in seq_id order. cb returns 0 to continue,
 * non-zero to stop iteration early. The iter return value is
 * STM_OK on success (or STM_EINVAL on bad args); the cb-side
 * state is the only signal of early termination — the iter
 * itself does not propagate the cb's non-zero return code.
 *
 * **R47 P3-4**: the cb runs while the index's internal mutex is
 * held. The cb MUST NOT call back into any other
 * `stm_repair_log_index_*` API on the same handle — the mutex is
 * PTHREAD_MUTEX_ERRORCHECK so re-entry returns EDEADLK rather
 * than self-deadlocking, but the project's `must_lock` /
 * `must_unlock` helpers swallow that silently and the resulting
 * state is undefined. Symmetric with scrub.h's "callback contract"
 * prohibition on cb re-entry into the scrub API.
 */
typedef int (*stm_repair_log_iter_cb)(const stm_repair_log_entry *e, void *ctx);

STM_MUST_USE
stm_status stm_repair_log_index_iter(const stm_repair_log_index *rl,
                                       stm_repair_log_iter_cb cb, void *ctx);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_REPAIR_LOG_H */
