/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Key-schema sub-tree (Phase 4 chunk P4-4a).
 *
 *   see ARCHITECTURE §7.3 / §7.7.3 for the full design.
 *   see docs/phase4-status.md section P4-4 for implementation plan.
 *   see specs/key_schema.tla for the formal model.
 *
 * What this module does:
 *
 *   - Holds the pool's wrapped dataset keys. Each entry is a
 *     (dataset_id, key_id) → (state, wrapped_blob) mapping.
 *   - In memory it is an array; on the disk is the image of it
 *     (tree_image.h), its root in the uberblock's ub_key_schema header.
 *   - Alone of the pool's trees it lies in the clear: the metadata key that
 *     seals the others is one of its entries. It is Merkle-covered as they
 *     are, and each wrapped key is sealed by stm_hybrid inside its entry, so
 *     no plaintext key material hits disk.
 *
 * Not locked: the sync's lock covers it.
 */
#ifndef STRATUM_V2_KEYSCHEMA_H
#define STRATUM_V2_KEYSCHEMA_H

#include <stratum/tree_image.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct stm_keyschema stm_keyschema;

/* Entry state byte. Matches ARCH §7.7's "CURRENT / RETIRED /
 * PRUNING" set; on-disk encoding is little-endian 1 byte. */
typedef enum {
    STM_KS_STATE_INVALID  = 0,
    STM_KS_STATE_CURRENT  = 1,
    STM_KS_STATE_RETIRED  = 2,
    STM_KS_STATE_PRUNING  = 3,
} stm_keyschema_state;

/* TLY-A3-keyslot: how a slot's wrapped-DEK blob is sealed — the
 * `wrapper_identity` byte carved from the entry-value reserved space
 * (STM_UB_VERSION 26 -> 27). The mount path routes a slot to the
 * right unwrapper by this tag (see docs/thylacine-keyslot-design.md
 * §3). On-disk encoding is a little-endian 1 byte at value offset 2.
 *
 * LEGACY (0) is the back-compat default: a pre-TLY-A3 slot wrote
 * zero into that reserved byte, so a slot read back as LEGACY is one
 * created before the wrapper_identity field existed — the mount path
 * treats it exactly like PASSPHRASE (the keyfile / derived-key path).
 * Decoders MUST accept LEGACY for back-compat; only CORVUS routes
 * through stm_corvus_unwrap. */
typedef enum {
    STM_KS_WRAPPER_LEGACY     = 0,  /* unset — pre-TLY-A3 slot */
    STM_KS_WRAPPER_PASSPHRASE = 1,  /* keyfile / Argon2id derived */
    STM_KS_WRAPPER_JANUS      = 2,  /* janus key agent */
    STM_KS_WRAPPER_CORVUS     = 3,  /* corvus key agent (TLY-A3) */
} stm_keyschema_wrapper;

/* Maximum wrapped-blob size we support per entry. Sized for the
 * PQ-hybrid wrap of a 32-byte dek: 32 + STM_HYBRID_WRAP_OVERHEAD
 * (1160) = 1192 bytes. Round up to give a little future headroom. */
#define STM_KEYSCHEMA_WRAPPED_MAX   1280u

/* TLY-A3-keyslot-wrap: max corvus dataset-path bytes a CORVUS slot
 * records. The path is corvus's stable AEAD-AD-bound identity for the
 * dataset (STRATUM-API-V1.md §5.10) — the mount-time UNWRAP sends it
 * back. Matches STM_CORVUS_DATASET_MAX. A CORVUS slot MUST carry a
 * non-empty path; a non-CORVUS slot MUST carry a zero-length path. */
#define STM_KEYSCHEMA_CORVUS_PATH_MAX  255u

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

/* An empty schema, whose tree is on device 0. */
STM_MUST_USE
stm_status stm_keyschema_create(stm_bdev *d, stm_bootstrap *boot,
                                  stm_keyschema **out_ks);

void stm_keyschema_close(stm_keyschema *ks);

/* ========================================================================= */
/* Persistence.                                                               */
/* ========================================================================= */

/* Read the schema at `root` into an empty handle. A tree that does not read, or
 * holds anything but entries, is STM_ECORRUPT; after an error the schema is
 * empty. */
STM_MUST_USE
stm_status stm_keyschema_load(stm_keyschema *ks, const stm_tree_image_root *root);

/* The commit's steps, as stm_tree_image_flush, _finalize, _abort and _keep. */
STM_MUST_USE
stm_status stm_keyschema_flush(stm_keyschema *ks, uint64_t gen,
                                 stm_tree_image_root *out);
STM_MUST_USE
stm_status stm_keyschema_finalize(stm_keyschema *ks);
void stm_keyschema_abort(stm_keyschema *ks);
void stm_keyschema_keep(stm_keyschema *ks, bool durable);

/* Whether the schema on the disk is this one: stm_tree_image_check, for
 * tests. */
STM_MUST_USE
stm_status stm_keyschema_check(stm_keyschema *ks, bool *out_same);

/* For the admission (stm_tree_image_measure). */
STM_MUST_USE
stm_status stm_keyschema_measure(stm_keyschema *ks, stm_tree_image_size *out);

/* Each node of the durable tree, for the mount's reconcile (#791). */
STM_MUST_USE
stm_status stm_keyschema_reconcile_mark(stm_keyschema *ks,
                                          stm_reconcile_mark_fn fn, void *ctx);

/* ========================================================================= */
/* Entry manipulation.                                                        */
/* ========================================================================= */

/*
 * Insert (or replace) an entry keyed by (dataset_id, key_id).
 * `wrapped_len` must be <= STM_KEYSCHEMA_WRAPPED_MAX. `wrapper`
 * tags how the blob is sealed (TLY-A3-keyslot); pass
 * STM_KS_WRAPPER_LEGACY for the pre-TLY-A3 keyfile / derived-key
 * path, STM_KS_WRAPPER_CORVUS for a corvus-wrapped DEK.
 *
 * TLY-A3-keyslot-wrap: `corvus_dataset_path` records corvus's stable
 * AEAD-AD-bound identity for the dataset (the path the mount-time
 * UNWRAP must send back — STRATUM-API-V1.md §5.10). It is REQUIRED
 * for STM_KS_WRAPPER_CORVUS (non-NULL, length 1..STM_KEYSCHEMA_CORVUS_PATH_MAX)
 * and MUST be absent for every other wrapper (NULL, length 0). A
 * CORVUS path is also content-validated — control bytes (< 0x20,
 * == 0x7F) and embedded NUL are refused (R148 P2-2; R99 line-injection
 * doctrine — the path travels the corvus wire + /ctl/events logs).
 * UTF-8 multi-byte (>= 0x80) is permitted. STM_EINVAL on any
 * violation. STM_ENOSPC, with nothing changed, when the entry would
 * not fit the schema's tree beside the others (about 160 000 keys of
 * 1192 wrapped bytes, 128 000 of the largest entry).
 */
STM_MUST_USE
stm_status stm_keyschema_insert_wrapped(stm_keyschema *ks,
                                          uint64_t dataset_id,
                                          uint64_t key_id,
                                          stm_keyschema_state state,
                                          stm_keyschema_wrapper wrapper,
                                          const void *wrapped, size_t wrapped_len,
                                          const char *corvus_dataset_path,
                                          size_t corvus_dataset_path_len);

/*
 * TLY-A3-keyslot-wrap: read the corvus dataset-path recorded in the
 * slot at (dataset_id, key_id). On STM_OK `out_path` holds the path
 * bytes (NOT NUL-terminated) and `*out_len` its length — 0 for a
 * non-CORVUS slot. STM_ENOENT if no entry exists; STM_ERANGE if
 * `out_cap` < the stored length. The mount-time UNWRAP path uses
 * this to send corvus the slot's recorded binding rather than a
 * reconstructed identifier.
 */
STM_MUST_USE
stm_status stm_keyschema_get_corvus_path(const stm_keyschema *ks,
                                           uint64_t dataset_id,
                                           uint64_t key_id,
                                           char *out_path, size_t out_cap,
                                           size_t *out_len);

/*
 * Read the entry for (dataset_id, key_id). `out_wrapped` may be
 * NULL if the caller only wants `out_state` / `out_len` /
 * `out_wrapper`. `out_wrapper` may be NULL if the caller does not
 * care which agent sealed the blob.
 *
 * Returns STM_ENOENT if no entry exists, STM_ERANGE if out_cap is
 * smaller than the stored blob.
 */
STM_MUST_USE
stm_status stm_keyschema_lookup(const stm_keyschema *ks,
                                  uint64_t dataset_id, uint64_t key_id,
                                  stm_keyschema_state *out_state,
                                  stm_keyschema_wrapper *out_wrapper,
                                  void *out_wrapped, size_t out_cap,
                                  size_t *out_len);

/*
 * Find the CURRENT entry for `dataset_id`, regardless of key_id.
 * There must be exactly one; STM_ECORRUPT otherwise.
 *
 * `out_wrapper` may be NULL; when non-NULL it receives the CURRENT
 * slot's wrapper_identity — the TLY-A3-keyslot mount path uses this
 * to route the blob to stm_corvus_unwrap vs the local path.
 *
 * Returns STM_ENOENT if no current entry exists (no such dataset,
 * or all its keys are retired).
 */
STM_MUST_USE
stm_status stm_keyschema_lookup_current(const stm_keyschema *ks,
                                          uint64_t dataset_id,
                                          uint64_t *out_key_id,
                                          stm_keyschema_wrapper *out_wrapper,
                                          void *out_wrapped, size_t out_cap,
                                          size_t *out_len);

/*
 * Number of entries currently in RAM. Primarily for tests.
 */
size_t stm_keyschema_count(const stm_keyschema *ks);

/* How many of them are `dataset_id`'s, whatever their state. */
size_t stm_keyschema_dataset_count(const stm_keyschema *ks, uint64_t dataset_id);

/* The most any one dataset has. */
size_t stm_keyschema_most_of_one(const stm_keyschema *ks);

/* ========================================================================= */
/* Rotation + retired-key sweeper (P4-4c, ARCH §7.7.2).                       */
/* ========================================================================= */

/*
 * Next monotonic key_id for `dataset_id`. 0 if no entries exist for
 * the dataset; max(key_id)+1 otherwise — including entries currently
 * RETIRED or PRUNING. Key-ids never recycle; a pruned slot becomes
 * NONE but the id remains burned so retired-blob lookups stay
 * unambiguous (key_schema.tla's MonotonicKeyIds).
 */
STM_MUST_USE
stm_status stm_keyschema_next_key_id(const stm_keyschema *ks,
                                       uint64_t dataset_id,
                                       uint64_t *out_next_key_id);

/*
 * Atomic dataset-key rotation (ARCH §7.7.2). Inserts
 * (dataset_id, new_key_id, CURRENT, wrapped) AND flips the existing
 * CURRENT entry for the dataset to RETIRED, in a single call. The
 * on-disk visibility is atomic via the commit protocol's CommitAtomic
 * (the schema tree's new root is only reachable once the uberblock
 * lands).
 *
 * Preconditions enforced:
 *   - `new_key_id` must equal `stm_keyschema_next_key_id(dataset_id)`
 *     (strict monotonicity; callers that pass a stale value get
 *     STM_EINVAL).
 *   - The dataset currently has exactly one CURRENT entry (the one
 *     being retired). Zero or more-than-one → STM_ECORRUPT.
 *
 * On success, `*out_old_key_id` is set to the retired key's id.
 *
 * On failure the in-RAM schema is untouched (operation is
 * all-or-nothing with respect to the list mutations). STM_ENOSPC
 * when the new entry would not fit the schema's tree (the old
 * CURRENT stays, RETIRED, until it is pruned).
 *
 * TLY-A3-keyslot-wrap: `corvus_dataset_path` follows the same rule as
 * `stm_keyschema_insert_wrapped` — REQUIRED for STM_KS_WRAPPER_CORVUS,
 * absent (NULL / length 0) for every other wrapper.
 */
STM_MUST_USE
stm_status stm_keyschema_rotate(stm_keyschema *ks,
                                  uint64_t dataset_id,
                                  uint64_t new_key_id,
                                  stm_keyschema_wrapper wrapper,
                                  const void *wrapped, size_t wrapped_len,
                                  const char *corvus_dataset_path,
                                  size_t corvus_dataset_path_len,
                                  uint64_t *out_old_key_id);

/*
 * Transition RETIRED → PRUNING. Per key_schema.tla's MarkPruning,
 * the caller must have verified refs == 0; Phase 4 has no extent
 * layer, so refs == 0 is trivially true, and this primitive accepts
 * the transition unconditionally. Phase 6's extent manager will own
 * the refcount check before invoking this.
 *
 * STM_EINVAL if the entry is not in RETIRED state; STM_ENOENT if no
 * entry exists at (dataset_id, key_id).
 */
STM_MUST_USE
stm_status stm_keyschema_mark_pruning(stm_keyschema *ks,
                                        uint64_t dataset_id,
                                        uint64_t key_id);

/*
 * Remove a PRUNING entry. Frees the wrapped-blob allocation and
 * removes the list slot. STM_EINVAL if the entry is not in PRUNING
 * state; STM_ENOENT if no entry exists.
 *
 * The burned key_id is NOT recycled — a subsequent rotate still
 * picks `max(live_key_id) + 1` (see `stm_keyschema_next_key_id`'s
 * contract). This matches the spec's MonotonicKeyIds invariant.
 */
STM_MUST_USE
stm_status stm_keyschema_prune(stm_keyschema *ks,
                                 uint64_t dataset_id,
                                 uint64_t key_id);

/*
 * Remove every entry of `dataset_id`, whatever its state, for a dataset
 * being destroyed: its tree is gone and no record anywhere names its keys
 * (a dataset with snapshots, and so with clones, is not destroyed), so
 * key_schema.tla's PruneSafety holds for each. Its id is never reused, so
 * no later key collides with a burned one. `*out_removed` (may be NULL)
 * counts them.
 */
STM_MUST_USE
stm_status stm_keyschema_purge_dataset(stm_keyschema *ks, uint64_t dataset_id,
                                       size_t *out_removed);

/*
 * Callback signature for `stm_keyschema_iter`. Returns 0 to continue,
 * non-zero to stop; iter propagates the non-zero value to its caller.
 *
 * `wrapper` is the slot's wrapper_identity (TLY-A3-keyslot) — the
 * mount-time unwrap path routes a CORVUS slot to stm_corvus_unwrap by
 * inspecting it. Callbacks that don't care (e.g. the retired-key
 * sweeper) just ignore the parameter.
 */
typedef int (*stm_keyschema_iter_cb)(uint64_t dataset_id, uint64_t key_id,
                                       stm_keyschema_state state,
                                       stm_keyschema_wrapper wrapper,
                                       const void *wrapped, size_t wrapped_len,
                                       void *ctx);

/*
 * Walk every entry in sorted (dataset_id, key_id) order, invoking
 * `cb` per entry. If `cb` returns non-zero the iteration short-
 * circuits with that return value; STM_OK otherwise.
 */
STM_MUST_USE
stm_status stm_keyschema_iter(const stm_keyschema *ks,
                                stm_keyschema_iter_cb cb, void *ctx);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_KEYSCHEMA_H */
