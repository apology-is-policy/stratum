/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Stratum v2 — extended attribute (xattr) layer (P8-POSIX-6).
 *
 * Implements the on-disk xattr record + the per-dataset xattr index per
 * ARCHITECTURE §11.5. The index is the canonical mapping from
 * `(dataset_id, ino, hash_probe)` → xattr record, where
 * `hash_probe = fnv1a64(name) + probe_offset` resolves hash collisions
 * via open-addressing per ARCH §11.5.1.
 *
 * Spec-to-code: this file realizes the xattr state machine modeled in
 * `specs/xattr.tla` (which is structurally isomorphic to dirent.tla's
 * write-side — only the keyed-on entity differs: ino instead of
 * dir_ino). Each new public action below maps to a TLA+ action of the
 * same name. The three buggy variants in the spec enumerate the
 * canonical chain-integrity failure modes the reviewer must rule out —
 * `BuggyUnlinkUsesEmpty` (silent loss of colliding-name reachability),
 * `BuggyCreateOverwritesNoProbe` (silent overwrite of colliding
 * occupant), and `BuggyLookupStopsOnTombstone` (read-side analog of
 * UnlinkUsesEmpty).
 *
 * Storage evolution:
 *   - P8-POSIX-6 → 9.6-impl-4c: per-pool xattr tree backed by
 *     btree_engine, keyed by 24-byte `(le64 dataset_id || le64 ino
 *     || le64 hash_probe)`. STM_UB_VERSION 26..29.
 *   - 9.7-impl-1c-iv: per-dataset btree_engine. Each dataset's xattr
 *     records live in that dataset's engine (the substrate from
 *     9.7-impl-1c-i), resolved via an attached
 *     `stm_dataset_index *`. Keys shrink to 17 bytes — the 1-byte
 *     STM_METAKEY_KIND_XATTR tag replaces the 8-byte dataset_id
 *     prefix; the dataset id is woven into the engine's AEAD
 *     additional-data via `tree_id = dataset_id`. Cross-dataset
 *     substitution attacks fail decrypt rather than relying on the
 *     key prefix.
 *
 * MVP scope (P8-POSIX-6) carries forward:
 *   - Open-addressing chain integrity per xattr.tla. Tombstones are
 *     kept in the engine on Remove (encoded via STM_XATTR_FLAG_TOMBSTONE
 *     in the value's flags byte) so a colliding name at a higher probe
 *     index stays reachable. Lookup walks past tombstones.
 *   - Probe cap STM_XATTR_PROBE_MAX = 64 (same value as dirent's; ARCH
 *     §11.5.1 uses the same chain-cap convention).
 *   - Writer-side invariants symmetric with decoder-side (R71 P1-1 +
 *     R77 P1-1 lesson): every constraint the decoder enforces on read
 *     is also enforced at the alloc API boundary, so a buggy or hostile
 *     caller cannot commit a record that would wedge the pool on next
 *     mount or trigger an OOB read on lookup.
 *
 * Out of scope here:
 *   - listxattr cursor stability — not modeled in MVP. listxattr scans
 *     all records under (ds, ino), filters tombstones, returns concat.
 *     A future P8-POSIX-6b chunk could extend xattr.tla to model
 *     cursor-stable iteration analogously to P8-POSIX-4's readdir
 *     extension to dirent.tla.
 *   - POSIX namespace gating (`user.` / `system.` / `security.` /
 *     `trusted.`): policy at the fs.c wrapper layer, not a load-bearing
 *     chain-integrity invariant. The xattr.c layer accepts any
 *     non-empty name in the byte range [1, STM_XATTR_NAME_MAX].
 *   - Higher-level fs APIs (stm_fs_setxattr / _getxattr / _listxattr /
 *     _removexattr) — landed in fs.c at the same chunk; they compose
 *     this layer with namespace validation + the per-fs lock.
 */
#ifndef STRATUM_V2_XATTR_H
#define STRATUM_V2_XATTR_H

#include <stratum/types.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Forward-decl (9.7-impl-1c-iv): the xattr module borrows a dataset
 * index via stm_xattr_index_attach_dataset_index. */
struct stm_dataset_index;
typedef struct stm_dataset_index stm_dataset_index;

/* Forward-decl (9.8-LF-3): callers of stm_xattr_get_concurrent pull in
 * <stratum/ebr.h> themselves. */
struct stm_ebr_thread;
typedef struct stm_ebr_thread stm_ebr_thread;

/* ========================================================================= */
/* On-disk constants. ARCH §11.5.                                            */
/* ========================================================================= */

/* POSIX XATTR_NAME_MAX — the byte cap on a single xattr's name field.
 * Matches Linux <linux/limits.h> XATTR_NAME_MAX = 255. */
#define STM_XATTR_NAME_MAX  255u

/* POSIX XATTR_SIZE_MAX — the byte cap on a single xattr's value field.
 * Matches Linux <linux/limits.h> XATTR_SIZE_MAX = 65536. Implementations
 * may set tighter caps; ours uses the POSIX max so callers get the full
 * POSIX shape. */
#define STM_XATTR_VALUE_MAX  65536u

/* An xattr record's key, and the fixed part of its value (a record holds
 * this plus its name and value; a removal's tombstone holds only it), as
 * an engine entry holds them. */
#define STM_XATTR_RECORD_KEY_BYTES    17u
#define STM_XATTR_RECORD_FIXED_BYTES  16u

/* Probe-chain cap per ARCH §11.5.1: a lookup at probe=k for k ≥ 64
 * gives up and returns ENODATA (or ENOSPC at allocation). Same value
 * as STM_DIRENT_PROBE_MAX — both follow ARCH's bounded-tail convention
 * for chain termination.
 *
 * The xattr layer uses an independent macro (rather than reusing
 * STM_DIRENT_PROBE_MAX) so future tuning can move them independently. */
#define STM_XATTR_PROBE_MAX  64u

/* Tombstone flag — set in the value's `flags` byte to mark an xattr
 * record whose name has been Removed but whose slot must remain present
 * in the chain so a colliding name at a higher probe index stays
 * reachable. Per xattr.tla: Remove leaves a TOMBSTONE marker; Lookup
 * walks past tombstones. */
#define STM_XATTR_FLAG_TOMBSTONE  0x01u

/* On-disk value layout (variable-length, 16 + name_len + value_len bytes):
 *
 *   off  size  field                       contract
 *    0     4   le32 value_len              live: 0..STM_XATTR_VALUE_MAX;
 *                                          tombstone: 0
 *    4     1   u8   name_len               live: 1..255; tombstone: 0
 *    5     1   u8   flags                  bit 0: TOMBSTONE
 *    6    10   u8[10] reserved             zero (anti-tamper)
 *   16   var   u8[name_len] name           live: name_len bytes (no NUL);
 *                                          tombstone: 0 bytes
 *    *   var   u8[value_len] value         live: value_len bytes;
 *                                          tombstone: 0 bytes
 *
 * Total = 16 + name_len + value_len bytes (live), 16 bytes (tombstone).
 *
 * On-disk key layout (9.7-impl-1c-iv — fixed 17 bytes):
 *
 *   off  size  field                       contract
 *    0     1   u8   STM_METAKEY_KIND_XATTR  metakey tag (=0x03)
 *    1     8   le64 ino                    non-zero
 *    9     8   le64 hash_probe             fnv1a64(name) + probe_offset
 *
 * The dataset_id prefix is retired; cross-dataset substitution
 * defense lives in the engine layer via `tree_id = dataset_id` in
 * AEAD AD. R71 P1-1 doctrine: writer-side and decoder-side bounds
 * checks SYMMETRIC at the tag byte (stm_metakey_compose /
 * stm_metakey_parse pin the tag chokepoint) AND at the body
 * (the per-module decoder enforces the 16-byte body length +
 * ino-non-zero invariant on every read-back).
 */

/* ========================================================================= */
/* Forward decl + lifecycle.                                                 */
/* ========================================================================= */

struct stm_xattr_index;
typedef struct stm_xattr_index stm_xattr_index;

/* Allocate an empty in-memory xattr index. Returns NULL on STM_ENOMEM.
 * Mirrors `stm_dirent_index_create`. */
stm_xattr_index *stm_xattr_index_create(void);

/* Free the index (in-RAM records, borrowed ds_idx pointer is NOT
 * freed — its lifecycle is owned by the caller, typically stm_sync).
 * Safe on NULL. */
void stm_xattr_index_close(stm_xattr_index *idx);

/*
 * 9.7-impl-1c-iv: attach the dataset index. The xattr module borrows
 * the `ds_idx` pointer; the caller MUST keep it alive for the xattr
 * index's lifetime. The attach is one-time — re-binding returns
 * STM_EINVAL.
 *
 * Lifetime: idx and ds_idx are typically both owned by stm_sync; they
 * are created together at open and destroyed together at close. The
 * borrow is safe by construction in the production path.
 *
 * Every public xattr op resolves the dataset's per-dataset engine via
 * the attached ds_idx, lazily opening the engine on first use per
 * `stm_dataset_index_get_engine`.
 *
 * Refusals:
 *   - NULL idx OR NULL ds_idx (STM_EINVAL).
 *   - Re-attach (STM_EINVAL — the attach is one-time).
 */
STM_MUST_USE
stm_status stm_xattr_index_attach_dataset_index(stm_xattr_index *idx,
                                                stm_dataset_index *ds_idx);

/* ========================================================================= */
/* In-memory operations. Models xattr.tla's actions.                          */
/* ========================================================================= */

/*
 * Set — write `name → value` for inode `ino` of `dataset_id`. Models
 * `xattr.tla::Set`.
 *
 * Walks the open-addressing chain from probe 0 looking for either:
 *   - first EMPTY slot (no record at that key) → install here;
 *   - first TOMBSTONE slot → remember as install candidate, keep
 *     walking to verify `name` not already present further in the chain;
 *   - record with same name → REPLACE in place (POSIX setxattr default
 *     semantics: replace-or-create);
 *   - record with different name → continue probing.
 *
 * The `flags` parameter selects POSIX setxattr semantics:
 *   - 0                       : default (replace-or-create)
 *   - STM_XATTR_FLAG_CREATE   : refuse if exists (STM_EEXIST)
 *   - STM_XATTR_FLAG_REPLACE  : refuse if doesn't exist (STM_ENODATA)
 * Setting both bits is invalid (STM_EINVAL).
 *
 * `out_replaced` (optional) is set to true iff a prior live record for
 * `name` was replaced — i.e., `flags & STM_XATTR_FLAG_CREATE` is zero
 * AND `name` was found live (under default OR REPLACE flag semantics;
 * CREATE-flag-set on existing returns STM_EEXIST without setting
 * out_replaced). Pass NULL to ignore.
 *
 * Refusals:
 *   - NULL idx OR NULL name OR NULL value when value_len > 0 (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - name_len == 0 OR name_len > STM_XATTR_NAME_MAX (STM_EINVAL).
 *   - value_len > STM_XATTR_VALUE_MAX (STM_E2BIG-equivalent — we use
 *     STM_ERANGE since STM_E2BIG isn't in the taxonomy).
 *   - flags has bits other than CREATE/REPLACE (STM_EINVAL).
 *   - flags is (CREATE | REPLACE) (STM_EINVAL).
 *   - CREATE flag set + name already linked (STM_EEXIST).
 *   - REPLACE flag set + name not present (STM_ENODATA).
 *   - chain exhausted (STM_XATTR_PROBE_MAX probes consumed without
 *     finding an install slot) → STM_ENOSPC.
 *
 * Lock posture: takes `idx->lock`. No cross-layer dependencies.
 */
#define STM_XATTR_FLAG_CREATE   0x01u
#define STM_XATTR_FLAG_REPLACE  0x02u

STM_MUST_USE
stm_status stm_xattr_set(stm_xattr_index *idx,
                            uint64_t dataset_id, uint64_t ino,
                            const uint8_t *name, uint8_t name_len,
                            const uint8_t *value, uint32_t value_len,
                            uint32_t flags,
                            bool *out_replaced);

/*
 * Lookup `name` for inode `ino`. Models `xattr.tla::LookupWalk`.
 *
 * Walks the chain from probe 0:
 *   - EMPTY slot → STM_ENODATA (chain ends here).
 *   - TOMBSTONE slot → continue.
 *   - record with same name → return value via out params.
 *   - record with different name → continue.
 *   - chain exhausted (STM_XATTR_PROBE_MAX probes) → STM_ENODATA.
 *
 * POSIX getxattr shape:
 *   - `*out_size` is set to the FULL value byte count regardless of
 *     `value_max`. Callers can probe by passing `value_max=0` to get
 *     the size, then reallocate and re-call. This matches the POSIX
 *     `getxattr(2)` contract.
 *   - If `value_max > 0` AND `value_max < *out_size`, returns
 *     STM_ERANGE (POSIX ERANGE), `*out_size` set to the full size.
 *   - If `value_max >= *out_size`, copies the full value into
 *     `value_buf` and returns STM_OK.
 *
 * `out_size` is required; `value_buf` may be NULL iff `value_max == 0`.
 *
 * Refusals:
 *   - NULL idx OR NULL name OR NULL out_size (STM_EINVAL).
 *   - NULL value_buf with value_max > 0 (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - name_len == 0 OR name_len > STM_XATTR_NAME_MAX (STM_EINVAL).
 *   - No match in chain → STM_ENODATA.
 *   - value_max > 0 AND value_max < value_len → STM_ERANGE
 *     (*out_size still set to the full value size).
 */
STM_MUST_USE
stm_status stm_xattr_get(const stm_xattr_index *idx,
                            uint64_t dataset_id, uint64_t ino,
                            const uint8_t *name, uint8_t name_len,
                            uint8_t *value_buf, uint32_t value_max,
                            uint32_t *out_size);

/*
 * 9.8-LF-3: wait-free sibling of stm_xattr_get. Skips the xattr
 * index's internal mutex; descends each probe via
 * stm_btree_engine_lookup_concurrent under the caller-supplied EBR
 * pin. Same shape as stm_inode_lookup_concurrent / _dirent_lookup_concurrent.
 *
 * Same reader-vs-writer tear caveat as the inode/dirent siblings: at
 * LF-2 a same-engine concurrent writer's stm_btree_engine_insert can
 * tear the descent (in-place base-node mutation). Closed by
 * 9.8-BE-prepend's CAS chain. Production gate at LF-3: writers hold
 * fs->global EX which mutually excludes readers entering the EBR path
 * via FS_GUARD_READ_LOCKLESS.
 *
 * `ebr` is the caller's registered EBR handle. The caller MUST
 * stm_ebr_enter / _exit around this call (the fs.c wrapper at
 * stm_fs_getxattr does the bracket; this function does not enter the
 * critical section on its own). It takes the dataset index's lock,
 * through stm_dataset_index_get_engine_pinned, which may drop and
 * re-enter the pin while it waits: hold no EBR-protected pointer across
 * the call. On a cold engine it may also take the engine's commit_mu
 * (by trylock only: it never waits for a commit) to warm the root, and
 * a cold node read takes whatever the device read path takes.
 *
 * Identical contract to stm_xattr_get on output:
 *   - *out_size always set to the FULL value byte count regardless of
 *     `value_max`. value_max=0 probe pattern supported.
 *   - value_max < *out_size → STM_ERANGE.
 *   - value_max >= *out_size → copies the full value, returns STM_OK.
 *
 * Refusals same as stm_xattr_get plus NULL ebr → STM_EINVAL.
 */
STM_MUST_USE
stm_status stm_xattr_get_concurrent(const stm_xattr_index *idx,
                                       stm_ebr_thread *ebr,
                                       uint64_t dataset_id, uint64_t ino,
                                       const uint8_t *name, uint8_t name_len,
                                       uint8_t *value_buf, uint32_t value_max,
                                       uint32_t *out_size);

/*
 * Remove `name` from inode `ino`. Models `xattr.tla::Remove`.
 *
 * Walks the chain to find the live record matching `name`. When a
 * record follows it before an EMPTY (within STM_XATTR_PROBE_MAX slots),
 * the slot becomes a TOMBSTONE (NOT EMPTY — that would break colliding
 * names at higher probe indices per xattr.tla::BuggyUnlinkUsesEmpty).
 * Otherwise the record is deleted, and so are the tombstones its delete
 * leaves dead (vote 186; dirent.h stm_dirent_unlink).
 *
 * Refusals:
 *   - NULL idx OR NULL name (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - name_len == 0 OR name_len > STM_XATTR_NAME_MAX (STM_EINVAL).
 *   - No match in chain → STM_ENODATA.
 */
STM_MUST_USE
stm_status stm_xattr_remove(stm_xattr_index *idx,
                               uint64_t dataset_id, uint64_t ino,
                               const uint8_t *name, uint8_t name_len);

/*
 * stm_xattr_remove with at most `max_trims` tombstone deletes past the
 * record's own (dirent.h stm_dirent_unlink_bounded). Same refusals.
 */
STM_MUST_USE
stm_status stm_xattr_remove_bounded(stm_xattr_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    const uint8_t *name, uint8_t name_len,
                                    uint32_t max_trims);

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Install a record at the EXACT probe, bypassing the chain walk (test
 * chain layouts; production callers MUST NOT). Flags verbatim. */
STM_MUST_USE
stm_status stm_xattr_install_at_probe_for_test(stm_xattr_index *idx,
                                               uint64_t dataset_id,
                                               uint64_t ino,
                                               uint64_t hash_probe,
                                               const uint8_t *name,
                                               uint8_t name_len,
                                               const uint8_t *value,
                                               uint32_t value_len,
                                               uint8_t flags);
/* The chain walker's hash. */
uint64_t stm_xattr_fnv1a64_for_test(const uint8_t *name, size_t len);
/* As stm_dirent_fail_next_unlink_for_test, for the next deleting remove. */
void stm_xattr_fail_next_remove_for_test(stm_xattr_index *idx,
                                         stm_status del_fail,
                                         uint32_t trims_after,
                                         stm_status trim_fail);
/* Tombstones left so far that may be dead: a failed trim's, or one an
 * unreadable slot kept. */
uint64_t stm_xattr_trims_abandoned_for_test(stm_xattr_index *idx);
/* As stm_dirent_fail_get_at_for_test, for the record at (ino, probe). */
void stm_xattr_fail_get_at_for_test(stm_xattr_index *idx, uint64_t ino,
                                    uint64_t probe, stm_status fail);
/* What one probe slot holds. */
typedef enum {
    STM_XATTR_SLOT_EMPTY = 0,
    STM_XATTR_SLOT_LIVE,
    STM_XATTR_SLOT_TOMBSTONE
} stm_xattr_slot;
/* As stm_dirent_force_hash_for_test, for xattr names. */
void stm_xattr_force_hash_for_test(stm_xattr_index *idx, bool on,
                                   uint64_t value);
/* The record at the exact (dataset_id, ino, probe) key, by kind. */
STM_MUST_USE
stm_status stm_xattr_slot_for_test(stm_xattr_index *idx, uint64_t dataset_id,
                                   uint64_t ino, uint64_t probe,
                                   stm_xattr_slot *out);
#endif

/*
 * On-the-wire entry returned by stm_xattr_list. The `hash_probe` field
 * is informational (= the slot at which the record lives in the
 * open-addressing chain) — useful for debugging and for callers that
 * want to encode a per-entry resume token. The fs-layer wrapper
 * (`stm_fs_listxattr`) does not surface this field; it concats the
 * names with NUL separators per POSIX listxattr(2).
 *
 * `value_len` is also informational (callers fetch the value via
 * stm_xattr_get, not via the list iterator).
 */
typedef struct stm_xattr_entry {
    uint64_t hash_probe;
    uint8_t  name_len;
    uint8_t  name[STM_XATTR_NAME_MAX];
    uint32_t value_len;
} stm_xattr_entry;

/*
 * List all live xattrs under (dataset_id, ino), filling up to
 * `max_entries` into `out_entries[]`. Tombstones are skipped.
 *
 * MVP semantics — single-call, full enumeration. If
 * `n_total > max_entries`, returns STM_ERANGE and `*out_total` is set
 * to the full count so the caller can reallocate. (No streaming
 * cursor — listxattr is rarely called on inodes with > 64 attrs in
 * practice; ARCH §11.5 commits to FULL POSIX shape but doesn't
 * commit to streaming. Future cursor extension would compose with
 * a `xattr.tla` extension analogous to readdir's.)
 *
 * `out_total` is required; reports the count regardless of
 * `max_entries` so callers can probe with `max_entries == 0`.
 *
 * Refusals:
 *   - NULL idx OR NULL out_total (STM_EINVAL).
 *   - NULL out_entries with max_entries > 0 (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - max_entries > 0 AND max_entries < n_total → STM_ERANGE
 *     (*out_total still set).
 */
STM_MUST_USE
stm_status stm_xattr_list(const stm_xattr_index *idx,
                             uint64_t dataset_id, uint64_t ino,
                             stm_xattr_entry *out_entries,
                             size_t max_entries,
                             size_t *out_total);

/*
 * Lock-free metadata-read sibling of stm_xattr_list — the listing
 * counterpart of stm_xattr_get_concurrent. Phase 9.8-LF-3b: composes
 * stm_dataset_index_get_engine + stm_btree_engine_scan_range_concurrent
 * under the caller's EBR pin; skips this module's index lock entirely.
 *
 * Contract — identical to stm_xattr_list (semantics, refusals, the
 * STM_ERANGE / *out_total interaction) EXCEPT:
 *
 *   - `ebr` is the calling thread's registered EBR handle. The caller
 *     MUST have already called stm_ebr_enter(ebr) before this call and
 *     stm_ebr_exit(ebr) after. The substrate scan honours that pin.
 *     The call may drop and re-enter that pin while it resolves the
 *     dataset engine (stm_dataset_index_get_engine_pinned), so hold
 *     no EBR-protected pointer across it.
 *
 *   - No internal lock is taken on the xattr index. Atomicity of the
 *     listing rests on the underlying engine's MVCC publish (LF-2)
 *     and the EBR pin; the same caveat as stm_xattr_get_concurrent
 *     applies — a concurrent writer can tear a base-node mutation
 *     the listing observes mid-flight; LF-2's gate of "writers on
 *     fs->global EX, readers on fs->global SH" excludes this until
 *     9.8-BE-prepend.
 *
 *   - The dataset's engine is materialised through stm_dataset_index's
 *     internal mutex (the dataset_index is its own thread-safety
 *     domain), then the scan runs lock-free against it.
 *
 * Returns the same status codes as stm_xattr_list, plus STM_EINVAL if
 * `ebr` is NULL.
 */
STM_MUST_USE
stm_status stm_xattr_list_concurrent(const stm_xattr_index *idx,
                                        stm_ebr_thread *ebr,
                                        uint64_t dataset_id, uint64_t ino,
                                        stm_xattr_entry *out_entries,
                                        size_t max_entries,
                                        size_t *out_total);

/*
 * Drop EVERY record (live + tombstone) keyed at `(dataset_id, ino, *)`.
 * The fs calls it once it has freed a linked or anonymous inode and again
 * in a create handed a reused ino (a create that rolls its own allocation
 * back frees an inode no setxattr could reach, and leaves the rest to the
 * next reuse): the key carries no gen, so records left behind would
 * surface on whichever inode reuses the slot. Each of those calls holds
 * the inode's exclusive pin.
 *
 * Output: `*out_dropped` (optional) is set to the number of records
 * removed (live + tombstone, summed). Pass NULL to ignore.
 *
 * Refusals:
 *   - NULL idx (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 */
STM_MUST_USE
stm_status stm_xattr_drop_for_ino(stm_xattr_index *idx,
                                     uint64_t dataset_id, uint64_t ino,
                                     size_t *out_dropped);

/* stm_xattr_drop_for_ino, at most `max` records of them, the first in key
 * order. */
STM_MUST_USE
stm_status stm_xattr_drop_some(stm_xattr_index *idx,
                               uint64_t dataset_id, uint64_t ino,
                               size_t max, size_t *out_dropped);

/* The key range [lo, hi] of the first `max` records stm_xattr_drop_for_ino
 * would remove, in key order, how many they are, and the blocks their values
 * take outside the tree's nodes; *out_n 0 leaves the keys
 * unset. A claim's reach is counted over it. Read only. */
STM_MUST_USE
stm_status stm_xattr_some_keys(stm_xattr_index *idx,
                               uint64_t dataset_id, uint64_t ino,
                               size_t max,
                               uint8_t lo[STM_XATTR_RECORD_KEY_BYTES],
                               uint8_t hi[STM_XATTR_RECORD_KEY_BYTES],
                               size_t *out_n, uint64_t *out_blocks);

/* The number of records stm_xattr_drop_for_ino would remove now (live +
 * tombstone) and the blocks their values take outside the tree's nodes; 0
 * for a dataset not present. Read only. */
STM_MUST_USE
stm_status stm_xattr_records_for_ino(stm_xattr_index *idx,
                                     uint64_t dataset_id, uint64_t ino,
                                     size_t *out_n, uint64_t *out_blocks);

/* ========================================================================= */
/* Persistence (9.7-impl-1c-iv: per-dataset metadata-tree engines).           */
/*                                                                            */
/* As of 9.7-impl-1c-iv the xattr module owns NO storage of its own. Each    */
/* dataset's xattr records live in that dataset's per-dataset btree_engine   */
/* (the substrate from 9.7-impl-1c-i), keyed by `stm_metakey_compose`:       */
/*                                                                            */
/*   key (17 bytes): le8 STM_METAKEY_KIND_XATTR || le64 ino                  */
/*                   || le64 hash_probe                                       */
/*   value (16 + name_len + value_len bytes): tombstone/live encoded per the */
/*   layout doc at the top of this header.                                   */
/*                                                                            */
/* The dataset id is folded into the engine's AEAD additional-data via the   */
/* engine's tree_id; cross-dataset substitution attacks fail decrypt.        */
/* That is why the key no longer carries the dataset_id prefix it had at    */
/* P8-POSIX-6 / 9.6-impl-4c.                                                  */
/*                                                                            */
/* The pool-global `ub_xattr_root` / `ub_xattr_root_gen` /                     */
/* `ub_xattr_root_csum` fields are stamped ZERO at 1c-iv; the xattr_csum     */
/* slot in the pool Merkle root is also zero bytes. The per-dataset engine  */
/* roots are transitively covered by `main_csum` (the dataset_index tree's  */
/* root csum, which serializes each slot's (di_tree_root, di_root_gen,      */
/* di_root_csum) triple). Full UB field retirement to reserved-on-the-wire  */
/* happens at 1c-vi when all four pool-global engines (inode, dirent, xattr,*/
/* extent) are retired together.                                             */
/* ========================================================================= */

/*
 * Every xattr record of `dataset_id`'s tree at an arbitrary triple (a
 * snapshot's) decodes as a lookup would have it: STM_ECORRUPT at the first
 * that does not; a node that does not read answers as the scan does. An
 * all-zero triple is the empty tree (STM_OK). Takes the index's lock, then
 * the dataset index's.
 */
STM_MUST_USE
stm_status stm_xattr_verify_engine_at(stm_xattr_index *idx, uint64_t dataset_id,
                                      uint64_t root_paddr, uint64_t root_gen,
                                      const uint8_t root_csum[32]);

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_XATTR_H */
