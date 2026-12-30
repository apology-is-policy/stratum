/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Data-extent AEAD wrapper (Phase 4 chunk P4-5 stub).
 *
 *   see ARCHITECTURE §7.5 (AEAD construction) + §7.6.1 (AD struct).
 *
 * Stub scope (MVP for the Phase 4 exit bullet "encrypted writes
 * round-trip correctly with AEGIS-256 and XChaCha20-SIV"):
 *
 *   - Single-buffer encrypt / decrypt of a data extent.
 *   - stm_ad_extent binds ciphertext to (pool, dataset, ino,
 *     offset, content_kind). Any mismatch → STM_EBADTAG.
 *   - Mode picker — AEGIS-256 or XChaCha20-SIV per caller's choice
 *     (which in turn is resolved from pool + per-dataset override
 *     per ARCH §7.5.3).
 *   - No extent manager — the caller owns paddrs, no on-disk
 *     index. Phase 6's extent-layer elaborates.
 *
 * Nonce: paddr || gen || pool_uuid, the serial of the write XORed into the
 * uuid's second word. A pool counts its data writes from one while it is open
 * (stm_sync), and each mount moves the gen, so (gen, serial) names one write
 * whatever the allocator hands out again: the blocks of a write that failed may
 * be written again before a commit.
 */
#ifndef STRATUM_V2_EXTENT_H
#define STRATUM_V2_EXTENT_H

#include <stratum/crypto.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;       typedef struct stm_bdev       stm_bdev;
struct stm_bootstrap;  typedef struct stm_bootstrap  stm_bootstrap;
struct stm_ebr_thread; typedef struct stm_ebr_thread stm_ebr_thread;

/* Forward-decl (9.7-impl-1c-v): the extent module borrows a dataset
 * index via stm_extent_index_attach_dataset_index. */
struct stm_dataset_index;
typedef struct stm_dataset_index stm_dataset_index;

/* ARCH §7.6.1 AD magic / version. */
#define STM_AD_MAGIC_EXTENT     UINT32_C(0x44545845)   /* 'EXTD' */
#define STM_AD_VERSION_EXTENT   1u

/* 56-byte AD struct per ARCH §7.6.1. Every field little-endian on
 * disk; `stm_ad_extent_pack` serializes. Binding a write to its
 * (pool, dataset, ino, offset) — swapping any field breaks decrypt. */
typedef struct {
    uint32_t magic;            /* STM_AD_MAGIC_EXTENT */
    uint32_t version;          /* STM_AD_VERSION_EXTENT */
    uint64_t pool_uuid[2];     /* 16 bytes */
    uint64_t dataset_id;
    uint64_t ino;
    uint64_t offset;           /* byte offset within file */
    uint64_t content_kind;     /* 0 = file data, 1 = xattr, 2 = inline, ... */
} stm_ad_extent;

#define STM_AD_EXTENT_PACKED_LEN  56u

/* Pack an stm_ad_extent into 56 little-endian bytes. */
void stm_ad_extent_pack(const stm_ad_extent *ad,
                         uint8_t out[STM_AD_EXTENT_PACKED_LEN]);

/* ========================================================================= */
/* Encrypt / decrypt.                                                         */
/* ========================================================================= */

/*
 * Encrypt `plaintext` (of `pt_len` bytes) under (`mode`, `key`) into
 * `out` (of `out_cap` bytes). `out_cap` must be at least
 * `pt_len + stm_aead_tag_len(mode)`.
 *
 * Nonce bound to (paddr, gen, serial, ad->pool_uuid). AD bound to the
 * caller's `ad` struct.
 *
 * Returns STM_OK on success, STM_ERANGE if out_cap is too small,
 * STM_EINVAL for NULL params.
 */
STM_MUST_USE
stm_status stm_extent_encrypt(stm_aead_mode mode,
                               const uint8_t *key,
                               uint64_t paddr, uint64_t gen, uint64_t serial,
                               const stm_ad_extent *ad,
                               const void *plaintext, size_t pt_len,
                               void *out, size_t out_cap,
                               size_t *out_len);

/*
 * Decrypt `ct_and_tag` (ciphertext followed by an inline tag) into
 * `out_plaintext`. `out_pt_cap` must be at least
 * `ct_and_tag_len - stm_aead_tag_len(mode)`.
 *
 * Returns STM_EBADTAG if the AD or nonce mismatches what the
 * encrypt call used (tampered ciphertext, wrong paddr / gen / serial /
 * AD field).
 */
STM_MUST_USE
stm_status stm_extent_decrypt(stm_aead_mode mode,
                               const uint8_t *key,
                               uint64_t paddr, uint64_t gen, uint64_t serial,
                               const stm_ad_extent *ad,
                               const void *ct_and_tag, size_t ct_and_tag_len,
                               void *out_plaintext, size_t out_pt_cap,
                               size_t *out_pt_len);

/* =========================================================================
 * Extent INDEX (P7-2 in-RAM MVP).
 *
 *   see specs/extent.tla -- formal model.
 *   see docs/ARCHITECTURE.md §11.6 — extent record + extent tree key.
 *   see docs/ROADMAP.md section 10 -- Phase 7 (cold tier + features).
 *
 * The extent index tracks the LOGICAL data layer between datasets and
 * stored bytes — for every (dataset_id, ino) pair, an ordered set of
 * extent records that map a byte range of the file to a paddr in the
 * pool. extent.tla pins the load-bearing invariant `NoOverlapWithinIno`
 * — two distinct extents in the same (ds, ino) cannot cover overlapping
 * byte ranges. Other captured invariants:
 *
 *   - LengthPositive: every extent has length ≥ 1 (zero-length is a
 *     hole, not an extent).
 *   - BirthTxgBound: every extent's gen ≤ current_txg.
 *   - PaddrFreshness (live-paddr interpretation): no two LIVE extents
 *     share a paddr at any time. The C impl narrows the spec's
 *     monotonic `used_paddrs` to "paddrs in current extents"; this
 *     pins the safety property the spec actually needs and composes
 *     with allocator-level cross-gen reuse (allocator.tla::
 *     NoReuseInSameGen): a block that a record of this gen named is not
 *     written again before the gen commits. The nonce rests on the
 *     serial (data_nonce.tla).
 *
 * Storage backend (P7-2): in-RAM linear array of extent records.
 * O(n) lookup; persistent storage (per-inode Bε-tree under
 * ub_extent_root) is a follow-on chunk (P7-3) with a corresponding
 * STM_UB_VERSION bump.
 *
 * Out of scope for this chunk:
 *   - Persistence (P7-3 — needs format break).
 *   - Compression (`se_clen_and_comp`) — metadata-only field, doesn't
 *     affect extent identity (extent.tla "Intentionally OUT OF SCOPE").
 *   - Per-extent integrity (xxHash3 vs AEAD tag) — covered by AEAD
 *     model + ARCH §7.11.2.
 *   - Reflinks / refcount-bump path — Phase 7 §10.4.
 *   - CAS / cold-tier extents — Phase 7 §10.1 (separate spec).
 *   - Coalescing — quality-of-implementation; correctness is preserved
 *     by NoOverlapWithinIno regardless of whether adjacent extents
 *     coalesce.
 *   - Partial-extent split on Truncate (truncating mid-extent) — this
 *     MVP only drops fully-past-truncation extents. Production needs
 *     to shrink the crossing extent's length or split it; spec
 *     models this as a simplification too.
 *
 * Composition with snapshots: when Overwrite / Truncate / DeleteFile
 * drop a live extent, the dropped paddr flows to the snapshot dead-
 * list machinery via `stm_snapshot_index_overwrite_block` (per
 * dead_tree.tla::Drop). The extent module returns dropped
 * paddrs to the caller; the caller routes each to the snapshot index.
 *
 * Thread safety: every public API holds an internal pthread mutex
 * for the duration of the call. ERRORCHECK type — contract violations
 * (cb-from-iter reentrancy) abort with EDEADLK.
 * ========================================================================= */

/* A serial has the six bytes that a HOT value had to spare. */
#define STM_EXTENT_SERIAL_MAX ((UINT64_C(1) << 48) - 1u)

/* Maximum number of replica paddrs per extent (P7-6 / v13). Sized at
 * 4 to comfortably cover mirror-N pools up to N=4 without a record
 * format change; production mirror configs are typically N ∈ {2, 3}.
 * The on-disk format reserves all 4 slots regardless of n_replicas;
 * unused slots store 0 (sentinel). */
#define STM_EXTENT_MAX_REPLICAS  4u

/* An extent record's key and value as an engine entry holds them. */
#define STM_EXTENT_RECORD_KEY_BYTES    17u
#define STM_EXTENT_RECORD_VALUE_BYTES  108u

/* The engine keys that bracket every extent record of `ino`. */
STM_MUST_USE
stm_status stm_extent_ino_key_bounds(uint64_t ino,
                                     uint8_t lo[STM_EXTENT_RECORD_KEY_BYTES],
                                     uint8_t hi[STM_EXTENT_RECORD_KEY_BYTES]);

/* P7-CAS / v18: extent_kind discriminator at on-disk value byte 0.
 *
 *   STM_EXTENT_KIND_HOT  (0x01) — paddr-addressed; replicas[0..n_replicas)
 *                                 hold the AEAD ciphertext+tag of the
 *                                 plaintext at this byte range.
 *   STM_EXTENT_KIND_COLD (0x02) — content-addressed (CAS tier); the
 *                                 chunk's plaintext is BLAKE3-hashed and
 *                                 the hash names a CAS index entry whose
 *                                 replicas hold the AEAD ciphertext under
 *                                 CAS AD (ARCH §7.6.3).
 *
 * v17 had no kind byte (byte 0 = n_replicas, range 1..4). v18 mounts
 * of v17 pools rely on the SB version check rejecting first; in-place
 * forward-compat at the value layer is NOT supported. */
typedef enum {
    STM_EXTENT_KIND_HOT  = 0x01u,
    STM_EXTENT_KIND_COLD = 0x02u,
} stm_extent_kind;

/* BLAKE3-256 hash length (32 bytes). For COLD extents, names the CAS
 * index entry whose backing replicas hold the chunk's ciphertext. */
#define STM_EXTENT_HASH_LEN     32u

/*
 * Per-extent record. Mirrors ARCH §11.6.1 stm_extent_v2 in spirit —
 * stores the modeled fields (ds, ino, off, len, replicas, gen). The
 * `paddrs[0..n_replicas-1]` array carries every replica paddr (each
 * on a distinct device per the pool's redundancy profile); the
 * higher slots `[n_replicas..STM_EXTENT_MAX_REPLICAS)` are zero
 * (sentinel) and do not refer to any block. Compression / xxh
 * fields are stored on disk (P7-3 layout) but the in-RAM MVP only
 * carries the logical-correctness fields modeled by extent.tla.
 *
 * Replication semantics (P7-6): each replica holds a bytewise-
 * identical copy of the AEAD ciphertext+tag of the same plaintext,
 * encrypted ONCE with the canonical nonce (paddrs[0], gen, serial). The
 * scrub β cb walks the replica array; on AEAD-tag failure at any
 * replica, rewrites from a verified replica per bptr.tla.
 */
typedef struct {
    uint64_t dataset_id;                          /* > 0 */
    uint64_t ino;                                 /* > 0 */
    uint64_t off;                                 /* byte offset within file */
    uint64_t len;                                 /* extent length in bytes; ≥ 1 */
    /* P7-CAS / v18: kind discriminator. HOT extents use paddrs[]; COLD
     * extents use content_hash[]. STM_EXTENT_KIND_HOT is the default;
     * stm_extent_write / _overwrite / _reflink stamp HOT, while the
     * sync layer's MigrateToCold path uses stm_extent_write_cold. */
    stm_extent_kind kind;
    uint8_t  n_replicas;                          /* HOT: 1..STM_EXTENT_MAX_REPLICAS; COLD: 0 */
    uint64_t paddrs[STM_EXTENT_MAX_REPLICAS];     /* HOT: valid 0..n_replicas-1; COLD: zeros */
    uint8_t  content_hash[STM_EXTENT_HASH_LEN];   /* COLD: BLAKE3-256; HOT: zeros */
    uint64_t gen;                                 /* write_gen; nonce uniqueness */
    uint64_t serial;                              /* HOT: the write's (nonce); COLD: 0 */
    /* P7-10: key_id of the dataset DEK that AEAD-encrypted the extent.
     * Resolved at read time via stm_sync_get_dek(dataset_id, key_id).
     * key_id 0 is the dataset's first DEK; rotation advances by 1.
     * Stored on disk at value offset 56 (le64), repurposing the always-
     * zero `xxh` slot from v14. extent.tla::ExtentRec.key_id (typed). */
    uint64_t key_id;
    /* P7-16: origin (dataset_id, ino, offset) at which this extent's
     * AEAD ciphertext was first written. For freshly-written extents
     * origin = (dataset_id, ino, off); for reflinked extents origin is
     * INHERITED from the source — so two reflink-siblings sharing the
     * same `paddrs` reconstruct the SAME AEAD AD at read/scrub time
     * and AEGIS-256 verify succeeds across the share. Tampering with
     * origin requires defeating the metadata-tree (btnode) AEAD; the
     * field is no weaker than the live (dataset_id, ino, off) was for
     * non-reflinked extents. extent.tla::ExtentRec.origin_*. */
    uint64_t origin_dataset_id;
    uint64_t origin_ino;
    uint64_t origin_off;
    /* P7-16 / R48 P0-1: link_gen — gen at which THIS record was
     * inserted into the live extent index (separate from `gen` which
     * is the AEAD encryption gen, inherited from src for reflinks).
     * Used by the send/recv pipeline's incremental gen filter so a
     * reflinked record created in window (S_from, S_to] is included
     * even though its `gen` (= src's AEAD gen) may predate
     * S_from.extent_txg. For freshly-written extents link_gen == gen;
     * for reflinked extents link_gen == current_txg-at-reflink-time
     * (caller-provided to stm_extent_reflink). */
    uint64_t link_gen;
    /* P7-CAS-11: per-COLD-extent read-frequency counter for the
     * promotion (cold → hot) heuristic. Incremented by
     * stm_sync_read_extent_locked's COLD branch after every successful
     * decrypt; reset to 1 if the record's last_read_gen is more than
     * `decay_window` txgs behind the current gen (windowed-counting
     * scheme; v1 simple, v2 may switch to exponential decay). HOT
     * extents always have read_count == 0; the on-disk decoder enforces
     * this via the bytes-96..108 anti-tamper check. Saturating uint32:
     * a cold extent read 4 billion times stays at UINT32_MAX rather
     * than wrapping (`bytes_promoted` accounting still scales). */
    uint32_t read_count;
    /* P7-CAS-11: gen at which read_count was last incremented (or
     * reset). Used by the promote-policy step's recency filter
     * (`min_recency_txgs` — only inos with last_read_gen >= cutoff
     * are eligible). HOT records always have last_read_gen == 0
     * (encoder + decoder enforce). Freshly-migrated COLD records
     * have last_read_gen == 0 (sentinel: "never read yet") — the
     * struct initializer in stm_extent_migrate_to_cold leaves the
     * field zero, and the first read after migration triggers the
     * sentinel-reset path in stm_extent_record_promote_read_hit
     * (count = 1, last_read_gen = current_gen). With
     * last_read_gen == 0 the eligibility check
     * `last_read_gen >= cutoff` necessarily fails, so a never-read
     * extent is never a promotion candidate — correct behavior. */
    uint64_t last_read_gen;
} stm_extent_record;

struct stm_extent_index;
typedef struct stm_extent_index stm_extent_index;

/*
 * Create a new extent index. `current_txg` becomes the initial txg
 * counter; later operations advance it via _advance_txg.
 *
 * Returns STM_OK on success. STM_EINVAL on NULL out. STM_ENOMEM if
 * allocation fails.
 */
STM_MUST_USE
stm_status stm_extent_index_create(uint64_t current_txg,
                                      stm_extent_index **out);

/*
 * Release the index. Frees all extent records. Caller must ensure no
 * concurrent access.
 */
void stm_extent_index_close(stm_extent_index *idx);

/*
 * Read the current txg.
 */
STM_MUST_USE
stm_status stm_extent_index_current_txg(const stm_extent_index *idx,
                                           uint64_t *out_txg);

/*
 * Advance the internal txg counter. Refuses regression
 * (new_txg < current_txg) with STM_EINVAL. Equal value is a no-op.
 *
 * Models extent.tla::AdvanceTxg.
 */
STM_MUST_USE
stm_status stm_extent_index_advance_txg(stm_extent_index *idx,
                                           uint64_t new_txg);

/*
 * Insert a fresh extent for (`dataset_id`, `ino`) covering [`off`,
 * `off`+`len`) backed by the replica set `paddrs[0..n_paddrs)`,
 * stamped with `write_gen`. No existing extent for (ds, ino) may
 * overlap [off, off+len). All paddrs in the new replica set must be
 * fresh from any live extent's replica set (extent.tla::
 * LiveReplicasDisjoint).
 *
 * Refusals:
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - len == 0 (STM_EINVAL — extent.tla::LengthPositive).
 *   - n_paddrs < 1 OR n_paddrs > STM_EXTENT_MAX_REPLICAS (STM_EINVAL —
 *     extent.tla::ReplicasNonEmpty / ReplicaCountBounded).
 *   - any paddrs[i] == 0 (STM_EINVAL — reserved sentinel).
 *   - any pair paddrs[i] == paddrs[j] for i != j (STM_EINVAL —
 *     within-replica-set distinctness).
 *   - write_gen > current_txg (STM_EINVAL — extent.tla::BirthTxgBound).
 *   - any paddrs[i] already used by a live extent's replica set
 *     (STM_EEXIST — extent.tla::LiveReplicasDisjoint), checked only in
 *     STRATUM_BUILD_TESTING_HOOKS builds and only against trees that
 *     read: a production build trusts the allocator for it.
 *   - any existing live extent of (ds, ino) overlaps [off, off+len)
 *     (STM_EEXIST — extent.tla::NoOverlapWithinIno).
 *   - off + len overflows uint64 (STM_EOVERFLOW).
 *
 * Models extent.tla::Write. Pure insert — no extent is dropped.
 * Use stm_extent_overwrite for the COW path.
 */
STM_MUST_USE
stm_status stm_extent_write(stm_extent_index *idx,
                              uint64_t dataset_id, uint64_t ino,
                              uint64_t off, uint64_t len,
                              const uint64_t *paddrs, size_t n_paddrs,
                              uint64_t write_gen, uint64_t key_id);

/*
 * COW overwrite: drop every live extent of (ds, ino) overlapping
 * [`off`, `off`+`len`), then insert a fresh extent backed by the
 * replica set `new_paddrs[0..n_new_paddrs)` stamped with `write_gen`.
 *
 * Refusals: same as stm_extent_write, plus:
 *   - any new_paddrs[i] equals any paddr in any to-be-dropped
 *     extent's replica set (cycle — caller bug). Refused with
 *     STM_EINVAL.
 *
 * On success:
 *   - *out_dropped_gens, where a variant takes it and it is not NULL, receives
 *     a malloc'd array parallel to the paddrs: each block's birth gen, which a
 *     snapshot's routing needs (stm_snapshot_index_born_after).
 *   - *out_dropped_paddrs receives a malloc'd array of every paddr
 *     in every dropped extent's replica set, flattened (caller owns;
 *     MUST `free()`). Caller MUST route each via
 *     `stm_snapshot_index_overwrite_block` (composes with
 *     dead_tree.tla::Drop).
 *   - *out_n_dropped is the array length (sum of replica counts of
 *     dropped extents).
 *   - When zero extents were dropped (overwrite into a hole),
 *     *out_dropped_paddrs is NULL and *out_n_dropped is 0.
 *
 * On failure, *out_dropped_paddrs is NULL and *out_n_dropped is 0;
 * the index is unchanged -- except STM_EWEDGED: the new record is in and
 * an overlapped one could not be deleted (a delete prepends a delta in the
 * engine, which can fail), so the index overlaps. The out-args then hold
 * the blocks of the records that did go, and the caller must keep the
 * index from committing.
 *
 * Models extent.tla::Overwrite.
 */
STM_MUST_USE
stm_status stm_extent_overwrite(stm_extent_index *idx,
                                  uint64_t dataset_id, uint64_t ino,
                                  uint64_t off, uint64_t len,
                                  const uint64_t *new_paddrs,
                                  size_t n_new_paddrs,
                                  uint64_t write_gen, uint64_t key_id,
                                  uint64_t **out_dropped_paddrs,
                                  size_t *out_n_dropped);

/* One record of a pieced overwrite: [off, off+len) on `paddrs`. */
typedef struct {
    uint64_t        off;
    uint64_t        len;
    const uint64_t *paddrs;
    size_t          n_paddrs;
    uint64_t        serial;
} stm_extent_piece;

/*
 * stm_extent_overwrite with the new data in `n` records: pieces[0..n)
 * lie end to end in ascending order, and together they replace every
 * live extent of (ds, ino) overlapping their union, in one hold of the
 * index lock. The checks of stm_extent_overwrite apply to every piece,
 * and no block may appear in two. As stm_extent_overwrite: the out-args
 * hold the blocks of every record that went; a failure before the first
 * record went answers its cause with the index unchanged, one after
 * answers STM_EWEDGED.
 *
 * Models extent.tla::Overwrite once per piece: the pieces are disjoint,
 * so the end state is the same.
 */
STM_MUST_USE
stm_status stm_extent_overwrite_pieces(stm_extent_index *idx,
                                         uint64_t dataset_id, uint64_t ino,
                                         const stm_extent_piece *pieces,
                                         size_t n,
                                         uint64_t write_gen, uint64_t key_id,
                                         uint64_t **out_dropped_paddrs,
                                         size_t *out_n_dropped,
                                         uint64_t **out_dropped_gens);

/*
 * Truncate (ds, ino) to `new_size` bytes: drop every live extent
 * whose off ≥ new_size. Partial-extent shrinking (an extent crossing
 * the boundary) is NOT modeled in this MVP — see "OUT OF SCOPE" in
 * the module preamble. Spec: extent.tla::Truncate.
 *
 * On success:
 *   - *out_dropped_paddrs receives a malloc'd array of dropped paddrs
 *     (caller owns; MUST `free()`).
 *   - *out_n_dropped is the array length.
 *   - If nothing was dropped, *out_dropped_paddrs is NULL and
 *     *out_n_dropped is 0.
 *
 * Refusals:
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - STM_EWEDGED: some records deleted and one not, as
 *     stm_extent_punch_range.
 */
STM_MUST_USE
stm_status stm_extent_truncate(stm_extent_index *idx,
                                  uint64_t dataset_id, uint64_t ino,
                                  uint64_t new_size,
                                  uint64_t **out_dropped_paddrs,
                                  size_t *out_n_dropped);

/*
 * P7-12: peek-only count of past-truncation extents + their total
 * replicas, without mutating the index. Returns the exact buffer
 * sizes a subsequent `stm_extent_truncate_into` will need. Pure
 * read; idempotent.
 *
 * If nothing would be dropped, `*out_n_extents = *out_n_replicas_total
 * = 0`. Used by `stm_sync_truncate` to pre-allocate Phase 3 buffers
 * BEFORE Phase 2's overwrite, eliminating the R41 P3-1 case-(b)
 * partial-state hazard (Phase 3 ENOMEM after Phase 2 succeeded).
 */
STM_MUST_USE
stm_status stm_extent_truncate_peek(const stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t new_size,
                                       size_t *out_n_extents,
                                       size_t *out_n_replicas_total);

/*
 * P8-POSIX-7b: drop every extent at (ds, ino) whose range is FULLY
 * contained in [off, off+len). Models extent.tla::PunchHole.
 *
 * Refuses with STM_ENOTSUPPORTED if any extent crosses either
 * boundary (off OR off+len) — partial-extent punch is not in MVP
 * scope. Caller's policy: refuse non-block-aligned ranges before
 * calling.
 *
 * Returned `*out_dropped_paddrs` is a malloc'd array of every paddr
 * across every dropped extent's replica set, owned by the caller —
 * caller frees AND ROUTES each paddr through the snapshot dead-list
 * (P5-1) + alloc free pool. `*out_n_dropped_paddrs` is the count.
 * If no extent is fully contained, returns STM_OK with both nulled.
 *
 * Refusals:
 *   - NULL idx (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - len == 0 (STM_EINVAL).
 *   - Crossing extent at boundary (STM_ENOTSUPPORTED).
 *   - STM_ENOMEM if the dropped-paddrs buffer can't grow.
 *   - STM_EWEDGED: some records deleted and one not; the out-args hold the
 *     blocks of those that went (as stm_extent_overwrite).
 */
STM_MUST_USE
stm_status stm_extent_punch_range(stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       uint64_t **out_dropped_paddrs,
                                       size_t *out_n_dropped_paddrs,
                                       uint64_t **out_dropped_gens);

/*
 * P8-POSIX-7b: shift every extent at (ds, ino) whose off >= cutoff
 * by `delta`, signed. delta < 0 implements COLLAPSE_RANGE (shift
 * down); delta > 0 implements INSERT_RANGE (shift up).
 *
 * Preconditions enforced inline (refusal returns STM_ENOTSUPPORTED):
 *   - For COLLAPSE (delta < 0): no extent overlaps [cutoff + delta,
 *     cutoff). Equivalently, every extent either has off + len <=
 *     cutoff + delta OR off >= cutoff. (The "punched" range is
 *     already empty.)
 *   - For INSERT (delta > 0): no extent crosses the cutoff (no
 *     extent's range straddles cutoff). Shifted extents must not
 *     exceed STM_FS_RECORDSIZE_MAX-derived end-of-file cap.
 *
 * Effect: below cutoff, untouched. Every record at or above it is
 * taken out, then put back at off + delta; paddrs/replicas/gen/key_id/
 * origin unchanged, only the (off) key changes. One hold of the extent
 * index's mutex. A failed delete puts the records already taken out
 * back where they were and answers its error. A failed put leaves its
 * record out of the index and sets *out_torn: the caller must stop
 * that state from committing. *out_torn is false otherwise.
 * *out_moved (NULL allowed) is true when a record moved, false when none
 * lay at or above cutoff and on any failure.
 *
 * Refusals (more in addition to the preconditions above):
 *   - NULL idx OR NULL out_torn (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - delta == 0 (STM_EINVAL — no-op caller; should short-circuit).
 *   - cutoff + delta underflows OR overflows uint64_t (STM_EINVAL).
 *   - STM_ENOMEM if the shift workspace can't grow.
 */
STM_MUST_USE
stm_status stm_extent_shift_range_keys(stm_extent_index *idx,
                                            uint64_t dataset_id, uint64_t ino,
                                            uint64_t cutoff,
                                            int64_t  delta,
                                            bool *out_torn,
                                            bool *out_moved);

/*
 * P7-12: truncate using caller-provided pre-allocated buffers.
 *
 * `drop_idx_buf[drop_idx_cap]` is internal scratch (records the
 * dropped record indices for the compacting walk). `paddrs_buf
 * [paddrs_cap]` is the output (flattened replica paddrs of every
 * dropped extent). Both buffers are caller-owned; this function
 * NEVER allocates.
 *
 * Sizing: caller MUST first call `stm_extent_truncate_peek` and
 * allocate `drop_idx_cap >= out_n_extents`, `paddrs_cap >=
 * out_n_replicas_total`. Bigger is fine. Smaller surfaces as
 * STM_ERANGE — atomic, the index is unchanged.
 *
 * Peek-then-allocate-then-into under one outer lock (stm_sync_truncate's
 * pattern) cannot fail for want of a buffer. Each record's delete still
 * prepends a delta in the engine, which can fail (STM_ENOMEM; a seal is
 * waited out): before any record went the index is unchanged; after, the
 * call answers STM_EWEDGED.
 *
 * Returns:
 *   STM_OK         — drops committed; *out_n_dropped populated;
 *                     paddrs_buf[0..*out_n_dropped) holds dropped
 *                     paddrs in record-then-replica order.
 *   STM_ERANGE     — drop_idx_cap or paddrs_cap insufficient;
 *                     index unchanged; *out_n_dropped = 0.
 *   STM_EWEDGED    -- some records deleted and one not: the index is half
 *                     truncated; paddrs_buf[0..*out_n_dropped) holds the
 *                     blocks of those that went, and the caller must keep
 *                     the index from committing.
 *   STM_EINVAL     — bad args (NULL idx/buffers/out, zero ds/ino).
 */
STM_MUST_USE
stm_status stm_extent_truncate_into(stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t new_size,
                                       size_t *drop_idx_buf, size_t drop_idx_cap,
                                       uint64_t *paddrs_buf, size_t paddrs_cap,
                                       size_t *out_n_dropped,
                                       uint64_t *gens_buf);

/*
 * Drop every live extent for (ds, ino). Used on file unlink.
 *
 * Same out-arg semantics as truncate. Models extent.tla::DeleteFile.
 */
STM_MUST_USE
stm_status stm_extent_delete_file(stm_extent_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    uint64_t **out_dropped_paddrs,
                                    size_t *out_n_dropped);

/*
 * P7-16: Reflink — insert a new extent record at (`dst_dataset_id`,
 * `dst_ino`, `dst_off`) inheriting `paddrs[0..n_paddrs)`, `gen`,
 * `key_id`, AND the (`origin_dataset_id`, `origin_ino`, `origin_off`)
 * triple from a SOURCE extent. The resulting record shares its replica
 * set with the source — both extents AEAD-decrypt under the same AD
 * because `origin_*` is invariant across reflink siblings (extent.tla
 * ::SharedReplicasAreCohabit).
 *
 * Caller MUST have already bumped allocator refcounts on each paddr —
 * this API just inserts the record. Atomicity at the sync layer.
 *
 * Refusals:
 *   - dst_dataset_id == 0 OR dst_ino == 0 (STM_EINVAL).
 *   - origin_dataset_id == 0 OR origin_ino == 0 (STM_EINVAL — origin
 *     fields must be valid).
 *   - len == 0 (STM_EINVAL — extent.tla::LengthPositive).
 *   - n_paddrs out of bounds OR any paddr == 0 OR within-set duplicate
 *     (STM_EINVAL).
 *   - dst overlap: an existing live extent at (dst_dataset_id, dst_ino)
 *     overlaps [dst_off, dst_off + len) (STM_EEXIST).
 *   - SharedReplicasAreCohabit violation: any paddr in the new replica
 *     set already lives in another extent record whose (replicas, gen,
 *     key_id, origin_*) tuple differs (STM_EEXIST). Catches the
 *     "partial-overlap" and "different-origin" buggy patterns. Checked
 *     only in STRATUM_BUILD_TESTING_HOOKS builds, against trees that
 *     read; the sync layer's reflink copies its source record, so a
 *     production build holds it by construction.
 *
 * Models extent.tla::Reflink. Caller-provided origin lets the sync
 * layer pass the SRC's origin (inherited) rather than the dst's
 * live identity (a buggy "rotates origin" implementation).
 */
STM_MUST_USE
stm_status stm_extent_reflink(stm_extent_index *idx,
                                uint64_t dst_dataset_id, uint64_t dst_ino,
                                uint64_t dst_off, uint64_t len,
                                const uint64_t *paddrs, size_t n_paddrs,
                                uint64_t gen, uint64_t serial, uint64_t key_id,
                                uint64_t origin_dataset_id,
                                uint64_t origin_ino,
                                uint64_t origin_off,
                                uint64_t link_gen);

/*
 * P7-CAS: insert a COLD extent record at (`dataset_id`, `ino`, `off`)
 * covering [`off`, `off`+`len`) referencing `content_hash` (the BLAKE3-
 * 256 of the chunk's plaintext). The CAS index entry at `content_hash`
 * MUST exist + its refcount MUST already be bumped — this API just
 * inserts the extent record. Atomicity at the sync layer.
 *
 * `origin_*` is the (dataset_id, ino, off) at which the chunk's
 * plaintext was first stored (== the live position for fresh
 * migrations; differs only for reflinked-then-migrated extents in
 * future cross-dataset paths).
 *
 * Refusals:
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - len == 0 (STM_EINVAL — extent.tla::LengthPositive).
 *   - content_hash all-zero (STM_EINVAL — reserved sentinel).
 *   - gen > current_txg (STM_EINVAL — extent.tla::BirthTxgBound).
 *   - off + len overflows uint64 (STM_EOVERFLOW).
 *   - any existing live extent of (ds, ino) overlaps [off, off+len)
 *     (STM_EEXIST — extent.tla::NoOverlapWithinIno; cas.tla::
 *     NoOverlapWithinIno extends to cover hot+cold).
 *
 * Models cas.tla::MigrateToCold's cold-extent-record insert. Pure
 * insert — no extent is dropped. The caller (sync_migrate_to_cold)
 * separately drops the source hot extent before invoking this on a
 * per-chunk basis.
 */
STM_MUST_USE
stm_status stm_extent_write_cold(stm_extent_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    uint64_t off, uint64_t len,
                                    const uint8_t content_hash[STM_EXTENT_HASH_LEN],
                                    uint64_t gen, uint64_t key_id,
                                    uint64_t origin_dataset_id,
                                    uint64_t origin_ino,
                                    uint64_t origin_off,
                                    uint64_t link_gen);

/*
 * P7-CAS-2: atomic per-extent hot→cold swap. Drops the existing live
 * HOT extent at exactly (`dataset_id`, `ino`, `off`) (matching `len`)
 * AND inserts a COLD extent at the same coordinates referencing
 * `content_hash`. Returns the dropped HOT extent's replica paddrs in
 * `out_paddrs[0..*out_n_replicas)` (caller-owned cap of
 * STM_EXTENT_MAX_REPLICAS) for routing through the sync layer's
 * refcount-aware drop helper AFTER this call returns.
 *
 * Atomic at the index level: the swap holds extent_idx.lock across both
 * the drop and the insert, so no observer ever sees a state where the
 * (ds, ino, off, len) range is empty (which would let a concurrent
 * inserter slip in). The swap therefore preserves NoOverlapWithinIno
 * across the transition.
 *
 * The caller has already (a) read+decrypted the source HOT extent's
 * plaintext, (b) BLAKE3-hashed it to `content_hash`, (c) populated
 * the CAS index entry at `content_hash` (insert on miss; ref-bump on
 * hit), and (d) written the chunk's ciphertext to the CAS replicas
 * (on miss). This API focuses on the extent-tree mutation only.
 *
 * `gen` / `key_id` / `origin_*` / `link_gen` are stamped on the new
 * COLD extent record. For fresh migrations origin_* equals the live
 * position; key_id matches the source HOT extent's stamped key_id (so
 * subsequent rehydrate can re-encrypt under a fresh key without
 * re-deriving). `link_gen` mirrors the reflink contract (gen at which
 * THIS record was inserted into the live extent index, not the AEAD
 * gen of the underlying chunk).
 *
 * Refusals:
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - origin_dataset_id == 0 OR origin_ino == 0 (STM_EINVAL).
 *   - len == 0 (STM_EINVAL — extent.tla::LengthPositive).
 *   - content_hash all-zero (STM_EINVAL — reserved sentinel).
 *   - gen > current_txg OR link_gen > current_txg (STM_EINVAL —
 *     extent.tla::BirthTxgBound).
 *   - off + len OR origin_off + len overflows uint64 (STM_EOVERFLOW /
 *     STM_EINVAL).
 *   - No HOT extent at exactly (ds, ino, off) (STM_ENOENT).
 *   - The matching extent has a different `len` than the caller
 *     supplied (STM_EINVAL — partial migrate not modeled).
 *   - The matching extent is COLD already (STM_EINVAL — caller bug;
 *     COLD extents go through rehydrate, not migrate).
 *   - out_paddrs == NULL OR out_n_replicas == NULL (STM_EINVAL).
 *
 * On STM_OK: out_paddrs[0..*out_n_replicas) holds the dropped HOT
 * extent's replica paddrs in the original record's slot order. Caller
 * MUST route each through `sync_drop_paddr_locked` (P7-16 / R48 P1-1
 * refcount-aware) BEFORE the next sync_commit. On any non-OK return
 * the index is unchanged and *out_n_replicas is 0.
 *
 * Models cas.tla::MigrateToCold (the "drop hot, insert cold" core
 * transition); the AEAD chunk write + CAS index update + paddr drop-
 * route compose at the sync layer (`stm_sync_migrate_to_cold`).
 */
STM_MUST_USE
stm_status stm_extent_migrate_to_cold(stm_extent_index *idx,
                                         uint64_t dataset_id, uint64_t ino,
                                         uint64_t off, uint64_t len,
                                         const uint8_t content_hash[STM_EXTENT_HASH_LEN],
                                         uint64_t gen, uint64_t key_id,
                                         uint64_t origin_dataset_id,
                                         uint64_t origin_ino,
                                         uint64_t origin_off,
                                         uint64_t link_gen,
                                         uint64_t out_paddrs[STM_EXTENT_MAX_REPLICAS],
                                         uint8_t  *out_n_replicas);

/*
 * P7-CAS-11: atomic per-extent cold→hot swap (the inverse of
 * stm_extent_migrate_to_cold). Drops the existing live COLD extent at
 * exactly (`dataset_id`, `ino`, `off`) (matching `len`) AND inserts a
 * HOT extent at the same coordinates referencing the caller-provided
 * fresh replica set. Returns the dropped COLD extent's content_hash
 * via `out_content_hash` for the caller to route through
 * `stm_cas_deref` AFTER this call returns.
 *
 * The caller has already (a) read+decrypted the cold chunk's
 * plaintext via the source CAS replicas + pool metadata key + stm_ad_cas,
 * (b) reserved fresh `new_paddrs` from the allocator, and (c) AEAD-
 * encrypted the same plaintext under the new (paddr_0, gen, serial) nonce +
 * stm_ad_extent + the dataset's CURRENT DEK, and (d) replicated the
 * ciphertext bytewise to all `new_paddrs`. This API mutates the
 * extent-tree only.
 *
 * Atomic at the index level: the swap holds extent_idx.lock across both
 * the drop and the insert, so no observer ever sees a state where the
 * (ds, ino, off, len) range is empty (which would let a concurrent
 * inserter slip in). Preserves NoOverlapWithinIno across the
 * transition.
 *
 * `gen` / `key_id` / `origin_*` / `link_gen` are stamped on the new
 * HOT extent record. For freshly-promoted extents origin_* equals the
 * live position (the previous cold record's origin is INHERITED from
 * the original HOT-side write — but on promote we re-AEAD-encrypt
 * under fresh paddrs so the new HOT extent's AD is reconstructible
 * from the live identity, the same as a fresh stm_extent_write would
 * stamp). `link_gen` mirrors the reflink contract (gen at which THIS
 * record was inserted into the live extent index, NOT the AEAD gen
 * of the underlying ciphertext).
 *
 * Refusals:
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - origin_dataset_id == 0 OR origin_ino == 0 (STM_EINVAL).
 *   - len == 0 (STM_EINVAL — extent.tla::LengthPositive).
 *   - n_replicas not in [1, STM_EXTENT_MAX_REPLICAS] (STM_EINVAL).
 *   - any new_paddrs[i] == 0 OR within-set duplicate (STM_EINVAL).
 *   - gen > current_txg OR link_gen > current_txg (STM_EINVAL).
 *   - off + len OR origin_off + len overflows uint64 (STM_EOVERFLOW).
 *   - expect NULL, or not a COLD record at (ds, ino, off) of `len`
 *     (STM_EINVAL).
 *   - No extent at exactly (ds, ino, off) (STM_ENOENT).
 *   - The extent there is not `expect` (stm_extent_same_record): it
 *     changed, or another moved there, since the caller read it, as a
 *     range shift does under the index lock alone (STM_ESTALE).
 *   - out_content_hash == NULL (STM_EINVAL).
 *
 * On STM_OK: out_content_hash holds the dropped COLD extent's
 * content_hash. Caller MUST route through `stm_cas_deref` BEFORE the
 * next sync_commit so the cas refcount stays consistent with the live
 * cold extent count. On any non-OK return the index is unchanged and
 * out_content_hash is zeroed.
 *
 * Models cas.tla::RehydrateOnWrite (the "drop cold, insert hot" core
 * transition); the AEAD chunk read + new HOT replica reservation +
 * cas index deref compose at the sync layer (stm_sync_promote_to_hot).
 */
STM_MUST_USE
stm_status stm_extent_promote_swap_to_hot(stm_extent_index *idx,
                                            uint64_t dataset_id, uint64_t ino,
                                            uint64_t off, uint64_t len,
                                            const stm_extent_record *expect,
                                            const uint64_t *new_paddrs,
                                            uint8_t n_replicas,
                                            uint64_t gen, uint64_t serial,
                                            uint64_t key_id,
                                            uint64_t origin_dataset_id,
                                            uint64_t origin_ino,
                                            uint64_t origin_off,
                                            uint64_t link_gen,
                                            uint8_t out_content_hash[STM_EXTENT_HASH_LEN]);

/*
 * Whether b is the record a: every field but the read counters, which a
 * COLD read moves under the index lock alone.
 */
bool stm_extent_same_record(const stm_extent_record *a,
                            const stm_extent_record *b);

/*
 * A HOT piece that replaces part of a COLD record
 * (stm_extent_promote_swap_to_hot_pieces).
 */
typedef struct {
    uint64_t len;
    uint64_t serial;
    uint64_t paddrs[STM_EXTENT_MAX_REPLICAS];
} stm_extent_hot_piece;

/*
 * As stm_extent_promote_swap_to_hot, for a COLD record longer than a HOT
 * extent may be, or one a fragmented pool writes back in shorter runs: it
 * is replaced by n_pieces HOT records (at least one, each at least a byte),
 * back to back from `off`, whose lens sum to `len`; piece i's origin_off is
 * origin_off plus the lens before it, and every piece has n_replicas
 * paddrs, all distinct. The first piece replaces the COLD record under its
 * key and the rest are inserted after it, so a failure inserting one after
 * the first answers STM_EWEDGED with the index holding a prefix of the
 * pieces and not the record: the caller wedges and leaves every piece's
 * blocks allocated. Any other refusal changes nothing.
 */
STM_MUST_USE
stm_status stm_extent_promote_swap_to_hot_pieces(stm_extent_index *idx,
                                                 uint64_t dataset_id,
                                                 uint64_t ino,
                                                 uint64_t off, uint64_t len,
                                                 const stm_extent_record *expect,
                                                 const stm_extent_hot_piece *pieces,
                                                 size_t n_pieces,
                                                 uint8_t n_replicas,
                                                 uint64_t gen, uint64_t key_id,
                                                 uint64_t origin_dataset_id,
                                                 uint64_t origin_ino,
                                                 uint64_t origin_off,
                                                 uint64_t link_gen,
                                                 uint8_t out_content_hash[STM_EXTENT_HASH_LEN]);

/*
 * P7-CAS-11: bump the read counter on the COLD extent record at
 * (`dataset_id`, `ino`, `off`). Called by the sync layer's COLD-read
 * path (stm_sync_read_extent_locked's COLD branch) after every
 * successful chunk decrypt. Windowed-count semantics:
 *   - If `current_gen - last_read_gen` exceeds `decay_window` (or if
 *     the field is at its u64 sentinel 0): reset count = 1.
 *   - Else: count = saturating_add(count, 1) (clamped at UINT32_MAX).
 *   - Either way: last_read_gen = current_gen.
 *
 * No-op (returns STM_OK) for HOT extents — the counter is COLD-only.
 *
 * Refusals:
 *   - NULL idx (STM_EINVAL).
 *   - dataset_id == 0 OR ino == 0 (STM_EINVAL).
 *   - current_gen > current_txg (STM_EINVAL — caller drift).
 *   - No live extent at (ds, ino, off): STM_OK no-op (race-tolerant —
 *     a concurrent overwrite, truncate, or migrate may have removed
 *     the record between the sync-layer read and this counter bump).
 *
 * The C-impl is best-effort: counter mutations are non-load-bearing
 * heuristic state, so spurious updates or skipped updates don't
 * compromise any soundness invariant — the worst outcome is a less-
 * accurate promotion decision. Crash before commit loses any in-flight
 * counter bumps (acceptable per the heuristic's MVP scope).
 */
STM_MUST_USE
stm_status stm_extent_record_promote_read_hit(stm_extent_index *idx,
                                                uint64_t dataset_id,
                                                uint64_t ino,
                                                uint64_t off,
                                                uint64_t current_gen,
                                                uint64_t decay_window);

/*
 * Per-chunk descriptor for `stm_extent_migrate_to_cold_chunked` (P7-CAS-4b).
 *
 * Each chunk represents one cold-extent record that the chunked-migrate
 * inserts atomically alongside the drop of the source HOT extent. The
 * chunks must tile the source range [src_off, src_off + src_len) exactly:
 *   - chunks[0].off == src_off
 *   - for i > 0: chunks[i].off == chunks[i-1].off + chunks[i-1].len
 *   - chunks[n-1].off + chunks[n-1].len == src_off + src_len
 *   - all chunks[i].len > 0
 *   - all chunks[i].content_hash non-zero (zero is the sentinel)
 *
 * Composes cas.tla::ChunkedMigrateToColdK2 (and its K-fold generalization
 * by induction on chunk count). The AEAD AD on each chunk's CAS chunk is
 * stm_ad_cas(pool_uuid, content_hash) — independent per chunk.
 */
typedef struct {
    uint64_t off;                                   /* absolute file offset */
    uint64_t len;                                   /* > 0, in bytes */
    uint8_t  content_hash[STM_EXTENT_HASH_LEN];     /* BLAKE3-256 of chunk plaintext */
} stm_extent_cold_chunk;

/*
 * Atomically replace the source HOT extent at (ds, ino, src_off, src_len)
 * with `n_chunks` COLD extent records tiling the same byte range.
 * P7-CAS-4b — the FastCDC-driven extension of `stm_extent_migrate_to_cold`.
 *
 * Behavior:
 *   - Find the matching HOT extent at (ds, ino, src_off). Verify
 *     existence, kind=HOT, len=src_len. Capture the dropped paddrs.
 *   - Put chunks[0] as a COLD record over the src record (the same key),
 *     then chunks[1..n_chunks-1]. Each put can fail in the engine: the
 *     first leaves the index unchanged and answers its cause; a later
 *     one leaves it half migrated and answers STM_EWEDGED, and the
 *     caller must keep the index from committing.
 *   - Each chunk's record fields:
 *       (ds, ino, off, len) — from chunks[i].
 *       kind = COLD; n_replicas = 0; paddrs = zeros.
 *       content_hash = chunks[i].content_hash.
 *       gen = src_gen; key_id = src_key_id (inherited from the source
 *         HOT extent).
 *       origin_dataset_id = src_origin_dataset_id; origin_ino =
 *         src_origin_ino. origin_off = src_origin_off + (chunks[i].off
 *         - src_off) — preserving origin chains across chunked migrate.
 *       link_gen = link_gen (current_gen of the migrate operation).
 *
 * Atomicity: extent_idx.lock is held across all mutations. NoOverlap-
 * WithinIno is preserved by the tile property — chunks pairwise disjoint
 * by construction (precondition checks) and other extents in (ds, ino)
 * either don't overlap src's range (already true pre-call) or are
 * exactly src (being replaced atomically).
 *
 * Refuses with STM_EINVAL if:
 *   - idx, chunks NULL OR n_chunks == 0.
 *   - dataset_id == 0, ino == 0, src_origin_dataset_id == 0,
 *     src_origin_ino == 0, src_len == 0, any chunks[i].len == 0.
 *   - Chunks don't tile [src_off, src_off+src_len) exactly.
 *   - Any chunk's content_hash is all-zero.
 *   - src_gen > current_txg, link_gen > current_txg, src_origin_off
 *     overflows.
 *   - n_chunks == 1 (callers should use stm_extent_migrate_to_cold for
 *     the K=1 case).
 *
 * Refuses STM_ENOENT if no HOT extent exists at (ds, ino, src_off).
 * STM_ECORRUPT if the matching record's n_replicas is out of bounds.
 *
 * Returns STM_OK with out_paddrs[0..*out_n_replicas) filled with the
 * dropped HOT replicas. Caller routes each through
 * sync_drop_paddr_locked.
 */
STM_MUST_USE
stm_status stm_extent_migrate_to_cold_chunked(
        stm_extent_index *idx,
        uint64_t dataset_id, uint64_t ino,
        uint64_t src_off, uint64_t src_len,
        const stm_extent_cold_chunk *chunks, size_t n_chunks,
        uint64_t src_gen, uint64_t src_key_id,
        uint64_t src_origin_dataset_id,
        uint64_t src_origin_ino,
        uint64_t src_origin_off,
        uint64_t link_gen,
        uint64_t out_paddrs[STM_EXTENT_MAX_REPLICAS],
        uint8_t  *out_n_replicas);

/*
 * P7-CAS-17: cross-extent FastCDC at migrate time. Atomically replace ALL
 * HOT extents at (dataset_id, ino) with `n_chunks` COLD records tiling the
 * union of the dropped HOT extents' offset range.
 *
 * The multi-source extension of stm_extent_migrate_to_cold_chunked: extends
 * the ChunkedMigrate pattern from "1 src extent → K chunks within
 * src.range" to "N src extents → K chunks tiling the union range." The
 * caller pre-computes K chunks at content-defined boundaries by running
 * FastCDC across the concatenated plaintext of all N HOT extents — which
 * is what unlocks cross-file dedup (NOVEL #3, ROADMAP §10.2): two files
 * with content-shifted overlap dedupe at content-defined chunk boundaries
 * after migrate, regardless of how their HOT extents were split at write
 * time.
 *
 * Behavior:
 *   - Scan records[] for all extents at (ds, ino). Refuse with STM_ENOTSUPPORTED
 *     if ANY COLD extent exists at (ds, ino) (caller must fall back to
 *     per-extent migrate for partially-migrated files; this API requires
 *     all-HOT input), or if the extents differ in gen, key_id or origin
 *     (written in different transactions, under different keys, or
 *     reflinked from different files). Refuse with STM_ENOENT if no
 *     extents found.
 *   - Validate the HOT extents tile [first.off, first.off + total_len)
 *     contiguously (no gaps; sparse files refused with STM_ENOTSUPPORTED —
 *     concatenating non-contiguous plaintext would chunk synthetic zero
 *     padding which doesn't represent file content).
 *   - Validate `chunks[]` tile the same range exactly. Refuse with
 *     STM_EINVAL on tile failure, zero-len chunks, or zero-hash chunks.
 *   - Capture all dropped HOT paddrs into a heap-allocated array.
 *   - Under idx->lock, delete every matching HOT extent, then put every
 *     new COLD record. A delete or put can fail in the engine: before
 *     any record went the index is unchanged and the call answers the
 *     cause (out-args NULL); after, it is half migrated and the call
 *     answers STM_EWEDGED with the blocks of the HOT records that went,
 *     and the caller must keep the index from committing.
 *
 * Stamp values for new COLD records:
 *   (ds, ino, off, len) — from chunks[i].
 *   kind = COLD; n_replicas = 0; paddrs = zeros.
 *   content_hash = chunks[i].content_hash.
 *   gen = link_gen; key_id = key_id; link_gen = link_gen.
 *   origin_dataset_id = ds; origin_ino = ino; origin_off = chunks[i].off.
 *   read_count = 0; last_read_gen = 0 (fresh COLD: never read yet).
 *
 * Note that origin_* values name the (ds, ino, off) of the COLD chunk
 * itself rather than of any source HOT extent. Cross-extent FastCDC
 * fundamentally re-fragments the file, so per-source origin chains
 * don't compose — the chunk's own coords are the canonical origin.
 *
 * Refuses with STM_EINVAL if: idx/chunks/out_dropped_paddrs/out_n_dropped_paddrs
 * NULL; dataset_id == 0; ino == 0; n_chunks == 0; any chunks[i].len == 0;
 * any chunks[i].len > EX_LEN_MAX_24BIT; any chunks[i].content_hash all-zero;
 * link_gen == 0 OR > current_txg; chunks don't tile contiguously.
 *
 * Returns STM_OK with *out_dropped_paddrs (heap-allocated; caller frees
 * via free()) and *out_n_dropped_paddrs filled with the total paddr count
 * across all dropped HOT extents (sum of n_replicas). Caller routes each
 * paddr through sync_drop_paddr_locked — same drop-route semantics as
 * the existing chunked API.
 */
STM_MUST_USE
stm_status stm_extent_migrate_whole_ino_to_cold(
        stm_extent_index *idx,
        uint64_t dataset_id, uint64_t ino,
        const stm_extent_cold_chunk *chunks, size_t n_chunks,
        uint64_t key_id,
        uint64_t link_gen,
        uint64_t **out_dropped_paddrs,
        size_t *out_n_dropped_paddrs,
        uint64_t **out_dropped_gens);

/*
 * Look up the live extent of (ds, ino) covering byte offset `off`.
 * On STM_OK, *out_extent is filled. STM_ENOENT if `off` falls in a
 * hole (no extent covers it). STM_EINVAL on bad args.
 *
 * A node of the tree that does not read (stm_dataset_status_is_damage) takes the
 * records away that are in it and no other: its status only where one of them may
 * cover `off`. For the lookup below a hole ends where one of them may begin.
 */
STM_MUST_USE
stm_status stm_extent_lookup_at(const stm_extent_index *idx,
                                   uint64_t dataset_id, uint64_t ino,
                                   uint64_t off,
                                   stm_extent_record *out_extent);

/*
 * As stm_extent_lookup_at, and on STM_ENOENT (off in a hole) sets
 * *out_next to the least start of an extent of (ds, ino) past `off`,
 * UINT64_MAX when none: where the hole ends. A read answers a hole's
 * zeros only up to there. STM_EINVAL if out_next is NULL.
 */
STM_MUST_USE
stm_status stm_extent_lookup_or_next(const stm_extent_index *idx,
                                     uint64_t dataset_id, uint64_t ino,
                                     uint64_t off,
                                     stm_extent_record *out_extent,
                                     uint64_t *out_next);

/*
 * Lock-free metadata-read sibling of stm_extent_lookup_at — the
 * offset-covering counterpart of stm_inode_lookup_concurrent. Phase
 * 9.8-LF-3b: composes stm_dataset_index_get_engine +
 * stm_btree_engine_scan_range_concurrent under the caller's EBR pin;
 * skips the extent module's index lock entirely.
 *
 * Contract — identical to stm_extent_lookup_at (offset-covering match,
 * STM_ENOENT for holes, the extent.tla::NoOverlapWithinIno first-match
 * guarantee) EXCEPT:
 *
 *   - `ebr` is the calling thread's registered EBR handle. The caller
 *     MUST have already called stm_ebr_enter(ebr) before this call and
 *     stm_ebr_exit(ebr) after.
 *     The call may drop and re-enter that pin while it resolves the
 *     dataset engine (stm_dataset_index_get_engine_pinned), so hold
 *     no EBR-protected pointer across it.
 *
 *   - A seal the wait-free scan gives up on is met by a TRY of the
 *     engine's serial_mu (stm_btree_engine_scan_moment_or_trylock), so
 *     STM_EBUSY means only that serial_mu was held: leave the pin, wait
 *     in stm_btree_engine_backoff, and call again.
 *
 *   - No internal lock is taken on the extent index. Concurrency-safety
 *     of the lookup rests on the engine's MVCC publish (LF-2) and the
 *     EBR pin; same writer-vs-base-node tear caveat as the other
 *     _concurrent reads (LF-2 production gate: writers on fs->global
 *     EX, readers on fs->global SH).
 *
 *   - The dataset's engine is materialised through stm_dataset_index's
 *     internal mutex, then the scan runs lock-free against it.
 *
 *   - Single-extent first-match (per `NoOverlapWithinIno`): it reads the
 *     records that start in the 128 KiB before the offset, and further
 *     back (a record's greatest length) only where none does, with no
 *     allocation. The answer is that of one moment of the tree. Between
 *     the puts of a write that lays several records down, that moment
 *     may lack one: a caller beside such a writer has to notice it.
 *
 * Returns the same status codes as stm_extent_lookup_at, plus
 * STM_EINVAL if `ebr` is NULL. But a node that does not read ends it wherever it
 * comes to one: a caller asks stm_extent_lookup_at then, outside the pin.
 */
STM_MUST_USE
stm_status stm_extent_lookup_at_concurrent(const stm_extent_index *idx,
                                              stm_ebr_thread *ebr,
                                              uint64_t dataset_id, uint64_t ino,
                                              uint64_t off,
                                              stm_extent_record *out_extent);

/*
 * The concurrent twin of stm_extent_lookup_or_next: same pin contract
 * as stm_extent_lookup_at_concurrent; a dataset the index lacks is a
 * hole with no next (UINT64_MAX).
 */
STM_MUST_USE
stm_status stm_extent_lookup_or_next_concurrent(const stm_extent_index *idx,
                                                stm_ebr_thread *ebr,
                                                uint64_t dataset_id,
                                                uint64_t ino, uint64_t off,
                                                stm_extent_record *out_extent,
                                                uint64_t *out_next);

/*
 * Look up the live extent backed by `paddr`. Used by the production
 * scrub cb (P7-5) to resolve paddr → bptr at verify time: the cb is
 * invoked with a paddr and needs the (ds, ino, off, len, gen) of the
 * containing extent to reconstruct AD + nonce for AEAD verify.
 *
 * Match semantics: exact equality with `record.paddr`. Live-paddr
 * `PaddrFreshness` (the C impl's narrowing of extent.tla's
 * monotonic `used_paddrs`) guarantees at most one live extent has
 * any given paddr — first match suffices. Mid-extent paddrs (a
 * paddr in [base+1, base+nblocks)) DO NOT match — only the base
 * paddr each extent record carries does.
 *
 * Returns STM_OK with `*out_extent` filled on match; STM_ENOENT if
 * no live extent has paddr == queried (a metadata block, bootstrap
 * region, or trailing block of a multi-block extent — the
 * production cb treats ENOENT as "no extent verify path; charge
 * to OK"); STM_EINVAL on NULL args or paddr == 0 (reserved).
 */
STM_MUST_USE
stm_status stm_extent_lookup_by_paddr(const stm_extent_index *idx,
                                         uint64_t paddr,
                                         stm_extent_record *out_extent);

/*
 * Iterate every live extent of (ds, ino) in off-ascending order.
 * Returns false from the callback to terminate early. Callback runs
 * under the index's mutex; MUST NOT call back into stm_extent_*
 * (deadlock — ERRORCHECK mutex returns EDEADLK on reentry). The
 * record pointer passed to the callback is valid only for the
 * callback's lifetime — DO NOT retain it past the callback's return
 * (a concurrent mutator may realloc the records array, leaving the
 * saved pointer dangling). R34 P3-1.
 *
 * Returns: STM_OK on completion (whether cb terminated early or not),
 * STM_EINVAL on bad args, STM_ENOMEM if the temporary order index
 * fails to allocate.
 */
typedef bool (*stm_extent_iter_cb)(const stm_extent_record *e, void *ctx);

STM_MUST_USE
stm_status stm_extent_iter(const stm_extent_index *idx,
                              uint64_t dataset_id, uint64_t ino,
                              stm_extent_iter_cb cb, void *ctx);

/*
 * As `stm_extent_iter`, for the extents that overlap [off, end) alone, one
 * that starts before `off` and reaches into it with them. It reads those and
 * what lies near `off`, not the file. An empty range touches none.
 *
 * It ends at damage only where a node that does not read may hold one of them, and so
 * does every change of the extents in a range: beside such a node a file can be written.
 * An extent that covers all of [off, end) is the only one, whatever lies behind its key.
 */
STM_MUST_USE
stm_status stm_extent_iter_touching(const stm_extent_index *idx,
                                    uint64_t dataset_id, uint64_t ino,
                                    uint64_t off, uint64_t end,
                                    stm_extent_iter_cb cb, void *ctx);

/*
 * A change of [off, end) of (ds, ino) failed with `why`: whether every later one can only
 * fail too, since a node that may hold an extent of the range, or would take the key of a
 * new one there, is damaged for good. Two
 * readings from the medium say so, one after the other, and the device still reads
 * something else after each. false where it is away, or where the range reads now.
 */
STM_MUST_USE
bool stm_extent_range_is_lost(stm_extent_index *idx, uint64_t dataset_id, uint64_t ino,
                              uint64_t off, uint64_t end, stm_status why);

/*
 * Iterate every live extent of `dataset_id` (any ino) in
 * (ino, off)-ascending order, for a caller that does not know which
 * inos exist. A snapshot's set is stm_extent_iter_ds_at's. Same locking +
 * cb-borrowed-pointer rules as `stm_extent_iter`.
 *
 * May run outside every fs lock (no caller does today): it walks inside an
 * EBR pin, so a destroy, rollback or create unwind that retires the engine
 * mid-walk neither waits for it nor frees the engine under it. A
 * dataset absent at the start, or destroyed under a walk that then fails,
 * has no records (STM_OK, no callback); a walk that fails after its tree
 * was replaced walks the new one.
 *
 * Returns STM_OK, STM_EINVAL, STM_ENOMEM, or the scan's error (a seal is
 * waited out).
 */
STM_MUST_USE
stm_status stm_extent_iter_ds(const stm_extent_index *idx,
                                 uint64_t dataset_id,
                                 stm_extent_iter_cb cb, void *ctx);

/*
 * Whether `dataset_id` holds a COLD extent: `*out_has` is set true at the
 * first one found, in the engine's order, with no sort and no copy of the
 * set. Takes no lock: it reads the engine in bounded slices, each inside an
 * EBR pin it resolves the engine in, so a caller outside fs->global is safe
 * from a retire under the scan, and no writer, commit or retire waits for
 * it. The answer is the tree's as the scan passed it: true means a COLD
 * record was there; false while extents change beside it can miss one that
 * moved behind the scan (a shift of keys, a rollback's older tree), which
 * the login's promote, the only caller, takes up at the next login. A
 * dataset absent, or destroyed under the scan, holds none (STM_OK, false).
 * Returns STM_EINVAL on NULL or dataset 0, STM_ENOMEM, or the scan's error
 * (STM_ECORRUPT from a live engine; from a retired one the scan resolves
 * the engine again; a seal is waited out).
 */
STM_MUST_USE
stm_status stm_extent_ds_has_cold(const stm_extent_index *idx,
                                  uint64_t dataset_id, bool *out_has);

/*
 * stm_extent_iter_ds over a captured tree: what a snapshot's view holds,
 * however the live tree has moved on since. An all-zero triple is an empty
 * dataset's capture and holds nothing. The triple is opened on a
 * throwaway engine, and no index lock is held across the walk or the
 * callbacks: the caller keeps the snapshot from its delete for the call
 * (stm_snapshot_long_hold), as its delete is what frees the tree's nodes.
 */
STM_MUST_USE
stm_status stm_extent_iter_ds_at(stm_extent_index *idx, uint64_t dataset_id,
                                 uint64_t root_paddr, uint64_t root_gen,
                                 const uint8_t root_csum[32],
                                 stm_extent_iter_cb cb, void *ctx);

/*
 * Count live extents in the index (across all datasets / inos).
 */
STM_MUST_USE
stm_status stm_extent_count(const stm_extent_index *idx,
                               size_t *out_count);

/*
 * Count live extents for a specific (ds, ino).
 */
STM_MUST_USE
stm_status stm_extent_count_for_ino(const stm_extent_index *idx,
                                       uint64_t dataset_id, uint64_t ino,
                                       size_t *out_count);

/*
 * Count live extents for (ds, ino) up to `limit`: *out_count is the
 * count, or `limit` when there are at least that many.
 */
STM_MUST_USE
stm_status stm_extent_count_for_ino_upto(const stm_extent_index *idx,
                                         uint64_t dataset_id, uint64_t ino,
                                         size_t limit, size_t *out_count);

/*
 * The key range [lo, hi] of the first `max` records of (ds, ino), in the order of
 * their offsets, and how many they are; *out_n 0 leaves the keys unset.
 */
STM_MUST_USE
stm_status stm_extent_some_keys(const stm_extent_index *idx,
                                uint64_t dataset_id, uint64_t ino, size_t max,
                                uint8_t lo[STM_EXTENT_RECORD_KEY_BYTES],
                                uint8_t hi[STM_EXTENT_RECORD_KEY_BYTES],
                                size_t *out_n);

/*
 * Deletes the first records of (ds, ino) by offset, at most `max`: for a
 * file nobody can read, whose records may go a few at a time. *out_recs is
 * a malloc'd array of the *out_n that went (NULL for none); the caller frees
 * it, and routes their blocks and references.
 * STM_EWEDGED: some went and one did not, as stm_extent_punch_range.
 */
STM_MUST_USE
stm_status stm_extent_drop_some(stm_extent_index *idx,
                                uint64_t dataset_id, uint64_t ino, size_t max,
                                stm_extent_record **out_recs, size_t *out_n);

/* ========================================================================= */
/* Persistence (9.7-impl-1c-v: per-dataset metadata-tree engines).            */
/*                                                                            */
/* As of 9.7-impl-1c-v the extent module owns NO storage of its own. Each    */
/* dataset's extent records live in that dataset's per-dataset btree_engine  */
/* (the substrate from 9.7-impl-1c-i), keyed by `stm_metakey_compose`:       */
/*                                                                            */
/*   key (17 bytes): le8 STM_METAKEY_KIND_EXTENT || be64 ino                 */
/*                   || be64 file_offset                                      */
/*   value (108 bytes): kind-discriminated (HOT / COLD) layout per P7-CAS    */
/*   /v18 + v21 tail — unchanged from 9.6-impl-4d.                            */
/*                                                                            */
/* The dataset id is folded into the engine's AEAD additional-data via the   */
/* engine's tree_id; cross-dataset substitution attacks fail decrypt.        */
/* That is why the key no longer carries the dataset_id prefix it had at    */
/* P7-3 / 9.6-impl-4d.                                                        */
/*                                                                            */
/* The pool-global `ub_extent_root` / `ub_extent_root_gen` /                  */
/* `ub_extent_root_csum` fields are stamped ZERO at 1c-v; the extent_csum    */
/* slot in the pool Merkle root is also zero bytes. The per-dataset engine  */
/* roots are transitively covered by `main_csum` (the dataset_index tree's  */
/* root csum, which serializes each slot's (di_tree_root, di_root_gen,      */
/* di_root_csum) triple). Full UB field retirement to reserved-on-the-wire  */
/* happens at 1c-vi when all four pool-global engines (inode, dirent, xattr,*/
/* extent) are retired together.                                             */
/*                                                                            */
/* Cross-pool perf forward-note (9.6-impl-4d carry, sharpened at 1c-v):     */
/* `stm_extent_lookup_by_paddr`, `stm_extent_count`, and the mount-time     */
/* validate sweep all iterate EVERY PRESENT dataset's engine, scanning its  */
/* EXTENT subspace. Bounded by N_datasets × extents-per-dataset; acceptable */
/* at small-N and infrequent (scrub β / count). An in-RAM paddr→extent      */
/* index would lift the scrub cost; deferred until perf data justifies it.  */
/* The writes (`stm_extent_write` / `_overwrite_pieces` / `_reflink`) scan  */
/* the pool only in STRATUM_BUILD_TESTING_HOOKS builds, as an oracle that    */
/* passes over a tree that does not read. A production write trusts the     */
/* allocator for LiveReplicasDisjoint and cohabit (the argument is at       */
/* ex_oracle_pass_damage in extent_index.c); the mount sweep checks both    */
/* on every build.                                                          */
/* ========================================================================= */

/*
 * 9.7-impl-1c-v: attach the dataset index. The extent module borrows
 * the `ds_idx` pointer; the caller MUST keep it alive for the extent
 * index's lifetime. The attach is one-time — re-binding returns
 * STM_EINVAL.
 *
 * Lifetime: idx and ds_idx are typically both owned by stm_sync; they
 * are created together at open and destroyed together at close. The
 * borrow is safe by construction in the production path.
 *
 * Every public extent op resolves the dataset's per-dataset engine via
 * the attached ds_idx, lazily opening the engine on first use per
 * `stm_dataset_index_get_engine`.
 *
 * Refusals:
 *   - NULL idx OR NULL ds_idx (STM_EINVAL).
 *   - Re-attach (STM_EINVAL — the attach is one-time).
 */
STM_MUST_USE
stm_status stm_extent_index_attach_dataset_index(stm_extent_index *idx,
                                                stm_dataset_index *ds_idx);

/*
 * The pool's data blocks that no extent record names: the chunks of COLD
 * data, which the content index has. An stm_extent_others_fn calls `name`,
 * with `to`, once for each replica of each: its first block, the bytes in it
 * without their tag, and the hash by which COLD records name the chunk. It
 * stops at an answer that is not STM_OK and gives that back.
 */
typedef stm_status (*stm_extent_run_fn)(void *to, uint64_t paddr, uint64_t len,
                                        const uint8_t hash[STM_EXTENT_HASH_LEN]);
typedef stm_status (*stm_extent_others_fn)(void *ctx, stm_extent_run_fn name, void *to);

/*
 * What contradicts what, for a pool that is only read. `places` counts the
 * stretches of blocks that more than one write claims. `files` counts the
 * files with a record that names a block of one, or with two extents that
 * overlap; the first of them, by dataset and number, are in `named`. A place
 * whose data only snapshots name has no file here.
 */
#define STM_EXTENT_CONFLICTS_NAMED 64u
typedef struct {
    uint64_t places;
    uint64_t files;
    uint32_t n;                 /* how many are in `named` */
    struct { uint64_t dataset_id, ino; } named[STM_EXTENT_CONFLICTS_NAMED];
} stm_extent_conflicts;

/*
 * 9.7-impl-1c-v: mount-time validator. After every PRESENT dataset's
 * engine has been opened and the per-dataset slot triples loaded, the
 * sync layer calls this to perform the cross-pool sweep that
 * `stm_extent_index_load_at` used to do as a single tree scan:
 *
 *   - max(write_gen) across every extent record → bumps current_txg
 *     so post-mount writes pass BirthTxgBound;
 *   - NoOverlapWithinIno across every (ds, ino);
 *   - no block in the runs of two HOT records, unless both name one write
 *     (SharedReplicasAreCohabit): the same blocks, length, gen, serial, key
 *     and origin. A COLD record names no block. Those of its data are in
 *     this through `others` (NULL for none): each run that it names is a
 *     write of its own, which has a block in common with no other. Only
 *     the blocks of the devices in `devices` are asked, bit n for device
 *     n, and those of any device past 63; on the rest only that no two
 *     runs of `others` begin at one block;
 *   - Length / origin / off+len-overflow per-record invariants from
 *     ex_decode_value.
 *
 * A dataset whose own walk fails with damage (a node that does not
 * read or check: STM_ECORRUPT, STM_EBADTAG, STM_EIO; a record that does
 * not decode) is marked DAMAGED (stm_dataset_index_mark_damaged) and
 * the sweep goes on without it: its records leave the cross-pool
 * checks, and the pool mounts without the dataset (OPEN-BUGS (ca)). The
 * txg floor needs none of its records: the sync raises current_txg to
 * the pool's current_gen after the load. Every later walk of the index
 * leaves a damaged dataset out.
 *
 * Records of trees that walked whole can break a cross-pool invariant, and
 * then neither tree can be blamed. With `found` NULL, for a pool that is
 * written, that is STM_ECORRUPT: the next free of one would give away what
 * the other names. With `found`, for a pool that is only read, the check goes
 * on, says there what contradicts what, and answers STM_OK: nothing is freed,
 * and every block is checked by its tag as it is read, so a file whose block
 * another write took does not read there (STM_EBADTAG). Where extents of one
 * file overlap, the one that begins first is what is read. In such a mount each
 * lookup reads all the records that begin within the longest length before its
 * offset, for the trees of snapshots too, which nothing here compares.
 *
 * Returns STM_OK on a clean sweep (damaged datasets included);
 * STM_ECORRUPT as above; STM_ENOMEM when there is no memory for the check,
 * which holds 24 bytes for each replica of each HOT record and for each run of
 * `others`; a mark's own failure (STM_ENOMEM, STM_EBUSY); what `others`
 * answers; any other walk status; STM_EINVAL pre-attach. `others` runs without
 * the index's lock: first, and once more when there is something to name.
 */
STM_MUST_USE
stm_status stm_extent_index_mount_validate(stm_extent_index *idx, uint64_t devices,
                                           stm_extent_others_fn others,
                                           void *others_ctx,
                                           stm_extent_conflicts *found);

/*
 * Asked of each record of one tree, whether what it names is there: each replica of a HOT one
 * has `nblocks` blocks at the least. An answer that is not STM_OK ends the walk and is given
 * back.
 */
typedef stm_status (*stm_extent_held_fn)(void *ctx, const stm_extent_record *r,
                                         uint32_t nblocks);

/*
 * Whether a mount that writes would take the pool with one more tree live: the one at
 * (root_paddr, root_gen, root_csum), of dataset `dataset_id`, which a clone or a rollback is
 * about to make so. It asks of all live trees and of this one what mount_validate asks with
 * `found` NULL, and changes nothing. A dataset that is marked damaged is asked too, since the
 * next open begins without marks. One whose tree does not read leaves the comparison, as it
 * would there; but where a device does not give a tree that is not marked, STM_EIO: the next
 * open may read it. `without` is a dataset whose own tree goes for this one, 0 for none. With
 * `held`, that is asked of each record of this tree. It costs what the check of a mount does, and
 * as much memory.
 *
 * STM_ECORRUPT where it would not, or where this tree does not read (STM_EBADTAG, STM_EIO as
 * well); STM_ENOMEM; what `others` or `held` answers; STM_EINVAL for a NULL argument,
 * dataset 0, or pre-attach.
 *
 * Concurrency: the caller lets no writer in, and keeps the tree's nodes from reuse.
 */
STM_MUST_USE
stm_status stm_extent_index_validate_with(stm_extent_index *idx, uint64_t devices,
                                          stm_extent_others_fn others, void *others_ctx,
                                          uint64_t without, uint64_t dataset_id,
                                          uint64_t root_paddr, uint64_t root_gen,
                                          const uint8_t root_csum[32],
                                          stm_extent_held_fn held, void *held_ctx);

/*
 * Re-verify on a live index. Same shape as mount_validate but used as
 * an explicit integrity check (e.g., test harnesses). It asks the blocks
 * of every device, so a sound pool that a mount takes can fail it once an
 * evacuation has begun, or with a FAULTED device. Returns
 * STM_OK on a clean sweep; STM_ECORRUPT on violation; STM_ENOMEM as
 * above; STM_EINVAL pre-attach.
 */
STM_MUST_USE
stm_status stm_extent_index_verify(const stm_extent_index *idx);

/* Per-data-paddr callback for stm_extent_index_collect_engine_data_
 * paddrs_at. `paddr` is one HOT-extent replica block. Return 0 to
 * continue, nonzero to stop (the collect then returns STM_OK). */
typedef int (*stm_extent_paddr_cb)(uint64_t paddr, void *ctx);

/*
 * 9.7-impl-4c (rollback data-extent reclamation): enumerate every
 * DATA-tier (stm_alloc-class) replica paddr referenced by the frozen
 * tree at an arbitrary `(root_paddr, root_gen, root_csum)` triple,
 * invoking `cb` once per HOT-extent replica paddr.
 *
 * Walks the EXTENT subspace of a THROWAWAY read-only engine opened at
 * the triple (delegating the throwaway-engine open + bounded scan to
 * stm_dataset_index_scan_engine_range_at on the attached dataset
 * index), decodes each 108-byte extent value, and for every HOT
 * extent calls `cb(paddrs[i])` for i in [0, n_replicas). COLD extents
 * are decoded + validated but contribute NO paddr — their backing
 * storage is the content-addressed (CAS) tier, reclaimed separately
 * (9.7-impl-4c-ii). A node is Merkle + AEAD verified as the scan
 * descends; a corrupt node / value aborts with the decode error.
 *
 * The rollback mechanism calls this on the pre-rollback live root AND
 * the snapshot root, then set-differences the two paddr sets to find
 * the post-snapshot DATA divergence to stm_alloc_free. A paddr a HOT
 * extent reflink-shares appears once per referencing extent — the
 * caller's set-difference + dedup handles cohabitation (a paddr the
 * snapshot tree still references survives).
 *
 * Of a record written before generation `born_lo` no paddr is given.
 * An all-zero triple is the "empty dataset" sentinel (STM_OK, `cb`
 * never invoked). Returns STM_EINVAL on NULL idx / NULL cb /
 * dataset_id == 0 / the extent index's dataset index unattached,
 * STM_ECORRUPT / STM_EBADTAG on a Merkle / AEAD / value-decode
 * failure, STM_ENOMEM / device errors otherwise. A nonzero `cb`
 * return stops the walk early and is NOT itself an error (STM_OK).
 *
 * Concurrency: takes the extent index's lock only to read its dataset index,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for the
 * walk, as for stm_dataset_index_scan_engine_range_at.
 */
STM_MUST_USE
stm_status stm_extent_index_collect_engine_data_paddrs_at(
                                       stm_extent_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       uint64_t born_lo,
                                       stm_extent_paddr_cb cb,
                                       void *cb_ctx);

/* One COLD extent record surfaced by
 * stm_extent_index_collect_engine_cold_records_at. `ino` / `off` are
 * the extent's logical key; `content_hash` is the CAS key the rollback
 * derefs; `gen` / `link_gen` are the record-identity discriminator the
 * rollback merge uses to tell a SHARED cold record from a diverged one
 * (see the function doc). */
typedef struct {
    uint64_t ino;
    uint64_t off;
    uint8_t  content_hash[STM_EXTENT_HASH_LEN];
    uint64_t gen;
    uint64_t link_gen;
} stm_extent_cold_ref;

/* Per-COLD-record callback for
 * stm_extent_index_collect_engine_cold_records_at. Return 0 to
 * continue, nonzero to stop (the collect then returns STM_OK). The
 * `rec` pointer is valid only for the callback's duration. */
typedef int (*stm_extent_cold_record_cb)(const stm_extent_cold_ref *rec,
                                           void *ctx);

/*
 * 9.7-impl-4c-ii (rollback cold-extent reclamation): enumerate every
 * COLD extent record of the frozen tree at an arbitrary
 * `(root_paddr, root_gen, root_csum)` triple, invoking `cb` once per
 * COLD record.
 *
 * Sibling of stm_extent_index_collect_engine_data_paddrs_at: the same
 * throwaway-engine EXTENT-subspace walk, but emits the COLD records
 * (HOT extents are decoded + validated but contribute nothing — their
 * storage is the stm_alloc tier reclaimed by the _data_paddrs_at
 * sibling). Each emitted record carries its logical key (ino, off),
 * its CAS content_hash, and the (gen, link_gen) identity pair.
 *
 * The rollback mechanism calls this on the pre-rollback live root AND
 * the snapshot root. A COLD record's CAS hash holds one refcount taken
 * at the record's creation; the rollback merges the two record sets by
 * (ino, off) and stm_cas_derefs each old-tree COLD record that is NOT
 * the same logical record as a snapshot-tree COLD record at the same
 * key. A per-hash count subtraction would be WRONG — content-defined
 * dedup lets distinct records share a hash, so a diverged record and an
 * unrelated snapshot record sharing a hash would cancel and leak the
 * refcount. `link_gen` (the gen at which a record entered the live
 * extent index — snapshot creation forces a commit, so a snapshot's
 * records all carry link_gen <= the snapshot gen while a post-snapshot
 * diverged record carries a strictly higher one) is the load-bearing
 * record-identity discriminator.
 *
 * An all-zero triple is the "empty dataset" sentinel (STM_OK, `cb`
 * never invoked). Returns STM_EINVAL on NULL idx / NULL cb /
 * dataset_id == 0 / the extent index's dataset index unattached,
 * STM_ECORRUPT / STM_EBADTAG on a Merkle / AEAD / value-decode
 * failure, STM_ENOMEM / device errors otherwise. A nonzero `cb`
 * return stops the walk early and is NOT itself an error (STM_OK).
 *
 * Concurrency: takes the extent index's lock only to read its dataset index,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for the
 * walk, as for stm_dataset_index_scan_engine_range_at.
 */
STM_MUST_USE
stm_status stm_extent_index_collect_engine_cold_records_at(
                                       stm_extent_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       stm_extent_cold_record_cb cb,
                                       void *cb_ctx);

/* What a salvage walk of a tree's extent records could not read. */
typedef struct {
    uint64_t unreadable_nodes;    /* passed over, with every record under them */
    uint64_t undecodable_records; /* in nodes that read, values that did not decode */
    stm_status first_unreadable;  /* what the first passed-over node answered */
} stm_extent_salvage_stats;

typedef int (*stm_extent_record_cb)(const stm_extent_record *rec, void *ctx);

/*
 * Every extent record, HOT and COLD, of the tree at an arbitrary triple
 * that reads, for a caller that must act on each one there is (a dataset
 * destroy drops them): a node that does not read with a damage status
 * (stm_dataset_status_is_damage) is passed over and counted
 * (stm_dataset_index_scan_engine_range_salvage_at), and so is a record
 * whose key or value does not decode. Any other failure stops the walk
 * and is returned. `out` (non-NULL, else STM_EINVAL) is zeroed first. A
 * nonzero `cb` return stops the walk (STM_OK). An all-zero triple is the
 * empty dataset (STM_OK, `cb` never invoked).
 *
 * Concurrency: takes the extent index's lock only to read its dataset index,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for the
 * walk, as for stm_dataset_index_scan_engine_range_at.
 */
STM_MUST_USE
stm_status stm_extent_index_collect_engine_records_salvage_at(
                                       stm_extent_index *idx,
                                       uint64_t dataset_id,
                                       uint64_t root_paddr,
                                       uint64_t root_gen,
                                       const uint8_t root_csum[32],
                                       stm_extent_record_cb cb,
                                       void *cb_ctx,
                                       stm_extent_salvage_stats *out);

/*
 * 9.7-impl-5b (snap-view EXTENT-mode file content reads): look up the
 * single extent record covering (frozen_ino, off) inside the frozen
 * tree at an arbitrary `(root_paddr, root_gen, root_csum)` triple.
 *
 * Mechanism: open a throwaway read-only btree_engine at the triple via
 * stm_dataset_index_scan_engine_range_at, scan the EXTENT subspace
 * bounded to `ino`, decode each value, and return the first record
 * whose [rec.off, rec.off + rec.len) contains `off`. STM_ENOENT when
 * no extent at the ino covers `off` (POSIX hole — the caller's read
 * branch surfaces zeros).
 *
 * `dataset_id` is the EXTENT-key's per-dataset subspace selector AND
 * the AEAD-AD's tree-id binding — passing the wrong dataset_id is the
 * confused-deputy attack the cross-dataset gate refuses one layer up
 * at `fs_synth_snap_lookup`.
 *
 * An all-zero (paddr, gen) triple is the "empty dataset" sentinel —
 * returns STM_ENOENT (no records). Returns STM_EINVAL on NULL idx /
 * NULL out_extent / NULL root_csum / dataset_id == 0 / ino == 0 /
 * extent index's dataset index unattached, STM_ECORRUPT / STM_EBADTAG
 * on a Merkle / AEAD / value-decode failure, STM_ENOMEM / device
 * errors otherwise.
 *
 * Concurrency: takes the extent index's lock only to read its dataset index,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for the
 * walk, as for stm_dataset_index_scan_engine_range_at.
 */
STM_MUST_USE
stm_status stm_extent_index_lookup_at_root(stm_extent_index *idx,
                                              uint64_t dataset_id,
                                              uint64_t root_paddr,
                                              uint64_t root_gen,
                                              const uint8_t root_csum[32],
                                              uint64_t ino, uint64_t off,
                                              stm_extent_record *out_extent);

/*
 * As stm_extent_index_lookup_at_root, and on STM_ENOENT sets *out_next
 * to the least start of an extent of (ds, ino) past `off` in that
 * frozen tree, UINT64_MAX when none. STM_EINVAL if out_next is NULL.
 */
STM_MUST_USE
stm_status stm_extent_index_lookup_or_next_at_root(stm_extent_index *idx,
                                                   uint64_t dataset_id,
                                                   uint64_t root_paddr,
                                                   uint64_t root_gen,
                                                   const uint8_t root_csum[32],
                                                   uint64_t ino, uint64_t off,
                                                   stm_extent_record *out_extent,
                                                   uint64_t *out_next);

/*
 * R167 P1-1: count HOT EXTENT records whose `key_id` matches `want_key_id`
 * inside a frozen tree at `(root_paddr, root_gen, root_csum)`. The
 * `stm_sync_keyschema_sweep` consults this on every PRESENT snapshot of
 * the dataset before pruning a RETIRED `key_id` — without it, the sweep
 * would prune a DEK still referenced by a snap-captured extent, and a
 * subsequent snap-view EXTENT read (impl-5b) would return STM_ECORRUPT
 * for on-disk data that is actually intact.
 *
 * Counts HOT records only — COLD records reference the pool-global
 * `metadata_key`, not per-dataset DEKs, so they cannot block the
 * per-dataset sweep. Same throwaway-engine substrate as
 * `_collect_engine_data_paddrs_at` (EXTENT-subspace scan + per-value
 * decode).
 *
 * `out_count` receives the count on STM_OK; SIZE_MAX is reserved as
 * the "scan failed (assume non-zero refs)" sentinel by callers that
 * must fail-safe on transient errors. SIZE_MAX is NEVER produced by
 * this function — the function returns STM_OK + `*out_count`, or a
 * non-OK status with `*out_count` unmodified.
 *
 * An all-zero triple is the "empty dataset" sentinel — returns STM_OK
 * with `*out_count = 0`. Returns STM_EINVAL on NULL idx / NULL
 * root_csum / NULL out_count / dataset_id == 0 / extent index's
 * dataset index unattached, STM_ECORRUPT / STM_EBADTAG on a Merkle /
 * AEAD / value-decode failure, STM_ENOMEM / device errors otherwise.
 *
 * Concurrency: takes the extent index's lock only to read its dataset index,
 * and walks unlocked. The caller keeps the triple's nodes from reuse for the
 * walk, as for stm_dataset_index_scan_engine_range_at.
 */
STM_MUST_USE
stm_status stm_extent_index_count_key_id_refs_at(stm_extent_index *idx,
                                                   uint64_t dataset_id,
                                                   uint64_t root_paddr,
                                                   uint64_t root_gen,
                                                   const uint8_t root_csum[32],
                                                   uint64_t want_key_id,
                                                   size_t *out_count);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_EXTENT_H */
