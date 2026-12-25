/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Superblock / uberblock on-disk format.
 *
 * ARCHITECTURE §5: the pool's per-device label layout + the 4 KiB
 * uberblock that sits in every ring slot. Each commit produces a new
 * uberblock; mount selects the authoritative one by gen + quorum.
 *
 * This header is the canonical format definition. Any change to field
 * positions or sizes is a format change, bumping STM_UB_VERSION and
 * requiring the feature-flags dance described in ARCHITECTURE §5.2
 * (compat / ro-compat / incompat). We use _Static_assert below to
 * wedge the struct sizes so accidental padding changes get caught at
 * compile time.
 *
 * Endianness: every multi-byte number is little-endian, but for those in a
 * tree's keys. Access via
 * stm_load_le* / stm_store_le* in types.h; never cast directly.
 *
 * Phase 3 MVP (this file) defines the layout + encode/decode. The
 * semantics of individual fields (tree roots, roster management,
 * merkle root) fill in as subsequent Phase 3 and Phase 4 work lands.
 * Unused fields in Phase 3 tests are zeroed.
 */
#ifndef STRATUM_V2_SUPER_H
#define STRATUM_V2_SUPER_H

#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* Constants.                                                                 */
/* ========================================================================= */

/* 8-byte magic at the head of every uberblock. ASCII "STRATUM2" — as an
 * on-disk little-endian uint64 the bytes read S,T,R,A,T,U,M,2 in order
 * when viewed with `xxd` on the raw block. */
#define STM_UB_MAGIC          UINT64_C(0x324d555441525453) /* "STRATUM2" */

/* Format version. Bumped on incompatible layout changes.
 *
 * v1 → v2 (Phase 4 chunk P4-1): carved ub_merkle_root_salt[32]
 * from ub_reserved (unchanged offset; field size shrunk). v1 pools
 * had this region zero, so v2 readers cannot treat a v1 uberblock
 * as having a populated salt — hence the version bump.
 *
 * v2 → v3 (Phase 4 chunk P4-3b R9 P0-1): carved
 * ub_alloc_root_gen[8 bytes le64] from ub_reserved. Records the
 * gen at which ub_alloc_root's tree was AEAD-encrypted — may
 * differ from ub_gen when a mount-claim UB advances the gen
 * counter past orphan metadata writes without rewriting the tree.
 * v2 pools had this region zero, which AEAD-decrypts as nonce
 * gen=0 — would fail-loud at mount, but the version bump makes
 * the intent explicit and refuses v2 mounts up-front.
 *
 * v3 → v4 (Phase 4 chunk P4-4a): ub_key_schema[512] repurposed
 * from a raw bytes slot holding a plaintext pool key into a
 * structured header + bptr pointing at a Merkle-chained key-schema
 * sub-tree (ARCH §7.7.3). Wrapped dataset keys now live in the
 * sub-tree, never on disk in plaintext. Pool mounts now require a
 * keyfile (the "file" backend; janus replaces this in P4-4b).
 *
 * v4 → v5 (Phase 5 chunk P5-1): ub_roster[2048], ub_roster_hash,
 * ub_device_count, ub_device_id, ub_device_class, ub_device_role
 * become mandatory and populated for every pool (ARCH §4.3, §5.13).
 * A v5 pool's uberblock carries the full device roster on every
 * device — any single device is sufficient to reconstruct pool
 * membership (and to mount under emergency recovery per ARCH §5.11).
 * Degenerate single-device pools (N=1) carry a 1-entry roster.
 * Multi-device commit semantics land in P5-2; P5-1 is spec + roster
 * persistence only. v4 pools had these fields zero — unambiguous
 * rejection at v5 mount. No feature-flag allocation; the version
 * bump alone gates the format change per ARCH §5.9.
 *
 * v5 → v6 (Phase 5 chunk P5-3b): `ub_alloc_root` now points at the
 * pool-level allocator-roots object (ARCH §6.1), NOT at a single
 * device's allocator tree. The roots object is itself a small
 * Bε-tree stored on device 0's bootstrap pool, keyed by device_id
 * and valued with each device's alloc-tree root (paddr + csum). The
 * bp_kind at ub_alloc_root changes from STM_BPTR_KIND_ALLOC (a leaf
 * of the allocator tree) to STM_BPTR_KIND_ALLOC_ROOTS (the roots
 * object). v5 pools loaded under v6 code would try to interpret the
 * alloc-tree leaf as a roots object → AEAD-decrypt-pass but value
 * format mismatch, catching at entry-decode time. The version bump
 * gates this unambiguously up-front. No feature-flag allocation
 * (version bump alone per ARCH §5.9).
 *
 * v6 → v7 (Phase 5 chunk P5-3c + R15 F6): roots-object leaf value
 * layout extends 40 → 48 bytes (per-entry le64 `root_gen` appended
 * after paddr + csum). Each device's alloc tree may be encrypted at
 * a gen different from the roots object's own gen when alloc_commit's
 * R7c P2-5 short-circuits on a clean tree; the per-entry gen lets
 * mount-time attach_alloc pass the correct AEAD nonce. A v6 pool's
 * 40-byte leaf values would length-check-fail at the v7 reader's
 * decode_val (AR_VAL_LEN = 48 assertion). Version bump gates this
 * up-front with STM_EBADVERSION at mount, same policy as v5 → v6.
 * Feature-flag bump unnecessary (full version bump per ARCH §5.9).
 *
 * v7 → v8 (Phase 5 P5-durable-cursors): `ub_scrub_state[64]` carved
 * from the head of `ub_reserved`, persisting the in-RAM scrub state
 * across mount (ARCH §7.14.1, ROADMAP §8.2 criterion 4). On every
 * sync_commit the current scrub (state, cursor_device_id,
 * cursor_start_block, blocks_verified, blocks_failed, blocks_repaired,
 * blocks_unrepairable, ranges_processed, snapshot_cursor) is written
 * to this region; on mount the state is restored. Evacuation does
 * NOT need its own durable region — it's already implicitly durable
 * via roster (`ub_roster[]` carries device_state) + per-device
 * alloc tree (carries the un-evacuated blocks). v7 pools had this
 * region zero (interpretable as IDLE/zero — but the version bump
 * makes intent explicit and refuses v7 mounts up-front per ARCH §5.9).
 *
 * v8 → v9 (Phase 6 P6-persist): `ub_main_root_gen` (le64) and
 * `ub_snap_root_gen` (le64) carved from `ub_reserved`, recording the
 * AEAD gen at which `ub_main_root` and `ub_snap_root` were last
 * serialized. Symmetric to `ub_alloc_root_gen` (P4-3b R9 P0-1):
 * a sync_open mount-claim UB that advances `ub_gen` past orphan-
 * data writes WITHOUT rewriting the dataset/snapshot trees keeps
 * those trees decryptable by feeding the prior gen into the AEAD
 * nonce (ARCH §3.9.1 nonce-uniqueness). v8 pools had `ub_main_root`
 * and `ub_snap_root` guaranteed-zero (no v8 code populated them),
 * so the v8 → v9 upgrade is content-clean: load path checks
 * `paddr == 0 → no commit yet`. The version bump gates the new
 * field meaning explicitly. No feature-flag bump (full version
 * bump per ARCH §5.9).
 *
 * v9 → v10 (Phase 6 P6-clone): the dataset-tree on-disk value
 * layout grows by 8 bytes for `origin_snap_id` (le64). New layout:
 * `parent_id || created_txg || next_ino || flags || local_set_bitmap
 *  || name_len || local_value[STM_PROP_COUNT] || origin_snap_id ||
 *  name`. Total: 64 + name_len bytes (was 56 + name_len). Non-clone
 * datasets carry `origin_snap_id == 0` (STM_DATASET_NO_ORIGIN
 * sentinel). v9 pools' value layout doesn't accommodate the new
 * field — old decoder length-checks would refuse v10 entries. The
 * version bump gates the new field meaning explicitly. No
 * feature-flag bump (full version bump per ARCH §5.9).
 *
 * v10 → v11 (Phase 6 P6-deadlist): the snapshot-tree on-disk value
 * layout grows by a tail of `le32 dead_count || le64 paddrs[N]`
 * recording the snapshot's incremental dead-list (ARCH §8.5.5,
 * dead_list.tla). New tail per entry: 4 + 8 * dead_count bytes
 * (was 0). Pre-deadlist snapshots carry `dead_count == 0`. v10
 * pools' decoder rejected trailing bytes after `name`, so the v10
 * → v11 upgrade is content-clean (v10 entries with empty dead-list
 * decode identically except for the trailing dead_count = 0 word).
 * The `STM_SNAP_DEAD_LIST_MAX` cap (256 paddrs / snapshot) bounds
 * the in-line tail; chunked storage for very-large dead-lists is
 * deferred to a future extent-aware revision. The version bump
 * gates the new field meaning explicitly. No feature-flag bump
 * (full version bump per ARCH §5.9).
 *
 * v11 → v12 (Phase 7 P7-3): `ub_extent_root` (64-byte stm_bptr) +
 * `ub_extent_root_gen` (le64) carved from the head of `ub_reserved`
 * to anchor the persistent extent index (ARCH §11.6, extent.tla).
 * The extent index is a btree_store-encoded, AEAD-encrypted Bε-tree
 * on device 0; keys are (le64 dataset_id || le64 ino || le64 off),
 * values are 32-byte ARCH §11.6.1 records. v11 pools had this
 * region zero (no v11 code populated extents), so the v11 → v12
 * upgrade is content-clean: `ub_extent_root.bp_paddr == 0` is
 * unambiguously "no commit yet" at load time. The version bump
 * gates the new field meaning explicitly + refuses v11 mounts at
 * v12 to prevent decoders without the extent index from booting
 * a pool whose extents would otherwise be lost on next sync.
 * No feature-flag bump (full version bump per ARCH §5.9).
 *
 * v12 → v13 (Phase 7 P7-6): the extent-tree on-disk value grows
 * 32 → 64 bytes to carry up to STM_EXTENT_MAX_REPLICAS=4 replica
 * paddrs per extent (extent.tla's `replicas` field). New layout:
 *   off 0  : u8  n_replicas (1..4)
 *   off 1  : u8  reserved[7] (zero)
 *   off 8  : le64 paddr_0 (always non-zero)
 *   off 16 : le64 paddr_1 (zero if n_replicas < 2)
 *   off 24 : le64 paddr_2 (zero if n_replicas < 3)
 *   off 32 : le64 paddr_3 (zero if n_replicas < 4)
 *   off 40 : le64 write_gen
 *   off 48 : le32 dlen
 *   off 52 : le32 clen_and_comp
 *   off 56 : le64 xxh
 * The C impl AEAD-encrypts each extent's plaintext once with
 * (paddr_0, gen, serial) as nonce and writes bytewise-identical
 * ciphertext+tag to every paddr_i. The scrub β cb's replica-walk
 * (bptr.tla::ScanRead × RewriteReplica) reads each replica
 * independently, csum-gates per-replica, and rewrites bad replicas
 * from a verified source. v12 pools' 32-byte values would be
 * length-rejected by the v13 decoder (size mismatch) — refuses
 * v12 mounts at v13 via the existing STM_EBADVERSION handler. No
 * feature-flag bump (full version bump per ARCH §5.9).
 *
 * P7-8 (v14, this commit): the per-snapshot value layout grew 8
 * bytes — a new `extent_txg` field captures `sync.current_gen` at
 * SnapshotCreate so send/recv's incremental gen filter can
 * authoritatively bound `extent.gen`. Pre-P7-8 the snap-bounded
 * filter used `created_txg` (snap-index counter), which lives in
 * a different counter space than `extent.gen` (sync gen) — the
 * filter was best-effort only. v13 pools' 48-byte fixed-prefix
 * snapshot values would be length-rejected by the v14 decoder
 * (52-byte fixed prefix); refused via STM_EBADVERSION at mount.
 * Format break, no feature flag.
 *
 * v15 (P7-10, 2026-04): per-dataset DEK enforcement on extents.
 * Extent record gains a `key_id` field (8 bytes le64 at on-disk
 * value offset 56, repurposing the always-zero `xxh` slot from v14)
 * naming which DEK in the dataset's keyschema was used to encrypt
 * the extent. stm_sync_write_extent / _read_extent now resolve the
 * DEK via (dataset_id, key_id) instead of using the per-pool
 * metadata_key. Untampered v14 pools fail at the uberblock version
 * check (`uberblock.c` `version != STM_UB_VERSION` → STM_EBADVERSION)
 * before the extent value layer is reached. Tamper-then-mount
 * scenario (an attacker flips ub_version 14→15 and recomputes
 * ub_csum + the Merkle chain): mount completes, but v14 keyschemas
 * do not have per-dataset DEKs at all (only the pool metadata key
 * (0,0) and any rotated entries from `stm_sync_add_dataset_key`
 * callers; root dataset (1,0) is auto-installed only by v15's
 * sync_create), so writes/reads to ds≥1 fail STM_ECORRUPT/STM_ENOENT
 * at runtime — same DoS posture as a (1,0) wrapped-blob tamper
 * (see R42 P1-1 mount-time hard-fail).
 * Format break, no feature flag.
 *
 * v16 (P7-15, prior commit): repair-log persistence (ARCH §7.15.4 /
 * bptr.tla::LogIntegrity). Adds three fields carved from the head
 * of `ub_reserved`: `ub_repair_log_root` (16-byte stm_bptr, 64
 * bytes total), `ub_repair_log_root_gen` (le64), and
 * `ub_repair_log_next_seq` (le64). Repair events emitted by the
 * production scrub β cb (csum-fail / IO-err on a replica → rewrite
 * from a verified source) persist as append-only entries in a
 * single-leaf btnode rooted at `ub_repair_log_root`. Plaintext +
 * Merkle-covered (matches keyschema sub-tree shape); tree's
 * bp_kind is `STM_BPTR_KIND_REPAIR_LOG`. v15 pools fail at the
 * version check (STM_EBADVERSION) before reaching the new fields.
 * Tamper-then-mount: a v15 pool whose ub_version is flipped to 16
 * + ub_csum recomputed has zeroed `ub_repair_log_root` (sat in
 * `ub_reserved`); load_at treats `root_paddr == 0` as the empty-
 * pool case and seeds the in-RAM index from `ub_repair_log_next_seq`
 * (also previously zero), so the tampered pool comes up with an
 * empty repair-log — no corruption hazard, just a forensic gap
 * for any pre-flip events. Format break, no feature flag.
 *
 * v17 (P7-16, this commit): reflinks (ARCH §11.12 / §8.6.3,
 * extent.tla::Reflink + SharedReplicasAreCohabit). Extent value
 * grows 64 → 96 bytes by adding the (origin_dataset_id, origin_ino,
 * origin_off) triple at offsets 64..87 plus 8 reserved bytes at
 * 88..95. The origin fields name the (ds, ino, off) at which the
 * AEAD ciphertext was first encrypted, so reflink-siblings sharing
 * the same paddrs reconstruct the same AEAD AD at read/scrub time.
 * For freshly-written extents origin equals the live (dataset_id,
 * ino, off) — non-reflinked extents are unchanged in semantics.
 * No uberblock field changes. v16 pools fail at the version check
 * (STM_EBADVERSION) before reaching the new extent value layout.
 * Tamper-then-mount: a v16 pool whose ub_version is flipped to 17
 * has on-disk extent records still at v16's 64-byte value layout;
 * the v17 decoder requires 96-byte values and refuses with
 * STM_ECORRUPT. Format break, no feature flag.
 *
 * v18 (P7-CAS, this commit): content-addressed cold tier (ARCH §6.9 /
 * §7.6.3 / §12.10, NOVEL #3, cas.tla). The CAS-tier index tree root
 * uses the existing `ub_cas_index_root` field at offset 288 (carved
 * out in the original metadata-roots block at v3 alongside
 * `ub_main_root` / `ub_alloc_root` / `ub_snap_root`, but unused
 * until now); the tree's bp_kind is STM_BPTR_KIND_CAS (= 6, also
 * carved at v3). Adds one new uberblock field carved from the head
 * of `ub_reserved`: `ub_cas_index_root_gen` (le64) at offset 3280.
 * Extent value gains a 1-byte `kind` discriminator at value offset 0:
 *   0x01 = HOT (paddr-addressed, v17 layout for bytes 1..95).
 *   0x02 = COLD (hash-addressed; bytes 1..7 reserved zero, bytes
 *           8..39 carry the BLAKE3-256 chunk hash, bytes 40..95
 *           identical to HOT — gen, dlen, clen_and_comp, key_id,
 *           origin triple, link_gen).
 * v17 pools fail at the version check (STM_EBADVERSION) before the
 * new layouts are reached. Tamper-then-mount: a v17 pool whose
 * ub_version is flipped to 18 has zero `ub_cas_index_root` (the
 * field existed at v17 but was never populated) and zero
 * `ub_cas_index_root_gen` (sits in what was ub_reserved); load_at
 * treats root_paddr==0 as the empty cold-tier case and the index
 * comes up empty — no corruption hazard. Pre-existing v17 extent
 * records (n_replicas in byte 0, range 1..4) decode at v18 only if
 * a fresh `kind` byte happens to fall in 1..4. v17 had no `kind`
 * byte at all — byte 0 was n_replicas — so v17→v18 in-place is NOT
 * forward-compat at the value layer; v18 mounts of v17 pools rely
 * on the SB version check rejecting first. Format break, no feature
 * flag.
 *
 * v19 (P7-CAS-4c, this commit): per-snapshot cold-dead-list — closes
 * the snap_idx ↔ CAS hash refcount integration gap (P7-CAS-2 deferral:
 * snapshots with cold-extent captures could see dangling-hash reads
 * after auto-GC reclaimed the chunk). Snapshot value layout extends
 * past the existing dead_paddrs[] tail with `cold_dead_count` (le32)
 * + `cold_dead_hashes[N][32]` where N = cold_dead_count. Total per-
 * snap value: 56 + name_len + 8*dead_count + 4 + 32*cold_dead_count
 * (was 56 + name_len + 8*dead_count). When the cold-dead-list is
 * empty the tail is just 4 bytes (cold_dead_count=0). New constant
 * STM_SNAP_COLD_DEAD_LIST_MAX = 256 caps the per-snap cold-dead-list
 * length analogous to STM_SNAP_DEAD_LIST_MAX. No new uberblock fields.
 * v18 pools fail at the version check; tamper-then-mount drift at
 * the snap value layer is rejected by the snap-decoder's length
 * check (the encoded length doesn't match v19 expectations). Format
 * break, no feature flag.
 *
 * v19 → v20 (P7-CAS-8): STM_PROP_COUNT 3 → 4 — adds STM_PROP_TIERING
 * (INHERITABLE; per-dataset tiering opt-in for the migration-policy
 * heuristic's pass-all wrapper). Dataset value layout grows past
 * the local_value[] tail: origin_snap_id moves from offset 56 to
 * offset 64; DS_VAL_FIXED grows from 64 to 72. Pool-defaults value
 * length grows from 24 to 32 bytes. v19 pools refused at v20 mount
 * via uniform STM_EBADVERSION (no in-place forward-compat at the
 * value layer — same posture as v17→v18 and v18→v19 bumps). No
 * uberblock field changes.
 *
 * v20 → v21 bump (P7-CAS-11): extent record value layout grows past
 * the link_gen tail with `read_count` (le32 at offset 96..100) +
 * `last_read_gen` (le64 at offset 100..108). EX_VAL_LEN 96 → 108.
 * Promotion (cold→hot) heuristic v1: the read_count tracks how many
 * times a COLD extent has been read since last_read_gen via a
 * windowed-count scheme; the promote-policy step reads these fields
 * to select COLD extents whose access frequency justifies the
 * storage doubling of converting back to HOT. HOT extents always
 * have read_count == 0 AND last_read_gen == 0; the on-disk decoder
 * enforces this via bytes-96..108-zero anti-tamper. v20 pools'
 * 96-byte extent records length-rejected by v21 decoder. Refused
 * via uniform STM_EBADVERSION at SB version check. No uberblock
 * field changes.
 *
 * v21 → v22 bump (P7-CAS-12): STM_PROP_COUNT 4 → 5 — adds
 * STM_PROP_PROMOTE_DECAY_WINDOW (INHERITABLE; per-dataset override
 * for the per-COLD read-frequency counter's decay window in txgs).
 * Effective value 0 = use compile-time default
 * (STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS = 1024); non-zero =
 * use that window. Dataset value layout grows past the
 * local_value[] tail: origin_snap_id moves from offset 64 to
 * offset 72; DS_VAL_FIXED grows from 72 to 80. Pool-defaults value
 * length grows from 32 to 40 bytes. v21 pools refused at v22 mount
 * via uniform STM_EBADVERSION (same posture as v19→v20). No
 * uberblock field changes.
 *
 * v22 → v23 bump (P7-CAS-16): recordsize cap lift 128 KiB → 8 MiB.
 * STM_FS_RECORDSIZE_MAX (the runtime invariant on extent record
 * `len`) lifts from `128 KiB` to `8 MiB`. The cap is enforced at
 * write entry (`stm_sync_write_extent`), at every extent-record
 * decode + load_validate site (sync.c read/migrate/promote/recv
 * paths), and at the wire layer's HOT-extent + CHUNK-record body
 * length cap (STM_SEND_CHUNK_PLAIN_MAX). v22 pools' extent records
 * encoded with the 128-KiB cap-tier write paths remain valid under
 * v23 (their `len` ≤ 128 KiB ≤ 8 MiB). The version bump is required
 * because the inverse direction is not safe: a v23-written pool may
 * carry 128 KiB < `len` ≤ 8 MiB extent records that v22 binaries
 * would reject at decode-validation time as oversized
 * (STM_ECORRUPT). Refused at SB version check first via uniform
 * STM_EBADVERSION. The on-disk extent encoding's 24-bit `dlen` /
 * `clen_and_comp.clen` slot (EX_LEN_MAX_24BIT = 0x00FFFFFF =
 * 16 MiB - 1; src/extent/extent_index.c) accommodates 8 MiB
 * comfortably; no encoding shape change. The wire-format cap
 * STM_SEND_CHUNK_PLAIN_MAX (send_recv.h) lifts in lockstep —
 * STM_SEND_VERSION 2 → 3 to refuse v2 streams (which assume the
 * 128-KiB-CHUNK invariant). No uberblock field changes.
 *
 * v23 → v24 bump (P8-POSIX-1b): per-pool inode tree on-disk
 * surface introduced. New uberblock fields `ub_inode_root`
 * (64-byte stm_bptr at offset 3288 — head of the prior
 * `ub_reserved` block) + `ub_inode_root_gen` (le64 at offset 3352)
 * carry the root paddr / csum / gen of the AEAD-encrypted Bε-tree
 * keyed by `(le64 dataset_id || le64 ino)` storing the 256-byte
 * stm_inode_value records (ARCH §11.3). `ub_reserved` shrinks
 * 776 → 704 bytes. v23 pools refused at v24 mount via uniform
 * STM_EBADVERSION at the SB version check (mirrors P7-CAS-16's
 * STM_UB_VERSION 22 → 23 refusal pattern) — a v24 binary
 * encountering a v23 pool would find no inode tree, and silently
 * synthesizing one would break the (ino, gen) tuple-uniqueness
 * invariant from `inode.tla`. ARCH §11, NOVEL deliverable
 * implicit in §3.8's Plan-9 lineage.
 *
 * v24 → v25 bump (P8-POSIX-2): per-pool dirent tree on-disk
 * surface introduced. New uberblock fields `ub_dirent_root`
 * (64-byte stm_bptr at offset 3360 — head of the prior
 * `ub_reserved` block) + `ub_dirent_root_gen` (le64 at offset
 * 3424) carry the root paddr / csum / gen of the AEAD-encrypted
 * Bε-tree keyed by `(le64 dataset_id || le64 dir_ino || le64
 * hash_probe)` (24 bytes) storing the variable-length 32 + name_len
 * byte dirent records per ARCH §11.4 + dirent.tla.
 * `ub_reserved` shrinks 704 → 632 bytes. New `STM_BPTR_KIND_DIRENT_TREE
 * = 13`. R72-anticipated Merkle binding: `dirent_csum` becomes the
 * 9th input to `compute_merkle_root` in lockstep with this field's
 * introduction (R70 P0-1 lesson — every load-bearing tree-root field
 * MUST be folded into the Merkle chain in the same commit). v24
 * pools refused at v25 mount via uniform STM_EBADVERSION.
 *
 * v25 → v26 bump (P8-POSIX-6): per-pool xattr tree on-disk surface
 * introduced. New uberblock fields `ub_xattr_root` (64-byte stm_bptr
 * at offset 3432 — head of the prior `ub_reserved` block) +
 * `ub_xattr_root_gen` (le64 at offset 3496) carry the root paddr /
 * csum / gen of the AEAD-encrypted Bε-tree keyed by `(le64
 * dataset_id || le64 ino || le64 hash_probe)` (24 bytes — same
 * shape as dirent's key but rooted at ino instead of dir_ino)
 * storing variable-length value records per ARCH §11.5 + xattr.tla.
 * `ub_reserved` shrinks 632 → 560 bytes. New `STM_BPTR_KIND_XATTR_TREE
 * = 14`. Merkle binding extended: `xattr_csum` becomes the 10th
 * input to `compute_merkle_root` in lockstep with this field's
 * introduction (R70 P0-1 lesson, carried forward from R72's
 * dirent_csum binding — every load-bearing tree-root field MUST be
 * folded into the Merkle chain in the same commit). Writer-side
 * guards on name_len + value_len mirror decoder-side guards (R71
 * P1-1 + R77 P1-1 lesson — the OOB-read shape extends from inline
 * data to xattr value records). v25 pools refused at v26 mount via
 * uniform STM_EBADVERSION.
 *
 * v26 → v27 bump (TLY-A3-keyslot): NO uberblock field change — the
 * bump versions the keyschema sub-tree entry-value SEMANTICS. Byte
 * [2] of each keyschema entry value (state(1) || flags(1) ||
 * wrapper_identity(1) || reserved(5) || wrapped) was previously part
 * of a 6-byte reserved block written zero; it now carries the
 * `wrapper_identity` tag (STM_KS_WRAPPER_{LEGACY,PASSPHRASE,JANUS,
 * CORVUS} — see keyschema.h). The on-disk layout is byte-identical
 * (reserved → meaningful; KS_VAL_HDR_LEN stays 8), so the change is
 * forward/backward COMPATIBLE at the byte level. The bump exists
 * for the SEMANTIC break: a pre-TLY-A3 binary has no wrapper_identity
 * concept and would misroute a CORVUS-wrapped keyslot through its
 * keyfile/janus unwrap path. The exact-match SB version check
 * (`version != STM_UB_VERSION` → STM_EBADVERSION) makes a v26 binary
 * refuse a v27 pool outright — strictly stronger than an incompat
 * feature flag, and the only refusal mechanism the v2 tree uses
 * (the ub_flags_* fields remain vestigial; every prior bump was a
 * full version bump, "no feature flag"). v26 pools refused at v27
 * mount via uniform STM_EBADVERSION. Precedent for a version bump
 * driven by a sub-tree value-format change rather than a UB field:
 * the v17 → v18 value-layer bump.
 *
 * v27 → v28 bump (TLY-A3-keyslot-wrap): NO uberblock field change —
 * the bump versions the keyschema entry-value LAYOUT. Byte [3] of
 * each keyschema entry value (state(1) || flags(1) ||
 * wrapper_identity(1) || corvus_path_len(1) || reserved(4) ||
 * corvus_dataset_path || wrapped) was previously part of the reserved
 * block written zero; it now carries `corvus_dataset_path_len`, and a
 * variable-length corvus dataset-path is stored immediately after the
 * 8-byte header, BEFORE the wrapped blob. A CORVUS slot records the
 * UTF-8 dataset path the mount-time UNWRAP must send corvus
 * (STRATUM-API-V1.md §5.10); every other wrapper records a zero-length
 * path. Unlike the v26→v27 bump this is a genuine LAYOUT change (the
 * wrapped blob shifts by corvus_path_len bytes), so a v27 binary would
 * mis-slice a v28 value — the exact-match SB version check
 * (`version != STM_UB_VERSION` → STM_EBADVERSION) makes a v27 binary
 * refuse a v28 pool outright. v27 pools refused at v28 mount via
 * uniform STM_EBADVERSION.
 *
 * v28→v29 (9.6-impl-4d): cut the extent index over to the
 * incremental-COW btree_engine substrate (the same persistence layer
 * the inode / dirent / xattr indices use as of 9.6-impl-4b/c).
 * On-disk key + value layout for individual extent records is
 * UNCHANGED (24-byte key, 108-byte value v21); the persistence layer
 * around them changes from btree_store (whole-tree-rebuild MVP) to
 * btree_engine (incremental-COW B+tree with deferred-free + three-
 * phase commit). The root_paddr / root_csum stamping in the uberblock
 * is structurally identical; what changes is the on-disk envelope at
 * that paddr (btree_store header vs engine root header) — so a v28
 * binary would mis-read a v29 extent tree (and vice-versa). The
 * exact-match SB version check makes the cross-version mismatch
 * refuse-loud. v28 pools refused at v29 mount via STM_EBADVERSION;
 * the new format is the SOLE supported persistence shape for the
 * extent index post-4d.
 *
 * v29→v30 (9.7-impl-1b — Phase 9.7 D1 substrate, foundation chunk):
 * `stm_dataset_entry` gains a 48-byte per-dataset metadata-tree root
 * triple (`di_tree_root` + `di_root_gen` + `di_root_csum[32]`)
 * appended after `origin_snap_id`. The dataset entry's encoded
 * length grows from 80 + name_len bytes to 128 + name_len. At the
 * v29→v30 wire-format bump (1b) NO uberblock field changes; the
 * four pool-global metadata-tree roots (`ub_inode_root` /
 * `ub_dirent_root` / `ub_xattr_root` / `ub_extent_root`) initially
 * stay live and authoritative. 9.7-impl-1c (the metadata-tree
 * cutover chain 1c-ii..1c-v) retires them in favour of the
 * per-dataset triple recorded on each dataset entry. v29 binaries
 * would mis-read a v30 dataset record (the trailing-name offset
 * shifted), so the exact-match SB version check (`version !=
 * STM_UB_VERSION` → STM_EBADVERSION) makes a v29 binary refuse a
 * v30 pool outright. v29 pools refused at v30 mount via
 * STM_EBADVERSION. The triple's all-zero state is the "empty
 * dataset" sentinel; fresh datasets persist zeros until 9.7-impl-1c
 * fills them with the per-dataset engine's first real root.
 *
 * 9.7-impl-1c-vi (still under v30 — same on-disk format era): the
 * four UB metadata-tree root fields (`ub_inode_root` / `ub_dirent_root`
 * / `ub_xattr_root` / `ub_extent_root`) and their `_gen` fields are
 * now RESERVED-ZERO on every v30 write — `build_uberblock`'s initial
 * `memset(out, 0, sizeof *out)` zeroes them and no subsequent write
 * path stamps them. Readers IGNORE the fields. `compute_merkle_root`
 * keeps the four legacy csum slots at v30 (zero-byte input from a
 * shared `zero_csum` local) so the salt input layout stays stable
 * across the cutover without an additional UB version bump.
 * Layout-compat contract: the fields stay at their carved offsets,
 * so a pre-1c-vi v30 pool with real csums mounts cleanly under a
 * 1c-vi binary (the reader ignores the bytes either way).
 *
 * v30→v31 (9.7-impl-2-routing — Phase 9.7 snap-aware engine NODE
 * retention): the snapshot record gains a bootstrap-dead-list tail
 * appended after the cold-dead-list tail (4-byte count + 8 bytes
 * per engine NODE paddr). The new tail tracks engine NODE paddrs
 * (allocated via `stm_bootstrap_reserve`) that were superseded
 * during this snap's lifetime; reclaim at snap-delete routes them
 * through `stm_bootstrap_free` per device, NOT `stm_alloc_free` —
 * a different allocator class than the paddr-tier dead-list. NO
 * uberblock field changes at this bump; the format break is in the
 * snap-record encoding only. v30 binaries would mis-read v31 snap
 * records (the trailing-tail offset shifted), so the exact-match
 * SB version check (`version != STM_UB_VERSION` → STM_EBADVERSION)
 * makes a v30 binary refuse a v31 pool outright. v30 pools refused
 * at v31 mount via STM_EBADVERSION. The new tail's all-zero state
 * (no engine NODE overwrites) is the steady-state encoding; the
 * tail is always present.
 *
 * v31→v32 (9.7-impl-3 — Phase 9.7 snapshot captures the real
 * per-dataset tree root): the snapshot record's fixed prefix grows
 * 52 → 92 bytes — `root_gen` (le64 @ 52) + `root_csum[32]` (@ 60)
 * appended at the END of the fixed prefix, so the v31 offsets 0..52
 * stay byte-identical and only the trailing name + dead-list tail
 * offsets shift. Together with the existing `tree_root_paddr` (@ 8)
 * the three form the snapshot's captured btree_engine root triple —
 * a verbatim copy of the dataset entry's (di_tree_root, di_root_gen,
 * di_root_csum) at Create time. NO uberblock field changes at this
 * bump; the format break is in the snap-record encoding only. v31
 * binaries would mis-read v32 snap records (the trailing offsets
 * shifted), so the exact-match SB version check (`version !=
 * STM_UB_VERSION` → STM_EBADVERSION) makes a v31 binary refuse a
 * v32 pool outright. v31 pools refused at v32 mount via
 * STM_EBADVERSION. An all-zero triple is the "empty dataset"
 * snapshot (mirrors the dataset entry's empty sentinel).
 *
 * v32->v33 (9.8-BE-format): internal btree-engine nodes may carry a
 * persisted Be message region (n_buffer_used becomes load-bearing);
 * additive, so a v33 build mounted v32 pools and upgraded them on mount.
 *
 * v33->v34: each generation's uberblock goes to slot gen % 63 of all
 * four labels, not to one label, so one failed read or one damaged label
 * no longer hides a commit (ARCHITECTURE section 5.3.1). Uberblock fields
 * are unchanged; the placement is the break. No upgrade path: pools are
 * re-created (on-disk format breaks are free until the format freezes,
 * operator decision 2026-11-05), so a v33 pool answers STM_EBADVERSION and
 * a v34 pool holds no older uberblocks (format zeroes the labels).
 *
 * v34->v35: labels 2 and 3, and the data area below them, end at the size
 * the device's roster entry recorded when it joined the pool, not at its
 * current size (ARCHITECTURE sections 4.3.1, 5.3.1): a device that grew
 * keeps its layout and leaves the new space unused, and one smaller than
 * its recorded size refuses (STM_ERANGE): the mount, on a one-device
 * pool; its vote, on a multi-device one. A v34 build put them
 * at the current size, so a v34 pool on a device that grew may hold data
 * where v35 reads labels 2 and 3. Fields unchanged; no upgrade path, as
 * at v34.
 *
 * v35->v36 (vote 165): a device joining a pool (create, add, replace) has
 * its labels cleared and then an identity record (stm_dev_identity) written
 * to slot STM_UB_MIRROR_SLOT of every label, before its first uberblock.
 * The open places a device by that record, so a member that missed every
 * commit is a known vote, and a device without one (a blank disk, a disk
 * that lost its labels) is missing. Uberblock fields unchanged; no upgrade
 * path, as at v34: a v35 pool holds no identity records.
 *
 * v36->v37 (vote 193): a dataset issues inode numbers up to
 * STM_INODE_INO_MAX (2^48 - 1), where a v36 build stopped at 2^32 - 1 and
 * put only the low 32 bits of one in a 9P qid.path. Nothing in the pool
 * says whether it holds a wider one, so the version does: a v36 build
 * refuses a v37 pool, and cannot alias two files' qids. Uberblock fields
 * and every tree's format unchanged. The first upgrade path since 9.8-BE:
 * this build mounts a v36 pool, which holds no wider inode, and stamps it
 * v37 at its first commit (sync.c); a read-only mount leaves it v36.
 *
 * v37->v38 (vote 67): the allocators, the allocator roots, the dataset,
 * snapshot and CAS indexes, the key schema and the repair log are engine trees
 * of 16 KiB nodes that a commit writes only where they changed (tree_image.h),
 * no longer trees of 128 KiB nodes written whole, and their ids are big-endian.
 * The repair log is sealed as the others are. ub_final_gen (le64) carved from
 * `ub_reserved`: it alone marks a final now. No upgrade path, as at v34 (vote
 * 68): a v37 pool is refused and created again.
 *
 * v38->v39: the numbers in the keys of the datasets' trees (an inode's, a
 * directory's, a hash probe, an offset) are big-endian, so that a tree holds one
 * file's records, and neighbouring files, side by side, and a lookup at an offset
 * or a page of a listing reads only what is there. ub_cipher (u8) carved from
 * `ub_reserved_hdr`: what the whole pool is sealed with, chosen when it is made.
 * No upgrade path (vote 68): a v38 pool is refused and created again.
 *
 * v39->v40 (votes 53, 55, 63): what the live trees let go of while a snapshot
 * names it is entries of one tree (dead_tree.h) in place of three lists in each
 * snapshot's record, of 256 at most. A record holds how far the delete of its
 * snapshot came, and the record of id 0 that tree's root. No upgrade path (vote
 * 68): a v39 pool is refused and created again.
 *
 * See `docs/phase-9.7-design.md` section 3.1 / section 3.3 + section 4 + section 5 for the
 * staging. */
#define STM_UB_VERSION        40u

/* The oldest version this build reads. */
#define STM_UB_VERSION_MIN_COMPAT  40u

/* Fixed sizes. */
#define STM_UB_SIZE           4096u                      /* one uberblock */
#define STM_LABEL_SIZE        (64u * STM_UB_SIZE)        /* 256 KiB */
#define STM_LABELS_PER_DEVICE 4u
#define STM_UB_SLOTS_PER_LABEL 63u                       /* commit ring */
#define STM_UB_MIRROR_SLOT    63u                        /* identity record (v36) */

/* Commit-ring placement: generation `gen` lives in slot gen % 63 of every
 * label, STM_UB_COPIES copies, so the ring holds 63 generations. */
static inline uint32_t stm_sb_ring_slot_for_gen(uint64_t gen) {
    return (uint32_t)(gen % (uint64_t)STM_UB_SLOTS_PER_LABEL);
}
#define STM_UB_COPIES  STM_LABELS_PER_DEVICE

/* How many of a generation's copies a device must have written, its
 * fsync succeeding, before it confirms the uberblock write (a
 * reservation's fsync is deferred to the commit's barrier, which comes
 * before the final is written). All of them. Then a successful write
 * leaves no other bytes at its slot, so copies of one generation differ
 * only after a write of it that failed, after which the fs writes nothing
 * until a remount (a device of a multi-device pool is outvoted instead).
 * Not so a reservation: the barrier confirms two copies of it, and the other
 * two are durable with the final (stm_sb_ub_write_half). A device that lost
 * both to damage before its final reads as one that never took it. Where the
 * others are a quorum that costs nothing, for a reservation names the tree
 * acknowledged a gen below. In a pool that needs every device, power lost once
 * the other device has the final leaves that final a gen past what a quorum
 * shows, and every open refuses. So the two are one at each end of the disk,
 * which one damaged end does not take (stm_sb_ub_write_half);
 * the scan takes the first of differing copies and trusts that a final's
 * copies agree (mount.c asserts this value: fewer would need a
 * same-generation discriminator in the uberblock), and one copy that
 * holds an older generation or reads back blank proves this device never
 * confirmed the slot's generation (STM_UB_SETTLE_COPIES). The cost: a
 * label sector that refuses writes fails every commit whose reservation
 * or final lands on its slot, and every writable open whose level or claim
 * does (stm_sb_ub_level_copies): a commit's retry stands at the same gen and
 * an open cannot get past its own, so a pool that tolerates no device lost
 * (one of two) stays read-only until that disk's contents are copied to a sound
 * one (a replace needs a writable pool). A whole label
 * that refuses writes leaves the device unmountable read-write. */
#define STM_UB_COPIES_REQUIRED  STM_UB_COPIES

/* Copies at a slot that must hold an older generation, or read back
 * blank, before the scan takes it that this device never confirmed the
 * slot's generation (on a multi-device pool the others may have, by
 * quorum: this device then votes behind): a confirmed one left at most
 * STM_UB_COPIES - STM_UB_COPIES_REQUIRED copies without it. */
#define STM_UB_SETTLE_COPIES  (STM_UB_COPIES - STM_UB_COPIES_REQUIRED + 1u)

/* Copies of a gen's slot that must settle blank, or as another gen, before
 * stm_sb_gen_read takes it, beside copies torn or unreadable, that this
 * device never confirmed the gen. No crash makes a confirmer read so: each
 * of its copies held the gen, and a later write of the gen writes the same
 * bytes; it takes a fault on each of two copies that reads back blank or as
 * another gen. Not one: a confirmer whose every copy was damaged, one of
 * them read back as zero, still counts. Not three, for liveness: a slot is
 * written two copies a flush wherever another content may stand beside it
 * (stm_sb_ub_write_half), so a power loss there tears two and leaves two that
 * settle, if they did before. A write that failed a lap of the ring ago may
 * have left three torn: a slot like that counts for any content before the
 * gen is written to it, so an open leaves no second content for it to count
 * for (stm_sb_ub_slot_class). A pool of one device writes a final four a flush:
 * torn whole it reads as one that may have confirmed, and that pool's open, handed
 * no other device, does not ask (sync_pick_canonical). */
#define STM_UB_UNWRITTEN_COPIES  2u

/* Minimum device size: 4 × labels + some user-data breathing room.
 * Labels are 2 × 256 KiB at head + 2 × 256 KiB at tail, so 1 MiB each
 * end. 8 MiB minimum is conservative. */
#define STM_DEVICE_MIN_BYTES  (8u * 1024u * 1024u)

/* Redundancy kinds for ub_redundancy_kind. */
typedef enum {
    STM_RED_NONE    = 0,
    STM_RED_MIRROR  = 1,
    STM_RED_RS      = 2,
    STM_RED_LRC     = 3,
} stm_redundancy_kind;

/* Device class / role (ARCH §4). */
typedef enum {
    STM_DEV_CLASS_UNSET = 0,
    STM_DEV_CLASS_SSD   = 1,
    STM_DEV_CLASS_HDD   = 2,
    STM_DEV_CLASS_PMEM  = 3,
    STM_DEV_CLASS_ZNS   = 4,
} stm_device_class;

typedef enum {
    STM_DEV_ROLE_UNSET = 0,
    STM_DEV_ROLE_DATA  = 1,
    STM_DEV_ROLE_LOG   = 2,
    STM_DEV_ROLE_CACHE = 3,
    STM_DEV_ROLE_SPARE = 4,
} stm_device_role;

/* Device availability state (ARCH §4.3.1). ONLINE is the normal
 * mount-time state; the others describe transitions driven by
 * failures or admin actions. Persisted in the roster byte of the
 * uberblock — P5-1 writes ONLINE unconditionally since multi-device
 * fault handling lands in P5-4. */
typedef enum {
    STM_DEV_STATE_UNSET      = 0,
    STM_DEV_STATE_ONLINE     = 1,
    STM_DEV_STATE_OFFLINE    = 2,
    STM_DEV_STATE_DEGRADED   = 3,
    STM_DEV_STATE_FAULTED    = 4,
    STM_DEV_STATE_REMOVED    = 5,
    /* P5-4b-ii: draining in preparation for removal. Still holds data
     * (its alloc tree is non-empty until evacuation completes) but is
     * excluded from new mirror reservations and from sync_commit's
     * fan-out. Transitions: ONLINE -> EVACUATING -> REMOVED.
     * See specs/evac.tla (EvacuationAtomic, AtMostOneEvacuating). */
    STM_DEV_STATE_EVACUATING = 6,
} stm_device_state;

/* ========================================================================= */
/* Block pointer (stm_bptr) — 64 bytes.                                       */
/* ========================================================================= */

/*
 * A block pointer identifies one stripe on the pool.
 *
 * ARCH §4.4: paddr is (16-bit device, 48-bit offset). Offset is in
 * 4 KiB blocks, so addressable range per device is 2^48 × 4 KiB = 1 EiB.
 * Device field is 0 for single-device pools.
 *
 * csum is BLAKE3-256 over the referenced stripe's content (AEAD-AD
 * input in Phase 4; plain-content in Phase 3 tests).
 *
 * `kind` tags the target: leaf, internal, extent, etc. `flags` carries
 * per-kind bits (e.g. "compressed"). Reserved bytes pad to 64 and give
 * space for format growth without bumping STM_UB_VERSION.
 */
typedef enum {
    STM_BPTR_KIND_NONE        = 0,   /* null pointer */
    STM_BPTR_KIND_INTERNAL    = 1,   /* Bε-tree internal node */
    STM_BPTR_KIND_LEAF        = 2,   /* Bε-tree leaf node */
    STM_BPTR_KIND_EXTENT      = 3,   /* user-data extent */
    STM_BPTR_KIND_ALLOC       = 4,   /* allocator tree node */
    STM_BPTR_KIND_SNAP        = 5,   /* snapshot-index tree node */
    STM_BPTR_KIND_CAS         = 6,   /* CAS-tier index node */
    STM_BPTR_KIND_KEYSCHEMA   = 7,   /* key-schema sub-tree node (ARCH §7.7.3) */
    STM_BPTR_KIND_ALLOC_ROOTS = 8,   /* allocator-roots object (ARCH §6.1, P5-3b) */
    STM_BPTR_KIND_DATASET     = 9,   /* dataset-index tree root (ARCH §8.3.2, P6-persist) */
    STM_BPTR_KIND_EXTENT_TREE = 10,  /* extent-index tree root (ARCH §11.6, P7-3) */
    STM_BPTR_KIND_REPAIR_LOG  = 11,  /* repair-log tree root (ARCH §7.15.4, P7-15) */
    STM_BPTR_KIND_INODE_TREE  = 12,  /* inode-index tree root (ARCH §11.3, P8-POSIX-1b) */
    STM_BPTR_KIND_DIRENT_TREE = 13,  /* dirent-index tree root (ARCH §11.4, P8-POSIX-2) */
    STM_BPTR_KIND_XATTR_TREE  = 14,  /* xattr-index tree root (ARCH §11.5, P8-POSIX-6) */
} stm_bptr_kind;

typedef struct {
    le64    bp_paddr;              /* packed (device<<48) | offset */
    uint8_t bp_kind;               /* stm_bptr_kind */
    uint8_t bp_flags;
    uint8_t bp_reserved1[6];       /* pad to 16 */
    uint8_t bp_csum[32];           /* BLAKE3-256 of target */
    uint8_t bp_reserved2[16];      /* future growth */
} stm_bptr;

_Static_assert(sizeof(stm_bptr) == 64, "stm_bptr must be 64 bytes");

/* Paddr packing: top 16 bits device, low 48 bits block offset. */
static inline uint64_t stm_paddr_make(uint16_t device, uint64_t block_offset) {
    return ((uint64_t)device << 48) | (block_offset & ((UINT64_C(1) << 48) - 1));
}
static inline uint16_t stm_paddr_device(uint64_t paddr) {
    return (uint16_t)(paddr >> 48);
}
static inline uint64_t stm_paddr_offset(uint64_t paddr) {
    return paddr & ((UINT64_C(1) << 48) - 1);
}

/* ========================================================================= */
/* Uberblock (stm_uberblock) — 4096 bytes.                                    */
/* ========================================================================= */

typedef struct {
    /* Identity */
    le64    ub_magic;                           /*   0 :  8 — STM_UB_MAGIC  */
    le32    ub_version;                         /*   8 :  4 */
    le32    ub_flags_compat;                    /*  12 :  4 */
    le32    ub_flags_ro_compat;                 /*  16 :  4 */
    le32    ub_flags_incompat;                  /*  20 :  4 */
    le64    ub_pool_uuid[2];                    /*  24 : 16 */
    le64    ub_device_uuid[2];                  /*  40 : 16 */

    /* Transaction state */
    le64    ub_gen;                             /*  56 :  8 — monotonic per commit */
    le64    ub_txg;                             /*  64 :  8 — transaction group counter */
    le64    ub_roster_hash;                     /*  72 :  8 */
    le16    ub_device_count;                    /*  80 :  2 */
    le16    ub_device_id;                       /*  82 :  2 */
    uint8_t ub_cipher;                          /*  84 :  1 — stm_aead_mode of the
                                                 * whole pool, chosen at format */
    uint8_t ub_reserved_hdr[11];                /*  85 : 11 — align to 96 */

    /* Metadata roots */
    stm_bptr ub_main_root;                      /*  96 : 64 — main fs tree */
    stm_bptr ub_alloc_root;                     /* 160 : 64 — allocator tree */
    stm_bptr ub_snap_root;                      /* 224 : 64 — snapshot tree */
    stm_bptr ub_cas_index_root;                 /* 288 : 64 — CAS tier index */

    /* Integrity */
    uint8_t ub_merkle_root[32];                 /* 352 : 32 */

    /* Pool-wide counters */
    le64    ub_next_ino;                        /* 384 :  8 */
    le64    ub_next_dataset_id;                 /* 392 :  8 */
    le64    ub_next_snap_id;                    /* 400 :  8 */
    le64    ub_total_blocks;                    /* 408 :  8 */
    le64    ub_free_blocks;                     /* 416 :  8 */

    /* Default redundancy profile (§4.5) */
    uint8_t ub_redundancy_kind;                 /* 424 :  1 */
    uint8_t ub_redundancy_params[15];           /* 425 : 15 */

    /* Key schema (§7.7.3) — header + bptr into the key-schema
     * sub-tree. Layout inside these 512 bytes is managed via
     * stm_ub_key_schema_pack / _unpack (see below). */
    uint8_t ub_key_schema[512];                 /* 440 : 512 */

    /* Device class / role */
    uint8_t ub_device_class;                    /* 952 :  1 */
    uint8_t ub_device_role;                     /* 953 :  1 */
    uint8_t ub_reserved_mid[6];                 /* 954 :  6 — align to 960 */

    /* Compact roster (up to 64 devices × 32 B each) */
    uint8_t ub_roster[2048];                    /* 960 : 2048 */

    /* Merkle root salt — 32 bytes random per pool, seeded at format
     * time from a CSPRNG. Mixes into the ub_merkle_root computation
     * (§7.11.3) to prevent certain precomputation attacks. Stable
     * across the pool's lifetime; never rotated. */
    uint8_t ub_merkle_root_salt[32];            /* 3008 : 32 */

    /* Gen at which `ub_alloc_root`'s tree was AEAD-encrypted
     * (P4-3b). Usually equals `ub_gen`, but may be strictly less
     * when `stm_sync_open` writes a "mount-claim" UB that advances
     * the durable gen past any orphan-data writes without
     * rewriting the tree. The AEAD nonce on every tree-node read
     * uses THIS field, not ub_gen, so a mount-claim UB keeps the
     * existing tree decryptable. */
    le64    ub_alloc_root_gen;                  /* 3040 :  8 */

    /* Durable scrub state (P5-durable-cursors, v8). 64 bytes packed
     * with explicit field ordering: state (u8), cursor_device_id
     * (u16, after 1-byte alignment), cursor_start_block (le64),
     * blocks_{verified,failed,repaired,unrepairable} (le64 each),
     * ranges_processed (le64), snapshot_cursor (le64).
     * Format: see stm_ub_scrub_state below for the unpacked C view. */
    uint8_t ub_scrub_state[64];                 /* 3048 :  64 */

    /* Gen at which `ub_main_root`'s tree (dataset index, ARCH §8.3.2)
     * was AEAD-encrypted (P6-persist, v9). Symmetric to
     * `ub_alloc_root_gen`: usually equals `ub_gen`, but may be strictly
     * less when `stm_sync_open` writes a "mount-claim" UB that advances
     * the durable gen past any orphan-data writes without rewriting
     * the dataset tree. The AEAD nonce on every dataset tree-node read
     * uses THIS field, not ub_gen. Zero before the first commit. */
    le64    ub_main_root_gen;                   /* 3112 :  8 */

    /* Gen at which `ub_snap_root`'s tree (snapshot index, ARCH §8.5.2)
     * was AEAD-encrypted (P6-persist, v9). Same semantics as
     * `ub_main_root_gen` for the snapshot tree. Zero before the first
     * commit. */
    le64    ub_snap_root_gen;                   /* 3120 :  8 */

    /* Extent-index tree root (P7-3, v12). Bptr to the
     * sealed engine tree (btree_engine.h) under
     * `ub_extent_root` on device 0. Keys: (le64 dataset_id || le64
     * ino || le64 offset). Values: 32-byte ARCH §11.6.1 record. The
     * tree's bp_kind is `STM_BPTR_KIND_EXTENT_TREE`. Zero before the
     * first commit. ARCH §11.6, spec extent.tla. */
    stm_bptr ub_extent_root;                    /* 3128 : 64 */

    /* Gen at which `ub_extent_root`'s tree was AEAD-encrypted (P7-3,
     * v12). Same semantics as `ub_main_root_gen` / `ub_snap_root_gen`.
     * Zero before the first commit. */
    le64    ub_extent_root_gen;                 /* 3192 :  8 */

    /* Repair-log tree root (P7-15, v16) on device 0. Keys: 8-byte big-endian
     * seq_id. Values: 32-byte ARCH §7.15.4 record (timestamp +
     * paddrs + corruption type + verification result). The tree's
     * bp_kind is `STM_BPTR_KIND_REPAIR_LOG`. ARCH §7.15.4, spec
     * bptr.tla::LogIntegrity. */
    stm_bptr ub_repair_log_root;                /* 3200 : 64 */

    /* That root's gen. Same semantics as `ub_main_root_gen`. */
    le64    ub_repair_log_root_gen;             /* 3264 :  8 */

    /* Monotonic seq_id allocator for the repair log (P7-15, v16).
     * Persisted on every commit so post-mount emits continue from
     * the durable view (rather than restarting from 0, which would
     * let new entries collide with persisted seq_ids).
     *
     * Invariant: `ub_repair_log_next_seq` > seq_id of every entry
     * persisted in `ub_repair_log_root`'s tree. Cross-checked at
     * `stm_repair_log_index_load` time (a tampered counter set
     * lower than an existing entry's seq surfaces as STM_ECORRUPT
     * during the load). Zero before the first commit. */
    le64    ub_repair_log_next_seq;             /* 3272 :  8 */

    /* Gen at which `ub_cas_index_root`'s tree (CAS-tier index, P7-CAS,
     * v18) was AEAD-encrypted. Same semantics as `ub_extent_root_gen`
     * / `ub_repair_log_root_gen`. The tree root itself lives at
     * `ub_cas_index_root` (offset 288, in the metadata-roots block,
     * carved at v3 but unused until v18). Zero before the first cold-
     * tier commit. ARCH §6.9, NOVEL #3, spec cas.tla. */
    le64    ub_cas_index_root_gen;              /* 3280 :  8 */

    /* P8-POSIX-1b (v24): per-pool inode tree root. Bptr to the
     * sealed engine tree (btree_engine.h) under
     * `ub_inode_root` on device 0. Keys: 16 bytes
     * (le64 dataset_id || le64 ino). Values: 256-byte
     * stm_inode_value records (ARCH §11.3). The tree's bp_kind is
     * `STM_BPTR_KIND_INODE_TREE`. Zero before the first commit.
     * ARCH §11, spec inode.tla. */
    stm_bptr ub_inode_root;                     /* 3288 : 64 */

    /* Gen at which `ub_inode_root`'s tree was AEAD-encrypted
     * (P8-POSIX-1b, v24). Same semantics as `ub_extent_root_gen`
     * / `ub_cas_index_root_gen`. The AEAD nonce on every tree-node
     * read uses THIS field, not ub_gen. Zero before the first
     * commit. */
    le64    ub_inode_root_gen;                  /* 3352 :  8 */

    /* P8-POSIX-2 (v25): per-pool dirent tree root. Bptr to the
     * sealed engine tree (btree_engine.h) under
     * `ub_dirent_root` on device 0. Keys: 24 bytes
     * (le64 dataset_id || le64 dir_ino || le64 hash_probe). Values:
     * variable-length 32 + name_len byte dirent records (ARCH §11.4,
     * spec dirent.tla). The tree's bp_kind is
     * `STM_BPTR_KIND_DIRENT_TREE`. Zero before the first commit. */
    stm_bptr ub_dirent_root;                    /* 3360 : 64 */

    /* Gen at which `ub_dirent_root`'s tree was AEAD-encrypted
     * (P8-POSIX-2, v25). Same semantics as `ub_inode_root_gen`. */
    le64    ub_dirent_root_gen;                 /* 3424 :  8 */

    /* P8-POSIX-6 (v26): per-pool xattr tree root. Bptr to the
     * sealed engine tree (btree_engine.h) under
     * `ub_xattr_root` on device 0. Keys: 24 bytes
     * (le64 dataset_id || le64 ino || le64 hash_probe). Values:
     * variable-length name_len + value_len byte xattr records (ARCH
     * §11.5, spec xattr.tla). The tree's bp_kind is
     * `STM_BPTR_KIND_XATTR_TREE`. Zero before the first commit. */
    stm_bptr ub_xattr_root;                     /* 3432 : 64 */

    /* Gen at which `ub_xattr_root`'s tree was AEAD-encrypted
     * (P8-POSIX-6, v26). Same semantics as `ub_dirent_root_gen`. */
    le64    ub_xattr_root_gen;                  /* 3496 :  8 */

    /* TLY-A1: 128-bit pool identifier written once at format. Bound
     * by stratumd's --bind-pool-serial CLI to defeat the evil-maid
     * swap-the-disk attack on integrity-only system pools (Thylacine
     * CORVUS-DESIGN.md §3 D2 + invariant C-14). All-zero means
     * "unbound" — mount semantics carved out in stm_fs_mount per
     * STRATUM-API-V1.md §3.3 comparison matrix. Covered by ub_csum
     * (inherits tamper-detection for free). Field is read BEFORE
     * any pool/sync/alloc construction so a serial mismatch fails
     * the mount before any other state is touched. */
    uint8_t ub_pool_serial[16];                 /* 3504 :  16 */

    /* The generation of the final whose trees this uberblock names (v38): a
     * final's own; a claim, a reservation and an older content levelled at a
     * newer generation carry an older one. */
    le64    ub_final_gen;                       /* 3520 :  8 */

    /* Reserved for future fields + alignment to csum. */
    uint8_t ub_reserved[536];                   /* 3528 : 536 */

    /* Checksum: BLAKE3-256 of bytes [0, 4064) as stored, the bytes
     * before this field (ARCHITECTURE section 5.4.1). Self-verifying;
     * a blob whose first 4064 bytes hash to ub_csum is structurally
     * valid. */
    uint8_t ub_csum[32];                        /* 4064 : 32 */
} stm_uberblock;

_Static_assert(sizeof(stm_uberblock) == 4096, "stm_uberblock must be 4096 bytes");
_Static_assert(offsetof(stm_uberblock, ub_alloc_root_gen) == 3040,
               "ub_alloc_root_gen must be at offset 3040 (v8 layout)");
_Static_assert(offsetof(stm_uberblock, ub_scrub_state) == 3048,
               "ub_scrub_state must be at offset 3048 (v8 layout)");
_Static_assert(offsetof(stm_uberblock, ub_main_root_gen) == 3112,
               "ub_main_root_gen must be at offset 3112 (v9 layout)");
_Static_assert(offsetof(stm_uberblock, ub_snap_root_gen) == 3120,
               "ub_snap_root_gen must be at offset 3120 (v9 layout)");
_Static_assert(offsetof(stm_uberblock, ub_extent_root) == 3128,
               "ub_extent_root must be at offset 3128 (v12 layout)");
_Static_assert(offsetof(stm_uberblock, ub_extent_root_gen) == 3192,
               "ub_extent_root_gen must be at offset 3192 (v12 layout)");
_Static_assert(offsetof(stm_uberblock, ub_repair_log_root) == 3200,
               "ub_repair_log_root must be at offset 3200 (v16 layout)");
_Static_assert(offsetof(stm_uberblock, ub_repair_log_root_gen) == 3264,
               "ub_repair_log_root_gen must be at offset 3264 (v16 layout)");
_Static_assert(offsetof(stm_uberblock, ub_repair_log_next_seq) == 3272,
               "ub_repair_log_next_seq must be at offset 3272 (v16 layout)");
_Static_assert(offsetof(stm_uberblock, ub_cas_index_root) == 288,
               "ub_cas_index_root must be at offset 288 (v3 layout)");
_Static_assert(offsetof(stm_uberblock, ub_cas_index_root_gen) == 3280,
               "ub_cas_index_root_gen must be at offset 3280 (v18 layout)");
_Static_assert(offsetof(stm_uberblock, ub_inode_root) == 3288,
               "ub_inode_root must be at offset 3288 (v24 layout)");
_Static_assert(offsetof(stm_uberblock, ub_inode_root_gen) == 3352,
               "ub_inode_root_gen must be at offset 3352 (v24 layout)");
_Static_assert(offsetof(stm_uberblock, ub_dirent_root) == 3360,
               "ub_dirent_root must be at offset 3360 (v25 layout)");
_Static_assert(offsetof(stm_uberblock, ub_dirent_root_gen) == 3424,
               "ub_dirent_root_gen must be at offset 3424 (v25 layout)");
_Static_assert(offsetof(stm_uberblock, ub_xattr_root) == 3432,
               "ub_xattr_root must be at offset 3432 (v26 layout)");
_Static_assert(offsetof(stm_uberblock, ub_xattr_root_gen) == 3496,
               "ub_xattr_root_gen must be at offset 3496 (v26 layout)");
_Static_assert(offsetof(stm_uberblock, ub_pool_serial) == 3504,
               "ub_pool_serial must be at offset 3504 (TLY-A1 layout)");
_Static_assert(offsetof(stm_uberblock, ub_final_gen) == 3520,
               "ub_final_gen must be at offset 3520 (v38 layout)");
_Static_assert(offsetof(stm_uberblock, ub_reserved) == 3528,
               "ub_reserved must be at offset 3528 (v38 layout)");
_Static_assert(offsetof(stm_uberblock, ub_csum) == 4064,
               "ub_csum must be at offset 4064");

/* ========================================================================= */
/* Durable scrub state (P5-durable-cursors, packs into ub_scrub_state[64]).   */
/* ========================================================================= */

/* The unpacked view of `stm_uberblock.ub_scrub_state[64]`. Use
 * stm_ub_scrub_state_pack / _unpack to convert between this and the
 * on-disk byte form. Layout is little-endian; matches the spec
 * variables in specs/scrub.tla under the gamma extension. */
typedef struct {
    uint8_t  scrub_state;            /* stm_scrub_state enum value */
    uint16_t cursor_device_id;
    uint64_t cursor_start_block;
    uint64_t blocks_verified;
    uint64_t blocks_failed;
    uint64_t blocks_repaired;
    uint64_t blocks_unrepairable;
    uint64_t ranges_processed;
    uint64_t snapshot_cursor;
} stm_ub_scrub_state;

/* Pack `state` into the 64-byte on-disk region. Always writes 64
 * bytes; trailing region zeroed for alignment + future growth. */
void stm_ub_scrub_state_pack(const stm_ub_scrub_state *state,
                              uint8_t out[64]);

/* Unpack the 64-byte on-disk region into `*out`. No validation —
 * the UB-level csum already covers integrity. The fresh-pool case
 * (all-zero region) unpacks to {scrub_state=0 (IDLE), all counters
 * zero}, which matches scrub.tla's Init. */
void stm_ub_scrub_state_unpack(const uint8_t in[64],
                                 stm_ub_scrub_state *out);

/* ========================================================================= */
/* Key-schema header (packed into ub_key_schema[512], P4-4a).                 */
/* ========================================================================= */

/* "TSCH" — key-schema Tree header magic. Four ASCII bytes appearing
 * at the head of ub_key_schema distinguish a v4+ populated schema
 * header from (a) a v3 uberblock's raw 32-byte plaintext key
 * prefix, or (b) an all-zero "never-formatted" region. */
#define STM_UB_KEY_SCHEMA_MAGIC    UINT32_C(0x48435354)
/* 3: an engine tree in its plain form (tree_image.h). 1 was a single 128 KiB
 * leaf, 2 an internal node over such leaves. */
#define STM_UB_KEY_SCHEMA_VERSION  3u

/* Logical layout inside ub_key_schema[512]:
 *
 *   [0..4)      magic 'TSCH'              (le32)
 *   [4..8)      version                   (le32)
 *   [8..16)     feature-flag bits         (le64)
 *   [16..80)    stm_bptr → schema root    (64 bytes)
 *   [80..88)    that root's gen           (le64)
 *   [88..512)   reserved (zero-filled)    (424 bytes)
 *
 * Schema nodes themselves are plaintext Merkle-covered (ARCH §7.7.3);
 * the sensitive bytes — wrapped dataset keys inside the leaves — are
 * already encrypted under the pool's wrap key via stm_hybrid. */
typedef struct {
    uint32_t  ks_magic;
    uint32_t  ks_version;
    uint64_t  ks_flags;
    stm_bptr  ks_root;
    le64      ks_root_gen;
} stm_ub_key_schema_hdr;

/* Pack a header into the 512-byte slot. Fills reserved tail with
 * zeros so consecutive commits produce byte-identical uberblocks
 * when the schema state is unchanged. */
void stm_ub_key_schema_pack(const stm_ub_key_schema_hdr *hdr,
                              uint8_t out[512]);

/* Unpack. Returns STM_OK on valid magic + version, STM_EBADVERSION otherwise. A freshly-zeroed slot (magic == 0) is NOT valid —
 * callers should only attempt unpack on a pool that was formatted
 * as v4+. */
STM_MUST_USE
stm_status stm_ub_key_schema_unpack(const uint8_t in[512],
                                      stm_ub_key_schema_hdr *out);

/* ========================================================================= */
/* Encode / decode.                                                           */
/* ========================================================================= */

/*
 * Encode an uberblock into `buf` (must be at least STM_UB_SIZE bytes).
 * Writes every field in little-endian and finalizes ub_csum as the
 * BLAKE3-256 of bytes [0, STM_UB_SIZE - 32). Caller keeps ownership
 * of both `ub` (read-only) and `buf` (written).
 */
STM_MUST_USE
stm_status stm_ub_encode(const stm_uberblock *ub, void *buf, size_t buf_len);

/*
 * Decode `buf` (STM_UB_SIZE bytes expected) into `*out_ub`. Verifies:
 *   - buf_len == STM_UB_SIZE.
 *   - ub_magic matches STM_UB_MAGIC.
 *   - ub_version is supported (STM_UB_VERSION_MIN_COMPAT..STM_UB_VERSION;
 *     stm_ub_is_newer and stm_ub_is_older tell another build's uberblock
 *     from a torn one).
 *   - ub_csum matches BLAKE3-256 over bytes [0, STM_UB_SIZE - 32).
 *
 * R13 P2-1: status taxonomy for failures:
 *   - STM_ENOENT:      magic mismatch (slot is empty / uninitialized).
 *   - STM_EBADVERSION: version mismatch (slot holds a pool at an
 *                     incompatible format version).
 *   - STM_ECORRUPT:    csum mismatch (tampering or bit-rot).
 *   - STM_ERANGE:      buf_len != STM_UB_SIZE.
 * Feature-flag checks are a Phase-3-later addition (need the pool-
 * config context to decide).
 */
STM_MUST_USE
stm_status stm_ub_decode(const void *buf, size_t buf_len, stm_uberblock *out_ub);

/* Compute just the csum of an encoded buffer (bytes [0, size-32) →
 * BLAKE3-256 into out[32]). Exposed for tests and emergency tools. */
void stm_ub_csum(const void *buf, size_t buf_len, uint8_t out[32]);

/*
 * Whether `buf` holds an uberblock a NEWER build wrote: the magic, a
 * version above STM_UB_VERSION, and a csum that verifies. Every version,
 * this one's successors included, keeps STM_UB_MAGIC at byte 0,
 * ub_version (le32) at byte 8 and ub_csum, the unkeyed BLAKE3-256 of
 * bytes [0, 4064) as stored, in bytes [4064, 4096), in 4 KiB commit-ring
 * slots, each generation in labels 0 and 1 (ARCHITECTURE section 5.4.1),
 * so a build tells a newer one's
 * uberblock from a torn or foreign slot and refuses the pool
 * (stm_sb_mount_scan_ex) rather than mount an older generation under the
 * newer commits.
 */
bool stm_ub_is_newer(const void *buf, size_t buf_len);

/* Whether `buf` holds an uberblock an OLDER build wrote: the magic, a
 * version below STM_UB_VERSION_MIN_COMPAT, and a csum that verifies (the
 * fields stm_ub_is_newer reads). The scan names it when nothing decodes. */
bool stm_ub_is_older(const void *buf, size_t buf_len);

/* ========================================================================= */
/* Device identity record (v36, vote 165).                                    */
/* ========================================================================= */

/*
 * Who a device is, written once when it joins a pool, after its labels are
 * cleared and before its first uberblock, to slot STM_UB_MIRROR_SLOT of all
 * STM_LABELS_PER_DEVICE labels (stm_sb_join_device). The open places a
 * device by it: one holding no uberblock is then a member that missed every
 * commit, a vote at generation 0, and one without it is missing however
 * many uberblocks it holds, since only a device that kept its identity kept
 * its history (specs/roster.tla, PlaceByUb). A device whose rings are lost
 * while every identity copy survives is outside that: both live in the same
 * labels. id_device_bytes is the size the device had when it joined (its
 * roster entry's), which places labels 2 and 3. The csum is BLAKE3-256 of
 * bytes [0, STM_UB_SIZE - 32), as an uberblock's; the magic is not
 * STM_UB_MAGIC, so no scan of a commit ring takes it for an uberblock.
 */
#define STM_ID_MAGIC    UINT64_C(0x4e44495441525453) /* "STRATIDN" */
#define STM_ID_VERSION  1u

typedef struct {
    le64    id_magic;                           /*   0 :  8 */
    le32    id_version;                         /*   8 :  4 */
    le32    id_flags;                           /*  12 :  4 -- zero */
    le64    id_pool_uuid[2];                    /*  16 : 16 */
    le64    id_device_uuid[2];                  /*  32 : 16 */
    le64    id_device_bytes;                    /*  48 :  8 */
    uint8_t id_reserved[STM_UB_SIZE - 56 - 32]; /*  56 : 4008 -- zero */
    uint8_t id_csum[32];                        /* 4064 : 32 */
} stm_dev_identity;

_Static_assert(sizeof(stm_dev_identity) == STM_UB_SIZE,
               "an identity record fills one label slot");

/* Encode `id` into `buf` (at least STM_UB_SIZE bytes), its magic, version
 * and csum set. STM_EINVAL on a NULL, STM_ERANGE on a short buffer. */
STM_MUST_USE
stm_status stm_id_encode(const stm_dev_identity *id, void *buf, size_t buf_len);

/* Decode one slot's bytes. STM_ENOENT: no identity magic (a blank or a
 * foreign slot); STM_EBADVERSION: the magic and another record version;
 * STM_ECORRUPT: the magic and a csum that does not verify, or a verified
 * record no build writes (nonzero flags or reserved bytes, a zero uuid, a
 * device size no layout has); STM_ERANGE: buf_len != STM_UB_SIZE. */
STM_MUST_USE
stm_status stm_id_decode(const void *buf, size_t buf_len, stm_dev_identity *out);

/* The ub_roster slot layout the sb layer reads (pool.h has the whole):
 * slot ub_device_id, STM_UB_ROSTER_SLOT_BYTES long, holds this device's
 * size, le64, at STM_UB_ROSTER_SIZE_OFF. */
#define STM_UB_ROSTER_SLOT_BYTES  32u
#define STM_UB_ROSTER_SIZE_OFF    16u

/* The size `ub`'s roster records for `ub`'s own device (its slot
 * ub_device_id): the size the device had when it joined the pool, which
 * places labels 2 and 3 and ends the data area. STM_ECORRUPT when
 * ub_device_id is not below ub_device_count, ub_device_count exceeds the
 * roster, or the size cannot hold the labels (stm_label_offsets). */
STM_MUST_USE
stm_status stm_ub_device_bytes(const stm_uberblock *ub, uint64_t *out_bytes);

/* ========================================================================= */
/* Label placement.                                                           */
/* ========================================================================= */

/*
 * Populate `offsets[STM_LABELS_PER_DEVICE]` with the byte offsets of
 * each label on a device whose layout is `device_bytes` long: the size
 * its roster entry records (stm_bdev_layout_bytes), which a device that
 * grew since it joined exceeds.
 *
 *   offsets[0] = 0
 *   offsets[1] = STM_LABEL_SIZE
 *   offsets[2] = device_bytes - 2 * STM_LABEL_SIZE
 *   offsets[3] = device_bytes - STM_LABEL_SIZE
 *
 * Returns STM_EINVAL if device_bytes < STM_DEVICE_MIN_BYTES.
 */
STM_MUST_USE
stm_status stm_label_offsets(uint64_t device_bytes,
                              uint64_t offsets[STM_LABELS_PER_DEVICE]);

/*
 * Offset (bytes) of commit-ring slot `slot_idx` (0..STM_UB_SLOTS_PER_LABEL-1)
 * within a label whose head is at byte `label_offset`. Slot sizes are
 * STM_UB_SIZE. The mirror slot (STM_UB_MIRROR_SLOT) is accessed the same
 * way but is reserved for pool-config snapshots, not commit rotation.
 */
STM_MUST_USE
stm_status stm_ub_slot_offset(uint64_t label_offset, uint32_t slot_idx,
                               uint64_t *out_byte_offset);

/* Whether the device reads one of its labels' mirror slots. A backend answers
 * STM_EIO for any failure it cannot name (a dead ring, a latched device, an errno
 * outside its table), not only for a bad sector; a device that reads none of its
 * labels is down, and that is no record's or node's failure (ZFS's vdev_probe asks
 * the same after a failed I/O). */
struct stm_bdev;
bool stm_bdev_reads_a_label(struct stm_bdev *bd);

/* Round-robin slot for commit gen `gen`: gen mod STM_UB_SLOTS_PER_LABEL. */
static inline uint32_t stm_ub_ring_slot(uint64_t gen) {
    return (uint32_t)(gen % STM_UB_SLOTS_PER_LABEL);
}

/* ========================================================================= */
/* Device-backed label I/O.                                                   */
/* ========================================================================= */

typedef struct stm_bdev stm_bdev;   /* forward from block.h */

/*
 * Encode `ub` and write it to (label_idx, slot_idx) on `d`. Fsyncs
 * before returning. Caller must ensure label_idx < STM_LABELS_PER_DEVICE
 * and slot_idx <= STM_UB_MIRROR_SLOT. One copy only, for tests and
 * repair: a commit-ring writer uses stm_sb_ub_write_copies, since the
 * scan takes one copy holding an older generation as proof that the
 * slot's generation was never confirmed.
 */
STM_MUST_USE
stm_status stm_sb_label_write(stm_bdev *d, uint32_t label_idx,
                               uint32_t slot_idx, const stm_uberblock *ub);

/*
 * Encode `ub` and write it to commit-ring slot `slot_idx` of every label
 * on `d`, its STM_UB_COPIES copies, then fsync once. Every copy is
 * attempted; returns STM_OK only when STM_UB_COPIES_REQUIRED copies were
 * written and the fsync succeeded, else the first failure.
 */
STM_MUST_USE
stm_status stm_sb_ub_write_copies(stm_bdev *d, uint32_t slot_idx,
                                  const stm_uberblock *ub);

/*
 * Write the first copies of the slot, and flush nothing. `*half` is the set of
 * their labels: 0 has them chosen here, two always: those that are torn or do not
 * read before those that lack `ub`'s bytes, and those before the ones that hold
 * them; of equals, one at each end of the disk. A caller that tries again before they were flushed passes the set it got, or
 * the other two would be in flight beside them. `other` writes the copies the
 * set leaves, once the first are on the medium. STM_OK when each was written;
 * each is attempted.
 *
 * What it chooses by must be on the medium: copies a process that died, or a
 * flush that failed, left in the page cache alone read as written, and would be
 * in flight beside the half (stm_bdev_settle).
 */
STM_MUST_USE
stm_status stm_sb_ub_write_half(stm_bdev *d, uint32_t slot_idx,
                                const stm_uberblock *ub, uint8_t *half,
                                bool other);

/*
 * Every copy, the first ones and then the others (stm_sb_ub_write_half), with
 * an fsync after each: for a slot this device may already hold, and may be the
 * last to hold, or that another content of its generation may stand beside on
 * another device. A power loss that cuts the first leaves the slot readable,
 * and one that cuts the second leaves the first with `ub`. A copy that reads
 * back right is written too. STM_OK only when all were written and flushed;
 * first copies that failed leave the others as they were.
 */
STM_MUST_USE
stm_status stm_sb_ub_level_copies(stm_bdev *d, uint32_t slot_idx,
                                  const stm_uberblock *ub);

/*
 * Make `d` a member: zero every slot of its four labels (its layout must be
 * set: labels 2 and 3 lie at stm_bdev_layout_bytes, the size it joins
 * with), fsync, then write its identity record (pool_uuid, device_uuid,
 * that size) to slot STM_UB_MIRROR_SLOT of every label and fsync again.
 * Done before the device's first uberblock, by create, add and replace: a
 * crash before the second fsync leaves a device the open counts missing,
 * never one holding another pool's uberblocks beside this pool's identity.
 * STM_OK only when every write and both fsyncs succeeded; else the first
 * failure (STM_EROFS on a read-only device), and the caller may join it again:
 * a flush of it that failed before fails no commit (stm_bdev_flush_loss_known).
 * STM_EINVAL on a zero uuid.
 */
STM_MUST_USE
stm_status stm_sb_join_device(stm_bdev *d, const uint64_t pool_uuid[2],
                              const uint64_t device_uuid[2]);

/*
 * Read `d`'s identity record: labels 0 and 1 first (their offsets need no
 * layout), then labels 2 and 3 at the device's layout. STM_OK with `*out`
 * from the first copy in label order that decodes; a tail copy also has to
 * lie where its own id_device_bytes puts it. When none does: STM_EIO if a
 * copy could not be read, else STM_ECORRUPT if a copy held the magic and
 * failed a check, else STM_EBADVERSION if a copy is another record
 * version, else STM_ENOENT (no copy holds one: a blank device, or one that
 * lost its labels). Copies are written alike and never rewritten, so the
 * first that decodes is the record.
 */
STM_MUST_USE
stm_status stm_sb_identity_read(stm_bdev *d, stm_dev_identity *out);

/*
 * Read the uberblock at (label_idx, slot_idx) from `d` and decode it
 * into `*out_ub`. Returns STM_ENOENT when the slot has no uberblock
 * magic, STM_EBADVERSION at a version this build does not read,
 * STM_ECORRUPT on csum failure.
 */
STM_MUST_USE
stm_status stm_sb_label_read(stm_bdev *d, uint32_t label_idx,
                              uint32_t slot_idx, stm_uberblock *out_ub);

/*
 * Scan all STM_LABELS_PER_DEVICE labels × STM_UB_SLOTS_PER_LABEL
 * commit-ring slots on `d`, pick the uberblock with the highest valid
 * `ub_gen`, and hand it back via `*out_ub`. Also reports which label +
 * slot position it came from (useful for diagnostics and for deciding
 * where to write the NEXT commit's ring slot).
 *
 * Returns STM_ENOENT if no valid uberblock is found on the device
 * (fresh / never-mounted / irrecoverably corrupt). A slot that does not
 * decode (STM_ECORRUPT, or a version below STM_UB_VERSION_MIN_COMPAT) is
 * skipped, and STM_EBADVERSION answers only when nothing decodes and some
 * slot held another version. An uberblock counts only in its
 * generation's ring slot (slot gen % 63, in any label: each generation
 * has a copy in every label); a device whose only uberblocks sit in other
 * slots returns STM_ECORRUPT, not STM_ENOENT. Before it answers either,
 * each copy that read back zero, wrong or not at all is read again until
 * it settles: STM_ENOENT means every copy settled blank or undecoded.
 *
 * Returns STM_EBADVERSION when a slot it reads holds an uberblock a newer
 * build wrote (stm_ub_is_newer): every commit-ring slot at the first
 * read; slot(best+1) and slot(best+2) at their re-reads; and, with
 * one_device, slot(best-1), read when slot(best+1) stays unreadable and
 * best's mark does not say final. A newer uberblock elsewhere whose one
 * read fails goes unseen; its other copies are read too.
 *
 * A slot the device fails to READ is not a torn write. Returns STM_EIO
 * when no slot decoded and some read failed, or when the slot of
 * generation best+1 or best+2 (where the only newer commit could be) is
 * not settled and a copy still fails after a bounded re-read: mounting
 * the older generation would roll back an acknowledged commit. The slot
 * settles when STM_UB_SETTLE_COPIES of its copies hold an older
 * generation or read back blank (a generation this device confirmed is in
 * STM_UB_COPIES_REQUIRED of them, a reservation the crash came before the
 * final of in two). This is the strict rule, for a device
 * whose pool may have others: stm_sb_mount_scan_ex(d, false). Such a
 * device can miss writes while quorum holds, so its newest generation
 * can be in any slot: the strict rule refuses at any slot that does not
 * settle while a copy stays unreadable (why->gen the first generation
 * past best that slot can hold).
 *
 * Labels 2 and 3 are read where the device's recorded size puts them. The
 * scan reads labels 0 and 1 first (their offsets do not depend on the
 * size), takes the size the newest uberblock there records for this
 * device (stm_ub_device_bytes) and sets the device's layout to it
 * (stm_bdev_set_layout_bytes) before it reads labels 2 and 3; when none
 * decodes there the layout stays as it was, the current size on a fresh
 * handle. Returns STM_ERANGE when that size exceeds the device's: the
 * device is smaller than when it joined the pool, so its labels 2 and 3
 * and the end of its data area are gone. Returns STM_ECORRUPT when the
 * newest head copy records no valid size, or when the uberblock it would
 * mount records none or another size than the layout it read labels 2
 * and 3 by. A head label's offset needs no layout, so labels 0 and 1 are
 * read whatever the handle's layout is.
 */
STM_MUST_USE
stm_status stm_sb_mount_scan(stm_bdev *d, stm_uberblock *out_ub,
                              uint32_t *out_label_idx,
                              uint32_t *out_slot_idx);

/* Why a scan refused, at (label_idx, slot_idx), byte_offset on the
 * device; best_gen is the newest generation it read. gen != 0: the slot
 * of gen, which may hold a commit newer than best_gen, was not settled
 * and the copy in label_idx stayed unreadable (STM_EIO). version != 0:
 * the copy holds an uberblock of that version, which this build does not
 * read (STM_EBADVERSION; gen is 0): a newer build's, above STM_UB_VERSION,
 * or, when nothing decoded, an older build's, below
 * STM_UB_VERSION_MIN_COMPAT. recorded_bytes != 0: the device is
 * device_bytes long, less than the recorded_bytes the copy in label_idx
 * slot_idx records for it (STM_ERANGE). All three are 0 when the scan
 * refused for another reason. */
typedef struct stm_sb_scan_refusal {
    uint64_t gen;
    uint32_t label_idx;
    uint32_t slot_idx;
    uint64_t byte_offset;
    uint64_t best_gen;
    uint32_t version;
    uint64_t recorded_bytes;
    uint64_t device_bytes;
} stm_sb_scan_refusal;

/*
 * stm_sb_mount_scan, told the pool's shape. With one_device (`d` is the
 * pool's only device, so its generations are contiguous) it refuses at
 * slot(best+1) only when best may be a reservation (neither its mark,
 * ub_final_gen == ub_gen, nor a copy of best-1 decoding with
 * other trees, none with best's, says final; a claim reads as a
 * reservation), and at slot(best+2) only when slot(best+1) did not settle
 * (each copy settled by two reads that came back wrong with no error).
 * Without it, either slot unreadable refuses, and so does any other. `why`, if not NULL, says
 * which copy refused (STM_EIO, or STM_EBADVERSION at another build's
 * uberblock).
 */
STM_MUST_USE
stm_status stm_sb_mount_scan_ex(stm_bdev *d, bool one_device,
                                stm_uberblock *out_ub,
                                uint32_t *out_label_idx,
                                uint32_t *out_slot_idx,
                                stm_sb_scan_refusal *why);

/*
 * The uberblock of generation `gen` on `d`, from gen's ring slot, each copy
 * read until it settles: STM_OK with `*out_ub`, the first copy in label
 * order that decodes as gen; STM_ENOENT when none does and every copy, or
 * STM_UB_UNWRITTEN_COPIES of them, settles blank or as another generation
 * of that slot (this device never confirmed gen: a confirmed write replaces
 * every copy, so only a fault on each of those leaves that after one;
 * unless the ring has come round since, which the caller knows from the
 * device's newest); STM_EIO when none does, fewer settle so, and a copy
 * does not settle or settles torn; STM_EBADVERSION
 * at a newer build's uberblock, `why`, if not NULL, zeroed and then naming
 * the first such copy in label order as stm_sb_mount_scan_ex's does
 * (best_gen 0). Read by the layout `d`'s mount
 * scan set.
 */
STM_MUST_USE
stm_status stm_sb_gen_read(stm_bdev *d, uint64_t gen, stm_uberblock *out_ub,
                           stm_sb_scan_refusal *why);

/*
 * What `d`'s slot of `ub`'s generation holds beside `ub`, by which an open
 * orders the devices it writes (sync.c, write_ub_to_all_devices): a copy of
 * another uberblock of that generation; or none, but stm_sb_gen_read answers
 * STM_EIO of it, so that it counts for any content; or neither.
 */
typedef enum {
    STM_UB_SLOT_RIVAL,
    STM_UB_SLOT_MAY_HIDE,
    STM_UB_SLOT_CLEAR,
} stm_ub_slot_class;
#define STM_UB_SLOT_CLASSES 3

stm_ub_slot_class stm_sb_ub_slot_class(stm_bdev *d, const stm_uberblock *ub);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_SUPER_H */
