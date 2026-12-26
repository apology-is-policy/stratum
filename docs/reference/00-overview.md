# 00 — Overview

## Layer cake (bottom-up)

Stratum v2 is organized as a stack of narrow-waist abstractions. Each
layer depends only on the layers below it; upward arrows are visible
control / ownership flow.

```
┌──────────────────────────────────────────────────────────────────────────┐
│ fs       — POSIX-adjacent FS surface (single-device; Phase 6 will own   │
│            per-dataset metadata).                                         │
├──────────────────────────────────────────────────────────────────────────┤
│ scrub    — background integrity sweep (P5-5-α: verify-only).             │
├──────────────────────────────────────────────────────────────────────────┤
│ sync     — multi-device commit coordinator.  Writes uberblock rings,     │
│            drives quorum, hosts the per-dataset key schema.  Composes    │
│            alloc + alloc_roots + keyschema + pool.                       │
├──────────────────────────────────────────────────────────────────────────┤
│ pool     — roster of devices, per-pool rwlock, device lifecycle (add /   │
│            remove / replace / fail / rejoin / evacuate).                 │
├──────────────────────────────────────────────────────────────────────────┤
│ alloc        — data-area allocator.  Bε-tree of allocated ranges.        │
│ alloc_roots  — per-device alloc-tree roots object (enables mirror(n)).   │
│ tree_image   — the tree on the disk of an index that lives in memory.    │
│ keyschema    — per-dataset DEK registry (CURRENT / RETIRED / PRUNING).   │
├──────────────────────────────────────────────────────────────────────────┤
│ bootstrap — bitmap-managed allocator for tree nodes (recursion break).   │
│ btree_store — the seal of a metadata node, and a tree's storage vtable.  │
│ btnode     — on-disk node encoding (4 KiB fixed).                        │
├──────────────────────────────────────────────────────────────────────────┤
│ btree      — single-threaded Bε-tree (msg-buffered internal nodes).     │
│ btree_mt   — rwlock-wrapped variant.                                     │
│ btree_lf   — lock-free Bw-tree (MVP: internal-node routing + splits +   │
│              MERGE + EBR-backed retire).                                │
├──────────────────────────────────────────────────────────────────────────┤
│ ebr      — epoch-based reclamation (3 epochs + retire rings).           │
│ sb       — superblock (uberblock) layout + label regions.                │
├──────────────────────────────────────────────────────────────────────────┤
│ crypto   — AEGIS-256 / XChaCha20-SIV AEAD, HKDF-SHA256, Argon2id,        │
│            X25519, ML-KEM-768, PQ-hybrid wrap, CSPRNG.                    │
│ hash     — BLAKE3-256, xxHash3-64 / -128.                               │
│ block    — stm_bdev (POSIX / io_uring backends) + fault injection.       │
│ util     — stm_status codes, LE-encoded primitives.                      │
└──────────────────────────────────────────────────────────────────────────┘
```

Out-of-tree (v1 reference): `docs/STRATUM.md`. Experimental / planned
(not yet implemented in v2): **extent manager** (P6), **namespace**
(datasets, snapshots, clones — P6), **CAS + dedup** (P7), **RS/LRC
erasure coding** (post-P5), **9P / FUSE surfaces** (Phase 8+).

## Cross-cutting concerns

### Nonce uniqueness (load-bearing)

Every AEAD encryption at the metadata layer uses a 32-byte nonce
built as `paddr || gen || pool_uuid` (see `src/btree_store/crypt.c`
`build_nonce`). Uniqueness is guaranteed by three independent
constructs composed together:

- `paddr` uniqueness within a commit is enforced by `bootstrap` +
  `alloc`'s deferred-free (`allocator.tla: NoReuseInSameGen`).
- `gen` monotonicity is enforced by `sync.tla`'s MountGenBump +
  `quorum.tla`'s AuthoritativeMono across crash / rollback /
  multi-device fanout.
- `pool_uuid` scopes the entire nonce space to one pool — cross-pool
  replay is impossible.

Extended to multi-device pools in P5-3: the paddr's top 16 bits
encode `device_id`, so per-device allocator trees produce distinct
paddrs even when two trees independently reserve the same offset.
`metadata_nonce.tla` pins the full invariant; its buggy config
(without the device_id stamp) demonstrates the pre-fix collision
at depth 5.

### Lock order (global)

```
    POOL  (rwlock)    ← outer
    SYNC  (mutex)
    ALLOC (mutex)
    BTREE (rwlock)    ← leaf
```

A device's `flush_lock` (02-block) is taken under any of these, and nothing of
theirs under it.

Any reversal is a deadlock. The contract is codified in
`include/stratum/pool.h` "Per-pool lock" section. Key implications:

- Pool mutators (add / remove / begin_evacuation /
  finish_evacuation / fail / rejoin) take pool.wrlock internally.
- Pool readers that dereference pointer-returning accessors
  (`stm_pool_device_info`, `stm_pool_device_bdev`) must hold
  pool.rdlock.
- Sync's commit + mirror write/read + evacuation_step all wrap their
  critical section in pool.rdlock BEFORE taking sync's mutex.
- Safe-removal wrappers (`stm_sync_remove_device`,
  `stm_sync_finish_evacuation`) atomically hold pool.wrlock +
  sync.lock to compose add/attach/commit/detach in one step.

Scrub joins this order (sc.lock → pool.rdlock → sync.lock →
alloc.lock) and picks up the same contract.

### Commit protocol (multi-device)

`sync_commit` is a 2-phase protocol when `auth_gen > 0` (the fresh
pool's first commit is 1-phase):

```
1. Reservation — write UB at gen=auth+1 to every device in parallel.
                 Require quorum (⌊N/2⌋+1) fsync confirmations.
                 Pre-flush roots; becomes the rollback target.
2. Flush       — persist dirty data, key-schema, alloc trees, and
                 alloc-roots. Per-block writes do NOT require quorum
                 at this step; they're anchored by the final UB.
3. Final       — write UB at gen=auth+2 to every device in parallel.
                 Require quorum. Commit point. Post-flush roots +
                 post-flush Merkle root.
4. Publish     — in-RAM auth_gen := auth+2. current_gen := auth+2
                 (for "next commit's gen").
```

Each commit advances `auth_gen` by 2. Mount-claim advances by 1.

Quorum is checked from the sorted gen list: the auth is the highest
G such that `|{d : ub_device[d].gen >= G}| >= quorum`. Orphan gens
(at G' > auth but held by fewer than quorum devices) are overwritten
by the next commit or mount-claim at auth+1.

`quorum.tla` pins:
- `QuorumSafety` (phase=Published → ≥quorum devices at target_gen)
- `AuthoritativeMono` (committed gens never regress)
- `CommitAtomic` (auth ≥ 2 × commits_done)
- `OrphansNotAuthoritative`
- `ContentQuorumAtGen` (R14: content-level agreement, not just gen count)
- `MountGenBumpMulti`

### Superblock versioning

`STM_UB_VERSION` is the on-disk format version byte. Mount refuses
any version outside `STM_UB_VERSION_MIN_COMPAT`..`STM_UB_VERSION` (since
v34, the current one alone).

| Version | Bump reason |
|---|---|
| 4 → 5 | P5-1: populate roster fields (`ub_device_count`, `ub_roster[2048]`, `ub_roster_hash`). |
| 5 → 6 | P5-3b: `ub_alloc_root` now points at the pool-level alloc-roots object (`STM_BPTR_KIND_ALLOC_ROOTS`) instead of a single alloc tree. |
| 6 → 7 | P5-3c: per-alloc-roots entry gains per-tree `root_gen` (value layout 40 → 48 bytes); needed for per-device independent-commit-gen handling. |
| 7 → 8 | P5-durable-cursors: `ub_scrub_state[64]` carved from `ub_reserved` to persist scrub state across mount (ARCH §7.14.1; closes Phase 5 exit criterion 4 / scrub-durable aspect of #3). |
| 8 → 9 | P6-persist: `ub_main_root_gen` (le64) + `ub_snap_root_gen` (le64) carved from `ub_reserved` to track AEAD gens for the dataset + snapshot index trees (ARCH §8.3.2 / §8.5.2). Symmetric to `ub_alloc_root_gen`. New bptr kind `STM_BPTR_KIND_DATASET = 9`; `STM_BPTR_KIND_SNAP = 5` reused for the snapshot tree root. v8 pools refused at v9 mount via uniform `STM_EBADVERSION`. |
| 9 → 10 | P6-clone: dataset on-disk value layout grows by 8 bytes for `origin_snap_id` (le64 at offset 56). New fixed prefix is 64 bytes (was 56); total = 64 + name_len. Non-clone datasets carry `STM_DATASET_NO_ORIGIN` (0). v9 pools refused at v10 mount via uniform `STM_EBADVERSION` — the dataset value layout shift would mis-decode otherwise. Uberblock layout itself unchanged. |
| 10 → 11 | P6-deadlist: snapshot on-disk value layout grows by a tail `le32 dead_count + le64 paddrs[N]` (per-snap incremental dead-list, dead_list.tla). Per entry: 48 + name_len + 8*N bytes (was 44 + name_len). `STM_SNAP_DEAD_LIST_MAX = 256` paddrs/snap caps in-line; chunked off-tree storage deferred. v10 pools refused at v11 mount via uniform `STM_EBADVERSION` — v10 decoders rejected trailing bytes after `name`. Uberblock layout itself unchanged. |
| 11 → 12 | P7-3: `ub_extent_root` (64-byte stm_bptr at offset 3128) + `ub_extent_root_gen` (le64 at offset 3192) carved from the head of `ub_reserved`. Anchors the extent-index Bε-tree (ARCH §11.6, extent.tla); same envelope as ub_main_root / ub_snap_root (btree_store-encoded, AEAD-encrypted). New `STM_BPTR_KIND_EXTENT_TREE = 10`. The Merkle root chain folds in a 6th csum (extent_csum) — v11 pools' Merkle roots were 5-input, so any v11 UB at v12 would fail Merkle recompute even before the version check. v11 pools refused at v12 mount via uniform `STM_EBADVERSION`. |
| 12 → 13 | P7-6: extent-record value layout grows 32 → 64 bytes with up to 4 replica paddrs per ARCH §11.6.1 (replica list per extent). New `extent.tla` invariant `LiveReplicasDisjoint` (replica paddrs across live extents are mutually disjoint at the device level). `stm_sync_write_extent` reserves N=mirror_n replicas across N distinct devices, encrypts ONCE under (replicas[0], gen), writes bytewise-identical ciphertext+tag to each replica. Scrub β cb realizes bptr.tla's full ScanRead × RewriteReplica matrix. v12 pools' 32-byte values length-rejected by v13 decoder. New buggy demo `extent_replica_collision_buggy.cfg`. |
| 13 → 14 | P7-8: snapshot-record value layout grows 8 bytes (new `extent_txg` field at offset 24..32; captures `sync.current_gen` at SnapshotCreate). Send/recv's incremental gen filter aligns with `extent.gen` instead of using `created_txg` (different counter space). `snapshot.tla` extended with separate `sync_gen` counter + new invariants `ExtentTxgBoundedBySync` and `ChainExtentTxgOrdered`. New buggy demo `snapshot_extent_txg_unbounded_buggy.cfg`. SP_VAL_FIXED 44 → 52; v13 entries length-rejected by v14 decoder. Refused via uniform STM_EBADVERSION. |
| 14 → 15 | P7-10: extent-record value layout reuses the always-zero `xxh` slot at offset 56 for `key_id` (le64) — names which DEK in the dataset's keyschema decrypts the extent. EX_VAL_LEN unchanged at 64 bytes. `stm_sync_create` auto-installs the root dataset's DEK at format time. Sync write/read/scrub-cb/send paths resolve DEK by `(dataset_id, key_id)` instead of using the per-pool `metadata_key`; receiver re-encrypts under its own pool's CURRENT DEK. `stm_sync_keyschema_sweep` refuses to prune a RETIRED key with live extent references (closes the long-standing P4-4c TODO; maps to key_schema.tla::PruneSafety). `extent.tla::ExtentRec` gains `key_id ∈ KeyIds`; new bound config `extent_keyids.cfg` (MaxKeyIds=2 at the pre-P7-9 bound) realizes spanning-rotation states. v14 pools refused at v15 mount via uniform STM_EBADVERSION (their offset-56 bytes are 0; semantically "key_id=0" but no per-dataset DEK exists in v14 keyschemas). |
| 15 → 16 | P7-15: repair-log persistence (ARCH §7.15.4 / bptr.tla::LogIntegrity). Three new fields carved from the head of `ub_reserved`: `ub_repair_log_root` (64-byte stm_bptr at offset 3200), `ub_repair_log_root_gen` (le64 at offset 3264), `ub_repair_log_next_seq` (le64 at offset 3272); `ub_reserved` shrinks 864 → 784 bytes. Anchors a single-leaf btnode-encoded plaintext + Merkle-covered tree (matches keyschema's shape; bp_csum = btnode self-csum), append-only, keyed by 8-byte big-endian seq_id, 32-byte fixed value. New `STM_BPTR_KIND_REPAIR_LOG = 11`. Production scrub β cb emits one entry per Phase-3 rewrite (success + failure paths). The Merkle root chain folds in a 7th csum (`repair_log_csum`) — closes the asymmetry vs keyschema's existing Merkle coverage so an offline tamper of the audit trail surfaces at the mount-time Merkle recompute. v15 pools refused at v16 mount via uniform STM_EBADVERSION (their offset-3200 bytes are zero; tamper-then-mount comes up with an empty repair-log — degraded but not dangerous). |
| 16 → 17 | P7-16: reflinks (ARCH §11.12 / §8.6.3, extent.tla::Reflink + SharedReplicasAreCohabit). Extent on-disk value 64 → 96 bytes by adding `origin_dataset_id` (le64 at offset 64), `origin_ino` (le64 at offset 72), `origin_off` (le64 at offset 80), and 8 reserved bytes at offsets 88..95. The origin triple names the (ds, ino, off) at which the AEAD ciphertext was first encrypted; reflink-siblings sharing the same paddrs reconstruct the same AEAD AD at read/scrub/send time so AEGIS-256 verify succeeds. For non-reflinked extents origin equals the live (dataset_id, ino, off) — the prior write-/read-path semantics are unchanged. The decoder requires `origin_dataset_id != 0 && origin_ino != 0` and bytes 88..95 all-zero (anti-tamper). Spec replaces `LiveReplicasDisjoint` with `SharedReplicasAreCohabit`: paddr-share permitted ONLY when the whole replica set + gen + key_id + origin tuple matches (legitimate reflink siblings); partial overlap or whole-share-with-mismatched-tuple still refused. v16 pools' 64-byte extent values length-rejected by v17 decoder. Refused via uniform STM_EBADVERSION. New buggy demo `extent_reflink_rotates_origin_buggy.cfg`. New STM_EXDEV error code (-18) for cross-dataset reflinks (deferred per ARCH §11.12.3 same-key requirement). No uberblock field changes. |
| 17 → 18 | P7-CAS: cold-tier index foundation (ARCH §6.9 / §7.6.3 / §12.10, NOVEL #3, cas.tla). Adds `ub_cas_index_root_gen` (le64 at offset 3280) carved from the head of `ub_reserved` (which shrinks 784 → 776). The tree-root bptr field `ub_cas_index_root` was already at offset 288 (carved at v3 in the metadata-roots block alongside ub_main_root / ub_alloc_root / ub_snap_root, but unused until now). Tree's bp_kind is `STM_BPTR_KIND_CAS` (= 6, also carved at v3). Extent record value layout adds a 1-byte `kind` discriminator at on-disk offset 0: 0x01 = HOT (paddr-addressed), 0x02 = COLD (hash-addressed). HOT shifts n_replicas from byte 0 to byte 1 (bytes 2..7 reserved zero); paddrs at 8..39, gen/dlen/clen_and_comp/key_id/origin/link_gen at 40..95 (unchanged from v17). COLD replaces bytes 1..39 with reserved (1..7) + content_hash[32] (8..39); bytes 40..95 same as HOT. CAS index value layout (64 bytes): n_replicas + paddrs[4] + refcount + length + gen. Migration / rehydration paths deferred to P7-CAS-2; this version establishes the index lifecycle + persistence + format. v17 pools refused at v18 mount via uniform STM_EBADVERSION (no in-place forward-compat at the value layer — v17's byte-0 was n_replicas not kind). The Merkle root chain's CAS slot (zero before this commit) is now populated by the CAS index's tree csum. New AEAD AD struct `stm_ad_cas` (56 bytes — magic + version + pool_uuid + content_hash) per ARCH §7.6.3. New cas.tla spec + 6 buggy demos. |

| 18 → 19 | P7-CAS-4c: snap_idx ↔ CAS hash refcount integration (ARCH §6.9 / NOVEL #3). Per-snap value layout grows past the existing dead_paddrs[] tail with `cold_dead_count` (le32) + `cold_dead_hashes[N][32]` where N ≤ STM_SNAP_COLD_DEAD_LIST_MAX = 256. Closes the long-deferred P7-CAS-2 forward-note that snapshots-with-cold-extents could see dangling-hash reads after auto-GC reclaimed the chunk. The cold-dead-list is a MULTISET of hashes (R54 P1-1) — distinct cold extents legitimately share content_hash via dedup, intra-file dedup, or FastCDC sub-chunking. v18 pools refused at v19 mount via STM_EBADVERSION. No uberblock field changes.

| 19 → 20 | P7-CAS-8: STM_PROP_COUNT 3 → 4 — adds `STM_PROP_TIERING` (INHERITABLE; per-dataset tiering opt-in for the migration-policy heuristic's pass-all wrapper). Dataset value layout grows past the local_value[] tail: `origin_snap_id` moves from offset 56 to offset 64 (= `32 + 8 * STM_PROP_COUNT`); `DS_VAL_FIXED` grows from 64 to 72. Pool-defaults value length grows from 24 to 32 bytes (= `8 * STM_PROP_COUNT`). The local_set bitmap (le16 at offset 28..29) gains a 4th significant bit; bitmap-mask validation rejects bits beyond `STM_PROP_COUNT - 1`. v19 pools refused at v20 mount via uniform STM_EBADVERSION (no in-place forward-compat at the value layer — same posture as v17→v18 and v18→v19 bumps). No uberblock field changes. property.tla unchanged (it is parametric over the property set; the existing INHERITABLE-class invariants already cover the new property).

| 20 → 21 | P7-CAS-11: extent record value layout 96 → 108 — appends `read_count` (le32 at offset 96..100) + `last_read_gen` (le64 at offset 100..108) for the promotion (cold→hot) heuristic. The counter is COLD-only — HOT extents have both fields == 0 with decoder anti-tamper enforcement. Windowed-count semantics (compile-time default `STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS = 1024`, renamed at v22 from `STM_SYNC_PROMOTE_DECAY_WINDOW_TXGS`; per-dataset override at v22 via `STM_PROP_PROMOTE_DECAY_WINDOW`): each COLD read saturating-increments via `stm_extent_record_promote_read_hit`; reads more than `decay_window` txgs after the previous read reset the counter to 1. v20 pools' 96-byte extent values length-rejected by v21 decoder; refused via uniform STM_EBADVERSION at SB version check. New extent-tree APIs: `stm_extent_promote_swap_to_hot` (atomic cold→hot, returns dropped hash) + `stm_extent_record_promote_read_hit` (windowed-count mutate). New sync APIs: `stm_sync_promote_to_hot` (per-ino driver) + `stm_sync_promote_policy_collect` (heuristic candidate collector). New fs APIs: `stm_fs_promote_to_hot` + `stm_fs_promote_policy_step` + `stm_fs_promote_policy_pass_all`. Composition over `cas.tla::RehydrateOnWrite` — the cold→hot transition is identical to the existing auto-rehydrate-on-write path; only the trigger differs (frequent reads vs overlapping write). **No spec extension required.** No uberblock field changes.

| 21 → 22 | P7-CAS-12: STM_PROP_COUNT 4 → 5 — adds `STM_PROP_PROMOTE_DECAY_WINDOW` (INHERITABLE; per-dataset override for the per-COLD read-frequency counter's decay window in txgs). Effective value 0 = use compile-time default (`STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS = 1024`); non-zero = use that window. The bump call site at `stm_sync_read_extent_locked`'s COLD branch resolves the effective property at each successful decrypt and passes the result to `stm_extent_record_promote_read_hit`. Lock order is preserved: sync->lock (held) → dataset_idx mutex (acquired here); dataset.c never calls back into sync. Dataset value layout grows past the local_value[] tail: `origin_snap_id` moves from offset 64 to offset 72 (= `32 + 8 * STM_PROP_COUNT`); `DS_VAL_FIXED` grows from 72 to 80. Pool-defaults value length grows from 32 to 40 bytes. The local_set bitmap (le16 at offset 28..29) gains a 5th significant bit; bitmap-mask validation rejects bits beyond `STM_PROP_COUNT - 1`. v21 pools refused at v22 mount via uniform STM_EBADVERSION (no in-place forward-compat — same posture as v19→v20). No uberblock field changes. property.tla unchanged (parametric over Properties; existing INHERITABLE-class invariants already cover the new property). cas.tla unchanged (the bump logic is heuristic state, not load-bearing). **No spec extension required.**

| 22 → 23 | P7-CAS-16: recordsize cap lift `128 KiB → 8 MiB` — `STM_FS_RECORDSIZE_MAX` (the runtime invariant on extent record `len`) lifts from `128 * 1024` to `8 * 1024 * 1024`. The cap is enforced at write entry (`stm_sync_write_extent`), at every extent-record decode + load_validate site (sync.c read / migrate / promote / recv paths), and at the wire-format CHUNK / HOT-EXTENT body cap (`STM_SEND_CHUNK_PLAIN_MAX`). The on-disk extent encoding's 24-bit `dlen` / `clen_and_comp.clen` slot (`EX_LEN_MAX_24BIT = 0x00FFFFFF = 16 MiB - 1`) accommodates 8 MiB without an encoding-shape change. `STM_FS_RECORDSIZE_MAX` was promoted from a private define in `src/sync/sync.c` to `include/stratum/fs.h` so call-site invariants and tests can reference the constant directly. v22 pools' extent records are forward-compatible at the value level (`len ≤ 128 KiB ≤ 8 MiB`) but rejected up-front at SB version check via uniform STM_EBADVERSION; the inverse direction (v23 → v22) is unsafe because v23 may have written `128 KiB < len ≤ 8 MiB` extents that v22 binaries' load_validate would reject as oversized (`STM_ECORRUPT`). Lockstep wire-format bump: `STM_SEND_VERSION 2 → 3` (see send_recv.h). No uberblock field changes. **No spec extension required** — the cap is a parametric bound, not a load-bearing protocol invariant; cas.tla / extent.tla / dead_list.tla / property.tla all unchanged.

| 23 → 24 | P8-POSIX-1b: per-pool inode tree on-disk surface (ARCH §11.3 / inode.tla). Two new fields carved from the head of `ub_reserved`: `ub_inode_root` (64-byte stm_bptr at offset 3288) + `ub_inode_root_gen` (le64 at offset 3352); `ub_reserved` shrinks 776 → 704 bytes. Anchors the per-pool inode-index Bε-tree keyed by `(le64 dataset_id || le64 ino) → 256-byte stm_inode_value` per ARCH §11.3 (with v2 simplification: 16-byte (paddr, gen) extent-tree-root vs ARCH's 57-byte stm_bptr). New `STM_BPTR_KIND_INODE_TREE = 12`. R70 P0-1: the Merkle root chain folds in an 8th csum (`inode_csum`) — closes the asymmetry where adding a load-bearing tree-root field without binding it into the Merkle chain would let an offline-write attacker swap the inode tree (e.g., point at a stale snapshot at a recorded paddr/csum) by recomputing `ub_csum` alone. With the binding, any tamper to the inode tree forces the Merkle root to mismatch at `sync_open`'s recompute. Same fix-shape as R47 P2-1 for `repair_log_csum` at v16. AllocReused gen-bump persistence per `inode.tla::AllocReused`: FREED state encoded inline via `STM_INO_FLAG_FREED` in `si_flags`. v23 pools refused at v24 mount via uniform STM_EBADVERSION (no inode tree on v23 + Merkle binding mismatch even if forwarded). No wire-format change. **No spec extension required** — `inode.tla` already covered the AllocReused state machine at P8-POSIX-1; persistence composes via `btree_store` (existing pattern). |

| 24 → 25 | P8-POSIX-2: per-pool dirent tree on-disk surface (ARCH §11.4 / dirent.tla). Two new fields carved from the head of `ub_reserved`: `ub_dirent_root` (64-byte stm_bptr at offset 3360) + `ub_dirent_root_gen` (le64 at offset 3424); `ub_reserved` shrinks 704 → 632 bytes. Anchors the per-pool dirent-index Bε-tree keyed by `(le64 dataset_id || le64 dir_ino || le64 hash_probe)` (24 bytes) where `hash_probe = fnv1a64(name) + probe_offset` per ARCH §11.4.1 + dirent.tla. Values are variable-length 32 + name_len bytes (32-byte fixed prefix + 1..255 byte name). Open-addressing chain integrity per dirent.tla: tombstones encoded inline via `STM_DIRENT_FLAG_TOMBSTONE` in the value's flags byte; lookup walks past tombstones; unlink leaves a tombstone (NOT empty) to preserve reachability of colliding names at higher probe indices; create installs at the first EMPTY-or-TOMBSTONE slot in the chain. New `STM_BPTR_KIND_DIRENT_TREE = 13`. The Merkle root chain folds in a 9th csum (`dirent_csum`) in lockstep with this field's introduction (R70 P0-1 + R71 P1-1 lessons — every load-bearing tree-root field MUST bind into the Merkle chain in the same commit, and writer-side guards must mirror decoder-side guards). v24 pools refused at v25 mount via uniform STM_EBADVERSION. Probe cap STM_DIRENT_PROBE_MAX = 64 per ARCH §11.4.2. No wire-format change. **No spec extension required** — `dirent.tla` already covered the open-addressing state machine at P8-POSIX-2 spec scaffold; persistence composes via `btree_store`. New audit-trigger surface: `src/dirent/` + `include/stratum/dirent.h` join the CLAUDE.md trigger list. |

| 25 → 26 | P8-POSIX-6: per-pool xattr tree on-disk surface (ARCH §11.5 / xattr.tla). Two new fields carved from the head of `ub_reserved`: `ub_xattr_root` (64-byte stm_bptr at offset 3432) + `ub_xattr_root_gen` (le64 at offset 3496); `ub_reserved` shrinks 632 → 560 bytes. Anchors the per-pool xattr-index Bε-tree keyed by `(le64 dataset_id || le64 ino || le64 hash_probe)` (24 bytes) where `hash_probe = fnv1a64(name) + probe_offset` per ARCH §11.5 + xattr.tla — structurally isomorphic to the dirent tree's key shape, only rooted at `ino` instead of `dir_ino`. Values are variable-length 16 + name_len + value_len bytes (16-byte fixed header + 1..255 byte name + 0..65536 byte value); tombstones are 16 bytes. Open-addressing chain integrity per xattr.tla — same three rules as dirent.tla, only renamed Set/Remove (POSIX vocabulary): Remove leaves a TOMBSTONE; Set walks the chain to find first EMPTY-or-TOMBSTONE slot; Get walks past tombstones. New `STM_BPTR_KIND_XATTR_TREE = 14`. The Merkle root chain folds in a 10th csum (`xattr_csum`) in lockstep with this field's introduction (R70 P0-1 + R72 + R77 P1-1 lessons — Merkle binding closes the offline-write tampering surface AND a writer-side guard symmetry on `value_len ≤ STM_XATTR_VALUE_MAX = 64 KiB` closes the analog of R77 P1-1's OOB-read shape that extended from inline data to xattr values). v25 pools refused at v26 mount via uniform STM_EBADVERSION. Probe cap STM_XATTR_PROBE_MAX = 64 (same as STM_DIRENT_PROBE_MAX, independent macro for future tuning). No wire-format change. **No spec extension required** — `xattr.tla` covers the open-addressing state machine; persistence composes via `btree_store`; POSIX namespace gating (`user.` / `system.` / `security.` / `trusted.`) is fs.c-layer policy, not a load-bearing chain-integrity invariant. New audit-trigger surface: `src/xattr/` + `include/stratum/xattr.h` join the CLAUDE.md trigger list. |

| 26 -> 27 | TLY-A3-keyslot: corvus `wrapper_identity` tag on keyschema entries. **No uberblock field change** -- this bump versions the keyschema sub-tree entry-value semantics. Byte [2] of each keyschema entry value (`state(1) || flags(1) || wrapper_identity(1) || reserved(5) || wrapped`) was previously part of a 6-byte reserved block written zero; it now carries `wrapper_identity`  in  {LEGACY=0, PASSPHRASE=1, JANUS=2, CORVUS=3} (see `keyschema.h`). The on-disk layout is byte-identical (`KS_VAL_HDR_LEN` stays 8; reserved -> meaningful) so the change is forward/backward COMPATIBLE at the byte level -- a v27 binary reads a v26 pool's keyschema as all-LEGACY. The bump exists for the SEMANTIC break: a pre-TLY-A3 binary has no `wrapper_identity` concept and would misroute a CORVUS-wrapped keyslot through its keyfile/janus path. The exact-match SB version check makes a v26 binary refuse a v27 pool outright -- strictly stronger than an incompat feature flag, and the only refusal mechanism the v2 tree uses (`ub_flags_*` remain vestigial). No wire-format change. **No spec extension to a NEW file** -- `key_schema.tla` is extended in-place with `WrapperConsistent` + `MountResolvesKeyBeforeData` + a `wrapper_identity` non-perturbation check (TLY-A3-keyslot-spec). Precedent for a value-format-driven bump rather than a UB-field bump: v17 -> v18. See `docs/thylacine-keyslot-design.md`. |

| 27 -> 28 | TLY-A3-keyslot-wrap: corvus dataset-path binding on keyschema entries. **No uberblock field change** -- this bump versions the keyschema entry-value LAYOUT. Byte [3] of each keyschema entry value (`state(1) || flags(1) || wrapper_identity(1) || corvus_path_len(1) || reserved(4) || corvus_dataset_path || wrapped`) was previously reserved-zero; it now carries `corvus_dataset_path_len`, and a variable-length corvus dataset-path (1..255 bytes) is stored immediately after the 8-byte header, BEFORE the wrapped blob. A `CORVUS` slot records the UTF-8 dataset path corvus binds into the DEK envelope's AEAD-AD (`STRATUM-API-V1.md` section 5.10) -- the mount-time UNWRAP sends it back, so a wrong identifier makes corvus reject the envelope (`key_schema.tla::UnwrapUsesWrapBinding`). Every other wrapper records a zero-length path; `insert_wrapped`/`rotate` enforce the CORVUS<=>path rule (`STM_EINVAL`), `decode_val` re-checks it (`STM_ECORRUPT`). **Unlike the 26->27 bump this is a genuine LAYOUT change** -- the wrapped blob shifts by `corvus_path_len` bytes -- so a v27 binary would mis-slice a v28 value; the exact-match SB version check makes a v27 binary refuse a v28 pool outright. v27 pools refused at v28 mount via uniform STM_EBADVERSION. No wire-format change. `key_schema.tla` extended in-place with `UnwrapUsesWrapBinding` + the `unwrap_path` tracking variable (TLY-A3-keyslot-wrap-spec). See `docs/thylacine-keyslot-wrap-design.md`. |

| 28 -> 29 | 9.6-impl-4d: cut the extent index over to the `btree_engine` substrate (the same persistence layer the inode / dirent / xattr indices use as of 9.6-impl-4b/c). **No uberblock field change** -- `ub_extent_root` / `ub_extent_root_gen` are stamped exactly as before. The on-disk key + value layout for individual extent records is UNCHANGED (24-byte key, 108-byte value v21). What changes is the on-disk envelope at `ub_extent_root.bp_paddr`: the prior `btree_store` whole-tree-rebuild MVP becomes the engine's incremental-COW B+tree (16 KiB nodes, AEAD-encrypted via the shared crypt ctx, per-node BLAKE3 Merkle csum + deferred-free + three-phase commit). A v28 binary would mis-read a v29 extent tree (and vice-versa) because the root envelope's serialised form differs; the exact-match SB version check makes the cross-version mismatch refuse-loud. v28 pools refused at v29 mount via uniform STM_EBADVERSION. The sync layer's commit cascade extends from three engine-backed flushes (inode + dirent + xattr) to four (extent + inode + dirent + xattr); the abort cascade extends in lockstep so every error path between any flush and the post-UB finalize aborts the right subset of pending engines (extent flushes first; the cascade matrix is in `reference/07-sb-sync.md`). The extent module's monolithic `_commit` retains its internal `stm_bootstrap_commit` call for test-only isolation; the sync path uses `_commit_flush` / `_finalize` / `_abort` and the explicit `stm_bootstrap_commit` at sync.c is now the SOLE durable-bitmap barrier for the four engine-backed indices. No wire-format change. **No spec extension required** -- `extent.tla` already covers the action-level state machine; persistence composes via the engine's already-verified `btree.tla` invariants (incremental-COW commit, deferred-free, crash-revert, Merkle linkage). See `docs/phase-9.6-impl-4-cutover-design.md`. |

| 29 -> 30 | 9.7-impl-1b (Phase 9.7 D1 substrate, foundation chunk): `stm_dataset_entry` gains a 48-byte per-dataset metadata-tree root triple (`di_tree_root` (le64) + `di_root_gen` (le64) + `di_root_csum[32]` BLAKE3) appended after `origin_snap_id`. The dataset entry's encoded length grows from 80 + name_len bytes to 128 + name_len. **No uberblock field change at this bump** -- the four pool-global metadata-tree roots (`ub_inode_root` / `ub_dirent_root` / `ub_xattr_root` / `ub_extent_root`) stay live and authoritative at v30; 9.7-impl-1c is the chunk that retires them in favour of the per-dataset triple recorded on each dataset entry. v29 binaries would mis-read a v30 dataset record (the trailing-name offset shifted), so the exact-match SB version check (`version != STM_UB_VERSION` -> STM_EBADVERSION) makes a v29 binary refuse a v30 pool outright. v29 pools refused at v30 mount via STM_EBADVERSION. The triple's all-zero state is the "empty dataset" sentinel; fresh datasets persist zeros until 9.7-impl-1c's per-dataset engine produces a real root. See `docs/phase-9.7-design.md` section 3.1 / section 3.3. **`stm_metakey` lib** lands at 9.7-impl-1a as the foundation for 1c's key-shape migration (single chokepoint for the 1-byte type-tag prefix). |
| 30 -> 31 | 9.7-impl-2-routing: the snapshot record gains a bootstrap-dead-list tail (engine NODE paddrs superseded during the snap's lifetime, reclaimed through `stm_bootstrap_free`). **No uberblock field change**; v30 pools refused. |
| 31 -> 32 | 9.7-impl-3: the snapshot record's fixed prefix grows 52 -> 92 bytes (`root_gen` + `root_csum[32]`), the snapshot's captured btree_engine root triple. **No uberblock field change**; v31 pools refused. |
| 32 -> 33 | 9.8-BE-format: internal btree-engine nodes may carry a persisted Be message region. Additive: a v33 build mounted v32 pools and upgraded them on mount (`STM_UB_VERSION_MIN_COMPAT = 32`, the first ranged gate). |
| 33 -> 34 | F1c (operator vote 151): each generation's uberblock goes to commit-ring slot gen % 63 of ALL FOUR labels (v33: label gen % 4, one copy), and a device confirms the write only when all four copies were written and flushed (`07-sb-sync.md`). **No uberblock field change**; the placement is the break. No upgrade path (operator decision 2026-11-05: on-disk breaks are free until the format freezes): `STM_UB_VERSION_MIN_COMPAT = 34`, so v33 pools are refused (STM_EBADVERSION, and stratumd says an older build wrote the pool) and re-created. |
| 34 -> 35 | OPEN-BUGS (m) (operator vote 161): labels 2 and 3, and the data area below them, end at the size the device's roster entry recorded when it joined the pool, not at its current size (`07-sb-sync.md`, ARCH sections 4.3.1, 5.3.1). A device that grew keeps its layout and leaves the new space unused; one smaller than recorded refuses (STM_ERANGE): the mount of a one-device pool, its vote in a multi-device one. **No uberblock field change**; the placement is the break (a v34 build used grown space, so a v34 pool on a grown device may hold data where v35 reads labels 2 and 3). No upgrade path: `STM_UB_VERSION_MIN_COMPAT = 35`, v34 pools refused and re-created. |
| 35 -> 36 | Vote 165: a device that joins a pool gets an identity record in slot 63 of every label before its first uberblock, so that a member which missed every commit is a known vote and a blank disk is missing. **No uberblock field change.** No upgrade path. |
| 36 -> 37 | Vote 193: inode numbers up to 2^48 - 1. A v36 build refuses the pool, since it would cut a wider one in a 9P qid.path. **No uberblock field change.** Upgraded v36 pools at their first commit. |
| 37 -> 38 | Vote 67: the allocators, the allocator roots, the dataset, snapshot and CAS indexes, the key schema and the repair log are engine trees (16 KiB nodes, only what changed is written; `33-tree-image.md`), no longer ones written whole in 128 KiB nodes, and their ids are big-endian. The key schema's nodes stay plaintext and its header is version 3; the repair log's are sealed. `ub_final_gen` (3520, from `ub_reserved`) marks a commit's final uberblock, which `ub_repair_log_root_gen` did before; that field is the log's own root generation now. No upgrade path (vote 68). |
| 38 -> 39 | The numbers in the keys of the datasets' trees (an inode's, a directory's, a hash probe, a file offset) are big-endian, as `25-metakey.md` has always said and the four encoders did not do: keys sort as their numbers do, so a file's records and neighbouring files lie side by side, and a lookup at an offset, a write or a page of a listing reads only what is there (`14-extent.md`, `17-dirent.md`). The uberblock names the pool's cipher (`ub_cipher`, one byte of the room at 84), AEGIS-256 or XChaCha20-SIV, chosen when the pool is made (`01-crypto.md`). No upgrade path (vote 68). |
| 39 -> 40 | Votes 53 and 55: what only snapshots name has a tree of its own, one entry a block, node or cold reference with the generations it was born and died in, in place of three lists of at most 256 in each snapshot's record. A snapshot's record ends with its name and says how far a deleted one has given back; key 0 of the snapshots' tree is the new tree's root (`13-snapshot.md`). A HOT extent's value has its write's serial in bytes 2 to 7, zero until then, and the nonce has it too (`01-crypto.md`). No upgrade path (vote 68). |

Current: `STM_UB_VERSION == 39`, `STM_UB_VERSION_MIN_COMPAT == 39` (see `include/stratum/super.h`).

### Merkle-rooted integrity

Every metadata node (allocator tree, alloc-roots tree, key-schema,
bootstrap-pool image) is AEAD-encrypted at rest with an in-band
`bp_csum` that chains up through the uberblock. The uberblock's
`ub_merkle_root` is the root of this chain. `merkle.tla` pins the
structural properties. Extent (data) integrity is per-extent:
AEAD tag for encrypted datasets; xxHash3-64 (`se_xxh` field) for
unencrypted. Data integrity is NOT in the Merkle chain — it's
checked at the extent boundary on every read.

## Phase status (as-built)

| Phase | Status | Highlights | See |
|---|---|---|---|
| 1 | ✅ complete | Crypto + hash + block + TLA spec infrastructure; initial sync/alloc. | phase1-status.md (historical, n/a) |
| 2 | ✅ complete | Bε-tree + Bw-tree MVP + EBR + R0-R5 audits. | phase2-status.md, phase2-bw-tree-design.md |
| 3 | ✅ complete | Single-device sync + uberblock + persistent allocator + R6-R12 audits. | phase3-status.md |
| 4 | ✅ complete | AEAD-AD + per-extent integrity + keyschema + PQ-hybrid wrap + janus + R13-R14b audits. | phase4-status.md |
| 5 | ✅ complete | Multi-device pool + roster + quorum + scrub-α/β/γ. R15-R26 audits closed. Tagged `phase-5-complete` at `461e68e`. | phase5-status.md |
| 6 | ✅ namespace feature-complete | Dataset / snapshot / clone / property / dead-list C impls + persistence. ROADMAP §9.2 5/5 exit criteria met. R27-R33 closed. | phase6-status.md |
| 7 | 🚧 cold-tier MVP feature-complete + orchestration end-to-end + migration policy v1 + per-dataset opt-in + send/recv cold + on-wire dedup | P7-prework FastCDC + P7-1..P7-16 + P7-CAS index foundation (UB v17→v18) + P7-CAS-2 migration data plane + P7-CAS-3 R50 P2-1/P2-3 close + cold-extent reflink + P7-CAS-4a crossing-cold truncate + P7-CAS-4b FastCDC sub-chunking + P7-CAS-4c snap_idx ↔ CAS hash refcount integration (UB v18→v19) + P7-CAS-4 background-GC semantics + P7-CAS-5 out-of-band CAS GC entry point + P7-CAS-6 scrub-orchestrator wrapper + P7-CAS-7 migration-policy heuristic v1 (`stm_fs_migrate_policy_step`) + P7-CAS-8 per-dataset `STM_PROP_TIERING` opt-in + multi-dataset wrapper `stm_fs_migrate_policy_pass_all` (UB v19→v20; STM_PROP_COUNT 3 → 4) + P7-CAS-9 send/recv with cold extents (`STM_SEND_FLAG_COLD` wire-format extension + `stm_sync_recv_cold_extent` receiver primitive; storage-at-rest dedup preserved on target) + P7-CAS-10 out-of-band chunk store wire shape (STM_SEND_VERSION 1→2; new STM_SEND_REC_CHUNK record kind + 3 sync APIs `stm_sync_recv_cold_chunk` / `stm_sync_recv_cold_extent_ref` / `stm_sync_recv_cold_chunk_release`; sender dedupes by hash + emits each unique chunk once; receiver tracks `chunks_seen` + drains at `recv_close`; on-wire dedup ratio mirrors at-rest dedup ratio). R27, R34–R61 closed. Recordsize lift (cross-extent FastCDC), promotion (cold→hot) heuristic, and learned migration policy v2 deferred. | phase7-status.md |

## Test posture

- 33 test suites (single-device unit + multi-device integration).
- Three sanitizer configurations, all green: default, ASan, TSan.
- TSan timeout bumped to 180s for `test_crash_inject` (has ~168
  format+mount cycles).
- 20 TLA+ spec modules verify 24 fixed configs.
- 24 buggy-config demos confirm the invariants actually fire when
  violated (regression protection for the invariants themselves).

## Build + CI

Local invocation (from the repo root):

```bash
cd v2
cmake -B build -S . -DSTM_ENABLE_IOURING=OFF -DSTM_ENABLE_PQ=OFF
cmake --build build -j
ctest --test-dir build --output-on-failure
```

CI (`.github/workflows/ci.yml`, copy at
`ci/github-actions.yml`): Linux gcc/clang x off/asan/tsan, macOS
clang × off/asan/tsan, TLC per spec. Triggered by pushes to main +
PRs touching ``.

For TLA+:

```bash
curl -sL -o /tmp/tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
export PATH="/opt/homebrew/opt/openjdk/bin:$PATH"   # macOS brew path
cd specs
java -cp /tmp/tla2tools.jar tlc2.TLC -workers auto -deadlock \
    -config <name>.cfg <name>.tla
```

See `CLAUDE.md` for the audit-triggering change policy and the
spec-first discipline.
