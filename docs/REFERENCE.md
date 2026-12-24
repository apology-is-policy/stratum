# Stratum v2 — technical reference

This document is the **as-built** reference for Stratum v2. It
describes what exists in the v2 tree today, where the relevant code
lives, which invariants the TLA+ specs pin, and how the subsystems
compose. It is not a roadmap and not a design document — see
`docs/ARCHITECTURE.md` for design intent and `docs/ROADMAP.md`
for phased scope.

## How to read this

The reference is split by subsystem, one file per layer of the stack.
Each file follows the same template:

- **Purpose** — one paragraph on what the layer does and where it
  sits in the stack.
- **Public API** — every exported function with its contract.
- **Implementation** — structure + invariants + known caveats.
- **Spec cross-reference** — TLA+ modules that pin invariants for
  this layer; SPEC-TO-CODE mapping entries.
- **Tests** — which suites exercise the layer and what they cover.
- **Status** — what's implemented today vs. what's stubbed or
  deferred. Commit hashes cite the landing points.

When a section describes a detail enforced by a spec, the spec's
action / invariant name is in `backticks`. When a section cites a
file, the form is `path/to/file.c:line` so editors can jump there.

## Audience

- Engineers landing changes to the subsystem under discussion.
- Reviewers validating that a change matches the documented contract.
- Auditors checking that invariants still hold.

If you are here to learn Stratum from scratch, start with
`docs/VISION.md` → `docs/ARCHITECTURE.md` → here. This reference
assumes you know what a Bε-tree is and why we want PQ-hybrid wrap.

## Snapshot

October 11 native-build follow-up: same-size regular-file truncation now
refreshes mtime/ctime; the phase8 suite has 225 tests. All 73 host CTest
suites and the LLVM22 ASan+UBSan phase8 run pass. See
[the inode reference](reference/16-inode.md#same-size-truncate-timestamps-october-11-native-ninja-follow-up)
and `native-truncate-timestamps-review.md` for scope and evidence. Earlier
checkpoint records below remain historical.

- **Tip**: 9.7-impl-6f — clone integration tests + two bug fixes
  uncovered at test time, closes the 9.7-impl-6 umbrella. Eight new
  tests in `tests/test_fs_clone.c` exercise the v1.0 clone surface
  end-to-end: triple round-trip (`fs_clone_create_basic`), share-root
  reads (`fs_clone_share_root_reads`), COW divergence
  (`fs_clone_cow_divergence`), arg-validation matrix
  (`fs_clone_create_arg_validation`), snap-of-clone refusal
  (`fs_clone_snap_of_clone_refused`), origin-snap-undeletable-while-
  clone-exists (`fs_clone_origin_snap_undeletable_with_clone`),
  rollback cascade clone gate
  (`fs_clone_rollback_refused_with_clone_on_newer_snap`), and the v1.0
  promote stub (`fs_clone_promote_clone_refused_v1`). Two bugs the
  share-root reads + the rollback-cascade tests uncovered, fixed
  inline: **(a)** `stm_dataset_create_clone`'s R32 P2-2 "self-reference"
  check refused when `origin_snap_id == idx->next_id` numerically —
  namespace-confused (snap_ids and dataset_ids live in SEPARATE
  counters; a numerical coincidence is not a structural self-reference).
  Removed; `clone.tla::CloneCreate` has no analogous guard. **(b)**
  `sync_dek_find` in the read + scrub paths used `rec.dataset_id`
  (= live caller's id = clone_id for a clone read of a shared extent),
  not `rec.origin_dataset_id` (= the writer's id). Bytes were
  encrypted under the writer's DEK; using the live caller's DEK map
  missed the right key + surfaced STM_EBADTAG on clone reads of
  unwritten extents. Switched both sites (sync.c:5614 read + 8613
  scrub) to use `rec.origin_dataset_id` — non-clone reads are
  identical (origin == live), clone-shared reads now resolve the
  origin's DEK transparently. The AEAD-AD reconstruction at line 5652
  already used `rec.origin_*` for the same reason; this aligns the
  DEK lookup with that doctrine. No STM_UB_VERSION bump; no spec
  change. ctest excl. flake **64/64 GREEN** in ~134s.
  - **9.7-impl-6e** (`b071cea`): public clone surface lands.
    `stm_fs_create_clone(fs, parent_id, name, origin_snap_id,
    *out_clone_id)` composes `stm_dataset_create_clone` +
    `stm_snapshot_hold(origin)` + `stm_dataset_index_set_engine_root`
    (the share-root mechanism per §9.1.2) +
    `stm_sync_add_dataset_key`. Held under `fs->global` EX with full
    rollback chain (release + destroy) on any post-create failure.
    Snap-of-clone refused STM_ENOTSUPPORTED at `stm_fs_create_snapshot`
    BEFORE `stm_sync_commit` (R160 P1-1). Rollback cascade pre-validate
    refuses STM_EBUSY when any newer snap of the target dataset has
    clones (closes R165 P2-1 forward-note). `stm_fs_promote_clone`
    stub returns STM_ENOTSUPPORTED at v1.0; v1.x lifts. Discovery
    mid-impl: `clone_check_cb` wiring was already done by
    `sync.c::stm_sync_open` + `stm_sync_create` with correct
    fail-CLOSED semantics; the design's "fs.c installs at mount"
    note was historical drift, retired.
  - **9.7-impl-6a..6d** (`07a34e3` → `8d6fe6c` → `700010b` → `532b3a5`):
    plumbing for the public surface. 6a refined the design (snap-
    routing gap + sub-chunking); 6b added three `_add_to_snap_*_dead_list`
    APIs; 6c added `origin_snap_id` to `engine_store_ctx` + dispatch
    in `engine_store_free` (boot tier); 6d added the same dispatch in
    `sync_drop_paddr_locked` (data tier) + cold bookends in
    `stm_sync_write_extent` / `stm_sync_truncate` (cold tier). Together
    these route post-clone-write COW drops to the origin snap's
    per-tier dead-list (preserves AEAD `(paddr, write_gen)` uniqueness
    across a future origin read of the still-shared extent).
  - **9.7-impl-5b** (`a4716a4` + R167 close): snap-view EXTENT-mode
    file content reads — closes the impl-5 forward-note. Three new
    APIs: `stm_extent_index_lookup_at_root` (throwaway-engine single-
    key EXTENT lookup), `sync_decrypt_extent_record_locked` (factored
    AEAD-decrypt body shared with the live read path),
    `stm_sync_read_extent_at_snap` (public — lookup + decrypt against
    a frozen triple). fs.c wires the synth-ino EXTENT branch in
    `stm_fs_read`. R167 P1-1 close: `stm_sync_keyschema_sweep` walks
    snap-captured extent refs via the new
    `stm_extent_index_count_key_id_refs_at` API (was newly-reachable
    soundness gap on rotate→snap→overwrite→sweep→snap-view-read).
    P2-1 + P3-3 close: NULL root_csum refused with STM_EINVAL at
    entry of every throwaway-engine API. No STM_UB_VERSION bump.
  - **9.7-impl-5** — readable `.snaps/<name>/` mount surface.
    Synthetic `.snaps` dir at every dataset's root inode;
  direct-name lookup-reachable, INVISIBLE in dataset-root readdir at
  v1.0 (matches ZFS `.zfs/snapshot/`). Encoding: bit 63 = synth tag;
  bits 62..32 = snap_id; bits 31..0 = frozen_ino. Reads route through
  throwaway-engine primitives against the snapshot's captured
  `(tree_root_paddr, root_gen, root_csum)` triple — three new APIs:
  `stm_dataset_index_lookup_engine_at` (generic single-key lookup),
  `stm_inode_lookup_at_root`, `stm_dirent_lookup_at_root` /
  `_readdir_at_root`. Every write op refuses STM_EROFS via a
  synth-ino gate at the public entry (write / truncate / chmod /
  chown / utimens / setxattr / removexattr / add_seals / create_file /
  mkdir / unlink / rmdir / symlink / linkat_anon / unlink_anon / link /
  link_by_ino / rename / reflink / copy_file_range / migrate_to_cold /
  promote_to_hot / fallocate). Read scope: lookup / stat / readdir /
  readlink / INLINE-file read all work; EXTENT-mode regular-file read
  returns STM_ENOTSUPPORTED (forward-noted to **9.7-impl-5b** — adds
  throwaway-engine extent lookup + AEAD decrypt against the frozen
  extent record). Cross-dataset defense-in-depth: SNAP_VIEW ino
  encodes snap_id but NOT dataset_id; `fs_synth_snap_lookup` verifies
  `snap.dataset_id == api_dataset_id` and returns STM_ENOENT on
  mismatch. No STM_UB_VERSION bump (no on-disk format change).
  - **9.7-impl-4d** (`6b282f6` + R165 close `0a5f048`, verdict 0 P0 /
  0 P1 / 1 P2 + 4 P3 — all fixed inline: P2-1 cascade-failure
  forward-compat docstring, P3-1 counted-subtraction proof refined to
  case-(1)/(2)/(b) partition, P3-2 cross-snap dedup test, P3-3
  overflow-guard reorder, P3-4 dirty-buffer pin-down). Lifts the
  impl-4 `STM_ENOTSUPPORTED` refusal that fired when newer snapshots
  of the dataset existed; the cascade destroys them (ZFS rollback
  semantics) and reclaims `newer_dead \ s_view` — the third `to_free`
  term of `dead_list.tla::Rollback`. With 4d the rollback realises
  the spec's `to_free` in full: `(live ∖ s_view) ∪ (snap_dead[s] ∖
  s_view) ∪ (newer_dead ∖ s_view)`. New API `stm_snapshot_collect_newer(idx,
  ds_id, target_sid, **out_ids, *out_count)` enumerates ascending
  PRESENT snap_ids strictly greater than the target. New helper
  `fs_rollback_reclaim_newer_snap_cascade` (fs.c): walks s.view's
  bootstrap-paddr / data-paddr / cold-record sets + OLD-live's cold
  records ONCE; computes snap_unique (same algorithm as 4c-iii);
  per newer snap calls `stm_snapshot_delete` → filters boot/data
  buffers vs s.view via set-difference + aggregates cold hashes;
  post-loop counted subtraction `agg_cold(H) − snap_unique(H)`
  clamped at 0. R160 P1-1 PRE-DRAIN refusal: every newer snap is
  `stm_snapshot_lookup`'d BEFORE the destructive drain — if any
  `hold_count > 0`, refuse `STM_EBUSY` as a true no-op.
  LOAD-BEARING — counted subtraction safety: every `snap_unique`
  record's drop fired the snap-aware deref routing while SOME newer
  snap was most-recent at COW time, so at least one matching entry
  lives in the union of newer snaps' cold dead-lists → `snap_unique(H)
  ≤ agg_cold(H)` per hash always; clamp is defense-in-depth.
  DISJOINT-SET property: `(OLD-live ∖ s.view) ∩
  (newer_snap.dead_list) = ∅` (a paddr in OLD-live is still-allocated-
  not-yet-dropped, so cannot appear in any newer snap's dead-list) —
  the 4b/4c live-divergence reclaims and the 4d boot/data cascade
  reclaims operate on DISJOINT paddr sets, no double-free risk.
  Best-effort per snap: a failure on one newer snap leaves the others
  reclaimed; rollback itself still succeeds. No STM_UB_VERSION bump.
  - **9.7-impl-4c-iii** (`55b3b16` + R164 close `2562529`, verdict
    0 P0/P1/P2/P3 — GREEN, no inline fixes needed):
    `fs_rollback_reclaim_cleared_dead_list_garbage` reads S's three
    dead-lists via three new non-destructive getters
    (`stm_snapshot_{dead_list, bootstrap_dead_list, cold_dead_list}_get`)
    and reclaims `snap_dead[s] \ s_view` — the case-(b) intermediate-
    COW garbage that impl-2's snap-aware COW free dumped onto S's
    dead-list under "most-recent snap" but which S's tree never
    references. Boot + data: set-difference on paddrs vs s.view's
    frozen-tree walks. Cold: per-key structural merge of OLD vs SNAP
    cold records to count `snap_unique[hash]`, then per-hash
    `deref_count = dead_S(H) − snap_unique(H)` clamped at 0 (counted
    subtraction safe HERE — every snap_unique record has a matching
    dead-list entry from its post-snap drop event, unlike 4c-ii's
    live-divergence case). Flow REORDERS: `clear_dead_lists` moves
    from pre-reclaim to post-reclaim (4b/4c/4c-ii are pure readers of
    `sidx`, observation-preserving). With this tier the rollback
    realises `to_free` minus the `newer_dead \ s_view` term. No
    STM_UB_VERSION bump.
  - **9.7-impl-4c-ii** (`db5e8f5` + R163 close `d34a791`): `stm_fs_rollback_snapshot`
    now also reclaims
    the post-snapshot COLD-extent divergence — the CAS-tier sibling of
    impl-4b's metadata-node + impl-4c's data-extent reclaims. With it
    the rollback reclaims the WHOLE live-divergence term of
    `dead_list.tla::Rollback`. After the swap + dead-list clear + the
    impl-4b/4c reclaims, `fs_rollback_reclaim_diverged_cold` walks the
    EXTENT keyspace of the pre-rollback live tree AND the snapshot tree
    (`stm_extent_index_collect_engine_cold_records_at` — one new API,
    the COLD-tier sibling of `collect_engine_data_paddrs_at`; it emits
    one `stm_extent_cold_ref {ino, off, content_hash, gen, link_gen}`
    per COLD record), merges the two record sets by `(ino, off)`, and
    `stm_cas_deref`s each old-tree COLD record that is NOT the same
    logical record as a snapshot-tree record at the same key. **A
    per-key structural merge, NOT a per-hash count subtraction**:
    content-defined dedup lets distinct cold records share a hash, so
    subtracting per-hash occurrence counts would cancel a diverged
    record against an unrelated snapshot record and leak the refcount.
    `link_gen` (the gen at which a record entered the live extent
    index) is the load-bearing record-identity discriminator —
    snapshot creation forces a commit, so a snapshot's records all
    carry `link_gen ≤` the snapshot gen while a post-snapshot diverged
    record carries a strictly higher one; the reclaim therefore NEVER
    over-derefs (which would prematurely CAS-GC live cold storage). The
    derefs feed the rollback commit's CAS auto-GC sweep. Same
    best-effort + walk-must-complete posture as impl-4b/4c. **No
    STM_UB_VERSION bump.** Forward-noted: 9.7-impl-4c-iii (the cleared
    dead-list garbage), 9.7-impl-4d (lift the newer-snapshot refusal).
  - **9.7-impl-4c** (`39d71e8` + R162 close `ce83681`, verdict 0 P0 /
    0 P1 / 0 P2 / 3 P3): `stm_fs_rollback_snapshot` reclaims the
    post-snapshot DATA-extent divergence (the `stm_alloc`-class
    HOT-extent replica blocks) — the data-tier sibling of impl-4b's
    metadata-node reclaim. `fs_rollback_reclaim_diverged_extents` walks
    the EXTENT keyspace of both trees
    (`stm_extent_index_collect_engine_data_paddrs_at` →
    `stm_dataset_index_scan_engine_range_at` →
    `stm_btree_engine_scan_range` — two new APIs; `scan_engine_range_at`
    is the third throwaway-engine wrapper), set-differences the two
    data-paddr sets, and `stm_alloc_free`s `old \ snap`. A
    reflink-shared paddr the snapshot tree references lands in
    `snap_set` and is excluded; sorting `old_set` dedups a paddr two
    reflink-siblings of the OLD tree share. Same best-effort +
    walk-must-complete + `free_gen`-before-commit posture as impl-4b.
    **No STM_UB_VERSION bump.**
  - **9.7-impl-4b** (`ac83d4f` + R161 close): `stm_fs_rollback_snapshot`
    now reclaims the post-snapshot metadata-node divergence instead of
    leaking it. After the swap + dead-list clear,
    `fs_rollback_reclaim_diverged_nodes` walks the pre-rollback live
    tree AND the snapshot tree (`stm_dataset_index_collect_engine_paddrs_at`
    → `stm_btree_engine_walk_paddrs` — two new APIs; a node + spill-block
    paddr enumerator descending under the same Merkle/AEAD gate as
    `stm_btree_engine_verify`), set-differences the two paddr sets, and
    `stm_bootstrap_free`s `old \ snap` (the boot-tier projection of
    `dead_list.tla::Rollback`'s live-divergence term). The COW-shared
    nodes (`old ∩ snap`, which ARE the snapshot's tree post-swap) are
    never freed; either walk failing ⇒ nothing freed (best-effort — an
    unreclaimed block leaks, a space cost, never a corruption). **No
    STM_UB_VERSION bump.** Forward-noted: 9.7-impl-4c (data-extent +
    cold-extent tiers + the cleared dead-list garbage), 9.7-impl-4d
    (lift the newer-snapshot refusal). R161 traced both catastrophic
    claims — never-free-a-shared-node + AEAD-nonce uniqueness —
    exhaustively; both hold.
  - **9.7-impl-4** (`585b5ee` + R160 close): `stm_fs_rollback_snapshot`
    filled in (the TLY-A5 `STM_ENOTSUPPORTED` stub is retired).
    Mechanism is **validate-then-swap**: refuse if a newer snapshot
    exists (v1.0 limitation) → **validate** the snapshot's captured
    `(di_tree_root, di_root_gen, di_root_csum)` triple via
    `stm_dataset_index_verify_engine_at` (a throwaway engine opened at
    the triple + `stm_btree_engine_verify`; bad triple ⇒ STM_ECORRUPT,
    fs not wedged — a true no-op) → drain dirty buffers → swap the
    dataset entry's triple to the snapshot's via
    `stm_dataset_index_set_engine_root` → `stm_snapshot_clear_dead_
    lists` on the target → `stm_sync_commit` (R154 Q2 wedge on
    failure). The commit's gen advance is the AEAD-nonce bump; v2's
    rollback does NOT roll back the allocator, so there is no allocator
    swap to "bump before" (the v1 R9-1 doctrine is subsumed). Three new
    APIs: `stm_dataset_index_set_engine_root` (force a slot triple),
    `stm_dataset_index_verify_engine_at` (throwaway-engine triple
    verify), `stm_snapshot_clear_dead_lists` (empty a snapshot's 3
    dead-lists in place). **Block reclamation of the post-snapshot
    divergence is forward-noted to 9.7-impl-4b** — diverged engine
    nodes + data extents LEAK (stay allocated, untracked; a space cost,
    never a corruption — a leaked block is never reissued so the AEAD
    nonce stays unique). impl-4b also lifts the newer-snapshot refusal.
    **No STM_UB_VERSION bump** — no on-disk format change.
  - **R160 P1-1**: the verify originally ran AFTER the destructive
    dirty-buffer drain — a verify-fail then silently lost the caller's
    un-committed writes while reporting a "clean no-op". Fixed by
    `stm_dataset_index_verify_engine_at` + reordering validation BEFORE
    the drain. **R160 P2-1**: `clear_dead_lists` docstring corrected
    re the cold (CAS-refcount) tier. **R160 P2-2**: 2 e2e tests added
    (`fs_rollback_reverts_dirent_and_inode`,
    `fs_rollback_then_delete_snapshot_no_live_block_freed`). P3s: dead
    branch acknowledged; `dataset_triple_is_empty` helper extracted;
    `stm_btree_engine_verify` docstring tightened. Two stub-pinned
    TLY-A5 `test_ctl` tests updated to the real success behavior.
  - **9.7-impl-3** (`7e67ded` + `2604ede`, R159): `stm_snapshot_
    entry` gained `root_gen` + `root_csum[32]`; `stm_fs_create_
    snapshot` captures the dataset's real committed triple (the
    `tree_root_paddr=0` stub is gone). **STM_UB_VERSION 31→32**.
    Faithful-transport posture: the snapshot stores the triple
    OPAQUELY; validation deferred to `stm_btree_engine_open` — first
    realised by impl-4's rollback verify.
  - **9.7-impl-2** (`4b73f23` + `2176db0`, R158): snapshot-aware COW
    free — superseded engine NODE paddrs route into a per-snap
    bootstrap-tier dead-list. STM_UB_VERSION 30→31.
  - **ctest 63/64 standalone** at the impl-4c-iii tip — the lone
    failure is the documented `test_compound_ops_concurrent`
    rename/cfr/reflink/write-truncate flake
    ([[flake-per-inode-cfr-concurrent]]), confirmed pre-existing by
    R163's stash-retest at `17e0a41` (`d34a791`'s parent). impl-4c-iii
    adds only a new static function
    (`fs_rollback_reclaim_cleared_dead_list_garbage`), three
    non-destructive snapshot-dead-list getters, plus a reorder of
    `clear_dead_lists` past the reclaim block — all reachable ONLY
    from the rollback path, which the flaky test never exercises.
    `test_btree_engine` 47, `test_snapshot` 58, `test_dataset` 77,
    `test_extent_index` 59, `test_fs` 184, `test_ctl` 149.
  - **What's next**: 9.7-impl-4d (lift the newer-snapshot refusal —
    `newer_dead \ s_view`, the third `to_free` term, realising
    `dead_list.tla::Rollback` in full) → 9.7-impl-5 (readable
    `.snaps/`) → 9.7-impl-6 (clones).

- **Pre-tip-0**: Phase 9.7-impl-1c-vi (`3afa915`) — the pool-global-engine
  retirement closes. The four `stm_sync` mirror fields
  (`extent_root_paddr/gen/csum`, `inode_root_*`, `dirent_root_*`,
  `xattr_root_*`) are deleted; `build_uberblock` dropped its 12
  corresponding parameters + the 4 conditional `if (X_paddr != 0)`
  UB-field write blocks + the 4 `out->ub_*_root_gen = stm_store_le64(...)`
  stamps. The UB fields `ub_extent_root` / `ub_inode_root` /
  `ub_dirent_root` / `ub_xattr_root` (plus their `_gen` / `_csum`
  siblings) are now reserved-zero on every v30 write — the bytes are
  zero via `build_uberblock`'s initial `memset(out, 0, sizeof *out)`,
  uniform for every write. Mount paths ignore the four UB fields
  entirely; on-disk values from pre-1c-vi v30 writes (where the bytes
  were conditionally zero too) are read but not consulted.
  STM_UB_VERSION stays at 30. `compute_merkle_root` signature
  unchanged — four legacy csum slots fed from a shared `zero_csum`
  local. Q2 wedge preserved; ctest 64/64 GREEN standalone.

- **Pre-tip-1**: Phase 9.7-impl-1c-v — fourth module cutover (extent).
  Extent module routes through per-dataset `btree_engine`s via
  attached `stm_dataset_index` + `stm_metakey_compose` keys. 17-byte
  key shape `STM_METAKEY_KIND_EXTENT || le64 ino || le64 file_offset`;
  108-byte value layout (P7-CAS-11 / v21) UNCHANGED. Persistence APIs
  retired; new `stm_extent_index_attach_dataset_index` +
  `stm_extent_index_mount_validate` (cross-pool sweep raising
  current_txg + validating overlap + cohabit invariants). The
  M-engine cascade now carries inode + dirent + xattr + extent
  records. Cross-pool walk discipline: `ex_global_walk_locked` is the
  chokepoint — phase 1 collects PRESENT ids via `stm_dataset_iter`;
  phase 2 resolves + scans each engine over the EXTENT subspace.
  EDEADLK trap documented: callers MUST NOT call
  `stm_dataset_index_get_engine` from inside `stm_dataset_iter`'s
  callback.

- **Pre-tip-2**: Phase 9.7-impl-1c-iv — third module cutover lands.
  The xattr module now routes through per-dataset `btree_engine`s
  via an attached `stm_dataset_index *`. 17-byte metakey key
  (`STM_METAKEY_KIND_XATTR || le64 ino || le64 hash_probe`),
  `stm_xattr_index_attach_dataset_index` replaces the retired
  persistence API. M-engine cascade extends to cover xattr records;
  `xattr_csum` zeroed in `compute_merkle_root`; UB xattr fields
  stamped zero.

- **Pre-tip-3**: Phase 9.7-impl-1c-iii — second module cutover
  (dirent). Same shape as 1c-iv above but applied to the dirent
  index: 17-byte metakey key
  (`STM_METAKEY_KIND_DIRENT || le64 dir_ino || le64 hash_probe`),
  `stm_dirent_index_attach_dataset_index` replaces the retired
  persistence API. The M-engine cascade (already installed at
  1c-ii) extends to cover dirent records — the dirent
  flush/finalize/abort calls in `stm_sync_commit` retired.
  `dirent_csum` zeroed in `compute_merkle_root`; UB dirent fields
  stamped zero.

- **Pre-tip-4**: Phase 9.7-impl-1c-ii — first module cutover
  (inode). Same shape applied to the inode index: 9-byte metakey
  key (`stm_metakey_compose(STM_METAKEY_KIND_INODE, &ino_le, 8)`),
  `stm_inode_index_attach_dataset_index` replaces the retired
  persistence API, M-engine cascade introduced at this commit.
  `inode_csum` zeroed in `compute_merkle_root`; UB inode fields
  stamped zero.

- **Pre-tip-5**: Phase 9.7-impl-1b — `stm_dataset_entry` gains the
  3-field triple (`di_tree_root` + `di_root_gen` +
  `di_root_csum[32]`); DS_VAL_FIXED grows 80 → 128 bytes;
  STM_UB_VERSION bumped 29 → 30. The triple is the durable identity
  of each dataset's per-dataset `btree_engine` (consumed by 1c at
  this commit). Three `*_ub_version_is_v29` tests renamed `_is_v30`.
  Encoder/decoder extended; persistence roundtrip verified.

- **Pre-tip-6**: Phase 9.7-impl-1a -- `src/metakey/` lib lands.
  Small chokepoint for the 1-byte type-tag prefix that
  discriminates per-record-kind subspaces inside a single
  per-dataset `btree_engine`. No callers yet (1c-ii..1c-v wire
  them in). 16 new test cases + reference doc.

- **Pre-tip-5**: Phase 9.6-impl-4d — the final cutover that lands
  the Metadata Tree Engine (`btree_engine`) as the persistence
  substrate for every load-bearing metadata index. The extent index
  ([14-extent.md](reference/14-extent.md)) is now `btree_engine`-
  backed, the same shape the inode / dirent / xattr indices use as of
  9.6-impl-4b/c.
  - **STM_UB_VERSION 28 → 29** (`include/stratum/super.h`) — the on-
    disk format settles at v29. A v28 binary would mis-read a v29
    extent tree (and vice-versa) because the root envelope differs;
    the exact-match SB version check makes the cross-version mismatch
    refuse-loud. Individual extent records' key + value bytes are
    UNCHANGED (24-byte key, 108-byte v21 value).
  - **Three-phase sync wiring extends from three engines to four**:
    `stm_sync_commit` now drives `_commit_flush` / `_commit_finalize` /
    `_commit_abort` for extent in addition to inode / dirent / xattr.
    The abort cascade extends in lockstep (extent flushes first; the
    cascade matrix is in [07-sb-sync.md](reference/07-sb-sync.md)).
    The explicit `stm_bootstrap_commit` barrier at sync.c is now the
    SOLE durable-bitmap barrier for the four engine-backed indices
    (extent's monolithic `_commit` retains its internal call for test
    isolation; the sync path uses the trio).
  - **Cross-pool paddr-uniqueness + cohabit checks** stay GLOBAL —
    `any_paddr_in_use_global_locked` and `cohabit_check_global_locked`
    engine-scan the entire tree at every write/reflink. The pre-4d
    in-RAM linear scan becomes an engine-scan; a known perf
    degradation for high-frequency writes on large pools, addressed
    later by a paddr→extent in-RAM index (forward-noted in
    `extent_index.c`).
  - **Phase 9.6 COMPLETE** — impl-1a / 1b / 2 / 3 / 4a / 4b / 4c / 4d
    all shipped. The four engine-backed indices (extent + inode +
    dirent + xattr) all flow through `btree_engine`'s incremental-COW
    + deferred-free + three-phase commit. R149–R155 closed; R156
    pending on the 4d close commit.
  - **ctest 63/63 GREEN** at the 4d tip.
  - **What's next**: Phase 9.7 (snapshots, **D1**) → 9.8 (Bε + Bw).

- **Pre-tip-6**: 9.6-impl-4c — cut dirent + xattr to `btree_engine`
  + three-phase sync wiring for three engines (`0def2a0`) + R155
  close (`3233611`; 4 missing xattr persistence tests added).
  Verdict: 0 P0/P1/P2 + 4 P3 (only P3-1 actionable).

- **Pre-tip-7**: 9.6-impl-4b — production vtable + sync wiring +
  inode cutover. Chain: design (`24475bd`), 4b-i engine store vtable
  TU (`6f45271`), 4b-ii inode cutover (`051b76c`), 4b-iii three-phase
  sync wiring + bootstrap_commit relocation (`9cf0c75`), R154 close
  (`0165f4c`; Q2 wedge-on-failed-sync at fs.c).

- **Pre-tip-8**: 9.6-impl-4a — engine completion (delete +
  scan_range) (`18946c5`) + R153 close (`fd3f188`). The cutover
  required two engine APIs the impl-1..3 chain hadn't shipped:
  `stm_btree_engine_delete` (extent's truncate/punch/migrate uses
  structural removal, not tombstones) and `stm_btree_engine_scan_range`
  (the (ds, ino) / (dir_ino) / (ino) prefix iterations). Design
  rationale in `phase-9.6-impl-4-cutover-design.md` §3.

- **Pre-tip-7**: Phase 9.6-impl-3 — large-value spill for the Metadata
  Tree Engine (`btree_engine`). Stores a value too large to sit inline
  in a 16-KiB node out-of-line, in a forward-linked chain of AEAD-
  encrypted + Merkle-csummed spill blocks; the leaf entry holds a
  small indirection record. **Per-value COW** — an unchanged spilled
  value's chain is *shared*, not rewritten, when a sibling entry
  changes. The spill discriminator is a 1-byte tag inside the engine's
  opaque value bytes, so the shared `btnode` codec is untouched.
  R152 closed (`0b3ebd1`; 3 P3 fixes).

- **Pre-tip-8**: Phase 9.6-impl-2 — incremental commit (the
  `commit_flush` / `commit_finalize` / `commit_abort` three-phase
  split, deferred-free of superseded paddrs, crash-revert); composes
  against `btree.tla`. R151 closed.

- **Pre-tip-9**: Phase 9.6-impl-1a / 1b — the bootstrap allocator
  16-KiB node granularity, then the structural engine + the node-
  size-parameterized `btnode` codec. R149 + R150 closed.

- **History gap**: PARALLEL-3 impl-5 / impl-6 + R134–R136, the
  Thylacine A1–A5 series + R137–R148 are recorded in the per-section
  reference docs, `git log`, and the memory index rather than
  expanded in this Snapshot list.

- **Pre-tip-10**: R134 audit close (`2a117e9`). 0 P0, 0 P1, 3 P2 — all
  test/doc-drift; no impl correctness issue. Closed by adding
  shared-parents rename test (provokes NoCircularWait deadlock if
  pin_many's sort is removed; verified by neutering the sort and
  observing the test hang past the 30s deadline) + 6 pin_many unit
  tests + accurate CLAUDE.md / REFERENCE.md framing on the disjoint
  test's actual coverage.

- **Pre-tip-11**: P9.5-PARALLEL-3 impl-3 (`7970bcf`). Ports `stm_fs_rename`
  to `fs->global` SH + per-inode pin on up to 4 inodes (src_parent +
  dst_parent + src_ino + [dst_ino if overwrite/EXCHANGE]) via a new
  `stm_inode_pin_many` helper. This is the first commit where
  `compound_ops_per_inode.tla::NoCircularWait` becomes load-bearing
  — under 4 inodes, opposite-direction renames (A→B vs B→A) without
  ascending lock-order would form a 4-cycle deadlock; pin_many's
  internal sort prevents it.
  - **`stm_inode_pin_many`** (NEW, generalises pin_two): caller
    supplies a `(dataset_id, ino)` array of length ≤ 16; helper sorts
    internally, refuses duplicates, pins in ascending order, maps
    handles back to caller slot order. Same lock-cycle-impossible
    guarantee as pin_two scaled to arbitrary N.
  - **`stm_fs_rename` ported**: SH lock + retry-restart loop with
    TOCTOU re-verify on BOTH src and dst dirents (generalises the
    impl-2 DELETE-shape single-dirent re-verify pattern). Re-checks
    src + dst inos AND parent dir kinds under pin; mismatch ⇒ unpin
    all + retry (FS_UNLINK_MAX_ATTEMPTS bound). Covers all five
    rename branches: regular without overwrite, regular with
    overwrite (4-inode cascade-free), NOREPLACE refusal, EXCHANGE
    (4-inode atomic dirent_swap_two), WHITEOUT.
  - **R128/R130 invariants preserved** verbatim on the overwrite
    branch: `fs_pre_inode_free_cleanup_locked` runs under dst_ino's
    pin (acquired via pin_many); post-reclaim double-commit gated on
    `dst_cleanup_did_truncate` per R130 perf.
  - **R133 P1-2 wedge-defer preserved**: rollback paths capture
    `should_wedge` and fire `stm_fs_mark_wedged` AFTER unlock — the
    "NEVER call mark_wedged from inside held rwlock" doctrine
    extends to the SH-held case (recursive rdlock waiting on a queued
    wrlock would self-deadlock).
  - **Regression tests** (R134 P2-1 close — two complementary cases):
    (a) `per_inode_rename_overwrite_cross_parent_disjoint` — two
    writers using DISJOINT parent pairs (pa1/pb1 vs pa2/pb2) exercise
    the 4-inode pin code path + R128/R130 wiring + TOCTOU re-verify
    on both dirents. (b) `per_inode_rename_shared_parents_opposite_direction`
    — both writers share the same parent pair (pa, pb) but rename in
    OPPOSITE directions (A: pa→pb; B: pb→pa). Each thread's caller-
    slot pin order is reversed; without pin_many's ascending-order
    sort, this provokes deterministic AB-BA deadlock at the
    2-shared-parent level. R134 verified by temporarily neutering the
    sort: shared-parents test hung past the harness's 30 s
    DEADLINE_SECONDS (1 iteration completed by each thread before
    cycle locked up); restoring the sort returns to clean ~140 ms
    wall-time. Together the two tests cover both the 4-inode pin path
    AND the NoCircularWait property for shared subsets.
  - **`stm_inode_pin_many` unit tests** (R134 P2-2 close — 6 cases in
    `test_inode.c`): arg validation (NULL idx/requests/out_handles,
    n=0, n=17, zero ds/ino across slot positions), duplicate refusal
    (adjacent + non-adjacent post-sort), roundtrip N=1, N=4 with
    REVERSE caller order, N=16 with zigzag caller order, rollback-on-
    missing (middle-of-list ENOENT releases pre-acquired pins),
    cross-dataset sort key ((ds, ino) lex).
  - **ctest 54/54 GREEN** (test_compound_ops_concurrent now 6 cases;
    test_inode now 64 cases). Rust unit 97/97. e2e_crud 33/33.
    concurrent_ctl 2/2.
  - **R134 audit close**: 0 P0, 0 P1, 3 P2 (all test/doc-drift; no
    impl correctness issue). P2-1 closed by adding the shared-parents
    rename test that actually exercises NoCircularWait. P2-2 closed
    by 6 new pin_many unit tests in test_inode.c. P2-3 closed by
    updated CLAUDE.md + REFERENCE.md (this section + accurate
    test-claim framing on the disjoint test).
  - **Next**: impl-4 (cross-dataset ops — copy_file_range, reflink).
    impl-5 drops residual EX takes. impl-6 perf regression test.

- **Pre-tip-12**: R133 audit close (`fdbfff3`). Three findings from the
  R133 prosecutor (scoping impl-1 + impl-2) addressed:
  - **P1-1 — rwlock writer-preference attr**: `fs->global` now
    initialized with `PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP`
    on glibc. Without this, the default reader-preference admits
    new SH-takers ahead of a queued EX-taker indefinitely; under
    sustained ported-op traffic (chmod / unlink / create), an
    `stm_fs_unmount` or `stm_fs_commit` could starve forever.
    Mirrors `pool.c:274`'s pre-existing pattern; macOS / non-glibc
    falls back to default (writer-preference is the macOS default).
  - **P1-2 — `stm_fs_rename` self-deadlock**: five
    `stm_fs_mark_wedged(fs)` calls inside the rollback paths
    re-acquired `fs->global` wrlock while the caller already
    held it. POSIX-undefined; glibc deadlocks. Pre-PARALLEL-3
    the same bug existed on the mutex (recursive-NORMAL lock UB);
    impl-1's rwlock promotion preserved the shape. Fixed via
    captured-intent pattern: `bool should_wedge` set during
    rollback, fired AFTER `pthread_rwlock_unlock`.
  - **P2-1 — `stm_fs_create_anon` defense-in-depth pin**: aligned
    with design doc §3.4 CREATE-shape posture by pinning the
    fresh new_ino across the stamp+set sequence. Uncontended by
    construction (no dirent points to it yet); the pin closes the
    doc-impl drift and forecloses a future race if anything ever
    exposes new_ino mid-create (e.g., a janus/9p fid-bind hook).
  - **Audit conclusion**: 0 P0, 0 other P0/P1, 2 deferred P2s
    (read-only ops still on transitional EX; cumulative double-
    commit under concurrent reclaim) — both forward-noted to
    impl-3..5 / perf follow-up; neither blocks impl-3.
  - **ctest 54/54 GREEN**. Rust unit 97/97. e2e_crud 33/33.
    concurrent_ctl 2/2.

- **Pre-tip-13**: P9.5-PARALLEL-3 impl-2 (`499a988`). Ports the
  2-inode surface to `fs->global` SH + per-inode pin: unlink /
  rmdir / create_file / mkdir / symlink / linkat_anon /
  unlink_anon / create_anon / link / link_by_ino. Adds
  `stm_inode_pin_two` helper that sorts the pair internally and
  pins in canonical ascending `(dataset_id, ino)` order — the
  canonical Linux vnode discipline for cycle-free two-inode
  locking.
  - Two distinct port patterns from design doc §3.3–3.4:
    - **CREATE-shape** (parent + fresh child): pin parent first,
      allocate new_ino under iidx, pin new_ino (uncontended by
      construction — no other writer can resolve to it yet),
      stamp + dirent install. Used by create_file/mkdir/symlink/
      create_anon. The fresh-ino pin can be "out of order" vs
      parent_ino safely because no cycle is reachable.
    - **DELETE-shape** (parent + lookup-discovered child):
      lookup-pin-reverify loop. Dirent lookup gives a candidate
      child_ino; pin (parent, child) in sorted order; re-verify
      the dirent still points to the same child under pin; retry
      on mismatch (FS_UNLINK_MAX_ATTEMPTS = 16 bound). Used by
      unlink/rmdir + link (which is structurally similar — pins
      src_ino+dst_parent, re-verifies the src_parent dirent).
  - Same-(ds, ino) pin_two call refused with STM_EINVAL (would
    deadlock on the ERRORCHECK mutex's double-lock check otherwise).
  - All R128/R130 invariants preserved: pre-cleanup + post-reclaim
    double-commit wired through unchanged; per-inode lock just
    replaces the fs->lock that previously bracketed them.
  - Test fixture fix: impl-1's test_compound_ops_concurrent tests
    were missing `stm_fs_init_dataset_root` after `stm_fs_create_
    dataset` (child datasets don't auto-init their root inode).
    Both impl-1 tests + new impl-2 test (per_inode_create_unlink_
    same_parent_disjoint_names) call it explicitly.
  - New regression test: `per_inode_create_unlink_same_parent_
    disjoint_names` — two writers churn create+unlink under the
    SAME parent dir but with DISJOINT name prefixes. Exercises
    parent-pin contention + child-pin disjoint + dirent_alloc /
    dirent_unlink interleaving + the TOCTOU re-verify loop +
    R128/R130 wiring under SH + pin.
  - **ctest 54/54 GREEN** (test_compound_ops_concurrent now 4 cases:
    original + 2 from impl-1 + 1 new). Rust unit 97/97. e2e_crud
    33/33. concurrent_ctl 2/2.
  - Next: impl-3 ports rename overwrite (4-inode atomicity). impl-4
    ports cross-dataset ops (copy_file_range, reflink). impl-5 drops
    the residual EX takes (every remaining unported `stm_fs_*` that
    still falls back to wrlock). impl-6 lands a perf regression test.

- **Pre-tip-14**: P9.5-PARALLEL-3 impl-1 foundation commit (`39071cf`).
  Converts `fs->lock` from `pthread_mutex_t` to `pthread_rwlock_t
  fs->global`, introduces the `stm_inode_pin/_unpin` per-inode mutex
  API (256-bucket refcounted hash-table of stable mutex slots), and
  ports the three single-inode setattr-shape ops (chmod / chown /
  utimens) onto the SH + per-inode-pin path. R133 audit pending.

- **Pre-tip-15**: P9.5-POLISH-1 xattr pair client primitives
  (`e208cb9`). `libstratum-9p` adds `stm_9p_xattrwalk` +
  `stm_9p_xattrcreate` — the LAST deferred surface from POLISH-1
  #927. Closes the entire v9fs-critical-path client API set. Linux
  v9fs mount can now drive getfattr / setfattr / SELinux labels /
  POSIX ACLs via these primitives.
  - `stm_9p_xattrwalk(c, fid, newfid, name, &size)` — server-side
    aux-fid materialization. `name == NULL` ⇒ LIST mode (NUL-
    separated names buffer; Linux listxattr shape). `name`
    non-empty ⇒ VALUE-read mode (named xattr's value). Caller
    drains via `stm_9p_read(newfid)` and clunks the aux fid.
  - `stm_9p_xattrcreate(c, fid, name, attr_size, flags)` — in-
    place fid repurpose into an AUX_XATTR_WRITE collector. Caller
    accumulates `attr_size` bytes via `stm_9p_write(fid)` (append-
    only at the current accumulated offset), then `stm_9p_clunk`
    atomically commits via `stm_fs_setxattr` IFF the size matches.
    Mismatched size discards the buffer (no commit). Commit
    failures surface via Tclunk's Rlerror.
  - Aux-fid lifecycle gotcha (documented in 23-9p_client.md):
    Txattrcreate repurposes the SAME fid slot (no newfid); callers
    that need to keep a NODE binding to the inode MUST Twalk-clone
    the navigation fid FIRST.
  - Trust posture (R111 doctrine carries): lib-boundary refusal of
    `newfid == fid` (mirrors server gate); name length validated
    against STM_9P_NAME_MAX (255); embedded-NUL refused on
    xattrcreate name; strict body-length equality on Rxattrwalk
    (8 bytes) and Rxattrcreate (0 bytes).
  - Tests: 4 new in `tests/test_9p_client.c` — xattrcreate +
    xattrwalk VALUE round-trip (asserts byte-for-byte equality);
    xattrwalk LIST mode after 2 xattrs (asserts NUL-separated
    name buffer is 14 bytes; tolerates either iteration order);
    xattrwalk on a non-existent xattr → STM_ENODATA; lib-boundary
    EINVAL coverage (newfid == fid, NULL out_size, oversize name,
    NULL/empty/oversize xattrcreate name).
  - **ctest 54/54 GREEN** (test_9p_client now runs 62 cases, up
    from 58). Rust suites unchanged.
  - **POLISH-1 #927 is now CLOSED** against the kernel-v9fs
    critical path: Tlock + Tgetlock + Tstatfs + Tsync + Treflink
    + Tfallocate + Tfadvise + Txattrwalk + Txattrcreate are LIVE.
    The remaining libstratum-9p deferred items (Tflush, async
    API, 9P2000 non-.L dialect) are NOT v9fs-mount-critical.

- **Pre-tip-16**: P9.5-POLISH-1 batch — Tstatfs + Stratum extensions
  client primitives (`e357a12`). Adds 4 kernel-v9fs-critical-path
  ops + Tsync (whole-pool barrier). `libstratum-9p` covers
  Tstatfs (df / vfs_statfs), Tsync (pool-wide commit without a fid),
  Treflink (FICLONE-shape), Tfallocate (Linux fallocate(2)), and
  Tfadvise (Linux posix_fadvise(2)). Server-side handlers all
  pre-existed (P9-9P-3); this commit lands the client glue.
  - `stm_9p_statfs(c, fid, out)` — 60-byte Rstatfs body; populates
    `stm_9p_statfs_out` (type, bsize, blocks/bfree/bavail, files/ffree,
    fsid, namelen). STM_9P_FS_MAGIC promoted from `server.c` to
    `<stratum/9p.h>` for cross-file consistency. Off-by-8 in server's
    `resp_cap` `need` check corrected (was `8u*5u`, should be
    `8u*6u`).
  - `stm_9p_sync(c)` — empty body in + empty body out.
  - `stm_9p_reflink(c, src_fid, dst_fid, out_qid)` — returns dst's
    post-reflink qid. Server v2.0 refuses INLINE src (size > 0
    + STM_DATA_KIND != EXTENT → STM_ENOTSUPPORTED) per the R84 P0-1
    /R84 P3-1 gate; caller must transition src to EXTENT mode first
    (write > STM_INODE_INLINE_MAX = 100 bytes).
  - `stm_9p_fallocate(c, fid, flags, off, len)` — flags match
    `<linux/falloc.h>` verbatim. A file whose bytes are in its inode
    takes every one; growing past the inode moves it to an extent.
  - `stm_9p_fadvise(c, fid, off, len, advice)` — advice matches
    `<linux/fadvise.h>` generic. v2.0 server treats as inode-
    granularity hint.
  - Trust posture (R111 doctrine carries): `op_entry_check` at
    entry; strict body-length equality on every Rxx (Rstatfs = 60,
    Rsync/Rfallocate/Rfadvise = 0, Rreflink = 13 = QID_SIZE);
    caller-cap-bound not applicable here (no server-supplied
    counts that bound caller buffers).
  - Tests: 8 new in `tests/test_9p_client.c` — statfs round-trip
    (asserts type==STM_9P_FS_MAGIC, bsize=4096, namelen=255, files>0);
    statfs NULL out → EINVAL; sync round-trip (idempotent); reflink
    round-trip (src forced to EXTENT via 256-byte write); fallocate
    KEEP_SIZE (size unchanged); fallocate grow (after 200-byte
    transition write); fadvise WILLNEED / SEQUENTIAL.
  - **ctest 54/54 GREEN** (test_9p_client now runs 58 cases, up
    from 51). Rust suites unchanged.

- **Pre-tip-17**: P9.5-POLISH-1 Tlock + Tgetlock client primitives
  (`d4e5d67`). `libstratum-9p` gained advisory byte-range locking.
  Composes against `locks.tla::AcquireLock`/`ReleaseLock`/`GetLock`
  through the server.
  - New: `stm_9p_lock(c, fid, args)` — SUCCESS ⇒ STM_OK; BLOCKED ⇒
    STM_EAGAIN (POSIX F_SETLK non-block semantics); ERROR/GRACE ⇒
    STM_EBACKEND. UNLCK type releases.
  - New: `stm_9p_getlock(c, fid, args, out)` — F_GETLK shape; sets
    `out->type = UNLCK` when the requested range would grant, else
    reports conflict type/range/proc_id.
  - Owner-id is derived server-side per-fid as
    `(lock_owner_base | fid)`; clients take separate-owner locks by
    Twalk-cloning the fid. Tclunk auto-releases every lock held by
    the clunked fid's owner_id (server-side
    `fid_release_locked` → `stm_fs_release_lock_owner`).
  - Trust posture (R111 doctrine carries): `op_entry_check` at
    entry; type-bitmap validation at lib boundary; strict body-len
    equality on Rlock (= 1 byte) AND on Rgetlock (23-byte fixed
    prefix + server-supplied cid_len); cid bytes consumed but
    discarded at v2.0 (server echoes the caller's input).
  - Tests: 8 new in `tests/test_9p_client.c` — round-trip,
    same-owner relock, two-owner conflict→EAGAIN, Tclunk
    auto-release, Tgetlock no-conflict/conflict, NULL+bogus args
    EINVAL, oversize client_id EINVAL.
  - **ctest 54/54 GREEN** (test_9p_client now runs 51 cases, up
    from 43). Rust suites unchanged.

- **Pre-tip-18**: R128 P3-1/P3-8 + R129 P3-3/P3-4 doc-drift forward-note
  closures (`4267b3d`). Comment-only: corrected
  `stm_dirty_buffer_destroy` stale auto-wedge claim, rewrote
  `stm_dirty_buffer_drain_ino` doc-comment to match pop-on-success
  behavior (the `d687666` hotfix), added
  install_production_cb cleanup-order comment + fs->pool/sync
  immutability comment.

- **Pre-tip-19**: R131 P3-4 + P3-5 saturation guards (`4cf257c`).
  `stm_ctl_conn_create` refuses with STM_EOVERFLOW when
  `worker_count == UINT32_MAX`; `/admin/clear-events` write refuses
  with STM_EOVERFLOW when `event_gen == UINT64_MAX`. R29 P3-1
  doctrine carry (refuse rather than wrap).

- **Pre-tip-20**: Reference-doc backfill — Phase 9 modules
  (`ad0d087`+`d317bfb`+`3065c21`; DOC-ONLY). Closes the second
  half of the Phase 9 deferment forward-noted in CLAUDE.md (R96
  P3-8): per-subsystem `reference/NN-*.md` catalog for the Phase
  9 9P-server + transport + /ctl/ + client modules. With this
  commit, the catalog is complete through index 23.
  - New: `docs/reference/20-9p.md` / `21-stratumd.md` /
    `22-ctl.md` / `23-9p_client.md`. Each follows the existing
    template: Purpose, Public API, Implementation, Spec
    cross-reference, SPEC-TO-CODE mapping, Tests, Status table.

- **Pre-tip-21**: Reference-doc backfill — Phase 8 modules (`cac568c`;
  DOC-ONLY). Per-subsystem `reference/NN-*.md` catalog for the
  Phase 8 POSIX-surface modules: `16-inode.md`
  (`inode.tla::TupleUniqueAllTime`), `17-dirent.md`
  (`dirent.tla::Reachable` + `NoColliderShadowing`; TOMBSTONE vs
  WHITEOUT), `18-xattr.md` (isomorphic to dirent write-side keyed
  on `ino`; R71 P1-1 + R77 P1-1 doctrine), `19-locks.md`
  (`locks.tla::NoConflictingLocks`). REFERENCE.md Contents index
  also gained the previously-missing `15-cas.md` row.

- **Pre-tip-22**: P9.5-PARALLEL-3 spec phase (`d57774c`) — per-inode
  `fs->lock` granularity refinement (SPEC ONLY, no impl yet). Lays
  down the formal model + design doc the multi-commit impl phase
  (future sessions) will reference.
  - `docs/p9.5-parallel-3-design.md` enumerates three-tier
    locking (fs->global SH/EX → per-dataset (future) → per-inode
    mutex), ascending `(dataset_id, ino)` lock acquisition order,
    classification of every public `stm_fs_*` mutating function
    into single/2/3/4-inode + dataset-wide buckets. PARALLEL-2's
    contract (per-sub linearizable + cross-sub eventually-
    consistent) is PRESERVED; what changes is
    `WriterCompoundOpAtomicVsWriter` (one big-fs-lock) refines to
    `WriterAtomicPerInode` (one writer per inode lock).
  - `specs/compound_ops_per_inode.tla` extends `compound_ops.tla`
    with `Inodes` constant + `inode_lock_holder` map + per-writer
    `op_targets`/`held` sets. 6 invariants: TypeOK,
    WriterAtomicPerInode, LockOrderPreserved, NoCircularWait,
    PerSubsystemLinearizable (inherited), NoNegativeCounters
    (inherited). 3 cfgs: main + out-of-order buggy + release-one-
    inode-mid buggy.
  - Outstanding: TLC verification (#973 tooling-gated); impl-1..6
    multi-commit deferred.

- **Pre-tip-23**: P9.5-PARALLEL-2 — compound-op race-class audit + formal
  spec + regression test. The chunk verifies and
  documents the contract that emerges under post-PARALLEL-1
  concurrent /ctl/: **per-subsystem linearizable + cross-subsystem
  eventually-consistent** reads.
  - `docs/p9.5-parallel-2-design.md` enumerates every compound
    op in `src/fs/fs.c` (~40 public APIs, audited via Explore
    agent). Headline finding: NO public stm_fs_* function releases
    fs->lock mid-body — every multi-subsystem sub-step runs under
    one continuous fs->lock hold. R128/R130 pre-flush wiring is in
    place for every extent-mutating compound op
    (`stm_fs_commit`, `stm_fs_unlink`/`stm_fs_rmdir`,
    `stm_fs_unlink_anon`, `stm_fs_truncate`, `stm_fs_rename`
    overwrite, `stm_fs_create_snapshot`, `stm_fs_copy_file_range`,
    `stm_fs_migrate_to_cold`, `stm_fs_promote_to_hot`).
  - `specs/compound_ops.tla` + 3 cfgs: main healthy +
    `compound_ops_writer_releases_lock_mid_buggy` (trips
    WriterCompoundOpAtomicVsWriter) +
    `compound_ops_negative_counter_buggy` (trips NoNegativeCounters).
    Models: one writer + N readers + per-subsystem counters +
    compound-op step sequences + reader observations with
    after_op shadows. 4 invariants:
    WriterCompoundOpAtomicVsWriter (big-fs-lock holds),
    PerSubsystemLinearizable (after_op monotonic per reader),
    NoNegativeCounters (compound-op step ordering preserves
    non-neg), MultiSubReadIsBracketed (the eventual-consistency
    contract in formal shape — the weakest possible).
  - `tests/test_compound_ops_concurrent.c` -- pthread harness
    exercising stm_fs_create_snapshot + stm_fs_delete_snapshot
    (writer) racing stm_fs_stats_get + stm_fs_dataset_count +
    stm_snapshot_iter (reader) for 200 iterations / thread. Asserts
    no deadlock (30 s deadline), no torn allocator balance
    (`data_total == allocated + free + pending` every reader
    iteration), no STM_ECORRUPT from reader.
  - CLAUDE.md /ctl/ row clause 14 added documenting the
    multi-subsystem read contract + the spec composition reference.
  - R132 audit close: see commit message; 0 P0/P1 expected (the
    R131 audit already verified the concurrent /ctl/ regime against
    fs.c locking discipline; PARALLEL-2 is the soundness-verification
    chunk that turns that audit into a written invariant for
    PARALLEL-3 to compose against).
  - 54/54 ctest GREEN (+1 new binary: test_compound_ops_concurrent,
    1 new test); 97/97 Rust unit + 33/33 e2e_crud + 2/2 concurrent_ctl.
  - Outstanding: TLC verification of compound_ops.tla (tooling-gated
    like #958; expected verdicts documented in each cfg header).

- **Pre-tip-24**: P9.5-PARALLEL-1 — stm_ctl_conn split + concurrent /ctl/
  accept + R131 audit close + #961 dedicated concurrent regression
  tests. `include/stratum/ctl.h` declares the new
  per-connection wrapper API (`stm_ctl_conn_create` / `_destroy` /
  `_caller_uid`); `src/ctl/synfs.c` splits `stm_ctl` into a
  shared core (immutable subsystem pointers + event_buf+event_gen
  under event_mu + worker-count refcount under worker_mu/worker_cv)
  and a per-connection `stm_ctl_conn` (immutable caller_uid +
  per-conn sessions[] under per-conn mu). Every vops_* now takes
  ctx as `stm_ctl_conn *`. `stm_ctl_destroy` blocks on worker_cv
  until every live conn has destroyed (LifecycleNoUAF from
  `specs/ctl_conn.tla`). stratumd's `serve_ctl_client` calls
  `stm_ctl_conn_create(ctl, peer_uid, peer_gid, &cn)` per accept,
  passes `cn` as vops ctx; `stm_stratumd_accept_ctl_loop` spawns
  a DETACHED pthread per accept (SWISS-4g pattern extended from
  FS to /ctl/). R113 P1-1 signal-mask discipline applies to BOTH
  worker types. The /admin/clear-events handler bumps a process-
  wide `event_gen` counter so concurrent /events readers across
  sibling conns observe a stale-snapshot EOF (no zero-padded
  frankenstein bytes); replaces the pre-P9.5 cross-conn
  sessions[] walk. Test gates: `tests/test_ctl_concurrent.c` (5
  in-process tests for caller isolation + per-conn fid namespace
  + cross-conn event_gen invalidation + 4-way no-collision +
  create-input validation), `tests/test_ctl_conn_lifecycle.c` (6
  tests — destroy-blocks-on-cv + many short conns + NULL safety
  + caller_uid accessor), `tools/stratum/tests/concurrent_ctl.rs`
  e2e (2 tests for two-client + three-client wall-time bounds).
  SWISS-8k disconnect-between-ticks workaround retired in
  `tools/stratum/src/{volmap,snapgraph}.rs` -- TUI pollers
  hold long-lived /ctl/ connections again. R131 audit found 0
  P0/P1; 3 P2 doc-drift items closed inline (ctl.h Concurrency
  docstring rewritten to describe stm_ctl_conn split,
  stm_ctl_set_caller docstring updated to describe actual STM_OK
  test-stash behavior, synfs.c lock-order doctrine extended with
  the `cn->mu → event_mu` nesting on /events snapshot-capture
  paths). 53/53 ctest GREEN (+2 new binaries: test_ctl_concurrent
  + test_ctl_conn_lifecycle, 11 new tests total); 97/97 Rust
  unit + 33/33 e2e_crud + 2/2 concurrent_ctl. CLAUDE.md /ctl/
  row + stratumd row updated. Outstanding sub-task: #958 (TLC
  verify ctl_conn.tla, tooling-gated).

- **Pre-tip-25**: P9-CTL-2b /ctl/ codec migration to lp9.
  `src/ctl/synfs.c` + `include/stratum/ctl.h` + `tests/test_ctl.c`
  all re-keyed from `stm_p9_server` (9P2000 vops) to `stm_lp9_server`
  (.L vops). The `KIND_META[]` table, `qid_path` encoding, materializer
  functions, admin gate, session lifecycle, and audit-log doctrine
  are preserved verbatim — only the wire codec + vops adapter shape
  changed. Concrete edits: (a) vops_stat → vops_getattr returns
  statx-shaped `stm_lp9_attr`; (b) vops_walk returns `stm_lp9_qid`
  only (a thin wrapper `walk_to_qid` calls getattr_at and extracts
  the qid); (c) vops_readdir takes a `cookie_start` cursor and emits
  `stm_lp9_dirent` entries with monotonic-position cookies (cookies
  count over existence-validated entries only — STM_ENOENT slots
  don't consume a cookie, keeping the sequence dense); (d) vops_open
  → vops_lopen takes Linux O_* flags and gates on
  `flags & STM_LP9_O_ACCMODE` rather than 9P2000's 1-byte mode field;
  (e) `stm_ctl_vops()` returns `const stm_lp9_vops *` (header break).
  Test surgery: 13 dir-Tread + decoder-loop sites converted to
  Treaddir + .L-shape decoders; 37 partial-walk Rlerror assertions
  rewritten via new `ASSERT_WALK_FAILED(resp, n)` macro (.L spec:
  Rlerror only on i==0 fail; Rwalk-with-prefix on later fails);
  Rstat decoder for scrub-mode test rewritten against fixed Rgetattr
  153-byte body. CLAUDE.md /ctl/ trigger row updated to mention the
  migration; the lp9 trigger row notes /ctl/ as the first consumer.
  46/46 ctest green; 140/140 test_ctl pass.

- **Pre-tip-7**: P9-CTL-2a stm_lp9_server. New library `src/lp9/`
  — generic vops-based 9P2000.L server, sibling to `stm_p9_server`
  (9P2000 vops) but on the .L wire. v1.0 wire-handles Tversion/
  Tattach/Twalk/Tlopen/Tread/Twrite/Tclunk/Tflush/Tgetattr/Treaddir;
  optional ops return Rlerror(ENOSYS) when their vops slot is NULL.
  Trust-boundary discipline lifted verbatim from `src/9p/server.c`
  (the FS-bound .L server). 5 unit tests in `test_lp9.c`. CLAUDE.md
  trigger row added.

- **Pre-tip-8**: stratum-mkfs CLI. New artifact: `stratum-mkfs`
  binary at `src/cmd/stratum-mkfs/`. Wraps `stm_fs_format` +
  initial dataset-root setup so users can `stratum-mkfs vol.stm` and
  immediately point stratumd at the resulting image. Defaults: 64 MiB
  device, 16 MiB bootstrap pool, auto-generated PQ-hybrid keyfile at
  `<image>.key` (or use existing one via `--keyfile PATH`). Auto-
  initialises dataset id=1 with a single root inode (mode 0755,
  uid/gid 0) — matches stratumd's `--root-dataset 1` default. Volume
  identity: pool/device UUIDs derived from time+pid (good enough for
  v1.0; cryptographic random UUIDs are a v1.1 forward-note). 45 ctest
  suites green (mkfs is a thin wrapper, no new test target). End-to-
  end roundtrip verified manually: `mkfs → stratumd serve → stratum-fs
  ls/mkdir/write/read` all succeed.

- **Pre-tip-7**: P9-TUI-2a stratum-tui v2 wholesale lift. 45
  ctest suites green (TUI is Rust crate; not in ctest). New artifact:
  `stratum-tui` binary at `tui/`. ratatui chrome (FAR
  Commander-style dual-pane file manager + inline editor) lifted
  verbatim from v1's TUI; the 9P client (which spoke 9P2000) replaced
  by a libstratum-9p (.L) FFI shim that preserves v1's `P9Client`
  surface — `connect_unix`, `walk`, `open`, `create`, `read`,
  `write_data`, `clunk`, `stat`, `readdir`, `remove`. The shim
  absorbs two friction points: (1) v2 .L has no Tremove-by-fid, so
  the shim tracks each fid's walk-path and synthesises
  parent-walk + Tunlinkat on `remove(fid)` (auto-detects directory
  via Tgetattr for AT_REMOVEDIR); (2) v2 .L splits readdir + getattr,
  so the shim does per-entry Tgetattr to fill v1's stat-shaped
  results — costs N RTTs per readdir, OK for panels under a few
  hundred entries (forward-noted: bulk-stat extension for v1.1).
  v2-specific deferrals: TCP transport stubbed (Unix socket only at
  v1.0); subprocess-spawned stratumd model dropped (TUI dials a
  pre-running daemon); MkVolume dialog UI lifted but action errors
  (no `stratum mkfs` CLI yet); snapshot ops lifted but error pending
  P9-CTL-2 (`/ctl/-on-stratumd`); `cli` subcommand replaced by a
  redirect to `stratum-fs`. Build: standalone cargo crate at
  `tui/` with `build.rs` discovering the cmake build dir
  (`STM_BUILD_DIR` env or `../build` fallback). Design captured at
  `docs/TUI-DESIGN.md`. Phased plan: this is -2a (lift + shim +
  file-side ops); P9-CTL-2 migrates `/ctl/` to .L + wires it on
  stratumd; -2b replaces dialog action handlers with /ctl/ reads
  and writes for the full admin surface.

- **Pre-tip-7**: P9-CLI-1 FS-only stratum-fs CLI. 45 ctest
  suites green (was 44; +test_stratum_fs). test_stratum_fs 0 → 15
  integration tests. New artifact: `stratum-fs` binary at
  `src/cmd/stratum-fs/`. Plan-9-shaped subcommand dispatcher
  wrapping libstratum-9p for the common POSIX file ops: ls / stat /
  read / write / mkdir / create / rm / rmdir / chmod / mv / ln /
  lns / readlink / sync. Socket selection: `-s SOCKET`,
  `STRATUM_SOCKET` env, or `/var/run/stratum.sock` default. Path
  semantics: absolute only, ".." / "." rejected for safety, ≤
  STM_9P_MAX_WALK (16) components. Exit codes: 0 success / 1 usage
  / 2 I/O / 3 not-found. /ctl/-using subcommands (pool / dataset /
  snapshot / scrub / key) deferred until /ctl/-on-stratumd
  integration lands. Tests fork+exec the binary against an
  in-process stratumd accept loop, capturing stdout/stderr +
  exit code via pipe. Two macOS-specific gotchas surfaced:
  (1) the readdir loop needs a defensive `next_offset == prev`
  break to bound iteration when the server returns stable cookies
  (mirrors test_9p_client's pattern); (2) the test fixture's
  wake_and_join MUST `close(listen_fd)` rather than `shutdown()`,
  because fork+exec'd children's transient listen-fd references
  prevent shutdown() from unblocking accept() on macOS — close()
  invalidates the fd at the syscall level so accept() returns
  EBADF and the worker loop exits cleanly.

- **Pre-tip-7**: P9-LIB-1d-link Tlink end-to-end. 44 ctest
  suites green. test_9p_client 39 → 43 (+4 link tests). test_9p
  79 → 83 (+4 server-side h_link tests). test_fs_phase8 +3
  link_by_ino tests.
  **P9-LIB-1d-link** (audit-light, R74 + R111 doctrine carry) closes
  the Tlink forward-note from P9-LIB-1d. Adds three concrete pieces:
  (1) new public fs API `stm_fs_link_by_ino(fs, ds, src_ino,
  dst_parent_ino, dst_name, dst_name_len)` — POSIX link(2) by source
  inode. Mirrors stm_fs_link's invariant maintenance (R74 P3-2
  STM_EPERM-on-dir, R81 P3-1 ctime-stamp-after-success, R74 P3-3
  rollback infallibility). Type check covers S_IFREG (REG), S_IFLNK
  (LNK); refuses S_IFDIR + every unsupported type with EPERM. (2)
  new server-side handler h_link in src/9p/server.c. Wire shape:
  dfid[4] fid[4] name[s]; reply: header only. Verifies both fids are
  fresh NODE fids in the same dataset (cross-dataset → EXDEV),
  validate_name on the new name, then delegates to
  stm_fs_link_by_ino. Dispatcher case STM_9P_TLINK wired. (3) new
  client primitive `stm_9p_link(c, dfid, fid, name)` inheriting the
  R111 doctrine (op_entry_check, name validation, strict body-len
  equality on Rlink (0 B), poison flag). Tests (4 + 4 + 3 = 11
  new): test_9p_client adds round-trip, on-directory → EACCES
  (lib's err_map collapses POSIX EPERM/EACCES), EEXIST when target
  exists, invalid-name EINVAL; test_9p adds round-trip with
  nlink=2 verification, on-directory → EPERM (raw 9P ECODE),
  EEXIST + nlink rollback, mixed bad-args (empty name, ".", non-
  dir dfid → ENOTDIR, missing fid → EBADF); test_fs_phase8 adds
  fs-level link_by_ino basic + dir-refusal + EEXIST-rollback.
  Cumulative libstratum-9p public API: read-side (dial, walk, lopen,
  read, getattr, readdir) + write-side (write, lcreate, mkdir,
  unlinkat, setattr, renameat, symlink, readlink, fsync, link).
  Surface is now POSIX-complete for everything except xattr ops and
  advisory locking.

- **Pre-tip-7**: P9-LIB-1d 5-op write-side completion. 44
  ctest suites green. test_9p_client 27 → 39 (+12 P9-LIB-1d tests).
  **P9-LIB-1d** (audit-light, R111 doctrine carry) closes the
  CLI-shape write-side primitive set with five ops: stm_9p_setattr
  (Tsetattr — uses new public struct stm_9p_setattr_in for the
  9-field mask + values), stm_9p_renameat (Trenameat — same-dir or
  cross-dir; refuses cross-dataset → STM_EXDEV server-side),
  stm_9p_symlink (Tsymlink — new validate_target_for_lib helper
  permits '/'-containing paths but refuses NULL/empty/embedded-NUL
  targets, capped at UINT16_MAX wire-field width), stm_9p_readlink
  (Treadlink — buffer-too-small returns STM_ERANGE with *out_len
  set to required size so callers can resize-and-retry), stm_9p_
  fsync (Tfsync — datasync flag plumbed for forward-compat though
  v2.0 server routes everything through stm_fs_commit). Each
  inherits all R111 doctrine: op_entry_check at entry, lib-side
  validation (saves a round-trip + stable status), strict body-
  len equality on every Rxx (Rsetattr/Rrenameat/Rfsync = 0 B,
  Rsymlink = 13 B, Rreadlink = 2 + tlen B), caller-cap bound on
  every server-supplied count used as a write target (Treadlink's
  tlen vs caller's buf_cap is the only relevant one here). 12 new
  tests cover: setattr-mode round-trip, setattr-size truncate +
  gen-bump, NULL-in EINVAL, renameat-same-dir, renameat-cross-dir,
  renameat-invalid-names, symlink+readlink round-trip, symlink-
  invalid-args (NULL/empty name + target), readlink-buf-too-small
  STM_ERANGE with out_len reporting required size, readlink-NULL/
  zero-cap EINVAL, readlink-on-non-symlink → server EINVAL,
  fsync round-trip with datasync ∈ {0, 1}. **Tlink (hard link)
  scoped OUT** -- server-side h_link is not yet wired in src/9p/
  server.c (dispatcher returns ENOSYS); the client primitive will
  land alongside the server handler in a follow-on chunk. Other
  remaining write-side ops (Txattrwalk, Txattrcreate, Tlock,
  Tgetlock, Tstatfs) deferred to keep this chunk POSIX-shape
  primitives only. Stratum-extension band (Tsync/Treflink/
  Tfallocate/Tfadvise) is a separate scope. The libstratum-9p ABI
  now covers the full set the CLI needs for `mkdir/touch/rm/rmdir
  /chmod/chown/touch -d/mv/ln -s/readlink/cat/echo X > /file/sync`.

- **Pre-tip-7**: P9-LIB-1c mutation triad. 44 ctest suites
  green. test_9p_client 19 → 27 (+8 mutation tests).
  **P9-LIB-1c** (audit-light, R111 doctrine carry) extends the lib
  with the file-mutation primitive set: stm_9p_lcreate (create
  regular file in dir; rebinds fid to opened new file per .L
  spec), stm_9p_mkdir (create directory; dfid stays bound), and
  stm_9p_unlinkat (remove name, with optional STM_9P_AT_REMOVEDIR
  flag for empty-dir removal). Each inherits all R111 doctrine:
  op_entry_check at entry, name-content validation (NULL/"" / "."
  / ".." / "/" all → STM_EINVAL via new static `validate_name_for_
  lib`), strict body-len equality on every reply (Rlcreate = 17 B,
  Rmkdir = 13 B, Runlinkat = 0 B), poison flag propagation. 8 new
  tests cover round-trip + EEXIST + invalid-names + dir-walk-
  into-newly-mkdired-dir + ENOTEMPTY (Linux) → STM_EBUSY mapping
  + AT_REMOVEDIR semantics (without-flag-on-dir refused, with-
  flag-empty-dir succeeds, with-flag-non-empty → EBUSY).

- **Pre-tip-7**: P9-LIB-1b Twrite primitive. 44 ctest suites
  green. test_9p_client 15 → 19 (+4 Twrite tests). **P9-LIB-1b**
  (audit-light, R111 doctrine carry) extends the lib's read-side
  surface with stm_9p_write — the Twrite counterpart to Tread. Wire
  shape: fid[4] + offset[8] + count[4] + data[count]. Returns
  out_written count. New op inherits all R111 trust-boundary
  doctrine: caller-cap bound on out_written (server-returned
  written > requested → STM_EBACKEND), op_entry_check at entry,
  strict body-len equality on Rwrite (must be exactly 4 bytes),
  NULL buf with count > 0 → STM_EINVAL (count == 0 with NULL buf
  is a legitimate "nudge" shape). count clamped to iounit so the
  full Twrite (hdr + 16 + count) fits in one msize. Tests:
  round-trip (write + read-back), NULL buf rejection, write to
  RDONLY-opened fid → EACCES (per server's accmode gate),
  sequential writes at offsets 0/30 (INLINE-mode file). Foundation
  for the CLI's `echo X > /file` workflow + the future P9-LIB-1c
  chunk that will add Tlcreate / Tmkdir / Tunlinkat / Trenameat /
  Tsetattr / Tfsync etc.

- **Pre-tip-7**: P9-LIB-1 cleanup. 44 ctest suites
  green. test_9p_client 13 → 15 (+1 F-6 regression + 1 F-11
  poison-flag regression). **P9-LIB-1 cleanup** (audit-light, R111
  doctrine carry) closes 4 of 5 P3 forward-notes from R111
  uniformly. **F-6** stm_9p_read with NULL buf + count > 0 was
  silently-discarded data; now refuses with STM_EINVAL.
  Regression: `p9_client_read_null_buf_with_count_einval`.
  **F-9** last_errno is now reset on every successful round-trip
  (clears stale OS errno across calls). **F-10** strict body-len
  equality on Rclunk + Rwalk (was lax `<` allowing extra trailing
  bytes; now `!=` refuses with STM_EBACKEND). Defends against a
  future server bug emitting hidden extra payload that masks a
  real shape change. **F-11** connection-poisoned flag enforced:
  every public op checks `c->poisoned` at entry; tag-mismatch
  reply sets the flag in check_reply; subsequent ops refuse with
  STM_EBACKEND. Pre-fix the doctrine was informational-only; now
  the flag is load-bearing. New static helper `op_entry_check`
  used by stm_9p_walk / lopen / read / clunk / getattr / readdir.
  Regression: `p9_client_tag_mismatch_poisons_subsequent_ops_
  refused` — uses a hand-rolled mock server that replies to
  Tclunk with WRONG tag (0xDEAD), then asserts subsequent
  walk/getattr/clunk all refuse with STM_EBACKEND without ever
  reaching the server. **F-8** stays forward-noted (timeouts
  belong to P9-LIB-2 async API which has io_uring transport with
  timer fds).

- **Pre-tip-7**: P9-LIB-1 R111 audit close. 44 ctest suites
  green default. test_9p_client 13/13 (was 12; +1 R111 P0 F-1
  regression test). **R111 close** RED → YELLOW MERGE: 1 P0 + 0 P1 +
  3 P2 + 7 P3, all P0/P2 addressed inline + 4 P3 polish addressed +
  3 P3 forward-noted. **P0 F-1** was a real OOB-write vulnerability:
  `stm_9p_walk` wrote `nwqid` (server-supplied) entries into the
  caller's `out_qids` buffer (sized for `n_names`) without bounding
  `nwqid <= n_names`. A malicious server replying `Rwalk(nwqid=
  5040)` with 65 KiB of qid blobs (fits in MSIZE_DEFAULT) would
  OOB-write ~5040 attacker-controlled `stm_9p_qid` structs past the
  caller's buffer. Same wire-bound omission shape as R11–R14 P0s on
  the server side; first occurrence on the client side. Fixed with
  one-line bound check before the write loop. Regression test
  `p9_client_walk_malicious_nwqid_refused_no_oob` exercises a
  hand-rolled mock server that replies `Rwalk(nwqid=99)` to a
  Twalk(n_names=2); asserts the lib refuses with STM_EBACKEND AND
  the canary byte past out_qids[1] is unchanged (proves no OOB
  write). **P2 F-2** readdir cb name_len ambiguity: when a server
  sends a name > STM_9P_NAME_MAX, the lib truncates namebuf to 255
  but pre-fix passed the original wire length to the cb — a naive
  cb's `memcpy(dst, name, name_len)` would OOB-read past the NUL
  terminator. Fixed by clamping the reported `name_len` to match
  the truncated copy. Defense against third-party 9P servers with
  looser name limits; stratumd never emits names > NAME_MAX so
  unreachable today. **P2 F-3** Treaddir doc referenced a nonexistent
  `out_cb_status` parameter; cb-stop status is actually returned via
  the function return value. Doc corrected with the disambiguation
  guidance (use a status server-side stratumd never produces, e.g.
  STM_ENOTSUPPORTED). **P2 F-4** Header claimed dial-failure errno
  is preserved in `stm_9p_last_errno` but the client is freed on
  every dial-failure path; doc corrected to direct callers to query
  `errno` directly after STM_EIO returns. **P3 F-5** Comment drift
  on STM_9P_NAME_MAX (was 63 — generic 9P; .L is 255). **P3 F-7**
  msize cap added at STM_9P_MSIZE_MAX (1 MiB) at dial time; defense
  against caller-misconfigured msize triggering absurd buf alloc.
  **P3 F-9** doc-noted: last_errno is NOT reset on a successful op.
  Forward-noted to a future P9-LIB-1 cleanup chunk: F-6 (NULL buf
  with count > 0), F-8 (no connect/recv timeout — P9-LIB-2 async
  API will address), F-10 (lax body-len strictness — Rclunk/Rwalk
  silently accept extra trailing bytes), F-11 (connection-poisoned
  posture is informational only; no `c->poisoned` flag enforces it).

  **P9-LIB-1** ships the libstratum-9p public C ABI per ARCH
  §10.2 ("libstratum-9p is the stable public ABI; all language
  bindings wrap it"). Foundation chunk covers v2.0 read-side: dial
  (TVERSION + TATTACH), Twalk, TLopen, Tread, Tclunk, Tgetattr,
  Treaddir, with monotonic tag allocation + Linux-ecode → stm_status
  mapping closed under err_map. Targets 9P2000.L only (matches
  stratumd's wire). Header at include/stratum/9p_client.h
  (~210 lines); impl at src/9p_client/9p_client.c (~620 lines);
  tests at tests/test_9p_client.c (12 tests, ~540 lines)
  against the in-process stratumd accept loop. Trust boundaries:
  wire framing bounded by msize, Rlerror parsing closed under
  err_map(), tag mismatch → STM_EBACKEND (connection-poisoned
  posture), body-length validation per Rxxx, server-returned count
  > requested → STM_EBACKEND. Per-client buffer pre-allocated at
  msize at dial-time so per-op malloc/free is avoided. Deferred to
  follow-ups: write-side (Twrite/Tlcreate/Tmkdir/Tsetattr/
  Trenameat/Tunlinkat/Tsymlink/Tlink/Treadlink/Tfsync/Txattr*),
  async API (P9-LIB-2), Stratum-extension opcodes (Tsync/Treflink/
  Tfallocate/Tfadvise), 9P2000-dialect support. The chunk pioneers
  the v2 9P client surface that P9-CLI-1, P9-FUSE-1, and
  P9-BIND-1/2/3 will all wrap. R111 audit pending.

- **Pre-tip-7**: P9-CTL-1e R110 audit close. 43 ctest suites
  green default. test_ctl 140/140 (was 138 at substantive; +2 R110
  regression tests). **R110 close** YELLOW — 0 P0 + 0 P1 + 1 P2 + 7
  P3, all addressed inline. **P2-1 (load-bearing wedged-fs
  availability)**: `materialize_pool_metrics_prometheus` called
  `stm_fs_dataset_count` which uses FS_GUARD_READ (STM_EWEDGED on
  wedged fs); the materializer treated any non-OK as STM_EBACKEND so
  the entire endpoint denied — exactly when operators most need to
  see `stratum_pool_wedged{pool="..."} 1`. The two adjacent fs
  accessors disagreed on wedged-readability (stm_fs_stats_get is
  wedged-OK; stm_fs_dataset_count refuses on wedge). Fixed by
  treating STM_EWEDGED specifically (dataset_count surfaces as 0;
  rest of body still emits). Same wedged-OK doctrine as /debug/
  allocator-state and /state. Regression test:
  ctl_e1_metrics_prometheus_wedged_emits_wedged_gauge. **P3 polish
  inline**: P3-2 added local _Static_asserts pinning per-state /
  per-class / per-role loop bounds against the corresponding enum
  cardinality (tripwire for future enum extensions); P3-3 reworded
  prom_appendf doc-comment to be precise about cap state on failure
  branches; P3-4 reworded session_alloc_locked bulk_buf comment from
  "carries over" to "already NULL after memset, belt-and-suspenders";
  P3-5/P3-8 reworded materializer lock-posture comment to clarify
  c->mu is held throughout, subsystem accessors run SERIALLY (one at
  a time, none nested), and noted fs/scrub locks are descriptive (not
  public surfaces); P3-6 restructured offset_resumption test to use
  ONE Topen with two reads (was comparing two separate Topen
  snapshots which would silently break if any future field becomes
  monotonic between opens); P3-7 added pool-only-no-fs regression
  test (`ctl_e1_metrics_prometheus_pool_only_omits_fs_gauges`)
  exercising the `if (have_fs)` omit-fs-section branch.

  **P9-CTL-1e** adds the per-pool /metrics/ subtree (ARCH §14.8.1):
  /pools/<uuid>/metrics/ + /pools/<uuid>/metrics/prometheus
  (world-readable mode 0444 — no admin gate, exposition is public).
  KIND_MAX = 27 (was 25); two new kinds (KIND_POOL_METRICS_DIR,
  KIND_POOL_METRICS_PROMETHEUS). Body content adapts to attachment:
  pool-only renders roster gauges + per-device records; fs+pool
  adds fs gauges (data blocks, current_gen, datasets_total,
  read_only/wedged); fs+pool+scrub adds scrub state gauge +
  counters. Per-fid `bulk_buf` (heap-allocated, capped at
  STM_CTL_METRICS_MAX = 64 KiB) used for the body — the FIRST kind
  whose worst-case exceeds STM_CTL_BODY_MAX (1 KiB); future bulk-
  format kinds (debug tree-walk dumps, etc.) inherit the same
  pattern. New static helpers prom_grow (realloc-doubling, STM_
  ERANGE on cap exceed) + prom_appendf (vsnprintf-then-grow with
  __attribute__((format(printf, 4, 5)))). Trust boundary (CLAUDE.md
  clause 10): NO user-supplied strings flow into Prometheus labels
  at v2.0 — only UUIDs (36-char hex, no escaping needed) and
  enum-name strings filtered through device_*_name / scrub_state_
  name. Forward-note: per-dataset metrics MUST sanitize dataset
  names OR key labels by dataset_id (R99 P2-1 line-injection class
  extends to label-value-injection in the exposition format). OTLP
  exposition (binary protobuf) deferred — sidecar translator is the
  simplest path. Per-dataset op counters + latency histograms
  deferred until instrumentation hot-path work.

- **Pre-tip-7**: P9-CTL-1e substantive (was tip pre-R110). 138/138
  test_ctl. R110 audit caught 1 P2 + 7 P3 forward-notes, all
  addressed in the close commit above.

- **Pre-tip-7**: P8.5 cleanup-2 — family-wide RO tests + result=err:rc
  enrichment. 43 ctest suites green default. test_ctl
  124/124 (was 120 at R108 close; +4 R109 cleanup tests). **R109
  audit-light close** (isomorphic to R107 — direct doctrine carry,
  no separate prosecutor). Closes R108 P3-2 + P3-5 forward-notes:
  (P3-2) added RO-mount tests for hold + release wrappers — both
  refuse with STM_EROFS via FS_GUARD_WRITE; (P3-5) audit log
  format enriched from `result=err` to `result=err:<code>` where
  code is one of the common refusal-class short names (einval,
  enoent, ebusy, erofs, ewedged, eoverflow, eexist, ecorrupt,
  ebackend, eio, eaccess, erange, enomem; default "err"). New
  static helper status_short_name(stm_status). The 5 dispatch log
  lines (scrub-trigger / create-snapshot / delete-snapshot / hold-
  snapshot / release-snapshot) all use the helper uniformly. Pre-
  validation refusal lines (zero-byte, whitespace-only, bad-parse,
  unknown-verb) updated to use the new format. Existing strstr
  tests against "result=err" still match (substring of "result=
  err:einval"); existing tests against the older literal
  "result=einval" updated to "result=err:einval". 2 R109 P3-5
  forensic-trail regression tests pin the enriched format end-to-
  end (delete-of-held → result=err:ebusy; hold-of-nonexistent →
  result=err:enoent). 2 R109 P3-2 RO-mount regression tests for
  hold + release.

- **Pre-tip-8**: P9-CTL-1d-actions-snapshot-hold R108 close —
  YELLOW MERGE, 0 P0 + 0 P1 + 1 P2 + 5 P3. 43 ctest
  suites green default. test_ctl 120/120 (was 112 at R107 close;
  +7 -1d-actions-snapshot-hold + 1 R108 P2-1 regression test).
  R108 close: P2-1 was a load-bearing doc-vs-code drift — the
  chunk's docstrings + commit message asserted in 5 places that
  hold counts are "in-RAM only / reset on remount", but
  snapshot.h's on-disk format reserves offset 40 for hold_count
  with explicit "persists across mount, like ZFS holds", and
  snapshot.c sets idx->dirty so stm_sync_commit flushes the
  value. Auditor caught the drift; fix corrected ALL 5 sites
  (fs.h, fs.c, synfs.c, REFERENCE.md, phase9-status.md). Added
  ctl_r108_p2_1_hold_persists_across_remount regression test
  that exercises the persistence end-to-end (format → mount →
  create snap → hold → commit → unmount → remount → assert
  delete-refused-EBUSY → release → delete OK). P3-1 added STM_
  EOVERFLOW to fs.h refusal list (saturate-not-wrap defense).
  P3-2 (RO-mount untested), P3-3 (decorative dataset_id), P3-5
  (result=err lacks rc) all forward-noted to Phase 8.5 family-
  wide cleanup. The auditor's verdict was YELLOW MERGE. **P9-CTL-1d-
  actions-snapshot-hold** adds /datasets/<id>/hold-snapshot +
  /datasets/<id>/release-snapshot (admin-only mode 0200, symmetric
  pair). KIND_MAX = 25 (was 23); two new kinds. New public APIs
  stm_fs_hold_snapshot + stm_fs_release_snapshot — thin wrappers
  taking fs->lock + FS_GUARD_WRITE around stm_snapshot_hold/_
  release. Composes against the writable-kind family (now 6
  kinds). Hold gates delete via STM_EBUSY (snapshot.tla::Hold
  PreventsDelete invariant); the chunk's headline test
  ctl_d8_hold_blocks_delete_release_unblocks pins the round-trip
  end-to-end through /ctl/. Multiple-hold/multiple-release
  pairing is also tested. R108 audit pending. The /ctl/ writable-
  kind family is now feature-complete for v2.0's snapshot
  lifecycle: create + delete + hold + release.

- **Pre-tip-7**: P8.5 audit-log doctrine backport. 43 ctest
  suites green default. test_ctl 112/112 (was 110 at R106 close;
  +2 R107 backport tests). **R107 backport (R105 P3-1
  doctrine carry)** extends the post-admin-gate-refusals-DO-log
  policy from create-snapshot + delete-snapshot to the prior
  writable kinds (KIND_ADMIN_CLEAR_EVENTS + KIND_POOL_SCRUB_
  TRIGGER). Three new log lines: "events log clear refused
  (zero-byte)", "scrub-trigger uid=N verb=<zero-byte>",
  "scrub-trigger uid=N verb=<whitespace-only>". The /ctl/
  writable-kind family now has uniform forensic-trail behavior
  across all 4 kinds. No code-correctness regression: the wire
  responses are unchanged; only /events content gained the new
  lines. R107 audit-light close (no separate prosecutor —
  isomorphic to R105 P3-1 which passed audit).

- **Pre-tip-7**: P9-CTL-1d-actions-snapshot-delete R106 close —
  GREEN, 0 P0 + 0 P1 + 0 P2 + 4 P3 (verdict MERGE), all
  addressed inline. 43 ctest suites green default. test_ctl 110/110
  (was 99 at R105 close; +9 -1d-actions-snapshot-delete + 2 R106).
  R106 close: P3-1 fs.h docstring corrected (STM_ECORRUPT not
  STM_EINVAL for "index unavailable"); P3-2 CLAUDE.md trigger row
  clause 4 expanded to explicitly call out cold-hash buffer + STM_
  CAS_HASH_LEN-stride iteration discipline (future snapshot-mutation
  chunks inherit); P3-3 added ctl_r106_p3_3_delete_snapshot_with_
  overwrites_reclaims regression test that creates a snap, writes
  overwriting blocks, deletes the snap, and asserts out_freed_count
  >= 1 — exercises the per-device routing loop the wrapper's
  reason-for-being is built around; P3-4 added ctl_r106_p3_4_delete_
  snapshot_wedged_ewedged (FS_GUARD_WRITE → STM_EWEDGED, mirror of
  R105 P3-4's create-snapshot test).

- **Pre-tip-7**: P9-CTL-1d-actions-snapshot-delete substantive.
  test_ctl 108/108 (was 99 at R105 close; +9 -1d-actions-snapshot-
  delete). **P9-CTL-1d-
  actions-snapshot-delete** adds /datasets/<id>/delete-snapshot
  (admin-only mode 0200). KIND_MAX = 23 (was 22); single new kind
  KIND_DATASET_DELETE_SNAPSHOT. New public API stm_fs_delete_
  snapshot(fs, snap_id, *out_freed_count) — handles the full
  delete cycle: stm_snapshot_delete + dead-list reclaim
  (per-device stm_alloc_free routing via stm_paddr_device) +
  CAS cold-hash deref. Best-effort posture: first-failure tracked
  but reclaim continues so the snap is fully gone even on
  partial-leak; non-OK return signals "snap deleted, blocks may
  have leaked from tracking" (operator-visible at next-mount
  scrub). New parse_snapshot_id strict-canonical decimal parser
  (1..UINT64_MAX, no leading zeros, 20-char cap). vops_open mode-
  gate now enumerates 4 writable kinds. R105 P3-1 audit-log
  doctrine carries: post-admin refusals always log; pre-admin
  refusals don't. The /ctl/ writable-kind family now has 4
  members (clear-events, scrub-trigger, create-snapshot, delete-
  snapshot). R106 audit pending.

- **Pre-tip-7**: P9-CTL-1d-actions-snapshot-create R105 close —
  GREEN, 0 P0 + 0 P1 + 0 P2 + 4 P3 (verdict MERGE),
  all addressed inline. 43 ctest suites green default. test_ctl
  99/99 (was 88 at R104 close; +8 -1d-actions-snapshot-create
  + 3 R105). R105 close: P3-1 audit log moved to fire on every
  post-admin-gate refusal path (zero-byte, whitespace-only,
  oversize-name, snapshot.c rejection). Doctrine inline:
  pre-admin-gate refusals NOT logged (DoS defense — non-admin
  flooding /events would burn the 8 MiB cap); post-admin-gate
  refusals DO log so operators have a forensic trail. P3-2
  defensive stm_dataset_lookup added to stm_fs_create_snapshot
  wrapper — closes the orphan-snapshot vector for non-/ctl/
  callers (CLI, FUSE, direct embedders); /ctl/ vops_open already
  validates so this is defense-in-depth at the public-API
  boundary. P3-3 v2 snapshot.c added to CLAUDE.md trigger list
  with 5 trust-boundary clauses (R29 P3-1 saturation, R40 P2-1
  racing-creator, R99 P2-1 char-validation, dead-list ownership,
  txg monotonicity). P3-4 added 3 regression tests:
  ctl_r105_p3_4_create_snapshot_readonly_erofs (RO refuses with
  STM_EROFS), ctl_r105_p3_4_create_snapshot_wedged_ewedged
  (wedge refuses with STM_EWEDGED),
  ctl_r105_p3_1_post_admin_refusals_logged (audit log captures
  every post-admin refusal). Forward-noted: KIND_ADMIN_CLEAR_
  EVENTS + KIND_POOL_SCRUB_TRIGGER also have the pre-fix audit-
  log gap (logged success only, not pre-admin refusals); a
  Phase 8.5 cleanup chunk should backport the P3-1 doctrine
  uniformly. The /ctl/ writable-kind family now has 4 kinds:
  clear-events, scrub-trigger, create-snapshot, and the existing
  events-log self-trigger.

- **Pre-tip-7**: P9-CTL-1d-actions-snapshot-create substantive.
  test_ctl 96/96 (was 88 at R104 close; +8 -1d-actions-snapshot-
  create). **P9-CTL-1d-
  actions-snapshot-create** adds /datasets/<id>/create-snapshot
  (admin-only mode 0200). First /ctl/ trigger that mutates
  PERSISTENT on-disk state — composes against -1d-uid admin gate
  + -1d-events audit log + the writable-kind family pattern.
  KIND_MAX = 22 (was 21); single new kind KIND_DATASET_CREATE_
  SNAPSHOT. New public API stm_fs_create_snapshot(fs, dataset_id,
  name, name_len, *out_id). Snapshot.c hardening: new static
  helper stm_snap_name_chars_valid mirrors dataset.c's R99 P2-1
  gate (refuses bytes < 0x20 + 0x7F at snapshot_create_inner).
  Defense-in-depth: wrapper ALSO validates the (name, name_len)
  slice before NUL-termination — required because stm_snapshot_
  create uses strlen() and an embedded NUL would silently truncate
  the name BEFORE the inner validation. Audit log records uid +
  dataset + name-len + result + snap-id for every attempt
  (success or failure). R105 audit pending. The line-injection
  attack vector (R99 P2-1 carry to snapshot names) is now closed
  at the source.

- **Pre-tip-7**: P9-CTL-1d-scrub-trigger R104 close — YELLOW,
  0 P0 + 0 P1 + 1 P2 + 6 P3 (verdict MERGE). 43 ctest
  suites green default. test_ctl 88/88 (close adds inline assertions
  to existing tests rather than new tests). R104 close: P2-1
  documented post-unlock dispatch contract + concurrent-accept
  forward-note (ordering: sc->lock → release → c->mu, intentional);
  P3-1 added ORDWR Topen rejection assertion alongside OREAD;
  P3-2 added out_written byte-count assertions to pause+resume
  round-trip (POSIX `write(fd, "pause\n", 6)` returns 6, not the
  trimmed 5); P3-3 + P3-4 refactored verb if-chain to a static
  const VERBS[] table + STM_CTL_VERB_MAX define for searchability;
  P3-5 documented the gate-ordering rationale (admin→zero-byte→
  scrub→session) inline; P3-6 cosmetic-only (no change). The
  writable-kind family pattern is now established and well-
  documented.

- **Pre-tip-7**: P9-CTL-1d-scrub-trigger substantive. 43
  ctest suites green default. test_ctl 88/88 (was 80 at R103 close;
  +8 -1d-scrub-trigger). **P9-CTL-1d-scrub-trigger** adds /pools/
  <uuid>/scrub-trigger (admin-only mode 0200 write trigger). Body
  parses one of four action verbs — start, pause, resume, reset —
  trims trailing whitespace, dispatches to stm_scrub_*. Audit log
  via stm_ctl_log_event records every attempt with uid+verb+result
  (success OR failure). Composes against -1d-uid admin gate +
  -1d-events audit log + -1d-scrub-read state surface. KIND_MAX = 21
  (was 20); single new kind KIND_POOL_SCRUB_TRIGGER. R101 P2-2
  zero-byte refusal + R101 P2-1 admin re-check at vops_write
  carried. Whitespace-only body refused (trim leaves nothing). Verb
  match capped at 16 chars to avoid pathological huge-buffer scans.
  vops_open's mode-gate now lists both writable kinds explicitly —
  this is the second writable kind, the family pattern is now
  established. R104 audit pending.

- **Pre-tip-7**: P9-CTL-1d-scrub-read R103 close — GREEN,
  0 P0 + 0 P1 + 0 P2 + 4 P3 forward-notes, all addressed inline or
  forward-noted. 43 ctest suites green default. test_ctl 80/80 (was
  71 at R102 close; +6 -1d-scrub-read + 3 R103). R103 P3-1 close:
  added ctl_r103_p3_1_scrub_topen_rdwr_eacces (mode != OREAD
  refused), _scrub_twrite_eacces (write to read-only fid refused),
  _scrub_tstat_reports_0444 (Tstat-projection asserts mode 0444 +
  qid_type=QTFILE, pinning the kind-table mode-bit invariant).
  P3-2 close: stm_ctl_attach_scrub doc-comment notes attach state
  is observable via /pools/<uuid>/ readdir (intentional, non-
  sensitive). P3-3 forward-noted to Phase 8.5 concurrent-accept
  hardening (no detach API today; matches existing c->pool/c->fs
  posture). P3-4 close: tightened body-cap comment from "~50 chars
  / ~400 bytes" to actual computed ceiling "275 bytes worst case
  (state=\"completed\" 9 chars + 5-digit cursor + 6× UINT64_MAX 20-
  digit + per-line labels)."

- **Pre-tip-7**: P9-CTL-1d-scrub-read substantive. test_ctl 77/77. **P9-CTL-1d-scrub-read** adds /pools/<uuid>/scrub
  (read-only state + counters, world-readable mode 0444). New public
  API stm_ctl_attach_scrub(c, scrub) with R97 P2-1 NULL-rejection +
  idempotent same-pointer + STM_EEXIST on different. KIND_MAX = 20
  (was 19); single new kind KIND_POOL_SCRUB. Body surfaces 8 fields
  from stm_scrub_status_get: state (idle/running/paused/completed)
  + cursor (device_id, start_block) + counters (verified, failed,
  repaired, unrepairable, ranges_processed). The /pools/<uuid>/
  readdir + Twalk both gate on c->scrub != NULL — without scrub
  attached, the entry doesn't exist (consistent operator semantics:
  "no scrub configured = no scrub file"). New scrub_state_name
  stringifier with R98 P3-4 trailing "unknown" tamper-resilience
  posture. R103 audit pending. Forward-noted: write triggers
  (start/pause/resume/reset action verbs) deferred to next sub-
  chunk; would compose against the admin gate from -1d-uid +
  audit log from -1d-events.

- **Pre-tip-7**: P9-CTL-1d-debug-alloc R102 close — GREEN,
  0 P0 + 0 P1 + 0 P2 + 5 P3 forward-notes, all addressed inline. 43
  ctest suites green default. test_ctl 71/71 (was 60 at R101 close;
  +9 -1d-debug-alloc + 2 R102). New public API
  `stm_fs_alloc_attached(fs, device_id, *out)` — cheap is-attached
  predicate that avoids the heavy `stm_alloc_stats_get` tree-scan
  (R102 P3-1). materialize_debug_alloc + stat_at + vops_open + vops_
  readdir all migrated to use it. Readdir-loop cost drops from
  O(64 × tree-scan) to O(64 × pointer-deref). materialize_debug_
  alloc widens did to uint32 + bound-checks before narrowing (R102
  P3-3 defense-in-depth). Dead readdir branch + misleading comment
  removed (R102 P3-4). 2 R102 regression tests:
  ctl_r102_p3_5_debug_dir_stat_for_nonadmin (R100 P2-1 carry — Tstat
  the bound /debug fid for non-admin returns dir stat 0500 without
  leaking children; matches POSIX mode-0500 dir posture);
  ctl_r102_p3_1_alloc_attached_predicate_boundary (NULL/OOB/
  unattached/attached contract pinned). **P9-CTL-1d-debug-alloc** adds
  /debug/ (admin-only diagnostic dir tree) + /debug/allocator-
  state/ + /debug/allocator-state/<device_id> (admin-only
  read of per-device allocator stats). KIND_MAX = 19 (was 16);
  three new kinds (KIND_DEBUG_DIR, KIND_DEBUG_ALLOC_DIR,
  KIND_DEBUG_ALLOC). New public API
  stm_fs_alloc_stats_get(fs, device_id, *out) — thin wrapper
  that resolves stm_sync_alloc + calls stm_alloc_stats_get
  under fs->lock with stm_fs_stats_get's wedged-OK posture.
  Per-device body surfaces 13 fields (bootstrap_size_blocks,
  bootstrap_total_nodes, bootstrap_allocated_nodes,
  bootstrap_bitmap_gen, data_first_block, data_last_block,
  data_total_blocks, data_allocated_blocks, data_pending_blocks,
  data_free_blocks, n_allocated_ranges, n_pending_ranges +
  device-id), ~650 bytes worst case under STM_CTL_BODY_MAX.
  R100 P2-1 walk-through gate for KIND_DEBUG_DIR carries the
  admin-only-tree posture from /admin/ — Twalk-through to a
  child returns ENOENT for non-admin (POSIX mode-0500 dir
  shape). vops_open's admin gate fires at meta->admin_required.
  vops_readdir at KIND_DEBUG_ALLOC_DIR iterates 0..STM_POOL_
  DEVICES_MAX, emits only ids with attached allocators —
  REMOVED + never-attached slots ENOENT and get skipped
  (analog of /datasets/ readdir's race-skip). R102 audit
  pending. Forward-notes: -1d-debug-trees (tree-walk +
  extent-map admin-write-then-read triggers, gated on new
  stm_fs query primitives that don't exist today),
  -1d-debug-integrity (integrity-verify gated on Phase 8.5
  stm_fs_verify_merkle_chain), -1d-actions, -1d-tracing.

- **Pre-tip-7**: P9-CTL-1d-events R101 close. 43 ctest suites
  green default. test_ctl 60/60. **P9-CTL-1d-events** added
  /events world-readable append-only log + /admin/clear-events
  admin-only write trigger. New public APIs: stm_ctl_log_event
  (printf-format event appender) + stm_ctl_drop_all_sessions
  (mandatory between connections under serial accept). R101
  lessons: P1-1 sequential-server doctrine needs explicit
  drain hook; P2-1 writable kinds that mutate snapshot-shared
  buffers MUST invalidate active reader snapshots
  (frankenstein view defense); P2-2 zero-byte Twrite to
  action triggers MUST refuse with STM_EINVAL.

- **Pre-tip-8**: P9-CTL-1c R99 close. 43 ctest suites
  green default. test_ctl 38/38 (was 13 at -1a R96 close;
  +10 -1b + 2 R97 + 5 -1b' + 6 -1c + 2 R99). **P9-CTL-1c +
  P9-CTL-1b'** added /pools/<uuid>/devices/<id>/status (b'),
  /datasets/, /datasets/<id>/, /datasets/<id>/properties (c).
  Three new fs read-side wrappers (stm_fs_dataset_lookup /
  _count / _iter). Centralized KIND_META[KIND_MAX] now tracks
  12 kinds. R99 P2-1 added dataset name validation in
  dataset.c (refuses bytes < 0x20 + 0x7F at create_child /
  rename / create_clone) — closes a confused-deputy attack
  vector where forged property lines could be injected via
  newline-bearing dataset names. Forward-notes accumulated
  through R99: paginated readdir for >1024 datasets (since built: /ctl pages by id);
  dataset.tla::Name spec extension; concurrent-accept
  attach-vs-vops race + R94 P2-1 stat-after-mutation class.

- **Pre-Phase-9 milestone tip**: P9-CTL-1b R97 close. 43
  ctest suites green default. test_ctl 25/25. STM_UB_VERSION = 26
  (no on-disk format change in P9-CTL-*; /ctl/ is in-memory
  operator state). Spec posture unchanged: 27 modules / 35 fixed
  cfgs / 64 buggy cfgs (last changed at P9-9P-2c). **P9-CTL-1b —
  /pools/ subtree + R96 P3-6 kind-table refactor.** Substantive
  `aac3e10`, R97 close YELLOW (0 P0 + 0 P1 + 2 P2 + 8 P3, all
  addressed inline OR forward-noted). Adds /pools/ +
  /pools/<uuid>/ + /pools/<uuid>/status (read paths only); new
  public API `stm_ctl_attach_pool(stm_ctl *, struct stm_pool *)`
  with idempotent same-pointer + STM_EEXIST on different-pool +
  R97 P2-1 STM_EINVAL on NULL pool. R96 P3-6 close: kind-handling
  refactored into a centralized KIND_META[] table indexed by
  `ctl_kind` enum — single source of truth for (kind →
  static_name + is_dir + mode); compile-time guards include
  `_Static_assert` on each literal name length AND on
  `KIND_MAX == 6` (R97 P3-7) so adding a kind without extending
  the table trips at build time. R97 P3-2 adds three more
  `_Static_assert`s pinning per-class/role/state array bounds
  against stm_device_* enum cardinalities. qid_path encoding
  extends to `kind:8 | pool_idx:24 | device_id:32`. Pool roster
  reads bracketed by `stm_pool_lock_shared`. Forward-noted to
  P9-CTL-1b' (devices subtree): wire device_class_name /
  device_role_name / device_state_name; add qid_device_id
  extractor. Forward-noted to concurrent-accept reviewer
  (R97 P2-2): attach-vs-vops timing — c->pool reads on vops
  paths are not mu-protected; either complete attach before
  serving or extend locking.

- **Pre-Phase-9 tip**: P9-CTL-1a substantive. 43 ctest suites
  green default. **P9-CTL-1a — /ctl/ synthetic FS
  foundation.** New module `src/ctl/synfs.c` + public header
  `include/stratum/ctl.h`. The /ctl/ tree (ARCH §14.3) is the
  operator-state surface served as a vops backend for the generic
  `stm_p9_server` (NOT `stm_9p_server` — same mechanism janus's
  /keys/ uses). v2.0 layout: `/`, `/version` (read-only:
  stratum-version + STM_UB_VERSION + STM_FS_HANDLE_VERSION +
  STM_SEND_VERSION), `/state` (read-only: mounted? read-only?
  wedged? gen, allocator counters via `stm_fs_stats_get`).
  qid_path encodes kind in high byte (8 bits); 56 bits reserved
  for sub-chunks. Per-fid body materialization at Topen via
  STM_CTL_BODY_MAX-bounded scratch; snprintf-then-check pattern.
  Every node read-only at v2.0 (Twrite returns EACCES);
  action-trigger files are sub-chunk scope. 10 tests in
  `tests/test_ctl.c`; ctest 42 → 43. CLAUDE.md trigger list
  extended with `src/ctl/`. Subsequent sub-chunks: -1b
  /pools/, -1c /datasets/, -1d /tracing/+/debug/+/events,
  -1e /metrics/.

  **REFERENCE drift forward-note**: this Snapshot last had
  per-chunk entries through P7-CAS-17 (R68). Phase 8 (POSIX
  surface) and Phase 9 (9P-server stack) shipped without
  Snapshot updates; the catalog of `reference/NN-*.md` files
  also has no entries for the new modules
  (`src/{inode,dirent,xattr,locks,9p,ctl,cmd/stratumd}/`).
  Backfilling those is a chunk-of-its-own and not in scope
  here. The phase status docs (`phase8-status.md`,
  `phase9-status.md`) carry the per-chunk detail in the
  meantime. The historical snapshot below is preserved
  untouched until backfill.

- **Pre-Phase-8 tip**: post-R68-hash-fixup. Substantive `2ceafb9` +
  R68 close `3deb833`.
  **P7-CAS-17 — cross-extent FastCDC at migrate. Closes the
  per-extent isolation gap from P7-CAS-4b that prevented cross-file
  dedup on content-shifted overlapping files. `stm_sync_migrate_to_cold`
  now reads+concats ALL HOT extents at (ds, ino) into a single buffer,
  runs FastCDC across the concat, and atomically replaces the N source
  HOT extents with K' COLD chunks at content-defined boundaries
  spanning the source range. New extent-index primitive
  `stm_extent_migrate_whole_ino_to_cold` provides the atomic N-drop +
  K-insert. New sync helper `migrate_whole_ino_locked` drives the
  pipeline (read + concat + AEAD-decrypt → FastCDC → BLAKE3 +
  CAS-intern per-chunk → atomic replace → drop-route). Dispatcher
  `stm_sync_migrate_to_cold` branches: cross-extent path if all-HOT
  + contiguous + total_len ≤ `STM_SYNC_MIGRATE_WHOLE_INO_MAX_BYTES =
  64 MiB`; per-extent fallback (P7-CAS-4b's per-extent FastCDC) for
  partial-migrate / sparse / oversized inputs. The 64 MiB cap
  balances RAM budget vs cross-file dedup yield; future work
  (windowed cross-extent FastCDC) would extend by chunking files in
  64 MiB rolling windows. Composition over `cas.tla::MigrateToCold`
  + `cas.tla::ChunkedMigrateToColdK2` (multiset of N atomic
  per-extent migrations folded into a single batch); the K-insert
  primitive's atomicity at the C-impl level is the same shape as
  ChunkedMigrateToColdK2's 1-drop+K-insert. **No spec extension
  required.** No format break — STM_UB_VERSION = 23 preserved
  (no on-disk surface change; new behavior is at the migrate-
  pipeline layer only). Cross-extent dedup demonstrated in
  `fs_p7cas17_cross_file_dedup_with_content_shift`: two 12 MiB
  files with 4 KiB content shift produce cas_total ≤ 1.4× max-
  per-file-chunks (vs 2× without P7-CAS-17). test_fs grows
  154 → 158 (+4 P7-CAS-17 tests). 35 ctest suites green default +
  ASan + TSan in isolation. Spec posture unchanged: 21 modules /
  25 fixed cfgs / 34 buggy cfgs.**
  Prior P7-CAS-16 substantive `85b87d6` + R67 close `55c4280` +
  hash-fixup `07f6964`.
  **P7-CAS-16 — recordsize cap lift 128 KiB → 8 MiB. Format break
  STM_UB_VERSION 22 → 23 + STM_SEND_VERSION 2 → 3 in lockstep.
  `STM_FS_RECORDSIZE_MAX` (the runtime invariant on extent record
  `len` enforced at write entry + every decode/load_validate/recv
  site) lifts from `128 * 1024` to `8 * 1024 * 1024`; promoted from
  a private define in `src/sync/sync.c` to `include/stratum/fs.h`
  so call-site invariants and tests can reference it. Wire-format
  cap `STM_SEND_CHUNK_PLAIN_MAX` lifts in lockstep so HOT-extent
  + CHUNK-record bodies match the new recordsize. The on-disk
  extent encoding's 24-bit `dlen`/`clen_and_comp.clen` slot
  (`EX_LEN_MAX_24BIT = 0x00FFFFFF = 16 MiB - 1`) accommodates 8 MiB
  comfortably — no encoding shape change. `STM_SEND_RECORD_MAX_LEN`
  lifts 131120 → 8388656 bytes (recv per-record buffer cap).
  v22 pools' extent records are forward-compatible at the value
  layer (`len ≤ 128 KiB ≤ 8 MiB`) but rejected up-front at SB
  version check via uniform STM_EBADVERSION; the inverse direction
  (v23 → v22) is unsafe (v23 may have written `128 KiB < len ≤
  8 MiB` extents that v22 binaries reject as oversized at decode-
  validation). v2 senders refused at v3 receivers via
  STM_EBADVERSION at HEADER apply (mirror of P7-CAS-10's v1 → v2).
  Composition over `cas.tla` / `extent.tla` / `dead_list.tla` /
  `property.tla` — the cap is a parametric bound, not a
  load-bearing protocol invariant; all four specs unchanged.
  **No spec extension required.** Cap lift unlocks FastCDC
  sub-chunking on `migrate_to_cold` with default ARCH §6.9.4
  params (avg=8 MiB / min=2 MiB / max=32 MiB): pre-lift, `min=2 MiB
  > 128 KiB cap` forced K=1 always; post-lift, an 8 MiB extent
  produces K ≥ 1 chunks at content-defined boundaries — the
  precondition for ROADMAP §10.2's 3-5× dedup target on VM-image
  workloads. Cross-extent FastCDC at write time (the "true" dedup
  unlock) is the next follow-on chunk. test_pool UB-version
  assertion bumped 22 → 23. test_fs grows 150 → 154 (+4 P7-CAS-16
  tests: 8 MiB write/read roundtrip + remount; sweep 1/4/8 MiB
  sizes; cap+1-block boundary STM_ERANGE; 8 MiB extent migrates
  with override-small CDC params verifying K ≥ 64).
  test_send_recv grows 35 → 37 (+2 P7-CAS-16 tests: v2 stream
  refused by v3 receiver; 1 MiB HOT extent send/recv roundtrip).
  35 ctest suites green default + ASan + TSan in isolation.
  Spec posture unchanged: 21 modules / 25 fixed cfgs / 34 buggy
  cfgs.**
  Prior P7-CAS-15 substantive `1a88248` + R66 close `154a959` +
  hash-fixup `167ba6b`.
  **P7-CAS-15 — scrub-c sticky completion signal. Closes R57
  P3-1+P3-2 forward-noted shared-sc orchestration race. Adds an
  `_Atomic bool pending_completion_signal` to `stm_scrub`, set by
  `stm_scrub_step` at the cursor-drained transition (the only
  path that produces a fresh COMPLETED), atomically read +
  cleared by new public API `stm_scrub_consume_completion_signal`.
  start/pause/resume/reset deliberately do NOT touch the bit —
  preserving an unconsumed completion across a concurrent
  reset/start is the whole point. The wrapper
  `stm_sync_scrub_step_with_cas_gc` rewrites its transition
  detection to use consume() instead of the prior before/after
  status_get comparison; consume's atomic exchange is race-free
  with concurrent state mutations. Sync.h doc updated to remove
  the single-driver caveat. property.tla / cas.tla / scrub.tla
  unchanged (no new state-machine semantics; the sticky bit is
  an orthogonal eventually-consistent signal). **No spec
  extension required.** No format break — STM_UB_VERSION = 22
  preserved (the new bit is RAM-only). test_scrub 34 → 39 (+5
  P7-CAS-15 tests: initial-clear, set-on-RUNNING-to-COMPLETED,
  survives-concurrent-reset, survives-concurrent-start,
  NULL-returns-false). 35 ctest suites green default + ASan +
  TSan in isolation. Spec posture unchanged: 21 modules / 25
  fixed cfgs / 34 buggy cfgs.**
  Prior P7-CAS-14 substantive `5ed1390` + R65 close `f81dbb1` +
  hash fixup `baf91f5`.
  **P7-CAS-14 — per-COLD-read property cache. Closes R63 P3-2
  forward-noted micro-opt by adding a per-sync cache of the
  effective `STM_PROP_PROMOTE_DECAY_WINDOW` keyed by dataset_id.
  Pre-P7-CAS-14 every successful COLD decrypt called
  `stm_dataset_effective_property` from inside
  `stm_sync_read_extent_locked`'s COLD branch — that lookup
  acquires `dataset_idx->lock` and walks the parent chain. On
  hot-COLD-read workloads (backup-replay scrub, cold-archive
  blob serving) this added a per-read mutex acquire + tree walk
  on the read fast path. The cache replaces this with a
  fixed-cap (`STM_SYNC_PROMOTE_CACHE_CAP = 64`) array of
  (dataset_id, decay_window) pairs stamped with the dataset_idx's
  property-mutation gen at fill time. On lookup: read the gen
  (atomic, no lock); if differs from observed → invalidate
  en masse; linear-scan for the dataset_id; on hit return the
  cached value (folding 0 → compile-time default); on miss
  fall back to the original `stm_dataset_effective_property`
  call + insert into cache. Eviction: refuse-new-on-full —
  pools beyond the cap see the slow path each time but remain
  correct. Invalidation: `dataset.c` adds an
  `_Atomic uint64_t prop_mutation_gen` field bumped on every
  successful `set_property` / `clear_property` /
  `set_pool_default` / `move`; new public accessor
  `stm_dataset_index_property_mutation_gen` reads it with
  relaxed ordering. Atomic load avoids contending on
  dataset_idx->lock from the read fast path. Cache is per-sync,
  accessed under sync->lock; mutations are serialized by
  dataset_idx->lock. The cache + bump are documented best-effort
  + race-tolerant per R62 + R63 audits — a stale window value
  yields a stale heuristic decision, not a soundness violation.
  No format break (no on-disk surface change). property.tla
  unchanged (cache is a sync-side optimization). cas.tla
  unchanged (heuristic state, not load-bearing). **No spec
  extension required.** test_dataset 61 → 62 (+1 P7-CAS-14
  gen-counter test verifying bump on each mutation type +
  no-bump on idempotent operation + no-bump on failed mutation +
  NULL-defensive read). test_fs 146 → 149 (+3 P7-CAS-14
  cache-invalidation tests covering set_property,
  clear_property, set_pool_default — each verifies a stale
  cache would yield the WRONG counter value, so the test fails
  loudly if invalidation is missing). 35 ctest suites green
  default + ASan + TSan in isolation. Spec posture unchanged:
  21 modules / 25 fixed cfgs / 34 buggy cfgs.**
  Prior P7-CAS-13 substantive `2de9a49` + R64 close `e3655ac` +
  hash fixup `dc55f6f` + test-seam cleanup `e8a6f94`.
  **P7-CAS-13 — fs-level dataset property wrappers. Closes R63
  P3-4 forward-noted ergonomic gap by adding production-shape
  public APIs `stm_fs_set_dataset_property`,
  `stm_fs_clear_dataset_property`,
  `stm_fs_effective_dataset_property`, and
  `stm_fs_set_dataset_pool_default`. Pre-P7-CAS-13 the only
  callable path was via the test seam
  (`stm_fs_sync_for_test` → `stm_sync_dataset_index` → call the
  dataset.c API directly), bypassing `fs->lock` + the wedged/RO
  guards. The wrappers are thin pass-throughs — take fs->lock,
  apply FS_GUARD_WRITE (mutators) or FS_GUARD_READ (effective
  reader), get the dataset_idx via `stm_sync_dataset_index`,
  delegate to the dataset.c API. Lock posture: fs->lock →
  dataset_idx mutex (`stm_sync_dataset_index` is a pure pointer
  load, takes no sync-layer lock). dataset.c never re-enters
  sync.c or fs.c, so the acquisition is leaf-safe. The reader
  uses the established uniform out-param
  contract (zero-init `*out_value` BEFORE arg validation, so
  callers observing on STM_EINVAL/STM_EWEDGED still see a
  defined value). Effective reader is allowed on RO mounts
  (read-only check is FS_GUARD_WRITE-specific); mutators refuse
  RO with STM_EROFS. Persistence: the wrapper writes through the
  same `dataset_idx` that the next `stm_fs_commit` /
  `stm_fs_unmount` flushes — no side cache, no replay state. No
  format break (no on-disk surface change); no spec extension
  (composition over the dataset.c API which is already pinned by
  property.tla). test_fs grows 139 → 146 (7 P7-CAS-13 tests:
  basic set/get/clear roundtrip; pool-default routing;
  arg-validation matrix including OOR property + unknown
  dataset id; wedged-refused for all four wrappers + uniform
  out-param zero-init; RO-refuses-mutators-allows-effective;
  IMMUTABLE set-once enforcement propagates; persists through
  commit+remount). 35 ctest suites green default + ASan + TSan
  in isolation. Spec posture unchanged: 21 modules / 25 fixed
  cfgs / 34 buggy cfgs.**
  Prior P7-CAS-12 substantive `0523cae` + R63 close `473c7fa` +
  hash fixup `aff8eb7`.
  **P7-CAS-12 — promote-decay-window per-dataset property. Format
  break STM_UB_VERSION 21 → 22: STM_PROP_COUNT 4 → 5, adding
  `STM_PROP_PROMOTE_DECAY_WINDOW` (INHERITABLE; per-dataset
  override for the per-COLD read-frequency counter's decay
  window in txgs). Effective value 0 = use compile-time default
  (`STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS = 1024`); non-zero
  = use that window. The bump call site at
  `stm_sync_read_extent_locked`'s COLD branch resolves the
  effective property at each successful decrypt and passes the
  result to `stm_extent_record_promote_read_hit`. Lock order is
  preserved: sync->lock (held) → dataset_idx mutex (acquired
  here); dataset.c never calls back into sync. Dataset value
  layout grows past local_value[]: origin_snap_id moves from
  offset 64 to 72; DS_VAL_FIXED 72 → 80. Pool-defaults value
  length grows from 32 to 40 bytes. v21 pools refused at v22
  mount via uniform STM_EBADVERSION (no in-place forward-compat —
  same posture as v19→v20 and v18→v19). The `STM_PROP_TIERING`
  semantics from P7-CAS-8 are unchanged; `STM_PROP_PROMOTE_DECAY_WINDOW`
  composes orthogonally — TIERING gates whether a dataset
  participates at all in the migration/promotion policy passes,
  while PROMOTE_DECAY_WINDOW tunes the read-frequency heuristic
  for datasets that already opted in. property.tla unchanged
  (parametric over Properties; existing INHERITABLE-class
  invariants already cover the new property). cas.tla unchanged
  (the bump logic is heuristic state, not load-bearing). **No
  spec extension required.** test_dataset grows 59 → 61 (2 new
  P7-CAS-12 tests: chain-inheritance + zero-as-legal-value, plus
  kind-classifier extension); the existing
  `dataset_persist_commit_load_roundtrip` exercises slot-4 in the
  v22 layout. test_fs grows 135 → 139 (4 new P7-CAS-12 tests:
  small-window-resets-counter, default-preserves-baseline,
  inherits-from-parent-dataset, local-zero-resolves-to-default).
  test_pool UB-version assertion bumped 21 → 22. 35 ctest suites
  green default + ASan + TSan in isolation. Spec posture
  unchanged: 21 modules / 25 fixed cfgs / 34 buggy cfgs.**
  Prior P7-CAS-11 substantive `51c5cc6` + R62 close `ee00bdf` +
  hash fixup `e5b5238`.
  **P7-CAS-11 — promotion (cold → hot) heuristic v1. Format
  break STM_UB_VERSION 20 → 21: extent record value layout
  grows 96 → 108 bytes with `read_count` (le32 at offset
  96..100) + `last_read_gen` (le64 at offset 100..108). HOT
  extents always have both fields == 0 with on-disk decoder
  anti-tamper enforcement; COLD extents carry the windowed-
  count state. Counter increments via
  `stm_extent_record_promote_read_hit` from
  `stm_sync_read_extent_locked`'s COLD branch on every
  successful chunk decrypt — best-effort + race-tolerant.
  Windowed-count semantics with hardcoded
  `STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS = 1024` (renamed
  from `STM_SYNC_PROMOTE_DECAY_WINDOW_TXGS` by P7-CAS-12; the
  per-dataset override knob now lives in
  `STM_PROP_PROMOTE_DECAY_WINDOW`): counter resets
  to 1 if `current_gen - last_read_gen > window`, else
  saturating-increments (UINT32_MAX clamp). New extent-tree API
  `stm_extent_promote_swap_to_hot` (atomic cold→hot, returns
  dropped hash for caller to route through cas_deref) — the
  inverse of `stm_extent_migrate_to_cold`. New sync APIs
  `stm_sync_promote_to_hot` (per-ino driver: walks COLD
  extents, decrypts each via CAS, re-encrypts under fresh
  paddrs + dataset CURRENT DEK, atomic swap, deref) +
  `stm_sync_promote_policy_collect` (heuristic candidate
  collector: max(read_count) + max(last_read_gen) per ino
  filtered by min_read_count + cutoff_recency_gen). New fs APIs
  `stm_fs_promote_to_hot` + `stm_fs_promote_policy_step` (v1
  heuristic with INTERRUPTIBLE pass + hard/soft error
  classification + budget caps; mirrors
  `stm_fs_migrate_policy_step`'s shape exactly) +
  `stm_fs_promote_policy_pass_all` (multi-dataset wrapper
  filtered by effective `STM_PROP_TIERING`; same property gates
  promotion AND migration — opt-in is symmetric). Composition
  over `cas.tla::RehydrateOnWrite` — the cold→hot transition is
  identical to the existing auto-rehydrate-on-write path; only
  the trigger differs (frequent reads vs overlapping write).
  **No spec extension required.** Storage cost: promotion
  REVERSES the dedup compression — a chunk shared by N cold
  extents becomes 1 HOT extent + a CAS chunk at refcount=N-1,
  raising storage by 1×chunk_len per promoted extent. The
  heuristic must justify the doubling via expected read rate.
  test_fs grows 125 → 135 (10 new P7-CAS-11 tests:
  cold-read-counter increments, promote-to-hot basic,
  min-read-count blocks, persists across mount, no-cold returns
  ENOENT, max_inos budget, pass_all filtered by TIERING, arg
  validation, decrements CAS refcount, wedged refused).
  test_pool UB-version assertion bumped 20 → 21. 35 ctest suites
  green default + ASan + TSan in isolation. Spec posture
  unchanged: 21 modules / 25 fixed cfgs / 34 buggy cfgs.**
  Prior P7-CAS-10 substantive `21449cc` + R61 close `bebf4b7` +
  hash fixup `46328a3`.
  **P7-CAS-10 — out-of-band chunk store wire shape. Closes the
  on-wire dedup gap from P7-CAS-9. Wire format break
  STM_SEND_VERSION 1 → 2: new `STM_SEND_REC_CHUNK = 4` record
  kind ships each unique cold-content hash exactly once
  (32-byte BLAKE3-256 hash + plaintext); COLD EXTENT body
  shrinks from `64 + len` to a fixed 64 bytes (32-byte meta +
  32-byte content_hash, no plaintext follows). The framing-
  header `STM_SEND_FLAG_COLD` bit is preserved (signals the
  new body shape). New 3-API sync split:
  `stm_sync_recv_cold_chunk(s, hash, plain, plain_len)` —
  BLAKE3-verifies the wire hash against the re-hash of the
  received plaintext (same fail-fast position as
  `stm_sync_recv_cold_extent`'s step 1), then calls
  `cas_chunk_intern_locked` (lookup-or-insert with refcount
  bump);
  `stm_sync_recv_cold_extent_ref(s, target_ds, ino, off, len, hash)` —
  cas_lookup must HIT (defensive against the wire-protocol
  invariant being violated; receiver also enforces it earlier
  via chunks_seen membership), cas_ref + stm_extent_write_cold
  + cas_deref rollback on extent_write_cold failure;
  `stm_sync_recv_cold_chunk_release(s, hash)` — cas_deref
  under sync->lock, deliberately doesn't refuse on wedged or
  read-only because recv_close needs to drain regardless. Sender
  plan precomputed at send_init after the cas_lookup pass:
  walks captured extents in (ino, off) order, dedupes by
  content_hash via O(N²) memcmp scan, builds `chunk_plan[]` of
  source extent indices (one per unique hash, pointing at the
  first extent in iteration order with that hash). Cursor logic
  in `stm_send_next` dispatches HEADER → CHUNKs (positions
  1..n_chunk_plan) → EXTENTs (HOT or COLD by hash) → END. New
  `emit_chunk_locked` mirrors P7-CAS-9's
  `read_decrypt_cold_chunk_plaintext` decrypt shape but emits
  body = 32-byte hash + plaintext directly. Receiver tracks
  per-stream `chunks_seen` (dynamic byte array of 32-byte
  hashes); `apply_chunk` adds the hash to the set after a
  successful intern; `apply_extent` COLD branch enforces
  membership before dispatching to `recv_cold_extent_ref`;
  `recv_close` drains via `recv_cold_chunk_release` calls.
  Stream-ordering invariant: every COLD EXTENT's hash MUST be
  preceded by a CHUNK record in the same stream — sender
  enforced (chunk_plan precedes extents in cursor order),
  receiver enforced (chunks_seen membership check at
  apply_extent COLD time, STM_ECORRUPT on miss). Lifecycle
  invariant: every successful CHUNK MUST be balanced by a
  release at recv_close — without the drain, the per-CHUNK
  intern bump leaks at refcount = (extent refs) + 1 which
  auto_gc won't reclaim. Pre-populated target HIT path: if the
  receiver already has the chunk, the CHUNK arrival HITs and
  bumps refcount; recv_close's drain balances that bump; the
  EXTENT bump persists. Final receiver refcount =
  (pre-existing) + (new extents in stream). Orphan CHUNK
  handling: a CHUNK with no referencing EXTENT in the same
  stream sits at refcount=1; recv_close decrements to 0; next
  commit's auto_gc reclaims. Sender at v1 doesn't emit orphan
  CHUNKs but the receiver tolerates it. Wire-bytes math: at
  high dedup ratio (N referencing extents per K unique chunks),
  the cold portion ships K × (chunk_plain + ~80) + N × 80 bytes
  vs P7-CAS-9's N × (chunk_plain + ~80) bytes; savings =
  (N-K) × chunk_plain. For 128 KiB chunks with 10× dedup,
  savings ≈ 9 × 128 KiB per 10 extents = 1.15 MiB. v1 streams
  refused at v2 receivers with STM_EBADVERSION at HEADER apply.
  Composition: pure callers of the same primitives —
  `cas_chunk_intern_locked`, `stm_cas_ref`, `stm_cas_deref`,
  `stm_extent_write_cold`. The new wire-protocol invariants
  (every COLD EXTENT preceded by CHUNK; no duplicate CHUNK in
  stream) are wire-level, enforced at recv layer; the
  underlying CAS state machine is unchanged. **No spec
  extension required.** test_send_recv grows 23 → 33 (10 new
  P7-CAS-10 tests: chunk-store roundtrip single, deduped 3
  cold extents → 1 chunk + 3 EXTENT, mixed HOT+COLD with
  dedup, recv refuses COLD without prior CHUNK, recv refuses
  duplicate CHUNK, orphan CHUNK reclaimed, pre-populated
  target balances, recv refuses CHUNK before HEADER, v1
  stream refused, CHUNK with unknown flag bits refused; +2
  P7-CAS-9 hash-mismatch tests retargeted to CHUNK record
  since COLD EXTENT no longer carries plaintext). 35 ctest
  suites green default + ASan + TSan in isolation. Spec
  posture unchanged: 21 modules / 25 fixed cfgs / 34 buggy
  cfgs. No UB format break — STM_UB_VERSION = 20 preserved
  (only STM_SEND_VERSION on-wire changes).**
  Prior P7-CAS-9 substantive `f398f7f` + R60 close `501d7dd` +
  hash fixup `fa90f6f`.
  **P7-CAS-9 — send/recv with cold extents. Wire-format
  extension: a new `STM_SEND_FLAG_COLD` bit on the EXTENT record
  framing header signals the extended COLD body shape (32-byte
  meta + 32-byte BLAKE3-256 content_hash + plaintext, vs. HOT's
  32-byte meta + plaintext). The wire still carries plaintext
  for COLD extents (no on-wire dedup in v1) but the receiver
  preserves the cold-dedup property at rest: two cold extents
  with identical content collapse to one CAS entry on the
  target with refcount=2. New public sync API
  `stm_sync_recv_cold_extent(s, target_ds, ino, off, len,
  *claimed_hash, *plain, plain_len)` does the receiver-side
  application: BLAKE3-verify the wire hash against re-hash of
  received plaintext (catches a malicious or buggy sender
  lying about the hash, which would violate the CAS invariant
  "hash X stores bytes hashing to X"), CAS lookup-or-insert via
  `cas_chunk_intern_locked` (mirrors `stm_sync_migrate_to_cold`'s
  per-chunk shape; reserves fresh paddrs + AEAD-encrypts under
  target's pool metadata key + stm_ad_cas on miss), insert COLD
  extent record with target's current_gen + dataset CURRENT
  key_id + origin = (target_ds, ino, off). Send-side: extends
  send_extent_meta with kind + content_hash + cas_paddrs +
  cas_gen captured at send_init from the source's CAS index.
  New helper `read_decrypt_cold_chunk_plaintext` mirrors
  `read_decrypt_extent_plaintext`'s shape but uses the pool
  metadata key + stm_ad_cas. `send_collect_cb` now accepts
  COLD extents (the prior `n_replicas < 1` STM_ECORRUPT check
  applied unconditionally and would have refused the send;
  COLD extents legitimately have n_replicas == 0 in the extent
  record). Cold AEAD nonce + AD shape match
  `stm_sync_read_extent_locked`'s COLD branch. Receiver-side
  flag-mask validation (`STM_SEND_FLAG_KNOWN_MASK`) refuses
  unknown bits with STM_ECORRUPT — protocol-evolution
  discipline. Composition over `cas.tla::MigrateToCold` (the
  data plane is identical to migrate's MISS branch when the
  target lacks the chunk, IDENTICAL to migrate's HIT branch
  when the target already has it). No spec extension required
  — receiver is a pure caller of the existing migrate
  primitives. test_send_recv grows 14 → 23 (5 P7-CAS-9 primary
  tests + 4 R60 regressions: pre-populated target HIT path,
  unprovisioned-target rollback, hash-mismatch state-clean,
  replica-fallback structural). 35 ctest suites green default
  + ASan + TSan in isolation. Spec posture unchanged: 21
  modules / 25 fixed cfgs / 34 buggy cfgs. No format break —
  STM_UB_VERSION = 20 preserved. R60 audit verdict: 0 P0 + 0
  P1 + 1 P2 + 5 P3 — all addressed inline (P2-1 send_init's
  benign concurrent-reclaim race surfaces as STM_EBUSY not
  STM_ECORRUPT; P3-1 corrected the misleading "chunk stays
  alive" comment in send.c; P3-2 documented the COLD-path
  stale-paddr caveat in send_recv.h; P3-3 cas_chunk_intern
  HIT branch validates cas_rec.length against plain_len; P3-4
  send_collect_cb refuses COLD with n_replicas != 0; P3-5
  added 4 new tests covering pre-populated HIT, unprovisioned
  rollback, hash-mismatch state-clean, replica-fallback).**
  Prior P7-CAS-8 substantive `8410198` + R59 close `c2323fe` +
  hash fixup `019ed4d`.
  **P7-CAS-8 — per-dataset `STM_PROP_TIERING` opt-in + multi-
  dataset migration-policy wrapper. Format break STM_UB_VERSION
  19 → 20: `STM_PROP_COUNT` grows from 3 to 4, adding
  `STM_PROP_TIERING` (INHERITABLE — children inherit parent's
  preference unless locally overridden). Dataset value layout
  grows past the local_value[] tail: origin_snap_id moves from
  offset 56 to offset 64; `DS_VAL_FIXED` 64 → 72. Pool-defaults
  value length 24 → 32 bytes. v19 pools refused at v20 mount via
  uniform STM_EBADVERSION (same posture as v17→v18 and v18→v19
  bumps). New public API
  `stm_fs_migrate_policy_pass_all(fs, *params, *out_stats)`
  walks every PRESENT dataset, resolves effective TIERING via
  `stm_dataset_effective_property`, and runs the per-dataset
  policy step on every dataset that resolves a non-zero value.
  Budget shape: `max_inos` and `max_bytes` are SHARED across
  enabled datasets (the wrapper decrements caps by the running
  total before each per-step call); `min_age_txgs` is uniform
  per-dataset. New aggregate stats struct
  `stm_fs_migrate_policy_pass_all_stats` carries
  `datasets_visited / eligible / migrated` plus the aggregated
  per-dataset counters. Lock posture: takes fs->lock during
  dataset enumeration + property resolution, drops it before
  per-step invocation; the orchestrator is INTERRUPTIBLE
  between datasets (concurrent writers / admin calls
  interleave). Hard errors abort the orchestrator; soft errors
  recorded in `last_err / last_err_dataset_id / last_err_ino`
  and the orchestrator continues. Composition over P7-CAS-7's
  per-step primitive — no new state-machine semantics, no spec
  extension required. property.tla unchanged (parametric over
  Properties; existing INHERITABLE-class invariants already
  cover the new property). test_fs grows 116 → 125 (7 P7-CAS-8
  primary tests + 2 R59 regressions: soft-error-then-clean
  continuation via bdev fault injection; wedged refusal).
  test_dataset grows 57 → 59 (TIERING classification +
  inheritance + persistence roundtrip; existing
  `dataset_persist_commit_load_roundtrip` extended to exercise
  STM_PROP_TIERING through the v20 encode/decode). 35 ctest
  suites green default + ASan + TSan in isolation. Spec posture
  unchanged: 21 modules / 25 fixed cfgs / 34 buggy cfgs. R59
  audit verdict: 0 P0 + 0 P1 + 1 P2 + 3 P3 — all addressed
  inline (P2-1 unconditional hard-error override of
  `stats->last_err` matches the per-step primitive's R58 P3-4
  contract; P3-1 dataset.h on-disk value-layout doc updated for
  v20; P3-2 persistence roundtrip extended to exercise
  STM_PROP_TIERING; P3-3 dropped unreachable width-saturation
  branch in budget arithmetic).**
  Prior P7-CAS-7 substantive `1d5255c` + R58 close `231e5ff` +
  hash fixup `80d6ba0`.
  **P7-CAS-7 — migration-policy heuristic v1 (NOVEL #6 v1 in
  CLAUDE.md mission numbering / NOVEL #3.3's "Migration engine:
  heuristic v1"). First concrete user of the P7-CAS-2 migration
  data plane (which had been manual-trigger only since 2026-04-26).
  New public API `stm_fs_migrate_policy_step(fs, dataset_id,
  *params, *out_stats)` runs an age-based candidate selection over
  a single dataset and migrates eligible inos within a per-pass
  budget. v1 heuristic: an ino is eligible iff every live extent
  at (ds, ino) is HOT and the newest extent's `link_gen` is at
  least `min_age_txgs` behind the sync layer's current_gen at the
  call site. Mixed (HOT+COLD) inos are skipped — partial
  migration is not v1 scope. Empty / fully-COLD inos are skipped
  silently. Per-pass budgets: `max_inos` (count cap, 0=unlimited)
  + `max_bytes` (snapshot-at-collect bytes cap, 0=unlimited);
  budget is checked BEFORE each candidate's migrate so the cap is
  best-effort, not a hard ceiling — concurrent shrinks/extends
  between collect and migrate cause `bytes_migrated` to drift.
  Lock posture: takes fs->lock during candidate collection, drops
  it between collection and per-ino migrate. Each per-ino migrate
  re-acquires fs->lock fresh — the pass is INTERRUPTIBLE
  (concurrent writers / admin calls interleave). Hard errors
  (STM_EWEDGED / STM_EROFS / STM_ENOMEM) abort the pass and bubble
  up; soft errors (STM_EBADTAG / STM_EIO / STM_ENOSPC / STM_ECORRUPT)
  are recorded in `out_stats->{last_err, last_err_ino}` and the
  pass continues — a single corrupt file does not stall the whole
  tier. New sync-layer helper
  `stm_sync_migrate_policy_collect(s, ds, cutoff_link_gen, *out_cands,
  *out_n_cands, *out_inos_visited)` does the read-only walk under
  sync->lock — exposed publicly so future orchestrators can preview
  candidates without performing migration (RO handles can run
  collect; only the migrate step refuses RO). Composition over
  `cas.tla::MigrateToCold` — no new state-machine semantics, no
  spec extension required. v1 limitations + future work documented
  in `reference/15-cas.md`'s new "Migration policy (P7-CAS-7)"
  subsection. test_fs grows 102 → 116 (11 P7-CAS-7 primary tests
  + 3 R58 regressions: multi-dataset filtering, reserved-field
  rejection, soft-error mid-pass continuation via bdev fault
  injection). 35 ctest suites green default + ASan + TSan in
  isolation. Spec posture unchanged: 21 modules / 25 fixed cfgs /
  34 buggy cfgs. No format break — STM_UB_VERSION = 19 preserved.
  R58 audit verdict: 0 P0 + 0 P1 + 0 P2 + 7 P3 — green signal;
  all 7 P3s addressed inline (P3-1 zero-init out_stats before
  validation; P3-2 same fix on the sync-layer collect helper;
  P3-3 documented the out_inos_visited error contract; P3-4 stamp
  last_err / last_err_ino on hard-error abort for operator
  diagnostics; P3-5 added soft-error mid-pass regression test
  using stm_bdev_inject_fail_after; P3-6 added multi-dataset
  filtering test; P3-7 reject non-zero `_reserved0` to lock down
  forward compat).**
  Prior P7-CAS-6 substantive `b1a4816` + R57 close `8412194` +
  hash fixup `ee69459`.
  **P7-CAS-6 — scrub-orchestrator wrapper. Adds public API
  `stm_sync_scrub_step_with_cas_gc(s, sc, *out_cas_gc_err)` that
  drives one `stm_scrub_step` and fires `stm_sync_cas_gc_sweep`
  on the RUNNING→COMPLETED state transition. Purely compositional
  on top of P7-CAS-5: no scrub-side API changes, no new locking,
  no spec change. The natural cadence for cold-tier reclamation
  in production scrub-runner orchestrators. Sweep status surfaced
  via the out-param (best-effort: a sweep failure doesn't fail
  the scrub step itself). Production pattern documented in
  `reference/15-cas.md`'s new Orchestration section. test_fs
  grows 97 → 101 (4 new tests: completion-fires-sweep, RUNNING-
  state-no-sweep, IDLE-state-no-sweep, arg validation). 35 ctest
  suites green default + ASan + TSan in isolation. Spec posture
  unchanged: 21 modules / 25 fixed cfgs / 34 buggy cfgs. R57
  audit forthcoming. Cold-tier orchestration is now end-to-end:
  in-commit sweep + out-of-band sweep + scrub-driven sweep all
  share the same `cas_auto_gc_sweep_locked` core under the
  P7-CAS-4 reordered semantics.**
  Prior P7-CAS-5 substantive `a97c870` + R56 close `cc180c9` +
  hash fixup `7813552`.
  **P7-CAS-5 — out-of-band CAS GC entry point. Adds public API
  `stm_sync_cas_gc_sweep(s)` exposing the (now-correct) P7-CAS-4
  reordered sweep to orchestrators outside `stm_sync_commit`.
  Takes `sync->lock` internally; safe from any context not already
  holding it. Implementation is a thin wedged/RO guard +
  `cas_auto_gc_sweep_locked(s)`. The out-of-band sweep stamps
  PENDING entries with `free_gen = s->current_gen` (the gen of
  the LAST committed sync); next `stm_sync_commit` reclaims via
  the alloc-tree sweep predicate. No spec change (cas.tla::GC's
  atomic remove-and-mark-freed semantics already cover both the
  commit-time and out-of-band invocation contexts). test_fs
  grows 91 → 97 (5 new tests: basic reclaim, no-work no-op,
  arg validation, RO refusal, persists-pending-across-commit,
  idempotent retry). 35 ctest suites green default + ASan + TSan
  in isolation. Spec posture unchanged: 21 modules / 25 fixed
  cfgs / 34 buggy cfgs. R56 audit forthcoming.**
  Prior P7-CAS-4 substantive `edc3b51` + R55 close `7399004` +
  hash fixup `18a2ba3`.
  **P7-CAS-4 — background-GC semantics + R51/R54 P3 closure round.
  Reorders `cas_auto_gc_sweep_locked` from "alloc_free first → cas_gc
  second" (P7-CAS-3) to "cas_gc first → alloc_free second" so a
  concurrent stm_cas_ref bump between Phase 1 capture and Phase 2
  cas_gc surfaces as STM_EBUSY → skip the entire tuple cleanly (no
  entry removal AND no paddr free; next sweep retries when refcount
  drops back to 0). Closes R51 P3-2 — silent-skip on EBUSY under the
  prior order leaked alive-entry's paddrs to PENDING, which would
  reissue to a new hot extent under a future without-sync->lock
  scrub-driven CAS GC → cas.tla::HotColdReplicasDisjoint violation.
  R51 P3-4: alloc_free now skips STM_DEV_STATE_FAULTED /
  STM_DEV_STATE_REMOVED devices (alloc_commit's per-device loop
  already skips them; symmetry keeps in-RAM and on-disk in
  lockstep). Spec extension to cas.tla: new variables
  `freed_paddrs` + `gc_in_flight`; atomic `GC` action that updates
  cas_entries + freed_paddrs in lockstep; two-step buggy actions
  `BuggyGcOldOrderFreePaddrs` + `BuggyGcOldOrderTryRemove` under
  `BuggyGcOldOrderSilentSkip = TRUE` modeling the race window;
  new invariant `LiveCASEntriesNotFreed` (no live cas entry's
  replicas overlap freed_paddrs, modulo `gc_in_flight` in-flight-GC
  tolerance). cas.cfg green at 3.23M states / depth 10 / ~5:33 wall
  (was 3.18M / 3:32; freed_paddrs growth absorbed). New
  `cas_gc_old_order_silent_skip_buggy.cfg` fires
  `LiveCASEntriesNotFreed` at depth 7. R54 P3-2 fix: pre-check
  capacity via new
  `stm_snapshot_index_cold_dead_list_reserve(idx, dataset_id,
  n_to_append, *out_can_accept)` API + sync.c bookends call it
  BEFORE `stm_extent_overwrite` / `stm_extent_truncate_into`;
  without the pre-check, a per-call STM_ENOSPC mid-bookend silently
  lost the deref obligation → permanent CAS leak. R54 P3-3:
  `stm_snapshot_cold_dead_list_count(snapshot_id == 0)` rejected
  with STM_EINVAL (consistency with rest of snapshot API). R54 P3-1:
  dead `else { should_deref = true; }` removed in both write_extent
  and truncate bookends (s->snap_idx unconditionally created at
  sync_create / sync_open, so the fallback was unreachable).
  test_fs grows 83 → 90 (7 new P7-CAS-4 tests covering reserve API +
  arg validation, full-snap ENOSPC for write+truncate, GC reorder
  happy path, refbumped-entry alloc-state preservation). 35 ctest
  suites green default + ASan + TSan in isolation. Spec posture:
  21 modules / 25 fixed cfgs / 34 buggy cfgs. No format break —
  STM_UB_VERSION = 19 preserved. R55 audit forthcoming.**
  Prior P7-CAS-4c substantive `dbadc63` + R54 close `223250b` +
  hash fixup `f34f0d1`.
  **P7-CAS-4c — snap_idx ↔ CAS hash refcount integration. Closes the
  P7-CAS-2 forward-noted deferral that snapshots-with-cold-extents
  could see dangling-hash reads after auto-GC reclaimed the chunk.
  Format break STM_UB_VERSION 18 → 19: snapshot value layout extends
  past the existing dead_paddrs[] tail with `cold_dead_count` (le32)
  + `cold_dead_hashes[N][32]`. New `STM_SNAP_COLD_DEAD_LIST_MAX = 256`
  cap + `STM_SNAP_HASH_LEN = 32`. New API
  `stm_snapshot_index_overwrite_cold_block(idx, ds, hash, *out_should_deref)`:
  if a most-recent PRESENT snap exists for `ds`, append `hash` to its
  cold-dead-list (out_should_deref=false, deref deferred to snap-
  delete); else (no snap), out_should_deref=true and caller calls
  `stm_cas_deref` directly. `stm_snapshot_delete` extended with two
  out-params (cold_hashes byte buffer + count) — caller iterates +
  derefs each hash. New observability accessor
  `stm_snapshot_cold_dead_list_count`. Wired into sync.c at the
  cold-record-drop bookends (write_extent + truncate) — both replace
  the unconditional `stm_cas_deref` with snap-aware routing. Spec
  extension to dead_list.tla: new `WriteCold` + `OverwriteCold`
  actions; SnapDelete drains snap_cold_dead → cold_dereffed; new
  invariants `ColdExtentsTrackedSomewhere` + `LiveColdDisjointFromDead`
  + `LiveColdDisjointFromDereffed` + `DereffedColdDisjointFromDead`
  + `ColdSingleOwnership`. Two new buggy variants
  (BuggyOverwriteColdForgetsDead, BuggyDeleteColdForgetsDeref) both
  fire ColdExtentsTrackedSomewhere. dead_list.cfg green at 4.11M
  states / depth 21 / 27s (was much smaller; cold-tier broadens the
  state space). All 5 buggy demos fire. Persistence: sp_encode_value
  + sp_decode_value handle the new tail; sp_validate_shadow gains a
  within-snap cold-hash uniqueness check (cross-snap collisions
  legitimate per spec). Atomic-swap on load + close + load_at error
  paths free both arrays. test_fs grows 77 → 83 (5 P7-CAS-4c tests +
  1 R54 P1-1 regression test: snap-holds-cold-after-overwrite,
  snap-delete-releases-cold-dead, no-snap-cold-overwrite-derefs-
  directly, snap-cold-dead-list-persists-across-mount, snap-intra-
  cow-shared-hash-no-leak, arg validation).
  test_snapshot.c + test_sync.c + bench_snapshot.c snap_delete
  callers updated to the new 6-arg signature. test_pool.c UB version
  assertion bumped 18 → 19. 35 ctest suites green default + ASan +
  TSan in isolation. Spec posture: 21 modules / 25 fixed cfgs / 33
  buggy cfgs (was 31 — added 2 cold-tier buggy cfgs). R54 audit:
  1 P1 + 0 P0 + 0 P2 + 3 P3 — P1-1 (within-snap dedup-defense scan
  in `stm_snapshot_index_overwrite_cold_block` + matching check in
  `sp_validate_shadow` rejected legitimate intra-COW shared-hash
  drops, silently losing CAS-deref obligations and leaving chunks
  unreclaimable) fixed inline by removing both scans + adding
  `fs_snap_intra_cow_shared_hash_no_leak` regression test
  (test_fs 82 → 83). P3-1 + P3-2 + P3-3 forward-noted as
  P7-CAS-4 deferrals (dead-fallback codepath, STM_ENOSPC at cap
  exhaustion, arg-validation drift).**
  Prior P7-CAS-4b substantive `ad6be38` + R53 close `b932714` +
  hash fixup `04809f8`.
  **P7-CAS-4b — FastCDC sub-chunking. Integrates `src/cdc/` (FastCDC,
  P7-prework idle since 2026-04) into `stm_sync_migrate_to_cold` so
  one HOT extent can migrate to N COLD chunks at content-defined
  boundaries. New per-stm_sync `stm_cdc cdc;` field initialized from
  `stm_cdc_default_params` (ARCH §6.9.4: 8 MiB avg / 2 MiB min /
  32 MiB max). New atomic 1-drop+N-insert primitive
  `stm_extent_migrate_to_cold_chunked` (pre-grow records[] capacity,
  in-place overwrite of src slot with chunks[0], append chunks[1..K-1])
  alongside the existing single-chunk `stm_extent_migrate_to_cold`.
  `migrate_one_extent_locked` rewrite: read+decrypt → FastCDC chunk
  → round boundaries to STM_UB_SIZE = 4 KiB grid via
  `round_chunk_boundaries` (round-to-nearest, drop collapsed
  boundaries, ensure last chunk >= STM_UB_SIZE) → per-chunk pre-flight
  via new `cas_chunk_intern_locked` helper (BLAKE3 + CAS lookup-or-
  insert with paddr reserve / encrypt+write / cas_insert on miss;
  cas_ref on hit) → atomic migrate (K=1 dispatches to old single API,
  K>=2 to chunked API) → drop-route src HOT replicas. Rollback walks
  completed chunks calling `stm_cas_deref` on each (CAS-miss inserts
  drop refcount → 0 → auto-GC at next commit; CAS-hit bumps undone).
  Default ARCH §6.9.4 params → K=1 for 128 KiB recordsize-cap extents
  (FastCDC min=2 MiB > 128 KiB) → behavior identical to P7-CAS-2.
  Tests override CDC params via new test-only seam
  `<stratum/sync_testing.h>::stm_sync_set_cdc_params_for_test` to
  exercise multi-chunk migration. cas.tla extended with
  `ChunkedMigrateToColdK2` action (K=2 specialization; K=1 covered by
  existing MigrateToCold; K>=3 composes by induction). Pre-existing
  clamp/invariant inconsistency in MigrateToCold's CAS-hit branch
  (refcount clamps at MaxRef but invariant doesn't account) closed
  via new `EntryAt(h).refcount < MaxRef` precondition. Spec green at
  3.18M states / depth 10 / 3:32 wall (was 2.5M states / depth 10
  / 40s — added action + cap precondition). All 6 buggy demos still
  fire. test_fs grows 72 → 77 (5 new chunked-migrate tests +
  multi-extent read helper since `stm_fs_read` is single-extent MVP).
  R53: 0 P0 + 0 P1 + 0 P2 + 10 P3 — green signal. P3-2 + P3-4 + P3-5
  + P3-7 + P3-8 fixed inline; P3-1 superseded by inline cap-bump
  (E->len/256 + 8 ≈ 520-entry margin); P3-3 mitigated by
  stm_cdc_init validation in sync_new; P3-6 + P3-9 + P3-10
  forward-noted as cosmetic / test-hardening / micro-opt deferrals.
  35 ctest suites green default + ASan + TSan in isolation
  (parallel sanitizer matrices time-out per primer's known-issue
  note). No format break — STM_UB_VERSION = 18 preserved.**
  Prior P7-CAS-4a substantive `a9e21f3` + R52 close `fe6ac61` +
  hash fixup `8717514`.
  **P7-CAS-4a — crossing-cold truncate. Lifts the STM_ENOTSUPPORTED
  refusal P7-CAS-2 placed on truncating ACROSS a cold extent
  (rec.kind == COLD AND rec.off < new_size < rec.off + rec.len).
  No new code paths needed: composes via cold-aware
  `stm_sync_read_extent_locked` (added P7-CAS-2) + the kept-prefix
  re-encrypt under fresh `(paddrs[0], current_gen)` HOT AEAD nonce
  via `stm_sync_write_extent_locked` + the cold_overlap_cb pre-scan
  + post-deref bookend (P7-CAS-2) which captures the cold extent's
  content_hash and `stm_cas_deref`s it after `stm_extent_overwrite`
  drops the cold record. Net effect: the crossing-cold case is now
  semantically equivalent to "rehydrate the prefix as HOT, drop the
  rest, deref the hash" — composes via cas.tla::RehydrateOnWrite +
  extent.tla::Write without a new spec action. test_fs grows
  70 → 72 (replaced `fs_truncate_refuses_cold_crossing` with
  `fs_truncate_crossing_cold_extent_basic`,
  `_persists_across_mount`, `_dedup_partial_release`). cas.tla
  unchanged. 35 ctest suites green default + ASan + TSan. No format
  break — STM_UB_VERSION = 18 preserved.**
  Prior P7-CAS-3 substantive `5e25cca` + R51 close `ee25ff6` +
  hash fixup `c124e55`.
  **P7-CAS-3 — closes R50 P2-1 + P2-3 forward-noted deferrals + adds
  cold-extent reflink (CAS-bump shape). (1) **R50 P2-1 paddr-leak fix**:
  Two-part. (1a) `cas_auto_gc_sweep_locked` moved BEFORE
  `stm_alloc_commit` in `stm_sync_commit`. The sweep's
  `stm_alloc_free` calls now produce PENDING(free_gen=target_gen)
  entries that `stm_alloc_commit` PERSISTS in the on-disk alloc
  tree (alloc_commit's own sweep predicate `free_gen<committed_gen`
  excludes our entries from this-cycle reclamation but the PENDING
  state IS durable). (1b) `stm_alloc_load_tree_at` extended with a
  pending_head rebuild scan (R51 P1-1 inline fix): post-deserialize
  walk emits one `pending_entry` per refcount=0 tree entry with
  `free_gen=root_gen`. Without (1b), unmount loses the in-RAM
  pending_head and the tree-resident PENDING entries are
  unreachable to alloc_commit's sweep — the cross-mount leak the
  R50 P2-1 close claim depends on. With (1a)+(1b), the next mount
  + commit reclaims; a crash between this commit's final UB and
  the next sync_commit no longer leaks paddrs.
  (2) **R50 P2-3 transactional sweep**: refactored
  `cas_auto_gc_sweep_locked` to a three-phase shape — Phase 1
  captures (hash, paddrs, n_paddrs) tuples via cas_iter; Phase 2
  alloc_frees per paddr with idempotent-tolerant pre-check (lookup
  → refcount=0 means already PENDING from prior partial sweep
  retry → skip); Phase 3 cas_gcs every captured hash. Phase 2
  failure aborts WITHOUT calling cas_gc — cas_idx state unchanged,
  retry safe via the idempotent-PENDING-skip path. STM_EBUSY
  (concurrent ref-bump via stm_sync_cas_index) and STM_ENOENT
  (concurrent gc) treated as Phase 3 skip cases. (3) **Cold-
  extent reflink (CAS-bump shape)**: `stm_sync_reflink`'s
  `reflink_collect_cb` now accepts COLD extents (was
  STM_ENOTSUPPORTED in P7-CAS-2 MVP). Phase 2 branches on `e->kind`:
  HOT calls `stm_alloc_ref` per replica; COLD calls `stm_cas_ref`
  per cold record. Phase 3 inserts via `stm_extent_reflink` (HOT)
  or `stm_extent_write_cold` (COLD) — the latter inheriting gen /
  key_id / origin from src so AEAD AD reconstructs identically
  across siblings. Rollback path symmetrically undoes both bump
  classes via cx-snapshot ordered alloc_free / cas_deref capped
  at hot_bumped / cold_bumped. test_fs grows 67 → 69 — replaces
  `fs_reflink_refuses_cold_source` with three positive tests:
  `fs_reflink_cold_extent_basic_share` (refcount=2 dedup),
  `fs_reflink_cold_extent_overwrite_diverges` (rehydrate on dst →
  refcount drops to 1; src still reads cold), and
  `fs_reflink_cold_extent_dst_must_be_empty` (STM_EEXIST pre-
  condition still enforced). cas.tla unchanged (cold-reflink
  composes via existing `BumpRef` / MigrateToCold's CAS-hit
  branch shape; no new spec action). 35 ctest suites green
  default + ASan + TSan in isolation. No format break —
  STM_UB_VERSION = 18 preserved. Spec posture 21/25/31
  unchanged.**
  Prior P7-CAS-2 substantive `91fff73` + R50 close `6839cf0` +
  hash fixup `44d0a80`.
  **P7-CAS-2 — migration / rehydrate / auto-GC data plane. Closes the
  second half of ARCH §6.9 / NOVEL #3 (the index foundation landed at
  P7-CAS). New public API `stm_fs_migrate_to_cold(fs, ds, ino)`
  drives a 3-phase per-extent pipeline: read+decrypt source HOT
  plaintext → BLAKE3-256 hash → CAS lookup-or-insert (allocator-
  fresh paddrs, AEAD-encrypt under `stm_ad_cas` onto fresh replicas
  on miss; `stm_cas_ref` bump on hit) → atomic hot→cold swap via
  new `stm_extent_migrate_to_cold` (preserves NoOverlapWithinIno
  across the transition) → drop-route source HOT replicas through
  `sync_drop_paddr_locked`. Auto-rehydrate on writes: the existing
  `stm_sync_write_extent_locked` pre-scans for any COLD extent
  overlapping the write target; after `stm_extent_overwrite` drops
  it, calls `stm_cas_deref` on the captured hash. Same pre-scan +
  post-deref bookend in `stm_sync_truncate`'s past-extent drop path.
  Crossing-COLD truncate + reflink-of-cold-source refused with
  STM_ENOTSUPPORTED (deferred to P7-CAS-3 to avoid coupling cold-
  aware read/slice into truncate's prefix-shrink + reflink-of-cold
  CAS-bump). New COLD-aware read branch in
  `stm_sync_read_extent_locked` resolves COLD extent → CAS entry →
  AEAD-decrypt under `stm_ad_cas` + metadata_key (no per-dataset
  DEK; CAS chunks are cross-dataset shareable per ARCH §7.6.3).
  Auto-GC sweep at `stm_sync_commit`: walks the CAS index for
  refcount=0 entries, calls `stm_cas_gc` per hash, routes returned
  paddrs through `stm_alloc_free` — closes R49 P2-2 forward-note
  about orphan paddrs on unmount-after-deref. Sweep runs BEFORE
  `stm_cas_index_commit` so the persisted btree reflects post-GC
  state. Migration is extent-granularity hashing for the MVP
  (one BLAKE3 hash per HOT extent → one CAS chunk; FastCDC sub-
  chunking is a P7-CAS-3+ refinement; the CDC layer at `src/cdc/`
  remains available but unused by the migration data plane in this
  chunk). Snapshots that capture cold extents are NOT supported
  (snap_idx doesn't track CAS hashes; auto-GC may reclaim chunks
  still referenced by a snapshot's view) — documented MVP
  limitation. 35 ctest suites green default + ASan + TSan in
  isolation. test_fs grows 54 → 66 with 12 new integration tests
  covering basic round-trip, dedup, distinct-content non-dedup,
  idempotency, persistence-across-mount, rehydrate-on-write,
  dedup-then-rehydrate-one (refcount math), truncate-drops-cold,
  arg validation, RO refusal, reflink-cold refusal, truncate-
  crossing-cold refusal. cas.tla unchanged (P7-CAS-2 is pure
  data-plane plumbing of the existing model); 21 modules / 25
  fixed cfgs / 31 buggy cfgs posture preserved.**
  Prior: P7-CAS foundation `8eba90a` + R49 close `61205c7` + hash
  fixup `3444422`.
  **P7-CAS cold-tier index foundation — closes the first half of
  ARCH §6.9 / NOVEL #3 (the index + persistence + format break);
  migration / rehydration paths follow in P7-CAS-2. New
  `src/cas/cas_index.c` module realizing `cas.tla` against an
  in-RAM linear-array shadow + persistent btree_store-backed
  Bε-tree on device 0. Public API: `stm_cas_index_create / _close /
  _current_txg / _advance_txg`, `stm_cas_insert / _ref / _deref /
  _gc`, `stm_cas_lookup / _iter / _count`, plus the persistence
  triple `_set_storage / _set_crypt_ctx / _load_at / _commit /
  _get_root / _get_gen / _verify`. ERRORCHECK mutex with
  must_lock / must_unlock contract — same shape as extent_index.
  Format break STM_UB_VERSION 17 → 18: adds
  `ub_cas_index_root_gen` (le64 at offset 3280) carved from the
  head of `ub_reserved` (which shrinks 784 → 776); the tree-root
  bptr field `ub_cas_index_root` itself was carved at v3 in the
  metadata-roots block (offset 288) but went unused until now.
  Tree's bp_kind is `STM_BPTR_KIND_CAS` (= 6, also carved at v3).
  Extent record value layout gains a 1-byte `kind` discriminator
  at on-disk offset 0 (0x01 = HOT, 0x02 = COLD): HOT shifts
  n_replicas from byte 0 to byte 1 with bytes 2..7 reserved zero;
  COLD replaces bytes 1..39 with reserved (1..7) + content_hash
  (8..39, BLAKE3-256). Bytes 40..95 (write_gen, dlen, clen_and_
  comp, key_id, origin triple, link_gen) are kind-independent.
  CAS index value layout (64 bytes): n_replicas (u8 at byte 0) +
  reserved (1..7) + paddrs[4] (8..39) + refcount (u64 at 40..47) +
  length (u64 at 48..55) + gen (u64 at 56..63). New AEAD AD struct
  `stm_ad_cas` (56 bytes — magic + version + pool_uuid +
  content_hash) per ARCH §7.6.3. New `stm_ad_cas_pack` packer.
  `compute_merkle_root` flows the CAS root csum through (the slot
  was reserved with zeros from earlier phases; first cold-tier
  commit populates it). sync_open's recompute equally uses
  `ub.ub_cas_index_root.bp_csum`. New cas.tla spec: 6 actions
  (WriteHot / MigrateToCold / RehydrateOnWrite / DeleteFile / GC /
  AdvanceTxg) + 9 invariants (TypeOK, CASIndexUnique,
  NoOverlapWithinIno, LengthPositive, BirthTxgBound,
  PaddrFreshness, RefcountConsistent, NoDanglingColdRef,
  HotColdReplicasDisjoint, CASReplicasDisjoint); 6 buggy demos
  (BuggyMigrateForgetsRefBump, BuggyMigrateWithoutDrop,
  BuggyGCRaceWithRef, BuggyRehydrateWithoutDeref,
  BuggyDeleteForgetsCASDeref, BuggyMigrateReusesHotPaddr) — each
  fires its expected invariant under TLC. cas.cfg green at 2.5M
  distinct states / depth 10 / 40s wall. New test suite
  `test_cas_index` with 20 unit tests (lifecycle, mutations,
  GC, iter, multi-step dedup composition); test_fs grows 52 → 54
  with 2 new integration tests covering format-time presence and
  cross-mount persistence of the CAS index. 35 ctest suites green
  default + ASan + TSan in isolation. Spec posture: **21 modules
  / 25 fixed cfgs / 31 buggy cfgs**.
  Migration / rehydration paths (cas.tla::MigrateToCold /
  RehydrateOnWrite at the C impl level, `stm_sync_migrate_to_cold`
  + auto-rehydrate-on-write) deferred to P7-CAS-2 — the spec +
  index layer + format break is the foundation; the data-plane
  pipeline that drives the index is its own chunk.**
  Prior: P7-16 reflinks `76ce44f` + R48 close `1951f65` + hash
  fixup `beabd83`.
  **P7-16 reflinks — closes the long-pending ARCH §11.12 surface
  (FICLONE-shape O(extent count) reflinks) at v1 MVP scope: same-
  dataset whole-file reflinks. New public API
  `stm_fs_reflink(fs, src_ds, src_ino, dst_ds, dst_ino)` bundles
  a 3-phase composition under sync->lock — collect src extents,
  bump `stm_alloc_ref` on every replica paddr, insert reflinked
  records via the new `stm_extent_reflink` with origin INHERITED
  from src. Format break STM_UB_VERSION 16 → 17: extent on-disk
  value 64 → 96 bytes adding `origin_dataset_id` (offset 64) +
  `origin_ino` (72) + `origin_off` (80) + 8 reserved bytes
  (88..95). The origin triple names the (ds, ino, off) at which
  the AEAD ciphertext was first encrypted; both reflink-siblings
  reconstruct AD from origin (rather than live ds/ino/off) so
  AEGIS-256 verify succeeds across the share. Spec replaces
  `LiveReplicasDisjoint` with `SharedReplicasAreCohabit`: paddr-
  share legitimate ONLY when the whole replica set + gen + key_id
  + origin tuple matches (catches partial overlap + whole-share-
  with-mismatched-tuple); new `OriginConsistentInBounds`
  (origin_off + len ≤ MaxFileBlocks). New extent.tla::Reflink
  action, new `BuggyReflinkRotatesOrigin` variant, new
  `extent_reflink_rotates_origin_buggy.cfg` (fires at depth 4 / 595
  states). New `DisableReflink` cfg toggle keeps extent.cfg's
  bumped bounds (838,164 states / ~1m wall) tractable;
  extent_keyids.cfg now exercises Reflink with MaxDatasets=2
  (~3.6M states / ~4m wall). C-impl AD reconstruction at
  read / scrub / send paths sources from `rec.origin_*` instead
  of live identity; `send_extent_meta` gains origin fields so the
  per-extent send wire (post-snapshot capture) reconstructs the
  same AD as the live read path. ex_validate_shadow's cross-
  record disjointness replaced with cohabit classification (any-
  share → must be whole-set + matching gen + key_id + origin
  tuple, else STM_ECORRUPT). Cross-dataset reflinks deferred per
  ARCH §11.12.3 same-key requirement; refused with new STM_EXDEV
  error code (-18). 7 new test_extent_index unit tests + 9 new
  test_fs integration tests; test_extent_index 62 → 69; test_fs
  42 → 52 (post-R48 P1-1 regression); test_send_recv +1 (post-R48
  P0-1 regression). 34 ctest suites green default + ASan + TSan
  in isolated runs (-j2).
  R48 fold: P0-1 added `link_gen` field (separate creation-gen
  vs AEAD-gen) so incremental send catches reflinks in (S_from,
  S_to]; P1-1 made `sync_drop_paddr_locked` refcount-aware so
  reflink + snap + dual-overwrite no longer hits R33 P2 single-
  ownership; P2-1 rewrote Phase 3 rollback to walk the snapshot
  directly (no leak on delete_file failure); P2-2 added origin_off
  + dlen overflow check at decode; P3-1 + P3-2 stale comment +
  dead variable. link_gen uses the v17 reserved bytes 88..95;
  format-fold within v17, STM_UB_VERSION stays 17. extent_keyids
  .cfg state space 3.6M → 8.7M (~2.4x), still tractable at ~12m
  wall under TLC.**
  Prior: P7-15 repair-log persistence `c02cba8` + R47 close
  `82fe30e` + hash fixup `c6d9717`.
  **P7-15 repair-log persistence — closes R38 P3-1 (the long-
  deferred audit gap from P7-6 noting that the production scrub
  β cb's replica rewrites had no on-disk audit trail per ARCH
  §7.15.4 / bptr.tla::LogIntegrity). New `src/repair_log/`
  module implements a single-leaf btnode-encoded, plaintext +
  Merkle-covered append-only log keyed by monotonic seq_id with
  a 32-byte fixed value layout (timestamp_ns + target/source
  paddrs + replica indices + corruption type + verification
  result). Three new uberblock fields carved from `ub_reserved`:
  `ub_repair_log_root` (stm_bptr at offset 3200), `ub_repair_log_
  root_gen` (le64 at 3264), `ub_repair_log_next_seq` (le64 at
  3272); `ub_reserved` shrinks 864 → 784 bytes. New bptr kind
  `STM_BPTR_KIND_REPAIR_LOG = 11`. Scrub β cb gains per-rewrite
  emit (both success and failure paths); Phase 1 split adds a
  parallel `replica_io_err[]` array so the bptr.tla read_outcome
  tag (CSUM_FAIL vs IO_ERR) propagates to the log entry's `type`
  field. Format break STM_UB_VERSION 15 → 16. R47 P2-1 folded
  `repair_log_csum` into `compute_merkle_root` as the 7th input
  so an offline tamper of the audit trail surfaces as a Merkle
  mismatch at mount (closes the asymmetry vs keyschema's existing
  Merkle coverage). R47 fixes inline: P2-1 (Merkle gap) + P3-1
  (cap collision halts sync_commit — moved to emit-time STM_ERANGE
  with `STM_REPAIR_LOG_MAX_ENTRIES = 2048` constant) + P3-2
  (tampered paddr device → STM_ECORRUPT not STM_EINVAL) + P3-3
  (iter docstring claim) + P3-4 (iter cb re-entry warning).
  P3-5 (reference-doc gap) deferred to this hash-fixup per the
  three-commit pattern (R42 P3-2 precedent). 34 ctest suites
  green default + ASan + TSan; new test_repair_log suite (7
  tests) + 1 new test_fs integration test. test_crash_inject
  timeout bumped 180s → 300s for TSan headroom.**
  Prior: P7-14 snap chain-ordering regression `01b5233` + R46
  close `485f0ef` + hash fixup `9dd2d9a`.
  **P7-14 snap chain-ordering regression — closes R40 P3-3 (the
  long-standing audit deferral noting there was no on-disk
  regression test for `sp_validate_shadow`'s
  `ChainExtentTxgOrdered` validator). New gated test-only API
  `stm_snapshot_create_for_test` lives in
  `<stratum/snapshot_testing.h>` and bypasses ONLY the R40 P2-1
  in-process check (all other arg validation runs); same shape
  as `stm_snapshot_create` minus the chain-ordering refusal.
  R40 P2-1's in-process check has its own test
  (`snap_create_in_process_chain_ordering_refused`); the on-disk
  validator path is exercised by
  `fs_snap_chain_inversion_on_disk_refused_at_mount` — full
  format → mount → install one valid + one chain-inverted snap
  via `_for_test` → fs_commit → unmount → remount → expect
  STM_ECORRUPT from sp_validate_shadow. Refactored
  `stm_snapshot_create`'s body into a static
  `snapshot_create_inner` helper that takes a `skip_chain_check`
  flag; both public functions collapse to one-line forwards
  (single source of truth for arg validation). R46 P2-1 hardened
  the test seam: gated `_for_test` symbol behind the new
  `STRATUM_BUILD_TESTING_HOOKS` CMake option (default ON for the
  in-tree dev/test build, opt-out for production via
  `-DSTRATUM_BUILD_TESTING_HOOKS=OFF`). Verified out-of-tree:
  with HOOKS=OFF, `nm libstm_snapshot.a` shows the production
  `stm_snapshot_create` only — the bypass symbol is absent from
  the archive, so production code can't even mistakenly
  extern-declare it. R46 fixes: P2-1 + P3-1 (tightened on-disk
  assertion to STM_ECORRUPT — propagation chain doesn't wrap)
  + P3-2 (prelude consolidation) + P3-3 (added NULL-name,
  NULL-out_id, oversize-name to _for_test test) + P3-4 (chain-
  inversion rejection added to reference/13-snapshot.md
  validator-rejection prose). No format break, no spec change.
  test_snapshot 41 → 43; test_fs 40 → 41. 33 ctest suites green
  default + ASan + TSan in isolated runs.**
  Prior: P7-13 fs_create_dataset `e6a751c` + R45 close `f30db5e`
  + hash fixup `5f65f37`.
  **P7-13 fs_create_dataset — bundles `stm_dataset_create_child` +
  `stm_sync_add_dataset_key` into one fs-level API under
  `fs->lock`. Removes the test_fs restriction "only ds=1 (root)
  writes work without explicit DEK install"; the freshly-created
  id is immediately usable for `stm_fs_write` / `stm_fs_read`.
  R45 P2-1 made wrap-key source implicit: the fs handle retains
  `keyfile_path` / `janus_socket` strdup'd at mount, and the
  create call reuses the SAME source per-call (load → use → wipe).
  Per-call overrides have no documented use case (ARCH §7.7
  defines wrap keys as pool-wide), and accepting one would let a
  caller silently persist an unwrappable CURRENT entry that R42
  P1-1's hard-fail-on-CURRENT-unwrap-failure would turn into a
  permanent mount refusal — the substantive commit's
  `stm_fs_create_dataset_opts` was removed in the R-close pass to
  close that footgun by construction. Atomicity: on
  `stm_sync_add_dataset_key` failure the freshly-created leaf is
  rolled back via `stm_dataset_destroy` (infallible-by-spec for a
  non-root no-children leaf under fs->lock). No format break, no
  spec change. test_fs 31 → 40 (9 net new tests). R45 audit:
  0 P0 + 0 P1 + 1 P2 + 4 P3 — P2-1 + P3-1 (docstring drift) +
  P3-2 (dead defensive wedge) + P3-4 (test gaps: name-length +
  multi-call sequencing) all fixed inline; P3-3 (next_id burn on
  STM_ERANGE rollback) cosmetic at any realistic scale, deferred.**
  Prior: P7-12 truncate fault-free Phase 3 `5eba5de` +
  R44 close `bb5e088` + hash fixup `31ace1c`.
  **P7-12 truncate fault-free Phase 3 — closes R41 P3-1 case (b)
  (the one gap left open by P7-11). Adds `stm_extent_truncate_peek`
  (pure-read count of past-extents + total replicas) and
  `stm_extent_truncate_into` (truncate using caller-provided
  pre-allocated buffers; never allocates internally). `stm_sync_
  truncate` now peek-counts past-extents and pre-allocates Phase 3
  buffers BEFORE Phase 2's overwrite — any ENOMEM surfaces with
  the index unchanged. Phase 3's `_into` cannot fail with ENOMEM;
  composed with P7-11's single-lock-span, the whole truncate is
  atomic w.r.t. concurrent commit/write AND ENOMEM-safe. No format
  break, no spec change. test_extent_index 51 → 55. R44 audit:
  0 P0 + 0 P1 + 0 P2 + 4 P3 — green signal; P3-1 SPEC-TO-CODE
  refinement rows + P3-2 misleading comment + P3-4 zero-before-
  validate convention all fixed inline; P3-3 end-to-end
  ENOMEM-injection test continues R43 P3-2's deferral (needs
  malloc-failure harness, not in v2's test infra yet).**
  Prior: P7-11 truncate _locked atomicity refactor `0a59ab2` +
  R43 close `9af916e` + hash fixup `d874a04`.
  **P7-11 truncate _locked atomicity refactor — `stm_sync_truncate`
  now holds `sync->lock` across all three phases (lookup → read+
  re-encrypt → past-extent drop + drop-route) under one acquisition.
  Closes **R41 P3-1 case (a)** (concurrent `stm_sync_commit` between
  Phase 2 and Phase 3 splits the on-disk view) and **R41 P3-2**
  (scrub-flavored variant). The R41 P3-1 case (b) (Phase 3
  `stm_extent_truncate` STM_ENOMEM after Phase 2 succeeded → partial
  in-RAM state committable by next sync_commit) is **NOT** closed by
  this chunk and remains documented as a deferred POSIX-atomicity
  gap. Refactors `stm_sync_write_extent` / `stm_sync_read_extent`
  into thin public-wrapper + internal `_locked` variant pairs;
  Phase 2 of truncate uses the `_locked` variants under the outer
  lock-hold. Lock-graph unchanged: `sync.lock` OUTER → `extent_idx.lock`
  + per-device `alloc.lock` INNER. No format break, no spec change.
  Trade-off: lock-hold extends across decrypt + encrypt + bdev I/O
  for the crossing extent's prefix; cascades scrub-step latency
  through the verify cb's brief s->lock takes. R43 audit: 0 P0 +
  0 P1 + 0 P2 + 4 P3 — P3-1 (case-(b) docstring overreach) +
  P3-3 (scrub-step throughput cascade) fixed inline via docstring
  honesty pass; P3-2 (regression test for case (b)) deferred until
  the case-(b) fix lands; P3-4 (pre-existing pool.rdlock omission
  on _write/_read_extent_locked's bdev access) explicitly out of
  scope for R43, surfaced for future-chunk pickup.**
  Prior: `394150a` (**P7-10 per-dataset DEKs** — every extent
  now carries a `key_id` field naming which DEK in the dataset's
  keyschema decrypts it; sync resolves DEK by `(dataset_id, key_id)`
  instead of using `metadata_key`. `stm_sync_create` auto-installs
  the root dataset's DEK at format time alongside the pool metadata
  key. Production scrub β cb + send/recv pick the DEK by the
  extent's stamped `key_id` — RETIRED keys remain reachable so
  pre-rotation extents stay decryptable. `stm_sync_keyschema_sweep`
  refuses to prune any RETIRED key with live extent references
  (closes the long-standing P4-4c TODO; maps to
  key_schema.tla::PruneSafety). Format break STM_UB_VERSION
  14 → 15: extent on-disk value's offset-56 slot — the always-zero
  `xxh` field in v13/v14 — is repurposed for `key_id` (le64).
  Spec extension: `extent.tla::ExtentRec` gains `key_id ∈ KeyIds`;
  Write/Overwrite/Truncate stamp it. extent.cfg holds `MaxKeyIds=1`
  to preserve the P7-9 partial-shrink coverage at 838164 states;
  new `extent_keyids.cfg` runs MaxKeyIds=2 at the pre-P7-9 bound
  (67304 distinct states; 5s wall) so spanning-rotation scenarios
  exist in TLC.
  Prior: P7-9 truncate partial-extent split `5530a0e`
  (`stm_sync_truncate` shrinks crossing extent under fresh
  `(paddr_0, current_gen)` nonce). P7-8 snap-gen alignment
  `73019c4` (UB v13 → v14, `extent_txg` field). P7-7 send/recv
  MVP `1122d32`. P7-6 replica-list extension `a958af6` (UB v12
  → v13). Phase 5 tagged `phase-5-complete` at `461e68e`.
  Spec posture: **21 modules / 25 fixed configs / 31 buggy demos**
  (P7-CAS adds `cas.tla` + `cas.cfg` + 6 cas_*_buggy.cfg variants;
  prior P7-16 added `extent_reflink_rotates_origin_buggy.cfg`; the prior
  `extent_keyids.cfg` fixed cfg is unchanged).
- **Phases**: 1–5 complete; Phase 6 namespace layer feature-
  complete; **Phase 7 progressing**.
  Spec scaffolds: P6-1 (bptr.tla) `032db86`; P6-2 (dataset.tla)
  `75f6a3f`; P6-3 (snapshot.tla) `8813027`; P6-4 (property.tla)
  `2b6f248`; P6-5 (clone.tla) `3db8b5e`; P6-6 (dead_list.tla)
  `d568ff7`. C impls: P6-2 dataset `6dbf8f0` + R28 `bdb888b`;
  P6-3 snapshot `34d89f5` + R29 `000d394`; P6-4 property `3527fe2`
  + R30 `8be3628`; P6-persist `348d165` + R31 `bffee62`; P6-clone
  `ee45a0d` + R32 `4503405`; P6-deadlist C impl
  `18b9289` + R33 `d4efeeb`. P6-perf bench `d4c6708`.
  Phase 7 entry: P7-1 spec scaffold (extent.tla) `4eace52`.
  P7-2 extent C impl `732b20e` + R34 close `433d2dd`.
  P7-3 extent persistence `b223975` (R35 audit clean).
  P7-4 fs.c/sync.c COW integration `bb2d666` + R36 close
  `64a6278` — POSIX-shape stm_fs_write / stm_fs_read;
  sync_drop_paddr_locked composes extent.tla::Overwrite +
  dead_list.tla::OverwriteBlock + allocator.tla::Free;
  advance_txg per sync_commit (R35 forward note acted on).
  P7-5 production scrub cb `38e6799` + R37 close `fc5f619` —
  paddr→bptr resolver; AEAD-verify; mapped to bptr.tla's
  NReplicas=1 corner.
  **P7-6 replica-list extension `2eb898d` + R38 close
  `8d0c172` (this commit) — extent record value layout grows
  32B → 64B with up to 4 replica paddr slots (P7-6 / v13).
  `stm_sync_write_extent` reserves N=mirror_n replicas across
  N distinct devices, encrypts ONCE under (replicas[0], gen) and
  copies bytewise-identical ciphertext+tag to every replica.
  `stm_sync_read_extent` walks replicas (first AEAD-OK wins).
  `sync_scrub_verify_cb` realizes bptr.tla's full ScanRead ×
  RewriteReplica matrix: per-replica csum-gate, pick first OK
  source, rewrite non-OK replicas, verify writeback.
  STM_UB_VERSION 12 → 13. Spec extension: extent.tla gains
  `replicas` field, `MaxReplicasPerExtent` constant, and
  `LiveReplicasDisjoint` + `ReplicasNonEmpty` +
  `ReplicaCountBounded` invariants; new buggy demo
  `extent_replica_collision_buggy.cfg`**.
  P7-7 send/recv MVP `a42d84d` + R39 close `73e9f20`
  — new `src/send_recv/` module. Wire format: framed records (16B
  framing + body); HEADER once, EXTENT* with plaintext payload,
  END with BLAKE3 csum over prior bytes. Send decrypts source's
  extents under source pool's metadata_key; recv re-encrypts
  under target's. Single-dataset full-send only at MVP; the
  incremental send was API-wired but with a best-effort filter.
  **P7-9 truncate partial-extent split `ad95a5d` + R41 close
  `5530a0e` (this commit) — closes the long-standing MVP gap
  where `stm_extent_truncate` dropped only fully-past-truncation
  extents, leaving any crossing extent at original full length
  with a stale AEAD-tag-failing read on bytes past `new_size`.
  New `stm_sync_truncate(s, ds, ino, new_size)` reads + decrypts
  the crossing extent's full plaintext, re-encrypts the kept
  `[0, new_size - off)` prefix under FRESH `(paddr_0,
  current_gen)` AEAD nonce via `stm_sync_write_extent`'s overwrite
  path (which drops + drop-routes the original's replicas
  through dead-list / free per the COW pattern), then drops every
  extent past `new_size` via `stm_extent_truncate` + per-paddr
  `sync_drop_paddr_locked`. Spec refinement in
  `extent.tla::Truncate`: branch (a) keeps the existing drop-
  only behavior when no extent crosses; branch (b) replaces the
  single crossing extent (NoOverlapWithinIno guarantees ≤ 1)
  with a shrunk extent at the same off, len = `new_size - off`,
  fresh replicas disjoint from `used_paddrs`, gen = `current_txg`.
  Re-encrypting under fresh paddrs prevents `(paddr, gen)` reuse
  that would otherwise share a nonce between the original full
  ciphertext and the new shrunk-prefix's plaintext. No format
  break. test_fs grows 20 → 26 (6 new tests: crossing-shrink,
  boundary no-op, truncate-to-zero, past-EOF no-op, snapshot
  dead-list routing, args validation). 33 ctest suites green
  default + ASan + TSan in isolated runs. R41 audit:
  0 P0 + 0 P1 + 0 P2 + 5 P3 — P3-3 strict dead-list count + P3-4
  TLC bound bump + P3-5 rec.len defense check fixed inline;
  P3-1/P3-2 documented as known atomicity gaps (deferred to a
  future _locked refactor of write_extent / read_extent).**
  P7-8 snap-gen alignment `4f40743` + R40 close `c9c29ee`
  — closes the P7-7 incremental gap. New 8-byte
  `extent_txg` field on every snapshot entry, captured from
  `sync.current_gen` at SnapshotCreate. Send filters by
  `extent_txg` (same counter space as `extent.gen`) — filter is
  now authoritative when callers follow the documented bracketed
  pattern `commit → snap_create → commit`. Format break v13 → v14
  (snapshot record value layout: SP_VAL_FIXED 44 → 52 with the
  new field at offset 24..32). Spec change: new variable
  `sync_gen` distinct from `current_txg`; `Write` bumps `sync_gen`
  only; `SnapshotCreate` captures `sync_gen` as `snap_extent_txg`;
  invariants `ExtentTxgBoundedBySync` + `ChainExtentTxgOrdered`;
  buggy variant `BuggyExtentTxgUnbounded` + companion config.
  C surface: `stm_snapshot_entry` gains `extent_txg` field;
  `stm_snapshot_create` signature gains `extent_txg` arg + R40
  P2-1 chain-ordering validation under idx->lock; structural
  validator extended; new accessor `stm_sync_current_gen`. R40
  audit: 0 P0 + 0 P1 + 1 P2 + 6 P3 (P2-1 + P3-1/2/4/5/7 fixed
  inline; P3-3 + P3-6 deferred per audit close commit).
  **P7-10 per-dataset DEKs `a3610f2` + R42 close `394150a`
  (this commit) — every extent
  now carries a `key_id` field naming which DEK in the dataset's
  keyschema decrypts it; sync layer resolves DEK by
  `(dataset_id, key_id)` instead of using the per-pool
  `metadata_key`. `stm_sync_create` auto-installs the root
  dataset's DEK as keyschema entry `(1, 0, CURRENT)` alongside
  the pool metadata key `(0, 0)`; non-root datasets continue to
  use `stm_sync_add_dataset_key`. The production scrub β cb and
  send/recv resolve DEK by the extent's stamped `key_id` —
  RETIRED keys remain reachable so pre-rotation extents stay
  decryptable. `stm_sync_keyschema_sweep` walks the extent index
  and refuses to prune any RETIRED key with live extent
  references (closes the long-standing P4-4c TODO; maps to
  key_schema.tla::PruneSafety; the operator can sweep again after
  extents migrate via overwrite / re-encrypt sweep). Format break
  STM_UB_VERSION 14 → 15: extent on-disk value's offset-56 slot
  (the always-zero `xxh` field in v13/v14) is repurposed for
  `key_id` (le64); EX_VAL_LEN stays 64. v14 pools fail at
  uberblock version check before the value layer is reached.
  Spec extension: `extent.tla::ExtentRec` gains `key_id ∈ KeyIds`;
  `Write/Overwrite/Truncate` stamp it. `extent.cfg` holds
  `MaxKeyIds=1` to preserve the P7-9 partial-shrink coverage at
  838164 states; new `extent_keyids.cfg` runs MaxKeyIds=2 at the
  pre-P7-9 bound (67304 distinct states; 5s wall) so
  spanning-rotation scenarios — distinct extents under distinct
  key_ids — are realized in TLC. R42 audit:
  0 P0 + 1 P1 + 2 P2 + 5 P3 — P1-1 mount-fail on tampered CURRENT
  + P2-1 send DEK snapshot at init + scrub race-tolerant OK +
  P2-2 wedged/RO guards on sweep/add/rotate + P3-1 spec invariant
  comment + P3-3 super.h docstring + P3-4 helper docstring fixed
  inline; P3-2 docs-with-substantive-commit + P3-5 extent_full.cfg
  deferred per project conventions.**
  Phase 7 pre-work FastCDC `5cb8900` + R27 close `a2ffd38`.
  Pending: CAS / reflinks (Phase 7 §10.1, §10.4);
  repair log persistence; truncate `_locked` atomicity refactor.
- **Tests**: 33 suites × (default + ASan + TSan, serial) green
  (P7-10 grows test_fs 26 → 31 with four new per-dataset DEK
  tests + R42 P2-2 wedged/RO refuse test; test_keyschema_rotate
  15 → 17 with two new root-DEK tests).
  test_sync_multi 42; test_pool 48; test_scrub 34 (30 + 4 P7-6
  replica-walk); test_alloc 32; test_cdc 12; test_dataset 57;
  test_snapshot 41; test_sync 24;
  test_extent_index 51 (32 in-RAM + 6 persist + 4 lookup_by_paddr +
  9 P7-6 multi-replica); test_fs 31 (P7-10: 4 per-dataset DEK
  tests covering rotation-roundtrip, sweep-refuses-with-refs,
  sweep-after-overwrite-drops-ref, unprovisioned-ds-refused;
  R42 P2-2: keyschema-mutators-refuse-on-RO);
  test_send_recv 13 (4 arg validation + 1 full-send roundtrip +
  1 incremental + 1 swap-rejection + 1 equal-extent_txg + 5
  wire/state-machine error paths).
- **Specs**: 20 TLA+ modules clean (23 fixed configs: legacy +
  scrub_beta + scrub_durable + scrub_beta_durable + bptr +
  dataset + snapshot + property + clone + dead_list + extent) +
  24 buggy-demo configs fire as expected
  (snapshot_extent_txg_unbounded_buggy added in P7-8).
- **LOC**: ~32 KLOC across 24 src/ modules (extent module gains
  `extent_index.c` alongside the Phase 4 `extent.c` AEAD wrapper)
  + 28 public headers.

For phase-level status see `docs/phase{2,3,4,5}-status.md`. The
reference below covers the as-built layers in bottom-up order.

## Contents

| File | Layer | Size guide |
|---|---|---|
| [00-overview.md](reference/00-overview.md) | Layer cake + cross-cutting concerns | medium |
| [01-crypto.md](reference/01-crypto.md) | AEAD, KDF, BLAKE3, PQ-hybrid wrap | large |
| [02-block.md](reference/02-block.md) | stm_bdev backends + fault injection | medium |
| [03-btree.md](reference/03-btree.md) | Single-threaded + rwlock + Bw-tree lock-free | large |
| [04-ebr.md](reference/04-ebr.md) | Epoch-based reclamation | small |
| [05-bootstrap-alloc.md](reference/05-bootstrap-alloc.md) | Two-region allocator | large |
| [06-keyschema.md](reference/06-keyschema.md) | Per-dataset key state machine | medium |
| [07-sb-sync.md](reference/07-sb-sync.md) | Uberblock layout + multi-device commit | large |
| [08-pool-redundancy.md](reference/08-pool-redundancy.md) | Roster + mirror + device lifecycle | large |
| [09-scrub.md](reference/09-scrub.md) | Verify-only sweep + state machine | medium |
| [10-specs.md](reference/10-specs.md) | TLA+ spec catalog + SPEC-TO-CODE dictionary | medium |
| [11-glossary.md](reference/11-glossary.md) | Terms, acronyms, invariant names | small |
| [12-dataset.md](reference/12-dataset.md) | Dataset hierarchy + properties + clones | large |
| [13-snapshot.md](reference/13-snapshot.md) | Snapshot index + clone-check hook | medium |
| [14-extent.md](reference/14-extent.md) | Extent index (P7-2 MVP + P7-3 persistence + P7-4 fs/sync COW path) | medium |
| [15-cas.md](reference/15-cas.md) | CAS cold-tier index (P7-CAS, v18+) | large |
| [16-inode.md](reference/16-inode.md) | Inode allocator + index (P8-POSIX-1+1b, v24) | large |
| [17-dirent.md](reference/17-dirent.md) | Dirent index (open-addressing; P8-POSIX-2, v25) | large |
| [18-xattr.md](reference/18-xattr.md) | Xattr index (open-addressing; P8-POSIX-6, v26) | medium |
| [19-locks.md](reference/19-locks.md) | Advisory lock table (P8-POSIX-7d) | small |
| [20-9p.md](reference/20-9p.md) | 9P2000.L filesystem server (P9-9P-1..3 + lib/transport co-spec) | large |
| [21-stratumd.md](reference/21-stratumd.md) | Unix-socket daemon transport (P9-9P-4 + P9-CTL-2c + P9.5-PARALLEL-1) | medium |
| [22-ctl.md](reference/22-ctl.md) | /ctl/ synthetic FS (P9-CTL-1..1e + P9.5-PARALLEL-1) | large |
| [23-9p_client.md](reference/23-9p_client.md) | libstratum-9p — synchronous 9P2000.L client (P9-LIB-1..1d) | medium |
| [24-btree-engine.md](reference/24-btree-engine.md) | Metadata Tree Engine — COW B+tree (Phase 9.6-impl-1b) | large |
| [25-metakey.md](reference/25-metakey.md) | Type-tagged metadata keys for per-dataset trees (Phase 9.7-impl-1a) | small |
| [26-fs-write-path.md](reference/26-fs-write-path.md) | FS write path — flush/coalesce/RMW/extent-overwrite (Stabilization Area A) | medium |
| [27-fs-read-path.md](reference/27-fs-read-path.md) | FS read path — single/multi-extent + buffered overlay (Stabilization Area B) | small |
| [28-bdev-error-recovery.md](reference/28-bdev-error-recovery.md) | I/O-error handling + recovery — bdev re-init, FS wedge contract, dev9p errno (Stabilization Area F) | medium |
| [29-concurrency.md](reference/29-concurrency.md) | Concurrency model — threading, lock hierarchy, EBR/wait-free reads, R171 status, write-scaling (Stabilization Area D) | medium |
| [30-inode-dirent-create.md](reference/30-inode-dirent-create.md) | Inode/dirent create path — allocator (O(1) reuse-gate), dirent open-addressing, inline storage, metadata-region scaling (Stabilization Area S) | medium |
| [31-durability-commit.md](reference/31-durability-commit.md) | Durability + the commit path -- 2-phase COW commit, barrier ordering, four-copy uberblock torn-write defense, the bdev FLUSH (VIRTIO_BLK_F_FLUSH), crash consistency, commit-throughput (Stabilization Area G) | medium |
| [32-decrypted-extent-cache.md](reference/32-decrypted-extent-cache.md) | The #343 decrypted-extent cache (read-path plaintext cache, (paddr,gen)/content_hash keys, invalidation-free) + the crypto/integrity throughput baseline (AEGIS-256/XChaCha20-SIV/BLAKE3/xxh3, the measurement reference) (Stabilization Area E) | medium |
| [33-tree-image.md](reference/33-tree-image.md) | The tree image -- an index in memory and its tree on the disk: touched keys, flush, finalize, abort, the tree written anew over a leaf that does not read | small |

This is a live document — every phase-chunk commit that touches a
subsystem updates the corresponding section in the same PR.

## Document maintenance

When a chunk lands (bug fix, refactor, new module), the author is
responsible for:

1. Updating the relevant reference/NN-*.md section(s).
2. Checking the [Snapshot](#snapshot) figures (tip / phase / test /
   spec counts) still match reality.
3. If the chunk introduces or refutes an invariant, updating
   `10-specs.md`'s SPEC-TO-CODE table.
4. If a new term or acronym enters the lexicon, updating
   `11-glossary.md`.

Reference sections are PR-first like any code change; the audit
policy in `CLAUDE.md` ("spec-first for load-bearing invariants")
extends here: a change to a documented invariant updates the spec
FIRST, then the reference, then the code. If the three disagree,
the spec wins.
