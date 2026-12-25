# 10 — TLA+ spec catalog

## Purpose

Stratum v2's TLA+ spec modules cover every load-bearing
invariant in the implementation. The specs are the **source of
truth** for protocol-level behavior; code is an implementation of
the spec (CLAUDE.md: "spec-first policy"). When the two disagree,
the spec wins.

This chapter is the catalog + SPEC-TO-CODE dictionary. For the
formal pre-PR discipline ("update spec BEFORE code"), see the
policy in `CLAUDE.md`.

Companion: `docs/SPEC-TO-CODE.md` — the long-form mapping (a stub
plus details for sync.tla today; to be expanded alongside this
chapter as specs get wider cross-reference tables).

## Catalog (summary)

| Module | Phase | Bounded scope | Scale (distinct states / depth) | Buggy config? |
|---|---|---|---|---|
| `sync.tla` | 1 | Single-device four-phase commit. | small | — |
| `concurrency.tla` | 2 | MVCC + delta chains + EBR. | readers=2, chain≤2, deltas=3, epochs=3 → 3150 states | — |
| `structural.tla` | 2 | Bε-tree structural ops. | bounded | — |
| `balanced.tla` | 2 | Three-CAS SPLIT protocol. | 65536 states at depth 18 | — |
| `concurrency_mvcc.tla` | 9.8 | Multi-node MVCC root publication + EBR retire ordering for the lock-free metadata path. Headline invariants `RootAlwaysReachable` (the published root's tree intersects no reclaimed nodes — static published-state) + `ReaderObservesCoherentTree` (no reader's pinned view intersects reclaimed — EBR safety lifted to multi-node MVCC). Composes with `concurrency.tla`'s single-node EBR baseline + `balanced.tla`'s 3-step split protocol. | concurrency_mvcc.cfg: 7828 distinct states / 20817 generated (ReaderThreads={r0,r1}, MaxNodes=4, MaxCommits=2, MaxGlobalEpoch=5; init: 2-node tree at root=1 reaching {1,2}). | `concurrency_mvcc_retire_before_publish_buggy.cfg` (fires RootAlwaysReachable — retire without publish; mvcc_root stays + nodes reclaimed), `concurrency_mvcc_immediate_free_buggy.cfg` (fires ReaderObservesCoherentTree — free() direct, skip retire; pinned readers hold reclaimed), `concurrency_mvcc_no_publish_buggy.cfg` (fires RootAlwaysReachable — retire without computing new root) |
| `bepsilon.tla` | 9.8 | Bε message buffer correctness for the lock-free metadata path. A root over one internal node per side (`mid[LEFT]`, `mid[RIGHT]`) over two leaves split by `Sep`, each internal node with a bounded buffer; FlushRoot and FlushMid move messages down in seq order between commits; a Commit with something to commit (an op wrote, or a flush, merge or split dirtied a node, since the last) drains every buffer to the leaves, reading a COLD mid (one holding messages at rest the engine has not read since a mount) too, and an idle one (nothing written, nothing dirty: the engine's idle commit, OPEN-BUGS (bn)) changes nothing, leaving messages an older pool left at rest; OldCommit (the pre-vote-172 rule: flush only a full buffer) and Remount model an older pool reaching the new code; Merge (vote 173) folds the right mid and leaf into the left ones when every buffer above and in them is empty, Split undoes it with the mid's buffer partitioned at Sep, and messages route by key when delivered. Headline invariants `BufferBounded` (len ≤ MaxBufferSize) + `PerKeyNewestWins` (Lookup returns newest matching message OR leaf value) + `FlushPreservesNewestWins` (all buffers empty -> leaf state = from-init replay) + `DrainedAtCommit` (right after a commit that had something to commit no buffer holds a message). Orthogonal to concurrency_mvcc.tla — covers per-node message semantics independent of concurrency. | bepsilon.cfg: 59,976 distinct states / 237,212 generated, depth 13 (Keys={1,2}, Values={a,b}, Sep=2, MaxBufferSize=2, MaxOps=3; 1 s on 8 workers; 2026-12-03, with the idle commit). A one-off wider instance (Values={a,b,c}, MaxBufferSize=3, MaxOps=5): 20,553,880 distinct / 90,355,038 generated, depth 16, clean (161 s on 12 workers; 2026-12-03, with the idle commit). | `bepsilon_flush_reorders_buggy.cfg` (fires PerKeyNewestWins — flush newest-first; older overwrites newer), `bepsilon_flush_drops_buggy.cfg` (fires PerKeyNewestWins — flush silently drops one message), `bepsilon_overflow_buggy.cfg` (fires BufferBounded — append past MaxBufferSize), `bepsilon_commit_partial_buggy.cfg` (fires DrainedAtCommit — commit flushes only a full root buffer, the old rule), `bepsilon_commit_skips_cold_buggy.cfg` (fires DrainedAtCommit — commit drains only mids read since the mount, leaving an older pool's messages at rest), `bepsilon_merge_buffered_buggy.cfg` (fires PerKeyNewestWins — a merge folds in a mid still buffering messages and loses them), `bepsilon_merge_drops_keys_buggy.cfg` (fires PerKeyNewestWins — a merge moves none of the right leaf's entries), `bepsilon_idle_ignores_flush_buggy.cfg` (fires DrainedAtCommit — the idle test looks only at writes, so a commit after a flush that dirtied nodes is skipped with messages still buffered) |
| `merge.tla` | 2 | Three-CAS MERGE (under PurgeSplitOnL). | 65536 states at depth 18 | — |
| `allocator.tla` | 3 | Refcount + deferred-free; unreserve; a send's hold on its blocks. | 26,202,311 distinct states (3 ranges, 3 owners, MaxGen 3) | `allocator_unreserve_after_write_buggy.cfg`, `allocator_send_sweep_ignores_pins_buggy.cfg`, `allocator_send_sweep_ignores_barrier_buggy.cfg`, `allocator_send_barrier_by_free_gen_buggy.cfg`, `allocator_send_free_before_deindex_buggy.cfg` |
| `merkle.tla` | 4 | Per-node Merkle chain. | bounded | — |
| `key_schema.tla` | 7 / TLY-A3 | Per-dataset key state machine + TLY-A3-keyslot mount machine (`wrapper_identity` + mount FSM + `MountResolvesKeyBeforeData`) + TLY-A3-keyslot-wrap UNWRAP-binding: `unwrap_path` tracking + `UnwrapUsesWrapBinding` — a mount that resolves a CORVUS slot sends corvus the same dataset-path binding the slot's WRAP recorded; a mismatch makes corvus reject the envelope → unmountable pool. | Every push: key_schema_small.cfg 1904400 states (Datasets={d0,d1}, MaxKeyId=2, MaxRefs=2: both mutants' bounds). Weekly (HEAVY): key_schema.cfg (MaxKeyId=3) 407151684 states in 12005 s, GitHub 2026-12-15 (tlc-heavy run 49598257624). | `key_schema_mount_serve_before_resolve_buggy.cfg`, `key_schema_unwrap_wrong_path_buggy.cfg` |
| `quorum.tla` | 5 | Multi-device commit + mount-claim; the mount reads the ONLINE devices (vote 153) and picks content from each device's ring slot of the gen it takes (OPEN-BUGS (ah)). | 109,925 states; the larger cfgs state theirs in their HEAVY lines. `quorum_pick_faults.cfg` (four devices, one fault, three commits; RELEASE) has never finished: before OPEN-BUGS (ej) no violation in 13,410,453 distinct states to depth 53, killed after about 35 h with 400,644 queued (each under the dead-slot VIEW and SYMMETRY) | `quorum_buggy.cfg`, `quorum_mount_buggy.cfg`, `quorum_pick_buggy.cfg`, `quorum_ring_buggy.cfg`, `quorum_hidden_buggy.cfg`, `quorum_intact_buggy.cfg` |
| `ubcopies.tla` | 5 | A slot's four copies on two, three and five devices: the order a commit and an open write them in, a power loss or a kill at any flush, a commit tried again, and one bad device: torn a lap of the ring ago, failing a write or a flush, out of a session or gone for good; and the order an open goes through the devices in (OPEN-BUGS (eq), (ew)). | 7,952; two devices 3,461, five 60,709, one bad device 736,762 | `ubcopies_{final_whole,claim_whole,res_whole,same_half,cache,order,keep}_buggy.cfg` |
| `roster.tla` | 5 | Roster changes, one device added or removed per commit, across a crash, and the pool to open from any set of devices: the pick (PreferOwn), the scan's answer (newest accepted roster, the tie rule, the acknamed poison, the handle bound) and the plain open's check (vote 164; OPEN-BUGS (s), (aq), (as), (aw)). | A HEAVY cfg states its time and states in its HEAVY line, from the run that measured it; every push runs the others. The RELEASE cfgs (`roster_dead_back`, `roster_dead5`, `roster_4p1`, `roster_4p1_noj`) have not finished: no violation to a cap, nor in simulation. Without the joint ack (one device per change) `roster_rm_noj`, `roster_rm4_noj` and `roster_rmadd_noj` hold; one device added to three cannot test it, for the new device holds the final before it is checked, so three of the four holding means two of the three old ones do. `roster_rm_ack`'s case needs five devices. | `roster_today_buggy`, `roster_rm_today_buggy`, `roster_rm_code`, `roster_q1ack_buggy`, `roster_k2_buggy`, `roster_oldfirst_buggy`, `roster_oldscan_buggy`, `roster_strict_tie_buggy`, `roster_nopoison_buggy`, `roster_plain_buggy`, `roster_named_buggy`, `roster_largest_buggy`, `roster_preferown_rmtoday_buggy`, `roster_leaverfirst_buggy`, `roster_leaverfirst_noj_buggy`; votes 165 and 166: `roster_noident_buggy`, `roster_stall_buggy`, `roster_swap_ubplace_buggy`; the dead open: `roster_dead_nolevel_buggy`, `roster_dead_uncounted_buggy`, `roster_dead_ownx_buggy`; witnesses that must fail: `roster_dead_reach`, `roster_dead_back_reach` |
| `metadata_nonce.tla` | 5 | Per-device paddr-stamping for nonces. | 51939 states | `metadata_nonce_buggy.cfg` |
| `device_lifecycle.tla` | 5 | Roster state machine (add/remove/fail/rejoin). | large cfg: 10.6M states at depth 21 | `device_lifecycle_buggy.cfg` |
| `evac.tla` | 5 | Per-block evacuation atomicity; no evacuation left with no step (a remove waits while one runs). | 13 states, depth 5 | `evac_buggy.cfg`, `evac_remove_no_drain_buggy.cfg`, `evac_remove_during_evac_buggy.cfg` |
| `tree_image.tla` | 9 | The tree on the disk of an index that lives in memory (`33-tree-image.md`): touched keys, a flush that fails or meets a leaf that does not read, finalize, abort, a device left out, power lost between any two steps. Cover; a mount finds what the last commit with a quorum was flushed from; no node leaks; a damaged leaf stops no commit. | 2,155,733 states (17 s, one worker) | nine, one a way to forget: `tree_image_{abort,failed_flush,finalize,left_out,rebuild}_forgets_buggy`, `_failed_flush_keeps_buggy`, `_no_rebuild_buggy`, `_no_touch_buggy`, `_silent_touch_buggy` |
| `tree_image_retry.tla` | 5 | A commit that failed, tried again at the same generation, as one image sees it (`33-tree-image.md`, 33.3): places that go round, writes a failed barrier lost, a failure before the image was asked, after it, at the barrier, at the final, power lost between any two steps. The tree of every final begun reads; a retry with nothing changed writes the same final; no place is sealed twice under one generation. | 1,851,358 states (49 s, two workers) | five: `tree_image_retry_{drop,unasked}_buggy` (a second content at one generation), `_early_keep_buggy`, `_stale_buggy`, `_same_gen_buggy` |
| `scrub.tla` | 5 | Scrub state machine + β cb-classification + γ durable cursor. | small (each of α + β + γ configs; γ adds durable shadow + Persist/Crash/Mount) | `scrub_buggy.cfg` |
| `bptr.tla` | 6 | Production scrub β cb protocol — replica-walk + csum-gate + rewrite-bad + verify-writeback + log. | 29 states, depth 8 (NReplicas=3) | `bptr_accept_corrupt_buggy.cfg`, `bptr_no_verify_writeback_buggy.cfg` |
| `dataset.tla` | 6 | Pool-wide dataset hierarchy — forest structure + atomic create/destroy/rename/move + sibling-name uniqueness + id monotonicity + birth-txg. | 43 states, depth 7 (MaxDatasets=3, 2 names) | `dataset_cycles_buggy.cfg`, `dataset_dup_name_buggy.cfg`, `dataset_destroy_non_leaf_buggy.cfg` |
| `snapshot.tla` | 6 / TLY-A5 | Snapshot lifecycle — O(1) atomic create + birth-txg ordering + chain integrity + holds prevent delete. P7-8 added separate `sync_gen` counter + `snap_extent_txg` capture so send/recv's incremental gen filter aligns with extent.gen. TLY-A5 added the rollback compromise marker — `snap_compromised` flag + Mark/Unmark/Rollback actions + `RollbackBlockedIffCompromised` (rollback admission gate only; mechanism deferred to Phase 9.7). Block-level dead-list deferred. | 3975 states, depth 12 (MaxSnaps=3, MaxTxg=5) — pre-TLY-A5 | `snapshot_delete_held_buggy.cfg`, `snapshot_chain_disorder_buggy.cfg`, `snapshot_extent_txg_unbounded_buggy.cfg` (P7-8), `snapshot_rollback_skip_consult_buggy.cfg` (TLY-A5) |
| `property.tla` | 6 | Per-dataset property inheritance — local override / inheritable walk / non-inheritable + immutable-at-create. | 1040 states, depth 11 (MaxDatasets=2, 3 props, 2 values) | `property_inherit_non_inh_buggy.cfg`, `property_mutate_immutable_buggy.cfg` |
| `clone.tla` | 6 | Clone (writable snapshot) lifecycle — clone-from-snap + snap-with-clones-undeletable + promote-breaks-dependency. | 161 states, depth 11 (MaxDatasets=3, MaxSnaps=2) | `clone_delete_snap_with_clones_buggy.cfg` |
| `dead_tree.tla` | votes 53, 55 | What only snapshots name, as one tree whose entries never move: a snapshot taken as number s names a dropped block iff `born < s <= died`. Drops, deletes that only mark, a collector that frees death by death in later commits, rollbacks. `NothingHeldIsFree`, `EntrySaysWho`, `OneOwner`, `NothingLost`, `NothingKept`, `ViewIsWhole`. | 3080458 distinct states (MaxBlocks=3, MaxSnaps=4) | `dead_tree_drop_frees_held_buggy.cfg`, `dead_tree_drop_forgets_buggy.cfg`, `dead_tree_delete_frees_list_buggy.cfg`, `dead_tree_delete_owes_nothing_buggy.cfg`, `dead_tree_collect_one_gap_buggy.cfg`, `dead_tree_collect_leaves_some_buggy.cfg`, `dead_tree_collect_stops_at_own_buggy.cfg`, `dead_tree_rollback_keeps_entry_buggy.cfg`, `dead_tree_rollback_forgets_new_buggy.cfg` |
| `clone_refs.tla` | snapshot lists | The allocator count of a block shared by an origin, its snapshots and a clone: inherited records hold no count, a clone's reflink does and may be the last. |
| `cold_rollback.tla` | snapshot lists | How a rollback pays for cold records, which one hash may name many of: entries that count, the old tree against the view as multisets of identity (hash and gens, wherever COLLAPSE or INSERT moved a record), and what died since the capture by its birth. `Counted` is exact: a reference for every live record and every one an entry counts, and no other. Buggy: walks from the last committed root, partner by key, partner by hash, an entry that does not count, the view's own entries given back. |
| `extent.tla` | 7 | Per-(dataset, ino) extent layout — Write / Overwrite / Truncate / DeleteFile / AdvanceTxg + Reflink (P7-16) + no-overlap-within-ino + length-positive + birth-txg-bound + paddr-freshness + replica sets per extent (P7-6) + Truncate partial-shrink under fresh replicas (P7-9) + key_id stamp on every extent (P7-10) + origin triple per extent + SharedReplicasAreCohabit + OriginConsistentInBounds (P7-16). | Every push: extent_small.cfg 39050 states (MaxDatasets=1, MaxInos=2, MaxFileBlocks=2, MaxPaddrs=4, MaxTxg=1, MaxReplicasPerExtent=2, MaxKeyIds=1, DisableReflink=TRUE: the four no-reflink mutants' bounds); extent_keyids_small.cfg 261416 (the same with MaxKeyIds=2); extent_reflink.cfg 235696 (MaxDatasets=2, MaxFileBlocks=1, MaxPaddrs=3, reflink on: the rotates mutant's bounds); extent_reflink_blocks.cfg 231334 (MaxDatasets=1, MaxFileBlocks=2, MaxPaddrs=3, reflink on); extent_keyids_reflink.cfg 1327624 (that with MaxKeyIds=2). Weekly (HEAVY), GitHub 2026-12-15, tlc-heavy run 49598257624: extent.cfg 16659884 states in 2799 s (MaxFileBlocks=3, MaxPaddrs=5, MaxKeyIds=1, DisableReflink=TRUE; P7-9 partial-shrink coverage); extent_keyids.cfg 16793912 in 2814 s (MaxDatasets=1, MaxFileBlocks=2, MaxPaddrs=4, MaxKeyIds=2, DisableReflink=FALSE; P7-10 spanning rotation x P7-16 reflink, link_gen included). | `extent_overlap_buggy.cfg`, `extent_zero_length_buggy.cfg`, `extent_overwrite_forgets_drop_buggy.cfg`, `extent_replica_collision_buggy.cfg`, `extent_reflink_rotates_origin_buggy.cfg` (P7-16) |
| `cas.tla` | 10 | Content-addressed cold-tier index lifecycle (P7-CAS / NOVEL #3) — WriteHot / MigrateToCold / ChunkedMigrateToColdK2 (P7-CAS-4b) / RehydrateOnWrite / DeleteFile / GC (P7-CAS-4 reorder: atomic remove-and-mark-freed) / BuggyGcOldOrderFreePaddrs + BuggyGcOldOrderTryRemove (P7-CAS-4) / AdvanceTxg + RefcountConsistent + NoDanglingColdRef + HotColdReplicasDisjoint + CASReplicasDisjoint + NoOverlapWithinIno + LengthPositive + BirthTxgBound + PaddrFreshness + CASIndexUnique + LiveCASEntriesNotFreed (P7-CAS-4: live cas entries' replicas don't overlap freed_paddrs, modulo the `gc_in_flight` in-flight-GC tolerance). P7-CAS-4b also closed a pre-existing clamp/invariant inconsistency in MigrateToCold's CAS-hit branch via new `EntryAt(h).refcount < MaxRef` precondition. | cas.cfg: 3.23M states, depth 10 / ~5:33 wall (MaxDatasets=2, MaxInos=2, MaxFileBlocks=2, MaxPaddrs=4, MaxHashes=2, MaxTxg=2, MaxReplicasPerEntry=1, MaxKeyIds=1, MaxRef=4). | `cas_migrate_forgets_refbump_buggy.cfg`, `cas_migrate_without_drop_buggy.cfg`, `cas_gc_race_buggy.cfg`, `cas_rehydrate_no_deref_buggy.cfg`, `cas_delete_forgets_deref_buggy.cfg`, `cas_migrate_reuses_hot_paddr_buggy.cfg`, `cas_gc_old_order_silent_skip_buggy.cfg` (P7-CAS-4) |
| `namespace.tla` | 9 | Per-connection 9P namespaces (P8-NS-1 / NOVEL #8 + P9-9P-2c multi-bind atomicity) — Attach / Detach / Bind / Unbind / ObserveLookup + StartBatch / ApplyNextInBatch / CommitBatch / AbortBatch. Cross-connection mutation isolation: bindings table for connection c only mutates via c's OWN actions (BindingsMatchAuthored). Cross-connection observation isolation: every captured Lookup observation matches the connection's own bindings at observation time (LookupReflectsOwnBindings). Detach clears bindings (DetachClears). Bind cap bounded (BindCapBound). **P9-9P-2c** adds a multi-bind state machine modeling the impl's apply_attach_spec semantics — `EnableMultiBind`-gated action set with snapshot/restore atomicity-on-failure semantics. Two new buggy variants enumerate the canonical rollback failure modes: BuggyMultiBindNoRollback (abort doesn't restore bindings) + BuggyMultiBindTruncateOnly (abort restores only paths that were NONE pre-batch — directly models R93 P2-1). | namespace.cfg: 73984 distinct states / depth 17 (Connections={c1,c2}, Paths={p_root,p_home}, Sources=3, MaxBindsPerConn=2, EnableMultiBind=FALSE — preserved). namespace_multi_bind.cfg: 12560 distinct states / depth 12 (Connections={c1}, EnableMultiBind=TRUE; healthy multi-bind lifecycle). | `namespace_global_bindings_buggy.cfg`, `namespace_detach_leaks_buggy.cfg`, `namespace_unbind_crosstalk_buggy.cfg`, `namespace_lookup_crosstalk_buggy.cfg`, `namespace_multi_bind_no_rollback_buggy.cfg` (depth 7; AbortBatch leaves bindings while authored reverts — fires BindingsMatchAuthored), `namespace_multi_bind_truncate_only_buggy.cfg` (depth 7; AbortBatch restores only NONE-snapshot paths, leaving in-place REPLACE — fires BindingsMatchAuthored on REPLACE'd entries; models R93 P2-1) |
| `inode.tla` | 8 | Inode allocator state machine (P8-POSIX-1 / ARCH §11.3.2) + nlink (P8-POSIX-3) + inline-data layout (P8-POSIX-5 / ARCH §11.3.3) — AllocFresh / AllocReused / Free across an Inos space with per-ino state ∈ {NEVER_USED, ALLOCATED, FREED} + monotonic generation counter. Headline invariant TupleUniqueAllTime: every (ino, gen) tuple appearing in the audit history is unique across the full execution — the foundation for stale-fid detection in 9P (ARCH §11.3.2), per-file derived keys (§7.3.3), and NFS file handles. GenMonotonicAcrossAllocations / AllocatedReflectedInHistory / LinkedAllocatedHasPositiveNlink / FreedHasZeroNlink. **P8-POSIX-5** adds `data_kind` (NONE/INLINE/EXTENT) + `data_len` + `ever_extent` (one-way latch) shadow vars gated by `EnableInlineDataModel`; 5 new actions (WriteInline / TransitionToExtent / WriteExtent / TruncateInline / TruncateExtent); 3 new invariants — `DataKindMatchesState` (NONE iff non-ALLOCATED), `InlineLenBounded` (data_kind=INLINE ⇒ data_len ≤ MaxInline), `OneWayInlineToExtent` (ever_extent=TRUE ⇒ data_kind=EXTENT). **Vote 186 (OPEN-BUGS (bw))**: `EnableRetireModel` adds a RETIRED state and an explicit `next_ino` (`AllocFreshNext`; `Remount` re-derives it as one past the highest record and clears the floors): a FREED record below the highest may be retired (`Retire`), the highest stays FREED; `BuggyRetireMax` retires the highest too → `TupleUniqueAllTime` after a Remount. A rollback's floors take the records (`RecFloor`) and the retired floors each `Retire` raises; with rollback on, `Remount` is off (a handle does not survive a rollback and remount); `BuggyRollbackIgnoresRetiredGen` / `...Cvers` take that floor from the records alone → a retired ino's gen (resp. cvers) stamped again. **Votes 189, 190**: a retire attempt keeps the record (`KeepFreed`, history var `kept`) while the dataset holds no more FREED records than `ReserveNow` = `Min(FreedReserve, live \div ReserveDiv)` at any next_ino, else `Retire` deletes it (a kept record is not attempted again for itself, but `Retire` takes it while the dataset holds more FREED records than its share: the surplus a later free retires, C's `fs_retire_surplus_locked`, round 4 P2-1; every healthy count stayed the same, because those retires reach only states other orders reach, and an invariant that no kept record is ever retirable is violated in 7 states, so the transition is live); `AllocFreshNext` issues nothing above `InoMax`; invariants `InoInRange` (no ino above InoMax) and `ReserveBounded` (|kept| <= Min(FreedReserve, peak_live \div ReserveDiv), `peak_live` the most inodes ever ALLOCATED); `BuggyFreshPastInoMax` → InoInRange, `BuggyFlatReserve` (reserve = FreedReserve whatever is live) → ReserveBounded, `BuggyUncappedReserve` (the live share alone, no cap) → ReserveBounded. The surplus's purpose is a liveness property (round 5 P3-2): `FairSpec` adds weak fairness on `Retire` (with `ReserveTrack`, as Next has it), and `ReserveDrains` says FREED records below the highest (`Retirable`) beyond `ReserveNow` always come down to it; `BuggyNoSurplus` (a kept record is never retired, the shape before the surplus) → ReserveDrains. C's one surplus per free and its cursor are not modelled. **Anonymous inodes and T0.28**: `AllocAnon` / `Materialize` / `FreeAnon`, and `UnlinkOpen`, the last name's unlink of an inode somebody has open: ALLOCATED stays, nlink 0, unlinked (the shadow of the ORPHAN flag); who holds it is `fid.tla`'s open model. `Doom` (on with `Dooms <- DoomsOn`): a step of a free (`free_steps.tla`) raises the generation, past the floor a rollback left; `DoomGenPlain`, one more and no floor, → `TupleUniqueAllTime`. | inode_retire.cfg: 24,305 distinct states (Inos={1,2,3}, the cvers model on; healthy); inode_retire_max_buggy.cfg fires TupleUniqueAllTime. inode_retire_rollback.cfg: 525,511 distinct states (Inos={1,2,3}, MaxGen=2, MaxCvers=1, retire and rollback in one mount; healthy); inode_retire_rollback_gen.cfg: 176,773 (Inos={1,2}, MaxGen=2, MaxCvers=2, so a reuse after the rollback is possible and only the gen fold stops it; healthy); inode_retire_rollback_ignores_retired_gen_buggy.cfg fires TupleUniqueAllTime (CversUniqueAllTime holds), inode_retire_rollback_ignores_retired_cvers_buggy.cfg fires CversUniqueAllTime. inode_retire_reserve.cfg: 135,881 distinct states (Inos={1,2,3,4}, FreedReserve=3, ReserveDiv=2: the live share binds before the cap; healthy); inode_retire_flat_reserve_buggy.cfg fires ReserveBounded only. inode_retire_reserve_cap.cfg: 138,262 distinct states / depth 21 (FreedReserve=1, ReserveDiv=1: the cap binds before the share; healthy); inode_retire_uncapped_reserve_buggy.cfg fires ReserveBounded only. inode_retire_reserve_drains.cfg: the cap cfg under FairSpec with PROPERTY ReserveDrains, 138,262 distinct states / depth 21, the cap cfg's (healthy); inode_retire_no_surplus_buggy.cfg violates ReserveDrains. inode_orphan.cfg: 1,017 distinct states (the anonymous and the unlinked-while-open inode; healthy). inode_doom.cfg: 987 distinct states (Inos={i1}, MaxGen=4, a step's raise beside rollbacks; healthy). inode_ino_max.cfg: 2,840,243 (Inos=1..6, InoMax=5, MaxGen=1; healthy); inode_fresh_past_max_buggy.cfg fires InoInRange. The retire cfgs' counts include the kept/peak_live history; the cfgs without the retire model are unchanged. inode.cfg: 2.96M distinct states / depth 25 (Inos={i1,i2,i3}, MaxGen=3, MaxNlink=2; data-kind tracking gated OFF). inode_inline.cfg: 9 distinct states (Inos={i1}, MaxGen=1, MaxFileLen=3, MaxInline=1; full data_kind transition coverage). inode_rollback.cfg: 1,601,448 distinct states (Inos={i1,i2}, MaxGen=2, MaxNlink=1, MaxCvers=3; the cvers model on; TakeSnapshot / Rollback with the gen and cvers floors, history kept across the rollback). | `inode_reuse_no_gen_bump_buggy.cfg`, `inode_double_allocate_buggy.cfg`, `inode_unlink_leaves_zero_nlink_buggy.cfg` (P8-POSIX-3), `inode_truncate_reinlines_buggy.cfg` (P8-POSIX-5; reverts to INLINE on TruncateExtent — fires OneWayInlineToExtent), `inode_inline_write_spills_buggy.cfg` (P8-POSIX-5; data_len > MaxInline without transitioning — fires InlineLenBounded), `inode_rollback_no_gen_floor_buggy.cfg` (a rollback that leaves gen_floor alone — a reuse after it re-issues a discarded (ino, gen): fires TupleUniqueAllTime), `inode_rollback_no_cvers_floor_buggy.cfg` (cvers_floor left alone — fires CversUniqueAllTime), `inode_rollback_rewinds_next_ino_buggy.cfg` (AllocFresh re-issues an ino only the discarded state used — fires TupleUniqueAllTime), `inode_doom_no_floor_buggy.cfg` (a step's raise that ignores gen_floor — fires TupleUniqueAllTime) |
| `dirent.tla` | 8 | Directory entry layer — open-addressing chain integrity + readdir cursor stability (P8-POSIX-2 + P8-POSIX-4 / ARCH §11.4). Models per-dir slot table keyed by `(dir_ino, STM_KEY_DIRENT, fnv1a(name) + probe_offset)` per ARCH §11.4.1. **Write-side** (P8-POSIX-2): three chain-integrity rules — (1) Unlink deletes its record when a forward walk meets EMPTY first and leaves a TOMBSTONE (not EMPTY) otherwise, so colliding names at higher probe indices stay reachable, and trims after its delete the tombstones that leaves dead (vote 186: `NoDeadTombstone`; `UnlinkFail` under `EnableUnlinkFailModel`; buggy `unlink_keeps_dead_tombstone` / `trim_when_guarded` / `trim_before_delete`; `dirent_collide3` puts three names on one chain); (2) Create locates the install slot via a full chain walk (not blind write at `Hash(name)`); (3) Lookup skips TOMBSTONE slots (not treated as EMPTY). Headline invariant LookupAgreesWithLinks. SlotsAgreeWithLinks. NoDuplicateRecord. **Read-side** (P8-POSIX-4): readdir cursor stability — `iter[d]` cursor + `emit_log[d]` sequence + `iter_active[d]` flag; ReaddirReset / ReaddirStep / ReaddirEnd actions; Create/Unlink gated on `~iter_active[d]` (stable-iteration model). Four readdir invariants: ReaddirNoTombstoneEmitted (tombstones never surfaced as records); ReaddirNoDuplicateProbeInLog (cursor strictly advances → same probe never re-emitted within iter); ReaddirCursorMonotonicEmits (emit_log entries strictly increasing in probe); ReaddirCompleteAtEnd (when iter_active AND iter=MaxProbe, every live record's probe is in emit_log). **Whiteouts** (gated `EnableWhiteoutModel`): `Whiteout` turns a live record into a WHITEOUT slot and adds the name to the oracle `whited`; Create installs at the name's own whiteout wherever it sits (`InstallSlot`), else the first EMPTY/TOMBSTONE, and takes the name out of `whited`; WhiteoutSlotShape, WhiteoutsAgreeWithOracle (the whiteout slots name exactly `whited`), ReaddirEmitsWhiteoutsAtEnd. **Failed swap** (gated `EnableSwapFailModel`): `SwapFail` -- a swap whose second slot write fails leaves the slots as they were (the first put back) or the half swap with `torn` set, after which no action runs (the caller wedges); `IndexFaithfulUnlessTorn` = LookupAgreesWithLinks /\ SlotsAgreeWithLinks unless torn. | dirent.cfg: 241,017 distinct states / depth 18; dirent_whiteout.cfg: 727,255 / depth 24; dirent_swap_fail.cfg: 973,961 / depth 18 (Dirs={d1}, Names={"n_a","n_b","n_c"}, Inos={ino_1,ino_2}, MaxGen=1, MaxProbe=3, Hash colliding n_a + n_b at slot 0 / n_c at slot 1) — was 581/7 pre-readdir extension. | `dirent_unlink_uses_empty_buggy.cfg` (96 states), `dirent_create_overwrites_no_probe_buggy.cfg` (15 states), `dirent_lookup_stops_on_tombstone_buggy.cfg` (98 states), `dirent_readdir_includes_tombstones_buggy.cfg` (547 states), `dirent_readdir_no_cursor_advance_buggy.cfg` (548 states), `dirent_readdir_skips_live_record_buggy.cfg` (1113 states), `dirent_swap_half_unreported_buggy.cfg` (fires IndexFaithfulUnlessTorn in 3 steps), `dirent_whiteout_drops_name_buggy.cfg` (fires WhiteoutsAgreeWithOracle in 3 steps), `dirent_lookup_returns_record_on_whiteout_buggy.cfg`, `dirent_create_leaves_own_whiteout_buggy.cfg` (fires WhiteoutsAgreeWithOracle + WhiteoutSlotShape in 6 steps), `dirent_create_past_last_buggy.cfg` (fires ReaddirCompleteAtEnd; `dirent_last_probe.cfg` is its clean base) |
| `xattr.tla` | 8 | Extended attribute layer — open-addressing chain integrity (P8-POSIX-6 / ARCH §11.5). Structurally isomorphic to dirent.tla's write-side — only renamed Set/Remove (POSIX vocabulary) and rooted at `ino` instead of `dir_ino`. Three chain-integrity rules — same shape as dirent: (1) Remove deletes or leaves a TOMBSTONE by dirent's rule, so colliding names at higher probe indices stay reachable, and trims the tombstones its delete leaves dead (vote 186: `NoDeadTombstone`, `RemoveFail`, the same three buggy cfgs, `xattr_collide3`); (2) Set locates the install slot via a full chain walk (not blind write at `Hash(name)`); (3) Lookup skips TOMBSTONE slots. Headline invariant LookupAgreesWithPairs (where `pairs` is the abstract oracle: the set of currently-set (name, value) pairs). SlotsAgreeWithPairs. NoDuplicateRecord. **Why a separate module** instead of reusing dirent.tla via parametric CONSTANTS: (a) audit-trigger surface boundary — `src/xattr/` is a fresh module with its own audit-list entry; (b) value-shape constraints differ (xattr values carry opaque bytes; dirent values carry child triple); (c) POSIX namespace gating (`user.` / `system.` / `security.` / `trusted.`) is colocated as fs.c-layer policy. **No spec extension required for substantive** — `xattr.tla` covers the open-addressing state machine; persistence composes via `btree_store`. listxattr cursor stability deferred (analog of P8-POSIX-4's readdir extension to dirent.tla; would land at a future P8-POSIX-6b chunk if xfstests reveals a need). | xattr.cfg: 133 distinct states / 543 generated, depth small (Inos={i1}, Names={"n_a","n_b","n_c"}, Values={v1,v2}, MaxProbe=3, Hash colliding n_a+n_b at slot 0 / n_c at slot 1). | `xattr_unlink_uses_empty_buggy.cfg` (26 states), `xattr_create_overwrites_no_probe_buggy.cfg` (8 states), `xattr_lookup_stops_on_tombstone_buggy.cfg` (28 states) |
| `locks.tla` | 8 | Per-inode advisory lock table (P8-POSIX-7d / ARCH section 11.8; POSIX byte ranges) -- Acquire / Release / ReleaseOwner across `Inos x Owners` with a byte-range overlap predicate. Acquire is non-blocking (refused iff another owner's lock conflicts, the stm_fs_lock STM_EAGAIN primitive; the client retries, 9P2000.L) and REPLACES what its owner held over its range, keeping the pieces of a record it cuts (`CutOut` / `Pieces`): an upgrade, a downgrade or a split. Release trims and splits the owner's records the same way. Invariants: `NoConflictingLocks` (two locks conflict iff they overlap in the same ino, have different owners and at least one is EXCLUSIVE; never both held), `ExclusiveExcludesDifferentOwner`, `OwnLocksNeverRefuse`, `DifferentInosNeverInteract` and `OwnRecordsDisjoint` (one owner's records never overlap). The action property `HeldBytesExact` (replacing `DropsAreReleases`) judges every step at byte level, reading the history variable `last`: after an Acquire the owner holds exactly the asked type on every byte of the range, after a Release nothing there, after a ReleaseOwner nothing anywhere, and every other (ino, owner, byte) holds what it held. No deadlock detection (a waiting client never gets EDEADLK). | locks.cfg: 2,355 distinct states (Inos={i1}, Owners={o1,o2}, MaxOff=2: nesting, partial and abutting ranges). locks_two_inos.cfg: 10,531 distinct (Inos={i1,i2}, MaxOff=1). Both measured 2026-10-29; both fell from the stacking table's 49,152 and 20,992, since an owner's records no longer pile up over one range. An inode is one incarnation: the impl keys records by (dataset_id, ino, si_gen). The earlier bound (two inos, MaxOff=4) never finished (16.6M distinct at 10 minutes, queue growing). | Acquire's buggy variants change only its check (`AcquireRefuses`) and the invariants judge by the healthy `Conflicts`: `locks_owner_check_missing_buggy.cfg` fires `OwnLocksNeverRefuse` (runtime twin test_locks's `locks_same_owner_overlapping_admitted`); `locks_shared_excl_granted_buggy.cfg` fires `NoConflictingLocks`; `locks_ino_blind_buggy.cfg` fires `DifferentInosNeverInteract` (runtime twin `locks_acquire_different_inos_admitted`). `locks_acquire_stacks_buggy.cfg` (Acquire adds its record beside the owner's overlapping ones, the earlier table) fires `OwnRecordsDisjoint` in 2 steps, an exclusive then a shared lock of one owner over one byte: SQLite's EXCLUSIVE-to-SHARED downgrade; runtime twins `locks_downgrade_admits_other_readers` and `locks_sqlite_lock_sequence`. Four change Release, which no invariant can see (a removal never makes a conflict), and fire `HeldBytesExact`: `locks_release_owner_blind_buggy.cfg` (one owner's unlock frees another's lock), `locks_release_ino_blind_buggy.cfg` (the owner's range on every inode), `locks_release_drops_nothing_buggy.cfg` (an unlock leaves the lock held) and `locks_release_exact_only_buggy.cfg` (only a record with exactly the unlock's range goes, the earlier table: SQLite's one two-byte unlock of PENDING and RESERVED); runtime twins `locks_release_drops_only_its_owners_lock_there` and `locks_release_trims_and_splits`. The impl's Release matches without the gen, which only the table's bounds can observe (19-locks, Incarnations). |
| `fid.tla` | 9 | 9P fid lifecycle (P9-9P-0 / ARCH §10.3 + §11.3.2 stale-fid detection / ROADMAP §12.1). Models the per-connection fid table state machine: Attach / Walk / IOSuccess / IOReject / Clunk / Detach + Free / ReuseAlloc on the inode side. Composes against `inode.tla`'s TupleUniqueAllTime invariant — the spec ASSUMES `(ino, gen)` tuple-uniqueness as a contract (gen strictly increases on ReuseAlloc) and uses it to pin the runtime gate. Headline invariant `IOOnlyAgainstCurrentGen` (BICONDITIONAL): every recorded IO observation has `observed_ok = (cached_gen = current_gen ∧ alive)` AT THE MOMENT OF OBSERVATION — catches BOTH false-positive IOSuccess (confused-deputy attack) AND false-negative IOReject (DoS class). Companion `WalkBindsWithCurrentGen` (every Walk/Attach binds with cached_at_bind = current_at_bind), `ClunkClears` + `DetachClears` (connection-hygiene). audit_io / audit_walk / pending_clear shadows capture the relevant observations atomically so invariants are stable per-record checks. **T0.28 (vote 69)**, gated by `EnableOpenModel`: an open fid holds its inode over every connection, an unlink decides before it writes (`UnlinkDecide`, `UnlinkCommit`), the last clunk or a sweep frees an orphan, a crash drops the opens (section below); `OpenFidKeepsInode` and `OrphanHeldOrLeft`. Out of scope: Twalk multi-component partial-resolution semantics (wire-level invariant; the per-component composition assumes the impl atomically commits OR aborts the entire multi-component walk — partial-bind violation is impl-level, not modelable in the per-component spec); per-connection namespace composition (lives in namespace.tla); lock-release-on-clunk (composes against locks.tla's ReleaseOwner). | fid.cfg: 1.35M distinct states / depth 19 / 14s wall (Connections={c1,c2}, Fids={f1,f2}, Inos={i_root,i_other}, RootIno=i_root, MaxGen=2); the open model off, its count unchanged. fid_open.cfg: 722,969 distinct states (two connections, two fids each, two files beside the root, MaxGen=2; the open model on; healthy). | `fid_io_skips_gen_check_buggy.cfg` (depth 7; IOSuccess admits stale-gen or dead-ino bindings — fires IOOnlyAgainstCurrentGen via either gen-mismatch or alive=FALSE chain), `fid_walk_snapshots_stale_gen_buggy.cfg` (depth 5; Walk binds cached_gen=0 instead of current_gen — fires WalkBindsWithCurrentGen on the audit_walk record), `fid_clunk_leaks_buggy.cfg` (depth 4; Clunk sets pending_clear but leaks the fid — fires ClunkClears), `fid_detach_leaks_buggy.cfg` (depth 4; Detach drops attached but leaks the fid table — fires DetachClears), `fid_io_reject_false_alarm_buggy.cfg` (R91 P2-2; depth 5; IOReject admits cached=current /\ alive — false-negative ESTALE DoS class — fires IOOnlyAgainstCurrentGen via the symmetric direction of the biconditional). The open model's nine: `fid_open_unlink_frees_buggy.cfg` (the shape before T0.28), `fid_open_per_connection_buggy.cfg`, `fid_open_trusts_look_buggy.cfg`, `fid_open_create_late_buggy.cfg`, `fid_open_sweep_blind_buggy.cfg` fire OpenFidKeepsInode; `fid_open_clunk_leaks_buggy.cfg`, `fid_open_detach_leaks_buggy.cfg`, `fid_open_no_recheck_buggy.cfg`, `fid_open_crash_forgets_buggy.cfg` fire OrphanHeldOrLeft |
| `left_list.tla` | T0.28 | The list a dataset's sweeps of left orphans work from (reference/16, "What a crash leaves"; section below): its two parts of `Cap` entries, the scan that goes on and the one from the start, orphans no free takes, ones somebody has open, closes that list one late, a sweep that ends after `Bound` that stay. `NoneForgotten`, `TriesOnce`, `ScansFew`, `FullTriesAll`; liveness `AllThatCanGo`. | left_list.cfg: 6,947,961 distinct states (N=4, Cap=2, Bound=2; healthy). left_list_live.cfg: 154,046 (N=3, Cap=1, Bound=1, with the liveness; healthy). | `left_list_scan_waits_buggy.cfg` fires AllThatCanGo, `left_list_forgets_buggy.cfg` NoneForgotten, `left_list_offers_again_buggy.cfg` and `left_list_scans_on_buggy.cfg` TriesOnce, `left_list_scan_first_buggy.cfg` ScansFew, `left_list_no_second_scan_buggy.cfg`, `left_list_one_scan_buggy.cfg`, `left_list_close_late_buggy.cfg`, `left_list_counts_held_buggy.cfg` and `left_list_head_only_buggy.cfg` FullTriesAll |
| `left_two.tla` | T0.28 | Sweeps of left orphans beside each other (reference/16, "What a crash leaves"; section below): refused ops' full sweeps and small ones, what each has in hand, what a free that failed says to whom, and the counter an op asks before it answers. `AnswersTrue`, `NoneForgotten`. | left_two.cfg: 1,683,645 distinct states (three sweeps, two orphans, under symmetry; healthy). | eight, each fires AnswersTrue: `left_two_gone_early_buggy.cfg`, `left_two_no_hands_buggy.cfg`, `left_two_upto_buggy.cfg`, `left_two_no_counter_buggy.cfg`, `left_two_read_after_buggy.cfg`, `left_two_gone_quiet_buggy.cfg`, `left_two_later_ticks_buggy.cfg`, `left_two_settle_tick_buggy.cfg` |
| `admit_room.tla` | 9 | What a refused op's "no room" rests on (reference/31, "Refusal and the pressure commit"; section below): ops and a migrate that share an epoch's room, the commit a refused one makes, and who is admitted after it. `AnswersTrue`, `ClaimStands`, `Ends`. | admit_room.cfg: 27,642 distinct states (three ops and a migrate); admit_room_live.cfg: 2,784 (`Ends`). | `admit_room_let_go_buggy.cfg`, `admit_room_no_commit_buggy.cfg`, `admit_room_mig_shared_buggy.cfg` (AnswersTrue), `admit_room_outside_buggy.cfg` (ClaimStands), `admit_room_mig_again_buggy.cfg` (Ends) |
| `free_steps.tla` | 9 | The free of an orphan whose records fit no commit at once (reference/16, "A free in steps"; section below): steps with commits, opens by number, the creator's naming and crashes between them. `OpenWhole`, `NamedWhole`, `NoneLeaks`, `StepsFew`; liveness `Goes`. | free_steps.cfg: 1,304 distinct states (nine records, five writes an epoch, two fids, two crashes); free_steps_live.cfg: 981 (`Goes`). | `free_steps_no_raise_buggy.cfg`, `free_steps_raise_late_buggy.cfg` and `free_steps_asked_before_buggy.cfg` fire OpenWhole, `free_steps_keeps_hold_buggy.cfg` NamedWhole, `free_steps_own_first_buggy.cfg` NoneLeaks, `free_steps_one_by_one_buggy.cfg` StepsFew, `free_steps_whole_buggy.cfg` Goes |
| `data_nonce.tla` | 9 | What a data write is sealed under, and when its blocks may be written again (reference/01, "Nonce construction"; section below): writers that reserve, seal, are refused or indexed, commits between any of their steps, cold chunks, crashes and mounts. `NonceOnce`, `Opens`, `OpensAfterCrash`. | data_nonce.cfg: 2,203,192 distinct states, blocks and writers alike (two blocks, two writers, four generations, two writes a mount, one crash). | `data_nonce_no_serial_buggy.cfg`, `data_nonce_no_claim_buggy.cfg` and `data_nonce_chunk_back_buggy.cfg` fire NonceOnce, `data_nonce_drop_back_buggy.cfg` OpensAfterCrash |
| `pool_order.tla` | T0.28 | What a request the pool has no room for is owed by its connection (reference/29, CF2-I9; section below): requests popped in order and run beside each other, closes that give room back, closes that write an attribute and requests that set several things, which have one try. `NoRoomIsAfterTheCloses`; liveness `AllAnswered`. | 26,485 distinct states (four requests, two workers, with the liveness; healthy). | `pool_order_no_retry_buggy.cfg`, `pool_order_looks_late_buggy.cfg`, `pool_order_attr_runs_buggy.cfg` (NoRoomIsAfterTheCloses), `pool_order_any_close_buggy.cfg` (AllAnswered) |
| `writeback.tla` | 8 | The dirty buffer of one mount's inodes (reference/26): ranges written and not yet on disk, read first, flushed as fresh extents, promoted by a commit, lost by a crash. `ReadHidesFlushOrder`: a read returns the latest write whichever side of a flush it lies; `PaddrUniquenessAcrossCommitted`; `DroppedIsReported`: a run no flush can write is dropped, and its inode's next fsync reports it; `HeldIsNeverDropped`: never the bytes an inline file's move to extents took out of the committed state. | `writeback_small.cfg` 132010 distinct states; `writeback_seq3.cfg` 2246636; `writeback.cfg` (HEAVY) 224683205 | five: `drop_held`, `drop_silently`, `evict_silently`, `flush_reuses_paddr`, `read_skips_buffer` |
| `btree.tla` | 9.6 | The metadata tree's incremental copy-on-write commit, one root over two leaves: only the dirty path is copied, the root is published last, a crash before it reverts, only unreachable nodes are freed (section below). | 144 distinct states | `btree_partial_cow_buggy.cfg`, `btree_early_publish_buggy.cfg`, `btree_over_free_buggy.cfg` |
| `ctl_conn.tla` | 9.5 | One `/ctl/` connection's identity and fids belong to it alone (reference/22): the admin gate reads the caller bound at accept (`CallerScopedPerConn`), a fid resolves in its own connection's table (`NoReadAliasing`, `NoClunkSpillover`), and a destroy waits for every connection (`LifecycleNoUAF`). | 1370 distinct states | `ctl_conn_shared_caller_buggy.cfg`, `ctl_conn_shared_sessions_buggy.cfg`, `ctl_conn_destroy_uaf_buggy.cfg` |
| `compound_ops.tla` | 9.5 | An operation over several subsystems (rename over a file, unlink with a truncate) beside `/ctl/` readers that take one subsystem's lock at a time (`docs/p9.5-parallel-2-design.md`): each reader sees every subsystem at some instant (`PerSubsystemLinearizable`), not all of them at one; no writer sees another's operation in part (`WriterCompoundOpAtomicVsWriter`). | 20853 distinct states | `compound_ops_writer_releases_lock_mid_buggy.cfg`, `compound_ops_negative_counter_buggy.cfg` |
| `compound_ops_per_inode.tla` | 9.5 | `compound_ops.tla` with a lock per inode in place of the one fs lock (reference/16): an operation names its inodes first, locks them in ascending order and holds them all to its end (`WriterAtomicPerInode`, `LockOrderPreserved`, `NoCircularWait`). | 2262 distinct states | `compound_ops_per_inode_out_of_order_buggy.cfg`, `compound_ops_per_inode_release_one_inode_mid_buggy.cfg` |
| `dcache_ebr.tla` | RC-1 | The decrypted-extent cache's lock-free readers (reference/32): an entry is written before it is linked and never rewritten, unlinked before it is retired, and freed once no reader pinned at its epoch is left (`NoTornEntry`, `NoUseAfterReclaim`, `LinkedNeverReclaimed`; liveness `EventuallyReclaimed`). | 7904 distinct states | `dcache_ebr_link_before_init_buggy.cfg`, `dcache_ebr_retire_still_linked_buggy.cfg`, `dcache_ebr_evict_frees_pinned_buggy.cfg` |
| `dek_guard.tla` | RC-2 | Lock-free readers of the data-key map (reference/29): the map is an immutable array replaced whole and retired through EBR, so a reader copies the key it matched from an array still allocated (`ReaderGetsWanted`, `ReaderMapAlive`), and a map published after an evict lacks the key (`PublishedExcludesEvicted`). | 457092 distinct states | `dek_guard_inplace_mutate_buggy.cfg`, `dek_guard_free_old_map_buggy.cfg`, `dek_guard_evict_no_publish_buggy.cfg` |
| `write_key_liveness.tla` | RC-3 | A write encrypts with no lock held between resolving its key and indexing its extent (reference/29): it looks the key up again under the lock that indexes, so no extent names a key a rotate and sweep pruned meanwhile (`NoDeadKeyIndexed`). | 628 distinct states | `write_key_liveness_no_revalidate_buggy.cfg` |
| `dcache_provisional.tla` | RC-6 | A fetched block enters the decrypted-extent cache invisible, and one hold of the cache's write lock looks its key up again and shows or removes it (reference/32): once an evict has returned, no block of that key is served (`NoVisiblePostEvict`). | 101 distinct states | `dcache_provisional_visible_birth_buggy.cfg`, `dcache_provisional_stale_publish_buggy.cfg` |
| `multi_stratumd.tla`, run as `multi_stratumd_mc.tla` | TLY-A2 | One coordinator and a daemon per user (section below); `multi_stratumd_mc.tla` writes the maps a cfg cannot (TLC's cfg grammar has no function constructor) and every cfg is its. | 41 distinct states | `multi_stratumd_mc_pattern_skipped_buggy.cfg`, `multi_stratumd_mc_aliased_fids_buggy.cfg`, `multi_stratumd_mc_crash_propagates_buggy.cfg` |
| `eviction.tla` | TLY-A4 | A user's session closes and their daemon stops, drains its writes and unmounts, in that order (section below). | 26 distinct states | `eviction_ordering_buggy.cfg`, `eviction_no_drain_buggy.cfg`, `eviction_tolerant_no_escalate_buggy.cfg` |
| `slate.tla` | 9 | The slate daemon's synthetic files (`docs/SLATE-DESIGN.md`): `/version` only grows, events are dispatched in the order written (`EventFIFO`), and `connected`, the socket and each panel's path change together (`ConnectionAtomic`, `PanelPathConsistent`). | 153 distinct states | `slate_version_decrements_buggy.cfg`, `slate_event_reorder_buggy.cfg`, `slate_connection_split_buggy.cfg`, `slate_disconnect_keeps_path_buggy.cfg` |

The live inventory is what `python3 tools/tlc-matrix.py lint` prints
(2026-12-25: 498 cfgs over 67 modules, 183 clean and 315 mutants and
witnesses; 52 HEAVY, 10 of them RELEASE). Each push runs every cfg but
the HEAVY: a mutant must stop on its EXPECT line (run with the invariant it
names and `TypeOK` alone, so the workers' order picks no other; a "fires X
only" or "Y holds" in the table was measured by hand), a clean cfg must end
clean. The weekly `tlc-heavy.yml` runs the HEAVY ones, and each release
runs the RELEASE ones to their end ("Running TLC" below).

## Per-module invariants

### `sync.tla` — single-device four-phase commit

- `TypeOK`.
- `NonceUnique` — no two writes of the same `(key, nonce)` pair.
- `MountGenBump` — mount advances `gen` past any durable gen so
  nonces never collide across crash recovery.
- `CommitAtomic` — a reader sees either the pre-commit or the
  post-commit state, never a torn mixture.
- `AuthoritativeMono` — `auth_gen` never regresses.

Spec-to-code: see `docs/SPEC-TO-CODE.md` "sync.tla" section.
P5-2's `quorum.tla` supersedes this for multi-device pools; sync.tla
remains as the formal foundation for the per-device rotation +
rollback reasoning.

### `concurrency.tla` — MVCC, delta chains, EBR

- `TypeOK`.
- `SafetyNoUseAfterFree` — a reader in epoch E cannot see a
  pointer retired at E-2 or earlier.
- `ReaderSnapshotConsistent` — reader's view is a consistent
  snapshot pinned by its epoch enter.
- `ForwardProgress` — given eventual-exit-or-heartbeat of all
  threads, try_advance succeeds.

Spec-to-code: `stm_ebr_*` in `src/ebr/ebr.c`; delta-chain walks in
`src/btree/btree_lf.c`.

### `structural.tla` — Bε-tree structural ops

- `KeyOrderingPreserved` after flush / split.
- `MessageCancellation` — delete after insert in same buffer cancels.
- `NoDuplicateKeys` across all nodes.

Spec-to-code: `src/btree/btree.c` message buffer + flush + split paths.

### `balanced.tla` — three-CAS SPLIT protocol

- `StructuralIntegrity` — at every reachable state, the tree
  structure is a valid Bε-tree.
- `NoLostInsert` — every insert that acknowledges completion is
  findable via lookup post-split.
- `NoReadTear` — readers never observe a half-installed split
  (either pre-split world or fully-split world).

Actions:
- `InstallSibling` — reserve new slot, CAS BASE_LEAF for upper half.
- `PostSplit` — CAS SPLIT delta onto original leaf.
- `UpdateParent` — CAS parent's BASE_INTERNAL to include new pivot.

Spec-to-code: `src/btree/btree_lf.c::commit_split` three-phase
sequence.

### `merge.tla` — three-CAS MERGE (under precondition)

Same safety properties as `balanced.tla`, plus:

- Precondition: L has no SPLIT delta pointing at R. The impl's
  step 0 (`PurgeSplitOnL`) establishes this before the spec's
  three CAS phases run.

Actions (spec-level):
- `SealR` — CAS SEAL delta onto R's chain with `forward = L`.
- `UpdateParent` — CAS parent pivot array to remove R's pivot.
- `RetireR` — retire R's slot under EBR.

Spec-to-code: `src/btree/btree_lf.c::merge_leaf` four-phase (impl's
step 0 + spec's three).

### `allocator.tla` — refcount + deferred-free

- `TypeOK`.
- `NoReuseInSameGen` — a paddr freed at gen G cannot be
  re-reserved before a commit at gen > G completes.
- `PendingSweepCriterion` — `free_gen < committed_gen` is the
  only condition under which a PENDING entry is swept. `Commit` sweeps
  any of those due: the code takes as many as it has metadata nodes for.
- `NoOrphanOnCommit` — committed trees reference only
  currently-allocated paddrs.
- `RefcountMonotonicOnRef` — `stm_alloc_ref` only increases.
- `NonceNeverReused` -- no paddr is written twice in one generation, by
  writes without a serial, as a cold chunk's (a data write's nonce is
  `data_nonce.tla`'s). `Write` records a write under a reservation; `Unreserve` (a
  reservation going back free at once, not PENDING) is guarded by
  `UnreserveChecksWritten`. `allocator_unreserve_after_write_buggy.cfg`
  drops the guard, and TLC finds the reuse.
- `SendBlocksKept` -- no range a send collected goes FREE before the
  send ends. `SendBegin` raises a barrier (it keeps every range that
  goes PENDING while the send collects), `SendCollect` copies a
  published record, `SendPin` pins what was collected and drops the
  barrier, `SendEnd` drops the pins. Frees may stamp the gen before
  the current one (`AuthStampedFrees`, the evacuation paths). Buggy
  cfgs: the sweep ignores the pins; it ignores the barrier; the barrier
  keeps by `free_gen` instead of by the order of the frees, which an
  authoritative-gen stamp gets past. It rests on `DeindexBeforeFree`,
  an obligation on the code: a range's last free comes after every
  tree a send reads has dropped the record naming it, or with that drop
  in one sync-lock hold. A fourth buggy cfg lets a free come while a
  tree still names the range (`stale`, dropped later by `Deindex`), as
  a rollback once freed the blocks of the newer snapshots it deleted
  after, and TLC finds the send's range swept.

Spec-to-code: `src/alloc/alloc.c::reserve, free, ref, commit`, and the
holds (`stm_alloc_barrier_raise`, `stm_alloc_pin`, the sweep's
`alloc_held_locked`); `src/sync/sync.c::stm_sync_send_hold_*`;
`src/send_recv/send.c::stm_send_init, stm_send_close`.

### `merkle.tla` — integrity chain

- `MerkleRootIntegrity` — any offline tamper of a covered node
  changes `ub_merkle_root` detectably (assumes BLAKE3 collision
  resistance abstractly).
- `TransitiveCoverage` — every metadata node is reachable from
  `ub_merkle_root` via a bp_csum chain.

Spec-to-code: `src/btree_store/crypt.c` + `src/btree_engine/btnode_io.c`
compute the per-node csum; `src/sync/sync.c::build_uberblock` fills
`ub_merkle_root`.

### `key_schema.tla` — per-dataset key lifecycle + mount machine

Schema state machine (P4-4):
- `TypeOK`.
- `ExactlyOneCurrent` — exactly one CURRENT entry per dataset at
  every reachable state.
- `PruneSafety` — a PRUNING key has refs=0; no extent points at a
  pruned key.
- `MonotonicKeyIds` — key_ids never recycle, even across
  RETIRED → PRUNING → delete.
- `RotationAtomic` — rotation never leaves a dataset with zero
  CURRENTs.

TLY-A3-keyslot extension (`docs/thylacine-keyslot-design.md` section 8):
- `WrapperConsistent` — a slot has a `wrapper_identity`
  (PASSPHRASE / JANUS / CORVUS) iff it is live. The non-perturbation
  result: adding the field + the mount state machine leaves the
  five schema invariants above intact.
- `MountResolvesKeyBeforeData` — load-bearing. A dataset's data is
  observable only when its mount is MOUNTED, reachable only via a
  successful CURRENT-keyslot resolve (UNWRAP for a CORVUS slot). A
  CORVUS slot corvus cannot unwrap aborts the mount with no data
  served — fail-fast, never a half-mount (STRATUM-API-V1.md §5.3).
- `UnwrapUsesWrapBinding` (TLY-A3-keyslot-wrap) — a mount that
  resolves a CORVUS slot sends corvus the dataset-path binding the
  slot's WRAP recorded.

Buggy configs, each one flag from `key_schema_small.cfg` (MaxKeyId=2,
every push; `key_schema.cfg`, MaxKeyId=3, runs weekly):
`key_schema_mount_serve_before_resolve_buggy.cfg`
(`BuggyServeBeforeResolve = TRUE`) — a mount serves data while still
RESOLVING; trips `MountResolvesKeyBeforeData`.
`key_schema_unwrap_wrong_path_buggy.cfg` (`BuggyUnwrapWrongPath =
TRUE`) — a mount resolves with a path other than the WRAP's binding;
trips `UnwrapUsesWrapBinding`.

Spec-to-code: `src/keyschema/keyschema.c` + `src/crypto/hybrid_wrap.c`;
the mount machine composes against the TLY-A3-keyslot-impl mount path
(`stm_corvus_unwrap` routed by `wrapper_identity`).

### `quorum.tla` — multi-device commit + mount

- `TypeOK`.
- `QuorumSafety` — phase=Published ⇒ ≥quorum devices hold the
  target_gen UB durably.
- `AuthoritativeMono` — `auth_gen` never regresses across commits.
- `CommitAtomic` — `auth_gen ≥ 2 × commits_done`.
- `OrphansNotAuthoritative` — partial-Phase-3 gens held by
  <quorum devices are never authoritative.
- `LiveCoordTargetValid` — coordinator's in-flight target_gen ≥
  current auth.
- `QuorumDurability` — committed state survives arbitrary
  single-device failures within quorum tolerance.
- `ContentQuorumAtGen` -- an acknowledged final or claim is held at
  its gen by a quorum sharing one content (R14 P1). Until OPEN-BUGS (ah)
  it read: a quorum of the devices at exactly a gen agree on content
  (`NewestContentQuorum`, kept and not an invariant): false, since a
  claim the next reservation moved past, or one an open left on fewer
  than a quorum beside an orphan final, leaves a quorum at the gen with
  no content quorum among them.
- `MountGenBumpMulti` — multi-device analog of sync.tla's
  MountGenBump.
- `MountIntact` -- no mount picks a tree an acknowledged claim or final
  freed (OPEN-BUGS (ah) review round 1 F4).
- `NewestNearAuth` -- no device is more than one gen past the
  authoritative gen.

Buggy config (`quorum_buggy.cfg`, `IdempotentRetry=FALSE, MaxRetries=1`):
reproduces R14 P1 content-divergence at spec level -- two attempts of a
commit write non-identical UBs, and content-quorum fails at mount.

Mount (vote 153): it reads the newest uberblock of the ONLINE devices
only; each FAULTED device is an unknown vote, as high as any. It takes
the highest gen a quorum of the devices read reaches (`VisibleQuorumGen`)
and, with `MountCountsUnknown`, refuses while the unknown votes could put
the authoritative gen above it (`MountHigh`). `MountAtAuthoritative`: a
mount takes `AuthoritativeGen` (vote 153's open) or no gen below
`ContentAuthoritativeGen` (the newest-possible open). Before, Mount read every device, FAULTED
ones too, an oracle the implementation cannot read.
`quorum_faults.cfg` (MaxFaults 1) holds every invariant, and so does
`quorum_retry.cfg` (`IdempotentRetry=FALSE`, `StrictFinal=TRUE`: a
retried final need not repeat the first attempt's bytes, and a final is
acknowledged on a quorum holding its attempt's content, as the code
counts one write's confirmations). The code rebuilds a failed final: the
retry repeats the first attempt's bytes only when it serializes no tree
at other nodes than the first attempt did (`quorum.cfg` and
`quorum_faults.cfg`, `IdempotentRetry=TRUE`); a write or a sweep between
the attempts, or the first commit after an open (which serializes the
dataset index again), makes it differ (`quorum_retry.cfg`, and with a
fault `quorum_faults_retry.cfg`); each is checked up to one retry
(`MaxRetries=1`). The reservation the retry writes is the first
attempt's, byte for byte, as `WriteReservation` writes `ResTwin(pub_content)`; the
code rebuilt it before review round 2 F1, and still does after a device
is added between the attempts (OPEN-BUGS (ak)), which the model, having
no roster, does not have.
`quorum_buggy.cfg` is the same retry acknowledged on a quorum at the
gen, whatever it holds (`StrictFinal=FALSE`).
A reservation is confirmed the same way (`StrictReservation=TRUE`: on a
quorum holding its bytes, as `write_ub_to_all_devices` and
`sync_write_change` count one write's confirmations). Confirmed instead on
a quorum at its gen, whatever each holds there
(`quorum_resloose_buggy.cfg`, `quorum_pick_faults`'s bounds), the
step-down mounts a freed tree (`MountIntact`, depth 37): a reservation two
devices of four hold, counted with a third device's older claim at that
gen, lets its final reach those two; after a crash the open may not read
their slots of the reservation's gen (their newest is above it) and takes
the older claim, possible there, whose tree an acknowledged final freed.
`quorum_mount_buggy.cfg` (`MountCountsUnknown=FALSE`, the open
before vote 153) fails `MountKeepsPublished`: a final two devices of three
acknowledged, one faulted at the next mount, which takes the gen before
it and writes its claim over the other's copy.

The newest possible (vote 166, `MountNewestPossible`): with an unknown
vote the mount no longer refuses whenever the unknown votes could raise
the gen. It takes the newest gen from `VisibleQuorumGen` to `LookTo`, one
above the newest gen a device read shows,
at which a content could have been acknowledged -- its
holders, the hidden slots and the unknown votes reaching a quorum
(`TopGen`) -- and mounts there by the ring pick, refusing a tie; with
none above `VisibleQuorumGen` it reads that gen as before. A device read
more than one gen past the gen taken refuses it, as the code's handle
bound does. `MountAtAuthoritative` now reads: no mount takes a gen below
`ContentAuthoritativeGen`; it may take a commit nothing acknowledged
above it, which loses nothing. The model's open cannot fail it (`TakesGen`
stops at that gen or above, and vote 153's takes `VisibleQuorumGen` =
`MountHigh`); `quorum_mount_auth_buggy.cfg`, the open without vote 153's
refusal, fails it. An open whose content above `VisibleQuorumGen` only an
unknown vote makes possible (`LeansUnknown`) is read-only: it writes no
claim (vote 163 Q1, OPEN-BUGS (an)). The model found the need: writable, such an open
claimed on the devices it read, each open one gen higher, until the
unknown device came back beside a ring every open then refused by the
handle bound (`NewestNearAuth` failed in `quorum_faults.cfg`, the first
run of the revision). `MountNotStuckUnknown`: one device unknown, the
others online, no coordinator in flight, one content that could have been
acknowledged at the newest such gen, and no device past it and the next
-- the open mounts. `quorum_stall_buggy.cfg` (`MountNewestPossible=FALSE`,
vote 153's rule) fails it. Every buggy cfg
fails the invariant it failed before.

The newest-only content pick (Stratum (r) round 1 F2; `NewestPick`, the
model with `RingRead=FALSE`): of the devices read at exactly the gen it
takes, the mount takes a content a quorum of them holds when a
quorum sits there, and when fewer do, the content all of them hold
(`MinorityMustAgree`), refusing while they disagree. History variables
record the last acknowledged final or claim; `MountKeepsPublished`: no
mount takes a gen below it, or at its gen another content.
`MountAtAuthoritative` is kept and is stricter (a rollback past a
reservation, which loses nothing, breaks it). `quorum_pick_buggy.cfg`
(`RingRead=FALSE`, `MinorityMustAgree=FALSE`, the open before (r) round 1
F2) fails `MountKeepsPublished`: an orphan final beside the acknowledged
claim at the mount's gen, and the mount picks the orphan.

The ring (OPEN-BUGS (ah)): `dev_ring` keeps each device's uberblock of
every gen in that gen's slot (`MaxGen < 63`, so the model's ring never
comes round; in the code a slot another lap holds reads as nothing. A
lagging device's slot of a gen the open reads may hold an earlier lap,
which is a slot the device never wrote at that gen, as in the model; none
can hold a later lap: the handle bound above, the step-down's floor
below), and a device
moved past a gen still holds it there. The claim is written device by
device (`WriteClaim`) and acknowledged once a quorum holds it
(`CheckClaimQuorum`), so a crash leaves it on fewer. A content names a
tree: a final a new one, a claim the tree its open mounted, a reservation
the last acknowledged one's. A reservation's bytes are never a claim's of
the same tree (`ResTwin`): it stamps the session's allocator statistics
(OPEN-BUGS (ej)). With `RingRead`, a content held at a gen could have
been acknowledged there when its holders, the devices whose slot of
that gen the mount could not read (`hid`: any device read but one whose
newest is the gen, its scan's, chosen by TLC per gen, a read error at
the open included; review (ej) F3, where one set among the devices moved
past `VisibleQuorumGen` left the step-down's gens out) and unknown votes
reach a quorum; one held only on slots it cannot read could have
been when `hid` and the unknown votes alone reach one (`UnseenCompetes`,
vote 208). The mount takes a gen (`TopGen`), then mounts the tree of the
newest gen at or below it where a content could have been acknowledged
(`TreeGen`, `StepDown`, vote 207): the one content there that could have
been (`RingPick`), refusing when two could or an unseen one could. Its
claim goes one above the gen it took. A content a quorum holds is one.
`MountNotStuck`: every device online and every slot readable, no
coordinator in flight, the mount can pick.

With nothing possibly acknowledged at the gen taken, the mount took any
content held there (`StepDown=FALSE`), and `quorum_free_buggy.cfg` fails
`MountIntact`: an open leaves its claim above the gen on one device, a
later open that cannot read that device takes a lower gen, and its
claim, acknowledged, frees the tree the stale claim names; the stale
claim is then a content held where nothing was acknowledged. (It sets
`LevelLeans=FALSE` too; `quorum_stale_free_buggy` does not, below.) Taking the
largest group there (the code before (ej)) fails too once a reservation
has its own bytes (a guided trace, OPEN-BUGS (ej)). Ignoring a content
it cannot see (`UnseenCompetes=FALSE`), `quorum_unseen_buggy.cfg` fails
`MountKeepsPublished`: the claim acknowledged at the gen sits on slots
the mount cannot read, beside an unknown vote, and the mount takes the
one orphan it reads (with `SettleTies=FALSE` as well: the module hides no
device's newest slot, so the devices whose slot it hides hold the next gen,
and counted by tree they keep the mount there).
Past the pool's tolerance the mount refuses a gen whose hidden slots
decide what could have been acknowledged there (`RefuseUnsure`,
`Unsure`, votes 210 and 213: more slots hidden or unknown than the
devices less a quorum, and a content there possible with the hidden ones
counted and not without). `quorum_unsure_buggy.cfg`, `quorum_pick_faults`
without the rule or the level (below), fails `MountIntact`: a claim one
device holds counts as possible on two slots the mount cannot read,
though a later claim, acknowledged, wrote over them and freed its tree.
Two devices tolerate no slot unread, and the rule does not apply there: a
mount reads both and claims on or above each one's newest, so no older
claim outlives a later one, while one damaged slot refused every mount.
`quorum_two.cfg` holds without it, and so does `quorum_two_nolevel.cfg`,
where no level could hide a harm; `MountNotStuckHidden` (every device
online and one slot unread, the mount can pick) fails with it asked there.
Over two rosters a device of the two can hold what a larger one freed:
`roster_two.tla`, below.

A mount of more than one device first writes the content it takes at the
gen it takes, until a quorum holds it, then claims (`LevelLeans`,
`WriteLevel`, `CheckLevelQuorum`, OPEN-BUGS (ej); a tree taken from below
under that gen's stamp, `LevTwin`). Without it a claim cut on one device
outlives the slot its content was mounted on, and a later mount's claim, a
gen below, frees its tree. Over one roster that was found at five devices
(over four, a search of 5056053 states, not finished, found none):
`quorum_cut.tla` starts from two writes cut short, a commit's final and the
next mount's claim; `quorum_cut.cfg` has found no violation, unfinished in
11775142 states, `quorum_cut_short.cfg` (four devices) holds, and
`quorum_cut_nolevel_buggy.cfg` fails `MountIntact`. `quorum_five.cfg`
(vote 209: five devices, two lost before anything was written) does not
reach it. A mount that levels leaves no such claim, so `StepDown` and
`RefuseUnsure` have nothing to catch on a pool written under it: they guard
pools written before. `quorum_stale.tla` starts from one the build at c2175cfe
could leave, which claimed at once and took the largest group where nothing
could have been acknowledged: a claim of a freed tree on one device of four.
With the level on `quorum_stale.cfg` holds (527 states), and
`quorum_stale_free_buggy` and `quorum_stale_unsure_buggy`, one constant away
each, fail `MountIntact` at the first mount. Over two rosters no cfg turns
the step down off alone.
A device's newest slot can read back wrong too, its scan reading, and then it shows
the gen before (`TopsHidden`, OPEN-BUGS (ez)). Slots were hidden only below a
device's newest, and no cfg could lose the commit the code did: acknowledged on two
devices of three, one of them damaged there. `quorum_top.cfg` damages any devices'
newest slots at any mount, with a fault, and holds `MountKeepsPublished` and
`MountIntact`. `quorum_hidtop_buggy`, which looks only as high as the unknown votes
reach (`LookToVotes`, the open before), and `quorum_above_buggy`, which looks no
higher than what a device shows (`LookToNewest`; at most one device damaged,
`TopsHiddenOne`), fail `MountKeepsPublished`. So does
`quorum_writes_nolevel_buggy`: what damaged slots make possible may be written
because the level puts it on a quorum first. The cfgs with `LevelLeans=FALSE` have the
open of the builds before it, read-only there (`LeansAbove`, `LookToVotes`).
`MountNotStuckDamaged`: gone, unread and damaged within the tolerance, the mount can
pick. The `quorum_cut_dead*` cfgs ask it of the pair that fails (`TopsFailing`).
`Rests` (OPEN-BUGS (fa)): the pick passes over the gen above a final a quorum holds
where only that final's tree may stand there unseen, and the open claims twice. It is off
here and on in `quorum_rest.tla`, whose starts are an acknowledged commit and what one or
two sessions after it left, each write on any devices; any slots from that commit up may
read back wrong, two at a time. `quorum_rest.cfg` (three devices) and `quorum_rest_two.cfg`
(two, three slots at a time) hold `MountKeepsPublished`, `MountIntact` and `RestAnswers`,
the open answering at rest. `quorum_rest_off_buggy`, the open before, fails `RestAnswers`;
`quorum_rest_above_buggy`, which does not look two gens above, and
`quorum_rest_any_buggy`, which rests on any content, fail `MountKeepsPublished`; one claim
(`RestOnce`, `quorum_rest_oneclaim_buggy`) fails `MountIntact`. `roster_rest.tla` has the
same over a scan, the commit a remove or a plain one: `roster_rest.cfg` (a pair out of
three) and `roster_rest_three.cfg` (three, from one orphan final) hold, and a roster that
rests on its own finals alone (`RestsOwn`, `roster_rest_own_buggy`) fails `RestAnswers`,
one claim (`roster_rest_oneclaim_buggy`) `MountIntact`. `UnseenChange` (OPEN-BUGS
(fc), (fd)): what stands unseen may be on a quorum of a roster one change away, which is
half of an even roster's devices, at the gen asked and at the next. Two modules start from
a change that was cut and that an open then went on from, any slots damaged since, and take
no step: the scan of all the devices never answers the tree that open freed, and with one
device damaged it answers. `roster_far.tla`: a pair adds a third (`FarKept`; 10,240 states);
`roster_less.tla`: four remove one (`LessKept`; 16,384 states). Asked at the gen above a rest
alone (`UnseenTop <- Unseen`, `roster_far_top_buggy`, `roster_less_top_buggy`) or at the gen
taken alone (`UnseenRest <- Unseen`, `roster_far_rest_buggy`, `roster_less_rest_buggy`),
each fails. A gen taken for what may stand there unseen is no answer, whatever shows
there (`UnseenRefuses`): beside it the pair's own claim, cut, names the freed tree
(`roster_far_claim_buggy`). In both modules every ring scans (`MaxHid = 0`), so the rule for
one that does not, and for a device with no identity, has its tests alone; and `Before`
sets a device aside that an add which was cut had brought, where the code, which asks for
one the roster names as removed, counts it. `ubcopies_rest.tla` has the rest for the
copies of a slot (below).
`SettleTies` (OPEN-BUGS (ex)): a claim, a level and a reservation of one gen count as
one content where they name one tree (`Alike`), and of contents that could each have
been acknowledged a final is not the one beside one of those (`Tied`; 07-sb-sync,
"Mount flow", has the argument, which holds for the opens before the level too:
`quorum_ex3_nolevel.cfg`). A
final is a content of its own (`FinTwin`), as its bytes tell it in the code.
`MountNotStuckGone`: with as many devices gone as leave a quorum, and every other
slot read, the mount can pick; `MountNotStuckWithin`: with slots of the tree's gen
unread too, gone and unread within the tolerance. The `quorum_ex3*` cfgs (three
devices), `quorum_ex5` and `quorum_cut_ex5` (five) hold both. Without the rule `quorum_ex3_off_buggy`
and `quorum_cut_ex5_off_buggy` fail `MountNotStuckGone`: a final and a claim cut
over it, each with one holder, and the devices gone make a quorum for either.
`quorum_ex3_apart_buggy`, for which a claim and a reservation of one tree are two,
fails it too. `quorum_ex5_apart_buggy` keeps the settled tie and counts by bytes: a
level cut over part of an acknowledged claim leaves neither a quorum, the mount goes
below that gen, and `MountKeepsPublished` fails. Three devices do not show it: the
level there is one write, which leaves the claim its quorum or gives the other one.
`quorum_ex3_claim_buggy`, which settles a tie for the final, fails
`MountKeepsPublished`: the claim was acknowledged over a final no quorum held.
`DeadOpens`: an open may declare the devices it cannot read dead, writes at a gen
that leans on them, and they may come back (`stm_sync_open_dead`). `quorum_cut_dead`
and `_dead_claim`, `_dead_final`, `_dead_both` and `_dead_none` start where
`quorum_cut.tla` does, one pair of devices failing in each, of each kind there is,
and hold `GoneFailing` and `WithinFailing`. An open's level and claim end there only
when every device it reaches took them (`AllTook`), as in the code: ended at a
quorum, a pair that fails can leave two trees at one gen
(`quorum_cut_dead_early_buggy`). The other cfgs let a phase end at a quorum. No order
of writes is asked. `quorum_cut_dead_struck_buggy`, which
puts every final beside a claim out and not only one in a tie, fails
`MountNotStuckGone` (review ex r1 P1-1): the dead open had put the final on a quorum,
the next open went on from the older tree, and their claims are two trees at one gen.
`PowerLoss` puts every write in a cache until its device is flushed
(`disk`, `WriteBack`): a crash keeps what is readable, `PowerCut` only the
media, and a write counts once flushed. `quorum_power.cfg` (three devices),
`quorum_power_two.cfg` (two, two commits) and `quorum_power_faults.cfg` (three,
one failing) hold; `quorum_power_buggy.cfg`, whose mount levels only a content short of a
quorum on the slots it reads (`LevelAll=FALSE`, the code before review round
4), fails `MountNotStuck` with no fault: it claims above a reservation a
quorum holds in caches alone, and the power fails with that claim durable on
one device. The media keep a slot whole or not at all here; what a power loss
does to a slot's four copies is `ubcopies.tla`'s. `roster.tla` has no
`PowerLoss`.
`ReservationHeld` is what `StrictReservation` is for: a final is written over
a reservation a quorum holds. `quorum_resloose_buggy.cfg` fails it, counting
a device that kept a failed commit's final at the reservation's gen.
`RingRead=FALSE` is the newest-only open (`NewestPick`, with
`MinorityMustAgree`). `quorum_pick.cfg` (four devices, quorum 3, two
commits) holds every invariant; `quorum_pick_buggy.cfg`, the newest-only
pick at the same bounds, fails `MountKeepsPublished` (24 states): a claim
acknowledged on three devices, the next commit's final on the fourth
only, a crash, a claim over it acknowledged on the other three, the next
reservation on two of them, a crash, and the mount meets the orphan final
and the claim at its gen. The claim is written device by device, so two
commits reach this. With a fault and a third commit the model
(`quorum_pick_faults.cfg`) runs for hours, past a CI job, and is checked
outside CI; `quorum_faults.cfg` checks the unknown votes on three
devices. `quorum_ring_buggy.cfg`
(`RingRead=FALSE`) fails `MountNotStuck` with no fault: a commit's final
on one device, the next open's claim on another, a crash, and no open
can ever mount (15 states); `quorum_hidden_buggy.cfg`
(`RingCountsHidden=FALSE`) fails `MountKeepsPublished`: the acknowledged
claim's device moved on, its slot unread, beside an orphan final, and
the mount takes the orphan (20 states). The code groups by bytes, which
also record allocator statistics, so two writes of one tree can be two
groups; the model before (ej) merged a reservation with the claim of its
tree, which hid the free choice's failure, and now gives each its own
content. An acknowledged content is still one its quorum shares (the
code writes a retried reservation's bytes again, short of a device
added between the attempts, OPEN-BUGS (ak)), and with every device read
and every copy settled blank or valid no content but a quorum's is
possible, so the code mounts there too. The model has no torn
slots, only `hid`: the code counts a device whose slot of the gen has a
copy torn or unreadable, and none of the gen, as hidden wherever its
newest sits (below the gen too, where a confirmed gen torn on every copy
leaves its scan), and one whose copies, two of them or all, settle blank
or as another lap as having taken nothing there; a device more than one gen past the
mount's is a rollback's or a fault's (`NewestNearAuth`).

Lost trees: `damaged` records the trees an acknowledged claim frees
(every tree but the one its open mounted) and an acknowledged final
frees (its base); `MountIntact`: no mount picks one. A content held
where nothing could have been acknowledged need not name a whole tree
(`quorum_free_buggy.cfg`), so no mount takes one; one that could have
been, acknowledged or not, it takes, and `MountIntact` checks its tree.
`quorum_intact_buggy.cfg` (`RingCountsHidden=FALSE`, `MountIntact` its
only invariant) fails it (20 states).

The state space: a slot below `ContentAuthoritativeGen` is read by nothing but
`DevGen`, as the device's newest, unless it is `pub_gen`'s, and stays so
(cfg `VIEW View` zeroes those: every open takes a gen at or above it and
mounts a tree at or above it, since its content is possible there with
nothing hidden; a cfg with `MountCountsUnknown=FALSE`
mounts below it and does without the view; with `MaxRetries` at
most 1, as in every cfg here, a retry's reservation slot is never below
it), and nothing tells one device from another but its state (`SYMMETRY
Symmetry`, devices as model values). With both, TLC picks a state's
permutation on the whole state (the least in its value order) and
fingerprints the view of that, so two states the view merges can take
different permutations and count twice: with more than one worker the
distinct-state count differs from run to run (`quorum.cfg` 45214 to
47140 over four runs), one worker repeats it (46338 under two
fingerprint seeds), and the view alone repeats its own (63904). The
partition TLC checks is finer than the view's, never coarser, so the
check is as sound as the view and the symmetry; the counts above are
single runs.

Spec-to-code: `src/sync/sync.c::sync_commit, sync_open, write_ub_to_all_devices,
sync_ub_shared_bytes_match`.

### `ubcopies.tla` -- the four copies of a slot, and the order they are written in

`quorum.tla` takes a device's slot of a gen as one value. Here it is
`STM_UB_COPIES` copies, each what it reads as and the set of what its medium
may hold: a write adds its bytes and "torn", a flush leaves the bytes alone,
a flush that failed leaves the set, and no later flush writes that page. One
roster; a commit and the opens as sync.c writes them, device after device; a
kill or a power loss at any flush. `NeverStuck`: with every device there an
open mounts. `OneGone`: with one gone for good, on a pool that can do without
one, an open answers, read-only at least. Where a cfg has a fault or a lap that
one is the bad device; `ubcopies_absent.cfg` does not ask it. `MountIntact` and `MountKeepsAcked`: it
mounts a whole tree, none
older than was acknowledged. OPEN-BUGS (eq), (ew); the rules are in 07-sb-sync, "A
slot's copies in flight".

Seven constants turn a rule of sync.c or mount.c off, and each has a cfg that
needs it. `OpenOrder` is the order an open goes through the devices in:
`"classes"`, sync.c's, by what each slot of the gen holds; `"slots"`, slot order;
`"classes back"` takes only the
last class backwards: which of those comes first is free. That a slot that may
hide a vote goes before that class no cfg needs: it is for an add, whose final
stands on a device the open's roster does not name, and here there is one roster.
The others say what may go wrong. `MaxCommits` 2: a commit that failed is tried
again. `MaxFaults`: a write or a flush fails. `MaxAbsent`: a device is out of a
session. `MaxLap`: a device starts with every slot torn. `RewriteTears`: a
write of the bytes a copy already holds can tear it. A fault, an absence and a
lap are all of one device, the bad one; an absence alone may be of another
device at each open.

| Cfg | What | Verdict |
|---|---|---|
| `ubcopies.cfg` | three devices, a commit, three opens | holds, 7,952 states |
| `ubcopies_two.cfg` | two devices | holds, 3,461 states |
| `ubcopies_five.cfg` | five | holds, 60,709 states |
| `ubcopies_cuts.cfg` | each copy cut on its own | holds, 120,336 states |
| `ubcopies_fault.cfg` | one write or flush fails | holds, 294,438 states |
| `ubcopies_absent.cfg` | one device out of a session | holds, 108,333 states |
| `ubcopies_lap.cfg` | one device's slots torn a lap ago | holds, 19,592 states |
| `ubcopies_lap_fault.cfg` | the same device fails a write or a flush too | holds, 187,302 states |
| `ubcopies_lap_absent.cfg` | or is out of a session | holds, 79,009 states |
| `ubcopies_one_bad.cfg` | or both | holds, 736,762 states |
| `ubcopies_retry.cfg` | a write or a flush fails, and the commit is tried again | holds, 2,982,818 states |
| `ubcopies_lap_retry.cfg` | and a device's slots torn a lap ago | holds, 1,715,230 states |
| `ubcopies_fails_twice.cfg` | one device fails two writes or flushes | holds, 2,253,489 states |
| `ubcopies_order_back.cfg` | a lap and a fault, the last class of devices backwards | holds, 193,433 states |
| `ubcopies_two_lap_retry.cfg` | two devices, a lap, a fault and a retry | holds, 169,185 states |
| `ubcopies_two_retry.cfg` | the same without the lap: one failed final fails the commit | holds, 224,608 states |
| `ubcopies_two_rewrite.cfg` | and a write of the same bytes can tear | holds, 396,071 states |
| `ubcopies_rest.cfg` | three devices at rest, one slot of the next gen torn, any device out at each open; opens alone | holds, 10,251 states |
| `ubcopies_rest_two.cfg` | two at rest, that slot of both torn | holds, 1,514 states |
| `ubcopies_rest_off_buggy.cfg` | the two, by the pick before (fa) | `NeverStuck` fails at the start |
| `ubcopies_rest_bare_buggy.cfg` | the three, resting only where nothing is shown at the next gen | `OneGone` fails |
| `ubcopies_two_whole_buggy.cfg` | two devices, one with slots torn a lap ago: a final's four copies under one flush | `NeverStuck` fails |
| `ubcopies_final_whole_buggy.cfg` | a final's four copies under one flush, on three devices | `OneGone` fails |
| `ubcopies_claim_whole_buggy.cfg` | a claim's | `OneGone` fails |
| `ubcopies_res_whole_buggy.cfg` | a reservation's | `OneGone` fails |
| `ubcopies_same_half_buggy.cfg` | a retry chooses its half anew | `OneGone` fails |
| `ubcopies_cache_buggy.cfg` | an open flushes nothing first: what a killed process left is in flight beside its half | `OneGone` fails |
| `ubcopies_order_buggy.cfg` | `ubcopies_fault.cfg` with an open that goes through the devices in slot order | `OneGone` fails |
| `ubcopies_keep_buggy.cfg` | a retry writes again the half a barrier confirmed | `NeverStuck` fails |

But for `ubcopies_cuts.cfg` the copies of one
slot fare alike in a cut (`SlotTogether`): written, untouched or torn. Two
different devices that each fail once are past what three tolerate, and the
rules do not hold there. Not modelled: a roster change, whose commit writes the
devices in another order and carries a second roster (`roster.tla` has the
rosters and no copies; the cut test's legs add a device to two, and remove one of
three and of five); an open's stop where no quorum is left (the model's open goes
on to every device: what a stop leaves on them is what a cut there leaves, and the
answer it gives is the cut test's to ask); a device taken out or back in the middle of a session (its
slots are as if it had been out from the open on); two of five gone at once, which
no order of writes survives (07-sb-sync, "What it covers"); a fault, a lap or an
absence on five devices;
the ring as a ring (a lap is a device that starts torn, so what a session leaves
for the next lap is not asked); the drop of the cache at a flush that fails (the
model's copies go on reading as written, the harder case); and a disk whose
sectors stop reading (`quorum.tla`'s `hid`).

### `roster.tla` -- roster changes and the pool to open

A pool of the Old devices adds New devices and removes devices, one
roster change per commit (`AddMany=FALSE`); a crash can stop a commit
after any device write. An open is the plain open handed one roster
(`stm_sync_open_ex`) or the scan over any set of devices
(`stm_sync_scan_roster`) followed by the open of the roster it answers.
The pick is `quorum.tla`'s ring read over one roster's devices.
Vote 165 (the identity revision): every device holds an identity record
from its join (the create, `BeginAdd`; `ident`), and a device is placed
by that alone (`IdentityPlaces`, `Placed`): placed with no uberblock it
is a member that missed every commit, a vote of gen 0; without a record
it is missing, an unknown vote. So Init is the first commit acknowledged
at a quorum of Old (`QuorumInit`), not at every device. `Swap(d)` puts a
blank disk in d's slot, its ring and identity gone (`MaxSwaps`), and
writes to a swapped slot land without an identity. Placing a device by
its uberblocks as well (`PlaceByUb`) is refuted by
`roster_swap_ubplace_buggy`: a reservation written onto a swapped disk
made it read as a member that missed the claim before it, two lone
contents of that gen tied, and the failed add's old reservation was
mounted. `IdentityPlaces=FALSE` is the code before vote 165
(`roster_noident_buggy`: a member that missed the first commit is never
placed, and `ScanNotStuck` fails in 4 steps, OPEN-BUGS (bc)).

Vote 166: the pick is `quorum.tla`'s newest possible (`NewestPossible`):
the newest gen from VQG to one above the highest gen read (`LookTo`) at
which a content could have been acknowledged, the unknown votes counted,
mounted when only one could have been; an open whose content above VQG
only an unknown vote makes possible is read-only (`MountAs(X, a, c, ro)`,
ro by `Leans`).
`roster_stall_buggy` (vote 153's rule) fails `PickNotStuckUnknown`.
A content could have been acknowledged only by a quorum of the roster it
carries (`OwnRoster`, `MayAck`): its holders in that roster plus that
roster's unknown votes, against that roster's quorum, in `TopG` and in
the ring check alike. Counted in the roster being picked instead, a
remove of a dead device that crashed after its final reached one
survivor read that final as possibly acknowledged through the dead
device's vote, a vote the final's own roster no longer holds; neither
roster's pick then took its own content, and the pool never opened again
(`roster_dead_ownx_buggy` fails `DeadNotStuck` in 13 states, a finding
of the model).

The dead open (vote 163 Q1, OPEN-BUGS (ap); `DeadOpen(X)`, `MaxDead`): an
open that declares devices of X it cannot read dead, any of the unknown
votes (the code: every missing slot, while a placed device whose ring
cannot be read stays an undeclared unknown vote). The pick still counts
them unknown votes (`DeadCounted`), so it answers what the plain open
would. They stay FAULTED in the session's memory (`s_dead`), never
written and not reattached while it lasts. No claim or commit records the
declaration: a crash loses it, and a declared device may come back as
itself (`Rejoin`) until its remove's final drops it; the contract: once
removed, a disk comes back only as a new device. Review round 2 R2-F1
found the code recording it: the claim's roster carried the slot
FAULTED, a claim cut on one device was adopted by a later pick, and the
disk, back, was never written again, so with another device lost no open
could level onto it. The model had no roster states and could not see
it; its declaration was durable at the claim's acknowledgement, which
also kept a declared device from coming back after a crash. Both now
follow the code's fix (the pool encodes a declared slot's recorded state
until its removal, `stm_pool_declare_dead_locked`), and `dead` is a
history of acknowledged declarations. Review round 3 found that history
too broad twice over: `MaxDead` bounded every declaration ever
acknowledged, so a declared device back as itself and then another lost,
the case round 2's fix was made for, was out of reach (R3-F2); and
`DeadNotStuck` asked an answer once a declared device that came back was
lost again, where the model gave a cut claim and a cut reservation at
one gen two contents and the code's, built from one tree and roster, are
one (R3-F1; in the model too since `Alike`). `back` holds the dead devices that came back since their
last acknowledged declaration: `MaxDead` bounds `dead \ back` with the
new declaration, `DeadNotStuck` treats a device in `back` as an ordinary
fault, and `roster_dead_back.cfg` (three devices, two faults, two
removes) reaches the case, `roster_dead_back_reach.cfg` its witness
(`DeadBackUnreached`, which must fail). A gen above VQG leans on
unknown votes that may so come back, so the dead open first makes it
visible (`DeadLevels`: `LevelAs`, `WriteLevel`, `CheckLevel`), writing
the content it took at its gen to its roster's devices until a quorum
holds it, and claims at the next. Review round 1 F1 found the case the
first model hid by making the declaration durable at the open: a claim
written straight above VQG and cut on one device left it two gens past
every gen a quorum held once a vote it leaned on read again, and every
open refused (`roster_dead_nolevel_buggy` fails `ScanNotStuck` in 9
states, the reviewer's probe). `roster_dead5.cfg` takes five devices
and two faults, one declared and one an undeclared unknown vote.
Each dead device is then removed, one roster change per commit, and
while a declared device is in the session's roster and still missing
the session changes nothing else (`DeadPending`: no add, no commit, a
remove only of such a device). The model found that rule too: a session that removed a live
device first left a roster still holding the dead one, whose final on
one survivor could have been acknowledged with the dead vote and could
never be read by its own roster's quorum (`roster_dead` and
`roster_dead_swap` failed `DeadNotStuck`). `DeadCounted=FALSE`, the
survivors deciding alone as a smaller pool, is
`roster_dead_uncounted_buggy` (`MountKeepsPublished`: a rollback).
`roster_dead_reach.cfg` checks only `DeadNeverRemoved`, a reachability
witness that must fail: a dead device's remove commits.

Invariants:
- `MountKeepsPublished` -- no mount loses the last acknowledged final
  or claim: not below its gen, and at its gen only its content.
- `MountIntact` -- no mount picks a tree an acknowledged claim or final
  freed.
- `ScanNotStuck` -- with no session, every device handed in and
  readable, and no disk swapped, the scan answers. With a swap it need
  not: a blank disk in a slot beside live devices at different gens is
  an unknown vote that could hold the newest acknowledged commit, and
  the open refuses when two contents could have been acknowledged there.
- `PickNotStuckUnknown` (vote 166) -- after a crash, the session's
  roster read without one device (faulted, or a disk swapped in), one
  content at the newest gen that could have been acknowledged, and no
  device past that gen and the next: the pick answers
  (`a_blank_disk_swapped_in_is_missing` mounts it read-only).
- `DeadNotStuck` (vote 163 Q1) -- every faulted device dead and not
  back since its declaration, every live device holding its identity:
  the scan over every device it can read answers (a declared device that
  came back is read), a dead device's remove that crashed mid-change
  included.
- `ScanAnswersCurrent` -- after a crash with no write in flight and no
  disk swapped, handed every device of the session's roster and any
  others, the scan answers (OPEN-BUGS (as)).

Each toggle FALSE is a design the model refutes: `AddOldRes` and
`RemoveLikeAdd` (`roster_today_buggy`, `roster_rm_today_buggy`: the
code before vote 164, OPEN-BUGS (aq)), `FinalNewFirst`
(`roster_oldfirst_buggy`), `LeaverLast` (`roster_leaverfirst_buggy`,
and without the joint ack `roster_leaverfirst_noj_buggy`; these three with
the pick before (ez), `LookToVotes`: the pick as it is hides both orders),
`PreferOwn`
(`roster_largest_buggy`), `NewestFirst` (`roster_oldscan_buggy`),
`TiePossible` (`roster_strict_tie_buggy`), `Poison` "none"
(`roster_nopoison_buggy`) and "named" (`roster_named_buggy`),
`PlainChecks` (`roster_plain_buggy`, OPEN-BUGS (aw)), `AddMany=TRUE`
(`roster_k2_buggy`, `MountKeepsPublished` since vote 166: the old
roster's quorum and the new one's need not meet when two devices join at
once, and the newest possible pick, handed the two added devices and one
old one, takes the add's final over a claim the old roster acknowledged;
and without the joint ack `roster_q1ack_buggy`),
`IdentityPlaces` (`roster_noident_buggy`), `PlaceByUb=TRUE`
(`roster_swap_ubplace_buggy`), `NewestPossible` (`roster_stall_buggy`),
`OwnRoster` (`roster_dead_ownx_buggy`), `DeadCounted`
(`roster_dead_uncounted_buggy`) and `DeadLevels`
(`roster_dead_nolevel_buggy`, with `LevelLeans=FALSE`, which levels
wherever `DeadLevels` does), and `StepDown` (vote 207, OPEN-BUGS (ej):
a guided trace only, the free-choice trace of four devices, five opens
and two commits, too deep for a BFS here; FALSE mounts a freed tree at
depth 29, TRUE is clean through it). Under `StepDown` seven of the
mutants above exhaust clean, each with its liveness invariant where it
has one: `roster_largest_buggy`, `roster_oldscan_buggy`,
`roster_plain_buggy`, `roster_strict_tie_buggy`,
`roster_preferown_rmtoday_buggy`, `roster_rm_today_buggy` and
`roster_rm_code`. `StepDown` changes the pick only where no content at
its gen could have been acknowledged, so each failure needs that free
choice; each cfg sets `StepDown=FALSE`, the pick it refutes, and records
its clean run. `TiePossible` is moot under `StepDown` by construction:
each answer could have been acknowledged at its own gen.
`LevelLeans` (OPEN-BUGS (ej)): a writable open of a roster of more than one
device writes its content at the gen it took until a quorum holds it, then
claims.
`SettleTies` (OPEN-BUGS (ex)) is `quorum.tla`'s rule, in the pick, the scan and its
poison: a final is the first content of its tree, and two contents that are none are
one where the roster is one too (`Alike`, `SameTree`), which is what
`MountKeepsPublished` asks of a mount at the published gen. Over two rosters a final
short of its quorum among the devices read, where one of them holds a content of its
gen that is none and carries another roster, does not count, in the pick
(`CutFinal`) and in the poison (`CutPast`).
`ScanNotStuckGone`: with as many devices gone as every roster written can do
without, the scan answers. `AnswerOpens`: the plain open of the roster it answers
then takes the same. `ScanNotStuckOwn`: the scan answers too where the roster
acknowledged last alone can do without them, unless what is read of another could
have been acknowledged there. `roster_ex_add`, `roster_ex_rm`, `roster_ex` (a commit)
and `roster_cut_ex` hold them with a device failing, and without the rule
(`_off_buggy`) fail the first. `roster_cutrm.tla` starts from a crashed remove, the
old roster's claim cut on a device too, where six devices are within reach:
`roster_cutrm` (six), `_five` and `_far` (the claim on the device that leaves) hold;
`_off_buggy` and `_far_buggy` fail `ScanNotStuckGone`, `_plain_buggy` `AnswerOpens`
and `_five_poison_buggy` `ScanNotStuckOwn` (review ex r2 P2-1). `_damaged` has one
device gone and any slot of a third reading back wrong (`HideThird`,
`ScanNotStuckDamaged`); with a pick that looks only as high as its unknown votes
reach, `_hidtop_buggy`, the two rosters' picks do not look at one gen and no roster
answers (review ex r3 P2-2).
`MaxHid` slots do not read at once (never a device's newest, as in
`quorum.tla`), the pick counting them as `quorum.tla` does (`Unseen`,
`Unsure`, votes 208 and 213, the second not on a roster of two);
`roster_2p1_hid` and `roster_rm2_hid` hide one where a roster of two
grows to three or is left by one, with `LevelLeans=FALSE`, so that what they
show is the rule left out and not the level; `roster_two.tla` starts where
leaving it out would mount a freed tree, a cut remove's final beside a claim
the three acknowledged since, and `roster_two.cfg` holds by the scan
(`roster_two_plain_buggy`), its poison (`roster_two_nopoison_buggy`) and what
names a roster there, a slot under a device's newest (`roster_two_names_buggy`,
`NamedShown`), and where nothing shows the gen under the final by its refusal
(`Unsaid`; `roster_two_below_buggy`, `UnsaidNever`), each mutant failing `MountIntact`
with five of the slots of that start readable or not (`Damaged`). `roster_two_tried.tla` has an
earlier remove in it that one of the two devices missed, so that the three are in no
device's newest: `roster_two_tried.cfg` holds, and with a scan that does not ask for
the pick of a roster only a slot names (`TriesNone`, `roster_two_tried_buggy`)
`MountIntact` fails. `roster_left.tla` starts where a
device was away while the pool added one and removed another: `roster_left.cfg` holds, and
`roster_left_names_buggy`, where a slot of it that does not read names its old roster
(`NamedHidden`), fails `LeftAnswers`. `roster_left_stood.tla` starts right after a
second remove, its final on both of the devices it leaves: `roster_left_stood.cfg`
holds, and where slots name a roster under a final its quorum holds too (`NeverStood`,
`roster_left_stood_buggy`) the pool refuses beside the disk of the first remove,
`LeftAnswers` again (review ex r5). `roster_one.tla` starts from a
pool of one whose add was cut and whose claim since has freed the add's tree, any of
its slots readable or not: `roster_one.cfg` holds, `roster_one_below_buggy`, answering
with none of them read (`UnsaidNever`), mounts that tree (review ex r6), and `roster_one_own_buggy`, whose pick of one device never looks
above its newest (`LookToOwn`), mounts that tree (review ex r4); one that always looks
there (`LookToAlways`, `roster_one_always_buggy`) fails `OneAnswers`, the pool of one
refused after a power loss in its own final. A slot may be hidden up
to one gen above any device's newest, as a write that failed a lap ago leaves it; `MaxTorn` crashes tear one copy of a slot
that then reads as one that may hold the gen, the read before OPEN-BUGS
(en). `roster_cut.tla` starts from a crashed add, four devices and a
fifth with the final on two (`CutClaim`: the old roster's claim cut on
one too), and only opens from there, which puts three and four opens
from the first commit within reach; `roster.tla`'s own configurations
stop at two. `roster_cut` and `roster_cut_claim` (a slot that stops
reading and reads again) and `roster_cut_faults` and
`roster_cut_claim_faults` (a device lost, and back) hold;
`roster_cut_short` and `roster_cut_faults_short` are the first and third
with two opens, for every push. `roster_cut_nolevel_buggy` fails `ScanNotStuck` and
`roster_cut_nolevel_freed_buggy` `MountIntact`, both without
`LevelLeans` and, as the builds before it were, without `SettleTies` (with it the old
roster's claim cuts that final, and no open here takes it by a vote alone);
`roster_cut_level`, with the level and still without `SettleTies`, holds, so both
failures are the level's; `roster_cut_torn_buggy` fails `ScanNotStuck` with no fault.
`ScanReadsAll` (review round 1 F5): TRUE, the code since OPEN-BUGS (ex), the
scan's pick of a roster X counts every placed handle toward a content's own
roster; FALSE, the count before, a device of the content's roster outside X is an
unknown vote (`H \cap X` in `MayAck`), which over-counts possibility: no commit
lost by it (the `roster_*_cc.cfg` runs, gone with that count), and the refusals
above.
`JointAck` is refuted by no run with one device per change and is kept
(vote 164): `roster_rm_noj`, `roster_rm4_noj` and `roster_rmadd_noj`
hold, and `roster_4p1_noj` to its bound. One device added to three cannot
refute it: the added device holds the final before it is checked
(`FinalNewFirst`), so three of the four holding means two of the three
old ones do, and the joint ack asks nothing more. The Poison "acknamed" rule's handle condition matters only
with five devices or more (`roster_rm_ack` holds at three), argued by
hand and tested (`scan_roster_answers_a_pool_that_removed_four`).
`roster_rm_code.cfg` is the code before vote 164 under the safety
invariants alone, vote 153's pick and possibility rule included
(`NewestPossible` and `OwnRoster` FALSE): `MountKeepsPublished` fails.

`OwnRoster` is the root of vote 164's rollback family. Counted in the
roster being picked, a content another roster's quorum acknowledged could
read as impossible, and four of vote 164's traces lost one that way: an
add's final beside the claim the old roster acknowledged at that gen,
taken by the four-device roster's scan (`roster_nopoison_buggy`) or its
plain open (`roster_plain_buggy`), and a remove's reservation carrying
the new roster beside the old roster's acknowledged claim
(`roster_rm_code`, and with `PreferOwn` but not `RemoveLikeAdd`
`roster_preferown_rmtoday_buggy`). With `OwnRoster` an acknowledged
content always could have been, and none of the four fails: each exhausts its state
space or runs out its time cap clean, and turning `OwnRoster` off alone
brings each violation back while turning `NewestPossible` off alone does
not (attribution probes, 2026-12-01). The rules that guarded them stay: the
poison and the plain open's checks are needed with `OwnRoster` on
(`roster_two.tla`, above), the others are defense in depth (vote 164). And those buggy cfgs set `OwnRoster`
FALSE so each still shows what its rule guards. `roster_noident_buggy`
and `roster_named_buggy` set `NewestPossible` FALSE instead: those are
liveness traces (a member that missed the first commit; the "named"
poison refusing a scan after a crash), which the newest possible pick
answers and only vote 153's stalls on.

Runtime regressions (`tests/test_sync_multi.c`): the scan's legs around
an add and a remove (`scan_roster_around_an_add`,
`scan_roster_around_a_remove_a_device_missed`, built by failing chosen
device writes mid-commit so the code's own order makes each state),
`scan_roster_reads_a_remove_without_a_device` (the poison's old case,
answered by the newest possible pick),
`scan_roster_refuses_below_a_device_it_leaves_out` (the handle bound),
`scan_roster_counts_a_content_in_its_own_roster` (`OwnRoster`),
`scan_roster_counts_a_hidden_slot_at_the_newest_possible_gen`,
`roster_change_is_one_device`, `pick_prefers_its_own_roster` (the
`roster_largest_buggy` trace),
`scan_roster_answers_a_pool_that_removed_four`,
`a_roster_change_failing_after_a_write_wedges`,
`a_change_after_a_reopen_reserves_the_claims_roster`,
`an_added_device_it_cannot_write_refuses_the_add`,
`a_fresh_pools_first_commit_is_acknowledged_at_a_quorum`,
`a_change_short_of_a_quorum_refuses_before_writing`,
`a_reopen_claims_to_a_member_holding_no_uberblock`,
`a_faulted_slot_handed_a_blank_disk_opens_read_only`,
`a_fresh_retry_after_a_state_change_wedges`,
`a_change_counts_no_read_only_device`,
`a_member_whose_labels_cannot_be_read_is_missing`,
`an_added_read_only_device_refuses_the_add`,
`a_read_only_leaver_counts_no_vote`,
`a_fresh_retry_after_engine_data_wedges`,
`a_member_holding_only_a_misplaced_copy_is_placed_at_gen_1`,
`a_member_holding_only_a_misplaced_copy_is_an_unknown_vote`,
`a_blank_disk_swapped_in_is_missing` (vote 166: the split case mounts
read-only, where vote 153 refused it), and for the dead open
`a_dead_open_removes_a_missing_device`,
`a_dead_open_refuses_what_it_cannot_declare`,
`a_dead_open_reopens_after_its_removal_crashed` (the
`roster_dead_ownx_buggy` trace) and
`a_dead_open_leaves_ghosts_of_the_dead_devices_blocks`. Each rule switched off
in the code turns at least one of them red (mutation runs through
review round 5 of vote 164 and on each vote 166 commit, 2026-12-01), but two: `TiePossible` (every tie the code reaches was refused first by
the poison, so `roster_strict_tie_buggy.cfg` was its regression; since
the step-down the code refuses every tie) and the
poison counting a device whose copies of a gen read neither blank nor
valid as an unknown vote (as the pick counts a hidden device; no state
was built where that alone tips the count).

### `metadata_nonce.tla` — nonce uniqueness under multi-device

- `TypeOK`.
- `NonceUniqueness` — no two metadata encryptions ever share the
  same `(metadata_key, nonce)` pair, where `nonce = paddr || gen
  || pool_uuid`.

Fixed config (`DeviceStampPaddrs = TRUE`, the R15 F1 fix) clean at
51939 states.

Buggy config (`metadata_nonce_buggy.cfg`, `DeviceStampPaddrs = FALSE`,
pre-fix impl): depth-5 counterexample where two devices both reserve
`(paddr=1, gen=1)` under a shared `metadata_key` → NonceUniqueness
violated.

Spec-to-code: `src/alloc/alloc.c::stm_alloc_set_device_id` +
`stm_alloc_reserve` stamping device_id into paddr's top 16 bits.

### `data_nonce.tla` — a serial for each data write

- `NonceOnce` — no nonce is sealed under twice, though a refused write's
  block is free again at once, in the same generation (the code keeps those of a
  write outside a drain until a commit, which is one of the model's behaviours).
- `Opens`, `OpensAfterCrash` — a record's block holds what was sealed under
  that record's nonce, for the live records and for those of the last commit.

Four mutants: no serial (what a refused write leaves is sealed over under the
same nonce), a mount that claims no generation of its own (it writes in the one
that the writes before the crash had, and counts from one again), a refused cold
chunk that is free at once (its serial is always zero), and a block that a record
named and that is free at once (a crash brings back a record whose block holds
something else).

Spec-to-code: `src/sync/sync.c::sync_write_encrypt_store_piece` (Seal),
`sync_write_reserve_rollback` (Refused; a chunk's is
`cas_chunk_encrypt_and_write_locked`'s caller), `sync_write_index_commit_locked`
(Indexed), `src/extent/extent.c::build_nonce`.

### `device_lifecycle.tla` — roster state machine

- `RosterMonotonic` — `device_count` grows; REMOVED slots persist.
- `RedundancyPreservedOnRemove` — remove refused if live_count
  post-remove drops below `redundancy_floor`.
- `AddDeviceIdempotent` — re-adding a UUID already present is
  refused.
- `NoOrphanOnRemove` — a removed device's replicas are accounted
  for before state flip.
- `ReconcileRestoresState` — rejoin after fail restores the
  device to ONLINE with its pre-fail data intact.

Fixed config `device_lifecycle.cfg`: 4 devices, MirrorN=2, fully
enumerated. Large config (`device_lifecycle_large.cfg`) verified
10.6M states at depth 21.

Buggy config (`device_lifecycle_buggy.cfg`,
`RequireRedundancyCheck = FALSE`): `RedundancyPreservedOnRemove`
violated at depth 2.

The model's floor is `MirrorN`; the code's is the larger of the caller's
floor and the profile's mirror width (`sync_removal_floor`, every
removal path). With the caller's alone, a removal below the mirror width
committed and every later open refused STM_ECORRUPT (OPEN-BUGS (bg),
`a_removal_keeps_the_mirror_width`).

Spec-to-code: `src/pool/pool.c::add_device, remove_device,
fail_device, rejoin_device`.

### `evac.tla` — evacuation atomicity

- `TypeOK`.
- `EvacuationAtomic` — at every reachable state, every block `b`
  has `|replicas[b] ∩ Live| ≥ MirrorN`.
- `AtMostOneEvacuating` — pool's per-pool lock admits at most one
  concurrent evacuation.
- `RedundancyPreservedDuringEvacuation` — live count never dips
  below `MirrorN`.
- `NoTargetReplicasAfterComplete` — REMOVED slots hold no
  replicas for any block.

- No deadlock: the module's `Terminating` step is enabled only where no
  slot is EVACUATING, so TLC reports an evacuation left with no step as
  a deadlock.

Fixed config: 13 states at depth 5 for `(AllDevices={1,2,3}, Blocks={1,2},
MirrorN=2, AtomicEvacuation=TRUE, DrainCheckOnRemove=TRUE,
RemoveRefusesDuringEvac=TRUE)`.

Buggy configs:
- `evac_buggy.cfg` (`AtomicEvacuation = FALSE`): release-before-write
  model. `EvacuationAtomic` violated at State 3 (after Init →
  BeginEvacuation → ReleaseOnly).
- `evac_remove_no_drain_buggy.cfg` (`DrainCheckOnRemove = FALSE`):
  `stm_pool_remove_device` on data-bearing slot strips replicas
  silently. Violated at State 2.
- `evac_remove_during_evac_buggy.cfg` (`RemoveRefusesDuringEvac = FALSE`):
  `stm_pool_remove_device` without the R17 P2-2 guard (`pool.c` answers
  `STM_EBUSY` while any slot is EVACUATING). The invariants hold, progress
  does not: evacuate 1, remove the empty 3, and 2, the only ONLINE
  survivor, already holds both blocks, so 1 has no target and stays
  EVACUATING. TLC: "Deadlock reached".

Spec-to-code: `src/sync/sync.c::stm_sync_evacuation_step` +
safe-removal wrappers.

### `scrub.tla` — scrub state machine + β cb + γ durable (P5-5-α + β + γ)

- `TypeOK`, `StateMachineValid`, `CursorBounded`.
- `ProcessedCount` — verified + failed + repaired + unrepairable = cursor.
- `CallbackSetExclusivity` — `~CallbackSet ⇒ repaired = unrepairable
  = 0`; `CallbackSet ⇒ failed = 0`. The four counters split cleanly
  by mode; documents the impl branch on `verify_cb`.
- `CompletedIffDrained` — state = COMPLETED ⇒ cursor = NumBlocks.
- `IdleMeansZero` — IDLE ⇒ zero counters + cursor.
- `PauseResumeIdempotent` — snapshot_cursor > 0 ∧ state ∈
  {PAUSED, RUNNING} ⇒ cursor ≥ snapshot_cursor.
- `SnapshotPinnedWhilePaused` — state = PAUSED ⇒
  snapshot_cursor = cursor.
- `NoWorkWhenIdleOrCompleted` — step doesn't advance cursor
  outside RUNNING.
- **γ invariants**:
  - `DurableProcessedCount` — durable counters obey `ProcessedCount`
    (the durable side is a snapshot of in-RAM, which always
    satisfies ProcessedCount, so this lifts).
  - `CrashedMeansInRamFresh` — while `crashed = TRUE`, in-RAM is
    reset to Init values (state=IDLE, all counters=0). Only
    durable holds truth during the crashed window. Combined with
    Mount's assignment (`cursor' = d_cursor`, etc.), this
    structurally enforces "post-Mount cursor = last persisted
    cursor" — γ's load-bearing safety property.
  - `DurableCallbackSetExclusivity` — durable counters split by
    mode same as in-RAM. Persist copies in-RAM (which obeys
    CallbackSetExclusivity); Crash/Mount don't touch durable.

CONSTANTS:
- `NumBlocks` — total logical blocks to verify.
- `CorruptBlocks ⊆ 1..NumBlocks` — blocks that fail verify.
- `RepairableBlocks ⊆ CorruptBlocks` — β: blocks the cb classifies
  as REPAIRED. Vacuous when `CallbackSet = FALSE`.
- `CallbackSet ∈ BOOLEAN` — selects α-fallback (FALSE) vs β cb-mode
  (TRUE). Disables `StepCorrupt` when TRUE; disables `StepRepaired` /
  `StepUnrepairable` when FALSE.
- `BuggyResume ∈ BOOLEAN` — buggy-Resume toggle.
- **`WithCrash ∈ BOOLEAN`** (γ extension) — when TRUE, the
  `Crash` action is enabled (in-RAM zeroed, durable preserved,
  `crashed` flag set). Mount restores in-RAM from durable and
  clears `crashed`. While `WithCrash = FALSE`, crash never fires
  and the spec collapses to α/β legacy behavior.

Actions:
- `Start` / `Restart` / `Reset` / `Pause` / `Resume` / `Complete` —
  state-machine transitions; counters reset on Start/Restart/Reset.
- `StepClean(b)` — clean block; bumps `verified`. Same in α and β.
- `StepCorrupt(b)` — α-fallback only (guarded by `~CallbackSet`):
  raw read failed; bumps `failed`.
- `StepRepaired(b)` — β-only (guarded by `CallbackSet`); cb returned
  REPAIRED for `b ∈ RepairableBlocks`. Bumps `repaired`.
- `StepUnrepairable(b)` — β-only; cb returned UNREPAIRABLE for
  `b ∈ CorruptBlocks \ RepairableBlocks`. Bumps `unrepairable`.
- **γ — `Persist`**: copies in-RAM state to durable shadow.
  Models `stm_sync_commit` capturing the live scrub state.
- **γ — `Crash`** (gated on `WithCrash`): zeros in-RAM, sets
  `crashed = TRUE`, durable preserved.
- **γ — `Mount`**: restores in-RAM from durable, clears
  `crashed`. Other actions are blocked while `crashed`.

Fixed-α config (`scrub.cfg`, `CallbackSet=FALSE`,
`RepairableBlocks={}`, `WithCrash=FALSE`): all invariants hold;
collapses to α legacy.

Fixed-β config (`scrub_beta.cfg`, `CallbackSet=TRUE`,
`CorruptBlocks={2,3}`, `RepairableBlocks={2}`, `WithCrash=FALSE`):
exercises StepClean on block 1, StepRepaired on block 2,
StepUnrepairable on block 3. All invariants hold including
`CallbackSetExclusivity` (failed = 0 throughout).

**Fixed-γ config (`scrub_durable.cfg`, `CallbackSet=FALSE`,
`WithCrash=TRUE`)**: enables `Persist` / `Crash` / `Mount`
actions on top of α. Verifies `CrashedMeansInRamFresh`,
`DurableProcessedCount`, `DurableCallbackSetExclusivity` end-to-
end across crash boundaries.

**Fixed-β+γ config (`scrub_beta_durable.cfg`, `CallbackSet=TRUE`,
`WithCrash=TRUE`)** — added in R26 P3-2 close: cross-product of β
cb-mode and γ crash-recovery. Universe: `CorruptBlocks={2,3}`,
`RepairableBlocks={2}`, `WithCrash=TRUE`. Confirms no exclusivity
tear AT THE SPEC LEVEL across β + crash + mount. The C-level
β-resume-without-cb gap (cb is in-RAM only, lost across mount) is
closed by the relaxed `stm_scrub_set_verify_cb` guard (R26 P1-1).

Buggy-α config (`scrub_buggy.cfg`, `BuggyResume = TRUE`,
`CallbackSet=FALSE`, `WithCrash=FALSE`): `PauseResumeIdempotent`
violated at State 5 with 5-step trace
`Init → Start → StepClean(1) → Pause → Resume`.

Spec-to-code: `src/scrub/scrub.c::stm_scrub_{start, pause, resume,
reset, step, set_verify_cb}` + SPEC-TO-CODE table inline at top of
scrub.c. Per-block β cb dispatch in `scrub_verify_range_locked`.
γ durable wiring: `scrub_persist_cb` (impl helper bound at
`stm_scrub_create` via `stm_sync_set_scrub_persist_cb`); restore
on `stm_scrub_create` via `stm_sync_get_scrub_durable_bytes` +
`stm_ub_scrub_state_unpack`. On-disk format: `ub_scrub_state[64]`
in `stm_uberblock` (v8 layout, see reference/07-sb-sync.md).

### `bptr.tla` — production scrub β cb protocol (P6-1 spec scaffold)

Models the protocol the production-default β scrub verify-callback
follows when invoked at one paddr: walk the bptr's replica list,
csum-gate every read, pick the first OK source, rewrite each non-OK
replica, verify each rewrite by reading it back + re-checking the
csum, emit a repair-log entry per rewrite, return the
`stm_scrub_verify_outcome`.

Invariants (all four `result ∈ {OK, REPAIRED, UNREPAIRABLE}` paths):

- `TypeOK`.
- `NoSilentCorruption` — `picked > 0 ⇒ read_outcome[picked] = OK`.
  Csum-gate honored on every read; bytes from a CORRUPT or FAILED
  replica are never returned to the caller as "good". This is the
  ARCH §7.16.3 anti-self-healing invariant at the protocol level.
- `WriteVerifyMandatory` — `result = REPAIRED ⇒` every
  `rewrite_outcome[j] ∈ {NONE, OK_VERIFIED}`. ARCH §7.15.3
  "don't trust a writeback without confirmation".
- `ResultSoundness` — terminal classification matches evidence:
  - `OK` ⇒ no rewrite happened.
  - `REPAIRED` ⇒ ≥1 rewrite happened ∧ none recorded `FAIL`.
  - `UNREPAIRABLE` ⇒ no source picked OR some rewrite recorded
    `FAIL`.
- `LogIntegrity` — every emitted log entry corresponds to a
  rewrite that actually landed AND carries the picked source's
  index. ARCH §7.15.4 repair-log integrity at the protocol level.
  **C-side coverage (P7-15)**: `stm_repair_log_index_emit`
  validates `target_replica_idx ≠ source_replica_idx` (else
  STM_EINVAL) at the API boundary; the production scrub β cb
  (`sync_scrub_verify_cb`) emits exactly one entry per Phase-3
  rewrite (both success and failure paths), with the picked
  source's index threaded through. Persistence is the per-pool
  single-leaf btnode tree at `ub_repair_log_root` (UB v16).
- `NoOriginalOKMeansUnrepairable` — at `phase = DONE`, if no
  replica was originally OK, the cb returns `UNREPAIRABLE`. The
  cb never invents good bytes.
- `AllInitialOKMeansOK` — at `phase = DONE`, if every replica was
  originally OK, no rewrite happens and `result = OK`. The cb does
  not waste I/O on a healthy block.

CONSTANTS:

- `NReplicas` ≥ 1 — number of replicas in the bptr.
- `InitialReplicaStates ∈ 1..NReplicas → {OK, CORRUPT, FAILED}` —
  pre-cb on-disk state of each replica. Modeled abstractly:
  - `OK` reads return bytes that match the bptr csum.
  - `CORRUPT` reads return bytes that fail csum (silent bit-rot).
  - `FAILED` reads return I/O error.
  Bound to a sequence literal via the `<-` override in each cfg
  (see `ReplicaStates_*` named functions in `bptr.tla`).
- `RewriteCanFail ∈ BOOLEAN` — when TRUE, model nondeterministic
  hardware-level write failure (writes can produce `FAIL`
  outcomes even after a "successful" submit).
- `BuggyAcceptCorrupt ∈ BOOLEAN` — buggy variant. Skips the csum
  gate on read; accepts CORRUPT replicas as source.
- `BuggyNoVerifyWriteback ∈ BOOLEAN` — buggy variant. Skips
  read-back-after-rewrite; records `OK_UNVERIFIED` instead of
  `OK_VERIFIED` / `FAIL`.

Actions:

- `ScanRead(i)` — read replica `i`, set `read_outcome[i]`, pick `i`
  as source if it passes the csum gate (or, in buggy mode, if it
  returns any bytes including CORRUPT).
- `ScanComplete` — all replicas read; transitions to REWRITE if
  source picked, else terminates with `result = UNREPAIRABLE`.
- `RewriteReplica(j)` — only when `j ≠ picked` and `read_outcome[j]`
  is non-OK. Records writeback outcome (verified or, in buggy
  variant, unverified). Emits a log entry per rewrite.
- `RewriteComplete` — all bad replicas rewritten; classifies
  `result` per `ResultSoundness`.

Fixed config (`bptr.cfg`, `NReplicas=3`,
`InitialReplicaStates = <<OK, CORRUPT, FAILED>>`,
`RewriteCanFail=TRUE`): exercises pick + rewrite + write-fail +
write-success branches. 29 states at depth 8. All seven invariants
hold.

Buggy configs:

- `bptr_accept_corrupt_buggy.cfg`
  (`BuggyAcceptCorrupt=TRUE`, `<<CORRUPT, OK>>`):
  cb stops on first read regardless of csum; picks the CORRUPT
  replica as source. `NoSilentCorruption` violated at depth 1
  (the very first ScanRead).
- `bptr_no_verify_writeback_buggy.cfg`
  (`BuggyNoVerifyWriteback=TRUE`, `<<OK, CORRUPT>>`):
  cb skips read-back-after-rewrite; records OK_UNVERIFIED on the
  rewrite. `WriteVerifyMandatory` violated at phase = DONE.

Spec-to-code (forward reference): the production scrub cb that
this spec governs is **not yet implemented**. Land in a follow-on
P6-1 chunk once the paddr → bptr resolver infrastructure exists
(extent records / dataset-tree → bptr mapping). The β cb shape is
already in place in `include/stratum/scrub.h`
(`stm_scrub_verify_cb` typedef + `stm_scrub_set_verify_cb` API);
the spec captures what a real implementation must satisfy.

Out of scope for `bptr.tla`: paddr→bptr resolution (P6 dataset
infrastructure), concurrency (cb runs single-threaded under
`sc->lock` + `pool->rdlock`), AEAD vs BLAKE3 csum specifics
(modeled abstractly as a boolean gate).

### `dataset.tla` — pool-wide dataset hierarchy + index tree (P6-2 spec scaffold)

Models the dataset index tree's STRUCTURAL invariants under the
four atomic operations Create / Destroy / Rename / Move. The
dataset index lives at `ub_main_root` per ARCH §8.3.2 — an
existing uberblock slot, no format break.

Invariants:

- `TypeOK`.
- `RootInvariant` — RootId (1) is always PRESENT, has `parent = 0`,
  carries the sentinel name. Root is undestroyable, unrenameable,
  unmoveable.
- `ForestStructure` — every PRESENT dataset's chain of PRESENT
  parents reaches RootId by bounded depth. Cycles, orphan
  subtrees (parent destroyed while children remain), and isolated
  subgraphs all violate this. The walk is `PresentAncestor` —
  intermediate parents must themselves be PRESENT.
- `SiblingNameUnique` — among PRESENT siblings (same parent),
  names are pairwise distinct. Path resolution under any parent
  is deterministic.
- `IdMonotonic` — ids are assigned strictly increasing via
  `next_id`; never recycled after Destroy. Per ARCH §8.3.1 ids
  are "stable across renames"; the strict-monotonic policy is
  the natural ABA-avoidance for refcount-based references.
- `BirthTxgMonotonic` — every dataset's `created_txg ≤ current_txg`.
  No records "from the future". ARCH §8.5.1.
- `CreatedTxgStable` — Destroy doesn't reset `created_txg`;
  structurally enforced by `UNCHANGED` in Destroy.

CONSTANTS:

- `MaxDatasets ≥ 1` — bound on the dataset population. RootId (1)
  always exists from Init; ids 2..MaxDatasets are created on demand.
- `Names` — finite set of name tokens for child labels. The
  fixed config uses `{"n1", "n2"}`; the root carries the sentinel
  `"_ROOT_"` not in Names.
- `MaxTxg ≥ 1` — bounds how far `current_txg` advances. Each
  Create bumps `current_txg` by 1.
- Buggy variants:
  - `BuggyAllowCycles` — Move accepts a target parent that is a
    descendant of the moved dataset.
  - `BuggyAllowDuplicateName` — Create / Rename / Move skip the
    sibling-name-availability check.
  - `BuggyDestroyNonLeaf` — Destroy accepts a dataset with
    PRESENT children.

Actions:

- `Create(p, n)` — allocate `next_id`, set `parent = p`, set
  `name = n` (∈ Names), bump `current_txg` and `created_txg[next_id]`.
- `Destroy(d)` — mark d ABSENT. Refused for RootId and (under
  fixed policy) datasets with PRESENT children.
- `Rename(d, n)` — change `name[d]` to `n` (∈ Names) under the
  sibling-uniqueness gate.
- `Move(d, p)` — change `parent[d]` to `p` under the
  no-cycle gate (`d` is not an ancestor of `p` along raw
  parent[]) and the sibling-uniqueness gate.

Fixed config (`dataset.cfg`, `MaxDatasets=3`, `Names={"n1", "n2"}`,
`MaxTxg=4`): exercises Create + Destroy + Rename + Move + cycle
prevention + sibling-name uniqueness. 43 states at depth 7. All
seven invariants hold.

Buggy configs:

- `dataset_cycles_buggy.cfg` (`BuggyAllowCycles=TRUE`): Move
  accepts a descendant target. Reachable cycle: Create(1,"n1")
  yields id=2; Create(2,"n2") yields id=3 child of 2; Move(2,3)
  under buggy policy makes parent[2]=3 while parent[3]=2 — cycle.
  `ForestStructure` violated.
- `dataset_dup_name_buggy.cfg` (`BuggyAllowDuplicateName=TRUE`):
  Create allows a name in use. Reachable: Create(1,"n1") +
  Create(1,"n1") under buggy policy yields two siblings of root
  both named "n1". `SiblingNameUnique` violated.
- `dataset_destroy_non_leaf_buggy.cfg` (`BuggyDestroyNonLeaf=TRUE`):
  Destroy accepts a non-leaf parent. Reachable: Create(1,"n1") +
  Create(2,"n2") + Destroy(2) under buggy policy yields PRESENT
  dataset 3 with `parent[3]=2` and `state[2]=ABSENT` — orphan.
  `ForestStructure` violated (PresentAncestor walks 3 → 2(ABSENT)
  → FALSE).

Spec-to-code (forward reference): the C implementation of the
dataset index tree is **not yet in this commit**. Lands in a
follow-on chunk under `src/dataset/`, populating the existing
`ub_main_root` slot with a btree of `stm_dataset_index_entry`
records. The four operations map 1:1 to the spec actions; the
btree mechanism layer (structural.tla / balanced.tla / merge.tla)
underpins the storage. Property inheritance, snapshots, and
clones are separate specs / chunks (ARCH §8.4 / §8.5 / §8.6).

Out of scope for `dataset.tla`: property inheritance (separate
spec); snapshots and clones (separate specs); send/recv; per-
connection 9P namespaces; the btree mechanism layer that stores
the entries; crash/commit boundaries (covered by quorum.tla).

### `snapshot.tla` — snapshot lifecycle (P6-3 spec scaffold; P7-8 extent_txg)

Models the snapshot LIFECYCLE for a single dataset's snapshot
chain — Create / Delete / Hold / Release / Write — capturing
ARCH §8.5's load-bearing properties without yet diving into the
question which blocks go back (`dead_tree.tla`).

P7-8 extended the spec with a separate `sync_gen` counter
(modeling `sync.current_gen` from the impl) distinct from the
snap-index `current_txg`. Each `Write` action bumps `sync_gen` —
not `current_txg` — capturing the impl reality that extent
writes happen on the sync's commit-gen counter, not the snap-
index's. `SnapshotCreate` captures `sync_gen` as a per-snap
`snap_extent_txg` field; this is the value send/recv's incremental
filter uses to bound `extent.gen`. The pre-P7-8 spec collapsed
both counters into `current_txg`, which hid the impl's counter-
space mismatch.

Invariants:

- `TypeOK`.
- `BirthTxgMonotonic` — every snapshot's `created_txg ≤ current_txg`.
  No "future-dated" snapshots (snap-index counter).
- `HoldPreventsDelete` — encoded as `snap_held[s] ⇒ Present(s)`.
  A held snap can't transition to ABSENT; a deleted snap's hold
  must have been released first.
- `ChainTxgOrdered` — along the `snap_prev` chain (filtering
  ABSENT links), `created_txg` strictly decreases. Older
  snapshots in the chain were genuinely created earlier.
- `ChainAcyclic` — bounded walk along `snap_prev` never returns
  to the starting snap. Chain is a back-pointer linked list,
  not a cycle.
- `MostRecentValid` — `most_recent_snap` is `NoSnap` or refers
  to a previously-allocated id (id < `next_snap_id`).
- `SnapIdMonotonic` — ids assigned strictly increasing via
  `next_snap_id`; never recycled. Allocated ids have
  `created_txg > 0`; unallocated ids stay zero-initialized.
- `ExtentTxgBoundedBySync` (P7-8) — every snap's captured
  `snap_extent_txg ≤ sync_gen`. Captured monotonically; sync_gen
  never decreases. A buggy impl that stamps a future-dated
  extent_txg violates this.
- `ChainExtentTxgOrdered` (P7-8) — along the `snap_prev` chain
  (skip ABSENT), `snap_extent_txg` is non-decreasing — older has
  ≤ newer. Equality is reachable: two SnapshotCreates with no
  intervening Write share the same captured `sync_gen`.

CONSTANTS:

- `MaxSnaps ≥ 1` — snap-chain population cap (ids 1..MaxSnaps).
- `MaxTxg ≥ 1` — bounds both `current_txg` and `sync_gen`.
- `TreeRoots` — finite set of abstract tree-root values. Live
  dataset's tree_root cycles through the set on Write (modeling
  COW emitting a new root).
- Buggy variants:
  - `BuggyDeleteWithHold` — SnapshotDelete proceeds even when
    `snap_held[s]` is TRUE.
  - `BuggyChainOutOfOrder` — SnapshotCreate uses an arbitrary
    `created_txg` instead of `current_txg + 1`.
  - `BuggyExtentTxgUnbounded` (P7-8) — SnapshotCreate stamps an
    arbitrary `snap_extent_txg` instead of capturing `sync_gen`.

Actions:

- `Write` — bump `sync_gen` (NOT `current_txg`), switch
  `live_tree_root` to a different value (COW emits a new root).
  Models a sync_commit landing extents at gen=sync_gen+1.
- `SnapshotCreate` — atomically: allocate `next_snap_id`, capture
  `(live_tree_root, current_txg + 1, sync_gen, most_recent_snap)`,
  bump `most_recent_snap` and `current_txg`. ARCH §8.5.3 O(1).
  P7-8: `sync_gen` is captured but NOT bumped at create.
- `SnapshotDelete(s)` — mark s ABSENT. Refused (fixed policy)
  if `snap_held[s]`. What goes back then: `dead_tree.tla`.
- `SnapshotHold(s) / SnapshotRelease(s)` — toggle hold flag.
  Held snaps refuse delete.

Fixed config (`snapshot.cfg`, `MaxSnaps=3, MaxTxg=5,
TreeRoots={"r0","r1"}`): exercises Create + Write + Delete +
Hold + Release combinations + chain ordering + extent_txg
capture. 3975 distinct states at depth 12 (post-P7-8 separate
`sync_gen` widens the state space). All nine invariants hold.

Buggy configs:

- `snapshot_delete_held_buggy.cfg` (`BuggyDeleteWithHold=TRUE`):
  Delete proceeds with `snap_held=TRUE`. Reachable: Create →
  Hold → Delete leaves snap_state=ABSENT and snap_held=TRUE
  simultaneously. `HoldPreventsDelete` violated.
- `snapshot_chain_disorder_buggy.cfg` (`BuggyChainOutOfOrder=TRUE`):
  Create chooses arbitrary `created_txg` ∈ 0..MaxTxg. When the
  second snap's `created_txg` ≤ the first's, the chain's
  strictly-decreasing-along-prev property breaks.
  `ChainTxgOrdered` violated.
- `snapshot_extent_txg_unbounded_buggy.cfg` (`BuggyExtentTxgUnbounded=TRUE`,
  P7-8): Create chooses arbitrary `snap_extent_txg` ∈ 0..MaxTxg.
  Reachable at state 2: snap_extent_txg = 1, sync_gen = 0.
  `ExtentTxgBoundedBySync` violated immediately.
- `snapshot_rollback_skip_consult_buggy.cfg` (`BuggyRollbackSkipsConsult=TRUE`,
  TLY-A5): `Rollback` skips the marker-consultation gate. Reachable:
  Create → `MarkCompromised(1)` → `Rollback(1)` with `force=FALSE`
  sets `did_unsafe_rollback=TRUE`. `RollbackBlockedIffCompromised`
  violated.

### TLY-A5 extension — rollback compromise marking

`snapshot.tla` gained a per-snapshot `snap_compromised` flag,
`MarkCompromised` / `UnmarkCompromised` actions, and a `Rollback`
action modeling the **admission gate only** (the rollback mechanism
— tree-swap, block reclamation — belongs to the post-Thylacine Phase
9.7 spec). New invariant `RollbackBlockedIffCompromised`
(`~did_unsafe_rollback`) — a rollback to a compromised snapshot never
proceeds without the `force` flag; the same invariant holding across
every `UnmarkCompromised`/`Rollback` interleaving is the
unmark-races-rollback proof. The marker is inert w.r.t. every pre-A5
invariant (non-perturbation — `Mark`/`Unmark`/`Rollback` UNCHANGED
every variable those invariants constrain). See
`docs/thylacine-a5-design.md` section 10.

Spec-to-code (forward reference): the C implementation of the
snapshot index tree is **not yet in this commit**. Lands in a
follow-on chunk under `src/snapshot/` (or alongside
`src/dataset/`), populating the existing `ub_snap_root` slot
(no format break) per ARCH §5.6 + §8.5.2.

Out of scope for `snapshot.tla`:
- Which blocks a snapshot names and when one goes back (ARCH §8.5.5):
  `dead_tree.tla`.
- Snapshot rollback MECHANISM (ARCH §8.10) — Phase 9.7 spec. TLY-A5
  models only the rollback admission gate.
- Multi-dataset snapshot indexing; spec covers a single dataset's
  chain.
- Send/recv use of birth-txg for incremental diffs (ARCH §8.7.4);
  builds on `BirthTxgMonotonic`.
- The btree mechanism layer that stores snapshot entries (covered
  by structural.tla / balanced.tla / merge.tla).

### `property.tla` — per-dataset property inheritance (P6-4 spec scaffold)

Models the property-resolution algorithm per ARCH §8.4: local
override, inheritable walk to nearest ancestor, non-inheritable
short-circuit to pool default, immutable-at-create properties.

Resolution semantics (`Effective(d, p)`):

```
if local_set[d][p]:           return local_value[d][p]
if p NOT inheritable:          return PoolDefault[p]
if parent[d] == 0 (root chain): return PoolDefault[p]
else:                          return Effective(parent[d], p)
```

Invariants:

- `TypeOK`.
- `RootInvariant` — root present, parent 0.
- `LocalOverrideWins` — `local_set[d][p] ⇒ Effective(d, p) =
  local_value[d][p]`. Local override never shadowed by an ancestor.
- `NonInheritableNoWalk` — for `p ∉ InheritableProperties`, if d has no
  local set, `Effective(d, p) = PoolDefault[p]`. Never walks parent
  chain. ARCH §8.4.2 calls out quota / reservation as non-inheritable.
- `InheritFromParent` — for `p ∈ InheritableProperties` without a local
  set on d, `Effective(d, p) = Effective(parent[d], p)`. The recursion
  IS the spec.
- `ImmutableEncryption` — encoded via the ghost flag
  `immutable_was_mutated`, set TRUE iff a SetProperty / ClearProperty
  fires on `p ∈ ImmutableProperties` post-Create. Stays FALSE under
  fixed policy because both actions refuse those fires.

CONSTANTS:

- `MaxDatasets ≥ 1` — bound on dataset population.
- `Properties` — finite set of property names. Test uses
  `{"compress", "quota", "encryption"}`.
- `InheritableProperties ⊆ Properties` — non-inheritable = the rest.
- `ImmutableProperties ⊆ Properties` — set at Create, unchangeable.
  Disjoint from `InheritableProperties` per ASSUME.
- `PropertyValues` — finite set of value tokens.
- `PoolDefault: Properties → PropertyValues` — function via `<-`
  override; the named function `PoolDefault_All_v1` in the spec
  fills it.
- Buggy variants:
  - `BuggyInheritNonInheritable` — non-inheritable properties walk
    the parent chain (just like inheritable). Violates
    `NonInheritableNoWalk`.
  - `BuggyMutateEncryption` — Set/Clear allow mutating an
    ImmutableProperty post-Create. Violates `ImmutableEncryption`.

Actions:

- `CreateChild(p, immutable_vals)` — new dataset under p; every
  ImmutableProperty pre-set with a chosen value; other properties
  start un-locally-set.
- `Destroy(d)` — d must be a leaf in the present forest.
- `SetProperty(d, p, v) / ClearProperty(d, p)` — local set / unset.
  Refuses `p ∈ ImmutableProperties` under fixed policy.

Fixed config (`property.cfg`, `MaxDatasets=2`, `Properties={"compress",
"quota", "encryption"}`, inheritable `{"compress"}`, immutable
`{"encryption"}`, values `{"v1", "v2"}`): exercises every resolution
path. 1040 distinct states at depth 11. All six invariants hold.

Buggy configs:

- `property_inherit_non_inh_buggy.cfg` (`BuggyInheritNonInheritable=
  TRUE`): non-inheritable walks parent chain. Reachable: SetProperty(
  root, "quota", "v2"); CreateChild; child has no local quota;
  Effective(child, "quota") under buggy returns "v2" (root's local)
  instead of PoolDefault["v1"]. `NonInheritableNoWalk` violated.
- `property_mutate_immutable_buggy.cfg` (`BuggyMutateEncryption=
  TRUE`): Set/Clear allow mutating ImmutableProperty. Reachable:
  CreateChild + SetProperty(child, "encryption", "v2") fires;
  `immutable_was_mutated` flips TRUE; `ImmutableEncryption` violated.

Spec-to-code (forward reference): impl maps `Effective(d, p)` to
the inheritance walk in `src/dataset/` (or wherever the property
system lands). The C side will cache effective values per-dataset
to avoid recomputing the walk per access.

Out of scope for `property.tla`:
- Dataset Create/Destroy/Rename/Move structural invariants —
  covered by `dataset.tla`.
- Property storage encoding (local_props bit-vector, ARCH §8.4.3)
  — impl-side concern.
- Property cache invalidation — runtime efficiency, not safety.
- The 12+ canonical properties (§8.4.2 table); spec uses an
  abstract trio.

### `clone.tla` — clone (writable snapshot) lifecycle (P6-5 spec scaffold)

Models the dataset / snapshot interaction that arises when datasets
clone from snapshots per ARCH §8.6. A clone is a dataset with
`origin_snap_id ≠ NoOrigin`; it depends on the snapshot it cloned
from (the origin snap can't be deleted while clones reference it).
Promote breaks the dependency.

Invariants:

- `TypeOK`.
- `RootInvariant` — root present + origin = NoOrigin (root never a
  clone).
- `CloneOriginPresent` — every PRESENT clone's `origin_snap_id`
  refers to a PRESENT snapshot. No dangling clone-origin
  references.
- `SnapWithClonesUndeletable` — a snapshot with at least one PRESENT
  clone cannot be ABSENT. ARCH §8.6.2 "Clone holds its origin
  snapshot."
- `PromoteIsTerminalForOrigin` / `NoOriginMeansNotClone` — after
  Promote, the dataset is no longer a clone (origin = NoOrigin).
- `DatasetIdMonotonic` / `SnapIdMonotonic` — both id axes only grow.

CONSTANTS:

- `MaxDatasets ≥ 1` — bound on dataset population.
- `MaxSnaps ≥ 1` — bound on snapshot population.
- `BuggyDeleteSnapWithClones` — buggy variant. SnapDelete proceeds
  even when the snap has PRESENT clones.

Actions:

- `SnapCreate` — allocate a new snap (abstracted from snapshot.tla;
  clone.tla doesn't re-prove the chain ordering).
- `SnapDelete(s)` — refused (fixed) when `HasClones(s)`.
- `CloneCreate(s)` — new dataset with `dataset_origin = s`. Requires
  `SnapPresent(s)`.
- `CloneDestroy(c)` — mark a (clone or non-clone) dataset ABSENT.
- `Promote(c)` — clone's `origin = NoOrigin`; c is now a non-clone
  dataset. ARCH §8.6.2 "Clone becomes the original."

Fixed config (`clone.cfg`, `MaxDatasets=3`, `MaxSnaps=2`): exercises
SnapCreate + CloneCreate + SnapDelete refused + CloneDestroy +
Promote interactions. 161 states at depth 11. All seven invariants
hold.

Buggy config:

- `clone_delete_snap_with_clones_buggy.cfg`
  (`BuggyDeleteSnapWithClones=TRUE`): SnapDelete proceeds while
  HasClones. Reachable: SnapCreate → CloneCreate(snap=1) →
  SnapDelete(1) under buggy policy makes the clone reference an
  ABSENT snap. `CloneOriginPresent` violated.

Spec-to-code (forward reference): the C impl of clones extends the
existing dataset module with an `origin_snap_id` field +
clone-aware Create / Promote APIs. Persistent storage chunk wires
the field through ub_main_root's btree records. NOT in this
chunk.

Out of scope for `clone.tla`:
- Full ARCH §8.6.2 promote semantics (snap becomes descendant of
  the promoted clone). MVP models promote as "clear origin
  dependency".
- Forest invariant for clones — composes with dataset.tla.
- Snapshot chain ordering — covered by snapshot.tla.
- Block-level COW divergence after clone — `dead_tree.tla`'s
  territory.
- Cross-dataset reflinks (ARCH §8.6.3) — separate.

### `dead_tree.tla` — what only snapshots name (votes 53, 55)

One dataset, its blocks, and its snapshots numbered in the order they were
taken. A block carries `born`, the newest number when it was written; dropped
from the live tree it gets `died`, the newest number at the drop. The code writes
generations for the numbers, the capture's own for a snapshot's.

Actions, each a commit:

- `Write(b)`.
- `Drop(b)` -- with no PRESENT snapshot in `(born, last]` the block is free at
  once, else it gets its entry (`stm_snapshot_index_overwrite_block` and its
  siblings).
- `Take`.
- `Delete(s)` -- marks s, and frees nothing (`stm_snapshot_delete`).
- `Collect(s)` -- frees one entry nobody holds, or goes on to the next death;
  `reached[s]` is the cursor in the record (`stm_snapshot_collect`).
- `Rollback(s)` -- the newer snapshots end, s's live tree comes back, the entries
  of blocks that live again are struck, everything born since is freed
  (`stm_snapshot_rollback_lists` and the walks of fs.c).

Invariants:

- `NothingHeldIsFree` -- a freed block is in no live tree and no view.
- `EntrySaysWho` -- a snapshot's view holds a dropped block exactly when the two
  numbers say so. The rest rests on it.
- `OneOwner` -- live, listed and freed exclude each other: no double free.
- `NothingLost` -- every block written is one of the three.
- `NothingKept` -- when no delete owes anything, every entry has a holder: no leak.
- `ViewIsWhole` -- what a view names is live or listed.

The mutants: a drop frees what is held (`drop_frees_held`) or makes no entry
(`drop_forgets`); a delete's collector frees all that died under s
(`delete_frees_list`), or is never started (`delete_owes_nothing`); the collector asks
only the number below its own for a holder (`collect_one_gap`), goes on from a
death it has not finished (`collect_leaves_some`), or ends after the death its
snapshot was taken at (`collect_stops_at_own`); a rollback leaves the entry of a block
that lives again (`rollback_keeps_entry`) or does not free what was born since
(`rollback_forgets_new`).

Out of scope: holds and the chain (`snapshot.tla`), clones (`clone.tla`,
`clone_refs.tla`), counts of cold references (`cold_rollback.tla`).

### `extent.tla` — per-(dataset, ino) extent layout (P7-1 entry; P7-2 C impl + P7-3 persistence landed)

Models the LOGICAL extent layer that connects datasets (the
namespace P6 built) to actual stored bytes. Entry chunk for
Phase 7. Sibling specs:

- `allocator.tla` — `NoReuseInSameGen` (extent.tla treats paddrs as
  fresh from the allocator).
- `data_nonce.tla` — the nonce of a data write.
- `dead_tree.tla` — extent.tla's Overwrite is the C-impl trigger
  for dead_tree.tla's `Drop` on each dropped extent's paddr.
- `metadata_nonce.tla` — multi-device paddr stamping.

Actions:

- `Write(ds, ino, off, len, paddr)` — insert fresh extent at
  `(off, len)`. Preconditions: paddr fresh, `off + len ≤
  MaxFileBlocks`, `len ≥ 1`, no overlap with existing in-(ds, ino)
  extents.
- `Overwrite(ds, ino, off, len, new_paddr)` — drop the
  overlapping olds, insert the fresh extent. The C impl pairs each
  drop with a `OverwriteBlock(old.paddr)` call into the snapshot
  layer (composition deferred to the C impl, not modeled in TLC).
- `Truncate(ds, ino, new_size)` — drop extents whose `off ≥
  new_size`. **P7-9 refinement**: if exactly one extent crosses
  the boundary (`off < new_size < off + len`), it is REPLACED
  by a shrunk extent at the same off, `len = new_size - off`,
  encrypted under a FRESH replica set (`new_replicas \cap
  used_paddrs = {}`), `gen = current_txg`. The C impl seals the
  prefix under a serial of its own and realizes this via
  `stm_sync_truncate` (read+decrypt+re-encrypt+drop-route).
- `DeleteFile(ds, ino)` — drop all extents for (ds, ino).
- `Reflink(src, dst_ds, dst_ino, dst_off)` — **P7-16**: insert a
  copy of source extent `src` at `(dst_ds, dst_ino, dst_off)`
  inheriting `replicas`, `gen`, `key_id`, AND `origin_*` from
  src. Preconditions: `src ∈ extents`, `dst_off + src.len ≤
  MaxFileBlocks`, `<dst_ds, dst_ino> ≠ <src.ds, src.ino>`, no
  dst overlap. `used_paddrs` UNCHANGED — Reflink reuses existing
  paddrs without issuing new ones. Allocator refcount bumps on
  shared paddrs are an `allocator.tla` concern; extent.tla just
  records the sharing. Toggleable via the `DisableReflink` cfg
  constant for state-space-bounded configs.
- `AdvanceTxg` — bump current_txg.

Invariants:

- `TypeOK` (now includes `origin_dataset_id ∈ DatasetIds`,
  `origin_ino ∈ InoIds`, `origin_off ∈ FileOffsets`; P7-16).
- `NoOverlapWithinIno` — load-bearing: two distinct extents in
  the same (ds, ino) cannot cover overlapping byte ranges.
  Reads must resolve to ≤ 1 extent.
- `LengthPositive` — every extent has `len ≥ 1`.
- `BirthTxgBound` — every extent's `gen ≤ current_txg`.
- `AllExtentsInBounds` — `off + len ≤ MaxFileBlocks`.
- `PaddrFreshness` — every extent's replica paddrs are in
  `used_paddrs`. The monotonic-grow property + the `replicas ∩
  used_paddrs = ∅` precondition on Write/Overwrite + Reflink's
  `UNCHANGED used_paddrs` together preserve the invariant.
- `SharedReplicasAreCohabit` (P7-16; replaces the prior
  `LiveReplicasDisjoint`). Two distinct extent records sharing
  ANY replica paddr MUST share the WHOLE replica set AND the
  same `gen`, `key_id`, `origin_ds`, `origin_ino`, AND
  `origin_off`. Pins legitimate-sharing pattern: a paddr in any
  live extent can be re-referenced ONLY via reflink (whole-
  extent inheritance), not via partial allocator-fresh handout.
- `OriginConsistentInBounds` (P7-16) — every extent's
  `origin_off + len ≤ MaxFileBlocks`. Origin must address a byte
  range that fits in the origin file.

CONSTANTS (bounded TLC scope):

- `MaxDatasets ≥ 1`, `MaxInos ≥ 1`, `MaxFileBlocks ≥ 1`,
  `MaxPaddrs ≥ 1`, `MaxTxg ≥ 1`, `MaxReplicasPerExtent ≥ 1`,
  `MaxKeyIds ≥ 1` (P7-10).
- `DisableReflink` (P7-16) — when TRUE, the `Reflink` action is
  excluded from `Next`. Used to keep state-space-bumped cfgs
  (e.g., `extent.cfg`'s P7-9 partial-shrink coverage) tractable.
  Set FALSE in `extent_keyids.cfg`, `extent_reflink.cfg`,
  `extent_reflink_blocks.cfg` and `extent_keyids_reflink.cfg` to
  exercise Reflink, alongside key_id rotation in the keyids two.
- `BuggyWriteAllowsOverlap` — Write skips no-overlap
  precondition. `NoOverlapWithinIno` fires.
- `BuggyZeroLength` — Write allows `len = 0`. `LengthPositive`
  fires.
- `BuggyOverwriteForgetsDrop` — Overwrite inserts the new without
  dropping overlapping olds. `NoOverlapWithinIno` fires.
- `BuggyReplicaPaddrCollision` — Write skips replica freshness
  check. `SharedReplicasAreCohabit` fires (because partial
  overlap is rejected; P7-6 + P7-16 invariant strengthening).
- `BuggyReflinkRotatesOrigin` (P7-16) — Reflink mutates origin
  to dst's live identity (`origin_* = (dst_ds, dst_ino,
  dst_off)`) instead of inheriting from src. Two extents end up
  with the same `replicas` but mismatched `origin_*`.
  `SharedReplicasAreCohabit` fires.

P7-10: every extent stamps `key_id ∈ KeyIds` (`MaxKeyIds=1` in
extent.cfg keeps the P7-9 partial-shrink coverage tractable;
`extent_keyids.cfg` runs `MaxKeyIds=2` at the pre-P7-9 bound for
spanning-rotation coverage, weekly, and `extent_keyids_small.cfg`
and `extent_keyids_reflink.cfg` at smaller bounds on every push). The field has
`TypeOK` closure only — load-bearing rotation invariants live in
`key_schema.tla` (`PruneSafety`, `MonotonicKeyIds`); the
composition between extent.tla's `extents` set and key_schema.tla's
`refs` map is enforced at the C boundary by
`stm_sync_keyschema_sweep` (refuses to prune a key with live
extent refs).

Out of scope:

- Compression metadata (`se_clen_and_comp`).
- Per-extent integrity (xxHash3 / AEAD tag).
- CAS / cold tier (Phase 7 §10.1, separate spec).
- Coalescing (quality-of-implementation).
- Cross-spec composition with key_schema.tla (modeled at C
  boundary; would need a unified schema-and-extents spec).

C impl status: P7-2 in-RAM MVP landed at `732b20e` + R34 close
`433d2dd`. **P7-3 persistence landed at `b223975` (R35 audit
clean: 0 P0/P1/P2 + 5 P3 deferred, bundled into substantive)** —
STM_UB_VERSION 11→12 with `ub_extent_root`
+ `ub_extent_root_gen` carved from `ub_reserved`; single unified
btree_store-encoded AEAD-encrypted Bε-tree keyed by (le64 ds || le64
ino || le64 off) valued by 32-byte ARCH §11.6.1 record; same
envelope as ub_main_root / ub_snap_root (idempotent commit, atomic
shadow swap, structural validator); sync.c wire-in via
`stm_extent_index *extent_idx` + extended `compute_merkle_root` +
extended `build_uberblock`. Dropped paddrs from Overwrite /
Truncate / DeleteFile flow back to the caller via
`out_dropped_paddrs[]`; the caller routes each through
`stm_snapshot_index_overwrite_block` to compose with dead_tree.tla
— that production wiring lands with P7-4 (sync.c COW path
integration). Reference doc: `reference/14-extent.md`.

### `cas.tla` — content-addressed cold-tier index lifecycle (P7-CAS)

Models the cold tier (ARCH §6.9 / NOVEL #3): a Bε-tree keyed by
`BLAKE3-256(content)` with per-entry refcount + replicas + length +
gen. Composes with extent.tla: extents are now either HOT (paddr-
addressed, retained semantics from extent.tla) or COLD (hash-
addressed, referencing a CAS index entry). The two layers compose
under a unified `NoOverlapWithinIno` invariant — a read at
`(ds, ino, off)` resolves to exactly one HOT or COLD extent or to a
hole, never to ambiguous content.

State variables:

- `hot_extents : SUBSET HotExtentRec` — paddr-addressed extents
  (mirrors extent.tla::ExtentRec at the cas.tla level of detail).
- `cold_extents : SUBSET ColdExtentRec` — hash-addressed extents.
- `cas_entries : SUBSET CASEntry` — the CAS index (one entry per
  hash; CASIndexUnique enforces this).
- `used_paddrs : SUBSET Paddrs` — every paddr ever issued
  (monotonic; mirrors extent.tla's used_paddrs).
- `current_txg : 0..MaxTxg` — monotonic.

Actions:

- `WriteHot` — paddr-addressed insert (mirrors extent.tla::Write).
- `MigrateToCold` — convert a HOT extent to a COLD one. CAS-miss
  branch allocates fresh paddrs + inserts a new CAS entry; CAS-hit
  branch bumps the existing entry's refcount. In both branches,
  inserts a cold-extent record + drops the source hot extent.
- `RehydrateOnWrite` — replace a COLD extent with a fresh HOT
  extent + decrement the CAS refcount. (Models the C-impl write
  path's auto-rehydrate when it encounters a cold extent at the
  write target.)
- `DeleteFile` — drops all extents (HOT + COLD) at `(ds, ino)` +
  decrements per-hash CAS refcounts.
- `GC` — removes a CAS entry whose refcount has fallen to 0. The
  entry's replicas become eligible for allocator reclamation.
- `AdvanceTxg` — bump `current_txg`.

Load-bearing invariants:

- `RefcountConsistent` — for every live CAS entry, `refcount` ==
  count of cold extents naming this hash. (The CAS-tier dedup
  property's correctness axis. BuggyMigrateForgetsRefBump,
  BuggyRehydrateWithoutDeref, BuggyDeleteForgetsCASDeref each fire
  this.)
- `NoDanglingColdRef` — every cold extent's hash names a live CAS
  entry. (Pinned by every action's update path. BuggyGCRaceWithRef
  fires this.)
- `HotColdReplicasDisjoint` — a hot extent's replicas never collide
  with any CAS entry's replicas. (AEAD ADs differ between hot and
  cold; reusing a paddr across the boundary would imply two distinct
  ciphertexts decrypt at the same physical location.
  BuggyMigrateReusesHotPaddr fires this.)
- `CASReplicasDisjoint` — distinct CAS entries reference distinct
  paddrs. (Each chunk is independently AEAD-encrypted under its own
  `(paddr, gen)` nonce.)
- `NoOverlapWithinIno` — extends extent.tla's invariant across BOTH
  hot and cold extents in the same `(ds, ino)`. (BuggyMigrateWithoutDrop
  fires this — hot + cold extents at same byte range.)
- `LengthPositive`, `BirthTxgBound`, `PaddrFreshness`, `CASIndexUnique`,
  `TypeOK` — typing / monotonicity / domain correctness.

Buggy variants (all fire as designed at fixed-config bounds):

- `BuggyMigrateForgetsRefBump` — dedup-hit doesn't bump refcount.
- `BuggyMigrateWithoutDrop` — migrate inserts cold but doesn't drop hot.
- `BuggyGCRaceWithRef` — GC reclaims an entry with refcount > 0.
- `BuggyRehydrateWithoutDeref` — rehydrate doesn't decrement refcount.
- `BuggyDeleteForgetsCASDeref` — delete drops cold extents but
  doesn't decrement per-hash refcounts.
- `BuggyMigrateReusesHotPaddr` — migrate's CAS-miss reuses a hot
  paddr as a CAS replica without re-encrypting on fresh paddrs.

Spec-to-code: `src/cas/cas_index.c` realizes the index actions;
sync.c hosts the `stm_cas_index *cas_idx` field, lifecycle wiring
(create / load_at / commit / close), and the `compute_merkle_root`
slot for CAS csum chaining. Migration / rehydration paths are
deferred to P7-CAS-2; the cas.tla MigrateToCold + RehydrateOnWrite
actions stand as the formal contract that the future
`stm_sync_migrate_to_cold` / write-path-rehydrate must satisfy.
Reference doc: future `reference/15-cas.md` (P7-CAS-2).

### `inode.tla` — inode allocator (P8-POSIX-1 entry)

Spec-first scaffold for ROADMAP §11.1 (Phase 8 deliverable: inode
layer) — the allocator state machine that makes (ino, gen) a
stable identity-across-time tuple per ARCHITECTURE §11.3.2.

State variables:

- `state : Inos → {NEVER_USED, ALLOCATED, FREED}` — per-ino
  lifecycle state.
- `gen : Inos → 0..MaxGen` — generation counter. Starts at 0 for
  NEVER_USED. AllocFresh sets gen=0. AllocReused (healthy) bumps
  gen by 1.
- `history : Inos → Set of <<gen, event_id>>` — audit trail of
  every allocation event. The TupleUniqueAllTime invariant
  examines history to assert no (ino, gen) tuple ever appears
  twice across the full execution.
- `alloc_event_counter : Nat` — monotonic event id counter.

Actions:

- `AllocFresh(i)` — pick a NEVER_USED ino (or, under
  BuggyDoubleAllocate, also accept ALLOCATED), set ALLOCATED,
  gen=0, append to history.
- `AllocReused(i)` — pick a FREED ino, bump gen (healthy) or
  keep prior gen (BuggyReuseNoGenBump), set ALLOCATED, append
  to history.
- `Free(i)` — ALLOCATED → FREED. gen and history unchanged.
- `Retire(i)` (vote 186, `EnableRetireModel`) — FREED → RETIRED while a
  higher record exists (always, under `BuggyRetireMax`), any time after
  the free or never. A RETIRED ino is allocated again only by
  `AllocFreshNext` at `next_ino`, which `Remount` re-derives as one past
  the highest record.

Headline invariants:

- `TupleUniqueAllTime` — for every ino, every (gen, event_id)
  tuple in history has a unique gen. The single most consequential
  invariant: a buggy implementation that reuses without bumping
  gen exposes the entire system to confused-deputy attacks (a 9P
  client holding a fid for ino X gen 5 silently rerouted to a
  freshly-created file at ino X gen 5 with potentially different
  access rights).
- `GenMonotonicAcrossAllocations` — gen never decreases across
  reuse cycles for a given ino.
- `AllocatedReflectedInHistory` — state ALLOCATED implies a
  matching history entry; catches a bug where state mutates
  without an audit record (BuggyDoubleAllocate's silent
  re-issue path).
- `NoTwoAllocatedSameIno` — trivial sanity check.
- `TypeOK`.

Buggy variants (both fire as designed):

- `BuggyReuseNoGenBump` (19 states / depth 7) — AllocReused does
  not bump gen. The canonical confused-deputy failure mode.
  Fires `TupleUniqueAllTime`.
- `BuggyDoubleAllocate` (7 states / depth 3) — AllocFresh accepts
  already-ALLOCATED inos. Silent double-issue. Fires
  `TupleUniqueAllTime`.

Spec-to-code:
- `include/stratum/inode.h` — 256-byte `struct stm_inode_value`
  per ARCH §11.3 + public API declarations.
- `src/inode/inode.c` — in-memory allocator implementation.
  `stm_inode_alloc` realizes `AllocFresh`; `stm_inode_free`
  realizes `Free`. `AllocReused` is modeled in the spec but not
  yet exercised by the C impl — alloc-fresh-only in P8-POSIX-1
  preserves the (ino, gen) uniqueness invariant trivially since
  every alloc is fresh. P8-POSIX-1b will add the reuse path with
  the gen bump per `AllocReused`.
- `tests/test_inode.c` — 36 tests exercising lifecycle, alloc
  monotonicity, per-dataset isolation, free + ENOENT, double-free
  refusal, set-with-identity-mismatch refusal (protects the
  (ino, gen) invariant from caller error), count + next_ino
  accessors, struct size assertion (256B per ARCH §11.3), arg
  validation matrix (R69 P3-7), data_kind reject-unknown (R69
  P3-3) + state-preservation post-rejection (R71b P3-2), reserved-
  zero on Set (R69 P3-2), zero-init contract for all passive fields
  (R69 P3-8). P8-POSIX-1b adds: AllocReused with gen bump (alloc-
  prefers-reuse + cycles), set-rejects-FREED-flag, persistence
  roundtrip across mount cycles, gen monotonic across the
  persistence boundary, idempotent commit when clean. R70 close
  adds: set_storage refuses re-bind (P3-6), set_crypt_ctx refuses
  re-bind (P3-6), no-op Set doesn't re-dirty (P3-4). R71 close
  adds: nlink=0 reject on ALLOCATED record (P1-1, closes the
  silent-commit-then-wedge surface left by R70's asymmetric
  decoder-only FREED ⇔ nlink invariant).
- `tests/test_sync.c::sync_inode_persistence_roundtrip` — R70 P2-1
  end-to-end coverage of sync.c's inode wiring: set_storage +
  set_crypt_ctx in sync_create / sync_open, load_at order between
  cas_idx and inode_idx, bp_kind check on `ub_inode_root.bp_kind`,
  csum mirror in `s->inode_root_csum`, build_uberblock with the
  inode_root_paddr/csum/gen triple, compute_merkle_root folding
  inode_csum (R70 P0-1) — first-commit (1-phase) and second-commit
  (2-phase) paths both exercised.
- `tests/test_sync.c::sync_dirent_persistence_roundtrip` — R72 P2-1
  end-to-end coverage of sync.c's dirent wiring (analog of inode
  variant): set_storage / set_crypt_ctx / load_at order between
  inode_idx and dirent_idx, bp_kind check on
  `ub_dirent_root.bp_kind`, csum mirror in `s->dirent_root_csum`,
  build_uberblock with the dirent_root_paddr/csum/gen triple,
  compute_merkle_root folding dirent_csum as the 9th input.
  Exercises 4 dirent records across 2 (ds, dir) pairs with one
  tombstoned, plus tombstone-slot-reuse post-load (R72 P3-2).
- Out-of-scope here: nlink semantics (P8-POSIX-3), tagged data
  union transitions (P8-POSIX-5).

### `namespace.tla` — per-connection 9P namespaces (P8-NS-1 entry)

Spec-first scaffold for ROADMAP §11.2 exit criterion #5 (Phase 8:
"`namespace.tla` proves cross-connection isolation"). Models the
per-connection mount-table layer that ARCHITECTURE §8.8 commits
to and NOVEL §3.8 names as the eighth novel angle.

State variables:

- `attached : Connections → BOOLEAN` — true when the connection
  has executed `Attach` without a subsequent `Detach`.
- `bindings : Connections → Paths → Sources ∪ {NONE}` — per-
  connection mount table. Each cell is the source path bound at
  the target path, or `NONE` for "no binding" (lookup falls
  through to `DefaultSource`).
- `global_bindings : Paths → Sources ∪ {NONE}` — used ONLY by
  `BuggyGlobalBindings`. Healthy variants leave it unread.
- `audit_lookup : Connections → Paths → NONE | <<observed,
  expected>>` — at the moment of `ObserveLookup`, captures both
  the value the spec's `Lookup` function returned (which honors
  buggy reads) AND the value c's own bindings would yield. The
  tuple is frozen against future Bind/Unbind so the comparison
  becomes a stable per-record check.
- `authored : Connections → Paths → Sources ∪ {NONE}` — shadow of
  `bindings[c]` that ONLY mutates when c is the actor. Crosstalk
  bugs (Unbind on c1 that incidentally clears `bindings[c2][p]`)
  leave `authored[c2]` alone, so `bindings ≠ authored` surfaces
  the silent-deletion that observation-time invariants miss.

Actions:

- `Attach(c)` — sets `attached[c] = TRUE`. Bindings unchanged
  (the healthy contract relies on prior `Detach` having cleared).
- `Detach(c)` — clears `bindings[c]` (healthy) or leaks them
  (`BuggyDetachLeaks`). Always clears `authored[c]`.
- `Bind(c, p, s)` — installs a binding. Buggy variants either
  write to `global_bindings` (BuggyGlobalBindings) or to the
  correct `bindings[c][p]` (healthy, BuggyDetachLeaks,
  BuggyUnbindCrosstalk, BuggyLookupCrosstalk).
- `Unbind(c, p)` — clears the binding at p. Buggy
  `BuggyUnbindCrosstalk` also clears `bindings[other][p]`.
- `ObserveLookup(c, p)` — pure read; captures observed + expected
  into `audit_lookup[c][p]`. Models a 9P `Twalk` arrival.

Headline invariants:

- `LookupReflectsOwnBindings` — every captured `audit_lookup`
  tuple has observed = expected. Catches `BuggyGlobalBindings`
  + `BuggyLookupCrosstalk` (observed reads from the wrong table).
- `BindingsMatchAuthored` — `bindings[c][p] = authored[c][p]`
  always. Catches `BuggyUnbindCrosstalk` (silent deletion of
  c's binding without c acting) + `BuggyGlobalBindings`
  (`bindings[c][p]` stays NONE while `authored[c][p]` is set).
- `DetachClears` — detached connections have all-NONE bindings.
  Catches `BuggyDetachLeaks`.
- `BindCapBound` — `MaxBindsPerConn` cap.
- `TypeOK`.

Buggy variants (all fire as designed at fixed-config bounds):

- `BuggyGlobalBindings` (12 states / depth 4) — single global
  table shared across connections; first Bind diverges
  `bindings[c]` from `authored[c]`.
- `BuggyDetachLeaks` (55 states / depth 6) — Detach leaks
  bindings; `~attached[c] ∧ bindings[c][p] ≠ NONE` fires
  `DetachClears`.
- `BuggyUnbindCrosstalk` (411 states / depth 9) — Unbind on c1
  clears `bindings[c2][p]`; `BindingsMatchAuthored` catches the
  silent deletion that no observation surfaced.
- `BuggyLookupCrosstalk` (244 states / depth 7) — Lookup reads
  the wrong connection's bindings; `LookupReflectsOwnBindings`
  fires at the first observation that returns the wrong value.

Spec-to-code: implementation lands at P9-9P-2 (per-connection
namespace composition) -- `src/9p/server.c` adds:

- `struct stm_9p_server::bindings` — the per-connection bindings
  table (heap-grown linear array up to `STM_9P_MAX_BINDINGS = 128`).
  Server-local — there is no global bindings state in the process,
  giving `LookupReflectsOwnBindings` + `BindingsMatchAuthored` their
  structural guarantee.
- `ns_bindings_set` / `ns_bindings_unset` / `ns_bindings_lookup` /
  `ns_bindings_clear` map to the spec's `Bind` / `Unbind` /
  (read-side of `Lookup`) / `Detach` actions.
- `ns_canonicalize` enforces the canonical-key invariant: distinct
  user-supplied path strings that resolve to the same canonical form
  bind/unbind/look up the SAME entry, matching the spec's paths-as-keys.
- Wire surface: `STM_9P_TBIND` / `STM_9P_RBIND` (124/125),
  `STM_9P_TUNBIND` / `STM_9P_RUNBIND` (126/127). `STM_9P_BIND_REPLACE`
  is the only mode honored at v2.0 (matching the spec's REPLACE-only
  scope); UNION_OVER / UNION_UNDER return ENOTSUP on the wire.
- Tattach `aname` parser composes the connection's initial namespace:
  `""` / `"/"` → default; `"/abs/path"` → "chroot" form; `"spec:..."`
  → multi-binding spec resolved atomically (rolls back installed
  bindings on any per-entry failure).
- Twalk routes through bindings: at every per-component step,
  `ns_join(cur_path, name)` produces the new cumulative path; the
  bindings table is consulted before falling through to
  `stm_fs_lookup`. ".." canonicalizes via the same lookup-then-bind
  logic, which prevents leak-through-binding on backward walks.
- `server_destroy` calls `ns_bindings_clear` (DetachClears).

The four buggy variants in namespace.tla still enumerate the
canonical failure modes the reviewer must explicitly rule out:
BuggyGlobalBindings (no global bindings table — verified by
absence), BuggyDetachLeaks (server_destroy clears every entry),
BuggyUnbindCrosstalk (no path mutates another server's table by
construction), BuggyLookupCrosstalk (Twalk reads only s->bindings).
Tests `p9_two_servers_isolated_bindings` /
`p9_walk_double_dot_through_binding` /
`p9_attach_aname_spec_partial_failure_rolls_back` pin the
observable consequences.

### `dirent.tla` — directory entry layer (P8-POSIX-2 entry)

Spec-first scaffold for ROADMAP §11 P8-POSIX-2 deliverable. Models
the open-addressing chain that ARCHITECTURE §11.4 specifies for
hash-indexed directories: dirent records live in the main btree
at key `(dir_ino, STM_KEY_DIRENT, fnv1a(name) + probe_offset)`,
with `probe_offset` resolving collisions via linear probing.

State variables:

- `slots : Dirs → 0..MaxProbe-1 → SlotEntry` — per-dir slot table.
  Each entry is a tagged record with `kind ∈ {"empty", "tombstone",
  "record"}`. The "record" variant carries the dirent payload
  (`name`, `ino`, `gen`); EMPTY and TOMBSTONE carry sentinel zero
  values that the slot-walk code never reads.
- `links : Dirs → SUBSET (Names × Inos × 0..MaxGen)` — abstract
  oracle. The set of currently-linked `(name, ino, gen)` tuples;
  mutated atomically by Create/Unlink. Authoritative ground truth
  that the slot table must faithfully encode.

Helper operators (TLC-evaluable recursive walkers):

- `LookupWalk(d, name, k)` — implements ARCH §11.4.2's lookup
  protocol. Returns `<<ino, gen>>` on the first matching record,
  `NONE` on EMPTY short-circuit (or TOMBSTONE under
  `BuggyLookupStopsOnTombstone`), `NONE` on chain exhaustion.
- `FirstInstallSlot(d, name, k)` — first chain slot suitable for
  installing `name` (EMPTY / TOMBSTONE / same-name overwrite).
- `LiveRecordSlot(d, name, k)` — first chain slot holding a record
  with this exact name; honors EMPTY-short-circuit.
- `HashAB_C` — operator-override target for the `Hash` constant.
  Encodes the canonical "n_a + n_b collide at slot 0; n_c at slot
  1" pattern. Configs bind via `Hash <- HashAB_C`.

Actions:

- `Create(d, name, ino, g)` — link `name`. Precondition: `name` not
  already in `links[d]`. Healthy: install at `FirstInstallSlot`.
  `BuggyCreateOverwritesNoProbe`: install at `Hash[name]`
  unconditionally, overwriting any colliding occupant. No EMPTY or
  TOMBSTONE past `LastProbe` is given, where the code's cursor says done
  (`dirent_last_probe`; `BuggyCreatePastLast` gives one, and a listing
  misses it: `ReaddirCompleteAtEnd`).
- `Unlink(d, name)` — remove `name`. Precondition: `name` linked.
  Healthy (vote 186): delete the slot, the tombstones walked past to the
  first EMPTY and the tombstone run before it, when the forward walk
  (`FwdWalk`) meets EMPTY; replace it with TOMBSTONE when it meets a live
  record or whiteout; delete it alone when it meets only tombstones.
  Under `EnableUnlinkFailModel` any subset of the trims may fail
  (`TrimSets`), and `UnlinkFail` fails the slot's own delete.
  `BuggyUnlinkUsesEmpty`: replace with EMPTY. `BuggyUnlinkKeepsDeadTombstone`:
  always TOMBSTONE. `BuggyTrimWhenGuarded` / `BuggyTrimBeforeDelete`: see
  17-dirent.md.

Headline invariants:

- `LookupAgreesWithLinks` — `LookupWalk(d, name, 0)` returns the
  `(ino, gen)` tuple that `links[d]` says is currently linked
  under `name`, or `NONE` iff no such link. The single property
  that makes dirents correct: the slot table is a faithful
  encoding of the logical name → ino mapping. Every buggy
  variant fires this invariant via a differently-shaped chain-
  integrity violation.
- `SlotsAgreeWithLinks` — slot-resident records exactly equal
  `links` as a set of `(name, ino, gen)` tuples. Catches
  `BuggyCreateOverwritesNoProbe`'s silent-overwrite class
  directly (the overwritten name's tuple stays in `links` while
  vanishing from slots).
- `NoDuplicateRecord` — at most one slot per `(dir, name)` pair.
- `TypeOK`.
- `IndexFaithfulUnlessTorn` — the two agreement invariants above hold
  except after `SwapFail` reported a half swap (`torn`), which stops
  every later action: the C caller wedges on `*out_torn`, so nothing
  commits the disagreeing slots. `BuggySwapHalfUnreported` (no undo, or
  an undo failure not passed up) fires it.

Buggy variants (all fire at fixed-config bounds):

- `BuggyUnlinkUsesEmpty` (82 distinct states / 126 generated) —
  Unlink writes EMPTY (not TOMBSTONE); colliding name at higher
  probe index becomes unreachable; `LookupAgreesWithLinks` fires.
- `BuggyCreateOverwritesNoProbe` (14 states / 14 generated) —
  Create blindly writes at `Hash[name]`, overwriting colliding
  occupants; `SlotsAgreeWithLinks` and `LookupAgreesWithLinks`
  fire fast.
- `BuggyLookupStopsOnTombstone` (84 states / 126 generated) —
  Lookup terminates on TOMBSTONE; same failure shape as
  UnlinkUsesEmpty but on the read path; fires
  `LookupAgreesWithLinks`.

Healthy: 581 distinct states / depth 7 (Dirs={d1},
Names={"n_a","n_b","n_c"}, Inos={ino_1,ino_2}, MaxGen=1,
MaxProbe=3, collision pattern AB_C).

Spec-to-code: implementation lands at P8-POSIX-2 substantive — new
`src/dirent/` joins the CLAUDE.md trigger list at substantive
landing. The three buggy variants enumerate the implementation
errors that the reviewer should explicitly rule out during code
review (silent-corruption regressions in dirent btrees are how
ext4 + xfs have historically had silent-data-loss CVEs). Future
spec extensions: P8-POSIX-4 readdir cursor stability,
P8-POSIX-9 rename atomicity.

### `fid.tla` — 9P fid lifecycle (P9-9P-0 entry)

Spec-first scaffold for ROADMAP §12.1's 9P server (Phase 9). Models
the per-connection fid table state machine that backs every Tread /
Twrite / Tgetattr / Tsetattr / Tlock / Treaddir on the wire. The
spec composes against `inode.tla`'s `TupleUniqueAllTime` invariant
— `(ino, gen)` strict-monotonic-on-reuse is assumed as a CONTRACT,
and fid.tla pins the runtime gate that makes use of it.

Pin: a 9P fid bound to `(ino, cached_gen)` is a CAPABILITY whose
validity hinges on `cached_gen` matching the inode's current
generation at every operation. A buggy 9P server that elides the
gen check exposes the entire dataset to confused-deputy attacks
(client A's fid for ino X gen 5 silently rerouted to a freshly-
created file at ino X gen 6 with different contents and access).

State variables:

- `attached : Connections → BOOLEAN` — connection lifecycle.
- `fids : Connections → Fids → Binding` — per-connection fid
  table. NONE means free; else `<<ino, cached_gen>>`.
- `current_gen : Inos → 0..MaxGen` — the inode's current generation.
  ReuseAlloc strictly increases (composed contract from inode.tla).
- `alive : Inos → BOOLEAN` — whether the inode currently exists.
  Free flips FALSE; ReuseAlloc flips TRUE while bumping gen.
- `audit_io : Connections → Fids → AuditIO` — per-(c, fid) IO
  observation captured atomically as `<<observed_ok,
  observed_cached, observed_current, observed_alive>>`. The
  invariant `IOOnlyAgainstCurrentGen` examines and fires when the
  tuple shows observed_ok=TRUE despite cached/current/alive
  divergence.
- `audit_walk : Connections → Fids → AuditWalk` — per-(c, fid)
  bind observation `<<bound_to_ino, cached_at_bind,
  current_at_bind>>`. Healthy bind sets the latter two equal;
  buggy snapshot fires `WalkBindsWithCurrentGen`.
- `pending_clear : Connections → Fids → BOOLEAN` — set TRUE on
  Clunk(c, fid) or Detach(c) (for every fid). Walk re-binds reset.
  `ClunkClears` and `DetachClears` fire when a SET pending_clear
  coincides with a non-NONE fids entry.

Actions:

- `Attach(c, fid)` — bind fid to RootIno on c. Precondition:
  `~attached[c]`, fid free, RootIno alive. Healthy: cached_gen
  snapshots `current_gen[RootIno]`. Buggy variant
  (`BuggyWalkSnapshotsStaleGen`): cached_gen = 0 unconditionally.
- `Walk(c, src_fid, new_fid, target_ino)` — clones src_fid into
  new_fid pointing at target_ino. Precondition: attached, src
  bound, new is free OR = src (rewound), target alive. Same gen-
  snapshot semantics as Attach.
- `IOSuccess(c, fid)` / `IOReject(c, fid)` — split actions
  modeling the server's admit / reject decision. Healthy
  IOSuccess gated on `cached_gen = current_gen[ino] /\ alive[ino]`.
  Buggy variant (`BuggyIOSkipsGenCheck`): IOSuccess admits any
  bound fid. IOReject is always available when the gate condition
  fails (unchanged across configs).
- `Clunk(c, fid)` — release the fid binding + set pending_clear.
  Healthy clears fids slot to NONE; buggy variant
  (`BuggyClunkLeaksFid`) leaves it bound.
- `Detach(c)` — connection close. Drops attached + sets
  pending_clear for all fids. Healthy clears the entire fid
  table; buggy variant (`BuggyDetachLeaksFids`) leaks it.
- `Free(i)` — non-root ino dies (alive → FALSE; gen unchanged).
- `ReuseAlloc(i)` — non-alive ino comes back alive; gen
  strictly increases (composes against inode.tla's contract).

Headline invariants:

- `IOOnlyAgainstCurrentGen` — for every captured `audit_io`
  record, `observed_ok = (observed_cached = observed_current
  /\ observed_alive)`. The headline staleness gate. The
  invariant is BICONDITIONAL: catches both false-positive
  IOSuccess (`BuggyIOSkipsGenCheck`) AND false-negative
  IOReject (`BuggyIORejectFalseAlarms` — added at R91 P2-2).
- `WalkBindsWithCurrentGen` — for every captured `audit_walk`
  record, `cached_at_bind = current_at_bind`. Pins the bind-
  time snapshot; catches stale-from-creation fids.
- `ClunkClears` — `pending_clear[c][fid]` ⇒ `fids[c][fid] = NONE`.
- `DetachClears` — `~attached[c]` ⇒ every fid for c is NONE.
- `TypeOK`.

Buggy variants (all fire at fixed-config bounds):

- `BuggyIOSkipsGenCheck` (depth 7) — IOSuccess admits stale-gen
  or dead-ino bindings; the audit captures `observed_ok=TRUE`
  with mismatching values; `IOOnlyAgainstCurrentGen` fires.
- `BuggyWalkSnapshotsStaleGen` (depth 5) — Walk snapshots
  cached_gen=0 instead of `current_gen[target_ino]`; the
  `audit_walk` record shows `cached_at_bind /= current_at_bind`;
  `WalkBindsWithCurrentGen` fires.
- `BuggyClunkLeaksFid` (depth 4) — Clunk sets pending_clear
  without clearing the binding; `ClunkClears` fires.
- `BuggyDetachLeaksFids` (depth 4) — Detach drops attached
  without clearing the fid table; `DetachClears` (and
  `ClunkClears` for every fid that was bound) fire.
- `BuggyIORejectFalseAlarms` (R91 P2-2; depth 5) — IOReject
  admits bindings whose cached_gen matches current_gen and
  alive is TRUE; the audit captures `observed_ok=FALSE` while
  the gate condition is TRUE; `IOOnlyAgainstCurrentGen`
  fires via the symmetric biconditional direction. Pins
  the false-negative DoS class (valid client gets ESTALE for
  no reason — file becomes inaccessible).

Healthy: 1.35M distinct states / depth 19 / 14s wall
(Connections={c1,c2}, Fids={f1,f2}, Inos={i_root,i_other},
RootIno=i_root, MaxGen=2).

Spec-to-code: implementation lands at P9-9P-1 substantive — new
`src/9p/` joins the CLAUDE.md trigger list at substantive landing.
The four buggy variants enumerate the implementation errors that
the reviewer must explicitly rule out during code review of
`src/9p/`'s fid table + Tread/Twrite/Tgetattr/Tsetattr/Tlock/...
handlers + Tclunk + connection-close paths. Future spec
extensions: composition with `namespace.tla` for per-connection
namespace lifecycle (P9-9P-2); composition with `locks.tla` for
lock-release-on-clunk (P9-9P-1 substantive — the owner_id ←→ fid
mapping is documented in the substantive comments rather than
specced as a separate invariant).

#### The open model (T0.28, vote 69; `EnableOpenModel`)

An open fid holds its inode: the last name's unlink leaves an orphan while
any fid of any connection has it open, and the last clunk frees it.

- `Open(c, fid)` / `Create(c, fid, i)` with `CreateBind(c)` — Tlopen counts
  in the step that finds the inode there; Tlcreate counts as it creates,
  before the name can go, and its fid is bound a step later.
- `UnlinkDecide(c, i)` / `UnlinkCommit(c, i)` — whether the unlink is to
  free is judged first (it admits a free's work only then); the record is
  written under the lock the count is under, and looks again. A judgment
  gone stale leaves an orphan, `left` for the sweep if nobody holds it.
- `Clunk` / `Detach` — the last close of an orphan puts it in `left`.
- `Sweep(i)` — frees one in `left`, if still an orphan nobody has open.
- `Crash` — every fid is gone, and every orphan is in `left`: the next
  mount's seed scan finds them.

`OpenFidKeepsInode`: an open fid's inode is alive and of its generation.
`OrphanHeldOrLeft`: an orphan is open (by a fid, or a Tlcreate whose fid is
not bound yet) or in `left`. The nine mutants are one missing step each: the unlink frees
whatever is open; the count is one connection's; the write trusts the look
before it; Tlcreate counts at the bind; the sweep does not look; the last
clunk, or a detach, leaves the orphan to nobody; the unlink that finds the
closes done lists nothing; the crash forgets.

### `left_list.tla` — the list of left orphans (T0.28)

`fid.tla`'s `left` has no end and its `Sweep` always frees. Here the list
is the code's (`stm_inode_left_next`, `stm_inode_left_add`,
`fs_sweep_after`): `win` and `more`/`lo`, what a scan met and where it goes
on; `back`, the failed frees, oldest first; `lost`, some that had to make
room, and `owed`, one of those the sweep has yet to try (the code's
`lost_tick`). `stays` are orphans no free takes, until one `Relents`; `held`
are open, until their `Close` frees them, or finds that it cannot and
`Lists` them a step later. One sweep runs at a time.

- `NoneForgotten`: an orphan nobody holds is listed, ahead of the scan, or
  noted as lost.
- `TriesOnce`: a sweep tries one once, but for what it meets again in a
  scan it owed, or a close lists late.
- `ScansFew`: a sweep reads all the records twice at most, and once more for
  each close that lists one beside it.
- `FullTriesAll`: a full sweep that freed nothing tried every orphan that
  was there, or `Bound` that stayed: its op's `STM_ENOSPC` is true. One
  whose close has not listed it yet is that close's (`pool_order.tla`).
- `AllThatCanGo`: an orphan that can go goes, whatever stays before it.

The ten mutants: the scan goes on only once nothing is listed, so what
stays hides the rest; one goes to make room and nobody notes it; it is
noted and no sweep scans again; or one does so once at most, though a close
beside it pushes off another; or as often as anything was lost, though it has
tried all of that; or before each one left in `back`, so that a try pushes
off the next to scan for; a sweep is offered what it has just listed; a file
somebody has open counts as one that stays; a close whose free failed before
the sweep began lists its orphan as tried since; a sweep looks at the first
of `back` alone, which may be its own.

### `left_two.tla` — sweeps beside each other (T0.28)

Many ops may be refused at once where one orphan holds the room, and small
sweeps run beside them. Here the list holds all, and three sweeps, each a
refused op's or a small one, go on for ever. An orphan is on the list, or in
the `hand` of the sweep that took it until that settles it. The free is two
steps under the inode's pin: the inode goes, and then its blocks are given
back. A second free waits there, also where it finds the inode gone
(`stm_inode_pin_wait`). The code compares
ticks; the model keeps for each time the sweeps that began `since`, which
has no end to count to. `stays` are orphans no free takes.

- `AnswersTrue`: an op answers that there is no room only if every orphan
  there was as it was refused has been tried with a commit since, and stayed.
- `NoneForgotten`: an orphan is listed once, or in a hand.

The eight mutants: a sweep that finds the inode gone does not wait for the
blocks (as the code was until 2026-12-25, where the model had the free as one
step: the sweep that had the orphan in hand struck it off while the one it was
offered to was freeing it, and CI saw a third op answer that there is no
room); nobody is offered what others have in hand; only what
they took before the sweep had nothing else left, so one put back and taken
again is tried by nobody for it; the op starts again for its own frees only;
it reads the counter after it was refused; a sweep that finds an orphan
freed under it does not count it, and a third op ends between that free and
its being counted; one put back without a commit counts as tried; a free
that failed is timed as it is settled, so an op refused since the free began
does not try it.

### `admit_room.tla` — the room a refused op's commit makes

An op is admitted while its claim fits beside what the metadata epoch has
admitted already (reference/31). Refused, it commits, which starts an empty
epoch, and asks again. The model has ops of one and two units, one no epoch
can hold, and a migrate of two steps, over and over in epochs of three, with
the txn lock's shared and exclusive spans.

- `AnswersTrue`: an op answers that there is no room only if its claim does
  not fit an epoch that holds nothing else.
- `ClaimStands`: what an op writes in its span was admitted in the epoch it
  writes in.
- `Ends`: every op ends. This rests on a refused op's taking the lock when it
  can again and again, as the lock's gate lets it.

The five mutants: the lock let go between the commit and the asking (as the
code was until 2026-12-22: `STM_ENOSPC` on a nearly empty pool when another
writer filled the new epoch first); another op's commit taken for the op's
own, though its epoch is full again; the claim asked for before the span and
not again in it; a migrate that asks after its commit in a shared pass only;
and one that commits again instead, which may find every epoch full. Left
out: the claim measured again after a commit, the deletes' reserve, and
frees that give back their room in part.

### `free_steps.tla` — an orphan too big for one commit

An unlinked file nobody has open is freed with all that is keyed by its
number. Where no epoch has room for that, it goes a few records at a time
(reference/16, "A free in steps"). The model has one file of nine records,
named or made without a name, and an epoch of five writes that others use
too. Two fids walk to it, open it by the number they learnt, and close it.

- `OpenWhole`: whoever has the file open reads all of it.
- `NamedWhole`: a name never leads to a file some records of which are gone.
- `NoneLeaks`: no commit holds records of a freed inode, for nothing would
  find them after a crash.
- `StepsFew`: a step takes at least half of what an epoch has room for.
- `Goes`: an orphan goes in the end, or is named.

The seven mutants: a step that leaves the generation as it is, one that
raises it after the drops, and one that asks who holds the file before it
takes the lock it raises under, each opened between two steps; the creator's
hold kept, who then names what is left; the inode's own record freed first;
one record a step; and all at once or not at all, as it was, where the
orphan stays for ever. Left out: writes, which need an open fid, and an area
with no room for one record's drop, whose orphan stays.

### `pool_order.tla` — a request with no room, behind the closes before it

A client need not wait for the answer to a close, and the last close of an
unlinked file gives its room back. The daemon's pool pops a connection's
requests in order and runs them beside each other (reference/29, CF2-I9).
The model has four requests, each a plain close, a close that writes an
attribute, a request that sets several things, or a write, in every order,
two workers, and another connection that takes room as it likes. A refused
try has no effect here, which is why the second and the third kind have but
one (`stm_9p_server_one_try`).

- `NoRoomIsAfterTheCloses`: a request is told that there is no room only by a
  try that began after every close sent before it had ended.
- `AllAnswered`: every request is answered.

The four mutants: one refused says so at once; it looks for older closes
after its try, when the one that mattered may have ended; what has only one
try does not wait before it; and a wait is for every close
that runs, so two that write an attribute wait for each other.

### `eviction.tla` — corvus SESSION_CLOSED notify + clean-shutdown ordering (TLY-A4 entry)

Spec-first scaffold for the TLY-A4 / STRATUM-API-V1.md §6 ask: the
stratumd ↔ corvus notify-Spoor consumer that triggers daemon
shutdown on a matching SESSION_CLOSED frame. The "data sealed at
logout" invariant from CORVUS-DESIGN.md §13.3 / invariant C-5 hinges
on a specific ordering: consumer sets `stop_flag`; main thread
observes; drains accept loops; unmounts; DEK is zeroed via
`stm_sync_close`'s `stm_ct_memzero` discipline; process exits.

Pin: a buggy implementation that unmounts BEFORE setting stop_flag,
OR that elides the workload drain, OR that never escalates on a
persistent tolerant-mode EOF, breaks the bilateral contract Thylacine
relies on for logout integrity.

State variables:

- `notify_state` ∈ {"Disconnected", "Connected", "Eofed"} —
  consumer's notify-socket state machine.
- `timeout_elapsed` — tolerant-mode timeout flag.
- `stop_flag` — the daemon's shutdown signal (consumer writes;
  main thread reads).
- `main_state` ∈ {"Serving", "Stopping", "Unmounted", "Exited"}.
- `drain_pending` — in-flight write workload modeled abstractly.
- `dek_state` ∈ {"Live", "Zeroed"}.
- `history_unmount_saw_stop` — shadow capturing `stop_flag` at
  every Unmount transition.

Actions: `ConsumerConnect` / `ConsumerSessionClosedMatch` /
`ConsumerSessionClosedOther` / `NotifySocketEOF` /
`ConsumerStrictEofEscalate` / `TolerantTimeoutElapse` /
`ConsumerTolerantEscalate` / `WorkloadEnqueueWrite` /
`WorkloadFlush` / `MainObserveStop` / `Unmount` / `Exit`. Buggy
alternates: `UnmountBeforeStop`, `UnmountWithoutDrain`,
`TolerantEofNoEscalate`.

Headline invariants:

- `DataSealedOnExit` — `main_state = "Exited"` ⇒
  `dek_state = "Zeroed" /\ stop_flag`. The end-to-end safety
  property: process must not exit while the DEK is still live.
- `StopBeforeUnmount` — `main_state ∈ {"Unmounted","Exited"}` ⇒
  `history_unmount_saw_stop`. The eviction-ordering invariant.
- `InFlightWritesDrainBeforeUnmount` — Unmount fires from a state
  with `drain_pending = FALSE`. Composes with the R128 P2
  pre-flush + R130 perf-gate doctrine on the C side.
- `ConsumerAlwaysEscalatesOnPersistedEOF` (TLA+ liveness:
  `(Eofed /\ timeout_elapsed) ~> stop_flag`) — tolerant mode
  must eventually fail closed when corvus is observably gone.

Buggy variants:

- `eviction_ordering_buggy.cfg` — `BuggyOrdering = TRUE` enables
  `UnmountBeforeStop`. Trips `StopBeforeUnmount` within a few
  states.
- `eviction_no_drain_buggy.cfg` — `BuggyNoDrain = TRUE` enables
  `UnmountWithoutDrain`. Trips `InFlightWritesDrainBeforeUnmount`.
- `eviction_tolerant_no_escalate_buggy.cfg` —
  `BuggyToleratNoEscalate = TRUE` disables the good
  `ConsumerTolerantEscalate` transition. Trips the liveness
  property `ConsumerAlwaysEscalatesOnPersistedEOF` (safety
  invariants still hold; the failure is purely liveness).

Spec-to-code mapping:

- `consumer_loop` (`src/cmd/stratumd/corvus_notify.c`) realises
  `ConsumerConnect` / `ConsumerSessionClosedMatch` / `NotifySocketEOF`
  / `ConsumerStrictEofEscalate` / `TolerantTimeoutElapse` /
  `ConsumerTolerantEscalate`.
- `signal_stop` is the consumer-side `stop_flag := TRUE` action.
- `stm_stratumd_run`'s FS + /ctl/ accept-loop exit + `stm_ctl_destroy`
  + `stm_scrub_close` + `stm_fs_unmount` chain realises
  `MainObserveStop` → workload-drain → `Unmount` → DEK zero.
- The R128 P2 pre-flush wiring at `stm_fs_unmount` realises
  `WorkloadFlush` upstream of `Unmount`.

State-space estimate: small (under 10K reachable states); TLC check
completes in seconds.

Per the bilateral plan in `docs/THYLACINE-V1-PLAN.md section 3`, this is
a "soft spec-first" chunk — the spec landed alongside the impl
rather than gating it. R138 audit verified the C impl honours the
invariants by construction; the formal TLC verification is
tooling-gated alongside #958/#966/#973.

### `multi_stratumd.tla` — multi-stratumd-per-pool (TLY-A2 entry)

Spec-first scaffold for the TLY-A2 / STRATUM-API-V1.md §4 ask: per-user
stratumds as clients of a single coordinator daemon, with bilateral
auth at Tattach (per-user-stratumd pattern set + coord per-uid policy),
per-client fid namespace isolation, and crash isolation. The CORVUS-
DESIGN.md §3 D4 + invariant F16 mitigation: killing `stratumd-michael`
evicts michael's DEK by construction (separate process = separate
address space), but this requires that one client's crash doesn't
propagate to the others.

State variables: `live_clients`, `attached`, `coord_wedged`,
`wedge_cause` (NoCause / "CoordWedge" / "Crash"), `last_op_client`,
`last_op_dataset`, `last_op_wedged` (audit shadows).

Actions: `ClientDial` / `AttachGood` / `AttachWithoutCoordCheck` /
`OpGood` / `CrossClientOp` / `CrashGood` / `CrashWedgesCoord` /
`CoordWedge` / `WedgedOp`.

Headline invariants:

- `TattachPatternEnforced` — every (c, ds) in attached satisfies BOTH
  client_pattern[c] AND coord_policy[client_uid[c]].
- `CrossClientIsolation` — every audit_op shadow records the firing
  client as the binding-owner (no fid-aliasing across clients).
- `ClientCrashIsolation` — `wedge_cause = "Crash"` is unreachable
  (the buggy `CrashWedgesCoord` transition is the only path to that
  value; the good cfg never reaches it).
- `WedgeObservability` — audit shadow's `last_op_wedged` type
  invariant; the action guards on `WedgedOp` enforce the firing
  semantics.

Buggy variants:

- `multi_stratumd_pattern_skipped_buggy.cfg` — coord-side policy
  elided; client-side check only. Trips `TattachPatternEnforced`.
- `multi_stratumd_aliased_fids_buggy.cfg` — cross-client op simulated
  via shared downstream fid aliasing. Trips `CrossClientIsolation`.
- `multi_stratumd_crash_propagates_buggy.cfg` — client crash flips
  coord_wedged. Trips `ClientCrashIsolation`.

Spec-to-code mapping (impl phase — TLY-A2-impl-1..5):

- `stratumd_check_tattach` (`src/cmd/stratumd/serve.c`) realises
  `AttachGood`'s coord-side check (TLY-A2-impl-1, shipped at
  `ad55173`). `stm_ds_policy_admits` (`dataset_pattern.c`) realises
  `CoordAdmitsDataset(c, ds)`.
- TLY-A2-impl-2 will introduce the per-user stratumd's client-side
  pattern check (the `ClientAdmitsDataset` predicate, realised
  against the matcher in `--datasets-allowed`).
- TLY-A2-impl-3 wires SO_PEERCRED on the downstream side so coord's
  enforcement runs against the dialing client's uid.
- TLY-A2-impl-4 covers `ClientCrashIsolation` — verifies that a
  crashing client doesn't propagate wedge state.
- TLY-A2-impl-5 is the stress sweep.

State-space estimate: small (Clients={c1,c2}, Datasets={sys,m,s},
MaxAttaches=1..2); good cfg under 10K reachable states; buggy
configs fire within tens. TLC verify tooling-gated (folds into
#958/#966/#973 forward-noted list).

### `btree.tla` — incremental copy-on-write B+tree engine (Phase 9.6 entry)

Spec-first scaffold for the Phase 9.6 metadata tree engine
(`docs/phase-9.6-metadata-tree-engine-design.md`). Models the
incremental copy-on-write commit of the on-disk B+tree: a mutation COWs
only the dirty root-to-leaf path, unchanged subtrees are shared, the
new root is published atomically at the final phase, the replaced
nodes are handed back to the allocator, and a crash before the final
phase reverts to the last durable root.

Abstraction: the tree is modelled at depth 2 (one internal root, two
leaf children) — the COW commit mechanism is level-uniform, so depth 2
with a shared sibling leaf exercises COW-path completeness, subtree
sharing, the crash revert, and the free-only-unreachable rule.
`(paddr, gen)` AEAD-nonce uniqueness is NOT modelled here — it composes
from `allocator.tla` (fresh paddrs / deferred-free) + `sync.tla`
(monotonic commit gen).

State variables: `disk`, `durableRoot`, `durableRootCsum`, `commit`
(in-flight commit record), `freed`, `nextPaddr`, `begins`.

Actions: `BeginCommit` (plan a COW commit modifying one leaf) /
`WriteNode` (write one planned node) / `FinalCommit` (publish the new
root + free the replaced nodes) / `Crash` (revert to the last durable
root) / `Terminating`.

Headline invariants:

- `DurableTreeWellFormed` — the tree reachable from the durable root is
  structurally complete (every reachable node on disk, root internal,
  children leaves). Held across every state including post-`Crash`, it
  also asserts crash-revert correctness.
- `CommittedTreeMerkleConsistent` — every durable node's csum equals
  the Merkle recomputation over what is on disk, and the published
  root csum matches the root node.
- `FreedNodesNotReachable` — a paddr handed back to the allocator is
  not reachable from the durable root. (Phase 9.7 generalises this to
  "any live snapshot root".)

Buggy variants — one per invariant:

- `btree_partial_cow_buggy.cfg` — the COW root records the
  pre-modification child csum (paddr updated, csum not). Trips
  `CommittedTreeMerkleConsistent`.
- `btree_early_publish_buggy.cfg` — `FinalCommit` publishes the new
  root before every planned node is written. Trips
  `DurableTreeWellFormed`.
- `btree_over_free_buggy.cfg` — a commit frees the shared sibling leaf,
  which the new root still reaches. Trips `FreedNodesNotReachable`.

State-space: `btree.cfg` — 144 distinct states, depth 13 (MaxBegins=3,
MaxContent=2). Base config green; each buggy config trips its target
invariant. TLC-verified 2026-05-17.

The spec is the foundation Phase 9.7's snapshot/rollback spec extends
(snapshot-aware retention generalises `FreedNodesNotReachable`); Phase
9.8's message-buffer-flush + Bw-tree lock-free invariants extend it
again.

## Running TLC

CI pins TLC 1.7.4 (`tla2tools.jar`, sha256 `936a2620...0e88`; the download
step in `.github/workflows/ci.yml`). `tools/tlc-matrix.py` runs it and judges
each cfg the way CI does: a mutant must stop on the violation its EXPECT
line names, a clean cfg must end "Model checking completed. No error has
been found.", and a cfg with no verdict by the cap has failed.

```bash
JAR=/path/to/tla2tools.jar                 # v1.7.4, the pinned jar
python3 tools/tlc-matrix.py lint           # every cfg has a module with the names it uses; its EXPECT, HEAVY, RELEASE lines well formed
python3 tools/tlc-matrix.py run $JAR evac 900        # one module's cfgs but the HEAVY, as each push runs them ("evac scrub": two modules')
python3 tools/tlc-matrix.py run-one $JAR quorum_pick # one cfg, HEAVY or not; no cap given, none applied
python3 tools/tlc-matrix.py probe $JAR 300           # every cfg, each verdict printed unjudged
python3 tools/tlc-matrix.py release $JAR             # each RELEASE cfg, no cap (before a release)
```

Never pass `-deadlock`: it turns TLC's deadlock check off, and
`evac_remove_during_evac_buggy.cfg`, whose verdict is "Deadlock reached",
then ends clean (measured, 15 states). A cfg whose module has no state to
stop in says `CHECK_DEADLOCK FALSE`; any other module's `Next` holds a
`Terminating` step naming the states a run may stop in.

Where each cfg runs (`specs/README.md`): every push runs each module's cfgs
but the HEAVY (`.github/workflows/ci.yml`, 900 s a cfg; a slow module has a
job of its own, named in the tool's `SLOW`, and the others share five); the weekly
`.github/workflows/tlc-heavy.yml` runs each HEAVY cfg but the RELEASE in a
job of its own, and simulates each RELEASE cfg; the release runs every
RELEASE cfg to its end (`.github/workflows/tlc-release.yml`, in stages; or
`tlc-matrix.py release` on a bigger machine). A red weekly run opens an issue naming the failing
cfgs, or comments on the one still open (`tools/tlc-heavy-issue.sh`).

A stage of `tlc-release.yml` is 20,000 s of TLC; the next one goes on from its
checkpoint, for the pieces with no verdict yet (`tools/tlc-release.py`). TLC
draws a fingerprint polynomial at every start and does not compare it with
the checkpoint's: with another one, each state seen before counts as new, so
the tool hands on the first stage's. `quorum_rest.cfg` is cut by its starts
as well, into 114 pieces: `quorum_rest_part.tla` says which piece a start is
in, each piece is closed under renaming the devices, and the pieces' starts
must add up to the whole's 732. One piece of `quorum_rest_oneclaim_buggy.cfg`
is run beside them and must fail.

## Adding a new spec

Procedure (CLAUDE.md spec-first policy):

1. Propose the feature in prose (problem + shape).
2. Draft the spec in TLA+. Start small: bound every CONSTANT,
   keep the state space under a few hundred thousand states.
3. Run TLC, fix invariants until green.
4. If modeling a past bug or a design discussion that raised a
   concern, add a **buggy config** that toggles a CONSTANT or
   FAIRNESS assumption and demonstrates the invariant firing.
5. Cross-reference from the relevant reference chapter(s).
6. Update this catalog table.
7. Add to the CI sweep and the `for s in ...` one-liner.
8. Update `docs/SPEC-TO-CODE.md` if the spec covers mechanism
   that has a direct code correspondent.

## Update policy

**Any PR that changes behavior modeled by a spec MUST update the
spec in the same PR.** CI blocks otherwise. If the spec change is
large enough to need its own review pass, land it first as a
spec-only PR, then follow with the code PR that matches.

If a refactor changes **where** logic lives (e.g. moves a
function, renames a variable) without changing observable
behavior, the spec and this catalog stay the same but any
`file:line` references in reference chapters get updated. Grep
for stale citations is part of the "audit-triggering change"
protocol.
