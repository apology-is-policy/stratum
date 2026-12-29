# Spec-to-code mapping

The TLA+ specs in `specs/` are the source of truth for protocol-level
invariants. Each spec variable and constant maps onto one or more structures
in the implementation. When the code changes, this mapping is updated in the
same PR; when the mapping is updated, the spec may need to follow.

## Conventions

- **Spec names are canonical.** The code uses names close to the spec.
- **Atomic steps in the spec** need not be atomic in code, but anything
  observable by a concurrent reader MUST happen in an order consistent
  with the spec's step order.
- **Unchanged variables** in a spec step translate to "the code MUST NOT
  write those fields in the corresponding path." Unintentional writes are
  common sources of invariant violations.
- **Crash boundaries** in the spec correspond to fsync points in code.
  Everything before a spec's Crash step must be durable; everything after
  may be lost.

## `sync.tla` ↔ v2 code (Phase 1 scope)

| Spec variable / constant | Code correspondent                                  | Notes |
|--------------------------|-----------------------------------------------------|-------|
| `Paddrs`                 | `uint64_t` offsets on `stm_bdev` (ARCH §4.4)        | No structural difference. |
| `MaxTxg`                 | bounded by `ub_gen` field in uberblock              | Runtime enforces the clamp check from v1 (carries forward to §5.4). |
| `UBSlots`                | `63` ring slots (ARCH 5.3), each gen in all 4 labels | Spec uses `UBSlots = 2` for state space; invariants are size-independent. |
| `txg`                    | `stm_fs::gen` (post-sync), `pool_state::cur_txg`    | Volatile, lives in memory only. |
| `phase`                  | commit coordinator state machine (§3.7.3)           | Implementation uses enum; spec uses string labels. |
| `pending_ub`             | in-RAM root pointer staged for the next Final       | Corresponds to `stm_sync_ctx::next_uberblock`. |
| `ub_ring`                | 63-slot uberblock ring per label, on-disk           | Code has 4 labels × 63 slots; spec collapses to one ring. Quorum lives in `quorum.tla` (Phase 5). |
| `disk[p]`                | bytes at offset `p` on the real block device        | Modelled abstractly as a tuple `(txg, seq, payload)`. |
| `nonces_seen`            | — (history variable only, not materialized in code) | Used to state the nonce uniqueness invariant. |
| `mounted`                | `stm_fs::mounted` flag                              | Runtime guard, ARCH §3.6.4. |
| Phase step `BeginFreeze` | `stm_sync_begin` freezes the writer pipeline        | See `src/sync/sync.c` (Phase 3). |
| Phase step `Reserve`     | `stm_alloc_reserve_txg`                             | Allocator hands out paddrs + seqs. |
| Phase step `DoFlush`     | async writes via `stm_bdev_submit_write` + fsync   | Phase 1 flush happens here. |
| Phase step `DoFinal`     | `stm_ub_write_next_slot` + fsync                    | Commit point. |
| Phase step `DoPublish`   | MVCC root swing + EBR epoch advance                 | §3.6. |
| Invariant `NonceUnique`  | upheld by End A serialization + SIV guard           | ARCH §7.4. |
| Invariant `MountGenBump` | `stm_fs_open` reads ub_ring, sets `gen = max+1`    | Carries forward from v1. |
| Invariant `CommitAtomic` | Final is the sole commit point                      | Phase 2 writes not visible until Phase 3 lands. |

## `nonce.tla` ↔ v2 code (stub, Phase 3)

To be filled in when we spec the full nonce construction + SIV guard.

## `tree_image.tla` <-> `src/tree_image/tree_image.c`

| Spec | Code |
|---|---|
| `ram` | the index's records, by `stm_tree_image_source.record` |
| `touched`, `all` | `im->touched`, `im->all` |
| `flight`, `flightAll` | `im->flight`, `im->flight_all` |
| `tree`, `dur` | what `im->eng` answers; the content at `im->durable` |
| `named` | the root in the uberblocks with a quorum (`s->alloc_root` for the allocator roots, `s->main_root` for the dataset index, `s->snap_root` for the snapshot index, `s->cas_index_root` for the CAS index; a device's allocator: its record in the allocator roots) |
| `nd`, `nw`, `sup` | `im->nodes`, `im->fresh`, the `gone` marks |
| `bad` | a leaf whose read fails or whose checksum or tag is wrong |
| `Change` | a change of the index and its `stm_tree_image_touch`, in one hold of the index's lock |
| `Flush`, `Rebuild`, `FlushFails` | `stm_tree_image_flush`: its three ends |
| `Lands` | the final uberblock has its quorum (`stm_sync_commit_floored`) |
| `Finalize`, `Abort` | `stm_tree_image_finalize`, `_abort` |
| `LeftOut` | a commit that leaves a FAULTED device's allocator alone (`stm_sync_commit_floored`: abort, and the durable root) |
| `Crash` | power lost, then `stm_tree_image_load` and the mount's reconcile |

## `allocator.tla` ↔ v2 code (stub, Phase 3)

The refcount and deferred-free rows are still to be filled in. The
send hold (T0.88):

| Spec variable / action | Code correspondent | Notes |
|------------------------|--------------------|-------|
| `phase`, `SendBegin` | `stm_sync_send_hold_begin` (sync.c), first in `stm_send_init` (send.c) | a barrier on every attached allocator, before any lookup |
| `late`, `BarrierKeeps` | `pending_entry.seq`, `alloc_barrier.seq`, `alloc_held_locked` (alloc.c) | by the order of the frees under `a->lock` |
| `SendCollect` | `send_collect_cb` via `stm_extent_iter_ds` / `_iter_ds_at`, then the CAS lookups | |
| `SendPin` | `stm_sync_send_hold_pin` per record, then `stm_sync_send_hold_settle` | pins counted in `a->pins` |
| `SendEnd` | `stm_send_close` -> `send_handle_free` -> `stm_sync_send_hold_end` | also every failed init |
| `Held` in `Commit` | `stm_alloc_flush`'s sweep | `free_gen < committed_gen && !alloc_held_locked` |
| `AuthStampedFrees` | the evacuation / replace frees at `s->auth_gen` (sync.c) | |
| `DeindexBeforeFree`, `stale`, `Deindex` | every path that makes a data run PENDING drops the record naming it first, or in the same `s->lock` hold: the write path, truncate, punch, migrate and promote, reflink undo, CAS GC, the reservation rollbacks (sync.c); a snapshot delete; a rollback, through `fs_rollback_detach_newer_snaps` before its reclaim (fs.c). Not yet the evacuation and replace steps, which free a run their records still name (T0.89) | an obligation on the code, not checked by it (with the constant TRUE, `stale` never grows); `allocator_send_free_before_deindex_buggy.cfg` frees first |

## `dcache_ebr.tla` ↔ v2 code (RC arc, spec-first — impl lands at RC-1)

Models the RC-1 EBR-pinned decrypted-extent cache (`docs/rc-design.md` §4).
Written and TLC-verified BEFORE the implementation (the arc is spec-first,
user-voted 2026-07-10); the code column names the RC-1 targets in
`src/sync/sync.c` and is finalized in the RC-1 PR.

| Spec variable / action | Code correspondent (RC-1)                             | Notes |
|------------------------|-------------------------------------------------------|-------|
| `entry[e]` record      | a heap-allocated immutable dcache entry (struct + plaintext buffer) | Fresh allocation per insert; NEVER rewritten in place — the pre-RC fixed `s->dcache[]` slot-rewrite shape is retired (slot reuse under a lock-free reader is the ABA/wrong-key hazard the model designs out). |
| `entry[e].init`        | all entry fields + plaintext fully written             | Must happen-before the bucket link (release store). |
| `entry[e].linked`      | reachable from the `dcache_hash[]` bucket chain        | Link = atomic head publish; unlink keeps the victim's next pointer intact for in-flight walkers (below the model's abstraction; audit obligation). |
| `entry[e].retired`     | passed to `stm_ebr_retire(entry, destructor)`          | The destructor memzeroes the plaintext (secret hygiene) then frees. |
| `entry[e].reclaimed`   | the destructor has run                                 | Only after every covering epoch pin exits. |
| `reader_ref[t]`        | a reader's pointer into the entry, held between the bucket-walk match and the plaintext memcpy | Held only within the reader's `stm_ebr_enter`/`_exit` window (by code structure of the lookup function). |
| `reader_epoch[t]`      | `stm_ebr_thread` pin state (`stm_ebr_enter`/`_exit`)   | The model's atomic ReaderEnter is realized by enter's seq_cst store + trailing seq_cst fence (RC-1 audit F1): the pin is globally visible before the reader's first shared load. |
| `ring` / `AdvanceEpoch`| the EBR retire ring / `stm_ebr_try_advance`            | Advance driven from the retire paths (insert/evict), matching the model's pending-gated advance. |
| `insert_pending`       | the dcache writer mutex (insert/evict/drain serialize) | Readers never take it. |
| `Evict(e)`             | LRU evict on pressure; `dcache_drain` = iterated evict | Drain (evict-dek, close) MUST use the same unlink+retire path — the CF-5a F1 fail-closed contract. |
| Inv `NoUseAfterReclaim`| RC-I1 (rc-design §4): no plaintext freed under a copy  | Buggy cfg `evict_frees_pinned`. |
| Inv `NoTornEntry` / `LinkedImpliesInit` | publish ordering: init-then-link      | Buggy cfg `link_before_init`. |
| Inv `LinkedNeverReclaimed` | unlink-before-retire                               | Buggy cfg `retire_still_linked`. |
| Prop `EventuallyReclaimed` | no permanent entry/buffer leak once unpinned       | Liveness witness (rc-design §6). It holds by the fairness of `AdvanceEpoch`, which the code has only where something goes on calling `stm_ebr_try_advance`: the next retire, or, for what a logout retires, `stm_ebr_settle` and then the periodic commit's thread (`fs_commit_timer_main`). |

## `dek_guard.tla` ↔ v2 code (RC arc, spec-first — impl LANDED at RC-2)

Models the RC-2 DEK read guard (`docs/rc-design.md` §4, "The DEK guard").
Resolves the scripture's deferred mechanism fork to EBR-published immutable
DEK-map snapshots (COW publish + EBR retire) — the seqlock alternative is
unsound over `sync_dek_grow`'s realloc-moving array (a retrying reader
dereferences freed memory), and COW+EBR reuses the RC-1 idiom.

| Spec variable / action | Code correspondent (RC-2, `src/sync/sync.c`)          | Notes |
|------------------------|-------------------------------------------------------|-------|
| `map_slots[m]`         | `struct sync_dek_map` (count + cap + flexible slots)  | Built full, then published; never mutated after publish. `s->deks`/`dek_count`/`dek_cap` are retired. |
| `published`            | `s->dek_map` (`sync_dek_map *_Atomic`)                | `dek_map_publish_locked` = release exchange; readers acquire-load via `dek_map_load` under an EBR pin (`sync_dek_lookup_copy_pinned`); the pin-publish edge is stm_ebr_enter's trailing seq_cst fence (RC-1 audit F1). |
| `Install(d)`/`Evict(d)`| `sync_dek_insert` / `sync_dek_remove` / `sync_dek_replace` (reached by add/rotate/sweep/`stm_sync_install_dek`/`stm_sync_evict_dek`) | Admin mutators KEEP `s->lock` among themselves; each builds a copy (insert may consume the `s->dek_staged` pre-allocation -- the infallible-insert-after-grow contract), publishes, retires the old map. Remove is newly ENOMEM-fallible (COW copy); evict propagates, the sweep skips (lingering slot scrubbed at close). A CORVUS dataset's evict REPLACES the key's slot with a keyless locked slot (dek zeroed; a COW copy through the same publish/retire path, infallible after its `sync_dek_grow`) and install fills it in place: the model's Evict (the key leaves the published map) holds, since every key lookup (`sync_dek_find`, `sync_dek_lookup_copy_pinned`, `sync_dek_slot_alive`) passes over a locked slot. |
| `map_ring` / `AdvanceEpoch` | `stm_ebr_retire(old, dek_map_destroy)` + `stm_ebr_try_advance` | The destructor memzeroes header+cap slots before free (secret hygiene; satisfies the RC-1 F2 destructor lock contract). Retire-ENOMEM leaks WITHOUT scrubbing (zeroing under a possibly-pinned reader corrupts an in-flight copy — the RC-1 posture). |
| `rd_map[t]`            | `sync_dek_lookup_copy_pinned`'s loaded map pointer     | Valid only within the caller's pin. Under-`s->lock` readers (`sync_dek_find`, borrowed pointer) need no pin: publish requires `s->lock`, so the loaded map cannot be retired. |
| `rd_want`/`rd_slot`/`rd_got` | the walk match + the 32-byte DEK memcpy inside `sync_dek_lookup_copy_pinned` | Find and copy are one pinned window — the guard the model demands. |
| `evicted` (ghost)      | — (history variable)                                   | States the fail-closed contract. |
| Inv `ReaderGetsWanted` | RC-I3 NoTornDEK: matched (dataset,key) never yields other key material | Buggy cfg `inplace_mutate` = the retired swap-with-last (`sync_dek_remove_at`, now deleted — remove builds a fresh ordered copy, so the modeled bug is gone by construction). Runtime witness: `tests/test_rc2_concurrent.c::rc2_dek_rotate_sweep_hammer`. |
| Inv `ReaderMapAlive`   | RC-I3: no reader dereferences a freed map (realloc/free UAF) | Buggy cfg `free_old_map`. The realloc-moving `sync_dek_grow` is retired (grow now stages an unpublished buffer). |
| Inv `PublishedExcludesEvicted` | RC-I3 fail-closed-after-evict (the A-5 post-logout contract; the dcache-plaintext half is RC-1's drain) | Buggy cfg `evict_no_publish`. `stm_sync_evict_dek` -> `sync_dek_replace` publishes the map whose slot for the key holds none (a locked slot) before returning. |

## `write_key_liveness.tla` ↔ v2 code (RC arc, spec-first — impl LANDED at RC-3)

Models RC-3's one genuinely new synchronization obligation
(`docs/rc-design.md` "RC-3" as-built): the three-phase write's unlocked
Phase 2 makes the resolved CURRENT key prunable mid-op — the sweep's
zero-refs gate cannot see an un-indexed in-flight write. The fix pins the
key with an epilogue re-validation atomic (same `s->lock` hold) with the
index insert, retrying the whole op against the fresh CURRENT.

| Spec variable / action | Code correspondent (RC-3, `src/sync/sync.c`)          | Notes |
|------------------------|-------------------------------------------------------|-------|
| `Resolve(w)`           | `sync_write_reserve_locked` → `sync_resolve_current_dek_locked` (Phase 1, under `s->lock`) | The reservation/nonce mechanics are below the model (prose: PENDING forbids same-gen paddr reuse). |
| `w_key[w] # 0` (the window) | the writer between `sync_write_reserve_locked` and the epilogue lock — `sync_write_encrypt_store` in flight | The unlocked span the model isolates. |
| `Rotate` / `Sweep(k)`  | `stm_sync_rotate_dataset_key` / `stm_sync_keyschema_sweep` (each atomic under `s->lock`) | `Sweep`'s `k \notin indexed` guard = `sync_extent_refs_for_key_locked` == 0. |
| `CommitChecked(w)`     | the epilogue's `stm_keyschema_lookup` (CURRENT-or-RETIRED = alive) + `sync_write_index_commit_locked`, ONE `s->lock` hold | No TOCTOU: the sweep also runs entirely under `s->lock`; a key alive at the check is alive past the insert, and later sweeps count the indexed record. |
| `RetryDeadKey(w)`      | the pruned arm: unlock → `sync_write_reserve_rollback` → the retry loop's next attempt re-resolves | Bounded (4); exhaustion degrades to the fully-locked body (sweep-immune — the RC-2 fallback precedent), so no transient escapes. Model has no bound — `EventuallyAllDone` proves the retry cannot livelock (rotations are finite); the impl's locked fallback guarantees the same termination unconditionally. |
| `CommitBuggy(w)`       | the naive split (no re-validation)                     | Buggy cfg `no_revalidate`: TLC finds Resolve(K1) → Rotate → Sweep(K1) → CommitBuggy at depth 4 — the executable counterexample of the race found at RC-3 design review. |
| Inv `NoDeadKeyIndexed` | every indexed record's `key_id` has a durable keyschema entry | Runtime witnesses: `tests/test_rc3_concurrent.c::rc3_write_key_liveness_retry` (deterministic, the phase-2 hook) + `rc3_writers_vs_rotate_sweep_hammer`. |
| (out of model)         | the evict-dek populate gates                           | Evict does not prune the keyschema → not a `Sweep`; its hazard is dcache-plaintext-past-the-DEK-denial, closed by the populate gates (write: the `s->lock` pre-gate, rc-design RC-3 as-built; read-fetch: the RC-6 provisional insert, modeled by `dcache_provisional.tla` below) + `tests/test_corvus_mount.c::corvus_rc3_{write,read}_evict_window`. |

## `dcache_provisional.tla` ↔ v2 code (RC arc, spec-first — impl LANDED at RC-6, #35)

Models the RC-6 provisional-insert policy (`docs/rc-design.md` "RC-6"): the
read-fetch HOT populate births its entry probe-invisible and a
commit-or-kill publish re-checks DEK-slot liveness UNDER the same
`dcache_wlock` hold that flips it — the exact-denial close of the RC-3
audit-F1 third-party residual. Written and TLC-verified BEFORE the
implementation.

| Spec variable / action | Code correspondent (RC-6, `src/sync/sync.c`)          | Notes |
|------------------------|-------------------------------------------------------|-------|
| `entry` = "prov"/"vis" | `sync_dcache_entry.visible` (monotonic 0→1 atomic)    | Init'd before the link (init-then-link, the RC-1 publish order); the lock-free probe skips a clear flag before the key memcmp (a stale-clear read is a spurious MISS — fail-safe). |
| `Resolve(p)`           | the fetch's DEK copy-out (`sync_dek_lookup_copy_pinned` / the locked walk) | The stale-alive allowance covers the lock-free read's weak-memory window (see the module comment; over-approximating the window is safe — the publish is the enforcement point). |
| `Insert(p)`            | `dcache_insert(..., visible_at_birth=false)` at the HOT fetch populate | Dedup = the model's no-op-on-present; refused inserts (oversize/OOM) = `Refuse`. |
| `PublishFlip`/`PublishKill(p)` | `dcache_publish_hot_gated` — ONE `dcache_wlock` hold: `sync_dek_slot_alive` re-check, then the release flip OR `dcache_remove_key_locked` | THE fused action; the split check-then-flip is the modeled near-miss (buggy cfg `stale_publish` — the four-party re-insert trace). |
| `EvictRemoveSlot` / `EvictDrain` | `stm_sync_evict_dek`: `sync_dek_replace` to a locked slot (map publish) -> `dcache_drain` (wlock) under ONE `s->lock` hold | Split in the model so the publish-between-the-steps interleave exists; the mutex chain (drain's wlock release -> publish's acquire) is what forces a post-drain publish fresh. |
| `WriteInsert`          | the write-populate epilogue insert (`visible_at_birth=true`, pre-gated on `sync_dek_find` under `s->lock`) | Enabled only at evictor-idle in the model = the impl's s->lock exclusion of the whole evict. |
| `EnvEvict`             | LRU pressure (`dcache_evict_locked`) + foreign-dataset drains | The publish tolerates the entry vanishing (fail-closed no-op). |
| Inv `NoVisiblePostEvict` | I-dcache-6 (32-decrypted-extent-cache.md): post-evict-RETURN, nothing servable, for every party | Buggy cfgs: `visible_birth` (the pre-RC-6 code — the F1 three-party trace at depth 5) + `stale_publish` (depth 9). Runtime witnesses: `tests/test_corvus_mount.c::corvus_rc6_read_evict_third_party` (deterministic, revert-probed) + `corvus_rc6_readers_vs_evict_hammer`. |
| Inv `NoStuckProvisional` | no production path strands an invisible entry (the publish is straight-line after the insert; a dedup-dropped copy leaves the flip to the twin's own publisher) | Runtime witness: `corvus_rc6_read_populate_publish` (the anti-silent-regression stats pin; revert-probed). |
| Prop `EventuallyAllDone` | every populator terminates | Liveness witness. |

## `roster.tla` <-> v2 code (spec-first, votes 164, 165 and 166)

| Spec | Code | Notes |
|---|---|---|
| `Pick(Y, H)` (quorum.tla's ring read over roster Y) | `sync_pick_canonical` (`src/sync/sync.c`) | The model's possible-group rule (`RingOK`) is the code's. |
| `NewestPossible`, `TopG`, `PossAt` (vote 166) | `sync_pick_canonical`'s gen loop from one above the highest gen read (`LookToNewest`) down to VQG + 1 over `sync_groups_at` (Phase 3 `possible`), `out_above` | At most three gens above VQG need a look: the handle bound refuses a device further past. `out_above` (the open read-only) only where the holders and the hidden slots do not make the content taken possible without an unknown vote (`LeansUnknown`, roster.tla `Leans`). |
| `OwnRoster`, `MayAck` (vote 166) | `sync_group_may_ack` (Phase 2 ring check and Phase 3) | A group's votes: its holders in the roster its representative carries, that roster's hidden and unknown slots, and its slots the scan cannot match (past the handles, REMOVED here, another uuid); a roster that does not decode counts as possible. |
| `MountAs(X, a, c, ro)` | `stm_sync_open_ex`: a writable open refuses STM_EROFS when a slot is missing or the pick leans on an unknown vote (`out_above`), before any write | vote 163 Q1, OPEN-BUGS (an). |
| `Init` with `QuorumInit` (the first commit at a quorum of `Old`; every device holds its identity) | `stm_sync_create` joins every live slot (`stm_sb_join_device`: labels zeroed, fsync, the identity record to slot 63 of each label, fsync) before any uberblock, refusing a slot without a bdev (STM_ENODEV), FAULTED (STM_EIO) or read-only (STM_EROFS) before writing; `stm_sync_commit` acknowledges a fresh pool's first commit at a quorum; a fresh retry whose final differs from the one tried wedges | Vote 165 retired vote 164's need-all (`sync_live_mask`, `sync_fresh_short`) and the claim's need passes (`out_blank`, `out_unread`). |
| `IdentityPlaces`, `Placed(d)` (identity alone; `PlaceByUb` refuted by `roster_swap_ubplace_buggy`) | `sync_device_placed` in `sync_pick_canonical`; `sync_roster_map` and the identity checks in `sync_scan_run` | A device placed with no uberblock is a vote of gen 0; one without a readable identity is missing (unknown) whatever uberblocks it holds. Not modeled: a record naming another pool or device (the code refuses STM_ECORRUPT), a newer record version (STM_EBADVERSION). |
| `BeginAdd` writes `ident[d]` | `stm_pool_add_device_locked` joins the device before appending its slot (add, and replace's add step) | |
| `Swap(d)` (`MaxSwaps`; a disk put in a slot: ring and identity gone) | a missing slot in `stm_sync_open_ex`: a writable open refuses STM_EROFS, a read-only one mounts (vote 163 Q1, OPEN-BUGS (an)) | `ScanNotStuck` is promised only with no swap; with one, `PickNotStuckUnknown` (vote 166): one content possible at the newest gen mounts read-only, a tie refuses (STM_EIO). |
| a faulted or vanished member (`faulted`, `Unk`) | `stm_sync_scan_roster` presents a live slot with no handle FAULTED; `sync_pool_is_ub_roster` lets `stm_sync_open_ex` take a roster that differs from the uberblock's only there | OPEN-BUGS (an): before, `stm_pool_open` refused an ONLINE slot without a bdev and no open could run. A state change is not a roster change (`sync_change_of`). |
| `DeadOpen(X)`, `MaxDead`, `DeadCounted` (vote 163 Q1, OPEN-BUGS (ap)) | `stm_sync_open_dead` over `sync_open_impl` | The dead mask names missing slots only (a placed slot, a REMOVED one or a bit past the roster: STM_EINVAL), never slot 0 (STM_ENOTSUPPORTED), and every missing slot (else STM_EROFS, as for a read-only open); the removals must leave the larger of the floor and the mirror width (STM_EINVAL); the claim and each removal need a quorum (STM_EQUORUM: a two-device pool never declares one dead). The pick refuses as the plain open's would. A device the open writes opened read-only refuses STM_EROFS before any write. Each dead slot is declared FAULTED in memory (`stm_pool_declare_dead_locked`, from any live state) before the claim, never written (`s_dead`, which lasts the session); the roster the pool encodes keeps the canonical uberblock's state for it, so no claim or commit records the declaration before the slot's removal (`dead` is a history: `CheckClaim` adds `s_dead`; review round 2 R2-F1). `MaxDead` bounds the declared devices not back (`dead \ back`) with the new declaration (review round 3 R3-F2; `roster_dead_back.cfg`). A replace in flight on the pool handle refuses STM_EBUSY before any write. Code only: a dead open that fails once it declared or removed a slot spends the pool handle (`stm_pool_spend`), and every later open on it refuses STM_EBUSY, writing nothing (R3-F4). |
| `DeadLevels` (`LevelAs`, `WriteLevel`, `CheckLevel`; review round 1 F1) | `sync_open_impl`, `dead && above`: `write_ub_to_all_devices(s2, &ub, stm_sb_ring_slot_for_gen(auth_gen))` after the declaration, before the claim | The canonical uberblock's shared bytes verbatim, per-device fields stamped, FAULTED slots skipped, acknowledged at the pool's quorum (dead slots counted); short of it the open returns STM_EQUORUM (or the write's error), the claim unwritten. The model's `CheckLevel` counts every roster device holding the content at the gen (a faulted or declared one, a holder never written); the code counts only the writes confirmed. The model's check is the weaker, so its behaviours include the code's. |
| `DeadPending` | `stm_sync_open_dead` removes every dead slot (`sync_remove_dead` + `stm_sync_commit`, one per slot) before it returns the session | The remove skips the drained check, detaches the slot's allocator and drops its tree from the roots object; its blocks stay as ghosts (vote 166 Q2, `sync_slot_left_locked`). |
| `Rejoin(d)` requires `d \notin s_dead` | the contract on the caller | While the dead open's session lasts a declared disk is not reattached. Until the removal's commit records the slot REMOVED nothing durable records the declaration: a dead open that fails or crashes leaves the disk free to come back as itself (`Crash` clears `s_dead`). Once REMOVED it comes back only as a new device, added after its remove, and its uuid never matches again. A dead device that rejoins joins `back` until a dead open declares it again (`CheckClaim` drops `s_dead` from it); `DeadNotStuck` treats it, lost again, as an ordinary fault: the model gives a cut claim and a cut reservation at one gen two contents, the code one (review round 3 R3-F1). |
| `PreferOwn` | `sync_pick_canonical`'s `possible == 0` branch, pass 0; `sync_ub_picks_as` | "Own roster" = the same pool uuid, device count and slot uuids, the same slots REMOVED. |
| `Answer(H)`, `NewestFirst` | `sync_scan_run`; `stm_sync_scan_roster` answers `ans[0]` | Accepted = the pick's uberblock picks as the roster tried. |
| `ScanReadsAll` (the pick of a roster reads the devices outside it) | `sync_far`: `sync_scan_run` for the scan's picks, `sync_beside_of_pool` over `stm_pool_open_opts.beside` for the open's | The model's open of an answer is the scan's own pick. In the code it is a pick of its own, which reads the same devices through `beside`; a pool filled by hand has none. |
| `TiePossible` | `sync_scan_run` (`sync_distinct` over `top` / `poss`) | No runtime witness: the poison refuses every tie reached first. |
| handle bound (`DevGen(d) > amax + 1`) | `sync_newest_past` in `sync_scan_run` | |
| `Poison` "acknamed" (`MayAckFrom` and `NamedNear`) | `sync_poisons` | Hidden reads (neither blank nor valid) count as unknown votes. Not a final cut (`CutPast`: `sync_cut_by_a_handle`). `NamedNear`: by a slot that does not read, too. |
| `PlainChecks` | `stm_sync_open_ex`, after the roster checks | Runs only with more than one device handle, those beside the pool counted (one handle: the scan would answer the pick). |
| `AddOldRes`, `RemoveLikeAdd` | `stm_sync_commit` (the reservation's roster fields from `acked_roster`); `sync_write_change(final=false)` | The roster acknowledged is noted by `sync_note_acked` at the claim and at each final. |
| `FinalNewFirst`, `LeaverLast`, `JointAck` | `sync_write_change(final=true)` | The leaver is written through `leaver_bdev`, captured by `stm_sync_remove_device` / `stm_sync_finish_evacuation` (`sync_leaver_bdev`). |
| `AddMany = FALSE` | `sync_change_of` (STM_EBUSY), `sync_change_pending` | The remove / finish / replace wrappers refuse while a change is pending. |
| one reservation and one final per change, no retry | `stm_sync_commit` `out_cancel`: `change_written` wedges | |

## Change process

1. Propose the code change.
2. If the change affects spec-modeled behavior, update the spec FIRST.
3. Run TLC on the spec — all invariants must hold.
4. Implement the code change; update this mapping table.
5. CI re-runs TLC; PR must include both spec diff and mapping diff.

Failure to update spec or mapping when touching spec-modeled code blocks PR merge.
