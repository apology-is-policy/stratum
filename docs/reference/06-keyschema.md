# 06 — Keyschema (per-dataset DEK registry)

## Purpose

Registers every dataset's wrapped Data Encryption Key (DEK) in a
single pool-level Bε-tree sub-tree. Each entry tracks one key's
state across the lifecycle (`CURRENT` → `RETIRED` → `PRUNING` →
deleted) per ARCHITECTURE §7.7.

The keyschema is the bridge between:

- **Crypto** (which produces + consumes wrapped blobs via
  `stm_hybrid_wrap` / `_unwrap`), and
- **Sync** (which persists the schema tree as part of every commit
  and surfaces per-dataset keys via `stm_sync_get_dek`).

Wrapped key material never hits disk in plaintext: the schema's
leaves contain already-encrypted `stm_hybrid` blobs. The schema's
nodes themselves are plaintext and Merkle-covered: the value is the
wrapped blob, not the raw DEK, and the pool's metadata key, which
seals every other tree, is itself an entry here.

## Public API

### Lifecycle

```c
stm_status stm_keyschema_create(stm_bdev *d, stm_bootstrap *boot, stm_keyschema **out);
stm_status stm_keyschema_open  (stm_bdev *d, stm_bootstrap *boot, stm_keyschema **out);
void       stm_keyschema_close(stm_keyschema *ks);
```

The caller supplies the device + the bootstrap-pool handle so the
schema can reserve its nodes from the bootstrap region (alongside
alloc-tree nodes). `_create` and `_open` are aliases that differ
only in semantics: a freshly-created pool calls `_create` then
commits an empty node; a remount calls `_open` then `_load_at` to
decode the durable schema.

### Persistence

```c
stm_status stm_keyschema_load_at(stm_keyschema *ks,
                                  uint64_t root_paddr,
                                  const uint8_t expected_csum[32],
                                  uint32_t version);

stm_status stm_keyschema_commit (stm_keyschema *ks,
                                  uint64_t committed_gen,
                                  uint64_t *out_root_paddr,
                                  uint8_t   out_root_csum[32],
                                  uint32_t *out_version);

stm_status stm_keyschema_get_root(const stm_keyschema *ks,
                                   uint64_t *out_root_paddr,
                                   uint8_t  out_root_csum[32]);
```

`commit` serializes the current in-RAM map to a fresh tree
(`stm_btree_store_serialize_plain`), written through the bootstrap
pool, frees the previous tree at `committed_gen` (allocator.tla
deferred-free pattern), and returns the new root and the
`ks_version` its shape asks for: 1 for one leaf, 2 for an internal
root (votes 203 and 204). `load_at` takes the header's version and
refuses one that is not the tree's shape. On a failure `commit`
frees what it reserved and the previous root stands. The handle keeps
the list of its tree's nodes, from the load or the last commit: a
commit frees by it, and the mount's reconcile marks by it, without
reading the tree back. So a commit that rewrites the schema also mends
one that went bad on the device under a mounted pool; one that stays
unchanged is read at the next mount only. `commit` is idempotent when
the schema is clean (R14b
P2-1): it returns the cached root without writing. The idempotency is
load-bearing — it keeps two consecutive commits producing byte-
identical `ub_key_schema[512]` bytes, satisfying quorum.tla's
`ContentQuorumAtGen` invariant across retries.

### Entry manipulation

```c
stm_status stm_keyschema_insert_wrapped(ks, dataset_id, key_id, state,
                                          wrapper, wrapped, wrapped_len,
                                          corvus_dataset_path,
                                          corvus_dataset_path_len);

stm_status stm_keyschema_lookup         (ks, dataset_id, key_id,
                                          &state, &wrapper,
                                          out_buf, out_cap, &len);

stm_status stm_keyschema_lookup_current (ks, dataset_id,
                                          &key_id, &wrapper,
                                          out_buf, out_cap, &len);

/* TLY-A3-keyslot-wrap: read a CORVUS slot's recorded corvus path. */
stm_status stm_keyschema_get_corvus_path(ks, dataset_id, key_id,
                                          out_path, out_cap, &len);

size_t     stm_keyschema_count          (const stm_keyschema *ks);
```

### `wrapper_identity` (TLY-A3-keyslot, STM_UB_VERSION 26 → 27)

Every entry carries a `stm_keyschema_wrapper` tag — `LEGACY` (0),
`PASSPHRASE` (1), `JANUS` (2), `CORVUS` (3) — recording how the
wrapped-DEK blob is sealed, so the mount path can route a `CORVUS`
slot through `stm_corvus_unwrap` and a local slot through the
keyfile/janus path. `insert_wrapped` and `rotate` take it as a
parameter; `lookup` / `lookup_current` return it via a NULL-able
`*out_wrapper`.

On disk the tag is byte [2] of the entry value. It is carved from
what was a 6-byte reserved block written zero, so a pre-TLY-A3 entry
decodes as `LEGACY` — the back-compat default, which the mount path
treats exactly like `PASSPHRASE`. `decode_val` refuses any byte
outside {0,1,2,3} as `STM_ECORRUPT`. At STM_UB_VERSION 26 → 27 the
layout was byte-identical (`KS_VAL_HDR_LEN` stayed 8); the bump gated
the *semantic* break (a pre-TLY-A3 binary would misroute a `CORVUS`
slot). See `docs/thylacine-keyslot-design.md`.

### corvus dataset-path binding (TLY-A3-keyslot-wrap, STM_UB_VERSION 27 → 28)

A `CORVUS` slot records the **corvus dataset-path** — the UTF-8
string corvus binds into the DEK envelope's AEAD-AD and the value the
mount-time UNWRAP must send back (`STRATUM-API-V1.md` §5.10). Byte [3]
of the entry value (also previously reserved-zero) is
`corvus_dataset_path_len`, and the path bytes (1..255) are stored
immediately after the 8-byte header, BEFORE the wrapped blob:

```
state(1) || flags(1) || wrapper_identity(1) || corvus_path_len(1)
  || reserved(4) || corvus_dataset_path(0..255) || wrapped(variable)
```

A `CORVUS` slot MUST carry a non-empty path; every other wrapper MUST
carry a zero-length one — `insert_wrapped` / `rotate` enforce this via
`validate_corvus_path` (`STM_EINVAL`), which also refuses control bytes
+ embedded NUL in the path (R148 P2-2, R99 line-injection doctrine);
`decode_val` re-checks the CORVUS⟺path rule (`STM_ECORRUPT`) and bounds
`corvus_path_len` against `STM_KEYSCHEMA_CORVUS_PATH_MAX` (R148 P2-1). Unlike the
26 → 27 bump this is a genuine *layout* change (the wrapped blob
shifts by `corvus_path_len` bytes), so the 27 → 28 bump gates a v27
binary mis-slicing a v28 value. `stm_keyschema_get_corvus_path` reads
the recorded path back; `sync_unwrap_cb` uses it so the UNWRAP sends
corvus the WRAP-recorded binding (`key_schema.tla::UnwrapUsesWrapBinding`).
The envelope itself is produced by the corvus WRAP verb —
`stm_corvus_wrap` in `corvus_client` (TLY-A3-keyslot-wrap chunk 4),
the provisioning-time counterpart of `stm_corvus_unwrap`. The
sync-layer flow that calls it, generates the DEK, and writes the
resulting `CORVUS` slot is `stm_sync_add_dataset_key_corvus`
(see [07-sb-sync.md](07-sb-sync.md)); `stm_fs_create_dataset_corvus`
is the fs-layer wrapper, and the one-shot
`stratumd --provision-corvus-dataset` CLI is the operator surface
(see [21-stratumd.md](21-stratumd.md)).
See `docs/thylacine-keyslot-wrap-design.md`.

### Mount-time unwrap routing (TLY-A3-keyslot-impl-3b)

`stm_keyschema_iter`'s callback signature carries the per-entry
`wrapper` (`stm_keyschema_iter_cb` gained a `stm_keyschema_wrapper`
parameter). `stm_sync_open`'s `sync_unwrap_cb` uses it: a `CORVUS`
entry routes through `stm_corvus_unwrap` (the corvus key agent),
every other tag routes through the local keyfile/janus path. The
unwrap runs inside `stm_sync_open`, before `stm_fs_mount` returns a
usable handle — so a CURRENT corvus slot that won't unwrap aborts
the mount with no data served (`key_schema.tla::MountResolvesKey-
BeforeData`); RETIRED/PRUNING corvus slots soft-skip on failure,
exactly like a local-unwrap failure. corvus config reaches
`stm_sync_open` via the optional `stm_corvus_mount_cfg` parameter
(NULL = no corvus). `stm_fs_mount` builds it from
`stm_fs_mount_opts.corvus_socket` + `.corvus_session_token_file`
(the 33-byte session token is loaded into an mlock'd buffer for the
duration of the mount and then `stm_ct_memzero`'d). The corvus
dataset-name binding is v1.0 provisional — see
`docs/thylacine-keyslot-design.md` section 10.

**TLY-A5b deferred-unwrap (per-user encrypted home).** The mount-time
fail-fast on a CURRENT corvus slot is *scoped*. When NO session token is
configured, a CURRENT corvus slot at a *non-system* dataset (`dataset_id`
other than the pool `0` / root `1`) SOFT-SKIPS instead of aborting the
mount: the long-lived system coordinator boots the pool with every
user-sealed home dataset present-but-LOCKED, and a runtime install-dek
(driven by login forwarding the user's bearer token) fills its DEK in
later. A read/write of a locked dataset returns the distinct `STM_ELOCKED`
(wire: `EACCES`), never `STM_ECORRUPT` — a locked dataset is
access-deferred, not damaged, so it never feeds an integrity/wedge policy.
The pool/root system datasets still fail-fast (a sound pool never
CORVUS-wraps those — `sync_create` wk-seals them — so a silent half-mount
of an unreadable root is worse than refusing). Tamper is unaffected: an
*attempted* UNWRAP that fails still hard-fails the CURRENT slot (the
soft-skip fires only on the passive no-token case, never on
attempted-and-failed).

### Rotation + sweep

```c
stm_status stm_keyschema_next_key_id(ks, dataset_id, &out_key_id);

stm_status stm_keyschema_sweep_pruning(ks, dataset_id, out_pruned_keys[], size_t cap,
                                          size_t *out_pruned_count);
```

Rotation is orchestrated by sync (`stm_sync_rotate_dataset_key`):

1. Call `stm_keyschema_next_key_id(ds)` for the new key_id.
2. Retire the existing CURRENT entry (state flip).
3. Generate a new DEK, wrap under the pool wrap key.
4. `stm_keyschema_insert_wrapped(ds, new_key_id, CURRENT, blob, len)`.
5. Commit.

Sweep is orchestrated by `stm_sync_keyschema_sweep`:

1. Walk every RETIRED entry for `dataset_id`.
2. **P7-10**: for each, count extent references via the in-RAM
   extent index (`stm_extent_iter_ds` + filter by `key_id`). If
   any live extent stamps that `(dataset_id, key_id)`, the entry
   is left in RETIRED — closes the long-standing P4-4c TODO and
   maps to `key_schema.tla::PruneSafety` ("a pruned key never had
   outstanding refs"). The operator can sweep again after extents
   migrate to a newer key (overwrite — drops the old key_id ref;
   future bg re-encrypt sweep — same outcome).
3. RETIRED entries with zero refs transition through PRUNING and
   are then removed; the in-RAM DEK is wiped via `sync_dek_remove`.

The walk runs under sync's lock, so it sees a consistent snapshot:
no concurrent extent-mutation can change the count between the
walk and the prune. Cost is O(extents) per sweep call; future
optimization could maintain refcount-by-key_id incrementally.

## Entry state machine

```
             create + wrap         rotate
      IDLE ─────────────────▶ CURRENT ──────────▶ RETIRED
                                  │                  │
                         (dataset_id=0 refused)      │ sweep()
                         (metadata key, no rotate)   │
                                                     ▼
                                                  PRUNING
                                                     │
                                          (ref-count = 0)
                                                     │
                                                     ▼
                                                  deleted
```

Enforced at the `insert_wrapped` boundary and by sync-layer
wrappers (`stm_sync_add_dataset_key`, `_rotate_dataset_key`,
`_keyschema_sweep`). `dataset_id == 0` is special: it's the pool's
metadata-encryption key and cannot rotate because rotating it
would leave existing metadata nodes un-decryptable under the new
key. Metadata-key rotation (with an accompanying re-encrypt sweep)
is deferred (ARCH §7.7.3).

### On-disk encoding

A `btree_store` tree in its plaintext form, of 128-KiB btnodes: one
leaf, or an internal root over leaves.

- **Key** (16 bytes): `be64 dataset_id || be64 key_id`, so byte order is numeric order.
- **Value** (8 + path + ≤1280 bytes): `le8 state || le8 flags || le8 wrapper_identity || le8 corvus_path_len || reserved[4] || corvus_dataset_path[0..255] || wrapped[]` — `KS_VAL_HDR_LEN` is the 8-byte fixed header; the length is implicit in the btnode value-length (no `wrapped_len` field).

106 PQ-wrapped keys (1192 bytes) fit a leaf. An internal root
names up to 1558 leaves (`STM_BTREE_STORE_LEAVES_MAX`), so the
schema holds about 160 000 of them. `insert_wrapped` and `rotate`
answer `STM_ENOSPC` where the tree would need a third level: the
commit could only refuse it after the operation had answered OK.

A node is plaintext (no AEAD envelope — the wrapped bytes are
already encrypted by `stm_hybrid`), and its BLAKE3 self-csum is its
`bp_csum`: the root's in the uberblock's `ub_key_schema.ks_root`, a
leaf's in the root.

In RAM the schema is an array sorted by `(dataset_id, key_id)`. A
lookup is a binary search; an insert moves the pointers behind it.

A pool whose filesystem admits operations against device 0's free
metadata space counts the schema's bytes like any other store's
(`stm_keyschema_store_bytes`), and each created dataset claims one
key.

## Spec cross-reference

| Spec | Pins |
|---|---|
| `key_schema.tla` | State-machine transitions: `CURRENT → RETIRED → PRUNING → deleted` are the only paths. `MonotonicKeyIds` — key_ids never recycle. `UniqueCurrentPerDataset` — at most one CURRENT entry per dataset. `DEKReferenceSafe` — a RETIRED entry's DEK stays in RAM so readers of extents encrypted under it can still decrypt. |

## Tests

| Suite | Count | Coverage |
|---|---|---|
| `test_keyschema_tree` | 13 | The tree past one leaf: the version, the reconcile's marks and the frees follow its shape both ways; an idle commit returns the same root; a version that is not the shape, a damaged node and a misplaced leaf refuse; a commit out of space keeps the old root, and a retry frees what a failed commit had; a commit mends a tree gone bad on the device; the largest schema commits and takes a replacement; each uberblock names its own schema's version, after a crash and after a retry at each write; keys and files after mounts of a pool past one leaf. |
| `test_keyschema_rotate` | 18 | Full rotate / sweep / lookup lifecycle; multiple datasets coexisting; retired-blob not swappable into CURRENT slot (AD binding); sweep refuses until PRUNING; idempotent commit produces byte-identical bytes; tamper detection (wrong csum / wrong key / wrong pool_uuid in AD); `dataset_id == 0` rejected for rotate. |
| `test_alloc_roots` + `test_sync_multi` | several | End-to-end integration: rotate at commit time; ub_key_schema header roundtrips; remount decodes schema; sync_get_dek pulls correct DEK after rotate. |

## Status

- [x] Create / open / close / load_at / commit.
- [x] Insert / lookup / lookup_current / count.
- [x] Key-id monotonic next-id.
- [x] Rotation driven by sync.
- [x] Sweep RETIRED → PRUNING → deletable (Phase 6 ref-check TBD).
- [x] Idempotent commit (R14b P2-1).
- [x] AD-binding (`pool_uuid || dataset_id || key_id`) via R10 P2-2.
- [x] On-disk Merkle-covered, plaintext-node + wrapped-value format.
- [x] Dataset_id = 0 refused for rotate (metadata key).
- [x] Two-level schema tree past one leaf (106 entries), through
      `btree_store`'s plaintext form.
- [ ] Extent-refcount-aware PRUNING → deletable transition
      (Phase 6 extent manager).

## Known caveats

- **Two-level cap**: about 160 000 PQ-wrapped keys, over every
  dataset and its unswept rotations. The dataset index has a cap of
  its own.
- **Every key is in RAM**: a mount holds each entry, wrapped blob and
  all, about 1.5 KiB a key, and unwraps each one. A commit that writes
  the schema holds a second copy of every entry while it does, about
  1.25 KiB a key; with no memory for it the commit fails.
- **DEK in RAM for retired keys**: `stm_sync` keeps every unwrapped
  DEK in its `sync_dek_slot` map so readers of extents encrypted
  under retired keys can still decrypt. The map only shrinks on
  `sweep_pruning` and a destroy. It holds a slot per key, sorted by
  `(dataset_id, key_id)`, and every read and write searches it by
  halves; an install, an evict, a rotation or a new dataset copies it.
- **Format is not rolling**: a commit that finds the schema changed
  writes the whole tree anew, one 128-KiB node per 106 keys, and
  holds the old one until the commit after. A commit that finds it
  unchanged writes nothing.
