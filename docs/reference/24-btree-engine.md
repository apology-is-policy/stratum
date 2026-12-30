# 24 — Metadata Tree Engine (COW B+tree)

## Purpose

`btree_engine` is the on-disk metadata tree engine — an incremental
**copy-on-write, multi-level B+tree**. It is the structural model btrfs
and ZFS's objset are built on. Every metadata tree is one of its trees: an
inode's, a directory's, an extent's and an xattr's records in the tree of
their dataset, and what lives in memory as an image
([33-tree-image.md](33-tree-image.md)).

A tree is paddr-addressed: a leaf holds sorted `(key, value)` entries,
an internal node holds sorted pivot keys plus child pointers, and the
tree nests to arbitrary depth. Each node is one bootstrap-allocator
node — 16 KiB — sealed with the pool's cipher, with a per-node BLAKE3 Merkle csum
([03-btree.md](03-btree.md), "The seal of a node"). A tree's durable
identity is the triple `(root_paddr, root_gen, root_csum)`.

This file documents **9.6-impl-3 + impl-4a** — the structural engine,
incremental copy-on-write commit (deferred-free of superseded paddrs,
the `commit_flush` / `commit_finalize` / `commit_abort` three-phase
split, crash-revert), large-value spill (out-of-line storage for
values too large to sit inline in a node), and the impl-4a
engine-completion ops `delete` + `scan_range`. The cutover of the four
metadata modules onto the engine — wiring the real `stm_bootstrap`-
backed vtable into the three-phase sync — is 9.6-impl-4b..d. See
`docs/phase-9.6-metadata-tree-engine-design.md`,
`docs/phase-9.6-impl-3-spill-design.md`, and
`docs/phase-9.6-impl-4-cutover-design.md`.

## Where it sits

```
  inode / dirent / xattr / extent-index      (impl-4 consumers — future)
                  |
            btree_engine            <-- this layer
             /        \
       btnode codec   btree_store/crypt.c   (node format + the seal)
                  |
        stm_btree_store_vtable  (reserve / free / write / read)
                  |
          stm_bootstrap allocator   (16 KiB nodes — reference/05)
```

The engine talks to storage **only** through `stm_btree_store_vtable`
(`reserve` / `free` / `write` / `read` over node-sized regions). It is
therefore allocator-agnostic and is exercised against an in-RAM store.
The production binding — `STM_ENGINE_STORE_VT`, the one vtable backed
by `stm_bootstrap` + `stm_bdev` — lands at 9.6-impl-4b-i (see
§"Production storage vtable"); the engine's three-phase commit joins
the live sync path at 9.6-impl-4b-iii.

## Public API

`include/stratum/btree_engine.h`. All functions return `stm_status`.

### Constants

- `STM_BTREE_ENGINE_NODE_SIZE` = 16 KiB — one bootstrap node
  (`STM_BOOTSTRAP_NODE_BLOCKS` × 4 KiB; pinned by a `_Static_assert`).
- `STM_BTREE_ENGINE_MAX_ENTRY_BYTES` = node payload / 3 — the largest
  `hdr + key + value` entry stored INLINE (see §Split). A value past it
  spills out-of-line (§Large-value spill).
- `STM_BTREE_ENGINE_MAX_VALUE_BYTES` = 1 MiB — the largest value the
  engine accepts at all; a value over it is refused with `STM_ERANGE`.
- `STM_BTNODE_MSG_KEY_MAX` = 256 — the longest key either write path
  accepts (the serial insert as well as the buffered-message path); a
  longer key is refused with `STM_ERANGE`. Every leaf key of a tree the
  API builds is within it, which the commit bound relies on: a leaf split
  promotes a whole leaf key.

### Lifecycle

```c
stm_status stm_btree_engine_create(const stm_btree_store_vtable *vt,
                                    void *vt_ctx,
                                    const stm_btree_crypt_ctx *cx,
                                    uint64_t tree_id,
                                    stm_btree_engine **out_eng);
stm_status stm_btree_engine_open  (const stm_btree_store_vtable *vt,
                                    void *vt_ctx,
                                    const stm_btree_crypt_ctx *cx,
                                    uint64_t tree_id,
                                    uint64_t root_paddr, uint64_t root_gen,
                                    const uint8_t root_csum[32],
                                    stm_btree_engine **out_eng);
void       stm_btree_engine_destroy(stm_btree_engine *eng);
void       stm_btree_engine_retire(stm_btree_engine *eng);
bool       stm_btree_engine_retired(const stm_btree_engine *eng);
```

`create` starts with an in-memory empty-leaf root (dirty); nothing
touches the device until `commit`. `open` is lazy — no I/O until the
first descent. `vt` and `cx->metadata_key` are **borrowed**; the caller
keeps them alive for the engine's lifetime.

`destroy` frees immediately — correct only for an engine no concurrent
reader can hold (never published to a reader-visible slot, or a
single-threaded caller). `retire` (9.8-BE-engine-retire, chunk 9b — the
R171 P0-2 closure) is the reader-safe teardown for a PUBLISHED engine:
the pool-touching implicit abort of a flushed-but-unfinalized commit
runs synchronously in the caller's thread (commit-private state; must
not outlive the pool), and the RAM half — the published tree + delta
chains, the cache index, both mutexes, the struct — defers through EBR
(`engine_free_ram_cb`), so a reader that resolved the engine inside its
`stm_ebr_enter` pin never dereferences freed memory. Caller contract:
unpublish first (no new reader can acquire the pointer) and exclude
serial ops + `_concurrent` writers (the fs layer's EX-vs-SH envelope);
a retire-record OOM leaks the engine (the `invalidate_memtree`
posture). `dataset_engine_close_locked` (dataset.c) is the production
caller — every dataset-slot engine close (manual close / rollback
`set_engine_root` / `dataset_destroy` / index close) unpublishes under
`idx->lock` then retires.

### Mutation + query

```c
stm_status stm_btree_engine_insert(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    const void *value, size_t value_len);
stm_status stm_btree_engine_delete(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    bool *out_found);
stm_status stm_btree_engine_lookup(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    bool *out_found,
                                    void **out_value, size_t *out_value_len);
stm_status stm_btree_engine_lookup_concurrent(stm_btree_engine *eng,
                                    stm_ebr_thread *ebr,
                                    const void *key, size_t key_len,
                                    bool *out_found,
                                    void **out_value, size_t *out_value_len);
stm_status stm_btree_engine_scan  (stm_btree_engine *eng,
                                    stm_btree_engine_iter_cb cb, void *ctx);
stm_status stm_btree_engine_scan_range(stm_btree_engine *eng,
                                    const void *lo_key, size_t lo_key_len,
                                    const void *hi_key, size_t hi_key_len,
                                    stm_btree_engine_iter_cb cb, void *ctx);
```

`insert` upserts on a duplicate key. `delete` removes a key — a miss
is a benign no-op, not an error. `lookup` copies the value into a
freshly malloc'd buffer the caller frees (NULL for a zero-length
value). `scan` enumerates every entry in ascending key order;
`scan_range` enumerates only the entries in an inclusive `[lo, hi]`
key range — the bounded-prefix form, cost O(matched + height) not
O(tree). Spill is transparent: every query path sees the full value —
the engine materialises a spilled value at load (§Large-value spill).

`lookup_concurrent` is the LF-1 lock-free read sibling — see
§"9.8-LF-1 — concurrent lookup substrate" below. Same return
semantics as `lookup`; takes an additional `stm_ebr_thread *` that
the caller MUST have already `stm_ebr_enter`'d.

### Commit + inspection

```c
stm_status stm_btree_engine_commit         (stm_btree_engine *eng, uint64_t gen,
                                             uint64_t *out_root_paddr,
                                             uint8_t out_root_csum[32]);
stm_status stm_btree_engine_commit_flush   (stm_btree_engine *eng, uint64_t gen,
                                             uint64_t *out_root_paddr,
                                             uint64_t *out_root_gen,
                                             uint8_t out_root_csum[32]);
stm_status stm_btree_engine_commit_finalize(stm_btree_engine *eng);
stm_status stm_btree_engine_commit_abort   (stm_btree_engine *eng);
stm_status stm_btree_engine_get_root       (const stm_btree_engine *eng,
                                             uint64_t *out_root_paddr,
                                             uint64_t *out_root_gen,
                                             uint8_t out_root_csum[32]);
stm_status stm_btree_engine_verify         (stm_btree_engine *eng);
stm_status stm_btree_engine_walk_paddrs    (stm_btree_engine *eng,
                                             stm_btree_engine_paddr_cb cb,
                                             void *ctx);
stm_status stm_btree_engine_stats_get      (stm_btree_engine *eng,
                                             stm_btree_engine_stats *out);
```

`commit` is the single-shot form (flush + finalize); the phased
`commit_flush` / `commit_finalize` / `commit_abort` compose with the
three-phase sync — see §Commit. `verify` walks the last committed
on-disk tree, checking the Merkle chain and AEAD tag at every node
**and** that every node's entries / pivots are strictly ascending — a
crypto-valid but unsorted node would silently mis-route the
binary-search descents, so verify catches structural corruption, not
just bit-rot / substitution. `stats_get` returns key count + tree
height, plus the cumulative physical node-I/O counters (chunk 11,
9.8-BE-bench): `node_writes` / `node_leaf_writes` (successful COW node
writes — `eng_node_write` is the single physical writer, reached only
from `commit_node`, so `node_writes` is exactly the write-amplification
numerator) and `node_reads` (successful store loads in
`eng_node_read`). The counters are diagnostic-only relaxed atomics,
monotonic over the engine's lifetime, snapshotted BEFORE the getter's
own key-count walk (so that walk's loads never pollute the returned
`node_reads`); spill-block I/O is deliberately excluded — the metric is
tree-node amplification.

`walk_paddrs` (9.7-impl-4b) enumerates every on-disk block reachable
from the durable root — every tree NODE and every large-value
spill-chain block — invoking `cb` once per paddr, descending under the
same Merkle + AEAD gate `verify` applies (a corrupt node aborts the
walk; `cb` is not invoked for the unreachable remainder). It is the
substrate of rollback block reclamation: the rollback collects the
node + spill paddrs of the pre-rollback live tree and of the snapshot
tree, then set-differences them to find the post-snapshot divergence
to free. EBUSY during an un-finalized commit flush; EINVAL on NULL
args or no durable root.

## Implementation

`src/btree_engine/` -- five files:

| File | Holds |
|---|---|
| `node.c` | the in-memory `eng_node`: lower-bound search, child routing, leaf insert/upsert, the 2-way splits, encoded-size |
| `node_cache.c` | the paddr-keyed node cache |
| `btnode_io.c` | per-node device I/O: encode → reserve → encrypt → Merkle-csum → write, and read → Merkle-check → decrypt → decode |
| `engine.c` | the public API: lifecycle, descent, insert/split, lookup, commit, scan, verify, stats |
| `engine_store.c` | `STM_ENGINE_STORE_VT` — the production `stm_btree_store_vtable` over `stm_bootstrap` + `stm_bdev` (its own `stm_engine_store` library, so the engine proper stays allocator-agnostic; 9.6-impl-4b-i) |

### In-memory model — the tree is the store

There is no flat `records[]` array. The decoded tree IS the working
set: `eng_node` structs linked parent→child. A node is **dirty** (in
RAM only, will get a fresh paddr at the next commit) or **clean** (a
valid `paddr` / `gen` / `csum`, matching the device). A fresh node
(`create`'s root, a split product, a new root level) is dirty with
`paddr == 0`.

An internal node's child slot (`eng_child`) carries `{ mem, paddr, gen,
csum, is_leaf }`. `mem` is the loaded child or NULL; the rest describe
the child on disk. Crucially `gen` is **per child** — under incremental
COW every node has its own birth gen (design §3.9), and the gen is an
AEAD-nonce input needed to decrypt the child, so — like the Merkle
`csum` — it is carried by the parent.

The on-disk child bptr is a 64-byte `stm_bptr` blob; the child's gen is
stored in `bp_reserved2[0..8)` (`btnode_io.c::encode_child_bptr`).

### Internal-node message buffer — the on-disk region (9.8-BE-format, chunk 7a)

The codec half of the Bε write path (`phase-9.8-design.md` §3.1/§5):
an internal node's payload may now carry a trailing region of buffered
messages —

```
payload = [pivots ‖ children ‖ messages]
message = [op:1][reserved:1][seq:6 LE][key_len:2 LE][value_len:4 LE][key][value]
```

`n_payload_used` counts the whole payload; `n_buffer_used` the message
suffix only (so the pivot/child prefix is `payload_used − buffer_used`
bytes). A zero-message node encodes **byte-identical** to the pre-9.8
format (memcmp-pinned by `btnode_msgs_empty_byte_compat`) — the
extension is strictly additive. Ops: `0x01` INSERT / `0x02` DELETE
(tombstone, MUST carry no value); anything else on disk is
`STM_ECORRUPT` (R71 doctrine). `seq` is 48-bit; keys are bounded by
`STM_BTNODE_MSG_KEY_MAX` (256, the metakey mirror); the whole region by
`STM_BTNODE_BUFFER_REGION_MAX(node_size)` = payload/4 (ε = 1/4, design
§5.3). Message ORDER — `(target_child, seq)` — is the writer's
contract; the codec cannot validate it (routing needs pivot-compare
semantics it does not own), so order validation is the engine's job at
decode (chunk 7b).

Two decode surfaces (`include/stratum/btnode.h`):
`stm_btnode_internal_decode_msgs` (buffer-aware; the message region is
fully validated even with a NULL `msg_cb`) and
`stm_btnode_internal_decode`, which **fail-closes** on a nonzero
`n_buffer_used`: a reader that asks for no messages and passed over them
would serve stale reads. Leaves reject nonzero `n_buffer_used` outright (`leaf.c`).

### The engine adoption (chunk 7b) — eng_msg, the order discipline, the carve, v33

`eng_node` carries the materialised buffer as `buf_msgs[]`/`buf_count`
(`eng_msg`: op/seq/owned key+value — the `eng_delta` vocabulary,
static-asserted equal to the wire ops). The load-bearing pieces:

- **The (target_child, seq) order discipline.** Target child is not
  stored — it derives from routing the key through the node's pivots —
  so the in-memory array's order can rot when a pivot splice re-routes
  targets. Three-point discipline: `eng_split_internal` **PARTITIONS**
  messages across the two sides by the separator (a message on the
  wrong SIDE mis-routes past that side's pivots forever — the #35
  internal_split class, closed here preemptively);
  `eng_node_write` **NORMALISES** (stable in-place insertion sort by
  current routing; design §5.2's sort step) before encoding; and
  `eng_node_read` **VALIDATES** at the trust boundary
  (`btnode_io.c::msgs_validate_order` — ascending child, seq strictly
  increasing within a child; disorder on disk is `STM_ECORRUPT`).
- **The read consult** (`engine.c::buffer_resolve_for_key`): both
  lookups — serial and `_concurrent` — consult a node's buffer between
  the delta chain (seqs strictly greater, §5.2) and the pivot descent.
  Deliberately ORDER-INDEPENDENT (max-seq match), so in-memory rot is
  harmless to reads. Newest wins: INSERT resolves, DELETE hides.
- **The COW mutation obligation (R172 F1 — BINDING on chunk 8/9).**
  The wait-free reader holds NO rwlock (fs.c PARALLEL-3), so writer
  exclusion protects nothing here — reader-safety rests on **COW**:
  `buf_msgs` may be mutated (the write-path normalise, the split
  partition + its `free`, the future flush drain / prepend
  consolidation) ONLY on a node that is not mvcc-published — a dirty
  COW copy no reader can reach. A published node's buffer is immutable
  until the node is superseded and EBR-retired. True of every mutator
  today (all run on serial-path dirty copies; the machinery is dormant
  before chunk 9's first production writer); chunk 8/9 MUST uphold it
  and their audits prosecute it.
- **Scans refuse buffered nodes** (`STM_ENOTSUPPORTED`) — the chunk-7
  fail-closed stance, **RETIRED at chunk 8**: scans now MERGE the
  buffered messages read-only (see "The Bε flush + scan merge" below);
  `engine_msgs_persist_lookup_scan` pins the merged counts.
- **The ε carve**: internal pivot/child bytes budget against
  `ENG_INTERNAL_PC_CAP` (= payload − region/4) at the post-splice check
  and the split-point chooser, so a full buffer can never displace the
  split-bound proofs' pivot capacity. Pre-9.8 nodes packed past the
  carve split on their next mutation. **Why the tightened chooser
  cannot wedge on a pre-9.8 over-carve node (R172 F4):** the §Split
  5/6-cap argument was proved against the FULL payload cap, so it does
  not directly cover a node loaded above the carve; but the chooser's
  middle-pivot extraction always finds a fitting cut for any total
  `T <= 4/3 × PC_CAP` — each side of the s-th cut carries at most
  `T − (smallest excluded half)` and sweeping s from the middle
  outward, the minimising cut bounds both sides under `PC_CAP` for
  every reachable pre-9.8 packing (worst case `T = full payload cap =
  4/3 × PC_CAP` exactly); verified by construction at m=4 and m=5 in
  the R172 audit. A node it still cannot cut returns `STM_ERANGE`
  (fail-clean, never corrupt), unreachable under `ENG_MAX_ITEM_BYTES`.
- **STM_UB_VERSION 32 → 33** with the FIRST ranged mount gate:
  `[STM_UB_VERSION_MIN_COMPAT=32, 33]` mounts (upgrade-on-mount — a
  v32 pool's buffer regions are all zero; it stamps v33 at its next
  commit), older/newer refuses (`sb/uberblock.c`). Arc-approved
  (Thylacine `docs/CONCURRENT-FS.md` section 5). v34 (each generation's
  uberblock in all four labels, `07-sb-sync.md`) closed the window: it
  reads its own version only, pinned by
  `pool_mount_refuses_a_pool_of_the_previous_version` /
  `pool_mount_refuses_a_ub_from_the_future`.
- **Verify** (`eng_verify_subtree`) decodes buffer-aware — and since
  chunk 8 (R172 F2) runs the SAME (target_child, seq) ORDER gate the
  load path does: pivots are collected as borrowed in-buffer pointers
  and each message routes through a stack shell over
  `eng_pivot_child_for` (the descent's own router — no reimplemented
  routing to drift), streamed in `verify_msg_cb`. Scrub rejects
  exactly what a load would; pinned by
  `engine_verify_rejects_disordered_buffer`.

Tests: `engine_msgs_persist_lookup_scan` (inject un-normalised →
commit → reopen → serial+concurrent consults + tombstone +
merged-scan counts + verify), `engine_msgs_disorder_on_disk_rejected`
(two forged-disorder variants ECORRUPT at the read gate + an ordered
control that resolves through the buffer AND passes through to a
tagged leaf), `engine_msgs_split_partitions_buffer` (the #35-class
partition).

### The Bε flush + scan merge (9.8-BE-flush, chunk 8)

The flush (`engine.c::eng_flush_node`) moves an internal node's
buffered messages exactly ONE tree level down (design §5.2): detach
the WHOLE buffer (the §5.2 step-5 clear, done first so any mid-flush
split of the node partitions an empty buffer), sort the detached batch
by ascending seq (`bepsilon.tla::FlushPreservesNewestWins` — the
in-memory order is untrustworthy, chunk 7b), then deliver each
message by routing at delivery time:

- an **internal child** absorbs the message into its own buffer
  (`flush_buf_append` — struct copy, heap ownership moves, the source
  slot zeroed so the final `eng_msg_array_free` stays uniform); when
  the child's encoded region bytes cross `ENG_BUFFER_REGION_MAX`, the
  child flushes in turn (recursive, `ENG_FLUSH_MAX_RECURSION` = 32 —
  one level per recursion, so real depth is tree height; the cap is a
  hard stop against corrupt shapes);
- a **leaf child** has the message APPLIED (`flush_leaf_apply`:
  INSERT = `eng_leaf_put` upsert — spill composes free, since
  `leaf_sync_spill` runs later in the same commit; DELETE =
  remove-if-present routing orphaned spill chains to the commit
  bookkeeping; DELETE-of-absent is a no-op).

**Eager splits + the peel vector.** One flush can grow a node past
`ENG_INTERNAL_PC_CAP` more than once (leaf-split splices +
child-flush splices), so a single `split_result` cannot carry the
outcome. Instead the over-cap check runs after EVERY splice
(`flush_eager_split`) — each `eng_split_internal` call therefore sees
a total at most one splice past the cap, so the `STM_ERANGE` no-cut
arm stays unreachable for every producible tree. **The band argument
(R173 F3 — this is NOT covered by R172 F4's 4/3 × PC_CAP middle-cut
proof; the eager worst case is `PC_CAP + max-splice ≈ 17.6 KiB >
16.2 KiB):** for a total `T <= 2 × PC_CAP − S_max` (`S_max` = the
largest prefix-sum step, ≈ 4 + max_key + BPTR ≈ 5.4 KiB; the bound ≈
18.9 KiB covers the eager case), a cut `s` is feasible iff `L(s) ∈
[T′ − PC_CAP, PC_CAP]` — a band of width `2 × PC_CAP − T′ >= S_max`,
wider than any single step of the monotone prefix sum, so the sweep
cannot jump over it; `L` at the first cut is `<= 4 + max_key + 2 ×
BPTR <= PC_CAP` (never starts infeasibly high) and `R` at the last
cut is bounded the same way (never ends infeasibly low), so some cut
lands inside the band; the degenerate `m == 3` has both halves
`<= 4 + max_key + 2 × BPTR` unconditionally. Peeled siblings
accumulate in an `eng_split_vec` (disjoint ascending ranges at the
flushed node's level), and mid-flush message routing goes through the
FAMILY — the node plus its peels so far (`flush_family_route`: the
member with the largest separator `<= key` covers the key; `key ==
sep` routes to the peel, matching the split partition's `>= sep →
right`). Child-level peels splice into the family at their routed
position (`flush_absorb_peel`), each splice followed by the eager
re-check — and each splice DIRTIES its target (R173 F1; see below).

**Commit integration.** `stm_btree_engine_commit_flush` runs
`flush_walk` BEFORE `count_dirty` (a flush dirties more nodes) and
before the pending window opens. **Every commit drains every buffer to
the leaves** (Stratum OPEN-BUGS (bn), vote 172): `flush_walk` visits the
tree top-down and flushes each internal node holding any message, so a
durable tree carries no buffered message and the commit bound
(`stm_btree_engine_commit_bound`) owes nothing for messages at rest --
only for those prepended since. Nor does it owe every internal node: the
debt carries the durable tree's height h (`acct_walk` reads it, and each
commit's rewritten leaves restate it), so R reached leaves cost at most
1 + R(h - 2) internal nodes, and since a node splits only after a splice
into it, no internal level splits more often than the leaves do.
Messages only move down, so each child is visited after the last
delivery to it. Between commits the
size-triggered mini flush (below) still buffers. A tree written before
this rule (an older pool) can hold messages in nodes not in memory: the
debt's first read counts them (`acct_walk`), and while it is nonzero the
commit loads every internal child (`cold`, which takes the clone arm);
on the clone arm's private shadow a loaded subtree that stays clean is
dropped again, so the one-time drain does not keep the whole internal
tree in RAM. That drain happens on the first commit that writes the
tree: **an engine with nothing to commit commits idle**
(`engine_idle_locked`: a durable tree, no delta minted past what the last
finalized commit consumed, the resident tree clean, no spill chain
orphaned). Its window names the durable triple and neither the debt read
nor the root load runs, so a tree an fs epoch opens but no op writes is
never read by its commit, and a node of it that does not read fails only
the ops that reach it; finalize and abort just close the window. The
messages stay at rest, and the debt counts them, until a commit writes
the tree.
Root-level peels grow the tree upward (`grow_root_absorb`: a fresh root
takes the old root as child 0, splices every peel at its routed
position, and its own eager peels feed the next round). The walk
re-runs until quiescent so subtrees under fresh peels are covered; a
round without peels has drained every buffer. TESTING builds abort a
commit that leaves a message buffered in memory (`assert_drained`) or
adopts one at rest (`acct_adopt`). **Dirtiness
bubbles to the commit root (R173 F1)**: `commit_node` short-circuits
on a clean node ("a clean node implies a wholly-clean subtree"), so
`flush_absorb_peel` dirties every splice target and `flush_walk`
propagates a dirtied child to its parent — without this, a flush
under a clean ancestor "committed" successfully while persisting
nothing (acked-commit data loss; proven by compiled reproduction,
pinned by `engine_flush_deep_node_dirties_ancestors`, which fails on
the pre-fix code). **`mvcc_root` is published once, after the grow
reaches quiescence (R173 F2)** — a per-round publish exposed a
mid-construction root (0 pivots, peeled ranges un-spliced) to the
lock-free reader, which holds no lock the commit's `fs->global` EX
could exclude; the brief `eng->root`/`mvcc_root` divergence during
the grow matches `invalidate_memtree`'s documented exception to the
R170 P2-3 mirror invariant, and every error arm funnels to
`invalidate_memtree`, which publishes NULL. On ANY failure the
half-flushed memtree is dropped (`invalidate_memtree`) — the durable
tree still holds every message in its on-disk buffers, so nothing is
lost or duplicated (COW failure atomicity;
`bepsilon.tla::FlushPreservesMessages`). Buffers at or under the cap
ride across the commit unchanged — that retention is the Bε
write-amp win; only overflow cascades.

**R172 F1 (BINDING).** Every flush-path mutator (detach, append,
leaf-apply, partition, splice) runs only on subtrees no wait-free
reader can be traversing — reader safety is COW, never exclusion. At
chunk 8 the only production caller is the commit path under the LF-2
regime (fs->global EX writers; production buffers stay EMPTY until
chunk 9's first producer, so the machinery is production-dormant);
chunk 9's consolidator MUST route flushes through unpublished COW
copies, and R174 prosecutes that.

**The serial-write guard.** `node_insert` / `node_delete` REFUSE
(`STM_ENOTSUPPORTED`) any serial write descending THROUGH a buffered
node: a direct leaf write racing pending messages for the same key
breaks newest-wins (an older buffered DELETE would later flush over a
newer direct INSERT; a direct remove would be resurrected by a
buffered INSERT). One engine never mixes regimes — today's serial
fs.c writers have no message producer, and chunk 10's ported writers
go through messages — so a buffered node on a serial write descent is
misuse, refused loudly rather than silently corrupting. Pinned by
`engine_serial_write_refuses_buffered_path`.

**The scan merge.** Scans (`scan_subtree` — ONE body for full +
range, serial + concurrent) carry down a read-only OVERLAY window:
per key, the newest applicable pending message, folded level by level
(`overlay_merge`: clip to [lo,hi], dedupe to max-seq per key, merge
with the inherited window) and windowed per child by routing (the
window is key-sorted, so per-child slices are contiguous). At the
leaf, `leaf_merge_emit` interleaves stored entries with the window in
key order — an INSERT overrides or introduces its key, a DELETE hides
it — so a scan observes exactly what a lookup would
(`bepsilon.tla::PerKeyNewestWins`). READ-ONLY by construction: a scan
never flushes (R172 F1 — a reader cannot COW), which is what makes
the merge safe on the EBR-pinned concurrent walker; window pointers
into `buf_msgs` stay stable because published buffers are immutable.
`stm_btree_engine_stats_get` counts the merged logical view.

**Allocation-failure injection (R172 F5).** The buffer machinery's
allocations route through `eng_buf_alloc` / `eng_buf_realloc`
(node.c), hooked by the test-only `eng_test_oom_countdown` (−1 =
disabled; N ≥ 0 fails the (N+1)-th hooked call — one relaxed load on
cold paths). Hooked sites: the split partition's lm/rm, the flush
append, and the peel-vector push (R173 F4c).
`engine_split_partition_oom_fails_clean` pins
allocate-early/commit-late (node untouched on either leg's failure);
`engine_flush_mid_oom_fails_clean` pins the flush failure contract
(memtree dropped, durable tree intact, engine recovers);
`engine_flush_oom_sweep_fails_clean` sweeps the failure point across
every hooked allocation of the full cascade commit (30 countdowns —
appends, the peel push, whatever fires), asserting the same contract
at each. The ASan+UBSan suite run is the UAF/double-free/UB witness;
macOS ASan carries no LeakSanitizer, so pure-leak freedom rests on
the R173-traced ownership discipline (a Linux LeakSanitizer pass is
a cheap R174 add-on when the GCP bench gate runs).

Tests: `engine_flush_delivers_one_level_and_applies` (one-level
movement + leaf application + merged views at every intermediate
state), `engine_scan_merge_exact_and_bounds` (exact merged sequence,
overwrite bytes, hidden keys, in-window overlay-introduced keys,
range clipping, early stop, concurrent parity),
`engine_commit_flush_triggers_on_overflow` (the commit-time trigger +
persistence + reopen + tombstone/overwrite),
`engine_flush_splits_leaf_and_grows_root` (huge-key fixture: leaf
split → huge separator splice → eager root split → peel → root grow;
height 3 after reopen + verify),
`engine_flush_deep_node_dirties_ancestors` (the R173 F1 regression —
fails on the pre-fix code),
`engine_flush_inline_cascade_absorbs_child_peel` (R173 F4b: the
mid-batch inline child cascade → leaf split → child eager split →
peel absorbed into the root family, then commit + reopen), the three
OOM tests above, `engine_serial_write_refuses_buffered_path`,
`engine_verify_rejects_disordered_buffer`, and
`pool_commit_stamps_current_version` (the R172 F5 stamp leg, now on a
v34 pool: v34 has no upgrade window).

### The lock-free writer path (9.8-BE-prepend, chunk 9)

Chunk 9 lights up the writer half of the dual-shape design: mutations
enter as `eng_delta` messages CAS-prepended onto the **published
root's** chain, and every reader-visible structure becomes immutable
once published — the R172 F1 doctrine ("reader safety is COW, never
writer exclusion") turned from an obligation into the architecture.
This closes R171 **P0-1** (the in-place `free(old); val = new` upsert
under a wait-free reader — message-regime writers never mutate a
published node) and **P0-4** (`invalidate_memtree` now EBR-retires the
tree instead of freeing it under a pinned reader).

**The write path.** `stm_btree_engine_insert_concurrent` /
`delete_concurrent` (EBR-pinned callers, like the `_concurrent`
reads): validate bounds, latch the engine's sticky
`concurrent_regime`, resolve the published root (the slow-warm seeds
the seq counter — see the high water below), mint a seq
(`next_delta_seq` fetch-add, 48-bit wire bound), deep-copy the
mutation into an `eng_delta`, and CAS-prepend
(`concurrency.tla::WriterPrependDelta`). Reads resolve the chain
first at every node (newest-wins; chain seqs sit strictly above every
buffered seq), so a prepend is immediately visible to both read
paths. The serial write APIs refuse a chained root
(`STM_ENOTSUPPORTED` — the buffered-node guard's chain twin): one
engine never mixes write regimes, and a serial root-grow would
otherwise orphan the chain one level down.

**The seal protocol.** A consolidator supersedes the root by
publishing a replacement and retiring the husk; the handoff is made
race-free by two address-compared sentinels. `ENG_CHAIN_SEALED`
(xchg'd into `chain_head` at detach) tells prepends and chain-reads
"this node is being replaced right now" — they re-load `mvcc_root`
and retry, yielding periodically. A seal window does no I/O and is
bounded by the deltas that arrived during one unsealed fold pass
(the mini folds its bulk from a pre-seal snapshot — R174 F2) or one
commit flush (the finalize migration; non-empty beside CF-4 C's SH
commits);
`ENG_SEAL_RETRY_MAX` surfaces `STM_EBUSY` past the budget — a
retriable back-pressure signal callers handle at their level, never
corruption. The budget counts attempts, not the sealer's progress: a
sealer preempted inside its window (a scheduler quantum or more under
load) outlasts 65536 fast attempts, so a caller that may block uses the
blocking forms (§"The blocking forms"), which wait the sealer out under
`serial_mu` (OPEN-BUGS (dz)). `ENG_CHILD_TOMBSTONE` (xchg'd into every husk child
slot post-publish by the mini) closes the late-link leak: a pinned
cold descent that CAS-links a freshly-loaded child into a husk slot
either lands before the sweep (the xchg returns it; the clone adopts
it, or retires it recursively if a reader independently linked the
clone's slot) or observes the tombstone and restarts. The
commit-path's deep clone needs no sweep — the whole old tree retires
with the RECURSIVE destructor, which owns whatever hangs off its
slots when grace ends.

**The mini-consolidation (bounded since #367 — design §5.3.1).** A
prepend that leaves the chain at `ENG_CONSOLIDATE_THRESHOLD` (8)
attempts an inline consolidation (trylock `serial_mu` then
`commit_mu` — the documented lock order — bailing on any contention
or a pending window). An INTERNAL root builds a SINGLE-node shallow
clone (pivots/buffers deep-copied; children array copied with `mem`
pointers SHARED); a LEAF root (#367 — pre-5.3.1 the mini bailed here
and the chain grew with the whole uncommitted burst) builds a
resident deep clone and has the segment APPLIED via
`shadow_consolidate`'s leaf arm, splitting + growing to an internal
root on overflow. The chain's BULK folds from a pre-seal head
snapshot — the segment below a captured head is immutable
(prepend-only), so the O(chain) alloc+copy work runs with readers
and writers fully live (R174 F2). **The size-triggered COW flush
(#367)** then bounds the clone: while the clone's buffer region
exceeds `ENG_BUFFER_REGION_MAX`, the §5.2 flush runs on the private
clone under a ROUND CONTEXT (`eng_mini_ctx`) — every published node
is COW'd on first mutation (leaf children entry-deep, internal
children shallow), children loaded cold land directly in private
slots, split products and grow roots are round-tracked, and
root-level peels grow the tree via `grow_root_absorb`
(publish=false). The round set is the R172-F1 privacy discriminator:
only round-created nodes are ever mutated. The flush (and its child
POOL READS) runs UNSEALED so the spinners' "a seal window does no
I/O" bound survives; only the suffix fold (allocation-only) sits
inside the seal window. Publish is one release-store; the husk sweep
then disposes of husk children BY IDENTITY when a flush ran (splices
shift slot indices and splits move children into peel-rights, so
index pairing is unsound — a COW-replaced child retires SINGLE-node
[its subtree lives on in the replacement], a child the round family
still references anywhere is left alone [ownership transferred], and
only a reader's late link under the husk retires recursively; no
adoption, since a shifted slot could bind it to the wrong key
range). A fold-only round keeps the original index-paired sweep
verbatim. **Every COW-replaced internal node gets the same
tombstone-sweep over its own slots before retiring (R177 F1)** — it
is single-retired, so a reader pinned on the old tree could
otherwise cold-CAS a fresh load into one of its NULL slots up to
grace end and the single free would leak that subtree (the exact
late-link class the tombstone exists for; regression:
`engine_mini_flush_replaced_slots_tombstoned`, non-vacuity-proven).
EBR-retires: the husk (single), the detached chain, each
COW-replaced node (single). Failure anywhere before publish discards
the round — every round node freed single-node, un-spliced peel
separators freed, the stale orphaned-spill pushes truncated back to
the entry watermark (the `commit_flush_clone` `orphan_base`
discipline), the published tree and live chain byte-untouched; a
suffix-fold failure additionally restores the detached chain (no
other sealer can exist under `commit_mu`). Net resident bounds,
independent of commit cadence: chain ≤ ~threshold, every node's
buffer ≤ region cap + one fold quantum — the #367 close of the R174
F4 "commit cadence is the bound" caveat (measured: the fsync-less
host create path 5.6k -> 56k files/s at 8k uncommitted files, the
growth curve superlinear -> amortized-flat). A sustained hot-key
burst (a mini every ~threshold prepends) still makes a concurrent
scan straddling the sweeps retry via `STM_EBUSY` — callers loop per
the back-pressure contract.

**The clone commit.** A latched engine's `commit_flush` dispatches to
`commit_flush_clone`: deep-clone the resident tree
(`eng_node_clone_resident` — every node copied, cold bptrs kept, a
racing cold-link tolerated by acquire slot reads), consolidate the
chain snapshot (`consumed_head`) into the shadow root
(`shadow_consolidate` — internal roots buffer the deltas; a LEAF root
has them APPLIED ascending, splitting + growing to an internal root
on overflow with the remainder buffered), then run the UNCHANGED
chunk-8 flush walk + `commit_node` COW rewrite entirely on the
private shadow. The chain itself stays in place serving readers for
the whole flush; deltas prepended during it sit strictly above
`consumed_head`. `commit_finalize`'s clone arm seals the old root's
chain, migrates that prefix onto the shadow as fresh copies
(`migrate_residue` — the originals' `->next` pointers are never
touched: a pinned reader may be mid-walk; the whole detached chain
retires as one unit), publishes the durable triple + the shadow
(`eng->root` + `mvcc_root` — the true pointer swap the LF-2
forward-note reserved), and EBR-retires the whole superseded tree —
`concurrency_mvcc.tla::WriterCommit`'s correct branch.

**Failure atomicity, clone arm.** The published tree is BYTE-UNTOUCHED
on every clone-path failure: a mid-flush OOM / write error frees the
private shadow and returns (NO `invalidate_memtree` — readers keep a
coherent tree and the chain keeps its deltas; the next commit
re-consolidates). `commit_abort`'s clone arm likewise discards only
the shadow — an aborted clone commit loses nothing in RAM
(deliberately asymmetric with the legacy arm's revert-everything,
whose in-place flush has already scrambled the tree by that point).
Orphaned spill paddrs are COPIED (not drained) into
`pending.superseded` at flush, and truncated back to
`pending.orphan_base` on abort/failure — the shadow's message-applies
pushed entries only the discarded shadow justified, while the
pre-flush prefix (serial-era deletes still live in the old tree) must
survive or their chains leak on disk.

**The seq high water (`n_seq_hw`).** Newest-wins is seq-ordered, and
buffered messages PERSIST — so a restart must not mint seqs below
them. Eight header bytes carved from `n_reserved_b` (btnode.h) carry
an upper bound on every message seq in the subtree, stamped on the
outgoing root by both commit arms (max of the counter, the prior hw,
and the root buffer's max — the last covers forged test trees);
`load_root` seeds `next_delta_seq` from it, and the prepend path
resolves the root BEFORE minting so a lazily-opened engine seeds
first. Leaf roots persist hw 0 — correct, since applied messages
leave no seqs on disk. Zero on pre-9.8 pools (a zero seed is right:
no buffered messages exist). Best-effort metadata, not a validated
invariant.

**The wait-free cold descent.** `load_child` gained the shared link
protocol: acquire-load the slot; on NULL, disk-read and
CAS-link (release); the loser frees its copy and adopts the winner —
two racing descents converge on one linked child, preserving the
strict tree. The slot stays a PLAIN pointer (eng_child is memcpy'd
wholesale by the split partitioners) with the racy accesses confined
to two `__atomic` helpers (`eng_child_mem_acquire` /
`eng_child_mem_cas_link` — the one deliberate deviation from the
stdatomic idiom, documented at the helpers). The wait-free path runs
UNCACHED (`use_cache = false`): the node cache is a plain hash table
for caller-serialized contexts only, and the shadow flush must not
consult it at all (old-tree nodes sit there under the same paddrs
the shadow re-loads). An uncached descent loses the early DAG gate —
cycles remain caught by the depth caps, and a double-loaded DAG node
yields two singly-parented copies (degraded detection, never
unsafety). A pinned reader racing the paddr's DISK lifecycle
(superseded, reclaimed, rewritten commits later) fails the Merkle gate
with `STM_ECORRUPT`; when the engine's `publish_seq` moved since the
descent began, a lookup restarts and a scan resumes from the current
root (`engine_published_since`; on the legacy arm too,
`engine_legacy_lookup_survives_a_reused_node`). A RETIRED engine
publishes nothing more, so a node freed with it (a rollback's diverged
nodes, a destroy's tree) that the pool gave out again surfaces as that
`STM_ECORRUPT` with the count unmoved: the read is left to its caller,
which asks `stm_btree_engine_retired` under its pin (set at retire,
before any such node can be given out again) and, if it answers true,
resolves the engine again (`stm_extent_ds_has_cold`). On the clone arm the
finalize seals the old root's chain before it publishes and counts, so
a descent that sees the new count restarts at the seal before it reads
a node.

**Scans + serial reads.** All four scan entries (serial + concurrent,
full + range) route through `scan_tree`, which snapshots the root
chain into a key-sorted per-key-newest window of borrowed views
(`chain_window_build`) and feeds it to the chunk-8 merged
`scan_subtree` walk — chain deltas overlay buffers overlay the base.
A seal observed at the window build (before any callback) restarts
against the fresh root; a tombstone met mid-walk resumes the
wait-free scan from the fresh root after its last delivered key (the
same filter as a reused node), so nothing is emitted twice
(`engine_scan_concurrent_resumes_past_a_mid_walk_tombstone`). The serial lookup gained
the same chain consult (root-only in practice; `STM_EBUSY` on a seal
— unreachable in legal serial use).

**Locking as-built.** `commit_flush` / `commit_finalize` /
`commit_abort` hold `serial_mu` OUTER + `commit_mu` INNER for their
whole span (design 3.4 step 1; `serial_mu` because a commit can run
under `fs->global` SH beside a serial op), and so does the mini. The
slow-warm readers only trylock `commit_mu`: they are pinned, and a
flush keeps `commit_mu` through the pool's reserve, which may wait for
that pin, so on contention they re-read `mvcc_root` and yield
(`engine_cold_concurrent_root_never_waits_on_commit_mu`). Each commit
step's wait for a serial op has its own test, on both arms
(`engine_commit_{flush,finalize,abort}_waits_for_serial_*`).
Writers and readers hold NO engine mutex on their fast paths. The
FIRST `_concurrent` op on an engine can race a legacy-arm commit
(CF-4 C's SH reclaim pair beside SH writers); that is benign because
every production write is a `_concurrent` prepend, so a never-latched
engine has nothing dirty a reader can see, and the legacy finalize
keeps `chain_head`, so the delta reaches the next (clone) commit (see
`engine_prepend_op`).

### Node cache

`node_cache.c` — a chained hash table mapping a clean node's paddr to
its `eng_node`, populated on every disk read. It is **non-owning**:
node lifetime is the tree, and the engine frees every node by a
recursive walk from the root at `destroy`, then tears the cache table
down. impl-1b never frees a node mid-life (no delete / merge), so the
cache needs no entry-removal path.

Every cached node is one already linked into the in-memory tree
(`load_root`, or a prior `load_child`, cached it and then linked it).
In impl-1b — one live tree, no snapshots — every node has exactly one
parent, so a *legitimate* descent resolves a child through the parent's
`mem` pointer and never gets a usable cache hit. That makes the cache
the **duplicate-paddr / cycle detector**: a cache hit in `load_child`,
for a paddr the slot has not itself linked, means the on-disk tree
points at one paddr from two parent slots — a DAG, or a cycle when the
paddr is an ancestor's — and `load_child` rejects it with `STM_ECORRUPT`
rather than build a non-tree the recursive free / commit would
double-free or stack-overflow on (R150 P1). The cache also becomes a
positive accelerator at 9.6-impl-2, when incremental COW shares clean
subtrees, and is the shape Phase 9.8's Bw-tree lock-free layer replaces
the (future) rwlock against.

### Descent, insert, and split

`engine.c`. A lookup routes the key through internal pivots
(`eng_pivot_child_for` — child *i* covers `[pivot[i-1], pivot[i])`) to
its leaf, then binary-searches the leaf.

Insert is bottom-up: `node_insert` recurses to the target leaf, mutates
it, and returns an optional `(separator, right-sibling)` split that the
parent splices in — splitting in turn if it overflows. When the root
splits, `stm_btree_engine_insert` grows a fresh root level. Every node
on the mutated root-to-leaf path is marked dirty. A descent is capped
at `ENG_MAX_DEPTH` (32) — a real metadata tree is depth < 10; the cap
is a hard stop against a corrupt on-disk tree whose nodes form a cycle.

#### Split

A node whose encoded payload would exceed the node payload cap is split
**2-way and byte-balanced** — the split index is chosen to divide the
payload as evenly as possible (`eng_split_leaf` / `eng_split_internal`).
A byte-balanced split leaves each half ~half-full, so front- and
back-insertion both keep O(1) amortised splits. (A greedy
largest-prefix split — the first cut tried — degrades front-insertion
to O(n²): it freezes a near-full left node that re-splits on the very
next insert. The regression test `engine_many_descending` pins the
balanced behaviour.)

**The cut at the tree's end.** Ascending keys never come back to the left
half, so a balanced split would leave every leaf half empty for good.
When the entry that overfills a leaf is its last one and the leaf is the
tree's rightmost, `eng_split_leaf(at_tail)` leaves the left leaf nine
tenths full (`ENG_LEAF_TAIL_FILL`; the free tenth takes a few later
inserts between those keys). The descents carry whether a node is the
rightmost of its level (`last`), and inside a flush the siblings split off
a node so far count (`flush_family_last`). Nowhere else: a leaf in the
middle of the tree could be cut again after every tenth of a leaf, more
splits than the commit bound counts on, and only the commit's merges would
keep what is written within it. With the cut at the end
the bound holds as it stands; the argument is at
`ENG_LEAF_RESPLIT_BYTES`. The new last leaf starts a tenth full, which is
under the merge's quarter, so a commit that rewrites it measures its left
neighbour; the two never fit together, and nothing merges. A million
ascending records of 8 + 16 bytes take 38 bytes each on the device; with
balanced splits it was 67.
A claim whose inserts all go past the last key says so (`tail_bytes`, the most
leaf bytes one of them takes): every split of the commit is that cut then, and
leaves more than `ENG_LEAF_TAIL_FILL - tail_bytes` on the left, for good. All the
left leaves hold came from the one leaf there was, a payload cap at most, or with
the claim, and the bound counts so many instead of one per
`ENG_LEAF_RESPLIT_BYTES`. (Counted in entries it was one short where they differ
in length: the leaf's own can fill the first two left leaves alone.)
Tests: `engine_ascending_keys_fill_their_leaves` (every way an entry
reaches a leaf, the exact count of leaves),
`engine_commit_bound_holds_behind_a_nearly_full_leaf`,
`engine_commit_bound_counts_inserts_past_the_last_key`,
`engine_commit_bound_counts_short_entries_at_the_tail`,
`engine_only_the_last_key_of_the_tree_cuts_its_leaf`,
`engine_a_run_inside_the_tree_splits_in_halves`.

The 2-way split is **always sufficient and always well-formed** because
`STM_BTREE_ENGINE_MAX_ENTRY_BYTES` bounds every entry at `cap/3`:

- A node holds ≤ `cap` before a mutation; one inserted entry (≤ `cap/3`)
  takes the total to ≤ `4·cap/3`.
- The prefix-sum sequence steps by ≤ `cap/3` per entry, so a balanced
  split lands the larger half within `cap/6` of `total/2` — i.e. each
  half ≤ `2·cap/3 + cap/6 = 5·cap/6 < cap`.
- An overflowed node has ≥ 2 entries, so the split index lands in
  `[1, n-1]` and both halves are non-empty. For an internal node the
  same `cap/3` bound forces ≥ 3 pivots at overflow, so the split index
  lands in `[1, m-2]` and neither half is a degenerate single-child
  node.

A value too large to fit inline within the `cap/3` bound is stored
out-of-line — a spilled entry's leaf footprint is just the small fixed
indirection record, well under `cap/3` — so the 2-way split argument
holds for spilled entries too (§Large-value spill).

### Commit — incremental, three-phase

Commit COWs **only the dirty root-to-leaf paths**. `commit_node` walks
bottom-up: a clean node short-circuits with its existing durable
`paddr` / `csum` — and because `node_insert` dirties every ancestor of
a mutation, a clean node implies a wholly-clean subtree, so an
unchanged subtree is neither rewritten nor rehashed (the design §3.1
fix for O(all-metadata) commit cost). Each dirty node is written to a
**fresh** paddr by `eng_node_write` (encode → `vt->reserve` →
`stm_btree_node_encrypt` under `(paddr, gen)` → BLAKE3 over the
ciphertext → `vt->write`); the parent records the child's new
paddr/gen/csum.

Commit is **three-phase** so it composes with the three-phase sync:

| Phase | Function | btree.tla |
|---|---|---|
| flush | `stm_btree_engine_commit_flush` | `BeginCommit` + `WriteNode` |
| final | `stm_btree_engine_commit_finalize` | `FinalCommit` |
| abort | `stm_btree_engine_commit_abort` | `Crash` |

- **`commit_flush(gen)`** runs a `count_dirty` pass to pre-size two
  paddr arrays, then `commit_node` writes every dirty node and records,
  per rewritten node, its **superseded** paddr (the prior on-disk
  location — 0, hence nothing recorded, for a RAM-fresh split product
  or grown root) and its **fresh** paddr. The prospective new root
  triple is returned, but the engine's durable root is **unchanged** —
  the flush opens a *pending-commit window*.
- **`commit_finalize`** adopts the flushed root as the durable root and
  hands the **superseded** paddrs back to the allocator (`vt->free`,
  deferred-free stamped with the commit gen). A clean/shared subtree is
  never in the superseded set, so a freed paddr is never reachable from
  the new durable root (`btree.tla::FreedNodesNotReachable`).
- **`commit_abort`** discards the flush: the **fresh** paddrs — written
  but never durably rooted — are handed back, and the in-memory tree is
  dropped so the next descent reloads the previous durable root. This
  is the in-process realisation of a crash between flush and final
  (`btree.tla::Crash`); the durable root is exactly what survives.

`commit` is the single-shot convenience: `commit_flush` then
`commit_finalize`, aborting the flush if the finalize fails. A re-commit
of an all-clean tree is a no-op — it writes nothing, frees nothing, and
returns the unchanged triple.

A legacy-arm finalize cannot fail. A clone-arm finalize can: it
copies the deltas prepended since the flush onto the new root, and if
that copy runs out of memory it restores the old root's chain and
returns `STM_ENOMEM` with nothing published and the window still open.
A retried finalize or an abort closes it. `stm_sync_commit` sends
neither (past the commit point an abort would desync the engine from
the durable uberblock): the fs wedges, and
`stm_dataset_index_commit_engines_finalize` still finalizes every other
dataset's engine and returns the first failure.

During the pending-commit window the two serial writes (`insert` /
`delete`) wait for it to close on the engine's `window_cv`, which `commit_finalize` and
`commit_abort` broadcast under `serial_mu`, and return `STM_EBUSY` when
it is still open after `STM_BTREE_ENGINE_WINDOW_WAIT_MS` (5 s, on the
monotonic clock). A window whose finalize failed is refused at once,
since nothing may ever close it: the failed finalize marks it
(`eng_pending.finalize_failed`, cleared with the window) and still
broadcasts, so a waiter already parked leaves too. The serial reads
(`lookup` / `scan` / `scan_range` / `scan_range_salvage` / `stats_get`)
go on through the window, as the `_concurrent` ops and the blocking
forms do: a flush changes only the paddr, gen, csum, dirty and spill
bookkeeping of the nodes a reader walks (the clone arm only a private
shadow), and both ends of the window run under `serial_mu` (LF-2's
argument, §"9.8-LF-2"). `commit`, `commit_flush`, `get_root`, `verify` and
`walk_paddrs` return `STM_EBUSY` at once. The wait exists because a
commit runs under `fs->global` SH as well as EX: CF-4 C's reclaim pair
commits beside SH callers, whose serial writes would otherwise refuse,
and the 9P servers hand `STM_EBUSY` to the client. It cannot
deadlock: the waiter gives up `serial_mu`, and between flush and
finalize `stm_sync_commit` takes only the dataset, snapshot, CAS and
repair-log index locks, the allocator's and the devices', none of which
a serial-op caller holds (the module `idx->lock`s are not among them;
the dataset's own serial calls run on throwaway engines that never open
a window), and it runs no serial op itself. The scrub is the caller
that holds the most outside the fs: each block it verifies runs under
its own `sc->lock` and the pool's read lock, and the paddr lookup under
the extent index lock, beside every commit. The closer takes none of
them (it holds the pool's read lock itself, taken before the flush),
and that lookup walks wait-free (`stm_extent_lookup_by_paddr`, each
engine read inside its EBR pin), so the scrub no longer meets a window
at all. The header states this as the caller's obligation. Tests: the four
`engine_serial_{scan,lookup}_reads_through_a_*` legs (clone and legacy
arm, finalize and abort: the read answers with no wait while a serial
insert beside it parks until the close; the bound set to 60 s, so a
close that wakes nobody fails on time),
`engine_serial_writes_refuse_a_window_that_outlasts_the_wait` (the
writes only after the bound, the reads at once with no wait),
`engine_serial_writes_refuse_a_failed_finalize_window_at_once` (a parked
writer and a fresh one leave at once; a read answers; a retried
finalize closes the window),
`engine_one_shot_commit_aborts_a_failed_finalize`,
`dataset_finalize_goes_on_past_a_failed_engine`,
`fs_rename_reads_through_a_commit_window` (rename answers
`STM_ENOTEMPTY` with no wait; a window-read hook shows its check met the
open window) and `fs_serial_counts_read_through_real_commit_windows`
(two dirent counters beside real commits: tens of thousands of reads in
a window, no wait, no `STM_EBUSY`, at the production bound and at
1 us).
`destroy` of an engine with an un-finalized flush implicitly aborts —
the flushed-but-unrooted paddrs are reclaimed, never leaked on disk.

The commit `gen` MUST strictly increase across commits — a non-monotonic
`gen` is refused with `STM_EINVAL` (node birth-gens, `n_gen`, are the
ordering Phase 9.7's snapshot retention keys on; design §3.9). The
authoritative `root_gen` is the gen the **root node** was actually
written at: a no-op commit of an all-clean tree keeps the root's prior
gen, so `(root_paddr, root_gen, root_csum)` from `get_root` (or
`commit_flush`'s out-param) stays openable — callers do not read the
gen back from the `gen` they passed to a no-op commit.

**Failure / crash handling.** A flush that fails partway (a device
write error) reverts cleanly: the partially-written nodes are handed
back, the in-memory tree is dropped, and the durable root still names
the previous tree — no torn tree is ever published. A true power-loss
crash mid-flush leaves the engine un-running; the next mount opens at
the previous durable root, and the flushed-but-unrooted paddrs are
reclaimed by the sync transaction's allocator-bitmap atomicity (the
9.6-impl-4 integration contract — the engine's `vt->reserve`s are made
durable only by the same final-phase commit that publishes the root).

**Deferred-free + AEAD-nonce uniqueness.** A superseded / aborted paddr
is `vt->free`d with `free_gen` = the commit's write gen, and the
allocator hands it back to a future `reserve` only once a later
`stm_bootstrap_commit` runs with `committed_gen > free_gen`
(`free_gen < committed_gen` — `allocator.tla`, `bootstrap.h`). That
deferred-free discipline — *not* a strictly-increasing commit gen — is
what guarantees no `(paddr, gen)` AEAD-nonce reuse:

- A **superseded** paddr (a `commit_finalize`) was written at an
  *older* gen and is freed at the new, higher commit gen; whenever it is
  reclaimed and rewritten the rewrite gen is strictly higher than the
  original — the commit gen does strictly increase across *finalized*
  commits.
- An **aborted** paddr (a `commit_abort`) is the subtle case. An abort
  does *not* consume its gen `G`: the durable root is unchanged and the
  retried commit MAY reuse `G` (the test `engine_commit_abort_reverts`
  does exactly this). Nonce safety here rests *solely* on the
  deferred-free — the aborted paddr `P`, freed at `free_gen = G`, stays
  allocator-PENDING until a `stm_bootstrap_commit(committed_gen > G)`,
  so while any gen-≤-`G` state can still be written `P` is never
  re-handed-out, and `(P, G)` is written exactly once.

**impl-4 integration contract.** After a `commit_abort` the same gen
`G` MAY be reused for the retried commit. The allocator MUST NOT be
`stm_bootstrap_commit`-ed with `committed_gen > G` between the abort and
a gen-≤-`G` rewrite — the three-phase sync guarantees this because the
allocator-bitmap commit is part of the same final phase that publishes
the root, so an aborted (never-finalized) gen never advances
`committed_gen`.

### Large-value spill

A value too large to sit inline — `8 (btnode entry hdr) + key_len + 1
(spill tag) + value_len > STM_BTREE_ENGINE_MAX_ENTRY_BYTES` — is stored
**out-of-line** in a chain of spill blocks; the leaf entry holds a
fixed 72-byte indirection record in its place. Design of record:
`docs/phase-9.6-impl-3-spill-design.md`.

**On disk.** Every engine leaf value is `[tag : 1][payload]` — the tag
(`ENG_VAL_INLINE` / `ENG_VAL_SPILLED`) keeps the spill discriminator
inside the engine's *opaque* value bytes, so the shared `btnode` codec
is **not** touched and no format version is bumped at impl-3 (the
version gate moves to 9.6-impl-4, when the engine becomes the pool's
metadata format). A spilled payload is `real_value_len (le64) ‖ head
bptr (64)`. A spill block is one 16-KiB engine-node region — sealed
and Merkle-csummed exactly as a tree node, but an
engine-owned plaintext format (magic ‖ chunk_len ‖ flags ‖ next bptr ‖
value chunk), **not** a `btnode`. A value larger than one block's chunk
capacity is a forward-linked chain; the leaf indirection points at
block 0, each block's `next` bptr at its successor. `verify` walks the
chain Merkle/AEAD-checking every block, so the integrity chain extends
leaf → spill chain unbroken (`CommittedTreeMerkleConsistent`).

**In memory.** `eng_entry.val` always holds the full materialised value
(`eng_node_read` walks the chain at load) — spill is purely an on-disk
representation, so `lookup` / `scan` are unchanged. A spilled entry
carries an `eng_spill` recording its on-disk chain (`blocks[]`,
`head_gen`, `head_csum`, a `dirty` flag).

**Per-value COW.** A spill chain is rewritten **only when its value
changes** — a leaf rewritten because a *sibling* entry changed keeps an
unchanged spilled value's chain *shared* with the superseded leaf
version (its blocks are never recorded as superseded, so never freed —
`FreedNodesNotReachable` for chains; pinned by
`engine_spill_per_value_cow`). `commit_node`'s `leaf_sync_spill` step,
for a dirty leaf: writes a fresh chain for each `dirty` spilled value
(the old chain → superseded set), reuses a clean spilled value's chain,
frees the chain of a value that shrank below the inline bound. Fresh /
superseded chain blocks join the same `commit` superseded / fresh sets
as tree nodes, so deferred-free, abort-revert, and crash-revert all
cover spill blocks identically. Because a leaf's spill blocks make the
per-commit paddr count variable, those sets are growable `paddr_vec`s
(`count_dirty` is now the initial-capacity hint, not an exact
pre-size).

**Cap.** A value over `STM_BTREE_ENGINE_MAX_VALUE_BYTES` (1 MiB), or a
key so large the entry could not fit even as a spilled indirection, is
refused with `STM_ERANGE` — the only `STM_ERANGE` cases at impl-3. Since
(bn) round 3 the serial insert also refuses a key over
`STM_BTNODE_MSG_KEY_MAX` (256), the message path's cap.

### Delete + range scan (9.6-impl-4a)

`stm_btree_engine_delete` removes a key. It is copy-on-write exactly
as insert — `node_delete` descends to the leaf, `eng_leaf_remove`
drops the entry, and every node on the root-to-leaf path is marked
dirty so commit COWs the path and shares the unchanged subtrees. A
miss is a benign no-op (nothing dirtied). It is **delete-without-
merge**: no node is merged or structurally removed, so a leaf may be
left under-full or empty — a well-formed leaf either way (an empty
leaf encodes, verifies, and routes a lookup to a clean miss; node
merge / rebalance is a Phase 9.8 concern). The tree's node-set is
structurally invariant under delete.

A spilled value's on-disk spill chain outlives the entry that named
it, and `leaf_sync_spill` walks only live entries — so it cannot see
a deleted entry's chain. `eng_leaf_remove` instead routes the chain's
block paddrs to `stm_btree_engine.orphaned_spill_blocks`, an
engine-level pending-supersede list. `commit_flush` drains that list
into `pending.superseded` (finalize then deferred-frees the blocks);
`invalidate_memtree` clears it — a `commit_abort` / failed flush
reverts the delete with the dropped in-memory tree, and the durable
tree still references those chains, so they must NOT be freed;
`destroy` frees the list's backing store.

`stm_btree_engine_scan_range` enumerates the entries in an inclusive
`[lo, hi]` key range. A leaf binary-searches to the first key `>= lo`
and walks until a key `> hi`; an internal node recurses only into the
children whose key-ranges overlap `[lo, hi]` — `child(lo) ..
child(hi)` inclusive — so the cost is O(matched entries + height),
not O(tree). It is a pure read (no commit, no `btree.tla`
implication). The serial form holds `serial_mu` for the entire walk —
which excludes sealers (it cannot EBUSY) but also suppresses the
trylock mini-consolidation for the walk's duration. Its production
callers are the module-locked listings and counts (the dirent count and
emptiness check, `child_dirs`, the readdir and listxattr SH-fallbacks,
the inode count, the extent damage walk) and the dataset index's
throwaway engines. The LF-3b read listings go through
`stm_btree_engine_scan_range_concurrent`; the write-path scans of the
inode, dirent and xattr indexes (find_freed, the dataset-state scan,
drop_for_dir, drop_for_ino) through `stm_btree_engine_scan_range_or_lock`
(§"The blocking forms"); the extent index's through
`stm_btree_engine_scan_range_or_trylock` (§"The trylocked forms").

`stm_btree_engine_scan_range_concurrent` (EBR-pinned, no `serial_mu`)
walks the merged chain + buffer + base view. Its STM_EBUSY contract
(CF-2c): a seal, fold or chain tombstone, or a node a commit reused,
sends the walk again from the fresh root, resuming after the last key
it delivered, so no key is delivered twice (up to `ENG_SEAL_RETRY_MAX`
attempts); STM_EBUSY surfaces only past that bound or from the CF-2d
injection. Callers propagate it into an SH-fallback (the R175-F2 read
legs), use the blocking form (the inode, dirent and xattr funnels and
scans), or, where only their own pin keeps the engine alive (the extent
index, sync's read and scrub paths), use the trylocked form and go
again after `stm_btree_engine_backoff` while it answers `STM_EBUSY`.
No caller bounds its tries: each waits on the sealer's progress.

### A scan past a node that does not read

`stm_btree_engine_scan_range_salvage` gives every pair of the range that reads. A node
that does not is put to `on_bad` with the status of its read and the keys that it may
have: from the pivot in front of it up to the one behind it, each the narrowest of all
nodes above (`eng_salvage_under`), and no bound where there is none. If `on_bad` passes the
node over, the messages that wait above it for its keys are applied all the same: they are
newer than anything under it, so an insert among them is its key's pair. So a caller knows
what it has not seen: a key in that range that no message gave, and no other. It is a
serial op; `stm_btree_engine_scan_range_salvage_or_trylock` only tries `serial_mu`, for a
caller that may not wait. Salvage scans are what a destroy of a damaged dataset
(12-dataset.md) and the lookups in the extent index (14-extent.md) use.
Its caller holds locks that the tree's writers wait for, so it puts a node that was
damaged when it read it last to `on_bad` unread for ten seconds (`unread_why`: the
last eight such nodes, by address and generation, unless one is in memory).
`stm_btree_engine_asks_again` ends that at once and says, by the store's `ask_again`,
whether a failure is the node's own or its device's.

### A tree with a node that does not read

A commit reads nodes no op asked for: the neighbour of a child that has become low, to see
whether the two make one, and the only child of a root. A merge saves room and no more, so
where that node cannot be read, for whatever reason, the child stays as it is and the commit
goes on: otherwise one damaged leaf would wedge the pool at every delete beside it.

An engine whose tree may lose a part and serve with the rest is told so before its first use
(`stm_btree_engine_go_past_unreadable`; the serial path only; the snapshots' dead lists are
the one such tree). Six things change for it.

- **A reading** (`node_read`, whoever asks) that ends in damage, `STM_ECORRUPT`, `STM_EBADTAG` or
  `STM_EIO`, is made once more; damaged twice, the node is noted (`left_out`). From then on it
  is left out: whatever comes to it gets `STM_ECORRUPT` and the medium is not asked, also if
  it would read again. A price, a claim and a measure that were taken without the node so
  hold until a cut has looked at it. A child that reads and is not what its parent says is
  left out the same way. Any other error is the asking op's, and nothing is noted.
  `stm_btree_engine_left_out` says how many notes there are, made before the last commit and
  since.
- **After each of the two readings the store is asked** whether it says anything of the node
  (`ask_again` of the vtable; a store without one is taken at its word). The one over a device
  drops what the system has cached of it, so that the second reading comes from the medium
  (Linux; macOS has no such call), and for `STM_EIO` reads a label: a device that reads none is
  away, and its error is the op's. A label that reads proves less: a cache below the device may
  have answered. So a note is not yet a verdict.
- **The debt** leaves out a noted internal node with everything under it, where another engine
  answers the error. What is not counted must not be written, or the bound is none: so what
  stands in memory of a tree without changes is counted from there and not read. An op comes to
  it whatever the medium says by now, and the node is sound. A root left out counts as the one
  leaf a cut puts in its place.
- **The walk over the nodes** (`stm_btree_engine_walk_paddrs`) goes on past damage and answers
  `STM_ECORRUPT` at its end, so one walk notes all there is.
- **A cut** takes damaged nodes out of the tree, each with everything under it: the parent
  loses the child and the key beside it, so the range goes to a neighbour; a node left
  without a child goes too, and a tree left without a node becomes an empty leaf. It costs a
  commit what one delete does, and the debt is counted anew after that commit. The nodes are
  not freed: nothing under a damaged one is known, so the owner's sweep of what no tree names
  has them all. `stm_btree_engine_cut_unreadable` takes those on the way to a key range;
  `stm_btree_engine_cut_left_out` takes the noted ones wherever they lie, and reads internal
  nodes and no leaf but those. A noted node that is in memory with changes is not cut: the
  commit writes it elsewhere.
- **Before a node goes it is read once more** (`cut_looks`), and one that reads stays. The note
  goes, the node stays in memory, so that whoever asked for the cut gets there without another
  reading, and the debt is counted anew after the commit, an idle one too: nobody had counted
  what is under it. For the same reason `stm_btree_engine_cut_left_out` goes no further down
  there: a cut writes the way to the node it takes. It looks only at what was noted before the
  last commit (`left_ripe`), and passes over a node noted since with all that is under it. The
  notes of before stay in both cases. Between the readings that condemned a node and the one that cuts it
  so lies a commit. A finalize with nothing to write asks no device for anything, so the owner
  sees to it that the commit after a find writes (`out_since`), and an owner of several devices
  says of one that the device of this tree did not take it
  (`stm_btree_engine_commit_unproven`): only a device that is there takes one.

### The blocking forms

`stm_btree_engine_{lookup,insert,delete,scan_range}_or_lock(eng, ebr,
...)` are for a caller that may wait. The caller holds no EBR pin; `ebr`
is its own handle, which the form enters and exits. Each runs the
wait-free op first; when that answers `STM_EBUSY` it runs the op once
more holding `serial_mu`. Both sealers (`engine_try_mini_consolidate`
and `commit_finalize_clone`) hold `serial_mu` and `commit_mu` across the
seal and the publish, and `publish_seq` moves only in the finalize, so
the locked leg waits for the sealer to finish and then cannot meet a
seal: none of the forms returns `STM_EBUSY`, and an `STM_EBUSY` under
`serial_mu` is answered `STM_ECORRUPT`. Inside the engine `STM_EBUSY`
means only a seal: a device read that answers busy is `STM_EAGAIN`
(`eng_dev_read`), its try-again, which is not damage either, so a mount
refuses the pool rather than marking the dataset damaged. This is Linux's pairing of an
optimistic reader with a locked pass (`read_seqbegin_or_lock`; path
walk's RCU-walk falling back to REF-walk). Lock order: `serial_mu`, then
the pin. Nothing may block on `serial_mu` while pinned: a commit holding
`serial_mu` waits for pins to drain (the pool's reserve, bounded at
50 ms), so a pinned waiter would cost it that bound. `scan_range_or_lock` wraps the caller's callback in a filter
that remembers the last key delivered, and its locked leg starts there,
so the caller sees each key once, in order. `cb` may run under
`serial_mu` and must not call this engine's serial or blocking ops; the
same holds for the callbacks of the serial `scan` and `scan_range`,
which run under `serial_mu`, where a locked leg would wait on the
caller's own lock. The
CF-2d knob is never fired in a locked leg: it stands for a seal, and
none can be seen under `serial_mu`.

Tests: `engine_blocking_forms_wait_out_a_parked_seal` (the mini seal
hook parks a writer's mini with the root sealed; each of the four forms
answers through exactly one locked leg, whose hook lets the mini go),
`engine_scan_range_or_lock_resumes_after_the_last_key_given` (an
injected seal after ten keys; 200 keys once each, in order),
`fs_stat_waits_out_a_parked_seal` (the inode reader's fallback beside an
xattr writer's parked mini on the shared engine: the original
`STM_EBUSY` from `stm_fs_stat`), and the funnel legs
`inode_cf2d_put_funnel_lands_when_every_wait_free_try_is_busy`,
`dirent_a_busy_slot_ahead_is_waited_out` and
`xattr_a_busy_slot_ahead_is_waited_out` (every wait-free try busy),
which count the locked legs, and
`engine_a_busy_device_is_a_try_again_not_a_seal`.

### The trylocked forms

`stm_btree_engine_{lookup,insert,delete,scan_range}_or_trylock(eng, ebr,
...)` are for a caller whose engine only its own EBR pin keeps alive: it
resolved the engine inside the pin
(`stm_dataset_index_get_engine_pinned`), so it holds the pin across the
call, and may not wait for `serial_mu` either unpinned (the engine could
be retired) or pinned (a commit holding `serial_mu` waits for pins to
drain). Each runs the wait-free op; on `STM_EBUSY` it TRIES `serial_mu`
under the caller's pin. Taken, the op runs once more there, as in a
blocking form's locked leg (holding `serial_mu` while pinned is that
leg's state, reached in the other order; only waiting is barred), and an
`STM_EBUSY` there is `STM_ECORRUPT`. Not taken, the form answers
`STM_EBUSY`, which now means only that `serial_mu` was held: the caller
leaves its pin, calls `stm_btree_engine_backoff(&round)` (a yield, then
naps from 50 us doubling to 1 ms), resolves the engine again and goes
again, with no bound on the tries. A seal is visible only while its
sealer holds `serial_mu`, and any holder (a sealer, a serial op, a
commit's flush, another caller's locked leg) can fail the try; the next
wait-free try then succeeds unless a new sealer is stuck. So the caller
waits on the holders' progress, not on a count of attempts; a stuck
sealer shows as a wait, as under the blocking forms. The waiting caller
may hold only locks ordered before `serial_mu`: the extent index lock
(its own serial walks take `serial_mu` under it), `s->lock` and the
pool's shared lock (the scrub's look: every commit holds both across its
engine work, and no other holder of `serial_mu` takes either), the
scrub's `sc.lock`, `fs->global` and inode pins. Nothing a holder of
`serial_mu` takes after it (`commit_mu`, the snapshot index lock, device
I/O, EBR's own) is held by a waiter. `scan_range_or_trylock` resumes its
leg after the last key its wait-free leg delivered, under the caller's
one pin; a call that answers `STM_EBUSY` may have delivered keys, so the
callers reset what they collected before going again (the global walk's
callbacks are re-emission-safe instead; `stm_extent_ds_has_cold` goes on
after its last record read, a search). `cb` must not call this engine's
serial ops nor any blocking form.

Each try runs the wait-free op's full restart budget before it tries
`serial_mu`, so a waiter spins (yielding every `ENG_SEAL_YIELD_EVERY`
restarts) for as long as a seal stays visible, which happens only while
a sealer is off the CPU inside its seal window. A smaller budget after a busy try was
weighed and not taken: a long scan meets ordinary minis, and running out
early would put it in the locked leg for the rest of its range;
trying `serial_mu` first would wait out the sealer's whole `serial_mu`
section, which outlasts its seal, where the wait-free try reads through
once the seal clears.

The scan's locked leg holds `serial_mu` to the end of the range, so a
commit's flush (which takes `serial_mu` holding `s->lock` and the pool's
shared lock) waits for the rest of the walk. The leg runs only after a
seal stayed visible across the wait-free leg's restarts, and it is the
scan's forward-progress guarantee: a slice that let `serial_mu` go could
fail its next try, a busy call starts over (its caller resets what it
collected, and cannot resume, since the engine can be replaced between
pins), and a scan of a large dataset could then never finish.

Callers: the extent index's funnels (`ex_engine_get`, `_put`, `_del`),
its per-ino collect, the global walk's concurrent mode,
`stm_extent_iter_ds`, `stm_extent_ds_has_cold`,
`stm_extent_count_for_ino_upto` and `stm_extent_lookup_at_concurrent`
(whose callers, sync's lock-free read and the scrub's repair look, run
the backoff loop).

**One moment or two.** One attempt of a wait-free scan reads one moment: it
takes the root's chain first, and no base node changes under it. A scan that
goes on after a tombstone does so in a newer tree, so beside a writer its keys
can be of two moments: a record that took the place of two, put in below the
last key given while the second went, is in neither part. The scans over a
whole dataset or file live with that (their callers hold the writers off, or
only count). The pinned lookup of one offset does not: it runs
`stm_btree_engine_scan_moment_or_trylock`, which starts over instead of going
on and calls `again` before every start, so that the caller forgets what it was
given. It is for short ranges only, since a scan longer than the gap between
two consolidations would end in the locked leg each time.

Tests: `engine_trylocked_forms_wait_out_a_parked_seal` (a pinned caller
beside a parked mini: each form answers busy, the caller backs off, and
the second busy answer lets the mini go),
`engine_trylocked_forms_answer_busy_only_while_serial_mu_is_held`,
`engine_scan_range_or_trylock_resumes_after_the_last_key_given`,
`engine_scan_moment_starts_over_at_a_mid_walk_tombstone` and
`ex_a_lookup_whose_scan_goes_again_finds_the_record`;
`ex_cf2d_every_op_lands_when_every_wait_free_try_is_busy`,
`ex_cf2d_every_loop_waits_while_serial_mu_is_held` and
`ex_cf2d_put_and_del_loops_wait_while_serial_mu_is_held` (a thread holds
the dataset engine's `serial_mu`; each waiting loop of the extent index
goes around and lands); `login_cold_scan_lands_every_busy_slice`;
`scrub_repairs_a_replica_while_every_wait_free_try_is_busy`,
`scrub_repair_look_waits_out_a_held_serial_mu` and
`sync_read_waits_out_a_held_serial_mu` (the read's busy answers all come
outside `s->lock`, so it never falls to its locked body; the look's one
comes under it, the positive control). A trylocked form calls the
locked-leg hook once it holds `serial_mu`, and the trylock-busy hook
(`stm_btree_engine_set_trylock_busy_hook_for_test`) when it does not.

The blocking and trylocked forms are tested
deterministically against
`eng_test_busy_countdown` (engine_internal.h — the injected-seal knob:
skip-N-then-fire-STM_EBUSY-once self-disabling to -1, or -2
fire-always; hooked at the `_concurrent` insert/delete tops and at
each CONCURRENT-walk callback emission in `leaf_merge_emit`, so a test
can land the EBUSY mid-emission with a partially-filled caller ctx).

### Failure atomicity

An `insert` never loses an already-present key, even on `STM_ENOMEM`:

- A leaf insert allocates its key/value copies before mutating; on
  ENOMEM the leaf is untouched.
- Before descending into a child, `node_insert` reserves the parent's
  splice capacity (`eng_internal_reserve_splice`), and
  `stm_btree_engine_insert` pre-allocates the node a root split would
  need. So a child split that bubbles up splices into its parent — and
  a root split grows a new level — with **no allocation that could
  fail and strand the split half**.

The one documented degradation: an ENOMEM *inside* a split
(`eng_split_*` itself) leaves the input node intact but over the
payload cap — complete (every key reachable, lookups work) and
self-healing (re-split on the next insert that splices into it). A
`commit` of an over-cap node fails cleanly with `STM_ERANGE` from the
btnode encoder rather than writing a malformed node.

### Production storage vtable (9.6-impl-4b)

`engine_store.c` is the one production `stm_btree_store_vtable` —
`STM_ENGINE_STORE_VT` — binding the engine to the real `stm_bootstrap`
allocator + `stm_bdev`. The vtable's `vt_ctx` is a
`stm_engine_store_ctx` (a borrowed `{ bootstrap, bdev }` pair).

- `reserve` → `stm_bootstrap_reserve` at **`STM_BOOTSTRAP_NODE_BLOCKS`**
  (16 KiB — one engine node).
- `free` → `stm_bootstrap_free` — the deferred-free PENDING stamp; the
  paddr is not reclaimable until a `stm_bootstrap_commit` past its
  `free_gen`.
- `write` / `read` → `stm_bdev_write` / `_read` at the node's byte
  offset on device 0 (a non-zero device field → `STM_EINVAL`; MVP).

It lives in its own `stm_engine_store` library so `stm_btree_engine`
itself stays allocator-agnostic — the engine and `test_btree_engine`
exercise the in-RAM vtable; only the 9.6-impl-4 cutover modules link
`stm_engine_store`. A `reserve` only sets a bitmap bit in RAM and a
`free` only PENDING-stamps it; **neither is durable until a
`stm_bootstrap_commit`** — which the sync layer issues, strictly
before the uberblock write
(`phase-9.6-impl-4b-sync-wiring-design.md` §5).

### 9.8-LF-1 — concurrent lookup substrate

The first impl chunk of Phase 9.8 (the lock-free metadata path —
mission item #4, the crown jewel). LF-1 ships the **surface**: the
struct fields, the `_concurrent` API, and an EBR-pinned reader path
that walks an empty delta chain at every node and falls through to
the existing serial descent. The writer-side CAS-prepend lands at
**9.8-BE-prepend**; the `mvcc_root` atomic publish at **9.8-LF-2**;
the production read-side wiring (fs.c ports) at **9.8-LF-3**.

**Per-node state** (`eng_node`):

```c
_Atomic(eng_delta *)  chain_head;   /* LIFO message buffer head */
pthread_mutex_t       flush_mu;     /* future consolidator's per-node lock */
_Atomic(uint32_t)     chain_depth;  /* observability — depth of the chain */
```

`chain_head` is the natural Bε buffer insertion point at every node
in motion. A writer CAS-prepends; a reader atomically loads + walks
newest-first. At LF-1 nothing prepends — every chain is empty in
steady state.

**Per-engine state** (`stm_btree_engine`):

```c
pthread_mutex_t   commit_mu;        /* serialises three-phase commits */
_Atomic(uint64_t) next_delta_seq;   /* total order across delta chains */
```

`commit_mu` is the engine-internal serialisation point that gives
every committed root a unique gen — LF-2 wires it around the
`mvcc_root` CAS publish + EBR retire of the prior root. LF-1 reserves
it. `next_delta_seq` is the engine-wide monotonic source for
`eng_delta::seq` — the CAS-prepend site (9.8-BE-prepend) reads it.

**Delta record** (`eng_delta`):

```c
typedef enum { ENG_DELTA_INSERT = 1, ENG_DELTA_DELETE = 2 } eng_delta_op;
struct eng_delta {
    eng_delta_op  op;
    uint64_t      seq;
    uint8_t      *key;   uint32_t key_len;
    uint8_t      *value; uint32_t value_len;   /* INSERT only */
    eng_delta    *next;                        /* LIFO */
};
```

`eng_delta_free(d)` releases the key/value heap + the record itself
— used (a) by `node.c` at node-destroy to drain any residual chain,
and (b) at 9.8-LF-2 as the EBR retire destructor for consolidated
deltas.

**Reader protocol** (`stm_btree_engine_lookup_concurrent`):

```c
caller: stm_ebr_enter(me)               /* before; the engine doesn't enter */
        ...
        stm_btree_engine_lookup_concurrent(eng, me, key, klen, ...);
        ...
        stm_ebr_exit(me)                /* after */
```

The descent walks the chain at every node visited BEFORE consulting
the base node, newest-first; the first applicable delta wins.
`chain_resolve_for_key` is the chokepoint (acquire-load on
`chain_head`; LIFO walk; copy-out on INSERT). At LF-1 the chain is
always empty → the helper returns `kind == 0` in O(1) and the
descent identically follows the serial-lookup path. The
chain-walk-on-every-node shape becomes load-bearing at
9.8-BE-prepend.

**The two reader paths coexist**: the serial `stm_btree_engine_lookup`
stays for single-threaded callers (commit internals, engine
machinery); the concurrent variant is for fs.c's read ops once they
port to drop `fs->global` SH (at LF-3). The engine remains
single-thread-safe under the serial path — LF-1 is purely additive.

**Memory ordering**:

- `chain_head` is `_Atomic`; the reader uses `memory_order_acquire`
  on the head load so the 9.8-BE-prepend writer's CAS-release
  synchronises-with the reader's chain traversal.
- `next` pointers inside the chain are stable for the EBR epoch
  duration — a delta ever made reachable stays alive until the
  consolidator's retire is past one EBR advance (LF-2). LF-1 has no
  consolidator; deltas never appear; the requirement is structural.

**Spec composition**:

| Invariant | Realised by |
|---|---|
| `bepsilon.tla::PerKeyNewestWins` | `chain_resolve_for_key` walks newest-first; first matching delta wins |
| `bepsilon.tla::BufferBounded` | enforced at LF-BE-flush; LF-1 has an empty chain so the bound trivially holds |
| `concurrency_mvcc.tla::ReaderObservesCoherentTree` | the EBR epoch bounds delta + node lifetime; LF-1's reader observes nodes the caller's pre-`enter` pinned (a stable snapshot in single-writer regime) |
| `concurrency_mvcc.tla::RootAlwaysReachable` | enforced at LF-2 (commit-time CAS publish); LF-1 doesn't yet replace the root via atomic store, so the invariant is trivially preserved |

**LF-1 cache-warming caveat**: the engine's node cache + `load_child`
are not yet thread-safe (LF-2 / LF-3 work). The LF-1 multi-reader
test pre-warms the cache via a serial scan-pass before spawning
readers, so concurrent descents touch only cached `child.mem`
pointers and never trigger I/O. fs.c-side callers at LF-3 will
similarly run readers against an already-loaded tree (the dataset's
working set sits in the cache after the first read in the op's
lifetime).

### 9.8-LF-2 — mvcc_root atomic publish

LF-2 wires the **publication primitive** that LF-3 will consume:
an atomic root-pointer per engine that readers acquire-load and
writers (on commit) release-store. At LF-2 the actual root pointer
value is unchanged across a commit (the in-place commit-node
mutation is preserved), but the publish establishes the
release/acquire synchronisation point so a concurrent reader
observes every byte the writer's `commit_node` wrote.

**Struct additions** (engine_internal.h):

```c
struct stm_btree_engine {
    /* ... existing 9.6 + 9.8-LF-1 fields ... */
    _Atomic(eng_node *)   mvcc_root;     /* LF-2 — publish target */
};
```

**The invariant**: `eng->mvcc_root` mirrors `eng->root`, except
briefly inside `invalidate_memtree` where `mvcc_root` is cleared
release-store BEFORE `eng->root` is freed. Every code path that
sets `eng->root` to a non-NULL value also release-stores
`mvcc_root`:

| Site | When | Why |
|---|---|---|
| `engine_create` | empty-leaf root constructed | immediate concurrent readability |
| `load_root` | both branches (re-create empty leaf + disk-read existing root) | first descent (serial or concurrent slow-warm) materialises the root + publishes |
| `commit_finalize` | end of the commit body | release-store synchronises every byte `commit_node` mutated with subsequent reader acquire-loads |
| `invalidate_memtree` | BEFORE `eng_node_free_recursive` | a fresh reader sees NULL → STM_EBUSY rather than dereferencing freed memory |

**Reader protocol** (`stm_btree_engine_lookup_concurrent`):

```c
eng_node *node = atomic_load_explicit(&eng->mvcc_root,
                                       memory_order_acquire);
if (!node) {
    /* Slow warm under commit_mu — engine_open is lazy, OR
     * invalidate_memtree cleared mvcc_root. Double-checked locking. */
    pthread_mutex_lock(&eng->commit_mu);
    node = atomic_load_explicit(&eng->mvcc_root, memory_order_acquire);
    if (!node) { /* call load_root which publishes */ }
    pthread_mutex_unlock(&eng->commit_mu);
}
/* Descend from `node` ... */
```

The `if (eng->pending.active) return STM_EBUSY` gate carried over
from LF-1 is **removed** at LF-2 — the flush window mutates
`paddr/gen/csum/dirty/spill-bookkeeping` on in-memory nodes but
NOT the reader-visible fields (`entries[] / pivots[] /
children[].mem`). A reader descending mid-flush traverses a
coherent tree; the post-flush `commit_finalize` republish is the
synchronisation point for any subsequent reader.

**EBR retire is forward-noted** (`commit_finalize` comment in
`engine.c`): at LF-2 commits mutate `eng->root` in place — same
pointer before and after — so there is no superseded `eng_node`
struct to retire. LF-BE-prepend's consolidator will COW the dirty
root-to-leaf path producing a fresh root pointer; at that point
the retire site lands at exactly the same place in
`commit_finalize`, retiring the prior root + every COW'd-superseded
node via `stm_ebr_retire(node, eng_node_free_recursive)`.

**Spec composition (LF-2 realisation)**:

| Spec invariant | How LF-2 realises it |
|---|---|
| `concurrency_mvcc.tla::RootAlwaysReachable` | `mvcc_root` release-store at `commit_finalize` publishes a coherent tree (`eng->root` is fully constructed before the publish); the static published-state invariant |
| `concurrency_mvcc.tla::ReaderObservesCoherentTree` | trivially satisfied at LF-2 — no nodes are retired, so no reader sees a freed node. Becomes load-bearing at LF-BE-prepend's first true root swap |
| `concurrency_mvcc.tla::ReclaimBookkeeping` | trivially — no retire ring is exercised at LF-2 |
| `concurrency_mvcc.tla::ReaderEpochStable` | covered by EBR primitive (caller's `stm_ebr_enter`); engine-side responsibility is preserving the acquire-loaded pointer during descent, which the EBR contract handles |

**LF-2 limitations** (closed at LF-BE-prepend):

- **Concurrent writes (insert / delete)** still mutate base nodes
  in place — a reader racing an insert sees torn entries.
  **P9.5-PARALLEL-3 correction (serial_mu):** this bullet's
  "`fs->global` EX for writers" premise was BROKEN once the fs layer
  ported its compound mutators to `fs->global` SH + per-inode pins.
  All four per-dataset indices (inode / dirent / extent / xattr)
  share ONE engine per dataset (`stm_dataset_index_get_engine` keys
  only on dataset_id) yet each serialises only its OWN writers via
  its OWN `idx->lock`, so two ops on different inodes/indices of the
  same dataset reached this single-writer engine through DIFFERENT
  locks and raced on `root`/the nodes → btree corruption (spurious
  STM_EEXIST on a torn dirent probe chain; STM_ECORRUPT on a torn
  node). The per-engine `serial_mu` (engine_internal.h) now serialises
  the serial-path ops (`insert`/`delete`/`lookup`/`scan`/`scan_range`/
  `stats_get`) per engine, restoring the single-serial-op-at-a-time
  invariant independent of the caller-side lock. **What remains for
  LF-BE-prepend:** the reader-vs-in-place-writer torn read for the
  wait-free `*_concurrent` EBR readers (which intentionally do NOT
  take serial_mu) — the writer-side chain prepend (CAS on
  `chain_head`, no base mutation) closes that. The serial `insert` and
  `delete` change nodes in place to this day; no production path calls
  them, and a test that does keeps `*_concurrent` readers off the engine.
- **Concurrent `commit_abort` / failed flush** invalidates the
  in-memory tree without EBR-retire; a reader pinned during the
  abort would UAF. LF-2 contract: `invalidate_memtree` runs only
  under serial-path discipline. LF-BE-prepend's EBR-retire of the
  full in-memory tree closes this gap.
- **load_child lazy disk load** is still not thread-safe — the
  LF-1 cache-warming caveat carries to LF-2 verbatim.

**Tests** (`tests/test_btree_engine.c::engine_lf2_*`):

- `_create_publishes_mvcc_root` — engine_create + immediate
  lookup_concurrent on empty tree (no prior serial op).
- `_lazy_open_warms_on_first_concurrent_lookup` — engine_open + first
  lookup_concurrent triggers the slow-warm path under `commit_mu`.
- `_commit_finalize_republishes` — post-commit reader observes the
  newly-inserted key (verifies the acquire-load picks up the
  release-store's mutations).
- `_invalidate_clears_then_serial_rewarms` — failed flush →
  serial-path recovery → concurrent lookup succeeds.
- `_concurrent_reader_vs_commit` — 4-thread × 2000-iter readers
  concurrent with a 100-iter writer doing `insert_concurrent` and a
  gen-bump commit each on a pre-warmed 300-key tree; no STM_ECORRUPT,
  no STM_EBUSY, every-lookup-finds-its-key, and every key written is
  there after.

## Spec cross-reference

| Spec | Pins |
|---|---|
| `btree.tla` | The incremental COW-commit mechanism. `commit_flush` / `commit_finalize` / `commit_abort` realise `WriteNode` / `FinalCommit` / `Crash`; the three invariants map directly — `DurableTreeWellFormed` (finalize publishes a complete flushed tree; a flush failure or abort leaves the prior durable root, never a torn one), `CommittedTreeMerkleConsistent` (`eng_node_write`'s ciphertext-BLAKE3 Merkle link, propagated bottom-up by `commit_node`), `FreedNodesNotReachable` (finalize frees only the superseded set — a clean/shared subtree is never recorded, never freed). TLC-verified green; the three buggy configs (partial-COW, early-publish, over-free) each trip exactly one invariant. 9.6-impl-3 large-value spill needs **no** `btree.tla` extension — a spill block is another COWed paddr written by the existing flush, freed by finalize/abort, and Merkle-linked by its parent; the spec's COW-commit mechanism already covers it (`phase-9.6-impl-3-spill-design.md` §7). 9.6-impl-4a `delete` likewise needs **no** extension — a delete is a leaf-content mutation that COWs the root-to-leaf path exactly as an insert (the `BeginCommit` abstraction), and delete-without-merge changes no *node-set* structure (no node is ever merged or removed), so the COW-commit mechanism is mechanically identical for delete and insert. An empty *non-root* leaf is well-formed in the spec (a `btree.tla` leaf's `content` carries no minimum occupancy). The one shape `btree.tla` does not reach is a height-1 *leaf-root* tree — its `Init` + `DurableTreeWellFormed` model only a depth-2 internal-root tree — so delete-to-empty of a height-1 tree (an empty leaf as the durable root) sits outside the depth-2 frame exactly as arbitrary depth does (`btree.tla` §Abstraction delegates tree *shape* to the design doc); the implementation handles it — `verify` / `open` / descent are root-kind-agnostic — and the tests pin it. `scan_range` is a pure read with no spec implication (`phase-9.6-impl-4-cutover-design.md` §9). |
| `allocator.tla` / `sync.tla` | `(paddr, gen)` AEAD-nonce uniqueness composes from the allocator (fresh paddrs) and sync (monotone gen); `btree.tla` and the engine model the tree-shape mechanism on that composition. `btree.tla` comment §Composition. |

| `concurrency.tla` | The EBR substrate the chunk-9 retire discipline rests on (register/enter/exit/retire/advance; 4 invariants, TLC-green). `WriterPrependDelta` — the atomic CAS prepend onto a chain head — is realised by `chain_prepend`. |
| `concurrency_mvcc.tla` | The publish-then-retire protocol. `WriterCommit`'s correct branch = `commit_finalize_clone` (publish the shadow, THEN `stm_ebr_retire` the old tree) and the mini-consolidation (publish the clone, then retire the husk + chain); `invalidate_memtree`'s clear-then-retire realises the same discipline on the failure paths. `BuggyImmediateFree` (retire skipped -> `ReaderObservesCoherentTree` trips) is the executable counterexample of the pre-chunk-9 free-without-retire — the R171 P0-4 shape. `RootAlwaysReachable` pins the single-publish discipline (`no_publish` / `retire_before_publish` buggy cfgs). |

The multi-level B+tree split / descent is a structural-algorithm
property the design doc covers (`btree.tla` §Abstraction explicitly
bounds itself to depth 2 and delegates arbitrary depth to design §3.2);
it is pinned by tests, not a `btree.tla`-class invariant.

## Tests

`tests/test_btree_engine.c` — 162 cases (among them 47 9.6 + 4 9.8-LF-1 +
6 9.8-LF-2 + 14 9.8-BE chunks 7-8 + 11 9.8-BE-prepend chunk 9 incl.
the R174 failure arms + the load_root race regression + 1
engine-retire chunk 9b + 1 clone-arm write-fault sweep chunk 11 +
6 #367 bounded-mini: the leaf-root fold + newest-wins-over-folds
[non-vacuity-proven: fails the chain-depth assert on pre-#367 code],
the leaf-root split+grow without a commit [fails is_leaf pre-#367],
the root-buffer resident bound [fails the region assert pre-#367],
newest-wins across fold->flush->suffix cycles + commit + reopen, the
flushed-round shifted-slot sweep survival [the by-identity husk-sweep
regression — deterministic under guard-malloc], and a 400-point OOM
countdown sweep over the whole mini round [clone / track / fold /
COW / split / grow / suffix] asserting discard-atomicity + recovery;
+ 1 R177-F1: replaced-node slots tombstoned at publish,
non-vacuity-proven by neutering the sweep).
Most run against an in-RAM
`stm_btree_store_vtable` that also models deferred-free (`free` records
the call's `(paddr, free_gen)` but keeps the slot readable, so a test
can both assert which paddrs were superseded and still open a prior
root) and one-shot write-fault injection (to exercise the failed-flush
crash-revert path); one (9.6-impl-4b-i) runs against the production
`STM_ENGINE_STORE_VT` over a real `stm_bdev` + `stm_bootstrap`:

| Area | Cases |
|---|---|
| Round-trips | empty-tree commit + reopen; single insert/lookup; upsert replaces value (not a new key); empty key + zero-length value |
| Many entries | 3000 keys inserted ascending / descending / shuffled — scan is strictly sorted, every key looks up, commit + reopen + verify round-trips. `engine_many_descending` also pins the byte-balanced-split performance fix |
| Multi-level | 150 large-key entries force `height >= 3` (the 2-level cap is gone); deep tree commits, reopens, verifies, spot-checks |
| Commit | re-commit of a clean tree is a no-op (same root, no new nodes); the published gen stays the root's real write gen and the triple reopens; a non-monotonic commit gen → `STM_EINVAL`; incremental commit COWs the root to a new paddr and shares unchanged subtrees — the prior root stays intact and readable |
| Three-phase commit | deferred-free — a second commit hands back exactly the superseded paddrs (the rewritten leaf + the old root), stamped with the commit gen, and never the shared subtrees (`FreedNodesNotReachable`); a three-commit chain confirms no paddr is freed twice; `commit_flush` + `commit_finalize` publishes the flushed root, and inside the pending-commit window the serial reads answer from the tree and every other op except finalize/abort answers `STM_EBUSY`, the serial writes after their wait; `commit_abort` reverts to the last durable root and reclaims the flushed nodes — on both a committed tree and a never-committed one; a mid-flush device write error reverts identically (durable root intact, partial nodes reclaimed, engine usable); `destroy` of an un-finalized flush implicitly aborts; phased-API NULL + no-pending argument validation |
| Large-value spill | a small-inline + single-block + multi-block (~200 KiB) value commits / reopens / verifies / round-trips; a value upserted inline→spilled→spilled→inline round-trips each way; **per-value COW** — changing a sibling entry does NOT rewrite an unchanged spilled value's chain (exactly the leaf node superseded), changing the value itself rewrites + supersedes the chain; `commit_abort` of a flush with a fresh multi-block chain reclaims every spill block; a mid-chain device write failure reverts cleanly — durable root intact, every started spill block reclaimed exactly once, no double-free; a tampered spill block is caught by `verify` + `lookup` (`STM_ECORRUPT`); 40 spilled values commit / reopen / verify / look up |
| Delete (impl-4a) | delete removes a key, siblings survive, a miss is a benign no-op, the delete reopens durable; deleting a spilled-value key supersedes its chain — the next commit frees exactly the chain blocks + the COWed leaf, once each; `commit_abort` after a delete-flush reverts it (the entry returns, the chain is NOT freed); deleting every key of a multi-leaf tree leaves well-formed empty leaves that commit / reopen / verify; deleting one key COWs exactly `height` nodes — the path, never a shared sibling; deleting the only key of a height-1 tree leaves an empty leaf as the durable root — it commits, reopens, verifies, and accepts a fresh insert |
| Range scan (impl-4a) | `scan_range` over `[lo, hi]` yields exactly the in-range keys ascending, bounds inclusive; a two-prefix tree scanned by prefix yields only that prefix's keys; a multi-level sub-range exercises the child pruning; an empty range (`lo > hi`), a no-match range, and an early-stopping callback all behave; NULL-argument matrix |
| Integrity | a flipped ciphertext byte is caught by the Merkle chain (`STM_ECORRUPT`); opening with a wrong root csum is rejected |
| Hostile trees | a forged on-disk DAG (two child slots → one paddr) and a forged child-kind mismatch are both rejected with `STM_ECORRUPT`, and `destroy` does not double-free (R150 P1 regressions) |
| Validation | a value past the inline bound spills (no longer refused); a value over `STM_BTREE_ENGINE_MAX_VALUE_BYTES` and a key too large to fit even a spilled entry → `STM_ERANGE`; NULL-argument matrix |
| Production vtable (impl-4b-i) | `STM_ENGINE_STORE_VT` over a real `stm_bdev` + `stm_bootstrap`: a 1500-key 2-level tree commits at 16-KiB node granularity, the bitmap is made durable, the bdev + bootstrap close and reopen, the engine reopens at the durable root, verifies, every key looks up, and an incremental commit round-trips |
| Concurrent reader substrate (9.8-LF-1) | single-level + multilevel concurrent-lookup smoke; NULL-arg matrix + reader-during-flush succeeds (LF-2 contract); 4-thread × 2000-iter pre-warmed multi-reader against a static committed tree exercises the EBR-pinned descent + LIFO chain walk (currently always empty) |
| Lock-free writers (9.8-BE-prepend, chunk 9) | prepend visibility on BOTH read paths + tombstone-hides-base + serial-API refusal + arg/bound matrix; threshold mini-consolidation (fresh published root, drained chain -> buffer, reads correct across the swap, commit + reopen); clone-commit persistence (overwrites + tombstones durable, shadow adoption = fresh root pointer, merged stats count, reopen + verify); the cross-restart seq high water (fails without the hw seeding: the second-generation delta would consolidate BELOW the persisted seq and buffer_resolve would serve the stale value); clone-arm failure atomicity (flushed-then-aborted keeps every delta readable; a 64-point OOM sweep over the hooked clone/fold/append allocations asserts old-tree-intact + retry-lands-everything); leaf-root consolidation grow (7 x 3-KiB deltas overflow the leaf mid-apply -> split + grow + buffered remainder, reopen + verify); the reader/writer/commit soak — 2 wait-free readers asserting full-value integrity x 2 CAS-prepend writers over 8 hot keys x 40 clone commits through the middle (consolidate + publish + whole-tree retire + residue migration every cycle), then a quiesced final commit + reopen asserting untorn durable values (the R171 P0-1/P0-4 closure witness; ASan-clean) |
| mvcc_root publish (9.8-LF-2) | `engine_create` publishes empty leaf for immediate concurrent reads; lazy `engine_open` + first `lookup_concurrent` triggers the slow-warm path under `commit_mu`; `commit_finalize`'s republish synchronises post-commit reader acquire-loads with `commit_node`'s in-place mutations; failed-flush-on-never-committed → slow-warm re-creates empty leaf (load_root's `!has_durable_root` branch); failed-flush-AFTER-durable-commit → slow-warm re-reads durable root from disk (load_root's `has_durable_root == true` branch — R170 P2-2 sibling) + the un-flushed insert correctly reverts; 4-thread × 2000-iter readers concurrent with 100-iter writer inserting one fresh key per iteration + commit_flush + commit_finalize on a 300-key pre-warmed tree — readers concurrently descend nodes whose `paddr/gen/csum` the writer is mid-mutating (R170 P2-1 fix: the original test wrote no-op clean commits so commit_node short-circuited; now every iteration walks a dirty leaf + dirty root) — no STM_ECORRUPT, every-lookup-finds-its-key |
| Clone-arm write-fault sweep (chunk 11 — R174 obligation #2) | `engine_clone_commit_write_fault_sweep_small_tree`: the memstore `fail_after` knob swept over EVERY device-write ordinal of a clone-arm commit on a depth-2 tree whose folded shadow buffer crosses the region cap (60 strided 100-B concurrent updates → the flush cascades to BOTH leaves + the root, W >= 3) — each injection point f asserts `STM_EBACKEND`, exactly-f-COWs-landed (the chunk-11 `node_writes` counter is the write-ordinal witness), durable root untouched, no double-free, and the CLONE-arm survival contract (published tree + chain intact: every concurrent update still reads back via `lookup_concurrent`, logical count correct) followed by a retry commit that persists everything; the clean pass reopens from the new durable root and proves the acked updates are on disk (the #35 / R173-F1 loss class). The hooked-allocator OOM sweeps stop at `eng_buf_alloc` sites; this sweep is the one that reaches `commit_node`'s writes of shadow nodes |

`tests/bench_write_amp.c` (chunk 11, 9.8-BE-bench — a bench, not a
ctest): metadata write amplification, 9.7 serial write regime vs 9.8
Be concurrent regime, counted at the `eng_node_write` chokepoint via
the chunk-11 counters over a commit-cadence sweep. Two workloads —
A "create-storm" (N inserts into an empty tree; seq / dirs / rand key
patterns) and B "sparse-update" (S seeded keys, then M uniform-random
updates; the section-5.4 regime) — each run on BOTH legs with a fresh
store + tree and the same deterministic key stream. The store is a
self-contained in-RAM vtable whose `free` really frees (paddrs never
reused, so a read-after-free fails loudly). Env knobs
(`STM_BENCH_WORKLOAD/PATTERN/N/SEED/UPDATES/VAL/CADENCES`) size each
row; the serial leg's commit walks the whole resident memtree, so
commit-heavy (small-cadence) rows run at a smaller N. Measured
results: the phase design's section 9.2 (as-measured table + the
corrected write-amp model).

## Status

- [x] Paddr-addressed COW B+tree: node cache, dirty-tracking,
      multi-level descent / insert / lookup / byte-balanced split.
- [x] Per-node seal in the pool's cipher + BLAKE3 Merkle (16 KiB nodes, parameterized
      `btnode` codec + `crypt.c`).
- [x] `open` / `verify` / `scan` / `stats`.
- [x] **Incremental commit (9.6-impl-2)**: dirty-only bottom-up COW
      write; deferred-free of the superseded paddrs; the three-phase
      `commit_flush` / `commit_finalize` / `commit_abort` split with a
      pending-commit `STM_EBUSY` window; crash-revert to the last
      durable root.
- [x] **The lock-free writer path (9.8-BE-prepend, chunk 9)**:
      `insert/delete_concurrent` CAS-prepend + the sticky regime
      latch; the threshold mini-consolidation (seal / publish /
      tombstone-sweep / single-node retire); the clone commit (deep
      shadow + consolidate + the chunk-8 flush on the shadow +
      publish-then-retire at finalize + residue migration); clone-arm
      failure atomicity (published tree byte-untouched, no
      invalidate); `n_seq_hw` cross-restart seq seeding; the CAS-link
      cold descent (uncached, tombstone-aware). Closes R171 P0-1 +
      P0-4 at the engine layer (the fs.c PRODUCTION port is chunk 10,
      below).
- [x] **Engine retire (9.8-BE-engine-retire, chunk 9b)**:
      `stm_btree_engine_retire` — the synchronous implicit-abort +
      EBR-deferred RAM teardown split; `dataset_engine_close_locked`
      unpublishes-then-retires across every dataset close path, and
      the rollback/clone `set_engine_root` sites additionally
      invalidate the inode-alloc dsstate seed
      (`stm_inode_dsstate_invalidate` — the Area-S F1 twin). Closes
      R171 P0-2. Regressions: `engine_retire_defers_free_under_pin`,
      `dataset_engine_retire_defers_free_across_close_paths` +
      `dataset_engine_retire_close_race` (test_dataset.c),
      `fs_rollback_reseeds_inode_alloc_gate` (test_fs.c) — the
      dataset + fs ones fail deterministically on the neutered fixes.
- [x] **The fs.c production port (9.8-BE-fs-port, chunk 10)**: the 11
      subsystem engine funnels (`in`/`di`/`xa`/`ex_engine_get` +
      `in_engine_put` + `di`/`xa`/`ex_engine_put`/`_del`) flip from the
      serial to the `_concurrent` engine APIs, self-pinning EBR via the
      shared `stm_ebr_thread_current` (lifted into the EBR module). The
      writes MUST be `_concurrent` (P0-1 + regime purity — serial
      insert/delete refuse a latched root); the reads move too for
      `serial_mu`-avoidance + uniformity (the serial lookup is itself
      chain-aware). fs.c write ops are byte-unchanged (SH + per-inode pin
      kept). Completes the R171 P0-1 PRODUCTION closure. See
      `docs/reference/26-fs-write-path.md` "9.8-BE-fs-port" +
      `phase-9.8-design.md` §7.2.1. Regression:
      `fs_be_port_shared_engine_uncommitted_roundtrip` (test_fs.c;
      non-vacuous — a neutered serial write funnel refuses on the
      latched shared engine).
- [x] **Write-amp counters + bench (9.8-BE-bench, chunk 11)**: the
      `stat_node_writes` / `stat_node_leaf_writes` / `stat_node_reads`
      relaxed-atomic counters (diagnostic-only; surfaced through
      `stm_btree_engine_stats`), `tests/bench_write_amp.c` (the
      serial-vs-Be cadence sweep — see §Tests), and the clone-arm
      write-fault sweep closing R174 obligation #2. As-measured
      numbers + the corrected write-amp model:
      `phase-9.8-design.md` §9.2.
- [x] R150 audit close — 2 P1 (`load_child` DAG double-free +
      child-kind-mismatch UAF) + 3 P2. R151 audit close (impl-2) —
      0 P0 / 0 P1; 1 P2 (the abort-path nonce-safety rationale, doc
      only) + 4 P3, all fixed (cache-reset on finalize, failed-flush +
      3-commit regression tests, `count_dirty`-failure invalidate,
      `commit` out-param ordering).
- [x] **Large-value spill (9.6-impl-3)**: a value past the inline bound
      is stored out-of-line in a chain of spill blocks; per-value COW so
      an unchanged spilled value's chain is shared, not rewritten, when
      a sibling changes; the `btnode` codec is untouched (the spill tag
      lives in the engine's opaque value bytes — no format-version
      bump). R152 adversarial audit closed — 0 P0/P1, 0 P2, 3 P3, all
      addressed (tightened the abort free-count assertion to exact, added
      a mid-chain spill-write-failure regression test, reworded the
      design doc's read-path bound).
- [x] **Engine completion (9.6-impl-4a)**: `stm_btree_engine_delete`
      (delete-without-merge; a deleted spilled value's chain is routed
      to `orphaned_spill_blocks` and superseded at the next commit) +
      `stm_btree_engine_scan_range` (bounded-prefix iteration). No
      `btree.tla` extension — delete is a leaf-content COW the spec's
      `BeginCommit` already abstracts; `scan_range` is a pure read.
      R153 audit closed — 0 P0/P1/P2, 2 P3, both addressed (spec-cross-
      reference reworded for precision; a height-1 delete-to-empty-root
      regression test added).
- [ ] **Module cutover (9.6-impl-4b..d)**: inode / dirent / xattr /
      extent-index onto the engine; retire `btree_store`'s whole-tree
      rebuild + each module's flat `records[]`; wire the real
      `stm_bootstrap`-backed vtable into the three-phase sync; bump
      `STM_UB_VERSION` (the engine becomes the pool's metadata format).
      See `docs/phase-9.6-impl-4-cutover-design.md`.

## Known caveats

- **The serial-write chain guard is sequential, not racy-proof
  (chunk 9).** `insert`/`delete` refuse a root whose chain is
  non-empty (`STM_ENOTSUPPORTED`), but the check is an acquire load —
  a `_concurrent` prepend RACING the serial descent can land after
  it. That interleaving is caller misuse (one engine never mixes
  write regimes; production sequences the transition via `fs->global`
  EX vs SH), and the guard exists to catch the sequential form of the
  mistake loudly, not to arbitrate a race.
- **A permanently-failing commit accretes RAM on a latched engine
  (chunk 9; shape changed by #367).** Clone-arm failures deliberately
  keep everything, so an engine whose commits ALWAYS fail (a wedged
  pool) accumulates uncommitted state in RAM. Since #367 that state
  is APPLIED/DISTRIBUTED resident tree (leaves + bounded buffers)
  rather than an unbounded root chain/buffer — same RAM order, no
  scan blowup. The legacy arm's invalidate-on-failure dropped it; the
  clone arm trades that data loss for RAM growth — the R154 Q2 wedge
  discipline (a failing commit wedges the fs) bounds it in
  production.
- **Leaf-rooted engines fold + grow through the mini since #367
  (design §5.3.1).** The chunk-9 bail ("its chain grows unbounded
  between commits — reader cost O(chain), bounded by the caller's
  commit cadence") was the measured 21x create collapse for
  fsync-less workloads: the leaf arm now applies the chain into a
  resident deep clone every threshold prepends and grows to an
  internal root on overflow, so a never-committed engine keeps
  O(threshold) chains from birth. The chunk-9 caveat text is retained
  here only as history.
- **The clone commit copies the whole RESIDENT tree, O(resident) per
  commit (chunk 9).** Deliberate: full-clone keeps the strict-tree
  ownership invariant everywhere (recursive retire = the existing
  destructor; no per-node lifetime accounting). The path-COW-with-
  shared-clean-subtrees optimisation is a named seam — it requires
  per-node retire discipline throughout and should be justified by
  the CF-5 bench, not built speculatively.
- **macOS sanitizer gap at the chunk-9 close (task #52).** The host's
  ASan runtime hung pre-main and TSan segfaulted instantly (both
  proven environmental with hello-world reproducers) on close day;
  the chunk closed on UBSan (78/78, zero reports) + the native suite
  x20 + the threaded soak. macOS ASan+TSan re-runs are owed when the
  host recovers, and the R174 Linux ASan/LeakSan pass covers
  independently.

- **Serial-path ops self-serialise per engine (P9.5-PARALLEL-3).** The
  six serial-path entry points (`insert` / `delete` / `lookup` / `scan`
  / `scan_range` / `stats_get`) take the per-engine `serial_mu`, so a
  shared per-dataset engine reached concurrently through several index
  `idx->lock`s (the fs layer holding `fs->global` SH + per-inode pins)
  stays structurally sound — see the 9.8-LF-2 "Concurrent writes (insert
  / delete)" limitation for the full root-cause + fix rationale. The
  wait-free `*_concurrent` EBR readers stay lock-free (they do NOT take
  serial_mu); the commit ops take it too, OUTER to `commit_mu`, since a
  commit runs under `fs->global` SH as well as EX. NOT yet closed:
  the reader-vs-in-place-writer torn read for the EBR readers
  (LF-BE-prepend's chain-prepend closes it), and `load_child` lazy
  disk-load thread-safety (the LF-1 cache-warming caveat). Phase 9.8's
  Bw-tree lock-free layer is the eventual full replacement.
- **A commit_abort / failed flush drops the whole in-memory tree**, so
  the next access re-reads it from the durable root. Correct (it is the
  crash-equivalent state) but not free — acceptable for an error /
  crash-revert path.
- **The node cache is fixed-size** (1024 buckets, chained). Adequate
  for a metadata tree's node count; a resize / eviction policy is a
  later concern (and is where Phase 9.8's ARC-style cache lands).
- **Pre-9.8 over-carve × maximal-pivot flush-splice edge (chunk 8).**
  The eager-split discipline keeps every split's total within
  `PC_CAP + one splice`; the chooser finds a cut whenever
  `T <= 2 × PC_CAP − max_pivot`. A node loaded from a pre-9.8 pool
  packed to the FULL payload cap (= 4/3 × PC_CAP) that then receives a
  flush splice carrying a near-`ENG_MAX_ITEM_BYTES` separator
  (~5.4 KiB; only in a pool forged below the API, since both write
  paths cap keys at 256 B) can exceed that envelope → `STM_ERANGE` → the flush
  fails CLEAN (memtree dropped, durable tree intact) but a retry sees
  the same state — a commit wedge, never corruption. Unreachable for
  every real metadata tree (inode/dirent/xattr keys are ≤ ~300 B, and
  an over-carve node splits down on its first serial write-touch
  before any buffer can target it); constructing it requires a
  hand-forged pool. (Precisely: an over-carve node splits on a
  CHILD-SPLIT SPLICE — the post-splice check in `node_insert` — not
  on arbitrary write-touches; R173 F3 wording fix.) Weighed at R173;
  the chunk-9 consolidator can retire it outright by splitting
  over-carve nodes before buffering into them.
