# Stratum v2 Architecture

**Status**: Phase 0. Each section is stubbed with goals, decisions already committed, open questions, and subsections to write. Filled in across Phase 0 sessions.

## Section status legend

- **STUB** — structure only, no content yet.
- **DRAFT** — first-pass content, under discussion.
- **COMMITTED** — signed off; changes require explicit reopening and re-audit.

---

## 1. Purpose and how to read this document

**STATUS**: COMMITTED

Source-of-truth design document for Stratum v2. Translates the properties in `VISION.md` and the novel-lead scopes in `NOVEL.md` into concrete architectural decisions. Every later implementation document references this file.

### 1.1 How to read

- §§1–2 set up the big picture.
- §§3–10 cover specific subsystems, roughly foundations-first: concurrency, storage, SB/quorum, allocator, crypto/integrity, namespace, block device, client interfaces.
- §§11–12 cover operational surfaces: POSIX semantics, I/O paths.
- §§13–15 cover cross-cutting concerns: format versioning, observability, policy.
- §16 is appendices.
- §§17–18 are the writing-order proposal and status summary.

### 1.2 Relationship to other Phase 0 documents

- **VISION.md** — what we're building and why.
- **COMPARISON.md** — positioning vs ZFS, btrfs, bcachefs.
- **NOVEL.md** — per-angle scope and sequencing for the 10 lead positions.
- **ARCHITECTURE.md** (this document) — concrete design decisions.
- **ROADMAP.md** (after architecture) -- phased implementation plan.

### 1.3 Change management

- Once a section reaches **COMMITTED**, changing it requires written rationale and explicit re-opening. CLAUDE.md's audit-trigger policy applies to architecture, not just to code.
- **DRAFT** sections are open for discussion.
- **STUB** sections claim the space and list the questions; content comes in dedicated passes.

---

## 2. Layer cake

**STATUS**: COMMITTED

### 2.1 The stack

Top to bottom. Each layer has a clearly defined interface; layers don't reach around each other.

```
                                            │ control plane │ data plane │
 ───────────────────────────────────────────┼───────────────┼────────────┤
  Client interfaces (FUSE, CLI, kernel mod) │      ●        │     ●      │   §10
  9P server + per-connection namespaces     │      ●        │     ●      │   §8
  Filesystem (POSIX, extents, inodes)       │               │     ●      │   §8, §11
  Namespace / subvolume layer               │      ●        │     ●      │   §8
  Metadata tree (Bε-tree, MVCC, lock-free)  │               │     ●      │   §3, §6
  Cryptography + integrity                  │               │     ●      │   §7
  Allocator (tree-embedded, succinct)       │               │     ●      │   §6
  Superblock + quorum                       │      ●        │            │   §5
  Block device abstraction (io_uring, DAX)  │               │     ●      │   §9
  Storage pool (multi-device, redundancy)   │      ●        │     ●      │   §4
```

### 2.2 Key abstractions

- **Pool**: a collection of one or more devices hosting a single Stratum instance.
- **Volume**: a pool's top-level namespace (conventional term for the root dataset).
- **Dataset** (aka subvolume): a nested namespace with independent snapshots, properties, and optionally keys. Per-dataset properties inherit from parents (§8.4).
- **Snapshot**: a frozen-in-time reference to a dataset's tree root, created O(1) via birth-txg tracking (§8.5).
- **Clone**: a writable dataset sharing initial state with a snapshot (§8.6).
- **Extent**: a contiguous byte range of file data — either **hot** (paddr-addressed at a specific device location, §6, §11.6) or **cold** (content-hash-addressed in the CAS tier, §6.9).
- **Chunk**: the content-defined unit in the cold tier. Boundaries determined by FastCDC (§6.9.2).
- **Transaction group (txg)**: a batch of writes committed atomically. Advances `write_gen` (§3.7, §5.6, §7.4).
- **Uberblock**: per-device superblock holding pool state for one txg. 4 KiB; 63-slot ring per label; 4 labels per device (§5.3).
- **Stripe**: the redundancy unit for RS/LRC profiles — a row of k+p (or k+l+g) blocks across devices (§4.6).

### 2.3 Relationships

The central objects and their references:

```
                     ┌─────────────────────┐
                     │     Uberblock       │  (per-device; ring of 63;
                     │  ub_main_root ──────┼─→ dataset index
                     │  ub_alloc_root ─────┼─→ allocator roots object
                     │  ub_snap_root ──────┼─→ snapshot index
                     │  ub_cas_index_root ─┼─→ CAS index
                     │  ub_merkle_root ────┼─→ (hash anchor for everything)
                     │  ub_key_schema ─────┼─→ wrapped dataset keys
                     │  ub_roster ─────────┼─→ device roster
                     └──────────┬──────────┘
                                │
         ┌──────────────────────┼──────────────────────┐
         ▼                      ▼                      ▼
  ┌─────────────┐      ┌───────────────┐      ┌──────────────┐
  │   Dataset   │      │   Snapshot    │      │     CAS      │
  │   Index     │      │    Index      │      │    Index     │
  └──────┬──────┘      └───────┬───────┘      └──────┬───────┘
         │                     │                     │
         │                     ▼                     │
         │              (snapshot entries             │
         │               reference                    │
         │               dataset trees                │
         │               by bptr)                     │
         │                                            │
         ▼                                            ▼
  ┌─────────────┐                              ┌──────────────┐
  │  Dataset    │                              │   CAS        │
  │  Trees      │                              │   chunks     │
  │  (one per   │                              │  (content-   │
  │  dataset)   │                              │   addressed) │
  └──────┬──────┘                              └──────────────┘
         │                                            ▲
         ▼                                            │
  ┌─────────────┐                                    │
  │   Inodes,   │    for cold extents, references────┘
  │   Dirents,  │
  │   Xattrs,   │
  │   Extents   │
  └─────────────┘
```

### 2.4 Invariants each abstraction maintains

| Abstraction | Invariant | Enforcement |
|---|---|---|
| Pool | `disk ss_gen > fs->gen` at mount and post-mount | §3.7, §5.6, TLA+ spec |
| Dataset | `di_parent_id` refers to existing dataset or 0 (root) | Insertion validation + scrub |
| Snapshot | `se_created_txg > 0` and ≤ current txg | §8.5.3 |
| Clone | `origin_snapshot_id` refers to existing snapshot with `has_clones` flag set | Insertion validation |
| Extent (hot) | `paddr + length ≤ device_size`; refcount ≥ 1 | Allocator (§6) |
| Extent (cold) | `hash` key exists in CAS index with refcount ≥ 1 | CAS GC (§6.9.3) |
| Uberblock | `csum` matches; `gen` monotonic; `roster_hash` consistent with device set | Mount quorum check (§5.5) |
| Transaction group | All ops in a txg committed atomically or not at all | Four-phase sync (§3.7.3, §5.6) |

---

## 3. Concurrency model

**STATUS**: COMMITTED

### 3.1 Goals and non-goals

**Goals**:

- Lock-free reads under all conditions — readers never block, never contend.
- N concurrent writers parallelize up to the commit point. Commit is serialized.
- Readers always see a consistent tree snapshot via MVCC — never a half-updated state.
- No reader-writer starvation. No writer starves another writer.
- Every load-bearing invariant (snapshot consistency, nonce uniqueness, non-blocking progress) is proved in TLA+.

**Non-goals**:

- Fully lock-free multi-writer commit. The commit coordinator is serialized; this is End A of the concurrency-vs-security rift (VISION §5.2). The serialization boundary is small (`O(dirty nodes)` per commit) and necessary for nonce uniqueness. Workloads that are write-throughput-bound are bounded by commit-rate anyway.
- Wait-free guarantees. We target non-blocking (progress by *some* thread) rather than wait-free (progress by *every* thread). Wait-free has known theoretical cost (per McKenney 2001+); non-blocking is the modern practical target.
- Distributed consensus. Single-pool filesystem; nothing spans nodes. Quorum (§5) is across devices *within* a single pool.

### 3.2 Decisions already committed

From earlier Phase 0 docs:

- **MVCC** for readers (VISION §5.2).
- **Lock-free Bε-tree writers** via Bw-tree-style delta chains with CAS (NOVEL #4).
- **Single-writer txg commit** (End A, VISION §5.2).
- **Epoch-based reclamation** (EBR) for old tree versions (NOVEL #4).
- **TLA+ spec** `docs/specs/concurrency.tla` proves the invariants (NOVEL #1).

Decisions taken in this section:

- **Bw-tree** over B-link-tree as the structural model (§3.4.1 justifies).
- **Reader snapshot duration**: per-operation by default; explicit pin API for scrub / send-recv (§3.3.3).
- **Delta chain order**: LIFO (§3.4.2 justifies).
- **Consolidation trigger**: chain-length-based, ≥ 8 deltas, by the next writer who touches the node ("helping" pattern) or by a background consolidator thread if chains grow under read-heavy workloads (§3.4.3).

### 3.3 MVCC reader protocol

#### 3.3.1 Reader model

Every reader operation is associated with a **tree version** — a specific root pointer. The reader sees exactly the state visible via that root, regardless of concurrent writer activity.

```
Reader op() {
    epoch = epoch_enter();         // step 1: enter current epoch
    root  = atomic_load(&fs->root); // step 2: snapshot root pointer
    result = walk(root, ...);       // step 3: do the read work
    epoch_exit(epoch);             // step 4: exit epoch
    return result;
}
```

The reader never takes a lock. `epoch_enter` and `epoch_exit` are atomic operations on thread-local state (§3.6). `walk` traverses the tree following the delta chains; it sees a consistent view because:

1. The tree version it started from (`root`) is pinned alive by the epoch — see §3.6.
2. Delta chains only *prepend*; they never remove. Any delta the reader follows was posted before the reader's `atomic_load`, or is not yet visible to this reader.
3. Consolidation replaces delta chains with fresh bases, but the old chain is retired to the current epoch and can't be freed until this reader's epoch completes.

#### 3.3.2 Snapshot consistency

A reader that starts at root R sees the filesystem as-of the commit that produced R. Subsequent commits produce R', R'', etc. — the reader doesn't see them. This is **snapshot isolation** in DB terms.

Stratum offers two consistency models to the 9P layer above:

- **Per-op snapshot**: each 9P request handler acquires a fresh root at entry and releases at exit. Default. Low overhead. A client doing many small reads sees each read independently consistent, but reads within a logical transaction (e.g., "stat then read") may span different roots.
- **Pinned snapshot**: the 9P layer can explicitly `Tpin` a root; all subsequent ops on that connection use the pinned root until `Tunpin`. Needed for scrub (walking a coherent tree) and send/recv (streaming a coherent delta). API in §8.

#### 3.3.3 Long-lived snapshots

Pinned snapshots hold an old tree version alive indefinitely. This blocks reclamation of every node replaced since the pin, growing memory over time. Policy:

- Pins have a configurable max lifetime (default 1 hour).
- Beyond the lifetime, the pin is auto-released; subsequent ops on that connection fail with `-EAGAIN` until the client reacquires.
- Pins track their held memory via the epoch system; `/ctl/.../snapshots/pinned` shows active pins and their retained-byte cost.

This prevents accidental memory blow-up from long-forgotten pins — the common failure mode.

### 3.4 Writer pipeline

Writers flow through four phases. Phases 1–3 parallelize across writers; phase 4 is the commit boundary.

```
Writer op() {
    epoch = epoch_enter();

    // Phase 1: Submit. Op is queued; receive parameters.
    // Phase 2: Pre-commit. Walk the tree, prepare the update.
    path = traverse(&fs->root, key);
    delta = build_delta(op, path);

    // Phase 3: Buffer append. CAS the delta onto the target node's chain.
    loop {
        old_chain_head = atomic_load(&path.target.chain);
        delta.next = old_chain_head;
        if (cas(&path.target.chain, old_chain_head, &delta))
            break;
        // CAS failed: another writer prepended. Re-read and retry.
        // The operation is idempotent per-writer; retries are free.
    }

    // Phase 4: Commit accumulation.
    // Op is now visible to new readers via the delta chain.
    // Durable when the next txg commit writes it.

    epoch_exit(epoch);
    return;
}
```

#### 3.4.1 Why Bw-tree over B-link-tree

The choice in §3.4 has consequences. Summary:

- **Bw-tree** (Levandoski et al. 2013): updates post delta records via CAS; readers traverse the chain; consolidation periodically compresses. Matches Bε-tree's message-buffer model naturally — a delta is conceptually a deferred message.
- **B-link-tree** (Lehman & Yao 1981): in-place update with sideways pointers at each level; readers follow right-links if they encounter a half-split state.

Bw-tree is the match. Our Bε-tree *already* has "insert into message buffer, flush later" semantics; the Bw-tree delta-chain is "insert at node, consolidate later." Same shape, same mental model. B-link-tree's in-place-update model is a poor fit — we'd fight the Bε-tree's existing architecture.

Bw-tree has more production evidence for our use case: Microsoft Hekaton (OLTP DB engine), Azure Cosmos DB (distributed index), CockroachDB (earlier versions). B-link-tree is used in PostgreSQL's btree but PostgreSQL isn't a COW system, so its patterns don't directly transfer.

#### 3.4.2 Why LIFO delta chains

The delta chain can be ordered FIFO (oldest first) or LIFO (newest first). LIFO wins:

- **Read path**: reader walks the chain and evaluates each delta in reverse order to reach the current value. Newest-first means the reader sees the effective value early; can short-circuit for point lookups when it finds a delete-delta or overwrite-delta.
- **Writer path**: append is always at the chain head — single CAS, no traversal.
- **Consolidation**: consolidator walks the chain in newest-first order; later deltas override earlier ones; this naturally produces the consolidated base in one pass.

FIFO would require either traversing the whole chain on reads (to see the final value) or maintaining a "current value" cache per node (another synchronization point).

#### 3.4.3 Consolidation

When a delta chain grows, read performance degrades (more deltas to evaluate). Consolidation replaces the chain with a fresh base node that incorporates all deltas.

**Trigger**: when a writer CAS-prepends a delta, it checks the resulting chain length. If ≥ 8, the writer *might* consolidate. It doesn't have to; another writer or a background consolidator might do it. The one writer that reads chain length ≥ 8 on its CAS success *attempts* consolidation:

```
if (chain_length_after_cas >= 8 && !consolidation_in_progress) {
    try_consolidate(node);
}
```

**Procedure**: the consolidating writer:
1. Reads the current chain head.
2. Walks the chain + base node, building a new consolidated base in fresh memory.
3. Computes the new base's Merkle hash.
4. CAS: replace the chain head with the new base (with an empty chain attached).
5. On success, retire the old base + chain to the current epoch for eventual reclamation.
6. On failure (chain grew during the walk), abandon — another writer will retry.

This is the classic "helping" pattern: no single thread is responsible; the progress is collective.

**Background consolidator**: an optional low-priority thread scans nodes periodically, consolidating any with chain-length > 16 or age > 30 seconds. Handles the read-heavy workloads where no writer triggers consolidation naturally.

### 3.5 Structural operations: split and merge

#### 3.5.1 Split

A leaf or internal node's delta chain + base exceeds the node's capacity. We split into two. Bw-tree's technique:

1. Writer posts a **split-delta** to the splitting node. The delta records the split key and the address of the new sibling.
2. Writer writes the new sibling (contains the upper half of the split key range) as a fresh node.
3. Writer posts a **child-add-delta** to the parent node, adding a pivot for the new sibling.
4. If any step's CAS fails, the writer retries or another writer "helps" by observing the partially-complete state and finishing the split.

Half-split state (split-delta posted but child-add-delta not yet posted): readers observing this state see the split key recorded on the old node and route requests for the upper half to the new sibling. The helping pattern ensures the parent eventually gets the child-add-delta.

#### 3.5.2 Merge

Two sibling nodes are both under-full and should merge. Reverse of split:

1. Writer posts a **merge-delta** to the left sibling, incorporating the right sibling's content.
2. Writer posts a **child-remove-delta** to the parent, removing the pivot between them.
3. The right sibling is retired once the merge completes.

Merge is less performance-critical than split (merges happen on delete-heavy workloads, which are rarer). Same helping pattern.

#### 3.5.3 Structural-op invariants (TLA+)

The TLA+ spec proves, for split and merge:

- **Atomic visibility**: a reader either sees the pre-structural-op tree shape or the post-op shape. Never a structurally broken tree.
- **No lost keys**: no keys are lost or duplicated across the split/merge boundary.
- **Progress**: if any thread posts a split-delta, some thread eventually completes the split (via helping).

### 3.6 Epoch-based reclamation (EBR)

Replacing a tree node or delta chain retires the old version. Retired memory can't be freed until every reader that might still see it completes. EBR tracks this.

#### 3.6.1 Data structures

```
struct ebr_global {
    atomic uint64 current_epoch;
    struct thread_state threads[NUM_THREADS];
    struct retire_list retired[3];       // rotating ring: epoch mod 3
};

struct thread_state {
    atomic uint64 local_epoch;           // INACTIVE (0) or a current epoch
    uint64 padding[7];                   // align to cache line
};

struct retire_list {
    atomic struct retired_object *head;
};

struct retired_object {
    void *ptr;
    void (*destructor)(void *);
    struct retired_object *next;
};
```

One global epoch, per-thread local epochs, retire lists keyed by epoch (mod 3).

#### 3.6.2 Enter / exit

```
uint64 epoch_enter() {
    uint64 e = atomic_load(&global.current_epoch);
    atomic_store(&my.local_epoch, e);    // publishes my participation
    memory_barrier();                     // ensures I see retirement state
    return e;
}

void epoch_exit(uint64 e) {
    atomic_store(&my.local_epoch, INACTIVE);
}
```

The memory barrier in `epoch_enter` pairs with the one in `retire` (below) to ensure the reader sees a consistent state: either the retired object is still reachable from the tree (CAS-before-retire), or the reader's epoch is past the retirement epoch (reader-won-the-race).

#### 3.6.3 Retire

```
void retire(void *obj, void (*destructor)(void *)) {
    uint64 e = atomic_load(&global.current_epoch);
    struct retired_object *r = alloc_retire_record(obj, destructor);
    prepend(&global.retired[e % 3], r);
    memory_barrier();
    // Now safe to advance epoch if enough time has passed.
}
```

#### 3.6.4 Epoch advance and reclamation

Periodically (every N operations, or on-demand when retire lists grow):

```
void maybe_advance() {
    uint64 e = atomic_load(&global.current_epoch);

    // Can we advance? Only if every active thread is at epoch >= e.
    for (thread_state *t in global.threads) {
        uint64 le = atomic_load(&t->local_epoch);
        if (le != INACTIVE && le < e) return;   // some reader is lagging
    }

    // Advance.
    atomic_store(&global.current_epoch, e + 1);

    // Reclaim everything retired at epoch (e - 2) — two epochs in the past.
    // Any thread still reading epoch e-2 would have blocked the advance.
    reclaim_list(&global.retired[(e - 2) % 3]);
}
```

The "two epochs back" safety margin is standard EBR practice (McKenney 2001+). It ensures no reader observed the object after its retirement.

#### 3.6.5 Stalled threads

If a thread holds an epoch indefinitely (crash, deadlock, ran-away compute), it blocks reclamation. Mitigations:

- **Timeout**: a thread holding an epoch for > 30 seconds is flagged; its `local_epoch` is force-cleared. The thread's next op will fail `epoch_enter`'s sanity check and restart.
- **Heartbeat**: long-running ops (scrub, send/recv) re-enter the epoch periodically — release current, re-enter fresh. Bounds their epoch lag.
- **Observability**: `/ctl/.../ebr/stalled-threads` reports any thread whose epoch lags the global.

#### 3.6.6 Why EBR over VBR / hazard pointers

- **Hazard pointers** (Michael 2002): reader publishes the specific pointers it's accessing; retire checks every hazard pointer. Scales well with many readers but costs per-pointer publication. Our readers access many pointers per op (tree traversal); cost adds up.
- **VBR** (Kirsch 2022): versioned objects + bounded-staleness reads. Newer, less battle-tested; wins on latency under heavy churn. Post-v2.0 if EBR's reclamation lag becomes a problem.
- **EBR**: simplest, fastest in the steady state, well-understood. Starting here; VBR is the upgrade path.

### 3.7 Commit protocol

Commits are the only point writers serialize. They batch a transaction group (txg) — many writers' updates committed together.

#### 3.7.1 Triggers

A commit happens when any of:

- **Explicit**: a client issues `Tsync` (9P fsync equivalent).
- **Timer**: 5 seconds (configurable) since the oldest change that no commit holds. A pool that nobody changes is not committed, and one that somebody changes all the time is not put off. Where many files wait to be written it comes up to a quarter sooner.
- **Memory pressure**: total dirty delta bytes across all nodes exceeds a threshold (default 128 MiB). As built, what the changes since the last commit claim of metadata nodes at the worst is counted, and at 128 MiB of it, or at half of what the pool has left for them where that is less (nothing is hurried where less than 16 MiB are left), the timer's thread commits (reference/21-stratumd.md).
- **Writer-count**: ≥ 32 writers have issued ops since last commit.

Whichever triggers first wins.

#### 3.7.2 Coordinator election

One thread becomes commit coordinator. Election:

```
int try_become_coordinator() {
    return cas(&fs->commit_state, IDLE, COMMITTING);
}
```

Simple CAS on a commit state word. Losers of the race continue with their pre-commit work and will catch the next txg.

The coordinator holds `fs->commit_state == COMMITTING` for the duration of phase 2. Other writers see this and know their deltas will be included in this txg (no need to re-signal).

#### 3.7.3 Phases

Derived from v1's three-phase sync (carried forward, refined for multi-device):

**Phase 0 (pre-commit)**: coordinator sets the commit boundary. Reads the current epoch → `commit_epoch`. Marks all delta chains "frozen" as-of the current chain heads. New writers can continue appending deltas *after* the frozen heads — those deltas land in the *next* txg.

**Phase 1 (reservation SB)**: coordinator writes a "reservation" SB to the opposite SB slot across all devices. `ss_gen = current_gen + 1`. References the *pre-commit* tree root. Fsync.

    - Crash after Phase 1: mount reads the reservation, sees pre-commit state. Same state as before the txg started. No data lost except the current txg's updates (which hadn't been fsynced yet).

**Phase 2 (flush)**: coordinator walks frozen delta chains. For each chain:
1. Consolidate chain → fresh base node in memory.
2. Compute Merkle hash of the new base.
3. Propagate hashes up to root.
4. Write new base to disk (COW — new paddr).
5. When all chains processed, compute final Merkle root.

Phase 2 parallelizes internally via a thread pool: many dirty nodes get consolidated concurrently. Commits are still serialized at the *boundary* (one txg at a time), but Phase 2's work itself is parallel.

**Phase 3 (final SB)**: coordinator writes a "final" SB to the primary SB slot across all devices. `ss_gen = current_gen + 2`. References the *post-commit* tree root and the new Merkle root. Fsync.

    - `fs->gen` advances by 1. The invariant `disk ss_gen > fs->gen` is preserved (disk is at `current_gen + 2`, session is at `current_gen + 1`).

**Phase 4 (publish)**: coordinator atomically swings `fs->root` to the new post-commit tree root. New readers see the new state. Coordinator releases `commit_state` back to `IDLE`. Retires every old base node and every consolidated delta chain to the current epoch.

Multi-device Phase 1 and Phase 3 require all devices to confirm the write before proceeding. If a device fails mid-write, the quorum rules (§5) determine whether the commit succeeds or the pool is degraded.

#### 3.7.4 Nonce allocation under End A

The txg commit is the only point where new nonces are issued. In Phase 2, the coordinator assigns nonces monotonically from a per-txg counter:

```
uint64 nonce_for(uint64 txg, uint64 seq_in_txg, uint16 device, uint64 paddr) {
    return (txg << 40) | (device << 24) | (paddr / BLOCK_SIZE);
    // Plus write_gen-style fields as in v1.
}
```

No coordination needed between writers during phases 0–1 (they just append deltas). The coordinator alone assigns nonces in phase 2. Under End A the nonce-uniqueness proof is trivial: there's one issuer.

TLA+ spec `nonce.tla` formalizes: every nonce ever issued is unique; replay of the transaction log yields no collisions.

#### 3.7.5 Tail-latency budget

The commit path is where latency lives. Budget (from VISION §4.14):

- Target: commit p99.9 ≤ 10ms. The bulk of a commit is parallel Phase 2 work; Phase 1 and Phase 3 are fsync × N devices.
- A commit's cost is bounded by the *dirty set*, not the total tree. If only one node is dirty, commit is fast.
- Merkle hash updates during Phase 2 are incremental (only re-hash changed subtrees, not the whole tree).

Commit latency is a first-class observability metric at `/ctl/.../latency/commit`.

### 3.8 Fallback: fine-grained per-node rwlocks

The lock-free path is the high-risk, high-reward design. If it proves intractable during implementation — e.g., if we can't get split/merge correct under concurrent writes, or if the TLA+ spec reveals an unfixable race — the fallback:

- Every Bε-tree node has a `rwlock`.
- Readers take read locks on the path from root to leaf, release in reverse order (lock coupling).
- Writers take write locks on the target node and any ancestors being modified.
- MVCC reader snapshot machinery (§3.3) still works; reads grab the root atomically, then use lock coupling from there.
- Commit protocol unchanged.

This caps concurrency at "one writer per node being modified" but doesn't serialize *across* nodes. Substantially better than btrfs (subvolume-level lock) or ZFS (txg serialization for many ops). Loses the full lead position but keeps most of the win.

The fallback is a clearly-defined alternate path in the code, gated by a compile-time flag. During development we can toggle to compare correctness and performance.

### 3.9 TLA+ spec outline

`docs/specs/concurrency.tla` proves the following properties:

#### 3.9.1 Safety properties

- **Reader consistency**: every operation returns a value consistent with some complete state of the filesystem. No reader ever observes a partial update.
- **Linearizability of committed ops**: committed operations appear to execute in some global order consistent with real time. Readers in an earlier txg never see writes from a later txg.
- **Nonce uniqueness**: no two ciphertexts share `(paddr, txg, seq)`. Proved in sibling spec `nonce.tla`.
- **Structural integrity**: split and merge preserve the tree's B-tree invariants (balanced, sorted, no lost or duplicated keys).
- **EBR safety**: no object is freed while any thread might still reference it.

#### 3.9.2 Liveness properties

- **Non-blocking writers**: if any writer can make progress, some writer does.
- **Non-blocking readers**: readers are wait-free — they always complete in bounded steps regardless of writer activity.
- **Commit progress**: every committed operation eventually becomes durable (no writer can indefinitely delay commit).

#### 3.9.3 Out of scope for the spec

- **Functional correctness** of data structure operations (e.g., "inserting a key and then reading it returns the same value"). Covered by property-based tests against a reference implementation.
- **Performance properties** (throughput bounds, latency tails). Covered by benchmarks, not specs.
- **Implementation-level invariants** (memory safety, no integer overflows). Covered by ASAN, TSAN, UBSAN, fuzzers.

#### 3.9.4 Spec-to-code mapping

`docs/specs/SPEC-TO-CODE.md` maps each spec action to a source location. Example:

- `EpochEnter` ↔ `src/ebr/ebr.c:epoch_enter()`.
- `CommitStart` ↔ `src/fs/commit.c:commit_coordinator_start()`.
- `WriterAppendDelta` ↔ `src/btree/btree.c:append_delta()`.

The mapping is maintained on every change. CI fails if spec actions reference source locations that don't exist.

### 3.10 Open questions (for discussion)

- **Reclamation scheme revisit**. If EBR's stalled-reader problem proves painful in practice (long scrubs blocking consolidation), we upgrade to VBR. Decide at implementation time.
- **Per-writer working-set declarations**. If writers pre-declare the keys they'll touch, we can do MVCC conflict detection at pre-commit (reject conflicting writes early). Costs API ergonomics — every write becomes two-phase. Not committing either way until we see usage patterns.
- **Priority inversion in commit**. High-priority ops (fsync) bypass the 5-second timer and trigger immediate commit. Low-priority ops (scrub) don't. Is there a middle tier? Probably not — keep it simple.
- **Cross-txg barriers**. For operations requiring "everything committed before me is durable" semantics (e.g., user-visible fsync after a flurry of writes), we ensure the commit waits on Phase 3's fsync completion on all devices. Straightforward.

### 3.11 Summary

The concurrency model is the single most consequential piece of Stratum v2's design. The committed path:

1. **Readers**: lock-free, MVCC, epoch-pinned. Always see a consistent snapshot.
2. **Writers**: lock-free on the hot path (Bw-tree CAS append). Parallelize up to commit.
3. **Commits**: serialized coordinator; parallel internal work. Three-phase (carried from v1 with multi-device extension).
4. **Reclamation**: EBR with timeout / heartbeat safeguards.
5. **Formally verified** (`concurrency.tla` + `nonce.tla`): safety and liveness.
6. **Fallback path** exists (per-node rwlocks) if the lock-free path proves intractable.

Status: DRAFT → awaiting review, push-back, and then COMMITTED.

---

## 4. Storage pool model

**STATUS**: COMMITTED

### 4.1 Goals and non-goals

**Goals**:

- A pool is 1 to N block devices presenting a unified namespace.
- Declared redundancy profile per pool (with per-dataset override).
- Online device add / remove / replace / fail handling.
- Redundancy domains decoupled from physical layout (the pool describes logical redundancy; physical geometry follows).
- Graceful degradation: N devices can fail within the profile's tolerance without data loss.
- Mixed-class pools: SSD and HDD in one pool with per-extent placement.

**Non-goals**:

- Distributed multi-node pools. Stratum is single-host; a pool's devices all belong to one machine. Multi-node replication goes through send/recv (§8), not pool spanning.
- Software-defined RAID in kernel (dm-raid territory). Stratum owns its redundancy layer end-to-end; it doesn't stack on dm-raid / md-raid.
- LVM-style dynamic resizing with random block reorganization. Our model is "devices with stable paddrs, rebalance is an explicit operation."
- ZFS-style unchangeable-after-creation geometry. We support add/remove/replace as first-class operations — btrfs got that right, ZFS got that wrong.

### 4.2 Decisions already committed

From earlier Phase 0 docs:

- Reed-Solomon (RS) + Locally Repairable Codes (LRC) as the erasure coding families (COMPARISON §3.7).
- Mirror profile for small pools or hot metadata.
- Per-device uberblocks (§5 placeholder — SB model depends on this).

Decisions taken in this section:

- **paddr layout**: packed `(device_id: 16 bits, offset: 48 bits)` into a uint64. 65536 devices per pool × 256 TiB per device = 16 EiB pool ceiling. Extended formats available via feature flag.
- **Lazy rebalance by default**: add is fast (just activates the new device); rebalance is an explicit operation. btrfs pattern, not ZFS's no-rebalance model.
- **Heterogeneous-size devices supported**: devices of differing capacity can coexist; allocator weights usage by free space proportionally.
- **Per-dataset redundancy override**: a dataset can carry a non-default redundancy profile (e.g., critical data mirrored 3-way, archive LRC'd with high k).

### 4.3 Pool composition

A pool is described by its **device roster** (the list of devices) and its **pool configuration** (version, feature flags, default redundancy profile, pool-wide metadata).

#### 4.3.1 Device roster

Every device in the pool has:

- A persistent **UUID** (not tied to device path — `/dev/nvme0n1` can become `/dev/nvme1n1` after reboot; the pool tracks UUIDs, not paths).
- A **role** (`DATA`, `LOG`, `CACHE`, `SPARE`) — see §4.9 and §4.10.
- A **class** (`SSD`, `HDD`, `PMEM`, `ZNS`) for placement hints.
- An **availability state** (`ONLINE`, `OFFLINE`, `DEGRADED`, `FAULTED`, `REMOVED`).
- A **size** in bytes (at pool-join time; devices don't dynamically resize). **As built** (v35, operator vote 161): the size the device's roster entry records places its labels 2 and 3 (section 5.3.1) and ends its data area; a device that has grown keeps that layout and leaves the new space unused. A device smaller than its recorded size has lost its tail labels: on a one-device pool the mount refuses (`STM_ERANGE`, read-only too); on a multi-device pool that device drops out of the vote and the pool mounts on the rest, and the pool writes it no uberblock, not even into labels 0 and 1 (a device shorter than its layout, by its file's length now, takes no copy: `STM_ERANGE`), so it never counts toward a commit's quorum; the block layer also refuses any write past the size the device's handle has (`STM_EINVAL`). Giving the pool a device's new space would be an explicit operation; none is built.
- An **order in the roster** (stable; survives add/remove).

The roster is persisted in the per-device uberblocks (§5) so any subset of devices can recover the full roster.

#### 4.3.2 Pool configuration

Stored in every device's uberblock ring:

- Pool UUID.
- Pool version + feature flags.
- Default redundancy profile.
- Pool-wide metadata (Merkle root, next txg, next dataset id, ...).
- Roster hash — identifies this specific roster state; advances on add / remove.

Per-device uberblocks carry a **copy** of the pool-wide configuration. A device that comes online with a stale roster hash performs a reconciliation against its peers.

### 4.4 Physical address space

**Decision**: packed 64-bit paddr = `(device_id: 16 bits, offset: 48 bits)`.

```c
typedef uint64_t stm_paddr_t;

#define STM_PADDR_DEV_SHIFT  48
#define STM_PADDR_DEV_MASK   0xFFFFULL
#define STM_PADDR_OFF_MASK   ((1ULL << 48) - 1)

static inline uint16_t paddr_device(stm_paddr_t p) {
    return (p >> STM_PADDR_DEV_SHIFT) & STM_PADDR_DEV_MASK;
}
static inline uint64_t paddr_offset(stm_paddr_t p) {
    return p & STM_PADDR_OFF_MASK;
}
static inline stm_paddr_t paddr_make(uint16_t dev, uint64_t off) {
    return ((stm_paddr_t)dev << STM_PADDR_DEV_SHIFT) | (off & STM_PADDR_OFF_MASK);
}
```

#### 4.4.1 Sizing rationale

- **16 bits device_id** = 65536 devices per pool. ZFS allows more but nobody's ever hit the limit; 64K is plenty for physical hardware realities (PCIe lanes, SAS expanders).
- **48 bits offset** = 256 TiB per device. Largest current drives are ~30 TB (HDD) / ~60 TB (SSD); trajectory suggests 256 TiB drives around 2040. Growth headroom is sufficient.
- **Total pool ceiling** = 16 EiB. Matches the largest practical real-world pools.

#### 4.4.2 Growth beyond the ceiling

If devices larger than 256 TiB appear before 2040, or if someone wants a >16 EiB pool, the format grows via feature flag:

- `FEATURE_EXT_PADDR`: paddr becomes a struct `{ uint32 dev; uint64 off; }` (12 bytes unpacked, 16 aligned). Extent records bump from 32 → 40 bytes; bptrs bump proportionally. Enabling the flag is one-way (can't downgrade).

We don't commit to this; it's an escape hatch.

#### 4.4.3 Nonce construction under multi-device

AEAD nonce includes the paddr. With device_id packed into paddr, the nonce naturally differentiates across devices — block 0 of device 1 and block 0 of device 2 produce different nonces. Zero coordination needed.

Full nonce layout (from §3.7.4 and §7.3.2):

```
nonce[0..7]  = paddr                (16-bit device + 48-bit offset)
nonce[8..15] = txg | seq_in_txg     (32 bits each)
nonce[16..23]= 0                    (reserved for future use)
```

Under End A, `seq_in_txg` is assigned monotonically by the commit coordinator. Nonce uniqueness is trivially provable (§3.7.4).

### 4.5 Redundancy profiles

A profile describes how blocks are redundantly stored across devices. Each pool has a default profile; each dataset can override.

#### 4.5.1 Profile families

- **`mirror(n)`**: each logical block stored as `n` identical physical blocks on `n` distinct devices. Tolerates `n-1` failures. Storage overhead `n×`.
- **`rs(k, p)`**: Reed-Solomon with `k` data + `p` parity blocks per stripe, across `k+p` devices. Tolerates `p` failures. Storage overhead `(k+p)/k`.
- **`lrc(k, l, g)`**: LRC with `k` data + `l` local-parity + `g` global-parity, across `k+l+g` devices. Tolerates `l+g` failures total (with locality constraints). Single failure repairs from `k/l` devices, not all `k+p-1`.

#### 4.5.2 Profile selection

Selection happens at pool creation and per dataset:

- `pool create ... redundancy=mirror(2)` → every block mirrored once.
- `pool create ... redundancy=rs(6,2)` → RAIDZ2-equivalent, 6 data + 2 parity.
- `pool create ... redundancy=lrc(10,2,2)` → 10 data, 2 local parity, 2 global parity. Single-failure repair touches 5 devices (local group), not 11.

Per-dataset override:
- `dataset set redundancy=mirror(3) tank/critical` → this dataset's data is 3-way mirrored even though the pool default is `rs(6,2)`.

#### 4.5.3 Profile constraints

- Pool must have at least `k+p` (for RS) or `k+l+g` (for LRC) or `n` (for mirror) devices to support that profile.
- All devices in a profile must be ONLINE at pool-creation time.
- Changing the pool default profile after creation requires rebalance (expensive; sometimes desired after device additions).

#### 4.5.4 Metadata redundancy

Metadata (Bε-tree nodes, allocator tree nodes, SB) is always *at least* as redundant as the pool default, and can be configured separately. Options:

- **`meta=default`**: metadata uses the pool default profile. OK for small pools.
- **`meta=ditto(n)`**: additional `n` copies of every metadata block beyond the profile (ZFS ditto-block style). Recommended for large pools where metadata corruption is catastrophic.

### 4.6 Stripe geometry and COW-driven RAID

#### 4.6.1 Stripe-level redundancy

RS and LRC operate at **stripe granularity**. A stripe is a row of `k+p` (or `k+l+g`) blocks spanning that many devices. When we write user data, we allocate a full stripe.

Stripe size: `k × block_size` of user data. For `rs(6,2)` with 4 KiB blocks, stripe = 24 KiB data / 32 KiB total.

For extents larger than one stripe, consecutive stripes are written across the device set. The allocator's job (§6) is to pick stripes such that device utilization stays balanced.

#### 4.6.2 No write hole

The famous "RAID5 write hole": partial-stripe writes require read-modify-write of parity; a crash between the data and parity write leaves the stripe inconsistent. btrfs fixed it in 2024; ZFS avoided it via full-stripe COW.

Stratum is COW from the ground up. **Every stripe write is a full-stripe write**. No partial-stripe RMW ever happens. The write hole doesn't exist.

Consequence: the minimum allocation unit for a redundant profile is one stripe. Small files pack into stripes via the per-extent compression (small file → small extent → still a full stripe, just mostly padding).

#### 4.6.3 Mirror geometry

Mirrors don't stripe; they duplicate. A `mirror(2)` write produces two block writes on two devices; `mirror(3)` produces three. The allocator picks the devices; the write layer issues the parallel writes.

#### 4.6.4 Allocator / stripe interaction

The allocator (§6) allocates **stripes**, not individual blocks, for redundant profiles. A stripe allocation returns the paddrs of all blocks in the stripe; the caller writes the data to them.

For mirrors, the allocator allocates `n` blocks (one per mirror target device); for RS/LRC, it allocates one stripe's worth of blocks on `k+p` or `k+l+g` devices.

### 4.7 Device lifecycle

Devices join and leave pools. Stratum handles four operations:

#### 4.7.1 Add

```
pool add <pool> <device> [role=DATA|LOG|CACHE|SPARE] [class=SSD|HDD|PMEM|ZNS]
```

- Device's UUID added to roster.
- New uberblock ring created on the device.
- Roster hash advances.
- Pool-wide Merkle root updated (new device's uberblock is now part of the metadata set).
- Existing data is **not** rebalanced; the new device starts empty.
- The allocator (§6) begins using the new device for new allocations, preferring it until usage balances.

Lazy add is fast — seconds. If the user wants everything re-striped, they run `pool rebalance` (§4.8).

#### 4.7.2 Remove

```
pool remove <pool> <device>
```

- Requires: pool can still satisfy its redundancy profile without this device. (E.g., removing the 8th device from an `rs(6,2)` pool is allowed; removing the 3rd leaves `rs(6,2)` impossible — refused.)
- Stratum evacuates the device: reads every allocated block on it, rewrites on remaining devices, updates the tree.
- Evacuation is incremental; can be paused / resumed.
- Once evacuation completes, the device's uberblock is zeroed and the device is removed from the roster.

Remove is expensive (reads+writes the whole device's contents). Progress reported via `/ctl/.../pool/remove-progress`.

#### 4.7.3 Replace

```
pool replace <pool> <old-device> <new-device>
```

Two cases:

- **Old device is ONLINE (user-initiated replacement, e.g., moving to a larger drive)**: data is copied directly from old to new. Then old is removed. Fast — a straight copy.
- **Old device is FAULTED (replacement of a failed drive)**: data is reconstructed from redundancy onto the new device. Speed depends on the redundancy profile: LRC rebuild is 2-3× faster than RS rebuild (the whole LRC lead position, COMPARISON §3.7).

Replace is usually what people want, not add + remove; it preserves the device's position in the stripe geometry.

#### 4.7.4 Fail

A device becomes unavailable: OS removes it, drive dies, cable falls out.

- The pool transitions to **DEGRADED** state. Reads continue via redundancy reconstruction; writes continue on remaining devices.
- If redundancy tolerance is exceeded (e.g., 3 devices fail in an `rs(6,2)` pool), the pool transitions to **FAULTED** — read-only, requires administrator intervention.
- Device return: if the same device comes back (same UUID), it re-syncs — only blocks modified during its absence are copied to it. Fast.
- Permanent loss: administrator runs `pool replace <faulted> <new>`.

### 4.8 Rebalance

Reorganizes data to evenly use all devices. Triggered explicitly:

```
pool rebalance <pool> [--io-weight=N] [--pause-file=/path]
```

- Walks the allocator tree, identifying stripes with unbalanced device utilization.
- Re-allocates via COW: reads the stripe, writes a new stripe with better placement, updates the tree, frees the old.
- Incremental: progress is checkpointed in the allocator tree; can be stopped and resumed.
- IO-throttled: `--io-weight=N` (1-100, default 50) caps rebalance IO as a fraction of the device's capability.

Rebalance preserves redundancy invariants at every step — never is a block unreplicated. The COW write produces the new stripe before the old is freed.

### 4.9 Mixed-class pools

A pool can mix device classes. Common configurations:

- **SSD + HDD**: hot tier on SSD, cold tier on HDD. Metadata, log, and small files on SSD; large files on HDD.
- **PMEM + SSD**: pmem as write log + metadata; SSD as primary storage.
- **ZNS + conventional**: zoned drives for bulk, conventional for metadata.

#### 4.9.1 Role vs class

- **Role** is a pool-level assignment: `DATA`, `LOG`, `CACHE`, `SPARE`. The pool consults role when deciding where to place data.
- **Class** is a device-level attribute: `SSD`, `HDD`, `PMEM`, `ZNS`. The placement policy uses class as a hint.

#### 4.9.2 Placement policy

The allocator (§6) uses class + role + a learned model (NOVEL #6) to decide which device's free space to draw from:

- Metadata → fastest available class (PMEM > SSD > HDD).
- Hot user data → SSD class by default.
- Cold user data (CAS tier) → HDD class by default.
- User override via dataset property: `dataset set placement=ssd tank/home` forces SSD placement.

#### 4.9.3 Interaction with CAS tier

CAS (cold) tier uses whatever device class is configured for cold. Hot tier uses any device. A single file can have hot extents on SSD and cold chunks on HDD; the extent record tracks which tier each piece is on.

### 4.10 Hot spares

```
pool add <pool> <device> role=SPARE
```

A SPARE device sits idle until a pool device fails. On failure, Stratum automatically invokes `pool replace <faulted> <spare>`, which begins reconstruction onto the spare. Spare use is logged at `/ctl/.../pool/events`.

Multiple spares are supported. Spare selection is first-available or by class-match (a failed HDD is preferred to be replaced by an HDD spare; an SSD failure won't randomly consume an HDD spare).

### 4.11 Interactions with other subsystems

- **§3 Concurrency**: multi-device commits need all devices to confirm Phase 1 (reservation) and Phase 3 (final) writes. If a device fails mid-commit, the quorum rules (§5) determine whether the commit succeeds. The coordinator's commit protocol extends to multi-device fsync barriers.
- **§5 SB/quorum**: per-device uberblock rings; majority-of-original-roster quorum. Device add advances the roster; quorum rules track the new roster.
- **§6 Allocator**: stripe-granularity allocation for redundant profiles. Class-aware placement via learned policy.
- **§7 Crypto + integrity**: nonce naturally unique across devices via paddr's device_id. AEAD AD struct extends to include `device_id` or relies on its presence in the nonce — TBD in §7.3.4.
- **§8 Namespace**: per-dataset redundancy is a dataset property.
- **§9 Block device**: block device abstraction is device-agnostic; pool layer picks which device receives a given read/write.

### 4.12 Open questions (for discussion)

- **Class discovery**: do we probe devices for their class (`/sys/block/.../rotational`, `/sys/block/.../queue/zoned`), or require admin declaration? Probably both — probe with admin override.
- **Heterogeneous-size allocator**: the allocator needs to weight devices by free capacity, not just count. Straightforward in principle; some detail in §6 when we get there.
- **Rebalance progress persistence**: how the "where I am in the rebalance walk" state survives crashes. Probably: an entry in the allocator tree itself that rebalance writes/reads.
- **Metadata ditto-block policy**: is `meta=ditto(1)` the default for pools of >= N devices, or always opt-in? Lean toward opt-in; default `meta=default` keeps small-pool behavior simple.
- **Spare selection priority**: class-match, size-match, or first-available? Pick class-match with size-tiebreak for now; admin can override with a specific `pool replace`.
- **Log device semantics**: do we support ZFS-style ZIL on a dedicated LOG device? Pairs with fsync latency optimization. Defer the decision to §9 block device, where the write-ahead-log design lives.

### 4.13 Summary

The storage pool is the foundation layer. Key commitments:

1. **Packed paddr**: `(16-bit device, 48-bit offset)`. Natural nonce differentiation across devices.
2. **Declared redundancy profiles**: mirror, RS, LRC at pool level; override per dataset.
3. **COW makes RAID safe**: every stripe write is full-stripe; no write hole.
4. **Lazy add + explicit rebalance**: fast device onboarding; rebalance when the user wants it.
5. **First-class remove, replace, fail**: all four lifecycle operations supported.
6. **Mixed-class pools**: SSD + HDD + PMEM + ZNS in one pool, with class-aware placement.
7. **LRC as differentiator**: single-failure rebuild 2-3× faster than RS (Azure-proven).

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 5. Superblock and quorum

**STATUS**: COMMITTED

### 5.1 Goals and non-goals

**Goals**:

- Every device carries its own uberblock history — the pool can be reconstructed from any sufficient subset.
- Crash-safe commit: a power loss at any point leaves the pool in a recoverable state, possibly losing only the in-progress transaction.
- Merkle root of all metadata in the uberblock, verified on mount and tracked across commits.
- Multi-device commit with quorum semantics: a majority of the roster must confirm for a commit to be durable.
- Graceful degradation: quorum-insufficient states produce read-only emergency mounts, not crashes.
- Feature flags (ext4 pattern) for format evolution without breaking old readers.

**Non-goals**:

- Distributed consensus (Raft, Paxos). Single-host filesystem; "consensus" here is just "which device's uberblock is authoritative" and is resolved deterministically by gen ordering, not a distributed algorithm.
- Byzantine fault tolerance. Devices may fail (silently, even), but they don't actively lie. Our threat model for the device layer is silent bit rot + torn writes + device disappearance, not malicious devices.
- Uberblock updates finer than transaction-group granularity. Every commit is a txg; every txg produces one new uberblock per device.

### 5.2 Decisions already committed

From earlier Phase 0 docs and sections:

- **Merkle root in the uberblock** (VISION §5, NOVEL #5).
- **Commit is the only point of serialization** across writers (§3, End A).
- **Multi-device commit extends the v1 three-phase sync** to four phases (§3.7.3).
- **Per-device uberblocks** (§4 references this section as the specifier).
- **paddr is (16-bit device, 48-bit offset)** (§4.4).

Decisions taken in this section:

- **Ring of 64 uberblock slots per label**, per device; 4 labels per device for redundancy against localized damage. Total: 256 uberblock slots per device. (As built since v34: slots 0..62 are the commit ring and slot 63 the config mirror; each generation's uberblock goes to the same slot of all four labels, so a device holds 63 generations, four copies each; section 5.3.3.)
- **Quorum = majority of the roster at commit time**. Device add / remove advances the roster hash; quorum is computed against the active roster.
- **Label placement**: byte 0, 256 KiB, 256 KiB-before-end, end. 4 × 256 KiB = 1 MiB reserved per device for labels.
- **BLAKE3-256 everywhere**: uberblock csum, Merkle root.
- **Feature flags in three categories** (ext4 pattern): `compat`, `ro-compat`, `incompat`. Bit-allocated within a fixed-size feature-flag field.

### 5.3 Per-device labels and uberblock ring

Every device in the pool carries **four labels** at fixed offsets. Each label contains the device's identity, a copy of the pool configuration, and a ring of uberblocks.

#### 5.3.1 Label placement

```
Device layout (conceptual):

  ┌─────────────┐ byte 0
  │   Label 0   │  256 KiB
  ├─────────────┤ byte 262144
  │   Label 1   │  256 KiB
  ├─────────────┤ byte 524288
  │             │
  │             │  ... pool data ...
  │             │
  ├─────────────┤ end - 524288
  │   Label 2   │  256 KiB
  ├─────────────┤ end - 262144
  │   Label 3   │  256 KiB
  └─────────────┘ end
```

Why four labels? Localized damage (controller scribble, cable-induced torn writes, partial firmware update) tends to affect contiguous ranges. Four labels separated by large spans make total loss vanishingly unlikely on any single-device failure mode.

Mount reads **all four labels** on every device; picks the best. "Best" = highest valid gen with quorum across the roster.

**As built** (v35, operator vote 161): `end` is the size the device's roster entry recorded when it joined the pool (`stm_ub_device_bytes`), not the size it has now, so a device that grows or shrinks underneath the pool does not move labels 2 and 3 onto blank space or onto data. Mount reads labels 0 and 1 first, whose offsets do not depend on the size, and lays labels 2 and 3 out at the size their newest uberblock records (`stm_sb_mount_scan_ex` sets `stm_bdev_layout_bytes`, which every label offset, the device probe and the allocator's data area use). A v34 build put them at the current end.

#### 5.3.2 Label contents

Each 256 KiB label contains:

```
┌──────────────────────────────────────┐
│  Device info block (4 KiB)           │  device UUID, pool UUID,
│                                      │  roster snapshot at label creation,
│                                      │  label index (0..3), label csum
├──────────────────────────────────────┤
│  Uberblock ring: 63 slots × 4 KiB    │  rotating ring of commits
│                                      │  (slot 63 reserved for pool metadata
│                                      │   mirror: a full copy of the
│                                      │   current pool config + feature flags
│                                      │   for emergency recovery)
└──────────────────────────────────────┘
```

- **63 uberblock slots** of 4 KiB each: ~256 KiB of ring, holding the last 63 commits' worth of state.
- **Slot 63 (or whichever we pick)**: pool-config mirror. Used when uberblock ring data is damaged but the pool config needs to be recovered.
- **As built**, and fixed for every version by section 5.4.1: a label is 64 slots of 4 KiB and nothing else (no device info block). Slots 0..62 are the commit ring and slot 63 the pool-config mirror; slot k lies at the label's offset + k x 4096.
- **As built** (v36, operator vote 165): slot 63 of every label holds the device's identity record (`stm_dev_identity`, `include/stratum/super.h`): its own magic ("STRATIDN", not `STM_UB_MAGIC`, so no scan of a ring takes it for an uberblock), a record version, the pool's and the device's UUIDs, and the size the device joined with (which places labels 2 and 3 on a device holding no uberblock), with a BLAKE3-256 of bytes [0, 4064) as an uberblock has. It is the device info block above, moved into the slot this section kept for a mirror, which no version wrote (v35 read slot 63 only to probe that a device answers). Create, add and replace write it once per join (`stm_sb_join_device`): zero all four labels, fsync, write the record to slot 63 of each, fsync, and only then the device's first uberblock; nothing rewrites it. A crash in between leaves a device with no record, which the open counts missing; writing the record first could leave this pool's record beside another pool's ring. The open places each device by its record alone: one naming the pool and its roster slot votes with its uberblocks, or at generation 0 when it holds none (a member that missed every commit); one without a readable record is missing, an unknown vote (section 5.5), however many uberblocks it holds, because a disk swapped in under a live session takes uberblocks but no record, and placing it by them mounted an older content (`specs/roster.tla`, `roster_swap_ubplace_buggy.cfg`). A record naming another pool or device refuses the open (`STM_ECORRUPT`). Assumed, as ZFS's label assumes: a device that loses every ring slot of its four labels while every record copy survives is out of scope, since record and ring share each label's 256 KiB.

#### 5.3.3 Ring rotation

Commits advance through the ring round-robin:

- Commit N writes to slot `N % 63`.
- Mount computes "current commit" = highest `gen` that both validates (csum) and has quorum across devices.
- Recent history (last 63 commits) is preserved for forensics and emergency rollback.
- **As built** (v34, operator vote 151): generation `g`'s uberblock goes to slot `g % 63` of all four labels, as ZFS writes each uberblock to every label: four writes and one fsync, or two and two with an fsync after each where another content may stand at that generation (an open's level and claim, a roster change's final; a reservation's second two go with the final). A device confirms the write only when all four copies were written and flushed (a reservation: two), so copies of one generation differ only after a write that failed, and one copy at a slot holding an older generation, or reading back blank, proves this device never confirmed a final or claim there; the mount refuses rather than roll back only when every copy of a successor slot is torn or unreadable (section 5.5.3). The cost: a label sector that refuses writes fails every commit whose reservation or final lands on its slot, and a label region that refuses writes leaves the device unmountable read-write (read-only mounts still work); requiring fewer copies would need a same-generation discriminator in the uberblock. The ring holds 63 generations, about 31 commits (a reservation and a final each). v33 put generation `g` in one label (`g % 4`), 252 generations of one copy each; v34 reads no earlier pool.

The ring size (63) is chosen so that a pool-wide panic has a generous window of recoverable history. ZFS uses 128; our 63 is a compromise between recovery window and per-device space.

### 5.4 Uberblock format

An uberblock is a 4 KiB block containing the pool's state as of one commit. The listing below is the design sketch: the as-built layout is `stm_uberblock` in `include/stratum/super.h` (its field sizes and offsets differ), and section 5.4.1 fixes what every version keeps.

```c
struct stm_uberblock {
    // Identity
    le64    ub_magic;              //  8 B — STM_UB_MAGIC
    le32    ub_version;            //  4 B — pool-format version
    le32    ub_flags_compat;       //  4 B — compat feature flags
    le32    ub_flags_ro_compat;    //  4 B — RO-compat flags
    le32    ub_flags_incompat;     //  4 B — incompat flags
    le64    ub_pool_uuid[2];       // 16 B — pool UUID
    le64    ub_device_uuid[2];     // 16 B — this device's UUID

    // Transaction state
    le64    ub_gen;                //  8 B — generation (monotonic per commit)
    le64    ub_txg;                //  8 B — transaction group counter
    le64    ub_roster_hash;        //  8 B — hash of active roster
    le16    ub_device_count;       //  2 B — devices in roster at this commit
    le16    ub_device_id;          //  2 B — this device's slot in roster (0..count-1)
    uint8_t ub_cipher;             //  1 B — what the pool is sealed with (§7.5.3)

    // Metadata roots (see §6, §7, §8)
    struct stm_bptr ub_main_root;       // 57 B — main fs tree
    struct stm_bptr ub_alloc_root;      // 57 B — allocator tree
    struct stm_bptr ub_snap_root;       // 57 B — snapshot tree
    struct stm_bptr ub_cas_index_root;  // 57 B — CAS tier index

    // Integrity
    uint8_t ub_merkle_root[32];    // 32 B — BLAKE3-256 of all metadata

    // Pool-wide counters
    le64    ub_next_ino;
    le64    ub_next_dataset_id;
    le64    ub_next_snap_id;
    le64    ub_total_blocks;       // summed across roster
    le64    ub_free_blocks;        // summed across roster

    // Default redundancy profile (§4.5)
    uint8_t ub_redundancy_kind;    // mirror / rs / lrc
    uint8_t ub_redundancy_params[15];

    // Key schema state (§7)
    uint8_t ub_key_schema[512];    // wrapped keys + IV + KDF salt + version

    // Device class (so every uberblock mirror carries placement info)
    uint8_t ub_device_class;       // SSD / HDD / PMEM / ZNS
    uint8_t ub_device_role;        // DATA / LOG / CACHE / SPARE

    // Compact roster (for emergency recovery without reading peer devices)
    uint8_t ub_roster[2048];       // up to 64 devices × 32 B each: UUID + class + role + status

    // Reserved
    uint8_t ub_reserved[1024];

    // Checksum (BLAKE3-256 of bytes [0, 4064); section 5.4.1)
    uint8_t ub_csum[32];           // 32 B
};

STM_STATIC_ASSERT(sizeof(struct stm_uberblock) == 4096, stm_uberblock_is_4k);
```

Key design choices:

- **Every uberblock is self-describing**: contains the roster, feature flags, key schema. A single-device recovery scenario (all peers lost) can bootstrap from any valid uberblock on the surviving device.
- **Merkle root is always present**: every commit produces a new Merkle root of all metadata; this is the anchor for integrity verification (§7).
- **Compact roster embedded**: up to 64 devices' worth of identity, enough for every realistic pool.
- **BLAKE3 csum** of every byte before it (bytes [0, 4064)) -- self-verifying.

#### 5.4.1 What every version keeps

Every pool-format version, this one's successors included, keeps these where an older build reads them (binding; operator decision 2026-11-23, the labels 0 and 1 line operator vote 162 of 2026-11-24):

- `ub_magic` holds `STM_UB_MAGIC` (`0x324d555441525453`, "STRATUM2") at byte 0;
- `ub_version` is a le32 at byte 8;
- `ub_csum`, bytes [4064, 4096), is the unkeyed BLAKE3-256 of bytes [0, 4064) as stored;
- an uberblock is 4 KiB, written into commit-ring slots: slot k (0..62) of label L lies at byte `label_offset[L] + k x 4096`, the label offsets being 0, 262144, size - 524288 and size - 262144 (section 5.3.1; slot 63 of each label is not a ring slot: since v36 it holds the device's identity record, section 5.3.2). Since v35 the size is the device's recorded size, so on a device whose size changed labels 2 and 3 are not where a v34 build looks; labels 0 and 1 do not depend on the size, and every version writes each generation's uberblock there (next line), so an older build finds every newer uberblock in them;
- every generation's uberblock is written to its ring slot in labels 0 and 1;
- each version's number is greater than every earlier version's.

So a build that reads an uberblock a newer one wrote tells it from a torn or foreign slot (`stm_ub_is_newer`: the magic, a version above its own, a csum that verifies) and refuses the pool, rather than mount an older generation under the newer commits and overwrite one of them with its claim (`stm_sb_mount_scan_ex`). A version may change anything else in the block, which ring slot a generation's copies go to, and whether labels 2 and 3 hold them.

### 5.5 Quorum semantics

A commit requires **quorum**: a majority of the roster must confirm the commit's Phase 1 (reservation) and Phase 3 (final) uberblock writes.

#### 5.5.1 Quorum arithmetic

For a roster of `N` devices:
- Quorum threshold = `⌊N/2⌋ + 1`.
- `N=1` → 1 (trivially).
- `N=2` → 2 (no quorum without both — mirror-class pools).
- `N=3` → 2.
- `N=5` → 3.
- `N=8` → 5.

Two-device pools are a special case: quorum requires both, which means no tolerance for device failure. This is a property of 2-device pools in general; btrfs and ZFS both handle it this way. Users who want failure tolerance use `N >= 3`.

#### 5.5.2 Quorum at commit time

During a commit (§3.7.3 Phase 1 and Phase 3), the coordinator:

1. Issues write + fsync to every online device in parallel.
2. Counts confirmed fsyncs.
3. If confirmed ≥ quorum_threshold → commit succeeds.
4. If confirmed < quorum_threshold within a timeout → commit fails; pool rolls back to previous state.

Devices that didn't confirm in time are marked `BEHIND`. On return, they reconcile (§5.8).

#### 5.5.3 Quorum at mount

On mount, Stratum reads every device's labels and collects valid uberblocks (csum passes, magic correct). For each gen observed, it counts how many devices have a valid uberblock at that gen.

- The highest gen with quorum is the "authoritative gen."
- Any device at a lower gen is `BEHIND`.
- Any device at a higher gen than the authoritative gen had a partial commit — its state is discarded and it reconciles to the authoritative gen.
- **As built**, per device (`stm_sb_mount_scan_ex`): a generation counts at its ring slot in any label; among differing copies of one generation the first in label order is taken. A device's best is not taken while the slot of best+1 or best+2, where the only newer commit could be, is unsettled and a copy stays unreadable (STM_EIO; on a one-device pool, best+1 only when best may be a reservation): the slot settles when one copy holds an older generation or reads back blank (a generation the device confirmed is in all four). Any copy holding a newer build's uberblock refuses the pool (section 5.4.1). Labels 0 and 1 are read first: labels 2 and 3 are read at the size their newest uberblock records for the device (section 5.3.1); a device smaller than that refuses (`STM_ERANGE`), and an uberblock that records another size than the layout it was read by refuses (`STM_ECORRUPT`).
- **As built**, across devices (operator votes 153, 163, 164 and 166; `specs/quorum.tla`, `specs/roster.tla`; detail in `docs/reference/07-sb-sync.md`, mount flow): a device the open cannot read or place (FAULTED, gone, without its identity record, its scan refusing) is an **unknown vote**, as high as any. The open takes the newest generation, from the highest one a quorum of the devices read reaches up to the highest read, at which a content held there could have been acknowledged: its holders, the devices whose copy of that generation cannot be read and the unknown votes make a quorum of the roster that content carries. It mounts that content when only one could have been acknowledged there and refuses (`STM_EIO`) when two could. A generation taken above the visible quorum leans on an unknown vote, so that open is read-only, and so is any open with a slot missing. No open rolls back a commit a quorum acknowledged, and none writes over one. A device more than one generation past the one taken refuses the open. The way back to read-write without a dead disk is `stm_sync_open_dead` (section 5.5.4).

#### 5.5.4 Quorum under roster changes

Device add / remove changes the roster. The roster_hash in uberblocks advances on every roster change.

- Quorum is computed against the roster at the commit's time, not the current roster.
- On device add, the new device is at gen 0 (effectively); it reconciles up to current gen on join.
- On device remove, the removed device is no longer in the roster; quorum computation excludes it.
- **As built** (operator votes 163, 164 and 166; `specs/roster.tla`): a commit changes at most one slot of the roster. Its reservation carries the roster last acknowledged and goes to that roster's devices; its final carries the new roster, an added device's copy first and a leaving device's last, and is acknowledged once the added device, a quorum of the old roster and a quorum of the new hold it. A removal leaves at least the larger of the caller's floor and the redundancy profile's mirror width. A device declared dead (`stm_sync_open_dead`, for a disk the pool can no longer read) still counts as an unknown vote in that open's pick; it is failed, never written again, and removed with its own commit before the session does anything else. The removed device's blocks stay in the records that place them, as ghosts that reads, frees, reflinks and scrub skip; every record's first copy is on device 0, which cannot be declared dead. A two-device pool cannot declare one dead.

#### 5.5.5 The split-brain non-problem

Conventional distributed systems worry about split-brain: two partitions each think they're the majority. This can't happen in Stratum because:

- There's only one kernel / process mounting the pool at a time. Stratum doesn't support cluster mounting.
- If devices become unreachable mid-commit, the one coordinator (us) observes the outage and either proceeds (if quorum still available) or aborts.
- Devices don't have agency — they don't initiate anything. They're passive storage.

So "quorum" for Stratum is about correctness under partial failure, not coordination across independent actors.

### 5.6 Multi-device commit protocol

The four-phase commit from §3.7.3, expanded for multi-device.

#### 5.6.1 Phase 0: freeze

Coordinator elected (§3.7.2). Delta chain heads frozen. No multi-device interaction yet — this is in-memory state.

#### 5.6.2 Phase 1: reservation uberblock

For each device in the roster:
1. Coordinator prepares the new uberblock with `gen = current_gen + 1`, pre-flush root pointers, pre-flush Merkle root.
2. Writes to the **opposite** ring slot from current (ping-pong pattern — if current gen is at slot `K`, reservation goes to slot `K XOR 1` or similar safe offset).
3. Issues fsync.

Phase 1 waits for **quorum** confirmations. If quorum fails:
- Commit aborts. Coordinator releases commit state; no tree updates are persisted. Session state reverts to the current gen.

On quorum success: the pool now has a reservation at `gen+1` referencing the pre-flush tree. A crash between Phase 1 and Phase 3 recovers to this reservation (pre-flush state; current txg's updates lost).

#### 5.6.3 Phase 2: flush

Coordinator walks dirty delta chains (per §3). For each:
1. Consolidates chain → fresh base node.
2. Allocates stripe(s) via the allocator, respecting redundancy profile (§4).
3. For redundant profiles, data is striped across multiple devices per §4.6.
4. Computes Merkle hash of the new base; propagates up.
5. Writes data + parity blocks to their respective devices.

Phase 2's per-block writes don't each require quorum — the block becomes valid when the Phase 3 uberblock referencing it is durable. If Phase 3 fails, the Phase 2 writes are garbage (not referenced by any durable root).

Phase 2 **parallelizes internally**: many dirty nodes processed concurrently by a worker pool.

Final Merkle root computed at end of Phase 2.

#### 5.6.4 Phase 3: final uberblock

For each device in the roster:
1. Coordinator prepares the final uberblock with `gen = current_gen + 2`, post-flush root pointers, post-flush Merkle root.
2. Writes to the **next** ring slot (advance by one from the reservation slot).
3. Issues fsync.

Waits for **quorum** confirmations.

On quorum success: commit is durable. The `fs->gen` advances to `current_gen + 1` (session state); disk is at `gen + 2`, preserving the `disk ss_gen > fs->gen` invariant (§3.7.3).

On quorum failure: commit aborts. Partial Phase 3 writes may exist but aren't authoritative — mount selects the Phase 1 reservation (gen+1) as the most recent confirmed state. Session retries or gives up.

#### 5.6.5 Phase 4: publish

After Phase 3 quorum success, coordinator:
1. CAS-swings `fs->root` to the new post-commit tree root.
2. Retires old delta chain bases and nodes to the current epoch (§3.6).
3. Releases `commit_state` → `IDLE`.

Readers that were running during the commit finish their ops under the old tree; new readers see the new tree.

#### 5.6.6 Crash states

| Crash point | Recoverable state | Data lost |
|---|---|---|
| During Phase 1 | prior commit's state (gen) | Current txg's in-flight ops |
| After Phase 1, during Phase 2 | Phase 1 reservation (gen+1), pre-flush tree | Current txg |
| After Phase 2, during Phase 3 | Phase 1 reservation (gen+1), pre-flush tree. Phase 2 writes are orphan blocks in pool, not referenced. | Current txg |
| After Phase 3 confirmed by quorum | Phase 3 state (gen+2), post-flush tree | Nothing (commit succeeded) |
| After Phase 3 partial (< quorum) | Phase 1 reservation (gen+1) — quorum rule picks it. Partial-Phase-3 devices have gen+2 uberblocks but no quorum; they're discarded as "ahead of consensus." | Current txg |

Every crash state is recoverable. Either the previous commit's state or the current commit's pre-flush state — the worst loss is the current transaction group.

### 5.7 Torn-write handling

Uberblocks are 4 KiB. Modern NVMe guarantees 4 KiB atomic writes; older hardware may not.

- Every uberblock is csummed (`ub_csum`: BLAKE3-256 of the bytes before it, [0, 4064); section 5.4.1).
- On mount, csum mismatch → uberblock is discarded.
- The ring has 63 slots, each generation in all four labels (as built, v34); we won't run out of valid uberblocks unless something catastrophic happened.

For pre-NVMe hardware without 4 KiB atomicity:
- Coordinator could write the uberblock with a tagged structure (head/tail copies of the gen) and the csum; a torn write shows up as head/tail mismatch *and* csum mismatch.
- Default policy: declare 4 KiB atomicity as a requirement. If running on pre-atomic hardware, admin opts into a compatibility mode with extra overhead.

Modern storage (NVMe, modern SAS/SATA SSD) all guarantee 4 KiB atomicity. This is not a practical concern for 2026+ deployments.

### 5.8 Device rejoin and reconciliation

When a `BEHIND` device returns:

1. Pool reads the returning device's current uberblock. Its gen is `behind_gen`.
2. Pool identifies missed commits: all commits with gen > `behind_gen` up to current.
3. Reconciliation replays those commits for this device:
    - For each missed commit, re-apply the allocator deltas for this device.
    - For mirror redundancy: re-copy any blocks that should exist on this device.
    - For RS/LRC: reconstruct this device's contribution from other devices' data + parity.
4. Once the device is caught up, its state transitions from `BEHIND` to `ONLINE`.

Reconciliation is incremental (can be paused / resumed), IO-throttled (doesn't starve foreground), and progress-reported at `/ctl/.../pool/reconcile-progress`.

If a device returns with a gen that's *neither* behind-of-quorum *nor* in-quorum — i.e., a partial-commit device that wrote a gen no other device confirmed — its state is discarded. It's treated as if it were at its last known confirmed gen, and reconciled forward from there.

### 5.9 Feature flags

ext4 pattern, three categories:

#### 5.9.1 Compat flags

The feature is present but old code can ignore it and still read the pool. Used for additive, non-structural changes.

Examples:
- `COMPAT_SCRUB_PROGRESS_LOG` — an extended progress log for scrub. Old code skips the log; reads the pool normally.
- `COMPAT_EVENT_LOG_EXT` — richer event logging.

#### 5.9.2 RO-compat flags

Old code can read but not write. Typically used for features that would corrupt the pool if written by old code.

Examples:
- `ROCOMPAT_LRC_REDUNDANCY` — pool uses LRC. Old code (without LRC support) can read because the data is recoverable from k data blocks, but writing new data without LRC awareness would break the code's assumptions.
- `ROCOMPAT_ML_KEM_WRAP_KEY` — pool uses PQ-hybrid wrap keys. Old code can decrypt (if it supports the data key algorithms) but shouldn't rotate keys.

#### 5.9.3 Incompat flags

Old code can't mount the pool at all.

Examples:
- `INCOMPAT_EXT_PADDR` — paddr is 12 bytes instead of 8. Every record format changed.
- `INCOMPAT_CAS_TIER` — cold tier is active; old code doesn't understand the content-addressed store.
- `INCOMPAT_MERKLE_V2` — Merkle tree structure changed (e.g., wider fan-out).

#### 5.9.4 Flag allocation

Each category has a 32-bit field in the uberblock (`ub_flags_compat`, `ub_flags_ro_compat`, `ub_flags_incompat`). Bits are allocated as features land; we reserve a registry in `docs/FEATURE-FLAGS.md` that records every assigned bit.

Once allocated, a bit is never reused (even if the feature is deprecated). Deprecation path: mark the feature obsolete in the registry; old pools with that bit set still mount; new pools never set it.

### 5.10 Version migration

Pools migrate forward only. There's no downgrade path.

#### 5.10.1 Forward migration

`stratum pool upgrade <pool>`:
- Admin confirms.
- Stratum enables new RO-compat or incompat flags that correspond to features the current binary implements.
- Pool version field bumps to the current binary's version.
- Commits one txg with the new flags set.

Upgrade is one-way: once a RO-compat or incompat bit is set, older binaries refuse to write / mount.

#### 5.10.2 Transparent upgrades

Some features auto-upgrade on first write without explicit admin action. Example: `COMPAT_SCRUB_PROGRESS_LOG` — if the current binary supports it and no version issue, the flag is set on the next sync.

Explicit admin action is required only for RO-compat and incompat bits, because they break backward readability / mountability.

As built, the uberblock version does this work and the flag fields are unused. A build reads versions `STM_UB_VERSION_MIN_COMPAT` to `STM_UB_VERSION` and stamps its own at the next commit; a build refuses any pool holding an uberblock newer than its own. Until the format freezes a break needs no upgrade path (vote 68), and v40 reads v40 alone: pools of earlier versions are created again.

### 5.11 Emergency recovery

When quorum is impossible (too many devices offline or faulted):

```
stratum pool import <pool> --emergency [--force-readonly]
```

- Mounts the pool using the best-available uberblock, even without quorum.
- Refuses to write by default; admin can force read-only to recover data.
- Logs loud warnings at mount time and during every operation.
- Reports which devices are missing and what data they held.

Use case: "3 of my 5 devices died in a raid card fire; I want to recover what I can from the 2 survivors." Emergency mode lets the admin read out whatever data is still complete on the survivors, dump it to a new pool, and move on.

**Emergency mode is destructive if used carelessly**: writes in emergency mode break quorum assumptions. Stratum defaults to read-only; writing requires `--force-readwrite` with stern warnings.

### 5.12 Interactions with other subsystems

- **§3 Concurrency**: the commit protocol (§3.7.3) is extended to multi-device here. Quorum semantics at Phase 1 and Phase 3. Four-phase structure preserved.
- **§4 Storage pool**: the roster is persisted in uberblocks. Every device's uberblock carries a compact roster — sufficient to reconstruct pool membership from any single device.
- **§6 Allocator**: allocator tree root is in the uberblock. Allocator's per-device bootstrap pool coordinates with this section's uberblock writes (they must not conflict with label offsets).
- **§7 Crypto + integrity**: Merkle root in the uberblock. Key schema (wrapped keys, KDF state) in the uberblock. AEAD over data blocks uses paddr + txg + seq, all derivable from the uberblock's gen/txg fields.
- **§13 Format versioning**: feature flag registry lives in `docs/FEATURE-FLAGS.md`; this section defines the three-category scheme.

### 5.13 Open questions

- **Ring size**: 63 slots vs more/fewer. 63 gives ~63 txg of forensic history. Could be smaller (e.g., 15) if per-device label space is precious.
- **Atomic 4 KiB guarantee**: do we require it, or support a compat mode? Require it at v2.0; compat mode is a future consideration if demanded.
- **Slot selection**: strict round-robin vs skip-known-bad-slots. Probably round-robin; slots don't wear out on modern storage.
- **Key schema size**: 512 bytes for wrapped keys + metadata. Enough for ML-KEM-768 + XChaCha20-SIV + room for rotation state. Could tighten or loosen as §7 design settles.
- **Emergency mount behavior**: read-only by default, `--force-readwrite` with warnings, or write-disabled flat? Current lean: read-only default, `--force-readwrite` with stern warnings and a log entry.
- **Compact roster in uberblock**: 2 KiB for up to 64 devices. What about 65+? Edge case; accept the limit, or use a separate "roster object" referenced from the uberblock? Probably accept the 64-device-per-roster-in-uberblock limit; at 65+ devices, emergency recovery needs peer-device help anyway.

### 5.14 Summary

The superblock / quorum layer is how Stratum persists pool state durably across power loss and device failure. Key commitments:

1. **Per-device labels** (4 per device) each contain a **63-slot uberblock ring**.
2. **Uberblocks are self-describing** — include roster, feature flags, key schema, so any single device can bootstrap the pool.
3. **Quorum at commit time**: majority of roster must confirm Phase 1 and Phase 3. Two-device pools have no failure tolerance (mirror-style pools must go N≥3 for resilience).
4. **Four-phase multi-device commit**: freeze → reservation (with quorum) → flush (parallel) → final (with quorum) → publish. Every crash state is recoverable.
5. **Merkle root in every uberblock**: the anchor for metadata integrity.
6. **Feature flags in three categories** (compat, RO-compat, incompat) — ext4 pattern.
7. **Emergency mount** for quorum-impossible scenarios; read-only by default.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 6. Allocator model

**STATUS**: COMMITTED

### 6.1 Goals and non-goals

**Goals**:

- Authoritative allocator state lives in a Bε-tree, rooted in the uberblock, COW'd with every commit (not a side-channel log — resolves v1 Phase D Stage 3's fundamental tension).
- O(log n) allocate and free, where n is the number of *allocated ranges* (not blocks).
- In-RAM footprint of O(allocated ranges) via succinct data structures. Target: 1 MiB RAM per TiB of data (NOVEL #6).
- MVCC-compatible: readers from snapshot S see the allocator state as of S.
- Stripe-granularity allocation for redundant profiles (§4.5).
- Device-class-aware placement (§4.9).
- Never recurse: allocating a block for the allocator tree itself doesn't require a new allocator-tree entry.

**Non-goals**:

- Online defragmentation as a background job. Fragmentation is managed by explicit rebalance (§4.8), not silent autocompaction.
- Adaptive allocation policies that learn per-workload. Fixed policies (first-fit, class-aware) are enough; learning is post-v2.0.
- Support for allocation sizes smaller than the block size (4 KiB). Sub-block data goes in xattr or inline data (§11); the allocator works in whole blocks.
- In-place updates to allocator-tree entries. COW all the way down — every allocator change produces a new allocator-tree node.

### 6.2 Decisions already committed

From earlier docs and sections:

- **Tree-embedded, not side-channel** (VISION §5.4).
- **Succinct data structures** for in-RAM state (VISION §5.4, NOVEL #6).
- **W-TinyLFU cache** for hot metadata (VISION §5.4).
- **Stripe-granularity allocation** for redundant profiles (§4.5, §4.6).
- **Tree-embedded Bw-tree** machinery (§3).
- **Allocator tree root in the uberblock** (§5.4, `ub_alloc_root`).

Decisions taken in this section:

- **Per-device allocator trees**. Each device has its own Bε-tree tracking its allocated ranges. Pool-level coordination is via the uberblock's allocator-root array.
- **Tree entry format**: key = `u64 start_block`, value = `(u32 length_in_blocks, u32 refcount)`. 16 bytes per entry.
- **Bootstrap pool per device**: fixed size `max(64 MiB, device_size / 1024)`, reserved at pool creation. Bootstrap blocks host allocator-tree nodes and are managed by a simple bitmap; they never appear in the allocator tree itself. No recursion.
- **Zone-based allocation**: logical zones of 16 MiB (default, configurable). Allocations align to zones; free fragments concentrate within zones.
- **Deferred free (v1-style)**: freed blocks are PENDING until the commit that freed them is durable; then they become truly free.
- **Hot allocation path via in-RAM bitmap + xor filter**; tree is updated at commit time.

### 6.3 Allocator tree structure

Each device has its own allocator tree. The pool tracks them as an array indexed by `device_id`, with the roots stored in a pool-level "allocator roots" object (referenced from the uberblock's `ub_alloc_root`).

#### 6.3.1 Tree layout

**Key**: `u64 start_block` — block address within this device (bits 0..47 of paddr, with device_id implied by which tree we're in).

**Value**: `struct stm_alloc_entry { le32 length_blocks; le32 refcount; }` — 8 bytes.

Entries store only *allocated* ranges. Free space is implicit (the gaps between entries).

A Bε-tree node at 128 KiB holds ~5000 entries (with standard overhead); fanout ~100. For a device with 10⁶ allocated ranges, tree depth = 3. For 10⁷ ranges, depth = 4. All operations O(tree depth) = O(log n).

#### 6.3.2 Pool-level allocator roots

The uberblock's `ub_alloc_root` field points at an **allocator-roots object**: a small btree keyed by `device_id`, valued with the device's allocator-tree root (paddr, checksum, and the generation it was sealed under). From v38 it is an engine tree, written as the image of an index in memory (`docs/reference/33-tree-image.md`): a commit writes the leaf that changed and its path, 16 KiB each. On pool mount, load this object → get each device's allocator root → open each tree.

Why indirected through an object (not directly in the uberblock)? Uberblocks are 4 KiB; for a pool with 64 devices, 64 × 57 bytes of bptr would consume 3.6 KiB — too much of the uberblock's budget. The indirect object pays one extra level but gains room.

#### 6.3.3 Per-device vs per-pool: why per-device

Two candidate structures:

1. **Per-device allocator trees** (chosen). One tree per device. The tree tracks only that device's ranges.
2. **Pool-wide allocator tree**. One tree keyed by `(device_id, start_block)`.

Per-device wins because:
- Device add / remove only touches one tree; pool-wide would require inserting/removing a whole device's worth of entries atomically.
- Each device's allocator tree fits in its own bootstrap pool (§6.5); pool-wide would need pool-wide bootstrap coordination.
- Per-device parallelizes naturally: multiple allocations across different devices don't touch the same tree.
- Rebalance operates per-device, matching the tree structure.

Cost: slightly more metadata overhead (one tree root per device). Negligible compared to the benefits.

### 6.4 Refcount semantics

Each allocator-tree entry carries a refcount tracking how many owners reference this range.

- `refcount == 1`: range has one owner, typically the main tree.
- `refcount == N > 1`: range is shared across `N` owners — the main tree plus `N-1` snapshots.
- No entry: range is free.

#### 6.4.1 Refcount operations

- **allocate**: creates a new entry with refcount = 1.
- **ref**: increments refcount (e.g., when a snapshot shares the range).
- **unref**: decrements refcount. If refcount → 0, the entry is removed from the tree and the range becomes free (after the deferred-free cycle).

Refcount bumps happen at snapshot creation (§8): every range held by the main tree gets a ref bump representing the new snapshot's hold. Snapshot deletion is the reverse.

#### 6.4.2 Refcount storage

32-bit refcount per entry. Max 2^32 - 1 = ~4.3 billion snapshots sharing one range. Practically unlimited (nobody creates 4 billion snapshots of one pool). If a pool somehow approaches the limit, refcount saturation at 2^32 - 2 (reserving 2^32 - 1 as a sentinel) prevents overflow; actual cleanup is manual.

A narrower encoding (varint) would save space but complicates updates. 32 bits is worth the simplicity.

#### 6.4.3 MVCC refcount reads

Readers from snapshot S see refcounts as of commit S. This falls out of the tree-is-COW invariant: reader traverses the allocator tree root that was current at commit S, and sees refcounts that were accurate at that commit.

Refcount queries go through the same MVCC read path as any other tree read (§3.3).

### 6.5 Bootstrap pool: no recursion

The chicken-and-egg: allocator-tree updates need blocks allocated; allocating those blocks needs to be recorded in the allocator, which needs more blocks. Infinite regress.

**Resolution**: a **bootstrap pool** on each device, reserved at pool creation, managed by a simple bitmap. Allocator-tree nodes live exclusively in the bootstrap pool. They never appear in the allocator tree itself — so no recursion.

#### 6.5.1 Bootstrap pool placement

Per device:

```
  ┌─────────────┐ byte 0
  │   Label 0   │  256 KiB
  ├─────────────┤
  │   Label 1   │  256 KiB  (labels continue at 1 MiB boundary)
  ├─────────────┤ byte 1048576 = 1 MiB
  │ Bootstrap   │  max(64 MiB, dev_size/1024)
  │   pool      │
  ├─────────────┤
  │             │
  │  Data area  │
  │             │
  ├─────────────┤
  │ Labels 2+3  │  at end of device (§5)
  └─────────────┘
```

Bootstrap pool starts at byte 1 MiB (after first two labels). Size: `max(64 MiB, device_size / 1024)`.

- 64 GiB device → 64 MiB bootstrap (larger of 64 MiB min, 64 MiB from 1/1024 × 64 GiB).
- 1 TiB device → 1 GiB bootstrap (1/1024 × 1 TiB).
- 100 TiB device → 100 GiB bootstrap.

0.1% of device capacity is the sizing target. Generous for typical fragmentation; bounded for the worst case.

#### 6.5.2 Bootstrap pool bitmap

First block (4 KiB) of the bootstrap pool is the allocation bitmap. 4 KiB = 32 Ki bits = 32768 allocation tracking bits. At 128-KiB allocator-tree-node granularity (32 blocks per node), the bitmap covers `32768 × 32 × 4 KiB = 4 GiB` of bootstrap pool. For larger bootstrap pools, we use multiple bitmap blocks in a prefix area.

Bitmap bit = 1 → allocated. Bit = 0 → free.

Updating the bitmap:
1. Allocator needs a new tree node.
2. Scan bitmap for a free 32-block aligned run.
3. Flip bits to "allocated."
4. Rewrite the bitmap block (COW — write to a new bootstrap location, update the bootstrap-pool header with the new bitmap location).

The bitmap itself is COW — every bitmap update produces a new bitmap block. The bootstrap-pool header (a tiny structure at the start of the bootstrap pool) points at the current bitmap. Two-slot header (ping-pong) for torn-write safety; csum per bitmap.

#### 6.5.3 Bootstrap pool exhaustion

If the bootstrap pool fills up (rare; we size generously), allocation fails with `ENOSPC`. Recovery options:

- Admin-triggered `pool rebalance` consolidates the allocator tree, freeing bootstrap blocks.
- Admin-triggered bootstrap pool growth (requires extending the reserved region and rewriting the bootstrap header; offline operation).

Monitoring: `/ctl/.../pool/bootstrap-usage` reports utilization per device. Alert when usage exceeds 80%.

#### 6.5.4 Why not "allocator tree in main tree's keyspace"

Alternative: put allocator entries in the main Bε-tree under a dedicated keyspace (e.g., `STM_KEY_ALLOC`). No bootstrap pool needed — everything flows through the main tree.

Rejected because:
- Main tree writes allocate new tree nodes. Those allocations would produce STM_KEY_ALLOC entries. Tree writes recurse through the allocator keyspace. Chicken-and-egg reappears.
- Mixing user-data keys and allocator metadata in the same tree complicates concurrent-access reasoning: a tree flush touches both simultaneously.
- Separate allocator trees per device align with our multi-device architecture; "one big tree with everything" doesn't.

Bootstrap pool is the right primitive. It's what ZFS uses (metaslab spacemaps are per-metaslab, outside the main dataset namespace). We're following a well-understood pattern.

### 6.6 In-RAM representation (succinct)

Every allocator tree is mirrored in RAM as a succinct bitmap + xor filter, for O(1) allocation queries.

#### 6.6.1 Bitmap encoding

Per device, we maintain a bitmap where bit `i` = 1 iff block `i` is allocated.

Naive flat bitmap: 1 bit per block. For a 1 TiB device (256M blocks), that's 32 MiB of RAM. Bad.

**Chosen encoding**: **SDArray** (Sparse Density Array; Okanohara & Sadakane 2007). Represents a bitmap of `n` bits with `m` set bits in `m × (log(n/m) + O(1))` bits total — approaches the information-theoretic minimum.

For a 1 TiB device with 50% allocation density (128M set bits): `128M × (log(256M / 128M) + O(1)) = 128M × (1 + c) bits ≈ 20 MiB` — better than flat but not dramatic.

For a *sparsely-allocated* device (say 10% density = 25M set bits): `25M × (log(10) + c) × bits ≈ 10 MiB` — clear win.

For a *highly-allocated* device (90% density = 230M set bits): `230M × (log(1.1) + c) bits ≈ 35 MiB` — slightly *worse* than flat, because SDArray does better on sparse data.

**Hybrid encoding** (committed): below 50% density use SDArray on set bits; above 50% use SDArray on *gaps* (free bits). Takes the best of both.

For typical usage (~50% density), effective RAM ~20 MiB per TiB. Add `~1 MiB` for xor filter (§6.6.2). Total: ~21 MiB per TiB.

This is better than v1's ~32 MiB per TiB (flat uint32 refcount array), but *not* 1 MiB per TiB as VISION §4.6 targets. Let me update the target honestly: **target 25 MiB per TiB** at v2.0, with a path to single-digit MiB/TiB via wavelet-tree refinements post-v2.0.

The VISION target of 1 MiB/TiB was aspirational; without compressing the refcount per range as well (a wavelet tree over the refcount values), we can't get there. Wavelet tree is a refinement for post-v2.0.

#### 6.6.2 xor filter

Negative lookups ("is paddr X allocated?") are common — e.g., during consistency checks. Querying the SDArray for a negative lookup takes O(log n); an xor filter (Graf & Lemire 2020) answers in O(1).

- ~9 bits per item, <1% false-positive rate.
- For 1 TiB device with 256M blocks: ~300 MiB.

Wait, that's too much. The xor filter should be over *allocated ranges*, not blocks.

For 10⁶ allocated ranges: 10⁶ × 9 bits ≈ 1 MiB. That's reasonable.

Correcting the target: **xor filter over ranges, SDArray over the per-block bitmap**.

Xor filter answers: "does paddr X land in any allocated range?" — O(1). If yes, confirm via SDArray + tree.

#### 6.6.3 Wavelet tree (post-v2.0)

Wavelet trees (Grossi et al. 2003) represent a sequence of values compactly with O(1) rank/select queries. Could encode the refcount-per-range sequence, further shrinking RAM.

Not committing for v2.0; SDArray + xor filter is sufficient to meet the "beats ZFS dramatically" bar. Wavelet tree is a v2.1 optimization.

#### 6.6.4 Cache

W-TinyLFU cache for recently-accessed allocator-tree nodes. Default 64 MiB cache; configurable via pool property.

Cache serves the "walk the tree to confirm/update" workload. In-RAM bitmap answers allocation queries without tree traversal; cache smooths the writes that update the tree.

### 6.7 Allocation strategy

#### 6.7.1 Placement policy (§4.9 coordination)

The allocator is given a request with parameters:
- `length`: number of blocks.
- `class_preference`: SSD / HDD / PMEM / ZNS / any.
- `redundancy_profile`: mirror(n) / rs(k,p) / lrc(k,l,g).
- `hint`: optional paddr suggesting locality.

Placement algorithm:
1. Narrow candidate devices by class preference + role (exclude SPARE, CACHE, LOG unless requested).
2. Narrow further by redundancy profile (need ≥ N devices, all online).
3. Select device(s) based on the allocator's placement scorer (§6.7.2).

#### 6.7.2 Device placement scorer

Weights combining:
- **Free space**: prefer devices with more free space (rebalance pressure).
- **Locality**: if hint is given, prefer same-device for the hinted allocation.
- **Recent writes**: prefer writing to the same devices as recent allocations (reduces head-of-line blocking).
- **Class match**: prefer devices whose class matches request.

Scoring function:

```
score(device) = w_free × free_ratio(device)
              + w_local × locality_bonus(device, hint)
              + w_recent × recency(device)
              + w_class × class_match(device, class)
```

Weights default to `(0.5, 0.3, 0.1, 0.1)`. Top-scored devices win.

#### 6.7.3 Roving hint (within-device)

For each device, maintain a roving hint: "where was the last allocation?". New allocation starts scanning from there, wrapping around if needed.

- Allocations tend to be sequential on writes, so starts from the last-allocated location often succeeds with first-fit.
- Wraparound at end-of-device; the hint stays bounded.
- After free, the hint doesn't reset — we *don't* want to immediately reallocate a just-freed block (undermines snapshot isolation if the deferred-free hasn't cycled).

#### 6.7.4 Zone-based allocation

Logical zones of 16 MiB (configurable per pool at creation; hereafter fixed). Each allocation request rounds up to the block size but *not* to the zone size — a single allocation can span zones.

What zones give us:
- **Fragmentation concentration**: free fragments cluster within zones, making rebalance's job easier (skip mostly-allocated zones, compact mostly-free zones).
- **Zoned-storage alignment**: on ZNS NVMe, our logical zones map to device zones.
- **Extent locality**: sequential extents within the same file tend to land in the same zone, improving read locality.

Zone assignment is policy-driven: allocator prefers zones that are already partially allocated (to fill them up before starting new zones), unless that would cross a class boundary.

### 6.8 Free and deferred-free

Freeing a block doesn't make it immediately reusable. Sequence:

1. `free(range)` in user code.
2. Allocator marks the range as PENDING in the in-RAM bitmap (cannot be reused).
3. At commit time, the range's tree entry is removed (refcount reached 0 → delete).
4. After the commit's Phase 3 durability landed (§5.6), PENDING → truly free.
5. Next allocation can reuse.

The PENDING gap ensures that a block freed in commit `G` isn't reallocated to a different owner in commit `G+1` until `G`'s durability is confirmed. This prevents the "reallocated-and-written before freeing-commit was durable" race that corrupts on crash.

This is the same mechanism v1 used (`REFCOUNT_PENDING` sentinel). Carries forward.

### 6.9 CAS cold tier allocator

The cold tier (§6.11 of NOVEL #3) uses a different allocation scheme: content-addressed, not paddr-addressed.

#### 6.9.1 CAS index

A Bε-tree keyed by content hash:

- **Key**: `u256 BLAKE3-256 hash` of the chunk's content.
- **Value**: `struct stm_cas_entry { stm_paddr_t paddr; u32 refcount; u32 length_blocks; }` — 16 bytes.

Chunk is addressed by content. Lookup: "do we have content X?" — hash the content, query the index.

Refcount tracks how many extents (across all datasets, all snapshots) reference this chunk. When refcount → 0, the chunk's backing blocks can be freed.

#### 6.9.2 CAS write path

1. Extent is identified as cold (via migration policy from tiering model, NOVEL #6).
2. Content is chunked via FastCDC (NOVEL #3), variable-sized boundaries via rolling hash.
3. For each chunk, compute BLAKE3-256.
4. Query CAS index:
    - **Hit**: chunk already exists. Just bump the refcount. (Automatic dedup.)
    - **Miss**: allocate paddrs (via the hot allocator, onto designated cold-tier devices), write chunk, insert into CAS index.
5. Build a cold-extent record that references the chunks by hash, not paddr.

#### 6.9.3 CAS garbage collection

When a cold extent is dereferenced (file deleted, snapshot deleted), its chunk references are decremented. Chunks with refcount → 0 are reclaimed:

1. Their CAS-index entries are removed.
2. Their paddrs are freed in the hot allocator (back to the pool's free space).

GC is incremental: dereferencing an extent produces a list of chunks to check; we don't traverse the whole CAS index. Background scrub periodically verifies "every CAS entry has at least one extent referencing it."

#### 6.9.4 CAS chunk sizing

FastCDC parameters:
- Target average chunk size: 8 MiB (default; configurable).
- Minimum: 1 MiB.
- Maximum: 64 MiB.

8 MiB strikes a balance: large enough that per-chunk overhead (hash + index entry) is negligible; small enough that shift-resistance wins on typical data (VM images, archives).

Parameters configurable per dataset: a dataset with many small files might use avg 1 MiB; an archive of large video files might use avg 32 MiB.

### 6.10 Mount-time reconstruction

On mount:

1. Read uberblock (§5).
2. Load allocator-roots object from `ub_alloc_root`.
3. For each device, walk its allocator tree → build in-RAM bitmap + xor filter.
4. Load CAS index root → build in-RAM CAS xor filter.

Walking each device's allocator tree is O(tree size) = O(allocated ranges). For a pool with 100 devices × 10⁶ ranges each = 10⁸ walks total. At SSD speeds (100k ranges/s walk), that's ~1000 seconds = 16 minutes.

*Optimization*: parallelize across devices. 100 devices in parallel → ~10 seconds. Scales well.

Mount time target (VISION §4): sub-minute for 1 TiB pool, minutes for 100 TiB. Achievable with this design.

### 6.11 Interactions with other subsystems

- **§3 Concurrency**: allocator ops participate in the MVCC reader/writer protocol. Alloc/free are writes; they append to the in-memory alloc log and take effect on commit. Snapshot allocator state is preserved via COW of the allocator tree.
- **§4 Storage pool**: allocator knows about device_id, class, role. Stripe-granularity allocation for redundant profiles.
- **§5 SB / quorum**: allocator roots persisted in the uberblock via the allocator-roots object.
- **§7 Crypto + integrity**: allocator-tree nodes themselves are metadata → Merkle-covered, AEAD-encrypted. Bootstrap pool bitmap is also metadata.
- **§8 Namespace**: per-dataset redundancy profile is respected by allocator. Snapshot creation/deletion triggers refcount ops across many entries.
- **§9 Block device**: allocator issues writes to the block layer; block layer handles striping.

### 6.12 Open questions

- **Refcount width**: 32 bits is 4B max snapshots. Realistic ceiling. Narrower varint saves space but complicates updates. Staying with 32 bits.
- **Zone size**: 16 MiB default. Tune after workload benchmarks.
- **Bootstrap pool growth**: fixed at pool creation. Growth is offline-only operation. Acceptable given generous initial sizing.
- **In-RAM target**: settled at ~25 MiB per TiB with SDArray + xor filter over ranges. Wavelet-tree-over-refcount refinement targets 5-10 MiB per TiB post-v2.0.
- **Placement scorer weights**: tune after workload benchmarks. Defaults listed in §6.7.2.
- **CAS chunk size**: 8 MiB default, configurable. Sensitive to workload.
- **CAS GC cadence**: incremental vs periodic. Current lean: incremental on dereference + periodic verification in scrub.

### 6.13 Summary

Key commitments:

1. **Per-device allocator trees** in the Bε-tree family, keyed by `start_block`, valued with `(length, refcount)`.
2. **Bootstrap pool per device** (0.1% of device capacity, min 64 MiB) holds allocator-tree nodes outside the allocator's domain. No recursion.
3. **In-RAM SDArray + xor filter** over allocated ranges. ~25 MiB per TiB at v2.0, path to 5-10 MiB via wavelet-tree post-v2.0.
4. **Stripe-granularity allocation** for redundant profiles. Full-stripe writes only.
5. **Zone-based logical layout**: 16 MiB zones concentrate fragmentation for efficient rebalance.
6. **PENDING deferred-free** carries forward from v1 — blocks freed in commit G aren't reusable until G is durable.
7. **CAS cold tier**: content-addressed index keyed by BLAKE3-256 hash; automatic dedup; FastCDC chunking at 8 MiB avg; incremental GC on dereference.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 7. Cryptography and integrity

**STATUS**: COMMITTED

*(Merged from earlier-draft §9 Integrity + §10 Crypto — they're inseparable. AEAD tags are integrity on encrypted volumes; Merkle covers metadata; per-extent csum covers unencrypted data. Unified treatment here.)*

### 7.1 Goals and non-goals

**Goals**:

- PQ-hybrid wrap keys (ML-KEM-768 + X25519) as the default (NOVEL #2).
- Nonce-misuse-resistant AEAD for data (XChaCha20-SIV or AEGIS-256) (NOVEL #2).
- Per-dataset keys with inheritance and rotation.
- Key material lives in a separate process (key agent, NOVEL #10) — filesystem only sees wrapped keys.
- Merkle-rooted metadata integrity (NOVEL #5): every metadata block's hash is chained to the pool's Merkle root in the uberblock.
- Per-extent data integrity: AEAD tag on encrypted, xxHash3-64 on unencrypted.
- Online scrub with repair from redundancy.
- Tamper-evidence at the whole-pool level: any offline modification to metadata is cryptographically detectable.

**Non-goals**:

- Homomorphic operations on encrypted data (search over ciphertext, etc.). Research-grade; not a filesystem concern.
- Format-preserving encryption. Not needed for our threat model.
- Client-side encryption (app encrypts before writing). Orthogonal to FS-level encryption; stacks fine.
- Full-disk encryption with OPAL/SED hardware offload. That's a layer below; we plug into it rather than duplicate.
- Cross-pool federation of encryption keys. Single-pool key hierarchy only.

### 7.2 Decisions already committed

From earlier docs:

- **PQ-hybrid wrap keys**: X25519 + ML-KEM-768 (VISION §5.2, NOVEL #2).
- **AEAD candidate modes**: XChaCha20-SIV or AEGIS-256 (NOVEL #2).
- **Nonce allocation under End A**: serialized at commit coordinator (§3.7.4).
- **Merkle root via BLAKE3-256 in uberblock** (§5, NOVEL #5).
- **Key agent is a separate process** (NOVEL #10).

Decisions taken in this section:

- **Support both AEAD modes** — AEGIS-256 by default on hardware with AES acceleration (x86-64 + AES-NI, ARMv8 + crypto extensions); XChaCha20-SIV as fallback and as explicit-override option. Chosen at pool creation, for the whole pool (§7.5.3).
- **Three-level logical key hierarchy**: (1) wrap key at agent, (2) dataset key stored wrapped in the key-schema sub-tree, (3) per-object logical key derived from dataset key + AD context. Only (1) and (2) are physical keys; (3) is derivation at encrypt/decrypt time.
- **Key agent named `janus`** (§7.9) — separate process, 9P synthetic FS, one binary, pluggable backends.
- **Key-schema is its own Merkle-chained sub-tree** (§7.7.3) — not inlined in the uberblock. 1192-byte PQ-hybrid wrapped keys don't fit the 512-byte `ub_key_schema` field; a dedicated tree of the engine holds them, its nodes in plaintext and Merkle-covered as every other's are.
- **AD struct layout** extends v1's to multi-device + dataset: see §7.6.
- **Retired-key list** in the sub-tree: old dataset keys kept for reading historical data without forcing re-encryption on rotation.
- **Merkle over ALL metadata**: every metadata block is in the Merkle tree, rooted at the uberblock. Key-schema is the fifth root after main / alloc / snap / cas.
- **Per-extent integrity** (xxHash3 vs AEAD tag) is mode-dependent, carried forward from v1's Phase D #7.
- **Formal models**: `merkle.tla` for hash propagation (landed Phase 4); `key_schema.tla` for rotation atomicity + retired-key retention (lands with P4-4a).

### 7.3 Key hierarchy

Three-level logical structure:

```
┌──────────────────────────────────────────┐
│  Wrap key (W)                             │  lives in key agent
│  ────────────────────                      │  (passphrase-derived / TPM / HSM /
│  Argon2id from passphrase, OR              │   PKCS#11 / YubiKey-backed)
│  TPM-sealed, OR PKCS#11 session key        │
│                                             │
└───────────────┬──────────────────────────┘
                │ wraps
                ▼
┌──────────────────────────────────────────┐
│  Dataset key (D_i)                         │  per-dataset, 32 bytes, whichever
│  ────────────────────                      │   the cipher (§7.5.2).
│  Randomly generated on dataset create.     │
│  Wrapped by W, stored in ub_key_schema     │  Wrapped form: D_i encrypted under W
│  in the uberblock.                         │   + HMAC tag for integrity.
│                                             │
└───────────────┬──────────────────────────┘
                │ + (ino, offset, txg, seq) via AD → derives
                ▼
┌──────────────────────────────────────────┐
│  Per-object key (logical)                  │  not stored; computed at
│  ────────────────────                      │  encrypt/decrypt time.
│  k_obj = AEAD-derive(D_i, AD struct)       │  SIV modes naturally derive
│                                             │  per-object effective keys from
│                                             │  the AD; no separate step needed.
└──────────────────────────────────────────┘
```

#### 7.3.1 Wrap key

- Held in the key agent process only. Never seen by the filesystem.
- Derived from a user passphrase via **Argon2id(salt, params)** (same as v1), or stored in a hardware-backed key slot (TPM 2.0, PKCS#11 HSM, YubiKey via FIDO2, Secure Enclave).
- Multiple wrap keys possible per pool: primary + backup + emergency. The pool tracks which wrap key is current; dataset keys are wrapped by the current wrap key.

#### 7.3.2 Dataset key

- 32-byte symmetric key. AEGIS-256 takes it as it is; XChaCha20-SIV two subkeys derived from it (§7.5.2).
- Randomly generated at dataset creation (CSPRNG: libsodium `randombytes_buf`).
- Wrapped under the wrap key using PQ-hybrid:
  ```
  wrapped_D_i = HPKE-seal(wrap_key_pk, D_i)
  ```
  Where HPKE (RFC 9180) is instantiated with the hybrid KEM: X25519 || ML-KEM-768, plus XChaCha20-Poly1305 AEAD for the wrapping. Wrapped form is ~1192 bytes per key (32-byte dek + 1160-byte overhead).
- Stored in the **key-schema sub-tree** (§7.7.3), rooted from `ub_key_schema`. The tree holds about 160 000 keys over every dataset and its rotations; the 512-byte uberblock field itself only holds a header + bptr to the tree root.
- Key rotation generates a new D_i, marks the old as "retired" (§7.7).

#### 7.3.3 Per-object logical key

Not physically stored. When encrypting or decrypting, the SIV construction treats the combination `(D_i, AD struct)` as the effective keying context. Two writes with different AD structs effectively use different "keys" from the attacker's perspective, even though the same physical D_i is input to the algorithm.

This means the AD is load-bearing for security — changing AD fields changes the effective key. Subverting the AD (e.g., swapping an extent's AD at read time) breaks decryption. This is by design.

#### 7.3.4 PQ-hybrid wrapping details

The wrap operation:

```
// Hybrid public key: concatenation of X25519 + ML-KEM-768 public keys.
// Stored in the key agent; exposed to pool at wrap time.
wrap_pk = X25519_pk || MLKEM_pk        (32 + 1184 = 1216 bytes)
wrap_sk = X25519_sk || MLKEM_sk

// Wrap:
ephemeral_sk = X25519_keygen()
ss1 = X25519_DH(ephemeral_sk.x25519, wrap_pk.x25519)  // 32 bytes
ct2, ss2 = ML-KEM-768.encap(wrap_pk.mlkem)           // ct2 = 1088 bytes, ss2 = 32 bytes
ss = HKDF-SHA256(ss1 || ss2, "stratum-wrap-v1")      // 32 bytes combined

// Encrypt dataset key under the combined shared secret
wrapped_D_i = XChaCha20-Poly1305(ss, nonce=0, D_i) || ephemeral_pk.x25519 || ct2

// Stored in uberblock: wrapped_D_i (~1152 bytes per dataset)
```

Security properties:
- X25519 broken but ML-KEM unbroken → still secure (ss2 protects).
- ML-KEM broken but X25519 unbroken → still secure (ss1 protects).
- Both broken → compromised (same for any hybrid).

This is NIST's recommended hybrid pattern post-FIPS 203 (2024).

### 7.4 Nonce construction and uniqueness

Both ciphers are given the same 32 bytes: AEGIS-256 takes them all as its nonce, XChaCha20-SIV all of them into its MAC and the last 8 into its cipher's 24-byte nonce (§7.5.2).

#### 7.4.1 Nonce layout

```
Bytes 0..7:  paddr (16-bit device_id | 48-bit offset)
Bytes 8..15: txg (64-bit transaction group number)
Bytes 16..19: seq_in_txg (32-bit sequence within this txg)
Bytes 20..23: 0 (reserved for future use)
Bytes 24..31: 0 (padded with pool_uuid high bits)
```

For AEGIS-256's extra 8 bytes, we pack the pool UUID's high 64 bits. This means: even if two pools somehow shared a key (they shouldn't, but defense in depth), nonces differ by pool.

As built, bytes 16 to 31 are the pool's UUID, and a data write's sequence number is XORed into the last eight: 48 bits, counted from one while the pool is open and not per txg, and kept in the extent's record. A metadata node and a cold chunk have none. So a data write's nonce does not rest on when its address is handed out again, and the blocks of a write that a device refused are free at once (reference/01, "Nonce construction"; `data_nonce.tla`).

#### 7.4.2 Uniqueness argument

(paddr, txg) is unique because:
- paddr uniquely identifies a physical location (§4.4).
- txg is monotonic and global per pool.
- The same paddr can be reused across txgs (COW reclaim), but only with a different txg.

(paddr, txg, seq_in_txg) adds granularity within a single txg:
- Multiple blocks can be written to different paddrs within one txg.
- seq_in_txg starts at 0, increments per allocation within the txg.
- Assigned by the commit coordinator under End A (§3.7.4); single writer, trivially unique.

The TLA+ spec `docs/specs/nonce.tla` formalizes these claims. Key lemmas:
- `UniquePerTxg`: within a single txg, no two nonces collide.
- `UniqueAcrossTxgs`: across all historical txgs, no two nonces collide — because `txg` is monotonic and part of the nonce.
- `SurvivesCOW`: reassigning paddr in a later txg produces a different nonce than any prior use of that paddr.

#### 7.4.3 Reserved bits

8 bytes (bits 160..191 and 192..255 for AEGIS) are reserved:

- Allows future extension for sub-block addressing, multi-key rotation indices, or additional context without breaking format.
- Enabled via feature flag when needed.

### 7.5 AEAD construction

#### 7.5.1 AEGIS-256 (default on hardware with AES acceleration)

- 32-byte key, 32-byte nonce, 32-byte tag.
- CAESAR portfolio winner for high-performance + robustness (2019).
- ~6–10 GB/s/core on x86-64 + AES-NI + VAES.
- ~1–2 GB/s/core on ARMv8 + crypto extensions.
- On CPUs without hardware AES: 7 MiB/s measured on a Raspberry Pi 400 (Cortex-A72, libsodium 1.0.20, one thread), which nobody can work with; XChaCha20-SIV on such hardware.

Standards reference: CAESAR; proposed as ISO/IEC 18033-7.

#### 7.5.2 XChaCha20-SIV (default on hardware without AES acceleration; also explicit-override)

- The pool's or the dataset's 32-byte key `K`, 32-byte nonce `N`, 16-byte tag.
- Two subkeys: `K_MAC || K_ENC = HKDF-Expand-SHA256(K, "stratum-seal-xchacha20-siv-v1", 64)`. No key serves two ciphers, nor the MAC and the cipher both.
- `N' = N[16:32] || N[0:16]`, so that the block's generation is the last eight bytes. `TAG = BLAKE3-keyed(K_MAC, N' || le64(|AD|) || AD || le64(|PT|) || PT)[0:16]`, `CT = XChaCha20(K_ENC, TAG || N'[24:32], PT)`. A synthetic IV in the manner of RFC 5297, of our own making and not a published standard.
- What 16 bytes of tag bound: a forged block passes with probability 2^-128 a try. Two blocks share a key stream only if they are of one generation and one key and their tags are the same by chance: about q²/2^129 for q blocks sealed in one generation, 2^-49 for 2^40 of them.
- Nonce-misuse resistant: if a nonce accidentally repeats, an attacker learns only that two plaintexts were equal. No CPA-break.
- Each byte is read twice, once for the MAC. Measured on the Raspberry Pi 400: 130 MiB/s for a 16 KiB node, keyed BLAKE3 339 of its own and XChaCha20 212 (with HMAC-SHA256, 120 of its own, it was 77); on an Apple M2 about 380 MiB/s. The same on every CPU, with or without AES.
- Atop BLAKE3's library, which the tree has for its hashes, and libsodium's XChaCha20 (`src/crypto/aead_xchacha20_siv.c`, `seal.c`).

#### 7.5.3 Mode selection

At pool creation, for good: AEGIS-256 if the machine that makes the pool has AES instructions (AES-NI on x86, the crypto extensions on ARM), XChaCha20-SIV otherwise, or what `stratum-mkfs --cipher` names. An image made on one machine to run on another should be told: an AEGIS-256 pool runs some eighteen times slower than need be on a CPU without AES.

The mode is one byte of the uberblock, `ub_cipher`, the same for every device and every commit: 1 for AEGIS-256, 3 for XChaCha20-SIV. A construction keeps its number, so a change to one takes a new number; 2 was XChaCha20-SIV with HMAC-SHA256 for its MAC, and is refused. All of the pool is sealed in it: metadata nodes, extents, CAS chunks. The key schema, which must be read before there is a key, is the one tree that is not sealed (§7.7.3). A mount refuses a mode it does not know (`STM_ENOTSUPPORTED`) and none (`STM_ECORRUPT`); a byte that was changed to the other mode opens nothing, since the two never share a key. A change of mode is a new pool and a send: a stream carries plaintext records, and the receiving pool seals them in its own (§11).

Not built: a dataset with a mode of its own (`dataset set encryption=...`).

#### 7.5.4 Ciphertext layout on disk

For a block of N bytes plaintext:
```
[ciphertext: N bytes] [tag: 32 bytes with AEGIS-256, 16 with XChaCha20-SIV]
```

An extent of N bytes takes `N + tag` rounded up to 4 KiB; the tag's length is the pool's, the same for each. A metadata node keeps its own size: 32 bytes at its end are the tag's, and what XChaCha20-SIV leaves of them is zero, which a reader checks, so a node has one form on the disk.

### 7.6 Associated data

AD binds ciphertext to its context. A ciphertext encrypted with AD X cannot be decrypted with AD Y — the AEAD tag fails.

#### 7.6.1 Data-extent AD

```c
struct stm_ad_extent {
    le32    magic;          // STM_AD_MAGIC_EXTENT = 'EXTD'
    le32    version;        // 1
    le64    pool_uuid[2];   // pool UUID (16 bytes)
    le64    dataset_id;     // dataset within pool (8 bytes)
    le64    ino;            // inode number (8 bytes)
    le64    offset;         // byte offset within file (8 bytes)
    le64    content_kind;   // 0 = file data, 1 = xattr, 2 = inline, ...
};  // 56 bytes total
```

Extends v1's `stm_ad_extent` (16 bytes) to include pool UUID and dataset ID. A ciphertext written in pool A, dataset X, cannot be smuggled into pool B — different `pool_uuid` in AD → decrypt fails.

#### 7.6.2 Metadata-node AD

```c
struct stm_ad_node {
    le32    magic;          // STM_AD_MAGIC_NODE = 'BTND'
    le32    version;        // 1
    le64    pool_uuid[2];   // pool UUID
    le32    tree_id;        // main / allocator[dev_id] / snap / cas_index
    le32    node_level;     // 0 = leaf, >0 = internal at that level
    le64    dataset_id;     // dataset (0 for pool-level trees)
    le64    reserved;
};  // 56 bytes total
```

Node swap attacks (a ciphertext smuggled from one tree to another) are detected by `tree_id` mismatch; attacks across datasets detected by `dataset_id` mismatch; attacks across pools detected by `pool_uuid`.

#### 7.6.3 CAS-entry AD

```c
struct stm_ad_cas {
    le32    magic;          // STM_AD_MAGIC_CAS = 'CASE'
    le32    version;        // 1
    le64    pool_uuid[2];   // pool UUID
    le64    content_hash[4]; // BLAKE3-256 of plaintext content (32 bytes)
};  // 56 bytes total
```

CAS chunks are keyed by content hash. AD binds ciphertext to its content hash — an attacker can't substitute a chunk for another without breaking AEAD.

### 7.7 Key rotation

Two kinds of rotation, independent:

#### 7.7.1 Wrap-key rotation

The wrap key W changes (user changes passphrase, HSM key rotation policy, etc.).

Procedure:
1. Key agent generates new W' (or derives from new passphrase).
2. FS iterates over `ub_key_schema`: for each wrapped dataset key, unwrap with W, re-wrap with W'.
3. Updated `ub_key_schema` committed in next txg.

Wrap-key rotation does not re-encrypt data. It only re-wraps the dataset keys. Fast: O(number of datasets), typically seconds.

#### 7.7.2 Dataset-key rotation

A dataset's key D_i changes.

Procedure:
1. FS requests agent to generate new D_i' and wrap under W. Agent returns `wrapped_D_i'`.
2. FS commits both old and new keys: old marked `RETIRED`, new marked `CURRENT`.
3. New writes use D_i'. Old data is readable via D_i (retired keys are still unwrap-able).
4. Optional: FS can run a background "re-encrypt with new key" pass, eventually retiring D_i entirely.

Retired keys stay in `ub_key_schema` indefinitely unless explicitly pruned. They're cheap to store (few KB each).

#### 7.7.3 Key-schema sub-tree

Wrapped PQ-hybrid keys are ~1192 bytes each, which is too large to store directly in the 512-byte `ub_key_schema` field. The schema lives in its own B-tree, rooted from the uberblock.

`ub_key_schema` (512 bytes) is a header + bptr:

```
[schema_magic:   4 bytes = 'TSCH']
[schema_version: 4 bytes]          // 3
[schema_flags:   8 bytes]          // zero today
[schema_root:   64 bytes stm_bptr] // paddr + kind + bp_csum of the sub-tree root
[schema_root_gen: 8 bytes]
[reserved:     424 bytes]
```

**Key-schema tree**:

- An image of the schema in memory (`tree_image.h`, §6.3), a tree of the engine as the allocator's is, in the engine's plain form (no AEGIS-256 wrapping; see "Node-level confidentiality" below).
- Key: 16-byte composite `(be64 dataset_id, be64 key_id)`, big-endian so that byte order is numeric order. `key_id` monotonically increases per dataset; rotation inserts a new `(dataset_id, key_id+1)` entry and marks the previous one retired via a state byte in the value.
- Value: `state(1) || flags(1) || wrapper(1) || corvus_path_len(1) || reserved(4) || corvus_path(0..255) || wrapped_key(~1192 bytes)`. `state ∈ {CURRENT, RETIRED, PRUNING}`; `CURRENT` entries are the active encryption key for new writes; `RETIRED` entries remain unwrappable for reading historical data; `PRUNING` marks a retired key undergoing re-encryption-sweep before deletion.
- Scale: 13 wrapped keys to a 16 KiB node (1224 bytes each: an 8-byte entry header, a 16-byte key, a 1200-byte value), as many nodes as the keys need, and no limit of its own. A commit writes the nodes whose entries changed.

**Merkle integration**: the key-schema root's `bp_csum` is the fifth input to `ub_merkle_root` (§7.11.3). Tamper on any wrapped key → mount-time Merkle check fails.

**Node-level confidentiality**: the sub-tree nodes themselves are **plaintext** (not AEAD-encrypted). Applying node-level AEAD here would be either impossible (circular — the metadata key the schema stores would need to encrypt the schema that stores it) or confidentiality-null (any publicly-derivable key gives no meaningful secrecy while incurring the cost of an extra AEAD primitive). The sensitive bytes — the wrapped dataset keys themselves — are *already* encrypted under the wrap key inside each entry, so the schema tree leaks only structural information (dataset IDs, key IDs, rotation states) to an attacker with raw disk access. Plaintext is a mode the module asks for by name (`stm_btree_crypt_ctx.plain`), never what a missing key comes to. Integrity is provided by BLAKE3 over the node's encoding, the `bp_csum` recorded in the parent / uberblock — making the Merkle chain continuous from `ub_merkle_root` through the schema tree to every wrapped-key byte.

**Rotation semantics** (formalised in `key_schema.tla`):

1. FS requests new wrapped `D_i'` from the agent.
2. Insert `(dataset_id, key_id+1, CURRENT)` into the sub-tree; update the existing `(dataset_id, key_id, CURRENT)` entry to `RETIRED`. Single commit — atomic via the regular commit protocol.
3. Background re-encrypt sweep (optional) walks extents referencing `key_id`, rewrites them under `key_id+1`, then transitions `key_id` to `PRUNING` and eventually deletes the entry.

**Multi-device durability** (Phase 5): the sub-tree's root paddr is on a single device, but the key schema is pool-scoped — each device's uberblock points to the same tree. Redundancy comes from whole-device mirroring; if the device holding the key-schema tree fails, the pool recovers from a mirror. Treating key material as pool-level (not device-level) metadata simplifies the consistency story.

**Format versioning**: the `schema_version` field in the header governs the tree's form and the wrapped-key format. A mount refuses every version but its own with `STM_EBADVERSION`; 1 and 2 were trees of 128 KiB nodes, before `STM_UB_VERSION` 38. Introducing a new wrap suite (post-PQ-hybrid) is a version bump on `schema_version`, not on `STM_UB_VERSION` — key rotation to the new suite is the upgrade path.

### 7.8 Per-dataset encryption inheritance

At dataset creation, the new dataset can:

- **Inherit parent's encryption** (default): use the same dataset key as the parent. Simplest; data written in child is readable by anyone with parent's key.
- **Independent encryption**: generate a new D_i for the child. Parent's key cannot decrypt child's data.
- **Unencrypted child of encrypted parent**: allowed. Child's data is plaintext.
- **Encrypted child of unencrypted parent**: allowed. Child has its own key, parent is plaintext.

The `encryption` property is set at dataset creation and cannot be changed afterward without re-encryption (expensive, not automatic).

`inherit` vs `independent` is the subtle distinction. In the inherit case, the child's entry in `ub_key_schema` is an *alias* pointing at the parent's key rather than its own wrapped key. This matters for key rotation: rotating the parent rotates the inherit-aliased children atomically.

### 7.9 Janus — the key-agent daemon

The filesystem and the key agent are separate processes. The agent binary is named **`janus`** — two-faced, presenting 9P to the filesystem on one side and a pluggable backend interface (passphrase / TPM / PKCS#11 / YubiKey) on the other. They communicate via a 9P connection on a Unix socket at `/var/run/janus.sock` (path configurable; default uses the system's run directory).

Why 9P? We already implement 9P for client access; reusing it for the agent avoids a bespoke RPC. Janus exposes a small synthetic filesystem with keyed operations.

Why a separate binary? Crashes in the FS should not leak key material; crashes in janus should not corrupt the FS. The process boundary is a security boundary — `SO_PEERCRED` + capability tokens mediate access (§7.9.2).

#### 7.9.1 Janus synthetic FS

```
/janus/
├── pools/
│   └── <pool_uuid>/
│       ├── wrap-key-info        (read: describes current wrap key backend)
│       ├── datasets/
│       │   └── <dataset_id>/
│       │       ├── wrapped-key   (read: current wrapped key; write: update
│       │       │                   with a new wrapped key as part of rotation)
│       │       └── unwrap        (write: a challenge; read: the unwrap result
│       │                          after janus performs its backend op)
│       └── rotate-wrap           (write: trigger wrap-key rotation)
└── backends/
    ├── passphrase/               (admin-configurable)
    ├── tpm/
    ├── yubikey/
    └── pkcs11/
```

FS-side ops:
- Unwrap a dataset key: `cat /janus/pools/P/datasets/D/unwrap` (with context in a file write operation).
- Rotate wrap key: `echo command > /janus/pools/P/rotate-wrap`.

Janus logs every op to `/janus/audit-log`, which is append-only and human-readable.

#### 7.9.2 Authentication between FS and janus

Unix socket permissions + optional capability token. FS must be running as a UID authorized to talk to janus; janus checks socket peer credentials via `SO_PEERCRED` on Linux.

Token mode (alternative): at pool-open time, FS obtains a short-lived capability token from janus (via backend auth); subsequent ops present this token. Token expires on janus restart or after a timeout.

#### 7.9.3 Janus backends

- **`passphrase`**: interactive passphrase input via a pipe or tty. For laptops and personal use.
- **`tpm`**: TPM 2.0 sealed object. Uses `tpm2-tss` library. Binds key to platform state (PCR registers).
- **`pkcs11`**: standard cryptographic token interface. For enterprise HSMs, Nitrokey, and cloud KMS proxies.
- **`yubikey`**: FIDO2/hmac-secret challenge-response. Touch-to-decrypt UX.
- **`file`**: raw key file (for automation; discouraged; for containers).

Each backend is a module; janus selects based on configuration.

### 7.10 Encrypted send and recv

Stratum send/recv (defined in §8) can operate in two modes:

- **Decrypted send**: sender decrypts locally, sends plaintext over (secure) channel. Receiver re-encrypts with its own key. Used when target is trusted but has different encryption policy.
- **Raw send**: sender transmits ciphertext + wrapped keys directly. Receiver stores as-is without decrypting. Target decrypts only when reading; requires target to have the wrap key out of band.

Raw send is the ZFS pattern. Enabled via `stratum send --raw ...`. The wire format includes the wrapped dataset key; the receiver installs it into its own uberblock.

Security: raw send allows backup to untrusted storage without exposing plaintext. Wrap key never traverses the wire.

### 7.11 Merkle root and hash placement

Every metadata block carries its own hash; the hash chain ends at the uberblock's `ub_merkle_root`.

#### 7.11.1 Node hash definition

For a Bε-tree node at level L:
```
node_hash = BLAKE3-256(
    node_encoding_bytes ||            // the node's serialized form (pre-encrypt)
    child_hash[0] || child_hash[1] || ... || child_hash[n]   // for internal nodes
)
```

For leaves, the concatenation is just the encoding bytes (no children).

For internal nodes, child hashes are appended in key-order.

For allocator-tree nodes, snap-tree nodes, CAS-index nodes: same pattern, different node encoding.

#### 7.11.2 Per-extent data

Data extents carry their integrity differently:

- **Encrypted extent**: AEAD tag is the integrity proof. The tag is included in the extent record's stored bytes (§11). No separate Merkle entry.
- **Unencrypted extent**: xxHash3-64 of on-disk bytes stored in the extent record (`se_xxh`, from v1 Phase D #7).

Extent integrity is verified at the per-extent level, not as part of the Merkle tree. The Merkle tree covers the metadata (the extent record itself), not the extent's content — except transitively via AEAD tag / xxHash.

The metadata containing the extent record IS Merkle-covered. So: offline edit to an extent's `se_paddr` or `se_xxh` value is detected by the Merkle tree; offline edit to the extent's content (at paddr) is detected by the tag/hash comparison against the metadata's claimed value.

#### 7.11.3 Pool Merkle root

```
pool_merkle_root = BLAKE3-256(
    main_tree_root_hash ||
    allocator_roots_object_hash ||
    snap_tree_root_hash ||
    cas_index_root_hash ||
    key_schema_root_hash ||    // §7.7.3 — wrapped keys sub-tree root
    ub_merkle_root_salt        // 32 bytes random; stored in uberblock
)
```

The root salt is a per-pool random value set at pool creation. Prevents certain precomputation attacks. Stored in the uberblock (`ub_merkle_root_salt`, carved from `ub_reserved`).

The key-schema root joins the other first-class subsystems as a fifth Merkle input. Any tamper on a wrapped key in the sub-tree propagates into `pool_merkle_root` exactly as tamper on a main-tree node does — no special-casing. Unpopulated roots contribute 32 zero bytes (e.g., CAS-index in Phase 4 before the CAS tier lands).

### 7.12 Hash update protocol

During commit (§3.7.3 Phase 2):

1. For each dirty node (node with a non-empty delta chain or modified content):
   a. Consolidate delta chain → fresh base node.
   b. Encode → compute `node_hash` = BLAKE3(encoding || child_hashes).
   c. Encrypt (if applicable) using the computed hash as part of integrity.
   d. Write to disk.
2. Propagate hash change up the tree:
   a. Parent of a dirty node is also dirty (its child_hash changed).
   b. Parent's hash must be recomputed.
   c. Continue up to the tree root.
3. Tree root's hash → stored in the uberblock's `ub_main_root` / `ub_alloc_root` etc.
4. Pool Merkle root computed from all tree roots + salt.
5. Committed in the new uberblock.

Incremental: only dirty subtrees are re-hashed. Commit work is O(dirty paths to root) = O(dirty × log N).

### 7.13 Verification paths

Three verification modes, different tradeoffs:

#### 7.13.1 Mount-time full verify (opt-in)

`stratum mount --verify pool/...`:

- Walk all metadata, verify every hash from leaves up to `ub_merkle_root`.
- Walk all extents, verify AEAD tag / xxHash.
- Report any discrepancy.
- Slow: proportional to metadata + data. For 100 TiB pool: minutes to tens of minutes on NVMe.

Used when:
- Administrator suspects tampering.
- After a hardware event (drive replacement, RAID controller issue).
- First mount of a pool imported from untrusted storage.

#### 7.13.2 On-read verification (default)

Every read verifies the Merkle path from the leaf being read up to the tree root:

- Read a leaf.
- Verify leaf's hash matches what parent says.
- Verify parent's hash matches grandparent's record.
- ... up to the tree root.
- Tree root verified against uberblock (cached at mount).

Cost: O(log N) hash computations per read. At ~1 GB/s BLAKE3 throughput and 5-level tree, overhead is microseconds per read.

Default behavior for all reads.

#### 7.13.3 Background scrub

Continuous low-priority walk verifying everything:

- Walk metadata: verify every Merkle chain.
- Walk extents: verify every tag / hash.
- Report discrepancies to error log; auto-repair if possible (§7.15).

Default schedule: weekly, at low IO priority.

### 7.14 Scrub

#### 7.14.1 Scrub state machine

- `IDLE`: no scrub running.
- `RUNNING`: scrub in progress; progress tracked per device.
- `PAUSED`: scrub stopped by user; state preserved for resume.
- `COMPLETED`: last scrub finished; results summary available.

Persisted across mounts: if a scrub was running when the pool shut down, it resumes on next mount (unless admin clears it).

#### 7.14.2 Scrub scope

Per scrub invocation, admin chooses:
- `full`: all metadata + all extents.
- `metadata-only`: metadata Merkle chains only (fast).
- `dataset <path>`: restricted to one dataset's extents.
- `snapshot <id>`: restricted to one snapshot.
- `last-day`: only data written in the last 24 hours.

Default: `full`.

#### 7.14.3 Scrub priority

- `low` (default): scrub IO is throttled to ~10% of device bandwidth. Never starves foreground.
- `medium`: ~30% bandwidth. For on-demand scrubs when admin wants faster completion.
- `high`: ~80% bandwidth. For emergencies.

Priority settable via `/ctl/.../scrub/priority`.

#### 7.14.4 Progress reporting

`/ctl/.../scrub/progress` reports:
- Total bytes to scrub.
- Bytes scrubbed so far.
- Current device / dataset position.
- ETA.
- Error count (corruption detections).
- Repair count.

### 7.15 Repair from redundancy

When scrub (or on-read) detects corruption:

#### 7.15.1 Repair triggers

Any of:
- Metadata Merkle-chain verification failure.
- Data extent AEAD tag failure or xxHash mismatch.
- Device-reported read error.

#### 7.15.2 Repair paths

Depends on redundancy profile:

- **Mirror(n)**: read from a surviving mirror copy. Verify that copy's integrity. If good, copy to the corrupted device.
- **RS(k, p)**: read k surviving blocks. Reconstruct via Reed-Solomon decode. Write reconstruction to the corrupted device.
- **LRC(k, l, g)**: try local parity group first (faster); fall back to global parity for multi-failure.
- **No redundancy (single-device pool)**: cannot repair. Log corrupt block; return EIO on reads of that block.

#### 7.15.3 Repair verification

After writing the reconstructed block, verify the write with a round-trip read-and-verify. Don't trust a writeback without confirmation.

#### 7.15.4 Repair logging

Every repair is logged to `/ctl/.../repair-log`:

- Timestamp.
- paddr repaired.
- Type of corruption (metadata / data).
- Redundancy source used.
- Verification result.

Admins review the repair log periodically; sustained repair activity on one device suggests imminent hardware failure (warrants replacement).

### 7.16 Unrecoverable corruption

When detection finds corruption and no redundancy is available:

#### 7.16.1 Metadata corruption

Serious. Can mean parts of the tree are unreachable.

- Log the corrupted node's paddr.
- Mark the node in an "unrecoverable metadata" list in the pool's error log.
- Reads that would traverse this node fail with `-EIO`.
- The affected subtree is effectively orphaned; admin may need to rebuild from backups or accept loss of affected files.
- Scrub continues; doesn't halt.

#### 7.16.2 Data corruption

- Log the extent's paddr + owning `(dataset, inode, offset)`.
- Reads of the corrupted range return `-EIO`.
- The file containing the range is partially accessible (other parts fine).
- Admins can:
  - Delete the file (releases the bad block; allocator recovers).
  - Restore from backup (overwrites with good data).
  - Ignore (keep file, accept EIO on affected range).

#### 7.16.3 Self-healing is opt-in

We do NOT auto-fill corrupted blocks with zeros or placeholder data. Surprising the application with silently-wrong data is worse than EIO.

Admin can opt into self-filling via `/ctl/.../error-policy/unrecoverable-action`. Default: `error` (EIO). Alternatives: `zero` (fill with zeros, log loud warning), `delete-file` (unlink file automatically).

### 7.17 Per-extent integrity

Already noted in §7.11.2; restating for completeness:

- **Encrypted extents**: AEAD tag (32 bytes with AEGIS-256, 16 with XChaCha20-SIV) embedded in extent's on-disk bytes. Integrity via AEAD verification at read. The tag is integrity + authenticity (not just a csum).
- **Unencrypted extents**: xxHash3-64 of on-disk bytes, stored in the extent record's `se_xxh` field. Integrity via hash comparison at read.

Both are per-extent, independent of the Merkle tree. The Merkle tree covers the metadata (extent record's paddr, len, xxh fields); the AEAD tag / xxHash covers the extent's content.

### 7.18 Interactions with other subsystems

- **§3 Concurrency**: Merkle hashes are computed at Phase 2 of commit, per dirty node. Nonce assignment is done by the commit coordinator (End A) — trivially unique under serialization.
- **§4 Storage pool**: paddr's device_id is part of the nonce, so cross-device replay isn't possible.
- **§5 SB / quorum**: uberblock stores Merkle root, wrapped dataset keys, per-dataset key schema state. Quorum ensures all devices agree on the Merkle root.
- **§6 Allocator**: allocator-tree nodes are metadata → Merkle-covered. Bootstrap-pool bitmap is metadata → Merkle-covered. CAS index entries are metadata → Merkle-covered.
- **§8 Namespace**: dataset creation generates a dataset key; dataset destroy retires and eventually removes the key.
- **§9 Block device**: block writes and reads are transport-layer; AEAD and Merkle ops live above.
- **§14 Observability**: scrub progress, repair logs, error logs all exposed via `/ctl/`.

### 7.19 Open questions

- **Root salt randomness source**: at pool creation, we pull 32 bytes from `/dev/urandom` (or libsodium `randombytes_buf`). OS-level entropy is assumed sufficient. If this becomes a concern (e.g., containerized environments without good entropy), we could require the key agent to provide the salt.
- **Retired key retention policy**: how long do we keep retired keys around? Until no extent references them (scrub can prove this), then prune. Default: never prune automatically; admin-triggered.
- **Merkle tree fan-out**: we implicitly use the Bε-tree's structure (fan-out ~100 for internal nodes). Alternative: a separate, flatter Merkle tree specifically for integrity. Probably not worth the overhead; using the Bε-tree structure is sufficient.
- **Key agent protocol**: 9P vs bespoke. Committed to 9P for consistency. Bespoke would be marginally simpler but introduces another wire format.
- **Scrub parallelism**: single-threaded scrub is simple; parallel scrub (many devices in parallel) is faster. Default: parallel, one thread per device.
- **Merkle salt per-commit vs per-pool**: a per-commit salt would thwart precomputation attacks more thoroughly, at the cost of changing the Merkle tree entirely on every commit (bad for incremental updates). Current decision: per-pool salt, acceptable tradeoff.

### 7.20 Summary

The cryptography and integrity layer is where Stratum claims its strongest lead positions. Key commitments:

1. **Three-level key hierarchy**: wrap key (agent) → dataset key (wrapped in uberblock) → per-object derivation (from AD).
2. **PQ-hybrid wrap**: X25519 + ML-KEM-768 via HPKE (RFC 9180). Secure against both classical and quantum adversaries.
3. **Authenticated encryption, no nonce used twice**: AEGIS-256 with hardware acceleration, XChaCha20-SIV without. Nonces are unique by construction (§7.4). A bug that repeated one would break AEGIS-256's secrecy for those blocks; XChaCha20-SIV resists it.
4. **Associated data everywhere**: extent / node / CAS entries all AD-bound. Cross-context attacks (extent smuggled to another dataset, node swapped between trees) fail AEAD cryptographically.
5. **Merkle root of all metadata**: BLAKE3-256 chained from leaves to uberblock. Tamper-evident at the pool level.
6. **Three verification modes**: mount-time full verify (opt-in), on-read path verify (default), background scrub (continuous).
7. **Repair from redundancy**: mirrors, RS, LRC. Unrecoverable corruption returns EIO, not silent bad data.
8. **Key agent via 9P**: backends for passphrase, TPM, YubiKey, PKCS#11. Audit-logged.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 8. Namespace model (subvolumes, datasets, snapshots, clones)

**STATUS**: COMMITTED

### 8.1 Goals and non-goals

**Goals**:

- Hierarchical dataset structure (ZFS-style), with per-dataset properties inherited from parents.
- Per-dataset encryption keys, redundancy profiles, compression modes (§7, §4).
- O(1) snapshot creation.
- O(1) clone creation (clones are writable snapshots).
- Send/recv for replication, both plaintext and raw-encrypted.
- Per-9P-connection namespace composition (NOVEL #8).
- Dataset rename / move without data movement.
- Snapshot visibility via `<dataset>/.snaps/<name>/` synthetic paths.

**Non-goals**:

- Snapshot scheduling inside the filesystem. Expose the atomic create-snapshot primitive; let userspace cron / systemd / sanoid schedule.
- Cross-pool namespace composition. A 9P connection sees one pool's namespace, not aggregates across pools.
- Legacy btrfs-style "flat subvolume" model where subvolumes aren't nested. Ours is strictly hierarchical.
- Strict POSIX namespace semantics across datasets. `rename(2)` across dataset boundaries is `-EXDEV` (same as across mount points), matching Linux convention.
- Inline cross-dataset hard links. A file in dataset A cannot hard-link to a file in dataset B. Reflinks are the cross-dataset way.

### 8.2 Decisions already committed

From earlier docs and sections:

- **Per-connection 9P namespaces** (NOVEL #8).
- **Datasets have separate tree roots** (VISION §5.5).
- **Per-dataset encryption keys** (§7.3.2).
- **Per-dataset redundancy override** (§4.5.2).
- **Snapshot creation is O(1)** — the mechanism is birth-txg tracking, described here.

Decisions taken in this section:

- **Dataset IDs are u64**, assigned at creation time, stable across renames. Names are path-like human labels that can change.
- **Dataset tree structure is arbitrary-depth hierarchical**. No artificial cap.
- **Birth-txg tracking** for snapshot accounting. Snapshot create is O(1); snapshot delete walks with birth-txg logic.
- **Refcount-based tracking remains** for cross-dataset sharing (clones, CAS dedup) — birth-txg handles intra-dataset snapshot accounting; refcounts handle inter-dataset shares.
- **Dataset index** is a pool-wide btree (keyed by dataset_id) rooted at `ub_main_root`. Each entry points at the dataset's own inode-and-extent tree.
- **Send/recv wire format** is Stratum-specific; no backward compatibility with ZFS streams.
- **9P `Tbind` extension** for per-connection namespace composition.
- **Snapshot visibility**: `.snaps/<name>/` synthetic entries within each dataset's root directory.

### 8.3 Dataset hierarchy

Datasets form a tree. The root dataset (typically the pool name, e.g., `tank`) is created at pool initialization; all other datasets descend from it.

```
tank                           (root dataset, id=1)
├── tank/home                  (id=2)
│   ├── tank/home/alice        (id=3)
│   │   └── tank/home/alice/.snaps/
│   │       ├── daily-2026-04-19  (read-only view of snapshot id=100)
│   │       └── weekly-2026-04   (id=95)
│   └── tank/home/bob          (id=4)
├── tank/var                   (id=5)
│   └── tank/var/log           (id=6)
└── tank/srv                   (id=7)
    └── tank/srv/www           (id=8)
```

Each dataset's full path is a slash-separated sequence from the root. Max name length per component: 255 bytes. Max full path depth: no hard limit in the format; 64 is a practical policy default (guards against recursion bugs and accidental deep hierarchies).

#### 8.3.1 Dataset ID vs name

- **ID**: `u64`, assigned at creation. Stable across renames. Used in internal on-disk structures.
- **Name**: a path of `/`-separated components, user-visible. Can be renamed (§8.10).

Storing ID (not name) in extent ADs and in the dataset index means renames are O(1) — just update the name field in one place.

#### 8.3.2 Dataset index

A pool-wide btree keyed by dataset ID. Root in `ub_main_root`. From v38 it is an engine tree, written as the image of an index in memory (`docs/reference/33-tree-image.md`). Each entry:

```c
struct stm_dataset_index_entry {
    le64    di_id;                    // dataset ID (key)
    le64    di_parent_id;             // parent dataset ID (0 for root)
    le32    di_name_len;
    uint8_t di_name[256];             // component name (up to 255 bytes + NUL)
    struct stm_bptr di_tree_root;     // root of this dataset's inode-and-extent tree
    le64    di_created_txg;           // txg at creation
    le64    di_key_slot;              // index into ub_key_schema
    le32    di_flags;                 // encrypted, readonly, etc.

    // Property-inheritance-local values (set by this dataset, not inherited).
    // Bit-vector indicating which properties are local, plus the values.
    uint8_t di_local_props[128];
};
```

Walking the dataset index produces the full hierarchy. Enumerating children of a dataset: scan entries with `di_parent_id == X`.

A secondary index (`dataset_name → id`) is maintained for name-based lookups — implemented as a second btree within the main tree, keyed by the full path hash.

#### 8.3.3 Per-dataset tree

Each dataset's `di_tree_root` points at a standard Bε-tree holding that dataset's inodes and extents. The tree structure is identical to any other inode-and-extent tree (§11).

Datasets have independent inode number spaces. A dataset's `next_ino` is stored in its index entry (not pool-wide).

### 8.4 Property inheritance

Properties apply to datasets: `compression=zstd`, `redundancy=mirror(2)`, `recordsize=1M`, etc.

#### 8.4.1 Inherited vs local

- **Local**: set explicitly on this dataset. Stored in `di_local_props`.
- **Inherited**: effective value comes from the nearest ancestor that has it set.
- **Default**: effective value comes from the pool default if no ancestor sets it.

Resolution algorithm:
```
effective(dataset, prop):
    if dataset has local prop: return local value
    if dataset has parent: return effective(parent, prop)
    return pool_default[prop]
```

O(depth) lookup. Cache effective values per-dataset to avoid recomputation.

#### 8.4.2 Canonical property list

| Property | Type | Default | Inherited? | Notes |
|---|---|---|---|---|
| `compression` | `lz4` / `zstd` / `zstd-<N>` / `none` | `lz4` | yes | Per-extent on write |
| `encryption` | `aegis-256` / `xchacha20-siv` / `none` | inherited or `aegis-256` | special | See §7.8 |
| `redundancy` | profile string | pool default | yes | See §4.5 |
| `recordsize` | bytes | 128 KiB | yes | Max extent size |
| `atime` | `on` / `off` / `relatime` | `relatime` | yes | atime update policy |
| `exec` | `on` / `off` | `on` | yes | Allow exec of files |
| `readonly` | `on` / `off` | `off` | yes | Reject writes |
| `quota` | bytes or `none` | `none` | no | Max dataset size |
| `reservation` | bytes or `none` | `none` | no | Guaranteed space |
| `casesensitive` | `sensitive` / `insensitive` / `mixed` | `sensitive` | yes | Name lookup semantics |
| `copies` | 1–3 | inherited or 1 | yes | Ditto-block count for data |
| `dedup` | `off` / `on` | `off` | yes | CAS cold-tier dedup eligibility |
| `cas_chunk_size` | bytes | 8 MiB | yes | FastCDC average target |

Properties marked "no" inheritance are per-dataset only (quota and reservation are inherently non-inheritable — they apply specifically to that dataset's storage).

`encryption` is "special" because it's immutable after creation — you can inherit from parent or declare independent at creation, but cannot change later without full re-encryption (§7.8).

#### 8.4.3 Property storage encoding

`di_local_props[128]` bytes per dataset entry. Encoding:

- 16 bytes: bit-vector of which properties are locally set (up to 128 properties).
- 112 bytes: packed values of locally-set properties. Type-dependent encoding.

If properties grow beyond what fits in 128 bytes, a feature flag (`COMPAT_EXTENDED_PROPERTIES`) enables an overflow-properties object stored in the main tree, referenced by `di_local_props`'s last-byte tag.

### 8.5 Snapshot mechanics

Snapshots are frozen-in-time references to a dataset's tree root. Creation is O(1) via birth-txg tracking.

#### 8.5.1 Birth-txg tracking

Every tree node and every extent record carries a `birth_txg` field — the transaction group in which it was written.

- A fresh write gets `birth_txg = current_txg`.
- A block that persists across commits retains its original `birth_txg`.
- COW creates new blocks with new `birth_txgs`; old blocks retain theirs.

This gives us "temporal ordering" of on-disk objects, free of charge — we already track txg for nonce uniqueness (§7.4); just surface it in every node header.

Storage: 8 bytes per node (in node header), 8 bytes per extent record (already stored as `se_write_gen` in v1's Phase D #8).

#### 8.5.2 Snapshot index

A pool-wide btree keyed by `(dataset_id, snapshot_id)`. Each entry:

```c
struct stm_snapshot_entry {
    le64    se_dataset_id;           // which dataset
    le64    se_snapshot_id;           // unique within dataset
    le32    se_name_len;
    uint8_t se_name[256];             // human-readable snapshot name
    struct stm_bptr se_tree_root;     // the dataset's tree root at snapshot time
    le64    se_created_txg;           // txg at snapshot creation
    le64    se_prev_snap_id;          // previous snapshot in this dataset's history (for delete walks)
    le32    se_flags;                 // held / immutable / etc.
};
```

The index is a tree of its own under `ub_snap_root`, its keys the snapshot ids, which are unique in the pool. From v38 it is an engine tree, written as the image of an index in memory (`docs/reference/33-tree-image.md`).

#### 8.5.3 Snapshot create (O(1))

1. Coordinator flushes any buffered writes for the dataset (phase of the current commit).
2. Allocate next `snapshot_id` for this dataset (from a pool counter).
3. Write a new `stm_snapshot_entry` with:
   - `se_tree_root = dataset's current di_tree_root`.
   - `se_created_txg = current_txg`.
   - `se_prev_snap_id = dataset's most-recent-snapshot-id`.
4. Update the dataset index: this dataset's "most recent snapshot" pointer advances to the new snapshot.
5. Commit.

No refcount bumps, no tree walks. O(log N) to write the new snapshot entry; O(1) everything else.

The snapshot's tree root shares nodes with the live dataset's tree — they start identical. As the live dataset is modified, COW diverges them.

#### 8.5.4 Snapshot visibility

A read-only view is exposed at `<dataset_path>/.snaps/<snapshot_name>/`:

- Synthetic directory entry in the dataset's root; doesn't consume a real inode.
- Each `.snaps/<name>` is rooted at the snapshot's `se_tree_root`.
- Read-only: write attempts return `-EROFS`.
- Filename conflicts with a real `.snaps` directory in the dataset are resolved by prefixing the real dir (it gets renamed with a trailing `~` at visibility time; rarely matters in practice).

Users can `cd` into `.snaps/` and see the snapshot history as directories.

#### 8.5.5 Snapshot delete (walk with birth-txg logic)

Deletion requires finding blocks unique to the snapshot being deleted.

For a snapshot `S` with `created_txg = T_s` and previous snapshot `P` with `created_txg = T_p`:
- Blocks created *between* `T_p` and `T_s` are candidate for freeing.
- But only if they are *not* also referenced by any subsequent snapshot `Q` or the live dataset.

Algorithm (ZFS-style):

```
dead_list(S) = { blocks born in (T_p, T_s] ∩ reachable from S ∩ not reachable from Q or L }
```

Computing this requires walking S's tree and comparing birth_txgs against the alive snapshots' and live dataset's trees.

**Incremental dead-list maintenance**: rather than computing dead_list at delete time (expensive walk), maintain a per-snapshot "next_dead" list continuously. When a block is COW'd away from the live dataset:
- If the block is older than the most recent snapshot, it's now dead from the live dataset's perspective but still held by that snapshot.
- Record the block on the most recent snapshot's "next_dead" list.

On snapshot delete:
- Free blocks on S's "next_dead" list that are ALSO not in S's successor's "next_dead".
- Merge S's "next_dead" into its predecessor's "next_dead" (so its predecessor takes responsibility).

This is ZFS's dead-list algorithm. O(blocks freed during S's lifetime) to delete, not O(snapshot tree).

Incremental maintenance cost: small per-COW-event. Dead-list entries are compact (paddr + length + birth_txg).

**As built (v2).** One tree for the whole pool holds what only snapshots name (`docs/reference/13-snapshot.md`, `dead_tree.tla`). An entry carries the generation its block was born in and the one it died in, so a snapshot captured at `T` names it for ever exactly when `born < T <= died`. Four things follow.

- A drop with no snapshot in `(born, died]` is freed at once and makes no entry. Any other gets one, however many there are.
- Nothing is merged. An entry stays where it is from the drop to the day nothing names it, and a delete changes two records whatever the snapshot held.
- What a deleted snapshot S alone named are the entries that died between S and the next PRESENT snapshot and were born since the one before S. They go back in steps, a bounded number in each commit, and how far the steps came is in S's record. An operation that finds no room takes more steps before it is refused.
- An entry that cannot be made leaves its block allocated and counted: never refused, since a buffered write's drain has already answered its write(), and never freed, which would lose the snapshot.

A rollback commits after its drain and before anything else: its walks read the old tree as what is still held, which only the tree after every drop can answer. After the swap a block's count is how many of the view's records name it. An incremental send's window is `from.extent_txg <= link_gen < to.extent_txg`, since a gen equal to a capture is after it, and a stream to a snapshot reads that snapshot's tree.

A clone's drop of a block its origin's lineage owns makes no entry and takes no count, since the clone inherited the record and no count of its block (`phase-9.7-design.md` section 9.1.2).

#### 8.5.6 Snapshot holds

Users or operations can "hold" a snapshot to prevent accidental deletion:

- `hold <snapshot> <tag>`: add a hold with label `<tag>`.
- Snapshot can't be deleted while any hold exists.
- Send/recv automatically holds the source snapshot during transfer.
- `release <snapshot> <tag>`: remove hold.

Holds are stored in a list attached to the snapshot entry.

As built: a hold is a count on the entry (`hold_count`, written with the
index; `stm_fs_hold_snapshot`), untagged. A send holds the snapshot it
streams only while it walks for it, with a long hold kept in RAM only
(`stm_snapshot_long_hold`; a crash drops it), which refuses the delete as
a hold does: the walk of the snapshot's tree takes no index lock, and only
the delete frees the tree's nodes (OpenZFS's send long-holds its snapshot,
`dsl_dataset_long_hold`, and a destroy of a long-held snapshot answers
EBUSY). A zero root is an empty dataset's capture, to a send as to a
rollback, a clone and a `.snaps` read: its stream has no records. There is
no live send: a send names a snapshot, as btrfs send does, since a live
tree changes under the walk and only an index-wide lock held for the
whole walk made one consistent. Past the walk the send's block hold keeps the stream's blocks, so
the snapshot may then be deleted while the stream runs; a COLD record's
CAS entry or a key that goes with it before init has looked it up makes
init answer `STM_EBUSY`, to be asked again. A rollback claims the newer
snapshots it will delete (`stm_snapshot_claim`), so no hold of either kind
lands on one between its check and the delete: one asked for meanwhile
answers `STM_EBUSY`, since the rollback may still refuse and keep it.

### 8.6 Clone mechanics

Clones are writable snapshots. Creating a clone:

1. Given source snapshot `S` with tree root `R_s`.
2. Create a new dataset `C` as a child of some parent dataset.
3. `C.di_tree_root = R_s` (same root; shared nodes).
4. `C.origin_snapshot = S.snapshot_id`.
5. Mark `S` as "has clones" (in its `se_flags`).

No data copied. Clone starts as an exact duplicate.

#### 8.6.1 Clone writes

As `C` is modified, COW:
- Writes produce new nodes with `birth_txg = current_txg`.
- Old nodes (from `R_s`) remain referenced by the snapshot `S`.
- Clone's tree diverges from `S` over time.

#### 8.6.2 Clone lifecycle

- **Clone holds its origin snapshot**: `S` cannot be deleted while any clone exists. The `has_clones` flag blocks delete; user must destroy the clone first (`destroy <clone>`) or "promote" the clone.
- **Promote**: reverse the dependency. Clone becomes the "original" and the snapshot becomes a descendant of the clone. Used to "graduate" a clone out of its dependency on the snapshot, allowing the original snapshot to be deleted.
- **Destroy**: similar to snapshot delete, but the clone has local writes. Walks the clone's tree for blocks born after the clone's creation_txg; frees them; then deletes the dataset entry.

#### 8.6.3 Reflinks across datasets

A different form of sharing: a file in one dataset can be reflinked (shallow-copied) to a path in another dataset. The two files share extent records; writes to either trigger COW.

- Implemented via allocator refcount bumps on the shared extents.
- Requires both datasets to use the same encryption key, or to be unencrypted. Otherwise, the shared extent is readable by only one dataset (the one whose AD matches the ciphertext).
- `stratum reflink <src> <dst>` surfaces this; `cp --reflink` maps to it.

### 8.7 Send and recv

Stratum's send/recv is for replication, backup, migration.

#### 8.7.1 Send modes

- **Full**: sends the entire content of a snapshot.
- **Incremental**: sends only the diff from snapshot `A` to snapshot `B` (requires both to exist on the target, or just `B` if target receives incrementally).
- **Raw**: ciphertext + wrapped keys, preserving encryption. Target stores as-is.
- **Decrypted**: plaintext on the wire (over a secure transport like TLS or SSH), re-encrypted on the target with the target's key.

Combinable: `--full --raw`, `--incremental --decrypted`, etc.

#### 8.7.2 Send wire format

A framed stream:

```
Header:
  magic: "STRMSEND"
  version: 1
  pool_uuid (source pool)
  source_snapshot_name
  base_snapshot_name (empty for full)
  flags (raw / decrypted / compressed-during-transfer)
  target_path_hint

Body: sequence of records. Each record:
  kind: one of CREATE_DATASET, CREATE_INODE, CREATE_EXTENT,
              DELETE_INODE, DELETE_EXTENT, UPDATE_INODE_ATTR,
              CREATE_XATTR, DELETE_XATTR, CREATE_SNAPSHOT, END
  payload: depends on kind

Trailer:
  sha256 of wire stream
  sender_signature (optional)
```

For raw-encrypted send, extent records include the on-disk ciphertext + AEAD tag verbatim. No decryption happens at the sender.

#### 8.7.3 Receive

Target pool reads the stream, reconstructs state:

- Creates the target dataset if it doesn't exist.
- Applies records in order.
- For incremental receives, validates the base snapshot exists.
- On completion, the target has a replica of the source snapshot.

On error (corruption, missing base, version mismatch), receive aborts and cleans up partial state.

#### 8.7.4 Incremental diff computation

Source uses birth-txg to efficiently compute "what changed between snapshot A and snapshot B":

- Walk B's tree, emit anything with `birth_txg > A.created_txg`.
- Traverse deletions from A's dead-list entries since A.

O(changes), not O(full tree).

#### 8.7.5 Send/recv authentication

Stratum doesn't dictate transport. Typical:
- `stratum send tank/home@snap1 | ssh remote "stratum receive tank/"` — SSH handles transport auth.
- Raw-encrypted over untrusted transport: target needs wrap key out-of-band (key agent on target, separately provisioned).

### 8.8 Per-connection 9P namespaces

Each 9P connection has its own mount table. Different connections see different namespaces.

#### 8.8.1 Attach semantics

`Tattach(afid, fid, uname, aname)`:

- `aname` is interpreted as a **namespace specification**.
- Options:
  - `aname = ""` or `/`: default view — root dataset at `/`.
  - `aname = "tank/home/alice"`: root the connection's view at this dataset.
  - `aname = "spec:tank/home=/home,tank/var/log=/var/log"`: compose a custom namespace.

The spec syntax allows multiple mount points in one `Tattach`. Subsequent `Twalk` traverses this composed view.

#### 8.8.2 Tbind — runtime namespace composition

Stratum extends 9P with `Tbind`:

```
Tbind:
  fid       // fid referring to a source path
  name      // target path in connection's namespace
  mode      // REPLACE | UNION_OVER | UNION_UNDER
```

Semantics:
- `REPLACE`: bind the source at the target path, hiding whatever was there.
- `UNION_OVER`: overlay the source on top (source's files shadow target's).
- `UNION_UNDER`: overlay the source below (existing files take precedence).

Plan 9's `bind(1)` semantics, translated to 9P.

`Tunbind` reverses.

#### 8.8.3 Namespace state storage

Per-connection state:
- A binding tree: hierarchical, each node lists bind specs.
- Enumerable via synthetic files at `/ctl/9p/<connection-id>/namespace`.

State is in-memory only; not persisted. On disconnect, namespace is discarded.

#### 8.8.4 Use cases

- **Container isolation**: container starts with `aname = "spec:pool/containers/cnt-42=/"`. All subsequent operations happen within `cnt-42`. The container can't see siblings or the host.
- **Per-user homes**: login shell Tattaches with `aname = "tank/home/$USER"`. User's shell sees its home as `/`.
- **Cross-dataset composition**: a backup tool binds `tank/home` and `tank/srv` together under `/backup-source/`, then backs up the union.

### 8.9 Dataset rename / move

Rename a dataset: changes its `di_name` and optionally its `di_parent_id`.

#### 8.9.1 Rename within parent

`dataset rename tank/home/alice tank/home/alice-old`:
- Update `di_name` in the dataset index entry.
- O(1) operation on-disk.
- Paths of descendants implicitly updated (they reference parent by ID, not name).

#### 8.9.2 Move across parents

`dataset move tank/home/alice tank/archive/alice-2026`:
- Update `di_name` AND `di_parent_id` in the index entry.
- Check for property-inheritance changes: if parent's properties differ, the effective values for this dataset shift; refresh property cache.
- Check for encryption boundary: moving into a differently-encrypted parent requires that the moving dataset has `encryption=independent` (its own key). Cannot cross encryption boundaries via move.

### 8.10 Interactions with other subsystems

- **§3 Concurrency**: dataset mutations (create, destroy, rename, snapshot) are commit-atomic. Serialization at the commit coordinator ensures no concurrent mutation produces half-created state.
- **§5 SB / quorum**: dataset index root is in `ub_main_root`. Dataset operations update the main tree and commit through the standard protocol.
- **§6 Allocator**: snapshot/clone relationships affect allocator refcounts for CAS tier sharing. Birth-txg tracking is the hot-tier mechanism; refcount is CAS tier + cross-dataset reflink mechanism.
- **§7 Crypto + integrity**: each dataset has its own key (or inherits). Snapshot creation uses the same key as the live dataset. Clone inherits from source snapshot.
- **§9 Block device**: invisible at this layer. Dataset ops go through the main tree write path like any other.
- **§11 POSIX**: per-dataset `next_ino`, per-dataset POSIX semantics (atime, exec, etc.). Cross-dataset `rename(2)` returns `-EXDEV`.

### 8.11 Open questions

- **Dataset depth policy**: hard cap at 64 or deeper? Pragmatic compromise; can be raised post-v2.0 via feature flag if anyone hits it.
- **Dead-list storage** (settled): a pool-wide tree, ordered by death (section 8.5.5, as built).
- **Snapshot name uniqueness**: required within a dataset, or globally across pool? Per-dataset is conventional (`tank/home@daily`, `tank/var@daily` both valid).
- **Auto-holds during send**: always on, or opt-in via `--hold`? Lean toward always-on (prevents race where receiver is mid-transfer and admin deletes source snap).
- **Max bindings per connection**: 128? 1024? Namespace composition isn't typically that deep; cap at 128 initially.
- **Encryption-boundary-crossing moves**: allowed for `encryption=independent` datasets; what about `encryption=inherited`? Probably refuse; force explicit change first.
- **9P connection lifetime and namespace persistence**: disconnect discards all state. For long-running workloads with complex namespaces, that could be painful. Optional: snapshot namespace state to `/ctl/9p/saved-namespaces/<tag>` for reuse on next connection.

### 8.12 Summary

The namespace model is Stratum's user-facing organizational layer. Key commitments:

1. **Hierarchical datasets** (ZFS-style), u64 IDs stable across renames, arbitrary-depth with 64-level policy cap.
2. **Per-dataset properties with inheritance**: compression, encryption, redundancy, POSIX behavior.
3. **O(1) snapshot creation** via birth-txg tracking. No refcount bumps, no tree walks.
4. **Snapshot delete via incremental dead-list**: O(blocks freed during snapshot's lifetime), ZFS-style.
5. **Clones as writable snapshots**: O(1) create; origin snapshot held; promote/destroy for lifecycle management.
6. **Send/recv with raw-encrypted mode**: ciphertext-preserving, enables backup to untrusted storage.
7. **Per-connection 9P namespaces** via `Tbind`. Container isolation, per-user views, cross-dataset composition — all native.
8. **Reflinks across datasets**: O(1) copy via allocator refcount bumps; respects encryption boundaries.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 9. Block device abstraction

**STATUS**: COMMITTED

### 9.1 Goals and non-goals

**Goals**:

- Pluggable backend interface; every backend implements the same small contract.
- **io_uring-native on Linux**: default submission path. Fixed buffers, registered files, SQPOLL, multi-ring for priority separation.
- **DAX-compatible for persistent memory**: byte-addressable path that bypasses the block layer.
- **Portable fallbacks**: POSIX pread/pwrite for non-Linux and loopback-file pools; synchronous with thread-pool async simulation.
- Concurrent submission safe — multiple writer threads + the commit coordinator (§3) can issue ops without cross-thread locking on the backend.
- Error handling distinguishes transient (retry) from permanent (escalate to redundancy layer) from device-gone (pool degradation).

**Non-goals**:

- libaio as the primary backend. Require io_uring on Linux (kernel 5.1+, 2019 — mature enough to demand); libaio only as a compile-time backport option for unusual deployments.
- SPDK (userspace NVMe driver). Bypasses the kernel for extreme-IOPS workloads; post-v2.0 if demand emerges.
- NVMe-over-Fabrics. Network-attached block storage is a specialized use case outside Stratum's primary targets.
- Block-layer encryption / compression. Those live above the block layer (§7, §11). Block layer is transport only.
- ZFS-style dedicated LOG device at v2.0. Valuable for fsync-latency-critical workloads; defer to v2.1 pending demand.

### 9.2 Decisions already committed

From earlier docs:

- **io_uring as primary submission path** (NOVEL #7).
- **Fixed buffers for zero-copy** (NOVEL #7).
- **DAX path for pmem** (NOVEL #7).

Decisions taken in this section:

- **io_uring required on Linux** at v2.0. libaio fallback only behind a build-time flag.
- **Per-CPU io_uring instances**: reduces SQ contention on many-core systems. Commit coordinator uses its own ring.
- **Priority rings**: two rings per CPU — metadata (high priority) and data (standard). Prevents fsync on a metadata block from waiting behind a queued 1 MiB data write.
- **Fixed-buffer pool size**: 128 MiB per pool by default (1024 × 128 KiB buffers), configurable. Pinned memory cost.
- **Backend abstraction is narrow**: ~12 ops. Easy to add a new backend.
- **Device failure detection** via a mix of completion errors + periodic `EVENT_MEDIA_CHANGE`/udev monitoring.

### 9.3 Abstract interface

Every backend implements this contract:

```c
struct stm_block_backend {
    int     (*open)(const char *path, struct stm_block_handle **out);
    void    (*close)(struct stm_block_handle *h);

    // Sync (blocking) ops — for rare cases and simplicity. Backends may
    // implement in terms of async + wait.
    int     (*read)(struct stm_block_handle *h, uint64_t offset,
                    void *buf, uint32_t len);
    int     (*write)(struct stm_block_handle *h, uint64_t offset,
                     const void *buf, uint32_t len);

    // Async submission. Primary interface. Completion callback invoked
    // when op finishes (on the backend's completion thread, or caller's
    // poll context — backend-specific).
    int     (*submit_read)(struct stm_block_handle *h, uint64_t offset,
                           void *buf, uint32_t len,
                           stm_block_completion_cb cb, void *ctx);
    int     (*submit_write)(struct stm_block_handle *h, uint64_t offset,
                            const void *buf, uint32_t len,
                            stm_block_completion_cb cb, void *ctx);

    // Sync semantics.
    int     (*fsync)(struct stm_block_handle *h);         // data + metadata
    int     (*fdatasync)(struct stm_block_handle *h);     // data only
    int     (*submit_fsync)(struct stm_block_handle *h,
                            stm_block_completion_cb cb, void *ctx);

    // Device management.
    int     (*size)(struct stm_block_handle *h, uint64_t *out_bytes);
    int     (*discard)(struct stm_block_handle *h,
                       uint64_t offset, uint64_t len);     // TRIM / UNMAP
    int     (*resize)(struct stm_block_handle *h,
                      uint64_t new_size);                   // grow only; optional

    // Zero-copy support.
    int     (*register_buffers)(struct stm_block_handle *h,
                                void **bufs, uint32_t nbufs, uint32_t len);
    int     (*submit_read_fixed)(struct stm_block_handle *h,
                                 uint64_t offset, uint32_t buf_idx,
                                 uint32_t len,
                                 stm_block_completion_cb cb, void *ctx);
    int     (*submit_write_fixed)(struct stm_block_handle *h,
                                  uint64_t offset, uint32_t buf_idx,
                                  uint32_t len,
                                  stm_block_completion_cb cb, void *ctx);

    // Event polling (driven by coordinator's event loop).
    int     (*poll_completions)(struct stm_block_handle *h,
                                int max_completions);
};
```

Callers (fs layer) submit async ops + callbacks, then poll for completions. Sync ops wrap async-submit + spin-poll for simplicity in non-hot paths.

### 9.4 io_uring backend

Primary Linux backend. Target: Linux 5.11+ for stable io_uring features; gracefully degrade for 5.1–5.10.

#### 9.4.1 Structure

```c
struct io_uring_backend {
    struct io_uring ring_meta;      // metadata priority ring
    struct io_uring ring_data;      // data ring
    int             fd;              // the underlying device fd
    int             fd_index;        // registered fd index

    void           *fixed_bufs_region; // pinned memory for registered buffers
    size_t          fixed_bufs_size;
    struct iovec   *fixed_bufs;
    uint32_t        num_fixed_bufs;

    // Completion tracking.
    struct pending_op_table pending_ops;

    // Capabilities probed at init.
    bool has_sqpoll;
    bool has_register_iowq;
    bool has_ext_arg;
};
```

Two rings per backend (per device): one for metadata ops (high priority, low latency), one for data ops (higher-throughput, tolerant of latency). Commit-path writes (Phase 1 / Phase 3 uberblocks) use the metadata ring; data extent writes use the data ring.

Rings can be per-CPU if scaling demands; start with per-device (one pair of rings per open device).

#### 9.4.2 Setup at pool mount

1. `io_uring_queue_init(QUEUE_DEPTH=512, ...)` for each ring.
2. Register the device fd: `io_uring_register_files(ring, &fd, 1)`.
3. Allocate the fixed-buffer region: `mmap(MAP_HUGETLB if available, else MAP_ANONYMOUS)`. Pin via `mlock()` if io_uring kernel version doesn't auto-pin.
4. Register fixed buffers: `io_uring_register_buffers(ring, fixed_bufs, N)`.
5. Enable SQPOLL if `has_sqpoll` (Linux 5.13+); kernel thread polls SQ, no syscall per submit.

#### 9.4.3 Submit path

```c
// Pseudocode for submit_write_fixed:
sqe = io_uring_get_sqe(ring);
io_uring_prep_write_fixed(sqe, fd_index, buf_ptr, len, offset, buf_idx);
io_uring_sqe_set_data(sqe, request_id);
io_uring_submit(ring);   // no-op if SQPOLL
```

The `request_id` is tracked in `pending_ops` table; when the CQE arrives, we look it up and call the completion callback.

For non-fixed ops: `io_uring_prep_write` with a regular iovec. Slightly more overhead (kernel does bounce-buffer or page pinning per op) but supports larger buffers than fit in the fixed-buffer region.

#### 9.4.4 Completion path

```c
// Drains up to max_completions CQEs.
int poll_completions(ring, max) {
    struct io_uring_cqe *cqe;
    for (int i = 0; i < max; i++) {
        if (io_uring_peek_cqe(ring, &cqe) < 0) break;
        uint64_t request_id = io_uring_cqe_get_data(cqe);
        int res = cqe->res;
        invoke_completion(request_id, res);
        io_uring_cqe_seen(ring, cqe);
    }
    return completed_count;
}
```

The coordinator's event loop polls both rings round-robin (or with priority weighting). Writer threads invoke the completion indirectly: the callback signals an epoll-wake or pushes a result into the writer's local queue.

#### 9.4.5 Version feature detection

At init, probe which io_uring features are available:
- `IORING_FEAT_NODROP` (5.5): CQEs never drop.
- `IORING_FEAT_SUBMIT_STABLE` (5.5): submitted iovec stable until completion.
- `IORING_FEAT_EXT_ARG` (5.11): wait with extra arguments.
- `IORING_FEAT_NATIVE_WORKERS` (5.13): io_uring manages worker threads internally.

Missing features → degrade gracefully (e.g., no SQPOLL on older kernels; syscall per submit).

### 9.5 DAX path

Persistent memory (Intel Optane, CXL memory, NVDIMMs) offers byte-addressable access to persistent storage. DAX (Direct Access) maps it into the process address space; reads and writes go directly to PMEM without a block layer.

#### 9.5.1 Detection

At device open:
- Check `/sys/bus/nd/devices/...` for namespace details.
- `ioctl(fd, BLKGETSIZE64, ...)` works normally.
- `mmap(fd, ..., PROT_READ | PROT_WRITE, MAP_SHARED)`: if the mapping returns DAX-backed memory (check via `/proc/<pid>/smaps` for `rd` flag on the region, or via `MAP_SYNC` support), DAX path is available.

If DAX is available, the backend switches to DAX mode.

#### 9.5.2 DAX read / write

- Read: `memcpy(dst, mapped_region + offset, len)`. Direct memory access.
- Write: `memcpy(mapped_region + offset, src, len)`, then cache-line flush:
  - `clflushopt` on older CPUs (Haswell, Broadwell).
  - `clwb` on newer CPUs (Skylake-X+) — non-evicting flush; better for hot data.
- Durability barrier: `sfence` after all flushes for a logical op.

Libpmem (`libpmem2`) provides these primitives; we wrap it.

#### 9.5.3 DAX sync semantics

On DAX, "fsync" means "cache-line writeback + memory barrier". No kernel round-trip. Latency: nanoseconds, not microseconds.

Implication: commit latency on PMEM-backed pools drops dramatically. The txg commit's fsync phase is limited by `sfence` throughput rather than storage controller response.

#### 9.5.4 DAX in multi-device pools

A pool can mix DAX and non-DAX devices. Metadata might live on PMEM for low-latency commits; bulk data on HDD.

Per-device DAX flag in the device roster (§4.3.1) indicates which devices use DAX mode. Allocator respects class=PMEM for placement (§4.9.2).

### 9.6 POSIX backend (for non-Linux hosts and loopback files)

When Stratum runs on macOS, BSD, Windows (via WSL or native), or on a loopback file where io_uring isn't useful:

- Backend uses POSIX `pread`/`pwrite`/`fsync`.
- Async ops are simulated via a thread pool: submit puts the op on a work queue; worker thread runs it synchronously; completion is dispatched back.
- No fixed-buffer optimization (no benefit on POSIX pread).
- DAX not available.

Performance: much lower than io_uring (every op is a syscall, every async is a thread-pool hop). Acceptable for dev / cross-platform / low-IOPS workloads.

Thread pool sizing: number of logical CPUs, cap at 64.

### 9.7 libaio backend (compile-time optional)

For Linux kernels pre-5.1 (pre-io_uring). Uses `libaio` (`io_submit`, `io_getevents`).

- Similar submission-queue model to io_uring but older, more limited.
- No SQPOLL equivalent: every submit is a syscall.
- No fixed-buffer optimization.
- Works; slower than io_uring.

Enabled via `-DSTM_ENABLE_LIBAIO` at build time; most builds skip it. Kernel 5.1+ is 2019; anyone running older than that is not our target user.

### 9.8 Sync semantics

The block layer provides sync primitives; the fs layer composes them.

#### 9.8.1 fsync vs fdatasync

- `fsync`: flush all pending writes *and* any metadata updates (e.g., file size change). On raw block devices, the distinction is moot — there's no filesystem-layer metadata below us. Equivalent to `fdatasync` in practice.
- `fdatasync`: flush data only. Same as above on raw devices.

For Stratum, both map to the same kernel op at the block layer. The fs layer above uses fsync semantically but expects fdatasync-equivalent behavior at the block interface.

#### 9.8.2 Commit barriers

The commit coordinator (§3.7, §5.6) issues `fsync` at Phase 1 and Phase 3. Each fsync is:
- Submitted as `IORING_OP_FSYNC` (or `IORING_OP_SYNC_FILE_RANGE` + fsync).
- Async: coordinator continues Phase 2 work while Phase 1 fsyncs in flight; waits at end of phase for all fsyncs to complete.
- On DAX: `sfence` only; no kernel round-trip.

Phase 1 and Phase 3 both require fsync-confirmed quorum (§5.5.2) before advancing.

#### 9.8.3 Write ordering

io_uring does not guarantee order between ops — two writes submitted in order may land out of order on disk. Stratum's sync protocol (§3.7) never relies on I/O ordering; it uses explicit `IORING_OP_FSYNC` as a barrier.

Between fsyncs, writes can reorder; that's fine because we don't advance commit gen until after the fsync.

### 9.9 Zero-copy strategy

The goal: data written by a 9P client traverses the system with minimal copying.

#### 9.9.1 Current path (v2.0 target)

```
9P client → 9P server (receives into stratum buffer)
        → stratum buffer (compress, encrypt)
        → fixed buffer (registered for io_uring)
        → io_uring WRITE_FIXED → device
```

Copies: 9P receive → stratum buffer (one copy), stratum → fixed buffer (one copy). Total: 2 copies.

With fixed-buffer zero-copy, the final hop is genuinely zero-copy (no bounce buffer in the kernel). 2 copies is acceptable for v2.0.

#### 9.9.2 True zero-copy (post-v2.0)

```
NIC → fixed buffer directly (via TCP_ZEROCOPY or AF_XDP)
    → in-place AEAD (destructive; or a shadow buffer)
    → io_uring WRITE_FIXED → device
```

0 or 1 copy. Requires: 9P server using `recv(MSG_ZEROCOPY)` or AF_XDP; AEAD encrypt in-place (possible with modes like AEGIS-256 with some scratch space).

Post-v2.0 optimization. Target: ~40% throughput improvement for large-file writes.

#### 9.9.3 Read path

Reverse:

```
Device → fixed buffer (io_uring READ_FIXED)
     → AEAD decrypt in-place (or shadow)
     → decompress (scratch buffer)
     → stratum output buffer
     → 9P send buffer → client
```

Copies: fixed → scratch (for decompression) → 9P send buffer. 2 copies.

Post-v2.0: `sendfile(fd_socket, fd_device, ...)` for raw (no decrypt/decompress) paths — rare, but possible for debug/scrub traffic.

### 9.10 Concurrent submission

Multiple threads (writers + commit coordinator) submit to io_uring concurrently.

#### 9.10.1 Thread-safety of io_uring

io_uring's SQ and CQ are lock-free ring buffers. Multiple producers (threads submitting) can push to SQ as long as each gets its own SQE slot atomically.

Liburing's `io_uring_get_sqe()` is NOT thread-safe by default; it assumes single-producer. For multi-producer, wrap with a mutex or use per-thread rings.

#### 9.10.2 Our approach

- **One ring pair (metadata + data) per device** at v2.0. Writers use a `mutex` to serialize `get_sqe + prep + submit` within one ring.
- Mutex contention is low because prep is cheap (microseconds); submission is a CAS on the ring tail.
- If contention becomes a bottleneck (per `perf` / benchmarks), split to per-CPU rings in v2.1.

#### 9.10.3 Completion processing

The coordinator's main loop polls both rings. Completions dispatch to per-request callbacks.

For writer threads waiting on their own writes: completion callback sets a per-thread eventfd or pthread condvar; writer wakes.

### 9.11 Error handling

#### 9.11.1 Error taxonomy

- **Transient**: temporary failure; retry likely to succeed. Examples: `EBUSY`, `EINTR`, a transient I/O error on a single sector.
- **Permanent**: retrying won't help. Examples: device returned data with bad csum (not our fault), ENOSPC, EROFS.
- **Device gone**: the device is no longer accessible. Examples: hot-unplug, driver reset, ENODEV.

Classification is op-specific; a "transient" EIO on one read might escalate to "device gone" if it repeats.

#### 9.11.2 Retry policy

Transient errors: retry with exponential backoff.
- First retry: 10 ms delay.
- Each subsequent: double delay.
- Max retries: 5 (total ~300 ms timeout).
- After max retries: escalate to "permanent".

Retries are at the block layer; the fs layer sees only the final result.

#### 9.11.3 Permanent error escalation

Permanent failures on a device → mark the device as `DEGRADED` in the pool's device roster (§4.3.1). Subsequent ops on this device fail immediately; redundancy paths (§7.15) handle data recovery.

Admin is notified via the event log (`/ctl/.../events/device-failures`).

#### 9.11.4 Device-gone detection

Several detection paths:
- I/O returns `ENODEV`, `ENXIO`, or similar.
- udev (Linux) or equivalent reports device removal.
- Periodic probe: every 10 seconds, issue a small read to confirm device is alive.

Device-gone → immediate `FAULTED` transition. Pool enters degraded mode if redundancy can cover; otherwise `POOL_FAULTED`.

#### 9.11.5 Write-hole prevention

A write that's submitted but not confirmed before a crash leaves undefined disk state. Stratum's commit protocol (§3.7, §5.6) handles this:

- Writes not referenced by any committed root are orphan — they exist on disk but no metadata points at them.
- On next mount, the allocator walks reachable state and reconstructs the free list; orphan blocks are implicitly free.
- No integrity problem because no metadata claimed them.

### 9.12 Log device (post-v2.0 candidate)

ZFS's ZIL (and bcachefs's journal) accelerates fsync latency by writing commit intent to a fast device (NVMe or PMEM).

For Stratum, the analog would be:

- A pool device with `role=LOG` (typically PMEM or fast NVMe).
- Phase 1 and Phase 3 uberblock writes land on the log device first (fast fsync).
- Phase 2 data writes to DATA devices proceed in parallel.
- After the DATA-device Phase 2 completes, the log entry is released.

Benefit: fsync latency bounded by log device speed (~tens of microseconds on PMEM) instead of slowest DATA device (~milliseconds on HDD).

Cost: additional code complexity in the commit protocol; log-device management.

Deferred to post-v2.0. Many workloads don't care about fsync latency enough to justify.

### 9.13 Interactions with other subsystems

- **§3 Concurrency**: commit coordinator and writer threads all submit through the block layer. Thread-safety via per-ring mutexes.
- **§4 Storage pool**: each device in the pool has its own block backend instance. Pool layer routes operations to the appropriate device based on paddr.
- **§5 SB / quorum**: uberblock writes require fsync confirmation; all devices' fsyncs must confirm for quorum.
- **§6 Allocator**: bootstrap-pool block writes go through the block layer like any other. Block layer doesn't know about bootstrap vs user data.
- **§7 Crypto + integrity**: encrypted data is passed to the block layer as ciphertext; no crypto happens at the block level. AEAD tag travels with the ciphertext in the same extent.
- **§11 POSIX**: all user writes flow through the block layer on the write path.

### 9.14 Open questions

- **Queue depth tuning**: 512 entries per ring. Larger = better batching, more pinned memory. Benchmark-driven tuning.
- **Fixed-buffer pool sizing**: 128 MiB default. Too small → fall back to non-fixed ops (slower); too large → wastes memory. Adaptive sizing based on observed op rate?
- **Per-CPU rings timing**: v2.0 (per-device) or v2.1 (per-CPU)?  Start with per-device; upgrade if contention shows up in profiling.
- **DAX detection reliability**: what if a device misreports DAX capability? Probably benign — we'd use mmap+memcpy either way; just miss the performance benefit on true-DAX hardware.
- **Zero-copy receive in v2.0**: commit to 2-copy path for simplicity; post-v2.0 optimization.
- **Log device at v2.0**: fsync latency matters for some workloads (DBs with high commit rates). If early feedback shows this, promote from post-v2.0 to v2.0 scope.
- **Windows backend**: FUSE on Windows via WinFsp is possible; no io_uring equivalent. Portability is bonus; Linux kernel module is the preferred post-v2.0 optimization.

### 9.15 Summary

The block device layer is a thin abstraction above the storage hardware, designed for io_uring from the start.

Key commitments:

1. **Narrow backend interface** (~12 ops): open, close, submit_read/write (async, with fixed-buffer variants), fsync, discard, resize, register_buffers, poll_completions.
2. **io_uring primary on Linux** with per-device metadata + data rings, fixed buffers, SQPOLL where available.
3. **DAX path** for PMEM: mmap + memcpy + cache flushes. Microsecond-scale fsync.
4. **POSIX backend** for non-Linux and loopback — synchronous ops behind a thread pool.
5. **libaio backend** only as a compile-time opt-in; not in default builds.
6. **Concurrent submission safe**: per-ring mutex protects SQE production; CAS in SQ tail handles multi-producer.
7. **Error handling with transient retry + permanent escalation + device-gone detection**. Redundancy layer (§7.15) consumes permanent errors.
8. **Log device deferred to post-v2.0**; current design doesn't preclude adding it.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 10. Client interfaces

**STATUS**: COMMITTED

*(Captures how applications and OSes reach the filesystem. Separate from §9 block device layer (stratum's backing storage) and from §8 9P server (the namespace / protocol endpoint).)*

### 10.1 Goals and non-goals

**Goals**:

- Support multiple client paths: FUSE shim, CLI, 9P C library, language bindings, in-kernel Linux driver (post-v2.0), Windows driver (post-v2.0).
- 9P is the universal transport; every client is a 9P consumer.
- Authentication and authorization happen at the 9P boundary, not per-client.
- Encryption and per-connection namespaces (§7, §8) work uniformly across all clients.
- Straightforward path for a user to access Stratum — FUSE mount + standard Unix tools.

**Non-goals**:

- Direct-library FS access bypassing 9P. A "libstratum-fs" that reads/writes without going through 9P fragments the architecture; every client pays the same 9P cost.
- NFS / SMB protocol servers. Separate daemons using stratum as storage; we don't bundle them.
- WebDAV, SFTP, ObjectStore (S3) endpoints. Same.
- Deep integration with specific containers (Docker CSI, Kubernetes). Users mount stratum however they mount filesystems; we don't ship container-specific plumbing.

### 10.2 Decisions already committed

From earlier docs:

- **9P-first architectural stance** (VISION §5.5, COMPARISON §1).
- **FUSE shim is a 9P client**, not a native backend (VISION §5.5).
- **In-kernel Linux driver post-v2.0** (VISION §5.5, NOVEL §4).

Decisions taken in this section:

- **9P2000.L** as the baseline protocol dialect. POSIX-complete, xattr-aware, commonly implemented.
- **Stratum-specific 9P extensions**: `Tbind` / `Tunbind` (namespace composition, §8.8.2), `Tpin` / `Tunpin` (explicit snapshot pinning, §3.3.2), `Tsync` (client-initiated commit), `Treflink` (O(1) copy). Extensions version-gated; a non-stratum 9P client sees a standard 9P server.
- **FUSE shim runs as a separate daemon** (`stratum-fuse`), not linked into the stratum daemon. Decouples mount lifetime from stratum lifetime; allows multiple mounts of one pool.
- **CLI is thin over `/ctl/`** — ~1000 LOC, parses subcommands, translates to cat/echo on synthetic paths.
- **C 9P client library (`libstratum-9p`) is the stable public ABI**. All language bindings wrap it.
- **Language bindings for Rust, Go, Python at v2.0**; community-maintained thereafter.
- **Auth**: Unix socket uses SO_PEERCRED; TCP requires TLS wrapping; 9P `Tauth` delegates to pluggable backends.

### 10.3 The 9P-first stance, expanded

The stance has second-order consequences worth spelling out.

#### 10.3.1 Every client goes through the same boundary

The stratum daemon exposes one surface: a 9P server on a Unix socket (or TCP). Everything — FUSE, CLI, libraries, future kernel module — is a 9P client.

Benefits:
- **One authentication model**: 9P `Tauth`/`Rauth`. Not one model for FUSE, another for CLI, another for the kernel module.
- **One authorization path**: every operation goes through a 9P handler that checks perms.
- **One audit log**: every client's operations are visible in the same place.
- **Uniform encryption**: encryption happens at the 9P layer; every client sees the same ciphertext boundary.
- **Multi-client by construction**: 9P is inherently multi-client. No retrofit.

Costs:
- Every access pays a 9P message round-trip. For local clients (Unix socket), this is ~5–20 µs. Measurable but small.
- Protocol evolution happens at the 9P layer. A new feature (e.g., reflinks) requires a 9P extension, not a per-client patch.

#### 10.3.2 9P over Unix socket is the primary transport

Default: `stratum` listens on `/var/run/stratum.sock` (configurable). Clients connect locally. TCP is optional (remote admin, testing).

#### 10.3.3 The kernel-module question is a transport question

Post-v2.0, an in-kernel Linux driver lets the kernel's VFS talk to stratum without FUSE hops. In our model, the kernel module is *still a 9P client* — it just uses a more efficient transport (shared memory + eventfds). The protocol doesn't change; only the transport does. All existing 9P client code continues to work.

### 10.4 FUSE shim

`stratum-fuse` is a small daemon that bridges the Linux FUSE kernel interface to 9P.

#### 10.4.1 Deployment model

```
┌─────────────────┐
│  Application    │  reads /mnt/tank/file
└────────┬────────┘
         │ syscall
         ▼
┌─────────────────┐
│  Linux kernel   │  VFS → FUSE
└────────┬────────┘
         │ FUSE wire protocol
         ▼
┌─────────────────┐
│  stratum-fuse   │  translates FUSE ops to 9P messages
│   (daemon)      │
└────────┬────────┘
         │ 9P over Unix socket
         ▼
┌─────────────────┐
│  stratum        │  the filesystem daemon
└─────────────────┘
```

Three processes on the host (`stratum-fuse`, `stratum`, application). Mount:

```
$ stratum-fuse /mnt/tank --server /var/run/stratum.sock --pool tank
```

Unmount via `fusermount -u /mnt/tank`.

One `stratum-fuse` instance per mount point. Multiple mount points coexist.

#### 10.4.2 FUSE → 9P translation

FUSE ops map to 9P:
- `FUSE_LOOKUP` → `Twalk`.
- `FUSE_OPEN` / `FUSE_OPENDIR` → `Topen`.
- `FUSE_READ` → `Tread`.
- `FUSE_WRITE` → `Twrite`.
- `FUSE_GETATTR` → `Tgetattr` (9P2000.L).
- `FUSE_SETATTR` → `Tsetattr`.
- `FUSE_MKDIR` / `FUSE_CREATE` / `FUSE_UNLINK` / `FUSE_RMDIR` → `Tmkdir` / `Tcreate` / `Tremove`.
- `FUSE_RENAME` → `Trenameat` (9P2000.L).
- `FUSE_LINK` → `Tlink` (9P2000.L).
- `FUSE_SYMLINK` / `FUSE_READLINK` → `Tsymlink` / `Treadlink`.
- `FUSE_GETXATTR` / `FUSE_SETXATTR` / `FUSE_LISTXATTR` / `FUSE_REMOVEXATTR` → 9P2000.L xattr ops.
- `FUSE_FALLOCATE` → 9P extension `Tfallocate`.
- `FUSE_COPY_FILE_RANGE` → 9P extension `Treflink` (O(1) reflink when possible).
- `FUSE_FSYNC` → `Tsync`.

Stratum extensions documented in `docs/9P-EXTENSIONS.md` (to be created).

#### 10.4.3 FUSE shim internals

The daemon:
- Receives FUSE events from the kernel via the FUSE device.
- Maintains a 9P session with stratum.
- Each FUSE op becomes one or more 9P ops.
- Caches 9P fids to avoid repeated Twalks (FUSE's inode cache helps).
- Submits 9P ops asynchronously, pipelining for throughput.

Expected overhead vs direct 9P: 5–15 µs per op (kernel ↔ daemon hop), partially offset by FUSE's writeback cache.

#### 10.4.4 macOS via macFUSE

Same shim, different FUSE backend library. Uses `libfuse3` (Linux) or `libfuse-macfuse` (macOS). The daemon abstracts the platform difference; the 9P path is identical.

### 10.5 CLI tool (`stratum`)

User-facing command-line binary. Parses subcommands and translates to operations on the `/ctl/` synthetic filesystem (§14).

#### 10.5.1 Command shape

```
stratum pool create tank /dev/nvme0n1 /dev/nvme1n1 redundancy=mirror(2)
stratum pool status tank
stratum pool scrub tank [--priority=medium]

stratum dataset create tank/home
stratum dataset set tank/home compression=zstd
stratum dataset list tank

stratum snapshot create tank/home@daily-$(date -I)
stratum snapshot list tank/home
stratum snapshot rollback tank/home@daily-2026-04-19
stratum snapshot delete tank/home@daily-2026-04-10

stratum clone create tank/home@daily-2026-04-19 tank/scratch
stratum clone promote tank/scratch

stratum send tank/home@daily-2026-04-19 | \
    ssh remote "stratum recv tank/backup/"

stratum key rotate tank
stratum key janus status
```

Each subcommand is thin — 50–100 LOC. The work happens in the `/ctl/` interface.

#### 10.5.2 Output formats

- Default: human-readable, column-aligned.
- `--json`: JSON for scripts.
- `--tsv`: tab-separated values for shell pipelines.

Human-readable default because Plan 9. JSON added because the real world has scripts.

#### 10.5.3 Why a CLI at all if everything is `/ctl/`

UX convenience. Users expect a `stratum` tool; discoverable via shell completion; matches convention (`zfs`, `btrfs`, `bcachefs`). Power users skip it and `cat`/`echo` `/ctl/` directly.

### 10.6 C 9P client library (`libstratum-9p`)

The stable public C ABI. All language bindings wrap this library.

#### 10.6.1 API surface

```c
// Connect/disconnect.
struct stm9p_conn *stm9p_connect(const char *endpoint, const char *auth_spec);
void stm9p_close(struct stm9p_conn *c);

// Filesystem ops (9P2000.L-level).
int stm9p_walk(struct stm9p_conn *c, uint32_t fid, uint32_t newfid,
               const char **wnames, uint32_t nwname);
int stm9p_open(struct stm9p_conn *c, uint32_t fid, int flags);
int stm9p_read(struct stm9p_conn *c, uint32_t fid, uint64_t offset,
               void *buf, uint32_t len, uint32_t *out_read);
int stm9p_write(struct stm9p_conn *c, uint32_t fid, uint64_t offset,
                const void *buf, uint32_t len, uint32_t *out_written);
int stm9p_getattr(struct stm9p_conn *c, uint32_t fid,
                  struct stm9p_stat *out);
// ... full 9P2000.L surface ...

// Stratum extensions.
int stm9p_bind(struct stm9p_conn *c, uint32_t src_fid, const char *target,
               uint32_t mode);
int stm9p_unbind(struct stm9p_conn *c, const char *target);
int stm9p_pin(struct stm9p_conn *c, uint32_t fid, uint32_t *out_pin_id);
int stm9p_unpin(struct stm9p_conn *c, uint32_t pin_id);
int stm9p_sync(struct stm9p_conn *c, uint32_t fid);
int stm9p_reflink(struct stm9p_conn *c, uint32_t src_fid,
                  uint32_t dst_parent_fid, const char *name);

// Async variants.
struct stm9p_future;
struct stm9p_future *stm9p_read_async(struct stm9p_conn *c, ...);
int stm9p_future_poll(struct stm9p_future *f);
int stm9p_future_wait(struct stm9p_future *f);
```

Stable ABI: once published at v2.0, signatures don't change in v2.x. New functions added; existing ones retained.

#### 10.6.2 Threading model

Thread-safe. Multiple threads can use the same `stm9p_conn` concurrently; internal locking serializes 9P message sends per connection.

For high concurrency, applications can open multiple connections to the same server.

#### 10.6.3 Error handling

All ops return `int`: `0` on success, negative POSIX errno on error.

Extended error info available via `stm9p_last_error(c) → const char *`.

### 10.7 Language bindings

Thin wrappers over `libstratum-9p`. Maintained in the Stratum monorepo at v2.0; community ownership thereafter.

#### 10.7.1 Rust crate `stratum-fs`

```rust
use stratum_fs::Connection;

let conn = Connection::connect("unix:/var/run/stratum.sock")?;
let mut file = conn.open("/tank/home/alice/file.txt", OpenOptions::read())?;
let mut buf = vec![0u8; 4096];
let n = file.read(&mut buf)?;
```

Safe wrapper via RAII; `Drop` closes fids. Typed error variants.

#### 10.7.2 Go package `stratum`

```go
import "github.com/anthropic-stratum/stratum-go"

conn, err := stratum.Connect("unix:/var/run/stratum.sock")
defer conn.Close()

file, err := conn.Open("/tank/home/alice/file.txt", stratum.O_RDONLY)
defer file.Close()
buf := make([]byte, 4096)
n, err := file.Read(buf)
```

CGO-based; standard Go error conventions.

#### 10.7.3 Python module `pystratum`

```python
from pystratum import Connection

with Connection("unix:/var/run/stratum.sock") as conn:
    with conn.open("/tank/home/alice/file.txt", "rb") as f:
        data = f.read(4096)
```

CFFI-based; Pythonic context managers + file-like objects.

### 10.8 In-kernel Linux driver (post-v2.0 sketch)

Brief design sketch so we don't architect ourselves into a corner.

#### 10.8.1 Motivation

FUSE has ~5–15 µs overhead per VFS op and can't participate in kernel features like direct page-cache integration, real `mmap`, or NFS export. For high-IOPS workloads, FUSE becomes the bottleneck.

An in-kernel driver bypasses FUSE and talks directly to the stratum daemon via a purpose-built transport.

#### 10.8.2 Architecture

```
┌─────────────────┐
│  Application    │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Linux kernel   │
│  ┌───────────┐  │
│  │ stratum-km│  │  kernel module, implements VFS ops
│  └─────┬─────┘  │
└────────┼────────┘
         │ shared-memory + eventfd transport
         ▼
┌─────────────────┐
│  stratum        │
└─────────────────┘
```

The kernel module handles VFS ops. For each op:
- If satisfiable from kernel page cache, return immediately.
- Otherwise, submit a 9P message via the shared-memory transport; wait for response.
- Writeback cache is managed by the kernel.

Transport: shared memory ring buffers (like io_uring in reverse) + eventfds. No syscall per op.

#### 10.8.3 What the kernel module gives us

- Direct page-cache integration — `mmap()` works properly.
- NFS export works (kernel's nfsd exports stratum-backed dirs).
- Quota enforcement at syscall layer.
- Per-process namespace integration.
- ~2x throughput for small-op workloads vs FUSE.

#### 10.8.4 Estimated timeline

v2.1 at earliest. Requires kernel upstreaming or out-of-tree module distribution. Substantial effort (~10–20 KLOC of kernel code). Not blocking v2.0.

### 10.9 Windows driver (post-v2.0 sketch)

Further post-v2.0.

Windows has no native FUSE equivalent. **WinFsp** (MIT-licensed) provides FUSE-like userspace filesystems on Windows. Porting `stratum-fuse` to WinFsp gets Windows support with similar architecture.

Alternative: a proper Windows kernel driver. More work; better integration with Explorer, shell, NTFS features.

Timeline: v2.x+ if demand materializes. Not a v2.0 commitment.

### 10.10 Authentication at mount

Clients authenticate using 9P's `Tauth`/`Rauth` machinery.

#### 10.10.1 Unix socket authentication

Unix sockets expose peer credentials via `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS/BSD). Stratum reads connecting UID/GID/PID and checks its ACL.

Default: any local UID can connect; per-dataset permissions apply per-op. Admin ops (pool create/destroy, scrub, key rotate) restricted to an admin UID list in pool metadata.

#### 10.10.2 TCP + TLS authentication

TCP listeners require TLS. Authentication via:
- **Client certificates (mTLS)**: cert subject identifies the client; stratum maps subject → access rules.
- **Bearer tokens**: short-lived tokens from an external auth service.

Stratum delegates to pluggable auth modules (`stratum-auth-pam`, `stratum-auth-oauth2`, etc.).

#### 10.10.3 9P `Tauth` backends

For non-trivial scenarios (remote + auth required), 9P's `Tauth`/`Rauth` handshake runs a sub-protocol over an "auth fid." Stratum supports:

- **`none`**: trusted environment.
- **`factotum`**: challenge/response via the key agent.
- **`sasl`**: SASL over 9P (GSSAPI, SCRAM, etc.).
- **`token`**: bearer token validation.

Admin configures which backends are allowed per-listener.

### 10.11 Interactions with other subsystems

- **§3 Concurrency**: client ops submit through 9P → fs layer → MVCC reader protocol. Per-connection namespace state (§8.8) is connection-local.
- **§7 Crypto + integrity**: mount-auth is separate from key agent (which handles key unwraps). Authenticated client gets 9P access; decryption additionally requires key agent approval.
- **§8 Namespace**: every 9P connection starts with an attach; `Tbind`/`Tunbind` shape the connection's namespace.
- **§9 Block device**: client ops eventually drive block I/O. FUSE shim and kernel module (post-v2.0) go through 9P, never the block layer directly.
- **§14 Observability**: connection counts, op rates per client, auth failures surfaced via `/ctl/`.

### 10.12 Open questions

- **libstratum-9p ABI versioning**: stable across v2.x; new 9P extensions add functions (additive). Old ones remain.
- **FUSE shim single- vs multi-thread**: multi-threaded serves more ops/sec but needs state management. v2.0: multi-threaded by default, configurable thread cap.
- **Kernel-module transport**: shared memory vs vsock vs netlink. Shared memory is fastest; netlink is most conventional. Decide at design time (post-v2.0).
- **Windows: WinFsp or native driver**: WinFsp faster to implement; native driver better long-term. Community-driven decision.
- **Language binding maintainer model**: stratum monorepo at v2.0; community-maintained via federated repos thereafter. Needs clear contribution policies.
- **Authentication module interface**: pluggable via dlopen? Compiled-in at v2.0; add plugin later if demanded.

### 10.13 Summary

The client interface layer is intentionally thin — the real work happens at the 9P boundary.

Key commitments:

1. **9P-first**: every client is a 9P consumer. One auth model, one authorization path, one audit log, one encryption boundary. Same protocol across FUSE, CLI, libraries, future kernel/Windows drivers.
2. **9P2000.L** dialect baseline, with Stratum extensions (`Tbind`, `Tpin`, `Tsync`, `Treflink`, `Tfallocate`).
3. **FUSE shim** as a separate daemon (`stratum-fuse`). Works on Linux and macOS.
4. **CLI tool** thin (~1000 LOC) over `/ctl/` synthetic filesystem.
5. **C 9P client library** (`libstratum-9p`) is the stable public ABI.
6. **Language bindings** for Rust, Go, Python at v2.0. Upstream-maintained initially.
7. **In-kernel Linux driver** and **Windows driver** sketched as post-v2.0.
8. **Authentication** via Unix socket peer creds, TLS client certs, or 9P `Tauth` backends.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 11. POSIX surface

**STATUS**: COMMITTED

*(This section specifies WHAT POSIX semantics Stratum exposes. The HOW is distributed across §§3–9 — concurrency, tree, allocator, crypto, block device.)*

### 11.1 Goals and non-goals

**Goals**:

- Fully functional POSIX on Linux and macOS. Applications that target ext4/XFS/APFS should work unchanged.
- Modern POSIX extensions: `O_TMPFILE`, `F_SEAL_*`, `statx(2)` with btime, `copy_file_range` with reflink support, `fallocate`/`FALLOC_FL_*`.
- Nanosecond timestamp resolution.
- Inline small-file data to avoid extent overhead on tiny files.
- Reflinks (O(1) copy) within a dataset; cross-dataset reflinks when encryption compatible.
- POSIX ACLs via standard xattr encoding.

**Non-goals**:

- Mandatory locking. Deprecated, leaky, nobody wants it.
- `atime` strict updates. `relatime` default; atime-off as an option; strict atime available but not recommended.
- Obscure BSD/SunOS extensions (`ACL_TYPE_NFS4`, `AT_FDCWD_FOLLOW_EACCESS`, etc.).
- NFSv4 ACLs at v2.0 (different model; revisit post-v2.0 if demand).
- Extended file flags beyond the common Linux `chattr` set.
- Case-insensitive-by-default filesystems. Available as a per-dataset property (`casesensitive=insensitive`, `mixed`); sensitive is default.
- Windows-style alternate data streams. Use xattrs.
- Reserved-for-Windows filenames (`con`, `nul`, etc.). Linux/POSIX convention: any byte sequence except `/` and `\0`.

### 11.2 Decisions already committed

From earlier docs:

- **Modern POSIX features yes** (VISION §6): `O_TMPFILE`, `F_SEAL_*`, `relatime`, `statx`, reflink.
- **Mandatory locking no** (VISION §6).
- **Per-dataset casesensitivity** (§8.4.2).

Decisions taken in this section:

- **256-byte inode** (power of 2 for packing; generous for extension).
- **Four timestamps**: btime (creation, immutable), atime (relatime default), mtime, ctime. 96 bits each (64-sec + 32-nsec).
- **Inline data up to 100 bytes** in the inode. Small-file optimization.
- **Hash-indexed B-tree directories**. Same approach as v1 — keyed by `(dir_ino, STM_KEY_DIRENT, fnv1a(name))`, probe-chain for hash collisions.
- **Xattr storage**: same mechanism as v1 — separate keyspace in the tree (`STM_KEY_XATTR`), keyed by inode + fnv1a(name).
- **Max xattr value**: 64 KiB per attribute.
- **Max filename**: 255 bytes (POSIX `NAME_MAX`).
- **Max path depth**: no hard limit in format; practical cap at 4096 nesting levels (guards runaway recursion).
- **Hard links same-dataset only**. Cross-dataset returns `-EXDEV`.
- **Symlink target**: up to 100 bytes inline in inode; larger via extent tree.
- **Device nodes and FIFO / socket**: standard POSIX; `dev_t` stored inline in inode data union.
- **ACLs**: POSIX ACLs (`system.posix_acl_access`, `system.posix_acl_default`) via xattr. Standard encoding (Linux's `richacl`-pre-NFSv4).

### 11.3 Inode format

256 bytes per inode. Layout:

```c
struct stm_inode {
    // Identity and metadata — 40 bytes
    le64    si_ino;             // inode number (unique within dataset)
    le64    si_dataset_id;      // dataset containing this inode
    le64    si_gen;              // generation (increments on inode number reuse)
    le32    si_mode;             // file type + permissions
    le32    si_uid;              // owner UID
    le32    si_gid;              // owner GID
    le32    si_nlink;            // hard link count

    // Timestamps — 48 bytes (4 × 12)
    le64    si_btime_sec;       // creation time (immutable)
    le32    si_btime_nsec;
    le64    si_atime_sec;       // access time
    le32    si_atime_nsec;
    le64    si_mtime_sec;       // content modification
    le32    si_mtime_nsec;
    le64    si_ctime_sec;       // metadata change
    le32    si_ctime_nsec;

    // Size, flags — 24 bytes
    le64    si_size;             // logical size in bytes
    le64    si_allocated;        // blocks actually allocated
    uint8_t si_data_kind;        // STM_DATA_EXTENT / INLINE / SYMLINK / DEVICE
    uint8_t si_data_len;         // bytes of inline data used (≤100)
    le16    si_xattr_count;      // quick count (auth via tree walk)
    le32    si_flags;            // IMMUTABLE / APPEND / NODUMP / per-file encryption / ...

    // File data (tagged union) — 100 bytes
    union {
        struct stm_bptr si_extent_tree_root;  // 57 B; rest padded
        uint8_t         si_inline_data[100];  // tiny-file inline storage
        uint8_t         si_symlink_target[100]; // symlink target (up to 100 B)
        struct {
            le32 dev_major;
            le32 dev_minor;
            uint8_t pad[92];
        }               si_device;            // device node dev_t
    } si_data;

    // Reserved — 44 bytes (padding to 256)
    uint8_t si_reserved[44];
};

STM_STATIC_ASSERT(sizeof(struct stm_inode) == 256, stm_inode_size);
```

#### 11.3.1 Tagged data union

`si_data_kind` tells us how to interpret `si_data`:

- **STM_DATA_EXTENT** (regular files, directories, large symlinks): `si_extent_tree_root` is valid; points at the root of this inode's extent tree.
- **STM_DATA_INLINE** (files ≤100 bytes): `si_inline_data[si_data_len]` contains the whole file content.
- **STM_DATA_SYMLINK** (short symlinks): `si_symlink_target[si_data_len]` is the target path (no NUL terminator; length is `si_data_len`).
- **STM_DATA_DEVICE** (device nodes): `si_device.{dev_major, dev_minor}` is the device ID.

For FIFOs and sockets, `si_mode` encodes the file type; `si_data_kind` is `STM_DATA_EXTENT` but the extent tree is empty (no data).

#### 11.3.2 Generation number

`si_gen` tracks inode number reuse. When an inode is deleted and its number is later reused for a new file, `si_gen` increments. A freed number is retired once nothing else is keyed to it, unless it is the dataset's highest or falls within the dataset's reserve of freed numbers (§11.3.4); those, and a freed number whose cleanup left a record, are reused. Used for:

- Disambiguating `nfs_fh_t` (NFS file handles) across reboots.
- Detecting stale fids in 9P when a client holds an inode pointer across a delete-and-reuse.
- Ensuring per-file derived keys (§7.3.3) don't collide when an inode number is reused.

#### 11.3.3 Small-file optimization (inline data)

Files ≤100 bytes store their content directly in the inode. Benefits:

(Issue note: not in a user-sealed dataset. The inode is sealed by the pool's
metadata key, which every mount unwraps with no session, so such a dataset's
regular files keep their bytes in extents under its own key, and an older
inline file is cut over at its next write. An interim until per-dataset
metadata keys; PRODUCTION-PLAN T0.94, T0.95.)

- No extent allocation (saves ≥4 KiB of device space per tiny file).
- No extent-tree lookup (faster reads).
- Reduces fragmentation on workloads with many tiny files.

Cutover: a write that grows the file past 100 bytes migrates to extent storage:

1. Allocate an extent.
2. Write the combined (existing inline + new) data to the extent.
3. Update the inode: `si_data_kind = STM_DATA_EXTENT`, `si_extent_tree_root = <new extent tree root>`.
4. The inline space becomes reserved (44 bytes padding + unused 100-byte union).

Sparse growth by truncate follows the same one-way cutover but writes only
an existing inline prefix, padded to one 4 KiB block. An empty inline file
requires no data extent. Publish the new logical size only after preserving
that prefix; the remaining range consists of holes and reads as zero. Neither
recordsize nor the logical file size controls an allocation for this operation.
Growing an extent-backed file likewise accepts an arbitrary byte length;
the block-alignment restriction belongs to the existing shrink primitive.
No on-disk layout or wire change is needed.

Reverse direction (truncate from large to tiny): the inode could migrate back to inline, but we skip this — truncation to tiny is rare, and the code complexity isn't worth it. Once extent-backed, stays extent-backed.

#### 11.3.4 Per-dataset inode numbering

Each dataset has its own inode number space starting at a reserved root (`STM_ROOT_INO = 1`). The next number to assign is not stored: a mount derives it as one past the highest inode record. Monotonic within a dataset; inode numbers are not globally unique across datasets (they're unique within the dataset's tree).

**Freeing (vote 186).** A freed inode below the dataset's highest record has its record deleted and its number retired once nothing else is keyed to it (xattrs, dirents, extents; until then it stays FREED, and the create that reuses it clears them): a record above it outlives it, so the derived next number stays past it across any remount. The highest record, freed, stays as a FREED record, the anchor, and the next allocation takes it back with `si_gen` and the change version bumped. Only a fresh allocation raises the highest record, so the inode table holds the live inodes and the anchor, besides the FREED records a cleanup left records for, a failed create's or link's rollback freed, or a pool written before this rule still holds (each reused by a scan in key order after the anchor).

**The number space (votes 189, 190, 191).** 9P's `qid.path` carries 48 bits of the inode number (the rest names the dataset or the snapshot: section 20 of the reference, `docs/reference/20-9p.md`), so an inode number above `2^48 - 1` would have no `qid.path`. No number is issued past `STM_INODE_INO_MAX` (`2^48 - 1`): a create then reuses a FREED record at or below it or answers `ENOSPC`. Retiring spends a fresh number on the next create, so a dataset keeps a reserve of FREED records, the smaller of 4096 and a sixteenth of its live inodes: in a dataset of 16 or more live inodes a create-then-rename save takes a kept number back instead of a fresh one (below 16 the reserve is 0). The reserve is bounded at every `next_ino` and follows the live inodes down, because a kept record holds its space and only its own dataset's creates can reuse it: while a dataset holds more FREED records than its share now, each free retires one more, so an emptied dataset keeps only its anchor and the pool gets the rest back (a reserve kept without bound walled every dataset of the pool off from creating, and reserves kept at each dataset's peak added up across datasets emptied in turn). A dataset that has taken `2^48 - 1` fresh numbers can therefore only reuse, which a dataset creating a million files a second reaches after nine years. A snapshot rollback raises the gen and change-version floors past the discarded tree's records and past every record retired this mount (the scan cannot see those), so a handle to a retired file stays stale. Modelled in `specs/inode.tla` (`Retire`, `EnableRetireModel`, `inode_retire_max_buggy.cfg`, `inode_retire_rollback*.cfg`).

AD binding (§7.6.1) includes `dataset_id` so inodes with the same number in different datasets don't collide cryptographically.

### 11.4 Directory format

Directories use the same Bε-tree as file data; directory entries are records in the main tree keyed by hashed filename.

#### 11.4.1 Dirent record

```c
struct stm_dirent {
    le64    dir_ino;            // parent directory (implicit in key)
    le64    child_ino;          // inode this dirent points at
    le64    child_gen;          // child's si_gen at time of link (optional validation)
    uint8_t child_type;         // DT_REG / DT_DIR / DT_LNK / DT_FIFO / ...
    uint8_t name_len;           // byte length of name
    uint8_t name[];             // UTF-8 name bytes (no NUL terminator)
};
```

Key format:
```c
struct stm_dirent_key {
    be64    sk_ino;             // dir_ino
    uint8_t sk_type;            // STM_KEY_DIRENT
    be64    sk_hash_probe;      // fnv1a(name) + probe offset for collision
};
```

The `hash_probe` field is `fnv1a(name)` for the first attempt. On hash collision (two different names with same fnv1a), the new entry uses `hash + 1`, `hash + 2`, etc. — open-addressing probe sequence. No name new to its directory is placed past `UINT64_MAX - 3`, the last probe a listing's cursor can resume after; a chain that reaches it is full. (A name an older build placed there keeps its slot, also when a rename replaces it.) The stored dirent includes the actual name so readers can verify.

#### 11.4.2 Lookup protocol

`name → child_ino`:

1. Compute `h = fnv1a(name)`.
2. Probe `(dir_ino, STM_KEY_DIRENT, h + 0)`, `(dir_ino, STM_KEY_DIRENT, h + 1)`, ...
3. At each hit, compare stored `name` to query `name` byte-for-byte.
4. Match → return `child_ino`. No match after bounded probe count (e.g., 64) → return `ENOENT`.

Most names have unique fnv1a hashes; probe chain almost always terminates at probe 0 or 1. Pathological collision cases still work correctly, just slower. The chain ends at the first empty slot; a tombstone keeps it going. Every probe is a point lookup, the snapshot lookup's included; a removal's walk past `j` too, one for each slot it reads.

**Removal (vote 186).** Unlinking the live record at probe `j` deletes it when no record past it can be reached through it, and leaves a tombstone otherwise. A record that `j` could be on the way to lies within `j+1 .. j+63` (its chain starts at or before `j` and is at most 64 long), so a walk forward from `j` decides: an empty slot first means `j` guards nothing and the tombstones passed are dead too; a live record or a whiteout first means `j` becomes a tombstone; 63 tombstones mean `j` goes but they stay (they may guard further on). With `j` deleted, the run of tombstones just before it is dead. `j`'s own delete comes first: it is the unlink, and a failure leaves the name as it was; the tombstones before `j` may be on `j`'s own chain. A trim that fails afterwards leaves a dead tombstone, which no lookup or listing notices; the unlink still succeeds. Whiteouts are never trimmed. A slot the walk cannot read counts as one that guards, so another name's unreadable record never fails an unlink. The fs layer trims at most two tombstones per unlink, the run before `j` first. Nothing sweeps the rest (vote 188): a tombstone written before vote 186, or left by a trim's cap or failure, goes only when a later unlink's walk reaches it. Modelled in `specs/dirent.tla` (`NoDeadTombstone`, the trim buggy cfgs).

#### 11.4.3 Directory scaling

For directories with many entries:

- B-tree nature of the underlying structure means insertion / lookup is O(log n) in the total tree.
- `readdir(3)` does a range scan: from `(dir_ino, STM_KEY_DIRENT, 0)` to `(dir_ino, STM_KEY_DIRENT, UINT64_MAX)`. Returns entries in hash order (not lexicographic — applications that want sorted output sort client-side).
- For directories with >100k entries, performance stays O(log n) per lookup; `readdir` is proportional to directory size.

#### 11.4.4 `.` and `..`

Not stored as real dirents. Computed:

- `readdir` synthesizes `.` (this_ino) and `..` (parent_ino) as the first two entries.
- `lookup(name=".")` returns the current directory inode.
- `lookup(name="..")` returns the parent (stored in an inode-level field or derivable from path walk).

Saves two dirent entries per directory — not a huge win, but saves tree traffic.

#### 11.4.5 Case-insensitivity

Per-dataset property (`casesensitive` in §8.4.2):

- **`sensitive`** (default): names are byte-literal. `FILE` and `file` are different.
- **`insensitive`**: name hash computed over the Unicode-normalized-lowercase form (NFKD + lowercase). Lookup normalizes query too. Stored name retains original case.
- **`mixed`**: stores lowercase hash for lookup but allows original-case display. Matches macOS/APFS behavior.

Normalization uses the Unicode 16.0 table (libunistring or embedded).

### 11.5 Extended attributes (xattr)

Stored in the main tree using `STM_KEY_XATTR`. Structure identical to dirents but different keyspace; a remove follows the dirent removal rule of §11.4.2 (`specs/xattr.tla`):

```c
struct stm_xattr_key {
    be64    sk_ino;             // owning inode
    uint8_t sk_type;            // STM_KEY_XATTR
    be64    sk_hash_probe;      // fnv1a(name) + probe
};

struct stm_xattr {
    le32    value_len;          // bytes of value
    uint8_t name_len;           // bytes of name
    uint8_t name[];             // xattr name (up to 255 bytes)
    uint8_t value[];            // xattr value (up to 64 KiB)
};
```

#### 11.5.1 Namespaces

POSIX xattr namespaces:

- `user.*`: user-controlled, permission-checked via file permissions.
- `system.*`: system-managed (ACLs). Only root can modify.
- `security.*`: SELinux / security labels.
- `trusted.*`: root-only, for system-specific metadata.

Stratum preserves namespace semantics. Namespace enforcement at the API layer.

#### 11.5.2 Size limits

- Name: ≤ 255 bytes (POSIX `XATTR_NAME_MAX`).
- Value: ≤ 64 KiB per attribute.
- Total xattrs per inode: bounded by tree size (no hard cap).

Larger xattr values would work in the tree structure but hit btree-node boundaries inefficiently; 64 KiB fits in a node cleanly.

### 11.6 File data

Regular files store data in an **extent tree**, a per-file Bε-tree keyed by `(file_offset)` with extent-record values.

#### 11.6.1 Extent record

From v1's Phase D work, carried forward with multi-device updates:

```c
struct stm_extent_v2 {
    stm_paddr_t se_paddr;       // 8 B — (device_id: 16, offset: 48)
    le64        se_write_gen;    // 8 B — txg at encrypt (nonce uniqueness)
    le32        se_dlen;         // 4 B — logical byte length (pre-compression)
    le32        se_clen_and_comp; // 4 B — low 24: stored length; high 8: compression algo
    le64        se_xxh;           // 8 B — xxHash3-64 (unencrypted) or 0 (encrypted, AEAD tag is integrity)
};
```

32 bytes per extent record. Matches v1's Phase D #7 design with multi-device paddr.

Extent size: up to `recordsize` (default 128 KiB, per-dataset property §8.4.2). Larger files have many extents; the extent tree is a Bε-tree.

#### 11.6.2 Extent tree key

```c
struct stm_extent_key {
    be64    sk_ino;             // (dataset-local) inode number
    uint8_t sk_type;            // STM_KEY_DATA
    be64    sk_offset;          // byte offset within file
};
```

Lookup: "what extent(s) cover byte range [X, Y) of inode N?" → range scan.

#### 11.6.3 Sparse files

Gaps between extents are implicit — no record = hole. Reads from a hole return zeros. Writes to a hole allocate a new extent.

`lseek(fd, off, SEEK_HOLE)` / `SEEK_DATA` enumerates holes by scanning the extent tree.

#### 11.6.4 Extent coalescing

Adjacent same-key-type extents are coalesced on write where possible:
- New write extends an existing extent's range without gap → merge.
- Two COW-written extents end up adjacent after commit → merge at scrub-like background pass.

Aggressive coalescing at write time helps small-IO workloads. Background coalescing during scrub helps long-term fragmentation.

### 11.7 Timestamps

Four timestamps per inode, 96-bit each:

| Timestamp | Updated when | Notes |
|---|---|---|
| `btime` (birth) | Inode creation | Immutable after create. Exposed via `statx(2)`. |
| `atime` (access) | File read | `relatime` default (only update if atime < mtime or > 24h old). Can be disabled per-dataset. |
| `mtime` (modify) | Content write | Always updated on writes. |
| `ctime` (change) | Metadata change | Updated on any inode field change (perms, owner, nlink, xattr, extent change). |

Successful regular-file truncation marks mtime/ctime for update even when
the requested length equals the current length, including O_TRUNC on an
empty file. Data, size and seals remain unchanged in that case; same-size
truncation is still allowed under seals. Zero-length writes remain no-ops.

All four support nanosecond resolution. `statx` (Linux 4.11+) exposes them cleanly; older interfaces (`stat`) expose second resolution.

#### 11.7.1 relatime semantics

For atime:
- Update only if `atime < mtime` (file accessed since last modification).
- Update only if `atime` is older than 24 hours (catch-up update).
- Skip update entirely if dataset has `atime=off`.

relatime is the default because strict atime on every read is a write amplification disaster. Users who need real atime set `atime=on`.

#### 11.7.2 Timestamp ordering invariant

`btime ≤ ctime ≤ mtime` should hold at all times (mtime updates also update ctime; modification implies metadata change). Not strictly enforced at the filesystem level — applications can forge timestamps via `utimensat(2)` — but should be natural under normal use.

### 11.8 Locking

#### 11.8.1 Advisory only

- **`flock(2)`**: advisory whole-file lock (LOCK_SH, LOCK_EX, LOCK_UN). Supported.
- **`fcntl(F_SETLK)`**: advisory byte-range lock. Supported.
- **`fcntl(F_SETLKW)`**: blocking version. Supported.
- **`fcntl(F_OFD_SETLK)`**: open file description locks (Linux). Supported.

No mandatory locking. Period.

#### 11.8.2 Lock state storage

Lock state is held in RAM by the stratum daemon, keyed by `(connection, inode, range)`. Survives the life of the connection. Not persisted across crashes (advisory locks are inherently ephemeral).

On connection close (or crash), all locks held by that connection are released automatically.

#### 11.8.3 Cross-client lock semantics

Each 9P connection has its own view of locks. `flock` from one connection blocks another connection's `flock`. This is the standard multi-client locking behavior.

### 11.9 ACLs

POSIX ACLs via xattr. Standard encoding:

- `system.posix_acl_access`: access ACL for the file/directory.
- `system.posix_acl_default`: default ACL for new entries in a directory (inherited).

Encoding: per POSIX.1e; same binary layout as Linux `getxattr`/`setxattr` produces. `getfacl`/`setfacl` tools work unmodified.

#### 11.9.1 ACL evaluation

On access check:
1. If the acting UID/GID matches the owner's exact entry → use those perms.
2. Else check named user entries.
3. Else check owning group and named group entries.
4. Else use "other" entry.
5. Mask applied to named-user/named-group/owning-group.

Implementation lives in the 9P server's authorization layer; ACL xattr is just storage.

#### 11.9.2 No NFSv4 ACLs at v2.0

NFSv4 ACLs (different from POSIX ACLs) have a richer permission model but aren't widely used on Linux. Post-v2.0 via feature flag if demand emerges.

### 11.10 Flags (chattr-style)

Per-inode flags (subset of Linux's `chattr` flags):

- `STM_IFLAG_IMMUTABLE` (`chattr +i`): no content modification, no link, no unlink, no rename, no chmod/chown.
- `STM_IFLAG_APPEND_ONLY` (`chattr +a`): can only append; no truncate, no overwrite.
- `STM_IFLAG_NODUMP` (`chattr +d`): backup tools should skip.
- `STM_IFLAG_NOCOW` — disables COW for this file. *Not* supported; conflicts with our integrity model. Setting returns `-EOPNOTSUPP`.
- `STM_IFLAG_COMPRESS` / `STM_IFLAG_NOCOMPRESS` (`chattr +c` / `+C`): force per-file compression on/off regardless of dataset default.
- `STM_IFLAG_ENCRYPT` — informational only; encryption is dataset-scoped, not per-file.

Set/cleared via `ioctl(FS_IOC_SETFLAGS)` (Linux) or stratum-specific 9P extension.

### 11.11 Special files

All standard POSIX special-file types:

- **Symlinks** (`S_IFLNK`): target stored in `si_symlink_target` (inline, up to 100 bytes) or via extent tree (for longer targets). `readlink` returns the stored target.
- **FIFO / named pipe** (`S_IFIFO`): exists in the namespace; reads/writes handled by the OS-level FIFO mechanism (Linux kernel maintains the actual pipe buffer). Stratum just stores the inode.
- **Socket** (`S_IFSOCK`): same as FIFO — namespace presence only. Actual socket communication is OS-level.
- **Character device** (`S_IFCHR`): `dev_t` in `si_device.{dev_major, dev_minor}`. `mknod` creates; opens route to the device driver.
- **Block device** (`S_IFBLK`): same as char device.

FIFOs, sockets, and device nodes don't have associated data — their mode bits + minimal metadata (dev_t for devices) are all that's stored.

### 11.12 Reflinks

Reflinks are O(1) copies that share underlying storage until a write triggers COW.

#### 11.12.1 API

- `ioctl(fd_dst, FICLONE, fd_src)`: clone src to dst.
- `copy_file_range(fd_in, off_in, fd_out, off_out, len, FICLONE_RANGE)`: partial clone.
- `stratum reflink <src> <dst>`: CLI.
- 9P extension `Treflink` (§10.2).

#### 11.12.2 Mechanism

1. Allocate a new inode for the destination (or use existing).
2. Iterate the source's extent tree.
3. For each extent, insert a copy into the destination's extent tree.
4. Increment the allocator refcount on each extent's backing storage (§6.4.1).
5. Time: O(source extents). For a 1 TiB file with default extent size, ~8M extents → seconds.

#### 11.12.3 Cross-dataset reflinks

Allowed if:
- Both datasets are unencrypted, OR
- Both datasets use the same encryption key (inherited or explicit-same).

Otherwise, return `-EXDEV` (caller must do full copy instead).

Checked via dataset key metadata (§7.3.2): compare the wrapped key IDs; if identical, share is safe.

### 11.13 Hard links

Same-dataset only.

#### 11.13.1 API

- `link(2)`: POSIX link.
- `linkat(2)`: with fd relative.

Cross-dataset attempts (`link` where src and dst are in different datasets) return `-EXDEV`.

#### 11.13.2 Mechanism

1. Verify source and destination parent are in the same dataset.
2. Resolve source to an inode.
3. Increment source inode's `si_nlink`.
4. Insert a new dirent in the destination's parent directory pointing at the source's inode number.

O(log n) — two tree ops (inode update + dirent insert).

#### 11.13.3 Unlink with refcount

`unlink(2)` on a hard-linked file:

1. Remove the dirent.
2. Decrement `si_nlink`.
3. If `si_nlink == 0` and nobody has the inode open: free the record, and drop its extents, xattrs and lock records.
4. If `si_nlink == 0` and somebody has it open: keep everything and set `STM_INO_FLAG_ORPHAN`, the state an `O_TMPFILE` inode has. The last close frees it.

The inode index counts the opens, in RAM, one count per inode over all connections, beside the inode's lock slot. The count and the record change under one lock, the index's, so which of 3 and 4 applies is decided as the record is written, and an open waits for no writer. A rename onto a name, and `rmdir`, take the same path; a directory removed while open answers `ENOENT` to every name operation in it.

An inode can have more extents, xattrs or entries than one commit has room to drop. Its name then goes alone, and the orphan goes a few records at a time, a commit between, its own record last. Each step raises the generation first, in the same hold of the index's lock as it asks whether somebody has the inode open: an open by the number it had fails, and nobody reads what is left (`specs/free_steps.tla`).

A crash loses the counts and leaves the orphans. The first allocation or free in a dataset after a mount walks its records once, and lists them; each create, remove and rename in that dataset then frees two. An operation on a file or a name that the pool has no room for frees up to 64 at a time and starts again, until it fits or none of those it tried could be freed; it tries at most 64 that cannot, for each may cost a commit, and the next such operation goes on past them. Operations refused at once wait for each other's frees: none answers that there is no room while an orphan there was as it was refused has not been tried since (`specs/left_two.tla`), but for one whose last close still runs. A client may send its next request without waiting for the answer to a close, so on one connection that request waits: refused for room, it is tried again once the closes sent before it have ended (`specs/pool_order.tla`). Between connections there is no such order. One that cannot be freed hides no other (`specs/left_list.tla`). A mount frees none: the head of a dataset that only receives must not change by itself. Models: `specs/fid.tla` (the open model) and `specs/inode.tla` (`UnlinkOpen`).

### 11.14 Interactions with other subsystems

- **§3 Concurrency**: inode reads/writes go through the MVCC reader/writer protocol. Dirent tree operations (mkdir, unlink) serialize at the commit point.
- **§6 Allocator**: extents allocated through the standard allocator; reflinks bump refcounts; unlinks decrement.
- **§7 Crypto + integrity**: extents encrypted with AEAD; AD includes `(dataset_id, ino, offset)` ensuring cross-inode attacks fail.
- **§8 Namespace**: per-dataset inode numbering; case-sensitivity property; encryption inheritance.
- **§10 Client interfaces**: FUSE shim translates POSIX syscalls to 9P ops implementing this surface.

### 11.15 Open questions

- **Inline data size**: 100 bytes fits in the 256-byte inode. Could bump to 200 bytes by tightening the reserved region; tradeoff is less future headroom.
- **Coalescing policy**: aggressive at write vs conservative (coalesce at scrub only). Current plan: both — cheap adjacency check at write, periodic pass at scrub.
- **Timestamp precision in practice**: nanosecond resolution stored, but most apps only care about ms/s. Overhead is tiny; stick with ns.
- **.  / .. handling**: computed vs stored. Current plan: computed (saves 2 dirents per directory). Adds minor readdir complexity.
- **Directory hash function**: fnv1a (v1) vs xxHash3-64. fnv1a is simpler; xxHash3 is faster and better-distributed. Probably xxHash3 in v2.
- **NOCOW** behavior: refuse vs silently accept. Refusing is clearer (apps know NOCOW won't work); silent-accept would hide conflicts.
- **Per-file compression override via flags**: support `chattr +c/+C`? Yes — useful for overriding dataset default on specific files.
- **Symlink target length**: 100 bytes inline, extent tree beyond. Is 100 bytes enough for the common case? Linux `PATH_MAX` is 4096 but most symlinks are much shorter.

### 11.16 Summary

The POSIX surface is deliberately conservative — we implement the common Linux/macOS baseline thoroughly, skip legacy quirks, and add modern extensions (statx with btime, reflink, relatime default).

Key commitments:

1. **256-byte inode**, power-of-2, 4 timestamps at ns resolution, tagged data union (extent/inline/symlink/device).
2. **Inline small-file data** up to 100 bytes. Migrates to extent on growth; doesn't reverse.
3. **Hash-indexed B-tree directories** with open-addressing probe chain for collisions. Scales to very large directories.
4. **Xattr via separate keyspace** in the main tree. Max 64 KiB per value.
5. **Advisory-only locking**: flock, fcntl, OFD locks. No mandatory.
6. **POSIX ACLs** via `system.posix_acl_access` / `system.posix_acl_default` xattrs.
7. **Reflinks** O(1) within/across-dataset-if-encryption-compatible. Hard links same-dataset only.
8. **Special files** standard POSIX: symlinks, FIFOs, sockets, device nodes.
9. **Common chattr flags**: IMMUTABLE, APPEND_ONLY, NODUMP, COMPRESS / NOCOMPRESS. NOCOW explicitly unsupported.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 12. I/O paths

**STATUS**: COMMITTED

*(Integration document. No new design decisions — narrates how the subsystems in §§3-11 compose for each operation. Refers heavily to earlier sections.)*

### 12.1 Goals

- Enumerate every significant I/O path from client request to durable completion.
- Make the **invariants** at each step explicit — what holds before, during, after.
- Cover happy path + partial failures + full crashes.
- Serve as the reference for implementers: "which subsystem is responsible for what at which point."

### 12.2 Notation

Throughout this section:

- Operations in `monospace` refer to specific functions or 9P ops.
- `→` = "causes" or "invokes."
- `‖` = "in parallel with."
- Invariants at step boundaries shown as `⊢ <condition>`.
- References to prior sections: `[§3.7.3]` etc.

---

### 12.3 Read path

**Trigger**: client issues a read op (9P `Tread` or equivalent via FUSE).

#### 12.3.1 Happy path

```
1. 9P Tread received → fs/read.c dispatches to read handler.
   ⊢ Connection authenticated [§10.10]
   ⊢ Connection has valid namespace, fid resolves to an inode.

2. Acquire reader snapshot of tree root:
     epoch = epoch_enter()                             [§3.6]
     root = atomic_load(&fs->current_root)
   ⊢ Reader sees a consistent tree snapshot.

3. Walk main tree for (dataset_id, ino, STM_KEY_DATA, offset):
     extent = tree_lookup(root, key)
   For each metadata node visited:
     verify_merkle_path(node)                          [§7.13.2]
   ⊢ Metadata integrity verified to root.

4. For each covering extent:
     read_from_disk(extent.paddr, extent.clen)          [§9 block layer]
     verify_integrity(bytes, extent):
       if encrypted: aead_decrypt(bytes, key, nonce=(paddr,txg,seq), ad)  [§7.5]
       else:         check xxhash3(bytes) == extent.xxh                    [§7.17]
     if compressed: decompress(bytes) → plaintext

   ⊢ Returned data is authentic (either AEAD-verified or csum-verified).

5. Copy plaintext to caller's buffer.
6. epoch_exit(epoch)
7. Reply 9P Rread.
```

#### 12.3.2 Performance

- Tree traversal: O(log n) metadata nodes, each a cache hit in the common case (W-TinyLFU cache §6.6.4).
- Disk read: one async submission via io_uring [§9.4.3].
- Decrypt: AEGIS-256 at ~6 GB/s/core or XChaCha20-SIV at ~0.4 GB/s/core [§7.5.2].
- Decompression (if enabled): LZ4 ~5 GB/s/core; ZSTD ~1 GB/s/core.

Target p99.9: 500 µs on cache miss (§4.14 VISION budget).

#### 12.3.3 Partial failures

- **Metadata csum / Merkle mismatch**: report to error log, attempt repair from redundancy [§7.15]. Retry read. If unrepairable → return `-EIO`.
- **Decrypt tag mismatch**: same as csum failure. AEAD guarantees plaintext is never returned if tag fails.
- **Block device transient error**: retry up to 5 times with backoff [§9.11.2]. Escalate to permanent → redundancy repair.
- **Device gone**: fail with `-EIO` unless another device has the data [§9.11.4]. Redundancy profile determines outcome.
- **Reader epoch held too long** (> 30 s): forcibly released [§3.6.5]; reader's next op fails, must retry.

#### 12.3.4 Sparse file reads (holes)

Tree lookup returns `-ENOENT` for offsets in a hole. Read handler:
- Fills caller's buffer with zeros.
- Does not allocate or write anything.
- No integrity check (no data to verify).

---

### 12.4 Write path

**Trigger**: client issues a write op (`Twrite`).

#### 12.4.1 Happy path (buffered, pre-commit)

```
1. 9P Twrite received → fs/write.c dispatches.
   ⊢ Connection authenticated, dataset is not readonly.

2. epoch = epoch_enter()  [§3.6]

3. Check permissions: file perms, ACLs, per-dataset quota.

4. For each block to write:
   a. If dataset uses CoW (always, in Stratum) and current file
      has existing extent at this offset:
         plan read-modify-write for partial-block boundaries.
   b. Prepare new extent:
         - Compress (optional, per dataset.compression):      [§11.6.1]
             compressed, clen = compress(plaintext, dlen)
         - If encrypted:
             tag, ciphertext = aead_seal(dataset_key,
                                          nonce=(paddr,txg,seq),
                                          ad=stm_ad_extent(...),
                                          compressed)          [§7.5]
             payload = ciphertext || tag
         - Else:
             xxh = xxhash3_64(compressed)                      [§7.17]
             payload = compressed
         - Allocate disk space:
             paddr = stm_alloc_stripe(length, device_class,
                                       dataset.redundancy)     [§6.7]
         - Write to block layer:
             submit_write_fixed(paddr, payload)                [§9.4.3]
         - Build extent record with (paddr, write_gen=current_txg,
                                      dlen, clen, comp, xxh).

5. Insert extent record into the fs tree via Bw-tree delta chain [§3.4]:
      cas_prepend(node.chain, new_delta)
   ⊢ Write is now visible to new readers (via MVCC delta chain).
   ⊢ Not yet durable — will be durable after next commit.

6. If consolidation threshold hit (chain length ≥ 8):
      try_consolidate(node)                              [§3.4.3]

7. Update inode metadata (mtime, ctime, si_size if extended):
      append update-delta to inode's tree node.

8. epoch_exit(epoch)
9. Reply 9P Rwrite.
```

#### 12.4.2 Performance

- Compression: LZ4 ~3 GB/s/core write-side; ZSTD ~0.5–1 GB/s/core.
- AEAD encrypt: matches decrypt bandwidth [§12.3.2].
- Allocation: O(log n) on the allocator tree [§6.3], O(1) on in-RAM SDArray.
- Disk write: async via io_uring data ring.
- Commit accumulation: no I/O on the client thread; completes at next txg.

Target p99.9: 2 ms for small writes, limited by the fsync-is-a-separate-op rule.

#### 12.4.3 The fsync path

If the client calls `fsync` (9P `Tsync` [§10.2]):

```
1. Handler calls commit_request() on the coordinator [§3.7].
2. Coordinator may be:
   - Idle: initiate commit immediately.
   - Already committing: this fsync joins the next batch.
   - Accumulating: this fsync triggers a commit.
3. Handler waits for commit completion (barrier).
4. Reply 9P Rsync.
```

Commit path detailed in §12.5.

#### 12.4.4 Partial failures

- **Allocation failure (ENOSPC)**: return `-ENOSPC` to client. No side effects — the write never happened.
- **Compression failure**: fall back to uncompressed for this extent. Tag extent record accordingly.
- **Encryption failure**: fatal; abort the op with `-EIO`. Crypto should not fail in practice — this indicates a serious bug.
- **Disk write failure**: free the just-allocated blocks [§6.8 PENDING mechanism]; return `-EIO`. If redundancy available, retry on a different stripe.
- **Delta-chain CAS failure (another writer prepended)**: retry. CAS failure is common under load; back off briefly and retry.

---

### 12.5 Sync path (txg commit)

**Trigger**: fsync request, 5-second timer, memory pressure, or writer-count threshold [§3.7.1].

Carries forward v1's three-phase sync, extended to four phases for multi-device [§3.7.3, §5.6].

#### 12.5.1 Phase 0: freeze

```
1. Acquire commit-coordinator role via CAS on fs->commit_state.   [§3.7.2]
   On success: commit_epoch = current_epoch.
   On failure: this sync merges into the winner's txg.

2. Freeze delta chains:
   For each Bε-tree node with non-empty chain:
     freeze chain head at chain_head(node) at commit_epoch.
   New writer deltas after this point go to the NEXT txg.
   ⊢ Writers continuing in parallel don't affect the committing txg.

3. Snapshot pool state: enumerate dirty nodes for consolidation.
```

No disk I/O in Phase 0 — all in-memory.

#### 12.5.2 Phase 1: reservation uberblock

```
1. Build reservation uberblock per device:
     ub.gen = current_gen + 1
     ub.tree_roots = PRE-flush (not yet consolidated)
     ub.merkle_root = PRE-flush merkle root
     ub.roster = current roster
     ub.csum = blake3(ub)                               [§5.4]

2. For each device in roster, submit parallel write of ub to
   the OPPOSITE ring slot + fsync:                       [§5.6.2]
     write(device, ring_slot(current+1 mod ring_size), ub)
     fsync(device)                                       [§9.8.2]

3. Wait for QUORUM of devices to confirm.                [§5.5.2]
   ⊢ If quorum succeeds: a crash from here recovers to the PRE-flush
     tree, losing only this txg's session updates. Still-safe.
   ⊢ If quorum fails: abort commit, release coordinator, return
     error. Pool state unchanged.

4. Mark BEHIND any devices that didn't confirm.
```

#### 12.5.3 Phase 2: flush (parallel)

```
For each dirty Bε-tree node (consolidation):
  1. Walk delta chain, build fresh consolidated base node.   [§3.4.3]
  2. Compute node's merkle hash = blake3(encoding || child_hashes).
     [§7.12]
  3. Allocate stripe from allocator:                       [§6.7]
     Respect dataset.redundancy (mirror / rs / lrc).
  4. If encrypted: aead_seal as in §12.4.1 step 4b.
  5. Submit stripe writes across devices.                  [§9.4.3]
  6. Record new bptr (old bptr freed to PENDING in allocator).

Aggregate:
  7. Propagate hashes up to tree root.                     [§7.12]
  8. Compute new pool_merkle_root.                         [§7.11.3]

Phase 2 is internally parallel (thread pool consolidates multiple
nodes concurrently). All writes submitted via io_uring data ring.

⊢ Phase 2 writes are orphan until Phase 3 references them.
⊢ A crash here: Phase 2 writes exist on disk but no uberblock
  references them. Next mount selects Phase 1 reservation.
  Those orphan blocks are implicitly free.
```

#### 12.5.4 Phase 3: final uberblock

```
1. Build final uberblock per device:
     ub.gen = current_gen + 2
     ub.tree_roots = POST-flush
     ub.merkle_root = POST-flush
     ub.key_schema = current

2. For each device, submit parallel write + fsync to NEXT ring slot.

3. Wait for QUORUM of devices to confirm.
   ⊢ If quorum succeeds: commit is durable. Advance fs->gen to
     current_gen + 1.
   ⊢ If quorum fails: commit aborts. Pool state logically at Phase 1
     reservation. In-memory state must reconstruct — retry commit.
```

#### 12.5.5 Phase 4: publish

```
1. Atomically swing fs->current_root to the new post-commit root:
     atomic_store(&fs->current_root, new_root)           [§3.3.1]
   ⊢ New readers see post-commit state.
   ⊢ In-flight readers continue under their pre-commit snapshot.

2. Retire old delta chain bases and allocator PENDING blocks:
     for each retired object:
       retire(obj, commit_epoch)                         [§3.6.3]

3. Wake writers waiting on this txg's fsync.

4. Release commit_state → IDLE.

5. Advance allocator: PENDING → truly FREE for all blocks that were
   freed during this txg.                                [§6.8]
```

#### 12.5.6 Timing

Typical commit latency targets:
- Phase 0 freeze: microseconds.
- Phase 1 fsync: 1-10 ms depending on storage (NVMe fast, HDD slow).
- Phase 2 flush: O(dirty nodes) × consolidation cost. 1-50 ms typical.
- Phase 3 fsync: same as Phase 1.
- Phase 4 publish: microseconds.

Total: 3-100 ms depending on workload. p99.9 target: 10 ms [§4.14 VISION].

---

### 12.6 Rollback path

**Trigger**: admin invokes `stratum snapshot rollback <snap>`.

Rollback reverts a dataset to a specific snapshot. The dataset's live tree root becomes the snapshot's tree root; writes after the snapshot are discarded.

#### 12.6.1 Happy path

```
1. Verify precondition: no clones of the target snapshot exist
   (would force promote first) [§8.6.2].

2. Acquire commit coordinator (rollback is a specialized txg).

3. Load the snapshot's tree root: R_snap = snapshot.tree_root.

4. Collect all blocks written since snapshot (via birth-txg):
   scan current tree for blocks with birth_txg > snapshot.created_txg.
   These are blocks that existed only in post-snapshot state.

5. Free the post-snapshot blocks via allocator:
   for each block: stm_alloc_free(paddr).
   Goes to PENDING; durable-free after commit.

6. Update the dataset index entry:
   dataset.tree_root = R_snap.
   dataset.rolled_back_from_snapshot = snapshot_id (for audit).

7. Commit via standard four-phase.                        [§12.5]
   ⊢ After Phase 3 durability: dataset tree is at snapshot state.
   ⊢ All blocks post-snapshot are in PENDING; Phase 4 makes them
     truly free.
```

#### 12.6.2 Encryption considerations

If the dataset is encrypted with AEAD-SIV and current txg is T:

- Pre-rollback, the dataset used dataset_key D with nonces (paddr, T-K, seq) for some recent K.
- After rollback, writes happen at txg T+1 onwards. Nonces (paddr, T+1, seq) differ from any pre-rollback use. No reuse.

This is carried forward from v1's R9-1 rollback-bump machinery — the `disk ss_gen > fs->gen` invariant (§3.7, §5.5) ensures nonce non-collision across rollback boundaries.

#### 12.6.3 Merkle reverify

After rollback, the dataset's merkle chain is back to the snapshot's state. The pool merkle root changes (different tree roots composed in). Next commit recomputes.

Scrub will eventually re-walk and verify; optional `stratum scrub --dataset <dataset>` to verify immediately.

#### 12.6.4 Partial failures

- **Allocation tree walk fails** (corruption detected): abort rollback; return `-EIO`; admin must scrub first.
- **Commit fails at Phase 1 quorum**: rollback aborts; original state preserved. No data loss (nothing was freed yet).
- **Commit fails at Phase 3 quorum**: Phase 2 wrote nothing durably (we didn't overwrite). Pool at Phase 1 reservation state. Next mount recovers cleanly.

---

### 12.7 Scrub path

**Trigger**: scheduled (weekly default) or admin-initiated (`stratum pool scrub`).

#### 12.7.1 Happy path

```
Scrub state: IDLE → RUNNING → COMPLETED (or PAUSED).       [§7.14.1]

1. Coordinator starts the scrub thread pool (one per device, IO-throttled).

2. For each device in parallel:
   a. Walk metadata tree rooted at ub.main_root:
      For each metadata node (Bε-tree, allocator, snap, CAS index):
        - read bytes.
        - verify merkle hash matches parent's claim.        [§7.13.3]
        - On mismatch: attempt repair [§7.15]; log.
      For each extent record encountered:
        - Verify the extent's integrity:
            read extent payload from disk
            if encrypted: aead_verify
            else: xxhash3_64 matches se_xxh                  [§7.17]
          On mismatch: repair [§7.15].

   b. Progress reported via /ctl/.../scrub/progress.

3. When all devices complete → state COMPLETED; persist results.

4. Event log entry:
      scrub_complete(pool, start_time, end_time, errors, repaired)
```

#### 12.7.2 IO throttling

Scrub respects `/ctl/.../scrub/priority`:
- `low` (default): ~10% of device bandwidth. Never visible on foreground p99.9.
- `medium`: ~30%.
- `high`: ~80%.

Implemented via token-bucket rate-limiting on scrub's submit rate.

#### 12.7.3 Pause / resume

```
State transition: RUNNING → PAUSED via /ctl/.../scrub/pause.
Persisted: (device, key, progress_offset) per device.
Resume: READ progress from persisted state, continue from there.
```

Pause/resume survives mounts — a scrub interrupted by shutdown can resume on next mount.

#### 12.7.4 Partial failures

- **Corruption found, redundancy available**: repair + log + continue.
- **Corruption found, no redundancy**: mark block as known-bad in `/ctl/.../unrecoverable`; log; continue.
- **Scrub worker thread crashes**: state rolled back to last checkpoint; scrub marked FAILED with diagnostics; admin re-initiates.
- **Device removed mid-scrub**: scrub for that device pauses at its current progress; resumes when device returns.

---

### 12.8 Mount path

**Trigger**: daemon startup, or `stratum pool import <pool>` (post-mount).

#### 12.8.1 Happy path

```
1. Read device UUIDs from all visible devices, group by pool_uuid.
   Identify target pool's device set.

2. For each device in the pool:
   a. Read all 4 labels [§5.3.1].
   b. For each label, validate csum and extract uberblock ring.
   c. Collect all valid uberblocks across labels.

3. Select authoritative uberblock:
   highest_gen = max(gen of uberblocks that have QUORUM across devices)
   selected_ub = the uberblock at highest_gen [§5.5.3].

4. Verify selected_ub.merkle_root matches expected Merkle state:
   - If --verify flag: full metadata walk + merkle verify [§7.13.1].
   - Else: trust the root for now; on-read and scrub will catch any
     issue [§7.13.2 and §7.14].

5. Open metadata trees:
     main_tree      = tree_open(ub.main_root, "main", dataset_id=0)
     for each device d:
       alloc_tree[d] = tree_open(ub.alloc_root[d], "alloc", device=d)
     snap_tree      = tree_open(ub.snap_root, "snap")
     cas_index      = tree_open(ub.cas_index_root, "cas")

6. Reconstruct in-RAM state:
   For each device in parallel:
     Walk alloc_tree[d] → build SDArray + xor filter [§6.10].

7. Read dataset index, instantiate datasets:
     for each dataset in index:
       instantiate per-dataset context (key slot, redundancy profile,
       inheritance-resolved properties).

8. Initialize janus connection (§7.9):
     connect to janus's Unix socket.
     request unwrap of current wrap key (interactive, if backed by
     passphrase).
     cache unwrapped dataset keys for each referenced dataset.

9. Mount-time gen bump:                                   [§5.6, §3.7.4]
     commit a fresh minimal txg that advances gen.
     ⊢ disk ss_gen > fs->gen is maintained across the mount boundary.

10. Start 9P server, listen for client connections.
11. Mark pool state: ONLINE. Set mount-time timestamp.
12. /ctl/.../state = ONLINE; event log entry logged.
```

#### 12.8.2 Emergency mount

If quorum is impossible:

```
--emergency flag required. --force-readonly required by default.

1. Mount without quorum check.
2. Use best-available uberblock per device.
3. Trust nothing by default; all reads go through scrub-like
   verification.
4. Writes refused (unless --force-readwrite with stern warning).
5. Goal: read data out; dump to a new pool; recover what's possible.
```

Logs prominent warnings at every op.

#### 12.8.3 Partial failures

- **No quorum-satisfying uberblock**: refuse to mount; suggest `--emergency`.
- **Uberblock with valid csum but inconsistent Merkle root**: refuse; suggest scrub or emergency.
- **Key agent unreachable**: refuse unless pool is unencrypted.
- **Key agent unwraps fail**: report which dataset can't be opened; admin can still access unencrypted datasets.
- **Tree open fails** (corrupt root): refuse; emergency recovery.

---

### 12.9 Unmount path

**Trigger**: `stratum pool export <pool>` or daemon shutdown.

#### 12.9.1 Happy path

```
1. Stop accepting new 9P connections.

2. Complete in-flight operations:
   - Wait for all outstanding reads to finish (their reader epochs
     drain naturally within a few hundred ms).
   - Wait for in-progress writes to complete.

3. Flush and commit all pending state:
     trigger_commit()                                      [§12.5]
     wait for Phase 3 durability.
   ⊢ All client-visible writes are durable.

4. Close all 9P connections gracefully.

5. Close trees (flushes any transient state):
     tree_close(main_tree)
     for each device: tree_close(alloc_tree[d])
     tree_close(snap_tree, cas_index)

6. Key material zeroed from memory:
     for each cached dataset key: sodium_memzero(key).

7. Close key agent connection.

8. Close block-device backends:
     for each device: io_uring_queue_exit; close fd.

9. Final state: pool marked OFFLINE.
   /ctl/.../state = OFFLINE; event log entry.
```

#### 12.9.2 Forced unmount

If clients refuse to disconnect or ops hang:

```
stratum pool export --force <pool>

1. Forcibly close all 9P connections (clients see abrupt disconnect).
2. Abort in-flight ops (best-effort; underlying writes may race).
3. Trigger commit.
4. Proceed with normal unmount.
```

Logs a warning; clients may need to reconnect cleanly via their own retry logic.

---

### 12.10 Hot ↔ Cold tier migration

**Trigger**: tiering policy engine decides data should migrate [§6.9]. Runs as background task.

#### 12.10.1 Hot → Cold (archival)

```
Given candidate extent E on dataset D:

1. Verify E is not actively being read/written (check via reader
   count + recent write timestamp).

2. FastCDC-chunk the extent's plaintext content [§6.9.2]:
     chunks = fastcdc(plaintext, avg=8MiB, min=1MiB, max=64MiB)

3. For each chunk:
     hash = blake3_256(chunk_plaintext)
     Look up in CAS index:
       hit: bump refcount on existing CAS entry. No new write.
       miss: allocate cold-tier blocks, aead_seal chunk with
             AD=stm_ad_cas(hash), write chunk, insert CAS entry
             with refcount=1.

4. Build new cold extent record containing chunk hashes (not paddrs):
     struct stm_cold_extent { hash[], lens[], ... }

5. Replace E's record in the fs tree:
     old_record (references paddrs) ← new cold_record (references hashes)
     COW via Bw-tree delta append.

6. Commit at next txg.

7. After commit durability, free E's original hot blocks via
   allocator. (Standard PENDING→FREE cycle.)
```

Result: the file appears unchanged to clients; data is now content-addressed in the cold tier with automatic dedup.

#### 12.10.2 Cold → Hot (re-hydration on write)

```
Write to a cold extent requires copy-up:

1. Read the cold chunks (AEAD-decrypt, reassemble).
2. Allocate new hot-tier paddr(s).
3. Write the modified content as a new hot extent.
4. Replace the cold-extent record with hot-extent record.
5. Dereference the cold chunks:
     for each chunk_hash:
       cas_refcount_decrement(hash).
       if refcount == 0: schedule GC [§6.9.3].
6. Commit.
```

#### 12.10.3 Policy engine

Simple heuristic at v2.0 (full learned model post-v2.0, NOVEL #6):

```
Candidate for hot→cold if:
  - extent not accessed in > 30 days, AND
  - dataset has tiering enabled, AND
  - cold-tier class (HDD) has free space.

Candidate for cold→hot if:
  - write to cold extent triggers (always re-hydrate).
  - or admin-triggered prefetch (future).
```

---

### 12.11 Error recovery

Cross-path error classification and handling.

#### 12.11.1 Transient errors

Retry with backoff [§9.11.2]:
- I/O failures on a single read (EIO, EBUSY).
- Kernel returning `EAGAIN` on uring submission.

Max retries: 5 with exponential backoff (10 ms → 160 ms). After max, escalate to permanent.

#### 12.11.2 Permanent errors

Escalate to redundancy layer:
- Unrecoverable read error on one device → read from mirror/RS/LRC [§7.15].
- Corrupted metadata block → attempt repair; if unrepairable, mark device DEGRADED [§7.16].

If redundancy is unavailable, return `-EIO` to caller; mark block as "known bad" in `/ctl/.../unrecoverable`.

#### 12.11.3 Device gone

Hot-unplug or driver reset:
- Block layer detects via completion errors + udev notification [§9.11.4].
- Pool transitions to DEGRADED.
- If redundancy tolerance exceeded → FAULTED (read-only).
- Device return → reconcile [§5.8].

#### 12.11.4 Integrity corruption (detected)

From Merkle mismatch, AEAD failure, or csum mismatch:
1. Log to `/ctl/.../events/corruption`.
2. Attempt repair via redundancy [§7.15].
3. If repaired → verify + log success.
4. If unrepairable → EIO to caller, mark for admin attention.

---

### 12.12 Crash recovery

The pool's state machine across crash boundaries.

#### 12.12.1 Possible post-crash states

Given any crash scenario, the on-disk pool is in one of these states:

| State | Description | Recovery action |
|---|---|---|
| **Clean txg** | Last commit's Phase 3 durable across quorum. | Mount normally. |
| **Reservation only** | Phase 1 reservation durable; Phase 2 writes may exist (orphan); Phase 3 not durable. | Mount selects Phase 1 uberblock (gen+1). Session state = pre-crash state. Orphan Phase 2 blocks are implicitly free. |
| **Partial Phase 3** | Some devices confirmed Phase 3, others didn't. | Quorum rule: if majority confirmed, Phase 3 is durable. Else Phase 1 reservation is authoritative. |
| **Device gone** | One or more devices inaccessible at boot. | Mount if quorum achievable; else refuse. Emergency mode for forensics. |
| **Torn uberblock** | A label's uberblock has invalid csum. | Skip that label; use next valid one. Other labels / devices still quorum-confirm. |
| **Corrupted metadata** | A non-uberblock metadata block has Merkle mismatch. | Mount with `--verify` detects at mount; without, detects on first read of affected subtree. Repair via redundancy. |

#### 12.12.2 Crash recovery protocol

On mount (§12.8), this is automatic:

```
1. Read all labels on all devices.
2. Find highest-gen uberblock with quorum.
3. That's the authoritative state.
4. Any device with gen < highest → mark BEHIND; reconcile.
5. Any device with gen > highest but NOT in quorum → it had a partial
   commit; its extra state is discarded. Mark BEHIND; reconcile to
   the authoritative gen.
6. Proceed with mount from the authoritative uberblock.
```

No data loss in any of these cases — worst case is losing the last uncommitted txg (which by definition wasn't durable before the crash).

#### 12.12.3 Nonce uniqueness across crashes

Key invariant: every nonce ever used to encrypt a disk block is unique (§7.4.2).

Preserved across crashes by:
- Mount-time gen bump ensures `fs->gen < disk ss_gen` [§5.6, §3.7.4].
- New writes after mount use `txg > last-crashed-txg`.
- Orphan blocks from failed commits are never referenced — the allocator frees them (implicitly, not in any tree).

No crash sequence can cause nonce reuse.

---

### 12.13 The global state machine

The pool's top-level state machine:

```
                  ┌─────────────┐
                  │   OFFLINE   │  (not mounted)
                  └──────┬──────┘
                         │ mount()
                         ▼
                  ┌─────────────┐
                  │  MOUNTING   │
                  └──────┬──────┘
                         │ quorum + key unwrap OK
                         ▼
     ┌───────────── ─┐    ┌──────────────┐
     │    ONLINE    │───→│  DEGRADED   │  (device(s) offline,
     │ (RW operable)│    │ (RO or RW)   │   quorum retained)
     └───────┬──────┘    └──────┬───────┘
             │                  │ tolerance exceeded
             │                  ▼
             │           ┌──────────────┐
             │           │   FAULTED    │  (RO only; admin intervention)
             │           └──────┬───────┘
             │                  │ admin repair / replace
             │                  ▼
             │           (return to DEGRADED or ONLINE)
             │
             │ export / shutdown
             ▼
     ┌──────────────┐
     │  UNMOUNTING  │
     └──────┬───────┘
            │
            ▼
     ┌──────────────┐
     │   OFFLINE    │
     └──────────────┘
```

State transitions logged to event log. State visible via `/ctl/.../state`.

---

### 12.14 Invariants across all paths

A consolidated list of invariants that MUST hold at every path boundary. Violating any → corruption → wedge.

| Invariant | Stated at | Enforcement |
|---|---|---|
| Nonce uniqueness | §7.4.2 | TLA+ spec `nonce.tla`; audit on every §7 change |
| `disk ss_gen > fs->gen` | §3.7, §5.6 | Mount-time gen bump; audit on every §5 change |
| Readers see consistent snapshot | §3.3 | MVCC root pointer; TLA+ spec `concurrency.tla` |
| Non-blocking writers | §3.4 | Bw-tree CAS; TLA+ spec |
| Merkle chain integrity | §7.13.2 | On-read verify; scrub |
| AEAD tag presence | §7.5 | AEAD-SIV construction |
| Allocator refcount ≥ 0 | §6.4 | Underflow = bug; wedge |
| Quorum on commit | §5.5.2 | Phase 1 + Phase 3 both confirm |
| PENDING block ≠ reallocable | §6.8 | Commit publishes before free-cycle |
| Key material zeroed on release | §12.9 | `sodium_memzero` on every unwrapped key |
| Dataset encryption immutable | §7.8 | Refused at attribute-set time |

These invariants are tested via:
- Unit tests (per-path happy + edge cases).
- Property-based tests (random operations against invariants).
- Fuzzers (random op sequences, crash injection).
- TLA+ model checking (for spec'd invariants).
- Audit loop reviewing every change that touches an invariant-related surface.

---

### 12.15 Summary

This section is the integration narrative. No new architecture — everything references §§3–11. Key commitments:

1. **Every I/O path is fully specified**: read, write, sync, rollback, scrub, mount, unmount, migration, error recovery, crash recovery.
2. **Invariants hold at every step**: stated and enforced via tests, specs, audits.
3. **Crash-safety is a property of the sync protocol, not per-op**: any crash at any point produces one of a small set of recoverable states.
4. **The state machine is small**: OFFLINE, MOUNTING, ONLINE, DEGRADED, FAULTED, UNMOUNTING. Transitions are logged.
5. **Nonce uniqueness is preserved across all paths and all crashes**: the single most load-bearing invariant.

Status: DRAFT → awaiting review, push-back, then COMMITTED.

---

## 13. Format versioning policy

**STATUS**: COMMITTED

*(Each subsystem documents its own on-disk format in its section. This section is the cross-cutting versioning policy: how formats evolve, how compat is maintained, what the stability promise means.)*

### 13.1 Goals and non-goals

**Goals**:

- v2.0 on-disk format is stable. Readers written at v2.0 keep working forever.
- Format evolution via feature flags without breaking backward readability (except for `incompat` flags).
- Self-describing: uberblock carries version + feature flags; any reader can tell whether it can handle the volume.
- Forward readability: an old reader encountering an unsupported feature refuses cleanly with a clear error message, not corruption or crash.

**Non-goals**:

- Backward compatibility with v1. Pre-v2.0 is throwaway (VISION §4.11). No migration tool; admins recreate from backups.
- Downgrade. Once upgraded to a higher version or with new flags, can't downgrade.
- Format flexibility for its own sake. Adding a feature flag is a commitment — we don't retire bits.

### 13.2 Decisions

From earlier docs:

- Pre-v2.0 throwaway (VISION §4.11, §5).
- ext4-style three-category feature flags (§5.9).

Decisions here:

- **Version field** `ub_version` in uberblock: monotonic integer. `1` at v2.0 release. Bumped only when the format's *structure* changes incompatibly (very rare).
- **Feature flags** are the primary evolution mechanism. Three 32-bit fields: `ub_flags_compat`, `ub_flags_ro_compat`, `ub_flags_incompat`.
- **Bits never reused**. A deprecated feature's bit stays allocated forever, documented in `docs/FEATURE-FLAGS.md`.
- **Little-endian on disk always**. All integer fields in structs.
- **Natural alignment** within packed structs. 8-byte fields at 8-byte boundaries, etc. Explicit padding where needed to preserve alignment.
- **10-year stability commitment**: a v2.0 volume mounts in v2.x code for at least 10 years post-release.

### 13.3 Feature flag taxonomy

Three categories, each 32 bits (room for 32 flags per category):

#### 13.3.1 `compat` flags

Old code can ignore this feature and still read and write the pool safely.

Used for:
- New optional telemetry (event log extensions).
- Cosmetic or observational changes.

Examples:
- `COMPAT_EXTENDED_EVENT_LOG` — richer event log format. Old code writes plain; new code writes structured. Pool stays readable to both.

#### 13.3.2 `ro_compat` flags

Old code can **read** but must not **write**. Writing with old code would break invariants.

Used for:
- Features that affect on-disk layout but only on writes.
- Features where old code's ignorance would cause slow corruption if it wrote.

Examples:
- `ROCOMPAT_LRC_REDUNDANCY` — pool uses LRC. Old code (RS-only) can read because data reconstruction still works, but must not write new blocks without LRC awareness.
- `ROCOMPAT_EXTENDED_PROPERTIES` — dataset has properties beyond v2.0's set. Old code reads with known properties; writes would clobber unknown ones.

#### 13.3.3 `incompat` flags

Old code cannot mount the pool at all.

Used for:
- Structural changes that old code would misinterpret.
- Security-critical changes where old code's behavior would be unsafe.

Examples:
- `INCOMPAT_EXT_PADDR` — paddr is 12 bytes instead of 8. Every extent record, every bptr changes size.
- `INCOMPAT_CAS_TIER` — cold tier is active. Old code doesn't understand content-addressed records.
- `INCOMPAT_MERKLE_V2` — Merkle tree structure changed (e.g., wider fan-out).

### 13.4 Version field vs feature flags

Most evolution uses feature flags. The `ub_version` field advances only for fundamental structure changes that feature flags can't express cleanly.

Rule of thumb:
- **New feature (adds a subsystem, a new record type, a new field)**: feature flag.
- **Incompatible breaking change to the SB layout, the tree structure, or the wire protocol at a low level**: version bump.

Expected cadence:
- `ub_version` bumps: rare, maybe once every 5-10 years.
- Feature flags: more frequent, as features land.

v2.x releases stay at `ub_version = 1`. A hypothetical v3.0 with a radically different layout would be `ub_version = 2`.

### 13.5 Registry

The canonical registry of allocated feature-flag bits lives in `docs/FEATURE-FLAGS.md`. Format:

```
| Bit | Category | Name                    | Introduced | Description |
|-----|----------|-------------------------|------------|-------------|
| 0   | compat   | EXTENDED_EVENT_LOG      | v2.1       | Structured event log |
| 0   | ro_compat| LRC_REDUNDANCY          | v2.0       | LRC erasure coding |
| 1   | ro_compat| EXTENDED_PROPERTIES     | v2.1       | >128 property bits   |
| 0   | incompat | CAS_TIER                | v2.0       | Cold tier active     |
| 1   | incompat | EXT_PADDR               | future     | 96-bit paddr         |
| ... | ...      | ...                     | ...        | ...                  |
```

Every PR that introduces a feature flag updates this registry. CI validates uniqueness.

### 13.6 Upgrade protocol

Admin-triggered: `stratum pool upgrade <pool>`:

1. Admin confirms (prompt).
2. Stratum enumerates feature flags the current binary supports but the pool doesn't have set.
3. For each flag, if it's `ro_compat` or `incompat`:
   - Admin confirms per-flag.
   - Flag is set in a new commit.
4. Pool's `ub_version` and feature flags advance.
5. Commit one txg with the new flags set.

Some `compat` flags auto-upgrade on next sync (no admin confirmation needed).

`incompat` upgrades are one-way; admin must understand that older readers will no longer mount.

### 13.7 Endian policy

All integer fields in on-disk structs are **little-endian**. The numbers in a tree's keys are the exception: they are big-endian, so that keys, which compare as bytes, sort as the numbers do. Rationale:
- Matches x86-64 native byte order (most common deployment).
- ARM64 is bi-endian but defaults to little-endian (Linux, macOS).
- Big-endian machines (POWER, SPARC, s390x) byte-swap on read/write. Performance penalty is ~negligible modulo cache line crossing; byte-swap is a few cycles per field.

Mixed-endian pools (e.g., volume created on x86, mounted on POWER) work correctly; byte-swap happens at deserialization.

### 13.8 Alignment rules

Within packed structs (marked with `__attribute__((packed))`):
- Each field at its natural alignment: u64 at offset %8==0, u32 at offset %4==0.
- Explicit padding bytes where needed.
- Struct size padded to its own alignment.

Why pack at all: on-disk records are small; natural C alignment wastes bytes. Packed + explicit align ensures efficiency *and* compiler-portability.

### 13.9 The 10-year stability commitment

At v2.0 release:

- The uberblock format (field layout, offsets) is frozen. No reassignment of bytes.
- The Bε-tree node format (header layout, key/value encoding) is frozen.
- The extent record format is frozen.
- The allocator tree entry format is frozen.
- The CAS index entry format is frozen.
- The 9P wire protocol (including Stratum extensions) is frozen.

Changes happen only via feature flags. New fields are added in reserved regions. Existing fields are never repurposed.

**A pool created at v2.0 will mount in v2.x (x = 0..many) for at least 10 years**. After that, we commit to a migration path (not backward compat — explicit migration is acceptable at that scale).

### 13.10 Summary

1. v2.0 is the format baseline. Three-category feature flags (compat / ro_compat / incompat) for evolution.
2. Version field bumps only for fundamental structural changes (very rare).
3. Feature-flag bits never reused; documented in `docs/FEATURE-FLAGS.md`.
4. Upgrades are one-way admin operations. No downgrade.
5. Little-endian on disk; packed structs with natural-alignment padding.
6. 10-year stability commitment for v2.0-origin pools.

---

## 14. Observability and debugging

**STATUS**: COMMITTED

### 14.1 Goals and non-goals

**Goals**:

- Every subsystem exposes counters, events, and histograms via `/ctl/`.
- Structured event log for forensic review.
- Debug dumps (tree walks, extent maps, integrity reports) accessible without stopping the pool.
- Integration with external metrics systems (Prometheus, OpenTelemetry) via sidecar scrapers.
- Tracing with correlation IDs for deep debugging.

**Non-goals**:

- Built-in web UI / dashboard. External tools read `/ctl/`.
- Log shipping / aggregation. External tools' concern.
- Proprietary metrics protocols. Stick with open standards.

### 14.2 Decisions

From earlier docs:

- `/ctl/` synthetic filesystem (NOVEL #9, §10.5).

Decisions here:

- **Counter naming**: dotted hierarchy (`pool.<name>.ops.read.count`, etc.).
- **Event log** is per-pool, append-only, rotated at 100 MiB.
- **Tracing** is opt-in via `/ctl/tracing/enable`; samples at configurable rate.
- **Debug dumps** always available; some require admin privileges.
- **Metrics in Prometheus exposition format** by default; OpenTelemetry via adapter.

### 14.3 /ctl/ filesystem layout

```
/ctl/
├── state                               (read: pool state: OFFLINE / MOUNTING / ONLINE / DEGRADED / FAULTED / UNMOUNTING)
├── pools/
│   └── <pool_name>/
│       ├── status                       (health, redundancy state, capacity)
│       ├── devices/
│       │   └── <device_uuid>/
│       │       ├── status               (ONLINE / DEGRADED / FAULTED / REMOVED)
│       │       ├── class                (SSD / HDD / PMEM / ZNS)
│       │       ├── role                 (DATA / LOG / CACHE / SPARE)
│       │       ├── smart                (SMART data)
│       │       ├── scrub                (write: start/stop scrub for this device)
│       │       └── stats                (per-device IO counters)
│       ├── datasets/
│       │   └── <dataset_path>/
│       │       ├── properties           (read: current properties; write: set)
│       │       ├── stats                (per-dataset op counters)
│       │       ├── snapshots/           (directory of snapshot entries)
│       │       │   └── <snap_name>
│       │       ├── create-snapshot      (write: name → create)
│       │       └── rollback             (write: snap_name → rollback)
│       ├── scrub                        (write: start/stop/pause; read: progress)
│       ├── rebalance                    (write: start; read: progress)
│       ├── bootstrap-usage              (per-device bootstrap pool usage)
│       ├── commit-latency               (histogram: p50 / p99 / p99.9)
│       ├── events                       (append-only event log)
│       └── metrics/
│           ├── prometheus               (Prometheus exposition)
│           └── opentelemetry            (OTLP exposition)
├── janus/                               (§7.9 janus synthetic FS)
├── logs/
│   ├── scrub                             (scrub history)
│   ├── repair                            (repair history)
│   ├── errors                            (error log)
│   └── corruption                        (integrity-failure log)
├── tracing/
│   ├── enable                            (write: on / off)
│   ├── sample-rate                       (write: float 0..1)
│   └── traces                            (read: captured traces)
├── debug/
│   ├── tree-walk                         (write: path → dumps tree)
│   ├── extent-map                        (write: inode → dumps extents)
│   ├── allocator-state                   (per-device)
│   └── integrity-verify                  (write: path → triggers verify)
└── version                               (read: binary version + format version)
```

All paths support `cat` / `echo` / `ls` / `stat` semantics via 9P. Read paths report state; write paths trigger actions. Directory paths list children.

### 14.4 Counter schema

Counters use a dotted hierarchy:

```
pool.<name>.ops.read.count               uint64 — total reads
pool.<name>.ops.read.bytes               uint64 — total bytes read
pool.<name>.ops.read.latency.p50         uint64 — microseconds
pool.<name>.ops.read.latency.p99         uint64
pool.<name>.ops.read.latency.p99.9       uint64
pool.<name>.ops.write.count              uint64
pool.<name>.ops.write.bytes              uint64
pool.<name>.ops.write.latency.*          histogram
pool.<name>.ops.sync.count               uint64
pool.<name>.ops.sync.latency.*           histogram
pool.<name>.commit.count                 uint64 — txgs committed
pool.<name>.commit.latency.*             histogram
pool.<name>.device.<uuid>.read.count     uint64
pool.<name>.device.<uuid>.read.bytes     uint64
pool.<name>.device.<uuid>.write.count    uint64
pool.<name>.device.<uuid>.write.bytes    uint64
pool.<name>.device.<uuid>.errors         uint64
pool.<name>.scrub.completed              uint64 — count of completed scrubs
pool.<name>.scrub.errors_found           uint64
pool.<name>.scrub.errors_repaired        uint64
pool.<name>.dataset.<path>.ops.*         per-dataset op counters
pool.<name>.mem.allocator_bytes          uint64 — in-RAM allocator state
pool.<name>.mem.cache_bytes              uint64 — W-TinyLFU cache usage
pool.<name>.mem.fixed_buffers_bytes      uint64 — io_uring fixed buffer pool
...
```

Histograms expose percentiles and bucket counts. Per-device / per-dataset counters have their `<uuid>` / `<path>` substituted.

Readable as individual files (`cat pool.tank.ops.read.count`) or as bulk dumps (`cat metrics/prometheus`).

### 14.5 Event log

Per-pool, append-only, structured. Rotation at 100 MiB with gzipped archives retained for 30 days.

Format: one event per line, JSON-encoded:

```json
{"ts":"2026-04-19T14:23:45.123456Z","event":"scrub_start","pool":"tank","priority":"low"}
{"ts":"2026-04-19T14:28:11.999999Z","event":"corruption_detected","pool":"tank","paddr":"0x1a2b3c4d","kind":"merkle_mismatch","action":"repair_attempted"}
{"ts":"2026-04-19T14:28:12.001234Z","event":"repair_success","pool":"tank","paddr":"0x1a2b3c4d","source":"mirror_peer_device"}
{"ts":"2026-04-19T14:30:00.555555Z","event":"device_added","pool":"tank","device":"nvme0n2","role":"DATA","class":"SSD"}
{"ts":"2026-04-19T14:35:00.777777Z","event":"key_unwrap","pool":"tank","dataset":"tank/home","requester_uid":1000,"agent_backend":"passphrase"}
```

Event types (non-exhaustive):
- `scrub_start`, `scrub_complete`, `scrub_pause`
- `repair_success`, `repair_failed`
- `corruption_detected`
- `device_added`, `device_removed`, `device_faulted`
- `mount`, `unmount`
- `commit_slow` (if commit exceeded latency budget)
- `snapshot_created`, `snapshot_deleted`, `rollback`
- `key_unwrap`, `key_rotate`
- `quorum_lost`, `quorum_restored`
- `degraded_state_entered`, `online_state_restored`

### 14.6 Tracing

Opt-in per-request distributed-tracing-style spans with correlation IDs.

```
$ echo "on" > /ctl/tracing/enable
$ echo "0.1" > /ctl/tracing/sample-rate    # 10% sampling
```

Each traced op gets a correlation ID; spans are emitted at every subsystem boundary:

```
trace[abc123]: op=Tread fid=42 offset=0 len=4096
  span[§10.4]: fuse_translate_read(42, 0, 4096)                  [25 µs]
    span[§3.3]: mvcc_reader_enter(epoch=5678)                    [1 µs]
    span[§3.4]: tree_lookup(dataset=tank/home, key=...)          [45 µs]
      span[§7.13.2]: verify_merkle_path(depth=4)                 [8 µs]
    span[§9.4]: io_uring_read(paddr=..., len=4096)               [120 µs]
    span[§7.5]: aead_decrypt(algo=aegis-256)                      [3 µs]
  span[§10.4]: fuse_reply(data_len=4096)                          [5 µs]
total: 207 µs
```

Traces readable via `cat /ctl/tracing/traces`; can pipe to OpenTelemetry exporter.

### 14.7 Debug dumps

Detailed state for troubleshooting:

- **Tree walk**: `echo "/tank/home" > /ctl/debug/tree-walk` dumps the file/dir's btree structure to the response buffer. Shows node addresses, child pointers, key distribution.
- **Extent map**: `echo "/tank/home/file.bin" > /ctl/debug/extent-map` dumps the file's extent list: offset, length, paddr, compression, csum.
- **Allocator state**: `cat /ctl/debug/allocator-state/<device_uuid>` dumps the device's allocated ranges + bootstrap pool usage.
- **Integrity verify**: `echo "/tank/home" > /ctl/debug/integrity-verify` triggers a full Merkle + per-extent verify of the path; results readable subsequently.

Debug ops are admin-gated (require admin UID via SO_PEERCRED).

### 14.8 Metrics integration

#### 14.8.1 Prometheus

`/ctl/pools/<name>/metrics/prometheus` returns Prometheus exposition format:

```
# HELP stratum_pool_ops_read_count Total reads.
# TYPE stratum_pool_ops_read_count counter
stratum_pool_ops_read_count{pool="tank"} 1234567

# HELP stratum_pool_ops_read_latency_seconds Read latency.
# TYPE stratum_pool_ops_read_latency_seconds histogram
stratum_pool_ops_read_latency_seconds_bucket{pool="tank",le="0.0001"} 100000
stratum_pool_ops_read_latency_seconds_bucket{pool="tank",le="0.001"} 1000000
...
```

Scraper configuration:

```yaml
scrape_configs:
  - job_name: stratum
    static_configs:
      - targets: ['localhost:9090']
    metrics_path: /ctl/pools/tank/metrics/prometheus
```

Wait — Prometheus scrapes HTTP, not 9P. A small sidecar (`stratum-metrics-exporter`) translates 9P `/ctl/` reads to HTTP responses.

#### 14.8.2 OpenTelemetry

Similar: `/ctl/pools/<name>/metrics/opentelemetry` returns OTLP-format metrics. Sidecar translates to HTTP / gRPC if needed.

---

## 15. Cross-cutting concerns

**STATUS**: COMMITTED

Concerns that span multiple subsystems. Not subsystem-owned; live here as policy.

### 15.1 Feature-flag lifecycle

Feature flags have three phases:

1. **Introduction**: a PR adds a feature flag, implements the feature behind it, updates `docs/FEATURE-FLAGS.md`. Flag is `EXPERIMENTAL` — users opt in knowing it might change.
2. **Stabilization**: after one minor version (e.g., v2.1 → v2.2), the flag transitions to `STABLE`. Format is frozen; backward compat guaranteed.
3. **Deprecation**: a flag can be marked `DEPRECATED` (new pools don't set it; old pools still use it). `OBSOLETE` means "this flag's feature is retired"; old pools set with this bit get a mount warning but still work.

Bits are never reused. Obsolete bits stay in the registry marked as such.

### 15.2 Error model

A three-tier error taxonomy (from §9.11, generalized):

- **Recoverable**: caller can retry; underlying state unchanged. Examples: `EAGAIN`, `EINTR`, `ENOSPC` (user can free space).
- **Transient unexpected**: likely environmental; retry with backoff. Examples: transient I/O error.
- **Permanent failure**: caller cannot recover without admin intervention. Examples: corrupted metadata, unrecoverable crypto failure.

Error propagation:
- Every layer returns POSIX-compatible errnos.
- Additional context via 9P `Rerror` message or via structured error log (`/ctl/logs/errors`).
- Permanent failures log to `/ctl/logs/errors` AND `/ctl/events` AND raise an alert (admin notification via configured mechanism — email, webhook, etc.).

### 15.3 Resource limits

Stratum imposes and enforces resource limits:

- **Memory**: configurable caps per subsystem.
  - W-TinyLFU cache: 64 MiB default, admin-settable.
  - io_uring fixed-buffer pool: 128 MiB default.
  - Allocator in-RAM state: ~25 MiB per TiB of data (target §6.6).
  - 9P connection state: bounded per-connection (fids, namespace entries).
- **I/O concurrency**: io_uring submission queue depth (512 default). Concurrent commits: 1 (serialized coordinator).
- **CPU**: no hard cap (let the OS schedule), but scrub + rebalance are IO-throttled.
- **File descriptors**: bounded by `nofile` ulimit + 9P session fid table.

Limits exposed at `/ctl/limits/` — readable (current values) and writable (admin adjusts).

### 15.4 Cancellation and timeouts

Long-running operations (scrub, rebalance, tier migration, send / recv) support cancellation:

- All long ops check for cancellation periodically (every ~100 ms).
- Cancellation signal: `echo "cancel" > /ctl/.../scrub` (or equivalent).
- On cancel, op pauses cleanly at a checkpoint; can resume or be abandoned.

Timeouts:
- Client-side: 9P `Tread` / `Twrite` have no explicit timeout; clients implement their own.
- Server-side: operations acquiring long-held locks (EBR epochs, §3.6) time out at 30 seconds; beyond that, the thread is flagged as stalled and its epoch is force-released (with the thread's next op failing).

### 15.5 Backward compatibility

Policy per §13:

- Within v2.x, any binary reads and writes all v2.x pools (subject to feature flags).
- Across major versions (hypothetical v3.0): admins run a migration tool (not in-place).
- Old tooling can read v2.x pools that don't set any `ro_compat` or `incompat` flags it doesn't understand; old tooling refuses to mount pools with unknown `ro_compat` flags.

### 15.6 Thread / task model

Threads stratum creates at runtime:

| Role | Count | Purpose |
|---|---|---|
| 9P server loop | 1 | Accepts connections, dispatches to handlers |
| 9P client handlers | 1 per connection | Per-client request processing |
| Commit coordinator | 1 | Serializes commits (§3.7) |
| Phase 2 workers | N (config; default = cpu_count) | Parallel node consolidation during commit |
| io_uring completion | 1 per device ring pair | Polls CQE, dispatches callbacks |
| Scrub workers | 1 per device (when scrub active) | Walks metadata + extents |
| Rebalance workers | 1 per device (when rebalance active) | Moves data between devices |
| Background consolidator | 1 (optional, §3.4.3) | Consolidates delta chains in read-heavy workloads |
| Tier migration | 1 (when tiering active) | Moves extents hot↔cold |

Coordination:
- Writers + coordinator synchronize via the commit CAS (§3.7.2).
- Workers within a phase run independently; results joined at phase boundary.
- Background workers run at low priority (nice / cpuset + io-weight).

### 15.7 Backpressure

When workload exceeds capacity, Stratum applies backpressure rather than unbounded buffering:

- **Commit pressure**: if dirty delta bytes exceed 128 MiB threshold, triggers commit. If commits can't keep up (writes > disk throughput), writes block at `Twrite` until commit frees buffer space.
- **Fixed-buffer pool pressure**: if all 1024 buffers are in flight, new submissions queue in io_uring SQ (up to 512 entries per ring). Beyond that, new submissions block.
- **Quorum pressure**: if too few devices online for quorum, commits fail; writes reject with `-EROFS`.

Backpressure is preferable to unbounded buffering — the system remains responsive under overload rather than OOMing.

### 15.8 Startup and shutdown ordering

Daemon startup:
1. Parse config, load key agent connection config.
2. Open block devices (read labels, validate).
3. Mount pool(s) per §12.8.
4. Start 9P server on configured endpoints.
5. Signal readiness (systemd notify, etc.).

Daemon shutdown:
1. Stop accepting new connections.
2. Per §12.9 unmount protocol.
3. Flush all commits.
4. Close devices.
5. Exit.

On a signal (SIGINT or SIGTERM): the clean shutdown above, with no deadline of the daemon's own on the commit or the unmount, and no forced unmount. The listeners stop accepting, and the reading side of every connection is shut, so nothing a client sends after that is read, and each request that is read runs to its end. A request the client had already sent and the daemon had not yet read is the kernel's to decide: Linux still hands it over, so it runs and is answered, and refuses what the client sends next (`EPIPE`, and `SIGPIPE` for a client that has not ignored it); macOS drops it, and takes what the client sends next only to drop that too, so such a client sees its connection end with no reply (`tests/test_9p_socket.c` holds both to this). If the filesystem's connections have not all ended 2 s later, the writing side of every connection still open is shut as well: a reply not sent by then is lost, whether its client is reading or not, though the request it answers still finishes. The `/ctl/` connections still open then get the same, with 2 s of their own. On Thylacine a stop cannot shut a connection, since its kernel gives a `/srv` connection one descriptor and refuses a second for the stop to shut, and `shutdown` on a `/srv` stream does nothing. There a stop leaves each worker where it waits for its client's next request, since a worker that waits touches nothing of the daemon's, and closes what served the client itself, as the worker does when a client leaves: its fids, their locks, and the last open of an unlinked file, which frees it. The promise is the same: a request whose size has been read runs to its end and is answered, one that comes later is dropped, and past the 2 s an answer not written is lost, as is a request read but not begun, while one being handled still finishes. A client that asks again sees its connection end, and a silent one sees that when the daemon exits. The final commit and the unmount then take as long as they take. The status is 0, and the last line `clean shutdown`, only where all that was written is on the disk. A pool that is wedged, by the last commit or by one long before, commits nothing at its unmount: the daemon then says that what came after its last good commit is lost, and ends with 2.

As built, that is all `stratumd` does. An earlier text here promised a 30 s timeout with a forced unmount beyond it, which was never built. Whoever started the daemon may set a deadline of its own: the manager kills a daemon 30 s after asking it to stop, and a final commit slower than that loses what it had not yet written. A deadline that tells a slow commit from a stuck one is future work (`docs/PRODUCTION-PLAN.md`, T5.18).

On SIGKILL: no cleanup. On next start, crash recovery (§12.12) activates.

---

## 16. Appendices

### 16.1 Glossary

(Grows as sections get filled in.)

### 16.2 Reference algorithms

- FastCDC pseudocode.
- BLAKE3 + Merkle-root construction.
- XChaCha20-SIV / AEGIS-256 construction.
- ML-KEM-768 hybrid key agreement (HPKE pattern).
- Epoch-based reclamation protocol.
- Bw-tree delta-chain consolidation.
- Reed-Solomon encode/decode (over GF(2⁸)).
- Locally Repairable Codes layout.

### 16.3 Bibliography

- Bε-tree: Brodal et al. 2003; Bender et al. 2007.
- Bw-tree: Levandoski et al. 2013.
- FastCDC: Xia et al. 2016.
- Venti: Quinlan & Dorward 2002.
- BLAKE3: O'Connor et al. 2020.
- ML-KEM: NIST FIPS 203, 2024.
- AEGIS-256: Wu & Preneel, CAESAR 2013–2019.
- XChaCha20-SIV: the synthetic IV after Rogaway & Shrimpton 2006 (RFC 5297); XChaCha20 after draft-irtf-cfrg-xchacha.
- LRC: Papailiopoulos & Dimakis 2012; Sathiamoorthy et al. 2013.
- TLA+: Lamport 2002+; 25 years of storage-industry use.
- RCU / EBR / VBR: McKenney 2001+; Kirsch 2022.
- Wavelet trees / SDArray: Jacobson 1989; Munro & Raman 1997; Okanohara & Sadakane 2007.
- W-TinyLFU: Mazi et al. 2015.
- xor filters: Graf & Lemire 2020.

---

## 17. Section writing order

Not every section needs equal depth. Writing order for Phase 0 sessions, reflecting foundational-ness and dependencies:

1. **§3 Concurrency** — largest blast radius; must be right first. (This session.)
2. **§4 Storage pool** — shapes every layer below.
3. **§5 Superblock / quorum** — depends on §4; precondition for sync machinery.
4. **§6 Allocator** — depends on §3, §4, §5.
5. **§7 Cryptography + integrity** — depends on §5 for key-slot layout in SB; depends on §3 for hash update protocol.
6. **§8 Namespace** — depends on §4, §5, §6, §7.
7. **§9 Block device** — relatively standalone.
8. **§10 Client interfaces** — depends on §8 for 9P surface.
9. **§11 POSIX surface** — relatively standalone.
10. **§12 I/O paths** — integration document, written last.
11. **§13 Format versioning** — derived from 3–10; committed last.
12. **§§14–15 operational polish** — continuous, mostly filled in once others are settled.

Each of §3–§5 and §7 is probably its own Phase 0 session. §6, §8, §9–§11 can be paired with adjacent sections. §12 and §13 are integration passes.

---

## 18. Status summary

| Section | Status | Priority |
|---|---|---|
| §1 Purpose | COMMITTED | n/a |
| §2 Layer cake | COMMITTED | — |
| §3 Concurrency | COMMITTED | 1 |
| §4 Storage pool | COMMITTED | 2 |
| §5 Superblock / quorum | COMMITTED | 3 |
| §6 Allocator | COMMITTED | 4 |
| §7 Cryptography + integrity | COMMITTED | 5 |
| §8 Namespace | COMMITTED | 6 |
| §9 Block device | COMMITTED | 7 |
| §10 Client interfaces | COMMITTED | 8 |
| §11 POSIX surface | COMMITTED | 9 |
| §12 I/O paths | COMMITTED | 10 (integration) |
| §13 Format versioning | COMMITTED | 11 |
| §14 Observability | COMMITTED | 12 |
| §15 Cross-cutting | COMMITTED | 12 |
| §16 Appendices | STUB (grows continuously) | — |

**ARCHITECTURE.md is complete as of this commit.** §16 appendices (glossary, algorithm pseudocode, bibliography) grow organically as concrete implementation details are specified.
