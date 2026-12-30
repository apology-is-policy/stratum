/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Metadata Tree Engine — copy-on-write multi-level B+tree (Phase 9.6).
 *
 *   see docs/phase-9.6-metadata-tree-engine-design.md (the design),
 *       specs/btree.tla (the COW-commit spec),
 *       docs/reference/24-btree-engine.md (as-built reference).
 *
 * This is the engine of every metadata tree on the disk. A tree is a
 * paddr-addressed
 * copy-on-write B+tree: leaves hold sorted (key, value) entries,
 * internal nodes hold sorted pivot keys + child pointers, and the
 * tree nests to arbitrary depth. Each node is one bootstrap-allocator node — 16 KiB — and
 * is sealed with the pool's cipher, with a per-node BLAKE3 Merkle csum
 * (btree_store.h).
 *
 * A tree's durable identity is the triple (root_paddr, root_gen,
 * root_csum) — the same shape the uberblock and snapshot entries
 * already store.
 *
 * Chunk scope (9.6-impl-3): the structural engine, incremental commit,
 * and large-value spill — node cache, dirty-tracking, multi-level
 * descent / insert / lookup / split, a commit that COWs only the dirty
 * root-to-leaf paths with deferred-free and a flush / finalize / abort
 * split, and out-of-line storage of values too large to sit inline in
 * a node (a chain of spill blocks; the leaf entry holds a small
 * indirection record). Only a value over STM_BTREE_ENGINE_MAX_VALUE_BYTES
 * is refused with STM_ERANGE.
 *
 * Concurrency:
 *   - The serial APIs (lookup / insert / delete / scan) take the engine's
 *     serial_mu, so they exclude one another. insert and delete change
 *     nodes in place: the caller keeps every _concurrent call off the
 *     engine while one runs, readers included, or a reader meets a leaf
 *     whose entries are moving. No production path calls them.
 *   - The _concurrent API runs from any number of threads, each inside its
 *     EBR pin, beside one another and beside one commit: a write prepends
 *     a message, a commit builds its nodes apart and publishes them by a
 *     release store of `mvcc_root`, and what it supersedes is retired.
 *     (An engine that has seen no _concurrent write commits in place.)
 *     The preconditions are stated at stm_btree_engine_lookup_concurrent.
 */
#ifndef STRATUM_V2_BTREE_ENGINE_H
#define STRATUM_V2_BTREE_ENGINE_H

#include <stratum/types.h>
#include <stratum/btnode.h>        /* node-size + csum constants */
#include <stratum/btree_store.h>   /* stm_btree_store_vtable + crypt ctx */

#ifdef __cplusplus
extern "C" {
#endif

/* Forward decl of the EBR per-thread handle; the full type lives in
 * <stratum/ebr.h>. Callers of the *_concurrent API include ebr.h and
 * pass a registered handle that they have already stm_ebr_enter'd. */
typedef struct stm_ebr_thread stm_ebr_thread;

/* ========================================================================= */
/* Constants.                                                                 */
/* ========================================================================= */

/*
 * Engine node size: 16 KiB — exactly one bootstrap-allocator node
 * (STM_BOOTSTRAP_NODE_BLOCKS × 4 KiB). The engine reserves one
 * bootstrap node per tree node via the I/O vtable: small, as copy-on-write
 * rewrites a whole leaf-to-root path (design §3.4).
 */
#define STM_BTREE_ENGINE_NODE_SIZE      (16u * 1024u)

/*
 * Largest single leaf entry the engine stores INLINE — key_len +
 * value_len + the 8-byte btnode entry header + a 1-byte spill tag.
 * Bounded at a third of a node's payload so a 2-way node split is
 * always sufficient and always produces two well-formed nodes (see the
 * reference doc §Split). A value that would push the entry past this
 * bound is spilled out-of-line (9.6-impl-3); a spilled entry's leaf
 * footprint is just the small indirection record, so it always fits.
 */
#define STM_BTREE_ENGINE_MAX_ENTRY_BYTES   \
    ((STM_BTREE_ENGINE_NODE_SIZE - STM_BTNODE_HDR_SIZE -               \
      STM_BTNODE_CSUM_SIZE) / 3u)

/*
 * Largest value the engine accepts (9.6-impl-3). A value over the
 * inline bound is stored out-of-line in a chain of spill blocks; a
 * value over THIS cap is refused with STM_ERANGE — a metadata value
 * larger than 1 MiB is pathological (bulk data belongs in extents, not
 * the metadata tree). The cap also bounds the spill-chain walk length.
 */
#define STM_BTREE_ENGINE_MAX_VALUE_BYTES   (1024u * 1024u)

/* ========================================================================= */
/* Opaque handle + stats.                                                     */
/* ========================================================================= */

typedef struct stm_btree_engine stm_btree_engine;

typedef struct {
    uint64_t n_keys;    /* total (key, value) pairs in the tree           */
    uint32_t height;    /* 1 = root is a leaf; 2 = root + leaf children;  */
                        /* grows by 1 per internal level                  */

    /* Cumulative physical node I/O since engine create/open (chunk 11,
     * 9.8-BE-bench). Diagnostic-only counters; monotonic; relaxed
     * atomics internally so they are safe to accumulate under
     * concurrent writers. Snapshotted BEFORE the getter's own
     * key-count walk, so that walk's loads do not pollute node_reads.
     * node_writes counts successful COW node writes (the commit path's
     * single physical writer); tree nodes only — spill-block I/O is
     * excluded. Write-amplification = node_writes / logical updates. */
    uint64_t node_writes;
    uint64_t node_leaf_writes;  /* subset of node_writes: leaf nodes    */
    uint64_t node_reads;        /* successful node loads from the store */
} stm_btree_engine_stats;

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

/*
 * Create a fresh, empty tree. The engine starts with an in-memory
 * empty-leaf root marked dirty; nothing touches the device until the
 * first stm_btree_engine_commit.
 *
 * `vt` is the node-storage vtable (reserve / free / write / read over
 * STM_BTREE_ENGINE_NODE_SIZE regions). `cx` carries the metadata key +
 * pool/device uuids for per-node AEAD. Both `vt` and `cx->metadata_key`
 * are BORROWED — the caller keeps them alive for the engine's lifetime.
 * `tree_id` is written into each node header (0 if unused); see
 * stm_btree_engine_own_nodes_only.
 *
 * Returns STM_EINVAL on NULL arguments, STM_ENOMEM on allocation
 * failure.
 */
STM_MUST_USE
stm_status stm_btree_engine_create(const stm_btree_store_vtable *vt,
                                    void *vt_ctx,
                                    const stm_btree_crypt_ctx *cx,
                                    uint64_t tree_id,
                                    stm_btree_engine **out_eng);

/*
 * Open an existing tree rooted at (root_paddr, root_gen, root_csum).
 * Lazy — no device I/O happens until the first lookup / insert / scan
 * / verify descends into the tree.
 *
 * Returns STM_EINVAL on NULL arguments.
 */
STM_MUST_USE
stm_status stm_btree_engine_open(const stm_btree_store_vtable *vt,
                                  void *vt_ctx,
                                  const stm_btree_crypt_ctx *cx,
                                  uint64_t tree_id,
                                  uint64_t root_paddr, uint64_t root_gen,
                                  const uint8_t root_csum[32],
                                  stm_btree_engine **out_eng);

/* Take no node that carries another tree's number (STM_ECORRUPT): before the
 * first descent. Not for a dataset's engine, as a clone's tree begins as its
 * origin's. */
void stm_btree_engine_own_nodes_only(stm_btree_engine *eng);

/* Release the engine and every in-memory node. Does NOT commit — a
 * caller with uncommitted changes must commit first. If a commit was
 * flushed but neither finalized nor aborted, destroy implicitly aborts
 * it — the flushed-but-unrooted paddrs are handed back to the allocator
 * (deferred-free) so they do not leak on disk. NULL-safe.
 *
 * Frees IMMEDIATELY — correct only when no concurrent reader can hold
 * the engine pointer (an engine never published to a reader-visible
 * slot, or a single-threaded caller). A published engine must use
 * stm_btree_engine_retire instead. */
void stm_btree_engine_destroy(stm_btree_engine *eng);

/* The reader-safe teardown for a PUBLISHED engine (9.8-BE-engine-retire,
 * chunk 9b — the R171 P0-2 closure). Identical teardown to
 * stm_btree_engine_destroy, split in two:
 *
 *   - The implicit abort of a flushed-but-unfinalized commit (the
 *     pool-touching half) runs synchronously in the calling thread.
 *     The pending state is commit-private — no reader can hold it —
 *     and the paddr hand-back must not outlive the pool.
 *   - The RAM half (the published tree + delta chains, the mutexes,
 *     the struct itself) is deferred through EBR, so a concurrent
 *     reader that acquired the engine pointer inside an
 *     stm_ebr_enter/_exit pair never dereferences freed memory.
 *
 * Caller contract: the engine must already be UNPUBLISHED (no new
 * reader can acquire the pointer — e.g. the dataset slot cleared under
 * its lock), and the caller must exclude serial-path ops and
 * _concurrent WRITERS on this engine (the fs layer's EX-vs-SH
 * envelope). Pinned concurrent READERS are exactly what the deferral
 * protects. On retire-record OOM (~32 bytes) the engine leaks —
 * strictly safer than freeing under a possibly-pinned reader.
 * NULL-safe. */
void stm_btree_engine_retire(stm_btree_engine *eng);

/* Whether stm_btree_engine_retire has run on `eng`; the caller's EBR pin
 * keeps `eng` readable. No node a retirer frees with the engine can be
 * given out again before the retire: the pool hands a freed node out from
 * the commit after next, and a rollback frees after its retire, a destroy
 * before it with no commit between under fs->global EX. So a _concurrent
 * read that failed STM_ECORRUPT while this answers false failed on the
 * engine's own tree (a live engine heals a node its own commits reused,
 * inside the read: publish_seq). One that answers true may have met a node
 * freed with the engine: resolve the engine again. NULL answers false. */
bool stm_btree_engine_retired(const stm_btree_engine *eng);

/* ========================================================================= */
/* Mutation + query.                                                          */
/* ========================================================================= */

/*
 * Insert (key, value), or upsert if `key` already exists. Descends to
 * the target leaf, mutates it, and propagates node splits up through
 * every level — creating a new root level when the old root splits.
 * Every node on the root-to-leaf path is marked dirty.
 *
 * `key_len` may be 0 (the minimum key). `value_len` may be 0.
 *
 * A value larger than the inline bound is stored out-of-line in a
 * spill chain (9.6-impl-3) — it is NOT refused. STM_ERANGE is returned
 * only when `value_len` exceeds STM_BTREE_ENGINE_MAX_VALUE_BYTES, or
 * when `key_len` is so large the entry could not fit even as a spilled
 * indirection. STM_EINVAL on NULL key/value with nonzero length,
 * STM_EBUSY if a commit window outlasts STM_BTREE_ENGINE_WINDOW_WAIT_MS or
 * its finalize failed, STM_ENOMEM / STM_ECORRUPT / device errors otherwise. An insert that
 * fails never loses an already-present key (see the reference doc
 * §"Failure atomicity").
 */
STM_MUST_USE
stm_status stm_btree_engine_insert(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    const void *value, size_t value_len);

/*
 * Look up `key`. On a hit, *out_found is TRUE and the value is copied
 * into a freshly malloc'd buffer returned via (*out_value,
 * *out_value_len) — the caller frees *out_value. A zero-length value
 * is a hit with *out_value == NULL and *out_value_len == 0. On a miss,
 * *out_found is FALSE, *out_value == NULL, *out_value_len == 0.
 *
 * Returns STM_EINVAL on NULL arguments, STM_ENOMEM / STM_ECORRUPT / device
 * errors otherwise. It reads through an open commit window.
 */
STM_MUST_USE
stm_status stm_btree_engine_lookup(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    bool *out_found,
                                    void **out_value, size_t *out_value_len);

/*
 * Lookup `key` from a thread that pre-entered the EBR epoch — the
 * lock-free metadata-read sibling of stm_btree_engine_lookup.
 *
 * Phase 9.8-LF-1 shipped the surface (chain-walk substrate); LF-2
 * wired the mvcc_root atomic publish so concurrent commits become
 * invisible to readers; LF-3 ports fs.c pure-read ops to drop
 * fs->global SH and pin EBR instead. The crown-jewel claim —
 * wait-free metadata reads against an arbitrarily-loaded tree —
 * lands at LF-3.
 *
 * Contract:
 *   - `ebr` is the calling thread's registered handle. The caller
 *     MUST have already called stm_ebr_enter(ebr) before this call
 *     and MUST call stm_ebr_exit(ebr) after; nesting is forbidden
 *     (the EBR contract). The engine does NOT enter/exit itself —
 *     composability with multi-tree readers (one EBR enter spans
 *     descents across N engines).
 *   - Semantics IDENTICAL to stm_btree_engine_lookup: same return
 *     codes, same value-copy contract, same key-len bounds.
 *
 * Reader-vs-commit safety (LF-2):
 *   - Atomic mvcc_root acquire-load — the publish at commit_finalize
 *     is the release-store synchronisation point. Readers descending
 *     in the middle of a commit_flush window see the in-place-mutated
 *     tree, but commit_node only touches paddr/gen/csum/dirty (NOT
 *     entries / pivots / children[].mem), so descent stays coherent.
 *   - Slow-warm: an engine opened lazy (engine_open) or invalidated
 *     (failed flush / commit_abort) has mvcc_root NULL; the first
 *     concurrent lookup materialises the durable root via load_root
 *     under commit_mu (double-checked locking). Subsequent calls take
 *     the atomic-load fast path.
 *
 * The LF-2 preconditions, revised at 9.8-BE-prepend (chunk 9):
 *   - Concurrent MESSAGE-REGIME writers (insert/delete_concurrent)
 *     are fully supported: they CAS-prepend deltas the descent
 *     resolves newest-first, and commits on a latched engine mutate
 *     only a private shadow (published tree immutable; supersedes
 *     retire via EBR). Concurrent SERIAL writers remain excluded by
 *     the caller (fs->global EX/SH + idx pins — the R171 stopgap
 *     envelope, unchanged for unported ops).
 *   - commit_abort / failed flushes now EBR-retire the in-memory
 *     tree (never free it under a pinned reader) — the LF-2
 *     invalidate UAF window is closed (R171 P0-4).
 *   - Cold descents lazily link children via a CAS protocol (two
 *     racing descents converge on one linked child; the loser frees
 *     its copy) — the cache-warmed-working-set precondition is
 *     lifted.
 *
 * Walks the in-memory Bε delta chain at every node visited during
 * descent, newest-first, BEFORE the buffered messages and the base
 * lookup (chain seqs sit strictly above every buffered seq).
 *
 * Returns STM_EINVAL on NULL `eng` / `ebr` / out params or a NULL
 * `key` with nonzero key_len, STM_ENOMEM / STM_ECORRUPT / device
 * errors otherwise. STM_EBUSY when seals outlast the retry budget: seal
 * windows are retried internally (with periodic yields), but the budget
 * counts attempts, so a sealer off the CPU inside its window runs it
 * out. A pinned caller cannot wait for the sealer; it hands STM_EBUSY to
 * an unpinned fallback, which reads through stm_btree_engine_lookup_or_lock
 * (below). Never corruption.
 *
 * Spec composition:
 *   bepsilon.tla::PerKeyNewestWins — chain walk is LIFO; first
 *     matching delta wins.
 *   concurrency_mvcc.tla::ReaderObservesCoherentTree — EBR pin
 *     bounds the lifetime of every node the descent visits.
 *   concurrency_mvcc.tla::RootAlwaysReachable — the atomic acquire-load
 *     of mvcc_root models the reader's "pin the current published
 *     root" step; the LF-2 publish is the writer's reciprocal.
 */
STM_MUST_USE
stm_status stm_btree_engine_lookup_concurrent(stm_btree_engine *eng,
                                               stm_ebr_thread *ebr,
                                               const void *key, size_t key_len,
                                               bool *out_found,
                                               void **out_value,
                                               size_t *out_value_len);

/*
 * Lock-free upsert from a thread that pre-entered the EBR epoch
 * (9.8-BE-prepend, chunk 9). Deep-copies (key, value) into a Bε delta
 * message and CAS-prepends it onto the published root's chain — no
 * engine mutex on the fast path; two writers contend only on the one
 * CAS. The mutation is immediately visible to every subsequent read
 * (chain-resolved, newest-wins) and becomes durable at the next
 * commit, exactly like a serial insert's in-memory mutation.
 *
 * Calling this LATCHES the engine into the concurrent regime
 * permanently: all later commits run the COW clone arm (private
 * shadow + publish + EBR retire), and the SERIAL write APIs refuse
 * (STM_ENOTSUPPORTED) whenever pending deltas exist — one engine
 * never mixes write regimes. The first _concurrent call must not race
 * an in-flight commit (caller-sequenced; production: fs->global EX
 * commits vs SH writers).
 *
 * Contract mirrors lookup_concurrent: the caller MUST hold an entered
 * EBR epoch across the call (the prepend touches the published root,
 * which a racing consolidation may retire). Writers may run
 * concurrently with readers, other _concurrent writers, and commits.
 *
 * PER-KEY caller obligation (R175 F4): concurrent writers to the SAME
 * key must be externally serialized (production: each subsystem's
 * idx->lock). The delta seq is minted (fetch_add) BEFORE the CAS
 * prepend, so two racing same-key writers could land seqs out of
 * prepend order — and a mini-consolidation between them could fold
 * the newer seq into the buffer while the older lands on the fresh
 * chain, breaking the per-key "chain seqs sit above buffered seqs"
 * resolution invariant (lookup-vs-scan divergence). Cross-KEY
 * mint/prepend divergence is harmless: every resolver is per-key.
 *
 * At ENG_CONSOLIDATE_THRESHOLD chain depth the calling thread
 * opportunistically consolidates the chain into the root's message
 * buffer (trylock; bails on any contention — bounded read cost, never
 * a blocked writer).
 *
 * Returns STM_EINVAL on NULL args; STM_ERANGE on value/key bounds
 * (the serial insert's bounds plus key_len <= STM_BTNODE_MSG_KEY_MAX)
 * or delta-seq exhaustion (2^48 mutations); STM_ENOMEM; STM_EBUSY as
 * retriable consolidation back-pressure (see lookup_concurrent's
 * note) — the delta is NOT prepended when it surfaces.
 */
STM_MUST_USE
stm_status stm_btree_engine_insert_concurrent(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len,
                                              const void *value,
                                              size_t value_len);

/*
 * Lock-free delete tombstone (9.8-BE-prepend) — the _concurrent
 * sibling of stm_btree_engine_delete, same contract as
 * insert_concurrent. Unconditional: a tombstone for an absent key is
 * a benign no-op applied at flush time, and no out_found is possible
 * without a read (callers needing the signal do a lookup_concurrent
 * first, accepting its raciness, or use the serial path under the
 * serial regime).
 */
STM_MUST_USE
stm_status stm_btree_engine_delete_concurrent(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key,
                                              size_t key_len);

/*
 * Delete `key`. On a hit the entry is removed and — if `out_found` is
 * non-NULL — *out_found is set TRUE; on a miss the tree is unchanged
 * and *out_found is FALSE. A delete of an absent key is a benign
 * no-op, not an error. `out_found` may be NULL when the caller does
 * not need the signal.
 *
 * Delete is copy-on-write exactly as insert: the target leaf and every
 * ancestor on the root-to-leaf path are rewritten to fresh paddrs at
 * the next commit, unchanged subtrees shared. A leaf may be left
 * under-full or empty until then; that commit merges it into a
 * neighbour under the same parent. When the
 * deleted value was stored out-of-line, its spill chain is reclaimed
 * (deferred-free) by the commit that follows the delete.
 *
 * `key_len` may be 0. Returns STM_EINVAL on a NULL `eng` or a NULL
 * `key` with nonzero `key_len`, STM_EBUSY if a commit window outlasts
 * STM_BTREE_ENGINE_WINDOW_WAIT_MS or its finalize failed, STM_ENOMEM /
 * STM_ECORRUPT / device errors otherwise.
 * A delete that fails never loses or corrupts an already-present key.
 */
STM_MUST_USE
stm_status stm_btree_engine_delete(stm_btree_engine *eng,
                                    const void *key, size_t key_len,
                                    bool *out_found);

/* Per-entry callback for stm_btree_engine_scan. Pointers are valid
 * only for the duration of the call. Return 0 to continue, nonzero to
 * stop (the scan then returns STM_OK). */
typedef int (*stm_btree_engine_iter_cb)(const void *key, size_t key_len,
                                         const void *value, size_t value_len,
                                         void *ctx);

/* Enumerate every (key, value) pair in ascending key order. It reads
 * through an open commit window. `cb` runs under the engine's serial_mu
 * and must not call this engine's serial ops or blocking forms: a locked
 * leg would wait on the caller's own serial_mu. */
STM_MUST_USE
stm_status stm_btree_engine_scan(stm_btree_engine *eng,
                                  stm_btree_engine_iter_cb cb, void *ctx);

/*
 * Enumerate every (key, value) pair whose key is in the INCLUSIVE
 * range [lo_key, hi_key], in ascending key order — the bounded-prefix
 * counterpart of stm_btree_engine_scan. It descends to the first key
 * >= lo_key and walks only the leaves overlapping the range, so the
 * cost is O(matched entries + tree height), NOT O(tree). A caller
 * iterating one key-prefix passes lo_key / hi_key as that prefix's
 * natural low / high bounds.
 *
 * lo_key_len / hi_key_len may be 0 (the empty key — the minimum). If
 * lo_key sorts strictly after hi_key the range is empty and the scan
 * is a no-op. `cb` is invoked per in-range entry; a nonzero return
 * stops the scan early (which then returns STM_OK), as for
 * stm_btree_engine_scan.
 *
 * Returns STM_EINVAL on NULL `eng` / `cb` or a NULL key with nonzero
 * length, STM_ENOMEM / STM_ECORRUPT / device errors otherwise. It reads
 * through an open commit window. `cb` runs under serial_mu, as for
 * stm_btree_engine_scan.
 */
STM_MUST_USE
stm_status stm_btree_engine_scan_range(stm_btree_engine *eng,
                                        const void *lo_key, size_t lo_key_len,
                                        const void *hi_key, size_t hi_key_len,
                                        stm_btree_engine_iter_cb cb, void *ctx);

/* A node the salvage walks below could not read: `paddr` is where its
 * authenticated parent (or the durable root) says it is, `why` what the
 * read answered. Return 0 to pass over the node and everything under it,
 * nonzero to stop the walk, which then returns `why`. */
typedef int (*stm_btree_engine_unreadable_cb)(uint64_t paddr, stm_status why,
                                              void *ctx);

/* The keys that a node may have, by the pivots above it: from `from` on (NULL: from the
 * first there is) up to `to`, which is another's (NULL: to the last). */
typedef struct {
    const void *from, *to;
    size_t      from_len, to_len;
} stm_btree_engine_keys;

/* The same of a salvage scan: a pair whose key is in `of` was not given unless a pending
 * message is it, and no other pair is missing. The keys are the engine's, for the call. */
typedef int (*stm_btree_engine_unscanned_cb)(uint64_t paddr,
                                             const stm_btree_engine_keys *of,
                                             stm_status why, void *ctx);

/*
 * For a tree whose content is not all its owner has, so that a part of it may be
 * lost and the rest go on. From here on a node is damaged when it fails two readings,
 * one after the other, with STM_ECORRUPT, STM_EBADTAG or STM_EIO, and the store's
 * ask_again, where it has one, says after each that the answer is the node's. Where it
 * says no, that answer is the op's, STM_EIO too, and so is any other error of a read:
 * it changes nothing. A damaged node is left out with everything under it: the debt
 * does not count it, and every op that comes to it answers STM_ECORRUPT, also if it
 * would read again, until one of the two cuts below has looked at it. Before the
 * engine's first use; the serial path only, and one call at a time.
 */
void stm_btree_engine_go_past_unreadable(stm_btree_engine *eng);

/*
 * Take the first `most` damaged nodes that a path to a key in [lo_key, hi_key]
 * meets out of the tree, each with everything under it, down to an empty tree. In
 * memory, as a delete: the next commit makes it durable. Keys of theirs go to a
 * neighbour from then on. A node taken out is not freed, nor is one above it left
 * without a child: the owner's next sweep of what no tree names has them. Each is
 * read once more before it goes; one that reads stays, is left out no more, counts
 * towards `most`, and in the debt from the next commit on. *out_cut and *out_again:
 * how many went and how many read, also on an error; 0 and 0 when the range reads
 * whole. A read's other error ends it.
 *
 * STM_ENOTSUPPORTED on an engine that was not told to go past them, or one with
 * messages; STM_EBUSY as the serial writes; STM_EINVAL on bad arguments.
 */
STM_MUST_USE
stm_status stm_btree_engine_cut_unreadable(stm_btree_engine *eng,
                                           const void *lo_key, size_t lo_key_len,
                                           const void *hi_key, size_t hi_key_len,
                                           uint64_t most, uint64_t *out_cut,
                                           uint64_t *out_again);

/*
 * The same for the damaged nodes found before the last commit, wherever they are. A
 * commit that wrote lies between the readings that found one and the one it goes for
 * where the caller lets none pass that writes nothing while some were found since
 * (stm_btree_engine_left_out), and says which the device of this tree did not take
 * (stm_btree_engine_commit_unproven): only a device that is there takes one. It reads the
 * internal nodes, and no leaf but those. One that reads again is in the tree, and what is
 * under it waits for the next commit, for it is in nobody's count. Fewer than `most` in
 * both together, on STM_OK: what is left was found since, or is under a node that was, or
 * under one that read again just now.
 */
STM_MUST_USE
stm_status stm_btree_engine_cut_left_out(stm_btree_engine *eng, uint64_t most,
                                         uint64_t *out_cut, uint64_t *out_again);

/* How many damaged nodes were found, before the last commit and since (*out_since),
 * that no cut has looked at yet. */
uint64_t stm_btree_engine_left_out(stm_btree_engine *eng, uint64_t *out_since);

/*
 * stm_btree_engine_scan_range over a tree that may not read whole, for a
 * caller that must act on every pair that does: a node that does not read
 * is put to `on_bad`, and when it passes the node over, the pending
 * messages its ancestors hold for its keys are still applied -- each is
 * newer than anything under it, so an INSERT among them is that key's
 * pair -- before the scan goes on past it. Keys only the node's subtree
 * held are not enumerated: they lie in `of`. Serial path only; same returns as scan_range,
 * plus `why` from a stopping `on_bad`.
 */
STM_MUST_USE
stm_status stm_btree_engine_scan_range_salvage(stm_btree_engine *eng,
                                        const void *lo_key, size_t lo_key_len,
                                        const void *hi_key, size_t hi_key_len,
                                        stm_btree_engine_iter_cb cb,
                                        stm_btree_engine_unscanned_cb on_bad,
                                        void *ctx);

/*
 * Lock-free metadata-read sibling of stm_btree_engine_scan_range — the
 * range-scan counterpart of stm_btree_engine_lookup_concurrent. Phase
 * 9.8-LF-3b substrate; underpins the per-subsystem _concurrent listing
 * APIs (extent / dirent readdir / xattr list).
 *
 * Contract:
 *   - `ebr` is the calling thread's registered handle. The caller MUST
 *     have already called stm_ebr_enter(ebr) before this call and MUST
 *     call stm_ebr_exit(ebr) after; nesting is forbidden. The engine
 *     does NOT enter/exit itself — composable with multi-tree readers.
 *   - Semantics IDENTICAL to stm_btree_engine_scan_range: same range
 *     semantics, same ascending key order, same `cb` early-stop
 *     convention.
 *
 * Reader-vs-commit safety (LF-2):
 *   - Atomic mvcc_root acquire-load — the publish at commit_finalize is
 *     the release-store synchronisation point. Same slow-warm
 *     materialisation under commit_mu as lookup_concurrent.
 *
 * Concurrent writers are SUPPORTED as of 9.8-BE-prepend (the LF-3b
 * no-concurrent-writer / no-commit_abort / cache-warm preconditions
 * are lifted): writers CAS-prepend deltas onto per-node chains and
 * never mutate a published base node in place; teardown EBR-retires
 * (engine_retire); load_child materialisation is serialized.
 *
 * Walks the in-memory Bε delta chain at every node visited and merges
 * chain-window + buffered messages onto the base scan (9.8-BE chunk 8),
 * so the emitted view is the same merged view the _concurrent point
 * lookups see.
 *
 * Returns STM_EINVAL on NULL `eng` / `ebr` / `cb` or a NULL key with
 * nonzero length, STM_ENOMEM / STM_ECORRUPT / device errors otherwise.
 *
 * STM_EBUSY: a seal/fold/tombstone, or a node a commit reused, goes
 * again internally from the fresh root after the last delivered key,
 * up to ENG_SEAL_RETRY_MAX attempts, so no key is delivered twice;
 * STM_EBUSY surfaces past that bound (and from the CF-2d injection
 * hook). A pinned caller hands it to an unpinned fallback; an unpinned
 * caller scans through stm_btree_engine_scan_range_or_lock instead.
 *
 * Spec composition:
 *   concurrency_mvcc.tla::ReaderObservesCoherentTree — EBR pin bounds
 *     the lifetime of every node visited.
 *   concurrency_mvcc.tla::RootAlwaysReachable — atomic acquire-load of
 *     mvcc_root models the reader's "pin the published root" step.
 */
STM_MUST_USE
stm_status stm_btree_engine_scan_range_concurrent(stm_btree_engine *eng,
                                                   stm_ebr_thread *ebr,
                                                   const void *lo_key, size_t lo_key_len,
                                                   const void *hi_key, size_t hi_key_len,
                                                   stm_btree_engine_iter_cb cb, void *ctx);

/*
 * The blocking forms of the four _concurrent ops, for a caller that may
 * wait: the caller holds NO EBR pin, and `ebr` is its own handle, which
 * these enter and exit. Each runs the wait-free op first; when that gives
 * up on seals (STM_EBUSY, a budget of attempts a sealer off the CPU runs
 * out) it runs the op once more holding the engine's serial_mu, which
 * each sealer holds across its seal and the publish that ends it, so it
 * waits for the sealer to finish and cannot meet a seal. None returns
 * STM_EBUSY: inside the engine STM_EBUSY means only a seal (a device that
 * answers busy reads as STM_EAGAIN), and one under serial_mu
 * would mean a seal made outside it, answered as STM_ECORRUPT. A genuinely stuck sealer shows as a wait here, not an
 * error. The caller must hold no lock a sealer or a commit takes while it
 * holds serial_mu (the store's and the allocator's; see commit_flush).
 *
 * scan_range_or_lock gives the caller each key once, in order: its locked
 * leg goes on after the last key the wait-free leg delivered. `cb` may run
 * under serial_mu and must not call this engine's serial or blocking ops.
 * Otherwise each has its _concurrent op's contract and returns.
 */
STM_MUST_USE
stm_status stm_btree_engine_lookup_or_lock(stm_btree_engine *eng,
                                           stm_ebr_thread *ebr,
                                           const void *key, size_t key_len,
                                           bool *out_found,
                                           void **out_value,
                                           size_t *out_value_len);
STM_MUST_USE
stm_status stm_btree_engine_insert_or_lock(stm_btree_engine *eng,
                                           stm_ebr_thread *ebr,
                                           const void *key, size_t key_len,
                                           const void *value,
                                           size_t value_len);
STM_MUST_USE
stm_status stm_btree_engine_delete_or_lock(stm_btree_engine *eng,
                                           stm_ebr_thread *ebr,
                                           const void *key, size_t key_len);
STM_MUST_USE
stm_status stm_btree_engine_scan_range_or_lock(stm_btree_engine *eng,
                                               stm_ebr_thread *ebr,
                                               const void *lo_key,
                                               size_t lo_key_len,
                                               const void *hi_key,
                                               size_t hi_key_len,
                                               stm_btree_engine_iter_cb cb,
                                               void *ctx);

/*
 * The trylocked forms of the four _concurrent ops, for a caller whose
 * engine only its own EBR pin keeps alive (it resolved the engine inside
 * that pin): the caller holds the pin across the call, as for the
 * _concurrent op. Such a caller may not wait for serial_mu: unpinned, the
 * engine could be retired under it, and pinned, it would hold up a commit
 * that waits for pins to drain while holding serial_mu (the pool's
 * reserve). So each runs the wait-free op and, when that gives up on
 * seals, only TRIES serial_mu. Taken, the op runs once more under it and
 * cannot meet a seal, as in the blocking forms (an STM_EBUSY there is
 * answered as STM_ECORRUPT). Not taken, the form answers STM_EBUSY, which
 * here means only that serial_mu was held: the caller leaves its pin,
 * waits in stm_btree_engine_backoff, resolves the engine again and goes
 * again, with no bound on the tries. A seal is visible only while its
 * sealer holds serial_mu, and any holder (a sealer, a serial op, a commit's
 * flush, another caller's locked leg) can fail the try; the next wait-free
 * try then succeeds unless a new sealer is stuck. So the caller waits on
 * the holders' progress, not a count of attempts, and a stuck sealer shows
 * as a wait. The caller must hold no lock a holder of serial_mu takes (as
 * for the blocking forms), since its loop waits for that holder.
 *
 * scan_range_or_trylock gives each key once, in order, within a call: its
 * locked leg goes on after the last key the wait-free leg delivered and
 * holds serial_mu to the end of the range, which a commit's flush waits
 * for. It is taken only after a seal stayed visible across the wait-free
 * leg's restarts, and it is what makes the scan finish: a slice that let
 * serial_mu go could fail its next try, and a busy call starts over. A
 * call that answers STM_EBUSY may have delivered some keys, so the caller
 * resets what it collected before it goes again. `cb` may run under
 * serial_mu, and must not call this engine's serial or blocking ops nor
 * any blocking form (the caller is pinned). Otherwise each has its
 * _concurrent op's contract and returns.
 */
STM_MUST_USE
stm_status stm_btree_engine_lookup_or_trylock(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len,
                                              bool *out_found,
                                              void **out_value,
                                              size_t *out_value_len);
STM_MUST_USE
stm_status stm_btree_engine_insert_or_trylock(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len,
                                              const void *value,
                                              size_t value_len);
STM_MUST_USE
stm_status stm_btree_engine_delete_or_trylock(stm_btree_engine *eng,
                                              stm_ebr_thread *ebr,
                                              const void *key, size_t key_len);
STM_MUST_USE
stm_status stm_btree_engine_scan_range_or_trylock(stm_btree_engine *eng,
                                                  stm_ebr_thread *ebr,
                                                  const void *lo_key,
                                                  size_t lo_key_len,
                                                  const void *hi_key,
                                                  size_t hi_key_len,
                                                  stm_btree_engine_iter_cb cb,
                                                  void *ctx);

/*
 * scan_range_or_trylock beside a writer can give keys of two moments: where
 * the walk meets a node that was replaced under it, it goes on in the newer
 * tree after the last key given. This form gives the range as it was at one
 * moment: it starts over instead, and calls `again` before every start, the
 * first too, for the caller to forget what it was given. For a short range: a
 * scan longer than the gap between two consolidations would end in the locked
 * leg each time.
 */
STM_MUST_USE
stm_status stm_btree_engine_scan_moment_or_trylock(stm_btree_engine *eng,
                                                   stm_ebr_thread *ebr,
                                                   const void *lo_key,
                                                   size_t lo_key_len,
                                                   const void *hi_key,
                                                   size_t hi_key_len,
                                                   stm_btree_engine_iter_cb cb,
                                                   void (*again)(void *ctx),
                                                   void *ctx);

/*
 * scan_range_salvage for such a caller: under serial_mu from the start, which it
 * only tries, so STM_EBUSY says that it was held, and that nothing was given.
 *
 * A node that was damaged when such a scan read it is put to `on_bad` unread for the
 * next 10 seconds, or until stm_btree_engine_asks_again, unless another op has read it:
 * the caller holds locks that the tree's writers wait for, and one bad sector may cost
 * its device seconds. The last eight such nodes are kept.
 */
STM_MUST_USE
stm_status stm_btree_engine_scan_range_salvage_or_trylock(
                                        stm_btree_engine *eng,
                                        const void *lo_key, size_t lo_key_len,
                                        const void *hi_key, size_t hi_key_len,
                                        stm_btree_engine_iter_cb cb,
                                        stm_btree_engine_unscanned_cb on_bad,
                                        void *ctx);

/*
 * Whether `why`, of an op on this tree, is the medium's word on a node, and not that the
 * device is away: STM_ECORRUPT or STM_EBADTAG, or STM_EIO where the store's ask_again,
 * if it has one, says so. Where `why` is such a status the next reading of any node is the
 * medium's, whatever the answer; for any other nothing kept is dropped.
 * For who has to know that a node stays damaged: ask, read again, ask. Takes no lock of
 * the engine's, so it may be asked inside a pin.
 */
STM_MUST_USE
bool stm_btree_engine_asks_again(stm_btree_engine *eng, stm_status why);

/*
 * The wait between a trylocked form's STM_EBUSY and the next try, taken
 * with no pin held. `*round` starts at 0 and counts the waits: the first
 * yields the CPU, the next sleep 50 us, doubling to 1 ms each.
 */
void stm_btree_engine_backoff(uint32_t *round);

/* ========================================================================= */
/* Commit + inspection.                                                       */
/* ========================================================================= */

/*
 * Single-shot commit — flush then finalize in one call. (See the
 * phased stm_btree_engine_commit_flush / _finalize below for the
 * three-phase-sync form.)
 *
 * Writes every dirty node to a fresh paddr, bottom-up, AEAD-encrypting
 * and Merkle-csumming each. Clean subtrees are not rewritten — only
 * dirty root-to-leaf paths (the design §3.1 fix for O(all-metadata)
 * commit cost). The superseded paddrs of the rewritten nodes are then
 * handed back to the allocator (deferred-free). The new root paddr +
 * csum are returned via (*out_root_paddr, *out_root_csum).
 *
 * `gen` MUST strictly exceed the previous commit's gen — a non-monotonic
 * gen is refused with STM_EINVAL (node birth-gens are an ordering Phase
 * 9.7's snapshot retention keys on). Use stm_btree_engine_get_root to
 * read back the authoritative (paddr, gen, csum) triple: for a no-op
 * commit of an all-clean tree the root keeps its prior write gen, which
 * is the gen it must be opened with — not necessarily this `gen`.
 *
 * A commit whose flush phase fails partway reverts cleanly: the durable
 * root still names the previous tree, the partially-written new nodes
 * are handed back to the allocator, and the in-memory tree is dropped
 * (the next access reloads the previous durable root). No torn tree is
 * ever published.
 *
 * A commit whose finalize fails (see stm_btree_engine_commit_finalize)
 * aborts its flush before it returns, so it too leaves no window open.
 *
 * Committing an all-clean tree is a no-op. Returns STM_EINVAL on NULL
 * arguments or a non-monotonic `gen`, STM_EBUSY if a previous flush is
 * still un-finalized, STM_ENOMEM / STM_ERANGE / device errors otherwise.
 */
STM_MUST_USE
stm_status stm_btree_engine_commit(stm_btree_engine *eng, uint64_t gen,
                                    uint64_t *out_root_paddr,
                                    uint8_t out_root_csum[32]);

/* How long a serial write waits for an open commit window to close
 * before it returns STM_EBUSY (see stm_btree_engine_commit_flush). */
#define STM_BTREE_ENGINE_WINDOW_WAIT_MS 5000u

/*
 * Three-phase commit, flush phase. Writes every dirty node to a fresh
 * paddr exactly as stm_btree_engine_commit does, and returns the
 * PROSPECTIVE new root triple via (*out_root_paddr, *out_root_gen,
 * *out_root_csum) — but does NOT yet make it durable: the engine's
 * durable root (stm_btree_engine_get_root) still names the previous
 * tree until stm_btree_engine_commit_finalize is called.
 *
 * Pair every successful flush with exactly one of:
 *   - stm_btree_engine_commit_finalize — adopt the new root as durable
 *     and deferred-free the superseded paddrs (sync's final phase);
 *   - stm_btree_engine_commit_abort — discard the flush, deferred-free
 *     the newly-written paddrs, and revert to the previous durable root
 *     (a crash, or a sync that fails after this flush).
 *
 * Between a successful flush and its finalize/abort the engine is in a
 * pending-commit window. The serial writes (insert, delete) wait for it
 * to close, and return STM_EBUSY if it is still open after
 * STM_BTREE_ENGINE_WINDOW_WAIT_MS, or at once if a finalize of it has
 * failed; commit, commit_flush, get_root, verify and walk_paddrs return
 * STM_EBUSY at once; the serial reads (lookup, scan, scan_range,
 * scan_range_salvage, stats_get) and the _concurrent and blocking
 * operations go on through it (a flush changes no field a reader walks).
 * A caller of a serial write must not hold a lock that the thread closing
 * the window takes on its way to finalize or abort (for stm_sync_commit:
 * the dataset, snapshot, CAS and repair-log index locks, the allocator's
 * and the devices'), or its wait runs to the bound.
 *
 * `gen` MUST strictly exceed the previous commit's gen (STM_EINVAL
 * otherwise) and is the write gen of every flushed node. A flush that
 * fails partway reverts cleanly (see stm_btree_engine_commit) and
 * opens no pending window.
 *
 * Returns STM_EINVAL on NULL arguments / non-monotonic gen, STM_EBUSY
 * if a prior flush is un-finalized, STM_ENOMEM / STM_ERANGE / device
 * errors otherwise.
 */
STM_MUST_USE
stm_status stm_btree_engine_commit_flush(stm_btree_engine *eng, uint64_t gen,
                                          uint64_t *out_root_paddr,
                                          uint64_t *out_root_gen,
                                          uint8_t out_root_csum[32]);

/* One node the open flush supersedes: *out_taken says that whoever asked for it
 * has it now. */
typedef stm_status (*stm_btree_engine_take_cb)(void *ctx, uint64_t paddr,
                                               uint64_t born, bool *out_taken);

/*
 * Between a flush and its finalize: put every node of the previous durable tree
 * that the flushed one no longer names to `take`, with the generation it was
 * written in. The finalize frees those `take` leaves and forgets the others, so
 * a list of them can go to the disk in the commit that drops them. `take` runs
 * under the engine's locks and must not call this engine.
 *
 * Its first failure is returned and ends the offer: abort the flush then.
 * STM_EINVAL on NULL arguments or without an open flush.
 */
STM_MUST_USE
stm_status stm_btree_engine_commit_offer(stm_btree_engine *eng,
                                         stm_btree_engine_take_cb take,
                                         void *ctx);

/*
 * Three-phase commit, final phase. Adopts the root flushed by the
 * preceding stm_btree_engine_commit_flush as the engine's durable root,
 * and hands the superseded paddrs of the rewritten nodes back to the
 * allocator (deferred-free, stamped with the flush gen). After this the
 * pending-commit window is closed and stm_btree_engine_get_root returns
 * the new triple.
 *
 * Returns STM_EINVAL if no flush is pending. A legacy commit cannot
 * otherwise fail here. A clone commit (an engine that has taken a
 * concurrent write) returns STM_ENOMEM if it cannot copy the deltas
 * prepended since the flush onto the new root: nothing is published and
 * the window stays open until a retried finalize or
 * stm_btree_engine_commit_abort closes it. The serial operations refuse
 * such a window at once with STM_EBUSY instead of waiting for it.
 */
STM_MUST_USE
stm_status stm_btree_engine_commit_finalize(stm_btree_engine *eng);

/* Before that finalize, by an owner of several devices: the one this tree is on did not
 * take the commit, others did. What was found damaged since the one before is then not
 * cut after it (stm_btree_engine_cut_left_out). */
void stm_btree_engine_commit_unproven(stm_btree_engine *eng);

/*
 * Three-phase commit, abort — the crash-revert path. Discards the root
 * flushed by the preceding stm_btree_engine_commit_flush: the
 * newly-written nodes were never durably rooted, so their paddrs are
 * handed back to the allocator (deferred-free), and the in-memory tree
 * is dropped so the next access reloads the previous durable root. The
 * durable root triple is unchanged — exactly the post-recovery state of
 * a crash between the flush and the final phase.
 *
 * Returns STM_EINVAL if no flush is pending.
 */
STM_MUST_USE
stm_status stm_btree_engine_commit_abort(stm_btree_engine *eng);

/*
 * Give back the memory of every clean leaf below the root that was written
 * before generation `before_gen` (UINT64_MAX: of every one). It is read again
 * when it is wanted. For an engine that one thread uses at a time and that has
 * never taken a _concurrent write: nobody may be reading a leaf that goes.
 * STM_ENOTSUPPORTED after a _concurrent write, STM_EBUSY during an
 * un-finalized commit flush, STM_EINVAL on NULL.
 */
stm_status stm_btree_engine_drop_leaves(stm_btree_engine *eng,
                                        uint64_t before_gen);

/*
 * Return the current durable root triple. STM_EINVAL if the tree has
 * never been committed (a freshly created tree has no durable root),
 * STM_EBUSY during an un-finalized commit flush.
 */
STM_MUST_USE
stm_status stm_btree_engine_get_root(const stm_btree_engine *eng,
                                      uint64_t *out_root_paddr,
                                      uint64_t *out_root_gen,
                                      uint8_t out_root_csum[32]);

/*
 * Walk the last durably-committed on-disk tree, verifying the Merkle
 * chain and AEAD tag at every node. Returns STM_ECORRUPT on a Merkle
 * mismatch, STM_EBADTAG on an AEAD failure, STM_EINVAL if the engine has
 * no durable root (a freshly *created*, never-flushed tree — an engine
 * *opened* at a triple always has one, even before any commit by this
 * handle), STM_EBUSY during an un-finalized commit flush.
 */
STM_MUST_USE
stm_status stm_btree_engine_verify(stm_btree_engine *eng);

/* Per-paddr callback for stm_btree_engine_walk_paddrs. `paddr` is one
 * on-disk block reachable from the engine's durable root — a tree NODE
 * or a large-value spill-chain block. Return 0 to continue the walk,
 * nonzero to stop it early (the walk then returns STM_OK); a callback
 * that needs to surface an error of its own carries it in `ctx`. */
typedef int (*stm_btree_engine_paddr_cb)(uint64_t paddr, void *ctx);

/*
 * Walk the last durably-committed on-disk tree, invoking `cb` exactly
 * once for every on-disk block reachable from the durable root — every
 * tree NODE and every large-value spill-chain block. Each node is
 * Merkle-chain + AEAD-verified as the walk descends (the same integrity
 * gate stm_btree_engine_verify applies); a corrupt node aborts the walk
 * with STM_ECORRUPT / STM_EBADTAG and `cb` is not invoked for the
 * unreachable remainder.
 *
 * The intended use is rollback block reclamation (9.7-impl-4b): collect
 * the node + spill paddrs of the pre-rollback live tree and of the
 * snapshot tree, then set-difference to find the divergence to free.
 *
 * Returns STM_EINVAL on NULL args or no durable root (a freshly
 * *created*, never-flushed tree — an engine *opened* at a triple always
 * has one), STM_EBUSY during an un-finalized commit flush, STM_ECORRUPT
 * / STM_EBADTAG / STM_ENOMEM / device errors otherwise.
 *
 * A `cb` that aborts the walk for an error of its OWN (rather than a
 * deliberate early stop) MUST record that error in `ctx`: the walk
 * returns STM_OK on any cb-initiated stop, so a caller cannot otherwise
 * distinguish a complete walk from a cb-truncated one.
 */
STM_MUST_USE
stm_status stm_btree_engine_walk_paddrs(stm_btree_engine *eng,
                                         stm_btree_engine_paddr_cb cb,
                                         void *ctx);

/*
 * stm_btree_engine_walk_paddrs over a tree that may not read whole: a
 * node that does not read (or sits past the depth bound) is put to
 * `on_bad` with its paddr, NOT to `cb`, and when `on_bad` passes it over
 * the walk goes on past its subtree. The spill blocks of a leaf that does
 * not read, and every block under an internal one, are not enumerated.
 * Same returns as walk_paddrs, plus `why` from a stopping `on_bad`.
 */
STM_MUST_USE
stm_status stm_btree_engine_walk_paddrs_salvage(stm_btree_engine *eng,
                                         stm_btree_engine_paddr_cb cb,
                                         stm_btree_engine_unreadable_cb on_bad,
                                         void *ctx);

/* Compute tree stats (key count + height) by an in-order walk. It reads
 * through an open commit window. */
STM_MUST_USE
stm_status stm_btree_engine_stats_get(stm_btree_engine *eng,
                                       stm_btree_engine_stats *out);

/* ========================================================================= */
/* Commit bound -- what the next commit can write.                             */
/* ========================================================================= */

/*
 * The durable tree's shape at the last commit's end, and the messages
 * prepended since. The next commit writes only the root, nodes that
 * receive a message, split products and grown roots (a merge writes its
 * product in place of one of those), so these bound it whatever the
 * flush does with the buffered messages it hands down whole.
 */
typedef struct {
    uint64_t internal;      /* internal nodes                              */
    uint64_t leaves;        /* leaf nodes                                  */
    uint64_t msgs;          /* messages buffered in internal nodes (a      */
                            /* commit that writes the tree drains them; an */
                            /* idle commit keeps them at rest)             */
    uint64_t msg_puts;      /*   of which inserts                          */
    uint64_t msg_put_bytes; /*   leaf bytes those inserts take             */
    uint64_t n_put;         /* inserts prepended since the last commit     */
    uint64_t n_put_bytes;   /*   leaf bytes they take                      */
    uint64_t n_del;         /* deletes prepended since the last commit     */
    uint64_t spill;         /* spill blocks those inserts' values take     */
    uint64_t max_key;       /* at least the longest pivot key (bytes)      */
    uint64_t height;        /* levels, a root leaf 1; 0 when unknown       */
    bool     fresh;         /* no durable root yet: the root leaf is new   */
} stm_btree_engine_debt;

/* Messages still to join the next commit. `put_bytes` sums
 * stm_btree_engine_leaf_bytes over the inserts and `spill` their
 * stm_btree_engine_spill_blocks. `reach` bounds the durable tree's leaves
 * the messages land on: 0 means one per message; a claim whose keys all
 * lie in one key range may pass stm_btree_engine_leaves_in_range of it.
 * `tail_bytes`, when not 0: there are no deletes, and each insert, the debt's
 * own with them, has a key past every key the tree has when it comes, and
 * takes at most so many leaf bytes. */
typedef struct {
    uint64_t puts;
    uint64_t dels;
    uint64_t spill;
    uint64_t put_bytes;
    uint64_t reach;
    uint64_t tail_bytes;
} stm_btree_engine_claim;

/* True for a tree created fresh (no durable root) that no op has changed
 * since: its commit would write an empty root and nothing else. */
bool stm_btree_engine_untouched(stm_btree_engine *eng);

/* Read the engine's debt. The first call reads every internal node of
 * the durable tree once (leaves are not read); STM_ECORRUPT or a device
 * error from that walk is returned as a descent would return it. An engine that
 * goes past what does not read leaves such a node out instead, for as long as it is
 * open, and walks again after a commit that carried a cut. */
STM_MUST_USE
stm_status stm_btree_engine_debt_get(stm_btree_engine *eng,
                                      stm_btree_engine_debt *out);

/* Upper bound, in 16 KiB node reserves (spill blocks included), on what
 * the next commit reserves for this engine if the claim's messages join
 * it (NULL: none). 0 for an engine with nothing to commit. */
uint64_t stm_btree_engine_commit_bound(const stm_btree_engine_debt *d,
                                        const stm_btree_engine_claim *c);

/* The worst-case debt right after that commit: every split taken, no
 * message buffered (a commit drains every buffer to the leaves). A later
 * commit's bound read from it is an upper bound for that commit. */
void stm_btree_engine_debt_after(const stm_btree_engine_debt *d,
                                 const stm_btree_engine_claim *c,
                                 stm_btree_engine_debt *out);

/* Spill blocks an insert of this size takes (0 when it sits inline). */
uint64_t stm_btree_engine_spill_blocks(size_t key_len, size_t value_len);

/* Leaf bytes an insert of this size takes once applied. */
uint64_t stm_btree_engine_leaf_bytes(size_t key_len, size_t value_len);

/* The durable tree's leaves whose key interval meets [lo, hi], counted
 * up to `limit` (1 for an engine with no durable root: its root leaf).
 * Reads internal nodes, or the root when it is a leaf, each at most once
 * between two commits while they fit its table: a node read since the
 * last commit is answered from memory, so a device error or damage on it
 * is reported again only after the next one finalizes. Valid as a claim's
 * `reach` until then; a claim carried past one must count each message. */
STM_MUST_USE
stm_status stm_btree_engine_leaves_in_range(stm_btree_engine *eng,
                                             const void *lo, size_t lo_len,
                                             const void *hi, size_t hi_len,
                                             uint64_t limit, uint64_t *out);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_BTREE_ENGINE_H */
