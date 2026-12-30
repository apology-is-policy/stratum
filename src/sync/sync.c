/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Four-phase commit (Phase 3 chunk 6).
 *
 *   see include/stratum/sync.h for the surface + phase diagram.
 *   see specs/sync.tla          for the formal spec.
 *
 * What this module does:
 *   - owns uberblock ring rotation (label + slot selection per commit).
 *   - calls stm_alloc_flush during Reserve+Flush to persist the
 *     data-area tree, then reads back the tree root paddr.
 *   - builds the new uberblock, writes it to the next ring slot with
 *     an fsync barrier (DoFinal — the commit point per sync.tla).
 *   - advances current_gen on success (DoPublish).
 *
 * Mount logic:
 *   - stm_sb_mount_scan picks the highest-valid-gen uberblock.
 *   - MountGenBump: current_gen = authoritative_gen + 1 (strictly
 *     greater than any durable gen; preserves nonce uniqueness).
 *   - If the authoritative uberblock has a valid ub_alloc_root, the
 *     allocator-tree is loaded from that paddr via
 *     stm_alloc_load. This is the ub_alloc_root → durable
 *     handoff from chunk 5d's user_data slot.
 *
 * Ring rotation:
 *   slot = gen % STM_UB_SLOTS_PER_LABEL  (0..62), in every label
 * Each generation's uberblock has a copy in each of the four labels
 * (stm_sb_ub_write_copies), so one damaged label or one failed read hides
 * no commit. The ring holds 63 generations; mount-time selection picks
 * the newest.
 */

#include <stratum/sync.h>
#include <stratum/alloc.h>
#include <stratum/alloc_roots.h>
#include <stratum/tree_image.h>
#include <stratum/block.h>
#include <stratum/btnode.h>
#include <stratum/bootstrap.h>   /* 9.6-impl-4b-iii: explicit stm_bootstrap_commit barrier */
#include <stratum/crypto.h>
#include <stratum/cas.h>
#include <stratum/inode.h>
#include <stratum/dirent.h>
#include <stratum/xattr.h>
#include <stratum/cdc.h>
#include <stratum/dataset.h>
#include <stratum/extent.h>
#include <stratum/fs.h>            /* P7-CAS-16: STM_FS_RECORDSIZE_MAX */
#include <stratum/hash.h>
#include <stratum/corvus_client.h>
#include <stratum/janus.h>
#include <stratum/keyfile.h>
#include <stratum/keyschema.h>
#include <stratum/ebr.h>           /* RC-1: EBR-pinned dcache (rc-design.md) */
#include <stratum/repair_log.h>
#include <stratum/pool.h>
#include <stratum/scrub.h>
#include <stratum/send_recv.h>     /* P7-CAS-10: STM_SEND_CHUNK_PLAIN_MAX */
#include <stratum/snapshot.h>
#include <stratum/super.h>
#ifdef STRATUM_BUILD_TESTING_HOOKS
#include <stratum/snapshot_testing.h>
#include <stratum/sync_testing.h>
#endif

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Dataset id for the pool's metadata-encryption key. Every pool has
 * a fixed (0, 0) entry for the metadata-node AEAD. Rotating dataset 0
 * would require re-encrypting every metadata node under the new key;
 * that sweep is future work, so `stm_sync_rotate_dataset_key` refuses
 * dataset_id == 0 today. Additional datasets (ds >= 1) are added via
 * `stm_sync_add_dataset_key` and rotate freely. */
#define STM_SYNC_POOL_DATASET_ID   UINT64_C(0)
#define STM_SYNC_POOL_KEY_ID       UINT64_C(0)
/* Root dataset id (P7-10). Mirrors stm_dataset_index's seeded root
 * entry. sync_create installs this dataset's first DEK as a regular
 * keyschema entry; subsequent datasets are added by callers. */
#define STM_SYNC_ROOT_DATASET_ID   UINT64_C(1)

/* Per-(dataset_id, key_id) DEK slot. 32-byte DEK lives in RAM only;
 * the on-disk byte is its wrapped form inside the keyschema entry.
 * A `locked` slot holds no key: it stands for a user-sealed dataset's
 * CURRENT key that no session has installed (the mount had no token
 * for it, or logout evicted it), so whether a dataset is locked is a
 * lookup in the same published map. Its dek is zero, and every key
 * lookup passes over it. */
typedef struct sync_dek_slot {
    uint64_t dataset_id;
    uint64_t key_id;
    bool     locked;
    /* The key is wrapped by corvus. A dataset's slots agree, except where
     * a library caller rotated a user-sealed dataset's key under the
     * pool's wrapper before rotation refused that: an older key's slot
     * then says corvus for a CURRENT key that is not, erring toward a
     * refusal (stm_sync_dataset_key_user_sealed). */
    bool     corvus;
    /* s->dek_evict_seq as the last evict of this slot set it; 0 if none.
     * An install keeps it. */
    uint64_t evicted_at;
    uint8_t  dek[32];
} sync_dek_slot;

/* RC-2 (dek_guard.tla): the DEK map is an IMMUTABLE-ONCE-PUBLISHED
 * snapshot. Every mutation (install / remove / rotate — all under
 * s->lock) builds a fresh copy, publishes it with one atomic pointer
 * store, and EBR-retires the old map; the retire's destructor memzeroes
 * every key byte before freeing. The pre-RC shapes this designs out:
 *   - sync_dek_grow's realloc MOVED the array under a would-be lock-free
 *     reader (the modeled free_old_map UAF);
 *   - sync_dek_remove_at's swap-with-last REWROTE a slot in place under
 *     a reader mid-walk (the modeled inplace_mutate torn/wrong-key read).
 * Readers:
 *   - lock-free (the RC-2 read path): under an EBR pin, acquire-load
 *     `published`, walk, memcpy the 32-byte DEK out. The pin keeps a
 *     concurrently-retired map alive (ReaderMapAlive); the acquire pairs
 *     with the publish release for content visibility; the pin-publish
 *     StoreLoad edge is stm_ebr_enter's trailing seq_cst fence
 *     (rc-design.md section 4 — never rely on the loads alone).
 *   - under s->lock (admin / mutator / scrub paths): a plain load + walk
 *     is safe WITHOUT a pin — publishing requires s->lock, so the loaded
 *     map is the published one and cannot have been retired.
 * `cap` may exceed `count` when the map came from a pre-staged buffer
 * (sync_dek_grow); unused slots are zero. The destructor zeroes by cap.
 * Slots are sorted by (dataset_id, key_id), so a lookup, one per read and
 * per write, costs a search and not a walk of the pool's datasets. */
typedef struct sync_dek_map {
    size_t        count;
    size_t        cap;
    size_t        n_locked;    /* slots with `locked` set */
    sync_dek_slot slots[];
} sync_dek_map;

/* R10 P2-2: wrap-AD layout = pool_uuid(16) || dataset_id(8) ||
 * key_id(8). Binds the wrapped blob to its schema-tree coordinates
 * so a retired-blob-swapped-into-current attack (actionable once
 * P4-4c rotation lands) fails the Poly1305 tag inside stm_hybrid.
 * pool_uuid pins cross-pool replay; dataset_id + key_id pin
 * within-pool substitution. device_uuid is deliberately OMITTED —
 * the schema is pool-scoped in Phase 5's multi-device plan (ARCH
 * §7.7.3 "Multi-device durability") and mirroring the same bytes
 * across devices must succeed. */
#define STM_SYNC_WRAP_AD_LEN       32u

static void build_wrap_ad(const uint64_t pool_uuid[2],
                            uint64_t dataset_id, uint64_t key_id,
                            uint8_t out[STM_SYNC_WRAP_AD_LEN])
{
    le64 p0 = stm_store_le64(pool_uuid[0]);
    le64 p1 = stm_store_le64(pool_uuid[1]);
    le64 ds = stm_store_le64(dataset_id);
    le64 kid = stm_store_le64(key_id);
    memcpy(out +  0, p0.v,  8);
    memcpy(out +  8, p1.v,  8);
    memcpy(out + 16, ds.v,  8);
    memcpy(out + 24, kid.v, 8);
}

/* Size of a hybrid-wrapped 32-byte dek. Pinned at build time so
 * caller buffers are deterministic. */
#define STM_SYNC_WRAPPED_KEY_LEN   (32u + STM_HYBRID_WRAP_OVERHEAD)
_Static_assert(STM_SYNC_WRAPPED_KEY_LEN <= STM_KEYSCHEMA_WRAPPED_MAX,
               "wrapped pool key must fit a keyschema entry");

/* P7-CAS-14: capacity of the per-sync property cache. The cache is a
 * fixed-size array of (dataset_id, decay_window) pairs; the
 * (cap+1)th distinct dataset on a hot-COLD-read pool will fall back
 * to the uncached path. Sized to comfortably cover typical pools
 * (dozens of datasets). Larger pools degrade gracefully — correctness
 * preserved, perf identical to pre-cache for the overflow set. */
#define STM_SYNC_PROMOTE_CACHE_CAP   64u

/* #343: decrypted-extent cache. A file read decrypts the WHOLE covering
 * extent (AEAD verifies the entire ciphertext) even to satisfy a small
 * slice. REVENANT demand-paged exec faults a large binary's text in
 * page-sized slices, so without a cache the same extent is re-decrypted
 * once per fault (read amplification ~ extent_size / page_size). This
 * cache holds the decrypted plaintext keyed by the extent's IMMUTABLE
 * identity, so repeated reads of one extent decrypt it once.
 *
 * Invalidation-free for BOTH extent kinds:
 *   - COLD: content-addressed -> content_hash is a stable key.
 *   - HOT:  (paddrs[0], gen, serial) is what the AEAD nonce is built from,
 *           and each data write has a serial of its own (extent.h), so a key
 *           never names two plaintexts, whatever the allocator hands out
 *           again.
 * Both identities canonicalize to a 32-byte key + a kind tag, so one
 * cache + key space serves HOT, COLD, and snap-view reads. */
/* #343 sizing (measured 2026-07-08, on-device go build). 16 slots hit ~51%
 * and the cache was SLOT-bound -- it peaked at ~20 MB, well under the byte
 * ceiling, so it evicted extents it had budget to keep. 128 slots lifts the
 * hit rate to ~55% and cuts the 91-pkg gofmt cold build ~20% (3278 -> ~2600
 * ms, deterministic across boots). The win is queueing-amplified: stratumd is
 * serial, so every avoided miss frees it from a bdev-read + whole-extent
 * decrypt that all subsequent ops wait behind. 256 slots is marginal (~56%,
 * +1 MB cached) -- 128 was the knee THEN; the hot working set was ~46 MB, and
 * the 128 MiB ceiling is the per-sync RAM cap (a runtime-tunable is a v1.x
 * seam).
 *
 * Re-sized 2026-07-10 (measured on-device, post-guest-page-cache): with the
 * guest absorbing short-range re-reads, the reads that REACH the server are
 * working-set re-touches across whole builds -- a warm go build was 65% MISS
 * because 128 slots retain ~10-40 MB while the cross-build read set is
 * ~100-120 MB (well under the byte cap: the cache was SLOT-bound again, the
 * same #343 signature one order up). 2048 slots puts the byte cap back in
 * charge. At 2048 the old linear-scan lookup would cost ~30us/read, so the
 * lookup goes through a chained hash (buckets + per-entry next).
 *
 * Re-sized 2026-12-29 (measured on-device): every write of an extent takes an
 * entry, one of two bytes too (in a user-sealed dataset every file is made of
 * extents), so a few thousand small files pushed 120 MB of long ones out of
 * 2048. The one to let go is found in a heap, not by a walk, so
 * the count costs little; pieces of 8 KiB on average fill the bytes first. */
#define STM_DCACHE_ENTRIES     16384u
#define STM_DCACHE_HASH_BUCKETS 32768u                 /* 2x entries; power of 2 */
#define STM_DCACHE_BYTES_MAX   (128u * 1024u * 1024u)  /* 128 MiB per-sync cap */
#define STM_DCACHE_LOG_EVERY   1024u                   /* STM_DCACHE_STATS dev log cadence */

/* RC-1 (docs/rc-design.md section 4; specs/dcache_ebr.tla): the dcache is
 * EBR-pinned for LOCK-FREE READERS -- the first stage of retiring s->lock
 * from the extent data path. Entries are heap-allocated, IMMUTABLE ONCE
 * LINKED (identity + payload fields; lru_tick is advisory atomic metadata,
 * hnext is chain plumbing mutated only under dcache_wlock, slot and
 * slot_tick are the writers' own under it), and allocated
 * fresh per insert -- never rewritten in place, so a reader that matched an
 * entry's key can never copy a different key's bytes (the slot-reuse ABA is
 * designed out structurally, not guarded against). Readers walk the atomic
 * bucket chains under an stm_ebr_enter pin and memcpy the plaintext out
 * while pinned; writers (insert on miss / write-populate, evict on
 * pressure, drain on evict-dek/close) serialize on dcache_wlock and
 * UNLINK-then-EBR-RETIRE what they remove -- the free (the destructor:
 * memzero + free) runs only after every pinned reader has exited its
 * epoch. Publish order is init-everything-THEN-link (release store); an
 * unlink leaves the victim's hnext intact so in-flight walkers already at
 * the victim continue safely. Spec invariants: NoUseAfterReclaim /
 * NoTornEntry / LinkedImpliesInit / LinkedNeverReclaimed + the
 * EventuallyReclaimed liveness witness; the buggy cfgs
 * (evict_frees_pinned / link_before_init / retire_still_linked) are the
 * executable counterexamples.
 *
 * RC-6 (#35): `visible` joins lru_tick/hnext as the mutable-metadata
 * exceptions to entry immutability -- a monotonic 0->1 policy gate. The
 * lock-free probe skips a clear flag (a spurious MISS -- refetch -- never
 * a wrong serve); only dcache_publish_hot_gated flips it, under
 * dcache_wlock, after re-checking DEK-slot liveness under that same
 * hold. Pinned by specs/dcache_provisional.tla (NoVisiblePostEvict /
 * NoStuckProvisional; buggy cfgs visible_birth / stale_publish). */
struct sync_dcache_entry {
    uint8_t  key[STM_CAS_HASH_LEN];   /* COLD: content_hash; HOT: dcache_key_hot */
    uint8_t  kind_tag;                /* STM_EXTENT_KIND_* -- disambiguates key space */
    _Atomic uint8_t visible;          /* RC-6 probe-visibility gate; see above */
    size_t   len;
    _Atomic uint64_t lru_tick;        /* advisory LRU; relaxed stores/loads */
    struct sync_dcache_entry *_Atomic hnext;  /* bucket chain; NULL == end */
    size_t   slot;                    /* where it stands in dcache_slots */
    uint64_t slot_tick;               /* the lru_tick it stands there by */
    uint8_t  plaintext[];             /* len bytes tail-allocated: one block,
                                       * one retire, one memzero+free */
};

/* The COLD key is the extent record's content_hash (STM_EXTENT_HASH_LEN)
 * copied into / compared against this STM_CAS_HASH_LEN-wide key. They are
 * both 32 today; pin the equality so a future divergence is a build error,
 * not a silent OOB read or under-comparison on the COLD-key memcmp/memcpy. */
_Static_assert(STM_EXTENT_HASH_LEN == STM_CAS_HASH_LEN,
               "dcache COLD key copies content_hash into a CAS-hash-wide slot");

/* Forward decls: stm_sync_close (above the decrypt path) drains the cache;
 * the extent write path (above the cache impl) write-populates it. */
static void dcache_drain(stm_sync *s);
static void dcache_reclaim(void);
static void dcache_key_hot(uint8_t out[STM_CAS_HASH_LEN], const stm_extent_record *r);
static void dcache_insert(stm_sync *s, const uint8_t key[STM_CAS_HASH_LEN],
                          uint8_t kind_tag,
                          const uint8_t *plaintext, size_t len,
                          bool visible_at_birth);
static bool dcache_lookup_copy(stm_sync *s,
                               const uint8_t key[STM_CAS_HASH_LEN],
                               uint8_t kind_tag, size_t len,
                               size_t slice_off, size_t slice_len,
                               uint8_t *out);
static void dcache_publish_hot_gated(stm_sync *s, stm_ebr_thread *ebr,
                                     const uint8_t key[STM_CAS_HASH_LEN],
                                     uint64_t dataset_id, uint64_t key_id);

struct stm_sync {
    pthread_mutex_t lock;

    /* What stm_sync_info_get answers, copied out by
     * sync_publish_info_locked wherever a field of it changes: before the
     * handle is handed out, then at each commit's publish. A commit holds
     * `lock` across its I/O; info_lock is a leaf held for the copy alone. */
    pthread_mutex_t info_lock;
    stm_sync_info   info;

    /* #343 / RC-1 decrypted-extent cache. Readers are LOCK-FREE (EBR pin;
     * see the sync_dcache_entry comment); dcache_wlock serializes
     * insert/evict/drain among THEMSELVES only -- s->lock is not part of
     * the cache's contract (RC-2 removes it from the read path). Lock
     * order: s->lock -> dcache_wlock; the cache functions never take
     * s->lock. All-NULL heads/slots (from calloc) are a valid empty
     * cache; dcache_wlock is initialized with s->lock at sync_alloc.
     * dcache_slots[0 .. dcache_count) is the writer's index of what is
     * linked, a heap with the smallest slot_tick at its top; readers
     * never touch it. dcache_bytes counts LINKED bytes -- an evicted
     * entry's bytes leave the budget at unlink, before its EBR grace
     * expires. Whoever unlinks drives the epoch past that grace once it has
     * let dcache_wlock go (dcache_reclaim, under s->lock where the caller
     * holds that; stm_ebr_settle, with no lock, for a logout and a destroy):
     * on a server at rest nobody else would. */
    struct sync_dcache_entry *_Atomic dcache_hash[STM_DCACHE_HASH_BUCKETS];
    struct sync_dcache_entry *dcache_slots[STM_DCACHE_ENTRIES];
    size_t           dcache_count;
    pthread_mutex_t  dcache_wlock;
    _Atomic uint64_t dcache_tick;
    _Atomic size_t   dcache_bytes;
    _Atomic uint64_t dcache_hits;
    _Atomic uint64_t dcache_misses;

    /* P5-2: sync coordinates commits across every device in the pool.
     * There is no "self" in multi-device; the coordinator writes the
     * reservation / final UBs to all devices in parallel and requires
     * quorum. P5-1's cached `bdev` pointer is replaced by per-commit
     * iteration over pool->devices[]. */
    stm_pool  *pool;        /* borrowed — lifecycle owned by caller */
    stm_alloc *alloc;       /* borrowed — alias for allocs[0]; primary
                             * (device 0) metadata alloc */

    /* P5-3c: array of per-device allocs. Index == device_id. `alloc`
     * above aliases allocs[0]. Slots > 0 are populated by
     * stm_sync_attach_alloc before mirror reservations / multi-device
     * tree load fire. NULL entries mean "no attached alloc for that
     * device" — fine for a legacy single-device-metadata pool but
     * blocks mirror(n) with n > attached_count. */
    /* Changed under `lock`; stm_sync_alloc reads a slot without it, so a
     * slot is set last, once its allocator is ready to use. */
    _Atomic(stm_alloc *) allocs[STM_POOL_DEVICES_MAX];
    size_t     n_attached;   /* count of non-NULL entries in allocs[] */

    /* The dirty reservation every attached alloc carries, whether new
     * attaches are guarded, and the thread draining the dirty buffer
     * (stm_sync_drain_begin), whose allocations spend the reservation. */
    uint64_t   dirty_reserved;
    bool       dirty_guard;
    bool       draining;
    pthread_t  drainer;
    /* The range where a device refused this drain's write, and the block behind what
     * takes none there, or 0 (stm_sync_drain_pass). */
    _Atomic uint64_t drain_refused_at, drain_refused;
    /* The ranges this drain left that wait for a commit (stm_sync_drain_spent). */
    _Atomic uint64_t drain_spent;
    /* The data writes sealed since the open: the last one's serial (extent.h). */
    _Atomic uint64_t write_serial;

    /* Told whenever the handle wedges (stm_sync_set_wedge_hook). */
    stm_sync_wedge_fn wedge_fn;
    void             *wedge_user;

    /* Cached from pool at open/create time. pool_uuid is pool-wide;
     * device_uuid is device 0's uuid (used by stm_alloc_set_crypt_ctx
     * since alloc remains single-device in P5-2). */
    uint64_t   pool_uuid[2];
    uint64_t   device_uuid[2];

    /* TLY-A1 pool_serial — 16 bytes binding anchor. Written into
     * every uberblock by build_ub_for_target. At create: caller-
     * supplied (or CSPRNG-generated by stm_fs_format if caller passes
     * all-zero). At open: read from the authoritative uberblock during
     * stm_sync_open and cached here for /ctl/ exposure. */
    uint8_t    pool_serial[16];

    /* #791: orphan bootstrap nodes reclaimed by the mount-time reconcile pass
     * (sync_reconcile_bootstrap, run once at the tail of stm_sync_open). 0 on a
     * cleanly-unmounted pool (every allocated node reachable from the durable
     * UB -> nothing to free); > 0 means crash-orphaned metadata nodes were
     * reclaimed. Exposed via stm_sync_reconcile_freed_nodes for diagnostics +
     * the completeness regression test (clean remount MUST report 0). */
    uint64_t   reconcile_freed_nodes;

    /* Commit gen state (P5-2, aligned with quorum.tla):
     *   auth_gen    — most recent committed final gen with quorum.
     *                 0 if no commits yet. Advances by 1 on mount-
     *                 claim and by 2 on each commit.
     *   current_gen — "next commit's final gen". For fresh pools
     *                 (auth==0) this is 1 (1-phase first commit).
     *                 Otherwise it is auth+2 (2-phase: reservation
     *                 at auth+1, final at auth+2). Retained under
     *                 the pre-P5-2 name for API continuity. */
    uint64_t   auth_gen;
    /* RC-2: _Atomic so the lock-free read path can snapshot it (relaxed
     * — an advisory input to the COLD promotion heuristic + alloc-free
     * gen stamps taken under s->lock). All pre-RC sites access it under
     * s->lock and are unchanged; C11 plain-looking accesses on an
     * _Atomic field are seq_cst, which those sites tolerate. */
    _Atomic uint64_t current_gen;
    uint64_t   mount_max_durable;   /* auth observed at mount time */

    /* The fs's say on each advisory read-hit write (stm_sync_set_read_hit_gate). */
    stm_sync_read_hit_gate read_hit_gate;
    void                  *read_hit_gate_arg;

    /* Most recent final UB's ring slot (all devices synchronized; every
     * label holds a copy). */
    uint32_t   live_slot_idx;

    /* The last committed uberblock's allocator-roots object: paddr 0
     * before the first commit. Its gen is the one the tree was sealed
     * under (P4-3b R9 P0-1), less than current_gen when a mount's claim
     * or a commit that found it unchanged moved on without it. */
    stm_tree_image_root alloc_root;

    /* P4-1: Merkle state.
     *
     *   merkle_salt      — 32-byte per-pool random value set at
     *                      sync_create (first commit) and persisted
     *                      in ub_merkle_root_salt. Stable for the
     *                      pool's lifetime. Mixes into every
     *                      ub_merkle_root computation.
     *   merkle_root      — most recently computed pool Merkle root
     *                      (mirror of ub_merkle_root).
     */
    uint8_t    merkle_salt[32];
    uint8_t    merkle_root[32];

    /* Per-pool metadata-encryption key.
     *
     * P4-3a generated this at sync_create and stored it in plaintext
     * in ub_key_schema[0..32]. P4-4a moved the on-disk storage into
     * the key-schema sub-tree in PQ-hybrid-wrapped form; the raw key
     * stays in RAM (needed by every btree_store encrypt/decrypt) but
     * never hits disk in plaintext. */
    uint8_t           metadata_key[32];
    stm_aead_mode     cipher;        /* ub_cipher; fixed like the key */

    /* P4-4a: key-schema sub-tree holding the wrapped pool key (and,
     * in P4-4c, per-dataset keys + retired keys). Owned by
     * stm_sync; closed on stm_sync_close. */
    stm_keyschema    *keyschema;

    /* Durable root of the key-schema sub-tree — mirror of the bptr
     * stored in ub_key_schema.ks_root. Zero/zeros before the first
     * commit. */
    stm_tree_image_root keyschema_root;

    /* P4-4c: per-(dataset_id, key_id) DEK map. The pool slot (if
     * present) duplicates `metadata_key` above — updating one implies
     * updating the other. Additional datasets + rotated key_ids
     * populate subsequent slots.
     *
     * RC-2: COW snapshots (see sync_dek_map above). `dek_map` is the
     * published map (NULL until the first insert); mutators build a
     * copy under s->lock, publish, and EBR-retire the old one.
     * `dek_staged` is an optional pre-allocated (never-published) next
     * map that sync_dek_grow stages so a grow-then-insert sequence
     * keeps its infallible-insert-after-grow contract; consumed by the
     * next insert, freed at close. */
    sync_dek_map *_Atomic dek_map;
    sync_dek_map     *dek_staged;
    /* No thread but the open's has this handle (sync_dek_insert). */
    bool              dek_private;
    /* Counts the evicts that took a key out of the map; each such slot
     * records the count it set. Written under s->lock before the map that
     * shows the evict is published; read lock-free. */
    _Atomic uint64_t  dek_evict_seq;

    /* P5-3a: pool-wide redundancy profile. Set from caller at create,
     * from on-disk UB at open. Consumed by build_uberblock (stamps
     * ub_redundancy_kind / ub_redundancy_params); future P5-3c work
     * will expose it to the allocator + write path. */
    stm_redundancy_profile redundancy;

    /* P5-3b: allocator-roots object (ARCH §6.1). Aggregates per-
     * device alloc-tree roots. Replaces the pre-P5-3b direct
     * ub_alloc_root → single-alloc-tree pointer. Owned by sync;
     * closed on stm_sync_close. Every commit writes a fresh roots
     * object (or none, when nothing in it changed); alloc_root above is
     * its root, and the devices' own tree roots live inside it. */
    stm_alloc_roots  *roots;

    /* P6-persist: dataset + snapshot persistent indices. Owned by sync;
     * closed on stm_sync_close. Created at sync_open / sync_create with
     * the same (bdev_0, bootstrap_0, metadata_key, pool_uuid,
     * device_uuid_0) wiring as alloc_roots. Each every commit (or
     * idempotent-shortcircuit) produces one (paddr, csum, gen) tuple
     * stamped into ub_main_root + ub_main_root_gen / ub_snap_root +
     * ub_snap_root_gen. */
    stm_dataset_index  *dataset_idx;
    stm_snapshot_index *snap_idx;

    /* P7-3 (v12): extent-index. The data-plane analog of the namespace
     * indices: it tracks the (ds, ino, off) → (paddr, gen, len)
     * mapping for every regular file.
     *
     * 9.7-impl-1c-v / vi: the pool-global engine that backed the
     * extent index is RETIRED. The module borrows the dataset_index
     * (see `stm_extent_index_attach_dataset_index`) and routes every
     * op to the target dataset's per-dataset btree_engine. The
     * `ub_extent_root` UB field is stamped reserved-zero at v30. */
    stm_extent_index   *extent_idx;

    /* P7-15 (v16): repair-log sub-tree (ARCH §7.15.4 /
     * bptr.tla::LogIntegrity). Persists every scrub-driven replica
     * rewrite as an append-only audit entry. Plaintext + Merkle-
     * covered (matches keyschema's shape; no AEAD). Owned by sync;
     * closed on stm_sync_close. */
    stm_repair_log_index *repair_log;

    /* P7-CAS (v18): content-addressed cold-tier index (ARCH §6.9 /
     * NOVEL #3, cas.tla). Created at sync_open / sync_create, hydrated
     * from ub_cas_index_root + ub_cas_index_root_gen if non-zero,
     * committed every sync_commit. Maps BLAKE3-256 chunk hashes to
     * (replicas, refcount, length, gen) entries. The cold-tier
     * migration / rehydration paths are a follow-on chunk; this
     * lifecycle wiring + persistence layer is the foundation. */
    stm_cas_index      *cas_idx;

    /* P8-POSIX-1b (v24) — 9.7-impl-1c-ii / vi: inode index. The pool-
     * global engine that backed this module is RETIRED. The module
     * borrows the dataset_index (see
     * `stm_inode_index_attach_dataset_index`) and routes every op to
     * the target dataset's per-dataset btree_engine. Keys live in the
     * INODE subspace tagged by metakey. Values: 256-byte
     * stm_inode_value records (ARCH §11.3). ub_inode_root is stamped
     * reserved-zero at v30. */
    stm_inode_index    *inode_idx;

    /* P8-POSIX-2 (v25) — 9.7-impl-1c-iii / vi: dirent index. Same
     * shape as inode_idx after the per-dataset cutover — borrows the
     * dataset_index and routes ops to per-dataset engines. Keys live
     * in the DIRENT subspace tagged by metakey. Values: variable-
     * length 32 + name_len byte dirent records (ARCH §11.4, spec
     * dirent.tla). Open-addressing chain integrity per dirent.tla.
     * ub_dirent_root is stamped reserved-zero at v30. */
    stm_dirent_index   *dirent_idx;

    /* P8-POSIX-6 (v26) — 9.7-impl-1c-iv / vi: xattr index. Same
     * shape as inode_idx / dirent_idx after the per-dataset cutover —
     * borrows the dataset_index and routes ops to per-dataset
     * engines. Keys live in the XATTR subspace tagged by metakey.
     * Values: variable-length 16 + name_len + value_len byte xattr
     * records (ARCH §11.5, spec xattr.tla). Open-addressing chain
     * integrity per xattr.tla. ub_xattr_root is stamped reserved-zero
     * at v30. */
    stm_xattr_index    *xattr_idx;

    /* P7-CAS-4b: FastCDC chunker for the cold-tier migration path. The
     * chunker is read-only after init (gear[256] table + params); safe
     * to share across threads. Initialized at sync_create and
     * sync_open with `stm_cdc_default_params` (8 MiB avg / 2 MiB min /
     * 32 MiB max, ARCH §6.9.4). Tests override via the
     * `<stratum/sync_testing.h>` test-only seam to use small params
     * (e.g., 16 KiB avg) that exercise multi-chunk migrate. At UB v22
     * the 128 KiB recordsize cap forced default params to K=1 always
     * because min=2 MiB > cap; at UB v23 (P7-CAS-16) the cap lifts to
     * STM_FS_RECORDSIZE_MAX = 8 MiB, so default params can produce
     * K ≥ 1 chunks at content-defined boundaries on a single
     * recordsize-bound extent. CDC params are not persisted on disk
     * (stateless transformation: same plaintext + same params → same
     * boundaries). */
    stm_cdc            cdc;

    /* P7-CAS-14: per-COLD-read property cache. Caches the effective
     * `STM_PROP_PROMOTE_DECAY_WINDOW` value resolved at the bump call
     * site (`stm_sync_read_extent_locked`'s COLD branch) so the
     * dataset_idx parent-chain walk runs once per distinct dataset
     * rather than per-read. Closes R63 P3-2 forward-noted micro-opt.
     *
     * Lifecycle: lives entirely under sync->lock — populated /
     * consulted at the bump site; invalidated lazily when the
     * dataset_idx's `prop_mutation_gen` advances past the
     * cache-stamped value. Eviction policy: refuse-new-on-full
     * (cap = STM_SYNC_PROMOTE_CACHE_CAP); the (cap+1)th distinct
     * dataset takes the slow path each time. With a typical pool of
     * dozens of datasets this is a soft upper bound; pools beyond
     * the cap see degraded but correct behavior.
     *
     * Cache invariant: an entry's `decay_window` is the value of
     * `effective_property(STM_PROP_PROMOTE_DECAY_WINDOW)` AT the gen
     * stamped in `observed_prop_gen`. A subsequent read sees a
     * different observed gen → the cache invalidates en masse
     * (clears n_entries, advances observed_prop_gen). Stale reads
     * before the invalidation use the prior value, which is
     * tolerable: the heuristic is best-effort (R62 + R63). */
    struct {
        uint64_t observed_prop_gen;
        size_t   n_entries;
        struct {
            uint64_t dataset_id;
            uint64_t decay_window;
        } entries[STM_SYNC_PROMOTE_CACHE_CAP];
    } promote_cache;
    /* RC-2: own lock for promote_cache — the COLD promotion heuristic
     * runs on the now-lock-free read path, so the cache can no longer
     * ride s->lock. Leaf: held only across the gen-check/scan/insert
     * of the tiny in-RAM array, never across the dataset_idx slow path
     * or any other lock. */
    pthread_mutex_t   promote_lock;

#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* RC-3/RC-6 test seams (compiled out of production builds — the
     * Thylacine cross-build passes TESTING_HOOKS=OFF):
     *   write_phase2: called by the PUBLIC stm_sync_write_extent
     *     between the unlocked Phase 2 and the index-commit epilogue;
     *   read_prepopulate: called by the HOT fetch between the decrypt
     *     and the dcache populate;
     *   read_postinsert (RC-6): called by the HOT fetch between the
     *     provisional insert and its commit-or-kill publish — the
     *     exact [insert, publish] window the F1 third-party probe
     *     targets.
     * Each lets a test land a deterministic evict / rotate+sweep /
     * wedge / probe inside the exact window the RC unlocked spans
     * open. */
    void            (*write_phase2_test_hook)(void *ctx);
    void             *write_phase2_test_ctx;
    void            (*promote_phase2_test_hook)(void *ctx);
    void             *promote_phase2_test_ctx;
    void            (*read_prefetch_test_hook)(void *ctx);
    void             *read_prefetch_test_ctx;
    bool              cas_admits_sealed_for_test;
    bool              cold_chunks_uncapped_for_test;
    bool              recv_admits_offgrid_for_test;
    bool              dek_grow_fails_next_for_test;
    void            (*evict_published_test_hook)(void *ctx);
    void             *evict_published_test_ctx;
    _Atomic bool      force_locked_read_for_test;
    void            (*read_prepopulate_test_hook)(void *ctx);
    void             *read_prepopulate_test_ctx;
    void            (*read_postinsert_test_hook)(void *ctx);
    void             *read_postinsert_test_ctx;
    void            (*scrub_verify_test_hook)(void *ctx);
    void             *scrub_verify_test_ctx;
    void            (*scrub_rewrite_test_hook)(void *ctx);
    void             *scrub_rewrite_test_ctx;
    unsigned          drop_fail_n;
    stm_status        drop_fail;
    bool              purge_alloc_fail;
#endif

    /* Durable mirror of ub_main_root / ub_snap_root state, last-
     * committed. Updated on successful sync_commit; consumed by
     * claim/reservation-phase build_uberblock to keep the prior
     * roots intact across the gen bump. Zero before first commit.
     *
     * 9.7-impl-1c-vi: the four pool-global metadata-tree mirrors
     * (extent_root_* / inode_root_* / dirent_root_* / xattr_root_*)
     * are RETIRED. Per-dataset records flow through the M-engine
     * cascade; each PRESENT dataset's per-dataset engine root lives
     * in its dataset_slot triple (di_tree_root / di_root_gen /
     * di_root_csum) and is transitively covered by main_csum (the
     * dataset_index tree's root csum). The corresponding UB fields
     * (ub_{extent,inode,dirent,xattr}_root / _root_gen / _root_csum)
     * are stamped reserved-zero on every v30 write (via the initial
     * memset in build_uberblock); reads at v30 ignore them. */
    stm_tree_image_root main_root;
    stm_tree_image_root snap_root;
    stm_tree_image_root repair_log_root;
    uint64_t           repair_log_next_seq;
    /* ub_final_gen: which final the trees of an uberblock that is none are. */
    uint64_t           final_gen;
    stm_tree_image_root cas_index_root;

    /* Mirror of ub_next_dataset_id / ub_next_snap_id. Sourced from the
     * indices' get_next_id at commit; restored at mount via
     * stm_dataset_index_set_next_id / stm_snapshot_index_set_next_id. */
    uint64_t           next_dataset_id;
    uint64_t           next_snap_id;

    /* R15 F5 P2: runtime guards for mirror / reserve APIs. Mirrors
     * the v1 stm_fs guard pattern required by CLAUDE.md. Set by
     * sync_open on RO-mount or by explicit mark-wedged API. Any
     * mutating sync-layer API (reserve_mirror, mirror_write, commit)
     * must short-circuit on these. mirror_read is exempt from
     * read_only — it's the R/O recovery path — but still refuses
     * on wedged (the handle is no longer trustworthy). */
    bool              read_only;
    /* The bootstrap reconcile at open: STM_OK it swept, STM_EROFS it did
     * not run (read-only), else why the pass stopped. Fixed once the sync
     * is handed out. */
    stm_status        reconcile_rc;
    stm_extent_conflicts conflicts;     /* found by the open of a read-only pool, set only there */
    /* RC-2: _Atomic so the lock-free read path can check it without
     * s->lock. One-way false->true; setters run under s->lock as
     * before (plain accesses on an _Atomic field are seq_cst). A
     * lock-free reader that races the wedge transition may complete
     * one already-in-flight read — acceptable: the bytes it returns
     * were AEAD-verified, and every SUBSEQUENT entry observes wedged. */
    _Atomic bool      wedged;

    /* P5-durable-cursors: 64-byte opaque scrub state region.
     * sync_open reads ub_scrub_state[] from disk into this buffer;
     * build_uberblock writes it back. scrub.c pushes updated bytes
     * via stm_sync_set_scrub_durable_bytes after every state-
     * changing op; sync_commit reads with no further coordination.
     *
     * Initially zero (= scrub IDLE / all counters zero); fresh
     * pools see this naturally. */
    uint8_t           scrub_durable[64];

    /* CF-4 B clean-commit short-circuit: the shared (device-0-
     * normalized) prototype of the last uberblock THIS SESSION durably
     * wrote. A commit whose would-be prototype is content-identical
     * (mod ub_gen/ub_txg/ub_final_gen — see
     * ub_content_equal_masked) skips all I/O and gen advancement,
     * but for one that a damaged node found since the last wants
     * (stm_snapshot_index_wants_commit).
     * Invalid at open/create — the first commit of a session never
     * skips (reconstructing a comparable prototype from a scanned UB
     * would drag per-device identity + mount-claim gen complexity in
     * for one commit's saving). */
    stm_uberblock     last_fin_ub;
    bool              have_last_fin_ub;

    /* The shared prototype of the reservation this session last wrote
     * or tried to write, at generation res_ub_gen (a fresh pool's first
     * commit has none: it stashes its final, gen 1, at res_ub_gen 0, so
     * sync_retry_pending holds alike). A failed final leaves
     * current_gen where it was, so the retry's reservation lands at the
     * same generation, which a quorum may already hold: the retry writes
     * these bytes again rather than a rebuild whose allocator statistics
     * or scrub state moved, so one session never leaves two contents in
     * one slot (sync_open's pick counts a torn copy as possibly holding
     * the acknowledged one). A fail, rejoin or evacuation's start moves
     * only state bytes, so every device the retry writes is still in the
     * stashed roster, with the same quorum. A removal or an add changes
     * the quorum: a retry acknowledged by the new roster's quorum need not
     * hold a quorum of the stashed roster, whose own pick then takes the
     * first attempt's reservation or orphan final, one gen below or at the
     * acknowledged one, and an open from it claims over that. So the
     * sync's remove, finish-evacuation and replace refuse while the stash
     * waits for its retry (sync_retry_pending), and a retry that finds
     * the pool's slots changed some other way (the pool primitives)
     * writes nothing and wedges (sync_stash_roster_kept). */
    stm_uberblock     res_ub;
    uint64_t          res_ub_gen;
    bool              have_res_ub;
    /* The generation of the last final this session began to write: it may stand
     * on some device though the commit failed, and the images it names are kept
     * for the retry. */
    uint64_t          fin_begun;
    /* The metadata primary has the uberblock written last; a quorum may stand
     * without it. */
    bool              primary_took;
    /* Of that reservation, by slot of the pool: the copies written first (a
     * set of labels, 0 for none tried; stm_sb_ub_write_half), kept for a
     * retry; whether this attempt wrote them, or found them on the medium;
     * whether a flush since put them there: a retry leaves those alone, for
     * the other copies are the ones its last attempt left in doubt. */
    uint8_t           res_half[STM_POOL_DEVICES_MAX];
    bool              res_begun[STM_POOL_DEVICES_MAX];
    bool              res_on_medium[STM_POOL_DEVICES_MAX];

    /* The roster of the last uberblock this session saw a quorum
     * acknowledge (its claim's, then each final's): a commit whose pool
     * has a device more or fewer than it changes the roster
     * (sync_change_of). */
    uint8_t           acked_roster[STM_POOL_ROSTER_BYTES];
    uint16_t          acked_count;
    uint64_t          acked_hash;
    bool              have_acked;

    /* The device a remove not yet committed takes out, and its handle,
     * which the pool no longer holds and that commit writes
     * (stm_sync_remove_device, stm_sync_finish_evacuation); NULL: none, or
     * a FAULTED one, which no write reaches. */
    stm_bdev         *leaver_bdev;
    uint16_t          leaver_slot;

    /* The slots that left the pool (REMOVED) as this session knows them:
     * those REMOVED when it began, and each its removals, finishes and
     * rollbacks took out, set under s->lock (sync_slot_left_locked). */
    uint64_t          left;
};

/* ========================================================================= */
/* DEK map helpers (P4-4c; RC-2 COW snapshots — dek_guard.tla).                */
/*                                                                            */
/* Every mutator below runs under s->lock (they serialize among               */
/* themselves; the model's Install/Evict). Mutation = build a fresh map,      */
/* publish it with one atomic store, EBR-retire the displaced one. The       */
/* R12 P1-1 no-realloc hygiene rule is inherited structurally: the old        */
/* map's key bytes are scrubbed by the retire destructor, never left on       */
/* the heap unscrubbed.                                                       */
/* ========================================================================= */

static size_t dek_map_bytes(size_t cap)
{
    return sizeof(sync_dek_map) + cap * sizeof(sync_dek_slot);
}

/* EBR destructor for a displaced map: scrub every key byte (by cap —
 * staged-oversized maps have zero tails, harmless), then free. Complies
 * with the RC-1 F2 destructor lock contract (memzero/free only — safe
 * under any lock a retiring/advancing path may hold). */
static void dek_map_destroy(void *p)
{
    sync_dek_map *m = p;
    if (!m) return;
    size_t total = dek_map_bytes(m->cap);
    stm_ct_memzero(m, total);
    free(m);
}

/* Allocate a zeroed, unpublished map buffer with room for `cap` slots. */
static sync_dek_map *dek_map_alloc(size_t cap)
{
    if (cap == 0) cap = 4;
    sync_dek_map *m = malloc(dek_map_bytes(cap));
    if (!m) return NULL;
    memset(m, 0, dek_map_bytes(cap));
    m->cap   = cap;
    m->count = 0;
    return m;
}

/* Publish `newm` as the current map and retire the displaced one.
 * Caller holds s->lock. The release side of the reader's acquire-load;
 * a retire-ENOMEM leaks the old map WITHOUT scrubbing (the RC-1
 * posture: zeroing under a possibly-pinned reader would corrupt an
 * in-flight DEK copy; the leak is bounded and the map is unreachable). */
static void dek_map_publish_locked(stm_sync *s, sync_dek_map *newm)
{
    sync_dek_map *old = atomic_exchange_explicit(&s->dek_map, newm,
                                                    memory_order_acq_rel);
    if (old) {
        if (stm_ebr_retire(old, dek_map_destroy) != STM_OK) {
            /* Leak: see above. */
        }
    }
    (void)stm_ebr_try_advance();
}

/* The published map, loaded from a context where it cannot be retired
 * out from under the caller: either s->lock is held (publishing
 * requires it, so the loaded map IS the published one), or the caller
 * holds an EBR pin (a concurrent retire cannot reclaim it). */
static sync_dek_map *dek_map_load(stm_sync *s)
{
    return atomic_load_explicit(&s->dek_map, memory_order_acquire);
}

/* Ensure a staged (unpublished) map with capacity >= need exists.
 * Preserves the pre-RC infallible-insert-after-grow contract: after
 * sync_dek_grow(s, count+1) == STM_OK, the next sync_dek_insert cannot
 * fail — load-bearing at the add-key / rotate sites, where a durable
 * keyschema mutation lands between the grow and the in-RAM insert.
 * Caller holds s->lock. */
static stm_status sync_dek_grow(stm_sync *s, size_t need)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s->dek_grow_fails_next_for_test) {
        s->dek_grow_fails_next_for_test = false;
        return STM_ENOMEM;
    }
#endif
    if (s->dek_staged && s->dek_staged->cap >= need) return STM_OK;
    size_t new_cap = 4;
    sync_dek_map *cur = dek_map_load(s);
    if (cur && cur->cap > new_cap) new_cap = cur->cap;
    while (new_cap < need) {
        size_t grown = new_cap * 2;
        if (grown < new_cap) return STM_ENOMEM;
        new_cap = grown;
    }
    sync_dek_map *staged = dek_map_alloc(new_cap);
    if (!staged) return STM_ENOMEM;
    if (s->dek_staged) dek_map_destroy(s->dek_staged);  /* never published */
    s->dek_staged = staged;
    return STM_OK;
}

/* Live slot count. Caller holds s->lock. */
static size_t sync_dek_count(stm_sync *s)
{
    sync_dek_map *m = dek_map_load(s);
    return m ? m->count : 0;
}

/* The first slot at or past (dataset_id, key_id): a map's slots are in that
 * order. */
static size_t dek_map_lower(const sync_dek_map *m,
                              uint64_t dataset_id, uint64_t key_id)
{
    size_t lo = 0, hi = m->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        const sync_dek_slot *sl = &m->slots[mid];
        if (sl->dataset_id < dataset_id ||
            (sl->dataset_id == dataset_id && sl->key_id < key_id))
            lo = mid + 1u;
        else
            hi = mid;
    }
    return lo;
}

/* The slot of (dataset_id, key_id), keyed or locked; NULL if none (or no
 * map). The caller keeps `m` alive: s->lock or an EBR pin. */
static sync_dek_slot *dek_map_slot(sync_dek_map *m,
                                     uint64_t dataset_id, uint64_t key_id)
{
    if (!m) return NULL;
    size_t i = dek_map_lower(m, dataset_id, key_id);
    if (i == m->count || m->slots[i].dataset_id != dataset_id ||
        m->slots[i].key_id != key_id)
        return NULL;
    return &m->slots[i];
}

/* Borrowed-pointer lookup. Caller holds s->lock (the admin / mutator /
 * scrub / open paths); the returned pointer is valid for the lock
 * window only — the map is immutable, so no field can change under the
 * borrow, and no new map can be published while s->lock is held. The
 * lock-free read path uses sync_dek_lookup_copy_pinned instead. */
static sync_dek_slot *sync_dek_find(stm_sync *s,
                                      uint64_t dataset_id, uint64_t key_id)
{
    sync_dek_slot *slot = dek_map_slot(dek_map_load(s), dataset_id, key_id);
    return slot && !slot->locked ? slot : NULL;
}

/* As sync_dek_find, but a locked slot answers too. Caller holds s->lock. */
static sync_dek_slot *sync_dek_find_any(stm_sync *s,
                                          uint64_t dataset_id, uint64_t key_id)
{
    return dek_map_slot(dek_map_load(s), dataset_id, key_id);
}

/* Does `m` hold a locked slot for dataset_id? The caller keeps `m`
 * alive: s->lock or an EBR pin. */
static bool sync_dek_map_locked(const sync_dek_map *m, uint64_t dataset_id)
{
    if (!m || m->n_locked == 0) return false;
    for (size_t i = dek_map_lower(m, dataset_id, 0);
         i < m->count && m->slots[i].dataset_id == dataset_id; i++)
        if (m->slots[i].locked) return true;
    return false;
}

/* 1 if dataset_id's slots are corvus-wrapped, 0 if not, -1 if it has
 * none. The caller keeps `m` alive: s->lock or an EBR pin. */
static int sync_dek_map_sealed(const sync_dek_map *m, uint64_t dataset_id)
{
    if (!m) return -1;
    size_t i = dek_map_lower(m, dataset_id, 0);
    if (i == m->count || m->slots[i].dataset_id != dataset_id) return -1;
    return m->slots[i].corvus ? 1 : 0;
}

/* Is dataset_id locked, or has an evict taken one of its keys after the
 * count `seq`? The caller keeps `m` alive: s->lock or an EBR pin. */
static bool sync_dek_map_evicted_since(const sync_dek_map *m,
                                       uint64_t dataset_id, uint64_t seq)
{
    if (!m) return false;
    for (size_t i = dek_map_lower(m, dataset_id, 0);
         i < m->count && m->slots[i].dataset_id == dataset_id; i++)
        if (m->slots[i].locked || m->slots[i].evicted_at > seq) return true;
    return false;
}

/* Lock-free copy-out lookup for the RC-2 read path. REQUIRES the
 * caller's EBR pin (stm_ebr_enter held across the call): the pin keeps
 * a concurrently-retired map alive for the walk + copy (dek_guard.tla
 * ReaderMapAlive), and enter's trailing seq_cst fence provides the
 * pin-publish edge (rc-design.md section 4). Returns true + fills
 * out_dek[32] on a match. */
static bool sync_dek_lookup_copy_pinned(stm_sync *s,
                                          uint64_t dataset_id,
                                          uint64_t key_id,
                                          uint8_t out_dek[32])
{
    const sync_dek_slot *slot = dek_map_slot(dek_map_load(s),
                                             dataset_id, key_id);
    if (!slot || slot->locked) return false;
    memcpy(out_dek, slot->dek, 32);
    return true;
}

/* Existence probe for the populate-vs-evict gate (RC-3): is
 * (dataset_id, key_id) present in the published DEK map? A keyed slot's
 * presence is exactly backing-path readability for a HOT extent
 * stamped with that key (stm_sync_evict_dek replaces it with a keyless
 * locked slot, which this probe passes over; the fetch path's DEK
 * resolve then refuses), so gating a dcache populate
 * on it keeps the cache consistent with the DEK denial. Lock-free
 * callers pass their EBR handle (a SHORT own pin covers the walk —
 * enter-at-outermost holds: the populate sites run pinless); locked
 * callers pass NULL (publish requires s->lock, so the borrowed walk
 * is stable). No DEK bytes are copied — presence only. */
static bool sync_dek_slot_alive(stm_sync *s, stm_ebr_thread *ebr,
                                  uint64_t dataset_id, uint64_t key_id)
{
    if (ebr) stm_ebr_enter(ebr);
    const sync_dek_slot *slot = dek_map_slot(dek_map_load(s),
                                             dataset_id, key_id);
    bool alive = slot && !slot->locked;
    if (ebr) stm_ebr_exit(ebr);
    return alive;
}

/* Insert (dataset_id, key_id, dek) via COW: fill the staged map (or
 * allocate one) with old slots + the new slot, publish, retire the old
 * map. A NULL dek inserts a locked slot. Caller holds s->lock.
 * Infallible after a successful sync_dek_grow(s, count+1) -- the fill
 * is pure memcpy. While the handle is still the open's alone
 * (dek_private) no reader has the map, and one with room takes the slot
 * in place: a mount of n keys would otherwise copy n maps. */
static stm_status sync_dek_insert(stm_sync *s,
                                    uint64_t dataset_id, uint64_t key_id,
                                    const uint8_t *dek, bool corvus)
{
    sync_dek_map *cur = dek_map_load(s);
    if (dek_map_slot(cur, dataset_id, key_id) != NULL) return STM_EEXIST;
    size_t old_count = cur ? cur->count : 0;
    size_t at = cur ? dek_map_lower(cur, dataset_id, key_id) : 0;

    sync_dek_map *newm = cur;
    bool in_place = s->dek_private && cur && cur->cap > old_count;
    if (!in_place) {
        stm_status rc = sync_dek_grow(s, old_count + 1);
        if (rc != STM_OK) return rc;
        newm = s->dek_staged;
        s->dek_staged = NULL;
        if (at > 0)
            memcpy(newm->slots, cur->slots, at * sizeof newm->slots[0]);
        newm->n_locked = cur ? cur->n_locked : 0;
    }
    if (old_count > at)
        memmove(&newm->slots[at + 1], &cur->slots[at],
                  (old_count - at) * sizeof newm->slots[0]);
    sync_dek_slot *slot = &newm->slots[at];
    slot->dataset_id = dataset_id;
    slot->key_id     = key_id;
    slot->corvus     = corvus;
    slot->evicted_at = 0;
    slot->locked     = dek == NULL;
    if (dek) {
        memcpy(slot->dek, dek, 32);
    } else {
        stm_ct_memzero(slot->dek, 32);
        newm->n_locked++;
    }
    newm->count = old_count + 1;

    if (!in_place) dek_map_publish_locked(s, newm);
    return STM_OK;
}

/* Turn the published slot at index `at` into a key (dek non-NULL) or a
 * locked slot (dek NULL, stamped with `evicted_at`), via COW like the
 * insert. Caller holds s->lock. Infallible after a successful
 * sync_dek_grow(s, count). */
static void sync_dek_replace(stm_sync *s, size_t at, const uint8_t *dek,
                             uint64_t evicted_at)
{
    sync_dek_map *cur  = dek_map_load(s);
    sync_dek_map *newm = s->dek_staged;
    s->dek_staged = NULL;
    memcpy(newm->slots, cur->slots, cur->count * sizeof newm->slots[0]);
    newm->count    = cur->count;
    newm->n_locked = cur->n_locked;
    sync_dek_slot *slot = &newm->slots[at];
    if (slot->locked) newm->n_locked--;
    if (dek) {
        slot->locked = false;
        memcpy(slot->dek, dek, 32);
    } else {
        slot->locked = true;
        slot->evicted_at = evicted_at;
        stm_ct_memzero(slot->dek, sizeof slot->dek);
        newm->n_locked++;
    }
    dek_map_publish_locked(s, newm);
}

/* Remove (dataset_id, key_id) via COW: build a copy WITHOUT the entry
 * (fresh ordered copy — the pre-RC swap-with-last in-place rewrite is
 * the modeled inplace_mutate bug and is gone by construction), publish,
 * retire the old map. Caller holds s->lock.
 *
 * NEW failure mode vs pre-RC: STM_ENOMEM when the copy cannot be
 * allocated (the pre-RC in-place remove could not fail). The evict path
 * propagates it honestly (retryable); the keyschema sweep ignores it —
 * a pruned key's DEK then lingers in RAM until close (unreachable via
 * keyschema; scrubbed at close; memory-hygiene-only). */
static stm_status sync_dek_remove(stm_sync *s,
                                    uint64_t dataset_id, uint64_t key_id)
{
    sync_dek_map *cur = dek_map_load(s);
    const sync_dek_slot *gone = dek_map_slot(cur, dataset_id, key_id);
    if (!gone) return STM_ENOENT;
    size_t at = (size_t)(gone - cur->slots);

    sync_dek_map *newm = dek_map_alloc(cur->cap);
    if (!newm) return STM_ENOMEM;
    size_t w = 0;
    for (size_t i = 0; i < cur->count; i++) {
        if (i == at) continue;
        if (cur->slots[i].locked) newm->n_locked++;
        newm->slots[w++] = cur->slots[i];
    }
    newm->count = w;

    dek_map_publish_locked(s, newm);
    return STM_OK;
}

/* Close-time teardown. Runs on the single-threaded close/unwind path
 * (the stratumd drain has quiesced every reader; see the P0-3 note in
 * stm_sync_close). The published map is retired through EBR (uniform
 * with every other displacement; stm_sync_close's stm_ebr_drain
 * reclaims it); the staged map was never published, so it is destroyed
 * directly. */
static void sync_dek_wipe_all(stm_sync *s)
{
    sync_dek_map *old = atomic_exchange_explicit(&s->dek_map, NULL,
                                                    memory_order_acq_rel);
    if (old) {
        if (stm_ebr_retire(old, dek_map_destroy) != STM_OK) {
            /* Leak (bounded, unreachable) — the RC-1 retire-ENOMEM
             * posture; see dek_map_publish_locked. */
        }
        (void)stm_ebr_try_advance();
    }
    if (s->dek_staged) {
        dek_map_destroy(s->dek_staged);
        s->dek_staged = NULL;
    }
}

/* Shared iterate-and-unwrap context used by stm_sync_open to
 * rehydrate every schema entry's DEK on mount. */
typedef struct {
    stm_sync                   *s;
    const stm_hybrid_keys      *wk;
    struct stm_janus_client    *janus;
    const stm_corvus_mount_cfg *corvus;   /* TLY-A3-keyslot; NULL = none */
} sync_unwrap_ctx;

static int sync_unwrap_cb(uint64_t dataset_id, uint64_t key_id,
                           stm_keyschema_state state,
                           stm_keyschema_wrapper wrapper,
                           const void *wrapped, size_t wrapped_len,
                           void *ctx_)
{
    sync_unwrap_ctx *u = ctx_;
    /* PRUNING entries are awaiting delete; nothing should be reading
     * data under them at this point (extent-manager contract). Skip
     * unwrap to save cycles + keep the key out of RAM. */
    if (state == STM_KS_STATE_PRUNING) return 0;

    uint8_t dek[32];
    size_t  dek_len = sizeof dek;
    stm_status rc;

    if (wrapper == STM_KS_WRAPPER_CORVUS) {
        /* TLY-A3-keyslot: route a corvus-wrapped slot over the corvus
         * UNWRAP socket. This is the mount-time half of
         * key_schema.tla::MountResolvesKeyBeforeData — running here,
         * inside stm_sync_open (before stm_fs_mount returns a usable
         * handle), means a CURRENT corvus slot that won't unwrap
         * aborts the mount before any data block is observable. */
        if (!u->corvus || !u->corvus->session_token) {
            /* No session token for a CORVUS slot. Two cases:
             *
             * TLY-A5b deferred-unwrap: the long-lived system coordinator
             * mounts the pool at boot with NO user token, so every
             * user-sealed home dataset is present-but-LOCKED here, and a
             * runtime install-dek (driven by login over /ctl) fills its
             * DEK in later. A CURRENT user-dataset slot therefore
             * SOFT-SKIPS -- the read/write path returns STM_ELOCKED until
             * the DEK is installed -- rather than aborting the mount.
             * RETIRED slots already soft-skip (degraded reads of
             * pre-rotation data only).
             *
             * SCOPED: the pool (0,0) and root (1,0) datasets are the
             * mounting identity's own scope and are never CORVUS-wrapped
             * in a sound pool (sync_create wk-seals them; add_dataset_
             * key_corvus refuses ds=0). A CORVUS-tagged CURRENT at a
             * system dataset with no token is a misconfiguration, so it
             * still fail-fast aborts -- a silent half-mount of an
             * unreadable root is worse than refusing.
             *
             * This is the PASSIVE no-token branch only; an ATTEMPTED
             * unwrap that FAILS (tamper) still hard-fails CURRENT at the
             * R42 check below, so the soft-skip never masks tamper. */
            stm_ct_memzero(dek, sizeof dek);
            if (state == STM_KS_STATE_CURRENT &&
                (dataset_id == STM_SYNC_POOL_DATASET_ID ||
                 dataset_id == STM_SYNC_ROOT_DATASET_ID)) {
                return (int)STM_EINVAL;
            }
            /* The dataset mounts locked; its slot says so. */
            if (state == STM_KS_STATE_CURRENT) {
                stm_status ls = sync_dek_insert(u->s, dataset_id, key_id,
                                                NULL, /*corvus=*/true);
                if (ls != STM_OK) return (int)ls;
            }
            return 0;
        }
        /* TLY-A3-keyslot-wrap: corvus's stable identity for the
         * dataset is the UTF-8 path string recorded in the CORVUS
         * keyslot at WRAP/provisioning time (STRATUM-API-V1.md
         * §5.10). The mount-time UNWRAP MUST send that same binding —
         * corvus's envelope AEAD-AD is bound to it, so a mismatch
         * (e.g. the pre-keyslot-wrap provisional decimal dataset_id)
         * makes corvus reject the envelope and the pool unmountable
         * (key_schema.tla::UnwrapUsesWrapBinding). Read it back from
         * the slot rather than reconstructing an identifier. */
        char   ds_path[STM_KEYSCHEMA_CORVUS_PATH_MAX];
        size_t ds_path_len = 0;
        stm_status ps = stm_keyschema_get_corvus_path(
                            u->s->keyschema, dataset_id, key_id,
                            ds_path, sizeof ds_path, &ds_path_len);
        if (ps != STM_OK || ds_path_len == 0) {
            /* A CORVUS slot with no recorded path cannot be UNWRAP'd
             * (corvus needs the binding). decode_val already refuses
             * such a slot at load; this is defense-in-depth. */
            stm_ct_memzero(dek, sizeof dek);
            return (int)(ps != STM_OK ? ps : STM_ECORRUPT);
        }
        stm_corvus_transport_opts t = {
            .socket_path        = u->corvus->socket_path,
            .connect_timeout_ms = u->corvus->connect_timeout_ms,
            .io_timeout_ms      = u->corvus->io_timeout_ms,
            .n_retries          = u->corvus->n_retries,
        };
        rc = stm_corvus_unwrap(&t, u->corvus->session_token,
                                 ds_path, ds_path_len, key_id,
                                 wrapped, wrapped_len, dek);
        /* stm_corvus_unwrap fills exactly STM_CORVUS_DEK_LEN (32)
         * bytes of `dek` on STM_OK; the dek_len discipline below is
         * shared with the local path. */
        if (rc == STM_OK) dek_len = STM_CORVUS_DEK_LEN;
    } else {
        /* LEGACY / PASSPHRASE / JANUS: the local key source. A pool
         * is mounted with exactly one of {wk, janus}; the wrapper tag
         * for these slots is informational at mount (the wk/janus
         * selection is what routes them). */
        uint8_t ad[STM_SYNC_WRAP_AD_LEN];
        build_wrap_ad(u->s->pool_uuid, dataset_id, key_id, ad);
        if (u->wk) {
            rc = stm_hybrid_unwrap(u->wk->sk, ad, sizeof ad,
                                     wrapped, wrapped_len,
                                     dek, &dek_len);
        } else if (u->janus) {
            /* Reconstruct pool_uuid bytes from the AD (matches janus
             * backend's build_ad). */
            uint8_t pool_uuid_bytes[16];
            memcpy(pool_uuid_bytes, ad, 16);
            rc = stm_janus_client_unwrap(u->janus,
                                           pool_uuid_bytes,
                                           dataset_id, key_id,
                                           wrapped, wrapped_len,
                                           dek, &dek_len);
            stm_ct_memzero(pool_uuid_bytes, sizeof pool_uuid_bytes);
        } else {
            /* Unreachable: stm_sync_open requires exactly one of
             * {wk, janus}. Defensive. */
            rc = STM_EINVAL;
        }
        stm_ct_memzero(ad, sizeof ad);
    }

    if (rc != STM_OK) {
        stm_ct_memzero(dek, sizeof dek);
        /* R12 P1-3 + R42 P1-1: hard-fail mount on ANY CURRENT
         * unwrap failure; soft-skip RETIRED / PRUNING.
         *
         * Pre-P7-10, the per-pool `metadata_key` was the only DEK
         * needed for fs operation, so only `(0, 0, CURRENT)` had to
         * unwrap successfully at mount; per-dataset CURRENTs were
         * soft-skipped to defend against retired-tamper DoS at
         * mount (an attacker with raw-device write + BLAKE3-recompute
         * could otherwise brick every future mount by tampering one
         * byte of any retired wrapped blob).
         *
         * P7-10 makes per-dataset CURRENT keys load-bearing for
         * every fs_write / fs_read. A soft-skip on a tampered
         * CURRENT would leave the DEK map missing an entry that
         * `sync_resolve_current_dek_locked` and `sync_dek_find`
         * subsequently return STM_ENOENT / STM_ECORRUPT for —
         * silent runtime DoS without any mount-time signal. The
         * R42 fix: reject mount on any CURRENT unwrap failure so
         * the operator sees the corruption immediately. RETIRED
         * keys retain the original soft-skip (only consequential
         * for reads of pre-rotation data; the DoS surface is
         * narrower because reads are degradable). */
        if (state == STM_KS_STATE_CURRENT) {
            return (int)rc;
        }
        return 0;    /* RETIRED / PRUNING — soft-skip */
    }
    if (dek_len != 32) {
        stm_ct_memzero(dek, sizeof dek);
        if (state == STM_KS_STATE_CURRENT) {
            return (int)STM_EBACKEND;
        }
        return 0;
    }

    rc = sync_dek_insert(u->s, dataset_id, key_id, dek,
                         wrapper == STM_KS_WRAPPER_CORVUS);
    stm_ct_memzero(dek, sizeof dek);
    if (rc != STM_OK) return (int)rc;
    return 0;
}

/* ========================================================================= */
/* Merkle root construction (P4-1).                                           */
/* ========================================================================= */

/* Compute pool_merkle_root = BLAKE3-256(
 *     main_root_csum || alloc_root_csum || snap_root_csum ||
 *     cas_root_csum || keyschema_root_csum || extent_root_csum ||
 *     repair_log_root_csum || salt
 * ). Unpopulated tree roots contribute 32 zero bytes.
 *
 * Phase 3 had only the allocator tree; the other three were zero.
 * The field placement mirrors ARCH §7.11.3's formula, so when we
 * wire main/snap/cas in Phase 5/6 the math doesn't change.
 *
 * R8-P1-1: returns STM_ENOMEM on BLAKE3 context allocation failure
 * so callers can refuse the commit/mount rather than silently write
 * (and recompute-match) an all-zero root — which would be a narrow
 * but real Merkle-bypass window under persistent OOM. */
static stm_status compute_merkle_root(const uint8_t main_csum[32],
                                        const uint8_t alloc_csum[32],
                                        const uint8_t snap_csum[32],
                                        const uint8_t cas_csum[32],
                                        const uint8_t keyschema_csum[32],
                                        const uint8_t extent_csum[32],
                                        const uint8_t repair_log_csum[32],
                                        const uint8_t inode_csum[32],
                                        const uint8_t dirent_csum[32],
                                        const uint8_t xattr_csum[32],
                                        const uint8_t salt[32],
                                        uint8_t out[32])
{
    stm_blake3_ctx *h = stm_blake3_new();
    if (!h) return STM_ENOMEM;
    stm_blake3_update(h, main_csum,       32);
    stm_blake3_update(h, alloc_csum,      32);
    stm_blake3_update(h, snap_csum,       32);
    stm_blake3_update(h, cas_csum,        32);
    stm_blake3_update(h, keyschema_csum,  32);
    /* P7-3 (v12): extent-index tree root csum folded into the Merkle
     * chain. v11 pools (refused at v12 mount) had no extent root, so
     * the new slot is a clean v12-only addition. */
    stm_blake3_update(h, extent_csum,     32);
    /* P7-15 R47 P2-1 (v16): repair-log tree root csum folded into the
     * Merkle chain. Without it an offline-write attacker could put an
     * older log's root back, and so redact audit-trail entries, by
     * recomputing ub_csum alone. With it any other root changes the
     * Merkle root, and sync_open's recompute check sees the mismatch. */
    stm_blake3_update(h, repair_log_csum, 32);
    /* P8-POSIX-1b R70 P0-1 (v24): inode-tree root csum folded into the
     * Merkle chain. Same shape as the R47 P2-1 fix for repair_log:
     * `ub_inode_root.bp_paddr` + `ub_inode_root.bp_csum` are
     * plaintext-and-Merkle-covered fields, but until this binding
     * was added an offline-write attacker could swap the inode tree
     * (e.g., point at a stale snapshot of the prior tree at a
     * recorded paddr/csum) and recompute `ub_csum` alone — the
     * recompute at mount would still match because the stored
     * Merkle root never depended on inode_csum. With this binding,
     * any tamper forces a Merkle mismatch at sync_open. v24 is the
     * inode-tree's introduction commit; v23 pools have no inode
     * tree and are refused at v24 mount. */
    stm_blake3_update(h, inode_csum,      32);
    /* P8-POSIX-2 (v25): dirent-tree root csum folded into the Merkle
     * chain in lockstep with `ub_dirent_root`'s introduction. Same
     * shape + same rationale as the R70 P0-1 inode_csum binding:
     * carrying the writer-side guard discipline forward (R71 P1-1
     * lesson — every load-bearing tree-root field MUST be folded
     * into the Merkle chain in the same commit that introduces the
     * field). v24 pools refused at v25 mount via uniform
     * STM_EBADVERSION. */
    stm_blake3_update(h, dirent_csum,     32);
    /* P8-POSIX-6 (v26): xattr-tree root csum folded into the Merkle
     * chain in lockstep with `ub_xattr_root`'s introduction. The
     * 10th input — the OOB-read shape that R77 P1-1 closed for
     * inline data extends to xattr value records, so the symmetric
     * binding here is doubly necessary: it forces tamper detection
     * on both the chain-integrity layer (xattr.tla) AND on the
     * writer-side / decoder-side guard symmetry (R71 P1-1 / R77 P1-1
     * lesson — every length field that bounds a memcpy needs both
     * a writer guard and a decoder guard, and those guards must be
     * Merkle-bound or an attacker can swap the tree without
     * detection). v25 pools refused at v26 mount via uniform
     * STM_EBADVERSION. */
    stm_blake3_update(h, xattr_csum,      32);
    stm_blake3_update(h, salt,            32);
    stm_blake3_final(h, out, 32);
    stm_blake3_free(h);
    return STM_OK;
}

/* ========================================================================= */
/* Ring rotation.                                                             */
/* ========================================================================= */

/* stm_sb_ring_slot_for_gen (super.h): the mount scan shares the placement
 * to know where a newer commit can be. */

/* ========================================================================= */
/* Uberblock construction.                                                    */
/* ========================================================================= */

/* Build an uberblock in `out` targeting `target_device_id`'s slot in
 * the pool's roster. Every pool device's UB for a given commit shares
 * the same bytes EXCEPT the per-device fields (ub_device_id,
 * ub_device_uuid, ub_device_class, ub_device_role), which are pulled
 * from the pool's roster entry for `target_device_id`. All shared
 * fields come from sync state + caller's inputs.
 *
 * A root's gen is the one its tree was sealed under. Usually it equals
 * `new_gen`, but a reservation and a mount's claim advance `new_gen` past
 * trees they do not rewrite. */
/* ========================================================================= */
/* P5-3a: redundancy-profile validate + encode + decode helpers.              */
/* ========================================================================= */

/*
 * Validate a caller-supplied profile against the pool's current
 * membership. Returns:
 *   STM_EINVAL         — kind out of range, or MIRROR with n==0, or
 *                        MIRROR with n > device_count.
 *   STM_ENOTSUPPORTED  — RS / LRC kind (reserved for future).
 *   STM_OK             — accepted.
 */
static stm_status sync_redundancy_validate(const stm_redundancy_profile *p,
                                              size_t device_count)
{
    if (!p) return STM_EINVAL;
    switch (p->kind) {
        case STM_RED_NONE:
            /* mirror_n is a don't-care but MUST be zero for format
             * determinism. A nonzero n on a NONE profile looks
             * harmless today but could be mistaken for "mirror(n)"
             * once the on-disk profile union grows. Reject. */
            if (p->mirror_n != 0) return STM_EINVAL;
            return STM_OK;
        case STM_RED_MIRROR:
            if (p->mirror_n == 0) return STM_EINVAL;
            if (p->mirror_n > device_count) return STM_EINVAL;
            if (p->mirror_n > STM_POOL_DEVICES_MAX) return STM_EINVAL;
            return STM_OK;
        case STM_RED_RS:
        case STM_RED_LRC:
            return STM_ENOTSUPPORTED;
        default:
            return STM_EINVAL;
    }
}

/* P6-clone: forward decl. Defined near stm_sync_dataset_index. */
static bool sync_clone_check_cb(uint64_t snapshot_id, void *ctx);
static stm_status sync_resolve_clone_origins(stm_sync *s);

/* Pack a validated profile into the on-disk 1+15 bytes. Caller owns
 * the buffer; writes deterministically so two commits with the same
 * profile produce byte-identical UBs. */
static void sync_redundancy_encode(const stm_redundancy_profile *p,
                                      uint8_t *out_kind,
                                      uint8_t out_params[15])
{
    *out_kind = p->kind;
    memset(out_params, 0, 15);
    if (p->kind == STM_RED_MIRROR) {
        out_params[0] = p->mirror_n;
    }
}

/* Decode the on-disk bytes into a profile. Used at mount. Enforces
 * the same rules as sync_redundancy_validate — well-formed kind,
 * well-formed MIRROR params, and zero tail bytes (rejects drift /
 * tamper even though ub_csum already covers the full UB). Also
 * cross-checks against the pool handle's device_count; a UB that
 * declares mirror(n) on a pool that has since shrunk below n
 * rejects STM_ECORRUPT at mount rather than quietly downgrading. */
static stm_status sync_redundancy_decode(uint8_t on_disk_kind,
                                            const uint8_t on_disk_params[15],
                                            size_t device_count,
                                            stm_redundancy_profile *out)
{
    out->kind     = on_disk_kind;
    out->mirror_n = 0;
    switch (on_disk_kind) {
        case STM_RED_NONE:
            for (size_t i = 0; i < 15; i++)
                if (on_disk_params[i] != 0) return STM_ECORRUPT;
            return STM_OK;
        case STM_RED_MIRROR: {
            uint8_t n = on_disk_params[0];
            if (n == 0) return STM_ECORRUPT;
            if (n > STM_POOL_DEVICES_MAX) return STM_ECORRUPT;
            if (n > device_count) return STM_ECORRUPT;
            for (size_t i = 1; i < 15; i++)
                if (on_disk_params[i] != 0) return STM_ECORRUPT;
            out->mirror_n = n;
            return STM_OK;
        }
        case STM_RED_RS:
        case STM_RED_LRC:
            /* Future-incompatible kinds: fail-loud at mount. */
            return STM_ENOTSUPPORTED;
        default:
            return STM_ECORRUPT;
    }
}

/* What the metadata trees are sealed under. */
static stm_btree_crypt_ctx sync_meta_cx(const stm_sync *s)
{
    stm_btree_crypt_ctx cx = { .metadata_key = s->metadata_key, .mode = s->cipher };
    memcpy(cx.pool_uuid, s->pool_uuid, sizeof cx.pool_uuid);
    memcpy(cx.device_uuid, s->device_uuid, sizeof cx.device_uuid);
    return cx;
}

static void root_put(stm_bptr *bp, le64 *gen, uint8_t kind,
                     const stm_tree_image_root *root)
{
    if (root->paddr != 0) {
        bp->bp_paddr = stm_store_le64(root->paddr);
        bp->bp_kind  = kind;
        memcpy(bp->bp_csum, root->csum, sizeof root->csum);
    }
    *gen = stm_store_le64(root->gen);
}

/* STM_ECORRUPT for a pointer of another kind (R7d P1-1): ub_csum covers it, so
 * it was written wrong or tampered with. */
static stm_status root_get(const stm_bptr *bp, le64 gen, uint8_t kind,
                           stm_tree_image_root *out)
{
    *out = (stm_tree_image_root){ .paddr = stm_load_le64(bp->bp_paddr),
                                  .gen = stm_load_le64(gen) };
    memcpy(out->csum, bp->bp_csum, sizeof out->csum);
    return out->paddr != 0 && bp->bp_kind == kind ? STM_OK : STM_ECORRUPT;
}

/* 9.7-impl-1c-vi: the four pool-global metadata-tree roots (extent /
 * inode / dirent / xattr) are RETIRED. Per-dataset records flow through
 * the M-engine cascade and live in each PRESENT dataset's slot triple,
 * transitively covered by main_csum. The corresponding UB fields are
 * stamped reserved-zero on every v30 write (handled by the initial
 * memset below — no explicit per-field writes needed at v30). The
 * function signature dropped the 12 retired params at 1c-vi. */
static void build_uberblock(stm_uberblock *out,
                              const stm_sync *s,
                              uint16_t target_device_id,
                              uint64_t new_gen,
                              uint64_t final_gen,
                              const stm_tree_image_root *alloc_root,
                              const stm_tree_image_root *keyschema_root,
                              const stm_tree_image_root *main_root,
                              uint64_t next_dataset_id,
                              const stm_tree_image_root *snap_root,
                              uint64_t next_snap_id,
                              const stm_tree_image_root *repair_log_root,
                              uint64_t repair_log_next_seq,
                              const stm_tree_image_root *cas_index_root,
                              const uint8_t merkle_root[32],
                              const stm_alloc_stats *astats)
{
    memset(out, 0, sizeof *out);

    out->ub_magic   = stm_store_le64(STM_UB_MAGIC);
    out->ub_version = stm_store_le32(STM_UB_VERSION);

    out->ub_pool_uuid[0]   = stm_store_le64(s->pool_uuid[0]);
    out->ub_pool_uuid[1]   = stm_store_le64(s->pool_uuid[1]);

    /* TLY-A1: pool_serial. Plaintext, in the un-encrypted superblock
     * header (must be readable before any decryption). All-zero =
     * "unbound" (back-compat with pre-Thylacine pools). */
    memcpy(out->ub_pool_serial, s->pool_serial, 16);

    out->ub_cipher = (uint8_t)s->cipher;

    /* P5-2: per-device fields from the target slot of the pool roster. */
    const stm_pool_device *target = stm_pool_device_info(s->pool,
                                                            target_device_id);
    if (target) {
        out->ub_device_uuid[0] = stm_store_le64(target->uuid[0]);
        out->ub_device_uuid[1] = stm_store_le64(target->uuid[1]);
        out->ub_device_class   = (uint8_t)target->class_;
        out->ub_device_role    = (uint8_t)target->role;
    }

    out->ub_gen         = stm_store_le64(new_gen);
    out->ub_txg         = stm_store_le64(new_gen);     /* gen == txg MVP */
    out->ub_final_gen   = stm_store_le64(final_gen);

    out->ub_device_count = stm_store_le16((uint16_t)stm_pool_device_count(s->pool));
    out->ub_device_id    = stm_store_le16(target_device_id);
    stm_pool_roster_encode(s->pool, out->ub_roster);
    out->ub_roster_hash = stm_store_le64(stm_pool_roster_hash(s->pool));

    /* The pool's allocator-roots object (ARCH 6.1), whose records carry each
     * device's own tree root. */
    root_put(&out->ub_alloc_root, &out->ub_alloc_root_gen,
             STM_BPTR_KIND_ALLOC_ROOTS, alloc_root);

    /* P6-persist: dataset + snapshot tree roots. Both zero before the
     * first commit. */
    root_put(&out->ub_main_root, &out->ub_main_root_gen, STM_BPTR_KIND_DATASET,
             main_root);
    root_put(&out->ub_snap_root, &out->ub_snap_root_gen, STM_BPTR_KIND_SNAP,
             snap_root);

    /* 9.7-impl-1c-vi: ub_extent_root / ub_extent_root_gen RETIRED.
     * On a v30 write the bytes are reserved-zero (covered by the
     * initial `memset(out, 0, sizeof *out)` above). Reads at v30
     * ignore the fields — per-dataset extent records flow through
     * the M-engine cascade rooted in main_csum. */

    /* next_seq is the monotonic seq_id allocator persisted across mounts. */
    root_put(&out->ub_repair_log_root, &out->ub_repair_log_root_gen,
             STM_BPTR_KIND_REPAIR_LOG, repair_log_root);
    out->ub_repair_log_next_seq = stm_store_le64(repair_log_next_seq);

    /* P7-CAS (v18): CAS-tier index tree root + AEAD gen. Same shape as
     * extent_root. The tree root field `ub_cas_index_root` lives in
     * the metadata-roots block at offset 288 (carved at v3); the gen
     * field `ub_cas_index_root_gen` was added at v18 carved from the
     * head of `ub_reserved`. */
    root_put(&out->ub_cas_index_root, &out->ub_cas_index_root_gen,
             STM_BPTR_KIND_CAS, cas_index_root);

    /* 9.7-impl-1c-vi: ub_inode_root + ub_dirent_root + ub_xattr_root
     * (and the corresponding _gen fields) RETIRED on the same shape
     * as ub_extent_root above. The bytes are reserved-zero on every
     * v30 write (covered by the initial memset); reads at v30 ignore
     * the fields. Per-dataset inode + dirent + xattr records flow
     * through the M-engine cascade rooted in main_csum. Fields stay
     * at their carved offsets (3288 / 3360 / 3432) for layout
     * compatibility with pre-1c-vi v30 disk images that may carry
     * stale non-zero values — the v30 reader sees zero from a
     * 1c-vi-written UB and never consults the field even if the
     * on-disk bytes are stale from a pre-1c-vi mount. */

    /* Pool-wide id counters (ARCH §5.4). Stamped from the indices'
     * get_next_id; restored at mount via the indices' set_next_id. */
    out->ub_next_dataset_id = stm_store_le64(next_dataset_id);
    out->ub_next_snap_id    = stm_store_le64(next_snap_id);

    /* P5-durable-cursors: persist whatever durable scrub bytes sync
     * currently holds. scrub.c pushes updates via
     * stm_sync_set_scrub_durable_bytes after every state-changing
     * op, so this region reflects the latest scrub state without
     * cross-locking. Without a bound scrub, the region round-trips
     * unchanged (zeros for fresh pools). */
    memcpy(out->ub_scrub_state, s->scrub_durable, 64);

    /* P4-1: Merkle root + per-pool salt. Mount-time verifier
     * recomputes the root against per-tree-root csums + salt, and
     * fails STM_ECORRUPT on mismatch. */
    memcpy(out->ub_merkle_root,        merkle_root,     32);
    memcpy(out->ub_merkle_root_salt,   s->merkle_salt,  32);

    /* P4-4a: key-schema sub-tree pointer in ub_key_schema. */
    stm_ub_key_schema_hdr ks_hdr;
    memset(&ks_hdr, 0, sizeof ks_hdr);
    ks_hdr.ks_magic   = STM_UB_KEY_SCHEMA_MAGIC;
    ks_hdr.ks_version = STM_UB_KEY_SCHEMA_VERSION;
    ks_hdr.ks_flags   = 0;
    root_put(&ks_hdr.ks_root, &ks_hdr.ks_root_gen, STM_BPTR_KIND_KEYSCHEMA,
             keyschema_root);
    stm_ub_key_schema_pack(&ks_hdr, out->ub_key_schema);

    /* Data-area totals (in blocks). */
    out->ub_total_blocks = stm_store_le64(astats->data_total_blocks);
    out->ub_free_blocks  = stm_store_le64(astats->data_free_blocks);

    /* P5-3a: stamp the pool's declared redundancy profile. Validated
     * at create / decoded at open, so a well-formed `s->redundancy` is
     * an invariant here. */
    sync_redundancy_encode(&s->redundancy, &out->ub_redundancy_kind,
                              out->ub_redundancy_params);
}

/* CF-4 B: content comparison for the clean-commit short-circuit.
 * Masks exactly three fields: ub_gen + ub_txg (the monotone counters —
 * they differ by construction on every commit) and ub_final_gen (a final's
 * own generation). ub_csum is zero in both prototypes (stamped
 * at encode time into the wire buffer, never the struct) but zeroed
 * anyway for robustness. Everything else — roots, csums, per-tree gens,
 * next-ids, stats, roster + hash, redundancy, scrub state, keyschema
 * header, merkle root, pool serial, the device-0-normalized identity
 * fields — compares byte-for-byte, so ANY durable-relevant phase-2
 * activity (a tree write, a CAS-GC/PENDING sweep via the alloc tree, a
 * roster change, a scrub-cursor push) defeats the skip structurally.
 * Padding-safe: both prototypes are memset-built by build_uberblock. */
static bool ub_content_equal_masked(const stm_uberblock *a,
                                     const stm_uberblock *b)
{
    stm_uberblock ca = *a, cb = *b;
    memset(&ca.ub_gen, 0, sizeof ca.ub_gen);
    memset(&cb.ub_gen, 0, sizeof cb.ub_gen);
    memset(&ca.ub_txg, 0, sizeof ca.ub_txg);
    memset(&cb.ub_txg, 0, sizeof cb.ub_txg);
    memset(&ca.ub_final_gen, 0, sizeof ca.ub_final_gen);
    memset(&cb.ub_final_gen, 0, sizeof cb.ub_final_gen);
    memset(ca.ub_csum, 0, sizeof ca.ub_csum);
    memset(cb.ub_csum, 0, sizeof cb.ub_csum);
    return memcmp(&ca, &cb, sizeof ca) == 0;
}

/* ========================================================================= */
/* P5-2: Multi-device UB write + quorum check.                                */
/* ========================================================================= */

/* Quorum threshold for the pool: ⌊N/2⌋ + 1 over LIVE devices.
 * P5-4b-i: REMOVED slots persist in the roster for burned-UUID
 * tracking (R16 F3) but do not contribute to quorum — they cannot
 * accept writes. Pre-P5-4b-i this used total device_count; that
 * only differed from live count in pools that had NEVER removed,
 * so the behavior change is isolated to post-remove pools. */
static inline size_t sync_quorum_n(const stm_sync *s)
{
    return stm_pool_live_device_count(s->pool) / 2u + 1u;
}

static void sync_wedge_locked(stm_sync *s);

/* A commit failed past its reservation's build (a fresh pool's first
 * commit: its final's write, stashed at gen 0) and has not been retried to
 * an acknowledgement: current_gen stays at the failed final's gen, one
 * past the stash's. */
static bool sync_retry_pending(const stm_sync *s)
{
    return s->have_res_ub && s->res_ub_gen + 1u == s->current_gen;
}

/* The pool's slots are the stashed reservation's: none added since, and
 * each removed now exactly when it was then, so the retry writes those
 * bytes under the quorum they were written under. Caller holds the pool
 * lock. */
static bool sync_stash_roster_kept(const stm_sync *s, const stm_uberblock *ub)
{
    uint16_t n = stm_load_le16(ub->ub_device_count);
    stm_pool_device dev[STM_POOL_DEVICES_MAX] = { 0 };
    if (n != stm_pool_device_count(s->pool)) return false;
    if (stm_pool_roster_decode(ub->ub_roster, n, dev) != STM_OK) return false;
    for (uint16_t i = 0; i < n; i++) {
        const stm_pool_device *cur = stm_pool_device_info(s->pool, i);
        if (!cur) return false;
        if ((dev[i].state == STM_DEV_STATE_REMOVED) !=
            (cur->state == STM_DEV_STATE_REMOVED))
            return false;
    }
    return true;
}

/* How a device's four copies of a slot reach its medium (OPEN-BUGS (eq);
 * specs/ubcopies.tla). A slot torn in all four counts at a later open as one
 * that may have confirmed any content, so two contents of one generation can
 * each lack its vote alone, and no open mounts again. One device can hide a
 * slot at any time, by a write that failed now or a lap of the ring ago. So no
 * power loss may hide another beside two contents, and an open that finds one
 * content at the generation it claims leaves no second one
 * (write_ub_to_all_devices).
 *
 * A device gone for good counts as a slot torn does. In a pool of three the two
 * together could have acknowledged a content nobody can read, and every open
 * refuses, read-only ones too (OPEN-BUGS (ew)). On a pool of two the device need
 * not be gone: its slot of the gen torn a lap of the ring ago is enough, every disk
 * reading and writing again (ubcopies_two_whole_buggy.cfg). So no power loss may
 * tear a slot whole, whatever the others hold, but where a session has one device
 * and was opened beside none (sync_final_how). */
typedef enum {
    /* An open's level and its claim: a half, a flush, the other, a flush
     * (stm_sb_ub_level_copies). */
    SYNC_UB_OPEN,
    /* A reservation: a half, its flush left to the commit's data barrier. All
     * devices have it in flight at once. */
    SYNC_UB_RESERVE,
    /* A final: as an open's, the reservation's other half with the first. */
    SYNC_UB_FINAL,
    /* A commit's on a pool of one device (sync_final_how): the reservation's other
     * half and the four copies, one flush. */
    SYNC_UB_FINAL_WHOLE,
} sync_ub_how;

/* How a commit that changes no roster writes its final. The one device of a pool
 * is spared the second flush: its open does not look for a commit above its newest
 * (sync_pick_canonical), so the slot a cut tears does not refuse it. Not where the
 * pool had another device, removed or beside it: the roster that names both counts
 * the torn slot with one of the other's that does not read. */
static sync_ub_how sync_final_how(const stm_sync *s)
{
    return stm_pool_device_count(s->pool) > 1u || stm_pool_beside_count(s->pool) > 0u
               ? SYNC_UB_FINAL : SYNC_UB_FINAL_WHOLE;
}

/* `shared` as slot i's device is written it: its per-device fields from the
 * pool's roster entry (a REMOVED slot keeps its device's). */
static void sync_ub_of(const stm_sync *s, const stm_uberblock *shared, size_t i,
                       stm_uberblock *out)
{
    *out = *shared;
    const stm_pool_device *di = stm_pool_device_info(s->pool, (uint16_t)i);
    if (di) {
        out->ub_device_uuid[0] = stm_store_le64(di->uuid[0]);
        out->ub_device_uuid[1] = stm_store_le64(di->uuid[1]);
        out->ub_device_class   = (uint8_t)di->class_;
        out->ub_device_role    = (uint8_t)di->role;
    }
    out->ub_device_id = stm_store_le16((uint16_t)i);
}

/* What a write of copies answers: STM_EIO, too, when a flush of the device has
 * failed since `fails` was taken. An allocator opened to be attached flushes it
 * under no lock of ours, and would have been told of the copies in our stead. */
static stm_status sync_copies_answer(const stm_bdev *d, uint64_t fails, stm_status s)
{
    return s == STM_OK && stm_bdev_flush_fails(d) != fails ? STM_EIO : s;
}

/* Slot i's uberblock, `shared` with its per-device fields, to `d`. */
static stm_status sync_put_copies(stm_sync *s, stm_bdev *d, size_t i,
                                  const stm_uberblock *shared, uint32_t slot,
                                  sync_ub_how how)
{
    const uint64_t fails = stm_bdev_flush_fails(d);
    stm_uberblock ub;
    sync_ub_of(s, shared, i, &ub);
    if (how == SYNC_UB_RESERVE) {
        stm_status w = s->res_on_medium[i]
            ? STM_OK
            : stm_sb_ub_write_half(d, slot, &ub, &s->res_half[i], false);
        /* Whatever became of the half: the commit's data on this device is owed
         * the barrier, whose flush is the half's too. The device a remove
         * leaves is in no window: this is its flush. */
        stm_status f = stm_bdev_fsync(d);
        if (w == STM_OK) w = f;
        w = sync_copies_answer(d, fails, w);
        s->res_begun[i] = w == STM_OK;
        return w;
    }
    stm_status rest = STM_OK;
    if (how != SYNC_UB_OPEN && s->have_res_ub && s->res_begun[i]) {
        stm_uberblock res;
        sync_ub_of(s, &s->res_ub, i, &res);
        rest = stm_sb_ub_write_half(d, stm_sb_ring_slot_for_gen(s->res_ub_gen),
                                    &res, &s->res_half[i], true);
    }
    stm_status w = how == SYNC_UB_FINAL_WHOLE
        ? stm_sb_ub_write_copies(d, slot, &ub)
        : stm_sb_ub_level_copies(d, slot, &ub);
    return sync_copies_answer(d, fails, w != STM_OK ? w : rest);
}

/* Write an uberblock carrying `shared` content to every device in the
 * pool at ring slot `slot`. A device confirms only when every copy it was
 * given is durable (a reservation's half: with the barrier). The
 * per-device ub_device_id / ub_device_uuid
 * / class / role fields are filled from the pool's roster entry for
 * each target. Returns STM_OK if ≥ quorum devices confirmed the write
 * (successful fsync); STM_EQUORUM if not.
 *
 * On partial success (> 0 but < quorum), the pool has an orphan UB
 * at the write gen on some devices. Per quorum.tla's
 * OrphansNotAuthoritative, this is legitimate on-disk state; the
 * caller's rollback path must handle it (typically by returning
 * STM_EQUORUM so the caller leaves the in-RAM gen unchanged).
 *
 * `prototype_ub` supplies every SHARED field (pool_uuid, gen, roots,
 * roster, etc.); this function overwrites only the per-device fields
 * before writing each device's UB.
 *
 * `how`: the order of each device's copies and their flushes. SYNC_UB_OPEN also
 * orders the devices (stm_sb_ub_slot_class). First those that hold another
 * content of the generation: a commit's reservation or final, or an open's,
 * that a crash left short of a quorum. Each write there takes a vote from that
 * content as it gives the open's one. Written before them, a device without the
 * generation would hold the open's content beside the other, and one vote that
 * cannot be read, a slot hidden or a device gone, could complete either.
 *
 * Next those that may hide a vote. An add's final may stand on the device added
 * alone, which the old roster does not name and its open does not write: a
 * rival that stays. The open's content then goes nowhere before the hidden slot
 * is healed. And no device is written once those left cannot make a quorum,
 * so nowhere where it cannot be. */
static stm_status write_ub_to_all_devices(stm_sync *s,
                                            const stm_uberblock *prototype_ub,
                                            uint32_t slot, sync_ub_how how)
{
    size_t n = stm_pool_device_count(s->pool);
    size_t confirmed = 0;
    size_t ro_skipped = 0;
    size_t attempted = 0;                /* devices written; not REMOVED or FAULTED */
    stm_status last_hard_err = STM_OK;   /* R14 P3-5: for diag propagation */
    uint16_t primary = 0;                /* the metadata primary */
    bool primary_short = false;
    s->primary_took = false;
    (void)stm_alloc_get_device_id(s->alloc, &primary);

    /* Asked of every device before any is written. */
    stm_ub_slot_class class_of[STM_POOL_DEVICES_MAX] = { 0 };
    size_t left = 0;                     /* devices an open has yet to write */
    for (size_t i = 0; how == SYNC_UB_OPEN && i < n; i++) {
        stm_bdev *d = stm_pool_device_bdev(s->pool, (uint16_t)i);
        const stm_pool_device *di = stm_pool_device_info(s->pool, (uint16_t)i);
        if (!d || (di && di->state == STM_DEV_STATE_FAULTED)) continue;
        left++;
        stm_uberblock ub;
        sync_ub_of(s, prototype_ub, i, &ub);
        class_of[i] = stm_sb_ub_slot_class(d, &ub);
    }
    size_t order[STM_POOL_DEVICES_MAX], ordered = 0;
    for (int c = 0; c < STM_UB_SLOT_CLASSES; c++)
        for (size_t i = 0; i < n; i++)
            if ((int)class_of[i] == c) order[ordered++] = i;

    for (size_t k = 0; k < n; k++) {
        const size_t i = order[k];
        stm_bdev *d = stm_pool_device_bdev(s->pool, (uint16_t)i);
        if (!d) continue;

        /* R21 (P5-6 P1): skip FAULTED slots. A FAULTED bdev stays
         * non-NULL (P5-4d-α preserves the pointer for rejoin), so the
         * !d guard above misses it. Without this check, a single
         * FAULTED device's stalled fsync or STM_EIO propagates and
         * starves quorum. Skipping here composes with the alloc-commit
         * loop skip above to give a clean "FAULTED is as-if REMOVED
         * for write paths" semantic, aligned with mirror_read's
         * P5-4d-α skip. */
        const stm_pool_device *di = stm_pool_device_info(s->pool, (uint16_t)i);
        if (di && di->state == STM_DEV_STATE_FAULTED) continue;
        /* A device that takes no write is asked all the same: its answer is how
         * an open learns that it is read-only. */
        if (how == SYNC_UB_OPEN && confirmed + left-- < sync_quorum_n(s) &&
            !stm_bdev_is_read_only(d))
            continue;
        attempted++;

        stm_status sw = sync_put_copies(s, d, i, prototype_ub, slot, how);
        if (sw == STM_OK) {
            confirmed++;
            if (i == primary) s->primary_took = true;
        } else if (sw == STM_EROFS) {
            /* RO mount: bdev refused the write. */
            ro_skipped++;
        } else {
            last_hard_err = sw;
            if (sw == STM_ERANGE && i == primary) primary_short = true;
        }
    }

    /* The metadata primary (keyschema, alloc roots, its data area) is
     * smaller than its layout: every later open refuses it
     * (stm_alloc_check_layout; its scan answers STM_ERANGE), so no
     * generation it misses can be mounted, whatever the others confirm.
     * Fail, and wedge: acknowledging it would promise what no open keeps,
     * and every later write would do the same. The caller holds s->lock,
     * or owns s (the open's claim). */
    if (primary_short) {
        sync_wedge_locked(s);
        return STM_ERANGE;
    }

    if (confirmed >= sync_quorum_n(s)) return STM_OK;

    /* R14 P3-5: fewer than quorum confirmed, no device written failed
     * other than read-only, and one answered read-only: propagate
     * STM_EROFS so the caller can distinguish "can't write" from "wrote
     * but didn't achieve quorum" (the open then mounts read-only; a device
     * that took the write keeps a copy no quorum makes authoritative,
     * quorum.tla OrphansNotAuthoritative). Judged against the devices
     * written, not the roster: a REMOVED or FAULTED slot is never
     * written; counted, it would fail every read-only open of a pool
     * holding one (STM_EQUORUM). ro_skipped > 0 keeps a shortfall with
     * no read-only answer (two FAULTED slots of three) STM_EQUORUM. */
    if (confirmed + ro_skipped == attempted && ro_skipped > 0) return STM_EROFS;

    /* R14 P3-5: if NO device confirmed and at least one returned a
     * specific I/O error (STM_EIO, STM_ENOSPC, etc.), propagate that
     * error — better diagnostic than the generic STM_EQUORUM. In
     * particular, N=1 pools where the single device fails with EIO
     * now surface the underlying error, matching pre-P5-2 behavior. */
    if (confirmed == 0 && ro_skipped == 0 && last_hard_err != STM_OK) {
        return last_hard_err;
    }

    /* Mixed-outcome case (some succeeded, some failed, total <
     * quorum): STM_EQUORUM is the accurate summary. */
    return STM_EQUORUM;
}

static void sync_note_acked(stm_sync *s, const stm_uberblock *ub)
{
    memcpy(s->acked_roster, ub->ub_roster, sizeof s->acked_roster);
    s->acked_count = stm_load_le16(ub->ub_device_count);
    s->acked_hash  = stm_load_le64(ub->ub_roster_hash);
    s->have_acked  = true;
}

/* A roster change (specs/roster.tla, vote 164): one device added to or
 * removed from the roster last acknowledged. */
typedef enum {
    SYNC_CHANGE_NONE = 0,
    SYNC_CHANGE_ADD,
    SYNC_CHANGE_REMOVE,
} sync_change_kind;

typedef struct {
    sync_change_kind kind;
    uint16_t         slot;      /* the device added or removed */
    size_t           old_live;  /* live slots of the roster acknowledged */
    size_t           new_live;  /* and of the pool's */
} sync_change;

/* How the pool's live slots differ from the roster last acknowledged's.
 * A slot whose state changes otherwise (FAULTED, EVACUATING, ONLINE) keeps
 * its vote; one added and removed again since was never a live one.
 * STM_EBUSY: more than one device differs (roster.tla AddMany FALSE: an
 * add of two at once, acknowledged by the new roster's quorum, can leave
 * the old roster's pick a quorum of its own below it, roster_k2_buggy.cfg).
 * Caller holds the pool lock. */
static stm_status sync_change_of(const stm_sync *s, sync_change *out)
{
    memset(out, 0, sizeof *out);
    if (!s->have_acked) return STM_OK;
    stm_pool_device old[STM_POOL_DEVICES_MAX];
    memset(old, 0, sizeof old);
    if (stm_pool_roster_decode(s->acked_roster, s->acked_count, old) != STM_OK)
        return STM_ECORRUPT;
    size_t n = stm_pool_device_count(s->pool);
    size_t m = n > s->acked_count ? n : s->acked_count;
    size_t diffs = 0;
    for (size_t i = 0; i < m; i++) {
        const stm_pool_device *cur =
            i < n ? stm_pool_device_info(s->pool, (uint16_t)i) : NULL;
        bool was = i < s->acked_count && old[i].state != STM_DEV_STATE_REMOVED;
        bool is  = cur && cur->state != STM_DEV_STATE_REMOVED;
        if (was) out->old_live++;
        if (is)  out->new_live++;
        if (was && is && (old[i].uuid[0] != cur->uuid[0] ||
                          old[i].uuid[1] != cur->uuid[1]))
            diffs += 2;
        if (was == is) continue;
        diffs++;
        out->slot = (uint16_t)i;
        out->kind = is ? SYNC_CHANGE_ADD : SYNC_CHANGE_REMOVE;
    }
    if (diffs > 1) return STM_EBUSY;
    if (diffs == 0) out->kind = SYNC_CHANGE_NONE;
    return STM_OK;
}

/* A change the pool holds that no commit has acknowledged. */
static bool sync_change_pending(const stm_sync *s)
{
    sync_change ch;
    return sync_change_of(s, &ch) != STM_OK || ch.kind != SYNC_CHANGE_NONE;
}

/* Slot i's uberblock, its per-device fields from the pool's roster entry
 * (a REMOVED slot keeps its device's), to `d`. */
static stm_status sync_write_ub_one(stm_sync *s, stm_bdev *d, uint16_t i,
                                    const stm_uberblock *prototype_ub,
                                    uint32_t slot, bool final)
{
    return sync_put_copies(s, d, i, prototype_ub, slot,
                           final ? SYNC_UB_FINAL : SYNC_UB_RESERVE);
}

/* Whether the devices a change commit can write reach both quorums its
 * writes need (sync_write_change): the old roster's for the reservation
 * (the device a remove leaves among them, through leaver_bdev), the new
 * roster's for the final. Short of either, the commit could only fail,
 * and having written, wedge: it refuses STM_EQUORUM first. So a pool
 * short of its quorum takes no roster change (a two-device pool with one
 * device FAULTED can neither add a device nor remove that one, the
 * reservation needing both of the old roster's): rejoin it. */
static bool sync_change_reachable(const stm_sync *s, const sync_change *ch)
{
    size_t n = stm_pool_device_count(s->pool);
    size_t w_old = 0, w_new = 0;
    for (size_t i = 0; i < n; i++) {
        const stm_pool_device *di = stm_pool_device_info(s->pool, (uint16_t)i);
        if (!di || di->state == STM_DEV_STATE_REMOVED || !di->bdev ||
            di->state == STM_DEV_STATE_FAULTED ||
            stm_bdev_is_read_only(di->bdev))
            continue;
        w_new++;
        if (i != ch->slot) w_old++;
    }
    if (ch->kind == SYNC_CHANGE_REMOVE && s->leaver_bdev &&
        s->leaver_slot == ch->slot && !stm_bdev_is_read_only(s->leaver_bdev))
        w_old++;
    return w_old >= ch->old_live / 2u + 1u && w_new >= ch->new_live / 2u + 1u;
}

/* A roster change's commit writes (specs/roster.tla, vote 164). The
 * reservation carries the roster acknowledged (AddOldRes, RemoveLikeAdd)
 * and goes to its devices, confirmed by its quorum: carrying the new
 * roster, a remove's or an add's reservation at the new roster's quorum,
 * beside the old roster's pick a gen below, let an open of either roll
 * the other back (OPEN-BUGS (aq), roster_today_buggy.cfg,
 * roster_rm_today_buggy.cfg). The final carries the new roster. An add's
 * reaches the added device before any other, and goes no further if that
 * fails (FinalNewFirst: with old devices first, the old roster's pick
 * takes the final, carrying the new roster, whose own pick, the added
 * device missing it, lands below: roster_oldfirst_buggy.cfg). A remove's
 * reaches the device it leaves only once a quorum of the new roster holds
 * it (LeaverLast: the leaver holding the final beside the reservation, a
 * crash wedged the pool for a pick that looks no higher than a quorum shows,
 * as older builds' does, roster_leaverfirst_buggy.cfg). It is acknowledged
 * once the added device, a quorum of the old roster and a quorum of the
 * new hold it (JointAck, kept by vote 164: no run TLC reached with one
 * device per change needs it; adding two at once one does,
 * roster_q1ack_buggy.cfg). A FAULTED device takes no write. Every final is
 * written in halves: the order above leaves the reservation, which another roster
 * picks, beside it. */
static stm_status sync_write_change(stm_sync *s, const sync_change *ch,
                                    bool final,
                                    const stm_uberblock *prototype_ub,
                                    uint32_t slot)
{
    size_t n = stm_pool_device_count(s->pool);
    size_t q_old = ch->old_live / 2u + 1u;
    size_t q_new = ch->new_live / 2u + 1u;
    size_t in_old = 0, in_new = 0;
    stm_status last_hard_err = STM_OK;
    uint16_t primary = 0;
    bool primary_short = false;
    s->primary_took = false;
    (void)stm_alloc_get_device_id(s->alloc, &primary);

    if (ch->kind == SYNC_CHANGE_ADD && final) {
        stm_bdev *d = stm_pool_device_bdev(s->pool, ch->slot);
        stm_status sw = d ? sync_write_ub_one(s, d, ch->slot, prototype_ub,
                                              slot, final)
                          : STM_EIO;
        if (sw != STM_OK) return sw;
        in_new++;
    }
    for (size_t i = 0; i < n; i++) {
        if (i == ch->slot) continue;
        stm_bdev *d = stm_pool_device_bdev(s->pool, (uint16_t)i);
        const stm_pool_device *di = stm_pool_device_info(s->pool, (uint16_t)i);
        if (!d || !di || di->state == STM_DEV_STATE_REMOVED ||
            di->state == STM_DEV_STATE_FAULTED)
            continue;
        stm_status sw = sync_write_ub_one(s, d, (uint16_t)i, prototype_ub,
                                          slot, final);
        if (sw == STM_OK) {
            in_old++;
            in_new++;
            if (i == primary) s->primary_took = true;
        } else {
            last_hard_err = sw;
            if (sw == STM_ERANGE && i == primary) primary_short = true;
        }
    }
    if (ch->kind == SYNC_CHANGE_REMOVE && s->leaver_bdev &&
        s->leaver_slot == ch->slot && (!final || in_new >= q_new)) {
        stm_status sw = sync_write_ub_one(s, s->leaver_bdev, ch->slot,
                                          prototype_ub, slot, final);
        if (sw == STM_OK) in_old++;
        else last_hard_err = sw;
    }

    /* As write_ub_to_all_devices: a short metadata primary wedges. */
    if (primary_short) {
        sync_wedge_locked(s);
        return STM_ERANGE;
    }
    if (in_old >= q_old && (!final || in_new >= q_new)) return STM_OK;
    if (in_old == 0 && in_new == 0 && last_hard_err != STM_OK)
        return last_hard_err;
    return STM_EQUORUM;
}

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

/* Caller holds s->lock, or is the only holder of a handle not yet given out. */
static void sync_publish_info_locked(stm_sync *s)
{
    const stm_sync_info i = {
        .auth_gen              = s->auth_gen,
        .current_gen           = s->current_gen,
        .mount_max_durable_gen = s->mount_max_durable,
        .live_slot_idx         = s->live_slot_idx,
        .alloc_root_paddr      = s->alloc_root.paddr,
        .read_only             = s->read_only,
    };
    pthread_mutex_lock(&s->info_lock);
    s->info = i;
    pthread_mutex_unlock(&s->info_lock);
}

static stm_sync *sync_new(stm_pool *p, stm_alloc *a)
{
    /* Pool must carry at least one device; caller validated. */
    const stm_pool_device *d0 = stm_pool_device_info(p, 0);
    const uint64_t *puuid = stm_pool_uuid(p);
    if (!d0 || !d0->bdev || !puuid) return NULL;

    stm_sync *s = calloc(1, sizeof *s);
    if (!s) return NULL;

    if (pthread_mutex_init(&s->lock, NULL) != 0) {
        free(s);
        return NULL;
    }
    if (pthread_mutex_init(&s->info_lock, NULL) != 0) {
        pthread_mutex_destroy(&s->lock);
        free(s);
        return NULL;
    }
    if (pthread_mutex_init(&s->dcache_wlock, NULL) != 0) {
        pthread_mutex_destroy(&s->info_lock);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return NULL;
    }
    if (pthread_mutex_init(&s->promote_lock, NULL) != 0) {
        pthread_mutex_destroy(&s->dcache_wlock);
        pthread_mutex_destroy(&s->info_lock);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return NULL;
    }
    /* RC-1: the dcache retires through EBR, and a sync can exist without
     * an fs mount (tools, tests), so init here too -- idempotent, cheap. */
    if (stm_ebr_init() != STM_OK) {
        pthread_mutex_destroy(&s->promote_lock);
        pthread_mutex_destroy(&s->dcache_wlock);
        pthread_mutex_destroy(&s->info_lock);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return NULL;
    }

    s->pool  = p;
    s->alloc = a;
    /* P5-3c: primary alloc lives at allocs[0]. allocs[] starts all
     * NULL from calloc; attach_alloc fills in slots > 0. */
    s->allocs[0]   = a;
    s->n_attached  = 1;
    s->pool_uuid[0]   = puuid[0];
    s->pool_uuid[1]   = puuid[1];
    /* device_uuid cache = device 0's uuid (alloc-tree device under P5-2
     * MVP). Multi-device P5-3+ will generalize when alloc fans out. */
    s->device_uuid[0] = d0->uuid[0];
    s->device_uuid[1] = d0->uuid[1];
    for (size_t i = 0; i < stm_pool_device_count(p); i++) {
        const stm_pool_device *di = stm_pool_device_info(p, (uint16_t)i);
        if (di && di->state == STM_DEV_STATE_REMOVED)
            s->left |= UINT64_C(1) << i;
    }

    /* P7-CAS-4b: initialize the FastCDC chunker with ARCH §6.9.4
     * defaults (8 MiB avg / 2 MiB min / 32 MiB max). Tests override
     * via the test-only seam. CDC params are not persisted on disk,
     * so the same defaults init at create AND every open. */
    stm_cdc_params cdc_params;
    stm_cdc_default_params(&cdc_params);
    if (stm_cdc_init(&s->cdc, &cdc_params) != STM_OK) {
        pthread_mutex_destroy(&s->promote_lock);
        pthread_mutex_destroy(&s->dcache_wlock);
        pthread_mutex_destroy(&s->info_lock);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return NULL;
    }
    return s;
}

stm_status stm_sync_create(stm_pool *p, stm_alloc *a,
                            const stm_hybrid_keys *wk,
                            const stm_redundancy_profile *profile,
                            stm_aead_mode cipher,
                            stm_sync **out_sync)
{
    if (!p || !a || !out_sync) return STM_EINVAL;
    if (cipher != STM_AEAD_INVALID && stm_aead_tag_len(cipher) == 0) return STM_EINVAL;
    /* TLY-A1: pool_serial defaults to all-zero ("unbound" pool per
     * STRATUM-API-V1.md §3.2). Callers that want a bound pool call
     * stm_sync_set_pool_serial(s, csprng_16_bytes) BEFORE the first
     * stm_sync_commit so the value lands in the initial uberblock. */
    if (stm_pool_device_count(p) == 0) return STM_EINVAL;
    /* P4-4a: wk is mandatory — the pool's metadata key must be
     * PQ-hybrid-wrapped before persistence, so the wrap-public-key
     * half has to be available at create time. */
    if (!wk) return STM_EINVAL;
    /* A create writes every live slot's identity (stm_sb_join_device;
     * specs/roster.tla's Init: every device of the first roster holds it),
     * so it refuses before writing any when one cannot be written: a slot
     * not REMOVED whose device is gone (a FAULTED one, which stm_pool_open
     * admits) STM_ENODEV, a FAULTED device STM_EIO, a read-only one
     * STM_EROFS. */
    for (size_t i = 0; i < stm_pool_device_count(p); i++) {
        const stm_pool_device *dv = stm_pool_device_info(p, (uint16_t)i);
        if (!dv || dv->state == STM_DEV_STATE_REMOVED) continue;
        stm_bdev *db = stm_pool_device_bdev(p, (uint16_t)i);
        if (!db) return STM_ENODEV;
        if (dv->state == STM_DEV_STATE_FAULTED) return STM_EIO;
        if (stm_bdev_is_read_only(db)) return STM_EROFS;
    }

    /* P5-3a: validate + resolve the redundancy profile up-front,
     * before any on-disk state is created. NULL => {NONE}.
     *
     * P5-4b-i: validate against LIVE device count. A profile
     * declaring mirror_n=3 on a pool where 2 devices are REMOVED
     * and only 2 are live must fail — only live devices can host
     * a mirror replica. */
    stm_redundancy_profile rp = { .kind = STM_RED_NONE, .mirror_n = 0 };
    if (profile) {
        stm_status ps = sync_redundancy_validate(profile,
                                                   stm_pool_live_device_count(p));
        if (ps != STM_OK) return ps;
        rp = *profile;
    }

    /* stm_pool_open laid each device out at its roster size; an
     * allocator made before that spans the size the handle had. */
    uint16_t primary = 0;
    stm_status lay = stm_alloc_get_device_id(a, &primary);
    if (lay == STM_OK)
        lay = stm_alloc_check_layout(a, stm_pool_device_bdev(p, primary));
    if (lay != STM_OK) return lay;

    /* R9 P1-1: the rest of this function calls stm_random_bytes /
     * stm_aead_* transitively via stm_alloc_set_crypt_ctx; libsodium
     * must be initialized. Idempotent. */
    stm_status ci = stm_crypto_init();
    if (ci != STM_OK) return ci;

    /* Last before any state: a create that fails after this leaves
     * devices holding an identity and no uberblock, which no open takes
     * for a pool, and a create again joins them again. */
    for (size_t i = 0; i < stm_pool_device_count(p); i++) {
        const stm_pool_device *dv = stm_pool_device_info(p, (uint16_t)i);
        if (!dv || dv->state == STM_DEV_STATE_REMOVED) continue;
        stm_status js = stm_sb_join_device(stm_pool_device_bdev(p, (uint16_t)i),
                                           stm_pool_uuid(p), dv->uuid);
        if (js != STM_OK) return js;
    }

    stm_sync *s = sync_new(p, a);
    if (!s) return STM_ENOMEM;

    /* P5-2: keyschema lives on device 0 (alloc tree device). Multi-
     * device data redundancy is P5-3+; metadata still lands on a
     * single primary device for P5-2. */
    stm_bdev *d = stm_pool_device_bdev(p, 0);
    if (!d) { stm_sync_close(s); return STM_EINVAL; }

    /* Fresh pool: no uberblocks written yet.
     *   auth_gen=0: no prior authoritative state.
     *   current_gen=1: the first commit is 1-phase, writing a single
     *                  final UB at gen=1 (no pre-flush state to
     *                  preserve on rollback). After that first
     *                  commit, auth_gen=1 and subsequent commits
     *                  are full 2-phase with current_gen = auth+2. */
    s->auth_gen    = 0;
    s->current_gen = 1;
    sync_publish_info_locked(s);

    s->cipher = cipher != STM_AEAD_INVALID ? cipher : stm_aead_autodetect();

    /* P5-3a: persist the resolved profile on the handle; build_uberblock
     * reads it from here on every commit. */
    s->redundancy = rp;

    /* P4-1: generate the pool's Merkle salt once, at format time.
     * The salt is persisted in ub_merkle_root_salt and stays stable
     * across the pool's lifetime. R8-P2-2: use libsodium via
     * stm_random_bytes instead of reading /dev/urandom directly —
     * gives us getrandom(2) on Linux, arc4random on BSD, and
     * consistent cross-platform behavior. */
    stm_random_bytes(s->merkle_salt, 32);

    /* P4-3a: generate the pool's metadata-encryption key. P4-4c MVP
     * keeps this key stable over the pool's lifetime — rotating it
     * would require re-encrypting every metadata node. Per-dataset
     * keys (ds >= 1) rotate freely via stm_sync_rotate_dataset_key. */
    stm_random_bytes(s->metadata_key, 32);

    /* P4-4a: PQ-hybrid-wrap the freshly-minted metadata key and park
     * it in a new in-RAM key-schema handle. The wrapped bytes
     * persist to disk on the first commit (via stm_keyschema_flush);
     * the raw `metadata_key` never leaves RAM. */
    {
        stm_bootstrap *boot = stm_alloc_bootstrap(a);
        if (!boot) { stm_sync_close(s); return STM_EINVAL; }
        stm_keyschema *ks = NULL;
        stm_status ks_s = stm_keyschema_create(d, boot, &ks);
        if (ks_s != STM_OK) { stm_sync_close(s); return ks_s; }
        s->keyschema = ks;

        uint8_t wrapped[STM_SYNC_WRAPPED_KEY_LEN];
        size_t  wrapped_len = 0;
        uint8_t wrap_ad[STM_SYNC_WRAP_AD_LEN];
        build_wrap_ad(s->pool_uuid,
                       STM_SYNC_POOL_DATASET_ID, STM_SYNC_POOL_KEY_ID,
                       wrap_ad);
        stm_status ws = stm_hybrid_wrap(wk->pk,
                                           wrap_ad, sizeof wrap_ad,
                                           s->metadata_key, 32,
                                           wrapped, &wrapped_len);
        if (ws != STM_OK) { stm_sync_close(s); return ws; }
        if (wrapped_len != STM_SYNC_WRAPPED_KEY_LEN) {
            stm_ct_memzero(wrapped, sizeof wrapped);
            stm_sync_close(s);
            return STM_EBACKEND;
        }
        ws = stm_keyschema_insert_wrapped(ks,
                                            STM_SYNC_POOL_DATASET_ID,
                                            STM_SYNC_POOL_KEY_ID,
                                            STM_KS_STATE_CURRENT,
                                            STM_KS_WRAPPER_LEGACY,
                                            wrapped, wrapped_len,
                                            /*corvus_dataset_path=*/NULL, 0);
        stm_ct_memzero(wrapped, sizeof wrapped);
        if (ws != STM_OK) { stm_sync_close(s); return ws; }

        /* Park (0, 0) in the DEK map so per-dataset APIs see the
         * pool metadata key as a regular entry. `metadata_key` stays
         * populated as a cached copy for stm_alloc_set_crypt_ctx. */
        stm_status dis = sync_dek_insert(s,
                                           STM_SYNC_POOL_DATASET_ID,
                                           STM_SYNC_POOL_KEY_ID,
                                           s->metadata_key,
                                           /*corvus=*/false);
        if (dis != STM_OK) { stm_sync_close(s); return dis; }
    }

    /* P4-3b: install the crypt ctx on the allocator so its next
     * stm_alloc_flush encrypts every metadata node. Order matters:
     * this must happen BEFORE the first commit. sync_create returns
     * s without having committed yet — callers always commit through
     * stm_sync_commit which drives stm_alloc_flush. */
    const stm_btree_crypt_ctx meta_cx = sync_meta_cx(s);
    stm_status cs = stm_alloc_set_crypt_ctx(a, &meta_cx);
    if (cs != STM_OK) {
        stm_sync_close(s);
        return cs;
    }

    /* P5-3b: create the allocator-roots object handle rooted on
     * device 0's bootstrap. First commit populates it with device
     * 0's alloc-tree root; subsequent per-device alloc trees
     * (P5-3c) add more entries. */
    {
        stm_bootstrap *boot = stm_alloc_bootstrap(a);
        if (!boot) { stm_sync_close(s); return STM_EINVAL; }
        stm_status rc = stm_alloc_roots_create(d, boot, &s->roots);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_alloc_roots_set_crypt_ctx(s->roots, &meta_cx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* P6-persist: create the dataset + snapshot indices on the
         * same bootstrap pool (device 0). At sync_create the indices
         * are fresh — the dataset has just its root entry (id=1) and
         * the snapshot is empty. First sync_commit will persist them. */
        rc = stm_dataset_index_create(/*current_txg=*/0, &s->dataset_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_dataset_index_set_storage(s->dataset_idx, d, boot);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_dataset_index_set_crypt_ctx(s->dataset_idx, &meta_cx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        rc = stm_snapshot_index_create(/*current_txg=*/0, &s->snap_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_snapshot_index_set_storage(s->snap_idx, d, boot);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_snapshot_index_set_crypt_ctx(s->snap_idx, &meta_cx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* A commit asks the snapshots about each node a dataset's tree let
         * go of (stm_dataset_index_commit_engines_flush, dead_tree.tla::Drop):
         * before the first commit. */
        rc = stm_dataset_index_set_snap_idx(s->dataset_idx, s->snap_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* 9.7-impl-1c-v: extent index. The module no longer owns its
         * own btree_engine — records live in each dataset's per-dataset
         * engine (the substrate from 9.7-impl-1c-i), resolved via the
         * attached dataset index. The pool-global tree under
         * ub_extent_root is RETIRED; stamped zero at v30 (full
         * retirement lands at 1c-vi). */
        rc = stm_extent_index_create(/*current_txg=*/0, &s->extent_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_extent_index_attach_dataset_index(s->extent_idx,
                                                    s->dataset_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* P7-15: repair-log index. First sync_commit lays down the
         * empty leaf so subsequent mounts find a valid bptr. */
        rc = stm_repair_log_index_create(d, boot, &meta_cx, &s->repair_log);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* P7-CAS (v18): CAS-tier index. Same wiring as extent_idx —
         * AEAD-encrypted Bε-tree under ub_cas_index_root on device 0.
         * Empty at format time; first sync_commit serializes the
         * empty btree so subsequent mounts find a valid bptr. */
        rc = stm_cas_index_create(/*current_txg=*/0, &s->cas_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_cas_index_set_storage(s->cas_idx, d, boot);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_cas_index_set_crypt_ctx(s->cas_idx, &meta_cx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* 9.7-impl-1c-ii: inode index. The module no longer owns its
         * own engine — records live in each dataset's per-dataset
         * btree_engine (substrate from 9.7-impl-1c-i). We just create
         * the in-RAM allocator-state-machine layer and attach the
         * dataset index for engine resolution. The pool-global
         * ub_inode_root field is stamped zero at v30 (full retirement
         * lands at 1c-vi). */
        s->inode_idx = stm_inode_index_create();
        if (!s->inode_idx) { stm_sync_close(s); return STM_ENOMEM; }
        rc = stm_inode_index_attach_dataset_index(s->inode_idx,
                                                   s->dataset_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* 9.7-impl-1c-iii: dirent index. Same wiring shape as inode_idx
         * at 1c-ii — the module borrows the dataset index and resolves
         * each dataset's per-dataset btree_engine on demand. The
         * pool-global dirent tree under ub_dirent_root is RETIRED;
         * stamped zero at v30. */
        s->dirent_idx = stm_dirent_index_create();
        if (!s->dirent_idx) { stm_sync_close(s); return STM_ENOMEM; }
        rc = stm_dirent_index_attach_dataset_index(s->dirent_idx,
                                                    s->dataset_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* 9.7-impl-1c-iv: xattr index. Same wiring shape as inode_idx
         * + dirent_idx at 1c-ii / 1c-iii — the module borrows the
         * dataset index and resolves each dataset's per-dataset
         * btree_engine on demand. The pool-global xattr tree under
         * ub_xattr_root is RETIRED; stamped zero at v30. */
        s->xattr_idx = stm_xattr_index_create();
        if (!s->xattr_idx) { stm_sync_close(s); return STM_ENOMEM; }
        rc = stm_xattr_index_attach_dataset_index(s->xattr_idx,
                                                   s->dataset_idx);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }

        /* P6-clone: register the clone-dependency check on snap_idx.
         * Snap delete will now refuse if any present clone in
         * dataset_idx references the target snap. */
        stm_snapshot_index_set_clone_check_cb(s->snap_idx,
                                                 sync_clone_check_cb,
                                                 s->dataset_idx);

        /* Seed mirrors. The freshly-created indices' next_id is 2 for
         * dataset (root claimed id=1) and 1 for snapshot. */
        rc = stm_dataset_index_get_next_id(s->dataset_idx, &s->next_dataset_id);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
        rc = stm_snapshot_index_get_next_id(s->snap_idx, &s->next_snap_id);
        if (rc != STM_OK) { stm_sync_close(s); return rc; }
    }

    /* P7-4 (R35 forward note): advance extent_idx->current_txg to
     * match the live current_gen so any pre-first-commit extent_write
     * passes BirthTxgBound. Without this, extent_idx->current_txg
     * starts at 0 but sync->current_gen starts at 1. R36 P3-1:
     * STM_EINVAL is impossible because extent_idx->current_txg=0 and
     * s->current_gen=1; advance is strictly increasing. */
    (void)stm_extent_index_advance_txg(s->extent_idx, s->current_gen);
    /* P7-CAS: same advance for the CAS index. */
    if (s->cas_idx) (void)stm_cas_index_advance_txg(s->cas_idx, s->current_gen);

    /* P7-10: auto-install the root dataset's DEK at format time so
     * stm_sync_write_extent on (ds=1, ...) resolves to a
     * dataset-specific key out of the box. The dataset index seeds
     * with id=1 (root), so this is the matching key-schema entry.
     * Pools that later add datasets >= 2 must call
     * stm_sync_add_dataset_key themselves; the root dataset is the
     * sync_create-managed exception (analogous to ds=0 metadata key).
     * Janus path: stm_sync_create currently only accepts wk, so this
     * always uses the keyfile wrap path. */
    {
        uint64_t root_kid = 0;
        stm_status rs = stm_sync_add_dataset_key(s,
                                                   STM_SYNC_ROOT_DATASET_ID,
                                                   wk, /*janus=*/NULL,
                                                   &root_kid);
        if (rs != STM_OK) { stm_sync_close(s); return rs; }
        /* root_kid is 0 by construction (first DEK for the fresh
         * dataset); read paths assume key_id=0 for the root pool's
         * pre-rotation extents. */
    }

    stm_dataset_index_seal_damaged(s->dataset_idx);   /* a fresh pool: none */
    *out_sync = s;
    return STM_OK;
}

/* Per-device UB scan result. */
typedef struct {
    bool          valid;    /* stm_sb_mount_scan returned STM_OK */
    stm_uberblock ub;       /* the canonical UB for this device */
} sync_scan;

/* R14 P2: compare two UBs for shared-field agreement. Every byte
 * EXCEPT the per-device region (ub_device_uuid, ub_device_id,
 * ub_device_class, ub_device_role) and ub_csum (which varies because
 * it covers the per-device region) must match. Works by zeroing
 * those regions in local copies and memcmping — future-proof against
 * new shared fields landing in Phase 6+ without needing to maintain
 * a hand-written memcmp chain. */
static bool sync_ub_shared_bytes_match(const stm_uberblock *a,
                                         const stm_uberblock *b)
{
    stm_uberblock ca = *a;
    stm_uberblock cb = *b;
    memset(&ca.ub_device_uuid, 0, sizeof ca.ub_device_uuid);
    memset(&cb.ub_device_uuid, 0, sizeof cb.ub_device_uuid);
    ca.ub_device_id = stm_store_le16(0);
    cb.ub_device_id = stm_store_le16(0);
    ca.ub_device_class = 0;
    cb.ub_device_class = 0;
    ca.ub_device_role = 0;
    cb.ub_device_role = 0;
    memset(ca.ub_csum, 0, sizeof ca.ub_csum);
    memset(cb.ub_csum, 0, sizeof cb.ub_csum);
    return memcmp(&ca, &cb, sizeof ca) == 0;
}

/* The k-th highest generation among the devices whose scan succeeded, 0
 * when fewer than k did: the highest G such that
 * |{device i : scans[i].valid && scans[i].ub.gen >= G}| >= k. With
 * k = quorum it is the authoritative gen (quorum.tla VisibleQuorumGen).
 * Equivalent to: sort valid gens descending, take the (k-1)th. */
static uint64_t compute_auth_gen(const sync_scan *scans, size_t n, size_t quorum)
{
    /* Collect valid gens, pack into a local array. N <= 64 so stack-ok. */
    uint64_t gens[STM_POOL_DEVICES_MAX];
    size_t ngens = 0;
    for (size_t i = 0; i < n; i++) {
        if (scans[i].valid) gens[ngens++] = stm_load_le64(scans[i].ub.ub_gen);
    }
    if (ngens < quorum) return 0;
    /* Partial selection sort for the top `quorum` elements. O(N*quorum). */
    for (size_t i = 0; i < quorum; i++) {
        size_t max_at = i;
        for (size_t j = i + 1; j < ngens; j++) {
            if (gens[j] > gens[max_at]) max_at = j;
        }
        if (max_at != i) {
            uint64_t t = gens[i]; gens[i] = gens[max_at]; gens[max_at] = t;
        }
    }
    return gens[quorum - 1];
}

/* ========================================================================= */
/* #791 mount-time bootstrap reconcile -- the sync-layer driver.              */
/*                                                                            */
/* The bootstrap (metadata) allocator's 1-bit bitmap cannot distinguish a     */
/* crash-orphaned node (unswept deferred-free, or a rolled-back alloc whose   */
/* root never reached the durable UB) from a live one, and open does no       */
/* pending rebuild -- so under a crash-loop these orphans accumulate and brick */
/* the pool (#791). This pass is the complete fix: mark every node reachable  */
/* from the durable UB across every bootstrap-backed tree, then sweep every   */
/* allocated-but-unmarked node (stm_bootstrap_reconcile_*).                   */
/*                                                                            */
/* A mark error or a missing handle ABORTS the pass without sweeping (an       */
/* incomplete mark must never free a live node -- abort leaves the bitmap as   */
/* found, reclaiming nothing) and returns the error. The mount goes on unless  */
/* open could not confirm the bitmap is the newest (stm_bootstrap_bitmap_      */
/* unconfirmed): then only the pass's restore stands between it and a reserve  */
/* handing out live nodes, and the mount fails instead. freed                  */
/* > 0 is no sign of a crash: a pending free is not rebuilt on open, so the    */
/* last commit's own frees are swept here after a clean unmount too.           */
/*                                                                            */
/* COMPLETENESS is the obligation here -- a bootstrap-backed tree left unwalked */
/* has its live nodes swept -> corruption. The full set: alloc (data-area     */
/* tree, device 0) + alloc_roots + keyschema + repair_log + cas + the dataset  */
/* index AND every present dataset's content engine + the snapshot index AND   */
/* every snapshot's captured content engine. All metadata is device-0-backed   */
/* and the bootstrap is device-0-addressed, so device 0's bootstrap is         */
/* reconciled and any stray non-device-0 paddr is ignored by reconcile_mark.   */
/* An attached device's bootstrap holds its own allocator tree alone, and is   */
/* reconciled at its attach with that tree marked (sync_reconcile_attached).   */
struct sync_recon_route { stm_bootstrap *boot; stm_status mark_err; };
static void sync_recon_mark(void *ctx, uint64_t paddr, uint32_t nblocks) {
    struct sync_recon_route *r = ctx;
    /* Capture the FIRST non-OK reconcile_mark so an in-range-but-overflowing
     * paddr (STM_EINVAL on node+nnodes > total_nodes) aborts the pass rather
     * than leaving a node unmarked-then-swept -- making the fail-closed
     * contract exact (the integrity-gated walk already rejects corrupt bptrs,
     * so this is defense-in-depth). A non-bootstrap paddr returns STM_OK. */
    stm_status m = stm_bootstrap_reconcile_mark(r->boot, paddr, nblocks);
    if (m != STM_OK && r->mark_err == STM_OK) r->mark_err = m;
}
/* An attached device's tree stamps its device id into each node's paddr
 * (tree_image.h); its bootstrap knows the device-0 form only, and
 * reconcile_mark ignores any other: marked unconverted, every node of the tree
 * would be swept. */
struct sync_recon_attached { struct sync_recon_route route; uint16_t device; };
static void sync_recon_mark_attached(void *ctx, uint64_t paddr, uint32_t nblocks) {
    struct sync_recon_attached *r = ctx;
    if (stm_paddr_device(paddr) != r->device) return;
    sync_recon_mark(&r->route, stm_paddr_make(0, stm_paddr_offset(paddr)),
                    nblocks);
}
/* Reconcile an attached device's bootstrap: its own alloc tree is all it
 * holds (every other tree is device 0's), so marking that tree is the
 * complete mark. Aborts without sweeping on any mark error. */
static stm_status sync_reconcile_attached(stm_alloc *a, uint16_t device) {
    stm_bootstrap *boot = stm_alloc_bootstrap(a);
    if (!boot) return STM_EINVAL;
    stm_status bs = stm_bootstrap_reconcile_begin(boot);
    if (bs != STM_OK) return bs;
    struct sync_recon_attached r = { { boot, STM_OK }, device };
    stm_status rs = stm_alloc_reconcile_mark(a, sync_recon_mark_attached, &r);
    if (rs != STM_OK || r.route.mark_err != STM_OK) {
        stm_bootstrap_reconcile_abort(boot);
        return rs != STM_OK ? rs : r.route.mark_err;
    }
    uint64_t freed = 0;
    return stm_bootstrap_reconcile_end(boot, &freed);
}

/* Whether nothing may be reserved or freed there before a reconcile completes:
 * the bitmap may call nodes free that a tree holds, or an earlier session's
 * frees of such nodes wait in a handle kept over it. Asked before the pass. */
static bool sync_boot_owes_reconcile(const stm_bootstrap *boot) {
    stm_bootstrap_stats st = { 0 };
    return stm_bootstrap_bitmap_unconfirmed(boot) ||
           stm_bootstrap_stats_get(boot, &st) != STM_OK || st.pending_nodes > 0;
}
static stm_status sync_reconcile_bootstrap(stm_sync *s) {
    s->reconcile_freed_nodes = 0;
    stm_bootstrap *boot = stm_alloc_bootstrap(s->alloc);
    if (!boot) return STM_OK;
    if (!s->roots || !s->keyschema || !s->repair_log || !s->cas_idx ||
        !s->dataset_idx || !s->snap_idx)
        return STM_ECORRUPT;                       /* a tree would go unmarked */
    stm_status bs = stm_bootstrap_reconcile_begin(boot);
    if (bs != STM_OK) return bs;

    struct sync_recon_route route = { boot, STM_OK };
    stm_status rs = STM_OK;
    #define SYNC_RECON_MARK(call) do { if (rs == STM_OK) rs = (call); } while (0)
    SYNC_RECON_MARK(stm_alloc_reconcile_mark(s->alloc, sync_recon_mark, &route));
    SYNC_RECON_MARK(stm_alloc_roots_reconcile_mark(s->roots, sync_recon_mark, &route));
    SYNC_RECON_MARK(stm_keyschema_reconcile_mark(s->keyschema, sync_recon_mark, &route));
    SYNC_RECON_MARK(stm_repair_log_index_reconcile_mark(s->repair_log, sync_recon_mark, &route));
    SYNC_RECON_MARK(stm_cas_index_reconcile_mark(s->cas_idx, sync_recon_mark, &route));
    SYNC_RECON_MARK(stm_dataset_index_reconcile_mark(s->dataset_idx, sync_recon_mark, &route));
    SYNC_RECON_MARK(stm_snapshot_index_reconcile_mark(s->snap_idx, sync_recon_mark, &route));
    #undef SYNC_RECON_MARK

    /* Abort (no sweep) on either a walk-level error OR a leaf-mark rejection:
     * an incomplete mark must never free a live node. */
    if (rs != STM_OK || route.mark_err != STM_OK) {
        stm_bootstrap_reconcile_abort(boot);
        return (rs != STM_OK) ? rs : route.mark_err;
    }
    uint64_t freed = 0;
    stm_status es = stm_bootstrap_reconcile_end(boot, &freed);
    if (es != STM_OK) return es;
    s->reconcile_freed_nodes = freed;
    return STM_OK;
}

/* The roster fields of an uberblock: what makes a pool of its devices. */
typedef struct {
    uint64_t pool_uuid[2];
    uint16_t device_count;
    uint64_t roster_hash;
    uint8_t  roster[STM_POOL_ROSTER_BYTES];
} sync_roster;

static void sync_roster_of(const stm_uberblock *ub, sync_roster *r)
{
    r->pool_uuid[0] = stm_load_le64(ub->ub_pool_uuid[0]);
    r->pool_uuid[1] = stm_load_le64(ub->ub_pool_uuid[1]);
    r->device_count = stm_load_le16(ub->ub_device_count);
    r->roster_hash  = stm_load_le64(ub->ub_roster_hash);
    memcpy(r->roster, ub->ub_roster, sizeof r->roster);
}

/* `ub` carries a roster a pick reads as it reads `own`: one pool, the
 * same slots, each slot the same device, REMOVED in both or in neither. A
 * slot's other states do not enter a pick (a REMOVED slot has no vote, any
 * other a vote, unknown without a device). */
static bool sync_ub_picks_as(const stm_uberblock *ub, const sync_roster *own,
                             const stm_pool_device own_dev[])
{
    sync_roster r;
    sync_roster_of(ub, &r);
    if (r.pool_uuid[0] != own->pool_uuid[0] ||
        r.pool_uuid[1] != own->pool_uuid[1] ||
        r.device_count != own->device_count)
        return false;
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    memset(dev, 0, sizeof dev);
    if (stm_pool_roster_decode(r.roster, r.device_count, dev) != STM_OK)
        return false;
    for (size_t i = 0; i < r.device_count; i++) {
        if (dev[i].uuid[0] != own_dev[i].uuid[0] ||
            dev[i].uuid[1] != own_dev[i].uuid[1] ||
            (dev[i].state == STM_DEV_STATE_REMOVED) !=
                (own_dev[i].state == STM_DEV_STATE_REMOVED))
            return false;
    }
    return true;
}

/* Whether `ub` is a commit's final (ub_final_gen; the proof stands with
 * sb/mount.c's assertion on the versions decoded). */
static bool sync_ub_is_final(const stm_uberblock *ub)
{
    return stm_load_le64(ub->ub_final_gen) == stm_load_le64(ub->ub_gen);
}

/* Whether a's roster is one a pick reads as b's (sync_ub_picks_as): 1 yes, 0 no,
 * -1 one of them does not decode. */
static int sync_ub_rosters(const stm_uberblock *a, const stm_uberblock *b)
{
    sync_roster r;
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    const stm_uberblock *both[2] = { a, b };
    for (size_t i = 0; i < 2; i++) {
        sync_roster_of(both[i], &r);
        memset(dev, 0, sizeof dev);
        if (stm_pool_roster_decode(r.roster, r.device_count, dev) != STM_OK)
            return -1;
    }
    return sync_ub_picks_as(a, &r, dev) ? 1 : 0;
}

/* Whether two uberblocks of one gen name the same trees under rosters a pick
 * reads alike (quorum.tla OneTree). A reservation and a claim over one base
 * do: they differ in the allocator's totals, which no open reads, the scrub's
 * state, which each had, and a slot's state other than REMOVED. */
static bool sync_ub_same_trees(const stm_uberblock *a, const stm_uberblock *b)
{
    if (sync_ub_rosters(a, b) != 1) return false;
    stm_uberblock ca = *a, cb = *b;
    stm_uberblock *c[2] = { &ca, &cb };
    for (size_t i = 0; i < 2; i++) {
        c[i]->ub_total_blocks = stm_store_le64(0);
        c[i]->ub_free_blocks  = stm_store_le64(0);
        memset(c[i]->ub_scrub_state, 0, sizeof c[i]->ub_scrub_state);
        memset(c[i]->ub_roster, 0, sizeof c[i]->ub_roster);
        c[i]->ub_roster_hash  = stm_store_le64(0);
    }
    return sync_ub_shared_bytes_match(&ca, &cb);
}

/* OPEN-BUGS (ex), quorum.tla Alike: whether two uberblocks of one gen are one
 * content for a pick's count: the same shared bytes, or neither is a final and
 * they name one tree. An open takes any one of those and writes it over the
 * others (LevelLeans). Where devices fail by turns, more than the pool tolerates
 * in all, one can be cut over another: counted apart, a claim a quorum had
 * acknowledged and a reservation written over part of it had a quorum neither,
 * and the next open went below the acknowledged gen
 * (quorum_ex5_apart_buggy.cfg). */
static bool sync_ub_counts_as(const stm_uberblock *a, const stm_uberblock *b)
{
    if (sync_ub_shared_bytes_match(a, b)) return true;
    return !sync_ub_is_final(a) && !sync_ub_is_final(b) &&
           sync_ub_same_trees(a, b);
}

/* Whether `d` is the device of slot `uuid` of pool `pool_uuid` by its
 * identity record (vote 165): STM_OK when it names them; STM_ECORRUPT
 * when it names another pool or device (not the device the roster names
 * there); STM_EBADVERSION at a newer build's record; else the read's
 * status (STM_ENOENT, STM_EIO, STM_ECORRUPT): a device without its
 * identity is missing whatever uberblocks it holds, since only one that
 * kept its identity kept its history (specs/roster.tla, Placed; PlaceByUb
 * refuted). *out_foreign: the record decoded and names another. */
static stm_status sync_device_placed(stm_bdev *d, const uint64_t pool_uuid[2],
                                     const uint64_t uuid[2], bool *out_foreign)
{
    *out_foreign = false;
    stm_dev_identity id;
    stm_status st = stm_sb_identity_read(d, &id);
    if (st != STM_OK) return st;
    if (stm_load_le64(id.id_pool_uuid[0]) != pool_uuid[0] ||
        stm_load_le64(id.id_pool_uuid[1]) != pool_uuid[1] ||
        stm_load_le64(id.id_device_uuid[0]) != uuid[0] ||
        stm_load_le64(id.id_device_uuid[1]) != uuid[1]) {
        *out_foreign = true;
        return STM_ECORRUPT;
    }
    return STM_OK;
}

/* The devices read whose slot of one gen holds one content
 * (sync_ub_counts_as): rep, the first of them whose bytes most of them hold. */
typedef struct { size_t rep; size_t count; } sync_group;

/* The devices a scan was handed that are no slot of the roster picked: the one
 * a remove leaves, one an add brings, one of another history (roster.tla
 * ScanReadsAll). One whose ring did not scan is not among them: as a slot it
 * is an unknown vote, and read here it put a final on its quorum for one
 * roster's pick and not for the other's, so none answered (review ex r3 P2-1;
 * roster.tla Rd). It is in lost[], by its identity alone: what an add may have
 * put on it is unseen (sync_unseen_by_change). `unplaced`: one that is no blank
 * device has no identity that reads, so it may be any. An open's own pick has those
 * its pool was opened beside (stm_pool_open_opts), none where the caller named the
 * roster. */
typedef struct {
    size_t    n;
    uint64_t  newest;           /* the highest gen one of them shows */
    stm_bdev *bdev[STM_POOL_DEVICES_MAX];
    uint64_t  uuid[STM_POOL_DEVICES_MAX][2];
    size_t    nlost;
    uint64_t  lost[STM_POOL_DEVICES_MAX][2];
    bool      unplaced;
} sync_far;

static void sync_far_add(sync_far *far, stm_bdev *d, const uint64_t uuid[2],
                         uint64_t newest)
{
    far->bdev[far->n] = d;
    far->uuid[far->n][0] = uuid[0];
    far->uuid[far->n][1] = uuid[1];
    far->n++;
    if (newest > far->newest) far->newest = newest;
}

static void sync_far_lost(sync_far *far, const uint64_t uuid[2])
{
    far->lost[far->nlost][0] = uuid[0];
    far->lost[far->nlost][1] = uuid[1];
    far->nlost++;
}

/* One gen as the pick of a roster reads it. Of the roster picked: its n slots,
 * their states, unk its unknown votes, a bit a slot; far, the other devices
 * handed in (NULL: none). Of the gen (sync_groups_at): held[i] what device i
 * holds there, gid[i] its group (SIZE_MAX: none), the slots' devices first
 * and far's after, a group's count its holders among the slots; hidden the
 * slots whose slot of the gen does not read, far_hidden far's. Of far, the devices
 * the roster picked does not name, not as removed either: a later add's
 * (sync_far_unnamed): far_new, and lost_new, whether one's ring did not scan. */
typedef struct {
    size_t                  n;
    const sync_roster      *own;
    const stm_pool_device  *own_dev;
    const stm_device_state *state;
    uint64_t                unk;
    const sync_far         *far;
    stm_uberblock          *held;
    size_t                  gid[2u * STM_POOL_DEVICES_MAX];
    sync_group              groups[2u * STM_POOL_DEVICES_MAX];
    size_t                  ngroups;
    uint64_t                hidden;
    uint64_t                far_hidden;
    uint64_t                far_new;
    bool                    lost_new;
} sync_gen_view;

static bool sync_view_names(const sync_gen_view *v, const uint64_t uuid[2])
{
    for (size_t i = 0; i < v->n; i++)
        if (v->own_dev[i].uuid[0] == uuid[0] && v->own_dev[i].uuid[1] == uuid[1])
            return true;
    return false;
}

static void sync_far_unnamed(sync_gen_view *v)
{
    v->far_new  = 0;
    v->lost_new = false;
    if (!v->far) return;
    v->lost_new = v->far->unplaced;
    for (size_t f = 0; f < v->far->n; f++)
        if (!sync_view_names(v, v->far->uuid[f])) v->far_new |= UINT64_C(1) << f;
    for (size_t f = 0; f < v->far->nlost; f++)
        v->lost_new |= !sync_view_names(v, v->far->lost[f]);
}

/* The uberblocks the devices read (scans[i].valid) hold at gen g, grouped
 * (sync_pick_canonical, Phase 3). */
static stm_status sync_groups_at(sync_gen_view *v, stm_bdev *const bdev[],
                                 const sync_scan scans[], uint64_t g,
                                 stm_sb_scan_refusal *why)
{
    const size_t n = v->n, nfar = v->far ? v->far->n : 0;
    stm_uberblock *held = v->held;
    size_t *gid = v->gid;
    sync_group *groups = v->groups;
    size_t ngroups = 0;
    uint64_t hidden = 0, far_hidden = 0;
    for (size_t i = 0; i < n + nfar; i++) {
        gid[i] = SIZE_MAX;
        if (i >= n) {
            stm_status gr = stm_sb_gen_read(v->far->bdev[i - n], g, &held[i], why);
            if (gr == STM_EBADVERSION) return STM_EBADVERSION;
            if (gr == STM_ENOENT) continue;
            if (gr != STM_OK) {
                far_hidden |= UINT64_C(1) << (i - n);
                continue;
            }
        } else if (!bdev[i] || (v->unk & (UINT64_C(1) << i))) {
            continue;
        } else if (scans[i].valid && stm_load_le64(scans[i].ub.ub_gen) == g) {
            held[i] = scans[i].ub;
        } else {
            uint64_t newest = scans[i].valid
                              ? stm_load_le64(scans[i].ub.ub_gen) : 0;
            stm_status gr = stm_sb_gen_read(bdev[i], g, &held[i], why);
            if (gr == STM_EBADVERSION) {
                if (why) why->best_gen = newest;
                return STM_EBADVERSION;
            }
            if (gr == STM_ENOENT) continue;
            if (gr != STM_OK) {
                hidden |= UINT64_C(1) << i;
                continue;
            }
        }
        size_t gi = 0;
        while (gi < ngroups &&
               !sync_ub_counts_as(&held[i], &held[groups[gi].rep]))
            gi++;
        if (gi == ngroups) {
            groups[ngroups].rep = i;
            groups[ngroups].count = 0;
            ngroups++;
        }
        if (i < n) groups[gi].count++;
        gid[i] = gi;
    }
    for (size_t gi = 0; gi < ngroups; gi++) {
        size_t most = 0;
        for (size_t i = groups[gi].rep; i < n && most < groups[gi].count; i++) {
            if (gid[i] != gi) continue;
            size_t alike = 0;
            for (size_t j = i; j < n; j++)
                if (gid[j] == gi && sync_ub_shared_bytes_match(&held[i], &held[j]))
                    alike++;
            if (alike > most) {
                most = alike;
                groups[gi].rep = i;
            }
        }
    }
    v->ngroups = ngroups;
    v->hidden = hidden;
    v->far_hidden = far_hidden;
    return STM_OK;
}

/* Whether `by`, held at the gen of `ub`, shows `ub` for a final of a roster change
 * cut before a quorum held it: `by` is no final and carries another roster. (A claim
 * or a reservation short of its quorum is not cut by another roster's: counted so,
 * an acknowledged one was passed over once some of its holders were gone; test
 * claims_of_two_rosters_do_not_cut_each_other. Two finals of one gen no session
 * writes: should they stand there, neither cuts the other and the pick refuses.) */
static bool sync_ub_cuts(const stm_uberblock *by, const stm_uberblock *ub)
{
    return sync_ub_is_final(ub) && !sync_ub_is_final(by) &&
           sync_ub_rosters(by, ub) == 0;
}

/* OPEN-BUGS (ex), roster.tla CutFinal: whether a device read holds a content that
 * cuts `ub` (sync_ub_cuts: the other roster's claim, level or reservation;
 * sync_settle_tie has why that final was not acknowledged then). An open may have
 * put it on a quorum since, and the caller asks this only of a content short of its
 * quorum as read.
 *
 * Every pick asks it, whatever roster it picks. Only a tie set it aside,
 * and the two rosters' picks did not count the other content alike: the device a
 * remove leaves, read and not holding it, was an unknown vote to the new roster's
 * pick. So the old roster's took the final, the only one possible, and the new
 * one's the claim, the two a tie: each handed the open to the other, and no roster
 * answered (roster_cutrm_off_buggy.cfg; six devices, two crashes in a remove, two
 * gone). Asked only by the roster the other content carries, its pick passed the
 * final over and the final's own took it: two answers. Within one roster a final
 * gives way in a tie alone (sync_settle_tie): left out wherever a claim stands
 * beside it, more pools whose devices fail by turns were left without an answer. */
static bool sync_final_was_cut(const sync_gen_view *v, const stm_uberblock *ub)
{
    for (size_t i = 0; i < v->n + (v->far ? v->far->n : 0); i++)
        if (v->gid[i] != SIZE_MAX && sync_ub_cuts(&v->held[i], ub)) return true;
    return false;
}

/* Whether group k of a gen could have been acknowledged there (vote 166;
 * roster.tla MayAck, OwnRoster): by a quorum of the roster its uberblock
 * carries, counting its holders in that roster and, as high as any, that
 * roster's slots this pick cannot read: `unseen` (the hidden and the unknown,
 * a bit a slot), and of its slots that are none of the roster picked (REMOVED
 * here, or a later add's) those that are no device handed in (far) or whose
 * slot of the gen does not read there. Counted as unknown votes too where far
 * reads them, the device a remove leaves, which holds no claim of the old
 * roster, made that claim possible to the new roster's pick and to no other
 * (review ex r2 P2-1). Counted in the roster picked, a remove of a slot whose device
 * is missing that crashed with its final on one device read that final as
 * possibly acknowledged by the missing vote, which the final's roster no
 * longer holds: the old roster's pick took the final, the new roster's
 * the reservation, no pick carried its own roster, and the pool never
 * opened again (roster_dead_ownx_buggy.cfg). A roster that does not
 * decode counts as possible: the pick refuses rather than read past it.
 *
 * A final cut (sync_final_was_cut) only where what is read alone holds it on a
 * quorum: an open may have put it there since. A group no slot of this roster
 * holds is not this pick's (far's alone): so no more of them pass than there are
 * slots, and what the pick takes is a slot's. */
static bool sync_group_may_ack(const sync_gen_view *v, size_t k, uint64_t unseen)
{
    const stm_uberblock *rep = &v->held[v->groups[k].rep];
    uint16_t m = stm_load_le16(rep->ub_device_count);
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    memset(dev, 0, sizeof dev);
    if (v->groups[k].count == 0) return false;
    if (m == 0 || m > STM_POOL_DEVICES_MAX ||
        stm_pool_roster_decode(rep->ub_roster, m, dev) != STM_OK)
        return true;
    size_t live = 0, votes = 0, unread = 0;
    for (size_t j = 0; j < m; j++) {
        if (dev[j].state == STM_DEV_STATE_REMOVED) continue;
        live++;
        if (j < v->n && v->state[j] != STM_DEV_STATE_REMOVED &&
            dev[j].uuid[0] == v->own_dev[j].uuid[0] &&
            dev[j].uuid[1] == v->own_dev[j].uuid[1]) {
            if (v->gid[j] == k) votes++;
            else if (unseen & (UINT64_C(1) << j)) unread++;
            continue;
        }
        size_t f = 0, nfar = v->far ? v->far->n : 0;
        while (f < nfar && (v->far->uuid[f][0] != dev[j].uuid[0] ||
                            v->far->uuid[f][1] != dev[j].uuid[1]))
            f++;
        if (f == nfar || (v->far_hidden & (UINT64_C(1) << f))) unread++;
        else if (v->gid[v->n + f] == k) votes++;
    }
    const size_t quorum = live / 2u + 1u;
    if (votes >= quorum) return true;
    return votes + unread >= quorum && !sync_final_was_cut(v, rep);
}

/* Whether a content no device read holds at a gen could have been
 * acknowledged there (vote 208; quorum.tla UnseenPossible): the slots
 * hidden there and the unknown votes make a quorum of the roster picked. */
static bool sync_unseen_may_ack(uint64_t hidden, uint64_t unk, size_t quorum)
{
    size_t c = 0;
    for (uint64_t m = hidden | unk; m != 0; m &= m - 1u) c++;
    return c >= quorum;
}

/* Whether the slots unread where v stands may hold a quorum of a roster one change
 * away from the one picked, of `live` devices, and none of this one's (OPEN-BUGS (fc),
 * (fd)): half of an even number. With a device less that is a quorum, and with one more
 * it is beside the device added. (Of an odd number either quorum has one of this
 * roster's in it.)
 *
 * Of two devices, only where one is handed in that may be the one added: that the roster
 * does not name (one it names as removed holds nothing later) and that does not read
 * there, or whose identity does not read. One slot torn of a pair would refuse every open
 * otherwise (vote 213). So the pair answers over what it cannot tell from that: a remove
 * to the other device alone, whether or not a device was added since, whose slots of the
 * gens asked here were never written; and an add whose device was not handed in. */
static bool sync_unseen_by_change(const sync_gen_view *v, size_t live)
{
    size_t c = 0;
    for (uint64_t m = v->hidden | v->unk; m != 0; m &= m - 1u) c++;
    return live % 2u == 0 && c >= live / 2u &&
           (live > 2u || v->lost_new || (v->far_hidden & v->far_new) != 0);
}

/* v at gen g, and whether a content no device read holds could have been acknowledged
 * there: by a quorum of the roster picked, or, its pick going on below it, by one of a
 * roster one change away. Such a change's final, short of the quorum its own commit
 * needs of both rosters, a later open put on a quorum of the new one, and its claim of
 * the gen after on another: from that claim on the tree below is freed, and with those
 * slots damaged the old roster's pick saw a vote too few missing and took it
 * (roster_far_top_buggy.cfg, roster_less_top_buggy.cfg; tests
 * sync_multi_an_added_devices_damaged_slot_counts,
 * sync_multi_a_cut_removes_damaged_slots_count). So both gens are asked. One change is
 * enough: a commit makes one, and the gens between are asked too.
 *
 * No open within the tolerance of the roster picked is refused by it: half of an even
 * number of devices is more than they tolerate, and of an odd number it asks a quorum. */
static stm_status sync_unseen_at(sync_gen_view *v, stm_bdev *const bdev[],
                                 const sync_scan scans[], uint64_t g, size_t live,
                                 stm_sb_scan_refusal *why, bool *out)
{
    const size_t quorum = live / 2u + 1u;
    stm_status st = sync_groups_at(v, bdev, scans, g, why);
    if (st != STM_OK) return st;
    *out = sync_unseen_may_ack(v->hidden, v->unk, quorum);
    if (*out || g == UINT64_MAX || !sync_unseen_by_change(v, live)) return STM_OK;
    st = sync_groups_at(v, bdev, scans, g + 1u, why);
    if (st != STM_OK) return st;
    *out = sync_unseen_may_ack(v->hidden, v->unk, quorum) ||
           sync_unseen_by_change(v, live);
    return sync_groups_at(v, bdev, scans, g, why);
}

/* Whether the pool rests one gen below `gen`, where v stands and unread slots and
 * unknown votes make a quorum (OPEN-BUGS (fa), quorum.tla Rests): a quorum of the
 * roster picked holds, as read, a final of the gen below, and what is shown at `gen`
 * is no final and names that final's trees, or nothing is. Then so does what may have
 * been acknowledged at `gen` unseen: a final there follows a reservation a quorum
 * confirmed one below, where this quorum holds the final. A content of other trees is
 * a final one above `gen` or higher, on a quorum, of this roster or of one a change
 * made of it, that shows it or does not read there: not when nothing is shown there and
 * too few do not (sync_unseen_at, and what that cannot see). It holds
 * whichever roster the final carries: a pool at rest after a remove, the device removed
 * handed in without the final, has the roster before picked too, and that pick's
 * refusal refused the scan.
 *
 * Refused all the same, a pool of three with a disk gone and one slot torn a lap of
 * the ring ago opened not even read-only, and one of two with such a slot on each
 * never again, with nothing to lose. A claim or a reservation a quorum holds is no
 * rest: they read alike, and after a reservation a final may stand one above.
 *
 * v is left at another gen. */
static stm_status sync_rests(sync_gen_view *v, stm_bdev *const bdev[],
                             const sync_scan scans[], uint64_t gen,
                             size_t live, stm_sb_scan_refusal *why, bool *out)
{
    *out = false;
    const size_t quorum = live / 2u + 1u;
    const bool any = v->ngroups > 0;
    if (gen < 2u || gen == UINT64_MAX || v->ngroups > 1u) return STM_OK;
    stm_uberblock shown;
    if (any) {
        shown = v->held[v->groups[0].rep];
        if (sync_ub_is_final(&shown)) return STM_OK;
    }
    bool unseen = false;
    stm_status st = sync_unseen_at(v, bdev, scans, gen + 1u, live, why, &unseen);
    if (st != STM_OK || v->ngroups > 0 || unseen) return st;
    st = sync_groups_at(v, bdev, scans, gen - 1u, why);
    for (size_t k = 0; st == STM_OK && k < v->ngroups; k++) {
        stm_uberblock u = v->held[v->groups[k].rep];
        if (v->groups[k].count < quorum || !sync_ub_is_final(&u)) continue;
        u.ub_gen = stm_store_le64(gen);
        u.ub_txg = stm_store_le64(gen);
        *out = !any || sync_ub_same_trees(&u, &shown);
    }
    return st;
}

/* Whether the slots of a gen the pick cannot read decide what it takes
 * there (votes 210, 213; quorum.tla Unsure): more of them, hidden or
 * unknown, than the roster picked tolerates, and a group that could have
 * been acknowledged with the hidden ones counted and not without. Within
 * the tolerance such a group is a claim or a final a crash may have cut;
 * past it, an older claim whose tree a later claim freed, its other slots
 * written over since, counted as possible too, and the pick mounted it.
 *
 * Not on a roster that tolerates none (two devices): an open there reads
 * every device and takes a gen no more than one below any's newest, so its
 * claim lands on or above each one's newest and leaves no older claim
 * above a tree it frees. Asked there, one damaged slot refused every open
 * for good (quorum.tla MountNotStuckHidden, quorum_two.cfg). That holds
 * within one roster. A device of the two can hold what a roster of three
 * had acknowledged since, the two's final a cut remove left beside it, and
 * this pick then takes that final, its tree freed: the plain open refuses it
 * by the scan over its handles, and where no roster of three answers by that
 * roster's refusal (sync_poisons; roster_two.tla). */
static bool sync_unsure(const sync_gen_view *v, size_t live, size_t quorum)
{
    size_t c = 0;
    for (uint64_t m = v->hidden | v->unk; m != 0; m &= m - 1u) c++;
    if (live == quorum || c <= live - quorum) return false;
    for (size_t k = 0; k < v->ngroups; k++)
        if (sync_group_may_ack(v, k, v->hidden | v->unk) &&
            !sync_group_may_ack(v, k, v->unk))
            return true;
    return false;
}

/* OPEN-BUGS (ex), quorum.tla Tied: the group to mount of n (two or more) that
 * could each have been acknowledged at one gen, SIZE_MAX when nothing tells.
 *
 * A final is not it beside a claim, a level or a reservation: no quorum
 * acknowledged that final. The session that wrote the other there first did so
 * under an open that read a quorum and mounted no content of that gen, and one
 * a quorum had acknowledged was on a device it read, or could have been by
 * those it did not. The others are one group where they name one tree
 * (sync_ub_counts_as); two trees: nothing tells.
 *
 * Only a tie asks: a final alone in what the votes allow stands, also when a
 * dead open has put it on a quorum after the claim. Left out there, the open
 * went on from the older tree, its claim met the dead open's, and those two no
 * open can tell apart (sync_multi_a_final_a_dead_open_levelled_stands).
 *
 * Without this five devices that lost two after two crashes, each content on
 * one device and two votes unread, refused every open for good
 * (quorum_cut_ex5_off_buggy.cfg). */
static size_t sync_settle_tie(const sync_gen_view *v, const size_t tied[],
                              size_t n)
{
    size_t one = SIZE_MAX;
    for (size_t k = 0; k < n; k++) {
        if (sync_ub_is_final(&v->held[v->groups[tied[k]].rep])) continue;
        if (one != SIZE_MAX) return SIZE_MAX;
        one = tied[k];
    }
    return one;
}

/* The open's pick: the authoritative gen and the canonical uberblock of
 * devices bdev[0..n), whose roster states are state[], of roster `own`,
 * slots own_dev[0..n). A slot not REMOVED is an unknown vote when it has
 * no device or its device holds no identity it can read (missing); a
 * device it places holding no uberblock is a known vote of nothing (gen
 * 0). A device whose identity, or whose placed uberblock, names another
 * pool or device refuses STM_ECORRUPT; a newer build's identity record
 * STM_EBADVERSION.
 * *out_past, if not NULL: the refusal is a device more than one gen past
 * the gen taken. *out_note, if not NULL: what an open asks of the pick beside
 * the content. */
typedef struct {
    /* The live slots with no device or one it does not place. */
    uint64_t missing;
    /* The gen taken is above the one a quorum of the devices read reaches, and
     * only an unknown vote makes the content taken there possible. */
    bool     above;
    /* The gen taken is a final's a quorum holds, and what stands one above it, shown
     * or not, is a claim or a reservation of its trees (sync_rests). */
    bool     rests;
} sync_pick_note;

static stm_status sync_pick_canonical(size_t n, stm_bdev *const bdev[],
                                      const stm_device_state state[],
                                      const sync_roster *own,
                                      const stm_pool_device own_dev[],
                                      const sync_far *far,
                                      stm_sb_scan_refusal *why,
                                      bool *out_past,
                                      sync_pick_note *out_note,
                                      uint64_t *out_auth_gen,
                                      stm_uberblock *out_ub)
{
    if (out_past) *out_past = false;
    sync_pick_note note = { 0 };
    if (!own || !own_dev) return STM_EINVAL;
    /* P5-4b-i: iteration bound stays TOTAL device_count (REMOVED
     * slots still occupy their indices; skipped via NULL bdev).
     * Quorum denominator is LIVE count (REMOVED can't vote). */
    size_t live = 0;
    for (size_t i = 0; i < n; i++)
        if (state[i] != STM_DEV_STATE_REMOVED) live++;
    size_t quorum = live / 2u + 1u;

    /* Phase 1: scan every device's ring. Track valid UBs per device.
     * STM_ENOENT on a device means "blank / never used"; that device
     * drops out of quorum arithmetic. STM_EBADVERSION means "pool at
     * an incompatible format version" — fail fast. */
    sync_scan *scans = calloc(n, sizeof *scans);
    if (!scans) return STM_ENOMEM;
    size_t unknown = 0;         /* live devices whose scan refused */
    uint64_t unk = 0;           /* their slots */
    size_t blank = 0;           /* of them: no identity, no uberblock */
    /* One live device: its refusal is the pool's. Its generations are
     * contiguous (stm_sb_mount_scan_ex's one_device) only when it has
     * been the pool's only device: one a remove left alone may have
     * missed writes while the others were there. */
    bool one_live = live == 1u;
    bool one_device = n == 1u;
    for (size_t i = 0; i < n; i++) {
        stm_bdev *di = bdev[i];
        if (!di) {
            /* REMOVED: no vote. A FAULTED slot whose device is gone
             * (stm_pool_open admits one): an unknown vote, as a device
             * whose scan refused -- it may have confirmed a commit the
             * others did not, after a rejoin the roster read here does
             * not show (quorum.tla: each FAULTED device is unknown). */
            if (state[i] != STM_DEV_STATE_REMOVED) {
                unknown++;
                unk |= UINT64_C(1) << i;
                note.missing |= UINT64_C(1) << i;
            }
            continue;
        }
        if (state[i] != STM_DEV_STATE_REMOVED) {
            bool foreign = false;
            stm_status ist = sync_device_placed(di, own->pool_uuid,
                                                own_dev[i].uuid, &foreign);
            if (ist == STM_EBADVERSION || foreign) {
                /* A newer build's record, or a handle that is another
                 * pool's or device's: counted for neither. */
                free(scans);
                return ist;
            }
            if (ist != STM_OK) {
                /* Missing: a blank disk in the slot, a device that lost
                 * its labels, or one whose labels cannot be read. */
                unknown++;
                unk |= UINT64_C(1) << i;
                if (ist == STM_ENOENT) {
                    uint32_t bl = 0, bs = 0;
                    stm_sb_scan_refusal bw;
                    stm_uberblock bu;
                    if (stm_sb_mount_scan_ex(di, one_device, &bu, &bl, &bs,
                                             &bw) == STM_ENOENT)
                        blank++;
                }
                note.missing |= UINT64_C(1) << i;
                continue;
            }
        }
        uint32_t lbl = 0, slot = 0;
        /* A device of a multi-device pool refuses by its own scan's rule,
         * which is not the pool's (quorum decides) -- except at a newer
         * build's uberblock, which any device names. */
        stm_sb_scan_refusal dwhy;
        stm_sb_scan_refusal *dw = why && one_live ? why : &dwhy;
        stm_status sc = stm_sb_mount_scan_ex(di, one_device, &scans[i].ub,
                                             &lbl, &slot, dw);
        if (sc == STM_OK) {
            if (stm_load_le64(scans[i].ub.ub_pool_uuid[0]) != own->pool_uuid[0] ||
                stm_load_le64(scans[i].ub.ub_pool_uuid[1]) != own->pool_uuid[1] ||
                stm_load_le64(scans[i].ub.ub_device_uuid[0]) != own_dev[i].uuid[0] ||
                stm_load_le64(scans[i].ub.ub_device_uuid[1]) != own_dev[i].uuid[1]) {
                /* Its identity names this slot and its uberblocks another:
                 * counted for neither. The scan's own identity check
                 * refuses it first, there and in the plain open's
                 * PlainChecks scan; each backs the other
                 * (a_device_whose_uberblocks_name_another_slot_is_refused
                 * fails only without both). Over one live slot no scan
                 * runs, and this check stands alone
                 * (one_live_device_whose_uberblocks_name_another_slot_is_refused). */
                free(scans);
                return STM_ECORRUPT;
            }
            scans[i].valid = true;
        } else if (sc == STM_EBADVERSION) {
            if (why && dw == &dwhy) *why = dwhy;
            free(scans);
            return STM_EBADVERSION;
        } else if (one_live && (sc == STM_ERANGE ||
                                (sc == STM_ECORRUPT && dw->best_gen != 0))) {
            /* The pool's one device is smaller than it was, or one of its
             * uberblocks records another size than its layout. */
            free(scans);
            return sc;
        } else if (sc != STM_ENOENT) {
            unknown++;
            unk |= UINT64_C(1) << i;
        }
        /* STM_ENOENT: placed by its identity, a member that missed every
         * commit, a known vote of nothing. Any other refusal: an unknown
         * vote (below). */
    }

    /* Phase 2 (vote 166; quorum.tla Mount, TopGen): the gen to take. A
     * device whose scan refused, or a live slot with no device placed, is
     * an unknown vote: of a multi-device pool it may have confirmed writes
     * the others did not, so it counts as high as any. A quorum of the
     * devices read reaches vqg. The open takes the newest gen from there to
     * newest_max + 1 at which an uberblock held could have been
     * acknowledged (by a quorum of the roster it carries, as Phase 3 counts
     * it: sync_group_may_ack), or a content none of them holds could have
     * been (sync_unseen_at), vqg when none above it could. No
     * acknowledged final or claim lies above that gen, but a claim or a
     * reservation over a pool at rest (below): the devices that
     * confirmed one still hold it at its gen unless hidden or unknown, so it
     * would be possible there; and one above newest_max + 1 was written on a
     * quorum that had confirmed that gen before (a claim before a
     * reservation, that before its final), each of them hidden there or
     * unknown now, so the open stops at newest_max + 1 and Phase 3 refuses.
     * It cannot be so within the pool's tolerance. (Looked for no higher
     * than newest_max: a commit acknowledged on two devices of three, one
     * gone and the other's slot of it damaged, was passed over in silence;
     * quorum_above_buggy.cfg.) Below
     * the acknowledged gen the open goes only at rest, so its claim never
     * overwrites an acknowledged commit, only a claim or a reservation of the
     * tree it claims itself. Vote 153 refused while the unknown
     * votes could reach past vqg: one unknown vote at split gens refused
     * every open, read-only too (quorum_stall_buggy.cfg,
     * MountNotStuckUnknown).
     *
     * A device whose slot of a gen does not read shows a newest below that
     * gen, so vqg does not count it there. Looked for only as high as the
     * unknown votes reached, a commit acknowledged on two devices of three,
     * one slot of which was damaged since, was passed over: the open claimed
     * over it (OPEN-BUGS (ez); quorum_hidtop_buggy.cfg). And where a remove
     * was cut, the old roster's pick, a dead device its unknown vote, counted
     * the damaged slot for the final, and the new roster's, with no unknown
     * vote, did not look: no roster answered (review ex r3 P2-2).
     *
     * A roster of one live device looks above its newest only where a device
     * beside it shows a newer gen. Its own final a power loss tears whole
     * (sync_final_how), and no other device says whether it was acknowledged:
     * refused there, a pool of one would not open again. A newer gen beside it is
     * an add's. Of one that was cut: the pool of one went on, its claim at that gen freed
     * the add's tree, and that claim's slot damaged, the add's roster counted it
     * for its final while this one's pick answered the gen below: the open mounted
     * the freed tree (roster_one_own_buggy.cfg). Of one that was acknowledged, this
     * device's slot of its final damaged since, the disks read the same, so the two
     * refuse then as well.
     *
     * And above a final a quorum holds, the gen that may hide only its own trees
     * is passed over (sync_rests): an open that writes claims twice then
     * (stm_sync_open_ex).
     *
     * A content above vqg possible by an unknown vote alone opens read-only
     * (note.above; vote 163 Q1): writing, the claims climbed one device's
     * ring past every gen a quorum held while the vote stayed away, and once
     * it was read again the handle bound refused every open (quorum.tla
     * NewestNearAuth). One the damaged slots of devices read make possible
     * is written: the level puts it on a quorum, those slots written too but a
     * FAULTED device's, before the claim goes above it
     * (quorum_writes_nolevel_buggy.cfg:
     * claimed at once, a commit acknowledged later was passed over).
     *
     * Only gens from newest_max - 1 up can pass the handle bound below, so
     * at most three are read; a lower one refuses there either way. */
    size_t valid_count = 0;
    uint64_t newest_max = 0;
    for (size_t i = 0; i < n; i++) {
        if (!scans[i].valid) continue;
        valid_count++;
        uint64_t g = stm_load_le64(scans[i].ub.ub_gen);
        if (g > newest_max) newest_max = g;
    }
    size_t read = live - unknown;
    uint64_t vqg = compute_auth_gen(scans, n, quorum);
    uint64_t auth_gen = vqg;
    bool change = false;        /* auth_gen is taken for what no device read shows */
    stm_uberblock *held = NULL;
    sync_gen_view v = { .n = n, .own = own, .own_dev = own_dev,
                        .state = state, .unk = unk, .far = far };
    sync_far_unnamed(&v);
    /* (No device shows an uberblock: the pool committed nothing past its creation,
     * and answers below as one that is not there.) */
    if (read >= quorum && valid_count > 0) {
        held = calloc(n + (far ? far->n : 0), sizeof *held);
        if (!held) {
            free(scans);
            return STM_ENOMEM;
        }
        v.held = held;
        uint64_t floor = newest_max - 1u;
        const bool above = newest_max < UINT64_MAX &&
                           (live > 1 || (far && far->newest > newest_max));
        for (uint64_t g = newest_max + above; g > vqg && g >= floor; g--) {
            bool unseen = false;
            stm_status gs = sync_unseen_at(&v, bdev, scans, g, live, why, &unseen);
            if (gs != STM_OK) {
                free(held);
                free(scans);
                return gs;
            }
            bool poss = unseen;
            for (size_t k = 0; k < v.ngroups && !poss; k++)
                poss = sync_group_may_ack(&v, k, v.hidden | unk);
            if (live > 1 && unseen) {
                gs = sync_rests(&v, bdev, scans, g, live, why, &note.rests);
                if (gs != STM_OK) {
                    free(held);
                    free(scans);
                    return gs;
                }
                poss = !note.rests;
            }
            if (poss) {
                auth_gen = g;
                change   = unseen;
                break;
            }
        }
    }
    if (auth_gen == 0) {
        /* Not enough devices to form quorum. Distinguish:
         *   - No device had a valid UB -> STM_ENOENT (fresh pool),
         *     unless a device's ring could not be read: STM_EIO. */
        free(held);
        free(scans);
        /* Every unknown vote a blank disk: no pool here. */
        if (valid_count == 0) return unknown > blank ? STM_EIO : STM_ENOENT;
        return STM_EQUORUM;
    }

    /* R9 P0-1: bound durable_gen so the +1 (claim) and +2 (first
     * commit target post-claim) don't wrap. */
    if (auth_gen >= UINT64_MAX - 3) {
        free(held);
        free(scans);
        return STM_ERANGE;
    }

    /* No device is more than one gen past the gen a quorum of the roster
     * it was written under holds (quorum.tla NewestNearAuth: a gen is
     * written by a session whose open took the gen below it, the claim at
     * auth + 1, a commit's reservation at its auth + 1 and its final at
     * auth + 2 only once the reservation's quorum confirmed; an open that
     * leans on an unknown vote writes nothing). A device further past
     * auth_gen shows a roster other than this one moved the pool on (a
     * remove some devices took, after an add others did not: this roster's
     * pick, blind to it, takes a gen below a commit a quorum acknowledged,
     * and the claim would roll it back), or a rollback's or a fault's
     * ring. */
    for (size_t i = 0; i < n; i++) {
        if (!scans[i].valid) continue;
        uint64_t newest = stm_load_le64(scans[i].ub.ub_gen);
        if (newest > auth_gen && newest - auth_gen > 1) {
            if (out_past) *out_past = true;
            free(held);
            free(scans);
            return STM_EIO;
        }
    }

    /* Phase 3 (OPEN-BUGS (ah), (ej); quorum.tla Mount, TreeGen, RingPick):
     * the content to mount, read from the ring slots of auth_gen and, when
     * nothing there could have been acknowledged, of the gens below it.
     *
     * A device keeps one uberblock per generation, in that generation's
     * ring slot, so one that moved past a gen still holds its uberblock of
     * that gen where its newest does not show it. The holders at gen g:
     * each device read whose newest is g, and each moved past it whose
     * slot of g decodes as that generation (stm_sb_gen_read), grouped by
     * shared bytes: every byte of the uberblock but the per-device region
     * (ub_device_uuid, ub_device_id, ub_device_class, ub_device_role) and
     * ub_csum (sync_ub_shared_bytes_match), or by their trees where neither
     * is a final (sync_ub_counts_as, OPEN-BUGS (ex)). A device below g whose slot
     * decodes as it (any misread in its scan: copies read back zero, or one
     * settled beside unreadable ones) holds it too: a holder that confirmed
     * nothing can only add a group that could have been, never take one
     * away.
     *
     * Hidden: a device whose slot of g has a copy that does not settle or
     * settles torn and no copy decoding as g, wherever its newest sits:
     * past g, or below it, where a confirmed g torn on every copy leaves its
     * scan (OPEN-BUGS (ai)). (A device whose ring came round past auth_gen
     * has refused above: no newest is more than auth_gen + 1.) A slot of
     * which each copy, or STM_UB_UNWRITTEN_COPIES of them, settles blank or
     * as another lap did not take g, short of a fault on each of those (a
     * confirmed write replaces every copy, STM_UB_COPIES_REQUIRED), and
     * counts nothing. Counted hidden over one copy a power loss tore, a
     * device that confirmed nothing was the vote two contents of one gen
     * each lacked, and every open refused on a pool no disk of which had
     * failed (OPEN-BUGS (en); roster_cut_torn_buggy.cfg).
     *
     * A group could have been acknowledged at g when its holders in the
     * roster it carries, with that roster's slots this pick cannot read (the
     * hidden devices, the unknown votes, slots REMOVED here or beyond this
     * roster's), reach that roster's quorum (sync_group_may_ack). A device
     * that confirmed an acknowledged content at g still holds it there
     * unless hidden or unknown (or a fault hit every copy). A later write
     * of g is one of four. A claim or a commit of an open below g: no
     * open takes a gen below an acknowledged one, but one at rest. The first
     * claim of that one, over an acknowledged claim or reservation: of the same
     * trees, and so the same group (sync_ub_counts_as). The retry of the commit
     * that wrote it: stm_sync_commit writes a retried reservation's bytes
     * again, or nothing when the pool's slots changed between the attempts,
     * and an acknowledged final is not retried. The level of an open that
     * takes g (LevelLeans): it writes the one content that could have been
     * acknowledged at g, which is then the acknowledged one, and never over
     * every copy of it at once (stm_sb_ub_level_copies). A content no device
     * read holds could have been too when the hidden slots and the unknown
     * votes make a quorum (sync_unseen_may_ack, vote 208).
     *
     * At g: two groups that could have been and nothing that tells which
     * (sync_settle_tie, OPEN-BUGS (ex)), or an unseen content that could have
     * been, and the slots the pick cannot read could decide it: STM_EIO.
     * Weighing only the contents it saw, the pick mounted the one
     * orphan it could read, read-write, beside a claim acknowledged on
     * slots it could not (quorum_unseen_buggy.cfg, MountKeepsPublished).
     * So too when more slots there cannot be read than the pool tolerates
     * and a group could have been only by counting the hidden ones
     * (sync_unsure, vote 213; quorum_unsure_buggy.cfg, MountIntact), on a
     * pool that tolerates any.
     * One, or the one a tie settles on: it is canonical, its tree mounted and
     * the claim made one past
     * auth_gen, once a quorum holds it there by this open's own writes
     * (LevelLeans). None: nothing at g was acknowledged, and the pick reads
     * the gen below (vote 207). It took the largest group at auth_gen (the
     * lowest device index on a tie, of those carrying this roster first,
     * vote 164), whose tree need not be whole: an open that took auth_gen
     * leaves its claim above on one device, a later open that cannot read
     * that device takes a lower gen, and its claim, acknowledged, frees the
     * tree the stale claim names (#791 below frees every tree but the one
     * mounted) -- then the largest group at auth_gen is that stale claim
     * beside the later opens' one-device writes (a reservation's bytes are
     * a claim's of its tree only when the session allocated nothing
     * between them: it stamps the session's allocator statistics), and
     * the open mounted a freed tree, its claim making it the pool's
     * (quorum_free_buggy.cfg and roster.tla StepDown, MountIntact). An open
     * that levels leaves no such stale claim over one roster, so the step
     * down and vote 213's refusal guard pools written before it did
     * (quorum_stale.tla). The
     * tree taken below is re-stamped at auth_gen: the session stands at
     * auth_gen as before. The pick reads no lower than the ring holds
     * every device's slots (newest_max - STM_UB_SLOTS_PER_LABEL + 1): below
     * it a device's slot is a later lap's and its vote would read as none,
     * and the pick refuses rather than count it so.
     *
     * With every device read and every copy settled blank or valid,
     * nothing is hidden or unknown, a content is possible only where a
     * quorum holds it, and the newest acknowledged gen is one: the open
     * mounts (quorum.tla MountNotStuck). Dissenters are orphans the next
     * commit's writes leave behind (ARCH section 5.8). Reading only the
     * devices whose newest was auth_gen, the open refused while a minority
     * there disagreed, and on a pool of three devices a claim the next
     * reservation moved past, beside an orphan final kept by the device
     * that missed the claim, refused every open (quorum_ring_buggy.cfg). */
    uint64_t lowest = newest_max > STM_UB_SLOTS_PER_LABEL - 1u
                      ? newest_max - (STM_UB_SLOTS_PER_LABEL - 1u) : 1u;
    size_t canonical_idx = SIZE_MAX;
    uint64_t tree_gen = auth_gen;
    for (;;) {
        stm_status gs = sync_groups_at(&v, bdev, scans, tree_gen, why);
        if (gs != STM_OK) {
            free(held);
            free(scans);
            return gs;
        }
        size_t possible = 0, may[STM_POOL_DEVICES_MAX];
        for (size_t g = 0; g < v.ngroups; g++)
            if (sync_group_may_ack(&v, g, v.hidden | unk)) may[possible++] = g;
        if (possible > 1) {
            size_t one = sync_settle_tie(&v, may, possible);
            if (one != SIZE_MAX) {
                may[0]   = one;
                possible = 1;
            }
        }
        if (possible != 0) canonical_idx = v.groups[may[0]].rep;
        /* Phase 2 took a gen above vqg only where a content could have
         * been acknowledged; none here, it was another roster's
         * (sync_unseen_at), or the reads changed between (a
         * transient read error): refuse rather than step down from it.
         * One that shows here beside what may stand unseen is no answer
         * either (`change`): a claim of the roster picked, cut at the gen
         * of the other's final, is of the tree that other's claim freed
         * (roster_far_claim_buggy.cfg; test
         * sync_multi_a_claim_beside_an_unseen_change_is_refused). */
        if (possible > 1 || change ||
            sync_unseen_may_ack(v.hidden, unk, quorum) ||
            sync_unsure(&v, live, quorum) ||
            (possible == 0 && (tree_gen <= lowest || tree_gen > vqg))) {
            free(held);
            free(scans);
            return STM_EIO;
        }
        if (possible == 1) break;
        tree_gen--;
    }

    *out_ub = held[canonical_idx];
    if (tree_gen != auth_gen) {
        out_ub->ub_gen = stm_store_le64(auth_gen);
        out_ub->ub_txg = stm_store_le64(auth_gen);
    }
    *out_auth_gen = auth_gen;
    note.above = auth_gen > vqg &&
                 !sync_group_may_ack(&v, v.gid[canonical_idx], v.hidden);
    if (out_note) *out_note = note;
    free(held);
    free(scans);
    return STM_OK;
}

static bool sync_roster_listed(const sync_roster *list, size_t n,
                               const sync_roster *r)
{
    for (size_t i = 0; i < n; i++) {
        if (list[i].pool_uuid[0] == r->pool_uuid[0] &&
            list[i].pool_uuid[1] == r->pool_uuid[1] &&
            list[i].device_count == r->device_count &&
            list[i].roster_hash == r->roster_hash &&
            memcmp(list[i].roster, r->roster, sizeof r->roster) == 0)
            return true;
    }
    return false;
}

/* A decoded roster naming one device in two slots would hand one device
 * two votes; stm_pool_open refuses it too. */
static bool sync_roster_uuids_unique(const stm_pool_device dev[], size_t n)
{
    for (size_t i = 0; i < n; i++)
        for (size_t j = 0; j < i; j++)
            if (dev[i].uuid[0] == dev[j].uuid[0] &&
                dev[i].uuid[1] == dev[j].uuid[1])
                return false;
    return true;
}

/* A handle whose newest gen is more than one past `auth`. */
static bool sync_newest_past(const sync_scan best[], size_t ndevs,
                             uint64_t auth)
{
    for (size_t k = 0; k < ndevs; k++) {
        uint64_t newest = best[k].valid ? stm_load_le64(best[k].ub.ub_gen) : 0;
        if (newest > auth && newest - auth > 1) return true;
    }
    return false;
}

/* The devices p was opened beside, for its open's own scan, and in *far those
 * that scan would hand its picks. Not one that is a live slot of p by now, added
 * by a session on this pool handle: handed in twice, it refused every later open
 * on the handle (known by its handle too: a read of its identity can fail); nor
 * one that is another pool's by now. That one is not settled either: its session
 * may have lost a write the settle would forget. So whose it is is asked again
 * where it does not read at first; asked twice in vain, it is settled, for read
 * as it is it could show the scan what its medium lacks. No more of them than one scan
 * takes with the slots (a session may have added some). What refuses a scan (a
 * newer build's record) is the open's own scan's to refuse. Each is read as a
 * power loss leaves it (sync_read_the_medium). */
static size_t sync_beside_of_pool(const stm_pool *p,
                                  const stm_pool_device own_dev[], size_t n,
                                  stm_bdev *out[], sync_far *far)
{
    const uint64_t *pool_uuid = stm_pool_uuid(p);
    size_t nout = 0, slots = 0;
    memset(far, 0, sizeof *far);
    for (size_t j = 0; j < n; j++)
        if (own_dev[j].state != STM_DEV_STATE_REMOVED && own_dev[j].bdev) slots++;
    for (size_t i = 0; i < stm_pool_beside_count(p) &&
                       slots + nout < STM_POOL_DEVICES_MAX; i++) {
        stm_bdev *d = stm_pool_beside(p, i);
        bool ok = false, gone = false;
        uint64_t u[2] = { 0, 0 };
        for (int settled = 0; settled < 2 && !gone; settled++) {
            if (settled) stm_bdev_settle(d);
            stm_dev_identity id;
            ok = stm_sb_identity_read(d, &id) == STM_OK ||
                 (!settled && stm_sb_identity_read(d, &id) == STM_OK);
            if (ok) {
                u[0] = stm_load_le64(id.id_device_uuid[0]);
                u[1] = stm_load_le64(id.id_device_uuid[1]);
                gone = stm_load_le64(id.id_pool_uuid[0]) != pool_uuid[0] ||
                       stm_load_le64(id.id_pool_uuid[1]) != pool_uuid[1];
            }
            for (size_t j = 0; j < n && !gone; j++)
                gone = own_dev[j].state != STM_DEV_STATE_REMOVED &&
                       (own_dev[j].bdev == d ||
                        (ok && own_dev[j].uuid[0] == u[0] && own_dev[j].uuid[1] == u[1]));
        }
        if (gone) continue;
        out[nout++] = d;
        if (!ok) {
            far->unplaced = true;
            continue;
        }
        stm_uberblock ub;
        uint32_t lbl = 0, slot = 0;
        const stm_status st = stm_sb_mount_scan_ex(d, false, &ub, &lbl, &slot, NULL);
        if (st == STM_OK) sync_far_add(far, d, u, stm_load_le64(ub.ub_gen));
        else if (st == STM_ENOENT) sync_far_add(far, d, u, 0);
        else sync_far_lost(far, u);
    }
    return nout;
}

/* A handle's identity record, as the scan read it. */
typedef struct {
    bool     ok;                /* it decoded */
    uint64_t pool_uuid[2];
    uint64_t uuid[2];
} sync_ident;

/* Slot i of pool `pool_uuid`'s roster gets the handle whose identity
 * record names that pool and slot i's device (vote 165; never by its
 * uberblocks, specs/roster.tla PlaceByUb); a REMOVED slot, or one no
 * handle's identity names, gets none. */
static void sync_roster_map(const uint64_t pool_uuid[2],
                            const stm_pool_device dev[], size_t n,
                            stm_bdev *const devs[], const sync_ident ids[],
                            size_t ndevs, stm_bdev *map[],
                            stm_device_state state[])
{
    for (size_t i = 0; i < n; i++) {
        state[i] = dev[i].state;
        map[i] = NULL;
        if (dev[i].state == STM_DEV_STATE_REMOVED) continue;
        for (size_t k = 0; k < ndevs; k++) {
            if (ids[k].ok &&
                ids[k].pool_uuid[0] == pool_uuid[0] &&
                ids[k].pool_uuid[1] == pool_uuid[1] &&
                ids[k].uuid[0] == dev[i].uuid[0] &&
                ids[k].uuid[1] == dev[i].uuid[1]) {
                map[i] = devs[k];
                break;
            }
        }
    }
}

/* A roster the scan tries, and what its pick took or why it refused. */
typedef struct {
    sync_roster         r;
    stm_status          st;         /* the pick's status */
    bool                past;       /* its refusal: a device past its gen */
    bool                accepted;   /* its pick takes an uberblock carrying
                                     * a roster it picks as */
    uint64_t            auth;
    stm_sb_scan_refusal why;
    stm_uberblock       ub;
} sync_tried;

/* The scan's reads and its answers. */
typedef struct {
    stm_bdev *const     *devs;
    size_t               ndevs;
    sync_scan           *best;      /* each placed handle's newest uberblock */
    stm_status          *bst;
    sync_ident          *ids;       /* each handle's identity */
    stm_sb_scan_refusal *bwhy;
    sync_tried          *tried;
    size_t               ntried;
    size_t               ans[2u * STM_POOL_DEVICES_MAX];  /* tried[] indices */
    size_t               nans;
    uint64_t             amax;
    bool                 by_slots;  /* sync_name_by_slots: any slot from gen
                                     * amax - 1 up names the roster it carries */
    bool                 unsaid;    /* and no handle shows one of gen amax - 1 */
} sync_scan_work;

static void sync_scan_work_free(sync_scan_work *w)
{
    if (!w) return;
    free(w->tried);
    free(w->ids);
    free(w->bwhy);
    free(w->bst);
    free(w->best);
    free(w);
}

/* The index of the first of tried[ix[0..n)] whose uberblock shares
 * tried[ix[k]]'s bytes, so k when none before it does. */
static size_t sync_first_alike(const sync_scan_work *w, const size_t ix[],
                               size_t k)
{
    for (size_t j = 0; j < k; j++)
        if (sync_ub_shared_bytes_match(&w->tried[ix[j]].ub,
                                       &w->tried[ix[k]].ub))
            return j;
    return k;
}

/* The distinct uberblocks among tried[ix[0..n)]. */
static size_t sync_distinct(const sync_scan_work *w, const size_t ix[],
                            size_t n)
{
    size_t d = 0;
    for (size_t k = 0; k < n; k++)
        if (sync_first_alike(w, ix, k) == k) d++;
    return d;
}

/* sync_final_was_cut over every handle: whether one holds at gen g a content
 * that cuts `ub`. */
static stm_status sync_cut_by_a_handle(const sync_scan_work *w, uint64_t g,
                                       const stm_uberblock *ub, bool *out)
{
    *out = false;
    for (size_t k = 0; k < w->ndevs && !*out; k++) {
        if (!w->ids[k].ok) continue;
        stm_uberblock u;
        stm_status st = stm_sb_gen_read(w->devs[k], g, &u, NULL);
        if (st == STM_EBADVERSION) return st;
        *out = st == STM_OK && sync_ub_cuts(&u, ub);
    }
    return STM_OK;
}

/* Whether a quorum of the roster that the scan's answer `c`, of gen amax, carries is
 * known to have held it: as read, or because a handle holds a claim or a reservation of
 * that roster one gen above, which is written once a quorum confirmed amax. */
static stm_status sync_answer_stood(const sync_scan_work *w, const stm_uberblock *c,
                                    bool *out)
{
    *out = false;
    sync_roster r;
    sync_roster_of(c, &r);
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    memset(dev, 0, sizeof dev);
    if (stm_pool_roster_decode(r.roster, r.device_count, dev) != STM_OK)
        return STM_ECORRUPT;
    stm_bdev *map[STM_POOL_DEVICES_MAX];
    stm_device_state state[STM_POOL_DEVICES_MAX];
    sync_roster_map(r.pool_uuid, dev, r.device_count, w->devs, w->ids, w->ndevs, map,
                    state);
    size_t live = 0, holds = 0;
    for (size_t i = 0; i < r.device_count; i++)
        live += state[i] != STM_DEV_STATE_REMOVED;
    for (size_t k = 0; k < w->ndevs && !*out; k++) {
        if (!w->best[k].valid) continue;
        stm_uberblock u;
        stm_status st = stm_sb_gen_read(w->devs[k], w->amax + 1u, &u, NULL);
        if (st == STM_EBADVERSION) return st;
        *out = st == STM_OK && !sync_ub_is_final(&u) && sync_ub_picks_as(&u, &r, dev);
        bool slot = false;
        for (size_t i = 0; i < r.device_count && !slot; i++) slot = map[i] == w->devs[k];
        if (!slot) continue;
        st = stm_sb_gen_read(w->devs[k], w->amax, &u, NULL);
        if (st == STM_EBADVERSION) return st;
        holds += st == STM_OK && sync_ub_counts_as(&u, c);
    }
    *out = *out || holds >= live / 2u + 1u;
    return STM_OK;
}

/* What slots name beside the handles' newest (roster.tla NamedBySlots). Where the answer
 * `c` is a final no quorum is known to have held (sync_answer_stood), the pool may have
 * gone on under the roster before it: the change cut, that roster's claim acknowledged
 * at c's gen, the final's tree freed. What says whose the pool was is the reservation
 * under the final, on every device that took both, or what that roster wrote since. So
 * each roster a handle holds from gen amax - 1 up, in any slot, is tried as those the
 * newest carry are, and counts in sync_poisons. Where no handle shows an uberblock of
 * amax - 1, nothing says whose it was, and the scan refuses (unsaid; not at the pool's
 * first gen, which no change made). The pool's roster need be none of those tried: of
 * a pool of one whose add was cut, its own ring damaged, the pair alone was tried and
 * mounted the add's freed tree (roster_one_below_buggy.cfg). Within what the rosters
 * tolerate a handle shows one: a quorum of the roster before holds the reservation,
 * more devices than a roster one device from it can spare.
 *
 * By the newest a handle shows alone, a remove from three to two cut, the three's
 * claim acknowledged on the other two, one of them gone and the other's last slots
 * damaged, the three were not named, and the two mounted the final's freed tree
 * (roster_two_names_buggy.cfg); named and not tried, they did where the damaged device
 * had missed a remove before (roster_two_tried_buggy.cfg). Named by a slot that does not
 * read, of a handle whose newest carries the roster, a device away while the pool added
 * one and removed another held that against it, and every open refused
 * (roster_left_names_buggy.cfg). Named under a final its quorum holds, a pair closed after
 * its second remove refused for a slot nothing was written to, the disk of the first
 * handed in (roster_left_stood_buggy.cfg): each quorum of the roster before has a device
 * that holds that final, so none went on. */
static stm_status sync_name_by_slots(sync_scan_work *w, const stm_uberblock *c)
{
    w->by_slots = false;
    w->unsaid = false;
    if (!sync_ub_is_final(c)) return STM_OK;
    bool stood = false;
    const stm_status ss = sync_answer_stood(w, c, &stood);
    if (ss != STM_OK || stood) return ss;
    w->by_slots = true;
    w->unsaid = w->amax > 1u;
    for (size_t k = 0; k < w->ndevs; k++) {
        if (!w->best[k].valid) continue;
        for (uint64_t g = w->amax > 1u ? w->amax - 1u : w->amax; g <= w->amax + 1u; g++) {
            stm_uberblock u;
            const stm_status st = stm_sb_gen_read(w->devs[k], g, &u, NULL);
            if (st == STM_EBADVERSION) return st;
            if (st != STM_OK) continue;
            if (g < w->amax) w->unsaid = false;
            sync_roster r;
            sync_roster_of(&u, &r);
            bool seen = false;
            for (size_t j = 0; j < w->ntried && !seen; j++)
                seen = sync_roster_listed(&w->tried[j].r, 1, &r);
            if (seen) continue;
            if (w->ntried == 2u * STM_POOL_DEVICES_MAX) return STM_EIO;
            w->tried[w->ntried++].r = r;
        }
    }
    return STM_OK;
}

/* roster.tla Poisons, "acknamed" (vote 164): roster tried[y], whose pick
 * refused, refuses the scan when an uberblock carrying it other than the
 * answer `c` could have been acknowledged at gen amax or above, and it may be the
 * roster the pool had at amax - 1 or since: the newest a handle shows, of such a gen,
 * carries it, or a slot does or may (sync_name_by_slots).
 *
 * No handle is past amax + 1 here, so no device read shows a gen above it. A slot of a
 * gen that does not read (torn, unsettled) is an unknown vote at that gen,
 * and with the unknown votes such slots can hold a commit no device shows:
 * at amax + 2 too, and one above it left the same there (sync_pick_canonical,
 * Phase 2). Not for one live device: its pick refuses at a gen only where another
 * shows it, so at amax + 1 at most. The gen below does not
 * always say so: what the writer of such a commit confirmed there can be a final
 * cut before, which counts for nothing once some of its holders are gone (test
 * sync_multi_a_claim_made_on_a_cut_final_is_never_passed_over).
 *
 * Not a final short of its quorum as read where a handle holds a content of its
 * gen, of another roster, that is none (OPEN-BUGS (ex), sync_final_was_cut): a
 * remove of one of five whose final was cut, the five's claim cut over it, and
 * two gone left the five their answer and this refusal of it, for good
 * (roster_cutrm_five_poison_buggy.cfg). */
static stm_status sync_poisons(const sync_scan_work *w, size_t y,
                               uint64_t amax, const stm_uberblock *c,
                               bool *out)
{
    *out = false;
    const sync_tried *t = &w->tried[y];
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    memset(dev, 0, sizeof dev);
    if (stm_pool_roster_decode(t->r.roster, t->r.device_count, dev) != STM_OK)
        return STM_ECORRUPT;

    stm_bdev *map[STM_POOL_DEVICES_MAX];
    stm_device_state state[STM_POOL_DEVICES_MAX];
    sync_roster_map(t->r.pool_uuid, dev, t->r.device_count, w->devs, w->ids,
                    w->ndevs, map, state);
    size_t live = 0, unread = 0;
    for (size_t i = 0; i < t->r.device_count; i++) {
        if (state[i] == STM_DEV_STATE_REMOVED) continue;
        live++;
        if (!map[i]) unread++;
    }
    const uint64_t last = amax + 1u + (live > 1);
    bool named = false;
    for (size_t k = 0; k < w->ndevs && !named; k++) {
        if (!w->best[k].valid) continue;
        named = stm_load_le64(w->best[k].ub.ub_gen) + 1u >= amax &&
                sync_ub_picks_as(&w->best[k].ub, &t->r, dev);
        if (!w->by_slots) continue;
        for (uint64_t g = amax > 1u ? amax - 1u : amax; g <= amax + 1u && !named; g++) {
            stm_uberblock u;
            const stm_status gr = stm_sb_gen_read(w->devs[k], g, &u, NULL);
            if (gr == STM_EBADVERSION) return gr;
            named = gr == STM_OK && sync_ub_picks_as(&u, &t->r, dev);
        }
    }
    if (!named) return STM_OK;
    size_t quorum = live / 2u + 1u;
    if (unread >= quorum) {
        *out = true;
        return STM_OK;
    }

    stm_uberblock *held = calloc(STM_POOL_DEVICES_MAX, sizeof *held);
    if (!held) return STM_ENOMEM;
    stm_status st = STM_OK;
    for (uint64_t g = amax; g <= last && !*out; g++) {
        size_t rep[STM_POOL_DEVICES_MAX], count[STM_POOL_DEVICES_MAX];
        size_t ngroups = 0, nheld = 0, hidden = 0;
        for (size_t i = 0; i < t->r.device_count; i++) {
            if (state[i] == STM_DEV_STATE_REMOVED || !map[i]) continue;
            stm_status gr = stm_sb_gen_read(map[i], g, &held[nheld], NULL);
            if (gr == STM_EBADVERSION) {
                st = STM_EBADVERSION;
                goto done;
            }
            if (gr == STM_ENOENT) continue;
            if (gr != STM_OK) {
                hidden++;
                continue;
            }
            size_t gi = 0;
            while (gi < ngroups &&
                   !sync_ub_counts_as(&held[nheld], &held[rep[gi]]))
                gi++;
            if (gi == ngroups) {
                rep[ngroups] = nheld;
                count[ngroups++] = 0;
            }
            count[gi]++;
            nheld++;
        }
        if (unread + hidden >= quorum) *out = true;
        for (size_t gi = 0; gi < ngroups && !*out; gi++) {
            const stm_uberblock *u = &held[rep[gi]];
            if (g == amax && sync_ub_counts_as(u, c)) continue;
            if (!sync_ub_picks_as(u, &t->r, dev)) continue;
            if (count[gi] + unread + hidden < quorum) continue;
            if (count[gi] < quorum) {
                bool cut = false;
                st = sync_cut_by_a_handle(w, g, u, &cut);
                if (st != STM_OK) goto done;
                if (cut) continue;
            }
            *out = true;
        }
    }
done:
    free(held);
    return st;
}

/* An open that writes over what it read must have read what a power loss leaves
 * (specs/ubcopies.tla, OpenReadsMedium). A FAULTED device too: the pick reads
 * it. Nothing for a handle its opener settled and wrote nothing through. */
static void sync_read_the_medium(stm_bdev *const dev[], size_t n)
{
    for (size_t i = 0; i < n; i++) stm_bdev_settle(dev[i]);
}

/* The picks of the rosters tried from index `from` on, and of what those take. */
static stm_status sync_try_rosters(sync_scan_work *w, size_t from,
                                   stm_sb_scan_refusal *why)
{
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    stm_bdev *map[STM_POOL_DEVICES_MAX];
    stm_device_state state[STM_POOL_DEVICES_MAX];
    for (size_t c = from; c < w->ntried; c++) {
        sync_tried *t = &w->tried[c];
        memset(dev, 0, sizeof dev);
        if (stm_pool_roster_decode(t->r.roster, t->r.device_count, dev) !=
                STM_OK ||
            !sync_roster_uuids_unique(dev, t->r.device_count)) {
            return STM_ECORRUPT;
        }
        sync_roster_map(t->r.pool_uuid, dev, t->r.device_count, w->devs, w->ids,
                        w->ndevs, map, state);
        sync_far far = { 0 };
        for (size_t k = 0; k < w->ndevs; k++) {
            bool slot = false;
            for (size_t i = 0; i < t->r.device_count && !slot; i++)
                slot = map[i] == w->devs[k];
            if (!w->ids[k].ok) far.unplaced |= w->bst[k] != STM_ENOENT;
            if (slot || !w->ids[k].ok ||
                w->ids[k].pool_uuid[0] != t->r.pool_uuid[0] ||
                w->ids[k].pool_uuid[1] != t->r.pool_uuid[1])
                continue;
            if (!w->best[k].valid && w->bst[k] != STM_ENOENT) {
                sync_far_lost(&far, w->ids[k].uuid);
                continue;
            }
            sync_far_add(&far, w->devs[k], w->ids[k].uuid,
                         w->best[k].valid ? stm_load_le64(w->best[k].ub.ub_gen) : 0);
        }
        t->st = sync_pick_canonical(t->r.device_count, map, state, &t->r, dev,
                                    &far, &t->why, &t->past, NULL,
                                    &t->auth, &t->ub);
        if (t->st == STM_EIO || t->st == STM_EQUORUM || t->st == STM_ENOENT)
            continue;
        if (t->st != STM_OK) {
            if (why) *why = t->why;
            return t->st;
        }
        if (sync_ub_picks_as(&t->ub, &t->r, dev)) {
            t->accepted = true;
            continue;
        }
        sync_roster r;
        sync_roster_of(&t->ub, &r);
        bool seen = false;
        for (size_t j = 0; j < w->ntried && !seen; j++)
            seen = sync_roster_listed(&w->tried[j].r, 1, &r);
        if (seen) continue;
        if (w->ntried == 2u * STM_POOL_DEVICES_MAX) return STM_EIO;
        w->tried[w->ntried++].r = r;
    }
    return STM_OK;
}

/* OPEN-BUGS (s), (aq), (as), vote 164 (specs/roster.tla Answer). Each
 * roster tried is a pool the open could be handed: those the handles'
 * newest uberblocks carry, newest first, then each one a pick takes
 * carries, then those slots name (sync_name_by_slots). One is accepted when the uberblock its pick takes carries it,
 * or a roster it picks as (sync_ub_picks_as: those give one pick, so one
 * of them is tried for all). The answer is the newest accepted: a write of
 * gen g comes from a session whose authoritative gen was g - 1 (a claim, a
 * reservation) or g - 2 with the reservation at g - 1 confirmed by a
 * quorum (a final), so the roster a quorum acknowledged a commit under
 * last is one whose pick lands at least as high (quorum.tla
 * NewestNearAuth, per roster). Of the uberblocks accepted at that gen,
 * one answers; two: STM_EIO. Each could have been acknowledged in its
 * roster at the gen its pick read it at (a pick takes no other, vote 207),
 * so whether the final of an add or a remove some devices hold was
 * acknowledged no device handed in shows. (When a pick could take an
 * uberblock nothing could have acknowledged, the one that could answered,
 * and of two that could not either did: refusing every tie then wedged
 * the pool, roster_strict_tie_buggy.cfg; the step-down took that choice
 * away, OPEN-BUGS (ej) review F1.) A handle more than one gen past the
 * answer shows a write no roster read takes: STM_EIO.
 *
 * A roster whose pick refuses (a device read is past it, two of its
 * uberblocks could have been acknowledged, fewer than a quorum read)
 * refuses the scan, with its pick's status, only when it could hold a
 * commit at the answer's gen or above: an uberblock carrying it other than
 * the answer could have been acknowledged there (its unknown votes alone a
 * quorum, or held by devices read, with the unknown votes, reaching its
 * quorum), and it may be the roster the pool had at that gen less one or
 * since (sync_poisons). Ignoring every refusal lost an acknowledged
 * commit before the own-roster rule and the settled tie
 * (roster_nopoison_buggy.cfg sets OwnRoster and SettleTies FALSE); with
 * them it mounts a freed tree on a pool of two
 * whose slots of the newest gens do not read (roster_two_nopoison_buggy.cfg,
 * sync_unsure). Refusing on any, the scan refused every open
 * of a pool that removed a device while another was absent (OPEN-BUGS
 * (as); test: scan_roster_reads_a_remove_without_a_device);
 * the handle condition answers a pool of five devices or more whose
 * absent devices alone could be a quorum of an older roster, argued by
 * hand (no TLC bound reaches it). None accepted: the first roster's
 * refusal in the order tried, else STM_EIO when a device was past one,
 * else STM_ECORRUPT. A refusal no roster's pick makes alike (a newer
 * build's uberblock, a device smaller than its layout, a roster that does
 * not decode, the gen clamp) refuses the scan as it comes. */
static stm_status sync_scan_run(stm_bdev *const devs[], size_t ndevs,
                                stm_sb_scan_refusal *why,
                                sync_scan_work **out_w)
{
    *out_w = NULL;
    if (why) memset(why, 0, sizeof *why);
    if (!devs || ndevs == 0 || ndevs > STM_POOL_DEVICES_MAX)
        return STM_EINVAL;
    for (size_t k = 0; k < ndevs; k++)
        if (!devs[k]) return STM_EINVAL;
    stm_status ci = stm_crypto_init();
    if (ci != STM_OK) return ci;

    const size_t cap = 2u * STM_POOL_DEVICES_MAX;
    sync_scan_work *w = calloc(1, sizeof *w);
    if (!w) return STM_ENOMEM;
    w->devs = devs;
    w->ndevs = ndevs;
    w->best = calloc(ndevs, sizeof *w->best);
    w->bst = calloc(ndevs, sizeof *w->bst);
    w->bwhy = calloc(ndevs, sizeof *w->bwhy);
    w->ids = calloc(ndevs, sizeof *w->ids);
    w->tried = calloc(cap, sizeof *w->tried);
    stm_status st = STM_OK;
    if (!w->best || !w->bst || !w->bwhy || !w->ids || !w->tried) {
        st = STM_ENOMEM;
        goto fail;
    }

    for (size_t k = 0; k < ndevs; k++) {
        uint32_t lbl = 0, slot = 0;
        w->bst[k] = stm_sb_mount_scan_ex(devs[k], false, &w->best[k].ub, &lbl,
                                         &slot, &w->bwhy[k]);
        if (w->bst[k] == STM_EBADVERSION) {
            if (why) *why = w->bwhy[k];
            st = STM_EBADVERSION;
            goto fail;
        }
        w->best[k].valid = w->bst[k] == STM_OK;
    }
    /* Only a handle that kept its identity kept its history (vote 165):
     * the uberblocks of one without it, or whose labels cannot be read,
     * count for nothing, and it names no roster (specs/roster.tla, ScanH,
     * Named0). Its status is its identity's. Uberblocks naming another
     * pool or device than its identity count for neither (STM_ECORRUPT). */
    for (size_t k = 0; k < ndevs; k++) {
        stm_dev_identity id;
        stm_status is = stm_sb_identity_read(devs[k], &id);
        if (is == STM_EBADVERSION) {
            st = STM_EBADVERSION;
            goto fail;
        }
        if (is != STM_OK) {
            /* Uberblocks and no identity: not a blank device, but none the
             * scan can place (STM_ECORRUPT). */
            if (w->bst[k] == STM_OK)
                w->bst[k] = is == STM_ENOENT ? STM_ECORRUPT : is;
            else if (w->bst[k] == STM_ENOENT)
                w->bst[k] = is;
            w->best[k].valid = false;
            continue;
        }
        sync_ident *ik = &w->ids[k];
        ik->ok = true;
        ik->pool_uuid[0] = stm_load_le64(id.id_pool_uuid[0]);
        ik->pool_uuid[1] = stm_load_le64(id.id_pool_uuid[1]);
        ik->uuid[0] = stm_load_le64(id.id_device_uuid[0]);
        ik->uuid[1] = stm_load_le64(id.id_device_uuid[1]);
        const stm_uberblock *u = &w->best[k].ub;
        if (w->best[k].valid &&
            (stm_load_le64(u->ub_pool_uuid[0]) != ik->pool_uuid[0] ||
             stm_load_le64(u->ub_pool_uuid[1]) != ik->pool_uuid[1] ||
             stm_load_le64(u->ub_device_uuid[0]) != ik->uuid[0] ||
             stm_load_le64(u->ub_device_uuid[1]) != ik->uuid[1])) {
            st = STM_ECORRUPT;
            goto fail;
        }
    }
    /* The handles are one pool's, each device once. */
    for (size_t k = 0; k < ndevs; k++) {
        for (size_t j = 0; w->ids[k].ok && j < k; j++) {
            if (!w->ids[j].ok) continue;
            const sync_ident *a = &w->ids[k], *b = &w->ids[j];
            if (a->pool_uuid[0] != b->pool_uuid[0] ||
                a->pool_uuid[1] != b->pool_uuid[1] ||
                (a->uuid[0] == b->uuid[0] && a->uuid[1] == b->uuid[1])) {
                st = STM_EINVAL;
                goto fail;
            }
        }
    }

    /* The rosters the handles' newest uberblocks name, newest first. */
    sync_roster *names = calloc(cap, sizeof *names);
    if (!names) {
        st = STM_ENOMEM;
        goto fail;
    }
    size_t nnames = 0;
    bool listed[STM_POOL_DEVICES_MAX] = { false };
    for (;;) {
        size_t next = SIZE_MAX;
        for (size_t k = 0; k < ndevs; k++) {
            if (!w->best[k].valid || listed[k]) continue;
            if (next == SIZE_MAX ||
                stm_load_le64(w->best[k].ub.ub_gen) >
                    stm_load_le64(w->best[next].ub.ub_gen))
                next = k;
        }
        if (next == SIZE_MAX) break;
        listed[next] = true;
        sync_roster r;
        sync_roster_of(&w->best[next].ub, &r);
        if (!sync_roster_listed(names, nnames, &r)) names[nnames++] = r;
    }
    for (size_t c = 0; c < nnames; c++) w->tried[c].r = names[c];
    w->ntried = nnames;
    free(names);
    if (w->ntried == 0) {
        st = STM_ENOENT;
        for (size_t k = 0; k < ndevs; k++) {
            if (w->bst[k] == STM_ENOENT) continue;
            if (why) *why = w->bwhy[k];
            st = w->bst[k];
            break;
        }
        goto fail;
    }

    st = sync_try_rosters(w, 0, why);
    if (st != STM_OK) goto fail;
    bool any_accepted = false;
    for (size_t c = 0; c < w->ntried; c++) any_accepted |= w->tried[c].accepted;
    if (!any_accepted) {
        bool past = false;
        for (size_t c = 0; c < w->ntried; c++) {
            const sync_tried *t = &w->tried[c];
            if (t->st == STM_OK) continue;
            if (t->past) {
                past = true;
                continue;
            }
            if (why) *why = t->why;
            st = t->st;
            goto fail;
        }
        st = past ? STM_EIO : STM_ECORRUPT;
        goto fail;
    }

    /* The newest accepted, and which of them answer: again while the slots under
     * that answer name rosters not tried yet. */
    size_t top[2u * STM_POOL_DEVICES_MAX], ntop = 0;
again:
    w->amax = 0;
    ntop = 0;
    for (size_t c = 0; c < w->ntried; c++)
        if (w->tried[c].accepted && w->tried[c].auth > w->amax)
            w->amax = w->tried[c].auth;
    for (size_t c = 0; c < w->ntried; c++) {
        if (!w->tried[c].accepted || w->tried[c].auth != w->amax) continue;
        top[ntop++] = c;
    }
    const size_t *pick = top;
    size_t npick = ntop;
    if (sync_distinct(w, top, ntop) > 1) {
        st = STM_EIO;
        goto fail;
    }
    if (sync_newest_past(w->best, ndevs, w->amax)) {
        st = STM_EIO;
        goto fail;
    }
    const size_t was = w->ntried;
    st = sync_name_by_slots(w, &w->tried[top[0]].ub);
    if (st == STM_OK && w->ntried > was) {
        st = sync_try_rosters(w, was, why);
        if (st == STM_OK) goto again;
    }
    if (st == STM_OK && w->unsaid) st = STM_EIO;
    if (st != STM_OK) goto fail;
    for (size_t y = 0; y < w->ntried; y++) {
        if (w->tried[y].st == STM_OK) continue;
        for (size_t k = 0; k < npick; k++) {
            bool poisoned = false;
            st = sync_poisons(w, y, w->amax, &w->tried[pick[k]].ub, &poisoned);
            if (st != STM_OK) goto fail;
            if (poisoned) {
                if (why) *why = w->tried[y].why;
                st = w->tried[y].st;
                goto fail;
            }
        }
    }
    for (size_t k = 0; k < npick; k++) w->ans[k] = pick[k];
    w->nans = npick;
    *out_w = w;
    return STM_OK;

fail:
    sync_scan_work_free(w);
    return st;
}

stm_status stm_sync_scan_roster(stm_bdev *const devs[], size_t ndevs,
                                stm_sb_scan_refusal *why,
                                stm_pool_open_opts *out,
                                uint64_t *out_auth_gen)
{
    if (why) memset(why, 0, sizeof *why);
    if (!out) return STM_EINVAL;
    if (devs && ndevs <= STM_POOL_DEVICES_MAX) sync_read_the_medium(devs, ndevs);
    sync_scan_work *w = NULL;
    stm_status st = sync_scan_run(devs, ndevs, why, &w);
    if (st != STM_OK) return st;

    /* The pool the answer's uberblock carries (the roster tried may
     * differ from it in states other than REMOVED). */
    const sync_tried *t = &w->tried[w->ans[0]];
    sync_roster r;
    sync_roster_of(&t->ub, &r);
    memset(out, 0, sizeof *out);
    out->pool_uuid[0] = r.pool_uuid[0];
    out->pool_uuid[1] = r.pool_uuid[1];
    out->device_count = r.device_count;
    st = stm_pool_roster_decode(r.roster, r.device_count, out->devices);
    if (st == STM_OK) {
        stm_bdev *map[STM_POOL_DEVICES_MAX];
        stm_device_state state[STM_POOL_DEVICES_MAX];
        sync_roster_map(out->pool_uuid, out->devices, out->device_count, devs,
                        w->ids, ndevs, map, state);
        /* A live slot no handle matches is presented FAULTED, which
         * stm_pool_open admits without a device and the open reads as the
         * roster the answer carries (sync_pool_is_ub_roster; OPEN-BUGS
         * (an)): an ONLINE slot with no device it refuses. */
        for (size_t i = 0; i < out->device_count; i++) {
            out->devices[i].bdev = map[i];
            if (!map[i] && out->devices[i].state != STM_DEV_STATE_REMOVED)
                out->devices[i].state = STM_DEV_STATE_FAULTED;
        }
        for (size_t k = 0; k < ndevs; k++) {
            bool slot = false;
            for (size_t i = 0; i < out->device_count && !slot; i++)
                slot = map[i] == devs[k];
            if (!slot && w->ids[k].ok)
                out->beside[out->beside_count++] = devs[k];
        }
        if (out_auth_gen) *out_auth_gen = t->auth;
    }
    sync_scan_work_free(w);
    return st;
}

stm_status stm_sync_open(stm_pool *p, stm_alloc *a,
                          const stm_hybrid_keys *wk,
                          struct stm_janus_client *janus,
                          const stm_corvus_mount_cfg *corvus,
                          stm_sync **out_sync)
{
    return stm_sync_open_ex(p, a, wk, janus, corvus, NULL, out_sync);
}

/* The pool's roster is the one `ub` carries, but for live slots the caller
 * found without a device and presents FAULTED (stm_pool_open admits no
 * other live slot without one; stm_sync_scan_roster's answer presents
 * them so): a pool whose device vanished while ONLINE opened under no
 * roster at all (OPEN-BUGS (an)). A state change is no roster change
 * (sync_change_of); the claim, if any, records it. */
static bool sync_pool_is_ub_roster(const stm_uberblock *ub, stm_pool *p)
{
    if (stm_load_le64(ub->ub_roster_hash) == stm_pool_roster_hash(p))
        return true;
    uint16_t m = stm_load_le16(ub->ub_device_count);
    if (m == 0 || m > STM_POOL_DEVICES_MAX || m != stm_pool_device_count(p))
        return false;
    stm_pool_device dev[STM_POOL_DEVICES_MAX];
    memset(dev, 0, sizeof dev);
    if (stm_pool_roster_decode(ub->ub_roster, m, dev) != STM_OK) return false;
    for (uint16_t i = 0; i < m; i++) {
        const stm_pool_device *cur = stm_pool_device_info(p, i);
        if (!cur || cur->uuid[0] != dev[i].uuid[0] ||
            cur->uuid[1] != dev[i].uuid[1] ||
            cur->size_bytes != dev[i].size_bytes ||
            cur->role != dev[i].role || cur->class_ != dev[i].class_)
            return false;
        if (cur->state == dev[i].state) continue;
        if (cur->state != STM_DEV_STATE_FAULTED || cur->bdev ||
            dev[i].state == STM_DEV_STATE_REMOVED)
            return false;
    }
    return true;
}

/* The content index as the mount's check of all records asks it
 * (stm_extent_others_fn): each replica of each chunk is a run of blocks. */
typedef struct {
    stm_extent_run_fn name;
    void             *to;
    stm_status        err;
} sync_chunk_names;

static bool sync_name_chunk(const stm_cas_record *r, void *ctx)
{
    sync_chunk_names *c = ctx;
    for (uint8_t i = 0; c->err == STM_OK && i < r->n_replicas; i++)
        c->err = c->name(c->to, r->paddrs[i], r->length, r->content_hash);
    return c->err == STM_OK;
}

static stm_status sync_name_chunks(void *cas_idx, stm_extent_run_fn name, void *to)
{
    sync_chunk_names c = { .name = name, .to = to, .err = STM_OK };
    const stm_status s = stm_cas_iter(cas_idx, sync_name_chunk, &c);
    return s != STM_OK ? s : c.err;
}

/* The devices whose blocks belong to one write each, for the same check. An evacuation
 * frees what it has copied and rewrites no record, and writes go on to the device
 * meanwhile: on one that is being emptied, or has left, two records may name a block.
 * The allocator of a FAULTED one is in no commit, so after a mount it may give out what
 * records name. A device in any other state is written and committed as an ONLINE one. */
static uint64_t sync_devices_asked(const stm_pool *p)
{
    _Static_assert(STM_POOL_DEVICES_MAX <= 64u, "a bit for each device");
    uint64_t asked = 0;
    for (uint16_t i = 0; i < STM_POOL_DEVICES_MAX; i++) {
        const stm_pool_device *d = stm_pool_device_info(p, i);
        if (d && d->state != STM_DEV_STATE_EVACUATING && d->state != STM_DEV_STATE_REMOVED &&
            d->state != STM_DEV_STATE_FAULTED)
            asked |= UINT64_C(1) << i;
    }
    return asked;
}

/* A run of the tree that is to go live, on a device that is asked. */
typedef struct {
    uint64_t paddr, gen;
    uint32_t nblocks;
} sync_view_run;

typedef struct {
    const stm_sync *s;
    uint64_t        asked;          /* the devices */
    sync_view_run  *v;
    size_t          n, cap;
    uint64_t        of, died;       /* the snapshot's dataset, and its capture */
    bool            instead;        /* a rollback takes the entries away that it has since */
} sync_view;

static stm_status sync_view_keep(sync_view *c, uint64_t paddr, uint64_t gen, uint32_t nblocks)
{
    if (c->n == c->cap) {
        const size_t cap = c->cap ? c->cap * 2u : 1024u;
        sync_view_run *v = cap > SIZE_MAX / sizeof *v ? NULL : realloc(c->v, cap * sizeof *v);
        if (!v) return STM_ENOMEM;
        c->v = v;
        c->cap = cap;
    }
    c->v[c->n++] = (sync_view_run){ .paddr = paddr, .gen = gen, .nblocks = nblocks };
    return STM_OK;
}

/* (stm_extent_held_fn) A write takes its run as one entry of the allocator, so a shorter one
 * at its first block is another write's, and the rest of the run is anybody's. */
static stm_status sync_view_held(void *ctx, const stm_extent_record *r, uint32_t nblocks)
{
    sync_view *c = ctx;
    if (r->kind == STM_EXTENT_KIND_COLD) {
        stm_cas_record chunk;
        const stm_status st = stm_cas_lookup(c->s->cas_idx, r->content_hash, &chunk);
        return st == STM_ENOENT || (st == STM_OK && chunk.refcount == 0) ? STM_ECORRUPT : st;
    }
    stm_status st = STM_OK;
    for (uint8_t i = 0; st == STM_OK && i < r->n_replicas; i++) {
        const uint16_t dev = stm_paddr_device(r->paddrs[i]);
        if (dev < 64u && (c->asked >> dev & 1u) == 0) continue;
        stm_alloc *a = stm_sync_alloc(c->s, dev);
        uint64_t len = 0;
        uint32_t rc = 0;
        if (!a) continue;
        st = stm_alloc_lookup(a, r->paddrs[i], &len, &rc);
        if (st == STM_ENOENT || (st == STM_OK && (rc == 0 || len < nblocks))) st = STM_ECORRUPT;
        if (st == STM_OK) st = sync_view_keep(c, r->paddrs[i], r->gen, nblocks);
    }
    return st;
}

static int sync_view_by_block(const void *x, const void *y)
{
    const sync_view_run *a = x, *b = y;
    return a->paddr < b->paddr ? -1 : a->paddr > b->paddr;
}

/* (stm_snapshot_listed_fn) An entry frees its block one day. One on a block of the tree is
 * sound only as the word of the last live record of that write (a drop beside another makes none,
 * sync_drop_paddr_locked), gone since the capture: so of the snapshot's own dataset, not from
 * before it, and with the generation that every record of the write has (a reflink keeps it).
 * Records that begin at one block are of one write by now. */
static stm_status sync_view_listed(void *ctx, uint64_t dataset_id, uint64_t paddr,
                                   uint64_t born, uint64_t died)
{
    const sync_view *c = ctx;
    const bool since = dataset_id == c->of && died >= c->died;
    if (since && c->instead) return STM_OK;
    size_t lo = 0, hi = c->n;                   /* the first that begins behind it */
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2u;
        if (c->v[mid].paddr <= paddr) lo = mid + 1u;
        else hi = mid;
    }
    if (lo == 0 || paddr - c->v[lo - 1u].paddr >= c->v[lo - 1u].nblocks) return STM_OK;
    return since && c->v[lo - 1u].gen == born ? STM_OK : STM_ECORRUPT;
}

stm_status stm_sync_may_go_live(stm_sync *s, const stm_snapshot_entry *snap, bool instead)
{
    if (!s || !snap || snap->dataset_id == 0) return STM_EINVAL;
    stm_pool_lock_shared(s->pool);
    sync_view view = { .s = s, .asked = sync_devices_asked(s->pool),
                       .of = snap->dataset_id, .died = snap->extent_txg,
                       .instead = instead };
    stm_pool_unlock_shared(s->pool);
    stm_status st = stm_extent_index_validate_with(
            s->extent_idx, view.asked, sync_name_chunks, s->cas_idx,
            instead ? snap->dataset_id : 0u,
            snap->dataset_id, snap->tree_root_paddr, snap->root_gen, snap->root_csum,
            sync_view_held, &view);
    if (st == STM_OK && view.n != 0) {
        qsort(view.v, view.n, sizeof *view.v, sync_view_by_block);
        st = stm_snapshot_index_each_block(s->snap_idx, sync_view_listed, &view);
    }
    free(view.v);
    return st;
}

/* stm_sync_open_ex, and with `dead` stm_sync_open_dead up to its claim:
 * the slots of `dead` FAULTED, the session writable. */
static stm_status sync_open_impl(stm_pool *p, stm_alloc *a,
                                 const stm_hybrid_keys *wk,
                                 struct stm_janus_client *janus,
                                 const stm_corvus_mount_cfg *corvus,
                                 uint64_t dead, size_t redundancy_floor,
                                 stm_sb_scan_refusal *why,
                                 stm_sync **out_sync)
{
    if (why) memset(why, 0, sizeof *why);
    if (!p || !a || !out_sync) return STM_EINVAL;
    if (stm_pool_device_count(p) == 0) return STM_EINVAL;
    /* P4-4a/P4-4b: key source is mandatory, exactly one. */
    if ((!wk && !janus) || (wk && janus)) return STM_EINVAL;
    /* Its roster ahead of the disks, the handle reads as corrupt
     * (review round 3 R3-F4): a caller error, refused as one. */
    if (stm_pool_spent(p)) return STM_EBUSY;
    if (dead) {
        size_t nd = stm_pool_device_count(p);
        if (nd < 64u && (dead >> nd) != 0) return STM_EINVAL;
        if (dead & 1u) return STM_ENOTSUPPORTED;
        for (size_t i = 1; i < nd; i++) {
            if (!(dead & (UINT64_C(1) << i))) continue;
            const stm_pool_device *dv = stm_pool_device_info(p, (uint16_t)i);
            if (!dv || dv->state == STM_DEV_STATE_REMOVED) return STM_EINVAL;
        }
    }

    /* R9 P1-1: make sure libsodium is up before any crypto op. */
    stm_status ci = stm_crypto_init();
    if (ci != STM_OK) return ci;

    /* P5-4b-i: iteration bound stays TOTAL device_count (REMOVED
     * slots still occupy their indices; skipped via NULL bdev). */
    size_t n = stm_pool_device_count(p);
    stm_bdev *pick_bdev[STM_POOL_DEVICES_MAX] = { 0 };
    stm_device_state pick_state[STM_POOL_DEVICES_MAX] = { 0 };
    for (size_t i = 0; i < n; i++) {
        const stm_pool_device *dv = stm_pool_device_info(p, (uint16_t)i);
        pick_bdev[i] = stm_pool_device_bdev(p, (uint16_t)i);
        pick_state[i] = dv ? dv->state : STM_DEV_STATE_REMOVED;
    }
    stm_pool_device own_dev[STM_POOL_DEVICES_MAX];
    memset(own_dev, 0, sizeof own_dev);
    for (size_t i = 0; i < n; i++) {
        const stm_pool_device *dv = stm_pool_device_info(p, (uint16_t)i);
        if (dv) own_dev[i] = *dv;
    }
    sync_roster own;
    memset(&own, 0, sizeof own);
    own.pool_uuid[0] = stm_pool_uuid(p)[0];
    own.pool_uuid[1] = stm_pool_uuid(p)[1];
    own.device_count = (uint16_t)n;
    uint64_t auth_gen = 0;
    sync_pick_note note = { 0 };
    stm_uberblock ub;
    sync_read_the_medium(pick_bdev, n);
    stm_bdev *beside[STM_POOL_DEVICES_MAX];
    sync_far far;
    const size_t nbeside = sync_beside_of_pool(p, own_dev, n, beside, &far);
    stm_status pk = sync_pick_canonical(n, pick_bdev, pick_state, &own,
                                        own_dev, &far, why, NULL, &note,
                                        &auth_gen, &ub);
    if (pk != STM_OK) return pk;
    /* A slot not REMOVED whose device is missing (vote 163 Q1, (an)): gone
     * (a FAULTED one, which stm_pool_open admits, has none), or a device
     * its identity does not place (a blank disk put in the slot, one that
     * lost its labels, another device's; vote 165). The pool opens
     * read-only, every device there opened read-only: a session writing to
     * a device no later open places would count confirmations no open
     * keeps (specs/roster.tla's open writes only placed devices), writing,
     * placement and frees take every live slot to have an allocator
     * (OPEN-BUGS (ao)), and a declare-dead removal takes the slot out
     * (OPEN-BUGS (ap)). So too when the gen the pick took leans on an
     * unknown vote (vote 166; quorum.tla Mount, NewestNearAuth). A dead
     * open declares every missing slot (roster.tla DeadOpen) and writes,
     * so each device it does not declare must take its writes: one that
     * cannot leaves the claim short of it, or refused after landing on the
     * others (review round 1 F1). */
    bool writable = false, survivor_ro = false;
    for (size_t i = 0; i < n; i++) {
        if (pick_state[i] == STM_DEV_STATE_REMOVED || !pick_bdev[i]) continue;
        bool ro = stm_bdev_is_read_only(pick_bdev[i]);
        if (!ro) writable = true;
        else if (pick_state[i] != STM_DEV_STATE_FAULTED &&
                 !(dead & (UINT64_C(1) << i)))
            survivor_ro = true;
    }
    if (dead) {
        if (dead & ~note.missing) return STM_EINVAL;
        if ((note.missing & ~dead) || survivor_ro || !writable) return STM_EROFS;
    } else if ((note.missing || note.above) && writable) {
        return STM_EROFS;
    }
    /* P5-1 UB validation (generalized): verify the canonical UB's
     * pool_uuid + roster_hash + device_count match the caller's
     * pool handle. Per-device uuid checks happen per-device below
     * when we iterate for the claim write. */
    uint16_t ub_device_count = stm_load_le16(ub.ub_device_count);
    uint16_t ub_device_id    = stm_load_le16(ub.ub_device_id);
    if (ub_device_count != (uint16_t)n) return STM_ECORRUPT;
    if (ub_device_id    >= ub_device_count) return STM_ECORRUPT;
    if (!sync_pool_is_ub_roster(&ub, p)) return STM_ECORRUPT;
    {
        uint64_t ub_pool_uuid[2] = {
            stm_load_le64(ub.ub_pool_uuid[0]),
            stm_load_le64(ub.ub_pool_uuid[1]),
        };
        const uint64_t *puuid = stm_pool_uuid(p);
        if (puuid[0] != ub_pool_uuid[0] ||
            puuid[1] != ub_pool_uuid[1]) return STM_ECORRUPT;
    }
    /* Cross-check canonical's device_uuid against its roster slot. */
    {
        const stm_pool_device *canon_dev = stm_pool_device_info(p, ub_device_id);
        uint64_t canon_uuid[2] = {
            stm_load_le64(ub.ub_device_uuid[0]),
            stm_load_le64(ub.ub_device_uuid[1]),
        };
        if (!canon_dev) return STM_ECORRUPT;
        if (canon_dev->uuid[0] != canon_uuid[0] ||
            canon_dev->uuid[1] != canon_uuid[1]) return STM_ECORRUPT;
    }

    /* roster.tla PlainChecks (vote 164, OPEN-BUGS (aw)): the open mounts
     * only what the scan over its devices, and those beside it that a scan
     * left out (stm_pool_open_opts), answers. Without those it could refuse
     * the scan's own answer, for good: a remove that leaves two devices is
     * cut and one of the two has a damaged slot, so the old roster's commit
     * may be on that one and on the device that leaves, which alone shows it
     * is not (sync_multi_two_power_losses_remove_1_final). Its pick, blind to
     * a roster its devices moved on to, can take a gen below a commit
     * acknowledged under that roster (an add's or a remove's) and claim
     * over it (roster_plain_buggy.cfg). With one device read the scan
     * answers what the pick took (it took that device's newest uberblock,
     * which names this roster, the one roster tried), so it is not run: a
     * pool of one slot reads its device as its only one ever
     * (stm_sb_mount_scan_ex's one_device), which the scan cannot. */
    {
        stm_bdev *hs[2u * STM_POOL_DEVICES_MAX];
        size_t nh = 0;
        for (size_t i = 0; i < n; i++)
            if (pick_state[i] != STM_DEV_STATE_REMOVED && pick_bdev[i])
                hs[nh++] = pick_bdev[i];
        for (size_t i = 0; i < nbeside; i++) hs[nh++] = beside[i];
        if (nh > 1) {
            sync_scan_work *w = NULL;
            stm_status ss = sync_scan_run(hs, nh, why, &w);
            if (ss != STM_OK) return ss;
            bool answered = false;
            for (size_t k = 0; k < w->nans && !answered; k++)
                answered = sync_ub_shared_bytes_match(
                    &w->tried[w->ans[k]].ub, &ub);
            sync_scan_work_free(w);
            if (!answered) return STM_EIO;
        }
    }

    /* Each device's scan laid it out at the size its own uberblock
     * records; the pool writes at the size the canonical roster (checked
     * above) records, which a dissenting or unread device's own copy
     * does not set. An allocator opened before the scans, on a device
     * that grew, would put data on the tail labels. */
    for (size_t i = 0; i < n; i++) {
        stm_bdev *di = stm_pool_device_bdev(p, (uint16_t)i);
        const stm_pool_device *dv = stm_pool_device_info(p, (uint16_t)i);
        if (di && dv) stm_bdev_set_layout_bytes(di, dv->size_bytes);
    }
    uint16_t primary = 0;
    stm_status lay = stm_alloc_get_device_id(a, &primary);
    if (lay == STM_OK)
        lay = stm_alloc_check_layout(a, stm_pool_device_bdev(p, primary));
    if (lay != STM_OK) return lay;

    stm_tree_image_root alloc_root;
    lay = root_get(&ub.ub_alloc_root, ub.ub_alloc_root_gen,
                   STM_BPTR_KIND_ALLOC_ROOTS, &alloc_root);
    if (lay != STM_OK) return lay;

    /* P5-3a: decode the canonical UB's redundancy profile. sync_new
     * zeroes redundancy (kind=NONE); decode can reject
     * ENOTSUPPORTED for future-incompatible kinds (RS/LRC) at mount,
     * matching the feature-flag policy from ARCH §5.9. */
    stm_redundancy_profile rp;
    /* R17 P2-4: decode against LIVE device count, not total. After a
     * P5-4b-i remove, total includes REMOVED slots (burned tombstones)
     * but mirror_n must still be satisfiable by live devices. The
     * symmetric sync_redundancy_validate at create uses live count
     * (see pool.c call site above); mount drifted. */
    stm_status rps = sync_redundancy_decode(ub.ub_redundancy_kind,
                                               ub.ub_redundancy_params,
                                               stm_pool_live_device_count(p),
                                               &rp);
    if (rps != STM_OK) return rps;
    const stm_aead_mode cipher = (stm_aead_mode)ub.ub_cipher;
    if (stm_aead_tag_len(cipher) == 0)      /* none, or one of a later build's */
        return cipher == STM_AEAD_INVALID ? STM_ECORRUPT : STM_ENOTSUPPORTED;
    /* A dead open removes its slots: the devices that stay must keep the
     * floor and the mirror width (sync_removal_floor), checked before the
     * claim writes anything. An evacuating slot it does not declare counts
     * as leaving (stm_pool_remove_dead_locked). */
    if (dead) {
        size_t stay = 0, mw = rp.kind == STM_RED_MIRROR ? (size_t)rp.mirror_n : 0;
        for (size_t i = 0; i < n; i++)
            if (pick_state[i] != STM_DEV_STATE_REMOVED &&
                pick_state[i] != STM_DEV_STATE_EVACUATING &&
                !(dead & (UINT64_C(1) << i)))
                stay++;
        size_t floor = redundancy_floor > mw ? redundancy_floor : mw;
        if (stay < floor) return STM_EINVAL;
    }

    stm_sync *s2 = sync_new(p, a);
    if (!s2) return STM_ENOMEM;
    s2->redundancy = rp;
    s2->cipher     = cipher;

    /* Populate in-RAM state from the canonical UB. auth_gen = durable
     * auth (pre-claim); claim advances it to auth+1 below. */
    s2->auth_gen          = auth_gen;       /* pre-claim; updated after claim write */
    s2->current_gen       = auth_gen + 2;   /* the claim moves it on */
    s2->mount_max_durable = auth_gen;
    s2->alloc_root        = alloc_root;

    /* TLY-A1: cache pool_serial from the canonical UB. Subsequent
     * commits will write the same value back via build_ub_for_target
     * (the field is write-once at format; never mutated after). */
    memcpy(s2->pool_serial, ub.ub_pool_serial, 16);

    /* P4-1: carry Merkle state forward from the canonical UB. */
    memcpy(s2->merkle_salt,      ub.ub_merkle_root_salt, 32);
    memcpy(s2->merkle_root,      ub.ub_merkle_root,      32);

    /* P5-durable-cursors: read durable scrub state from the canonical
     * UB. Re-emitted by every subsequent commit (until a scrub handle
     * binds and overwrites it). Zero is scrub IDLE with all counters zero. */
    memcpy(s2->scrub_durable, ub.ub_scrub_state, 64);

    /* P4-4a: unpack the key-schema header, load the sub-tree.
     * Keyschema lives on device 0 (metadata primary in P5-2 MVP). */
    stm_bdev *meta_bdev = stm_pool_device_bdev(p, 0);
    if (!meta_bdev) { stm_sync_close(s2); return STM_EINVAL; }

    stm_ub_key_schema_hdr ks_hdr;
    stm_status hs = stm_ub_key_schema_unpack(ub.ub_key_schema, &ks_hdr);
    if (hs != STM_OK) {
        stm_sync_close(s2);
        return hs;
    }
    hs = root_get(&ks_hdr.ks_root, ks_hdr.ks_root_gen, STM_BPTR_KIND_KEYSCHEMA,
                  &s2->keyschema_root);
    if (hs != STM_OK) { stm_sync_close(s2); return hs; }

    stm_bootstrap *boot = stm_alloc_bootstrap(a);
    if (!boot) { stm_sync_close(s2); return STM_EINVAL; }
    stm_status kos = stm_keyschema_create(meta_bdev, boot, &s2->keyschema);
    if (kos == STM_OK)
        kos = stm_keyschema_load(s2->keyschema, &s2->keyschema_root);
    if (kos != STM_OK) { stm_sync_close(s2); return kos; }

    /* P4-4c: unwrap every CURRENT + RETIRED entry into the DEK map.
     * TLY-A3-keyslot: corvus-wrapped slots route over `corvus`. */
    sync_unwrap_ctx ux = { .s = s2, .wk = wk, .janus = janus,
                            .corvus = corvus };
    s2->dek_private = true;
    stm_status all_rc = stm_keyschema_iter(s2->keyschema, sync_unwrap_cb, &ux);
    s2->dek_private = false;
    if (all_rc != STM_OK) {
        stm_sync_close(s2);
        return all_rc;
    }

    /* Defense: schema MUST carry exactly one CURRENT at (0, 0). */
    uint64_t pool_cur_kid = UINT64_MAX;
    kos = stm_keyschema_lookup_current(s2->keyschema,
                                         STM_SYNC_POOL_DATASET_ID,
                                         &pool_cur_kid, /*out_wrapper=*/NULL,
                                         NULL, 0, NULL);
    if (kos != STM_OK) { stm_sync_close(s2); return kos; }
    if (pool_cur_kid != STM_SYNC_POOL_KEY_ID) {
        stm_sync_close(s2);
        return STM_ECORRUPT;
    }
    sync_dek_slot *pool_slot = sync_dek_find(s2,
                                                STM_SYNC_POOL_DATASET_ID,
                                                STM_SYNC_POOL_KEY_ID);
    if (!pool_slot) {
        stm_sync_close(s2);
        return STM_ECORRUPT;
    }
    memcpy(s2->metadata_key, pool_slot->dek, 32);

    /* P4-3b: install the crypt ctx on the allocator. */
    const stm_btree_crypt_ctx meta_cx = sync_meta_cx(s2);
    stm_status cs = stm_alloc_set_crypt_ctx(a, &meta_cx);
    if (cs != STM_OK) {
        stm_sync_close(s2);
        return cs;
    }

    /* ub_merkle_root covers, with its salt, the csum of each tree the uberblock
     * names, as a commit stamps them. */
    uint8_t  recomputed[32];
    stm_status ms = compute_merkle_root(ub.ub_main_root.bp_csum,
                                          ub.ub_alloc_root.bp_csum,
                                          ub.ub_snap_root.bp_csum,
                                          ub.ub_cas_index_root.bp_csum,
                                          ks_hdr.ks_root.bp_csum,
                                          ub.ub_extent_root.bp_csum,
                                          ub.ub_repair_log_root.bp_csum,
                                          ub.ub_inode_root.bp_csum,
                                          ub.ub_dirent_root.bp_csum,
                                          ub.ub_xattr_root.bp_csum,
                                          ub.ub_merkle_root_salt,
                                          recomputed);
    if (ms != STM_OK) {
        stm_sync_close(s2);
        return ms;
    }
    if (memcmp(recomputed, ub.ub_merkle_root, 32) != 0) {
        stm_sync_close(s2);
        return STM_ECORRUPT;
    }

    /* The allocator-roots object, and device 0's allocator tree from its
     * record: every committed pool has one. The other devices' trees load
     * when their allocators attach. */
    {
        stm_status rs = stm_alloc_roots_create(meta_bdev, boot, &s2->roots);
        if (rs == STM_OK)
            rs = stm_alloc_roots_set_crypt_ctx(s2->roots, &meta_cx);
        if (rs == STM_OK) rs = stm_alloc_roots_load(s2->roots, &alloc_root);
        stm_tree_image_root tree;
        if (rs == STM_OK) {
            rs = stm_alloc_roots_get(s2->roots, /*device_id=*/0, &tree);
            if (rs == STM_ENOENT) rs = STM_ECORRUPT;
        }
        if (rs == STM_OK) rs = stm_alloc_load(a, &tree);
        if (rs != STM_OK) { stm_sync_close(s2); return rs; }
    }

    /* The dataset and the snapshot index, each from the tree its root names. */
    {
        stm_bootstrap *boot2 = stm_alloc_bootstrap(a);
        if (!boot2) { stm_sync_close(s2); return STM_EINVAL; }

        stm_status di = stm_dataset_index_create(/*current_txg=*/0,
                                                    &s2->dataset_idx);
        if (di != STM_OK) { stm_sync_close(s2); return di; }
        di = stm_dataset_index_set_storage(s2->dataset_idx, meta_bdev, boot2);
        if (di != STM_OK) { stm_sync_close(s2); return di; }
        di = stm_dataset_index_set_crypt_ctx(s2->dataset_idx, &meta_cx);
        if (di != STM_OK) { stm_sync_close(s2); return di; }

        /* Kept in s2, so that the claim's uberblock carries the same bytes
         * through the gen bump. */
        di = root_get(&ub.ub_main_root, ub.ub_main_root_gen,
                      STM_BPTR_KIND_DATASET, &s2->main_root);
        if (di == STM_OK)
            di = stm_dataset_index_load(s2->dataset_idx, &s2->main_root);
        if (di != STM_OK) { stm_sync_close(s2); return di; }

        uint64_t ub_next_ds = stm_load_le64(ub.ub_next_dataset_id);
        if (ub_next_ds == 0) ub_next_ds = 2;    /* past the root's */
        /* R31 P2-4: set_next_id returns STM_EINVAL if `ub_next_ds` is
         * below the on-disk tree's max present id + 1. That can only
         * happen if the UB was stamped with a counter lower than the
         * tree contents — corruption or tamper. Surface as STM_ECORRUPT
         * rather than masking. The v9 commit path always stamps
         * post-mutation `next_id`, which is strictly greater than every
         * loaded id; a regression here is a load-bearing inconsistency. */
        di = stm_dataset_index_set_next_id(s2->dataset_idx, ub_next_ds);
        if (di == STM_EINVAL) { stm_sync_close(s2); return STM_ECORRUPT; }
        if (di != STM_OK)     { stm_sync_close(s2); return di; }
        di = stm_dataset_index_get_next_id(s2->dataset_idx,
                                              &s2->next_dataset_id);
        if (di != STM_OK) { stm_sync_close(s2); return di; }

        /* Snapshot index. */
        stm_status si = stm_snapshot_index_create(/*current_txg=*/0,
                                                     &s2->snap_idx);
        if (si != STM_OK) { stm_sync_close(s2); return si; }
        si = stm_snapshot_index_set_storage(s2->snap_idx, meta_bdev, boot2);
        if (si != STM_OK) { stm_sync_close(s2); return si; }
        si = stm_snapshot_index_set_crypt_ctx(s2->snap_idx, &meta_cx);
        if (si != STM_OK) { stm_sync_close(s2); return si; }

        /* As in sync_create. */
        si = stm_dataset_index_set_snap_idx(s2->dataset_idx, s2->snap_idx);
        if (si != STM_OK) { stm_sync_close(s2); return si; }

        si = root_get(&ub.ub_snap_root, ub.ub_snap_root_gen,
                      STM_BPTR_KIND_SNAP, &s2->snap_root);
        if (si == STM_OK)
            si = stm_snapshot_index_load(s2->snap_idx, &s2->snap_root);
        if (si != STM_OK) { stm_sync_close(s2); return si; }
        si = sync_resolve_clone_origins(s2);
        if (si != STM_OK) { stm_sync_close(s2); return si; }

        uint64_t ub_next_sn = stm_load_le64(ub.ub_next_snap_id);
        if (ub_next_sn == 0) ub_next_sn = 1;
        /* R31 P2-4: same corrupt-UB surfacing as for ub_next_dataset_id. */
        si = stm_snapshot_index_set_next_id(s2->snap_idx, ub_next_sn);
        if (si == STM_EINVAL) { stm_sync_close(s2); return STM_ECORRUPT; }
        if (si != STM_OK)     { stm_sync_close(s2); return si; }
        si = stm_snapshot_index_get_next_id(s2->snap_idx, &s2->next_snap_id);
        if (si != STM_OK) { stm_sync_close(s2); return si; }

        /* 9.7-impl-1c-v: extent index. Same shape as inode / dirent /
         * xattr at 1c-ii / 1c-iii / 1c-iv — the module borrows the
         * dataset index and routes every op to a per-dataset engine.
         * The pool-global tree under ub_extent_root is RETIRED — at
         * v30 the UB fields are stamped zero and the on-disk tree
         * isn't read at mount. */
        stm_status ei = stm_extent_index_create(/*current_txg=*/0,
                                                    &s2->extent_idx);
        if (ei != STM_OK) { stm_sync_close(s2); return ei; }
        ei = stm_extent_index_attach_dataset_index(s2->extent_idx,
                                                    s2->dataset_idx);
        if (ei != STM_OK) { stm_sync_close(s2); return ei; }

        /* 9.7-impl-1c-vi: the pool-global ub_extent_root mirror is
         * RETIRED; per-dataset records are transitively covered by
         * main_csum. */

        /* P7-15: repair-log index. */
        const stm_btree_crypt_ctx rl_cx = sync_meta_cx(s2);
        stm_status ri = stm_repair_log_index_create(meta_bdev, boot2, &rl_cx,
                                                       &s2->repair_log);
        s2->repair_log_next_seq = stm_load_le64(ub.ub_repair_log_next_seq);
        if (ri == STM_OK)
            ri = root_get(&ub.ub_repair_log_root, ub.ub_repair_log_root_gen,
                          STM_BPTR_KIND_REPAIR_LOG, &s2->repair_log_root);
        if (ri == STM_OK)
            ri = stm_repair_log_index_load(s2->repair_log, &s2->repair_log_root,
                                             s2->repair_log_next_seq);
        if (ri != STM_OK) { stm_sync_close(s2); return ri; }
        s2->final_gen = stm_load_le64(ub.ub_final_gen);

        /* P7-CAS: CAS index. Same wiring shape as extent_idx. */
        stm_status casi = stm_cas_index_create(/*current_txg=*/0, &s2->cas_idx);
        if (casi != STM_OK) { stm_sync_close(s2); return casi; }
        casi = stm_cas_index_set_storage(s2->cas_idx, meta_bdev, boot2);
        if (casi != STM_OK) { stm_sync_close(s2); return casi; }
        casi = stm_cas_index_set_crypt_ctx(s2->cas_idx, &meta_cx);
        if (casi != STM_OK) { stm_sync_close(s2); return casi; }

        casi = root_get(&ub.ub_cas_index_root, ub.ub_cas_index_root_gen,
                        STM_BPTR_KIND_CAS, &s2->cas_index_root);
        if (casi == STM_OK)
            casi = stm_cas_index_load(s2->cas_idx, &s2->cas_index_root);
        if (casi != STM_OK) { stm_sync_close(s2); return casi; }

        /* 9.7-impl-1c-v: max(write_gen) is now reconstructed by
         * walking every PRESENT dataset's engine via the dedicated
         * mount validator. This MUST run AFTER s2->dataset_idx has
         * opened every slot's engine (which happens lazily on first
         * stm_dataset_index_get_engine OR via dataset_index_load
         * for stored entries). For freshly-formatted pools and pools
         * with no extents the walk is a no-op; for hydrated pools the
         * walk raises s2->extent_idx->current_txg to the persisted
         * max so post-mount writes pass BirthTxgBound. */
        /* (ca): a dataset whose own tree fails this walk is marked
         * DAMAGED and the pool mounts without it. */
        /* After the content index, whose chunks' blocks are in it too. */
        stm_status mv = stm_extent_index_mount_validate(s2->extent_idx,
                                                        sync_devices_asked(p),
                                                        sync_name_chunks,
                                                        s2->cas_idx,
                                                        writable ? NULL : &s2->conflicts);
        if (mv != STM_OK) { stm_sync_close(s2); return mv; }

        /* 9.7-impl-1c-ii / iii / iv (vi closes): the inode, dirent,
         * and xattr indices have no pool-global engine. Each module
         * borrows the dataset index and routes every op to the
         * target dataset's per-dataset btree_engine. The
         * corresponding UB fields (ub_inode_root / ub_dirent_root /
         * ub_xattr_root) are stamped reserved-zero at v30; on-disk
         * bytes are ignored at mount. */
        s2->inode_idx = stm_inode_index_create();
        if (!s2->inode_idx) { stm_sync_close(s2); return STM_ENOMEM; }
        stm_status ini = stm_inode_index_attach_dataset_index(s2->inode_idx,
                                                                s2->dataset_idx);
        if (ini != STM_OK) { stm_sync_close(s2); return ini; }

        s2->dirent_idx = stm_dirent_index_create();
        if (!s2->dirent_idx) { stm_sync_close(s2); return STM_ENOMEM; }
        stm_status dni = stm_dirent_index_attach_dataset_index(s2->dirent_idx,
                                                                s2->dataset_idx);
        if (dni != STM_OK) { stm_sync_close(s2); return dni; }

        s2->xattr_idx = stm_xattr_index_create();
        if (!s2->xattr_idx) { stm_sync_close(s2); return STM_ENOMEM; }
        stm_status xni = stm_xattr_index_attach_dataset_index(s2->xattr_idx,
                                                                s2->dataset_idx);
        if (xni != STM_OK) { stm_sync_close(s2); return xni; }

        /* P6-clone: register the clone-dependency check now that both
         * indices are populated. Snap delete refuses while any present
         * clone in dataset_idx references the target snap. */
        stm_snapshot_index_set_clone_check_cb(s2->snap_idx,
                                                 sync_clone_check_cb,
                                                 s2->dataset_idx);
    }

    /* R9 P0-1 — multi-device mount-claim.
     *
     * Write a claim UB at auth_gen+1 to every pool device, require
     * quorum. Same shared content as the canonical UB (roots
     * unchanged; only ub_gen advances). After the quorum write,
     * auth=auth+1 and current_gen=auth+3 (next commit target; 2-phase
     * commit will reserve at auth+2 and finalize at auth+3); each one more
     * where the pool rested (two claims, below).
     *
     * RO pools: write fails with STM_EROFS on every device; treat as
     * a no-op claim. current_gen stays at auth+2 (reported for info
     * but unused — RO never commits).
     *
     * Quorum failure (too few devices online to accept the claim):
     * refuse mount. Operator's recourse is emergency recovery or
     * replacing faulted devices.
     *
     * A dead open's slots turn FAULTED first (after the canonical
     * uberblock's roster was checked against the pool's), an evacuating
     * one included: the claim, and every write after it, skips them, and
     * its quorum still counts them. In memory alone: the roster the claim
     * and each removal's commit record keeps their states from before
     * until a removal records REMOVED (stm_pool_declare_dead_locked), so a
     * cut claim records nothing a later pick could hold against a disk
     * that comes back (review round 2 R2-F1). A replace in flight on this
     * pool handle refuses first, whichever slot it claims: declaring its
     * new slot tears its partial state down, and removing its evacuating
     * old slot strands its claim (R2-F5). */
    if (dead) {
        stm_pool_device canon[STM_POOL_DEVICES_MAX];
        memset(canon, 0, sizeof canon);
        stm_status fs = stm_pool_roster_decode(ub.ub_roster, (uint16_t)n, canon);
        stm_pool_lock_exclusive(p);
        if (fs == STM_OK && stm_pool_replace_claim_locked(p) !=
                                STM_POOL_REPLACE_CLAIM_NONE)
            fs = STM_EBUSY;
        for (size_t i = 1; fs == STM_OK && i < n; i++) {
            if (dead & (UINT64_C(1) << i))
                fs = stm_pool_declare_dead_locked(p, (uint16_t)i,
                                                  canon[i].state);
        }
        stm_pool_unlock_exclusive(p);
        if (fs != STM_OK) {
            stm_sync_close(s2);
            return fs;
        }
    }
    /* LevelLeans, OPEN-BUGS (ej) (quorum.tla, roster.tla): an open that
     * writes a pool of more than one device first writes the content it took,
     * at the gen it took, until a quorum confirmed it, and then claims. The
     * claim lands one past a gen this open itself wrote and flushed on a
     * quorum, never one past what it read. What it read can go two ways.
     *
     * A slot or a device that did not read made the content possible, and
     * may read again without it (so too a dead open's gen above vqg, roster.tla
     * DeadLevels). A claim cut on one device then outlived the vote its tree
     * was mounted on: with every device read, no roster's pick took that claim
     * or a gen within one of it, and every open refused
     * (roster_cut_nolevel_buggy.cfg, roster_dead_nolevel_buggy.cfg); or a later
     * open, blind to it, had its own claim acknowledged a gen below and freed
     * the tree the cut one names, and a scan that read the cut one mounted it
     * (roster_cut_nolevel_freed_buggy.cfg, quorum_cut_nolevel_buggy.cfg).
     *
     * And a slot that read back right may be in a cache alone. A commit's
     * reservation is written with its flush deferred; killed before that
     * barrier, the process leaves the gen readable on every device and on no
     * medium. Claimed above it, the claim durable on the first device when the
     * power failed, that device stood two gens past every other, and every
     * open refused, though no disk had failed (quorum_power_buggy.cfg, test
     * sync_multi_a_claim_waits_for_a_quorum_flushed).
     *
     * A single device's flush makes every write before it durable: its claim
     * needs no level. */
    /* A pool at rest (sync_rests) is claimed twice, the second claim once a quorum
     * has the first, and nothing is freed or written before a quorum has both. The
     * sessions this open could not see may have left a final two above the gen
     * taken, short of its quorum, on a device that is gone. Beside one claim it is
     * a gen past it, and counts once more devices are gone: a later open mounted
     * it, its tree freed (quorum_rest_oneclaim_buggy.cfg). Beside a claim of its own
     * gen no final answers (sync_settle_tie).
     *
     * The second also keeps their nonces apart. A session whose claim is among the
     * unseen wrote its nodes and extents under gen auth_gen + 3 before any uberblock of
     * its commit, in blocks this open's allocator reads as free. One claim here would
     * have this session write under that gen too, another content at the same address
     * and gen; two put it at auth_gen + 4. So both are written on a pool of two as
     * well, where no such final can be left. */
    const uint64_t claims = note.rests ? 2u : 1u;
    stm_status cw = STM_OK;
    if (writable && stm_pool_live_device_count(p) > 1u)
        cw = write_ub_to_all_devices(s2, &ub,
                                     stm_sb_ring_slot_for_gen(auth_gen),
                                     SYNC_UB_OPEN);
    {
        stm_alloc_stats astats_claim;
        stm_status gs = stm_alloc_stats_get(a, &astats_claim);
        if (gs != STM_OK) {
            stm_sync_close(s2);
            return gs;
        }
        stm_uberblock claim_prototype;
        build_uberblock(&claim_prototype, s2,
                         /*target_device_id=*/ 0,   /* overwritten per-device */
                         /*new_gen=*/           auth_gen + 1,
                         /*final_gen=*/         s2->final_gen,
                         /*alloc_root=*/        &alloc_root,
                         /*keyschema_root=*/    &s2->keyschema_root,
                         /*main_root=*/         &s2->main_root,
                         /*next_ds_id=*/        s2->next_dataset_id,
                         /*snap_root=*/         &s2->snap_root,
                         /*next_snap_id=*/      s2->next_snap_id,
                         /*repair_log_root=*/   &s2->repair_log_root,
                         /*repair_log_seq=*/    s2->repair_log_next_seq,
                         /*cas_index_root=*/    &s2->cas_index_root,
                         /*merkle_root=*/       ub.ub_merkle_root,
                         &astats_claim);
        uint32_t slot = stm_sb_ring_slot_for_gen(auth_gen + 1);
        /* A level no quorum took is the claim's answer too: none is
         * written. */
        if (cw == STM_OK)
            cw = write_ub_to_all_devices(s2, &claim_prototype, slot,
                                         SYNC_UB_OPEN);
        if (cw == STM_OK && claims == 2u) {
            claim_prototype.ub_gen = stm_store_le64(auth_gen + 2u);
            claim_prototype.ub_txg = stm_store_le64(auth_gen + 2u);
            slot = stm_sb_ring_slot_for_gen(auth_gen + 2u);
            cw = write_ub_to_all_devices(s2, &claim_prototype, slot,
                                         SYNC_UB_OPEN);
        }
        if (cw == STM_OK) {
            s2->auth_gen       = auth_gen + claims;
            s2->current_gen    = auth_gen + claims + 2u;
            s2->live_slot_idx  = slot;
            sync_note_acked(s2, &claim_prototype);
        } else if (cw == STM_EROFS) {
            /* RO pool: leave auth_gen at the durable value (pre-claim).
             * Remember the canonical UB's slot for info.
             * R15 F5 P2: persist the RO state so mutating APIs
             * (reserve_mirror, mirror_write, commit) short-circuit
             * instead of reaching the bdev and getting STM_EROFS
             * after having done in-RAM mutation. */
            s2->read_only      = true;
            uint64_t canon_gen = stm_load_le64(ub.ub_gen);
            s2->live_slot_idx  = stm_sb_ring_slot_for_gen(canon_gen);
        } else {
            stm_sync_close(s2);
            return cw;
        }
        memcpy(s2->merkle_root, ub.ub_merkle_root, 32);
    }

    /* P7-4 (R35 forward note): advance extent_idx->current_txg to
     * match the live current_gen post-mount. Without this, post-mount
     * stm_extent_write at a higher write_gen would fail BirthTxgBound
     * because extent_idx->current_txg is stuck at max(persisted gen).
     * sync_commit advances on every commit too, but sync_open is the
     * first opportunity and any pre-first-commit extent_write would
     * otherwise fail. R36 P3-1: STM_EINVAL is impossible because
     * extent_idx->current_txg post-load_at = max(persisted write_gen)
     * ≤ persisted s->auth_gen ≤ s2->current_gen; advance is non-
     * regressing (the equal case is a no-op). */
    (void)stm_extent_index_advance_txg(s2->extent_idx, s2->current_gen);
    /* P7-CAS: same advance for the CAS index. */
    if (s2->cas_idx) (void)stm_cas_index_advance_txg(s2->cas_idx, s2->current_gen);

    /* #791: reclaim crash-orphaned bootstrap (metadata) nodes now that every
     * tree is loaded -- BEFORE the pool starts serving, so the reclaimed bits
     * are reusable this mount (durable on the next commit). A pass that does
     * not complete fails the mount only where it is owed
     * (sync_boot_owes_reconcile). Skipped on a read-only pool (no commit
     * will persist the swept bitmap, and a RO pool issues no reserves to
     * brick on). */
    s2->reconcile_rc = STM_EROFS;
    if (!s2->read_only) {
        const bool owed =
            sync_boot_owes_reconcile(stm_alloc_bootstrap(s2->alloc));
        stm_status rc = sync_reconcile_bootstrap(s2);
        s2->reconcile_rc = rc;
        if (rc != STM_OK && owed) {
            stm_sync_close(s2);
            return rc;
        }
    }

    if (dead && s2->read_only) {
        stm_sync_close(s2);
        return STM_EROFS;
    }
    /* Handed out next: the damaged set is fixed from here, and its readers
     * take no lock. */
    stm_dataset_index_seal_damaged(s2->dataset_idx);
    sync_publish_info_locked(s2);
    *out_sync = s2;
    return STM_OK;
}

stm_status stm_sync_open_ex(stm_pool *p, stm_alloc *a,
                             const stm_hybrid_keys *wk,
                             struct stm_janus_client *janus,
                             const stm_corvus_mount_cfg *corvus,
                             stm_sb_scan_refusal *why,
                             stm_sync **out_sync)
{
    return sync_open_impl(p, a, wk, janus, corvus, 0, 0, why, out_sync);
}

static stm_status sync_remove_dead(stm_sync *s, uint16_t device_id,
                                   size_t redundancy_floor);

stm_status stm_sync_open_dead(stm_pool *p, stm_alloc *a,
                              const stm_hybrid_keys *wk,
                              struct stm_janus_client *janus,
                              const stm_corvus_mount_cfg *corvus,
                              uint64_t dead, size_t redundancy_floor,
                              stm_sb_scan_refusal *why,
                              stm_sync **out_sync)
{
    if (!out_sync) return STM_EINVAL;
    if (dead == 0) return STM_EINVAL;
    stm_sync *s = NULL;
    stm_status st = sync_open_impl(p, a, wk, janus, corvus, dead,
                                   redundancy_floor, why, &s);
    if (st != STM_OK) {
        stm_pool_spend(p, false);
        return st;
    }
    /* One slot per roster change (vote 164); nothing else in between
     * (roster.tla DeadPending). */
    for (uint16_t i = 1; i < 64u; i++) {
        if (!(dead & (UINT64_C(1) << i))) continue;
        st = sync_remove_dead(s, i, redundancy_floor);
        if (st == STM_OK) st = stm_sync_commit(s);
        if (st != STM_OK) {
            stm_sync_close(s);
            stm_pool_spend(p, true);
            return st;
        }
    }
    *out_sync = s;
    return STM_OK;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* A change that did not touch its key would show at the next mount only, and
 * only to who looks at that record. So a test build compares each image with
 * its index when the pool closes. A tree that is open, due or does not read
 * says nothing. */
static void sync_image_check(const char *what, stm_status st, bool same)
{
    if (st != STM_OK || same) return;
    fprintf(stderr, "sync: the %s in memory are not those on the disk\n", what);
    abort();
}

static void sync_images_check(stm_sync *s)
{
    bool same = false;
    stm_status st = stm_alloc_roots_check(s->roots, &same);
    sync_image_check("allocator roots", st, same);
    st = stm_dataset_index_check(s->dataset_idx, &same);
    sync_image_check("datasets", st, same);
    st = stm_snapshot_index_check(s->snap_idx, &same);
    sync_image_check("snapshots", st, same);
    st = stm_cas_index_check(s->cas_idx, &same);
    sync_image_check("cold chunks", st, same);
    st = stm_keyschema_check(s->keyschema, &same);
    sync_image_check("wrapped keys", st, same);
    st = stm_repair_log_index_check(s->repair_log, &same);
    sync_image_check("repairs", st, same);
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        if (!s->allocs[dev]) continue;
        st = stm_alloc_check(s->allocs[dev], &same);
        sync_image_check("ranges of an allocator", st, same);
    }
}
#endif

void stm_sync_close(stm_sync *s)
{
    if (!s) return;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    sync_images_check(s);
#endif
    /* The allocators outlive the sync, and a flush that waits for a retry does
     * not. */
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++)
        stm_alloc_abort(s->allocs[dev]);
    /* R32 P2-1: un-register the clone-check cb BEFORE freeing
     * dataset_idx. The cb's `ctx` is `s->dataset_idx`; without the
     * un-register, snap_idx would briefly hold a stale pointer
     * between the dataset_idx free and the snap_idx free. Single-
     * threaded close paths don't invoke cb in that window, but
     * future teardown sequences that snap-delete during shutdown
     * would dereference freed memory. Three-line defensive hygiene. */
    if (s->snap_idx) {
        stm_snapshot_index_set_clone_check_cb(s->snap_idx, NULL, NULL);
    }
    /* P6-persist: close the dataset + snapshot indices. They
     * hold no exclusive resources beyond their own in-RAM state and
     * borrow the bdev + bootstrap + metadata_key from the alloc /
     * pool layer below. */
    if (s->dataset_idx) stm_dataset_index_close(s->dataset_idx);
    if (s->snap_idx)    stm_snapshot_index_close(s->snap_idx);
    /* P7-3: close the extent index. Same shape as dataset/snap. */
    if (s->extent_idx)  stm_extent_index_close(s->extent_idx);
    /* P7-15: close the repair-log index. */
    if (s->repair_log)  stm_repair_log_index_close(s->repair_log);
    /* P7-CAS: close the CAS index. */
    if (s->cas_idx)     stm_cas_index_close(s->cas_idx);
    /* P8-POSIX-1b: close the inode index. */
    if (s->inode_idx)   stm_inode_index_close(s->inode_idx);
    if (s->dirent_idx)  stm_dirent_index_close(s->dirent_idx);
    /* P8-POSIX-6: close the xattr index. */
    if (s->xattr_idx)   stm_xattr_index_close(s->xattr_idx);
    /* P5-3b: close the allocator-roots handle. Owns its own
     * in-RAM btree; borrows bdev + bootstrap + metadata_key. */
    if (s->roots) stm_alloc_roots_close(s->roots);
    /* P4-4a: close the keyschema (frees its in-RAM entries too). */
    if (s->keyschema) stm_keyschema_close(s->keyschema);
    /* P4-3b: wipe key material before free. The alloc's copy is
     * wiped independently in stm_alloc_close. */
    stm_ct_memzero(s->metadata_key, sizeof s->metadata_key);
    /* P4-4c: wipe + free the per-dataset DEK map. */
    sync_dek_wipe_all(s);
    /* #343: free + zero any cached decrypted-extent plaintexts. */
    dcache_drain(s);
    /* RC-1: the drain RETIRES the entries; reclaim them now (bounded,
     * never force-frees past a live reader) so a final close does not
     * strand them in the global buckets until process exit -- the
     * dataset.c teardown posture. */
    stm_ebr_drain();
    pthread_mutex_destroy(&s->promote_lock);
    pthread_mutex_destroy(&s->dcache_wlock);
    pthread_mutex_destroy(&s->info_lock);
    pthread_mutex_destroy(&s->lock);
    free(s);
}

/* ========================================================================= */
/* Commit.                                                                    */
/* ========================================================================= */

/* P7-CAS-2 forward decl: auto-GC sweep called from sync_commit before
 * the CAS index is flushed. Definition lives near the migrate / rehydrate
 * code in the P7-CAS-2 section below. Caller holds s->lock. */
static stm_status cas_auto_gc_sweep_locked(stm_sync *s);

/* The trees that are images of what their indexes hold (tree_image.h). They
 * take a commit's last step together; each has its flush where its turn is.
 * A finalize can fail for memory, and each still gets its own: the first
 * failure is the one answered. `took`: the metadata primary has the commit's final, a
 * quorum without it says nothing of what lies there. */
static stm_status sync_images_finalize(stm_sync *s, bool took)
{
    const stm_status each[] = {
        stm_keyschema_finalize(s->keyschema),
        stm_alloc_roots_finalize(s->roots),
        stm_dataset_index_finalize(s->dataset_idx),
        stm_snapshot_index_finalize(s->snap_idx, took),
        stm_repair_log_index_finalize(s->repair_log),
        stm_cas_index_finalize(s->cas_idx),
    };
    stm_status r = STM_OK;
    for (size_t i = 0; r == STM_OK && i < sizeof each / sizeof each[0]; i++)
        r = each[i];
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        if (!s->allocs[dev]) continue;
        stm_status e = stm_alloc_finalize(s->allocs[dev]);
        if (r == STM_OK) r = e;
    }
    return r;
}

static void sync_images_abort(stm_sync *s)
{
    stm_keyschema_abort(s->keyschema);
    stm_repair_log_index_abort(s->repair_log);
    stm_alloc_roots_abort(s->roots);
    stm_dataset_index_abort(s->dataset_idx);
    stm_snapshot_index_abort(s->snap_idx);
    stm_cas_index_abort(s->cas_idx);
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++)
        stm_alloc_abort(s->allocs[dev]);
}

static void sync_images_keep(stm_sync *s, bool durable)
{
    stm_keyschema_keep(s->keyschema, durable);
    stm_repair_log_index_keep(s->repair_log, durable);
    stm_alloc_roots_keep(s->roots, durable);
    stm_dataset_index_keep(s->dataset_idx, durable);
    stm_snapshot_index_keep(s->snap_idx, durable);
    stm_cas_index_keep(s->cas_idx, durable);
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++)
        stm_alloc_keep(s->allocs[dev], durable);
}

/* The nodes the flush of the allocator roots may still take once every
 * allocator has flushed; none left to a sweep when that cannot be told, as
 * while a flush of theirs is kept for a retry. */
static uint64_t sync_roots_flush_most(stm_sync *s)
{
    stm_tree_image_size z;
    if (stm_alloc_roots_measure(s->roots, &z) != STM_OK) return UINT64_MAX;
    const stm_tree_image_claim all = { .adds  = STM_POOL_DEVICES_MAX,
                                       .edits = STM_POOL_DEVICES_MAX };
    return stm_tree_image_size_bound(&z, &all);
}

stm_status stm_sync_commit(stm_sync *s)
{
    return stm_sync_commit_floored(s, 0);
}

stm_status stm_sync_commit_floored(stm_sync *s, uint64_t floor_nodes)
{
    if (!s) return STM_EINVAL;

    /* P5-4b-ii-β: pool lock OUTER, sync lock INNER. Held across the
     * whole commit because sync_commit iterates the pool's device
     * array multiple times (roster encode, per-device UB write,
     * per-device alloc commit). Concurrent add/remove would observe
     * a torn iteration. */
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);

    /* R15 F5 P2: runtime guards. Same rule as reserve_mirror /
     * mirror_write — refuse mutating commit on RO or wedged. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EROFS; }

    /* P5-2 commit protocol (quorum.tla):
     *
     *   Fresh pool (auth_gen == 0):
     *       1-phase: flush, write final UB at gen=1 to every device,
     *       require quorum. auth=1, current_gen=3.
     *   Existing pool (auth_gen > 0):
     *       2-phase.
     *       Reservation: write UB at reservation_gen=auth+1
     *       (content = previous auth UB with gen bumped; pre-flush
     *        roots) to every device, require quorum. This is the
     *        rollback target if Phase 3 fails.
     *       Flush: every tree, at target_gen.
     *       Final: write UB at target_gen=auth+2 (content = post-flush
     *        roots + new merkle root) to every device, require quorum.
     *        auth = target_gen, current_gen = auth+2.
     *
     * R7d P2-5: refuse to commit if advancing target_gen would wrap
     * past UINT64_MAX. 2^64 commits is astronomically unreachable. */
    uint64_t target_gen = s->current_gen;
    if (target_gen >= UINT64_MAX - 2) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_ERANGE;
    }

    const bool is_fresh = (s->auth_gen == 0);
    const uint64_t reservation_gen = is_fresh ? 0 : (target_gen - 1);

    /* A roster change commits as specs/roster.tla's (sync_write_change).
     * An added device it cannot write could never hold the final: refuse
     * before writing anything. A fresh pool's first commit has no roster
     * on disk to change, and a failed commit's retry writes its stashed
     * reservation under the slots it was tried under or wedges (below). */
    sync_change ch;
    memset(&ch, 0, sizeof ch);
    if (!is_fresh && !sync_retry_pending(s)) {
        stm_status chs = sync_change_of(s, &ch);
        if (chs == STM_OK && ch.kind == SYNC_CHANGE_ADD) {
            const stm_pool_device *ad = stm_pool_device_info(s->pool, ch.slot);
            if (!ad || !ad->bdev || ad->state == STM_DEV_STATE_FAULTED ||
                stm_bdev_is_read_only(ad->bdev))
                chs = STM_EIO;
        }
        if (chs == STM_OK && ch.kind != SYNC_CHANGE_NONE &&
            !sync_change_reachable(s, &ch))
            chs = STM_EQUORUM;
        if (chs != STM_OK) {
            pthread_mutex_unlock(&s->lock);
            stm_pool_unlock_shared(s->pool);
            return chs;
        }
    }
    /* A roster change that wrote any device and failed wedges the handle:
     * roster.tla writes a change's final once, with one content, and a
     * retry would write another at its gen. */
    bool change_written = false;
    bool nodes_durable  = false;        /* this attempt's barrier has fired */

    /* A fresh pool's failed first commit left its final at gen 1 on some
     * devices; its retry writes gen 1 again, under the quorum of the
     * roster it was tried under or not at all (as a reservation's retry,
     * below). */
    if (is_fresh && s->have_res_ub && s->res_ub_gen == 0 &&
        !sync_stash_roster_kept(s, &s->res_ub)) {
        sync_wedge_locked(s);
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return STM_EWEDGED;
    }

    /* Phase 1 (non-fresh only): reservation UB = copy of previous
     * authoritative state with gen bumped. Pre-flush roots; rollback
     * target on Phase 3 failure.
     *
     * CF-4 B: BUILT here (from the pre-phase-2 mirrors, exactly as
     * before — phase 2 never mutates the s->* mirrors) but WRITTEN
     * only after the clean-commit check below, so a content-identical
     * commit writes nothing at all. Under the barrier-defer window the
     * reservation's durability point was already the pre-final-UB
     * barrier, so moving the write keeps the same durable ordering
     * (reservation durable-before final — quorum.tla; see
     * docs/cf-4-design.md section 5.1). */
    stm_uberblock res_prototype;
    if (!is_fresh) {
        stm_alloc_stats astats_res;
        stm_status gs = stm_alloc_stats_get(s->alloc, &astats_res);
        if (gs != STM_OK) {
            pthread_mutex_unlock(&s->lock);            stm_pool_unlock_shared(s->pool);
            return gs;
        }
        build_uberblock(&res_prototype, s,
                         /*target_device_id=*/ 0,   /* overwritten per-device */
                         /*new_gen=*/           reservation_gen,
                         /*final_gen=*/         s->final_gen,
                         /*alloc_root=*/        &s->alloc_root,
                         /*keyschema_root=*/    &s->keyschema_root,
                         /*main_root=*/         &s->main_root,
                         /*next_ds_id=*/        s->next_dataset_id,
                         /*snap_root=*/         &s->snap_root,
                         /*next_snap_id=*/      s->next_snap_id,
                         /*repair_log_root=*/   &s->repair_log_root,
                         /*repair_log_seq=*/    s->repair_log_next_seq,
                         /*cas_index_root=*/    &s->cas_index_root,
                         /*merkle_root=*/       s->merkle_root,
                         &astats_res);
        if (ch.kind != SYNC_CHANGE_NONE) {
            memcpy(res_prototype.ub_roster, s->acked_roster,
                   sizeof res_prototype.ub_roster);
            res_prototype.ub_device_count = stm_store_le16(s->acked_count);
            res_prototype.ub_roster_hash  = stm_store_le64(s->acked_hash);
        }
        if (s->have_res_ub && s->res_ub_gen == reservation_gen) {
            if (!sync_stash_roster_kept(s, &s->res_ub)) {
                sync_wedge_locked(s);
                pthread_mutex_unlock(&s->lock);
                stm_pool_unlock_shared(s->pool);
                return STM_EWEDGED;
            }
            res_prototype = s->res_ub;
        }
    }

    /* CF-4 B: arm the barrier-defer windows. Every fsync issued between
     * here and the explicit barrier below (component bootstrap commits
     * — which now merely RECORD, the staged COW, the reservation UB
     * write) is deferred to ONE real fsync per device strictly before
     * the final UB write; the final UB's own fsync runs after disarm
     * and stays real (the second barrier). Both layers are cancelled on
     * every error exit via the out ladder — nothing a durable UB names
     * has been made nameable (the final UB never landed; the fs wedges
     * per R154 where an engine flushed). Single-armer contract: this
     * function only, serialized by s->lock (held across arm..disarm). The
     * caller's fs->global mode is NOT the serializer -- most commits hold
     * EX, but CF-4 C's reclaim-on-ENOSPC backstop fires stm_sync_commit
     * under fs->global SH; s->lock (not fs->global EX) is what guarantees
     * a single armer, so the SH path composes correctly. */
    stm_status out_rc;
    {
        size_t ndev = stm_pool_device_count(s->pool);
        for (size_t i = 0; i < ndev; i++)
            stm_bdev_barrier_defer_begin(stm_pool_device_bdev(s->pool,
                                                                (uint16_t)i));
    }
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        stm_alloc *ai = s->allocs[dev];
        if (ai) stm_bootstrap_commit_defer_begin(stm_alloc_bootstrap(ai),
                                                  target_gen);
    }
    /* Every metadata tree reserves from device 0's bootstrap. */
    if (s->allocs[0])
        stm_bootstrap_commit_set_floor(stm_alloc_bootstrap(s->allocs[0]),
                                       floor_nodes);

    /* Phase 2: Flush. Keyschema first (its tree nodes get allocated
     * before the alloc-tree's commit which fsyncs the bitmap — running
     * alloc_commit first would stamp keyschema's reserves in RAM but
     * never reach durable state, colliding on the next commit). */
    stm_tree_image_root ks_root;
    stm_status kcs = stm_keyschema_flush(s->keyschema, target_gen, &ks_root);
    if (kcs != STM_OK) {
        { out_rc = kcs; goto out_cancel; }
    }

    /* P7-CAS-3: auto-GC sweep moved BEFORE the per-device alloc_commit
     * loop. The sweep's `stm_alloc_free` calls add PENDING(free_gen=
     * target_gen) entries to the in-RAM alloc trees; alloc_commit
     * below then persists those PENDING entries (alloc_commit's own
     * sweep at committed_gen=target_gen requires free_gen <
     * committed_gen, so PENDING with free_gen=target_gen is NOT
     * swept-this-cycle but IS persisted). On the NEXT sync_commit at
     * target_gen+2, alloc_commit at committed_gen=target_gen+2
     * sweeps PENDING with free_gen<target_gen+2 → catches our
     * entries → paddrs reach FREE. Closes R50 P2-1 paddr-leak
     * window: a crash between this commit's final UB and the next
     * sync_commit no longer leaks paddrs (alloc tree on disk has
     * them as PENDING, not ALLOCATED — the next mount + commit
     * sweep reclaims). */
    if (s->cas_idx) {
        stm_status gc_err = cas_auto_gc_sweep_locked(s);
        if (gc_err != STM_OK) {
            { out_rc = gc_err; goto out_cancel; }
        }
    }

    /* 9.7-impl-1c-ii: M-engine cascade flush. For each PRESENT dataset
     * whose per-dataset btree_engine is OPEN, flush its dirty root-to-
     * leaf paths at target_gen and stamp the prospective triple into
     * that dataset's slot. This MUST run BEFORE stm_dataset_index_flush
     * below so the dataset-index's own tree picks up the new
     * triples — its main_csum then transitively covers every per-dataset
     * engine root.
     *
     * A failed commit_engines_flush self-rolls-back (every previously-
     * flushed engine aborted + every slot's triple restored); no
     * commit_engines_abort needed on this exit. Subsequent error paths
     * (between this flush and the UB write) MUST call
     * stm_dataset_index_commit_engines_abort. */
    stm_status ecs2 = stm_dataset_index_commit_engines_flush(s->dataset_idx,
                                                              target_gen);
    if (ecs2 != STM_OK) {
        { out_rc = ecs2; goto out_cancel; }
    }

    /* P6-persist: commit the dataset + snapshot indices. Each is
     * idempotent on clean (R7c/R14b parallel) — clean handles return
     * cached (paddr, csum) bytes which keep the UB content
     * byte-identical across retries (quorum.tla::ContentQuorumAtGen).
     * Both indices borrow device 0's bdev + bootstrap.
     *
     * 9.7-impl-1c-ii: dataset_index_flush sees the updated
     * per-dataset triples (di_tree_root/_gen/_csum) stamped by the
     * commit_engines_flush above. */
    stm_tree_image_root main_root;
    uint64_t main_next_id = 0;
    stm_status mcs = stm_dataset_index_flush(s->dataset_idx, target_gen,
                                             &main_root);
    if (mcs != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = mcs; goto out_cancel; }
    }
    mcs = stm_dataset_index_get_next_id(s->dataset_idx, &main_next_id);
    if (mcs != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = mcs; goto out_cancel; }
    }
    stm_tree_image_root snap_root;
    uint64_t snap_next_id = 0;
    stm_status scs = stm_snapshot_index_flush(s->snap_idx, target_gen,
                                              &snap_root);
    if (scs != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = scs; goto out_cancel; }
    }
    scs = stm_snapshot_index_get_next_id(s->snap_idx, &snap_next_id);
    if (scs != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = scs; goto out_cancel; }
    }

    /* P7-15 (v16): flush the repair-log index. */
    stm_tree_image_root repair_log_root;
    uint64_t repair_log_seq = 0;
    stm_status rls = stm_repair_log_index_flush(s->repair_log, target_gen,
                                                  &repair_log_root,
                                                  &repair_log_seq);
    if (rls != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = rls; goto out_cancel; }
    }

    /* P7-CAS (v18): flush the CAS index.
     * Note: auto-GC sweep moved up to BEFORE the alloc_commit loop
     * (P7-CAS-3 P2-1 closure). By the time we reach this point the
     * cas_idx in-RAM has refcount=0 entries already removed (Phase 3
     * of the sweep) and the alloc tree has the paddrs as PENDING. */
    stm_tree_image_root cas_root;
    stm_status ccs = stm_cas_index_flush(s->cas_idx, target_gen, &cas_root);
    if (ccs != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = ccs; goto out_cancel; }
    }

    /* The allocators flush last but for the roots that name their trees: their
     * sweep takes of the nodes what the rest of the commit left, so that no op's
     * claim has to count the runs that wait for one.
     *
     * P5-3c: iterate every attached alloc (= every device with a
     * local tree). Commit each → grab (paddr, csum, gen) → register
     * in roots. Per-device errors propagate immediately; partial-
     * success cleanup is handled at the bootstrap/UB level (the new
     * UB doesn't land unless all steps complete).
     *
     * Per-tree gen: each alloc tree has its OWN AEAD gen, which may
     * differ from the commit gen when a flush finds nothing due. We
     * record that per-tree gen in the roots entry so the load at the
     * attach gets the right nonce. */
    const uint64_t roots_most = sync_roots_flush_most(s);
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        stm_alloc *ai = s->allocs[dev];
        if (!ai) continue;
        /* R17 P2-1: skip REMOVED devices. finish_evacuation clears the
         * slot's bdev and burns its UUID; the stale alloc handle still
         * caches its original bdev, so letting commit run would write
         * orphan state to a device no longer in the pool (and possibly
         * trigger UAF if the caller has closed the bdev after the
         * finish). The safe wrapper stm_sync_finish_evacuation
         * additionally detaches s->allocs[dev] on success; this check
         * is the belt to that braces.
         *
         * R21 (P5-6 P1): skip FAULTED devices. Writing through to a
         * FAULTED bdev risks long I/O hangs or STM_EIO that would
         * propagate to caller and wedge the pool; per mirror(n)'s
         * fault-tolerance contract, a single FAULTED device must not
         * block commits as long as quorum remains. The skip is
         * symmetric with mirror_read's P5-4d-α behavior. Rejoin
         * reconcile (P5-4d-β, deferred) will catch the FAULTED device
         * up when it returns ONLINE; pre-reconcile, the FAULTED
         * device's on-disk alloc tree will lag but mirror_read's
         * csum fallback covers divergence. */
        const stm_pool_device *di = stm_pool_device_info(s->pool, dev);
        if (di && di->state == STM_DEV_STATE_REMOVED) {
            stm_alloc_abort(ai);    /* a belt: a removal before a retry wedged
                                     * above, so none is open here */
            continue;
        }
        /* The roots name a tree the device has, FAULTED or not, or every
         * later attach would fail on it: what an attempt that failed wrote
         * may have reached no medium (OPEN-BUGS (ev)). A tree becomes the
         * allocator's own when a commit lands with it, and until then it
         * answers the one before, whose nodes are all still there. */
        const bool faulted = di && di->state == STM_DEV_STATE_FAULTED;
        stm_tree_image_root tree = { 0 };
        stm_status gs;
        if (faulted) {
            stm_alloc_abort(ai);
            gs = stm_alloc_get_tree_root(ai, &tree);
        } else {
            gs = stm_alloc_flush(ai, target_gen, dev == 0u ? roots_most : 0u,
                                 &tree);
            /* Recorded for the window: the bitmap goes out with the rest. */
            if (gs == STM_OK)
                gs = stm_bootstrap_commit(stm_alloc_bootstrap(ai), target_gen);
        }
        if (gs == STM_OK && tree.paddr == 0) {   /* no commit landed with it */
            gs = stm_alloc_roots_remove(s->roots, dev);
            if (gs == STM_OK || gs == STM_ENOENT) continue;
        }
        if (gs != STM_OK) {
            (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
            { out_rc = gs; goto out_cancel; }
        }
        /* roots.set is a no-op when the entire (paddr, csum, gen)
         * triple matches the existing entry → propagates per-device
         * idempotency (a flush with nothing due) into
         * roots staying clean on retry. */
        stm_status rs = stm_alloc_roots_set(s->roots, dev, &tree);
        if (rs != STM_OK) {
            (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
            { out_rc = rs; goto out_cancel; }
        }
    }

    /* The roots object itself: with no record changed it answers the root
     * it has. */
    stm_tree_image_root roots;
    stm_status rc = stm_alloc_roots_flush(s->roots, target_gen, &roots);
    if (rc != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = rc; goto out_cancel; }
    }

    /* 9.7-impl-1c-ii / 1c-iii / 1c-iv / 1c-v / 1c-vi: the four pool-
     * global metadata-tree engines (inode, dirent, xattr, extent) are
     * RETIRED. Per-dataset records flow through the SAME M-engine
     * cascade — stm_dataset_index_commit_engines_flush ran BEFORE the
     * dataset_index_flush call above; that single flush covered
     * inode + dirent + xattr + extent records side-by-side in each
     * PRESENT dataset's engine (distinguished by metakey tag byte).
     * The pool Merkle root inputs (extent_csum / inode_csum /
     * dirent_csum / xattr_csum) are local zero-byte buffers — every
     * per-dataset engine's root is transitively covered by
     * `main_csum` (the dataset_index tree's root csum, which
     * serializes each slot's (di_tree_root, di_root_gen,
     * di_root_csum) triple). UB ub_{extent,inode,dirent,xattr}_root /
     * _gen / _csum are stamped reserved-zero on every v30 write via
     * build_uberblock's initial memset. compute_merkle_root retains
     * its four legacy csum slots at v30 (the salt stays cryptographic-
     * identical across the cutover; dropping the slots would invalidate
     * cached merkle_roots without an additional UB version bump). */
    static const uint8_t zero_csum[32] = {0};

    stm_alloc_stats astats;
    stm_status sr = stm_alloc_stats_get(s->alloc, &astats);
    if (sr != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = sr; goto out_cancel; }
    }

    /* P4-1 / P5-3b / P6-persist / P7-3 / P7-15 R47 P2-1 / P8-POSIX-1b
     * R70 P0-1: compute the pool Merkle root. The `alloc_root` slot
     * is the ROOTS OBJECT's root csum (transitively covers every
     * per-device tree root). The `main_root` slot is the dataset
     * index tree's root csum; `snap_root` is the snapshot index
     * tree's; `extent_root` is the extent index tree's; `repair_log`
     * is the audit-trail tree's (P7-15 v16); `cas` is the CAS-tier
     * index tree's (P7-CAS v18). R8-P1-1: refuse to commit on BLAKE3
     * OOM.
     *
     * 9.7-impl-1c-ii / iii / iv / v / vi: extent_csum / inode_csum /
     * dirent_csum / xattr_csum are passed as zero bytes — the four
     * pool-global engines are retired; per-dataset records flow
     * through the M-cascade and are transitively covered by
     * `main_csum`. The four legacy slots stay in compute_merkle_root's
     * signature at v30 so the salt input layout (and thus cached
     * merkle_roots from existing v30 pools) stays stable across the
     * cutover; dropping the slots would require a UB version bump
     * to invalidate the prior chain. */
    uint8_t new_merkle_root[32];
    stm_status ms = compute_merkle_root(main_root.csum,
                                          roots.csum,
                                          snap_root.csum,
                                          cas_root.csum,  /* P7-CAS */
                                          ks_root.csum,
                                          zero_csum, /* extent — retired @ 1c-v */
                                          repair_log_root.csum,
                                          zero_csum, /* inode  — retired @ 1c-ii */
                                          zero_csum, /* dirent — retired @ 1c-iii */
                                          zero_csum, /* xattr  — retired @ 1c-iv */
                                          s->merkle_salt,
                                          new_merkle_root);
    if (ms != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = ms; goto out_cancel; }
    }

    /* Build the final prototype EARLY (CF-4 B): both the clean-commit
     * check and the write use it. Pure computation — build_uberblock
     * reads only s->* + the params; no I/O. */
    stm_uberblock fin_prototype;
    build_uberblock(&fin_prototype, s,
                     /*target_device_id=*/ 0,   /* overwritten per-device */
                     /*new_gen=*/           target_gen,
                     /*final_gen=*/         target_gen,
                     &roots,
                     &ks_root,
                     &main_root, main_next_id,
                     &snap_root, snap_next_id,
                     &repair_log_root, repair_log_seq,
                     /*cas_index_root=*/ &cas_root,
                     new_merkle_root, &astats);

    /* CF-4 B clean-commit short-circuit: the would-be UB is content-
     * identical (mod the masked monotone counters) to the last UB this
     * session durably wrote — everything it names is already durable,
     * so writing it again adds nothing. Return STM_OK WITHOUT advancing
     * gens (in-RAM auth state must keep equaling durable state), without
     * the reservation write, without a bootstrap COW, without barriers:
     * zero device writes, zero fsyncs. Any durable-relevant phase-2
     * activity (tree write, sweep via the alloc tree, roster change,
     * scrub push) changed a compared byte and defeats the skip.
     *
     * The engine pending windows the flush above opened are closed by
     * FINALIZE — the flush of a clean engine kept its prior root triple
     * (engine.c: a no-op commit preserves root gen), so adoption is a
     * no-op; ABORT would drop the resident memtree (crash-equivalent),
     * wrong for a no-op. A finalize failure wedges, as on the commit
     * path: the failed engine stays pending and refuses every later
     * flush.
     *
     * Not while a failed attempt waits for its retry: its reservation
     * (and maybe its final) is newer on disk than the last final this
     * session acknowledged, and a rejoin can bring the roster back to
     * that final's, so equal content does not mean nothing to write.
     *
     * Nor while a damaged node of the lists waits for proof that the
     * device is there (stm_snapshot_index_wants_commit). */
    if (s->have_last_fin_ub && !sync_retry_pending(s) &&
        ub_content_equal_masked(&fin_prototype, &s->last_fin_ub) &&
        !stm_snapshot_index_wants_commit(s->snap_idx)) {
        stm_status cfs = sync_images_finalize(s, false);
        stm_status efs = stm_dataset_index_commit_engines_finalize(s->dataset_idx);
        if (cfs == STM_OK) cfs = efs;
        if (cfs != STM_OK) sync_wedge_locked(s);
        out_rc = cfs;
        goto out_cancel;
    }

    /* Phase 1' (CF-4 B: moved from before phase 2): the reservation UB
     * write. Content was built from the pre-phase-2 mirrors above; its
     * per-device fsyncs are deferred to the barrier below, which fires
     * strictly before the final UB write — the same durable ordering as
     * the old position (reservation durable-before final, quorum.tla). */
    if (!is_fresh) {
        uint32_t res_slot  = stm_sb_ring_slot_for_gen(reservation_gen);
        if (!s->have_res_ub || s->res_ub_gen != reservation_gen) {
            memset(s->res_half, 0, sizeof s->res_half);
            memset(s->res_on_medium, 0, sizeof s->res_on_medium);
        }
        memset(s->res_begun, 0, sizeof s->res_begun);
        s->res_ub      = res_prototype;
        s->res_ub_gen  = reservation_gen;
        s->have_res_ub = true;
        change_written = ch.kind != SYNC_CHANGE_NONE;
        stm_status rw = change_written
            ? sync_write_change(s, &ch, false, &res_prototype, res_slot)
            : write_ub_to_all_devices(s, &res_prototype, res_slot,
                                      SYNC_UB_RESERVE);
        if (rw != STM_OK) {
            (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
            { out_rc = rw; goto out_cancel; }
        }
    }

    /* 9.6-impl-4b-iii, CF-4 B form: the durable-bitmap barrier. Every
     * engine's commit_flush above did vt->reserve (set node bits in the
     * bootstrap bitmap IN RAM) + vt->write (node bytes straight to the
     * device); the per-component stm_bootstrap_commit calls RECORDED
     * into the defer window instead of COWing. Stage the ONE slot-pair
     * COW per bootstrap now (INV-2: the pre-commit live pair is never
     * written inside the window), then fire the single data barrier per
     * device — making the staged pair + the reservation UB + every
     * phase-2 node write durable strictly BEFORE the final uberblock
     * write (9.6-impl-4b design §5.2 case A: bitmap-durable-before-UB;
     * the reverse order would let a later reserve re-hand a still-
     * rooted paddr and corrupt the tree).
     *
     * On failure the M-cascade is aborted (crash-equivalent) and the
     * commit returns — the fs wedges + remounts off the previous
     * (still-consistent) uberblock; the out ladder cancels the still-
     * armed windows (a cancelled window issues no barrier — nothing the
     * auth UB names was touched, COW discipline). */
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        stm_alloc *ai = s->allocs[dev];
        if (!ai) continue;
        const stm_pool_device *di = stm_pool_device_info(s->pool, dev);
        if (di && (di->state == STM_DEV_STATE_REMOVED ||
                   di->state == STM_DEV_STATE_FAULTED)) continue;
        stm_status bcs = stm_bootstrap_commit_defer_stage(stm_alloc_bootstrap(ai));
        if (bcs != STM_OK) {
            (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
            { out_rc = bcs; goto out_cancel; }
        }
    }
    {
        size_t ndev = stm_pool_device_count(s->pool);
        for (size_t i = 0; i < ndev; i++) {
            stm_bdev *bd = stm_pool_device_bdev(s->pool, (uint16_t)i);
            if (!bd) continue;
            const stm_pool_device *di = stm_pool_device_info(s->pool,
                                                                (uint16_t)i);
            if (di && di->state == STM_DEV_STATE_FAULTED) continue;
            stm_status bs = stm_bdev_barrier_defer_end(bd);
            if (bs != STM_OK) {
                (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
                { out_rc = bs; goto out_cancel; }
            }
            if (s->res_begun[i]) s->res_on_medium[i] = true;
        }
    }
    /* Durability established — promote the staged bootstrap state
     * (live-slot swap + pending sweep + dirty clear). In-RAM only; a
     * final-UB failure past this point leaves bitmap-ahead-of-UB, the
     * safe 4b case-A direction, exactly as the pre-CF-4-B ordering. */
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        stm_alloc *ai = s->allocs[dev];
        if (ai) stm_bootstrap_commit_defer_finalize(stm_alloc_bootstrap(ai));
    }
    nodes_durable = true;

    /* A fresh pool's failed first commit may have left its final on some
     * devices, with no older generation beneath it. Its retry writes the
     * same final or none: one the state changed since would put a second
     * content at gen 1, and a crash between could leave a pool every open
     * refuses (review round 2 F2). Wedge; the reopen answers the first
     * final when a quorum holds it. */
    if (is_fresh && s->have_res_ub && s->res_ub_gen == 0 &&
        memcmp(&fin_prototype, &s->res_ub, sizeof fin_prototype) != 0) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        sync_wedge_locked(s);
        { out_rc = STM_EWEDGED; goto out_cancel; }
    }
    if (is_fresh) {
        s->res_ub      = fin_prototype;
        s->res_ub_gen  = 0;
        s->have_res_ub = true;
    }
    uint32_t fin_slot  = stm_sb_ring_slot_for_gen(target_gen);
    s->fin_begun = target_gen;
    stm_status fw = ch.kind != SYNC_CHANGE_NONE
        ? sync_write_change(s, &ch, true, &fin_prototype, fin_slot)
        : write_ub_to_all_devices(s, &fin_prototype, fin_slot, sync_final_how(s));
    if (fw != STM_OK) {
        (void)stm_dataset_index_commit_engines_abort(s->dataset_idx);
        { out_rc = fw; goto out_cancel; }
    }

    /* 9.7-impl-1c-v: the final uberblock landed — THIS is the commit
     * point. The four pool-global engines (inode, dirent, xattr,
     * extent) are RETIRED; finalize every previously-flushed per-
     * dataset engine (inode + dirent + xattr + extent records all
     * flow through the M-cascade) so each adopts its freshly-stamped
     * triple as durable.
     *
     * This is POST-commit-point, so there is NO abort on failure: the
     * new uberblock is already durable; an abort would revert the
     * in-engine root to the OLD tree and desync it from the just-
     * written UB. The error return wedges the fs (R154 Q2 verifies
     * the fs.c caller wedges on any stm_sync_commit error) — the
     * wedge forces a remount that reloads the NEW uberblock and
     * reopens the engines fresh at the NEW roots. A crash in this
     * same window behaves identically (4b design §5.4 case c): new
     * trees intact, superseded nodes merely leaked. */
    stm_status mfs = sync_images_finalize(s, s->primary_took);
    stm_status efs = stm_dataset_index_commit_engines_finalize(s->dataset_idx);
    if (mfs == STM_OK) mfs = efs;
    if (mfs != STM_OK) {
        /* The final is durable but this session never publishes it, and
         * the failed engine stays pending, refusing every later flush:
         * the handle no longer agrees with the pool it wrote. The sync
         * wedges as the fs does. */
        sync_wedge_locked(s);
        { out_rc = mfs; goto out_cancel; }
    }

    /* Publish: advance in-RAM state. auth_gen = target, current_gen =
     * auth + 2 (next target). */
    s->auth_gen              = target_gen;
    s->current_gen           = target_gen + 2;
    s->live_slot_idx         = fin_slot;
    s->alloc_root            = roots;
    sync_publish_info_locked(s);
    s->final_gen             = target_gen;
    s->keyschema_root        = ks_root;
    s->main_root             = main_root;
    s->snap_root             = snap_root;
    s->repair_log_root       = repair_log_root;
    s->repair_log_next_seq   = repair_log_seq;
    s->cas_index_root        = cas_root;
    /* 9.7-impl-1c-vi: the four pool-global metadata-tree mirrors
     * (extent / inode / dirent / xattr) are RETIRED — no publish
     * assignments here at v30. Per-dataset roots live in each
     * dataset_slot's triple; the slot's authoritative csum is
     * folded into the dataset index's tree and its csum. */
    s->next_dataset_id       = main_next_id;
    s->next_snap_id          = snap_next_id;
    memcpy(s->merkle_root,         new_merkle_root, 32);

    /* P7-4 (R35 forward note): advance the extent index's
     * current_txg in lockstep with sync->current_gen so any
     * extent_write/_overwrite stamped at the NEW current_gen
     * passes BirthTxgBound. extent_idx->current_txg is monotonic
     * and not persisted standalone (load_at recomputes it from
     * max(write_gen)); advancing here on every commit keeps it in
     * sync with the live sync gen. STM_EINVAL on regression is
     * impossible here (target_gen + 2 > prior current_gen always). */
    (void)stm_extent_index_advance_txg(s->extent_idx, s->current_gen);
    /* P7-CAS: same advance for the CAS index. */
    if (s->cas_idx) (void)stm_cas_index_advance_txg(s->cas_idx, s->current_gen);

    /* CF-4 B: stash the shared prototype for the next commit's clean
     * check. Only a DURABLY-written UB is ever stashed (we are past the
     * final write + its real fsync). */
    s->last_fin_ub      = fin_prototype;
    s->have_last_fin_ub = true;
    sync_note_acked(s, &fin_prototype);
    s->leaver_bdev = NULL;

    out_rc = STM_OK;
    /* FALLTHROUGH into the ladder: on this path both defer layers are
     * already properly closed (barrier fired, bootstrap finalized), so
     * the cancels below are no-ops — kept unconditional so EVERY exit
     * of this function provably disarms the windows (INV-6). */

out_cancel:
    if (out_rc != STM_OK && change_written) sync_wedge_locked(s);
    /* What an image wrote goes back and its keys are due again: the commit
     * that comes next does them once more. Past the final none is open but
     * one whose finalize failed, and that wedged the handle. But a final begun
     * may stand on some device: its images stay, so that a retry with nothing
     * changed writes the same one, not a second content at its generation (but
     * where a dataset's engine had written: 07-sb-sync.md). */
    if (out_rc != STM_OK && s->fin_begun == target_gen)
        sync_images_keep(s, nodes_durable);
    else if (out_rc != STM_OK)
        sync_images_abort(s);
    /* The entries of what only snapshots name are no image: a commit that had
     * them on their way took them back to the last durable ones, and the
     * allocators know of blocks that went back since. */
    if (out_rc != STM_OK && stm_snapshot_index_lists_lost(s->snap_idx))
        sync_wedge_locked(s);
    /* CF-4 B exit ladder. Error exits arrive with the windows still
     * armed: cancel discards the defer state WITHOUT issuing barriers —
     * correct because the final UB never landed (nothing durable names
     * the unsynced writes; COW discipline keeps the auth state intact)
     * and the fs wedges per R154 wherever an engine flushed. The
     * bootstrap cancel keeps the dirty taint, so a hypothetical retry
     * re-COWs into the same still-non-live pair (pre-CF-4-B failed-
     * commit semantics). Cancels are idempotent no-ops on closed
     * windows (the success + clean paths). */
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        stm_alloc *ai = s->allocs[dev];
        if (ai) stm_bootstrap_commit_defer_cancel(stm_alloc_bootstrap(ai));
    }
    {
        size_t ndev = stm_pool_device_count(s->pool);
        for (size_t i = 0; i < ndev; i++)
            stm_bdev_barrier_defer_cancel(stm_pool_device_bdev(s->pool,
                                                                 (uint16_t)i));
    }
    pthread_mutex_unlock(&s->lock);    stm_pool_unlock_shared(s->pool);
    return out_rc;
}

/* ========================================================================= */
/* Inspection.                                                                */
/* ========================================================================= */

stm_status stm_sync_info_get(const stm_sync *s, stm_sync_info *out)
{
    if (!s || !out) return STM_EINVAL;
    stm_sync *ms = (stm_sync *)s;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    /* A field changed with no publish after it. */
    if (pthread_mutex_trylock(&ms->lock) == 0) {
        const bool same = ms->info.auth_gen == s->auth_gen &&
            ms->info.current_gen == s->current_gen &&
            ms->info.mount_max_durable_gen == s->mount_max_durable &&
            ms->info.live_slot_idx == s->live_slot_idx &&
            ms->info.alloc_root_paddr == s->alloc_root.paddr &&
            ms->info.read_only == s->read_only;
        pthread_mutex_unlock(&ms->lock);
        if (!same) {
            fprintf(stderr, "sync info published stale\n");
            abort();
        }
    }
#endif
    pthread_mutex_lock(&ms->info_lock);
    *out = ms->info;
    pthread_mutex_unlock(&ms->info_lock);
    return STM_OK;
}

/* P5-3a: expose the resolved redundancy profile. Read-only; no
 * per-call mutation here, so a shared snapshot is fine under the
 * sync-wide lock like info_get. */
stm_status stm_sync_redundancy_get(const stm_sync *s,
                                      stm_redundancy_profile *out)
{
    if (!s || !out) return STM_EINVAL;
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    *out = s->redundancy;
    pthread_mutex_unlock(&ms->lock);
    return STM_OK;
}

/* P5-5-α: scrub getters. Read-only borrowed access to sync's pool and
 * per-device allocs. Guarded by sync->lock to order against
 * attach_alloc / finish_evacuation. */
stm_pool *stm_sync_pool(const stm_sync *s)
{
    if (!s) return NULL;
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    stm_pool *p = s->pool;
    pthread_mutex_unlock(&ms->lock);
    return p;
}

const uint8_t *stm_sync_metadata_key(const stm_sync *s)
{
    if (!s) return NULL;
    /* metadata_key is set at sync_create / sync_open and never mutated
     * thereafter; safe to return without taking the lock. */
    return s->metadata_key;
}

stm_aead_mode stm_sync_cipher(const stm_sync *s)
{
    return s ? s->cipher : STM_AEAD_INVALID;
}

void stm_sync_set_pool_serial(stm_sync *s, const uint8_t serial[16])
{
    if (!s || !serial) return;
    /* Caller's contract (sync.h docstring): must be called AFTER
     * stm_sync_create + BEFORE the first stm_sync_commit so the
     * value lands in the initial uberblock. Take the sync->lock so
     * a racing reader (e.g., the /ctl/ accessor) sees a consistent
     * snapshot — the field is 16 bytes so the memcpy isn't itself
     * atomic without the lock. */
    pthread_mutex_lock(&s->lock);
    memcpy(s->pool_serial, serial, 16);
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_pool_serial(const stm_sync *s, uint8_t out[16])
{
    if (!s || !out) return;
    /* pool_serial is write-once at format; once cached at create OR
     * decode at open it never mutates. The sync->lock is taken
     * regardless because set_pool_serial is the legal pre-first-
     * commit setter and a /ctl/ read could in principle race a
     * format-time setter call before the first commit returns. */
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    memcpy(out, s->pool_serial, 16);
    pthread_mutex_unlock(&ms->lock);
}

uint64_t stm_sync_durable_next_dataset_id(const stm_sync *s)
{
    if (!s) return 0;
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    uint64_t id = s->next_dataset_id;
    pthread_mutex_unlock(&ms->lock);
    return id;
}

uint64_t stm_sync_current_gen(const stm_sync *s)
{
    if (!s) return 0;
    /* current_gen advances under sync->lock at every commit/publish;
     * take the lock briefly for a consistent snapshot. */
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    uint64_t g = s->current_gen;
    pthread_mutex_unlock(&ms->lock);
    return g;
}

uint64_t stm_sync_reconcile_freed_nodes(const stm_sync *s)
{
    /* #791: set once at the tail of stm_sync_open by sync_reconcile_bootstrap;
     * immutable thereafter, so no lock. 0 on a cleanly-unmounted pool. */
    return s ? s->reconcile_freed_nodes : 0;
}

stm_alloc *stm_sync_alloc(const stm_sync *s, uint16_t device_id)
{
    if (!s) return NULL;
    if (device_id >= STM_POOL_DEVICES_MAX) return NULL;
    return atomic_load_explicit(&((stm_sync *)s)->allocs[device_id],
                                memory_order_acquire);
}

/* A data allocation: the drain's own spends the dirty reservation. Caller
 * holds s->lock. */
static stm_status sync_alloc_reserve_locked(stm_sync *s, stm_alloc *a,
                                            uint64_t nblocks,
                                            uint64_t hint_paddr,
                                            uint64_t *out_paddr)
{
    if (s->draining && pthread_equal(s->drainer, pthread_self()))
        return stm_alloc_reserve_for_drain(a, nblocks, hint_paddr, out_paddr);
    return stm_alloc_reserve(a, nblocks, hint_paddr, out_paddr);
}

/* As sync_alloc_reserve_locked (stm_alloc_reserve_netfree when `netfree`),
 * up to `max` blocks of the first free run of 2 or more; the length taken
 * in *got. Caller holds s->lock. */
static stm_status sync_alloc_reserve_upto_locked(stm_sync *s, stm_alloc *a,
                                                 bool netfree, uint64_t max,
                                                 uint64_t *out_paddr,
                                                 uint64_t *got)
{
    if (netfree) return stm_alloc_reserve_upto_netfree(a, max, out_paddr, got);
    if (s->draining && pthread_equal(s->drainer, pthread_self()))
        return stm_alloc_reserve_upto_for_drain(a, max, out_paddr, got);
    return stm_alloc_reserve_upto(a, max, out_paddr, got);
}

/* Whether the calling thread's data allocations are the drain's. Caller holds
 * s->lock. */
static bool sync_drains_here_locked(const stm_sync *s, bool netfree)
{
    return !netfree && s->draining && pthread_equal(s->drainer, pthread_self());
}

/* Free a reservation, the drain's or another's, that is not to be used again before
 * a commit. With or without s->lock, as sync_write_reserve_rollback. */
static void sync_alloc_free_reserved(stm_sync *s, stm_alloc *a, bool drain,
                                     uint64_t paddr)
{
    (void)(drain ? stm_alloc_free_for_drain(a, paddr, s->current_gen)
                 : stm_alloc_free_unnamed(a, paddr, s->current_gen));
}

/* How often a device had no room for what this thread wrote outside a drain. */
static _Thread_local uint64_t sync_device_full_here;

uint64_t stm_sync_device_full_here(void)
{
    return sync_device_full_here;
}

/* Give back a reservation, the drain's or another's, that no record names; one
 * the allocator will not take back goes PENDING, as any freed range. That
 * includes one fenced on both sides: freed at once it would be a free run the
 * commit did not count, which a write could take as a piece beyond what the
 * metadata admission claimed for it. Whether it is free now. With or without
 * s->lock, as sync_write_reserve_rollback. */
static bool sync_alloc_give_back(stm_sync *s, stm_alloc *a, bool drain,
                                 uint64_t paddr)
{
    stm_status us = drain ? stm_alloc_unreserve_joining_for_drain(a, paddr)
                          : stm_alloc_unreserve_joining(a, paddr);
    if (us != STM_OK) sync_alloc_free_reserved(s, a, drain, paddr);
    return us == STM_OK;
}

/* sync_alloc_give_back by the thread that reserved. Caller holds s->lock. */
static void sync_alloc_unreserve_locked(stm_sync *s, stm_alloc *a,
                                        bool netfree, uint64_t paddr)
{
    (void)sync_alloc_give_back(s, a, sync_drains_here_locked(s, netfree), paddr);
}

/* The length sync_alloc_reserve_upto_locked would take now. */
static stm_status sync_alloc_peek_upto_locked(stm_sync *s, stm_alloc *a,
                                              bool netfree, uint64_t max,
                                              uint64_t *got)
{
    return stm_alloc_peek_upto(a, max, netfree,
                               sync_drains_here_locked(s, netfree), got);
}

/* The room that sync_alloc_reserve_locked's reserve (or, `netfree`,
 * stm_alloc_reserve_netfree) is judged by: a refusal of more blocks is
 * for want of room, of fewer for want of a free run. Caller holds
 * s->lock. */
static uint64_t sync_alloc_room_locked(stm_sync *s, stm_alloc *a,
                                       bool netfree)
{
    if (netfree) return stm_alloc_avail_netfree_blocks(a);
    if (s->draining && pthread_equal(s->drainer, pthread_self()))
        return stm_alloc_data_free_blocks(a);
    return stm_alloc_avail_blocks(a);
}

void stm_sync_set_dirty_guard(stm_sync *s, bool guarded)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->dirty_guard = guarded;
    for (size_t i = 0; i < STM_POOL_DEVICES_MAX; i++)
        if (s->allocs[i]) stm_alloc_set_guarded(s->allocs[i], guarded);
    pthread_mutex_unlock(&s->lock);
}

stm_status stm_sync_dirty_reserve(stm_sync *s, uint64_t nblocks)
{
    if (!s) return STM_EINVAL;
    pthread_mutex_lock(&s->lock);
    stm_status rs = STM_OK;
    size_t i = 0;
    for (; i < STM_POOL_DEVICES_MAX; i++) {
        if (!s->allocs[i]) continue;
        rs = stm_alloc_dirty_reserve(s->allocs[i], nblocks);
        if (rs != STM_OK) break;
    }
    if (rs != STM_OK) {
        for (size_t j = 0; j < i; j++)
            if (s->allocs[j]) stm_alloc_dirty_release(s->allocs[j], nblocks);
    } else {
        s->dirty_reserved += nblocks;
    }
    pthread_mutex_unlock(&s->lock);
    return rs;
}

void stm_sync_dirty_release(stm_sync *s, uint64_t nblocks)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < STM_POOL_DEVICES_MAX; i++)
        if (s->allocs[i]) stm_alloc_dirty_release(s->allocs[i], nblocks);
    s->dirty_reserved = nblocks < s->dirty_reserved
                      ? s->dirty_reserved - nblocks : 0;
    pthread_mutex_unlock(&s->lock);
}

uint64_t stm_sync_dirty_reserved(stm_sync *s)
{
    if (!s) return 0;
    pthread_mutex_lock(&s->lock);
    uint64_t n = s->dirty_reserved;
    pthread_mutex_unlock(&s->lock);
    return n;
}

void stm_sync_drain_begin(stm_sync *s)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->drainer = pthread_self();
    s->draining = true;
    s->drain_refused = 0u;
    s->drain_spent = 0u;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_drain_end(stm_sync *s)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->draining = false;
    pthread_mutex_unlock(&s->lock);
}

/* The allocator of the device that refused this drain's write, or NULL. Caller holds
 * s->lock. */
static stm_alloc *sync_drain_refuser_locked(const stm_sync *s)
{
    const uint64_t to = s->drain_refused;
    return to != 0u ? s->allocs[stm_paddr_device(to)] : NULL;
}

stm_status stm_sync_drain_pass(stm_sync *s)
{
    if (!s) return STM_EINVAL;
    pthread_mutex_lock(&s->lock);
    stm_alloc *a = sync_drain_refuser_locked(s);
    const stm_status rs =
        !a ? STM_ENOENT
           : stm_alloc_drain_pass(a, s->drain_refused_at, s->drain_refused)
                 ? STM_OK : STM_ENOSPC;
    pthread_mutex_unlock(&s->lock);
    return rs;
}

void stm_sync_drain_cut(stm_sync *s)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    stm_alloc_drain_cut(sync_drain_refuser_locked(s));
    pthread_mutex_unlock(&s->lock);
}

uint64_t stm_sync_drain_spent(const stm_sync *s)
{
    return s ? s->drain_spent : 0u;
}

uint64_t stm_sync_avail_blocks(stm_sync *s)
{
    if (!s) return 0;
    pthread_mutex_lock(&s->lock);
    const uint64_t n = stm_alloc_avail_blocks(s->alloc);
    pthread_mutex_unlock(&s->lock);
    return n;
}

/* What `of` answers for each attached allocator at `gen`, summed. The caller holds
 * fs->global (fs->global -> s->lock is the canonical order); `of` takes a->lock:
 * s->lock -> a->lock is the established commit-path order (stm_sync_commit holds
 * s->lock across stm_alloc_flush). */
static uint64_t sync_allocs_sum(stm_sync *s, uint64_t gen,
                                uint64_t (*of)(const stm_alloc *, uint64_t gen))
{
    if (!s) return 0;
    uint64_t total = 0;
    pthread_mutex_lock(&s->lock);
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++)
        if (s->allocs[dev]) total += of(s->allocs[dev], gen);
    pthread_mutex_unlock(&s->lock);
    return total;
}

uint64_t stm_sync_pending_freed_by(stm_sync *s, uint64_t gen)
{
    return sync_allocs_sum(s, gen, stm_alloc_pending_freed_by);
}

uint64_t stm_sync_pending_named_by(stm_sync *s, uint64_t gen)
{
    return sync_allocs_sum(s, gen, stm_alloc_pending_named_by);
}

uint64_t stm_sync_pending_free_blocks(stm_sync *s)
{
    return stm_sync_pending_freed_by(s, UINT64_MAX);
}

static uint64_t sync_swept_of(const stm_alloc *a, uint64_t gen)
{
    (void)gen;
    return stm_alloc_swept_blocks(a);
}

uint64_t stm_sync_swept_blocks(stm_sync *s)
{
    return sync_allocs_sum(s, 0, sync_swept_of);
}

/* ------------------------------------------------------------------ */
/* Send holds.                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t paddr;
    uint64_t serial;        /* the allocator the pin was taken on */
} sync_hold_pin;

struct stm_sync_send_hold {
    uint64_t       barrier_token[STM_POOL_DEVICES_MAX];
    uint64_t       barrier_serial[STM_POOL_DEVICES_MAX];  /* 0: none up */
    sync_hold_pin *pins;
    size_t         n_pins;
    size_t         cap_pins;
};

/* Caller holds s->lock. A barrier whose allocator went away went with it. */
static void send_hold_drop_barriers_locked(stm_sync *s, stm_sync_send_hold *h)
{
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        if (h->barrier_serial[dev] == 0) continue;
        stm_alloc *a = s->allocs[dev];
        if (a && stm_alloc_serial(a) == h->barrier_serial[dev])
            (void)stm_alloc_barrier_drop(a, h->barrier_token[dev]);
        h->barrier_serial[dev] = 0;
    }
}

stm_status stm_sync_send_hold_begin(stm_sync *s, stm_sync_send_hold **out)
{
    if (!s || !out) return STM_EINVAL;
    *out = NULL;
    stm_sync_send_hold *h = calloc(1, sizeof *h);
    if (!h) return STM_ENOMEM;
    pthread_mutex_lock(&s->lock);
    for (uint16_t dev = 0; dev < STM_POOL_DEVICES_MAX; dev++) {
        stm_alloc *a = s->allocs[dev];
        if (!a) continue;
        stm_status rs = stm_alloc_barrier_raise(a, &h->barrier_token[dev]);
        if (rs != STM_OK) {
            send_hold_drop_barriers_locked(s, h);
            pthread_mutex_unlock(&s->lock);
            free(h);
            return rs;
        }
        h->barrier_serial[dev] = stm_alloc_serial(a);
    }
    pthread_mutex_unlock(&s->lock);
    *out = h;
    return STM_OK;
}

stm_status stm_sync_send_hold_pin(stm_sync *s, stm_sync_send_hold *h,
                                  const uint64_t *paddrs, size_t n)
{
    if (!s || !h || (!paddrs && n != 0)) return STM_EINVAL;
    if (n == 0) return STM_OK;
    if (h->cap_pins - h->n_pins < n) {
        size_t cap = h->cap_pins ? h->cap_pins : 64;
        while (cap - h->n_pins < n) {
            if (cap > SIZE_MAX / 2 / sizeof *h->pins) return STM_ENOMEM;
            cap *= 2;
        }
        sync_hold_pin *grown = realloc(h->pins, cap * sizeof *grown);
        if (!grown) return STM_ENOMEM;
        h->pins = grown;
        h->cap_pins = cap;
    }
    size_t held = 0;
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < n; i++) {
        uint16_t dev = stm_paddr_device(paddrs[i]);
        if (dev >= STM_POOL_DEVICES_MAX) continue;
        stm_alloc *a = s->allocs[dev];
        /* Only an allocator up since the barrier: a run on one attached
         * after it may have been swept and given out in between. */
        if (!a || h->barrier_serial[dev] == 0 ||
            stm_alloc_serial(a) != h->barrier_serial[dev])
            continue;
        stm_status ps = stm_alloc_pin(a, paddrs[i]);
        if (ps == STM_ENOENT) continue;
        if (ps != STM_OK) {
            pthread_mutex_unlock(&s->lock);
            return ps;
        }
        h->pins[h->n_pins].paddr  = paddrs[i];
        h->pins[h->n_pins].serial = h->barrier_serial[dev];
        h->n_pins++;
        held++;
    }
    pthread_mutex_unlock(&s->lock);
    return held != 0 ? STM_OK : STM_ECORRUPT;
}

void stm_sync_send_hold_settle(stm_sync *s, stm_sync_send_hold *h)
{
    if (!s || !h) return;
    pthread_mutex_lock(&s->lock);
    send_hold_drop_barriers_locked(s, h);
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_send_hold_end(stm_sync *s, stm_sync_send_hold *h)
{
    if (!h) return;
    if (s) {
        pthread_mutex_lock(&s->lock);
        send_hold_drop_barriers_locked(s, h);
        for (size_t i = 0; i < h->n_pins; i++) {
            uint16_t dev = stm_paddr_device(h->pins[i].paddr);
            stm_alloc *a = dev < STM_POOL_DEVICES_MAX ? s->allocs[dev] : NULL;
            if (a && stm_alloc_serial(a) == h->pins[i].serial)
                (void)stm_alloc_unpin(a, h->pins[i].paddr);
        }
        pthread_mutex_unlock(&s->lock);
    }
    free(h->pins);
    free(h);
}

/* Wedge the handle and tell the hook. Caller holds s->lock. */
static void sync_wedge_locked(stm_sync *s)
{
    s->wedged = true;
    if (s->wedge_fn) s->wedge_fn(s->wedge_user);
}

void stm_sync_set_wedge_hook(stm_sync *s, stm_sync_wedge_fn fn, void *user)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->wedge_fn = fn;
    s->wedge_user = user;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_mark_wedged(stm_sync *s)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    sync_wedge_locked(s);
    pthread_mutex_unlock(&s->lock);
}

/* ========================================================================= */
/* P5-durable-cursors: scrub-state durable bytes (push from scrub).           */
/* ========================================================================= */

stm_status stm_sync_set_scrub_durable_bytes(stm_sync     *s,
                                              const uint8_t bytes[64])
{
    if (!s || !bytes) return STM_EINVAL;
    pthread_mutex_lock(&s->lock);
    memcpy(s->scrub_durable, bytes, 64);
    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

void stm_sync_get_scrub_durable_bytes(const stm_sync *s, uint8_t out[64])
{
    if (!s || !out) {
        if (out) memset(out, 0, 64);
        return;
    }
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    memcpy(out, s->scrub_durable, 64);
    pthread_mutex_unlock(&ms->lock);
}

/* ========================================================================= */
/* P5-3c: multi-device alloc attach + mirror APIs.                             */
/* ========================================================================= */

stm_status stm_sync_attach_alloc(stm_sync *s, uint16_t device_id,
                                   stm_alloc *alloc)
{
    if (!s || !alloc) return STM_EINVAL;
    if (device_id == 0) return STM_EINVAL;                   /* primary is fixed */
    if (device_id >= STM_POOL_DEVICES_MAX) return STM_EINVAL;

    /* Cross-check: the attached alloc's device_id must match.
     * Alloc-side read; does not need the pool lock. */
    uint16_t alloc_dev = 0;
    stm_status gs = stm_alloc_get_device_id(alloc, &alloc_dev);
    if (gs != STM_OK) return gs;
    if (alloc_dev != device_id) return STM_EINVAL;

    /* P5-4b-ii-β: pool OUTER, sync INNER. Pool read (state check) and
     * sync write (allocs[] install) are one atomic region.
     *
     * R18 P2-3: the device_id upper-bound check reads pool.device_count
     * under the lock, not before. Avoids a TSan data race with a
     * concurrent add_device that extends device_count. */
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);

    if (device_id >= stm_pool_device_count(s->pool)) {
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }

    /* P5-4b-i: REMOVED slots cannot accept an alloc — they have no
     * bdev and will be evacuated in P5-4b-ii. Refuse at the pool's
     * boundary so no code path builds up stale crypt ctx / roots
     * entries for a removed device. */
    const stm_pool_device *di_check = stm_pool_device_info(s->pool, device_id);
    if (!di_check || di_check->state == STM_DEV_STATE_REMOVED) {
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }
    /* A FAULTED slot whose device is gone: the allocator is another
     * device's. */
    if (!di_check->bdev) {
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return STM_ENODEV;
    }
    if (s->allocs[device_id] != NULL) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EEXIST;
    }
    /* Defense against double-attach: check no other slot already holds
     * this handle. Would silently duplicate ownership otherwise. */
    for (size_t i = 0; i < STM_POOL_DEVICES_MAX; i++) {
        if (s->allocs[i] == alloc) {
            pthread_mutex_unlock(&s->lock);            stm_pool_unlock_shared(s->pool);
            return STM_EEXIST;
        }
    }
    /* Its data area must stop below the device's tail labels. */
    stm_status lay = stm_alloc_check_layout(alloc, di_check->bdev);
    if (lay != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return lay;
    }

    /* Install metadata crypt ctx on the attached alloc. Each device's
     * alloc tree is AEAD-encrypted under its own device_uuid so cross-
     * device replay of encrypted nodes fails tag verification. */
    const stm_pool_device *di = stm_pool_device_info(s->pool, device_id);
    if (!di) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }
    stm_btree_crypt_ctx dev_cx = sync_meta_cx(s);
    memcpy(dev_cx.device_uuid, di->uuid, sizeof dev_cx.device_uuid);
    stm_status cs = stm_alloc_set_crypt_ctx(alloc, &dev_cx);
    if (cs != STM_OK) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return cs;
    }

    /* P5-3c: on a MOUNTED sync (roots has a durable root) with an
     * entry for `device_id`, load that device's alloc tree from
     * disk. attach_alloc is the natural late-binding hook for this
     * since sync_open only knows about device 0 at that point. For
     * a freshly-created sync (no commits yet), roots is empty and
     * this path short-circuits ENOENT. */
    if (s->roots) {
        stm_tree_image_root tree;
        stm_status roots_gs = stm_alloc_roots_get(s->roots, device_id, &tree);
        if (roots_gs == STM_OK) {
            stm_status ls = stm_alloc_load(alloc, &tree);
            /* Reconcile the device's bootstrap before any reserve, as the
             * open does device 0's: it reclaims nodes a crash or the last
             * commit's frees left allocated (#791), and restores those a
             * bitmap the alloc's open could not confirm marks free though
             * the tree just loaded holds them, which the next commit's COW
             * would take. A pass that does not complete refuses the attach
             * only where it is owed (sync_boot_owes_reconcile). A read-only
             * pool reserves nothing. */
            if (ls == STM_OK && !s->read_only) {
                const bool owed =
                    sync_boot_owes_reconcile(stm_alloc_bootstrap(alloc));
                stm_status rs = sync_reconcile_attached(alloc, device_id);
                if (rs != STM_OK && owed) ls = rs;
            }
            if (ls != STM_OK) {
                pthread_mutex_unlock(&s->lock);                stm_pool_unlock_shared(s->pool);
                return ls;
            }
        } else if (roots_gs != STM_ENOENT) {
            pthread_mutex_unlock(&s->lock);            stm_pool_unlock_shared(s->pool);
            return roots_gs;
        }
    }

    stm_alloc_set_guarded(alloc, s->dirty_guard);
    stm_alloc_dirty_set(alloc, s->dirty_reserved);
    s->allocs[device_id] = alloc;
    s->n_attached++;
    pthread_mutex_unlock(&s->lock);    stm_pool_unlock_shared(s->pool);
    return STM_OK;
}

stm_status stm_sync_reserve_mirror(stm_sync *s, uint64_t nblocks,
                                      size_t n_replicas,
                                      uint64_t out_paddrs[])
{
    if (!s || !out_paddrs) return STM_EINVAL;
    if (nblocks == 0) return STM_EINVAL;
    if (n_replicas == 0 || n_replicas > STM_POOL_DEVICES_MAX) return STM_EINVAL;

    /* P5-4b-ii-β: pool OUTER (we iterate devices). */
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);

    /* R15 F5 P2: runtime guards. RO pools refuse mutating ops up-
     * front. Wedged pools refuse everything to preserve post-mortem
     * state. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EROFS; }

    /* Profile must match requested replica count. */
    if (s->redundancy.kind != STM_RED_MIRROR) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }
    if ((size_t)s->redundancy.mirror_n != n_replicas) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }

    /* P5-4b-ii-α: pick the first n_replicas ONLINE devices (skip
     * EVACUATING, REMOVED, FAULTED, etc). Pre-P5-4b-ii reserve_mirror
     * used a positional [0, n) scan which would allocate to an
     * EVACUATING device if one sat at index < n_replicas, defeating
     * the drain. Roster order is preserved — the first n ONLINE
     * slots by device_id are the chosen replica carriers.
     *
     * Rejection cases:
     *   - fewer than n_replicas ONLINE devices with attached allocs
     *     → STM_EINVAL (caller's redundancy guard should have caught).
     *   - survivor count drops below n_replicas mid-loop (e.g. FAULTED
     *     race) → rollback reserved paddrs, surface error. */
    uint16_t targets[STM_POOL_DEVICES_MAX];
    size_t targets_n = 0;
    size_t roster_n  = stm_pool_device_count(s->pool);
    for (size_t i = 0; i < roster_n && targets_n < n_replicas; i++) {
        const stm_pool_device *di = stm_pool_device_info(s->pool, (uint16_t)i);
        if (!di) continue;
        if (di->state != STM_DEV_STATE_ONLINE) continue;
        if (s->allocs[i] == NULL) continue;
        targets[targets_n++] = (uint16_t)i;
    }
    if (targets_n < n_replicas) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }

    /* Reserve on each chosen device. On per-device failure, unwind
     * the already-reserved paddrs so the pool's on-disk state reflects
     * all-or-nothing. (In-RAM alloc state hasn't committed yet either
     * way; the unwind keeps the RAM picture clean for the next
     * attempt.) */
    size_t reserved = 0;
    stm_status last_err = STM_OK;
    for (size_t i = 0; i < n_replicas; i++) {
        uint64_t pi = 0;
        stm_status rs = sync_alloc_reserve_locked(s, s->allocs[targets[i]],
                                                  nblocks, 0, &pi);
        if (rs != STM_OK) { last_err = rs; break; }
        out_paddrs[i] = pi;
        reserved++;
    }
    if (last_err != STM_OK) {
        /* R15 F4 P2: best-effort rollback — free each already-reserved
         * range so the next commit sweeps them from the PENDING list.
         *
         * Sweep criterion (allocator.tla + alloc_commit): PENDING
         * entries with free_gen < committed_gen are reclaimed. The
         * next sync_commit sets committed_gen = s->current_gen, so
         * free_gen must be < current_gen for same-commit sweep. Using
         * auth_gen is clean: auth_gen <= current_gen - 2 (post-
         * commit) or 0 (fresh) — always < current_gen. Pre-fix used
         * current_gen directly, which left entries PENDING for one
         * extra commit (not a correctness bug; a cleanup delay).
         *
         * Ignore per-free errors — we're already in the error path. */
        for (size_t i = 0; i < reserved; i++) {
            (void)stm_alloc_free(s->allocs[targets[i]], out_paddrs[i], s->auth_gen);
            out_paddrs[i] = 0;
        }
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return last_err;
    }

    pthread_mutex_unlock(&s->lock);    stm_pool_unlock_shared(s->pool);
    return STM_OK;
}

/* Compute the quorum threshold for `n` parallel writes — ⌊n/2⌋+1,
 * matching the commit-UB quorum. */
static inline size_t mirror_quorum(size_t n)
{
    return n / 2u + 1u;
}

stm_status stm_sync_mirror_write(stm_sync *s, const uint64_t paddrs[],
                                    size_t n, const void *buf, size_t len,
                                    size_t *out_n_confirmed)
{
    if (!s || !paddrs || !buf) return STM_EINVAL;
    if (n == 0 || n > STM_POOL_DEVICES_MAX) return STM_EINVAL;
    /* Only 4 KiB-aligned lengths today — matches the UB/page grain and
     * the stm_paddr_offset -> byte-offset conversion. */
    if (len == 0 || (len % STM_UB_SIZE) != 0) return STM_EINVAL;

    /* P5-4b-ii-β: pool OUTER (per-paddr device_bdev reads). Held across
     * the I/O so the target bdev pointer doesn't get invalidated by a
     * concurrent finish_evacuation mid-write. */
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);

    /* R15 F5 P2: runtime guards — same pattern as reserve_mirror. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EROFS; }

    size_t confirmed = 0;
    stm_status last_err = STM_OK;
    for (size_t i = 0; i < n; i++) {
        uint16_t dev = stm_paddr_device(paddrs[i]);
        uint64_t off = stm_paddr_offset(paddrs[i]) * (uint64_t)STM_UB_SIZE;
        stm_bdev *bd = stm_pool_device_bdev(s->pool, dev);
        if (!bd) { last_err = STM_EINVAL; continue; }

        /* R21 (P5-6 P1): skip FAULTED replicas. Symmetric with
         * mirror_read's P5-4d-α behavior. Write-through to a FAULTED
         * device can hang or propagate EIO, starving mirror_quorum. */
        const stm_pool_device *di = stm_pool_device_info(s->pool, dev);
        if (di && di->state == STM_DEV_STATE_FAULTED) continue;

        stm_status ws = stm_bdev_write(bd, off, buf, len);
        if (ws != STM_OK) { last_err = ws; continue; }
        stm_status fs = stm_bdev_fsync(bd);
        if (fs != STM_OK) { last_err = fs; continue; }
        confirmed++;
    }
    if (out_n_confirmed) *out_n_confirmed = confirmed;

    pthread_mutex_unlock(&s->lock);    stm_pool_unlock_shared(s->pool);

    if (confirmed >= mirror_quorum(n)) return STM_OK;
    /* Sub-quorum: surface STM_EQUORUM (new P5-2 status code for
     * quorum-write failures) unless we observed a more specific error.
     * Either way the pool has some replicas durable; scrub / retry
     * reconciles per ARCH §7.15. */
    return (last_err != STM_OK) ? last_err : STM_EQUORUM;
}

stm_status stm_sync_mirror_read(stm_sync *s, const uint64_t paddrs[],
                                   size_t n, void *buf, size_t len,
                                   const uint8_t expected_csum[32])
{
    if (!s || !paddrs || !buf || !expected_csum) return STM_EINVAL;
    if (n == 0 || n > STM_POOL_DEVICES_MAX) return STM_EINVAL;
    if (len == 0 || (len % STM_UB_SIZE) != 0) return STM_EINVAL;

    /* P5-4b-ii-β: pool OUTER for per-paddr device_bdev lookups. */
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);

    /* R15 F5 P2: mirror_read is a read-only path — works on RO
     * pools (it's how the RO caller accesses data). Wedged still
     * refuses though: a wedged handle's in-RAM state is no longer
     * trustworthy and the pool device may be mid-inconsistency. */
    if (s->wedged) { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EWEDGED; }

    /* R15 F7 P3: preserve the FIRST non-OK status across replicas
     * for operator diagnostics. E.g. replica 0 fails with STM_EIO
     * and replica 1 fails csum — the caller should see STM_EIO as
     * the more specific failure, not STM_ECORRUPT (which hides the
     * real I/O fault). Symmetric to R14 P3-5's last_hard_err pattern
     * in write_ub_to_all_devices. */
    stm_status first_err = STM_OK;
    for (size_t i = 0; i < n; i++) {
        uint16_t dev = stm_paddr_device(paddrs[i]);
        uint64_t off = stm_paddr_offset(paddrs[i]) * (uint64_t)STM_UB_SIZE;

        /* P5-4d-α: skip non-ONLINE devices. FAULTED → physically
         * unreachable, and its on-disk content may be stale post-
         * rejoin (P5-4d-β reconciles); reading from it would return
         * stale bytes that fail csum and delay the OK replica. REMOVED
         * → bdev is NULL, we'd skip via the null check anyway, but
         * the state check is explicit and documents intent.
         * EVACUATING → bdev still valid; the spec (evac.tla) keeps
         * EVACUATING replicas in LiveDevices, so mirror_read may read
         * from them during drain. Allow EVACUATING but skip FAULTED /
         * REMOVED / others. */
        const stm_pool_device *di = stm_pool_device_info(s->pool, dev);
        if (!di ||
            (di->state != STM_DEV_STATE_ONLINE &&
             di->state != STM_DEV_STATE_EVACUATING)) {
            if (first_err == STM_OK) first_err = STM_EINVAL;
            continue;
        }

        stm_bdev *bd = stm_pool_device_bdev(s->pool, dev);
        if (!bd) {
            if (first_err == STM_OK) first_err = STM_EINVAL;
            continue;
        }

        stm_status rs = stm_bdev_read(bd, off, buf, len);
        if (rs != STM_OK) {
            if (first_err == STM_OK) first_err = rs;
            continue;
        }

        stm_blake3_hash h;
        stm_blake3(buf, len, &h);
        if (memcmp(h.bytes, expected_csum, 32) == 0) {
            pthread_mutex_unlock(&s->lock);            stm_pool_unlock_shared(s->pool);
            return STM_OK;
        }
        /* csum mismatch: this replica is corrupt / stale; try next. */
        if (first_err == STM_OK) first_err = STM_ECORRUPT;
    }

    pthread_mutex_unlock(&s->lock);    stm_pool_unlock_shared(s->pool);
    /* No replica passed the csum check. */
    return (first_err != STM_OK) ? first_err : STM_ECORRUPT;
}

/* ========================================================================= */
/* P5-4b-ii-α: evacuation step.                                               */
/* ========================================================================= */

/* A device with no allocator attached: STM_OK when the pool records no tree
 * for it (nothing to drain), STM_EBUSY when it records one (it may hold
 * replicas no read here can see: a caller that attached no allocator, or a
 * FAULTED device that is gone), and any other lookup failure as it is. */
static stm_status sync_unattached_tree_locked(stm_sync *s, uint16_t device_id)
{
    if (!s->roots) return STM_OK;
    stm_status rg = stm_alloc_roots_get(s->roots, device_id, NULL);
    if (rg == STM_ENOENT) return STM_OK;
    return rg == STM_OK ? STM_EBUSY : rg;
}

stm_status stm_sync_evacuation_step(stm_sync *s, uint16_t target_device_id,
                                       uint16_t survivor_device_id,
                                       uint64_t *out_old_paddr,
                                       uint64_t *out_new_paddr)
{
    if (!s || !out_old_paddr || !out_new_paddr) return STM_EINVAL;
    if (survivor_device_id == target_device_id) return STM_EINVAL;
    *out_old_paddr = 0;
    *out_new_paddr = 0;

    /* P5-4b-ii-β: pool OUTER. Target + survivor state reads, per-paddr
     * bdev lookups, and the alloc-tree migration must all be atomic
     * w.r.t. concurrent add_device / finish_evacuation.
     *
     * R18 P2-3: device_count upper-bound checks moved inside the pool
     * lock to avoid a TSan race with concurrent add_device. */
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);

    if (target_device_id >= stm_pool_device_count(s->pool) ||
        survivor_device_id >= stm_pool_device_count(s->pool)) {
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }

    /* R15 F5 P2 symmetric: RO/wedged refuses mutation. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EROFS; }

    const stm_pool_device *td = stm_pool_device_info(s->pool, target_device_id);
    if (!td) { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EINVAL; }
    /* The target MUST be EVACUATING — set by stm_pool_begin_evacuation.
     * This is the state byte's load-bearing role: it signals reserve_mirror
     * / sync_commit / this step which device is the drain target. Calling
     * evacuation_step on a device that isn't draining is a caller bug. */
    if (td->state != STM_DEV_STATE_EVACUATING) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }

    /* Survivor must be ONLINE, non-target, with an attached alloc. The
     * caller supplies the id (it knows which device holds the OTHER
     * replicas of the block being moved, so it can pick one that does
     * not already hold b — the spec's `s \notin replicas[b]` check is
     * delegated to the caller, who sees the replica list). */
    const stm_pool_device *sd = stm_pool_device_info(s->pool, survivor_device_id);
    if (!sd || sd->state != STM_DEV_STATE_ONLINE) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }

    stm_alloc *target_alloc = s->allocs[target_device_id];
    if (!target_alloc) {
        /* No allocator: nothing to drain (STM_ENOENT) only when the pool
         * records no tree for the target, as finish_evacuation decides. */
        stm_status us = sync_unattached_tree_locked(s, target_device_id);
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return us == STM_OK ? STM_ENOENT : us;
    }

    /* Spec's EvacuatePaddr precondition: pick one allocated range on d.
     * first_allocated returns the lowest-start entry with refcount >= 1.
     * STM_ENOENT here = tree drained = caller finalizes. */
    uint64_t old_paddr = 0, length_blocks = 0;
    stm_status fs = stm_alloc_first_allocated(target_alloc,
                                                &old_paddr, &length_blocks);
    if (fs != STM_OK) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return fs;   /* STM_ENOENT = done, STM_ECORRUPT = surface up */
    }
    if (length_blocks == 0) {
        /* Defensive: an entry with length_blocks=0 would imply a
         * corrupt tree value. first_allocated surfaces length from
         * the val blob; a 0 here means the tree has a junk entry. */
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_ECORRUPT;
    }

    /* R17 P2-3: cap the per-step copy window. Without a cap, a large
     * contiguous allocation (e.g. a multi-GiB extent from a P6 writer)
     * would malloc proportional RAM in one step. The alloc tree doesn't
     * yet support partial-free, so we can't stream sub-ranges; instead,
     * refuse the over-large range with STM_ENOTSUPPORTED. Operators hit
     * this only when they have ranges > STM_EVAC_STEP_MAX_BYTES; the
     * P5-4c scope will add partial-free + streaming to close this gap.
     * The size_t overflow guard is separate — on 32-bit platforms a
     * sufficiently large length_blocks × STM_UB_SIZE wraps. */
    static const uint64_t STM_EVAC_STEP_MAX_BYTES = 4u * 1024u * 1024u;
    if (length_blocks > (uint64_t)SIZE_MAX / (uint64_t)STM_UB_SIZE) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_ERANGE;
    }
    if (length_blocks > STM_EVAC_STEP_MAX_BYTES / (uint64_t)STM_UB_SIZE) {
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_ENOTSUPPORTED;
    }

    uint16_t survivor = survivor_device_id;

    /* Read + reserve + write + free — all in the critical section so the
     * caller's next sync_commit persists the complete migration (or
     * rolls back wholesale on failure). EvacuationAtomic in evac.tla
     * asserts this atomicity at the block-granularity level. */
    size_t nbytes = (size_t)length_blocks * (size_t)STM_UB_SIZE;
    uint8_t *buf = malloc(nbytes);
    if (!buf) { pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_ENOMEM; }

    /* 1) Read from target. */
    stm_bdev *target_bd = stm_pool_device_bdev(s->pool, target_device_id);
    if (!target_bd) { free(buf); pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return STM_EINVAL; }
    uint64_t target_off = stm_paddr_offset(old_paddr) * (uint64_t)STM_UB_SIZE;
    stm_status rs = stm_bdev_read(target_bd, target_off, buf, nbytes);
    if (rs != STM_OK) { free(buf); pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return rs; }

    /* 2) Reserve length_blocks on survivor. */
    stm_alloc *surv_alloc = s->allocs[survivor];
    uint64_t new_paddr = 0;
    stm_status res = sync_alloc_reserve_locked(s, surv_alloc, length_blocks,
                                               0, &new_paddr);
    if (res != STM_OK) { free(buf); pthread_mutex_unlock(&s->lock); stm_pool_unlock_shared(s->pool); return res; }

    /* 3) Write to survivor + fsync. We do NOT fan out to all survivors
     * here — evacuation rehomes ONE copy (target's copy → survivor's
     * copy). Other existing replicas on OTHER survivors keep their
     * data; the caller's bptr list becomes (old_target_paddr, ...) →
     * (new_survivor_paddr, ...) via the return values. */
    stm_bdev *surv_bd = stm_pool_device_bdev(s->pool, survivor);
    if (!surv_bd) {
        (void)stm_alloc_free(surv_alloc, new_paddr, s->auth_gen);
        free(buf);
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return STM_EINVAL;
    }
    uint64_t surv_off = stm_paddr_offset(new_paddr) * (uint64_t)STM_UB_SIZE;
    stm_status ws = stm_bdev_write(surv_bd, surv_off, buf, nbytes);
    if (ws == STM_OK) ws = stm_bdev_fsync(surv_bd);
    if (ws != STM_OK) {
        /* Roll back the survivor reservation — the write didn't land so
         * the reservation is unreferenced. free_gen = auth_gen so the
         * next commit's sweep reclaims it (allocator.tla's strict-less-
         * than sweep criterion). */
        (void)stm_alloc_free(surv_alloc, new_paddr, s->auth_gen);
        free(buf);
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return ws;
    }
    free(buf);

    /* 4) Free the target's entry. The target bdev's data is now stale
     * but WILL NOT be read after finish_evacuation (target transitions
     * to REMOVED, mirror_read skips REMOVED). free_gen = auth_gen so
     * the next commit sweeps the PENDING entry (allocator.tla). */
    stm_status frs = stm_alloc_free(target_alloc, old_paddr, s->auth_gen);
    if (frs != STM_OK) {
        /* Target tree refused the free — shouldn't happen since we just
         * got this paddr from first_allocated, but defensively roll
         * back the survivor reservation. */
        (void)stm_alloc_free(surv_alloc, new_paddr, s->auth_gen);
        pthread_mutex_unlock(&s->lock);        stm_pool_unlock_shared(s->pool);
        return frs;
    }

    *out_old_paddr = old_paddr;
    *out_new_paddr = new_paddr;

    pthread_mutex_unlock(&s->lock);    stm_pool_unlock_shared(s->pool);
    return STM_OK;
}

/* ========================================================================= */
/* R17 P1-2 / P2-5: sync-level safe wrappers for device removal.             */
/* ========================================================================= */

/* Shared drain check: does s->allocs[device_id] hold ALLOCATED
 * (refcount >= 1) entries? ASSUMES caller holds sync's lock.
 *
 * Returns:
 *   STM_OK      — tree drained; safe to remove.
 *   STM_EBUSY   — ≥1 allocated range remains; caller must evacuate.
 *   (other)     — passthrough of alloc_first_allocated's error. */
static stm_status sync_require_drained_locked(stm_sync *s, uint16_t device_id)
{
    if (device_id >= stm_pool_device_count(s->pool)) return STM_EINVAL;

    stm_alloc *a = s->allocs[device_id];
    if (!a) return sync_unattached_tree_locked(s, device_id);
    uint64_t probe_paddr = 0, probe_length = 0;
    stm_status fs = stm_alloc_first_allocated(a, &probe_paddr, &probe_length);

    if (fs == STM_ENOENT) return STM_OK;       /* drained */
    if (fs == STM_OK)     return STM_EBUSY;    /* still has data */
    return fs;                                  /* ECORRUPT etc. */
}

/* The floor a removal keeps: the caller's, never below the pool's mirror
 * width, which the next open's sync_redundancy_decode requires of the live
 * devices (OPEN-BUGS (bg): a removal under it left a pool no open could
 * mount, STM_ECORRUPT). */
static size_t sync_removal_floor(const stm_sync *s, size_t redundancy_floor)
{
    size_t mw = s->redundancy.kind == STM_RED_MIRROR
                ? (size_t)s->redundancy.mirror_n : 0;
    return redundancy_floor > mw ? redundancy_floor : mw;
}

/* The handle a remove's commit writes on the device it leaves: the
 * pool's, taken before the pool drops it; none for a FAULTED device. */
static stm_bdev *sync_leaver_bdev(stm_sync *s, uint16_t device_id)
{
    const stm_pool_device *dv = stm_pool_device_info(s->pool, device_id);
    if (!dv || dv->state == STM_DEV_STATE_FAULTED) return NULL;
    return stm_pool_device_bdev(s->pool, device_id);
}

stm_status stm_sync_remove_device(stm_sync *s, uint16_t device_id,
                                     size_t redundancy_floor)
{
    if (!s) return STM_EINVAL;
    /* Safe wrapper: verify the device's alloc tree is drained before
     * letting the pool primitive mark it REMOVED. Without this, a
     * caller who hasn't evacuated first would silently strip replicas
     * (R17 P1-2). device_id == 0 is rejected by pool_remove_device
     * itself (R17 P1-1).
     *
     * P5-4b-ii-β: acquire pool.wrlock BEFORE sync.lock (global lock
     * order). With both held, the drain check and the pool state
     * transition are atomic w.r.t. any other sync or pool caller —
     * closes the race where a concurrent sync_reserve_mirror could
     * install data on the about-to-be-REMOVED slot between check and
     * transition (R17 lingering concern).
     *
     * R23 P3-4: this wrapper uses _locked pool primitives that
     * BYPASS the pool-layer replace-in-flight claim check.  An
     * external caller's `stm_sync_remove_device(new_slot)` while a
     * replace was in flight could thus tear down the partial state.
     * Defend by consulting the claim explicitly — refuse STM_EBUSY
     * if the caller's target slot matches the in-flight replace's
     * claim. */
    stm_pool_lock_exclusive(s->pool);
    pthread_mutex_lock(&s->lock);

    stm_status ret;
    uint16_t claim = stm_pool_replace_claim_locked(s->pool);
    if (s->wedged) {
        ret = STM_EWEDGED;
    } else if (claim != STM_POOL_REPLACE_CLAIM_NONE && claim == device_id) {
        ret = STM_EBUSY;
    } else if (sync_retry_pending(s)) {
        ret = STM_EBUSY;    /* the stashed reservation's quorum (res_ub) */
    } else if (sync_change_pending(s)) {
        ret = STM_EBUSY;    /* one device per roster change (sync_change_of) */
    } else {
        stm_status ds = sync_require_drained_locked(s, device_id);
        ret = ds;
        if (ds == STM_OK) {
            stm_bdev *lb = sync_leaver_bdev(s, device_id);
            ret = stm_pool_remove_device_locked(
                s->pool, device_id, sync_removal_floor(s, redundancy_floor));
            if (ret == STM_OK) {
                s->leaver_bdev = lb;
                s->leaver_slot = device_id;
                s->left |= UINT64_C(1) << device_id;
            }
        }
    }

    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_exclusive(s->pool);
    return ret;
}

/* A dead open's removal of a FAULTED slot whose device is missing
 * (stm_sync_open_dead): stm_sync_remove_device without the drain check,
 * which a tree no read reaches cannot pass (the pool's record of the tree
 * goes instead), and allowed beside an evacuation in flight
 * (stm_pool_remove_dead_locked). */
static stm_status sync_remove_dead(stm_sync *s, uint16_t device_id,
                                   size_t redundancy_floor)
{
    stm_pool_lock_exclusive(s->pool);
    pthread_mutex_lock(&s->lock);
    stm_status ret;
    const stm_pool_device *dv = stm_pool_device_info(s->pool, device_id);
    if (s->wedged) {
        ret = STM_EWEDGED;
    } else if (sync_retry_pending(s) || sync_change_pending(s) ||
               stm_pool_replace_claim_locked(s->pool) == device_id) {
        ret = STM_EBUSY;
    } else if (!dv || dv->state != STM_DEV_STATE_FAULTED) {
        ret = STM_EINVAL;
    } else {
        stm_bdev *lb = sync_leaver_bdev(s, device_id);
        ret = stm_pool_remove_dead_locked(
            s->pool, device_id, sync_removal_floor(s, redundancy_floor));
        if (ret == STM_OK) {
            s->leaver_bdev = lb;
            s->leaver_slot = device_id;
            s->left |= UINT64_C(1) << device_id;
            if (s->allocs[device_id]) {
                s->allocs[device_id] = NULL;
                if (s->n_attached > 0) s->n_attached--;
            }
            stm_status rs = stm_alloc_roots_remove(s->roots, device_id);
            if (rs != STM_OK && rs != STM_ENOENT) ret = rs;
        }
    }
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_exclusive(s->pool);
    return ret;
}

stm_status stm_sync_finish_evacuation(stm_sync *s, uint16_t device_id)
{
    if (!s) return STM_EINVAL;
    /* Same atomic (pool.wrlock + sync.lock) composition as
     * stm_sync_remove_device. On success, also detach s->allocs[X]
     * under the same locks so the next sync_commit's per-device loop
     * (which holds pool.rdlock) sees a consistent REMOVED slot with
     * no attached alloc.
     *
     * R23 P3-4: same claim-check as stm_sync_remove_device. */
    stm_pool_lock_exclusive(s->pool);
    pthread_mutex_lock(&s->lock);

    stm_status ret;
    uint16_t claim = stm_pool_replace_claim_locked(s->pool);
    if (s->wedged) {
        ret = STM_EWEDGED;
    } else if (claim != STM_POOL_REPLACE_CLAIM_NONE && claim == device_id) {
        ret = STM_EBUSY;
    } else if (sync_retry_pending(s) || sync_change_pending(s)) {
        ret = STM_EBUSY;    /* as in stm_sync_remove_device */
    } else if (stm_pool_live_device_count(s->pool) <
               sync_removal_floor(s, 0) + 1u) {
        ret = STM_EINVAL;   /* the mirror width (sync_removal_floor) */
    } else {
        stm_status ds = sync_require_drained_locked(s, device_id);
        ret = ds;
        if (ds == STM_OK) {
            stm_bdev *lb = sync_leaver_bdev(s, device_id);
            ret = stm_pool_finish_evacuation_locked(s->pool, device_id);
            if (ret == STM_OK) {
                s->leaver_bdev = lb;
                s->leaver_slot = device_id;
                s->left |= UINT64_C(1) << device_id;
            }
            if (ret == STM_OK && s->allocs[device_id]) {
                s->allocs[device_id] = NULL;
                if (s->n_attached > 0) s->n_attached--;
            }
        }
    }

    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_exclusive(s->pool);
    return ret;
}

/* ========================================================================= */
/* P5-4c-α: ONLINE → ONLINE device replacement.                               */
/* ========================================================================= */

/* R19 P2-2 + P5-8: rollback helper for attach/set-device-id failure
 * or any post-claim error path. If the pool-level remove itself fails
 * (redundancy_floor too tight, or a concurrent EVACUATING elsewhere
 * blocks via STM_EBUSY), the pool has an in-RAM-only ONLINE slot
 * without an attached alloc — sync_commit won't persist it (commit
 * consults the pool slot's state but also checks allocs[X]; an
 * unattached slot is uncommitable data-wise). We wedge the sync handle
 * so the next call surfaces the inconsistency loudly rather than
 * compounding the bug, and answer true, so this call answers
 * STM_EWEDGED.
 *
 * P5-8: rollback runs atomically with claim-clear under one
 * pool.wrlock — `_locked` variants bypass the claim check (which
 * would otherwise refuse remove of the slot we're trying to roll back).
 * Its callers hold the claim on a slot this call added. */
static bool replace_rollback_or_wedge(stm_sync *s, uint16_t new_slot,
                                         size_t redundancy_floor)
{
    stm_pool_lock_exclusive(s->pool);
    pthread_mutex_lock(&s->lock);
    stm_status rs = stm_pool_remove_device_locked(s->pool, new_slot,
                                                  redundancy_floor);
    /* Authorized clear: only releases OUR claim on new_slot. If the
     * claim was on a different slot (impossible in the current path
     * but defense-in-depth), we'd get STM_EBUSY and leave it alone. */
    (void)stm_pool_clear_replace_claim_locked(s->pool, new_slot);
    if (rs == STM_OK) s->left |= UINT64_C(1) << new_slot;
    else sync_wedge_locked(s);
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_exclusive(s->pool);
    return rs != STM_OK;
}


stm_status stm_sync_replace_device_online(
    stm_sync *s, uint16_t old_device_id,
    const stm_pool_device *new_device,
    stm_alloc *new_alloc,
    size_t redundancy_floor,
    uint16_t *out_new_device_id)
{
    if (!s || !new_device || !new_alloc) return STM_EINVAL;

    /* R19 P2-4: upfront wedged/read-only guards. Without these,
     * step 1's add_device mutates pool in-RAM but step 3's commit
     * then refuses under the same wedged/RO state, leaving a
     * phantom slot. Mirror reserve_mirror's prologue. */
    pthread_mutex_lock(&s->lock);
    bool wedged = s->wedged;
    bool ro     = s->read_only;
    pthread_mutex_unlock(&s->lock);
    if (wedged) return STM_EWEDGED;
    if (ro)     return STM_EROFS;

    /* Pre-checks. device_id=0 guard mirrors pool layer (R17 P1-1);
     * we catch it here too so the caller gets a clean error before
     * we start adding + committing. */
    if (old_device_id == 0) return STM_ENOTSUPPORTED;

    /* Snapshot old slot state under pool.rdlock. Release before any
     * mutator (which takes wrlock internally — recursive acquire is
     * UB under POSIX rwlocks).
     *
     * R19 P3-1: capture the state into a local bool / enum, not a
     * pointer held past the unlock. The pointer itself is stable
     * (fixed-array slot), but future edits might inadvertently
     * dereference it outside the lock. */
    stm_pool_lock_shared(s->pool);
    const stm_pool_device *old = stm_pool_device_info(s->pool,
                                                          old_device_id);
    bool old_exists = (old != NULL);
    stm_device_state old_state = old_exists ? old->state
                                             : STM_DEV_STATE_UNSET;
    stm_pool_unlock_shared(s->pool);

    if (!old_exists) return STM_EINVAL;

    /* R19 P2-1: idempotent resume. If a previous invocation durably
     * landed the new device (step 3) + transitioned old to EVACUATING
     * (step 5) and then failed mid-drain, the pool's on-disk state
     * is EVACUATING with the new device already ONLINE. A retry that
     * refused due to old's non-ONLINE state would strand progress.
     * Instead, if old is EVACUATING AND the caller's new_alloc is
     * already attached at some slot, we resume from step 6.
     *
     * Detection: caller re-passes the same new_alloc with its
     * device_id already set to an attached slot. We validate and
     * drive the drain to completion. This supports retry without
     * duplicating the add. */
    uint16_t new_slot = UINT16_MAX;
    if (old_state == STM_DEV_STATE_EVACUATING) {
        uint16_t alloc_dev = 0;
        stm_status gs = stm_alloc_get_device_id(new_alloc, &alloc_dev);
        if (gs != STM_OK) return gs;
        if (alloc_dev == 0 || alloc_dev >= STM_POOL_DEVICES_MAX) {
            return STM_EINVAL;
        }

        /* R23 P2-3 + P1-1: alloc-identity check + claim acquisition
         * MUST be atomic against concurrent stm_sync_remove_device(S)
         * / stm_pool_fail_device(S) / stm_pool_begin_evacuation(S) on
         * the new slot.  Hold pool.wrlock + sync.lock together across
         * the validation + claim-set so no window opens between them.
         *
         * Lock order is POOL OUTER, SYNC INNER (matching the
         * codebase's global rule).  set_replace_claim_locked is
         * idempotent on same-slot reclaim, so a prior failed call's
         * still-held claim is accepted without flapping. */
        stm_pool_lock_exclusive(s->pool);
        pthread_mutex_lock(&s->lock);
        bool already_attached = (s->allocs[alloc_dev] == new_alloc);
        pthread_mutex_unlock(&s->lock);
        if (!already_attached) {
            stm_pool_unlock_exclusive(s->pool);
            return STM_EINVAL;
        }
        stm_status cls = stm_pool_set_replace_claim_locked(s->pool, alloc_dev);
        stm_pool_unlock_exclusive(s->pool);
        if (cls != STM_OK) return cls;

        new_slot = alloc_dev;
        if (out_new_device_id) *out_new_device_id = new_slot;
        /* Resume: drain + finish + commit. Skip steps 1-5. */
        goto drain_loop;
    }

    if (old_state == STM_DEV_STATE_FAULTED) {
        /* Reconstruct path — reads from surviving replicas instead
         * of from old. Needs bptr-layer iteration of block replicas;
         * not available at this layer. Deferred to P5-4c-β. */
        return STM_ENOTSUPPORTED;
    }
    if (old_state != STM_DEV_STATE_ONLINE) return STM_EINVAL;

    /* R22 (P5-6 P2-1) + R23 P1-1: ADDED-NOT-YET-EVACUATING resume.
     *
     * A previous invocation may have completed step 1 (add) + 2a
     * (set_device_id) + 2b (attach_alloc) successfully but failed at
     * step 3 (first sync_commit) with STM_EQUORUM or similar. In
     * that state the in-RAM pool roster has new_device at an ONLINE
     * slot with new_alloc attached, but the durable state is pre-add.
     * old_device_id is still ONLINE (step 4 never ran).
     *
     * The existing EVACUATING resume (above) covers step-5+ failures.
     * Without this ADDED-ONLINE path, retry with the same args would
     * hit stm_pool_add_device_locked's UUID uniqueness walk and
     * return STM_EEXIST — no clean recovery, operator has to unmount.
     *
     * R23 P1-1: UUID lookup + slot-0 + state validation + alloc-identity
     * check + set_claim MUST be atomic under one pool.wrlock + sync.lock
     * critical section.  Pre-fix the lookup ran under pool.rdlock,
     * released, then alloc-check under sync.lock, released, then
     * set_claim under wrlock — a window opened in which a concurrent
     * stm_sync_remove_device(S) (which uses _locked pool primitives
     * that bypass the claim check, since it isn't held yet) could flip
     * S to REMOVED.  Retry's evac_step would then refuse the REMOVED
     * survivor → wedge.  Atomic acquisition closes that window.
     *
     * Detection: walk roster for new_device->uuid at ONLINE.  Slot 0
     * + non-ONLINE matches refuse via stm_pool_claim_resume_slot_locked.
     * Then check alloc-identity (s->allocs[slot] == new_alloc) +
     * belt check (alloc.device_id == slot) under sync.lock.  All
     * inside one pool.wrlock CS. */
    uint16_t resume_slot = STM_POOL_REPLACE_CLAIM_NONE;
    bool resume_path = false;
    stm_status resume_err = STM_OK;
    stm_pool_lock_exclusive(s->pool);
    {
        stm_status crs = stm_pool_claim_resume_slot_locked(
            s->pool, new_device->uuid, &resume_slot);
        if (crs == STM_OK) {
            /* Slot found at ONLINE, claim is now held.  Validate
             * alloc-identity under sync.lock (still inside pool.wrlock
             * — POOL OUTER SYNC INNER). */
            pthread_mutex_lock(&s->lock);
            bool alloc_matches = (s->allocs[resume_slot] == new_alloc);
            pthread_mutex_unlock(&s->lock);
            if (!alloc_matches) {
                /* Caller's UUID matches a slot we just claimed, but
                 * the alloc identity differs.  Release our claim
                 * (we set it; we own it) and surface as caller
                 * conflict. */
                (void)stm_pool_clear_replace_claim_locked(s->pool, resume_slot);
                resume_err = STM_EEXIST;
            } else {
                /* Belt: alloc.device_id matches the slot (attach_alloc
                 * enforced this on the original call). */
                uint16_t alloc_dev = 0;
                stm_status gs = stm_alloc_get_device_id(new_alloc, &alloc_dev);
                if (gs != STM_OK || alloc_dev != resume_slot) {
                    (void)stm_pool_clear_replace_claim_locked(s->pool, resume_slot);
                    resume_err = (gs != STM_OK) ? gs : STM_EINVAL;
                } else {
                    resume_path = true;
                }
            }
        } else if (crs == STM_ENOENT) {
            /* No UUID match → fall through to fresh-add. */
        } else {
            /* STM_EINVAL = match at slot 0 / non-ONLINE state.
             * STM_EBUSY = different-slot claim already held.
             * Both surface to caller; do not attempt fresh-add (the
             * UUID is present, just not as a viable resume target). */
            resume_err = (crs == STM_EINVAL) ? STM_EEXIST : crs;
        }
    }
    stm_pool_unlock_exclusive(s->pool);

    if (resume_err != STM_OK) return resume_err;

    if (resume_path) {
        new_slot = resume_slot;
        if (out_new_device_id) *out_new_device_id = new_slot;
        /* Jump past steps 1 + 2a + 2b; proceed to step 3. */
        goto added_ready;
    }

    /* Step 1: add the new device AND determine its slot under one
     * pool.wrlock critical section. Without this composition, a
     * concurrent add_device from another thread could intervene
     * between our count-read and our add, leaving us pointing at the
     * wrong slot. The _locked variant lets us hold wrlock across the
     * count-read + add + count-read-again.
     *
     * P5-8: also set the replace-in-flight claim atomically with the
     * add. Holding wrlock across both means an external mutator
     * cannot fire on the new slot between add and claim-set. If the
     * claim is already held by another in-flight replace, refuse
     * STM_EBUSY and roll back the add. */
    stm_pool_lock_exclusive(s->pool);
    pthread_mutex_lock(&s->lock);
    bool retry_pending = sync_retry_pending(s);
    bool change_pending = sync_change_pending(s);
    pthread_mutex_unlock(&s->lock);
    if (retry_pending || change_pending) {
        /* The add would change the stashed reservation's quorum (res_ub),
         * or be a second device in one roster change (sync_change_of). */
        stm_pool_unlock_exclusive(s->pool);
        return STM_EBUSY;
    }
    size_t count_before = stm_pool_device_count(s->pool);
    stm_status as = stm_pool_add_device_locked(s->pool, new_device);
    stm_status cls = STM_OK;
    stm_status rs  = STM_OK;
    if (as == STM_OK) {
        cls = stm_pool_set_replace_claim_locked(s->pool, (uint16_t)count_before);
        if (cls != STM_OK) {
            /* R23 P2-1: capture rollback status. If remove_device_locked
             * itself fails (e.g., a concurrent EVACUATING elsewhere
             * raised STM_EBUSY at the OTHER-evac guard, or RO transition
             * mid-call), we must wedge the sync handle — leaving the
             * just-added slot ONLINE with no alloc would let the next
             * sync_commit persist a phantom device.  Restores R19 P2-2
             * invariant ("if the remove itself fails, wedge rather
             * than silently leave an inconsistent slot"). */
            pthread_mutex_lock(&s->lock);
            rs = stm_pool_remove_device_locked(s->pool,
                                                  (uint16_t)count_before,
                                                  redundancy_floor);
            if (rs == STM_OK) s->left |= UINT64_C(1) << count_before;
            pthread_mutex_unlock(&s->lock);
        }
    }
    stm_pool_unlock_exclusive(s->pool);
    if (as != STM_OK)  return as;
    if (cls != STM_OK) {
        if (rs != STM_OK) {
            /* Rollback failed.  Wedge so the next public-API call
             * surfaces the inconsistency instead of compounding. */
            pthread_mutex_lock(&s->lock);
            sync_wedge_locked(s);
            pthread_mutex_unlock(&s->lock);
            return STM_EWEDGED;
        }
        return cls;
    }
    new_slot = (uint16_t)count_before;

    /* Step 2a: set the alloc's device_id to match the new slot.
     * Caller passes a fresh alloc (tree clean; root=0); we stamp the
     * slot ourselves rather than requiring the caller to predict an
     * unpredictable value (R19 P1 self-find: slot is only known
     * post-add under concurrent callers). */
    stm_status sds = stm_alloc_set_device_id(new_alloc, new_slot);
    if (sds != STM_OK) {
        if (replace_rollback_or_wedge(s, new_slot, redundancy_floor))
            return STM_EWEDGED;
        return sds;
    }

    /* Step 2b: attach the alloc to the new slot. */
    stm_status ats = stm_sync_attach_alloc(s, new_slot, new_alloc);
    if (ats != STM_OK) {
        /* Roll back the add: remove the new slot. No data on it yet,
         * so remove_device accepts. R19 P2-2: if the remove itself
         * fails (floor too tight / concurrent EVACUATING), wedge
         * rather than silently leave an inconsistent slot. P5-8: same
         * helper now also clears the claim atomically. */
        if (replace_rollback_or_wedge(s, new_slot, redundancy_floor))
            return STM_EWEDGED;
        return ats;
    }

    if (out_new_device_id) *out_new_device_id = new_slot;

added_ready:
    {
        /* Step 3: persist the add. Idempotent on the resume path
         * (no dirty alloc/keyschema state beyond what a fresh-add
         * already staged; commit writes a new UB at auth+1/+2 with
         * the same roots + same roster). R22. P5-8: error paths past
         * this point KEEP the claim held so the partial state stays
         * protected against concurrent pool mutators on the new slot
         * — retry from R22's resume path will reacquire the claim
         * idempotently. The claim only releases on full success or
         * via an explicit caller abort (future API). */
        stm_status cs = stm_sync_commit(s);
        if (cs != STM_OK) return cs;

        /* Step 4: begin evacuation on the old slot. */
        stm_status bs = stm_pool_begin_evacuation(s->pool, old_device_id,
                                                      redundancy_floor);
        if (bs != STM_OK) return bs;

        /* Step 5: persist EVACUATING. */
        cs = stm_sync_commit(s);
        if (cs != STM_OK) return cs;
    }

drain_loop: {
    /* Step 6: drain the old slot range-by-range onto the new slot.
     * Each evacuation_step is one commit-unit of migration (atomic
     * per evac.tla's EvacuateAtomic); we accumulate until the target
     * tree is empty, then commit the batch for durability.
     *
     * R19 P2-5: bound the loop. An unbounded drain risks spinning if
     * the alloc tree contains entries that first_allocated keeps
     * surfacing but evacuation_step can't fully remove (refcount > 1
     * in a future snapshot-aware caller, or a bug in free). Cap at
     * STM_REPLACE_DRAIN_MAX_STEPS: enough for any realistic workload
     * (100M blocks × STM_UB_SIZE = 400 GiB per device), small enough
     * to catch a pathological loop. */
    const size_t STM_REPLACE_DRAIN_MAX_STEPS = 100u * 1000u * 1000u;

    /* Resume path: read the attached alloc's device_id to discover
     * which slot to drain onto. Fresh path: identical — we set it
     * in step 2a. */
    uint16_t drain_survivor = 0;
    {
        stm_status gs = stm_alloc_get_device_id(new_alloc, &drain_survivor);
        if (gs != STM_OK) return gs;
    }

    bool drained = false;
    for (size_t step = 0; step < STM_REPLACE_DRAIN_MAX_STEPS; step++) {
        uint64_t old_paddr = 0, new_paddr = 0;
        stm_status es = stm_sync_evacuation_step(s, old_device_id,
                                                    drain_survivor,
                                                    &old_paddr, &new_paddr);
        if (es == STM_ENOENT) { drained = true; break; }
        if (es != STM_OK) return es;
        /* Any higher-level replica-list owner would rewrite
         * old_paddr → new_paddr here. At this layer there are no
         * block pointers to update — tests / bptr-layer do their own
         * bookkeeping. */
        (void)old_paddr; (void)new_paddr;
    }
    if (!drained) {
        /* Exceeded step budget — alloc tree isn't converging. */
        return STM_ECORRUPT;
    }

    /* Step 7: persist migrations. */
    stm_status cs = stm_sync_commit(s);
    if (cs != STM_OK) return cs;

    /* Step 8: finalize — old → REMOVED, detach allocs[old]. */
    stm_status fs = stm_sync_finish_evacuation(s, old_device_id);
    if (fs != STM_OK) return fs;

    /* Step 9: persist REMOVED. */
    cs = stm_sync_commit(s);
    if (cs != STM_OK) return cs;

    /* Success. P5-8: clear the claim only on full completion — failed
     * paths above leave the claim held so retry can reacquire it
     * idempotently and the partial state stays protected from
     * concurrent pool mutators. R23 P2-2: authorized clear, only
     * releases our own claim on new_slot. */
    (void)stm_pool_clear_replace_claim(s->pool, new_slot);
    return STM_OK;
}
}

/* ========================================================================= */
/* Per-dataset key management (P4-4c).                                        */
/* ========================================================================= */

/* Generate a fresh DEK and wrap it via either the local keyfile or
 * the janus daemon. On STM_OK, `out_dek` holds 32 plaintext bytes
 * and `out_wrapped[0..*out_wrapped_len)` holds the wrapped form that
 * gets stored in the keyschema. */
static stm_status sync_generate_and_wrap(const stm_sync *s,
                                           uint64_t dataset_id, uint64_t key_id,
                                           const stm_hybrid_keys *wk,
                                           struct stm_janus_client *janus,
                                           uint8_t out_dek[32],
                                           uint8_t out_wrapped[STM_SYNC_WRAPPED_KEY_LEN],
                                           size_t *out_wrapped_len)
{
    uint8_t ad[STM_SYNC_WRAP_AD_LEN];
    build_wrap_ad(s->pool_uuid, dataset_id, key_id, ad);

    if (wk) {
        stm_random_bytes(out_dek, 32);
        size_t wlen = STM_SYNC_WRAPPED_KEY_LEN;
        stm_status rc = stm_hybrid_wrap(wk->pk, ad, sizeof ad,
                                          out_dek, 32,
                                          out_wrapped, &wlen);
        stm_ct_memzero(ad, sizeof ad);
        if (rc != STM_OK) {
            stm_ct_memzero(out_dek, 32);
            return rc;
        }
        if (wlen != STM_SYNC_WRAPPED_KEY_LEN) {
            stm_ct_memzero(out_dek, 32);
            stm_ct_memzero(out_wrapped, STM_SYNC_WRAPPED_KEY_LEN);
            return STM_EBACKEND;
        }
        *out_wrapped_len = wlen;
        return STM_OK;
    }

    /* janus path: the daemon generates the DEK via its CSPRNG and
     * returns both halves over 9P. */
    uint8_t pool_uuid_bytes[16];
    memcpy(pool_uuid_bytes, ad, 16);
    size_t dek_len_io     = 32;
    size_t wrapped_len_io = STM_SYNC_WRAPPED_KEY_LEN;
    stm_status rc = stm_janus_client_rotate(janus,
                                               pool_uuid_bytes,
                                               dataset_id, key_id,
                                               out_dek,     &dek_len_io,
                                               out_wrapped, &wrapped_len_io);
    stm_ct_memzero(pool_uuid_bytes, sizeof pool_uuid_bytes);
    stm_ct_memzero(ad, sizeof ad);
    if (rc != STM_OK) {
        stm_ct_memzero(out_dek, 32);
        return rc;
    }
    if (dek_len_io != 32 || wrapped_len_io != STM_SYNC_WRAPPED_KEY_LEN) {
        stm_ct_memzero(out_dek, 32);
        stm_ct_memzero(out_wrapped, STM_SYNC_WRAPPED_KEY_LEN);
        return STM_EBACKEND;
    }
    *out_wrapped_len = wrapped_len_io;
    return STM_OK;
}

stm_status stm_sync_add_dataset_key(stm_sync *s,
                                      uint64_t dataset_id,
                                      const stm_hybrid_keys *wk,
                                      struct stm_janus_client *janus,
                                      uint64_t *out_new_key_id)
{
    if (!s || !out_new_key_id) return STM_EINVAL;
    if ((!wk && !janus) || (wk && janus)) return STM_EINVAL;
    /* ds=0 is reserved for the pool metadata key; installed by
     * stm_sync_create, not here. */
    if (dataset_id == STM_SYNC_POOL_DATASET_ID) return STM_EINVAL;
    /* R12 P2-3: cap dataset_id at janus's qid-path dataset field
     * (28 bits). Keyfile-only adds above this range would be
     * invisible to any later janus-mounted session, so refuse
     * bidirectionally at the FS boundary. */
    if (dataset_id > STM_SYNC_DATASET_ID_MAX) return STM_ERANGE;

    pthread_mutex_lock(&s->lock);
    /* R42 P2-2: same wedged/RO posture as sweep — adding a new DEK
     * to the in-RAM map on a RO handle would diverge from disk for
     * the handle's lifetime, with no commit to flush. The
     * STM_SYNC_ROOT_DATASET_ID auto-install at sync_create runs
     * BEFORE the handle is exposed to callers (no concurrent flag
     * mutation possible), so the post-create call's wedged/RO
     * checks reduce to "the freshly-created handle is neither" —
     * always-false in practice. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }

    /* Refuse if the dataset already has any entry (CURRENT or retired):
     * add is strictly "new dataset". Use rotate for an existing one. */
    uint64_t next_id = 0;
    stm_status rc = stm_keyschema_next_key_id(s->keyschema, dataset_id, &next_id);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }
    if (next_id != 0) {
        pthread_mutex_unlock(&s->lock);
        return STM_EEXIST;
    }

    /* R12 P1-2: pre-reserve the DEK map slot BEFORE any schema
     * mutation. The prior code mutated the schema, then tried to
     * grow the DEK map, and on ENOMEM "rolled back" by calling
     * mark_pruning(CURRENT) — which always fails STM_EINVAL, leaving
     * an orphan CURRENT in the schema that no caller could remove.
     * By growing first we turn the subsequent sync_dek_insert into
     * an infallible in-place write. */
    rc = sync_dek_grow(s, sync_dek_count(s) + 1);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }

    uint8_t dek[32];
    uint8_t wrapped[STM_SYNC_WRAPPED_KEY_LEN];
    size_t  wrapped_len = 0;
    rc = sync_generate_and_wrap(s, dataset_id, /*key_id=*/0,
                                   wk, janus, dek, wrapped, &wrapped_len);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }

    rc = stm_keyschema_insert_wrapped(s->keyschema, dataset_id, /*key_id=*/0,
                                        STM_KS_STATE_CURRENT,
                                        STM_KS_WRAPPER_LEGACY,
                                        wrapped, wrapped_len,
                                        /*corvus_dataset_path=*/NULL, 0);
    stm_ct_memzero(wrapped, sizeof wrapped);
    if (rc != STM_OK) {
        stm_ct_memzero(dek, sizeof dek);
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    /* Post-grow invariant: sync_dek_insert cannot fail from OOM now. */
    rc = sync_dek_insert(s, dataset_id, /*key_id=*/0, dek, /*corvus=*/false);
    stm_ct_memzero(dek, sizeof dek);
    if (rc != STM_OK) {
        /* Only path left is STM_EEXIST, which means we raced with
         * ourselves under the same lock — indicates a logic bug.
         * Surface as STM_ECORRUPT. */
        pthread_mutex_unlock(&s->lock);
        return STM_ECORRUPT;
    }

    *out_new_key_id = 0;
    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

/* TLY-A3-keyslot-wrap: the corvus WRAP provisioning path. The
 * production counterpart of stm_sync_add_dataset_key for a
 * corvus-encrypted dataset — see sync.h for the contract. Mirrors the
 * sibling's structure (validate -> lock -> wedged/RO -> next_key_id ->
 * pre-grow the DEK map -> generate+seal -> insert slot -> install DEK)
 * with the keyfile/janus wrap swapped for stm_corvus_wrap. */
stm_status stm_sync_add_dataset_key_corvus(stm_sync *s,
                                             uint64_t dataset_id,
                                             const char *corvus_dataset_path,
                                             size_t corvus_dataset_path_len,
                                             const stm_corvus_mount_cfg *corvus,
                                             uint64_t *out_new_key_id)
{
    /* TLY-A3-keyslot-wrap cross-header invariants this function leans
     * on: the corvus envelope is stored verbatim as the keyschema
     * slot's `wrapped` blob, and the corvus dataset path travels both
     * the corvus wire and the keyschema slot. The two cap pairs must
     * agree; pin them at compile time (corvus_client.h forward-noted
     * the first assert's home here). */
    _Static_assert(STM_CORVUS_ENVELOPE_MAX == STM_KEYSCHEMA_WRAPPED_MAX,
                   "corvus envelope cap must equal keyschema wrapped cap");
    _Static_assert(STM_CORVUS_DATASET_MAX == STM_KEYSCHEMA_CORVUS_PATH_MAX,
                   "corvus wire dataset-path cap must equal keyschema path cap");

    if (!s || !corvus_dataset_path || !corvus || !out_new_key_id)
        return STM_EINVAL;
    /* A WRAP needs a session token and a real dataset-path binding —
     * unlike UNWRAP/legacy add, a zero-length path is meaningless. */
    if (!corvus->session_token) return STM_EINVAL;
    if (corvus_dataset_path_len == 0
        || corvus_dataset_path_len > STM_KEYSCHEMA_CORVUS_PATH_MAX)
        return STM_EINVAL;
    /* ds=0 is reserved for the pool metadata key (installed by
     * stm_sync_create). Symmetric with stm_sync_add_dataset_key. */
    if (dataset_id == STM_SYNC_POOL_DATASET_ID) return STM_EINVAL;
    /* R12 P2-3: cap dataset_id at janus's qid-path field (28 bits) —
     * symmetric with stm_sync_add_dataset_key. */
    if (dataset_id > STM_SYNC_DATASET_ID_MAX) return STM_ERANGE;

    pthread_mutex_lock(&s->lock);
    /* R42 P2-2: wedged/RO refuse — symmetric with add / rotate. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }

    /* Strictly "new dataset" — refuse if any entry already exists. */
    uint64_t next_id = 0;
    stm_status rc = stm_keyschema_next_key_id(s->keyschema, dataset_id, &next_id);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }
    if (next_id != 0) {
        pthread_mutex_unlock(&s->lock);
        return STM_EEXIST;
    }

    /* R12 P1-2: pre-reserve the DEK map slot BEFORE any schema
     * mutation so the post-insert sync_dek_insert is infallible. */
    rc = sync_dek_grow(s, sync_dek_count(s) + 1);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }

    /* Generate a fresh 32-byte DEK. corvus seals it into an opaque
     * envelope; the plaintext is installed into the in-RAM map below
     * and scrubbed on every exit after this point. */
    uint8_t dek[32];
    stm_random_bytes(dek, 32);

    /* WRAP the DEK over corvus. The envelope corvus returns is the
     * blob the keyschema slot stores; corvus binds it (AEAD-AD) to
     * `corvus_dataset_path`, so the mount-time UNWRAP must send the
     * same path back (recorded in the slot below). stm_corvus_wrap
     * blocks on the transport + retry schedule — acceptable here, the
     * janus add path likewise does a blocking network wrap under the
     * lock. */
    uint8_t envelope[STM_CORVUS_ENVELOPE_MAX];
    size_t  envelope_len = 0;
    stm_corvus_transport_opts t = {
        .socket_path        = corvus->socket_path,
        .connect_timeout_ms = corvus->connect_timeout_ms,
        .io_timeout_ms      = corvus->io_timeout_ms,
        .n_retries          = corvus->n_retries,
    };
    rc = stm_corvus_wrap(&t, corvus->session_token,
                            corvus_dataset_path, corvus_dataset_path_len,
                            /*key_id=*/0, dek,
                            envelope, sizeof envelope, &envelope_len);
    if (rc != STM_OK) {
        stm_ct_memzero(dek, sizeof dek);
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    rc = stm_keyschema_insert_wrapped(s->keyschema, dataset_id, /*key_id=*/0,
                                        STM_KS_STATE_CURRENT,
                                        STM_KS_WRAPPER_CORVUS,
                                        envelope, envelope_len,
                                        corvus_dataset_path,
                                        corvus_dataset_path_len);
    /* The envelope is a sealed blob (not plaintext-secret), but scrub
     * the stack buffer anyway for parity with stm_sync_add_dataset_key. */
    stm_ct_memzero(envelope, sizeof envelope);
    if (rc != STM_OK) {
        stm_ct_memzero(dek, sizeof dek);
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    /* Post-grow invariant: sync_dek_insert cannot fail from OOM now. */
    rc = sync_dek_insert(s, dataset_id, /*key_id=*/0, dek, /*corvus=*/true);
    stm_ct_memzero(dek, sizeof dek);
    if (rc != STM_OK) {
        /* Only STM_EEXIST is reachable — a same-lock self-race, i.e. a
         * logic bug. Surface as STM_ECORRUPT (matches the sibling). */
        pthread_mutex_unlock(&s->lock);
        return STM_ECORRUPT;
    }

    *out_new_key_id = 0;
    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

/* Caller holds s->lock. */
static stm_status sync_dataset_user_sealed_locked(const stm_sync *s,
                                                  uint64_t dataset_id,
                                                  bool *out_sealed)
{
    *out_sealed = false;
    stm_keyschema_wrapper w = STM_KS_WRAPPER_LEGACY;
    stm_status rc = stm_keyschema_lookup_current(s->keyschema, dataset_id,
                                                 NULL, &w, NULL, 0, NULL);
    if (rc == STM_ENOENT) return STM_OK;
    if (rc != STM_OK) return rc;
    *out_sealed = (w == STM_KS_WRAPPER_CORVUS);
    return STM_OK;
}

/* The CAS seals every chunk with the pool's metadata key, which the
 * mount unwraps with no session; a user-sealed dataset's data never
 * goes there. STM_ENOTSUPPORTED for such a target, the keyschema's
 * error if it cannot say. Caller holds s->lock. */
static stm_status sync_refuse_cas_for_sealed_locked(const stm_sync *s,
                                                    uint64_t dataset_id)
{
    bool sealed = false;
    stm_status rc = sync_dataset_user_sealed_locked(s, dataset_id, &sealed);
    if (rc != STM_OK) return rc;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s->cas_admits_sealed_for_test) return STM_OK;
#endif
    return sealed ? STM_ENOTSUPPORTED : STM_OK;
}

stm_status stm_sync_dataset_key_user_sealed(stm_sync *s, uint64_t dataset_id,
                                            bool *out_sealed)
{
    if (!s || !out_sealed) return STM_EINVAL;
    /* A dataset with a slot answers from it without s->lock: its keys all
     * share the class its CURRENT key has. */
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (ebr) {
        stm_ebr_enter(ebr);
        int k = sync_dek_map_sealed(dek_map_load(s), dataset_id);
        stm_ebr_exit(ebr);
        if (k >= 0) {
            *out_sealed = (k == 1);
            return STM_OK;
        }
    }
    pthread_mutex_lock(&s->lock);
    stm_status rc = sync_dataset_user_sealed_locked(s, dataset_id, out_sealed);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

stm_status stm_sync_rotate_dataset_key(stm_sync *s,
                                         uint64_t dataset_id,
                                         const stm_hybrid_keys *wk,
                                         struct stm_janus_client *janus,
                                         uint64_t *out_new_key_id,
                                         uint64_t *out_old_key_id)
{
    if (!s || !out_new_key_id || !out_old_key_id) return STM_EINVAL;
    if ((!wk && !janus) || (wk && janus)) return STM_EINVAL;
    /* P4-4c MVP: rotating the pool metadata key (ds=0) would require
     * re-encrypting every metadata node. Block this until the
     * re-encrypt sweep lands (future chunk). */
    if (dataset_id == STM_SYNC_POOL_DATASET_ID) return STM_EBUSY;
    /* R12 P2-3: same ceiling as add — a pool rotated past the janus
     * qid cap would be janus-unmountable. */
    if (dataset_id > STM_SYNC_DATASET_ID_MAX) return STM_ERANGE;

    pthread_mutex_lock(&s->lock);
    /* R42 P2-2: wedged/RO refuse — symmetric with add + sweep. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }

    /* A user-sealed key is wrapped by corvus under its user's session; this
     * path wraps with the pool's wk or janus, which would take the new key
     * out of the user's seal (and leave the old one RETIRED, which no
     * install brings back). */
    {
        uint64_t cur_id = 0;
        stm_keyschema_wrapper cur_w = STM_KS_WRAPPER_LEGACY;
        if (stm_keyschema_lookup_current(s->keyschema, dataset_id, &cur_id,
                                         &cur_w, NULL, 0, NULL) == STM_OK
            && cur_w == STM_KS_WRAPPER_CORVUS) {
            pthread_mutex_unlock(&s->lock);
            return STM_ENOTSUPPORTED;
        }
    }

    uint64_t next_id = 0;
    stm_status rc = stm_keyschema_next_key_id(s->keyschema, dataset_id, &next_id);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }
    if (next_id == 0) {
        /* No entry yet — caller should have used add, not rotate. */
        pthread_mutex_unlock(&s->lock);
        return STM_ENOENT;
    }

    /* R12 P2-1: pre-reserve the DEK map slot before any schema
     * mutation. Prior code mutated the schema then tried to grow the
     * map, and on ENOMEM left the schema rotated but the in-RAM
     * mirror missing — future DEK lookups would spuriously ENOENT
     * until the next full sync_open rebuilt the map. Grow first so
     * the post-rotate sync_dek_insert is infallible. */
    rc = sync_dek_grow(s, sync_dek_count(s) + 1);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }

    uint8_t dek[32];
    uint8_t wrapped[STM_SYNC_WRAPPED_KEY_LEN];
    size_t  wrapped_len = 0;
    rc = sync_generate_and_wrap(s, dataset_id, next_id,
                                   wk, janus, dek, wrapped, &wrapped_len);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }

    uint64_t old_id = 0;
    rc = stm_keyschema_rotate(s->keyschema, dataset_id, next_id,
                                 STM_KS_WRAPPER_LEGACY,
                                 wrapped, wrapped_len,
                                 /*corvus_dataset_path=*/NULL, 0, &old_id);
    stm_ct_memzero(wrapped, sizeof wrapped);
    if (rc != STM_OK) {
        stm_ct_memzero(dek, sizeof dek);
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    /* Post-grow invariant: cannot fail from OOM. */
    rc = sync_dek_insert(s, dataset_id, next_id, dek, /*corvus=*/false);
    stm_ct_memzero(dek, sizeof dek);
    if (rc != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        return STM_ECORRUPT;
    }

    *out_new_key_id = next_id;
    *out_old_key_id = old_id;
    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

/* Collector used by sweep: gather (ds, key_id) pairs where state ==
 * RETIRED so we don't mutate the list while iterating it. */
typedef struct {
    uint64_t dataset_id_filter;
    uint64_t *keys;
    size_t    count;
    size_t    cap;
    stm_status err;
} sweep_collect;

static int sweep_collect_cb(uint64_t dataset_id, uint64_t key_id,
                             stm_keyschema_state state,
                             stm_keyschema_wrapper wrapper,
                             const void *wrapped, size_t wrapped_len,
                             void *ctx_)
{
    (void)wrapper; (void)wrapped; (void)wrapped_len;
    sweep_collect *c = ctx_;
    if (dataset_id != c->dataset_id_filter) return 0;
    if (state != STM_KS_STATE_RETIRED) return 0;
    if (c->count == c->cap) {
        size_t new_cap = c->cap ? c->cap * 2 : 8;
        uint64_t *grown = realloc(c->keys, new_cap * sizeof *grown);
        if (!grown) { c->err = STM_ENOMEM; return (int)STM_ENOMEM; }
        c->keys = grown;
        c->cap = new_cap;
    }
    c->keys[c->count++] = key_id;
    return 0;
}

/* P7-10: ref-count callback. ctx points at a (dataset_id-implicit
 * via the iter scope, key_id, *count) tuple; cb increments count for
 * every extent whose key_id matches. */
typedef struct {
    uint64_t want_key_id;
    size_t   count;
} extent_ref_count_ctx;

static bool extent_ref_count_cb(const stm_extent_record *e, void *ctx_)
{
    extent_ref_count_ctx *c = ctx_;
    if (e->key_id == c->want_key_id) c->count++;
    return true;  /* continue */
}

/* R167 P1-1: collector for snap entries matching a dataset. The
 * callback runs UNDER the snapshot index's mutex; we just COPY each
 * matching entry into a heap buffer and return — the caller walks
 * the buffer after iter completes (snap_idx released), avoiding any
 * nested-lock dance with extent_idx / dataset_idx. */
typedef struct {
    uint64_t            dataset_id;
    stm_snapshot_entry *entries;
    size_t              count;
    size_t              cap;
    stm_status          err;
} sync_snap_collect_ctx;

static bool sync_snap_collect_cb(const stm_snapshot_entry *e, void *ctx_) {
    sync_snap_collect_ctx *c = ctx_;
    if (e->dataset_id != c->dataset_id) return true;     /* skip; continue */
    if (c->count == c->cap) {
        if (c->cap > (SIZE_MAX / sizeof *c->entries) / 2u) {
            c->err = STM_ENOMEM;
            return false;
        }
        size_t ncap = c->cap == 0 ? 4u : c->cap * 2u;
        stm_snapshot_entry *ne = realloc(c->entries, ncap * sizeof *ne);
        if (!ne) { c->err = STM_ENOMEM; return false; }
        c->entries = ne;
        c->cap     = ncap;
    }
    c->entries[c->count++] = *e;
    return true;
}

/* Count live extents stamped with `key_id` in `dataset_id`'s LIVE
 * extent index AND in every PRESENT snapshot's frozen extent tree.
 * Caller MUST hold s->lock.
 *
 * R167 P1-1: pre-fix this function walked the LIVE extent index
 * only, so a snap-captured extent referencing a RETIRED key_id was
 * invisible to `stm_sync_keyschema_sweep`. A subsequent snap-view
 * EXTENT read (9.7-impl-5b) would then return STM_ECORRUPT for
 * on-disk bytes that are actually intact (the DEK got pruned). The
 * fix walks every PRESENT snap of the dataset via a throwaway-engine
 * scan over its captured EXTENT subspace, counting HOT records with
 * the matching key_id (COLD records reference `metadata_key` not
 * per-dataset DEKs and cannot block the sweep).
 *
 * Returns SIZE_MAX on ANY error path — the sweep treats SIZE_MAX as
 * "assume non-zero refs" and refuses the prune. Safer than skipping
 * the check. */
static size_t sync_extent_refs_for_key_locked(stm_sync *s,
                                                 uint64_t dataset_id,
                                                 uint64_t key_id)
{
    if (!s->extent_idx) return 0;

    /* Live tree first. */
    extent_ref_count_ctx c = { .want_key_id = key_id, .count = 0 };
    stm_status rc = stm_extent_iter_ds(s->extent_idx, dataset_id,
                                          extent_ref_count_cb, &c);
    if (rc != STM_OK) return SIZE_MAX;
    size_t total = c.count;

    /* R167 P1-1: snap-captured trees. Walk every PRESENT snapshot of
     * the dataset via a snap-iter that COPIES matching entries (the
     * iter cb holds snap_idx's mutex; we cannot call into extent_idx
     * from inside it without inviting lock-order trouble). Then walk
     * the copy outside the iter, opening a throwaway engine per snap. */
    if (!s->snap_idx) return total;       /* no snap index attached */

    sync_snap_collect_ctx sc = {
        .dataset_id = dataset_id,
        .entries    = NULL,
        .count      = 0,
        .cap        = 0,
        .err        = STM_OK,
    };
    stm_status irc = stm_snapshot_iter(s->snap_idx,
                                         sync_snap_collect_cb, &sc);
    if (irc != STM_OK || sc.err != STM_OK) {
        free(sc.entries);
        return SIZE_MAX;
    }
    for (size_t i = 0; i < sc.count; i++) {
        size_t nrefs = 0;
        stm_status crc = stm_extent_index_count_key_id_refs_at(
                s->extent_idx, dataset_id,
                sc.entries[i].tree_root_paddr,
                sc.entries[i].root_gen,
                sc.entries[i].root_csum,
                key_id, &nrefs);
        if (crc != STM_OK) {
            free(sc.entries);
            return SIZE_MAX;
        }
        /* SIZE_MAX safety: per-snap nrefs is bounded by the snap's
         * extent count; total can grow unbounded as snaps × extents.
         * The sweep treats SIZE_MAX as "refuse"; saturate at MAX-1
         * to keep "real-count" semantics for the not-yet-saturated
         * case without ever signalling the sentinel from a real
         * count. */
        if (nrefs > SIZE_MAX - 1u - total) {
            free(sc.entries);
            return SIZE_MAX;
        }
        total += nrefs;
    }
    free(sc.entries);
    return total;
}

stm_status stm_sync_keyschema_sweep(stm_sync *s,
                                      uint64_t dataset_id,
                                      size_t *out_pruned_count)
{
    if (!s) return STM_EINVAL;
    size_t local_count = 0;
    if (!out_pruned_count) out_pruned_count = &local_count;
    *out_pruned_count = 0;

    pthread_mutex_lock(&s->lock);
    /* R42 P2-2: refuse mutation of in-RAM keyschema state on
     * wedged / read-only handles. Sweep removes DEK map slots
     * (sync_dek_remove); on a RO handle the divergence persists
     * for the handle's lifetime, breaking decryption of any
     * extent whose key_id was just pruned. Symmetric to the
     * write_extent / rotate / add wedge guards. */
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }

    sweep_collect col = { .dataset_id_filter = dataset_id };
    stm_status rc = stm_keyschema_iter(s->keyschema, sweep_collect_cb, &col);
    /* R12 P2-5: prefer the collector's own error. The callback's
     * return funnels through stm_keyschema_iter as an opaque cast;
     * `col.err` is the authoritative cause. Falling back to `rc`
     * only when the collector didn't set one keeps the error
     * surface faithful even if future iter internals start
     * returning their own error codes. */
    if (col.err != STM_OK) rc = col.err;
    if (rc != STM_OK) {
        free(col.keys);
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    size_t pruned = 0;
    for (size_t i = 0; i < col.count; i++) {
        uint64_t kid = col.keys[i];

        /* P7-10: refuse to prune a RETIRED key while any live extent
         * still references (dataset_id, kid). This closes the
         * key_schema.tla::PruneSafety invariant — under it, a pruned
         * key never had outstanding refs, which the C-impl extent
         * manager owns. The check walks the in-RAM extent index;
         * post-mount the extent index reflects the on-disk extent
         * tree, so the count is authoritative for live (committed
         * + uncommitted-in-RAM) extents.
         *
         * Lock-order: s->lock (held) → extent_idx.lock (LEAF, taken
         * by stm_extent_count_for_kid). Symmetric with the rest of
         * sync's extent-index touchpoints. */
        size_t refs = sync_extent_refs_for_key_locked(s, dataset_id, kid);
        if (refs > 0) continue;    /* skip — operator can retry after
                                    * extents migrate */

        /* RETIRED → PRUNING. */
        stm_status ms = stm_keyschema_mark_pruning(s->keyschema,
                                                     dataset_id, kid);
        if (ms != STM_OK) continue;    /* state raced — skip */
        stm_status ps = stm_keyschema_prune(s->keyschema, dataset_id, kid);
        if (ps != STM_OK) continue;
        (void)sync_dek_remove(s, dataset_id, kid);
        pruned++;
    }
    free(col.keys);

    *out_pruned_count = pruned;
    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

uint64_t stm_sync_dataset_key_count(stm_sync *s, uint64_t dataset_id)
{
    if (!s) return 0;
    pthread_mutex_lock(&s->lock);
    const uint64_t n = stm_keyschema_dataset_count(s->keyschema, dataset_id);
    pthread_mutex_unlock(&s->lock);
    return n;
}

stm_status stm_sync_purge_dataset_keys(stm_sync *s, uint64_t dataset_id,
                                       size_t *out_purged)
{
    if (out_purged) *out_purged = 0;
    if (!s || dataset_id == 0) return STM_EINVAL;
    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    if (!s->keyschema) { pthread_mutex_unlock(&s->lock); return STM_EINVAL; }
    /* The map without the dataset's keys is built before the first change:
     * past it nothing can fail, so a destroy never wedges on this. */
    sync_dek_map *cur = dek_map_load(s);
    size_t mine = 0;
    for (size_t i = 0; cur && i < cur->count; i++)
        if (cur->slots[i].dataset_id == dataset_id) mine++;
    sync_dek_map *newm = NULL;
    if (mine) {
        newm = dek_map_alloc(cur->cap);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (s->purge_alloc_fail) {
            s->purge_alloc_fail = false;
            dek_map_destroy(newm);
            newm = NULL;
        }
#endif
        if (!newm) { pthread_mutex_unlock(&s->lock); return STM_ENOMEM; }
        size_t w = 0;
        for (size_t i = 0; i < cur->count; i++) {
            if (cur->slots[i].dataset_id == dataset_id) continue;
            if (cur->slots[i].locked) newm->n_locked++;
            newm->slots[w++] = cur->slots[i];
        }
        newm->count = w;
    }
    size_t n = 0;
    (void)stm_keyschema_purge_dataset(s->keyschema, dataset_id, &n);
    if (newm) dek_map_publish_locked(s, newm);
    /* The decrypted-extent cache holds the dataset's cleartext, and its
     * key names no dataset (stm_sync_evict_dek). */
    dcache_drain(s);
    pthread_mutex_unlock(&s->lock);
    dcache_reclaim();
    if (out_purged) *out_purged = n;
    return STM_OK;
}

/* No key in RAM for (dataset_id, key_id). A CURRENT key is missing only
 * while its dataset is locked: the mount defers a user-sealed one when it
 * has no session (sync_unwrap_cb; a CURRENT it cannot unwrap fails the
 * mount), logout evicts it, stm_sync_install_dek brings it back. That is
 * access deferred, STM_ELOCKED, as on the write path
 * (sync_resolve_current_dek_locked). No install brings any other key the
 * keyschema has -- a RETIRED one the mount could not unwrap, a PRUNING one
 * read back -- so it is damage, STM_ECORRUPT. A key it lacks is `absent`.
 * Caller holds s->lock. */
static stm_status sync_dek_missing_locked(const stm_sync *s,
                                          uint64_t dataset_id,
                                          uint64_t key_id,
                                          stm_status absent)
{
    stm_keyschema_state st = STM_KS_STATE_INVALID;
    stm_status ls = stm_keyschema_lookup((const stm_keyschema *)s->keyschema,
                                         dataset_id, key_id, &st, NULL,
                                         NULL, 0, NULL);
    if (ls != STM_OK) return absent;
    return st == STM_KS_STATE_CURRENT ? STM_ELOCKED : STM_ECORRUPT;
}

stm_status stm_sync_get_dek_or_locked(const stm_sync *s,
                                      uint64_t dataset_id, uint64_t key_id,
                                      uint8_t out_dek[32])
{
    if (!s || !out_dek) return STM_EINVAL;
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    stm_status rc = STM_OK;
    sync_dek_slot *slot = sync_dek_find(ms, dataset_id, key_id);
    if (slot)
        memcpy(out_dek, slot->dek, 32);
    else
        rc = sync_dek_missing_locked(ms, dataset_id, key_id, STM_ENOENT);
    pthread_mutex_unlock(&ms->lock);
    return rc;
}

stm_status stm_sync_get_dek(const stm_sync *s,
                              uint64_t dataset_id, uint64_t key_id,
                              uint8_t out_dek[32])
{
    if (!s || !out_dek) return STM_EINVAL;
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    sync_dek_slot *slot = sync_dek_find(ms, dataset_id, key_id);
    if (!slot) {
        pthread_mutex_unlock(&ms->lock);
        return STM_ENOENT;
    }
    memcpy(out_dek, slot->dek, 32);
    pthread_mutex_unlock(&ms->lock);
    return STM_OK;
}

/* TLY-A5b deferred-unwrap runtime INSTALL: resolve a previously
 * soft-skipped (LOCKED) corvus-sealed dataset's DEK and install it into
 * the in-RAM map. The keyslot already exists (provisioned earlier + read
 * back at mount, then soft-skipped because no session token was held);
 * this is the UNWRAP-and-install half sync_unwrap_cb runs at mount,
 * driven here for a single dataset with a caller-supplied session token
 * (the login-forwarded bearer credential travelling over the
 * coordinator's /ctl). The corvus socket cannot come from `s` (stm_sync
 * does not retain the mount cfg), so the caller passes it -- the same
 * shape as stm_sync_add_dataset_key_corvus.
 *
 * No durable state changes: the DEK map is RAM-only (the keyslot was
 * persisted at provisioning), so there is no commit. Idempotent: an
 * already-installed dataset returns STM_OK without re-unwrapping. Only
 * a CORVUS-wrapped dataset is installable here (a keyfile/janus slot
 * resolves at mount, never via a session token). */
stm_status stm_sync_install_dek(stm_sync *s, uint64_t dataset_id,
                                  const stm_corvus_mount_cfg *corvus)
{
    if (!s || !corvus || !corvus->session_token) return STM_EINVAL;
    if (dataset_id == STM_SYNC_POOL_DATASET_ID) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    if (s->wedged) { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }

    uint64_t key_id = 0;
    stm_keyschema_wrapper wrapper = STM_KS_WRAPPER_LEGACY;
    uint8_t wrapped[STM_KEYSCHEMA_WRAPPED_MAX];
    size_t  wrapped_len = 0;
    stm_status rc = stm_keyschema_lookup_current(s->keyschema, dataset_id,
                                                   &key_id, &wrapper,
                                                   wrapped, sizeof wrapped,
                                                   &wrapped_len);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }
    if (wrapper != STM_KS_WRAPPER_CORVUS) {
        pthread_mutex_unlock(&s->lock);
        return STM_EINVAL;
    }
    /* Every new ctl owner must prove its token, even for a live key.
     * Keep the map immutable; verify equality instead of replacing the key.
     * A locked dataset's slot is filled in place. */
    bool installed = sync_dek_find(s, dataset_id, key_id) != NULL;
    sync_dek_slot *held = installed ? NULL
                                    : sync_dek_find_any(s, dataset_id, key_id);
    size_t held_at = held ? (size_t)(held - dek_map_load(s)->slots) : 0;

    /* corvus binds the envelope (AEAD-AD) to the dataset path recorded
     * in the slot; the UNWRAP must send that same binding back. */
    char   ds_path[STM_KEYSCHEMA_CORVUS_PATH_MAX];
    size_t ds_path_len = 0;
    rc = stm_keyschema_get_corvus_path(s->keyschema, dataset_id, key_id,
                                         ds_path, sizeof ds_path, &ds_path_len);
    if (rc != STM_OK || ds_path_len == 0) {
        pthread_mutex_unlock(&s->lock);
        return (rc != STM_OK) ? rc : STM_ECORRUPT;
    }

    /* Pre-reserve the map slot so the post-unwrap insert is infallible
     * (mirrors stm_sync_add_dataset_key_corvus). */
    rc = installed ? STM_OK
                   : sync_dek_grow(s, sync_dek_count(s) + (held ? 0u : 1u));
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }

    stm_corvus_transport_opts t = {
        .socket_path        = corvus->socket_path,
        .connect_timeout_ms = corvus->connect_timeout_ms,
        .io_timeout_ms      = corvus->io_timeout_ms,
        .n_retries          = corvus->n_retries,
    };
    uint8_t dek[32];
    rc = stm_corvus_unwrap(&t, corvus->session_token,
                             ds_path, ds_path_len, key_id,
                             wrapped, wrapped_len, dek);
    if (rc != STM_OK) {
        stm_ct_memzero(dek, sizeof dek);
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    if (installed) {
        sync_dek_slot *slot = sync_dek_find(s, dataset_id, key_id);
        rc = slot && stm_ct_equal(slot->dek, dek, sizeof dek) ? STM_OK : STM_EACCES;
    } else if (held) {
        sync_dek_replace(s, held_at, dek, 0);
        rc = STM_OK;
    } else {
        rc = sync_dek_insert(s, dataset_id, key_id, dek, /*corvus=*/true);
    }
    stm_ct_memzero(dek, sizeof dek);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

/* TLY-A5b runtime EVICT: replace a corvus-sealed dataset's DEK in the
 * in-RAM map with a locked slot (the logout half). The dataset returns
 * to its LOCKED posture -- a subsequent read/write resolves no DEK and
 * yields STM_ELOCKED, and stm_sync_dataset_locked answers true.
 * Idempotent: a dataset with no installed DEK returns STM_OK.
 * CORVUS-only: evicting a keyfile/janus dataset's DEK would leave it
 * permanently unreadable (its local key source only runs at mount,
 * with no runtime re-install), so a non-CORVUS slot is refused. */
stm_status stm_sync_evict_dek(stm_sync *s, uint64_t dataset_id)
{
    if (!s) return STM_EINVAL;
    if (dataset_id == STM_SYNC_POOL_DATASET_ID) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    uint64_t key_id = 0;
    stm_keyschema_wrapper wrapper = STM_KS_WRAPPER_LEGACY;
    stm_status rc = stm_keyschema_lookup_current(s->keyschema, dataset_id,
                                                   &key_id, &wrapper,
                                                   NULL, 0, NULL);
    if (rc != STM_OK) { pthread_mutex_unlock(&s->lock); return rc; }
    if (wrapper != STM_KS_WRAPPER_CORVUS) {
        pthread_mutex_unlock(&s->lock);
        return STM_EINVAL;
    }

    /* RC-2: publishes a copy whose slot holds no key; the removed key's
     * bytes are scrubbed when the retired map is EBR-reclaimed
     * (dek_map_destroy). The dcache_drain below covers the PLAINTEXT the
     * DEK protected. Both are out of reach here and wiped by the caller,
     * once it holds no lock (stm_ebr_settle): most readers pin without
     * fs->global or s->lock (a stat, a lookup, an open), so one may be
     * holding them back at any time, and nothing else may happen on this
     * server for hours. A failed copy (STM_ENOMEM) leaves the key
     * installed; the cleartext goes then too. */
    sync_dek_slot *slot = sync_dek_find_any(s, dataset_id, key_id);
    if (!slot || !slot->locked) {
        size_t at = slot ? (size_t)(slot - dek_map_load(s)->slots) : 0;
        rc = sync_dek_grow(s, sync_dek_count(s) + (slot ? 0u : 1u));
        if (rc == STM_OK) {
            /* The map that shows the evict is published before the count
             * moves, and the count's store orders after that publish: a
             * reader that sees the new count sees the locked slot, so a
             * send's lock check or evicted_since finds the evict. A slot
             * inserted here is locked, which answers evicted_since alone. */
            uint64_t seq = atomic_load(&s->dek_evict_seq) + 1u;
            if (slot) sync_dek_replace(s, at, NULL, seq);
            else      rc = sync_dek_insert(s, dataset_id, key_id, NULL,
                                           /*corvus=*/true);
#ifdef STRATUM_BUILD_TESTING_HOOKS
            if (s->evict_published_test_hook)
                s->evict_published_test_hook(s->evict_published_test_ctx);
#endif
            if (rc == STM_OK) atomic_store(&s->dek_evict_seq, seq);
        }
    }
    /* The decrypted-extent cache holds CLEARTEXT the evicted DEK
     * protected -- resident from both reads and writes while the
     * dataset was unlocked. Drain it, or a post-logout read of a
     * cached extent is served from RAM past the DEK denial, defeating
     * the re-lock (and the memzero'd DEK's purpose). The HOT key
     * carries no dataset_id, so selective invalidation is impossible;
     * eviction is rare (logout) and the cache re-warms. Drained on the
     * idempotent already-evicted path too, so a re-evict restores the
     * locked posture even if a prior evict predates this guarantee. */
    dcache_drain(s);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

uint64_t stm_sync_dek_evict_seq(stm_sync *s)
{
    return s ? atomic_load(&s->dek_evict_seq) : 0u;
}

bool stm_sync_dataset_evicted_since(stm_sync *s, uint64_t dataset_id,
                                    uint64_t seq)
{
    if (!s) return false;
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) {
        pthread_mutex_lock(&s->lock);
        bool e = sync_dek_map_evicted_since(dek_map_load(s), dataset_id, seq);
        pthread_mutex_unlock(&s->lock);
        return e;
    }
    stm_ebr_enter(ebr);
    bool evicted = sync_dek_map_evicted_since(dek_map_load(s), dataset_id, seq);
    stm_ebr_exit(ebr);
    return evicted;
}

bool stm_sync_dataset_locked(stm_sync *s, uint64_t dataset_id)
{
    if (!s) return false;
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) {
        pthread_mutex_lock(&s->lock);
        bool l = sync_dek_map_locked(dek_map_load(s), dataset_id);
        pthread_mutex_unlock(&s->lock);
        return l;
    }
    stm_ebr_enter(ebr);
    bool locked = sync_dek_map_locked(dek_map_load(s), dataset_id);
    stm_ebr_exit(ebr);
    return locked;
}

bool stm_sync_dataset_damaged(stm_sync *s, uint64_t dataset_id)
{
    return s && stm_dataset_index_damaged(s->dataset_idx, dataset_id);
}

stm_status stm_sync_dataset_damaged_why(stm_sync *s, uint64_t dataset_id)
{
    return s ? stm_dataset_index_damaged_why(s->dataset_idx, dataset_id) : STM_OK;
}

size_t stm_sync_damaged_count(stm_sync *s)
{
    return s ? stm_dataset_index_damaged_count(s->dataset_idx) : 0u;
}

const stm_extent_conflicts *stm_sync_conflicts(const stm_sync *s)
{
    return s ? &s->conflicts : NULL;
}

stm_status stm_sync_reconcile_status(stm_sync *s)
{
    return s ? s->reconcile_rc : STM_EINVAL;
}

/* P6-clone: callback the snapshot module invokes during delete to
 * enforce clone.tla::SnapWithClonesUndeletable. ctx is the dataset
 * index handle (registered at sync_create / sync_open). Returns true
 * iff any present clone references the snap — the snap module then
 * refuses the delete with STM_EBUSY.
 *
 * Lock order: the snapshot index's lock and the dataset index's are never held
 * together. The delete lets go of the first for this callback and looks at its
 * snapshot again after it; a commit asks the snapshots about the nodes a tree
 * let go of with the second let go (stm_dataset_index_commit_engines_flush);
 * a drop of data takes them one after the other, under `s->lock`. What each of
 * them read stays true meanwhile because creates, deletes, clones and commits
 * exclude each other in the file system (fs->global, fs->txn). */
typedef struct {
    uint64_t (*v)[2];          /* (clone id, origin snapshot id) */
    size_t   n, cap;
    bool     oom;
} sync_clone_pairs;

static bool sync_clone_pair_cb(const stm_dataset_entry *e, void *ctx)
{
    sync_clone_pairs *p = ctx;
    if (e->origin_snap_id == STM_DATASET_NO_ORIGIN) return true;
    if (p->n == p->cap) {
        size_t nc = p->cap ? p->cap * 2u : 8u;
        void *g = realloc(p->v, nc * sizeof *p->v);
        if (!g) { p->oom = true; return false; }
        p->v = g;
        p->cap = nc;
    }
    p->v[p->n][0] = e->id;
    p->v[p->n][1] = e->origin_snap_id;
    p->n++;
    return true;
}

/* Each clone's origin dataset, read off its origin snapshot, for the
 * inode index to know the records the clone's tree inherited. The
 * snapshot lookups run with the dataset index's lock dropped (pattern 3
 * below). A clone whose snapshot is not there keeps 0: its inherited
 * inodes refuse, it alone. Any other failure fails the open. */
static stm_status sync_resolve_clone_origins(stm_sync *s)
{
    sync_clone_pairs p = {0};
    stm_status rc = stm_dataset_iter(s->dataset_idx, sync_clone_pair_cb, &p);
    if (rc == STM_OK && p.oom) rc = STM_ENOMEM;
    for (size_t i = 0; rc == STM_OK && i < p.n; i++) {
        stm_snapshot_entry se;
        memset(&se, 0, sizeof se);
        stm_status ls = stm_snapshot_lookup(s->snap_idx, p.v[i][1], &se);
        if (ls == STM_ENOENT) continue;
        if (ls != STM_OK) { rc = ls; break; }
        stm_status ss = stm_dataset_index_set_origin_dataset(s->dataset_idx,
                                                             p.v[i][0],
                                                             se.dataset_id);
        if (ss != STM_OK && ss != STM_EINVAL) rc = ss;
    }
    free(p.v);
    return rc;
}

static bool sync_clone_check_cb(uint64_t snapshot_id, void *ctx)
{
    stm_dataset_index *di = (stm_dataset_index *)ctx;
    size_t n = 0;
    stm_status cs = stm_dataset_clones_count_for_snap(di, snapshot_id, &n);
    if (cs != STM_OK) {
        /* Defensive: on lookup failure, refuse the delete rather than
         * proceed without the invariant check. Operationally this
         * surfaces as STM_EBUSY at the caller. */
        return true;
    }
    return n > 0;
}

stm_dataset_index *stm_sync_dataset_index(stm_sync *s)
{
    return s ? s->dataset_idx : NULL;
}

stm_snapshot_index *stm_sync_snapshot_index(stm_sync *s)
{
    return s ? s->snap_idx : NULL;
}

stm_extent_index *stm_sync_extent_index(stm_sync *s)
{
    return s ? s->extent_idx : NULL;
}

stm_repair_log_index *stm_sync_repair_log_index(stm_sync *s)
{
    return s ? s->repair_log : NULL;
}

stm_cas_index *stm_sync_cas_index(stm_sync *s)
{
    return s ? s->cas_idx : NULL;
}

stm_inode_index *stm_sync_inode_index(stm_sync *s)
{
    return s ? s->inode_idx : NULL;
}

stm_dirent_index *stm_sync_dirent_index(stm_sync *s)
{
    return s ? s->dirent_idx : NULL;
}

stm_xattr_index *stm_sync_xattr_index(stm_sync *s)
{
    return s ? s->xattr_idx : NULL;
}

/* #343: decrypted-extent cache stats. Snapshot under s->lock so a concurrent
 * reader (the dcache is shared across the elected reader + any /ctl probe)
 * sees a consistent (hits, misses, bytes) triple. */
void stm_sync_dcache_stats(stm_sync *s, uint64_t *out_hits,
                           uint64_t *out_misses, size_t *out_cached_bytes)
{
    if (!s) {
        if (out_hits)         *out_hits = 0;
        if (out_misses)       *out_misses = 0;
        if (out_cached_bytes) *out_cached_bytes = 0;
        return;
    }
    pthread_mutex_lock(&s->lock);
    if (out_hits)         *out_hits = s->dcache_hits;
    if (out_misses)       *out_misses = s->dcache_misses;
    if (out_cached_bytes) *out_cached_bytes = s->dcache_bytes;
    pthread_mutex_unlock(&s->lock);
}

/* P7-CAS-5: out-of-band CAS auto-GC sweep entry point. See sync.h
 * for the contract.
 *
 * Lock posture (R56 P1-1): mirrors stm_sync_commit at sync.c:2002.
 * Takes pool.rdlock OUTER → sync.lock INNER per CLAUDE.md's
 * documented OUTER POOL → INNER SYNC ordering. The pool.rdlock is
 * required because cas_auto_gc_sweep_locked dereferences
 * stm_pool_device_info(s->pool, dev) per paddr to consult device
 * state for the FAULTED/REMOVED skip — pool.h's pointer-returning
 * readers contract requires pool.rdlock during the deref because
 * stm_pool_fail_device / stm_pool_finish_evacuation_locked write
 * slot->state and slot->bdev under pool.wrlock. Without the
 * rdlock, a TSan run with concurrent stm_pool_fail_device would
 * diagnose the race; on weakly-ordered hardware the read could
 * tear the enum value.
 *
 * Sync.lock + cas_idx.lock per-call inside the sweep serialize
 * with stm_sync_commit + stm_sync_write_extent + stm_sync_truncate
 * + stm_sync_migrate_to_cold + stm_sync_reflink (all of which
 * mutate cas_idx via paths that hold sync->lock); the cas_idx.lock
 * per-call inside the sweep additionally serializes with the
 * migrate-caller's stm_cas_lookup / stm_cas_ref / stm_cas_insert
 * sequences that themselves take cas_idx.lock briefly per
 * primitive.
 *
 * Returns STM_OK on success, STM_EWEDGED / STM_EROFS / STM_EINVAL
 * on guard failure, or the first per-tuple non-OK from the sweep
 * (idempotent retry on next call). */
stm_status stm_sync_cas_gc_sweep(stm_sync *s)
{
    if (!s) return STM_EINVAL;
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);
    if (s->wedged) {
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return STM_EWEDGED;
    }
    if (s->read_only) {
        pthread_mutex_unlock(&s->lock);
        stm_pool_unlock_shared(s->pool);
        return STM_EROFS;
    }
    stm_status ret = cas_auto_gc_sweep_locked(s);
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_shared(s->pool);
    return ret;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* P7-CAS-4b: test-only override of the FastCDC chunker parameters.
 * See <stratum/sync_testing.h> for the contract. Validates `params`
 * via stm_cdc_init (same constraints as the public init). Holds
 * s->lock to serialize with concurrent migrate calls. */
stm_status stm_sync_set_cdc_params_for_test(stm_sync *s,
                                              const stm_cdc_params *params)
{
    if (!s || !params) return STM_EINVAL;
    stm_cdc tmp;
    stm_status is = stm_cdc_init(&tmp, params);
    if (is != STM_OK) return is;
    pthread_mutex_lock(&s->lock);
    s->cdc = tmp;
    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

/* TLY-A3-keyslot: test-only keyschema slot injection with a chosen
 * wrapper tag. See <stratum/sync_testing.h> for why this seam exists
 * (no production WRAP path yet). The blob is opaque — for a CORVUS
 * slot the fake corvus maps (dataset_id, key_id) → DEK regardless of
 * blob content. Persisted on the next stm_sync_commit. */
stm_status stm_sync_keyschema_insert_for_test(stm_sync *s,
                                                uint64_t dataset_id,
                                                uint64_t key_id,
                                                stm_keyschema_wrapper wrapper,
                                                const void *wrapped,
                                                size_t wrapped_len,
                                                const char *corvus_dataset_path,
                                                size_t corvus_dataset_path_len)
{
    if (!s || !wrapped || wrapped_len == 0) return STM_EINVAL;
    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    /* TLY-A3-keyslot-wrap: the corvus path is validated by
     * stm_keyschema_insert_wrapped against the wrapper (CORVUS
     * requires it; every other wrapper refuses it). */
    stm_status rc = stm_keyschema_insert_wrapped(s->keyschema,
                                                   dataset_id, key_id,
                                                   STM_KS_STATE_CURRENT,
                                                   wrapper,
                                                   wrapped, wrapped_len,
                                                   corvus_dataset_path,
                                                   corvus_dataset_path_len);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

/* Test-only dcache drop. See <stratum/sync_testing.h> for why disk-
 * path tests need it (the write path populates the cache). RC-1: the
 * drain self-serializes on dcache_wlock; s->lock is no longer part of
 * the cache's contract. */
void stm_sync_dcache_drain_for_test(stm_sync *s)
{
    if (!s) return;
    dcache_drain(s);
    dcache_reclaim();
}

void stm_sync_set_write_phase2_hook_for_test(stm_sync *s,
                                                void (*hook)(void *ctx),
                                                void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->write_phase2_test_hook = hook;
    s->write_phase2_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_set_promote_phase2_hook_for_test(stm_sync *s,
                                               void (*hook)(void *ctx),
                                               void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->promote_phase2_test_hook = hook;
    s->promote_phase2_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

bool stm_sync_lock_is_free_for_test(stm_sync *s)
{
    if (!s || pthread_mutex_trylock(&s->lock) != 0) return false;
    pthread_mutex_unlock(&s->lock);
    return true;
}

void stm_sync_set_read_prefetch_hook_for_test(stm_sync *s,
                                                 void (*hook)(void *ctx),
                                                 void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->read_prefetch_test_hook = hook;
    s->read_prefetch_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_set_write_serial_for_test(stm_sync *s, uint64_t last)
{
    if (s) atomic_store_explicit(&s->write_serial, last, memory_order_relaxed);
}

void stm_sync_set_cold_chunks_uncapped_for_test(stm_sync *s, bool on)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->cold_chunks_uncapped_for_test = on;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_set_recv_admits_offgrid_for_test(stm_sync *s, bool on)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->recv_admits_offgrid_for_test = on;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_fail_next_dek_map_for_test(stm_sync *s)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->dek_grow_fails_next_for_test = true;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_set_evict_published_hook_for_test(stm_sync *s,
                                                void (*hook)(void *ctx),
                                                void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->evict_published_test_hook = hook;
    s->evict_published_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_force_locked_read_for_test(stm_sync *s, bool on)
{
    if (!s) return;
    atomic_store(&s->force_locked_read_for_test, on);
}

void stm_sync_set_cas_admits_sealed_for_test(stm_sync *s, bool on)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->cas_admits_sealed_for_test = on;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_set_read_prepopulate_hook_for_test(stm_sync *s,
                                                    void (*hook)(void *ctx),
                                                    void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->read_prepopulate_test_hook = hook;
    s->read_prepopulate_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_set_scrub_verify_hook_for_test(stm_sync *s,
                                                void (*hook)(void *ctx),
                                                void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->scrub_verify_test_hook = hook;
    s->scrub_verify_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_set_scrub_rewrite_hook_for_test(stm_sync *s,
                                                 void (*hook)(void *ctx),
                                                 void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->scrub_rewrite_test_hook = hook;
    s->scrub_rewrite_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

int stm_sync_trylock_for_test(stm_sync *s)
{
    if (!s) return -1;
    int r = pthread_mutex_trylock(&s->lock);
    if (r == 0) pthread_mutex_unlock(&s->lock);
    return r;
}

void stm_sync_set_read_postinsert_hook_for_test(stm_sync *s,
                                                   void (*hook)(void *ctx),
                                                   void *ctx)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->read_postinsert_test_hook = hook;
    s->read_postinsert_test_ctx  = ctx;
    pthread_mutex_unlock(&s->lock);
}

/* RC-1 test-only pass-throughs: the concurrency hammer drives the
 * lock-free reader protocol + the writer paths directly from N threads
 * (the dcache functions are static). The lookup hook carries the SAME
 * contract as dcache_lookup_copy: the calling thread must hold an
 * active stm_ebr_enter pin. */
void stm_sync_dcache_insert_for_test(stm_sync *s,
                                     const uint8_t key[32],
                                     uint8_t kind_tag,
                                     const void *plaintext, size_t len)
{
    if (!s || !key || !plaintext) return;
    dcache_insert(s, key, kind_tag, plaintext, len,
                  /*visible_at_birth=*/true);
}

bool stm_sync_dcache_lookup_for_test(stm_sync *s,
                                     const uint8_t key[32],
                                     uint8_t kind_tag, size_t len,
                                     size_t slice_off, size_t slice_len,
                                     void *out)
{
    if (!s || !key || !out) return false;
    return dcache_lookup_copy(s, key, kind_tag, len,
                              slice_off, slice_len, out);
}
#endif /* STRATUM_BUILD_TESTING_HOOKS */

/* ========================================================================= */
/* P7-4 — POSIX-shape extent write/read with full COW routing.                */
/* ========================================================================= */

/*
 * MVP constraints (cap lifted at P7-CAS-16, UB v23):
 *   - len must be a positive multiple of STM_UB_SIZE (4 KiB blocks).
 *   - len bounded ≤ STM_FS_RECORDSIZE_MAX (8 MiB at UB v23; was
 *     128 KiB at v22 and earlier; defined in <stratum/fs.h>).
 *   - off must be a multiple of STM_UB_SIZE.
 *   - Single-extent per call: caller iterates for spans > recordsize.
 *   - Encryption key sourced from sync->metadata_key (per-pool key).
 *     Per-dataset DEKs are deferred to a future chunk.
 */

/* 9.7-impl-6d: resolve the dataset's `origin_snap_id` for clone-path
 * dispatch in the snap-aware drop routing (data + cold tiers).
 *
 * Returns 0 (== `STM_DATASET_NO_ORIGIN`, "not a clone") on every
 * non-OK status from `stm_dataset_lookup`. That answer is NOT safe for a
 * clone: its records of blocks its origin snapshot holds would spend
 * counts they never took. So every drop for a dataset runs while it is
 * PRESENT: stm_fs_destroy_dataset drops its records before the entry goes,
 * under fs->global EX, and after it every op on the dataset answers
 * STM_ENOENT before it reaches a drop.
 *
 * The nodes of the clone's tree are asked for by the same field of the
 * same entry (ds_take_node), so all three kinds go by one rule.
 *
 * Lock order: caller holds `s->lock`; this function acquires
 * `dataset_idx->lock` internally via `stm_dataset_lookup`. The
 * `s->lock → dataset_idx->lock` ordering is established by every
 * other sync.c caller that reaches dataset_idx (the engine cascade,
 * the property accessors, etc.). No new ordering edge introduced. */
static uint64_t sync_dataset_origin_snap_id_locked(const stm_sync *s,
                                                       uint64_t dataset_id) {
    if (s->dataset_idx == NULL) return 0;
    stm_dataset_entry entry;
    if (stm_dataset_lookup(s->dataset_idx, dataset_id, &entry) != STM_OK) {
        return 0;
    }
    return entry.origin_snap_id;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
void stm_sync_fail_next_drop_for_test(stm_sync *s, unsigned drop_n,
                                      stm_status fail)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->drop_fail_n = drop_n;
    s->drop_fail = fail;
    pthread_mutex_unlock(&s->lock);
}

void stm_sync_fail_next_purge_for_test(stm_sync *s)
{
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->purge_alloc_fail = true;
    pthread_mutex_unlock(&s->lock);
}

bool stm_sync_roots_has_for_test(stm_sync *s, uint16_t device_id)
{
    if (!s) return false;
    pthread_mutex_lock(&s->lock);
    bool has = stm_alloc_roots_get(s->roots, device_id, NULL) == STM_OK;
    pthread_mutex_unlock(&s->lock);
    return has;
}
#endif

/* No entry could be made for a block a snapshot may name: no memory, or a read that
 * failed for another reason than damage. The live index has let go of the block, so it stays
 * allocated and nothing says why. Freeing it would lose the snapshot, and a buffered
 * write's drain cannot be refused: its write() has answered. The cost is its space. */
static stm_status sync_retain_unlisted(stm_sync *s, stm_status os)
{
    if (os == STM_EINVAL) return os;
    stm_snapshot_index_note_retained(s->snap_idx, false);
    return STM_OK;
}

/* A clone's record of a block older than its snapshot holds no count, reflink or no:
 * the snapshot holds the block while the clone stands, and a count here would be one
 * the origin's drop spends instead of listing the block. With one lineage on each
 * block's count, the origin's last drop lists it on the newest view naming it, which
 * nothing on the clone's side could know. */
static bool sync_record_holds_count(const stm_sync *s, uint64_t ds, uint64_t gen)
{
    uint64_t origin_snap_id = sync_dataset_origin_snap_id_locked(s, ds);
    return origin_snap_id == 0 ||
           stm_snapshot_index_outside_view(s->snap_idx, origin_snap_id, gen);
}

/* A block on a slot that left the pool (vote 166 Q2, OPEN-BUGS (bf)):
 * records keep its address, a ghost, and frees, reflinks and scrub pass
 * it over; reads already do (the pool drops a REMOVED slot's handle).
 * Every record's first replica is on device 0, which never leaves, so a
 * ghost is never a block's last copy, and slot ids are never reused, so a
 * ghost never names a live block. Read from s->left, not the pool's slot
 * state, which the pool's own transitions (stm_pool_fail_device) write
 * under the pool's lock alone. */
static bool sync_slot_left_locked(const stm_sync *s, uint16_t dev)
{
    return dev < 64u && ((s->left >> dev) & 1u) != 0;
}

bool stm_sync_slot_left(const stm_sync *s, uint16_t device_id)
{
    if (!s) return false;
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    bool left = sync_slot_left_locked(s, device_id);
    pthread_mutex_unlock(&ms->lock);
    return left;
}

static stm_status sync_drop_paddr_locked(stm_sync *s, uint64_t ds, uint64_t paddr,
                                         uint64_t birth_gen) {
    /* extent.tla's Overwrite with dead_tree.tla's Drop, and P7-16's reflinks: a
     * block another live extent shares only loses a count. The last one to let go
     * gives it an entry, if a snapshot names it, or frees it. */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s->drop_fail_n != 0u && --s->drop_fail_n == 0u) return s->drop_fail;
#endif
    uint16_t dev_id = stm_paddr_device(paddr);
    if (dev_id < STM_POOL_DEVICES_MAX && sync_slot_left_locked(s, dev_id))
        return STM_OK;
    if (dev_id >= STM_POOL_DEVICES_MAX || s->allocs[dev_id] == NULL)
        return STM_EINVAL;
    uint64_t length = 0;
    uint32_t refcount = 0;
    stm_status owns = stm_alloc_lookup(s->allocs[dev_id], paddr,
                                          &length, &refcount);
    if (owns != STM_OK) return owns;
    if (refcount == 0) {
        /* Already PENDING — should not happen for a paddr just removed
         * from the live extent index. Surface as STM_ECORRUPT. */
        return STM_ECORRUPT;
    }
    if (!sync_record_holds_count(s, ds, birth_gen)) return STM_OK;
    if (refcount > 1) {
        /* Reflink-shared: the sibling keeps the block, so it needs no list entry. */
        return stm_alloc_free(s->allocs[dev_id], paddr, s->current_gen);
    }
    /* A clone's own block is in no view: it never reaches a list. */
    if (sync_dataset_origin_snap_id_locked(s, ds) != 0)
        return stm_alloc_free(s->allocs[dev_id], paddr, s->current_gen);
    bool should_free = false;
    stm_status os = stm_snapshot_index_overwrite_block(s->snap_idx, ds, paddr,
                                                       birth_gen, s->current_gen,
                                                       &should_free);
    if (os != STM_OK) return sync_retain_unlisted(s, os);
    if (should_free) {
        return stm_alloc_free(s->allocs[dev_id], paddr, s->current_gen);
    }
    return STM_OK;
}

/* A cold record's reference to a CAS chunk: as sync_drop_paddr_locked, with a deref
 * for a free. Every cold record took a reference of its own, so what routes the drop
 * is when: a reference taken after a view cannot be the one the view reads through,
 * however old the bytes, as with a record migrated or reflinked since. A view's own
 * reference stays held past the list. */
static uint64_t sync_reference_taken(const stm_extent_record *e)
{
    return e->link_gen > e->gen ? e->link_gen : e->gen;
}

static stm_status sync_drop_cold_locked(stm_sync *s, uint64_t ds,
                                        const uint8_t *hash, uint64_t taken)
{
    uint64_t origin_snap_id = sync_dataset_origin_snap_id_locked(s, ds);
    if (origin_snap_id != 0) {
        if (stm_snapshot_index_outside_view(s->snap_idx, origin_snap_id, taken))
            return stm_cas_deref(s->cas_idx, hash);
        return STM_OK;
    }
    bool should_deref = false;
    stm_status os = stm_snapshot_index_overwrite_cold_block(s->snap_idx, ds, hash,
                                                            taken, s->current_gen,
                                                            &should_deref);
    if (os != STM_OK) return sync_retain_unlisted(s, os);
    return should_deref ? stm_cas_deref(s->cas_idx, hash) : STM_OK;
}

stm_status stm_sync_drop_dataset_records(stm_sync *s, uint64_t dataset_id,
                                         const stm_sync_hot_ref *hot,
                                         size_t n_hot,
                                         const stm_extent_cold_ref *cold,
                                         size_t n_cold,
                                         stm_sync_drop_report *out)
{
    if (!out) return STM_EINVAL;
    memset(out, 0, sizeof *out);
    if (!s || dataset_id == 0 || (n_hot && !hot) || (n_cold && !cold))
        return STM_EINVAL;
    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    for (size_t i = 0; i < n_hot; i++) {
        if (sync_drop_paddr_locked(s, dataset_id, hot[i].paddr, hot[i].gen) == STM_OK)
            out->hot_dropped++;
        else
            out->hot_failed++;
    }
    for (size_t i = 0; i < n_cold; i++) {
        stm_extent_record r = { .gen = cold[i].gen, .link_gen = cold[i].link_gen };
        if (s->cas_idx &&
            sync_drop_cold_locked(s, dataset_id, cold[i].content_hash,
                                  sync_reference_taken(&r)) == STM_OK)
            out->cold_dropped++;
        else
            out->cold_failed++;
    }
    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

/* P7-10: resolve the dataset's CURRENT (key_id, DEK) under sync->lock.
 * Returns STM_ENOENT if the dataset has no CURRENT entry in the
 * keyschema (caller forgot stm_sync_add_dataset_key for ds >= 2; or
 * the keyschema state is corrupt — propagated as ENOENT either way).
 * Returns STM_ECORRUPT if the keyschema CURRENT exists but the DEK
 * map slot is missing (mount unwrap failed silently for this entry —
 * a corruption signal because sync_unwrap_cb populates every CURRENT
 * /RETIRED entry; R42 P1-1 also makes such failures hard-fail mount,
 * so this code path should be unreachable post-mount).
 * Caller MUST already hold s->lock AND have already checked
 * `s->wedged` / `s->read_only` against the appropriate write- or
 * read-side policy (R42 P3-4 — the helper itself does NOT guard;
 * its single current caller stm_sync_write_extent already does).
 * Future write-side callers MUST add the same guards before
 * invoking; future read-side callers must guard wedged-but-not-RO
 * per stm_sync_read_extent's precedent.
 *
 * The DEK pointer returned by sync_dek_find is borrowed for the
 * duration of the lock window; copying into out_dek lets callers
 * release the lock before consuming the bytes. */
static stm_status sync_resolve_current_dek_locked(const stm_sync *s,
                                                     uint64_t dataset_id,
                                                     uint64_t *out_key_id,
                                                     uint8_t out_dek[32]) {
    uint64_t kid = 0;
    stm_status rc = stm_keyschema_lookup_current((const stm_keyschema *)s->keyschema,
                                                    dataset_id, &kid,
                                                    /*out_wrapper=*/NULL,
                                                    /*out_wrapped=*/NULL,
                                                    /*out_cap=*/0,
                                                    /*out_len=*/NULL);
    if (rc != STM_OK) return rc;  /* ENOENT / ECORRUPT bubble up */

    /* The CURRENT keyslot is present (lookup_current succeeded) but its
     * DEK is absent from the in-RAM map. Pre-TLY-A5b this was unreachable
     * for CURRENT -- the R42 mount hard-fail guarantees every CURRENT
     * keyslot resolves a DEK at mount. The deferred-unwrap soft-skip
     * makes it reachable as the legitimate LOCKED state (a user-sealed
     * dataset mounted before its session installed the DEK), so it is
     * STM_ELOCKED, NOT STM_ECORRUPT -- a locked dataset is access-
     * deferred, not damaged, and must never feed an integrity/wedge
     * policy. */
    sync_dek_slot *slot = sync_dek_find((stm_sync *)s, dataset_id, kid);
    if (!slot) return STM_ELOCKED;

    *out_key_id = kid;
    memcpy(out_dek, slot->dek, 32);
    return STM_OK;
}

/* The slots a new block's replicas go to: the first slots, ascending,
 * holding an allocator and a device, as many as the profile asks (NONE 1,
 * MIRROR mirror_n, at most STM_EXTENT_MAX_REPLICAS) or as there are; the
 * count is returned. A slot that left (REMOVED: stm_sync_remove_device
 * drops its device, stm_sync_finish_evacuation its allocator) or whose
 * device is gone takes none: placing replica i on slot i stopped every
 * write once slot 1 left (OPEN-BUGS (be)). Both are read under s->lock,
 * which stm_sync_remove_device and stm_sync_finish_evacuation hold while
 * they take them away. A device FAULTED or EVACUATING while present still takes
 * replicas: its state is the pool's, under the pool lock (OPEN-BUGS
 * (ao)). Caller holds s->lock. */
static size_t sync_replica_targets_locked(const stm_sync *s,
                                          uint16_t dev[STM_EXTENT_MAX_REPLICAS])
{
    size_t want = 1;
    if (s->redundancy.kind == STM_RED_MIRROR) {
        want = s->redundancy.mirror_n;
        if (want < 1) want = 1;
    }
    if (want > STM_EXTENT_MAX_REPLICAS) want = STM_EXTENT_MAX_REPLICAS;
    size_t n = 0;
    for (size_t i = 0; i < STM_POOL_DEVICES_MAX && n < want; i++) {
        if (s->allocs[i] == NULL) continue;
        if (stm_pool_device_bdev(s->pool, (uint16_t)i) == NULL) continue;
        dev[n++] = (uint16_t)i;
    }
    return n;
}

/* P7-CAS-2: collect content_hashes of any COLD extent among those that
 * stm_extent_iter_touching hands out for a write's target. The write
 * path's extent_overwrite drops every overlapping live extent
 * (hot OR cold) and only returns HOT replica paddrs (cold extents
 * have n_replicas=0). For cold extents we additionally need to deref
 * the CAS index entry — that happens AFTER overwrite succeeds via
 * stm_cas_deref. Pre-scan + post-deref bookends extent_overwrite,
 * keeping the cas_idx and extent_idx in lockstep.
 *
 * Caller holds s->lock, so the (ds, ino) extent set is stable
 * between this scan and the subsequent extent_overwrite — no race.
 */
typedef struct {
    uint8_t  hash[STM_CAS_HASH_LEN];
    uint64_t taken;    /* routes the drop: sync_reference_taken */
} cold_drop;

typedef struct {
    /* P7-CAS-4 R55 P2-2: an extent that starts before `from` is left out.
     * stm_sync_truncate's pre-Phase-2 tcox capture sets it to the new size:
     * the crossing cold extent's deref is the subsequent prefix write's own
     * cox bookend's, and must not be done twice. */
    uint64_t   from;
    cold_drop *hashes;
    size_t     n_hashes;
    size_t     cap_hashes;
    stm_status err;
} cold_overlap_ctx;

static bool cold_overlap_cb(const stm_extent_record *e, void *cx) {
    cold_overlap_ctx *ctx = cx;
    if (e->kind != STM_EXTENT_KIND_COLD || e->off < ctx->from) return true;

    if (ctx->n_hashes == ctx->cap_hashes) {
        size_t new_cap = ctx->cap_hashes == 0 ? 8u : ctx->cap_hashes * 2u;
        cold_drop *grown = realloc(ctx->hashes, new_cap * sizeof *grown);
        if (!grown) { ctx->err = STM_ENOMEM; return false; }
        ctx->hashes     = grown;
        ctx->cap_hashes = new_cap;
    }
    memcpy(ctx->hashes[ctx->n_hashes].hash, e->content_hash, STM_CAS_HASH_LEN);
    ctx->hashes[ctx->n_hashes].taken = sync_reference_taken(e);
    ctx->n_hashes++;
    return true;
}

/* ------------------------------------------------------------------
 * RC-3: the write path's three-phase decomposition
 * (docs/rc-design.md "RC-3").
 *
 * The write body used to run reservation + AEAD encrypt + per-replica
 * device write + index commit as one span under the caller's s->lock.
 * bulk of a write) needs nothing s->lock protects: it computes into a
 * thread-local buffer and stores to allocator-reserved paddrs no other
 * thread can name (a reserved block is invisible until the index
 * commit publishes it; the reservation itself also blocks device
 * removal via sync_require_drained_locked's first-allocated probe).
 * So the public stm_sync_write_extent runs:
 *
 *   Phase 1  sync_write_reserve_locked       (brief s->lock hold)
 *   Phase 2  sync_write_encrypt_store        (NO s->lock)
 *   Phase 3  sync_write_index_commit_locked  (brief s->lock hold)
 *
 * while stm_sync_write_extent_locked -- the compound callee
 * (truncate's prefix re-encrypt) -- composes the same three helpers
 * under the caller's single s->lock hold, sequence-equivalent to the
 * pre-RC-3 body.
 *
 * The gen argument (why a phase-straddling commit cannot break the
 * AEAD nonce): res->write_gen is captured under the Phase-1 lock and
 * used for the encrypt nonce, the extent record's gen stamp, and the
 * dcache write-populate key -- all three MUST agree (the record's gen
 * recreates the decrypt nonce). For fs traffic no commit interleaves the
 * phases: every fs commit takes fs->global EX, which an fs write's SH or
 * EX holds off, but the ENOSPC reclaim's, under SH, which first takes
 * fs->txn exclusive -- held off by the txn span (or EX) of every fs write
 * outside a drain -- and drains before it commits, which a drain's write
 * holds off with the dirty buffer's lock; every buffered insert takes txn
 * shared, so nothing enters the buffer between that drain and the
 * commits. A sync-layer-direct caller racing a commit stays
 * nonce-sound stamping the OLDER captured gen: every piece is sealed
 * under a serial of its own, which no other write of this open has.
 * stm_extent_overwrite accepts write_gen <= idx->current_txg, so the
 * older stamp also passes its gate.
 * ------------------------------------------------------------------ */

/* One piece of a write: [off, off+len) of the file on its own run of
 * nblocks on every replica device. A write is one piece unless no free
 * run holds it (sync_write_reserve_pieces_locked). */
typedef struct {
    uint64_t      off;
    size_t        len;
    size_t        total_bytes;   /* len + tag_len */
    uint64_t      nblocks;
    uint64_t      replicas[STM_EXTENT_MAX_REPLICAS];
    size_t        reserved_count;
    uint64_t      serial;        /* its ciphertext's, once sealed */
    bool          refused;       /* its place, by a device, as it was written */
} sync_write_piece;

/* Per-op write reservation, carried across the three phases. The DEK
 * copy is live from reserve until encrypt_store consumes it;
 * encrypt_store scrubs it on EVERY exit (rollback re-scrubs,
 * harmlessly). */
typedef struct {
    uint64_t          enc_key_id;
    uint8_t           dek[32];
    stm_aead_mode     mode;
    size_t            tag_len;
    size_t            n_replicas;
    uint16_t          dev[STM_EXTENT_MAX_REPLICAS]; /* replica i's slot */
    sync_write_piece  one;       /* a write in one piece allocates nothing */
    sync_write_piece *many;      /* else n_pieces of them, malloc'd */
    size_t            n_pieces;
    uint64_t          write_gen; /* captured under the Phase-1 lock */
    bool              drain;     /* its blocks are the drain's */
} sync_write_reservation;

static sync_write_piece *sync_write_pieces(sync_write_reservation *res)
{
    return res->many ? res->many : &res->one;
}

/* Forget the pieces; their blocks stay with whoever holds them now. */
static void sync_write_release(sync_write_reservation *res)
{
    free(res->many);
    res->many = NULL;
    res->n_pieces = 0;
}

/* Free every reserved replica and scrub the DEK copy. Callable with
 * or without s->lock: stm_alloc_free self-locks (a->lock is a leaf),
 * current_gen is an atomic read, and the allocator of each replica's
 * device is pinned against removal by the very reservation being
 * rolled back (a live ALLOCATED entry fails the remove path's
 * drained probe). A piece is free at once, written to or not: no
 * record names it, and the next write there seals under another
 * serial. But one that a device refused waits for a commit (PENDING):
 * the next write takes the first gap that fits, which would be the
 * same place, and be refused again. Not so where the device had no room:
 * that says nothing about the place. A drain has it back at once, since
 * its next place lies behind (stm_sync_drain_pass), and its bytes need
 * the room. The last goes first, as everywhere that gives several back:
 * each then joins the free run it was cut from, where a first one
 * stands between what was taken before and the next. */
static void sync_write_reserve_rollback(stm_sync *s,
                                           sync_write_reservation *res)
{
    sync_write_piece *wp = sync_write_pieces(res);
    for (size_t k = res->n_pieces; k-- != 0u;) {
        bool waits = false;
        for (size_t j = 0; j < wp[k].reserved_count; j++) {
            stm_alloc *a = s->allocs[stm_paddr_device(wp[k].replicas[j])];
            if (wp[k].refused && !res->drain)
                sync_alloc_free_reserved(s, a, false, wp[k].replicas[j]);
            else if (!sync_alloc_give_back(s, a, res->drain, wp[k].replicas[j]))
                waits = true;
        }
        if (res->drain && waits) s->drain_spent++;
        wp[k].reserved_count = 0;
    }
    sync_write_release(res);
    stm_ct_memzero(res->dek, sizeof res->dek);
}

/* Give back every run the pieces hold so far: nothing was written to
 * them. Caller holds s->lock. */
static void sync_write_unreserve_locked(stm_sync *s, bool netfree,
                                        sync_write_reservation *res)
{
    sync_write_piece *wp = sync_write_pieces(res);
    for (size_t k = res->n_pieces; k-- != 0u;) {
        for (size_t j = 0; j < wp[k].reserved_count; j++)
            sync_alloc_unreserve_locked(s,
                                        s->allocs[stm_paddr_device(wp[k].replicas[j])],
                                        netfree, wp[k].replicas[j]);
        wp[k].reserved_count = 0;
    }
    sync_write_release(res);
}

/* Reserve one piece's run on every replica device. On failure none of it
 * is held, and none of it is PENDING. */
static stm_status sync_write_reserve_piece_locked(stm_sync *s, bool netfree,
                                                  size_t n_replicas,
                                                  const uint16_t *dev,
                                                  size_t tag_len,
                                                  sync_write_piece *pc)
{
    *pc = (sync_write_piece){ .off = pc->off, .len = pc->len };
    pc->total_bytes = pc->len + tag_len;
    pc->nblocks     = (pc->total_bytes + STM_UB_SIZE - 1u) / STM_UB_SIZE;
    for (size_t i = 0; i < n_replicas; i++) {
        stm_status rs = netfree
            ? stm_alloc_reserve_netfree(s->allocs[dev[i]], pc->nblocks, 0,
                                        &pc->replicas[i])
            : sync_alloc_reserve_locked(s, s->allocs[dev[i]], pc->nblocks, 0,
                                        &pc->replicas[i]);
        if (rs != STM_OK) {
            for (size_t j = 0; j < pc->reserved_count; j++)
                sync_alloc_unreserve_locked(s, s->allocs[dev[j]], netfree,
                                            pc->replicas[j]);
            pc->reserved_count = 0;
            return rs;
        }
        pc->reserved_count++;
    }
    return STM_OK;
}

/* Whether every replica device has the room for `len` bytes in one piece.
 * Pieces need at least that much, so without it they cannot fit either. */
static bool sync_write_room_admits_locked(stm_sync *s, bool netfree,
                                          size_t n_replicas,
                                          const uint16_t *dev, size_t tag_len,
                                          size_t len)
{
    uint64_t need = (len + tag_len + STM_UB_SIZE - 1u) / STM_UB_SIZE;
    for (size_t i = 0; i < n_replicas; i++)
        if (sync_alloc_room_locked(s, s->allocs[dev[i]], netfree) < need)
            return false;
    return true;
}

/* No free run holds the whole write: write it in pieces, each the whole of
 * a free run on the first replica's device, or the rest of the write. On one device a piece
 * of d blocks of data takes d + 1 with its tag, and the last one 1 more
 * where its run is 1 block longer, so the device spends at most 2 blocks
 * per block of data, plus 1: the most the dirty buffer charges a drain.
 * Every other replica takes a run as long as the piece, or 1 longer where
 * that is all it has; one that has none hands every run of the piece back
 * and the piece shrinks to that replica's first free run, after which
 * device 0 too may take a run 1 longer than any piece. A piece holds at
 * least 1 block of data, so on a mirror every device spends at most 3
 * blocks per block of data. No piece is cut while the room cannot hold
 * the rest of the write. On failure nothing is held, and nothing is left
 * PENDING. */
static stm_status sync_write_reserve_pieces_locked(stm_sync *s, bool netfree,
                                                   uint64_t off, size_t len,
                                                   sync_write_reservation *res)
{
    const size_t UB = STM_UB_SIZE;
    res->many = malloc(((len + UB - 1u) / UB) * sizeof *res->many);
    if (!res->many) return STM_ENOMEM;
    res->n_pieces = 0;
    uint64_t at = off;
    size_t left = len;
    size_t want = (left + UB - 1u) / UB;     /* blocks of data to ask for */
    while (left > 0) {
        if (!sync_write_room_admits_locked(s, netfree, res->n_replicas,
                                           res->dev, res->tag_len, left)) {
            sync_write_unreserve_locked(s, netfree, res);
            return STM_ENOSPC;
        }
        sync_write_piece *pc = &res->many[res->n_pieces];
        *pc = (sync_write_piece){ .off = at };
        uint64_t got = 0;
        stm_status rs = sync_alloc_reserve_upto_locked(s, s->allocs[res->dev[0]],
                                                       netfree, want + 1u,
                                                       &pc->replicas[0], &got);
        if (rs != STM_OK) {
            sync_write_unreserve_locked(s, netfree, res);
            return rs;
        }
        pc->reserved_count = 1;
        size_t d = (size_t)got - 1u;
        if (d > want) d = want;
        pc->len         = d * UB < left ? d * UB : left;
        pc->total_bytes = pc->len + res->tag_len;
        pc->nblocks     = (pc->total_bytes + UB - 1u) / UB;
        size_t i = 1;
        for (; i < res->n_replicas && rs == STM_OK; i++) {
            rs = netfree
                ? stm_alloc_reserve_netfree(s->allocs[res->dev[i]], pc->nblocks, 0,
                                            &pc->replicas[i])
                : sync_alloc_reserve_locked(s, s->allocs[res->dev[i]], pc->nblocks, 0,
                                            &pc->replicas[i]);
            if (rs == STM_OK) pc->reserved_count++;
        }
        if (rs == STM_OK) {
            res->n_pieces++;
            at   += pc->len;
            left -= pc->len;
            want  = (left + UB - 1u) / UB;
            continue;
        }
        /* Device i - 1 has no run as long as the piece: the next try asks
         * for what its first free run holds, which is shorter. */
        uint64_t fits = 0;
        if (rs == STM_ENOSPC &&
            sync_alloc_peek_upto_locked(s, s->allocs[res->dev[i - 1u]], netfree,
                                        pc->nblocks, &fits) != STM_OK)
            fits = 0;
        for (size_t j = 0; j < pc->reserved_count; j++)
            sync_alloc_unreserve_locked(s, s->allocs[res->dev[j]], netfree,
                                        pc->replicas[j]);
        pc->reserved_count = 0;
        if (fits < 2u || fits - 1u >= (pc->len + UB - 1u) / UB) {
            sync_write_unreserve_locked(s, netfree, res);
            return rs;
        }
        want = (size_t)fits - 1u;
    }
    return STM_OK;
}

/* Phase 1: DEK resolve + size math + replica reservation + gen
 * capture. Caller holds s->lock and has passed the wedged/RO guards;
 * args are caller-validated. On failure nothing is held (partial
 * reserves freed, DEK scrubbed). On success the caller MUST reach
 * sync_write_encrypt_store, then either the index commit or the
 * rollback. A `netfree` write is a truncate's rewrite, which may spend half
 * the slop. */
static stm_status sync_write_reserve_locked(stm_sync *s, uint64_t dataset_id,
                                               uint64_t off, size_t len,
                                               bool netfree,
                                               sync_write_reservation *res)
{
    memset(res, 0, sizeof *res);

    /* P7-10: resolve the dataset's CURRENT DEK + key_id. STM_ENOENT
     * here means the caller skipped stm_sync_add_dataset_key for a
     * non-root dataset; surface as-is so the FS layer can either
     * provision the key or fail the write deterministically. The
     * borrowed sync_dek_find walk inside is safe under s->lock
     * because every DEK-map publish requires s->lock (RC-2). */
    stm_status rks = sync_resolve_current_dek_locked(s, dataset_id,
                                                        &res->enc_key_id,
                                                        res->dek);
    if (rks != STM_OK) return rks;

    res->mode    = s->cipher;
    res->tag_len = stm_aead_tag_len(res->mode);
    if (res->tag_len == 0) {
        stm_ct_memzero(res->dek, sizeof res->dek);
        return STM_EINVAL;
    }

    /* P7-6: reserve N replica paddrs across N distinct devices. */
    res->n_replicas = sync_replica_targets_locked(s, res->dev);
    if (res->n_replicas < 1) {
        stm_ct_memzero(res->dek, sizeof res->dek);
        return STM_EINVAL;
    }
    res->one.off = off;
    res->one.len = len;
    stm_status rs = sync_write_reserve_piece_locked(s, netfree,
                                                    res->n_replicas, res->dev,
                                                    res->tag_len, &res->one);
    if (rs == STM_OK)
        res->n_pieces = 1;
    else if (rs == STM_ENOSPC && len > STM_UB_SIZE)
        rs = sync_write_reserve_pieces_locked(s, netfree, off, len, res);
    if (rs != STM_OK) {
        stm_ct_memzero(res->dek, sizeof res->dek);
        return rs;
    }

    res->write_gen = s->current_gen;
    res->drain     = sync_drains_here_locked(s, netfree);
    return STM_OK;
}

/* A device refused the drain's write of `total` bytes at `paddr`: write them again, there and
 * in shorter writes from the front. Where all go through they stand. Else it is known where
 * the place is refused, for the next one to lie behind that (stm_sync_drain_pass): what was
 * asked at once is passed by where the range's end takes a write, and else all of the range.
 * The same bytes, for a device that is out of room may take others. Needs no s->lock: the
 * reservation is held. */
static stm_status sync_drain_store_apart(stm_sync *s, stm_bdev *d, uint64_t paddr,
                                         const uint8_t *bytes, size_t total)
{
    enum { AT_ONCE = 16u * STM_UB_SIZE };
    const uint64_t block = stm_paddr_offset(paddr);
    const uint64_t at = block * (uint64_t)STM_UB_SIZE;
    size_t o = 0;
    stm_status ws = STM_OK;
    while (o < total && ws == STM_OK) {
        const size_t n = total - o < AT_ONCE ? total - o : AT_ONCE;
        ws = stm_bdev_write(d, at + o, bytes + o, n);
        o += n;
    }
    if (ws == STM_OK) return STM_OK;
    if (o < total) {
        const size_t end = (total - AT_ONCE + STM_UB_SIZE - 1u) / STM_UB_SIZE * STM_UB_SIZE;
        if (stm_bdev_write(d, at + end, bytes + end, total - end) != STM_OK) o = total;
    }
    s->drain_refused_at = paddr;
    s->drain_refused = stm_paddr_make(stm_paddr_device(paddr),
                                      block + (o + STM_UB_SIZE - 1u) / STM_UB_SIZE);
    return ws;
}

/* Encrypt one piece and write it to every replica; `buf` is the piece's
 * plaintext and `cbuf` holds at least its total_bytes. */
static stm_status sync_write_encrypt_store_piece(stm_sync *s,
                                                 uint64_t dataset_id,
                                                 uint64_t ino, const void *buf,
                                                 const sync_write_reservation *res,
                                                 sync_write_piece *pc,
                                                 void *cbuf)
{
    stm_ad_extent ad;
    memset(&ad, 0, sizeof ad);
    ad.magic        = STM_AD_MAGIC_EXTENT;
    ad.version      = STM_AD_VERSION_EXTENT;
    ad.pool_uuid[0] = s->pool_uuid[0];
    ad.pool_uuid[1] = s->pool_uuid[1];
    ad.dataset_id   = dataset_id;
    ad.ino          = ino;
    ad.offset       = pc->off;
    ad.content_kind = 0;  /* file data */

    pc->serial = atomic_fetch_add_explicit(&s->write_serial, 1u,
                                           memory_order_relaxed) + 1u;
    if (pc->serial > STM_EXTENT_SERIAL_MAX) return STM_EOVERFLOW;

    size_t out_len = 0;
    /* P7-10: encrypt under the dataset's CURRENT DEK rather than the
     * pool-wide metadata_key. The key_id stamped on the extent record
     * names which DEK in the dataset's keyschema decrypts the bytes
     * — required for correctness across rotation, where the dataset's
     * CURRENT advances to a new key_id but already-written extents
     * stay decryptable under their original RETIRED key_id. */
    stm_status es = stm_extent_encrypt(res->mode, res->dek,
                                          pc->replicas[0], res->write_gen,
                                          pc->serial, &ad, buf, pc->len,
                                          cbuf, pc->total_bytes, &out_len);
    if (es != STM_OK) return es;

    /* Write the same ciphertext+tag to each replica's paddr. */
    for (size_t i = 0; i < res->n_replicas; i++) {
        uint16_t dev = stm_paddr_device(pc->replicas[i]);
        uint64_t byte_off = stm_paddr_offset(pc->replicas[i])
                            * (uint64_t)STM_UB_SIZE;
        stm_bdev *target_bdev = stm_pool_device_bdev(s->pool, dev);
        if (!target_bdev) return STM_EINVAL;
        stm_status ws = stm_bdev_write(target_bdev, byte_off, cbuf,
                                          pc->total_bytes);
        if (ws != STM_OK && res->drain)
            ws = sync_drain_store_apart(s, target_bdev, pc->replicas[i], cbuf,
                                        pc->total_bytes);
        if (ws != STM_OK) {
            pc->refused = ws != STM_ENOSPC;
            if (ws == STM_ENOSPC && !res->drain) sync_device_full_here++;
            return ws;
        }
    }
    return STM_OK;
}

/* Phase 2: AEAD encrypt + write every replica of every piece. NO s->lock
 * requirement -- the work is thread-local (cbuf) plus self-locked
 * leaves: stm_bdev_write serializes on the bdev's own lock, and
 * stm_pool_device_bdev reads the pool's device table exactly as the
 * RC-2 unlocked read fetch already does (slots are write-once per
 * attach; the slots consumed here are pinned by the live
 * reservation). Scrubs res->dek on EVERY exit. Frees nothing -- the
 * caller owns the reservation (rollback on failure).
 *
 * Each piece is encrypted ONCE under its canonical replica's nonce
 * (replicas[0], write_gen, serial) and its own offset in the AD. The same
 * ciphertext+tag is written to every replica's paddr -- bptr.tla's
 * per-replica csum gate works because each replica's stored bytes are
 * independently subject to bit-rot, but the AEAD MAC is computed
 * against the canonical nonce. */
static stm_status sync_write_encrypt_store(stm_sync *s,
                                              uint64_t dataset_id, uint64_t ino,
                                              uint64_t off, const void *buf,
                                              sync_write_reservation *res)
{
    sync_write_piece *wp = sync_write_pieces(res);
    size_t cap = 0;
    for (size_t k = 0; k < res->n_pieces; k++)
        if (wp[k].total_bytes > cap) cap = wp[k].total_bytes;
    void *cbuf = malloc(cap);
    if (!cbuf) {
        stm_ct_memzero(res->dek, sizeof res->dek);
        return STM_ENOMEM;
    }
    stm_status es = STM_OK;
    for (size_t k = 0; k < res->n_pieces && es == STM_OK; k++)
        es = sync_write_encrypt_store_piece(
                s, dataset_id, ino, (const uint8_t *)buf + (wp[k].off - off),
                res, &wp[k], cbuf);
    free(cbuf);
    stm_ct_memzero(res->dek, sizeof res->dek);
    if (es == STM_OK && res->drain)
        for (size_t i = 0; i < res->n_replicas; i++)
            stm_alloc_drain_landed(s->allocs[res->dev[i]]);
    return es;
}

/* Phase 3: publish the written extent — cold-overlap bookend +
 * stm_extent_overwrite + dcache write-populate + drop/deref routing.
 * Caller holds s->lock, so the pre-scan / overwrite / deref bookend
 * is atomic against every other s->lock-holding extent mutator
 * exactly as pre-RC-3 (the scan-matches-overwrite guarantee, and the
 * same-ino stability that truncate/migrate/reflink compounds rely
 * on). On failure the reservation is released here — nothing for the
 * caller to undo.
 *
 * P7-CAS-2: rehydrate-on-write. If the write target overlaps any COLD
 * extent, the pre-scan captures its content_hash; after extent_
 * overwrite drops the COLD record, we stm_cas_deref the captured
 * hash — completing cas.tla::RehydrateOnWrite (the cold extent is
 * replaced with a fresh hot extent + the CAS refcount drops by 1).
 *
 * Lock-graph note: this body acquires extent_idx.lock and per-device
 * alloc.lock as inner leaves; sync.lock is OUTER. No back-edges. */
static stm_status sync_write_index_commit_locked(stm_sync *s,
                                                    uint64_t dataset_id,
                                                    uint64_t ino, uint64_t off,
                                                    const void *buf, size_t len,
                                                    sync_write_reservation *res)
{
    uint64_t        enc_key_id     = res->enc_key_id;

    /* P7-CAS-2: pre-scan for COLD extents overlapping the write
     * target. Captured hashes will be dereffed AFTER extent_overwrite
     * succeeds (cas.tla::RehydrateOnWrite per-cold-extent decrement).
     * Pre-scanning under our s->lock guarantees the overlap set
     * matches what extent_overwrite drops; the iter takes
     * extent_idx.lock briefly, no lock-graph cycle. */
    cold_overlap_ctx cox = { .err = STM_OK };
    if (s->cas_idx) {
        stm_status its = stm_extent_iter_touching(s->extent_idx, dataset_id,
                                                  ino, off, off + len,
                                                  cold_overlap_cb, &cox);
        if (its != STM_OK || cox.err != STM_OK) {
            free(cox.hashes);
            sync_write_reserve_rollback(s, res);
            return cox.err != STM_OK ? cox.err : its;
        }
    }

    /* Update the extent index with the new replica set; collect any
     * dropped paddrs (flat across each dropped extent's replicas).
     * Each dropped paddr routes through snapshot dead-list / free. */
    uint64_t *dropped = NULL, *dropped_gens = NULL;
    size_t    n_dropped = 0;
    sync_write_piece *wp = sync_write_pieces(res);
    stm_extent_piece one, *xp = &one;
    if (res->n_pieces > 1u) {
        xp = malloc(res->n_pieces * sizeof *xp);
        if (!xp) {
            free(cox.hashes);
            sync_write_reserve_rollback(s, res);
            return STM_ENOMEM;
        }
    }
    for (size_t k = 0; k < res->n_pieces; k++) {
        xp[k].off      = wp[k].off;
        xp[k].len      = wp[k].len;
        xp[k].paddrs   = wp[k].replicas;
        xp[k].n_paddrs = res->n_replicas;
        xp[k].serial   = wp[k].serial;
    }
    stm_status os = stm_extent_overwrite_pieces(s->extent_idx, dataset_id,
                                                ino, xp, res->n_pieces,
                                                res->write_gen, enc_key_id,
                                                &dropped, &n_dropped,
                                                &dropped_gens);
    if (xp != &one) free(xp);
    if (os == STM_EWEDGED) {
        /* A new record is in and an overlapped one is not out: the
         * index names these replicas, so they stay, and no commit may
         * take the index. */
        free(dropped);
        free(dropped_gens);
        free(cox.hashes);
        sync_write_release(res);
        sync_wedge_locked(s);
        return STM_EWEDGED;
    }
    if (os != STM_OK) {
        free(cox.hashes);
        sync_write_reserve_rollback(s, res);
        return os;
    }

    /* Write-populate the decrypted-extent cache: the plaintext is in hand,
     * so a later re-read of this extent becomes a hit instead of a bdev
     * read + whole-extent decrypt. Keyed exactly as the HOT read path will
     * look it up: by the record that stm_extent_overwrite just committed.
     * Cache only on the
     * success path (after the extent is committed-live): a failed write
     * must not leave its never-live bytes in the cache. */
    {
        /* Populate-vs-evict gate (RC-3): on the concurrent path,
         * stm_sync_evict_dek (slot replace -> dcache_drain, one s->lock
         * hold) can run during the unlocked Phase 2; this epilogue
         * holds s->lock, so a simple pre-gate is fully serialized with
         * the evict — slot alive means any evict is either entirely
         * before us (resolve would have refused) or entirely after
         * (its drain wipes this populate). Slot gone means the
         * plaintext must not go resident past the DEK denial; the
         * RECORD still indexes (durable + decryptable-on-reinstall,
         * the pre-RC-3 outcome for a write completing before a
         * logout). The locked compound path always sees the slot
         * alive (its caller's s->lock spans resolve to here).
         * Visible at birth (RC-6): the held s->lock excludes the
         * WHOLE evict (slot replace -> drain, one s->lock hold), so
         * this pre-gate is atomic with the insert -- the provisional
         * dance is the unlocked fetch path's tool. */
        if (sync_dek_find(s, dataset_id, res->enc_key_id) != NULL) {
            for (size_t k = 0; k < res->n_pieces; k++) {
                uint8_t wkey[STM_CAS_HASH_LEN];
                const stm_extent_record written = {
                    .paddrs = { wp[k].replicas[0] }, .gen = res->write_gen,
                    .serial = wp[k].serial, .origin_dataset_id = dataset_id,
                    .origin_ino = ino, .origin_off = wp[k].off,
                    .key_id = enc_key_id, .len = wp[k].len
                };
                dcache_key_hot(wkey, &written);
                dcache_insert(s, wkey, STM_EXTENT_KIND_HOT,
                              (const uint8_t *)buf + (wp[k].off - off),
                              wp[k].len, /*visible_at_birth=*/true);
            }
        }
    }
    sync_write_release(res);

    /* R36 P1-1 + P2-1: best-effort drain. */
    stm_status drop_err = STM_OK;
    for (size_t i = 0; i < n_dropped; i++) {
        stm_status drs = sync_drop_paddr_locked(s, dataset_id, dropped[i],
                                                dropped_gens[i]);
        if (drs != STM_OK && drop_err == STM_OK) drop_err = drs;
    }
    free(dropped);
    free(dropped_gens);

    /* Every captured COLD record's reference. STM_ENOENT on the deref means a torn
     * cas_idx vs extent_idx, surfaced as drop_err is. */
    if (s->cas_idx) {
        for (size_t i = 0; i < cox.n_hashes; i++) {
            stm_status crs = sync_drop_cold_locked(s, dataset_id, cox.hashes[i].hash,
                                                   cox.hashes[i].taken);
            if (crs != STM_OK && drop_err == STM_OK) drop_err = crs;
        }
    }
    free(cox.hashes);

    /* The index changed. A block it no longer names whose release,
     * dead-listing or deref failed is out of step with it, and a caller
     * that read the failure as nothing done would commit around it. */
    if (drop_err != STM_OK) {
        sync_wedge_locked(s);
        return STM_EWEDGED;
    }
    return STM_OK;
}

/* P7-11: write_extent core, lock-held variant.
 *
 * Caller MUST hold s->lock AND have already passed the wedged / RO
 * guards. Caller MUST also have validated args:
 *   - dataset_id != 0, ino != 0
 *   - len in (0, STM_FS_RECORDSIZE_MAX], multiple of STM_UB_SIZE
 *   - off multiple of STM_UB_SIZE, off + len does not overflow
 *
 * The arg-validation duplication between this helper and the public
 * wrapper would be untidy; instead the public wrapper validates and
 * the helper trusts. stm_sync_truncate composes this with
 * stm_sync_read_extent_locked under one lock acquisition to make
 * truncate atomic w.r.t. concurrent commit / write (R41 P3-1/P3-2).
 *
 * RC-3: the body is the three-phase composition run back-to-back
 * under the caller's single s->lock hold — sequence-equivalent to
 * the pre-RC-3 monolithic body (same operations, same order, same
 * locks held throughout). */
static stm_status stm_sync_write_extent_locked(stm_sync *s,
                                                  uint64_t dataset_id, uint64_t ino,
                                                  uint64_t off, const void *buf,
                                                  size_t len, bool netfree) {
    sync_write_reservation res;
    stm_status rs = sync_write_reserve_locked(s, dataset_id, off, len, netfree,
                                              &res);
    if (rs != STM_OK) return rs;

    stm_status es = sync_write_encrypt_store(s, dataset_id, ino, off, buf, &res);
    if (es != STM_OK) {
        sync_write_reserve_rollback(s, &res);
        return es;
    }

    return sync_write_index_commit_locked(s, dataset_id, ino, off,
                                             buf, len, &res);
}

/* Whether a key an unlocked write encrypted under may still be indexed:
 * the keyschema holds it CURRENT or RETIRED. Caller holds s->lock, which
 * stm_sync_keyschema_sweep also holds throughout, so a key alive here
 * stays alive past an index step in the same hold. */
static bool sync_write_key_alive_locked(stm_sync *s, uint64_t dataset_id,
                                        uint64_t key_id)
{
    stm_keyschema_state kst = STM_KS_STATE_INVALID;
    stm_status kls = stm_keyschema_lookup(s->keyschema, dataset_id, key_id,
                                          &kst, NULL, NULL, 0, NULL);
    return kls == STM_OK && (kst == STM_KS_STATE_CURRENT ||
                             kst == STM_KS_STATE_RETIRED);
}

stm_status stm_sync_write_extent(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                                    uint64_t off, const void *buf, size_t len) {
    if (!s || !buf) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (len == 0) return STM_EINVAL;
    if (len > STM_FS_RECORDSIZE_MAX) return STM_ERANGE;
    if ((len % STM_UB_SIZE) != 0) return STM_EINVAL;
    if ((off % STM_UB_SIZE) != 0) return STM_EINVAL;
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;

    /* RC-3: the three-phase write (docs/rc-design.md "RC-3"). s->lock
     * is held only for the reservation prologue and the index-commit
     * epilogue; the AEAD encrypt + per-replica device writes — the
     * measured bulk of the op — run unlocked, so concurrent writers
     * to distinct extents overlap there. Same-inode writers are
     * serialized ABOVE this layer (the fs EX inode pin; PARALLEL-3),
     * and the epilogue's single lock hold keeps the cold-overlap
     * bookend atomic against every other extent mutator, so per-op
     * semantics are unchanged from the locked body.
     *
     * The wedged/RO re-check at the epilogue: both flags are only SET
     * under s->lock, so a flag raised while Phase 2 runs unlocked is
     * caught before the index commit — the write refuses, the
     * reserves roll back, and the orphaned device bytes stay
     * unreferenced (their blocks are free again: the next write there has
     * a serial of its own). Strictly narrower than the pre-RC-3 window, where a
     * write already past its entry guard completed fully before a
     * blocked setter could land. */
    /* RC-3 key-liveness retry: the prologue resolves the dataset's
     * CURRENT key under s->lock, but stm_sync_keyschema_sweep can
     * rotate+prune that key while Phase 2 runs unlocked — the sweep's
     * zero-refs probe cannot see a not-yet-indexed write. Indexing a
     * record whose key was pruned would be silent data loss (the
     * durable wrapped key is gone), so the epilogue re-validates the
     * key under the SAME s->lock hold that indexes the record. The
     * sweep also runs entirely under s->lock, so there is no TOCTOU:
     * a key alive at the check is alive past the overwrite, and every
     * later sweep counts the indexed record as a live ref and skips.
     * On a pruned key the reservation rolls back and the WHOLE op
     * retries against the fresh CURRENT key — each attempt seals under
     * a serial of its own, so its nonce is fresh at the same paddrs
     * too. Exhaustion needs a full rotate+sweep
     * landing inside every attempt's unlocked window — reachable only
     * under a tight admin rekey storm plus heavy contention (the rc3
     * hammer manufactures exactly that) — and falls back to the
     * fully-locked body, which the sweep cannot interleave, so a
     * write NEVER surfaces a transient the caller must handle (the
     * RC-2 EBUSY-exhaustion -> serial-fallback precedent).
     *
     * Evict-dek is NOT in this class: it removes only the in-RAM DEK
     * slot (the keyschema entry + wrapped blob persist), so a
     * mid-flight write under an evicted key stays durable and
     * decryptable-on-reinstall. The liveness probe reads the
     * KEYSCHEMA, not the DEK map, so an evict does not fail the
     * write (the pre-RC-3 outcome); the epilogue's populate gate
     * separately keeps the plaintext out of the dcache.
     *
     * The locked compound path (stm_sync_write_extent_locked) needs
     * none of this: its caller's single s->lock span excludes the
     * sweep for the whole op — exactly the pre-RC-3 argument. */
    for (unsigned attempt = 0; attempt < 4u; attempt++) {
        sync_write_reservation res;

        pthread_mutex_lock(&s->lock);
        if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
        if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
        stm_status rs = sync_write_reserve_locked(s, dataset_id, off, len, false,
                                                  &res);
        pthread_mutex_unlock(&s->lock);
        if (rs != STM_OK) return rs;

        stm_status es = sync_write_encrypt_store(s, dataset_id, ino, off, buf, &res);
        if (es != STM_OK) {
            sync_write_reserve_rollback(s, &res);
            return es;
        }

#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (s->write_phase2_test_hook)
            s->write_phase2_test_hook(s->write_phase2_test_ctx);
#endif

        pthread_mutex_lock(&s->lock);
        if (s->wedged || s->read_only) {
            bool was_wedged = s->wedged;
            pthread_mutex_unlock(&s->lock);
            sync_write_reserve_rollback(s, &res);
            return was_wedged ? STM_EWEDGED : STM_EROFS;
        }
        if (!sync_write_key_alive_locked(s, dataset_id, res.enc_key_id)) {
            /* Pruned (or mid-prune) under us — retry fresh. Any other
             * lookup failure retries too (bounded); the next attempt's
             * resolve surfaces the real error. */
            pthread_mutex_unlock(&s->lock);
            sync_write_reserve_rollback(s, &res);
            continue;
        }
        stm_status rc = sync_write_index_commit_locked(s, dataset_id, ino, off,
                                                          buf, len, &res);
        pthread_mutex_unlock(&s->lock);
        return rc;
    }

    /* Retry exhaustion: the rotate+sweep cadence out-paced the bounded
     * lock-free attempts. Degrade to the pre-RC-3 single-lock span —
     * the sweep serializes behind it, so this op cannot collide again.
     * Progress over parallelism for one pathological op. */
    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    stm_status rc = stm_sync_write_extent_locked(s, dataset_id, ino,
                                                    off, buf, len, false);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

/* P7-11: read_extent core, lock-held variant. Caller MUST hold
 * s->lock AND have already passed the wedged guard (read is allowed
 * under read_only — only writes need RO-refusal). Caller MUST also
 * have validated args (ds/ino non-zero, off block-aligned, len > 0
 * — the public wrapper handles len==0 by short-circuiting to OK
 * before calling here). On entry *out_read is 0; on STM_OK success
 * *out_read receives `len`.
 *
 * stm_sync_truncate composes this with stm_sync_write_extent_locked
 * to read+re-encrypt the crossing extent's prefix without releasing
 * sync.lock — closes R41 P3-1/P3-2 atomicity gaps. */
/* P7-CAS-11: `count_for_promotion` gates the COLD-branch's
 * read_count bump. External (user-driven) reads pass true so the
 * promote-policy step's heuristic counts genuine accesses. Internal
 * reads (e.g. truncate's prefix re-encrypt at line 4961) pass false
 * because their target record is moments-from-being-dropped — the
 * bump would persist briefly in idx->dirty=true before the
 * subsequent overwrite drops the record, mis-attributing heuristic
 * state to a non-user-driven access. R62 P2-1. */

static bool sync_read_hit_enter(stm_sync *s, uint64_t dataset_id)
{
    return !s->read_hit_gate ||
           s->read_hit_gate(s->read_hit_gate_arg, dataset_id, true);
}

static void sync_read_hit_exit(stm_sync *s, uint64_t dataset_id)
{
    if (s->read_hit_gate)
        (void)s->read_hit_gate(s->read_hit_gate_arg, dataset_id, false);
}

void stm_sync_set_read_hit_gate(stm_sync *s, stm_sync_read_hit_gate gate,
                                void *arg)
{
    if (!s) return;
    s->read_hit_gate     = gate;
    s->read_hit_gate_arg = arg;
}

/* P7-CAS-14: resolve the effective `STM_PROP_PROMOTE_DECAY_WINDOW`
 * for `dataset_id` through the per-sync cache. Caller MUST hold
 * sync->lock. Returns the effective window in txgs; on any path that
 * doesn't yield a positive override (cache hit-with-zero,
 * dataset_idx == NULL, lookup STM_ENOENT, lookup value == 0) returns
 * the compile-time default `STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS`.
 *
 * Cache shape: a small fixed-cap array of (dataset_id, decay_window)
 * pairs stamped with the dataset_idx's `prop_mutation_gen` value at
 * fill time. Each call:
 *   1. Reads the current `prop_mutation_gen` (atomic, no lock).
 *   2. If it differs from `observed_prop_gen`, the cache is stale —
 *      clear it and stamp the new gen.
 *   3. Linear-scan the cache for `dataset_id`. On hit, return the
 *      cached window (folding 0 → compile-time default).
 *   4. On miss, call `stm_dataset_effective_property` (slow path).
 *      If room remains, insert the resolved value (including 0 —
 *      the cache stores the EFFECTIVE value, not the resolved-with-
 *      fallback value, so a future set_pool_default that changes 0
 *      to a positive override is detected via the gen counter
 *      bumping; without storing 0 we'd miss-cache and re-walk every
 *      time). Return resolved value with the 0 → default fold.
 *
 * Lock ordering note: `stm_dataset_effective_property` takes
 * dataset_idx->lock internally (walks the parent chain under the
 * mutex). `stm_dataset_index_property_mutation_gen` is a relaxed
 * atomic load with no lock acquisition — that's what makes the
 * gen-check fast path correct without contending on the dataset_idx
 * mutex. The sync->lock is held throughout; dataset.c never
 * re-enters sync, so the slow-path acquisition is leaf-safe. Same
 * direction as the pre-cache implementation. R65 P3-2.
 *
 * Race posture: the cache + bump are best-effort. A concurrent
 * mutation between the gen read and the cache lookup may yield a
 * stale window value for one read; the heuristic absorbs this
 * (R62 + R63 audits). UINT64_MAX wrap on the gen counter is
 * defined-and-harmless: the comparison is for equality, not
 * inequality. */
static uint64_t sync_resolve_promote_decay_window_cached(stm_sync *s,
                                                            uint64_t dataset_id)
{
    if (!s->dataset_idx) {
        return STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS;
    }

    /* RC-2: promote_cache no longer rides s->lock — the COLD promotion
     * heuristic runs on the lock-free read path, so the tiny array is
     * guarded by its own leaf mutex. The lock is NOT held across the
     * stm_dataset_effective_property slow path (which takes
     * dataset_idx->lock internally); the insert re-takes it and
     * re-verifies the gen so a stale resolve cannot overwrite a
     * post-invalidation cache. */
    uint64_t cur_gen =
            stm_dataset_index_property_mutation_gen(s->dataset_idx);

    pthread_mutex_lock(&s->promote_lock);
    if (cur_gen != s->promote_cache.observed_prop_gen) {
        s->promote_cache.observed_prop_gen = cur_gen;
        s->promote_cache.n_entries = 0;
    }

    /* Cache hit? */
    for (size_t i = 0; i < s->promote_cache.n_entries; i++) {
        if (s->promote_cache.entries[i].dataset_id == dataset_id) {
            uint64_t v = s->promote_cache.entries[i].decay_window;
            pthread_mutex_unlock(&s->promote_lock);
            return (v != 0u) ? v
                             : STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS;
        }
    }
    pthread_mutex_unlock(&s->promote_lock);

    /* Cache miss — slow path (no promote_lock held). */
    uint64_t v = 0;
    stm_status rc = stm_dataset_effective_property(
            s->dataset_idx, dataset_id,
            STM_PROP_PROMOTE_DECAY_WINDOW, &v);
    if (rc != STM_OK) {
        /* STM_ENOENT (dataset destroyed mid-read) and other failures
         * fold to the default. Don't cache — the dataset id may
         * never be valid again. */
        return STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS;
    }

    /* Insert into cache if room. Refuse-new-on-full: pools beyond the
     * cap see the slow path each time but remain correct. Skip the
     * insert when the gen moved during the slow path (a concurrent
     * property mutation — the resolved value may be stale) or when a
     * concurrent miss already inserted this dataset (first match wins;
     * a duplicate would be benign but wastes a slot). */
    pthread_mutex_lock(&s->promote_lock);
    if (cur_gen == s->promote_cache.observed_prop_gen) {
        bool present = false;
        for (size_t i = 0; i < s->promote_cache.n_entries; i++) {
            if (s->promote_cache.entries[i].dataset_id == dataset_id) {
                present = true;
                break;
            }
        }
        if (!present
            && s->promote_cache.n_entries < STM_SYNC_PROMOTE_CACHE_CAP) {
            size_t i = s->promote_cache.n_entries++;
            s->promote_cache.entries[i].dataset_id   = dataset_id;
            s->promote_cache.entries[i].decay_window = v;
        }
    }
    pthread_mutex_unlock(&s->promote_lock);

    return (v != 0u) ? v : STM_SYNC_PROMOTE_DECAY_WINDOW_DEFAULT_TXGS;
}

/* 9.7-impl-5b forward declaration. Definition below
 * stm_sync_read_extent_locked. */
static stm_status sync_decrypt_extent_record_locked(stm_sync *s,
                                                       const stm_extent_record *rec_in,
                                                       uint64_t off,
                                                       void *buf, size_t len,
                                                       size_t *out_read,
                                                       bool *rec_bad);

/* A failure that is the record's own: no replica gives its bytes on two
 * reads of each (sync_replicas_failed), its content entry is gone or does
 * not match it, or the key it names is missing (for this mount: one a
 * session-token mount unwraps may be missing to a keyfile mount). Not one
 * of the pool's metadata (an index or content-index node), a device error
 * that may clear, or a locked dataset. */
static stm_status sync_rec_bad(bool *rec_bad, stm_status e)
{
    if (rec_bad) *rec_bad = true;
    return e;
}

/* A reader that drops a run on the record's own failure (it passes
 * rec_bad) reads every replica twice before it calls one: a sector that
 * read badly once, or bytes a bus garbled once, cost no write. */
static unsigned sync_read_passes(const bool *rec_bad)
{
    return rec_bad ? 2u : 1u;
}

/* No replica of a record gave its bytes; what is said here is the last
 * pass's. dev_err is a device error that may clear or is the device's (no
 * memory, an interrupted call, EIO from a device that reads none of its
 * labels): it is the pool's. unreadable: a replica answered EIO on a
 * device that still reads (sync_eio_unreadable), or sits on a device the
 * pool no longer has. After the second pass that, like bytes failing
 * their check, is the record's own; a plain reader hears the EIO first. */
static stm_status sync_replicas_failed(bool *rec_bad, stm_status dev_err,
                                       bool unreadable, stm_status check_err)
{
    if (dev_err != STM_OK) return dev_err;
    stm_status e = unreadable ? STM_EIO : check_err;
    return rec_bad ? sync_rec_bad(rec_bad, e) : e;
}

/* Where the status of an unseal goes: that bytes failed their check is said of the
 * bytes, anything else is not. */
static void sync_unseal_failed(stm_status s, stm_status *check_err,
                               stm_status *dev_err)
{
    if (s == STM_EBADTAG || s == STM_ECORRUPT) *check_err = s;
    else if (*dev_err == STM_OK) *dev_err = s;
}

/* A replica that answered STM_EIO is unreadable, except on a classifying
 * reader's last pass from a device that answers no read: that failure is
 * the device's, so the pool's. */
static bool sync_eio_unreadable(const bool *rec_bad, bool last_pass,
                                stm_bdev *bd)
{
    return !rec_bad || !last_pass || stm_bdev_reads_a_label(bd);
}

/* #343 decrypted-extent cache helpers. Caller holds s->lock. */

/* What the nonce of a hot record's write is made of, and a digest of the rest that its tag
 * answers for. No two writes have one nonce, but a hit checks no tag, and a volume that
 * contradicts itself may say what it likes. */
static void dcache_key_hot(uint8_t out[STM_CAS_HASH_LEN], const stm_extent_record *r) {
    const le64 rest[5] = {
        stm_store_le64(r->origin_dataset_id), stm_store_le64(r->origin_ino),
        stm_store_le64(r->origin_off), stm_store_le64(r->key_id), stm_store_le64(r->len)
    };
    const le64 nonce[3] = { stm_store_le64(r->paddrs[0]), stm_store_le64(r->gen),
                            stm_store_le64(r->serial) };
    stm_blake3_hash h;
    stm_blake3(rest, sizeof rest, &h);
    memcpy(out, nonce, sizeof nonce);
    memcpy(out + sizeof nonce, h.bytes, STM_CAS_HASH_LEN - sizeof nonce);
}

/* Bucket for a (key, kind) pair. The first 16 bytes tell nearly all keys apart
 * (COLD: content_hash prefix; HOT: paddr0 || gen), so fold those and
 * Fibonacci-mix -- a paddr reused across generations differs only in bytes
 * [8..16), which the fold covers. */
static uint32_t dcache_bucket(const uint8_t key[STM_CAS_HASH_LEN],
                              uint8_t kind_tag) {
    uint64_t a, b;
    memcpy(&a, key, sizeof a);
    memcpy(&b, key + 8, sizeof b);
    uint64_t h = (a ^ (b * UINT64_C(0x9E3779B97F4A7C15)))
                 ^ ((uint64_t)kind_tag << 56);
    h *= UINT64_C(0x9E3779B97F4A7C15);
    return (uint32_t)(h >> 33) & (STM_DCACHE_HASH_BUCKETS - 1u);
}

/* Link a fully-initialized entry at its bucket head; dcache_wlock held.
 * The release store on the head IS the publish: every prior field write
 * (key / kind / len / the plaintext bytes) happens-before any reader's
 * acquire load of the head -- the spec's init-then-link discipline
 * (LinkedImpliesInit / NoTornEntry; buggy cfg link_before_init). */
static void dcache_hash_link(stm_sync *s, struct sync_dcache_entry *e) {
    uint32_t b = dcache_bucket(e->key, e->kind_tag);
    atomic_store_explicit(&e->hnext,
                          atomic_load_explicit(&s->dcache_hash[b],
                                               memory_order_relaxed),
                          memory_order_relaxed);
    atomic_store_explicit(&s->dcache_hash[b], e, memory_order_release);
}

/* Unlink an entry from its bucket; dcache_wlock held. The victim's own
 * hnext is left INTACT: a pinned reader already AT the victim keeps a
 * valid path to the rest of the chain (below dcache_ebr.tla's atomic-
 * lookup abstraction; recorded there as an implementation obligation).
 * Unlink MUST precede retire (LinkedNeverReclaimed; buggy cfg
 * retire_still_linked). Chain loads are relaxed -- only wlock holders
 * mutate the chains; the stores are release for the reader pairing. */
static void dcache_hash_unlink(stm_sync *s, struct sync_dcache_entry *e) {
    uint32_t b = dcache_bucket(e->key, e->kind_tag);
    struct sync_dcache_entry *cur =
        atomic_load_explicit(&s->dcache_hash[b], memory_order_relaxed);
    if (cur == e) {
        atomic_store_explicit(&s->dcache_hash[b],
                              atomic_load_explicit(&e->hnext,
                                                   memory_order_relaxed),
                              memory_order_release);
        return;
    }
    while (cur) {
        struct sync_dcache_entry *nx =
            atomic_load_explicit(&cur->hnext, memory_order_relaxed);
        if (nx == e) {
            atomic_store_explicit(&cur->hnext,
                                  atomic_load_explicit(&e->hnext,
                                                       memory_order_relaxed),
                                  memory_order_release);
            return;
        }
        cur = nx;
    }
    /* defensive: not linked == nothing to do */
}

/* EBR destructor for a retired entry: scrub the key material-bearing
 * plaintext (secret hygiene), then free. Runs inside stm_ebr_try_advance
 * once no epoch pin that could have observed the entry remains
 * (dcache_ebr.tla::NoUseAfterReclaim; buggy cfg evict_frees_pinned is
 * the immediate-free counterexample this ordering closes). */
static void dcache_entry_destroy(void *p) {
    struct sync_dcache_entry *e = p;
    size_t total = sizeof *e + e->len;
    stm_ct_memzero(e, total);
    free(e);
}

/* Free what was unlinked before this call: what is retired in one epoch goes
 * with the third advance from there. A reader that is pinned meanwhile, or
 * another thread that is freeing, holds some back, for a later call to free.
 * Not under dcache_wlock. */
static void dcache_reclaim(void) {
    for (int i = 0; i < 3; i++) (void)stm_ebr_try_advance();
}

/* Put `e` into the heap at the free slot `i`, or where it belongs above or
 * below that; dcache_wlock held. */
static void dcache_slot_put(stm_sync *s, size_t i, struct sync_dcache_entry *e) {
    struct sync_dcache_entry **h = s->dcache_slots;
    while (i > 0 && h[(i - 1u) / 2u]->slot_tick > e->slot_tick) {
        h[i] = h[(i - 1u) / 2u];
        h[i]->slot = i;
        i = (i - 1u) / 2u;
    }
    for (;;) {
        size_t c = 2u * i + 1u;
        if (c + 1u < s->dcache_count && h[c + 1u]->slot_tick < h[c]->slot_tick) c++;
        if (c >= s->dcache_count || h[c]->slot_tick >= e->slot_tick) break;
        h[i] = h[c];
        h[i]->slot = i;
        i = c;
    }
    h[i] = e;
    e->slot = i;
}

/* The entry used longest ago; dcache_wlock held, one entry at least. A hit
 * moves an entry's lru_tick and not its place, so the top is the oldest of
 * all where its two ticks agree, and else goes down to where it belongs now.
 * (Two hits at once may store their ticks in the other order, and slot_tick
 * is then ahead by that much: as good an age as the other.) Hits that go on
 * meanwhile do not keep us here: there are no more steps than entries. */
static struct sync_dcache_entry *dcache_oldest_locked(stm_sync *s) {
    for (size_t left = s->dcache_count; left > 0; left--) {
        struct sync_dcache_entry *e = s->dcache_slots[0];
        const uint64_t t = atomic_load_explicit(&e->lru_tick,
                                                memory_order_relaxed);
        if (t <= e->slot_tick) break;
        e->slot_tick = t;
        dcache_slot_put(s, 0, e);
    }
    return s->dcache_slots[0];
}

/* Unlink + retire a linked entry; dcache_wlock held. The caller calls
 * dcache_reclaim behind the lock. */
static void dcache_evict_locked(stm_sync *s, struct sync_dcache_entry *victim) {
    dcache_hash_unlink(s, victim);
    atomic_fetch_sub_explicit(&s->dcache_bytes, victim->len,
                              memory_order_relaxed);
    struct sync_dcache_entry *last = s->dcache_slots[--s->dcache_count];
    if (last != victim) dcache_slot_put(s, victim->slot, last);
    if (stm_ebr_retire(victim, dcache_entry_destroy) != STM_OK) {
        /* Retire-record OOM (~32 bytes): leak the entry rather than free
         * under a possibly-pinned reader (the engine's posture). Already
         * unlinked, so it can never be observed again. */
    }
}

/* Unlink + retire every linked entry matching (key, kind_tag);
 * dcache_wlock held. The kill arm of the RC-6 commit-or-kill publish
 * (formerly the RC-3 self-remove repair, which ran as its own lock
 * hold and left the [insert, self-remove] span probe-visible -- the
 * audit-F1 residual RC-6 closes). */
static void dcache_remove_key_locked(stm_sync *s,
                                       const uint8_t key[STM_CAS_HASH_LEN],
                                       uint8_t kind_tag) {
    struct sync_dcache_entry *e =
        atomic_load_explicit(&s->dcache_hash[dcache_bucket(key, kind_tag)],
                             memory_order_relaxed);
    while (e != NULL) {
        struct sync_dcache_entry *next =
            atomic_load_explicit(&e->hnext, memory_order_relaxed);
        if (e->kind_tag == kind_tag
                && memcmp(e->key, key, STM_CAS_HASH_LEN) == 0)
            dcache_evict_locked(s, e);
        e = next;
    }
}

/* RC-1 lock-free lookup. CONTRACT: the caller holds an active
 * stm_ebr_enter pin on the current thread (enter-at-outermost per
 * ebr.h; the RC-2 read path pins once across the extent lookup and this
 * probe). Copies plaintext[slice_off .. slice_off+slice_len) into `out`
 * and returns true on a hit. The copy runs under the caller's pin: an
 * entry reachable from a chain cannot be reclaimed until every covering
 * pin exits, so the bytes under the memcpy are stable even against a
 * concurrent evict/drain of the same entry.
 *
 * Memory orders (RC-1 audit F1): the acquire loads below pair with the
 * writers' release publishes for ENTRY-FIELD visibility only. The
 * pin-before-observe StoreLoad edge -- without which can_advance() could
 * miss this reader's pin and reclaim under the copy (STLR->LDAPR is
 * unordered on FEAT_LRCPC arm64) -- is provided by stm_ebr_enter's
 * trailing seq_cst fence, NOT by these loads. Do not weaken enter. */
static bool dcache_lookup_copy(stm_sync *s,
                               const uint8_t key[STM_CAS_HASH_LEN],
                               uint8_t kind_tag, size_t len,
                               size_t slice_off, size_t slice_len,
                               uint8_t *out) {
    uint32_t b = dcache_bucket(key, kind_tag);
    for (struct sync_dcache_entry *e =
             atomic_load_explicit(&s->dcache_hash[b], memory_order_acquire);
         e != NULL;
         e = atomic_load_explicit(&e->hnext, memory_order_acquire)) {
        /* RC-6: a provisional entry is not servable -- skip it (the
         * dedup arm guarantees at most one entry per (key, kind), so
         * continuing the walk cannot find a visible twin; `continue`
         * is chosen over an early miss for robustness, not reach).
         * Acquire pairs with the publish's release flip -- the policy
         * edge; a stale-clear read is a spurious MISS (refetch),
         * fail-safe by construction. */
        if (!atomic_load_explicit(&e->visible, memory_order_acquire))
            continue;
        if (e->kind_tag == kind_tag && e->len == len
                && memcmp(e->key, key, STM_CAS_HASH_LEN) == 0) {
            if (slice_off > len || slice_len > len - slice_off)
                return false;                  /* defensive; treat as miss */
            memcpy(out, e->plaintext + slice_off, slice_len);
            atomic_store_explicit(&e->lru_tick,
                atomic_fetch_add_explicit(&s->dcache_tick, 1,
                                          memory_order_relaxed) + 1,
                memory_order_relaxed);
            return true;
        }
    }
    return false;
}

/* RC-6 (#35): `visible_at_birth` selects the visibility policy. TRUE =
 * the caller's context makes the entry legitimately servable at link
 * time (the write-populate epilogue holds s->lock, which the WHOLE
 * evict also holds, so its pre-gate is atomic with this insert; COLD
 * decrypts under the pool-wide metadata_key with no DEK-map
 * dependency; the test shim has no slot to validate). FALSE = the
 * unlocked read-fetch populate: the entry links probe-INVISIBLE and is
 * committed-or-killed by dcache_publish_hot_gated. */
static void dcache_insert(stm_sync *s,
                           const uint8_t key[STM_CAS_HASH_LEN],
                           uint8_t kind_tag,
                           const uint8_t *plaintext, size_t len,
                           bool visible_at_birth) {
    /* Never cache an extent that alone exceeds the budget; the byte cap
     * also bounds the per-sync RAM the cache can pin. */
    if (len == 0 || len > STM_DCACHE_BYTES_MAX) return;

    pthread_mutex_lock(&s->dcache_wlock);

    /* Dedup: at RC-2 two readers can miss the same key concurrently and
     * both arrive here post-decrypt; the loser drops its copy (entries
     * are immutable and a key names exactly one plaintext -- the nonce
     * argument at the top of this block -- so the copies are
     * byte-identical and keeping either is correct). RC-6: the scan
     * matches regardless of visibility -- dropping a visible-at-birth
     * copy against a provisional twin at worst loses a populate (the
     * twin's own key-addressed publish flips or kills it; best-effort
     * cache, never a wrong visibility), and dropping a provisional
     * copy against a visible twin leaves the caller's publish to
     * re-gate that twin (idempotent flip / fail-closed kill). */
    {
        uint32_t b = dcache_bucket(key, kind_tag);
        for (struct sync_dcache_entry *e =
                 atomic_load_explicit(&s->dcache_hash[b],
                                      memory_order_relaxed);
             e != NULL;
             e = atomic_load_explicit(&e->hnext, memory_order_relaxed)) {
            if (e->kind_tag == kind_tag && e->len == len
                    && memcmp(e->key, key, STM_CAS_HASH_LEN) == 0) {
                pthread_mutex_unlock(&s->dcache_wlock);
                return;
            }
        }
    }

    /* No slot left or over budget: let the one go that was used longest ago,
     * until it fits. Each pass takes one entry and its bytes; with none left
     * there is room for any len that is let in above. */
    bool let_go = false;
    while (s->dcache_count == STM_DCACHE_ENTRIES
           || atomic_load_explicit(&s->dcache_bytes, memory_order_relaxed)
                  > STM_DCACHE_BYTES_MAX - len) {
        dcache_evict_locked(s, dcache_oldest_locked(s));
        let_go = true;
    }

    struct sync_dcache_entry *e = malloc(sizeof *e + len);
    if (!e) {                                  /* best-effort: skip on OOM */
        pthread_mutex_unlock(&s->dcache_wlock);
        if (let_go) dcache_reclaim();
        return;
    }
    memcpy(e->key, key, STM_CAS_HASH_LEN);
    e->kind_tag = kind_tag;
    atomic_init(&e->visible, visible_at_birth ? 1 : 0);
    e->len      = len;
    e->slot_tick = atomic_fetch_add_explicit(&s->dcache_tick, 1,
                                             memory_order_relaxed) + 1;
    atomic_init(&e->lru_tick, e->slot_tick);
    atomic_init(&e->hnext, NULL);
    memcpy(e->plaintext, plaintext, len);
    dcache_slot_put(s, s->dcache_count++, e);
    /* Everything initialized -- NOW link (the release publish). */
    dcache_hash_link(s, e);
    atomic_fetch_add_explicit(&s->dcache_bytes, len, memory_order_relaxed);
    pthread_mutex_unlock(&s->dcache_wlock);

    /* Non-blocking; takes no stratum locks. */
    if (let_go) dcache_reclaim();
    else        (void)stm_ebr_try_advance();
}

/* RC-6 (#35): commit-or-kill a provisional HOT populate -- the exact-
 * denial close of the RC-3 audit-F1 residual. Under ONE dcache_wlock
 * hold: re-check (dataset_id, key_id) liveness in the DEK map, then
 * either flip the (key, HOT) entry probe-visible (alive) or unlink +
 * retire it (dead). Key-addressed, not pointer-addressed: re-resolving
 * under the wlock dodges the entry-lifetime problem (an entry
 * evicted/drained in the window simply is not found -- fail-closed),
 * and a same-key twin left by the dedup arm is byte-identical (the
 * nonce-identity argument), so flipping whichever entry currently
 * carries the key is equivalent.
 *
 * THE LIVENESS RE-CHECK MUST RUN UNDER THIS wlock HOLD (the
 * stale_publish buggy cfg is the executable counterexample of the
 * split design): a flip ordered after stm_sync_evict_dek's drain
 * (wlock order) observes the slot removal that preceded that drain in
 * the evictor's program order (mutex happens-before) and takes the
 * kill arm; a flip ordered before the drain -- including one whose
 * lock-free map read was STALE-alive in the dek_remove..drain window
 * (no happens-before edge exists there) -- is wiped by the drain
 * before evict returns. Every N-party interleave lands in one of
 * those two buckets (specs/dcache_provisional.tla NoVisiblePostEvict).
 *
 * `ebr` follows the sync_dek_slot_alive contract (a SHORT own pin for
 * lock-free callers; NULL for locked-context callers, whose held
 * s->lock excludes the evict entirely). Pinning under dcache_wlock is
 * safe: EBR enter/exit is non-blocking, and the synchronous waits on an
 * epoch grace (the bootstrap pool's early reuse; stm_ebr_settle, whose
 * callers hold no lock that a pinned reader wants) give up at a
 * deadline, so no wait cycle through a pin can hold. The flip is a
 * release store, pairing with the probe's acquire load (the policy
 * edge; a stale-clear read there is a spurious miss, fail-safe). */
static void dcache_publish_hot_gated(stm_sync *s, stm_ebr_thread *ebr,
                                     const uint8_t key[STM_CAS_HASH_LEN],
                                     uint64_t dataset_id, uint64_t key_id) {
    pthread_mutex_lock(&s->dcache_wlock);
    bool alive = sync_dek_slot_alive(s, ebr, dataset_id, key_id);
    if (alive) {
        uint32_t b = dcache_bucket(key, STM_EXTENT_KIND_HOT);
        for (struct sync_dcache_entry *e =
                 atomic_load_explicit(&s->dcache_hash[b],
                                      memory_order_relaxed);
             e != NULL;
             e = atomic_load_explicit(&e->hnext, memory_order_relaxed)) {
            if (e->kind_tag == STM_EXTENT_KIND_HOT
                    && memcmp(e->key, key, STM_CAS_HASH_LEN) == 0) {
                atomic_store_explicit(&e->visible, 1,
                                      memory_order_release);
                break;               /* dedup: at most one entry per key */
            }
        }
    } else {
        dcache_remove_key_locked(s, key, STM_EXTENT_KIND_HOT);
    }
    pthread_mutex_unlock(&s->dcache_wlock);
    if (!alive) dcache_reclaim();
}

/* Unlink and retire every entry. The caller sees to the freeing, behind its
 * locks: it can be 128 MiB to wipe. */
static void dcache_drain(stm_sync *s) {
    pthread_mutex_lock(&s->dcache_wlock);
    /* Unlink EVERYTHING first (clear the bucket heads), then retire --
     * never the reverse (LinkedNeverReclaimed): a reader arriving after
     * these stores finds empty buckets (the evict-dek fail-closed
     * contract, CF-5a F1), and no entry still reachable from a bucket
     * can ever be reclaimed. Pinned in-flight walkers keep their chain
     * view; the EBR grace covers them until they exit. */
    for (size_t b = 0; b < STM_DCACHE_HASH_BUCKETS; b++)
        atomic_store_explicit(&s->dcache_hash[b], NULL, memory_order_release);
    while (s->dcache_count > 0) {
        struct sync_dcache_entry *e = s->dcache_slots[--s->dcache_count];
        if (stm_ebr_retire(e, dcache_entry_destroy) != STM_OK) {
            /* leak -- safer than freeing under a pinned reader */
        }
    }
    atomic_store_explicit(&s->dcache_bytes, 0, memory_order_relaxed);
    pthread_mutex_unlock(&s->dcache_wlock);
}

static void dcache_account(stm_sync *s, bool hit) {
    /* The counters are always-on (cheap, and read by stm_sync_dcache_stats);
     * the periodic stderr line is a dev convenience compiled out by default
     * so it never spews on the production read path. Build with
     * -DSTM_DCACHE_STATS to watch the hit rate live. */
    if (hit)
        atomic_fetch_add_explicit(&s->dcache_hits, 1, memory_order_relaxed);
    else
        atomic_fetch_add_explicit(&s->dcache_misses, 1, memory_order_relaxed);
#ifdef STM_DCACHE_STATS
    uint64_t total =
        atomic_load_explicit(&s->dcache_hits, memory_order_relaxed)
        + atomic_load_explicit(&s->dcache_misses, memory_order_relaxed);
    if ((total % STM_DCACHE_LOG_EVERY) == 0) {
        fprintf(stderr,
                "STRATUM-DCACHE: hits=%llu misses=%llu cached_bytes=%zu\n",
                (unsigned long long)atomic_load_explicit(
                    &s->dcache_hits, memory_order_relaxed),
                (unsigned long long)atomic_load_explicit(
                    &s->dcache_misses, memory_order_relaxed),
                atomic_load_explicit(&s->dcache_bytes,
                                     memory_order_relaxed));
    }
#endif
}

/* The bytes of [off, off + len) a hole holds: up to `next`, the start of
 * the extent after it (UINT64_MAX when none), so a read that starts in a
 * hole never answers zeros over that extent's bytes. A next at or before
 * off is a lookup that broke its contract: STM_ECORRUPT, not zeros. */
static stm_status sync_hole_span(uint64_t off, size_t len, uint64_t next,
                                 size_t *out)
{
    if (next <= off) return STM_ECORRUPT;
    uint64_t gap = next - off;
    *out = gap < (uint64_t)len ? (size_t)gap : len;
    return STM_OK;
}

static stm_status stm_sync_read_extent_locked(stm_sync *s,
                                                 uint64_t dataset_id, uint64_t ino,
                                                 uint64_t off, void *buf,
                                                 size_t len, size_t *out_read,
                                                 bool count_for_promotion,
                                                 bool *rec_bad) {
    stm_extent_record rec;
    uint64_t hole_end = UINT64_MAX;
    stm_status ls = stm_extent_lookup_or_next(s->extent_idx, dataset_id, ino,
                                              off, &rec, &hole_end);
    if (ls == STM_ENOENT) {
        /* A hole: zeros up to the next extent. */
        size_t zn = 0;
        stm_status zs = sync_hole_span(off, len, hole_end, &zn);
        if (zs != STM_OK) return zs;
        memset(buf, 0, zn);
        *out_read = zn;
        return STM_OK;
    }
    if (ls != STM_OK) return ls;

    /* SWISS-4r-7: support partial-extent reads. The prior MVP
     * required reads to start exactly at the extent's offset AND
     * fit within rec.len; that's why a 500 KB write followed by an
     * 8 KB read at offset 8192 returned STM_EINVAL despite the
     * server-side data being intact. POSIX read(2) doesn't have an
     * extent-alignment contract — callers ask for [off, off+len)
     * and the FS satisfies what's reachable. The 9P client + TUI
     * both rely on per-iounit reads (8 KiB stratum-fs default), so
     * any production read path immediately hits this boundary as
     * soon as a single extent is bigger than iounit.
     *
     * Implementation: extent at rec.off with length rec.len covers
     * the byte range [rec.off, rec.off + rec.len). The caller's
     * requested range [off, off + len) overlaps this extent at
     * slice_off = off - rec.off (within [0, rec.len)). We decrypt
     * the FULL extent into a temp buffer (AEAD verifies the whole
     * ciphertext) and memcpy the slice. *out_read = min(len,
     * rec.len - slice_off). The caller (stm_fs_read) loops on
     * partial returns to satisfy the full request from successive
     * extents.
     *
     * Performance note: decrypting a 500 KB extent for an 8 KB
     * read is 60× wasted work. SWISS-4q's writeback-aggregation
     * layer + a per-extent decrypt cache would address this; for
     * now the simplest-correct path is what users observe vs. the
     * EINVAL bug they hit at every backend op above iounit size.
     *
     * 9.7-impl-5b factoring: the slice arithmetic + AEAD decrypt
     * paths below moved to sync_decrypt_extent_record_locked so the
     * snap-view read variant can reuse them verbatim. The
     * count_for_promotion bump stays HERE because it queries the
     * LIVE extent_idx for the LIVE (ds, ino, off) — meaningless on
     * a frozen snap-view read. */
    stm_status ds = sync_decrypt_extent_record_locked(s, &rec, off,
                                                        buf, len, out_read,
                                                        rec_bad);
    if (ds != STM_OK) return ds;

    /* P7-CAS-11: bump the per-COLD-extent read-frequency counter
     * after every successful decrypt. Best-effort + race-tolerant:
     * a concurrent overwrite/migrate that removed the record
     * between lookup and bump returns STM_OK no-op (no record at
     * (ds, ino, off) anymore). The bump's failure modes are
     * cosmetic — the policy step downgrades to "less accurate"
     * decisions, not to corruption. R62 P2-1: gated by
     * `count_for_promotion` so internal callers (truncate's
     * prefix re-encrypt) don't dirty heuristic state for a
     * record they're about to drop.
     *
     * P7-CAS-12: the decay window is the dataset's effective
     * STM_PROP_PROMOTE_DECAY_WINDOW (in txgs) — value 0 falls back
     * to the compile-time default 1024.
     *
     * P7-CAS-14: the lookup goes through the per-sync property
     * cache (`sync_resolve_promote_decay_window_cached`) — this
     * avoids the dataset_idx parent-chain walk on every COLD
     * read for hot-COLD-read workloads. The cache is invalidated
     * en masse when the dataset_idx's `prop_mutation_gen`
     * advances (set_property / clear_property / set_pool_default
     * / move bump it). A failed lookup falls back to the default
     * per the heuristic-best-effort posture. */
    if (count_for_promotion && rec.kind == STM_EXTENT_KIND_COLD
            && *out_read > 0) {
        uint64_t decay_window =
                sync_resolve_promote_decay_window_cached(s, dataset_id);
        if (sync_read_hit_enter(s, dataset_id)) {
            (void)stm_extent_record_promote_read_hit(
                    s->extent_idx, dataset_id, ino, off,
                    s->current_gen, decay_window);
            sync_read_hit_exit(s, dataset_id);
        }
    }

    return STM_OK;
}

/* RC-2 slice math, factored from the pre-RC decrypt helper verbatim.
 * Maps the caller's [off, off+len) request onto the extent record:
 *   STM_EINVAL  — off below the record (lookup invariant violation);
 *   STM_OK + *out_slice_len == 0 — past this extent (POSIX-EOF for
 *   the segment; the caller returns *out_read = 0);
 *   STM_OK + *out_slice_len > 0 — the [slice_off, slice_off+slice_len)
 *   window of the record's plaintext. */
static stm_status sync_slice_bounds(const stm_extent_record *rec,
                                       uint64_t off, size_t len,
                                       uint64_t *out_slice_off,
                                       size_t *out_slice_len) {
    if (off < rec->off) return STM_EINVAL;
    uint64_t slice_off = off - rec->off;
    if (slice_off >= rec->len) {
        *out_slice_off = 0;
        *out_slice_len = 0;
        return STM_OK;
    }
    *out_slice_off = slice_off;
    *out_slice_len = (len < (size_t)(rec->len - slice_off))
                          ? len
                          : (size_t)(rec->len - slice_off);
    return STM_OK;
}

/* RC-2: pure dcache probe against the record's cache arm (COLD =
 * content-hash key, HOT = (paddrs[0], gen, serial) nonce-identity key).
 * MUST be called under the caller's EBR pin — the copy-under-pin
 * contract (RC-I1); no pin management inside (nesting is forbidden).
 * Returns true on a hit with buf filled; the caller accounts. */
/* A clone's COLD record carries the dataset that first wrote it as its
 * origin. When that is a locked dataset, the bytes are its user's, though
 * the CAS opens them with the pool's key (a pool written before clones of
 * sealed datasets were refused may hold such a clone): refused. `held`:
 * the caller holds s->lock or an EBR pin; else it holds no pin. */
static bool sync_cold_origin_locked(stm_sync *s, const stm_extent_record *rec,
                                    bool held)
{
    if (rec->kind != STM_EXTENT_KIND_COLD) return false;
    if (rec->origin_dataset_id == rec->dataset_id) return false;
    if (held) return sync_dek_map_locked(dek_map_load(s), rec->origin_dataset_id);
    return stm_sync_dataset_locked(s, rec->origin_dataset_id);
}

static bool sync_dcache_probe_pinned(stm_sync *s,
                                        const stm_extent_record *rec,
                                        uint64_t slice_off, size_t slice_len,
                                        void *buf) {
    if (rec->kind == STM_EXTENT_KIND_COLD) {
        if (sync_cold_origin_locked(s, rec, true)) return false;
        return dcache_lookup_copy(s, rec->content_hash,
                                    STM_EXTENT_KIND_COLD, rec->len,
                                    slice_off, slice_len, buf);
    }
    uint8_t hkey[STM_CAS_HASH_LEN];
    dcache_key_hot(hkey, rec);
    return dcache_lookup_copy(s, hkey, STM_EXTENT_KIND_HOT,
                                rec->len, slice_off, slice_len, buf);
}

/* 9.7-impl-5b refactor, RC-2 shape — fetch + decrypt a single extent
 * record's [slice_off, slice_off+slice_len) window on a dcache MISS.
 * `rec` may originate from the live tree OR a frozen snap tree; the
 * decrypt path doesn't care — every cipher input lives in `rec`,
 * `s->cas_idx`, `s->pool`, `s->metadata_key`, and the DEK map.
 *
 * Context dispatch (`ebr`):
 *   NULL     — the caller holds s->lock (the pre-RC contract: truncate /
 *              migrate / snap-read / send compounds). The HOT DEK
 *              resolve is the borrowed sync_dek_find walk (safe under
 *              s->lock — see dek_map_load).
 *   non-NULL — the RC-2 lock-free read path: the caller holds NO lock
 *              and NO pin (a pin must never span the blocking bdev
 *              read below). The HOT DEK resolve takes its own SHORT
 *              pin around sync_dek_lookup_copy_pinned.
 * Everything else — CAS lookup (self-locked cas_lock), bdev read
 * (self-locked d->lock), AEAD decrypt (thread-local buffers), dcache
 * insert (dcache_wlock) — is context-independent.
 *
 * The COLD promote-read-hit bump stays in the live callers — it
 * queries `s->extent_idx` for the LIVE `(dataset_id, ino, off)`,
 * which is meaningless for snap-view reads. */
static stm_status sync_extent_fetch_decrypt(stm_sync *s,
                                               stm_ebr_thread *ebr,
                                               const stm_extent_record *rec_in,
                                               uint64_t slice_off,
                                               size_t slice_len,
                                               void *buf,
                                               size_t *out_read,
                                               bool *rec_bad) {
    stm_extent_record rec = *rec_in;

#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (ebr && s->read_prefetch_test_hook)
        s->read_prefetch_test_hook(s->read_prefetch_test_ctx);
#endif

    /* P7-CAS-2: COLD-extent read. Resolve content_hash → CAS index
     * entry → AEAD-decrypt one of the replicas under stm_ad_cas
     * (binds to pool_uuid + content_hash). Mirrors the HOT path
     * shape but with metadata_key (CAS uses pool-wide key per
     * ARCH §7.6.3 for cross-dataset shareability) and the CAS AD. */
    if (rec.kind == STM_EXTENT_KIND_COLD) {
        if (sync_cold_origin_locked(s, &rec, ebr == NULL)) return STM_ELOCKED;
        if (!s->cas_idx) return STM_ECORRUPT;
        stm_cas_record cas_rec;
        stm_status cs = stm_cas_lookup(s->cas_idx, rec.content_hash, &cas_rec);
        if (cs == STM_ENOENT)                             /* dangling */
            return sync_rec_bad(rec_bad, STM_ECORRUPT);
        if (cs != STM_OK)     return cs;
        if (cas_rec.length != rec.len)
            return sync_rec_bad(rec_bad, STM_ECORRUPT);
        if (cas_rec.n_replicas < 1
            || cas_rec.n_replicas > STM_CAS_MAX_REPLICAS)
            return sync_rec_bad(rec_bad, STM_ECORRUPT);

        const size_t ctag_len = stm_aead_tag_len(s->cipher);
        if (ctag_len == 0) return STM_EINVAL;
        size_t ctotal = rec.len + ctag_len;

        void *ccbuf = malloc(ctotal);
        if (!ccbuf) return STM_ENOMEM;
        void *cpbuf = malloc(rec.len);
        if (!cpbuf) { free(ccbuf); return STM_ENOMEM; }

        /* CAS AD: same shape as the encrypt path. Pack to 56 bytes. */
        stm_ad_cas cad;
        memset(&cad, 0, sizeof cad);
        cad.magic        = STM_AD_MAGIC_CAS;
        cad.version      = STM_AD_VERSION_CAS;
        cad.pool_uuid[0] = s->pool_uuid[0];
        cad.pool_uuid[1] = s->pool_uuid[1];
        memcpy(cad.content_hash, rec.content_hash, STM_CAS_HASH_LEN);
        uint8_t cad_packed[STM_AD_CAS_PACKED_LEN];
        stm_ad_cas_pack(&cad, cad_packed);

        /* CAS nonce: paddrs[0] || gen || pool_uuid (LE), same shape
         * as the encrypt path. */
        uint8_t cnonce[STM_AEAD_NONCE_LEN];
        {
            le64 p_le  = stm_store_le64(cas_rec.paddrs[0]);
            le64 g_le  = stm_store_le64(cas_rec.gen);
            le64 u0_le = stm_store_le64(s->pool_uuid[0]);
            le64 u1_le = stm_store_le64(s->pool_uuid[1]);
            memcpy(cnonce +  0, p_le.v,  8);
            memcpy(cnonce +  8, g_le.v,  8);
            memcpy(cnonce + 16, u0_le.v, 8);
            memcpy(cnonce + 24, u1_le.v, 8);
        }

        /* The bytes fail their check only when every replica read was
         * checked and failed: one the device did not answer may be good.
         * k runs over the replicas once per pass; each pass starts clean. */
        stm_status clast_err = STM_EBADTAG, cdev_err = STM_OK;
        bool decrypted = false, cunread = false;
        const unsigned cn = (unsigned)cas_rec.n_replicas
                            * sync_read_passes(rec_bad);
        for (unsigned k = 0; k < cn && !decrypted; k++) {
            uint8_t i = (uint8_t)(k % cas_rec.n_replicas);
            if (i == 0u) {
                clast_err = STM_EBADTAG;
                cdev_err = STM_OK;
                cunread = false;
            }
            uint16_t dev = stm_paddr_device(cas_rec.paddrs[i]);
            stm_bdev *bd = stm_pool_device_bdev(s->pool, dev);
            if (!bd) {
                cunread = true;
                continue;
            }
            uint64_t byte_off = stm_paddr_offset(cas_rec.paddrs[i])
                                  * (uint64_t)STM_UB_SIZE;
            stm_status rs = stm_bdev_read(bd, byte_off, ccbuf, ctotal);
            if (rs != STM_OK) {
                if (rs == STM_EIO &&
                    sync_eio_unreadable(rec_bad, k >= cn - cas_rec.n_replicas,
                                        bd))
                    cunread = true;
                else if (cdev_err == STM_OK) cdev_err = rs;
                continue;
            }

            size_t pt_out = 0;
            stm_status ds = stm_unseal(s->cipher, s->metadata_key, cnonce,
                                       cad_packed, STM_AD_CAS_PACKED_LEN,
                                       ccbuf, ctotal, cpbuf, &pt_out);
            if (ds == STM_OK) {
                /* R50 P3-2 defense-in-depth: stm_unseal's
                 * post-condition guarantees pt_out == ct_total -
                 * tag_len = rec.len, but assert it explicitly so a
                 * future AEAD primitive change can't silently feed
                 * a short plaintext into the memcpy below. Mirror
                 * of stm_extent_decrypt's internal length check. */
                if (pt_out != rec.len) {
                    clast_err = STM_ECORRUPT;
                    continue;
                }
                decrypted = true;
                break;
            }
            sync_unseal_failed(ds, &clast_err, &cdev_err);
        }
        free(ccbuf);
        if (!decrypted) {
            stm_ct_memzero(cpbuf, rec.len);
            free(cpbuf);
            return sync_replicas_failed(rec_bad, cdev_err, cunread, clast_err);
        }
        memcpy(buf, (uint8_t *)cpbuf + slice_off, slice_len);
        /* Visible at birth: COLD decrypts under the pool-wide
         * metadata_key -- no DEK-map dependency (the RC-3 argument). */
        dcache_insert(s, rec.content_hash, STM_EXTENT_KIND_COLD, cpbuf,
                      rec.len, /*visible_at_birth=*/true);
        dcache_account(s, false);
        stm_ct_memzero(cpbuf, rec.len);
        free(cpbuf);

        *out_read = slice_len;
        return STM_OK;
    }

    if (rec.n_replicas < 1 || rec.n_replicas > STM_EXTENT_MAX_REPLICAS)
        return sync_rec_bad(rec_bad, STM_ECORRUPT);

    /* P7-10: resolve the DEK by the extent's stamped key_id (NOT
     * the dataset's CURRENT — old extents written before a rotation
     * decrypt under their original RETIRED key_id). STM_ENOENT here
     * means the keyschema entry was pruned while a live extent still
     * referenced it; this is a corruption signal because
     * stm_sync_keyschema_sweep refuses to prune keys with extent
     * refs. Surface as STM_ECORRUPT to the caller.
     *
     * 9.7-impl-6f: use rec.origin_dataset_id (= the dataset that
     * WROTE the extent) instead of rec.dataset_id (= the live caller
     * — clone_id for a clone read of a shared extent, otherwise the
     * writer's id). For non-clone reads + snap-view reads the two
     * are identical (the live caller IS the writer), so this change
     * preserves the pre-6f behavior for those cases. For CLONE reads
     * of shared (non-COW'd) extents the two differ: the bytes were
     * encrypted under the ORIGIN's DEK, so the clone's CURRENT DEK
     * map would miss the right key and the decrypt fails with
     * STM_EBADTAG. Using origin_dataset_id makes the per-extent
     * cross-DEK dispatch self-describing per impl-6e's docstring
     * claim, and matches the AEAD-AD reconstruction at line 5652
     * which already uses `rec.origin_*` for the same reason.
     *
     * RC-2 context dispatch: lock-free callers (ebr != NULL) copy the
     * DEK out of the published COW map under a SHORT own pin — taken
     * here, NOT spanning the bdev read below: the pin protects only the
     * DEK copy, and holding it across the read would hold epoch advance
     * back for as long as the read takes. Locked
     * callers (ebr == NULL) keep the borrowed walk. A miss in either
     * context is the same ECORRUPT signal. */
    uint8_t dek[32];
    bool dek_found;
    if (ebr) {
        stm_ebr_enter(ebr);
        dek_found = sync_dek_lookup_copy_pinned(s, rec.origin_dataset_id,
                                                   rec.key_id, dek);
        stm_ebr_exit(ebr);
    } else {
        sync_dek_slot *rd_slot = sync_dek_find(s, rec.origin_dataset_id,
                                                  rec.key_id);
        dek_found = (rd_slot != NULL);
        if (rd_slot) memcpy(dek, rd_slot->dek, 32);
    }
    if (!dek_found) {
        /* A locked dataset's key is deferred, not damage, as on the write
         * path; any other missing key is damage. The lock-free path holds
         * nothing here, the other already holds s->lock. */
        if (ebr) pthread_mutex_lock(&s->lock);
        stm_status missing = sync_dek_missing_locked(s, rec.origin_dataset_id,
                                                     rec.key_id, STM_ECORRUPT);
        if (ebr) pthread_mutex_unlock(&s->lock);
        return missing == STM_ECORRUPT ? sync_rec_bad(rec_bad, missing)
                                       : missing;
    }

    const stm_aead_mode mode = s->cipher;
    size_t tag_len = stm_aead_tag_len(mode);
    if (tag_len == 0) {
        stm_ct_memzero(dek, sizeof dek);
        return STM_EINVAL;
    }

    size_t total_bytes = rec.len + tag_len;
    void *cbuf = malloc(total_bytes);
    if (!cbuf) {
        stm_ct_memzero(dek, sizeof dek);
        return STM_ENOMEM;
    }
    void *pbuf = malloc(rec.len);
    if (!pbuf) {
        free(cbuf);
        stm_ct_memzero(dek, sizeof dek);
        return STM_ENOMEM;
    }

    stm_ad_extent ad;
    memset(&ad, 0, sizeof ad);
    ad.magic        = STM_AD_MAGIC_EXTENT;
    ad.version      = STM_AD_VERSION_EXTENT;
    ad.pool_uuid[0] = s->pool_uuid[0];
    ad.pool_uuid[1] = s->pool_uuid[1];
    /* P7-16: AD reconstructs from `origin`, not the live (ds, ino, off).
     * For non-reflinked extents origin = (dataset_id, ino, rec.off)
     * (stamped by stm_extent_write); for reflinked extents origin is
     * inherited from the source extent. The AEAD ciphertext at
     * `rec.paddrs[*]` was bound to `origin` at write time; reconstruct
     * the same identity here so the seal verifies. */
    ad.dataset_id   = rec.origin_dataset_id;
    ad.ino          = rec.origin_ino;
    ad.offset       = rec.origin_off;
    ad.content_kind = 0;

    /* P7-6: try each replica in order; first AEAD-verifying replica
     * wins. This gives clients automatic resilience to single-replica
     * corruption on the hot path (active repair is scrub's job;
     * passive fallback through replica order is the read path's
     * obligation per ARCH §7.16's recoverable-data policy).
     *
     * Nonce is canonical (replicas[0], gen, serial) regardless of which
     * replica we sourced bytes from — the cipher was computed once
     * with that nonce at write time and replicated bytewise. */
    stm_status last_err = STM_EBADTAG, dev_err = STM_OK;
    bool decrypted = false, unread = false;
    const unsigned hn = (unsigned)rec.n_replicas * sync_read_passes(rec_bad);
    for (unsigned k = 0; k < hn && !decrypted; k++) {
        uint8_t i = (uint8_t)(k % rec.n_replicas);
        if (i == 0u) {                       /* a pass starts clean */
            last_err = STM_EBADTAG;
            dev_err = STM_OK;
            unread = false;
        }
        uint16_t dev = stm_paddr_device(rec.paddrs[i]);
        stm_bdev *bd = stm_pool_device_bdev(s->pool, dev);
        if (!bd) {
            unread = true;
            continue;
        }
        uint64_t byte_off = stm_paddr_offset(rec.paddrs[i]) * (uint64_t)STM_UB_SIZE;
        stm_status rs = stm_bdev_read(bd, byte_off, cbuf, total_bytes);
        if (rs != STM_OK) {
            if (rs == STM_EIO &&
                sync_eio_unreadable(rec_bad, k >= hn - rec.n_replicas, bd))
                unread = true;
            else if (dev_err == STM_OK) dev_err = rs;
            continue;
        }

        size_t pt_out = 0;
        stm_status ds = stm_extent_decrypt(mode, dek,
                                              rec.paddrs[0], rec.gen, rec.serial,
                                              &ad, cbuf, total_bytes,
                                              pbuf, rec.len, &pt_out);
        if (ds == STM_OK) {
            decrypted = true;
            break;
        }
        sync_unseal_failed(ds, &last_err, &dev_err);
    }

    free(cbuf);
    stm_ct_memzero(dek, sizeof dek);
    if (!decrypted) {
        stm_ct_memzero(pbuf, rec.len);
        free(pbuf);
        return sync_replicas_failed(rec_bad, dev_err, unread, last_err);
    }

    memcpy(buf, (uint8_t *)pbuf + slice_off, slice_len);
    {
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (ebr && s->read_prepopulate_test_hook)
            s->read_prepopulate_test_hook(s->read_prepopulate_test_ctx);
#endif
        uint8_t hkey[STM_CAS_HASH_LEN];
        dcache_key_hot(hkey, &rec);
        /* Populate-vs-evict (RC-3 -> RC-6): the DEK was copied out
         * BEFORE the decrypt, so stm_sync_evict_dek (remove slot ->
         * dcache_drain, one s->lock hold) can run entirely inside this
         * fetch — this insert then lands AFTER the drain, and pre-RC-6
         * the entry was probe-visible until the liveness re-check
         * self-removed it: a THIRD reader whose read started after
         * evict returned could hit inside that [insert, self-remove]
         * span and be served post-logout plaintext (the RC-3 audit-F1
         * residual). RC-6 closes it exactly: the entry links
         * probe-INVISIBLE and dcache_publish_hot_gated commits-or-
         * kills it with the liveness re-check UNDER the same
         * dcache_wlock hold that flips — no party can observe an
         * unvalidated entry (specs/dcache_provisional.tla). COLD
         * entries need no gate: they decrypt under the pool-wide
         * metadata_key (no DEK-map dependency), so caching them is
         * exactly backing-path-consistent. */
        dcache_insert(s, hkey, STM_EXTENT_KIND_HOT, pbuf, rec.len,
                      /*visible_at_birth=*/false);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (ebr && s->read_postinsert_test_hook)
            s->read_postinsert_test_hook(s->read_postinsert_test_ctx);
#endif
        dcache_publish_hot_gated(s, ebr, hkey,
                                 rec.origin_dataset_id, rec.key_id);
    }
    dcache_account(s, false);
    stm_ct_memzero(pbuf, rec.len);
    free(pbuf);
    *out_read = slice_len;
    return STM_OK;
}

/* The pre-RC under-lock decrypt entry: slice math → self-pinned dcache
 * probe (the RC-1 shape — a NULL EBR handle degrades to a plain miss)
 * → fetch+decrypt in the locked context. Caller holds s->lock
 * (truncate / migrate / snap-read / send compounds). Behavior is
 * byte-equivalent to the pre-split function. */
static stm_status sync_decrypt_extent_record_locked(stm_sync *s,
                                                       const stm_extent_record *rec_in,
                                                       uint64_t off,
                                                       void *buf, size_t len,
                                                       size_t *out_read,
                                                       bool *rec_bad) {
    uint64_t slice_off = 0;
    size_t   slice_len = 0;
    stm_status bs = sync_slice_bounds(rec_in, off, len,
                                        &slice_off, &slice_len);
    if (bs != STM_OK) return bs;
    if (slice_len == 0) {
        /* Past end of this extent — POSIX-EOF for this segment. */
        *out_read = 0;
        return STM_OK;
    }

    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (ebr) {
        stm_ebr_enter(ebr);
        bool hit = sync_dcache_probe_pinned(s, rec_in, slice_off,
                                              slice_len, buf);
        stm_ebr_exit(ebr);
        if (hit) {
            dcache_account(s, true);
            *out_read = slice_len;
            return STM_OK;
        }
    }

    return sync_extent_fetch_decrypt(s, /*ebr=*/NULL, rec_in,
                                       slice_off, slice_len, buf, out_read,
                                       rec_bad);
}

stm_status stm_sync_read_extent(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                                   uint64_t off, void *buf, size_t len,
                                   size_t *out_read) {
    return stm_sync_read_extent_ex(s, dataset_id, ino, off, buf, len, out_read,
                                   NULL);
}

stm_status stm_sync_read_extent_ex(stm_sync *s, uint64_t dataset_id,
                                   uint64_t ino, uint64_t off, void *buf,
                                   size_t len, size_t *out_read,
                                   bool *out_record_bad) {
    if (out_record_bad) *out_record_bad = false;
    if (!s || !buf || !out_read) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (len == 0) { *out_read = 0; return STM_OK; }
    /* A HOT extent of a locked dataset refuses at its key, but a COLD one
     * decrypts under the pool's key (a pool written before the cold tier
     * refused sealed data may hold some), and the cache would serve it:
     * refuse the dataset whole, before either. Callers hold no pin. */
    if (stm_sync_dataset_locked(s, dataset_id)) return STM_ELOCKED;

    *out_read = 0;

    /* RC-2: the lock-free read path (docs/rc-design.md "RC-2"). No
     * s->lock anywhere on the common path:
     *   wedged        — atomic check (racing an in-flight wedge may
     *                   complete one AEAD-verified read; every later
     *                   entry refuses);
     *   extent lookup — the EBR _concurrent engine walk, under ONE pin
     *                   shared with the dcache probe (the record comes
     *                   back BY VALUE, so nothing tree-resident is
     *                   referenced after the exit);
     *   dcache probe  — under the same pin (RC-I1 copy-under-pin);
     *   miss          — sync_extent_fetch_decrypt UNPINNED (CAS lookup
     *                   self-locks, bdev read self-locks, decrypt is
     *                   thread-local; the HOT DEK resolve takes its own
     *                   short pin over the published COW map);
     *   promote bump  — promote_lock (own leaf) + idx->lock (self-
     *                   locked), current_gen a relaxed snapshot.
     * STM_EBUSY from the lookup (its trylocked scan gave up on a seal and
     * found the engine's serial_mu held) goes again whole with
     * a FRESH pin after the engine's backoff, with no bound: the wait is
     * on the sealer's progress, and a read never surfaces EBUSY. A miss whose
     * unlocked fetch FAILS falls back the same way: the fetch works
     * from a copy of the record, which a rotate + overwrite + sweep
     * can outdate between the lookup's pin and the key's, so only the
     * locked path's error is one about the data.
     *
     * The !ebr fallback (thread-handle registration OOM) and the
     * failed-fetch fallback keep the pre-RC locked body verbatim
     * below — also the honest wait-measurement point (the concurrent
     * path reports zero lock wait by construction). */
    stm_ebr_thread *ebr = stm_ebr_thread_current();
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (atomic_load(&s->force_locked_read_for_test)) ebr = NULL;
#endif
    if (ebr && s->extent_idx) {
        if (atomic_load_explicit(&s->wedged, memory_order_relaxed))
            return STM_EWEDGED;

        uint32_t round = 0;
        for (;;) {
            stm_extent_record rec;
            uint64_t slice_off = 0;
            size_t   slice_len = 0;
            bool     hit = false;
            uint64_t hole_end = UINT64_MAX;

            stm_ebr_enter(ebr);
            stm_status ls = stm_extent_lookup_or_next_concurrent(
                    s->extent_idx, ebr, dataset_id, ino, off, &rec, &hole_end);
            if (ls == STM_OK) {
                ls = sync_slice_bounds(&rec, off, len,
                                         &slice_off, &slice_len);
                if (ls == STM_OK && slice_len > 0) {
                    hit = sync_dcache_probe_pinned(s, &rec, slice_off,
                                                     slice_len, buf);
                }
            }
            stm_ebr_exit(ebr);

            if (ls == STM_EBUSY) {
                stm_btree_engine_backoff(&round);
                continue;                      /* fresh pin per try */
            }
            if (ls == STM_ENOENT) {
                /* A hole: zeros up to the next extent (the locked path's
                 * contract). */
                size_t hn = 0;
                stm_status hs = sync_hole_span(off, len, hole_end, &hn);
                if (hs != STM_OK) return hs;
                memset(buf, 0, hn);
                *out_read = hn;
                return STM_OK;
            }
            /* The locked path looks past a node of the tree that does not read. */
            if (stm_dataset_status_is_damage(ls)) break;
            if (ls != STM_OK) return ls;
            if (slice_len == 0) {
                /* Past end of this extent — POSIX-EOF for the segment. */
                *out_read = 0;
                return STM_OK;
            }

            stm_status rc;
            if (hit) {
                dcache_account(s, true);
                *out_read = slice_len;
                rc = STM_OK;
            } else {
                rc = sync_extent_fetch_decrypt(s, ebr, &rec, slice_off,
                                                 slice_len, buf, out_read,
                                                 NULL);
                /* The record is a copy, and the pin it was taken under has
                 * been left: an overwrite may have replaced it since, and
                 * what it names been retired after it (its key pruned by a
                 * sweep, its content entry collected, its blocks given out
                 * again by a commit). So a failure here is no word about
                 * the data. The read is made again below under s->lock,
                 * where the record is looked up and used in one span that
                 * none of those enters, and that result is the read's. */
                if (rc != STM_OK) break;
            }

            /* P7-CAS-11/12/14: COLD promote-read-hit bump (live reads
             * only). Best-effort + race-tolerant — see the locked
             * body's comment. current_gen is a relaxed snapshot (an
             * advisory heuristic input; race list #4). */
            if (rc == STM_OK && rec.kind == STM_EXTENT_KIND_COLD
                && *out_read > 0) {
                uint64_t decay_window =
                        sync_resolve_promote_decay_window_cached(s,
                                                                  dataset_id);
                if (sync_read_hit_enter(s, dataset_id)) {
                    (void)stm_extent_record_promote_read_hit(
                            s->extent_idx, dataset_id, ino, off,
                            atomic_load_explicit(&s->current_gen,
                                                  memory_order_relaxed),
                            decay_window);
                    sync_read_hit_exit(s, dataset_id);
                }
            }
            return rc;
        }
        /* The unlocked lookup or fetch failed -- fall through to the serial
         * locked path (its record cannot go stale under it). */
    }

    pthread_mutex_lock(&s->lock);
    if (s->wedged) { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }

    stm_status rc = stm_sync_read_extent_locked(s, dataset_id, ino,
                                                   off, buf, len, out_read,
                                                   /*count_for_promotion=*/true,
                                                   out_record_bad);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

/* 9.7-impl-5b: snap-view EXTENT-mode file content read — the
 * throwaway-engine sibling of stm_sync_read_extent_locked. Looks up
 * the covering extent in a frozen tree at `(root_paddr, root_gen,
 * root_csum)` and dispatches through the SHARED decrypt helper. The
 * COLD promote-read-hit bump is intentionally omitted (snap reads
 * must not dirty the LIVE dataset's promotion heuristics — the
 * counter targets the live extent_idx record at the live key,
 * meaningless for a frozen view). */
static stm_status stm_sync_read_extent_at_snap_locked(stm_sync *s,
                                                        uint64_t dataset_id,
                                                        uint64_t root_paddr,
                                                        uint64_t root_gen,
                                                        const uint8_t root_csum[32],
                                                        uint64_t ino,
                                                        uint64_t off,
                                                        void *buf, size_t len,
                                                        size_t *out_read) {
    stm_extent_record rec;
    uint64_t hole_end = UINT64_MAX;
    stm_status ls = stm_extent_index_lookup_or_next_at_root(
            s->extent_idx, dataset_id, root_paddr, root_gen, root_csum,
            ino, off, &rec, &hole_end);
    if (ls == STM_ENOENT) {
        /* A hole in the frozen tree: zeros up to its next extent, as the
         * live read. */
        size_t sz = 0;
        stm_status ss = sync_hole_span(off, len, hole_end, &sz);
        if (ss != STM_OK) return ss;
        memset(buf, 0, sz);
        *out_read = sz;
        return STM_OK;
    }
    if (ls != STM_OK) return ls;
    return sync_decrypt_extent_record_locked(s, &rec, off, buf, len, out_read,
                                             NULL);
}

stm_status stm_sync_read_extent_at_snap(stm_sync *s, uint64_t dataset_id,
                                           uint64_t root_paddr,
                                           uint64_t root_gen,
                                           const uint8_t root_csum[32],
                                           uint64_t ino, uint64_t off,
                                           void *buf, size_t len,
                                           size_t *out_read) {
    /* R167 P2-1: refuse NULL root_csum at the entry — tighter than the
     * defaulting-empty-triple behaviour buried inside
     * stm_dataset_index_scan_engine_range_at. The all-zero
     * (paddr=0, gen=0) sentinel is still valid (empty dataset); the
     * NULL csum is a distinct arg-validation failure. */
    if (!s || !buf || !out_read || !root_csum) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (len == 0) { *out_read = 0; return STM_OK; }
    /* As the live read: a locked dataset's frozen view is refused whole. */
    if (stm_sync_dataset_locked(s, dataset_id)) return STM_ELOCKED;

    *out_read = 0;

    /* RC-2: the snap read drops s->lock on the same dispatch as the
     * live path. The frozen-root lookup takes no lock across its walk
     * (a private throwaway engine, no EBUSY); the caller's fs->global SH
     * keeps the snapshot, and so its tree, from the delete. The probe runs
     * under a short pin; the miss
     * fetch is the shared unlocked body. No promote bump (frozen view;
     * the pre-RC contract). The !ebr fallback keeps the locked body. */
    stm_ebr_thread *ebr = stm_ebr_thread_current();
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (atomic_load(&s->force_locked_read_for_test)) ebr = NULL;
#endif
    if (ebr && s->extent_idx) {
        if (atomic_load_explicit(&s->wedged, memory_order_relaxed))
            return STM_EWEDGED;

        stm_extent_record rec;
        uint64_t hole_end = UINT64_MAX;
        stm_status ls = stm_extent_index_lookup_or_next_at_root(
                s->extent_idx, dataset_id, root_paddr, root_gen, root_csum,
                ino, off, &rec, &hole_end);
        if (ls == STM_ENOENT) {
            /* A hole in the frozen tree: zeros up to its next extent. */
            size_t fz = 0;
            stm_status fs_ = sync_hole_span(off, len, hole_end, &fz);
            if (fs_ != STM_OK) return fs_;
            memset(buf, 0, fz);
            *out_read = fz;
            return STM_OK;
        }
        if (ls != STM_OK) return ls;

        uint64_t slice_off = 0;
        size_t   slice_len = 0;
        stm_status bs = sync_slice_bounds(&rec, off, len,
                                            &slice_off, &slice_len);
        if (bs != STM_OK) return bs;
        if (slice_len == 0) { *out_read = 0; return STM_OK; }

        stm_ebr_enter(ebr);
        bool hit = sync_dcache_probe_pinned(s, &rec, slice_off,
                                              slice_len, buf);
        stm_ebr_exit(ebr);
        if (hit) {
            dcache_account(s, true);
            *out_read = slice_len;
            return STM_OK;
        }
        return sync_extent_fetch_decrypt(s, ebr, &rec, slice_off,
                                           slice_len, buf, out_read, NULL);
    }

    pthread_mutex_lock(&s->lock);
    if (s->wedged) { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }

    stm_status rc = stm_sync_read_extent_at_snap_locked(s, dataset_id,
                                                          root_paddr, root_gen,
                                                          root_csum,
                                                          ino, off, buf, len,
                                                          out_read);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

/* P7-9: POSIX-shape truncate. Shrinks (ds, ino) to new_size bytes;
 * extent.tla::Truncate.
 *
 * Composition strategy (P7-11 single-lock-span):
 *   1. Acquire sync->lock + check wedged/RO.
 *   2. Look up the crossing extent (single, by NoOverlapWithinIno) at
 *      offset `new_size - 1` via stm_extent_lookup_at.
 *   3. If crossing exists: read+decrypt the full plaintext via
 *      stm_sync_read_extent_locked, then re-encrypt the [0, prefix_len)
 *      bytes via stm_sync_write_extent_locked. The latter's
 *      extent_overwrite + drop-route handles the original's replicas.
 *   4. stm_extent_truncate drops every extent past new_size; route
 *      those paddrs through sync_drop_paddr_locked.
 *   5. Release sync->lock.
 *
 * Atomicity scope (post-P7-12):
 *
 *   - **R41 P3-1 case (a) — CLOSED (P7-11)**: a concurrent
 *     stm_sync_commit can no longer interleave between Phase 3
 *     (prefix re-encrypt) and Phase 4 (past-extent drop) because
 *     both phases share one sync->lock acquisition; sync_commit
 *     takes s->lock for its entire duration and therefore blocks
 *     until truncate releases.
 *
 *   - **R41 P3-1 case (b) — CLOSED (P7-12)**: Phase 4's working
 *     buffers (drop_idx[] + paddrs[]) are now pre-allocated by
 *     stm_sync_truncate via stm_extent_truncate_peek BEFORE Phase 3
 *     runs. Phase 4 calls stm_extent_truncate_into, which needs no
 *     buffer of its own: a failure to allocate one surfaces during
 *     pre-alloc, before Phase 3 has touched the extent_idx, leaving
 *     the index unchanged. The peek's count remains accurate at Phase 4 time
 *     because Phase 3's stm_sync_write_extent_locked only touches
 *     the crossing extent's range [crossing.off, crossing.off +
 *     crossing.len) ⊂ [0, new_size); past-extents at off ≥ new_size
 *     are untouched.
 *
 *   - **Engine deletes**: each record's delete in Phase 4 still
 *     prepends a delta in the engine, which can fail. With no record
 *     gone and no prefix written the index is unchanged and that
 *     status is returned; otherwise the handle wedges and the
 *     truncate answers STM_EWEDGED. So does a failed drop-route of a
 *     block the index no longer names.
 *
 *   - **R41 P3-2 — CLOSED (P7-11)**: same single-lock-hold reason
 *     as case (a).
 *
 * The trade-off is lock-hold duration: the prefix's decrypt + encrypt
 * + bdev I/O all happen under s->lock. At UB v22 (128 KiB recordsize
 * cap) this was bounded; at UB v23 (P7-CAS-16, 8 MiB cap) the lock
 * window grows up to 64× per crossing extent. Production extension
 * would either fine-grain the lock or run truncate against a
 * snapshot. Cascade
 * note (R43 P3-3): scrub's verify cb takes s->lock briefly to look
 * up the per-extent DEK, so a concurrent truncate that holds s->lock
 * across bdev I/O extends scrub_step's sc.lock+pool.rdlock hold by
 * the same window — no deadlock (lock-graph stays acyclic), but
 * sustained truncate workloads slow scrub-step throughput.
 */
static stm_status promote_one_extent_locked(stm_sync *s,
                                              const stm_extent_record *C,
                                              bool *rec_bad);

stm_status stm_sync_truncate(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                                uint64_t size, bool *out_changed)
{
    if (out_changed) *out_changed = false;
    if (!s) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    if (size > UINT64_MAX - (STM_UB_SIZE - 1u)) return STM_EINVAL;
    /* A record holds whole blocks, so a size inside a block keeps that block,
     * with the bytes past `size` zeroed in the rewrite below. Those bytes stay
     * on disk past EOF, and a later grow or append must read them as zeros.
     * new_size is where the extents end. */
    const uint64_t new_size =
        (size + (STM_UB_SIZE - 1u)) / STM_UB_SIZE * STM_UB_SIZE;

    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }

    /* A COLD extent across new_size longer than a HOT extent may be (the
     * cold tier made them before it capped its chunks) is promoted first,
     * as pieces: phase 2 rewrites the kept prefix HOT, at most the
     * recordsize. */
    if (new_size > 0) {
        stm_extent_record big;
        stm_status bs = stm_extent_lookup_at(s->extent_idx, dataset_id, ino,
                                             new_size - 1u, &big);
        if (bs == STM_OK && big.kind == STM_EXTENT_KIND_COLD &&
            big.len > STM_FS_RECORDSIZE_MAX && big.off + big.len > new_size)
            bs = promote_one_extent_locked(s, &big, NULL);
        if (bs != STM_OK && bs != STM_ENOENT) {
            pthread_mutex_unlock(&s->lock);
            return bs;
        }
    }

    /* Phase 1: locate the crossing extent. */
    stm_extent_record rec;
    bool has_crossing = false;
    if (new_size > 0) {
        stm_status ls = stm_extent_lookup_at(s->extent_idx, dataset_id, ino,
                                                new_size - 1u, &rec);
        if (ls == STM_OK) {
            if (rec.off < new_size &&
                (rec.off + rec.len > new_size || size != new_size)) {
                has_crossing = true;
            }
            /* Else: extent ends exactly at an aligned new_size. It's
             * neither crossing nor past: leave it. An unaligned size
             * rewrites even an extent that ends there, for the zeros. */
        } else if (ls != STM_ENOENT) {
            pthread_mutex_unlock(&s->lock);
            return ls;
        }
    }
    /* P7-CAS-4a: COLD crossing extent now supported — composes via
     * existing cold-aware read + hot-encrypt write paths. The
     * Phase 2 below reads `rec.len` bytes via stm_sync_read_extent_
     * locked (which branches on rec.kind: COLD reads decrypt under
     * stm_ad_cas via stm_cas_lookup), slices the kept prefix, then
     * stm_sync_write_extent_locked encrypts the prefix under HOT AD
     * onto fresh paddrs. extent_overwrite drops the original COLD
     * record; the cold_overlap_cb pre-scan + post-deref bookend
     * inside write_extent_locked (P7-CAS-2; sync.c:4241-4296) is
     * what captures the dropped cold extent's content_hash and
     * stm_cas_derefs it after overwrite succeeds — NOT the tcox
     * scan below this comment block, which handles past-cold-
     * extents at off >= new_size in Phase 3. Net effect: cold
     * crossing extent is replaced by a HOT extent at [rec.off,
     * new_size) under fresh AEAD nonce; CAS hash refcount drops by
     * one (auto-GC at next sync_commit reclaims if it hits zero).
     *
     * R52 P3-1: nonce uniqueness. The new HOT prefix encrypts under
     * `(replicas[0], current_gen, its write's serial, pool_uuid)`,
     * AD = stm_ad_extent bound to (pool_uuid, dataset_id, ino,
     * rec.off). The cold extent's CAS chunk paddrs are untouched —
     * they continue backing the cas_idx entry under the pinned
     * cas_rec.gen + AD = stm_ad_cas bound to (pool_uuid,
     * content_hash). Another serial + disjoint AD shapes ⇒ no nonce
     * reuse, no AEAD-tag confusion across the swap.
     *
     * No new spec action — composes via cas.tla::RehydrateOnWrite
     * (the per-cold-extent deref + replacement with a fresh hot
     * extent) and the existing extent.tla::Write (the prefix's
     * fresh hot encryption). */

    /* P7-12: Phase 1b — peek-count past-extents and pre-allocate
     * Phase 3's working buffers BEFORE Phase 2's overwrite. This
     * closes R41 P3-1 case (b): without pre-allocation, Phase 3's
     * stm_extent_truncate could fail with STM_ENOMEM after Phase 2
     * had already mutated the extent_idx, leaving a partial in-RAM
     * state committable by the next sync_commit. With pre-alloc,
     * Phase 3 uses stm_extent_truncate_into, which needs no buffer
     * of its own; a failure to allocate one surfaces here BEFORE
     * Phase 2 runs, leaving the index unchanged.
     *
     * Phase 2's stm_sync_write_extent_locked only touches the
     * crossing extent's range (off in [crossing.off, crossing.off+
     * crossing.len) ⊂ [0, new_size)); past-extents at off ≥ new_size
     * are untouched, so the peek's count remains accurate when we
     * call _into in Phase 3. */
    size_t past_n_extents = 0, past_n_replicas = 0;
    {
        stm_status ps = stm_extent_truncate_peek(s->extent_idx, dataset_id, ino,
                                                    new_size,
                                                    &past_n_extents,
                                                    &past_n_replicas);
        if (ps != STM_OK) {
            pthread_mutex_unlock(&s->lock);
            return ps;
        }
    }
    size_t   *drop_idx_buf = NULL;
    uint64_t *paddrs_buf   = NULL, *gens_buf = NULL;
    if (past_n_extents > 0) {
        drop_idx_buf = malloc(past_n_extents * sizeof(size_t));
        if (!drop_idx_buf) {
            pthread_mutex_unlock(&s->lock);
            return STM_ENOMEM;
        }
        if (past_n_replicas > 0) {
            paddrs_buf = malloc(past_n_replicas * sizeof(uint64_t));
            gens_buf   = malloc(past_n_replicas * sizeof(uint64_t));
            if (!paddrs_buf || !gens_buf) {
                free(paddrs_buf);
                free(gens_buf);
                free(drop_idx_buf);
                pthread_mutex_unlock(&s->lock);
                return STM_ENOMEM;
            }
        }
    }

    /* The past extents' cold records, scanned before Phase 2's prefix write: that
     * write's own bookend drops the crossing record (`from` keeps it out of
     * this set), and it leaves extents at off >= new_size untouched, so the set
     * holds for the truncate-body bookend below. */
    cold_overlap_ctx tcox = { .from = new_size, .err = STM_OK };
    if (s->cas_idx) {
        stm_status its = stm_extent_iter_touching(s->extent_idx, dataset_id,
                                                  ino, new_size, UINT64_MAX,
                                                  cold_overlap_cb, &tcox);
        if (its != STM_OK || tcox.err != STM_OK) {
            free(tcox.hashes);
            free(drop_idx_buf);
            free(paddrs_buf);
            free(gens_buf);
            pthread_mutex_unlock(&s->lock);
            return tcox.err != STM_OK ? tcox.err : its;
        }
    }

    /* Phase 2: shrink the crossing extent by read+decrypt+re-encrypt
     * of the kept prefix. stm_sync_write_extent_locked's extent_overwrite
     * drops the original (now superseded) and routes its paddrs
     * through dead-list / free. */
    if (has_crossing) {
        /* R41 P3-5: defense-in-depth on rec.len before malloc. The
         * write path enforces rec.len ≤ STM_FS_RECORDSIZE_MAX at
         * write time; a corrupted on-disk record (or a future
         * format-break drift) could feed an attacker-controlled
         * malloc size. Mirrors the scrub cb's defensive check. */
        if (rec.len == 0 || rec.len > STM_FS_RECORDSIZE_MAX ||
            (rec.off % STM_UB_SIZE) != 0) {
            free(tcox.hashes);
            free(drop_idx_buf);
            free(paddrs_buf);
            free(gens_buf);
            pthread_mutex_unlock(&s->lock);
            return STM_ECORRUPT;
        }
        void *plain = malloc(rec.len);
        if (!plain) {
            free(tcox.hashes);
            free(drop_idx_buf);
            free(paddrs_buf);
            free(gens_buf);
            pthread_mutex_unlock(&s->lock);
            return STM_ENOMEM;
        }
        size_t got = 0;
        /* R62 P2-1: count_for_promotion=false — this read is the
         * truncate's prefix-shrink decrypt; the COLD record is
         * about to be dropped + replaced by a HOT prefix via
         * stm_sync_write_extent_locked. Bumping the counter on a
         * doomed record is wasted heuristic state. */
        stm_status rs = stm_sync_read_extent_locked(s, dataset_id, ino,
                                                       rec.off, plain,
                                                       rec.len, &got,
                                                       /*count_for_promotion=*/false, NULL);
        if (rs != STM_OK) {
            stm_ct_memzero(plain, rec.len);
            free(plain);
            free(tcox.hashes);
            free(drop_idx_buf);
            free(paddrs_buf);
            free(gens_buf);
            pthread_mutex_unlock(&s->lock);
            return rs;
        }
        if (got != rec.len) {
            stm_ct_memzero(plain, rec.len);
            free(plain);
            free(tcox.hashes);
            free(drop_idx_buf);
            free(paddrs_buf);
            free(gens_buf);
            pthread_mutex_unlock(&s->lock);
            return STM_EIO;
        }
        size_t prefix_len = (size_t)(new_size - rec.off);
        memset((uint8_t *)plain + (size - rec.off), 0,
               (size_t)(new_size - size));
        /* A prefix replaces the longer extent it is cut from, and extents past
         * it go with it, so either may spend the slop. A rewrite of the same
         * length with nothing past it frees nothing it does not also take. */
        stm_status ws = stm_sync_write_extent_locked(s, dataset_id, ino,
                                                        rec.off, plain,
                                                        prefix_len,
                                                        prefix_len < rec.len ||
                                                        past_n_extents > 0u);
        stm_ct_memzero(plain, rec.len);
        free(plain);
        if (ws != STM_OK) {
            free(tcox.hashes);
            free(drop_idx_buf);
            free(paddrs_buf);
            free(gens_buf);
            pthread_mutex_unlock(&s->lock);
            return ws;
        }
    }

    /* Phase 3: drop past-extents into the pre-allocated buffers.
     * STM_ERANGE is impossible because peek's count is consistent
     * with the current state (Phase 2's overwrite touched only the
     * crossing extent's range, leaving past-extents untouched). A
     * record's delete in the engine can still fail. */
    size_t n_dropped = 0;
    stm_status ts = stm_extent_truncate_into(s->extent_idx, dataset_id, ino,
                                                new_size,
                                                drop_idx_buf, past_n_extents,
                                                paddrs_buf, past_n_replicas,
                                                &n_dropped, gens_buf);
    if (ts != STM_OK) {
        free(tcox.hashes);
        free(drop_idx_buf);
        free(paddrs_buf);
        free(gens_buf);
        /* A delete in the engine can fail. With no record gone and no
         * prefix written the index is as it was; otherwise it is half
         * truncated, and no commit may take it. */
        if (ts == STM_EWEDGED || has_crossing) {
            sync_wedge_locked(s);
            ts = STM_EWEDGED;
        }
        pthread_mutex_unlock(&s->lock);
        return ts;
    }

    /* Drop-route every past-extent's paddrs. A failed
     * sync_drop_paddr_locked for one paddr doesn't abort the loop
     * (R36 P1-1 / P2-1); it wedges below. */
    stm_status drop_err = STM_OK;
    for (size_t i = 0; i < n_dropped; i++) {
        stm_status drs = sync_drop_paddr_locked(s, dataset_id, paddrs_buf[i],
                                                gens_buf[i]);
        if (drs != STM_OK && drop_err == STM_OK) drop_err = drs;
    }
    free(drop_idx_buf);
    free(paddrs_buf);
    free(gens_buf);

    /* As the write's index commit: every captured COLD record's reference. */
    if (s->cas_idx) {
        for (size_t i = 0; i < tcox.n_hashes; i++) {
            stm_status crs = sync_drop_cold_locked(s, dataset_id, tcox.hashes[i].hash,
                                                   tcox.hashes[i].taken);
            if (crs != STM_OK && drop_err == STM_OK) drop_err = crs;
        }
    }
    free(tcox.hashes);

    /* As the write's index commit: a failed drop after the index changed
     * wedges. */
    if (drop_err != STM_OK) {
        sync_wedge_locked(s);
        drop_err = STM_EWEDGED;
    } else if (out_changed) {
        /* A COLD record has no blocks: count records, not blocks. */
        *out_changed = has_crossing || past_n_extents > 0u;
    }
    pthread_mutex_unlock(&s->lock);
    return drop_err;
}

stm_status stm_sync_drop_some(stm_sync *s, uint64_t dataset_id, uint64_t ino,
                              size_t max, size_t *out_n)
{
    if (out_n) *out_n = 0;
    if (!s || !out_n) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    stm_extent_record *recs = NULL;
    size_t n = 0;
    stm_status ds = stm_extent_drop_some(s->extent_idx, dataset_id, ino, max,
                                         &recs, &n);
    /* As the truncate: what the index no longer names is routed, all of it,
     * and a failure once a record is gone wedges. */
    for (size_t i = 0; i < n; i++) {
        const stm_extent_record *e = &recs[i];
        if (e->kind == STM_EXTENT_KIND_COLD) {
            stm_status crs = s->cas_idx
                ? sync_drop_cold_locked(s, dataset_id, e->content_hash,
                                        sync_reference_taken(e))
                : STM_OK;
            if (crs != STM_OK) ds = STM_EWEDGED;
            continue;
        }
        for (uint8_t r = 0; r < e->n_replicas; r++)
            if (sync_drop_paddr_locked(s, dataset_id, e->paddrs[r], e->gen) !=
                STM_OK)
                ds = STM_EWEDGED;
    }
    free(recs);
    if (ds == STM_EWEDGED) sync_wedge_locked(s);
    pthread_mutex_unlock(&s->lock);
    *out_n = n;
    return ds;
}

/* P8-POSIX-7b stm_sync_punch_range scan helper — sees each record of
 * (ds, ino) that overlaps the punch range. Sets
 * `saw_cold_in_range` if any overlapping extent is COLD; sets
 * `saw_crossing` if any overlapping extent crosses a boundary
 * (full or partial overlap that's not fully-contained). */
typedef struct {
    uint64_t target_off;
    uint64_t target_end;     /* off + len */
    bool     saw_cold_in_range;
    bool     saw_crossing;
    size_t   n_inside;       /* records wholly inside: the punch drops them */
} punch_scan_ctx;

static bool punch_scan_cb(const stm_extent_record *e, void *ctx_) {
    punch_scan_ctx *c = ctx_;
    bool fully_in = (e->off >= c->target_off &&
                     e->off + e->len <= c->target_end);
    if (!fully_in) c->saw_crossing = true;
    else c->n_inside++;
    if (e->kind == STM_EXTENT_KIND_COLD) c->saw_cold_in_range = true;
    return true;     /* keep iterating to surface every issue */
}

stm_status stm_sync_punch_range(stm_sync *s,
                                      uint64_t dataset_id, uint64_t ino,
                                      uint64_t off, uint64_t len,
                                      bool *out_changed)
{
    if (out_changed) *out_changed = false;
    if (!s) return STM_EINVAL;
    if (dataset_id == 0u || ino == 0u || len == 0u) return STM_EINVAL;
    if (off > UINT64_MAX - len) return STM_EOVERFLOW;

    pthread_mutex_lock(&s->lock);
    if (s->wedged) {
        pthread_mutex_unlock(&s->lock);
        return STM_EWEDGED;
    }
    if (s->read_only) {
        pthread_mutex_unlock(&s->lock);
        return STM_EROFS;
    }

    stm_extent_index *eidx = s->extent_idx;
    punch_scan_ctx scan = {
        .target_off = off,
        .target_end = off + len,
        .saw_cold_in_range = false,
        .saw_crossing = false,
    };
    stm_status is = stm_extent_iter_touching(eidx, dataset_id, ino,
                                             off, off + len,
                                             punch_scan_cb, &scan);
    if (is != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        return is;
    }
    if (scan.saw_cold_in_range || scan.saw_crossing) {
        pthread_mutex_unlock(&s->lock);
        return STM_ENOTSUPPORTED;
    }

    /* Drop the HOT extents + route their paddrs through the snap
     * dead-list + alloc free. */
    uint64_t *dropped = NULL;
    size_t   n_dropped = 0;
    uint64_t *dropped_gens = NULL;
    stm_status ps = stm_extent_punch_range(eidx, dataset_id, ino,
                                                 off, len,
                                                 &dropped, &n_dropped,
                                                 &dropped_gens);
    if (ps == STM_EWEDGED) {
        /* Some records went and one did not: no commit may take it. */
        free(dropped);
        free(dropped_gens);
        sync_wedge_locked(s);
        pthread_mutex_unlock(&s->lock);
        return STM_EWEDGED;
    }
    if (ps != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        return ps;
    }

    stm_status drop_err = STM_OK;
    for (size_t i = 0; i < n_dropped; i++) {
        stm_status drs = sync_drop_paddr_locked(s, dataset_id, dropped[i],
                                                dropped_gens[i]);
        if (drs != STM_OK && drop_err == STM_OK) drop_err = drs;
    }
    free(dropped);
    free(dropped_gens);

    if (drop_err != STM_OK) {
        sync_wedge_locked(s);
        drop_err = STM_EWEDGED;
    } else if (out_changed) {
        *out_changed = scan.n_inside > 0u;
    }
    pthread_mutex_unlock(&s->lock);
    return drop_err;
}

/* ========================================================================= */
/* P7-16 — reflink (FICLONE).                                                 */
/* ========================================================================= */

/*
 * Iterator context for the per-extent collect pass. Captures every
 * extent record of the source file into a dynamically-grown
 * snapshot, which the apply pass then uses to bump refcounts + insert
 * dst-side records under sync->lock without iterating the live tree
 * (which would race with our own mutations).
 */
typedef struct {
    stm_extent_record      *records;
    size_t                  n;
    size_t                  cap;
    stm_status              err;          /* sticky non-OK */
} reflink_collect_ctx;

static bool reflink_collect_cb(const stm_extent_record *e, void *cx) {
    reflink_collect_ctx *ctx = cx;
    /* P7-CAS-3: capture both HOT and COLD extents. Phase 2 / Phase 3
     * branch on `e->kind`: HOT bumps allocator refcounts + inserts
     * via stm_extent_reflink; COLD bumps CAS refcount via
     * stm_cas_ref + inserts via stm_extent_write_cold. */
    if (ctx->n == ctx->cap) {
        size_t new_cap = ctx->cap == 0 ? 8u : ctx->cap * 2u;
        stm_extent_record *grown = realloc(ctx->records,
                                              new_cap * sizeof(stm_extent_record));
        if (!grown) { ctx->err = STM_ENOMEM; return false; }
        ctx->records = grown;
        ctx->cap     = new_cap;
    }
    ctx->records[ctx->n++] = *e;
    return true;
}

stm_status stm_sync_reflink(stm_sync *s,
                              uint64_t src_dataset_id, uint64_t src_ino,
                              uint64_t dst_dataset_id, uint64_t dst_ino,
                              bool *out_changed) {
    if (out_changed) *out_changed = false;
    if (!s) return STM_EINVAL;
    if (src_dataset_id == 0 || src_ino == 0) return STM_EINVAL;
    if (dst_dataset_id == 0 || dst_ino == 0) return STM_EINVAL;
    if (src_dataset_id == dst_dataset_id && src_ino == dst_ino)
        return STM_EINVAL;
    /* MVP: same-dataset only (ARCH §11.12.3 cross-dataset requires
     * matching encryption keys; deferred to a future chunk). */
    if (src_dataset_id != dst_dataset_id) return STM_EXDEV;

    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }

    /* Pre-flight: dst_ino must be empty. */
    size_t dst_n = 0;
    stm_status cs = stm_extent_count_for_ino(s->extent_idx,
                                                dst_dataset_id, dst_ino, &dst_n);
    if (cs != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        return cs;
    }
    if (dst_n != 0) {
        pthread_mutex_unlock(&s->lock);
        return STM_EEXIST;
    }

    /* Phase 1: collect src extents into an in-RAM snapshot. iter takes
     * the extent_idx lock briefly; we hold sync->lock so no other
     * sync-layer caller can mutate src between phases. */
    reflink_collect_ctx cx = { .err = STM_OK };
    stm_status its = stm_extent_iter(s->extent_idx, src_dataset_id, src_ino,
                                     reflink_collect_cb, &cx);
    if (its != STM_OK || cx.err != STM_OK) {
        free(cx.records);
        pthread_mutex_unlock(&s->lock);
        return cx.err != STM_OK ? cx.err : its;
    }
    if (cx.n == 0) {
        /* src_ino has no extents — nothing to reflink. Treat as OK
         * (dst_ino was already empty; reflink of empty file is nop). */
        free(cx.records);
        pthread_mutex_unlock(&s->lock);
        return STM_OK;
    }

    /* Phase 2: bump refcounts. HOT extents bump per-replica
     * allocator refcount via stm_alloc_ref; COLD extents bump the
     * CAS index entry via stm_cas_ref (one bump per cold record).
     * On per-extent failure, roll back any prior bumps and abort.
     *
     * Tracking: hot_bumped counts successful alloc_ref calls
     * across the snapshot; cold_bumped counts successful cas_ref
     * calls (one per COLD record). The rollback path walks the
     * snapshot in order and undoes the first `hot_bumped` HOT
     * paddrs + first `cold_bumped` COLD records. */
    size_t hot_bumped  = 0;
    size_t cold_bumped = 0;
    stm_status apply_rc = STM_OK;
    for (size_t i = 0; i < cx.n && apply_rc == STM_OK; i++) {
        const stm_extent_record *e = &cx.records[i];
        if (e->kind == STM_EXTENT_KIND_HOT) {
            if (!sync_record_holds_count(s, dst_dataset_id, e->gen)) continue;
            for (uint8_t r = 0; r < e->n_replicas; r++) {
                uint16_t dev = stm_paddr_device(e->paddrs[r]);
                if (dev < STM_POOL_DEVICES_MAX && sync_slot_left_locked(s, dev))
                    continue;           /* a ghost: no count to bump */
                if (dev >= STM_POOL_DEVICES_MAX || s->allocs[dev] == NULL) {
                    apply_rc = STM_ECORRUPT;
                    break;
                }
                stm_status rs = stm_alloc_ref(s->allocs[dev], e->paddrs[r]);
                if (rs != STM_OK) {
                    apply_rc = rs;
                    break;
                }
                hot_bumped++;
            }
        } else if (e->kind == STM_EXTENT_KIND_COLD) {
            if (!s->cas_idx) {
                /* CAS handle gone — cas_idx is initialized at
                 * sync_create / sync_open and never torn down
                 * mid-lifetime; this is a defense-in-depth
                 * corruption signal. */
                apply_rc = STM_ECORRUPT;
                break;
            }
            stm_status rs = stm_cas_ref(s->cas_idx, e->content_hash);
            if (rs != STM_OK) {
                apply_rc = rs;
                break;
            }
            cold_bumped++;
        } else {
            /* R51 P3-3: extent record with unknown kind is a serious
             * corruption signal (kind byte tampered to a value other
             * than HOT=0x01 / COLD=0x02). Refuse the reflink — the
             * normal rollback path below symmetrically undoes any
             * prior bumps but can't repair the corrupt record itself.
             * Wedge the fs to prevent subsequent commits from
             * persisting alongside this stale extent. */
            apply_rc = STM_ECORRUPT;
            sync_wedge_locked(s);
            break;
        }
    }

    if (apply_rc == STM_OK) {
        /* Phase 3: insert reflinked extent records at dst. HOT extents
         * via stm_extent_reflink (origin INHERITED from src for AEAD AD
         * reconstruction across siblings). COLD extents via
         * stm_extent_write_cold (the CAS entry's refcount was just
         * bumped in Phase 2; insert the cold record at dst inheriting
         * the same content_hash + gen + key_id + origin from src).
         * dst_off equals src.off (whole-file reflink at v1 MVP). */
        for (size_t i = 0; i < cx.n; i++) {
            const stm_extent_record *e = &cx.records[i];
            stm_status is;
            if (e->kind == STM_EXTENT_KIND_HOT) {
                is = stm_extent_reflink(s->extent_idx,
                                          dst_dataset_id, dst_ino,
                                          e->off, e->len,
                                          e->paddrs, e->n_replicas,
                                          e->gen, e->serial, e->key_id,
                                          e->origin_dataset_id,
                                          e->origin_ino,
                                          e->origin_off,
                                          /* R48 P0-1: link at
                                           * current_txg (NOT
                                           * src.gen) so the send
                                           * filter sees post-
                                           * reflink data within
                                           * (S_from, S_to]. */
                                          s->current_gen);
            } else {
                /* COLD: same link_gen rationale as HOT; the cold
                 * record's gen / key_id / origin are inherited
                 * from src so a future migration / rehydrate of
                 * the dst sibling reconstructs identical AEAD AD
                 * for the chunk's ciphertext. */
                is = stm_extent_write_cold(s->extent_idx,
                                              dst_dataset_id, dst_ino,
                                              e->off, e->len,
                                              e->content_hash,
                                              e->gen, e->key_id,
                                              e->origin_dataset_id,
                                              e->origin_ino,
                                              e->origin_off,
                                              s->current_gen);
            }
            if (is != STM_OK) {
                apply_rc = is;
                /* R48 P2-1 + P7-CAS-3: walk the collect snapshot
                 * symmetrically with Phase 2 — for every extent in
                 * cx.records[0..n), decrement HOT replica paddr
                 * refcounts (via stm_alloc_free) capped at
                 * hot_bumped, AND COLD CAS refcounts (via
                 * stm_cas_deref) capped at cold_bumped. Then a
                 * second pass uses stm_extent_delete_file to drop
                 * the inserted records [0..i) from extent_idx; if an
                 * undo or delete_file fails we wedge and answer
                 * STM_EWEDGED (a refcount left over would persist, a
                 * leak once src goes). */
                size_t hot_undone  = 0;
                size_t cold_undone = 0;
                bool   undo_failed = false;
                for (size_t j = 0; j < cx.n; j++) {
                    const stm_extent_record *ee = &cx.records[j];
                    if (ee->kind == STM_EXTENT_KIND_HOT) {
                        if (!sync_record_holds_count(s, dst_dataset_id, ee->gen))
                            continue;
                        for (uint8_t r = 0;
                             r < ee->n_replicas && hot_undone < hot_bumped;
                             r++) {
                            uint16_t dev = stm_paddr_device(ee->paddrs[r]);
                            if (dev < STM_POOL_DEVICES_MAX &&
                                sync_slot_left_locked(s, dev))
                                continue;       /* bumped nothing */
                            if (dev < STM_POOL_DEVICES_MAX && s->allocs[dev] &&
                                stm_alloc_free(s->allocs[dev], ee->paddrs[r],
                                               s->current_gen) != STM_OK)
                                undo_failed = true;
                            hot_undone++;
                        }
                    } else if (ee->kind == STM_EXTENT_KIND_COLD
                               && cold_undone < cold_bumped) {
                        if (s->cas_idx) {
                            (void)stm_cas_deref(s->cas_idx, ee->content_hash);
                        }
                        cold_undone++;
                    }
                }
                /* Now drop dst's records that DID get inserted
                 * (records [0..i)). We don't need delete_file's
                 * dropped-paddr list — refs already undone above. */
                if (i > 0) {
                    uint64_t *dropped = NULL;
                    size_t    n_drop  = 0;
                    stm_status del = stm_extent_delete_file(s->extent_idx,
                                                               dst_dataset_id, dst_ino,
                                                               &dropped, &n_drop);
                    free(dropped);
                    if (del != STM_OK) undo_failed = true;
                }
                if (undo_failed) {
                    sync_wedge_locked(s);
                    apply_rc = STM_EWEDGED;
                }
                break;
            }
        }
    } else {
        /* Phase 2 partial-fail: we bumped hot_bumped HOT paddrs and
         * cold_bumped COLD records before the failure. Walk the
         * collect snapshot in the SAME order we bumped, undoing
         * the first hot_bumped + cold_bumped refs. An undo that fails
         * wedges, as above. */
        size_t hot_undone  = 0;
        size_t cold_undone = 0;
        bool   undo_failed = false;
        for (size_t i = 0; i < cx.n; i++) {
            const stm_extent_record *e = &cx.records[i];
            if (e->kind == STM_EXTENT_KIND_HOT) {
                if (!sync_record_holds_count(s, dst_dataset_id, e->gen))
                    continue;
                for (uint8_t r = 0;
                     r < e->n_replicas && hot_undone < hot_bumped;
                     r++) {
                    uint16_t dev = stm_paddr_device(e->paddrs[r]);
                    if (dev < STM_POOL_DEVICES_MAX &&
                        sync_slot_left_locked(s, dev))
                        continue;               /* bumped nothing */
                    if (dev < STM_POOL_DEVICES_MAX && s->allocs[dev] &&
                        stm_alloc_free(s->allocs[dev], e->paddrs[r],
                                       s->current_gen) != STM_OK)
                        undo_failed = true;
                    hot_undone++;
                }
            } else if (e->kind == STM_EXTENT_KIND_COLD
                       && cold_undone < cold_bumped) {
                if (s->cas_idx) {
                    (void)stm_cas_deref(s->cas_idx, e->content_hash);
                }
                cold_undone++;
            }
        }
        if (undo_failed) {
            sync_wedge_locked(s);
            apply_rc = STM_EWEDGED;
        }
    }

    if (apply_rc == STM_OK && out_changed) *out_changed = cx.n > 0u;
    free(cx.records);
    pthread_mutex_unlock(&s->lock);
    return apply_rc;
}

/* ========================================================================= */
/* P7-CAS-2 — hot↔cold migration / rehydrate / auto-GC.                       */
/* ========================================================================= */

/*
 * Encrypt a CAS chunk's plaintext under stm_ad_cas (binds ciphertext to
 * content_hash) and write the same ciphertext+tag to every replica
 * paddr. Caller has already reserved n_paddrs paddrs across distinct
 * devices via stm_alloc_reserve and is responsible for freeing them on
 * any failure path (this function does not).
 *
 * Nonce: paddrs[0] || gen || pool_uuid (LE), a tree node's, WITHOUT the
 * serial that a hot extent's write has: unique by allocator-fresh paddrs and
 * MountGenBump-protected gen advancement alone. So the blocks of a chunk that was
 * sealed, landed or not, may be given out again only after a commit
 * (stm_alloc_free, never an unreserve). The cipher is the pool's, as for hot
 * extents.
 *
 * AEAD key: pool metadata_key (NOT a per-dataset DEK). CAS chunks are
 * cross-dataset shareable, so the AD shape per ARCH §7.6.3 deliberately
 * omits dataset_id — the chunk is anchored only to (pool, content_hash).
 */
static stm_status cas_chunk_encrypt_and_write_locked(
        stm_sync *s,
        const void *plaintext, size_t pt_len,
        const uint64_t *paddrs, size_t n_paddrs,
        uint64_t gen,
        const uint8_t content_hash[STM_CAS_HASH_LEN])
{
    if (!plaintext || pt_len == 0 || !paddrs || n_paddrs == 0
        || !content_hash) return STM_EINVAL;

    size_t tag_len = stm_aead_tag_len(s->cipher);
    if (tag_len == 0) return STM_EINVAL;
    size_t total_bytes = pt_len + tag_len;

    void *cbuf = malloc(total_bytes);
    if (!cbuf) return STM_ENOMEM;

    /* Build nonce: paddr || gen || pool_uuid (32 bytes total). */
    uint8_t nonce[STM_AEAD_NONCE_LEN];
    {
        le64 p_le  = stm_store_le64(paddrs[0]);
        le64 g_le  = stm_store_le64(gen);
        le64 u0_le = stm_store_le64(s->pool_uuid[0]);
        le64 u1_le = stm_store_le64(s->pool_uuid[1]);
        memcpy(nonce +  0, p_le.v,  8);
        memcpy(nonce +  8, g_le.v,  8);
        memcpy(nonce + 16, u0_le.v, 8);
        memcpy(nonce + 24, u1_le.v, 8);
    }

    /* Build CAS AD bytes (56 bytes). */
    stm_ad_cas ad;
    memset(&ad, 0, sizeof ad);
    ad.magic        = STM_AD_MAGIC_CAS;
    ad.version      = STM_AD_VERSION_CAS;
    ad.pool_uuid[0] = s->pool_uuid[0];
    ad.pool_uuid[1] = s->pool_uuid[1];
    memcpy(ad.content_hash, content_hash, STM_CAS_HASH_LEN);
    uint8_t ad_packed[STM_AD_CAS_PACKED_LEN];
    stm_ad_cas_pack(&ad, ad_packed);

    size_t written = 0;
    stm_status es = stm_seal(s->cipher, s->metadata_key, nonce,
                             ad_packed, STM_AD_CAS_PACKED_LEN,
                             plaintext, pt_len, cbuf, &written);
    if (es != STM_OK) { free(cbuf); return es; }

    /* Write to every replica's paddr. Each device's bdev write +
     * fsync semantics mirror sync_mirror_write but here we use direct
     * bdev writes since we're not coordinating quorum at the chunk
     * level (CAS chunks land at the next sync_commit's UB-fsync
     * boundary like every other dirty data write). */
    for (size_t i = 0; i < n_paddrs; i++) {
        uint16_t dev = stm_paddr_device(paddrs[i]);
        uint64_t byte_off = stm_paddr_offset(paddrs[i]) * (uint64_t)STM_UB_SIZE;
        stm_bdev *bdev = stm_pool_device_bdev(s->pool, dev);
        if (!bdev) { free(cbuf); return STM_EINVAL; }
        stm_status ws = stm_bdev_write(bdev, byte_off, cbuf, total_bytes);
        if (ws != STM_OK) { free(cbuf); return ws; }
    }
    free(cbuf);
    return STM_OK;
}

/* Iterator context for collect-pass: capture every HOT extent at (ds,
 * ino) into a snapshot. Mirrors reflink_collect_ctx but hot-only +
 * single-ino.
 *
 * P7-CAS-17 extension: also count COLD records at (ds, ino) so the
 * cross-extent FastCDC dispatcher can fall back to per-extent migrate
 * for partially-migrated inputs. */
typedef struct {
    stm_extent_record      *records;
    size_t                  n;
    size_t                  cap;
    size_t                  cold_count;       /* P7-CAS-17 */
    uint64_t                hot_total_len;    /* P7-CAS-17: sum of HOT lens */
    stm_status              err;
} migrate_collect_ctx;

static bool migrate_collect_cb(const stm_extent_record *e, void *cx) {
    migrate_collect_ctx *ctx = cx;
    if (e->kind == STM_EXTENT_KIND_COLD) {
        ctx->cold_count++;
        return true;            /* don't append; cold isn't a migrate target */
    }
    if (e->kind != STM_EXTENT_KIND_HOT) return true;        /* skip unknown */
    if (ctx->n == ctx->cap) {
        size_t new_cap = ctx->cap == 0 ? 8u : ctx->cap * 2u;
        stm_extent_record *grown = realloc(ctx->records,
                                              new_cap * sizeof(stm_extent_record));
        if (!grown) { ctx->err = STM_ENOMEM; return false; }
        ctx->records = grown;
        ctx->cap     = new_cap;
    }
    ctx->records[ctx->n++] = *e;
    if (ctx->hot_total_len > UINT64_MAX - e->len) {
        ctx->err = STM_EOVERFLOW;
        return false;
    }
    ctx->hot_total_len += e->len;
    return true;
}

/* P7-CAS-17 cap on the cross-extent FastCDC concat buffer. Files larger
 * than this cap fall back to the per-extent migrate path (each HOT extent
 * is FastCDC-sub-chunked independently — same as P7-CAS-4b behavior).
 *
 * 64 MiB = 8 × STM_FS_RECORDSIZE_MAX. The cap balances:
 *   - RAM budget: a 64 MiB plaintext concat buffer + the same-size
 *     boundaries[] / chunks[] arrays peak at ~70 MiB during migrate.
 *   - Dedup yield: typical VM-image / container workloads have
 *     content-shift granularity well within 64 MiB; the 64 MiB window
 *     captures most cross-file dedup.
 *   - Migrate latency: 64 MiB AEAD decrypt + FastCDC scan + 16 × CAS
 *     intern + atomic replace fits in ~100 ms on typical hardware. */
#define STM_SYNC_MIGRATE_WHOLE_INO_MAX_BYTES   (64u * 1024u * 1024u)

/* P7-CAS-4b: round each FastCDC boundary to the nearest STM_UB_SIZE-
 * aligned position, dropping boundaries that collapse onto a previous
 * boundary or that would create a final chunk smaller than STM_UB_SIZE
 * bytes. The output retains monotonic ordering AND the last entry
 * equals `total`.
 *
 * The 4-KiB rounding is the simplest reconciliation between FastCDC's
 * content-defined boundaries and the existing aligned-IO write/read
 * paths (`stm_sync_write_extent_locked` requires 4-KiB-aligned len for
 * the rehydrate path; CAS chunk replicas allocate at block granularity).
 * Sacrifices ~half-block of shift-resistance precision per boundary —
 * acceptable for the MVP. ARCH §6.9.4 documents 4-KiB-grid as the chunk-
 * shift resolution.
 *
 * Caller-precondition: `total` is a multiple of STM_UB_SIZE and >= 1.
 * Returns the number of boundaries in the rounded sequence (>= 1; the
 * final `total` is always present). */
static size_t round_chunk_boundaries(size_t *bs, size_t n_raw, size_t total) {
    /* If FastCDC produced no boundaries (or only the final one), the
     * whole input is one chunk. */
    if (n_raw == 0 || (n_raw == 1 && bs[0] == total)) {
        bs[0] = total;
        return 1;
    }
    size_t out = 0;
    size_t prev = 0;
    /* Process every boundary except (presumed) the final one which
     * equals total. */
    for (size_t i = 0; i < n_raw; i++) {
        size_t b = bs[i];
        if (b >= total) break;       /* defensive — shouldn't happen */
        /* Round to nearest STM_UB_SIZE grid. */
        size_t aligned = (b + STM_UB_SIZE / 2u) & ~((size_t)STM_UB_SIZE - 1u);
        if (aligned <= prev) continue;
        if (total - aligned < STM_UB_SIZE) continue;
        bs[out++] = aligned;
        prev = aligned;
    }
    bs[out++] = total;
    return out;
}

/* Split every chunk longer than max_len (a multiple of STM_UB_SIZE) into
 * pieces of at most max_len, in place: a HOT extent is at most the
 * recordsize, so a cold record a promote or a write takes back as HOT fits
 * one. bs holds n boundaries (the last is the total) and room entries.
 * Returns the new count, or 0 when bs has no room. */
static size_t cap_chunk_boundaries(size_t *bs, size_t n, size_t room,
                                   size_t max_len)
{
    size_t extra = 0, prev = 0;
    for (size_t i = 0; i < n; i++) {
        size_t gap = bs[i] - prev;
        if (gap > max_len) extra += (gap - 1u) / max_len;
        prev = bs[i];
    }
    if (extra == 0) return n;
    if (n + extra > room) return 0;
    size_t w = n + extra;
    for (size_t i = n; i-- > 0;) {
        size_t start = i ? bs[i - 1] : 0;
        size_t end = bs[i];
        bs[--w] = end;
        for (size_t k = (end - start - 1u) / max_len; k > 0; k--)
            bs[--w] = start + k * max_len;
    }
    return n + extra;
}

/* The most chunks a migrate cuts len bytes into. FastCDC ends every
 * chunk but the last at least min_size in; the grid moves a cut down less
 * than half a block or up at most half a block, so a kept chunk loses
 * less than a block, and keeps the kept cuts a block apart, so every
 * chunk but the last is at least max(block, min_size + 1 - block); and
 * the cap adds a piece for each recordsize of a longer chunk. */
static uint64_t sync_cold_chunks_max(const stm_sync *s, uint64_t len)
{
    uint64_t least = (uint64_t)s->cdc.params.min_size + 1u;
    least = least > 2u * STM_UB_SIZE ? least - STM_UB_SIZE : STM_UB_SIZE;
    return len / least + 1u + len / STM_FS_RECORDSIZE_MAX;
}

/* migrate_whole_ino_locked takes the records as one run only when they
 * share a key, a gen and an origin. */
static bool migrate_records_uniform(const stm_extent_record *r, size_t n)
{
    for (size_t i = 1; i < n; i++)
        if (r[i].key_id != r[0].key_id || r[i].gen != r[0].gen ||
            r[i].origin_dataset_id != r[0].origin_dataset_id ||
            r[i].origin_ino != r[0].origin_ino)
            return false;
    return true;
}

static size_t sync_cap_chunks(const stm_sync *s, size_t *bs, size_t n,
                              size_t room)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s->cold_chunks_uncapped_for_test) return n;
#endif
    (void)s;
    return cap_chunk_boundaries(bs, n, room, STM_FS_RECORDSIZE_MAX);
}

/* P7-CAS-4b: pre-flight one chunk's CAS-side state — BLAKE3 + CAS
 * lookup-or-insert (with paddr reserve + AEAD-encrypt+write +
 * stm_cas_insert on miss; stm_cas_ref on hit). Caller holds s->lock +
 * has passed wedged/RO guards.
 *
 * On STM_OK:
 *   - out_hash[0..STM_CAS_HASH_LEN) holds BLAKE3-256 of (plain, plain_len).
 *   - Either *out_cas_inserted = true (CAS-miss; this call inserted a
 *     fresh entry with refcount=1 and the chunk's ciphertext is on
 *     fresh allocator-fresh CAS paddrs) OR *out_cas_bumped = true
 *     (CAS-hit; this call bumped an existing entry's refcount).
 *   - Caller MUST drive rollback for this chunk via stm_cas_deref on
 *     out_hash if a SUBSEQUENT step fails (cas_deref undoes the bump
 *     on hit; drives refcount to 0 on miss → auto-GC reclaims at next
 *     sync_commit).
 *
 * On non-OK return:
 *   - Output flags are FALSE.
 *   - Any partial paddr reservations have been freed.
 *   - No CAS-side state committed for this chunk.
 *   - Underlying status returned (STM_ENOENT on lookup miss is
 *     handled internally; surfaced errors are real).
 */
static stm_status cas_chunk_intern_locked(
        stm_sync *s,
        const void *plain, size_t plain_len,
        uint8_t out_hash[STM_CAS_HASH_LEN],
        bool *out_cas_inserted, bool *out_cas_bumped)
{
    *out_cas_inserted = false;
    *out_cas_bumped   = false;
    if (!plain || plain_len == 0) return STM_EINVAL;

    /* BLAKE3-hash the chunk's plaintext. */
    stm_blake3_hash hash;
    stm_blake3(plain, plain_len, &hash);
    /* Reject the all-zero hash defensively. BLAKE3 of any non-empty
     * input is overwhelmingly unlikely to be all-zero (~2^-256), but
     * the CAS index reserves all-zero as a sentinel — surface as
     * STM_ECORRUPT rather than letting cas_insert refuse with
     * STM_EINVAL. */
    bool any_nonzero = false;
    for (size_t i = 0; i < STM_CAS_HASH_LEN; i++) {
        if (hash.bytes[i] != 0) { any_nonzero = true; break; }
    }
    if (!any_nonzero) return STM_ECORRUPT;
    memcpy(out_hash, hash.bytes, STM_CAS_HASH_LEN);

    /* CAS lookup. */
    stm_cas_record cas_rec;
    stm_status ls = stm_cas_lookup(s->cas_idx, out_hash, &cas_rec);
    bool cas_hit = (ls == STM_OK);
    if (!cas_hit && ls != STM_ENOENT) return ls;

    if (cas_hit) {
        /* R60 P3-3: defensive cross-check of stored chunk length
         * vs caller's plain_len. By the BLAKE3 collision-resistance
         * + the CAS invariant (every entry's stored bytes hash to
         * its key), a hit on hash X with cas_rec.length != plain_len
         * implies either a hash collision (cryptographically
         * impossible) or a torn cas_idx record. Either way: refuse
         * with STM_ECORRUPT rather than bumping refcount over an
         * inconsistent entry. The COLD-read path
         * (stm_sync_read_extent_locked, sync.c:4510) does the same
         * check at read time; catching it on intern is the
         * fast-fail position. */
        if (cas_rec.length != plain_len) return STM_ECORRUPT;
        stm_status rs = stm_cas_ref(s->cas_idx, out_hash);
        if (rs != STM_OK) return rs;
        *out_cas_bumped = true;
        return STM_OK;
    }

    /* CAS-miss: reserve fresh paddrs across N devices (per the pool's
     * redundancy profile, capped at STM_CAS_MAX_REPLICAS). */
    uint16_t dev[STM_EXTENT_MAX_REPLICAS];
    size_t n_replicas = sync_replica_targets_locked(s, dev);
    if (n_replicas < 1) return STM_EINVAL;
    if (n_replicas > STM_CAS_MAX_REPLICAS) n_replicas = STM_CAS_MAX_REPLICAS;
    size_t tag_len = stm_aead_tag_len(s->cipher);
    if (tag_len == 0) return STM_EINVAL;
    uint64_t total_bytes = (uint64_t)plain_len + (uint64_t)tag_len;
    uint64_t nblocks = (total_bytes + STM_UB_SIZE - 1u) / STM_UB_SIZE;

    uint64_t paddrs[STM_CAS_MAX_REPLICAS] = {0};
    size_t   n_reserved = 0;

    for (size_t i = 0; i < n_replicas; i++) {
        stm_status as = sync_alloc_reserve_locked(s, s->allocs[dev[i]], nblocks, 0,
                                                  &paddrs[i]);
        if (as != STM_OK) {
            for (size_t j = 0; j < n_reserved; j++)
                sync_alloc_free_reserved(s, s->allocs[dev[j]], false, paddrs[j]);
            return as;
        }
        n_reserved++;
    }

    /* Encrypt+write the chunk. */
    stm_status ws = cas_chunk_encrypt_and_write_locked(
            s, plain, plain_len, paddrs, n_replicas,
            s->current_gen, out_hash);
    if (ws != STM_OK) {
        if (ws == STM_ENOSPC) sync_device_full_here++;
        for (size_t j = 0; j < n_reserved; j++)
            sync_alloc_free_reserved(s, s->allocs[dev[j]], false, paddrs[j]);
        return ws;
    }

    /* Insert CAS entry. cas_insert validates within-set + cross-
     * CAS-entry paddr disjointness; HotColdReplicasDisjoint at the
     * cas-vs-extent boundary is enforced by the allocator-fresh
     * paddrs we just reserved (closes R49 P2-1). */
    stm_status is = stm_cas_insert(s->cas_idx, out_hash,
                                      paddrs, n_replicas,
                                      plain_len, s->current_gen);
    if (is != STM_OK) {
        for (size_t j = 0; j < n_reserved; j++)
            sync_alloc_free_reserved(s, s->allocs[dev[j]], false, paddrs[j]);
        return is;
    }
    *out_cas_inserted = true;
    /* paddrs are now CAS-owned. */
    return STM_OK;
}

/* Migrate a single HOT extent E to one or more COLD chunks per
 * FastCDC. Caller holds s->lock + has passed wedged/RO guards. On
 * failure, any reserved paddrs / inserted CAS entries are rolled back
 * (bumped refcounts decremented; freshly-inserted CAS entries dereffed
 * → auto-GC reclaims at next commit).
 *
 * `extent_snapshot` is a captured copy from the collect pass; we use
 * its fields directly so we don't need to re-look-up E in the live
 * extent_idx (which would race with our own extent_migrate_to_cold).
 *
 * Pipeline (P7-CAS-4b):
 *   1. Read+decrypt E's plaintext.
 *   2. FastCDC-chunk the plaintext, round boundaries to STM_UB_SIZE.
 *   3. Per-chunk pre-flight: BLAKE3 + CAS lookup-or-insert.
 *   4. Atomic hot→colds swap (1-drop + N-insert via the chunked extent
 *      API; K=1 falls through to the existing single-drop+single-insert
 *      API).
 *   5. Drop-route the dropped HOT replicas through
 *      sync_drop_paddr_locked.
 *
 * Default ARCH §6.9.4 CDC params (8 MiB avg / 2 MiB min) at UB v22's
 * 128 KiB recordsize cap yielded K=1 always — preserving P7-CAS-2
 * behavior on default params. At UB v23 (P7-CAS-16, 8 MiB cap) the
 * default params can now produce K ≥ 1 chunks at content-defined
 * boundaries on a single recordsize-bound extent. Tests override CDC
 * params via `<stratum/sync_testing.h>` to exercise multi-chunk
 * migration on smaller plaintexts.
 *
 * Returns STM_OK on success (E is now N COLD records; CAS entries hold
 * each chunk). Returns the underlying status on failure with the live
 * state unchanged for this E (other extents already migrated stay
 * migrated). */
static stm_status migrate_one_extent_locked(stm_sync *s,
                                              const stm_extent_record *E)
{
    if (E->kind != STM_EXTENT_KIND_HOT) return STM_EINVAL;
    if (E->len == 0 || E->len > STM_FS_RECORDSIZE_MAX) return STM_ECORRUPT;
    if ((E->off % STM_UB_SIZE) != 0) return STM_EINVAL;
    if ((E->len % STM_UB_SIZE) != 0) return STM_EINVAL;

    /* Step 1: read+decrypt the hot extent's plaintext. The migrate
     * path operates on HOT extents only (E->kind == HOT validated
     * above), so the COLD-counter-bump branch is never reached;
     * count_for_promotion can be either value. Pass false for
     * symmetry with truncate's internal-read suppression — keeps
     * the convention "internal callers don't count." */
    void *plain = malloc(E->len);
    if (!plain) return STM_ENOMEM;
    size_t got = 0;
    stm_status rs = stm_sync_read_extent_locked(s, E->dataset_id, E->ino,
                                                   E->off, plain,
                                                   E->len, &got,
                                                   /*count_for_promotion=*/false, NULL);
    if (rs != STM_OK || got != E->len) {
        stm_status err = (rs != STM_OK) ? rs : STM_EIO;
        stm_ct_memzero(plain, E->len);
        free(plain);
        return err;
    }

    /* Step 2: FastCDC-chunk + round to STM_UB_SIZE grid. The output
     * boundaries[] holds end-positions; chunk i = plain[bound[i-1] ..
     * bound[i]) with bound[-1] = 0.
     *
     * Cap = E->len / 256 + 8 — generous upper bound. `stm_cdc_make_params`
     * enforces avg >= 1024 B → min = avg/4 >= 256 B is the smallest
     * permitted FastCDC min_size. At UB v23's STM_FS_RECORDSIZE_MAX =
     * 8 MiB the cap is `8388608/256 + 8 = 32776` entries (~256 KiB
     * heap — still negligible); at v22's 128 KiB it was 520 entries. */
    size_t cap = (E->len / 256u) + 8u;
    size_t *boundaries = malloc(cap * sizeof(size_t));
    if (!boundaries) {
        stm_ct_memzero(plain, E->len);
        free(plain);
        return STM_ENOMEM;
    }
    size_t n_raw = stm_cdc_chunk(&s->cdc, (const uint8_t *)plain, E->len,
                                  boundaries, cap);
    size_t n_chunks = round_chunk_boundaries(boundaries, n_raw, E->len);
    /* round_chunk_boundaries always produces >= 1 boundary ending at
     * total; defensive guard. */
    if (n_chunks == 0) {
        free(boundaries);
        stm_ct_memzero(plain, E->len);
        free(plain);
        return STM_ECORRUPT;
    }

    /* Per-chunk state for orchestrating pre-flight + rollback. */
    typedef struct {
        uint8_t  hash[STM_CAS_HASH_LEN];
        bool     cas_inserted;
        bool     cas_bumped;
    } chunk_intern_state;

    chunk_intern_state *st = calloc(n_chunks, sizeof *st);
    if (!st) {
        free(boundaries);
        stm_ct_memzero(plain, E->len);
        free(plain);
        return STM_ENOMEM;
    }

    /* Step 3: per-chunk pre-flight. Track completed chunks for rollback
     * if a later step fails. */
    stm_status pre_rc = STM_OK;
    size_t completed = 0;
    {
        size_t prev = 0;
        for (size_t i = 0; i < n_chunks; i++) {
            size_t end = boundaries[i];
            if (end <= prev || end > E->len) {
                pre_rc = STM_ECORRUPT;       /* defensive */
                break;
            }
            size_t chunk_len = end - prev;
            const uint8_t *cp = (const uint8_t *)plain + prev;

            stm_status cs = cas_chunk_intern_locked(s, cp, chunk_len,
                                                       st[i].hash,
                                                       &st[i].cas_inserted,
                                                       &st[i].cas_bumped);
            if (cs != STM_OK) {
                pre_rc = cs;
                break;
            }
            completed = i + 1;
            prev = end;
        }
    }

    if (pre_rc != STM_OK) {
        for (size_t i = 0; i < completed; i++) {
            if (st[i].cas_inserted || st[i].cas_bumped) {
                (void)stm_cas_deref(s->cas_idx, st[i].hash);
            }
        }
        free(st);
        free(boundaries);
        stm_ct_memzero(plain, E->len);
        free(plain);
        return pre_rc;
    }

    /* Plaintext no longer needed; wipe before extent-tree mutation. */
    stm_ct_memzero(plain, E->len);
    free(plain);
    plain = NULL;

    /* Step 4: atomic hot→cold(s) swap. K=1 falls through to the single-
     * drop+single-insert API (P7-CAS-2 / pre-P7-CAS-4b behavior); K>=2
     * uses the chunked API (P7-CAS-4b). The src extent's gen / key_id /
     * origin_* are inherited so each COLD record's identity matches the
     * HOT record it replaced. link_gen advances to current_gen so send
     * filters see this txg's migration as a fresh modification. */
    uint64_t dropped_paddrs[STM_EXTENT_MAX_REPLICAS] = {0};
    uint8_t  n_dropped = 0;
    stm_status ms = STM_OK;

    if (n_chunks == 1) {
        ms = stm_extent_migrate_to_cold(s->extent_idx,
                                            E->dataset_id, E->ino,
                                            E->off, E->len,
                                            st[0].hash,
                                            E->gen, E->key_id,
                                            E->origin_dataset_id,
                                            E->origin_ino,
                                            E->origin_off,
                                            s->current_gen,
                                            dropped_paddrs, &n_dropped);
    } else {
        stm_extent_cold_chunk *chunks_arr =
            calloc(n_chunks, sizeof(stm_extent_cold_chunk));
        if (!chunks_arr) {
            for (size_t i = 0; i < n_chunks; i++) {
                if (st[i].cas_inserted || st[i].cas_bumped) {
                    (void)stm_cas_deref(s->cas_idx, st[i].hash);
                }
            }
            free(st);
            free(boundaries);
            return STM_ENOMEM;
        }
        size_t prev = 0;
        for (size_t i = 0; i < n_chunks; i++) {
            chunks_arr[i].off = E->off + prev;
            chunks_arr[i].len = boundaries[i] - prev;
            memcpy(chunks_arr[i].content_hash, st[i].hash, STM_CAS_HASH_LEN);
            prev = boundaries[i];
        }
        ms = stm_extent_migrate_to_cold_chunked(s->extent_idx,
                                                   E->dataset_id, E->ino,
                                                   E->off, E->len,
                                                   chunks_arr, n_chunks,
                                                   E->gen, E->key_id,
                                                   E->origin_dataset_id,
                                                   E->origin_ino,
                                                   E->origin_off,
                                                   s->current_gen,
                                                   dropped_paddrs, &n_dropped);
        free(chunks_arr);
    }

    if (ms == STM_EWEDGED) {
        /* The index names some chunks and no longer the HOT record:
         * keep the chunks' refs and the record's blocks, and let no
         * commit take the index. */
        free(st);
        free(boundaries);
        sync_wedge_locked(s);
        return STM_EWEDGED;
    }
    if (ms != STM_OK) {
        for (size_t i = 0; i < n_chunks; i++) {
            if (st[i].cas_inserted || st[i].cas_bumped) {
                (void)stm_cas_deref(s->cas_idx, st[i].hash);
            }
        }
        free(st);
        free(boundaries);
        return ms;
    }

    free(st);
    free(boundaries);

    /* Step 5: drop-route the dropped HOT replicas. Best-effort drain
     * mirrors stm_sync_write_extent_locked / stm_sync_truncate. */
    stm_status drop_err = STM_OK;
    for (uint8_t i = 0; i < n_dropped; i++) {
        stm_status drs = sync_drop_paddr_locked(s, E->dataset_id,
                                                   dropped_paddrs[i], E->gen);
        if (drs != STM_OK && drop_err == STM_OK) drop_err = drs;
    }
    /* As the write's index commit: a failed drop after the index changed
     * wedges. */
    if (drop_err != STM_OK) {
        sync_wedge_locked(s);
        return STM_EWEDGED;
    }
    return STM_OK;
}

/* P7-CAS-17 helper: migrate ALL HOT extents at (ds, ino) atomically with
 * cross-extent FastCDC.
 *
 * Pre-call invariants enforced by `stm_sync_migrate_to_cold`:
 *   - All extents at (ds, ino) are HOT (no COLD: caller falls back to
 *     per-extent migrate for mixed inputs).
 *   - The N HOT extents tile [first.off, first.off + total_len)
 *     contiguously (no sparse gaps; caller falls back for sparse files).
 *   - total_len ≤ STM_SYNC_MIGRATE_WHOLE_INO_MAX_BYTES (caller-enforced).
 *   - records[] is sorted ascending by off (caller-sorted).
 *
 * Pipeline:
 *   1. Allocate a contiguous concat buffer sized total_len.
 *   2. For each source HOT extent in offset order: read+decrypt into the
 *      concat at the appropriate offset.
 *   3. Run FastCDC on the concat → boundaries[].
 *   4. Round to STM_UB_SIZE grid.
 *   5. Per-chunk: BLAKE3 + cas_chunk_intern_locked. Track completed for
 *      rollback.
 *   6. Atomic N-drop + K-insert via stm_extent_migrate_whole_ino_to_cold.
 *      On failure, deref every interned chunk to roll back CAS state.
 *   7. Drop-route every dropped HOT paddr.
 *
 * Stamp values for new COLD records:
 *   - link_gen = s->current_gen (the migrate's commit gen).
 *   - key_id = HOT extent's stamped key_id. Because all N HOT extents
 *     share the same dataset, they all stamp the same dataset CURRENT
 *     key_id at write time. The first record's key_id is canonical;
 *     a defensive cross-check rejects mixed key_ids as STM_ECORRUPT.
 *
 * The first-record key_id approach is safe: dataset CURRENT advances at
 * key rotation, but extents written at the same gen all stamp the same
 * key_id (the dataset's CURRENT at that gen). Mixed key_ids across HOT
 * extents at the same (ds, ino) would imply a write spanning a key
 * rotation — possible in principle but a corruption signal at migrate
 * time because key rotation is a rare admin operation, not a per-write
 * event.
 */
static stm_status migrate_whole_ino_locked(stm_sync *s,
                                              uint64_t dataset_id,
                                              uint64_t ino,
                                              const stm_extent_record *records,
                                              size_t n_records,
                                              uint64_t total_len)
{
    /* Step 0: cross-check that all source records share key_id.
     *
     * R68 P2 fix: when keys diverge — the legitimate post-rotation case
     * where pre-rotation HOT extents stamped the OLD key_id and post-
     * rotation HOT extents stamped the NEW one — return STM_ENOTSUPPORTED
     * (a "fall back to per-extent" signal the dispatcher catches),
     * NOT STM_ECORRUPT. STM_ECORRUPT is reserved for actual corruption;
     * mixed keys are a non-pathological state that per-extent migrate
     * handles natively (each per-extent call inherits the source's
     * key_id). Misclassifying as ECORRUPT could let an aggressive
     * caller wedge the volume on a benign post-rotation pattern.
     *
     * Records written in different transactions, or reflinked from
     * different files, differ in gen or origin just as legitimately;
     * whole-file chunks would have to pick one, so these fall back too. */
    uint64_t canonical_key_id = records[0].key_id;
    for (size_t i = 1; i < n_records; i++) {
        if (records[i].key_id != canonical_key_id ||
            records[i].gen != records[0].gen ||
            records[i].origin_dataset_id != records[0].origin_dataset_id ||
            records[i].origin_ino != records[0].origin_ino)
            return STM_ENOTSUPPORTED;
    }

    /* Step 1: allocate concat buffer. */
    if (total_len == 0 || total_len > STM_SYNC_MIGRATE_WHOLE_INO_MAX_BYTES)
        return STM_EINVAL;
    void *concat = malloc(total_len);
    if (!concat) return STM_ENOMEM;

    /* Step 2: read+decrypt each HOT extent into the concat. The records
     * are pre-sorted ascending by off; offsets are contiguous starting
     * at records[0].off. */
    uint64_t base_off  = records[0].off;
    size_t   concat_pos = 0;
    for (size_t i = 0; i < n_records; i++) {
        const stm_extent_record *e = &records[i];
        if (e->kind != STM_EXTENT_KIND_HOT) {
            stm_ct_memzero(concat, total_len);
            free(concat);
            return STM_ECORRUPT;          /* defensive */
        }
        if (e->off != base_off + concat_pos) {
            stm_ct_memzero(concat, total_len);
            free(concat);
            return STM_ECORRUPT;          /* contiguity invariant lost */
        }
        size_t got = 0;
        stm_status rs = stm_sync_read_extent_locked(s, dataset_id, ino,
                                                       e->off,
                                                       (uint8_t *)concat + concat_pos,
                                                       e->len, &got,
                                                       /*count_for_promotion=*/false, NULL);
        if (rs != STM_OK || got != e->len) {
            stm_status err = (rs != STM_OK) ? rs : STM_EIO;
            stm_ct_memzero(concat, total_len);
            free(concat);
            return err;
        }
        concat_pos += e->len;
    }
    if (concat_pos != total_len) {
        stm_ct_memzero(concat, total_len);
        free(concat);
        return STM_ECORRUPT;
    }

    /* Step 3: FastCDC on the concat. Cap = total_len/256 + 8 — same shape
     * as `migrate_one_extent_locked`'s cap math; bounded by the small-
     * params floor (avg=1024 → min=256) at 64 MiB / 256 = 262152 entries
     * (~2 MiB heap — still negligible). */
    size_t cap = (size_t)(total_len / 256u) + 8u;
    size_t *boundaries = malloc(cap * sizeof(size_t));
    if (!boundaries) {
        stm_ct_memzero(concat, total_len);
        free(concat);
        return STM_ENOMEM;
    }
    size_t n_raw = stm_cdc_chunk(&s->cdc, (const uint8_t *)concat,
                                  (size_t)total_len, boundaries, cap);
    size_t n_chunks = round_chunk_boundaries(boundaries, n_raw, (size_t)total_len);
    n_chunks = sync_cap_chunks(s, boundaries, n_chunks, cap);
    if (n_chunks == 0) {
        free(boundaries);
        stm_ct_memzero(concat, total_len);
        free(concat);
        return STM_ECORRUPT;
    }

    /* Step 4: per-chunk pre-flight. CAS-intern each chunk; track for rollback. */
    typedef struct {
        uint8_t  hash[STM_CAS_HASH_LEN];
        bool     cas_inserted;
        bool     cas_bumped;
    } chunk_intern_state;

    chunk_intern_state *st = calloc(n_chunks, sizeof *st);
    if (!st) {
        free(boundaries);
        stm_ct_memzero(concat, total_len);
        free(concat);
        return STM_ENOMEM;
    }

    stm_status pre_rc = STM_OK;
    size_t completed = 0;
    {
        size_t prev = 0;
        for (size_t i = 0; i < n_chunks; i++) {
            size_t end = boundaries[i];
            if (end <= prev || end > (size_t)total_len) {
                pre_rc = STM_ECORRUPT;
                break;
            }
            size_t chunk_len = end - prev;
            const uint8_t *cp = (const uint8_t *)concat + prev;
            stm_status cs = cas_chunk_intern_locked(s, cp, chunk_len,
                                                       st[i].hash,
                                                       &st[i].cas_inserted,
                                                       &st[i].cas_bumped);
            if (cs != STM_OK) {
                pre_rc = cs;
                break;
            }
            completed = i + 1;
            prev = end;
        }
    }

    if (pre_rc != STM_OK) {
        for (size_t i = 0; i < completed; i++) {
            if (st[i].cas_inserted || st[i].cas_bumped)
                (void)stm_cas_deref(s->cas_idx, st[i].hash);
        }
        free(st);
        free(boundaries);
        stm_ct_memzero(concat, total_len);
        free(concat);
        return pre_rc;
    }

    /* Concat plaintext no longer needed; wipe before extent-tree mutation. */
    stm_ct_memzero(concat, total_len);
    free(concat);

    /* Step 5: build chunks_arr[] for the atomic API. The chunks tile
     * [base_off, base_off + total_len) at content-defined boundaries
     * (rounded to STM_UB_SIZE). */
    stm_extent_cold_chunk *chunks_arr =
        calloc(n_chunks, sizeof(stm_extent_cold_chunk));
    if (!chunks_arr) {
        for (size_t i = 0; i < n_chunks; i++) {
            if (st[i].cas_inserted || st[i].cas_bumped)
                (void)stm_cas_deref(s->cas_idx, st[i].hash);
        }
        free(st);
        free(boundaries);
        return STM_ENOMEM;
    }
    {
        size_t prev = 0;
        for (size_t i = 0; i < n_chunks; i++) {
            chunks_arr[i].off = base_off + prev;
            chunks_arr[i].len = boundaries[i] - prev;
            memcpy(chunks_arr[i].content_hash, st[i].hash, STM_CAS_HASH_LEN);
            prev = boundaries[i];
        }
    }

    /* Step 6: atomic N-drop + K-insert via the new extent-index API. */
    uint64_t *dropped_paddrs = NULL;
    uint64_t *dropped_gens = NULL;
    size_t   n_dropped = 0;
    stm_status ms = stm_extent_migrate_whole_ino_to_cold(s->extent_idx,
                                                            dataset_id, ino,
                                                            chunks_arr, n_chunks,
                                                            canonical_key_id,
                                                            s->current_gen,
                                                            &dropped_paddrs,
                                                            &n_dropped,
                                                            &dropped_gens);
    free(chunks_arr);

    if (ms == STM_EWEDGED) {
        /* As the per-extent path: keep the refs and the blocks. */
        free(dropped_paddrs);
        free(dropped_gens);
        free(st);
        free(boundaries);
        sync_wedge_locked(s);
        return STM_EWEDGED;
    }
    if (ms != STM_OK) {
        for (size_t i = 0; i < n_chunks; i++) {
            if (st[i].cas_inserted || st[i].cas_bumped)
                (void)stm_cas_deref(s->cas_idx, st[i].hash);
        }
        free(st);
        free(boundaries);
        return ms;
    }

    free(st);
    free(boundaries);

    /* Step 7: drop-route the dropped HOT replicas. Best-effort drain. */
    stm_status drop_err = STM_OK;
    for (size_t i = 0; i < n_dropped; i++) {
        stm_status drs = sync_drop_paddr_locked(s, dataset_id,
                                                   dropped_paddrs[i],
                                                   dropped_gens[i]);
        if (drs != STM_OK && drop_err == STM_OK) drop_err = drs;
    }
    free(dropped_paddrs);
    free(dropped_gens);
    if (drop_err != STM_OK) {
        sync_wedge_locked(s);
        return STM_EWEDGED;
    }
    return STM_OK;
}

stm_status stm_sync_migrate_to_cold(stm_sync *s,
                                       uint64_t dataset_id, uint64_t ino)
{
    return stm_sync_migrate_to_cold_gated(s, dataset_id, ino, NULL, NULL);
}

stm_status stm_sync_migrate_to_cold_gated(stm_sync *s, uint64_t dataset_id,
                                          uint64_t ino,
                                          stm_sync_migrate_gate gate,
                                          void *gate_ctx)
{
    if (!s) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    if (!s->cas_idx)  { pthread_mutex_unlock(&s->lock); return STM_EINVAL;  }
    stm_status sealed_rc = sync_refuse_cas_for_sealed_locked(s, dataset_id);
    if (sealed_rc != STM_OK) { pthread_mutex_unlock(&s->lock); return sealed_rc; }

    /* Phase 1: collect HOT extents + count COLDs at (ds, ino). */
    migrate_collect_ctx cx = { .err = STM_OK };
    stm_status its = stm_extent_iter(s->extent_idx, dataset_id, ino,
                                     migrate_collect_cb, &cx);
    if (its != STM_OK || cx.err != STM_OK) {
        free(cx.records);
        pthread_mutex_unlock(&s->lock);
        return cx.err != STM_OK ? cx.err : its;
    }
    if (cx.n == 0) {
        /* No hot extents — either the file is empty or already cold.
         * Treat as success (idempotent). */
        free(cx.records);
        pthread_mutex_unlock(&s->lock);
        return STM_OK;
    }

    /* P7-CAS-17 dispatch decision: cross-extent FastCDC if all-HOT,
     * within byte budget, and contiguous (no sparse gaps). Else
     * fall back to per-extent migrate for partial / oversized /
     * sparse cases. */
    bool can_use_whole_ino =
        (cx.cold_count == 0u) &&
        (cx.hot_total_len <= STM_SYNC_MIGRATE_WHOLE_INO_MAX_BYTES);

    if (can_use_whole_ino) {
        /* Sort cx.records ascending by off (insertion sort — N typically
         * 1..8 for a recordsize-bounded file ≤ 64 MiB / 8 MiB extent). */
        for (size_t i = 1; i < cx.n; i++) {
            stm_extent_record key = cx.records[i];
            size_t j = i;
            while (j > 0 && cx.records[j - 1].off > key.off) {
                cx.records[j] = cx.records[j - 1];
                j--;
            }
            cx.records[j] = key;
        }
        /* Verify contiguity. If sparse → fall back. */
        bool contiguous = true;
        uint64_t cursor = cx.records[0].off;
        for (size_t i = 0; i < cx.n; i++) {
            if (cx.records[i].off != cursor) { contiguous = false; break; }
            if (cursor > UINT64_MAX - cx.records[i].len) {
                contiguous = false; break;
            }
            cursor += cx.records[i].len;
        }
        stm_status ga = STM_ENOTSUPPORTED;
        if (contiguous && migrate_records_uniform(cx.records, cx.n))
            ga = gate ? gate(gate_ctx, cx.records, cx.n,
                             sync_cold_chunks_max(s, cx.hot_total_len))
                      : STM_OK;
        if (ga != STM_OK && ga != STM_ENOTSUPPORTED) {
            free(cx.records);
            pthread_mutex_unlock(&s->lock);
            return ga;
        }
        if (ga == STM_OK) {
            stm_status whole_rc = migrate_whole_ino_locked(s, dataset_id, ino,
                                                              cx.records, cx.n,
                                                              cx.hot_total_len);
            if (whole_rc != STM_ENOTSUPPORTED) {
                /* Cross-extent path either succeeded or hit a real error
                 * (STM_ENOMEM / STM_EIO / STM_EBADTAG / STM_ECORRUPT /
                 * STM_EOVERFLOW). Either way, propagate up — the per-
                 * extent fallback would not improve a real error. */
                free(cx.records);
                pthread_mutex_unlock(&s->lock);
                return whole_rc;
            }
            /* R68 P2: STM_ENOTSUPPORTED from migrate_whole_ino_locked
             * is the "fall back to per-extent" signal — emitted by
             * mixed-key_id (post-rotation) and by the extent-index
             * primitive on mixed-cold or sparse-tiling races (race
             * with concurrent migrate; would be a defensive surface).
             * Per-extent migrate handles all of those cases natively;
             * fall through. */
        }
        /* Sparse / fell-back — fall through to per-extent. */
    }

    /* Phase 2 fallback: per-extent migration. Each call commits
     * independently; partial-failure-then-retry resumes from the first
     * un-migrated extent. */
    stm_status apply_rc = STM_OK;
    for (size_t i = 0; i < cx.n; i++) {
        stm_status one = gate
            ? gate(gate_ctx, &cx.records[i], 1u,
                   sync_cold_chunks_max(s, cx.records[i].len))
            : STM_OK;
        if (one == STM_OK) one = migrate_one_extent_locked(s, &cx.records[i]);
        if (one != STM_OK) {
            apply_rc = one;
            break;
        }
    }

    free(cx.records);
    pthread_mutex_unlock(&s->lock);
    return apply_rc;
}

/* P7-CAS-9: receiver-side cold-extent application. Called from
 * stm_recv_apply when a wire record carries STM_SEND_FLAG_COLD.
 *
 * The sender computed BLAKE3-256 over the source plaintext at write
 * time (or at migrate-to-cold time) and placed the hash on the wire
 * alongside the plaintext. The receiver must:
 *
 *   1. Verify BLAKE3-256(received_plain) == claimed_hash. The
 *      stream-level BLAKE3 csum (END record) protects against
 *      in-flight tampering of the bytes, but a sender lying about
 *      the hash would still pass that check while violating the
 *      CAS invariant "hash X stores bytes hashing to X" once the
 *      cold record is installed.
 *
 *   2. Hand the verified plaintext to cas_chunk_intern_locked
 *      (which re-hashes and CAS lookup-or-inserts under the
 *      target's pool metadata key + stm_ad_cas).
 *
 *   3. Insert a COLD extent record at (target_ds, ino, off, len).
 *      Receiver-side gen / key_id / origin are stamped fresh
 *      (target's current_gen, target dataset's CURRENT key_id,
 *      origin = (target_ds, ino, off)). Cold-record-decryption
 *      doesn't depend on key_id (CAS chunks are encrypted under
 *      the pool metadata key per ARCH §7.6.3); key_id is recorded
 *      for symmetry with HOT records and to satisfy the keyschema
 *      sweep's invariant that every live extent's key_id maps to
 *      a known DEK.
 *
 * Rollback on extent_write_cold failure: the cas_chunk_intern's
 * cas_ref or freshly-inserted entry is deref'd to keep cas_idx
 * state unchanged. (cas_chunk_intern internally rolls back on
 * its own failures, so we only need to rollback ON its success
 * followed by extent_write_cold's failure.)
 *
 * Locking mirrors stm_sync_migrate_to_cold's per-extent loop body. */
/* Every producer keeps extent records on the 4 KiB grid (the write, the
 * migrate's chunk rounding, the truncate's kept prefix), and the truncate
 * and the migrate refuse a record off it: the receive takes no other. */
static stm_status sync_recv_on_grid_locked(const stm_sync *s, uint64_t off,
                                           uint64_t len)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s->recv_admits_offgrid_for_test) return STM_OK;
#else
    (void)s;
#endif
    if ((off % STM_UB_SIZE) != 0u || (len % STM_UB_SIZE) != 0u)
        return STM_EINVAL;
    return STM_OK;
}

stm_status stm_sync_recv_cold_extent(
        stm_sync *s,
        uint64_t target_dataset_id,
        uint64_t ino,
        uint64_t off,
        uint64_t len,
        const uint8_t claimed_hash[32],
        const void *plain,
        size_t plain_len)
{
    if (!s || !plain || !claimed_hash)         return STM_EINVAL;
    if (target_dataset_id == 0u || ino == 0u)  return STM_EINVAL;
    if (plain_len == 0u || len != plain_len)   return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    stm_status grid_rc = sync_recv_on_grid_locked(s, off, len);
    if (grid_rc != STM_OK) { pthread_mutex_unlock(&s->lock); return grid_rc; }
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    if (!s->cas_idx)  { pthread_mutex_unlock(&s->lock); return STM_EINVAL;  }
    stm_status sealed_rc = sync_refuse_cas_for_sealed_locked(s, target_dataset_id);
    if (sealed_rc != STM_OK) { pthread_mutex_unlock(&s->lock); return sealed_rc; }

    /* Step 1: verify wire hash against re-hash of received plaintext.
     * cas_chunk_intern_locked also computes BLAKE3 internally, but
     * by the time it does the CAS lookup-or-insert it would already
     * have committed to its own hash; we want to FAIL FAST before
     * any CAS state mutation if the wire was lying. */
    {
        stm_blake3_hash verify;
        stm_blake3(plain, plain_len, &verify);
        if (memcmp(verify.bytes, claimed_hash, STM_CAS_HASH_LEN) != 0) {
            pthread_mutex_unlock(&s->lock);
            return STM_EBADTAG;
        }
    }

    /* Step 2: CAS lookup-or-insert under target's pool metadata
     * key + stm_ad_cas. cas_chunk_intern_locked rolls back its own
     * partial state on failure (see its definition). */
    uint8_t out_hash[STM_CAS_HASH_LEN];
    bool cas_inserted = false, cas_bumped = false;
    stm_status cs = cas_chunk_intern_locked(s, plain, plain_len,
                                              out_hash,
                                              &cas_inserted, &cas_bumped);
    if (cs != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        return cs;
    }
    /* Internal hash MUST match the verified wire hash by transitivity
     * (we just verified BLAKE3(plain) == claimed_hash; cas_chunk_intern
     * computes BLAKE3(plain) which equals the same). Defensive
     * check — a future BLAKE3 impl change that diverges between the
     * two callsites would silently break the CAS invariant. */
    if (memcmp(out_hash, claimed_hash, STM_CAS_HASH_LEN) != 0) {
        /* Rollback the just-completed CAS-state mutation. */
        (void)stm_cas_deref(s->cas_idx, out_hash);
        pthread_mutex_unlock(&s->lock);
        return STM_ECORRUPT;
    }

    /* Step 3: insert COLD extent record on the target. Receiver-side
     * gen / origin are stamped fresh; key_id resolves to the target
     * dataset's CURRENT (matches HOT recv via stm_sync_write_extent
     * — keeps the keyschema-sweep invariant whole). */
    uint64_t key_id = 0u;
    {
        stm_status ks = stm_keyschema_lookup_current(
                (const stm_keyschema *)s->keyschema,
                target_dataset_id, &key_id, /*out_wrapper=*/NULL,
                /*out_wrapped=*/NULL, /*out_cap=*/0, /*out_len=*/NULL);
        if (ks != STM_OK) {
            (void)stm_cas_deref(s->cas_idx, out_hash);
            pthread_mutex_unlock(&s->lock);
            return ks;
        }
    }

    stm_status ws = stm_extent_write_cold(s->extent_idx,
                                             target_dataset_id, ino,
                                             off, len,
                                             out_hash,
                                             /*gen=*/s->current_gen,
                                             /*key_id=*/key_id,
                                             /*origin_*=*/target_dataset_id,
                                             ino, off,
                                             /*link_gen=*/s->current_gen);
    if (ws != STM_OK) {
        (void)stm_cas_deref(s->cas_idx, out_hash);
        pthread_mutex_unlock(&s->lock);
        return ws;
    }

    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

/* P7-CAS-10: out-of-band chunk store recv primitives. Composition
 * over cas_chunk_intern_locked (CHUNK side), stm_cas_lookup +
 * stm_cas_ref + stm_extent_write_cold (EXTENT-by-hash side), and
 * stm_cas_deref (release). No new cas state machine — the wire
 * shape changes only how the same operations are sequenced. */

stm_status stm_sync_recv_cold_chunk(stm_sync *s,
                                       const uint8_t claimed_hash[32],
                                       const void *plain,
                                       size_t plain_len)
{
    if (!s || !claimed_hash || !plain) return STM_EINVAL;
    if (plain_len == 0u)               return STM_EINVAL;
    /* R61 P3-1: cap plain_len at the wire-protocol's per-chunk
     * plaintext maximum. recv-side `apply_chunk` enforces this on the
     * wire-derived path, but a direct programmatic caller (test or
     * future feature) could pass an oversized buffer and have
     * `cas_chunk_intern_locked` fail downstream through the allocator
     * with a less-targeted error. Defense-in-depth mirroring
     * `stm_sync_recv_cold_extent`'s `len != plain_len` cross-check. */
    if (plain_len > (size_t)STM_SEND_CHUNK_PLAIN_MAX) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    if (!s->cas_idx)  { pthread_mutex_unlock(&s->lock); return STM_EINVAL;  }

    /* Step 1: BLAKE3-verify against the claimed wire hash, BEFORE any
     * cas state mutation. cas_chunk_intern_locked also computes BLAKE3
     * internally, but it commits to its own re-hash for the CAS
     * lookup-or-insert; verifying first ensures we never mutate cas
     * state on a sender that lied about the hash. */
    {
        stm_blake3_hash verify;
        stm_blake3(plain, plain_len, &verify);
        if (memcmp(verify.bytes, claimed_hash, STM_CAS_HASH_LEN) != 0) {
            pthread_mutex_unlock(&s->lock);
            return STM_EBADTAG;
        }
    }

    /* Step 2: CAS lookup-or-insert. cas_chunk_intern_locked rolls back
     * its own partial state on failure (allocator reservations are
     * freed; cas_insert is not called). */
    uint8_t out_hash[STM_CAS_HASH_LEN];
    bool cas_inserted = false, cas_bumped = false;
    stm_status cs = cas_chunk_intern_locked(s, plain, plain_len,
                                              out_hash,
                                              &cas_inserted, &cas_bumped);
    if (cs != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        return cs;
    }
    /* Defensive transitivity check (mirrors stm_sync_recv_cold_extent). */
    if (memcmp(out_hash, claimed_hash, STM_CAS_HASH_LEN) != 0) {
        (void)stm_cas_deref(s->cas_idx, out_hash);
        pthread_mutex_unlock(&s->lock);
        return STM_ECORRUPT;
    }

    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

stm_status stm_sync_recv_cold_extent_ref(stm_sync *s,
                                            uint64_t target_dataset_id,
                                            uint64_t ino,
                                            uint64_t off,
                                            uint64_t len,
                                            const uint8_t claimed_hash[32])
{
    if (!s || !claimed_hash)                                 return STM_EINVAL;
    if (target_dataset_id == 0u || ino == 0u || len == 0u)   return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    stm_status grid_rc = sync_recv_on_grid_locked(s, off, len);
    if (grid_rc != STM_OK) { pthread_mutex_unlock(&s->lock); return grid_rc; }
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    if (s->read_only) { pthread_mutex_unlock(&s->lock); return STM_EROFS;   }
    if (!s->cas_idx)  { pthread_mutex_unlock(&s->lock); return STM_EINVAL;  }
    stm_status sealed_rc = sync_refuse_cas_for_sealed_locked(s, target_dataset_id);
    if (sealed_rc != STM_OK) { pthread_mutex_unlock(&s->lock); return sealed_rc; }

    /* Step 1: cas_lookup must HIT — the sender's protocol promise is
     * that every COLD EXTENT's hash was preceded by a CHUNK record in
     * the same stream. STM_ENOENT here means out-of-order or missing
     * CHUNK record (sender bug or hostile stream); STM_ECORRUPT is
     * the right surface (matches send_recv.h's stream-ordering
     * invariant). */
    stm_cas_record cas_rec;
    stm_status ls = stm_cas_lookup(s->cas_idx, claimed_hash, &cas_rec);
    if (ls != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        if (ls == STM_ENOENT) return STM_ECORRUPT;
        return ls;
    }
    /* Defensive: cas_rec.length pins the chunk's true length; an
     * EXTENT whose `len` mismatches indicates either a hash collision
     * (cryptographically impossible per BLAKE3) or a torn cas_idx
     * record. Refuse rather than installing an extent record whose
     * len != chunk bytes. */
    if (cas_rec.length != len) {
        pthread_mutex_unlock(&s->lock);
        return STM_ECORRUPT;
    }

    /* Step 2: bump refcount. Models cas.tla::MigrateToCold's HIT
     * branch — the EXTENT record installation IS the dedup-hit
     * action. */
    stm_status rs = stm_cas_ref(s->cas_idx, claimed_hash);
    if (rs != STM_OK) {
        pthread_mutex_unlock(&s->lock);
        return rs;
    }

    /* Step 3: resolve target dataset's CURRENT key_id (mirrors
     * stm_sync_recv_cold_extent / stm_sync_write_extent — every COLD
     * extent records the target dataset's CURRENT key_id at write
     * time so the keyschema-sweep invariant holds). */
    uint64_t key_id = 0u;
    {
        stm_status ks = stm_keyschema_lookup_current(
                (const stm_keyschema *)s->keyschema,
                target_dataset_id, &key_id, /*out_wrapper=*/NULL,
                /*out_wrapped=*/NULL, /*out_cap=*/0, /*out_len=*/NULL);
        if (ks != STM_OK) {
            (void)stm_cas_deref(s->cas_idx, claimed_hash);
            pthread_mutex_unlock(&s->lock);
            return ks;
        }
    }

    /* Step 4: insert COLD extent record on the target. Stamping
     * matches stm_sync_recv_cold_extent's posture. */
    stm_status ws = stm_extent_write_cold(s->extent_idx,
                                             target_dataset_id, ino,
                                             off, len,
                                             claimed_hash,
                                             /*gen=*/s->current_gen,
                                             /*key_id=*/key_id,
                                             /*origin_*=*/target_dataset_id,
                                             ino, off,
                                             /*link_gen=*/s->current_gen);
    if (ws != STM_OK) {
        (void)stm_cas_deref(s->cas_idx, claimed_hash);
        pthread_mutex_unlock(&s->lock);
        return ws;
    }

    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

stm_status stm_sync_recv_cold_chunk_release(stm_sync *s,
                                               const uint8_t claimed_hash[32])
{
    if (!s || !claimed_hash) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    if (!s->cas_idx) { pthread_mutex_unlock(&s->lock); return STM_EINVAL; }
    /* Note: deliberately do NOT refuse on wedged/read-only here —
     * recv_close needs to drain its chunks_seen regardless of sync
     * state, and stm_cas_deref is a pure cas_idx mutation that
     * doesn't touch bdev I/O. A wedged sync that never commits
     * leaves the deref un-persisted, which is exactly the same
     * outcome as never calling release. */
    stm_status ds = stm_cas_deref(s->cas_idx, claimed_hash);
    pthread_mutex_unlock(&s->lock);
    return ds;
}

/* ===========================================================================
 * P7-CAS-11: promotion (cold → hot) data plane.
 *
 * Models cas.tla::RehydrateOnWrite atomically per-extent; the per-ino
 * driver loops over COLD extents at (ds, ino) and applies the
 * transition to each. Compositionally identical to the existing
 * auto-rehydrate path (stm_sync_write_extent_locked's COLD-overlap
 * bookend) but without the write trigger — promotion is initiated by
 * the read-frequency heuristic, not by an overlapping write. No spec
 * extension required.
 * =========================================================================== */

/* The longest COLD record the promote takes, in recordsizes; the cold tier
 * stores records up to 16 MiB. */
#define SYNC_PROMOTE_PIECES_MAX 4u

/* One promote of a COLD record: the record as it was found, its content
 * index entry, the devices holding its chunk (promote_resolve_bdevs), and
 * one write reservation per part of at most the recordsize. */
typedef struct {
    stm_extent_record      rec;
    stm_cas_record         cas;
    stm_bdev              *cold_bd[STM_CAS_MAX_REPLICAS];
    sync_write_reservation res[SYNC_PROMOTE_PIECES_MAX];
    size_t                 n_parts;
} sync_promote_job;

/* The parts' reservations back, nothing written to them. Caller holds
 * s->lock. */
static void promote_unreserve_locked(stm_sync *s, sync_promote_job *j)
{
    for (size_t k = j->n_parts; k-- != 0u;) {
        sync_write_unreserve_locked(s, false, &j->res[k]);
        stm_ct_memzero(j->res[k].dek, sizeof j->res[k].dek);
    }
    j->n_parts = 0;
}

/* The parts' blocks go back, written to or not (sync_write_reserve_rollback).
 * With or without s->lock. */
static void promote_rollback(stm_sync *s, sync_promote_job *j)
{
    for (size_t k = j->n_parts; k-- != 0u;)
        sync_write_reserve_rollback(s, &j->res[k]);
    j->n_parts = 0;
}

/* Whether C may be promoted, and its chunk's content index entry. Caller
 * holds s->lock and has passed the wedged/RO + cas_idx guards. */
static stm_status promote_check_locked(stm_sync *s, sync_promote_job *j,
                                       bool *rec_bad)
{
    const stm_extent_record *C = &j->rec;
    if (C->kind != STM_EXTENT_KIND_COLD) return STM_EINVAL;
    if (C->len == 0u ||
        C->len > SYNC_PROMOTE_PIECES_MAX * (uint64_t)STM_FS_RECORDSIZE_MAX)
        return sync_rec_bad(rec_bad, STM_ECORRUPT);
    if ((C->off % STM_UB_SIZE) != 0u) return STM_EINVAL;
    if ((C->len % STM_UB_SIZE) != 0u) return STM_EINVAL;
    /* A record another dataset first wrote, user-sealed, would go under
     * this one's key (a pool-keyed clone's share of a home): the home's
     * bytes where the pool unwraps them, served while it is locked. */
    if (C->origin_dataset_id != 0u && C->origin_dataset_id != C->dataset_id) {
        bool osealed = false;
        stm_status os = sync_dataset_user_sealed_locked(s, C->origin_dataset_id,
                                                        &osealed);
        if (os != STM_OK) return os;
        if (osealed) return STM_ENOTSUPPORTED;
    }
    stm_status ls = stm_cas_lookup(s->cas_idx, C->content_hash, &j->cas);
    if (ls == STM_ENOENT) return sync_rec_bad(rec_bad, STM_ECORRUPT);
    if (ls != STM_OK) return ls;
    if (j->cas.length != C->len) return sync_rec_bad(rec_bad, STM_ECORRUPT);
    if (j->cas.n_replicas < 1
        || j->cas.n_replicas > STM_CAS_MAX_REPLICAS)
        return sync_rec_bad(rec_bad, STM_ECORRUPT);
    return STM_OK;
}

/* The devices holding C's chunk, good while the caller holds s->lock or
 * the pool's shared lock: a removal clears the slot under both, and its
 * caller may close the device once that returns
 * (stm_sync_finish_evacuation). */
static void promote_resolve_bdevs(stm_sync *s, sync_promote_job *j)
{
    for (uint8_t i = 0; i < j->cas.n_replicas; i++)
        j->cold_bd[i] = stm_pool_device_bdev(
                s->pool, stm_paddr_device(j->cas.paddrs[i]));
}

/* A reservation for every part, in one s->lock hold, so the parts share
 * one write_gen, one key and one replica count: the swap stamps one of
 * each, and the gen it stamps is every part's nonce gen. A part goes as a
 * write does: one run, or pieces on a pool whose free runs are shorter,
 * which the dirty buffer's charge factor pays for as it does a drain's.
 * The reservation resolves the CURRENT DEK first, so a locked dataset
 * reserves nothing. On failure nothing is held. */
static stm_status promote_reserve_locked(stm_sync *s, sync_promote_job *j)
{
    const stm_extent_record *C = &j->rec;
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    size_t n_parts = (size_t)((C->len + REC - 1u) / REC);
    j->n_parts = 0;
    for (size_t pc = 0; pc < n_parts; pc++) {
        uint64_t poff = (uint64_t)pc * REC;
        uint64_t plen = (C->len - poff < REC) ? C->len - poff : REC;
        sync_write_reservation *r = &j->res[pc];
        stm_status rs = sync_write_reserve_locked(s, C->dataset_id,
                                                  C->off + poff, (size_t)plen,
                                                  false, r);
        if (rs == STM_OK && r->n_replicas > STM_EXTENT_MAX_REPLICAS) {
            sync_write_unreserve_locked(s, false, r);
            stm_ct_memzero(r->dek, sizeof r->dek);
            rs = STM_EINVAL;
        }
        if (rs != STM_OK) {
            promote_unreserve_locked(s, j);
            return rs;
        }
        j->n_parts++;
    }
    return STM_OK;
}

/* C's plaintext from its chunk: cas_lookup + bdev_read + AEAD-decrypt, as
 * stm_sync_read_extent_locked's COLD branch, without the read counter's
 * bump (the record is about to go). The AD names the content hash, so
 * plaintext that decrypts is C's whatever moved meanwhile. Needs no
 * s->lock, only what keeps the devices (promote_resolve_bdevs): the
 * metadata key and the pool's uuid never change once the handle is open. */
static stm_status promote_read_cold(stm_sync *s, sync_promote_job *j,
                                    void *plain, bool *rec_bad)
{
    const stm_extent_record *C = &j->rec;
    size_t ctag_len = stm_aead_tag_len(s->cipher);
    if (ctag_len == 0u) return STM_EINVAL;
    size_t cold_total = C->len + ctag_len;
    void *cold_cbuf = malloc(cold_total);
    if (!cold_cbuf) return STM_ENOMEM;

    stm_ad_cas cad;
    memset(&cad, 0, sizeof cad);
    cad.magic        = STM_AD_MAGIC_CAS;
    cad.version      = STM_AD_VERSION_CAS;
    cad.pool_uuid[0] = s->pool_uuid[0];
    cad.pool_uuid[1] = s->pool_uuid[1];
    memcpy(cad.content_hash, C->content_hash, STM_CAS_HASH_LEN);
    uint8_t cad_packed[STM_AD_CAS_PACKED_LEN];
    stm_ad_cas_pack(&cad, cad_packed);

    uint8_t cnonce[STM_AEAD_NONCE_LEN];
    {
        le64 p_le  = stm_store_le64(j->cas.paddrs[0]);
        le64 g_le  = stm_store_le64(j->cas.gen);
        le64 u0_le = stm_store_le64(s->pool_uuid[0]);
        le64 u1_le = stm_store_le64(s->pool_uuid[1]);
        memcpy(cnonce +  0, p_le.v,  8);
        memcpy(cnonce +  8, g_le.v,  8);
        memcpy(cnonce + 16, u0_le.v, 8);
        memcpy(cnonce + 24, u1_le.v, 8);
    }

    stm_status last_err = STM_EBADTAG, dev_err = STM_OK;
    bool decrypted = false, unread = false;
    const uint8_t nr = j->cas.n_replicas;
    const unsigned pn = (unsigned)nr * sync_read_passes(rec_bad);
    for (unsigned k = 0; k < pn && !decrypted; k++) {
        uint8_t i = (uint8_t)(k % nr);
        if (i == 0u) {                   /* a pass starts clean */
            last_err = STM_EBADTAG;
            dev_err = STM_OK;
            unread = false;
        }
        stm_bdev *bd = j->cold_bd[i];
        if (!bd) {
            unread = true;
            continue;
        }
        uint64_t byte_off = stm_paddr_offset(j->cas.paddrs[i])
                              * (uint64_t)STM_UB_SIZE;
        stm_status rs = stm_bdev_read(bd, byte_off, cold_cbuf, cold_total);
        if (rs != STM_OK) {
            if (rs == STM_EIO &&
                sync_eio_unreadable(rec_bad, k >= pn - nr, bd))
                unread = true;
            else if (dev_err == STM_OK) dev_err = rs;
            continue;
        }
        size_t pt_out = 0;
        stm_status ds = stm_unseal(s->cipher, s->metadata_key, cnonce,
                                   cad_packed, STM_AD_CAS_PACKED_LEN,
                                   cold_cbuf, cold_total, plain, &pt_out);
        if (ds == STM_OK && pt_out == C->len) {
            decrypted = true;
            break;
        }
        sync_unseal_failed(ds == STM_OK ? STM_ECORRUPT : ds, &last_err, &dev_err);
    }
    free(cold_cbuf);
    if (decrypted) return STM_OK;
    stm_ct_memzero(plain, C->len);
    return sync_replicas_failed(rec_bad, dev_err, unread, last_err);
}

/* Encrypt each part under its reservation and write it to every replica. Needs no
 * s->lock (RC-3's Phase 2): the reservation pins its devices and names blocks no other
 * thread can. On failure the caller rolls back. */
static stm_status promote_store_parts(stm_sync *s, sync_promote_job *j,
                                      const uint8_t *plain)
{
    const stm_extent_record *C = &j->rec;
    const uint64_t REC = (uint64_t)STM_FS_RECORDSIZE_MAX;
    for (size_t pc = 0; pc < j->n_parts; pc++) {
        uint64_t poff = (uint64_t)pc * REC;
        stm_status rs = sync_write_encrypt_store(s, C->dataset_id, C->ino,
                                                 C->off + poff, plain + poff,
                                                 &j->res[pc]);
        if (rs != STM_OK) return rs;
    }
    return STM_OK;
}

/* The swap and the dropped record's reference. Caller holds s->lock. The
 * swap takes C only if it is still the record at its place
 * (stm_extent_same_record, under the index lock): else STM_ESTALE, a
 * record gone included. The HOT records take the gen the parts were
 * encrypted under (the decrypt nonce's), and link_gen too, as a write's
 * (stm_extent_overwrite); the unlocked promote swaps only while that gen
 * is open (promote_one_extent). Their identity (origin_*) is the LIVE
 * position, not the cold record's origin: the ciphertext is fresh, under
 * that identity. On a refusal the parts' blocks are freed; on STM_EWEDGED
 * the index names some of them, so they stay and the handle takes nothing
 * more. */
static stm_status promote_swap_locked(stm_sync *s, sync_promote_job *j)
{
    const stm_extent_record *C = &j->rec;
    const sync_write_reservation *r0 = &j->res[0];
    size_t n_pieces = 0;
    for (size_t k = 0; k < j->n_parts; k++) {
        if (j->res[k].write_gen != r0->write_gen ||
            j->res[k].enc_key_id != r0->enc_key_id ||
            j->res[k].n_replicas != r0->n_replicas) {
            promote_rollback(s, j);
            return STM_EINVAL;
        }
        n_pieces += j->res[k].n_pieces;
    }
    stm_extent_hot_piece *pieces = calloc(n_pieces, sizeof *pieces);
    if (!pieces) {
        promote_rollback(s, j);
        return STM_ENOMEM;
    }
    size_t at = 0;
    for (size_t k = 0; k < j->n_parts; k++) {
        const sync_write_piece *wp = sync_write_pieces(&j->res[k]);
        for (size_t p = 0; p < j->res[k].n_pieces; p++, at++) {
            pieces[at].len = wp[p].len;
            pieces[at].serial = wp[p].serial;
            for (size_t r = 0; r < r0->n_replicas; r++)
                pieces[at].paddrs[r] = wp[p].replicas[r];
        }
    }
    uint8_t dropped_hash[STM_EXTENT_HASH_LEN];
    stm_status ms;
    if (n_pieces == 1u)
        ms = stm_extent_promote_swap_to_hot(
                s->extent_idx, C->dataset_id, C->ino, C->off, C->len, C,
                pieces[0].paddrs, (uint8_t)r0->n_replicas,
                /*gen=*/r0->write_gen, pieces[0].serial, /*key_id=*/r0->enc_key_id,
                /*origin_*=*/C->dataset_id, C->ino, C->off,
                /*link_gen=*/r0->write_gen, dropped_hash);
    else
        ms = stm_extent_promote_swap_to_hot_pieces(
                s->extent_idx, C->dataset_id, C->ino, C->off, C->len, C,
                pieces, n_pieces, (uint8_t)r0->n_replicas,
                /*gen=*/r0->write_gen, /*key_id=*/r0->enc_key_id,
                /*origin_*=*/C->dataset_id, C->ino, C->off,
                /*link_gen=*/r0->write_gen, dropped_hash);
    free(pieces);
    if (ms == STM_ENOENT) ms = STM_ESTALE;        /* gone: changed too */
    if (ms == STM_EWEDGED) {
        for (size_t k = 0; k < j->n_parts; k++)
            sync_write_release(&j->res[k]);
        j->n_parts = 0;
        sync_wedge_locked(s);
        return ms;
    }
    if (ms != STM_OK) {
        promote_rollback(s, j);
        return ms;
    }
    for (size_t k = 0; k < j->n_parts; k++)
        sync_write_release(&j->res[k]);
    j->n_parts = 0;
    /* The dropped record's reference, which a snapshot naming the record
     * still needs. Best-effort (cas_idx in unexpected state); the new HOT
     * record stays live either way. STM_ENOENT means the entry was
     * concurrently reclaimed (harmless). */
    (void)sync_drop_cold_locked(s, C->dataset_id, dropped_hash,
                                sync_reference_taken(C));
    return STM_OK;
}

/* The locked body's verdict on j->rec, found in the caller's hold, and the
 * reserve that follows it: the checks, the chunk read and the parts'
 * reservation (promote_reserve_locked). It reads before it reserves, so
 * with rec_bad a record it cannot read is called bad on a full pool too;
 * with rec_bad the read takes two passes, and a record is called bad only
 * by locked checks or this read, never by an unlocked reader. Caller
 * holds s->lock and has passed the wedged/RO + cas_idx guards. On STM_OK
 * the parts are reserved and *plain holds the record's bytes (j->rec.len,
 * the caller's to scrub and free); else nothing is held. */
static stm_status promote_verdict_locked(stm_sync *s, sync_promote_job *j,
                                         void **plain, bool *rec_bad)
{
    *plain = NULL;
    stm_status rs = promote_check_locked(s, j, rec_bad);
    if (rs != STM_OK) return rs;
    promote_resolve_bdevs(s, j);
    void *p = malloc(j->rec.len);
    if (!p) return STM_ENOMEM;
    rs = promote_read_cold(s, j, p, rec_bad);
    if (rs == STM_OK) rs = promote_reserve_locked(s, j);
    if (rs != STM_OK) {
        stm_ct_memzero(p, j->rec.len);
        free(p);
        return rs;
    }
    *plain = p;
    return STM_OK;
}

/* The verdict's parts encrypted, written and swapped in the caller's same
 * hold; `plain` is scrubbed and freed. */
static stm_status promote_finish_locked(stm_sync *s, sync_promote_job *j,
                                        void *plain)
{
    stm_status rs = promote_store_parts(s, j, (const uint8_t *)plain);
    stm_ct_memzero(plain, j->rec.len);
    free(plain);
    if (rs != STM_OK) {
        promote_rollback(s, j);
        return rs;
    }
    return promote_swap_locked(s, j);
}

/* Promote one COLD extent to HOT in place, all under the caller's s->lock:
 * truncate's prefix, inside its one hold, and promote_one_extent's last
 * try, which no commit or key death can send round again (the covering
 * promote's last runs the same steps, promote_cold_at_locked). Caller has
 * passed the wedged/RO + cas_idx guards.
 *
 * Pipeline: read + decrypt the chunk (promote_read_cold); reserve fresh
 * HOT blocks for every part (promote_reserve_locked); encrypt each part
 * under the dataset's CURRENT DEK and write it to every replica
 * (promote_store_parts); swap the COLD record for the HOT pieces and
 * route the dropped hash as any cold drop (promote_swap_locked). A HOT
 * extent is at most the recordsize, so a longer record (the cold tier
 * made them before it capped its chunks) goes back as several parts,
 * back to back, in one index step. On STM_OK the cold record is gone and
 * the HOT pieces are live. */
static stm_status promote_one_extent_locked(stm_sync *s,
                                              const stm_extent_record *C,
                                              bool *rec_bad)
{
    sync_promote_job j;
    j.rec = *C;
    j.n_parts = 0;
    void *plain = NULL;
    stm_status rs = promote_verdict_locked(s, &j, &plain, rec_bad);
    if (rs != STM_OK) return rs;
    return promote_finish_locked(s, &j, plain);
}

/* Whether C still sits at its place unchanged; *out takes what is there.
 * Caller holds s->lock. A range shift moves records under the index lock
 * alone, so what is found here may still move before a swap, which checks
 * the record again under that lock. */
static stm_status promote_find_locked(stm_sync *s, const stm_extent_record *C,
                                      stm_extent_record *out, bool *same)
{
    *same = false;
    stm_status ls = stm_extent_lookup_at(s->extent_idx, C->dataset_id,
                                         C->ino, C->off, out);
    if (ls == STM_ENOENT) return STM_OK;
    if (ls != STM_OK) return ls;
    *same = stm_extent_same_record(C, out);
    return STM_OK;
}

static stm_status promote_guards_locked(stm_sync *s)
{
    if (s->wedged)    return STM_EWEDGED;
    if (s->read_only) return STM_EROFS;
    if (!s->cas_idx)  return STM_EINVAL;
    return STM_OK;
}

/* How one unlocked try of a promote ended (promote_span). */
typedef enum {
    PROMOTE_SPAN_DONE,     /* the status says: STM_OK swapped, or not */
    PROMOTE_SPAN_UNREAD,   /* the chunk read failed; nothing was written */
    PROMOTE_SPAN_AGAIN,    /* the gen closed or the key died meanwhile */
} promote_span_end;

/* j->rec's chunk read with no sync lock, into `plain` (j->rec.len bytes),
 * under the pool's shared lock, which keeps the chunk's devices: a removal
 * clears a slot under the exclusive lock, and its caller may then close
 * the device. It passes no rec_bad, so it decides nothing about the
 * record. */
static stm_status promote_read_unlocked(stm_sync *s, sync_promote_job *j,
                                        void *plain)
{
    stm_pool_lock_shared(s->pool);
    promote_resolve_bdevs(s, j);
    stm_status rs = promote_read_cold(s, j, plain, NULL);
    stm_pool_unlock_shared(s->pool);
    return rs;
}

/* Whether j->rec's chunk reads and decrypts with no sync lock held; false
 * too where no buffer could be had. */
static bool promote_readable(stm_sync *s, sync_promote_job *j)
{
    void *plain = malloc(j->rec.len);
    if (!plain) return false;
    stm_status rs = promote_read_unlocked(s, j, plain);
    stm_ct_memzero(plain, j->rec.len);
    free(plain);
    return rs == STM_OK;
}

/* The rest of an unlocked try of j->rec, whose bytes are in `plain` (taken:
 * scrubbed and freed here) and whose parts the caller reserved, in a hold
 * it has released: the parts' encrypt and device writes of up to
 * SYNC_PROMOTE_PIECES_MAX recordsizes, then the hold that publishes them,
 * as a write's (RC-3). Returns HOLDING s->lock. Meanwhile:
 *   - a wedge or read-only flag set meanwhile is caught in the publishing
 *     hold, and the parts roll back (sync_write_reserve_rollback);
 *   - a commit may close the gen the parts were encrypted in, or their key
 *     may be rotated and pruned (stm_sync_keyschema_sweep cannot see a
 *     record not yet indexed): the parts roll back, AGAIN, so a record is
 *     indexed under a live key in the gen it was written in, as under one
 *     hold (a snapshot or a send boundary between never finds it older
 *     than itself);
 *   - the swap takes the record only if it is still the one read
 *     (promote_swap_locked): else STM_ESTALE, rolled back.
 * Every other failure, a device write's, is DONE, rolled back. */
static stm_status promote_publish(stm_sync *s, sync_promote_job *j,
                                  void *plain, promote_span_end *end)
{
    *end = PROMOTE_SPAN_DONE;
    stm_status rs = promote_store_parts(s, j, (const uint8_t *)plain);
    stm_ct_memzero(plain, j->rec.len);
    free(plain);
    if (rs != STM_OK) {
        promote_rollback(s, j);
        pthread_mutex_lock(&s->lock);
        return rs;
    }

#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s->promote_phase2_test_hook)
        s->promote_phase2_test_hook(s->promote_phase2_test_ctx);
#endif

    pthread_mutex_lock(&s->lock);
    if (s->wedged || s->read_only) {
        rs = s->wedged ? STM_EWEDGED : STM_EROFS;
        promote_rollback(s, j);
        return rs;
    }
    if (j->res[0].write_gen != s->current_gen ||
        !sync_write_key_alive_locked(s, j->rec.dataset_id,
                                     j->res[0].enc_key_id)) {
        promote_rollback(s, j);
        *end = PROMOTE_SPAN_AGAIN;
        return STM_OK;
    }
    return promote_swap_locked(s, j);
}

/* An unlocked try of j->rec, whose parts the caller reserved
 * (promote_reserve_locked) in a hold it has released: the chunk read by
 * promote_read_unlocked (under the pool's shared lock, passing no rec_bad,
 * as no unlocked reader decides a record bad), then promote_publish.
 * Returns HOLDING s->lock, so a caller can take the verdict in the same
 * hold. A failed read (or no buffer for it) gives the parts back, as
 * nothing was written (inside a drain, to the dirty reservation the
 * drain's next allocation spends: PENDING blocks would leave it short
 * until a commit): UNREAD (STM_ENOMEM for the buffer: DONE). */
static stm_status promote_span(stm_sync *s, sync_promote_job *j,
                               promote_span_end *end)
{
    *end = PROMOTE_SPAN_DONE;
    void *plain = malloc(j->rec.len);
    if (!plain) {
        pthread_mutex_lock(&s->lock);
        promote_unreserve_locked(s, j);
        return STM_ENOMEM;
    }
    stm_status rs = promote_read_unlocked(s, j, plain);
    if (rs != STM_OK) {
        free(plain);
        pthread_mutex_lock(&s->lock);
        promote_unreserve_locked(s, j);
        *end = PROMOTE_SPAN_UNREAD;
        return rs;
    }
    return promote_publish(s, j, plain, end);
}

/* promote_one_extent's last try, fully locked: C, if still unchanged.
 * Caller holds s->lock. */
static stm_status promote_fallback_locked(stm_sync *s,
                                          const stm_extent_record *C,
                                          bool *promoted)
{
    stm_extent_record now;
    bool same = false;
    stm_status gs = promote_guards_locked(s);
    if (gs == STM_OK) gs = promote_find_locked(s, C, &now, &same);
    if (gs == STM_OK && same) {
        gs = promote_one_extent_locked(s, &now, NULL);
        if (gs == STM_ESTALE) gs = STM_OK;            /* moved since the find */
        else *promoted = (gs == STM_OK);
    }
    return gs;
}

/* Promote C holding s->lock only to decide and to publish (promote_span).
 * Caller holds no s->lock; C is a copy from an earlier hold, so it is
 * found again first, and the swap takes it only if it is still the record
 * there: a record overwritten, promoted, moved or dropped meanwhile is not
 * promoted (*promoted false, STM_OK), since its bytes are no longer the
 * ones read. A closed gen or a dead key goes again with fresh blocks, four
 * tries, then the fully locked body. A failed unlocked read may be one of
 * a copy outdated: C is read again in a hold (promote_verdict_locked), and
 * only that read's error is about the data (the HOT fetch's rule); once
 * it reads, the parts are written and published with the lock released,
 * as in any try. This passes no rec_bad: no reader here drops a record on
 * its own failure. Under fs->global SH the fs callers hold a txn span
 * across each extent's promote, so the ENOSPC reclaim's commits (fs.c)
 * wait for it; under EX (their fallback) no reclaim runs beside it. */
static stm_status promote_one_extent(stm_sync *s, const stm_extent_record *C,
                                     bool *promoted)
{
    *promoted = false;
    stm_extent_record now;
    bool same = false;
    for (unsigned attempt = 0; attempt < 4u; attempt++) {
        sync_promote_job j;
        j.n_parts = 0;
        pthread_mutex_lock(&s->lock);
        stm_status gs = promote_guards_locked(s);
        if (gs == STM_OK) gs = promote_find_locked(s, C, &now, &same);
        if (gs != STM_OK || !same) {
            pthread_mutex_unlock(&s->lock);
            return gs;
        }
        j.rec = now;
        gs = promote_check_locked(s, &j, NULL);
        if (gs == STM_OK) gs = promote_reserve_locked(s, &j);
        pthread_mutex_unlock(&s->lock);
        if (gs != STM_OK) return gs;

        promote_span_end end;
        stm_status rs = promote_span(s, &j, &end);
        if (end == PROMOTE_SPAN_UNREAD) {
            void *plain = NULL;
            rs = promote_guards_locked(s);
            if (rs == STM_OK) rs = promote_find_locked(s, C, &now, &same);
            if (rs == STM_OK && same) {
                j.rec = now;
                rs = promote_verdict_locked(s, &j, &plain, NULL);
            }
            pthread_mutex_unlock(&s->lock);
            if (rs != STM_OK || !plain) return rs;
            rs = promote_publish(s, &j, plain, &end);
        }
        pthread_mutex_unlock(&s->lock);
        if (end == PROMOTE_SPAN_AGAIN) continue;
        if (rs == STM_ESTALE) return STM_OK;          /* changed meanwhile */
        *promoted = (rs == STM_OK);
        return rs;
    }

    pthread_mutex_lock(&s->lock);
    stm_status gs = promote_fallback_locked(s, C, promoted);
    pthread_mutex_unlock(&s->lock);
    return gs;
}

/* Iterator context for promote candidate-collection. Mirrors
 * migrate_collect_ctx but COLD-only. */
typedef struct {
    uint64_t                ds;
    uint64_t                ino;
    stm_extent_record      *records;
    size_t                  n;
    size_t                  cap;
    stm_status              err;
} promote_collect_ctx;

static bool promote_collect_cb(const stm_extent_record *e, void *cx) {
    promote_collect_ctx *ctx = cx;
    if (e->kind != STM_EXTENT_KIND_COLD) return true;       /* skip hot */
    if (ctx->n == ctx->cap) {
        size_t new_cap = ctx->cap == 0 ? 8u : ctx->cap * 2u;
        stm_extent_record *grown = realloc(ctx->records,
                                              new_cap * sizeof(stm_extent_record));
        if (!grown) { ctx->err = STM_ENOMEM; return false; }
        ctx->records = grown;
        ctx->cap     = new_cap;
    }
    ctx->records[ctx->n++] = *e;
    return true;
}

/* The errors that stop a bounded promote: the pool's or the dataset's,
 * which the next extent would meet too. The promote reserves as a write
 * does, in pieces where no run holds a part, so its STM_ENOSPC is the
 * pool's room. STM_ENOMEM is not here: a big record takes two buffers its
 * size, which a smaller one after it may not need. */
static bool sync_promote_err_stops(stm_status e)
{
    return e == STM_ENOSPC || e == STM_ELOCKED || e == STM_EWEDGED ||
           e == STM_EROFS;
}

/* max_bytes 0: every COLD extent of the ino, past a failed one, the first
 * error returned. Otherwise the ones starting at or past `from`, in offset
 * order (stm_extent_iter's), until the next would take the
 * bytes tried past max_bytes (one tried at least), passing over a failed
 * extent, which counts as tried; an error the next extent would meet too
 * (sync_promote_err_stops) stops it and is returned, else the first
 * error. The COLD records are listed under one s->lock hold and each is
 * promoted with s->lock held only to decide and to publish
 * (promote_one_extent); one changed meanwhile is passed over, counted as
 * tried, its bytes not as moved. `between` (when non-NULL) is called
 * between two extents' promotes, with no sync lock held. */
static stm_status sync_promote_ino(stm_sync *s, uint64_t dataset_id,
                                   uint64_t ino, uint64_t from,
                                   uint64_t max_bytes,
                                   stm_sync_promote_gate gate,
                                   void *gate_ctx,
                                   stm_sync_promote_step *out)
{
    *out = (stm_sync_promote_step){ .next = from };
    pthread_mutex_lock(&s->lock);
    stm_status gs = promote_guards_locked(s);
    if (gs != STM_OK) { pthread_mutex_unlock(&s->lock); return gs; }

    promote_collect_ctx cx = { .ds = dataset_id, .ino = ino,
                                  .records = NULL, .n = 0, .cap = 0,
                                  .err = STM_OK };
    stm_status its = stm_extent_iter(s->extent_idx, dataset_id, ino,
                                     promote_collect_cb, &cx);
    pthread_mutex_unlock(&s->lock);
    if (its != STM_OK || cx.err != STM_OK) {
        free(cx.records);
        return (its != STM_OK) ? its : cx.err;
    }
    if (cx.n == 0) return STM_ENOENT;

    stm_status promote_err = STM_OK;
    for (size_t i = 0; i < cx.n; i++) {
        const stm_extent_record *r = &cx.records[i];
        if (r->off < from) continue;
        if (max_bytes != 0u && out->tried != 0u &&
            (out->tried >= max_bytes || r->len > max_bytes - out->tried)) {
            out->more = true;
            break;
        }
        if (gate) {
            stm_status ga = gate(gate_ctx, r);
            if (ga != STM_OK) {
                promote_err = ga;
                out->more = true;
                break;
            }
        }
        bool promoted = false;
        stm_status pe = promote_one_extent(s, r, &promoted);
        if (pe != STM_OK && max_bytes != 0u && sync_promote_err_stops(pe)) {
            promote_err = pe;
            out->more = true;
            break;
        }
        out->tried += r->len;
        out->next = r->off + r->len;
        if (pe == STM_OK) {
            if (promoted) out->bytes += r->len;
            continue;
        }
        if (promote_err == STM_OK) promote_err = pe;
    }

    free(cx.records);
    return promote_err;
}

stm_status stm_sync_promote_to_hot(stm_sync *s,
                                      uint64_t dataset_id,
                                      uint64_t ino)
{
    return stm_sync_promote_to_hot_yielding(s, dataset_id, ino, NULL, NULL);
}

stm_status stm_sync_promote_to_hot_yielding(stm_sync *s, uint64_t dataset_id,
                                            uint64_t ino,
                                            stm_sync_promote_gate gate,
                                            void *ctx)
{
    if (!s) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0) return STM_EINVAL;
    stm_sync_promote_step st;
    return sync_promote_ino(s, dataset_id, ino, 0u, 0u, gate, ctx, &st);
}

stm_status stm_sync_promote_to_hot_bounded(stm_sync *s, uint64_t dataset_id,
                                           uint64_t ino, uint64_t from,
                                           uint64_t max_bytes,
                                           stm_sync_promote_gate gate,
                                           void *ctx,
                                           stm_sync_promote_step *out)
{
    if (out) *out = (stm_sync_promote_step){ .next = from };
    if (!s || !out) return STM_EINVAL;
    if (dataset_id == 0 || ino == 0 || max_bytes == 0) return STM_EINVAL;
    stm_status rc = sync_promote_ino(s, dataset_id, ino, from, max_bytes,
                                     gate, ctx, out);
    return rc == STM_ENOENT ? STM_OK : rc;
}

/* The covering promote's verdict on the record at (ds, ino, off) now, if
 * COLD (promote_verdict_locked, into *j); *plain stays NULL where nothing
 * is left to promote. Caller holds s->lock. */
static stm_status promote_cold_at_verdict_locked(stm_sync *s, uint64_t ds,
                                                 uint64_t ino, uint64_t off,
                                                 sync_promote_job *j,
                                                 void **plain, bool *rec_bad)
{
    *plain = NULL;
    stm_status rc = promote_guards_locked(s);
    if (rc != STM_OK) return rc;
    rc = stm_extent_lookup_at(s->extent_idx, ds, ino, off, &j->rec);
    if (rc == STM_ENOENT) return STM_OK;
    if (rc != STM_OK || j->rec.kind != STM_EXTENT_KIND_COLD) return rc;
    j->n_parts = 0;
    return promote_verdict_locked(s, j, plain, rec_bad);
}

/* The record at (ds, ino, off), if COLD, by the fully locked body. Caller
 * holds s->lock. */
static stm_status promote_cold_at_locked(stm_sync *s, uint64_t ds,
                                         uint64_t ino, uint64_t off,
                                         bool *rec_bad)
{
    sync_promote_job j;
    void *plain = NULL;
    stm_status rc = promote_cold_at_verdict_locked(s, ds, ino, off, &j,
                                                   &plain, rec_bad);
    if (rc != STM_OK || !plain) return rc;
    return promote_finish_locked(s, &j, plain);
}

/* As promote_one_extent, for the record at `off` now: the covering write
 * (fs_cover_big_record_locked; a drain's passes rec_bad, a direct write's
 * NULL). The checks before the reserve run in the first hold, so a record
 * they refuse is called as the locked body would call it. A failed read
 * takes the locked body's verdict on the record at `off` then, in a hold
 * (promote_cold_at_verdict_locked: with rec_bad its two passes decide the
 * record; whatever is there now is promoted, as the cover expects); a
 * record that reads there is written and published with the lock
 * released, as in any try. A refused reservation reads the chunk
 * unlocked: a record that reads answers the reservation's error, as the
 * locked body would; one that does not takes the verdict in a fresh hold,
 * which reads before it reserves, so on a full pool a record it cannot
 * read is still dropped rather than left to fail every commit. A record
 * changed meanwhile goes again, and a fifth try runs the fully locked
 * body in a hold of its own. Under fs traffic no commit lands in either
 * unlocked span (a try's, or the publish after a re-read): a direct write
 * covers inside its txn span; a drain
 * covers holding the dirty buffer's lock, which the ENOSPC reclaim's own
 * drain waits for, and the reclaim takes txn exclusive before that drain
 * and holds it across both its commits, while every buffered insert takes
 * txn shared, so once the drain has emptied the buffer no range enters
 * it, and no drain callback runs, until the commits are done; every other
 * commit takes fs->global EX. The drain's own reservation is spent and
 * given back on the drainer's thread, between its stm_sync_drain_begin
 * and _end. */
stm_status stm_sync_promote_cold_at(stm_sync *s, uint64_t dataset_id,
                                    uint64_t ino, uint64_t off,
                                    bool *out_record_bad)
{
    if (out_record_bad) *out_record_bad = false;
    if (!s || dataset_id == 0 || ino == 0) return STM_EINVAL;
    for (unsigned attempt = 0; attempt < 4u; attempt++) {
        sync_promote_job j;
        j.n_parts = 0;
        pthread_mutex_lock(&s->lock);
        stm_status rc = promote_guards_locked(s);
        if (rc == STM_OK)
            rc = stm_extent_lookup_at(s->extent_idx, dataset_id, ino, off,
                                      &j.rec);
        if (rc == STM_ENOENT ||
            (rc == STM_OK && j.rec.kind != STM_EXTENT_KIND_COLD)) {
            pthread_mutex_unlock(&s->lock);
            return STM_OK;
        }
        if (rc == STM_OK) rc = promote_check_locked(s, &j, out_record_bad);
        if (rc != STM_OK) {
            pthread_mutex_unlock(&s->lock);
            return rc;
        }
        promote_span_end end = PROMOTE_SPAN_UNREAD;
        rc = promote_reserve_locked(s, &j);
        pthread_mutex_unlock(&s->lock);
        if (rc == STM_OK) {
            rc = promote_span(s, &j, &end);
        } else {
            if (promote_readable(s, &j)) return rc;
            pthread_mutex_lock(&s->lock);
        }
        if (end == PROMOTE_SPAN_UNREAD) {
            void *plain = NULL;
            rc = promote_cold_at_verdict_locked(s, dataset_id, ino, off, &j,
                                                &plain, out_record_bad);
            pthread_mutex_unlock(&s->lock);
            if (rc != STM_OK || !plain) return rc;
            rc = promote_publish(s, &j, plain, &end);
        }
        pthread_mutex_unlock(&s->lock);
        if (end == PROMOTE_SPAN_AGAIN || rc == STM_ESTALE) continue;
        return rc;
    }
    pthread_mutex_lock(&s->lock);
    stm_status rc = promote_cold_at_locked(s, dataset_id, ino, off,
                                           out_record_bad);
    pthread_mutex_unlock(&s->lock);
    return rc;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
stm_status stm_sync_promote_cold_at_locked_for_test(stm_sync *s,
                                                    uint64_t dataset_id,
                                                    uint64_t ino, uint64_t off,
                                                    bool *out_record_bad)
{
    if (out_record_bad) *out_record_bad = false;
    if (!s || dataset_id == 0 || ino == 0) return STM_EINVAL;
    pthread_mutex_lock(&s->lock);
    stm_status rc = promote_cold_at_locked(s, dataset_id, ino, off,
                                           out_record_bad);
    pthread_mutex_unlock(&s->lock);
    return rc;
}
#endif

stm_status stm_sync_dataset_has_cold(stm_sync *s, uint64_t dataset_id,
                                     bool *out_has)
{
    if (out_has) *out_has = false;
    if (!s || !out_has || dataset_id == 0) return STM_EINVAL;
    /* extent_idx is set once at the open; the scan takes no lock. */
    return stm_extent_ds_has_cold(s->extent_idx, dataset_id, out_has);
}

/* Per-ino aggregator state for the promote-policy collect pass.
 * Mirrors migrate_policy_collect_ctx but tracks COLD-extent stats
 * (max read_count, newest last_read_gen, total cold bytes). */
typedef struct {
    /* Aggregator state for the in-progress ino. */
    uint64_t cur_ino;
    bool     has_cold;            /* at least one COLD extent for cur_ino */
    uint32_t max_read_count;
    uint64_t newest_read_gen;
    uint64_t total_cold_bytes;
    /* Filter parameters. */
    uint32_t min_read_count;
    uint64_t cutoff_recency_gen;
    /* Output. */
    stm_sync_promote_candidate *cands;
    size_t                       n_cands;
    size_t                       cap_cands;
    /* Counter. */
    uint64_t inos_visited;
    /* Sticky error. */
    stm_status err;
} promote_policy_collect_ctx;

/* Finalize the in-progress ino: if it satisfies the thresholds, emit
 * a candidate. Reset aggregator for the next ino. */
static stm_status pp_finalize_cur(promote_policy_collect_ctx *cx)
{
    if (cx->cur_ino == 0u) return STM_OK;       /* sentinel; nothing in flight */
    cx->inos_visited++;
    if (!cx->has_cold) return STM_OK;
    if (cx->max_read_count < cx->min_read_count) return STM_OK;
    if (cx->newest_read_gen < cx->cutoff_recency_gen) return STM_OK;

    if (cx->n_cands == cx->cap_cands) {
        size_t new_cap = cx->cap_cands == 0 ? 8u : cx->cap_cands * 2u;
        stm_sync_promote_candidate *grown =
            realloc(cx->cands, new_cap * sizeof(*cx->cands));
        if (!grown) return STM_ENOMEM;
        cx->cands = grown;
        cx->cap_cands = new_cap;
    }
    cx->cands[cx->n_cands++] = (stm_sync_promote_candidate){
        .ino             = cx->cur_ino,
        .bytes           = cx->total_cold_bytes,
        .max_read_count  = cx->max_read_count,
        .newest_read_gen = cx->newest_read_gen,
    };
    return STM_OK;
}

static bool promote_policy_collect_cb(const stm_extent_record *e, void *cx_)
{
    promote_policy_collect_ctx *cx = cx_;

    /* New ino: finalize prior, reset state. */
    if (e->ino != cx->cur_ino) {
        stm_status fs = pp_finalize_cur(cx);
        if (fs != STM_OK) { cx->err = fs; return false; }
        cx->cur_ino          = e->ino;
        cx->has_cold         = false;
        cx->max_read_count   = 0u;
        cx->newest_read_gen  = 0u;
        cx->total_cold_bytes = 0u;
    }

    if (e->kind == STM_EXTENT_KIND_COLD) {
        cx->has_cold = true;
        if (e->read_count > cx->max_read_count) cx->max_read_count = e->read_count;
        if (e->last_read_gen > cx->newest_read_gen) cx->newest_read_gen = e->last_read_gen;
        cx->total_cold_bytes += e->len;
    }
    return true;
}

stm_status stm_sync_promote_policy_collect(stm_sync *s,
                                              uint64_t dataset_id,
                                              uint32_t min_read_count,
                                              uint64_t cutoff_recency_gen,
                                              stm_sync_promote_candidate **out_cands,
                                              size_t *out_n_cands,
                                              uint64_t *out_inos_visited)
{
    /* Uniform out-param contract: zero-init BEFORE arg validation. */
    if (out_cands)        *out_cands        = NULL;
    if (out_n_cands)      *out_n_cands      = 0u;
    if (out_inos_visited) *out_inos_visited = 0u;

    if (!s) return STM_EINVAL;
    if (dataset_id == 0u) return STM_EINVAL;
    if (!out_cands || !out_n_cands || !out_inos_visited) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    if (s->wedged) { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }

    promote_policy_collect_ctx cx = {
        .cur_ino             = 0u,
        .has_cold            = false,
        .max_read_count      = 0u,
        .newest_read_gen     = 0u,
        .total_cold_bytes    = 0u,
        .min_read_count      = min_read_count,
        .cutoff_recency_gen  = cutoff_recency_gen,
        .cands               = NULL,
        .n_cands             = 0u,
        .cap_cands           = 0u,
        .inos_visited        = 0u,
        .err                 = STM_OK,
    };

    stm_status its = stm_extent_iter_ds(s->extent_idx, dataset_id,
                                           promote_policy_collect_cb, &cx);
    if (its == STM_OK && cx.err == STM_OK) {
        /* Final flush. */
        stm_status fs = pp_finalize_cur(&cx);
        if (fs != STM_OK) cx.err = fs;
    }

    if (its != STM_OK || cx.err != STM_OK) {
        free(cx.cands);
        pthread_mutex_unlock(&s->lock);
        return (its != STM_OK) ? its : cx.err;
    }

    *out_cands        = cx.cands;
    *out_n_cands      = cx.n_cands;
    *out_inos_visited = cx.inos_visited;

    pthread_mutex_unlock(&s->lock);
    return STM_OK;
}

/* P7-CAS-7: per-ino aggregator state for the migration-policy
 * heuristic's collect pass. extent_iter_ds delivers extents in
 * (ino, off)-ascending order, so all extents for ino N are
 * contiguous; the cb finalizes a transition when ino changes,
 * updating the in-progress fields to start the next ino.
 *
 * `cur_ino == 0` is the sentinel for "no ino in flight" — the first
 * cb invocation will see ino > 0 and trigger the (no-op) initial
 * transition. After the iter completes the caller must finalize
 * once more to flush the last in-flight ino. */
typedef struct {
    /* Aggregator state for the in-progress ino. */
    uint64_t cur_ino;
    bool     all_hot;             /* false if any extent of cur_ino is COLD */
    uint64_t newest_link_gen;     /* max(link_gen) over cur_ino's HOT extents */
    uint64_t total_hot_bytes;     /* sum(len) for cur_ino's HOT extents */
    /* Filter parameter. */
    uint64_t cutoff_link_gen;
    /* Output: candidate list grown geometrically. */
    stm_sync_migrate_candidate *cands;
    size_t                       n_cands;
    size_t                       cap_cands;
    /* Counter: distinct inos visited (eligible or not). */
    uint64_t inos_visited;
    /* Sticky error. */
    stm_status err;
} migrate_policy_collect_ctx;

/* Push the in-progress ino if it satisfies the eligibility predicate.
 * Returns true on success (continue iter) or false on alloc failure
 * (sets ctx->err and aborts iter). cur_ino == 0 is treated as no-op. */
static bool migrate_policy_finalize_cur(migrate_policy_collect_ctx *c) {
    if (c->cur_ino == 0u) return true;
    /* Bump visited counter regardless of eligibility. */
    c->inos_visited++;
    /* Eligibility: all-HOT AND newest_link_gen <= cutoff_link_gen.
     * An ino with zero HOT extents (all-COLD) has all_hot==true but
     * newest_link_gen==0 and total_hot_bytes==0 — refuse those (no
     * work to do, would be a wasted migrate call returning STM_OK
     * for an already-COLD file). */
    if (!c->all_hot)                              return true;
    if (c->total_hot_bytes == 0u)                 return true;
    if (c->newest_link_gen > c->cutoff_link_gen)  return true;
    /* Eligible — push. */
    if (c->n_cands == c->cap_cands) {
        size_t new_cap = (c->cap_cands == 0u) ? 16u : c->cap_cands * 2u;
        stm_sync_migrate_candidate *grown =
                realloc(c->cands, new_cap * sizeof *grown);
        if (!grown) { c->err = STM_ENOMEM; return false; }
        c->cands     = grown;
        c->cap_cands = new_cap;
    }
    c->cands[c->n_cands].ino   = c->cur_ino;
    c->cands[c->n_cands].bytes = c->total_hot_bytes;
    c->n_cands++;
    return true;
}

static bool migrate_policy_collect_cb(const stm_extent_record *e, void *ctx) {
    migrate_policy_collect_ctx *c = ctx;
    if (e->ino != c->cur_ino) {
        if (!migrate_policy_finalize_cur(c)) return false;
        c->cur_ino         = e->ino;
        c->all_hot         = true;
        c->newest_link_gen = 0u;
        c->total_hot_bytes = 0u;
    }
    if (e->kind == STM_EXTENT_KIND_HOT) {
        if (e->link_gen > c->newest_link_gen) c->newest_link_gen = e->link_gen;
        c->total_hot_bytes += e->len;
    } else {
        /* COLD or unknown kind taints the ino — skip. */
        c->all_hot = false;
    }
    return true;
}

stm_status stm_sync_migrate_policy_collect(
        stm_sync *s,
        uint64_t dataset_id,
        uint64_t cutoff_link_gen,
        stm_sync_migrate_candidate **out_cands,
        size_t *out_n_cands,
        uint64_t *out_inos_visited)
{
    /* R58 P3-2: init non-NULL out-params BEFORE the null-arg
     * validation so the documented "on non-OK *out_cands is NULL,
     * *out_n_cands is 0, *out_inos_visited is 0" contract holds on
     * EVERY error path including `!s`. The previous order returned
     * STM_EINVAL on `!s` BEFORE writing the out-params, leaving
     * pre-call garbage in *out_cands (a caller that trusts the
     * contract and free()s on EINVAL would attempt to free that
     * garbage). Symmetric to R57 P3-5's pattern in
     * stm_sync_scrub_step_with_cas_gc. */
    if (out_cands)        *out_cands         = NULL;
    if (out_n_cands)      *out_n_cands       = 0u;
    if (out_inos_visited) *out_inos_visited  = 0u;
    if (!s || !out_cands || !out_n_cands) return STM_EINVAL;
    if (dataset_id == 0u) return STM_EINVAL;

    pthread_mutex_lock(&s->lock);
    if (s->wedged)    { pthread_mutex_unlock(&s->lock); return STM_EWEDGED; }
    /* Read-only handles can run the collect — it's read-only against
     * sync state. The migrate step refuses RO; the collect itself
     * doesn't, so an RO observer can preview candidates. */

    migrate_policy_collect_ctx ctx = {
        .cutoff_link_gen = cutoff_link_gen,
        .err             = STM_OK,
    };
    stm_status its = stm_extent_iter_ds(s->extent_idx, dataset_id,
                                           migrate_policy_collect_cb, &ctx);
    /* Flush the last in-flight ino if no error stopped us. */
    if (its == STM_OK && ctx.err == STM_OK) {
        (void)migrate_policy_finalize_cur(&ctx);
    }
    pthread_mutex_unlock(&s->lock);

    if (its != STM_OK || ctx.err != STM_OK) {
        free(ctx.cands);
        return (ctx.err != STM_OK) ? ctx.err : its;
    }

    *out_cands   = ctx.cands;
    *out_n_cands = ctx.n_cands;
    if (out_inos_visited) *out_inos_visited = ctx.inos_visited;
    return STM_OK;
}

/* P7-CAS-3: transactional auto-GC sweep tuple shape — captures the
 * full (hash, paddrs[N], n_paddrs) per refcount=0 entry so Phase 2
 * can free paddrs WITHOUT removing the cas_idx entry first (closes
 * R50 P2-3). cas_idx removal happens in Phase 3 only after every
 * paddr's alloc_free has succeeded; if Phase 2 fails partway the
 * cas_idx state is unchanged, the alloc tree has some PENDING
 * entries, and a retry's idempotent path (Phase 2 lookup detects
 * already-PENDING and skips) re-completes without corruption.
 *
 * Captured under cas_idx.lock during stm_cas_iter; the iter callback
 * MUST NOT call back into stm_cas_* (ERRORCHECK mutex would EDEADLK),
 * so the act-pass runs after iter returns. */
typedef struct {
    uint8_t  hash[STM_CAS_HASH_LEN];
    uint64_t paddrs[STM_CAS_MAX_REPLICAS];
    uint8_t  n_paddrs;
} cas_sweep_tuple;

typedef struct {
    cas_sweep_tuple *tuples;
    size_t           n;
    size_t           cap;
    stm_status       err;
} cas_sweep_capture_ctx;

static bool cas_capture_zero_cb(const stm_cas_record *r, void *cx) {
    cas_sweep_capture_ctx *ctx = cx;
    if (r->refcount != 0u) return true;
    /* R51 P3-1 defense-in-depth: clamp n_paddrs at capture so a
     * memory-corrupted cas_record (n_replicas > STM_CAS_MAX_REPLICAS)
     * cannot drive Phase 2's `for (j = 0; j < t->n_paddrs; j++)`
     * loop into out-of-bounds reads on the tuple's fixed-size
     * paddrs[STM_CAS_MAX_REPLICAS] array. cas_index.c's encoder /
     * decoder bound n_replicas at on-disk write/load, so this is
     * a should-not-happen branch — but the clamp is one line of
     * defense-in-depth against in-RAM tampering / future codepath
     * drift. */
    if (r->n_replicas > STM_CAS_MAX_REPLICAS) {
        ctx->err = STM_ECORRUPT;
        return false;
    }
    if (ctx->n == ctx->cap) {
        size_t new_cap = ctx->cap == 0 ? 4u : ctx->cap * 2u;
        cas_sweep_tuple *grown = realloc(ctx->tuples,
                                            new_cap * sizeof(cas_sweep_tuple));
        if (!grown) { ctx->err = STM_ENOMEM; return false; }
        ctx->tuples = grown;
        ctx->cap    = new_cap;
    }
    cas_sweep_tuple *t = &ctx->tuples[ctx->n++];
    memcpy(t->hash, r->content_hash, STM_CAS_HASH_LEN);
    t->n_paddrs = r->n_replicas;
    for (uint8_t k = 0; k < STM_CAS_MAX_REPLICAS; k++) {
        t->paddrs[k] = (k < r->n_replicas) ? r->paddrs[k] : 0u;
    }
    return true;
}

/*
 * P7-CAS-4 reordered sweep. Closes R51 P3-2 (background-GC silent-skip
 * race) and R51 P3-4 (FAULTED/REMOVED-device alloc_free skip).
 *
 * Two-phase shape:
 *
 *   Phase 1 (capture): walk cas_idx via stm_cas_iter; collect every
 *           refcount=0 entry's (hash, paddrs, n_paddrs) tuple.
 *           No mutation of cas_idx or alloc state.
 *
 *   Phase 2 (gc-then-free): for each captured tuple, FIRST call
 *           stm_cas_gc to atomically check refcount=0 and remove the
 *           entry. STM_EBUSY (concurrent ref-bump via stm_cas_ref or
 *           a Migrate CAS-hit branch) → no entry removal AND no paddr
 *           free → skip cleanly; the next sweep retries when refcount
 *           drops. STM_ENOENT (concurrent gc) → already done → skip.
 *           STM_OK → we own the paddrs; alloc_free per paddr.
 *
 * Why the reorder vs P7-CAS-3's two-phase free-then-gc shape:
 * the prior order opened a window between Phase 2 alloc_free and
 * Phase 3 cas_gc where the cas-index entry was alive but its paddrs
 * were PENDING. If a concurrent cas_ref bumped refcount in that
 * window, Phase 3 returned STM_EBUSY and silently skipped — leaving
 * the live entry's paddrs in PENDING. The next allocator commit
 * reissued those paddrs to a new hot extent → cas.tla::HotColdReplicas-
 * Disjoint violation in real use. Under sync->lock serialization,
 * cas_ref couldn't race the sweep so the silent-skip path was
 * defensive-only; but a future scrub-driven CAS GC running without
 * sync->lock would expose the race. The reorder closes it
 * preventively.
 *
 * Spec: cas.tla::GC models the reordered sweep as one atomic action
 * (entry removal + freed_paddrs update in lockstep). The pre-P7-CAS-4
 * order is captured by `BuggyGcOldOrderFreePaddrs` +
 * `BuggyGcOldOrderTryRemove` under `BuggyGcOldOrderSilentSkip = TRUE`,
 * which fires `LiveCASEntriesNotFreed` (cas_gc_old_order_silent_skip_
 * buggy.cfg, depth 7).
 *
 * Edge case: alloc_free per-paddr failure AFTER cas_gc removed the
 * entry leaks the paddr (ALLOCATED with no live referent). Under
 * sync->lock the typical failure modes are STM_ECORRUPT (catastrophic;
 * commit will abort) or STM_ENOMEM (rare with the small per-tree
 * footprint). For STM_DEV_STATE_FAULTED / STM_DEV_STATE_REMOVED
 * devices we INTENTIONALLY skip alloc_free (R51 P3-4) — the device's
 * paddrs were never going to be reused anyway, and stm_alloc_flush's
 * own per-device loop skips faulted/removed devices, so a successful
 * alloc_free here would just dirty the in-RAM alloc tree without ever
 * persisting. Skipping keeps in-RAM and on-disk in lockstep.
 *
 * Order vs alloc_commit (P7-CAS-3): this function still runs BEFORE
 * the per-device stm_alloc_flush loop in stm_sync_commit. Phase 2's
 * stm_alloc_free calls add PENDING(free_gen=target_gen) entries to
 * the in-RAM alloc trees; alloc_commit then PERSISTS them with the
 * sweep predicate `free_gen<committed_gen`. PENDING-with-free_gen=
 * target_gen is NOT swept this cycle but IS persisted. The next
 * sync_commit at target_gen+2 sweeps free_gen<target_gen+2 → catches
 * our entries → paddrs reach FREE. A crash between this commit's
 * final UB and the next sync_commit leaves PENDING on disk; the next
 * mount + commit reclaims them. Closes R50 P2-1.
 */
static stm_status cas_auto_gc_sweep_locked(stm_sync *s)
{
    if (!s || !s->cas_idx) return STM_OK;       /* nothing to sweep */

    /* Phase 1: capture (hash, paddrs) tuples. */
    cas_sweep_capture_ctx zc = { .err = STM_OK };
    stm_status its = stm_cas_iter(s->cas_idx, cas_capture_zero_cb, &zc);
    if (its != STM_OK || zc.err != STM_OK) {
        free(zc.tuples);
        return zc.err != STM_OK ? zc.err : its;
    }
    if (zc.n == 0) return STM_OK;        /* nothing to GC */

    /* Phase 2: gc-then-free per tuple. */
    stm_status sweep_err = STM_OK;
    for (size_t i = 0; i < zc.n; i++) {
        const cas_sweep_tuple *t = &zc.tuples[i];

        /* Sub-step A: atomic cas_gc. STM_EBUSY/ENOENT are race-skip. */
        uint64_t scratch_paddrs[STM_CAS_MAX_REPLICAS] = {0};
        size_t   scratch_n = 0;
        stm_status gs = stm_cas_gc(s->cas_idx, t->hash,
                                      scratch_paddrs, STM_CAS_MAX_REPLICAS,
                                      &scratch_n);
        if (gs == STM_EBUSY || gs == STM_ENOENT) continue;
        if (gs != STM_OK) {
            if (sweep_err == STM_OK) sweep_err = gs;
            continue;
        }

        /* Sub-step B: alloc_free per paddr. R51 P3-4: skip FAULTED/
         * REMOVED-device paddrs (stm_alloc_flush's per-device loop
         * skips them too — keeping the in-RAM alloc tree dirty for a
         * device that won't persist would lose lockstep across
         * mount cycles).
         *
         * R55 P1-1: pool_device_info is consulted FIRST so the
         * REMOVED-state skip beats the `s->allocs[dev] == NULL` check.
         * After `stm_sync_finish_evacuation(N)` clears `s->allocs[N]`
         * AND marks `di->state = REMOVED`, a CAS entry whose paddr
         * lived on dev N would have triggered STM_EINVAL under the
         * prior order, aborting commit. The intent of R51 P3-4 is to
         * skip-clean for evacuated/faulted devices; the NULL-check
         * stays as a defense-in-depth guard for ONLINE devices where
         * a NULL allocs slot is genuine corruption. */
        for (uint8_t j = 0; j < t->n_paddrs; j++) {
            uint16_t dev = stm_paddr_device(t->paddrs[j]);
            if (dev >= STM_POOL_DEVICES_MAX) {
                if (sweep_err == STM_OK) sweep_err = STM_EINVAL;
                continue;
            }
            const stm_pool_device *di = stm_pool_device_info(s->pool, dev);
            if (di && (di->state == STM_DEV_STATE_REMOVED ||
                       di->state == STM_DEV_STATE_FAULTED)) {
                continue;       /* R51 P3-4: paddr unreachable for reuse */
            }
            if (s->allocs[dev] == NULL) {
                /* ONLINE device with no alloc handle is genuine
                 * corruption — surface as STM_EINVAL so the operator
                 * sees the inconsistency at commit time. */
                if (sweep_err == STM_OK) sweep_err = STM_EINVAL;
                continue;
            }
            stm_status fs = stm_alloc_free(s->allocs[dev], t->paddrs[j],
                                              s->current_gen);
            if (fs != STM_OK && sweep_err == STM_OK) sweep_err = fs;
        }
    }

    free(zc.tuples);
    return sweep_err;
}

/* P7-6 production scrub β verify-callback — full bptr.tla replica
 * walk + verify + rewrite-bad protocol.
 *
 * Composition with bptr.tla:
 *   - bptr.tla::ScanRead(i)         → per-replica stm_bdev_read +
 *                                      stm_extent_decrypt. csum gate
 *                                      = AEAD-tag check.
 *   - bptr.tla::AcceptedAsSource    → first replica whose decrypt
 *                                      returns STM_OK.
 *   - bptr.tla::ScanComplete        → after iterating all replicas:
 *                                      if no source → UNREPAIRABLE;
 *                                      else proceed to rewrite phase.
 *   - bptr.tla::RewriteReplica(j)   → for each non-OK replica j,
 *                                      write source ciphertext to j's
 *                                      paddr, read it back, AEAD-
 *                                      verify (per ARCH §7.15.3
 *                                      WriteVerifyMandatory).
 *   - bptr.tla::RewriteComplete     → REPAIRED if any rewrite landed
 *                                      verified-OK; UNREPAIRABLE if
 *                                      any rewrite's verify-back fails.
 *
 * Per-block charge model: scrub iterates ALLOCATED ranges block-by-
 * block. lookup_by_paddr matches against the extent's full replica
 * SET (P7-6) — every paddr in an extent's replicas[0..n-1] resolves
 * to that extent. Mid-extent paddrs (the trailing blocks of a multi-
 * block range allocated for the same extent) still return ENOENT
 * (only base paddrs are in the index) and charge to OK trivially.
 *
 * Lock context (per scrub.h "Callback contract"):
 *   - Invoked under sc->lock + pool->rdlock, which keep every device
 *     pointer and device state fixed for the call.
 *   - Takes s->lock twice: briefly for the record's key, then for the
 *     second look, which judges and rewrites a failing extent. The
 *     replica reads before it hold no sync lock.
 *   - Lock order: sc.lock -> pool.rdlock -> the extent index's lock
 *     (the paddr lookup, released before s->lock); then s.lock -> the
 *     dataset index's lock (or the EBR pin dropped while it is taken),
 *     the engine's commit_mu, the allocator's, the bdev's and the
 *     repair log's own locks.
 *
 * Plaintext hygiene: AEAD-decrypt outputs plaintext into a temp
 * buffer; ct_memzero before free.
 *
 * R38 P3-1 — repair logging (ARCH §7.15.4 / bptr.tla::LogIntegrity)
 * P7-15 closes this: every Phase 3 rewrite emits one
 * `stm_repair_log_entry` via `emit_repair_log` with the
 * (target_paddr, source_paddr, target_idx, source_idx, type,
 * result) tuple. The on-disk persistence is the per-pool repair-
 * log sub-tree rooted at `ub_repair_log_root` (P7-15 / v16); the
 * /ctl/.../repair-log surface that ARCH §7.15.4 ultimately
 * promises is downstream observability work. Failure paths
 * (bdev-write failure, verify-back read failure, verify-back
 * decrypt failure) emit a FAIL entry before goto-done so the
 * audit trail captures the precise step that failed; success
 * paths emit OK_VERIFIED. Pre-repair `read_outcome[j]` is
 * recorded as the `type` field by tracking I/O vs csum failure
 * separately during Phase 1.
 */
static void emit_repair_log(stm_sync *s,
                              uint64_t target_paddr, uint8_t target_idx,
                              uint64_t source_paddr, uint8_t source_idx,
                              stm_repair_type type, stm_repair_result result)
{
    if (!s || !s->repair_log) return;

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        now.tv_sec = 0;
        now.tv_nsec = 0;
    }
    uint64_t ts_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000)
                   + (uint64_t)now.tv_nsec;

    stm_repair_log_entry e;
    memset(&e, 0, sizeof e);
    e.timestamp_ns       = ts_ns;
    e.target_paddr       = target_paddr;
    e.source_paddr       = source_paddr;
    e.target_replica_idx = target_idx;
    e.source_replica_idx = source_idx;
    e.type               = type;
    e.result             = result;

    /* Best-effort: an emit failure doesn't make the repair worse —
     * the rewrite has already landed by the time we reach here.
     * The numeric `blocks_repaired` counter on the scrub status
     * remains the operator's primary signal. Three possible
     * failure modes:
     *   - STM_EOVERFLOW: 2^64 seq_ids exhausted (millennia of
     *     scrubs at any realistic cadence; saturation guard).
     *   - STM_ENOMEM: sustained malloc pressure.
     *   - STM_ERANGE (R47 P3-1): in-RAM list at the single-leaf
     *     MVP cap; entry dropped to keep sync_commit progressing.
     * All three drop one audit-trail entry, not the repair. */
    uint64_t out_seq = 0;
    (void)stm_repair_log_index_emit(s->repair_log, &e, &out_seq);
}

/* The record the callback may judge an extent by: a HOT record whose
 * replica count and length the reads below can take. */
static bool scrub_record_usable(const stm_extent_record *rec)
{
    if (rec->n_replicas < 1 || rec->n_replicas > STM_EXTENT_MAX_REPLICAS)
        return false;
    /* Defensive cap on rec.len (R37 P3-1 carry-over). */
    return rec->len != 0 && rec->len <= STM_FS_RECORDSIZE_MAX;
}

/* P7-10 / 9.7-impl-6f: the DEK of `rec`, by the extent's stamped
 * (origin_dataset_id, key_id). The origin, not the live dataset: for
 * a clone's shared extent they differ, and the read path asks by the
 * origin too. False when no such key is loaded. Caller holds s->lock. */
static bool scrub_dek_locked(stm_sync *s, const stm_extent_record *rec,
                             uint8_t dek[32])
{
    sync_dek_slot *sl = sync_dek_find(s, rec->origin_dataset_id, rec->key_id);
    if (!sl) return false;
    memcpy(dek, sl->dek, 32);
    return true;
}

/* Whether two records are one write: the same blocks, generation, serial,
 * length, key and origin. */
static bool scrub_same_write(const stm_extent_record *a,
                             const stm_extent_record *b)
{
    if (a->kind != b->kind || a->n_replicas != b->n_replicas ||
        a->gen != b->gen || a->serial != b->serial ||
        a->len != b->len || a->key_id != b->key_id ||
        a->origin_dataset_id != b->origin_dataset_id ||
        a->origin_ino != b->origin_ino || a->origin_off != b->origin_off)
        return false;
    for (uint8_t i = 0; i < a->n_replicas; i++)
        if (a->paddrs[i] != b->paddrs[i]) return false;
    return true;
}

/* The record now at `rec`'s (dataset, ino, offset), by the lock-free
 * lookup: it resolves the dataset's engine inside the EBR pin, as the
 * paddr walk does, since this caller holds no fs->global, and reads the
 * records about the offset, copying none. STM_EBUSY only when no EBR handle can
 * be had. A seal is waited out, unpinned, in the engine's backoff: the
 * caller's s->lock keeps every commit out, so serial_mu is held only by a
 * mini, a serial op or another caller's locked leg, none of which takes
 * s->lock or the pool's lock. */
static stm_status scrub_lookup_now(stm_sync *s, const stm_extent_record *rec,
                                   stm_extent_record *now)
{
    stm_ebr_thread *ebr = stm_ebr_thread_current();
    if (!ebr) return STM_EBUSY;
    uint32_t round = 0;
    for (;;) {
        stm_ebr_enter(ebr);
        stm_status ls = stm_extent_lookup_at_concurrent(s->extent_idx, ebr,
                                                        rec->dataset_id,
                                                        rec->ino, rec->off,
                                                        now);
        stm_ebr_exit(ebr);
        if (ls != STM_EBUSY) return ls;
        stm_btree_engine_backoff(&round);
    }
}

/* Whether the block a rewrite would write is still the record's. Its
 * device must be ONLINE: an evacuation step frees the range it moved
 * without rewriting the records that name it, and writes still reserve
 * on the evacuating device, so a block such a record names there may be
 * another write's, reserved at that very block; and a device never comes
 * back from EVACUATING (only REMOVED follows), nor from FAULTED but
 * through a rejoin, whose content may lag. And the allocator must hold a
 * live run that starts at that block and holds the whole ciphertext: a
 * record naming a block it no longer owns finds it ENOENT, PENDING, too
 * short, or inside another run, since no two live records start a run at
 * one block (LiveReplicasDisjoint, refused at insert). That holds only
 * while the device's allocator is right about it, and one is not after a
 * device FAULTED across a commit is remounted and rejoined: commits skip
 * a FAULTED allocator and rejoin does not reconcile it, so its blocks are
 * given out again under the records naming them (an open defect of that
 * path, which harms every writer). Caller holds the pool's shared lock,
 * so no device changes state, and s->lock: what a record named goes PENDING,
 * and only a commit, under s->lock, makes it free. */
static bool scrub_target_owned_locked(stm_sync *s, uint64_t paddr,
                                      size_t total_bytes)
{
    uint16_t dev = stm_paddr_device(paddr);
    if (dev >= STM_POOL_DEVICES_MAX || !s->allocs[dev]) return false;
    const stm_pool_device *di = stm_pool_device_info(s->pool, dev);
    if (!di || di->state != STM_DEV_STATE_ONLINE) return false;
    uint64_t run = 0;
    uint32_t refs = 0;
    if (stm_alloc_lookup(s->allocs[dev], paddr, &run, &refs) != STM_OK)
        return false;
    return refs >= 1 && run * (uint64_t)STM_UB_SIZE >= total_bytes;
}

/* What the first look learned of a record's replicas. */
typedef struct {
    bool ok[STM_EXTENT_MAX_REPLICAS];
    bool io_err[STM_EXTENT_MAX_REPLICAS];
    int  picked;      /* the first replica that verified; -1: none */
    bool all_ok;
} scrub_reads;

/* bptr.tla::ScanRead x NReplicas: read each replica of `rec` and
 * AEAD-verify it under the canonical (rec->paddrs[0], rec->gen,
 * rec->serial) nonce,
 * keeping the first that verifies in `src`. P7-15 splits a failure into
 * an I/O error (`io_err`) and a csum-fail so the repair log's `type`
 * can carry bptr.tla's `read_outcome`. */
static void scrub_read_replicas(stm_sync *s, const stm_extent_record *rec,
                                const uint8_t dek[32],
                                const stm_ad_extent *ad, size_t total_bytes,
                                void *cbuf, void *src, void *pbuf,
                                scrub_reads *rd)
{
    memset(rd, 0, sizeof *rd);
    rd->picked = -1;
    rd->all_ok = true;
    for (uint8_t i = 0; i < rec->n_replicas; i++) {
        uint16_t dev = stm_paddr_device(rec->paddrs[i]);
        stm_bdev *bd = stm_pool_device_bdev(s->pool, dev);
        uint64_t boff = stm_paddr_offset(rec->paddrs[i]) * (uint64_t)STM_UB_SIZE;
        if (!bd || stm_bdev_read(bd, boff, cbuf, total_bytes) != STM_OK) {
            rd->io_err[i] = true;
            rd->all_ok = false;
            continue;
        }
        size_t pt_out = 0;
        if (stm_extent_decrypt(s->cipher, dek, rec->paddrs[0],
                               rec->gen, rec->serial, ad, cbuf, total_bytes, pbuf,
                               rec->len, &pt_out) != STM_OK) {
            rd->all_ok = false;   /* csum-fail */
            continue;
        }
        rd->ok[i] = true;
        if (rd->picked < 0) {
            rd->picked = (int)i;
            memcpy(src, cbuf, total_bytes);
        }
    }
}

/* bptr.tla::RewriteReplica and RewriteComplete: rewrite each replica the
 * first look found failing from the one it verified (`src`, the
 * record's ciphertext: it verified under the record's key, nonce and
 * AD), then read it back and verify it. A replica whose block is not
 * the record's now is not written: UNREPAIRABLE. Any failure ->
 * UNREPAIRABLE (bptr.tla::WriteVerifyMandatory). Every attempt emits a
 * repair-log entry (P7-15; ARCH section 7.15.4), landing on the next
 * commit. Caller holds s->lock, and `rec` is live under it. */
static stm_scrub_verify_outcome
scrub_rewrite_locked(stm_sync *s, const stm_extent_record *rec,
                     const uint8_t dek[32], const stm_ad_extent *ad,
                     size_t total_bytes, const scrub_reads *rd,
                     const void *src, void *back, void *pbuf)
{
    bool any_rewrite = false;
    for (uint8_t j = 0; j < rec->n_replicas; j++) {
        if (rd->ok[j]) continue;
        if (sync_slot_left_locked(s, stm_paddr_device(rec->paddrs[j])))
            continue;                   /* a ghost: nothing to repair */
        stm_repair_type pre_type = rd->io_err[j] ? STM_REPAIR_TYPE_IO_ERR
                                                 : STM_REPAIR_TYPE_CSUM_FAIL;
        uint64_t target = rec->paddrs[j];
        uint64_t source = rec->paddrs[rd->picked];
        stm_bdev *bd_j = stm_pool_device_bdev(s->pool, stm_paddr_device(target));
        uint64_t boff_j = stm_paddr_offset(target) * (uint64_t)STM_UB_SIZE;
        size_t pt_out = 0;
        bool owned = bd_j && scrub_target_owned_locked(s, target, total_bytes);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (owned && s->scrub_rewrite_test_hook)
            s->scrub_rewrite_test_hook(s->scrub_rewrite_test_ctx);
#endif
        if (!owned ||
            stm_bdev_write(bd_j, boff_j, src, total_bytes) != STM_OK ||
            stm_bdev_read(bd_j, boff_j, back, total_bytes) != STM_OK ||
            stm_extent_decrypt(s->cipher, dek, rec->paddrs[0],
                               rec->gen, rec->serial, ad, back, total_bytes, pbuf,
                               rec->len, &pt_out) != STM_OK) {
            emit_repair_log(s, target, j, source, (uint8_t)rd->picked,
                            pre_type, STM_REPAIR_RESULT_FAIL);
            return STM_SCRUB_VERIFY_UNREPAIRABLE;
        }
        emit_repair_log(s, target, j, source, (uint8_t)rd->picked,
                        pre_type, STM_REPAIR_RESULT_OK_VERIFIED);
        any_rewrite = true;
    }
    return any_rewrite ? STM_SCRUB_VERIFY_REPAIRED : STM_SCRUB_VERIFY_OK;
}

static stm_scrub_verify_outcome
sync_scrub_verify_cb(uint64_t paddr, void *ctx)
{
    stm_sync *s = ctx;
    if (!s) return STM_SCRUB_VERIFY_UNREPAIRABLE;

    /* Resolve paddr -> extent. ENOENT means "not an extent base":
     * mid-extent block (covered by the base verify), metadata block,
     * bootstrap region, or scrub durable region. None of these have
     * an extent-level verify path in this MVP -- return OK. */
    stm_extent_record rec;
    stm_status ls = stm_extent_lookup_by_paddr(s->extent_idx, paddr, &rec);
    if (ls == STM_ENOENT) return STM_SCRUB_VERIFY_OK;
    if (ls != STM_OK)     return STM_SCRUB_VERIFY_UNREPAIRABLE;

    /* Each scrub block is processed once. To avoid duplicate-charging
     * a single extent's outcome across each of its replica paddrs,
     * we charge ONLY when paddr == rec.paddrs[0] (the canonical
     * "scan from this replica's viewpoint"). For other replicas of
     * the same extent, we return OK trivially -- those blocks ARE
     * scanned independently by scrub but the extent's verify+repair
     * is canonicalized to the first replica's invocation. */
    if (paddr != rec.paddrs[0]) return STM_SCRUB_VERIFY_OK;
    if (!scrub_record_usable(&rec)) return STM_SCRUB_VERIFY_UNREPAIRABLE;

    /* Briefly takes s->lock; lock order sc.lock (caller-held) ->
     * pool.rdlock (caller-held) -> s.lock is the established direction
     * of stm_sync_set_scrub_durable_bytes (which scrub.c also calls
     * under sc.lock).
     *
     * R42 P2-1: a missing DEK classifies as OK rather than
     * UNREPAIRABLE. Between the lookup above (under extent_idx's own
     * lock) and this one, an Overwrite + sweep_keyschema can remove
     * the captured record's key legitimately, the live tree no longer
     * referencing it; the bytes at rec.paddrs[0] are then no longer
     * the live state's. And a dataset whose keys are not loaded has
     * nothing scrub can verify, which is not damage. */
    uint8_t dek[32];
    pthread_mutex_lock(&s->lock);
    bool have_dek = scrub_dek_locked(s, &rec, dek);
    pthread_mutex_unlock(&s->lock);
    if (!have_dek) return STM_SCRUB_VERIFY_OK;

#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (s->scrub_verify_test_hook)
        s->scrub_verify_test_hook(s->scrub_verify_test_ctx);
#endif

    /* AEAD setup matching stm_sync_write_extent. P7-16: the AD
     * is the record's `origin`, which reflink siblings share
     * (extent.tla::SharedReplicasAreCohabit); the ciphertext was bound
     * to it at write time. */
    size_t tag_len = stm_aead_tag_len(s->cipher);
    size_t total_bytes = rec.len + tag_len;
    void *cbuf = malloc(total_bytes);
    void *src  = malloc(total_bytes);
    void *back = malloc(total_bytes);
    void *pbuf = malloc(rec.len);
    stm_scrub_verify_outcome out = STM_SCRUB_VERIFY_UNREPAIRABLE;
    if (tag_len == 0 || !cbuf || !src || !back || !pbuf) goto done;

    stm_ad_extent ad;
    memset(&ad, 0, sizeof ad);
    ad.magic        = STM_AD_MAGIC_EXTENT;
    ad.version      = STM_AD_VERSION_EXTENT;
    ad.pool_uuid[0] = s->pool_uuid[0];
    ad.pool_uuid[1] = s->pool_uuid[1];
    ad.dataset_id   = rec.origin_dataset_id;
    ad.ino          = rec.origin_ino;
    ad.offset       = rec.origin_off;
    ad.content_kind = 0;

    /* The first look reads with no lock held, by a copy taken under the
     * extent index's lock alone. By then the extent may have been
     * written again and two commits may have given its blocks to
     * another extent: a replica fails because its block is someone
     * else's now, and one whose block nobody has taken yet still
     * verifies. So it answers only "every replica verified"; a verdict
     * or a repair from the copy could call whole data lost, or write
     * the extent's old ciphertext over another extent's block. */
    scrub_reads rd;
    scrub_read_replicas(s, &rec, dek, &ad, total_bytes, cbuf, src, pbuf, &rd);
    if (rd.all_ok) {
        out = STM_SCRUB_VERIFY_OK;
        goto done;
    }

    /* The second look, under s->lock: is the copy still the extent's
     * write? What a record named goes PENDING, whoever drops it, and only a
     * commit, under s->lock, makes it free. (A reservation is free at once,
     * but no record named it.) A record looked up at the copy's coordinates that
     * is another write, or none, answers OK: the copy's blocks are not
     * that extent's now. A record moved to other coordinates with its
     * blocks (a key shift, a reflink sibling still naming them) is
     * judged at its own coordinates on a later pass. A record unchanged
     * here names blocks that are its own until the lock is dropped, but
     * for an evacuation, which frees the range it moved without
     * rewriting the record: each block a rewrite would write is checked
     * for that (scrub_target_owned_locked). The second look reads
     * nothing: the first look read the blocks the record names, and its
     * verified replica is the record's ciphertext. Under the lock: the
     * lookup (a few records near the offset), then per failed replica an
     * allocator lookup, one write and one read back. */
    stm_extent_record now;
    pthread_mutex_lock(&s->lock);
    ls = scrub_lookup_now(s, &rec, &now);
    if (ls == STM_ENOENT) {
        out = STM_SCRUB_VERIFY_OK;
    } else if (ls != STM_OK) {
        out = STM_SCRUB_VERIFY_UNREPAIRABLE;   /* transient: not judged */
    } else if (!scrub_same_write(&now, &rec)) {
        out = STM_SCRUB_VERIFY_OK;
    } else if (!scrub_dek_locked(s, &now, dek)) {
        out = STM_SCRUB_VERIFY_OK;   /* the key evicted between the looks */
    } else {
        if (rd.picked < 0)   /* bptr.tla::ScanComplete: none verified */
            out = STM_SCRUB_VERIFY_UNREPAIRABLE;
        else
            out = scrub_rewrite_locked(s, &now, dek, &ad, total_bytes, &rd,
                                       src, back, pbuf);
    }
    pthread_mutex_unlock(&s->lock);

done:
    if (pbuf) stm_ct_memzero(pbuf, rec.len);
    /* cbuf, src and back hold ciphertext, not plaintext. */
    free(cbuf); free(src); free(back); free(pbuf);
    stm_ct_memzero(dek, sizeof dek);
    return out;
}

stm_status stm_sync_scrub_install_production_cb(stm_sync *sync, stm_scrub *sc)
{
    if (!sync || !sc) return STM_EINVAL;
    return stm_scrub_set_verify_cb(sc, sync_scrub_verify_cb, sync);
}

/* P7-CAS-6: scrub-orchestrator wrapper. See sync.h for the
 * contract. Drives stm_scrub_step + observes RUNNING→COMPLETED via
 * pre/post stm_scrub_status_get. On the transition, fires
 * stm_sync_cas_gc_sweep so the just-finished scrub pass's
 * accumulated CAS deref obligations get reclaimed promptly.
 *
 * No nested locks: each underlying call takes its locks then
 * releases. stm_scrub_step takes sc->lock + pool->rdlock for the
 * step duration; stm_scrub_status_get only its copy's leaf lock; the
 * sweep takes pool.rdlock + sync.lock. All released between calls.
 *
 * Best-effort sweep error reporting: a sweep failure (e.g.,
 * STM_ENOMEM under sustained pressure) doesn't promote to the
 * wrapper's return value because the scrub step itself succeeded.
 * Operators who want to observe sweep errors pass a non-NULL
 * out_cas_gc_err and inspect it post-call. */
stm_status stm_sync_scrub_step_with_cas_gc(stm_sync *s, stm_scrub *sc,
                                              stm_status *out_cas_gc_err)
{
    /* R57 P3-5: write the out-param BEFORE the NULL-arg check so
     * STM_EINVAL and STM_OK paths share the same contract — the
     * out-param always reflects "no sweep error" when the wrapper
     * returns. Avoids a stale prior cas_err value leaking through
     * a loop iteration that bails on EINVAL. */
    if (out_cas_gc_err) *out_cas_gc_err = STM_OK;
    if (!s || !sc) return STM_EINVAL;

    stm_status step_err = stm_scrub_step(sc);
    if (step_err != STM_OK) return step_err;

    /* P7-CAS-15: consume the sticky completion-signal bit.
     * `stm_scrub_step` sets the bit on the RUNNING→COMPLETED
     * transition; consume reads + atomically clears. A concurrent
     * `stm_scrub_reset` / `stm_scrub_start` between step return and
     * consume CAN'T hide the transition because reset/start don't
     * touch the bit. This closes R57 P3-1+P3-2 forward-noted single-
     * driver assumption — orchestrators sharing `sc` across threads
     * are now safe.
     *
     * Note: replaces the prior before/after status_get pattern,
     * which was vulnerable to the race the sticky-bit fix closes.
     * The state-machine logic moved into stm_scrub_step itself
     * (the only path that can produce a transition is at the
     * cursor-drained branch; setting the sticky bit there is
     * race-free under sc->lock). */
    if (stm_scrub_consume_completion_signal(sc)) {
        stm_status cas_err = stm_sync_cas_gc_sweep(s);
        if (out_cas_gc_err) *out_cas_gc_err = cas_err;
    }

    return STM_OK;
}

size_t stm_sync_dek_count(const stm_sync *s)
{
    if (!s) return 0;
    stm_sync *ms = (stm_sync *)s;
    pthread_mutex_lock(&ms->lock);
    size_t n = sync_dek_count(ms);
    pthread_mutex_unlock(&ms->lock);
    return n;
}

/* ------------------------------------------------------------------ */
/* Device 0's bootstrap: what the next commit may reserve there.        */
/* ------------------------------------------------------------------ */

/* sync->lock keeps a commit out of the pool while these read or build its
 * views; fs.c's snapshot, rollback and destroy frees do not take it, and
 * are kept out by the fs->global their callers hold. */

stm_status stm_sync_meta_avail(stm_sync *s, uint64_t *out_nodes)
{
    if (!s || !out_nodes) return STM_EINVAL;
    *out_nodes = 0;
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);
    if (s->allocs[0])
        *out_nodes = stm_bootstrap_avail(stm_alloc_bootstrap(s->allocs[0]),
                                         s->current_gen);
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_shared(s->pool);
    return STM_OK;
}

/* Device 0's among `paddrs`, *out_m of them; the caller frees. */
static stm_status meta_paddrs_mine(const uint64_t *paddrs, size_t n,
                                   uint64_t **out, size_t *out_m)
{
    *out = NULL;
    *out_m = 0;
    if (n == 0) return STM_OK;
    uint64_t *mine = malloc(n * sizeof *mine);
    if (!mine) return STM_ENOMEM;
    size_t m = 0;
    for (size_t i = 0; i < n; i++)
        if (stm_paddr_device(paddrs[i]) == 0u) mine[m++] = paddrs[i];
    *out = mine;
    *out_m = m;
    return STM_OK;
}

stm_status stm_sync_meta_free_credit(stm_sync *s, const uint64_t *paddrs,
                                     size_t n, uint64_t *out_nodes)
{
    if (!s || !out_nodes || (n && !paddrs)) return STM_EINVAL;
    *out_nodes = 0;
    uint64_t *mine = NULL;
    size_t m = 0;
    stm_status rc = meta_paddrs_mine(paddrs, n, &mine, &m);
    if (rc != STM_OK) return rc;
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);
    if (s->allocs[0] && m)
        rc = stm_bootstrap_free_credit(stm_alloc_bootstrap(s->allocs[0]),
                                       mine, m, out_nodes);
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_shared(s->pool);
    free(mine);
    return rc;
}

stm_status stm_sync_meta_freed_gain(stm_sync *s, const uint64_t *paddrs,
                                    size_t n, uint64_t *out_nodes)
{
    if (!s || !out_nodes || (n && !paddrs)) return STM_EINVAL;
    *out_nodes = 0;
    uint64_t *mine = NULL;
    size_t m = 0;
    stm_status rc = meta_paddrs_mine(paddrs, n, &mine, &m);
    if (rc != STM_OK) return rc;
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);
    if (s->allocs[0] && m)
        rc = stm_bootstrap_freed_gain(stm_alloc_bootstrap(s->allocs[0]),
                                      s->current_gen, mine, m, out_nodes);
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_shared(s->pool);
    free(mine);
    return rc;
}

stm_status stm_sync_meta_free_runs(stm_sync *s, uint64_t *out_runs)
{
    if (!s || !out_runs) return STM_EINVAL;
    *out_runs = 0;
    stm_status rc = STM_OK;
    uint64_t sum = 0;
    stm_pool_lock_shared(s->pool);
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; rc == STM_OK && i < STM_POOL_DEVICES_MAX; i++) {
        uint64_t n = 0;
        if (!s->allocs[i]) continue;
        rc = stm_alloc_free_runs(s->allocs[i], &n);
        sum = sum > UINT64_MAX - n ? UINT64_MAX : sum + n;
    }
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_shared(s->pool);
    if (rc == STM_OK) *out_runs = sum;
    return rc;
}

stm_status stm_sync_meta_stores(stm_sync *s, stm_sync_stores *out)
{
    if (!s || !out) return STM_EINVAL;
    memset(out, 0, sizeof *out);
    stm_status rc = STM_OK;
    stm_pool_lock_shared(s->pool);
    if (s->dataset_idx)
        rc = stm_dataset_index_measure(s->dataset_idx, &out->datasets);
    out->clones = stm_dataset_index_clones(s->dataset_idx);
    if (rc == STM_OK && s->snap_idx)
        rc = stm_snapshot_index_measure(s->snap_idx, &out->snapshots, &out->views);
    if (rc == STM_OK && s->snap_idx) {
        rc = stm_snapshot_index_lists_debt(s->snap_idx, &out->lists);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        out->lists_last = stm_snapshot_lists_reserves_for_test(s->snap_idx);
#endif
    }
    if (rc == STM_OK && s->cas_idx)
        rc = stm_cas_index_measure(s->cas_idx, &out->cas, &out->unref);
    if (rc == STM_OK && s->repair_log)
        rc = stm_repair_log_index_measure(s->repair_log, &out->repairs);
    pthread_mutex_lock(&s->lock);
    if (rc == STM_OK && s->roots)
        rc = stm_alloc_roots_measure(s->roots, &out->roots);
    if (rc == STM_OK && s->keyschema)
        rc = stm_keyschema_measure(s->keyschema, &out->keys);
    out->most_keys = stm_keyschema_most_of_one(s->keyschema);
    for (size_t i = 0; i < STM_POOL_DEVICES_MAX; i++)
        out->devices += s->allocs[i] != NULL;
    const size_t slots = stm_pool_device_count(s->pool);
    out->copies = slots < STM_EXTENT_MAX_REPLICAS ? slots : STM_EXTENT_MAX_REPLICAS;
    if (rc == STM_OK && s->allocs[0])
        rc = stm_alloc_measure(s->allocs[0], &out->alloc, &out->swept);
    pthread_mutex_unlock(&s->lock);
    stm_pool_unlock_shared(s->pool);
    return rc;
}

static uint64_t sync_sat_add(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static uint64_t sync_sat_mul(uint64_t a, uint64_t b)
{
    return b != 0u && a > UINT64_MAX / b ? UINT64_MAX : a * b;
}

static uint64_t sync_min(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

enum { STORE_ROOTS, STORE_DATASETS, STORE_SNAPSHOTS, STORE_CAS, STORE_ALLOC,
       STORE_KEYS, STORE_CLAIMED };

/* What only snapshots name: the entries made of what the datasets' trees and the
 * data let go, one for each replica of a record, and those that go. Every entry of one commit died in its
 * generation, later than any there is, so those of one kind and dataset come to
 * one place of the tree. A tree no commit has written yet is written whole,
 * whatever goes from it. */
static stm_btree_engine_claim sync_lists_claim(const stm_sync_stores *z,
                                               const stm_sync_store_growth *g)
{
    stm_btree_engine_claim c = { .dels = z->lists.fresh ? 0 : g->list_takes };
    if (z->views != 0u || g->snapshots != 0u)
        c.puts = sync_sat_add(sync_sat_mul(g->data_drops, z->copies),
                              g->tree_drops);
    const uint64_t each = stm_snapshot_list_entry_bytes();
    c.put_bytes = c.puts > UINT64_MAX / each ? UINT64_MAX : c.puts * each;
    const uint64_t ends = g->trees > UINT64_MAX / 3u ? UINT64_MAX : 3u * g->trees;
    c.reach = sync_sat_add(sync_min(c.puts, ends),
                           sync_min(c.dels, g->list_leaves));
    return c;
}

/* Whether the claim's commit writes the lists' tree, and with it its root's record
 * among the snapshots. Unlike a dataset's, a tree that never had an entry is not
 * written empty. */
static bool sync_lists_move(const stm_sync_stores *z, const stm_btree_engine_claim *c)
{
    const stm_btree_engine_debt *d = &z->lists;
    return (d->n_put | d->n_del | d->msgs | c->puts | c->dels) != 0u;
}

/* The nodes it writes of that tree, and the tree after it. */
static uint64_t sync_lists_price(const stm_sync_stores *z,
                                 const stm_sync_store_growth *g,
                                 stm_btree_engine_debt *after)
{
    const stm_btree_engine_claim c = sync_lists_claim(z, g);
    if (!sync_lists_move(z, &c)) {
        if (after) *after = z->lists;
        return 0;
    }
    if (after) stm_btree_engine_debt_after(&z->lists, &c, after);
    return stm_btree_engine_commit_bound(&z->lists, &c);
}

/* What `g`, and the commit itself, change in each store that `z` measures. */
static void sync_store_claims(const stm_sync_stores *z,
                              const stm_sync_store_growth *g,
                              const stm_tree_image_size *is[STORE_CLAIMED],
                              stm_tree_image_claim c[STORE_CLAIMED])
{
    const uint64_t chunks = sync_sat_add(z->cas.records, g->chunks);
    is[STORE_ROOTS] = &z->roots;
    c[STORE_ROOTS]  = (stm_tree_image_claim){
        .adds  = z->devices > z->roots.records ? z->devices - z->roots.records
                                               : 0u,
        .edits = sync_min(z->devices, z->roots.records),
    };
    is[STORE_DATASETS] = &z->datasets;
    c[STORE_DATASETS]  = (stm_tree_image_claim){
        .adds = g->datasets, .edits = sync_sat_add(g->trees, g->dataset_edits),
    };
    const stm_btree_engine_claim lc = sync_lists_claim(z, g);
    const bool lists = sync_lists_move(z, &lc);
    is[STORE_SNAPSHOTS] = &z->snapshots;
    c[STORE_SNAPSHOTS]  = (stm_tree_image_claim){
        .adds  = sync_sat_add(g->snapshots, lists && z->lists.fresh ? 1u : 0u),
        .edits = sync_sat_add(g->snapshot_edits, lists && !z->lists.fresh ? 1u : 0u),
    };
    /* A chunk that loses its last reference leaves in the same commit, and
     * its blocks are freed. */
    const uint64_t counts = sync_sat_add(g->data_drops, g->data_frees);
    is[STORE_CAS] = &z->cas;
    c[STORE_CAS]  = (stm_tree_image_claim){
        .adds  = g->chunks,
        .edits = sync_sat_add(sync_min(counts, chunks), z->unref),
    };
    is[STORE_ALLOC] = &z->alloc;
    c[STORE_ALLOC]  = (stm_tree_image_claim){
        .adds  = g->data_pieces,
        .edits = sync_sat_add(counts, z->unref),
    };
    is[STORE_KEYS] = &z->keys;
    c[STORE_KEYS]  = (stm_tree_image_claim){ .adds = g->keys,
                                             .edits = g->key_edits };
}

/* The nodes of the repair log full, however it filled up: an event only joins
 * it past the last, and none leaves, so each leaf stays as the cut at the tree's
 * end left it. An empty tree is priced so that takes them all at once. */
static uint64_t sync_repairs_most(const stm_sync_stores *z)
{
    const stm_tree_image_size none = {
        .debt = { .fresh = true },
        .rec_bytes = z->repairs.rec_bytes, .rec_spill = z->repairs.rec_spill,
    };
    const stm_tree_image_claim all = { .adds = STM_REPAIR_LOG_MAX_ENTRIES,
                                       .tail = true };
    return stm_tree_image_size_bound(&none, &all);
}

void stm_sync_meta_price(const stm_sync_stores *z, const stm_sync_store_growth *g,
                         stm_sync_store_price *out)
{
    static const stm_sync_store_growth nothing;
    const stm_tree_image_size *is[STORE_CLAIMED];
    stm_tree_image_claim c[STORE_CLAIMED];
    if (!g) g = &nothing;
    *out = (stm_sync_store_price){ .after = *z };
    sync_store_claims(z, g, is, c);
    stm_tree_image_size *const then[STORE_CLAIMED] = {
        [STORE_ROOTS]     = &out->after.roots,
        [STORE_DATASETS]  = &out->after.datasets,
        [STORE_SNAPSHOTS] = &out->after.snapshots,
        [STORE_CAS]       = &out->after.cas,
        [STORE_ALLOC]     = &out->after.alloc,
        [STORE_KEYS]      = &out->after.keys,
    };
    for (size_t i = 0; i < STORE_CLAIMED; i++) {
        out->writes = sync_sat_add(out->writes,
                                   stm_tree_image_size_bound(is[i], &c[i]));
        out->grows  = sync_sat_add(out->grows,
                                   stm_tree_image_size_after(is[i], &c[i],
                                                             then[i]));
    }
    out->after.unref   = 0;
    out->after.clones  = sync_sat_add(z->clones, g->clones);
    out->after.views   = sync_sat_add(z->views, g->snapshots);
    /* A dataset comes with a key; any other may be the same one's. */
    out->after.most_keys = sync_sat_add(
        z->most_keys != 0u ? z->most_keys : sync_min(g->datasets, 1u),
        g->keys > g->datasets ? g->keys - g->datasets : 0u);
    out->writes = sync_sat_add(out->writes,
                               sync_lists_price(z, g, &out->after.lists));
    out->grows = sync_sat_add(out->grows, sync_sat_add(
        out->after.lists.leaves - z->lists.leaves,
        out->after.lists.internal - z->lists.internal));
    /* The nodes it has yet to get and once more all: what it takes of the
     * first the next price no longer asks for, so it is no growth here. */
    const uint64_t most = sync_repairs_most(z);
    const uint64_t has  = sync_min(sync_sat_add(z->repairs.debt.leaves,
                                                z->repairs.debt.internal), most);
    out->writes = sync_sat_add(out->writes, sync_sat_add(most - has, most));
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
bool stm_sync_stores_kept_for_test(const stm_sync_stores *z,
                                   const stm_sync_store_growth *g,
                                   const stm_sync_stores *now,
                                   char *why, size_t len)
{
    static const char *const name[STORE_CLAIMED] = {
        "allocator roots", "datasets", "snapshots", "cas", "allocator", "keys",
    };
    const stm_tree_image_size *is[STORE_CLAIMED];
    stm_tree_image_claim c[STORE_CLAIMED];
    const stm_tree_image_size *const then[STORE_CLAIMED] = {
        &now->roots, &now->datasets, &now->snapshots, &now->cas, &now->alloc,
        &now->keys,
    };
    sync_store_claims(z, g, is, c);
    c[STORE_ALLOC].edits = sync_sat_add(c[STORE_ALLOC].edits, now->swept);
    for (size_t i = 0; i < STORE_CLAIMED; i++) {
        const uint64_t keys = is[i]->all ? UINT64_MAX
                            : sync_sat_add(is[i]->due,
                                           sync_sat_add(c[i].adds, c[i].edits));
        const uint64_t nodes = stm_tree_image_size_bound(is[i], &c[i]);
        if (then[i]->last_keys <= keys && then[i]->last_nodes <= nodes) continue;
        (void)snprintf(why, len, "%s: %llu keys of %llu, %llu nodes of %llu",
                       name[i], (unsigned long long)then[i]->last_keys,
                       (unsigned long long)keys,
                       (unsigned long long)then[i]->last_nodes,
                       (unsigned long long)nodes);
        return false;
    }
    const uint64_t lists = sync_lists_price(z, g, NULL);
    if (now->lists_last > lists) {
        (void)snprintf(why, len, "snapshot lists: %llu nodes of %llu",
                       (unsigned long long)now->lists_last,
                       (unsigned long long)lists);
        return false;
    }
    const uint64_t most = sync_repairs_most(z);
    if (now->repairs.last_nodes <= most &&
        now->repairs.debt.leaves + now->repairs.debt.internal <= most)
        return true;
    (void)snprintf(why, len, "repair log: %llu nodes written, %llu had, of %llu",
                   (unsigned long long)now->repairs.last_nodes,
                   (unsigned long long)(now->repairs.debt.leaves +
                                        now->repairs.debt.internal),
                   (unsigned long long)most);
    return false;
}
#endif
