/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Send / receive — point-in-time dataset replication (Phase 7 P7-7).
 *
 *   see docs/ARCHITECTURE.md §8.7 — send/recv protocol intent.
 *   see docs/ROADMAP.md section 10.3 -- Phase 7 deliverable.
 *
 * Send produces a wire-format byte stream representing the contents of
 * a dataset at a snapshot point (full send) or the delta between two
 * snapshots (incremental). Receive consumes the stream and reconstructs
 * the dataset on a target pool. The wire is plaintext — caller wraps
 * in TLS/SSH for transport. Receive re-encrypts each extent under the
 * target pool's metadata key (different key + different paddrs = a
 * fresh AEAD nonce envelope; no nonce reuse hazard across pools).
 *
 * Wire format:
 *
 *   Stream = HEADER ++ (CHUNK | EXTENT)* ++ END
 *
 *   Each record:
 *     ┌─────────┬─────────┬──────────────┐
 *     │ type    │ flags   │ body_len     │
 *     │ (le32)  │ (le32)  │ (le64)       │
 *     ├─────────┴─────────┴──────────────┤
 *     │ body (body_len bytes)            │
 *     └──────────────────────────────────┘
 *
 *   HEADER body (52 bytes):
 *     0     4   magic           (le32)
 *     4     4   version         (le32)
 *     8    16   src_pool_uuid   (le64[2])
 *    24     8   dataset_id      (le64)
 *    32     8   from_snap_id    (le64; 0 = full send)
 *    40     8   to_snap_id      (le64)
 *    48     4   reserved        (zero)
 *
 *   CHUNK body (32 + len bytes; P7-CAS-10 — out-of-band chunk store):
 *     0    32   content_hash    (BLAKE3-256 of plaintext; receiver
 *                                 verifies against its own re-hash
 *                                 BEFORE any CAS state mutation)
 *    32   len   plaintext       (raw bytes — the chunk's plaintext)
 *
 *   The CHUNK record interns the plaintext into the receiver's CAS
 *   index. Each unique cold-content hash is shipped via exactly one
 *   CHUNK record per send stream; subsequent COLD EXTENTs that share
 *   the hash reference it without reshipping the bytes. This is the
 *   on-wire dedup mechanism that makes a high-dedup workload (VM
 *   images, container images) ship in proportion to the unique
 *   content rather than the per-extent total.
 *
 *   EXTENT body — two shapes (selected by the framing-header `flags`
 *   field's STM_SEND_FLAG_COLD bit):
 *
 *   HOT EXTENT body (32 + len bytes; flags & COLD == 0):
 *     0     8   ino             (le64)
 *     8     8   off             (le64)
 *    16     8   len             (le64)
 *    24     8   gen             (le64)  — source-side write_gen, advisory
 *    32   len   plaintext       (raw bytes)
 *
 *   COLD EXTENT body (64 bytes; flags & COLD != 0; P7-CAS-10 chunk-ref):
 *     0     8   ino             (le64)
 *     8     8   off             (le64)
 *    16     8   len             (le64)
 *    24     8   gen             (le64)  — source-side write_gen, advisory
 *    32    32   content_hash    (BLAKE3-256; MUST match the hash of
 *                                 some prior CHUNK record in the
 *                                 stream; receiver enforces this)
 *
 *   The COLD EXTENT body carries no plaintext: the chunk's bytes are
 *   already on the receiver via the prior CHUNK record. The COLD
 *   EXTENT records the (ino, off, len, hash) tuple and bumps the
 *   chunk's refcount on the target's CAS.
 *
 *   Stream-ordering invariant: a COLD EXTENT's `content_hash` MUST
 *   reference a CHUNK record that was emitted earlier in the same
 *   stream. The sender enforces this by deduping at send_init and
 *   emitting each unique hash's CHUNK once before any referencing
 *   COLD EXTENT. The receiver enforces it by tracking the per-stream
 *   `chunks_seen` set and refusing a COLD EXTENT whose hash isn't
 *   present (STM_ECORRUPT — out-of-order or missing CHUNK).
 *
 *   END body (32 bytes):
 *     0    32   blake3_csum     — running BLAKE3 over every prior
 *                                  record's framing+body. Receiver
 *                                  refuses a stream whose computed csum
 *                                  doesn't match.
 *
 * Properties this protocol guarantees (when neither side is buggy):
 *
 *   - StreamCompleteness: a valid stream contains every extent of the
 *     source's snapshot range, exactly once. Cold extents reference
 *     chunks via hash; each unique chunk hash ships once per stream.
 *   - Ordering: receive applies records in the order they were emitted;
 *     receiver refuses out-of-order streams (HEADER must be first;
 *     END must follow only after CHUNK / EXTENT records of the source's
 *     range; every COLD EXTENT's hash MUST be preceded by a matching
 *     CHUNK record).
 *   - Authenticity: the BLAKE3 csum binds the entire stream — any
 *     tampering or truncation fails the end-of-stream check.
 *   - Nonce isolation: receiver re-encrypts; cross-pool nonce reuse
 *     impossible.
 *   - On-wire dedup (P7-CAS-10): N cold extents sharing one content
 *     hash ship as 1 CHUNK + N COLD EXTENTs (each EXTENT is 80 bytes
 *     wire-side); the prior P7-CAS-9 wire shape would have shipped N
 *     COLD EXTENTs each carrying the full plaintext. Savings scale
 *     with dedup ratio.
 *
 * Lifecycle:
 *
 *   sender                       receiver
 *   ──────                       ────────
 *   stm_send_init(...)           stm_recv_init(target_ds, ...)
 *   loop:                        loop:
 *     stm_send_next(buf)           stm_recv_apply(rec_bytes)
 *     send buf over wire         (may be in any number of recv_apply
 *                                 calls per record — caller frames
 *                                 records before passing in)
 *   STM_ENOENT → done            stm_recv_finish()  → STM_OK
 *   stm_send_close()             stm_recv_close()
 *
 * MVP scope:
 *   - Every send names a snapshot (to_snap_id != 0): full from it
 *     (from_snap_id == 0) or incremental between two. There is no live
 *     send, as in btrfs: a live tree changes under the walk, and only an
 *     index-wide lock held for the whole walk made one consistent. A
 *     clone cannot be snapshotted yet, so a clone cannot be sent.
 *   - Single-dataset send (no nested ds children).
 *   - Plaintext on the wire (caller wraps for transport).
 *   - In-process tests pipe send → recv directly.
 *
 * Incremental send (P7-8): the snap-bounded form
 * (from_snap_id != 0) filters extents by
 * `snapshot.extent_txg`, the value of `sync.current_gen` captured at
 * SnapshotCreate. Since `extent.gen` is also stamped from
 * `sync.current_gen` at write time, the filter
 * `from.extent_txg <= extent.link_gen < to.extent_txg` is authoritative --
 * it sits in the same counter space as the values it filters.
 * The earlier `created_txg`-based filter was best-effort (different
 * counter space); P7-8 closed that gap (format break v13 → v14;
 * `snapshot.tla::ExtentTxgBoundedBySync`).
 *
 * stm_fs_create_snapshot commits and then reads current_gen, so its
 * view is strictly below extent_txg and the first write after it lands
 * on extent_txg, inside the next stream. A direct `stm_snapshot_create`
 * must commit first to hold to this.
 *
 * With a to_snap_id the stream comes from that snapshot's captured
 * tree, not the live one, so what was overwritten since is still sent.
 * A snapshot with no tree (a zero root: one stm_snapshot_create made
 * without one, or an empty dataset's capture) streams the live tree cut
 * to its window instead, so what was overwritten since is not sent.
 *
 * Long sends (R39 P3-1, R60 P3-2, both closed by the send hold): init
 * pins every block the stream will read (each HOT record's replicas
 * and each planned chunk's), so a commit, a reclaim or a write that
 * runs while the stream is open cannot reuse them; they are let go at
 * the close. Init may still answer STM_EBUSY when a COLD record's
 * CAS entry went between its collect and its lookup (R60 P2-1); the
 * caller retries.
 *
 * MVP caveat — recv durability (R39 P3-2): a successful
 * `stm_recv_finish` returns STM_OK once HEADER + every EXTENT +
 * END have been applied AND the END's csum verifies. The applied
 * extents are written to disk via `stm_sync_write_extent` (which
 * encrypts + bdev_writes) but are NOT durable until the next
 * `stm_sync_commit`. A host crash between `stm_recv_finish` and
 * the next sync-level commit loses every received extent; on
 * remount the extent index restores from the previously-committed
 * root. Callers MUST call `stm_sync_commit` (or the higher-level
 * fs-commit equivalent) before declaring the recv durable.
 * Future work: have `stm_recv_finish` issue an internal commit
 * before returning OK, gated by a flag.
 *
 * Out of scope (future chunks):
 *   - Nested dataset (recursive send).
 *   - Resumable receive (mid-stream checkpoint).
 *   - Compression on the wire.
 *   - Encrypted-at-rest send (ship ciphertext + key envelope; needs
 *     PQ-hybrid wrap of the source's metadata key for the receiver
 *     — separate spec + chunk).
 */
#ifndef STRATUM_V2_SEND_RECV_H
#define STRATUM_V2_SEND_RECV_H

#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_sync; typedef struct stm_sync stm_sync;

/* Wire constants. */
#define STM_SEND_MAGIC          UINT32_C(0x534D5453)   /* "STMS" little-endian */
/* P7-CAS-10: bumped 1 → 2 with the wire shape change. v1 streams
 * carried the cold chunk's plaintext inline in every COLD EXTENT
 * record; v2 ships unique chunks via out-of-band STM_SEND_REC_CHUNK
 * records and references them by hash in each COLD EXTENT. v2
 * receivers refuse v1 streams with STM_EBADVERSION at HEADER apply.
 *
 * P7-CAS-16: bumped 2 → 3 in lockstep with STM_UB_VERSION 22 → 23
 * for the recordsize cap lift 128 KiB → 8 MiB. v3 raises the
 * per-record body cap (STM_SEND_CHUNK_PLAIN_MAX) from 128 KiB to
 * 8 MiB. v3 receivers refuse v2 streams with STM_EBADVERSION at
 * HEADER apply because v2 senders silently truncate any
 * `128 KiB < len <= 8 MiB` extent at the wire layer (the v2
 * protocol invariant assumes one extent fits in one CHUNK <=
 * 128 KiB body). */
#define STM_SEND_VERSION        3u

/* Record types (stored in the type field of every record's framing
 * header). */
typedef enum {
    STM_SEND_REC_HEADER  = 1,
    STM_SEND_REC_EXTENT  = 2,
    STM_SEND_REC_END     = 3,
    /* P7-CAS-10: out-of-band chunk store record. Body = 32-byte
     * BLAKE3-256 content_hash + plaintext. Receiver BLAKE3-verifies
     * + interns into the target's CAS via cas_chunk_intern_locked.
     * One CHUNK record per unique cold-content hash per stream. */
    STM_SEND_REC_CHUNK   = 4,
} stm_send_record_type;

/* Per-record framing length (preceding every body). */
#define STM_SEND_RECORD_HDR_LEN  16u
/* HEADER body length. */
#define STM_SEND_HEADER_BODY_LEN 52u
/* HOT EXTENT body's metadata length (followed by `len` plaintext bytes). */
#define STM_SEND_EXTENT_META_LEN 32u
/* P7-CAS-10: COLD EXTENT body is now FIXED at 64 bytes (32-byte HOT
 * meta + 32-byte content_hash; no plaintext follows — the chunk is
 * sent out-of-band via a prior STM_SEND_REC_CHUNK record).
 *
 * For backward-source-readability the constant retains its
 * P7-CAS-9 name; semantically it is the entire body length (no
 * `+ len` plaintext follows in v2). */
#define STM_SEND_COLD_EXTENT_BODY_LEN  (STM_SEND_EXTENT_META_LEN + 32u)
/* P7-CAS-10: STM_SEND_REC_CHUNK body's hash prefix length (followed
 * by the chunk's plaintext bytes). */
#define STM_SEND_CHUNK_HASH_LEN  32u
/* P7-CAS-10: cap on a CHUNK record's plaintext payload. Mirrors the
 * HOT EXTENT plaintext cap (which equals the per-extent recordsize
 * cap). At STM_SEND_VERSION 2 (UB v17..v22) this cap was 128 KiB;
 * at STM_SEND_VERSION 3 (UB v23, P7-CAS-16) it lifts to 8 MiB in
 * lockstep with STM_FS_RECORDSIZE_MAX. The chunk size at the wire
 * layer corresponds to one extent's worth of bytes; the next lift
 * (cross-extent FastCDC at write time) deliberately keeps a single
 * cap on both surfaces — an extent and a CHUNK both ship at most
 * STM_SEND_CHUNK_PLAIN_MAX bytes. An older pool's COLD record may be
 * longer (its migrate did not cap chunks at the recordsize): the send
 * cuts it where a capped migrate would (its start + k x 8 MiB), and
 * each piece goes as a COLD record carrying the hash of its bytes,
 * whose CHUNK goes once per stream, shared with any equal chunk. */
#define STM_SEND_CHUNK_PLAIN_MAX (8u * 1024u * 1024u)
/* END body length (BLAKE3 csum). */
#define STM_SEND_END_BODY_LEN    32u

/* P7-CAS-9: framing flag bit set on cold extent records (and only on
 * cold extent records) to signal the body shape that ends in
 * content_hash. v2 (P7-CAS-10) keeps the flag bit but redefines the
 * body to omit the plaintext payload: COLD EXTENT body is fixed at
 * STM_SEND_COLD_EXTENT_BODY_LEN bytes; the receiver looks the hash
 * up in chunks_seen (populated by prior CHUNK records in the same
 * stream) and bumps the CAS refcount. Unrecognized flag bits MUST
 * cause the recv to refuse with STM_ECORRUPT (protocol-evolution
 * discipline). */
#define STM_SEND_FLAG_COLD       UINT32_C(0x00000001)
#define STM_SEND_FLAG_KNOWN_MASK STM_SEND_FLAG_COLD

/* Upper bound on a single record's full bytes (framing + body) — used
 * by recv to reject hostile/oversized records up front before any
 * dispatch. The largest legitimate record at v3 (P7-CAS-16) is either
 * a HOT EXTENT or a CHUNK carrying a full 8 MiB plaintext payload:
 *   HOT EXTENT: 16 (framing) + 32 (meta) + 8 MiB (plaintext) = 8388656
 *   CHUNK:      16 (framing) + 32 (hash) + 8 MiB (plaintext) = 8388656
 *   COLD EXT:   16 (framing) + 64 (meta + hash, no plaintext) = 80
 * Max = 8388656 bytes (up from v2's 131120 with the recordsize cap
 * lift). recv MUST allocate per-record buffers up to this size; the
 * 64× lift trades a larger transient receive buffer for the dedup
 * unlock on VM-image / container workloads. */
#define STM_SEND_RECORD_MAX_LEN  (STM_SEND_RECORD_HDR_LEN +              \
                                    STM_SEND_EXTENT_META_LEN +           \
                                    STM_SEND_CHUNK_PLAIN_MAX)

/* ========================================================================= */
/* Send.                                                                      */
/* ========================================================================= */

struct stm_send_handle;
typedef struct stm_send_handle stm_send_handle;

/*
 * Open a send handle over `sync`. Caller selects:
 *   - dataset_id: the source dataset to send.
 *   - from_snap_id: 0 means "full send" (every extent of to_snap_id's
 *                    view). Non-zero means "incremental from
 *                    that snapshot": only extents with link_gen >=
 *                    from_snap.extent_txg are included (P7-8;
 *                    `extent_txg` is in the same counter space as
 *                    `extent.gen`, unlike the prior `created_txg`).
 *   - to_snap_id: the snapshot to send, never 0 (STM_EINVAL): the
 *                  extents of its captured tree (of the live tree, for a
 *                  snapshot with no tree), link_gen < to_snap.extent_txg.
 *
 * Returns:
 *   STM_OK on success; *out_handle is the opaque handle.
 *   STM_EINVAL on NULL args, dataset_id == 0, to_snap_id == 0 (no live
 *     send), or an invalid snap pair.
 *   STM_ENOENT if the dataset doesn't exist or a referenced snap
 *     doesn't exist as PRESENT.
 *   STM_ENOMEM on allocation failure.
 *   STM_EBADTAG / STM_EIO if a COLD record longer than
 *     STM_SEND_CHUNK_PLAIN_MAX cannot be read: init reads, decrypts
 *     and hashes each distinct such chunk once (up to 16 MiB each), to
 *     hash the pieces it streams as (see that constant), so its cost
 *     grows with those chunks' bytes; STM_EINVAL if every replica of
 *     one is on a device the pool has no handle for.
 *   STM_EBUSY, a transient: a COLD extent's CAS record or a key was
 *     dropped between the collect and its lookup, a rollback has
 *     to_snap_id claimed, or a tree-less snapshot's walk of the live
 *     tree stayed busy past its retries (retry).
 *   STM_ELOCKED if the dataset is locked (a logout under way shows it
 *     locked before it moves the evict count; one that lands after this
 *     call stops the stream at stm_send_next), if a collected record's
 *     key is a locked dataset's CURRENT key (for a clone's shared record,
 *     its origin's), or if a collected COLD record names a locked dataset
 *     as its origin, until its DEK is installed. (The origin cases are
 *     dormant: a clone cannot be sent until it can be snapshotted, (ds).)
 *   STM_ECORRUPT if a collected record names no block the pool's
 *     allocators hold, or its key is a RETIRED one the mount could not
 *     unwrap, among others. Best-effort: a block given out
 *     again since is pinned on the new write's run, and the stream
 *     fails its tag check instead (STM_EBADTAG from stm_send_next).
 *
 * A send of a snapshot with a tree walks that tree with no index lock
 * held, so extent writers, engine resolves and commits go on beside it; a
 * snapshot with no tree has its window cut from the live tree, under the
 * extent index's lock and an EBR pin. Either way, for the walk it holds
 * the snapshot from its delete (stm_snapshot_long_hold, in
 * RAM only): meanwhile stm_fs_delete_snapshot, and a rollback that would
 * delete it, answer STM_EBUSY. A snapshot deleted before the walk is not
 * found (STM_ENOENT); one a rollback has claimed to delete answers
 * STM_EBUSY until the rollback ends: gone if it went through, there to send
 * if it refused.
 *
 * Point in time: the stream is the records init collected, whatever
 * is written, overwritten or deleted (snapshots included) after. Their
 * blocks are kept for the handle's life by an in-RAM hold
 * (stm_sync_send_hold_begin): writers and commits go on, and a block
 * they free waits, PENDING, until stm_send_close, and is then
 * reclaimed as it would have been without the hold: by the later of
 * the second commit after its free and the first after the close. So a
 * long send keeps the space its source has since freed. Nothing is persisted: a crash drops the hold with the
 * handle.
 *
 * Lifetime: `sync` must outlive the handle. Send writes nothing to
 * disk; besides its block hold it changes only the snapshot's in-RAM
 * long hold, for its walk.
 */
STM_MUST_USE
stm_status stm_send_init(stm_sync *sync,
                            uint64_t dataset_id,
                            uint64_t from_snap_id,
                            uint64_t to_snap_id,
                            stm_send_handle **out_handle);

/*
 * Emit the next record's wire bytes into `out_buf`.
 *
 * Output: the framed bytes (header[16] + body[N]) for the next record
 * in the stream. *out_len is set to the total byte count written.
 *
 * If `out_cap` < the next record's total length, no bytes are written
 * and STM_ERANGE is returned with *out_len_needed set to the required
 * size; caller retries with a sufficient buffer.
 *
 * Stream order:
 *   1st call: HEADER record.
 *   then CHUNK records, one per distinct COLD chunk (each piece of a
 *     COLD record over STM_SEND_CHUNK_PLAIN_MAX counts as one);
 *   then EXTENT records, one per extent in the snapshot range, a
 *     long COLD record's pieces one each (in (ino, off) ascending
 *     order across the whole dataset).
 *   final call: END record (carries the running BLAKE3 csum).
 *   after END is emitted, returns STM_ENOENT.
 *
 * Returns:
 *   STM_OK    — record emitted; consume *out_len bytes.
 *   STM_ENOENT — stream complete.
 *   STM_ERANGE — out_cap too small; *out_len_needed advises.
 *   STM_EBADTAG / STM_EIO / STM_EPROTOCOL on internal verify failures
 *     (couldn't decrypt a source extent — corruption mid-send).
 *   STM_ELOCKED -- the sent dataset, or a dataset that wrote one of its
 *     records (a clone's origin; dormant until a clone can be sent, (ds)),
 *     was logged out of (stm_sync_evict_dek)
 *     after init, even if a login followed: the handle's keys are wiped,
 *     and every later call answers the same. Only stm_send_close remains.
 *     The keys stay in the handle until that call or the close, as do
 *     the bytes of a long COLD record whose pieces' CHUNKs are going
 *     (up to 16 MiB, held from its first piece's CHUNK to the first
 *     EXTENT record).
 */
STM_MUST_USE
stm_status stm_send_next(stm_send_handle *h,
                            void *out_buf, size_t out_cap,
                            size_t *out_len,
                            size_t *out_len_needed);

/* Releases the handle's hold on its blocks (see stm_send_init). */
void stm_send_close(stm_send_handle *h);

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* Runs inside stm_send_init with no lock held, four times: after the
 * evict baseline is read and the dataset found unlocked, before the hold;
 * with the hold's barriers up, after the snapshot lookups, before the
 * collect; after the collect has let its snapshot go, before the dataset
 * is looked up again; and after the key capture, before the pins.
 * Process-wide; NULL clears it. */
#define STM_SEND_INIT_HOOK_BEFORE_COLLECT    0
#define STM_SEND_INIT_HOOK_BEFORE_PINS       1
#define STM_SEND_INIT_HOOK_AFTER_LOCK_CHECK  2
#define STM_SEND_INIT_HOOK_AFTER_COLLECT     3
void stm_send_set_init_hook_for_test(void (*hook)(void *ctx, int stage),
                                     void *ctx);
/* True once the handle captured keys and every byte of them is zero. */
bool stm_send_keys_wiped_for_test(const stm_send_handle *h);
/* True while the handle holds a long COLD record's decrypted chunk. */
bool stm_send_parent_held_for_test(const stm_send_handle *h);
/* False when the held chunk is longer than the buffer it was put in. */
bool stm_send_parent_fits_for_test(const stm_send_handle *h);
/* How many releases of such a chunk found its buffer all zero before the
 * free (process-wide). */
unsigned stm_send_parent_wipes_for_test(void);
#endif

/* ========================================================================= */
/* Receive.                                                                   */
/* ========================================================================= */

struct stm_recv_handle;
typedef struct stm_recv_handle stm_recv_handle;

/*
 * Open a recv handle. `target_dataset_id` is the dataset on `sync`'s
 * pool to write into. Caller is responsible for ensuring the dataset
 * exists and for any pre-existing-conflict semantics.
 *
 * Returns STM_OK on success, STM_EINVAL on NULL args / zero ds.
 */
STM_MUST_USE
stm_status stm_recv_init(stm_sync *sync,
                            uint64_t target_dataset_id,
                            stm_recv_handle **out_handle);

/*
 * Apply one framed record's bytes. Caller MUST pass exactly one
 * record's complete bytes (framing header + body); fragmentation is
 * the caller's reassembly responsibility.
 *
 * State machine:
 *   First call MUST be a HEADER record (validates magic / version /
 *     pool_uuid expectations; after success, recv expects EXTENTs).
 *   Subsequent EXTENT records are dispatched to stm_sync_write_extent
 *     under target_dataset_id.
 *   Final END record triggers csum verification; recv enters terminal
 *     state.
 *
 * Returns:
 *   STM_OK    — record accepted.
 *   STM_EINVAL — NULL / zero-len record.
 *   STM_ECORRUPT — malformed framing, body_len mismatch, unknown type,
 *                  out-of-order (HEADER not first, EXTENT after END,
 *                  etc.).
 *   STM_EBADVERSION — header magic or version doesn't match.
 *   STM_EBADTAG — END's csum doesn't match recv's running BLAKE3.
 *   plus any error from the underlying stm_sync_write_extent.
 */
STM_MUST_USE
stm_status stm_recv_apply(stm_recv_handle *h,
                             const void *record_bytes,
                             size_t record_len);

/*
 * Finalize the recv. Returns STM_OK iff:
 *   - HEADER was received first.
 *   - END was received last.
 *   - END's csum verified.
 * Otherwise STM_EPROTOCOL (stream incomplete / no END).
 */
STM_MUST_USE
stm_status stm_recv_finish(stm_recv_handle *h);

void stm_recv_close(stm_recv_handle *h);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_SEND_RECV_H */
