/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Stratum v2 — dirty buffer (SWISS-4q-flush).
 *
 * Per-inode plaintext write buffer that sits between stm_fs_write and
 * stm_sync_write_extent. Realizes the BufferedWrite + Flush actions
 * modeled in `specs/writeback.tla`. The buffer absorbs many small
 * writes per inode and emits them at flush time as fewer/larger extents
 * (coalesced contiguous ranges), cutting allocator + AEAD overhead for
 * many-small-writes workloads (tarball unpack, code build, browser
 * cache, container layers).
 *
 * Spec-to-code:
 *   - stm_dirty_buffer_insert   → writeback.tla::BufferedWrite
 *   - stm_dirty_buffer_lookup   → writeback.tla::ReadSeq (buffer overlay)
 *   - stm_dirty_buffer_drain_*  → writeback.tla::Flush
 *   - stm_dirty_buffer_drop_ino → no spec action (used by unlink/truncate;
 *                                  unbuffered data simply disappears with
 *                                  the inode; the spec's DeleteFile action
 *                                  implicitly handles this at the extent
 *                                  layer).
 *
 * Concurrency: every public call takes the buffer's own mutex, which a
 * drain holds while the device writes, but for stm_dirty_buffer_inos and the
 * mark of an inode with nothing buffered. Who waits for a drain gets the mutex
 * before the next one does. Callers MAY hold the fs's locks;
 * the ordering is those outer → dbuf's inner.
 *
 * Memory: every range owns its plaintext buffer (heap-allocated, copied
 * from the caller's data on insert). A small write that goes on where a
 * range ends may be put behind that range's bytes. It is then charged for
 * the blocks that it spans, once.
 *
 * Cap policy: per-inode cap + global cap, both in bytes of written data
 * (not counted: what the buffer keeps about a range, some hundred bytes,
 * and the room of a growing range, which is at most as much again as its
 * bytes until a drain takes some of them).
 * An insert that
 * would push EITHER cap past the limit fails with STM_ENOSPC; the caller
 * (fs.c) MUST drain (= flush) before retrying. The retry-on-ENOSPC dance
 * is documented in stm_fs_write_regular_locked's comments.
 */
#ifndef STRATUM_V2_DIRTY_BUFFER_H
#define STRATUM_V2_DIRTY_BUFFER_H

#include <stratum/types.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct stm_dirty_buffer stm_dirty_buffer;

/*
 * Create a fresh dirty buffer with the given per-inode + global caps
 * (both in bytes). Recommended defaults for v1: per_inode_cap_bytes =
 * 8 MiB (= STM_FS_RECORDSIZE_MAX), global_cap_bytes = 256 MiB.
 *
 * Returns STM_EINVAL on NULL out / zero caps, STM_ENOMEM on alloc fail.
 */
STM_MUST_USE
stm_status stm_dirty_buffer_create(size_t per_inode_cap_bytes,
                                       size_t global_cap_bytes,
                                       stm_dirty_buffer **out);

/*
 * Destroy the buffer + free all owned plaintext. SAFE to call with
 * non-empty buffer — any buffered data is silently dropped (NOT
 * flushed). Callers that want to flush MUST call stm_dirty_buffer_
 * drain_all FIRST.
 */
void stm_dirty_buffer_destroy(stm_dirty_buffer *buf);

/*
 * Insert a write at (dataset_id, ino, off, off+len). The caller's
 * `data` is COPIED into the buffer (the buffer owns the storage).
 *
 * Per writeback.tla::BufferedWrite: the new write supersedes exactly
 * the bytes it covers. A partially-overlapped existing range is
 * SPLIT-SALVAGED -- its non-overlapped head/tail bytes are preserved
 * as remnant ranges; only the covered middle is replaced. The
 * unique-bytes effect is last-writer-wins PER BYTE.
 *
 * History (Thylacine #342): the original impl whole-dropped any
 * overlapping range, arguing the lost bytes were either (a) already
 * on disk (extent-layer fallback re-reads them) or (b) a pending
 * write fully rewritten by the new one. Both legs are false for a
 * PARTIAL overlap of a never-flushed range: the sticking-out bytes
 * exist nowhere but the buffer, and dropping them made reads fall
 * through to an underlying hole / extent zero-pad -- durable
 * on-disk zeros in a go compiler archive (a 41-byte in-place
 * buildid stamp destroyed the surrounding 186-byte pending flush).
 * The same lost-head/tail class the extent layer's covering write
 * closed (#352-F1), one layer up.
 *
 * Returns:
 *   STM_OK       — success.
 *   STM_EINVAL   — NULL args, zero len.
 *   STM_ENOMEM   — allocation failure.
 *   STM_ENOSPC   — insertion would exceed per-inode or global cap.
 *                  Caller MUST drain (this inode, or all) and retry.
 *                  Per writeback.tla::BufferBoundedSize invariant.
 *
 * Concurrency: takes buf->mu internally.
 */
STM_MUST_USE
stm_status stm_dirty_buffer_insert(stm_dirty_buffer *buf,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       const void *data);

/*
 * #40 pool-aware admission (block-granular + atomic). As stm_dirty_buffer_insert,
 * but the insert is REFUSED with STM_ENOSPC if it would push the buffer's total
 * block footprint (the pool space a flush will reserve -- distinct STM_UB_SIZE
 * blocks touched, NOT logical bytes) past `max_footprint_blocks`. The footprint
 * check runs atomically with the insert under the buffer lock, so two concurrent
 * writers cannot both pass a stale free-space snapshot and jointly over-admit.
 * Pass the pool's current free-block count (e.g. stm_alloc_data_free_blocks) as
 * max_footprint_blocks; on STM_ENOSPC the caller flushes to free pool space,
 * re-reads free, and retries. The per-inode + global RAM caps still apply.
 * extra_blocks is what the drain reserves beyond the range's own blocks (a
 * covering write that rewrites a partly overlapped extent whole): the range
 * is charged it until it drains, and the remnants a later insert leaves of
 * it share that charge. More than UINT32_MAX is STM_EINVAL.
 *
 * Both numbers are as fresh as the caller's reading of them. A drain that
 * runs between that reading and the insert spends blocks the free count
 * still shows and can merge the extents the cover was read from;
 * stm_dirty_buffer_insert_admitted reads them under the buffer lock, which
 * a drain holds throughout.
 */
stm_status stm_dirty_buffer_insert_bounded(stm_dirty_buffer *buf,
                                               uint64_t dataset_id, uint64_t ino,
                                               uint64_t off, uint64_t len,
                                               const void *data,
                                               uint64_t extra_blocks,
                                               uint64_t max_footprint_blocks);

/*
 * Answers, for a range about to be inserted, its extra_blocks, as
 * stm_dirty_buffer_insert_bounded takes them, and with extra_blocks the
 * byte span [*cover_lo, *cover_hi) its drain's covering write rewrites: a
 * later range of the inode whose cover lies inside it shares its charge.
 * Runs under the buffer lock, so it must not call into the buffer. A
 * non-OK answer refuses the insert with that status.
 */
typedef stm_status (*stm_dirty_buffer_admit_fn)(void     *user,
                                                uint64_t  dataset_id,
                                                uint64_t  ino,
                                                uint64_t  off,
                                                uint64_t  len,
                                                uint64_t *extra_blocks,
                                                uint64_t *cover_lo,
                                                uint64_t *cover_hi);

/*
 * As stm_dirty_buffer_insert, charging the range the extra_blocks asked of
 * `admit` under the buffer lock, so no drain lands between the answer and
 * the insert. The pool bound is the reservation
 * (stm_dirty_buffer_set_reservation).
 */
stm_status stm_dirty_buffer_insert_admitted(stm_dirty_buffer *buf,
                                            uint64_t dataset_id, uint64_t ino,
                                            uint64_t off, uint64_t len,
                                            const void *data,
                                            stm_dirty_buffer_admit_fn admit,
                                            void *admit_user);

/*
 * stm_dirty_buffer_insert_admitted that also marks the inode's buffered
 * bytes below `hold_end` as ones the file keeps nowhere else (an inline
 * file's first write past the inline cap moves its committed bytes here
 * and empties the inode), in the same hold of buf->mu, so no drain sees
 * them unmarked. A drain callback must not drop a run that meets them
 * (stm_dirty_buffer_view_holds); the mark goes when a drain's write takes
 * them. hold_end 0 marks nothing.
 */
STM_MUST_USE
stm_status stm_dirty_buffer_insert_held(stm_dirty_buffer *buf,
                                        uint64_t dataset_id, uint64_t ino,
                                        uint64_t off, uint64_t len,
                                        const void *data,
                                        stm_dirty_buffer_admit_fn admit,
                                        void *admit_user, uint64_t hold_end);

/*
 * The pool's hold on the buffered blocks. Every insert takes the charge it
 * adds, net of the charges it supersedes, through `reserve` with the insert
 * itself; STM_ENOSPC from `reserve` refuses the insert and leaves the
 * buffer unchanged. `release` gives back what a superseding insert, a drain
 * or a drop removed; a drain calls it after each write, with what the write
 * took (0 when it failed), so the pool settles the blocks the write spent.
 * Both run under the buffer lock and must not call into the buffer.
 * stm_dirty_buffer_destroy calls neither: the owner's pool goes first. Set
 * before the first insert.
 */
typedef stm_status (*stm_dirty_buffer_reserve_fn)(void *user, uint64_t blocks);
typedef void (*stm_dirty_buffer_release_fn)(void *user, uint64_t blocks);
void stm_dirty_buffer_set_reservation(stm_dirty_buffer *buf,
                                      stm_dirty_buffer_reserve_fn reserve,
                                      stm_dirty_buffer_release_fn release,
                                      void *user);

/*
 * The most pool blocks a drain spends per block of data it writes: each
 * range is charged that many for every block it spans, plus a block per
 * record. 1, the default, holds for a drain that writes every record in
 * one run; a drain that cuts a record into pieces as short as the free
 * runs, each with its own tag, spends up to 2 on one device and 3 on a
 * mirror (stm_sync). Set before the first insert; 0 is ignored.
 */
void stm_dirty_buffer_set_charge_factor(stm_dirty_buffer *buf,
                                        uint32_t factor);

/*
 * Read-overlay lookup: copies into `out_buf` the LONGEST contiguous
 * prefix of [off, off+len) that is covered by buffered ranges for
 * (dataset_id, ino), and sets *out_covered to the byte count copied.
 *
 *   *out_covered == len   → the entire requested range is in the buffer.
 *   *out_covered <  len   → the first *out_covered bytes are in the
 *                            buffer; the remaining bytes are NOT
 *                            (caller must fall through to the extent
 *                            layer for those).
 *   *out_covered == 0    → the (off) byte itself isn't in the buffer.
 *
 * Returns STM_OK on success (including the zero-covered case).
 * Returns STM_EINVAL on NULL args.
 *
 * Concurrency: takes buf->mu internally.
 */
STM_MUST_USE
stm_status stm_dirty_buffer_lookup(stm_dirty_buffer *buf,
                                       uint64_t dataset_id, uint64_t ino,
                                       uint64_t off, uint64_t len,
                                       void    *out_buf,
                                       size_t  *out_covered);

/*
 * What tells a buffered read that a drain wrote to its file while it read the
 * extents: a commit's drain holds no pin of the inode. The read takes the mark,
 * fills from the extent layer, overlays, and does both again while the overlay's
 * mark differs. The bytes alone do not tell: a drain whose write failed after some
 * of its pieces had landed takes nothing out of the buffer. A drain holds buf->mu
 * for its whole length, so none is half way when a mark is taken.
 */
typedef struct {
    size_t   bytes;     /* buffered for the inode; 0: no drain can write to it */
    uint64_t writes;    /* the drains' writes begun, failed ones too */
} stm_dirty_buffer_mark;

/*
 * Read overlay: for every buffered range of (dataset_id, ino) that
 * overlaps [req_off, req_off+req_len), memcpy the overlap bytes from
 * the buffer onto the corresponding positions in `out_buf`. Positions
 * NOT covered by any buffered range are LEFT UNCHANGED — the typical
 * caller pre-fills `out_buf` with extent-layer data, then calls this
 * to overlay the in-RAM newer bytes (writeback.tla::ReadHidesFlushOrder).
 *
 * Returns the inode's mark as the overlay leaves it (zeros on a NULL
 * buffer / inode-not-present / zero-length request -- those overlay
 * nothing).
 *
 * Concurrency: takes buf->mu internally.
 */
stm_dirty_buffer_mark stm_dirty_buffer_overlay(stm_dirty_buffer *buf,
                                  uint64_t dataset_id, uint64_t ino,
                                  uint64_t req_off, size_t req_len,
                                  void    *out_buf);

/*
 * The fill and the overlay in one step, with every drain and every insert held
 * off: `fill(arg)` writes out_buf from the extent layer, and the buffered bytes
 * go on top. For the read whose marks went on differing. `fill` runs under
 * buf->mu, where a drain's callback runs too: it takes only locks such a callback
 * may take, and calls nothing of this buffer. On its error out_buf is undefined.
 */
STM_MUST_USE
stm_status stm_dirty_buffer_fill_and_overlay(stm_dirty_buffer *buf,
                                             uint64_t dataset_id, uint64_t ino,
                                             uint64_t req_off, size_t req_len,
                                             void    *out_buf,
                                             stm_status (*fill)(void *arg),
                                             void    *arg);


/*
 * What a drain callback may read of the inode it drains: the bytes still
 * buffered for it. Valid only inside the callback it was handed to.
 */
typedef struct stm_dirty_buffer_drain_view stm_dirty_buffer_drain_view;

/*
 * Copies every byte buffered for the view's inode in [off, off + len) into
 * dst, which holds [off, off + len); a byte not buffered is left as it is.
 * A drain callback runs under buf->mu, so it reads the buffer through this,
 * not stm_dirty_buffer_overlay.
 */
void stm_dirty_buffer_view_overlay(const stm_dirty_buffer_drain_view *view,
                                   uint64_t off, uint64_t len, void *dst);

/*
 * From a drain callback: whether the run starting at `off` meets bytes the
 * inode holds (stm_dirty_buffer_insert_held). A run starts at the inode's lowest
 * buffered byte.
 */
bool stm_dirty_buffer_view_holds(const stm_dirty_buffer_drain_view *view,
                                 uint64_t off);

/*
 * From a drain callback that fails: the other inodes' runs are not worth asking for,
 * which may take as long each. A drain of several inodes ends with this one.
 */
void stm_dirty_buffer_view_end_pass(const stm_dirty_buffer_drain_view *view);

/*
 * Per-run callback passed to drain_ino / drain_all: writes the run
 * [off, off + len) to the extent layer. The buffer-owned `data` is valid
 * only for the duration of the callback.
 *
 * A write that takes in more than the run (a covering write rewrites
 * whole every extent the run partly overlaps) takes each buffered byte
 * inside it from `view` and reports where it ended in *out_end. The
 * buffer then drops every buffered byte below *out_end, trimming a range
 * that crosses it, so no later run rewrites what this one wrote.
 * *out_end starts at off + len; a smaller value is taken as that.
 *
 * Returns STM_OK once the bytes are in the extent layer. On non-OK the
 * buffer keeps the run and everything after it.
 */
typedef stm_status (*stm_dirty_buffer_drain_cb)(
    void                              *user,
    uint64_t                           dataset_id,
    uint64_t                           ino,
    uint64_t                           off,
    uint64_t                           len,
    const void                        *data,
    const stm_dirty_buffer_drain_view *view,
    uint64_t                          *out_end);

/*
 * Drain all buffered ranges for one inode via `cb`. Ranges are emitted
 * in ASCENDING off order so the callback sees a sorted stream.
 *
 * Drain discipline (R128 P3-8 close — superseded the pre-d687666
 * all-or-nothing model): each successful callback call POPS its range
 * from the buffer immediately. On callback failure, the failed range
 * AND every un-tried range remain in the buffer; the SUCCEEDED-SO-FAR
 * ranges are gone from the buffer (they're in the extent layer). The
 * caller can retry by re-invoking drain_ino — pop-on-success prevents
 * the 2.8 GB amplification cycle that triggered the d687666 hotfix
 * (succeeded-then-failed ranges getting duplicated on every retry).
 *
 * Returns the first non-OK status if one occurred, else STM_OK.
 *
 * Note on partial-success semantics: pop-on-success covers BUFFER
 * coherence — it does NOT undo extent-layer side effects. If the
 * callback writes 2 extents successfully and the 3rd fails, the 2
 * extents remain written; the buffer keeps just the failed-and-untried
 * range(s). Re-flush emits only those (no duplicates). The user-
 * visible read returns the latest-writer-wins bytes via src_seq, so
 * the spec's ReadHidesFlushOrder holds.
 *
 * writeback.tla v1 still pins the old all-or-nothing model; a v2
 * extension capturing pop-on-success is forward-noted (see
 * src/dirty_buffer/dirty_buffer.c's drain_ino comment block).
 *
 * Concurrency: takes buf->mu for the duration of the drain. Callback
 * runs UNDER buf->mu; the callback MUST NOT call back into the buffer
 * (would deadlock).
 */
STM_MUST_USE
stm_status stm_dirty_buffer_drain_ino(stm_dirty_buffer *buf,
                                          uint64_t dataset_id, uint64_t ino,
                                          stm_dirty_buffer_drain_cb cb,
                                          void *user);

/*
 * Drain every inode. Per-inode semantics as drain_ino. Returns the
 * first non-OK status if any inode's drain failed, else STM_OK.
 *
 * Iteration order is implementation-defined (not by dataset_id/ino).
 *
 * Concurrency: takes buf->mu for the duration.
 */
STM_MUST_USE
stm_status stm_dirty_buffer_drain_all(stm_dirty_buffer *buf,
                                          stm_dirty_buffer_drain_cb cb,
                                          void *user);

/*
 * Drain every inode of `dataset_id`, and no other. Semantics, return and
 * concurrency as drain_all.
 */
STM_MUST_USE
stm_status stm_dirty_buffer_drain_dataset(stm_dirty_buffer *buf,
                                              uint64_t dataset_id,
                                              stm_dirty_buffer_drain_cb cb,
                                              void *user);

/*
 * Drop every buffered range for (dataset_id, ino) WITHOUT flushing.
 * Used by stm_fs_unlink / stm_fs_truncate-to-zero — the inode is going
 * away (or its extents are being dropped), so the buffered plaintext
 * is no longer reachable. Safe to call when the inode has no buffered
 * data (no-op).
 *
 * Concurrency: takes buf->mu internally.
 */
void stm_dirty_buffer_drop_ino(stm_dirty_buffer *buf,
                                   uint64_t dataset_id, uint64_t ino);

/* The same for every inode of the dataset. */
void stm_dirty_buffer_drop_dataset(stm_dirty_buffer *buf, uint64_t dataset_id);

/*
 * Inodes that have an entry in part `part` of the buffer, `cap` of them at
 * most, and their number, for a caller that drains them one after the other.
 * *before is UINT64_MAX for the first of them and says then where the next call
 * goes on. Such a row of calls names each entry once and ends, for it names none
 * that was made after its first call. An entry may be gone when the caller comes
 * to it, or another there.
 *
 * Concurrency: waits for no drain.
 */
#define STM_DIRTY_BUFFER_PARTS 256u
typedef struct { uint64_t ds, ino; } stm_dirty_buffer_ino;
size_t stm_dirty_buffer_inos(stm_dirty_buffer *buf, uint32_t part,
                             uint64_t *before, stm_dirty_buffer_ino *out,
                             size_t cap);

/*
 * The inode's mark now, zeros with nothing buffered for it.
 *
 * Concurrency: takes buf->mu internally, but waits for no drain where the inode
 * has nothing buffered.
 */
stm_dirty_buffer_mark stm_dirty_buffer_inode_mark(stm_dirty_buffer *buf,
                                                  uint64_t dataset_id,
                                                  uint64_t ino);

/*
 * Return the total buffered byte count across all inodes.
 *
 * Concurrency: takes buf->mu internally.
 */
size_t stm_dirty_buffer_total_bytes(stm_dirty_buffer *buf);

/* T4-A-2 shelf diagnostics: how often the range data-buffer shelf served
 * an insert (hits) vs fell to a fresh malloc (misses). The shelf reuses
 * drained ranges' buffers so the insert memcpy runs on resident,
 * TLB-warm pages instead of demand-zero-faulting fresh ones. */
void stm_dirty_buffer_shelf_stats(stm_dirty_buffer *buf,
                                    uint64_t *hits, uint64_t *misses);

/*
 * Return the total buffered block footprint across all inodes (the pool space
 * a full flush reserves; #40 admission's currency). Concurrency: takes buf->mu.
 */
uint64_t stm_dirty_buffer_total_footprint_blocks(stm_dirty_buffer *buf);

/*
 * Return true if the buffer holds any range for (dataset_id, ino).
 * Test/introspection probe (fs.c has no production call sites since the
 * C-2-F2-audit retry protocol moved the read path onto the byte-count
 * token above; unlink's cleanup calls drop_ino directly, kind-gated).
 *
 * Concurrency: takes buf->mu internally.
 */
bool stm_dirty_buffer_has_ino(stm_dirty_buffer *buf,
                                  uint64_t dataset_id, uint64_t ino);

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_DIRTY_BUFFER_H */
