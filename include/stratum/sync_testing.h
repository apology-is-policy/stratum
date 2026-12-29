/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_sync — test-only accessors.
 *
 * This header exposes internal hooks useful ONLY for tests.
 * Production binaries have no legitimate reason to pierce these
 * abstractions; callers outside the test tree should not include
 * this header.
 *
 * P7-CAS-4b: tests need to override the FastCDC parameters used by
 * `stm_sync_migrate_to_cold`'s chunking pass. ARCH §6.9.4 defaults
 * (8 MiB avg / 2 MiB min / 32 MiB max) won't trigger sub-chunking
 * on the MVP recordsize cap (128 KiB) because every extent is
 * smaller than `min_size`. Tests override with small params (e.g.,
 * 16 KiB avg / 4 KiB min / 64 KiB max) to exercise multi-chunk
 * migrate behavior.
 *
 * The override is purely runtime; CDC params are not persisted on
 * disk (the same plaintext + same params yield identical
 * boundaries, so chunking is a stateless transformation). Any
 * future production "per-dataset CDC params" wiring will surface
 * a non-test API; this seam stays test-only.
 *
 * Gated behind `STRATUM_BUILD_TESTING_HOOKS` so production builds
 * cannot extern-declare the symbol — same containment posture as
 * `<stratum/snapshot_testing.h>`'s `stm_snapshot_create_for_test`.
 */
#ifndef STRATUM_V2_SYNC_TESTING_H
#define STRATUM_V2_SYNC_TESTING_H

#include <stratum/cdc.h>
#include <stratum/keyschema.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_sync;
typedef struct stm_sync stm_sync;

#ifdef STRATUM_BUILD_TESTING_HOOKS
/*
 * Override the sync handle's FastCDC chunker parameters. Validates
 * `params` via `stm_cdc_init` (same constraints as the public init
 * — min/avg/max ordering, mask popcounts, hardcap).
 *
 * Takes `s->lock` so concurrent migrate calls observe a consistent
 * snapshot of the cdc instance (cdc is read-only after init; the
 * setter atomically replaces the embedded struct under the lock).
 *
 * Returns STM_OK on success. STM_EINVAL if `s` or `params` are
 * NULL or `params` fails the validity check.
 */
STM_MUST_USE
stm_status stm_sync_set_cdc_params_for_test(stm_sync *s,
                                              const stm_cdc_params *params);

/*
 * Drop every decrypted-extent cache entry (self-serializes on the
 * cache's own writer lock; RC-1 took the dcache off s->lock).
 *
 * The extent WRITE path populates the cache (the plaintext is in hand
 * at write time), so a freshly-written extent's first read is served
 * from RAM. Tests that exercise the DISK read path — replica
 * fallback, corrupted-replica error surfacing, decrypt-on-read —
 * call this between the write and the read; without it those reads
 * never consult the device and pass (or fail) vacuously.
 */
void stm_sync_dcache_drain_for_test(stm_sync *s);

/*
 * RC-1 concurrency-hammer pass-throughs into the (static) dcache
 * writer/reader paths, so a test can drive lock-free readers against
 * concurrent insert/evict/drain directly. The lookup hook carries the
 * production contract: the CALLING THREAD must hold an active
 * stm_ebr_enter pin (see <stratum/ebr.h>); it copies
 * plaintext[slice_off .. slice_off+slice_len) into `out` and returns
 * true on a hit. The insert hook is best-effort exactly like the
 * production path (silently skips on OOM / oversize).
 */
void stm_sync_dcache_insert_for_test(stm_sync *s,
                                     const uint8_t key[32],
                                     uint8_t kind_tag,
                                     const void *plaintext, size_t len);
bool stm_sync_dcache_lookup_for_test(stm_sync *s,
                                     const uint8_t key[32],
                                     uint8_t kind_tag, size_t len,
                                     size_t slice_off, size_t slice_len,
                                     void *out);

/*
 * RC-3 write-window seam: `hook(ctx)` is invoked by the PUBLIC
 * stm_sync_write_extent between its unlocked Phase 2 (encrypt +
 * device write) and its locked index-commit epilogue — the exact
 * window the three-phase split opens. Tests use it to land a
 * deterministic rotate+sweep (the key-liveness retry), evict-dek
 * (the populate gate), or wedge inside a single in-flight write.
 * The hook runs with NO sync locks held and may call any public
 * stm_sync_* API. Pass hook=NULL to clear.
 */
void stm_sync_set_write_phase2_hook_for_test(stm_sync *s,
                                                void (*hook)(void *ctx),
                                                void *ctx);

/*
 * The promote's twin of the write hook: invoked by each try at one COLD
 * record that writes with s->lock released (stm_sync_promote_to_hot, its
 * bounded form, and stm_sync_promote_cold_at), between its encrypt +
 * device writes and the locked epilogue that swaps the record; the chunk
 * was read before, unlocked, or under the lock once an unlocked read of
 * it failed. Runs with NO sync
 * locks held and may call any public stm_sync_* API. Reached through
 * stm_fs_promote_to_hot or the login promote, it runs under fs->global
 * SH, the inode's pin and a txn span: an fs call there that needs EX, that
 * pin or a reclaim deadlocks (a reclaim aborts), and so may one taking
 * fs->global SH or a txn span again (each waits behind a queued EX or
 * reclaim). Reached through a covering write, it runs under fs->global SH
 * or EX, in a drain under the dirty buffer's lock as well, in a direct
 * write under the inode's pin and a txn span: an fs call there may not
 * return. Pass hook=NULL to clear.
 */
void stm_sync_set_promote_phase2_hook_for_test(stm_sync *s,
                                               void (*hook)(void *ctx),
                                               void *ctx);

/*
 * stm_sync_promote_cold_at's fully locked body alone, in one s->lock hold (the
 * chunk read, the encrypt and the device writes under the lock, as
 * truncate's pre-promote): a control for the tests of the unlocked try.
 */
STM_MUST_USE
stm_status stm_sync_promote_cold_at_locked_for_test(stm_sync *s,
                                                    uint64_t dataset_id,
                                                    uint64_t ino, uint64_t off,
                                                    bool *out_record_bad);

/* Whether no thread holds the sync handle's lock right now (a trylock). */
bool stm_sync_lock_is_free_for_test(stm_sync *s);

/*
 * RC-3 read-window seam, the fetch twin of the write hook: invoked
 * by the HOT-extent fetch between the decrypt and the dcache
 * populate — the maximal-late point of the DEK-copy .. populate
 * window a concurrent stm_sync_evict_dek can land inside. Runs with
 * NO sync locks held (the fetch is the RC-2 unlocked path). It does
 * NOT fire on locked-context fetches: the compounds under s->lock,
 * and the second attempt of a read whose unlocked fetch failed, which
 * is made under s->lock. So a hook that takes s->lock is safe. Pass
 * hook=NULL to clear.
 */
void stm_sync_set_read_prepopulate_hook_for_test(stm_sync *s,
                                                    void (*hook)(void *ctx),
                                                    void *ctx);

/*
 * The read's stale-record seam: invoked by a LOCK-FREE fetch (the
 * stm_sync_read_extent miss path, and the snapshot read's) before it
 * uses anything its extent record names. The record is a copy by then
 * and no pin and no lock is held, so a hook may rotate, overwrite and
 * sweep: that is the window in which the record's key can be pruned
 * under the reader. It may as well overwrite, commit and write other
 * files: the window in which the record's blocks can be given out
 * again. It does NOT fire on locked-context fetches, the
 * read's own second attempt among them, so a hook that takes s->lock
 * is safe. Pass hook=NULL to clear.
 */
void stm_sync_set_read_prefetch_hook_for_test(stm_sync *s,
                                                 void (*hook)(void *ctx),
                                                 void *ctx);

/*
 * on=true lets the cold tier take a user-sealed dataset's data, which a
 * pool written before it refused may hold, so a test can build one.
 * on=false restores the refusal.
 */
void stm_sync_set_cas_admits_sealed_for_test(stm_sync *s, bool on);

/* `last` stands for the serial of the last data write (extent.h). */
void stm_sync_set_write_serial_for_test(stm_sync *s, uint64_t last);

/*
 * on=true lets the cold tier make chunks longer than the recordsize, as it
 * did before it capped them, so a test can build the records an older pool
 * holds. on=false restores the cap.
 */
void stm_sync_set_cold_chunks_uncapped_for_test(stm_sync *s, bool on);

/*
 * on=true lets stm_sync_recv_cold_extent and stm_sync_recv_cold_extent_ref
 * take a record off the 4 KiB grid, as they did before they refused one,
 * so a test can build the records an older pool may hold. on=false
 * restores the refusal.
 */
void stm_sync_set_recv_admits_offgrid_for_test(stm_sync *s, bool on);

/* The next copy of the map of keys finds no memory (STM_ENOMEM). */
void stm_sync_fail_next_dek_map_for_test(stm_sync *s);

/*
 * The evict's seam: invoked by stm_sync_evict_dek after it publishes the
 * map that shows the evict and before it moves the evict count, with
 * s->lock HELD (a hook must not take it; a thread it starts that does
 * waits for the evict to finish). Pass hook=NULL to clear.
 */
void stm_sync_set_evict_published_hook_for_test(stm_sync *s,
                                                void (*hook)(void *ctx),
                                                void *ctx);

/*
 * on=true sends stm_sync_read_extent and stm_sync_read_extent_at_snap
 * down their serial locked paths, so a test can reach them. Otherwise the
 * live read takes its locked path when the thread has no EBR handle, when
 * the lock-free lookup keeps meeting a seal, or when the unlocked fetch
 * fails; the snapshot read only with no EBR handle or no extent index.
 * on=false restores the lock-free path.
 */
void stm_sync_force_locked_read_for_test(stm_sync *s, bool on);

/*
 * Scrub's stale-record seam: invoked by the production verify
 * callback (stm_sync_scrub_install_production_cb) after it has taken
 * its extent record by value and resolved the record's key, and
 * before it reads a replica. The caller holds the scrub's lock and
 * the pool's shared lock, not s->lock, so a hook may overwrite the
 * extent, commit and write other files: the window in which the
 * record's blocks can be given out again. A hook that commits takes
 * the pool's shared lock a second time on the same thread, which
 * deadlocks if a pool writer (a device add, fail or evacuation) is
 * waiting for it, so such a hook is for a test that runs no pool
 * writer meanwhile. The rewrite has its own seam, below. Pass
 * hook=NULL to clear.
 */
void stm_sync_set_scrub_verify_hook_for_test(stm_sync *s,
                                                void (*hook)(void *ctx),
                                                void *ctx);

/*
 * Scrub's rewrite seam: invoked by the production verify callback under
 * s->lock, in its second look, for each failed replica it is about to
 * rewrite: after the block has been found the extent's (its device
 * ONLINE, the allocator's run there) and before the write. The hook
 * runs holding s->lock, so it must not take it (no commit, no write):
 * it is where a test sees that the lock is held across the rewrite.
 * Pass hook=NULL to clear.
 */
void stm_sync_set_scrub_rewrite_hook_for_test(stm_sync *s,
                                                 void (*hook)(void *ctx),
                                                 void *ctx);

/*
 * Whether s->lock is free at this instant: 0 when it was (taken and
 * given back at once), else pthread_mutex_trylock's error, EBUSY while
 * another thread holds it; -1 for a NULL handle. For a test's helper
 * thread to see that a seam runs under the lock.
 */
int stm_sync_trylock_for_test(stm_sync *s);

/*
 * RC-6 (#35) read-window seam, the [insert, publish] twin of the
 * prepopulate hook: invoked by the HOT-extent fetch between the
 * PROVISIONAL dcache insert and its commit-or-kill publish
 * (dcache_publish_hot_gated) — the exact span the RC-3 audit-F1
 * third-party probe targets. Same contract as the prepopulate seam:
 * runs with NO sync locks held, and does not fire on locked-context
 * fetches, so a hook that takes s->lock is safe. Pass hook=NULL to
 * clear.
 */
void stm_sync_set_read_postinsert_hook_for_test(stm_sync *s,
                                                   void (*hook)(void *ctx),
                                                   void *ctx);

/*
 * TLY-A3-keyslot: insert a keyschema slot carrying a chosen
 * `wrapper` tag and an opaque `wrapped` blob, WITHOUT performing a
 * real cryptographic wrap. Persisted on the next stm_sync_commit.
 *
 * This seam injects a CORVUS (or any-wrapper) slot directly, with no
 * live corvus and no real cryptographic wrap. The production WRAP
 * path is `stm_sync_add_dataset_key_corvus` (TLY-A3-keyslot-wrap
 * chunk 5a) — but driving it needs a live corvus, so the
 * mount-failure-mode tests (no-corvus / corvus-rejects /
 * corvus-unreachable) stay on this seam: it stands up a pool carrying
 * a STM_KS_WRAPPER_CORVUS slot with a chosen opaque blob, which the
 * test then exercises against an absent or canned-DEK fake corvus.
 * The blob is whatever bytes the caller supplies.
 *
 * The slot is inserted as CURRENT. The DEK is NOT added to the
 * in-RAM DEK map — the point of the test is that a subsequent
 * stm_sync_open rehydrates it via the wrapper-routed unwrap path.
 *
 * Returns STM_OK; STM_EINVAL on NULL/oversize args; propagates
 * keyschema-layer errors otherwise.
 *
 * TLY-A3-keyslot-wrap: `corvus_dataset_path` follows the keyschema
 * rule — REQUIRED (non-NULL, 1..STM_KEYSCHEMA_CORVUS_PATH_MAX) for a
 * STM_KS_WRAPPER_CORVUS slot, absent (NULL, 0) for every other
 * wrapper. STM_EINVAL on violation. The mount-time UNWRAP reads the
 * stored path back from the slot, so a CORVUS test slot must supply
 * the path the fake corvus expects.
 */
STM_MUST_USE
stm_status stm_sync_keyschema_insert_for_test(stm_sync *s,
                                                uint64_t dataset_id,
                                                uint64_t key_id,
                                                stm_keyschema_wrapper wrapper,
                                                const void *wrapped,
                                                size_t wrapped_len,
                                                const char *corvus_dataset_path,
                                                size_t corvus_dataset_path_len);

/*
 * Make the drop_n-th block a data op drops from now on (1-based; 0 for
 * none) answer `fail` in place of its refcount, dead-list or free step.
 * One-shot.
 */
void stm_sync_fail_next_drop_for_test(stm_sync *s, unsigned drop_n,
                                      stm_status fail);

/* Make the next stm_sync_purge_dataset_keys that has a key in RAM to
 * remove run out of memory building its map. One-shot. */
void stm_sync_fail_next_purge_for_test(stm_sync *s);

/* Whether the pool's record of allocator trees (the roots object) holds
 * one for device_id. */
bool stm_sync_roots_has_for_test(stm_sync *s, uint16_t device_id);
#endif /* STRATUM_BUILD_TESTING_HOOKS */

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_SYNC_TESTING_H */
