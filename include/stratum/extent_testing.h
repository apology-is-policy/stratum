/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_extent — test-only accessors.
 *
 * This header exposes internal hooks useful ONLY for tests. Production
 * binaries have no legitimate reason to pierce these abstractions;
 * callers outside the test tree should not include this header.
 *
 * Same gate convention as <stratum/dataset_testing.h>: every symbol is
 * behind the STRATUM_BUILD_TESTING_HOOKS compile flag, set PUBLIC on
 * stm_extent by the test build.
 */
#ifndef STRATUM_V2_EXTENT_TESTING_H
#define STRATUM_V2_EXTENT_TESTING_H

#include <stdint.h>

#include <stratum/extent.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS
/*
 * Called by stm_extent_lookup_by_paddr's walk for every extent record it
 * visits, with the walk's locks and pin held, so a test can park the walk
 * inside a dataset's engine. NULL clears it. Set it only while no walk runs.
 */
typedef void (*stm_extent_paddr_walk_hook)(uint64_t dataset_id, void *arg);
void stm_extent_set_paddr_walk_hook_for_test(stm_extent_paddr_walk_hook fn,
                                             void *arg);

/*
 * Called from the extent index's collect callback for every record it
 * visits: by stm_extent_iter_ds's walk of a dataset's live engine (the
 * extent index's lock and an EBR pin held) and stm_extent_ds_has_cold's
 * scan of it (an EBR pin and no lock held) (`engine` is the engine walked),
 * by the per-ino collect, by stm_extent_iter_ds_at's scan of a captured
 * tree and by the captured-tree lookups (stm_extent_index_lookup_at_root,
 * _lookup_or_next_at_root) (`engine` NULL for all three; the last two hold
 * no lock and no pin of their own, though stm_sync_read_extent_at_snap's
 * fallback with no EBR handle calls the lookup under the sync's lock). A test
 * parks a walk inside the live engine with it, or fails the walk: a status
 * other than STM_OK ends it as a scan error would. On a live engine's walk
 * it runs pinned: it must not take the dataset index's lock there.
 * NULL clears it. Set it only while no walk runs.
 */
struct stm_btree_engine;
typedef stm_status (*stm_extent_walk_hook)(uint64_t dataset_id,
                                           const struct stm_btree_engine *engine,
                                           void *arg);
void stm_extent_set_walk_hook_for_test(stm_extent_walk_hook fn, void *arg);

/* The records the lookups at an offset have read, of every index. */
uint64_t stm_extent_lookup_visits_for_test(void);

/* How often records of a captured tree were walked to see whether extents near a
 * place overlap. */
uint64_t stm_extent_captured_walks_for_test(void);

/* Give what those walks found `n` places instead of all there are (0 restores them), so
 * that files, windows and trees have to share one. Set it only while no lookup runs. */
void stm_extent_set_captured_places_for_test(uint32_t n);

/* Believe what such a walk found with something unread for `ns` (UINT64_MAX restores the ten
 * seconds). Set it only while no lookup runs. */
void stm_extent_set_captured_again_for_test(uint64_t ns);

/* Call `fn` before each further scan of a lookup at an offset, of every index;
 * NULL clears it. Set it only while no lookup runs. */
void stm_extent_set_around_hook_for_test(void (*fn)(void *), void *arg);

/*
 * Make each slice of stm_extent_ds_has_cold's scan read at most `records`
 * records past (0 restores the default), so a test can span slices with a
 * small dataset.
 */
void stm_extent_set_cold_slice_for_test(uint32_t records);

/*
 * Make the next stm_extent_shift_range_keys answer `fail` from its
 * del_n-th delete (1-based; 0 for none), or from its put_n-th put on
 * (0 for none), in place of the engine call. One-shot.
 */
void stm_extent_fail_next_shift_for_test(stm_extent_index *idx,
                                         unsigned del_n, unsigned put_n,
                                         stm_status fail);

/*
 * Make the del_n-th extent-record delete from now on (1-based; 0 for none)
 * answer `fail` in place of the engine call. One-shot.
 */
void stm_extent_fail_next_delete_for_test(stm_extent_index *idx,
                                          unsigned del_n, stm_status fail);

/*
 * Make the put_n-th extent-record put from now on (1-based; 0 for none)
 * answer `fail` in place of the engine call. One-shot.
 */
void stm_extent_fail_next_put_for_test(stm_extent_index *idx,
                                       unsigned put_n, stm_status fail);

/*
 * Put `rec` as it is, past the checks a write or a reflink makes of it: what
 * the encoder refuses is still refused.
 */
stm_status stm_extent_put_for_test(stm_extent_index *idx,
                                   const stm_extent_record *rec);

/*
 * Make the next stm_extent_count_for_ino answer `fail` in place of its
 * count. One-shot; STM_OK disarms.
 */
void stm_extent_fail_next_count_for_test(stm_extent_index *idx,
                                         stm_status fail);

/*
 * The check of all records (stm_extent_index_mount_validate, _verify) sorts its runs of
 * blocks in parts of `runs` each, so that a few records make many parts. 0 restores the
 * default. Set it only while no check runs.
 */
void stm_extent_set_check_part_for_test(size_t runs);

/*
 * Refuse the nth allocation that such a check makes from now on (1-based; 0 for none).
 * One-shot.
 */
void stm_extent_refuse_check_memory_for_test(unsigned nth);

/*
 * The nth record (1-based) of dataset `ds` that a walk over all datasets reads from now on
 * does not decode: `fail`. One-shot; nth 0 disarms.
 */
void stm_extent_fail_walk_at_for_test(uint64_t ds, unsigned nth, stm_status fail);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_EXTENT_TESTING_H */
