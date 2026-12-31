/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_fs — test-only accessors.
 *
 * This header exposes internal hooks useful ONLY for tests and
 * fault-injection fuzzers. Not part of the stable API; callers
 * outside the test tree should not include this header.
 *
 * Chunk 8: the crash-injection fuzzer needs to arm injection on
 * the live bdev handle that stm_fs owns, which is not exposed
 * through the public stm_fs.h. This accessor is the minimum seam
 * required to drive the fuzzer; a production binary has no legitimate
 * reason to pierce the abstraction.
 */
#ifndef STRATUM_V2_FS_TESTING_H
#define STRATUM_V2_FS_TESTING_H

#include <stratum/types.h>
#include <stratum/sync.h>        /* stm_sync_store_growth */

#ifdef __cplusplus
extern "C" {
#endif

struct stm_fs;
struct stm_bdev;
struct stm_sync;

/*
 * Borrow a pointer to the underlying bdev of a mounted stm_fs. The
 * returned pointer is owned by the stm_fs and valid only until
 * stm_fs_unmount returns. Intended for fault-injection APIs in
 * <stratum/block_inject.h>.
 */
struct stm_bdev *stm_fs_bdev_for_test(struct stm_fs *fs);

/*
 * Borrow a pointer to the sync handle of a mounted stm_fs. Tests that
 * need to drive the snapshot / dataset / extent indices directly can
 * use this with stm_sync_snapshot_index / _dataset_index /
 * _extent_index. P7-4 dead-list routing tests depend on this seam to
 * verify drop_paddr_locked's decisions. Same lifetime contract as
 * stm_fs_bdev_for_test.
 */
struct stm_sync *stm_fs_sync_for_test(struct stm_fs *fs);

/*
 * TLY-A1 (R137 P2-2 close): clear the on-disk ub_pool_serial field
 * in EVERY committed uberblock at `path`, simulating a pre-Thylacine
 * pool that was never bound. The path must NOT be mounted.
 *
 * Mechanism: open the bdev, walk every label × commit-slot position
 * via stm_sb_label_read, decode the UB, zero its ub_pool_serial,
 * re-encode (which recomputes the BLAKE3 csum), write back.
 * Slots that don't decode (blank / STM_ENOENT, wrong version /
 * STM_EBADVERSION, corrupt / STM_ECORRUPT) are left untouched.
 *
 * Used to exercise the "both all-zero, succeed" matrix-row in
 * STRATUM-API-V1.md §3.3 that production format-time CSPRNG-fill
 * normally prevents.
 *
 * NULL path returns STM_EINVAL. Bdev / decode / encode errors that
 * are NOT one of {STM_ENOENT, STM_EBADVERSION, STM_ECORRUPT}
 * propagate.
 */
stm_status stm_fs_test_clear_pool_serial(const char *path);

/* Where a directory rename's walk pauses for a test. Outside the guard: fs.c
 * names these points in every build, hooks or none. */
typedef enum {
    STM_FS_RENAME_WALK_DIR,
    STM_FS_RENAME_WALK_CHECKED
} stm_fs_rename_walk_point;

#ifdef STRATUM_BUILD_TESTING_HOOKS
/*
 * Make stm_fs_listxattr take its SH fallback whatever its lockless legs
 * answer, and call `fn` (when not NULL) between the fallback's count and
 * materialize passes, with fs->global SH and the inode's shared pin held.
 * false / NULL restore it. Set it only while no listxattr runs on `fs`.
 */
typedef void (*stm_fs_listxattr_fallback_hook)(void *arg);
void stm_fs_set_listxattr_fallback_for_test(stm_fs *fs, bool force,
                                            stm_fs_listxattr_fallback_hook fn,
                                            void *arg);

/*
 * Call `fn` in the lockless legs of stm_fs_getxattr and stm_fs_listxattr
 * after the inode's existence check and before the xattr read, with no fs
 * lock and no EBR section held, so it may write. NULL restores it. Set it
 * only while no xattr read runs on `fs`.
 */
typedef void (*stm_fs_xattr_read_gap_hook)(void *arg);
void stm_fs_set_xattr_read_gap_hook_for_test(stm_fs *fs,
                                             stm_fs_xattr_read_gap_hook fn,
                                             void *arg);

/*
 * Call `fn` as a freed inode's cleanup starts (the inode is already
 * freed; its xattrs, lock records, dirent records and extents are not yet
 * dropped), with fs->global SH and the inode's exclusive pin held: `fn`
 * may read the indexes, not call the fs. NULL restores it.
 */
typedef void (*stm_fs_free_cleanup_hook)(uint64_t dataset_id, uint64_t ino,
                                         void *arg);
void stm_fs_set_free_cleanup_hook_for_test(stm_fs *fs,
                                           stm_fs_free_cleanup_hook fn,
                                           void *arg);

/*
 * The commits `fs` has made keeping the deletes' reserve on the metadata
 * area: those made while an op that can grow the metadata had passed its
 * guard since the mark was last cleared.
 */
uint64_t stm_fs_floored_commits_for_test(stm_fs *fs);

/*
 * The nodes the deletes' reserve holds for the dataset trees this epoch:
 * the largest of every dataset's minimal delete after this commit.
 */
uint64_t stm_fs_deletes_reserve_nodes_for_test(stm_fs *fs);

/* Dataset ds's minimal delete this epoch, in nodes (UINT64_MAX: no entry). */
uint64_t stm_fs_dataset_delete_nodes_for_test(stm_fs *fs, uint64_t ds);

/*
 * The whole deletes' reserve this epoch would keep, uncredited, in nodes (a
 * minimal delete's in the dataset trees and in the stores), and those device
 * 0's bootstrap had available as the epoch began.
 */
void stm_fs_deletes_reserve_for_test(stm_fs *fs, uint64_t *reserve,
                                     uint64_t *avail);

/* Metadata nodes that the epoch's claims so far need, with what a growing op leaves for the
 * deletes, and how many were available as it began. */
uint64_t stm_fs_admit_need_for_test(stm_fs *fs, uint64_t *avail);

/* The least available nodes with which admission takes `g`, dataset trees of `nodes`
 * nodes and `frag` extent pieces past the first; no rollback's credit. `runs`: the free
 * runs that cap the pieces. Its state is as before. */
uint64_t stm_fs_admit_least_for_test(stm_fs *fs, const stm_sync_store_growth *g,
                                     uint64_t nodes, uint64_t frag, bool growing,
                                     uint64_t *runs);

/* The most entries of deleted snapshots a step may give back, in place of what is
 * built in (0: that again); STM_FS_LISTS_NO_STEP: no step at all, so what they owe
 * stays. */
#define STM_FS_LISTS_NO_STEP UINT64_MAX
void stm_fs_set_lists_step_for_test(stm_fs *fs, uint64_t most);

/* The next `rounds` steps find room for `fits` entries at most, as in an epoch that
 * holds much else. */
void stm_fs_lists_step_fits_for_test(stm_fs *fs, uint64_t fits, uint32_t rounds);

/* How many records the commit under way must not free for a tree that goes live; 0 once the
 * rollback is over. And how many records rollbacks have compared by their hashes. */
size_t stm_fs_going_live_for_test(const stm_fs *fs);
uint64_t stm_fs_cold_looks_for_test(void);

/* How many steps went on since the mount. */
uint64_t stm_fs_lists_steps_for_test(stm_fs *fs);

/* The deletes' reserve were the stores of these sizes, in nodes. */
uint64_t stm_fs_deletes_reserve_over_for_test(stm_fs *fs,
                                              const stm_sync_stores *stores);

/*
 * Make the next inode free that unlink, rmdir, rename over an existing
 * name, unlink_anon or a create_anon that gives up attempts answer `fail`
 * instead, leaving the inode as it was. One-shot; STM_OK disarms. This, the three above and the
 * fourteen below that take an `fs` belong to it and go with it at unmount.
 */
void stm_fs_fail_next_inode_free_for_test(stm_fs *fs, stm_status fail);

/* Asked as an orphan (its last close's, the sweep's, unlink_anon's) is
 * freed, and before each step of a free in steps; what it answers other than
 * STM_OK stands in place of the free, or of the step.
 * Under the inode's pin. NULL clears it. */
typedef stm_status (*stm_fs_orphan_free_hook)(uint64_t ino, void *arg);
void stm_fs_set_orphan_free_hook_for_test(stm_fs *fs,
                                          stm_fs_orphan_free_hook fn,
                                          void *arg);

/* Called after each step of a free in steps, with no lock held; what it
 * answers other than STM_OK ends the free there. NULL clears it. */
typedef stm_status (*stm_fs_orphan_step_hook)(uint64_t ino, void *arg);
void stm_fs_set_orphan_step_hook_for_test(stm_fs *fs,
                                          stm_fs_orphan_step_hook fn,
                                          void *arg);

/*
 * Make the next dirent that unlink, rmdir or rename over an existing
 * name installs to give a name back, after a free that failed, answer
 * `fail` instead. One-shot; STM_OK disarms.
 */
void stm_fs_fail_next_name_back_for_test(stm_fs *fs, stm_status fail);

/*
 * Make the next drop of a reused ino's old dirent records, which a create
 * handed that ino runs before it links the new inode, answer `fail`
 * instead. One-shot; STM_OK disarms.
 */
void stm_fs_fail_next_reused_ino_drop_for_test(stm_fs *fs, stm_status fail);

/*
 * Make stm_fs_name_to_handle skip its lockless reads and take the
 * fs->global SH path, as when a lockless read answers EBUSY. false
 * restores it.
 */
void stm_fs_force_name_to_handle_fallback_for_test(stm_fs *fs, bool force);

/*
 * Call `fn` in stm_fs_name_to_handle just before each commit it makes
 * (`after` false) and just after each that succeeds (`after` true), with
 * no fs lock held, so it may change the namespace. `commits` counts the
 * commits made before the one in question. NULL restores it. Set it only
 * while no name_to_handle runs on `fs`.
 */
typedef void (*stm_fs_handle_commit_hook)(stm_fs *fs, unsigned commits,
                                          bool after, void *arg);
void stm_fs_set_handle_commit_hook_for_test(stm_fs *fs,
                                            stm_fs_handle_commit_hook fn,
                                            void *arg);

/*
 * Call `fn` in stm_fs_name_to_handle's durable check between its read of
 * the dataset's durable root and its lookup in that tree: fs->global SH
 * and an fs->txn span are held. `fn` may not call the fs (it may start a
 * thread that does). NULL restores it.
 */
typedef void (*stm_fs_handle_read_hook)(void *arg);
void stm_fs_set_handle_read_hook_for_test(stm_fs *fs,
                                          stm_fs_handle_read_hook fn,
                                          void *arg);

/*
 * Make the next dirent an overwriting or plain rename installs at its
 * destination, or the next drop (or whiteout) of its source name, answer
 * `fail` instead. One-shot each; STM_OK disarms.
 */
void stm_fs_fail_next_rename_install_for_test(stm_fs *fs, stm_status fail);
void stm_fs_fail_next_rename_src_drop_for_test(stm_fs *fs, stm_status fail);

/*
 * Call `fn` as a rename's rollback ends, before it releases its pins and
 * fs->global SH, with whether the fs is wedged at that point. `fn` may
 * not call the fs. NULL restores it.
 */
typedef void (*stm_fs_rename_rollback_hook)(bool wedged, void *arg);

/*
 * Call `fn` where a rename of a directory holds its turn: after each directory of its walk down the
 * subtree, and once the walk has found the target is not under it. `fn` may start another rename and
 * wait a bounded time for it. NULL restores it. A rename reads the hook as it walks, under no lock
 * of the hook's: set it and clear it only while no rename runs.
 */
typedef void (*stm_fs_rename_walk_hook)(stm_fs_rename_walk_point at, void *arg);
void stm_fs_set_rename_walk_hook_for_test(stm_fs *fs,
                                          stm_fs_rename_walk_hook fn,
                                          void *arg);

void stm_fs_set_rename_rollback_hook_for_test(stm_fs *fs,
                                              stm_fs_rename_rollback_hook fn,
                                              void *arg);

/*
 * Call `fn` in a snapshot rollback behind its first commit and the check that the snapshot's
 * tree may go live, before the swap, under fs->global EX. The check waits for the extent
 * index's lock; from here to the swap nothing does. `fn` may not call the fs. NULL restores it.
 */
typedef void (*stm_fs_rollback_committed_hook)(void *arg);
void stm_fs_set_rollback_committed_hook_for_test(stm_fs *fs,
                                                 stm_fs_rollback_committed_hook fn,
                                                 void *arg);

/*
 * Call `fn` in a snapshot rollback's reclaim as soon as its data-extent tier
 * has made its frees, the first of blocks a send streams: the newer snapshots
 * are out of the index; the cold tier, the target's lists and the cascade are
 * still to come; nothing is committed. Under fs->global EX; `fn` may not call
 * the fs. NULL restores it.
 */
typedef void (*stm_fs_rollback_data_freed_hook)(void *arg);
void stm_fs_set_rollback_data_freed_hook_for_test(stm_fs *fs,
                                                  stm_fs_rollback_data_freed_hook fn,
                                                  void *arg);

/*
 * Call `fn` in a snapshot rollback just before it swaps the dataset's root
 * (stm_dataset_index_set_engine_root), after its first commit and its floor
 * raise. Under fs->global EX and no other lock; `fn` may not call the fs.
 * NULL restores it.
 */
typedef void (*stm_fs_rollback_swap_hook)(void *arg);
void stm_fs_set_rollback_swap_hook_for_test(stm_fs *fs,
                                            stm_fs_rollback_swap_hook fn,
                                            void *arg);

/*
 * Make the next snapshot rollback's root swap answer `fail` without
 * swapping, as set_engine_root refuses (it bails before it changes the
 * slot). One-shot; STM_OK disarms.
 */
void stm_fs_fail_next_rollback_swap_for_test(stm_fs *fs, stm_status fail);

/*
 * Make `n` of the frees of device-0 nodes snapshot rollbacks reclaim --
 * one in every `every` (0 or 1: each), from the next -- answer `fail`
 * without freeing, as a free out of memory does. STM_OK disarms.
 */
void stm_fs_fail_rollback_node_frees_for_test(stm_fs *fs, stm_status fail,
                                              uint32_t n, uint32_t every);

/*
 * Make the next snapshot rollback's raise of its dataset's floors answer
 * `fail` without raising them (after its admission, before its swap).
 * One-shot; STM_OK disarms.
 */
void stm_fs_fail_next_rollback_floors_for_test(stm_fs *fs, stm_status fail);

/*
 * Make the next credited snapshot rollback hold its credit to its frees
 * without reading what they gave, as when that read cannot allocate.
 * One-shot.
 */
void stm_fs_leave_next_rollback_gain_unread_for_test(stm_fs *fs);

/*
 * What the last credited snapshot rollback's frees gave (`gain_known`
 * false: bounded, not read) and the credit it kept after them.
 */
void stm_fs_rollback_settle_for_test(stm_fs *fs, bool *gain_known,
                                     uint64_t *gain, uint64_t *settled);

/*
 * With `off`, a snapshot rollback's admission credits nothing for the
 * nodes its commit frees, as before vote 174; false restores the credit.
 */
void stm_fs_set_rollback_credit_off_for_test(stm_fs *fs, bool off);

/*
 * With `off`, a freed inode is never retired, as when every free's cleanup
 * leaves a record keyed to the ino: each stays FREED for a create to
 * reuse, the dataset's highest or not. false restores retiring.
 */
void stm_fs_set_retire_off_for_test(stm_fs *fs, bool off);

/*
 * Call `fn` when a free has picked a surplus FREED record to retire
 * (stm_inode_freed_surplus) and found nothing keyed to it, before its
 * delete is claimed: fs->global SH, the freeing op's pins and the
 * record's FREED pin held. `fn` may read the indexes and try pins, not
 * call the fs. NULL restores it.
 */
void stm_fs_set_surplus_hook_for_test(stm_fs *fs, stm_fs_free_cleanup_hook fn,
                                      void *arg);

/*
 * What the last snapshot rollback's admission credited for the nodes its
 * commit frees (stm_sync_meta_free_credit), as last asked.
 */
uint64_t stm_fs_rollback_credit_for_test(stm_fs *fs);

/*
 * Make the next dataset destroy fail with `fail` after every change and
 * before its last commit, as that commit failing would: the fs wedges.
 * One-shot; STM_OK disarms.
 */
void stm_fs_fail_next_destroy_commit_for_test(stm_fs *fs, stm_status fail);

/* The same of the drop of its records, just behind the purge of its keys. */
void stm_fs_fail_next_destroy_drop_for_test(stm_fs *fs, stm_status fail);

/* Called by stm_fs_destroy_dataset after its node walks and before its
 * record scan, holding fs->global EX. NULL clears it. */
void stm_fs_set_destroy_between_walks_hook_for_test(stm_fs *fs,
                                                    void (*fn)(void *arg),
                                                    void *arg);

/* Called by stm_fs_destroy_dataset just before it retires the dataset's
 * engine, holding fs->global EX and no extent or dataset index lock. NULL
 * clears it. */
void stm_fs_set_destroy_retire_hook_for_test(stm_fs *fs,
                                             void (*fn)(void *arg),
                                             void *arg);

/*
 * Call `fn` as stm_fs_write passes its wedge check under fs->global SH,
 * before it pins the inode, with the inode it writes. `fn` may not call
 * the fs. NULL restores it.
 */
typedef void (*stm_fs_write_guard_hook)(uint64_t ino, void *arg);
void stm_fs_set_write_guard_hook_for_test(stm_fs *fs,
                                          stm_fs_write_guard_hook fn,
                                          void *arg);

/*
 * Call `fn` as stm_fs_write passes its locked-dataset check, before it
 * takes fs->global, with the dataset and inode it writes. It holds no fs
 * lock, so `fn` may call the fs (an evict, say). NULL restores it.
 */
typedef void (*stm_fs_write_admitted_hook)(uint64_t dataset_id, uint64_t ino,
                                           void *arg);
void stm_fs_set_write_admitted_hook_for_test(stm_fs *fs,
                                             stm_fs_write_admitted_hook fn,
                                             void *arg);

/*
 * Call `fn` as the ENOSPC reclaim is about to take fs->txn exclusive
 * (locked false) and again once it holds it (locked true), with
 * fs->global and the writer's pin held. `fn` may not call the fs. NULL
 * restores it.
 */
typedef void (*stm_fs_reclaim_hook)(bool locked, void *arg);

/*
 * Call `fn` in an unlink, rmdir or rename between its read of the names it
 * acts on and the pins it takes for them, once per attempt. fs->global SH
 * is held; no pin and no transaction span. `fn` may not call the fs. NULL
 * restores it.
 */
typedef void (*stm_fs_name_read_hook)(uint64_t dataset_id, void *arg);
void stm_fs_set_name_read_hook_for_test(stm_fs *fs, stm_fs_name_read_hook fn,
                                        void *arg);

/*
 * Call `fn` with the inode a data op changes, between the op's first
 * change and the inode update that completes it: fallocate's punch, zero,
 * collapse and insert range, a shrinking truncate, an inline file's move
 * to extents (by truncate or by a write), a write's extent, and a
 * reflink's destination. fs->global SH, the inode's pin and the op's
 * transaction span are held. `fn` may not call the fs. NULL restores it.
 */
typedef void (*stm_fs_step_gap_hook)(uint64_t dataset_id, uint64_t ino,
                                     void *arg);
void stm_fs_set_step_gap_hook_for_test(stm_fs *fs, stm_fs_step_gap_hook fn,
                                       void *arg);
void stm_fs_set_reclaim_hook_for_test(stm_fs *fs, stm_fs_reclaim_hook fn,
                                      void *arg);
/* The same around the commit a refused metadata admission runs before
 * asking again. */
void stm_fs_set_pressure_hook_for_test(stm_fs *fs, stm_fs_reclaim_hook fn,
                                       void *arg);
/* Call `fn` once that commit has made its room and before the op asks
 * again, fs->txn held exclusive; and, the refused hook, as a data op out of
 * room is about to look for blocks a commit would free, no transaction span
 * held. fs->global and the op's pins are held; `fn` may not call the fs
 * from the op's thread. NULL restores either. */
typedef void (*stm_fs_pressed_hook)(void *arg);
void stm_fs_set_pressed_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                      void *arg);
void stm_fs_set_refused_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                      void *arg);
/* Call `fn` each time a commit has taken hold and does not count yet: what it swept
 * is free, and the epoch is still the one before. fs->global is held, and
 * fs->txn exclusive or fs->global so; `fn` may not call the fs. */
void stm_fs_set_uncounted_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                        void *arg);
/* Call `fn` each time an op out of room has found nothing that a commit of its own
 * would free, and is about to ask whether another op committed. Not where it could
 * not write out what is buffered: it tries again then. Locks as for the refused
 * hook. */
void stm_fs_set_none_due_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                       void *arg);
/* Call `fn` each time a read of a file with buffered bytes has read the extents
 * and is about to lay those bytes over them, fs->global and the inode's pin held
 * shared; and drain the dirty buffer from there, as another op's commit does. */
void stm_fs_set_filled_hook_for_test(stm_fs *fs, stm_fs_pressed_hook fn,
                                     void *arg);
STM_MUST_USE
stm_status stm_fs_drain_for_test(stm_fs *fs);

/* Whether a change was admitted that no commit holds yet: what the periodic
 * commit (stm_fs_set_commit_interval) counts its time from. */
bool stm_fs_is_dirty_for_test(stm_fs *fs);

/* And that time (stm_mono_ns), 0 for none. */
uint64_t stm_fs_dirty_since_for_test(stm_fs *fs);

/* Whether the mount has that thread. */
bool stm_fs_has_commit_timer_for_test(stm_fs *fs);

/* What it did since the mount: tries, those that committed beside others, those that went
 * on as stm_fs_commit, with every op shut out, and those put off for a create between its
 * spans. `left`: the files that the last drain which shut others out had to take.
 * `nameless`: such creates now. `early`: epochs whose changes needed so much room that the
 * commit was due before its time. `drains`: how often it went through the buffered files
 * beside the others. */
typedef struct {
    unsigned tries, commits, shut_out, put_off, left, nameless, early, drains;
} stm_fs_timer_counts;
stm_fs_timer_counts stm_fs_timer_counts_for_test(stm_fs *fs);

/* Called on that thread, with no lock held, each time it has gone through the buffered files
 * beside the others, of which there were `files`. Set it while the mount has no such
 * thread. */
void stm_fs_set_drained_hook_for_test(stm_fs *fs, void (*fn)(size_t files, void *arg), void *arg);
/* The same before each file that it drains so. */
void stm_fs_set_drains_hook_for_test(stm_fs *fs, void (*fn)(void *arg), void *arg);

/* Called on that thread, with no lock held, when it has seen wiped what a logout
 * left to it, and before it says that nothing is owed. NULL takes it away. */
void stm_fs_set_wiped_hook_for_test(stm_fs *fs, void (*fn)(void *arg), void *arg);

/* How long a logout and a destroy wait for a reader before they leave the wipe to
 * that thread; 0: as in production, a second. */
void stm_fs_set_wipe_wait_for_test(stm_fs *fs, uint64_t ns);

/* The next making of a dataset's root inode answers `fail`; STM_ENOSPC: its claim is
 * refused, once, and it goes on as it does then. One-shot. */
void stm_fs_fail_next_new_root_for_test(stm_fs *fs, stm_status fail);

/* Admit, in the current epoch, what a test then writes behind the fs:
 * `puts` small records and `dels` deletes on dataset `ds`'s engine (ds 0:
 * none), and `stores` (NULL: none) in the stores. */
stm_status stm_fs_claim_raw_for_test(stm_fs *fs, uint64_t ds, uint64_t puts,
                                     uint64_t dels,
                                     const stm_sync_store_growth *stores);

/* How many times the ENOSPC reclaim has finished its drain, the step
 * before its commits. */
unsigned stm_fs_reclaim_drains_for_test(stm_fs *fs);

/*
 * Call `fn` with a create's, mkdir's, symlink's or anonymous create's new
 * inode as the op is about to pin it (busy false), with fs->global SH,
 * the op's transaction span and the parent's pin held, and again when the
 * pin finds the inode's lock held (busy true), before the op lets go of
 * the span and the parent. `fn` may not call the fs. NULL restores it.
 */
typedef void (*stm_fs_fresh_pin_hook)(uint64_t ino, bool busy, void *arg);
void stm_fs_set_fresh_pin_hook_for_test(stm_fs *fs, stm_fs_fresh_pin_hook fn,
                                        void *arg);

/*
 * Call `fn` as an unlink, rmdir or rename over a name has judged whether
 * taking the name from `ino` frees it (the last one, and nobody has it
 * open), before it claims for that and writes the record: `fn` may open
 * or close the inode (stm_fs_open_ref, stm_fs_open_unref), nothing else.
 * NULL restores it.
 */
typedef void (*stm_fs_unlink_judged_hook)(uint64_t dataset_id, uint64_t ino,
                                          bool frees, void *arg);
void stm_fs_set_unlink_judged_hook_for_test(stm_fs *fs,
                                            stm_fs_unlink_judged_hook fn,
                                            void *arg);

/*
 * Call `fn` as a stm_fs_create_anon that fails has freed what it made, `ino`
 * of generation `gen`, or could not, before it gives up its hold: another
 * create may take the number there. The caller holds fs->global shared and
 * maybe a span and the ino's pin, so `fn` waits for no op that needs these.
 * NULL restores it.
 */
typedef void (*stm_fs_anon_abandon_hook)(uint64_t ino, uint64_t gen, void *arg);
void stm_fs_set_anon_abandon_hook_for_test(stm_fs *fs,
                                           stm_fs_anon_abandon_hook fn,
                                           void *arg);

/*
 * Make the next inode update that completes a data op (the step-gap
 * hook's list, plus a growing fallocate) answer `fail` instead, leaving
 * the inode as it was. One-shot; STM_OK disarms.
 */
void stm_fs_fail_next_data_iset_for_test(stm_fs *fs, stm_status fail);

/*
 * How many inode updates the knob above has failed on this fs. Any thread
 * may read it.
 */
unsigned stm_fs_data_iset_failures_for_test(stm_fs *fs);

/*
 * Call `fn` in a buffered write just before its insert into the dirty
 * buffer, with fs->global SH, the inode's pin and the write's transaction
 * span held. `fn` may not call the fs. NULL restores it.
 */
typedef void (*stm_fs_buffer_insert_hook)(uint64_t dataset_id, uint64_t ino,
                                          void *arg);
void stm_fs_set_buffer_insert_hook_for_test(stm_fs *fs,
                                            stm_fs_buffer_insert_hook fn,
                                            void *arg);

/*
 * Fail every dirty-buffer drain write with `fail`, writing nothing, until
 * disarmed with STM_OK. STM_EBADTAG and STM_ECORRUPT fail as one of the
 * file's records would (the drain drops the run); any other status as a
 * device or the room would (the run stays).
 */
void stm_fs_fail_drains_for_test(stm_fs *fs, stm_status fail);

/* The same for the writes of one inode's drain. */
void stm_fs_fail_drains_of_for_test(stm_fs *fs, uint64_t ino, stm_status fail);

/* As stm_fs_fail_drains_for_test, after the next `skip` drain writes run. */
void stm_fs_fail_drains_after_for_test(stm_fs *fs, stm_status fail,
                                       uint32_t skip);

/* Refuse the next `n` admissions that may wait for a commit, as a full
 * epoch would: each runs the commit and asks again. Not thread-safe. */
void stm_fs_refuse_admissions_for_test(stm_fs *fs, uint32_t n);

/* As that, of the next `n` drains that need more than their run has admitted, one place's
 * each (a drain that failed in part, or that brought a record back). */
void stm_fs_refuse_drain_claims_for_test(stm_fs *fs, uint32_t n);

/* Refuse the next `n` of them outright, without the commit, as a pool with
 * no room for the op even after one. */
void stm_fs_refuse_ops_for_test(stm_fs *fs, uint32_t n);

/* Refuse the next `n` admissions an op asks for inside its span, where no
 * commit can run, as a full epoch would. */
void stm_fs_refuse_span_admissions_for_test(stm_fs *fs, uint32_t n);

/* Refuse the next `n` asks of a cold migrate's admission gate, as a full
 * epoch would. Not thread-safe. */
void stm_fs_refuse_migrate_asks_for_test(stm_fs *fs, uint32_t n);

/* Answer every read of dataset `ds`'s engine debt for admission with
 * `fail` (STM_OK disarms). */
void stm_fs_fail_debt_reads_for_test(stm_fs *fs, uint64_t ds,
                                     stm_status fail);

/* The login promote's per-dataset cursor table (stm_fs_promote_sealed_cold):
 * set one as a stopped step does, or look one up (false: none kept). */
void stm_fs_promote_cursor_set_for_test(stm_fs *fs, uint64_t ds, uint64_t ino,
                                        uint64_t off);
bool stm_fs_promote_cursor_for_test(stm_fs *fs, uint64_t ds, uint64_t *ino,
                                    uint64_t *off);

/* Whether an event sink (stm_fs_set_event_sink) is installed. */
bool stm_fs_event_sink_for_test(stm_fs *fs);

/*
 * The login promote's seam: invoked after each step of one file's move
 * (stm_fs_promote_sealed_cold), with no lock held, given the file and the
 * bytes the step moved. A hook may log out or commit. Pass fn=NULL to
 * clear.
 */
void stm_fs_set_promote_step_hook_for_test(stm_fs *fs,
                                           void (*fn)(uint64_t ino,
                                                      uint64_t got,
                                                      void *arg),
                                           void *arg);

/*
 * Let a user-sealed dataset's regular files keep their bytes inline, as
 * files made before that rule did: creates leave them INLINE and writes do
 * not cut them over. false restores the rule.
 */
void stm_fs_set_inline_in_sealed_for_test(stm_fs *fs, bool on);

/*
 * Have the regular files of every dataset keep no bytes inline, as those of a
 * user-sealed one do. false restores the rule.
 */
void stm_fs_set_nothing_inline_for_test(stm_fs *fs, bool on);

/* How many entries were read to find what buffered writes of a file admitted. */
uint64_t stm_fs_claim_looks_for_test(stm_fs *fs);

/*
 * Let a clone be made of a user-sealed origin, as pools made before that
 * refusal may hold. The sealed-parent refusal still holds.
 */
void stm_fs_set_clone_of_sealed_for_test(stm_fs *fs, bool on);

/*
 * How many times, process-wide, a thread inside a span of fs->txn took a
 * blocking inode pin or a second span or left an op with its span still
 * held, or a thread outside one made a namespace mutation (a dirent's
 * install, removal, whiteout or swap, an inode's alloc, free, link count
 * change or materialize) or put a write in the dirty buffer. 0 while
 * every op keeps the order fs->txn rests on.
 */
unsigned stm_fs_txn_order_violations_for_test(void);

/* The spans of fs->txn the calling thread holds now. */
unsigned stm_fs_txn_depth_for_test(void);

/*
 * Whether a tryrdlock of fs->txn fails right now: a writer holds it or is
 * queued for it (stm_rwlock_tryrdlock refuses while a writer is counted,
 * on every C library).
 */
bool stm_fs_txn_writer_waiting_for_test(stm_fs *fs);

/* Whether fs->global stands on stm_rwlock_rp: it was initialised while
 * stm_rwlock_prefer_readers_for_test was on (include/stratum/rwlock.h). */
bool stm_fs_global_on_rp_for_test(stm_fs *fs);

/*
 * Call `fn` in every stm_fs_mount, process-wide, so a test can arm faults
 * on the pool's bdev: with STM_FS_MOUNT_HOOK_PEEK once the bdev is open and
 * before anything is read, and with STM_FS_MOUNT_HOOK_SYNC_OPEN after the
 * peek, before stm_sync_open's own scan. NULL restores it. Set it only
 * while no mount runs.
 */
enum {
    STM_FS_MOUNT_HOOK_PEEK      = 0,
    STM_FS_MOUNT_HOOK_SYNC_OPEN = 1
};
typedef void (*stm_fs_mount_open_hook)(struct stm_bdev *d, int phase,
                                       void *arg);
void stm_fs_set_mount_open_hook_for_test(stm_fs_mount_open_hook fn, void *arg);
#endif

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_FS_TESTING_H */
