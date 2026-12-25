/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Shared test scaffold for stm_fs test suites.
 *
 * Originally living inline in tests/test_fs.c. Extracted because that
 * file grew past 13k lines + 320+ tests. Split tests/test_fs_phase8.c
 * (P8-POSIX-* surface) reuses the same lifecycle helpers; both link
 * against tests/test_fs_common.c.
 *
 * Each test executable runs as its own process — globals
 * (g_tmp_path / g_key_path) are per-process state; make_tmp()
 * refreshes them per-test.
 */
#ifndef STRATUM_V2_TEST_FS_COMMON_H
#define STRATUM_V2_TEST_FS_COMMON_H

#include <stratum/fs.h>

#include <stdint.h>
#include <stdlib.h>

#define TEST_DEVICE_BYTES     (UINT64_C(16) * 1024u * 1024u)
#define TEST_BOOTSTRAP_BYTES  (UINT64_C(8)  * 1024u * 1024u)

extern char g_tmp_path[256];
extern char g_key_path[256];

/*
 * make_tmp: refresh g_tmp_path / g_key_path with a unique
 * "<stm_test_dir()>/stm_v2_fs_<tag>_<pid>.bin" pair + regenerate the
 * keyfile. MUST be called at the top of every test that uses
 * stm_fs_format / stm_fs_mount.
 */
void make_tmp(const char *tag);

/*
 * default_format_opts / rw_mount_opts: helpers wrapping the
 * canonical opts struct. POOL_UUID + DEVICE_UUID are module-
 * private constants; keyfile_path points at g_key_path (refreshed
 * by make_tmp).
 */
stm_fs_format_opts default_format_opts(void);
stm_fs_mount_opts  rw_mount_opts(void);

/*
 * reuse_fs / reuse_fs_done: a freshly formatted and mounted pool with an
 * unnamed directory inode in dataset 1, and its unmount.
 */
stm_fs *reuse_fs(const char *name, uint64_t *out_dir);
void    reuse_fs_done(stm_fs *fs);

/*
 * raw_inode_alloc: stm_inode_alloc in dataset `ds` behind the fs, its one
 * record admitted first (stm_fs_claim_raw_for_test) so the suite-wide
 * admission check counts it.
 */
stm_status raw_inode_alloc(stm_fs *fs, uint64_t ds, uint32_t mode,
                           uint32_t uid, uint32_t gid, uint64_t *out_ino);

/*
 * raw_claim / raw_claim_stores: admit what a test is about to write behind
 * the fs -- `puts` records and `dels` deletes on dataset `ds`'s engine;
 * data pieces, dropped records and snapshot entries in the stores --
 * failing the test on a refusal.
 */
void raw_claim(stm_fs *fs, uint64_t ds, uint64_t puts, uint64_t dels);
void raw_claim_stores(stm_fs *fs, uint64_t pieces, uint64_t drops,
                      uint64_t snapshots);

/* raw_claim_keys: admit `n` dataset keys a test rotates in behind the fs. */
void raw_claim_keys(stm_fs *fs, uint64_t n);
/* raw_claim_snapshot_delete: a snapshot a test makes and deletes behind the fs. */
void raw_claim_snapshot_delete(stm_fs *fs);

/*
 * raw_truncate: stm_sync_truncate behind the fs, admitting first a delete
 * and a drop for each of the inode's records, and a rewrite of the one
 * that crosses the new size.
 */
stm_status raw_truncate(stm_fs *fs, uint64_t ds, uint64_t ino, uint64_t size,
                        bool *out_changed);

/* Where on device 0 the nodes lie that a reading of the blocks on snapshot `snap`'s
 * list reads, in its order: of a tree nobody has read since the mount the root comes
 * first, then the leaves. Answers how many, at most `cap`. */
size_t lists_nodes_at(stm_fs *fs, uint64_t snap, uint64_t *at, size_t cap);

/* Turn one byte of the pool file over, `at` bytes in. */
void flip_byte(uint64_t at);

/* After an op answered STM_ENOSPC: it was the metadata area that had no room,
 * not the data. A pool too small on the data side meets that wall first, and
 * the test then says nothing about the area. */
void assert_metadata_full(stm_fs *fs);

/* raw_claim_dir_drop: admit the deletes stm_dirent_drop_for_dir of `dir`
 * is about to take, one a record it holds. */
void raw_claim_dir_drop(stm_fs *fs, uint64_t ds, uint64_t dir);

/* Test-only CDC params override: avg=8 KiB / min=2 KiB / max=32 KiB.
 * stm_cdc_make_params clamps min to avg/4. After round_chunk_boundaries
 * the per-chunk minimum is STM_UB_SIZE (4 KiB). 64 KiB / max=32 KiB
 * forces at least 2 chunks via the loose-region cutoff. */
stm_status mtc4b_install_test_params(stm_fs *fs);

/* Synth-ino encoding: fs.h's STM_FS_SYNTH_* layout, for the fs tests. */
#define TFS_SYNTH_TAG          STM_FS_SYNTH_TAG
#define TFS_SNAPS_PARENT_INO   STM_FS_SNAPS_PARENT_INO

static inline uint64_t tfs_synth_encode(uint64_t snap_id, uint64_t frozen_ino) {
    if (snap_id > STM_FS_SYNTH_SNAP_MASK || frozen_ino > STM_FS_SYNTH_INO_MASK)
        abort();
    return STM_FS_SYNTH_TAG | (snap_id << STM_FS_SYNTH_SNAP_SHIFT) | frozen_ino;
}

#define LATE_WRITE_BYTES (1024u * 1024u)

#endif /* STRATUM_V2_TEST_FS_COMMON_H */
