/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_host_fs -- test-only accessors, behind STRATUM_BUILD_TESTING_HOOKS
 * like <stratum/dirent_testing.h>. A test cannot make a host file with
 * an inode number of 2^48 or on a second device, so these drive the
 * qid_path tag map with chosen (dev, ino) pairs.
 */
#ifndef STRATUM_V2_HOST_FS_TESTING_H
#define STRATUM_V2_HOST_FS_TESTING_H

#include <stratum/host_fs.h>
#include <stratum/types.h>

#include <stdint.h>
#include <sys/stat.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STRATUM_BUILD_TESTING_HOOKS

/* Lowers the number of tags the instance may give (never below those
 * given); STM_EINVAL past 65,536. */
STM_MUST_USE
stm_status stm_host_fs_set_qid_tags_for_test(stm_host_fs *h, uint64_t max);

/* The qid_path the instance gives a file with this dev and ino, taking a
 * tag if it is the first of its (dev, ino >> 48); STM_ENFILE when no tag
 * is left. */
STM_MUST_USE
stm_status stm_host_fs_qid_for_test(stm_host_fs *h, uint64_t dev, uint64_t ino,
                                    uint64_t *out);

/* From now on a read of a directory fails (EIO) once it has given `n`
 * names besides "." and ".."; 0: never. */
void stm_host_fs_set_names_fail_at_for_test(stm_host_fs *h, uint64_t n);

/* The qid.version the instance answers for a file with this stat. */
uint32_t stm_host_fs_qid_version_for_test(const struct stat *st);

#endif /* STRATUM_BUILD_TESTING_HOOKS */

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_V2_HOST_FS_TESTING_H */
