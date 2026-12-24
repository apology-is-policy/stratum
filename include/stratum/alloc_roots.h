/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * alloc_roots.h -- where each device's allocator tree has its root.
 *
 * Each device of a pool has an allocator tree of its own (ARCHITECTURE section
 * 6.1). This index holds their roots, one record a device, and lies in one tree
 * on device 0, whose root is ub_alloc_root. The records are part of what
 * ub_merkle_root covers: the uberblock names this tree by its checksum, and each
 * record names a device's tree by that tree's.
 *
 * The index lives in memory; the tree is its image (tree_image.h).
 *
 * On the disk
 *   key    be16 device id
 *   value  le64 paddr, blake3 csum[32], le64 gen
 *
 * gen is the one the tree was sealed under, older than the pool's when a commit
 * found nothing to write in it.
 *
 * Not locked: sync's lock covers it.
 */
#ifndef STRATUM_V2_ALLOC_ROOTS_H
#define STRATUM_V2_ALLOC_ROOTS_H

#include <stratum/pool.h>
#include <stratum/tree_image.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct stm_alloc_roots stm_alloc_roots;

#define STM_ALLOC_ROOTS_VALUE_BYTES  48u

/* Empty, on device 0, whose handles stay the caller's. */
STM_MUST_USE
stm_status stm_alloc_roots_create(stm_bdev *bdev_0, stm_bootstrap *boot_0,
                                  stm_alloc_roots **out);
void stm_alloc_roots_close(stm_alloc_roots *r);

/* Before the first load or flush (STM_EINVAL without). The key stays the
 * caller's and has to outlive the index. */
STM_MUST_USE
stm_status stm_alloc_roots_set_crypt_ctx(stm_alloc_roots *r,
                                         const uint8_t *metadata_key,
                                         const uint64_t pool_uuid[2],
                                         const uint64_t device_uuid_0[2]);

/* Fill the index from the tree at `root`. STM_ECORRUPT for a checksum or a
 * record that is wrong, STM_EBADTAG for a node that does not decrypt; the index
 * keeps what it held then, and nothing of it counts as written. */
STM_MUST_USE
stm_status stm_alloc_roots_load(stm_alloc_roots *r,
                                const stm_tree_image_root *root);

/* The steps of a commit, as tree_image.h has them. */
STM_MUST_USE
stm_status stm_alloc_roots_flush(stm_alloc_roots *r, uint64_t gen,
                                 stm_tree_image_root *out);
STM_MUST_USE
stm_status stm_alloc_roots_finalize(stm_alloc_roots *r);
void stm_alloc_roots_abort(stm_alloc_roots *r);
void stm_alloc_roots_keep(stm_alloc_roots *r);

/* The nodes the next flush can take when `devices` records change. */
STM_MUST_USE
stm_status stm_alloc_roots_bound(stm_alloc_roots *r, uint32_t devices,
                                 uint64_t *out_nodes);

/* Each place of the tree, for the mount's reconcile. */
STM_MUST_USE
stm_status stm_alloc_roots_reconcile_mark(stm_alloc_roots *r,
                                          stm_reconcile_mark_fn fn, void *ctx);

/* Read the tree back from the device; STM_OK before the first commit. */
STM_MUST_USE
stm_status stm_alloc_roots_verify(const stm_alloc_roots *r);

/* Whether the durable tree is the image of these records, for tests:
 * stm_tree_image_check. */
STM_MUST_USE
stm_status stm_alloc_roots_check(stm_alloc_roots *r, bool *out_same);

/* A device's tree has this root now. The same root again changes nothing: a
 * commit that finds every allocator as it was writes no tree here either. */
STM_MUST_USE
stm_status stm_alloc_roots_set(stm_alloc_roots *r, uint16_t device_id,
                               const stm_tree_image_root *tree);

/* A device leaves the pool with its tree. STM_ENOENT without a record. */
STM_MUST_USE
stm_status stm_alloc_roots_remove(stm_alloc_roots *r, uint16_t device_id);

/* `out` may be NULL. STM_ENOENT without a record. */
STM_MUST_USE
stm_status stm_alloc_roots_get(const stm_alloc_roots *r, uint16_t device_id,
                               stm_tree_image_root *out);

size_t stm_alloc_roots_count(const stm_alloc_roots *r);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_ALLOC_ROOTS_H */
