/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Metadata Tree Engine — production storage vtable (Phase 9.6-impl-4b).
 *
 *   see docs/phase-9.6-impl-4b-sync-wiring-design.md section 2,
 *       docs/reference/24-btree-engine.md.
 *
 * The btree_engine talks to storage only through a stm_btree_store_vtable
 * (reserve / free / write / read over node-sized regions — btree_store.h).
 * The engine algorithm is allocator-agnostic; this module is the ONE
 * production binding of that vtable to the real stm_bootstrap allocator +
 * stm_bdev block device.
 *
 * STM_ENGINE_STORE_VT reserves at STM_BOOTSTRAP_NODE_BLOCKS (16 KiB)
 * granularity, one engine node per bootstrap node.
 *
 * One STM_ENGINE_STORE_VT instance serves every engine-backed metadata
 * tree; the per-tree state is the stm_engine_store_ctx (a { bootstrap,
 * bdev } pair), passed as the vtable's vt_ctx. Both pointers are BORROWED
 * — the ctx's owner keeps them alive for the engine's lifetime.
 *
 * Durability split: this vtable's `free` is the bootstrap deferred-free
 * (a PENDING stamp with free_gen); `reserve` sets a bitmap bit in RAM.
 * Neither is durable until a stm_bootstrap_commit — which the caller
 * (sync) issues, strictly before the uberblock write. See the 4b design
 * note §5 for the crash-safety ordering.
 *
 * MVP: device 0 only — a write / read to a paddr whose device field is
 * non-zero returns STM_EINVAL (identical to the legacy in_store_* path).
 */
#ifndef STRATUM_V2_ENGINE_STORE_H
#define STRATUM_V2_ENGINE_STORE_H

#include <stdint.h>

#include <stratum/btree_store.h>   /* stm_btree_store_vtable */

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;             typedef struct stm_bdev stm_bdev;
struct stm_bootstrap;        typedef struct stm_bootstrap stm_bootstrap;

/* What a tree is stored with: the vtable's vt_ctx. Both are BORROWED, and stay
 * for the engine's lifetime. */
typedef struct {
    stm_bootstrap *boot;        /* node reserve / free */
    stm_bdev      *bdev;        /* node read / write   */
} stm_engine_store_ctx;

extern const stm_btree_store_vtable STM_ENGINE_STORE_VT;

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_ENGINE_STORE_H */
