/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Metadata Tree Engine — production storage vtable (Phase 9.6-impl-4b).
 *
 * The one stm_btree_store_vtable that binds the allocator-agnostic
 * btree_engine to the real stm_bootstrap allocator + stm_bdev block
 * device. See include/stratum/engine_store.h and
 * docs/phase-9.6-impl-4b-sync-wiring-design.md section 2.
 *
 * A separate translation unit + library (stm_engine_store) so the engine
 * proper (stm_btree_engine) stays allocator-agnostic — the engine and its
 * test exercise an in-RAM vtable; only the cutover modules link this.
 *
 * Every reservation is STM_BOOTSTRAP_NODE_BLOCKS, 16 KiB, one engine node.
 */
#include <stratum/engine_store.h>
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/super.h>          /* STM_UB_SIZE, stm_paddr_device/offset */
#include <stratum/types.h>

/*
 * reserve: a fresh 16-KiB node = STM_BOOTSTRAP_NODE_BLOCKS blocks. No
 * allocation hint — the bootstrap roving cursor places it.
 */
static stm_status engine_store_reserve(void *ctx_, uint64_t *out_paddr)
{
    stm_engine_store_ctx *ctx = ctx_;
    return stm_bootstrap_reserve(ctx->boot, STM_BOOTSTRAP_NODE_BLOCKS,
                                   /*hint_paddr=*/0, out_paddr);
}

/* free: back to the allocator, deferred. A node a snapshot still names is not
 * the engine's to free any more: whoever commits a dataset's tree takes it out
 * first (stm_btree_engine_commit_offer). */
static stm_status engine_store_free(void *ctx_, uint64_t paddr, uint64_t free_gen)
{
    stm_engine_store_ctx *ctx = ctx_;
    return stm_bootstrap_free(ctx->boot, paddr, STM_BOOTSTRAP_NODE_BLOCKS,
                                free_gen);
}

/*
 * write: a node-sized synchronous write at `paddr` (`len` is the engine's
 * node size — STM_BTREE_ENGINE_NODE_SIZE; the caller, not the vtable,
 * picks it). Device 0 only — a non-zero device field is refused (MVP;
 * matches the legacy in_store_write).
 */
static stm_status engine_store_write(void *ctx_, uint64_t paddr,
                                        const void *buf, size_t len)
{
    stm_engine_store_ctx *ctx = ctx_;
    if (stm_paddr_device(paddr) != 0) return STM_EINVAL;
    uint64_t byte_offset = stm_paddr_offset(paddr) * (uint64_t)STM_UB_SIZE;
    return stm_bdev_write(ctx->bdev, byte_offset, buf, len);
}

static stm_status engine_store_read(void *ctx_, uint64_t paddr,
                                       void *buf, size_t len)
{
    stm_engine_store_ctx *ctx = ctx_;
    if (stm_paddr_device(paddr) != 0) return STM_EINVAL;
    uint64_t byte_offset = stm_paddr_offset(paddr) * (uint64_t)STM_UB_SIZE;
    return stm_bdev_read(ctx->bdev, byte_offset, buf, len);
}

/* A backend answers STM_EIO for any failure it cannot name, so whether the sector is
 * bad or the device is away is asked of the labels. A cache below the device may answer
 * for them, so a true is no verdict: stm_btree_engine_cut_left_out waits for a commit. */
static bool engine_store_ask_again(void *ctx_, uint64_t paddr, stm_status why)
{
    const stm_engine_store_ctx *ctx = ctx_;
    (void)paddr;
    stm_bdev_drop_cached(ctx->bdev);
    return why != STM_EIO || stm_bdev_reads_a_label(ctx->bdev);
}

const stm_btree_store_vtable STM_ENGINE_STORE_VT = {
    .reserve = engine_store_reserve,
    .free    = engine_store_free,
    .write   = engine_store_write,
    .read    = engine_store_read,
    .ask_again = engine_store_ask_again,
};
