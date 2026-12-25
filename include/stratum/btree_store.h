/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * What the metadata trees share below the engine: the seal of a node, and the
 * vtable a tree reaches its storage through (engine_store.h, tree_image.h).
 */
#ifndef STRATUM_V2_BTREE_STORE_H
#define STRATUM_V2_BTREE_STORE_H

#include <stratum/btnode.h>
#include <stratum/crypto.h>
#include <stratum/types.h>

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* P4-3b: metadata-node AEAD wrapper.                                          */
/* ========================================================================= */

/*
 * What every metadata node is sealed with, and checked on the read. The one tree it
 * cannot seal is the key schema, which holds the metadata key itself (ARCH 7.7.3):
 * that one's context says `plain`.
 *
 *   metadata_key  — 32-byte pool key generated at sync_create and kept,
 *                    wrapped, in the key schema. Borrowed.
 *   mode          — the pool's cipher (ub_cipher; stm_seal).
 *   pool_uuid     — bound into both the nonce (uniqueness across pools)
 *                    and the AD (cross-pool replay rejection).
 *   device_uuid   — bound into the AD so a node written to device X
 *                    cannot be replayed at device Y (relevant once
 *                    multi-device lands in Phase 5).
 *
 * On-disk layout of a sealed metadata node of N bytes:
 *
 *   [0      .. N - 32)   ciphertext
 *   [N - 32 .. N)        AEAD tag; what a shorter one than 32 bytes leaves is zero,
 *                        and a node where it is not does not open
 *
 * Parent bp_csum = BLAKE3(on-disk[0 .. N - 32)) —
 * covers the ciphertext, not the tag. Byte tamper in ciphertext is
 * caught by the Merkle chain; tag tamper is caught by AEAD decrypt.
 */
typedef struct {
    const uint8_t *metadata_key;   /* 32 bytes, borrowed; NULL when plain */
    stm_aead_mode  mode;           /* none when plain */
    uint64_t       pool_uuid[2];
    uint64_t       device_uuid[2];
    /* The nodes lie in the clear, their BLAKE3 in the tag's place. For the one
     * tree that is read before there is a key: the key schema's. */
    bool           plain;
} stm_btree_crypt_ctx;

/* A key and a cipher: what every tree but the key schema's takes. */
static inline bool stm_btree_crypt_ctx_keyed(const stm_btree_crypt_ctx *cx)
{
    return cx && !cx->plain && cx->metadata_key && stm_aead_tag_len(cx->mode) != 0;
}

/* That, or neither and `plain`: never plaintext for want of a key. */
static inline bool stm_btree_crypt_ctx_ok(const stm_btree_crypt_ctx *cx)
{
    return stm_btree_crypt_ctx_keyed(cx) ||
           (cx && cx->plain && !cx->metadata_key && cx->mode == STM_AEAD_INVALID);
}

/*
 * Encrypt a freshly-encoded btnode image in place.
 *
 *   node_size     — the btnode image size, 16 KiB for the engine.
 *   buf           — node_size bytes. Before call: plaintext
 *                   btnode image produced by stm_btnode_*_encode
 *                   (including the plaintext self-csum in the trailing
 *                   32 bytes). After call on success: ciphertext in
 *                   bytes [0 .. node_size - 32) and the tag in
 *                   the trailing 32 bytes. On failure: buf contents
 *                   are undefined — the caller MUST NOT write it to disk.
 *
 * nonce construction (32 B): paddr (8 LE) ‖ gen (8 LE) ‖ pool_uuid (16 LE).
 * AD    (32 B):               pool_uuid (16 LE) ‖ device_uuid (16 LE).
 *
 * Uniqueness of (paddr, gen) within a pool is guaranteed by sync.tla's
 * MountGenBump (gen strictly increases on every commit) and
 * stm_bootstrap's deferred-free (paddr not reused within a commit).
 */
STM_MUST_USE
stm_status stm_btree_node_encrypt(const stm_btree_crypt_ctx *cx,
                                    uint64_t paddr, uint64_t gen,
                                    uint8_t *buf, size_t node_size);

/*
 * Decrypt an on-disk btnode image in place.
 *
 *   node_size     — the btnode image size (see stm_btree_node_encrypt).
 *   buf           — node_size bytes. Before call: ciphertext in
 *                   [0 .. node_size - 32) and AEAD tag in the
 *                   trailing 32 bytes. After call on success: recovered
 *                   plaintext (identical to what the encoder wrote,
 *                   including the trailing 32-byte plaintext self-csum).
 *
 * Returns STM_EBADTAG on tag verification failure (tampered ciphertext,
 * wrong key, wrong paddr/gen/pool/device uuid), STM_ECORRUPT for a plain node
 * whose trailing BLAKE3 is not its own.
 */
STM_MUST_USE
stm_status stm_btree_node_decrypt(const stm_btree_crypt_ctx *cx,
                                    uint64_t paddr, uint64_t gen,
                                    uint8_t *buf, size_t node_size);

/* ========================================================================= */
/* I/O vtable.                                                                */
/* ========================================================================= */

/*
 * Storage of node-sized regions, `len` bytes each; a tree hands over one size.
 *
 *   reserve  — allocate a fresh node-sized region (paddr returned
 *              via out_paddr).
 *   free     — mark a previously-reserved paddr as PENDING-free, with
 *              a free_gen stamp (deferred-free semantics matching
 *              allocator.tla).
 *   write    — synchronously write `len` bytes at `paddr`. Durability
 *              is caller-coordinated (fsync happens elsewhere).
 *   read     — synchronously read `len` bytes at `paddr`.
 *   ask_again — optional. A read at `paddr` answered `why`, and what comes next
 *              decides something by it: the next read is to come from the medium,
 *              not from a copy on the way. false: the device reads nothing at all,
 *              so the failure is its own and says nothing of the region. NULL: as
 *              if true.
 */
typedef struct {
    stm_status (*reserve)(void *ctx, uint64_t *out_paddr);
    stm_status (*free)   (void *ctx, uint64_t paddr, uint64_t free_gen);
    stm_status (*write)  (void *ctx, uint64_t paddr,
                          const void *buf, size_t len);
    stm_status (*read)   (void *ctx, uint64_t paddr,
                          void *buf, size_t len);
    bool       (*ask_again)(void *ctx, uint64_t paddr, stm_status why);
} stm_btree_store_vtable;

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_BTREE_STORE_H */
