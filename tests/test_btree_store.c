/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The seal of a metadata node. */
#include "tharness.h"
#include <stratum/btnode.h>
#include <stratum/btree_store.h>
#include <stratum/crypto.h>

#include <string.h>

/* ========================================================================= */
/* Crypt-ctx helpers (P4-3b).                                                 */
/* ========================================================================= */

/* A fixed 32-byte "test pool" key. Tests don't care about secrecy —
 * they care that the ctx round-trips and that swapping fields makes
 * AEAD decrypt fail. */
static const uint8_t TEST_KEY[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

static stm_btree_crypt_ctx make_cx(stm_aead_mode mode)
{
    stm_btree_crypt_ctx cx = {
        .metadata_key = TEST_KEY,
        .mode         = mode,
        .pool_uuid    = { 0xA1A1A1A1A1A1A1A1ULL, 0xB2B2B2B2B2B2B2B2ULL },
        .device_uuid  = { 0xC3C3C3C3C3C3C3C3ULL, 0xD4D4D4D4D4D4D4D4ULL },
    };
    return cx;
}

static const stm_aead_mode MODES[] = { STM_AEAD_AEGIS256, STM_AEAD_XCHACHA20_SIV };

static void plain_or_sealed(stm_aead_mode mode)
{
    static uint8_t clear[STM_BTNODE_MIN_SIZE], b[STM_BTNODE_MIN_SIZE];
    for (size_t i = 0; i < sizeof clear; i++) clear[i] = (uint8_t)(i * 7u + 1u);
    const stm_btree_crypt_ctx sealed = make_cx(mode), plain = { .plain = true };
    /* Nothing at all; both; a key without a cipher, with one there is none of, and
     * a cipher without a key; plain with a cipher. */
    stm_btree_crypt_ctx no[6] = { { 0 }, sealed, sealed, sealed, sealed, plain };
    no[1].plain = true;
    no[2].mode = STM_AEAD_INVALID;
    no[3].mode = (stm_aead_mode)4;
    no[4].metadata_key = NULL;
    no[5].mode = mode;
    STM_ASSERT_OK(stm_crypto_init());
    memset(b, 0, sizeof b);
    STM_ASSERT_TRUE(stm_btree_crypt_ctx_keyed(&sealed));
    STM_ASSERT_TRUE(stm_btree_crypt_ctx_ok(&sealed));
    STM_ASSERT_FALSE(stm_btree_crypt_ctx_keyed(&plain));
    STM_ASSERT_TRUE(stm_btree_crypt_ctx_ok(&plain));
    for (size_t i = 0; i < sizeof no / sizeof no[0]; i++) {
        /* Refused where a tree is given it, not first where a node is sealed. */
        STM_ASSERT_FALSE(stm_btree_crypt_ctx_keyed(&no[i]));
        STM_ASSERT_FALSE(stm_btree_crypt_ctx_ok(&no[i]));
        STM_ASSERT_ERR(stm_btree_node_encrypt(&no[i], 1, 2, b, sizeof b), STM_EINVAL);
        STM_ASSERT_ERR(stm_btree_node_decrypt(&no[i], 1, 2, b, sizeof b), STM_EINVAL);
    }

    const size_t body = sizeof b - STM_BTNODE_CSUM_SIZE;
    memcpy(b, clear, sizeof b);
    STM_ASSERT_OK(stm_btree_node_encrypt(&plain, 1, 2, b, sizeof b));
    STM_ASSERT_MEM_EQ(b, clear, body);
    STM_ASSERT_OK(stm_btree_node_decrypt(&plain, 1, 2, b, sizeof b));
    STM_ASSERT_MEM_EQ(b, clear, body);
    const size_t at[] = { 0, body - 1u, body, sizeof b - 1u };
    for (size_t i = 0; i < sizeof at / sizeof at[0]; i++) {
        b[at[i]] ^= 1u;
        STM_ASSERT_ERR(stm_btree_node_decrypt(&plain, 1, 2, b, sizeof b),
                       STM_ECORRUPT);
        b[at[i]] ^= 1u;
    }
    STM_ASSERT_ERR(stm_btree_node_decrypt(&sealed, 1, 2, b, sizeof b),
                   STM_EBADTAG);
    memcpy(b, clear, sizeof b);
    STM_ASSERT_OK(stm_btree_node_encrypt(&sealed, 1, 2, b, sizeof b));
    STM_ASSERT(memcmp(b, clear, body) != 0);
    STM_ASSERT_ERR(stm_btree_node_decrypt(&plain, 1, 2, b, sizeof b),
                   STM_ECORRUPT);
}

/* Plaintext is asked for by name, and never what a missing key comes to. */
STM_TEST(btree_node_plain_or_sealed) {
    for (size_t m = 0; m < 2u; m++) plain_or_sealed(MODES[m]);
}

static void opens_only_as_it_was_sealed(stm_aead_mode mode, stm_aead_mode other)
{
    enum { N = 16384 };
    static uint8_t clear[N], disk[N], b[N];
    for (size_t i = 0; i < sizeof clear; i++) clear[i] = (uint8_t)(i % 251u);
    const stm_btree_crypt_ctx cx = make_cx(mode), cipher = make_cx(other);
    const size_t body = sizeof b - STM_BTNODE_CSUM_SIZE;
    STM_ASSERT_OK(stm_crypto_init());
    memcpy(disk, clear, sizeof disk);
    STM_ASSERT_OK(stm_btree_node_encrypt(&cx, 7, 9, disk, sizeof disk));
    size_t alike = 0;
    for (size_t i = 0; i < body; i++) alike += disk[i] == clear[i];
    STM_ASSERT_TRUE(alike < body / 64u);

    memcpy(b, disk, sizeof b);
    STM_ASSERT_OK(stm_btree_node_decrypt(&cx, 7, 9, b, sizeof b));
    STM_ASSERT_MEM_EQ(b, clear, body);

    uint8_t other_key[32];
    memcpy(other_key, TEST_KEY, sizeof other_key);
    other_key[31] ^= 1u;
    stm_btree_crypt_ctx key = cx, pool = cx, device = cx;
    key.metadata_key = other_key;
    pool.pool_uuid[1] ^= 1u;
    device.device_uuid[1] ^= 1u;
    const struct { const stm_btree_crypt_ctx *cx; uint64_t paddr, gen; } as[] = {
        { &cx, 8, 9 }, { &cx, 7, 10 }, { &key, 7, 9 }, { &pool, 7, 9 },
        { &device, 7, 9 }, { &cipher, 7, 9 },
        { &cx, 7u | UINT64_C(1) << 48, 9 },     /* the same place on device 1 */
    };
    for (size_t i = 0; i < sizeof as / sizeof as[0]; i++) {
        memcpy(b, disk, sizeof b);
        STM_ASSERT_ERR(stm_btree_node_decrypt(as[i].cx, as[i].paddr, as[i].gen, b,
                                              sizeof b), STM_EBADTAG);
    }
    /* The slot's every byte: what a short tag leaves of it is zero, not free room. */
    const size_t in[] = { 0, body / 2u, body - 1u };
    size_t flipped = 0;
    for (size_t i = 0; i < 3u + STM_BTNODE_CSUM_SIZE; i++, flipped++) {
        memcpy(b, disk, sizeof b);
        b[i < 3u ? in[i] : body + (i - 3u)] ^= 1u;
        STM_ASSERT_ERR(stm_btree_node_decrypt(&cx, 7, 9, b, sizeof b),
                       STM_EBADTAG);
    }
    STM_ASSERT_EQ(flipped, 3u + sizeof b - body);
    for (size_t i = body + stm_aead_tag_len(mode); i < sizeof disk; i++)
        STM_ASSERT_EQ(disk[i], 0);
}

/* A node opens only as it was sealed: with the key and the cipher, at the place and
 * the generation, in the pool and on the device it was written for, and no byte of it
 * changed. What is on the disk shows nothing of the node. */
STM_TEST(btree_node_opens_only_as_it_was_sealed) {
    for (size_t m = 0; m < 2u; m++) opens_only_as_it_was_sealed(MODES[m], MODES[1u - m]);
}

STM_TEST_MAIN("btree_store")
