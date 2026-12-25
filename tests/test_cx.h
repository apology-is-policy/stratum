/* SPDX-License-Identifier: GPL-3.0-or-later */
/* What a test seals its trees with: the cipher a pool made here gets, which
 * STM_TEST_CIPHER may name (stm_aead_autodetect). */
#ifndef STRATUM_TESTS_TEST_CX_H
#define STRATUM_TESTS_TEST_CX_H

#include <stratum/btree_store.h>
#include <stratum/crypto.h>

#include <stdlib.h>

static inline stm_aead_mode t_mode(void)
{
    if (stm_crypto_init() != STM_OK) abort();
    return stm_aead_autodetect();
}

#define T_CX(key_, pool_, device_)                                              \
    (&(const stm_btree_crypt_ctx){                                              \
        .metadata_key = (key_), .mode = t_mode(),                               \
        .pool_uuid = { (pool_)[0], (pool_)[1] },                                \
        .device_uuid = { (device_)[0], (device_)[1] } })

#endif
