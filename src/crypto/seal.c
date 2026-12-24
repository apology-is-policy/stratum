/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * How a pool's blocks are sealed, whichever cipher the pool names (crypto.h).
 */
#include "aead_internal.h"

#include <string.h>

/* XChaCha20-SIV's key, K_MAC || K_ENC, from the pool's or a dataset's own. Made for
 * each call and wiped after it: two HMACs beside a block's worth of hashing, and no
 * second copy of a key to keep. */
static stm_status siv_key(const uint8_t key[32],
                          uint8_t out[STM_AEAD_KEY_LEN_XCHACHA20_SIV])
{
    static const char label[] = "stratum-seal-xchacha20-siv-v1";
    return stm_hkdf_sha256_expand(key, (const uint8_t *)label, sizeof label - 1,
                                  out, STM_AEAD_KEY_LEN_XCHACHA20_SIV);
}

stm_status stm_seal(stm_aead_mode mode, const uint8_t key[32],
                    const uint8_t nonce[STM_AEAD_NONCE_LEN],
                    const void *ad, size_t ad_len,
                    const void *pt, size_t pt_len,
                    void *out, size_t *out_len)
{
    if (mode != STM_AEAD_XCHACHA20_SIV)
        return stm_aead_encrypt(mode, key, nonce, ad, ad_len, pt, pt_len, out, out_len);

    if (!key || !nonce || !out) return STM_EINVAL;
    if ((pt_len > 0 && !pt) || (ad_len > 0 && !ad)) return STM_EINVAL;
    uint8_t k[STM_AEAD_KEY_LEN_XCHACHA20_SIV];
    stm_status s = siv_key(key, k);
    if (s == STM_OK)
        s = stm_xchacha20_siv_seal(k, nonce, ad, ad_len, pt, pt_len, out,
                                   (uint8_t *)out + pt_len);
    stm_ct_memzero(k, sizeof k);
    if (s == STM_OK && out_len) *out_len = pt_len + STM_AEAD_TAG_LEN_XCHACHA20_SIV;
    return s;
}

stm_status stm_unseal(stm_aead_mode mode, const uint8_t key[32],
                      const uint8_t nonce[STM_AEAD_NONCE_LEN],
                      const void *ad, size_t ad_len,
                      const void *sealed, size_t sealed_len,
                      void *pt, size_t *out_pt_len)
{
    if (mode != STM_AEAD_XCHACHA20_SIV)
        return stm_aead_decrypt(mode, key, nonce, ad, ad_len, sealed, sealed_len,
                                pt, out_pt_len);

    if (!key || !nonce || !sealed || (ad_len > 0 && !ad)) return STM_EINVAL;
    if (sealed_len < STM_AEAD_TAG_LEN_XCHACHA20_SIV) return STM_EINVAL;
    const size_t len = sealed_len - STM_AEAD_TAG_LEN_XCHACHA20_SIV;
    if (len > 0 && !pt) return STM_EINVAL;
    uint8_t k[STM_AEAD_KEY_LEN_XCHACHA20_SIV];
    stm_status s = siv_key(key, k);
    if (s == STM_OK)
        s = stm_xchacha20_siv_open(k, nonce, ad, ad_len, sealed, len,
                                   (const uint8_t *)sealed + len, pt);
    stm_ct_memzero(k, sizeof k);
    if (s == STM_OK && out_pt_len) *out_pt_len = len;
    return s;
}
