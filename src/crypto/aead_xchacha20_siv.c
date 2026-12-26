/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * XChaCha20-SIV — Stratum v2 nonce-misuse-resistant AEAD.
 *
 * Construction (deterministic, not a published RFC; see ARCHITECTURE §7.5.2):
 *
 *   Key K (64 bytes) is split as K_MAC || K_ENC, 32 bytes each.
 *
 *   Encrypt(K, N_32, AD, PT):
 *       mac_input = N_32[0:32]
 *                || le64(|AD|) || AD
 *                || le64(|PT|) || PT
 *       TAG       = BLAKE3-keyed(K_MAC, mac_input)[0:16]  -- on-disk tag
 *       xnonce24  = TAG || N_32[24:32]                 -- 24-byte XChaCha20 nonce
 *       CT        = XChaCha20(K_ENC, xnonce24, PT)
 *       return TAG || CT
 *
 *   Decrypt(K, N_32, AD, TAG || CT):
 *       xnonce24  = TAG || N_32[24:32]
 *       PT        = XChaCha20(K_ENC, xnonce24, CT)
 *       TAG'      = BLAKE3-keyed(K_MAC, N_32[0:32] ||
 *                                       le64(|AD|) || AD ||
 *                                       le64(|PT|) || PT)[0:16]
 *       if not ct_equal(TAG, TAG'): reject
 *       return PT
 *
 * Security properties:
 *
 *   - With unique (N_32, AD, PT): TAG is a cryptographic MAC under keyed BLAKE3.
 *     XChaCha20 encrypts under a 24-byte nonce of which TAG is 16, effectively
 *     PRF(K_MAC, ...): two calls share a stream only when their tags are the same
 *     by chance and N_32[24:32] is too. With q calls of one N_32[24:32] that is
 *     about q^2 / 2^129.
 *
 *   - With repeated (N_32, AD, PT): SIV property — attacker learns only that
 *     two plaintexts are equal under the same AD + nonce. No CPA-break.
 *
 *   - With repeated N_32 but differing PT: different TAG → different xnonce →
 *     different CT; no cross-plaintext leakage.
 *
 *   - AD binding: AD is part of the MAC input, so any AD tamper fails the tag
 *     check.
 *
 *   - N_32's last 8 bytes go into xnonce: a caller puts what sets its calls
 *     apart there (stm_seal the block's generation).
 *
 * This is implemented atop BLAKE3's own library and libsodium's XChaCha20
 * (`crypto_stream_xchacha20_xor`); no raw crypto is written here.
 */
#include "aead_internal.h"

#include <sodium.h>
#include <string.h>

#include "blake3.h"

STM_STATIC_ASSERT(BLAKE3_KEY_LEN == 32, "K_MAC's length");
STM_STATIC_ASSERT(crypto_stream_xchacha20_NONCEBYTES == 24, "XChaCha20 nonce len");

/*
 * The tag: BLAKE3-keyed(K_MAC, N32 || le64(|AD|) || AD || le64(|PT|) || PT)[0:16].
 *
 * Includes the full 32-byte nonce (N[0:32]) rather than just the first 24.
 * A pool's nonces hold its UUID (ARCHITECTURE §7.4.1), so a ciphertext of one
 * pool can never verify under another, even at the MAC layer (belt-and-suspenders
 * beyond what AD already provides).
 *
 * Length fields are serialized as le64 by *casting to uint64_t first* — on
 * platforms where `size_t` is 32 bits, `ad_len >> 32` is UB per C11 6.5.7p3.
 */
static void store_le64(uint8_t out[8], uint64_t n)
{
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(n >> (8 * i));
}

static void compute_mac(const uint8_t k_mac[32],
                        const uint8_t n32[32],
                        const void *ad, size_t ad_len,
                        const void *pt, size_t pt_len,
                        uint8_t out_tag[16])
{
    blake3_hasher h;
    uint8_t lenbuf[8];
    blake3_hasher_init_keyed(&h, k_mac);
    blake3_hasher_update(&h, n32, 32);
    store_le64(lenbuf, (uint64_t)ad_len);
    blake3_hasher_update(&h, lenbuf, sizeof lenbuf);
    blake3_hasher_update(&h, ad, ad_len);
    store_le64(lenbuf, (uint64_t)pt_len);
    blake3_hasher_update(&h, lenbuf, sizeof lenbuf);
    blake3_hasher_update(&h, pt, pt_len);
    blake3_hasher_finalize(&h, out_tag, 16);
    /* It holds the key and the plaintext's last bytes. BLAKE3's own frames, which
     * held the same, are not reached from here: the process has the pool's key in
     * memory anyway while the pool is mounted. */
    stm_ct_memzero(&h, sizeof h);
}

/* The tag is written last: a call that fails has written none. */
stm_status stm_xchacha20_siv_seal(const uint8_t key[64],
                                  const uint8_t nonce[32],
                                  const void *ad, size_t ad_len,
                                  const void *pt, size_t pt_len,
                                  uint8_t *ct, uint8_t tag[16])
{
    const uint8_t *k_mac = key;
    const uint8_t *k_enc = key + 32;

    /* xnonce = TAG || nonce[24:32]. */
    uint8_t xnonce[24];
    compute_mac(k_mac, nonce, ad, ad_len, pt, pt_len, xnonce);
    memcpy(xnonce + 16, nonce + 24, 8);

    stm_status s = STM_OK;
    /* An empty plaintext may be a NULL pointer, which libsodium declares never
     * to be. */
    if (pt_len != 0 && crypto_stream_xchacha20_xor(ct,
                                    (const unsigned char *)pt,
                                    (unsigned long long)pt_len,
                                    xnonce, k_enc) != 0)
        s = STM_EBACKEND;
    else
        memcpy(tag, xnonce, 16);

    stm_ct_memzero(xnonce, sizeof xnonce);
    return s;
}

stm_status stm_xchacha20_siv_encrypt(const uint8_t key[64],
                                     const uint8_t nonce[32],
                                     const void *ad, size_t ad_len,
                                     const void *pt, size_t pt_len,
                                     void *ct_and_tag, size_t *out_len)
{
    uint8_t *out = (uint8_t *)ct_and_tag;
    stm_status s = stm_xchacha20_siv_seal(key, nonce, ad, ad_len, pt, pt_len,
                                          out + 16, out);
    if (s == STM_OK && out_len) *out_len = pt_len + 16;
    return s;
}

stm_status stm_xchacha20_siv_open(const uint8_t key[64],
                                  const uint8_t nonce[32],
                                  const void *ad, size_t ad_len,
                                  const uint8_t *ct, size_t ct_len,
                                  const uint8_t tag[16], void *pt)
{
    const uint8_t *k_mac = key;
    const uint8_t *k_enc = key + 32;

    /* Into the caller's own buffer: a scratch of the block's size could be refused,
     * and a reader would take that for a block that does not verify. */
    uint8_t xnonce[24], got[16];
    memcpy(xnonce, tag, 16);
    memcpy(xnonce + 16, nonce + 24, 8);

    /* Empty, both buffers may be NULL, which libsodium declares never to be. */
    stm_status s = STM_OK;
    if (ct_len != 0 && crypto_stream_xchacha20_xor((unsigned char *)pt, ct,
                                    (unsigned long long)ct_len, xnonce, k_enc) != 0)
        s = STM_EBACKEND;
    if (s == STM_OK) {
        compute_mac(k_mac, nonce, ad, ad_len, pt, ct_len, got);
        if (!stm_ct_equal(got, xnonce, 16)) s = STM_EBADTAG;
    }
    if (s != STM_OK && ct_len != 0) stm_ct_memzero(pt, ct_len);

    stm_ct_memzero(got, sizeof got);
    stm_ct_memzero(xnonce, sizeof xnonce);
    return s;
}

stm_status stm_xchacha20_siv_decrypt(const uint8_t key[64],
                                     const uint8_t nonce[32],
                                     const void *ad, size_t ad_len,
                                     const void *ct_and_tag, size_t ct_and_tag_len,
                                     void *pt, size_t *out_pt_len)
{
    if (ct_and_tag_len < 16) return STM_EINVAL;
    const uint8_t *in = (const uint8_t *)ct_and_tag;
    stm_status s = stm_xchacha20_siv_open(key, nonce, ad, ad_len, in + 16,
                                          ct_and_tag_len - 16, in, pt);
    if (s == STM_OK && out_pt_len) *out_pt_len = ct_and_tag_len - 16;
    return s;
}
