/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stratum/crypto.h>
#include <sodium.h>

void stm_random_bytes(void *out, size_t n)
{
    randombytes_buf(out, n);
}

void stm_random_fill(void *out, size_t n)
{
    unsigned char seed[randombytes_SEEDBYTES];
    randombytes_buf(seed, sizeof seed);
    randombytes_buf_deterministic(out, n, seed);
}
