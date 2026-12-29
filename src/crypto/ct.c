/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stratum/crypto.h>
#include <sodium.h>
#include <stdlib.h>

bool stm_ct_equal(const void *a, const void *b, size_t n)
{
    return sodium_memcmp(a, b, n) == 0;
}

void stm_ct_memzero(void *p, size_t n)
{
    sodium_memzero(p, n);
}

void stm_ct_free(void *p, size_t n)
{
    if (p) stm_ct_memzero(p, n);
    free(p);
}
