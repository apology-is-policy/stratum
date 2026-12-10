/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Configure-time probe (tests/CMakeLists.txt, STM_TEST_TIMEOUT_SCALE=auto):
 * prints 1 when libsodium runs AES rounds in hardware on this CPU, 0 when it
 * falls back to its software AES. Every metadata node is sealed with
 * AEGIS-256, so the second case runs the suite several times slower.
 */
#include <sodium.h>
#include <stdio.h>

int main(void)
{
    if (sodium_init() < 0) return 2;
    int hw = 0;
#if defined(__x86_64__) || defined(_M_X64)
    hw = sodium_runtime_has_aesni();
#elif defined(__aarch64__) || defined(_M_ARM64)
    hw = sodium_runtime_has_armcrypto();
#endif
    printf("%d\n", hw ? 1 : 0);
    return 0;
}
