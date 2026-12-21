/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ThreadSanitizer's options for every executable of a STM_SANITIZE=tsan build
 * (CMakeLists.txt, stm_sanitize); its runtime asks for them as it starts, and
 * TSAN_OPTIONS in the environment overrides them.
 *
 * history_size, 0 to 7: how much each thread remembers of what it did. A race
 * whose older access is out of it goes unreported. Measured with two races
 * put in on purpose, a field written a few times beside a busy reader: at the
 * default of 0 one was missed in 6 runs of 20, at 7 in none. */
const char *__tsan_default_options(void);
const char *__tsan_default_options(void) { return "history_size=7"; }
