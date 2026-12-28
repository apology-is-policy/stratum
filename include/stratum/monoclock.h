/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Waits on a condition variable that end at a time of CLOCK_MONOTONIC, so
 * that a step of the wall clock neither cuts nor stretches them. macOS has
 * no condattr clock and takes a relative time instead.
 */
#ifndef STRATUM_V2_MONOCLOCK_H
#define STRATUM_V2_MONOCLOCK_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

uint64_t stm_mono_ns(void);

/* A condition variable for stm_mono_cv_wait. 0, or an errno. */
int stm_mono_cv_init(pthread_cond_t *cv);

/* Wait for a wake of `cv`, until `until` (stm_mono_ns) at the longest.
 * False, without a wait, once that is past; a true says nothing of why it
 * woke. */
bool stm_mono_cv_wait(pthread_cond_t *cv, pthread_mutex_t *mu, uint64_t until);

#endif
