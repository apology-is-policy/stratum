/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stratum/monoclock.h>

#include <time.h>

uint64_t stm_mono_ns(void)
{
    struct timespec ts = { 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int stm_mono_cv_init(pthread_cond_t *cv)
{
#if defined(__APPLE__)
    return pthread_cond_init(cv, NULL);
#else
    pthread_condattr_t a;
    int rc = pthread_condattr_init(&a);
    if (rc != 0) return rc;
    rc = pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    if (rc == 0) rc = pthread_cond_init(cv, &a);
    (void)pthread_condattr_destroy(&a);
    return rc;
#endif
}

bool stm_mono_cv_wait(pthread_cond_t *cv, pthread_mutex_t *mu, uint64_t until)
{
    const uint64_t now = stm_mono_ns();
    if (now >= until) return false;
#if defined(__APPLE__)
    const uint64_t t = until - now;
#else
    const uint64_t t = until;
#endif
    const struct timespec ts = { .tv_sec  = (time_t)(t / 1000000000ull),
                                 .tv_nsec = (long)(t % 1000000000ull) };
#if defined(__APPLE__)
    (void)pthread_cond_timedwait_relative_np(cv, mu, &ts);
#else
    (void)pthread_cond_timedwait(cv, mu, &ts);
#endif
    return true;
}
