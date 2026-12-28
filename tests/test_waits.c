/* SPDX-License-Identifier: GPL-3.0-or-later */
/* util/monoclock and util/quiet_thread. */
#include "tharness.h"

#include <stratum/monoclock.h>
#include <stratum/quiet_thread.h>

#include <pthread.h>
#include <signal.h>
#include <stdbool.h>

/* A wait sleeps. A condition variable on the wall clock would take a time of the monotonic
 * one for one long past, and the loop would spin until it is there. */
STM_TEST(mono_cv_wait_sleeps_until_its_time) {
    const uint64_t ms = 1000000u;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv;
    STM_ASSERT_EQ(stm_mono_cv_init(&cv), 0);
    pthread_mutex_lock(&mu);
    const uint64_t began = stm_mono_ns();
    unsigned woke = 0;
    while (stm_mono_cv_wait(&cv, &mu, began + 300u * ms)) woke++;
    STM_ASSERT(stm_mono_ns() - began >= 300u * ms);
    STM_ASSERT(woke >= 1u && woke < 100u);
    STM_ASSERT(!stm_mono_cv_wait(&cv, &mu, began));
    pthread_mutex_unlock(&mu);
    STM_ASSERT_EQ(pthread_cond_destroy(&cv), 0);
}

static void *takes_none(void *arg)
{
    sigset_t is;
    bool *none = arg;
    *none = pthread_sigmask(SIG_BLOCK, NULL, &is) == 0;
    static const int S[] = { SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGCHLD, SIGPIPE };
    for (size_t i = 0; i < sizeof S / sizeof S[0]; i++) *none = *none && sigismember(&is, S[i]) == 1;
    return NULL;
}

/* It takes no signal, and its maker takes what it took before. */
STM_TEST(quiet_thread_takes_no_signals) {
    sigset_t was, is;
    bool none = false;
    pthread_t t;
    STM_ASSERT_EQ(pthread_sigmask(SIG_BLOCK, NULL, &was), 0);
    STM_ASSERT_EQ(stm_quiet_thread_create(&t, takes_none, &none), 0);
    STM_ASSERT_EQ(pthread_join(t, NULL), 0);
    STM_ASSERT(none);
    STM_ASSERT_EQ(pthread_sigmask(SIG_BLOCK, NULL, &is), 0);
    STM_ASSERT_EQ(sigismember(&is, SIGTERM), sigismember(&was, SIGTERM));
    STM_ASSERT_EQ(sigismember(&is, SIGTERM), 0);
}

STM_TEST_MAIN("waits")
