/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The runner's canary, judged by ctest rather than by the runner: six
 * tests that must fail, each a different way, and one after them that
 * must pass. A runner whose exit status or isolation broke would read
 * every suite green, test_tharness's own included. */
#include "tharness.h"

#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

STM_TEST(canary_a_failed_assertion) { STM_ASSERT_TRUE(false); }

STM_TEST(canary_a_death_by_a_signal) {
    (void)signal(SIGTERM, SIG_DFL);
    (void)raise(SIGTERM);
}

STM_TEST(canary_an_exit_0_before_the_test_returned) { exit(0); }

static void fails(void) { STM_ASSERT_TRUE(false); }

STM_TEST(canary_a_failure_as_its_process_exits) { (void)atexit(fails); }

static void *fails_late(void *arg)
{
    (void)arg;
    struct timespec t = { 0, 50 * 1000 * 1000 };
    (void)nanosleep(&t, NULL);
    STM_ASSERT_TRUE(false);
    return NULL;
}

static void *runs_on(void *arg)
{
    (void)arg;
    for (;;) (void)pause();
    return NULL;
}

static void detached(void *(*fn)(void *))
{
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, fn, NULL), 0);
    (void)pthread_detach(t);
}

STM_TEST(canary_a_failure_after_the_test_returned) { detached(fails_late); }

STM_TEST(canary_a_thread_left_running) { detached(runs_on); }

STM_TEST(canary_a_test_after_them_that_passes) { STM_ASSERT_TRUE(true); }

STM_TEST_MAIN("tharness_canary")
