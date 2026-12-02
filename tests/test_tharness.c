/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "tharness.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static void *helper_fails(void *arg)
{
    (void)arg;
    STM_ASSERT_TRUE(false);
    return NULL;
}

static void *helper_passes(void *arg)
{
    (void)arg;
    STM_ASSERT_TRUE(true);
    return NULL;
}

static void on_a_helper(void *(*fn)(void *))
{
    pthread_t t;
    STM_ASSERT_EQ(pthread_create(&t, NULL, fn, NULL), 0);
    pthread_join(t, NULL);
}

static void fails_on_a_helper(void) { on_a_helper(helper_fails); }
static void passes_on_a_helper(void) { on_a_helper(helper_passes); }
static void fails_on_its_own_thread(void) { STM_ASSERT_TRUE(false); }

/* The test runs in a child whose report goes nowhere: its exit status is
 * the verdict, so the expected failure fails nothing here. */
static int run_in_child(stm_test_fn fn)
{
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(2);
        stm_test_entry e = { .t_label = "child", .t_func = fn, .t_next = NULL };
        _exit(stm_test_run_one(&e));
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

STM_TEST(tharness_a_helper_threads_failure_fails_its_test) {
    STM_ASSERT_EQ(run_in_child(fails_on_a_helper), 1);
}

STM_TEST(tharness_a_helper_thread_that_passes_fails_nothing) {
    STM_ASSERT_EQ(run_in_child(passes_on_a_helper), 0);
}

STM_TEST(tharness_a_failure_on_the_tests_thread_fails_it) {
    STM_ASSERT_EQ(run_in_child(fails_on_its_own_thread), 1);
}

static void crashes(void)
{
    struct rlimit none = { 0, 0 };
    (void)setrlimit(RLIMIT_CORE, &none);
    abort();
}

static void exits_early(void) { exit(7); }

/* The isolated runner's verdict for each, its report muted, from a child:
 * bit 0 set when the crash failed, bit 1 the early exit, bit 2 when the
 * passing test after them passed (the runner went on). */
static int isolated_verdicts(void)
{
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(255);
        stm_test_entry crash = { .t_label = "crash", .t_func = crashes, .t_next = NULL };
        stm_test_entry early = { .t_label = "early", .t_func = exits_early, .t_next = NULL };
        stm_test_entry pass  = { .t_label = "pass", .t_func = passes_on_a_helper, .t_next = NULL };
        int v = 0;
        if (stm_test_run_isolated(&crash) == 1) v |= 1;
        if (stm_test_run_isolated(&early) == 1) v |= 2;
        if (stm_test_run_isolated(&pass) == 0) v |= 4;
        _exit(v);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

STM_TEST(tharness_a_crash_fails_its_test_and_the_rest_still_run) {
    STM_ASSERT_EQ(isolated_verdicts(), 7);
}

STM_TEST(tharness_an_isolated_failure_fails_it) {
    stm_test_entry e = { .t_label = "f", .t_func = fails_on_a_helper, .t_next = NULL };
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(255);
        _exit(stm_test_run_isolated(&e));
    }
    int st = 0;
    STM_ASSERT(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), 1);
}

STM_TEST_MAIN("tharness")
