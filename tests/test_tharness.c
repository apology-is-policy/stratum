/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "tharness.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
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

/* A child's verdicts reach the test as RESULT_BASE + the runner's answer:
 * 0 and 1 are also what a sanitizer's report or a broken child exits with,
 * and the report itself goes nowhere here. */
enum { RESULT_BASE = 10 };

/* The test runs in a child whose report goes nowhere: its exit status is
 * the verdict, so the expected failure fails nothing here. */
static int run_in_child(stm_test_fn fn)
{
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(2);
        stm_test_entry e = { .t_label = "child", .t_func = fn, .t_next = NULL };
        _exit(RESULT_BASE + stm_test_run_one(&e));
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

STM_TEST(tharness_a_helper_threads_failure_fails_its_test) {
    STM_ASSERT_EQ(run_in_child(fails_on_a_helper), RESULT_BASE + 1);
}

STM_TEST(tharness_a_helper_thread_that_passes_fails_nothing) {
    STM_ASSERT_EQ(run_in_child(passes_on_a_helper), RESULT_BASE + 0);
}

STM_TEST(tharness_a_failure_on_the_tests_thread_fails_it) {
    STM_ASSERT_EQ(run_in_child(fails_on_its_own_thread), RESULT_BASE + 1);
}

/* A death by a signal, as a crash is; SIGTERM leaves no crash report. */
static void crashes(void)
{
    (void)signal(SIGTERM, SIG_DFL);
    (void)raise(SIGTERM);
}

/* Not a value the verdict mask below can take. */
static void exits_early(void) { exit(42); }

static void exits_0_after_a_failure(void)
{
    STM_ASSERT_TRUE(false);
    exit(0);
}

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

static void fails_after_returning(void) { detached(fails_late); }
static void leaves_a_thread_running(void) { detached(runs_on); }

/* The isolated runner's verdict for each, its report muted, from a child:
 * bit 0 set when the crash failed, bit 1 the early exit, bit 2 the exit 0
 * after a failed assertion, bit 3 the failure on a thread after the test
 * returned, bit 4 the thread left running, bit 5 when the passing test
 * after them passed (the runner went on). */
static int isolated_verdicts(void)
{
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(255);
        static const struct { const char *label; stm_test_fn fn; int fail; } c[] = {
            { "crash",   crashes,                 1 },
            { "early",   exits_early,             1 },
            { "exit0",   exits_0_after_a_failure, 1 },
            { "late",    fails_after_returning,   1 },
            { "running", leaves_a_thread_running, 1 },
            { "pass",    passes_on_a_helper,      0 },
        };
        int v = 0;
        for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
            stm_test_entry e = { .t_label = c[i].label, .t_func = c[i].fn,
                                 .t_next = NULL };
            if (stm_test_run_isolated(&e) == c[i].fail) v |= 1 << i;
        }
        _exit(v);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

STM_TEST(tharness_each_way_a_test_goes_wrong_fails_it_and_the_rest_run) {
    STM_ASSERT_EQ(isolated_verdicts(), 63);
}

STM_TEST(tharness_an_isolated_failure_fails_it) {
    stm_test_entry e = { .t_label = "f", .t_func = fails_on_a_helper, .t_next = NULL };
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(255);
        _exit(RESULT_BASE + stm_test_run_isolated(&e));
    }
    int st = 0;
    STM_ASSERT(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), RESULT_BASE + 1);
}

STM_TEST_MAIN("tharness")
