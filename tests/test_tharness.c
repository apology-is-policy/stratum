/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "tharness.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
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

/* Not a value isolated_verdicts can answer. */
static void exits_early(void) { exit(42); }

static void exits_0_early(void) { exit(0); }

static void fails(void) { STM_ASSERT_TRUE(false); }

static void fails_as_it_exits(void) { (void)atexit(fails); }

/* It waits for the process, and looks at no status. */
static void forks_one_that(stm_test_fn fn)
{
    pid_t pid = fork();
    if (pid == 0) {
        fn();
        _exit(0);
    }
    STM_ASSERT(pid > 0);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}

static void forks_one_that_fails(void) { forks_one_that(fails); }

/* As a daemon does. */
static void closes_all_and_fails(void)
{
    for (int fd = 0; fd < 256; fd++) (void)close(fd);
    fails();
}

static void forks_one_that_closes_all_and_fails(void)
{
    forks_one_that(closes_all_and_fails);
}

/* The process it forked returns from the test function; it does not. */
static void forks_one_that_returns(void)
{
    pid_t pid = fork();
    if (pid == 0) return;
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    exit(0);
}

/* The process fails once the test has returned, and is waited for as the
 * test's own process exits: with status 0, judged before the failure. */
static pid_t g_late_one;

static void waits_for_the_late_one(void)
{
    while (waitpid(g_late_one, NULL, 0) < 0 && errno == EINTR) {}
}

static void forks_one_that_fails_late(void)
{
    g_late_one = fork();
    if (g_late_one == 0) {
        struct timespec t = { 0, 100 * 1000 * 1000 };
        (void)nanosleep(&t, NULL);
        fails();
        _exit(0);
    }
    STM_ASSERT(g_late_one > 0);
    (void)atexit(waits_for_the_late_one);
}

static void *fails_late(void *arg)
{
    (void)arg;
    struct timespec t = { 0, 50 * 1000 * 1000 };
    (void)nanosleep(&t, NULL);
    STM_ASSERT_TRUE(false);
    return NULL;
}

/* Not for ever: a runner that left it behind leaves it for a minute. */
static void *runs_on(void *arg)
{
    (void)arg;
    (void)alarm(60);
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

/* Each way a test can go wrong, and one that passes after them. */
static const struct { const char *label; stm_test_fn fn; int fail; }
    g_ways[] = {
    { "crash",   crashes,                 1 },
    { "early",   exits_early,             1 },
    { "exit0",   exits_0_early,           1 },
    { "atexit",  fails_as_it_exits,       1 },
    { "forked",  forks_one_that_fails,    1 },
    { "closed",  forks_one_that_closes_all_and_fails, 1 },
    { "returns", forks_one_that_returns,  1 },
    { "forkedlate", forks_one_that_fails_late, 1 },
    { "late",    fails_after_returning,   1 },
    { "running", leaves_a_thread_running, 1 },
    { "pass",    passes_on_a_helper,      0 },
};
enum { N_WAYS = sizeof g_ways / sizeof g_ways[0] };

/* RESULT_BASE and the first of g_ways the isolated runner's verdict is
 * wrong for, N_WAYS if none; its report is muted, in a child. */
static int isolated_verdicts(void)
{
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(255);
        int i = 0;
        for (; i < N_WAYS; i++) {
            stm_test_entry e = { .t_label = g_ways[i].label,
                                 .t_func = g_ways[i].fn, .t_next = NULL };
            if (stm_test_run_isolated(&e) != g_ways[i].fail) break;
        }
        _exit(RESULT_BASE + i);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

STM_TEST(tharness_each_way_a_test_goes_wrong_fails_it_and_the_rest_run) {
    STM_ASSERT_EQ(isolated_verdicts(), RESULT_BASE + N_WAYS);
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

/* Where a nested test notes the directory it was given, once it has filled
 * it: in the outer test's own directory. */
static char g_note[256];

static bool put_file(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    bool ok = fputs("x", f) >= 0;
    return fclose(f) == 0 && ok;
}

/* A file, and a file in a directory of its own, then the note. */
static void fills_its_dir(void)
{
    char p[512];
    snprintf(p, sizeof p, "%s/f.bin", stm_test_dir());
    if (!put_file(p)) return;
    snprintf(p, sizeof p, "%s/sub", stm_test_dir());
    if (mkdir(p, 0700) != 0) return;
    snprintf(p, sizeof p, "%s/sub/g.bin", stm_test_dir());
    if (!put_file(p)) return;
    FILE *n = fopen(g_note, "w");
    if (!n) return;
    (void)fputs(stm_test_dir(), n);
    (void)fclose(n);
}

static void fills_its_dir_and_crashes(void)
{
    fills_its_dir();
    crashes();
}

/* The directory the nested test noted; "" if it noted none. */
static void noted_dir(char *out, size_t cap)
{
    out[0] = '\0';
    FILE *n = fopen(g_note, "r");
    if (!n) return;
    if (!fgets(out, (int)cap, n)) out[0] = '\0';
    (void)fclose(n);
}

/* fn run as a test from a child, isolated or in place, its report muted:
 * the runner's verdict, or -1. */
static int nested(stm_test_fn fn, bool isolated)
{
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(255);
        stm_test_entry e = { .t_label = "nested", .t_func = fn, .t_next = NULL };
        _exit(RESULT_BASE + (isolated ? stm_test_run_isolated(&e)
                                      : stm_test_run_one(&e)));
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st) - RESULT_BASE;
}

static void fails_and_goes_on(void)
{
    STM_ASSERT_TRUE(false);
    (void)put_file(g_note);
}

static void *fails_and_then_waits(void *arg)
{
    STM_ASSERT_TRUE(false);
    return runs_on(arg);
}

static void waits_for_a_helper_that_failed(void)
{
    on_a_helper(fails_and_then_waits);
    (void)put_file(g_note);
}

static void forks_one_that_fails_and_goes_on(void)
{
    forks_one_that(fails_and_goes_on);
}

static void passes(void) {}

static void runs_one_in_place_then_fails_and_goes_on(void)
{
    stm_test_entry e = { .t_label = "in", .t_func = passes, .t_next = NULL };
    if (stm_test_run_one(&e) == 0) fails_and_goes_on();
}

/* The first failure ends an isolated test, whichever thread it is on, and
 * a process the test forked. */
STM_TEST(tharness_a_failure_ends_an_isolated_test) {
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    struct stat st;
    STM_ASSERT_EQ(nested(fails_and_goes_on, true), 1);
    STM_ASSERT(lstat(g_note, &st) != 0 && errno == ENOENT);
    STM_ASSERT_EQ(nested(waits_for_a_helper_that_failed, true), 1);
    STM_ASSERT(lstat(g_note, &st) != 0 && errno == ENOENT);
    STM_ASSERT_EQ(nested(runs_one_in_place_then_fails_and_goes_on, true), 1);
    STM_ASSERT(lstat(g_note, &st) != 0 && errno == ENOENT);
    STM_ASSERT_EQ(nested(forks_one_that_fails_and_goes_on, true), 1);
    STM_ASSERT(lstat(g_note, &st) != 0 && errno == ENOENT);
    STM_ASSERT_EQ(nested(fails_and_goes_on, false), 1);
    STM_ASSERT(lstat(g_note, &st) == 0);
}

static void forks_one_that_returns_and_waits(void)
{
    pid_t pid = fork();
    if (pid == 0) return;
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}

static void runs_one_in_place_that_fails(void)
{
    stm_test_entry e = { .t_label = "in", .t_func = fails, .t_next = NULL };
    STM_ASSERT_EQ(stm_test_run_one(&e), 1);
}

/* In place too, where the processes a test forked count for it, and a test
 * run from within it for itself. */
STM_TEST(tharness_a_failure_in_place_is_its_tests) {
    STM_ASSERT_EQ(nested(passes, false), 0);
    STM_ASSERT_EQ(nested(forks_one_that_fails, false), 1);
    STM_ASSERT_EQ(nested(forks_one_that_closes_all_and_fails, false), 1);
    STM_ASSERT_EQ(nested(forks_one_that_returns_and_waits, false), 1);
    STM_ASSERT_EQ(nested(runs_one_in_place_that_fails, false), 0);
    STM_ASSERT_EQ(nested(runs_one_in_place_that_fails, true), 0);
}

/* In place a process that fails once its test has its verdict fails the run:
 * the next test waits for it, and passes. */
STM_TEST(tharness_a_failure_in_place_after_the_verdict_fails_the_run) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        stm_test_entry e[] = {
            { .t_label = "two", .t_func = forks_one_that_fails_late },
            { .t_label = "two", .t_func = waits_for_the_late_one },
        };
        stm_test_register(&e[0]);
        stm_test_register(&e[1]);
        (void)setenv("STM_TEST_ONLY", "two", 1);
        (void)setenv("STM_TEST_NOFORK", "1", 1);
        if (!freopen("/dev/null", "w", stderr)) _exit(255);
        _exit(RESULT_BASE + stm_test_run_all("late"));
    }
    int st = 0;
    STM_ASSERT(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), RESULT_BASE + 1);
}

static void prints_part_of_a_line_and_fails(void)
{
    (void)printf("part of a line");
    STM_ASSERT_TRUE(false);
}

/* What a test printed before it failed is there, a line it had not ended
 * too. */
STM_TEST(tharness_a_failure_loses_nothing_the_test_printed) {
    char out[256], line[32] = "";
    snprintf(out, sizeof out, "%s/out", stm_test_dir());
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr) || !freopen(out, "w", stdout))
            _exit(255);
        stm_test_entry e = { .t_label = "prints",
                             .t_func = prints_part_of_a_line_and_fails,
                             .t_next = NULL };
        _exit(RESULT_BASE + stm_test_run_isolated(&e));
    }
    int st = 0;
    STM_ASSERT(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), RESULT_BASE + 1);
    FILE *f = fopen(out, "r");
    STM_ASSERT(f != NULL);
    STM_ASSERT(fgets(line, sizeof line, f) != NULL);
    (void)fclose(f);
    STM_ASSERT(strcmp(line, "part of a line") == 0);
}

/* A pipe whose write end every process under the nested runner holds: it
 * ends when the last of them has. */
static int g_held[2];

static bool held_ends_within(int seconds)
{
    struct pollfd p = { .fd = g_held[0], .events = POLLIN, .revents = 0 };
    char c;
    return poll(&p, 1, seconds * 1000) == 1 && read(g_held[0], &c, 1) == 0;
}

static void starts_a_process(void)
{
    pid_t pid = fork();
    if (pid == 0) (void)runs_on(NULL);
    STM_ASSERT(pid > 0);
}

static void starts_a_process_and_fails(void)
{
    starts_a_process();
    STM_ASSERT_TRUE(false);
}

STM_TEST(tharness_what_a_test_started_ends_with_it) {
    static const struct { stm_test_fn fn; int verdict; } c[] = {
        { starts_a_process, 0 }, { starts_a_process_and_fails, 1 },
    };
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        STM_ASSERT_EQ(pipe(g_held), 0);
        STM_ASSERT_EQ(nested(c[i].fn, true), c[i].verdict);
        (void)close(g_held[1]);
        STM_ASSERT(held_ends_within(20));
        (void)close(g_held[0]);
    }
}

/* With a process of its own, which its runner's death ends as well. */
static void says_it_runs_and_waits(void)
{
    starts_a_process();
    STM_ASSERT_EQ(write(g_held[1], "r", 1), 1);
    (void)runs_on(NULL);
}

/* A runner in a group of its own, its report muted, with one test that
 * waits; the caller's end of g_held is closed. */
static pid_t runner_of_a_test_that_waits(void (*hook)(void))
{
    STM_ASSERT_EQ(pipe(g_held), 0);
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (setpgid(0, 0) != 0 || !freopen("/dev/null", "w", stderr))
            _exit(255);
        stm_test_start_hook = hook;
        stm_test_entry e = { .t_label = "waits",
                             .t_func = says_it_runs_and_waits,
                             .t_next = NULL };
        _exit(stm_test_run_isolated(&e));
    }
    STM_ASSERT(pid > 0);
    (void)close(g_held[1]);
    return pid;
}

/* However the runner ends, its test ends too: a timeout's signal to the
 * runner's group, an interrupt, a SIGKILL nothing can pass on. The runner
 * is a child of a process that has run a test, and so has a guard, which
 * is not the runner's. */
STM_TEST(tharness_a_runner_that_dies_takes_its_test_along) {
    static const int sigs[] = {
        SIGINT, SIGTERM, SIGHUP, SIGKILL,
#if !defined(__APPLE__)     /* it writes a crash report for this one */
        SIGQUIT,
#endif
    };
    struct rlimit no_core = { 0, 0 };
    STM_ASSERT_EQ(setrlimit(RLIMIT_CORE, &no_core), 0);
    stm_test_entry p = { .t_label = "p", .t_func = passes, .t_next = NULL };
    STM_ASSERT_EQ(stm_test_run_isolated(&p), 0);
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
        (void)signal(sigs[i], SIG_DFL);
        pid_t pid = runner_of_a_test_that_waits(NULL);
        char c = 0;
        STM_ASSERT_EQ(read(g_held[0], &c, 1), 1);
        STM_ASSERT_EQ(kill(-pid, sigs[i]), 0);
        int st = 0;
        STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
        STM_ASSERT(WIFSIGNALED(st) && WTERMSIG(st) == sigs[i]);
        STM_ASSERT(held_ends_within(20));
        (void)close(g_held[0]);
    }
}

static int g_calls_to_live;

static void dies_in_time(void)
{
    if (g_calls_to_live-- == 0) (void)raise(SIGKILL);
}

/* A runner that dies before its guard knows of the test leaves one that
 * never starts, and so does one that dies before it said so to the test:
 * a test that runs would write before the pipe ends. */
STM_TEST(tharness_a_test_starts_once_its_guard_knows_of_it) {
    for (int after = 0; after < 2; after++) {
        g_calls_to_live = after;
        pid_t pid = runner_of_a_test_that_waits(dies_in_time);
        int st = 0;
        STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
        STM_ASSERT(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
        STM_ASSERT(held_ends_within(20));
        (void)close(g_held[0]);
    }
}

/* With nobody at the other end of the guard's pipe, as when the guard was
 * killed, the next test gets another guard and passes. */
STM_TEST(tharness_a_lost_guard_is_replaced) {
    stm_test_entry p = { .t_label = "p", .t_func = passes, .t_next = NULL };
    STM_ASSERT_EQ(stm_test_run_isolated(&p), 0);
    const int to_guard = stm_test_guard_fd();
    STM_ASSERT(to_guard > STDERR_FILENO);
    int q[2];
    STM_ASSERT_EQ(pipe(q), 0);
    (void)close(q[0]);
    STM_ASSERT_EQ(dup2(q[1], to_guard), to_guard);
    (void)close(q[1]);
    STM_ASSERT_EQ(stm_test_run_isolated(&p), 0);
}

/* The guard is no child of its runner's: what ends a process with all its
 * children ends the test and the runner alone. */
STM_TEST(tharness_a_runner_has_no_child_but_its_test) {
    stm_test_entry p = { .t_label = "p", .t_func = passes, .t_next = NULL };
    STM_ASSERT_EQ(stm_test_run_isolated(&p), 0);
    STM_ASSERT(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
}

/* A run started with 0, 1 and 2 closed: a pipe of the runner's at 2 would
 * read what the test prints. */
STM_TEST(tharness_a_run_needs_no_open_descriptor) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        stm_test_entry p = { .t_label = "p", .t_func = passes, .t_next = NULL };
        stm_test_register(&p);
        (void)setenv("STM_TEST_ONLY", p.t_label, 1);
        for (int fd = 0; fd <= 2; fd++) (void)close(fd);
        _exit(RESULT_BASE + stm_test_run_all("closed"));
    }
    int st = 0;
    STM_ASSERT(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), RESULT_BASE + 0);
}

static bool gone(const char *path)
{
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
}

/* The holder of a test's directory: `dir` without its last "/w"; "" if it
 * does not end so. */
static void top_of(const char *dir, char *out, size_t cap)
{
    size_t n = strlen(dir);
    out[0] = '\0';
    if (n < 2 || strcmp(dir + n - 2, "/w") != 0 || n - 2 >= cap) return;
    memcpy(out, dir, n - 2);
    out[n - 2] = '\0';
}

/* A test's directory, filled and then left by a crash, by a pass, or by a
 * test run in place, is gone once the runner has its verdict. The note
 * shows the directory was there and filled; it is a test directory as the
 * outer test's own is (the same root and prefix), and not that one. */
STM_TEST(tharness_a_tests_directory_goes_however_the_test_ends) {
    static const struct { stm_test_fn fn; bool isolated; int verdict; } c[] = {
        { fills_its_dir_and_crashes, true,  1 },
        { fills_its_dir,             true,  0 },
        { fills_its_dir,             false, 0 },
    };
    const char *own = stm_test_dir();
    char own_top[256];
    top_of(own, own_top, sizeof own_top);
    const char *slash = strrchr(own_top, '/');
    STM_ASSERT(slash != NULL);
    size_t prefix = (size_t)(slash - own_top) + 1 + strlen("stm_t");
    snprintf(g_note, sizeof g_note, "%s/note", own);
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        (void)unlink(g_note);
        STM_ASSERT_EQ(nested(c[i].fn, c[i].isolated), c[i].verdict);
        char dir[256], top[256];
        noted_dir(dir, sizeof dir);
        top_of(dir, top, sizeof top);
        stm_test_info("case %zu: the nested test was given %s", i, dir);
        STM_ASSERT(top[0] != '\0');
        STM_ASSERT(strncmp(top, own_top, prefix) == 0);
        STM_ASSERT(strcmp(top, own_top) != 0);
        STM_ASSERT(gone(top));
    }
}

static bool make_aged(const char *path, long secs)
{
    struct timeval tv[2];
    (void)gettimeofday(&tv[0], NULL);
    tv[0].tv_sec -= secs;
    tv[1] = tv[0];
    return utimes(path, tv) == 0;
}

static bool make_old(const char *path) { return make_aged(path, 7 * 60 * 60); }

/* A link's own times, not its target's. */
static bool make_old_link(const char *path)
{
    struct timespec ts[2];
    (void)clock_gettime(CLOCK_REALTIME, &ts[0]);
    ts[0].tv_sec -= 7 * 60 * 60;
    ts[1] = ts[0];
    return utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW) == 0;
}

/* A directory holding a file, under a directory holding `dir`. */
static bool dir_with_file(const char *dir)
{
    char f[600];
    const int n = snprintf(f, sizeof f, "%s/f.bin", dir);
    return n > 0 && (size_t)n < sizeof f && mkdir(dir, 0700) == 0 && put_file(f);
}

/* What a crash in a test's chmod window leaves: a subdirectory that can
 * be read but not searched, and one that can be neither, each with a file. */
static bool locked_subdirs(const char *dir)
{
    char ro[600], none[600];
    snprintf(ro, sizeof ro, "%s/ro", dir);
    snprintf(none, sizeof none, "%s/none", dir);
    return dir_with_file(ro) && dir_with_file(none) &&
           chmod(ro, 0444) == 0 && chmod(none, 0000) == 0;
}

/* Whether some other open of `dir` holds its lock. */
static bool held_by_another(const char *dir)
{
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return false;
    bool held = flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
    close(fd);
    return held;
}

enum { DEEP_LEVELS = 70 };

/* "<base>/d/d/.../d", `levels` deep. */
static void deep_path(char *out, size_t cap, const char *base, int levels)
{
    int w = snprintf(out, cap, "%s", base);
    for (int i = 0; i < levels && w > 0 && (size_t)w < cap; i++)
        w += snprintf(out + w, cap - (size_t)w, "/d");
}

/* The start sweep, on a root of the test's own. Removed: an unlocked test
 * directory a minute and more old (one a crash left 0444 and 0000 inside),
 * one with a "_<n>" name, a 7 h old file at a test directory's name (a
 * file is never a holder: it ages as any stm_* entry), a 7 h old stm_*
 * file, a 7 h old stm-* directory with a file and a link in it, a 7 h old stm_* link and stm_aside_
 * directory, a holder a crash left 0000, and a 7 h old temporary
 * directory and file of names mkdtemp and Python's tempfile make, each
 * named as the tests name theirs. Kept, each one variable from one removed: a
 * test directory locked by a live process though 7 h old, an unlocked one
 * made just now, a fresh stm_* file, one 5 h 50 min old, a 7 h old file of
 * another name, a 7 h old stm- directory and stm_ file of names a person
 * picks, three 7 h old entries one character off a temporary name (one
 * too long, one not a letter or digit, one without its suffix), two of a
 * temporary name's length all in lower case -- and the
 * file both links lead to, which a walk that followed a
 * link would remove. A 7 h old stm_* directory deeper than the walk goes
 * is counted as stuck. */
STM_TEST(tharness_the_start_sweep_removes_only_stale_entries) {
    const char *root = stm_test_dir();
    char unlocked[512], unlocked_n[512], locked[512], fresh_dir[512];
    char old_file[512], fresh_file[512], almost[512], other_old[512];
    char old_dir[512], outside[512], old_link[512];
    char old_dir_file[600], kept[600], inner_link[600];
    char person[512], person_file[512];
    char unreadable[512], old_aside[512], deep[1024];
    char old_tmpl[512], long_tmpl[512], odd_tmpl[512];
    char old_py[512], no_suffix[512], word_mk[512], word_py[512], old_mgr[512];
    char named_file[512];
    snprintf(unlocked, sizeof unlocked, "%s/stm_t2147483646", root);
    snprintf(unlocked_n, sizeof unlocked_n, "%s/stm_t2147483646_3", root);
    snprintf(locked, sizeof locked, "%s/stm_t%ld_7", root, (long)getpid());
    snprintf(fresh_dir, sizeof fresh_dir, "%s/stm_t2147483645", root);
    snprintf(old_file, sizeof old_file, "%s/stm_v2_sweep_old.bin", root);
    snprintf(fresh_file, sizeof fresh_file, "%s/stm_v2_sweep_fresh.bin", root);
    snprintf(almost, sizeof almost, "%s/stm_v2_sweep_almost.bin", root);
    snprintf(other_old, sizeof other_old, "%s/other_old.bin", root);
    snprintf(old_dir, sizeof old_dir, "%s/stm-accept-sweep-old", root);
    snprintf(old_dir_file, sizeof old_dir_file, "%s/f.bin", old_dir);
    snprintf(outside, sizeof outside, "%s/outside", root);
    snprintf(kept, sizeof kept, "%s/kept.bin", outside);
    snprintf(old_link, sizeof old_link, "%s/stm_v2_sweep_old_link", root);
    snprintf(person, sizeof person, "%s/stm-repro", root);
    snprintf(person_file, sizeof person_file, "%s/stm_notes.bin", root);
    snprintf(inner_link, sizeof inner_link, "%s/out", old_dir);
    snprintf(unreadable, sizeof unreadable, "%s/stm_t2147483643", root);
    snprintf(old_aside, sizeof old_aside, "%s/stm_aside_1_2_3", root);
    snprintf(old_tmpl, sizeof old_tmpl, "%s/ksr-Ab12Cd", root);
    snprintf(long_tmpl, sizeof long_tmpl, "%s/ksr-Ab12Cd7", root);
    snprintf(odd_tmpl, sizeof odd_tmpl, "%s/ksr-Ab.2Cd", root);
    snprintf(old_py, sizeof old_py, "%s/sample.ab_12cd3.txt", root);
    snprintf(old_mgr, sizeof old_mgr, "%s/stratum-mgr-test-Ab1cDe", root);
    snprintf(named_file, sizeof named_file, "%s/stm_t2147483640", root);
    snprintf(no_suffix, sizeof no_suffix, "%s/sample.ab_12cd3", root);
    snprintf(word_mk, sizeof word_mk, "%s/ksr-backup", root);
    snprintf(word_py, sizeof word_py, "%s/stm-stop.original", root);

    STM_ASSERT_TRUE(dir_with_file(unlocked));
    STM_ASSERT_TRUE(locked_subdirs(unlocked));
    STM_ASSERT_TRUE(make_aged(unlocked, 120));
    STM_ASSERT_TRUE(dir_with_file(unlocked_n));
    STM_ASSERT_TRUE(make_aged(unlocked_n, 120));
    STM_ASSERT_TRUE(dir_with_file(locked));
    int hold = open(locked, O_RDONLY | O_DIRECTORY);
    STM_ASSERT_TRUE(hold >= 0);
    STM_ASSERT_EQ(flock(hold, LOCK_EX | LOCK_NB), 0);
    STM_ASSERT_TRUE(make_old(locked));
    STM_ASSERT_TRUE(dir_with_file(fresh_dir));
    STM_ASSERT_TRUE(put_file(old_file));
    STM_ASSERT_TRUE(make_old(old_file));
    STM_ASSERT_TRUE(put_file(fresh_file));
    STM_ASSERT_TRUE(put_file(almost));
    STM_ASSERT_TRUE(make_aged(almost, 5 * 60 * 60 + 50 * 60));
    STM_ASSERT_TRUE(put_file(other_old));
    STM_ASSERT_TRUE(make_old(other_old));
    STM_ASSERT_EQ(mkdir(old_dir, 0700), 0);
    STM_ASSERT_TRUE(put_file(old_dir_file));
    STM_ASSERT_EQ(mkdir(outside, 0700), 0);
    STM_ASSERT_TRUE(put_file(kept));
    STM_ASSERT_EQ(symlink(outside, inner_link), 0);
    STM_ASSERT_TRUE(make_old(old_dir));
    STM_ASSERT_EQ(symlink(outside, old_link), 0);
    STM_ASSERT_TRUE(make_old_link(old_link));
    STM_ASSERT_TRUE(dir_with_file(person));
    STM_ASSERT_TRUE(make_old(person));
    STM_ASSERT_TRUE(put_file(person_file));
    STM_ASSERT_TRUE(make_old(person_file));
    STM_ASSERT_TRUE(dir_with_file(unreadable));
    STM_ASSERT_TRUE(make_aged(unreadable, 120));
    STM_ASSERT_EQ(chmod(unreadable, 0), 0);
    STM_ASSERT_TRUE(dir_with_file(old_aside));
    STM_ASSERT_TRUE(make_old(old_aside));
    STM_ASSERT_TRUE(dir_with_file(old_tmpl));
    STM_ASSERT_TRUE(make_old(old_tmpl));
    STM_ASSERT_TRUE(dir_with_file(long_tmpl));
    STM_ASSERT_TRUE(make_old(long_tmpl));
    STM_ASSERT_TRUE(dir_with_file(odd_tmpl));
    STM_ASSERT_TRUE(make_old(odd_tmpl));
    STM_ASSERT_TRUE(put_file(old_py));
    STM_ASSERT_TRUE(make_old(old_py));
    STM_ASSERT_TRUE(dir_with_file(old_mgr));
    STM_ASSERT_TRUE(make_old(old_mgr));
    STM_ASSERT_TRUE(put_file(named_file));
    STM_ASSERT_TRUE(make_old(named_file));
    STM_ASSERT_TRUE(put_file(no_suffix));
    STM_ASSERT_TRUE(make_old(no_suffix));
    STM_ASSERT_TRUE(dir_with_file(word_mk));
    STM_ASSERT_TRUE(make_old(word_mk));
    STM_ASSERT_TRUE(dir_with_file(word_py));
    STM_ASSERT_TRUE(make_old(word_py));
    char deep_top[512];
    snprintf(deep_top, sizeof deep_top, "%s/stm_v2_sweep_deep", root);
    for (int i = 0; i <= DEEP_LEVELS; i++) {
        deep_path(deep, sizeof deep, deep_top, i);
        STM_ASSERT_EQ(mkdir(deep, 0700), 0);
    }
    STM_ASSERT_TRUE(make_old(deep_top));

    STM_ASSERT_EQ(stm_test_sweep_stale(root), 11);
    STM_ASSERT_EQ(stm_test_sweep_stuck(), 1);
    for (int i = DEEP_LEVELS; i >= 0; i--) {
        deep_path(deep, sizeof deep, deep_top, i);
        (void)rmdir(deep);
    }
    close(hold);
    STM_ASSERT(gone(unlocked));
    STM_ASSERT(gone(unlocked_n));
    STM_ASSERT(gone(old_file));
    STM_ASSERT(gone(old_dir));
    STM_ASSERT(gone(old_link));
    STM_ASSERT(gone(unreadable));
    STM_ASSERT(gone(old_aside));
    STM_ASSERT(gone(old_tmpl));
    STM_ASSERT(gone(old_py));
    STM_ASSERT(gone(old_mgr));
    STM_ASSERT(gone(named_file));
    STM_ASSERT_FALSE(gone(locked));
    STM_ASSERT_FALSE(gone(fresh_dir));
    STM_ASSERT_FALSE(gone(fresh_file));
    STM_ASSERT_FALSE(gone(almost));
    STM_ASSERT_FALSE(gone(other_old));
    STM_ASSERT_FALSE(gone(kept));
    STM_ASSERT_FALSE(gone(person));
    STM_ASSERT_FALSE(gone(person_file));
    STM_ASSERT_FALSE(gone(long_tmpl));
    STM_ASSERT_FALSE(gone(odd_tmpl));
    STM_ASSERT_FALSE(gone(no_suffix));
    STM_ASSERT_FALSE(gone(word_mk));
    STM_ASSERT_FALSE(gone(word_py));
    STM_ASSERT(gone(deep_top));
}

static bool ends_with(const char *s, const char *tail)
{
    size_t n = strlen(s), t = strlen(tail);
    return n >= t && strcmp(s + n - t, tail) == 0;
}

/* What no test can make, shown to every look a removal takes: a file of
 * another user's, and a file on another device. */
static void looks_foreign(int dfd, const char *name, struct stat *st)
{
    (void)dfd;
    if (ends_with(name, "theirs.bin")) st->st_uid = geteuid() + 1;
    if (ends_with(name, "elsewhere.bin")) st->st_dev += 1;
}

/* Stale: a directory holding a file of this user's, one of another user's
 * and one on another device; beside it, a file of another user's and one
 * on another device. The sweep removes only the first: the directory and
 * the file on another device are stuck, and another user's file is not
 * this user's sweep's to judge. */
STM_TEST(tharness_a_sweep_removes_only_this_users_files_on_its_device) {
    const char *root = stm_test_dir();
    char top[512], mine[600], theirs[600], elsewhere[600];
    char top_theirs[512], top_elsewhere[512];
    snprintf(top, sizeof top, "%s/stm_v2_sweep_mixed", root);
    snprintf(mine, sizeof mine, "%s/mine.bin", top);
    snprintf(theirs, sizeof theirs, "%s/theirs.bin", top);
    snprintf(elsewhere, sizeof elsewhere, "%s/elsewhere.bin", top);
    snprintf(top_theirs, sizeof top_theirs, "%s/stm_v2_sweep_theirs.bin", root);
    snprintf(top_elsewhere, sizeof top_elsewhere,
             "%s/stm_v2_sweep_elsewhere.bin", root);
    STM_ASSERT_EQ(mkdir(top, 0700), 0);
    STM_ASSERT_TRUE(put_file(mine));
    STM_ASSERT_TRUE(put_file(theirs));
    STM_ASSERT_TRUE(put_file(elsewhere));
    STM_ASSERT_TRUE(make_old(top));
    STM_ASSERT_TRUE(put_file(top_theirs));
    STM_ASSERT_TRUE(make_old(top_theirs));
    STM_ASSERT_TRUE(put_file(top_elsewhere));
    STM_ASSERT_TRUE(make_old(top_elsewhere));
    stm_test_rm_looked = looks_foreign;
    int removed = stm_test_sweep_stale(root);
    int stuck = stm_test_sweep_stuck();
    stm_test_rm_looked = NULL;
    STM_ASSERT_EQ(removed, 0);
    STM_ASSERT_EQ(stuck, 2);
    STM_ASSERT(gone(mine));
    STM_ASSERT_FALSE(gone(theirs));
    STM_ASSERT_FALSE(gone(elsewhere));
    STM_ASSERT_FALSE(gone(top_theirs));
    STM_ASSERT_FALSE(gone(top_elsewhere));
}

enum swap_kind { SWAP_DIR, SWAP_LINK, SWAP_FIFO };

static const char *g_swap_name;
static const char *g_swap_path;
static const char *g_swap_link;
static enum swap_kind g_swap_kind;
static bool g_swap_tried;
static int g_swaps;

/* Between a removal's look at g_swap_name and its open, once: the
 * directory is moved to "away", and at its name (g_swap_path) is made a
 * directory of this user's holding planted.bin, a link to g_swap_link, or
 * a FIFO. g_swaps counts the swaps made whole. */
static void swaps_before_open(int dfd, const char *name)
{
    if (strcmp(name, g_swap_name) != 0 || g_swap_tried) return;
    g_swap_tried = true;
    if (renameat(dfd, name, dfd, "away") != 0) return;
    bool made;
    if (g_swap_kind == SWAP_LINK) {
        made = symlinkat(g_swap_link, dfd, name) == 0;
    } else if (g_swap_kind == SWAP_FIFO) {
        made = mkfifo(g_swap_path, 0600) == 0;
    } else {
        char planted[600];
        snprintf(planted, sizeof planted, "%s/planted.bin", g_swap_path);
        made = mkdirat(dfd, name, 0700) == 0 && put_file(planted);
    }
    if (made) g_swaps++;
}

/* A stale directory the sweep removes (round 0) stays, and so does what
 * is at its name, when between the removal's look and its open the
 * directory is moved away and at its name is made another directory of
 * this user's (round 1), a link to one (round 2), or a FIFO, whose open
 * would wait for a writer (round 3): the removal walks only the directory
 * it looked at. */
STM_TEST(tharness_a_sweep_walks_only_the_directory_it_looked_at) {
    char outside[512], kept[600];
    snprintf(outside, sizeof outside, "%s/outside", stm_test_dir());
    snprintf(kept, sizeof kept, "%s/kept.bin", outside);
    STM_ASSERT_EQ(mkdir(outside, 0700), 0);
    STM_ASSERT_TRUE(put_file(kept));
    for (int round = 0; round < 4; round++) {
        char root[512], top[600], away[600], planted[700];
        snprintf(root, sizeof root, "%s/r%d", stm_test_dir(), round);
        snprintf(top, sizeof top, "%s/stm_v2_sweep_swapped", root);
        snprintf(away, sizeof away, "%s/away/f.bin", root);
        snprintf(planted, sizeof planted, "%s/planted.bin", top);
        STM_ASSERT_EQ(mkdir(root, 0700), 0);
        STM_ASSERT_TRUE(dir_with_file(top));
        STM_ASSERT_TRUE(make_old(top));
        g_swaps = 0;
        g_swap_tried = false;
        g_swap_name = "stm_v2_sweep_swapped";
        g_swap_path = top;
        g_swap_link = outside;
        g_swap_kind = round == 1 ? SWAP_DIR : round == 2 ? SWAP_LINK : SWAP_FIFO;
        stm_test_rm_opening = round > 0 ? swaps_before_open : NULL;
        (void)alarm(30);
        int removed = stm_test_sweep_stale(root);
        (void)alarm(0);
        stm_test_rm_opening = NULL;
        stm_test_info("round %d: removed %d, swaps %d", round, removed,
                      g_swaps);
        if (round == 0) {
            STM_ASSERT_EQ(removed, 1);
            STM_ASSERT(gone(top));
            continue;
        }
        STM_ASSERT_EQ(g_swaps, 1);
        STM_ASSERT_EQ(removed, 0);
        STM_ASSERT_EQ(stm_test_sweep_stuck(), 1);
        STM_ASSERT_FALSE(gone(away));
        struct stat st;
        memset(&st, 0, sizeof st);
        STM_ASSERT_EQ(lstat(top, &st), 0);
        if (round == 1) {
            STM_ASSERT_TRUE(S_ISDIR(st.st_mode));
            STM_ASSERT_FALSE(gone(planted));
        } else if (round == 2) {
            STM_ASSERT_TRUE(S_ISLNK(st.st_mode));
        } else {
            STM_ASSERT_TRUE(S_ISFIFO(st.st_mode));
        }
    }
    STM_ASSERT_FALSE(gone(kept));
}

/* A stale directory's subdirectory swapped, between the walk's look and
 * its open, for a link to a directory of this user's that denies everyone
 * leaves that directory's mode alone: the open does not follow the link,
 * so the removal never asks to change a mode. Without O_NOFOLLOW the
 * open would follow it and fail on its mode, and where the system cannot
 * change a link's own mode (Linux) the removal's fallback, which follows,
 * would open the directory up; on macOS the link's own mode changes
 * instead, so there this test cannot tell the two apart. */
STM_TEST(tharness_a_link_swapped_in_mid_walk_changes_no_mode) {
    char root[512], top[600], sub[700], shut[512], shut_file[600];
    char moved[700];
    snprintf(root, sizeof root, "%s/r", stm_test_dir());
    snprintf(top, sizeof top, "%s/stm_v2_sweep_deeper", root);
    snprintf(sub, sizeof sub, "%s/sub", top);
    snprintf(shut, sizeof shut, "%s/shut", stm_test_dir());
    snprintf(shut_file, sizeof shut_file, "%s/f.bin", shut);
    snprintf(moved, sizeof moved, "%s/away/f.bin", top);
    STM_ASSERT_EQ(mkdir(root, 0700), 0);
    STM_ASSERT_EQ(mkdir(top, 0700), 0);
    STM_ASSERT_TRUE(dir_with_file(sub));
    STM_ASSERT_TRUE(make_old(top));
    STM_ASSERT_TRUE(dir_with_file(shut));
    STM_ASSERT_EQ(chmod(shut, 0), 0);
    g_swaps = 0;
    g_swap_tried = false;
    g_swap_name = "sub";
    g_swap_path = sub;
    g_swap_link = shut;
    g_swap_kind = SWAP_LINK;
    stm_test_rm_opening = swaps_before_open;
    int removed = stm_test_sweep_stale(root);
    stm_test_rm_opening = NULL;
    struct stat st;
    memset(&st, 0, sizeof st);
    int looked = stat(shut, &st);
    (void)chmod(shut, 0700);
    stm_test_info("removed %d, swaps %d, mode %o", removed, g_swaps,
                  (unsigned)(st.st_mode & 07777));
    STM_ASSERT_EQ(g_swaps, 1);
    STM_ASSERT_FALSE(gone(moved));
    STM_ASSERT_EQ(looked, 0);
    STM_ASSERT_EQ(st.st_mode & 07777, 0);
    STM_ASSERT_FALSE(gone(shut_file));
}

enum act { ACT_REPLACE, ACT_REMOVE, ACT_INO, ACT_DEV, ACT_AGE };

static const char *g_act_name;
static enum act g_act;
static int g_act_at;
static int g_act_looks;
static bool g_act_done;
static bool g_act_lock;
static bool g_act_held_first;
static const char *g_act_away;
static int g_act_lock_fd = -1;

/* Whether another open of the directory `name` in `dfd` holds its lock. */
static bool held_at(int dfd, const char *name)
{
    int fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    bool held = flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
    (void)close(fd);
    return held;
}

/* At the g_act_at-th look a removal takes at g_act_name (at every look if
 * g_act_at is 0), one change, which the look then finds:
 *   ACT_INO, ACT_DEV, ACT_AGE: the look says another inode, another
 *     device, or an hour old; nothing on disk changes;
 *   ACT_REMOVE: what is there (a directory holding f.bin) goes;
 *   ACT_REPLACE: what is there moves to "away-<name>" (in g_act_away, or
 *     beside it) and a file, or a directory holding planted.bin, is made
 *     at the name: held locked with g_act_lock, as its maker would, and
 *     only once the runner holds the old one's lock with g_act_held_first. */
static void acts_at_a_look(int dfd, const char *name, struct stat *st)
{
    if (strcmp(name, g_act_name) != 0) return;
    g_act_looks++;
    if (g_act_at != 0 && g_act_looks != g_act_at) return;
    char away[600], path[600];
    switch (g_act) {
    case ACT_INO:
        st->st_ino += 1;
        g_act_done = true;
        return;
    case ACT_DEV:
        st->st_dev += 1;
        g_act_done = true;
        return;
    case ACT_AGE:
        st->st_mtime = time(NULL) - 3600;
        g_act_done = true;
        return;
    case ACT_REMOVE:
        snprintf(path, sizeof path, "%s/f.bin", name);
        g_act_done = unlinkat(dfd, path, 0) == 0 &&
                     unlinkat(dfd, name, AT_REMOVEDIR) == 0;
        return;
    case ACT_REPLACE:
        break;
    }
    if (g_act_held_first && !held_at(dfd, name)) return;
    bool dir = S_ISDIR(st->st_mode);
    if (g_act_away)
        snprintf(away, sizeof away, "%s/away-%s", g_act_away, name);
    else
        snprintf(away, sizeof away, "away-%s", name);
    if (renameat(dfd, name, g_act_away ? AT_FDCWD : dfd, away) != 0) return;
    if (dir) {
        if (mkdirat(dfd, name, 0700) != 0) return;
        snprintf(path, sizeof path, "%s/planted.bin", name);
        int fd = openat(dfd, path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                        0600);
        if (fd < 0) return;
        (void)close(fd);
        if (g_act_lock) {
            g_act_lock_fd = openat(dfd, name, O_RDONLY | O_DIRECTORY |
                                              O_NOFOLLOW | O_CLOEXEC);
            if (g_act_lock_fd < 0 || flock(g_act_lock_fd, LOCK_EX | LOCK_NB) != 0)
                return;
        }
    } else {
        int fd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                        0600);
        if (fd < 0) return;
        (void)close(fd);
    }
    g_act_done = fstatat(dfd, name, st, AT_SYMLINK_NOFOLLOW) == 0;
}

/* A stale file and an unlocked test directory a minute old, which the
 * sweep removes (round 0), stay, as what is at their names, when the
 * file is replaced after the sweep judged it and before the removal's own
 * look (round 1), as is the test directory after the sweep locked it
 * (round 2); a test directory gone between the sweep's look and its open
 * (round 3) is not counted as removed. What the removal is handed is what
 * the sweep judged, device and all: a file the sweep's look saw on
 * another device stays (round 4). The sweep removes a test directory only
 * if the one it opened is the one it looked at (round 5), judged by the
 * age of the one it opened: a fresh one its look saw as an hour old stays
 * (round 6). */
STM_TEST(tharness_a_sweep_removes_only_what_it_judged) {
    static const struct {
        const char *name;
        enum act act;
        int at;
    } rounds[] = {
        { NULL, ACT_REPLACE, 0 },
        { "stm_v2_sweep_judged.bin", ACT_REPLACE, 2 },
        { "stm_t2147483646", ACT_REPLACE, 2 },
        { "stm_t2147483646", ACT_REMOVE, 1 },
        { "stm_v2_sweep_judged.bin", ACT_DEV, 1 },
        { "stm_t2147483646", ACT_INO, 1 },
        { "stm_t2147483646", ACT_AGE, 1 },
    };
    for (int round = 0; round < 7; round++) {
        char root[512], file[600], holder[600], planted[700];
        snprintf(root, sizeof root, "%s/r%d", stm_test_dir(), round);
        snprintf(file, sizeof file, "%s/stm_v2_sweep_judged.bin", root);
        snprintf(holder, sizeof holder, "%s/stm_t2147483646", root);
        snprintf(planted, sizeof planted, "%s/planted.bin", holder);
        STM_ASSERT_EQ(mkdir(root, 0700), 0);
        STM_ASSERT_TRUE(put_file(file));
        STM_ASSERT_TRUE(make_old(file));
        STM_ASSERT_TRUE(dir_with_file(holder));
        if (round != 6) STM_ASSERT_TRUE(make_aged(holder, 120));
        g_act_name = rounds[round].name;
        g_act = rounds[round].act;
        g_act_at = rounds[round].at;
        g_act_looks = 0;
        g_act_done = false;
        g_act_lock = false;
        g_act_held_first = false;
        g_act_away = NULL;
        stm_test_rm_looked = g_act_name ? acts_at_a_look : NULL;
        int removed = stm_test_sweep_stale(root);
        int stuck = stm_test_sweep_stuck();
        stm_test_rm_looked = NULL;
        stm_test_info("round %d: removed %d, stuck %d, acted %d", round,
                      removed, stuck, g_act_done);
        bool file_stays = round == 1 || round == 4;
        bool holder_stays = round == 2 || round == 5 || round == 6;
        STM_ASSERT_EQ(round > 0, g_act_done);
        STM_ASSERT_EQ(removed, round == 0 ? 2 : 1);
        STM_ASSERT_EQ(stuck, round == 1 || round == 2 || round == 4 ? 1 : 0);
        STM_ASSERT_EQ(gone(file), !file_stays);
        STM_ASSERT_EQ(gone(holder), !holder_stays);
        STM_ASSERT_EQ(gone(planted), round != 2);
    }
}


/* Whether the test's holder is locked and its own directory is not. */
static bool holder_locked_dir_free(void)
{
    char top[256];
    top_of(stm_test_dir(), top, sizeof top);
    return top[0] && held_by_another(top) && !held_by_another(stm_test_dir());
}

/* Notes "1" if holder_locked_dir_free(), else "0". */
static void notes_whether_locked(void)
{
    FILE *n = fopen(g_note, "w");
    if (!n) return;
    (void)fputs(holder_locked_dir_free() ? "1" : "0", n);
    (void)fclose(n);
}

/* While a test runs, its holder is locked, so no sweep takes it, in
 * whichever way it is run -- and the directory the test is given is not,
 * so a lock the test takes there (listen.c's turn) is its own. */
STM_TEST(tharness_a_tests_directory_is_locked_while_it_runs) {
    STM_ASSERT_TRUE(holder_locked_dir_free());
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    for (int isolated = 0; isolated < 2; isolated++) {
        (void)unlink(g_note);
        STM_ASSERT_EQ(nested(notes_whether_locked, isolated != 0), 0);
        char got[8];
        noted_dir(got, sizeof got);
        stm_test_info("isolated %d: locked %s", isolated, got);
        STM_ASSERT_EQ(strcmp(got, "1"), 0);
    }
}

/* Notes "E <dir>" if its directory is empty, "N <dir>" if not. */
static void notes_its_dir_and_whether_empty(void)
{
    DIR *d = opendir(stm_test_dir());
    bool empty = d != NULL;
    for (struct dirent *de; d && (de = readdir(d)) != NULL; )
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
            empty = false;
    if (d) closedir(d);
    FILE *n = fopen(g_note, "w");
    if (!n) return;
    fprintf(n, "%c %s", empty ? 'E' : 'N', stm_test_dir());
    (void)fclose(n);
}

static void notes_its_dir(void)
{
    FILE *n = fopen(g_note, "w");
    if (!n) return;
    (void)fputs(stm_test_dir(), n);
    (void)fclose(n);
}

/* Whether no stm_aside_<pid>_<n>_* stands for the holder `top`
 * (".../stm_t<pid>_<n>"). */
static bool no_aside_of(const char *top)
{
    const char *base = strrchr(top, '/');
    if (!base || strncmp(base + 1, "stm_t", 5) != 0) return false;
    for (int k = 0; k < 8; k++) {
        char aside[400];
        snprintf(aside, sizeof aside, "%.*s/stm_aside_%s_%d",
                 (int)(base - top), top, base + 6, k);
        if (!gone(aside)) return false;
    }
    return true;
}

/* In a child: the name the next test run in place gets, learnt by running
 * one first ("..._<k>" -> "..._<k+1>"). */
static bool next_in_place_dir(char *out, size_t cap)
{
    (void)unlink(g_note);
    if (stm_test_run_one(&(stm_test_entry){ .t_label = "probe",
                                            .t_func = notes_its_dir }) != 0)
        return false;
    char noted[256], dir[256];
    noted_dir(noted, sizeof noted);
    top_of(noted, dir, sizeof dir);
    char *us = strrchr(dir, '_');
    if (!us) return false;
    long k = strtol(us + 1, NULL, 10);
    *us = '\0';
    int w = snprintf(out, cap, "%s_%ld", dir, k + 1);
    return w > 0 && (size_t)w < cap;
}

/* A leftover at a test directory's name (a dead process of the same pid,
 * whose test crashed in a chmod window, itself left 0000) is cleared, and
 * the test runs in an empty directory; one a live process holds locked
 * (another pid namespace sharing /tmp) is left whole and the test fails
 * instead; one locked for a moment (a sweep removing it) is waited on. */
STM_TEST(tharness_a_leftover_at_the_name_is_cleared_unless_in_use) {
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    for (int in_use = 0; in_use < 3; in_use++) {
        fflush(stderr);
        pid_t pid = fork();
        if (pid == 0) {
            if (!freopen("/dev/null", "w", stderr)) _exit(2);
            char next[256], mark[300];
            if (!next_in_place_dir(next, sizeof next)) _exit(3);
            snprintf(mark, sizeof mark, "%s/f.bin", next);
            if (!dir_with_file(next) || !locked_subdirs(next)) _exit(4);
            int hold = -1;
            pid_t briefly = -1;
            if (in_use == 0 && chmod(next, 0) != 0) _exit(5);
            if (in_use == 1) {
                hold = open(next, O_RDONLY | O_DIRECTORY);
                if (hold < 0 || flock(hold, LOCK_EX | LOCK_NB) != 0) _exit(5);
            }
            if (in_use == 2) {
                int ready[2];
                if (pipe(ready) != 0) _exit(6);
                briefly = fork();
                if (briefly == 0) {
                    int h = open(next, O_RDONLY | O_DIRECTORY);
                    if (h < 0 || flock(h, LOCK_EX | LOCK_NB) != 0) _exit(1);
                    ssize_t wr = write(ready[1], "x", 1);
                    (void)wr;
                    (void)usleep(300 * 1000);
                    _exit(0);
                }
                char c;
                if (briefly < 0 || read(ready[0], &c, 1) != 1) _exit(7);
            }
            (void)unlink(g_note);
            int failed = stm_test_run_one(&(stm_test_entry){
                .t_label = "after", .t_func = notes_its_dir_and_whether_empty });
            char got[300];
            noted_dir(got, sizeof got);
            if (briefly > 0) (void)waitpid(briefly, NULL, 0);
            if (in_use != 1) {
                char want[300];
                snprintf(want, sizeof want, "%s/w", next);
                if (failed) _exit(10);
                if (got[0] != 'E' || strcmp(got + 2, want) != 0) _exit(11);
                if (!gone(next)) _exit(12);
                /* Cleared, not set aside. */
                if (!no_aside_of(next)) _exit(13);
                _exit(0);
            }
            if (!failed) _exit(20);
            if (got[0] != '\0') _exit(21);
            if (gone(mark)) _exit(22);
            close(hold);
            /* The leftover is this test's own making: it removes it. */
            static const char *const sub[] = { "ro", "none" };
            for (size_t i = 0; i < 2; i++) {
                char d[300], f[320];
                snprintf(d, sizeof d, "%s/%s", next, sub[i]);
                snprintf(f, sizeof f, "%s/f.bin", d);
                if (chmod(d, 0700) != 0 || unlink(f) != 0 || rmdir(d) != 0)
                    _exit(23);
            }
            if (unlink(mark) != 0 || rmdir(next) != 0) _exit(24);
            _exit(0);
        }
        int st = 0;
        STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
        STM_ASSERT_TRUE(WIFEXITED(st));
        stm_test_info("in use %d: child status %d", in_use, WEXITSTATUS(st));
        STM_ASSERT_EQ(WEXITSTATUS(st), 0);
    }
}

/* A run sweeps the root before its first test: an unlocked test directory
 * left there by a run that died is gone once a run starts, even one that
 * then runs nothing. */
STM_TEST(tharness_a_run_sweeps_before_its_first_test) {
    char own[256];
    top_of(stm_test_dir(), own, sizeof own);
    const char *slash = strrchr(own, '/');
    STM_ASSERT(slash != NULL);
    char planted[512];
    snprintf(planted, sizeof planted, "%.*s/stm_t%ld_99999",
             (int)(slash - own), own, (long)getpid());
    STM_ASSERT_TRUE(dir_with_file(planted));
    STM_ASSERT_TRUE(make_aged(planted, 120));
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(2);
        (void)setenv("STM_TEST_ONLY", "no_test_has_this_name", 1);
        _exit(RESULT_BASE + stm_test_run_all("swept"));
    }
    int st = 0;
    STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
    STM_ASSERT_TRUE(WIFEXITED(st));
    bool swept = gone(planted);
    if (!swept) {
        char f[600];
        snprintf(f, sizeof f, "%s/f.bin", planted);
        (void)unlink(f);
        (void)rmdir(planted);
    }
    STM_ASSERT_TRUE(swept);
}

/* Takes its holder's name for a directory of its own making: the runner,
 * which removes the holder its child made, must leave this one. */
static void replaces_its_holder(void)
{
    char top[256], moved[300], mark[300];
    top_of(stm_test_dir(), top, sizeof top);
    snprintf(moved, sizeof moved, "%s.moved", top);
    snprintf(mark, sizeof mark, "%s/mark", top);
    if (!top[0] || rename(top, moved) != 0 || mkdir(top, 0700) != 0 ||
        !put_file(mark))
        return;
    FILE *n = fopen(g_note, "w");
    if (!n) return;
    (void)fputs(top, n);
    (void)fclose(n);
}

/* After a test the runner removes the holder the test's process made and
 * nothing else at that name (another pid namespace's live directory), in
 * either mode. */
STM_TEST(tharness_the_runner_removes_only_the_holder_its_child_made) {
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    for (int isolated = 0; isolated < 2; isolated++) {
        (void)unlink(g_note);
        STM_ASSERT_EQ(nested(replaces_its_holder, isolated != 0), 0);
        char top[256], moved[300], mark[300], moved_w[320];
        noted_dir(top, sizeof top);
        STM_ASSERT(top[0] != '\0');
        snprintf(moved, sizeof moved, "%s.moved", top);
        snprintf(mark, sizeof mark, "%s/mark", top);
        snprintf(moved_w, sizeof moved_w, "%s/w", moved);
        bool kept = !gone(mark);
        (void)unlink(mark);
        (void)rmdir(top);
        (void)rmdir(moved_w);
        (void)rmdir(moved);
        stm_test_info("isolated %d: kept %d", isolated, kept);
        STM_ASSERT_TRUE(kept);
        STM_ASSERT(gone(moved));
    }
}

static int g_hook_calls;

/* As a sweep that judged the holder stale before its maker locked it, and
 * then a maker that made a directory at the name: the holder goes, and an
 * unlocked directory with a file in it stands in its place. */
static void replaces_before_lock(const char *top)
{
    if (g_hook_calls++ != 0) return;
    char mark[300];
    snprintf(mark, sizeof mark, "%s/stranger", top);
    if (rmdir(top) == 0 && mkdir(top, 0700) == 0) (void)put_file(mark);
}

/* A holder removed between its making and its lock, a directory made at
 * its name meanwhile: the test's directory is made again and locked by
 * the test, in either mode. */
STM_TEST(tharness_a_holder_replaced_before_its_lock_is_made_again) {
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    for (int isolated = 0; isolated < 2; isolated++) {
        (void)unlink(g_note);
        g_hook_calls = 0;
        stm_test_dir_lock_hook = replaces_before_lock;
        int verdict = nested(notes_whether_locked, isolated != 0);
        stm_test_dir_lock_hook = NULL;
        char got[8];
        noted_dir(got, sizeof got);
        stm_test_info("isolated %d: verdict %d, locked %s", isolated, verdict,
                      got);
        STM_ASSERT_EQ(verdict, 0);
        STM_ASSERT_EQ(strcmp(got, "1"), 0);
    }
    /* After a leftover at the name was cleared: the clearing is not
     * counted against the makings. */
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(2);
        char next[256];
        if (!next_in_place_dir(next, sizeof next) || mkdir(next, 0700) != 0)
            _exit(3);
        g_hook_calls = 0;
        stm_test_dir_lock_hook = replaces_before_lock;
        (void)unlink(g_note);
        int failed = stm_test_run_one(&(stm_test_entry){
            .t_label = "after", .t_func = notes_whether_locked });
        stm_test_dir_lock_hook = NULL;
        char got[8];
        noted_dir(got, sizeof got);
        _exit(failed ? 10 : strcmp(got, "1") != 0 ? 11 : 0);
    }
    int st = 0;
    STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
    STM_ASSERT_TRUE(WIFEXITED(st));
    stm_test_info("after a leftover: child status %d", WEXITSTATUS(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), 0);
}

/* A file, a link to a file or to a directory, or a FIFO at a test
 * directory's name (never a holder, so never in use) is removed -- the
 * link, not what it leads to; the FIFO without waiting for a writer --
 * and the test runs. */
STM_TEST(tharness_a_file_or_link_at_the_name_goes) {
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    char target[300], target_dir[300], target_mark[320];
    snprintf(target, sizeof target, "%s/target.bin", stm_test_dir());
    snprintf(target_dir, sizeof target_dir, "%s/target", stm_test_dir());
    snprintf(target_mark, sizeof target_mark, "%s/f.bin", target_dir);
    STM_ASSERT_TRUE(put_file(target));
    STM_ASSERT_TRUE(dir_with_file(target_dir));
    for (int kind = 0; kind < 4; kind++) {
        fflush(stderr);
        pid_t pid = fork();
        if (pid == 0) {
            if (!freopen("/dev/null", "w", stderr)) _exit(2);
            char next[256], want[300], got[300];
            if (!next_in_place_dir(next, sizeof next)) _exit(3);
            bool made = kind == 0 ? put_file(next)
                      : kind == 1 ? symlink(target, next) == 0
                      : kind == 2 ? symlink(target_dir, next) == 0
                      : mkfifo(next, 0600) == 0;
            if (!made) _exit(4);
            (void)alarm(30);
            (void)unlink(g_note);
            int failed = stm_test_run_one(&(stm_test_entry){
                .t_label = "after", .t_func = notes_its_dir_and_whether_empty });
            noted_dir(got, sizeof got);
            snprintf(want, sizeof want, "%s/w", next);
            int rc = failed ? 10
                   : got[0] != 'E' || strcmp(got + 2, want) != 0 ? 11
                   : !gone(next) ? 12 : 0;
            (void)unlink(next);
            _exit(rc);
        }
        int st = 0;
        STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
        STM_ASSERT_TRUE(WIFEXITED(st));
        stm_test_info("kind %d: child status %d", kind, WEXITSTATUS(st));
        STM_ASSERT_EQ(WEXITSTATUS(st), 0);
        STM_ASSERT_FALSE(gone(target));
        STM_ASSERT_FALSE(gone(target_mark));
    }
}

static void does_nothing(void) {}

/* A test run in place from a child whose report goes nowhere, with
 * acts_at_a_look (`act` at look `at`) set on the name its directory
 * takes, where a file, or a directory holding f.bin, is first; what a
 * replacement moves away goes into this test's directory. 1 if the test
 * failed, 0 if it ran, else what went wrong in the child; and whether
 * what the leftover's removal must leave (the file at the name, or
 * planted.bin) stayed. */
static int leftover_leg(bool dir, enum act act, int at, bool *stayed)
{
    char flag[300], away_dir[256];
    snprintf(flag, sizeof flag, "%s/stayed", stm_test_dir());
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    snprintf(away_dir, sizeof away_dir, "%s", stm_test_dir());
    (void)unlink(flag);
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(2);
        char next[256], kept[300];
        if (!next_in_place_dir(next, sizeof next)) _exit(3);
        if (dir ? !dir_with_file(next) : !put_file(next)) _exit(4);
        if (dir)
            snprintf(kept, sizeof kept, "%s/planted.bin", next);
        else
            snprintf(kept, sizeof kept, "%s", next);
        g_act_name = strrchr(next, '/') + 1;
        g_act = act;
        g_act_at = at;
        g_act_looks = 0;
        g_act_done = false;
        g_act_lock = dir;
        g_act_held_first = dir;
        g_act_away = away_dir;
        g_act_lock_fd = -1;
        stm_test_rm_looked = acts_at_a_look;
        int failed = stm_test_run_one(&(stm_test_entry){
            .t_label = "after", .t_func = does_nothing });
        stm_test_rm_looked = NULL;
        if (!gone(kept)) (void)put_file(flag);
        if (g_act_lock_fd >= 0) (void)close(g_act_lock_fd);
        (void)unlink(kept);
        if (dir) (void)rmdir(next);
        _exit(!g_act_done ? 5 : failed ? 1 : 0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    *stayed = !gone(flag);
    return WEXITSTATUS(st);
}

/* A leftover at a test directory's name replaced before the removal's
 * own look -- a file (leg 0), or a directory, once the runner holds its
 * lock (leg 1) -- stays as what replaced it, and the test fails (the file
 * will not go; the directory is in use by whoever holds it). A file the
 * looks see on another device (leg 2) stays: the removal is handed the
 * root's device, not the file's. */
STM_TEST(tharness_a_leftover_replaced_before_its_removal_stays) {
    static const struct {
        bool dir;
        enum act act;
        int at;
    } legs[] = {
        { false, ACT_REPLACE, 2 },
        { true, ACT_REPLACE, 1 },
        { false, ACT_DEV, 0 },
    };
    for (int leg = 0; leg < 3; leg++) {
        bool stayed = false;
        int verdict = leftover_leg(legs[leg].dir, legs[leg].act, legs[leg].at,
                                   &stayed);
        stm_test_info("leg %d: verdict %d, stayed %d", leg, verdict, stayed);
        STM_ASSERT_EQ(verdict, 1);
        STM_ASSERT_TRUE(stayed);
    }
}

/* A directory at a test directory's name that will not open (here no
 * descriptor is left for it) is neither removed nor moved aside: the test
 * fails, and the directory stays. */
STM_TEST(tharness_a_leftover_that_will_not_open_fails_the_test) {
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(2);
        char next[256], mark[300], aside[400], aside_mark[420];
        if (!next_in_place_dir(next, sizeof next)) _exit(3);
        snprintf(mark, sizeof mark, "%s/f.bin", next);
        const char *base = strrchr(next, '/');
        snprintf(aside, sizeof aside, "%.*s/stm_aside_%s_0",
                 (int)(base - next), next, base + 6);
        snprintf(aside_mark, sizeof aside_mark, "%s/f.bin", aside);
        if (!dir_with_file(next)) _exit(4);
        /* One descriptor free: the runner's open of the root takes it, and
         * the leftover's open finds none. */
        int first = -1, second = -1;
        for (int fd = 0; fd < 4096 && second < 0; fd++) {
            if (fcntl(fd, F_GETFD) >= 0 || errno != EBADF) continue;
            if (first < 0) first = fd;
            else second = fd;
        }
        struct rlimit was, cut;
        if (second < 0 || getrlimit(RLIMIT_NOFILE, &was) != 0) _exit(5);
        cut = was;
        cut.rlim_cur = (rlim_t)second;
        if (setrlimit(RLIMIT_NOFILE, &cut) != 0) _exit(6);
        int failed = stm_test_run_one(&(stm_test_entry){
            .t_label = "after", .t_func = notes_its_dir });
        (void)setrlimit(RLIMIT_NOFILE, &was);
        int rc = !failed ? 10 : gone(mark) ? 11 : !no_aside_of(next) ? 12 : 0;
        /* The leftover is this test's own making: it removes it. */
        (void)unlink(mark);
        (void)rmdir(next);
        (void)unlink(aside_mark);
        (void)rmdir(aside);
        _exit(rc);
    }
    int st = 0;
    STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
    STM_ASSERT_TRUE(WIFEXITED(st));
    stm_test_info("child status %d", WEXITSTATUS(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), 0);
}

/* A leftover the runner cannot remove (deeper than its walk goes) is set
 * aside, and the test given that name runs anyway. */
STM_TEST(tharness_a_leftover_that_will_not_go_is_set_aside) {
    snprintf(g_note, sizeof g_note, "%s/note", stm_test_dir());
    fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stderr)) _exit(2);
        char next[256], p[1024], aside[400];
        if (!next_in_place_dir(next, sizeof next)) _exit(3);
        for (int i = 0; i <= DEEP_LEVELS; i++) {
            deep_path(p, sizeof p, next, i);
            if (mkdir(p, 0700) != 0) _exit(4);
        }
        (void)unlink(g_note);
        int failed = stm_test_run_one(&(stm_test_entry){
            .t_label = "after", .t_func = notes_its_dir_and_whether_empty });
        char got[300];
        noted_dir(got, sizeof got);
        const char *base = strrchr(next, '/');
        snprintf(aside, sizeof aside, "%.*s/stm_aside_%s_0",
                 (int)(base - next), next, base + 6);
        int rc = failed ? 10 : got[0] != 'E' ? 11 : gone(aside) ? 12 : 0;
        /* The leftover is this test's own making: it removes it. */
        for (int i = DEEP_LEVELS; i >= 0; i--) {
            deep_path(p, sizeof p, gone(aside) ? next : aside, i);
            (void)rmdir(p);
        }
        _exit(rc);
    }
    int st = 0;
    STM_ASSERT_EQ(waitpid(pid, &st, 0), pid);
    STM_ASSERT_TRUE(WIFEXITED(st));
    stm_test_info("child status %d", WEXITSTATUS(st));
    STM_ASSERT_EQ(WEXITSTATUS(st), 0);
}

static void asks_for_b(void) { (void)stm_test_path("b"); }

/* Paths the outer test asked for, before and after a test run in place
 * from within it that asks for paths of its own: asked again in another
 * order, each is the same storage naming the same path, and a name only
 * the inner test asked for is the outer test's own. */
static void keeps_a_across_a_nested_run(void)
{
    const char *a = stm_test_path("a");
    const char *x = stm_test_path("x");
    char before[400];
    snprintf(before, sizeof before, "%s", a ? a : "");
    STM_ASSERT_EQ(stm_test_run_one(&(stm_test_entry){
        .t_label = "inner", .t_func = asks_for_b }), 0);
    STM_ASSERT(stm_test_path("x") == x);
    STM_ASSERT(a != NULL && strcmp(a, before) == 0);
    STM_ASSERT(stm_test_path("a") == a);
    const char *b = stm_test_path("b");
    const char *dir = stm_test_dir();
    size_t n = strlen(dir);
    STM_ASSERT(b != NULL && strncmp(b, dir, n) == 0 && strcmp(b + n, "/b") == 0);
}

/* stm_test_path's storage holds until the test ends, a test run in place
 * from within it included. */
STM_TEST(tharness_an_outer_tests_paths_hold_across_a_nested_run) {
    STM_ASSERT_EQ(nested(keeps_a_across_a_nested_run, false), 0);
}

STM_TEST_MAIN("tharness")
