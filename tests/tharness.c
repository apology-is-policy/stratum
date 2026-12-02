/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "tharness.h"

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static stm_test_entry *g_head;
/* Process-wide, so a failure on a test's helper thread fails the test. */
static atomic_uint g_failures;

void stm_test_register(stm_test_entry *e)
{
    /* Prepend; order of construction across TUs is not guaranteed but all
     * tests run regardless. */
    e->t_next = g_head;
    g_head = e;
}

__attribute__((format(printf, 3, 4)))
void stm_test_fail(const char *file, int line, const char *fmt, ...)
{
    atomic_fetch_add(&g_failures, 1u);
    fprintf(stderr, "  FAIL %s:%d: ", file, line);
    va_list ap; va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

__attribute__((format(printf, 1, 2)))
void stm_test_info(const char *fmt, ...)
{
    fprintf(stderr, "  info: ");
    va_list ap; va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

int stm_test_run_one(const stm_test_entry *e)
{
    unsigned before = atomic_load(&g_failures);
    fprintf(stderr, "RUN   %s\n", e->t_label);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    e->t_func();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0
              + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
    if (atomic_load(&g_failures) != before) {
        fprintf(stderr, "FAIL  %s (%.1f ms)\n", e->t_label, ms);
        return 1;
    }
    fprintf(stderr, "ok    %s (%.1f ms)\n", e->t_label, ms);
    return 0;
}

/* A child's exit status for a test whose assertions failed: not 1, which
 * is AddressSanitizer's own, so the verdict tells them apart. */
enum { CHILD_ASSERTS_FAILED = 3 };

static double ms_since(const struct timespec *t0)
{
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (double)(t1.tv_sec - t0->tv_sec) * 1000.0
         + (double)(t1.tv_nsec - t0->tv_nsec) / 1e6;
}

int stm_test_run_isolated(const stm_test_entry *e)
{
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    /* Unflushed output would be written twice, once by each process. */
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL  %s (fork: %s)\n", e->t_label, strerror(errno));
        return 1;
    }
    if (pid == 0) {
        unsigned before = atomic_load(&g_failures);
        fprintf(stderr, "RUN   %s\n", e->t_label);
        e->t_func();
        int rc = atomic_load(&g_failures) != before ? CHILD_ASSERTS_FAILED : 0;
        /* exit, not _exit: the leak check and the coverage counts run at
         * exit, and run for this test alone. */
        exit(rc);
    }
    int st = 0;
    pid_t w;
    while ((w = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
    double ms = ms_since(&t0);
    if (w != pid) {
        fprintf(stderr, "FAIL  %s (%.1f ms; waitpid: %s)\n", e->t_label, ms,
                strerror(errno));
        return 1;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        fprintf(stderr, "ok    %s (%.1f ms)\n", e->t_label, ms);
        return 0;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == CHILD_ASSERTS_FAILED)
        fprintf(stderr, "FAIL  %s (%.1f ms)\n", e->t_label, ms);
    else if (WIFEXITED(st))
        fprintf(stderr, "FAIL  %s (%.1f ms; exit %d: the test or a sanitizer "
                "ended it, see above)\n", e->t_label, ms, WEXITSTATUS(st));
    else if (WIFSIGNALED(st))
        fprintf(stderr, "FAIL  %s (%.1f ms; killed by signal %d, %s)\n",
                e->t_label, ms, WTERMSIG(st), strsignal(WTERMSIG(st)));
    else
        fprintf(stderr, "FAIL  %s (%.1f ms; status %#x)\n", e->t_label, ms, st);
    return 1;
}

int stm_test_run_all(const char *suite_name)
{
    /* A socket test whose server died must fail on its write's EPIPE and
     * report, not be killed by SIGPIPE with every later test unreported. */
    (void)signal(SIGPIPE, SIG_IGN);

    /* Reverse list to restore declaration order. */
    stm_test_entry *list = NULL;
    for (stm_test_entry *e = g_head; e; ) {
        stm_test_entry *next = e->t_next;
        e->t_next = list;
        list = e;
        e = next;
    }

    /* One test by name. A name that matches nothing fails, so a typo cannot pass. */
    const char *only = getenv("STM_TEST_ONLY");
    const char *nofork = getenv("STM_TEST_NOFORK");
    bool isolate = !(nofork && strcmp(nofork, "1") == 0);
    int npass = 0, nfail = 0;
    fprintf(stderr, "== %s ==\n", suite_name);
    for (stm_test_entry *e = list; e; e = e->t_next) {
        if (only && strcmp(only, e->t_label) != 0) continue;
        if (isolate ? stm_test_run_isolated(e) : stm_test_run_one(e)) nfail++;
        else npass++;
    }
    fprintf(stderr, "-- %d passed, %d failed\n", npass, nfail);
    if (only && npass + nfail == 0) {
        fprintf(stderr, "no test in %s is named %s\n", suite_name, only);
        return 1;
    }
    return nfail == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------------- */
/* splitmix64 PRNG — deterministic, no state outside the thread.              */
/* ------------------------------------------------------------------------- */

static _Thread_local uint64_t g_prop_state = 0x9E3779B97F4A7C15ull;

void stm_prop_seed(uint64_t seed) { g_prop_state = seed; }

uint64_t stm_prop_rand(void)
{
    uint64_t z = (g_prop_state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

void stm_prop_fill(void *buf, size_t n)
{
    uint8_t *p = buf;
    while (n >= 8) {
        uint64_t v = stm_prop_rand();
        memcpy(p, &v, 8);
        p += 8; n -= 8;
    }
    if (n) {
        uint64_t v = stm_prop_rand();
        memcpy(p, &v, n);
    }
}

uint32_t stm_prop_rand_u32_below(uint32_t bound)
{
    if (bound == 0) return 0;
    return (uint32_t)(stm_prop_rand() % bound);
}
