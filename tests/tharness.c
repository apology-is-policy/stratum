/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "tharness.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#endif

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

/* How long a test's own threads may take to end once it returns: a
 * detached thread told to stop may still be on its way out. */
enum { THREADS_GRACE_MS = 2000 };

static double ms_since(const struct timespec *t0)
{
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (double)(t1.tv_sec - t0->tv_sec) * 1000.0
         + (double)(t1.tv_nsec - t0->tv_nsec) / 1e6;
}

static void nap_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

/* The threads this process runs; -1 where it cannot count them. */
static int thread_count(void)
{
#if defined(__APPLE__)
    thread_act_array_t list;
    mach_msg_type_number_t n = 0;
    if (task_threads(mach_task_self(), &list, &n) != KERN_SUCCESS) return -1;
    for (mach_msg_type_number_t i = 0; i < n; i++)
        (void)mach_port_deallocate(mach_task_self(), list[i]);
    (void)vm_deallocate(mach_task_self(), (vm_address_t)list,
                        n * sizeof list[0]);
    return (int)n;
#elif defined(__linux__)
    DIR *d = opendir("/proc/self/task");
    if (!d) return -1;
    int n = 0;
    for (struct dirent *de; (de = readdir(d)) != NULL; )
        if (de->d_name[0] != '.') n++;
    closedir(d);
    return n;
#else
    return -1;
#endif
}

static pthread_mutex_t g_warm = PTHREAD_MUTEX_INITIALIZER;

static void *warm(void *arg)
{
    pthread_mutex_lock(&g_warm);
    pthread_mutex_unlock(&g_warm);
    return arg;
}

/* The count before a test. A sanitizer runtime may start a thread of its
 * own at a process's first pthread_create and keep it (ThreadSanitizer's
 * background thread), so one thread is made first and the process is
 * counted while it is held alive; once joined, the baseline is that count
 * less one, taken when the joined thread has left the process's list (a
 * join returns before it does). -1 when the process cannot be counted. */
static int threads_before(void)
{
    pthread_t t;
    pthread_mutex_lock(&g_warm);
    if (pthread_create(&t, NULL, warm, NULL) != 0) {
        pthread_mutex_unlock(&g_warm);
        return thread_count();
    }
    int with = thread_count();
    pthread_mutex_unlock(&g_warm);
    (void)pthread_join(t, NULL);
    if (with < 0) return -1;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        int now = thread_count();
        if (now < 0) return -1;
        /* Past a second something else started a thread: count it in
         * rather than fail every test for it. */
        if (now <= with - 1 || ms_since(&t0) >= 1000.0) return now;
        nap_ms(1);
    }
}

/* How many threads the test left running once THREADS_GRACE_MS passed
 * (0 when it cannot count them): one still running could fail an
 * assertion after the verdict, or hold a fixture open. */
static int threads_left(int before)
{
    if (before < 0) return 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        int now = thread_count();
        if (now < 0) {
            stm_test_info("the runner could not count this process's "
                          "threads after the test: not checked");
            return 0;
        }
        if (now <= before) return 0;
        if (ms_since(&t0) >= (double)THREADS_GRACE_MS) return now - before;
        nap_ms(5);
    }
}

int stm_test_run_isolated(const stm_test_entry *e)
{
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    /* The child writes one byte once the test has returned: a child that
     * ends inside the test (an exit(0) after a failed assertion) never
     * writes it. */
    int done[2];
    if (pipe(done) != 0) {
        fprintf(stderr, "FAIL  %s (pipe: %s)\n", e->t_label, strerror(errno));
        return 1;
    }
    (void)fcntl(done[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(done[1], F_SETFD, FD_CLOEXEC);
    /* Unflushed output would be written twice, once by each process. */
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL  %s (fork: %s)\n", e->t_label, strerror(errno));
        close(done[0]);
        close(done[1]);
        return 1;
    }
    if (pid == 0) {
        close(done[0]);
        double p_fork = ms_since(&t0);
        int threads = threads_before();
        double p_before = ms_since(&t0);
        unsigned before = atomic_load(&g_failures);
        fprintf(stderr, "RUN   %s\n", e->t_label);
        if (threads < 0)
            stm_test_info("the runner could not count this process's "
                          "threads: threads left running are not checked");
        e->t_func();
        double p_body = ms_since(&t0);
        int left = threads_left(threads);
        if (getenv("STM_TEST_TIMING"))
            fprintf(stderr, "TIME %s fork=%.2f before=%.2f body=%.2f left=%.2f\n",
                    e->t_label, p_fork, p_before - p_fork, p_body - p_before,
                    ms_since(&t0) - p_body);
        if (left > 0)
            stm_test_fail(__FILE__, __LINE__, "the test returned with %d "
                          "thread%s of its own still running after %d ms",
                          left, left == 1 ? "" : "s", (int)THREADS_GRACE_MS);
        int rc = atomic_load(&g_failures) != before ? CHILD_ASSERTS_FAILED : 0;
        char returned = 'R';
        ssize_t wr = write(done[1], &returned, 1);
        (void)wr;
        /* exit, not _exit: the leak check and the coverage counts run at
         * exit, and run for this test alone. */
        exit(rc);
    }
    close(done[1]);
    int st = 0;
    pid_t w;
    while ((w = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
    double ms = ms_since(&t0);
    if (getenv("STM_TEST_TIMING"))
        fprintf(stderr, "TOTAL %s %.2f\n", e->t_label, ms);
    if (w != pid) {
        fprintf(stderr, "FAIL  %s (%.1f ms; waitpid: %s)\n", e->t_label, ms,
                strerror(errno));
        close(done[0]);
        return 1;
    }
    /* After the child is gone: its byte is in the pipe or never will be
     * (a process the test started may still hold the write end). */
    char got = 0;
    (void)fcntl(done[0], F_SETFL, O_NONBLOCK);
    bool returned = read(done[0], &got, 1) == 1 && got == 'R';
    close(done[0]);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0 && returned) {
        fprintf(stderr, "ok    %s (%.1f ms)\n", e->t_label, ms);
        return 0;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        fprintf(stderr, "FAIL  %s (%.1f ms; exit 0 before the test returned)\n",
                e->t_label, ms);
    else if (WIFEXITED(st) && WEXITSTATUS(st) == CHILD_ASSERTS_FAILED)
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
    /* Inherited ignored, children would be reaped unseen and every test
     * would fail on its waitpid. */
    (void)signal(SIGCHLD, SIG_DFL);
    /* Before anything uses stdout: a test's printf reaches the log line by
     * line, so a child that dies by a signal keeps what it printed. */
    (void)setvbuf(stdout, NULL, _IOLBF, 0);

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
