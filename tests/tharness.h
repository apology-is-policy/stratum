/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_testlib — minimal unit-test harness.
 *
 * Usage:
 *     STM_TEST(addition) {
 *         STM_ASSERT_EQ(2 + 2, 4);
 *     }
 *
 *     STM_TEST_MAIN("suite name")
 *
 * Conventions:
 *   - Each STM_TEST(name) registers a test function.
 *   - STM_ASSERT_* macros log and mark current test as failed, from any
 *     thread: a helper thread's failure fails the test it runs in.
 *   - The first failed assertion, on any thread and in any process the
 *     test forked, ends that process and fails the test. In process
 *     (STM_TEST_NOFORK=1) the test goes on and the failures are counted,
 *     a forked process's too. A forked process that returns from the test
 *     function fails the test.
 *   - Each test runs in a child process of its own, so a test that crashes
 *     (a pointer asserted, then used) fails by name and the rest still run,
 *     and a sanitizer's exit report names the test it came from.
 *     STM_TEST_NOFORK=1 runs them in this process (a debugger).
 *   - So a test starts from the state before any test ran, never from what
 *     an earlier one left (a path, a fixture), and it closes what it opens:
 *     a fixture left in a global is still reachable when its child exits,
 *     so the leak check no longer finds it the way a later test's
 *     overwrite used to expose it (CI runs one sanitizer job in process,
 *     STM_TEST_NOFORK=1, for that).
 *   - A test's threads end before it returns: one still running two
 *     seconds later fails the test, as does a child that exits 0 before
 *     the test returned.
 *   - A test leads a process group. What is left of the group when the
 *     test ends, or when the runner does (killed, interrupted), is killed;
 *     a process the test puts in another group (setsid) is not, and the
 *     test must end it.
 *   - Exit status: 0 if all pass, 1 otherwise.
 */
#ifndef STRATUM_V2_TEST_HARNESS_H
#define STRATUM_V2_TEST_HARNESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*stm_test_fn)(void);

/* Field names are intentionally unusual to avoid clashing with the test name
 * argument passed through STM_TEST(name) via the preprocessor — `name` as a
 * field designator would otherwise be token-substituted. */
typedef struct stm_test_entry {
    const char            *t_label;
    stm_test_fn            t_func;
    struct stm_test_entry *t_next;
} stm_test_entry;

/* Registration via constructor attribute. */
void stm_test_register(stm_test_entry *e);

/* Assertion counters — per-test + suite totals. */
void stm_test_fail  (const char *file, int line, const char *fmt, ...);
void stm_test_info  (const char *fmt, ...);

/* A turn's pause for a thread that reads in a loop what another writes now and
 * then. ThreadSanitizer can drop the race of a loop that spins. With one planted
 * beside each of eight readers, gcc and clang on Linux or clang on macOS missed
 * it in some of 20 runs for three (worst 20, 18 and 1 of 20), and in none with
 * this pause; the other five it never missed, and they have none. What a loop
 * does a turn did not tell them apart: plant a race beside a new one and count.
 * Nothing in any other build, where a denser loop meets more of the writer's
 * states. */
void stm_test_race_pause(void);
int  stm_test_run_all(const char *suite_name);

/* Run one test and report it; 1 if it failed. */
int  stm_test_run_one(const stm_test_entry *e);

/* As stm_test_run_one, in a child process: 1 also if the child died. */
int  stm_test_run_isolated(const stm_test_entry *e);

/* The running test's own directory, /tmp/stm_t<pid>/w (/tmp/stm_t<pid>_<n>/w
 * when tests share a process): made before the test starts, its holder
 * /tmp/stm_t<pid> locked (flock) for the test's life, and removed with
 * everything in it once the test ends, by the runner, so a test that
 * crashed or was killed leaves nothing either. A lock the test takes on
 * its directory is its own (the harness's is on the holder).
 * Every file, socket and directory a test makes goes in it. A program
 * that runs no test through the runner gets one of its own process,
 * removed at its exit. Aborts if no directory can be made: an empty name
 * would put paths at the root. Tests run in place (STM_TEST_NOFORK) must
 * not leave threads running that use it: the next test's name replaces
 * it (the isolated runner fails a test that leaves threads). */
const char *stm_test_dir(void);

/* "<stm_test_dir()>/<name>", in storage that holds the same name's path
 * until the test ends; NULL, failing the test, past 32 names, for a name
 * of 64 bytes or more, or a path that does not fit. For a path a test
 * passes as a literal. */
const char *stm_test_path(const char *name);

/* Removes from `root` what earlier runs left there: a test's holder no
 * process holds locked (once it is 60 s old: a holder is locked a moment
 * after it is made), and any entry (file, socket or directory) older than
 * 6 h whose name starts as the tests' names did before each test had a
 * directory (stm_v2_, stm_socktest_, stm-accept-, ...; not a name a
 * person picks) or is a temporary name the tests make with mkdtemp,
 * mktemp or Python's tempfile outside a test's directory (ksr- and six
 * letters or digits, stm-stop. and eight, ...; not all lower case, which
 * is a word a person picks). Only what this user
 * owns, on root's device, goes; a link is removed, never followed; a
 * directory a crash left unsearchable is made searchable to be emptied.
 * stm_test_run_all runs it on /tmp first. `root` must be sticky or this
 * user's alone. The number of entries it removed; -1 if root won't open. */
int  stm_test_sweep_stale(const char *root);

/* How many entries the last sweep judged stale but could not remove. */
int  stm_test_sweep_stuck(void);

/* For the runner's own tests: called with a holder's name after it is
 * made and opened, before it is locked -- where a sweep that judged a
 * holder stale (a suspended maker, a clock step, a leftover whose inode
 * number the new holder reuses) can remove it. */
extern void (*stm_test_dir_lock_hook)(const char *top);

/* For the runner's own tests: called in the runner twice for each test's
 * process, before the guard that would end it knows of it, and once the
 * guard does, before the test may start. */
extern void (*stm_test_start_hook)(void);

/* For the runner's own tests: this process's end of its guard's pipe, -1
 * before its first isolated test. */
int stm_test_guard_fd(void);

/* For the runner's own tests: what a removal sees, where no test can make
 * the real thing. stm_test_rm_looked is called with what each look a
 * removal (the sweep, a leftover's clearing, the walk) takes at `name` in
 * the directory `dfd` found, and may change it (another user's file, a
 * file on another device) or what is at the name (an entry replaced
 * between two looks); stm_test_rm_opening just before the walk opens the
 * directory `name` (a swap between its look and its open). */
struct stat;
extern void (*stm_test_rm_looked)(int dfd, const char *name, struct stat *st);
extern void (*stm_test_rm_opening)(int dfd, const char *name);

/* The assertions failed so far, in the running test and every process it
 * forked, or in this process: for a program that runs no test through the
 * runner, whose exit status must say so itself. */
unsigned stm_test_failures(void);

#define STM_TEST(name_)                                                          \
    static void stm_test_##name_(void);                                          \
    static stm_test_entry stm_test_entry_##name_ = {                             \
        .t_label = #name_, .t_func = stm_test_##name_, .t_next = NULL            \
    };                                                                           \
    __attribute__((constructor)) static void stm_test_ctor_##name_(void) {       \
        stm_test_register(&stm_test_entry_##name_);                              \
    }                                                                            \
    static void stm_test_##name_(void)

#define STM_TEST_MAIN(suite_name)                                                \
    int main(void) { return stm_test_run_all(suite_name); }

/* ------------------------------------------------------------------------- */
/* Assertion macros.                                                          */
/* ------------------------------------------------------------------------- */

#define STM_ASSERT(cond) do {                                                    \
    if (!(cond)) {                                                               \
        stm_test_fail(__FILE__, __LINE__, "assertion failed: %s", #cond);        \
    }                                                                            \
} while (0)

#define STM_ASSERT_EQ(a, b) do {                                                 \
    long long __a = (long long)(a);                                              \
    long long __b = (long long)(b);                                              \
    if (__a != __b) {                                                            \
        stm_test_fail(__FILE__, __LINE__,                                        \
                      "expected %s == %s, got %lld vs %lld",                     \
                      #a, #b, __a, __b);                                         \
    }                                                                            \
} while (0)

#define STM_ASSERT_NE(a, b) do {                                                 \
    long long __a = (long long)(a);                                              \
    long long __b = (long long)(b);                                              \
    if (__a == __b) {                                                            \
        stm_test_fail(__FILE__, __LINE__,                                        \
                      "expected %s != %s, both were %lld",                       \
                      #a, #b, __a);                                              \
    }                                                                            \
} while (0)

#define STM_ASSERT_TRUE(cond)   STM_ASSERT(!!(cond))
#define STM_ASSERT_FALSE(cond)  STM_ASSERT(!(cond))

#define STM_ASSERT_OK(expr) do {                                                 \
    int __s = (int)(expr);                                                       \
    if (__s != 0) {                                                              \
        stm_test_fail(__FILE__, __LINE__,                                        \
                      "expected STM_OK, got %d (%s)", __s,                       \
                      stm_strerror((stm_status)__s));                            \
    }                                                                            \
} while (0)

#define STM_ASSERT_ERR(expr, expected_status) do {                               \
    int __s = (int)(expr);                                                       \
    int __e = (int)(expected_status);                                            \
    if (__s != __e) {                                                            \
        stm_test_fail(__FILE__, __LINE__,                                        \
                      "expected %d (%s), got %d (%s)",                           \
                      __e, stm_strerror((stm_status)__e),                        \
                      __s, stm_strerror((stm_status)__s));                       \
    }                                                                            \
} while (0)

#define STM_ASSERT_MEM_EQ(a, b, n) do {                                          \
    if (memcmp((a), (b), (n)) != 0) {                                            \
        stm_test_fail(__FILE__, __LINE__,                                        \
                      "memory mismatch of %zu bytes (%s vs %s)",                 \
                      (size_t)(n), #a, #b);                                      \
    }                                                                            \
} while (0)

#define STM_ASSERT_MEM_NE(a, b, n) do {                                          \
    if (memcmp((a), (b), (n)) == 0) {                                            \
        stm_test_fail(__FILE__, __LINE__,                                        \
                      "expected memory to differ (%s vs %s, %zu bytes)",         \
                      #a, #b, (size_t)(n));                                      \
    }                                                                            \
} while (0)

/* ------------------------------------------------------------------------- */
/* Property-based helpers.                                                    */
/* ------------------------------------------------------------------------- */

/* The first of the seeds a randomized test goes through: 1, or STM_TEST_SEED, with
 * which a loop of runs asks something new each time. */
uint64_t stm_test_seed     (void);

/* Deterministic PRNG (splitmix64), seeded by the test. */
uint64_t stm_prop_rand     (void);
void     stm_prop_seed     (uint64_t seed);
void     stm_prop_fill     (void *buf, size_t n);
uint32_t stm_prop_rand_u32_below(uint32_t bound);

#ifdef __cplusplus
}
#endif
#endif
