/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "tharness.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#endif

static stm_test_entry *g_head;
/* Process-wide, so a failure on a test's helper thread fails the test. */
static atomic_uint g_failures;

/* An isolated test's process, while the test runs: a failed assertion ends
 * it there. The test would go on without what the failed step should have
 * given it, and a hang or a crash would hide the failure. */
static atomic_bool g_ends_at_failure;
enum { CHILD_ASSERTS_FAILED = 3 };

#define TEST_TMP_ROOT   "/tmp"
#define TEST_DIR_PREFIX "stm_t"
#define STALE_SECS      (6 * 60 * 60)
/* A test's directory is locked a moment after it is made: the sweep leaves
 * an unlocked one alone until it is this old. */
#define TEST_DIR_GRACE_SECS 60

/* The test's holder, TEST_TMP_ROOT/stm_t<pid>[_<n>], locked for the test's
 * life and never handed out; the test works in its "w" (stm_test_dir()),
 * so a lock a test takes on its own directory (listen.c's turn) is never
 * the harness's. */
static char g_test_top[256];
static char g_test_dir[sizeof g_test_top + 2];
/* Open on the holder for as long as the test runs: its lock tells a sweep
 * the directory is in use. */
static int g_test_dir_fd = -1;

static bool test_dir_make(long pid, long n);
static void test_dir_drop(void);

static pid_t g_own_dir_pid;

/* A child the program forked runs this handler too at its exit: only the
 * process that made the directory removes it. */
static void own_dir_remove(void)
{
    if (getpid() == g_own_dir_pid) test_dir_drop();
}

/* A program that runs no test through the runner (repro_342) gets a
 * directory of its own process, removed at its exit; one that crashes
 * leaves it to the next run's sweep. */
static void own_dir_make(void)
{
    if (test_dir_make((long)getpid(), -1)) {
        g_own_dir_pid = getpid();
        (void)atexit(own_dir_remove);
    }
}

static pthread_once_t g_own_dir_once = PTHREAD_ONCE_INIT;

const char *stm_test_dir(void)
{
    if (!g_test_dir[0]) (void)pthread_once(&g_own_dir_once, own_dir_make);
    /* An empty name would put the test's paths at the root. */
    if (!g_test_dir[0]) {
        fprintf(stderr, "  FAIL the test has no directory of its own\n");
        abort();
    }
    return g_test_dir;
}

enum { TEST_PATHS_MAX = 32 };

/* Entries [g_paths_base, g_paths_n) are the running test's; a test run in
 * place from within another appends after the outer one's, so the outer
 * one's paths hold until it ends. */
static pthread_mutex_t g_paths_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_paths_dir[sizeof g_test_dir];
static struct { char name[64]; char path[sizeof g_test_dir + 64]; }
    g_paths[TEST_PATHS_MAX];
static size_t g_paths_base, g_paths_n;

const char *stm_test_path(const char *name)
{
    const char *dir = stm_test_dir();
    const char *out = NULL;
    pthread_mutex_lock(&g_paths_mu);
    /* A new test's directory starts its part of the table again. */
    if (strcmp(g_paths_dir, dir) != 0) {
        memcpy(g_paths_dir, dir, sizeof g_paths_dir);
        g_paths_n = g_paths_base;
    }
    for (size_t i = g_paths_base; i < g_paths_n && !out; i++)
        if (strcmp(g_paths[i].name, name) == 0) out = g_paths[i].path;
    if (!out && g_paths_n < TEST_PATHS_MAX &&
        strlen(name) < sizeof g_paths[0].name) {
        int w = snprintf(g_paths[g_paths_n].path, sizeof g_paths[0].path,
                         "%s/%s", dir, name);
        if (w > 0 && (size_t)w < sizeof g_paths[0].path) {
            memcpy(g_paths[g_paths_n].name, name, strlen(name) + 1);
            out = g_paths[g_paths_n++].path;
        }
    }
    pthread_mutex_unlock(&g_paths_mu);
    if (!out)
        stm_test_fail(__FILE__, __LINE__, "no room for the test path %s", name);
    return out;
}

unsigned stm_test_failures(void) { return atomic_load(&g_failures); }

enum { RM_DEPTH_MAX = 64, RM_PASSES_MAX = 4 };

static bool rm_not_empty(int err) { return err == ENOTEMPTY || err == EEXIST; }

/* Two names for one value on Linux, two values on macOS. */
static bool not_supported(int err)
{
    if (err == ENOTSUP) return true;
    return err == EOPNOTSUPP;
}

/* The directory `name` in `dfd`, opened without following a link. One
 * that denies this user reading (a chmod 0000 a crash left) is first made
 * readable by name, without following a link. Where the system cannot
 * change a mode so (Linux answers that for a link, an older glibc for any
 * name), a call that follows one is made only when `parent_private` says
 * `dfd` is a directory this walk has made 0700: no one else can have put
 * a link at the name since it failed to open as a directory. In /tmp
 * another user can swap an entry of theirs between the two at will. */
static int rm_open_dir(int dfd, const char *name, bool parent_private)
{
    const int how = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = openat(dfd, name, how);
    if (fd >= 0 || errno != EACCES) return fd;
    if (fchmodat(dfd, name, S_IRWXU, AT_SYMLINK_NOFOLLOW) != 0) {
        if (!parent_private || !not_supported(errno)) {
            errno = EACCES;
            return -1;
        }
        (void)fchmodat(dfd, name, S_IRWXU, 0);
    }
    return openat(dfd, name, how);
}

void (*stm_test_rm_looked)(int dfd, const char *name, struct stat *st);
void (*stm_test_rm_opening)(int dfd, const char *name);

/* A look at `name` in `dfd` that does not follow a link; every look a
 * removal takes is this one, so what a test shows it is seen alike at
 * each. */
static int rm_look(int dfd, const char *name, struct stat *st)
{
    if (fstatat(dfd, name, st, AT_SYMLINK_NOFOLLOW) != 0) return -1;
    if (stm_test_rm_looked) stm_test_rm_looked(dfd, name, st);
    return 0;
}

/* `name` in the directory `dfd`, and everything under it, removing only
 * what this user owns on the device `dev`; with `expect`, only if `name`
 * is still that file. /tmp is anyone's to write in, and a walk by path
 * name follows a directory another user swaps for a link mid-walk; so
 * each level is opened from the one above, without following a link, must
 * be the directory just looked at, and is made 0700 -- searchable (a crash
 * can leave a test's chmod 0444 behind) and closed to other writers --
 * before it is read. A link is removed, never followed. */
static void rm_at(int dfd, const char *name, dev_t dev, int depth,
                  const struct stat *expect)
{
    struct stat st;
    if (rm_look(dfd, name, &st) != 0) return;
    if (expect && (st.st_dev != expect->st_dev || st.st_ino != expect->st_ino))
        return;
    if (st.st_uid != geteuid() || st.st_dev != dev) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlinkat(dfd, name, 0);
        return;
    }
    if (depth >= RM_DEPTH_MAX) return;
    if (stm_test_rm_opening) stm_test_rm_opening(dfd, name);
    int fd = rm_open_dir(dfd, name, depth > 0);
    if (fd < 0) return;
    struct stat opened;
    if (fstat(fd, &opened) != 0 || opened.st_dev != st.st_dev ||
        opened.st_ino != st.st_ino ||
        ((opened.st_mode & 07777) != S_IRWXU && fchmod(fd, S_IRWXU) != 0)) {
        close(fd);
        return;
    }
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        return;
    }
    /* A directory read while its entries go may skip some: read it again
     * while it will not go. A later pass walks only the directories an
     * earlier one skipped: one that will not go is walked once, not once
     * per pass of every level above it (4^depth). */
    ino_t *walked = NULL;
    size_t n_walked = 0, cap_walked = 0;
    bool can_record = true;
    for (int pass = 0; pass < RM_PASSES_MAX && can_record; pass++) {
        rewinddir(d);
        for (struct dirent *de; (de = readdir(d)) != NULL; ) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            struct stat cst;
            if (rm_look(fd, de->d_name, &cst) != 0)
                continue;
            if (S_ISDIR(cst.st_mode)) {
                bool seen = false;
                for (size_t i = 0; i < n_walked && !seen; i++)
                    seen = walked[i] == cst.st_ino;
                if (seen) continue;
                if (n_walked == cap_walked) {
                    size_t cap = cap_walked ? 2 * cap_walked : 16;
                    ino_t *grown = realloc(walked, cap * sizeof *grown);
                    if (!grown) {
                        can_record = false;
                    } else {
                        walked = grown;
                        cap_walked = cap;
                    }
                }
                if (n_walked < cap_walked) walked[n_walked++] = cst.st_ino;
            }
            rm_at(fd, de->d_name, dev, depth + 1, NULL);
        }
        if (unlinkat(dfd, name, AT_REMOVEDIR) == 0) break;
        if (!rm_not_empty(errno)) break;
    }
    free(walked);
    closedir(d);
}

/* `path`, an absolute path, and everything under it (rm_at's rules, on
 * the device of the directory that holds it). */
static void rm_path(const char *path, const struct stat *expect)
{
    const char *slash = strrchr(path, '/');
    if (!slash || slash[1] == '\0') return;
    char parent[sizeof g_test_top];
    size_t n = (size_t)(slash - path);
    if (n >= sizeof parent) return;
    memcpy(parent, path, n);
    parent[n] = '\0';
    int dfd = open(n ? parent : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return;
    struct stat st;
    if (fstat(dfd, &st) == 0) rm_at(dfd, slash + 1, st.st_dev, 0, expect);
    close(dfd);
}

/* The holder of the test run by process `pid` (n < 0) or of the n-th test
 * a process runs in place; false if the name does not fit. */
static bool test_dir_name(char *buf, size_t cap, long pid, long n)
{
    int w = n < 0
        ? snprintf(buf, cap, TEST_TMP_ROOT "/" TEST_DIR_PREFIX "%ld", pid)
        : snprintf(buf, cap, TEST_TMP_ROOT "/" TEST_DIR_PREFIX "%ld_%ld", pid, n);
    return w > 0 && (size_t)w < cap;
}

/* Takes the lock on the directory open on `fd`; false if another open of
 * it holds the lock. */
static bool dir_lock(int fd) { return flock(fd, LOCK_EX | LOCK_NB) == 0; }

static bool same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

enum { IN_USE_WAIT_MS = 2000, IN_USE_POLL_MS = 50 };

/* Moves the leftover `name` in `dfd`, which the caller holds locked, out
 * of a holder's way as stm_aside_<pid>_<n>_<k>; false if it will not. */
static bool set_aside(int dfd, const char *name, const char *top, long pid,
                      long n)
{
    char aside[64];
    for (int k = 0; k < 8; k++) {
        snprintf(aside, sizeof aside, "stm_aside_%ld_%ld_%d", pid, n, k);
        if (renameat(dfd, name, dfd, aside) == 0) return true;
        /* Gone meanwhile (the isolated runner's parent, removing its own
         * child's holder): the name is free. */
        if (errno == ENOENT) return true;
    }
    fprintf(stderr, "  FAIL the leftover %s will neither go nor move: %s\n",
            top, strerror(errno));
    return false;
}

/* Clears what is at a holder's name before the test makes its own: a
 * leftover of a dead process of the same pid. One a live process holds
 * locked (another pid namespace sharing /tmp) stays, and this is false;
 * a sweep removing it holds the lock for a moment, so a held lock is
 * waited on briefly first. A leftover that will not go is set aside as
 * stm_aside_*, so it cannot fail the next test given this pid -- the
 * directory this call holds locked, while it holds it: every other remover
 * of a holder takes its lock first, but the isolated runner's parent,
 * which removes only the holder its own dead child made; so the name
 * still names that directory or nothing, and a live holder made at the
 * name meanwhile is never moved. True once
 * this call has done what it can; the caller's mkdir says whether the
 * name is free. */
static bool leftover_clear(const char *top, long pid, long n)
{
    int dfd = open(TEST_TMP_ROOT, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct stat root_st;
    if (dfd < 0 || fstat(dfd, &root_st) != 0) {
        fprintf(stderr, "  FAIL the runner could not open " TEST_TMP_ROOT
                ": %s\n", strerror(errno));
        if (dfd >= 0) close(dfd);
        return false;
    }
    const char *name = strrchr(top, '/') + 1;
    bool ok = true;
    for (int waited = 0; ; waited += IN_USE_POLL_MS) {
        int fd = rm_open_dir(dfd, name, false);
        if (fd < 0) {
            int err = errno;
            struct stat st;
            if (rm_look(dfd, name, &st) != 0) break;
            if (!S_ISDIR(st.st_mode)) {
                /* A file or a link, never a holder: it goes if it is this
                 * user's. */
                rm_at(dfd, name, root_st.st_dev, 0, &st);
                if (rm_look(dfd, name, &st) == 0 &&
                    !S_ISDIR(st.st_mode)) {
                    fprintf(stderr, "  FAIL the leftover %s will not go\n", top);
                    ok = false;
                }
                break;
            }
            fprintf(stderr, "  FAIL the leftover %s will not open: %s\n", top,
                    strerror(err));
            ok = false;
            break;
        }
        struct stat st, left;
        bool mine = dir_lock(fd) && fstat(fd, &st) == 0;
        if (mine) {
            rm_at(dfd, name, root_st.st_dev, 0, &st);
            if (rm_look(dfd, name, &left) == 0 &&
                same_file(&left, &st))
                ok = set_aside(dfd, name, top, pid, n);
        }
        close(fd);
        if (mine) break;
        if (waited >= IN_USE_WAIT_MS) {
            fprintf(stderr, "  FAIL the test's directory %s is in use by "
                    "another process (a pid namespace sharing /tmp?)\n", top);
            ok = false;
            break;
        }
        (void)usleep(IN_USE_POLL_MS * 1000);
    }
    close(dfd);
    return ok;
}

/* A lost race costs one making of the holder; clearing what took its
 * place is counted apart, so a leftover cleared first costs none. */
enum { TEST_DIR_MAKES = 3, TEST_DIR_CLEARS = 3 };

void (*stm_test_dir_lock_hook)(const char *top);

/* Makes the test's holder and its "w", and holds the holder's lock for the
 * test's life; false (and the test's directory unnamed) if it cannot.
 * What is at the name is cleared first (leftover_clear). A holder found
 * gone or replaced once locked (a sweep that judged it before the lock: a
 * suspended maker, a clock step) is made again; what an attempt made goes
 * before the next, while its lock is held. */
static bool test_dir_make(long pid, long n)
{
    g_test_dir[0] = '\0';
    if (!test_dir_name(g_test_top, sizeof g_test_top, pid, n)) {
        fprintf(stderr, "  FAIL the test's directory name does not fit\n");
        return false;
    }
    int err = 0, clears = 0;
    for (int makes = 0; makes < TEST_DIR_MAKES; ) {
        if (mkdir(g_test_top, 0700) != 0) {
            err = errno;
            if (err != EEXIST || clears++ == TEST_DIR_CLEARS) break;
            if (!leftover_clear(g_test_top, pid, n)) return false;
            continue;
        }
        makes++;
        int fd = open(g_test_top, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            err = errno;
            continue;
        }
        if (stm_test_dir_lock_hook) stm_test_dir_lock_hook(g_test_top);
        struct stat held, named;
        if (!dir_lock(fd) || fstat(fd, &held) != 0) {
            err = errno;
            close(fd);
            continue;
        }
        if (lstat(g_test_top, &named) == 0 && same_file(&held, &named)) {
            snprintf(g_test_dir, sizeof g_test_dir, "%s/w", g_test_top);
            if (mkdir(g_test_dir, 0700) == 0) {
                g_test_dir_fd = fd;
                return true;
            }
            err = errno;
            g_test_dir[0] = '\0';
            rm_path(g_test_top, &held);
        } else {
            err = 0;
        }
        close(fd);
    }
    fprintf(stderr, "  FAIL the runner could not make and lock the test's "
            "directory %s: %s\n", g_test_top,
            err ? strerror(err) : "another took its place as it was made");
    return false;
}

/* The test's directory is done with: its holder removed (only the one this
 * process made and holds) and its lock let go. */
static void test_dir_drop(void)
{
    struct stat held;
    if (g_test_dir_fd >= 0 && fstat(g_test_dir_fd, &held) == 0)
        rm_path(g_test_top, &held);
    if (g_test_dir_fd >= 0) close(g_test_dir_fd);
    g_test_dir_fd = -1;
}

/* Whether `name` is a holder's: the prefix, digits, and maybe "_" and
 * digits. Nothing is read from the pid it carries: the lock says whether
 * it is in use. */
static bool test_dir_named(const char *name)
{
    if (strncmp(name, TEST_DIR_PREFIX, sizeof TEST_DIR_PREFIX - 1) != 0)
        return false;
    const char *p = name + sizeof TEST_DIR_PREFIX - 1;
    if (*p < '0' || *p > '9') return false;
    while (*p >= '0' && *p <= '9') p++;
    if (*p == '_') {
        p++;
        if (*p < '0' || *p > '9') return false;
        while (*p >= '0' && *p <= '9') p++;
    }
    return *p == '\0';
}

/* The first words of every /tmp name the C tests used before each got a
 * directory (the set is closed: check_test_tmp keeps a "/tmp" literal out
 * of them), and stm_aside_. A name a person picks (stm-repro) is not one
 * of them. */
static const char *const g_legacy_prefixes[] = {
    "stm_v2_", "stm_9pclient_", "stm_corvus_", "stm_crash_", "stm_ctl_",
    "stm_cvmnt_", "stm_cvprov_", "stm_dekctl_", "stm_proxy_", "stm_slate_",
    "stm_socktest_", "stm_strfs_", "stm_udp_", "stm-accept-", "stm-keyname-",
    "stm-takename-", "stm_aside_",
};

/* The temporary names test code makes outside a test's directory with
 * mkdtemp, mktemp, Python's tempfile or Rust's: the old C tests', the
 * scripts' and the manager's tests' (check_test_tmp fails on a script's
 * name or the manager's TEST_DIR_PREFIX missing here). Matched whole --
 * the word, the characters the call puts after it, the suffix -- and
 * those characters not all lower-case letters, so a name a person picks
 * (ksr-notes, ksr-backup, stratum-disk.failed) is none of them. mktemp
 * makes such a name about once in 180, Python once in 17: those few
 * leftovers stay. */
static const struct { const char *word; int chars; const char *suffix; }
    g_temp_names[] = {
    { "host-fs-test-", 6, "" },
    { "janus-test-", 6, "" },
    { "ksr-", 6, "" },
    { "stratum-disk.", 6, "" },
    { "stratum-volume.", 6, "" },
    { "stm-dek-leases-", 8, "" },
    { "stm-stop.", 8, "" },
    { "stratum-keys.", 8, "" },
    { "sample.", 8, ".txt" },
    { "stratum-mgr-test-", 6, "" },
};

/* A character mkdtemp or mktemp (letters, digits) or Python (lower case
 * letters, digits, "_") puts in a temporary name. */
static bool temp_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || c == '_';
}

static bool temp_named(const char *name, size_t t)
{
    size_t w = strlen(g_temp_names[t].word);
    size_t end = w + (size_t)g_temp_names[t].chars;
    if (strncmp(name, g_temp_names[t].word, w) != 0) return false;
    bool mixed = false;
    for (size_t i = w; i < end; i++) {
        if (!temp_char(name[i])) return false;
        if (name[i] < 'a' || name[i] > 'z') mixed = true;
    }
    return mixed && strcmp(name + end, g_temp_names[t].suffix) == 0;
}

/* Whether `name` goes once it is 6 h old. */
static bool swept_when_old(const char *name)
{
    for (size_t i = 0; i < sizeof g_legacy_prefixes / sizeof g_legacy_prefixes[0]; i++)
        if (strncmp(name, g_legacy_prefixes[i], strlen(g_legacy_prefixes[i])) == 0)
            return true;
    for (size_t t = 0; t < sizeof g_temp_names / sizeof g_temp_names[0]; t++)
        if (temp_named(name, t)) return true;
    return false;
}

/* What the last sweep judged stale but could not remove. */
static int g_sweep_stuck;
static char g_sweep_stuck_first[64];

int stm_test_sweep_stale(const char *root)
{
    g_sweep_stuck = 0;
    DIR *d = opendir(root);
    if (!d) return -1;
    int dfd = dirfd(d);
    struct stat root_st;
    if (dfd < 0 || fstat(dfd, &root_st) != 0) {
        closedir(d);
        return -1;
    }
    time_t now = time(NULL);
    int removed = 0;
    for (struct dirent *de; (de = readdir(d)) != NULL; ) {
        const char *name = de->d_name;
        bool test_named = test_dir_named(name);
        if (!test_named && !swept_when_old(name)) continue;
        struct stat st;
        if (rm_look(dfd, name, &st) != 0) continue;
        if (st.st_uid != geteuid()) continue;
        if (test_named && S_ISDIR(st.st_mode)) {
            /* Gone with its process however it ended: the lock goes with
             * the last process holding the holder open. Held while it is
             * removed, so a process that makes a holder at the name
             * meanwhile finds it in use instead of losing it. */
            int fd = rm_open_dir(dfd, name, false);
            if (fd >= 0) {
                /* Judged on what is open: a holder made at the name since
                 * the stat can carry the number of the one statted (a file
                 * system that reuses inode numbers), never its age. */
                struct stat opened;
                bool free_now = fstat(fd, &opened) == 0 &&
                                same_file(&opened, &st) &&
                                now - opened.st_mtime >= TEST_DIR_GRACE_SECS &&
                                dir_lock(fd);
                if (free_now) rm_at(dfd, name, root_st.st_dev, 0, &opened);
                close(fd);
                if (!free_now) continue;
            } else if (errno == ENOENT) {
                continue;
            }
        } else {
            if (now - st.st_mtime < STALE_SECS) continue;
            rm_at(dfd, name, root_st.st_dev, 0, &st);
        }
        if (rm_look(dfd, name, &st) != 0 &&
            errno == ENOENT) {
            removed++;
        } else if (g_sweep_stuck++ == 0) {
            snprintf(g_sweep_stuck_first, sizeof g_sweep_stuck_first, "%.*s",
                     (int)sizeof g_sweep_stuck_first - 1, name);
        }
    }
    closedir(d);
    return removed;
}

int stm_test_sweep_stuck(void) { return g_sweep_stuck; }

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
    if (atomic_load(&g_ends_at_failure)) {
        /* stdout alone: another thread may sit in a read with its stream
         * locked. No leak check: the test had no chance to clean up. */
        (void)fflush(stdout);
        _exit(CHILD_ASSERTS_FAILED);
    }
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
    static long n_in_place;
    unsigned before = atomic_load(&g_failures);
    fprintf(stderr, "RUN   %s\n", e->t_label);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    /* A test run in place from within another keeps the outer one's
     * directory, and its paths, for after. */
    char saved_top[sizeof g_test_top], saved[sizeof g_test_dir];
    char saved_paths_dir[sizeof g_paths_dir];
    memcpy(saved_top, g_test_top, sizeof saved_top);
    memcpy(saved, g_test_dir, sizeof saved);
    int saved_fd = g_test_dir_fd;
    pthread_mutex_lock(&g_paths_mu);
    size_t saved_base = g_paths_base, saved_n = g_paths_n;
    memcpy(saved_paths_dir, g_paths_dir, sizeof saved_paths_dir);
    g_paths_base = g_paths_n;
    pthread_mutex_unlock(&g_paths_mu);
    if (test_dir_make((long)getpid(), n_in_place++)) {
        /* In place a failure is counted, within an isolated test too. */
        const bool ends = atomic_exchange(&g_ends_at_failure, false);
        e->t_func();
        atomic_store(&g_ends_at_failure, ends);
        test_dir_drop();
    } else {
        atomic_fetch_add(&g_failures, 1u);
    }
    pthread_mutex_lock(&g_paths_mu);
    g_paths_base = saved_base;
    g_paths_n = saved_n;
    memcpy(g_paths_dir, saved_paths_dir, sizeof g_paths_dir);
    pthread_mutex_unlock(&g_paths_mu);
    memcpy(g_test_top, saved_top, sizeof saved_top);
    memcpy(g_test_dir, saved, sizeof saved);
    g_test_dir_fd = saved_fd;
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

/* The test that runs now, and what is sent the runner to end it: the test
 * has a process group of its own, which a terminal's interrupt or a
 * timeout's signal to the runner's does not reach. */
static volatile sig_atomic_t g_test_pid;
static const int g_end_signals[] = { SIGINT, SIGTERM, SIGHUP };
enum { N_END_SIGNALS = sizeof g_end_signals / sizeof g_end_signals[0] };

static void end_the_test_too(int sig)
{
    if (g_test_pid > 0) (void)kill(-(pid_t)g_test_pid, SIGKILL);
    (void)signal(sig, SIG_DFL);
    (void)raise(sig);
}

static void end_signals_catch(struct sigaction old[N_END_SIGNALS])
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = end_the_test_too;
    (void)sigemptyset(&sa.sa_mask);
    for (int i = 0; i < N_END_SIGNALS; i++) {
        (void)sigaction(g_end_signals[i], NULL, &old[i]);
        if (old[i].sa_handler != SIG_IGN)
            (void)sigaction(g_end_signals[i], &sa, NULL);
    }
}

static void end_signals_restore(const struct sigaction old[N_END_SIGNALS])
{
    for (int i = 0; i < N_END_SIGNALS; i++)
        (void)sigaction(g_end_signals[i], &old[i], NULL);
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
        (void)setpgid(0, 0);
        close(done[0]);
        int threads = threads_before();
        unsigned before = atomic_load(&g_failures);
        fprintf(stderr, "RUN   %s\n", e->t_label);
        if (threads < 0)
            stm_test_info("the runner could not count this process's "
                          "threads: threads left running are not checked");
        if (test_dir_make((long)getpid(), -1)) {
            /* The holder this child made, so the parent removes that one
             * and not another process's at the same name. */
            struct stat held;
            if (fstat(g_test_dir_fd, &held) == 0) {
                uint64_t ident[2] = { (uint64_t)held.st_dev,
                                      (uint64_t)held.st_ino };
                unsigned char msg[1 + sizeof ident];
                msg[0] = 'I';
                memcpy(msg + 1, ident, sizeof ident);
                ssize_t wi = write(done[1], msg, sizeof msg);
                (void)wi;
            }
            atomic_store(&g_ends_at_failure, true);
            e->t_func();
            atomic_store(&g_ends_at_failure, false);
        } else {
            atomic_fetch_add(&g_failures, 1u);
        }
        int left = threads_left(threads);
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
    (void)setpgid(pid, pid);
    g_test_pid = pid;
    struct sigaction old[N_END_SIGNALS];
    end_signals_catch(old);
    /* What the test started and did not end goes with it. The test is not
     * reaped yet, so its pid is still its group's and no one else's. */
    siginfo_t si;
    while (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT) < 0 &&
           errno == EINTR) {}
    (void)kill(-pid, SIGKILL);
    g_test_pid = 0;
    end_signals_restore(old);
    int st = 0;
    pid_t w;
    while ((w = waitpid(pid, &st, 0)) < 0 && errno == EINTR) {}
    double ms = ms_since(&t0);
    if (w != pid) {
        fprintf(stderr, "FAIL  %s (%.1f ms; waitpid: %s)\n", e->t_label, ms,
                strerror(errno));
        close(done[0]);
        return 1;
    }
    /* After the child is gone: what it wrote is in the pipe or never will
     * be (a process the test started may still hold the write end). */
    uint64_t ident[2];
    unsigned char msg[1 + sizeof ident + 1];
    size_t got = 0;
    (void)fcntl(done[0], F_SETFL, O_NONBLOCK);
    for (ssize_t r; got < sizeof msg &&
         (r = read(done[0], msg + got, sizeof msg - got)) > 0; )
        got += (size_t)r;
    close(done[0]);
    bool made = got >= 1 + sizeof ident && msg[0] == 'I';
    size_t at = made ? 1 + sizeof ident : 0;
    bool returned = got > at && msg[at] == 'R';
    /* The child is gone: the holder it made goes too, however it ended. */
    if (made) {
        memcpy(ident, msg + 1, sizeof ident);
        struct stat expect;
        memset(&expect, 0, sizeof expect);
        expect.st_dev = (dev_t)ident[0];
        expect.st_ino = (ino_t)ident[1];
        char top[sizeof g_test_top];
        if (test_dir_name(top, sizeof top, (long)pid, -1)) rm_path(top, &expect);
    }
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
    (void)stm_test_sweep_stale(TEST_TMP_ROOT);
    if (g_sweep_stuck)
        fprintf(stderr, "  note: %d stale entr%s in " TEST_TMP_ROOT " will not "
                "go (%s first): remove by hand\n", g_sweep_stuck,
                g_sweep_stuck == 1 ? "y" : "ies", g_sweep_stuck_first);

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
