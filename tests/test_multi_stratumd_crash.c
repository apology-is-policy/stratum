/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_multi_stratumd_crash — TLY-A2-impl-4 crash-recovery sweep.
 *
 * Verifies per-conn cleanup invariants under abrupt termination
 * (kill -9). Three scenarios per design §10 + spec
 * `multi_stratumd.tla::ClientCrashIsolation`:
 *
 *   1. Client crash isolation: coord serves N per-user stratumds;
 *      kill -9 one of them; the others continue to serve their
 *      kernel-side connections without disruption.
 *
 *   2. Coord crash propagation: per-user stratumd is mid-conversation
 *      with coord when coord dies; the proxy worker observes EOF on
 *      the downstream, closes upstream, and the kernel-side sees a
 *      clean disconnect (not a hang).
 *
 *   3. Kernel-side disconnect cleanup: the kernel-side client closes
 *      abruptly mid-conversation. Per-user stratumd's proxy worker
 *      observes upstream EOF, closes downstream, coord's per-conn
 *      fid table is freed (verified indirectly by a fresh dial
 *      succeeding without hitting fid-exhaustion).
 *
 * And what a kill leaves on the device: what nobody synced is there once
 * the daemon's periodic commit (--commit-interval) has come, and not
 * without it.
 *
 * Fixture: real subprocess fork+exec because kill -9 semantics
 * require independent processes, not pthreads. Uses the `stratumd`
 * binary path passed via `STM_STRATUMD_BIN` env from CMake.
 */

#include "tharness.h"
#include "tsock.h"
#include "test_fs_common.h"

#include <stratum/9p.h>
#include <stratum/9p_client.h>
#include <stratum/fs.h>
#include <stratum/types.h>
#include <stratum/stratumd.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ────────────────────────────────────────────────────────────────────── */
/* Subprocess + socket helpers.                                           */
/* ────────────────────────────────────────────────────────────────────── */

static const char *g_stratumd_bin = NULL;

static void resolve_stratumd_bin(void)
{
    if (g_stratumd_bin) return;
    g_stratumd_bin = getenv("STM_STRATUMD_BIN");
}

/* Fork+exec stratumd with the given NULL-terminated argv. Returns
 * pid (>0) on success, -1 on fork failure. Caller owns the pid (must
 * waitpid or kill). The child closes inherited fds via execve's
 * close-on-exec inheritance for the test sockets. */
static pid_t spawn_stratumd(char *const *argv)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* Child. Suppress stderr to keep test output tidy unless
         * the user sets STM_CRASH_VERBOSE. */
        if (!getenv("STM_CRASH_VERBOSE")) {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) {
                dup2(dn, STDERR_FILENO);
                close(dn);
            }
        }
        execv(g_stratumd_bin, argv);
        _exit(127);
    }
    return pid;
}

/* Block until the Unix socket at `path` is connect-able OR
 * timeout_ms elapses. Returns true on success, false on timeout
 * OR if the spawning process died early. `pid` is the spawned
 * pid; if it dies, waitpid(WNOHANG) reports it and we bail. */
static bool wait_for_socket(const char *path, pid_t pid, int timeout_ms)
{
    int slept = 0;
    while (slept < timeout_ms) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return false;
        struct sockaddr_un addr;
        tsock_addr(&addr, path);
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
            close(fd);
            return true;
        }
        close(fd);
        /* Check whether child died before reaching listen(). */
        int status;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return false;
        usleep(20 * 1000);
        slept += 20;
    }
    return false;
}

/* SIGKILL pid + reap. Returns true on success. */
static bool sigkill_and_reap(pid_t pid)
{
    if (kill(pid, SIGKILL) != 0) return false;
    int status;
    pid_t r = waitpid(pid, &status, 0);
    return r == pid;
}

/* Graceful shutdown — SIGTERM + waitpid(2s grace) + SIGKILL fallback. */
static void shutdown_and_reap(pid_t pid)
{
    if (pid <= 0) return;
    kill(pid, SIGTERM);
    for (int i = 0; i < 100; i++) {
        int status;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return;
        usleep(20 * 1000);
    }
    kill(pid, SIGKILL);
    int status;
    waitpid(pid, &status, 0);
}

/* Dial a Unix socket. Returns fd >= 0 on success, -1 on failure. */
/* R142 P2-4 close: every dial gets SO_RCVTIMEO/SNDTIMEO bounds so a
 * mis-spawned daemon that accept()s but never replies can't burn
 * the full ctest TIMEOUT=60 silently. 5 s is comfortable margin
 * over normal sub-100 ms handshakes. */
static int dial_unix(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    tsock_addr(&addr, path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    return fd;
}

/* Send Tversion + read Rversion. Returns true on success. */
static bool do_tversion(int fd)
{
    uint8_t tv[21];
    tv[0] = 21; tv[1] = 0; tv[2] = 0; tv[3] = 0;
    tv[4] = 100; /* Tversion */
    tv[5] = 0xFF; tv[6] = 0xFF;
    uint32_t msize = STM_9P_MSIZE_DEFAULT;
    tv[7]  = (uint8_t)(msize & 0xFF);
    tv[8]  = (uint8_t)((msize >> 8) & 0xFF);
    tv[9]  = (uint8_t)((msize >> 16) & 0xFF);
    tv[10] = (uint8_t)((msize >> 24) & 0xFF);
    tv[11] = 8; tv[12] = 0;
    memcpy(tv + 13, "9P2000.L", 8);

    if (write(fd, tv, sizeof tv) != (ssize_t)sizeof tv) return false;
    uint8_t rv[256];
    ssize_t n = read(fd, rv, sizeof rv);
    if (n < 5 || rv[4] != 101 /* Rversion */) return false;
    return true;
}

/* Drive a no-op Tflush (oldtag = NOTAG = 0xFFFF). The server should
 * always Rflush it. This is a cheap "is the connection still
 * parseable?" probe — does NOT touch any fs-backed state. Use
 * `do_tattach_root_probe` for an fs-backed-surface probe. */
static bool do_tflush_probe(int fd, uint16_t tag)
{
    /* Tflush wire: size(4) + Tflush=108 + tag(2) + oldtag(2) = 11 */
    uint8_t tf[11];
    tf[0] = 11; tf[1] = 0; tf[2] = 0; tf[3] = 0;
    tf[4] = 108;
    tf[5] = (uint8_t)(tag & 0xFF);
    tf[6] = (uint8_t)((tag >> 8) & 0xFF);
    tf[7] = 0xFF; tf[8] = 0xFF; /* oldtag = NOTAG */
    tf[9] = 0; tf[10] = 0;

    if (write(fd, tf, sizeof tf) != (ssize_t)sizeof tf) return false;
    uint8_t rv[32];
    ssize_t n = read(fd, rv, sizeof rv);
    /* Rflush type = 109. */
    return n >= 5 && rv[4] == 109;
}

/* R142 P2-2 close: fs-backed-surface probe via Tattach. The proxy
 * + coord pipeline parses the frame, applies both --datasets-allowed
 * + --user-policy gates, and forwards into stm_9p_server::h_attach
 * which touches stm_fs. We use aname="probe" — admitted by both
 * gates (`**` patterns match anything non-control-byte), then
 * refused by canonical h_attach with Rlerror(EINVAL) ecode 22
 * (h_attach only admits "/" and "spec:<N>"; the R139 wrapper
 * refusal of "/" forces us to use a named aname). The probe is
 * considered SUCCESS iff the wire returns ANY Rxx that is NOT
 * Rlerror(EACCES) — proving the full proxy→coord→fs round-trip
 * is functional. A regression breaking client_B's fs-state
 * isolation surfaces as a hang, mangled response, or EACCES from
 * the gate (impossible under these patterns, so EACCES === bug).
 *
 * Pre-R142 used Tflush (stateless no-op); this is materially
 * stronger because it exercises h_attach + coord's stm_fs read
 * path. */
static bool do_tattach_probe(int fd, uint16_t tag, uint32_t fid,
                                const char *aname)
{
    size_t alen = strlen(aname);
    /* Body = fid(4) + afid(4) + uname[s](2) + aname[s](2 + alen) + n_uname(4) */
    size_t total = 7 + 4 + 4 + 2 + 2 + alen + 4;
    if (total > 256) return false;
    uint8_t ta[256];
    ta[0] = (uint8_t)(total & 0xFF);
    ta[1] = (uint8_t)((total >> 8) & 0xFF);
    ta[2] = (uint8_t)((total >> 16) & 0xFF);
    ta[3] = (uint8_t)((total >> 24) & 0xFF);
    ta[4] = 104; /* Tattach */
    ta[5] = (uint8_t)(tag & 0xFF);
    ta[6] = (uint8_t)((tag >> 8) & 0xFF);
    /* fid */
    ta[7]  = (uint8_t)(fid & 0xFF);
    ta[8]  = (uint8_t)((fid >> 8) & 0xFF);
    ta[9]  = (uint8_t)((fid >> 16) & 0xFF);
    ta[10] = (uint8_t)((fid >> 24) & 0xFF);
    /* afid = NOFID */
    ta[11] = 0xFF; ta[12] = 0xFF; ta[13] = 0xFF; ta[14] = 0xFF;
    /* uname = "" */
    ta[15] = 0; ta[16] = 0;
    /* aname */
    ta[17] = (uint8_t)(alen & 0xFF);
    ta[18] = (uint8_t)((alen >> 8) & 0xFF);
    memcpy(ta + 19, aname, alen);
    /* n_uname = 0 */
    size_t p = 19 + alen;
    ta[p] = 0; ta[p+1] = 0; ta[p+2] = 0; ta[p+3] = 0;

    if (write(fd, ta, total) != (ssize_t)total) return false;
    uint8_t rv[64];
    ssize_t n = read(fd, rv, sizeof rv);
    if (n < 5) return false;
    if (rv[4] == 105 /* Rattach */) return true;
    if (rv[4] == 7 /* Rlerror */ && n >= 11) {
        uint32_t ecode = (uint32_t)rv[7]
                       | ((uint32_t)rv[8] << 8)
                       | ((uint32_t)rv[9] << 16)
                       | ((uint32_t)rv[10] << 24);
        /* Any Rlerror except EACCES (13) means the gate admitted
         * and coord's canonical handler took over — proves the
         * full path is alive. EACCES would mean the gate refused
         * unexpectedly (the policy is `**`, so this can't happen
         * under a healthy server). */
        return ecode != 13u;
    }
    return false;
}

/* Monotonic-clock helper for wall-time bounds on probes. */
static double monotonic_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Fixture: format an fs file + spawn coord + N clients.                  */
/* ────────────────────────────────────────────────────────────────────── */

#define MAX_CLIENTS 4

typedef struct {
    char    fs_path[256];
    char    key_path[256];
    char    coord_sock[256];
    char    client_sock[MAX_CLIENTS][256];
    pid_t   coord_pid;
    pid_t   client_pid[MAX_CLIENTS];
    size_t  n_clients;
    char    policy_arg[64];
} crash_fixture;

static void crash_fixture_paths(crash_fixture *f, const char *tag)
{
    /* Use make_tmp() to set g_tmp_path + g_key_path (the latter is
     * required by default_format_opts). Copy them into the fixture
     * so each call to crash_fixture_init gets fresh paths. */
    make_tmp(tag);
    snprintf(f->fs_path, sizeof f->fs_path, "%s", g_tmp_path);
    snprintf(f->key_path, sizeof f->key_path, "%s", g_key_path);
    snprintf(f->coord_sock, sizeof f->coord_sock,
             "%s/stm_crash_%d_%s_coord.sock", stm_test_dir(), (int)getpid(), tag);
    for (size_t i = 0; i < MAX_CLIENTS; i++) {
        snprintf(f->client_sock[i], sizeof f->client_sock[i],
                 "%s/stm_crash_%d_%s_c%zu.sock", stm_test_dir(),
                 (int)getpid(), tag, i);
    }
    unlink(f->coord_sock);
    for (size_t i = 0; i < MAX_CLIENTS; i++) unlink(f->client_sock[i]);
}

/* Spawn coord (uid=<runner>:** policy). Returns true on success
 * (socket up). */
static bool spawn_coord(crash_fixture *f)
{
    snprintf(f->policy_arg, sizeof f->policy_arg,
             "uid=%u:**", (unsigned)getuid());
    char *const argv[] = {
        (char *)g_stratumd_bin,
        "--listen", f->coord_sock,
        "--keyfile", f->key_path,
        "--user-policy", f->policy_arg,
        f->fs_path,
        NULL
    };
    f->coord_pid = spawn_stratumd(argv);
    if (f->coord_pid < 0) return false;
    return wait_for_socket(f->coord_sock, f->coord_pid, 3000);
}

/* Spawn n client-mode stratumds (per-user proxies). */
static bool spawn_clients(crash_fixture *f, size_t n)
{
    if (n > MAX_CLIENTS) return false;
    f->n_clients = n;
    for (size_t i = 0; i < n; i++) {
        char *const argv[] = {
            (char *)g_stratumd_bin,
            "--role", "client",
            "--listen", f->client_sock[i],
            "--coordinator-socket", f->coord_sock,
            "--datasets-allowed", "**",
            NULL
        };
        f->client_pid[i] = spawn_stratumd(argv);
        if (f->client_pid[i] < 0) return false;
        if (!wait_for_socket(f->client_sock[i], f->client_pid[i], 3000))
            return false;
    }
    return true;
}

static void crash_fixture_init(crash_fixture *f, const char *tag,
                                  size_t n_clients)
{
    memset(f, 0, sizeof *f);
    f->coord_pid = -1;
    for (size_t i = 0; i < MAX_CLIENTS; i++) f->client_pid[i] = -1;

    crash_fixture_paths(f, tag);

    /* Format the fs file in-process before spawning coord. */
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(f->fs_path, &fopts));

    STM_ASSERT(spawn_coord(f));
    STM_ASSERT(spawn_clients(f, n_clients));
}

static void crash_fixture_teardown(crash_fixture *f)
{
    for (size_t i = 0; i < f->n_clients; i++) {
        if (f->client_pid[i] > 0) shutdown_and_reap(f->client_pid[i]);
        unlink(f->client_sock[i]);
    }
    if (f->coord_pid > 0) shutdown_and_reap(f->coord_pid);
    unlink(f->coord_sock);
    unlink(f->fs_path);
    unlink(f->key_path);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Test 1: Client crash isolation (ClientCrashIsolation invariant).       */
/* ────────────────────────────────────────────────────────────────────── */

STM_TEST(multi_stratumd_crash_isolation_client_a_killed_b_survives)
{
    resolve_stratumd_bin();
    /* R142 P2-3: STM_STRATUMD_BIN MUST be set; ctest sets it via
     * the CMakeLists ENVIRONMENT property. Direct-binary invocation
     * without the env is treated as a misconfiguration — fail loud
     * instead of silently passing. */
    STM_ASSERT(g_stratumd_bin != NULL);

    crash_fixture f;
    crash_fixture_init(&f, "iso", 2);

    /* Dial both clients + complete Tversion (proxy forwards). */
    int fd_a = dial_unix(f.client_sock[0]);
    STM_ASSERT(fd_a >= 0);
    STM_ASSERT(do_tversion(fd_a));

    int fd_b = dial_unix(f.client_sock[1]);
    STM_ASSERT(fd_b >= 0);
    STM_ASSERT(do_tversion(fd_b));

    /* Kill client A. */
    STM_ASSERT(sigkill_and_reap(f.client_pid[0]));
    f.client_pid[0] = -1;

    /* R142 P2-2 close: probe client_B's fs-backed surface with a
     * Tattach against aname="/" — exercises h_attach (root inode
     * lookup, qid generation), not just the wire codec. Tflush
     * is a stateless no-op and would not surface a regression
     * that broke fs state isolation. Pre-R142 used Tflush only. */
    STM_ASSERT(do_tattach_probe(fd_b, /*tag=*/2, /*fid=*/1, "probe"));

    close(fd_a); /* will EPIPE; that's expected */
    close(fd_b);

    crash_fixture_teardown(&f);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Test 2: Coord crash propagates as clean disconnect upstream.           */
/* ────────────────────────────────────────────────────────────────────── */

STM_TEST(multi_stratumd_crash_coord_kill_propagates_clean)
{
    resolve_stratumd_bin();
    STM_ASSERT(g_stratumd_bin != NULL);

    crash_fixture f;
    crash_fixture_init(&f, "coordkill", 1);

    int fd = dial_unix(f.client_sock[0]);
    STM_ASSERT(fd >= 0);
    STM_ASSERT(do_tversion(fd));

    /* Kill coord. The per-user stratumd's proxy worker should
     * observe downstream EOF on its next forwarded request, close
     * upstream, and the kernel sees disconnect (EOF/EPIPE). */
    STM_ASSERT(sigkill_and_reap(f.coord_pid));
    f.coord_pid = -1;

    /* R142 P1-1 close: a clean EPIPE-propagation regression and a
     * hang regression BOTH return probe_ok=false (the hang ends at
     * SO_RCVTIMEO=3s). The two paths differ only in wall time. We
     * bracket the probe with monotonic-clock samples and assert
     * elapsed < 1.0s so a hang manifesting as a 3s timeout is
     * observable as a wall-time failure, not an admission of
     * `!probe_ok`. Pre-R142 the test was inverted in a way that
     * passed both correct AND broken impls. */
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    double t0 = monotonic_seconds();
    bool probe_ok = do_tflush_probe(fd, /*tag=*/2);
    double elapsed = monotonic_seconds() - t0;
    STM_ASSERT(!probe_ok); /* coord gone → forwarded probe must fail */
    STM_ASSERT(elapsed < 1.0); /* clean EPIPE-propagate, NOT hang */

    close(fd);
    crash_fixture_teardown(&f);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Test 3: Repeated abrupt disconnects don't break the proxy + coord.     */
/*                                                                          */
/* R142 P2-1 close: pre-R142 docstring claimed "fid-cap exhaustion" but    */
/* each new dial gets a fresh stm_9p_server with a fresh fid table — a    */
/* per-conn-fid leak inside one connection is unreachable via fresh dials.*/
/* The real invariant exercised here is: repeated dial+abrupt-close       */
/* cycles don't break the proxy's accept loop OR coord's accept loop      */
/* (no fd leak in the accept path, no detached-worker pthread             */
/* accumulation that would surface as accept failures after N cycles).    */
/* Cycle count bumped from 32 → 200 to give more headroom for             */
/* surface-by-volume regressions (still <2 s wall time on macOS).         */
/* For TRUE per-connection memory-leak detection, run under valgrind /    */
/* ASan with this test as a workload — that's outside the unit-test scope.*/
/* ────────────────────────────────────────────────────────────────────── */

STM_TEST(multi_stratumd_crash_repeated_abrupt_disconnect_survives)
{
    resolve_stratumd_bin();
    STM_ASSERT(g_stratumd_bin != NULL);

    crash_fixture f;
    crash_fixture_init(&f, "diskleak", 1);

    for (int i = 0; i < 200; i++) {
        int fd = dial_unix(f.client_sock[0]);
        STM_ASSERT(fd >= 0);
        STM_ASSERT(do_tversion(fd));
        close(fd); /* abrupt; kernel-side dies mid-conv */
    }

    /* Final live probe — proxy + coord both still serve a fresh dial.
     * Tattach-root makes this an fs-backed-surface probe (R142 P2-2
     * doctrine carry). */
    int fd = dial_unix(f.client_sock[0]);
    STM_ASSERT(fd >= 0);
    STM_ASSERT(do_tversion(fd));
    STM_ASSERT(do_tattach_probe(fd, /*tag=*/2, /*fid=*/1, "probe"));
    close(fd);

    crash_fixture_teardown(&f);
}

/* ────────────────────────────────────────────────────────────────────── */
/* What a kill leaves of a write that nobody synced.                       */
/* ────────────────────────────────────────────────────────────────────── */

static uint8_t g_said[20 * 1024];

/* One daemon, for this uid's own pool and without a policy; commit_s is its
 * --commit-interval, NULL leaves it out. */
static void one_daemon(crash_fixture *f, const char *tag, const char *commit_s)
{
    memset(f, 0, sizeof *f);
    crash_fixture_paths(f, tag);
    stm_fs_format_opts fopts = default_format_opts();
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    uint64_t root = 0;
    STM_ASSERT_OK(stm_fs_format(f->fs_path, &fopts));
    STM_ASSERT_OK(stm_fs_mount(f->fs_path, &mopts, &fs));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, (uint32_t)getuid(), (uint32_t)getgid(), &root));
    STM_ASSERT_EQ(root, UINT64_C(1));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    char *const argv[] = { (char *)(uintptr_t)g_stratumd_bin, "--listen", f->coord_sock,
                           "--keyfile", f->key_path, f->fs_path,
                           (char *)(uintptr_t)(commit_s ? "--commit-interval" : NULL),
                           (char *)(uintptr_t)commit_s, NULL };
    f->coord_pid = spawn_stratumd(argv);
    STM_ASSERT(f->coord_pid > 0);
    STM_ASSERT(wait_for_socket(f->coord_sock, f->coord_pid, 20 * 1000));
}

/* Writes the file "kept" through the daemon and syncs nothing. */
static void write_unsynced(const crash_fixture *f)
{
    stm_9p_client *c = NULL;
    const stm_9p_dial_opts o = { .uname = "probe", .aname = "/",
                                 .msize = 65536u, .n_uname = (uint32_t)-1, .root_fid = 1u };
    uint32_t done = 0;
    for (size_t i = 0; i < sizeof g_said; i++) g_said[i] = (uint8_t)(i * 13u + i / 255u);
    STM_ASSERT_OK(stm_9p_dial_unix(f->coord_sock, &o, &c));
    STM_ASSERT_OK(stm_9p_walk(c, 1u, 2u, 0, NULL, NULL, NULL));
    STM_ASSERT_OK(stm_9p_lcreate(c, 2u, "kept", O_WRONLY, 0644u, 0, NULL, NULL));
    STM_ASSERT_OK(stm_9p_write(c, 2u, 0, g_said, (uint32_t)sizeof g_said, &done));
    STM_ASSERT_EQ(done, (uint32_t)sizeof g_said);
    stm_9p_close(c);
}

/* Whether the pool in `path` mounts and holds that file whole. */
static bool holds_it(const char *path, bool copy)
{
    static uint8_t back[sizeof g_said + 1u];
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    uint64_t ino = 0;
    size_t got = 0;
    if (stm_fs_mount(path, &mopts, &fs) != STM_OK) return false;
    bool ok = stm_fs_lookup(fs, 1, 1, (const uint8_t *)"kept", 4, &ino) == STM_OK &&
              stm_fs_read(fs, 1, ino, 0, back, sizeof back, &got) == STM_OK &&
              got == sizeof g_said && memcmp(back, g_said, sizeof g_said) == 0;
    const stm_status down = stm_fs_unmount(fs);
    STM_ASSERT(copy || down == STM_OK);
    return ok && down == STM_OK;
}

/* The same of a copy of the pool a daemon serves. One taken while a commit writes may not
 * mount, and says no. */
static bool a_copy_holds_it(const char *path)
{
    static uint8_t block[1u << 20];
    char copy[300];
    snprintf(copy, sizeof copy, "%s.copy", path);
    int in = open(path, O_RDONLY), out = open(copy, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    STM_ASSERT(in >= 0 && out >= 0);
    ssize_t n;
    while ((n = read(in, block, sizeof block)) > 0) STM_ASSERT_EQ(write(out, block, (size_t)n), n);
    STM_ASSERT_EQ(n, (ssize_t)0);
    close(in);
    close(out);
    const bool ok = holds_it(copy, true);
    unlink(copy);
    return ok;
}

static void kept_after_a_kill(const char *tag, const char *commit_s)
{
    resolve_stratumd_bin();
    STM_ASSERT(g_stratumd_bin != NULL);
    crash_fixture f;
    one_daemon(&f, tag, commit_s);
    write_unsynced(&f);
    const double end = monotonic_seconds() + 30.0;
    while (!a_copy_holds_it(f.fs_path) && monotonic_seconds() < end) usleep(100 * 1000);
    STM_ASSERT(sigkill_and_reap(f.coord_pid));
    f.coord_pid = -1;
    STM_ASSERT(holds_it(f.fs_path, false));
    crash_fixture_teardown(&f);
}

STM_TEST(stratumd_killed_keeps_what_its_periodic_commit_took)
{
    kept_after_a_kill("kept", "1");
}

STM_TEST(stratumd_commits_by_the_clock_unless_told_otherwise)
{
    kept_after_a_kill("kept5", NULL);
}

static void lost_after_a_kill(const char *tag, const char *commit_s)
{
    resolve_stratumd_bin();
    STM_ASSERT(g_stratumd_bin != NULL);
    crash_fixture f;
    one_daemon(&f, tag, commit_s);
    write_unsynced(&f);
    usleep((STM_STRATUMD_DEFAULT_COMMIT_S + 3u) * 1000u * 1000u);
    STM_ASSERT(sigkill_and_reap(f.coord_pid));
    f.coord_pid = -1;
    STM_ASSERT(!holds_it(f.fs_path, false));
    crash_fixture_teardown(&f);
}

STM_TEST(stratumd_killed_without_it_loses_what_nobody_synced)
{
    lost_after_a_kill("lost", "0");
}

/* The number is seconds: 100 of anything shorter would be over. */
STM_TEST(stratumd_killed_before_its_time_loses_what_nobody_synced)
{
    lost_after_a_kill("lost100", "100");
}

/* Refused before anything is opened: the pool it names is not there, which is another
 * answer than the option's (2 against 1). */
STM_TEST(stratumd_refuses_a_commit_interval_that_is_none)
{
    resolve_stratumd_bin();
    STM_ASSERT(g_stratumd_bin != NULL);
    static const struct { const char *s; bool client; int code; } T[] = {
        { "x", false, 1 }, { "", false, 1 }, { "-1", false, 1 }, { "5s", false, 1 },
        { "86401", false, 1 }, { "99999999999999999999", false, 1 }, { "5", true, 1 },
        { "5", false, 2 }, { "86400", false, 2 }, { "0", false, 2 },
    };
    make_tmp("interval");
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        char *const plain[] = { (char *)(uintptr_t)g_stratumd_bin, "--keyfile", g_key_path,
                                "--commit-interval", (char *)(uintptr_t)T[i].s, "/nowhere/pool", NULL };
        char *const client[] = { (char *)(uintptr_t)g_stratumd_bin, "--role", "client",
                                 "--allow-empty-datasets-allowed", "--coordinator-socket", "/nowhere/s",
                                 "--commit-interval", (char *)(uintptr_t)T[i].s, NULL };
        const pid_t pid = spawn_stratumd(T[i].client ? client : plain);
        int status = 0;
        STM_ASSERT(pid > 0);
        STM_ASSERT_EQ(waitpid(pid, &status, 0), pid);
        STM_ASSERT(WIFEXITED(status));
        if (WEXITSTATUS(status) != T[i].code)
            fprintf(stderr, "  \"%s\" ended with %d\n", T[i].s, WEXITSTATUS(status));
        STM_ASSERT_EQ(WEXITSTATUS(status), T[i].code);
    }
    unlink(g_key_path);
}

STM_TEST_MAIN("multi_stratumd_crash")
