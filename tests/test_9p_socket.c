/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_9p_socket — integration tests for P9-9P-4 stratumd Unix-socket
 * transport. Drives the accept_loop in a worker pthread and connects
 * from the main thread via Unix socket; exercises end-to-end framing
 * over a real socket (Tversion + Tattach + Tgetattr + Tclunk) and
 * verifies serial-accept multi-client behavior.
 *
 * The accept loop's stop-flag exit path is tested by setting the
 * flag from the main thread, which the loop sees at its next poll,
 * then joining the worker; the shutdown() of the listen fd beside it
 * wakes the loop sooner on Linux only.
 */
#include "tharness.h"
#include "tsock.h"
#include "test_fs_common.h"

#include <stratum/9p.h>
#include <stratum/block.h>
#include <stratum/block_inject.h>
#include <stratum/dirent.h>
#include <stratum/extent.h>
#include <stratum/extent_testing.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/listen.h>
#include <stratum/stratumd.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/types.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "../src/cmd/stratumd/fs_pool.h"

#undef si_uid    /* glibc's <signal.h> has it as a macro, and an inode has a field of that name */

/* ────────────────────────────────────────────────────────────────────── */
/* Wire helpers (mirror the test_9p ones — separate file to keep the    */
/* socket-transport tests independent of the in-process 9P tests).      */
/* ────────────────────────────────────────────────────────────────────── */

static void pack_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void pack_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t load_u32(const uint8_t *p) {
    return (uint32_t)p[0]        | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Worker thread context.                                                 */
/* ────────────────────────────────────────────────────────────────────── */

typedef struct {
    int            listen_fd;
    stm_fs        *fs;
    uint32_t       idle_timeout_ms;  /* 0 → loop substitutes default 30 s */
    atomic_bool    stop_flag;
    stm_status     run_status;       /* set by worker on exit */
} accept_ctx;

static void *accept_loop_thread(void *arg)
{
    accept_ctx *ctx = (accept_ctx *)arg;
    /* allow_unauthenticated_peer = false: tests run on Linux/macOS
     * where SO_PEERCRED / getpeereid succeed for connected Unix
     * sockets, so the strict policy never fires the refusal path. */
    ctx->run_status = stm_stratumd_accept_loop(ctx->listen_fd, ctx->fs,
                                                  STM_9P_MSIZE_DEFAULT,
                                                  /*root_dataset=*/1u,
                                                  ctx->idle_timeout_ms,
                                                  /*allow_unauth=*/false,
                                                  &ctx->stop_flag, NULL);
    return NULL;
}

/* End an accept loop by its stop flag, which it sees within one poll.
 * The shutdown() of the listen fd wakes it sooner on Linux only. */
static void wake_and_join(accept_ctx *ctx, pthread_t worker)
{
    atomic_store_explicit(&ctx->stop_flag, true, memory_order_release);
    (void)shutdown(ctx->listen_fd, SHUT_RDWR);
    /* If the worker was inside serve_client at the moment of stop,
     * it will return on the next read EOF (when the test client
     * closes its socket); the next accept() returns an error and
     * the loop sees stop_flag. */
    pthread_join(worker, NULL);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Client helpers.                                                        */
/* ────────────────────────────────────────────────────────────────────── */

/* Connect a client socket to the listening Unix path. Retries up to
 * 50 × 10ms (= 500ms) to tolerate the worker thread being scheduled
 * after the test thread reaches connect(). */
static int connect_client(const char *sock_path)
{
    struct sockaddr_un addr;
    tsock_addr(&addr, sock_path);

    for (int attempt = 0; attempt < 50; attempt++) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -errno;
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0)
            return fd;
        close(fd);
        if (errno != ENOENT && errno != ECONNREFUSED)
            return -errno;
        struct timespec ts = { 0, 10 * 1000 * 1000 };  /* 10ms */
        nanosleep(&ts, NULL);
    }
    return -ETIMEDOUT;
}

static int send_msg(int fd, const uint8_t *buf, uint32_t len)
{
    uint32_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EPIPE;
        done += (uint32_t)n;
    }
    return 0;
}

static int recv_msg(int fd, uint8_t *buf, uint32_t cap, uint32_t *out_len)
{
    /* Read 4-byte size header, then the rest. */
    uint32_t done = 0;
    while (done < 4u) {
        ssize_t n = read(fd, buf + done, 4u - done);
        if (n == 0) return -EPIPE;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        done += (uint32_t)n;
    }
    uint32_t size = load_u32(buf);
    if (size < 7u || size > cap) return -EPROTO;
    while (done < size) {
        ssize_t n = read(fd, buf + done, size - done);
        if (n == 0) return -EPIPE;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        done += (uint32_t)n;
    }
    *out_len = size;
    return 0;
}

/* The tests' sockets, in a directory of the test's own: a lock that anyone
 * may keep on a shared directory is then nothing to its listeners. The
 * runner removes it with the test's directory. */
static char g_sock_dir[128];

static char g_sock_path[256];
static void build_sock_path(const char *tag)
{
    size_t dl = strlen(stm_test_dir());
    if (!g_sock_dir[0] || strncmp(g_sock_dir, stm_test_dir(), dl) != 0 ||
        g_sock_dir[dl] != '/') {
        snprintf(g_sock_dir, sizeof g_sock_dir, "%s/stm_socktest_XXXXXX", stm_test_dir());
        if (!mkdtemp(g_sock_dir)) {
            perror("mkdtemp");
            exit(1);
        }
    }
    snprintf(g_sock_path, sizeof g_sock_path, "%s/%s.sock", g_sock_dir, tag);
    /* Pre-clean any stale socket. */
    (void)unlink(g_sock_path);
}

/* Tversion + Tattach pair via the socket. */
static int do_handshake(int fd, uint32_t fid)
{
    uint8_t buf[1024];
    uint32_t rlen = 0;

    /* Tversion(STM_9P_MSIZE_DEFAULT, "9P2000.L"). */
    uint8_t *p = buf + 7;
    pack_u32(p, STM_9P_MSIZE_DEFAULT);  p += 4;
    pack_u16(p, 8);                     p += 2;
    memcpy(p, "9P2000.L", 8);           p += 8;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TVERSION;
    pack_u16(buf + 5, STM_9P_NOTAG);
    if (send_msg(fd, buf, sz) != 0) return -1;
    if (recv_msg(fd, buf, sizeof buf, &rlen) != 0) return -2;
    if (buf[4] != STM_9P_RVERSION) return -3;

    /* Tattach(fid, afid=NOFID, uname="", aname="", n_uname=-1). */
    p = buf + 7;
    pack_u32(p, fid);                   p += 4;
    pack_u32(p, STM_9P_NOFID);          p += 4;
    pack_u16(p, 0);                     p += 2;  /* uname */
    pack_u16(p, 0);                     p += 2;  /* aname */
    pack_u32(p, (uint32_t)-1);          p += 4;
    sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TATTACH;
    pack_u16(buf + 5, 1);
    if (send_msg(fd, buf, sz) != 0) return -4;
    if (recv_msg(fd, buf, sizeof buf, &rlen) != 0) return -5;
    if (buf[4] != STM_9P_RATTACH) return -6;
    return 0;
}

static int do_clunk(int fd, uint16_t tag, uint32_t fid)
{
    uint8_t buf[256];
    uint32_t rlen = 0;
    uint8_t *p = buf + 7;
    pack_u32(p, fid); p += 4;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TCLUNK;
    pack_u16(buf + 5, tag);
    if (send_msg(fd, buf, sz) != 0) return -1;
    if (recv_msg(fd, buf, sizeof buf, &rlen) != 0) return -2;
    if (buf[4] != STM_9P_RCLUNK) return -3;
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Tests.                                                                  */
/* ────────────────────────────────────────────────────────────────────── */

STM_TEST(p9_socket_listen_path_too_long_rejected) {
    /* sun_path is bounded; an over-long path must refuse with
     * ENAMETOOLONG before any socket is created. */
    char too_long[200];
    memset(too_long, 'a', sizeof too_long - 1);
    too_long[sizeof too_long - 1] = '\0';
    int fd = stm_stratumd_listen_unix(too_long, 4, 0600, 0);
    STM_ASSERT_TRUE(fd < 0);
    STM_ASSERT_EQ(fd, -ENAMETOOLONG);
}

STM_TEST(p9_socket_listen_then_handshake) {
    /* Format + init root + listen on Unix socket; spawn accept loop;
     * connect a client; do Tversion + Tattach + Tclunk over the
     * socket; clean shutdown. */
    make_tmp("9p_sock_handshake");
    build_sock_path("handshake");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root_ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, /*ds=*/1u, /*mode=*/0755u,
                                              /*uid=*/0, /*gid=*/0,
                                              &root_ino));

    int listen_fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(listen_fd >= 0);

    accept_ctx ctx = { .listen_fd = listen_fd, .fs = fs,
                        .run_status = STM_EBACKEND };
    /* R95 P3-2: atomic_bool on auto-storage requires atomic_init per
     * C11 §7.17.2.1 (designated-init via plain `false` is impl-defined). */
    atomic_init(&ctx.stop_flag, false);
    pthread_t worker;
    STM_ASSERT_EQ(pthread_create(&worker, NULL, accept_loop_thread, &ctx), 0);

    int cfd = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd >= 0);

    STM_ASSERT_EQ(do_handshake(cfd, /*fid=*/100), 0);
    STM_ASSERT_EQ(do_clunk(cfd, /*tag=*/2, /*fid=*/100), 0);

    /* Disconnect client; daemon's serve_client returns on read EOF. */
    close(cfd);

    wake_and_join(&ctx, worker);
    STM_ASSERT_EQ(ctx.run_status, STM_OK);

    close(listen_fd);
    (void)unlink(g_sock_path);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
static int open_descriptors(void)
{
    int n = 0;
    for (int fd = 0; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) != -1) n++;
    return n;
}

STM_TEST(p9_socket_a_connection_that_cannot_be_duplicated_is_served) {
    /* The daemon dups each connection so that a stop can reach it, and Thylacine's
     * kernel refuses a second descriptor on a /srv connection (EACCES). A daemon
     * that refused what it cannot dup would leave the volume unreachable there, so
     * it asks for none. */
    make_tmp("9p_sock_nodup");
    build_sock_path("nodup");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root_ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, /*ds=*/1u, /*mode=*/0755u,
                                              /*uid=*/0, /*gid=*/0,
                                              &root_ino));
    int listen_fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(listen_fd >= 0);

    accept_ctx ctx = { .listen_fd = listen_fd, .fs = fs,
                        .run_status = STM_EBACKEND };
    atomic_init(&ctx.stop_flag, false);
    stm_stratumd_test_one_descriptor = true;
    pthread_t worker;
    STM_ASSERT_EQ(pthread_create(&worker, NULL, accept_loop_thread, &ctx), 0);

    /* The daemon runs in this process, so a connection is the client's end and the
     * daemon's: two descriptors, and a third where the daemon took a second. */
    int before = open_descriptors();
    int cfd = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd >= 0);
    STM_ASSERT_EQ(do_handshake(cfd, /*fid=*/100), 0);
    STM_ASSERT_EQ(do_clunk(cfd, /*tag=*/2, /*fid=*/100), 0);
    int with_one = open_descriptors();
    STM_ASSERT_EQ(with_one - before, 2);

    /* The count sees a second descriptor where there is one. */
    stm_stratumd_test_one_descriptor = false;
    int cfd2 = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd2 >= 0);
    STM_ASSERT_EQ(do_handshake(cfd2, /*fid=*/100), 0);
    STM_ASSERT_EQ(do_clunk(cfd2, /*tag=*/2, /*fid=*/100), 0);
    STM_ASSERT_EQ(open_descriptors() - with_one, 3);

    if (cfd >= 0) close(cfd);
    if (cfd2 >= 0) close(cfd2);

    wake_and_join(&ctx, worker);
    STM_ASSERT_EQ(ctx.run_status, STM_OK);

    close(listen_fd);
    (void)unlink(g_sock_path);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}
#endif

STM_TEST(p9_socket_two_sequential_clients) {
    /* Verify the serial accept loop accepts a SECOND client after
     * the first disconnects. Both attach with different fid numbers
     * and clunk cleanly. */
    make_tmp("9p_sock_seq");
    build_sock_path("seq");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root_ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1u, 0755u, 0, 0, &root_ino));

    int listen_fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(listen_fd >= 0);

    accept_ctx ctx = { .listen_fd = listen_fd, .fs = fs,
                        .run_status = STM_EBACKEND };
    /* R95 P3-2: atomic_bool on auto-storage requires atomic_init per
     * C11 §7.17.2.1 (designated-init via plain `false` is impl-defined). */
    atomic_init(&ctx.stop_flag, false);
    pthread_t worker;
    STM_ASSERT_EQ(pthread_create(&worker, NULL, accept_loop_thread, &ctx), 0);

    /* Client A: handshake + clunk + disconnect. */
    int cfd_a = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd_a >= 0);
    STM_ASSERT_EQ(do_handshake(cfd_a, /*fid=*/100), 0);
    STM_ASSERT_EQ(do_clunk(cfd_a, /*tag=*/2, /*fid=*/100), 0);
    close(cfd_a);

    /* Client B: must succeed after A's disconnect. Different fid. */
    int cfd_b = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd_b >= 0);
    STM_ASSERT_EQ(do_handshake(cfd_b, /*fid=*/200), 0);
    STM_ASSERT_EQ(do_clunk(cfd_b, /*tag=*/2, /*fid=*/200), 0);
    close(cfd_b);

    wake_and_join(&ctx, worker);
    STM_ASSERT_EQ(ctx.run_status, STM_OK);

    close(listen_fd);
    (void)unlink(g_sock_path);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_socket_protocol_violation_disconnects) {
    /* A client that sends an out-of-range size header (size > msize)
     * triggers stm_stratumd_serve_client's protocol-violation exit;
     * the daemon closes the connection. The client observes EOF on
     * the next read. The accept loop returns to accept() and is
     * available for further clients. */
    make_tmp("9p_sock_proto");
    build_sock_path("proto");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root_ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1u, 0755u, 0, 0, &root_ino));

    int listen_fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(listen_fd >= 0);
    accept_ctx ctx = { .listen_fd = listen_fd, .fs = fs,
                        .run_status = STM_EBACKEND };
    /* R95 P3-2: atomic_bool on auto-storage requires atomic_init per
     * C11 §7.17.2.1 (designated-init via plain `false` is impl-defined). */
    atomic_init(&ctx.stop_flag, false);
    pthread_t worker;
    STM_ASSERT_EQ(pthread_create(&worker, NULL, accept_loop_thread, &ctx), 0);

    int cfd = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd >= 0);
    /* Send a 4-byte header with size = 0xFFFFFFFF (bigger than msize_max
     * STM_9P_MSIZE_MAX = 1 MiB). Daemon should close. */
    uint8_t hdr[4];
    pack_u32(hdr, 0xFFFFFFFFu);
    STM_ASSERT_EQ(send_msg(cfd, hdr, 4), 0);

    /* Client reads — should EOF (daemon closed the fd). */
    uint8_t buf[16];
    ssize_t n = read(cfd, buf, sizeof buf);
    /* Either returns 0 (EOF) or -1 with ECONNRESET, both indicate
     * the daemon-side close. */
    STM_ASSERT_TRUE(n == 0 || (n < 0 && (errno == ECONNRESET ||
                                            errno == EPIPE)));
    close(cfd);

    /* A subsequent fresh client must still succeed — accept loop
     * recovered. */
    int cfd2 = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd2 >= 0);
    STM_ASSERT_EQ(do_handshake(cfd2, /*fid=*/100), 0);
    STM_ASSERT_EQ(do_clunk(cfd2, /*tag=*/2, /*fid=*/100), 0);
    close(cfd2);

    wake_and_join(&ctx, worker);
    STM_ASSERT_EQ(ctx.run_status, STM_OK);

    close(listen_fd);
    (void)unlink(g_sock_path);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── R95 regression tests ─────────────────────────────────────────── */

/* R95 P1-1: stm_stratumd_listen_unix MUST clamp the socket file's
 * mode tight (default 0600) so a local-user "any-can-connect" hole
 * doesn't exist. Janus has the same gate (R11 P1-1); replicating
 * here. */
STM_TEST(p9_socket_r95_p1_1_socket_mode_is_0600) {
    build_sock_path("r95_p1_1_mode");
    int fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(fd >= 0);

    struct stat st;
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_EQ(st.st_mode & 07777, (mode_t)0600);

    close(fd);
    (void)unlink(g_sock_path);
}

/* R95 P3-1: non-socket file at the listen path → -EEXIST refusal. */
STM_TEST(p9_socket_r95_p3_1_non_socket_refused) {
    build_sock_path("r95_p3_1_non_socket");
    /* Create a regular file at the path. */
    int rfd = open(g_sock_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    STM_ASSERT_TRUE(rfd >= 0);
    close(rfd);

    int fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_EQ(fd, -EEXIST);

    /* The pre-existing regular file must still be there (we refused
     * to clobber it). */
    struct stat st;
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISREG(st.st_mode));

    (void)unlink(g_sock_path);
}

/* A name that can be seen can be dialed. One thread makes the listener while
 * this one looks for the name with no sleep between the looks and dials the
 * moment it is there: a name there from bind() is dialed before listen(), and
 * that dial is refused. */
typedef struct {
    const char *path;
    int         fd;
    atomic_bool done;
} listen_race;

static void *listen_race_thread(void *p)
{
    listen_race *r = p;
    r->fd = stm_stratumd_listen_unix(r->path, 4, 0600, 0);
    atomic_store(&r->done, true);
    return NULL;
}

STM_TEST(p9_socket_name_is_there_only_once_it_listens) {
    build_sock_path("ready");
    struct sockaddr_un addr;
    tsock_addr(&addr, g_sock_path);
    char staged[sizeof g_sock_path + 32];
    snprintf(staged, sizeof staged, "%s.%ld", g_sock_path, (long)getpid());

    int dialed = 0, refused = 0, other = 0, left = 0;
    for (int i = 0; i < 400; i++) {
        listen_race r = { .path = g_sock_path, .fd = -1 };
        atomic_init(&r.done, false);
        pthread_t t;
        STM_ASSERT_EQ(pthread_create(&t, NULL, listen_race_thread, &r), 0);
        struct stat st;
        while (lstat(g_sock_path, &st) != 0 && !atomic_load(&r.done)) { }
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        STM_ASSERT_TRUE(c >= 0);
        if (connect(c, (struct sockaddr *)&addr, sizeof addr) == 0) dialed++;
        else if (errno == ECONNREFUSED) refused++;
        else other++;
        close(c);
        pthread_join(t, NULL);
        STM_ASSERT_TRUE(r.fd >= 0);
        if (lstat(staged, &st) == 0) left++;
        close(r.fd);
        (void)unlink(g_sock_path);
    }
    STM_ASSERT_EQ(refused, 0);
    STM_ASSERT_EQ(other, 0);
    STM_ASSERT_EQ(dialed, 400);
    /* Nothing stays at the name the socket was bound under. */
    STM_ASSERT_EQ(left, 0);
}

/* The socket is given its path only if the path is still free: one taken since
 * the look is left as it is, and nothing stays at the name the socket was bound
 * under. */
STM_TEST(p9_socket_publish_refuses_a_path_taken_since_the_look) {
    build_sock_path("taken");
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(fd >= 0);
    char staged[STM_UNIX_STAGED_MAX];
    STM_ASSERT_EQ(stm_unix_listen_staged(fd, g_sock_path, 0600, 4, staged, sizeof staged), 0);
    struct stat st;
    STM_ASSERT_EQ(lstat(staged, &st), 0);
    STM_ASSERT_TRUE(S_ISSOCK(st.st_mode));
    /* It listens, and the path is not there yet. */
    STM_ASSERT_TRUE(lstat(g_sock_path, &st) != 0 && errno == ENOENT);

    int rfd = open(g_sock_path, O_CREAT | O_WRONLY | O_EXCL, 0644);
    STM_ASSERT_TRUE(rfd >= 0);
    close(rfd);
    STM_ASSERT_EQ(stm_unix_listen_publish(fd, staged, g_sock_path), -EEXIST);
    close(fd);

    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISREG(st.st_mode));
    STM_ASSERT_TRUE(lstat(staged, &st) != 0 && errno == ENOENT);
    (void)unlink(g_sock_path);

    /* A socket there since the look is a daemon's that started beside this one. */
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(fd >= 0);
    STM_ASSERT_EQ(stm_unix_listen_staged(fd, g_sock_path, 0600, 4, staged, sizeof staged), 0);
    struct sockaddr_un addr;
    tsock_addr(&addr, g_sock_path);
    int other = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(other >= 0);
    STM_ASSERT_EQ(bind(other, (struct sockaddr *)&addr, sizeof addr), 0);
    STM_ASSERT_EQ(stm_unix_listen_publish(fd, staged, g_sock_path), -EADDRINUSE);
    close(fd);
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISSOCK(st.st_mode));
    STM_ASSERT_TRUE(lstat(staged, &st) != 0 && errno == ENOENT);
    close(other);
    (void)unlink(g_sock_path);
}

/* A daemon whose socket is at the path keeps it: a second listener is refused,
 * the first sees nothing of the look and can still be dialed, and its queue being
 * full changes nothing. Once no process holds the socket it is a dead daemon's,
 * and the next listener clears it. */
STM_TEST(p9_socket_listen_leaves_a_live_socket_and_clears_a_dead_one) {
    build_sock_path("live");
    int first = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(first >= 0);
    struct stat before, after;
    STM_ASSERT_EQ(lstat(g_sock_path, &before), 0);

    STM_ASSERT_EQ(stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0), -EADDRINUSE);
    STM_ASSERT_EQ(lstat(g_sock_path, &after), 0);
    STM_ASSERT_EQ(before.st_ino, after.st_ino);
    struct pollfd seen = { .fd = first, .events = POLLIN };
    STM_ASSERT_EQ(poll(&seen, 1, 0), 0);

    /* Dials nobody accepts, until one is turned away. */
    struct sockaddr_un addr;
    tsock_addr(&addr, g_sock_path);
    int held[64];
    int n_held = 0;
    bool full = false;
    while (n_held < 64 && !full) {
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        STM_ASSERT_TRUE(c >= 0);
        (void)fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK);
        if (connect(c, (struct sockaddr *)&addr, sizeof addr) == 0) {
            held[n_held++] = c;
        } else {
            full = true;
            close(c);
        }
    }
    STM_ASSERT_TRUE(full);
    STM_ASSERT_EQ(stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0), -EADDRINUSE);
    STM_ASSERT_EQ(lstat(g_sock_path, &after), 0);
    STM_ASSERT_EQ(before.st_ino, after.st_ino);
    for (int i = 0; i < n_held; i++) close(held[i]);

    close(first);
    int second = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(second >= 0);
    int c = connect_client(g_sock_path);
    STM_ASSERT_TRUE(c >= 0);
    close(c);
    close(second);
    (void)unlink(g_sock_path);

    /* Bound and not yet listening: a daemon's all the same. */
    int bound = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(bound >= 0);
    STM_ASSERT_EQ(bind(bound, (struct sockaddr *)&addr, sizeof addr), 0);
    STM_ASSERT_EQ(stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0), -EADDRINUSE);
    close(bound);
    (void)unlink(g_sock_path);
}

/* A listener's path goes before the listener is closed. Once it is, the next
 * listener at its path takes its socket for a dead daemon's and the path for
 * its own: what the first does after its close must not take the new one's
 * name. */
STM_TEST(p9_socket_a_listeners_end_leaves_the_next_ones_name) {
    build_sock_path("end");
    int first = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(first >= 0);
    stm_unix_listen_retire(first, g_sock_path);
    struct stat st;
    STM_ASSERT_TRUE(lstat(g_sock_path, &st) != 0 && errno == ENOENT);

    int second = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(second >= 0);
    close(first);
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISSOCK(st.st_mode));
    int c = connect_client(g_sock_path);
    STM_ASSERT_TRUE(c >= 0);
    close(c);
    close(second);
    (void)unlink(g_sock_path);
}

/* A socket file no process holds: what a daemon that was killed leaves. */
static void leave_dead_socket(const char *path)
{
    struct sockaddr_un addr;
    tsock_addr(&addr, path);
    int dead = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(dead >= 0);
    STM_ASSERT_EQ(bind(dead, (struct sockaddr *)&addr, sizeof addr), 0);
    close(dead);
}

/* A listener's end removes its path only while the file there is its own. A path
 * somebody removed under it, and another daemon then took, is that daemon's. */
STM_TEST(p9_socket_a_listeners_end_leaves_a_path_no_longer_its_own) {
    build_sock_path("notown");
    int first = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(first >= 0);
    STM_ASSERT_EQ(unlink(g_sock_path), 0);
    struct sockaddr_un addr;
    tsock_addr(&addr, g_sock_path);
    int other = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(other >= 0);
    STM_ASSERT_EQ(bind(other, (struct sockaddr *)&addr, sizeof addr), 0);
    STM_ASSERT_EQ(listen(other, 4), 0);

    stm_unix_listen_retire(first, g_sock_path);
    close(first);
    struct stat st;
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISSOCK(st.st_mode));
    int c = connect_client(g_sock_path);
    STM_ASSERT_TRUE(c >= 0);
    close(c);
    close(other);
    (void)unlink(g_sock_path);

    /* A file put where its socket was is left as well. */
    first = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(first >= 0);
    STM_ASSERT_EQ(unlink(g_sock_path), 0);
    int rfd = open(g_sock_path, O_CREAT | O_WRONLY | O_EXCL, 0644);
    STM_ASSERT_TRUE(rfd >= 0);
    close(rfd);
    stm_unix_listen_retire(first, g_sock_path);
    close(first);
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISREG(st.st_mode));
    (void)unlink(g_sock_path);
}

/* What a listener's end removes is told by its descriptor, and a number is used
 * again once its listener is closed. A socket bound on a number has nothing of
 * the listener that had it before: one closed without giving its path up would
 * else have the later one's end remove a name that was never its own. (Here the
 * name is the first one's dead socket; where file numbers are used again it
 * could be a running daemon's.) */
STM_TEST(p9_socket_a_descriptor_used_again_has_no_path_of_the_one_before) {
    build_sock_path("again");
    int first = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(first >= 0);
    close(first);
    struct stat st;
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);

    int second = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(second >= 0);
    if (second != first) {
        STM_ASSERT_EQ(dup2(second, first), first);
        close(second);
        second = first;
    }
    char other[sizeof g_sock_path + 8], staged[STM_UNIX_STAGED_MAX];
    snprintf(other, sizeof other, "%s.b", g_sock_path);
    STM_ASSERT_EQ(stm_unix_listen_staged(second, other, 0600, 4, staged, sizeof staged), 0);
    stm_unix_listen_retire(second, g_sock_path);
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISSOCK(st.st_mode));
    close(second);
    (void)unlink(staged);
    (void)unlink(g_sock_path);
}

/* Daemons started at once on one path take turns at the look at a socket found
 * there and its removal, by a lock on the path's directory. A listener that finds
 * no socket asks for no turn. One that finds one asks, waits for a turn another
 * holds, and not for good; and it gives its own turn up, whether it comes to
 * listen or is refused. */
static unsigned g_turns_asked;
static void count_turn(void) { g_turns_asked++; }

STM_TEST(p9_socket_listen_takes_its_turn_at_a_socket_alone_and_gives_it_up) {
    char dir[256];
    snprintf(dir, sizeof dir, "%s/stm_socktest_turn_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(dir) != NULL);
    char path[sizeof dir + 16];
    snprintf(path, sizeof path, "%s/s.sock", dir);
    int held = open(dir, O_RDONLY | O_DIRECTORY);
    STM_ASSERT_TRUE(held >= 0);

    /* Nothing at the path: no turn asked for, whoever keeps the lock. */
    STM_ASSERT_EQ(flock(held, LOCK_EX | LOCK_NB), 0);
    stm_unix_listen_test_turn_asked = count_turn;
    unsigned asked = g_turns_asked;
    int fd = stm_stratumd_listen_unix(path, 4, 0600, 0);
    STM_ASSERT_TRUE(fd >= 0);
    STM_ASSERT_EQ(g_turns_asked - asked, 0);
    STM_ASSERT_EQ(flock(held, LOCK_UN), 0);

    /* A running daemon's socket there: asked for, and given up by the one refused. */
    asked = g_turns_asked;
    STM_ASSERT_EQ(stm_stratumd_listen_unix(path, 4, 0600, 0), -EADDRINUSE);
    STM_ASSERT_EQ(g_turns_asked - asked, 1);
    STM_ASSERT_EQ(flock(held, LOCK_EX | LOCK_NB), 0);
    STM_ASSERT_EQ(flock(held, LOCK_UN), 0);
    stm_unix_listen_retire(fd, path);
    close(fd);

    /* A dead daemon's: asked for, and given up by the one that comes to listen. */
    leave_dead_socket(path);
    asked = g_turns_asked;
    fd = stm_stratumd_listen_unix(path, 4, 0600, 0);
    STM_ASSERT_TRUE(fd >= 0);
    STM_ASSERT_EQ(g_turns_asked - asked, 1);
    STM_ASSERT_EQ(flock(held, LOCK_EX | LOCK_NB), 0);
    stm_unix_listen_retire(fd, path);
    close(fd);

    /* Another holds the turn, and keeps it: waited for, and then gone on without. */
    leave_dead_socket(path);
    struct timespec began, ended;
    clock_gettime(CLOCK_MONOTONIC, &began);
    fd = stm_stratumd_listen_unix(path, 4, 0600, 0);
    clock_gettime(CLOCK_MONOTONIC, &ended);
    STM_ASSERT_TRUE(fd >= 0);
    long waited_ms = (long)(ended.tv_sec - began.tv_sec) * 1000 +
                     (ended.tv_nsec - began.tv_nsec) / 1000000;
    STM_ASSERT_TRUE(waited_ms >= 50);

    stm_unix_listen_test_turn_asked = NULL;
    close(held);
    stm_unix_listen_retire(fd, path);
    close(fd);
    STM_ASSERT_EQ(rmdir(dir), 0);
}

/* A turn can be waited for, so what is at the name is looked at again once one is
 * asked for: a file put there meanwhile is somebody's, left and refused as a file.
 * (On Linux a file answers the look as a dead socket does, and would be removed.) */
static const char *g_swap_path;
static void swap_socket_for_file(void)
{
    (void)unlink(g_swap_path);
    int fd = open(g_swap_path, O_CREAT | O_WRONLY | O_EXCL, 0644);
    if (fd >= 0) close(fd);
}

STM_TEST(p9_socket_listen_looks_again_once_it_has_asked_for_its_turn) {
    build_sock_path("relook");
    leave_dead_socket(g_sock_path);
    g_swap_path = g_sock_path;
    stm_unix_listen_test_turn_asked = swap_socket_for_file;
    int fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    stm_unix_listen_test_turn_asked = NULL;
    STM_ASSERT_EQ(fd, -EEXIST);
    struct stat st;
    STM_ASSERT_EQ(lstat(g_sock_path, &st), 0);
    STM_ASSERT_TRUE(S_ISREG(st.st_mode));
    if (fd >= 0) close(fd);
    (void)unlink(g_sock_path);
}

/* The turn is kept from the look to the removal: between the two, over a dead
 * daemon's socket, nobody else can take it. */
static const char *g_turn_dir;
static int g_turn_tried = -1;

static void try_the_turn(void)
{
    int fd = open(g_turn_dir, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return;
    g_turn_tried = flock(fd, LOCK_EX | LOCK_NB) == 0 ? 0 : errno;
    close(fd);
}

STM_TEST(p9_socket_turn_is_kept_from_the_look_to_the_removal) {
    char dir[256];
    snprintf(dir, sizeof dir, "%s/stm_socktest_kept_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(dir) != NULL);
    char path[sizeof dir + 16];
    snprintf(path, sizeof path, "%s/s.sock", dir);
    leave_dead_socket(path);

    g_turn_dir = dir;
    g_turn_tried = -1;
    stm_unix_listen_test_before_removal = try_the_turn;
    int fd = stm_stratumd_listen_unix(path, 4, 0600, 0);
    stm_unix_listen_test_before_removal = NULL;
    STM_ASSERT_TRUE(fd >= 0);
    STM_ASSERT_EQ(g_turn_tried, EWOULDBLOCK);

    stm_unix_listen_retire(fd, path);
    close(fd);
    STM_ASSERT_EQ(rmdir(dir), 0);
}

/* A whole stratumd, with /ctl/ on, whose start fails once its /ctl/ worker runs:
 * the worker is stopped and the run returns, whoever set the daemon's stop flag
 * or nobody, and nothing of the daemon is left. */
typedef struct {
    stm_stratumd_opts opts;
    stm_status        rc;
    atomic_bool       done;
} failing_run;

static void *failing_run_thread(void *arg)
{
    failing_run *r = arg;
    r->rc = stm_stratumd_run(&r->opts);
    atomic_store(&r->done, true);
    return NULL;
}

static const char *g_take_path;
static void take_the_path(void)
{
    int fd = open(g_take_path, O_CREAT | O_WRONLY | O_EXCL, 0600);
    if (fd >= 0) close(fd);
}

/* The run's status. A run still going after ten seconds is not coming back, and
 * its thread cannot be joined: the program ends there, failed. */
static stm_status failing_run_status(failing_run *r, const char *what)
{
    atomic_init(&r->done, false);
    r->rc = STM_OK;
    pthread_t tid;
    STM_ASSERT_EQ(pthread_create(&tid, NULL, failing_run_thread, r), 0);
    for (int i = 0; i < 1000 && !atomic_load(&r->done); i++) usleep(10 * 1000);
    if (!atomic_load(&r->done)) {
        fprintf(stderr, "  FAIL %s: stm_stratumd_run has not returned after 10 s\n", what);
        _exit(1);
    }
    pthread_join(tid, NULL);
    return r->rc;
}

/* A proxy for one session, whose client never comes: it gives up, takes its
 * socket away, and does not do so before its time. */
STM_TEST(p9_socket_a_single_session_without_a_client_ends) {
    char dir[256];
    snprintf(dir, sizeof dir, "%s/stm_socktest_alone_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(dir) != NULL);
    char path[sizeof dir + 16], coord[sizeof dir + 16];
    snprintf(path, sizeof path, "%s/home.sock", dir);
    snprintf(coord, sizeof coord, "%s/fs.sock", dir);
    static const char *const allowed[] = { "ds:someone" };

    failing_run r;
    memset(&r.opts, 0, sizeof r.opts);
    r.opts.client_mode             = true;
    r.opts.socket_path             = path;
    r.opts.coordinator_socket_path = coord;
    r.opts.datasets_allowed        = allowed;
    r.opts.n_datasets_allowed      = 1;
    r.opts.single_session          = true;
    r.opts.single_session_wait_ms  = 600;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    STM_ASSERT_EQ((int)failing_run_status(&r, "a session nobody comes to"), (int)STM_EBACKEND);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (long)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    STM_ASSERT_TRUE(ms >= 600);
    STM_ASSERT_EQ(access(path, F_OK), -1);
    STM_ASSERT_EQ(rmdir(dir), 0);
}

STM_TEST(p9_socket_stratumd_whose_start_fails_past_its_ctl_ends) {
    make_tmp("9p_sock_failing");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    char dir[256];
    snprintf(dir, sizeof dir, "%s/stm_socktest_fail_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(dir) != NULL);
    char fs_path[sizeof dir + 16], ctl_path[sizeof dir + 16];
    snprintf(fs_path, sizeof fs_path, "%s/fs.sock", dir);
    snprintf(ctl_path, sizeof ctl_path, "%s/ctl.sock", dir);
    struct stat st;
    atomic_bool stop;
    atomic_init(&stop, false);

    failing_run r;
    memset(&r.opts, 0, sizeof r.opts);
    r.opts.fs_path         = g_tmp_path;
    r.opts.keyfile_path    = g_key_path;
    r.opts.socket_path     = fs_path;
    r.opts.ctl_socket_path = ctl_path;
    r.opts.stop_flag       = &stop;

    /* Its path taken between the look and the last step, with no corvus consumer
     * to set the stop flag. */
    g_take_path = fs_path;
    stm_stratumd_test_before_publish = take_the_path;
    stm_status rc = failing_run_status(&r, "a path taken since the look");
    stm_stratumd_test_before_publish = NULL;
    STM_ASSERT_EQ((int)rc, (int)STM_EBACKEND);
    STM_ASSERT_FALSE(atomic_load(&stop));
    STM_ASSERT_EQ(lstat(fs_path, &st), 0);
    STM_ASSERT_TRUE(S_ISREG(st.st_mode));
    STM_ASSERT_EQ(unlink(fs_path), 0);
    STM_ASSERT_TRUE(lstat(ctl_path, &st) != 0 && errno == ENOENT);

    /* The same with a corvus consumer running, waiting for a corvus that is not
     * there. The consumer is stopped too, and its stop is what sets the daemon's
     * flag: the one sign of it to be had from here. */
    char corvus_path[sizeof dir + 16];
    snprintf(corvus_path, sizeof corvus_path, "%s/no-corvus", dir);
    r.opts.corvus_user          = "michael";
    r.opts.corvus_notify_socket = corvus_path;
    stm_stratumd_test_before_publish = take_the_path;
    rc = failing_run_status(&r, "a path taken since the look, a corvus consumer running");
    stm_stratumd_test_before_publish = NULL;
    STM_ASSERT_EQ((int)rc, (int)STM_EBACKEND);
    STM_ASSERT_TRUE(atomic_load(&stop));
    STM_ASSERT_EQ(unlink(fs_path), 0);
    STM_ASSERT_TRUE(lstat(ctl_path, &st) != 0 && errno == ENOENT);
    atomic_store(&stop, false);
    r.opts.corvus_notify_socket = NULL;

    /* A corvus consumer that cannot start, the stop flag never set. */
    r.opts.corvus_user = "michael\nthe-injector";
    rc = failing_run_status(&r, "a corvus consumer that cannot start");
    STM_ASSERT_TRUE(rc != STM_OK);
    STM_ASSERT_FALSE(atomic_load(&stop));

    /* A corvus consumer asked for with no stop flag at all. */
    r.opts.corvus_user = "michael";
    r.opts.stop_flag   = NULL;
    rc = failing_run_status(&r, "a corvus consumer and no stop flag");
    STM_ASSERT_EQ((int)rc, (int)STM_EINVAL);

    /* Neither path, nor the name the FS socket was bound under. */
    STM_ASSERT_EQ(rmdir(dir), 0);
}

/* The status of a run that should fail, and what it wrote to stderr (at
 * most cap - 1 bytes). A run still going after ten seconds is not coming
 * back: the program ends there, failed, saying so on the real stderr with
 * what the run had written. */
static void stratumd_stderr_of(failing_run *r, const char *what,
                               stm_status *rc, char *out, size_t cap)
{
    char path[256];
    snprintf(path, sizeof path, "%s/stm_socktest_err_XXXXXX", stm_test_dir());
    int fd = mkstemp(path);
    STM_ASSERT_TRUE(fd >= 0);
    out[0] = 0;
    if (fd < 0) return;
    fflush(stderr);
    int saved = dup(2);
    STM_ASSERT_TRUE(saved >= 0);
    if (saved < 0) { close(fd); unlink(path); return; }
    STM_ASSERT_EQ(dup2(fd, 2), 2);
    atomic_init(&r->done, false);
    r->rc = STM_OK;
    pthread_t tid;
    int pc = pthread_create(&tid, NULL, failing_run_thread, r);
    for (int i = 0; pc == 0 && i < 1000 && !atomic_load(&r->done); i++)
        usleep(10 * 1000);
    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    ssize_t n = pread(fd, out, cap - 1u, 0);
    out[n > 0 ? (size_t)n : 0u] = 0;
    close(fd);
    unlink(path);
    STM_ASSERT_EQ(pc, 0);
    if (pc == 0 && !atomic_load(&r->done)) {
        fprintf(stderr, "  FAIL %s: stm_stratumd_run has not returned after 10 s; "
                        "its stderr: %s\n", what, out);
        _exit(1);
    }
    if (pc == 0) pthread_join(tid, NULL);
    *rc = r->rc;
}

/* A volume whose records contradict each other: a start to write refuses and says how it can be
 * served; a read-only one names the files, each by one path on a line of its own, whatever is in
 * its name, how deep it is and how long, one that no directory has by its number, and is done
 * though a directory is in itself.
 * (The run ends there: its socket's directory is not there.) */
STM_TEST(p9_socket_stratumd_names_the_files_of_records_that_contradict) {
    make_tmp("9p_sock_twice");
    stm_fs_format_opts fo = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs_mount_opts mo = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    if (!fs) return;
#define NAME(s) (const uint8_t *)(s), (uint8_t)(sizeof(s) - 1u)
    /* Controls, one of them a lone byte, a sign that turns the line around, a longer form of
     * a control, letters, and a character that is cut short. */
#define ODD "tw\x1b[31mo\xc2\x9b\x9b" "2J\xe2\x80\xae" "\xc0\x9b\xc3\xa9\xf0\x9f\x90\xaf\xe2\x80"
#define ODD_SAID "tw?[31mo??2J???\xc3\xa9\xf0\x9f\x90\xaf??"
    enum { SOUND = 5, FILES };
    uint64_t root = 0, a, b, up, ino[FILES];
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root));
    STM_ASSERT_EQ(root, 1u);
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, 1, NAME("a"), 0755u, 0, 0, &a));
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, a, NAME("b"), 0755u, 0, 0, &b));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, b, NAME("one"), 0644u, 0, 0, &ino[0]));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, a, NAME(ODD), 0644u, 0, 0, &ino[1]));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, 1, NAME("three"), 0644u, 0, 0, &ino[2]));
    static uint8_t name[255];
    memset(name, 'n', sizeof name);
    up = 1;
    for (int i = 0; i < 70; i++) STM_ASSERT_OK(stm_fs_mkdir(fs, 1, up, name, 1, 0755u, 0, 0, &up));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, up, NAME("deep"), 0644u, 0, 0, &ino[3]));
    up = 1;
    for (int i = 0; i < 4; i++) STM_ASSERT_OK(stm_fs_mkdir(fs, 1, up, name, 255, 0755u, 0, 0, &up));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, up, NAME("long"), 0644u, 0, 0, &ino[4]));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, 1, NAME("sound"), 0644u, 0, 0, &ino[SOUND]));
    static uint8_t data[4096];
    for (int i = 0; i < FILES; i++) {
        memset(data, 'a' + i, sizeof data);
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino[i], 0, data, sizeof data));
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_extent_index *idx = stm_sync_extent_index(sync);
    stm_extent_record one, r;
    STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, ino[0], 0, &one));
    raw_claim(fs, 1, 8u, 8u);
    for (int i = 1; i < SOUND; i++) {
        STM_ASSERT_OK(stm_extent_lookup_at(idx, 1, ino[i], 0, &r));
        r.paddrs[0] = one.paddrs[0];
        STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
    }
    r.ino = ino[SOUND] + 1000u;
    STM_ASSERT_OK(stm_extent_put_for_test(idx, &r));
    STM_ASSERT_OK(stm_dirent_alloc(stm_sync_dirent_index(sync), 1, b, NAME("round"), a, 1u, STM_DT_DIR));
#undef NAME
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    static char err[65536];
    char nowhere[sizeof g_tmp_path + 16], number[64], deep[160], longer[1200];
    size_t at = (size_t)snprintf(deep, sizeof deep, ": /...");
    for (int i = 0; i < 64; i++) at += (size_t)snprintf(deep + at, sizeof deep - at, "/n");
    snprintf(deep + at, sizeof deep - at, "/deep\n");
    at = (size_t)snprintf(longer, sizeof longer, ": ");
    for (int i = 0; i < 4; i++) {
        longer[at++] = '/';
        memset(longer + at, 'n', 255);
        at += 255;
    }
    /* A line takes 1020 bytes, what it is about among them. */
    snprintf(longer + 1020u - strlen("dataset 1"), 8, "...\n");
    snprintf(nowhere, sizeof nowhere, "%s.none/fs.sock", g_tmp_path);
    snprintf(number, sizeof number, ": file number %llu, whose name was not found\n",
             (unsigned long long)(ino[SOUND] + 1000u));
    for (int read_only = 0; read_only < 2; read_only++) {
        atomic_bool stop;
        atomic_init(&stop, false);
        failing_run f;
        memset(&f.opts, 0, sizeof f.opts);
        f.opts.fs_path      = g_tmp_path;
        f.opts.keyfile_path = g_key_path;
        f.opts.socket_path  = nowhere;
        f.opts.stop_flag    = &stop;
        f.opts.read_only    = read_only;
        stm_status rc = STM_OK;
        stratumd_stderr_of(&f, read_only ? "read-only" : "to write", &rc, err, sizeof err);
        printf("  rc %d, stderr: %s", (int)rc, err);
        STM_ASSERT_EQ((int)rc, (int)(read_only ? STM_EBACKEND : STM_ECORRUPT));
        STM_ASSERT_EQ(strstr(err, "stratumd: with --read-only it is served") != NULL, !read_only);
        STM_ASSERT_EQ(strstr(err, "stratumd: 6 file(s) may be old in part") != NULL, (bool)read_only);
        const char *const line[] = { ": /a/b/one\n", ": /a/" ODD_SAID "\n", ": /three\n",
                                     deep, longer, number };
        for (size_t i = 0; i < sizeof line / sizeof line[0]; i++) {
            const char *const there = strstr(err, line[i]);
            STM_ASSERT_EQ(there != NULL, (bool)read_only);
            if (there) STM_ASSERT(strstr(there + 1, line[i]) == NULL);
        }
        /* And no line more: a file named by its path is not named by its number too. */
        size_t lines = 0;
        for (const char *l = err; (l = strstr(l, "stratumd:   dataset ")) != NULL; l++) lines++;
        STM_ASSERT_EQ(lines, read_only ? sizeof line / sizeof line[0] : 0u);
        STM_ASSERT(strstr(err, "sound") == NULL);
        STM_ASSERT(strstr(err, "more, not named") == NULL);
        STM_ASSERT(strchr(err, 0x1b) == NULL);
    }
#undef ODD
#undef ODD_SAID
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Every uberblock of the pool at g_tmp_path naming `cipher`. */
static void stamp_pool_cipher(uint8_t cipher)
{
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &bo, &d));
    if (!d) return;
    for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++)
        for (uint32_t si = 0; si < STM_UB_SLOTS_PER_LABEL; si++) {
            stm_uberblock ub;
            if (stm_sb_label_read(d, li, si, &ub) != STM_OK) continue;
            ub.ub_cipher = cipher;
            STM_ASSERT_OK(stm_sb_label_write(d, li, si, &ub));
        }
    stm_bdev_close(d);
}

/* Every uberblock of the pool at g_tmp_path re-stamped `version` (its csum
 * recomputed), or only the newest, written again as gen 40 in gen 40's
 * slot (label 0, slot 40). */
static void stamp_pool_version(uint32_t version, bool every)
{
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &bo, &d));
    if (!d) return;
    if (!every) {
        stm_uberblock ub;
        STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, NULL, NULL));
        STM_ASSERT(stm_load_le64(ub.ub_gen) < 38u);
        ub.ub_gen = stm_store_le64(40u);
        ub.ub_version = stm_store_le32(version);
        STM_ASSERT_OK(stm_sb_label_write(d, 0u, 40u, &ub));
    } else {
        for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++)
            for (uint32_t si = 0; si < STM_UB_SLOTS_PER_LABEL; si++) {
                stm_uberblock ub;
                if (stm_sb_label_read(d, li, si, &ub) != STM_OK) continue;
                ub.ub_version = stm_store_le32(version);
                STM_ASSERT_OK(stm_sb_label_write(d, li, si, &ub));
            }
    }
    stm_bdev_close(d);
}

/* stratumd on a pool another build wrote says so, with the version and the
 * slot, in place of its "unknown format" line: a newer build's (one
 * uberblock, gen 40 in label 0 slot 40), and an older one's (every
 * uberblock below the oldest version this build reads; the first in scan
 * order is gen 1's copy in label 0 slot 1). Control: every uberblock at
 * version 0, no build's, refuses with the same status and gets that line. */
STM_TEST(p9_socket_stratumd_names_another_builds_pool) {
    char dir[256];
    snprintf(dir, sizeof dir, "%s/stm_socktest_newer_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(dir) != NULL);
    char fs_path[sizeof dir + 16];
    snprintf(fs_path, sizeof fs_path, "%s/fs.sock", dir);
    static char err[65536];
    char newer_line[160], older_line[160];
    snprintf(newer_line, sizeof newer_line,
             "was written by a newer build of Stratum: uberblock version %u in "
             "label 0 slot 40", STM_UB_VERSION + 1u);
    snprintf(older_line, sizeof older_line,
             "was written by an older build of Stratum: uberblock version %u in "
             "label 0 slot 1", STM_UB_VERSION_MIN_COMPAT - 1u);
    static const char *const what[] = { "newer", "older", "version 0" };
    for (int leg = 0; leg < 3; leg++) {
        make_tmp(leg == 0 ? "9p_sock_newer" : leg == 1 ? "9p_sock_older"
                                                      : "9p_sock_v0");
        stm_fs_format_opts fopts = default_format_opts();
        STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
        if (leg == 0)      stamp_pool_version(STM_UB_VERSION + 1u, false);
        else if (leg == 1) stamp_pool_version(STM_UB_VERSION_MIN_COMPAT - 1u, true);
        else               stamp_pool_version(0u, true);
        atomic_bool stop;
        atomic_init(&stop, false);
        failing_run r;
        memset(&r.opts, 0, sizeof r.opts);
        r.opts.fs_path     = g_tmp_path;
        r.opts.keyfile_path = g_key_path;
        r.opts.socket_path = fs_path;
        r.opts.stop_flag   = &stop;
        stm_status rc = STM_OK;
        stratumd_stderr_of(&r, what[leg], &rc, err, sizeof err);
        printf("  %s: rc %d, stderr: %s", what[leg], (int)rc, err);
        STM_ASSERT_EQ((int)rc, (int)STM_EBADVERSION);
        bool newer = strstr(err, newer_line) != NULL;
        bool older = strstr(err, older_line) != NULL;
        bool generic = strstr(err, "an unknown format") != NULL;
        STM_ASSERT_EQ(newer, leg == 0);
        STM_ASSERT_EQ(older, leg == 1);
        STM_ASSERT_EQ(generic, leg == 2);
        unlink(g_tmp_path);
    }
    struct stat st;
    STM_ASSERT_TRUE(lstat(fs_path, &st) != 0 && errno == ENOENT);
    STM_ASSERT_EQ(rmdir(dir), 0);
}

/* A pool, or a key file, sealed with a cipher this build does not have is told so:
 * neither is damaged, and no other passphrase opens the key file. 2 is what the
 * second cipher was before its MAC changed. */
STM_TEST(p9_socket_stratumd_names_an_unknown_cipher) {
    char dir[256];
    snprintf(dir, sizeof dir, "%s/stm_socktest_cipher_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(dir) != NULL);
    char fs_path[sizeof dir + 16], key[sizeof dir + 16];
    snprintf(fs_path, sizeof fs_path, "%s/fs.sock", dir);
    snprintf(key, sizeof key, "%s/key", dir);
    static char err[65536];
    make_tmp("9p_sock_cipher");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stamp_pool_cipher(2u);
    STM_ASSERT_OK(stm_keyfile_generate_passphrase(key, "pw", 2));
    int fd = open(key, O_RDWR);
    STM_ASSERT_TRUE(fd >= 0);
    const uint8_t two = 2u;
    STM_ASSERT_EQ(pwrite(fd, &two, 1, 20), 1);
    close(fd);
    for (int leg = 0; leg < 2; leg++) {
        atomic_bool stop;
        atomic_init(&stop, false);
        failing_run r;
        memset(&r.opts, 0, sizeof r.opts);
        r.opts.fs_path      = g_tmp_path;
        r.opts.keyfile_path = leg == 0 ? g_key_path : key;
        if (leg == 1) {
            r.opts.keyfile_passphrase = "pw";
            r.opts.keyfile_passphrase_len = 2;
        }
        r.opts.socket_path = fs_path;
        r.opts.stop_flag   = &stop;
        stm_status rc = STM_OK;
        stratumd_stderr_of(&r, leg == 0 ? "pool" : "key", &rc, err, sizeof err);
        STM_ASSERT_EQ((int)rc, (int)STM_ENOTSUPPORTED);
        STM_ASSERT_EQ(strstr(err, "names a cipher or a redundancy") != NULL, leg == 0);
        STM_ASSERT_EQ(strstr(err, "key names a cipher this build") != NULL, leg == 1);
    }
    STM_ASSERT_EQ(unlink(key), 0);
    STM_ASSERT_EQ(rmdir(dir), 0);
}

/* The newest uberblock of the pool at g_tmp_path (its slot in *slot). */
static stm_uberblock pool_newest_ub(uint32_t *slot)
{
    stm_uberblock ub;
    memset(&ub, 0, sizeof ub);
    stm_bdev_open_opts bo = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &bo, &d));
    if (!d) return ub;
    STM_ASSERT_OK(stm_sb_mount_scan(d, &ub, NULL, slot));
    stm_bdev_close(d);
    return ub;
}

/* stratumd names a device smaller than its pool recorded (both sizes, and
 * the head copy recording them), and an uberblock whose recorded size does
 * not fit where its labels were read (a copy of the next generation in
 * labels 2 and 3 recording 4 MiB more). Control: every copy of the newest
 * uberblock moved out of its slot refuses with the second's status
 * (STM_ECORRUPT) and without its line. */
STM_TEST(p9_socket_stratumd_names_a_pool_its_device_does_not_fit) {
    char dir[256];
    snprintf(dir, sizeof dir, "%s/stm_socktest_fit_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(dir) != NULL);
    char fs_path[sizeof dir + 16];
    snprintf(fs_path, sizeof fs_path, "%s/fs.sock", dir);
    static char err[65536];
    static const char *const what[] = { "shrunk", "tail size", "misplaced" };
    const uint64_t shrunk = TEST_DEVICE_BYTES - UINT64_C(1024) * 1024u;
    for (int leg = 0; leg < 3; leg++) {
        make_tmp(leg == 0 ? "9p_sock_shrunk" : leg == 1 ? "9p_sock_tailsz"
                                                       : "9p_sock_misplaced");
        stm_fs_format_opts fopts = default_format_opts();
        STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
        uint32_t slot = 0;
        stm_uberblock ub = pool_newest_ub(&slot);
        uint64_t gen = stm_load_le64(ub.ub_gen);
        uint64_t lo[STM_LABELS_PER_DEVICE];
        STM_ASSERT_OK(stm_label_offsets(TEST_DEVICE_BYTES, lo));
        char line[256];
        stm_bdev_open_opts bo = stm_bdev_open_opts_default();
        stm_bdev *d = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &bo, &d));
        if (!d) return;
        if (leg == 0) {
            /* The backends only grow a device; shrink the file under no
             * handle. */
            stm_bdev_close(d);
            STM_ASSERT_EQ(truncate(g_tmp_path, (off_t)shrunk), 0);
            d = NULL;
            STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &bo, &d));
            if (!d) return;
            const stm_bdev_caps *caps = stm_bdev_caps_of(d);
            STM_ASSERT_TRUE(caps != NULL && caps->size_bytes == shrunk);
            snprintf(line, sizeof line,
                     "is %llu bytes, smaller than the %llu bytes the pool recorded "
                     "for it (uberblock in label 0 slot %u)",
                     (unsigned long long)shrunk,
                     (unsigned long long)TEST_DEVICE_BYTES, slot);
        } else if (leg == 1) {
            uint32_t next = (uint32_t)((gen + 1u) % STM_UB_SLOTS_PER_LABEL);
            ub.ub_gen = stm_store_le64(gen + 1u);
            le64 sz = stm_store_le64(TEST_DEVICE_BYTES + UINT64_C(4) * 1024u * 1024u);
            memcpy(ub.ub_roster + STM_UB_ROSTER_SIZE_OFF, sz.v, sizeof sz.v);
            STM_ASSERT_OK(stm_sb_label_write(d, 2u, next, &ub));
            STM_ASSERT_OK(stm_sb_label_write(d, 3u, next, &ub));
            snprintf(line, sizeof line,
                     "the uberblock of generation %llu in label 2 slot %u (byte "
                     "offset %llu) records no size, or another size, for this device",
                     (unsigned long long)(gen + 1u), next,
                     (unsigned long long)(lo[2] + (uint64_t)next * STM_UB_SIZE));
        } else {
            uint8_t buf[STM_UB_SIZE], zero[STM_UB_SIZE];
            memset(zero, 0, sizeof zero);
            uint32_t away = (slot + 5u) % STM_UB_SLOTS_PER_LABEL;
            for (uint32_t li = 0; li < STM_LABELS_PER_DEVICE; li++) {
                STM_ASSERT_OK(stm_bdev_read(d, lo[li] + (uint64_t)slot * STM_UB_SIZE,
                                            buf, sizeof buf));
                STM_ASSERT_OK(stm_bdev_write(d, lo[li] + (uint64_t)away * STM_UB_SIZE,
                                             buf, sizeof buf));
                STM_ASSERT_OK(stm_bdev_write(d, lo[li] + (uint64_t)slot * STM_UB_SIZE,
                                             zero, sizeof zero));
            }
            snprintf(line, sizeof line, "records no size, or another size");
        }
        stm_bdev_close(d);
        atomic_bool stop;
        atomic_init(&stop, false);
        failing_run r;
        memset(&r.opts, 0, sizeof r.opts);
        r.opts.fs_path     = g_tmp_path;
        r.opts.keyfile_path = g_key_path;
        r.opts.socket_path = fs_path;
        r.opts.stop_flag   = &stop;
        stm_status rc = STM_OK;
        stratumd_stderr_of(&r, what[leg], &rc, err, sizeof err);
        printf("  %s: rc %d, stderr: %s", what[leg], (int)rc, err);
        STM_ASSERT_EQ((int)rc, (int)(leg == 0 ? STM_ERANGE : STM_ECORRUPT));
        STM_ASSERT_EQ(strstr(err, line) != NULL, leg != 2);
        if (leg == 2)
            STM_ASSERT_TRUE(strstr(err, "smaller than the") == NULL);
        unlink(g_tmp_path);
    }
    struct stat st;
    STM_ASSERT_TRUE(lstat(fs_path, &st) != 0 && errno == ENOENT);
    STM_ASSERT_EQ(rmdir(dir), 0);
}

/* A socket left at the name the listener binds under first is a killed
 * process's, and is cleared; a file there is somebody's, and is left. */
STM_TEST(p9_socket_listen_clears_only_a_socket_from_its_staged_name) {
    build_sock_path("staged");
    char staged[sizeof g_sock_path + 32];
    snprintf(staged, sizeof staged, "%s.%ld", g_sock_path, (long)getpid());
    (void)unlink(staged);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    STM_ASSERT_TRUE(strlen(staged) < sizeof addr.sun_path);
    memcpy(addr.sun_path, staged, strlen(staged) + 1);
    int left = socket(AF_UNIX, SOCK_STREAM, 0);
    STM_ASSERT_TRUE(left >= 0);
    STM_ASSERT_EQ(bind(left, (struct sockaddr *)&addr, sizeof addr), 0);
    close(left);
    int fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(fd >= 0);
    struct stat st;
    STM_ASSERT_TRUE(lstat(staged, &st) != 0 && errno == ENOENT);
    close(fd);
    (void)unlink(g_sock_path);

    int rfd = open(staged, O_CREAT | O_WRONLY | O_EXCL, 0644);
    STM_ASSERT_TRUE(rfd >= 0);
    close(rfd);
    STM_ASSERT_EQ(stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0), -EEXIST);
    STM_ASSERT_EQ(lstat(staged, &st), 0);
    STM_ASSERT_TRUE(S_ISREG(st.st_mode));
    STM_ASSERT_TRUE(lstat(g_sock_path, &st) != 0 && errno == ENOENT);
    (void)unlink(staged);
}

/* A path that fits sun_path alone and leaves no room for a dot and the pid is
 * refused, with nothing made at it. */
STM_TEST(p9_socket_listen_path_with_no_room_to_stage_rejected) {
    char path[sizeof ((struct sockaddr_un *)0)->sun_path];
    int n = snprintf(path, sizeof path, "%s/stm_socktest_%d_", stm_test_dir(), (int)getpid());
    STM_ASSERT_TRUE(n > 0 && (size_t)n < sizeof path - 1);
    memset(path + n, 'a', sizeof path - 1 - (size_t)n);
    path[sizeof path - 1] = '\0';

    int fd = stm_stratumd_listen_unix(path, 4, 0600, 0);
    STM_ASSERT_EQ(fd, -ENAMETOOLONG);
    struct stat st;
    STM_ASSERT_TRUE(lstat(path, &st) != 0 && errno == ENOENT);
}

/* R95 P2-1: a slow-loris client (connects but never sends) must NOT
 * indefinitely block the serial accept loop. With idle_timeout_ms
 * set small (250 ms here for fast test), the daemon's serve_client
 * times out on the size-header read; serve_client returns STM_EIO,
 * accept loop frees up to accept the next client. */
STM_TEST(p9_socket_r95_p2_1_slow_loris_releases_slot) {
    make_tmp("9p_sock_r95_p2_1");
    build_sock_path("r95_p2_1_slow");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root_ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1u, 0755u, 0, 0, &root_ino));

    int listen_fd = stm_stratumd_listen_unix(g_sock_path, 4, 0600, 0);
    STM_ASSERT_TRUE(listen_fd >= 0);

    accept_ctx ctx = { .listen_fd = listen_fd, .fs = fs,
                        .idle_timeout_ms = 250u,    /* short for test */
                        .run_status = STM_EBACKEND };
    atomic_init(&ctx.stop_flag, false);
    pthread_t worker;
    STM_ASSERT_EQ(pthread_create(&worker, NULL, accept_loop_thread, &ctx), 0);

    /* Slow-loris: connect, send NOTHING, eventually close on test
     * exit. Worker's serve_client should time out on the size-header
     * read and return STM_EIO, freeing the accept slot. */
    int loris_fd = connect_client(g_sock_path);
    STM_ASSERT_TRUE(loris_fd >= 0);
    /* Wait long enough for the daemon's read to time out (idle
     * timeout = 250ms); 600ms gives 2.4× safety margin under
     * sanitizer/CI scheduling jitter. */
    struct timespec ts = { 0, 600 * 1000 * 1000 };
    nanosleep(&ts, NULL);

    /* A SECOND client must succeed even though loris is still
     * holding its connection — verifies the daemon released the
     * serial slot. */
    int cfd = connect_client(g_sock_path);
    STM_ASSERT_TRUE(cfd >= 0);
    STM_ASSERT_EQ(do_handshake(cfd, /*fid=*/100), 0);
    STM_ASSERT_EQ(do_clunk(cfd, /*tag=*/2, /*fid=*/100), 0);
    close(cfd);

    /* Now close the loris fd. */
    close(loris_fd);

    wake_and_join(&ctx, worker);
    STM_ASSERT_EQ(ctx.run_status, STM_OK);

    close(listen_fd);
    (void)unlink(g_sock_path);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A stop first shuts the reading side of each connection. What that does to a request
 * the client had already sent, and to one it sends next, is the kernel's to decide, and
 * two of them decide differently: Linux still hands over what was queued and refuses
 * what is sent next, macOS drops what was queued and takes what is sent next only to
 * drop it. ARCHITECTURE 15.8 says which, and this holds it to that. */
STM_TEST(p9_socket_a_request_already_sent_when_the_reading_side_is_shut) {
    int p[2];
    char buf[16];
    STM_ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, p), 0);
    void (*was)(int) = signal(SIGPIPE, SIG_IGN);
    STM_ASSERT_EQ(write(p[0], "sent", 4), 4);
    STM_ASSERT_EQ(shutdown(p[1], SHUT_RD), 0);
    ssize_t queued = read(p[1], buf, sizeof buf);
    errno = 0;
    ssize_t next = write(p[0], "next", 4);
    int next_errno = errno;
    ssize_t after = read(p[1], buf, sizeof buf);
#if defined(__linux__)
    STM_ASSERT_EQ(queued, 4);
    STM_ASSERT_EQ(next, -1);
    STM_ASSERT_EQ(next_errno, EPIPE);
#elif defined(__APPLE__)
    STM_ASSERT_EQ(queued, 0);
    STM_ASSERT_EQ(next, 4);
    (void)next_errno;
#else
    (void)queued;
    (void)next;
    (void)next_errno;
#endif
    STM_ASSERT_EQ(after, 0);
    /* A reply still goes out on either. */
    STM_ASSERT_EQ(write(p[1], "back", 4), 4);
    STM_ASSERT_EQ(read(p[0], buf, sizeof buf), 4);
    (void)signal(SIGPIPE, was);
    close(p[0]);
    close(p[1]);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* ────────────────────────────────────────────────────────────────────── */
/* A stop whose clients stay, where a connection has the one descriptor.  */
/* ────────────────────────────────────────────────────────────────────── */

/* A whole daemon that takes no second descriptor, over a pool with one file,
 * "gone". `workers` 1 is the serial loop. */
typedef struct {
    failing_run run;
    pthread_t   tid;
    atomic_bool stop;
    char        dir[256], fs_sock[272], ctl_sock[272];
    uint64_t    root, gone_ino;
    uint64_t    stop_ms;    /* when the stop was asked */
} stay_fix;

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void stay_make(stay_fix *f)
{
    memset(f, 0, sizeof *f);
    make_tmp("9p_sock_stay");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1u, 0777u, getuid(), getgid(), &f->root));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1u, f->root, (const uint8_t *)"gone", 4,
                                     S_IFREG | 0644u, getuid(), getgid(), &f->gone_ino));
    STM_ASSERT_OK(stm_fs_unmount(fs));

    snprintf(f->dir, sizeof f->dir, "%s/stm_socktest_stay_XXXXXX", stm_test_dir());
    STM_ASSERT_TRUE(mkdtemp(f->dir) != NULL);
    snprintf(f->fs_sock, sizeof f->fs_sock, "%s/fs.sock", f->dir);
    snprintf(f->ctl_sock, sizeof f->ctl_sock, "%s/ctl.sock", f->dir);
    atomic_init(&f->stop, false);
    atomic_init(&f->run.done, false);
    f->run.opts.fs_path         = g_tmp_path;
    f->run.opts.keyfile_path    = g_key_path;
    f->run.opts.socket_path     = f->fs_sock;
    f->run.opts.ctl_socket_path = f->ctl_sock;
    f->run.opts.stop_flag       = &f->stop;
    f->run.opts.system_uid      = getuid();
}

static void stay_run(stay_fix *f)
{
    STM_ASSERT_EQ(pthread_create(&f->tid, NULL, failing_run_thread, &f->run), 0);
}

static void stay_start_with(stay_fix *f, uint32_t workers, bool one_descriptor, bool read_only,
                            uint32_t interval_ms)
{
    stay_make(f);
    f->run.opts.fs_workers      = workers;
    f->run.opts.read_only       = read_only;
    f->run.opts.commit_interval_ms = interval_ms;
    stm_stratumd_test_one_descriptor = one_descriptor;
    stay_run(f);
}

static void stay_start_as(stay_fix *f, uint32_t workers, bool one_descriptor)
{
    stay_start_with(f, workers, one_descriptor, false, 0u);
}

static void stay_start(stay_fix *f, uint32_t workers)
{
    stay_start_as(f, workers, true);
}

static int stay_client(const char *path)
{
    int fd = -1;
    for (int i = 0; i < 20 && fd < 0; i++) fd = connect_client(path);
    STM_ASSERT_TRUE(fd >= 0);
    STM_ASSERT_EQ(do_handshake(fd, /*fid=*/100), 0);
    return fd;
}

static void stay_ask_stop(stay_fix *f)
{
    f->stop_ms = now_ms();
    atomic_store_explicit(&f->stop, true, memory_order_release);
}

/* Waits for the daemon's end with every client still connected, and says how long
 * after the asking it came. A run still going after ten seconds cannot be joined. */
static uint64_t stay_ended_with(stay_fix *f, const char *what, stm_status want)
{
    for (int i = 0; i < 1000 && !atomic_load(&f->run.done); i++) usleep(10 * 1000);
    if (!atomic_load(&f->run.done)) {
        fprintf(stderr, "  FAIL %s: the daemon has not stopped after 10 s\n", what);
        _exit(1);
    }
    uint64_t took = now_ms() - f->stop_ms;
    pthread_join(f->tid, NULL);
    stm_stratumd_test_one_descriptor = false;
    printf("  %s: stopped after %llu ms\n", what, (unsigned long long)took);
    STM_ASSERT_EQ((int)f->run.rc, (int)want);
    return took;
}

static uint64_t stay_ended(stay_fix *f, const char *what)
{
    return stay_ended_with(f, what, STM_OK);
}

static void stay_cleanup(stay_fix *f)
{
    STM_ASSERT_EQ(rmdir(f->dir), 0);
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static uint8_t *put_name(uint8_t *p, const char *name)
{
    uint16_t n = (uint16_t)strlen(name);
    pack_u16(p, n);
    memcpy(p + 2, name, n);
    return p + 2 + n;
}

static uint32_t frame_done(uint8_t *buf, const uint8_t *end, uint8_t type, uint16_t tag)
{
    uint32_t sz = (uint32_t)(end - buf);
    pack_u32(buf, sz);
    buf[4] = type;
    pack_u16(buf + 5, tag);
    return sz;
}

static uint32_t build_getattr(uint8_t *buf, uint16_t tag, uint32_t fid)
{
    pack_u32(buf + 7, fid);
    pack_u32(buf + 11, 0x7ffu);
    pack_u32(buf + 15, 0u);
    return frame_done(buf, buf + 19, STM_9P_TGETATTR, tag);
}

static uint32_t build_mkdir(uint8_t *buf, uint16_t tag, uint32_t dfid, const char *name)
{
    pack_u32(buf + 7, dfid);
    uint8_t *p = put_name(buf + 11, name);
    pack_u32(p, 0755u);
    pack_u32(p + 4, (uint32_t)getgid());
    return frame_done(buf, p + 8, STM_9P_TMKDIR, tag);
}

/* The answer's type, or a negative errno where the connection ended. */
static int ask(int fd, const uint8_t *req, uint32_t len)
{
    uint8_t  resp[1024];
    uint32_t rlen = 0;
    int rc = send_msg(fd, req, len);
    if (rc == 0) rc = recv_msg(fd, resp, sizeof resp, &rlen);
    return rc == 0 ? resp[4] : rc;
}

#define A_CLIENTS_GROUP 4711u

/* A file, a folder and a link, each made by a request that names A_CLIENTS_GROUP. */
static void make_three(int fd)
{
    uint8_t buf[128], *p;
    pack_u32(buf + 7, 100u);
    pack_u32(buf + 11, 101u);
    pack_u16(buf + 15, 0u);
    STM_ASSERT_EQ(ask(fd, buf, frame_done(buf, buf + 17, STM_9P_TWALK, 3)), STM_9P_RWALK);
    pack_u32(buf + 7, 101u);
    p = put_name(buf + 11, "file");
    pack_u32(p, 1u);
    pack_u32(p + 4, 0644u);
    pack_u32(p + 8, A_CLIENTS_GROUP);
    STM_ASSERT_EQ(ask(fd, buf, frame_done(buf, p + 12, STM_9P_TLCREATE, 3)), STM_9P_RLCREATE);
    pack_u32(buf + 7, 100u);
    p = put_name(buf + 11, "folder");
    pack_u32(p, 0755u);
    pack_u32(p + 4, A_CLIENTS_GROUP);
    STM_ASSERT_EQ(ask(fd, buf, frame_done(buf, p + 8, STM_9P_TMKDIR, 3)), STM_9P_RMKDIR);
    pack_u32(buf + 7, 100u);
    p = put_name(put_name(buf + 11, "link"), "file");
    pack_u32(p, A_CLIENTS_GROUP);
    STM_ASSERT_EQ(ask(fd, buf, frame_done(buf, p + 4, STM_9P_TSYMLINK, 3)), STM_9P_RSYMLINK);
}

/* Whose the three are, in the pool that the daemon has left. */
static void three_belong_to(const stay_fix *f, uint32_t uid, uint32_t gid)
{
    static const char *const names[] = { "file", "folder", "link" };
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    for (size_t i = 0; i < 3; i++) {
        struct stm_inode_value v = {0};
        uint64_t ino = 0;
        STM_ASSERT_OK(stm_fs_lookup(fs, 1u, f->root, (const uint8_t *)names[i],
                                    (uint8_t)strlen(names[i]), &ino));
        STM_ASSERT_OK(stm_fs_stat(fs, 1u, ino, &v));
        STM_ASSERT_EQ(stm_load_le32(v.si_uid), uid);
        STM_ASSERT_EQ(stm_load_le32(v.si_gid), gid);
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
}

/* A daemon that is told an owner for what it bakes gives both halves to all that is
 * made, and each half alone; one that is told nothing takes the peer and the group
 * that a request names. */
STM_TEST(p9_socket_a_baked_pool_has_the_owner_it_was_told) {
    static const struct { bool told; uint32_t uid, gid; } as[] = {
        { true,  4294967294u, 4294967293u },
        { true,  4294967294u, UINT32_MAX  },
        { true,  UINT32_MAX,  4294967293u },
        { false, UINT32_MAX,  UINT32_MAX  },
    };
    for (size_t i = 0; i < sizeof as / sizeof as[0]; i++) {
        stay_fix f;
        stay_make(&f);
        f.run.opts.fs_workers         = 1u;
        f.run.opts.bake_owner_enabled = as[i].told;
        f.run.opts.bake_owner_uid     = (uid_t)as[i].uid;
        f.run.opts.bake_owner_gid     = (gid_t)as[i].gid;
        stay_run(&f);
        int fd = stay_client(f.fs_sock);
        make_three(fd);
        close(fd);
        stay_ask_stop(&f);
        (void)stay_ended(&f, "a daemon that bakes");
        three_belong_to(&f, as[i].uid == UINT32_MAX ? (uint32_t)getuid() : as[i].uid,
                            as[i].gid == UINT32_MAX ? A_CLIENTS_GROUP : as[i].gid);
        stay_cleanup(&f);
    }
}

/* Opens "gone" and unlinks it: the open is then all that keeps it. */
static void open_and_unlink_gone(int fd)
{
    uint8_t buf[128];
    pack_u32(buf + 7, 100u);
    pack_u32(buf + 11, 101u);
    pack_u16(buf + 15, 1u);
    uint8_t *p = put_name(buf + 17, "gone");
    STM_ASSERT_EQ(ask(fd, buf, frame_done(buf, p, STM_9P_TWALK, 3)), STM_9P_RWALK);
    pack_u32(buf + 7, 101u);
    pack_u32(buf + 11, 0u);
    STM_ASSERT_EQ(ask(fd, buf, frame_done(buf, buf + 15, STM_9P_TLOPEN, 3)), STM_9P_RLOPEN);
    pack_u32(buf + 7, 100u);
    p = put_name(buf + 11, "gone");
    pack_u32(p, 0u);
    STM_ASSERT_EQ(ask(fd, buf, frame_done(buf, p + 4, STM_9P_TUNLINKAT, 3)), STM_9P_RUNLINKAT);
}

/* The pool as the daemon left it: whether `name` is there, and whether anything of
 * "gone" is, by its number. */
static void pool_after(const stay_fix *f, const char *name, bool *has, bool *gone_kept)
{
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    uint64_t ino = 0;
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    *has = stm_fs_lookup(fs, 1u, f->root, (const uint8_t *)name, (uint8_t)strlen(name),
                         &ino) == STM_OK;
    *gone_kept = stm_fs_stat(fs, 1u, f->gone_ino, &v) == STM_OK;
    STM_ASSERT_OK(stm_fs_unmount(fs));
}

/* The clock that this program and the daemon in it ask: the wall clock can be told to be
 * behind. What a condition variable compares a deadline with is the kernel's own. */
static _Atomic int g_wall_behind_s;
int clock_gettime(clockid_t id, struct timespec *ts)
{
#if defined(__APPLE__)
    const uint64_t ns = clock_gettime_nsec_np(id);
    if (ns == 0u) return -1;
    ts->tv_sec  = (time_t)(ns / 1000000000ull);
    ts->tv_nsec = (long)(ns % 1000000000ull);
#else
    if (syscall(SYS_clock_gettime, id, ts) != 0) return -1;
#endif
    if (id == CLOCK_REALTIME) ts->tv_sec -= atomic_load(&g_wall_behind_s);
    return 0;
}

/* Where a request stands while the daemon is at work on it. */
static atomic_bool g_park, g_parked;
static void park_mkdir(uint8_t type)
{
    if (type != STM_9P_TMKDIR) return;
    atomic_store(&g_parked, true);
    while (atomic_load(&g_park)) usleep(1000);
}
static void park_mkdir_pool(void *arg, uint16_t tag, uint8_t type)
{
    (void)arg; (void)tag;
    park_mkdir(type);
}
static void park_on(void)
{
    static const stm_fs_pool_test_hooks hooks = { .pre_handle = park_mkdir_pool };
    atomic_store(&g_parked, false);
    atomic_store(&g_park, true);
    stm_stratumd_test_in_request = park_mkdir;
    stm_fs_pool_set_test_hooks(&hooks);
}
static void park_off(void)
{
    stm_stratumd_test_in_request = NULL;
    stm_fs_pool_set_test_hooks(NULL);
}

static const uint32_t stay_workers[] = { 1u, 4u };

/* Clients of the fs and of /ctl/ that stay, and say nothing, do not hold a stop
 * up. What each left open goes as it goes when a client leaves: an unlinked file
 * held by an open alone is freed, not left for a later mount to find. What such a
 * client sends afterwards has no answer. */
STM_TEST(p9_socket_a_stop_does_not_wait_for_clients_that_stay) {
    for (int leg = 0; leg < 2; leg++) {
        stay_fix f;
        stay_start(&f, stay_workers[leg]);
        int fd  = stay_client(f.fs_sock);
        int ctl = stay_client(f.ctl_sock);
        open_and_unlink_gone(fd);
        stay_ask_stop(&f);
        (void)stay_ended(&f, leg ? "idle clients, pool" : "idle clients, serial");

        uint8_t buf[64];
        void (*was)(int) = signal(SIGPIPE, SIG_IGN);
        STM_ASSERT_TRUE(ask(fd, buf, build_getattr(buf, 5, 100u)) < 0);
        STM_ASSERT_TRUE(ask(ctl, buf, build_getattr(buf, 5, 100u)) < 0);
        (void)signal(SIGPIPE, was);
        close(fd);
        close(ctl);
        bool has = true, gone_kept = true;
        pool_after(&f, "gone", &has, &gone_kept);
        STM_ASSERT_FALSE(has);
        STM_ASSERT_FALSE(gone_kept);
        stay_cleanup(&f);
    }
}

/* The word "halt" in /ctl/halt is a stop asked over the wire: its writer has the
 * answer, and the clients that stay hold nothing up, where a connection has one
 * descriptor and where it has two. (That the pool is committed before the answer is
 * test_ctl_halt's: this daemon commits at its end in any case.) */
STM_TEST(p9_socket_a_written_halt_answers_and_stops) {
    for (int leg = 0; leg < 4; leg++) {
        stay_fix f;
        stay_start_as(&f, stay_workers[leg % 2], leg < 2);
        int fd  = stay_client(f.fs_sock);
        int ctl = stay_client(f.ctl_sock);
        uint8_t buf[128];
        STM_ASSERT_EQ(ask(fd, buf, build_mkdir(buf, 3, 100u, "kept")), STM_9P_RMKDIR);
        pack_u32(buf + 7, 100u);
        pack_u32(buf + 11, 101u);
        pack_u16(buf + 15, 1u);
        uint8_t *p = put_name(buf + 17, "halt");
        STM_ASSERT_EQ(ask(ctl, buf, frame_done(buf, p, STM_9P_TWALK, 3)), STM_9P_RWALK);
        pack_u32(buf + 7, 101u);
        pack_u32(buf + 11, 1u);   /* O_WRONLY */
        STM_ASSERT_EQ(ask(ctl, buf, frame_done(buf, buf + 15, STM_9P_TLOPEN, 3)), STM_9P_RLOPEN);
        pack_u32(buf + 7, 101u);
        pack_u32(buf + 11, 0u);
        pack_u32(buf + 15, 0u);
        pack_u32(buf + 19, 4u);
        memcpy(buf + 23, "halt", 4);
        f.stop_ms = now_ms();
        STM_ASSERT_EQ(ask(ctl, buf, frame_done(buf, buf + 27, STM_9P_TWRITE, 3)), STM_9P_RWRITE);
        (void)stay_ended(&f, leg % 2 ? "a written halt, pool" : "a written halt, serial");
        close(fd);
        close(ctl);
        bool has = false, gone_kept = false;
        pool_after(&f, "kept", &has, &gone_kept);
        STM_ASSERT_TRUE(has);
        STM_ASSERT_TRUE(gone_kept);
        stay_cleanup(&f);
    }
}

static void end_first_write_fails(stm_fs *fs)
{
    stm_bdev_inject_fail_after(stm_fs_bdev_for_test(fs), 1);
}
static void end_wedged_before(stm_fs *fs) { stm_fs_mark_wedged(fs); }

/* What was written and is not on the disk is lost at the end, and the daemon's status
 * says so: where its last commit fails, and where the pool was wedged before. One that
 * serves for reading alone has nothing to save. */
STM_TEST(p9_socket_an_end_without_a_save_is_no_clean_one) {
    static const struct { const char *what; void (*at_the_end)(stm_fs *); bool ro; stm_status want; bool kept; } legs[] = {
        { "a good end", NULL, false, STM_OK, true },
        { "the last commit fails", end_first_write_fails, false, STM_EWEDGED, false },
        { "wedged before", end_wedged_before, false, STM_EWEDGED, false },
        { "for reading alone", NULL, true, STM_OK, false },
        { "wedged, for reading alone", end_wedged_before, true, STM_OK, false },
    };
    for (size_t i = 0; i < sizeof legs / sizeof legs[0]; i++) {
        stay_fix f;
        stay_start_with(&f, stay_workers[i % 2], true, legs[i].ro, 0u);
        int fd = stay_client(f.fs_sock);
        uint8_t buf[128];
        if (!legs[i].ro)
            STM_ASSERT_EQ(ask(fd, buf, build_mkdir(buf, 3, 100u, "kept")), STM_9P_RMKDIR);
        stm_stratumd_test_at_the_end = legs[i].at_the_end;
        stay_ask_stop(&f);
        (void)stay_ended_with(&f, legs[i].what, legs[i].want);
        stm_stratumd_test_at_the_end = NULL;
        close(fd);
        bool has = !legs[i].kept, gone_kept = false;
        pool_after(&f, "kept", &has, &gone_kept);
        STM_ASSERT_EQ((int)has, (int)legs[i].kept);
        STM_ASSERT_TRUE(gone_kept);
        stay_cleanup(&f);
    }
}

/* Nothing is committed by the clock any more when the daemon makes its last commit and
 * asks what became of the pool: one that came behind that look could wedge it unseen. */
static _Atomic int g_end_clock;    /* 1: no commit while the end waited, -1: there was one */
static void end_waits_for_the_clock(stm_fs *fs)
{
    stm_fs_stats before, after;
    uint64_t ino = 0;
    bool still = stm_fs_create_file(fs, 1u, 1u, (const uint8_t *)"late", 4, S_IFREG | 0644u,
                                    getuid(), getgid(), &ino) == STM_OK
              && stm_fs_stats_get(fs, &before) == STM_OK;
    usleep(400 * 1000);
    still = still && stm_fs_stats_get(fs, &after) == STM_OK
                  && before.current_gen == after.current_gen;
    atomic_store(&g_end_clock, still ? 1 : -1);
}
STM_TEST(p9_socket_the_clock_commits_nothing_at_the_end) {
    stay_fix f;
    atomic_store(&g_end_clock, 0);
    stay_start_with(&f, 4u, true, false, 20u);
    STM_ASSERT_EQ((int)f.root, 1);
    int fd = stay_client(f.fs_sock);
    stm_stratumd_test_at_the_end = end_waits_for_the_clock;
    stay_ask_stop(&f);
    (void)stay_ended(&f, "a commit by the clock each 20 ms");
    stm_stratumd_test_at_the_end = NULL;
    close(fd);
    STM_ASSERT_EQ(atomic_load(&g_end_clock), 1);
    bool has = false, gone_kept = false;
    pool_after(&f, "late", &has, &gone_kept);
    STM_ASSERT_TRUE(has);
    stay_cleanup(&f);
}

/* A request in hand when the stop comes is finished and answered. Another client
 * that keeps asking meanwhile is not served on: its connection ends. */
STM_TEST(p9_socket_a_stop_answers_the_request_in_hand) {
    for (int leg = 0; leg < 2; leg++) {
        stay_fix f;
        stay_start(&f, stay_workers[leg]);
        int fd    = stay_client(f.fs_sock);
        int other = stay_client(f.fs_sock);
        uint8_t buf[128];
        uint32_t rlen = 0;
        park_on();
        STM_ASSERT_EQ(send_msg(fd, buf, build_mkdir(buf, 7, 100u, "kept")), 0);
        while (!atomic_load(&g_parked)) usleep(1000);
        stay_ask_stop(&f);

        void (*was)(int) = signal(SIGPIPE, SIG_IGN);
        int got = STM_9P_RGETATTR, answers = 0;
        while (got == STM_9P_RGETATTR && now_ms() - f.stop_ms < 1500u) {
            got = ask(other, buf, build_getattr(buf, 5, 100u));
            answers++;
            usleep(1000);
        }
        (void)signal(SIGPIPE, was);
        printf("  the other client: %d requests, the last %d\n", answers, got);
        STM_ASSERT_TRUE(got < 0);
        STM_ASSERT_FALSE(atomic_load(&f.run.done));

        atomic_store(&g_park, false);
        STM_ASSERT_EQ(recv_msg(fd, buf, sizeof buf, &rlen), 0);
        STM_ASSERT_EQ(buf[4], STM_9P_RMKDIR);
        (void)stay_ended(&f, leg ? "a request in hand, pool" : "a request in hand, serial");
        park_off();
        close(fd);
        close(other);
        bool has = false, gone_kept = false;
        pool_after(&f, "kept", &has, &gone_kept);
        STM_ASSERT_TRUE(has);
        STM_ASSERT_TRUE(gone_kept);
        stay_cleanup(&f);
    }
}

/* One that takes longer than the grace is waited for all the same: the fs is not
 * taken from under it, and what it did is in the pool. */
STM_TEST(p9_socket_a_stop_waits_for_a_slow_request) {
    for (int leg = 0; leg < 2; leg++) {
        stay_fix f;
        stay_start(&f, stay_workers[leg]);
        int fd = stay_client(f.fs_sock);
        uint8_t buf[128];
        park_on();
        STM_ASSERT_EQ(send_msg(fd, buf, build_mkdir(buf, 7, 100u, "slow")), 0);
        while (!atomic_load(&g_parked)) usleep(1000);
        stay_ask_stop(&f);
        usleep(3000 * 1000);
        STM_ASSERT_FALSE(atomic_load(&f.run.done));
        atomic_store(&g_park, false);
        (void)stay_ended(&f, leg ? "a slow request, pool" : "a slow request, serial");
        park_off();
        close(fd);
        bool has = false, gone_kept = false;
        pool_after(&f, "slow", &has, &gone_kept);
        STM_ASSERT_TRUE(has);
        stay_cleanup(&f);
    }
}

/* Asks until the daemon takes nothing more: it is then held in the write of an
 * answer to this client, which reads none. */
static void ask_and_never_read(int fd)
{
    uint8_t  buf[64];
    uint32_t len = 0, at = 0;
    uint16_t tag = 0;
    STM_ASSERT_EQ(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK), 0);
    for (;;) {
        if (at == len) {
            len = build_getattr(buf, tag = (uint16_t)((tag + 1u) % 60000u), 100u);
            at  = 0;
        }
        ssize_t n = write(fd, buf + at, len - at);
        if (n > 0) { at += (uint32_t)n; continue; }
        STM_ASSERT_TRUE(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
        struct pollfd pfd = { fd, POLLOUT, 0 };
        if (poll(&pfd, 1, 500) == 0) return;
    }
}

/* A client that reads none of its answers, or sends half a request, has the grace
 * and no more. That the whole of it is used shows that a request is in hand until
 * its answer is written, and from its first bytes. */
static void stuck_client_has_its_grace(int leg, int legs, bool one_descriptor)
{
    for (; leg < legs; leg++) {
        const bool half = leg >= 2;
        stay_fix f;
        stay_start_as(&f, stay_workers[leg % 2], one_descriptor);
        int fd = stay_client(f.fs_sock);
        if (half) {
            uint8_t buf[64];
            (void)build_getattr(buf, 5, 100u);
            STM_ASSERT_EQ(send_msg(fd, buf, 9u), 0);
            usleep(300 * 1000);     /* read before the stop */
        } else {
            ask_and_never_read(fd);
        }
        stay_ask_stop(&f);
        static const char *const what[] = {
            "answers not read, serial", "answers not read, pool",
            "half a request, serial", "half a request, pool" };
        STM_ASSERT_TRUE(stay_ended(&f, what[leg]) >= 2000u);
        close(fd);
        bool has = false, gone_kept = false;
        pool_after(&f, "gone", &has, &gone_kept);
        STM_ASSERT_TRUE(has);
        stay_cleanup(&f);
    }
}

STM_TEST(p9_socket_a_stop_gives_a_stuck_client_its_grace_and_no_more) {
    stuck_client_has_its_grace(0, 4, true);
}

/* The grace is not the wall clock's. A daemon that asked it here would have a deadline
 * long past by the time it waits, as after a step forward while it stops. */
STM_TEST(p9_socket_a_step_of_the_wall_clock_does_not_cut_the_grace) {
    struct timespec before, after;
    STM_ASSERT_EQ(clock_gettime(CLOCK_REALTIME, &before), 0);
    atomic_store(&g_wall_behind_s, 3600);
    STM_ASSERT_EQ(clock_gettime(CLOCK_REALTIME, &after), 0);
    STM_ASSERT_TRUE(after.tv_sec <= before.tv_sec - 3590);
    stuck_client_has_its_grace(2, 4, true);
    stuck_client_has_its_grace(0, 2, false);
    atomic_store(&g_wall_behind_s, 0);
}
#endif

STM_TEST_MAIN("9p_socket")
