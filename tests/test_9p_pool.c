/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_9p_pool — CF-2a: the stratumd per-connection dispatch pool
 * (src/cmd/stratumd/fs_pool.c; docs/cf-2-design.md §3 + §8).
 *
 * Drives stm_fs_pool_serve DIRECTLY over a socketpair with a raw-frame
 * client (the test_9p_socket idiom minus the accept loop). Determinism
 * for "flush an EXECUTING op" / worker overlap comes from the pool's
 * test hook (stm_fs_pool_set_test_hooks): pre_handle parks a chosen
 * tag set on a condvar until the test releases it — no timing
 * dependence anywhere (the flake-dismissal discipline).
 *
 * Invariants exercised: CF2-I1 (exactly one reply per admitted op,
 * zero for flushed-while-queued), CF2-I2 (Rflush ordering: an op that
 * ran replies first; a flushed-while-queued op never executes),
 * CF2-I4 (Tversion barrier),
 * CF2-I6 (frame gate), CF2-I7 (serial-vs-pool byte equivalence),
 * CF2-I8 (clean-EOF drain), CF2-I9 (a request with no room is behind the
 * closes sent before it).
 */
#include "tharness.h"
#include "test_fs_common.h"
#include "freed.h"

#include "../src/9p/server_internal.h"
#include "../src/cmd/stratumd/fs_pool.h"

#include <stratum/9p.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/inode.h>
#include <stratum/stratumd.h>
#include <stratum/types.h>

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ────────────────────────────────────────────────────────────────────── */
/* Wire helpers.                                                          */
/* ────────────────────────────────────────────────────────────────────── */

static void pack_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void pack_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void pack_u64(uint8_t *p, uint64_t v) {
    pack_u32(p, (uint32_t)v);
    pack_u32(p + 4, (uint32_t)(v >> 32));
}
static uint32_t load_u32(const uint8_t *p) {
    return (uint32_t)p[0]        | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t load_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static int send_all(int fd, const uint8_t *buf, uint32_t len)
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

/* Every wait on an expected event is bounded, so an event that never comes
 * fails the test instead of hanging the suite (the harness's asserts are
 * soft: a test runs on past a failure into its next wait, so a loop that
 * collects replies stops at its first failure). The pool answers in
 * microseconds; 2 s leaves a sanitizer's slowdown room and keeps a broken
 * pool's failed waits inside the binary's ctest TIMEOUT. */
#define WAIT_MS 2000

/* One read of at most n bytes, waiting at most WAIT_MS for the first. */
static ssize_t read_bounded(int fd, uint8_t *p, uint32_t n)
{
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, WAIT_MS);
        if (pr == 0) return -ETIMEDOUT;
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        return r < 0 ? -errno : r;
    }
}

/* Receive one frame. Returns 0, or -EPIPE when the peer closed (EOF, a
 * short frame, or the reset Linux delivers when the peer closed with our
 * bytes still unread), -ETIMEDOUT when no byte came for WAIT_MS, -errno
 * else. */
static int recv_frame(int fd, uint8_t *buf, uint32_t cap, uint32_t *out_len)
{
    uint32_t done = 0;
    while (done < 4u) {
        ssize_t n = read_bounded(fd, buf + done, 4u - done);
        if (n == 0 || n == -ECONNRESET) return -EPIPE;
        if (n < 0) return (int)n;
        done += (uint32_t)n;
    }
    uint32_t size = load_u32(buf);
    if (size < 7u || size > cap) return -EPROTO;
    while (done < size) {
        ssize_t n = read_bounded(fd, buf + done, size - done);
        if (n == 0 || n == -ECONNRESET) return -EPIPE;
        if (n < 0) return (int)n;
        done += (uint32_t)n;
    }
    *out_len = size;
    return 0;
}

/* Frame builders (into caller buf; return total size). */
static uint32_t build_tversion(uint8_t *buf, uint32_t msize)
{
    uint8_t *p = buf + 7;
    pack_u32(p, msize);       p += 4;
    pack_u16(p, 8);           p += 2;
    memcpy(p, "9P2000.L", 8); p += 8;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TVERSION;
    pack_u16(buf + 5, STM_9P_NOTAG);
    return sz;
}

static uint32_t build_tattach(uint8_t *buf, uint16_t tag, uint32_t fid)
{
    uint8_t *p = buf + 7;
    pack_u32(p, fid);           p += 4;
    pack_u32(p, STM_9P_NOFID);  p += 4;
    pack_u16(p, 0);             p += 2;   /* uname "" */
    pack_u16(p, 0);             p += 2;   /* aname "" */
    pack_u32(p, (uint32_t)-1);  p += 4;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TATTACH;
    pack_u16(buf + 5, tag);
    return sz;
}

static uint32_t build_tgetattr(uint8_t *buf, uint16_t tag, uint32_t fid)
{
    uint8_t *p = buf + 7;
    pack_u32(p, fid);                 p += 4;
    pack_u64(p, ~UINT64_C(0));        p += 8;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TGETATTR;
    pack_u16(buf + 5, tag);
    return sz;
}

static uint32_t build_tclunk(uint8_t *buf, uint16_t tag, uint32_t fid)
{
    uint8_t *p = buf + 7;
    pack_u32(p, fid); p += 4;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TCLUNK;
    pack_u16(buf + 5, tag);
    return sz;
}

static uint32_t build_tflush(uint8_t *buf, uint16_t tag, uint16_t oldtag)
{
    uint8_t *p = buf + 7;
    pack_u16(p, oldtag); p += 2;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TFLUSH;
    pack_u16(buf + 5, tag);
    return sz;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Pool fixture: fs + socketpair + a serve thread.                        */
/* ────────────────────────────────────────────────────────────────────── */

typedef struct {
    int            fd;         /* server side of the pair */
    stm_fs        *fs;
    uint32_t       workers;
    stm_status     rc;         /* pool_serve result */
    stm_9p_server *srv;
} serve_ctx;

static void *serve_thread(void *arg)
{
    serve_ctx *c = arg;
    if (c->workers < 2u) {      /* the serial loop, which closes the fd itself */
        c->rc = stm_stratumd_serve_client(c->fd, c->fs, getuid(), getgid(),
                                             STM_9P_MSIZE_DEFAULT,
                                             /*root_dataset=*/1u,
                                             /*idle_timeout_ms=*/0u, NULL);
        c->fd = -1;
        return NULL;
    }
    stm_status crc = stm_9p_server_create(c->fs, /*root_dataset=*/1u,
                                            getuid(), getgid(),
                                            STM_9P_MSIZE_DEFAULT, &c->srv);
    if (crc != STM_OK) { c->rc = crc; close(c->fd); c->fd = -1; return NULL; }
    c->rc = stm_fs_pool_serve(c->fd, c->srv, c->workers,
                                 getuid(), /*user_policy=*/NULL, /*conn=*/NULL);
    stm_9p_server_destroy(c->srv);
    c->srv = NULL;
    /* Mirror serve_client's teardown order (pool -> destroy -> close):
     * the client side must observe EOF once the pool is gone — the
     * fatal-path tests drain to EOF before joining. */
    close(c->fd);
    c->fd = -1;
    return NULL;
}

typedef struct {
    stm_fs    *fs;
    int        client_fd;
    serve_ctx  sc;
    pthread_t  tid;
} pool_fix;

/* Format + mount a fresh pool, init the root, socketpair, spawn the
 * pool serve thread. Returns false on fixture failure. */
static bool fix_up(pool_fix *fx, const char *tag, uint32_t workers)
{
    memset(fx, 0, sizeof *fx);
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    if (stm_fs_format(g_tmp_path, &fopts) != STM_OK) return false;
    stm_fs_mount_opts mopts = rw_mount_opts();
    if (stm_fs_mount(g_tmp_path, &mopts, &fx->fs) != STM_OK) return false;
    uint64_t root_ino = 0;
    if (stm_fs_init_dataset_root(fx->fs, 1u, 0755u, 0, 0,
                                    &root_ino) != STM_OK)
        return false;

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return false;
    fx->client_fd    = sv[0];
    fx->sc.fd        = sv[1];
    fx->sc.fs        = fx->fs;
    fx->sc.workers   = workers;
    fx->sc.rc        = STM_EBACKEND;
    if (pthread_create(&fx->tid, NULL, serve_thread, &fx->sc) != 0)
        return false;
    return true;
}

/* Close the client side (EOF to the pool), join, unmount. The serve
 * thread closes its own fd. The join is the one unbounded wait: a pool
 * that never exits is caught by the binary's ctest TIMEOUT, because
 * giving up on the join would leave a pool thread running against a
 * fixture (and a parked hook's stack) the test is about to free. */
static void fix_down(pool_fix *fx)
{
    if (fx->client_fd >= 0) close(fx->client_fd);
    (void)pthread_join(fx->tid, NULL);
    if (fx->fs) (void)stm_fs_unmount(fx->fs);
    stm_fs_pool_set_test_hooks(NULL);
    stm_9p_server_set_test_hooks(NULL, NULL);
}

/* Handshake over the client fd: Tversion + Tattach(fid). */
static int fix_handshake(pool_fix *fx, uint32_t fid)
{
    uint8_t  buf[512];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(buf, STM_9P_MSIZE_DEFAULT);
    if (send_all(fx->client_fd, buf, sz) != 0) return -1;
    if (recv_frame(fx->client_fd, buf, sizeof buf, &rlen) != 0) return -2;
    if (buf[4] != STM_9P_RVERSION) return -3;
    sz = build_tattach(buf, 1, fid);
    if (send_all(fx->client_fd, buf, sz) != 0) return -4;
    if (recv_frame(fx->client_fd, buf, sizeof buf, &rlen) != 0) return -5;
    if (buf[4] != STM_9P_RATTACH) return -6;
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Stall-hook controller (the determinism substrate).                     */
/* ────────────────────────────────────────────────────────────────────── */

#define STALL_MAX 8

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint16_t park_tags[STALL_MAX];
    int      n_park;
    bool     released;
    int      n_entered;
    uint16_t entered[STALL_MAX];
    bool     fatal_seen;        /* on_fatal fired (first dead latch) */
    bool     flush_waiting;     /* on_flush_wait fired */
} stall_ctl;

static void stall_init(stall_ctl *c, const uint16_t *tags, int n)
{
    memset(c, 0, sizeof *c);
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
    for (int i = 0; i < n && i < STALL_MAX; i++) c->park_tags[i] = tags[i];
    c->n_park = n;
}

static void stall_destroy(stall_ctl *c)
{
    pthread_mutex_destroy(&c->mu);
    pthread_cond_destroy(&c->cv);
}

static void stall_pre_handle(void *arg, uint16_t tag, uint8_t type)
{
    (void)type;
    stall_ctl *c = arg;
    pthread_mutex_lock(&c->mu);
    bool park = false;
    for (int i = 0; i < c->n_park; i++)
        if (c->park_tags[i] == tag) { park = true; break; }
    if (park) {
        if (c->n_entered < STALL_MAX) c->entered[c->n_entered] = tag;
        c->n_entered++;
        pthread_cond_broadcast(&c->cv);
        while (!c->released)
            pthread_cond_wait(&c->cv, &c->mu);
    }
    pthread_mutex_unlock(&c->mu);
}

static struct timespec wait_deadline(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += WAIT_MS / 1000;
    return ts;
}

/* Block until n ops are parked in the hook (WAIT_MS at most). */
static void stall_await_entered(stall_ctl *c, int n)
{
    struct timespec dl = wait_deadline();
    pthread_mutex_lock(&c->mu);
    while (c->n_entered < n)
        if (pthread_cond_timedwait(&c->cv, &c->mu, &dl) == ETIMEDOUT) break;
    int entered = c->n_entered;
    pthread_mutex_unlock(&c->mu);
    if (entered < n)
        stm_test_fail(__FILE__, __LINE__, "%d of %d ops parked", entered, n);
}

/* on_fatal hook + its waiter: order a park release strictly AFTER the
 * connection's dead latch. Runs under the POOL mutex — touches only
 * the ctl's own mutex (no lock-order interaction). */
static void stall_on_fatal(void *arg, stm_status rc)
{
    (void)rc;
    stall_ctl *c = arg;
    pthread_mutex_lock(&c->mu);
    c->fatal_seen = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void stall_await_fatal(stall_ctl *c)
{
    struct timespec dl = wait_deadline();
    pthread_mutex_lock(&c->mu);
    while (!c->fatal_seen)
        if (pthread_cond_timedwait(&c->cv, &c->mu, &dl) == ETIMEDOUT) break;
    bool seen = c->fatal_seen;
    pthread_mutex_unlock(&c->mu);
    if (!seen) stm_test_fail(__FILE__, __LINE__, "the connection never died");
}

/* on_flush_wait hook + its waiter: order a park release strictly AFTER a
 * Tflush found the parked op running, so the flush of an executing op
 * is driven, never raced against the op's completion. Runs under the
 * POOL mutex — touches only the ctl's own mutex. */
static void stall_on_flush_wait(void *arg, uint16_t oldtag)
{
    (void)oldtag;
    stall_ctl *c = arg;
    pthread_mutex_lock(&c->mu);
    c->flush_waiting = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void stall_await_flush_wait(stall_ctl *c)
{
    struct timespec dl = wait_deadline();
    pthread_mutex_lock(&c->mu);
    while (!c->flush_waiting)
        if (pthread_cond_timedwait(&c->cv, &c->mu, &dl) == ETIMEDOUT) break;
    bool seen = c->flush_waiting;
    pthread_mutex_unlock(&c->mu);
    if (!seen)
        stm_test_fail(__FILE__, __LINE__, "the Tflush never waited on its op");
}

static void stall_release(stall_ctl *c)
{
    pthread_mutex_lock(&c->mu);
    c->released = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

/* RC-4b: every parking test forces worker dispatch — a parked op that
 * the adaptive path ran INLINE would park the READER, so the test's
 * follow-up frame (Tflush / Tversion / the overlap partner) is never
 * read off the socket: some tests would hang, others (the barrier
 * ones) would pass vacuously with the reader parked instead of the
 * barrier waiting. Forcing dispatch preserves every test's original
 * worker-side semantics. */
static bool stall_force_dispatch(void *arg) { (void)arg; return true; }

static void stall_install(stall_ctl *c)
{
    static stm_fs_pool_test_hooks h;
    h = (stm_fs_pool_test_hooks){ .pre_handle     = stall_pre_handle,
                                  .force_dispatch = stall_force_dispatch,
                                  .on_flush_wait  = stall_on_flush_wait,
                                  .arg            = c };
    stm_fs_pool_set_test_hooks(&h);
}

/* CF-2b: park inside a 3-phase handler's unlocked (b) phase — the fid
 * pin(s) HELD, s->lock NOT held. Same park logic / controller as the
 * pool-level pre_handle stall, different hook point. The pool-side
 * hooks are ALSO installed (force only): the park is inside
 * stm_9p_server_handle, which the adaptive path would otherwise run
 * on the reader. */
static void bstall_phase_b(uint8_t type, uint16_t tag, void *arg)
{
    stall_pre_handle(arg, tag, type);
}

static void bstall_install(stall_ctl *c)
{
    stm_9p_server_set_test_hooks(bstall_phase_b, c);
    static stm_fs_pool_test_hooks h;
    h = (stm_fs_pool_test_hooks){ .force_dispatch = stall_force_dispatch,
                                  .arg            = c };
    stm_fs_pool_set_test_hooks(&h);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Tests.                                                                 */
/* ────────────────────────────────────────────────────────────────────── */

/* Pipelined mixed tags complete exactly once each (CF2-I1), any order. */
STM_TEST(p9_pool_pipeline_getattr_storm) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_storm", /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);

    enum { N = 24 };
    uint8_t buf[512];
    /* Send N Tgetattrs on the root fid, tags 100..100+N-1, without
     * reading a single reply (pipelining). */
    for (int i = 0; i < N; i++) {
        uint32_t sz = build_tgetattr(buf, (uint16_t)(100 + i), 0);
        STM_ASSERT_EQ(send_all(fx.client_fd, buf, sz), 0);
    }
    /* Collect N replies; every tag exactly once; every type Rgetattr. */
    int seen[N];
    memset(seen, 0, sizeof seen);
    for (int i = 0; i < N; i++) {
        uint32_t rlen = 0;
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
        uint16_t tag = load_u16(buf + 5);
        STM_ASSERT_TRUE(tag >= 100 && tag < 100 + N);
        seen[tag - 100]++;
    }
    for (int i = 0; i < N; i++) STM_ASSERT_EQ(seen[i], 1);

    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tclunk(buf, 9, 0)), 0);
    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RCLUNK);

    fix_down(&fx);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);   /* clean EOF */
}

/* Workers genuinely overlap: with 2 workers, two parked ops are inside
 * pre_handle SIMULTANEOUSLY — impossible under a serial loop. */
STM_TEST(p9_pool_workers_overlap) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[2] = { 200, 201 };
    stall_init(&st, park, 2);
    stall_install(&st);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_overlap", /*workers=*/2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[512];
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 200, 0)), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 201, 0)), 0);

    /* Both parked at once = two workers concurrently mid-request. */
    stall_await_entered(&st, 2);
    stall_release(&st);

    for (int i = 0; i < 2; i++) {
        uint32_t rlen = 0;
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    }

    fix_down(&fx);
    stall_destroy(&st);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* Tflush of an unknown oldtag: immediate Rflush (CF2-I2 trivial arm). */
STM_TEST(p9_pool_flush_unknown_tag) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_flush_unk", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[256];
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                             build_tflush(buf, 50, /*oldtag=*/999)), 0);
    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RFLUSH);
    STM_ASSERT_EQ(load_u16(buf + 5), 50);

    fix_down(&fx);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* Tflush of an EXECUTING op: the op ran, so its reply goes out, and the
 * Rflush follows it (CF2-I1 + I2). A reply the server drops after the op
 * ran hides a state change from the client -- a Twalk's new fid bound on
 * the server -- which flush(5) has the client honour. The connection
 * keeps working. */
STM_TEST(p9_pool_flush_executing_replies_first) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[1] = { 300 };
    stall_init(&st, park, 1);
    stall_install(&st);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_flush_exec", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[512];
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 300, 0)), 0);
    stall_await_entered(&st, 1);           /* tag 300 is EXECUTING */

    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                             build_tflush(buf, 51, 300)), 0);
    stall_await_flush_wait(&st);           /* the Tflush found 300 running */
    stall_release(&st);

    /* The flush met the op while it ran (a pool that drops a flushed
     * op's reply drops this one every time): the reply, then the
     * Rflush. */
    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 300);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RFLUSH);
    STM_ASSERT_EQ(load_u16(buf + 5), 51);

    /* Tag 300 is reusable; the connection still serves. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 300, 0)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 300);

    fix_down(&fx);
    stall_destroy(&st);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* Tflush of a QUEUED op: it NEVER executes and never replies; Rflush
 * arrives immediately even while workers stay parked (CF2-I2). */
STM_TEST(p9_pool_flush_queued_never_executes) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[2] = { 400, 401 };
    stall_init(&st, park, 2);
    stall_install(&st);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_flush_queued", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[512];
    /* Park BOTH workers. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 400, 0)), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 401, 0)), 0);
    stall_await_entered(&st, 2);

    /* Tag 402 can only sit QUEUED (no free worker). */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 402, 0)), 0);
    /* Flush it while queued: Rflush must arrive with the workers still
     * parked — the queued op is cancelled, not waited for. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                             build_tflush(buf, 52, 402)), 0);
    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RFLUSH);
    STM_ASSERT_EQ(load_u16(buf + 5), 52);

    stall_release(&st);

    /* Drain: exactly three replies remain (the two parked ops + a
     * sentinel) in ANY order — out-of-order completion is the pool's
     * contract. Tag 402 must NEVER appear (it was cancelled while
     * queued). */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 500, 0)), 0);
    bool seen_402 = false, seen_400 = false, seen_401 = false,
         seen_500 = false;
    for (int i = 0; i < 3; i++) {
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        uint16_t tag = load_u16(buf + 5);
        if (tag == 402) seen_402 = true;
        if (tag == 400) seen_400 = true;
        if (tag == 401) seen_401 = true;
        if (tag == 500) seen_500 = true;
    }
    STM_ASSERT_TRUE(!seen_402);
    STM_ASSERT_TRUE(seen_400);
    STM_ASSERT_TRUE(seen_401);
    STM_ASSERT_TRUE(seen_500);

    fix_down(&fx);
    stall_destroy(&st);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* 9P allows the client to reuse oldtag the moment Rflush arrives —
 * even while the cancelled corpse still occupies a slot (no worker has
 * popped it yet, both being parked). The reuse must NOT trip the
 * duplicate-tag gate (the self-audit F1 regression: the kernel
 * client's #845 flush-then-reuse discipline does exactly this). */
STM_TEST(p9_pool_tag_reuse_after_flush_of_queued) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[2] = { 450, 451 };
    stall_init(&st, park, 2);
    stall_install(&st);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_flush_reuse", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[512];
    uint32_t rlen = 0;
    /* Park both workers; queue tag 460; flush it. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 450, 0)), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 451, 0)), 0);
    stall_await_entered(&st, 2);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 460, 0)), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tflush(buf, 53, 460)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RFLUSH);

    /* Reuse tag 460 IMMEDIATELY — the corpse is still queued (workers
     * parked). Must be admitted, not connection-fatal. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 460, 0)), 0);
    stall_release(&st);

    /* Exactly three replies: 450, 451, and the REUSED 460 — once. */
    int got_460 = 0, got_parked = 0;
    for (int i = 0; i < 3; i++) {
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
        uint16_t tag = load_u16(buf + 5);
        if (tag == 460) got_460++;
        if (tag == 450 || tag == 451) got_parked++;
    }
    STM_ASSERT_EQ(got_460, 1);
    STM_ASSERT_EQ(got_parked, 2);

    fix_down(&fx);
    stall_destroy(&st);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* The kernel client's tags are TABLE INDICES: a synchronous op stream
 * reuses tag 0 on every single request, sending op N+1 the instant op
 * N's reply arrives. The completion path must unregister the tag
 * BEFORE the reply write, or the client's next same-tag op races the
 * worker's slot-free and trips the duplicate-tag gate (the boot-gate
 * F2 regression: probe46's mount death on the first pool-on boot).
 * 5000 iterations makes the pre-fix race land reliably on a loaded
 * host; post-fix it is structurally impossible. */
STM_TEST(p9_pool_synchronous_same_tag_reuse_storm) {
    pool_fix fx;
    /* RC-4b audit F2: this storm exists to hammer the WORKER
     * completion path (the REPLYING-retire-before-reply-write race,
     * the boot-gate F2 class). A synchronous client never has bytes
     * pending at admission, so the adaptive path would inline every
     * op and the storm would guard nothing — force dispatch. */
    stm_fs_pool_test_hooks h = { .force_dispatch = stall_force_dispatch };
    stm_fs_pool_set_test_hooks(&h);
    STM_ASSERT_TRUE(fix_up(&fx, "pool_tag0_storm", /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[512];
    uint32_t rlen = 0;
    for (int i = 0; i < 5000; i++) {
        uint32_t sz = build_tgetattr(buf, /*tag=*/0, 0);
        if (send_all(fx.client_fd, buf, sz) != 0) {
            stm_test_fail(__FILE__, __LINE__, "send failed at i=%d", i);
            break;
        }
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        if (rc != 0 || buf[4] != STM_9P_RGETATTR) {
            stm_test_fail(__FILE__, __LINE__,
                          "iteration %d: rc=%d type=%d (connection died"
                          " -- the tag-reuse completion race)",
                          i, rc, (int)buf[4]);
            break;
        }
    }

    fix_down(&fx);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* Tversion mid-pipeline: drains the in-flight op (its reply is
 * delivered FIRST), then Rversion; the fid table is reset (CF2-I4). */
STM_TEST(p9_pool_version_barrier) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[1] = { 600 };
    stall_init(&st, park, 1);
    stall_install(&st);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_version", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[512];
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 600, 0)), 0);
    stall_await_entered(&st, 1);

    /* Tversion while tag 600 executes. The reader must WAIT (barrier);
     * releasing the op lets it reply, then Rversion follows. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                             build_tversion(buf, STM_9P_MSIZE_DEFAULT)), 0);
    stall_release(&st);

    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 600);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RVERSION);

    /* h_version clunked every fid: the old fid 0 must now EBADF. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 601, 0)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RLERROR);

    fix_down(&fx);
    stall_destroy(&st);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* Duplicate in-flight tag: connection-fatal (protocol violation). */
STM_TEST(p9_pool_duplicate_tag_fatal) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[1] = { 700 };
    stall_init(&st, park, 1);
    stm_fs_pool_test_hooks h = { .pre_handle     = stall_pre_handle,
                                 .on_fatal       = stall_on_fatal,
                                 .force_dispatch = stall_force_dispatch,
                                 .arg            = &st };
    stm_fs_pool_set_test_hooks(&h);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_dup_tag", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    uint8_t buf[512];
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 700, 0)), 0);
    stall_await_entered(&st, 1);
    /* Same tag again while in flight — and provably STILL in flight
     * when the reader runs its dup-check: the first incarnation's
     * worker stays parked (slot pinned EXECUTING) until the fatal
     * latch is OBSERVED via the on_fatal hook. Releasing before that
     * races the reader — the losing interleave completes op #1 into
     * REPLYING first, the dup is then admitted as LEGAL tag reuse (the
     * F2 rule), the connection stays healthy, and the drain below
     * blocks forever (the ctest -j4 timeout that exposed this). */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 700, 0)), 0);
    stall_await_fatal(&st);
    stall_release(&st);

    /* The connection dies: whatever frames may still drain, the stream
     * must reach EOF. (The parked op's reply is skipped once the dead
     * latch is set; tolerate it racing the latch.) */
    uint32_t rlen = 0;
    int rc;
    do {
        rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
    } while (rc == 0);
    STM_ASSERT_EQ(rc, -EPIPE);

    fix_down(&fx);
    stall_destroy(&st);
    STM_ASSERT_EQ(fx.sc.rc, STM_EPROTOCOL);
}

/* Frame above the negotiated msize: connection-fatal (CF2-I6 gate). */
STM_TEST(p9_pool_oversize_frame_fatal) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_oversize", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    /* Claim a frame one byte over the negotiated msize. */
    uint8_t hdr[7];
    pack_u32(hdr, STM_9P_MSIZE_DEFAULT + 1u);
    hdr[4] = STM_9P_TGETATTR;
    pack_u16(hdr + 5, 800);
    STM_ASSERT_EQ(send_all(fx.client_fd, hdr, sizeof hdr), 0);

    uint8_t  buf[64];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), -EPIPE);

    fix_down(&fx);
    STM_ASSERT_EQ(fx.sc.rc, STM_EPROTOCOL);
}

/* Clean-EOF drain: pipeline a batch, half-close the send side, and
 * every reply must still arrive (CF2-I8). */
STM_TEST(p9_pool_clean_eof_drains_pipeline) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_eof_drain", 4));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    enum { N = 16 };
    uint8_t buf[512];
    for (int i = 0; i < N; i++) {
        uint32_t sz = build_tgetattr(buf, (uint16_t)(900 + i), 0);
        STM_ASSERT_EQ(send_all(fx.client_fd, buf, sz), 0);
    }
    STM_ASSERT_EQ(shutdown(fx.client_fd, SHUT_WR), 0);

    int got = 0;
    for (;;) {
        uint32_t rlen = 0;
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        if (rc == -EPIPE) break;
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
        got++;
    }
    STM_ASSERT_EQ(got, N);

    fix_down(&fx);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* Slot exhaustion back-pressure: with every worker parked, pipeline
 * far past the queue capacity; after release, EVERY op must complete
 * exactly once (no drops, reader unblocks) (CF2-I6). */
STM_TEST(p9_pool_backpressure_no_drops) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[2] = { 1000, 1001 };
    stall_init(&st, park, 2);
    stall_install(&st);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_backpressure", 2));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);

    /* Park both workers, then pipeline 80 more ops (> 64 slots): the
     * reader must block on admission and resume without losing any. */
    enum { EXTRA = 80 };
    uint8_t buf[512];
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 1000, 0)), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tgetattr(buf, 1001, 0)), 0);
    stall_await_entered(&st, 2);
    for (int i = 0; i < EXTRA; i++) {
        uint32_t sz = build_tgetattr(buf, (uint16_t)(1100 + i), 0);
        STM_ASSERT_EQ(send_all(fx.client_fd, buf, sz), 0);
    }
    stall_release(&st);

    int total = 0;
    int seen[EXTRA + 2];
    memset(seen, 0, sizeof seen);
    while (total < EXTRA + 2) {
        uint32_t rlen = 0;
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
        uint16_t tag = load_u16(buf + 5);
        int idx = -1;
        if (tag == 1000) idx = EXTRA;
        else if (tag == 1001) idx = EXTRA + 1;
        else if (tag >= 1100 && tag < 1100 + EXTRA) idx = tag - 1100;
        STM_ASSERT_TRUE(idx >= 0);
        if (idx >= 0) seen[idx]++;
        total++;
    }
    for (int i = 0; i < EXTRA + 2; i++) STM_ASSERT_EQ(seen[i], 1);

    fix_down(&fx);
    stall_destroy(&st);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
}

/* CF2-I7: the same synchronous script through the serial loop
 * (stm_stratumd_serve_client, workers=1 default) and the pool produces
 * byte-identical replies. */
typedef struct {
    int        fd;
    stm_fs    *fs;
    stm_status rc;
} serial_ctx;

static void *serial_thread(void *arg)
{
    serial_ctx *c = arg;
    /* serve_client closes the fd itself. idle_timeout=0 (tests drive
     * the wire synchronously). */
    c->rc = stm_stratumd_serve_client(c->fd, c->fs, getuid(), getgid(),
                                         STM_9P_MSIZE_DEFAULT,
                                         /*root_dataset=*/1u,
                                         /*idle_timeout_ms=*/0u, NULL);
    return NULL;
}

STM_TEST(p9_pool_serial_byte_equivalence) {
    /* One pool fixture; run the script three times against the SAME
     * mounted fs — the serial loop, the pool's INLINE path (hook-less:
     * a synchronous script inlines every op under RC-4b), and the
     * pool's WORKER path (force_dispatch) — and compare every reply
     * byte-for-byte against the serial leg (CF2-I7 for both pool
     * paths; RC-4b audit F3). */
    make_tmp("pool_equiv");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root_ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1u, 0755u, 0, 0, &root_ino));

    uint8_t  leg_replies[3][4][512];
    uint32_t leg_lens[3][4];

    /* The script: Tversion, Tattach, Tgetattr, Tclunk — synchronous
     * (one op at a time), so ordering is forced identical. */
    for (int leg = 0; leg < 3; leg++) {
        if (leg == 2) {
            static stm_fs_pool_test_hooks h = {
                .force_dispatch = stall_force_dispatch
            };
            stm_fs_pool_set_test_hooks(&h);
        }
        int sv[2];
        STM_ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
        pthread_t tid;
        serve_ctx  pc;
        serial_ctx sc;
        if (leg == 0) {
            sc.fd = sv[1]; sc.fs = fs; sc.rc = STM_EBACKEND;
            STM_ASSERT_EQ(pthread_create(&tid, NULL, serial_thread, &sc), 0);
        } else {
            memset(&pc, 0, sizeof pc);
            pc.fd = sv[1]; pc.fs = fs; pc.workers = 4;
            pc.rc = STM_EBACKEND;
            STM_ASSERT_EQ(pthread_create(&tid, NULL, serve_thread, &pc), 0);
        }

        uint8_t  (*replies)[512] = leg_replies[leg];
        uint32_t *lens           = leg_lens[leg];

        uint8_t  buf[512];
        uint32_t sz;

        sz = build_tversion(buf, STM_9P_MSIZE_DEFAULT);
        STM_ASSERT_EQ(send_all(sv[0], buf, sz), 0);
        STM_ASSERT_EQ(recv_frame(sv[0], replies[0], 512, &lens[0]), 0);

        sz = build_tattach(buf, 1, 0);
        STM_ASSERT_EQ(send_all(sv[0], buf, sz), 0);
        STM_ASSERT_EQ(recv_frame(sv[0], replies[1], 512, &lens[1]), 0);

        sz = build_tgetattr(buf, 2, 0);
        STM_ASSERT_EQ(send_all(sv[0], buf, sz), 0);
        STM_ASSERT_EQ(recv_frame(sv[0], replies[2], 512, &lens[2]), 0);

        sz = build_tclunk(buf, 3, 0);
        STM_ASSERT_EQ(send_all(sv[0], buf, sz), 0);
        STM_ASSERT_EQ(recv_frame(sv[0], replies[3], 512, &lens[3]), 0);

        close(sv[0]);
        pthread_join(tid, NULL);
        /* Both serve drivers close sv[1] themselves (serve_client by
         * contract; serve_thread mirrors it). */
    }

    for (int leg = 1; leg < 3; leg++) {
        for (int i = 0; i < 4; i++) {
            STM_ASSERT_EQ(leg_lens[0][i], leg_lens[leg][i]);
            if (leg_lens[0][i] == leg_lens[leg][i])
                STM_ASSERT_EQ(memcmp(leg_replies[0][i],
                                       leg_replies[leg][i],
                                       leg_lens[0][i]), 0);
        }
    }

    stm_fs_pool_set_test_hooks(NULL);
    STM_ASSERT_OK(stm_fs_unmount(fs));
}

/* ────────────────────────────────────────────────────────────────────── */
/* CF-2b — the s->lock 3-phase surgery + per-fid pin.                     */
/* ────────────────────────────────────────────────────────────────────── */

static uint32_t build_twalk_clone(uint8_t *buf, uint16_t tag,
                                     uint32_t fid, uint32_t newfid)
{
    uint8_t *p = buf + 7;
    pack_u32(p, fid);    p += 4;
    pack_u32(p, newfid); p += 4;
    pack_u16(p, 0);      p += 2;    /* nwname = 0 (clone) */
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TWALK;
    pack_u16(buf + 5, tag);
    return sz;
}

static uint32_t build_tlcreate(uint8_t *buf, uint16_t tag, uint32_t fid,
                                  const char *name, uint32_t flags,
                                  uint32_t mode)
{
    uint16_t nlen = (uint16_t)strlen(name);
    uint8_t *p = buf + 7;
    pack_u32(p, fid);        p += 4;
    pack_u16(p, nlen);       p += 2;
    memcpy(p, name, nlen);   p += nlen;
    pack_u32(p, flags);      p += 4;
    pack_u32(p, mode);       p += 4;
    pack_u32(p, 0);          p += 4;    /* gid */
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TLCREATE;
    pack_u16(buf + 5, tag);
    return sz;
}

static uint32_t build_twrite(uint8_t *buf, uint16_t tag, uint32_t fid,
                                uint64_t off, const void *data, uint32_t n)
{
    uint8_t *p = buf + 7;
    pack_u32(p, fid);      p += 4;
    pack_u64(p, off);      p += 8;
    pack_u32(p, n);        p += 4;
    memcpy(p, data, n);    p += n;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TWRITE;
    pack_u16(buf + 5, tag);
    return sz;
}

static uint32_t build_tread(uint8_t *buf, uint16_t tag, uint32_t fid,
                               uint64_t off, uint32_t count)
{
    uint8_t *p = buf + 7;
    pack_u32(p, fid);   p += 4;
    pack_u64(p, off);   p += 8;
    pack_u32(p, count); p += 4;
    uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TREAD;
    pack_u16(buf + 5, tag);
    return sz;
}

/* Expect NO bytes on fd within ms (poll returns 0). */
static bool fd_quiet_for(int fd, int ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    return poll(&pfd, 1, ms) == 0;
}

/* Clone root fid 0 -> fid, lcreate name O_RDWR 0644 (fid becomes the
 * open file), write payload at 0. Uses tags 90..92. */
static int fix_open_file(pool_fix *fx, uint32_t fid, const char *name,
                            const void *payload, uint32_t n)
{
    uint8_t  buf[512];
    uint32_t rlen = 0;
    if (send_all(fx->client_fd, buf,
                  build_twalk_clone(buf, 90, 0, fid)) != 0) return -1;
    if (recv_frame(fx->client_fd, buf, sizeof buf, &rlen) != 0) return -2;
    if (buf[4] != STM_9P_RWALK) return -3;
    if (send_all(fx->client_fd, buf,
                  build_tlcreate(buf, 91, fid, name,
                                  STM_9P_O_RDWR, 0644u)) != 0) return -4;
    if (recv_frame(fx->client_fd, buf, sizeof buf, &rlen) != 0) return -5;
    if (buf[4] != STM_9P_RLCREATE) return -6;
    if (n > 0) {
        if (send_all(fx->client_fd, buf,
                      build_twrite(buf, 92, fid, 0, payload, n)) != 0)
            return -7;
        if (recv_frame(fx->client_fd, buf, sizeof buf, &rlen) != 0) return -8;
        if (buf[4] != STM_9P_RWRITE) return -9;
    }
    return 0;
}

/* What the server keeps of its last requests and answers is wiped: a little at
 * once, more a while after, also when small requests keep coming, all of it at
 * the end, and no more than was written. The three ways that it serves: the serial loop, the
 * pool's reader, a worker. */
extern _Atomic int stm_stratumd_test_rest_ms;
extern void (*_Atomic stm_stratumd_test_wiped)(const uint8_t *b, uint32_t len);

enum { REST_BIG = 40000, REST_ANSWER = REST_BIG + 11, REST_REQUEST = 23, REST_BYTE = 0xa7 };

static struct {
    atomic_uint wipes, answers, requests, dirty;
    _Atomic uint32_t longest;
} g_wiped;

static void sees_wiped(const uint8_t *b, uint32_t len)
{
    uint32_t dirty = 0;
    for (uint32_t i = 0; i < len; i++) dirty += b[i] != 0u;
    atomic_fetch_add(&g_wiped.dirty, dirty != 0u);
    uint32_t was = atomic_load(&g_wiped.longest);
    while (len > was && !atomic_compare_exchange_weak(&g_wiped.longest, &was, len)) { }
    atomic_fetch_add(&g_wiped.answers, len == (uint32_t)REST_ANSWER);
    atomic_fetch_add(&g_wiped.requests, len == (uint32_t)REST_REQUEST);
    atomic_fetch_add(&g_wiped.wipes, 1u);
}

static bool rest_reads_back(pool_fix *fx, const uint8_t *in, uint8_t *frame, uint16_t tag)
{
    uint32_t rlen = 0;
    return send_all(fx->client_fd, frame, build_tread(frame, tag, 5, 0, REST_BIG)) == 0
        && recv_frame(fx->client_fd, frame, 65536, &rlen) == 0
        && frame[4] == STM_9P_RREAD && rlen == (uint32_t)REST_ANSWER
        && memcmp(frame + 11, in, REST_BIG) == 0;
}

typedef enum { REST_SHORT, REST_LONG, REST_SMALL_ONES_COME } rest_kind;

static void rest_case(const char *tag, uint32_t workers, bool dispatched, rest_kind kind)
{
    const bool long_rest = kind == REST_LONG;
    static uint8_t in[REST_BIG], frame[65536];
    static stm_fs_pool_test_hooks h = { .force_dispatch = stall_force_dispatch };
    memset(in, REST_BYTE, sizeof in);
    memset(&g_wiped, 0, sizeof g_wiped);
    stm_freed_look_for(REST_BYTE);
    stm_stratumd_test_rest_ms = long_rest ? 60000 : kind == REST_SHORT ? 1 : 200;
    stm_stratumd_test_wiped   = sees_wiped;
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, tag, workers));
    if (dispatched) stm_fs_pool_set_test_hooks(&h);
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);
    STM_ASSERT_EQ(fix_open_file(&fx, 5, "f", NULL, 0), 0);
    uint32_t rlen = 0;
    STM_ASSERT_EQ(send_all(fx.client_fd, frame,
                           build_twrite(frame, 1, 5, 0, in, REST_BIG)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, frame, sizeof frame, &rlen), 0);
    STM_ASSERT_EQ(frame[4], STM_9P_RWRITE);
    STM_ASSERT_TRUE(rest_reads_back(&fx, in, frame, 2));
    if (long_rest) {
        /* A second read right behind it: nobody paid for a wipe of the first. */
        STM_ASSERT_TRUE(rest_reads_back(&fx, in, frame, 3));
        STM_ASSERT_EQ(atomic_load(&g_wiped.answers), 0u);
        STM_ASSERT_TRUE(atomic_load(&g_wiped.longest) <= 4096u);
        STM_ASSERT_TRUE(atomic_load(&g_wiped.wipes) > 0u);
    } else {
        for (int ms = 0; ms < 30000 && atomic_load(&g_wiped.answers) == 0u; ms++) {
            if (kind == REST_SMALL_ONES_COME) {
                STM_ASSERT_EQ(send_all(fx.client_fd, frame, build_tgetattr(frame, 4, 0)), 0);
                STM_ASSERT_EQ(recv_frame(fx.client_fd, frame, sizeof frame, &rlen), 0);
                STM_ASSERT_EQ(frame[4], STM_9P_RGETATTR);
            }
            usleep(1000);
        }
        STM_ASSERT_TRUE(atomic_load(&g_wiped.answers) > 0u);
        /* It goes on. What the big request left is wiped too, by the reader's
         * own thread in the pool, and then a Tread is alone in its frame. */
        atomic_store(&g_wiped.requests, 0u);
        for (int ms = 0; ms < 30000 && atomic_load(&g_wiped.requests) == 0u; ms++) {
            STM_ASSERT_TRUE(rest_reads_back(&fx, in, frame, 3));
            usleep(1000);
        }
        STM_ASSERT_TRUE(atomic_load(&g_wiped.requests) > 0u);
    }
    fix_down(&fx);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
    STM_ASSERT_TRUE(stm_freed_looked_into() > 0u);
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    stm_freed_look_for(0u);
    STM_ASSERT_TRUE(atomic_load(&g_wiped.answers) >= 1u);          /* the end takes the rest */
    STM_ASSERT_EQ(atomic_load(&g_wiped.dirty), 0u);
    STM_ASSERT_TRUE(atomic_load(&g_wiped.longest) <= 65536u);
    stm_stratumd_test_wiped   = NULL;
    stm_stratumd_test_rest_ms = 100;
}

STM_TEST(p9_serial_at_rest_keeps_nothing)      { rest_case("rest_s", 1, false, REST_SHORT); }
STM_TEST(p9_pool_reader_at_rest_keeps_nothing) { rest_case("rest_r", 4, false, REST_SHORT); }
STM_TEST(p9_pool_worker_at_rest_keeps_nothing) { rest_case("rest_w", 4, true, REST_SHORT); }
STM_TEST(p9_serial_small_ones_keep_no_big_one) { rest_case("tick_s", 1, false, REST_SMALL_ONES_COME); }
STM_TEST(p9_pool_reader_small_ones_keep_no_big_one) { rest_case("tick_r", 4, false, REST_SMALL_ONES_COME); }
STM_TEST(p9_pool_worker_small_ones_keep_no_big_one) { rest_case("tick_w", 4, true, REST_SMALL_ONES_COME); }
STM_TEST(p9_serial_busy_pays_for_no_wipe)      { rest_case("busy_s", 1, false, REST_LONG); }
STM_TEST(p9_pool_reader_busy_pays_for_no_wipe) { rest_case("busy_r", 4, false, REST_LONG); }
STM_TEST(p9_pool_worker_busy_pays_for_no_wipe) { rest_case("busy_w", 4, true, REST_LONG); }

/* A worker that finds the next request waiting each time: its last answer goes
 * all the same. Requests with these tags stand still until they are let go. */
enum { STEP_TAG = 1000, STEPS = 3 };
typedef struct { atomic_bool at[STEPS], go[STEPS]; } step_ctl;

static void step_pre_handle(void *arg, uint16_t tag, uint8_t type)
{
    (void)type;
    step_ctl *c = arg;
    if (tag < STEP_TAG || tag >= STEP_TAG + STEPS) return;
    atomic_store(&c->at[tag - STEP_TAG], true);
    while (!atomic_load(&c->go[tag - STEP_TAG])) usleep(200);
}

static bool step_is_at(step_ctl *c, unsigned i)
{
    for (int ms = 0; ms < 30000 && !atomic_load(&c->at[i]); ms++) usleep(1000);
    return atomic_load(&c->at[i]);
}

STM_TEST(p9_pool_worker_that_never_waits_keeps_nothing)
{
    static uint8_t in[REST_BIG], frame[65536];
    static step_ctl c;
    static stm_fs_pool_test_hooks h = { .pre_handle     = step_pre_handle,
                                        .force_dispatch = stall_force_dispatch,
                                        .arg            = &c };
    memset(in, REST_BYTE, sizeof in);
    memset(&g_wiped, 0, sizeof g_wiped);
    stm_stratumd_test_rest_ms = 0;
    stm_stratumd_test_wiped   = sees_wiped;
    pool_fix fx;
    uint32_t rlen = 0;
    STM_ASSERT_TRUE(fix_up(&fx, "rest_q", /*workers=*/2));
    stm_fs_pool_set_test_hooks(&h);
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);
    STM_ASSERT_EQ(fix_open_file(&fx, 5, "f", NULL, 0), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, frame, build_twrite(frame, 1, 5, 0, in, REST_BIG)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, frame, sizeof frame, &rlen), 0);
    /* One worker stands still, the other has the read, and a third request is in
     * the queue for sure once the flush sent behind it is answered. */
    STM_ASSERT_EQ(send_all(fx.client_fd, frame, build_tgetattr(frame, STEP_TAG, 0)), 0);
    STM_ASSERT_TRUE(step_is_at(&c, 0));
    STM_ASSERT_EQ(send_all(fx.client_fd, frame, build_tread(frame, STEP_TAG + 1, 5, 0, REST_BIG)), 0);
    STM_ASSERT_TRUE(step_is_at(&c, 1));
    STM_ASSERT_EQ(send_all(fx.client_fd, frame, build_tgetattr(frame, STEP_TAG + 2, 0)), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, frame, build_tflush(frame, 7, /*oldtag=*/999)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, frame, sizeof frame, &rlen), 0);
    STM_ASSERT_EQ(frame[4], STM_9P_RFLUSH);
    STM_ASSERT_EQ(atomic_load(&g_wiped.answers), 0u);
    atomic_store(&c.go[1], true);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, frame, sizeof frame, &rlen), 0);
    STM_ASSERT_EQ(rlen, (uint32_t)REST_ANSWER);
    STM_ASSERT_TRUE(step_is_at(&c, 2));
    STM_ASSERT_EQ(atomic_load(&g_wiped.answers), 1u);
    atomic_store(&c.go[0], true);
    atomic_store(&c.go[2], true);
    for (unsigned i = 0; i < 2u; i++)
        STM_ASSERT_EQ(recv_frame(fx.client_fd, frame, sizeof frame, &rlen), 0);
    fix_down(&fx);
    STM_ASSERT_EQ(fx.sc.rc, STM_OK);
    stm_stratumd_test_wiped   = NULL;
    stm_stratumd_test_rest_ms = 100;
}

/* A client that goes in the middle of a Twrite: what had come of it is wiped
 * with everything else. */
static void cut_short_case(const char *tag, uint32_t workers)
{
    static uint8_t in[REST_BIG], frame[65536];
    memset(in, REST_BYTE, sizeof in);
    stm_freed_look_for(REST_BYTE);
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, tag, workers));
    STM_ASSERT_EQ(fix_handshake(&fx, 0), 0);
    STM_ASSERT_EQ(fix_open_file(&fx, 5, "f", NULL, 0), 0);
    (void)build_twrite(frame, 1, 5, 0, in, REST_BIG);
    STM_ASSERT_EQ(send_all(fx.client_fd, frame, REST_BIG - 9000u), 0);
    fix_down(&fx);
    STM_ASSERT_ERR(fx.sc.rc, STM_EIO);
    STM_ASSERT_TRUE(stm_freed_looked_into() > 0u);
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    stm_freed_look_for(0u);
}

STM_TEST(p9_serial_a_request_cut_short_leaves_nothing) { cut_short_case("cut_s", 1); }
STM_TEST(p9_pool_a_request_cut_short_leaves_nothing)   { cut_short_case("cut_p", 4); }

/* Tclunk must WAIT for a pinned fid: park a Tread mid-(b) (pin held),
 * send Tclunk on the same fid, prove the clunk does NOT complete while
 * the pin is held, then release and prove both complete correctly and
 * the fid is gone. Revert-proof: without h_clunk's busy-wait the
 * release memsets the slot under the parked op and its (c) unpin hits
 * the busy==0 abort tripwire (crash = test failure). */
STM_TEST(p9_pool_pin_read_clunk_waits) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_pin_clunk", /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);
    static const char payload[] = "thylacine";   /* 9 bytes, no NUL */
    STM_ASSERT_EQ(fix_open_file(&fx, 1, "pinf", payload, 9), 0);

    stall_ctl ctl;
    uint16_t park[] = { 200 };
    stall_init(&ctl, park, 1);
    bstall_install(&ctl);

    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tread(buf, 200, 1, 0, 64)), 0);
    stall_await_entered(&ctl, 1);       /* the read is mid-(b), pinned */

    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tclunk(buf, 201, 1)), 0);
    /* The clunk must be waiting on the pin — nothing may arrive. */
    STM_ASSERT_TRUE(fd_quiet_for(fx.client_fd, 150));

    stall_release(&ctl);
    /* Both replies arrive (wire order unspecified — the two workers'
     * writes race to the writer mutex after the pin drops). */
    bool got_read = false, got_clunk = false;
    for (int i = 0; i < 2; i++) {
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        uint16_t tag = load_u16(buf + 5);
        if (tag == 200) {
            STM_ASSERT_EQ(buf[4], STM_9P_RREAD);
            STM_ASSERT_EQ(load_u32(buf + 7), 9u);
            STM_ASSERT_EQ(memcmp(buf + 11, payload, 9), 0);
            got_read = true;
        } else {
            STM_ASSERT_EQ(tag, 201);
            STM_ASSERT_EQ(buf[4], STM_9P_RCLUNK);
            got_clunk = true;
        }
    }
    STM_ASSERT_TRUE(got_read);
    STM_ASSERT_TRUE(got_clunk);

    /* The fid is gone. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 202, 1)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(buf + 7), STM_9P_ECODE_EBADF);

    fix_down(&fx);
    stall_destroy(&ctl);
}

/* The pin is SHARED, not exclusive: two clone-walks from ONE source
 * fid to the SAME newfid park mid-(b) SIMULTANEOUSLY (source busy == 2
 * — the overlap proof), then their (c) phases serialize on the bind:
 * exactly one Rwalk binds the newfid, the loser gets EBADF. */
STM_TEST(p9_pool_pin_walk_walk_same_newfid) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_pin_ww", /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);

    stall_ctl ctl;
    uint16_t park[] = { 300, 301 };
    stall_init(&ctl, park, 2);
    bstall_install(&ctl);

    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_twalk_clone(buf, 300, 0, 7)), 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_twalk_clone(buf, 301, 0, 7)), 0);
    /* BOTH walks are parked inside (b) at once — two ops overlapping
     * on one pinned source fid. */
    stall_await_entered(&ctl, 2);
    stall_release(&ctl);

    int n_walk = 0, n_ebadf = 0;
    for (int i = 0; i < 2; i++) {
        int rc = recv_frame(fx.client_fd, buf, sizeof buf, &rlen);
        STM_ASSERT_EQ(rc, 0);
        if (rc != 0) break;
        uint16_t tag = load_u16(buf + 5);
        STM_ASSERT_TRUE(tag == 300 || tag == 301);
        if (buf[4] == STM_9P_RWALK) {
            n_walk++;
        } else {
            STM_ASSERT_EQ(buf[4], STM_9P_RLERROR);
            STM_ASSERT_EQ(load_u32(buf + 7), STM_9P_ECODE_EBADF);
            n_ebadf++;
        }
    }
    STM_ASSERT_EQ(n_walk, 1);
    STM_ASSERT_EQ(n_ebadf, 1);

    /* The winner's newfid is live. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 302, 7)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);

    fix_down(&fx);
    stall_destroy(&ctl);
}

/* Non-exclusivity the other way: while a Twrite is parked mid-(b) on
 * an open file fid, a Tgetattr on the SAME fid completes — same-fid
 * ops overlap under the shared pin instead of serializing. */
STM_TEST(p9_pool_pin_getattr_overlaps_parked_write) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_pin_ov", /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);
    STM_ASSERT_EQ(fix_open_file(&fx, 1, "ovf", NULL, 0), 0);

    stall_ctl ctl;
    uint16_t park[] = { 400 };
    stall_init(&ctl, park, 1);
    bstall_install(&ctl);

    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_twrite(buf, 400, 1, 0, "x", 1)), 0);
    stall_await_entered(&ctl, 1);       /* write parked, fid 1 pinned */

    /* The getattr must complete WHILE the write is parked. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 401, 1)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 401);

    stall_release(&ctl);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u16(buf + 5), 400);

    STM_ASSERT_EQ(send_all(fx.client_fd, buf, build_tclunk(buf, 402, 1)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RCLUNK);

    fix_down(&fx);
    stall_destroy(&ctl);
}

/* Tversion's quiesce barrier vs a PINNED op: the pool must drain the
 * pinned op before running h_version inline — h_version releases every
 * fid, and fid_release_locked abort-tripwires on busy > 0, so a
 * barrier hole is a crash, not a silent corruption. */
STM_TEST(p9_pool_pin_version_barrier_waits) {
    pool_fix fx;
    STM_ASSERT_TRUE(fix_up(&fx, "pool_pin_ver", /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);

    stall_ctl ctl;
    uint16_t park[] = { 500 };
    stall_init(&ctl, park, 1);
    bstall_install(&ctl);

    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 500, 0)), 0);
    stall_await_entered(&ctl, 1);       /* getattr parked, fid 0 pinned */

    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tversion(buf, STM_9P_MSIZE_DEFAULT)), 0);
    /* The barrier must hold Rversion back while the pin is live. */
    STM_ASSERT_TRUE(fd_quiet_for(fx.client_fd, 150));

    stall_release(&ctl);
    /* Drained reply first (its worker writes before the reader runs
     * h_version), then Rversion. */
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 500);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RVERSION);

    /* Tversion abandoned every fid. */
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 501, 0)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(buf + 7), STM_9P_ECODE_EBADF);

    fix_down(&fx);
    stall_destroy(&ctl);
}

/* ────────────────────────────────────────────────────────────────────── */
/* RC-4b adaptive dispatch (docs/rc-design.md RC-4b).                     */
/* ────────────────────────────────────────────────────────────────────── */

#define ADAPTIVE_MAX 8

typedef struct {
    pthread_mutex_t mu;
    pthread_t       thr[ADAPTIVE_MAX];   /* pre_handle thread, per fire */
    uint16_t        tags[ADAPTIVE_MAX];
    int             n;
    bool            force;               /* consulted per-admission */
    stall_ctl      *park;                /* optional stall forward */
} adaptive_ctl;

static void adaptive_init(adaptive_ctl *a, stall_ctl *park, bool force)
{
    memset(a, 0, sizeof *a);
    pthread_mutex_init(&a->mu, NULL);
    a->park  = park;
    a->force = force;
}

static void adaptive_destroy(adaptive_ctl *a)
{
    pthread_mutex_destroy(&a->mu);
}

static void adaptive_pre_handle(void *arg, uint16_t tag, uint8_t type)
{
    adaptive_ctl *a = arg;
    pthread_mutex_lock(&a->mu);
    if (a->n < ADAPTIVE_MAX) {
        a->thr[a->n]  = pthread_self();
        a->tags[a->n] = tag;
    }
    a->n++;
    pthread_mutex_unlock(&a->mu);
    if (a->park) stall_pre_handle(a->park, tag, type);
}

static bool adaptive_force(void *arg)
{
    adaptive_ctl *a = arg;
    pthread_mutex_lock(&a->mu);
    bool f = a->force;
    pthread_mutex_unlock(&a->mu);
    return f;
}

static void adaptive_set_force(adaptive_ctl *a, bool f)
{
    pthread_mutex_lock(&a->mu);
    a->force = f;
    pthread_mutex_unlock(&a->mu);
}

/* Was tag's pre_handle fired on thread `t`? Returns -1 if the tag was
 * never recorded, else 0/1. */
static int adaptive_fired_on(adaptive_ctl *a, uint16_t tag, pthread_t t)
{
    int r = -1;
    pthread_mutex_lock(&a->mu);
    int lim = a->n < ADAPTIVE_MAX ? a->n : ADAPTIVE_MAX;
    for (int i = 0; i < lim; i++)
        if (a->tags[i] == tag) { r = pthread_equal(a->thr[i], t) ? 1 : 0; }
    pthread_mutex_unlock(&a->mu);
    return r;
}

/* At depth 1 the op executes INLINE on the reader (= the serve
 * thread): its pre_handle thread equals fx.tid. Covers the Tattach
 * (the handshake's data op, also depth-0) and a Tgetattr. */
STM_TEST(p9_pool_adaptive_inline_at_depth1) {
    pool_fix fx;
    adaptive_ctl a;
    adaptive_init(&a, NULL, /*force=*/false);
    stm_fs_pool_test_hooks h = { .pre_handle     = adaptive_pre_handle,
                                 .force_dispatch = adaptive_force,
                                 .arg            = &a };
    stm_fs_pool_set_test_hooks(&h);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_adp_inline", /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);

    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 900, 0)), 0);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 900);

    /* Both depth-0 data ops ran on the reader thread — the Tattach
     * (tag 1, the handshake's data op) and the Tgetattr. */
    STM_ASSERT_EQ(adaptive_fired_on(&a, 1, fx.tid), 1);
    STM_ASSERT_EQ(adaptive_fired_on(&a, 900, fx.tid), 1);

    fix_down(&fx);
    adaptive_destroy(&a);
}

/* The PRODUCTION depth signal (RC-4b audit F1): two frames pre-buffered
 * in ONE write mean the first op's admission sees bytes pending on the
 * socket and dispatches to a worker — with NO force hook installed.
 * This is the test that fails on the self-starving n_inflight-only
 * gate (where the first op would inline on the reader and every
 * production op would follow, the pool degenerating to the serial
 * loop). The first op is parked via the stall forward to make the
 * assertion window deterministic; on a regression the thread assert
 * fails LOUDLY first and the test bails before any blocking recv. */
STM_TEST(p9_pool_adaptive_burst_dispatches) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[1] = { 920 };
    stall_init(&st, park, 1);
    adaptive_ctl a;
    adaptive_init(&a, &st, /*force=*/false);   /* NO forced dispatch */
    stm_fs_pool_test_hooks h = { .pre_handle     = adaptive_pre_handle,
                                 .force_dispatch = adaptive_force,
                                 .arg            = &a };
    stm_fs_pool_set_test_hooks(&h);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_adp_burst", /*workers=*/2));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);

    /* Both frames in one buffer, one write: at tag 920's admission the
     * socket still holds tag 921's bytes -> pending -> dispatch. The
     * one-write atomic-enqueue guarantee is SIZE-BOUNDED: both frames
     * must stay well under one skb/mbuf (~2 KiB) -- a multi-KB burst
     * can be queued piecewise on Linux and the pending sample could
     * see a partial first frame only (round-2 audit F1). */
    uint8_t  two[512];
    uint32_t sz1 = build_tgetattr(two, 920, 0);
    uint32_t sz2 = build_tgetattr(two + sz1, 921, 0);
    STM_ASSERT_EQ(send_all(fx.client_fd, two, sz1 + sz2), 0);

    stall_await_entered(&st, 1);        /* 920 is EXECUTING, parked */

    if (adaptive_fired_on(&a, 920, fx.tid) != 0) {
        /* Regression: 920 inlined on the reader (the parked thread IS
         * the reader) — 921 will never be read; bail without blocking. */
        stm_test_fail(__FILE__, __LINE__,
                      "burst head executed INLINE on the reader -- the "
                      "pending-bytes dispatch signal is dead (audit F1)");
        stall_release(&st);
        fix_down(&fx);
        stall_destroy(&st);
        adaptive_destroy(&a);
        return;
    }

    /* 920 is parked on a WORKER; the reader is free: 921 was read,
     * admitted at n_inflight >= 1, dispatched, and completes while 920
     * is still parked — its reply arrives first. */
    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 921);

    stall_release(&st);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 920);

    fix_down(&fx);
    stall_destroy(&st);
    adaptive_destroy(&a);
}

/* With an op EXECUTING, the next admission dispatches to a worker —
 * the adaptive check sees the pool busy. op1 (tag 910) is parked on a
 * worker via force_dispatch; force is then CLEARED, so op2 (tag 911)
 * dispatching anyway is attributable only to the busy branch (were the
 * pool idle, 911 would have run inline per the test above). 911's
 * reply arriving while 910 is still parked additionally re-proves the
 * worker overlap. */
STM_TEST(p9_pool_adaptive_dispatch_when_busy) {
    pool_fix fx;
    stall_ctl st;
    uint16_t park[1] = { 910 };
    stall_init(&st, park, 1);
    adaptive_ctl a;
    adaptive_init(&a, &st, /*force=*/true);
    stm_fs_pool_test_hooks h = { .pre_handle     = adaptive_pre_handle,
                                 .force_dispatch = adaptive_force,
                                 .arg            = &a };
    stm_fs_pool_set_test_hooks(&h);

    STM_ASSERT_TRUE(fix_up(&fx, "pool_adp_busy", /*workers=*/2));
    STM_ASSERT_EQ(fix_handshake(&fx, /*fid=*/0), 0);

    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 910, 0)), 0);
    stall_await_entered(&st, 1);        /* 910 parked on a worker */

    adaptive_set_force(&a, false);
    STM_ASSERT_EQ(send_all(fx.client_fd, buf,
                            build_tgetattr(buf, 911, 0)), 0);
    /* 911 completes while 910 is parked — its reply comes first. */
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 911);
    /* ...and it executed on a WORKER thread, not the reader. */
    STM_ASSERT_EQ(adaptive_fired_on(&a, 911, fx.tid), 0);

    stall_release(&st);
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(load_u16(buf + 5), 910);

    fix_down(&fx);
    stall_destroy(&st);
    adaptive_destroy(&a);
}

/* ────────────────────────────────────────────────────────────────────── */
/* CF2-I9: a request with no room is behind the closes sent before it.     */
/* ────────────────────────────────────────────────────────────────────── */

/* Parks tags before they are handled, each until it is let go; counts what
 * waits for older closes. */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t park, in, go;      /* bit k: tag ORD_TAG + k */
    uint32_t waits;             /* ... began to wait, */
    unsigned n_waits;           /* so many times in all */
    bool     died;
} order_ctl;

#define ORD_TAG 300u

static uint32_t ord_bit(uint16_t tag)
{
    return tag >= ORD_TAG && tag < ORD_TAG + 32u ? 1u << (tag - ORD_TAG) : 0u;
}

static void ord_pre_handle(void *arg, uint16_t tag, uint8_t type)
{
    (void)type;
    order_ctl *c = arg;
    const uint32_t b = ord_bit(tag);
    pthread_mutex_lock(&c->mu);
    c->in |= b;
    pthread_cond_broadcast(&c->cv);
    while ((c->park & b) != 0u && (c->go & b) == 0u)
        pthread_cond_wait(&c->cv, &c->mu);
    pthread_mutex_unlock(&c->mu);
}

static void ord_wait_hook(void *arg, uint16_t tag)
{
    order_ctl *c = arg;
    pthread_mutex_lock(&c->mu);
    c->waits |= ord_bit(tag);
    c->n_waits++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void ord_fatal(void *arg, stm_status rc)
{
    (void)rc;
    order_ctl *c = arg;
    pthread_mutex_lock(&c->mu);
    c->died = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

/* The hooks, with the tags of `park` (as bits) parked. */
static void ord_install(order_ctl *c, uint32_t park)
{
    memset(c, 0, sizeof *c);
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
    c->park = park;
    static stm_fs_pool_test_hooks h;
    h = (stm_fs_pool_test_hooks){ .pre_handle     = ord_pre_handle,
                                  .on_fatal       = ord_fatal,
                                  .force_dispatch = stall_force_dispatch,
                                  .on_order_wait  = ord_wait_hook,
                                  .arg            = c };
    stm_fs_pool_set_test_hooks(&h);
}

static void ord_let_go(order_ctl *c, uint32_t bits)
{
    pthread_mutex_lock(&c->mu);
    c->go |= bits;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

/* Until all of `bits` are in *what (WAIT_MS at most). */
static void ord_await(order_ctl *c, const uint32_t *what, uint32_t bits)
{
    struct timespec dl = wait_deadline();
    pthread_mutex_lock(&c->mu);
    while ((*what & bits) != bits)
        if (pthread_cond_timedwait(&c->cv, &c->mu, &dl) == ETIMEDOUT) break;
    const uint32_t got = *what & bits;
    pthread_mutex_unlock(&c->mu);
    if (got != bits)
        stm_test_fail(__FILE__, __LINE__, "only %x of %x came", got, bits);
}

static unsigned ord_waits(order_ctl *c)
{
    pthread_mutex_lock(&c->mu);
    const unsigned n = c->n_waits;
    pthread_mutex_unlock(&c->mu);
    return n;
}

static void ord_send(pool_fix *fx, const uint8_t *buf, uint32_t sz)
{
    STM_ASSERT_EQ(send_all(fx->client_fd, buf, sz), 0);
}

/* The next reply is of tag ORD_TAG + k and of `type`; its errno (0: none). */
static uint32_t ord_expect(pool_fix *fx, unsigned k, uint8_t type)
{
    uint8_t  buf[512];
    uint32_t rlen = 0;
    STM_ASSERT_EQ(recv_frame(fx->client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(load_u16(buf + 5), ORD_TAG + k);
    STM_ASSERT_EQ(buf[4], type);
    return type == STM_9P_RLERROR ? load_u32(buf + 7) : 0u;
}

/* A pool with open files on fids 1 to 4, of a byte each. */
static void ord_up(pool_fix *fx, const char *tag)
{
    STM_ASSERT_TRUE(fix_up(fx, tag, /*workers=*/4));
    STM_ASSERT_EQ(fix_handshake(fx, 0), 0);
    for (uint32_t f = 1; f <= 4u; f++) {
        char nm[2] = { (char)('a' + f), 0 };
        STM_ASSERT_EQ(fix_open_file(fx, f, nm, "x", 1), 0);
    }
}

static void ord_down(pool_fix *fx, order_ctl *c)
{
    fix_down(fx);
    pthread_mutex_destroy(&c->mu);
    pthread_cond_destroy(&c->cv);
}

/* A close that has not run yet, and a write sent after it: the write is
 * refused, answers nothing, and is tried again once the close has ended. A
 * later close it does not wait for. */
STM_TEST(p9_pool_a_write_with_no_room_waits_for_older_closes) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512];
    ord_up(&fx, "pool_ord_write");
    ord_install(&c, 1u | 4u);
    stm_fs_refuse_ops_for_test(fx.fs, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, buf, build_twrite(buf, ORD_TAG + 1u, 2, 0, "new", 3));
    ord_await(&c, &c.waits, 2u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG + 2u, 3));
    ord_await(&c, &c.in, 4u);
    STM_ASSERT_TRUE(fd_quiet_for(fx.client_fd, 50));
    ord_let_go(&c, 1u);
    (void)ord_expect(&fx, 0, STM_9P_RCLUNK);
    (void)ord_expect(&fx, 1, STM_9P_RWRITE);
    STM_ASSERT_TRUE(fd_quiet_for(fx.client_fd, 50));
    ord_let_go(&c, 4u);
    (void)ord_expect(&fx, 2, STM_9P_RCLUNK);
    STM_ASSERT_EQ(ord_waits(&c), 1u);
    ord_down(&fx, &c);
}

/* A close that ran as the write came up and has ended by the time it is
 * refused was one it could not see the end of: it is tried again too. */
STM_TEST(p9_pool_a_close_that_ends_as_a_write_is_refused_counts) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512];
    ord_up(&fx, "pool_ord_ends");
    ord_install(&c, 1u | 2u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, buf, build_twrite(buf, ORD_TAG + 1u, 2, 0, "new", 3));
    ord_await(&c, &c.in, 2u);
    ord_let_go(&c, 1u);
    (void)ord_expect(&fx, 0, STM_9P_RCLUNK);
    stm_fs_refuse_ops_for_test(fx.fs, 1u);
    ord_let_go(&c, 2u);
    (void)ord_expect(&fx, 1, STM_9P_RWRITE);
    ord_down(&fx, &c);
}

/* With no close before it, one refused answers so at once, whatever else
 * runs; and only once more behind a close that made no room. */
STM_TEST(p9_pool_a_write_with_no_room_says_so) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512];
    ord_up(&fx, "pool_ord_says");
    ord_install(&c, 1u | 4u | 8u);
    ord_send(&fx, buf, build_tgetattr(buf, ORD_TAG, 0));
    ord_await(&c, &c.in, 1u);
    stm_fs_refuse_ops_for_test(fx.fs, 1u);
    ord_send(&fx, buf, build_twrite(buf, ORD_TAG + 1u, 2, 0, "new", 3));
    STM_ASSERT_EQ(ord_expect(&fx, 1, STM_9P_RLERROR), STM_9P_ECODE_ENOSPC);
    ord_send(&fx, buf, build_twrite(buf, ORD_TAG + 2u, 2, 0, "new", 3));
    ord_await(&c, &c.in, 4u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG + 3u, 1));
    ord_await(&c, &c.in, 8u);
    stm_fs_refuse_ops_for_test(fx.fs, 1u);
    ord_let_go(&c, 4u);
    STM_ASSERT_EQ(ord_expect(&fx, 2, STM_9P_RLERROR), STM_9P_ECODE_ENOSPC);
    STM_ASSERT_EQ(ord_waits(&c), 0u);

    stm_fs_refuse_ops_for_test(fx.fs, 2u);
    ord_send(&fx, buf, build_twrite(buf, ORD_TAG + 4u, 2, 0, "new", 3));
    ord_await(&c, &c.waits, 16u);
    ord_let_go(&c, 8u);
    (void)ord_expect(&fx, 3, STM_9P_RCLUNK);
    STM_ASSERT_EQ(ord_expect(&fx, 4, STM_9P_RLERROR), STM_9P_ECODE_ENOSPC);
    ord_let_go(&c, 1u);
    (void)ord_expect(&fx, 0, STM_9P_RGETATTR);
    STM_ASSERT_EQ(ord_waits(&c), 1u);
    ord_down(&fx, &c);
}

/* An error that is not for want of room stands, whatever closes run. */
STM_TEST(p9_pool_another_error_waits_for_no_close) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512];
    ord_up(&fx, "pool_ord_other");
    ord_install(&c, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, buf, build_twrite(buf, ORD_TAG + 1u, 99, 0, "new", 3));
    STM_ASSERT_EQ(ord_expect(&fx, 1, STM_9P_RLERROR), STM_9P_ECODE_EBADF);
    STM_ASSERT_EQ(ord_waits(&c), 0u);
    ord_let_go(&c, 1u);
    (void)ord_expect(&fx, 0, STM_9P_RCLUNK);
    ord_down(&fx, &c);
}

static uint32_t build_txattrcreate(uint8_t *buf, uint16_t tag, uint32_t fid,
                                   const char *name, uint64_t size)
{
    const uint16_t nlen = (uint16_t)strlen(name);
    uint8_t *p = buf + 7;
    pack_u32(p, fid);      p += 4;
    pack_u16(p, nlen);     p += 2;
    memcpy(p, name, nlen); p += nlen;
    pack_u64(p, size);     p += 8;
    pack_u32(p, 0);        p += 4;
    const uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TXATTRCREATE;
    pack_u16(buf + 5, tag);
    return sz;
}

/* A close that writes an attribute has one try, for it gives its fid up: it
 * waits before it. Two of them wait in order, not for each other. */
STM_TEST(p9_pool_an_attributes_close_waits_for_older_closes) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512], val[8];
    uint32_t rlen = 0, vn = 0;
    uint64_t ino[2] = { 0, 0 };
    ord_up(&fx, "pool_ord_attr");
    STM_ASSERT_OK(stm_fs_lookup(fx.fs, 1u, 1u, (const uint8_t *)"c", 1,
                                &ino[0]));
    STM_ASSERT_OK(stm_fs_lookup(fx.fs, 1u, 1u, (const uint8_t *)"d", 1,
                                &ino[1]));
    for (uint32_t f = 2; f <= 3u; f++) {
        ord_send(&fx, buf, build_txattrcreate(buf, 80, f, "user.a", 3));
        STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
        STM_ASSERT_EQ(buf[4], STM_9P_RXATTRCREATE);
        ord_send(&fx, buf, build_twrite(buf, 81, f, 0, "val", 3));
        STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
        STM_ASSERT_EQ(buf[4], STM_9P_RWRITE);
    }
    ord_install(&c, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG + 1u, 2));
    ord_await(&c, &c.waits, 2u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG + 2u, 3));
    ord_await(&c, &c.waits, 4u);
    /* A plain close behind them all does not wait. */
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG + 3u, 4));
    (void)ord_expect(&fx, 3, STM_9P_RCLUNK);
    for (unsigned i = 0; i < 2u; i++)
        STM_ASSERT_ERR(stm_fs_getxattr(fx.fs, 1, ino[i],
                                       (const uint8_t *)"user.a", 6, val,
                                       sizeof val, &vn), STM_ENODATA);
    ord_let_go(&c, 1u);
    for (unsigned k = 0; k < 3u; k++) (void)ord_expect(&fx, k, STM_9P_RCLUNK);
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_fs_getxattr(fx.fs, 1, ino[i],
                                      (const uint8_t *)"user.a", 6, val,
                                      sizeof val, &vn));
        STM_ASSERT_EQ(vn, 3u);
    }
    STM_ASSERT_EQ(ord_waits(&c), 2u);
    ord_down(&fx, &c);
}

/* Refused after its wait, it says so: a second try would find no fid. */
STM_TEST(p9_pool_an_attributes_close_with_no_room_says_so) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512];
    uint32_t rlen = 0;
    ord_up(&fx, "pool_ord_attr_no");
    ord_send(&fx, buf, build_txattrcreate(buf, 80, 2, "user.a", 0));
    STM_ASSERT_EQ(recv_frame(fx.client_fd, buf, sizeof buf, &rlen), 0);
    STM_ASSERT_EQ(buf[4], STM_9P_RXATTRCREATE);
    ord_install(&c, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG + 1u, 2));
    ord_await(&c, &c.waits, 2u);
    stm_fs_refuse_ops_for_test(fx.fs, 1u);
    ord_let_go(&c, 1u);
    (void)ord_expect(&fx, 0, STM_9P_RCLUNK);
    STM_ASSERT_EQ(ord_expect(&fx, 1, STM_9P_RLERROR), STM_9P_ECODE_ENOSPC);
    ord_down(&fx, &c);
}

static uint32_t build_tsetattr(uint8_t *buf, uint16_t tag, uint32_t fid,
                               uint32_t valid, uint32_t mode, uint64_t size)
{
    uint8_t *p = buf + 7;
    pack_u32(p, fid);   p += 4;
    pack_u32(p, valid); p += 4;
    pack_u32(p, mode);  p += 4;
    memset(p, 0, 8);    p += 8;                     /* uid, gid */
    pack_u64(p, size);  p += 8;
    memset(p, 0, 32);   p += 32;                    /* the times */
    const uint32_t sz = (uint32_t)(p - buf);
    pack_u32(buf, sz);
    buf[4] = STM_9P_TSETATTR;
    pack_u16(buf + 5, tag);
    return sz;
}

/* A request that sets a size and a mode has one try, after the closes sent
 * before it: another client that finds the file cut, writes and is answered
 * does not have its bytes cut away by a second one. */
STM_TEST(p9_pool_a_setattr_of_several_has_one_try) {
    for (uint32_t refuse = 0; refuse < 2u; refuse++) {
        pool_fix fx;
        order_ctl c;
        uint8_t buf[512];
        uint64_t ino = 0;
        struct stm_inode_value v;
        ord_up(&fx, "pool_ord_setattr");
        STM_ASSERT_OK(stm_fs_lookup(fx.fs, 1u, 1u, (const uint8_t *)"c", 1,
                                    &ino));
        ord_install(&c, 1u);
        ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
        ord_await(&c, &c.in, 1u);
        ord_send(&fx, buf, build_tsetattr(buf, ORD_TAG + 1u, 2,
                                          STM_9P_SETATTR_SIZE |
                                          STM_9P_SETATTR_MODE, 0600u, 0));
        ord_await(&c, &c.waits, 2u);
        STM_ASSERT_OK(stm_fs_stat(fx.fs, 1u, ino, &v));
        STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)1);
        stm_fs_refuse_ops_for_test(fx.fs, refuse);
        ord_let_go(&c, 1u);
        (void)ord_expect(&fx, 0, STM_9P_RCLUNK);
        if (refuse == 0u) {
            (void)ord_expect(&fx, 1, STM_9P_RSETATTR);
            STM_ASSERT_OK(stm_fs_stat(fx.fs, 1u, ino, &v));
            STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)0);
            STM_ASSERT_EQ(stm_load_le32(v.si_mode) & 07777u, 0600u);
        } else {
            STM_ASSERT_EQ(ord_expect(&fx, 1, STM_9P_RLERROR),
                          STM_9P_ECODE_ENOSPC);
        }
        STM_ASSERT_EQ(ord_waits(&c), 1u);
        ord_down(&fx, &c);
    }
}

/* One that sets one thing runs beside the closes, and is tried again if it
 * found no room. */
STM_TEST(p9_pool_a_setattr_of_one_thing_is_tried_again) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512];
    ord_up(&fx, "pool_ord_setattr1");
    ord_install(&c, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, buf, build_tsetattr(buf, ORD_TAG + 1u, 2,
                                      STM_9P_SETATTR_MODE, 0600u, 0));
    (void)ord_expect(&fx, 1, STM_9P_RSETATTR);
    STM_ASSERT_EQ(ord_waits(&c), 0u);
    stm_fs_refuse_ops_for_test(fx.fs, 1u);
    ord_send(&fx, buf, build_tsetattr(buf, ORD_TAG + 2u, 2,
                                      STM_9P_SETATTR_MODE, 0640u, 0));
    ord_await(&c, &c.waits, 4u);
    ord_let_go(&c, 1u);
    (void)ord_expect(&fx, 0, STM_9P_RCLUNK);
    (void)ord_expect(&fx, 2, STM_9P_RSETATTR);
    STM_ASSERT_EQ(ord_waits(&c), 1u);
    ord_down(&fx, &c);
}

/* What waits as the connection dies is not tried again. */
STM_TEST(p9_pool_a_dead_connection_ends_the_wait) {
    pool_fix fx;
    order_ctl c;
    uint8_t buf[512];
    uint64_t ino = 0;
    ord_up(&fx, "pool_ord_dead");
    STM_ASSERT_OK(stm_fs_lookup(fx.fs, 1u, 1u, (const uint8_t *)"c", 1, &ino));
    ord_install(&c, 1u);
    stm_fs_refuse_ops_for_test(fx.fs, 1u);
    ord_send(&fx, buf, build_tclunk(buf, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, buf, build_twrite(buf, ORD_TAG + 1u, 2, 0, "longer", 6));
    ord_await(&c, &c.waits, 2u);
    memset(buf, 0, sizeof buf);                 /* a frame of no size: fatal */
    ord_send(&fx, buf, 7);
    struct timespec dl = wait_deadline();
    pthread_mutex_lock(&c.mu);
    while (!c.died)
        if (pthread_cond_timedwait(&c.cv, &c.mu, &dl) == ETIMEDOUT) break;
    STM_ASSERT_TRUE(c.died);
    pthread_mutex_unlock(&c.mu);
    ord_let_go(&c, 1u);
    (void)pthread_join(fx.tid, NULL);
    struct stm_inode_value v;
    STM_ASSERT_OK(stm_fs_stat(fx.fs, 1u, ino, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)1);
    close(fx.client_fd);
    STM_ASSERT_OK(stm_fs_unmount(fx.fs));
    stm_fs_pool_set_test_hooks(NULL);
    pthread_mutex_destroy(&c.mu);
    pthread_cond_destroy(&c.cv);
}

/* The whole of it, on a pool that is full: a file unlinked while it is open
 * holds the room, its close is sent, and the write sent right after it is
 * written, though it is tried before the close has begun. */
STM_TEST(p9_pool_a_write_after_a_close_finds_its_room) {
    pool_fix fx;
    order_ctl c;
    ord_up(&fx, "pool_ord_full");
    static uint8_t b[1u << 20], q[(1u << 15) + 64u];
    uint64_t big = 0, fill = 0, at = 0;
    STM_ASSERT_OK(stm_fs_lookup(fx.fs, 1u, 1u, (const uint8_t *)"b", 1, &big));
    for (unsigned i = 0; i < 64u; i++)
        STM_ASSERT_OK(stm_fs_write(fx.fs, 1u, big, i * 8192ull, b, 4096));
    STM_ASSERT_OK(stm_fs_commit(fx.fs));
    STM_ASSERT_OK(stm_fs_unlink(fx.fs, 1u, 1u, (const uint8_t *)"b", 1));
    STM_ASSERT_OK(stm_fs_create_file(fx.fs, 1u, 1u, (const uint8_t *)"fill", 4,
                                     0100644u, 0, 0, &fill));
    for (size_t step = sizeof b; step >= 4096u; step /= 4u)
        while (stm_fs_write(fx.fs, 1u, fill, at, b, step) == STM_OK)
            at += step;
    STM_ASSERT_OK(stm_fs_commit(fx.fs));
    STM_ASSERT_ERR(stm_fs_write(fx.fs, 1u, fill, at, b, 1u << 15), STM_ENOSPC);
    ord_install(&c, 1u);
    ord_send(&fx, q, build_tclunk(q, ORD_TAG, 1));
    ord_await(&c, &c.in, 1u);
    ord_send(&fx, q, build_twrite(q, ORD_TAG + 1u, 2, 4096, b, 1u << 15));
    ord_await(&c, &c.waits, 2u);
    ord_let_go(&c, 1u);
    (void)ord_expect(&fx, 0, STM_9P_RCLUNK);
    (void)ord_expect(&fx, 1, STM_9P_RWRITE);
    ord_down(&fx, &c);
}

STM_TEST_MAIN("9p pool (CF-2a/2b)")
