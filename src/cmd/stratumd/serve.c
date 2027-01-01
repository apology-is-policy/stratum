/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stratumd — Unix-socket transport for the Stratum 9P2000.L server
 * (P9-9P-4). See <stratum/stratumd.h> for the architecture summary.
 *
 * This file implements the three layers exposed in the public header:
 *   - stm_stratumd_listen_unix:   bind + listen socket creation.
 *   - stm_stratumd_serve_client:  per-connection serve loop.
 *   - stm_stratumd_accept_loop:   serial accept-and-serve driver.
 *   - stm_stratumd_run:           full daemon lifecycle (mount + listen
 *                                 + accept loop + unmount).
 */

#include <stratum/block.h>
#include <stratum/stratumd.h>

#include "corvus_notify.h"
#include "dataset_pattern.h"
#include "fs_pool.h"
#include "peer_creds.h"
#include "proxy_9p.h"

#include <stratum/9p.h>
#include <stratum/corvus_client.h>
#include <stratum/crypto.h>
#include <stratum/ctl.h>
#include <stratum/fs.h>
#include <stratum/keyfile.h>
#include <stratum/listen.h>
#include <stratum/monoclock.h>
#include <stratum/lp9.h>
#include <stratum/scrub.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/types.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__linux__)
#  include <sys/socket.h>     /* SO_PEERCRED */
#endif

/* A-3 (Thylacine host-bake) FS create-owner override. Published ONCE at
 * the top of stm_stratumd_run from opts, BEFORE any listen/accept/worker
 * spawn; the per-connection FS workers only read it (the pthread_create
 * barrier makes the publish safe). Default disabled => the server stamps
 * the SO_PEERCRED peer creds (the runtime per-user stratumd path). A
 * per-axis (uid_t)-1 / (gid_t)-1 leaves that axis on peer creds. The sole
 * read site is the stm_9p_server_create call in stm_stratumd_serve_client. */
static bool  g_bake_owner_enabled = false;
static uid_t g_bake_owner_uid     = (uid_t)-1;
static gid_t g_bake_owner_gid     = (gid_t)-1;

/* CF-2a: per-connection FS worker-pool size. Published ONCE at the top
 * of stm_stratumd_run from opts (the g_bake_owner_* discipline: before
 * any listen/accept/worker spawn; per-connection threads only read).
 * 1 = the untouched serial loop (CF2-I7 — also what every direct
 * caller of stm_stratumd_serve_client gets: tests, the proxy path).
 * >= 2 = the fs_pool dispatch path (docs/cf-2-design.md §3). */
static uint32_t g_fs_workers = 1u;

/* Resolve the opts knob: 0 (unset) = 1 = the serial loop — the pool is
 * OPT-IN via an explicit --fs-workers >= 2 (user-decided 2026-07-07 on
 * the CF-2f + #368 data: measured workloads run ~84% at in-flight
 * depth 1, and the pool's per-op handoff taxes single-in-flight paths
 * 15-24% [fsbench reread -24%, create -18%] while gofmt is a wash;
 * flip the default back when clients can actually offer depth —
 * docs/reference/29-concurrency.md section 29.9). Clamp to the pool
 * max. */
static uint32_t fs_workers_resolve(uint32_t opt)
{
    if (opt == 0u) return 1u;
    if (opt > STM_FS_POOL_WORKERS_MAX) return STM_FS_POOL_WORKERS_MAX;
    return opt;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Robust read/write with EINTR handling.                                 */
/* ────────────────────────────────────────────────────────────────────── */

/* Read exactly `len` bytes into `buf` from `fd`. Returns:
 *   0  → success.
 *  +1  → clean EOF before any bytes read (client disconnect).
 *  -errno → fatal io error OR EOF mid-message (truncated).
 * Retries on EINTR; treats EAGAIN/EWOULDBLOCK as fatal (sockets are
 * blocking by default — no nonblocking is configured here). */
static int read_counted(int fd, uint8_t *p, size_t len, size_t *done)
{
    *done = 0;
    while (*done < len) {
        ssize_t n = read(fd, p + *done, len - *done);
        if (n == 0) {
            if (*done == 0) return 1;         /* clean EOF */
            return -EPIPE;                     /* truncated mid-message */
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        *done += (size_t)n;
    }
    return 0;
}

int stratumd_read_full(int fd, void *buf, size_t len)
{
    size_t done;
    return read_counted(fd, buf, len, &done);
}

/* Write exactly `len` bytes from `buf` to `fd`. Returns 0 on success
 * or -errno on fatal io error. EINTR retried; EAGAIN treated as
 * fatal (blocking sockets). */
int stratumd_write_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t         done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EPIPE;             /* should not happen */
        done += (size_t)n;
    }
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Frames that are kept (fs_pool.h).                                      */
/* ────────────────────────────────────────────────────────────────────── */

#ifdef STRATUM_BUILD_TESTING_HOOKS
_Atomic int stm_stratumd_test_rest_ms = STRATUMD_REST_MS;
void (*_Atomic stm_stratumd_test_wiped)(const uint8_t *b, uint32_t len) = NULL;
#endif

uint64_t stratumd_frame_due(const stratumd_frame *f)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    const int ms = stm_stratumd_test_rest_ms;
#else
    const int ms = STRATUMD_REST_MS;
#endif
    return f->since + (uint64_t)ms * 1000000u;
}

void stratumd_frame_wipe(stratumd_frame *f)
{
    if (f->used == 0u) return;
    stm_ct_memzero(f->b, f->used);
#ifdef STRATUM_BUILD_TESTING_HOOKS
    void (*seen)(const uint8_t *, uint32_t) = stm_stratumd_test_wiped;
    if (seen) seen(f->b, f->used);
#endif
    f->used = 0;
}

void stratumd_frame_free(stratumd_frame *f)
{
    stratumd_frame_wipe(f);
    free(f->b);
    *f = (stratumd_frame){ 0 };
}

bool stratumd_frame_fits(stratumd_frame *f, uint32_t need)
{
    if (f->cap >= need) return true;
    stratumd_frame_free(f);
    f->b = malloc(need);
    if (!f->b) return false;
    f->cap = need;
    return true;
}

void stratumd_frame_used(stratumd_frame *f, uint32_t len)
{
    if (len > f->used) f->used = len;
    if (len > STRATUMD_FRAME_LITTLE) f->since = stm_mono_ns();
}

void stratumd_frame_sent(stratumd_frame *f)
{
    if (f->used <= STRATUMD_FRAME_LITTLE || stm_mono_ns() >= stratumd_frame_due(f))
        stratumd_frame_wipe(f);
}

void stratumd_frames_rest(int fd, stratumd_frame *a, stratumd_frame *b)
{
    for (;;) {
        stratumd_frame_sent(a);
        stratumd_frame_sent(b);
        if (a->used == 0u && b->used == 0u) return;
        const uint64_t due = b->used == 0u ? stratumd_frame_due(a)
                           : a->used == 0u ? stratumd_frame_due(b)
                           : stratumd_frame_due(a) < stratumd_frame_due(b)
                               ? stratumd_frame_due(a) : stratumd_frame_due(b);
        const uint64_t now = stm_mono_ns();
        if (now >= due) continue;
        /* An end or an error of the connection counts as something that came:
         * the read behind this says which. */
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, (int)((due - now + 999999u) / 1000000u)) > 0) return;
    }
}

/* stratumd_read_full into a frame, from `at` on. What came of a request that was
 * cut short counts too. */
static int frame_read(int fd, stratumd_frame *f, uint32_t at, uint32_t len)
{
    size_t    done;
    const int r = read_counted(fd, f->b + at, len, &done);
    stratumd_frame_used(f, at + (uint32_t)done);
    return r;
}

/* Decode 4-byte little-endian size header. */
uint32_t stratumd_decode_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* TLY-A2-impl-1: pre-dispatch Tattach enforcement.
 *
 * Peek the Txx frame at `req` (`req_len` bytes; caller guarantees
 * req_len >= STM_9P_HDR_SIZE). If the type is Tattach AND a non-empty
 * user_policy is present, parse the `aname` field and validate it
 * against the peer's policy entry. On refusal, populate `resp` with
 * a well-formed Rlerror(EACCES) and return true. On admission (or
 * non-Tattach types), return false — caller forwards to
 * stm_9p_server_handle.
 *
 * Wire format (Tattach body after 7-byte header):
 *   fid[4] afid[4] uname[s] aname[s] n_uname[4]
 *   where s = u16 LE length + bytes.
 *
 * Refuse-don't-defer posture (R139 P0-1 close): once policy is
 * non-empty AND type == Tattach, the wrapper OWNS the admission
 * decision. Any parse anomaly (truncated body, oversize aname,
 * length mismatch, embedded NUL, empty / "/" aname) is refused
 * with Rlerror(EACCES). Deferring would create a parser-confusion
 * attack between the wrapper's strict parser + the canonical
 * handler's permissive parser (which truncates short body fields
 * to empty + admits ANAME_DEFAULT). The attacker controls the wire
 * bytes; under deferral they pick a frame the wrapper can't parse
 * but the canonical handler admits with no policy check.
 *
 * Non-Tattach types AND no-policy configurations pass through
 * unchanged. */
bool stratumd_check_tattach(const uint8_t *req, uint32_t req_len,
                                     uid_t peer_uid,
                                     const struct stm_ds_policy_table *policy,
                                     uint8_t *resp, uint32_t resp_cap,
                                     uint32_t *resp_len)
{
    if (!policy || ((const stm_ds_policy_table *)policy)->n_entries == 0u)
        return false;
    if (req_len < STM_9P_HDR_SIZE) return false;

    uint8_t type = req[4];
    if (type != STM_9P_TATTACH) return false;

    /* Tag at req[5..7], body at req[7..req_len). */
    uint16_t tag = (uint16_t)((uint16_t)req[5] | ((uint16_t)req[6] << 8));

    const uint8_t *body = req + STM_9P_HDR_SIZE;
    uint32_t blen = req_len - STM_9P_HDR_SIZE;

    /* R139 P0-1 close: every parse-failure path below refuses with
     * Rlerror(EACCES) rather than deferring to the canonical handler.
     * The canonical handler's permissive truncation tolerance
     * (uname/aname p9l_gstr returning empty on under-read → ANAME_
     * DEFAULT admit) was the policy-bypass surface. */
    if (blen < 10u) goto refuse;

    const uint8_t *p = body + 8; /* skip fid + afid */
    const uint8_t *end = body + blen;

    /* uname: skip its bytes. */
    if ((size_t)(end - p) < 2u) goto refuse;
    uint16_t ulen = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    p += 2;
    if ((size_t)(end - p) < (size_t)ulen) goto refuse;
    p += ulen;

    /* aname: capture. */
    if ((size_t)(end - p) < 2u) goto refuse;
    uint16_t alen = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    p += 2;
    if ((size_t)(end - p) < (size_t)alen) goto refuse;
    const uint8_t *aname_bytes = p;
    /* (p advanced past aname for completeness; n_uname follows but
     * we don't need it.) */

    /* R139 P1-1 close: refuse empty AND "/" aname uniformly under
     * policy enforcement. The Thylacine model requires named
     * datasets; both shapes resolve to ANAME_DEFAULT (root of
     * root_dataset) on the canonical side. Pre-Thylacine deployments
     * don't set --user-policy at all, so the gate doesn't fire. */
    if (alen == 0u) goto refuse;
    if (alen == 1u && aname_bytes[0] == '/') goto refuse;

    /* Reject if oversize for the matcher's cap. */
    if (alen > STM_DS_PATTERN_NAME_MAX) goto refuse;

    /* R139 P0-2 close: refuse embedded NUL in aname BEFORE the
     * matcher's strnlen sees a truncated view. The two-parser
     * (wrapper-strict + canonical-permissive) confusion class is
     * the same shape as P0-1; this refusal makes the policy
     * decision operate on the SAME bytes the canonical handler
     * would see.
     *
     * R140 P2-5 close: extended to refuse ALL control bytes
     * (< 0x20 + == 0x7F + == 0). The matcher delegates name-side
     * validation to the caller (dataset_pattern.h docstring); the
     * wrapper IS that caller for wire-derived input. Without this,
     * admitted dataset names containing control bytes flow into
     * /ctl/events line-oriented logs as a line-injection vector
     * (R99 P2-1 doctrine carry). UTF-8 multi-byte (≥ 0x80) passes
     * through unchanged. */
    for (uint16_t i = 0; i < alen; i++) {
        uint8_t b = aname_bytes[i];
        if (b == 0u || b < 0x20u || b == 0x7Fu) goto refuse;
    }

    /* Copy aname into a NUL-terminated stack buffer for the matcher
     * (matcher requires C-string). Per R123 lesson — never pass a
     * wire-slice directly to a NUL-terminated API. */
    char namebuf[STM_DS_PATTERN_NAME_MAX + 1u];
    memcpy(namebuf, aname_bytes, alen);
    namebuf[alen] = '\0';

    if (stm_ds_policy_admits((const stm_ds_policy_table *)policy,
                                 peer_uid, namebuf)) {
        return false; /* admitted — pass to handler */
    }

refuse:
    /* Emit Rlerror(EACCES). Wire: size(4) + type(1) + tag(2) +
     * ecode(4). Total = 11 bytes. */
    if (resp_cap < 11u) {
        /* Pathological — caller passed an msize-undersized buf.
         * Surface as connection-fatal. */
        return false;
    }
    resp[0] = 11; resp[1] = 0; resp[2] = 0; resp[3] = 0;
    resp[4] = STM_9P_RLERROR;
    resp[5] = (uint8_t)(tag & 0xFFu);
    resp[6] = (uint8_t)((tag >> 8) & 0xFFu);
    /* EACCES = 13 (Linux errno.h; matches the .L wire convention). */
    resp[7] = 13; resp[8] = 0; resp[9] = 0; resp[10] = 0;
    *resp_len = 11u;
    return true;
}

/* ────────────────────────────────────────────────────────────────────── */
/* listen_unix.                                                           */
/* ────────────────────────────────────────────────────────────────────── */

/* With `staged`, the socket listens and has not its path yet: stm_unix_listen_publish
 * gives it. Without, it has its path on return. */
static int listen_unix_fd(const char *path, int backlog, mode_t mode, int sockbuf,
                          char *staged, size_t n)
{
    if (!path || !*path) return -EINVAL;
    if (strlen(path) >= sizeof((struct sockaddr_un *)0)->sun_path)
        return -ENAMETOOLONG;

    /* Substitute the default mode if caller passed 0. R95 P1-1 fix —
     * default 0600 mirrors janus's R11 P1-1 fix. Mask away non-perm
     * bits so callers can't sneak in setuid/sticky/etc. */
    if (mode == 0) mode = STM_STRATUMD_DEFAULT_SOCKET_MODE;
    mode &= 07777;

    /* Clamp backlog. SOMAXCONN is at least 128 on every supported
     * platform; the kernel may further cap. */
    if (backlog < 1) backlog = 1;
    if (backlog > SOMAXCONN) backlog = SOMAXCONN;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -errno;

    /* Socket-buffer request BEFORE bind (TLY CF-3 B: on Thylacine the
     * pouch layer folds a >= 128 KiB value into the bind-time service
     * post as the BULK ring class; on a host it is the normal advisory
     * SO_*BUF hint). Best-effort by design -- the listener works either
     * way, just at the default frame class. */
    if (sockbuf > 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF,
                         &sockbuf, sizeof sockbuf);
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
                         &sockbuf, sizeof sockbuf);
    }

    int rc = staged ? stm_unix_listen_staged(fd, path, mode, backlog, staged, n)
                    : stm_unix_listen_at(fd, path, mode, backlog);
    if (rc != 0) {
        close(fd);
        return rc;
    }

    /* Set CLOEXEC defensively — accept()-ed children don't fork+exec
     * here, but a future binary that does should not leak the listen
     * fd. fcntl(F_SETFD) is portable; SOCK_CLOEXEC at socket() time
     * exists on Linux but not macOS, so we use the post-create fcntl
     * for portability. */
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0) (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);

    return fd;
}

int stm_stratumd_listen_unix(const char *path, int backlog, mode_t mode,
                             int sockbuf)
{
    return listen_unix_fd(path, backlog, mode, sockbuf, NULL, 0);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Peer credential resolution.                                            */
/* ────────────────────────────────────────────────────────────────────── */

/* Peer-cred resolution moved to peer_creds.{h,c} at R141 P2-4
 * close. Three call sites previously had identical local copies
 * (FS accept, /ctl/ accept, proxy downstream). */
#define peer_creds stm_peer_creds

/* ────────────────────────────────────────────────────────────────────── */
/* serve_client.                                                          */
/* ────────────────────────────────────────────────────────────────────── */

/* What serves a connection, and is a stop's to end once it has cut the
 * connection off: the 9P server of the fs, or that of /ctl/ with its stm_ctl_conn. */
typedef struct {
    stm_9p_server  *fs;
    stm_lp9_server *ctl;
    stm_ctl_conn   *ctl_conn;
} stratumd_served;

static void conn_serves(stratumd_conn *c, stratumd_served served);
static void conn_give_up(stratumd_conn *c, stratumd_served served);

#ifdef STRATUM_BUILD_TESTING_HOOKS
void (*_Atomic stm_stratumd_test_in_request)(uint8_t type) = NULL;
#endif

static void test_in_request(uint8_t type)
{
#ifdef STRATUM_BUILD_TESTING_HOOKS
    void (*at_work)(uint8_t) = stm_stratumd_test_in_request;
    if (at_work) at_work(type);
#else
    (void)type;
#endif
}

/* One request of the serial loop, whose size is in req[0..4): the rest of it read,
 * handled and answered. Anything but STM_OK ends the connection. */
static stm_status serve_one(int fd, stratumd_conn *conn, stm_9p_server *srv,
                            stratumd_frame *req, uint32_t size,
                            stratumd_frame *resp, uid_t peer_uid,
                            const struct stm_ds_policy_table *user_policy)
{
    if (frame_read(fd, req, 4u, size - 4u) != 0) return STM_EIO;
    if (!stratumd_work_begin(conn)) return STM_EIO;
    test_in_request(req->b[4]);

    /* TLY-A2-impl-1: pre-dispatch Tattach pattern enforcement. On refusal,
     * `resp_len` is populated with a well-formed Rlerror(EACCES); skip the
     * canonical dispatcher and pipe that out directly. A handler's error, or
     * no answer, is fatal per stm_9p_server_handle's contract. */
    uint32_t   resp_len = 0;
    stm_status rc       = STM_OK;
    if (!stratumd_check_tattach(req->b, size, peer_uid, user_policy,
                                resp->b, resp->cap, &resp_len)) {
        rc = stm_9p_server_handle(srv, req->b, size, resp->b, resp->cap,
                                  &resp_len);
        if (rc == STM_OK && resp_len == 0u) rc = STM_EPROTOCOL;
    }
    stratumd_frame_used(resp, resp_len);
    stratumd_work_end(conn);
    if (rc != STM_OK) return rc;
    return stratumd_write_full(fd, resp->b, resp_len) == 0 ? STM_OK : STM_EIO;
}

static stm_status serve_client_on(int fd, stratumd_conn *conn, stm_fs *fs,
                                  uid_t peer_uid, gid_t peer_gid,
                                  uint32_t msize_max,
                                  uint64_t root_dataset,
                                  uint32_t idle_timeout_ms,
                                  const struct stm_ds_policy_table *user_policy)
{
    if (fd < 0 || !fs) {
        if (fd >= 0) close(fd);
        return STM_EINVAL;
    }

    /* Clamp msize. The 9P server itself clamps to [STM_9P_MSIZE_MIN,
     * STM_9P_MSIZE_MAX]; we mirror here so the read buffer is sized
     * to hold any negotiable message. */
    if (msize_max < STM_9P_MSIZE_MIN) msize_max = STM_9P_MSIZE_MIN;
    if (msize_max > STM_9P_MSIZE_MAX) msize_max = STM_9P_MSIZE_MAX;

    /* R95 P2-1 — bound the time a single connection can hold the
     * accept slot. The serial accept loop is one-client-at-a-time, so
     * a misbehaving peer that opens but never sends would otherwise
     * DoS every other mount user. Apply SO_RCVTIMEO + SO_SNDTIMEO;
     * stratumd_read_full / stratumd_write_full surface EAGAIN/EWOULDBLOCK and the
     * connection ends with STM_EIO. Default 30 s matches janus's
     * R11 P2-4. idle_timeout_ms == 0 is "no timeout" (intended for
     * tests that drive the wire synchronously). */
    if (idle_timeout_ms > 0u) {
        struct timeval tv;
        tv.tv_sec  = (time_t)(idle_timeout_ms / 1000u);
        tv.tv_usec = (suseconds_t)((idle_timeout_ms % 1000u) * 1000u);
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }

    stm_9p_server *srv = NULL;
    /* A-3 host-bake: stamp the configured owner instead of the peer creds
     * (per-axis (uid_t)-1 leaves that axis on peer creds). Disabled by
     * default -> the runtime per-user stratumd stamps via SO_PEERCRED. */
    uid_t create_uid = peer_uid;
    gid_t create_gid = peer_gid;
    if (g_bake_owner_enabled) {
        if (g_bake_owner_uid != (uid_t)-1) create_uid = g_bake_owner_uid;
        if (g_bake_owner_gid != (gid_t)-1) create_gid = g_bake_owner_gid;
    }
    if (!stratumd_work_begin(conn)) {   /* stopped before it began */
        close(fd);
        return STM_OK;
    }
    stm_status rc = stm_9p_server_create(fs, root_dataset,
                                            create_uid, create_gid,
                                            msize_max, &srv);
    /* A client names a group in each request, its own. */
    if (rc == STM_OK && g_bake_owner_enabled && g_bake_owner_gid != (gid_t)-1) stm_9p_server_fix_group(srv);
    const stratumd_served served = { .fs = srv };
    if (rc == STM_OK) conn_serves(conn, served);
    stratumd_work_end(conn);
    if (rc != STM_OK) {
        close(fd);
        return rc;
    }

    /* CF-2a: the worker-pool dispatch path (docs/cf-2-design.md §3).
     * g_fs_workers == 1 (the default for every direct caller; run()
     * publishes the knob) keeps the serial loop below UNTOUCHED —
     * byte-identical behavior, the bisect lever (CF2-I7). */
    if (g_fs_workers >= 2u) {
        rc = stm_fs_pool_serve(fd, srv, g_fs_workers,
                                  peer_uid, user_policy, conn);
        conn_give_up(conn, served);
        close(fd);
        return rc;
    }

    /* Per-connection req/resp buffers. Allocated once at msize_max;
     * the negotiated msize never exceeds this. Heap-allocated to keep
     * stack pressure bounded (msize_max can be up to 8 MiB). */
    stratumd_frame req = { 0 }, resp = { 0 };
    if (!stratumd_frame_fits(&req, msize_max) ||
        !stratumd_frame_fits(&resp, msize_max)) {
        stratumd_frame_free(&req);
        stratumd_frame_free(&resp);
        conn_give_up(conn, served);
        close(fd);
        return STM_ENOMEM;
    }

    rc = STM_OK;
    while (1) {
        stratumd_frames_rest(fd, &req, &resp);
        /* Read the 4-byte size header. EOF here = clean disconnect. */
        int r = frame_read(fd, &req, 0u, 4u);
        if (r == 1) {
            rc = STM_OK;
            break;
        }
        if (r != 0) {
            rc = STM_EIO;
            break;
        }
        uint32_t size = stratumd_decode_le32(req.b);
        if (size < STM_9P_HDR_SIZE || size > msize_max) {
            /* Protocol violation: out-of-range size. The 9P spec
             * doesn't define a recovery path; close the connection. */
            rc = STM_EPROTOCOL;
            break;
        }
        if (!stratumd_req_begin(conn)) break;   /* a stop: rc is STM_OK */
        rc = serve_one(fd, conn, srv, &req, size, &resp,
                       peer_uid, user_policy);
        stratumd_req_end(conn);
        if (rc != STM_OK) break;
    }

    stratumd_frame_free(&req);
    stratumd_frame_free(&resp);
    conn_give_up(conn, served);
    close(fd);
    return rc;
}

stm_status stm_stratumd_serve_client(int fd, stm_fs *fs,
                                       uid_t peer_uid, gid_t peer_gid,
                                       uint32_t msize_max,
                                       uint64_t root_dataset,
                                       uint32_t idle_timeout_ms,
                                       const struct stm_ds_policy_table *user_policy)
{
    return serve_client_on(fd, NULL, fs, peer_uid, peer_gid, msize_max,
                           root_dataset, idle_timeout_ms, user_policy);
}

/* ────────────────────────────────────────────────────────────────────── */
/* accept_loop.                                                           */
/* ────────────────────────────────────────────────────────────────────── */

/* SWISS-4g: per-connection worker context for concurrent accept.
 * The accept loop spawns a detached pthread per accepted client;
 * each worker calls stm_stratumd_serve_client and exits when the
 * client disconnects. stm_fs's public API is documented as
 * thread-safe (R94 P2-1 stat-after-mutation race notwithstanding —
 * that's a pre-existing concurrency surface that the host-fs
 * concurrent-accept upgrade also depends on, see CLAUDE.md
 * stratumd row clause (3)). */
typedef struct {
    int       client_fd;
    stm_fs   *fs;
    uid_t     peer_uid;
    gid_t     peer_gid;
    uint32_t  msize_max;
    uint64_t  root_dataset;
    uint32_t  idle_timeout_ms;
    /* TLY-A2-impl-1: borrowed policy table — caller (run.c) owns. */
    const struct stm_ds_policy_table *user_policy;
    struct stratumd_conn *conn;
} stratumd_fs_worker_ctx;

/* RC-2 P0-3 (#1232) close: the FS-worker drain. The per-connection FS
 * workers are detached pthreads BORROWING `fs`; the pre-RC teardown
 * (accept loop exits on stop_flag -> stm_fs_unmount) had NO ordered-
 * shutdown contract with them — an in-flight worker mid-request at
 * unmount dereferenced a freed stm_fs/stm_sync. The gap predates the
 * RC arc; RC-4 (workers ON) makes it load-bearing. Close = the /ctl/
 * side's worker_count discipline mirrored here: the accept loop bumps
 * BEFORE spawning (so the count is never transiently under), the
 * worker decrements + broadcasts at exit, and stm_stratumd_run waits
 * for zero after the accept loop exits, BEFORE ctl/scrub/fs teardown.
 * stratumd_conns_finish has how a stop ends them. The count is of the
 * connections in g_conns: one that a stop took off the list is no longer in it,
 * and its worker touches nothing of the daemon's again.
 * /ctl/ workers get the same count, because stm_ctl's own count starts
 * only once a worker is running, which leaves a connection accepted just
 * before a stop to reach an stm_ctl already freed. Module-static (one
 * daemon per process, the g_fs_workers precedent). */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t        n;
} stratumd_inflight;

/* A written /ctl/halt, its commit done. The accept loops see the flag within their
 * 200 ms, as they see a signal's. The event log ends with the daemon, so who asked is
 * said here. */
static void ask_to_stop(void *stop_flag, uid_t by)
{
    fprintf(stderr, "stratumd: /ctl/halt from uid %u, all is committed: stopping\n", (unsigned)by);
    atomic_store_explicit((atomic_bool *)stop_flag, true, memory_order_release);
}

static stratumd_inflight g_fs_inflight  = { .mu = PTHREAD_MUTEX_INITIALIZER };
static stratumd_inflight g_ctl_inflight = { .mu = PTHREAD_MUTEX_INITIALIZER };
static pthread_cond_t    g_conns_cv;    /* a count fell during a stop; g_conns_mu */

static void stop_cv_init(pthread_cond_t *cv)
{
    const int rc = stm_mono_cv_init(cv);
    if (rc == 0) return;
    fprintf(stderr, "stratumd: no condition variable for a stop: %s\n", strerror(rc));
    abort();
}

static void stop_cvs_init(void)
{
    stop_cv_init(&g_fs_inflight.cv);
    stop_cv_init(&g_ctl_inflight.cv);
    stop_cv_init(&g_conns_cv);
}

/* Before the first connection is counted, and so before anybody waits or wakes. */
static void inflight_bump(stratumd_inflight *f)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    (void)pthread_once(&once, stop_cvs_init);
    pthread_mutex_lock(&f->mu);
    f->n++;
    pthread_mutex_unlock(&f->mu);
}

static void inflight_drop(stratumd_inflight *f)
{
    pthread_mutex_lock(&f->mu);
    if (f->n > 0u) f->n--;
    if (f->n == 0u) pthread_cond_broadcast(&f->cv);
    pthread_mutex_unlock(&f->mu);
}

static void inflight_drain(stratumd_inflight *f)
{
    pthread_mutex_lock(&f->mu);
    while (f->n > 0u)
        pthread_cond_wait(&f->cv, &f->mu);
    pthread_mutex_unlock(&f->mu);
}

/* How long a stop lets each request in hand finish and its reply go out. A client
 * that is not reading would hold that reply's write for ever. */
enum { STRATUMD_STOP_GRACE_MS = 2000 };

/* A wait for descriptors to free. Not poll() over no descriptors, which
 * Thylacine's pouch answers at once, and the wait would be a spin. A signal ends
 * it early, so the loop sees a stop as soon as before. */
static void pause_for_descriptors(void)
{
    struct timespec ts = { 0, 100L * 1000000L };
    (void)nanosleep(&ts, NULL);
}

static uint64_t deadline_in(unsigned ms)
{
    return stm_mono_ns() + (uint64_t)ms * 1000000ull;
}

static bool inflight_drain_within(stratumd_inflight *f, unsigned ms)
{
    const uint64_t until = deadline_in(ms);
    pthread_mutex_lock(&f->mu);
    while (f->n > 0u && stm_mono_cv_wait(&f->cv, &f->mu, until)) { }
    bool drained = f->n == 0u;
    pthread_mutex_unlock(&f->mu);
    return drained;
}

/* Every live connection, so that no client, talking or silent, can hold a stop
 * up. The request in hand still finishes and its reply still goes out. An entry
 * owns a dup, whose reading side a stop ends: its own number, so that a stop
 * cannot reach one its worker has closed and accept has since reused. Where a
 * connection has the one descriptor (conn_has_one_descriptor) the entry holds
 * none, and a stop goes by `state` instead (stratumd_conns_take).
 *
 * `state` is one word, so that a stop's mark and the counts it goes by change in
 * one order: a count taken before the mark is seen by the stop, and one taken
 * after it sees the mark. The worker frees the entry, whoever unlisted it. */
struct stratumd_conn {
    int                   dup_fd;
    stratumd_inflight    *group;    /* counts it for as long as it is listed */
    _Atomic uint32_t      state;
    stratumd_served       served;   /* set and cleared at work; a stop's once cut */
    bool                  listed;   /* in g_conns; g_conns_mu */
    struct stratumd_conn *next;
};

enum {
    CONN_STOPPING  = 1u,            /* no request is taken up any more */
    CONN_CUT       = 2u,            /* nor is work begun for one in hand */
    CONN_REQ       = 1u << 2,       /* a request in hand */
    CONN_REQ_MASK  = 0x0000fffcu,
    CONN_WORK      = 1u << 16,      /* a thread at work on what serves it */
    CONN_WORK_MASK = 0x7fff0000u
};
_Static_assert((STM_FS_POOL_SLOTS + 2u) * CONN_REQ < CONN_REQ_MASK &&
               STM_FS_POOL_WORKERS_MAX + 2u < CONN_WORK_MASK / CONN_WORK,
               "each count holds a full pool, its reader and one about to be refused");

static pthread_mutex_t g_conns_mu = PTHREAD_MUTEX_INITIALIZER;
static stratumd_conn  *g_conns    = NULL;

/* Takes `n` off a count. The first mark is up before a stop looks at any count, so
 * whoever does not see it here has no stop to wake. */
static void conn_less(stratumd_conn *c, uint32_t n)
{
    if (!(atomic_fetch_sub_explicit(&c->state, n, memory_order_acq_rel) & CONN_STOPPING))
        return;
    pthread_mutex_lock(&g_conns_mu);
    pthread_cond_broadcast(&g_conns_cv);
    pthread_mutex_unlock(&g_conns_mu);
}

static bool conn_more_unless(stratumd_conn *c, uint32_t n, uint32_t mark)
{
    if (!c) return true;
    if (!(atomic_fetch_add_explicit(&c->state, n, memory_order_acq_rel) & mark))
        return true;
    conn_less(c, n);
    return false;
}

bool stratumd_req_begin(stratumd_conn *c)  { return conn_more_unless(c, CONN_REQ, CONN_STOPPING); }
void stratumd_req_share(stratumd_conn *c)  { (void)conn_more_unless(c, CONN_REQ, 0u); }
void stratumd_req_end(stratumd_conn *c)    { if (c) conn_less(c, CONN_REQ); }
bool stratumd_work_begin(stratumd_conn *c) { return conn_more_unless(c, CONN_WORK, CONN_CUT); }
void stratumd_work_end(stratumd_conn *c)   { if (c) conn_less(c, CONN_WORK); }

/* The caller is at work. */
static void conn_serves(stratumd_conn *c, stratumd_served served)
{
    if (c) c->served = served;
}

/* The server's fids go with it: their locks, and the last open of an unlinked
 * file, which frees it. /ctl/'s goes before its stm_ctl_conn, which its clunks
 * still use. */
static void served_end(stratumd_served served)
{
    if (served.fs) stm_9p_server_destroy(served.fs);
    if (served.ctl) stm_lp9_server_destroy(served.ctl);
    if (served.ctl_conn) stm_ctl_conn_destroy(served.ctl_conn);
}

/* The connection's own end. What served it is gone already if a stop took it. */
static void conn_give_up(stratumd_conn *c, stratumd_served served)
{
    if (!stratumd_work_begin(c)) return;
    conn_serves(c, (stratumd_served){ 0 });
    served_end(served);
    stratumd_work_end(c);
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
atomic_bool stm_stratumd_test_one_descriptor = false;
void (*stm_stratumd_test_before_publish)(void) = NULL;
void (*stm_stratumd_test_at_the_end)(stm_fs *fs) = NULL;
#endif

/* Thylacine's kernel keeps a /srv connection to the descriptor accept() gave: a
 * dup of one is refused (EACCES), and a shutdown() of one is not served. A worker
 * that waits in a read there cannot be woken, and a stop leaves it where it is. */
static bool conn_has_one_descriptor(void)
{
#if defined(__thylacine__)
    return true;
#elif defined(STRATUM_BUILD_TESTING_HOOKS)
    return stm_stratumd_test_one_descriptor;
#else
    return false;
#endif
}

static stratumd_conn *stratumd_conn_track(int client_fd, stratumd_inflight *group)
{
    stratumd_conn *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->dup_fd = -1;
    c->group  = group;
    atomic_init(&c->state, 0u);
    if (!conn_has_one_descriptor()) {
        c->dup_fd = dup(client_fd);
        if (c->dup_fd < 0) {
            int e = errno;
            free(c);
            errno = e;
            return NULL;
        }
        (void)fcntl(c->dup_fd, F_SETFD, FD_CLOEXEC);
    }
    inflight_bump(group);
    pthread_mutex_lock(&g_conns_mu);
    c->listed = true;
    c->next   = g_conns;
    g_conns   = c;
    pthread_mutex_unlock(&g_conns_mu);
    return c;
}

/* Whoever takes it off the list takes it off its group's count, once done. */
static bool conn_unlist_locked(stratumd_conn *c)
{
    if (!c->listed) return false;
    for (stratumd_conn **pp = &g_conns; *pp; pp = &(*pp)->next) {
        if (*pp == c) {
            *pp = c->next;
            break;
        }
    }
    c->listed = false;
    return true;
}

/* The worker's last act: the count may be all that holds a stop back. */
static void stratumd_conn_untrack(stratumd_conn *c)
{
    pthread_mutex_lock(&g_conns_mu);
    const bool listed = conn_unlist_locked(c);
    pthread_mutex_unlock(&g_conns_mu);
    stratumd_inflight *group = c->group;
    if (c->dup_fd >= 0) close(c->dup_fd);
    free(c);
    if (listed) inflight_drop(group);
}

static void stratumd_conns_stop_reading(void)
{
    pthread_mutex_lock(&g_conns_mu);
    for (stratumd_conn *c = g_conns; c; c = c->next)
        if (c->dup_fd >= 0) (void)shutdown(c->dup_fd, SHUT_RD);
    pthread_mutex_unlock(&g_conns_mu);
}

/* Past the grace the writing side ends too, which wakes a write blocked on a client
 * that is not reading. SHUT_WR, not SHUT_RDWR: the reading side is already shut,
 * and macOS answers a second shutdown naming it with ENOTCONN and wakes nothing. */
static void stratumd_conns_end(void)
{
    pthread_mutex_lock(&g_conns_mu);
    for (stratumd_conn *c = g_conns; c; c = c->next)
        if (c->dup_fd >= 0) (void)shutdown(c->dup_fd, SHUT_WR);
    pthread_mutex_unlock(&g_conns_mu);
}

static stratumd_conn *conns_find_locked(const stratumd_inflight *group, uint32_t mask)
{
    for (stratumd_conn *c = g_conns; c; c = c->next)
        if (c->group == group &&
            (!mask || (atomic_load_explicit(&c->state, memory_order_acquire) & mask)))
            return c;
    return NULL;
}

static void conns_mark_locked(const stratumd_inflight *group, uint32_t mark)
{
    for (stratumd_conn *c = g_conns; c; c = c->next)
        if (c->group == group)
            (void)atomic_fetch_or_explicit(&c->state, mark, memory_order_acq_rel);
}

/* Ends a group's connections with no help from their descriptors. A worker that
 * waits for its client's next request touches nothing of the daemon's, so it is
 * left waiting, and what served its client is ended here, as the worker would
 * have ended it had the client gone. The requests in hand get the grace to finish
 * and be answered. After it one still being handled is waited for, however long it
 * takes, and one whose answer is not written, or that has not been begun, is lost. */
static void stratumd_conns_take(stratumd_inflight *group)
{
    const uint64_t until = deadline_in(STRATUMD_STOP_GRACE_MS);
    pthread_mutex_lock(&g_conns_mu);
    conns_mark_locked(group, CONN_STOPPING);
    while (conns_find_locked(group, CONN_REQ_MASK) &&
           stm_mono_cv_wait(&g_conns_cv, &g_conns_mu, until)) { }
    conns_mark_locked(group, CONN_CUT);
    while (conns_find_locked(group, CONN_WORK_MASK))
        pthread_cond_wait(&g_conns_cv, &g_conns_mu);

    stratumd_conn *c;
    while ((c = conns_find_locked(group, 0u)) != NULL) {
        const stratumd_served served = c->served;
        (void)conn_unlist_locked(c);
        pthread_mutex_unlock(&g_conns_mu);  /* c is its worker's from here on */
        served_end(served);
        inflight_drop(group);
        pthread_mutex_lock(&g_conns_mu);
    }
    pthread_mutex_unlock(&g_conns_mu);
}

/* The end of every connection of a group whose accept loop has ended. On return no
 * worker touches the fs, the ctl or the policy again. */
static void stratumd_conns_finish(stratumd_inflight *group)
{
    if (conn_has_one_descriptor()) {
        stratumd_conns_take(group);
    } else {
        /* Each worker ends at its next read, after the request in hand. A reply
         * blocked on a client that is not reading would hold the wait for ever, so
         * past the grace the writing side ends too and that reply is cut off. */
        stratumd_conns_stop_reading();
        if (!inflight_drain_within(group, STRATUMD_STOP_GRACE_MS))
            stratumd_conns_end();
    }
    inflight_drain(group);
}

static void *stratumd_fs_worker(void *arg)
{
    /* SWISS-4g R128 (next round) carry: signal-mask discipline
     * applied INSIDE the worker rather than churning the accept
     * thread's mask around pthread_create — same outcome (worker's
     * mask gets the 4 fatal signals blocked before it does any
     * work) without disturbing the accept thread's signal state.
     * (R113 P1-1 doctrine carry.) */
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGHUP);
    sigaddset(&block, SIGQUIT);
    (void)pthread_sigmask(SIG_BLOCK, &block, NULL);

    stratumd_fs_worker_ctx *ctx = arg;
    stratumd_conn *conn = ctx->conn;
    (void)serve_client_on(ctx->client_fd, conn, ctx->fs,
                          ctx->peer_uid, ctx->peer_gid,
                          ctx->msize_max, ctx->root_dataset,
                          ctx->idle_timeout_ms,
                          ctx->user_policy);
    free(ctx);
    stratumd_conn_untrack(conn);
    return NULL;
}

stm_status stm_stratumd_accept_loop(int listen_fd, stm_fs *fs,
                                      uint32_t msize_max,
                                      uint64_t root_dataset,
                                      uint32_t idle_timeout_ms,
                                      bool allow_unauthenticated_peer,
                                      atomic_bool *stop_flag,
                                      const struct stm_ds_policy_table *user_policy)
{
    if (listen_fd < 0 || !fs) return STM_EINVAL;

    if (idle_timeout_ms == 0u)
        idle_timeout_ms = STM_STRATUMD_DEFAULT_IDLE_MS;

    while (1) {
        if (stop_flag && atomic_load_explicit(stop_flag,
                                                  memory_order_acquire))
            break;

        /* SWISS-4g: poll-then-accept. On macOS a shutdown() of a listening
         * AF_UNIX socket says ENOTCONN and wakes nothing, neither a blocked
         * accept() nor this poll, and on Thylacine it does nothing; on Linux
         * it shows here as POLLHUP. So the flag is what ends this loop: we
         * poll with a 200ms timeout and re-check stop_flag between
         * iterations. Discovered while debugging test_9p_socket hangs
         * after adding concurrent-accept (user 2026-05-08). */
        struct pollfd pfd = { listen_fd, POLLIN, 0 };
        int prc = poll(&pfd, 1, /*timeout_ms=*/200);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return STM_EBACKEND;
        }
        if (prc == 0) continue;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (!(pfd.revents & POLLIN)) continue;

        int client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            /* Out of descriptors is a moment, not a reason to unmount. The listen
             * socket stays readable meanwhile, so wait rather than spin. */
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                pause_for_descriptors();
                continue;
            }
            if (stop_flag && atomic_load_explicit(stop_flag,
                                                      memory_order_acquire))
                break;
            return STM_EBACKEND;
        }

        uid_t peer_uid = (uid_t)-1;
        gid_t peer_gid = (gid_t)-1;
        int   pc_rc    = peer_creds(client_fd, &peer_uid, &peer_gid);
        if (pc_rc != 0) {
            /* R141 P1-1: when user_policy is set, the unauth
             * fallback is INCOHERENT with bilateral auth — the
             * fallback uid is the daemon's own uid (getuid()),
             * which in a Thylacine deployment IS the uid most
             * likely to have a --user-policy entry. Admitting an
             * unauth peer with the daemon-uid's pattern set is
             * exactly the confused-deputy class the bilateral
             * auth layer is meant to close. Fail-closed
             * unconditionally when user_policy is non-empty,
             * regardless of allow_unauthenticated_peer. */
            bool policy_active = user_policy
                && ((const stm_ds_policy_table *)user_policy)
                       ->n_entries > 0u;
            if (!allow_unauthenticated_peer || policy_active) {
                fprintf(stderr,
                    "stratumd: refusing connection: "
                    "peer credentials unavailable (errno=%d)%s\n",
                    -pc_rc,
                    policy_active
                        ? " (--user-policy set; allow_unauthenticated_peer "
                          "ignored — incoherent with bilateral auth)"
                        : "; set allow_unauthenticated_peer to opt in");
                close(client_fd);
                continue;
            }
            peer_uid = (uid_t)getuid();
            peer_gid = (gid_t)getgid();
        }

        /* TLY-A2-impl-3: coordinator-side early refusal of
         * unknown-uid clients. When `user_policy` is set AND the
         * peer's uid has no entry in the table, refuse-at-accept
         * with a stderr log; don't spawn a worker for a connection
         * whose every Tattach will EACCES anyway. Per design §4:
         * "the dialing client's uid MUST match a configured
         * per-user-uid allow-list". uid 0 has no special bypass —
         * the operator MUST add a `uid=0:...` entry explicitly for
         * `stratumd-system`. NULL/empty policy → no gate (back-
         * compat single-process). */
        if (user_policy
            && ((const stm_ds_policy_table *)user_policy)->n_entries > 0u
            && stm_ds_policy_lookup(
                    (const stm_ds_policy_table *)user_policy,
                    peer_uid) == NULL) {
            fprintf(stderr,
                "stratumd: refusing connection at accept: "
                "peer uid %u has no --user-policy entry\n",
                (unsigned)peer_uid);
            close(client_fd);
            continue;
        }

        /* SWISS-4g: spawn a worker pthread per connection. Required
         * because slate holds the FS connection long-term while a
         * panel is attached; without concurrent accept, every
         * external `stratum fs` dial blocks until slate disconnects.
         * Discovered while debugging F5 host→stm copy "freezes for
         * 30s then fails" (user 2026-05-08). */
        stratumd_fs_worker_ctx *ctx = malloc(sizeof *ctx);
        if (!ctx) {
            close(client_fd);
            continue;
        }
        ctx->client_fd       = client_fd;
        ctx->fs              = fs;
        ctx->peer_uid        = peer_uid;
        ctx->peer_gid        = peer_gid;
        ctx->msize_max       = msize_max;
        ctx->root_dataset    = root_dataset;
        ctx->idle_timeout_ms = idle_timeout_ms;
        ctx->user_policy     = user_policy;
        /* Counted BEFORE the worker is created, so the in-flight count is
         * never under (the worker's first act cannot precede its accounting). */
        ctx->conn            = stratumd_conn_track(client_fd, &g_fs_inflight);
        if (!ctx->conn) {
            fprintf(stderr, "stratumd: refusing connection: "
                            "no room to track it (errno=%d)\n", errno);
            close(client_fd);
            free(ctx);
            continue;
        }

        pthread_t tid;
        int wprc = pthread_create(&tid, NULL, stratumd_fs_worker, ctx);
        if (wprc != 0) {
            fprintf(stderr,
                "stratumd: pthread_create failed (rc=%d)\n", wprc);
            stratumd_conn_untrack(ctx->conn);
            close(client_fd);
            free(ctx);
            continue;
        }
        /* Detached: stacks reclaim on exit; the ordered-shutdown
         * contract is the fs_inflight bracket above (RC-2 P0-3 close) —
         * stm_stratumd_run drains it before any fs/ctl/scrub teardown. */
        (void)pthread_detach(tid);
    }
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Proxy accept loop (TLY-A2-impl-2 — client mode).                       */
/* ────────────────────────────────────────────────────────────────────── */

/* SWISS-4g pattern carried verbatim: detached pthread per accepted
 * upstream connection. The proxy worker dials the coordinator fresh
 * (per-conn fid namespace contract) and forwards 9P frames until
 * either side disconnects. */
typedef struct {
    int          upstream_fd;
    const char  *coord_socket_path;
    const char *const *datasets_allowed;
    size_t       n_datasets_allowed;
    uid_t        peer_uid;
    gid_t        peer_gid;
    uint32_t     msize_max;
    uint32_t     idle_timeout_ms;
    /* TLY-A2-impl-3: borrowed from stm_stratumd_opts. */
    bool         coord_uid_check_enabled;
    uid_t        coord_uid;
} stratumd_proxy_worker_ctx;

static void *stratumd_proxy_worker(void *arg)
{
    /* R113 P1-1 carry: block fatal signals on the worker so the
     * accept thread / main thread receives them and drives shutdown. */
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGHUP);
    sigaddset(&block, SIGQUIT);
    (void)pthread_sigmask(SIG_BLOCK, &block, NULL);

    stratumd_proxy_worker_ctx *ctx = arg;
    (void)stm_proxy_9p_serve_client(ctx->upstream_fd,
                                       ctx->coord_socket_path,
                                       ctx->datasets_allowed,
                                       ctx->n_datasets_allowed,
                                       ctx->peer_uid, ctx->peer_gid,
                                       ctx->msize_max,
                                       ctx->idle_timeout_ms,
                                       ctx->coord_uid_check_enabled,
                                       ctx->coord_uid);
    free(ctx);
    return NULL;
}

/* Internal proxy accept loop. Mirrors stm_stratumd_accept_loop's
 * SWISS-4g poll-then-accept discipline and R95 P2-2 peer-cred
 * fail-closed policy. Pure local linkage — proxy is not part of the
 * public stratumd surface (callers go through stm_stratumd_run with
 * client_mode=true). */
static stm_status stratumd_accept_proxy_loop(int listen_fd,
                                                const char *coord_socket_path,
                                                const char *const *datasets_allowed,
                                                size_t n_datasets_allowed,
                                                uint32_t msize_max,
                                                uint32_t idle_timeout_ms,
                                                bool allow_unauthenticated_peer,
                                                atomic_bool *stop_flag,
                                                bool coord_uid_check_enabled,
                                                uid_t coord_uid,
                                                bool single_session,
                                                uint32_t single_session_wait_ms)
{
    if (listen_fd < 0 || !coord_socket_path) return STM_EINVAL;

    if (idle_timeout_ms == 0u)
        idle_timeout_ms = STM_STRATUMD_DEFAULT_IDLE_MS;
    if (single_session_wait_ms == 0u)
        single_session_wait_ms = STM_STRATUMD_SINGLE_SESSION_WAIT_MS;
    uint32_t alone_ms = 0;

    while (1) {
        if (stop_flag && atomic_load_explicit(stop_flag,
                                                  memory_order_acquire))
            break;

        struct pollfd pfd = { listen_fd, POLLIN, 0 };
        int prc = poll(&pfd, 1, /*timeout_ms=*/200);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return STM_EBACKEND;
        }
        if (prc == 0) {
            alone_ms += 200u;
            if (single_session && alone_ms >= single_session_wait_ms) {
                fprintf(stderr, "stratumd: --single-session: no client came in %u s; "
                        "giving up\n", (unsigned)(alone_ms / 1000u));
                return STM_EBACKEND;
            }
            continue;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (!(pfd.revents & POLLIN)) continue;

        int client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            /* Out of descriptors is a moment, not a reason to unmount. The listen
             * socket stays readable meanwhile, so wait rather than spin. */
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                pause_for_descriptors();
                continue;
            }
            if (stop_flag && atomic_load_explicit(stop_flag,
                                                      memory_order_acquire))
                break;
            return STM_EBACKEND;
        }

        uid_t peer_uid = (uid_t)-1;
        gid_t peer_gid = (gid_t)-1;
        int   pc_rc    = peer_creds(client_fd, &peer_uid, &peer_gid);
        if (pc_rc != 0) {
            if (!allow_unauthenticated_peer) {
                fprintf(stderr,
                    "stratumd: refusing proxy upstream connection: "
                    "peer credentials unavailable (errno=%d); "
                    "set allow_unauthenticated_peer to opt in\n",
                    -pc_rc);
                close(client_fd);
                continue;
            }
            peer_uid = (uid_t)getuid();
            peer_gid = (gid_t)getgid();
        }

        /* TLY-A5b (#827b): serve-one-session mode. The per-login proxy serves
         * exactly one upstream client -- inline, on this thread, no detached
         * worker -- and exits when that client closes its connection. The
         * Thylacine /sbin/login attaches its single 9P session over this fd;
         * on logout it closes the attach, stm_proxy_9p_serve_client returns,
         * and we return so the proxy process exits (login reaps it). */
        if (single_session) {
            stm_status sc = stm_proxy_9p_serve_client(client_fd,
                                                        coord_socket_path,
                                                        datasets_allowed,
                                                        n_datasets_allowed,
                                                        peer_uid, peer_gid,
                                                        msize_max,
                                                        idle_timeout_ms,
                                                        coord_uid_check_enabled,
                                                        coord_uid);
            return sc;
        }

        stratumd_proxy_worker_ctx *ctx = malloc(sizeof *ctx);
        if (!ctx) {
            close(client_fd);
            continue;
        }
        ctx->upstream_fd        = client_fd;
        ctx->coord_socket_path  = coord_socket_path;
        ctx->datasets_allowed   = datasets_allowed;
        ctx->n_datasets_allowed = n_datasets_allowed;
        ctx->peer_uid           = peer_uid;
        ctx->peer_gid           = peer_gid;
        ctx->msize_max          = msize_max;
        ctx->idle_timeout_ms    = idle_timeout_ms;
        ctx->coord_uid_check_enabled = coord_uid_check_enabled;
        ctx->coord_uid          = coord_uid;

        pthread_t tid;
        int wprc = pthread_create(&tid, NULL, stratumd_proxy_worker, ctx);
        if (wprc != 0) {
            fprintf(stderr,
                "stratumd: proxy pthread_create failed (rc=%d)\n", wprc);
            close(client_fd);
            free(ctx);
            continue;
        }
        (void)pthread_detach(tid);
    }
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* /ctl/ transport (P9-CTL-2c).                                           */
/* ────────────────────────────────────────────────────────────────────── */

/* serve_one, for /ctl/. */
static stm_status serve_ctl_one(int fd, stratumd_conn *conn, stm_lp9_server *srv,
                                stratumd_frame *req, uint32_t size,
                                stratumd_frame *resp)
{
    if (frame_read(fd, req, 4u, size - 4u) != 0) return STM_EIO;
    if (!stratumd_work_begin(conn)) return STM_EIO;
    test_in_request(req->b[4]);

    uint32_t   resp_len = 0;
    stm_status rc = stm_lp9_server_handle(srv, req->b, size, resp->b, resp->cap,
                                          &resp_len);
    stratumd_frame_used(resp, resp_len);
    stratumd_work_end(conn);
    if (rc == STM_OK && resp_len == 0u) rc = STM_EPROTOCOL;
    if (rc != STM_OK) return rc;
    return stratumd_write_full(fd, resp->b, resp_len) == 0 ? STM_OK : STM_EIO;
}

static stm_status serve_ctl_client_on(int fd, stratumd_conn *conn, stm_ctl *ctl,
                                      uid_t peer_uid, gid_t peer_gid,
                                      uint32_t msize_max,
                                      uint32_t idle_timeout_ms)
{
    if (fd < 0 || !ctl) {
        if (fd >= 0) close(fd);
        return STM_EINVAL;
    }

    /* Clamp msize against lp9's negotiable range. The lp9 server
     * itself clamps; we mirror so the per-conn buffer is sized to
     * hold any negotiable message. */
    if (msize_max < STM_LP9_MSIZE_MIN) msize_max = STM_LP9_MSIZE_MIN;
    if (msize_max > STM_LP9_MSIZE_MAX) msize_max = STM_LP9_MSIZE_MAX;

    /* Idle timeout discipline mirrors stm_stratumd_serve_client
     * (R95 P2-1 carry). */
    if (idle_timeout_ms > 0u) {
        struct timeval tv;
        tv.tv_sec  = (time_t)(idle_timeout_ms / 1000u);
        tv.tv_usec = (suseconds_t)((idle_timeout_ms % 1000u) * 1000u);
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }

    /* P9.5-PARALLEL-1: allocate a per-connection wrapper that pins the
     * peer's identity AND owns the per-fid sessions[] table for this
     * /ctl/ connection. The conn's caller_uid/gid are IMMUTABLE
     * thereafter; concurrent /ctl/ accept (the chunk's goal) is then
     * confused-deputy-safe because no shared scalar is overwritten
     * per-connection. The shared stm_ctl exposes only immutable
     * subsystem pointers (fs/pool/scrub/admin_uid) + the audit log
     * (event_buf, event_mu-guarded) + the worker-count refcount
     * (worker_mu / worker_cv that this destroy-time of stm_ctl waits
     * on). */
    if (!stratumd_work_begin(conn)) {   /* stopped before it began */
        close(fd);
        return STM_OK;
    }
    stm_ctl_conn *cn = NULL;
    stm_lp9_server *srv = NULL;
    stm_status rc = stm_ctl_conn_create(ctl, peer_uid, peer_gid, &cn);
    if (rc == STM_OK) {
        rc = stm_lp9_server_create(stm_ctl_vops(), cn,
                                      stm_ctl_root(ctl),
                                      msize_max, &srv);
        if (rc != STM_OK) stm_ctl_conn_destroy(cn);
    }
    const stratumd_served served = { .ctl = srv, .ctl_conn = cn };
    if (rc == STM_OK) conn_serves(conn, served);
    stratumd_work_end(conn);
    if (rc != STM_OK) {
        close(fd);
        return rc;
    }

    stratumd_frame req = { 0 }, resp = { 0 };
    if (!stratumd_frame_fits(&req, msize_max) ||
        !stratumd_frame_fits(&resp, msize_max)) {
        stratumd_frame_free(&req);
        stratumd_frame_free(&resp);
        conn_give_up(conn, served);
        close(fd);
        return STM_ENOMEM;
    }

    rc = STM_OK;
    while (1) {
        stratumd_frames_rest(fd, &req, &resp);
        int r = frame_read(fd, &req, 0u, 4u);
        if (r == 1) { rc = STM_OK; break; }
        if (r != 0) { rc = STM_EIO; break; }

        uint32_t size = stratumd_decode_le32(req.b);
        if (size < STM_LP9_HDR_SIZE || size > msize_max) {
            rc = STM_EPROTOCOL;
            break;
        }
        if (!stratumd_req_begin(conn)) break;   /* a stop: rc is STM_OK */
        rc = serve_ctl_one(fd, conn, srv, &req, size, &resp);
        stratumd_req_end(conn);
        if (rc != STM_OK) break;
    }

    stratumd_frame_free(&req);
    stratumd_frame_free(&resp);
    /* Its stm_ctl_conn's end decrements stm_ctl::worker_count and broadcasts
     * worker_cv, so a shutdown-blocked stm_ctl_destroy can unblock. */
    conn_give_up(conn, served);

    close(fd);
    return rc;
}

stm_status stm_stratumd_serve_ctl_client(int fd, stm_ctl *ctl,
                                           uid_t peer_uid, gid_t peer_gid,
                                           uint32_t msize_max,
                                           uint32_t idle_timeout_ms)
{
    return serve_ctl_client_on(fd, NULL, ctl, peer_uid, peer_gid,
                               msize_max, idle_timeout_ms);
}

/* P9.5-PARALLEL-1: per-connection worker context for the concurrent
 * /ctl/ accept loop. Mirrors stratumd_fs_worker_ctx (SWISS-4g) — every
 * accepted client gets a detached pthread that runs serve_ctl_client
 * to completion. The stm_ctl::worker_count refcount bracketing of
 * stm_ctl_conn_create/_destroy makes daemon shutdown wait until every
 * in-flight worker drains before tearing the shared ctl down. */
typedef struct {
    int       client_fd;
    stm_ctl  *ctl;
    uid_t     peer_uid;
    gid_t     peer_gid;
    uint32_t  msize_max;
    uint32_t  idle_timeout_ms;
    stratumd_conn *conn;
} stratumd_ctl_worker_ctx;

static void *stratumd_ctl_worker(void *arg)
{
    /* R113 P1-1 carry: block fatal signals inside the worker so
     * SIGINT/SIGTERM/SIGHUP/SIGQUIT route to the daemon's main
     * thread (which observes stop_flag → drives shutdown). Same
     * posture as stratumd_fs_worker above. */
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGHUP);
    sigaddset(&block, SIGQUIT);
    (void)pthread_sigmask(SIG_BLOCK, &block, NULL);

    stratumd_ctl_worker_ctx *ctx = arg;
    stratumd_conn *conn = ctx->conn;
    (void)serve_ctl_client_on(ctx->client_fd, conn, ctx->ctl,
                              ctx->peer_uid, ctx->peer_gid,
                              ctx->msize_max,
                              ctx->idle_timeout_ms);
    free(ctx);
    stratumd_conn_untrack(conn);
    return NULL;
}

static bool ctl_stop_asked(atomic_bool *stop_flag, atomic_bool *own_stop)
{
    if (stop_flag && atomic_load_explicit(stop_flag, memory_order_acquire)) return true;
    return own_stop && atomic_load_explicit(own_stop, memory_order_acquire);
}

/* `own_stop` is the flag of whoever runs this loop on a thread and has to end it
 * whatever became of the daemon's `stop_flag`, which may be NULL or nobody's to set. */
static stm_status accept_ctl_loop(int listen_fd, stm_ctl *ctl,
                                  uint32_t msize_max,
                                  uint32_t idle_timeout_ms,
                                  bool allow_unauthenticated_peer,
                                  atomic_bool *stop_flag,
                                  atomic_bool *own_stop)
{
    if (listen_fd < 0 || !ctl) return STM_EINVAL;

    if (idle_timeout_ms == 0u)
        idle_timeout_ms = STM_STRATUMD_DEFAULT_IDLE_MS;

    while (1) {
        if (ctl_stop_asked(stop_flag, own_stop))
            break;

        /* SWISS-4g: poll-then-accept. On macOS a shutdown() of a listening
         * AF_UNIX socket says ENOTCONN and wakes nothing, neither a blocked
         * accept() nor this poll, and on Thylacine it does nothing; on Linux
         * it shows here as POLLHUP. So the
         * flags are what ends this loop: we poll with a 200ms timeout and
         * re-check them between iterations. Discovered while debugging
         * test_9p_socket hangs after adding concurrent-accept (user
         * 2026-05-08). */
        struct pollfd pfd = { listen_fd, POLLIN, 0 };
        int prc = poll(&pfd, 1, /*timeout_ms=*/200);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return STM_EBACKEND;
        }
        if (prc == 0) continue;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (!(pfd.revents & POLLIN)) continue;

        int client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            /* Out of descriptors is a moment, not a reason to unmount. The listen
             * socket stays readable meanwhile, so wait rather than spin. */
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                pause_for_descriptors();
                continue;
            }
            if (ctl_stop_asked(stop_flag, own_stop))
                break;
            return STM_EBACKEND;
        }

        uid_t peer_uid = (uid_t)-1;
        gid_t peer_gid = (gid_t)-1;
        int   pc_rc    = peer_creds(client_fd, &peer_uid, &peer_gid);
        if (pc_rc != 0) {
            /* R95 P2-2 carry -- refuse on peer-credential failure unless the
             * caller opted in. #828 A-F4: when a SYSTEM principal is configured,
             * the DEK lifecycle verbs make this loop too sensitive to admit a
             * creds-failure peer as the daemon uid -- refuse unconditionally,
             * mirroring the FS loop's policy-active hardening. */
            if (!allow_unauthenticated_peer
                    || stm_ctl_system_uid_configured(ctl)) {
                fprintf(stderr,
                    "stratumd: refusing /ctl/ connection: "
                    "peer credentials unavailable (errno=%d); "
                    "set allow_unauthenticated_peer to opt in\n",
                    -pc_rc);
                close(client_fd);
                continue;
            }
            peer_uid = (uid_t)getuid();
            peer_gid = (gid_t)getgid();
        }

        /* P9.5-PARALLEL-1: spawn a detached pthread per /ctl/ connection
         * (mirror SWISS-4g FS pattern). Required because long-lived
         * /ctl/ clients (TUI pollers, Prometheus scrapers, future
         * kernel-9P mounts) previously starved each other on the
         * single serial accept slot — see
         * docs/p9.5-parallel-1-design.md section 1. */
        stratumd_ctl_worker_ctx *wctx = malloc(sizeof *wctx);
        if (!wctx) {
            close(client_fd);
            continue;
        }
        wctx->client_fd       = client_fd;
        wctx->ctl             = ctl;
        wctx->peer_uid        = peer_uid;
        wctx->peer_gid        = peer_gid;
        wctx->msize_max       = msize_max;
        wctx->idle_timeout_ms = idle_timeout_ms;
        wctx->conn            = stratumd_conn_track(client_fd, &g_ctl_inflight);
        if (!wctx->conn) {
            fprintf(stderr, "stratumd: refusing /ctl/ connection: "
                            "no room to track it (errno=%d)\n", errno);
            close(client_fd);
            free(wctx);
            continue;
        }

        pthread_t tid;
        int wprc = pthread_create(&tid, NULL, stratumd_ctl_worker, wctx);
        if (wprc != 0) {
            fprintf(stderr,
                "stratumd: pthread_create for /ctl/ worker failed (rc=%d)\n",
                wprc);
            stratumd_conn_untrack(wctx->conn);
            close(client_fd);
            free(wctx);
            continue;
        }
        /* Detached: stm_ctl::worker_count + stm_ctl_destroy's wait-on-
         * worker_cv handle the shutdown ordering. No join needed. */
        (void)pthread_detach(tid);
    }
    return STM_OK;
}

stm_status stm_stratumd_accept_ctl_loop(int listen_fd, stm_ctl *ctl,
                                          uint32_t msize_max,
                                          uint32_t idle_timeout_ms,
                                          bool allow_unauthenticated_peer,
                                          atomic_bool *stop_flag)
{
    return accept_ctl_loop(listen_fd, ctl, msize_max, idle_timeout_ms,
                           allow_unauthenticated_peer, stop_flag, NULL);
}

/* ────────────────────────────────────────────────────────────────────── */
/* stm_stratumd_run — full daemon lifecycle.                              */
/* ────────────────────────────────────────────────────────────────────── */

/* Ends the /ctl/ accept loop, then every /ctl/ connection. The join is what
 * makes the second step final, since nothing accepts after it. The loop ends on
 * its worker's own flag: the daemon's is not set on every way here, and the
 * shutdown() wakes the loop on Linux alone. */
static void stratumd_stop_ctl(int ctl_fd, pthread_t ctl_tid, atomic_bool *own_stop)
{
    atomic_store_explicit(own_stop, true, memory_order_release);
    (void)shutdown(ctl_fd, SHUT_RDWR);
    (void)pthread_join(ctl_tid, NULL);
    stratumd_conns_finish(&g_ctl_inflight);
}

/* Worker-thread context for the /ctl/ accept loop. The FS accept
 * loop runs on the calling thread of stm_stratumd_run; when /ctl/
 * is enabled, the /ctl/ accept loop runs on a dedicated pthread
 * spawned in run(). */
typedef struct {
    int           listen_fd;
    stm_ctl      *ctl;
    uint32_t      msize_max;
    uint32_t      idle_timeout_ms;
    bool          allow_unauthenticated_peer;
    atomic_bool  *stop_flag;
    atomic_bool   own_stop;  /* set by stratumd_stop_ctl */
    stm_status    rc;        /* set by worker; read by parent after join */
} ctl_worker_ctx;

static void *ctl_worker_main(void *arg)
{
    ctl_worker_ctx *w = (ctl_worker_ctx *)arg;
    w->rc = accept_ctl_loop(w->listen_fd, w->ctl,
                            w->msize_max,
                            w->idle_timeout_ms,
                            w->allow_unauthenticated_peer,
                            w->stop_flag, &w->own_stop);
    return NULL;
}

/* TLY-A2-impl-2: client-mode path. Pure proxy — no fs mount, no /ctl/,
 * no corvus consumer (Thylacine deployments typically run corvus_user
 * on the coord, not the per-user stratumd, though we accept it here
 * for symmetry once a use case lands). Mirrors stm_stratumd_run's
 * shutdown discipline: stop_flag observed → accept loop exits →
 * in-flight detached proxy workers exit naturally on EOF/error
 * (process-exit reclaims their stacks).
 *
 * Refusals on misconfig: client mode incompatible with fs_path /
 * keyfile_path / janus_socket / ctl_socket_path / user_policy. Each
 * surfaced as STM_EINVAL with a stderr line so operators see the
 * specific incompatibility. */
static stm_status stratumd_run_client(const stm_stratumd_opts *opts)
{
    if (!opts->coordinator_socket_path) {
        fprintf(stderr,
            "stratumd: --role client requires --coordinator-socket\n");
        return STM_EINVAL;
    }
    if (!opts->socket_path) {
        fprintf(stderr,
            "stratumd: --role client requires --listen\n");
        return STM_EINVAL;
    }
    /* Refuse coord-mode-only options. The user typed something
     * mutually inconsistent; better to fail loudly than to silently
     * ignore. */
    if (opts->fs_path) {
        fprintf(stderr,
            "stratumd: --role client does not accept fs-path "
            "(client mode mounts no filesystem)\n");
        return STM_EINVAL;
    }
    if (opts->keyfile_path || opts->janus_socket) {
        fprintf(stderr,
            "stratumd: --role client does not accept --keyfile / "
            "--janus-socket (client mode mounts no filesystem)\n");
        return STM_EINVAL;
    }
    if (opts->ctl_socket_path) {
        fprintf(stderr,
            "stratumd: --role client does not accept --ctl-listen "
            "(/ctl/ is coord-only per design §6)\n");
        return STM_EINVAL;
    }
    if (opts->user_policy) {
        fprintf(stderr,
            "stratumd: --role client does not accept --user-policy "
            "(per-uid policy is coord-only)\n");
        return STM_EINVAL;
    }
    if (opts->bind_pool_serial) {
        fprintf(stderr,
            "stratumd: --role client does not accept "
            "--bind-pool-serial (no fs mounted)\n");
        return STM_EINVAL;
    }

    int backlog = opts->backlog > 0 ? opts->backlog
                                     : STM_STRATUMD_DEFAULT_BACKLOG;
    mode_t mode = opts->socket_mode != 0
                    ? opts->socket_mode
                    : STM_STRATUMD_DEFAULT_SOCKET_MODE;

    uint32_t msize_max = opts->msize_max > 0u ? opts->msize_max
                                              : STM_9P_MSIZE_DEFAULT;

    /* Defense-in-depth: cap n_datasets_allowed at the matcher's
     * per-policy limit (parser-side already bounds, but a direct-
     * FFI caller might supply a raw array). */
    if (opts->n_datasets_allowed > STM_PROXY_9P_PATTERN_MAX) {
        fprintf(stderr,
            "stratumd: --role client: too many --datasets-allowed "
            "patterns (got %zu, max %u)\n",
            opts->n_datasets_allowed,
            (unsigned)STM_PROXY_9P_PATTERN_MAX);
        return STM_EINVAL;
    }
    if (opts->n_datasets_allowed > 0u && !opts->datasets_allowed) {
        fprintf(stderr,
            "stratumd: --role client: n_datasets_allowed > 0 but "
            "datasets_allowed is NULL\n");
        return STM_EINVAL;
    }

    /* Last, as the coordinator's: a start that fails never shows its path. */
    int listen_fd = stm_stratumd_listen_unix(opts->socket_path,
                                                backlog, mode,
                                                STM_STRATUMD_FS_SOCKBUF);
    if (listen_fd < 0) {
        fprintf(stderr,
            "stratumd: listen on %s failed: %s%s\n",
            opts->socket_path, strerror(-listen_fd), stm_unix_listen_hint(listen_fd));
        return STM_EBACKEND;
    }

    stm_status rc = stratumd_accept_proxy_loop(listen_fd,
                                                  opts->coordinator_socket_path,
                                                  opts->datasets_allowed,
                                                  opts->n_datasets_allowed,
                                                  msize_max,
                                                  opts->idle_timeout_ms,
                                                  opts->allow_unauthenticated_peer,
                                                  opts->stop_flag,
                                                  opts->coordinator_uid_check_enabled,
                                                  opts->coordinator_uid,
                                                  opts->single_session,
                                                  opts->single_session_wait_ms);

    stm_unix_listen_retire(listen_fd, opts->socket_path);
    close(listen_fd);
    return rc;
}

/* TLY-A3-keyslot-wrap (chunk 5b): the one-shot corvus-dataset
 * provisioning mode. Unlike stm_stratumd_run's serving path this binds
 * no socket and does not block — it mounts opts->fs_path, creates a
 * corvus-encrypted dataset (stm_fs_create_dataset_corvus +
 * stm_fs_init_dataset_root), and unmounts. stm_fs_unmount's final
 * stm_sync_commit is what makes the new dataset + its CORVUS keyslot
 * durable; its return value IS that commit's status.
 *
 * Refusals on misconfig (each its own stderr line — same posture as
 * stratumd_run_client): --corvus-dataset-path required + bounded +
 * control-byte-free; --corvus-session-token-file required (a WRAP
 * needs a token); --read-only refused (provisioning writes);
 * --ctl-listen refused (one-shot, nothing to serve). */
static stm_status image_must_exist(const stm_stratumd_opts *opts, bool missing_at_claim);

static bool say_scan_refusal(const stm_stratumd_opts *opts, stm_status rc,
                             const stm_sb_scan_refusal *why);

static stm_status stratumd_run_provision(const stm_stratumd_opts *opts, const int *claimed_fd,
                                         bool missing_at_claim)
{
    if (!opts->provision_dataset_name || !*opts->provision_dataset_name) {
        fprintf(stderr,
            "stratumd: --provision-corvus-dataset requires a "
            "non-empty dataset name\n");
        return STM_EINVAL;
    }
    if (!opts->provision_corvus_path || !*opts->provision_corvus_path) {
        fprintf(stderr,
            "stratumd: --provision-corvus-dataset requires "
            "--corvus-dataset-path <path>\n");
        return STM_EINVAL;
    }
    if (!opts->corvus_session_token_file) {
        fprintf(stderr,
            "stratumd: --provision-corvus-dataset requires "
            "--corvus-session-token-file (the WRAP needs a session "
            "token)\n");
        return STM_EINVAL;
    }
    if (!opts->corvus_unwrap_socket || !*opts->corvus_unwrap_socket) {
        /* R148 P3-2: the WRAP has no default socket path — refuse
         * loudly here rather than letting the operator hit a bare
         * STM_EINVAL from deep inside stm_corvus_wrap. */
        fprintf(stderr,
            "stratumd: --provision-corvus-dataset requires "
            "--corvus-socket (the WRAP has no default socket path)\n");
        return STM_EINVAL;
    }
    if (opts->read_only) {
        fprintf(stderr,
            "stratumd: --provision-corvus-dataset is incompatible "
            "with --read-only (provisioning writes a new dataset)\n");
        return STM_EINVAL;
    }
    if (opts->ctl_socket_path) {
        fprintf(stderr,
            "stratumd: --provision-corvus-dataset does not accept "
            "--ctl-listen (one-shot mode serves nothing)\n");
        return STM_EINVAL;
    }

    /* The corvus dataset path is operator-supplied; bound its length
     * and refuse control bytes (R99 P2-1 line-injection doctrine —
     * the path flows into the keyschema slot, the corvus wire, and
     * potentially /ctl/events). UTF-8 multi-byte (>= 0x80) passes. */
    size_t path_len = strlen(opts->provision_corvus_path);
    if (path_len == 0u || path_len > STM_CORVUS_DATASET_MAX) {
        fprintf(stderr,
            "stratumd: --corvus-dataset-path length %zu out of range "
            "(must be 1..%u)\n",
            path_len, (unsigned)STM_CORVUS_DATASET_MAX);
        return STM_EINVAL;
    }
    for (size_t k = 0; k < path_len; k++) {
        unsigned char c = (unsigned char)opts->provision_corvus_path[k];
        if (c < 0x20u || c == 0x7Fu) {
            fprintf(stderr,
                "stratumd: --corvus-dataset-path contains a control "
                "byte at offset %zu (refused)\n", k);
            return STM_EINVAL;
        }
    }

    /* Mount the pool. corvus_socket + token are forwarded so any
     * pre-existing CORVUS slots resolve at mount; a freshly-formatted
     * pool has only LEGACY slots and the forward is harmless. */
    stm_sb_scan_refusal refusal = {0};
    stm_fs_mount_opts mopts = {
        .read_only              = false,
        .keyfile_path           = opts->keyfile_path,
        .janus_socket           = opts->janus_socket,
        .keyfile_passphrase     = opts->keyfile_passphrase,
        .keyfile_passphrase_len = opts->keyfile_passphrase_len,
        .expected_pool_serial   = opts->bind_pool_serial
                                    ? opts->pool_serial : NULL,
        .corvus_socket             = opts->corvus_unwrap_socket,
        .corvus_session_token_file = opts->corvus_session_token_file,
        .claimed_fd                = claimed_fd,
        .scan_refusal              = &refusal,
    };
    stm_fs *fs = NULL;
    stm_status rc = image_must_exist(opts, missing_at_claim);
    if (rc != STM_OK) return rc;
    rc = stm_fs_mount(opts->fs_path, &mopts, &fs);
    if (rc != STM_OK) {
        fprintf(stderr,
            "stratumd: provisioning: mount of %s failed (rc=%d)\n",
            opts->fs_path, (int)rc);
        (void)say_scan_refusal(opts, rc, &refusal);
        return rc;
    }

    /* Load the 33-byte corvus session token for the WRAP. stm_fs_mount
     * already consumed + scrubbed its own copy (for mount-time
     * UNWRAP); the WRAP needs its own. mlock'd heap buffer (per
     * stm_corvus_load_token's contract); scrubbed + freed before
     * return. */
    uint8_t *token = malloc(STM_CORVUS_TOKEN_LEN);
    if (!token) {
        (void)stm_fs_unmount(fs);
        return STM_ENOMEM;
    }
    rc = stm_corvus_load_token(opts->corvus_session_token_file, token);
    if (rc != STM_OK) {
        fprintf(stderr,
            "stratumd: provisioning: failed to load corvus session "
            "token from %s (rc=%d)\n",
            opts->corvus_session_token_file, (int)rc);
        stm_ct_memzero(token, STM_CORVUS_TOKEN_LEN);
        (void)munlock(token, STM_CORVUS_TOKEN_LEN);
        free(token);
        (void)stm_fs_unmount(fs);
        return rc;
    }

    stm_corvus_mount_cfg cc = {
        .socket_path   = opts->corvus_unwrap_socket,
        .session_token = token,
        /* timeouts 0 → the corvus client substitutes a production-safe
         * default (R144 P2-1); n_retries 0 → single attempt. */
    };

    uint64_t parent = opts->provision_parent != 0u
                          ? opts->provision_parent : 1u;
    uint64_t new_id = 0;
    rc = stm_fs_create_dataset_corvus(fs, parent,
                                         opts->provision_dataset_name,
                                         opts->provision_corvus_path,
                                         path_len, &cc, &new_id);
    if (rc == STM_OK) {
        /* Initialize the new dataset's root inode so the provisioned
         * dataset is immediately attachable. mode 0755, owned by the
         * daemon's effective uid/gid (the operator running the
         * provision). v1.0 limitation: if this fails after the
         * dataset was created, stm_fs_unmount's final commit still
         * persists the keyed-but-rootless dataset — a retry with the
         * same name then refuses STM_EEXIST (no silent corruption).
         * init_dataset_root failure on a fresh dataset is ENOMEM /
         * ECORRUPT only — catastrophic + rare. */
        uint64_t root_ino = 0;
        rc = stm_fs_init_dataset_root(fs, new_id, 0755u,
                                         (uint32_t)geteuid(),
                                         (uint32_t)getegid(),
                                         &root_ino);
        if (rc != STM_OK) {
            fprintf(stderr,
                "stratumd: provisioning: dataset %llu created but "
                "root-inode init failed (rc=%d)\n",
                (unsigned long long)new_id, (int)rc);
        }
    } else {
        fprintf(stderr,
            "stratumd: provisioning: create corvus dataset '%s' "
            "failed (rc=%d)\n",
            opts->provision_dataset_name, (int)rc);
    }

    /* The token is no longer needed — scrub, munlock, free before
     * unmount (R148 P3-3: undo stm_corvus_load_token's mlock). */
    stm_ct_memzero(token, STM_CORVUS_TOKEN_LEN);
    (void)munlock(token, STM_CORVUS_TOKEN_LEN);
    free(token);

    /* Unmount. For a mutable handle this performs the final
     * stm_sync_commit that makes the new dataset + CORVUS keyslot
     * durable; its return value IS that commit's status. */
    stm_status urc = stm_fs_unmount(fs);

    if (rc != STM_OK) return rc;       /* provisioning op failed */
    if (urc != STM_OK) {
        fprintf(stderr,
            "stratumd: provisioning: final commit failed (rc=%d)\n",
            (int)urc);
        return urc;
    }
    fprintf(stderr,
        "stratumd: provisioned corvus dataset '%s' (id=%llu, "
        "corvus-path '%s')\n",
        opts->provision_dataset_name, (unsigned long long)new_id,
        opts->provision_corvus_path);
    return STM_OK;
}

/*
 * Two daemons on one image each write commits the other knows nothing of, and
 * the pool is lost. A volume is a file or a disk, so opening it twice takes
 * only two windows; a disk the system has mounted is another writer.
 */
static stm_status image_lock(const char *path, int *out_fd, int *out_hold_fd, bool *missing)
{
    stm_status s = stm_bdev_claim_image(path, false, out_fd, out_hold_fd);
    *missing = s == STM_ENOENT;
    if (s == STM_EBUSY && errno == EBUSY) {
        fprintf(stderr, "stratumd: a disk the system is using (mounted?): %s\n", path);
        return s;
    }
    if (s == STM_EBUSY) {
        fprintf(stderr, "stratumd: already open in another stratumd: %s\n", path);
        return s;
    }
    if (s == STM_ESTALE) {
        fprintf(stderr, "stratumd: %s led to another device while it was being claimed\n", path);
        return s;
    }
    /* A filesystem that cannot lock is said and served; any other failure to
     * claim it is refused, as no lock and no exclusion would be held. A
     * missing image: image_must_exist, once the options pass. */
    if (s == STM_ENOLCK && *out_fd >= 0) {
        fprintf(stderr, "stratumd: warning: cannot lock %s (%s); it is held open "
                        "exclusively, which keeps the system and this version's daemons "
                        "out, not an older one\n", path, strerror(errno));
    } else if (s == STM_ENOLCK) {
        fprintf(stderr, "stratumd: warning: cannot lock %s (%s), so nothing "
                        "stops a second daemon opening it\n", path, strerror(errno));
    } else if (s != STM_OK && s != STM_ENOENT) {
        fprintf(stderr, "stratumd: cannot open %s: %s\n", path, strerror(errno));
        return s;
    }
    return STM_OK;
}

/*
 * The device is a file that whoever started the daemon has open, so the claim is on
 * that file and its name is not opened. What cannot be a device is refused before a
 * byte of it is read. A lock that keeps others out wants a descriptor that can write
 * (flock is a record lock on Thylacine, as on NFS), so one that is open for reading alone
 * takes a shared one, which keeps every writer out all the same. Behind a server that has no locks,
 * as a card's has none, nobody but that server can keep a second daemon out: that is said and served.
 */
static stm_status device_fd_claim(const stm_stratumd_opts *opts)
{
    const int fd = opts->device_fd;
    struct stat st;
    const int fl = fcntl(fd, F_GETFL);
    const char *why = NULL;
    if (opts->client_mode)
        why = "a client has no device";
    else if (fd <= STDERR_FILENO)
        why = "the daemon's own input and output are there";
    else if (fl < 0 || fstat(fd, &st) != 0)
        why = "nothing is open there";
    else if (!S_ISREG(st.st_mode))
        why = "it is no regular file";
    else if (st.st_size <= 0)
        why = "the file is empty";
    else if (fl & O_APPEND)
        why = "it is open for appending, and a device is written in place";
    else if ((fl & O_ACCMODE) == O_WRONLY)
        why = "it is not open for reading";
    else if (!opts->read_only && (fl & O_ACCMODE) != O_RDWR)
        why = "it is open for reading alone, and --read-only is not given";
    if (why) {
        fprintf(stderr, "stratumd: descriptor %d cannot be the device %s: %s\n",
                fd, opts->fs_path ? opts->fs_path : "", why);
        return STM_EINVAL;
    }
    if (flock(fd, ((fl & O_ACCMODE) == O_RDONLY ? LOCK_SH : LOCK_EX) | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK) {
            fprintf(stderr, "stratumd: already open in another stratumd: %s\n", opts->fs_path);
            return STM_EBUSY;
        }
        if (errno == ENOLCK) {
            fprintf(stderr, "stratumd: the server of %s gives no lock; that server alone "
                            "keeps a second daemon out\n", opts->fs_path);
            return STM_OK;
        }
        fprintf(stderr, "stratumd: warning: cannot lock %s (%s), so nothing "
                        "stops a second daemon opening it\n", opts->fs_path, strerror(errno));
    }
    return STM_OK;
}

/* The block layer creates what it is asked to open, and an empty file at a mistyped name helps nobody.
 * One the claim found missing is refused though it is there now: it would be served unclaimed. */
static stm_status image_must_exist(const stm_stratumd_opts *opts, bool missing_at_claim)
{
#if !defined(__thylacine__)
    const char *path = opts->fs_path;
    struct stat st;
    if (opts->device_fd_named) return STM_OK;
    if (missing_at_claim || (stat(path, &st) != 0 && errno == ENOENT)) {
        fprintf(stderr, "stratumd: no such image: %s\n", path);
        return STM_ENOENT;
    }
#else
    (void)opts; (void)missing_at_claim;
#endif
    return STM_OK;
}

/*
 * A failed mount hands back one number, and the person at the other end needs to know
 * whether to retype something. The key is loaded again only on the way out, so the
 * second derivation costs nothing when the mount works.
 */
static void say_why_mount_failed(const stm_stratumd_opts *opts, stm_status rc)
{
    if (rc == STM_ENOENT && opts->keyfile_path && access(opts->keyfile_path, F_OK) != 0) {
        fprintf(stderr, "stratumd: no such keyfile: %s\n", opts->keyfile_path);
        return;
    }
    if (rc == STM_EBADVERSION || rc == STM_ERANGE) {
        fprintf(stderr, "stratumd: cannot read %s or its keyfile: an unknown format, or a "
                        "passphrase given for a key without one, or the reverse\n", opts->fs_path);
        return;
    }
    if (rc == STM_ENODEV) {
        fprintf(stderr, "stratumd: there is no disk at %s\n", opts->fs_path);
        return;
    }
    if (rc == STM_EROFS) {
        fprintf(stderr, "stratumd: %s takes no writes: it can be served read-only\n", opts->fs_path);
        return;
    }
    if (rc == STM_ECORRUPT) {
        fprintf(stderr, "stratumd: %s is damaged: some of its records contradict each other or "
                        "cannot be read, so it is not served\n", opts->fs_path);
        if (!opts->read_only)
            fprintf(stderr, "stratumd: with --read-only it is served if they only contradict each "
                            "other, and the files that this concerns are named\n");
        return;
    }
    if (rc != STM_EBADTAG && rc != STM_ENOTSUPPORTED) return;
    if (opts->keyfile_path && opts->keyfile_passphrase) {
        stm_hybrid_keys keys;
        memset(&keys, 0, sizeof keys);
        stm_status ks = stm_keyfile_load_passphrase(opts->keyfile_path, opts->keyfile_passphrase,
                                                    opts->keyfile_passphrase_len, &keys);
        stm_hybrid_keys_wipe(&keys);
        if (ks == STM_EBADTAG) {
            fprintf(stderr, "stratumd: wrong passphrase for %s\n", opts->keyfile_path);
            return;
        }
        if (ks == STM_ENOTSUPPORTED) {
            fprintf(stderr, "stratumd: %s names a cipher this build does not have: another "
                            "build of Stratum made it, or its header is damaged\n",
                    opts->keyfile_path);
            return;
        }
    }
    if (rc == STM_ENOTSUPPORTED) {
        fprintf(stderr, "stratumd: %s names a cipher or a redundancy this build does not have: "
                        "another build of Stratum made it\n", opts->fs_path);
        return;
    }
    fprintf(stderr, "stratumd: %s failed its integrity check: the key does not open it, "
                    "or it is damaged\n", opts->fs_path);
}

typedef struct {
    stm_dataset_entry *e;
    size_t             n, cap;
} damaged_list;

static bool collect_entry(const stm_dataset_entry *entry, void *ctx)
{
    damaged_list *l = ctx;
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2u : 16u;
        stm_dataset_entry *ne = realloc(l->e, nc * sizeof *ne);
        if (!ne) return false;
        l->e = ne;
        l->cap = nc;
    }
    l->e[l->n++] = *entry;
    return true;
}

/* A line of text for a terminal or a log, with names in it that somebody else chose. */
typedef struct {
    char   s[1024];
    size_t n;
} said_line;

/* How many bytes the character at `b` has and what its number is; 0 bytes where they are not
 * UTF-8. */
static size_t said_char(const uint8_t *b, size_t len, uint32_t *out)
{
    const size_t n = b[0] < 0x80u ? 1u : b[0] < 0xC2u ? 0u : b[0] < 0xE0u ? 2u
                   : b[0] < 0xF0u ? 3u : b[0] < 0xF5u ? 4u : 0u;
    if (n == 0 || n > len) return 0;
    uint32_t c = n == 1u ? b[0] : b[0] & (0x7Fu >> n);
    for (size_t i = 1u; i < n; i++) {
        if ((b[i] & 0xC0u) != 0x80u) return 0;
        c = c << 6 | (b[i] & 0x3Fu);
    }
    if (n == 3u && (c < 0x800u || (c >= 0xD800u && c < 0xE000u))) return 0;
    if (n == 4u && (c < 0x10000u || c > 0x10FFFFu)) return 0;
    *out = c;
    return n;
}

/* A control character, one that turns the text around or ends its line, and a byte that is of no
 * character, which a terminal may take for one of those, is a '?' there. A line that is too long
 * ends in dots. */
static void line_add(said_line *l, const uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len;) {
        uint32_t c = 0;
        size_t n = said_char(b + i, len - i, &c);
        const bool no = n == 0 || c < 0x20u || (c >= 0x7Fu && c < 0xA0u) ||
                        (c >= 0x2028u && c <= 0x202Eu) || (c >= 0x2066u && c <= 0x2069u);
        const size_t room = sizeof l->s - 4u - l->n;
        if (n == 0) n = 1u;
        if (room < (no ? 1u : n)) {             /* full from here on */
            memset(l->s + l->n, '.', room + 3u);
            l->n += room;
            l->s[l->n + 3u] = '\0';
            return;
        }
        if (no) l->s[l->n++] = '?';
        else {
            memcpy(l->s + l->n, b + i, n);
            l->n += n;
        }
        l->s[l->n] = '\0';
        i += n;
    }
}

/* (ca): the pool mounted without each dataset whose tree failed its check;
 * the operator hears which, since every op on them now refuses. */
static void say_damaged_datasets(const stm_stratumd_opts *opts, stm_fs *fs)
{
    size_t n = stm_fs_damaged_count(fs);
    if (n == 0) return;
    fprintf(stderr, "stratumd: %s: %zu dataset(s) did not read at mount and are refused; "
                    "the rest of the pool is served\n", opts->fs_path, n);
    damaged_list l = { NULL, 0, 0 };
    if (stm_fs_dataset_iter(fs, collect_entry, &l) == STM_OK) {
        for (size_t i = 0; i < l.n; i++) {
            stm_status why = stm_fs_dataset_damaged_why(fs, l.e[i].id);
            if (why == STM_OK) continue;
            said_line name = { .n = 0 };
            line_add(&name, l.e[i].name, l.e[i].name_len);
            fprintf(stderr, "stratumd:   dataset %llu (%s): %s (rc=%d)\n",
                    (unsigned long long)l.e[i].id, name.s,
                    why == STM_EIO ? "the device failed a read of its tree"
                                   : "its tree failed its integrity check",
                    (int)why);
        }
    }
    free(l.e);
    fprintf(stderr, "stratumd: to recover a damaged dataset by other means, mount "
                    "read-only first\n");
    fprintf(stderr, "stratumd: a snapshot of a damaged dataset that reads whole can "
                    "still be cloned, but the clone keeps that snapshot, and so the "
                    "dataset, until the clone is destroyed; to discard the dataset, "
                    "delete its snapshots and write its id to the ctl file "
                    "datasets/<id>/destroy, and the next mount completes the "
                    "reconcile\n");
}

/* A directory that the walk for the paths came to, and by which other. */
typedef struct {
    uint64_t ino;
    size_t   up;                /* the place of its own directory in the list */
    uint8_t *name;
    size_t   len;
} walked_dir;

/* Each once: on a volume that somebody made, a directory can be in itself, or in many. */
typedef struct {
    walked_dir *d;
    size_t      n, cap;
    size_t     *at;             /* 2 * cap places by a directory's number: its place in d, plus one */
} walked;

static size_t *walked_place(size_t *at, size_t places, const walked_dir *d, uint64_t ino)
{
    size_t h = (size_t)((ino * UINT64_C(0x9E3779B97F4A7C15)) >> 32) & (places - 1u);
    while (at[h] != 0 && d[at[h] - 1u].ino != ino) h = (h + 1u) & (places - 1u);
    return &at[h];
}

static bool walked_add(walked *w, uint64_t ino, size_t up, const uint8_t *name, size_t len)
{
    if (w->n != 0 && *walked_place(w->at, w->cap * 2u, w->d, ino) != 0) return true;
    if (w->n == w->cap) {
        const size_t nc = w->cap ? w->cap * 2u : 64u;
        walked_dir *nd = realloc(w->d, nc * sizeof *nd);
        if (!nd) return false;
        w->d = nd;
        size_t *na = calloc(nc * 2u, sizeof *na);
        if (!na) return false;
        for (size_t i = 0; i < w->n; i++) *walked_place(na, nc * 2u, nd, nd[i].ino) = i + 1u;
        free(w->at);
        w->at = na;
        w->cap = nc;
    }
    uint8_t *own = malloc(len + 1u);
    if (!own) return false;
    memcpy(own, name, len);
    w->d[w->n] = (walked_dir){ .ino = ino, .up = up, .name = own, .len = len };
    *walked_place(w->at, w->cap * 2u, w->d, ino) = ++w->n;
    return true;
}

static void line_add_path(said_line *l, const walked *w, size_t at)
{
    size_t up[64], n = 0;
    for (; at != 0 && n < sizeof up / sizeof up[0]; at = w->d[at].up) up[n++] = at;
    if (at != 0) line_add(l, (const uint8_t *)"/...", 4u);
    while (n != 0) {
        const walked_dir *d = &w->d[up[--n]];
        line_add(l, (const uint8_t *)"/", 1u);
        line_add(l, d->name, d->len);
    }
}

/* One line for each file of `c` from `from` up to `to`, all of the dataset that `ds` is a line
 * about: its path, the first that the directories give, or its number where none does (a file
 * removed while it was open, a dataset whose directories do not read). */
static void say_conflicting_files(stm_fs *fs, const said_line *ds, const stm_extent_conflicts *c,
                                  uint32_t from, uint32_t to)
{
    const uint64_t id = c->named[from].dataset_id;
    bool said[STM_EXTENT_CONFLICTS_NAMED] = { false };
    uint32_t left = to - from;
    walked w = { NULL, 0, 0, NULL };
    static stm_fs_dirent_entry e[64];       /* the daemon starts in one thread */
    bool room = walked_add(&w, 1u, 0, (const uint8_t *)"", 0);
    for (size_t at = 0; room && left != 0 && at < w.n; at++) {
        uint64_t cursor = 0;
        for (size_t got = 1; room && left != 0 && got != 0;) {
            if (stm_fs_readdir(fs, id, w.d[at].ino, w.d[w.d[at].up].ino, STM_FS_READDIR_FLAG_NO_DOTS,
                               &cursor, e, sizeof e / sizeof e[0], &got) != STM_OK)
                break;
            for (size_t i = 0; room && i < got; i++) {
                if (e[i].child_type == STM_DT_DIR) {
                    room = walked_add(&w, e[i].child_ino, at, e[i].name, e[i].name_len);
                    continue;
                }
                for (uint32_t k = from; k < to; k++) {
                    if (said[k] || c->named[k].ino != e[i].child_ino) continue;
                    said_line l = *ds;
                    line_add_path(&l, &w, at);
                    line_add(&l, (const uint8_t *)"/", 1u);
                    line_add(&l, e[i].name, e[i].name_len);
                    fprintf(stderr, "stratumd:   %s\n", l.s);
                    said[k] = true;
                    left--;
                }
            }
        }
    }
    for (uint32_t k = from; k < to; k++)
        if (!said[k])
            fprintf(stderr, "stratumd:   %sfile number %llu, whose name was not found\n", ds->s,
                    (unsigned long long)c->named[k].ino);
    for (size_t i = 0; i < w.n; i++) free(w.d[i].name);
    free(w.d);
    free(w.at);
}

/* A read-only mount goes on over records that contradict each other: which files they are of. */
static void say_conflicts(const stm_stratumd_opts *opts, stm_fs *fs)
{
    const stm_extent_conflicts *c = stm_fs_conflicts(fs);
    if (c->places == 0 && c->files == 0) return;
    fprintf(stderr, "stratumd: %s is damaged: some of its records contradict each other, so it "
                    "is served read-only\n", opts->fs_path);
    if (c->files == 0)
        fprintf(stderr, "stratumd: no file that can be read has a part in it: %llu place(s) of "
                        "data that only a snapshot, a damaged dataset or nothing names\n",
                (unsigned long long)c->places);
    else
        fprintf(stderr, "stratumd: %llu file(s) may be old in part, or not read there; no other "
                        "that can be read has a part in it:\n", (unsigned long long)c->files);
    damaged_list l = { NULL, 0, 0 };
    if (stm_fs_dataset_iter(fs, collect_entry, &l) != STM_OK) l.n = 0;
    for (uint32_t at = 0, to; at < c->n; at = to) {
        const uint64_t id = c->named[at].dataset_id;
        for (to = at + 1u; to < c->n && c->named[to].dataset_id == id; to++) {}
        said_line ds;
        ds.n = (size_t)snprintf(ds.s, sizeof ds.s, "dataset %llu", (unsigned long long)id);
        for (size_t i = 0; i < l.n; i++)
            if (l.e[i].id == id && l.e[i].name_len != 0) {   /* the first one has none */
                line_add(&ds, (const uint8_t *)" (", 2u);
                line_add(&ds, l.e[i].name, l.e[i].name_len);
                line_add(&ds, (const uint8_t *)")", 1u);
            }
        line_add(&ds, (const uint8_t *)": ", 2u);
        say_conflicting_files(fs, &ds, c, at, to);
    }
    free(l.e);
    if (c->files > c->n)
        fprintf(stderr, "stratumd:   and %llu more, not named here\n",
                (unsigned long long)(c->files - c->n));
}

/* A bootstrap reconcile that did not complete swept nothing: whatever
 * stopped it (a damaged tree, a node only a snapshot holds, memory), the
 * metadata it would have reclaimed stays allocated until a mount
 * completes it. */
static void say_reconcile(const stm_stratumd_opts *opts, stm_fs *fs)
{
    stm_status rc = stm_fs_reconcile_status(fs);
    if (rc == STM_OK || rc == STM_EROFS) return;
    fprintf(stderr, "stratumd: %s: the metadata reconcile did not complete (rc=%d); "
                    "until a mount completes it, crash orphans, the metadata nodes each "
                    "mount's last commit freed, and the node frees of every snapshot "
                    "delete and rollback stay allocated\n",
            opts->fs_path, (int)rc);
}

/* A mount that stops rather than roll back past a commit it cannot read, or
 * past a newer build's, or that finds only an older build's pool, or a
 * device smaller than the pool recorded, or an uberblock whose recorded
 * size does not fit where it was read, says where that uberblock is, so the
 * slot can be found and dealt with. Returns whether it said anything. */
static bool say_scan_refusal(const stm_stratumd_opts *opts, stm_status rc,
                             const stm_sb_scan_refusal *why)
{
    if (rc == STM_EBADVERSION && why->version > STM_UB_VERSION) {
        fprintf(stderr, "stratumd: %s was written by a newer build of Stratum: uberblock "
                        "version %u in label %u slot %u (byte offset %llu); this build "
                        "reads versions %u to %u and does not mount it\n",
                opts->fs_path, why->version, why->label_idx, why->slot_idx,
                (unsigned long long)why->byte_offset, (unsigned)STM_UB_VERSION_MIN_COMPAT,
                (unsigned)STM_UB_VERSION);
        return true;
    }
    if (rc == STM_EBADVERSION && why->version != 0) {
        fprintf(stderr, "stratumd: %s was written by an older build of Stratum: uberblock "
                        "version %u in label %u slot %u (byte offset %llu); this build "
                        "reads versions %u to %u and cannot upgrade it: re-create the "
                        "pool\n",
                opts->fs_path, why->version, why->label_idx, why->slot_idx,
                (unsigned long long)why->byte_offset, (unsigned)STM_UB_VERSION_MIN_COMPAT,
                (unsigned)STM_UB_VERSION);
        return true;
    }
    if (rc == STM_ERANGE && why->recorded_bytes != 0) {
        fprintf(stderr, "stratumd: %s is %llu bytes, smaller than the %llu bytes the pool "
                        "recorded for it (uberblock in label %u slot %u): the end of the pool "
                        "is gone, and the mount stops; restore the device's size\n",
                opts->fs_path, (unsigned long long)why->device_bytes,
                (unsigned long long)why->recorded_bytes, why->label_idx, why->slot_idx);
        return true;
    }
    if (rc == STM_ECORRUPT && why->best_gen != 0) {
        fprintf(stderr, "stratumd: %s: the uberblock of generation %llu in label %u slot %u "
                        "(byte offset %llu) records no size, or another size, for this device "
                        "than the one its labels were read at; the mount stops\n",
                opts->fs_path, (unsigned long long)why->best_gen, why->label_idx,
                why->slot_idx, (unsigned long long)why->byte_offset);
        return true;
    }
    if (rc != STM_EIO || why->gen == 0) return false;
    fprintf(stderr, "stratumd: %s: the newest commit may be generation %llu, in uberblock "
                    "slot %u, whose copy in label %u (byte offset %llu) the device cannot "
                    "read and whose other copies do not rule it out; the mount stops "
                    "rather than go back to generation %llu\n",
            opts->fs_path, (unsigned long long)why->gen, why->slot_idx, why->label_idx,
            (unsigned long long)why->byte_offset, (unsigned long long)why->best_gen);
    return true;
}

static stm_status stratumd_run_locked(const stm_stratumd_opts *opts, const int *claimed_fd,
                                      bool missing_at_claim);

stm_status stm_stratumd_run(const stm_stratumd_opts *opts)
{
    if (!opts || !opts->socket_path)
        return STM_EINVAL;
    if (opts->device_fd_named) {
        stm_status s = device_fd_claim(opts);
        return s == STM_OK ? stratumd_run_locked(opts, &opts->device_fd, false) : s;
    }
    int lock_fd = -1;
    int lock_hold_fd = -1;
    bool missing = false;
    if (opts->fs_path) {
        stm_status s = image_lock(opts->fs_path, &lock_fd, &lock_hold_fd, &missing);
        if (s != STM_OK) return s;
    }
    /* The mount goes through the descriptor the lock is on: the image served is the
     * one that is locked, wherever its name leads by the time it is mounted. */
    stm_status rc = stratumd_run_locked(opts, &lock_fd, missing);
    if (lock_fd >= 0) close(lock_fd);
    if (lock_hold_fd >= 0) close(lock_hold_fd);
    return rc;
}

static stm_status stratumd_run_locked(const stm_stratumd_opts *opts, const int *claimed_fd,
                                      bool missing_at_claim)
{

    /* A-3: publish the host-bake owner override before any worker spawns
     * (one-shot publication; workers only read). Disabled by default --
     * only --bake-owner-uid / --bake-owner-gid set it. */
    g_bake_owner_enabled = opts->bake_owner_enabled;
    g_bake_owner_uid     = opts->bake_owner_uid;
    g_bake_owner_gid     = opts->bake_owner_gid;

    /* CF-2a: publish the FS worker-pool size (same one-shot discipline;
     * the per-connection threads only read it). */
    g_fs_workers = fs_workers_resolve(opts->fs_workers);

    /* TLY-A2-impl-2: client-mode dispatch BEFORE the mount-related
     * argument checks. Client mode validates its own argument shape
     * separately (no fs_path required). */
    if (opts->client_mode) return stratumd_run_client(opts);

    if (!opts->fs_path) return STM_EINVAL;

    /* TLY-A3-keyslot-wrap (5b): one-shot corvus-dataset provisioning —
     * mounts, creates the dataset, unmounts; binds no socket and does
     * not block. Branches before the serving mount-opts build below
     * (stratumd_run_provision builds its own). */
    if (opts->provision_corvus) return stratumd_run_provision(opts, claimed_fd, missing_at_claim);

    stm_sb_scan_refusal refusal = {0};
    stm_fs_mount_opts mopts = {
        .read_only             = opts->read_only,
        .keyfile_path          = opts->keyfile_path,
        .janus_socket          = opts->janus_socket,
        .keyfile_passphrase     = opts->keyfile_passphrase,
        .keyfile_passphrase_len = opts->keyfile_passphrase_len,
        /* TLY-A1: forward pool_serial if --bind-pool-serial was set. */
        .expected_pool_serial   = opts->bind_pool_serial
                                    ? opts->pool_serial : NULL,
        /* TLY-A3-keyslot: forward corvus unwrap config. corvus is
         * consulted only when corvus_session_token_file is set. */
        .corvus_socket             = opts->corvus_unwrap_socket,
        .corvus_session_token_file = opts->corvus_session_token_file,
        .claimed_fd                = claimed_fd,
        .scan_refusal              = &refusal,
    };

    stm_fs *fs = NULL;
    stm_status rc = image_must_exist(opts, missing_at_claim);
    if (rc != STM_OK) return rc;
    rc = stm_fs_mount(opts->fs_path, &mopts, &fs);
    if (rc != STM_OK) {
        if (!say_scan_refusal(opts, rc, &refusal))
            say_why_mount_failed(opts, rc);
        if (rc == STM_ESERIAL && opts->bind_pool_serial) {
            /* TLY-A1: log the truncated observed serial + truncated
             * expected serial. Full values stay out of the public
             * stderr surface (confidentiality per §3.4 of the spec).
             * Future /ctl/events surface gets the full pair. */
            char exp_hex[9] = {0};
            for (int i = 0; i < 4; i++) {
                snprintf(exp_hex + 2*i, 3, "%02x",
                         opts->pool_serial[i]);
            }
            fprintf(stderr,
                "stratumd: pool serial mismatch (expected=%s...); "
                "refusing to mount per --bind-pool-serial discipline\n",
                exp_hex);
        }
        return rc;
    }
    say_damaged_datasets(opts, fs);
    say_conflicts(opts, fs);
    say_reconcile(opts, fs);

    int      backlog = opts->backlog > 0 ? opts->backlog
                                          : STM_STRATUMD_DEFAULT_BACKLOG;
    mode_t   mode    = opts->socket_mode != 0 ? opts->socket_mode
                                              : STM_STRATUMD_DEFAULT_SOCKET_MODE;

    /* The FS socket listens from here and takes its path last, below: whoever waits
     * for the daemon waits for that path, and it must not be there while a step that
     * can still fail, /ctl/ among them, is ahead. */
    char fs_staged[STM_UNIX_STAGED_MAX];
    int listen_fd = listen_unix_fd(opts->socket_path, backlog, mode,
                                   STM_STRATUMD_FS_SOCKBUF, fs_staged, sizeof fs_staged);
    if (listen_fd < 0) {
        fprintf(stderr,
            "stratumd: listen on %s failed: %s%s\n",
            opts->socket_path, strerror(-listen_fd), stm_unix_listen_hint(listen_fd));
        (void)stm_fs_unmount(fs);
        return STM_EBACKEND;
    }

    uint32_t msize_max = opts->msize_max > 0u ? opts->msize_max
                                              : STM_9P_MSIZE_DEFAULT;
    uint64_t root_ds   = opts->root_dataset > 0u ? opts->root_dataset
                                                  : 1u;

    /* P9-CTL-2c: optional /ctl/ socket setup. Opt-in via
     * opts->ctl_socket_path. The order is:
     *   1. Create stm_ctl (attaches fs).
     *   2. Stamp daemon's effective uid as admin_uid (so root-launched
     *      stratumd grants its operator admin rights on /ctl/).
     *   3. Bind /ctl/ socket.
     *   4. Spawn /ctl/ accept loop on a worker pthread.
     * Any failure tears down in reverse. */
    stm_ctl       *ctl       = NULL;
    stm_scrub     *scrub     = NULL;
    int            ctl_fd    = -1;
    pthread_t      ctl_tid   = 0;
    bool           ctl_started = false;
    ctl_worker_ctx wctx;
    memset(&wctx, 0, sizeof wctx);

    if (opts->ctl_socket_path) {
        rc = stm_ctl_create(fs, &ctl);
        if (rc != STM_OK) {
            fprintf(stderr,
                "stratumd: stm_ctl_create failed (rc=%d)\n", (int)rc);
            close(listen_fd);
            (void)unlink(fs_staged);
            (void)stm_fs_unmount(fs);
            return rc;
        }
        /* A-6: the admin identity is CONFIGURED, never INFERRED.
         * Only set it when the operator NAMED a principal; otherwise
         * leave stm_ctl_create's (uid_t)-1, which denies.
         *
         * This used to be `stm_ctl_set_admin_uid(ctl, geteuid())`. That
         * inference is sound on Linux, where the daemon's euid names the
         * daemon -- and wrong on Thylacine, where PRINCIPAL_SYSTEM is a
         * SHARED TCB identity, so it would have granted /ctl admin to
         * init, the warden and every boot service at once. It was masked
         * until now only because pouch's geteuid() returned an -ENOSYS
         * sentinel that matched no principal; making that call TRUTHFUL
         * (the other half of A-6) would have turned the latent grant
         * live. Both halves land together for that reason. */
        if (opts->admin_uid_set)
            (void)stm_ctl_set_admin_uid(ctl, opts->admin_uid);

        /* TLY-A5-impl-1c: optional corvus principal. When the
         * operator passed --corvus-admin-uid, that uid is admitted
         * by the mark-snapshot-compromised verb alongside admin —
         * corvus can autonomously raise the F13 alarm. Set BEFORE
         * the accept-loop pthread spawn (R97 P2-2 timing barrier:
         * the pthread_create happens-before edge publishes this
         * write to every worker). */
        if (opts->corvus_admin_uid_set)
            (void)stm_ctl_set_corvus_admin_uid(ctl, opts->corvus_admin_uid);

        /* TLY-A5b: the SYSTEM principal + corvus socket for the DEK
         * lifecycle verbs (provision-dek / install-dek / evict-dek). The
         * A-5b login coordinator runs as PRINCIPAL_SYSTEM and gates the
         * verbs on it via --system-uid. DECOUPLED from --bake-owner-uid
         * (#827): the runtime coordinator must NOT enable bake-owner --
         * that would stamp every per-user home file SYSTEM-owned instead
         * of honoring the per-user proxy's SO_PEERCRED, breaking kernel
         * rwx ownership. With system_uid unset ((uid_t)-1) the verbs fail
         * closed. The corvus socket is the same --corvus-socket the
         * mount-time UNWRAP uses (NULL when corvus is not configured ->
         * install refuses). Same timing barrier as the gates above (set
         * before the accept pthread). */
        (void)stm_ctl_set_system_uid(ctl, opts->system_uid);
        (void)stm_ctl_set_corvus_socket(ctl, opts->corvus_unwrap_socket,
                                          0, 0, 0);
        if (opts->stop_flag)
            (void)stm_ctl_set_halt(ctl, ask_to_stop, opts->stop_flag);

        /* S5-PRE-A: attach pool + scrub so /ctl/pools/<uuid>/ becomes
         * non-empty (devices/, scrub, metrics). The pool pointer is
         * borrowed from the fs (same lifetime); the scrub is owned by
         * stratumd here — created via stm_scrub_create(fs's sync) and
         * closed AFTER stm_ctl_destroy at shutdown (scrub.h
         * "Borrowed references" + ctl.h R26 P3-4 ordering: servers →
         * ctl → scrub → sync).
         *
         * R97 P2-2 timing rule: both attach calls MUST happen BEFORE
         * the worker thread starts serving (i.e., before
         * pthread_create below). The internal pool / scrub pointers
         * on stm_ctl are read by vops without c->mu and depend on
         * happens-before from the pthread_create barrier.
         *
         * The verify cb install hooks the scrub up to the production
         * AEAD verify path against stm_sync; without it, scrub-trigger
         * /pools/<uuid>/scrub-trigger would run scrub but blocks would
         * have no verify path. */
        rc = stm_ctl_attach_pool(ctl, stm_fs_pool(fs));
        if (rc != STM_OK) {
            fprintf(stderr,
                "stratumd: stm_ctl_attach_pool failed (rc=%d)\n", (int)rc);
            stm_ctl_destroy(ctl);
            close(listen_fd);
            (void)unlink(fs_staged);
            (void)stm_fs_unmount(fs);
            return rc;
        }
        rc = stm_scrub_create(stm_fs_sync(fs), &scrub);
        if (rc != STM_OK) {
            fprintf(stderr,
                "stratumd: stm_scrub_create failed (rc=%d)\n", (int)rc);
            stm_ctl_destroy(ctl);
            close(listen_fd);
            (void)unlink(fs_staged);
            (void)stm_fs_unmount(fs);
            return rc;
        }
        rc = stm_sync_scrub_install_production_cb(stm_fs_sync(fs), scrub);
        if (rc != STM_OK) {
            fprintf(stderr,
                "stratumd: stm_sync_scrub_install_production_cb failed (rc=%d)\n",
                (int)rc);
            /* R129 P3-3 doc: cleanup order is scrub_close → ctl_destroy
             * here, which inverts the canonical "ctl_destroy BEFORE
             * scrub_close" rule (ctl.h R26 P3-4). Harmless at this
             * point because stm_ctl_attach_scrub has NOT been called
             * yet (it's below) — ctl holds no scrub pointer. The
             * canonical order applies only post-attach (see the four
             * cleanup paths below from stm_ctl_attach_scrub onward,
             * which all use ctl_destroy first). */
            stm_scrub_close(scrub);
            stm_ctl_destroy(ctl);
            close(listen_fd);
            (void)unlink(fs_staged);
            (void)stm_fs_unmount(fs);
            return rc;
        }
        rc = stm_ctl_attach_scrub(ctl, scrub);
        if (rc != STM_OK) {
            fprintf(stderr,
                "stratumd: stm_ctl_attach_scrub failed (rc=%d)\n", (int)rc);
            stm_scrub_close(scrub);
            stm_ctl_destroy(ctl);
            close(listen_fd);
            (void)unlink(fs_staged);
            (void)stm_fs_unmount(fs);
            return rc;
        }

        ctl_fd = stm_stratumd_listen_unix(opts->ctl_socket_path,
                                              backlog, mode, 0);
        if (ctl_fd < 0) {
            fprintf(stderr,
                "stratumd: listen on %s (/ctl/) failed: %s%s\n",
                opts->ctl_socket_path, strerror(-ctl_fd), stm_unix_listen_hint(ctl_fd));
            stm_ctl_destroy(ctl);
            stm_scrub_close(scrub);
            close(listen_fd);
            (void)unlink(fs_staged);
            (void)stm_fs_unmount(fs);
            return STM_EBACKEND;
        }

        wctx.listen_fd                  = ctl_fd;
        wctx.ctl                        = ctl;
        wctx.msize_max                  = msize_max;
        wctx.idle_timeout_ms            = opts->idle_timeout_ms;
        wctx.allow_unauthenticated_peer = opts->allow_unauthenticated_peer;
        wctx.stop_flag                  = opts->stop_flag;
        atomic_init(&wctx.own_stop, false);
        wctx.rc                         = STM_OK;
        /* R113 P1-1: block SIGINT/SIGTERM/SIGHUP/SIGQUIT in the
         * /ctl/ worker thread BEFORE pthread_create, then restore the
         * calling thread's mask AFTER. POSIX delivers process-directed
         * signals to ANY single thread that has the signal unmasked;
         * without this, SIGINT/SIGTERM can land on the worker — its
         * accept() returns EINTR + observes stop_flag + worker exits
         * — but the FS accept_loop on the calling thread is NOT
         * interrupted, so it blocks forever and run() never reaches
         * the join + cleanup path. Net effect: ~50% of signal-driven
         * shutdowns deadlock the daemon. The fix is to pin signals to
         * the calling thread by masking them on the worker.
         *
         * The worker is ended by stratumd_stop_ctl from run(), on
         * every way out past this point: it sets the worker's own
         * flag, which the loop reads at least every 200 ms. */
        sigset_t worker_block, prev_mask;
        sigemptyset(&worker_block);
        sigaddset(&worker_block, SIGINT);
        sigaddset(&worker_block, SIGTERM);
        sigaddset(&worker_block, SIGHUP);
        sigaddset(&worker_block, SIGQUIT);
        (void)pthread_sigmask(SIG_BLOCK, &worker_block, &prev_mask);
        int prc = pthread_create(&ctl_tid, NULL, ctl_worker_main, &wctx);
        (void)pthread_sigmask(SIG_SETMASK, &prev_mask, NULL);
        if (prc != 0) {
            fprintf(stderr,
                "stratumd: pthread_create for /ctl/ failed (rc=%d)\n", prc);
            stm_unix_listen_retire(ctl_fd, opts->ctl_socket_path);
            close(ctl_fd);
            stm_ctl_destroy(ctl);
            stm_scrub_close(scrub);
            close(listen_fd);
            (void)unlink(fs_staged);
            (void)stm_fs_unmount(fs);
            return STM_EIO;
        }
        ctl_started = true;
    }

    /* TLY-A4: corvus SESSION_CLOSED consumer. Spawn AFTER /ctl/
     * setup so the consumer can log into /ctl/events from the very
     * first frame; if /ctl/ wasn't opted into, the consumer logs
     * are silently dropped (ctl == NULL → log_event no-op).
     *
     * The consumer is opt-in: NULL corvus_user means stratumd never
     * touches /srv/corvus/notify (back-compat for non-Thylacine
     * deployments). When set, the consumer shares the daemon's
     * stop_flag — if corvus disappears past the tolerant window OR
     * a matching SESSION_CLOSED arrives, the consumer flips
     * stop_flag, which the FS accept loop observes next iteration. */
    stm_corvus_notify_consumer *cnc = NULL;
    /* R138 P2-3: when corvus_user is set but stop_flag is NULL, the
     * consumer can't signal shutdown — invariant C-5 (DEK gone on
     * SESSION_CLOSED) would be silently violated. Refuse loudly. The
     * standalone stratumd CLI path always wires stop_flag = &g_stop_flag
     * (run.c); this gate catches FFI consumers (the Rust `stratum`
     * umbrella, future SDK callers) that forget. */
    if (opts->corvus_user && !opts->stop_flag) {
        fprintf(stderr,
            "stratumd: --corvus-user set but no stop_flag provided; "
            "the SESSION_CLOSED consumer cannot signal shutdown "
            "(invariant C-5 / STRATUM-API-V1.md §6) — refusing to start\n");
        if (ctl_fd >= 0) stm_unix_listen_retire(ctl_fd, opts->ctl_socket_path);
        if (ctl_started) stratumd_stop_ctl(ctl_fd, ctl_tid, &wctx.own_stop);
        close(listen_fd);
        (void)unlink(fs_staged);
        if (ctl_fd >= 0) close(ctl_fd);
        if (ctl) stm_ctl_destroy(ctl);
        if (scrub) stm_scrub_close(scrub);
        (void)stm_fs_unmount(fs);
        return STM_EINVAL;
    }
    if (opts->corvus_user && opts->stop_flag) {
        stm_corvus_notify_opts cnopts;
        memset(&cnopts, 0, sizeof cnopts);
        cnopts.socket_path = opts->corvus_notify_socket
                                ? opts->corvus_notify_socket
                                : "/srv/corvus/notify";
        cnopts.corvus_user = opts->corvus_user;
        cnopts.mode        = opts->corvus_notify_strict
                                ? STM_CORVUS_NOTIFY_STRICT
                                : STM_CORVUS_NOTIFY_TOLERANT;
        cnopts.notify_timeout_ms = opts->corvus_notify_timeout_ms;
        cnopts.stop_flag         = opts->stop_flag;
        cnopts.ctl               = ctl; /* may be NULL */
        stm_status crc = stm_corvus_notify_start(&cnopts, &cnc);
        if (crc != STM_OK) {
            fprintf(stderr,
                "stratumd: failed to start corvus notify consumer (rc=%d)\n",
                (int)crc);
            /* Fatal: a Thylacine-bound stratumd MUST run the consumer.
             * Tear everything down. */
            if (ctl_fd >= 0) stm_unix_listen_retire(ctl_fd, opts->ctl_socket_path);
            if (ctl_started) stratumd_stop_ctl(ctl_fd, ctl_tid, &wctx.own_stop);
            close(listen_fd);
            (void)unlink(fs_staged);
            if (ctl_fd >= 0) close(ctl_fd);
            if (ctl) stm_ctl_destroy(ctl);
            if (scrub) stm_scrub_close(scrub);
            (void)stm_fs_unmount(fs);
            return crc;
        }
    }

    /* Every other step that can fail is behind: the FS socket takes its path,
     * unless something took the path since the look. */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (stm_stratumd_test_before_publish) stm_stratumd_test_before_publish();
#endif
    /* Served without its thread, what is written and not synced would wait for the
     * stop. */
    const stm_status timed = stm_fs_set_commit_interval(fs, opts->commit_interval_ms);
    int published = -1;
    if (timed != STM_OK) {
        fprintf(stderr, "stratumd: no thread for the periodic commit\n");
        (void)unlink(fs_staged);
    } else {
        published = stm_unix_listen_publish(listen_fd, fs_staged, opts->socket_path);
        if (published != 0)
            fprintf(stderr,
                "stratumd: listen on %s failed: %s%s\n",
                opts->socket_path, strerror(-published), stm_unix_listen_hint(published));
    }
    if (published != 0) {
        if (cnc) (void)stm_corvus_notify_stop(cnc);
        if (ctl_fd >= 0) stm_unix_listen_retire(ctl_fd, opts->ctl_socket_path);
        if (ctl_started) stratumd_stop_ctl(ctl_fd, ctl_tid, &wctx.own_stop);
        close(listen_fd);
        if (ctl_fd >= 0) close(ctl_fd);
        if (ctl) stm_ctl_destroy(ctl);
        if (scrub) stm_scrub_close(scrub);
        (void)stm_fs_unmount(fs);
        return timed != STM_OK ? timed : STM_EBACKEND;
    }

    /* Deterministic boot-readiness signal (Thylacine launcher contract).
     * Every fallible step has now succeeded: the FS is mounted, the listen
     * socket is bound + posted (on Thylacine the bind() registers /srv via the
     * pouch sockets shim), /ctl is up, the worker threads are spawned. Emit ONE
     * readiness line so a launcher can BLOCK on this EVENT instead of polling
     * the namespace with a wall-clock retry budget -- which races the
     * crypto-heavy mount above (fine on a fast host, but not under emulation).
     * This is the TRUTHFUL post-bind signal; the earlier "serving" line
     * (run.c) is printed before the mount/bind and is therefore optimistic.
     * The launcher waits for this exact "bound and ready" token, or for pipe
     * EOF (== stratumd died before readiness). A benign extra log line for any
     * launcher that does not consume it. */
    fprintf(stderr, "stratumd: bound and ready (serving %s)\n", opts->socket_path);
    fflush(stderr);

    /* Run FS accept loop on the calling thread. Returns when
     * stop_flag is set (or on fatal accept error). */
    rc = stm_stratumd_accept_loop(listen_fd, fs, msize_max, root_ds,
                                       opts->idle_timeout_ms,
                                       opts->allow_unauthenticated_peer,
                                       opts->stop_flag,
                                       opts->user_policy);

    /* RC-2 P0-3 (#1232) close: drain the in-flight FS workers BEFORE
     * any teardown below — they borrow `fs` (and transitively sync +
     * every index the RC read path walks lock-free); unmounting under
     * a live worker is a use-after-free. */
    stratumd_conns_finish(&g_fs_inflight);

    /* TLY-A4: stop the corvus notify consumer FIRST so its log lines
     * (consumer-exiting) land in /ctl/events BEFORE stm_ctl_destroy
     * drains the audit log. The consumer's stop is cooperative — its
     * thread observes the same stop_flag we just exited on. Capture
     * its rc so a ECORVUSGONE shutdown bubbles up to the daemon's
     * exit code. */
    if (cnc) {
        stm_status crc = stm_corvus_notify_stop(cnc);
        if (rc == STM_OK && crc != STM_OK) rc = crc;
    }

    /* Both paths given up while their sockets still take a dial, then
     * the /ctl/ worker stopped and joined. */
    stm_unix_listen_retire(listen_fd, opts->socket_path);
    if (ctl_fd >= 0) stm_unix_listen_retire(ctl_fd, opts->ctl_socket_path);
    if (ctl_started) {
        stratumd_stop_ctl(ctl_fd, ctl_tid, &wctx.own_stop);
        if (rc == STM_OK && wctx.rc != STM_OK) rc = wctx.rc;
    }

    /* Clean shutdown — close listen fds, unlink socket files,
     * destroy stm_ctl (MUST happen AFTER /ctl/ worker join — the
     * worker uses ctl as ctx; tearing down before join is a use-
     * after-free per CLAUDE.md /ctl/ trigger row R96 P2-1), close
     * scrub (S5-PRE-A: scrub borrows sync, so close it AFTER ctl
     * (which references scrub) and BEFORE fs_unmount which closes
     * sync — per scrub.h "Borrowed references" + ctl.h R26 P3-4
     * ordering: servers → ctl → scrub → sync), then unmount the fs. */
    close(listen_fd);
    if (ctl_fd >= 0) close(ctl_fd);
    /* First, or a commit by the clock could wedge the pool behind the look below. */
    const stm_status quiet = stm_fs_set_commit_interval(fs, 0u);
    (void)quiet;                                      /* to end it cannot fail */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    if (stm_stratumd_test_at_the_end) stm_stratumd_test_at_the_end(fs);
#endif
    /* A run the last flush drops is logged while the ctl's event sink is
     * in: commit before the ctl goes. The unmount's own commit writes what
     * is left and answers STM_EIO for a drop no fsync reported. */
    const stm_status frc = stm_fs_commit(fs);
    (void)frc;
    /* A wedged pool commits nothing at its unmount, and that answers STM_OK. So the
     * daemon asks, whether this commit wedged it or one long before. */
    stm_fs_stats st;
    const stm_status told = stm_fs_stats_get(fs, &st);
    const bool unsaved = told == STM_OK && st.wedged && !st.read_only;
    if (ctl) stm_ctl_destroy(ctl);
    if (scrub) stm_scrub_close(scrub);
    stm_status urc = stm_fs_unmount(fs);
    if (unsaved) {
        fprintf(stderr, "stratumd: the pool is wedged and took no last commit: what was "
                        "written after its last good one is lost\n");
        if (urc == STM_OK) urc = STM_EWEDGED;
    }
    if (urc == STM_OK) urc = told;
    if (rc == STM_OK) rc = urc;
    return rc;
}
