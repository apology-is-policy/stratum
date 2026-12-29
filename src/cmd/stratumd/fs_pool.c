/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * fs_pool — CF-2a: the per-connection 9P dispatch pool.
 *
 * Design: docs/cf-2-design.md §3 (invariants CF2-I1/I2/I4/I6/I8/I9 live
 * here; CF2-I3/I5 are server.c's — CF-2b). Shape summary:
 *
 *   reader (caller thread)          workers (N threads)
 *   ──────────────────────          ───────────────────
 *   read frame                      pop slot (FIFO ring)
 *   Tversion  -> barrier + inline   [cancelled/dead -> discard]
 *   Tflush    -> cancel/wait+Rflush stm_9p_server_handle
 *   Tattach   -> policy gate
 *   else      -> admit to a slot    write reply under write_mu
 *                (bounded: 64 slots mark slot FREE + broadcast
 *                + queued-bytes budget)
 *
 * The slot table doubles as the in-flight registry (Tflush's lookup
 * domain). Exactly one wire reply per admitted request UNLESS flushed
 * while queued (it never executes; then exactly zero) or the connection
 * latches dead (CF2-I1). Rflush is written only after the flushed
 * request's reply is sent (CF2-I2): a request that ran may have changed
 * server state -- a Twalk bound its new fid -- and flush(5) has the
 * client honour a reply that arrives before the Rflush.
 *
 * Locking: pool.mu guards every slot/ring/counter field; write_mu
 * serializes frame writes. Never nested (mu is always released before
 * taking write_mu). Workers broadcast slot_cv on every completion —
 * the reader waits there for admission space, flush completion, and
 * the Tversion barrier; work_cv wakes workers on admission/teardown.
 * stratumd_req_end may take the lock of the daemon's connections (serve.c),
 * so it is under mu and never the other way round.
 *
 * Every handler is finite-duration (stm_fs_lock is non-blocking), so
 * every wait here terminates once the in-flight ops complete.
 *
 * Requests of a connection run beside each other in any order, with one
 * exception (CF2-I9; specs/pool_order.tla): one that finds no room is not
 * refused for what a close sent before it is about to give back
 * (pool_handle). A worker waits only for requests older than its own, which
 * all have a worker, so those waits cannot form a circle or use the pool up.
 */

#include "fs_pool.h"
#include <stratum/crypto.h>
#include <stratum/monoclock.h>

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ────────────────────────────────────────────────────────────────────── */
/* Test hooks.                                                            */
/* ────────────────────────────────────────────────────────────────────── */

static const stm_fs_pool_test_hooks g_no_hooks;
static _Atomic(const stm_fs_pool_test_hooks *) g_test_hooks = &g_no_hooks;

void stm_fs_pool_set_test_hooks(const stm_fs_pool_test_hooks *hooks)
{
    atomic_store_explicit(&g_test_hooks, hooks ? hooks : &g_no_hooks,
                          memory_order_release);
}

/* One table for the whole of a call: another may be set beside it. */
static inline const stm_fs_pool_test_hooks *test_hooks(void)
{
    return atomic_load_explicit(&g_test_hooks, memory_order_acquire);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Types.                                                                 */
/* ────────────────────────────────────────────────────────────────────── */

typedef enum {
    SLOT_FREE = 0,
    SLOT_QUEUED,        /* admitted, waiting for a worker */
    SLOT_EXECUTING,     /* a worker is inside stm_9p_server_handle */
    SLOT_REPLYING,      /* reply committed, write in flight. The TAG is
                         * already retired (admission ignores REPLYING —
                         * the kernel client reuses tag 0 the instant a
                         * reply lands, faster than the worker re-locks)
                         * but a Tflush still finds it and WAITS, so
                         * Rflush stays ordered after the reply (CF2-I2). */
} slot_state;

typedef struct {
    slot_state state;
    bool       cancelled;       /* Tflush hit it while QUEUED */
    uint16_t   tag;
    uint8_t    type;
    uint8_t   *req;             /* heap frame, exact wire size */
    uint32_t   req_len;
    uint64_t   seq;             /* its place in the order of admission */
} pool_slot;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  work_cv;    /* workers: queue non-empty / teardown */
    pthread_cond_t  slot_cv;    /* reader: completion / space / barrier;
                                 * a worker behind an older close */

    pool_slot slots[STM_FS_POOL_SLOTS];
    uint16_t  ring[STM_FS_POOL_SLOTS];  /* FIFO of slot indices */
    uint32_t  ring_head;                /* dequeue point */
    uint32_t  n_queued;                 /* ring occupancy */
    uint32_t  n_inflight;               /* slots not FREE */
    size_t    queued_bytes;             /* sum req_len over QUEUED slots */
    uint64_t  admitted;                 /* the last seq given out */

    bool       draining;   /* no more admissions; drain queue, then exit */
    bool       dead;       /* fatal latch: abandon queued, skip replies */
    stm_status fatal_rc;   /* first fatal status (returned by serve) */

    /* Stable after init. */
    int             fd;
    stm_9p_server  *srv;
    stratumd_conn  *conn;       /* each slot in use is a request in hand */
    pthread_mutex_t write_mu;

    /* Reader-owned msize mirror. s->msize mutates ONLY under the
     * Tversion barrier (all workers idle, reader executing h_version
     * inline), so the reader republishes it here under mu afterward;
     * workers size their resp buffers from it at pop time. */
    uint32_t resp_need;
} fs_pool;

static inline void pool_lock(fs_pool *p)   {
    if (pthread_mutex_lock(&p->mu) != 0) abort();
}
static inline void pool_unlock(fs_pool *p) {
    if (pthread_mutex_unlock(&p->mu) != 0) abort();
}

/* Queued-bytes budget: big frames throttle to depth ~4; small-op
 * pipelining is slot-capped long before this bites. A single frame
 * always fits (frame <= msize <= 4 x msize <= budget). */
static inline size_t pool_byte_budget(uint32_t msize)
{
    size_t b = 4u * (size_t)msize;
    return b < (1u << 20) ? (1u << 20) : b;
}

/* Latch the connection dead (first fatal status wins) and wake both
 * sides. Caller holds mu. */
static void pool_latch_dead_locked(fs_pool *p, stm_status rc)
{
    if (!p->dead) {
        p->dead     = true;
        p->fatal_rc = rc;
        const stm_fs_pool_test_hooks *h = test_hooks();
        if (h->on_fatal) h->on_fatal(h->arg, rc);
    }
    pthread_cond_broadcast(&p->work_cv);
    pthread_cond_broadcast(&p->slot_cv);
}

/* A request holds what is written, a reply what is read: both are wiped when
 * they are freed. */
static void pool_req_free(pool_slot *sl)
{
    stm_ct_free(sl->req, sl->req_len);
    sl->req = NULL;
}

/* A slot's request is answered, flushed or given up. Caller holds mu. */
static void pool_slot_done_locked(fs_pool *p, pool_slot *sl)
{
    pool_req_free(sl);
    sl->state     = SLOT_FREE;
    sl->cancelled = false;
    p->n_inflight--;
    pthread_cond_broadcast(&p->slot_cv);
    stratumd_req_end(p->conn);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Worker.                                                                */
/* ────────────────────────────────────────────────────────────────────── */

typedef struct {
    fs_pool  *pool;
    pthread_t tid;
} pool_worker_handle;

/* Whether a Tclunk admitted before `seq` still runs. The queue is first in,
 * first out, so once `seq` is popped every older one has been too. Caller
 * holds mu. */
static bool pool_older_clunk_locked(const fs_pool *p, uint64_t seq)
{
    for (uint32_t i = 0; i < STM_FS_POOL_SLOTS; i++) {
        const pool_slot *sl = &p->slots[i];
        if (sl->state == SLOT_EXECUTING && sl->type == STM_9P_TCLUNK &&
            sl->seq < seq)
            return true;
    }
    return false;
}

/* Wait for them. False: the connection has died. */
static bool pool_await_older_clunks(fs_pool *p, const pool_slot *sl)
{
    const stm_fs_pool_test_hooks *h = test_hooks();
    pool_lock(p);
    if (h->on_order_wait) h->on_order_wait(h->arg, sl->tag);
    while (pool_older_clunk_locked(p, sl->seq))
        pthread_cond_wait(&p->slot_cv, &p->mu);
    const bool alive = !p->dead;
    pool_unlock(p);
    return alive;
}

/* Whether `resp` says that the pool has no room for the request. */
static bool pool_refused_for_room(const uint8_t *resp, uint32_t len)
{
    return len >= STM_9P_HDR_SIZE + 4u && resp[4] == STM_9P_RLERROR &&
           stratumd_decode_le32(resp + STM_9P_HDR_SIZE) == STM_9P_ECODE_ENOSPC;
}

/* Handle the slot's request (CF2-I9). A close may answer its program before
 * the Rclunk: Thylacine's kernel sends the Tclunk and goes on. The last close
 * of an unlinked file gives its room back, which takes a while, and the write
 * the program sends next is not to be told that there is none. So one refused
 * for room that came up while an older Tclunk ran (`behind`, looked at before
 * its try: one that ends between the try and a later look would be missed) is
 * tried again once those have ended. One fs call that was refused changed
 * nothing its next try does not find done (fs.c FS_SWEPT), and the wait is
 * here because the handler has let its fid pins go, which such a Tclunk may
 * wait for. What can be handled only once waits before that. */
static stm_status pool_handle(fs_pool *p, const pool_slot *sl, bool behind,
                              uint8_t *resp, uint32_t resp_cap, uint32_t *rlen)
{
    const bool once = behind &&
                      stm_9p_server_one_try(p->srv, sl->req, sl->req_len);
    if (once) (void)pool_await_older_clunks(p, sl);
    stm_status rc = stm_9p_server_handle(p->srv, sl->req, sl->req_len,
                                         resp, resp_cap, rlen);
    if (behind && !once && sl->type != STM_9P_TCLUNK && rc == STM_OK &&
        pool_refused_for_room(resp, *rlen) && pool_await_older_clunks(p, sl))
        rc = stm_9p_server_handle(p->srv, sl->req, sl->req_len,
                                  resp, resp_cap, rlen);
    return rc;
}

/* Sleep until there is something to do. What the worker's frame still holds of
 * its last answers is wiped on the way, when it is due; the wake that a wait
 * which ran out may have eaten shows in n_queued. Caller holds mu. */
static void pool_await_work_locked(fs_pool *p, stratumd_frame *resp)
{
    while (p->n_queued == 0 && !p->draining && !p->dead) {
        if (resp->used == 0u) {
            pthread_cond_wait(&p->work_cv, &p->mu);
        } else if (!stm_mono_cv_wait(&p->work_cv, &p->mu, stratumd_frame_due(resp))) {
            pool_unlock(p);
            stratumd_frame_wipe(resp);
            pool_lock(p);
        }
    }
}

static void *pool_worker_main(void *arg)
{
    fs_pool *p = arg;

    /* Fatal-signal mask is inherited from the spawning reader thread
     * (the SWISS-4g connection worker already blocks INT/TERM/HUP/
     * QUIT) — POSIX guarantees pthread mask inheritance. */

    stratumd_frame resp = { 0 };

    pool_lock(p);
    for (;;) {
        pool_await_work_locked(p, &resp);
        if (p->n_queued == 0) break;   /* draining/dead + empty: exit */

        uint16_t   idx = p->ring[p->ring_head % STM_FS_POOL_SLOTS];
        pool_slot *sl  = &p->slots[idx];
        p->ring_head++;
        p->n_queued--;
        p->queued_bytes -= sl->req_len;

        if (sl->cancelled || p->dead) {
            /* Flushed while queued (Rflush already sent — the op must
             * never execute, CF2-I2), or the connection died (abandon:
             * no execution, no reply). */
            pool_slot_done_locked(p, sl);
            continue;
        }

        sl->state = SLOT_EXECUTING;
        uint32_t need = p->resp_need;
        const bool behind = pool_older_clunk_locked(p, sl->seq);
        pool_unlock(p);

        if (!stratumd_frame_fits(&resp, need)) {
            /* Abandon the op unexecuted and latch the connection
             * dead — the client would otherwise hang on the tag. */
            pool_lock(p);
            pool_latch_dead_locked(p, STM_ENOMEM);
            pool_slot_done_locked(p, sl);
            continue;   /* holding mu */
        }

        if (!stratumd_work_begin(p->conn)) {
            pool_lock(p);
            pool_latch_dead_locked(p, STM_EIO);
            pool_slot_done_locked(p, sl);
            continue;   /* holding mu */
        }
        const stm_fs_pool_test_hooks *h = test_hooks();
        if (h->pre_handle) h->pre_handle(h->arg, sl->tag, sl->type);

        {
            uint32_t   rlen = 0;
            stm_status hrc  = pool_handle(p, sl, behind, resp.b, resp.cap,
                                          &rlen);
            stratumd_frame_used(&resp, rlen);
            stratumd_work_end(p->conn);
            pool_req_free(sl);           /* outside the lock: up to an msize */
            pool_lock(p);
            bool send = false;
            if (hrc != STM_OK || rlen == 0u) {
                /* Fatal per the handler contract — the serial loop
                 * closes the connection here; the pool latches dead. */
                pool_latch_dead_locked(
                    p, (hrc == STM_OK) ? STM_EPROTOCOL : hrc);
            } else {
                /* A flushed op that ran replies too, ahead of its
                 * Rflush (CF2-I2): the Tflush handler waits for this
                 * slot to drain. Only a dead peer gets no reply. */
                send = !p->dead;
            }

            /* Retire the TAG before the reply write: state REPLYING is
             * invisible to the admission dup-check, so the kernel
             * client — whose tags are table indices, reusing tag 0 on
             * every synchronous op — can send its next same-tag
             * request the instant this reply lands, without racing
             * this worker's re-lock (the boot-gate F2 fix: pre-fix,
             * the reuse tripped the dup-tag gate and killed the
             * mount). The slot itself stays occupied through the
             * write so a Tflush can still find it and wait — Rflush
             * must be ordered after a committed reply (CF2-I2; the
             * naive retire-to-FREE variant let a not-found Rflush
             * race the in-flight reply to write_mu). */
            if (send) {
                sl->state = SLOT_REPLYING;
                pool_unlock(p);
                if (pthread_mutex_lock(&p->write_mu) != 0) abort();
                int wrc = stratumd_write_full(p->fd, resp.b, rlen);
                if (pthread_mutex_unlock(&p->write_mu) != 0) abort();
                stratumd_frame_sent(&resp);
                pool_lock(p);
                if (wrc != 0)
                    pool_latch_dead_locked(p, STM_EIO);
            }
            pool_slot_done_locked(p, sl);
        }
        /* loop continues holding mu */
    }
    pool_unlock(p);

    stratumd_frame_free(&resp);
    return NULL;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Reader-side helpers.                                                   */
/* ────────────────────────────────────────────────────────────────────── */

/* Admission-side registry lookup: is this tag LIVE (would a new
 * request with it be a duplicate)? Caller holds mu. Two slot flavors
 * are deliberately NOT live even though their slots are occupied:
 *   - cancelled (flushed while QUEUED): its Rflush has been sent, so
 *     per 9P the client may reuse the tag immediately — before a
 *     worker pops + discards the corpse;
 *   - REPLYING: the reply is committed and (possibly already) on the
 *     wire, so a synchronous client legally sends its next same-tag
 *     request before the worker re-locks to free the slot (the kernel
 *     client reuses tag 0 on every op — the boot-gate F2 class).
 * Skipping both keeps legal reuse from tripping the duplicate gate. */
static pool_slot *pool_find_live_tag_locked(fs_pool *p, uint16_t tag)
{
    for (uint32_t i = 0; i < STM_FS_POOL_SLOTS; i++) {
        pool_slot *sl = &p->slots[i];
        if ((sl->state == SLOT_QUEUED || sl->state == SLOT_EXECUTING)
            && !sl->cancelled && sl->tag == tag)
            return sl;
    }
    return NULL;
}

/* Flush-side lookup: prefer a LIVE slot (the op the client most
 * plausibly means — under tag reuse the older incarnation is already
 * answered); fall back to a REPLYING one so the Rflush can be ordered
 * strictly after that reply's in-flight write (CF2-I2). */
static pool_slot *pool_find_flush_target_locked(fs_pool *p, uint16_t tag)
{
    pool_slot *live = pool_find_live_tag_locked(p, tag);
    if (live) return live;
    for (uint32_t i = 0; i < STM_FS_POOL_SLOTS; i++) {
        pool_slot *sl = &p->slots[i];
        if (sl->state == SLOT_REPLYING && sl->tag == tag) return sl;
    }
    return NULL;
}

static pool_slot *pool_find_free_locked(fs_pool *p)
{
    for (uint32_t i = 0; i < STM_FS_POOL_SLOTS; i++)
        if (p->slots[i].state == SLOT_FREE) return &p->slots[i];
    return NULL;
}

/* T4-A-1: the buffered frame reader. The unbuffered loop paid two
 * read(2) syscalls per frame (the 4-byte size header, then the body);
 * on the guest AF_UNIX srvconn path each read is a full syscall
 * round-trip, and the T4-M frame-loop brackets priced the pair at
 * ~55-60 ms body-read per S3 build window. One reader-private buffer
 * collapses that: a single read pulls whatever the socket holds (up
 * to the cap) and frames are carved out of it — a pipelined burst
 * amortizes one syscall over many frames, and even the serial depth-1
 * case does one read per frame instead of two (the client writes
 * frames whole). A frame larger than the buffered bytes reads its
 * remainder directly into the frame allocation, so big Twrite
 * payloads are never double-copied.
 *
 * Semantics preserved exactly from the unbuffered pair:
 *   - SO_RCVTIMEO idle-awareness: EAGAIN with the buffer at a frame
 *     BOUNDARY and work in flight → retry (the client is quietly
 *     waiting for replies, not idle); at a boundary and idle → fatal
 *     idle timeout; MID-frame (a partial prefix buffered) → fatal, a
 *     stalled sender cannot be resynchronized.
 *   - clean EOF only at a frame boundary; EOF mid-frame → -EPIPE.
 * The buffer is READER-PRIVATE (only stm_fs_pool_serve's thread
 * touches it — no lock). RC-4b's depth signal consults it FIRST:
 * buffered bytes ARE a pipelined next frame (the audit-F1 self-starve
 * rule; see pool_socket_pending). */

#define POOL_RDBUF_CAP (64u * 1024u)

typedef struct {
    stratumd_frame f;   /* of POOL_RDBUF_CAP */
    uint32_t  pos;      /* consume cursor */
    uint32_t  end;      /* fill cursor (pos <= end <= cap) */
} pool_rdbuf;

/* One read(2) into the buffer tail (compacting the consumed prefix
 * first when the tail is full). Returns bytes added (>0), 0 on EOF,
 * -errno (EINTR retried here; EAGAIN passed up — the caller knows
 * whether the stream sits at a frame boundary). */
static ssize_t pool_rdbuf_fill(fs_pool *p, pool_rdbuf *rb)
{
    if (rb->pos == rb->end) {
        rb->pos = 0;
        rb->end = 0;
    } else if (rb->end == POOL_RDBUF_CAP) {
        memmove(rb->f.b, rb->f.b + rb->pos, rb->end - rb->pos);
        rb->end -= rb->pos;
        rb->pos  = 0;
    }
    for (;;) {
        ssize_t n = read(p->fd, rb->f.b + rb->end,
                         (size_t)(POOL_RDBUF_CAP - rb->end));
        if (n > 0) {
            rb->end += (uint32_t)n;
            stratumd_frame_used(&rb->f, rb->end);
            return n;
        }
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        return -errno;
    }
}

/* Ensure >= need bytes buffered without consuming them. Returns 0 on
 * success, +1 on clean EOF (only at a frame boundary), -errno fatal
 * (EOF mid-frame → -EPIPE; idle timeout / mid-frame stall → -EAGAIN,
 * exactly the unbuffered pool_read_header rules). CONTRACT: need <=
 * POOL_RDBUF_CAP - a full buffer never fills (avail >= need short-
 * circuits), so the read(fd, ., 0)-misread-as-EOF shape is unreachable;
 * a future caller with need > CAP would break that. Where it has to wait
 * for the next request, what the buffer and `ilr`, the reader's own answer,
 * still hold goes first (stratumd_frames_rest). */
static int pool_rdbuf_ensure(fs_pool *p, pool_rdbuf *rb, stratumd_frame *ilr,
                             uint32_t need)
{
    for (;;) {
        uint32_t avail = rb->end - rb->pos;
        if (avail >= need) return 0;
        if (avail == 0u) stratumd_frames_rest(p->fd, &rb->f, ilr);
        ssize_t n = pool_rdbuf_fill(p, rb);
        if (n > 0) continue;
        if (n == 0)
            return (avail == 0u) ? 1 : -EPIPE;
        if ((n == -EAGAIN || n == -EWOULDBLOCK) && avail == 0u) {
            bool busy;
            pool_lock(p);
            busy = (p->n_inflight > 0) && !p->dead;
            pool_unlock(p);
            if (busy) continue;     /* waiting on replies, not idle */
        }
        return (int)n;
    }
}

/* RC-4b: is another frame (or part of one) already buffered on the
 * connection? The adaptive-dispatch depth signal MUST come from the
 * socket — the audit-F1 lesson: n_inflight alone self-starves, because
 * inline execution never raises it and the reader cannot read frames
 * while executing inline, so every op would inline forever and the
 * pool would degenerate to the serial loop at every depth. Buffered
 * bytes mean the client has pipelined: dispatch, and the burst
 * overlaps. T4-A-1: the READER BUFFER is consulted first — bytes
 * already pulled out of the socket are exactly as pipelined as bytes
 * still in it (skipping this check would re-open the F1 self-starve
 * through the buffer). Then a zero-timeout poll rather than
 * ioctl(FIONREAD) — the guest stratumd's AF_UNIX fd is a pouch
 * srvconn stream where SYS_POLL is wired and FIONREAD is not.
 * POLLHUP/POLLERR also report "pending": the dispatched op proceeds
 * and the reader discovers EOF/error on its next header read — the
 * normal teardown path. A probe failure reports "not pending" (fail
 * toward inline == the serial-equivalent behavior). */
static bool pool_socket_pending(const fs_pool *p, const pool_rdbuf *rb)
{
    if (rb->end != rb->pos) return true;
    struct pollfd pfd = { .fd = p->fd, .events = POLLIN };
    return poll(&pfd, 1, 0) > 0;
}

/* Write an inline reply (Rflush / Rversion / refused-Tattach Rlerror)
 * from the reader. Returns 0 or -errno. */
static int pool_write_inline(fs_pool *p, const uint8_t *buf, uint32_t len)
{
    if (pthread_mutex_lock(&p->write_mu) != 0) abort();
    int rc = stratumd_write_full(p->fd, buf, len);
    if (pthread_mutex_unlock(&p->write_mu) != 0) abort();
    return rc;
}

/* Build the 7-byte Rflush frame. */
static void build_rflush(uint8_t *out, uint16_t tag)
{
    out[0] = 7; out[1] = 0; out[2] = 0; out[3] = 0;
    out[4] = STM_9P_RFLUSH;
    out[5] = (uint8_t)(tag & 0xFFu);
    out[6] = (uint8_t)((tag >> 8) & 0xFFu);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Inline op handling (reader thread).                                    */
/* ────────────────────────────────────────────────────────────────────── */

/* Tflush (CF2-I2). frame is the full Tflush message. Returns 0 on
 * success, -1 on a fatal condition (dead latched / write failed). */
static int pool_handle_flush(fs_pool *p, const uint8_t *frame,
                               uint32_t frame_len)
{
    uint16_t tag = (uint16_t)((uint16_t)frame[5] | ((uint16_t)frame[6] << 8));

    /* Tolerant parse, matching the serial h_flush (which ignores the
     * body entirely): a Tflush too short to carry oldtag cancels
     * nothing and still gets its Rflush. */
    bool have_oldtag = frame_len >= STM_9P_HDR_SIZE + 2u;
    uint16_t oldtag = 0;
    if (have_oldtag)
        oldtag = (uint16_t)((uint16_t)frame[7] | ((uint16_t)frame[8] << 8));

    pool_lock(p);
    if (have_oldtag) {
        pool_slot *sl = pool_find_flush_target_locked(p, oldtag);
        if (sl && sl->state == SLOT_QUEUED) {
            /* Never executes; a worker discards it on pop. Rflush may
             * go out immediately — the flushed op will never reply. */
            sl->cancelled = true;
        } else if (sl && (sl->state == SLOT_EXECUTING ||
                          sl->state == SLOT_REPLYING)) {
            /* It ran, or is running: its reply goes out, and the
             * Rflush below waits for the slot to drain so it follows
             * that reply (CF2-I2). */
            const stm_fs_pool_test_hooks *h = test_hooks();
            if (h->on_flush_wait) h->on_flush_wait(h->arg, oldtag);
            while (sl->state != SLOT_FREE && !p->dead)
                pthread_cond_wait(&p->slot_cv, &p->mu);
        }
        /* NULL: already completed (a completed op's reply write is
         * ordered before this Rflush by write_mu) or never seen —
         * immediate Rflush either way. */
    }
    bool dead = p->dead;
    pool_unlock(p);
    if (dead) return -1;

    uint8_t rf[7];
    build_rflush(rf, tag);
    if (pool_write_inline(p, rf, sizeof rf) != 0) {
        pool_lock(p);
        pool_latch_dead_locked(p, STM_EIO);
        pool_unlock(p);
        return -1;
    }
    return 0;
}

/* Tversion (CF2-I4): quiesce — drain every in-flight op (they execute
 * and reply normally; a client pipelining ops concurrent with Tversion
 * has no ordering claim on them), then run h_version inline on the
 * reader (it clunks every fid + renegotiates msize with zero
 * concurrency), reply, and republish the msize mirror. Returns 0 or
 * -1 (fatal). */
static int pool_handle_version(fs_pool *p, const uint8_t *frame,
                                 uint32_t frame_len)
{
    pool_lock(p);
    while (p->n_inflight > 0 && !p->dead)
        pthread_cond_wait(&p->slot_cv, &p->mu);
    if (p->dead) {
        pool_unlock(p);
        return -1;
    }
    pool_unlock(p);

    /* Zero in-flight ops; workers are parked on work_cv. The reader is
     * the only thread touching srv. */
    uint8_t  vresp[256];
    uint32_t vlen = 0;
    if (!stratumd_work_begin(p->conn)) {
        pool_lock(p);
        pool_latch_dead_locked(p, STM_EIO);
        pool_unlock(p);
        return -1;
    }
    stm_status hrc = stm_9p_server_handle(p->srv, frame, frame_len,
                                            vresp, sizeof vresp, &vlen);
    const uint32_t msize = stm_9p_server_msize(p->srv);
    stratumd_work_end(p->conn);
    if (hrc != STM_OK || vlen == 0u) {
        pool_lock(p);
        pool_latch_dead_locked(p, (hrc == STM_OK) ? STM_EPROTOCOL : hrc);
        pool_unlock(p);
        return -1;
    }
    if (pool_write_inline(p, vresp, vlen) != 0) {
        pool_lock(p);
        pool_latch_dead_locked(p, STM_EIO);
        pool_unlock(p);
        return -1;
    }

    pool_lock(p);
    p->resp_need = msize;
    pool_unlock(p);
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* stm_fs_pool_serve.                                                     */
/* ────────────────────────────────────────────────────────────────────── */

stm_status stm_fs_pool_serve(int fd, stm_9p_server *srv,
                               uint32_t workers,
                               uid_t peer_uid,
                               const struct stm_ds_policy_table *user_policy,
                               stratumd_conn *conn)
{
    if (fd < 0 || !srv || workers < 2u) return STM_EINVAL;
    if (workers > STM_FS_POOL_WORKERS_MAX)
        workers = STM_FS_POOL_WORKERS_MAX;

    fs_pool *p = calloc(1, sizeof *p);
    if (!p) return STM_ENOMEM;

    p->fd        = fd;
    p->srv       = srv;
    p->conn      = conn;
    if (!stratumd_work_begin(conn)) { free(p); return STM_OK; }
    p->resp_need = stm_9p_server_msize(srv);   /* MSIZE_MIN pre-Tversion */
    stratumd_work_end(conn);

    if (pthread_mutex_init(&p->mu, NULL) != 0) { free(p); return STM_ENOMEM; }
    if (stm_mono_cv_init(&p->work_cv) != 0) {
        pthread_mutex_destroy(&p->mu); free(p); return STM_ENOMEM;
    }
    if (pthread_cond_init(&p->slot_cv, NULL) != 0) {
        pthread_cond_destroy(&p->work_cv);
        pthread_mutex_destroy(&p->mu); free(p); return STM_ENOMEM;
    }
    if (pthread_mutex_init(&p->write_mu, NULL) != 0) {
        pthread_cond_destroy(&p->slot_cv);
        pthread_cond_destroy(&p->work_cv);
        pthread_mutex_destroy(&p->mu); free(p); return STM_ENOMEM;
    }

    pool_worker_handle *wh = calloc(workers, sizeof *wh);
    if (!wh) {
        pthread_mutex_destroy(&p->write_mu);
        pthread_cond_destroy(&p->slot_cv);
        pthread_cond_destroy(&p->work_cv);
        pthread_mutex_destroy(&p->mu); free(p); return STM_ENOMEM;
    }

    /* T4-A-1: the reader-private frame buffer. */
    pool_rdbuf rb = { .pos = 0, .end = 0 };
    if (!stratumd_frame_fits(&rb.f, POOL_RDBUF_CAP)) {
        free(wh);
        pthread_mutex_destroy(&p->write_mu);
        pthread_cond_destroy(&p->slot_cv);
        pthread_cond_destroy(&p->work_cv);
        pthread_mutex_destroy(&p->mu); free(p); return STM_ENOMEM;
    }

    uint32_t n_started = 0;
    for (uint32_t i = 0; i < workers; i++) {
        wh[i].pool = p;
        if (pthread_create(&wh[i].tid, NULL, pool_worker_main, p) != 0)
            break;
        n_started++;
    }
    if (n_started == 0) {
        /* Could not start a single worker — no pool to run. */
        stratumd_frame_free(&rb.f);
        free(wh);
        pthread_mutex_destroy(&p->write_mu);
        pthread_cond_destroy(&p->slot_cv);
        pthread_cond_destroy(&p->work_cv);
        pthread_mutex_destroy(&p->mu);
        free(p);
        return STM_ENOMEM;
    }
    /* A partial pool (n_started < workers) serves correctly — the
     * worker count is a throughput knob, not a correctness one. */

    uint8_t inline_resp[4096];
    bool    clean_eof = false;
    bool    stopped   = false;
    /* The reader's own hold on a stop, from the size of a request until no other
     * is buffered behind it: what was read together is answered together. */
    bool    in_hand   = false;

    /* RC-4b adaptive dispatch: the reader-owned response buffer for
     * inline-executed data ops (grown to the msize mirror on demand —
     * a reply can be msize-sized, unlike the fixed-size Rflush /
     * Rversion / Rlerror the stack inline_resp serves). */
    stratumd_frame ilr = { 0 };

    for (;;) {
        pool_lock(p);
        bool dead = p->dead;
        pool_unlock(p);
        if (dead) break;

        if (in_hand && rb.end - rb.pos < 4u) {
            stratumd_req_end(conn);
            in_hand = false;
        }
        int r = pool_rdbuf_ensure(p, &rb, &ilr, 4u);
        if (r == 1) { clean_eof = true; break; }
        if (r != 0) {
            pool_lock(p);
            pool_latch_dead_locked(p, STM_EIO);
            pool_unlock(p);
            break;
        }

        if (!in_hand && !stratumd_req_begin(conn)) { stopped = true; break; }
        in_hand = true;

        uint32_t size = stratumd_decode_le32(rb.f.b + rb.pos);

        /* Frame gate: the NEGOTIATED msize (spec-conformant; stricter
         * than the serial loop's msize_max leniency — documented,
         * cf-2-design.md §3.5). resp_need mirrors s->msize and only
         * the reader writes it, so the unlocked read is single-thread
         * consistent. */
        uint32_t gate = p->resp_need;
        if (size < STM_9P_HDR_SIZE || size > gate) {
            pool_lock(p);
            pool_latch_dead_locked(p, STM_EPROTOCOL);
            pool_unlock(p);
            break;
        }

        uint8_t *frame = malloc(size);
        if (!frame) {
            pool_lock(p);
            pool_latch_dead_locked(p, STM_ENOMEM);
            pool_unlock(p);
            break;
        }
        /* Body: consume the buffered prefix, then read any remainder
         * straight into the frame (big Twrite payloads skip the
         * buffer — no double copy; EAGAIN mid-frame is fatal there,
         * the unbuffered body-read rule, via stratumd_read_full). */
        {
            uint32_t avail = rb.end - rb.pos;
            uint32_t have  = (avail < size) ? avail : size;
            memcpy(frame, rb.f.b + rb.pos, have);
            rb.pos += have;
            r = (have < size)
                    ? stratumd_read_full(fd, frame + have, size - have)
                    : 0;
        }
        if (r != 0) {
            stm_ct_free(frame, size);
            pool_lock(p);
            pool_latch_dead_locked(p, STM_EIO);
            pool_unlock(p);
            break;
        }

        uint8_t  type = frame[4];
        uint16_t tag  = (uint16_t)((uint16_t)frame[5]
                                    | ((uint16_t)frame[6] << 8));

        /* Inline ops — reader-executed, never queued. */
        if (type == STM_9P_TVERSION) {
            int vrc = pool_handle_version(p, frame, size);
            stm_ct_free(frame, size);
            if (vrc != 0) break;
            continue;
        }
        if (type == STM_9P_TFLUSH) {
            int frc = pool_handle_flush(p, frame, size);
            stm_ct_free(frame, size);
            if (frc != 0) break;
            continue;
        }

        /* Pre-dispatch Tattach policy gate (TLY-A2-impl-1), exactly as
         * the serial loop applies it — a refusal replies inline and
         * never reaches the dispatcher. */
        if (type == STM_9P_TATTACH) {
            uint32_t rlen = 0;
            if (!stratumd_work_begin(conn)) {
                stm_ct_free(frame, size);
                pool_lock(p);
                pool_latch_dead_locked(p, STM_EIO);
                pool_unlock(p);
                break;
            }
            bool refused = stratumd_check_tattach(frame, size, peer_uid,
                                                    user_policy,
                                                    inline_resp,
                                                    sizeof inline_resp,
                                                    &rlen);
            stratumd_work_end(conn);
            if (refused) {
                stm_ct_free(frame, size);
                if (pool_write_inline(p, inline_resp, rlen) != 0) {
                    pool_lock(p);
                    pool_latch_dead_locked(p, STM_EIO);
                    pool_unlock(p);
                    break;
                }
                continue;
            }
        }

        /* RC-4b: sample the socket-pending depth signal BEFORE the
         * pool lock (the fd is stable; no lock needed). A frame
         * arriving after the sample waits one residual service time —
         * the scripture's blessed item-3 semantics. On the dispatch
         * path the syscall cost is noise against the handoff that
         * follows. */
        bool next_pending = pool_socket_pending(p, &rb);

        /* Admission. */
        pool_lock(p);

        /* Duplicate in-flight tag = protocol violation, connection-
         * fatal (the wire state is ambiguous; consistent with the
         * serial loop's treatment of an out-of-range size). */
        if (pool_find_live_tag_locked(p, tag)) {
            pool_latch_dead_locked(p, STM_EPROTOCOL);
            pool_unlock(p);
            stm_ct_free(frame, size);
            break;
        }

        /* RC-4b adaptive dispatch (docs/rc-design.md): with NOTHING in
         * flight AND no further frame buffered, a worker handoff buys
         * zero overlap and costs the wake round-trip — the measured
         * ~9-11% tax on depth-1-dominated windows. Execute inline on
         * the reader instead: n_inflight == 0 means every slot is FREE
         * (QUEUED / EXECUTING / REPLYING / cancelled corpses all
         * count), so every worker is parked on work_cv and the reader
         * is the only thread touching srv — the exact invariant
         * pool_handle_version's quiesce barrier establishes before ITS
         * inline execution; here the barrier condition already holds.
         * The observation is stable across the unlock: the reader is
         * the sole admitter and workers only ever DECREASE n_inflight.
         * The op takes no slot and never enters the registry — no
         * frame can be read while it executes (same thread), so no
         * duplicate tag can form against it, and a Tflush naming its
         * tag arrives only after its reply is on the wire (the
         * not-found arm: immediate Rflush, ordered after the reply by
         * program order + write_mu — CF2-I2 holds). Alloc failure
         * falls through to worker dispatch: inline is an optimization
         * whose failure path is the normal path.
         *
         * BOTH depth terms are load-bearing (audit F1): n_inflight
         * alone SELF-STARVES — inline execution never raises it and
         * the reader cannot read frames while executing inline, so
         * every op would inline forever and the pool would degenerate
         * to the serial loop at every depth. next_pending is the
         * signal that restores dispatch: buffered bytes mean the
         * client has pipelined, so this op overlaps with the burst
         * behind it. */
        const stm_fs_pool_test_hooks *h = test_hooks();
        if (p->n_inflight == 0 && !next_pending && !p->dead
            && !(h->force_dispatch && h->force_dispatch(h->arg))) {
            uint32_t need = p->resp_need;
            pool_unlock(p);

            if (stratumd_frame_fits(&ilr, need)) {
                if (!stratumd_work_begin(conn)) {
                    stm_ct_free(frame, size);
                    pool_lock(p);
                    pool_latch_dead_locked(p, STM_EIO);
                    pool_unlock(p);
                    break;
                }
                if (h->pre_handle) h->pre_handle(h->arg, tag, type);

                uint32_t   rlen = 0;
                stm_status hrc  = stm_9p_server_handle(p->srv, frame, size,
                                                         ilr.b, ilr.cap,
                                                         &rlen);
                stratumd_frame_used(&ilr, rlen);
                stratumd_work_end(conn);
                stm_ct_free(frame, size);
                if (hrc != STM_OK || rlen == 0u) {
                    /* Fatal per the handler contract — identical to the
                     * worker path's latch. */
                    pool_lock(p);
                    pool_latch_dead_locked(
                        p, (hrc == STM_OK) ? STM_EPROTOCOL : hrc);
                    pool_unlock(p);
                    break;
                }
                if (pool_write_inline(p, ilr.b, rlen) != 0) {
                    pool_lock(p);
                    pool_latch_dead_locked(p, STM_EIO);
                    pool_unlock(p);
                    break;
                }
                continue;
            }
            /* ilr alloc failed — dispatch instead (workers own their
             * buffers; their ENOMEM path latches only on THEIR alloc
             * failure). Re-lock and fall through; the registry is
             * still empty (nothing was read or admitted since the
             * check), so the duplicate gate needs no re-run. */
            pool_lock(p);
            if (p->dead) {          /* unreachable today (only this
                                     * thread latches while idle) —
                                     * defensive symmetry with the
                                     * admission loop below. */
                pool_unlock(p);
                stm_ct_free(frame, size);
                break;
            }
        }

        pool_slot *sl;
        size_t     budget = pool_byte_budget(gate);
        for (;;) {
            sl = pool_find_free_locked(p);
            if (p->dead) break;
            if (sl && p->queued_bytes + size <= budget) break;
            /* Back-pressure: block the reader (stop consuming the
             * socket) until a slot frees / bytes drain. Sound end to
             * end — the kernel client tolerates a stalled server
             * (the #348/#349 flow-control paths). */
            pthread_cond_wait(&p->slot_cv, &p->mu);
        }
        if (p->dead) {
            pool_unlock(p);
            stm_ct_free(frame, size);
            break;
        }

        sl->state         = SLOT_QUEUED;
        sl->cancelled     = false;
        sl->tag           = tag;
        sl->type          = type;
        sl->req           = frame;
        sl->req_len       = size;
        sl->seq           = ++p->admitted;
        stratumd_req_share(conn);

        p->ring[(p->ring_head + p->n_queued) % STM_FS_POOL_SLOTS] =
            (uint16_t)(sl - p->slots);
        p->n_queued++;
        p->n_inflight++;
        p->queued_bytes += size;

        pthread_cond_signal(&p->work_cv);
        pool_unlock(p);
    }

    if (in_hand) stratumd_req_end(conn);

    /* Teardown (CF2-I8). Clean EOF and a stop drain — queued + executing ops
     * complete and their replies are written (a client may half-close
     * its send side and still read); error paths abandon the queue. */
    pool_lock(p);
    p->draining = true;
    pthread_cond_broadcast(&p->work_cv);
    pthread_cond_broadcast(&p->slot_cv);
    pool_unlock(p);

    for (uint32_t i = 0; i < n_started; i++)
        (void)pthread_join(wh[i].tid, NULL);

    /* Workers exit only on an empty ring; any frame still owned by a
     * slot would be a bookkeeping bug — sweep defensively anyway. */
    for (uint32_t i = 0; i < STM_FS_POOL_SLOTS; i++) {
        pool_req_free(&p->slots[i]);
    }

    stm_status rc = STM_OK;
    if (p->dead) rc = p->fatal_rc;
    else if (!clean_eof && !stopped) rc = STM_EIO;

    stratumd_frame_free(&rb.f);
    stratumd_frame_free(&ilr);
    free(wh);
    pthread_mutex_destroy(&p->write_mu);
    pthread_cond_destroy(&p->slot_cv);
    pthread_cond_destroy(&p->work_cv);
    pthread_mutex_destroy(&p->mu);
    free(p);
    return rc;
}
