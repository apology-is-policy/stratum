/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Linux io_uring backend (ARCHITECTURE §9.4).
 *
 * Phase 1 scope: single ring per device (metadata vs data split comes later),
 * sync and async ops, capability probing, cqe dispatch. Fixed-buffer /
 * SQPOLL / per-CPU rings are deferred to later phases — hooks are in place.
 *
 * Thread model:
 *   - A single mutex protects io_uring_get_sqe/submit. The SQ is not
 *     thread-safe in liburing's default build.
 *   - The CQ is not either, so one thread at a time reaps it. Every other
 *     thread that wants a completion waits on cq_cond, not in the kernel: a
 *     thread blocked in io_uring_wait_cqe for a CQE that another thread has
 *     already taken would never wake.
 *   - A reaper dispatches whatever it finds, including other threads' sync
 *     ops, and wakes the waiters when its batch is done. Reaping passes on
 *     when the reaper's own op has finished.
 *   - So a completion callback must not make a sync call on its own device:
 *     it would wait for the seat it is sitting in.
 *   - An entry belongs to the thread that put it in: when that thread exits,
 *     the kernel cancels its entries not yet started (-ECANCELED) and fails
 *     one whose retry it would run, such as a buffered read waiting for a
 *     page (-EFAULT). An async op's thread may be gone before its first entry
 *     runs. An entry that answers so, or is interrupted (-EINTR) or told to
 *     try again (-EAGAIN), goes back in from what the op has done, as a short
 *     entry's rest does: a buffered entry that moved part comes back as a
 *     short count, and an O_DIRECT one that moved bytes and answers an error
 *     anyway left the same bytes a positional read or write of that range
 *     writes or reads again (the kernel's own reissue rests on the same).
 *   - Every entry after an op's first goes in from the device's submitter, a
 *     thread that lives as long as the device. A reaper may exit as soon as
 *     it returns, so entries it put in itself could be cancelled once for
 *     every reaper that exits; from the submitter, an op meets at most one
 *     owner's exit, its first entry's. The reaper hands the op over and waits
 *     for the answer, so callbacks still run only on the reaper.
 *   - A device is its opener's process's: a child after fork() shares the
 *     ring but has no submitter, and what it put in or reaped would take the
 *     parent's completions. Its ops answer STM_EIO and touch nothing.
 *   - d->lock is held from taking an SQE until the kernel has consumed it, so
 *     at most one SQE is ever unconsumed and an entry's result is about that
 *     one op.
 */
#include "bdev_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <liburing.h>
#include <linux/fs.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

typedef struct pending {
    stm_op_kind            kind;
    stm_bdev_completion_cb cb;
    void                  *user;
    uint8_t               *buf;          /* a write's is the caller's const buffer */
    uint64_t               off;
    size_t                 len;
    size_t                 done;         /* transferred by the op's earlier entries */
    unsigned               retries;      /* entries put back in a row, nothing moved */
    bool                   cancelled;    /* tests only: this entry is a NOP to cancel */
    size_t                 knob_done;    /* tests only: done when the knob last looked */
    unsigned               knob_run;     /* tests only: its cancels since done moved */
    struct pending        *next_free;
    bool                   in_use;
} pending;

typedef struct {
    stm_bdev          base;
    int               fd;

    struct io_uring   ring;
    pthread_mutex_t   lock;       /* SQ + pending table + ring_dead */
    bool              ring_dead;

    pending          *ptable;     /* queue_depth entries */
    pending          *free_list;
    uint32_t          queue_depth;

    pthread_mutex_t   cq_lock;    /* reaping */
    pthread_cond_t    cq_cond;
    bool              reaping;

    atomic_int        inflight;

    pthread_t         submitter;      /* puts in every rest and retry */
    pthread_cond_t    handoff_cond;   /* the submitter waits here, under lock */
    pthread_cond_t    handed_cond;    /* a reaper waits here for its answer */
    pending          *handoff;        /* under lock: the op to put back in */
    bool              handoff_ok;
    bool              submitter_stop;
    pid_t             opener;         /* the only process that may use the ring */

    bool              has_sqpoll;

    int               fail_submit_errno;   /* under lock; tests only */
    unsigned          fail_submit_count;
    size_t            short_max;           /* under lock; tests only */
    unsigned          short_count;
    unsigned          cancel_count;        /* under lock; tests only */
    unsigned          cancel_in_a_row;     /* 0: any; else that many per progress */
    bool              cancel_rests;        /* only entries of an op part done */
    int               cancel_errno;        /* what the knob's NOP answers */
    uint64_t          putbacks[4];         /* under lock; tests only: by errno */
    uint64_t          rests_in;            /* under lock; tests only: rests and retries tried */
    uint64_t          rests_astray;        /* under lock; tests only: not the submitter's */
} iouring_bdev;

/* How long a kernel short of memory for requests is waited out. */
enum { SUBMIT_RETRY_MS = 30000 };

/* Entries of one op put back in a row, with no progress between, before it
 * fails STM_EIO. A cancel takes its owner's exit, and only an op's first
 * entry has an owner that can exit, or the kernel failing to start a worker
 * for it; an interrupt takes a signal. So this many means the kernel will
 * not run it, and a persistent -EAGAIN or a bad buffer's -EFAULT ends here
 * too. */
enum { CANCEL_RETRIES = 64 };

/* The answers an entry goes back in for (see the thread model), each with
 * its index in putbacks[], or -1. */
static int entry_goes_back_index(int res)
{
    switch (res) {
    case -ECANCELED: return 0;
    case -EFAULT:    return 1;
    case -EINTR:     return 2;
    case -EAGAIN:    return 3;
    default:         return -1;
    }
}

static bool entry_goes_back(int res)
{
    return entry_goes_back_index(res) >= 0;
}

static stm_status errno_to_status_ur(int e)
{
    switch (e) {
    case 0:            return STM_OK;
    case EINVAL:       return STM_EINVAL;
    case ENOMEM:       return STM_ENOMEM;
    case ENOSPC:       return STM_ENOSPC;
    case EIO:          return STM_EIO;
    case ENOENT:       return STM_ENOENT;
    case EEXIST:       return STM_EEXIST;
    case EACCES:
    case EPERM:        return STM_EACCES;
    case EBUSY:        return STM_EBUSY;
    case EAGAIN:       return STM_EAGAIN;
    case ENODEV:       return STM_ENODEV;
    case EROFS:        return STM_EROFS;
    default:           return STM_EIO;
    }
}

/* True in a child forked after the open (see the thread model). Checked
 * before any lock: a lock held by a parent's thread at the fork stays held. */
static bool forked(const iouring_bdev *d)
{
    if (getpid() == d->opener) return false;
    fprintf(stderr, "stratum: io_uring device %s was opened by process %d; it cannot be used "
                    "after a fork\n", d->base.path ? d->base.path : "", (int)d->opener);
    return true;
}

static bool op_usable(const stm_bdev *base)
{
    return !forked((const iouring_bdev *)base);
}

static pending *pending_alloc(iouring_bdev *d)
{
    pending *p = d->free_list;
    if (!p) return NULL;
    d->free_list = p->next_free;
    p->in_use = true;
    p->next_free = NULL;
    return p;
}

static void pending_release(iouring_bdev *d, pending *p)
{
    /* A second release would put the slot on the free list twice, and two ops in it. */
    if (!p->in_use) {
        fprintf(stderr, "stratum: io_uring op slot released twice\n");
        abort();
    }
    p->in_use = false;
    p->next_free = d->free_list;
    d->free_list = p;
}

static stm_status submit_locked(iouring_bdev *d, pending *p,
                                struct io_uring_sqe *sqe);

/* What of the rest of p one entry asks the kernel for. Caller holds d->lock. */
static unsigned int entry_len_locked(iouring_bdev *d, const pending *p)
{
    size_t rest = p->len - p->done;
    if (d->short_count > 0 && rest > d->short_max) {
        d->short_count--;
        rest = d->short_max;
    }
    return (unsigned int)rest;
}

/* Puts the rest of an op back in: a read or write the kernel did part of, as
 * the next round of a pread loop does, or an entry that goes back in
 * (entry_goes_back). Only the submitter calls it. Caller holds d->lock. False:
 * it could not, and p is free again. */
static bool put_back_locked(iouring_bdev *d, pending *p)
{
    d->rests_in++;
    if (!pthread_equal(pthread_self(), d->submitter)) d->rests_astray++;
    struct io_uring_sqe *sqe = d->ring_dead ? NULL : io_uring_get_sqe(&d->ring);
    if (!sqe) {
        pending_release(d, p);
        return false;
    }
    if (p->kind == STM_OP_FSYNC)
        io_uring_prep_fsync(sqe, d->fd, 0);
    else if (p->kind == STM_OP_READ)
        io_uring_prep_read(sqe, d->fd, p->buf + p->done, entry_len_locked(d, p),
                           p->off + p->done);
    else
        io_uring_prep_write(sqe, d->fd, p->buf + p->done, entry_len_locked(d, p),
                            p->off + p->done);
    return submit_locked(d, p, sqe) == STM_OK;
}

/* Has the submitter put the rest of p back in, and waits for its answer, as
 * put_back_locked's. Only the reaper hands an op over, so there is one at a
 * time. Caller holds d->lock, which the wait gives up. */
static bool hand_back_locked(iouring_bdev *d, pending *p)
{
    if (d->handoff) {
        fprintf(stderr, "stratum: io_uring handed two ops to its submitter at once\n");
        abort();
    }
    d->handoff = p;
    pthread_cond_signal(&d->handoff_cond);
    while (d->handoff) pthread_cond_wait(&d->handed_cond, &d->lock);
    return d->handoff_ok;
}

/* The submitter: one thread for the device's life, so no entry it puts in is
 * cancelled for its exit while the device is open. It reaps nothing. */
static void *submitter_main(void *arg)
{
    iouring_bdev *d = arg;
    pthread_mutex_lock(&d->lock);
    for (;;) {
        if (d->handoff) {
            d->handoff_ok = put_back_locked(d, d->handoff);
            d->handoff = NULL;
            pthread_cond_signal(&d->handed_cond);
        } else if (d->submitter_stop) {
            break;
        } else {
            pthread_cond_wait(&d->handoff_cond, &d->lock);
        }
    }
    pthread_mutex_unlock(&d->lock);
    return NULL;
}

/* Dispatch CQEs to their registered callbacks. Returns count delivered.
 * Caller must be the reaper, and must NOT hold d->lock.
 *
 * A read or write completes whole or failed, as posix's does: a short transfer
 * goes back in for the rest (the op keeps its slot and stays in flight), and
 * one that moves nothing with bytes left (the end of a file cut under the
 * handle) fails STM_EIO. An entry that moved nothing and may go back in
 * (entry_goes_back) does, up to CANCEL_RETRIES in a row. The submitter puts
 * both back in (hand_back_locked). */
static int drain_cqes(iouring_bdev *d, int max_events, bool blocking)
{
    int delivered = 0;
    while (delivered < max_events) {
        struct io_uring_cqe *cqe = NULL;
        int r;
        if (blocking && delivered == 0) {
            r = io_uring_wait_cqe(&d->ring, &cqe);
            if (r < 0) {
                if (r == -EINTR) continue;
                return errno_to_status_ur(-r);
            }
        } else {
            r = io_uring_peek_cqe(&d->ring, &cqe);
            if (r == -EAGAIN) break;
            if (r < 0) return errno_to_status_ur(-r);
        }

        pending *p = (pending *)io_uring_cqe_get_data(cqe);
        int res = cqe->res;
        io_uring_cqe_seen(&d->ring, cqe);

        /* The slot was filled under d->lock by the thread that submitted the op,
         * which need not be this one. Only the kernel's round trip puts that
         * before this, and nothing in the program says so: read it under the lock. */
        pthread_mutex_lock(&d->lock);
        stm_op_result result = { .kind = p->kind, .user = p->user };
        stm_bdev_completion_cb cb = p->cb;
        atomic_fetch_sub(&d->inflight, 1);
        bool rw = p->kind != STM_OP_FSYNC;
        if (p->cancelled) {
            p->cancelled = false;
            res = -d->cancel_errno;
        }
        if (entry_goes_back(res) && p->retries < CANCEL_RETRIES) {
            p->retries++;
            d->putbacks[entry_goes_back_index(res)]++;
            if (hand_back_locked(d, p)) {
                pthread_mutex_unlock(&d->lock);
                continue;
            }
            res = -EIO;
        } else if (rw && res > 0 && (size_t)res < p->len - p->done) {
            p->done += (size_t)res;
            p->retries = 0;
            if (hand_back_locked(d, p)) {
                pthread_mutex_unlock(&d->lock);
                continue;
            }
            res = -EIO;
        } else {
            if (entry_goes_back(res)) {
                fprintf(stderr, "stratum: io_uring put an op on %s back %u times in a row "
                                "with no progress, and its last entry answered %d; it fails\n",
                        d->base.path ? d->base.path : "a device", p->retries, res);
                res = -EIO;
            }
            if (rw && res >= 0) p->done += (size_t)res;
            if (rw && res >= 0 && p->done < p->len) res = -EIO;
            result.bytes = rw && res >= 0 ? p->len : 0;
            pending_release(d, p);
        }
        pthread_mutex_unlock(&d->lock);

        result.status = res < 0 ? errno_to_status_ur(-res) : STM_OK;

        cb(&result);
        delivered++;
    }
    return delivered;
}

static int enter_locked(iouring_bdev *d)
{
    if (d->fail_submit_count > 0) {
        d->fail_submit_count--;
        return -d->fail_submit_errno;
    }
    return io_uring_submit(&d->ring);
}

/*
 * Internal submit helper. Caller must hold d->lock.
 *
 * Nothing takes an SQE back: after a failed entry it is still in the ring and
 * the next entry starts it, so reporting the op as failed would let the caller
 * reuse a buffer the kernel is about to touch, and let this slot go to another
 * op that the old completion then lands on. So a failure that can pass is
 * waited out, and one that cannot ends the ring: nothing enters it again, so
 * what is queued in it never runs and the op really did not happen.
 *
 * A thread's first entry allocates its kernel context before it takes any SQE,
 * so ENOMEM can pass as EAGAIN can. A full CQ cannot be the cause: the slots
 * bound what is in flight below the CQ's size. EBUSY is treated as the end, not
 * retried, because the reaper needs this lock to free the slot it has just
 * finished with.
 */
static stm_status submit_locked(iouring_bdev *d, pending *p,
                                struct io_uring_sqe *sqe)
{
    if (p->done != p->knob_done) {
        p->knob_done = p->done;
        p->knob_run  = 0;
    }
    if (d->cancel_count > 0 && (!d->cancel_rests || p->done > 0) &&
        (d->cancel_in_a_row == 0 || p->knob_run < d->cancel_in_a_row)) {
        d->cancel_count--;
        p->knob_run++;
        io_uring_prep_nop(sqe);
        p->cancelled = true;
    }
    io_uring_sqe_set_data(sqe, p);
    int r = 0;
    for (int waited_ms = 0; waited_ms < SUBMIT_RETRY_MS; ) {
        r = enter_locked(d);
        if (r >= 0 && io_uring_sq_ready(&d->ring) == 0) {
            atomic_fetch_add(&d->inflight, 1);
            return STM_OK;
        }
        if (r < 0 && r != -EAGAIN && r != -EINTR && r != -ENOMEM) break;
        if (r != -EINTR) {
            const struct timespec ms = { .tv_sec = 0, .tv_nsec = 1000000 };
            nanosleep(&ms, NULL);
            waited_ms++;
        }
    }
    /* Every op from here on answers EIO, and nothing else will say why. */
    fprintf(stderr, "stratum: io_uring stopped taking ops on %s (its last entry answered %d); "
                    "every op on it now fails\n", d->base.path ? d->base.path : "a device", r);
    d->ring_dead = true;
    pending_release(d, p);
    return STM_EIO;
}

/* Take a slot and an SQE for one op. On success the caller holds d->lock and
 * must call submit_locked, which leaves it held. */
static stm_status op_begin(iouring_bdev *d, stm_op_kind kind,
                           stm_bdev_completion_cb cb, void *user, size_t len,
                           pending **out_p, struct io_uring_sqe **out_sqe)
{
    if (forked(d)) return STM_EIO;
    pthread_mutex_lock(&d->lock);
    if (d->ring_dead) { pthread_mutex_unlock(&d->lock); return STM_EIO; }
    pending *p = pending_alloc(d);
    if (!p) { pthread_mutex_unlock(&d->lock); return STM_EAGAIN; }
    p->kind = kind;
    p->cb   = cb;
    p->user = user;
    p->len  = len;
    p->done = 0;
    p->retries = 0;
    p->cancelled = false;
    p->knob_done = 0;
    p->knob_run  = 0;

    struct io_uring_sqe *sqe = io_uring_get_sqe(&d->ring);
    if (!sqe) { pending_release(d, p); pthread_mutex_unlock(&d->lock); return STM_EAGAIN; }
    *out_p = p;
    *out_sqe = sqe;
    return STM_OK;
}

/* ------------------------------------------------------------------------- */
/* Sync ops — issue async, drain until our pending completes.                 */
/* ------------------------------------------------------------------------- */

/* Forward decls for the async entry points used by the sync wrappers. */
static stm_status op_submit_read (stm_bdev *d, uint64_t offset, void *buf,
                                  size_t len,
                                  stm_bdev_completion_cb cb, void *user);
static stm_status op_submit_write(stm_bdev *d, uint64_t offset, const void *buf,
                                  size_t len,
                                  stm_bdev_completion_cb cb, void *user);
static stm_status op_submit_fsync(stm_bdev *d,
                                  stm_bdev_completion_cb cb, void *user);

typedef struct {
    stm_op_result   res;
    atomic_bool     done;
} sync_wait;

/* The waiter may return as soon as done is set, taking w with it, so this must
 * not touch w afterwards. The reaper wakes it when its batch ends. */
static void sync_cb(const stm_op_result *r)
{
    sync_wait *w = (sync_wait *)r->user;
    w->res = *r;
    atomic_store_explicit(&w->done, true, memory_order_release);
}

/* Take the reaper's seat if it is free. Caller holds cq_lock. */
static bool reap_begin_locked(iouring_bdev *d)
{
    if (d->reaping) return false;
    d->reaping = true;
    return true;
}

/* Called with cq_lock dropped by the caller; returns with it held, seat free. */
static void reap_end(iouring_bdev *d)
{
    pthread_mutex_lock(&d->cq_lock);
    d->reaping = false;
    pthread_cond_broadcast(&d->cq_cond);
}

/*
 * Every slot is taken, by other threads or by async ops nobody has reaped. A
 * sync caller cannot act on EAGAIN, which everywhere above this layer means a
 * lock conflict, so make room. Holding the seat, inflight above zero means a
 * completion is coming, since no other thread can have taken it.
 */
static stm_status wait_for_slot(iouring_bdev *d)
{
    pthread_mutex_lock(&d->cq_lock);
    if (!reap_begin_locked(d)) {
        pthread_cond_wait(&d->cq_cond, &d->cq_lock);
        pthread_mutex_unlock(&d->cq_lock);
        return STM_OK;
    }
    pthread_mutex_unlock(&d->cq_lock);
    int n = atomic_load(&d->inflight) > 0 ? drain_cqes(d, 16, true) : 0;
    reap_end(d);
    pthread_mutex_unlock(&d->cq_lock);
    return n < 0 ? (stm_status)n : STM_OK;
}

/* Submit one op and wait for completion, which is whole or failed. */
static stm_status sync_one(iouring_bdev *d,
                           stm_op_kind kind,
                           uint64_t off, void *buf, size_t len)
{
    sync_wait w;
    w.res = (stm_op_result){ 0 };
    atomic_init(&w.done, false);

    /* Submit via the appropriate async entry point. */
    stm_status s;
    for (;;) {
        switch (kind) {
        case STM_OP_READ:
            s = op_submit_read (&d->base, off, buf, len, sync_cb, &w);
            break;
        case STM_OP_WRITE:
            s = op_submit_write(&d->base, off, buf, len, sync_cb, &w);
            break;
        case STM_OP_FSYNC:
            s = op_submit_fsync(&d->base, sync_cb, &w);
            break;
        default:
            s = STM_EINVAL;
            break;
        }
        if (s != STM_EAGAIN) break;
        s = wait_for_slot(d);
        if (s != STM_OK) return s;
    }
    if (s != STM_OK) return s;

    /* Our op is in flight until done is set, so while done is clear a reaper
     * blocked in the kernel has a CQE coming. A reaper sets done before it
     * gives up its seat, so seeing the seat free with done clear means our CQE
     * has not been taken. */
    pthread_mutex_lock(&d->cq_lock);
    while (!atomic_load_explicit(&w.done, memory_order_acquire)) {
        if (!reap_begin_locked(d)) {
            pthread_cond_wait(&d->cq_cond, &d->cq_lock);
            continue;
        }
        pthread_mutex_unlock(&d->cq_lock);
        int n = drain_cqes(d, 16, true);
        reap_end(d);
        if (n < 0) {
            /* Our op is still in flight, so the kernel may yet write the
             * caller's buffer and its completion would land on this frame.
             * There is no return from that. A crash leaves the pool at its
             * last commit. */
            fprintf(stderr, "stratum: io_uring wait failed with %d ops in flight: %s\n",
                    atomic_load(&d->inflight), stm_strerror((stm_status)n));
            abort();
        }
    }
    pthread_mutex_unlock(&d->cq_lock);
    return w.res.status;
}

/* Sync read and write: one op, whole or failed (STM_EIO where a file cut under
 * the handle ends first), as POSIX pread_full and pwrite_full are. */
static stm_status op_read(stm_bdev *base, uint64_t off, void *buf, size_t len)
{
    if (len == 0) return STM_OK;
    return sync_one((iouring_bdev *)base, STM_OP_READ, off, buf, len);
}

static stm_status op_write(stm_bdev *base, uint64_t off, const void *buf, size_t len)
{
    if (len == 0) return STM_OK;
    return sync_one((iouring_bdev *)base, STM_OP_WRITE, off, (void *)buf, len);
}

/* Whole device: a clean page goes, a dirty one stays. */
static void op_drop_cached(stm_bdev *base)
{
#if defined(__linux__)
    (void)posix_fadvise(((iouring_bdev *)base)->fd, 0, 0, POSIX_FADV_DONTNEED);
#else
    (void)base;
#endif
}

static stm_status op_fsync(stm_bdev *base)
{
    return sync_one((iouring_bdev *)base, STM_OP_FSYNC, 0, NULL, 0);
}

static stm_status op_fdatasync(stm_bdev *base)
{
    /* io_uring's FSYNC supports IORING_FSYNC_DATASYNC flag; using plain fsync
     * is safer across kernel versions at Phase 1. */
    return op_fsync(base);
}

static stm_status op_discard(stm_bdev *base, uint64_t off, uint64_t len)
{
    iouring_bdev *d = (iouring_bdev *)base;

    /*
     * Decide the path by the fd's type. On block devices we use BLKDISCARD
     * and propagate real errors (EIO, EBUSY, etc.). On regular files we use
     * fallocate(PUNCH_HOLE). Don't cross the branches: falling from a
     * BLKDISCARD EIO into fallocate's EINVAL path used to mask genuine
     * hardware failures as STM_ENOTSUPPORTED.
     */
    struct stat st;
    if (fstat(d->fd, &st) == -1) return errno_to_status_ur(errno);

    if ((st.st_mode & S_IFMT) == S_IFBLK) {
#ifdef BLKDISCARD
        uint64_t range[2] = { off, len };
        if (ioctl(d->fd, BLKDISCARD, &range) == 0) return STM_OK;
        /* ENOTTY means the kernel / driver doesn't support discard on this
         * block device — treat as not-supported. Anything else is a real
         * error (EIO, EBUSY, ...) and MUST propagate. */
        if (errno == ENOTTY) return STM_ENOTSUPPORTED;
        return errno_to_status_ur(errno);
#else
        (void)off; (void)len;
        return STM_ENOTSUPPORTED;
#endif
    }

    if ((st.st_mode & S_IFMT) == S_IFREG) {
#ifdef FALLOC_FL_PUNCH_HOLE
        int r = fallocate(d->fd,
                          FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                          (off_t)off, (off_t)len);
        if (r == 0) return STM_OK;
        if (errno == EOPNOTSUPP || errno == ENOTSUP) return STM_ENOTSUPPORTED;
        return errno_to_status_ur(errno);
#else
        (void)off; (void)len;
        return STM_ENOTSUPPORTED;
#endif
    }

    return STM_ENOTSUPPORTED;
}

static stm_status op_resize(stm_bdev *base, uint64_t new_size)
{
    iouring_bdev *d = (iouring_bdev *)base;
    struct stat st;
    if (fstat(d->fd, &st) == -1) return errno_to_status_ur(errno);
    if ((st.st_mode & S_IFMT) != S_IFREG) return STM_ENOTSUPPORTED;
    if (new_size < (uint64_t)st.st_size) return STM_EINVAL;
    if (ftruncate(d->fd, (off_t)new_size) == -1) return errno_to_status_ur(errno);
    d->base.caps.size_bytes = new_size;
    return STM_OK;
}

/* A file can be cut or grown under an open handle, which caps.size_bytes does
 * not see. A disk answers its open size: one that shrinks refuses a write
 * past its end instead of growing to take it. */
static stm_status op_current_size(stm_bdev *base, uint64_t *out)
{
    iouring_bdev *d = (iouring_bdev *)base;
    struct stat st;
    if (fstat(d->fd, &st) == -1) return errno_to_status_ur(errno);
    *out = (st.st_mode & S_IFMT) == S_IFREG ? (uint64_t)st.st_size
                                            : d->base.caps.size_bytes;
    return STM_OK;
}

/* ------------------------------------------------------------------------- */
/* Async ops.                                                                 */
/* ------------------------------------------------------------------------- */

/*
 * Per-op length clamp. liburing's prep_read/prep_write take an `unsigned`
 * length argument, so values > UINT_MAX silently truncate. Callers with
 * oversize ops get STM_ERANGE rather than a silent partial transfer. A
 * future phase may add auto-split at the façade layer.
 */
static bool len_fits_io_uring(size_t len) { return len <= UINT_MAX; }

static stm_status op_submit_read(stm_bdev *base, uint64_t off, void *buf,
                                 size_t len,
                                 stm_bdev_completion_cb cb, void *user)
{
    iouring_bdev *d = (iouring_bdev *)base;
    if (!len_fits_io_uring(len)) return STM_ERANGE;

    pending *p;
    struct io_uring_sqe *sqe;
    stm_status s = op_begin(d, STM_OP_READ, cb, user, len, &p, &sqe);
    if (s != STM_OK) return s;
    p->buf = (uint8_t *)buf;
    p->off = off;
    io_uring_prep_read(sqe, d->fd, buf, entry_len_locked(d, p), off);

    s = submit_locked(d, p, sqe);
    pthread_mutex_unlock(&d->lock);
    return s;
}

static stm_status op_submit_write(stm_bdev *base, uint64_t off, const void *buf,
                                  size_t len,
                                  stm_bdev_completion_cb cb, void *user)
{
    iouring_bdev *d = (iouring_bdev *)base;
    if (!len_fits_io_uring(len)) return STM_ERANGE;

    pending *p;
    struct io_uring_sqe *sqe;
    stm_status s = op_begin(d, STM_OP_WRITE, cb, user, len, &p, &sqe);
    if (s != STM_OK) return s;
    p->buf = (uint8_t *)buf;
    p->off = off;
    io_uring_prep_write(sqe, d->fd, buf, entry_len_locked(d, p), off);

    s = submit_locked(d, p, sqe);
    pthread_mutex_unlock(&d->lock);
    return s;
}

static stm_status op_submit_fsync(stm_bdev *base,
                                  stm_bdev_completion_cb cb, void *user)
{
    iouring_bdev *d = (iouring_bdev *)base;

    pending *p;
    struct io_uring_sqe *sqe;
    stm_status s = op_begin(d, STM_OP_FSYNC, cb, user, 0, &p, &sqe);
    if (s != STM_OK) return s;
    io_uring_prep_fsync(sqe, d->fd, 0);

    s = submit_locked(d, p, sqe);
    pthread_mutex_unlock(&d->lock);
    return s;
}

/* A poll that finds the seat taken delivers nothing: the reaper delivers them. */
static int op_poll(stm_bdev *base, int max_events)
{
    iouring_bdev *d = (iouring_bdev *)base;
    if (forked(d)) return STM_EIO;
    pthread_mutex_lock(&d->cq_lock);
    bool seat = reap_begin_locked(d);
    pthread_mutex_unlock(&d->cq_lock);
    if (!seat) return 0;
    int n = drain_cqes(d, max_events, false);
    reap_end(d);
    pthread_mutex_unlock(&d->cq_lock);
    return n;
}

/* A wait that finds the seat taken returns 0 once that reaper's batch is done,
 * since its callback may be among them and only the caller can tell. */
static int op_wait(stm_bdev *base, int max_events)
{
    iouring_bdev *d = (iouring_bdev *)base;
    if (forked(d)) return STM_EIO;
    pthread_mutex_lock(&d->cq_lock);
    if (!reap_begin_locked(d)) {
        pthread_cond_wait(&d->cq_cond, &d->cq_lock);
        pthread_mutex_unlock(&d->cq_lock);
        return 0;
    }
    pthread_mutex_unlock(&d->cq_lock);
    /* Another reaper may have delivered the caller's completion just before it
     * called. With nothing in flight no CQE is coming, and this seat is taken. */
    int n = atomic_load(&d->inflight) > 0 ? drain_cqes(d, max_events, true) : 0;
    reap_end(d);
    pthread_mutex_unlock(&d->cq_lock);
    return n;
}

void stm_iouring_fail_submit(stm_bdev *base, int errnum, unsigned count)
{
    iouring_bdev *d = (iouring_bdev *)base;
    pthread_mutex_lock(&d->lock);
    d->fail_submit_errno = errnum;
    d->fail_submit_count = count;
    pthread_mutex_unlock(&d->lock);
}

unsigned stm_iouring_cancel_entries(stm_bdev *base, unsigned count, bool rests_only,
                                    unsigned in_a_row, int errnum)
{
    iouring_bdev *d = (iouring_bdev *)base;
    pthread_mutex_lock(&d->lock);
    unsigned left      = d->cancel_count;
    d->cancel_count    = count;
    d->cancel_rests    = rests_only;
    d->cancel_in_a_row = in_a_row;
    d->cancel_errno    = errnum;
    pthread_mutex_unlock(&d->lock);
    return left;
}

uint64_t stm_iouring_putbacks(stm_bdev *base, int errnum)
{
    iouring_bdev *d = (iouring_bdev *)base;
    int i = entry_goes_back_index(-errnum);
    if (i < 0) return 0;
    pthread_mutex_lock(&d->lock);
    uint64_t n = d->putbacks[i];
    pthread_mutex_unlock(&d->lock);
    return n;
}

void stm_iouring_rests(stm_bdev *base, uint64_t *in, uint64_t *astray)
{
    iouring_bdev *d = (iouring_bdev *)base;
    pthread_mutex_lock(&d->lock);
    *in     = d->rests_in;
    *astray = d->rests_astray;
    pthread_mutex_unlock(&d->lock);
}

unsigned stm_iouring_short_entries(stm_bdev *base, size_t max_bytes, unsigned count)
{
    iouring_bdev *d = (iouring_bdev *)base;
    pthread_mutex_lock(&d->lock);
    unsigned left  = d->short_count;
    d->short_max   = max_bytes;
    d->short_count = max_bytes > 0 ? count : 0;
    pthread_mutex_unlock(&d->lock);
    return left;
}

static stm_status op_register_buffers(stm_bdev *base, void **bufs,
                                      uint32_t nbufs, size_t buf_len)
{
    iouring_bdev *d = (iouring_bdev *)base;
    if (forked(d)) return STM_EIO;
    struct iovec *iov = calloc(nbufs, sizeof *iov);
    if (!iov) return STM_ENOMEM;
    for (uint32_t i = 0; i < nbufs; i++) {
        iov[i].iov_base = bufs[i];
        iov[i].iov_len  = buf_len;
    }
    int r = io_uring_register_buffers(&d->ring, iov, nbufs);
    free(iov);
    if (r < 0) return errno_to_status_ur(-r);
    d->base.caps.has_fixed_buffers = true;
    return STM_OK;
}

/* ------------------------------------------------------------------------- */
/* Close.                                                                     */
/* ------------------------------------------------------------------------- */

/*
 * Close contract: caller guarantees no concurrent ops are in flight from
 * *other threads* at the time close is called. That is, any submit/poll/
 * wait on this bdev must have returned before stm_bdev_close fires. The
 * block layer does not (at Phase 1) provide internal serialization across
 * close + concurrent ops — doing so would require holding d->lock across
 * the submit path for every op, which is a performance hit we're not
 * paying for a rare operation.
 *
 * What close MUST guarantee: every already-submitted op is fully drained
 * before the ring exits. Otherwise the kernel can DMA into freed user
 * buffers after close returns (P1 issue R0 audit). We achieve this by
 * blocking with wait_cqe until inflight reaches zero; callback functions
 * are NOT invoked during close — we just reap the completion and recycle
 * the pending slot. The submitter stops after that, so no entry it put in
 * is cancelled for its exit.
 */
static void op_close(stm_bdev *base)
{
    iouring_bdev *d = (iouring_bdev *)base;

    /* A forked child's: the in-flight ops and the submitter are the parent's.
     * Drop this process's mapping and descriptors only; a lock or a condition
     * a parent's thread held at the fork is not destroyed but left. */
    if (forked(d)) {
        io_uring_queue_exit(&d->ring);
        if (d->fd >= 0) close(d->fd);
        free(d->ptable);
        free(d->base.path);
        free(d);
        return;
    }

    while (atomic_load(&d->inflight) > 0) {
        struct io_uring_cqe *cqe = NULL;
        int r = io_uring_wait_cqe(&d->ring, &cqe);
        if (r == -EINTR) continue;
        if (r < 0) {
            /* Unexpected — but if the ring itself is broken we still need to
             * tear down. Break the loop; below we exit the ring anyway, and
             * any still-pending CQE will be discarded along with it. The fd
             * close under the ring exit is what actually stops DMA. */
            break;
        }
        pending *p = (pending *)io_uring_cqe_get_data(cqe);
        io_uring_cqe_seen(&d->ring, cqe);
        if (p) {
            pending_release(d, p);
            atomic_fetch_sub(&d->inflight, 1);
        }
    }

    pthread_mutex_lock(&d->lock);
    d->submitter_stop = true;
    pthread_cond_signal(&d->handoff_cond);
    pthread_mutex_unlock(&d->lock);
    pthread_join(d->submitter, NULL);

    io_uring_queue_exit(&d->ring);
    if (d->fd >= 0) close(d->fd);
    pthread_mutex_destroy(&d->lock);
    pthread_mutex_destroy(&d->cq_lock);
    pthread_cond_destroy(&d->cq_cond);
    pthread_cond_destroy(&d->handoff_cond);
    pthread_cond_destroy(&d->handed_cond);
    free(d->ptable);
    free(d->base.path);
    free(d);
}

/* ------------------------------------------------------------------------- */
/* Open.                                                                      */
/* ------------------------------------------------------------------------- */

static const struct stm_bdev_ops g_iouring_ops = {
    .read              = op_read,
    .write             = op_write,
    .usable            = op_usable,
    .fsync             = op_fsync,
    .fdatasync         = op_fdatasync,
    .discard           = op_discard,
    .resize            = op_resize,
    .current_size      = op_current_size,
    .drop_cached       = op_drop_cached,
    .submit_read       = op_submit_read,
    .submit_write      = op_submit_write,
    .submit_fsync      = op_submit_fsync,
    .poll              = op_poll,
    .wait              = op_wait,
    .register_buffers  = op_register_buffers,
    .close             = op_close,
};

static uint64_t query_size_ur(int fd, const struct stat *st)
{
    if ((st->st_mode & S_IFMT) == S_IFREG) return (uint64_t)st->st_size;
    return stm_bdev_device_bytes(fd);
}

static uint32_t query_block_size_ur(int fd, const struct stat *st)
{
    if ((st->st_mode & S_IFMT) == S_IFREG) return 4096;
    int blk = 0;
    if (ioctl(fd, BLKSSZGET, &blk) == 0) return (uint32_t)blk;
    return 512;
}

stm_status stm_bdev_open_iouring(const char *path,
                                 const stm_bdev_open_opts *opts,
                                 stm_bdev **out)
{
    int flags = opts->read_only ? O_RDONLY : O_RDWR;
    flags |= O_CLOEXEC;
#ifdef O_DIRECT
    if (opts->direct) flags |= O_DIRECT;
#endif
    int fd = opts->claimed_fd ? stm_bdev_dup_claimed(*opts->claimed_fd, opts->read_only)
                              : open(path, flags);
    if (fd < 0) {
        if (errno == ENOENT && !opts->read_only && !opts->claimed_fd) {
            fd = open(path, (flags & ~O_DIRECT) | O_CREAT, 0600);
        }
        if (fd < 0) return errno_to_status_ur(errno);
    }

    struct stat st;
    if (fstat(fd, &st) == -1) {
        int e = errno; close(fd);
        return errno_to_status_ur(e);
    }

    iouring_bdev *d = calloc(1, sizeof *d);
    if (!d) { close(fd); return STM_ENOMEM; }

    d->base.ops       = &g_iouring_ops;
    d->base.read_only = opts->read_only;
    d->base.path      = strdup(path);
    d->fd             = fd;
    d->opener         = getpid();

    uint32_t qd = opts->queue_depth ? opts->queue_depth : 512;
    d->queue_depth = qd;

    struct io_uring_params params = { 0 };
    /* SQPOLL would require CAP_SYS_ADMIN and careful tuning; skip at Phase 1. */
    int r = io_uring_queue_init_params(qd, &d->ring, &params);
    if (r < 0) {
        free(d->base.path);
        close(fd);
        free(d);
        return errno_to_status_ur(-r);
    }

    pthread_mutex_init(&d->lock, NULL);
    pthread_mutex_init(&d->cq_lock, NULL);
    pthread_cond_init(&d->cq_cond, NULL);
    pthread_cond_init(&d->handoff_cond, NULL);
    pthread_cond_init(&d->handed_cond, NULL);

    d->ptable = calloc(qd, sizeof *d->ptable);
    /* The submitter takes none of the program's signals, only the faults a
     * bug in it raises, so a crash handler still runs there. The kernel's
     * notice to run an entry's retry is no signal and still reaches it. */
    int pc = EAGAIN;
    if (d->ptable) {
        static const int faults[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS };
        sigset_t mask, old;
        sigfillset(&mask);
        for (size_t i = 0; i < sizeof faults / sizeof faults[0]; i++) sigdelset(&mask, faults[i]);
        pthread_sigmask(SIG_SETMASK, &mask, &old);
        pc = pthread_create(&d->submitter, NULL, submitter_main, d);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
        if (pc == 0) (void)pthread_setname_np(d->submitter, "stm-uring-sub");
    }
    if (pc != 0) {
        io_uring_queue_exit(&d->ring);
        pthread_mutex_destroy(&d->lock);
        pthread_mutex_destroy(&d->cq_lock);
        pthread_cond_destroy(&d->cq_cond);
        pthread_cond_destroy(&d->handoff_cond);
        pthread_cond_destroy(&d->handed_cond);
        free(d->ptable);
        free(d->base.path);
        close(fd);
        free(d);
        /* A thread short of memory or of the process's limit: STM_EAGAIN
         * above this layer means a lock conflict. */
        return pc == EAGAIN ? STM_ENOMEM : errno_to_status_ur(pc);
    }
    /* Build free list. */
    for (uint32_t i = 0; i < qd; i++) {
        d->ptable[i].next_free = (i + 1 < qd) ? &d->ptable[i + 1] : NULL;
    }
    d->free_list = &d->ptable[0];

    d->base.caps.backend            = STM_BDEV_BACKEND_IOURING;
    d->base.caps.size_bytes         = query_size_ur(fd, &st);
    d->base.caps.block_size         = query_block_size_ur(fd, &st);
    d->base.caps.max_io_bytes       = 1u << 30;  /* 1 GiB clamp */
    d->base.caps.queue_depth        = qd;
    d->base.caps.has_discard        = true;
    d->base.caps.has_sqpoll         = d->has_sqpoll;
    d->base.caps.has_dax            = false;
    d->base.caps.has_fixed_buffers  = false;

    *out = &d->base;
    return STM_OK;
}
