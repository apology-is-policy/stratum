/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stm_bdev fault-injection — deterministic crash simulation.
 *
 * Chunk 8 (Phase 3 exit): the crash-injection fuzzer needs to synthesize
 * power-loss-style partial-commit scenarios without physical hardware.
 * The device carries an opt-in countdown, above its backend, that fires
 * STM_EIO on a targeted state-changing op (write / fsync / fdatasync)
 * without performing the I/O, simulating a sudden hardware death
 * immediately before that op committed.
 *
 * This is a testing-only surface. Not stable: callers outside the
 * fuzzer should not rely on it.
 *
 * Semantics:
 *
 *   stm_bdev_inject_fail_after(d, N)
 *       Arm the counter: the N-th state-changing op after this call
 *       will return STM_EIO *instead of* performing its I/O. Ops
 *       before the N-th proceed normally. After the fire, ops
 *       proceed normally again (countdown stays at 0 = disabled).
 *       N <= 0 disables any pending arming.
 *
 *   stm_bdev_inject_fired_count(d)
 *       Return the number of times injection has fired over the
 *       handle's lifetime. Useful for test asserts: "the arming was
 *       actually reached" (injected_fired_count went up) vs "the
 *       workload never got that far" (still 0).
 *
 * Both functions are safe on NULL handles (no-op / return 0).
 */
#ifndef STRATUM_V2_BLOCK_INJECT_H
#define STRATUM_V2_BLOCK_INJECT_H

#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stm_bdev;

/* Synchronous writes and flushes only. The submit_* ops have no production
 * caller, and are neither injected nor counted. */
void     stm_bdev_inject_fail_after(struct stm_bdev *d, int64_t n_ops);
uint32_t stm_bdev_inject_fired_count(const struct stm_bdev *d);

/* The same for stm_bdev_read: the n-th read after this answers STM_EIO
 * without reading. Fires only in a build with testing hooks. */
void     stm_bdev_inject_read_fail_after(struct stm_bdev *d, int64_t n_reads);
uint32_t stm_bdev_inject_read_fired_count(const struct stm_bdev *d);

/* While on, every stm_bdev_write answers STM_EROFS without writing, as a
 * medium that refuses writes under a handle opened for them does; the
 * handle stays read-write (stm_bdev_is_read_only false). Fires only in a
 * build with testing hooks. */
void     stm_bdev_inject_writes_read_only(struct stm_bdev *d, bool on);

/* While on, a write of nothing but zeros is done, and every other answers
 * STM_ENOSPC without writing: a backing store that keeps no zeros, on a host
 * that is full. Fires only in a build with testing hooks. */
void     stm_bdev_inject_writes_thin(struct stm_bdev *d, bool on);

/* A bad patch: every write that meets the device bytes [lo, hi) answers
 * STM_EIO without writing, until one call with lo == hi. Set while no write
 * runs. Fires only in a build with testing hooks. */
void     stm_bdev_inject_write_range(struct stm_bdev *d, uint64_t lo,
                                     uint64_t hi);

/* Read ranges armed at once (stm_bdev_inject_read_range*): enough for
 * every copy of an uberblock slot to carry several faults. */
#define STM_BDEV_INJECT_READ_RANGES 32u

/* A sector that fails: the next `times` reads meeting the device bytes
 * [lo, hi) (every one, when times < 0) answer `answer` without reading,
 * or with STM_OK, read and come back with one byte inverted (the range's
 * first byte inside the read). The first range armed that a read meets
 * answers it. Up to STM_BDEV_INJECT_READ_RANGES ranges (arming one more
 * aborts the process); armed by one thread while no read runs.
 * _clear disarms them all; _fired counts the faulted reads. Fires only in
 * a build with testing hooks. */
void     stm_bdev_inject_read_range(struct stm_bdev *d, uint64_t lo,
                                    uint64_t hi, int64_t times,
                                    stm_status answer);
void     stm_bdev_inject_read_range_clear(struct stm_bdev *d);
uint32_t stm_bdev_inject_read_range_fired(const struct stm_bdev *d);

/* Two reads that come back wrong with no error, for a range armed the
 * same way (each takes one of the ranges): _zero reads and hands back all
 * zero bytes (a lost mapping); _from is misdirected, reading the same
 * length `from - lo` bytes away, so [lo, hi) reads back the bytes at
 * [from, from + hi - lo). Fire only in a build with testing hooks. */
void     stm_bdev_inject_read_range_zero(struct stm_bdev *d, uint64_t lo,
                                         uint64_t hi, int64_t times);
void     stm_bdev_inject_read_range_from(struct stm_bdev *d, uint64_t lo,
                                         uint64_t hi, int64_t times,
                                         uint64_t from);

/*
 * Every read and write of d that d's size holds calls o->fn first, on the
 * calling thread, with what it is about to do (a span past the end is
 * refused before it), and every stm_bdev_drop_cached calls it as a read of no
 * bytes at 0; NULL clears it, and *o outlives its arming.
 * Fires only in a build with testing hooks.
 */
typedef struct stm_bdev_io_observer {
    void (*fn)(void *ctx, bool is_write, uint64_t offset, size_t len);
    void  *ctx;
} stm_bdev_io_observer;
void stm_bdev_set_io_observer_for_test(struct stm_bdev *d,
                                       const stm_bdev_io_observer *o);

/*
 * Area G bench instrumentation. stm_bdev_io_stats reports the running per-op I/O accounting:
 * total state-changing writes, total bytes written to the device, and
 * total flush (fsync + fdatasync) ops. stm_bdev_io_stats_reset zeroes the
 * counters. Used by bench_commit to measure per-commit device I/O +
 * write-amplification. Any out pointer may be NULL. Testing-only surface.
 */
void stm_bdev_io_stats(const struct stm_bdev *d, uint64_t *writes,
                       uint64_t *write_bytes, uint64_t *fsyncs);
void stm_bdev_io_stats_reset(struct stm_bdev *d);

/*
 * io_uring only, a no-op elsewhere: the next `count` kernel entries fail with
 * `errnum` and leave their op queued in the ring, as a real failed entry does.
 */
void stm_bdev_iouring_fail_submit_for_test(struct stm_bdev *d, int errnum,
                                           unsigned count);

/*
 * io_uring only, a no-op answering 0 elsewhere: the next `count` kernel entries
 * of reads and writes that would ask for more than `max_bytes` of what is left
 * of their op ask for that much, as a short transfer leaves it (`max_bytes` 0
 * disarms); an entry that asks no more is not counted. Answers how many entries
 * the arming it replaces had left.
 */
unsigned stm_bdev_iouring_short_for_test(struct stm_bdev *d, size_t max_bytes,
                                         unsigned count);

/*
 * io_uring only, a no-op answering 0 elsewhere: the next `count` kernel
 * entries that qualify go in as a NOP, moving nothing, and complete with
 * -`errnum`, as an entry does that the kernel cancels when the thread that
 * put it in exits before it starts (ECANCELED), fails for that thread's
 * absence (EFAULT), interrupts (EINTR) or tells to try again (EAGAIN). With
 * `rests_only`, only entries of an op the kernel did part of qualify; with
 * `in_a_row` > 0, at most that many of an op's entries in a row, counted
 * afresh each time the op moves bytes (the knob's own count, not the
 * backend's). Answers how many of the arming it replaces were left.
 */
unsigned stm_bdev_iouring_cancel_for_test(struct stm_bdev *d, unsigned count,
                                          bool rests_only, unsigned in_a_row,
                                          int errnum);

/*
 * io_uring only, 0 elsewhere: how many entries since the open went back in
 * after answering -`errnum` (ECANCELED, EFAULT, EINTR or EAGAIN).
 */
uint64_t stm_bdev_iouring_putbacks_for_test(struct stm_bdev *d, int errnum);

/*
 * io_uring only, 0 / 0 elsewhere: how many rests and retries were tried since
 * the open, whether or not they went in (`in`), and how many of them a thread
 * other than the device's submitter tried (`astray`).
 */
void stm_bdev_iouring_rests_for_test(struct stm_bdev *d, uint64_t *in, uint64_t *astray);

/*
 * POSIX only, a no-op elsewhere: from now on the backend makes at most `budget`
 * more allocations for async ops, each one past it failing as if memory had
 * run out; a negative `budget` lifts the cap.
 */
void stm_bdev_posix_alloc_budget_for_test(struct stm_bdev *d, int budget);

#ifdef __cplusplus
}
#endif
#endif /* STRATUM_V2_BLOCK_INJECT_H */
