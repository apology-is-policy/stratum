/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Synchronous block-device tests over a loopback file.
 */
#include "tharness.h"
#include <stratum/block.h>
#include <stratum/block_inject.h>
#include "../src/block/bdev_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <dirent.h>
#include <linux/magic.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#endif

static char g_tmp_path[256];

static void make_tmp(const char *tag)
{
    snprintf(g_tmp_path, sizeof g_tmp_path, "%s/stm_v2_bdev_%s_%d.bin", stm_test_dir(),
             tag, (int)getpid());
    unlink(g_tmp_path);
}

STM_TEST(bdev_open_close) {
    make_tmp("ok");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT(d != NULL);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bdev_grow_and_write_read_roundtrip) {
    make_tmp("rw");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));

    const size_t N = 4096;
    uint8_t *wbuf = malloc(N);
    uint8_t *rbuf = malloc(N);
    STM_ASSERT(wbuf && rbuf);
    stm_prop_seed(1);
    stm_prop_fill(wbuf, N);

    STM_ASSERT_OK(stm_bdev_resize(d, 1024 * 1024));
    STM_ASSERT_OK(stm_bdev_write(d, 0, wbuf, N));
    STM_ASSERT_OK(stm_bdev_fsync(d));
    STM_ASSERT_OK(stm_bdev_read(d, 0, rbuf, N));
    STM_ASSERT_MEM_EQ(wbuf, rbuf, N);

    free(wbuf); free(rbuf);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Pages of the file at g_tmp_path in the page cache; -1 where the answer says
 * nothing (tmpfs has no medium below it, and other systems are not asked). */
static long cached_pages(size_t bytes)
{
#if defined(__linux__)
    struct statfs fs;
    if (statfs(g_tmp_path, &fs) != 0 || fs.f_type == TMPFS_MAGIC) return -1;
    int fd = open(g_tmp_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    void *m = mmap(NULL, bytes, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return -1;
    const size_t page = (size_t)sysconf(_SC_PAGESIZE), n = (bytes + page - 1) / page;
    unsigned char *in = calloc(n, 1);
    long sum = -1;
    if (in && mincore(m, bytes, in) == 0) {
        sum = 0;
        for (size_t i = 0; i < n; i++) sum += in[i] & 1;
    }
    free(in);
    munmap(m, bytes);
    return sum;
#else
    (void)bytes;
    return -1;
#endif
}

/* stm_bdev_drop_cached loses nothing that was written, flushed or not, and
 * after a flush leaves nothing cached: the next read is the medium's. */
STM_TEST(bdev_drop_cached_forgets_the_cache_and_no_write) {
    enum { N = 1u << 20 };
    make_tmp("drop");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, N));
    uint8_t *w = malloc(N), *r = malloc(N);
    STM_ASSERT(w && r);
    stm_prop_seed(1);
    stm_prop_fill(w, N);
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, N));
    stm_bdev_drop_cached(d);
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, N));
    STM_ASSERT_MEM_EQ(w, r, N);
    STM_ASSERT_OK(stm_bdev_fsync(d));
    const long before = cached_pages(N);
    stm_bdev_drop_cached(d);
    const long after = cached_pages(N);
    stm_test_info("pages cached before the drop %ld, after it %ld", before, after);
    if (before > 0) STM_ASSERT_EQ(after, 0);
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, N));
    STM_ASSERT_MEM_EQ(w, r, N);
    stm_bdev_drop_cached(NULL);
    free(w);
    free(r);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bdev_multiple_offsets) {
    make_tmp("offs");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1024 * 1024));

    for (int i = 0; i < 16; i++) {
        uint8_t buf[64];
        stm_prop_seed((uint64_t)i * 7 + 3);
        stm_prop_fill(buf, sizeof buf);
        uint64_t off = (uint64_t)i * 8192;
        STM_ASSERT_OK(stm_bdev_write(d, off, buf, sizeof buf));
    }
    STM_ASSERT_OK(stm_bdev_fsync(d));

    for (int i = 0; i < 16; i++) {
        uint8_t expected[64];
        stm_prop_seed((uint64_t)i * 7 + 3);
        stm_prop_fill(expected, sizeof expected);

        uint8_t got[64];
        uint64_t off = (uint64_t)i * 8192;
        STM_ASSERT_OK(stm_bdev_read(d, off, got, sizeof got));
        STM_ASSERT_MEM_EQ(expected, got, sizeof got);
    }

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bdev_readonly_blocks_writes) {
    make_tmp("ro");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 65536));
    uint8_t zero[4096] = { 0 };
    STM_ASSERT_OK(stm_bdev_write(d, 0, zero, sizeof zero));
    stm_bdev_close(d);

    opts = stm_bdev_open_opts_default();
    opts.read_only = true;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    uint8_t data[4096];
    stm_prop_fill(data, sizeof data);
    STM_ASSERT_ERR(stm_bdev_write(d, 0, data, sizeof data), STM_EROFS);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

#if defined(__linux__)
/* The backend's flushes in this program: so many are interrupted, or fail, before one goes through. */
static int g_flush_errno, g_flush_misses, g_flush_calls;

static int flush_or_miss(long call, int fd)
{
    g_flush_calls++;
    if (g_flush_misses > 0) {
        g_flush_misses--;
        errno = g_flush_errno;
        return -1;
    }
    return (int)syscall(call, fd);
}

int fsync(int fd) { return flush_or_miss(SYS_fsync, fd); }
int fdatasync(int fd) { return flush_or_miss(SYS_fdatasync, fd); }

STM_TEST(bdev_an_interrupted_flush_is_made_again) {
    make_tmp("eintr");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    opts.backend = STM_BDEV_BACKEND_POSIX;
    for (int data = 0; data < 2; data++) {
        stm_status (*flush)(stm_bdev *) = data ? stm_bdev_fdatasync : stm_bdev_fsync;
        stm_bdev *d = NULL;
        STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
        STM_ASSERT_OK(stm_bdev_resize(d, 8192));
        g_flush_calls = 0;
        g_flush_errno = EINTR;
        g_flush_misses = 3;
        STM_ASSERT_OK(flush(d));
        STM_ASSERT_EQ(g_flush_calls, 4);
        /* Any other error is told, and not asked away. */
        g_flush_errno = EIO;
        g_flush_misses = 1;
        STM_ASSERT_ERR(flush(d), STM_EIO);
        STM_ASSERT_EQ(g_flush_calls, 5);
        stm_bdev_close(d);
    }
    unlink(g_tmp_path);
}
#endif

STM_TEST(bdev_caps_populated) {
    make_tmp("caps");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 4096 * 1024));

    const stm_bdev_caps *c = stm_bdev_caps_of(d);
    STM_ASSERT(c != NULL);
    STM_ASSERT(c->size_bytes >= 4096 * 1024);
    STM_ASSERT(c->block_size >= 512);
    STM_ASSERT(c->queue_depth >= 1);

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* R0-P1-1 regression: a sync read past the file's end returns STM_EIO, not
 * STM_OK with partial data, on both backends. The file is cut under the
 * handle, so the read is inside the handle's size and reaches the backend:
 * one that reads part and then meets the end, one wholly past it. */
STM_TEST(bdev_sync_read_past_eof_is_eio) {
    make_tmp("eof");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 8192));
    STM_ASSERT_EQ(truncate(g_tmp_path, 6144), 0);
    const stm_bdev_caps *caps = stm_bdev_caps_of(d);
    STM_ASSERT(caps != NULL);
    if (caps) STM_ASSERT_EQ(caps->size_bytes, (uint64_t)8192);

    uint8_t buf[4096];
    STM_ASSERT_ERR(stm_bdev_read(d, 4096, buf, sizeof buf), STM_EIO);
    STM_ASSERT_ERR(stm_bdev_read(d, 6144, buf, 2048), STM_EIO);
    STM_ASSERT_OK(stm_bdev_read(d, 2048, buf, sizeof buf));

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

static void count_reads(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    (void)offset; (void)len;
    if (!is_write) (*(int *)ctx)++;
}

/* A read past the handle's size fails STM_EIO before the backend, though the
 * file holds bytes there (grown under the handle), reads nothing, is not
 * observed, and takes no armed read failure, counted or ranged. */
STM_TEST(bdev_read_past_the_end_fails_on_the_handles_size) {
    make_tmp("rend");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    const uint64_t size = 64u * 1024u;
    STM_ASSERT_OK(stm_bdev_resize(d, size));
    int fd = open(g_tmp_path, O_RDWR);
    STM_ASSERT(fd >= 0);
    uint8_t pat[8192];
    memset(pat, 0x6b, sizeof pat);
    STM_ASSERT_EQ(pwrite(fd, pat, sizeof pat, (off_t)size), (long long)sizeof pat);
    close(fd);
    const stm_bdev_caps *caps = stm_bdev_caps_of(d);
    STM_ASSERT(caps != NULL);
    if (caps) STM_ASSERT_EQ(caps->size_bytes, size);

    uint8_t r[4096], want[4096];
    memset(want, 0xee, sizeof want);
    memset(r, 0xee, sizeof r);
    int reads = 0;
    stm_bdev_io_observer ob = { .fn = count_reads, .ctx = &reads };
    stm_bdev_set_io_observer_for_test(d, &ob);
    STM_ASSERT_ERR(stm_bdev_read(d, size, r, sizeof r), STM_EIO);
    STM_ASSERT_ERR(stm_bdev_read(d, size - 2048u, r, sizeof r), STM_EIO);
    STM_ASSERT_ERR(stm_bdev_read(d, UINT64_MAX - 100u, r, sizeof r), STM_EIO);
    STM_ASSERT_EQ(memcmp(r, want, sizeof r), 0);
    STM_ASSERT_EQ(reads, 0);
    STM_ASSERT_OK(stm_bdev_read(d, size - sizeof r, r, sizeof r));
    STM_ASSERT_EQ(reads, 1);
    stm_bdev_set_io_observer_for_test(d, NULL);
    STM_ASSERT_OK(stm_bdev_read(d, size + 4096u, r, 0));

    stm_bdev_inject_read_range(d, size - 4096u, size + 8192u, 1, STM_ENODEV);
    STM_ASSERT_ERR(stm_bdev_read(d, size - 2048u, r, sizeof r), STM_EIO);
    STM_ASSERT_EQ(stm_bdev_inject_read_range_fired(d), 0u);
    STM_ASSERT_ERR(stm_bdev_read(d, size - sizeof r, r, sizeof r), STM_ENODEV);
    STM_ASSERT_EQ(stm_bdev_inject_read_range_fired(d), 1u);
    stm_bdev_inject_read_range_clear(d);

    stm_bdev_inject_read_fail_after(d, 1);
    uint32_t fired = stm_bdev_inject_read_fired_count(d);
    STM_ASSERT_ERR(stm_bdev_read(d, size, r, sizeof r), STM_EIO);
    STM_ASSERT_EQ(stm_bdev_inject_read_fired_count(d), fired);
    STM_ASSERT_ERR(stm_bdev_read(d, 0, r, sizeof r), STM_EIO);
    STM_ASSERT_EQ(stm_bdev_inject_read_fired_count(d), fired + 1u);
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));

    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A write the device's size does not hold is refused before the backend:
 * a file would grow to take it and leave caps.size_bytes behind. */
STM_TEST(bdev_write_past_the_end_is_refused) {
    make_tmp("wend");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    uint8_t b[4096], c[4096], r[2048], want[2048];
    memset(b, 0x5a, sizeof b);
    memset(want, 0x5a, sizeof want);
    memset(c, 0xc3, sizeof c);
    struct stat st;

    /* A new file is a device of no bytes. */
    STM_ASSERT_EQ(stm_bdev_caps_of(d)->size_bytes, 0u);
    STM_ASSERT_ERR(stm_bdev_write(d, 0, b, 1), STM_EINVAL);
    STM_ASSERT_EQ(stat(g_tmp_path, &st), 0);
    STM_ASSERT_EQ((uint64_t)st.st_size, 0u);

    const uint64_t size = 64u * 1024u;
    STM_ASSERT_OK(stm_bdev_resize(d, size));
    STM_ASSERT_OK(stm_bdev_write(d, size - sizeof b, b, sizeof b));
    stm_bdev_io_stats_reset(d);
    STM_ASSERT_ERR(stm_bdev_write(d, size - sizeof r, c, sizeof c), STM_EINVAL);
    STM_ASSERT_ERR(stm_bdev_write(d, size, c, 1), STM_EINVAL);
    STM_ASSERT_ERR(stm_bdev_write(d, UINT64_MAX - 100u, c, sizeof c), STM_EINVAL);
    uint64_t writes = 1;
    stm_bdev_io_stats(d, &writes, NULL, NULL);
    STM_ASSERT_EQ(writes, 0u);

    STM_ASSERT_OK(stm_bdev_read(d, size - sizeof r, r, sizeof r));
    STM_ASSERT(memcmp(r, want, sizeof r) == 0);
    STM_ASSERT_EQ(stat(g_tmp_path, &st), 0);
    STM_ASSERT_EQ((uint64_t)st.st_size, size);
    STM_ASSERT_EQ(stm_bdev_caps_of(d)->size_bytes, size);

    /* A refused write is no I/O: an armed failure waits for the next one. */
    stm_bdev_inject_fail_after(d, 1);
    STM_ASSERT_ERR(stm_bdev_write(d, size, c, 1), STM_EINVAL);
    STM_ASSERT_EQ(stm_bdev_inject_fired_count(d), 0u);
    STM_ASSERT_ERR(stm_bdev_write(d, 0, c, 1), STM_EIO);
    STM_ASSERT_EQ(stm_bdev_inject_fired_count(d), 1u);
    stm_bdev_close(d);

    opts.read_only = true;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_ERR(stm_bdev_write(d, size, c, 1), STM_EROFS);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bdev_resize_grow_only) {
    make_tmp("resz");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1 << 20));
    STM_ASSERT_OK(stm_bdev_resize(d, 2 << 20));          /* grow: ok */
    STM_ASSERT_ERR(stm_bdev_resize(d, 1 << 20),          /* shrink: EINVAL */
                   STM_EINVAL);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A crash test proves nothing about a backend the injection never reaches. */
STM_TEST(bdev_injection_and_counters_reach_the_default_backend) {
    make_tmp("inject");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1024 * 1024));
    uint8_t b[4096] = {0};

    stm_bdev_io_stats_reset(d);
    stm_bdev_inject_fail_after(d, 2);
    STM_ASSERT_OK(stm_bdev_write(d, 0, b, sizeof b));
    STM_ASSERT_EQ(stm_bdev_inject_fired_count(d), 0u);
    STM_ASSERT_ERR(stm_bdev_fsync(d), STM_EIO);
    STM_ASSERT_EQ(stm_bdev_inject_fired_count(d), 1u);
    STM_ASSERT_OK(stm_bdev_fsync(d));

    uint64_t w = 0, wb = 0, f = 0;
    stm_bdev_io_stats(d, &w, &wb, &f);
    STM_ASSERT_EQ(w, (uint64_t)1);
    STM_ASSERT_EQ(wb, (uint64_t)sizeof b);
    STM_ASSERT_EQ(f, (uint64_t)1);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

enum { HAMMER_THREADS = 8, HAMMER_OPS = 4000, HAMMER_BYTES = 4096 };

typedef struct {
    stm_bdev *d;
    unsigned  id;
    unsigned  ops;
    stm_status err;
    unsigned  wrong;
} hammer_arg;

static void *hammer_thread(void *argp)
{
    hammer_arg *a = argp;
    uint8_t w[HAMMER_BYTES], r[HAMMER_BYTES];
    uint64_t off = (uint64_t)a->id * HAMMER_BYTES;
    for (unsigned i = 0; i < a->ops && a->err == STM_OK; i++) {
        /* Every 512-byte piece differs from the others, so a rest put in from the wrong place
         * in the buffer or the file is wrong bytes, not the same ones. */
        for (unsigned k = 0; k < HAMMER_BYTES; k++)
            w[k] = (uint8_t)(a->id * 17u + i + k + (k / 512u) * 101u);
        a->err = stm_bdev_write(a->d, off, w, sizeof w);
        if (a->err == STM_OK) a->err = stm_bdev_read(a->d, off, r, sizeof r);
        if (a->err == STM_OK && memcmp(w, r, sizeof w) != 0) a->wrong++;
        if (a->err == STM_OK && i % 256u == 0u) a->err = stm_bdev_fsync(a->d);
    }
    return NULL;
}

/* Each thread's own bytes, on the one device a filesystem shares between threads. Run as written
 * over a backend whose completions are taken by whichever thread looks, this crashes or hangs.
 * `cut` cuts every io_uring entry to 512 bytes, so a thread reaps the rest of another's op and
 * may exit as soon as it returns: the device's submitter puts every rest in, never the reaper. */
static void hammer(const char *tag, unsigned ops, bool cut)
{
    make_tmp(tag);
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1024 * 1024));
    const stm_bdev_caps *caps = stm_bdev_caps_of(d);
    bool ur = caps && caps->backend == STM_BDEV_BACKEND_IOURING;
    if (cut) (void)stm_bdev_iouring_short_for_test(d, 512, UINT_MAX);
    pthread_t th[HAMMER_THREADS];
    hammer_arg arg[HAMMER_THREADS];
    for (unsigned i = 0; i < HAMMER_THREADS; i++) {
        arg[i] = (hammer_arg){ .d = d, .id = i, .ops = ops };
        STM_ASSERT_EQ(pthread_create(&th[i], NULL, hammer_thread, &arg[i]), 0);
    }
    for (unsigned i = 0; i < HAMMER_THREADS; i++) {
        STM_ASSERT_EQ(pthread_join(th[i], NULL), 0);
        STM_ASSERT_OK(arg[i].err);
        STM_ASSERT_EQ(arg[i].wrong, 0u);
    }
    /* The control: entries were cut. */
    if (cut && ur) STM_ASSERT(stm_bdev_iouring_short_for_test(d, 0, 0) < UINT_MAX);
    uint64_t rests = 0, astray = 0;
    stm_bdev_iouring_rests_for_test(d, &rests, &astray);
    if (cut && ur) STM_ASSERT(rests > 0);
    STM_ASSERT_EQ(astray, 0u);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST(bdev_many_threads_share_a_device) {
    hammer("hammer", HAMMER_OPS, false);
}

STM_TEST(bdev_many_threads_share_a_device_every_entry_cut_short) {
    hammer("hammer_cut", HAMMER_OPS / 8, true);
}

/* Opens over io_uring, or says it cannot: a build without it has nothing to test here. */
static bool open_iouring(const char *tag, uint32_t depth, stm_bdev **d)
{
    make_tmp(tag);
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    opts.backend = STM_BDEV_BACKEND_IOURING;
    opts.queue_depth = depth;
    if (stm_bdev_open(g_tmp_path, &opts, d) != STM_OK) {
        printf("note: no io_uring backend in this build; %s did not run\n", tag);
        unlink(g_tmp_path);
        return false;
    }
    return true;
}

STM_TEST(bdev_iouring_a_failed_entry_that_can_pass_is_waited_out) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_retry", 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    uint8_t w[4096], r[4096];
    memset(w, 0x5a, sizeof w);

    stm_bdev_iouring_fail_submit_for_test(d, EAGAIN, 3);
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));
    STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);

    stm_bdev_iouring_fail_submit_for_test(d, EINTR, 3);
    STM_ASSERT_OK(stm_bdev_fsync(d));
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));
    STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);

    /* A thread's first entry allocates kernel state, and memory can come back. */
    stm_bdev_iouring_fail_submit_for_test(d, ENOMEM, 3);
    STM_ASSERT_OK(stm_bdev_write(d, 4096, w, sizeof w));
    STM_ASSERT_OK(stm_bdev_read(d, 4096, r, sizeof r));
    STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The answers an entry goes back in for. */
static const int k_goes_back[] = { ECANCELED, EFAULT, EINTR, EAGAIN };

/* An entry is the thread's that put it in, and the kernel cancels it when that thread exits
 * before it starts: a reaper puts in the rest of other threads' ops. An entry that answers so,
 * or one of the other answers that go back in, moved nothing (the knob's is a NOP), so it goes
 * back in: a read, a write and an fsync, for each answer, and each rest of a write cut to
 * 512-byte entries. Counting the answer as done leaves the bytes unmoved. */
STM_TEST(bdev_iouring_an_entry_that_moved_nothing_goes_back_in) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_cancel", 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    uint8_t w[4096], r[4096];
    for (unsigned e = 0; e < sizeof k_goes_back / sizeof k_goes_back[0]; e++) {
        int err = k_goes_back[e];
        for (unsigned k = 0; k < sizeof w; k++) w[k] = (uint8_t)(k * 7u + k / 512u + e + 1u);
        STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 3, false, 0, err), 0u);
        STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
        STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 2, false, 0, err), 0u);
        memset(r, 0, sizeof r);
        STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));
        STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);
        STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 1, false, 0, err), 0u);
        STM_ASSERT_OK(stm_bdev_fsync(d));
        STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 0, false, 0, 0), 0u);
        STM_ASSERT_EQ(stm_bdev_iouring_putbacks_for_test(d, err), 6u);
    }

    (void)stm_bdev_iouring_short_for_test(d, 512, UINT_MAX);
    (void)stm_bdev_iouring_cancel_for_test(d, UINT_MAX, true, 1, ECANCELED);
    for (unsigned k = 0; k < sizeof w; k++) w[k] = (uint8_t)(k * 13u + 1u);
    STM_ASSERT_OK(stm_bdev_write(d, 8192, w, sizeof w));
    /* Seven rests, each cancelled once. */
    STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 0, false, 0, 0), UINT_MAX - 7u);
    (void)stm_bdev_iouring_short_for_test(d, 0, 0);
    memset(r, 0, sizeof r);
    STM_ASSERT_OK(stm_bdev_read(d, 8192, r, sizeof r));
    STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* 64 entries in a row that move nothing still complete an op; the 65th fails it STM_EIO, for
 * each answer (so a persistent -EAGAIN reaches no caller as a lock conflict), once, and the
 * device takes ops after it. */
STM_TEST(bdev_iouring_64_put_backs_complete_an_op_and_the_65th_fails_it) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_cancel_cap", 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    uint8_t w[4096], r[4096];
    for (unsigned e = 0; e < sizeof k_goes_back / sizeof k_goes_back[0]; e++) {
        int err = k_goes_back[e];
        memset(w, 0x3c + (int)e, sizeof w);
        STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 64, false, 0, err), 0u);
        STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
        STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));
        STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);

        memset(w, 0x5d + (int)e, sizeof w);
        STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 65, false, 0, err), 0u);
        STM_ASSERT_ERR(stm_bdev_write(d, 4096, w, sizeof w), STM_EIO);
        STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 0, false, 0, 0), 0u);
        STM_ASSERT_OK(stm_bdev_write(d, 8192, w, sizeof w));
        STM_ASSERT_OK(stm_bdev_read(d, 8192, r, sizeof r));
        STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);
    }
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The count is of entries in a row that moved nothing: an op whose every rest is cancelled 40
 * times, 280 cancels in all, completes. */
STM_TEST(bdev_iouring_a_part_moved_starts_the_count_again) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_cancel_reset", 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    uint8_t w[4096], r[4096];
    for (unsigned k = 0; k < sizeof w; k++) w[k] = (uint8_t)(k * 5u + 3u);
    (void)stm_bdev_iouring_short_for_test(d, 512, UINT_MAX);
    (void)stm_bdev_iouring_cancel_for_test(d, UINT_MAX, true, 40, ECANCELED);
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
    STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 0, false, 0, 0), UINT_MAX - 280u);
    (void)stm_bdev_iouring_short_for_test(d, 0, 0);
    memset(r, 0, sizeof r);
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));
    STM_ASSERT_EQ(memcmp(w, r, sizeof w), 0);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

typedef struct {
    atomic_int hits;
    stm_status status;
    size_t     bytes;
} rest_seen;

static void rest_done(const stm_op_result *r)
{
    rest_seen *s = r->user;
    s->status = r->status;
    s->bytes = r->bytes;
    atomic_fetch_add(&s->hits, 1);
}

typedef struct {
    stm_bdev *d;
    int       fd;      /* >= 0: the file whose pages it drops first */
    int       n;
} reap_once;

/* One look at the ring, which returns as soon as the ring is empty; then the thread exits. */
static void *reap_once_thread(void *arg)
{
    reap_once *r = arg;
#if defined(__linux__)
    if (r->fd >= 0) (void)posix_fadvise(r->fd, 0, 0, POSIX_FADV_DONTNEED);
#endif
    r->n = stm_bdev_poll_completions(r->d, 16);
    return NULL;
}

/* Spawns one-look reapers until `done` reads true or `secs` pass. False: it did not finish. */
static bool reap_with_threads_that_exit(stm_bdev *d, int fd, bool (*done)(void *), void *arg,
                                        int secs)
{
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (!done(arg)) {
        reap_once r = { .d = d, .fd = fd, .n = 0 };
        pthread_t th;
        int pc = pthread_create(&th, NULL, reap_once_thread, &r);
        STM_ASSERT_EQ(pc, 0);
        if (pc != 0) return false;
        STM_ASSERT_EQ(pthread_join(th, NULL), 0);
        STM_ASSERT(r.n >= 0);
        if (r.n < 0) return false;
        if (r.n == 0) {
            const struct timespec t = { 0, 200000 };
            nanosleep(&t, NULL);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (t1.tv_sec - t0.tv_sec > secs) return done(arg);
    }
    return true;
}

typedef struct {
    rest_seen *s;
    unsigned   n;
} all_seen;

static bool all_hit(void *arg)
{
    all_seen *a = arg;
    for (unsigned i = 0; i < a->n; i++)
        if (atomic_load(&a->s[i].hits) == 0) return false;
    return true;
}

/* Every entry after an op's first goes in from the device's submitter, which lives as long as
 * the device: a reaper may exit with what it put in still in flight, and the kernel cancels that.
 * Four async writes cut to 512-byte entries, each rest cancelled once, reaped by threads that
 * each look once and exit: 7 rests and 7 retries an op, all the submitter's. */
STM_TEST(bdev_iouring_every_rest_and_retry_goes_in_from_its_submitter) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_submitter", 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    enum { OPS = 4 };
    static uint8_t w[OPS][4096];
    uint8_t r[4096];
    rest_seen s[OPS];
    (void)stm_bdev_iouring_short_for_test(d, 512, UINT_MAX);
    (void)stm_bdev_iouring_cancel_for_test(d, UINT_MAX, true, 1, ECANCELED);
    for (unsigned i = 0; i < OPS; i++) {
        for (unsigned k = 0; k < sizeof w[i]; k++) w[i][k] = (uint8_t)(k * 3u + i * 41u + 7u);
        s[i] = (rest_seen){ .status = STM_EINVAL };
        atomic_init(&s[i].hits, 0);
        STM_ASSERT_OK(stm_bdev_submit_write(d, (uint64_t)i * 8192u, w[i], sizeof w[i],
                                            rest_done, &s[i]));
    }
    all_seen a = { .s = s, .n = OPS };
    bool finished = reap_with_threads_that_exit(d, -1, all_hit, &a, 5);
    STM_ASSERT(finished);
    for (unsigned i = 0; i < OPS; i++) {
        STM_ASSERT_EQ(atomic_load(&s[i].hits), 1);
        STM_ASSERT_OK(s[i].status);
        STM_ASSERT_EQ(s[i].bytes, sizeof w[i]);
    }
    STM_ASSERT_EQ(stm_bdev_iouring_cancel_for_test(d, 0, false, 0, 0), UINT_MAX - 7u * OPS);
    (void)stm_bdev_iouring_short_for_test(d, 0, 0);
    uint64_t rests = 0, astray = 0;
    stm_bdev_iouring_rests_for_test(d, &rests, &astray);
    STM_ASSERT_EQ(rests, 14u * OPS);
    STM_ASSERT_EQ(astray, 0u);
    for (unsigned i = 0; i < OPS; i++) {
        memset(r, 0, sizeof r);
        STM_ASSERT_OK(stm_bdev_read(d, (uint64_t)i * 8192u, r, sizeof r));
        STM_ASSERT_EQ(memcmp(w[i], r, sizeof r), 0);
    }
    if (!finished) return;   /* an op may still be in flight: leave the device to the process's end */
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

#if defined(__linux__)
typedef struct {
    stm_bdev  *d;
    uint8_t   *buf;
    size_t     len;
    stm_status submit;
    atomic_bool done;
    stm_status status;
} cold_read;

static void cold_read_cb(const stm_op_result *res)
{
    cold_read *c = res->user;
    c->status = res->status;
    atomic_store(&c->done, true);
}

static void *cold_read_submitter(void *arg)
{
    cold_read *c = arg;
    c->submit = stm_bdev_submit_read(c->d, 0, c->buf, c->len, cold_read_cb, c);
    return NULL;
}

/* The real path, Linux and a disk only: a read of a file out of the page cache waits for its
 * pages, and the kernel runs that wait's retry as the thread that put the read in. Once that
 * thread has exited, the kernel fails it (-EFAULT): it moved nothing and goes back in. The note
 * says how many reads met it; on an SD card most do. */
STM_TEST(bdev_iouring_a_cold_read_whose_thread_exits_completes) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_cold", 0, &d)) return;
    struct statfs sf;
    if (statfs(g_tmp_path, &sf) == 0 && sf.f_type == TMPFS_MAGIC) {
        printf("note: %s is on tmpfs, which holds every page; the cold read did not run\n",
               g_tmp_path);
        stm_bdev_close(d);
        unlink(g_tmp_path);
        return;
    }
    enum { COLD_LEN = 256 * 1024 };
    STM_ASSERT_OK(stm_bdev_resize(d, COLD_LEN));
    uint8_t *w = malloc(COLD_LEN), *r = malloc(COLD_LEN);
    STM_ASSERT(w && r);
    if (!w || !r) { free(w); free(r); stm_bdev_close(d); return; }
    for (unsigned k = 0; k < COLD_LEN; k++) w[k] = (uint8_t)(k * 11u + k / 4096u);
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, COLD_LEN));
    STM_ASSERT_OK(stm_bdev_fsync(d));
    int fd = open(g_tmp_path, O_RDONLY);
    STM_ASSERT(fd >= 0);
    bool stuck = false;
    for (unsigned round = 0; round < 16u && fd >= 0 && !stuck; round++) {
        STM_ASSERT_EQ(posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED), 0);
        memset(r, 0, COLD_LEN);
        cold_read c = { .d = d, .buf = r, .len = COLD_LEN };
        atomic_init(&c.done, false);
        pthread_t th;
        int pc = pthread_create(&th, NULL, cold_read_submitter, &c);
        STM_ASSERT_EQ(pc, 0);
        if (pc != 0) break;
        STM_ASSERT_EQ(pthread_join(th, NULL), 0);
        STM_ASSERT_OK(c.submit);
        if (c.submit != STM_OK) break;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        while (!atomic_load(&c.done)) {
            int n = stm_bdev_wait_completion(d, 4);
            STM_ASSERT(n >= 0);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            if (n < 0 || t1.tv_sec - t0.tv_sec > 20) { stuck = true; break; }
        }
        /* A read lost in flight would leave the device's close to drop it under us. */
        STM_ASSERT_FALSE(stuck);
        if (stuck) break;
        STM_ASSERT_OK(c.status);
        STM_ASSERT_EQ(memcmp(w, r, COLD_LEN), 0);
    }
    if (fd >= 0) close(fd);
    /* Whether a read met its gone thread's retry here depends on the host: a page wake after the
     * thread is gone. Zero says only that this run did not see the path. */
    uint64_t met = stm_bdev_iouring_putbacks_for_test(d, EFAULT);
    printf("note: %llu of 16 cold reads met their exited thread's retry (-EFAULT) here%s\n",
           (unsigned long long)met, met == 0 ? "; the path was not witnessed" : "");
    if (stuck) return;   /* the kernel may still write r: leave both to the process's end */
    free(w);
    free(r);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* The thread named `name` in this process, one only, or 0. */
static pid_t only_thread_named(const char *name)
{
    DIR *dir = opendir("/proc/self/task");
    if (!dir) return 0;
    pid_t found = 0;
    unsigned n = 0;
    struct dirent *e;
    while ((e = readdir(dir)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char path[sizeof "/proc/self/task//comm" + sizeof e->d_name], comm[32] = { 0 };
        snprintf(path, sizeof path, "/proc/self/task/%s/comm", e->d_name);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        if (fgets(comm, sizeof comm, f)) comm[strcspn(comm, "\n")] = '\0';
        fclose(f);
        if (strcmp(comm, name) == 0) { found = (pid_t)atoi(e->d_name); n++; }
    }
    closedir(dir);
    return n == 1 ? found : 0;
}

/* The submitter takes none of the program's signals, which a thread the program never made would
 * otherwise take from it, but the faults a bug in it raises reach it, so a crash handler runs. */
STM_TEST(bdev_iouring_the_submitter_takes_only_its_own_faults) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_sigmask", 0, &d)) return;
    pid_t tid = only_thread_named("stm-uring-sub");
    STM_ASSERT(tid > 0);
    /* The C library starts a thread with every signal blocked and gives it its mask once it runs,
     * so the first readings may be that: again until a fault would reach it, for 10 s at most. */
    unsigned long long blk = 0;
    bool read_it = false;
    char path[64], line[128];
    snprintf(path, sizeof path, "/proc/self/task/%d/status", (int)tid);
    for (unsigned n = 0; tid > 0 && n < 1000u; n++) {
        read_it = false;
        FILE *f = fopen(path, "r");
        while (f && fgets(line, sizeof line, f))
            if (sscanf(line, "SigBlk: %llx", &blk) == 1) { read_it = true; break; }
        if (f) fclose(f);
        if (!read_it || !((blk >> (SIGSEGV - 1)) & 1u)) break;
        nanosleep(&(struct timespec){ .tv_nsec = 10000000 }, NULL);
    }
    STM_ASSERT(read_it);
    static const int blocked[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE, SIGALRM, SIGUSR1,
                                   SIGUSR2, SIGCHLD, SIGWINCH };
    static const int reach[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS };
    for (size_t i = 0; i < sizeof blocked / sizeof blocked[0]; i++)
        STM_ASSERT((blk >> (blocked[i] - 1)) & 1u);
    for (size_t i = 0; i < sizeof reach / sizeof reach[0]; i++)
        STM_ASSERT_FALSE((blk >> (reach[i] - 1)) & 1u);
    stm_bdev_close(d);
    /* The close joins it. */
    STM_ASSERT_EQ(only_thread_named("stm-uring-sub"), 0);
    unlink(g_tmp_path);
}

/* A child after fork() shares its parent's ring but not the submitter, and what it put in or
 * reaped would take the parent's completions. Every op that would touch the ring answers STM_EIO
 * there, its close returns, and the parent's device goes on: nothing the child asked for landed. */
STM_TEST(bdev_iouring_a_forked_child_cannot_use_its_parents_device) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_fork", 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    uint8_t w[4096], r[4096], zero[4096];
    memset(w, 0x6b, sizeof w);
    memset(zero, 0, sizeof zero);
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
    /* Were an entry to go in from the child, its rest would wait for a submitter it has not. */
    (void)stm_bdev_iouring_short_for_test(d, 512, UINT_MAX);
    fflush(NULL);
    /* As a thread of the parent's in a flush would: the child's copy stays held. */
    STM_ASSERT_EQ(pthread_mutex_lock(&d->flush_lock), 0);
    pid_t pid = fork();
    if (pid != 0) STM_ASSERT_EQ(pthread_mutex_unlock(&d->flush_lock), 0);
    STM_ASSERT(pid >= 0);
    if (pid == 0) {
        alarm(30);
        int code = 0;
        uint8_t b[4096];
        void *bufs[1] = { b };
        memset(b, 0x2c, sizeof b);
        if (stm_bdev_write(d, 4096, b, sizeof b) != STM_EIO) code |= 1;
        if (stm_bdev_read(d, 0, b, sizeof b) != STM_EIO) code |= 2;
        if (stm_bdev_fsync(d) != STM_EIO) code |= 4;
        rest_seen s = { .status = STM_EINVAL };
        atomic_init(&s.hits, 0);
        if (stm_bdev_submit_write(d, 8192, b, sizeof b, rest_done, &s) != STM_EIO) code |= 8;
        if (stm_bdev_poll_completions(d, 4) >= 0) code |= 16;
        if (stm_bdev_wait_completion(d, 4) >= 0) code |= 32;
        if (stm_bdev_register_buffers(d, bufs, 1, sizeof b) != STM_EIO) code |= 64;
        stm_bdev_barrier_defer_begin(d);
        if (stm_bdev_barrier_defer_end(d) != STM_EIO) code |= 128;
        stm_bdev_settle(d);
        stm_bdev_flush_loss_known(d);
        stm_bdev_close(d);
        _exit(code);
    }
    /* The child's ops answer at once. One still running after 3 s says where it is (its syscall,
     * its kernel wait, its state) before its alarm ends it. */
    int st = 0;
    pid_t got = 0;
    for (int ms = 0; (got = waitpid(pid, &st, WNOHANG)) == 0; ms += 10) {
        if (ms == 3000) {
            static const char *const what[] = { "syscall", "wchan", "stat" };
            for (size_t i = 0; i < sizeof what / sizeof what[0]; i++) {
                char path[64], buf[256] = { 0 };
                snprintf(path, sizeof path, "/proc/%d/%s", (int)pid, what[i]);
                FILE *f = fopen(path, "r");
                if (f) { if (!fgets(buf, sizeof buf, f)) buf[0] = '\0'; fclose(f); }
                buf[strcspn(buf, "\n")] = '\0';
                printf("note: the forked child is still running after 3 s: %s %s\n", what[i], buf);
            }
        }
        const struct timespec t = { 0, 10000000 };
        nanosleep(&t, NULL);
    }
    STM_ASSERT_EQ(got, pid);
    if (WIFSIGNALED(st)) printf("note: the forked child was killed by signal %d\n", WTERMSIG(st));
    STM_ASSERT(WIFEXITED(st));
    STM_ASSERT_EQ(WIFEXITED(st) ? WEXITSTATUS(st) : -1, 0);
    /* A child that did put an entry in moved the shared ring's tail under this device, whose next
     * entry would then look taken and never complete: leave it. */
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return;
    STM_ASSERT_OK(stm_bdev_write(d, 12288, w, sizeof w));
    (void)stm_bdev_iouring_short_for_test(d, 0, 0);
    memset(r, 0xff, sizeof r);
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));
    STM_ASSERT_EQ(memcmp(w, r, sizeof r), 0);
    STM_ASSERT_OK(stm_bdev_read(d, 4096, r, sizeof r));
    STM_ASSERT_EQ(memcmp(zero, r, sizeof r), 0);
    STM_ASSERT_OK(stm_bdev_read(d, 8192, r, sizeof r));
    STM_ASSERT_EQ(memcmp(zero, r, sizeof r), 0);
    STM_ASSERT_OK(stm_bdev_read(d, 12288, r, sizeof r));
    STM_ASSERT_EQ(memcmp(w, r, sizeof r), 0);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

static bool one_hit(void *arg)
{
    return atomic_load(&((rest_seen *)arg)->hits) != 0;
}

/* The real path, Linux and a disk only: a read of a file out of the page cache, cut into 16 KiB
 * entries, its first put in by this thread, which lives. Every look at the ring is a thread's
 * that drops the file's pages, looks once and exits. Each rest waits for its pages, and the
 * kernel runs that wait's retry as the thread that put the rest in: were that the reaper, gone by
 * then, the rest would answer -EFAULT, go back in from the next reaper, and again. From the
 * submitter, no entry meets a gone owner. */
STM_TEST(bdev_iouring_a_cold_read_reaped_by_threads_that_exit_meets_no_gone_owner) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_cold_rests", 0, &d)) return;
    struct statfs sf;
    if (statfs(g_tmp_path, &sf) == 0 && sf.f_type == TMPFS_MAGIC) {
        printf("note: %s is on tmpfs, which holds every page; the cold rests did not run\n",
               g_tmp_path);
        stm_bdev_close(d);
        unlink(g_tmp_path);
        return;
    }
    enum { COLD_LEN = 256 * 1024, ENTRY = 16 * 1024, ROUNDS = 4 };
    STM_ASSERT_OK(stm_bdev_resize(d, COLD_LEN));
    uint8_t *w = malloc(COLD_LEN), *r = malloc(COLD_LEN);
    STM_ASSERT(w && r);
    if (!w || !r) { free(w); free(r); stm_bdev_close(d); return; }
    for (unsigned k = 0; k < COLD_LEN; k++) w[k] = (uint8_t)(k * 13u + k / 4096u);
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, COLD_LEN));
    STM_ASSERT_OK(stm_bdev_fsync(d));
    int fd = open(g_tmp_path, O_RDONLY);
    STM_ASSERT(fd >= 0);
    bool stuck = false;
    for (unsigned round = 0; round < ROUNDS && fd >= 0 && !stuck; round++) {
        STM_ASSERT_EQ(posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED), 0);
        memset(r, 0, COLD_LEN);
        (void)stm_bdev_iouring_short_for_test(d, ENTRY, UINT_MAX);
        rest_seen s = { .status = STM_EINVAL };
        atomic_init(&s.hits, 0);
        STM_ASSERT_OK(stm_bdev_submit_read(d, 0, r, COLD_LEN, rest_done, &s));
        stuck = !reap_with_threads_that_exit(d, fd, one_hit, &s, 20);
        (void)stm_bdev_iouring_short_for_test(d, 0, 0);
        /* A read lost in flight would leave the device's close to drop it under us. */
        STM_ASSERT_FALSE(stuck);
        if (stuck) break;
        STM_ASSERT_EQ(atomic_load(&s.hits), 1);
        STM_ASSERT_OK(s.status);
        STM_ASSERT_EQ(s.bytes, (size_t)COLD_LEN);
        STM_ASSERT_EQ(memcmp(w, r, COLD_LEN), 0);
    }
    if (fd >= 0) close(fd);
    uint64_t rests = 0, astray = 0;
    stm_bdev_iouring_rests_for_test(d, &rests, &astray);
    STM_ASSERT(rests >= (uint64_t)ROUNDS * (COLD_LEN / ENTRY - 1));
    STM_ASSERT_EQ(astray, 0u);
    STM_ASSERT_EQ(stm_bdev_iouring_putbacks_for_test(d, EFAULT), 0u);
    STM_ASSERT_EQ(stm_bdev_iouring_putbacks_for_test(d, ECANCELED), 0u);
    printf("note: %llu rests and retries of %u cold reads, %llu of them put in by a thread not the "
           "submitter\n", (unsigned long long)rests, (unsigned)ROUNDS, (unsigned long long)astray);
    if (stuck) return;   /* the kernel may still write r: leave both to the process's end */
    free(w);
    free(r);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}
#endif

/* The op stays queued after a failed entry and nothing can take it back, so if it is reported
 * failed, it must be the case that it never runs, whatever the device is asked to do next. */
STM_TEST(bdev_iouring_an_op_reported_failed_never_runs) {
    stm_bdev *d = NULL;
    if (!open_iouring("uring_dead", 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    uint8_t before[4096], after[4096], other[4096];
    memset(before, 0x11, sizeof before);
    memset(after, 0x77, sizeof after);
    memset(other, 0x33, sizeof other);
    STM_ASSERT_OK(stm_bdev_write(d, 8192, before, sizeof before));

    stm_bdev_iouring_fail_submit_for_test(d, EBADF, 1);
    STM_ASSERT_ERR(stm_bdev_write(d, 8192, after, sizeof after), STM_EIO);

    /* Asked again, the device must not start what it said had failed. */
    STM_ASSERT_ERR(stm_bdev_write(d, 16384, other, sizeof other), STM_EIO);
    STM_ASSERT_ERR(stm_bdev_fsync(d), STM_EIO);
    stm_bdev_close(d);

    int fd = open(g_tmp_path, O_RDONLY);
    STM_ASSERT(fd >= 0);
    uint8_t got[4096];
    STM_ASSERT_EQ(pread(fd, got, sizeof got, 8192), (ssize_t)sizeof got);
    STM_ASSERT_EQ(memcmp(got, before, sizeof got), 0);
    close(fd);
    unlink(g_tmp_path);
}

static void count_done(const stm_op_result *r)
{
    atomic_fetch_add((atomic_int *)r->user, 1);
}

/* An async write of `after` at 8192 over `before`, its first entry cut to 512 bytes; then
 * `kill` ends the ring before anything is reaped, and the op is waited for. It must
 * complete once, failed, and its rest must never run: the file holds 512 bytes of `after`
 * and then `before`, and the device answers STM_EIO from then on. */
static void rest_cannot_go_in(const char *tag, void (*kill)(stm_bdev *d))
{
    stm_bdev *d = NULL;
    if (!open_iouring(tag, 0, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    uint8_t before[4096], after[4096], other[4096];
    memset(before, 0x11, sizeof before);
    memset(after, 0x77, sizeof after);
    memset(other, 0x33, sizeof other);
    STM_ASSERT_OK(stm_bdev_write(d, 8192, before, sizeof before));

    (void)stm_bdev_iouring_short_for_test(d, 512, 1);
    rest_seen s = { 0 };
    atomic_init(&s.hits, 0);
    STM_ASSERT_OK(stm_bdev_submit_write(d, 8192, after, sizeof after, rest_done, &s));
    kill(d);
    /* Polled, not waited: an op left in flight fails the count below instead of hanging. */
    for (int ms = 0; atomic_load(&s.hits) == 0 && ms < 5000; ms++) {
        int n = stm_bdev_poll_completions(d, 4);
        STM_ASSERT(n >= 0);
        if (n == 0) {
            const struct timespec t = { 0, 1000000 };
            nanosleep(&t, NULL);
        }
    }
    STM_ASSERT_EQ(atomic_load(&s.hits), 1);
    STM_ASSERT_EQ(s.status, STM_EIO);
    STM_ASSERT_EQ(s.bytes, (size_t)0);
    STM_ASSERT_EQ(stm_bdev_poll_completions(d, 4), 0);
    STM_ASSERT_EQ(atomic_load(&s.hits), 1);

    STM_ASSERT_ERR(stm_bdev_write(d, 16384, other, sizeof other), STM_EIO);
    STM_ASSERT_ERR(stm_bdev_fsync(d), STM_EIO);
    stm_bdev_close(d);

    int fd = open(g_tmp_path, O_RDONLY);
    STM_ASSERT(fd >= 0);
    uint8_t got[4096];
    STM_ASSERT_EQ(pread(fd, got, sizeof got, 8192), (ssize_t)sizeof got);
    STM_ASSERT_EQ(memcmp(got, after, 512), 0);
    STM_ASSERT_EQ(memcmp(got + 512, before + 512, sizeof got - 512), 0);
    close(fd);
    unlink(g_tmp_path);
}

/* The next submit fails, which is the reaper's of the rest. */
static void kill_at_the_rest(stm_bdev *d)
{
    stm_bdev_iouring_fail_submit_for_test(d, EBADF, 1);
}

/* A sync write whose entry fails ends the ring before the cut op is reaped. */
static void kill_before_the_reap(stm_bdev *d)
{
    uint8_t b[4096];
    memset(b, 0x55, sizeof b);
    stm_bdev_iouring_fail_submit_for_test(d, EBADF, 1);
    STM_ASSERT_ERR(stm_bdev_write(d, 24576, b, sizeof b), STM_EIO);
}

STM_TEST(bdev_iouring_an_op_cut_short_whose_rest_is_refused_fails_once) {
    rest_cannot_go_in("uring_rest_refused", kill_at_the_rest);
}

STM_TEST(bdev_iouring_an_op_cut_short_on_an_ended_ring_fails_once) {
    rest_cannot_go_in("uring_rest_dead", kill_before_the_reap);
}

/* Elsewhere STM_EAGAIN means a lock conflict; a read of a busy device must not answer it. */
STM_TEST(bdev_iouring_a_full_table_does_not_reach_a_sync_caller) {
    enum { DEPTH = 4 };
    stm_bdev *d = NULL;
    if (!open_iouring("uring_full", DEPTH, &d)) return;
    STM_ASSERT_OK(stm_bdev_resize(d, 64 * 1024));
    static uint8_t b[DEPTH][4096];
    atomic_int done;
    atomic_init(&done, 0);
    for (unsigned i = 0; i < DEPTH; i++) {
        STM_ASSERT_OK(stm_bdev_submit_write(d, (uint64_t)i * 4096, b[i], 4096, count_done, &done));
    }
    /* The control: the table really is full. */
    STM_ASSERT_ERR(stm_bdev_submit_fsync(d, count_done, &done), STM_EAGAIN);

    uint8_t r[4096];
    STM_ASSERT_OK(stm_bdev_read(d, 0, r, sizeof r));
    STM_ASSERT(atomic_load(&done) > 0);
    while (atomic_load(&done) < DEPTH) {
        STM_ASSERT(stm_bdev_wait_completion(d, DEPTH) >= 0);
    }
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A device opened through a descriptor the caller claimed is the file that descriptor
 * has open: another file put at the name since is neither written nor made longer, and
 * the caller's descriptor is still its own, with its claim. */
STM_TEST(bdev_claimed_descriptor_is_the_device_wherever_the_name_leads) {
    make_tmp("claimed");
    char moved[300];
    snprintf(moved, sizeof moved, "%s.moved", g_tmp_path);
    unlink(moved);
    int claim = -1, hold = -1;
    STM_ASSERT_OK(stm_bdev_claim_image(g_tmp_path, true, &claim, &hold));
    STM_ASSERT_EQ(hold, -1);
    STM_ASSERT(claim >= 0);
    STM_ASSERT_EQ(rename(g_tmp_path, moved), 0);
    int fd = open(g_tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    STM_ASSERT(fd >= 0);
    close(fd);

    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    opts.claimed_fd = &claim;
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1024 * 1024));
    uint8_t w[4096], r[4096];
    memset(w, 0xA5, sizeof w);
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
    STM_ASSERT_OK(stm_bdev_fsync(d));
    stm_bdev_close(d);

    struct stat at_name, was_claimed;
    STM_ASSERT_EQ(stat(g_tmp_path, &at_name), 0);
    STM_ASSERT_EQ(stat(moved, &was_claimed), 0);
    STM_ASSERT_EQ((uint64_t)at_name.st_size, (uint64_t)0);
    STM_ASSERT_EQ((uint64_t)was_claimed.st_size, (uint64_t)(1024 * 1024));
    STM_ASSERT_EQ(pread(claim, r, sizeof r, 0), (ssize_t)sizeof r);
    STM_ASSERT_MEM_EQ(w, r, sizeof w);
    int second = -1, second_hold = -1;
    STM_ASSERT_ERR(stm_bdev_claim_image(moved, false, &second, &second_hold), STM_EBUSY);
    STM_ASSERT_EQ(second, -1);
    STM_ASSERT_EQ(second_hold, -1);
    close(claim);
    unlink(g_tmp_path);
    unlink(moved);
}

/* What a claimed descriptor cannot carry: a device to be written, where it was opened
 * for reading alone; direct I/O, the open being the caller's. A negative one stands for
 * none, and the name is opened. */
STM_TEST(bdev_claimed_descriptor_refusals) {
    make_tmp("claimed_ro");
    int fd = open(g_tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    STM_ASSERT(fd >= 0);
    close(fd);
    int ro = open(g_tmp_path, O_RDONLY);
    STM_ASSERT(ro >= 0);
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    opts.claimed_fd = &ro;
    stm_bdev *d = NULL;
    STM_ASSERT_ERR(stm_bdev_open(g_tmp_path, &opts, &d), STM_EACCES);
    opts.read_only = true;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    stm_bdev_close(d);
    opts.direct = true;
    STM_ASSERT_ERR(stm_bdev_open(g_tmp_path, &opts, &d), STM_EINVAL);
    close(ro);

    int none = -1;
    opts = stm_bdev_open_opts_default();
    opts.claimed_fd = &none;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    uint8_t w[4096];
    memset(w, 0x5A, sizeof w);
    STM_ASSERT_OK(stm_bdev_resize(d, 1024 * 1024));
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

static void count_drops(void *ctx, bool is_write, uint64_t offset, size_t len)
{
    if (!is_write && offset == 0 && len == 0) (*(unsigned *)ctx)++;
}

static stm_status barrier(stm_bdev *d, bool flush_in_it)
{
    stm_bdev_barrier_defer_begin(d);
    if (flush_in_it) STM_ASSERT_OK(stm_bdev_fsync(d));
    return stm_bdev_barrier_defer_end(d);
}

static void lost_test_done(const stm_op_result *res)
{
    if (res->status == STM_OK) (*(unsigned *)res->user)++;
}

static stm_status (*g_mid_write)(stm_bdev *, uint64_t, const void *, size_t);

static stm_status write_with_the_loss_known(stm_bdev *d, uint64_t offset,
                                            const void *buf, size_t len)
{
    stm_bdev_flush_loss_known(d);
    return g_mid_write(d, offset, buf, len);
}

static stm_status write_beside_a_settle(stm_bdev *d, uint64_t offset,
                                        const void *buf, size_t len)
{
    stm_bdev_settle(d);
    return g_mid_write(d, offset, buf, len);
}

/* One write through `d` with `write` in place of its backend's. */
static void write_through(stm_bdev *d, bool vouched,
                          stm_status (*write)(stm_bdev *, uint64_t, const void *, size_t))
{
    const struct stm_bdev_ops *ops = d->ops;
    struct stm_bdev_ops mid = *ops;
    const uint8_t byte = 1;
    mid.write = write;
    g_mid_write = ops->write;
    d->ops = &mid;
    STM_ASSERT_OK(vouched ? stm_bdev_write_vouched(d, 0, &byte, sizeof byte)
                          : stm_bdev_write(d, 0, &byte, sizeof byte));
    d->ops = ops;
}

/* One settle through `d` with `fsync` in place of its backend's, and beside it a
 * thread of `beside`, if any, which has ended when the backend's own is back:
 * its answer. */
static stm_status (*g_mid_fsync)(stm_bdev *);
static atomic_uint g_mid_calls, g_mid_met;
static void *settle_through(stm_bdev *d, stm_status (*fsync_)(stm_bdev *),
                            void *(*beside)(void *))
{
    const struct stm_bdev_ops *ops = d->ops;
    struct stm_bdev_ops mid = *ops;
    mid.fsync = fsync_;
    g_mid_fsync = ops->fsync;
    atomic_store(&g_mid_calls, 0u);
    atomic_store(&g_mid_met, 0u);
    d->ops = &mid;
    pthread_t t;
    void *said = NULL;
    if (beside) STM_ASSERT_EQ(pthread_create(&t, NULL, beside, d), 0);
    stm_bdev_settle(d);
    if (beside) STM_ASSERT_EQ(pthread_join(t, &said), 0);
    d->ops = ops;
    return said;
}

static stm_status fsync_with_a_write_in_it(stm_bdev *d)
{
    const uint8_t byte = 1;
    STM_ASSERT_OK(stm_bdev_write(d, 0, &byte, sizeof byte));
    return g_mid_fsync(d);
}

/* The first flush is told of a lost write, and is some time over telling it: until
 * the barrier beside it has answered, or 300 ms. */
static stm_status fsync_slow_to_tell(stm_bdev *d)
{
    if (atomic_fetch_add(&g_mid_calls, 1u) != 0u) return g_mid_fsync(d);
    atomic_store(&g_mid_met, 1u);
    for (int ms = 0; ms < 300 && atomic_load(&g_mid_met) != 2u; ms++)
        nanosleep(&(struct timespec){ 0, 1000 * 1000 }, NULL);
    return STM_EIO;
}

static void *barrier_beside(void *arg)
{
    stm_bdev *d = arg;
    static stm_status s;
    while (atomic_load(&g_mid_met) == 0u) nanosleep(&(struct timespec){ 0, 100 * 1000 }, NULL);
    s = stm_bdev_barrier_defer_end(d);
    atomic_store(&g_mid_met, 2u);
    return &s;
}

/* A flush and the account of it are one step: a barrier that ends while another
 * thread's flush has been told of a lost write, and has not said so, waits for it
 * and fails. Its own flush passes, for the system tells of that write once. */
STM_TEST(bdev_a_barrier_waits_for_a_flush_that_was_told) {
    make_tmp("told");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1u << 20));
    stm_bdev_barrier_defer_begin(d);
    const uint8_t byte = 1;
    STM_ASSERT_OK(stm_bdev_write_vouched(d, 0, &byte, sizeof byte));
    STM_ASSERT_OK(stm_bdev_fsync(d));
    const stm_status *said = settle_through(d, fsync_slow_to_tell, barrier_beside);
    STM_ASSERT_ERR(*said, STM_EIO);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* Linux says once that a write was lost, to the flush that comes first, and
 * marks its pages clean: they read as written. So a flush that failed has the
 * cache dropped, and fails the next barrier, which could not know of it, if a
 * write was in flight that nobody vouched for. */
STM_TEST(bdev_a_flush_that_failed_is_not_forgotten) {
    make_tmp("lost");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1u << 20));
    unsigned drops = 0;
    stm_bdev_io_observer ob = { .fn = count_drops, .ctx = &drops };
    stm_bdev_set_io_observer_for_test(d, &ob);

    STM_ASSERT_OK(stm_bdev_fsync(d));
    STM_ASSERT_OK(stm_bdev_fdatasync(d));
    STM_ASSERT_OK(barrier(d, true));
    STM_ASSERT_OK(barrier(d, false));
    STM_ASSERT_EQ(drops, 0u);

    /* Each kind of flush, a barrier's own too: every barrier after it fails,
     * with a flush of its own or without, though that flush does not, until
     * the caller answers for the loss. */
    uint8_t byte = 1;
    for (int kind = 0; kind < 6; kind++) {
        STM_ASSERT_OK(stm_bdev_write(d, 0, &byte, sizeof byte));
        stm_bdev_inject_fail_after(d, 1);
        STM_ASSERT_ERR(kind >= 4 ? barrier(d, true)
                       : kind & 1 ? stm_bdev_fdatasync(d) : stm_bdev_fsync(d),
                       STM_EIO);
        STM_ASSERT_EQ(drops, (unsigned)kind + 1u);
        STM_ASSERT_OK(stm_bdev_fsync(d));
        STM_ASSERT_ERR(barrier(d, (kind & 2) != 0), STM_EIO);
        STM_ASSERT_ERR(barrier(d, true), STM_EIO);
        /* A window given up answers for nothing. */
        stm_bdev_barrier_defer_begin(d);
        stm_bdev_barrier_defer_cancel(d);
        STM_ASSERT_ERR(barrier(d, true), STM_EIO);
        stm_bdev_flush_loss_known(d);
        STM_ASSERT_OK(barrier(d, true));
        STM_ASSERT_OK(barrier(d, false));
        STM_ASSERT_EQ(drops, (unsigned)kind + 1u);
    }
    STM_ASSERT_EQ(stm_bdev_flush_losses(d), 6u);
    /* Vouched writes alone in flight, one nobody vouched for beside them, one
     * that a flush passed over first, one made asynchronously, which no flush
     * is known to have waited for. */
    enum { ALONE, BESIDE, FLUSHED, ASYNC, ASYNC_FLUSHED, LEGS };
    for (int leg = 0; leg < LEGS; leg++) {
        const uint64_t was = stm_bdev_flush_losses(d);
        const unsigned dropped = drops;
        uint8_t w[4096] = { 7 };
        unsigned done = 0;
        if (leg >= ASYNC) {
            STM_ASSERT_OK(stm_bdev_submit_write(d, 0, w, sizeof w, lost_test_done, &done));
            while (done == 0) STM_ASSERT(stm_bdev_wait_completion(d, 1) >= 0);
        } else if (leg != ALONE) {
            STM_ASSERT_OK(stm_bdev_write(d, 0, &byte, sizeof byte));
        }
        if (leg == FLUSHED || leg == ASYNC_FLUSHED) STM_ASSERT_OK(stm_bdev_fsync(d));
        STM_ASSERT_OK(stm_bdev_write_vouched(d, 4096, w, sizeof w));
        stm_bdev_inject_fail_after(d, 1);
        STM_ASSERT_ERR(stm_bdev_fsync(d), STM_EIO);
        const bool kept = leg == BESIDE || leg >= ASYNC;
        STM_ASSERT_EQ(stm_bdev_flush_losses(d) - was, kept ? 1u : 0u);
        STM_ASSERT_EQ(drops, dropped + 1u);
        STM_ASSERT_EQ(barrier(d, true) == STM_OK, !kept);
        /* What was in flight is answered for: it is no loss of the next one's. */
        if (kept) STM_ASSERT_OK(stm_bdev_write(d, 0, &byte, sizeof byte));
        stm_bdev_flush_loss_known(d);
        STM_ASSERT_OK(stm_bdev_write_vouched(d, 4096, w, sizeof w));
        stm_bdev_inject_fail_after(d, 1);
        STM_ASSERT_ERR(stm_bdev_fsync(d), STM_EIO);
        STM_ASSERT_EQ(stm_bdev_flush_losses(d) - was, kept ? 1u : 0u);
        STM_ASSERT_OK(barrier(d, true));
    }
    STM_ASSERT_EQ(stm_bdev_flush_losses(NULL), 0u);
    /* A write still being made as the loss is taken as known is no part of it:
     * the flush that fails after it is one more. */
    {
        const uint64_t was = stm_bdev_flush_losses(d);
        write_through(d, false, write_with_the_loss_known);
        stm_bdev_inject_fail_after(d, 1);
        STM_ASSERT_ERR(stm_bdev_fsync(d), STM_EIO);
        STM_ASSERT_EQ(stm_bdev_flush_losses(d) - was, 1u);
        STM_ASSERT_ERR(barrier(d, true), STM_EIO);
        stm_bdev_flush_loss_known(d);
    }
    /* A settle in a commit's window, another thread's, is told in the barrier's
     * stead of the window's writes, vouched for or not; the window after it owes
     * nothing. */
    for (int vouched = 0; vouched < 2; vouched++) {
        const uint64_t was = stm_bdev_flush_fails(d);
        stm_bdev_barrier_defer_begin(d);
        STM_ASSERT_OK(vouched ? stm_bdev_write_vouched(d, 0, &byte, sizeof byte)
                              : stm_bdev_write(d, 0, &byte, sizeof byte));
        STM_ASSERT_OK(stm_bdev_fsync(d));
        stm_bdev_inject_fail_after(d, 1);
        stm_bdev_settle(d);
        STM_ASSERT_EQ(stm_bdev_flush_fails(d) - was, 1u);
        STM_ASSERT_ERR(stm_bdev_barrier_defer_end(d), STM_EIO);
        STM_ASSERT_OK(barrier(d, true));
    }
    STM_ASSERT_EQ(stm_bdev_flush_fails(NULL), 0u);
    /* Or the device is settled, as an open does. */
    STM_ASSERT_OK(stm_bdev_write(d, 0, &byte, sizeof byte));
    stm_bdev_inject_fail_after(d, 1);
    STM_ASSERT_ERR(barrier(d, true), STM_EIO);
    stm_bdev_settle(d);
    STM_ASSERT_OK(barrier(d, true));
    stm_bdev_flush_loss_known(NULL);

    stm_bdev_set_io_observer_for_test(d, NULL);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

/* A flush and then a drop, once until something is written through the handle;
 * a second flush when the first fails; no later barrier fails for it. */
STM_TEST(bdev_settle_flushes_and_drops_once) {
    make_tmp("settle");
    stm_bdev_open_opts opts = stm_bdev_open_opts_default();
    stm_bdev *d = NULL;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    STM_ASSERT_OK(stm_bdev_resize(d, 1u << 20));
    unsigned drops = 0;
    stm_bdev_io_observer ob = { .fn = count_drops, .ctx = &drops };
    stm_bdev_set_io_observer_for_test(d, &ob);
    uint8_t w[4096];
    memset(w, 0x5A, sizeof w);
    uint64_t f0 = 0, f = 0;
    for (unsigned go = 0; go < 5u; go++) {
        if (go == 1) STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
        if (go == 2) STM_ASSERT_OK(stm_bdev_resize(d, 1u << 21));
        if (go == 3) {                  /* asked for is enough: not every OS can */
            const stm_status ds = stm_bdev_discard(d, 0, sizeof w);
            STM_ASSERT(ds == STM_OK || ds == STM_ENOTSUPPORTED);
        }
        if (go == 4) {
            unsigned done = 0;
            STM_ASSERT_OK(stm_bdev_submit_write(d, 0, w, sizeof w, lost_test_done, &done));
            while (done == 0) STM_ASSERT(stm_bdev_wait_completion(d, 1) >= 0);
        }
        stm_bdev_io_stats(d, NULL, NULL, &f0);
        stm_bdev_settle(d);
        stm_bdev_settle(d);
        stm_bdev_io_stats(d, NULL, NULL, &f);
        STM_ASSERT_EQ(f - f0, 1u);
        STM_ASSERT_EQ(drops, go + 1u);
    }
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
    drops = 0;
    stm_bdev_inject_fail_after(d, 1);
    stm_bdev_io_stats(d, NULL, NULL, &f0);
    stm_bdev_settle(d);
    stm_bdev_io_stats(d, NULL, NULL, &f);
    STM_ASSERT_EQ(f - f0, 1u);                   /* the one that did not fail */
    STM_ASSERT_EQ(drops, 2u);
    STM_ASSERT_OK(barrier(d, true));
    /* A write being made as it settles, vouched for or not, may have missed its
     * flush: the next one asks anew. */
    for (int vouched = 0; vouched < 2; vouched++) {
        STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
        stm_bdev_io_stats(d, NULL, NULL, &f0);
        write_through(d, vouched != 0, write_beside_a_settle);
        stm_bdev_settle(d);
        stm_bdev_settle(d);
        stm_bdev_io_stats(d, NULL, NULL, &f);
        STM_ASSERT_EQ(f - f0, 2u);
    }
    /* So may one made and ended while it flushes. */
    STM_ASSERT_OK(stm_bdev_write(d, 0, w, sizeof w));
    stm_bdev_io_stats(d, NULL, NULL, &f0);
    (void)settle_through(d, fsync_with_a_write_in_it, NULL);
    stm_bdev_settle(d);
    stm_bdev_settle(d);
    stm_bdev_io_stats(d, NULL, NULL, &f);
    STM_ASSERT_EQ(f - f0, 2u);
    /* After a flush that failed it asks anew, though nothing was written. */
    stm_bdev_settle(d);
    stm_bdev_inject_fail_after(d, 1);
    STM_ASSERT_ERR(stm_bdev_fsync(d), STM_EIO);
    stm_bdev_io_stats(d, NULL, NULL, &f0);
    stm_bdev_settle(d);
    stm_bdev_io_stats(d, NULL, NULL, &f);
    STM_ASSERT_EQ(f - f0, 1u);
    stm_bdev_settle(NULL);
    stm_bdev_set_io_observer_for_test(d, NULL);
    stm_bdev_close(d);

    opts.read_only = true;
    STM_ASSERT_OK(stm_bdev_open(g_tmp_path, &opts, &d));
    drops = 0;
    stm_bdev_set_io_observer_for_test(d, &ob);
    stm_bdev_settle(d);
    STM_ASSERT_EQ(drops, 0u);
    stm_bdev_set_io_observer_for_test(d, NULL);
    stm_bdev_close(d);
    unlink(g_tmp_path);
}

STM_TEST_MAIN("bdev")
