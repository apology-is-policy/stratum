/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Write cost against the size of the rest of the pool (vote 177).
 *
 * Dataset 1 writes W files of one 8 KiB extent each and commits; the
 * pool around it holds P extents spread over 8 other datasets. A write
 * whose index insert walks every dataset's extents costs O(P); one that
 * trusts the allocator costs the same at every P. Build it in a
 * production configuration (-DSTRATUM_BUILD_TESTING_HOOKS=OFF), where
 * the write-time pool walk is not compiled; a TESTING build keeps the
 * walk as an oracle and shows the O(P) curve.
 *
 * Not a ctest target. Run manually after cmake -DSTM_BUILD_BENCHES=ON.
 * Prints results; no assertions.
 */

#include <stratum/fs.h>
#include <stratum/keyfile.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { BW_DATASETS = 8, BW_WRITES = 200, BW_EXTENT = 8192 };

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int bw_files(stm_fs *fs, uint64_t ds, uint64_t dir, const char *pfx,
                    unsigned n, const uint8_t *data, uint64_t *out_inos)
{
    for (unsigned i = 0; i < n; i++) {
        char nm[48];
        int len = snprintf(nm, sizeof nm, "%s-%06u", pfx, i);
        uint64_t ino = 0;
        if (stm_fs_create_file(fs, ds, dir, (const uint8_t *)nm,
                               (uint8_t)len, 0644u, 0, 0, &ino) != STM_OK)
            return -1;
        if (out_inos) out_inos[i] = ino;
        else if (stm_fs_write(fs, ds, ino, 0, data, BW_EXTENT) != STM_OK)
            return -1;
        if (!out_inos && (i % 256u) == 255u && stm_fs_commit(fs) != STM_OK)
            return -1;
    }
    return 0;
}

static int bw_run(const char *pool, const char *key, unsigned population)
{
    static const uint64_t pool_uuid[2]   = { 0xB177, 0xC0DE };
    static const uint64_t device_uuid[2] = { 0x177D, 0x9D7E };
    static uint8_t data[BW_EXTENT];
    memset(data, 'w', sizeof data);
    unlink(pool);
    unlink(key);
    if (stm_keyfile_generate(key) != STM_OK) return -1;
    size_t pool_size = (size_t)1024u * 1024u * 1024u;
    stm_fs_format_opts fopts = {
        .device_size_bytes    = pool_size,
        .bootstrap_size_bytes = pool_size / 8,
        .pool_uuid            = { pool_uuid[0], pool_uuid[1] },
        .device_uuid          = { device_uuid[0], device_uuid[1] },
        .keyfile_path         = key,
    };
    if (stm_fs_format(pool, &fopts) != STM_OK) return -1;
    stm_fs_mount_opts mopts = { .read_only = false, .keyfile_path = key };
    stm_fs *fs = NULL;
    if (stm_fs_mount(pool, &mopts, &fs) != STM_OK) return -1;
    int rc = -1;
    uint64_t root = 0;
    if (stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root) != STM_OK) goto out;
    for (unsigned d = 0; d < BW_DATASETS; d++) {
        char nm[16];
        snprintf(nm, sizeof nm, "d%u", d);
        uint64_t ds = 0, dir = 0;
        if (stm_fs_create_dataset(fs, 1, nm, &ds) != STM_OK) goto out;
        if (stm_fs_init_dataset_root(fs, ds, 0755u, 0, 0, &dir) != STM_OK) goto out;
        if (bw_files(fs, ds, dir, "held", population / BW_DATASETS, data,
                     NULL) != 0) goto out;
    }
    uint64_t inos[BW_WRITES];
    if (bw_files(fs, 1, root, "w", BW_WRITES, data, inos) != 0) goto out;
    if (stm_fs_commit(fs) != STM_OK) goto out;

    double t0 = now_sec();
    for (unsigned i = 0; i < BW_WRITES; i++)
        if (stm_fs_write(fs, 1, inos[i], 0, data, BW_EXTENT) != STM_OK) goto out;
    if (stm_fs_commit(fs) != STM_OK) goto out;
    double dt = now_sec() - t0;
    printf("population %6u extents: %u writes + commit %8.2f ms, %7.1f us/write\n",
           population, BW_WRITES, dt * 1e3, dt * 1e6 / (double)BW_WRITES);
    rc = 0;
out:
    if (rc != 0) fprintf(stderr, "bench: failed at population %u\n", population);
    (void)stm_fs_unmount(fs);
    unlink(pool);
    unlink(key);
    return rc;
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "/tmp";
    char pool[512], key[512];
    snprintf(pool, sizeof pool, "%s/stratum_bench_write_pool.img", dir);
    snprintf(key, sizeof key, "%s/stratum_bench_write_pool.key", dir);
    static const unsigned pops[] = { 0, 1024, 4096, 16384 };
    for (size_t i = 0; i < sizeof pops / sizeof pops[0]; i++)
        if (bw_run(pool, key, pops[i]) != 0) return 1;
    return 0;
}
