/* What writing costs beside many ranges (a throwaway program). */
#include "tharness.h"
#include "test_fs_common.h"
#include <stratum/alloc.h>
#include <stratum/dataset.h>
#include <stratum/extent.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/snapshot.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + 1e-9 * (double)t.tv_nsec; }
STM_TEST(cost) {
    enum { EACH = 1000 };                               /* extents of a block, apart from each other */
    const char *many = getenv("COST_FILES");
    const unsigned FILES = many ? (unsigned)atoi(many) : 100u;
    static uint8_t b[4096];
    make_tmp("cost");
    stm_fs_format_opts fo = default_format_opts();
    fo.device_size_bytes = 4ull << 30;
    fo.bootstrap_size_bytes = 1ull << 30;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs_mount_opts mo = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    if (!fs) return;
    uint64_t root = 0, ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root));
    double t = now();
    for (unsigned f = 0; f < FILES; f++) {
        char nm[16];
        const int n = snprintf(nm, sizeof nm, "f%u", f);
        STM_ASSERT_OK(stm_fs_create_file(fs, 1, root, (const uint8_t *)nm, (uint8_t)n, 0644u, 0, 0, &ino));
        for (unsigned i = 0; i < EACH; i++) {
            memset(b, (int)(1u + (f + i) % 250u), sizeof b);
            STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 8192ull * i, b, sizeof b));
        }
        const double w = now();
        STM_ASSERT_OK(stm_fs_commit(fs));
        if (f < 5u || f % 10u == 9u) fprintf(stderr, "COST file %u: %.2f s since the start, its commit %.3f s\n", f, now() - t, now() - w);
    }
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count(stm_sync_extent_index(stm_fs_sync_for_test(fs)), &n));
    fprintf(stderr, "COST %zu extents written in %.1f s\n", n, now() - t);
    for (unsigned r = 0; r < 2u; r++) {                /* every tenth file anew: into the holes, on a list that is full */
        double w = 0, k = 0;
        for (unsigned f = 0; f < FILES; f += 10u) {
            char nm[16];
            snprintf(nm, sizeof nm, "f%u", f);
            STM_ASSERT_OK(stm_fs_lookup(fs, 1, root, (const uint8_t *)nm, (uint8_t)strlen(nm), &ino));
            t = now();
            for (unsigned i = 0; i < EACH; i++) STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 8192ull * i, b, sizeof b));
            w += now() - t; t = now();
            STM_ASSERT_OK(stm_fs_commit(fs));
            k += now() - t;
        }
        fprintf(stderr, "COST anew, round %u: %u extents, writes %.3f s, commits %.3f s\n", r, FILES / 10u * EACH, w, k);
    }
    t = now();
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fprintf(stderr, "COST the unmount %.3f s\n", now() - t);
    t = now();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    const double m = now() - t;
    for (unsigned i = 0; i < 12u; i++) {                /* the same mount again and again: what one costs, and how far apart they are */
        t = now(); STM_ASSERT_OK(stm_fs_unmount(fs)); const double u = now() - t;
        t = now(); STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
        fprintf(stderr, "COST mount %u: %.3f s, the unmount before it %.3f s\n", i, now() - t, u);
    }
    t = now();
    STM_ASSERT_OK(stm_fs_write(fs, 1, ino, 8192ull * EACH, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(fs));
    fprintf(stderr, "COST the mount %.3f s, the first write and its commit %.3f s\n", m, now() - t);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}
STM_TEST_MAIN("cost")
