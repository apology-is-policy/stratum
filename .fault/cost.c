/* What it costs a clone and a rollback to ask what the next mount will ask (a throwaway program). */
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
#include <string.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + 1e-9 * (double)t.tv_nsec; }
static double asked(stm_fs *fs, uint64_t ds, uint64_t snap, uint64_t without) {
    stm_sync *s = stm_fs_sync_for_test(fs);
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), snap, &e));
    const double t = now();
    STM_ASSERT_OK(stm_sync_may_go_live(s, without, ds, e.tree_root_paddr, e.root_gen, e.root_csum));
    return now() - t;
}
STM_TEST(cost) {
    enum { FILES = 100, EACH = 1000 };                  /* extents of a block, apart from each other */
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
    uint64_t root = 0, ino = 0, snap = 0, c = 0;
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
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    size_t n = 0;
    STM_ASSERT_OK(stm_extent_count(stm_sync_extent_index(stm_fs_sync_for_test(fs)), &n));
    fprintf(stderr, "COST %zu extents written in %.1f s\n", n, now() - t);
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    t = now();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    fprintf(stderr, "COST the mount %.3f s\n", now() - t);
    for (unsigned k = 0; k < 4u; k++) {
        char nm[16];
        const int l = snprintf(nm, sizeof nm, "c%u", k);
        (void)l;
        const double q = asked(fs, 1, snap, 0u);
        t = now();
        STM_ASSERT_OK(stm_fs_create_clone(fs, 1, nm, snap, &c));
        fprintf(stderr, "COST clone %u: asked in %.3f s, made in %.3f s\n", k, q, now() - t);
    }
    fprintf(stderr, "COST a rollback: asked in %.3f s\n", asked(fs, 1, snap, 1u));
    t = now();
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, snap, false));
    fprintf(stderr, "COST the rollback %.3f s\n", now() - t);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    t = now();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    fprintf(stderr, "COST the mount with five live trees of them %.3f s\n", now() - t);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}
STM_TEST_MAIN("cost")
