/* What a file server's memory does over many rounds of work (a throwaway program). CLIMB_KEEP=1: each round leaves
 * a note and what a build keeps; 0: it removes them. In use = the heap's own count, without its holes. */
#include "tharness.h"
#include "test_fs_common.h"
#include <stratum/extent.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/sync.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
enum { PIECE = 65536, SOME = 2400000 };
static stm_fs *fs;
static uint8_t b[SOME];
static uint64_t seed = 88172645463325252ull;
static void words(size_t len) {
    for (size_t i = 0; i + 8u <= len; i += 8u) {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        memcpy(b + i, &seed, 8u);
    }
}
static uint64_t put(uint64_t dir, const char *nm, size_t len) {
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, dir, (const uint8_t *)nm, (uint8_t)strlen(nm), 0644u, 0, 0, &ino));
    words(len);
    for (size_t at = 0; at < len; at += PIECE)
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino, at, b + at, len - at < PIECE ? len - at : PIECE));
    return ino;
}
static void get(uint64_t ino, size_t len) {
    static uint8_t in[PIECE];
    size_t got = 0;
    for (size_t at = 0; at < len; at += PIECE) STM_ASSERT_OK(stm_fs_read(fs, 1, ino, at, in, PIECE, &got));
}
static void off(uint64_t dir, const char *nm) { STM_ASSERT_OK(stm_fs_unlink(fs, 1, dir, (const uint8_t *)nm, (uint8_t)strlen(nm))); }
static size_t rss(void) {
    size_t kb = 0; char l[128]; FILE *f = fopen("/proc/self/status", "r");
    while (f && fgets(l, sizeof l, f)) if (sscanf(l, "VmRSS: %zu", &kb) == 1) break;
    if (f) fclose(f);
    return kb * 1024u;
}
static void say(unsigned r) {
    size_t clear = 0, ext = 0, use = 0, holes = 0; uint64_t hit = 0, miss = 0;
#ifdef __GLIBC__
    struct mallinfo2 m = mallinfo2();
    use = m.uordblks + m.hblkhd; holes = m.fordblks;
#endif
    stm_sync_dcache_stats(stm_fs_sync_for_test(fs), &hit, &miss, &clear);
    STM_ASSERT_OK(stm_extent_count(stm_sync_extent_index(stm_fs_sync_for_test(fs)), &ext));
    fprintf(stderr, "CLIMB %5u  in use %8.3f  cleartext %8.3f  holes %7.3f  resident %8.3f  less cleartext %8.3f MB  extents %zu\n",
            r, (double)use / 1e6, (double)clear / 1e6, (double)holes / 1e6, (double)rss() / 1e6, ((double)rss() - (double)clear) / 1e6, ext);
}
STM_TEST(climb) {
    const unsigned ROUNDS = getenv("CLIMB_ROUNDS") ? (unsigned)atoi(getenv("CLIMB_ROUNDS")) : 1000u;
    const int keep = !getenv("CLIMB_KEEP") || atoi(getenv("CLIMB_KEEP"));
    make_tmp("climb");
    stm_fs_format_opts fo = default_format_opts();
    fo.device_size_bytes = 6ull << 30;
    fo.bootstrap_size_bytes = 1ull << 30;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs_mount_opts mo = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    if (!fs) return;
    uint64_t root = 0, home = 0, store = 0, src = 0, work = 0, srcs[400], full[64];
    char nm[32], to[32];
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"home", 4, 0755u, 0, 0, &home));
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"store", 5, 0755u, 0, 0, &store));
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"src", 3, 0755u, 0, 0, &src));
    for (unsigned i = 0; i < 400u; i++) { snprintf(nm, sizeof nm, "s%u", i); srcs[i] = put(src, nm, 2000u + 97u * i); }
    for (unsigned i = 0; i < 64u; i++) { snprintf(nm, sizeof nm, "full%u", i); full[i] = put(home, nm, SOME); }
    STM_ASSERT_OK(stm_fs_commit(fs));
    for (unsigned i = 0; i < 64u; i++) get(full[i], SOME);
    say(0);
    for (unsigned r = 1; r <= ROUNDS; r++) {
        if (r > 1u) off(home, "total");
        snprintf(nm, sizeof nm, "work%u", r);
        STM_ASSERT_OK(stm_fs_mkdir(fs, 1, home, (const uint8_t *)nm, (uint8_t)strlen(nm), 0755u, 0, 0, &work));
        for (unsigned i = 0; i < 8u; i++) { snprintf(to, sizeof to, "w%u", i); (void)put(work, to, 300u + 9000u * i); }
        for (unsigned i = 0; i < 6u; i++) { snprintf(to, sizeof to, "a%u-%u", r, i); (void)put(store, to, 200u + 5000u * i); }
        const uint64_t total = put(home, "total", SOME);
        STM_ASSERT_OK(stm_fs_commit(fs));
        for (unsigned i = 0; i < 8u; i++) { snprintf(to, sizeof to, "w%u", i); off(work, to); }
        STM_ASSERT_OK(stm_fs_rmdir(fs, 1, home, (const uint8_t *)nm, (uint8_t)strlen(nm)));
        get(total, SOME);
        for (unsigned i = 0; i < 40u; i++) { const unsigned s = (r * 40u + i) % 400u; get(srcs[s], 2000u + 97u * s); }
        (void)put(home, "note.tmp", 24u);
        snprintf(nm, sizeof nm, "note%u", r);
        STM_ASSERT_OK(stm_fs_rename(fs, 1, home, (const uint8_t *)"note.tmp", 8, home, (const uint8_t *)nm, (uint8_t)strlen(nm), 0u));
        if (!keep) {
            off(home, nm);
            for (unsigned i = 0; i < 6u; i++) { snprintf(to, sizeof to, "a%u-%u", r, i); off(store, to); }
        }
        STM_ASSERT_OK(stm_fs_commit(fs));
        if (r <= 20u || r % (ROUNDS < 200u ? 10u : 50u) == 0u) say(r);
    }
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fprintf(stderr, "CLIMB after the unmount: resident %.3f MB\n", (double)rss() / 1e6);
    unlink(g_tmp_path);
    unlink(g_key_path);
}
STM_TEST_MAIN("climb")
