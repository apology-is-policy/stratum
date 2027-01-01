/* What a file server holds in memory, and what a save costs, as the files of a pool grow in number; and what it does when there is no more
 * memory (a throwaway program; the library as it ships, without test hooks).
 *   many2 write <pool> <key>   format, mount, make MANY_FILES (200000) files of MANY_LEN bytes (1000), 200 to a directory, unmount
 *   many2 look  <pool> <key>   mount, look at every file (and with MANY_READ=1 read and compare every one), save a byte, unmount
 * MANY_LIMIT: MiB of address space the process may have from the mount on. MANY_SAVE: a save after so many files (0: only at each tenth). */
#include <stratum/fs.h>
#include <stratum/inode.h>
#include <stratum/keyfile.h>
#include <stratum/types.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#ifdef __GLIBC__
#include <malloc.h>
static double use_mb(void) { struct mallinfo2 m = mallinfo2(); return (double)(m.uordblks + m.hblkhd) / 1e6; }
#else
static double use_mb(void) { return 0.0; }
#endif
#define MUST(x) do { stm_status s_ = (x); if (s_ != STM_OK) { printf("MANY STOP line %d: %s says %s\n", __LINE__, #x, stm_strerror(s_)); fflush(stdout); exit(3); } } while (0)
static char key_path[256];
static stm_fs *fs; static uint64_t root, one; static uint8_t byte = 1; static uint8_t pat[1u << 20], got[1u << 20];
static unsigned N, LEN, LIMIT, SAVE;
static unsigned env(const char *n, unsigned d) { const char *v = getenv(n); return v ? (unsigned)atoi(v) : d; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6; }
static double rss_mb(const char *key) {
    size_t kb = 0; char l[128]; FILE *f = fopen("/proc/self/status", "r"); size_t k = strlen(key);
    while (f && fgets(l, sizeof l, f)) if (!strncmp(l, key, k)) { kb = (size_t)atoll(l + k); break; }
    if (f) fclose(f);
    return (double)kb * 1024.0 / 1e6;
}
static double peak_mb(void) { struct rusage u; getrusage(RUSAGE_SELF, &u);
#ifdef __APPLE__
    return (double)u.ru_maxrss / 1e6;
#else
    return (double)u.ru_maxrss * 1024.0 / 1e6;
#endif
}
static stm_status byte_of_one(void) { byte++; return stm_fs_write(fs, 1, one, 0, &byte, 1u); }
static void say(const char *what, unsigned n, double took) {
    stm_status w = byte_of_one(); double a = now(); stm_status s = stm_fs_commit(fs); double b = now(); stm_status z = stm_fs_commit(fs); double c = now();
    printf("MANY %-8s %7u files  in use %8.1f MB  resident %8.1f  highest %8.1f  space %8.1f  so far %7.1f s  save of one byte %7.1f ms  of nothing %7.1f ms%s%s%s\n",
           what, n, use_mb(), rss_mb("VmRSS:"), peak_mb(), rss_mb("VmSize:"), took / 1e3, b - a, c - b, w || s || z ? "  SAYS " : "", w || s || z ? stm_strerror(w ? w : s ? s : z) : "", w ? " (the write)" : s ? " (the save)" : "");
    fflush(stdout);
}
static void limit(void) {
    if (!LIMIT) return;
    struct rlimit r; getrlimit(RLIMIT_AS, &r); r.rlim_cur = (rlim_t)LIMIT << 20; int rc = setrlimit(RLIMIT_AS, &r);
    printf("MANY limit %u MiB of space (rc %d), now %.1f MB\n", LIMIT, rc, rss_mb("VmSize:")); fflush(stdout);
}
/* After the first refusal: does it still save, and does it take a byte? */
static void afterwards(const char *call, unsigned i, stm_status s) {
    printf("MANY REFUSED at file %u: %s says %s; space %.1f MB, highest %.1f MB\n", i, call, stm_strerror(s), rss_mb("VmSize:"), peak_mb());
    for (unsigned k = 0; k < 4; k++) { stm_status w = byte_of_one(), c = stm_fs_commit(fs); printf("MANY after it, try %u: a byte: %s; a save: %s\n", k + 1u, w ? stm_strerror(w) : "ok", c ? stm_strerror(c) : "ok"); }
    fflush(stdout);
}
static void dname(char *nm, size_t z, unsigned i) { snprintf(nm, z, "d%u", i / 200u); }
static void fname(char *nm, size_t z, unsigned i) { snprintf(nm, z, "a-file-of-a-source-tree-%u.c", i); }
static size_t at(unsigned i, unsigned off) { return (i * 7919u + off) % (sizeof pat / 2u); }
static int writing(const char *pool, const char *key) {
    (void)unlink(pool); (void)unlink(key); MUST(stm_keyfile_generate(key));
    stm_fs_format_opts fo = { .device_size_bytes = 32ull << 30, .bootstrap_size_bytes = 4ull << 30, .pool_uuid = { 0xAA11, 0xBB22 }, .device_uuid = { 0xCC33, 0xDD44 }, .keyfile_path = key_path }; MUST(stm_fs_format(pool, &fo));
    stm_fs_mount_opts mo = { .read_only = false, .keyfile_path = key_path }; MUST(stm_fs_mount(pool, &mo, &fs));
    MUST(stm_fs_init_dataset_root(fs, 1, 0755u, 0, 0, &root)); MUST(stm_fs_create_file(fs, 1, root, (const uint8_t *)"one", 3, 0644u, 0, 0, &one));
    double t = now(), worst = 0; say("empty", 0, 0); limit();
    uint64_t dir = 0, ino = 0; char nm[48]; unsigned saved = 0, i; const char *call = ""; stm_status s = STM_OK;
    for (i = 0; i < N && !s; i++) {
        if (i % 200u == 0) { dname(nm, sizeof nm, i); call = "mkdir"; if ((s = stm_fs_mkdir(fs, 1, root, (const uint8_t *)nm, (uint8_t)strlen(nm), 0755u, 0, 0, &dir))) break; }
        fname(nm, sizeof nm, i); call = "create"; if ((s = stm_fs_create_file(fs, 1, dir, (const uint8_t *)nm, (uint8_t)strlen(nm), 0644u, 0, 0, &ino))) break;
        for (unsigned o = 0; o < LEN && !s; o += 65536u) { call = "write"; s = stm_fs_write(fs, 1, ino, o, pat + at(i, o), LEN - o < 65536u ? LEN - o : 65536u); }
        if (s) break;
        if (SAVE && (i + 1u) % SAVE == 0) { call = "save"; double a = now(); if ((s = stm_fs_commit(fs))) break; if (now() - a > worst) worst = now() - a; saved = i + 1u; }
        if ((i + 1u) % (N / 10u) == 0) say("written", i + 1u, now() - t);
    }
    if (s) { afterwards(call, i, s); printf("MANY saved before it: %u files\n", saved); }
    if (SAVE) printf("MANY the longest of the saves after %u files: %.1f ms\n", SAVE, worst);
    s = stm_fs_unmount(fs); printf("MANY unmount: %s\n", s ? stm_strerror(s) : "ok"); return 0;
}
static int looking(const char *pool) {
    stm_fs_mount_opts mo = { .read_only = false, .keyfile_path = key_path }; printf("MANY fresh process: resident %.1f MB\n", rss_mb("VmRSS:")); limit();
    double t = now(); MUST(stm_fs_mount(pool, &mo, &fs)); printf("MANY mounted in %.1f ms\n", now() - t);
    root = 1u /* as stm_fs_init_dataset_root gives it */; MUST(stm_fs_lookup(fs, 1, root, (const uint8_t *)"one", 3, &one)); say("mounted", N, 0);
    for (unsigned pass = 0; pass <= env("MANY_READ", 0); pass++) {
        unsigned there = 0, none = 0, wrong = 0, refused = 0; uint64_t dir = 0; stm_status ds = STM_OK; t = now();
        for (unsigned i = 0; i < N; i++) {
            char nm[48]; uint64_t f = 0; struct stm_inode_value v; stm_status s;
            if (i % 200u == 0) { dname(nm, sizeof nm, i); ds = stm_fs_lookup(fs, 1, root, (const uint8_t *)nm, (uint8_t)strlen(nm), &dir); }
            fname(nm, sizeof nm, i); s = ds; if (!s) s = stm_fs_lookup(fs, 1, dir, (const uint8_t *)nm, (uint8_t)strlen(nm), &f); if (!s) s = stm_fs_stat(fs, 1, f, &v);
            if (!s && pass) for (unsigned o = 0; o < LEN && !s; o += 65536u) { size_t n = 0, want = LEN - o < 65536u ? LEN - o : 65536u; s = stm_fs_read(fs, 1, f, o, got, want, &n); if (!s && (n != want || memcmp(got, pat + at(i, o), want))) { wrong++; break; } }
            if (s == STM_ENOENT) none++; else if (s) { if (!refused++) afterwards(pass ? "read" : "look", i, s); } else there++;
            if ((i + 1u) % (N / 10u) == 0) say(pass ? "read" : "looked", i + 1u, now() - t);
        }
        printf("MANY %s: there %u, not there %u, refused %u, wrong content %u\n", pass ? "read" : "looked", there, none, refused, wrong); fflush(stdout);
    }
    stm_status s = stm_fs_unmount(fs); printf("MANY unmount: %s\n", s ? stm_strerror(s) : "ok"); return 0;
}
int main(int c, char **v) {
    if (c != 4) return 2;
    N = env("MANY_FILES", 200000u); LEN = env("MANY_LEN", 1000u); LIMIT = env("MANY_LIMIT", 0); SAVE = env("MANY_SAVE", 0); if (N < 10u || LEN > 1u << 30) return 2;
    uint32_t x = 2463534242u; for (size_t i = 0; i < sizeof pat; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; pat[i] = (uint8_t)x; }
    snprintf(key_path, sizeof key_path, "%s", v[3]);
    return !strcmp(v[1], "write") ? writing(v[2], v[3]) : looking(v[2]);
}
