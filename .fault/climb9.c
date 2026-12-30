/* climb.c's rounds as 9P messages to the server that stratumd runs (a throwaway program): what its memory does over many rounds.
 * CLIMB_KEEP as there. CLIMB_CONNS=1: each round also opens a connection of its own, attaches, reads and goes. */
#define main p9_main_unused
#include "test_9p.c"
#undef main
#include "test_fs_common.h"
#ifdef __GLIBC__
#include <malloc.h>
#endif
enum { PIECE = 65536, SOME = 2400000, CAP = 262144 };
static uint8_t c_b[SOME], c_q[CAP], c_r[CAP];
static uint64_t c_seed = 88172645463325252ull, c_said;
static void c_words(size_t len) {
    for (size_t i = 0; i + 8u <= len; i += 8u) {
        c_seed ^= c_seed << 13; c_seed ^= c_seed >> 7; c_seed ^= c_seed << 17;
        memcpy(c_b + i, &c_seed, 8u);
    }
}
static void c_ask(stm_9p_server *s, uint32_t sz) {
    uint32_t n = 0;
    STM_ASSERT_OK(stm_9p_server_handle(s, c_q, sz, c_r, CAP, &n));
    if (c_r[4] != c_q[4] + 1u) { fprintf(stderr, "CLIMB message %u answered by %u, errno %u\n", c_q[4], c_r[4], load_u32(c_r + 7)); abort(); }
    c_said++;
}
static void c_walk(stm_9p_server *s, uint32_t from, uint32_t to, const char *nm) { const char *p[] = { nm }; c_ask(s, build_twalk(c_q, 1, from, to, nm ? 1 : 0, p)); }
static void c_clunk(stm_9p_server *s, uint32_t f) { c_ask(s, build_tclunk(c_q, 1, f)); }
static void c_put(stm_9p_server *s, uint32_t dir, const char *nm, size_t len) {
    c_walk(s, dir, 900, NULL);
    c_ask(s, build_tlcreate(c_q, 1, 900, nm, 2u, 0644u, 0));
    c_words(len);
    for (size_t at = 0; at < len; at += PIECE) c_ask(s, build_twrite(c_q, 1, 900, at, c_b + at, (uint32_t)(len - at < PIECE ? len - at : PIECE)));
    c_ask(s, build_tgetattr(c_q, 1, 900, 0x7ffu));
    c_clunk(s, 900);
}
static void c_get(stm_9p_server *s, uint32_t dir, const char *nm, size_t len) {
    const char *p[] = { nm };
    c_ask(s, build_twalkgetattr(c_q, 1, dir, 901, 0x7ffu, 1, p));
    c_ask(s, build_tlopen(c_q, 1, 901, 0u));
    for (size_t at = 0; at < len; at += PIECE) c_ask(s, build_tread(c_q, 1, 901, at, PIECE));
    c_clunk(s, 901);
}
static void c_list(stm_9p_server *s, uint32_t dir) {
    c_walk(s, dir, 902, NULL);
    c_ask(s, build_tlopen(c_q, 1, 902, 0u));
    c_ask(s, build_treaddir(c_q, 1, 902, 0, PIECE));
    c_clunk(s, 902);
}
static void c_off(stm_9p_server *s, uint32_t dir, const char *nm, uint32_t flags) { c_ask(s, build_tunlinkat(c_q, 1, dir, nm, flags)); }
static size_t c_rss(void) {
    size_t kb = 0; char l[128]; FILE *f = fopen("/proc/self/status", "r");
    while (f && fgets(l, sizeof l, f)) if (sscanf(l, "VmRSS: %zu", &kb) == 1) break;
    if (f) fclose(f);
    return kb * 1024u;
}
static void c_say(stm_fs *fs, unsigned r) {
    size_t clear = 0, use = 0; uint64_t hit = 0, miss = 0;
#ifdef __GLIBC__
    struct mallinfo2 m = mallinfo2(); use = m.uordblks + m.hblkhd;
#endif
    stm_sync_dcache_stats(stm_fs_sync_for_test(fs), &hit, &miss, &clear);
    fprintf(stderr, "CLIMB %5u  in use %8.3f  cleartext %8.3f  in use less that %8.3f  resident %8.3f  less cleartext %8.3f MB  messages %llu\n", r, (double)use / 1e6,
            (double)clear / 1e6, ((double)use - (double)clear) / 1e6, (double)c_rss() / 1e6, ((double)c_rss() - (double)clear) / 1e6, (unsigned long long)c_said);
}
static void climb9(void) {
    const unsigned ROUNDS = getenv("CLIMB_ROUNDS") ? (unsigned)atoi(getenv("CLIMB_ROUNDS")) : 1000u;
    const int keep = !getenv("CLIMB_KEEP") || atoi(getenv("CLIMB_KEEP")), conns = getenv("CLIMB_CONNS") && atoi(getenv("CLIMB_CONNS"));
    char nm[32], to[32];
    stm_fs *fs = NULL;
    uint64_t root = 0;
    make_tmp("climb9");
    stm_fs_format_opts fo = default_format_opts();
    fo.device_size_bytes = 6ull << 30;
    fo.bootstrap_size_bytes = 1ull << 30;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs_mount_opts mo = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &fs));
    if (!fs) return;
    p9_alloc_root_dir(fs, &root);
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 1);
    static const char *const dirs[] = { "home", "store", "src" };
    enum { HOME = 2, STORE = 3, SRC = 4, WORK = 5 };
    for (uint32_t i = 0; i < 3u; i++) { c_ask(s, build_tmkdir(c_q, 1, 1, dirs[i], 0755u, 0)); c_walk(s, 1, HOME + i, dirs[i]); }
    for (unsigned i = 0; i < 400u; i++) { snprintf(nm, sizeof nm, "s%u", i); c_put(s, SRC, nm, 2000u + 97u * i); }
    for (unsigned i = 0; i < 64u; i++) { snprintf(nm, sizeof nm, "full%u", i); c_put(s, HOME, nm, SOME); }
    c_ask(s, build_tsync(c_q, 1));
    for (unsigned i = 0; i < 64u; i++) { snprintf(nm, sizeof nm, "full%u", i); c_get(s, HOME, nm, SOME); }
    c_say(fs, 0);
    for (unsigned r = 1; r <= ROUNDS; r++) {
        if (r > 1u) c_off(s, HOME, "total", 0);
        snprintf(nm, sizeof nm, "work%u", r);
        c_ask(s, build_tmkdir(c_q, 1, HOME, nm, 0755u, 0));
        c_walk(s, HOME, WORK, nm);
        for (unsigned i = 0; i < 8u; i++) { snprintf(to, sizeof to, "w%u", i); c_put(s, WORK, to, 300u + 9000u * i); }
        for (unsigned i = 0; i < 6u; i++) { snprintf(to, sizeof to, "a%u-%u", r, i); c_put(s, STORE, to, 200u + 5000u * i); }
        c_put(s, HOME, "total", SOME);
        c_ask(s, build_tsync(c_q, 1));
        c_list(s, WORK);
        for (unsigned i = 0; i < 8u; i++) { snprintf(to, sizeof to, "w%u", i); c_off(s, WORK, to, 0); }
        c_clunk(s, WORK);
        c_off(s, HOME, nm, 0x200u);
        c_get(s, HOME, "total", SOME);
        for (unsigned i = 0; i < 40u; i++) { const unsigned k = (r * 40u + i) % 400u; snprintf(to, sizeof to, "s%u", k); c_get(s, SRC, to, 2000u + 97u * k); }
        c_list(s, SRC);
        c_put(s, HOME, "note.tmp", 24u);
        snprintf(nm, sizeof nm, "note%u", r);
        c_ask(s, build_trenameat(c_q, 1, HOME, "note.tmp", HOME, nm));
        if (conns) {
            stm_9p_server *one = make_server(fs);
            do_version_attach(one, 1);
            c_get(one, 1, "home", 0);
            stm_9p_server_destroy(one);
        }
        if (!keep) {
            c_off(s, HOME, nm, 0);
            for (unsigned i = 0; i < 6u; i++) { snprintf(to, sizeof to, "a%u-%u", r, i); c_off(s, STORE, to, 0); }
        }
        c_ask(s, build_tsync(c_q, 1));
        if (r % 50u == 0u) c_say(fs, r);
    }
    stm_9p_server_destroy(s);
    c_say(fs, ROUNDS);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fprintf(stderr, "CLIMB after the unmount: resident %.3f MB\n", (double)c_rss() / 1e6);
    unlink(g_tmp_path);
    unlink(g_key_path);
}
int main(void) { climb9(); return 0; }
