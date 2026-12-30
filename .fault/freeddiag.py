#!/usr/bin/env python3
# freeddiag.py <src dir>: test_freed as a survey: every free of the program is looked into (ld's --wrap), the caller is said, what is dirty is wiped behind the report, so that each report is of a first owner; the walk goes on after one
import os, sys
S = sys.argv[1]
def put(path, pairs):
    p = os.path.join(S, path); s = open(p).read()
    for a, b in pairs:
        assert s.count(a) == 1, (path, a, s.count(a)); s = s.replace(a, b)
    open(p, 'w').write(s)
put('tests/CMakeLists.txt', [
 ('        COMPILE_DEFINITIONS STM_WATCH_FREES\n', '        COMPILE_DEFINITIONS STM_NOT_WATCHED\n'),
 ('stm_watch_frees(test_freed fs/fs.c sync/sync.c dirty_buffer/dirty_buffer.c)\n',
  'stm_watch_frees(test_freed fs/fs.c sync/sync.c dirty_buffer/dirty_buffer.c)\ntarget_link_options(test_freed PRIVATE -no-pie -Wl,--wrap=free -Wl,--wrap=realloc)\n')])
put('tests/test_freed.c', [
 ('        if (stm_freed_dirty() != 0u) {\n            printf("    seed %llu, step %u: %s\\n", (unsigned long long)seed, n, g_name[k]);\n            break;\n        }\n', ''),
 ('for (uint64_t seed = first; seed < first + SEEDS && walks(seed); seed++) { }',
  'const uint64_t many = getenv("FREED_SEEDS") ? strtoull(getenv("FREED_SEEDS"), NULL, 10) : SEEDS;\n    for (uint64_t seed = first; seed < first + many; seed++) (void)walks(seed);')])
put('src/fs/fs.c', [
 ('static stm_status fs_regular_bytes_sealed(stm_fs *fs, uint64_t ds, bool *out)\n{\n',
  'static stm_status fs_regular_bytes_sealed(stm_fs *fs, uint64_t ds, bool *out)\n{\n    if (getenv("FREED_SEALED")) { *out = true; return STM_OK; }\n')])
open(os.path.join(S, 'tests/freed.c'), 'a').write(r'''
#include <execinfo.h>
#include <string.h>
#include <unistd.h>
void __real_free(void *p);
void *__real_realloc(void *p, size_t n);
void __wrap_free(void *p);
void *__wrap_realloc(void *p, size_t n);
static _Thread_local int t_in;
static void see(void *p, const char *what)
{
    const uint8_t byte = atomic_load(&g_byte);
    if (!p || byte == 0u || t_in) return;
    uint8_t *b = p; const size_t room = ROOM_OF(p); size_t run = 0, at = 0;
    for (; at < room && run < A_RUN; at++) run = b[at] == byte ? run + 1u : 0u;
    if (run < A_RUN) return;
    size_t end = at; while (end < room && b[end] == byte) end++;
    void *f[9]; t_in = 1; int n = backtrace(f, 9); t_in = 0;
    char line[400]; int k = snprintf(line, sizeof line, "DIRTY %s", what);
    for (int i = 2; i < n && k < 360; i++) k += snprintf(line + k, sizeof line - (size_t)k, " %p", f[i]);
    snprintf(line + k, sizeof line - (size_t)k, " | room %zu from %zu run %zu\n", room, at - run, end - (at - run));
    if (write(2, line, strlen(line)) < 0) return;
    memset(p, 0, room);
}
void __wrap_free(void *p) { see(p, "free"); __real_free(p); }
void *__wrap_realloc(void *p, size_t n)
{
    if (!p) return __real_realloc(p, n);
    const size_t room = ROOM_OF(p);
    void *q = malloc(n ? n : 1u);
    if (!q) return NULL;
    memcpy(q, p, room < n ? room : n);
    see(p, "realloc");
    __real_free(p);
    return q;
}
''')
print("patched")
