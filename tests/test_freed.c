/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_freed - nothing that the ways of a file's bytes free has any of them.
 *
 * fs.c, sync.c and dirty_buffer.c are compiled into this program with a free
 * that looks into what it is given (freed.h). A random walk writes, reads,
 * cuts, clones and moves files that hold one byte only, reads that fail half
 * way among it, and not one allocation given back may have a run of it.
 */
#include "tharness.h"
#include "test_fs_common.h"
#include "freed.h"

#include <stratum/block_inject.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>
#include <stratum/types.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { FILES = 4, MOST = 400000, STEPS = 150, SEEDS = 6, THE_BYTE = 0x5a };

typedef enum {
    WRITES, READS, READS_THAT_FAIL, CUTS, PUNCHES, ZEROES, COLLAPSES, INSERTS,
    CLONES, COPIES, GOES_COLD, COMES_BACK, SYNCS, COMMITS, STARTS_ANEW, KINDS
} step_kind;

static const char *const g_name[KINDS] = {
    "writes", "reads", "reads that fail", "cuts", "punches", "zeroes", "collapses",
    "inserts", "clones", "copies", "goes cold", "comes back", "syncs", "commits",
    "starts anew"
};

static uint8_t  g_in[MOST], g_out[MOST];
static unsigned g_did[KINDS];

typedef struct {
    stm_fs  *fs;
    uint64_t root, ino[FILES], rnd;
} walk;

static uint64_t some(walk *w, uint64_t below)
{
    w->rnd ^= w->rnd << 13;
    w->rnd ^= w->rnd >> 7;
    w->rnd ^= w->rnd << 17;
    return w->rnd % below;
}

static stm_status file_anew(walk *w, unsigned i)
{
    const uint8_t name = (uint8_t)('a' + i);
    if (w->ino[i] != 0u) {
        const stm_status s = stm_fs_unlink(w->fs, 1u, w->root, &name, 1u);
        if (s != STM_OK) return s;
        w->ino[i] = 0u;
    }
    return stm_fs_create_file(w->fs, 1u, w->root, &name, 1u, 0600u, 0u, 0u, &w->ino[i]);
}

/* From a few bytes to a third of the file, at any byte or on the blocks. */
static void some_range(walk *w, uint64_t *off, uint64_t *len, bool blocks)
{
    static const uint32_t most[] = { 90u, 5000u, 30000u, MOST / 3u };
    *off = some(w, MOST - MOST / 3u);
    *len = 1u + some(w, most[some(w, 4u)]);
    if (some(w, 6u) == 0u) *off = 0u;
    if (blocks) {
        *off -= *off % 4096u;
        *len += 4095u - (*len - 1u) % 4096u;
    }
}

static stm_status reads_back(walk *w, uint64_t ino, uint64_t off, uint64_t len)
{
    size_t got = 0;
    const stm_status s = stm_fs_read(w->fs, 1u, ino, off, g_out, len, &got);
    if (s != STM_OK) return s;
    for (size_t i = 0; i < got; i++)
        if (g_out[i] != 0u && g_out[i] != THE_BYTE) return STM_ECORRUPT;
    return STM_OK;
}

static stm_status one_step(walk *w, step_kind k)
{
    const uint64_t ino   = w->ino[some(w, FILES)];
    const uint64_t other = w->ino[some(w, FILES)];
    uint64_t off, len;
    some_range(w, &off, &len, k >= PUNCHES && k <= INSERTS);
    struct stm_bdev *d = stm_fs_bdev_for_test(w->fs);
    stm_status s;
    switch (k) {
    case WRITES:
        if (some(w, 2u) == 0u) some_range(w, &off, &len, true);
        return stm_fs_write(w->fs, 1u, ino, off, g_in, len);
    case READS: return reads_back(w, ino, off, len);
    case READS_THAT_FAIL:
        /* A read, or a move to the other tier, whose first, second or third
         * read of the device fails. */
        stm_sync_dcache_drain_for_test(stm_fs_sync(w->fs));
        stm_bdev_inject_read_fail_after(d, 1 + (int64_t)some(w, 3u));
        switch (some(w, 4u)) {
        case 0:  s = stm_fs_migrate_to_cold(w->fs, 1u, ino); break;
        case 1:  s = stm_fs_promote_to_hot(w->fs, 1u, ino); break;
        case 2:  s = stm_fs_write(w->fs, 1u, ino, off, g_in, 1u + len % 5000u); break;
        default: s = reads_back(w, ino, 0u, MOST);
        }
        stm_bdev_inject_read_fail_after(d, 0);
        return s == STM_EIO ? STM_OK : s == STM_OK ? STM_ENOENT : s;
    case CUTS:      return stm_fs_truncate(w->fs, 1u, ino, off);
    case PUNCHES:
        return stm_fs_fallocate(w->fs, 1u, ino, off, len, STM_FS_FALLOC_FL_PUNCH_HOLE |
                                                          STM_FS_FALLOC_FL_KEEP_SIZE);
    case ZEROES:
        return stm_fs_fallocate(w->fs, 1u, ino, off + some(w, 4096u), len,
                                STM_FS_FALLOC_FL_ZERO_RANGE);
    case COLLAPSES:
        return stm_fs_fallocate(w->fs, 1u, ino, off % 65536u, 4096u,
                                STM_FS_FALLOC_FL_COLLAPSE_RANGE);
    case INSERTS:
        return stm_fs_fallocate(w->fs, 1u, ino, off % 65536u, 4096u,
                                STM_FS_FALLOC_FL_INSERT_RANGE);
    case CLONES:    return stm_fs_reflink(w->fs, 1u, ino, 1u, other);
    case COPIES: {
        size_t got = 0;                    /* the whole file, whose size it wants */
        s = stm_fs_read(w->fs, 1u, ino, 0u, g_out, MOST, &got);
        uint64_t copied = 0;
        return s != STM_OK ? s
             : stm_fs_copy_file_range(w->fs, 1u, ino, 0u, 1u, other, 0u, got, &copied);
    }
    case GOES_COLD:  return stm_fs_migrate_to_cold(w->fs, 1u, ino);
    case COMES_BACK: return stm_fs_promote_to_hot(w->fs, 1u, ino);
    case SYNCS:      return stm_fs_fsync(w->fs, 1u, ino, NULL);
    case COMMITS:    return stm_fs_commit(w->fs);
    case STARTS_ANEW: return file_anew(w, (unsigned)some(w, FILES));
    case KINDS: break;
    }
    return STM_EINVAL;
}

static bool walks(uint64_t seed)
{
    make_tmp("freed");
    stm_fs_format_opts fo = default_format_opts();
    fo.device_size_bytes = 64u * 1024u * 1024u;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs_mount_opts mo = rw_mount_opts();
    walk w = { .rnd = seed * 0x9e3779b97f4a7c15u };
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &w.fs));
    if (!w.fs) return false;
    STM_ASSERT_OK(stm_fs_init_dataset_root(w.fs, 1u, 0755u, 0u, 0u, &w.root));
    STM_ASSERT_OK(mtc4b_install_test_params(w.fs));
    for (unsigned i = 0; i < FILES; i++) STM_ASSERT_OK(file_anew(&w, i));
    for (unsigned n = 0; n < STEPS; n++) {
        /* Every other step puts bytes there. */
        const step_kind k = n % 2u == 0u ? WRITES : (step_kind)some(&w, KINDS);
        const stm_status s = one_step(&w, k);
        g_did[k] += s == STM_OK;
        STM_ASSERT(s != STM_ECORRUPT);
        if (stm_freed_dirty() != 0u) {
            printf("    seed %llu, step %u: %s\n", (unsigned long long)seed, n, g_name[k]);
            break;
        }
    }
    STM_ASSERT_OK(stm_fs_unmount(w.fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
    return stm_freed_dirty() == 0u;
}

STM_TEST(freed_by_the_ways_of_a_files_bytes_has_none_of_them)
{
    memset(g_in, THE_BYTE, sizeof g_in);
    stm_freed_look_for(THE_BYTE);
    const uint64_t first = stm_test_seed();
    for (uint64_t seed = first; seed < first + SEEDS && walks(seed); seed++) { }
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    STM_ASSERT(stm_freed_looked_into() > 1000u);
    /* A step that never came off says nothing of what it frees. */
    for (unsigned k = 0; k < KINDS; k++) {
        printf("    %s: %u\n", g_name[k], g_did[k]);
        STM_ASSERT(g_did[k] > 0u);
    }
    stm_freed_look_for(0u);
}

/* The looking itself: what is in an allocation is seen, what was wiped is not. */
STM_TEST(freed_bytes_are_seen)
{
    stm_freed_look_for(THE_BYTE);
    uint8_t *b = calloc(1, 500);
    STM_ASSERT(b != NULL);
    if (!b) return;
    memset(b + 300, THE_BYTE, 15);
    b = stm_freed_realloc(b, 700, __FILE__, __LINE__);
    STM_ASSERT(b != NULL);
    if (!b) return;
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    memset(b + 300, THE_BYTE, 16);
    stm_freed_free(b, __FILE__, __LINE__);
    STM_ASSERT_EQ(stm_freed_dirty(), 1u);
    STM_ASSERT_EQ(stm_freed_looked_into(), 2u);
    stm_freed_look_for(0u);
}

STM_TEST_MAIN("test_freed")
