/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_freed - nothing that the ways of a file's bytes free has any of them.
 *
 * fs.c, sync.c and dirty_buffer.c are compiled into this program with a free
 * that looks into what it is given (freed.h), and on Linux every other source's
 * goes through it too. A random walk writes, reads, cuts, clones and moves files
 * that hold one byte only, reads that fail half way among it, and not one
 * allocation given back may have a run of it. It goes twice: with files that keep
 * none in their inodes, and with small ones that do and grow out of them, whose
 * inodes the B-tree may free as they are.
 */
#include "tharness.h"
#include "test_fs_common.h"
#include "freed.h"

#include <stratum/block_inject.h>
#include <stratum/extent.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/super.h>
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

static stm_status file_empty(walk *w, unsigned i)
{
    const uint8_t name = (uint8_t)('a' + i);
    if (w->ino[i] != 0u) {
        const stm_status s = stm_fs_unlink(w->fs, 1u, w->root, &name, 1u);
        if (s != STM_OK) return s;
        w->ino[i] = 0u;
    }
    return stm_fs_create_file(w->fs, 1u, w->root, &name, 1u, 0600u, 0u, 0u, &w->ino[i]);
}

/* A new file of a few bytes, or of what is written behind them. */
static stm_status file_anew(walk *w, unsigned i)
{
    stm_status s = file_empty(w, i);
    if (s == STM_OK) s = stm_fs_write(w->fs, 1u, w->ino[i], 0u, g_in, 40u + some(w, 50u));
    if (s != STM_OK) return s;
    switch (some(w, 4u)) {
    case 0:  return stm_fs_truncate(w->fs, 1u, w->ino[i], 5000u + some(w, 90000u));
    case 1:  return stm_fs_write(w->fs, 1u, w->ino[i], 9000u + some(w, 90000u), g_in, 700u);
    case 2:  return stm_fs_write(w->fs, 1u, w->ino[i], 30u, g_in, 200u + some(w, 9000u));
    default: return STM_OK;
    }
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

/* The file cut at `off`, a hole of one block behind that, and bytes behind the
 * hole: what a range op that moves extents can work on. */
static stm_status hole_at(walk *w, uint64_t ino, uint64_t off)
{
    stm_status s = stm_fs_truncate(w->fs, 1u, ino, off);
    if (s == STM_OK) s = stm_fs_write(w->fs, 1u, ino, off + 4096u, g_in, 20000u);
    return s;
}

/* A read, a write that needs some of what is there, or a move to the cold tier,
 * with an extent of the file that cannot be read; or any, or a move back, with
 * one read of the device that fails, which a second look may mend. */
static stm_status a_read_fails(walk *w, uint64_t ino, uint64_t off)
{
    stm_sync *sync = stm_fs_sync(w->fs);
    struct stm_bdev *d = stm_fs_bdev_for_test(w->fs);
    stm_status s = stm_fs_fsync(w->fs, 1u, ino, NULL);
    if (s != STM_OK) return s;
    stm_sync_dcache_drain_for_test(sync);
    stm_extent_record r;
    uint64_t next = UINT64_MAX;
    s = stm_extent_lookup_or_next(stm_sync_extent_index(sync), 1u, ino, off, &r, &next);
    if (s == STM_ENOENT && next != UINT64_MAX)
        s = stm_extent_lookup_or_next(stm_sync_extent_index(sync), 1u, ino, next, &r, &next);
    if (s != STM_OK) return STM_ENOENT;
    const bool hot = r.kind == STM_EXTENT_KIND_HOT && some(w, 4u) != 0u;
    if (hot) {
        const uint64_t at = stm_paddr_offset(r.paddrs[0]) * STM_UB_SIZE;
        stm_bdev_inject_read_range(d, at, at + STM_UB_SIZE, -1, STM_EIO);
    } else {
        stm_bdev_inject_read_fail_after(d, 1 + (int64_t)some(w, 3u));
    }
    switch (some(w, hot ? 3u : 4u)) {
    case 0:
        /* Bytes on both sides of where the extent begins, off the blocks. */
        s = stm_fs_write(w->fs, 1u, ino, r.off < 100u ? 50u : r.off - 100u, g_in, 200u);
        if (s == STM_OK) s = stm_fs_fsync(w->fs, 1u, ino, NULL);
        break;
    case 1:  s = stm_fs_migrate_to_cold(w->fs, 1u, ino); break;
    case 2:  s = reads_back(w, ino, some(w, 3000u), MOST - 3000u); break;
    default: s = stm_fs_promote_to_hot(w->fs, 1u, ino);
    }
    stm_bdev_inject_read_fail_after(d, 0);
    stm_bdev_inject_read_range_clear(d);
    return s == STM_EIO ? STM_OK : s == STM_OK ? STM_ENOENT : s;
}

static stm_status one_step(walk *w, step_kind k)
{
    const unsigned which = (unsigned)some(w, FILES), other = (which + 1u) % FILES;
    const uint64_t ino = w->ino[which];
    uint64_t off, len;
    some_range(w, &off, &len, k >= PUNCHES && k <= INSERTS);
    stm_status s;
    switch (k) {
    case WRITES:
        if (some(w, 2u) == 0u) some_range(w, &off, &len, true);
        return stm_fs_write(w->fs, 1u, ino, off, g_in, len);
    case READS: return reads_back(w, ino, off, len);
    case READS_THAT_FAIL: return a_read_fails(w, ino, off);
    case CUTS:      return stm_fs_truncate(w->fs, 1u, ino, off);
    case PUNCHES:
        return stm_fs_fallocate(w->fs, 1u, ino, off, len, STM_FS_FALLOC_FL_PUNCH_HOLE |
                                                          STM_FS_FALLOC_FL_KEEP_SIZE);
    case ZEROES:
        return stm_fs_fallocate(w->fs, 1u, ino, off, len, STM_FS_FALLOC_FL_ZERO_RANGE);
    case COLLAPSES:
        off %= 65536u;
        s = hole_at(w, ino, off);
        return s != STM_OK ? s : stm_fs_fallocate(w->fs, 1u, ino, off, 4096u,
                                                  STM_FS_FALLOC_FL_COLLAPSE_RANGE);
    case INSERTS:
        off %= 65536u;
        s = hole_at(w, ino, off);
        return s != STM_OK ? s : stm_fs_fallocate(w->fs, 1u, ino, off + 4096u, 8192u,
                                                  STM_FS_FALLOC_FL_INSERT_RANGE);
    case CLONES:                           /* into an empty file, as the copy */
        s = file_empty(w, other);
        return s != STM_OK ? s : stm_fs_reflink(w->fs, 1u, ino, 1u, w->ino[other]);
    case COPIES: {
        /* All of it, whose size it wants: a read ends where an extent does. */
        size_t got = 1, size = 0;
        s = file_empty(w, other);
        while (s == STM_OK && got != 0u && size < MOST) {
            s = stm_fs_read(w->fs, 1u, ino, size, g_out, MOST - size, &got);
            if (s == STM_OK) size += got;
        }
        uint64_t copied = 0;
        return s != STM_OK ? s : stm_fs_copy_file_range(w->fs, 1u, ino, 0u, 1u, w->ino[other],
                                                        0u, size, &copied);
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

static bool walks(uint64_t seed, bool in_inodes)
{
    make_tmp("freed");
    stm_fs_format_opts fo = default_format_opts();
    fo.device_size_bytes = 64u * 1024u * 1024u;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs_mount_opts mo = rw_mount_opts();
    walk w = { .rnd = seed * 0x9e3779b97f4a7c15u };
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &w.fs));
    if (!w.fs) return false;
    stm_fs_set_nothing_inline_for_test(w.fs, !in_inodes);
    STM_ASSERT_OK(stm_fs_init_dataset_root(w.fs, 1u, 0755u, 0u, 0u, &w.root));
    STM_ASSERT_OK(mtc4b_install_test_params(w.fs));
    for (unsigned i = 0; i < FILES; i++) STM_ASSERT_OK(file_anew(&w, i));
    for (unsigned n = 0; n < STEPS; n++) {
        /* Every other step puts bytes there. */
        const step_kind k = n % 2u == 0u ? WRITES : (step_kind)some(&w, KINDS);
        const stm_status s = one_step(&w, k);
        if (s == STM_OK) g_did[k]++;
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

/* What it looks for, and where, is set. */
static void walks_free_nothing_of_it(bool in_inodes)
{
    memset(g_in, THE_BYTE, sizeof g_in);
    memset(g_did, 0, sizeof g_did);
    const uint64_t first = stm_test_seed();
    for (uint64_t seed = first; seed < first + SEEDS && walks(seed, in_inodes); seed++) { }
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    STM_ASSERT(stm_freed_looked_into() > 1000u);
    /* A step that never came off says nothing of what it frees. */
    unsigned never = 0;
    for (unsigned k = 0; k < KINDS; k++) {
        printf("    %s: %u\n", g_name[k], g_did[k]);
        never += g_did[k] == 0u;
    }
    STM_ASSERT_EQ(never, 0u);
    stm_freed_look_for(0u);
}

STM_TEST(freed_by_the_ways_of_a_files_bytes_has_none_of_them)
{
    stm_freed_look_for(THE_BYTE);
    walks_free_nothing_of_it(false);
}

#ifdef STM_FREED_WRAPS
STM_TEST(freed_by_the_ways_of_bytes_out_of_an_inode_has_none_either)
{
    stm_freed_look_for_in_watched(THE_BYTE);
    walks_free_nothing_of_it(true);
}
#endif

/* A write of a few bytes over the end of one extent and the beginning of another
 * reads both: what it has of the first when the second cannot be read. */
STM_TEST(freed_by_a_write_whose_second_read_fails_has_none_either)
{
    enum { HALF = 65536 };
    make_tmp("freed_w");
    stm_fs_format_opts fo = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fo));
    stm_fs_mount_opts mo = rw_mount_opts();
    walk w = { .rnd = 1u };
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mo, &w.fs));
    if (!w.fs) return;
    stm_fs_set_nothing_inline_for_test(w.fs, true);
    STM_ASSERT_OK(stm_fs_init_dataset_root(w.fs, 1u, 0755u, 0u, 0u, &w.root));
    STM_ASSERT_OK(file_empty(&w, 0));
    memset(g_in, THE_BYTE, sizeof g_in);
    for (unsigned i = 0; i < 2u; i++) {
        STM_ASSERT_OK(stm_fs_write(w.fs, 1u, w.ino[0], i * (uint64_t)HALF, g_in, HALF));
        STM_ASSERT_OK(stm_fs_commit(w.fs));
    }
    stm_sync *sync = stm_fs_sync(w.fs);
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(sync), 1u, w.ino[0], HALF, &r));
    STM_ASSERT_EQ(r.off, (uint64_t)HALF);
    const uint64_t at = stm_paddr_offset(r.paddrs[0]) * STM_UB_SIZE;
    struct stm_bdev *d = stm_fs_bdev_for_test(w.fs);
    stm_sync_dcache_drain_for_test(sync);
    stm_freed_look_for(THE_BYTE);
    stm_bdev_inject_read_range(d, at, at + STM_UB_SIZE, -1, STM_EIO);
    stm_status s = stm_fs_write(w.fs, 1u, w.ino[0], HALF - 100u, g_in, 200u);
    if (s == STM_OK) s = stm_fs_fsync(w.fs, 1u, w.ino[0], NULL);
    STM_ASSERT_ERR(s, STM_EIO);
    STM_ASSERT(stm_bdev_inject_read_range_fired(d) > 0u);
    stm_bdev_inject_read_range_clear(d);
    STM_ASSERT(stm_freed_looked_into() > 0u);
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    STM_ASSERT_OK(stm_fs_unmount(w.fs));
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    stm_freed_look_for(0u);
    unlink(g_tmp_path);
    unlink(g_key_path);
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
#ifdef STM_FREED_WRAPS
    /* This source is none of the watched ones: the linker leads its frees there. */
    void *volatile it = malloc(40);     /* or a compiler may leave all of it out */
    STM_ASSERT(it != NULL);
    if (!it) return;
    memset(it, THE_BYTE, 40);
    it = realloc(it, 80);
    STM_ASSERT_EQ(stm_freed_dirty(), 2u);
    free(it);
    STM_ASSERT_EQ(stm_freed_dirty(), 3u);
    STM_ASSERT_EQ(stm_freed_looked_into(), 2u);
    /* With the watched ones looked into alone, none of them is taken for the owner
     * of what another left in the block that it was given. */
    stm_freed_look_for_in_watched(THE_BYTE);
    it = malloc(40);
    STM_ASSERT(it != NULL);
    if (!it) return;
    memset(it, THE_BYTE, 40);
    free(it);
    it = malloc(40);
    stm_freed_free(it, __FILE__, __LINE__);
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    it = malloc(40);
    STM_ASSERT(it != NULL);
    if (!it) return;
    memset(it, THE_BYTE, 40);
    it = realloc(it, 4000);
    STM_ASSERT(it != NULL);
    if (!it) return;
    unsigned kept = 0;
    for (unsigned i = 0; i < 40u; i++) kept += ((uint8_t *)it)[i] == THE_BYTE;
    STM_ASSERT_EQ(kept, 40u);
    void *volatile next = malloc(40);
    stm_freed_free(next, __FILE__, __LINE__);
    STM_ASSERT_EQ(stm_freed_dirty(), 0u);
    stm_freed_free(it, __FILE__, __LINE__);
    STM_ASSERT_EQ(stm_freed_dirty(), 1u);
    STM_ASSERT_EQ(stm_freed_looked_into(), 3u);
#endif
    stm_freed_look_for(0u);
}

STM_TEST_MAIN("test_freed")
