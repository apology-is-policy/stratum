/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * /ctl/halt: who may read and write it, what it says, which word it takes, and
 * that the pool is committed before the daemon is asked to stop. The stop itself,
 * with a daemon and clients that stay, is in test_9p_socket.c.
 */
#include "tharness.h"
#include "test_fs_common.h"

#include <stratum/block_inject.h>
#include <stratum/ctl.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/lp9.h>
#include <stratum/types.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SYS_UID ((uid_t)4294967294u)
#define SYS_GID ((gid_t)4294967294u)

/* Stands for the daemon's stop: counts, and keeps the pool as it is on the disk at
 * that moment. */
typedef struct {
    int   calls;
    uid_t by;
    char  copy[300];
} halted;

static void on_halt(void *arg, uid_t by)
{
    halted *h = arg;
    h->calls++;
    h->by = by;
    if (!h->copy[0]) return;
    FILE *in = fopen(g_tmp_path, "rb"), *out = fopen(h->copy, "wb");
    static char buf[1u << 20];
    size_t n;
    while (in && out && (n = fread(buf, 1, sizeof buf, in)) > 0)
        if (fwrite(buf, 1, n, out) != n) break;
    if (in) fclose(in);
    if (out) fclose(out);
}

typedef struct {
    stm_fs       *fs;
    stm_ctl      *ctl;
    stm_ctl_conn *cn;
    uint64_t      ino_root;
    halted        h;
} fix;

static void fix_open(fix *f, const char *tag)
{
    memset(f, 0, sizeof *f);
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &f->fs));
    STM_ASSERT_OK(stm_fs_init_dataset_root(f->fs, 1u, 0755u, 0, 0, &f->ino_root));
    STM_ASSERT_OK(stm_fs_commit(f->fs));
    STM_ASSERT_OK(stm_ctl_create(f->fs, &f->ctl));
    STM_ASSERT_OK(stm_ctl_set_system_uid(f->ctl, SYS_UID));
    STM_ASSERT_OK(stm_ctl_set_halt(f->ctl, on_halt, &f->h));
    STM_ASSERT_OK(stm_ctl_conn_create(f->ctl, SYS_UID, SYS_GID, &f->cn));
}

static void fix_close(fix *f)
{
    stm_ctl_conn_destroy(f->cn);
    stm_ctl_destroy(f->ctl);
    STM_ASSERT_OK(stm_fs_unmount(f->fs));
    (void)unlink(g_tmp_path);
}

static stm_status walk_halt(stm_ctl *ctl, stm_ctl_conn *cn, uint64_t *path)
{
    stm_lp9_qid q = { 0 };
    stm_status rc = stm_ctl_vops()->walk(cn, stm_ctl_root(ctl), "halt", 4, &q);
    *path = q.path;
    return rc;
}

static stm_status halt_with(fix *f, const char *word, size_t len)
{
    const stm_lp9_vops *v = stm_ctl_vops();
    uint64_t path = 0;
    uint32_t wrote = 0;
    STM_ASSERT_OK(walk_halt(f->ctl, f->cn, &path));
    STM_ASSERT_OK(v->lopen(f->cn, 7u, path, STM_LP9_O_WRONLY));
    stm_status rc = v->write(f->cn, 7u, path, 0, word, (uint32_t)len, &wrote);
    v->clunk(f->cn, 7u, path);
    if (rc == STM_OK) STM_ASSERT_EQ((size_t)wrote, len);
    return rc;
}

static stm_status seek_halt(const stm_lp9_dirent *d, void *ctx)
{
    if (d->name_len == 4 && memcmp(d->name, "halt", 4) == 0) (*(int *)ctx)++;
    return STM_OK;
}

STM_TEST(halt_is_there_only_when_something_can_stop) {
    fix f;
    fix_open(&f, "halt_there");
    const stm_lp9_vops *v = stm_ctl_vops();
    uint64_t path;
    int listed = 0;
    STM_ASSERT_OK(v->readdir(f.cn, 9u, stm_ctl_root(f.ctl), 0, seek_halt, &listed));
    STM_ASSERT_EQ(listed, 1);
    STM_ASSERT_OK(walk_halt(f.ctl, f.cn, &path));

    STM_ASSERT_OK(stm_ctl_set_halt(f.ctl, NULL, NULL));
    listed = 0;
    STM_ASSERT_OK(v->readdir(f.cn, 9u, stm_ctl_root(f.ctl), 0, seek_halt, &listed));
    STM_ASSERT_EQ(listed, 0);
    STM_ASSERT_ERR(walk_halt(f.ctl, f.cn, &path), STM_ENOENT);
    STM_ASSERT_ERR(stm_ctl_set_halt(NULL, on_halt, &f.h), STM_EINVAL);
    fix_close(&f);
}

STM_TEST(halt_is_the_system_principals_alone) {
    fix f;
    fix_open(&f, "halt_who");
    const stm_lp9_vops *v = stm_ctl_vops();
    STM_ASSERT_OK(stm_ctl_set_admin_uid(f.ctl, 1000));
    uint64_t path;
    STM_ASSERT_OK(walk_halt(f.ctl, f.cn, &path));
    stm_lp9_attr a;
    STM_ASSERT_OK(v->getattr(f.cn, path, STM_LP9_GETATTR_BASIC, &a));
    STM_ASSERT_EQ(a.mode & 07777u, 0600u);
    STM_ASSERT_EQ(a.uid, (uint32_t)SYS_UID);

    static const uid_t others[] = { 0, 1000, 1001, (uid_t)-1 };
    for (size_t i = 0; i < sizeof others / sizeof others[0]; i++) {
        stm_ctl_conn *cn = NULL;
        STM_ASSERT_OK(stm_ctl_conn_create(f.ctl, others[i], 0, &cn));
        uint32_t wrote = 0;
        STM_ASSERT_ERR(v->lopen(cn, 7u, path, STM_LP9_O_RDONLY), STM_EACCES);
        STM_ASSERT_ERR(v->lopen(cn, 7u, path, STM_LP9_O_WRONLY), STM_EACCES);
        STM_ASSERT_ERR(v->write(cn, 7u, path, 0, "halt", 4, &wrote), STM_EACCES);
        stm_ctl_conn_destroy(cn);
    }
    STM_ASSERT_EQ(f.h.calls, 0);
    STM_ASSERT_OK(halt_with(&f, "halt", 4));
    STM_ASSERT_EQ(f.h.calls, 1);
    STM_ASSERT_EQ((unsigned)f.h.by, (unsigned)SYS_UID);
    fix_close(&f);
}

/* With no system principal named there is none, a peer without credentials included. */
STM_TEST(halt_is_nobodys_without_a_system_principal) {
    fix f;
    fix_open(&f, "halt_nobody");
    const stm_lp9_vops *v = stm_ctl_vops();
    STM_ASSERT_OK(stm_ctl_set_system_uid(f.ctl, (uid_t)-1));
    uint64_t path;
    STM_ASSERT_OK(walk_halt(f.ctl, f.cn, &path));
    static const uid_t who[] = { 0, SYS_UID, (uid_t)-1 };
    for (size_t i = 0; i < sizeof who / sizeof who[0]; i++) {
        stm_ctl_conn *cn = NULL;
        STM_ASSERT_OK(stm_ctl_conn_create(f.ctl, who[i], 0, &cn));
        uint32_t wrote = 0;
        STM_ASSERT_ERR(v->lopen(cn, 7u, path, STM_LP9_O_WRONLY), STM_EACCES);
        STM_ASSERT_ERR(v->write(cn, 7u, path, 0, "halt", 4, &wrote), STM_EACCES);
        stm_ctl_conn_destroy(cn);
    }
    STM_ASSERT_EQ(f.h.calls, 0);
    fix_close(&f);
}

STM_TEST(halt_reads_as_the_pid_and_is_written_through_another_open) {
    fix f;
    fix_open(&f, "halt_pid");
    const stm_lp9_vops *v = stm_ctl_vops();
    uint64_t path;
    STM_ASSERT_OK(walk_halt(f.ctl, f.cn, &path));
    STM_ASSERT_ERR(v->lopen(f.cn, 7u, path, STM_LP9_O_RDWR), STM_EACCES);
    STM_ASSERT_OK(v->lopen(f.cn, 7u, path, STM_LP9_O_RDONLY));
    char got[32] = { 0 }, want[32];
    uint32_t n = sizeof got - 1u, wrote = 0;
    STM_ASSERT_OK(v->read(f.cn, 7u, path, 0, got, &n));
    snprintf(want, sizeof want, "%ld\n", (long)getpid());
    STM_ASSERT_EQ((size_t)n, strlen(want));
    STM_ASSERT_MEM_EQ(got, want, n);
    STM_ASSERT_ERR(v->write(f.cn, 7u, path, 0, "halt", 4, &wrote), STM_EACCES);
    v->clunk(f.cn, 7u, path);
    STM_ASSERT_EQ(f.h.calls, 0);
    fix_close(&f);
}

STM_TEST(halt_takes_one_word) {
    fix f;
    fix_open(&f, "halt_word");
    static const char *const bad[] = { "", "h", "hal", "halt ", "halt\n\n", " halt", "HALT", "haltx", "stop" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        STM_ASSERT_ERR(halt_with(&f, bad[i], strlen(bad[i])), STM_EINVAL);
    STM_ASSERT_EQ(f.h.calls, 0);
    STM_ASSERT_OK(halt_with(&f, "halt\n", 5));
    STM_ASSERT_OK(halt_with(&f, "halt", 4));
    STM_ASSERT_EQ(f.h.calls, 2);
    fix_close(&f);
}

/* The pool as it lies on the disk when the daemon is asked to stop holds what was
 * written before. */
STM_TEST(halt_commits_before_it_stops) {
    fix f;
    fix_open(&f, "halt_commit");
    uint64_t ino = 0;
    static uint8_t data[8192];
    memset(data, 0x5a, sizeof data);
    STM_ASSERT_OK(stm_fs_create_file(f.fs, 1u, f.ino_root, (const uint8_t *)"last", 4,
                                     0600u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_write(f.fs, 1u, ino, 0, data, sizeof data));
    snprintf(f.h.copy, sizeof f.h.copy, "%s.halted", g_tmp_path);
    STM_ASSERT_OK(halt_with(&f, "halt", 4));
    STM_ASSERT_EQ(f.h.calls, 1);
    char copy[sizeof f.h.copy];
    memcpy(copy, f.h.copy, sizeof copy);
    fix_close(&f);

    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    uint64_t root = f.ino_root, found = 0;
    static uint8_t got[sizeof data];
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_mount(copy, &mopts, &fs));
    STM_ASSERT_OK(stm_fs_lookup(fs, 1u, root, (const uint8_t *)"last", 4, &found));
    STM_ASSERT_OK(stm_fs_read(fs, 1u, found, 0, got, sizeof got, &n));
    STM_ASSERT_EQ(n, sizeof got);
    STM_ASSERT_MEM_EQ(got, data, sizeof got);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    (void)unlink(copy);
}

/* An answered write that a flush had to drop is not on the disk, so halt does not say
 * that all is. It says so once: the bytes are gone, and the rest is saved. Whether its
 * own flush dropped the run or an earlier one did is the same. */
STM_TEST(halt_says_once_that_a_write_was_lost) {
    for (int earlier = 0; earlier < 2; earlier++) {
        fix f;
        fix_open(&f, earlier ? "halt_lost_before" : "halt_lost");
        uint64_t ino = 0;
        static uint8_t data[8192];
        memset(data, 0x5a, sizeof data);
        STM_ASSERT_OK(stm_fs_create_file(f.fs, 1u, f.ino_root, (const uint8_t *)"lost", 4,
                                         0600u, 0, 0, &ino));
        STM_ASSERT_OK(stm_fs_write(f.fs, 1u, ino, 0, data, sizeof data));
        STM_ASSERT_OK(stm_fs_commit(f.fs));
        for (int round = 0; round < 2; round++) {
            STM_ASSERT_OK(stm_fs_write(f.fs, 1u, ino, 5u, data, 100u));
            stm_fs_fail_drains_for_test(f.fs, STM_ECORRUPT);
            if (earlier) STM_ASSERT_OK(stm_fs_commit(f.fs));
            else         STM_ASSERT_ERR(halt_with(&f, "halt", 4), STM_EIO);
            stm_fs_fail_drains_for_test(f.fs, STM_OK);
            if (earlier) STM_ASSERT_ERR(halt_with(&f, "halt", 4), STM_EIO);
            STM_ASSERT_EQ(f.h.calls, round);
            STM_ASSERT_OK(halt_with(&f, "halt", 4));
            STM_ASSERT_EQ(f.h.calls, round + 1);
        }
        /* The file's own report and the unmount's are still to be made. */
        if (earlier) STM_ASSERT_ERR(stm_fs_fsync(f.fs, 1u, ino, NULL), STM_EIO);
        stm_ctl_conn_destroy(f.cn);
        stm_ctl_destroy(f.ctl);
        STM_ASSERT_ERR(stm_fs_unmount(f.fs), earlier ? STM_OK : STM_EIO);
        (void)unlink(g_tmp_path);
    }
}

/* A loss that the file's own fsync has reported is no news to halt. */
STM_TEST(halt_does_not_repeat_what_an_fsync_said) {
    fix f;
    fix_open(&f, "halt_told");
    uint64_t ino = 0;
    static uint8_t data[8192];
    STM_ASSERT_OK(stm_fs_create_file(f.fs, 1u, f.ino_root, (const uint8_t *)"told", 4,
                                     0600u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_write(f.fs, 1u, ino, 0, data, sizeof data));
    STM_ASSERT_OK(stm_fs_commit(f.fs));
    STM_ASSERT_OK(stm_fs_write(f.fs, 1u, ino, 5u, data, 100u));
    stm_fs_fail_drains_for_test(f.fs, STM_ECORRUPT);
    STM_ASSERT_ERR(stm_fs_fsync(f.fs, 1u, ino, NULL), STM_EIO);
    stm_fs_fail_drains_for_test(f.fs, STM_OK);
    STM_ASSERT_OK(halt_with(&f, "halt", 4));
    STM_ASSERT_EQ(f.h.calls, 1);
    fix_close(&f);
}

/* 256 files hold a report. One more evicts one that nobody has made, and halt says
 * that one too. */
STM_TEST(halt_says_that_a_write_was_lost_when_its_report_was_evicted) {
    fix f;
    fix_open(&f, "halt_evicted");
    static uint64_t inos[257];
    static uint8_t data[4096];
    memset(data, 0x5a, sizeof data);
    for (uint32_t i = 0; i < 257u; i++) {
        char name[16];
        int n = snprintf(name, sizeof name, "f%u", i);
        STM_ASSERT_OK(stm_fs_create_file(f.fs, 1u, f.ino_root, (const uint8_t *)name, (uint8_t)n,
                                         0600u, 0, 0, &inos[i]));
        STM_ASSERT_OK(stm_fs_write(f.fs, 1u, inos[i], 0, data, sizeof data));
    }
    STM_ASSERT_OK(stm_fs_commit(f.fs));
    for (uint32_t i = 0; i < 257u; i++) {
        STM_ASSERT_OK(stm_fs_write(f.fs, 1u, inos[i], 5u, data, 100u));
        if (i % 16u != 0u) continue;        /* few at a time: a write may flush the buffer itself */
        stm_fs_fail_drains_for_test(f.fs, STM_ECORRUPT);
        STM_ASSERT_OK(stm_fs_commit(f.fs));
        stm_fs_fail_drains_for_test(f.fs, STM_OK);
    }
    uint32_t told = 0;
    for (uint32_t i = 0; i < 257u; i++) told += stm_fs_fsync(f.fs, 1u, inos[i], NULL) == STM_EIO;
    STM_ASSERT_EQ(told, 256u);
    STM_ASSERT_ERR(halt_with(&f, "halt", 4), STM_EIO);
    STM_ASSERT_EQ(f.h.calls, 0);
    STM_ASSERT_OK(halt_with(&f, "halt", 4));
    STM_ASSERT_EQ(f.h.calls, 1);
    stm_ctl_conn_destroy(f.cn);
    stm_ctl_destroy(f.ctl);
    STM_ASSERT_ERR(stm_fs_unmount(f.fs), STM_EIO);
    (void)unlink(g_tmp_path);
}

/* A read-only daemon has nothing to save, and stops. */
STM_TEST(halt_stops_a_read_only_daemon) {
    fix f;
    fix_open(&f, "halt_ro");
    stm_ctl_conn_destroy(f.cn);
    stm_ctl_destroy(f.ctl);
    STM_ASSERT_OK(stm_fs_unmount(f.fs));
    stm_fs_mount_opts mopts = rw_mount_opts();
    mopts.read_only = true;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &f.fs));
    STM_ASSERT_ERR(stm_fs_commit(f.fs), STM_EROFS);
    STM_ASSERT_OK(stm_ctl_create(f.fs, &f.ctl));
    STM_ASSERT_OK(stm_ctl_set_system_uid(f.ctl, SYS_UID));
    STM_ASSERT_OK(stm_ctl_set_halt(f.ctl, on_halt, &f.h));
    STM_ASSERT_OK(stm_ctl_conn_create(f.ctl, SYS_UID, SYS_GID, &f.cn));
    STM_ASSERT_OK(halt_with(&f, "halt", 4));
    STM_ASSERT_EQ(f.h.calls, 1);
    fix_close(&f);
}

STM_TEST(halt_whose_commit_fails_stops_nothing) {
    fix f;
    fix_open(&f, "halt_fails");
    uint64_t ino = 0;
    STM_ASSERT_OK(stm_fs_create_file(f.fs, 1u, f.ino_root, (const uint8_t *)"last", 4,
                                     0600u, 0, 0, &ino));
    stm_bdev *d = stm_fs_bdev_for_test(f.fs);
    const uint32_t fired = stm_bdev_inject_fired_count(d);
    stm_bdev_inject_fail_after(d, 1);
    const stm_status rc = halt_with(&f, "halt", 4);
    stm_bdev_inject_fail_after(d, 0);
    STM_ASSERT_EQ(stm_bdev_inject_fired_count(d), fired + 1u);
    STM_ASSERT_TRUE(rc != STM_OK && rc != STM_EROFS);
    STM_ASSERT_EQ(f.h.calls, 0);
    /* That commit wedged the pool, and every later answer says that it is final. */
    STM_ASSERT_ERR(halt_with(&f, "halt", 4), STM_EROFS);
    STM_ASSERT_ERR(halt_with(&f, "halt", 4), STM_EROFS);
    STM_ASSERT_EQ(f.h.calls, 0);
    stm_ctl_conn_destroy(f.cn);
    stm_ctl_destroy(f.ctl);
    (void)stm_fs_unmount(f.fs);
    (void)unlink(g_tmp_path);
}

STM_TEST_MAIN("ctl_halt")
