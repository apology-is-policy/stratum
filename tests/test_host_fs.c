/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * host_fs: a name is served only while it leads to the file it was walked
 * to, and one session may walk any number of files.
 */
#include "tharness.h"

#include <stratum/host_fs.h>
#include <stratum/host_fs_testing.h>
#include <stratum/lp9.h>
#include <stratum/types.h>

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct {
    char root[64];
    stm_host_fs *h;
    const stm_lp9_vops *v;
} fixture;

static bool fixture_open(fixture *f)
{
    memset(f, 0, sizeof *f);
    snprintf(f->root, sizeof f->root, "%s/host-fs-test-XXXXXX", stm_test_dir());
    if (!mkdtemp(f->root)) return false;
    f->v = stm_host_fs_vops();
    return stm_host_fs_create(f->root, &f->h) == STM_OK;
}

static void at(const fixture *f, const char *rel, char *out, size_t cap)
{
    snprintf(out, cap, "%s/%s", f->root, rel);
}

static bool put(const fixture *f, const char *rel, const char *body)
{
    char p[256];
    at(f, rel, p, sizeof p);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    size_t n = strlen(body);
    bool ok = write(fd, body, n) == (ssize_t)n;
    return close(fd) == 0 && ok;
}

static bool sub(const fixture *f, const char *rel)
{
    char p[256];
    at(f, rel, p, sizeof p);
    return mkdir(p, 0755) == 0;
}

static bool move(const fixture *f, const char *from, const char *to)
{
    char a[256], b[256];
    at(f, from, a, sizeof a);
    at(f, to, b, sizeof b);
    return rename(a, b) == 0;
}

static void gone(const fixture *f, const char *rel)
{
    char p[256];
    at(f, rel, p, sizeof p);
    if (unlink(p) < 0) (void)rmdir(p);
}

static stm_status walk(const fixture *f, uint64_t dir, const char *name, uint64_t *out)
{
    stm_lp9_qid q;
    memset(&q, 0, sizeof q);
    stm_status rc = f->v->walk(f->h, dir, name, strlen(name), &q);
    *out = q.path;
    return rc;
}

/* One whole listing of `dir` as a client makes it: open, read, clunk. */
static stm_status list_dir(const fixture *f, uint64_t dir, stm_lp9_dirent_cb cb, void *ctx)
{
    enum { FID = 900 };
    stm_status rc = f->v->lopen(f->h, FID, dir, 0);
    if (rc == STM_OK) rc = f->v->readdir(f->h, FID, dir, 0, cb, ctx);
    f->v->clunk(f->h, FID, dir);
    return rc;
}

typedef struct {
    char names[256];
} listing;

static stm_status collect(const stm_lp9_dirent *e, void *ctx)
{
    listing *l = ctx;
    size_t have = strlen(l->names);
    snprintf(l->names + have, sizeof l->names - have, "%s%s", have ? "," : "", e->name);
    return STM_OK;
}

STM_TEST(host_fs_walks_more_files_than_its_names_fit)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    enum { FILES = 5000 };
    STM_ASSERT_TRUE(sub(&f, "many"));
    char rel[64];
    for (int i = 0; i < FILES; i++) {
        snprintf(rel, sizeof rel, "many/f%d", i);
        bool made = put(&f, rel, "");
        STM_ASSERT_TRUE(made);
        if (!made) break;
    }
    uint64_t root = stm_host_fs_root(f.h), many = 0, q = 0;
    STM_ASSERT_OK(walk(&f, root, "many", &many));
    /* What slate does for a listing: read the directory, then walk each entry. */
    listing ignored;
    memset(&ignored, 0, sizeof ignored);
    STM_ASSERT_OK(list_dir(&f, many, collect, &ignored));
    int walked = 0;
    stm_status last = STM_OK;
    for (int i = 0; i < FILES; i++) {
        snprintf(rel, sizeof rel, "f%d", i);
        last = walk(&f, many, rel, &q);
        if (last != STM_OK) break;
        walked++;
    }
    STM_ASSERT_EQ(walked, FILES);
    STM_ASSERT_OK(last);
    /* The first files' names were dropped to make room: walked again, they serve. */
    stm_lp9_attr attr;
    STM_ASSERT_OK(walk(&f, many, "f0", &q));
    STM_ASSERT_OK(f.v->getattr(f.h, q, 0, &attr));
    STM_ASSERT_TRUE(sub(&f, "later"));
    STM_ASSERT_OK(walk(&f, root, "later", &q));
    STM_ASSERT_OK(f.v->getattr(f.h, root, 0, &attr));

    for (int i = 0; i < FILES; i++) {
        snprintf(rel, sizeof rel, "many/f%d", i);
        gone(&f, rel);
    }
    gone(&f, "many");
    gone(&f, "later");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

STM_TEST(host_fs_a_renamed_directory_lists_by_its_new_name)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    uint64_t root = stm_host_fs_root(f.h), x = 0, y = 0;
    STM_ASSERT_TRUE(sub(&f, "x") && put(&f, "x/a", "a"));
    STM_ASSERT_OK(walk(&f, root, "x", &x));
    listing l;
    memset(&l, 0, sizeof l);
    STM_ASSERT_OK(list_dir(&f, x, collect, &l));
    STM_ASSERT_TRUE(strcmp(l.names, "a") == 0);

    /* mv x y; mkdir x: y is the directory that holds a, x is a new one holding b. */
    STM_ASSERT_TRUE(move(&f, "x", "y"));
    STM_ASSERT_TRUE(sub(&f, "x") && put(&f, "x/b", "b"));
    STM_ASSERT_OK(walk(&f, root, "y", &y));
    STM_ASSERT_EQ(y, x);
    memset(&l, 0, sizeof l);
    STM_ASSERT_OK(list_dir(&f, y, collect, &l));
    if (strcmp(l.names, "a") != 0) stm_test_info("y lists \"%s\"", l.names);
    STM_ASSERT_TRUE(strcmp(l.names, "a") == 0);

    gone(&f, "y/a");
    gone(&f, "x/b");
    gone(&f, "y");
    gone(&f, "x");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* A directory's name gone stale lists nothing, though nothing walked it since. */
STM_TEST(host_fs_a_stale_directory_name_lists_nothing)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    uint64_t root = stm_host_fs_root(f.h), x = 0;
    STM_ASSERT_TRUE(sub(&f, "x") && put(&f, "x/a", "a"));
    STM_ASSERT_OK(walk(&f, root, "x", &x));
    listing l;
    memset(&l, 0, sizeof l);
    STM_ASSERT_OK(list_dir(&f, x, collect, &l));
    STM_ASSERT_TRUE(strcmp(l.names, "a") == 0);

    STM_ASSERT_TRUE(move(&f, "x", "y"));
    STM_ASSERT_TRUE(sub(&f, "x") && put(&f, "x/b", "b"));
    memset(&l, 0, sizeof l);
    STM_ASSERT_ERR(list_dir(&f, x, collect, &l), STM_ENOENT);
    if (l.names[0]) stm_test_info("x lists \"%s\"", l.names);
    STM_ASSERT_TRUE(l.names[0] == '\0');

    gone(&f, "y/a");
    gone(&f, "x/b");
    gone(&f, "y");
    gone(&f, "x");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

typedef struct {
    uint64_t last_cookie;
    int entries;
    int other_dev;          /* entries whose qid.path carries a tag of its own */
} tally;

static stm_status count_entry(const stm_lp9_dirent *e, void *ctx)
{
    tally *t = ctx;
    t->entries++;
    t->last_cookie = e->cookie;
    if (e->qid.path >> 48) t->other_dev++;
    return STM_OK;
}

enum { PAGE_FILES = 600 };

typedef struct {
    uint8_t  seen[PAGE_FILES + 1];      /* by number: "f0".. and "f600" */
    int      last, prev;                /* the last entry taken, the one before */
    int      types_wrong;
    uint32_t room;
    uint64_t cookie;
} page;

static stm_status take_page(const stm_lp9_dirent *e, void *ctx)
{
    page *p = ctx;
    if (p->room == 0) return STM_ENOMEM;
    p->room--;
    const int n = atoi(e->name + 1);
    if (e->name[0] == 'f' && n >= 0 && n <= PAGE_FILES) p->seen[n]++;
    p->prev = p->last;
    p->last = n;
    if (e->dt_type != 8u) p->types_wrong++;
    STM_ASSERT_TRUE(e->cookie > p->cookie);
    p->cookie = e->cookie;
    return STM_OK;
}

/* A directory changed between two replies of its listing: every file there
 * throughout is listed once. A listing from the start sees the change. Two
 * listed names go and one comes: with one of each, a name that comes in before
 * the place reached would hide a listing that kept its place by position. */
STM_TEST(host_fs_a_listing_is_whole_while_its_directory_changes)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    char rel[64];
    bool made = sub(&f, "d");
    for (int i = 0; made && i < PAGE_FILES; i++) {
        snprintf(rel, sizeof rel, "d/f%d", i);
        made = put(&f, rel, "");
    }
    STM_ASSERT_TRUE(made);
    uint64_t d = 0;
    STM_ASSERT_OK(walk(&f, stm_host_fs_root(f.h), "d", &d));
    STM_ASSERT_OK(f.v->lopen(f.h, 5, d, 0));

    page p;
    memset(&p, 0, sizeof p);
    p.room = 100;
    STM_ASSERT_ERR(f.v->readdir(f.h, 5, d, 0, take_page, &p), STM_ENOMEM);
    const int listed = p.last, before = p.prev;
    /* Two not listed yet: a listing that ended at one of them could have
     * ended there anyway, the other then being before its end. */
    int unlisted = 0, unlisted2 = PAGE_FILES - 1;
    while (unlisted < PAGE_FILES && p.seen[unlisted]) unlisted++;
    while (unlisted2 > 0 && p.seen[unlisted2]) unlisted2--;
    STM_ASSERT(unlisted < unlisted2);
    snprintf(rel, sizeof rel, "d/f%d", listed);
    gone(&f, rel);
    snprintf(rel, sizeof rel, "d/f%d", before);
    gone(&f, rel);
    snprintf(rel, sizeof rel, "d/f%d", unlisted);
    gone(&f, rel);
    snprintf(rel, sizeof rel, "d/f%d", unlisted2);
    gone(&f, rel);
    STM_ASSERT_TRUE(put(&f, "d/f600", ""));

    stm_status rc = STM_ENOMEM;
    for (int pages = 0; rc == STM_ENOMEM && pages < 10; pages++) {
        p.room = 100;
        rc = f.v->readdir(f.h, 5, d, p.cookie, take_page, &p);
    }
    STM_ASSERT_OK(rc);
    int wrong = 0;
    for (int i = 0; i < PAGE_FILES; i++) {
        const int want = i == unlisted || i == unlisted2 ? 0 : 1;
        if (p.seen[i] != want && wrong++ < 4)
            stm_test_info("f%d listed %d times", i, p.seen[i]);
    }
    STM_ASSERT_EQ(wrong, 0);
    STM_ASSERT_EQ(p.types_wrong, 0);

    /* rewinddir: the same open directory, from the start. */
    memset(&p, 0, sizeof p);
    p.room = 2 * PAGE_FILES;
    STM_ASSERT_OK(f.v->readdir(f.h, 5, d, 0, take_page, &p));
    wrong = 0;
    for (int i = 0; i <= PAGE_FILES; i++)
        if (p.seen[i] !=
            (i == listed || i == before || i == unlisted || i == unlisted2
                 ? 0 : 1)) wrong++;
    STM_ASSERT_EQ(wrong, 0);
    f.v->clunk(f.h, 5, d);

    for (int i = 0; i <= PAGE_FILES; i++) {
        snprintf(rel, sizeof rel, "d/f%d", i);
        gone(&f, rel);
    }
    gone(&f, "d");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* A directory whose read fails lists the names it gave, then the error, and
 * a resume from the last of them meets the error again. */
STM_TEST(host_fs_a_directory_that_cannot_be_read_on_says_so_after_its_names)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    STM_ASSERT_TRUE(put(&f, "f1", "") && put(&f, "f2", "") && put(&f, "f3", ""));
    const uint64_t root = stm_host_fs_root(f.h);
    stm_host_fs_set_names_fail_at_for_test(f.h, 2u);
    STM_ASSERT_OK(f.v->lopen(f.h, 5, root, 0));
    page p;
    memset(&p, 0, sizeof p);
    p.room = 9;
    STM_ASSERT_ERR(f.v->readdir(f.h, 5, root, 0, take_page, &p), STM_EIO);
    STM_ASSERT_EQ(p.room, 7u);
    STM_ASSERT_ERR(f.v->readdir(f.h, 5, root, p.cookie, take_page, &p), STM_EIO);
    STM_ASSERT_EQ(p.room, 7u);
    stm_host_fs_set_names_fail_at_for_test(f.h, 0);
    STM_ASSERT_OK(f.v->readdir(f.h, 5, root, 0, count_entry, &(tally){ 0 }));
    f.v->clunk(f.h, 5, root);

    gone(&f, "f1");
    gone(&f, "f2");
    gone(&f, "f3");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* When the names fill, old ones go: never one used lately, nor one behind an
 * open fid. "recent" is touched every EVERY walks and must keep its name; f0,
 * walked once at the start, must lose its own, or nothing was dropped. */
STM_TEST(host_fs_drops_only_names_unused_lately_and_unopened)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    enum { FILES = 5000, EVERY = 50 };
    STM_ASSERT_TRUE(sub(&f, "held") && put(&f, "held/a", "a"));
    STM_ASSERT_TRUE(put(&f, "recent", "r"));
    STM_ASSERT_TRUE(sub(&f, "many"));
    char rel[64];
    bool made = true;
    for (int i = 0; made && i < FILES; i++) {
        snprintf(rel, sizeof rel, "many/f%d", i);
        made = put(&f, rel, "");
    }
    STM_ASSERT_TRUE(made);
    uint64_t root = stm_host_fs_root(f.h), held = 0, many = 0, recent = 0, first = 0, q = 0;
    STM_ASSERT_OK(walk(&f, root, "held", &held));
    STM_ASSERT_OK(f.v->lopen(f.h, 3, held, 0));
    STM_ASSERT_OK(walk(&f, root, "recent", &recent));
    STM_ASSERT_OK(walk(&f, root, "many", &many));
    STM_ASSERT_OK(walk(&f, many, "f0", &first));
    stm_lp9_attr attr;
    int walked = 1, lost_at = -1;
    stm_status last = STM_OK;
    for (int i = 1; made && i < FILES; i++) {
        snprintf(rel, sizeof rel, "f%d", i);
        last = walk(&f, many, rel, &q);
        if (last != STM_OK) break;
        walked++;
        if (i % EVERY == 0 && f.v->getattr(f.h, recent, 0, &attr) != STM_OK) {
            lost_at = i;
            break;
        }
    }
    STM_ASSERT_OK(last);
    STM_ASSERT_EQ(lost_at, -1);
    STM_ASSERT_EQ(walked, FILES);
    STM_ASSERT_ERR(f.v->getattr(f.h, first, 0, &attr), STM_ENOENT);
    STM_ASSERT_OK(f.v->getattr(f.h, held, 0, &attr));
    listing l;
    memset(&l, 0, sizeof l);
    STM_ASSERT_OK(f.v->readdir(f.h, 3, held, 0, collect, &l));
    STM_ASSERT_TRUE(strcmp(l.names, "a") == 0);
    f.v->clunk(f.h, 3, held);

    for (int i = 0; i < FILES; i++) {
        snprintf(rel, sizeof rel, "many/f%d", i);
        gone(&f, rel);
    }
    gone(&f, "many");
    gone(&f, "held/a");
    gone(&f, "held");
    gone(&f, "recent");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

STM_TEST(host_fs_a_name_that_leads_elsewhere_is_refused)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    uint64_t root = stm_host_fs_root(f.h), qf = 0, qg = 0;
    STM_ASSERT_TRUE(put(&f, "log", "old"));
    STM_ASSERT_OK(walk(&f, root, "log", &qf));

    /* mv log log.1; a new log: the walked file is log.1 now. */
    STM_ASSERT_TRUE(move(&f, "log", "log.1"));
    STM_ASSERT_TRUE(put(&f, "log", "new"));
    stm_lp9_attr attr;
    STM_ASSERT_ERR(f.v->getattr(f.h, qf, 0, &attr), STM_ENOENT);
    STM_ASSERT_ERR(f.v->lopen(f.h, 7, qf, 0), STM_ENOENT);
    f.v->clunk(f.h, 7, qf);

    STM_ASSERT_OK(walk(&f, root, "log.1", &qg));
    STM_ASSERT_EQ(qg, qf);
    STM_ASSERT_OK(f.v->lopen(f.h, 8, qg, 0));
    char buf[16] = {0};
    uint32_t n = sizeof buf - 1;
    STM_ASSERT_OK(f.v->read(f.h, 8, qg, 0, buf, &n));
    STM_ASSERT_EQ(n, 3);
    STM_ASSERT_TRUE(memcmp(buf, "old", 3) == 0);
    f.v->clunk(f.h, 8, qg);

    gone(&f, "log");
    gone(&f, "log.1");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

typedef struct {
    int count;
    char names[8][STM_LP9_NAME_MAX + 1];
} names_seen;

static stm_status gather(const stm_lp9_dirent *e, void *ctx)
{
    names_seen *n = ctx;
    if (n->count < 8) memcpy(n->names[n->count++], e->name, (size_t)e->name_len + 1u);
    return STM_OK;
}

STM_TEST(host_fs_a_name_too_long_for_9p_is_no_siblings_name)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    /* 100 euro signs (300 bytes; APFS takes it) and, beside it, its 255-byte cut. */
    char longname[301], cut[256], p[512];
    for (int i = 0; i < 100; i++) memcpy(longname + 3 * i, "\xE2\x82\xAC", 3);
    longname[300] = '\0';
    memcpy(cut, longname, 255);
    cut[255] = '\0';
    snprintf(p, sizeof p, "%s/%s", f.root, longname);
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        stm_test_info("no 300-byte name on this filesystem (%s): nothing to list", strerror(errno));
    } else {
        (void)close(fd);
        snprintf(p, sizeof p, "%s/%s", f.root, cut);
        fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
        STM_ASSERT_TRUE(fd >= 0);
        if (fd >= 0) (void)close(fd);
        names_seen seen;
        memset(&seen, 0, sizeof seen);
        uint64_t root = stm_host_fs_root(f.h), q = 0;
        STM_ASSERT_OK(list_dir(&f, root, gather, &seen));
        STM_ASSERT_EQ(seen.count, 2);
        int cuts = 0, stand_ins = 0;
        for (int i = 0; i < seen.count; i++) {
            size_t n = strlen(seen.names[i]);
            if (strcmp(seen.names[i], cut) == 0) cuts++;
            if (n >= 3 && memcmp(seen.names[i] + n - 3, "\xEF\xBF\xBD", 3) == 0) {
                stand_ins++;
                STM_ASSERT_ERR(walk(&f, root, seen.names[i], &q), STM_ENOENT);
            }
        }
        /* Only the real sibling is listed under the cut name. */
        STM_ASSERT_EQ(cuts, 1);
        STM_ASSERT_EQ(stand_ins, 1);
        (void)unlink(p);
        snprintf(p, sizeof p, "%s/%s", f.root, longname);
        (void)unlink(p);
    }
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* The cut steps back to a character's first byte. Byte 252 of "a" and 100 euro
 * signs falls inside a character, which it never does in euro signs alone. */
STM_TEST(host_fs_a_long_name_is_cut_where_a_character_starts)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    char longname[302], p[512];
    longname[0] = 'a';
    for (int i = 0; i < 100; i++) memcpy(longname + 1 + 3 * i, "\xE2\x82\xAC", 3);
    longname[301] = '\0';
    snprintf(p, sizeof p, "%s/%s", f.root, longname);
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        stm_test_info("no 301-byte name on this filesystem (%s): nothing to cut", strerror(errno));
    } else {
        (void)close(fd);
        names_seen seen;
        memset(&seen, 0, sizeof seen);
        STM_ASSERT_OK(list_dir(&f, stm_host_fs_root(f.h), gather, &seen));
        STM_ASSERT_EQ(seen.count, 1);
        const char *got = seen.names[0];
        size_t n = strlen(got);
        /* "a", 83 whole euro signs, then U+FFFD. */
        STM_ASSERT_EQ(n, (size_t)(1 + 3 * 83 + 3));
        STM_ASSERT_TRUE(n >= 3 && memcmp(got, longname, n - 3) == 0);
        STM_ASSERT_TRUE(n >= 3 && memcmp(got + n - 3, "\xEF\xBF\xBD", 3) == 0);
        (void)unlink(p);
    }
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* A walk binds the file a link-free path names: links inside the root, as a leaf
 * or between the root and the leaf, still walk. */
STM_TEST(host_fs_walks_links_that_stay_inside)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    char a[256], b[256];
    STM_ASSERT_TRUE(sub(&f, "d") && put(&f, "d/x", "x"));
    at(&f, "sd", a, sizeof a);
    STM_ASSERT_EQ(symlink("d", a), 0);
    at(&f, "d/lx", b, sizeof b);
    STM_ASSERT_EQ(symlink("x", b), 0);
    uint64_t root = stm_host_fs_root(f.h), sd = 0, d = 0, x = 0, lx = 0, q = 0;
    stm_lp9_attr attr;
    STM_ASSERT_OK(walk(&f, root, "d", &d));
    STM_ASSERT_OK(walk(&f, d, "x", &x));
    /* Through the link sd: the same directory and file. */
    STM_ASSERT_OK(walk(&f, root, "sd", &sd));
    STM_ASSERT_OK(walk(&f, sd, "x", &q));
    STM_ASSERT_EQ(q, x);
    STM_ASSERT_OK(f.v->getattr(f.h, q, 0, &attr));
    /* A link leaf, reached directly and through sd. */
    STM_ASSERT_OK(walk(&f, d, "lx", &lx));
    STM_ASSERT_TRUE(lx != x);
    STM_ASSERT_OK(f.v->getattr(f.h, lx, 0, &attr));
    STM_ASSERT_OK(walk(&f, sd, "lx", &q));
    STM_ASSERT_EQ(q, lx);

    (void)unlink(b);
    (void)unlink(a);
    gone(&f, "d/x");
    gone(&f, "d");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

STM_TEST(host_fs_opens_no_fifo)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    char p[256];
    at(&f, "pipe", p, sizeof p);
    STM_ASSERT_TRUE(mkfifo(p, 0644) == 0);
    uint64_t root = stm_host_fs_root(f.h), q = 0;
    STM_ASSERT_OK(walk(&f, root, "pipe", &q));
    /* With no writer, an open of a FIFO blocks: the server would stop. */
    STM_ASSERT_ERR(f.v->lopen(f.h, 9, q, 0), STM_EINVAL);
    f.v->clunk(f.h, 9, q);

    gone(&f, "pipe");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

typedef struct {
    const char *want;
    stm_lp9_qid q;
    int seen;
} qid_of_name;

static stm_status find_qid(const stm_lp9_dirent *e, void *ctx)
{
    qid_of_name *w = ctx;
    if (strcmp(e->name, w->want) == 0) {
        w->q = e->qid;
        w->seen++;
    }
    return STM_OK;
}

static uint64_t ino_of(const fixture *f, const char *rel)
{
    char p[256];
    if (rel) at(f, rel, p, sizeof p);
    else snprintf(p, sizeof p, "%s", f->root);
    struct stat st;
    return lstat(p, &st) == 0 ? (uint64_t)st.st_ino : 0;
}

static uint64_t dev_of_root(const fixture *f)
{
    struct stat st;
    return lstat(f->root, &st) == 0 ? (uint64_t)st.st_dev : 0;
}

/* On one device with inode numbers below 2^48, a qid.path is the inode
 * number: the root's (dev, 0) holds tag 0. */
STM_TEST(host_fs_a_files_qid_path_is_its_inode_number)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    STM_ASSERT_TRUE(put(&f, "a", "x"));
    STM_ASSERT_TRUE(sub(&f, "d"));
    uint64_t ia = ino_of(&f, "a"), id = ino_of(&f, "d"), ir = ino_of(&f, NULL);
    STM_ASSERT_TRUE(ia != 0 && id != 0 && ir != 0);
    STM_ASSERT_TRUE(ia >> 48 == 0 && id >> 48 == 0 && ir >> 48 == 0);

    uint64_t root = stm_host_fs_root(f.h), qa = 0, qd = 0;
    STM_ASSERT_EQ(root, ir);
    STM_ASSERT_OK(walk(&f, root, "a", &qa));
    STM_ASSERT_EQ(qa, ia);
    STM_ASSERT_OK(walk(&f, root, "d", &qd));
    STM_ASSERT_EQ(qd, id);
    qid_of_name w = { .want = "a" };
    STM_ASSERT_OK(list_dir(&f, root, find_qid, &w));
    STM_ASSERT_EQ(w.seen, 1);
    STM_ASSERT_EQ(w.q.path, ia);

    gone(&f, "a");
    gone(&f, "d");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* (dev << 32) ^ ino gave a file with inode 2^32 + 7 the qid of inode 7
 * on the next device; each (dev, ino >> 48) now has a tag of its own. */
STM_TEST(host_fs_files_the_old_fold_merged_have_qids_of_their_own)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    uint64_t d = dev_of_root(&f), wide = (UINT64_C(1) << 32) | 7u;
    STM_ASSERT_EQ((d << 32) ^ wide, ((d ^ 1u) << 32) ^ UINT64_C(7));

    uint64_t q1 = 0, q2 = 0, q3 = 0, q4 = 0, q5 = 0;
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d, wide, &q1));
    STM_ASSERT_EQ(q1, wide);
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d ^ 1u, 7u, &q2));
    STM_ASSERT_EQ(q2, (UINT64_C(1) << 48) | 7u);
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d, (UINT64_C(1) << 48) | 7u, &q3));
    STM_ASSERT_EQ(q3, (UINT64_C(2) << 48) | 7u);
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d, 7u, &q4));
    STM_ASSERT_EQ(q4, UINT64_C(7));
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d ^ 1u, 7u, &q5));
    STM_ASSERT_EQ(q5, q2);
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d, UINT64_MAX, &q5));
    STM_ASSERT_EQ(q5, (UINT64_C(3) << 48) | ((UINT64_C(1) << 48) - 1u));

    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

STM_TEST(host_fs_a_file_needing_a_tag_past_the_last_answers_enfile)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    STM_ASSERT_TRUE(put(&f, "a", "x"));
    uint64_t d = dev_of_root(&f), q = 0;
    STM_ASSERT_ERR(stm_host_fs_set_qid_tags_for_test(f.h, 65537u), STM_EINVAL);
    STM_ASSERT_OK(stm_host_fs_set_qid_tags_for_test(f.h, 2u));
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d ^ 1u, 1u, &q));
    STM_ASSERT_EQ(q, (UINT64_C(1) << 48) | 1u);
    STM_ASSERT_ERR(stm_host_fs_qid_for_test(f.h, d ^ 2u, 1u, &q), STM_ENFILE);
    STM_ASSERT_ERR(stm_host_fs_set_qid_tags_for_test(f.h, 1u), STM_EINVAL);
    /* The tags given still answer, and so does every file they cover. */
    STM_ASSERT_OK(stm_host_fs_qid_for_test(f.h, d ^ 1u, 99u, &q));
    STM_ASSERT_EQ(q, (UINT64_C(1) << 48) | 99u);
    uint64_t root = stm_host_fs_root(f.h);
    STM_ASSERT_OK(walk(&f, root, "a", &q));
    STM_ASSERT_EQ(q, ino_of(&f, "a"));

    gone(&f, "a");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

static uint32_t version_of(const fixture *f, uint64_t q)
{
    stm_lp9_attr attr;
    memset(&attr, 0, sizeof attr);
    return f->v->getattr(f->h, q, 0, &attr) == STM_OK ? attr.qid.version : 0u;
}

static bool set_mtime(const fixture *f, const char *rel, long sec, long nsec)
{
    char p[256];
    at(f, rel, p, sizeof p);
    struct timespec ts[2] = { { .tv_sec = 0, .tv_nsec = UTIME_OMIT },
                              { .tv_sec = sec, .tv_nsec = nsec } };
    return utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW) == 0;
}

/* A client caches a file under (qid.path, qid.version): the version moves
 * when the file does, by a nanosecond of mtime too, and only then. */
STM_TEST(host_fs_a_files_version_follows_its_times_and_size)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    STM_ASSERT_TRUE(put(&f, "a", "x"));
    uint64_t root = stm_host_fs_root(f.h), q = 0;
    stm_lp9_qid wq;
    memset(&wq, 0, sizeof wq);
    STM_ASSERT_OK(f.v->walk(f.h, root, "a", 1, &wq));
    q = wq.path;
    uint32_t v0 = version_of(&f, q);
    STM_ASSERT_EQ(version_of(&f, q), v0);
    STM_ASSERT_EQ(wq.version, v0);
    qid_of_name w = { .want = "a" };
    STM_ASSERT_OK(list_dir(&f, root, find_qid, &w));
    STM_ASSERT_EQ(w.seen, 1);
    STM_ASSERT_EQ(w.q.version, v0);

    STM_ASSERT_TRUE(set_mtime(&f, "a", 1000, 1));
    uint32_t va = version_of(&f, q);
    STM_ASSERT_TRUE(va != v0);
    STM_ASSERT_EQ(version_of(&f, q), va);
    STM_ASSERT_TRUE(set_mtime(&f, "a", 1000, 2));
    uint32_t vb = version_of(&f, q);
    STM_ASSERT_TRUE(vb != va);
    STM_ASSERT_OK(f.v->walk(f.h, root, "a", 1, &wq));
    STM_ASSERT_EQ(wq.version, vb);

    char p[256];
    at(&f, "a", p, sizeof p);
    STM_ASSERT_TRUE(truncate(p, 0) == 0);
    STM_ASSERT_TRUE(set_mtime(&f, "a", 1000, 2));
    STM_ASSERT_TRUE(version_of(&f, q) != vb);

    gone(&f, "a");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* "/" holds a mount on another device on every host this runs on (/dev,
 * /proc, /sys). With no tag left, a listing answers the entries before
 * the first such entry, then ENFILE, and a resume answers ENFILE. */
STM_TEST(host_fs_a_listing_stops_at_a_file_needing_a_tag_past_the_last)
{
    struct stat rst;
    STM_ASSERT_TRUE(lstat("/", &rst) == 0);
    stm_host_fs *h = NULL;
    STM_ASSERT_OK(stm_host_fs_create("/", &h));
    if (!h) return;
    const stm_lp9_vops *v = stm_host_fs_vops();
    uint64_t root = stm_host_fs_root(h);

    tally all;
    memset(&all, 0, sizeof all);
    STM_ASSERT_OK(v->lopen(h, 1, root, 0));
    STM_ASSERT_OK(v->readdir(h, 1, root, 0, count_entry, &all));
    STM_ASSERT_TRUE(all.other_dev > 0);

    stm_host_fs_destroy(h);
    h = NULL;
    STM_ASSERT_OK(stm_host_fs_create("/", &h));
    if (!h) return;
    STM_ASSERT_OK(stm_host_fs_set_qid_tags_for_test(h, 1u));
    tally cut;
    memset(&cut, 0, sizeof cut);
    STM_ASSERT_OK(v->lopen(h, 1, root, 0));
    STM_ASSERT_ERR(v->readdir(h, 1, root, 0, count_entry, &cut), STM_ENFILE);
    STM_ASSERT_EQ(cut.other_dev, 0);
    STM_ASSERT_TRUE(cut.entries < all.entries);
    tally rest;
    memset(&rest, 0, sizeof rest);
    STM_ASSERT_ERR(v->readdir(h, 1, root, cut.last_cookie, count_entry, &rest),
                   STM_ENFILE);
    STM_ASSERT_EQ(rest.entries, 0);
    stm_host_fs_destroy(h);
}

static void stat_times(struct stat *st, long cs, long cn, long ms, long mn, off_t size)
{
    memset(st, 0, sizeof *st);
#if defined(__APPLE__)
    st->st_ctimespec.tv_sec = cs; st->st_ctimespec.tv_nsec = cn;
    st->st_mtimespec.tv_sec = ms; st->st_mtimespec.tv_nsec = mn;
#else
    st->st_ctim.tv_sec = cs; st->st_ctim.tv_nsec = cn;
    st->st_mtim.tv_sec = ms; st->st_mtim.tv_nsec = mn;
#endif
    st->st_size = size;
}

/* Each of ctime, mtime (seconds and nanoseconds) and size moves the
 * version alone: a filesystem with coarse times can change a size within
 * one tick. */
STM_TEST(host_fs_each_part_of_a_files_version_moves_it)
{
    struct stat st;
    stat_times(&st, 1000, 10, 2000, 20, 300);
    uint32_t base = stm_host_fs_qid_version_for_test(&st);
    STM_ASSERT_EQ(stm_host_fs_qid_version_for_test(&st), base);
    stat_times(&st, 1001, 10, 2000, 20, 300);
    STM_ASSERT_TRUE(stm_host_fs_qid_version_for_test(&st) != base);
    stat_times(&st, 1000, 11, 2000, 20, 300);
    STM_ASSERT_TRUE(stm_host_fs_qid_version_for_test(&st) != base);
    stat_times(&st, 1000, 10, 2001, 20, 300);
    STM_ASSERT_TRUE(stm_host_fs_qid_version_for_test(&st) != base);
    stat_times(&st, 1000, 10, 2000, 21, 300);
    STM_ASSERT_TRUE(stm_host_fs_qid_version_for_test(&st) != base);
    stat_times(&st, 1000, 10, 2000, 20, 301);
    STM_ASSERT_TRUE(stm_host_fs_qid_version_for_test(&st) != base);
}

/* The control for the test above: with no tag left, a listing of files
 * the root's tag covers is whole. */
STM_TEST(host_fs_with_no_tag_left_a_listing_of_one_device_is_whole)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    STM_ASSERT_TRUE(put(&f, "a", "x"));
    STM_ASSERT_TRUE(put(&f, "b", "y"));
    STM_ASSERT_TRUE(sub(&f, "c"));
    STM_ASSERT_OK(stm_host_fs_set_qid_tags_for_test(f.h, 1u));
    tally t;
    memset(&t, 0, sizeof t);
    STM_ASSERT_OK(list_dir(&f, stm_host_fs_root(f.h), count_entry, &t));
    STM_ASSERT_EQ(t.entries, 3);
    STM_ASSERT_EQ(t.other_dev, 0);

    gone(&f, "a");
    gone(&f, "b");
    gone(&f, "c");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

/* A directory that can be read but not searched names its entries but
 * cannot stat them: the listing answers EACCES rather than nothing. */
STM_TEST(host_fs_a_listing_stops_at_an_entry_it_cannot_stat)
{
    fixture f;
    STM_ASSERT_TRUE(fixture_open(&f));
    if (!f.h) return;
    STM_ASSERT_TRUE(sub(&f, "locked"));
    STM_ASSERT_TRUE(put(&f, "locked/f", "x"));
    uint64_t root = stm_host_fs_root(f.h), q = 0;
    STM_ASSERT_OK(walk(&f, root, "locked", &q));
    char p[256];
    at(&f, "locked", p, sizeof p);
    STM_ASSERT_TRUE(chmod(p, 0444) == 0);
    tally t;
    memset(&t, 0, sizeof t);
    stm_status rc = list_dir(&f, q, count_entry, &t);
    if (geteuid() == 0) {
        /* Search permission does not bind root: the entry stats. */
        STM_ASSERT_OK(rc);
        STM_ASSERT_EQ(t.entries, 1);
    } else {
        STM_ASSERT_ERR(rc, STM_EACCES);
        STM_ASSERT_EQ(t.entries, 0);
    }
    STM_ASSERT_TRUE(chmod(p, 0755) == 0);

    gone(&f, "locked/f");
    gone(&f, "locked");
    stm_host_fs_destroy(f.h);
    (void)rmdir(f.root);
}

STM_TEST_MAIN("host_fs")
