/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * host_fs — POSIX directory tree exported as 9P2000.L, read-only.
 *
 * Architecture:
 *
 *   The lp9 server's per-fid table maps fid → qid_path. Our vops
 *   table is keyed by qid_path (most ops) and by fid (open-state
 *   ops: lopen / read / readdir / clunk). qid_path names the host
 *   file's `(st_dev, st_ino)` as tag << 48 | the low 48 bits of
 *   st_ino, where the tag is given first-come to each (st_dev,
 *   st_ino >> 48) seen, so two files never share a qid_path. The
 *   root's takes tag 0 at create: on an export of one device whose
 *   inode numbers stay below 2^48, qid_path is st_ino itself, the
 *   same after a restart (QEMU 9p multidevs=remap heritage, with a
 *   fixed-width tag). Past HOST_FS_QID_TAGS a file needing a new tag
 *   answers ENFILE.
 *
 *   We maintain a `paths` map (qid_path -> the absolute host path a
 *   walk last reached the file by, with the file's dev and ino). A
 *   walk replaces the entry: the client is naming the file now. Every
 *   use checks that the name still leads to that dev and ino, and
 *   answers ENOENT when it does not, so a file renamed away is
 *   refused, never served as the file now at its name. Identity is
 *   dev and ino only: a freed inode number reused by a file a later
 *   walk reaches rebinds the qid, and a fid still held on the old
 *   file is served the new one.
 *   The map is a cache of at
 *   most HOST_FS_MAX_PATHS names: when full, names unused for a while
 *   are dropped (never the root's, nor one behind an open fid), and a
 *   fid left without a name answers ENOENT the same way.
 *
 *   Per-fid open state (fd / DIR*, and an open directory's names) is
 *   tracked in `fids` keyed by fid. Cleared on clunk.
 */

#include <stratum/host_fs.h>
#include <stratum/host_fs_testing.h>
#include <stratum/lp9.h>
#include <stratum/types.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define HOST_FS_FID_BUCKETS   64u
#define HOST_FS_PATH_BUCKETS  256u
#define HOST_FS_MAX_PATHS     4096u
#define HOST_FS_PATH_MAX      4095u
#define HOST_FS_TAG_BUCKETS   1024u
#define HOST_FS_QID_TAGS      65536u
#define HOST_FS_QID_INO_BITS  48u
#define HOST_FS_QID_INO_MASK  ((UINT64_C(1) << HOST_FS_QID_INO_BITS) - 1u)

typedef struct host_fs_path {
    uint64_t qid_path;
    uint64_t dev, ino;      /* the file abs_path led to when it was walked */
    uint64_t used;          /* h->clock at the last store or lookup */
    char *abs_path;
    struct host_fs_path *next;
} host_fs_path;

typedef struct host_fs_tag {
    uint64_t dev;
    uint64_t ino_hi;        /* st_ino >> HOST_FS_QID_INO_BITS */
    uint64_t tag;
    struct host_fs_tag *next;
} host_fs_tag;

typedef struct host_fs_fid {
    uint32_t fid;
    uint64_t qid_path;
    int fd;       /* -1 if not open */
    DIR *dir;     /* NULL if not opendir'd */
    /* An open directory's names as its last listing from the start read
     * them, held to the clunk: each NUL-ended, the i-th at name_at[i]. */
    char *names;
    size_t *name_at;
    size_t n_names;
    stm_status names_end;   /* what ended that read; STM_OK = the last name */
    bool names_held;
    struct host_fs_fid *next;
} host_fs_fid;

struct stm_host_fs {
    char *root;             /* absolute, NUL-terminated, resolved (no trailing /) */
    size_t root_len;
    uint64_t root_qid_path;
    pthread_mutex_t mu;
    host_fs_path *paths[HOST_FS_PATH_BUCKETS];
    uint32_t paths_count;
    uint64_t clock;         /* one tick per path store or lookup */
    host_fs_fid *fids[HOST_FS_FID_BUCKETS];
    host_fs_tag *tags[HOST_FS_TAG_BUCKETS];
    uint64_t tags_count;
    uint64_t tags_max;      /* HOST_FS_QID_TAGS, lowered only by a test */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    uint64_t names_fail_at; /* 0: never; n: a directory read fails past n names */
#endif
};

/* ────────────────────────────────────────────────────────────────────── */
/* qid_path encoding.                                                     */
/* ────────────────────────────────────────────────────────────────────── */

/* Caller holds h->mu. A tag names one (dev, ino_hi) for the life of
 * the instance, so equal paths mean equal (dev, ino). */
static stm_status qid_path_locked(stm_host_fs *h, uint64_t dev, uint64_t ino,
                                  uint64_t *out)
{
    uint64_t ino_hi = ino >> HOST_FS_QID_INO_BITS;
    uint32_t b = (uint32_t)(((dev ^ (ino_hi * 0x9E3779B97F4A7C15ull))
                             * 0x9E3779B97F4A7C15ull) >> 32) % HOST_FS_TAG_BUCKETS;
    host_fs_tag *t = h->tags[b];
    while (t && !(t->dev == dev && t->ino_hi == ino_hi)) t = t->next;
    if (!t) {
        if (h->tags_count >= h->tags_max) return STM_ENFILE;
        t = calloc(1, sizeof *t);
        if (!t) return STM_ENOMEM;
        t->dev = dev;
        t->ino_hi = ino_hi;
        t->tag = h->tags_count++;
        t->next = h->tags[b];
        h->tags[b] = t;
    }
    *out = (t->tag << HOST_FS_QID_INO_BITS) | (ino & HOST_FS_QID_INO_MASK);
    return STM_OK;
}

static stm_status qid_path_of(stm_host_fs *h, const struct stat *st, uint64_t *out)
{
    pthread_mutex_lock(&h->mu);
    stm_status rc = qid_path_locked(h, (uint64_t)st->st_dev, (uint64_t)st->st_ino, out);
    pthread_mutex_unlock(&h->mu);
    return rc;
}

/* An FNV-1a fold of ctime, mtime and size: it moves when any of them
 * does, so with nanosecond times two writes within a second differ. A
 * rewrite of the same size within one tick of the filesystem's clock
 * (a jiffy on Linux before multigrain times, 1 s on HFS+, 2 s on FAT),
 * or a store through a mapping that has not yet moved mtime, leaves it
 * unchanged, as any stat-derived version does. */
static uint32_t qid_version_from_stat(const struct stat *st)
{
#if defined(__APPLE__)
    const struct timespec *c = &st->st_ctimespec, *m = &st->st_mtimespec;
#else
    const struct timespec *c = &st->st_ctim, *m = &st->st_mtim;
#endif
    uint64_t v[5] = {
        (uint64_t)c->tv_sec, (uint64_t)c->tv_nsec,
        (uint64_t)m->tv_sec, (uint64_t)m->tv_nsec,
        (uint64_t)st->st_size,
    };
    uint64_t hsh = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < 5; i++) {
        for (unsigned k = 0; k < 64; k += 8) {
            hsh ^= (v[i] >> k) & 0xFFu;
            hsh *= 0x100000001b3ull;
        }
    }
    return (uint32_t)(hsh ^ (hsh >> 32));
}

static uint8_t qid_type_from_mode(mode_t mode)
{
    if (S_ISDIR(mode))  return STM_LP9_QTDIR;
    if (S_ISLNK(mode))  return STM_LP9_QTSYMLINK;
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Path map (qid_path → host path).                                       */
/* ────────────────────────────────────────────────────────────────────── */

static uint32_t path_hash(uint64_t qid)
{
    /* Fast Fibonacci hash. */
    return (uint32_t)((qid * 0x9E3779B97F4A7C15ull) >> 32) % HOST_FS_PATH_BUCKETS;
}

static bool same_file(const struct stat *st, uint64_t dev, uint64_t ino)
{
    return (uint64_t)st->st_dev == dev && (uint64_t)st->st_ino == ino;
}

/* Caller holds h->mu. Returns NULL if not found. */
static host_fs_path *path_lookup_locked(stm_host_fs *h, uint64_t qid)
{
    uint32_t b = path_hash(qid);
    for (host_fs_path *p = h->paths[b]; p; p = p->next) {
        if (p->qid_path == qid) {
            p->used = ++h->clock;
            return p;
        }
    }
    return NULL;
}

/* Caller holds h->mu. */
static bool qid_has_open_fid_locked(const stm_host_fs *h, uint64_t qid)
{
    for (uint32_t i = 0; i < HOST_FS_FID_BUCKETS; i++) {
        for (const host_fs_fid *f = h->fids[i]; f; f = f->next) {
            if (f->qid_path == qid) return true;
        }
    }
    return false;
}

/* Caller holds h->mu. Drops every name not stored or looked up in the last
 * HOST_FS_MAX_PATHS/2 ticks. A tick touches one name, so at most that many
 * survive besides the root and names behind an open fid, and the next drop is
 * at least as many stores away. */
static void paths_evict_locked(stm_host_fs *h)
{
    const uint64_t window = HOST_FS_MAX_PATHS / 2u;
    uint64_t keep_from = h->clock > window ? h->clock - window : 0;
    for (uint32_t i = 0; i < HOST_FS_PATH_BUCKETS; i++) {
        host_fs_path **link = &h->paths[i];
        while (*link) {
            host_fs_path *p = *link;
            if (p->used < keep_from && p->qid_path != h->root_qid_path
                && !qid_has_open_fid_locked(h, p->qid_path)) {
                *link = p->next;
                free(p->abs_path);
                free(p);
                h->paths_count--;
            } else {
                link = &p->next;
            }
        }
    }
}

/* Caller holds h->mu. Records that `abs_path` leads to the file `st`
 * describes, replacing whatever name the qid had. The root keeps its name. */
static stm_status path_store_locked(stm_host_fs *h, uint64_t qid,
                                    const struct stat *st, const char *abs_path)
{
    host_fs_path *p = path_lookup_locked(h, qid);
    if (p && qid == h->root_qid_path && p->abs_path) {
        /* The root's number on another file (the root gone and its
         * number reused) cannot be served. */
        return same_file(st, p->dev, p->ino) ? STM_OK : STM_EIO;
    }
    char *copy = strdup(abs_path);
    if (!copy) return STM_ENOMEM;
    if (!p) {
        if (h->paths_count >= HOST_FS_MAX_PATHS) paths_evict_locked(h);
        if (h->paths_count >= HOST_FS_MAX_PATHS) {
            free(copy);
            return STM_ENOMEM;
        }
        p = calloc(1, sizeof *p);
        if (!p) {
            free(copy);
            return STM_ENOMEM;
        }
        uint32_t b = path_hash(qid);
        p->qid_path = qid;
        p->used = ++h->clock;
        p->next = h->paths[b];
        h->paths[b] = p;
        h->paths_count++;
    }
    free(p->abs_path);
    p->abs_path = copy;
    p->dev = (uint64_t)st->st_dev;
    p->ino = (uint64_t)st->st_ino;
    return STM_OK;
}

/* Copies the name stored for `qid` into `out`, with the file it led to. */
static stm_status path_snapshot(stm_host_fs *h, uint64_t qid,
                                char out[HOST_FS_PATH_MAX + 1],
                                uint64_t *dev, uint64_t *ino)
{
    pthread_mutex_lock(&h->mu);
    const host_fs_path *p = path_lookup_locked(h, qid);
    if (!p) {
        pthread_mutex_unlock(&h->mu);
        return STM_ENOENT;
    }
    size_t plen = strlen(p->abs_path);
    if (plen > HOST_FS_PATH_MAX) {
        pthread_mutex_unlock(&h->mu);
        return STM_EINVAL;
    }
    memcpy(out, p->abs_path, plen + 1);
    *dev = p->dev;
    *ino = p->ino;
    pthread_mutex_unlock(&h->mu);
    return STM_OK;
}

static void paths_free_locked(stm_host_fs *h)
{
    for (uint32_t i = 0; i < HOST_FS_PATH_BUCKETS; i++) {
        host_fs_path *p = h->paths[i];
        while (p) {
            host_fs_path *n = p->next;
            free(p->abs_path);
            free(p);
            p = n;
        }
        h->paths[i] = NULL;
    }
    h->paths_count = 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Per-fid table.                                                          */
/* ────────────────────────────────────────────────────────────────────── */

static uint32_t fid_hash(uint32_t fid)
{
    return (fid * 2654435761u) % HOST_FS_FID_BUCKETS;
}

/* Caller holds h->mu. */
static host_fs_fid *fid_get_locked(stm_host_fs *h, uint32_t fid)
{
    uint32_t b = fid_hash(fid);
    for (host_fs_fid *f = h->fids[b]; f; f = f->next) {
        if (f->fid == fid) return f;
    }
    return NULL;
}

/* Caller holds h->mu. Returns existing OR newly-allocated entry. */
static host_fs_fid *fid_alloc_locked(stm_host_fs *h, uint32_t fid, uint64_t qid_path)
{
    host_fs_fid *f = fid_get_locked(h, fid);
    if (f) return f;
    f = calloc(1, sizeof *f);
    if (!f) return NULL;
    f->fid = fid;
    f->qid_path = qid_path;
    f->fd = -1;
    f->dir = NULL;
    uint32_t b = fid_hash(fid);
    f->next = h->fids[b];
    h->fids[b] = f;
    return f;
}

static void names_drop(host_fs_fid *f)
{
    free(f->names);
    free(f->name_at);
    f->names = NULL;
    f->name_at = NULL;
    f->n_names = 0;
    f->names_end = STM_OK;
    f->names_held = false;
}

/* Reads every name of the open directory from its start, but "." and "..",
 * which 9P clients (and the manager's renderer) don't expect. */
static stm_status names_read(const stm_host_fs *h, host_fs_fid *f)
{
    (void)h;
    names_drop(f);
    rewinddir(f->dir);
    size_t used = 0, cap = 0, slots = 0;
    for (;;) {
        errno = 0;
        const struct dirent *ent = readdir(f->dir);
#ifdef STRATUM_BUILD_TESTING_HOOKS
        if (h->names_fail_at != 0 && f->n_names == h->names_fail_at) {
            ent = NULL;
            errno = EIO;
        }
#endif
        if (!ent) {
            if (errno != 0) f->names_end = STM_EIO;
            break;
        }
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))
            continue;
        size_t len = strlen(name) + 1u;
        if (cap - used < len) {
            size_t want = cap ? cap : 4096u;
            while (want - used < len) want *= 2u;
            char *grown = realloc(f->names, want);
            if (!grown) goto nomem;
            f->names = grown;
            cap = want;
        }
        if (f->n_names == slots) {
            size_t want = slots ? slots * 2u : 256u;
            size_t *grown = realloc(f->name_at, want * sizeof *grown);
            if (!grown) goto nomem;
            f->name_at = grown;
            slots = want;
        }
        memcpy(f->names + used, name, len);
        f->name_at[f->n_names++] = used;
        used += len;
    }
    f->names_held = true;
    return STM_OK;
nomem:
    names_drop(f);
    return STM_ENOMEM;
}

/* Caller holds h->mu. Closes fd / DIR* + removes entry. Safe on missing fid. */
static void fid_free_locked(stm_host_fs *h, uint32_t fid)
{
    uint32_t b = fid_hash(fid);
    host_fs_fid **link = &h->fids[b];
    while (*link) {
        if ((*link)->fid == fid) {
            host_fs_fid *dead = *link;
            *link = dead->next;
            if (dead->dir) closedir(dead->dir);
            else if (dead->fd >= 0) close(dead->fd);
            names_drop(dead);
            free(dead);
            return;
        }
        link = &(*link)->next;
    }
}

static void fids_free_all_locked(stm_host_fs *h)
{
    for (uint32_t i = 0; i < HOST_FS_FID_BUCKETS; i++) {
        host_fs_fid *f = h->fids[i];
        while (f) {
            host_fs_fid *n = f->next;
            if (f->dir) closedir(f->dir);
            else if (f->fd >= 0) close(f->fd);
            names_drop(f);
            free(f);
            f = n;
        }
        h->fids[i] = NULL;
    }
}

static void tags_free(stm_host_fs *h)
{
    for (uint32_t i = 0; i < HOST_FS_TAG_BUCKETS; i++) {
        host_fs_tag *t = h->tags[i];
        while (t) {
            host_fs_tag *n = t->next;
            free(t);
            t = n;
        }
        h->tags[i] = NULL;
    }
    h->tags_count = 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Lifecycle.                                                              */
/* ────────────────────────────────────────────────────────────────────── */

stm_status stm_host_fs_create(const char *root_path, stm_host_fs **out)
{
    if (!root_path || !out) return STM_EINVAL;
    *out = NULL;

    /* Resolve root to an absolute path with no symlinks (realpath).
     * This pins the root prefix the walk-time containment check uses. */
    char *resolved = realpath(root_path, NULL);
    if (!resolved) return STM_EINVAL;

    struct stat st;
    if (lstat(resolved, &st) < 0) {
        free(resolved);
        return STM_EINVAL;
    }
    if (!S_ISDIR(st.st_mode)) {
        free(resolved);
        return STM_ENOTDIR;
    }

    stm_host_fs *h = calloc(1, sizeof *h);
    if (!h) {
        free(resolved);
        return STM_ENOMEM;
    }
    h->root = resolved;
    h->root_len = strlen(resolved);
    h->tags_max = HOST_FS_QID_TAGS;
    if (pthread_mutex_init(&h->mu, NULL) != 0) {
        free(h->root);
        free(h);
        return STM_EIO;
    }

    /* The root's (dev, ino_hi) takes tag 0; then the path map gets the root. */
    pthread_mutex_lock(&h->mu);
    stm_status rc = qid_path_locked(h, (uint64_t)st.st_dev, (uint64_t)st.st_ino,
                                    &h->root_qid_path);
    if (rc == STM_OK) rc = path_store_locked(h, h->root_qid_path, &st, resolved);
    pthread_mutex_unlock(&h->mu);
    if (rc != STM_OK) {
        tags_free(h);
        paths_free_locked(h);
        pthread_mutex_destroy(&h->mu);
        free(h->root);
        free(h);
        return rc;
    }
    *out = h;
    return STM_OK;
}

void stm_host_fs_destroy(stm_host_fs *h)
{
    if (!h) return;
    pthread_mutex_lock(&h->mu);
    fids_free_all_locked(h);
    paths_free_locked(h);
    tags_free(h);
    pthread_mutex_unlock(&h->mu);
    pthread_mutex_destroy(&h->mu);
    free(h->root);
    free(h);
}

uint64_t stm_host_fs_root(const stm_host_fs *h)
{
    return h ? h->root_qid_path : 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* vops.                                                                  */
/* ────────────────────────────────────────────────────────────────────── */

/* Containment check: ensure `path` is the root OR strictly under it.
 *
 * R127 P1-2: root="/" was previously rejecting all subpaths because
 * the `path[h->root_len] == '/'` check looked at index 1 (a non-'/'
 * char) instead of treating "/" as a special case. Special-case
 * here so `stratum host-fs /` works. */
static bool path_within_root(const stm_host_fs *h, const char *path)
{
    size_t plen = strlen(path);
    if (plen == h->root_len && strcmp(path, h->root) == 0) return true;
    /* Root is "/": every absolute path is within. */
    if (h->root_len == 1 && h->root[0] == '/') {
        return path[0] == '/';
    }
    if (plen > h->root_len + 1
        && strncmp(path, h->root, h->root_len) == 0
        && path[h->root_len] == '/') return true;
    return false;
}

/* Build child path = parent + "/" + name. Refuses ".." and embedded NUL.
 * Returns malloc'd string (caller frees) or NULL on bad input / OOM. */
static char *child_path(const char *parent, const char *name, size_t name_len)
{
    if (name_len == 0) return NULL;
    /* R125 P1-1 doctrine carry: refuse path-traversal components. */
    if (name_len == 2 && name[0] == '.' && name[1] == '.') return NULL;
    for (size_t i = 0; i < name_len; i++) {
        if (name[i] == '\0' || name[i] == '/') return NULL;
    }
    size_t plen = strlen(parent);
    bool need_sep = (plen > 0 && parent[plen - 1] != '/');
    size_t total = plen + (need_sep ? 1 : 0) + name_len + 1;
    if (total > HOST_FS_PATH_MAX) return NULL;
    char *out = malloc(total);
    if (!out) return NULL;
    memcpy(out, parent, plen);
    size_t off = plen;
    if (need_sep) out[off++] = '/';
    memcpy(out + off, name, name_len);
    out[off + name_len] = '\0';
    return out;
}

static void fill_attr(stm_lp9_attr *out, const struct stat *st,
                       uint64_t qid_path)
{
    memset(out, 0, sizeof *out);
    out->qid.qtype = qid_type_from_mode(st->st_mode);
    out->qid.version = qid_version_from_stat(st);
    out->qid.path = qid_path;
    /* Mode is the full mode word including type bits, per .L. */
    out->mode = st->st_mode;
    out->uid = st->st_uid;
    out->gid = st->st_gid;
    out->nlink = st->st_nlink;
    out->rdev = st->st_rdev;
    out->size = st->st_size;
    out->blksize = (uint64_t)st->st_blksize;
    out->blocks = (uint64_t)st->st_blocks;
#if defined(__APPLE__)
    out->atime_sec = st->st_atimespec.tv_sec;
    out->atime_nsec = st->st_atimespec.tv_nsec;
    out->mtime_sec = st->st_mtimespec.tv_sec;
    out->mtime_nsec = st->st_mtimespec.tv_nsec;
    out->ctime_sec = st->st_ctimespec.tv_sec;
    out->ctime_nsec = st->st_ctimespec.tv_nsec;
    out->btime_sec = st->st_birthtimespec.tv_sec;
    out->btime_nsec = st->st_birthtimespec.tv_nsec;
#else
    out->atime_sec = st->st_atim.tv_sec;
    out->atime_nsec = st->st_atim.tv_nsec;
    out->mtime_sec = st->st_mtim.tv_sec;
    out->mtime_nsec = st->st_mtim.tv_nsec;
    out->ctime_sec = st->st_ctim.tv_sec;
    out->ctime_nsec = st->st_ctim.tv_nsec;
    /* btime not portably available on Linux; leave 0. */
#endif
    out->valid = STM_LP9_GETATTR_BASIC;
}

static stm_status vops_getattr(void *ctx, uint64_t qid_path,
                                 uint64_t request_mask, stm_lp9_attr *out)
{
    (void)request_mask;
    stm_host_fs *h = ctx;
    char copy[HOST_FS_PATH_MAX + 1];
    uint64_t dev, ino;
    stm_status rc = path_snapshot(h, qid_path, copy, &dev, &ino);
    if (rc != STM_OK) return rc;

    struct stat st;
    if (lstat(copy, &st) < 0 || !same_file(&st, dev, ino)) return STM_ENOENT;
    fill_attr(out, &st, qid_path);
    return STM_OK;
}

static stm_status vops_walk(void *ctx, uint64_t dir_qid_path,
                              const char *name, size_t name_len,
                              stm_lp9_qid *out_qid)
{
    stm_host_fs *h = ctx;

    char parent_copy[HOST_FS_PATH_MAX + 1];
    uint64_t pdev, pino;
    stm_status prc = path_snapshot(h, dir_qid_path, parent_copy, &pdev, &pino);
    if (prc != STM_OK) return prc;
    struct stat pst;
    if (lstat(parent_copy, &pst) < 0 || !same_file(&pst, pdev, pino)) return STM_ENOENT;

    char *child = child_path(parent_copy, name, name_len);
    if (!child) return STM_EINVAL;

    struct stat st;
    if (lstat(child, &st) < 0) {
        free(child);
        return (errno == ENOENT) ? STM_ENOENT : STM_EIO;
    }

    /* R127 P1-1 / P2-2 closure: refuse-to-bind if the resolved path
     * leaves the root, OR if realpath fails (broken symlink, EACCES,
     * etc.). The previous "accept lstat'd path on realpath failure"
     * branch enabled an attack where a broken-symlink walk binds the
     * fid + a late-arriving target then makes vops_lopen's follow-
     * symlink open(2) reach outside root. Refusing here closes that
     * vector at the source. Real-world cost: dangling symlinks become
     * unwalkable (Treaddir surfaces them; Twalk fails STM_EACCES). */
    char *resolved = realpath(child, NULL);
    if (!resolved) {
        free(child);
        return STM_EACCES;
    }
    if (!path_within_root(h, resolved)) {
        free(resolved);
        free(child);
        return STM_EACCES;
    }
    /* The lstat and the realpath each resolve the parent's components
     * afresh, so a symlink among them flipped between the two could pass
     * the containment check with an inside path while st describes a file
     * outside. The leaf must be the very file a checked path with no link
     * in it names: for a leaf that is no link, its own realpath; for a
     * link, which is bound as the link and never followed, its parent's
     * realpath and its name. */
    char *named = resolved;
    char *rparent = NULL;
    if (S_ISLNK(st.st_mode)) {
        rparent = realpath(parent_copy, NULL);
        named = (rparent && path_within_root(h, rparent))
                ? child_path(rparent, name, name_len) : NULL;
    }
    struct stat rst;
    bool same = named && lstat(named, &rst) == 0
                && same_file(&rst, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
    if (named != resolved) free(named);
    free(rparent);
    free(resolved);
    if (!same) {
        free(child);
        return STM_EACCES;
    }

    uint64_t cqid = 0;
    pthread_mutex_lock(&h->mu);
    stm_status rc = qid_path_locked(h, (uint64_t)st.st_dev, (uint64_t)st.st_ino, &cqid);
    if (rc == STM_OK) rc = path_store_locked(h, cqid, &st, child);
    pthread_mutex_unlock(&h->mu);
    free(child);
    if (rc != STM_OK) return rc;

    out_qid->qtype = qid_type_from_mode(st.st_mode);
    out_qid->version = qid_version_from_stat(&st);
    out_qid->path = cqid;
    return STM_OK;
}

/* A listing from cookie 0 reads the directory's names once and keeps them on
 * the fid; a cookie is one past an entry's place in them. The directory may
 * change under its reader: a position in the directory itself would then name
 * another entry, and one still there would be passed over. telldir cookies
 * are not the way out, since lp9 wants them to rise and tmpfs's do not. The
 * directory listed is the one lopen opened, under whatever name it has now. */
static stm_status vops_readdir(void *ctx, uint32_t fid, uint64_t dir_qid_path,
                                 uint64_t cookie_start,
                                 stm_lp9_dirent_cb cb, void *cb_ctx)
{
    (void)dir_qid_path;
    stm_host_fs *h = ctx;
    pthread_mutex_lock(&h->mu);
    host_fs_fid *f = fid_get_locked(h, fid);
    pthread_mutex_unlock(&h->mu);
    if (!f || !f->dir) return STM_EBACKEND;
    if (cookie_start == 0 || !f->names_held) {
        stm_status nrc = names_read(h, f);
        if (nrc != STM_OK) return nrc;
    }

    for (uint64_t i = cookie_start; i < f->n_names; i++) {
        const char *name = f->names + f->name_at[i];

        /* No name is stored in the path map: a walk finds a child from its
         * parent's. An entry that cannot be named stops the listing there:
         * lp9 answers the entries before it, and a resume from the last
         * cookie answered meets the error again. Only one that vanished
         * since its name was read (ENOENT) is passed over. */
        struct stat st;
        if (fstatat(dirfd(f->dir), name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            if (errno == ENOENT) continue;
            return errno == EACCES ? STM_EACCES : STM_EIO;
        }
        uint64_t cqid = 0;
        stm_status rc = qid_path_of(h, &st, &cqid);
        if (rc != STM_OK) return rc;

        stm_lp9_dirent dent;
        memset(&dent, 0, sizeof dent);
        dent.qid.qtype = qid_type_from_mode(st.st_mode);
        dent.qid.version = qid_version_from_stat(&st);
        dent.qid.path = cqid;
        dent.cookie = i + 1u;
        dent.dt_type = (uint8_t)((st.st_mode & S_IFMT) >> 12);
        size_t name_len = strlen(name);
        if (name_len > STM_LP9_NAME_MAX) {
            /* APFS holds 255 characters, up to 765 bytes. A bare cut can be a
             * sibling's whole name, so the cut ends on a character boundary
             * with U+FFFD after it, which names nothing and the manager
             * refuses. */
            size_t keep = STM_LP9_NAME_MAX - 3u;
            while (keep > 0 && ((unsigned char)name[keep] & 0xC0u) == 0x80u) keep--;
            memcpy(dent.name, name, keep);
            memcpy(dent.name + keep, "\xEF\xBF\xBD", 3);
            name_len = keep + 3u;
        } else {
            memcpy(dent.name, name, name_len);
        }
        dent.name_len = (uint16_t)name_len;
        dent.name[name_len] = '\0';
        rc = cb(&dent, cb_ctx);
        if (rc != STM_OK) return rc;
    }
    return f->names_end;
}

static stm_status vops_lopen(void *ctx, uint32_t fid, uint64_t qid_path,
                               uint32_t flags)
{
    stm_host_fs *h = ctx;

    /* R125 read-only posture: reject any flags suggesting write. */
    uint32_t accmode = flags & 0x3; /* O_RDONLY=0 / O_WRONLY=1 / O_RDWR=2 */
    if (accmode != 0) return STM_EROFS;
    if (flags & (0x40 /*O_CREAT*/ | 0x200 /*O_TRUNC on Linux*/ | 0x400 /*O_TRUNC on macOS*/)) {
        return STM_EROFS;
    }

    char copy[HOST_FS_PATH_MAX + 1];
    uint64_t dev, ino;
    stm_status rc = path_snapshot(h, qid_path, copy, &dev, &ino);
    if (rc != STM_OK) return rc;

    /* Only a regular file or a directory is opened: opening a FIFO blocks
     * the server, and opening a device can act on it. */
    struct stat st;
    if (lstat(copy, &st) < 0 || !same_file(&st, dev, ino)) return STM_ENOENT;
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return STM_EINVAL;

    /* R127 P1-1: open WITHOUT following symlinks at the leaf. The
     * walk-time containment check validated the resolved path, but
     * a TOCTOU between walk and lopen could have replaced the file
     * with a symlink-to-outside. O_NOFOLLOW returns ELOOP if the leaf
     * is a symlink; O_NONBLOCK keeps a FIFO swapped in since the lstat
     * from blocking, and fstat says the file opened is the one walked. */
    int fd = open(copy, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? STM_ENOENT : STM_EIO;
    struct stat ost;
    if (fstat(fd, &ost) < 0 || !same_file(&ost, dev, ino)
        || (ost.st_mode & S_IFMT) != (st.st_mode & S_IFMT)) {
        close(fd);
        return STM_ENOENT;
    }
    DIR *d = NULL;
    if (S_ISDIR(ost.st_mode)) {
        d = fdopendir(fd);
        if (!d) {
            close(fd);
            return STM_EIO;
        }
    }

    pthread_mutex_lock(&h->mu);
    host_fs_fid *f = NULL;
    if (fid_get_locked(h, fid)) {
        rc = STM_EINVAL;              /* already open; lp9 refuses this first */
    } else if (!(f = fid_alloc_locked(h, fid, qid_path))) {
        rc = STM_ENOMEM;
    } else if (d) {
        f->dir = d;
    } else {
        f->fd = fd;
    }
    pthread_mutex_unlock(&h->mu);
    if (rc != STM_OK) {
        if (d) closedir(d);
        else close(fd);
    }
    return rc;
}

static stm_status vops_read(void *ctx, uint32_t fid, uint64_t qid_path,
                              uint64_t offset, void *buf, uint32_t *inout_len)
{
    (void)qid_path;
    stm_host_fs *h = ctx;
    pthread_mutex_lock(&h->mu);
    host_fs_fid *f = fid_get_locked(h, fid);
    int fd = f ? f->fd : -1;
    pthread_mutex_unlock(&h->mu);
    if (fd < 0) return STM_EBACKEND;
    ssize_t n = pread(fd, buf, *inout_len, (off_t)offset);
    if (n < 0) return STM_EIO;
    *inout_len = (uint32_t)n;
    return STM_OK;
}

static void vops_clunk(void *ctx, uint32_t fid, uint64_t qid_path)
{
    (void)qid_path;
    stm_host_fs *h = ctx;
    pthread_mutex_lock(&h->mu);
    fid_free_locked(h, fid);
    pthread_mutex_unlock(&h->mu);
}

static stm_status vops_readlink(void *ctx, uint64_t qid_path,
                                  char *buf, size_t *inout_len)
{
    stm_host_fs *h = ctx;
    char copy[HOST_FS_PATH_MAX + 1];
    uint64_t dev, ino;
    stm_status rc = path_snapshot(h, qid_path, copy, &dev, &ino);
    if (rc != STM_OK) return rc;
    struct stat st;
    if (lstat(copy, &st) < 0 || !same_file(&st, dev, ino)) return STM_ENOENT;

    /* readlink does NOT NUL-terminate; we report length back. R125
     * caller-cap-bound: pass exactly *inout_len bytes. */
    ssize_t n = readlink(copy, buf, *inout_len);
    if (n < 0) return STM_EIO;
    *inout_len = (size_t)n;
    return STM_OK;
}

static const stm_lp9_vops HOST_FS_VOPS = {
    .getattr  = vops_getattr,
    .walk     = vops_walk,
    .readdir  = vops_readdir,
    .lopen    = vops_lopen,
    .read     = vops_read,
    .write    = NULL,        /* read-only at v1.0 → ENOSYS */
    .clunk    = vops_clunk,
    .lcreate  = NULL,
    .mkdir    = NULL,
    .unlinkat = NULL,
    .setattr  = NULL,
    .fsync    = NULL,
    .symlink  = NULL,
    .readlink = vops_readlink,
};

const stm_lp9_vops *stm_host_fs_vops(void)
{
    return &HOST_FS_VOPS;
}

#ifdef STRATUM_BUILD_TESTING_HOOKS
stm_status stm_host_fs_set_qid_tags_for_test(stm_host_fs *h, uint64_t max)
{
    if (!h || max > HOST_FS_QID_TAGS) return STM_EINVAL;
    pthread_mutex_lock(&h->mu);
    stm_status rc = max < h->tags_count ? STM_EINVAL : STM_OK;
    if (rc == STM_OK) h->tags_max = max;
    pthread_mutex_unlock(&h->mu);
    return rc;
}

void stm_host_fs_set_names_fail_at_for_test(stm_host_fs *h, uint64_t n)
{
    h->names_fail_at = n;
}

uint32_t stm_host_fs_qid_version_for_test(const struct stat *st)
{
    return qid_version_from_stat(st);
}

stm_status stm_host_fs_qid_for_test(stm_host_fs *h, uint64_t dev, uint64_t ino,
                                    uint64_t *out)
{
    if (!h || !out) return STM_EINVAL;
    pthread_mutex_lock(&h->mu);
    stm_status rc = qid_path_locked(h, dev, ino, out);
    pthread_mutex_unlock(&h->mu);
    return rc;
}
#endif
