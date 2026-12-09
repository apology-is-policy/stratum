/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * stratum-fs — thin CLI wrapping libstratum-9p (P9-CLI-1 FS-only).
 *
 * Plan-9-shaped subcommand interface. Each subcommand opens a fresh
 * connection to stratumd, performs the op, and exits. Multi-op
 * batching is left to shell scripts that invoke us repeatedly — the
 * cost is one Tversion+Tattach per call (~1ms local Unix socket).
 *
 * Socket selection (in priority order):
 *   1. -s SOCKET command-line flag.
 *   2. STRATUM_SOCKET environment variable.
 *   3. /var/run/stratum.sock (default).
 *
 * Path semantics:
 *   - Always absolute (must start with '/').
 *   - "." and ".." components refused (security: path traversal
 *     prevention; server-side stratumd validates again, but lib-side
 *     pre-rejection saves a round-trip + gives a stable status).
 *   - Component count ≤ STM_9P_MAX_WALK (16). Deep paths require
 *     iterative walks; this MVP refuses them.
 *
 * Exit codes:
 *   0  success
 *   1  usage error (argv parsing / bad path)
 *   2  I/O or server error
 *   3  not found (ENOENT)
 *   4  write -n: the name is already there
 *
 * /ctl/-using subcommands (pool / dataset / snapshot / scrub /
 * key) are deferred until /ctl/-on-stratumd integration lands.
 */
#include <stratum/cmds.h>
#include <stratum/9p_client.h>
#include <stratum/9p.h>
#include <stratum/types.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ────────────────────────────────────────────────────────────────────── */
/* Exit codes.                                                            */
/* ────────────────────────────────────────────────────────────────────── */

#define EXIT_USAGE     1
#define EXIT_IO        2
#define EXIT_NOTFOUND  3
#define EXIT_EXISTS    4

/* Default Unix socket path. */
#define DEFAULT_SOCKET "/var/run/stratum.sock"

/* Root fid the dial path attaches to. Caller-managed beyond that. */
#define ROOT_FID  100u
/* Worker fid for ops that need a per-call walk target. */
#define WORK_FID  101u

/* ────────────────────────────────────────────────────────────────────── */
/* Path utility.                                                          */
/*                                                                         */
/* Splits an absolute path "/a/b/c" into a sequence of (count, names[])  */
/* entries suitable for stm_9p_walk. Refuses non-absolute, "." / "..",    */
/* embedded "//" runs, and paths exceeding STM_9P_MAX_WALK components.    */
/* The names array points into a contiguous storage buffer; both have      */
/* lifetime tied to the caller's path_t.                                   */
/* ────────────────────────────────────────────────────────────────────── */

typedef struct {
    /* Pointers into `storage`. */
    const char *names[STM_9P_MAX_WALK];
    uint16_t    count;
    /* Backing store: copy of the input path with NULs replacing
     * separators. Capped at PATH_MAX-shape; paths longer than this
     * are refused at parse time. */
    char        storage[STM_9P_NAME_MAX * STM_9P_MAX_WALK + STM_9P_MAX_WALK + 1];
} path_t;

static int parse_path(const char *path, path_t *out)
{
    if (!path || path[0] != '/') {
        fprintf(stderr, "stratum-fs: path must be absolute (start with '/')\n");
        return -1;
    }
    out->count = 0;
    size_t plen = strlen(path);
    if (plen >= sizeof out->storage) {
        fprintf(stderr, "stratum-fs: path too long\n");
        return -1;
    }
    memcpy(out->storage, path, plen + 1);
    /* Walk the storage in-place, NUL-terminating each component. */
    size_t i = 1;       /* skip leading '/' */
    while (i < plen) {
        /* Skip consecutive '/'s (treat as one). */
        while (i < plen && out->storage[i] == '/') i++;
        if (i >= plen) break;
        size_t start = i;
        while (i < plen && out->storage[i] != '/') i++;
        size_t comp_len = i - start;
        if (comp_len == 0) continue;
        if (comp_len > STM_9P_NAME_MAX) {
            fprintf(stderr, "stratum-fs: path component too long (max %u)\n",
                    STM_9P_NAME_MAX);
            return -1;
        }
        if (comp_len == 1 && out->storage[start] == '.') {
            fprintf(stderr, "stratum-fs: '.' components not allowed\n");
            return -1;
        }
        if (comp_len == 2 && out->storage[start] == '.' &&
            out->storage[start + 1] == '.') {
            fprintf(stderr, "stratum-fs: '..' components not allowed\n");
            return -1;
        }
        if (out->count >= STM_9P_MAX_WALK) {
            fprintf(stderr, "stratum-fs: path has more than %u components\n",
                    STM_9P_MAX_WALK);
            return -1;
        }
        /* NUL-terminate the component in-place + record pointer. */
        if (i < plen) out->storage[i++] = '\0';
        out->names[out->count++] = &out->storage[start];
    }
    return 0;
}

/* Split a path into (parent, name) tuple. Useful for ops that walk to
 * the parent dir + operate on a child name (mkdir, create, rm, etc).
 * Returns -1 on error (e.g. root has no parent + name). On success
 * `*out_parent` holds the parent (may have count=0 for root) and
 * `*out_name` points into out_parent->storage at the leaf component. */
static int split_parent_name(const char *path, path_t *out_parent,
                                const char **out_name)
{
    if (parse_path(path, out_parent) < 0) return -1;
    if (out_parent->count == 0) {
        fprintf(stderr, "stratum-fs: '/' has no parent + name\n");
        return -1;
    }
    *out_name = out_parent->names[out_parent->count - 1];
    out_parent->count--;
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Connection management.                                                 */
/* ────────────────────────────────────────────────────────────────────── */

static stm_9p_client *open_connection(const char *socket_path)
{
    stm_9p_dial_opts o = {0};
    /* SWISS-4r-11: ask for the max msize at handshake (server downgrades
     * if it negotiates lower). Combined with cmd_write's 1 MiB stdio
     * buffer, this drops per-write extent count by ~8× vs the prior
     * 128 KiB default — a measurable bandaid before SWISS-4q lands a
     * proper writeback-aggregation layer. */
    o.msize    = STM_9P_MSIZE_MAX;
    o.uname    = "";
    o.aname    = "";
    o.n_uname  = (uint32_t)-1;
    o.root_fid = ROOT_FID;
    stm_9p_client *c = NULL;
    /* Retry-on-ECONNREFUSED: tolerate the daemon's accept loop
     * being slow to call accept() on the very first connection.
     * 50 × 10ms = 500ms cap is plenty under any reasonable
     * scheduling delay; longer = misconfiguration the user can
     * see directly. */
    stm_status rc = STM_EIO;
    int saved_errno = 0;
    for (int attempt = 0; attempt < 50; attempt++) {
        rc = stm_9p_dial_unix(socket_path, &o, &c);
        if (rc == STM_OK) return c;
        saved_errno = errno;
        if (rc != STM_EIO || saved_errno != ECONNREFUSED) break;
        struct timespec ts = { 0, 10 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    if (rc == STM_EIO) {
        fprintf(stderr,
                "stratum-fs: connect to %s failed: %s\n",
                socket_path, strerror(saved_errno));
    } else {
        fprintf(stderr,
                "stratum-fs: dial %s: status=%d\n",
                socket_path, (int)rc);
    }
    return NULL;
}

/* Map stm_status → exit code. ENOENT → EXIT_NOTFOUND; everything else
 * → EXIT_IO. */
static int status_to_exit(stm_status rc)
{
    if (rc == STM_OK) return 0;
    if (rc == STM_ENOENT) return EXIT_NOTFOUND;
    return EXIT_IO;
}

/* SWISS-4r-12: short human-readable explanation for an stm_status.
 * Used by perr() so subprocess stderr surfaces a hint instead of
 * just a numeric code. The TUI's run_stratum_fs surfaces this
 * stderr as the dialog body, so the user sees the explanation.
 *
 * Keep these messages SHORT (one line each) — they get embedded
 * into dialog overlays. Keep them user-facing — error codes are
 * the developer surface; these are the user surface. */
static const char *status_explain(stm_status rc)
{
    switch (rc) {
    case STM_OK:               return "OK";
    case STM_EINVAL:           return "EINVAL: invalid argument or unsupported flag";
    case STM_ENOMEM:           return "ENOMEM: out of memory";
    case STM_ENOSPC:           return "ENOSPC: no space left on the volume";
    case STM_EOVERFLOW:        return "EOVERFLOW: a value does not fit its field "
                                       "(a file's extents, or a snapshot view of a file "
                                       "numbered 2^32 or above)";
    case STM_ERANGE:           return "ERANGE: value out of range";
    case STM_EIO:              return "EIO: backend I/O error";
    case STM_ENOENT:           return "ENOENT: no such file or directory";
    case STM_EEXIST:           return "EEXIST: file already exists";
    case STM_EACCES:           return "EACCES: permission denied";
    case STM_EBUSY:            return "EBUSY: resource busy";
    case STM_EAGAIN:           return "EAGAIN: try again";
    case STM_ENODEV:           return "ENODEV: no such device";
    case STM_EROFS:            return "EROFS: read-only filesystem";
    case STM_EXDEV:            return "EXDEV: cross-device link/reflink refused";
    case STM_ENOTDIR:          return "ENOTDIR: a path component is not a directory";
    case STM_EISDIR:           return "EISDIR: target is a directory (expected a file)";
    case STM_ENOTEMPTY:        return "ENOTEMPTY: directory not empty "
                                       "(use 'stratum fs rmtree' to remove recursively)";
    case STM_ENAMETOOLONG:     return "ENAMETOOLONG: name or path too long";
    case STM_ENODATA:          return "ENODATA: xattr name not present";
    case STM_EPERM:            return "EPERM: operation not permitted";
    case STM_ESTALE:           return "ESTALE: stale handle (file was unlinked or replaced)";
    case STM_ENOLCK:           return "ENOLCK: the lock table is full";
    case STM_ENFILE:           return "ENFILE: the server's table for this connection is full "
                                       "(too many datasets, or host devices on a host-fs export)";
    case STM_ECORRUPT:         return "ECORRUPT: on-disk integrity check failed";
    case STM_EBADTAG:          return "EBADTAG: AEAD tag verification failed "
                                       "(wrong key or corruption)";
    case STM_EBADVERSION:      return "EBADVERSION: format version unsupported";
    case STM_EBADFEATURE:      return "EBADFEATURE: required feature flag unknown";
    case STM_EWEDGED:          return "EWEDGED: filesystem is wedged "
                                       "(unmount + remount to recover)";
    case STM_ENOTSUPPORTED:    return "ENOTSUPPORTED: operation not supported";
    case STM_EPROTOCOL:        return "EPROTOCOL: 9P wire protocol violation";
    case STM_EBACKEND:         return "EBACKEND: backend reported an opaque failure";
    case STM_EQUORUM:          return "EQUORUM: multi-device commit/mount lacked quorum";
    default:                   return "(unrecognized status code)";
    }
}

static void perr(const char *op, stm_status rc)
{
    fprintf(stderr, "stratum-fs: %s: %s (status=%d)\n",
            op, status_explain(rc), (int)rc);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: ls.                                                        */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status ls_cb(const stm_9p_qid *qid, uint64_t cookie,
                            uint8_t type, const char *name, size_t name_len,
                            void *ctx)
{
    (void)cookie; (void)name_len;
    const bool *nul_ended = ctx;
    char tag = '?';
    switch (type) {
    case 4:  tag = 'd'; break;   /* DT_DIR */
    case 8:  tag = '-'; break;   /* DT_REG */
    case 10: tag = 'l'; break;   /* DT_LNK */
    default: tag = '?'; break;
    }
    if (qid->type & STM_9P_QTDIR)      tag = 'd';
    else if (qid->type & STM_9P_QTSYMLINK) tag = 'l';
    /* A name can hold a newline, and a program reading lines would take it for two entries. */
    if (*nul_ended) printf("%c %s%c", tag, name, '\0');
    else printf("%c %s\n", tag, name);
    return STM_OK;
}

static int cmd_ls(stm_9p_client *c, int argc, char **argv)
{
    bool nul_ended = argc == 2 && strcmp(argv[0], "-0") == 0;
    if (nul_ended) {
        argc--;
        argv++;
    }
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs ls [-0] PATH\n");
        return EXIT_USAGE;
    }
    path_t p;
    if (parse_path(argv[0], &p) < 0) return EXIT_USAGE;

    /* Walk root → WORK_FID over `p.count` components. */
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    p.count, p.names, qids, &walked);
    if (rc != STM_OK) {
        perr("walk", rc);
        return status_to_exit(rc);
    }

    /* Open + readdir. */
    stm_9p_qid qid;
    rc = stm_9p_lopen(c, WORK_FID, STM_9P_O_RDONLY | STM_9P_O_DIRECTORY,
                          &qid, NULL);
    if (rc != STM_OK) {
        perr("open dir", rc);
        (void)stm_9p_clunk(c, WORK_FID);
        return status_to_exit(rc);
    }

    uint64_t offset = 0;
    /* Bounded loop: bail if next_offset doesn't advance OR after a
     * generous safety cap. Mirrors test_9p_client's pattern — the
     * server may report stable cookies that don't advance under
     * synth-only directories or pagination edge cases. */
    bool complete = false;
    for (int iter = 0; iter < 1024; iter++) {
        uint32_t entries = 0;
        uint64_t next_offset = 0;
        uint64_t prev = offset;
        rc = stm_9p_readdir(c, WORK_FID, offset, /*count=*/0,
                                ls_cb, &nul_ended, &entries, &next_offset);
        if (rc != STM_OK) {
            perr("readdir", rc);
            (void)stm_9p_clunk(c, WORK_FID);
            return status_to_exit(rc);
        }
        if (entries == 0) {
            complete = true;
            break;
        }
        if (next_offset == prev) break;     /* defensive */
        offset = next_offset;
    }
    (void)stm_9p_clunk(c, WORK_FID);
    if (!complete) {
        /* A listing a program reads must not pass for the whole directory. */
        fprintf(stderr, "stratum-fs: ls: the listing stopped before its end\n");
        if (nul_ended) return EXIT_IO;
    }
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: stat.                                                      */
/* ────────────────────────────────────────────────────────────────────── */

static int cmd_stat(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs stat PATH\n");
        return EXIT_USAGE;
    }
    path_t p;
    if (parse_path(argv[0], &p) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    p.count, p.names, qids, &walked);
    if (rc != STM_OK) {
        perr("walk", rc);
        return status_to_exit(rc);
    }

    stm_9p_attr a = {0};
    rc = stm_9p_getattr(c, WORK_FID, STM_9P_GETATTR_BASIC, &a);
    if (rc != STM_OK) {
        perr("getattr", rc);
        (void)stm_9p_clunk(c, WORK_FID);
        return status_to_exit(rc);
    }

    printf("path:   %s\n", argv[0]);
    printf("ino:    %llu\n", (unsigned long long)a.qid.path);
    printf("mode:   %#o\n", (unsigned)(a.mode & 07777));
    printf("type:   ");
    if (a.qid.type & STM_9P_QTDIR)          printf("dir\n");
    else if (a.qid.type & STM_9P_QTSYMLINK) printf("symlink\n");
    else                                     printf("file\n");
    printf("uid:    %u\n", (unsigned)a.uid);
    printf("gid:    %u\n", (unsigned)a.gid);
    printf("nlink:  %llu\n", (unsigned long long)a.nlink);
    printf("size:   %llu\n", (unsigned long long)a.size);
    (void)stm_9p_clunk(c, WORK_FID);
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: read (cat).                                                */
/* ────────────────────────────────────────────────────────────────────── */

static int cmd_read(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs read PATH\n");
        return EXIT_USAGE;
    }
    path_t p;
    if (parse_path(argv[0], &p) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    p.count, p.names, qids, &walked);
    if (rc != STM_OK) {
        perr("walk", rc);
        return status_to_exit(rc);
    }

    stm_9p_qid qid;
    rc = stm_9p_lopen(c, WORK_FID, STM_9P_O_RDONLY, &qid, NULL);
    if (rc != STM_OK) {
        perr("open", rc);
        (void)stm_9p_clunk(c, WORK_FID);
        return status_to_exit(rc);
    }

    /* SWISS-4q P0-3: 8 MiB heap-allocated read buffer. The previous
     * 8 KiB stack buffer caused two problems:
     *   - Each Tread = 8 KiB. For a 2 GB file: 262 144 reads.
     *   - For sub-extent reads, stm_sync_read_extent_locked
     *     decrypts the FULL extent (~ recordsize) for any read
     *     within it. With 8 MiB extents and 8 KiB reads,
     *     decryption work is amplified ~1000×.
     * Bumping to 8 MiB matches MSIZE_MAX so each Tread aligns
     * with one extent's worth of decrypted plaintext. */
    enum { CMD_READ_BUF = 8u << 20 };  /* 8 MiB */
    uint8_t *rbuf = (uint8_t *)malloc(CMD_READ_BUF);
    if (!rbuf) {
        fprintf(stderr, "stratum-fs: read: alloc buffer failed\n");
        (void)stm_9p_clunk(c, WORK_FID);
        return EXIT_IO;
    }
    uint64_t offset = 0;
    while (1) {
        uint32_t got = 0;
        rc = stm_9p_read(c, WORK_FID, offset, rbuf,
                              (uint32_t)CMD_READ_BUF, &got);
        if (rc != STM_OK) {
            perr("read", rc);
            free(rbuf);
            (void)stm_9p_clunk(c, WORK_FID);
            return status_to_exit(rc);
        }
        if (got == 0) break;
        if (fwrite(rbuf, 1, got, stdout) != got) {
            fprintf(stderr, "stratum-fs: short stdout write\n");
            free(rbuf);
            (void)stm_9p_clunk(c, WORK_FID);
            return EXIT_IO;
        }
        offset += got;
    }
    /* Mostly stdout is a file, and its last bytes are written here or at exit, where a
     * failure would go unseen. */
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "stratum-fs: writing the output failed: %s\n", strerror(errno));
        free(rbuf);
        (void)stm_9p_clunk(c, WORK_FID);
        return EXIT_IO;
    }
    free(rbuf);
    (void)stm_9p_clunk(c, WORK_FID);
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: write (cat-stdin-into-file).                              */
/* ────────────────────────────────────────────────────────────────────── */

#define UNMAKE_FID 198u

/* What write -n made and could not finish goes again. */
static void unmake(stm_9p_client *c, const path_t *parent, const char *name)
{
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    if (stm_9p_walk(c, ROOT_FID, UNMAKE_FID, parent->count, parent->names,
                    qids, &walked) != STM_OK)
        return;
    stm_status rc = stm_9p_unlinkat(c, UNMAKE_FID, name, 0);
    (void)stm_9p_clunk(c, UNMAKE_FID);
    /* Another client's commit may already hold the file: the removal is committed too,
     * or a crash brings the partial file back. */
    if (rc == STM_OK) (void)stm_9p_fsync(c, ROOT_FID, /*datasync=*/0);
}

/* Set by a command that made its own work durable, so the dispatcher's sync is not
 * repeated. */
static bool g_synced;

static int parse_mode(const char *s, uint32_t *mode)
{
    if (s[0] < '0' || s[0] > '7') return -1;
    char *end = NULL;
    errno = 0;
    unsigned long m = strtoul(s, &end, 8);
    if (errno != 0 || *end != '\0' || m > 07777u) return -1;
    *mode = (uint32_t)m;
    return 0;
}

/* SWISS-4q P0-3: 8 MiB heap buffer matching MSIZE_MAX so each fread is one Twrite. */
enum { CMD_WRITE_BUF = 8u << 20 };

static int write_into(stm_9p_client *c, char **argv, bool only_new, uint32_t mode,
                      uint8_t *buf);

static int cmd_write(stm_9p_client *c, int argc, char **argv)
{
    /* -n: a new file only. A name that is there is refused, and what this made is
     * removed if the write or its commit fails, so a copy never truncates or removes
     * another's file. -m: the mode a new file is born with. */
    bool only_new = false;
    uint32_t mode = 0644u;
    while (argc > 1 && argv[0][0] == '-') {
        if (strcmp(argv[0], "-n") == 0) {
            only_new = true;
            argc--;
            argv++;
        } else if (strcmp(argv[0], "-m") == 0 && argc > 2 && parse_mode(argv[1], &mode) == 0) {
            argc -= 2;
            argv += 2;
        } else {
            break;
        }
    }
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs write [-n] [-m MODE] PATH < input\n");
        return EXIT_USAGE;
    }
    /* Before anything is made, so its failure leaves nothing behind. */
    uint8_t *buf = (uint8_t *)malloc(CMD_WRITE_BUF);
    if (!buf) {
        fprintf(stderr, "stratum-fs: write: alloc buffer failed\n");
        return EXIT_IO;
    }
    int ret = write_into(c, argv, only_new, mode, buf);
    free(buf);
    return ret;
}

static int write_into(stm_9p_client *c, char **argv, bool only_new, uint32_t mode,
                      uint8_t *buf)
{
    path_t parent;
    const char *name = NULL;
    if (split_parent_name(argv[0], &parent, &name) < 0) return EXIT_USAGE;

    /* Walk root → WORK_FID for the parent dir. */
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    parent.count, parent.names, qids, &walked);
    if (rc != STM_OK) {
        perr("walk parent", rc);
        return status_to_exit(rc);
    }

    /* lcreate name (which rebinds WORK_FID to the new file, opened
     * RDWR + TRUNC). If name already exists, fall back to walk + open
     * + truncate. */
    stm_9p_qid q;
    rc = stm_9p_lcreate(c, WORK_FID, name,
                            STM_9P_O_WRONLY | STM_9P_O_TRUNC,
                            mode, (uint32_t)getgid(), &q, NULL);
    bool made = rc == STM_OK;
    if (only_new && !made) {
        if (rc == STM_EEXIST) fprintf(stderr, "stratum-fs: %s exists\n", argv[0]);
        else perr("lcreate", rc);
        (void)stm_9p_clunk(c, WORK_FID);
        return rc == STM_EEXIST ? EXIT_EXISTS : status_to_exit(rc);
    }
    /* SWISS-4a: synthetic-FS servers (slate, /ctl/) don't implement
     * Tlcreate at all — they expose pre-existing virtual files only.
     * Falling back to walk-then-lopen on ENOTSUPPORTED treats them
     * the same as EEXIST does for real filesystems. */
    if (rc == STM_EEXIST || rc == STM_ENOTSUPPORTED) {
        /* Already exists — clunk parent, walk to file, open + truncate.
         *
         * R128 P1-1 (user-reported 2026-05-08 EINVAL on host→stm copy
         * when destination existed as a directory): before lopen with
         * O_TRUNC, getattr to verify the existing entry is a regular
         * file. If it's a dir or symlink, surface a clean error
         * BEFORE the server's TRUNC-on-non-regular path fires. The
         * server's posture (with this commit) returns EISDIR on dir,
         * but the client-side pre-check gives a friendlier message
         * AND saves a round-trip on the always-failing path. Symlinks
         * stay EINVAL (Linux behavior: O_TRUNC on symlink is unspec). */
        (void)stm_9p_clunk(c, WORK_FID);
        path_t p_full;
        if (parse_path(argv[0], &p_full) < 0) return EXIT_USAGE;
        rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                             p_full.count, p_full.names, qids, &walked);
        if (rc != STM_OK) { perr("walk file", rc); return status_to_exit(rc); }
        stm_9p_attr a;
        rc = stm_9p_getattr(c, WORK_FID, STM_9P_GETATTR_MODE, &a);
        if (rc != STM_OK) {
            perr("getattr", rc);
            (void)stm_9p_clunk(c, WORK_FID);
            return status_to_exit(rc);
        }
        uint32_t typ = a.mode & 0170000u;
        if (typ == 0040000u) {                      /* S_IFDIR */
            fprintf(stderr,
                "stratum-fs: %s is a directory; refusing to overwrite with file\n",
                argv[0]);
            (void)stm_9p_clunk(c, WORK_FID);
            return EXIT_IO;
        }
        if (typ != 0100000u && typ != 0u) {         /* not S_IFREG */
            fprintf(stderr,
                "stratum-fs: %s is not a regular file (mode=0%o); "
                "refusing to overwrite\n",
                argv[0], a.mode);
            (void)stm_9p_clunk(c, WORK_FID);
            return EXIT_IO;
        }
        rc = stm_9p_lopen(c, WORK_FID,
                              STM_9P_O_WRONLY | STM_9P_O_TRUNC, &q, NULL);
        if (rc != STM_OK) {
            perr("open", rc);
            (void)stm_9p_clunk(c, WORK_FID);
            return status_to_exit(rc);
        }
    } else if (rc != STM_OK) {
        perr("lcreate", rc);
        (void)stm_9p_clunk(c, WORK_FID);
        return status_to_exit(rc);
    }

    /* Stream stdin → fid.
     *
     * SWISS-4r-11: bumped from 8 KiB to 1 MiB. Each Twrite generates
     * an extent record on the server side; smaller chunks → ~125×
     * more extents per byte written → metadata exhaustion (-75
     * STM_EOVERFLOW or -28 STM_ENOSPC) on workloads as small as
     * 500 KB before this. The bump is a bandaid — SWISS-4q's
     * writeback-aggregation layer is the architectural fix — but
     * it pushes the pain threshold from ~hundreds-of-KB to
     * ~hundreds-of-MB on default 64 MB volumes, which covers the
     * basic-CRUD scenarios the user is currently testing.
     *
     * Heap-allocate so the 1 MiB doesn't blow stratum-fs's stack
     * frame when invoked from spawn fanouts. The actual chunk
     * sent over the wire is bounded by the negotiated msize
     * minus headers (typically ~120 KiB at 128 KiB msize); the
     * bigger client buffer reduces fread() syscalls + amortises
     * stdin pipe latency. R128 doctrine carry — perr() on err.
     */
    /* SWISS-4q P0-3: 8 MiB heap buffer matching MSIZE_MAX so each
     * fread → one Twrite (no inner-loop chunking). Combined with
     * the 4 KiB-aligned client clamp, every Twrite produces ONE
     * server-side extent of up to ~8 MiB. 2 GB sequential write
     * → ~256 extents (vs 16384 at the prior 1 MiB cap). */
    uint64_t offset = 0;
    int ret = 0;
    while (ret == 0) {
        size_t got = fread(buf, 1, CMD_WRITE_BUF, stdin);
        if (got == 0) {
            /* An input that failed to read ends the loop the way its end does. */
            if (ferror(stdin)) {
                fprintf(stderr, "stratum-fs: reading the input failed: %s\n", strerror(errno));
                ret = EXIT_IO;
            }
            break;
        }
        uint32_t pos = 0;
        while (pos < (uint32_t)got) {
            uint32_t written = 0;
            rc = stm_9p_write(c, WORK_FID, offset + pos,
                                  buf + pos, (uint32_t)got - pos, &written);
            if (rc != STM_OK) {
                perr("write", rc);
                ret = status_to_exit(rc);
                break;
            }
            if (written == 0) {
                fprintf(stderr, "stratum-fs: server returned written=0\n");
                ret = EXIT_IO;
                break;
            }
            pos += written;
        }
        offset += got;
    }
    (void)stm_9p_clunk(c, WORK_FID);
    if (ret == 0 && only_new) {
        /* The dispatcher's sync, done here where a failed one can still take the file
         * away: what this made is committed, or removed. */
        stm_status srv = stm_9p_fsync(c, ROOT_FID, /*datasync=*/0);
        g_synced = true;
        if (srv != STM_OK) {
            fprintf(stderr, "stratum-fs: post-op sync failed: status=%d\n", (int)srv);
            ret = EXIT_IO;
        }
    }
    if (ret != 0 && made && only_new) unmake(c, &parent, name);
    return ret;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: mkdir.                                                     */
/* ────────────────────────────────────────────────────────────────────── */

static int cmd_mkdir(stm_9p_client *c, int argc, char **argv)
{
    uint32_t mode = 0755u;
    if (argc == 3 && strcmp(argv[0], "-m") == 0 && parse_mode(argv[1], &mode) == 0) {
        argc -= 2;
        argv += 2;
    }
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs mkdir [-m MODE] PATH\n");
        return EXIT_USAGE;
    }
    path_t parent;
    const char *name = NULL;
    if (split_parent_name(argv[0], &parent, &name) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    parent.count, parent.names, qids, &walked);
    if (rc != STM_OK) { perr("walk parent", rc); return status_to_exit(rc); }

    stm_9p_qid q;
    rc = stm_9p_mkdir(c, WORK_FID, name, mode, (uint32_t)getgid(), &q);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK) { perr("mkdir", rc); return status_to_exit(rc); }
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: put — recursively copy a host directory tree into the pool. */
/*                                                                         */
/* `stratum-fs put LOCAL_DIR REMOTE_DIR` mirrors the CONTENTS of host dir  */
/* LOCAL_DIR into pool dir REMOTE_DIR (created if absent), in ONE 9P        */
/* session. Unlike repeated `write`/`mkdir` calls (a process + Tversion+    */
/* Tattach each), put descends incrementally with a current-directory fid,  */
/* so each op walks <=1 component: it never hits the 16-component Twalk cap  */
/* on deep trees AND avoids thousands of process spawns. Symlinks and other  */
/* non-regular entries are skipped with a warning (the caller is expected to */
/* stage a deref'd, regular-file tree). Exec bits are preserved (0755 vs     */
/* 0644). Used by the Thylacine build to bake a ~150 MB Go GOROOT into       */
/* pool.img -- a per-file CLI loop over that tree is infeasible.             */
/* ────────────────────────────────────────────────────────────────────── */

/* Fids for the put descent: a per-depth directory fid (based at 200 to clear
 * ROOT_FID/WORK_FID) + a scratch fid for file creation. lcreate rebinds its
 * fid, so a file uses a 0-walk clone of the current dir fid. */
#define PUT_DIR_FID_BASE 200u
#define PUT_FILE_FID     199u
#define PUT_MAX_DEPTH    48u     /* dir fids 200..247; deeper trees refused */

/* Stream a host file into a freshly-created file `name` under `dir_fid`. */
static int put_one_file(stm_9p_client *c, uint32_t dir_fid, const char *name,
                        const char *local_path, uint32_t mode,
                        uint8_t *buf, size_t bufsz)
{
    FILE *f = fopen(local_path, "rb");
    if (!f) {
        fprintf(stderr, "stratum-fs: put: open host file %s: %s\n",
                local_path, strerror(errno));
        return EXIT_IO;
    }
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    /* Clone dir_fid -> PUT_FILE_FID (0-component walk) so lcreate can rebind
     * it to the new file without losing the directory fid. */
    stm_status rc = stm_9p_walk(c, dir_fid, PUT_FILE_FID, 0, NULL, qids, &walked);
    if (rc != STM_OK) { perr("put clone dir", rc); fclose(f); return status_to_exit(rc); }
    stm_9p_qid q;
    rc = stm_9p_lcreate(c, PUT_FILE_FID, name, STM_9P_O_WRONLY | STM_9P_O_TRUNC,
                            mode, (uint32_t)getgid(), &q, NULL);
    if (rc == STM_EEXIST || rc == STM_ENOTSUPPORTED) {
        /* Re-run over an existing tree: clunk the clone, re-clone, walk to the
         * existing file by name, open + truncate. */
        (void)stm_9p_clunk(c, PUT_FILE_FID);
        const char *nm = name;
        rc = stm_9p_walk(c, dir_fid, PUT_FILE_FID, 1, &nm, qids, &walked);
        if (rc != STM_OK) { perr("put walk existing", rc); fclose(f); return status_to_exit(rc); }
        rc = stm_9p_lopen(c, PUT_FILE_FID, STM_9P_O_WRONLY | STM_9P_O_TRUNC, &q, NULL);
        if (rc != STM_OK) {
            perr("put open existing", rc);
            (void)stm_9p_clunk(c, PUT_FILE_FID);
            fclose(f);
            return status_to_exit(rc);
        }
    } else if (rc != STM_OK) {
        perr("put lcreate", rc);
        (void)stm_9p_clunk(c, PUT_FILE_FID);
        fclose(f);
        return status_to_exit(rc);
    }
    uint64_t offset = 0;
    int ret = 0;
    while (1) {
        size_t got = fread(buf, 1, bufsz, f);
        if (got == 0) break;
        uint32_t pos = 0;
        while (pos < (uint32_t)got) {
            uint32_t written = 0;
            rc = stm_9p_write(c, PUT_FILE_FID, offset + pos, buf + pos,
                                  (uint32_t)got - pos, &written);
            if (rc != STM_OK) { perr("put write", rc); ret = status_to_exit(rc); goto done; }
            if (written == 0) {
                fprintf(stderr, "stratum-fs: put: server returned written=0\n");
                ret = EXIT_IO; goto done;
            }
            pos += written;
        }
        offset += got;
    }
    if (ferror(f)) {
        fprintf(stderr, "stratum-fs: put: read error on %s\n", local_path);
        ret = EXIT_IO;
    }
done:
    (void)stm_9p_clunk(c, PUT_FILE_FID);
    fclose(f);
    return ret;
}

/* Recursively mirror the contents of host dir `local_path` into the open pool
 * directory `dir_fid`. `depth` indexes the per-level dir fid. */
static int put_tree(stm_9p_client *c, uint32_t dir_fid, const char *local_path,
                    uint32_t depth, uint8_t *buf, size_t bufsz)
{
    if (depth >= PUT_MAX_DEPTH) {
        fprintf(stderr, "stratum-fs: put: tree deeper than %u levels at %s\n",
                PUT_MAX_DEPTH, local_path);
        return EXIT_IO;
    }
    DIR *d = opendir(local_path);
    if (!d) {
        fprintf(stderr, "stratum-fs: put: opendir %s: %s\n",
                local_path, strerror(errno));
        return EXIT_IO;
    }
    int ret = 0;
    char child[4096];
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' && (de->d_name[1] == '\0' ||
            (de->d_name[1] == '.' && de->d_name[2] == '\0'))) continue;
        int n = snprintf(child, sizeof child, "%s/%s", local_path, de->d_name);
        if (n < 0 || (size_t)n >= sizeof child) {
            fprintf(stderr, "stratum-fs: put: host path too long under %s\n", local_path);
            ret = EXIT_IO; break;
        }
        struct stat st;
        if (lstat(child, &st) != 0) {
            fprintf(stderr, "stratum-fs: put: lstat %s: %s\n", child, strerror(errno));
            ret = EXIT_IO; break;
        }
        if (S_ISDIR(st.st_mode)) {
            /* Carry the host directory's permission bits (TLY task #50:
             * a world-writable staged game dir -- Quake's config.cfg
             * lands there as the session user -- must stay writable in
             * the pool; a hardcoded 0755 silently dropped the bake's
             * chmod). Regular files below keep the exec-bit-derived
             * 0755/0644 normalization (host artifacts carry odd modes;
             * content-derived is the deliberate policy there). */
            stm_9p_qid q;
            stm_status rc = stm_9p_mkdir(c, dir_fid, de->d_name,
                                             (uint32_t)(st.st_mode & 0777u),
                                             (uint32_t)getgid(), &q);
            if (rc != STM_OK && rc != STM_EEXIST) {
                perr("put mkdir", rc); ret = status_to_exit(rc); break;
            }
            uint32_t child_fid = PUT_DIR_FID_BASE + depth + 1u;
            stm_9p_qid qids[STM_9P_MAX_WALK];
            uint16_t walked = 0;
            const char *nm = de->d_name;
            rc = stm_9p_walk(c, dir_fid, child_fid, 1, &nm, qids, &walked);
            if (rc != STM_OK) { perr("put walk child", rc); ret = status_to_exit(rc); break; }
            ret = put_tree(c, child_fid, child, depth + 1u, buf, bufsz);
            (void)stm_9p_clunk(c, child_fid);
            if (ret != 0) break;
        } else if (S_ISREG(st.st_mode)) {
            uint32_t mode = (st.st_mode & 0111u) ? 0755u : 0644u;
            ret = put_one_file(c, dir_fid, de->d_name, child, mode, buf, bufsz);
            if (ret != 0) break;
        } else if (S_ISLNK(st.st_mode)) {
            /* Recreate the link, do not follow it. A rootfs is mostly
             * symlinks -- Alpine's /bin/sh IS one -- so dropping them
             * produces an image whose shell does not exist. st_size is the
             * target length for a link, but it can go stale between the
             * lstat and the readlink, so size the buffer from PATH_MAX and
             * treat a full buffer as truncation rather than trusting it. */
            char target[4096];
            ssize_t tlen = readlink(child, target, sizeof target - 1);
            if (tlen < 0) {
                fprintf(stderr, "stratum-fs: put: readlink %s: %s\n",
                        child, strerror(errno));
                ret = EXIT_IO; break;
            }
            if ((size_t)tlen >= sizeof target - 1) {
                fprintf(stderr, "stratum-fs: put: symlink target too long at %s\n",
                        child);
                ret = EXIT_IO; break;
            }
            target[tlen] = '\0';
            stm_9p_qid q;
            stm_status rc = stm_9p_symlink(c, dir_fid, de->d_name, target,
                                               (uint32_t)getgid(), &q);
            if (rc != STM_OK && rc != STM_EEXIST) {
                perr("put symlink", rc); ret = status_to_exit(rc); break;
            }
        } else {
            /* Device nodes, sockets, FIFOs. Still not carried -- but a HARD
             * error now, not a skip. This arm used to swallow symlinks too,
             * and because it left `ret` alone the whole put exited 0 with the
             * links missing: a green ledger over an incomplete image. If a
             * corpus legitimately contains one of these, that is a decision
             * to make deliberately, not one to discover from a boot failure. */
            fprintf(stderr, "stratum-fs: put: %s is not a file, directory, or "
                            "symlink -- refusing to silently omit it\n", child);
            ret = EXIT_IO; break;
        }
    }
    closedir(d);
    return ret;
}

static int cmd_put(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: stratum-fs put LOCAL_DIR REMOTE_DIR\n");
        return EXIT_USAGE;
    }
    const char *local_dir = argv[0];
    const char *remote_dir = argv[1];
    struct stat lst;
    if (stat(local_dir, &lst) != 0 || !S_ISDIR(lst.st_mode)) {
        fprintf(stderr, "stratum-fs: put: %s is not a host directory\n", local_dir);
        return EXIT_USAGE;
    }
    /* Ensure REMOTE_DIR exists: walk its parent + mkdir the leaf (idempotent). */
    path_t parent;
    const char *leaf = NULL;
    if (split_parent_name(remote_dir, &parent, &leaf) < 0) return EXIT_USAGE;
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID, parent.count, parent.names,
                                    qids, &walked);
    if (rc != STM_OK) { perr("put walk remote parent", rc); return status_to_exit(rc); }
    stm_9p_qid q;
    /* The remote base carries the local root's mode bits too (the
     * put_tree child-dir rule, applied to the tree root; lst holds the
     * already-verified stat of local_dir from the entry check). */
    uint32_t base_mode = (uint32_t)(lst.st_mode & 0777u);
    rc = stm_9p_mkdir(c, WORK_FID, leaf, base_mode, (uint32_t)getgid(), &q);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK && rc != STM_EEXIST) {
        perr("put mkdir remote base", rc); return status_to_exit(rc);
    }
    /* Walk ROOT -> the base dir fid for REMOTE_DIR (a shallow mount-point, so
     * <=16 components); the recursion below never re-walks from root. */
    path_t base;
    if (parse_path(remote_dir, &base) < 0) return EXIT_USAGE;
    rc = stm_9p_walk(c, ROOT_FID, PUT_DIR_FID_BASE, base.count, base.names,
                         qids, &walked);
    if (rc != STM_OK) { perr("put walk remote base", rc); return status_to_exit(rc); }
    enum { PUT_BUF = 8u << 20 };    /* match the write-path 8 MiB extent buffer */
    uint8_t *buf = (uint8_t *)malloc(PUT_BUF);
    if (!buf) {
        fprintf(stderr, "stratum-fs: put: alloc buffer failed\n");
        (void)stm_9p_clunk(c, PUT_DIR_FID_BASE);
        return EXIT_IO;
    }
    int ret = put_tree(c, PUT_DIR_FID_BASE, local_dir, 0, buf, PUT_BUF);
    free(buf);
    (void)stm_9p_clunk(c, PUT_DIR_FID_BASE);
    return ret;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: create (touch).                                            */
/* ────────────────────────────────────────────────────────────────────── */

static int cmd_create(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs create PATH\n");
        return EXIT_USAGE;
    }
    path_t parent;
    const char *name = NULL;
    if (split_parent_name(argv[0], &parent, &name) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    parent.count, parent.names, qids, &walked);
    if (rc != STM_OK) { perr("walk parent", rc); return status_to_exit(rc); }

    stm_9p_qid q;
    rc = stm_9p_lcreate(c, WORK_FID, name, STM_9P_O_RDWR,
                            0644u, (uint32_t)getgid(), &q, NULL);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK) { perr("create", rc); return status_to_exit(rc); }
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommands: rm + rmdir.                                               */
/* ────────────────────────────────────────────────────────────────────── */

static int unlink_with_flag(stm_9p_client *c, const char *path, uint32_t flags,
                              const char *opname)
{
    path_t parent;
    const char *name = NULL;
    if (split_parent_name(path, &parent, &name) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    parent.count, parent.names, qids, &walked);
    if (rc != STM_OK) { perr("walk parent", rc); return status_to_exit(rc); }

    rc = stm_9p_unlinkat(c, WORK_FID, name, flags);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK) { perr(opname, rc); return status_to_exit(rc); }
    return 0;
}

static int cmd_rm(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs rm PATH\n");
        return EXIT_USAGE;
    }
    return unlink_with_flag(c, argv[0], /*flags=*/0, "rm");
}

static int cmd_rmdir(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs rmdir PATH\n");
        return EXIT_USAGE;
    }
    return unlink_with_flag(c, argv[0], STM_9P_AT_REMOVEDIR, "rmdir");
}

/* SWISS-4r-9: recursive remove of dir tree. Mirrors `rm -rf` —
 * never asks for confirmation; bails on first child failure with
 * a partial-deletion-state on the volume. The TUI's batch-delete
 * F8 path now invokes this for stm-side dirs (host side uses
 * std::fs::remove_dir_all). Without this, the prior TUI path
 * dispatched plain `rm` on a dir, the server returned STM_EISDIR,
 * the 9P-client mapped it to STM_EINVAL (pre-SWISS-4r-7), and the
 * user saw "status=-22" with no clear path forward.
 *
 * Recursion uses dir entries via Treaddir. Each pass: walk to
 * dir, lopen+readdir, accumulate entries into a heap list, clunk;
 * then for each child — if dir, recurse; if file/link, unlinkat.
 * After children: rmdir self (parent walk + Tunlinkat with
 * AT_REMOVEDIR). Bail on first non-OK status; do NOT continue
 * past partial failure (caller decides retry).
 *
 * Bounded depth: STM_9P_MAX_WALK (16) limit applies per descent
 * step but the recursion itself is unbounded by stack depth —
 * each level pushes one stm_9p_walk call; deep trees would smash
 * the stack. v1.0 cap: 32-deep. Forward-noted: switch to
 * iterative-with-heap-stack for arbitrary depth.
 */

#define RMTREE_MAX_DEPTH  32u
#define RMTREE_FID_BASE   200u   /* per-depth scratch fid pool */

typedef struct {
    char  *name;
    size_t name_len;
    bool   is_dir;
    bool   is_link;
} rmtree_ent;

typedef struct {
    rmtree_ent *items;
    size_t      count;
    size_t      cap;
} rmtree_list;

static stm_status rmtree_collect_cb(const stm_9p_qid *qid, uint64_t cookie,
                                          uint8_t type, const char *name,
                                          size_t name_len, void *ctx)
{
    (void)cookie;
    rmtree_list *L = (rmtree_list *)ctx;
    if (name_len == 1u && name[0] == '.') return STM_OK;
    if (name_len == 2u && name[0] == '.' && name[1] == '.') return STM_OK;
    if (L->count == L->cap) {
        size_t nc = L->cap == 0 ? 32 : L->cap * 2;
        rmtree_ent *ne = (rmtree_ent *)realloc(L->items, nc * sizeof(rmtree_ent));
        if (!ne) return STM_ENOMEM;
        L->items = ne;
        L->cap = nc;
    }
    char *nm = (char *)malloc(name_len + 1);
    if (!nm) return STM_ENOMEM;
    memcpy(nm, name, name_len);
    nm[name_len] = '\0';
    L->items[L->count].name = nm;
    L->items[L->count].name_len = name_len;
    L->items[L->count].is_dir =
        (type == 4u) || ((qid->type & STM_9P_QTDIR) != 0u);
    L->items[L->count].is_link =
        (type == 10u) || ((qid->type & STM_9P_QTSYMLINK) != 0u);
    L->count++;
    return STM_OK;
}

static void rmtree_list_free(rmtree_list *L)
{
    for (size_t i = 0; i < L->count; i++) free(L->items[i].name);
    free(L->items);
    L->items = NULL;
    L->count = 0;
    L->cap = 0;
}

/* Walk root → dir_fid for `path`, lopen+readdir into `out_list`,
 * clunk dir_fid. */
static stm_status rmtree_list_dir(stm_9p_client *c, const char *path,
                                        uint32_t dir_fid, rmtree_list *out_list)
{
    path_t p;
    if (parse_path(path, &p) < 0) return STM_EINVAL;
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, dir_fid,
                                       p.count, p.names, qids, &walked);
    if (rc != STM_OK) return rc;
    stm_9p_qid q;
    rc = stm_9p_lopen(c, dir_fid, STM_9P_O_RDONLY | STM_9P_O_DIRECTORY,
                          &q, NULL);
    if (rc != STM_OK) {
        (void)stm_9p_clunk(c, dir_fid);
        return rc;
    }
    uint64_t cursor = 0;
    for (int iter = 0; iter < 1024; iter++) {
        uint64_t next = 0;
        uint32_t emitted = 0;
        rc = stm_9p_readdir(c, dir_fid, cursor, 64u * 1024u,
                                rmtree_collect_cb, out_list,
                                &emitted, &next);
        if (rc != STM_OK) break;
        if (emitted == 0u) break;       /* exhausted */
        if (next == cursor) break;       /* defensive: no progress */
        cursor = next;
    }
    (void)stm_9p_clunk(c, dir_fid);
    return rc;
}

/* Recursively remove `path` (must be a dir). depth is the current
 * recursion depth (caller passes 0). */
static stm_status rmtree_recurse(stm_9p_client *c, const char *path, unsigned depth)
{
    if (depth >= RMTREE_MAX_DEPTH) return STM_EOVERFLOW;
    uint32_t my_fid = RMTREE_FID_BASE + depth;
    rmtree_list L = {0};
    stm_status rc = rmtree_list_dir(c, path, my_fid, &L);
    if (rc != STM_OK) {
        rmtree_list_free(&L);
        return rc;
    }
    /* Walk children. Build per-child path "<path>/<name>" for nested
     * recursion + unlinkat. */
    size_t plen = strlen(path);
    bool path_is_root = (plen == 1 && path[0] == '/');
    for (size_t i = 0; i < L.count; i++) {
        size_t need = plen + 1 + L.items[i].name_len + 1;
        char *cp = (char *)malloc(need);
        if (!cp) { rc = STM_ENOMEM; break; }
        if (path_is_root) {
            cp[0] = '/';
            memcpy(cp + 1, L.items[i].name, L.items[i].name_len);
            cp[1 + L.items[i].name_len] = '\0';
        } else {
            memcpy(cp, path, plen);
            cp[plen] = '/';
            memcpy(cp + plen + 1, L.items[i].name, L.items[i].name_len);
            cp[plen + 1 + L.items[i].name_len] = '\0';
        }
        if (L.items[i].is_dir && !L.items[i].is_link) {
            rc = rmtree_recurse(c, cp, depth + 1u);
        } else {
            rc = (stm_status)unlink_with_flag(c, cp, /*flags=*/0, "rm");
            if (rc != 0) {
                /* unlink_with_flag returned an EXIT_* code; map to a
                 * non-OK status so the upper recursion bails. */
                rc = STM_EIO;
            } else {
                rc = STM_OK;
            }
        }
        free(cp);
        if (rc != STM_OK) break;
    }
    rmtree_list_free(&L);
    if (rc != STM_OK) return rc;
    /* Now rmdir self (don't rmdir "/"). */
    if (!path_is_root) {
        int xrc = unlink_with_flag(c, path, STM_9P_AT_REMOVEDIR, "rmdir");
        if (xrc != 0) return STM_EIO;
    }
    return STM_OK;
}

static int cmd_rmtree(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs rmtree PATH\n");
        return EXIT_USAGE;
    }
    /* Refuse to rmtree "/" — too easy to footgun. The TUI never
     * targets root for delete (cwd-relative selection bounds it). */
    if (strcmp(argv[0], "/") == 0) {
        fprintf(stderr, "stratum-fs: refusing to rmtree /\n");
        return EXIT_IO;
    }
    /* If the target is a regular file, just rm it (idempotent shape:
     * caller can pass any path and rmtree handles it). */
    path_t p_full;
    if (parse_path(argv[0], &p_full) < 0) return EXIT_USAGE;
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                       p_full.count, p_full.names, qids, &walked);
    if (rc != STM_OK) { perr("walk", rc); return status_to_exit(rc); }
    stm_9p_attr a;
    rc = stm_9p_getattr(c, WORK_FID, STM_9P_GETATTR_MODE, &a);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK) { perr("getattr", rc); return status_to_exit(rc); }
    if ((a.mode & 0170000u) == 0040000u) {
        rc = rmtree_recurse(c, argv[0], 0u);
        if (rc != STM_OK) { perr("rmtree", rc); return status_to_exit(rc); }
        return 0;
    }
    /* Non-dir: plain rm. */
    return unlink_with_flag(c, argv[0], 0u, "rm");
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: chmod.                                                     */
/* ────────────────────────────────────────────────────────────────────── */

static int cmd_chmod(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: stratum-fs chmod MODE PATH\n");
        return EXIT_USAGE;
    }
    /* Parse mode as octal. */
    char *end = NULL;
    unsigned long mode = strtoul(argv[0], &end, 8);
    if (!end || *end != '\0' || mode > 07777) {
        fprintf(stderr, "stratum-fs: chmod: bad mode %s (must be octal ≤ 7777)\n",
                argv[0]);
        return EXIT_USAGE;
    }
    path_t p;
    if (parse_path(argv[1], &p) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    p.count, p.names, qids, &walked);
    if (rc != STM_OK) { perr("walk", rc); return status_to_exit(rc); }

    stm_9p_setattr_in in = {0};
    in.valid = STM_9P_SETATTR_MODE;
    in.mode  = (uint32_t)mode;
    rc = stm_9p_setattr(c, WORK_FID, &in);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK) { perr("chmod", rc); return status_to_exit(rc); }
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommands: mv + ln + lns + readlink.                                 */
/* ────────────────────────────────────────────────────────────────────── */

static int cmd_mv(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: stratum-fs mv OLDPATH NEWPATH\n");
        return EXIT_USAGE;
    }
    path_t old_parent, new_parent;
    const char *old_name = NULL, *new_name = NULL;
    if (split_parent_name(argv[0], &old_parent, &old_name) < 0) return EXIT_USAGE;
    if (split_parent_name(argv[1], &new_parent, &new_name) < 0) return EXIT_USAGE;

    /* Walk old parent → WORK_FID, new parent → WORK_FID + 1. */
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    old_parent.count, old_parent.names,
                                    qids, &walked);
    if (rc != STM_OK) { perr("walk old parent", rc); return status_to_exit(rc); }
    rc = stm_9p_walk(c, ROOT_FID, WORK_FID + 1,
                         new_parent.count, new_parent.names, qids, &walked);
    if (rc != STM_OK) {
        perr("walk new parent", rc);
        (void)stm_9p_clunk(c, WORK_FID);
        return status_to_exit(rc);
    }

    rc = stm_9p_renameat(c, WORK_FID, old_name, WORK_FID + 1, new_name);
    (void)stm_9p_clunk(c, WORK_FID);
    (void)stm_9p_clunk(c, WORK_FID + 1);
    if (rc != STM_OK) { perr("mv", rc); return status_to_exit(rc); }
    return 0;
}

static int cmd_ln(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: stratum-fs ln SRCPATH DSTPATH\n");
        return EXIT_USAGE;
    }
    path_t src, dst_parent;
    const char *dst_name = NULL;
    if (parse_path(argv[0], &src) < 0) return EXIT_USAGE;
    if (split_parent_name(argv[1], &dst_parent, &dst_name) < 0) return EXIT_USAGE;

    /* Walk src → WORK_FID, dst parent → WORK_FID + 1. */
    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    src.count, src.names, qids, &walked);
    if (rc != STM_OK) { perr("walk src", rc); return status_to_exit(rc); }
    rc = stm_9p_walk(c, ROOT_FID, WORK_FID + 1,
                         dst_parent.count, dst_parent.names, qids, &walked);
    if (rc != STM_OK) {
        perr("walk dst parent", rc);
        (void)stm_9p_clunk(c, WORK_FID);
        return status_to_exit(rc);
    }

    rc = stm_9p_link(c, WORK_FID + 1, WORK_FID, dst_name);
    (void)stm_9p_clunk(c, WORK_FID);
    (void)stm_9p_clunk(c, WORK_FID + 1);
    if (rc != STM_OK) { perr("ln", rc); return status_to_exit(rc); }
    return 0;
}

static int cmd_lns(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: stratum-fs lns TARGET LINKPATH\n");
        return EXIT_USAGE;
    }
    const char *target = argv[0];
    path_t parent;
    const char *name = NULL;
    if (split_parent_name(argv[1], &parent, &name) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    parent.count, parent.names, qids, &walked);
    if (rc != STM_OK) { perr("walk parent", rc); return status_to_exit(rc); }

    stm_9p_qid q;
    rc = stm_9p_symlink(c, WORK_FID, name, target,
                            (uint32_t)getgid(), &q);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK) { perr("lns", rc); return status_to_exit(rc); }
    return 0;
}

static int cmd_readlink(stm_9p_client *c, int argc, char **argv)
{
    if (argc != 1) {
        fprintf(stderr, "usage: stratum-fs readlink PATH\n");
        return EXIT_USAGE;
    }
    path_t p;
    if (parse_path(argv[0], &p) < 0) return EXIT_USAGE;

    stm_9p_qid qids[STM_9P_MAX_WALK];
    uint16_t walked = 0;
    stm_status rc = stm_9p_walk(c, ROOT_FID, WORK_FID,
                                    p.count, p.names, qids, &walked);
    if (rc != STM_OK) { perr("walk", rc); return status_to_exit(rc); }

    char  buf[4096];
    size_t got = 0;
    rc = stm_9p_readlink(c, WORK_FID, buf, sizeof buf, &got);
    (void)stm_9p_clunk(c, WORK_FID);
    if (rc != STM_OK) { perr("readlink", rc); return status_to_exit(rc); }
    printf("%s\n", buf);
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Subcommand: sync.                                                       */
/* ────────────────────────────────────────────────────────────────────── */

static int cmd_sync(stm_9p_client *c, int argc, char **argv)
{
    (void)argv;
    if (argc != 0) {
        fprintf(stderr, "usage: stratum-fs sync\n");
        return EXIT_USAGE;
    }
    /* Tfsync targets a fid; root suffices. v2.0 server routes to
     * stm_fs_commit (whole-pool) regardless of fid. */
    stm_status rc = stm_9p_fsync(c, ROOT_FID, /*datasync=*/0);
    if (rc != STM_OK) { perr("sync", rc); return status_to_exit(rc); }
    return 0;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Top-level dispatcher.                                                  */
/* ────────────────────────────────────────────────────────────────────── */

typedef int (*cmd_fn)(stm_9p_client *, int, char **);

typedef struct {
    const char *name;
    cmd_fn      fn;
    const char *brief;
    bool        mutates;       /* SWISS-4l: auto-fsync after success */
} cmd_entry;

static const cmd_entry CMDS[] = {
    { "ls",       cmd_ls,       "list directory entries",                        false },
    { "stat",     cmd_stat,     "show inode metadata",                           false },
    { "read",     cmd_read,     "write file contents to stdout",                 false },
    { "write",    cmd_write,    "write stdin to file (creates / truncates)",     true  },
    { "mkdir",    cmd_mkdir,    "create directory",                              true  },
    { "put",      cmd_put,      "recursively copy a host dir tree into the pool",true  },
    { "create",   cmd_create,   "create empty file (touch)",                     true  },
    { "rm",       cmd_rm,       "remove file",                                   true  },
    { "rmdir",    cmd_rmdir,    "remove empty directory",                        true  },
    { "rmtree",   cmd_rmtree,   "recursively remove file or dir tree (rm -rf)",  true  },
    { "chmod",    cmd_chmod,    "change permission bits (octal)",                true  },
    { "mv",       cmd_mv,       "rename",                                        true  },
    { "ln",       cmd_ln,       "hard link",                                     true  },
    { "lns",      cmd_lns,      "symbolic link",                                 true  },
    { "readlink", cmd_readlink, "read symlink target",                           false },
    { "sync",     cmd_sync,     "fsync (whole-pool commit)",                     false },
};

#define N_CMDS (sizeof(CMDS) / sizeof(CMDS[0]))

static void print_usage(void)
{
    fprintf(stderr,
        "usage: stratum-fs [-s SOCKET] CMD [ARGS...]\n"
        "       stratum-fs help\n"
        "\n"
        "Socket selection: -s SOCKET, $STRATUM_SOCKET, or %s.\n"
        "\n"
        "Commands:\n", DEFAULT_SOCKET);
    for (size_t i = 0; i < N_CMDS; i++) {
        fprintf(stderr, "  %-9s — %s\n", CMDS[i].name, CMDS[i].brief);
    }
}

int stm_cmd_fs_main(int argc, char **argv)
{
    /* Parse global flags before the subcommand. Only -s SOCKET. */
    const char *socket_path = getenv("STRATUM_SOCKET");
    if (!socket_path || socket_path[0] == '\0') socket_path = DEFAULT_SOCKET;

    int argi = 1;
    while (argi < argc && argv[argi][0] == '-') {
        if (strcmp(argv[argi], "-s") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "stratum-fs: -s requires an argument\n");
                return EXIT_USAGE;
            }
            socket_path = argv[argi + 1];
            argi += 2;
        } else if (strcmp(argv[argi], "-h") == 0 ||
                   strcmp(argv[argi], "--help") == 0) {
            print_usage();
            return 0;
        } else if (strcmp(argv[argi], "--") == 0) {
            argi++;
            break;
        } else {
            fprintf(stderr, "stratum-fs: unknown flag %s\n", argv[argi]);
            print_usage();
            return EXIT_USAGE;
        }
    }

    if (argi >= argc) {
        print_usage();
        return EXIT_USAGE;
    }

    const char *subcmd = argv[argi++];
    if (strcmp(subcmd, "help") == 0) {
        print_usage();
        return 0;
    }

    /* Look up subcommand. */
    const cmd_entry *entry = NULL;
    for (size_t i = 0; i < N_CMDS; i++) {
        if (strcmp(subcmd, CMDS[i].name) == 0) {
            entry = &CMDS[i];
            break;
        }
    }
    if (!entry) {
        fprintf(stderr, "stratum-fs: unknown command %s\n", subcmd);
        print_usage();
        return EXIT_USAGE;
    }

    /* Open connection + dispatch. */
    stm_9p_client *c = open_connection(socket_path);
    if (!c) return EXIT_IO;
    int rc = entry->fn(c, argc - argi, argv + argi);

    /* SWISS-4l (user-reported 2026-05-08 lost-data-on-TUI-close +
     * user request "flush after a completed operation"): every
     * mutating subcommand gets an automatic Tfsync at the end. The
     * server routes Tfsync to whole-pool stm_fs_commit, so a single
     * call after the mutation makes the entire write durable on disk.
     *
     * This guarantees that every successful `stratum fs <mutator>`
     * invocation leaves the volume in a state recoverable across:
     *   - clean stratumd shutdown (already worked before, now reliable)
     *   - SIGKILL of stratumd (data still lands because each mutating
     *     CLI call has already issued a Tfsync that committed the
     *     three-phase sync to disk)
     *   - host crash (the last successful CLI call is the recovery
     *     boundary; partial in-flight writes still under torn-write
     *     recovery from the superblock + Merkle root)
     *
     * Cost: one extra round-trip + a 3-phase sync per mutating CLI
     * call. For batch ops (multi-select F5) this is N syncs for N
     * items. v1.0 acceptable; SWISS-4d2's BackendClient could batch
     * the syncs if performance matters.
     *
     * Skipped on rc != 0 — the mutation didn't complete, no point
     * forcing a sync. */
    if (rc == 0 && entry->mutates && !g_synced) {
        stm_status srv = stm_9p_fsync(c, ROOT_FID, /*datasync=*/0);
        if (srv != STM_OK) {
            fprintf(stderr,
                "stratum-fs: post-op sync failed: status=%d "
                "(your write succeeded but is NOT yet durable on disk)\n",
                (int)srv);
            rc = EXIT_IO;
        }
    }

    stm_9p_close(c);
    return rc;
}
