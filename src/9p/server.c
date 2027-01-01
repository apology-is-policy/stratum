/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Stratum v2 — filesystem-side 9P2000.L server (P9-9P-1).
 *
 * Spec: specs/fid.tla -- every fid binding (Tattach / Twalk
 * success) maps to fid.tla::Walk; every IO success (Tread / Twrite
 * / Tgetattr / Tsetattr / Tlock / ...) maps to fid.tla::IOSuccess
 * (gated on cached_gen == current ino gen + alive); every IO that
 * the server rejects with ESTALE maps to fid.tla::IOReject; every
 * Tclunk maps to fid.tla::Clunk; connection close maps to
 * fid.tla::Detach.
 *
 * Composition with inode.tla: stale-fid detection uses the
 * (ino, si_gen) tuple-uniqueness contract from inode.tla — when
 * a fid's cached gen no longer equals the current si_gen of its
 * ino, the fid is stale and IO must reject with ESTALE.
 *
 * Audit-trigger surface: this module joins CLAUDE.md's trigger
 * list at this commit (P9-9P-1 substantive — foundation handlers
 * Tversion / Tattach / Tflush / Tclunk / Twalk / Tgetattr +
 * Rlerror dispatch). Unimplemented handlers reply Rlerror(ENOSYS)
 * — incrementally enabled by subsequent P9-9P-1 sub-commits.
 *
 * Concurrency: a single mutex serializes every operation on the
 * server. Per CLAUDE.md / ARCH §10, "one server instance = one
 * client connection = one fid namespace" — the daemon spawns one
 * server per accepted connection, so there's no cross-connection
 * contention here. The mutex protects the fid table against the
 * theoretical case where stm_9p_server_handle is called from
 * multiple threads on the same server (e.g., a future request-
 * pipelining shim).
 */

#include <stratum/9p.h>
#include <stratum/crypto.h>
#include <stratum/dirent.h>     /* STM_DT_* */
#include <stratum/fs.h>
#include <stratum/inode.h>
#include <stratum/locks.h>      /* STM_LOCK_SHARED / EXCLUSIVE */
#include <stratum/types.h>

#include "server_internal.h"
#include "wire.h"

#include <errno.h>
#include <fcntl.h>      /* O_* drift-guard checks */
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Tlopen flag values must match Linux verbatim. _Static_assert drift
 * guards. (Also wraps for compilers that don't expose Linux O_*; on
 * macOS some bits differ — the .L wire constants are FIXED, so the
 * server interprets the wire bits via STM_9P_O_* regardless.) */
#if defined(__linux__)
_Static_assert(STM_9P_O_RDONLY    == O_RDONLY,    "O_RDONLY drift");
_Static_assert(STM_9P_O_WRONLY    == O_WRONLY,    "O_WRONLY drift");
_Static_assert(STM_9P_O_RDWR      == O_RDWR,      "O_RDWR drift");
_Static_assert(STM_9P_O_CREAT     == O_CREAT,     "O_CREAT drift");
_Static_assert(STM_9P_O_EXCL      == O_EXCL,      "O_EXCL drift");
_Static_assert(STM_9P_O_TRUNC     == O_TRUNC,     "O_TRUNC drift");
_Static_assert(STM_9P_O_APPEND    == O_APPEND,    "O_APPEND drift");
/* Errno table drift guards — STM_9P_ECODE_* constants must equal the
 * host's <errno.h> values on Linux builds (verifies our hand-rolled
 * canonical table matches the kernel's). On non-Linux builds we use
 * the canonical table directly without comparison. */
_Static_assert(STM_9P_ECODE_EPERM        == EPERM,        "EPERM drift");
_Static_assert(STM_9P_ECODE_ENOENT       == ENOENT,       "ENOENT drift");
_Static_assert(STM_9P_ECODE_EIO          == EIO,          "EIO drift");
_Static_assert(STM_9P_ECODE_EBADF        == EBADF,        "EBADF drift");
_Static_assert(STM_9P_ECODE_EAGAIN       == EAGAIN,       "EAGAIN drift");
_Static_assert(STM_9P_ECODE_ENOMEM       == ENOMEM,       "ENOMEM drift");
_Static_assert(STM_9P_ECODE_EACCES       == EACCES,       "EACCES drift");
_Static_assert(STM_9P_ECODE_EBUSY        == EBUSY,        "EBUSY drift");
_Static_assert(STM_9P_ECODE_EEXIST       == EEXIST,       "EEXIST drift");
_Static_assert(STM_9P_ECODE_EXDEV        == EXDEV,        "EXDEV drift");
_Static_assert(STM_9P_ECODE_ENODEV       == ENODEV,       "ENODEV drift");
_Static_assert(STM_9P_ECODE_ENOTDIR      == ENOTDIR,      "ENOTDIR drift");
_Static_assert(STM_9P_ECODE_EISDIR       == EISDIR,       "EISDIR drift");
_Static_assert(STM_9P_ECODE_EINVAL       == EINVAL,       "EINVAL drift");
_Static_assert(STM_9P_ECODE_ENFILE       == ENFILE,       "ENFILE drift");
_Static_assert(STM_9P_ECODE_EFBIG        == EFBIG,        "EFBIG drift");
_Static_assert(STM_9P_ECODE_ENOSPC       == ENOSPC,       "ENOSPC drift");
_Static_assert(STM_9P_ECODE_EROFS        == EROFS,        "EROFS drift");
_Static_assert(STM_9P_ECODE_ERANGE       == ERANGE,       "ERANGE drift");
_Static_assert(STM_9P_ECODE_ENAMETOOLONG == ENAMETOOLONG, "ENAMETOOLONG drift");
_Static_assert(STM_9P_ECODE_ENOSYS       == ENOSYS,       "ENOSYS drift");
_Static_assert(STM_9P_ECODE_ENOTEMPTY    == ENOTEMPTY,    "ENOTEMPTY drift");
_Static_assert(STM_9P_ECODE_ENODATA      == ENODATA,      "ENODATA drift");
_Static_assert(STM_9P_ECODE_EPROTO       == EPROTO,       "EPROTO drift");
_Static_assert(STM_9P_ECODE_EOVERFLOW    == EOVERFLOW,    "EOVERFLOW drift");
_Static_assert(STM_9P_ECODE_ESTALE       == ESTALE,       "ESTALE drift");
#endif

/* P9-9P-3: drift guards for Tfallocate flag values and Tfadvise advice
 * values. The wire constants must equal the runtime stm_fs_* values so
 * the server can pass through verbatim without translation. (These are
 * runtime checks regardless of host — every supported OS uses identical
 * flag/advice numbering as required by the on-the-wire spec.) */
_Static_assert(STM_9P_FALLOC_FL_KEEP_SIZE      == STM_FS_FALLOC_FL_KEEP_SIZE,
                "FALLOC_FL_KEEP_SIZE drift");
_Static_assert(STM_9P_FALLOC_FL_PUNCH_HOLE     == STM_FS_FALLOC_FL_PUNCH_HOLE,
                "FALLOC_FL_PUNCH_HOLE drift");
_Static_assert(STM_9P_FALLOC_FL_COLLAPSE_RANGE == STM_FS_FALLOC_FL_COLLAPSE_RANGE,
                "FALLOC_FL_COLLAPSE_RANGE drift");
_Static_assert(STM_9P_FALLOC_FL_ZERO_RANGE     == STM_FS_FALLOC_FL_ZERO_RANGE,
                "FALLOC_FL_ZERO_RANGE drift");
_Static_assert(STM_9P_FALLOC_FL_INSERT_RANGE   == STM_FS_FALLOC_FL_INSERT_RANGE,
                "FALLOC_FL_INSERT_RANGE drift");
_Static_assert(STM_9P_FALLOC_FL_UNSHARE_RANGE  == STM_FS_FALLOC_FL_UNSHARE_RANGE,
                "FALLOC_FL_UNSHARE_RANGE drift");
_Static_assert(STM_9P_FADV_NORMAL      == STM_FS_FADV_NORMAL,      "FADV_NORMAL drift");
_Static_assert(STM_9P_FADV_RANDOM      == STM_FS_FADV_RANDOM,      "FADV_RANDOM drift");
_Static_assert(STM_9P_FADV_SEQUENTIAL  == STM_FS_FADV_SEQUENTIAL,  "FADV_SEQUENTIAL drift");
_Static_assert(STM_9P_FADV_WILLNEED    == STM_FS_FADV_WILLNEED,    "FADV_WILLNEED drift");
_Static_assert(STM_9P_FADV_DONTNEED    == STM_FS_FADV_DONTNEED,    "FADV_DONTNEED drift");
_Static_assert(STM_9P_FADV_NOREUSE     == STM_FS_FADV_NOREUSE,     "FADV_NOREUSE drift");

/* ────────────────────────────────────────────────────────────────────── */
/* Internal types.                                                        */
/* ────────────────────────────────────────────────────────────────────── */

typedef enum {
    P9_FID_FREE      = 0,   /* slot unused */
    P9_FID_NODE      = 1,   /* file / dir / symlink — bound to (ds, ino) */
    P9_FID_AUX_XATTR = 2,   /* aux fid from Txattrwalk / Txattrcreate */
} p9_fid_kind;

typedef struct p9_fid {
    p9_fid_kind kind;
    uint32_t    fid;            /* fid number from the client */

    /* CF-2b shared pin count. A 3-phase handler pins its fid(s) under
     * s->lock before dropping the lock for its FS-core (b) phase, and
     * unpins under s->lock in (c). While busy > 0 the slot can neither
     * be released nor repurposed-to-FREE (h_clunk waits on s->fid_cv;
     * h_version / server_destroy run with the connection quiesced and
     * fid_release_locked abort-tripwires on a pinned fid). Bounded by
     * the pool's in-flight cap (64 slots x <= 2 pins per op), so
     * uint16_t cannot overflow. */
    uint16_t    busy;

    uint64_t    dataset_id;
    uint64_t    ino;
    uint64_t    cached_gen;     /* fid.tla cached_gen — si_gen at bind time */
    uint32_t    cached_cvers;   /* content-version snapshot (L1/Larder). The
                                 * si_cvers partner to cached_gen: refreshed
                                 * wherever cached_gen is (from a fresh stat),
                                 * emitted as qid.version. A bind-time snapshot,
                                 * NOT a live si_cvers mirror — like cached_gen,
                                 * every wire emission immediately follows the
                                 * stat that set it, so a between-op drift is
                                 * never observed on the wire. */
    uint8_t     qid_type;       /* STM_9P_QTDIR / QTFILE / QTSYMLINK */
    bool        is_open;
    uint32_t    open_flags;     /* Linux O_* from Tlopen */
    uint64_t    open_iounit;    /* per-fid iounit reported in Rlopen */
    uint64_t    werr_since;     /* errseq sample (stm_fs_fsync_since),
                                 * taken at Tlopen / Tlcreate */

    /* Connection-namespace path. The canonical absolute path this fid
     * points at WITHIN THE CLIENT'S NAMESPACE (not necessarily the
     * underlying-tree path — bindings can route a target path to a
     * different source ino). Used at Twalk to compose new paths and
     * consult the server's bindings table.
     *
     * - NULL for AUX_XATTR fids (they're transient state, not
     *   namespace-located).
     * - Heap-owned NUL-terminated string for NODE fids; freed at
     *   fid_release_locked. Empty string is invalid; "/" is the
     *   canonical root path.
     *
     * P9-9P-2 -- composes against `specs/namespace.tla`. Set at
     * Tattach (= "/"), updated at Twalk on every full or partial
     * walk, set at Tlcreate to the new file's logical path. */
    char       *ns_path;
    size_t      ns_path_len;     /* strlen(ns_path); 0 iff ns_path == NULL */

    /* Connection's namespace root for THIS fid. ARC §8.8.1's
     * Tattach-with-aname forms can set the connection root at a
     * non-dataset-root inode (the "chroot" form: aname="/sub" makes
     * the fid see /sub as "/"). The (conn_root_dataset, conn_root_ino)
     * pair is the (ds, ino) at which the connection's "/" is rooted
     * — used by Twalk to resolve ".." that pops above cur_path's
     * recordable namespace state, AND by ".." at the connection root
     * (clamps to conn_root_ino, matching Plan 9 chroot semantics).
     * Inherited at every Twalk so cloned fids preserve the root
     * context; preserved at Tlcreate (the repurposed fid is in the
     * same connection). R93 P3-1 fix. conn_root_gen is the root's
     * incarnation at Tattach: a root freed and its number reused
     * answers ESTALE, never its successor. */
    uint64_t    conn_root_dataset;
    uint64_t    conn_root_ino;
    uint64_t    conn_root_gen;

    /* AUX_XATTR state. Used only when kind == P9_FID_AUX_XATTR. The
     * aux fid encapsulates one of two flavors:
     *   - Txattrwalk LIST/VALUE-READ: `xattr_buf` holds the bytes
     *     fetched at walk time; subsequent Tread streams from it.
     *     `xattr_name` may be NULL for LIST; non-NULL for the named
     *     value-read.
     *   - Txattrcreate: `xattr_buf` accumulates value bytes from
     *     subsequent Twrite calls; `xattr_expected_size` is the
     *     announced total; Tclunk commits via stm_fs_setxattr if
     *     the accumulated size matches, else discards.
     * `is_xattr_create` discriminates the two flavors.                  */
    bool        is_xattr_create;
    char       *xattr_name;        /* heap-owned NUL-terminated name */
    uint8_t     xattr_name_len;    /* exact name byte length from the wire
                                    *  (R92 P3-2 — strlen-based length on
                                    *  commit truncated names with embedded
                                    *  NUL bytes; explicit length avoids the
                                    *  asymmetry). */
    uint8_t    *xattr_buf;         /* heap-owned bytes buffer */
    size_t      xattr_buf_len;     /* current bytes filled */
    size_t      xattr_buf_cap;     /* allocated capacity */
    uint64_t    xattr_expected_size;  /* WRITE only */
    uint32_t    xattr_create_flags;   /* WRITE only — XATTR_CREATE / REPLACE */
} p9_fid;

/* Per-connection binding entry. namespace.tla models bindings as a
 * flat function `Paths → Sources \cup {NONE}`; the C representation
 * is a dynamic array of (path, source) tuples. Linear search on
 * lookup is fine for STM_9P_MAX_BINDINGS = 128. */
typedef struct p9_binding {
    char     *path;             /* heap-owned canonical absolute path */
    size_t    path_len;
    uint64_t  source_dataset;
    uint64_t  source_ino;
    uint64_t  source_gen;       /* the incarnation bound, as Plan 9 binds a Chan */
    uint8_t   mode;             /* STM_9P_BIND_REPLACE only at v2.0 */
} p9_binding;

/* A qid slot of this connection: dataset `ds` has the qid prefix
 * STM_9P_QID_SLOT_BASE + slot (9p.h's qid.path layout). */
struct p9_qslot {
    uint64_t ds;
    uint16_t slot;
};

struct stm_9p_server {
    pthread_mutex_t lock;

    /* CF-2b: broadcast whenever a fid's busy count reaches 0. Shared
     * across all fids (waiters re-check their own fid's busy under
     * s->lock — the while-loop discipline absorbs cross-fid wakes). */
    pthread_cond_t  fid_cv;

    stm_fs       *fs;             /* non-owning */
    uint64_t      root_dataset;
    uid_t         auth_uid;
    gid_t         auth_gid;
    bool          group_fixed;    /* what is created gets auth_gid, whatever the request names */

    uint32_t      msize;          /* negotiated; STM_9P_MSIZE_MIN until Tversion */
    uint32_t      msize_max;

    /* fid table — fixed-size linear array; slot index unrelated to
     * fid number. Linear search on lookup. STM_9P_MAX_FIDS is small
     * enough (4096) to keep this fast in practice. */
    p9_fid        fids[STM_9P_MAX_FIDS];

    /* Per-connection bindings table (P9-9P-2). namespace.tla's
     * `bindings[c]` mapping for THIS connection. Owning storage is
     * server-local — there is NO global bindings state in the process,
     * which is what gives namespace.tla's LookupReflectsOwnBindings +
     * BindingsMatchAuthored invariants their structural guarantee.
     * Capacity grows on demand up to STM_9P_MAX_BINDINGS; entries are
     * heap-owned strings freed at server_destroy. */
    p9_binding   *bindings;
    uint32_t      num_bindings;
    uint32_t      bindings_cap;

    /* Lock-owner base — every fid that holds locks via Tlock uses
     * `lock_owner_base + fid` as its owner_id passed to stm_fs_lock.
     * Distinguishes lock owners across server instances even if a
     * client reuses fid numbers across reconnects. Generated at
     * server_create from a process-wide monotonic counter. */
    uint64_t      lock_owner_base;

    /* qid slots of the datasets with ids >= STM_9P_QID_DS_FIXED this
     * connection has attached, sorted by ds. A slot number is given in
     * attach order and kept until the connection ends. qslot_lock is a
     * leaf: the walk fast path encodes qids without s->lock. */
    pthread_mutex_t  qslot_lock;
    struct p9_qslot *qslots;
    uint32_t         qslot_n;
    uint32_t         qslot_cap;
};

/* ────────────────────────────────────────────────────────────────────── */
/* Mutex helpers.                                                          */
/* ────────────────────────────────────────────────────────────────────── */

static inline void must_lock(pthread_mutex_t *m) {
    if (pthread_mutex_lock(m) != 0) abort();
}
static inline void must_unlock(pthread_mutex_t *m) {
    if (pthread_mutex_unlock(m) != 0) abort();
}
static inline void must_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) {
    if (pthread_cond_wait(c, m) != 0) abort();
}
static inline void must_broadcast(pthread_cond_t *c) {
    if (pthread_cond_broadcast(c) != 0) abort();
}

/* ────────────────────────────────────────────────────────────────────── */
/* CF-2b test hooks (server_internal.h).                                  */
/* ────────────────────────────────────────────────────────────────────── */

/* Process-global, set only by tests (before traffic) — a test parks a
 * chosen (type, tag) INSIDE a 3-phase handler's unlocked (b) phase,
 * with the fid pin(s) held, to schedule pin/clunk/overlap races
 * deterministically. NULL in production. */
static struct stm_9p_server_test_hooks {
    void (*phase_b)(uint8_t type, uint16_t tag, void *arg);
    void  *arg;
    void (*fresh)(uint64_t ds, uint64_t ino, void *arg);
    void  *fresh_arg;
    void (*step)(uint64_t ds, uint64_t ino, void *arg);
    void  *step_arg;
    void (*restat)(uint64_t ds, uint64_t ino, void *arg);
    void  *restat_arg;
    void (*xattrwalk)(uint64_t ds, uint64_t ino, void *arg);
    void  *xattrwalk_arg;
} g_9p_test_hooks;

void stm_9p_server_set_test_hooks(
    void (*phase_b)(uint8_t type, uint16_t tag, void *arg), void *arg)
{
    g_9p_test_hooks.phase_b = phase_b;
    g_9p_test_hooks.arg     = arg;
}

void stm_9p_server_set_fresh_hook(
    void (*fresh)(uint64_t ds, uint64_t ino, void *arg), void *arg)
{
    g_9p_test_hooks.fresh     = fresh;
    g_9p_test_hooks.fresh_arg = arg;
}

void stm_9p_server_set_step_hook(
    void (*step)(uint64_t ds, uint64_t ino, void *arg), void *arg)
{
    g_9p_test_hooks.step     = step;
    g_9p_test_hooks.step_arg = arg;
}

void stm_9p_server_set_restat_hook(
    void (*restat)(uint64_t ds, uint64_t ino, void *arg), void *arg)
{
    g_9p_test_hooks.restat     = restat;
    g_9p_test_hooks.restat_arg = arg;
}

void stm_9p_server_set_xattrwalk_hook(
    void (*xattrwalk)(uint64_t ds, uint64_t ino, void *arg), void *arg)
{
    g_9p_test_hooks.xattrwalk     = xattrwalk;
    g_9p_test_hooks.xattrwalk_arg = arg;
}

static void walk_step_hook(uint64_t ds, uint64_t ino)
{
    if (g_9p_test_hooks.step)
        g_9p_test_hooks.step(ds, ino, g_9p_test_hooks.step_arg);
}

static void xattrwalk_fetch_hook(uint64_t ds, uint64_t ino)
{
    if (g_9p_test_hooks.xattrwalk)
        g_9p_test_hooks.xattrwalk(ds, ino, g_9p_test_hooks.xattrwalk_arg);
}

/* ────────────────────────────────────────────────────────────────────── */
/* stm_status → Linux errno.                                              */
/* ────────────────────────────────────────────────────────────────────── */

/* Map stm_status → 9P2000.L wire-format errno. Routes through the
 * canonical STM_9P_ECODE_* table (Linux's errno values verbatim) so
 * the wire format is correct regardless of the build host's
 * <errno.h> mapping (macOS's ENOSYS=78 vs Linux's 38, etc.). */
static uint32_t status_to_errno(stm_status s)
{
    switch (s) {
    case STM_OK:               return 0;
    case STM_EINVAL:           return STM_9P_ECODE_EINVAL;
    case STM_ENOMEM:           return STM_9P_ECODE_ENOMEM;
    case STM_ENOSPC:           return STM_9P_ECODE_ENOSPC;
    case STM_EOVERFLOW:        return STM_9P_ECODE_EOVERFLOW;
    case STM_ERANGE:           return STM_9P_ECODE_ERANGE;
    case STM_EIO:              return STM_9P_ECODE_EIO;
    case STM_ENOENT:           return STM_9P_ECODE_ENOENT;
    case STM_EEXIST:           return STM_9P_ECODE_EEXIST;
    case STM_EACCES:           return STM_9P_ECODE_EACCES;
    case STM_ELOCKED:          return STM_9P_ECODE_EACCES; /* key not installed */
    case STM_EBUSY:            return STM_9P_ECODE_EBUSY;
    case STM_EAGAIN:           return STM_9P_ECODE_EAGAIN;
    case STM_ENODEV:           return STM_9P_ECODE_ENODEV;
    case STM_EROFS:            return STM_9P_ECODE_EROFS;
    case STM_EXDEV:            return STM_9P_ECODE_EXDEV;
    case STM_ENOTDIR:          return STM_9P_ECODE_ENOTDIR;
    case STM_EISDIR:           return STM_9P_ECODE_EISDIR;
    case STM_ENOTEMPTY:        return STM_9P_ECODE_ENOTEMPTY;
    case STM_ENAMETOOLONG:     return STM_9P_ECODE_ENAMETOOLONG;
    case STM_ENODATA:          return STM_9P_ECODE_ENODATA;
    case STM_EPERM:            return STM_9P_ECODE_EPERM;
    case STM_ESTALE:           return STM_9P_ECODE_ESTALE;
    case STM_ENOLCK:           return STM_9P_ECODE_ENOLCK;
    case STM_ENFILE:           return STM_9P_ECODE_ENFILE;
    /* Stratum-specific codes fold into POSIX shapes. */
    case STM_ECORRUPT:         return STM_9P_ECODE_EIO;
    case STM_EBADTAG:          return STM_9P_ECODE_EIO;
    case STM_EBADVERSION:      return STM_9P_ECODE_EPROTO;
    case STM_EBADFEATURE:      return STM_9P_ECODE_EPROTO;
    case STM_EWEDGED:          return STM_9P_ECODE_EIO;
    case STM_ENOTSUPPORTED:    return STM_9P_ECODE_ENOTSUP;
    case STM_EPROTOCOL:        return STM_9P_ECODE_EPROTO;
    case STM_EBACKEND:         return STM_9P_ECODE_EIO;
    case STM_EQUORUM:          return STM_9P_ECODE_EIO;
    default:                   return STM_9P_ECODE_EIO;
    }
}

/* ────────────────────────────────────────────────────────────────────── */
/* qid encoding.                                                           */
/* ────────────────────────────────────────────────────────────────────── */

/* qid.path: 9p.h's layout (votes 190, 191, 192). The (path, version)
 * tuple is unique-across-time given inode.tla's TupleUniqueAllTime
 * contract. NOTE: qid.version on the wire is the CONTENT-version si_cvers
 * (see qid_version below), not si_gen; both are monotonic-across-ino-reuse
 * (inode.tla CversUniqueAllTime + the si_gen reuse bump), so the (path,
 * version) tuple stays unique-across-time either way. si_gen remains the
 * fid cached_gen staleness key.
 */
STM_STATIC_ASSERT(STM_INODE_INO_MAX ==
                  (UINT64_C(1) << STM_9P_QID_INO_BITS) - 1u,
                  "qid.path carries 48 bits of ino");
STM_STATIC_ASSERT(STM_9P_QID_DS_FIXED == 0x8000u &&
                  STM_9P_QID_SLOT_BASE == 0xC000u &&
                  STM_9P_QID_SLOT_BASE + STM_9P_QID_SLOTS == 0x10000u,
                  "fixed prefixes fill top bit 0, slots fill top bits 11");
STM_STATIC_ASSERT(STM_9P_QID_SNAP_TAG == STM_FS_SYNTH_TAG &&
                  STM_FS_SYNTH_SNAP_SHIFT == 32u &&
                  STM_FS_SYNTH_INO_MASK == 0xFFFFFFFFull &&
                  STM_9P_QID_SNAP_ID_MAX <= STM_FS_SYNTH_SNAP_MASK &&
                  (STM_9P_QID_SNAP_ID_MAX << STM_FS_SYNTH_SNAP_SHIFT) <
                      (UINT64_C(1) << 62),
                  "a snapshot view's ino is its own qid.path, top bits 10");

/* Test-only: fewer slots per connection than STM_9P_QID_SLOTS (0 = all). */
static _Atomic uint32_t g_qid_slots_test;

/* The first of s->qslots whose ds is >= `ds`. Caller holds qslot_lock. */
static uint32_t qslot_find_locked(const stm_9p_server *s, uint64_t ds)
{
    uint32_t lo = 0, hi = s->qslot_n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (s->qslots[mid].ds < ds) lo = mid + 1u;
        else                        hi = mid;
    }
    return lo;
}

/* Gives `ds` its qid prefix on this connection. Attach calls it for the
 * dataset it roots its fid in, and that is the only way a dataset enters
 * a connection: a walk, a binding and an xattr fid each take their dataset
 * from a fid. STM_ENFILE when every slot is given. */
static stm_status qid_enter(stm_9p_server *s, uint64_t ds)
{
    if (ds < STM_9P_QID_DS_FIXED) return STM_OK;
    uint32_t cap = atomic_load_explicit(&g_qid_slots_test,
                                        memory_order_relaxed);
    if (cap == 0u || cap > STM_9P_QID_SLOTS) cap = STM_9P_QID_SLOTS;
    stm_status rc = STM_OK;
    must_lock(&s->qslot_lock);
    uint32_t i = qslot_find_locked(s, ds);
    if (i < s->qslot_n && s->qslots[i].ds == ds) goto out;
    if (s->qslot_n >= cap) { rc = STM_ENFILE; goto out; }
    if (s->qslot_n == s->qslot_cap) {
        uint32_t nc = s->qslot_cap ? s->qslot_cap * 2u : 4u;
        if (nc > STM_9P_QID_SLOTS) nc = STM_9P_QID_SLOTS;
        struct p9_qslot *na = realloc(s->qslots, nc * sizeof *na);
        if (!na) { rc = STM_ENOMEM; goto out; }
        s->qslots    = na;
        s->qslot_cap = nc;
    }
    memmove(&s->qslots[i + 1u], &s->qslots[i],
            (size_t)(s->qslot_n - i) * sizeof s->qslots[0]);
    s->qslots[i].ds   = ds;
    s->qslots[i].slot = (uint16_t)s->qslot_n;
    s->qslot_n++;
out:
    must_unlock(&s->qslot_lock);
    return rc;
}

/* The qid.path of `ds`'s ino 0, i.e. its prefix << 48. STM_EIO for a
 * dataset that never entered this connection, which no fid can name. */
static stm_status qid_base(stm_9p_server *s, uint64_t ds, uint64_t *out)
{
    if (ds < STM_9P_QID_DS_FIXED) {
        *out = ds << STM_9P_QID_INO_BITS;
        return STM_OK;
    }
    must_lock(&s->qslot_lock);
    uint32_t i = qslot_find_locked(s, ds);
    bool found = i < s->qslot_n && s->qslots[i].ds == ds;
    uint32_t slot = found ? s->qslots[i].slot : 0u;
    must_unlock(&s->qslot_lock);
    if (!found) return STM_EIO;
    *out = (uint64_t)(STM_9P_QID_SLOT_BASE + slot) << STM_9P_QID_INO_BITS;
    return STM_OK;
}

/* The qid.path of (ds, ino), a live file or a snapshot view. */
static stm_status qid_path(stm_9p_server *s, uint64_t ds, uint64_t ino,
                           uint64_t *out)
{
    if (ino == STM_FS_SNAPS_PARENT_INO) return qid_base(s, ds, out);
    if (ino & STM_FS_SYNTH_TAG) {
        uint64_t snap = (ino >> STM_FS_SYNTH_SNAP_SHIFT) &
                        STM_FS_SYNTH_SNAP_MASK;
        if (snap > STM_9P_QID_SNAP_ID_MAX) return STM_EOVERFLOW;
        *out = ino;
        return STM_OK;
    }
    if (ino > STM_INODE_INO_MAX) return STM_EOVERFLOW;
    uint64_t base = 0;
    stm_status rc = qid_base(s, ds, &base);
    if (rc != STM_OK) return rc;
    *out = base | ino;
    return STM_OK;
}

/* qid.version = the inode's content-version (si_cvers), NOT si_gen. si_gen is
 * the lifecycle generation (bumps only on free+ino-reuse) and stays the fid
 * cached_gen staleness key; si_cvers bumps on every content/metadata mutation
 * (the single stm_inode_set choke point) and is the L1/Larder close-to-open
 * coherence key the guest cache compares. Old pools read si_cvers==0 (a valid
 * starting version) — codec-transparent, no on-disk format break. */
static inline uint32_t qid_version(const struct stm_inode_value *iv) {
    return stm_load_le32(iv->si_cvers);
}

static uint8_t qid_type_from_mode(uint32_t mode)
{
    /* mode is the inode mode bits (S_IFMT mask). */
    uint32_t t = mode & 0170000u;     /* S_IFMT */
    if (t == 0040000u) return STM_9P_QTDIR;       /* S_IFDIR */
    if (t == 0120000u) return STM_9P_QTSYMLINK;   /* S_IFLNK */
    return STM_9P_QTFILE;
}

/* ────────────────────────────────────────────────────────────────────── */
/* fid table management.                                                  */
/* ────────────────────────────────────────────────────────────────────── */

static p9_fid *fid_get(stm_9p_server *s, uint32_t fid)
{
    if (fid == STM_9P_NOFID) return NULL;
    for (size_t i = 0; i < STM_9P_MAX_FIDS; i++) {
        p9_fid *f = &s->fids[i];
        if (f->kind != P9_FID_FREE && f->fid == fid) return f;
    }
    return NULL;
}

static p9_fid *fid_alloc(stm_9p_server *s, uint32_t fid)
{
    if (fid == STM_9P_NOFID) return NULL;
    if (fid_get(s, fid)) return NULL;       /* already in use */
    for (size_t i = 0; i < STM_9P_MAX_FIDS; i++) {
        p9_fid *f = &s->fids[i];
        if (f->kind == P9_FID_FREE) {
            memset(f, 0, sizeof *f);
            f->kind = P9_FID_NODE;
            f->fid  = fid;
            return f;
        }
    }
    return NULL;
}

/* Compose owner_id from server-server_idx + fid. server_idx occupies
 * the high 32 bits and fid the low 32 bits, so distinct (server,
 * fid) tuples produce distinct owner_ids and the 32-bit fid space
 * never crosses into the next server's range — closes R92 P1-1. */
static inline uint64_t fid_owner_id(stm_9p_server *s, uint32_t fid)
{
    return s->lock_owner_base | (uint64_t)fid;
}

/* Release a fid (caller holds server lock). Drops any held byte-range
 * locks via stm_fs_release_lock_owner UNCONDITIONALLY — the fs primitive
 * is idempotent on owners that never acquired anything, and clearing
 * applies to every fid kind (not just NODE) since AUX_XATTR repurposing
 * preserves the fid number AND its previously-acquired locks (R92 P2-1).
 * Composes locks.tla::ReleaseOwner + fid.tla::Clunk's lock-release-on-
 * clunk discipline. For aux-xattr fids also frees the heap-owned name +
 * buffer. The connection-namespace path (`ns_path`, P9-9P-2) is also
 * heap-owned and freed here — kind-agnostic, since both NODE and
 * AUX_XATTR fids may carry one (AUX_XATTR inherits the source NODE
 * fid's ns_path on Txattrcreate repurpose).
 *
 * Returns the open the fid held, for fid_open_drop: the last one of an
 * unlinked file frees it, which can take long, so h_clunk drops it
 * without the lock. An AUX_XATTR fid may hold one, from the open NODE it
 * was made of; the attribute its clunk writes goes in before the drop. */
typedef struct {
    uint64_t dataset_id;
    uint64_t ino;
    bool     held;
} fid_open;

static void fid_open_drop(stm_9p_server *s, fid_open o)
{
    if (o.held) stm_fs_open_unref(s->fs, o.dataset_id, o.ino);
}

STM_MUST_USE
static fid_open fid_release_locked(stm_9p_server *s, p9_fid *f)
{
    fid_open o = { 0u, 0u, false };
    if (!f || f->kind == P9_FID_FREE) return o;
    o = (fid_open){ f->dataset_id, f->ino, f->is_open };
    /* CF-2b tripwire: releasing a pinned fid is a missed wait, never a
     * legal state — h_clunk waits busy == 0 on s->fid_cv; h_version and
     * server_destroy run only with the connection quiesced (the pool's
     * Tversion barrier / worker join; serial mode is single-threaded).
     * Errorcheck-mutex house style: abort loudly. */
    if (f->busy) abort();
    /* Always drop locks, regardless of fid kind (R92 P2-1). */
    (void)stm_fs_release_lock_owner(s->fs, fid_owner_id(s, f->fid));
    free(f->ns_path);
    if (f->kind == P9_FID_AUX_XATTR) {
        free(f->xattr_name);
        stm_ct_free(f->xattr_buf, f->xattr_buf_cap);
    }
    memset(f, 0, sizeof *f);
    f->kind = P9_FID_FREE;
    return o;
}

/* Releases a fid that was never opened, or one whose close may run under
 * the lock: the connection is quiet. */
static void fid_discard_locked(stm_9p_server *s, p9_fid *f)
{
    fid_open_drop(s, fid_release_locked(s, f));
}

/* ────────────────────────────────────────────────────────────────────── */
/* CF-2b — the 3-phase handler discipline (docs/cf-2-design.md §4).       */
/*                                                                         */
/* A hot-set handler splits into:                                          */
/*   (a) under s->lock: parse -> fid_get -> gates -> SNAPSHOT the fid      */
/*       fields it needs (scalars; ns_path copied to a stack buffer) ->    */
/*       fid_pin_locked -> phase_b_enter (drops the lock);                 */
/*   (b) unlocked: verify_fresh_snapshot + the FS-core call(s) + the       */
/*       reply build into the caller-private resp buffer. A (b) phase      */
/*       MUST NOT dereference fid-owned heap pointers (ns_path,            */
/*       xattr_*) — those are read/written only under s->lock;             */
/*   (c) under s->lock: apply fid-state mutations (identity-guarded        */
/*       where the mutation derives from the (a) snapshot) ->              */
/*       fid_unpin_locked -> return (the dispatcher unlocks).              */
/*                                                                         */
/* The pin keeps the SLOT alive (never released / repurposed-to-FREE       */
/* while busy > 0), not the fid's semantic state: a concurrent same-fid    */
/* op (a client protocol violation — the kernel client forbids it) may     */
/* mutate identity in its own (c); the pinned op then completes against    */
/* its (a) snapshot, which is a legal serialization. Lock order:           */
/* s->lock is OUTER to every stm_fs_* internal lock; a (c) phase           */
/* re-acquires s->lock only after all core calls completed.                */
/* ────────────────────────────────────────────────────────────────────── */

static inline void fid_pin_locked(p9_fid *f)
{
    f->busy++;
}

static inline void fid_unpin_locked(stm_9p_server *s, p9_fid *f)
{
    if (f->busy == 0) abort();      /* unbalanced unpin */
    f->busy--;
    if (f->busy == 0) must_broadcast(&s->fid_cv);
}

/* The (a) -> (b) transition: drop s->lock, then give a test its chance
 * to park this op mid-(b) with the pin held. */
static void phase_b_enter(stm_9p_server *s, uint8_t type, uint16_t tag)
{
    must_unlock(&s->lock);
    if (g_9p_test_hooks.phase_b)
        g_9p_test_hooks.phase_b(type, tag, g_9p_test_hooks.arg);
}

/* ────────────────────────────────────────────────────────────────────── */
/* Namespace path canonicalization + bindings table (P9-9P-2).            */
/* Composes against `specs/namespace.tla`.                              */
/* ────────────────────────────────────────────────────────────────────── */

/* Canonicalize a path string in-place into `out`. Rules:
 *   - Path must start with '/' (absolute).
 *   - Collapse consecutive '/' runs into one.
 *   - Drop "." components.
 *   - Pop one component on "..", clamping at root (so "/.." → "/").
 *   - Reject components longer than STM_9P_NAME_MAX.
 *   - Reject embedded NUL bytes (defensive — wire-format strings are
 *     length-prefixed, but this is a trust-boundary check).
 *   - Return an error if the canonical form exceeds STM_9P_NS_PATH_MAX.
 *
 * Output is always NUL-terminated. *out_len excludes the NUL.
 * Stack-bounded via a fixed-size component scratch (depth ≤
 * STM_9P_NS_MAX_DEPTH), which is generous (any namespace tree deeper
 * than this is pathological).
 *
 * The canonical form composes safely with namespace.tla's `Paths`
 * abstract set: distinct user-supplied path strings that resolve to
 * the same canonical form bind/unbind/look up the SAME entry, which
 * matches the spec's semantics of paths-as-keys.
 */
#define P9_NS_MAX_DEPTH  64u

static stm_status ns_canonicalize(const char *in, size_t in_len,
                                    char *out, size_t out_cap,
                                    size_t *out_len)
{
    if (in_len == 0 || in[0] != '/') return STM_EINVAL;
    if (out_cap < 2u) return STM_EOVERFLOW;

    const char *comps[P9_NS_MAX_DEPTH];
    size_t      comps_len[P9_NS_MAX_DEPTH];
    size_t      n_comps = 0;

    for (size_t i = 0; i < in_len; i++) {
        if (in[i] == '\0') return STM_EINVAL;
    }

    size_t i = 0;
    while (i < in_len) {
        while (i < in_len && in[i] == '/') i++;
        if (i >= in_len) break;
        size_t start = i;
        while (i < in_len && in[i] != '/') i++;
        size_t comp_len = i - start;
        if (comp_len > STM_9P_NAME_MAX) return STM_ENAMETOOLONG;
        if (comp_len == 1 && in[start] == '.') continue;
        if (comp_len == 2 && in[start] == '.' && in[start + 1] == '.') {
            if (n_comps > 0) n_comps--;
            continue;
        }
        if (n_comps >= P9_NS_MAX_DEPTH) return STM_ENAMETOOLONG;
        comps[n_comps] = in + start;
        comps_len[n_comps] = comp_len;
        n_comps++;
    }

    if (n_comps == 0) {
        out[0] = '/';
        out[1] = '\0';
        if (out_len) *out_len = 1;
        return STM_OK;
    }

    size_t total = 0;
    for (size_t k = 0; k < n_comps; k++) total += 1u + comps_len[k];
    if (total >= out_cap) return STM_EOVERFLOW;
    if (total > STM_9P_NS_PATH_MAX) return STM_ENAMETOOLONG;

    size_t w = 0;
    for (size_t k = 0; k < n_comps; k++) {
        out[w++] = '/';
        memcpy(out + w, comps[k], comps_len[k]);
        w += comps_len[k];
    }
    out[w] = '\0';
    if (out_len) *out_len = w;
    return STM_OK;
}

/* Join `parent` + "/" + `name`, canonicalize, write to `out`.
 * Used by Twalk's per-component loop: parent is the source fid's
 * current ns_path, name is the next walk component (after bounds-
 * checking name_len ≤ STM_9P_NAME_MAX). */
static stm_status ns_join(const char *parent, size_t parent_len,
                            const char *name, size_t name_len,
                            char *out, size_t out_cap, size_t *out_len)
{
    if (!parent || parent_len == 0 || parent[0] != '/') return STM_EINVAL;
    if (!name || name_len == 0 || name_len > STM_9P_NAME_MAX) return STM_EINVAL;
    /* Names containing '/' would expand the walk into multiple
     * components — Twalk components must be single-name per .L spec. */
    for (size_t k = 0; k < name_len; k++)
        if (name[k] == '/' || name[k] == '\0') return STM_EINVAL;

    /* Stack scratch sized for the worst case (parent + '/' + name). */
    size_t need = parent_len + 1u + name_len + 1u;
    if (need > STM_9P_NS_PATH_MAX + STM_9P_NAME_MAX + 4u)
        return STM_ENAMETOOLONG;
    char tmp[STM_9P_NS_PATH_MAX + STM_9P_NAME_MAX + 4u];
    memcpy(tmp, parent, parent_len);
    tmp[parent_len] = '/';
    memcpy(tmp + parent_len + 1u, name, name_len);
    tmp[parent_len + 1u + name_len] = '\0';
    return ns_canonicalize(tmp, parent_len + 1u + name_len,
                            out, out_cap, out_len);
}

/* Linear search over s->bindings. namespace.tla::Lookup uses exact-
 * match keying on Paths — a binding at "/home" does NOT fire for a
 * lookup at "/home/alice". (The Twalk loop consults bindings on every
 * intermediate path, so navigating INTO a bound directory still
 * routes through the binding's source ino at the moment the path
 * matches; subsequent walks proceed from source's tree.) */
static p9_binding *ns_bindings_lookup(stm_9p_server *s,
                                          const char *path, size_t path_len)
{
    if (!path || path_len == 0) return NULL;
    for (uint32_t i = 0; i < s->num_bindings; i++) {
        p9_binding *b = &s->bindings[i];
        if (b->path_len == path_len &&
            memcmp(b->path, path, path_len) == 0) {
            return b;
        }
    }
    return NULL;
}

/* Install or REPLACE a binding for `path` (must be canonical).
 * namespace.tla::Bind action — bindings[c][p] := s.
 * Caller holds server lock. */
static stm_status ns_bindings_set(stm_9p_server *s,
                                     const char *path, size_t path_len,
                                     uint64_t source_dataset,
                                     uint64_t source_ino,
                                     uint64_t source_gen,
                                     uint8_t mode)
{
    p9_binding *existing = ns_bindings_lookup(s, path, path_len);
    if (existing) {
        existing->source_dataset = source_dataset;
        existing->source_ino     = source_ino;
        existing->source_gen     = source_gen;
        existing->mode           = mode;
        return STM_OK;
    }
    /* BindCapBound (namespace.tla) — STM_9P_MAX_BINDINGS hard cap. */
    if (s->num_bindings >= STM_9P_MAX_BINDINGS) return STM_EOVERFLOW;
    if (s->num_bindings >= s->bindings_cap) {
        uint32_t new_cap = s->bindings_cap ? s->bindings_cap * 2u : 8u;
        if (new_cap > STM_9P_MAX_BINDINGS) new_cap = STM_9P_MAX_BINDINGS;
        if (new_cap <= s->bindings_cap) return STM_ENOMEM;
        p9_binding *new_arr = realloc(s->bindings, new_cap * sizeof *new_arr);
        if (!new_arr) return STM_ENOMEM;
        s->bindings     = new_arr;
        s->bindings_cap = new_cap;
    }
    char *path_dup = malloc(path_len + 1u);
    if (!path_dup) return STM_ENOMEM;
    memcpy(path_dup, path, path_len);
    path_dup[path_len] = '\0';
    p9_binding *b = &s->bindings[s->num_bindings];
    b->path           = path_dup;
    b->path_len       = path_len;
    b->source_dataset = source_dataset;
    b->source_ino     = source_ino;
    b->source_gen     = source_gen;
    b->mode           = mode;
    s->num_bindings++;
    return STM_OK;
}

/* Remove a binding. namespace.tla::Unbind — bindings[c][p] := NONE.
 * STM_ENOENT if no binding exists at `path`. Caller holds server lock. */
static stm_status ns_bindings_unset(stm_9p_server *s,
                                       const char *path, size_t path_len)
{
    for (uint32_t i = 0; i < s->num_bindings; i++) {
        p9_binding *b = &s->bindings[i];
        if (b->path_len == path_len &&
            memcmp(b->path, path, path_len) == 0) {
            free(b->path);
            /* Compact: move the last entry into this slot. Order is
             * unimportant; lookup is linear-scan. */
            if (i + 1u < s->num_bindings) {
                s->bindings[i] = s->bindings[s->num_bindings - 1u];
            }
            memset(&s->bindings[s->num_bindings - 1u], 0, sizeof(p9_binding));
            s->num_bindings--;
            return STM_OK;
        }
    }
    return STM_ENOENT;
}

/* Free every binding + the array itself. namespace.tla::Detach's
 * bindings clear; called at server_destroy. */
static void ns_bindings_clear(stm_9p_server *s)
{
    for (uint32_t i = 0; i < s->num_bindings; i++) {
        free(s->bindings[i].path);
    }
    free(s->bindings);
    s->bindings     = NULL;
    s->num_bindings = 0;
    s->bindings_cap = 0;
}

/* Set fid's ns_path, replacing any prior value. Returns STM_ENOMEM on
 * dup failure. Path must be canonical. */
static stm_status fid_set_ns_path(p9_fid *f,
                                     const char *path, size_t path_len)
{
    char *dup = malloc(path_len + 1u);
    if (!dup) return STM_ENOMEM;
    memcpy(dup, path, path_len);
    dup[path_len] = '\0';
    free(f->ns_path);
    f->ns_path     = dup;
    f->ns_path_len = path_len;
    return STM_OK;
}

/* Walk an absolute path within a dataset, starting at `start_ino`
 * (typically ino == 1 for dataset-rooted walks, or a fid's
 * `conn_root_ino` for connection-rooted walks). Returns the
 * resolved (ino, gen, qid_type) on success.
 *
 * Used by:
 *   - P9-9P-2b's `aname` parsing (start_ino = 1) — both the
 *     absolute-path "chroot" form and the spec form's source paths.
 *   - h_walk's "." / ".." resolution (start_ino = f->conn_root_ino)
 *     — reroutes when canonicalization pops above the underlying-tree
 *     parent or when "." re-stats current cumulative path.
 *
 * The path is canonicalized first so that "/foo/../bar" resolves
 * cleanly. Bindings are NOT consulted — this resolves against the
 * UNDERLYING dataset tree, which is the correct semantics for both
 * Tattach-time resolution AND for Twalk's fallthrough on "." / ".."
 * (a binding's target path was already consulted before this helper
 * is invoked).
 *
 * Returns STM_ENOENT if any component is missing, STM_EINVAL if the
 * path is malformed, STM_ENAMETOOLONG / STM_EOVERFLOW for size limits. */
static stm_status ns_walk_abs_path_from(stm_9p_server *s, uint64_t ds,
                                            uint64_t start_ino,
                                            const uint64_t *start_gen,
                                            const char *path, size_t path_len,
                                            uint64_t *out_ino,
                                            struct stm_inode_value *out_iv)
{
    char   canon[STM_9P_NS_PATH_MAX + 1u];
    size_t canon_len = 0;
    stm_status rc = ns_canonicalize(path, path_len,
                                       canon, sizeof canon, &canon_len);
    if (rc != STM_OK) return rc;

    /* Each component is looked up in the incarnation the one before it
     * resolved to, and its value read under that directory's pin: a
     * directory freed, and its number reused, between two steps ends
     * the walk (STM_ESTALE) instead of continuing in its successor. */
    struct stm_inode_value iv;
    rc = stm_fs_stat(s->fs, ds, start_ino, &iv);
    if (rc == STM_ENOENT && start_gen) return STM_ESTALE;
    if (rc != STM_OK) return rc;
    if (start_gen && stm_load_le64(iv.si_gen) != *start_gen)
        return STM_ESTALE;
    uint64_t cur_ino = start_ino;
    if (canon_len > 1u) {
        size_t i = 1u;
        while (i < canon_len) {
            size_t start = i;
            while (i < canon_len && canon[i] != '/') i++;
            size_t comp_len = i - start;
            if (comp_len == 0u) return STM_EINVAL;
            if (comp_len > STM_9P_NAME_MAX) return STM_ENAMETOOLONG;
            uint64_t next_ino = 0;
            rc = stm_fs_lookup_if_gen(s->fs, ds, cur_ino,
                                      stm_load_le64(iv.si_gen),
                                      (const uint8_t *)(canon + start),
                                      (uint8_t)comp_len, &next_ino, &iv);
            if (rc != STM_OK) return rc;
            cur_ino = next_ino;
            walk_step_hook(ds, cur_ino);
            if (i < canon_len) i++;
        }
    }

    if (out_ino) *out_ino = cur_ino;
    if (out_iv)  *out_iv  = iv;
    return STM_OK;
}

/* Convenience: dataset-rooted absolute-path walk (start_ino = 1). */
static stm_status ns_walk_abs_path(stm_9p_server *s, uint64_t ds,
                                       const char *path, size_t path_len,
                                       uint64_t *out_ino,
                                       uint64_t *out_gen,
                                       uint32_t *out_cvers,
                                       uint8_t  *out_qt)
{
    struct stm_inode_value iv;
    stm_status rc = ns_walk_abs_path_from(s, ds, /* start_ino */ 1u, NULL,
                                          path, path_len, out_ino, &iv);
    if (rc != STM_OK) return rc;
    if (out_gen)   *out_gen   = stm_load_le64(iv.si_gen);
    if (out_cvers) *out_cvers = qid_version(&iv);
    if (out_qt)    *out_qt    = qid_type_from_mode(stm_load_le32(iv.si_mode));
    return STM_OK;
}

/* Cap on entries in a single Tattach spec string. Spec entries are
 * comma-separated `src=tgt` pairs; STM_9P_MAX_BINDINGS is the
 * connection-wide cap (so a single spec cannot exceed it either),
 * but we apply a tighter inline cap to keep per-Tattach parsing
 * stack-bounded. Bindings beyond the inline cap can be installed via
 * subsequent Tbind calls. */
#define P9_ATTACH_SPEC_MAX  16u

/* Helper for apply_attach_spec — free every entry in [arr, arr+n)
 * and the array itself. Used by both the snapshot teardown (success
 * path) and the rollback restoration (failure path). */
static void p9_bindings_free_array(p9_binding *arr, uint32_t n)
{
    if (!arr) return;
    for (uint32_t i = 0; i < n; i++) free(arr[i].path);
    free(arr);
}

/* Deep-copy s->bindings into *out_arr (out_n = s->num_bindings).
 * Allocates *out_arr; caller frees via p9_bindings_free_array on
 * abandonment OR installs into s->bindings on rollback. Returns
 * STM_ENOMEM on malloc failure (with no allocations leaked). */
static stm_status p9_bindings_snapshot(stm_9p_server *s,
                                          p9_binding **out_arr,
                                          uint32_t *out_n)
{
    *out_arr = NULL;
    *out_n = 0;
    if (s->num_bindings == 0u) return STM_OK;
    p9_binding *arr = calloc(s->num_bindings, sizeof *arr);
    if (!arr) return STM_ENOMEM;
    for (uint32_t i = 0; i < s->num_bindings; i++) {
        arr[i] = s->bindings[i];                /* shallow scalar copy */
        arr[i].path = malloc(s->bindings[i].path_len + 1u);
        if (!arr[i].path) {
            for (uint32_t j = 0; j < i; j++) free(arr[j].path);
            free(arr);
            return STM_ENOMEM;
        }
        memcpy(arr[i].path,
                s->bindings[i].path, s->bindings[i].path_len);
        arr[i].path[s->bindings[i].path_len] = '\0';
    }
    *out_arr = arr;
    *out_n = s->num_bindings;
    return STM_OK;
}

/* Apply an `aname = "spec:..."` directive to the connection. Each
 * entry is `src_path=tgt_path`; entries separated by ','. src_path is
 * walked in the dataset to resolve the source ino; tgt_path is
 * canonicalized in the connection's namespace. Each entry maps to one
 * namespace.tla::Bind action.
 *
 * Atomic-on-failure (R93 P2-1): on any error, the connection's
 * bindings are restored to the EXACT pre-call state — including
 * pre-existing entries that may have been overwritten in-place via
 * ns_bindings_set's REPLACE branch. Implemented via
 * snapshot-then-restore: a deep copy of s->bindings is taken before
 * the parse loop; on failure we tear down the (mutated) current array
 * and reinstate the snapshot. STM_9P_MAX_BINDINGS = 128 so the O(n)
 * snapshot cost is trivial.
 *
 * The spec uses '=' and ',' as delimiters — names containing those
 * bytes are unrepresentable here and produce STM_EINVAL. v2.0
 * compromise documented in commit message; spec is rare in practice
 * and clients with such names can use Tbind individually.
 *
 * R93 P3-2: trailing-comma in the spec is rejected with STM_EINVAL
 * (the comma demands a following entry; an empty trailing entry has
 * no '=' so the parser already rejects, and the explicit check at
 * loop exit closes the case where comma was followed by NUL). */
static stm_status apply_attach_spec(stm_9p_server *s,
                                       uint64_t ds,
                                       const char *spec, size_t spec_len)
{
    /* spec_len excludes the "spec:" prefix already stripped by caller;
     * `spec` points at the first byte after "spec:". */
    p9_binding *snap_arr = NULL;
    uint32_t    snap_n   = 0;
    stm_status  snap_rc  = p9_bindings_snapshot(s, &snap_arr, &snap_n);
    if (snap_rc != STM_OK) return snap_rc;

    size_t parsed_entries = 0;
    size_t p = 0;
    stm_status rc = STM_OK;

    while (p < spec_len) {
        if (parsed_entries >= P9_ATTACH_SPEC_MAX) {
            rc = STM_EOVERFLOW;
            goto fail;
        }

        size_t eq = p;
        while (eq < spec_len && spec[eq] != '=' && spec[eq] != ',')
            eq++;
        if (eq >= spec_len || spec[eq] != '=') {
            rc = STM_EINVAL;
            goto fail;
        }

        size_t comma = eq + 1u;
        while (comma < spec_len && spec[comma] != ',') comma++;

        const char *src = spec + p;
        size_t      src_len = eq - p;
        const char *tgt = spec + eq + 1u;
        size_t      tgt_len = comma - (eq + 1u);

        if (src_len == 0u || tgt_len == 0u) {
            rc = STM_EINVAL;
            goto fail;
        }

        uint64_t src_ino = 0, src_gen = 0;
        rc = ns_walk_abs_path(s, ds, src, src_len, &src_ino, &src_gen, NULL,
                              NULL);
        if (rc != STM_OK) goto fail;

        char   canon_tgt[STM_9P_NS_PATH_MAX + 1u];
        size_t canon_tgt_len = 0;
        rc = ns_canonicalize(tgt, tgt_len,
                                canon_tgt, sizeof canon_tgt, &canon_tgt_len);
        if (rc != STM_OK) goto fail;

        rc = ns_bindings_set(s, canon_tgt, canon_tgt_len,
                                ds, src_ino, src_gen, STM_9P_BIND_REPLACE);
        if (rc != STM_OK) goto fail;

        parsed_entries++;
        if (comma >= spec_len) break;
        /* Trailing-comma rejection (R93 P3-2): if the comma is the
         * LAST byte of the spec body, the next loop iteration would
         * see an empty entry. Detect here and reject explicitly. */
        if (comma + 1u >= spec_len) {
            rc = STM_EINVAL;
            goto fail;
        }
        p = comma + 1u;
    }
    if (parsed_entries == 0u) {
        rc = STM_EINVAL;
        goto fail;
    }

    /* Success — discard the snapshot. */
    p9_bindings_free_array(snap_arr, snap_n);
    return STM_OK;

  fail:
    /* Tear down any partial mutations of s->bindings AND any in-place
     * REPLACE that overwrote pre-existing entries. Reinstate the
     * snapshot wholesale. */
    p9_bindings_free_array(s->bindings, s->num_bindings);
    s->bindings     = snap_arr;
    s->num_bindings = snap_n;
    s->bindings_cap = snap_n;     /* tight cap; future Bind grows */
    return rc;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Reply helpers.                                                          */
/* ────────────────────────────────────────────────────────────────────── */

static void resp_finish(uint8_t *resp, uint32_t *resp_len, uint8_t *wp)
{
    *resp_len = (uint32_t)(wp - resp);
    p9l_p32(resp, *resp_len);
}

/* Rlerror: [size 4][type 1][tag 2][ecode 4]. */
static stm_status reply_rlerror(uint8_t *resp, uint32_t resp_cap,
                                  uint32_t *resp_len,
                                  uint16_t tag, uint32_t ecode)
{
    uint32_t need = STM_9P_HDR_SIZE + 4u;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RLERROR;
    p9l_p16(wp, tag); wp += 2;
    p9l_p32(wp, ecode); wp += 4;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* A write, truncate or fallocate past the largest file size is EFBIG, as
 * on Linux; the client maps EFBIG back to STM_EOVERFLOW. */
static uint32_t size_status_to_errno(stm_status s)
{
    return s == STM_EOVERFLOW ? STM_9P_ECODE_EFBIG : status_to_errno(s);
}

static stm_status reply_rlerror_status(uint8_t *resp, uint32_t resp_cap,
                                         uint32_t *resp_len,
                                         uint16_t tag, stm_status status)
{
    return reply_rlerror(resp, resp_cap, resp_len, tag, status_to_errno(status));
}

/* ────────────────────────────────────────────────────────────────────── */
/* Stale-fid detection (fid.tla IOReject gate).                          */
/* ────────────────────────────────────────────────────────────────────── */

/* Verifies a fid-identity SNAPSHOT's cached_gen against the current
 * si_gen via stm_fs_stat. If mismatched OR the inode is gone, returns
 * ESTALE. Maps to fid.tla's IOReject precondition (cached_gen !=
 * current OR !alive). On STM_OK the loaded inode-value record is
 * copied into *out (caller may need fields for Tgetattr / type
 * checks / etc.).
 *
 * CF-2b: takes the (ds, ino, gen) triple by VALUE so a 3-phase
 * handler's unlocked (b) phase can verify against its (a) snapshot
 * without touching the p9_fid. verify_fid_fresh wraps it for the
 * full-lock handlers. */
static stm_status verify_fresh_snapshot(stm_fs *fs,
                                           uint64_t ds, uint64_t ino,
                                           uint64_t cached_gen,
                                           struct stm_inode_value *out)
{
    struct stm_inode_value iv;
    stm_status rc = stm_fs_stat(fs, ds, ino, &iv);
    if (rc != STM_OK) return rc;
    uint64_t cur_gen = stm_load_le64(iv.si_gen);
    if (cur_gen != cached_gen) return STM_ESTALE;
    if (out) *out = iv;
    if (g_9p_test_hooks.fresh)
        g_9p_test_hooks.fresh(ds, ino, g_9p_test_hooks.fresh_arg);
    return STM_OK;
}

/* verify_fresh_snapshot for an open: counts it too, so that the file
 * outlives its last name until stm_fs_open_unref (fid.tla Open). */
static stm_status open_fresh_snapshot(stm_fs *fs, uint64_t ds, uint64_t ino,
                                      uint64_t cached_gen,
                                      struct stm_inode_value *out)
{
    stm_status rc = stm_fs_open_ref(fs, ds, ino, cached_gen, out);
    if (rc == STM_OK && g_9p_test_hooks.fresh)
        g_9p_test_hooks.fresh(ds, ino, g_9p_test_hooks.fresh_arg);
    return rc;
}

static stm_status verify_fid_fresh(stm_9p_server *s, p9_fid *f,
                                       struct stm_inode_value *out)
{
    return verify_fresh_snapshot(s->fs, f->dataset_id, f->ino,
                                    f->cached_gen, out);
}

/* Re-reads a fid's inode after an op on it: the value of the fid's own
 * incarnation, or STM_ESTALE. A fid's gen is set when it is bound and
 * never taken from a later read. */
static stm_status restat_fresh(stm_fs *fs, uint64_t ds, uint64_t ino,
                               uint64_t gen, struct stm_inode_value *out)
{
    if (g_9p_test_hooks.restat)
        g_9p_test_hooks.restat(ds, ino, g_9p_test_hooks.restat_arg);
    stm_status rc = stm_fs_stat(fs, ds, ino, out);
    if (rc == STM_ENOENT) return STM_ESTALE;
    if (rc != STM_OK) return rc;
    return stm_load_le64(out->si_gen) == gen ? STM_OK : STM_ESTALE;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_version — Tversion / Rversion.                                       */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_version(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    uint32_t client_msize = p9l_g32(body);
    const uint8_t *bp = body + 4;
    uint16_t vlen;
    const char *ver = p9l_gstr(&bp, body + body_len, &vlen);
    if (!ver)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    /* We only speak 9P2000.L. If the client requested anything else,
     * reply "unknown" per 9P spec — client should disconnect. */
    const char *neg = "9P2000.L";
    uint16_t neg_len = 8;
    if (vlen != 8 || memcmp(ver, "9P2000.L", 8) != 0) {
        neg = "unknown";
        neg_len = 7;
    }

    if (client_msize < STM_9P_MSIZE_MIN) client_msize = STM_9P_MSIZE_MIN;
    if (client_msize > s->msize_max)     client_msize = s->msize_max;
    s->msize = client_msize;

    /* A new Tversion abandons every fid per spec. The .L spec frames
     * Tversion as "begin a new session"; per-connection namespace
     * state outlives a single Tversion in our impl ONLY if no fids
     * are needed to interpret it (which contradicts the entire
     * Twalk → bindings-route flow). Drain bindings alongside the fid
     * table so namespace.tla::Detach's clears-bindings discipline
     * applies symmetrically. R93 P3-4 fix. */
    for (size_t i = 0; i < STM_9P_MAX_FIDS; i++)
        fid_discard_locked(s, &s->fids[i]);
    ns_bindings_clear(s);

    uint32_t need = STM_9P_HDR_SIZE + 4u + 2u + neg_len;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RVERSION;
    p9l_p16(wp, tag); wp += 2;
    p9l_p32(wp, s->msize); wp += 4;
    p9l_pstr(&wp, neg, neg_len);
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_attach — Tattach / Rattach.                                          */
/* Tattach: fid[4] afid[4] uname[s] aname[s] n_uname[4]                   */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_attach(stm_9p_server *s,
                             const uint8_t *body, uint32_t body_len,
                             uint16_t tag,
                             uint8_t *resp, uint32_t resp_cap,
                             uint32_t *resp_len)
{
    if (body_len < 8)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    uint32_t fid  = p9l_g32(body);
    /* afid (body+4) ignored — Stratum uses Unix-socket SO_PEERCRED for
     * authn at the daemon level; 9P-layer Tauth is a no-op here. */
    const uint8_t *bp = body + 8;
    const uint8_t *end = body + body_len;
    uint16_t ulen;
    const char *uname __attribute__((unused)) = p9l_gstr(&bp, end, &ulen);
    if (!uname)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint16_t alen;
    const char *aname __attribute__((unused)) = p9l_gstr(&bp, end, &alen);
    if (!aname)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    /* aname-based namespace composition per ARCH §8.8.1 (P9-9P-2b):
     *   - "" or "/"           → default: root fid points at root
     *                            dataset's root inode (ino == 1).
     *   - "/some/abs/path"    → "chroot": fid points at the resolved
     *                            ino in root_dataset; ns_path stays
     *                            "/" (the connection's view treats
     *                            this subtree as its root).
     *   - "spec:src=tgt,..."  → root fid at root_dataset's root (as
     *                            with default), then apply each spec
     *                            entry as a Bind via apply_attach_spec.
     *   - anything else        → EINVAL (multi-dataset routing like
     *                            "tank/home/alice" deferred until the
     *                            dataset-name resolver lands; v2.0 has
     *                            a single root dataset, no name table).
     *
     * n_uname (4 bytes after aname) is .L's numeric uid hint; we
     * already have peer-creds, so ignore. */
    enum { ANAME_DEFAULT, ANAME_ABS_PATH, ANAME_SPEC, ANAME_DATASET } aname_kind;
    if (alen == 0u || (alen == 1u && aname && aname[0] == '/')) {
        aname_kind = ANAME_DEFAULT;
    } else if (aname && alen >= 5u && memcmp(aname, "spec:", 5) == 0) {
        aname_kind = ANAME_SPEC;
    } else if (aname && alen >= 4u && memcmp(aname, "ds:", 3) == 0) {
        /* TLY-A5b (#827b-beta): `ds:<name>` selects a CHILD dataset by name
         * under the server's root dataset (the per-user encrypted home --
         * a separate dataset with its own DEK). The proxy's --datasets-allowed
         * gates which aname a connection may request (the I-1 user-vs-user
         * boundary); the child dataset's 0700 owner + its installed DEK are the
         * other two access gates (a locked dataset refuses the attach,
         * STM_ELOCKED, below). */
        aname_kind = ANAME_DATASET;
    } else if (aname && alen >= 1u && aname[0] == '/') {
        aname_kind = ANAME_ABS_PATH;
    } else {
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);
    }

    p9_fid *f = fid_alloc(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EBADF);

    /* Compute (resolved_ino, gen, qid_type) for the root fid based on
     * the aname kind. ANAME_DEFAULT and ANAME_SPEC bind to ino==1;
     * ANAME_ABS_PATH walks the path and binds to the resolved ino. */
    uint64_t bound_ino     = 1u;
    uint64_t bound_gen     = 0;
    uint32_t bound_cvers   = 0;
    uint8_t  bound_qt      = 0;
    uint64_t bound_dataset = s->root_dataset;

    if (aname_kind == ANAME_ABS_PATH) {
        stm_status rc = ns_walk_abs_path(s, s->root_dataset,
                                              aname, alen,
                                              &bound_ino, &bound_gen,
                                              &bound_cvers, &bound_qt);
        if (rc != STM_OK) {
            fid_discard_locked(s, f);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
    } else if (aname_kind == ANAME_DATASET) {
        /* Resolve `ds:<name>` -> the child dataset id under the root, then
         * bind the connection root to THAT dataset's root inode (ino==1). A
         * LOCKED dataset (a user-sealed home whose user is logged out) is
         * refused here, STM_ELOCKED: the third access gate. Its records open
         * with the pool's key, so a stat alone would answer; the fs refuses
         * every op on it as well, and an xattr fid's read asks again, so a
         * fid attached before the logout gets ELOCKED too (EACCES on the
         * wire). The lookup + the check + the stat are separate steps
         * (not one critical section); a concurrent destroy of child_ds in the
         * window only makes the stat fail -> clean attach abort. Dataset ids are
         * monotonic + never reused, so the resolved child_ds can never alias a
         * different dataset created later -- no id-confusion (#828 B-F2). */
        uint64_t child_ds = 0;
        stm_status rc = stm_fs_lookup_child_dataset(s->fs, s->root_dataset,
                                                      aname + 3, (size_t)(alen - 3u),
                                                      &child_ds);
        if (rc != STM_OK) {
            fid_discard_locked(s, f);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
        if (stm_fs_dataset_locked(s->fs, child_ds)) {
            fid_discard_locked(s, f);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag,
                                        STM_ELOCKED);
        }
        struct stm_inode_value root_iv;
        rc = stm_fs_stat(s->fs, child_ds, 1u, &root_iv);
        if (rc != STM_OK) {
            fid_discard_locked(s, f);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
        bound_dataset = child_ds;
        bound_ino     = 1u;
        bound_gen     = stm_load_le64(root_iv.si_gen);
        bound_cvers   = qid_version(&root_iv);
        bound_qt      = qid_type_from_mode(stm_load_le32(root_iv.si_mode));
    } else {
        /* DEFAULT and SPEC both root at ino==1 of the server's root dataset. */
        struct stm_inode_value root_iv;
        stm_status rc = stm_fs_stat(s->fs, s->root_dataset, 1u, &root_iv);
        if (rc != STM_OK) {
            fid_discard_locked(s, f);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
        bound_ino   = 1u;
        bound_gen   = stm_load_le64(root_iv.si_gen);
        bound_cvers = qid_version(&root_iv);
        bound_qt    = qid_type_from_mode(stm_load_le32(root_iv.si_mode));
    }

    uint64_t   bound_qpath = 0;
    stm_status qrc = qid_enter(s, bound_dataset);
    if (qrc == STM_OK)
        qrc = qid_path(s, bound_dataset, bound_ino, &bound_qpath);
    if (qrc != STM_OK) {
        fid_discard_locked(s, f);
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, qrc);
    }

    f->dataset_id   = bound_dataset;
    f->ino          = bound_ino;
    f->cached_gen   = bound_gen;
    f->cached_cvers = bound_cvers;
    f->qid_type     = bound_qt;

    /* The (conn_root_dataset, conn_root_ino) pair pins this fid's
     * connection-namespace root. For the default + spec aname kinds
     * it's (root_dataset, 1); for the chroot form it's (root_dataset,
     * resolved_ino). Used by Twalk to resolve "." / ".." that would
     * otherwise pop above the underlying-tree parent. R93 P3-1 fix. */
    f->conn_root_dataset = bound_dataset;
    f->conn_root_ino     = bound_ino;
    f->conn_root_gen     = bound_gen;

    /* ns_path = "/" — the root of the connection's namespace. Even for
     * the absolute-path "chroot" form, the connection sees its root
     * fid at "/"; subsequent Twalk consults s->bindings on the
     * cumulative path. */
    stm_status rc = fid_set_ns_path(f, "/", 1u);
    if (rc != STM_OK) {
        fid_discard_locked(s, f);
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
    }

    /* Apply spec bindings if the aname was a "spec:..." form. Atomic-
     * on-failure (apply_attach_spec rolls back installed bindings on
     * any error). */
    if (aname_kind == ANAME_SPEC) {
        const char *spec_body = aname + 5u;
        size_t      spec_body_len = alen - 5u;
        rc = apply_attach_spec(s, s->root_dataset,
                                  spec_body, spec_body_len);
        if (rc != STM_OK) {
            fid_discard_locked(s, f);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
    }

    uint32_t need = STM_9P_HDR_SIZE + STM_9P_QID_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RATTACH;
    p9l_p16(wp, tag); wp += 2;
    p9l_pqid(wp, f->qid_type, f->cached_cvers, bound_qpath);
    wp += STM_9P_QID_SIZE;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_clunk — Tclunk / Rclunk.                                             */
/* fid.tla::Clunk action.                                                  */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_clunk(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    if (body_len < 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid = p9l_g32(body);
    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);

    /* CF-2b: a 3-phase op holds a shared pin (busy > 0) on this fid
     * while its unlocked (b) phase runs — Tclunk must not release the
     * slot under it. cond_wait releases s->lock so the pinned op's (c)
     * can complete; every handler is finite-duration (stm_fs_lock is
     * non-blocking), so the wait is bounded. Re-lookup after every
     * wake: while we waited, a concurrent (protocol-violating) clunk
     * of the same fid may have released the slot — or released it AND
     * a walk/attach repurposed it under a different fid number. */
    while (f->busy) {
        must_cond_wait(&s->fid_cv, &s->lock);
        f = fid_get(s, fid);
        if (!f)
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_EBADF);
    }

    /* AUX_XATTR_WRITE clunk-time commit: if the fid was opened via
     * Txattrcreate AND the announced attr_size has been fully filled
     * via Twrite, commit via stm_fs_setxattr atomically. Mismatched
     * size means the client gave up mid-write or sent the wrong size;
     * we discard the buffered bytes (no commit). On commit failure the
     * fid is still released (per .L semantics — Tclunk always frees the
     * fid); the error is surfaced via Rlerror. Both it and the drop of
     * the open may free orphans, which can take long, so they run without
     * the lock, on what the fid owned; the open goes last, for the
     * attribute may be an unlinked file's. */
    p9_fid was = { .kind = P9_FID_FREE };
    if (f->kind == P9_FID_AUX_XATTR && f->is_xattr_create &&
        f->xattr_buf_len == f->xattr_expected_size && f->xattr_name) {
        was = *f;
        f->xattr_name = NULL;
        f->xattr_buf  = NULL;
    }
    const bool commit = was.kind != P9_FID_FREE;
    stm_status commit_rc = STM_OK;
    fid_open closed = fid_release_locked(s, f);
    if (closed.held || commit) {
        phase_b_enter(s, STM_9P_TCLUNK, tag);
        /* R92 P3-2: the wire-supplied name_len, not strlen (which would
         * truncate embedded NULs). */
        if (commit)
            commit_rc = stm_fs_setxattr_if_gen(s->fs, was.dataset_id, was.ino,
                                               was.cached_gen,
                                               (const uint8_t *)was.xattr_name,
                                               was.xattr_name_len,
                                               was.xattr_buf,
                                               (uint32_t)was.xattr_buf_len,
                                               was.xattr_create_flags,
                                               /*out_replaced=*/NULL);
        fid_open_drop(s, closed);
        must_lock(&s->lock);
    }
    if (commit) {
        free(was.xattr_name);
        stm_ct_free(was.xattr_buf, was.xattr_buf_cap);
    }

    if (commit_rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, commit_rc);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RCLUNK;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_flush — Tflush / Rflush.                                             */
/* No async ops; flush is a no-op reply.                                   */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_flush(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    (void)s; (void)body; (void)body_len;
    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RFLUSH;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_walk — Twalk / Rwalk.                                                 */
/* Twalk:  fid[4] newfid[4] nwname[2] wname*(s)                            */
/* Rwalk:  nwqid[2] wqid*(13)                                              */
/*                                                                         */
/* fid.tla::Walk semantics. Partial resolution: if some but not all        */
/* components resolve, newfid is NOT bound; we reply Rlerror(ENOENT).      */
/* nwname=0 with newfid=fid: clones fid identity into newfid (rewound      */
/* walk). Identity-change drops cached state on the rebound fid.           */
/*                                                                         */
/* CF-2b split: the component loop + the bind tail are factored out of     */
/* the handler so the 0-bindings FAST PATH can run the loop unlocked       */
/* (3-phase, source fid pinned) while the bindings > 0 FALLBACK keeps      */
/* the original fully-locked body (ns_bindings_lookup reads the mutable    */
/* s->bindings array — unreachable from an unlocked (b); a binding         */
/* installed concurrently with a fast-path walk serializes after it).      */
/* ────────────────────────────────────────────────────────────────────── */

/* The walk's cumulative cursor — the source fid's identity snapshot,
 * advanced per resolved component. */
/* The connection root a walk's ".." re-resolves from, and the
 * incarnation it was bound to. */
struct conn_root {
    uint64_t ds;
    uint64_t ino;
    uint64_t gen;
};

struct walk_cursor {
    uint64_t ds;
    uint64_t ino;
    uint64_t gen;
    uint32_t cvers;         /* content-version — the wire qid.version */
    uint8_t  qt;
    char     path[STM_9P_NS_PATH_MAX + 1u];
    size_t   path_len;
};

/* A name that does not reach anything stops a walk short, 9P's partial walk. Any
 * other lookup failure says nothing about the name, and answers as itself: a
 * client caches a missing name. */
static bool walk_stops_short(stm_status rc)
{
    return rc == STM_ENOENT || rc == STM_ENOTDIR || rc == STM_ESTALE ||
           rc == STM_EINVAL || rc == STM_ENAMETOOLONG;
}

/* Resolve up to nwname components, advancing *cur and emitting one qid
 * per resolved component into qids (caller-sized for STM_9P_MAX_WALK).
 * A name that reaches nothing stops the loop (partial walk -- *out_nwqid <
 * nwname); any other lookup failure, and a malformed wire string
 * (STM_EPROTOCOL), returns its status. consult_bindings
 * requires s->lock held; the fast path passes false and runs unlocked
 * (it reads only s->fs, which is immutable). ivs_out (optional, NULL
 * from Twalk): the per-step stm_fs_stat value already fetched for the
 * qid encoding is ALSO stored at ivs_out[i] for each emitted qid — the
 * Twalkgetattr per-component attrs come for free (POUNCE). */
static stm_status walk_components(stm_9p_server *s, bool consult_bindings,
                                     const struct conn_root *croot,
                                     const uint8_t *bp, const uint8_t *end,
                                     uint16_t nwname,
                                     struct walk_cursor *cur,
                                     uint8_t *qids, uint16_t *out_nwqid,
                                     struct stm_inode_value *ivs_out)
{
    uint16_t nwqid = 0;
    stm_status rc = STM_OK;

    for (uint16_t i = 0; i < nwname; i++) {
        uint16_t slen;
        const char *name = p9l_gstr(&bp, end, &slen);
        if (!name) {
            *out_nwqid = nwqid;
            return STM_EPROTOCOL;
        }
        /* stm_fs_lookup name_len is uint8_t (NAME_MAX = 255). */
        if (slen == 0 || slen > STM_9P_NAME_MAX) break;

        /* Compose the new ns_path. */
        char   new_path[STM_9P_NS_PATH_MAX + 1u];
        size_t new_path_len = 0;
        rc = ns_join(cur->path, cur->path_len, name, slen,
                     new_path, sizeof new_path, &new_path_len);
        if (rc != STM_OK) break;

        uint64_t next_ds  = cur->ds;
        uint64_t next_ino = 0;
        struct stm_inode_value next_iv;
        bool have_iv = false;
        bool self    = false;
        bool bound   = false;
        uint64_t want_gen = 0;

        /* "." (no-op on cumulative state) and ".." (pops a component
         * via canonicalization) are wire-legal Twalk components per
         * the .L spec, but the underlying fs_validate_dirent_name
         * rejects them. Detect via length-prefix to avoid pattern
         * mistakes (a name "..foo" is NOT ".."). R93 P3-1 fix. */
        bool is_dot    = (slen == 1u && name[0] == '.');
        bool is_dotdot = (slen == 2u && name[0] == '.' && name[1] == '.');

        /* namespace.tla::Lookup — exact-match on the cumulative path.
         * A binding routes (cur_ds, cur_ino) to the binding's source. */
        p9_binding *b = consult_bindings
                        ? ns_bindings_lookup(s, new_path, new_path_len)
                        : NULL;
        if (b) {
            next_ds  = b->source_dataset;
            next_ino = b->source_ino;
            want_gen = b->source_gen;
            bound    = true;
        } else if (is_dot ||
                    (is_dotdot && new_path_len == cur->path_len &&
                     memcmp(new_path, cur->path, cur->path_len) == 0)) {
            /* "." anywhere or ".." that canonicalizes to the same
             * path (i.e., already at the namespace root) — no state
             * change. cur_ino is preserved; we re-stat below for
             * fresh gen. Composes against fid.tla::Walk: the audit
             * record at this step binds at current_gen[cur_ino]. */
            next_ds  = cur->ds;
            next_ino = cur->ino;
            self     = true;
        } else if (is_dotdot) {
            /* ".." that popped a component AND no binding fired —
             * re-resolve new_path from the connection's namespace
             * root. ns_walk_abs_path_from canonicalizes again
             * (idempotent on already-canonical input) and walks
             * each remaining component via stm_fs_lookup. Bindings
             * are NOT consulted along the way — the spec's
             * lookup-then-fallthrough order has already had its
             * chance for new_path itself; intermediate paths during
             * the re-resolution were already considered as binding
             * candidates during the original forward walk that
             * brought us to cur_path. */
            rc = ns_walk_abs_path_from(s, croot->ds, croot->ino,
                                          &croot->gen,
                                          new_path, new_path_len,
                                          &next_ino, &next_iv);
            if (rc != STM_OK) {
                if (rc == STM_ESTALE && nwqid == 0) goto stale;
                if (!walk_stops_short(rc)) goto failed;
                break;
            }
            next_ds = croot->ds;
            have_iv = true;
        } else {
            /* The name is looked up in the cursor's own incarnation, and
             * the child's value (its si_gen becomes the walked fid's
             * cached_gen) is read under that directory's pin, so the
             * child is the one the name named. */
            rc = stm_fs_lookup_if_gen(s->fs, cur->ds, cur->ino, cur->gen,
                                      (const uint8_t *)name, (uint8_t)slen,
                                      &next_ino, &next_iv);
            if (rc != STM_OK) {
                if (rc == STM_ESTALE && nwqid == 0) goto stale;
                if (!walk_stops_short(rc)) goto failed;
                break;
            }
            have_iv = true;
        }

        /* Stat the resolved ino where no lookup read it — captures si_gen
         * (cached_gen snapshot per fid.tla::Walk's bind-time gen) AND
         * si_mode (qid_type). Fires on bindings too so the qid encoding
         * reflects the underlying source's current state. */
        if (!have_iv) {
            rc = stm_fs_stat(s->fs, next_ds, next_ino, &next_iv);
            if (rc == STM_ENOENT && bound) rc = STM_ESTALE;
            if (rc != STM_OK) {
                if (rc == STM_ESTALE && nwqid == 0) goto stale;
                if (!walk_stops_short(rc)) goto failed;
                break;
            }
        }
        /* "." re-reads the cursor itself, and a binding its source: the
         * same incarnation or none. */
        if (self) want_gen = cur->gen;
        if ((self || bound) && stm_load_le64(next_iv.si_gen) != want_gen) {
            if (nwqid == 0) goto stale;
            break;
        }
        uint64_t qpath = 0;
        rc = qid_path(s, next_ds, next_ino, &qpath);
        if (rc != STM_OK) goto failed;

        cur->ds    = next_ds;
        cur->ino   = next_ino;
        cur->gen   = stm_load_le64(next_iv.si_gen);
        cur->cvers = qid_version(&next_iv);
        cur->qt    = qid_type_from_mode(stm_load_le32(next_iv.si_mode));
        memcpy(cur->path, new_path, new_path_len);
        cur->path[new_path_len] = '\0';
        cur->path_len = new_path_len;

        p9l_pqid(qids + nwqid * STM_9P_QID_SIZE,
                  cur->qt, cur->cvers, qpath);
        if (ivs_out)
            ivs_out[nwqid] = next_iv;
        nwqid++;
        walk_step_hook(cur->ds, cur->ino);
    }

    *out_nwqid = nwqid;
    return STM_OK;

stale:
    /* The walk's source is no longer the file its fid names. */
    *out_nwqid = 0;
    return STM_ESTALE;

failed:
    *out_nwqid = 0;
    return rc;
}

/* A walk_components failure as an Rlerror ecode. */
static uint32_t walk_ecode(stm_status wrc)
{
    return wrc == STM_EPROTOCOL ? EPROTO : status_to_errno(wrc);
}

/* One Rgetattr body: valid[8] qid[13] mode[4] uid[4] gid[4] nlink[8]
 * rdev[8] size[8] blksize[8] blocks[8] 4x(sec[8],nsec[8]) gen[8]
 * data_version[8]. */
#define STM_9P_GETATTR_BODY_SIZE \
    (8u + STM_9P_QID_SIZE + 4u + 4u + 4u + 8u + 8u + 8u + 8u + 8u + \
     8u * 8u + 8u + 8u)

/* Pack one Rgetattr body from a raw inode value. The single source of
 * truth for the Rgetattr payload AND the per-component Rwalkgetattr
 * element (POUNCE) — the two MUST stay byte-identical, so both pack
 * through here. qid13 = the 13-byte packed qid (the caller owns the
 * qid encoding — h_getattr from the fid snapshot, Twalkgetattr from
 * the walk loop's per-step pack). rdev is zero and blksize is the
 * synthetic 4096, exactly as h_getattr has always replied; the `gen`
 * attr is si_gen (the fid cached_gen), while
 * data_version carries si_cvers (== qid.version) so Rgetattr's content
 * field stays coherent with the qid the caller packed.
 * Returns wp advanced by STM_9P_GETATTR_BODY_SIZE. */
static uint8_t *pack_getattr_body(uint8_t *wp, uint64_t valid,
                                  const uint8_t *qid13,
                                  const struct stm_inode_value *iv)
{
    uint64_t size = stm_load_le64(iv->si_size);
    p9l_p64(wp, valid); wp += 8;
    memcpy(wp, qid13, STM_9P_QID_SIZE); wp += STM_9P_QID_SIZE;
    p9l_p32(wp, stm_load_le32(iv->si_mode)); wp += 4;
    p9l_p32(wp, stm_load_le32(iv->si_uid));  wp += 4;
    p9l_p32(wp, stm_load_le32(iv->si_gid));  wp += 4;
    p9l_p64(wp, (uint64_t)stm_load_le32(iv->si_nlink)); wp += 8;
    p9l_p64(wp, 0u);    wp += 8;            /* rdev (no device files yet) */
    p9l_p64(wp, size);  wp += 8;
    p9l_p64(wp, 4096u); wp += 8;            /* blksize — synthetic */
    p9l_p64(wp, (size + 511u) / 512u); wp += 8;  /* blocks — 512B units */
    p9l_p64(wp, stm_load_le64(iv->si_atime_sec));            wp += 8;
    p9l_p64(wp, (uint64_t)stm_load_le32(iv->si_atime_nsec)); wp += 8;
    p9l_p64(wp, stm_load_le64(iv->si_mtime_sec));            wp += 8;
    p9l_p64(wp, (uint64_t)stm_load_le32(iv->si_mtime_nsec)); wp += 8;
    p9l_p64(wp, stm_load_le64(iv->si_ctime_sec));            wp += 8;
    p9l_p64(wp, (uint64_t)stm_load_le32(iv->si_ctime_nsec)); wp += 8;
    p9l_p64(wp, stm_load_le64(iv->si_btime_sec));            wp += 8;
    p9l_p64(wp, (uint64_t)stm_load_le32(iv->si_btime_nsec)); wp += 8;
    p9l_p64(wp, stm_load_le64(iv->si_gen)); wp += 8;
    p9l_p64(wp, (uint64_t)qid_version(iv)); wp += 8;  /* data_version = si_cvers */
    return wp;
}

/* The walk's bind tail — caller holds s->lock. Handles the partial /
 * ENOENT replies (no bind), then binds newfid (allocating it, or
 * rebinding the source when newfid == fid) and builds the Rwalk. */
/* Bind newfid to the walk cursor — the full-walk arm shared by Twalk
 * (walk_finish_locked) and Twalkgetattr (walkgetattr_finish_locked).
 * Returns 0 on success, else a positive ecode for reply_rlerror. The
 * caller has already dispatched the partial-walk / nwqid==0 arms. */
static int walk_bind_locked(stm_9p_server *s, p9_fid *f,
                            uint32_t fid_num, uint32_t newfid,
                            const struct walk_cursor *cur,
                            const struct conn_root *croot)
{
    /* CF-2b: on the fast path the source fid was only PINNED during
     * the unlocked component loop — a concurrent (protocol-violating)
     * same-fid Txattrcreate may have repurposed it to AUX_XATTR.
     * Rebinding it to NODE here would orphan its xattr_buf/xattr_name
     * (the R93 P2-2 leak); serialize as walk-after-repurpose instead.
     * Unreachable from the full-lock fallback (its gates ran under
     * the same lock hold). Nor is a fid a concurrent Tlopen opened: the
     * rebind would lose the open it holds. */
    if (newfid == fid_num && (f->kind != P9_FID_NODE || f->is_open))
        return EINVAL;

    /* Pre-allocate the new ns_path BEFORE any structural mutation of
     * the bound fid. Otherwise an ENOMEM here would leave a rewound-
     * self fid (newfid == fid) with stale ns_path but new (ds, ino) —
     * a glitched state where subsequent walks compose paths from an
     * outdated cursor. Allocating first means the only remaining
     * failure mode is fid_alloc (newfid != fid) which we handle
     * before any state mutation. */
    char *new_ns = malloc(cur->path_len + 1u);
    if (!new_ns)
        return STM_9P_ECODE_ENOMEM;
    memcpy(new_ns, cur->path, cur->path_len);
    new_ns[cur->path_len] = '\0';

    /* Full walk (nwname == nwqid OR nwname == 0). Bind newfid. */
    p9_fid *nf;
    if (newfid == fid_num) {
        nf = f;
    } else {
        nf = fid_alloc(s, newfid);
        if (!nf) {
            free(new_ns);
            return EBADF;
        }
    }

    nf->dataset_id  = cur->ds;
    nf->ino         = cur->ino;
    nf->cached_gen  = cur->gen;      /* fid.tla cached_gen snapshot */
    nf->cached_cvers = cur->cvers;   /* content-version snapshot (L1/Larder) */
    nf->qid_type    = cur->qt;
    nf->kind        = P9_FID_NODE;

    /* Inherit the connection-namespace root from the source fid. All
     * fids on the same connection share the same conn_root, so a
     * cloned/walked fid sees the same "/" interpretation as its
     * progenitor. R93 P3-1 fix. */
    nf->conn_root_dataset = croot->ds;
    nf->conn_root_ino     = croot->ino;
    nf->conn_root_gen     = croot->gen;

    /* Publish ns_path onto the bound fid (P9-9P-2). new_ns was already
     * allocated above; this is now infallible. */
    free(nf->ns_path);
    nf->ns_path     = new_ns;
    nf->ns_path_len = cur->path_len;
    return 0;
}

static stm_status walk_finish_locked(stm_9p_server *s, p9_fid *f,
                                        uint32_t fid_num, uint32_t newfid,
                                        uint16_t nwname,
                                        const uint8_t *qids, uint16_t nwqid,
                                        const struct walk_cursor *cur,
                                        const struct conn_root *croot,
                                        uint16_t tag,
                                        uint8_t *resp, uint32_t resp_cap,
                                        uint32_t *resp_len)
{
    if (nwname > 0 && nwqid == 0)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ENOENT);
    if (nwname > 0 && nwqid < nwname) {
        /* Partial walk: reply with fewer qids; newfid NOT bound. */
        uint32_t need = STM_9P_HDR_SIZE + 2u + (uint32_t)nwqid * STM_9P_QID_SIZE;
        if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
        uint8_t *wp = resp + 4;
        *wp++ = STM_9P_RWALK;
        p9l_p16(wp, tag); wp += 2;
        p9l_p16(wp, nwqid); wp += 2;
        if (nwqid) {
            memcpy(wp, qids, (size_t)nwqid * STM_9P_QID_SIZE);
            wp += nwqid * STM_9P_QID_SIZE;
        }
        resp_finish(resp, resp_len, wp);
        return STM_OK;
    }

    int ec = walk_bind_locked(s, f, fid_num, newfid, cur,
                              croot);
    if (ec)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ec);

    uint32_t need = STM_9P_HDR_SIZE + 2u + (uint32_t)nwqid * STM_9P_QID_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RWALK;
    p9l_p16(wp, tag); wp += 2;
    p9l_p16(wp, nwqid); wp += 2;
    if (nwqid) {
        memcpy(wp, qids, (size_t)nwqid * STM_9P_QID_SIZE);
        wp += nwqid * STM_9P_QID_SIZE;
    }
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

static stm_status h_walk(stm_9p_server *s,
                           const uint8_t *body, uint32_t body_len,
                           uint16_t tag,
                           uint8_t *resp, uint32_t resp_cap,
                           uint32_t *resp_len)
{
    if (body_len < 10)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint32_t newfid = p9l_g32(body + 4);
    uint16_t nwname = p9l_g16(body + 8);
    const uint8_t *bp = body + 10;
    const uint8_t *end = body + body_len;

    if (nwname > STM_9P_MAX_WALK)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EBADF);
    /* AUX_XATTR fids are aux state, not navigation bindings.
     * Refusing Twalk on them prevents:
     *   (a) the kind-flip-back-to-NODE leak (R93 P2-2) — if Twalk
     *       on an AUX_XATTR fid succeeded, the kind=NODE assignment
     *       at the end would orphan the still-allocated xattr_buf
     *       and xattr_name.
     *   (b) the AUX_XATTR-confused-deputy class (R93 P1-1) —
     *       AUX_XATTR fids must transition to FREE via Tclunk (which
     *       commits their xattr-create payload if applicable);
     *       no other handler should mutate them. */
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);
    /* An open fid walks nowhere and is never rewound in place. A
     * zero-name clone into a DISTINCT newfid is admitted: newfid is a
     * fresh, unopened binding of the same node (fid_alloc), and the
     * source's open state is only read. It gives a client that has the
     * file open a second lock owner on it (a process-owned POSIX lock
     * over this per-fid lock table) without re-resolving a name. */
    if (f->is_open && (nwname != 0 || newfid == fid))
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);

    /* (a) snapshot the source fid into the walk cursor. The source's
     * ns_path is a fid-owned heap pointer — copied to the stack HERE;
     * the fast path's unlocked loop must not touch it. f->ns_path must
     * be non-NULL for any NODE fid since Tattach sets it; defensive
     * null-check returns EINVAL if a future code path neglected it. */
    if (!f->ns_path || f->ns_path_len == 0 ||
        f->ns_path_len > STM_9P_NS_PATH_MAX)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);

    struct walk_cursor cur;
    cur.ds    = f->dataset_id;
    cur.ino   = f->ino;
    cur.gen   = f->cached_gen;
    cur.cvers = f->cached_cvers;
    cur.qt    = f->qid_type;
    memcpy(cur.path, f->ns_path, f->ns_path_len);
    cur.path[f->ns_path_len] = '\0';
    cur.path_len = f->ns_path_len;
    const struct conn_root root_v = {
        f->conn_root_dataset, f->conn_root_ino, f->conn_root_gen
    };
    const struct conn_root *croot = &root_v;

    uint8_t  qids[STM_9P_MAX_WALK * STM_9P_QID_SIZE];
    uint16_t nwqid = 0;

    /* Bindings > 0: the FULL-LOCK FALLBACK — the component loop
     * consults the mutable s->bindings array per component, so it
     * cannot run unlocked. The Thylacine deployment never binds. */
    if (s->num_bindings > 0) {
        stm_status vrc = verify_fid_fresh(s, f, NULL);
        if (vrc != STM_OK)
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);
        stm_status wrc = walk_components(s, /*consult_bindings=*/true,
                                            croot,
                                            bp, end, nwname,
                                            &cur, qids, &nwqid, NULL);
        if (wrc != STM_OK)
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                 walk_ecode(wrc));
        return walk_finish_locked(s, f, fid, newfid, nwname,
                                     qids, nwqid, &cur,
                                     croot,
                                     tag, resp, resp_cap, resp_len);
    }

    /* 0 bindings: the 3-PHASE FAST PATH. Pin the source; run the
     * verify + component loop unlocked; bind under the re-acquired
     * lock. A binding installed concurrently by Tbind (full-lock)
     * serializes after this walk — skipping the consult is exactly
     * the walk-before-bind order. */
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TWALK, tag);

    /* (b) unlocked: fid.tla::IOReject gate + the component loop. */
    uint32_t ecode = 0;
    stm_status vrc = verify_fresh_snapshot(s->fs, cur.ds, cur.ino,
                                              cur.gen, NULL);
    if (vrc != STM_OK) {
        ecode = status_to_errno(vrc);
    } else {
        stm_status wrc = walk_components(s, /*consult_bindings=*/false,
                                            croot,
                                            bp, end, nwname,
                                            &cur, qids, &nwqid, NULL);
        if (wrc != STM_OK)
            ecode = walk_ecode(wrc);
    }

    /* (c) under s->lock: bind newfid (or reply the error); unpin. */
    must_lock(&s->lock);
    stm_status ret;
    if (ecode)
        ret = reply_rlerror(resp, resp_cap, resp_len, tag, ecode);
    else
        ret = walk_finish_locked(s, f, fid, newfid, nwname,
                                    qids, nwqid, &cur,
                                    croot,
                                    tag, resp, resp_cap, resp_len);
    fid_unpin_locked(s, f);
    return ret;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_walkgetattr — Twalkgetattr / Rwalkgetattr (Thylacine POUNCE           */
/* extension, 138/139; thylacine docs/POUNCE-DESIGN.md).                   */
/* Twalkgetattr: fid[4] newfid[4] request_mask[8] nwname[2]                */
/*               nwname*(wname[s])                                         */
/* Rwalkgetattr: nwqid[2] nwqid*(getattr_body)                             */
/* Twalk semantics (same fid gates, same partial-walk rule, same bind)     */
/* PLUS one Rgetattr body per walked component — the walk-fused attrs the  */
/* Thylacine kernel's per-component X-search consumes. newfid ==           */
/* STM_9P_NOFID is permitted as a WALK-QUERY: walk + sample, bind          */
/* NOTHING (nothing to clunk — the 1-RPC stat).                            */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status walkgetattr_finish_locked(stm_9p_server *s, p9_fid *f,
                                              uint32_t fid_num,
                                              uint32_t newfid,
                                              uint64_t request_mask,
                                              uint16_t nwname,
                                              const uint8_t *qids,
                                              uint16_t nwqid,
                                              const struct stm_inode_value *ivs,
                                              const struct walk_cursor *cur,
                                              const struct conn_root *croot,
                                              uint16_t tag,
                                              uint8_t *resp, uint32_t resp_cap,
                                              uint32_t *resp_len)
{
    if (nwname > 0 && nwqid == 0)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ENOENT);

    /* Bind only on a FULL walk with a real newfid. A partial walk binds
     * nothing (Twalk parity: the reply carries the walked prefix); a
     * NOFID query never binds. */
    bool partial = (nwname > 0 && nwqid < nwname);
    if (!partial && newfid != STM_9P_NOFID) {
        int ec = walk_bind_locked(s, f, fid_num, newfid, cur,
                                  croot);
        if (ec)
            return reply_rlerror(resp, resp_cap, resp_len, tag, ec);
    }

    uint64_t valid = request_mask & STM_9P_GETATTR_ALL;
    uint32_t need = STM_9P_HDR_SIZE + 2u
                  + (uint32_t)nwqid * STM_9P_GETATTR_BODY_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RWALKGETATTR;
    p9l_p16(wp, tag); wp += 2;
    p9l_p16(wp, nwqid); wp += 2;
    for (uint16_t i = 0; i < nwqid; i++)
        wp = pack_getattr_body(wp, valid,
                               qids + (size_t)i * STM_9P_QID_SIZE, &ivs[i]);
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

static stm_status h_walkgetattr(stm_9p_server *s,
                                  const uint8_t *body, uint32_t body_len,
                                  uint16_t tag,
                                  uint8_t *resp, uint32_t resp_cap,
                                  uint32_t *resp_len)
{
    if (body_len < 18)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid          = p9l_g32(body);
    uint32_t newfid       = p9l_g32(body + 4);
    uint64_t request_mask = p9l_g64(body + 8);
    uint16_t nwname       = p9l_g16(body + 16);
    const uint8_t *bp  = body + 18;
    const uint8_t *end = body + body_len;

    if (nwname > STM_9P_MAX_WALK)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EBADF);
    /* Same gates as h_walk (see the R93 rationale there). */
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);
    if (f->is_open)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);
    if (!f->ns_path || f->ns_path_len == 0 ||
        f->ns_path_len > STM_9P_NS_PATH_MAX)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);

    struct walk_cursor cur;
    cur.ds    = f->dataset_id;
    cur.ino   = f->ino;
    cur.gen   = f->cached_gen;
    cur.cvers = f->cached_cvers;
    cur.qt    = f->qid_type;
    memcpy(cur.path, f->ns_path, f->ns_path_len);
    cur.path[f->ns_path_len] = '\0';
    cur.path_len = f->ns_path_len;
    const struct conn_root root_v = {
        f->conn_root_dataset, f->conn_root_ino, f->conn_root_gen
    };
    const struct conn_root *croot = &root_v;

    uint8_t  qids[STM_9P_MAX_WALK * STM_9P_QID_SIZE];
    struct stm_inode_value ivs[STM_9P_MAX_WALK];
    uint16_t nwqid = 0;

    /* Bindings > 0: the FULL-LOCK FALLBACK (h_walk parity). */
    if (s->num_bindings > 0) {
        stm_status vrc = verify_fid_fresh(s, f, NULL);
        if (vrc != STM_OK)
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);
        stm_status wrc = walk_components(s, /*consult_bindings=*/true,
                                            croot,
                                            bp, end, nwname,
                                            &cur, qids, &nwqid, ivs);
        if (wrc != STM_OK)
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                 walk_ecode(wrc));
        return walkgetattr_finish_locked(s, f, fid, newfid, request_mask,
                                           nwname, qids, nwqid, ivs, &cur,
                                           croot,
                                           tag, resp, resp_cap, resp_len);
    }

    /* 0 bindings: the 3-PHASE FAST PATH (h_walk parity). */
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TWALKGETATTR, tag);

    uint32_t ecode = 0;
    stm_status vrc = verify_fresh_snapshot(s->fs, cur.ds, cur.ino,
                                              cur.gen, NULL);
    if (vrc != STM_OK) {
        ecode = status_to_errno(vrc);
    } else {
        stm_status wrc = walk_components(s, /*consult_bindings=*/false,
                                            croot,
                                            bp, end, nwname,
                                            &cur, qids, &nwqid, ivs);
        if (wrc != STM_OK)
            ecode = walk_ecode(wrc);
    }

    must_lock(&s->lock);
    stm_status ret;
    if (ecode)
        ret = reply_rlerror(resp, resp_cap, resp_len, tag, ecode);
    else
        ret = walkgetattr_finish_locked(s, f, fid, newfid, request_mask,
                                          nwname, qids, nwqid, ivs, &cur,
                                          croot,
                                          tag, resp, resp_cap, resp_len);
    fid_unpin_locked(s, f);
    return ret;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_getattr — Tgetattr / Rgetattr.                                       */
/* Tgetattr:  fid[4] request_mask[8]                                       */
/* Rgetattr:  valid[8] qid[13] mode[4] uid[4] gid[4] nlink[8]              */
/*            rdev[8] size[8] blksize[8] blocks[8]                         */
/*            atime_sec[8] atime_nsec[8] mtime_sec[8] mtime_nsec[8]        */
/*            ctime_sec[8] ctime_nsec[8] btime_sec[8] btime_nsec[8]        */
/*            gen[8] data_version[8]                                       */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_getattr(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 12)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid          = p9l_g32(body);
    uint64_t request_mask = p9l_g64(body + 4);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EBADF);
    /* Tgetattr semantically targets a filesystem inode, not aux state
     * (R93 P1-1). AUX_XATTR fids hold xattr-buffer state; rejecting
     * here prevents the confused-deputy class. */
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, EINVAL);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TGETATTR, tag);

    /* (b) unlocked. */
    struct stm_inode_value iv;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, &iv);

    /* (c) no fid mutation; unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    /* The actual returned `valid` mask is the intersection of what the
     * client requested with what we can fill. We can fill all of
     * STM_9P_GETATTR_BASIC + BTIME + GEN + DATA_VERSION. RDEV returns
     * zero (no device numbers); data_version carries si_cvers. The body
     * itself packs through pack_getattr_body (shared with Twalkgetattr;
     * iv.si_gen == gen here — verify_fresh_snapshot proved it). */
    uint64_t valid = request_mask & STM_9P_GETATTR_ALL;
    uint64_t qpath = 0;
    rc = qid_path(s, ds, ino, &qpath);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
    uint8_t  qid13[STM_9P_QID_SIZE];
    p9l_pqid(qid13, qid_type_from_mode(stm_load_le32(iv.si_mode)),
              qid_version(&iv), qpath);

    uint32_t need = STM_9P_HDR_SIZE + STM_9P_GETATTR_BODY_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RGETATTR;
    p9l_p16(wp, tag); wp += 2;
    wp = pack_getattr_body(wp, valid, qid13, &iv);
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* The iounit advertised in Rlopen — every Tread / Twrite payload
 * must fit in `msize - HDR(7) - 4` bytes (the 4-byte count prefix
 * before the data). The client uses iounit to size its requests. */
static inline uint32_t iounit_for_msize(uint32_t msize)
{
    return msize - STM_9P_HDR_SIZE - 4u;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_lopen — Tlopen / Rlopen.                                              */
/* Tlopen:  fid[4] flags[4]                                                */
/* Rlopen:  qid[13] iounit[4]                                              */
/*                                                                         */
/* Validates the fid is bound + not already open, verifies freshness       */
/* (fid.tla::IOReject gate), enforces type-vs-flag invariants, applies     */
/* O_TRUNC if requested, and stamps open state.                            */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_lopen(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    if (body_len < 8)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid   = p9l_g32(body);
    uint32_t flags = p9l_g32(body + 4);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    /* Tlopen on AUX_XATTR has no defined semantics (.L spec).
     * R93 P1-1: refuse the confused-deputy class. */
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (f->is_open)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);

    /* (a) snapshot + pin (CF-2b). The qid is made first, so no reply
     * after the open can fail on it. */
    uint64_t ds     = f->dataset_id;
    uint64_t ino    = f->ino;
    uint64_t gen    = f->cached_gen;
    uint64_t iounit = iounit_for_msize(s->msize);
    uint64_t qpath  = 0;
    stm_status qrc  = qid_path(s, ds, ino, &qpath);
    if (qrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, qrc);
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TLOPEN, tag);

    /* (b) unlocked: verify + type/flag gates + optional O_TRUNC. */
    uint32_t ecode     = 0;         /* != 0 -> Rlerror(ecode) */
    uint32_t reply_cvers = 0;       /* si_cvers -> qid.version (fresh below) */
    uint32_t mode      = 0;

    struct stm_inode_value iv;
    stm_status rc = open_fresh_snapshot(s->fs, ds, ino, gen, &iv);
    bool counted = rc == STM_OK;        /* an open no fid holds yet */
    if (rc != STM_OK) {
        ecode = status_to_errno(rc);
        goto phase_c;
    }
    reply_cvers = qid_version(&iv);

    mode = stm_load_le32(iv.si_mode);
    bool is_dir = ((mode & 0170000u) == 0040000u);

    /* O_DIRECTORY on a non-directory: ENOTDIR.
     * Non-O_DIRECTORY open of a dir is allowed (Linux v9fs uses
     * Tlopen on directories before Treaddir). */
    if ((flags & STM_9P_O_DIRECTORY) && !is_dir) {
        ecode = STM_9P_ECODE_ENOTDIR;
        goto phase_c;
    }

    /* Directories: only O_RDONLY makes sense (the Linux kernel uses
     * O_RDONLY | O_DIRECTORY when opening a dir for Treaddir). Other
     * access modes return EISDIR. */
    uint32_t accmode = flags & STM_9P_O_ACCMODE;
    if (is_dir && accmode != STM_9P_O_RDONLY) {
        ecode = STM_9P_ECODE_EISDIR;
        goto phase_c;
    }

    /* A file that no write can reach is not opened for one: the client
     * learns it here, before it has bytes to lose. */
    if (accmode != STM_9P_O_RDONLY && (mode & 0170000u) == 0100000u &&
        stm_fs_never_writable(s->fs, ino)) {
        ecode = STM_9P_ECODE_EROFS;
        goto phase_c;
    }

    /* O_TRUNC on a regular file: truncate to 0. Refused on dirs +
     * symlinks. POSIX-correct error mapping (R128 P1-1 — user-reported
     * 2026-05-08 status=-22 confusion when copying a host file to a
     * stratum path that already exists as a directory): O_TRUNC on a
     * directory must surface as EISDIR (not EINVAL), so callers can
     * distinguish "wrong type at destination" from "malformed flags".
     * O_TRUNC on a symlink stays EINVAL (Linux POSIX behavior; we
     * never follow symlinks at the 9P server boundary). RO opens
     * with O_TRUNC are EACCES per Linux. */
    if (flags & STM_9P_O_TRUNC) {
        if (is_dir) {
            ecode = STM_9P_ECODE_EISDIR;
            goto phase_c;
        }
        if ((mode & 0170000u) == 0120000u) {
            ecode = STM_9P_ECODE_EINVAL;
            goto phase_c;
        }
        if (accmode == STM_9P_O_RDONLY) {
            ecode = STM_9P_ECODE_EACCES;
            goto phase_c;
        }
        rc = stm_fs_truncate_if_gen(s->fs, ds, ino, gen, /*new_size=*/0);
        if (rc != STM_OK) {
            ecode = status_to_errno(rc);
            goto phase_c;
        }
        /* Refresh cvers after the truncate: it bumped si_cvers, so the
         * pre-truncate reply_cvers is stale. If the re-stat fails (the
         * file is gone, or another took its number) we cannot build a
         * coherent Rlopen (its qid.version would lie about content), so
         * fail the open; the truncate stands and the client's retry
         * re-stats fresh (L1a-2 F2). */
        struct stm_inode_value post;
        rc = restat_fresh(s->fs, ds, ino, gen, &post);
        if (rc != STM_OK) {
            ecode = status_to_errno(rc);
            goto phase_c;
        }
        reply_cvers = qid_version(&post);
    }

phase_c:
    /* (c) under s->lock: stamp open state, identity-guarded — a
     * concurrent (protocol-violating) same-fid op may have rebound,
     * repurposed or opened the fid during (b); stamping then would graft
     * open state onto the NEW binding, or a second open onto one fid.
     * Skipping realizes the "our op serialized first, the mutator
     * superseded it" order. The open then ends here, as a refused one's
     * does. */
    if (ecode != 0 && counted) {
        stm_fs_open_unref(s->fs, ds, ino);
        counted = false;
    }
    must_lock(&s->lock);
    if (ecode == 0 && f->kind == P9_FID_NODE && !f->is_open &&
        f->dataset_id == ds && f->ino == ino && f->cached_gen == gen) {
        counted = false;                /* the fid's */
        f->cached_cvers = reply_cvers;  /* fresh content-version (L1/Larder) */
        f->is_open     = true;
        f->open_flags  = flags;
        f->open_iounit = iounit;
        /* werr_mu is a leaf; with the gen given no inode lock is taken. */
        f->werr_since  = stm_fs_write_error_sample(s->fs, ds, ino,
                                                   f->cached_gen);
    }
    if (counted) stm_fs_open_unref(s->fs, ds, ino);
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE + STM_9P_QID_SIZE + 4u;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RLOPEN;
    p9l_p16(wp, tag); wp += 2;
    p9l_pqid(wp, qid_type_from_mode(mode), reply_cvers, qpath);
    wp += STM_9P_QID_SIZE;
    p9l_p32(wp, (uint32_t)iounit); wp += 4;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_read — Tread / Rread.                                                 */
/* Tread:  fid[4] offset[8] count[4]                                       */
/* Rread:  count[4] data[count]                                            */
/*                                                                         */
/* Files only — dirs use Treaddir in 9P2000.L. Read-mode gate enforced     */
/* (open with O_WRONLY refuses).                                           */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_read(stm_9p_server *s,
                           const uint8_t *body, uint32_t body_len,
                           uint16_t tag,
                           uint8_t *resp, uint32_t resp_cap,
                           uint32_t *resp_len)
{
    if (body_len < 4 + 8 + 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint64_t offset = p9l_g64(body + 4);
    uint32_t count  = p9l_g32(body + 12);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);

    /* AUX_XATTR (read flavor): stream from the cached buffer. The
     * write flavor (is_xattr_create=true) refuses reads — Tread on
     * a Txattrcreate fid is undefined per .L spec. */
    if (f->kind == P9_FID_AUX_XATTR) {
        if (f->is_xattr_create)
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_EINVAL);
        /* The value was read at Txattrwalk; its dataset may have locked
         * since (its user logged out). */
        if (stm_fs_dataset_locked(s->fs, f->dataset_id))
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_EACCES);
        uint32_t max_payload = iounit_for_msize(s->msize);
        if (count > max_payload) count = max_payload;
        if (resp_cap < STM_9P_HDR_SIZE + 4u + count) {
            *resp_len = 0;
            return STM_EINVAL;
        }
        uint8_t *wp = resp + 4;
        *wp++ = STM_9P_RREAD;
        p9l_p16(wp, tag); wp += 2;
        uint8_t *count_field = wp;
        wp += 4;
        uint32_t emit = 0;
        if (offset < f->xattr_buf_len) {
            uint64_t avail = f->xattr_buf_len - offset;
            emit = (avail < count) ? (uint32_t)avail : count;
            memcpy(wp, f->xattr_buf + offset, emit);
        }
        p9l_p32(count_field, emit);
        wp += emit;
        resp_finish(resp, resp_len, wp);
        return STM_OK;
    }

    if (!f->is_open)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (f->qid_type & STM_9P_QTDIR)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EISDIR);
    /* Read access gated against open mode — O_WRONLY explicitly
     * excludes read; O_RDONLY and O_RDWR allow it. */
    uint32_t accmode = f->open_flags & STM_9P_O_ACCMODE;
    if (accmode == STM_9P_O_WRONLY)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EACCES);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    uint32_t max_payload = iounit_for_msize(s->msize);
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TREAD, tag);

    /* (b) unlocked: verify the fid identity is still fresh before
     * forwarding to stm_fs_read — the file may have been unlinked +
     * reused since open. fid.tla IOReject gate. */
    uint32_t ecode = 0;
    stm_status fatal = STM_OK;
    uint8_t *wp = NULL;

    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, NULL);
    if (rc != STM_OK) {
        ecode = status_to_errno(rc);
        goto phase_c;
    }

    if (count > max_payload) count = max_payload;
    if (resp_cap < STM_9P_HDR_SIZE + 4u + count) {
        *resp_len = 0;
        fatal = STM_EINVAL;
        goto phase_c;
    }

    wp = resp + 4;
    *wp++ = STM_9P_RREAD;
    p9l_p16(wp, tag); wp += 2;
    uint8_t *count_field = wp;
    wp += 4;

    size_t got = 0;
    rc = stm_fs_read_if_gen(s->fs, ds, ino, gen, offset, wp, (size_t)count,
                            &got);
    if (rc != STM_OK) {
        /* The Rlerror covers a few bytes of what it had read so far, and
         * whoever wipes the frame goes by the answer's length. */
        stm_ct_memzero(wp, count);
        ecode = status_to_errno(rc);
        goto phase_c;
    }
    if (got > UINT32_MAX) got = UINT32_MAX;
    p9l_p32(count_field, (uint32_t)got);
    wp += got;
    resp_finish(resp, resp_len, wp);

phase_c:
    /* (c) no fid mutation; unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (fatal != STM_OK) return fatal;
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_write — Twrite / Rwrite.                                              */
/* Twrite:  fid[4] offset[8] count[4] data[count]                          */
/* Rwrite:  count[4]                                                        */
/*                                                                         */
/* Files only. Write-mode gate enforced. O_APPEND ignores the offset and   */
/* writes at the file's end, read under the write's own exclusive pin.     */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_write(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    if (body_len < 4 + 8 + 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint64_t offset = p9l_g64(body + 4);
    uint32_t count  = p9l_g32(body + 12);
    /* count must not exceed the body's remaining bytes — guards against
     * malformed wire input claiming more data than the message carries. */
    if ((size_t)(body_len - 16) < (size_t)count)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);

    /* AUX_XATTR (write flavor): append to the value buffer. Read
     * flavors refuse Twrite. */
    if (f->kind == P9_FID_AUX_XATTR) {
        if (!f->is_xattr_create)
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_EINVAL);
        if (offset != f->xattr_buf_len)
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_EINVAL);   /* must be append */
        if ((uint64_t)offset + count > f->xattr_expected_size)
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_EINVAL);   /* over announced */
        if (count > 0)
            memcpy(f->xattr_buf + offset, body + 16, count);
        f->xattr_buf_len += count;

        uint32_t need = STM_9P_HDR_SIZE + 4u;
        if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
        uint8_t *wp = resp + 4;
        *wp++ = STM_9P_RWRITE;
        p9l_p16(wp, tag); wp += 2;
        p9l_p32(wp, count); wp += 4;
        resp_finish(resp, resp_len, wp);
        return STM_OK;
    }

    if (!f->is_open)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (f->qid_type & STM_9P_QTDIR)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EISDIR);
    uint32_t accmode = f->open_flags & STM_9P_O_ACCMODE;
    if (accmode == STM_9P_O_RDONLY)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EACCES);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds         = f->dataset_id;
    uint64_t ino        = f->ino;
    uint64_t gen        = f->cached_gen;
    uint32_t open_flags = f->open_flags;
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TWRITE, tag);

    /* (b) unlocked: fid.tla IOReject gate. */
    uint32_t ecode = 0;
    size_t wrote = 0;
    struct stm_inode_value iv;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, &iv);
    if (rc != STM_OK) {
        ecode = status_to_errno(rc);
        goto phase_c;
    }

    if (open_flags & STM_9P_O_APPEND)
        rc = stm_fs_append_if_gen(s->fs, ds, ino, gen, body + 16,
                                  (size_t)count, &wrote);
    else
        rc = stm_fs_pwrite_if_gen(s->fs, ds, ino, gen, offset, body + 16,
                                  (size_t)count, &wrote);
    if (rc != STM_OK)
        ecode = size_status_to_errno(rc);

phase_c:
    /* (c) no fid mutation; unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE + 4u;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RWRITE;
    p9l_p16(wp, tag); wp += 2;
    /* Short when the pool filled part way; the client writes the rest. */
    p9l_p32(wp, (uint32_t)wrote); wp += 4;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_readdir — Treaddir / Rreaddir.                                        */
/* Treaddir:  fid[4] offset[8] count[4]                                    */
/* Rreaddir:  count[4] data[count]                                         */
/*   data is a sequence of entries:                                        */
/*     qid[13] offset[8] type[1] name[s]                                   */
/*   The offset field is an opaque cookie the client uses as the next      */
/*   Treaddir's offset. offset = 0 starts from the beginning.              */
/*                                                                         */
/* The cursor model maps to stm_fs_readdir's `*cursor` parameter. For      */
/* simplicity (and to keep iteration linear from offset=0), the cursor     */
/* used by stm_fs_readdir IS the offset value advertised on the wire.     */
/* The fs layer's `cursor` is monotonic, opaque, and stable per            */
/* dirent.tla's readdir cursor invariants — exactly matching what          */
/* 9P2000.L Treaddir wants.                                                */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_readdir(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 4 + 8 + 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint64_t offset = p9l_g64(body + 4);
    uint32_t count  = p9l_g32(body + 12);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    /* R93 P1-1 — AUX_XATTR fids are not navigation bindings. */
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!f->is_open)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(f->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    uint32_t max_payload = iounit_for_msize(s->msize);
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TREADDIR, tag);

    /* (b) unlocked. */
    uint32_t ecode = 0;
    stm_status fatal = STM_OK;

    stm_status vrc = verify_fresh_snapshot(s->fs, ds, ino, gen, NULL);
    if (vrc != STM_OK) {
        ecode = status_to_errno(vrc);
        goto phase_c;
    }

    if (count > max_payload) count = max_payload;
    if (resp_cap < STM_9P_HDR_SIZE + 4u + count) {
        *resp_len = 0;
        fatal = STM_EINVAL;
        goto phase_c;
    }

    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RREADDIR;
    p9l_p16(wp, tag); wp += 2;
    uint8_t *count_field = wp;
    wp += 4;
    uint8_t *data_start = wp;

    /* Batched fetch (CHASE C-3; generalizes the R92 P1-2 one-entry-
     * per-call loop). Pull up to H_READDIR_BATCH entries per
     * stm_fs_readdir call and pack until no room. Every entry carries
     * its own resume point (next_cursor == the *cursor out-value a
     * max_entries==1 call ending at that entry would have produced),
     * so the per-entry offset cookie and the resume semantics are
     * byte-identical to the one-at-a-time loop: an un-emitted fetched
     * tail is simply re-fetched by the client's next Treaddir from the
     * last emitted entry's cookie (the R92 rewind is subsumed — the
     * server never persists a cursor between wire ops anyway; each op
     * re-seeds from the wire offset). The batch amortizes the per-call
     * fs stack (EBR pin + parent-dir validation + engine
     * materialization + the whole-dir dirent scan + sort + heap
     * alloc), which the C-3 instrument measured at ~100us/call =
     * 99.75% of h_readdir time at max_entries==1 — 1835us/op on the
     * go-build source-dir sweep. Each on-wire entry is 13 (qid) + 8
     * (offset) + 1 (type) + 2 (name_len) + name_len. */
    enum { H_READDIR_BATCH = 32 };
    stm_fs_dirent_entry batch[H_READDIR_BATCH];

    /* Parent ino for ".." synthesis. For the dataset root the
     * convention is parent_ino = dir_ino (POSIX "/.." → "/"). The fid
     * table doesn't track parent walk-history; conservative choice is
     * parent = dir's ino (matches root semantics; for non-root dirs
     * the synthesized ".." cookie may be incorrect — clients that
     * rely on Twalk for parent traversal won't notice. Future
     * improvement: track each fid's lineage). */
    uint64_t parent_ino = ino;

    uint64_t cursor = offset;

    bool room = true;
    while (room) {
        size_t got = 0;
        stm_status rc = stm_fs_readdir_if_gen(s->fs, ds, ino, gen,
                                              parent_ino,
                                          /*flags=*/0,
                                          &cursor,
                                          batch, H_READDIR_BATCH, &got);
        if (rc != STM_OK) {
            /* An entry with no qid (STM_EOVERFLOW) is an error AT that
             * entry: a page already holding entries ends before it, and
             * the client's next Treaddir, which starts there, gets it. */
            if (rc == STM_EOVERFLOW && wp > data_start) break;
            ecode = status_to_errno(rc);
            goto phase_c;
        }
        if (got == 0) break;        /* exhausted */

        for (size_t k = 0; k < got; k++) {
            uint32_t entry_size = STM_9P_QID_SIZE + 8u + 1u + 2u
                                  + batch[k].name_len;
            if ((uint32_t)(wp - data_start) + entry_size > count) {
                /* No room. The un-emitted tail of the batch is simply
                 * discarded: the client's next Treaddir resumes from
                 * the LAST emitted entry's offset cookie (= that
                 * entry's next_cursor), re-fetching this entry first —
                 * the R92 P1-2 no-silent-drop property carried by the
                 * per-entry resume points instead of a cursor rewind
                 * (`cursor` is dead after this loop; each wire op
                 * re-seeds from the wire offset). */
                room = false;
                break;
            }
            /* qid: type from STM_DT_ → STM_9P_QT_. NOTE: this is the ONE
             * qid emitter that keeps si_gen (child_gen) rather than
             * si_cvers. The dirent record stores child_gen as a LINK-TIME
             * si_gen snapshot (dirent.h:138); stm_fs_readdir does NOT read
             * the child inode, so there is no cheap fresh content-version
             * available here.
             *
             * L1a-2 audit F1 -- ground-truth-corrected disposition (L1b):
             * this seam is closed on the GUEST side, not here. The Larder
             * never populates its cache from a readdir qid (LARDER-DESIGN
             * §3.2/§11 + specs/fs_cache.tla "MODELING ASSUMPTIONS"): it
             * caches only from getattr/walk_attrs qids (which carry a true
             * si_cvers), so a readdir version can never read backwards
             * against a getattr si_cvers for the same inode. No server
             * change is needed at v1.0 (v9fs uses the readdir qid only for
             * qid.path + d_type).
             *
             * The two server-side "fixes" the audit floated both FAIL on
             * ground truth: carrying si_cvers in the dirent record is an
             * on-disk format break AND a stale snapshot (it never tracks
             * the child's later content writes); a per-child stat here is
             * a perf regression on the go-build readdir path (readdir is
             * 30%+ of the op mix). The correct v1.x readdir-listing cache
             * needs a per-child content-version REVALIDATION (a batched
             * getattr/POUNCE over the listing at open), designed with that
             * cache -- not a dirent snapshot. */
            uint8_t qt = STM_9P_QTFILE;
            if (batch[k].child_type == STM_DT_DIR)      qt = STM_9P_QTDIR;
            else if (batch[k].child_type == STM_DT_LNK) qt = STM_9P_QTSYMLINK;
            uint64_t qpath = STM_9P_QID_WHITEOUT;
            stm_status qrc = STM_OK;
            if (batch[k].child_type != STM_DT_WHITEOUT)
                qrc = qid_path(s, ds, batch[k].child_ino, &qpath);
            if (qrc != STM_OK) {
                if (qrc == STM_EOVERFLOW && wp > data_start) {
                    room = false;
                    break;
                }
                ecode = status_to_errno(qrc);
                goto phase_c;
            }
            p9l_pqid(wp, qt, (uint32_t)batch[k].child_gen, qpath);
            wp += STM_9P_QID_SIZE;
            /* offset cookie — this entry's resume point is the next
             * Treaddir's starting point. */
            p9l_p64(wp, batch[k].next_cursor); wp += 8;
            /* type */
            *wp++ = batch[k].child_type;
            /* name */
            p9l_pstr(&wp, (const char *)batch[k].name, batch[k].name_len);
        }
        if (room && got < H_READDIR_BATCH)
            break;                  /* short batch = exhausted (skip the
                                     * confirming 0-entry call; the
                                     * client's next Treaddir confirms
                                     * EOF at the wire level) */
    }

    p9l_p32(count_field, (uint32_t)(wp - data_start));
    resp_finish(resp, resp_len, wp);

phase_c:
    /* (c) no fid mutation; unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (fatal != STM_OK) return fatal;
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);
    return STM_OK;
}

/* Validate a 9P-string name (1..STM_9P_NAME_MAX bytes, no '/' or '\0'). */
static stm_status validate_name(const uint8_t *name, uint16_t name_len)
{
    if (name_len == 0 || name_len > STM_9P_NAME_MAX) return STM_EINVAL;
    for (uint16_t i = 0; i < name_len; i++) {
        if (name[i] == 0 || name[i] == '/') return STM_EINVAL;
    }
    return STM_OK;
}

/* The group of what a request creates: the one it names (9P2000.L), or the server's own. */
static uint32_t group_of_new(const stm_9p_server *s, uint32_t asked)
{
    return s->group_fixed ? (uint32_t)s->auth_gid : asked;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_lcreate — Tlcreate / Rlcreate.                                        */
/* Tlcreate:  fid[4] name[s] flags[4] mode[4] gid[4]                       */
/* Rlcreate:  qid[13] iounit[4]                                            */
/*                                                                         */
/* Per .L spec: fid initially refers to the parent directory; after        */
/* the call it refers to the newly-created file with the requested        */
/* open flags. Clients typically Twalk-clone the dir fid first.            */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_lcreate(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid = p9l_g32(body);
    const uint8_t *bp = body + 4;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    if (end - bp < 12)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t flags = p9l_g32(bp); bp += 4;
    uint32_t mode  = p9l_g32(bp); bp += 4;
    uint32_t gid   = p9l_g32(bp); bp += 4;

    stm_status nv = validate_name((const uint8_t *)name, nlen);
    if (nv != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, nv);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    /* R93 P1-1 fix — refuse the AUX_XATTR-confused-deputy class.
     * Without this, an AUX_XATTR-repurposed fid (whose qid_type stays
     * QTDIR from its source) would pass the QTDIR check and let the
     * client create a file under the dir while the fid still carries
     * an attacker-loaded xattr-buffer that Tclunk would commit. */
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (f->is_open)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(f->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);

    /* (a) snapshot + pin (CF-2b). The parent's ns_path is a fid-owned
     * heap pointer — copy it to the stack HERE; (b) must not touch it. */
    uint64_t ds         = f->dataset_id;
    uint64_t parent_ino = f->ino;
    uint64_t gen        = f->cached_gen;
    uint64_t iounit     = iounit_for_msize(s->msize);
    uint64_t qbase      = 0;
    stm_status qrc      = qid_base(s, ds, &qbase);
    if (qrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, qrc);
    char   parent_ns[STM_9P_NS_PATH_MAX + 1u];
    size_t parent_ns_len = 0;
    bool   have_ns = false;
    if (f->ns_path && f->ns_path_len <= STM_9P_NS_PATH_MAX) {
        memcpy(parent_ns, f->ns_path, f->ns_path_len);
        parent_ns[f->ns_path_len] = '\0';
        parent_ns_len = f->ns_path_len;
        have_ns = true;
    }
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TLCREATE, tag);

    /* (b) unlocked. */
    uint32_t ecode      = 0;
    uint64_t new_ino    = 0;
    uint64_t new_gen    = 0;
    uint32_t new_cvers  = 0;
    uint8_t  new_qt     = 0;
    char    *new_ns     = NULL;
    size_t   new_ns_len = 0;
    bool     counted    = false;        /* an open no fid holds yet */

    stm_status rc = verify_fresh_snapshot(s->fs, ds, parent_ino, gen, NULL);
    if (rc != STM_OK) {
        ecode = status_to_errno(rc);
        goto phase_c;
    }

    struct stm_inode_value iv;
    rc = stm_fs_create_open_if_gen(s->fs, ds, parent_ino, gen,
                                   (const uint8_t *)name, (uint8_t)nlen,
                                   mode & 07777u,
                                   s->auth_uid, group_of_new(s, gid), &new_ino, &iv);
    if (rc != STM_OK) {
        ecode = status_to_errno(rc);
        goto phase_c;
    }
    counted   = true;
    new_gen   = stm_load_le64(iv.si_gen);
    new_cvers = qid_version(&iv);
    new_qt    = qid_type_from_mode(stm_load_le32(iv.si_mode));

    /* Compose the new logical ns_path for the repurposed fid (parent's
     * ns_path + "/" + name, canonicalized) BEFORE mutating fid state.
     * The new file is already on disk (stm_fs_create_file succeeded);
     * we MUST repurpose the fid even if ns_path resolution fails (per
     * .L semantics, Tlcreate atomically transforms the dir fid into
     * the open file fid). On ns_join / alloc failure we leave the fid
     * with its parent ns_path; this is a benign glitch since the fid
     * is now is_open=true and accepts only Tread/Twrite/Tclunk —
     * none of which reference ns_path. */
    if (have_ns) {
        char   tmp[STM_9P_NS_PATH_MAX + 1u];
        size_t tmp_len = 0;
        if (ns_join(parent_ns, parent_ns_len, name, nlen,
                     tmp, sizeof tmp, &tmp_len) == STM_OK) {
            new_ns = malloc(tmp_len + 1u);
            if (new_ns) {
                memcpy(new_ns, tmp, tmp_len);
                new_ns[tmp_len] = '\0';
                new_ns_len = tmp_len;
            }
        }
    }

phase_c:
    /* (c) under s->lock: repurpose the fid — identity-guarded (a
     * concurrent same-fid op rebinding / kind-flipping the fid during
     * (b) supersedes us; grafting open-file state onto ITS binding —
     * or clobbering an AUX repurpose, leaking xattr state — would be
     * unsound). On a skipped repurpose the created file exists with
     * no fid pointing at it, exactly the "create serialized first,
     * mutator second" order; the Rlcreate still reports the create. */
    must_lock(&s->lock);
    if (ecode == 0 && f->kind == P9_FID_NODE && !f->is_open &&
        f->dataset_id == ds && f->ino == parent_ino) {
        counted = false;                /* the fid's */
        f->ino          = new_ino;
        f->cached_gen   = new_gen;
        f->cached_cvers = new_cvers;
        f->qid_type     = new_qt;
        f->is_open      = true;
        f->open_flags   = flags;
        f->open_iounit  = iounit;
        f->werr_since   = stm_fs_write_error_sample(s->fs, ds, new_ino,
                                                    new_gen);
        if (new_ns) {
            free(f->ns_path);
            f->ns_path     = new_ns;
            f->ns_path_len = new_ns_len;
            new_ns = NULL;              /* ownership transferred */
        }
    }
    if (counted) stm_fs_open_unref(s->fs, ds, new_ino);
    fid_unpin_locked(s, f);
    free(new_ns);                       /* NULL unless repurpose skipped */
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);
    /* A new file is live and issued no higher than STM_INODE_INO_MAX;
     * a wider one would name another dataset's file. */
    if (new_ino > STM_INODE_INO_MAX) abort();
    uint64_t qpath = qbase | new_ino;

    uint32_t need = STM_9P_HDR_SIZE + STM_9P_QID_SIZE + 4u;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RLCREATE;
    p9l_p16(wp, tag); wp += 2;
    p9l_pqid(wp, new_qt, new_cvers, qpath);
    wp += STM_9P_QID_SIZE;
    p9l_p32(wp, (uint32_t)iounit); wp += 4;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_mkdir — Tmkdir / Rmkdir.                                              */
/* Tmkdir:  dfid[4] name[s] mode[4] gid[4]                                 */
/* Rmkdir:  qid[13]                                                         */
/*                                                                         */
/* dfid stays bound to the parent (NOT rebound, unlike Tlcreate).          */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_mkdir(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    if (body_len < 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t dfid = p9l_g32(body);
    const uint8_t *bp = body + 4;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    if (end - bp < 8)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t mode = p9l_g32(bp); bp += 4;
    uint32_t gid  = p9l_g32(bp); bp += 4;

    stm_status nv = validate_name((const uint8_t *)name, nlen);
    if (nv != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, nv);

    p9_fid *f = fid_get(s, dfid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(f->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    uint64_t qbase = 0;
    stm_status qrc = qid_base(s, ds, &qbase);
    if (qrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, qrc);
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TMKDIR, tag);

    /* (b) unlocked. */
    uint32_t ecode     = 0;
    uint64_t new_ino   = 0;
    uint32_t new_cvers = 0;         /* si_cvers -> qid.version */

    struct stm_inode_value iv;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, NULL);
    if (rc == STM_OK)
        rc = stm_fs_mkdir_if_gen(s->fs, ds, ino, gen,
                                 (const uint8_t *)name, (uint8_t)nlen,
                                 mode & 07777u,
                                 s->auth_uid, group_of_new(s, gid), &new_ino, &iv);
    if (rc == STM_OK)
        new_cvers = qid_version(&iv);
    if (rc != STM_OK) ecode = status_to_errno(rc);

    /* (c) no fid mutation (dfid stays bound to the parent); unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);
    /* A new file is live and issued no higher than STM_INODE_INO_MAX;
     * a wider one would name another dataset's file. */
    if (new_ino > STM_INODE_INO_MAX) abort();
    uint64_t qpath = qbase | new_ino;

    uint32_t need = STM_9P_HDR_SIZE + STM_9P_QID_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RMKDIR;
    p9l_p16(wp, tag); wp += 2;
    p9l_pqid(wp, STM_9P_QTDIR, new_cvers, qpath);
    wp += STM_9P_QID_SIZE;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_link — Tlink / Rlink (P9-LIB-1d-link).                                */
/* Tlink:   dfid[4] fid[4] name[s]                                         */
/* Rlink:   (header only)                                                  */
/*                                                                         */
/* dfid is the destination directory; fid is the SOURCE inode (must be a  */
/* non-directory, non-aux NODE fid). Cross-dataset link → STM_EXDEV.      */
/* Both fids must be live + verify_fid_fresh-clean. Routes to             */
/* stm_fs_link_by_ino which mirrors stm_fs_link's invariant maintenance   */
/* (R74 P3-2 STM_EPERM-on-dir, R81 P3-1 ctime-stamp-after-success,        */
/* R74 P3-3 lock-posture rollback infallibility).                         */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_link(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    if (body_len < 4 + 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t dfid_n = p9l_g32(body);
    uint32_t fid_n  = p9l_g32(body + 4);
    const uint8_t *bp = body + 8;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    stm_status nv = validate_name((const uint8_t *)name, nlen);
    if (nv != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, nv);

    p9_fid *df = fid_get(s, dfid_n);
    if (!df)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (df->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(df->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);

    p9_fid *sf = fid_get(s, fid_n);
    if (!sf)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (sf->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);

    /* Cross-dataset link is forbidden — Linux link(2) → EXDEV. */
    if (sf->dataset_id != df->dataset_id)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EXDEV);

    /* (a) snapshot + pin BOTH fids (CF-2b). One lock acquisition pins
     * both, so there is no ordering hazard; dfid == fid pins the same
     * slot twice (balanced by the double unpin). */
    uint64_t ds     = sf->dataset_id;
    uint64_t s_ino  = sf->ino;
    uint64_t s_gen  = sf->cached_gen;
    uint64_t d_ino  = df->ino;
    uint64_t d_gen  = df->cached_gen;
    fid_pin_locked(sf);
    fid_pin_locked(df);
    phase_b_enter(s, STM_9P_TLINK, tag);

    /* (b) unlocked. */
    uint32_t ecode = 0;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, s_ino, s_gen, NULL);
    if (rc == STM_OK)
        rc = verify_fresh_snapshot(s->fs, ds, d_ino, d_gen, NULL);
    if (rc == STM_OK)
        rc = stm_fs_link_by_ino_if_gen(s->fs, ds, s_ino, s_gen, d_ino, d_gen,
                                       (const uint8_t *)name, (uint8_t)nlen);
    if (rc != STM_OK) ecode = status_to_errno(rc);

    /* (c) no fid mutation; unpin both. */
    must_lock(&s->lock);
    fid_unpin_locked(s, sf);
    fid_unpin_locked(s, df);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RLINK;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_symlink — Tsymlink / Rsymlink.                                        */
/* Tsymlink:  dfid[4] name[s] symtgt[s] gid[4]                             */
/* Rsymlink:  qid[13]                                                       */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_symlink(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 4 + 2 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t dfid = p9l_g32(body);
    const uint8_t *bp = body + 4;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint16_t tlen;
    const char *symtgt = p9l_gstr(&bp, end, &tlen);
    if (!symtgt)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    if (end - bp < 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t gid = p9l_g32(bp); bp += 4;

    stm_status nv = validate_name((const uint8_t *)name, nlen);
    if (nv != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, nv);

    p9_fid *f = fid_get(s, dfid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(f->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    uint64_t qbase = 0;
    stm_status qrc = qid_base(s, ds, &qbase);
    if (qrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, qrc);
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TSYMLINK, tag);

    /* (b) unlocked. */
    uint32_t ecode     = 0;
    uint64_t new_ino   = 0;
    uint32_t new_cvers = 0;         /* si_cvers -> qid.version */

    struct stm_inode_value iv;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, NULL);
    if (rc == STM_OK)
        rc = stm_fs_symlink_if_gen(s->fs, ds, ino, gen,
                                   (const uint8_t *)name, (uint8_t)nlen,
                                   (const uint8_t *)symtgt, tlen,
                                   s->auth_uid, group_of_new(s, gid), &new_ino, &iv);
    if (rc == STM_OK)
        new_cvers = qid_version(&iv);
    if (rc != STM_OK) ecode = status_to_errno(rc);

    /* (c) no fid mutation; unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);
    /* A new file is live and issued no higher than STM_INODE_INO_MAX;
     * a wider one would name another dataset's file. */
    if (new_ino > STM_INODE_INO_MAX) abort();
    uint64_t qpath = qbase | new_ino;

    uint32_t need = STM_9P_HDR_SIZE + STM_9P_QID_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RSYMLINK;
    p9l_p16(wp, tag); wp += 2;
    p9l_pqid(wp, STM_9P_QTSYMLINK, new_cvers, qpath);
    wp += STM_9P_QID_SIZE;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_readlink — Treadlink / Rreadlink.                                     */
/* Treadlink:  fid[4]                                                       */
/* Rreadlink:  target[s]                                                    */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_readlink(stm_9p_server *s,
                               const uint8_t *body, uint32_t body_len,
                               uint16_t tag,
                               uint8_t *resp, uint32_t resp_cap,
                               uint32_t *resp_len)
{
    if (body_len < 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid = p9l_g32(body);
    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(f->qid_type & STM_9P_QTSYMLINK))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TREADLINK, tag);

    /* (b) unlocked. */
    uint32_t ecode = 0;
    uint8_t buf[STM_9P_NAME_MAX + 1];
    size_t got = 0;

    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, NULL);
    if (rc == STM_OK)
        rc = stm_fs_readlink_if_gen(s->fs, ds, ino, gen, buf, sizeof buf,
                                    &got);
    if (rc != STM_OK)
        ecode = status_to_errno(rc);
    else if (got > UINT16_MAX)
        ecode = STM_9P_ECODE_EOVERFLOW;

    /* (c) no fid mutation; unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE + 2u + (uint32_t)got;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RREADLINK;
    p9l_p16(wp, tag); wp += 2;
    p9l_pstr(&wp, (const char *)buf, (uint16_t)got);
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_unlinkat — Tunlinkat / Runlinkat.                                     */
/* Tunlinkat:  dirfd[4] name[s] flags[4]                                   */
/* Runlinkat:  (header only)                                               */
/*                                                                         */
/* AT_REMOVEDIR routes to stm_fs_rmdir; otherwise stm_fs_unlink.          */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_unlinkat(stm_9p_server *s,
                               const uint8_t *body, uint32_t body_len,
                               uint16_t tag,
                               uint8_t *resp, uint32_t resp_cap,
                               uint32_t *resp_len)
{
    if (body_len < 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t dirfd = p9l_g32(body);
    const uint8_t *bp = body + 4;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    if (end - bp < 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t flags = p9l_g32(bp);

    stm_status nv = validate_name((const uint8_t *)name, nlen);
    if (nv != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, nv);

    p9_fid *f = fid_get(s, dirfd);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(f->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TUNLINKAT, tag);

    /* (b) unlocked. */
    uint32_t ecode = 0;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, NULL);
    if (rc == STM_OK) {
        if (flags & STM_9P_AT_REMOVEDIR) {
            rc = stm_fs_rmdir_if_gen(s->fs, ds, ino, gen,
                                     (const uint8_t *)name, (uint8_t)nlen);
        } else {
            rc = stm_fs_unlink_if_gen(s->fs, ds, ino, gen,
                                      (const uint8_t *)name, (uint8_t)nlen);
        }
    }
    if (rc != STM_OK) ecode = status_to_errno(rc);

    /* (c) no fid mutation; unpin. */
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RUNLINKAT;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_renameat — Trenameat / Rrenameat.                                     */
/* Trenameat:  olddirfid[4] oldname[s] newdirfid[4] newname[s]             */
/* Rrenameat:  (header only)                                               */
/*                                                                         */
/* Both src + dst dirs must be bound + freshness-verified.                 */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_renameat(stm_9p_server *s,
                               const uint8_t *body, uint32_t body_len,
                               uint16_t tag,
                               uint8_t *resp, uint32_t resp_cap,
                               uint32_t *resp_len)
{
    if (body_len < 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t old_dirfid = p9l_g32(body);
    const uint8_t *bp = body + 4;
    const uint8_t *end = body + body_len;
    uint16_t old_nlen;
    const char *old_name = p9l_gstr(&bp, end, &old_nlen);
    if (!old_name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    if (end - bp < 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t new_dirfid = p9l_g32(bp); bp += 4;
    uint16_t new_nlen;
    const char *new_name = p9l_gstr(&bp, end, &new_nlen);
    if (!new_name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    stm_status nv1 = validate_name((const uint8_t *)old_name, old_nlen);
    if (nv1 != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, nv1);
    stm_status nv2 = validate_name((const uint8_t *)new_name, new_nlen);
    if (nv2 != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, nv2);

    p9_fid *of = fid_get(s, old_dirfid);
    if (!of)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (of->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(of->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);
    p9_fid *nf = fid_get(s, new_dirfid);
    if (!nf)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (nf->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (!(nf->qid_type & STM_9P_QTDIR))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOTDIR);
    /* Cross-dataset rename is not supported. */
    if (of->dataset_id != nf->dataset_id)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EXDEV);

    /* (a) snapshot + pin BOTH dir fids (CF-2b; same-slot double pin
     * when old_dirfid == new_dirfid is balanced by the double unpin). */
    uint64_t ds     = of->dataset_id;
    uint64_t o_ino  = of->ino;
    uint64_t o_gen  = of->cached_gen;
    uint64_t n_ino  = nf->ino;
    uint64_t n_gen  = nf->cached_gen;
    fid_pin_locked(of);
    fid_pin_locked(nf);
    phase_b_enter(s, STM_9P_TRENAMEAT, tag);

    /* (b) unlocked. */
    uint32_t ecode = 0;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, o_ino, o_gen, NULL);
    if (rc == STM_OK)
        rc = verify_fresh_snapshot(s->fs, ds, n_ino, n_gen, NULL);
    if (rc == STM_OK)
        rc = stm_fs_rename_if_gen(s->fs, ds, o_ino, o_gen,
                                  (const uint8_t *)old_name, (uint8_t)old_nlen,
                                  n_ino, n_gen,
                                  (const uint8_t *)new_name, (uint8_t)new_nlen,
                                  /*flags=*/0);
    if (rc != STM_OK) ecode = status_to_errno(rc);

    /* (c) no fid mutation; unpin both. */
    must_lock(&s->lock);
    fid_unpin_locked(s, of);
    fid_unpin_locked(s, nf);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RRENAMEAT;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_setattr — Tsetattr / Rsetattr.                                        */
/* Tsetattr:  fid[4] valid[4] mode[4] uid[4] gid[4] size[8]                */
/*            atime_sec[8] atime_nsec[8]                                   */
/*            mtime_sec[8] mtime_nsec[8]                                   */
/* Rsetattr:  (header only)                                                 */
/*                                                                         */
/* Routes per the valid mask: SIZE → stm_fs_truncate; MODE → stm_fs_chmod; */
/* UID/GID → stm_fs_chown; ATIME/MTIME → stm_fs_utimens. CTIME-set is      */
/* handled by stm_fs_chmod / utimens stamping ctime automatically.         */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_setattr(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 4 + 4 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + 8)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid        = p9l_g32(body);
    uint32_t valid      = p9l_g32(body + 4);
    uint32_t new_mode   = p9l_g32(body + 8);
    uint32_t new_uid    = p9l_g32(body + 12);
    uint32_t new_gid    = p9l_g32(body + 16);
    uint64_t new_size   = p9l_g64(body + 20);
    uint64_t at_sec     = p9l_g64(body + 28);
    uint64_t at_nsec    = p9l_g64(body + 36);
    uint64_t mt_sec     = p9l_g64(body + 44);
    uint64_t mt_nsec    = p9l_g64(body + 52);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    /* The request is judged whole before any arm mutates: a client time
     * whose wire nsec is out of range is refused here, not after the
     * truncate, chmod and chown arms below have run. The wire nsec is 64
     * bits, so this also keeps the narrowing below exact. */
    if (((valid & STM_9P_SETATTR_ATIME) && (valid & STM_9P_SETATTR_ATIME_SET) &&
         at_nsec >= 1000000000u) ||
        ((valid & STM_9P_SETATTR_MTIME) && (valid & STM_9P_SETATTR_MTIME_SET) &&
         mt_nsec >= 1000000000u))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);

    /* (a) snapshot + pin (CF-2b). */
    uint64_t ds  = f->dataset_id;
    uint64_t ino = f->ino;
    uint64_t gen = f->cached_gen;
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TSETATTR, tag);

    /* (b) unlocked. Snapshot current attrs for the chown(-1, ...)
     * "leave unchanged" semantics — Linux uses UINT32_MAX as the
     * sentinel; .L's valid mask is the cleaner mechanism but
     * stm_fs_chown takes the sentinel, so we plumb both. */
    uint32_t ecode = 0;
    bool     refresh_cvers = false;
    uint32_t fresh_cvers   = 0;

    struct stm_inode_value iv;
    stm_status vrc = verify_fresh_snapshot(s->fs, ds, ino, gen, &iv);
    if (vrc != STM_OK) {
        ecode = status_to_errno(vrc);
        goto phase_c;
    }

    /* SIZE — refused on dirs/symlinks (Linux POSIX). */
    if (valid & STM_9P_SETATTR_SIZE) {
        uint32_t curmode = stm_load_le32(iv.si_mode);
        if ((curmode & 0170000u) != 0100000u) {   /* not S_IFREG */
            ecode = STM_9P_ECODE_EINVAL;
            goto phase_c;
        }
        stm_status rc = stm_fs_truncate_if_gen(s->fs, ds, ino, gen,
                                               new_size);
        if (rc != STM_OK) {
            ecode = size_status_to_errno(rc);
            goto phase_c;
        }
        /* Refresh cached_cvers (the truncate bumped si_cvers) --
         * captured here, applied in (c) under s->lock -- only while the
         * inode is still the fid's own incarnation. */
        struct stm_inode_value post;
        if (restat_fresh(s->fs, ds, ino, gen, &post) == STM_OK) {
            refresh_cvers = true;
            fresh_cvers   = qid_version(&post);
        }
    }

    /* MODE. */
    if (valid & STM_9P_SETATTR_MODE) {
        stm_status rc = stm_fs_chmod_if_gen(s->fs, ds, ino, gen,
                                            new_mode & 07777u);
        if (rc != STM_OK) {
            ecode = status_to_errno(rc);
            goto phase_c;
        }
    }

    /* UID / GID. .L sends both fields always; the valid mask says
     * which to apply. Use UINT32_MAX as the "leave unchanged" sentinel
     * passed into stm_fs_chown (matches Linux chown(-1, ...)). */
    if ((valid & STM_9P_SETATTR_UID) || (valid & STM_9P_SETATTR_GID)) {
        uint32_t pass_uid = (valid & STM_9P_SETATTR_UID) ? new_uid : UINT32_MAX;
        uint32_t pass_gid = (valid & STM_9P_SETATTR_GID) ? new_gid : UINT32_MAX;
        stm_status rc = stm_fs_chown_if_gen(s->fs, ds, ino, gen,
                                            pass_uid, pass_gid);
        if (rc != STM_OK) {
            ecode = status_to_errno(rc);
            goto phase_c;
        }
    }

    /* ATIME / MTIME (9P2000.L, the Linux v9fs / QEMU virtfs reading): a
     * time in the mask takes the client's sec/nsec when its _SET bit is
     * set and the server's clock when it is clear; a time not in the
     * mask is OMIT, which stm_fs_utimens reads under the inode pin (the
     * snapshot above predates the truncate, chmod and chown arms and any
     * concurrent write, so writing it back would undo their stamps). A
     * _SET bit without its time is a modifier with nothing to modify. Each
     * _SET nsec was range-checked before the pin. */
    if ((valid & STM_9P_SETATTR_ATIME) || (valid & STM_9P_SETATTR_MTIME)) {
        uint64_t use_at_sec = 0, use_mt_sec = 0;
        uint32_t use_at_nsec = STM_UTIME_OMIT, use_mt_nsec = STM_UTIME_OMIT;
        if (valid & STM_9P_SETATTR_ATIME) {
            use_at_nsec = STM_UTIME_NOW;
            if (valid & STM_9P_SETATTR_ATIME_SET) {
                use_at_sec  = at_sec;
                use_at_nsec = (uint32_t)at_nsec;
            }
        }
        if (valid & STM_9P_SETATTR_MTIME) {
            use_mt_nsec = STM_UTIME_NOW;
            if (valid & STM_9P_SETATTR_MTIME_SET) {
                use_mt_sec  = mt_sec;
                use_mt_nsec = (uint32_t)mt_nsec;
            }
        }
        /* ctime is stamped by stm_fs_utimens; its ctime arguments are
         * ignored. */
        stm_status rc = stm_fs_utimens_if_gen(s->fs, ds, ino, gen,
                                          use_at_sec, use_at_nsec,
                                          use_mt_sec, use_mt_nsec,
                                          /*ctime_sec=*/0,
                                          /*ctime_nsec=*/0);
        if (rc != STM_OK) {
            ecode = status_to_errno(rc);
            goto phase_c;
        }
    }

phase_c:
    /* (c) under s->lock: apply the truncate's cvers refresh, identity-
     * guarded (a concurrent same-fid rebind supersedes it); unpin. */
    must_lock(&s->lock);
    if (refresh_cvers &&
        f->kind == P9_FID_NODE && f->dataset_id == ds && f->ino == ino &&
        f->cached_gen == gen) {
        f->cached_cvers = fresh_cvers;
    }
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RSETATTR;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_statfs — Tstatfs / Rstatfs.                                           */
/* Tstatfs:  fid[4]                                                         */
/* Rstatfs:  type[4] bsize[4] blocks[8] bfree[8] bavail[8]                  */
/*           files[8] ffree[8] fsid[8] namelen[4]                           */
/* ────────────────────────────────────────────────────────────────────── */

/* STM_9P_FS_MAGIC moved to <stratum/9p.h> for cross-file consistency
 * with libstratum-9p's stm_9p_statfs_out.type comparison. */

static stm_status h_statfs(stm_9p_server *s,
                             const uint8_t *body, uint32_t body_len,
                             uint16_t tag,
                             uint8_t *resp, uint32_t resp_cap,
                             uint32_t *resp_len)
{
    if (body_len < 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid = p9l_g32(body);
    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);

    stm_fs_stats stats;
    stm_status rc = stm_fs_stats_get(s->fs, &stats);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    /* fsid: derive from the server's lock_owner_base — a process-wide
     * monotonic that's stable for the server's lifetime. Better than 0
     * for clients that deduplicate by fsid. v2.1+ could use the pool
     * UUID. */
    uint64_t fsid = s->lock_owner_base;
    /* files / ffree: a dataset issues inode numbers up to
     * STM_INODE_INO_MAX, so that is the most it can hold; "nearly all
     * free" keeps `df -i` from inventing a figure the server does not
     * count. */
    uint64_t files  = STM_INODE_INO_MAX;
    uint64_t ffree  = files - 1u;       /* ~all free */

    /* hdr + type(4) + bsize(4) + blocks/bfree/bavail/files/ffree/fsid(8x6) + namelen(4) = 60 + hdr. */
    uint32_t need = STM_9P_HDR_SIZE + 4u + 4u + 8u*6u + 4u;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RSTATFS;
    p9l_p16(wp, tag); wp += 2;
    p9l_p32(wp, STM_9P_FS_MAGIC); wp += 4;
    p9l_p32(wp, 4096u); wp += 4;                          /* bsize */
    p9l_p64(wp, stats.data_total_blocks); wp += 8;
    /* bfree leaves out what buffered writes hold; bavail the slop too. */
    uint64_t bfree = stats.data_free_blocks > stats.data_dirty_reserved_blocks
                   ? stats.data_free_blocks - stats.data_dirty_reserved_blocks
                   : 0u;
    p9l_p64(wp, bfree);  wp += 8;                         /* bfree */
    p9l_p64(wp, stats.data_avail_blocks);  wp += 8;       /* bavail */
    p9l_p64(wp, files); wp += 8;
    p9l_p64(wp, ffree); wp += 8;
    p9l_p64(wp, fsid);  wp += 8;
    p9l_p32(wp, STM_9P_NAME_MAX); wp += 4;                /* namelen */
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_fsync — Tfsync / Rfsync.                                              */
/* Tfsync:  fid[4] datasync[4]                                             */
/* Rfsync:  (header only)                                                   */
/*                                                                         */
/* Routes to stm_fs_fsync_since: the commit is pool-wide, and an open     */
/* fid answers EIO once for a buffered run of its file a flush dropped    */
/* (a record of it could not be read: stm_fs_commit). A fid never opened */
/* makes the commit and takes no report. datasync is ignored: a commit    */
/* makes the data and the metadata durable together.                     */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_fsync(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    if (body_len < 4 + 4)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid = p9l_g32(body);
    /* datasync = body+4 ignored — see header comment. */
    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);

    /* (a) pin (CF-2b — no snapshot needed: the commit is pool-wide).
     * The commit is the LONGEST handler by far (device-durable
     * write-out); holding s->lock across it was the single worst
     * full-lock stall in the pre-CF-2b server. */
    fid_pin_locked(f);
    const uint64_t ds = f->dataset_id, ino = f->ino, gen = f->cached_gen;
    const bool opened = f->is_open;
    const uint64_t since0 = f->werr_since;
    uint64_t since = since0;
    phase_b_enter(s, STM_9P_TFSYNC, tag);

    /* (b) unlocked. An open fid's own errseq sample: every fid open before
     * a dropped run hears of it once (Linux's per-file errseq). One never
     * opened has no sample (Linux's fsync needs an open file). */
    stm_status rc = opened ? stm_fs_fsync_since(s->fs, ds, ino, &gen, &since)
                           : stm_fs_commit(s->fs);

    /* (c) the report is decided under s->lock, as Linux checks and
     * advances a file's sample under f_lock: a report a peer Tfsync on
     * this fid already made (its sample is at or past this one) is not
     * made again. The sample moves forward only, for this binding. A
     * commit error takes no report (since unmoved) and stands. */
    must_lock(&s->lock);
    if (f->kind == P9_FID_NODE && f->dataset_id == ds && f->ino == ino) {
        if (since > since0 && f->werr_since >= since)
            rc = STM_OK;
        else if (since > f->werr_since)
            f->werr_since = since;
    }
    fid_unpin_locked(s, f);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RFSYNC;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_lock — Tlock / Rlock.                                                 */
/* Tlock:   fid[4] type[1] flags[4] start[8] length[8]                     */
/*          proc_id[4] client_id[s]                                        */
/* Rlock:   status[1]                                                       */
/*                                                                         */
/* type ∈ {RDLCK=0, WRLCK=1, UNLCK=2}.                                     */
/* For UNLCK: stm_fs_unlock. For RDLCK/WRLCK: stm_fs_lock (non-blocking).  */
/* If BLOCK flag is set + the acquire fails with EAGAIN, return BLOCKED    */
/* status (the client retries). client_id names whose share of the lock   */
/* table the records count against, nothing more; the                     */
/* server's lock-owner is per-fid (lock_owner_base + fid) — matches OFD-  */
/* lock semantics (Linux F_OFD_SETLK). v2.1+ may map client_id+proc_id   */
/* into the owner_id for traditional fcntl semantics (forward-note).      */
/* ────────────────────────────────────────────────────────────────────── */

/* Tlock's client_id as the key a client's records count under: 0 for none. A
 * short string the client composes, not a secret, so FNV-1a will do. */
static uint64_t lock_client_key(const char *cid, uint16_t len)
{
    if (!cid || len == 0u) return 0u;
    uint64_t h = 14695981039346656037ull;
    for (uint16_t i = 0; i < len; i++) {
        h ^= (uint8_t)cid[i];
        h *= 1099511628211ull;
    }
    return h ? h : 1u;
}

static stm_status h_lock(stm_9p_server *s,
                           const uint8_t *body, uint32_t body_len,
                           uint16_t tag,
                           uint8_t *resp, uint32_t resp_cap,
                           uint32_t *resp_len)
{
    if (body_len < 4 + 1 + 4 + 8 + 8 + 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint8_t  type   = body[4];
    uint32_t flags  = p9l_g32(body + 5);
    uint64_t start  = p9l_g64(body + 9);
    uint64_t length = p9l_g64(body + 17);
    /* proc_id at body+25 ignored (advisory). */
    const uint8_t *bp = body + 29;
    const uint8_t *end = body + body_len;
    uint16_t cid_len;
    const char *cid = p9l_gstr(&bp, end, &cid_len);
    if (!cid)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    /* cid_len == 0 is fine (some clients send empty client_id): it counts
     * against no client's share of the table. */

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    stm_status vrc = verify_fid_fresh(s, f, NULL);
    if (vrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);

    uint64_t owner_id = fid_owner_id(s, f->fid);
    uint8_t status = STM_9P_LOCK_SUCCESS;

    if (type == STM_9P_LOCK_TYPE_UNLCK) {
        /* No identity needed: it removes only this fid's own records,
         * and those are all on the incarnation the fid locked. */
        stm_status rc = stm_fs_unlock(s->fs, f->dataset_id, f->ino,
                                         owner_id, start, length);
        if (rc != STM_OK)
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
    } else if (type == STM_9P_LOCK_TYPE_RDLCK ||
               type == STM_9P_LOCK_TYPE_WRLCK) {
        uint8_t lock_type = (type == STM_9P_LOCK_TYPE_WRLCK)
                              ? STM_LOCK_EXCLUSIVE
                              : STM_LOCK_SHARED;
        stm_status rc = stm_fs_lock_if_gen(s->fs, f->dataset_id, f->ino,
                                              f->cached_gen, owner_id,
                                              lock_client_key(cid, cid_len),
                                              lock_type, start, length);
        if (rc == STM_EAGAIN) {
            /* Conflict. Per .L: BLOCK flag → return BLOCKED status,
             * client retries. Without BLOCK flag → return BLOCKED too
             * (the only meaningful EAGAIN-shape status; ERROR is for
             * permanent-failure cases). */
            status = STM_9P_LOCK_BLOCKED;
            (void)flags;        /* both with + without BLOCK: BLOCKED */
        } else if (rc != STM_OK) {
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
    } else {
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    }

    uint32_t need = STM_9P_HDR_SIZE + 1u;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RLOCK;
    p9l_p16(wp, tag); wp += 2;
    *wp++ = status;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_getlock — Tgetlock / Rgetlock.                                        */
/* Tgetlock:  fid[4] type[1] start[8] length[8] proc_id[4] client_id[s]    */
/* Rgetlock:  type[1] start[8] length[8] proc_id[4] client_id[s]           */
/*                                                                         */
/* If a conflicting lock exists, return its details: its type (RDLCK or   */
/* WRLCK), its own start and length (0 = to EOF), and the low 32 bits of  */
/* its owner as proc_id. Otherwise return type=UNLCK with the request's   */
/* own start/length/proc_id/client_id echoed back.                         */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_getlock(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 4 + 1 + 8 + 8 + 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint8_t  type   = body[4];
    uint64_t start  = p9l_g64(body + 5);
    uint64_t length = p9l_g64(body + 13);
    uint32_t proc_id = p9l_g32(body + 21);
    const uint8_t *bp = body + 25;
    const uint8_t *end = body + body_len;
    uint16_t cid_len;
    const char *cid = p9l_gstr(&bp, end, &cid_len);
    if (!cid)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)   /* R93 P1-1 */
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    stm_status vrc = verify_fid_fresh(s, f, NULL);
    if (vrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);

    /* F_GETLK asks about a read or a write lock; F_UNLCK there is
     * Linux's EINVAL. */
    if (type != STM_9P_LOCK_TYPE_RDLCK && type != STM_9P_LOCK_TYPE_WRLCK)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    uint64_t owner_id = fid_owner_id(s, f->fid);
    uint8_t lock_type = (type == STM_9P_LOCK_TYPE_WRLCK)
                          ? STM_LOCK_EXCLUSIVE
                          : STM_LOCK_SHARED;
    bool would_grant = false;
    stm_lock_conflict conflict;
    stm_status rc = stm_fs_lock_test_if_gen(s->fs, f->dataset_id, f->ino,
                                            f->cached_gen,
                                            owner_id, lock_type, start, length,
                                            &would_grant, &conflict);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    /* would_grant: type=UNLCK, echo the request's start/length/proc_id/cid.
     * Otherwise the conflicting lock itself, as F_GETLK reports it; its
     * owner's low 32 bits (the fid) ride in proc_id for diagnosis. */
    uint8_t out_type = STM_9P_LOCK_TYPE_UNLCK;
    uint64_t out_start = start;
    uint64_t out_length = length;
    uint32_t out_proc_id = proc_id;
    uint16_t out_cid_len = cid_len;
    if (!would_grant) {
        out_type = (conflict.type == STM_LOCK_EXCLUSIVE)
                       ? STM_9P_LOCK_TYPE_WRLCK
                       : STM_9P_LOCK_TYPE_RDLCK;
        out_start = conflict.off;
        out_length = (conflict.end == UINT64_MAX) ? 0u
                                                  : conflict.end - conflict.off;
        out_proc_id = (uint32_t)conflict.owner_id;
    }

    uint32_t need = STM_9P_HDR_SIZE + 1u + 8u + 8u + 4u + 2u + out_cid_len;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RGETLOCK;
    p9l_p16(wp, tag); wp += 2;
    *wp++ = out_type;
    p9l_p64(wp, out_start);  wp += 8;
    p9l_p64(wp, out_length); wp += 8;
    p9l_p32(wp, out_proc_id); wp += 4;
    p9l_pstr(&wp, cid ? cid : "", out_cid_len);
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_xattrwalk — Txattrwalk / Rxattrwalk.                                 */
/* Txattrwalk: fid[4] newfid[4] name[s]                                    */
/* Rxattrwalk: size[8]                                                      */
/*                                                                         */
/* If `name` is empty: newfid binds to a LIST aux fid holding the         */
/* concatenated NUL-separated xattr names buffer (Linux listxattr        */
/* shape). Subsequent Tread on newfid streams from the buffer.            */
/* If `name` is non-empty: newfid binds to a VALUE aux fid holding the    */
/* named xattr's value. Tread streams from the buffer.                    */
/* The aux fid is freed at Tclunk.                                        */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_xattrwalk(stm_9p_server *s,
                                const uint8_t *body, uint32_t body_len,
                                uint16_t tag,
                                uint8_t *resp, uint32_t resp_cap,
                                uint32_t *resp_len)
{
    if (body_len < 4 + 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint32_t newfid = p9l_g32(body + 4);
    const uint8_t *bp = body + 8;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    stm_status vrc = verify_fid_fresh(s, f, NULL);
    if (vrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);

    /* The newfid slot must be free or = fid (rewind not really
     * meaningful for xattr-walk; refuse). */
    if (newfid == fid)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    if (fid_get(s, newfid))
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);

    /* Allocate the aux fid slot. */
    p9_fid *nf = NULL;
    for (size_t i = 0; i < STM_9P_MAX_FIDS; i++) {
        if (s->fids[i].kind == P9_FID_FREE) {
            memset(&s->fids[i], 0, sizeof s->fids[i]);
            s->fids[i].kind = P9_FID_AUX_XATTR;
            s->fids[i].fid  = newfid;
            nf = &s->fids[i];
            break;
        }
    }
    if (!nf)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    nf->dataset_id  = f->dataset_id;
    nf->ino         = f->ino;
    nf->cached_gen  = f->cached_gen;
    nf->cached_cvers = f->cached_cvers;  /* symmetry; aux fid emits no qid */

    uint64_t size = 0;
    if (nlen == 0) {
        /* LIST: fetch the xattr names buffer. Two-pass: ask for
         * size first (NULL buf), then alloc + fetch. */
        size_t total = 0;
        stm_status rc = stm_fs_listxattr_if_gen(s->fs, f->dataset_id,
                                                f->ino, f->cached_gen,
                                                NULL, 0, &total);
        if (rc != STM_OK && rc != STM_ERANGE) {
            fid_discard_locked(s, nf);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
        if (total > 0) {
            nf->xattr_buf = malloc(total);
            if (!nf->xattr_buf) {
                fid_discard_locked(s, nf);
                return reply_rlerror(resp, resp_cap, resp_len, tag,
                                      STM_9P_ECODE_ENOMEM);
            }
            nf->xattr_buf_cap = total;
            size_t got = 0;
            xattrwalk_fetch_hook(f->dataset_id, f->ino);
            rc = stm_fs_listxattr_if_gen(s->fs, f->dataset_id, f->ino,
                                         f->cached_gen,
                                         nf->xattr_buf, total, &got);
            if (rc != STM_OK) {
                fid_discard_locked(s, nf);
                return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
            }
            nf->xattr_buf_len = got;
        }
        size = (uint64_t)nf->xattr_buf_len;
    } else {
        if (nlen > 255u) {
            fid_discard_locked(s, nf);
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_ENAMETOOLONG);
        }
        /* VALUE-READ: fetch the named xattr's value. Two-pass. */
        uint32_t want = 0;
        stm_status rc = stm_fs_getxattr_if_gen(s->fs, f->dataset_id, f->ino,
                                               f->cached_gen,
                                               (const uint8_t *)name,
                                               (uint8_t)nlen,
                                               NULL, 0, &want);
        if (rc != STM_OK && rc != STM_ERANGE) {
            fid_discard_locked(s, nf);
            return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
        }
        if (want > 0) {
            nf->xattr_buf = malloc(want);
            if (!nf->xattr_buf) {
                fid_discard_locked(s, nf);
                return reply_rlerror(resp, resp_cap, resp_len, tag,
                                      STM_9P_ECODE_ENOMEM);
            }
            nf->xattr_buf_cap = want;
            uint32_t got = 0;
            xattrwalk_fetch_hook(f->dataset_id, f->ino);
            rc = stm_fs_getxattr_if_gen(s->fs, f->dataset_id, f->ino,
                                        f->cached_gen,
                                        (const uint8_t *)name, (uint8_t)nlen,
                                        nf->xattr_buf, want, &got);
            if (rc != STM_OK) {
                fid_discard_locked(s, nf);
                return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
            }
            nf->xattr_buf_len = got;
        }
        nf->xattr_name = malloc(nlen + 1u);
        if (nf->xattr_name) {
            memcpy(nf->xattr_name, name, nlen);
            nf->xattr_name[nlen] = '\0';
        }
        size = (uint64_t)nf->xattr_buf_len;
    }

    uint32_t need = STM_9P_HDR_SIZE + 8u;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RXATTRWALK;
    p9l_p16(wp, tag); wp += 2;
    p9l_p64(wp, size); wp += 8;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_xattrcreate — Txattrcreate / Rxattrcreate.                            */
/* Txattrcreate:  fid[4] name[s] attr_size[8] flags[4]                     */
/* Rxattrcreate:  (header only)                                             */
/*                                                                         */
/* The fid is REPURPOSED into a WRITE aux fid that will accumulate         */
/* `attr_size` bytes of value via subsequent Twrite calls; Tclunk          */
/* atomically commits via stm_fs_setxattr if the accumulated size           */
/* matches, else returns STM_EINVAL at clunk time.                         */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_xattrcreate(stm_9p_server *s,
                                  const uint8_t *body, uint32_t body_len,
                                  uint16_t tag,
                                  uint8_t *resp, uint32_t resp_cap,
                                  uint32_t *resp_len)
{
    if (body_len < 4 + 2)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint32_t fid = p9l_g32(body);
    const uint8_t *bp = body + 4;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    if (end - bp < 12)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EPROTO);
    uint64_t attr_size = p9l_g64(bp); bp += 8;
    uint32_t flags     = p9l_g32(bp); bp += 4;

    if (nlen == 0 || nlen > 255u)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);
    /* Bound attr_size to a sane max (matches stm_fs_setxattr's
     * STM_FS_XATTR_VALUE_MAX = 64 KiB). */
    if (attr_size > (1u << 16))
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EFBIG);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_EINVAL);
    stm_status vrc = verify_fid_fresh(s, f, NULL);
    if (vrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);

    /* Repurpose into AUX_XATTR_WRITE. The original NODE state (ino,
     * dataset_id, cached_gen) is preserved so the eventual setxattr at
     * clunk-time targets the right inode. */
    char *name_copy = malloc((size_t)nlen + 1u);
    if (!name_copy)
        return reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOMEM);
    memcpy(name_copy, name, nlen);
    name_copy[nlen] = '\0';

    uint8_t *buf = NULL;
    if (attr_size > 0) {
        buf = malloc((size_t)attr_size);
        if (!buf) {
            free(name_copy);
            return reply_rlerror(resp, resp_cap, resp_len, tag,
                                  STM_9P_ECODE_ENOMEM);
        }
    }

    /* fid stays bound to the same ino but kind flips to AUX_XATTR
     * with is_xattr_create=true. A fid that was open stays so: its clunk
     * drops that open (fid_release_locked). xattr ops use the fid's
     * special read/write paths. */
    f->kind            = P9_FID_AUX_XATTR;
    f->is_xattr_create = true;
    f->xattr_name      = name_copy;
    f->xattr_name_len  = (uint8_t)nlen;
    f->xattr_buf       = buf;
    f->xattr_buf_cap   = (size_t)attr_size;
    f->xattr_buf_len   = 0;
    f->xattr_expected_size = attr_size;
    f->xattr_create_flags  = flags;

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RXATTRCREATE;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_bind — Tbind / Rbind (Stratum extension).                            */
/* Tbind:   sfid[4] name[s] mode[1]                                        */
/* Rbind:   (header only)                                                  */
/*                                                                         */
/* sfid identifies the SOURCE — the (dataset, ino) tuple to mount at the  */
/* target path. name is the target path string in the connection's        */
/* namespace (canonicalized server-side; clients may send                  */
/* "/home/alice/../bob" and we'll resolve to "/home/bob"). mode is one of */
/* STM_9P_BIND_REPLACE (= 0; v2.0 default), STM_9P_BIND_UNION_OVER (= 1), */
/* STM_9P_BIND_UNION_UNDER (= 2). UNION_* are accepted on the wire but    */
/* return ENOTSUP at v2.0 — namespace.tla scope models REPLACE only;      */
/* layered composition is a v2.1+ extension.                              */
/*                                                                         */
/* namespace.tla::Bind(c, p, s) — adds bindings[c][p] = s.                 */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_bind(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    if (body_len < 4u + 2u + 1u)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    uint32_t sfid = p9l_g32(body);
    const uint8_t *bp = body + 4;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    if (end - bp < 1)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    uint8_t mode = *bp++;

    /* v2.0 ships REPLACE only. UNION_* shapes are reserved on the wire
     * but rejected — the spec does not yet model layered composition,
     * so the impl must not promise to honor them. */
    if (mode != STM_9P_BIND_REPLACE)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_ENOTSUP);

    /* Empty target path is meaningless ("/" is the canonical root and
     * MAY be bound — that mounts the source at the connection's root). */
    if (nlen == 0)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);

    /* Source fid must be a live, fresh NODE fid — fid.tla::IOReject
     * gate. AUX_XATTR fids are not bindable; they're aux state, not a
     * (dataset, ino) anchor. */
    p9_fid *sf = fid_get(s, sfid);
    if (!sf || sf->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EBADF);
    stm_status vrc = verify_fid_fresh(s, sf, NULL);
    if (vrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);

    /* Canonicalize the target path. Rejects relative paths, embedded
     * NULs, over-long components, and paths that escape root via "..".
     * The canonical form is what stm_9p_server stores in s->bindings —
     * subsequent Twalk lookups will key off the same canonical form. */
    char   tgt[STM_9P_NS_PATH_MAX + 1u];
    size_t tgt_len = 0;
    stm_status rc = ns_canonicalize(name, nlen, tgt, sizeof tgt, &tgt_len);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    /* Install the binding. namespace.tla::Bind(c, p, s) — bindings[c][p] := s.
     * BindCapBound enforced via STM_9P_MAX_BINDINGS. Cross-connection
     * isolation is structural (s->bindings is server-local). */
    rc = ns_bindings_set(s, tgt, tgt_len,
                            sf->dataset_id, sf->ino, sf->cached_gen, mode);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RBIND;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_unbind — Tunbind / Runbind (Stratum extension).                      */
/* Tunbind:  name[s]                                                       */
/* Runbind:  (header only)                                                 */
/*                                                                         */
/* namespace.tla::Unbind(c, p) — bindings[c][p] := NONE.                   */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_unbind(stm_9p_server *s,
                              const uint8_t *body, uint32_t body_len,
                              uint16_t tag,
                              uint8_t *resp, uint32_t resp_cap,
                              uint32_t *resp_len)
{
    if (body_len < 2u)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    const uint8_t *bp = body;
    const uint8_t *end = body + body_len;
    uint16_t nlen;
    const char *name = p9l_gstr(&bp, end, &nlen);
    if (!name)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    if (nlen == 0)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);

    char   tgt[STM_9P_NS_PATH_MAX + 1u];
    size_t tgt_len = 0;
    stm_status rc = ns_canonicalize(name, nlen, tgt, sizeof tgt, &tgt_len);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    rc = ns_bindings_unset(s, tgt, tgt_len);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RUNBIND;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_sync — Tsync / Rsync (Stratum extension, P9-9P-3).                   */
/* Tsync:  (no body)                                                       */
/* Rsync:  (header only)                                                   */
/*                                                                         */
/* Whole-pool commit. Distinct from .L's Tfsync (which takes a fid arg    */
/* and routes to the same primitive) — Tsync is the Stratum-extension    */
/* shape for clients that want explicit pool-wide commit without holding */
/* an open fid. Maps to stm_fs_commit.                                    */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_sync(stm_9p_server *s,
                            const uint8_t *body, uint32_t body_len,
                            uint16_t tag,
                            uint8_t *resp, uint32_t resp_cap,
                            uint32_t *resp_len)
{
    (void)body; (void)body_len;

    stm_status rc = stm_fs_commit(s->fs);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RSYNC;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_reflink — Treflink / Rreflink (Stratum extension, P9-9P-3).          */
/* Treflink:  src_fid[4] dst_fid[4]                                        */
/* Rreflink:  dst_qid[13]                                                  */
/*                                                                         */
/* FICLONE-shape: both src_fid and dst_fid are existing NODE fids; dst   */
/* MUST be empty (stm_fs_reflink contract). On success, dst's content    */
/* shares src's extents via refcount; dst's si_size + si_data_kind +     */
/* mtime + ctime update. Cross-dataset is STM_EXDEV per stm_fs_reflink.  */
/*                                                                         */
/* Cache coherence (was R94 P3-1, CLOSED by L1a): qid.version is now the  */
/* CONTENT-version si_cvers, not si_gen. stm_fs_reflink updates dst's     */
/* si_size/si_data_kind/mtime/ctime through the stm_inode_set choke point */
/* (inode.tla ContentMutate), which bumps si_cvers — so the Rreflink qid  */
/* carries a STRICTLY NEW version and a v9fs / L1-Larder client keying     */
/* cache invalidation on qid.version correctly drops its stale pages. The  */
/* old caveat (si_gen unchanged on reflink -> stale-serve) no longer       */
/* applies; si_gen legitimately stays put (no ino reuse), and the fid's    */
/* cached_gen staleness key is unaffected.                                 */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_reflink(stm_9p_server *s,
                               const uint8_t *body, uint32_t body_len,
                               uint16_t tag,
                               uint8_t *resp, uint32_t resp_cap,
                               uint32_t *resp_len)
{
    if (body_len < 8u)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    uint32_t src_fid = p9l_g32(body);
    uint32_t dst_fid = p9l_g32(body + 4);

    p9_fid *sf = fid_get(s, src_fid);
    if (!sf)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EBADF);
    if (sf->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);
    p9_fid *df = fid_get(s, dst_fid);
    if (!df)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EBADF);
    if (df->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);

    /* (a) snapshot + pin both (they may be one). */
    const uint64_t sds = sf->dataset_id, sino = sf->ino, sgen = sf->cached_gen;
    const uint64_t dds = df->dataset_id, dino = df->ino, dgen = df->cached_gen;
    uint64_t qpath = 0;
    stm_status rc = qid_path(s, dds, dino, &qpath);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);
    fid_pin_locked(sf);
    fid_pin_locked(df);
    phase_b_enter(s, STM_9P_TREFLINK, tag);

    /* (b) unlocked: a pool with no room may free orphans first. fid.tla::
     * IOReject gate on both fids. stm_fs_reflink enforces: src and dst are
     * regular files; dst is empty (size == 0 + no extents); same dataset
     * (else STM_EXDEV); etc. The re-stat of dst is for its cached_cvers and
     * the post-reflink qid: the reflink bumped dst's si_cvers (its content
     * changed), so qid.version advances — the guest cache invalidates. */
    struct stm_inode_value iv;
    rc = verify_fresh_snapshot(s->fs, sds, sino, sgen, NULL);
    if (rc == STM_OK) rc = verify_fresh_snapshot(s->fs, dds, dino, dgen, NULL);
    if (rc == STM_OK)
        rc = stm_fs_reflink_if_gen(s->fs, sds, sino, sgen, dds, dino, dgen);
    if (rc == STM_OK) rc = restat_fresh(s->fs, dds, dino, dgen, &iv);

    /* (c) under s->lock, for the fid that still is that file's. */
    must_lock(&s->lock);
    if (rc == STM_OK && df->kind == P9_FID_NODE && df->dataset_id == dds &&
        df->ino == dino && df->cached_gen == dgen) {
        df->cached_cvers = qid_version(&iv);
        df->qid_type     = qid_type_from_mode(stm_load_le32(iv.si_mode));
    }
    fid_unpin_locked(s, df);
    fid_unpin_locked(s, sf);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    uint32_t need = STM_9P_HDR_SIZE + STM_9P_QID_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RREFLINK;
    p9l_p16(wp, tag); wp += 2;
    p9l_pqid(wp, qid_type_from_mode(stm_load_le32(iv.si_mode)),
             qid_version(&iv), qpath);
    wp += STM_9P_QID_SIZE;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_fallocate — Tfallocate / Rfallocate (Stratum extension, P9-9P-3).    */
/* Tfallocate:  fid[4] flags[4] offset[8] length[8]                        */
/* Rfallocate:  (header only)                                              */
/*                                                                         */
/* Wraps stm_fs_fallocate. Every FALLOC_FL_* flag (KEEP_SIZE, PUNCH_HOLE, */
/* COLLAPSE_RANGE, ZERO_RANGE, INSERT_RANGE, UNSHARE_RANGE) is supported  */
/* per P8-POSIX-7b. Wire flag values match Linux's <linux/falloc.h>      */
/* verbatim so a v9fs client can pass kernel-supplied flags through.     */
/* fs validates flag combinations.                                        */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_fallocate(stm_9p_server *s,
                                 const uint8_t *body, uint32_t body_len,
                                 uint16_t tag,
                                 uint8_t *resp, uint32_t resp_cap,
                                 uint32_t *resp_len)
{
    if (body_len < 4u + 4u + 8u + 8u)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint32_t flags  = p9l_g32(body + 4);
    uint64_t offset = p9l_g64(body + 8);
    uint64_t length = p9l_g64(body + 16);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);

    /* (a) snapshot + pin; (b) unlocked: a pool with no room may free
     * orphans first; (c) unpin. No fid field changes. */
    const uint64_t ds = f->dataset_id, ino = f->ino, gen = f->cached_gen;
    fid_pin_locked(f);
    phase_b_enter(s, STM_9P_TFALLOCATE, tag);
    uint32_t ecode = 0;
    stm_status rc = verify_fresh_snapshot(s->fs, ds, ino, gen, NULL);
    if (rc != STM_OK) {
        ecode = status_to_errno(rc);
    } else if ((flags & ~(uint32_t)STM_FS_FALLOC_MASK) != 0u) {
        /* Defensive flag mask pre-check (fs also validates). */
        ecode = STM_9P_ECODE_EINVAL;
    } else {
        rc = stm_fs_fallocate_if_gen(s->fs, ds, ino, gen, offset, length,
                                     flags);
        if (rc != STM_OK) ecode = size_status_to_errno(rc);
    }
    must_lock(&s->lock);
    fid_unpin_locked(s, f);
    if (ecode)
        return reply_rlerror(resp, resp_cap, resp_len, tag, ecode);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RFALLOCATE;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* h_fadvise — Tfadvise / Rfadvise (Stratum extension, P9-9P-3).          */
/* Tfadvise:  fid[4] offset[8] length[8] advice[4]                         */
/* Rfadvise:  (header only)                                                */
/*                                                                         */
/* Wraps stm_fs_fadvise (P8-POSIX-7e). MVP scope: hint is interpreted at  */
/* INODE granularity — offset+length advisory but not enforced. Wire     */
/* advice values match Linux's <linux/fadvise.h> (generic numbering). On */
/* s390 the kernel-supplied advice differs (DONTNEED=6, NOREUSE=7); a    */
/* binding running on s390 MUST translate to generic before sending.     */
/* ────────────────────────────────────────────────────────────────────── */

static stm_status h_fadvise(stm_9p_server *s,
                               const uint8_t *body, uint32_t body_len,
                               uint16_t tag,
                               uint8_t *resp, uint32_t resp_cap,
                               uint32_t *resp_len)
{
    if (body_len < 4u + 8u + 8u + 4u)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EPROTO);
    uint32_t fid    = p9l_g32(body);
    uint64_t offset = p9l_g64(body + 4);
    uint64_t length = p9l_g64(body + 12);
    uint32_t advice = p9l_g32(body + 20);

    p9_fid *f = fid_get(s, fid);
    if (!f)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EBADF);
    if (f->kind != P9_FID_NODE)
        return reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_EINVAL);
    stm_status vrc = verify_fid_fresh(s, f, NULL);
    if (vrc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, vrc);

    stm_status rc = stm_fs_fadvise(s->fs, f->dataset_id, f->ino,
                                        offset, length, advice);
    if (rc != STM_OK)
        return reply_rlerror_status(resp, resp_cap, resp_len, tag, rc);

    uint32_t need = STM_9P_HDR_SIZE;
    if (resp_cap < need) { *resp_len = 0; return STM_EINVAL; }
    uint8_t *wp = resp + 4;
    *wp++ = STM_9P_RFADVISE;
    p9l_p16(wp, tag); wp += 2;
    resp_finish(resp, resp_len, wp);
    return STM_OK;
}

/* ────────────────────────────────────────────────────────────────────── */
/* Public API.                                                             */
/* ────────────────────────────────────────────────────────────────────── */

/* Process-wide server-id counter. Each server_create gets a unique
 * 32-bit index used as the high 32 bits of every owner_id this server
 * passes to stm_fs_lock. Coupled with the client-supplied 32-bit fid
 * in the low 32 bits, this makes (server, fid) → owner_id a bijection
 * across all servers in the process. Closes R92 P1-1 (lock-owner
 * collision via additive arithmetic).
 *
 * Starts at 1 so the first server's owner_ids are >= (1 << 32),
 * preventing any owner_id == 0 (which stm_fs_lock rejects). */
static _Atomic uint32_t g_server_seq = 1;

/* (R92 P3-4) Runtime assertion that the canonical Linux errno
 * table values match what we send on the wire. The compile-time
 * _Static_assert block at the top of this file fires only on Linux
 * builds; this runtime check fires on every server_create regardless
 * of host. Uses a representative subset (ENOSYS, ENOENT, EIO,
 * ENOTSUP, ESTALE) — drift in any of these strongly correlates with
 * drift across the rest of the table. */
static void canonical_errno_runtime_check(void)
{
    /* Linux errno values per <asm-generic/errno-base.h> +
     * <asm-generic/errno.h>. Held constant as part of the kernel ABI
     * since the early 1990s; drift means we've corrupted the table. */
    if (STM_9P_ECODE_ENOSYS != 38u) abort();
    if (STM_9P_ECODE_ENOENT !=  2u) abort();
    if (STM_9P_ECODE_EIO    !=  5u) abort();
    if (STM_9P_ECODE_ENOTSUP != 95u) abort();
    if (STM_9P_ECODE_ESTALE != 116u) abort();
    if (STM_9P_ECODE_EAGAIN != 11u) abort();
}

stm_status stm_9p_server_create(stm_fs *fs,
                                  uint64_t root_dataset,
                                  uid_t auth_uid,
                                  gid_t auth_gid,
                                  uint32_t msize_max,
                                  stm_9p_server **out)
{
    canonical_errno_runtime_check();
    if (!fs || !out) return STM_EINVAL;
    if (root_dataset == 0u) return STM_EINVAL;
    *out = NULL;

    stm_9p_server *s = calloc(1, sizeof *s);
    if (!s) return STM_ENOMEM;

    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) { free(s); return STM_ENOMEM; }
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK) != 0) {
        pthread_mutexattr_destroy(&attr); free(s); return STM_ENOMEM;
    }
    int rc = pthread_mutex_init(&s->lock, &attr);
    pthread_mutexattr_destroy(&attr);
    if (rc != 0) { free(s); return STM_ENOMEM; }
    if (pthread_cond_init(&s->fid_cv, NULL) != 0) {
        pthread_mutex_destroy(&s->lock);
        free(s);
        return STM_ENOMEM;
    }
    if (pthread_mutex_init(&s->qslot_lock, NULL) != 0) {
        pthread_cond_destroy(&s->fid_cv);
        pthread_mutex_destroy(&s->lock);
        free(s);
        return STM_ENOMEM;
    }

    s->fs           = fs;
    s->root_dataset = root_dataset;
    s->auth_uid     = auth_uid;
    s->auth_gid     = auth_gid;

    if (msize_max < STM_9P_MSIZE_MIN) msize_max = STM_9P_MSIZE_MIN;
    if (msize_max > STM_9P_MSIZE_MAX) msize_max = STM_9P_MSIZE_MAX;
    s->msize_max = msize_max;
    s->msize     = STM_9P_MSIZE_MIN;     /* pre-Tversion floor */

    /* Server-id high half: each server gets a unique 32-bit index,
     * shifted into the upper 32 bits of every owner_id. Combined with
     * the 32-bit client-supplied fid in the lower 32 bits via OR
     * (fid_owner_id), every (server, fid) tuple maps to a distinct
     * uint64_t owner_id — independent of the magnitude of fid values.
     * R92 P1-1 fix. */
    uint32_t server_idx = atomic_fetch_add_explicit(
        &g_server_seq, 1u, memory_order_relaxed);
    s->lock_owner_base = (uint64_t)server_idx << 32;

    *out = s;
    return STM_OK;
}

void stm_9p_server_fix_group(stm_9p_server *s)
{
    s->group_fixed = true;
}

uint32_t stm_9p_server_msize(const stm_9p_server *s)
{
    return s ? s->msize : 0;
}

/* How many fs calls h_setattr makes for `valid`. */
static unsigned setattr_calls(uint32_t valid)
{
    return ((valid & STM_9P_SETATTR_SIZE) != 0u) +
           ((valid & STM_9P_SETATTR_MODE) != 0u) +
           ((valid & (STM_9P_SETATTR_UID | STM_9P_SETATTR_GID)) != 0u) +
           ((valid & (STM_9P_SETATTR_ATIME | STM_9P_SETATTR_MTIME)) != 0u);
}

bool stm_9p_server_one_try(stm_9p_server *s,
                           const uint8_t *req, uint32_t req_len)
{
    if (!s || !req || req_len < STM_9P_HDR_SIZE + 4u) return false;
    if (req[4] == STM_9P_TSETATTR)
        return req_len >= STM_9P_HDR_SIZE + 8u &&
               setattr_calls(p9l_g32(req + STM_9P_HDR_SIZE + 4u)) > 1u;
    if (req[4] != STM_9P_TCLUNK) return false;
    must_lock(&s->lock);
    const p9_fid *f = fid_get(s, p9l_g32(req + STM_9P_HDR_SIZE));
    const bool writes = f && f->kind == P9_FID_AUX_XATTR && f->is_xattr_create;
    must_unlock(&s->lock);
    return writes;
}

void stm_9p_server_destroy(stm_9p_server *s)
{
    if (!s) return;
    /* fid.tla::Detach — clear every fid + release any held locks.
     * namespace.tla::Detach — clear bindings (DetachClears invariant). */
    for (size_t i = 0; i < STM_9P_MAX_FIDS; i++)
        fid_discard_locked(s, &s->fids[i]);
    ns_bindings_clear(s);
    free(s->qslots);
    pthread_mutex_destroy(&s->qslot_lock);
    pthread_cond_destroy(&s->fid_cv);
    pthread_mutex_destroy(&s->lock);
    free(s);
}

void stm_9p_server_set_qid_slots_for_test(uint32_t n)
{
    atomic_store_explicit(&g_qid_slots_test, n, memory_order_relaxed);
}

stm_status stm_9p_server_handle(stm_9p_server *s,
                                  const uint8_t *req, uint32_t req_len,
                                  uint8_t *resp, uint32_t resp_cap,
                                  uint32_t *resp_len)
{
    if (!s || !req || !resp || !resp_len) return STM_EINVAL;
    *resp_len = 0;
    if (req_len < STM_9P_HDR_SIZE) return STM_EINVAL;

    uint32_t size = p9l_g32(req);
    if (size != req_len) return STM_EINVAL;
    uint8_t  type = req[4];
    uint16_t tag  = p9l_g16(req + 5);
    const uint8_t *body = req + STM_9P_HDR_SIZE;
    uint32_t body_len = req_len - STM_9P_HDR_SIZE;

    must_lock(&s->lock);
    stm_status rc;
    switch (type) {
    case STM_9P_TVERSION:
        rc = h_version(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TATTACH:
        rc = h_attach(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TFLUSH:
        rc = h_flush(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TWALK:
        rc = h_walk(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TWALKGETATTR:
        rc = h_walkgetattr(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TCLUNK:
        rc = h_clunk(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TGETATTR:
        rc = h_getattr(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TLOPEN:
        rc = h_lopen(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TREAD:
        rc = h_read(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TWRITE:
        rc = h_write(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TREADDIR:
        rc = h_readdir(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TLCREATE:
        rc = h_lcreate(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TMKDIR:
        rc = h_mkdir(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TLINK:
        rc = h_link(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TSYMLINK:
        rc = h_symlink(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TREADLINK:
        rc = h_readlink(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TUNLINKAT:
        rc = h_unlinkat(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TRENAMEAT:
        rc = h_renameat(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TSETATTR:
        rc = h_setattr(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TSTATFS:
        rc = h_statfs(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TFSYNC:
        rc = h_fsync(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TLOCK:
        rc = h_lock(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TGETLOCK:
        rc = h_getlock(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TXATTRWALK:
        rc = h_xattrwalk(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TXATTRCREATE:
        rc = h_xattrcreate(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TBIND:
        rc = h_bind(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TUNBIND:
        rc = h_unbind(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TSYNC:
        rc = h_sync(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TREFLINK:
        rc = h_reflink(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TFALLOCATE:
        rc = h_fallocate(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TFADVISE:
        rc = h_fadvise(s, body, body_len, tag, resp, resp_cap, resp_len);
        break;
    case STM_9P_TPIN:
    case STM_9P_TUNPIN:
        /* Pinned-snapshot read view (ARCH §3.3.2) — needs MVCC reader
         * infra in stm_fs that v2.0 doesn't have yet. Wire opcodes
         * reserved; runtime returns ENOSYS until the reader-pin API
         * lands.
         *
         * R94 P3-6 forward-note: when the implementation lands, MOVE
         * Tpin / Tunpin OUT of this reserved-opcode case and into
         * proper handler functions (h_pin / h_unpin) with explicit
         * body validation (Tpin's wire body is reserved as `fid[4]`
         * per the ARCH §3.3.2 sketch but not currently consumed —
         * the dispatcher silently ignores body bytes). The handler
         * MUST validate body_len, fid existence + kind == NODE +
         * verify_fid_fresh before accepting, matching the discipline
         * of every other fid-bound handler. */
        rc = reply_rlerror(resp, resp_cap, resp_len, tag,
                              STM_9P_ECODE_ENOSYS);
        break;
    case STM_9P_TAUTH:
        /* Stratum uses Unix-socket SO_PEERCRED for authn at the daemon
         * level. Tauth is a no-op here — return Rlerror(ENOSYS) so the
         * client falls through to Tattach with afid == NOFID. */
        rc = reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOSYS);
        break;
    default:
        /* Unimplemented .L op (Tlopen / Tlcreate / Tread / Twrite /
         * Treaddir / Tlink / Tsymlink / Tmkdir / Tunlinkat /
         * Trenameat / Treadlink / Tsetattr / Tstatfs / Tfsync /
         * Tlock / Tgetlock / Txattrwalk / Txattrcreate / Tmknod
         * / Trename / Tremove). Reply Rlerror(ENOSYS) until the
         * subsequent P9-9P-1 sub-commits enable each handler. */
        rc = reply_rlerror(resp, resp_cap, resp_len, tag, STM_9P_ECODE_ENOSYS);
        break;
    }
    must_unlock(&s->lock);
    return rc;
}
