/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_9p — P9-9P-1 substantive foundation tests for src/9p/.
 *
 * Exercises the 9P2000.L wire codec + dispatch layer against a real
 * stm_fs mount. Foundation handlers (Tversion / Tattach / Tflush /
 * Tclunk / Twalk / Tgetattr) are validated end-to-end. Subsequent
 * P9-9P-1 sub-commits add Tlopen/Tread/Twrite/Treaddir/Tlcreate/
 * Tmkdir/etc and extend this file.
 *
 * fid.tla composition: the tests bind / IO / clunk / detach against
 * the server and observe Rlerror(ESTALE) when a dataset reuse
 * cycle invalidates a fid (verifies the IOReject gate from the
 * spec).
 */
#include "tharness.h"
#include "test_fs_common.h"

#include "../src/9p/server_internal.h"

#include <stratum/9p.h>
#include <stratum/block_inject.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/dataset.h>
#include <stratum/dirent_testing.h>
#include <stratum/extent.h>
#include <stratum/inode.h>
#include <stratum/inode_testing.h>
#include <stratum/snapshot.h>
#include <stratum/super.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>
#include <stratum/types.h>

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ────────────────────────────────────────────────────────────────────── */
/* Wire helpers (mirrors src/9p/wire.h's pack/unpack — simpler local      */
/* shims here to avoid linking the private header into tests).            */
/* ────────────────────────────────────────────────────────────────────── */

static void pack_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void pack_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void pack_u64(uint8_t *p, uint64_t v) {
    pack_u32(p,     (uint32_t)v);
    pack_u32(p + 4, (uint32_t)(v >> 32));
}
static uint16_t load_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t load_u32(const uint8_t *p) {
    return (uint32_t)p[0]        | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t load_u64(const uint8_t *p) {
    return (uint64_t)load_u32(p) | ((uint64_t)load_u32(p + 4) << 32);
}

/* The qid.path of a live file of a dataset whose id is below
 * STM_9P_QID_DS_FIXED (9p.h's layout). */
static uint64_t tq(uint64_t ds, uint64_t ino)
{
    return (ds << STM_9P_QID_INO_BITS) | ino;
}

#define RBUF (256u * 1024u)

/* Pre-allocate the root directory of dataset 1 at ino=1. Uses the
 * production-shape stm_fs_init_dataset_root wrapper landed at
 * P9-9P-1a; the 9P server's Tattach binds to this. */
static void p9_alloc_root_dir(stm_fs *fs, uint64_t *out_root_ino)
{
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, /*ds=*/1u,
                                              /*mode=*/0755u,
                                              /*uid=*/0, /*gid=*/0,
                                              out_root_ino));
    STM_ASSERT_EQ(*out_root_ino, 1u);
}

/* ── request builders ────────────────────────────────────────────────── */

static uint32_t build_tversion(uint8_t *req, uint32_t msize, const char *ver)
{
    uint16_t vlen = (uint16_t)strlen(ver);
    uint8_t *p = req + 7;
    pack_u32(p, msize); p += 4;
    pack_u16(p, vlen);  p += 2;
    memcpy(p, ver, vlen); p += vlen;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TVERSION;
    pack_u16(req + 5, STM_9P_NOTAG);
    return sz;
}

static uint32_t build_tattach(uint8_t *req, uint16_t tag, uint32_t fid)
{
    /* Tattach: fid[4] afid[4] uname[s] aname[s] n_uname[4] */
    uint8_t *p = req + 7;
    pack_u32(p, fid);              p += 4;
    pack_u32(p, STM_9P_NOFID);     p += 4;
    pack_u16(p, 0); p += 2;        /* uname "" */
    pack_u16(p, 0); p += 2;        /* aname "" */
    pack_u32(p, (uint32_t)-1);     p += 4;  /* n_uname = NONUNAME */
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TATTACH;
    pack_u16(req + 5, tag);
    return sz;
}

/* Tattach variant with caller-supplied aname. Used by P9-9P-2b tests
 * to exercise namespace composition at attach time. */
static uint32_t build_tattach_with_aname(uint8_t *req, uint16_t tag,
                                            uint32_t fid, const char *aname)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);              p += 4;
    pack_u32(p, STM_9P_NOFID);     p += 4;
    pack_u16(p, 0); p += 2;        /* uname "" */
    uint16_t alen = aname ? (uint16_t)strlen(aname) : 0;
    pack_u16(p, alen); p += 2;
    if (alen) { memcpy(p, aname, alen); p += alen; }
    pack_u32(p, (uint32_t)-1);     p += 4;  /* n_uname = NONUNAME */
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TATTACH;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tflush(uint8_t *req, uint16_t tag, uint16_t oldtag)
{
    uint8_t *p = req + 7;
    pack_u16(p, oldtag); p += 2;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TFLUSH;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tclunk(uint8_t *req, uint16_t tag, uint32_t fid)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TCLUNK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_twalk(uint8_t *req, uint16_t tag,
                            uint32_t fid, uint32_t newfid,
                            uint16_t n, const char **names)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u32(p, newfid); p += 4;
    pack_u16(p, n);      p += 2;
    for (uint16_t i = 0; i < n; i++) {
        uint16_t nl = (uint16_t)strlen(names[i]);
        pack_u16(p, nl); p += 2;
        memcpy(p, names[i], nl); p += nl;
    }
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TWALK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tgetattr(uint8_t *req, uint16_t tag,
                                uint32_t fid, uint64_t mask)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid); p += 4;
    pack_u64(p, mask); p += 8;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TGETATTR;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tlopen(uint8_t *req, uint16_t tag,
                              uint32_t fid, uint32_t flags)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);   p += 4;
    pack_u32(p, flags); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TLOPEN;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tread(uint8_t *req, uint16_t tag, uint32_t fid,
                             uint64_t offset, uint32_t count)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u64(p, offset); p += 8;
    pack_u32(p, count);  p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TREAD;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_twrite(uint8_t *req, uint16_t tag, uint32_t fid,
                              uint64_t offset, const void *data, uint32_t len)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u64(p, offset); p += 8;
    pack_u32(p, len);    p += 4;
    memcpy(p, data, len); p += len;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TWRITE;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_treaddir(uint8_t *req, uint16_t tag, uint32_t fid,
                                uint64_t offset, uint32_t count)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u64(p, offset); p += 8;
    pack_u32(p, count);  p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TREADDIR;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tlcreate(uint8_t *req, uint16_t tag, uint32_t fid,
                                const char *name, uint32_t flags,
                                uint32_t mode, uint32_t gid)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid); p += 4;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl); p += 2;
    memcpy(p, name, nl); p += nl;
    pack_u32(p, flags); p += 4;
    pack_u32(p, mode);  p += 4;
    pack_u32(p, gid);   p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TLCREATE;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tmkdir(uint8_t *req, uint16_t tag, uint32_t dfid,
                              const char *name, uint32_t mode, uint32_t gid)
{
    uint8_t *p = req + 7;
    pack_u32(p, dfid); p += 4;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl); p += 2;
    memcpy(p, name, nl); p += nl;
    pack_u32(p, mode); p += 4;
    pack_u32(p, gid);  p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TMKDIR;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tsymlink(uint8_t *req, uint16_t tag, uint32_t dfid,
                                const char *name, const char *symtgt,
                                uint32_t gid)
{
    uint8_t *p = req + 7;
    pack_u32(p, dfid); p += 4;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl); p += 2;
    memcpy(p, name, nl); p += nl;
    uint16_t tl = (uint16_t)strlen(symtgt);
    pack_u16(p, tl); p += 2;
    memcpy(p, symtgt, tl); p += tl;
    pack_u32(p, gid); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TSYMLINK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_treadlink(uint8_t *req, uint16_t tag, uint32_t fid)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TREADLINK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tunlinkat(uint8_t *req, uint16_t tag, uint32_t dirfd,
                                 const char *name, uint32_t flags)
{
    uint8_t *p = req + 7;
    pack_u32(p, dirfd); p += 4;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl); p += 2;
    memcpy(p, name, nl); p += nl;
    pack_u32(p, flags); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TUNLINKAT;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_trenameat(uint8_t *req, uint16_t tag,
                                 uint32_t old_dirfid, const char *old_name,
                                 uint32_t new_dirfid, const char *new_name)
{
    uint8_t *p = req + 7;
    pack_u32(p, old_dirfid); p += 4;
    uint16_t onl = (uint16_t)strlen(old_name);
    pack_u16(p, onl); p += 2;
    memcpy(p, old_name, onl); p += onl;
    pack_u32(p, new_dirfid); p += 4;
    uint16_t nnl = (uint16_t)strlen(new_name);
    pack_u16(p, nnl); p += 2;
    memcpy(p, new_name, nnl); p += nnl;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TRENAMEAT;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tsetattr(uint8_t *req, uint16_t tag, uint32_t fid,
                                uint32_t valid, uint32_t mode,
                                uint32_t uid, uint32_t gid, uint64_t size,
                                uint64_t at_sec, uint64_t at_nsec,
                                uint64_t mt_sec, uint64_t mt_nsec)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u32(p, valid);  p += 4;
    pack_u32(p, mode);   p += 4;
    pack_u32(p, uid);    p += 4;
    pack_u32(p, gid);    p += 4;
    pack_u64(p, size);   p += 8;
    pack_u64(p, at_sec); p += 8;
    pack_u64(p, at_nsec);p += 8;
    pack_u64(p, mt_sec); p += 8;
    pack_u64(p, mt_nsec);p += 8;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TSETATTR;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tstatfs(uint8_t *req, uint16_t tag, uint32_t fid)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TSTATFS;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tlink(uint8_t *req, uint16_t tag,
                             uint32_t dfid, uint32_t fid, const char *name)
{
    uint8_t *p = req + 7;
    pack_u32(p, dfid); p += 4;
    pack_u32(p, fid);  p += 4;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl);   p += 2;
    memcpy(p, name, nl); p += nl;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TLINK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tfsync(uint8_t *req, uint16_t tag, uint32_t fid,
                              uint32_t datasync)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);      p += 4;
    pack_u32(p, datasync); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TFSYNC;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tlock(uint8_t *req, uint16_t tag, uint32_t fid,
                             uint8_t type, uint32_t flags,
                             uint64_t start, uint64_t length,
                             uint32_t proc_id, const char *cid)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);     p += 4;
    *p++ = type;
    pack_u32(p, flags);   p += 4;
    pack_u64(p, start);   p += 8;
    pack_u64(p, length);  p += 8;
    pack_u32(p, proc_id); p += 4;
    uint16_t cl = cid ? (uint16_t)strlen(cid) : 0;
    pack_u16(p, cl); p += 2;
    if (cl) { memcpy(p, cid, cl); p += cl; }
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TLOCK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tgetlock(uint8_t *req, uint16_t tag, uint32_t fid,
                               uint8_t type, uint64_t start, uint64_t length,
                               uint32_t proc_id, const char *cid)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);     p += 4;
    *p++ = type;
    pack_u64(p, start);   p += 8;
    pack_u64(p, length);  p += 8;
    pack_u32(p, proc_id); p += 4;
    uint16_t cl = cid ? (uint16_t)strlen(cid) : 0;
    pack_u16(p, cl); p += 2;
    if (cl) { memcpy(p, cid, cl); p += cl; }
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TGETLOCK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tbind(uint8_t *req, uint16_t tag,
                             uint32_t sfid, const char *name, uint8_t mode)
{
    uint8_t *p = req + 7;
    pack_u32(p, sfid); p += 4;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl); p += 2;
    memcpy(p, name, nl); p += nl;
    *p++ = mode;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TBIND;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tsync(uint8_t *req, uint16_t tag)
{
    uint32_t sz = 7;
    pack_u32(req, sz);
    req[4] = STM_9P_TSYNC;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_treflink(uint8_t *req, uint16_t tag,
                                 uint32_t src_fid, uint32_t dst_fid)
{
    uint8_t *p = req + 7;
    pack_u32(p, src_fid); p += 4;
    pack_u32(p, dst_fid); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TREFLINK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tfallocate(uint8_t *req, uint16_t tag, uint32_t fid,
                                   uint32_t flags, uint64_t offset,
                                   uint64_t length)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u32(p, flags);  p += 4;
    pack_u64(p, offset); p += 8;
    pack_u64(p, length); p += 8;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TFALLOCATE;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tfadvise(uint8_t *req, uint16_t tag, uint32_t fid,
                                 uint64_t offset, uint64_t length,
                                 uint32_t advice)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u64(p, offset); p += 8;
    pack_u64(p, length); p += 8;
    pack_u32(p, advice); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TFADVISE;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tpin(uint8_t *req, uint16_t tag)
{
    uint32_t sz = 7;
    pack_u32(req, sz);
    req[4] = STM_9P_TPIN;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tunpin(uint8_t *req, uint16_t tag)
{
    uint32_t sz = 7;
    pack_u32(req, sz);
    req[4] = STM_9P_TUNPIN;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_tunbind(uint8_t *req, uint16_t tag, const char *name)
{
    uint8_t *p = req + 7;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl); p += 2;
    memcpy(p, name, nl); p += nl;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TUNBIND;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_txattrwalk(uint8_t *req, uint16_t tag,
                                   uint32_t fid, uint32_t newfid,
                                   const char *name)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u32(p, newfid); p += 4;
    uint16_t nl = name ? (uint16_t)strlen(name) : 0;
    pack_u16(p, nl); p += 2;
    if (nl) { memcpy(p, name, nl); p += nl; }
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TXATTRWALK;
    pack_u16(req + 5, tag);
    return sz;
}

static uint32_t build_txattrcreate(uint8_t *req, uint16_t tag, uint32_t fid,
                                     const char *name, uint64_t attr_size,
                                     uint32_t flags)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid); p += 4;
    uint16_t nl = (uint16_t)strlen(name);
    pack_u16(p, nl); p += 2;
    memcpy(p, name, nl); p += nl;
    pack_u64(p, attr_size); p += 8;
    pack_u32(p, flags); p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TXATTRCREATE;
    pack_u16(req + 5, tag);
    return sz;
}

/* ── helpers ─────────────────────────────────────────────────────────── */

static stm_9p_server *make_server(stm_fs *fs)
{
    stm_9p_server *s = NULL;
    STM_ASSERT_OK(stm_9p_server_create(fs, /*root_ds=*/1u,
                                          /*uid=*/0, /*gid=*/0,
                                          STM_9P_MSIZE_DEFAULT, &s));
    return s;
}

static void do_version_attach(stm_9p_server *s, uint32_t fid)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;

    sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);

    sz = build_tattach(req, 1, fid);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);

    free(req);
    free(resp);
}

/* ── tests ───────────────────────────────────────────────────────────── */

STM_TEST(p9_version_negotiates_dotL) {
    make_tmp("9p_version");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    /* Rversion: msize[4] version[s] */
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_MSIZE_DEFAULT);
    uint16_t vlen = load_u16(resp + 11);
    STM_ASSERT_EQ(vlen, 8u);
    STM_ASSERT_MEM_EQ(resp + 13, "9P2000.L", 8);
    STM_ASSERT_EQ(stm_9p_server_msize(s), STM_9P_MSIZE_DEFAULT);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_version_rejects_legacy_9P2000) {
    make_tmp("9p_version_legacy");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    /* Rversion with "unknown" version string. */
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    uint16_t vlen = load_u16(resp + 11);
    STM_ASSERT_EQ(vlen, 7u);
    STM_ASSERT_MEM_EQ(resp + 13, "unknown", 7);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_binds_root_qid) {
    make_tmp("9p_attach");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    STM_ASSERT_EQ(root, 1u);
    stm_9p_server *s = make_server(fs);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));

    sz = build_tattach(req, 1, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);
    /* Rattach: qid[13] — type[1] + version[4] + path[8]. */
    uint8_t qtype = resp[7];
    STM_ASSERT_EQ(qtype, STM_9P_QTDIR);
    /* qid.path = ds << 48 | ino: dataset 1, ino 1 (9p.h's layout). */
    uint64_t qpath = load_u64(resp + 12);
    STM_ASSERT_EQ(qpath, tq(1u, 1u));

    /* Re-attach with the same fid must Rlerror. */
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_clunk_releases_fid) {
    make_tmp("9p_clunk");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    uint32_t sz = build_tclunk(req, 2, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    /* Second clunk on same fid must Rlerror (unknown fid). */
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_flush_no_op_reply) {
    make_tmp("9p_flush");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tflush(req, 5, /*oldtag=*/3);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFLUSH);
    STM_ASSERT_EQ(load_u32(resp), STM_9P_HDR_SIZE);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_walk_zero_components_clones_fid) {
    make_tmp("9p_walk_zero");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Twalk(fid=100, newfid=101, nwname=0). Must clone fid 100 into 101. */
    uint32_t sz = build_twalk(req, 2, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u16(resp + 7), 0u);   /* nwqid = 0 */

    /* Now Tgetattr(fid=101) must succeed since fid 101 is bound. */
    sz = build_tgetattr(req, 3, 101, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);

    /* Clunk both. */
    sz = build_tclunk(req, 4, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);
    sz = build_tclunk(req, 5, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_walk_nonexistent_returns_lerror_enoent) {
    make_tmp("9p_walk_enoent");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    const char *path[] = { "missing" };
    uint32_t sz = build_twalk(req, 2, 100, 101, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    /* Rlerror: ecode[4] — should be ENOENT (2). */
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)ENOENT);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static void wedge_on_fresh(uint64_t ds, uint64_t ino, void *arg)
{
    (void)ds; (void)ino;
    stm_fs_mark_wedged(arg);
}

/* A lookup that failed is no missing name: a client caches a missing name. */
STM_TEST(p9_walk_failed_lookup_answers_its_status) {
    make_tmp("9p_walk_failed_lookup");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    const char *path[] = { "missing" };
    uint32_t sz = build_twalk(req, 2, 100, 101, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)ENOENT);

    /* The walk's start verifies, and the fs fails under its first lookup. */
    stm_9p_server_set_fresh_hook(wedge_on_fresh, fs);
    sz = build_twalk(req, 3, 100, 101, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    stm_9p_server_set_fresh_hook(NULL, NULL);
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)EIO);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_getattr_root_returns_dir_qid) {
    make_tmp("9p_getattr");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    uint32_t sz = build_tgetattr(req, 2, 100, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    /* Rgetattr: valid[8] qid[13] mode[4] uid[4] gid[4] nlink[8]
     *            rdev[8] size[8] blksize[8] blocks[8] +
     *            atime sec/nsec mtime sec/nsec ctime sec/nsec
     *            btime sec/nsec gen[8] data_version[8].
     * Spot-check: qid_type and mode field. */
    uint8_t qtype = resp[7 + 8];     /* skip type+tag+valid -> qid */
    STM_ASSERT_EQ(qtype, STM_9P_QTDIR);
    uint32_t mode = load_u32(resp + 7 + 8 + 13);
    STM_ASSERT_EQ(mode & 0170000u, (uint32_t)S_IFDIR);
    STM_ASSERT_EQ(mode & 0777u, 0755u);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(fs_init_dataset_root_double_call_refuses_eexist) {
    /* Regression for stm_fs_init_dataset_root's STM_EEXIST refusal of
     * a second init on the same dataset. Validates the EEXIST probe
     * gate (catches the double-init mistake before it'd allocate
     * ino=2 with mode=S_IFDIR and leak as a stray dir inode). */
    make_tmp("9p_init_dup");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));

    uint64_t r = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, 1u, 0755u, 0, 0, &r));
    STM_ASSERT_EQ(r, 1u);

    /* Second call must refuse with STM_EEXIST. */
    uint64_t r2 = 0xDEADBEEFu;
    STM_ASSERT_ERR(stm_fs_init_dataset_root(fs, 1u, 0755u, 0, 0, &r2),
                   STM_EEXIST);
    STM_ASSERT_EQ(r2, 0u);   /* zero-init contract on STM_EEXIST */

    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_unsupported_op_returns_enosys) {
    make_tmp("9p_enosys");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* Tmknod — not yet implemented in this sub-commit; expects
     * Rlerror(ENOSYS). Will replace with a different unimplemented
     * op once Tmknod lands or if v2.0 stays at ENOSYS for FIFO/
     * socket/dev nodes per ARCH §11.11. */
    uint8_t *p = req + 7;
    pack_u32(p, 100); p += 4;          /* dfid */
    pack_u16(p, 1);   p += 2;          /* name "x" */
    *p++ = 'x';
    pack_u32(p, 0644); p += 4;         /* mode */
    pack_u32(p, 0);    p += 4;         /* major */
    pack_u32(p, 0);    p += 4;         /* minor */
    pack_u32(p, 0);    p += 4;         /* gid */
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TMKNOD;
    pack_u16(req + 5, 2);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)STM_9P_ECODE_ENOSYS);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── P9-9P-1b tests: Tlopen / Tread / Twrite / Treaddir ─────────────── */

/* Create a regular file under root, return child ino. */
static uint64_t mk_file(stm_fs *fs, uint64_t root, const char *name)
{
    uint64_t child = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, /*ds=*/1, root,
                                          (const uint8_t *)name,
                                          (uint8_t)strlen(name),
                                          0644u, 0, 0, &child));
    return child;
}

/* Walk fid -> name -> newfid. Returns newfid bound. */
static void walk_to(stm_9p_server *s, uint32_t src, uint32_t newfid,
                    const char *name)
{
    uint8_t req[2048], resp[2048];
    uint32_t rlen = 0;
    const char *path[] = { name };
    uint32_t sz = build_twalk(req, 100, src, newfid, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
}

STM_TEST(p9_lopen_file_for_read) {
    make_tmp("9p_lopen_read");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "hello");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "hello");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    /* Rlopen: qid[13] iounit[4]. iounit must equal msize - 7 - 4. */
    uint32_t iounit = load_u32(resp + 7 + 13);
    STM_ASSERT_EQ(iounit, STM_9P_MSIZE_DEFAULT - 7u - 4u);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_lopen_dir_with_wronly_returns_eisdir) {
    make_tmp("9p_lopen_dir_wo");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Tlopen on root fid (a dir) with O_WRONLY → EISDIR. */
    uint32_t sz = build_tlopen(req, 2, 100, STM_9P_O_WRONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EISDIR);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_lopen_dir_with_o_trunc_returns_eisdir) {
    /* R128 P1-1 (user-reported 2026-05-08): O_TRUNC on a directory
     * surfaced as EINVAL (cryptic "status=-22" client-side) when
     * stratum-fs's cmd_write fell back to lopen+TRUNC after lcreate→
     * EEXIST on a path that existed as a dir. Server now returns
     * EISDIR (POSIX-correct), letting the client distinguish "wrong
     * type at destination" from "malformed flags".
     *
     * This test pins the regression: Tlopen on root (a dir) with
     * STM_9P_O_WRONLY | STM_9P_O_TRUNC must return Rlerror EISDIR. */
    make_tmp("9p_lopen_dir_trunc");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 100,
                                  STM_9P_O_WRONLY | STM_9P_O_TRUNC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EISDIR);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_lopen_o_directory_on_file_returns_enotdir) {
    make_tmp("9p_lopen_odir_on_file");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101,
                                STM_9P_O_RDONLY | STM_9P_O_DIRECTORY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOTDIR);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_write_then_read_back) {
    make_tmp("9p_rw");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "rw");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "rw");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);

    const char *msg = "hello, world\n";
    uint32_t mlen = (uint32_t)strlen(msg);
    sz = build_twrite(req, 3, 101, 0, msg, mlen);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), mlen);

    sz = build_tread(req, 4, 101, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), mlen);
    STM_ASSERT_MEM_EQ(resp + 11, msg, mlen);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A read that fails part of the way: the error covers a few bytes of the frame,
 * and nothing of what had been read before it stays behind them. One that meets
 * bytes which are only in the buffer answers its whole span or fails, and it goes
 * in pieces of a recordsize: the biggest there is, begun off a block, takes two,
 * and the second one's extent cannot be read. */
STM_TEST(p9_a_read_that_fails_leaves_nothing_in_the_frame) {
    const uint32_t REC = 8u * 1024u * 1024u, FROM = 4095u;
    make_tmp("9p_rfail");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 64u * 1024u * 1024u;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    const uint64_t f = mk_file(fs, root, "f");
    uint8_t *in = malloc(REC + 8192u), *resp = malloc(REC), req[512];
    STM_ASSERT(in != NULL && resp != NULL);
    if (!in || !resp) { free(in); free(resp); return; }
    memset(in, 0xAB, REC + 8192u);
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, 0, in, REC));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, REC, in, 8192));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, 65536, in, 4096));

    stm_9p_server *s = NULL;
    STM_ASSERT_OK(stm_9p_server_create(fs, /*root_ds=*/1u, /*uid=*/0, /*gid=*/0, REC, &s));
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, REC, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, REC, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    sz = build_tattach(req, 1, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, REC, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);
    walk_to(s, 100, 101, "f");
    sz = build_tlopen(req, 2, 101, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, REC, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);

    struct stm_bdev *d = stm_fs_bdev_for_test(fs);
    stm_extent_record r;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(stm_fs_sync(fs)), 1, f, REC, &r));
    STM_ASSERT_EQ(r.off, (uint64_t)REC);
    const uint64_t at = stm_paddr_offset(r.paddrs[0]) * STM_UB_SIZE;
    sz = build_tread(req, 3, 101, FROM, REC);          /* as much as goes into one frame */
    for (unsigned bad = 2u; bad-- > 0u; ) {
        stm_sync_dcache_drain_for_test(stm_fs_sync(fs));
        if (bad) stm_bdev_inject_read_range(d, at, at + STM_UB_SIZE, -1, STM_EIO);
        else     stm_bdev_inject_read_range_clear(d);
        memset(resp, 0, REC);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, REC, &rlen));
        size_t left = 0;
        for (size_t b = rlen; b < REC; b++) left += resp[b] != 0u;
        STM_ASSERT_EQ(left, (size_t)0);
        STM_ASSERT_EQ(resp[4], bad ? STM_9P_RLERROR : STM_9P_RREAD);
    }
    const uint32_t got = load_u32(resp + 7);
    STM_ASSERT(FROM + got > REC);                      /* it did reach the second */
    STM_ASSERT_MEM_EQ(resp + 11, in, got);

    free(in); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A Twrite whose cover splits, on a pool with room for its first piece
 * only, answers Rwrite with the bytes that piece holds: a short write the
 * client finishes, not an error after bytes landed. x is 4 MiB then 8 MiB
 * in two extents; the write at 4 MiB - 100 covers both. */
STM_TEST(p9_a_short_write_answers_what_landed) {
    const uint64_t MIB = 1024u * 1024u;
    make_tmp("9p_short");
    stm_fs_format_opts fopts = default_format_opts();
    fopts.device_size_bytes = 48u * MIB;
    fopts.bootstrap_size_bytes = 8u * MIB;
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t x = mk_file(fs, root, "x");
    uint64_t sp = mk_file(fs, root, "s");
    uint64_t f = mk_file(fs, root, "f");
    uint8_t *big = malloc(8u * MIB);
    memset(big, 0xAB, 8u * MIB);
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 0, big, 4u * MIB));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 4u * MIB, big, 8u * MIB));
    STM_ASSERT_OK(stm_fs_write(fs, 1, sp, 0, big, 9u * MIB / 2u));
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t off = 0;
    for (size_t chunk = MIB; chunk >= 4096u; chunk /= 16u) {
        while (stm_fs_write(fs, 1, f, off, big, chunk) == STM_OK) off += chunk;
        STM_ASSERT_OK(stm_fs_commit(fs));
    }
    STM_ASSERT_OK(stm_fs_unlink(fs, 1, root, (const uint8_t *)"s", 1));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_commit(fs));

    stm_9p_server *s = NULL;
    STM_ASSERT_OK(stm_9p_server_create(fs, 1u, 0, 0, (uint32_t)(4u * MIB), &s));
    uint8_t *req = malloc(4u * MIB), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, (uint32_t)(4u * MIB), "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    sz = build_tattach(req, 1, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);
    walk_to(s, 100, 101, "x");
    sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    memset(big, 0xEE, 2u * MIB);
    sz = build_twrite(req, 3, 101, 4u * MIB - 100u, big, (uint32_t)(2u * MIB));
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), 100u);

    free(req); free(resp); free(big);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Past the largest file size is EFBIG on the wire, as on Linux: a Twrite
 * starting at it, a Tsetattr or Tfallocate ending past it. A Twrite across
 * it answers the bytes that fit. */
STM_TEST(p9_a_size_past_the_largest_file_is_efbig) {
    const uint64_t MAX = STM_FS_FILE_MAX;
    make_tmp("9p_file_max");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    uint8_t b[4096];
    memset(b, 0x5E, sizeof b);

    sz = build_twrite(req, 3, 101, MAX, b, 1u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EFBIG);
    sz = build_twrite(req, 4, 101, MAX - 100u, b, sizeof b);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), 100u);

    sz = build_tsetattr(req, 5, 101, STM_9P_SETATTR_SIZE, 0, 0, 0, MAX + 1u,
                        0, 0, 0, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EFBIG);
    sz = build_tfallocate(req, 6, 101, 0, (MAX + 1u) - 4096u, 4096u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EFBIG);
    sz = build_tfallocate(req, 7, 101, 0, (MAX + 1u) - 8192u, 4096u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFALLOCATE);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_read_with_wronly_open_returns_eacces) {
    make_tmp("9p_read_wo");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_WRONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);

    sz = build_tread(req, 3, 101, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EACCES);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_write_with_rdonly_open_returns_eacces) {
    make_tmp("9p_write_ro");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);

    sz = build_twrite(req, 3, 101, 0, "x", 1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EACCES);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_write_o_append_overrides_offset) {
    make_tmp("9p_append");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Write first chunk in O_RDWR, then re-open with O_APPEND and
     * write another chunk; the second write must land AFTER the
     * first regardless of offset arg. */
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_twrite(req, 3, 101, 0, "AAAAA", 5);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    /* Clunk + re-walk to get a fresh fid for O_APPEND open. */
    sz = build_tclunk(req, 4, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    walk_to(s, 100, 102, "f");
    sz = build_tlopen(req, 5, 102, STM_9P_O_WRONLY | STM_9P_O_APPEND);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    /* Twrite at offset=0 — O_APPEND should remap to current size = 5. */
    sz = build_twrite(req, 6, 102, 0, "BBB", 3);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), 3u);

    /* Read back to verify "AAAAABBB". */
    sz = build_tclunk(req, 7, 102);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    walk_to(s, 100, 103, "f");
    sz = build_tlopen(req, 8, 103, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tread(req, 9, 103, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), 8u);
    STM_ASSERT_MEM_EQ(resp + 11, "AAAAABBB", 8);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* The hook runs inside the first appender's write, past anything the 9P server
 * read beforehand, so a size read there is stale by exactly the second's bytes.
 * The first write holds fs->global shared there, which its own thread must not
 * take again (include/stratum/rwlock.h): the rival writes from a thread of its
 * own, as a second client would, and the hook waits for it. No writer queues on
 * fs->global here, and the first write has not pinned the file yet. */
typedef struct {
    stm_9p_server *second;
    uint32_t       fid;
    bool           fired;
    stm_status     rc;
    uint8_t        rtype;
} append_rival;

static void *append_rival_write(void *arg)
{
    append_rival *r = arg;
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_twrite(req, 20, r->fid, 0, "CCC", 3);
    r->rc = stm_9p_server_handle(r->second, req, sz, resp, RBUF, &rlen);
    r->rtype = resp[4];
    free(req);
    free(resp);
    return NULL;
}

static void append_rival_guard(uint64_t ino, void *arg)
{
    (void)ino;
    append_rival *r = arg;
    if (r->fired) return;
    r->fired = true;
    pthread_t t;
    if (pthread_create(&t, NULL, append_rival_write, r) == 0)
        (void)pthread_join(t, NULL);
}

STM_TEST(p9_a_rival_append_cannot_be_overwritten) {
    make_tmp("9p_append_rival");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *a = make_server(fs), *b = make_server(fs);
    do_version_attach(a, 100);
    do_version_attach(b, 200);
    walk_to(a, 100, 101, "f");
    walk_to(a, 100, 102, "f");
    walk_to(b, 200, 201, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(a, req, sz, resp, RBUF, &rlen));
    sz = build_twrite(req, 3, 101, 0, "AAAAA", 5);
    STM_ASSERT_OK(stm_9p_server_handle(a, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    sz = build_tlopen(req, 4, 102, STM_9P_O_WRONLY | STM_9P_O_APPEND);
    STM_ASSERT_OK(stm_9p_server_handle(a, req, sz, resp, RBUF, &rlen));
    sz = build_tlopen(req, 5, 201, STM_9P_O_WRONLY | STM_9P_O_APPEND);
    STM_ASSERT_OK(stm_9p_server_handle(b, req, sz, resp, RBUF, &rlen));

    append_rival rival = { .second = b, .fid = 201, .rc = STM_EINVAL };
    stm_fs_set_write_guard_hook_for_test(fs, append_rival_guard, &rival);
    sz = build_twrite(req, 6, 102, 0, "BBB", 3);
    STM_ASSERT_OK(stm_9p_server_handle(a, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), 3u);
    stm_fs_set_write_guard_hook_for_test(fs, NULL, NULL);
    STM_ASSERT_TRUE(rival.fired);
    STM_ASSERT_OK(rival.rc);
    STM_ASSERT_EQ(rival.rtype, STM_9P_RWRITE);

    sz = build_tread(req, 7, 101, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(a, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), 11u);
    STM_ASSERT_MEM_EQ(resp + 11, "AAAAACCCBBB", 11);

    free(req); free(resp);
    stm_9p_server_destroy(a);
    stm_9p_server_destroy(b);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

#define APPENDERS        4u
#define APPENDS_EACH   300u
#define APPEND_RECORD   32u

typedef struct {
    stm_9p_server *s;
    uint32_t       fid;
    uint32_t       who;
    stm_status     rc;
    uint32_t       bad_replies;
} appender;

/* STM_ASSERT stays on the main thread: a thread only records what it saw. */
static void *appender_thread(void *arg)
{
    appender *w = arg;
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    for (uint32_t i = 0; i < APPENDS_EACH; i++) {
        char rec[APPEND_RECORD + 1];
        (void)snprintf(rec, sizeof rec, "%c%05u%*s\n", (char)('a' + w->who), i,
                       (int)(APPEND_RECORD - 7u), "");
        uint32_t rlen = 0;
        uint32_t sz = build_twrite(req, (uint16_t)(10u + w->who), w->fid, 0, rec, APPEND_RECORD);
        stm_status rc = stm_9p_server_handle(w->s, req, sz, resp, RBUF, &rlen);
        if (rc != STM_OK) { w->rc = rc; break; }
        if (resp[4] != STM_9P_RWRITE || load_u32(resp + 7) != APPEND_RECORD) w->bad_replies++;
    }
    free(req);
    free(resp);
    return NULL;
}

STM_TEST(p9_appenders_on_many_threads_lose_nothing) {
    make_tmp("9p_append_many");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t ino = mk_file(fs, root, "log");

    appender w[APPENDERS];
    pthread_t th[APPENDERS];
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    for (uint32_t i = 0; i < APPENDERS; i++) {
        w[i] = (appender){ .s = make_server(fs), .fid = 101u, .who = i, .rc = STM_OK };
        do_version_attach(w[i].s, 100);
        walk_to(w[i].s, 100, 101, "log");
        uint32_t rlen = 0;
        uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_WRONLY | STM_9P_O_APPEND);
        STM_ASSERT_OK(stm_9p_server_handle(w[i].s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    }
    for (uint32_t i = 0; i < APPENDERS; i++)
        STM_ASSERT_EQ(pthread_create(&th[i], NULL, appender_thread, &w[i]), 0);
    for (uint32_t i = 0; i < APPENDERS; i++) {
        pthread_join(th[i], NULL);
        STM_ASSERT_OK(w[i].rc);
        STM_ASSERT_EQ(w[i].bad_replies, 0u);
    }

    size_t total = (size_t)APPENDERS * APPENDS_EACH * APPEND_RECORD;
    char *got = malloc(total + 1u);
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(fs, 1u, ino, 0, got, total + 1u, &n));
    STM_ASSERT_EQ(n, total);
    /* Each writer's records, whole and in that writer's order. */
    uint32_t next[APPENDERS] = {0};
    uint32_t damaged = 0;
    for (size_t at = 0; at + APPEND_RECORD <= n; at += APPEND_RECORD) {
        const char *r = got + at;
        uint32_t who = (uint32_t)(r[0] - 'a');
        unsigned seq = 0;
        if (who >= APPENDERS || r[APPEND_RECORD - 1u] != '\n' || sscanf(r + 1, "%5u", &seq) != 1
            || seq != next[who]) {
            damaged++;
            continue;
        }
        next[who]++;
    }
    STM_ASSERT_EQ(damaged, 0u);
    for (uint32_t i = 0; i < APPENDERS; i++)
        STM_ASSERT_EQ(next[i], APPENDS_EACH);

    free(got);
    free(req); free(resp);
    for (uint32_t i = 0; i < APPENDERS; i++)
        stm_9p_server_destroy(w[i].s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_treaddir_emits_dot_and_children) {
    make_tmp("9p_readdir");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "alpha");
    (void)mk_file(fs, root, "beta");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    uint32_t sz = build_tlopen(req, 2, 100, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);

    sz = build_treaddir(req, 3, 100, 0, 8192);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREADDIR);
    uint32_t cnt = load_u32(resp + 7);
    STM_ASSERT(cnt > 0);

    /* Walk the entries, count alpha + beta + dots. Each entry:
     *   qid[13] offset[8] type[1] name[s = u16 len + bytes]. */
    const uint8_t *q = resp + 11;
    const uint8_t *end = q + cnt;
    int seen_dot = 0, seen_dotdot = 0, seen_alpha = 0, seen_beta = 0;
    while (q < end) {
        const uint8_t *entry = q;
        if (end - entry < 13 + 8 + 1 + 2) break;
        const uint8_t *np = entry + 13 + 8 + 1;
        uint16_t nl = load_u16(np);
        if (end - np - 2 < nl) break;
        const char *nm = (const char *)(np + 2);
        if (nl == 1 && nm[0] == '.')                      seen_dot = 1;
        else if (nl == 2 && nm[0] == '.' && nm[1] == '.') seen_dotdot = 1;
        else if (nl == 5 && memcmp(nm, "alpha", 5) == 0)  seen_alpha = 1;
        else if (nl == 4 && memcmp(nm, "beta",  4) == 0)  seen_beta = 1;
        q = np + 2 + nl;
    }
    STM_ASSERT_TRUE(seen_dot);
    STM_ASSERT_TRUE(seen_dotdot);
    STM_ASSERT_TRUE(seen_alpha);
    STM_ASSERT_TRUE(seen_beta);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_tread_on_dir_returns_eisdir) {
    make_tmp("9p_read_dir");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 100, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    /* Tread on a directory fid → EISDIR (.L treats Tread/Twrite on dirs
     * as invalid; Treaddir is the dir-traversal path). */
    sz = build_tread(req, 3, 100, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EISDIR);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── P9-9P-1c tests: Tlcreate / Tmkdir / Tsymlink / Treadlink /────────── */
/*                    Tunlinkat / Trenameat                                */

STM_TEST(p9_lcreate_creates_and_repurposes_fid) {
    make_tmp("9p_lcreate");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Walk-clone the dir fid first (so Tlcreate's repurpose doesn't
     * lose the dir reference). */
    uint32_t sz = build_twalk(req, 2, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 3, 101, "newfile", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);

    /* fid 101 now points at the new file. Twrite + Tread roundtrip. */
    sz = build_twrite(req, 4, 101, 0, "hello", 5);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    sz = build_tread(req, 5, 101, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), 5u);
    STM_ASSERT_MEM_EQ(resp + 11, "hello", 5);

    /* The original fid 100 should still be the root dir — verify
     * Twalk to "newfile" succeeds. */
    walk_to(s, 100, 102, "newfile");

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_mkdir_creates_subdir) {
    make_tmp("9p_mkdir");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tmkdir(req, 2, 100, "subdir", 0755, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);
    STM_ASSERT_EQ(resp[7], STM_9P_QTDIR);    /* qid.type = dir */

    /* fid 100 still points at root — walk into the new subdir. */
    walk_to(s, 100, 101, "subdir");

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_symlink_then_readlink_roundtrip) {
    make_tmp("9p_symlink");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    const char *target = "/etc/passwd";
    uint32_t sz = build_tsymlink(req, 2, 100, "mylink", target, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSYMLINK);
    STM_ASSERT_EQ(resp[7], STM_9P_QTSYMLINK);

    walk_to(s, 100, 101, "mylink");
    sz = build_treadlink(req, 3, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREADLINK);
    uint16_t tlen = load_u16(resp + 7);
    STM_ASSERT_EQ(tlen, (uint16_t)strlen(target));
    STM_ASSERT_MEM_EQ(resp + 9, target, tlen);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_unlinkat_removes_file) {
    make_tmp("9p_unlinkat");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "victim");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tunlinkat(req, 2, 100, "victim", 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RUNLINKAT);

    /* Walk should now fail with ENOENT. */
    const char *path[] = { "victim" };
    sz = build_twalk(req, 3, 100, 101, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_unlinkat_at_removedir_removes_dir) {
    make_tmp("9p_unlinkat_dir");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tmkdir(req, 2, 100, "dustbin", 0755, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);

    /* Tunlinkat WITHOUT AT_REMOVEDIR refuses dir → fs returns
     * STM_EISDIR (POSIX unlink-on-dir behavior). */
    sz = build_tunlinkat(req, 3, 100, "dustbin", 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EISDIR);

    /* WITH AT_REMOVEDIR succeeds. */
    sz = build_tunlinkat(req, 4, 100, "dustbin", STM_9P_AT_REMOVEDIR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RUNLINKAT);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_renameat_within_same_dir) {
    make_tmp("9p_renameat");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "old");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_trenameat(req, 2, 100, "old", 100, "new");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RRENAMEAT);

    /* Old name gone, new name present. */
    const char *old_path[] = { "old" };
    sz = build_twalk(req, 3, 100, 101, 1, old_path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    walk_to(s, 100, 102, "new");

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── P9-9P-1d tests: Tsetattr / Tstatfs / Tfsync / Tlock / Tgetlock ──── */

STM_TEST(p9_setattr_chmod_via_valid_mask) {
    make_tmp("9p_setattr_chmod");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Set mode to 0600. */
    uint32_t sz = build_tsetattr(req, 2, 101,
                                  STM_9P_SETATTR_MODE,
                                  /*mode=*/0600,
                                  0, 0, 0, 0, 0, 0, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSETATTR);

    /* Verify via Tgetattr. */
    sz = build_tgetattr(req, 3, 101, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    /* Skip header(7) + valid(8) + qid(13) → mode at offset 7+8+13 = 28. */
    uint32_t mode = load_u32(resp + 28);
    STM_ASSERT_EQ(mode & 0777u, 0600u);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_setattr_size_truncates_file) {
    make_tmp("9p_setattr_size");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Open + write some bytes first. */
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_twrite(req, 3, 101, 0, "ABCDE", 5);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    /* Now truncate via Tsetattr SIZE. */
    sz = build_tsetattr(req, 4, 101,
                        STM_9P_SETATTR_SIZE,
                        0, 0, 0, /*size=*/2, 0, 0, 0, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSETATTR);
    /* Read back — should be 2 bytes "AB". */
    sz = build_tread(req, 5, 101, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), 2u);
    STM_ASSERT_MEM_EQ(resp + 11, "AB", 2);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_setattr_size_on_dir_returns_einval) {
    make_tmp("9p_setattr_size_dir");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Tsetattr SIZE on root fid (a dir) → EINVAL. */
    uint32_t sz = build_tsetattr(req, 2, 100,
                                  STM_9P_SETATTR_SIZE,
                                  0, 0, 0, 0, 0, 0, 0, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Tsetattr times (9P2000.L): a time in the mask takes the client's sec/nsec
 * with its _SET bit and the server's clock without; a time not in the mask
 * is left as it is NOW, not as the handler's earlier snapshot had it. */
struct p9_ut { uint64_t as, ms, cs; uint32_t an, mn, cn; };

static struct p9_ut p9_ut_read(stm_fs *fs, uint64_t ino)
{
    struct stm_inode_value v = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, ino, &v));
    struct p9_ut t = {
        stm_load_le64(v.si_atime_sec), stm_load_le64(v.si_mtime_sec),
        stm_load_le64(v.si_ctime_sec),
        stm_load_le32(v.si_atime_nsec), stm_load_le32(v.si_mtime_nsec),
        stm_load_le32(v.si_ctime_nsec),
    };
    return t;
}

static void p9_ut_nap(void)
{
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 5000000 };
    nanosleep(&ts, NULL);
}

STM_TEST(p9_setattr_time_set_bits_choose_client_or_server_clock) {
    make_tmp("9p_setattr_times");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t f = mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tsetattr(req, 2, 101,
                                  STM_9P_SETATTR_ATIME | STM_9P_SETATTR_ATIME_SET |
                                  STM_9P_SETATTR_MTIME | STM_9P_SETATTR_MTIME_SET,
                                  0, 0, 0, 0, 100, 5, 200, 6);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSETATTR);
    struct p9_ut set = p9_ut_read(fs, f);
    STM_ASSERT_EQ(set.as, 100u); STM_ASSERT_EQ(set.an, 5u);
    STM_ASSERT_EQ(set.ms, 200u); STM_ASSERT_EQ(set.mn, 6u);

    /* Without the _SET bits the wire's times are not the answer. */
    p9_ut_nap();
    sz = build_tsetattr(req, 3, 101,
                        STM_9P_SETATTR_ATIME | STM_9P_SETATTR_MTIME,
                        0, 0, 0, 0, 7, 8, 9, 10);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSETATTR);
    struct p9_ut now = p9_ut_read(fs, f);
    STM_ASSERT_EQ(now.as, now.cs); STM_ASSERT_EQ(now.an, now.cn);
    STM_ASSERT_EQ(now.ms, now.cs); STM_ASSERT_EQ(now.mn, now.cn);
    STM_ASSERT_TRUE(now.cs > set.cs || (now.cs == set.cs && now.cn > set.cn));

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_setattr_atime_with_size_keeps_the_truncates_mtime) {
    make_tmp("9p_setattr_size_atime");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t f = mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_twrite(req, 3, 101, 0, "ABCDE", 5);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tsetattr(req, 4, 101,
                        STM_9P_SETATTR_MTIME | STM_9P_SETATTR_MTIME_SET,
                        0, 0, 0, 0, 0, 0, 200, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSETATTR);
    STM_ASSERT_EQ(p9_ut_read(fs, f).ms, 200u);

    /* One request: truncate (stamps mtime) and set atime. */
    p9_ut_nap();
    sz = build_tsetattr(req, 5, 101,
                        STM_9P_SETATTR_SIZE |
                        STM_9P_SETATTR_ATIME | STM_9P_SETATTR_ATIME_SET,
                        0, 0, 0, /*size=*/2, 100, 0, 0, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSETATTR);
    struct p9_ut post = p9_ut_read(fs, f);
    STM_ASSERT_EQ(post.as, 100u); STM_ASSERT_EQ(post.an, 0u);
    STM_ASSERT_TRUE(post.ms > 200u);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_setattr_wide_nsec_refused_before_it_narrows) {
    make_tmp("9p_setattr_nsec");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t f = mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    struct p9_ut pre = p9_ut_read(fs, f);
    /* 2^32 + 5 narrows to a valid 5; 1e9 is out of range as it stands. */
    const uint64_t bad[] = { (1ull << 32) + 5u, 1000000000u };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint32_t sz = build_tsetattr(req, 2, 101,
                                      STM_9P_SETATTR_ATIME | STM_9P_SETATTR_ATIME_SET,
                                      0, 0, 0, 0, 100, bad[i], 0, 0);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
        STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);
        sz = build_tsetattr(req, 3, 101,
                            STM_9P_SETATTR_MTIME | STM_9P_SETATTR_MTIME_SET,
                            0, 0, 0, 0, 0, 0, 100, bad[i]);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
        STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);
    }
    struct p9_ut post = p9_ut_read(fs, f);
    STM_ASSERT_EQ(post.as, pre.as); STM_ASSERT_EQ(post.an, pre.an);
    STM_ASSERT_EQ(post.ms, pre.ms); STM_ASSERT_EQ(post.mn, pre.mn);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A bad time refuses the whole request: the size and mode arms that come
 * first in the handler must not have run. */
STM_TEST(p9_setattr_bad_nsec_refuses_before_any_arm) {
    make_tmp("9p_setattr_nsec_whole");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t f = mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_twrite(req, 3, 101, 0, "ABCDE", 5);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    struct stm_inode_value v0 = {0};
    STM_ASSERT_OK(stm_fs_stat(fs, 1, f, &v0));
    STM_ASSERT_EQ(stm_load_le64(v0.si_size), 5u);
    uint32_t mode0 = stm_load_le32(v0.si_mode);
    struct p9_ut pre = p9_ut_read(fs, f);

    const uint32_t tbits[] = {
        STM_9P_SETATTR_ATIME | STM_9P_SETATTR_ATIME_SET,
        STM_9P_SETATTR_MTIME | STM_9P_SETATTR_MTIME_SET,
    };
    for (size_t i = 0; i < sizeof(tbits) / sizeof(tbits[0]); i++) {
        p9_ut_nap();
        sz = build_tsetattr(req, 4, 101,
                            STM_9P_SETATTR_SIZE | STM_9P_SETATTR_MODE | tbits[i],
                            0600, 0, 0, /*size=*/2,
                            100, i == 0 ? 1000000000u : 0,
                            200, i == 1 ? 1000000000u : 0);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
        STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);
        struct stm_inode_value v = {0};
        STM_ASSERT_OK(stm_fs_stat(fs, 1, f, &v));
        STM_ASSERT_EQ(stm_load_le64(v.si_size), 5u);
        STM_ASSERT_EQ(stm_load_le32(v.si_mode), mode0);
        struct p9_ut post = p9_ut_read(fs, f);
        STM_ASSERT_EQ(post.ms, pre.ms); STM_ASSERT_EQ(post.mn, pre.mn);
        STM_ASSERT_EQ(post.cs, pre.cs); STM_ASSERT_EQ(post.cn, pre.cn);
    }

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_statfs_returns_stratum_magic) {
    make_tmp("9p_statfs");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tstatfs(req, 2, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSTATFS);
    /* Rstatfs: type[4] bsize[4] blocks[8] bfree[8] bavail[8] files[8]
     *            ffree[8] fsid[8] namelen[4] */
    uint32_t type = load_u32(resp + 7);
    STM_ASSERT_EQ(type, 0x53545241u);   /* "STRA" */
    uint32_t bsize = load_u32(resp + 11);
    STM_ASSERT_EQ(bsize, 4096u);
    /* namelen at offset 7+4+4+8+8+8+8+8+8 = 63. */
    uint32_t namelen = load_u32(resp + 63);
    STM_ASSERT_EQ(namelen, STM_9P_NAME_MAX);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Statfs leaves out what buffered writes hold: bfree is free less the
 * reservation, bavail less the slop too. */
STM_TEST(p9_statfs_leaves_out_the_dirty_reservation) {
    make_tmp("9p_statfs_res");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t f = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, root, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &f));
    static uint8_t blk[8192];
    memset(blk, 0x42, sizeof blk);
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, 0, blk, sizeof blk));
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, 1, f, 1u << 20, blk, 4096u));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.data_dirty_reserved_blocks > 0u);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tstatfs(req, 2, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSTATFS);
    /* type[4] bsize[4] blocks[8] bfree[8] bavail[8], from offset 7 */
    STM_ASSERT_EQ(load_u64(resp + 23),
                  st.data_free_blocks - st.data_dirty_reserved_blocks);
    STM_ASSERT_EQ(load_u64(resp + 31), st.data_avail_blocks);
    STM_ASSERT_TRUE(st.data_avail_blocks <
                    st.data_free_blocks - st.data_dirty_reserved_blocks);
    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_fsync_returns_rfsync) {
    make_tmp("9p_fsync");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tfsync(req, 2, 100, /*datasync=*/0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFSYNC);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_lock_acquire_and_release) {
    make_tmp("9p_lock");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Acquire WRLCK on [0, 100). */
    uint32_t sz = build_tlock(req, 2, 101,
                                STM_9P_LOCK_TYPE_WRLCK, 0,
                                0, 100, 1234, "client_a");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    /* Release. */
    sz = build_tlock(req, 3, 101,
                      STM_9P_LOCK_TYPE_UNLCK, 0,
                      0, 100, 1234, "client_a");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A client_id claiming more than the frame holds is a malformed frame. It takes
 * no lock: read as empty, it would count against no share. */
STM_TEST(p9_lock_truncated_client_id_refused) {
    make_tmp("9p_lock_trunc");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlock(req, 2, 101, STM_9P_LOCK_TYPE_WRLCK, 0, 0, 1, 1, "abc");
    pack_u16(req + 36, 40);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EPROTO);

    /* The control: the same frame, intact. */
    sz = build_tlock(req, 3, 101, STM_9P_LOCK_TYPE_WRLCK, 0, 0, 1, 1, "abc");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A string claiming more than its frame holds is malformed, whichever message
 * carries it, and an empty one is not. Each frame's intact twin is the control. */
STM_TEST(p9_truncated_strings_refused) {
    make_tmp("9p_trunc_str");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    uint32_t sz = build_tattach(req, 2, 200);   /* uname at 15, aname at 17 */
    pack_u16(req + 15, 4000);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EPROTO);
    sz = build_tattach(req, 3, 200);
    pack_u16(req + 17, 4000);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EPROTO);
    sz = build_tattach(req, 4, 200);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);

    sz = build_tgetlock(req, 5, 101, STM_9P_LOCK_TYPE_WRLCK, 0, 0, 1, "abc");
    pack_u16(req + 32, 40);                     /* client_id */
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EPROTO);
    sz = build_tgetlock(req, 6, 101, STM_9P_LOCK_TYPE_WRLCK, 0, 0, 1, "abc");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETLOCK);

    sz = build_txattrwalk(req, 7, 101, 102, "user.x");
    pack_u16(req + 15, 400);                    /* name */
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EPROTO);
    sz = build_txattrwalk(req, 8, 101, 102, "user.x");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT(!(resp[4] == STM_9P_RLERROR && load_u32(resp + 7) == STM_9P_ECODE_EPROTO));

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Tlock's client_id decides whose share of the lock table its records count
 * against: one id's records stop at STM_LOCK_MAX_PER_CLIENT, across fids, and
 * neither another id nor an empty one is held up by that. */
STM_TEST(p9_lock_client_id_bound) {
    make_tmp("9p_lock_client");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    const uint32_t fids = STM_LOCK_MAX_PER_CLIENT / STM_LOCK_MAX_PER_OWNER;
    for (uint32_t f = 0; f <= fids; f++) walk_to(s, 100, 200 + f, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;
    for (uint32_t f = 0; f < fids; f++) {
        for (uint32_t i = 0; i < STM_LOCK_MAX_PER_OWNER; i++) {
            sz = build_tlock(req, 2, 200 + f, STM_9P_LOCK_TYPE_RDLCK, 0,
                             2u * i, 1, 1, "7");
            STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
            STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
            STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);
        }
    }

    /* A fresh fid, inside its own bound: the identity's share is the limit. */
    sz = build_tlock(req, 3, 200 + fids, STM_9P_LOCK_TYPE_RDLCK, 0, 0, 1, 1, "7");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOLCK);

    /* The same fid under another id, then under none. */
    sz = build_tlock(req, 3, 200 + fids, STM_9P_LOCK_TYPE_RDLCK, 0, 0, 1, 1, "8");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);
    sz = build_tlock(req, 3, 200 + fids, STM_9P_LOCK_TYPE_RDLCK, 0, 2, 1, 1, "");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    /* An unlock names no one and gives back what it drops. */
    sz = build_tlock(req, 4, 200, STM_9P_LOCK_TYPE_UNLCK, 0, 0, 1, 1, "");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    sz = build_tlock(req, 5, 200 + fids, STM_9P_LOCK_TYPE_RDLCK, 0, 4, 1, 1, "7");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_lock_blocked_on_conflict) {
    make_tmp("9p_lock_conflict");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");
    walk_to(s, 100, 102, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* fid 101 acquires WRLCK on [0, 100). */
    uint32_t sz = build_tlock(req, 2, 101,
                                STM_9P_LOCK_TYPE_WRLCK, 0,
                                0, 100, 1, "a");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    /* fid 102 tries WRLCK on overlapping range — different owner_id
     * (different fid → different lock_owner_base+fid), should BLOCK. */
    sz = build_tlock(req, 3, 102,
                      STM_9P_LOCK_TYPE_WRLCK, STM_9P_LOCK_FLAG_BLOCK,
                      50, 100, 2, "b");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_BLOCKED);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Through the wire: a downgrade admits another fid's read lock, a
 * two-byte unlock frees two one-byte locks, and Rgetlock answers with
 * the conflicting lock's own type and range (not the query's). */
STM_TEST(p9_lock_posix_ranges_and_getlock_reports_the_conflict) {
    make_tmp("9p_lock_ranges");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");
    walk_to(s, 100, 102, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;
#define LOCK(fid, ty, st, ln, want) do {                                     \
        sz = build_tlock(req, 2, (fid), (ty), 0, (st), (ln), 1, "c");         \
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));  \
        STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);                                \
        STM_ASSERT_EQ(resp[7], (want));                                      \
    } while (0)
    LOCK(101, STM_9P_LOCK_TYPE_WRLCK, 0, 100, STM_9P_LOCK_SUCCESS);
    LOCK(102, STM_9P_LOCK_TYPE_RDLCK, 0, 100, STM_9P_LOCK_BLOCKED);
    /* the downgrade replaces fid 101's write lock */
    LOCK(101, STM_9P_LOCK_TYPE_RDLCK, 0, 100, STM_9P_LOCK_SUCCESS);
    LOCK(102, STM_9P_LOCK_TYPE_RDLCK, 0, 100, STM_9P_LOCK_SUCCESS);
    LOCK(102, STM_9P_LOCK_TYPE_UNLCK, 0, 0, STM_9P_LOCK_SUCCESS);
    /* two one-byte write locks, one two-byte unlock */
    LOCK(101, STM_9P_LOCK_TYPE_WRLCK, 200, 1, STM_9P_LOCK_SUCCESS);
    LOCK(101, STM_9P_LOCK_TYPE_WRLCK, 201, 1, STM_9P_LOCK_SUCCESS);
    LOCK(101, STM_9P_LOCK_TYPE_UNLCK, 200, 2, STM_9P_LOCK_SUCCESS);
    LOCK(102, STM_9P_LOCK_TYPE_WRLCK, 200, 2, STM_9P_LOCK_SUCCESS);
#undef LOCK
    /* fid 101 holds a read lock on [0,100); a write query over [50,150)
     * from fid 102 reports it as it is */
    sz = build_tgetlock(req, 3, 102, STM_9P_LOCK_TYPE_WRLCK, 50, 100, 7, "q");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_TYPE_RDLCK);
    STM_ASSERT_EQ(load_u64(resp + 8), 0u);
    STM_ASSERT_EQ(load_u64(resp + 16), 100u);
    /* F_GETLK with F_UNLCK is EINVAL */
    sz = build_tgetlock(req, 4, 102, STM_9P_LOCK_TYPE_UNLCK, 0, 0, 7, "q");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* An open fid admits exactly one walk: a zero-name clone into a new
 * fid. The clone is unopened and is a second lock owner on the file;
 * clunking it drops only its own locks. A named walk from an open fid
 * and an in-place clone of one stay EINVAL. */
STM_TEST(p9_open_fid_clones_into_a_second_lock_owner) {
    make_tmp("9p_open_clone");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;
    const char *fname[] = { "f" };
    sz = build_tlopen(req, 2, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);

    /* an in-place clone of the open fid is refused */
    sz = build_twalk(req, 3, 101, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    /* a named walk from an open directory is refused; the same walk from
     * the unopened root binds (the control one variable away) */
    sz = build_twalk(req, 4, 100, 110, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlopen(req, 5, 110, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    sz = build_twalk(req, 6, 110, 111, 1, fname);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);
    sz = build_twalk(req, 7, 100, 111, 1, fname);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u16(resp + 7), 1u);

    /* the clone of the open file binds, unopened */
    sz = build_twalk(req, 8, 101, 102, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u16(resp + 7), 0u);
    sz = build_tread(req, 9, 102, 0, 16);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    sz = build_tread(req, 10, 101, 0, 16);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);

#define LOCK(fid, ty, st, ln, want) do {                                     \
        sz = build_tlock(req, 11, (fid), (ty), 0, (st), (ln), 1, "c");        \
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));  \
        STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);                                \
        STM_ASSERT_EQ(resp[7], (want));                                      \
    } while (0)
    /* the open fid and its clone are two owners */
    LOCK(101, STM_9P_LOCK_TYPE_WRLCK, 0, 10, STM_9P_LOCK_SUCCESS);
    LOCK(102, STM_9P_LOCK_TYPE_WRLCK, 0, 10, STM_9P_LOCK_BLOCKED);
    LOCK(102, STM_9P_LOCK_TYPE_WRLCK, 20, 10, STM_9P_LOCK_SUCCESS);
    LOCK(101, STM_9P_LOCK_TYPE_RDLCK, 20, 10, STM_9P_LOCK_BLOCKED);
    /* clunking the clone drops its locks and none of the open fid's */
    sz = build_tclunk(req, 12, 102);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);
    LOCK(101, STM_9P_LOCK_TYPE_RDLCK, 20, 10, STM_9P_LOCK_SUCCESS);
    LOCK(111, STM_9P_LOCK_TYPE_RDLCK, 0, 10, STM_9P_LOCK_BLOCKED);
#undef LOCK

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_lock_released_on_clunk) {
    make_tmp("9p_lock_clunk");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* fid 101 acquires WRLCK. */
    uint32_t sz = build_tlock(req, 2, 101,
                                STM_9P_LOCK_TYPE_WRLCK, 0,
                                0, 100, 1, "a");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    /* Clunk — must release the lock (composes locks.tla::ReleaseOwner +
     * fid.tla::Clunk's lock-release-on-clunk). */
    sz = build_tclunk(req, 3, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    /* A fresh fid must now be able to acquire the same range. */
    walk_to(s, 100, 102, "f");
    sz = build_tlock(req, 4, 102,
                      STM_9P_LOCK_TYPE_WRLCK, 0,
                      0, 100, 2, "b");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── P9-9P-1e tests: Txattrwalk / Txattrcreate ───────────────────────── */

STM_TEST(p9_xattrcreate_then_xattrwalk_value_roundtrip) {
    make_tmp("9p_xattr_rt");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Txattrcreate fid=101 name="user.color" size=4 flags=0 →
     * fid 101 becomes a WRITE aux fid. */
    uint32_t sz = build_txattrcreate(req, 2, 101, "user.color", 4, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRCREATE);
    /* Twrite the value bytes. */
    sz = build_twrite(req, 3, 101, 0, "blue", 4);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    /* Tclunk commits. */
    sz = build_tclunk(req, 4, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    /* Re-walk + Txattrwalk to read the value back. */
    walk_to(s, 100, 102, "f");
    sz = build_txattrwalk(req, 5, 102, 103, "user.color");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRWALK);
    /* Rxattrwalk: size[8] — should be 4. */
    uint64_t size = load_u64(resp + 7);
    STM_ASSERT_EQ(size, 4u);

    /* Tread on the aux fid streams the value bytes. */
    sz = build_tread(req, 6, 103, 0, 64);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), 4u);
    STM_ASSERT_MEM_EQ(resp + 11, "blue", 4);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_xattrwalk_list_returns_names) {
    make_tmp("9p_xattr_list");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");
    /* Pre-set two xattrs via the fs API so listxattr has names. */
    uint64_t fino = 0;
    STM_ASSERT_OK(stm_fs_lookup(fs, 1, root,
                                     (const uint8_t *)"f", 1, &fino));
    bool replaced = false;
    STM_ASSERT_OK(stm_fs_setxattr(fs, 1, fino,
                                       (const uint8_t *)"user.a", 6,
                                       (const uint8_t *)"X", 1, 0, &replaced));
    STM_ASSERT_OK(stm_fs_setxattr(fs, 1, fino,
                                       (const uint8_t *)"user.b", 6,
                                       (const uint8_t *)"Y", 1, 0, &replaced));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Txattrwalk with empty name → LIST aux fid. */
    uint32_t sz = build_txattrwalk(req, 2, 101, 102, "");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRWALK);
    uint64_t total = load_u64(resp + 7);
    STM_ASSERT(total > 0);

    /* Tread streams the names buffer (NUL-separated). */
    sz = build_tread(req, 3, 102, 0, 1024);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    uint32_t got = load_u32(resp + 7);
    STM_ASSERT_EQ((uint64_t)got, total);

    /* Verify "user.a" and "user.b" are both present in the buffer. */
    int has_a = 0, has_b = 0;
    const char *p = (const char *)(resp + 11);
    const char *end = p + got;
    while (p < end) {
        size_t len = strnlen(p, (size_t)(end - p));
        if (len == 6 && memcmp(p, "user.a", 6) == 0) has_a = 1;
        if (len == 6 && memcmp(p, "user.b", 6) == 0) has_b = 1;
        p += len + 1;          /* skip NUL */
    }
    STM_ASSERT_TRUE(has_a);
    STM_ASSERT_TRUE(has_b);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_xattrcreate_short_write_discards) {
    make_tmp("9p_xattr_short");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Txattrcreate announces 4 bytes but client clunks after 2 →
     * commit must NOT happen. */
    uint32_t sz = build_txattrcreate(req, 2, 101, "user.short", 4, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRCREATE);
    sz = build_twrite(req, 3, 101, 0, "AB", 2);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    sz = build_tclunk(req, 4, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    /* Re-walk + Txattrwalk for the value should fail with ENODATA
     * since the short-write was discarded. */
    walk_to(s, 100, 102, "f");
    sz = build_txattrwalk(req, 5, 102, 103, "user.short");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENODATA);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── R92 regression tests ────────────────────────────────────────────── */

STM_TEST(p9_r92_p1_1_two_servers_independent_lock_owners) {
    /* Two servers on the same fs; each acquires a WRLCK on the same
     * (ino, range) via different fid values. Pre-fix the additive
     * lock_owner_base allowed cross-server fid values to alias to the
     * SAME owner_id; one server's clunk would silently release the
     * other's locks. Post-fix server-shifted base + OR composition
     * makes (server, fid) → owner_id a bijection. */
    make_tmp("9p_r92_two_servers");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *sa = make_server(fs);
    stm_9p_server *sb = make_server(fs);
    do_version_attach(sa, 100);
    do_version_attach(sb, 100);
    walk_to(sa, 100, 200, "f");
    walk_to(sb, 100, 200, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    /* Server A's fid 200 acquires WRLCK on [0, 100). */
    uint32_t sz = build_tlock(req, 2, 200,
                                STM_9P_LOCK_TYPE_WRLCK, 0,
                                0, 100, 1, "a");
    STM_ASSERT_OK(stm_9p_server_handle(sa, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    /* Server B's fid 200 acquires WRLCK on the SAME range. Pre-fix:
     * same fid value + colliding owner-id namespace would let
     * stm_lock_acquire's same-owner-stack admit this. Post-fix:
     * different server_idx makes the owner_ids disjoint, so this
     * conflicts and returns BLOCKED. */
    sz = build_tlock(req, 3, 200,
                      STM_9P_LOCK_TYPE_WRLCK, 0,
                      0, 100, 2, "b");
    STM_ASSERT_OK(stm_9p_server_handle(sb, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_BLOCKED);

    free(req); free(resp);
    stm_9p_server_destroy(sa);
    stm_9p_server_destroy(sb);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_r92_p1_2_readdir_truncated_count_no_drops) {
    /* Pre-fix: when Treaddir's count budget runs out mid-batch the
     * cursor was already advanced past un-emitted entries, dropping
     * them. Post-fix: BATCH=1 + cursor rewind on no-room; multiple
     * Treaddirs at successive offsets cover EVERY entry exactly once. */
    make_tmp("9p_r92_readdir_trunc");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    /* Create 8 files. With STM_9P_QID_SIZE+8+1+2+name_len ≈ 30 bytes
     * per entry (+ "." and "..") and `count` = 64, ~2 entries fit
     * per Treaddir — exercises the truncate path. */
    char name[8];
    for (int i = 0; i < 8; i++) {
        snprintf(name, sizeof name, "f%d", i);
        (void)mk_file(fs, root, name);
    }

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 100, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));

    /* Iteratively Treaddir with count=64 until we get an empty reply.
     * Sum the unique names and verify we see "." + ".." + 8 files
     * (10 total) with no duplicates. */
    int seen_dot = 0, seen_dotdot = 0;
    int seen_files = 0;
    char seen_file_marks[8] = {0};
    uint64_t offset = 0;
    int iterations = 0;
    while (iterations < 50) {
        sz = build_treaddir(req, (uint16_t)(10 + iterations), 100,
                             offset, /*count=*/64);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RREADDIR);
        uint32_t cnt = load_u32(resp + 7);
        if (cnt == 0) break;
        const uint8_t *q = resp + 11;
        const uint8_t *end = q + cnt;
        uint64_t last_offset = 0;
        while (q < end) {
            const uint8_t *entry = q;
            if (end - entry < 13 + 8 + 1 + 2) break;
            uint64_t entry_offset = load_u64(entry + 13);
            const uint8_t *np = entry + 13 + 8 + 1;
            uint16_t nl = load_u16(np);
            if (end - np - 2 < nl) break;
            const char *nm = (const char *)(np + 2);
            if (nl == 1 && nm[0] == '.')                      seen_dot++;
            else if (nl == 2 && nm[0] == '.' && nm[1] == '.') seen_dotdot++;
            else if (nl == 2 && nm[0] == 'f') {
                int idx = nm[1] - '0';
                if (idx >= 0 && idx < 8) {
                    seen_file_marks[idx]++;
                    seen_files++;
                }
            }
            last_offset = entry_offset;
            q = np + 2 + nl;
        }
        offset = last_offset;
        iterations++;
    }
    /* Each entry seen exactly once, and all 8 files plus . and ..
     * accounted for. */
    STM_ASSERT_EQ(seen_dot,    1);
    STM_ASSERT_EQ(seen_dotdot, 1);
    STM_ASSERT_EQ(seen_files,  8);
    for (int i = 0; i < 8; i++) STM_ASSERT_EQ(seen_file_marks[i], 1);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_r92_p2_1_xattrcreate_releases_locks_on_clunk) {
    /* Pre-fix: fid_release_locked checked kind == NODE before calling
     * stm_fs_release_lock_owner. A fid that held byte-range locks
     * then got REPURPOSED into AUX_XATTR via Txattrcreate would skip
     * the lock release at clunk. Post-fix: release fires
     * unconditionally regardless of kind. */
    make_tmp("9p_r92_xattr_locks");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* Acquire a WRLCK. */
    uint32_t sz = build_tlock(req, 2, 101,
                                STM_9P_LOCK_TYPE_WRLCK, 0,
                                0, 100, 1, "a");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    /* Repurpose the fid via Txattrcreate. */
    sz = build_txattrcreate(req, 3, 101, "user.x", 1, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRCREATE);
    sz = build_twrite(req, 4, 101, 0, "Z", 1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tclunk(req, 5, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    /* The lock should have been released at clunk. Verify via a
     * fresh fid that can acquire the same range. */
    walk_to(s, 100, 102, "f");
    sz = build_tlock(req, 6, 102,
                      STM_9P_LOCK_TYPE_WRLCK, 0,
                      0, 100, 2, "b");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);

    /* Bonus: the lock-table count must be exactly 1 (the new acquire) —
     * the old lock from fid 101 should be gone. */
    size_t ncount = 0;
    STM_ASSERT_OK(stm_fs_lock_count(fs, &ncount));
    STM_ASSERT_EQ(ncount, 1u);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── P9-9P-2: per-connection namespace composition (Tbind / Tunbind) ─── */
/*                                                                         */
/* Composes against `specs/namespace.tla`. Each test enumerates one     */
/* observable consequence of the spec's invariants. The four buggy        */
/* variants in namespace.tla (BuggyGlobalBindings / BuggyDetachLeaks /    */
/* BuggyUnbindCrosstalk / BuggyLookupCrosstalk) describe the canonical    */
/* failure modes a reviewer must see ruled out — these tests demonstrate */
/* the healthy spec's expected behavior.                                   */

/* Helper: bind sfid → target with REPLACE; expect Rbind. */
static void do_bind(stm_9p_server *s, uint32_t sfid, const char *target)
{
    uint8_t  req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tbind(req, 200, sfid, target, STM_9P_BIND_REPLACE);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RBIND);
}

/* Helper: unbind target; expect Rrunbind. */
static void do_unbind(stm_9p_server *s, const char *target)
{
    uint8_t  req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tunbind(req, 201, target);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RUNBIND);
}

STM_TEST(p9_bind_walk_routes_to_source) {
    /* Bind /alias to a SUBDIR's ino; subsequently Twalk("alias") from
     * the connection root yields a qid whose path matches the SUBDIR's
     * (ds, ino), not the underlying root's missing "alias" entry.
     * Demonstrates the lookup gate consults s->bindings before stm_fs. */
    make_tmp("9p_bind_routes");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    /* Create /sub on disk to use as the source. */
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, /*ds=*/1, root,
                                  (const uint8_t *)"sub", 3, 0755u, 0, 0,
                                  &sub_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    /* Walk to /sub on a clone fid 101 — that fid carries (ds=1, ino=sub_ino). */
    walk_to(s, 100, 101, "sub");

    /* Bind /alias → fid 101's source. */
    do_bind(s, 101, "/alias");

    /* Now Twalk("alias") from the root fid 100; expect Rwalk with one
     * qid whose path = qid_path(1, sub_ino). */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "alias" };
    uint32_t sz = build_twalk(req, 1, 100, 102, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    /* Rwalk: nwqid[2] qid*[13]. */
    uint16_t nwqid = load_u16(resp + 7);
    STM_ASSERT_EQ(nwqid, 1u);
    uint64_t expected_path = tq(1u, sub_ino);
    /* qid layout: type[1] version[4] path[8]. */
    uint64_t got_path = load_u64(resp + 9 + 1 + 4);
    STM_ASSERT_EQ(got_path, expected_path);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_bind_walk_through_into_source_tree) {
    /* Bind /alias → /sub. Create /sub/inner on disk. Walk from root
     * via "alias" then "inner" should resolve all components: the
     * first hits the binding (lands at sub), the second walks `inner`
     * relative to sub via stm_fs_lookup. Two qids returned. */
    make_tmp("9p_bind_walk_through");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));
    uint64_t inner_ino = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, sub_ino,
                                          (const uint8_t *)"inner", 5,
                                          0644u, 0, 0, &inner_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "sub");
    do_bind(s, 101, "/alias");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "alias", "inner" };
    uint32_t sz = build_twalk(req, 1, 100, 102, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint16_t nwqid = load_u16(resp + 7);
    STM_ASSERT_EQ(nwqid, 2u);
    /* Second qid path = qid_path(1, inner_ino). */
    uint64_t got_path =
        load_u64(resp + 9 + STM_9P_QID_SIZE + 1 + 4);
    uint64_t expected =
        tq(1u, inner_ino);
    STM_ASSERT_EQ(got_path, expected);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_unbind_clears_route) {
    /* After Tbind /alias then Tunbind /alias, Twalk("alias") falls
     * through to stm_fs_lookup and returns ENOENT (no underlying
     * "alias" entry at root). Demonstrates ns_bindings_unset correctly
     * removes the entry. */
    make_tmp("9p_unbind_clears");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "sub");
    do_bind(s, 101, "/alias");
    do_unbind(s, "/alias");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "alias" };
    uint32_t sz = build_twalk(req, 1, 100, 102, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    /* ENOENT — partial walk with 0 components, returns Rlerror. */
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_unbind_unknown_returns_enoent) {
    /* Tunbind on a target with no current binding → ENOENT. */
    make_tmp("9p_unbind_unknown");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tunbind(req, 1, "/nonexistent");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_bind_canonicalizes_target) {
    /* "/home/../home" canonicalizes to "/home"; subsequent
     * Tunbind("/home") finds it (proves the same canonical key was
     * stored at Bind time and at Unbind lookup time). */
    make_tmp("9p_bind_canon");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "sub");

    /* Bind under non-canonical form. */
    do_bind(s, 101, "/home/../home");
    /* Unbind under canonical form — must succeed. */
    do_unbind(s, "/home");

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_bind_rejects_relative_target) {
    /* Tbind with a non-absolute target → EINVAL (canonicalizer
     * rejects paths that don't start with '/'). */
    make_tmp("9p_bind_rel");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tbind(req, 1, 100, "home", STM_9P_BIND_REPLACE);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_bind_union_modes_unsupported) {
    /* UNION_OVER and UNION_UNDER are reserved on the wire but
     * unsupported at v2.0 — server returns ENOTSUP. The spec
     * (namespace.tla) currently models REPLACE only; promising to
     * implement union semantics that the spec doesn't cover would
     * leak undefined behavior. */
    make_tmp("9p_bind_union");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tbind(req, 1, 100, "/home", STM_9P_BIND_UNION_OVER);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOTSUP);

    sz = build_tbind(req, 2, 100, "/home", STM_9P_BIND_UNION_UNDER);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOTSUP);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_bind_cap_enforced) {
    /* Sequentially bind STM_9P_MAX_BINDINGS distinct paths — every one
     * must succeed. The (cap+1)-th distinct path must fail with
     * EOVERFLOW (BindCapBound invariant from namespace.tla). */
    make_tmp("9p_bind_cap");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t  req[1024], resp[1024];
    uint32_t rlen = 0;
    char     path[64];
    /* Use the root fid (100) as the source for every binding — same
     * source ino across distinct target paths is fine; namespace.tla
     * keys bindings on the path. */
    for (uint32_t i = 0; i < STM_9P_MAX_BINDINGS; i++) {
        snprintf(path, sizeof path, "/p%u", i);
        uint32_t sz = build_tbind(req, (uint16_t)i, 100, path,
                                    STM_9P_BIND_REPLACE);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp,
                                              &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RBIND);
    }
    /* (cap+1)-th distinct binding triggers EOVERFLOW. */
    snprintf(path, sizeof path, "/over");
    uint32_t sz = build_tbind(req, 999, 100, path, STM_9P_BIND_REPLACE);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EOVERFLOW);

    /* But REPLACE on a path already in the table still succeeds (it
     * doesn't grow the table). */
    sz = build_tbind(req, 1000, 100, "/p0", STM_9P_BIND_REPLACE);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RBIND);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_two_servers_isolated_bindings) {
    /* Two server instances on the same fs. Bind /alias on s1; s2's
     * Twalk("alias") returns ENOENT — proving s2 does NOT see s1's
     * binding. Composes against namespace.tla::LookupReflectsOwn-
     * Bindings + BindingsMatchAuthored — cross-connection isolation
     * is structural. */
    make_tmp("9p_two_servers_iso");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));

    stm_9p_server *s1 = make_server(fs);
    stm_9p_server *s2 = make_server(fs);
    do_version_attach(s1, 100);
    do_version_attach(s2, 100);
    walk_to(s1, 100, 101, "sub");
    do_bind(s1, 101, "/alias");

    /* s2 doesn't see /alias. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "alias" };
    uint32_t sz = build_twalk(req, 1, 100, 102, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s2, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    /* s1's view is unchanged — its /alias binding still routes. */
    sz = build_twalk(req, 2, 100, 102, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s1, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);

    stm_9p_server_destroy(s1);
    stm_9p_server_destroy(s2);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_bind_replace_overwrites_source) {
    /* Tbind on a path that's already bound replaces the source. The
     * spec's `Bind` action uses functional update on bindings[c][p],
     * which in the impl means: same path key, new (ds, ino) value. */
    make_tmp("9p_bind_replace");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t a_ino = 0, b_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"a", 1,
                                  0755u, 0, 0, &a_ino));
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"b", 1,
                                  0755u, 0, 0, &b_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "a");
    walk_to(s, 100, 102, "b");

    do_bind(s, 101, "/alias");
    /* Re-bind /alias to the other source. Should succeed (same path
     * key), now routes to b. */
    do_bind(s, 102, "/alias");

    /* Twalk("alias") from root must yield b_ino. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "alias" };
    uint32_t sz = build_twalk(req, 1, 100, 103, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint64_t got_path = load_u64(resp + 9 + 1 + 4);
    uint64_t expected = tq(1u, b_ino);
    STM_ASSERT_EQ(got_path, expected);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_bind_with_unknown_sfid_returns_ebadf) {
    /* Tbind with a sfid the server hasn't bound → EBADF (no fid table
     * slot). fid.tla::IOReject precondition — every operation that
     * names a fid must validate the fid is bound + fresh. */
    make_tmp("9p_bind_badfid");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tbind(req, 1, /*sfid=*/4242, "/home",
                                STM_9P_BIND_REPLACE);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EBADF);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_walk_double_dot_through_binding) {
    /* With /alias bound to /sub (which contains "inner"), Twalk
     * sequence "alias" → "inner" → ".." should land back at /alias
     * (which routes to sub via the binding). The test verifies that
     * the cumulative ns_path drives the binding lookup and that ".."
     * doesn't leak through the binding into the source's parent. */
    make_tmp("9p_walk_dotdot");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));
    uint64_t inner_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, sub_ino,
                                  (const uint8_t *)"inner", 5,
                                  0755u, 0, 0, &inner_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "sub");
    do_bind(s, 101, "/alias");

    /* Walk "alias" → "inner" → "..". Three components: the third
     * component canonicalizes /alias/inner/.. to /alias, which fires
     * the binding and lands at sub_ino (NOT at sub's parent in the
     * underlying tree). */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "alias", "inner", ".." };
    uint32_t sz = build_twalk(req, 1, 100, 102, 3, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint16_t nwqid = load_u16(resp + 7);
    STM_ASSERT_EQ(nwqid, 3u);
    /* Third qid path = qid_path(1, sub_ino) — the binding fired again
     * on the canonicalized "/alias" path. */
    uint64_t got_path =
        load_u64(resp + 9 + 2 * STM_9P_QID_SIZE + 1 + 4);
    uint64_t expected =
        tq(1u, sub_ino);
    STM_ASSERT_EQ(got_path, expected);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── P9-9P-2b: aname-based namespace composition at Tattach ─────────── */

/* Helper: do version + custom-aname attach; expect Rattach. */
static void do_version_attach_aname(stm_9p_server *s, uint32_t fid,
                                       const char *aname)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;
    sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    sz = build_tattach_with_aname(req, 1, fid, aname);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);
    free(req); free(resp);
}

STM_TEST(p9_attach_aname_default_slash_is_default) {
    /* aname = "/" must be equivalent to aname = "" — both bind the
     * root fid to the dataset's root inode. */
    make_tmp("9p_aname_slash");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach_aname(s, 100, "/");

    /* Stat the root fid; ino must equal 1. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tgetattr(req, 2, 100, STM_9P_GETATTR_INO);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    /* Rgetattr's qid is at offset 7 (header) + 8 (valid). */
    uint64_t qid_path_v = load_u64(resp + 7 + 8 + 1 + 4);
    STM_ASSERT_EQ(qid_path_v, tq(1u, 1u));

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_abs_path_chroots) {
    /* aname = "/sub" (with /sub a real directory) — root fid binds to
     * sub_ino, ns_path = "/" so subsequent Twalk("inner") looks up
     * "inner" inside sub_ino. */
    make_tmp("9p_aname_abs");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));
    uint64_t inner_ino = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, sub_ino,
                                          (const uint8_t *)"inner", 5,
                                          0644u, 0, 0, &inner_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach_aname(s, 100, "/sub");

    /* Stat root fid: qid path == qid_path(1, sub_ino). */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tgetattr(req, 2, 100, STM_9P_GETATTR_INO);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    uint64_t qid_path_v = load_u64(resp + 7 + 8 + 1 + 4);
    STM_ASSERT_EQ(qid_path_v, tq(1u, sub_ino));

    /* Twalk("inner") from this fid resolves to inner_ino. */
    const char *path[] = { "inner" };
    sz = build_twalk(req, 3, 100, 101, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint16_t nwqid = load_u16(resp + 7);
    STM_ASSERT_EQ(nwqid, 1u);
    uint64_t got_path = load_u64(resp + 9 + 1 + 4);
    STM_ASSERT_EQ(got_path, tq(1u, inner_ino));

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_abs_path_unknown_returns_enoent) {
    /* aname = "/nope" — walk fails → Rlerror(ENOENT). */
    make_tmp("9p_aname_unknown");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    sz = build_tattach_with_aname(req, 1, 100, "/nope");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_ds_selects_child_dataset) {
    /* TLY-A5b (#827b-beta): aname = "ds:<name>" binds the connection root to a
     * CHILD dataset's root inode (the per-user encrypted home). Create child
     * "home1", init its root (ino 1), attach "ds:home1" -> the root fid's qid
     * path must encode the child dataset (tq(child_ds, 1)), NOT the server
     * root dataset. */
    make_tmp("9p_aname_ds");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    uint64_t child_ds = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, "home1", &child_ds));
    STM_ASSERT(child_ds != 0u && child_ds != 1u);
    uint64_t child_root_ino = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, child_ds, 0700u, 1000u, 1000u,
                                              &child_root_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach_aname(s, 100, "ds:home1");

    /* Stat root fid: qid path == tq(child_ds, child_root_ino). */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tgetattr(req, 2, 100, STM_9P_GETATTR_INO);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    uint64_t qid_path_v = load_u64(resp + 7 + 8 + 1 + 4);
    STM_ASSERT_EQ(qid_path_v,
                  tq(child_ds, child_root_ino));

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_ds_unknown_returns_enoent) {
    /* aname = "ds:nope" with no such child dataset -> Rlerror(ENOENT). The
     * proxy's --datasets-allowed is the FIRST gate (a foreign name never
     * reaches the coord); this is the coord's own fail-closed on a name that
     * resolves to no present child. */
    make_tmp("9p_aname_ds_unknown");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    sz = build_tattach_with_aname(req, 1, 100, "ds:nope");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_ds_empty_name_returns_einval) {
    /* #828 B-F3: aname = "ds:" (alen==3, empty child name) must be rejected at
     * the dispatch -- the ANAME_DATASET guard is `alen >= 4`, so "ds:" falls
     * through to EINVAL. Proves there is no empty-name path (and no `alen - 3`
     * underflow) into the child-dataset resolver. */
    make_tmp("9p_aname_ds_empty");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    sz = build_tattach_with_aname(req, 1, 100, "ds:");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_spec_seeds_bindings) {
    /* aname = "spec:/sub=/alias" — bind /alias → /sub at attach time;
     * subsequent Twalk("alias") routes to sub_ino. */
    make_tmp("9p_aname_spec");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach_aname(s, 100, "spec:/sub=/alias");

    /* Twalk("alias") routes to sub. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "alias" };
    uint32_t sz = build_twalk(req, 1, 100, 101, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint64_t got_path = load_u64(resp + 9 + 1 + 4);
    STM_ASSERT_EQ(got_path, tq(1u, sub_ino));

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_spec_multi_entry) {
    /* aname = "spec:/a=/x,/b=/y" — TWO bindings installed. */
    make_tmp("9p_aname_spec_multi");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t a_ino = 0, b_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"a", 1,
                                  0755u, 0, 0, &a_ino));
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"b", 1,
                                  0755u, 0, 0, &b_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach_aname(s, 100, "spec:/a=/x,/b=/y");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    /* /x → a_ino. */
    const char *p1[] = { "x" };
    uint32_t sz = build_twalk(req, 1, 100, 101, 1, p1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u64(resp + 9 + 1 + 4),
                   tq(1u, a_ino));
    /* /y → b_ino. */
    const char *p2[] = { "y" };
    sz = build_twalk(req, 2, 100, 102, 1, p2);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u64(resp + 9 + 1 + 4),
                   tq(1u, b_ino));

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_spec_partial_failure_rolls_back) {
    /* aname = "spec:/a=/x,/nope=/y" — second entry fails (source
     * doesn't exist) → Tattach fails; the first entry MUST be rolled
     * back so the connection ends with no bindings (the server
     * itself is also released, which is the natural Rlerror outcome,
     * but the rollback assertion is on the underlying spec semantics). */
    make_tmp("9p_aname_spec_rollback");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t a_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"a", 1,
                                  0755u, 0, 0, &a_ino));

    stm_9p_server *s = make_server(fs);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    sz = build_tattach_with_aname(req, 1, 100, "spec:/a=/x,/nope=/y");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    /* Re-attach with empty aname; then verify /x is NOT bound (the
     * earlier rollback worked) — Twalk("x") falls through to root's
     * stm_fs_lookup, which has no "x" entry → ENOENT. */
    sz = build_tattach_with_aname(req, 2, 100, "");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);
    const char *p1[] = { "x" };
    sz = build_twalk(req, 3, 100, 101, 1, p1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_relative_returns_einval) {
    /* aname = "relative" or "tank/foo" — multi-dataset routing not
     * supported at v2.0 (single root dataset; no name table). EINVAL. */
    make_tmp("9p_aname_relative");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    sz = build_tattach_with_aname(req, 1, 100, "tank/home/alice");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_attach_aname_spec_malformed_returns_einval) {
    /* spec entries must have an '=' separator; "spec:/foo" (no '=')
     * → EINVAL. */
    make_tmp("9p_aname_spec_bad");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    sz = build_tattach_with_aname(req, 1, 100, "spec:/foo");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_destroy_clears_bindings_no_leak) {
    /* Bind multiple targets, then destroy the server. Under ASan / a
     * leak detector this is a heap-leak check on the bindings
     * cleanup path — namespace.tla::DetachClears.
     * Without ASan the test still validates that destroy works after
     * a populated bindings table (no double-free, no stuck mutex). */
    make_tmp("9p_destroy_leak");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    /* 5 bindings — exercises both the initial allocation and the
     * geometric grow-by-2x path (cap progression 8 covers 5 entries). */
    char path[64];
    for (uint32_t i = 0; i < 5u; i++) {
        snprintf(path, sizeof path, "/m%u", i);
        do_bind(s, 100, path);
    }
    stm_9p_server_destroy(s);

    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── R93 regression tests ─────────────────────────────────────────── */

/* R93 P1-1: Tlcreate / Tmkdir / Twalk / Tsetattr / etc on a fid that
 * was Txattrcreate-repurposed (kind = AUX_XATTR) must be refused with
 * EINVAL, not silently misroute as a confused-deputy. */
STM_TEST(p9_r93_p1_1_tlcreate_on_xattr_fid_refuses) {
    make_tmp("9p_r93_p1_1");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    /* Clone the root fid into 101 via 0-component Twalk; this leaves
     * fid 101 bound to root (kind = NODE) ready for Txattrcreate. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_twalk(req, 1, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);

    /* Txattrcreate on fid 101: kind flips to AUX_XATTR. */
    uint8_t *p = req + 7;
    pack_u32(p, 101);             p += 4;
    uint16_t nl = (uint16_t)strlen("user.malicious");
    pack_u16(p, nl);              p += 2;
    memcpy(p, "user.malicious", nl); p += nl;
    pack_u64(p, 4u);              p += 8;   /* attr_size = 4 */
    pack_u32(p, 0u);              p += 4;   /* flags = 0 */
    sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TXATTRCREATE;
    pack_u16(req + 5, 2);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRCREATE);

    /* Tlcreate on fid 101 (now AUX_XATTR) MUST be refused with EINVAL,
     * not silently route the attacker's xattr-buf to the new file. */
    sz = build_tlcreate(req, 3, 101, "newfile", STM_9P_O_RDWR, 0644u, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    /* Twalk on fid 101 (AUX_XATTR) MUST be refused with EINVAL. */
    sz = build_twalk(req, 4, 101, 102, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R93 P2-1: Tattach spec rollback must restore in-place REPLACE on
 * pre-existing bindings. Reproducer:
 *   1. Tbind /x → a.   (bindings[0] = (/x, a))
 *   2. Tattach with spec "/b=/x,/nope=/y" — first entry REPLACEs
 *      /x → b in-place; second fails (ENOENT). Rollback must restore
 *      /x → a, NOT leave /x → b. */
STM_TEST(p9_r93_p2_1_attach_spec_rollback_restores_in_place_replace) {
    make_tmp("9p_r93_p2_1");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t a_ino = 0, b_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"a", 1,
                                  0755u, 0, 0, &a_ino));
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"b", 1,
                                  0755u, 0, 0, &b_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "a");
    do_bind(s, 101, "/x");

    /* Now Tattach a SECOND time with a spec that REPLACEs /x then
     * fails. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tattach_with_aname(req, 1, 200,
                                              "spec:/b=/x,/nope=/y");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    /* Walk "x" from fid=100: must still route to a_ino (not b_ino). */
    const char *path[] = { "x" };
    sz = build_twalk(req, 2, 100, 102, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint64_t got_path = load_u64(resp + 9 + 1 + 4);
    uint64_t expected = tq(1u, a_ino);
    STM_ASSERT_EQ(got_path, expected);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R93 P3-1: Twalk with ".." or "." canonicalizes correctly even
 * without a coincidental binding hit. ".." at root clamps; ".."
 * deeper pops a component. */
STM_TEST(p9_r93_p3_1_walk_dotdot_at_root_clamps) {
    make_tmp("9p_r93_p3_1_root");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    /* Twalk(".." from root): nwqid = 1, qid path = root. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { ".." };
    uint32_t sz = build_twalk(req, 1, 100, 101, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint16_t nwqid = load_u16(resp + 7);
    STM_ASSERT_EQ(nwqid, 1u);
    uint64_t got_path = load_u64(resp + 9 + 1 + 4);
    STM_ASSERT_EQ(got_path, tq(1u, 1u));

    /* Twalk("." from root): same. */
    const char *path2[] = { "." };
    sz = build_twalk(req, 2, 100, 102, 1, path2);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    nwqid = load_u16(resp + 7);
    STM_ASSERT_EQ(nwqid, 1u);
    got_path = load_u64(resp + 9 + 1 + 4);
    STM_ASSERT_EQ(got_path, tq(1u, 1u));

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_r93_p3_1_walk_dotdot_pops_component) {
    /* /sub exists; Twalk("sub", "..") from root must produce 2 qids
     * with the second pointing at root_ino — no binding involved. */
    make_tmp("9p_r93_p3_1_pop");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { "sub", ".." };
    uint32_t sz = build_twalk(req, 1, 100, 101, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    uint16_t nwqid = load_u16(resp + 7);
    STM_ASSERT_EQ(nwqid, 2u);
    /* Second qid path must equal root. */
    uint64_t got_path =
        load_u64(resp + 9 + STM_9P_QID_SIZE + 1 + 4);
    STM_ASSERT_EQ(got_path, tq(1u, 1u));

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R93 P3-2: trailing-comma in Tattach spec must produce EINVAL. */
STM_TEST(p9_r93_p3_2_attach_spec_trailing_comma_rejected) {
    make_tmp("9p_r93_p3_2");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t a_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"a", 1,
                                  0755u, 0, 0, &a_ino));

    stm_9p_server *s = make_server(fs);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    sz = build_tattach_with_aname(req, 1, 100, "spec:/a=/x,");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R93 P3-4: Tversion abandons every fid AND clears bindings. */
STM_TEST(p9_r93_p3_4_tversion_clears_bindings) {
    make_tmp("9p_r93_p3_4");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t sub_ino = 0;
    STM_ASSERT_OK(stm_fs_mkdir(fs, 1, root, (const uint8_t *)"sub", 3,
                                  0755u, 0, 0, &sub_ino));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "sub");
    do_bind(s, 101, "/alias");

    /* Re-Tversion + Tattach. The /alias binding from the prior
     * session must NOT survive — Twalk("alias") returns ENOENT. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);

    sz = build_tattach(req, 2, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);

    const char *path[] = { "alias" };
    sz = build_twalk(req, 3, 100, 102, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOENT);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── P9-9P-3: Stratum extensions (Tsync / Treflink / Tfallocate /     ── */
/*             Tfadvise) — pass-through wrappers over stm_fs_*.       ── */

STM_TEST(p9_sync_returns_rsync) {
    /* Tsync wraps stm_fs_commit; success is just an Rsync echo. */
    make_tmp("9p_sync");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tsync(req, 1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RSYNC);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_reflink_clones_src_to_dst) {
    /* Create src with content; create empty dst; Treflink(src, dst);
     * Tread on dst returns the same bytes. */
    make_tmp("9p_reflink");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    /* src file with 4 KiB of content — must exceed STM_INODE_INLINE_MAX
     * (100 B) so the file is stored as extents (stm_fs_reflink refuses
     * inline-source per its R82 P0-1 / inline-source-caveat docstring). */
    uint64_t src_ino = mk_file(fs, root, "src");
    uint8_t src_buf[4096];
    for (size_t i = 0; i < sizeof src_buf; i++) src_buf[i] = (uint8_t)(i & 0xFF);
    STM_ASSERT_OK(stm_fs_write(fs, 1, src_ino, 0, src_buf, sizeof src_buf));
    /* dst stays empty. */
    uint64_t dst_ino __attribute__((unused)) = mk_file(fs, root, "dst");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "src");
    walk_to(s, 100, 102, "dst");

    /* Treflink(101, 102). */
    uint8_t req[8192], resp[8192];
    uint32_t rlen = 0;
    uint32_t sz = build_treflink(req, 1, 101, 102);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREFLINK);

    /* Open dst RO and read 4 KiB — must match src_buf. */
    sz = build_tlopen(req, 2, 102, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    sz = build_tread(req, 3, 102, 0, sizeof src_buf);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    uint32_t count = load_u32(resp + 7);
    STM_ASSERT_EQ(count, (uint32_t)sizeof src_buf);
    STM_ASSERT_MEM_EQ(resp + 11, src_buf, sizeof src_buf);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_reflink_refuses_aux_xattr_fid) {
    /* If src fid has been Txattrcreate-repurposed, Treflink → EINVAL.
     * Verifies the kind == NODE gate (R93 P1-1 carryover). */
    make_tmp("9p_reflink_aux");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "src");
    (void)mk_file(fs, root, "dst");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "src");
    walk_to(s, 100, 102, "dst");
    /* Repurpose fid 101 to AUX_XATTR_WRITE. */
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint8_t *p = req + 7;
    pack_u32(p, 101);             p += 4;
    uint16_t nl = (uint16_t)strlen("user.x");
    pack_u16(p, nl);              p += 2;
    memcpy(p, "user.x", nl);      p += nl;
    pack_u64(p, 4u);              p += 8;
    pack_u32(p, 0u);              p += 4;
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TXATTRCREATE;
    pack_u16(req + 5, 1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRCREATE);

    /* Now Treflink(101=AUX, 102=NODE) → EINVAL. */
    sz = build_treflink(req, 2, 101, 102);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_fallocate_zero_range) {
    /* Create file with content, then fallocate(ZERO_RANGE) over part
     * of it; subsequent Tread of that range returns zero bytes (size
     * preserved). */
    make_tmp("9p_fallocate_zero");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t f_ino = mk_file(fs, root, "f");
    /* 4 KiB content — exceeds STM_INODE_INLINE_MAX (100 B) so a real
     * extent gets recorded, which is what ZERO_RANGE operates on. */
    uint8_t content[4096];
    for (size_t i = 0; i < sizeof content; i++) content[i] = (uint8_t)('a' + (i % 26));
    STM_ASSERT_OK(stm_fs_write(fs, 1, f_ino, 0, content, sizeof content));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t req[8192], resp[8192];
    uint32_t rlen = 0;
    /* Tfallocate(101, ZERO_RANGE, off=0, len=4096) — full-extent zero.
     * This pattern matches test_fs_phase8::fs_p7b_fallocate_zero_range_*
     * which exercises the same wrapper at the fs layer. Subsequent read
     * returns all zeros (extent dropped → sparse read). */
    uint32_t sz = build_tfallocate(req, 1, 101,
                                      STM_9P_FALLOC_FL_ZERO_RANGE,
                                      0u, sizeof content);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFALLOCATE);

    /* Open RO + Tread the full range — every byte must be zero. */
    sz = build_tlopen(req, 2, 101, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    sz = build_tread(req, 3, 101, 0, sizeof content);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    uint32_t count = load_u32(resp + 7);
    STM_ASSERT_EQ(count, (uint32_t)sizeof content);
    uint8_t zeros[4096] = {0};
    STM_ASSERT_MEM_EQ(resp + 11, zeros, sizeof content);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_fallocate_invalid_flag_returns_einval) {
    /* Tfallocate with a flag bit outside STM_FS_FALLOC_MASK → EINVAL. */
    make_tmp("9p_fallocate_inv");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tfallocate(req, 1, 101, /*flags=*/0xFFFFu,
                                      /*off=*/0, /*len=*/100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_fadvise_normal_returns_rfadvise) {
    /* Tfadvise is advisory; any valid combination must succeed. */
    make_tmp("9p_fadvise");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tfadvise(req, 1, 101, /*off=*/0, /*len=*/4096,
                                    STM_9P_FADV_SEQUENTIAL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFADVISE);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_fadvise_invalid_advice_returns_einval) {
    /* Advice values outside the canonical set → EINVAL via stm_fs. */
    make_tmp("9p_fadvise_inv");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tfadvise(req, 1, 101, 0, 4096, /*advice=*/99u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_pin_unpin_return_enosys) {
    /* Tpin / Tunpin reserved for future MVCC reader-pin support; v2.0
     * returns ENOSYS so wire opcodes are stable but unimplemented. */
    make_tmp("9p_pin_enosys");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tpin(req, 1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOSYS);

    sz = build_tunpin(req, 2);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOSYS);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── R94 regression tests ─────────────────────────────────────────── */

/* R94 P3-2: Treflink with src_fid == dst_fid must refuse with EINVAL.
 * stm_fs_reflink at the fs layer self-checks for src==dst; the wire
 * wrapper forwards the EINVAL. Pins the wire-error mapping so a
 * future fs-layer regression in this corner is caught at the 9P
 * boundary. */
STM_TEST(p9_r94_p3_2_reflink_src_eq_dst_returns_einval) {
    make_tmp("9p_r94_p3_2");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    /* Treflink(101, 101): same fid both sides → EINVAL. */
    uint32_t sz = build_treflink(req, 1, 101, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R94 P3-3: Treflink against a non-empty dst must refuse with EEXIST.
 * stm_fs_reflink contract requires "caller MUST clear dst first";
 * non-empty dst → STM_EEXIST → wire EEXIST. */
STM_TEST(p9_r94_p3_3_reflink_non_empty_dst_returns_eexist) {
    make_tmp("9p_r94_p3_3");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    /* Both src and dst have extent content (4 KiB each, same value
     * pattern). dst already has data → reflink refuses. */
    uint64_t src_ino = mk_file(fs, root, "src");
    uint64_t dst_ino = mk_file(fs, root, "dst");
    uint8_t buf[4096];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)(i & 0xFF);
    STM_ASSERT_OK(stm_fs_write(fs, 1, src_ino, 0, buf, sizeof buf));
    STM_ASSERT_OK(stm_fs_write(fs, 1, dst_ino, 0, buf, sizeof buf));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "src");
    walk_to(s, 100, 102, "dst");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_treflink(req, 1, 101, 102);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EEXIST);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R94 P3-4a: Tsync on a wedged fs returns EIO. */
STM_TEST(p9_r94_p3_4_sync_on_wedged_returns_eio) {
    make_tmp("9p_r94_p3_4_wedged");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    stm_fs_mark_wedged(fs);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tsync(req, 1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EIO);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R94 P3-4b: Tsync on a read-only mount returns EROFS. */
STM_TEST(p9_r94_p3_4_sync_on_readonly_returns_erofs) {
    make_tmp("9p_r94_p3_4_ro");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    /* Pre-init root dir under RW so the fs has a valid root. */
    stm_fs_mount_opts rw = rw_mount_opts();
    stm_fs *fs_rw = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &rw, &fs_rw));
    uint64_t root = 0;
    p9_alloc_root_dir(fs_rw, &root);
    STM_ASSERT_OK(stm_fs_unmount(fs_rw));

    /* Re-mount RO. */
    stm_fs_mount_opts ro = rw_mount_opts();
    ro.read_only = true;
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &ro, &fs));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tsync(req, 1);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EROFS);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* R94 P3-5: Tfallocate with PUNCH_HOLE missing the required KEEP_SIZE
 * companion flag must refuse with EINVAL (fs-layer combination check).
 * Per stm_fs_fallocate: PUNCH_HOLE without KEEP_SIZE → STM_EINVAL. */
STM_TEST(p9_r94_p3_5_fallocate_punch_without_keep_size_returns_einval) {
    make_tmp("9p_r94_p3_5");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");

    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    /* PUNCH_HOLE alone (no KEEP_SIZE) — EINVAL at the fs layer. */
    uint32_t sz = build_tfallocate(req, 1, 101,
                                      STM_9P_FALLOC_FL_PUNCH_HOLE,
                                      0u, 4096u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ──────────────────────────────────────────────────────────────────── */
/* P9-LIB-1d-link: h_link / Tlink server-side tests.                    */
/* ──────────────────────────────────────────────────────────────────── */

/* Tlink round-trip: lcreate file, walk to it, Tlink to a new name.
 * The new name resolves to the same inode (same qid path). */
STM_TEST(p9_link_round_trip) {
    make_tmp("9p_link_rt");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* lcreate src.txt via Twalk-clone fid 100 → 101 then Tlcreate. */
    uint32_t sz = build_twalk(req, 1, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);

    sz = build_tlcreate(req, 2, 101, "src.txt", 0u /*flags*/,
                         0644u /*mode*/, 0u /*gid*/);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);

    /* Clunk src fid + walk fresh fid 102 to src.txt. */
    sz = build_tclunk(req, 3, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    walk_to(s, 100, 102, "src.txt");

    /* Tlink: dfid=100, fid=102, name="link.txt" → success (no body). */
    sz = build_tlink(req, 4, 100, 102, "link.txt");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLINK);

    /* Walk to "link.txt" → 103. Verify same qid as src (path equality). */
    walk_to(s, 100, 103, "link.txt");
    sz = build_tgetattr(req, 5, 102, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    /* nlink at body+8+13+12 = +33 (valid[8] + qid[13] + mode/uid/gid[12]). */
    uint64_t nlink = load_u64(resp + 7 + 33);
    STM_ASSERT_EQ(nlink, 2u);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Tlink on a directory → STM_9P_ECODE_EPERM (POSIX rejects
 * hardlinks-on-dirs). */
STM_TEST(p9_link_on_directory_eperm) {
    make_tmp("9p_link_dir");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* mkdir "subdir". */
    uint32_t sz = build_tmkdir(req, 1, 100, "subdir", 0755u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);

    /* Walk to subdir → fid 101. */
    walk_to(s, 100, 101, "subdir");

    /* Tlink fid=101 (dir) into root with name "alias" → EPERM. */
    sz = build_tlink(req, 2, 100, 101, "alias");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EPERM);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Tlink with name that already exists in the parent → EEXIST. */
STM_TEST(p9_link_eexist_when_target_exists) {
    make_tmp("9p_link_eexist");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* lcreate src.txt + dup.txt (both via temporary fid 101). */
    uint32_t sz = build_twalk(req, 1, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 2, 101, "src.txt", 0u, 0644u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tclunk(req, 3, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));

    sz = build_twalk(req, 4, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 5, 101, "dup.txt", 0u, 0644u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tclunk(req, 6, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));

    /* Walk to src.txt → 102. */
    walk_to(s, 100, 102, "src.txt");

    /* Tlink dst=100, fid=102, name="dup.txt" → EEXIST. */
    sz = build_tlink(req, 7, 100, 102, "dup.txt");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EEXIST);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Tlink with bad arg shapes:
 *  - empty name              → EINVAL
 *  - name "."                → EINVAL
 *  - dfid is not a directory → ENOTDIR
 *  - source fid does not exist → EBADF */
STM_TEST(p9_link_invalid_args) {
    make_tmp("9p_link_inv");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* lcreate file.txt to have a known non-dir fid (102). */
    uint32_t sz = build_twalk(req, 1, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 2, 101, "file.txt", 0u, 0644u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tclunk(req, 3, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    walk_to(s, 100, 102, "file.txt");

    /* Empty name (server validates via validate_name). */
    sz = build_tlink(req, 4, 100, 102, "");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    /* Bad name → STM_EINVAL → STM_9P_ECODE_EINVAL. */
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    /* "." name (validate_name rejects). */
    sz = build_tlink(req, 5, 100, 102, ".");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EINVAL);

    /* dfid is the file itself (not a directory) → ENOTDIR. */
    sz = build_tlink(req, 6, /*dfid=*/102, /*fid=*/102, "ln");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOTDIR);

    /* Source fid 999 doesn't exist → EBADF. */
    sz = build_tlink(req, 7, 100, /*fid=*/999, "ln");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EBADF);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Thylacine A-1b repro: create+write a file whose parent is a clone-walked
 * subdir fid (NOT the attach root). corvus hit Rlerror(EINVAL = !is_open) on
 * the nested Twrite while the identical sequence at the attach root worked.
 * Control (root file) must pass; the nested file is the bug under test. */
STM_TEST(p9_nested_create_then_write) {
    make_tmp("9p_nested_cw");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;

    /* A 512-byte payload -- the corvus failure is write-SIZE dependent
     * (64 B ok, 256 B fails at runtime); the earlier 10-12 B writes never
     * exercised Stratum's large-write path. */
    static uint8_t bigdata[512];
    for (int i = 0; i < 512; i++) bigdata[i] = (uint8_t)((i * 7 + 3) & 0xff);

    /* Control: clone root -> 110, lcreate "rootfile", large Twrite. */
    sz = build_twalk(req, 1, 100, 110, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlcreate(req, 2, 110, "rootfile", 1u /*O_WRONLY*/, 0600u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    sz = build_twrite(req, 3, 110, 0, bigdata, 512u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    if (resp[4] != STM_9P_RWRITE) {
        fprintf(stderr, "REPRO: root 512B Twrite -> Rlerror ecode=%u\n",
                load_u32(resp + 7));
    }
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    sz = build_tclunk(req, 4, 110);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));

    /* Repro: mkdir "sub", walk to it (nwname=1), clone it (nwname=0),
     * lcreate "f" under the clone, Twrite. The nested Twrite is the bug. */
    sz = build_tmkdir(req, 5, 100, "sub", 0755u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);
    walk_to(s, 100, 120, "sub");
    sz = build_twalk(req, 6, 120, 121, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlcreate(req, 7, 121, "f", 1u /*O_WRONLY*/, 0600u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    sz = build_twrite(req, 8, 121, 0, "hello-nested", 12u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    if (resp[4] != STM_9P_RWRITE) {
        fprintf(stderr, "REPRO: nested Twrite -> Rlerror ecode=%u (expected RWRITE)\n",
                load_u32(resp + 7));
    }
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Faithful repro of the corvus A-1b runtime failure: kernel client
 * negotiates msize=4096 (SYS_ATTACH_DEFAULT_MSIZE), then writes 2048 B.
 * Probes 256/512/1024/2048/3752 to pin the threshold + ecode. */
STM_TEST(p9_write_msize4096_sizes) {
    make_tmp("9p_msize4096");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = NULL;
    STM_ASSERT_OK(stm_9p_server_create(fs, 1u, 0, 0,
                                          STM_9P_MSIZE_MIN /*=4096*/, &s));

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;

    /* Tversion msize=4096, then Tattach. */
    sz = build_tversion(req, STM_9P_MSIZE_MIN, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_MSIZE_MIN);
    sz = build_tattach(req, 1, 100);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);

    static uint8_t big[4096];
    for (int i = 0; i < 4096; i++) big[i] = (uint8_t)((i * 7 + 3) & 0xff);

    uint32_t sizes[] = { 256u, 512u, 1024u, 2048u, 3752u };
    uint16_t tag = 2;
    uint32_t newfid = 110;
    for (unsigned k = 0; k < sizeof(sizes)/sizeof(sizes[0]); k++) {
        uint32_t wlen = sizes[k];
        char name[32];
        snprintf(name, sizeof name, "f%u", wlen);
        /* clone root -> newfid, lcreate, Twrite wlen, clunk. */
        sz = build_twalk(req, tag++, 100, newfid, 0, NULL);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
        sz = build_tlcreate(req, tag++, newfid, name, 1u, 0600u, 0u);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
        sz = build_twrite(req, tag++, newfid, 0, big, wlen);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
        STM_ASSERT_EQ(load_u32(resp + 7), wlen);
        sz = build_tclunk(req, tag++, newfid);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        newfid++;
    }

    /* NESTED large write -- mirrors corvus's users/<name>/hybrid.corvus
     * (the actual A-1b failure shape: nested dirs + a >100 B extent write). */
    sz = build_tmkdir(req, tag++, 100, "users", 0755u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);
    walk_to(s, 100, 200, "users");
    sz = build_tmkdir(req, tag++, 200, "michael", 0755u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);
    walk_to(s, 200, 201, "michael");
    sz = build_twalk(req, tag++, 201, 202, 0, NULL);  /* clone for lcreate */
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlcreate(req, tag++, 202, "hybrid.corvus", 1u, 0600u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    sz = build_twrite(req, tag++, 202, 0, big, 2048u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), 2048u);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* #46 (Thylacine go-cache layer 4): Tgetattr must see an UNFSYNCED
 * write's size. cmd/go's putIndexEntry does lcreate -> write(175) ->
 * fstat (the Ftruncate no-op gate) with NO intervening fsync; a stale
 * size makes the gate self-delete the just-written cache entry. The
 * 66-char name + 175-byte payload mirror the device shape exactly (a
 * content-addressed <64-hex>-a index entry whose first write crosses
 * the INLINE->EXTENT transition). */
STM_TEST(p9_46_getattr_sees_unfsynced_write_size) {
    make_tmp("9p_46_unfsynced_size");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    static const char name[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-a";
    uint8_t entry[175];
    for (size_t i = 0; i < sizeof entry; i++)
        entry[i] = (uint8_t)('A' + (i % 26u));

    uint32_t sz = build_twalk(req, 2, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlcreate(req, 3, 101, name, 1u /* O_WRONLY */, 0644u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);

    sz = build_twrite(req, 4, 101, 0, entry, (uint32_t)sizeof entry);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)sizeof entry);

    /* Tgetattr with NO fsync/commit in between -- the putIndexEntry gate. */
    sz = build_tgetattr(req, 5, 101, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    /* size @ 7(hdr) + 8(valid) + 13(qid) + 4+4+4(mode,uid,gid)
     * + 8(nlink) + 8(rdev) = 56. */
    uint64_t got = load_u64(resp + 56);
    STM_ASSERT_EQ(got, (uint64_t)sizeof entry);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── Twalkgetattr / Rwalkgetattr (Thylacine POUNCE extension, 140/141) ── */

static uint32_t build_twalkgetattr(uint8_t *req, uint16_t tag,
                                   uint32_t fid, uint32_t newfid,
                                   uint64_t mask,
                                   uint16_t n, const char **names)
{
    uint8_t *p = req + 7;
    pack_u32(p, fid);    p += 4;
    pack_u32(p, newfid); p += 4;
    pack_u64(p, mask);   p += 8;
    pack_u16(p, n);      p += 2;
    for (uint16_t i = 0; i < n; i++) {
        uint16_t nl = (uint16_t)strlen(names[i]);
        pack_u16(p, nl); p += 2;
        memcpy(p, names[i], nl); p += nl;
    }
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TWALKGETATTR;
    pack_u16(req + 5, tag);
    return sz;
}

/* Rwalkgetattr element i base: 7-byte hdr + nwqid[2] + i * body(153).
 * Within an element: valid@0 qid@8 mode@21 uid@25 gid@29 nlink@33
 * rdev@41 size@49. */
#define WGA_BODY 153u
#define WGA_EL(resp, i) ((resp) + 9u + (size_t)(i) * WGA_BODY)

/* Fixture: mkdir "a" under the root (fid 100) + create "a/f" with 5
 * bytes via a scratch fid. Leaves only fid 100 live. */
static void wga_make_a_f(stm_9p_server *s)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tmkdir(req, 60, 100, "a", 0755u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);
    const char *pa[] = { "a" };
    sz = build_twalk(req, 61, 100, 105, 1, pa);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlcreate(req, 62, 105, "f", 1u /* O_WRONLY */, 0644u, 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    sz = build_twrite(req, 63, 105, 0, (const uint8_t *)"hello", 5u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    sz = build_tclunk(req, 64, 105);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);
    free(req); free(resp);
}

/* A walk stops short only when a name reaches nothing. Any other failure past
 * the first name answers as itself: a client reads a short reply as a missing
 * name. The fs fails after the first step, so `second` meets the failure; the
 * same walk on a healthy fs first shows that it reaches both names. */
static void walk_fails_past_the_first_name(const char *tmp, bool getattr,
                                           const char *second, bool bind)
{
    make_tmp(tmp);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    wga_make_a_f(s);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz;
    if (bind) {
        sz = build_tmkdir(req, 70, 100, "b", 0755u, 0u);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RMKDIR);
        walk_to(s, 100, 101, "b");
        do_bind(s, 101, "/a/alias");
    }
    const char *path[] = { "a", second };
    sz = getattr
        ? build_twalkgetattr(req, 2, 100, 102, STM_9P_GETATTR_ALL, 2, path)
        : build_twalk(req, 2, 100, 102, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], getattr ? STM_9P_RWALKGETATTR : STM_9P_RWALK);
    STM_ASSERT_EQ(load_u16(resp + 7), 2u);
    sz = build_tclunk(req, 3, 102);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    stm_9p_server_set_step_hook(wedge_on_fresh, fs);
    sz = getattr
        ? build_twalkgetattr(req, 4, 100, 102, STM_9P_GETATTR_ALL, 2, path)
        : build_twalk(req, 4, 100, 102, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    stm_9p_server_set_step_hook(NULL, NULL);
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)EIO);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_walk_lookup_failure_past_the_first_name) {
    walk_fails_past_the_first_name("9p_walk_fail_name", false, "f", false);
}

STM_TEST(p9_walk_dot_failure_past_the_first_name) {
    walk_fails_past_the_first_name("9p_walk_fail_dot", false, ".", false);
}

STM_TEST(p9_walk_dotdot_failure_past_the_first_name) {
    walk_fails_past_the_first_name("9p_walk_fail_dotdot", false, "..", false);
}

STM_TEST(p9_walk_binding_failure_past_the_first_name) {
    walk_fails_past_the_first_name("9p_walk_fail_bind", false, "alias", true);
}

STM_TEST(p9_walkgetattr_lookup_failure_past_the_first_name) {
    walk_fails_past_the_first_name("9p_wga_fail_name", true, "f", false);
}

STM_TEST(p9_walkgetattr_binding_failure_past_the_first_name) {
    walk_fails_past_the_first_name("9p_wga_fail_bind", true, "alias", true);
}

STM_TEST(p9_walkgetattr_parity_and_bind) {
    make_tmp("9p_wga_parity");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    wga_make_a_f(s);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint8_t *ref = malloc(RBUF);
    uint32_t rlen = 0;

    /* Reference: Twalk(100->102, [a,f]) qids + Tgetattr(102). */
    const char *path[] = { "a", "f" };
    uint32_t sz = build_twalk(req, 2, 100, 102, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, ref, RBUF, &rlen));
    STM_ASSERT_EQ(ref[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u16(ref + 7), 2u);
    /* ref qids at +9 (a) and +22 (f); keep the whole frame. */
    uint8_t ref_qids[2 * 13];
    memcpy(ref_qids, ref + 9, sizeof ref_qids);
    sz = build_tgetattr(req, 3, 102, STM_9P_GETATTR_ALL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, ref, RBUF, &rlen));
    STM_ASSERT_EQ(ref[4], STM_9P_RGETATTR);
    uint32_t ref_mode_f = load_u32(ref + 28);   /* 7+8+13 */
    uint64_t ref_size_f = load_u64(ref + 56);
    sz = build_tclunk(req, 4, 102);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, ref, RBUF, &rlen));

    /* Fused: Twalkgetattr(100->103, [a,f]). */
    sz = build_twalkgetattr(req, 5, 100, 103, STM_9P_GETATTR_ALL, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALKGETATTR);
    STM_ASSERT_EQ(load_u16(resp + 7), 2u);
    /* Per-component qids byte-match Twalk's. */
    STM_ASSERT_EQ(memcmp(WGA_EL(resp, 0) + 8, ref_qids, 13), 0);
    STM_ASSERT_EQ(memcmp(WGA_EL(resp, 1) + 8, ref_qids + 13, 13), 0);
    /* Component 0 ("a") is a directory qid (QTDIR = 0x80). */
    STM_ASSERT_EQ(WGA_EL(resp, 0)[8], 0x80u);
    /* Component 1 ("f") attrs match the sequential Tgetattr. */
    STM_ASSERT_EQ(load_u32(WGA_EL(resp, 1) + 21), ref_mode_f);
    STM_ASSERT_EQ(load_u64(WGA_EL(resp, 1) + 49), ref_size_f);
    STM_ASSERT_EQ(load_u64(WGA_EL(resp, 1) + 49), 5u);

    /* newfid 103 is BOUND: Tgetattr(103) works and returns f's qid. */
    sz = build_tgetattr(req, 6, 103, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    STM_ASSERT_EQ(memcmp(resp + 15, ref_qids + 13, 13), 0);
    sz = build_tclunk(req, 7, 103);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RCLUNK);

    free(req); free(resp); free(ref);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_walkgetattr_query_nofid_binds_nothing) {
    make_tmp("9p_wga_nofid");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    wga_make_a_f(s);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* Query walk: newfid == NOFID. Attrs come back; NOTHING binds. */
    const char *path[] = { "a", "f" };
    uint32_t sz = build_twalkgetattr(req, 2, 100, 0xFFFFFFFFu,
                                     STM_9P_GETATTR_ALL, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALKGETATTR);
    STM_ASSERT_EQ(load_u16(resp + 7), 2u);
    STM_ASSERT_EQ(load_u64(WGA_EL(resp, 1) + 49), 5u);   /* f size */

    /* NOFID was never bound: Tgetattr(0xFFFFFFFF) -> EBADF. */
    sz = build_tgetattr(req, 3, 0xFFFFFFFFu, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)EBADF);

    /* The source fid survives a query untouched. */
    sz = build_tgetattr(req, 4, 100, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_walkgetattr_partial_walk_binds_nothing) {
    make_tmp("9p_wga_partial");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    wga_make_a_f(s);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* [a, missing]: partial walk -> nwqid=1 with a's attrs; newfid
     * NOT bound (Twalk parity). */
    const char *path[] = { "a", "missing" };
    uint32_t sz = build_twalkgetattr(req, 2, 100, 104,
                                     STM_9P_GETATTR_ALL, 2, path);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALKGETATTR);
    STM_ASSERT_EQ(load_u16(resp + 7), 1u);
    STM_ASSERT_EQ(WGA_EL(resp, 0)[8], 0x80u);            /* a: QTDIR */

    sz = build_tgetattr(req, 3, 104, STM_9P_GETATTR_BASIC);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)EBADF);

    /* First-component miss -> ENOENT (Twalk parity). */
    const char *missing[] = { "missing" };
    sz = build_twalkgetattr(req, 4, 100, 104, STM_9P_GETATTR_ALL,
                            1, missing);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)ENOENT);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_walkgetattr_gates) {
    make_tmp("9p_wga_gates");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    wga_make_a_f(s);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* Truncated body (body_len < 18) -> EPROTO. */
    uint8_t *p = req + 7;
    pack_u32(p, 100u); p += 4;
    pack_u32(p, 106u); p += 4;
    pack_u16(p, 0u);   p += 2;      /* 10-byte body: mask+nwname cut */
    uint32_t sz = (uint32_t)(p - req);
    pack_u32(req, sz);
    req[4] = STM_9P_TWALKGETATTR;
    pack_u16(req + 5, 2u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EPROTO);

    /* An OPEN source fid is rejected EINVAL (h_walk parity). */
    const char *pa[] = { "a" };
    sz = build_twalk(req, 3, 100, 107, 1, pa);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlopen(req, 4, 107, 0u /* O_RDONLY */);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    const char *pf[] = { "f" };
    sz = build_twalkgetattr(req, 5, 107, 108, STM_9P_GETATTR_ALL, 1, pf);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)EINVAL);
    sz = build_tclunk(req, 6, 107);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));

    /* nwname > 16 -> EINVAL. */
    const char *many[17] = {
        "a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a","a" };
    sz = build_twalkgetattr(req, 7, 100, 109, STM_9P_GETATTR_ALL, 17, many);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), (uint32_t)EINVAL);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* L1a-2: qid.version is the CONTENT-version si_cvers, DECOUPLED from si_gen.
 * A content write bumps qid.version (the guest close-to-open cache key) but
 * leaves si_gen (the fid cached_gen staleness key) untouched -- so the writing
 * fid does NOT self-ESTALE. data_version mirrors qid.version, and the three
 * qid emitters (getattr / lopen / walkgetattr) all carry the same fresh cvers.
 * This is the decoupling the whole Larder cache rests on: pre-L1a qid.version
 * was si_gen, constant across writes, so a content-keyed cache could never
 * see a change. */
STM_TEST(p9_qid_version_tracks_content_not_gen) {
    make_tmp("9p_qid_cvers");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)root;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;

    /* Clone root -> 101, create "f" (repurposes 101 to the open file). */
    uint32_t sz = build_twalk(req, 2, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlcreate(req, 3, 101, "f", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);

    /* Getattr(101) BEFORE the write. Rgetattr body (WGA_BODY layout):
     * qid.version @ resp+7+8+1; gen @ resp+7+137; data_version @ resp+7+145. */
    sz = build_tgetattr(req, 4, 101, STM_9P_GETATTR_ALL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    uint32_t qv1  = load_u32(resp + 7 + 8 + 1);
    uint64_t gen1 = load_u64(resp + 7 + 137);
    uint64_t dv1  = load_u64(resp + 7 + 145);
    STM_ASSERT_EQ(dv1, (uint64_t)qv1);      /* data_version mirrors qid.version */

    /* Write to 101 (content mutation -> si_cvers bump, si_gen unchanged). */
    sz = build_twrite(req, 5, 101, 0, "hello", 5);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    STM_ASSERT_EQ(load_u32(resp + 7), 5u);

    /* Getattr(101) AFTER the write, on the SAME fid. It must NOT self-ESTALE
     * (RGETATTR, not RLERROR) -- the content write left si_gen alone. The
     * content-version advanced; gen is unchanged; data_version stays coherent. */
    sz = build_tgetattr(req, 6, 101, STM_9P_GETATTR_ALL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    uint32_t qv2  = load_u32(resp + 7 + 8 + 1);
    uint64_t gen2 = load_u64(resp + 7 + 137);
    uint64_t dv2  = load_u64(resp + 7 + 145);
    STM_ASSERT_TRUE(qv2 > qv1);             /* content-version bumped */
    STM_ASSERT_EQ(gen2, gen1);              /* lifecycle gen DECOUPLED */
    STM_ASSERT_EQ(dv2, (uint64_t)qv2);      /* data_version stays coherent */

    /* The Rlopen emitter also carries si_cvers: a fresh walk+open of "f"
     * reports the post-write content-version. Rlopen: qid[13] iounit[4];
     * qid.version @ resp+7+1. */
    walk_to(s, 100, 102, "f");
    sz = build_tlopen(req, 7, 102, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    STM_ASSERT_EQ(load_u32(resp + 7 + 1), qv2);

    /* The POUNCE (Twalkgetattr) emitter carries the SAME fresh content-version.
     * Query from root (NOFID = walk+sample, bind nothing); element 0's
     * qid.version must equal the post-write cvers. */
    const char *pf[] = { "f" };
    sz = build_twalkgetattr(req, 8, 100, STM_9P_NOFID,
                            STM_9P_GETATTR_BASIC, 1, pf);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALKGETATTR);
    STM_ASSERT_EQ(load_u16(resp + 7), 1u);
    STM_ASSERT_EQ(load_u32(WGA_EL(resp, 0) + 8 + 1), qv2);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A fid opened on a file created after a snapshot stays stale once a
 * rollback discards that file, even after a new file reuses its ino: the
 * reuse gets a gen the fid never held (Rlerror ESTALE, not the new file's
 * bytes) and a qid.version above any the discarded file showed, so a guest
 * cache keyed on qid.path cannot take the new file for the old one. */
STM_TEST(p9_stale_fid_stays_stale_across_a_rollback) {
    make_tmp("9p_rollback_stale");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz = 0;

    /* "a" is created and unlinked before the snapshot: its ino is FREED
     * in the snapshot's tree. */
    sz = build_twalk(req, 2, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 3, 101, "a", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    sz = build_tclunk(req, 4, 101);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tunlinkat(req, 5, 100, "a", 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RUNLINKAT);
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));

    /* "b" reuses that ino and is written; fid 102 stays open on it. */
    sz = build_twalk(req, 6, 100, 102, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 7, 102, "b", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    uint64_t qpath_b = load_u64(resp + 7 + 5);
    sz = build_twrite(req, 8, 102, 0, "B-SECRET", 8);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    sz = build_tgetattr(req, 9, 102, STM_9P_GETATTR_ALL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    uint32_t qv_b = load_u32(resp + 7 + 8 + 1);

    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, snap, false));

    /* "c" reuses the same ino after the rollback. */
    sz = build_twalk(req, 10, 100, 103, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 11, 103, "c", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    STM_ASSERT_EQ(load_u64(resp + 7 + 5), qpath_b);
    STM_ASSERT_TRUE(load_u32(resp + 7 + 1) > qv_b);
    sz = build_twrite(req, 12, 103, 0, "C-DATA!!", 8);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);

    sz = build_tread(req, 13, 102, 0, 8);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ESTALE);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── the freshness gap ─────────────────────────────────────────────────
 * A handler checks its fid's gen, then acts on the inode by number. The
 * gap fixture parks one op right after its check passes (the fresh hook)
 * so another session can free the inode and reuse its number in between. */

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint64_t        ino;
    bool            armed, parked, released;
} gap_ctl;

static void gap_fresh(uint64_t ds, uint64_t ino, void *arg)
{
    gap_ctl *g = arg;
    (void)ds;
    pthread_mutex_lock(&g->mu);
    if (g->armed && ino == g->ino) {
        g->armed  = false;
        g->parked = true;
        pthread_cond_broadcast(&g->cv);
        while (!g->released) pthread_cond_wait(&g->cv, &g->mu);
    }
    pthread_mutex_unlock(&g->mu);
}

/* Bounded: an op that never reaches its check must fail the test, not
 * hang it. */
static bool gap_await_parked(gap_ctl *g)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 10;
    pthread_mutex_lock(&g->mu);
    while (!g->parked)
        if (pthread_cond_timedwait(&g->cv, &g->mu, &dl) != 0) break;
    bool parked = g->parked;
    pthread_mutex_unlock(&g->mu);
    return parked;
}

typedef struct {
    stm_9p_server *s;
    uint8_t        req[RBUF];
    uint8_t        resp[RBUF];
    uint32_t       sz, rlen;
    stm_status     rc;
} gap_op;

static void *gap_op_run(void *arg)
{
    gap_op *op = arg;
    op->rc = stm_9p_server_handle(op->s, op->req, op->sz, op->resp, RBUF,
                                  &op->rlen);
    return NULL;
}

static uint64_t qid_ino(const uint8_t *qid)
{
    return load_u64(qid + 5) & ((UINT64_C(1) << STM_9P_QID_INO_BITS) - 1u);
}

/* Two sessions on one fs; session 1's fid 101 is open RDWR on "x". */
typedef struct {
    stm_fs        *fs;
    stm_9p_server *s1, *s2;
    uint64_t       snap;        /* before "x", its ino free to take */
    uint64_t       ino_x;
    uint64_t       ino_tgt;     /* a leg's own target, when not "x" */
} gap_fix;

/* The two sessions, before "x": for a leg whose other files must outlive
 * the rollback that takes "x" away. */
static void gap_fix_base(gap_fix *gf, const char *name)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    gf->fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &gf->fs));
    uint64_t root = 0;
    p9_alloc_root_dir(gf->fs, &root);
    gf->s1 = make_server(gf->fs);
    gf->s2 = make_server(gf->fs);
    do_version_attach(gf->s1, 100);
    do_version_attach(gf->s2, 100);
}

/* A snapshot in which the next file's ino is freed, the highest and so
 * kept for reuse. */
static void gap_snap(gap_fix *gf)
{
    (void)mk_file(gf->fs, 1, "was");
    STM_ASSERT_OK(stm_fs_unlink(gf->fs, 1, 1, (const uint8_t *)"was", 3));
    STM_ASSERT_OK(stm_fs_create_snapshot(gf->fs, 1, "g", 1, &gf->snap));
}

static void gap_fix_x(gap_fix *gf)
{
    gap_snap(gf);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz = 0;
    sz = build_twalk(req, 2, 100, 101, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s1, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 3, 101, "x", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    gf->ino_x = qid_ino(resp + 7);
    free(req); free(resp);
}

static void gap_fix_up(gap_fix *gf, const char *name)
{
    gap_fix_base(gf, name);
    gap_fix_x(gf);
}

static void gap_fix_down(gap_fix *gf)
{
    stm_9p_server_destroy(gf->s1);
    stm_9p_server_destroy(gf->s2);
    STM_ASSERT_EQ(stm_inode_handles_for_test(
                      stm_sync_inode_index(stm_fs_sync(gf->fs))), (size_t)0);
    STM_ASSERT_OK(stm_fs_unmount(gf->fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* "x" is open, so an unlink would leave it (T0.28): a rollback takes it
 * away, and session 2 creates "y" on the same ino, open RDWR as its fid
 * 202 and holding `data` (when not NULL). */
static void gap_swap_x_for_y_holding(gap_fix *gf, const char *data)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz = 0;
    STM_ASSERT_OK(stm_fs_rollback_snapshot(gf->fs, 1, gf->snap, false));
    sz = build_twalk(req, 901, 100, 202, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s2, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 902, 202, "y", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s2, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    STM_ASSERT_EQ(qid_ino(resp + 7), gf->ino_x);
    if (data) {
        sz = build_twrite(req, 903, 202, 0, data, (uint32_t)strlen(data));
        STM_ASSERT_OK(stm_9p_server_handle(gf->s2, req, sz, resp, RBUF,
                                           &rlen));
        STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    }
    free(req); free(resp);
}

static void gap_swap_x_for_y(gap_fix *gf)
{
    gap_swap_x_for_y_holding(gf, "YYYY");
}

static void gap_swap_x_for_empty_y(gap_fix *gf)
{
    gap_swap_x_for_y_holding(gf, NULL);
}

typedef enum {
    GAP_AT_FRESH,       /* right after a freshness check passes */
    GAP_AT_STEP,        /* right after a walk step */
    GAP_AT_RESTAT,      /* after an op, before the inode is read back */
    GAP_AT_XATTR,       /* between Txattrwalk's size probe and fetch */
} gap_at;

/* Runs `op` on session 1, parked where it first reaches `ino` at the
 * point `at` names, while `swap` runs on session 2; `in_gap` (optional)
 * then runs more. */
static void gap_run_at(gap_fix *gf, gap_op *op, uint64_t ino, gap_at at,
                       void (*swap)(gap_fix *), void (*in_gap)(gap_fix *))
{
    gap_ctl g;
    memset(&g, 0, sizeof g);
    pthread_mutex_init(&g.mu, NULL);
    pthread_cond_init(&g.cv, NULL);
    g.ino   = ino;
    g.armed = true;
    if (at == GAP_AT_STEP)        stm_9p_server_set_step_hook(gap_fresh, &g);
    else if (at == GAP_AT_RESTAT) stm_9p_server_set_restat_hook(gap_fresh, &g);
    else if (at == GAP_AT_XATTR)  stm_9p_server_set_xattrwalk_hook(gap_fresh, &g);
    else                          stm_9p_server_set_fresh_hook(gap_fresh, &g);
    op->s = gf->s1;
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, gap_op_run, op), 0);
    bool parked = gap_await_parked(&g);
    STM_ASSERT_TRUE(parked);
    if (parked) {
        swap(gf);
        if (in_gap) in_gap(gf);
    }
    pthread_mutex_lock(&g.mu);
    g.released = true;
    g.armed    = false;
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.mu);
    pthread_join(th, NULL);
    stm_9p_server_set_fresh_hook(NULL, NULL);
    stm_9p_server_set_step_hook(NULL, NULL);
    stm_9p_server_set_restat_hook(NULL, NULL);
    stm_9p_server_set_xattrwalk_hook(NULL, NULL);
    pthread_cond_destroy(&g.cv);
    pthread_mutex_destroy(&g.mu);
}

/* The freshness gap with session 2 swapping "x" for "y". */
static void gap_run(gap_fix *gf, gap_op *op, void (*in_gap)(gap_fix *))
{
    gap_run_at(gf, op, gf->ino_x, GAP_AT_FRESH, gap_swap_x_for_y, in_gap);
}

static void gap_assert_estale(const gap_op *op)
{
    STM_ASSERT_OK(op->rc);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(op->resp + 7), STM_9P_ECODE_ESTALE);
}

static void gap_assert_y_holds_yyyy(gap_fix *gf)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tread(req, 950, 202, 0, 16);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s2, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), 4u);
    STM_ASSERT_MEM_EQ(resp + 11, "YYYY", 4);
    free(req); free(resp);
}

/* A Twrite whose file is unlinked, and its ino reused, between the
 * freshness check and the write answers ESTALE and leaves "y" alone. */
STM_TEST(p9_write_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_write");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_twrite(op->req, 4, 101, 0, "STALE!!!", 8);
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    gap_assert_y_holds_yyyy(&gf);
    free(op);
    gap_fix_down(&gf);
}

/* Tsetattr: a chmod through the freed fid must not reach "y". */
STM_TEST(p9_setattr_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_setattr");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tsetattr(op->req, 4, 101, STM_9P_SETATTR_MODE, 04777u,
                            0, 0, 0, 0, 0, 0, 0);
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    struct stm_inode_value iv;
    STM_ASSERT_OK(stm_fs_stat(gf.fs, 1, gf.ino_x, &iv));
    STM_ASSERT_EQ(stm_load_le32(iv.si_mode) & 07777u, 0644u);
    free(op);
    gap_fix_down(&gf);
}

/* Tlopen O_TRUNC through the freed fid must not empty "y". */
STM_TEST(p9_lopen_trunc_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_lopen");
    walk_to(gf.s1, 100, 103, "x");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlopen(op->req, 4, 103, STM_9P_O_RDWR | STM_9P_O_TRUNC);
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    gap_assert_y_holds_yyyy(&gf);
    free(op);
    gap_fix_down(&gf);
}

/* Tlock through the freed fid must not land a lock on "y": session 2
 * can still take "y" exclusively. */
STM_TEST(p9_lock_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_lock");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlock(op->req, 4, 101, STM_9P_LOCK_TYPE_WRLCK, 0, 0, 0,
                         1, "c1");
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlock(req, 5, 202, STM_9P_LOCK_TYPE_WRLCK, 0, 0, 0,
                              2, "c2");
    STM_ASSERT_OK(stm_9p_server_handle(gf.s2, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);
    free(req); free(resp);
    free(op);
    gap_fix_down(&gf);
}

/* Each Tsetattr arm acts on its own: one leg per arm. */
static void gap_setattr_leg(const char *name, uint32_t valid, uint32_t uid,
                            uint64_t size, uint64_t mt_sec)
{
    gap_fix gf;
    gap_fix_up(&gf, name);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tsetattr(op->req, 4, 101, valid, 0, uid, uid, size,
                            0, 0, mt_sec, 0);
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    gap_assert_y_holds_yyyy(&gf);
    struct stm_inode_value iv;
    STM_ASSERT_OK(stm_fs_stat(gf.fs, 1, gf.ino_x, &iv));
    STM_ASSERT_EQ(stm_load_le32(iv.si_uid), 0u);
    STM_ASSERT_TRUE(stm_load_le64(iv.si_mtime_sec) != mt_sec);
    free(op);
    gap_fix_down(&gf);
}

STM_TEST(p9_setattr_size_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_setattr_leg("9p_gap_setattr_size", STM_9P_SETATTR_SIZE, 0, 0, 7);
}

STM_TEST(p9_setattr_owner_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_setattr_leg("9p_gap_setattr_uid",
                    STM_9P_SETATTR_UID | STM_9P_SETATTR_GID, 4242, 0, 7);
}

STM_TEST(p9_setattr_times_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_setattr_leg("9p_gap_setattr_times",
                    STM_9P_SETATTR_MTIME | STM_9P_SETATTR_MTIME_SET, 0, 0, 7);
}

/* Tfallocate through the freed fid must not grow "y". */
STM_TEST(p9_fallocate_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_fallocate");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tfallocate(op->req, 4, 101, 0, 0, 64);
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    struct stm_inode_value iv;
    STM_ASSERT_OK(stm_fs_stat(gf.fs, 1, gf.ino_x, &iv));
    STM_ASSERT_EQ(stm_load_le64(iv.si_size), 4u);
    free(op);
    gap_fix_down(&gf);
}

static void gap_lock_y(gap_fix *gf)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlock(req, 904, 202, STM_9P_LOCK_TYPE_WRLCK, 0, 0, 0,
                              2, "c2");
    STM_ASSERT_OK(stm_9p_server_handle(gf->s2, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOCK);
    STM_ASSERT_EQ(resp[7], STM_9P_LOCK_SUCCESS);
    free(req); free(resp);
}

/* Tgetlock through the freed fid must not report "y"'s lock. */
STM_TEST(p9_getlock_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_getlock");
    gap_op *op = calloc(1, sizeof *op);
    uint8_t *p = op->req + 7;
    p[0] = 101; p[1] = 0; p[2] = 0; p[3] = 0; p += 4;
    *p++ = STM_9P_LOCK_TYPE_WRLCK;
    memset(p, 0, 8 + 8 + 4); p += 8 + 8 + 4;
    p[0] = 0; p[1] = 0; p += 2;
    op->sz = (uint32_t)(p - op->req);
    op->req[0] = (uint8_t)op->sz; op->req[1] = (uint8_t)(op->sz >> 8);
    op->req[2] = 0; op->req[3] = 0;
    op->req[4] = STM_9P_TGETLOCK; op->req[5] = 4; op->req[6] = 0;
    gap_run(&gf, op, gap_lock_y);
    gap_assert_estale(op);
    free(op);
    gap_fix_down(&gf);
}

/* A Txattrcreate value committed at Tclunk after its file was unlinked
 * and its ino reused answers ESTALE and sets nothing on "y" -- no race
 * needed. */
STM_TEST(p9_xattr_commit_on_a_freed_fid_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_xattr_freed");
    walk_to(gf.s1, 100, 103, "x");
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz = 0;
    sz = build_txattrcreate(req, 4, 103, "user.k", 4, 0);
    STM_ASSERT_OK(stm_9p_server_handle(gf.s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RXATTRCREATE);
    sz = build_twrite(req, 5, 103, 0, "evil", 4);
    STM_ASSERT_OK(stm_9p_server_handle(gf.s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);
    gap_swap_x_for_y(&gf);
    sz = build_tclunk(req, 6, 103);
    STM_ASSERT_OK(stm_9p_server_handle(gf.s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ESTALE);
    uint8_t v[8];
    uint32_t vsz = 0;
    STM_ASSERT_ERR(stm_fs_getxattr(gf.fs, 1, gf.ino_x, (const uint8_t *)"user.k",
                                   6, v, sizeof v, &vsz),
                   STM_ENODATA);
    free(req); free(resp);
    gap_fix_down(&gf);
}

/* ── the reads and the walk in the gap ──────────────────────────────── */

/* Session 1's fid 104 is "d", an empty directory, walked but not open. */
static void gap_fix_dir(gap_fix *gf)
{
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, 1, (const uint8_t *)"d", 1, 0755u,
                               0, 0, &gf->ino_tgt));
    walk_to(gf->s1, 100, 104, "d");
}

/* "e" is made on the ino "d" had, holding the file "n" and the empty
 * directory "s". */
static void gap_make_e(gap_fix *gf)
{
    uint64_t e = 0, n = 0, sd = 0;
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, 1, (const uint8_t *)"e", 1, 0755u,
                               0, 0, &e));
    STM_ASSERT_EQ(e, gf->ino_tgt);
    STM_ASSERT_OK(stm_fs_create_file(gf->fs, 1, e, (const uint8_t *)"n", 1,
                                     0644u, 0, 0, &n));
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, e, (const uint8_t *)"s", 1, 0755u,
                               0, 0, &sd));
}

/* Session 2 removes "d", which no fid has open, for "e". */
static void gap_swap_d_for_e(gap_fix *gf)
{
    STM_ASSERT_OK(stm_fs_rmdir(gf->fs, 1, 1, (const uint8_t *)"d", 1));
    gap_make_e(gf);
}

/* The same where "d" is open: by a rollback to gap_snap's snapshot. */
static void gap_swap_open_d_for_e(gap_fix *gf)
{
    STM_ASSERT_OK(stm_fs_rollback_snapshot(gf->fs, 1, gf->snap, false));
    gap_make_e(gf);
}

/* Tread through the freed fid must not return "y"'s bytes. */
STM_TEST(p9_read_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_read");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tread(op->req, 4, 101, 0, 16);
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    free(op);
    gap_fix_down(&gf);
}

/* Treaddir through the freed dir fid must not list "e". */
STM_TEST(p9_readdir_through_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_base(&gf, "9p_gap_readdir");
    gap_snap(&gf);
    gap_fix_dir(&gf);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 4, 104, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(gf.s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    free(req); free(resp);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_treaddir(op->req, 5, 104, 0, 4096);
    gap_run_at(&gf, op, gf.ino_tgt, GAP_AT_FRESH, gap_swap_open_d_for_e,
               NULL);
    gap_assert_estale(op);
    free(op);
    gap_fix_down(&gf);
}

/* Session 1's fid 104 is the symlink "l" -> "old". */
static void gap_fix_link(gap_fix *gf)
{
    STM_ASSERT_OK(stm_fs_symlink(gf->fs, 1, 1, (const uint8_t *)"l", 1,
                                 (const uint8_t *)"old", 3, 0, 0,
                                 &gf->ino_tgt));
    walk_to(gf->s1, 100, 104, "l");
}

/* Session 2 replaces "l" by "m" -> "SECRET" on the same ino. */
static void gap_swap_l_for_m(gap_fix *gf)
{
    uint64_t m = 0;
    STM_ASSERT_OK(stm_fs_unlink(gf->fs, 1, 1, (const uint8_t *)"l", 1));
    STM_ASSERT_OK(stm_fs_symlink(gf->fs, 1, 1, (const uint8_t *)"m", 1,
                                 (const uint8_t *)"SECRET", 6, 0, 0, &m));
    STM_ASSERT_EQ(m, gf->ino_tgt);
}

/* Treadlink through the freed fid must not return "m"'s target. */
STM_TEST(p9_readlink_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_readlink");
    gap_fix_link(&gf);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_treadlink(op->req, 4, 104);
    gap_run_at(&gf, op, gf.ino_tgt, GAP_AT_FRESH, gap_swap_l_for_m, NULL);
    gap_assert_estale(op);
    free(op);
    gap_fix_down(&gf);
}

static void gap_set_k_on_y(gap_fix *gf)
{
    bool rep = false;
    STM_ASSERT_OK(stm_fs_setxattr(gf->fs, 1, gf->ino_x,
                                  (const uint8_t *)"user.k", 6,
                                  (const uint8_t *)"YV", 2, 0, &rep));
}

/* Txattrwalk through the freed fid must say nothing of "y": not read
 * its xattr (a named read) nor list them (an empty name), and not
 * report that it has none either -- the size probe alone answers then. */
static void gap_xattrwalk_leg(const char *fixture, const char *name,
                              void (*in_gap)(gap_fix *))
{
    gap_fix gf;
    gap_fix_up(&gf, fixture);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_txattrwalk(op->req, 4, 101, 105, name);
    gap_run(&gf, op, in_gap);
    gap_assert_estale(op);
    free(op);
    gap_fix_down(&gf);
}

STM_TEST(p9_xattrwalk_through_a_fid_freed_in_the_gap_answers_estale) {
    gap_xattrwalk_leg("9p_gap_xattrwalk_get", "user.k", gap_set_k_on_y);
    gap_xattrwalk_leg("9p_gap_xattrwalk_list", NULL, gap_set_k_on_y);
    gap_xattrwalk_leg("9p_gap_xattrwalk_get_none", "user.k", NULL);
    gap_xattrwalk_leg("9p_gap_xattrwalk_list_none", NULL, NULL);
}

/* The size probe passes on "x" (which holds user.k = "XV"); "x" is then
 * swapped for "y" holding user.k = "YV", the same size, so only the
 * fetch's own gen check stands between the fid and "y"'s xattr. It must
 * answer ESTALE and leave no aux fid behind. */
static void gap_xattrwalk_fetch_leg(const char *fixture, const char *name)
{
    gap_fix gf;
    gap_fix_up(&gf, fixture);
    bool rep = false;
    STM_ASSERT_OK(stm_fs_setxattr(gf.fs, 1, gf.ino_x,
                                  (const uint8_t *)"user.k", 6,
                                  (const uint8_t *)"XV", 2, 0, &rep));
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_txattrwalk(op->req, 4, 101, 105, name);
    gap_run_at(&gf, op, gf.ino_x, GAP_AT_XATTR, gap_swap_x_for_y,
               gap_set_k_on_y);
    gap_assert_estale(op);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tread(req, 960, 105, 0, 16);
    STM_ASSERT_OK(stm_9p_server_handle(gf.s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    free(req); free(resp);
    free(op);
    gap_fix_down(&gf);
}

STM_TEST(p9_xattrwalk_through_a_fid_freed_between_its_fetches_answers_estale) {
    gap_xattrwalk_fetch_leg("9p_gap_xattrwalk_fetch_get", "user.k");
    gap_xattrwalk_fetch_leg("9p_gap_xattrwalk_fetch_list", NULL);
}

/* Twalk from the freed dir fid must not reach into "e": not its child
 * "n", and not "e" itself through ".". */
static void gap_walk_leg(const char *fixture, const char *comp)
{
    gap_fix gf;
    gap_fix_up(&gf, fixture);
    gap_fix_dir(&gf);
    gap_op *op = calloc(1, sizeof *op);
    const char *path[] = { comp };
    op->sz = build_twalk(op->req, 4, 104, 105, 1, path);
    gap_run_at(&gf, op, gf.ino_tgt, GAP_AT_FRESH, gap_swap_d_for_e, NULL);
    gap_assert_estale(op);
    free(op);
    gap_fix_down(&gf);
}

STM_TEST(p9_walk_from_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_walk_leg("9p_gap_walk_name", "n");
    gap_walk_leg("9p_gap_walk_dot", ".");
}

/* A walk "d/n" whose "d" is removed, and its ino reused by "e" holding
 * "n", between its two steps stops after "d" (a partial Rwalk) instead
 * of binding to "e/n". */
STM_TEST(p9_walk_never_steps_into_a_dir_freed_mid_walk) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_walk_mid");
    gap_fix_dir(&gf);
    gap_op *op = calloc(1, sizeof *op);
    const char *path[] = { "d", "n" };
    op->sz = build_twalk(op->req, 4, 100, 105, 2, path);
    gap_run_at(&gf, op, gf.ino_tgt, GAP_AT_STEP, gap_swap_d_for_e, NULL);
    STM_ASSERT_OK(op->rc);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u16(op->resp + 7), 1u);
    free(op);
    gap_fix_down(&gf);
}

/* "a/b/c" and session 1's fid 104 on "c". "a" is made last and "b" moved
 * into it, so "a" holds the highest ino: its rmdir keeps it FREED for the
 * next create, where a free below it would retire it. */
static void gap_fix_abc(gap_fix *gf)
{
    uint64_t b = 0, c = 0;
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, 1, (const uint8_t *)"b", 1, 0755u,
                               0, 0, &b));
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, b, (const uint8_t *)"c", 1, 0755u,
                               0, 0, &c));
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, 1, (const uint8_t *)"a", 1, 0755u,
                               0, 0, &gf->ino_tgt));
    STM_ASSERT_OK(stm_fs_rename(gf->fs, 1, 1, (const uint8_t *)"b", 1,
                                gf->ino_tgt, (const uint8_t *)"b", 1, 0u));
    STM_ASSERT_TRUE(gf->ino_tgt > c);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    const char *path[] = { "a", "b", "c" };
    uint32_t sz = build_twalk(req, 4, 100, 104, 3, path);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(load_u16(resp + 7), 3u);
    free(req); free(resp);
}

/* Session 2 tears "a/b/c" down and builds "a/b" again on "a"'s ino. */
static void gap_rebuild_ab(gap_fix *gf)
{
    uint64_t a = 0, b = 0;
    STM_ASSERT_OK(stm_fs_lookup(gf->fs, 1, gf->ino_tgt, (const uint8_t *)"b",
                                1, &b));
    STM_ASSERT_OK(stm_fs_rmdir(gf->fs, 1, b, (const uint8_t *)"c", 1));
    STM_ASSERT_OK(stm_fs_rmdir(gf->fs, 1, gf->ino_tgt, (const uint8_t *)"b",
                               1));
    STM_ASSERT_OK(stm_fs_rmdir(gf->fs, 1, 1, (const uint8_t *)"a", 1));
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, 1, (const uint8_t *)"a", 1, 0755u,
                               0, 0, &a));
    STM_ASSERT_EQ(a, gf->ino_tgt);
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, a, (const uint8_t *)"b", 1, 0755u,
                               0, 0, &b));
}

/* ".." from "a/b/c" re-resolves "/a/b" from the root. An "a" removed,
 * and its ino reused by a new "a" holding a new "b", between that
 * walk's two steps ends it (Rlerror) instead of binding to the new
 * "b". */
STM_TEST(p9_dotdot_walk_never_steps_into_a_dir_freed_mid_walk) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_walk_dotdot_mid");
    gap_fix_abc(&gf);
    gap_op *op = calloc(1, sizeof *op);
    const char *path[] = { ".." };
    op->sz = build_twalk(op->req, 5, 104, 105, 1, path);
    gap_run_at(&gf, op, gf.ino_tgt, GAP_AT_STEP, gap_rebuild_ab, NULL);
    STM_ASSERT_OK(op->rc);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RLERROR);
    free(op);
    gap_fix_down(&gf);
}

/* ── the namespace ops in the gap ───────────────────────────────────── */

/* "e" (on "d"'s ino) still holds "n" and "s" and no "c"; the root
 * still holds "x" and no "c". */
static void gap_assert_e_untouched(gap_fix *gf)
{
    uint64_t i = 0;
    STM_ASSERT_OK(stm_fs_lookup(gf->fs, 1, gf->ino_tgt,
                                (const uint8_t *)"n", 1, &i));
    STM_ASSERT_OK(stm_fs_lookup(gf->fs, 1, gf->ino_tgt,
                                (const uint8_t *)"s", 1, &i));
    STM_ASSERT_ERR(stm_fs_lookup(gf->fs, 1, gf->ino_tgt,
                                 (const uint8_t *)"c", 1, &i), STM_ENOENT);
    STM_ASSERT_OK(stm_fs_lookup(gf->fs, 1, 1, (const uint8_t *)"x", 1, &i));
    STM_ASSERT_ERR(stm_fs_lookup(gf->fs, 1, 1, (const uint8_t *)"c", 1, &i),
                   STM_ENOENT);
}

/* An op through dir fid 104 ("d"), parked on "d" while "d" is swapped
 * for "e": ESTALE, and neither directory changes. */
static void gap_dir_leg(const char *fixture, uint32_t (*build)(uint8_t *))
{
    gap_fix gf;
    gap_fix_up(&gf, fixture);
    gap_fix_dir(&gf);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build(op->req);
    gap_run_at(&gf, op, gf.ino_tgt, GAP_AT_FRESH, gap_swap_d_for_e, NULL);
    gap_assert_estale(op);
    gap_assert_e_untouched(&gf);
    free(op);
    gap_fix_down(&gf);
}

static uint32_t leg_lcreate(uint8_t *req)
{
    return build_tlcreate(req, 4, 104, "c", STM_9P_O_RDWR, 0644, 0);
}
static uint32_t leg_mkdir(uint8_t *req)
{
    return build_tmkdir(req, 4, 104, "c", 0755, 0);
}
static uint32_t leg_symlink(uint8_t *req)
{
    return build_tsymlink(req, 4, 104, "c", "t", 0);
}
static uint32_t leg_unlinkat(uint8_t *req)
{
    return build_tunlinkat(req, 4, 104, "n", 0);
}
static uint32_t leg_rmdir(uint8_t *req)
{
    return build_tunlinkat(req, 4, 104, "s", STM_9P_AT_REMOVEDIR);
}
static uint32_t leg_link_into(uint8_t *req)
{
    return build_tlink(req, 4, 104, 101, "c");
}
static uint32_t leg_rename_from(uint8_t *req)
{
    return build_trenameat(req, 4, 104, "n", 100, "c");
}
static uint32_t leg_rename_into(uint8_t *req)
{
    return build_trenameat(req, 4, 100, "x", 104, "c");
}

STM_TEST(p9_lcreate_in_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_lcreate", leg_lcreate);
}

STM_TEST(p9_mkdir_in_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_mkdir", leg_mkdir);
}

STM_TEST(p9_symlink_in_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_symlink", leg_symlink);
}

STM_TEST(p9_unlinkat_in_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_unlinkat", leg_unlinkat);
}

STM_TEST(p9_rmdir_in_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_rmdir", leg_rmdir);
}

STM_TEST(p9_link_into_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_link_into", leg_link_into);
}

STM_TEST(p9_renameat_from_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_rename_from", leg_rename_from);
}

STM_TEST(p9_renameat_into_a_dir_fid_freed_in_the_gap_answers_estale) {
    gap_dir_leg("9p_gap_rename_into", leg_rename_into);
}

/* Tlink of the freed fid 101 must not name "y" in the root. */
STM_TEST(p9_link_of_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_gap_link_of");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlink(op->req, 4, 100, 101, "c");
    gap_run(&gf, op, NULL);
    gap_assert_estale(op);
    uint64_t i = 0;
    STM_ASSERT_ERR(stm_fs_lookup(gf.fs, 1, 1, (const uint8_t *)"c", 1, &i),
                   STM_ENOENT);
    free(op);
    gap_fix_down(&gf);
}

/* Session 1's fid `fid` is open RDWR on a new file `name` holding one
 * full block of `fill` (an extent, which reflink can share) or nothing. */
static uint64_t gap_open_new(gap_fix *gf, uint32_t fid, const char *name,
                             int fill)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_twalk(req, 30, 100, fid, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s1, req, sz, resp, RBUF, &rlen));
    sz = build_tlcreate(req, 31, fid, name, STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    uint64_t ino = qid_ino(resp + 7);
    if (fill >= 0) {
        uint8_t blk[STM_UB_SIZE];
        memset(blk, fill, sizeof blk);
        STM_ASSERT_OK(stm_fs_write(gf->fs, 1, ino, 0, blk, sizeof blk));
    }
    free(req); free(resp);
    return ino;
}

static uint64_t gap_size(gap_fix *gf, uint64_t ino)
{
    struct stm_inode_value iv;
    STM_ASSERT_OK(stm_fs_stat(gf->fs, 1, ino, &iv));
    return stm_load_le64(iv.si_size);
}

/* "y" grows to a full block of 'Y', an extent reflink could share. */
static void gap_grow_y(gap_fix *gf)
{
    uint8_t blk[STM_UB_SIZE];
    memset(blk, 'Y', sizeof blk);
    STM_ASSERT_OK(stm_fs_write(gf->fs, 1, gf->ino_x, 0, blk, sizeof blk));
}

/* Treflink from the freed fid 101 must not copy "y" into "z". */
STM_TEST(p9_reflink_from_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_base(&gf, "9p_gap_reflink_from");
    uint64_t z = gap_open_new(&gf, 105, "z", -1);
    gap_fix_x(&gf);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_treflink(op->req, 4, 101, 105);
    gap_run(&gf, op, gap_grow_y);
    gap_assert_estale(op);
    STM_ASSERT_EQ(gap_size(&gf, z), 0u);
    free(op);
    gap_fix_down(&gf);
}

/* Treflink into the freed fid 101 must not fill an empty "y". */
STM_TEST(p9_reflink_into_a_fid_freed_in_the_gap_answers_estale) {
    gap_fix gf;
    gap_fix_base(&gf, "9p_gap_reflink_into");
    (void)gap_open_new(&gf, 105, "w", 'W');
    gap_fix_x(&gf);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_treflink(op->req, 4, 105, 101);
    gap_run_at(&gf, op, gf.ino_x, GAP_AT_FRESH, gap_swap_x_for_empty_y,
               NULL);
    gap_assert_estale(op);
    STM_ASSERT_EQ(gap_size(&gf, gf.ino_x), 0u);
    free(op);
    gap_fix_down(&gf);
}

/* ── a fid's gen is set at bind, never read back ────────────────────── */

/* After the op, session 1 writes "EVIL" through `fid`: it must not land
 * in "y". */
static void gap_assert_fid_never_reaches_y(gap_fix *gf, uint32_t fid)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_twrite(req, 40, fid, 0, "EVIL", 4);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s1, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    free(req); free(resp);
    gap_assert_y_holds_yyyy(gf);
}

/* "x" is replaced between Tlopen's truncate and its re-read. */
STM_TEST(p9_lopen_trunc_never_adopts_the_file_that_replaced_its_own) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_restat_lopen");
    walk_to(gf.s1, 100, 103, "x");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlopen(op->req, 4, 103, STM_9P_O_RDWR | STM_9P_O_TRUNC);
    gap_run_at(&gf, op, gf.ino_x, GAP_AT_RESTAT, gap_swap_x_for_y, NULL);
    gap_assert_estale(op);
    gap_assert_fid_never_reaches_y(&gf, 103);
    free(op);
    gap_fix_down(&gf);
}

/* Session 2 unlinks "x"; nothing takes its number. */
static void gap_unlink_x(gap_fix *gf)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tunlinkat(req, 900, 100, "x", 0);
    STM_ASSERT_OK(stm_9p_server_handle(gf->s2, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RUNLINKAT);
    free(req); free(resp);
}

static void gap_roll_x_away(gap_fix *gf)
{
    STM_ASSERT_OK(stm_fs_rollback_snapshot(gf->fs, 1, gf->snap, false));
}

/* "x" goes between Tlopen's truncate and its re-read: the file the fid
 * named is gone, which is ESTALE, not ENOENT. */
STM_TEST(p9_lopen_trunc_of_a_file_freed_before_its_reread_answers_estale) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_restat_gone");
    walk_to(gf.s1, 100, 103, "x");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlopen(op->req, 4, 103, STM_9P_O_RDWR | STM_9P_O_TRUNC);
    gap_run_at(&gf, op, gf.ino_x, GAP_AT_RESTAT, gap_roll_x_away, NULL);
    gap_assert_estale(op);
    free(op);
    gap_fix_down(&gf);
}

/* "x" is replaced between Tsetattr's truncate and its re-read; the
 * truncate itself landed on "x", so the Tsetattr succeeds. */
STM_TEST(p9_setattr_size_never_adopts_the_file_that_replaced_its_own) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_restat_setattr");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tsetattr(op->req, 4, 101, STM_9P_SETATTR_SIZE, 0, 0, 0,
                            0, 0, 0, 0, 0);
    gap_run_at(&gf, op, gf.ino_x, GAP_AT_RESTAT, gap_swap_x_for_y, NULL);
    STM_ASSERT_OK(op->rc);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RSETATTR);
    gap_assert_fid_never_reaches_y(&gf, 101);
    free(op);
    gap_fix_down(&gf);
}

/* "x" is replaced between Treflink's share and its re-read of dst. */
STM_TEST(p9_reflink_never_adopts_the_file_that_replaced_its_dst) {
    gap_fix gf;
    gap_fix_base(&gf, "9p_restat_reflink");
    (void)gap_open_new(&gf, 105, "w", 'W');
    gap_fix_x(&gf);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_treflink(op->req, 4, 105, 101);
    gap_run_at(&gf, op, gf.ino_x, GAP_AT_RESTAT, gap_swap_x_for_y, NULL);
    gap_assert_estale(op);
    gap_assert_fid_never_reaches_y(&gf, 101);
    free(op);
    gap_fix_down(&gf);
}

/* ── bindings and the connection root name an incarnation ───────────── */

typedef struct {
    stm_fs        *fs;
    stm_9p_server *s;
    uint64_t       root, src;
} bind_fix;

/* A fresh fs whose root holds the empty directory "src", on a reused
 * ino so its gen is not 0 (a gen never recorded reads as 0). */
static void bind_fix_up(bind_fix *bf, const char *name)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    bf->fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &bf->fs));
    p9_alloc_root_dir(bf->fs, &bf->root);
    uint64_t tmp = 0;
    STM_ASSERT_OK(stm_fs_mkdir(bf->fs, 1, bf->root, (const uint8_t *)"tmp",
                               3, 0755u, 0, 0, &tmp));
    STM_ASSERT_OK(stm_fs_rmdir(bf->fs, 1, bf->root,
                               (const uint8_t *)"tmp", 3));
    STM_ASSERT_OK(stm_fs_mkdir(bf->fs, 1, bf->root, (const uint8_t *)"src",
                               3, 0755u, 0, 0, &bf->src));
    STM_ASSERT_EQ(bf->src, tmp);
    struct stm_inode_value iv;
    STM_ASSERT_OK(stm_fs_stat(bf->fs, 1, bf->src, &iv));
    STM_ASSERT_TRUE(stm_load_le64(iv.si_gen) != 0u);
    bf->s = make_server(bf->fs);
}

static void bind_fix_down(bind_fix *bf)
{
    stm_9p_server_destroy(bf->s);
    STM_ASSERT_OK(stm_fs_unmount(bf->fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* "src" is removed and "other", holding "secret", takes its ino. */
static void bind_swap_src_for_other(bind_fix *bf)
{
    uint64_t other = 0, secret = 0;
    STM_ASSERT_OK(stm_fs_rmdir(bf->fs, 1, bf->root,
                               (const uint8_t *)"src", 3));
    STM_ASSERT_OK(stm_fs_mkdir(bf->fs, 1, bf->root, (const uint8_t *)"other",
                               5, 0755u, 0, 0, &other));
    STM_ASSERT_EQ(other, bf->src);
    STM_ASSERT_OK(stm_fs_create_file(bf->fs, 1, other,
                                     (const uint8_t *)"secret", 6, 0600u,
                                     0, 0, &secret));
}

/* Twalk from fid 100 along one component into `newfid`: the reply type,
 * and the errno when it is an Rlerror. */
static uint8_t bind_walk(bind_fix *bf, uint32_t newfid, const char *comp,
                         uint32_t *ecode)
{
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *path[] = { comp };
    uint32_t sz = build_twalk(req, 7, 100, newfid, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(bf->s, req, sz, resp, sizeof resp,
                                       &rlen));
    *ecode = resp[4] == STM_9P_RLERROR ? load_u32(resp + 7) : 0u;
    return resp[4];
}

/* "/alias" is bound to fid 101 on "src" with Tbind. */
static void bind_alias_by_tbind(bind_fix *bf)
{
    do_version_attach(bf->s, 100);
    walk_to(bf->s, 100, 101, "src");
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tbind(req, 3, 101, "/alias", STM_9P_BIND_REPLACE);
    STM_ASSERT_OK(stm_9p_server_handle(bf->s, req, sz, resp, sizeof resp,
                                       &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RBIND);
}

/* A Tbind names its source's incarnation: once "src" is removed and its
 * ino reused, walking the bound path answers ESTALE instead of entering
 * the new directory. */
STM_TEST(p9_walk_into_a_tbind_whose_source_was_replaced_answers_estale) {
    bind_fix bf;
    bind_fix_up(&bf, "9p_bind_replaced");
    bind_alias_by_tbind(&bf);
    uint32_t ec = 0;
    STM_ASSERT_EQ(bind_walk(&bf, 102, "alias", &ec), STM_9P_RWALK);
    bind_swap_src_for_other(&bf);
    STM_ASSERT_EQ(bind_walk(&bf, 103, "alias", &ec), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_ESTALE);
    bind_fix_down(&bf);
}

/* The same, for a binding made by an attach spec. */
STM_TEST(p9_walk_into_a_spec_binding_whose_source_was_replaced_answers_estale) {
    bind_fix bf;
    bind_fix_up(&bf, "9p_spec_replaced");
    do_version_attach_aname(bf.s, 100, "spec:/src=/alias");
    uint32_t ec = 0;
    STM_ASSERT_EQ(bind_walk(&bf, 102, "alias", &ec), STM_9P_RWALK);
    bind_swap_src_for_other(&bf);
    STM_ASSERT_EQ(bind_walk(&bf, 103, "alias", &ec), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_ESTALE);
    bind_fix_down(&bf);
}

/* A bound source that is gone, its ino not reused, is ESTALE too: the
 * file the binding named no longer exists. */
STM_TEST(p9_walk_into_a_tbind_whose_source_is_gone_answers_estale) {
    bind_fix bf;
    bind_fix_up(&bf, "9p_bind_gone");
    bind_alias_by_tbind(&bf);
    STM_ASSERT_OK(stm_fs_rmdir(bf.fs, 1, bf.root, (const uint8_t *)"src", 3));
    uint32_t ec = 0;
    STM_ASSERT_EQ(bind_walk(&bf, 102, "alias", &ec), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_ESTALE);
    bind_fix_down(&bf);
}

/* Binding a bound path again names the new source. */
STM_TEST(p9_rebinding_a_path_names_the_new_source) {
    bind_fix bf;
    bind_fix_up(&bf, "9p_rebind");
    bind_alias_by_tbind(&bf);
    uint64_t src2 = 0;
    STM_ASSERT_OK(stm_fs_mkdir(bf.fs, 1, bf.root, (const uint8_t *)"src2", 4,
                               0755u, 0, 0, &src2));
    walk_to(bf.s, 100, 104, "src2");
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tbind(req, 5, 104, "/alias", STM_9P_BIND_REPLACE);
    STM_ASSERT_OK(stm_9p_server_handle(bf.s, req, sz, resp, sizeof resp,
                                       &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RBIND);
    const char *path[] = { "alias" };
    sz = build_twalk(req, 6, 100, 105, 1, path);
    STM_ASSERT_OK(stm_9p_server_handle(bf.s, req, sz, resp, sizeof resp,
                                       &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_EQ(qid_ino(resp + 9), src2);
    bind_fix_down(&bf);
}

/* A connection rooted at "/src" with fid 101 on "/a"; then "a" is
 * moved out of "src" (fid 101 stays live) and "src" is removed. */
static void root_fix_up(bind_fix *bf, const char *name)
{
    bind_fix_up(bf, name);
    uint64_t a = 0;
    STM_ASSERT_OK(stm_fs_mkdir(bf->fs, 1, bf->src, (const uint8_t *)"a", 1,
                               0755u, 0, 0, &a));
    do_version_attach_aname(bf->s, 100, "/src");
    walk_to(bf->s, 100, 101, "a");
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *up[] = { ".." };
    uint32_t sz = build_twalk(req, 8, 101, 102, 1, up);
    STM_ASSERT_OK(stm_9p_server_handle(bf->s, req, sz, resp, sizeof resp,
                                       &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    STM_ASSERT_OK(stm_fs_rename(bf->fs, 1, bf->src, (const uint8_t *)"a", 1,
                                bf->root, (const uint8_t *)"a", 1, 0u));
}

/* Once the root "src" is removed and its ino reused, ".." from below it
 * must not re-resolve into the new directory. */
STM_TEST(p9_dotdot_to_a_replaced_connection_root_answers_estale) {
    bind_fix bf;
    root_fix_up(&bf, "9p_root_replaced");
    stm_fs_set_retire_off_for_test(bf.fs, true);    /* src is below a */
    bind_swap_src_for_other(&bf);
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *up[] = { ".." };
    uint32_t sz = build_twalk(req, 9, 101, 103, 1, up);
    STM_ASSERT_OK(stm_9p_server_handle(bf.s, req, sz, resp, sizeof resp,
                                       &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ESTALE);
    bind_fix_down(&bf);
}

/* A connection root that is gone, its ino not reused: ".." from below
 * it is ESTALE, not ENOENT. */
STM_TEST(p9_dotdot_to_a_gone_connection_root_answers_estale) {
    bind_fix bf;
    root_fix_up(&bf, "9p_root_gone");
    STM_ASSERT_OK(stm_fs_rmdir(bf.fs, 1, bf.root, (const uint8_t *)"src", 3));
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    const char *up[] = { ".." };
    uint32_t sz = build_twalk(req, 9, 101, 103, 1, up);
    STM_ASSERT_OK(stm_9p_server_handle(bf.s, req, sz, resp, sizeof resp,
                                       &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ESTALE);
    bind_fix_down(&bf);
}

/* A fid opened in a mount that has not allocated in the dataset, on a
 * file a rollback discards: the first create after the rollback must not
 * hand the fid's (ino, gen) to the new file, so the fid answers Rlerror
 * for both read and write and the new file keeps its bytes. `seed_first`
 * allocates before the rollback (the seeded shape). */
static void p9_rollback_unseeded_leg(bool seed_first)
{
    make_tmp(seed_first ? "p9_rb_seeded" : "p9_rb_unseeded");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t root = 0, keep = 0, x = 0, snap = 0;
    p9_alloc_root_dir(fs, &root);
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, root, (const uint8_t *)"keep", 4,
                                        0644u, 0, 0, &keep));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_create_file(fs, 1, root, (const uint8_t *)"x", 1,
                                        0644u, 0, 0, &x));
    STM_ASSERT_OK(stm_fs_write(fs, 1, x, 0, "OLD-X-SECRET", 12));
    STM_ASSERT_OK(stm_fs_unmount(fs));
    fs = NULL;

    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz = 0;
    const char *nx[] = { "x" };
    sz = build_twalk(req, 2, 100, 101, 1, nx);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlopen(req, 3, 101, STM_9P_O_RDWR);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    sz = build_tread(req, 4, 101, 0, 12);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(memcmp(resp + 11, "OLD-X-SECRET", 12), 0);
    if (seed_first) {
        uint64_t t = 0;
        STM_ASSERT_OK(stm_fs_create_file(fs, 1, root, (const uint8_t *)"t", 1,
                                            0644u, 0, 0, &t));
    }
    STM_ASSERT_OK(stm_fs_rollback_snapshot(fs, 1, snap, false));

    sz = build_twalk(req, 5, 100, 102, 0, NULL);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWALK);
    sz = build_tlcreate(req, 6, 102, "y", STM_9P_O_RDWR, 0644, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLCREATE);
    sz = build_twrite(req, 7, 102, 0, "NEW-Y-OWNER!", 12);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RWRITE);

    sz = build_tread(req, 8, 101, 0, 12);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    sz = build_twrite(req, 9, 101, 0, "STALE-WRITE!", 12);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    sz = build_tread(req, 10, 102, 0, 12);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), 12u);
    STM_ASSERT_EQ(memcmp(resp + 11, "NEW-Y-OWNER!", 12), 0);

    free(req);
    free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

STM_TEST(p9_stale_fid_stays_stale_across_a_rollback_in_an_unseeded_mount) {
    p9_rollback_unseeded_leg(false);
    p9_rollback_unseeded_leg(true);
}

STM_TEST_MAIN("9p")

/* A buffered run a flush dropped (its record failed its integrity check)
 * is reported by the Tfsync of its own file, once; another file's Tfsync
 * answers Rfsync. */
STM_TEST(p9_fsync_answers_eio_once_for_a_dropped_run) {
    make_tmp("9p_fsync_eio");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    (void)mk_file(fs, root, "f");
    uint64_t g = mk_file(fs, root, "g");
    uint8_t *z = malloc(4096);
    memset(z, 'z', 4096);
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 0, z, 4096));   /* an extent file */
    free(z);
    STM_ASSERT_OK(stm_fs_commit(fs));
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 100, "dropped!", 8));
    stm_fs_stats st = {0};
    STM_ASSERT_OK(stm_fs_stats_get(fs, &st));
    STM_ASSERT_TRUE(st.data_dirty_reserved_blocks > 0u);  /* buffered */

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 101, "f");
    walk_to(s, 100, 102, "g");
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 1, 102, 2u);   /* Tfsync names an open fid */
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    stm_fs_fail_drains_for_test(fs, STM_ECORRUPT);
    sz = build_tfsync(req, 2, 101, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFSYNC);
    stm_fs_fail_drains_for_test(fs, STM_OK);
    sz = build_tfsync(req, 3, 102, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EIO);
    sz = build_tfsync(req, 4, 102, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFSYNC);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* Every fid open on a file before a run of it is dropped hears of it once,
 * from its own Tfsync (Linux's per-file errseq); a fid opened after a
 * Tfsync reported it does not. A fid whose file was unlinked since still
 * hears of the incarnation it opened. */
STM_TEST(p9_fsync_reports_a_dropped_run_to_every_fid_open_before_it) {
    make_tmp("9p_fsync_fids");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    if (!fs) return;
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t g = mk_file(fs, root, "g");
    uint8_t *z = malloc(4096);
    memset(z, 'z', 4096);
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 0, z, 4096));
    free(z);
    STM_ASSERT_OK(stm_fs_commit(fs));

    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 102, "g");
    walk_to(s, 100, 103, "g");
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0, sz = 0;
    sz = build_tlopen(req, 2, 102, 2u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    sz = build_tlopen(req, 3, 103, 2u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 100, "dropped!", 8));
    stm_fs_fail_drains_for_test(fs, STM_ECORRUPT);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_fail_drains_for_test(fs, STM_OK);
    uint16_t tag = 10;
    const uint32_t fids[4] = { 102, 103, 102, 103 };
    const uint8_t want[4] = { STM_9P_RLERROR, STM_9P_RLERROR,
                              STM_9P_RFSYNC, STM_9P_RFSYNC };
    for (unsigned i = 0; i < 4u; i++) {
        sz = build_tfsync(req, tag++, fids[i], 0);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        STM_ASSERT_EQ(resp[4], want[i]);
        if (want[i] == STM_9P_RLERROR)
            STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EIO);
    }
    walk_to(s, 100, 104, "g");
    sz = build_tlopen(req, tag++, 104, 2u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    sz = build_tfsync(req, tag++, 104, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RFSYNC);
    /* A second drop, then g unlinked: fid 102 still names g's incarnation. */
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 200, "dropped!", 8));
    stm_fs_fail_drains_for_test(fs, STM_ECORRUPT);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_fail_drains_for_test(fs, STM_OK);
    sz = build_tunlinkat(req, tag++, 100, "g", 0u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RUNLINKAT);
    sz = build_tfsync(req, tag++, 102, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EIO);

    free(req); free(resp);
    stm_9p_server_destroy(s);
    (void)stm_fs_unmount(fs);   /* fids 103 and 104 never saw the second */
    unlink(g_tmp_path);
    unlink(g_key_path);
}


/* g an extent file, committed; the server attached at fid 100, fid 102
 * walked to g and opened; g's next buffered run dropped by a commit. */
static stm_9p_server *p9werr_setup(const char *name, stm_fs **out_fs,
                                   uint64_t *out_g)
{
    make_tmp(name);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    *out_fs = fs;
    if (!fs) return NULL;
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    uint64_t g = mk_file(fs, root, "g");
    *out_g = g;
    uint8_t z[4096];
    memset(z, 'z', sizeof z);
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 0, z, sizeof z));
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_9p_server *s = make_server(fs);
    do_version_attach(s, 100);
    walk_to(s, 100, 102, "g");
    uint8_t req[64];
    uint8_t *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 2, 102, 2u);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    free(resp);
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 100, "dropped!", 8));
    stm_fs_fail_drains_for_test(fs, STM_ECORRUPT);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_fail_drains_for_test(fs, STM_OK);
    return s;
}

/* One Tfsync's reply type (and EIO for an Rlerror). */
static uint8_t p9werr_fsync(stm_9p_server *s, uint16_t tag, uint32_t fid)
{
    uint8_t req[64];
    uint8_t *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tfsync(req, tag, fid, 0);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    uint8_t t = resp[4];
    if (t == STM_9P_RLERROR) STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_EIO);
    free(resp);
    return t;
}

/* A fid walked to a file and never opened has no errseq sample (9P2000.L's
 * Tfsync names a fid opened with Tlopen; Linux's fsync needs an open file):
 * its Tfsync makes the commit and takes no report, neither one an fsync
 * already made nor one still unmade, which the open fid then hears. */
STM_TEST(p9_fsync_on_a_fid_never_opened_takes_no_report) {
    stm_fs *fs = NULL;
    uint64_t g = 0;
    stm_9p_server *s = p9werr_setup("9p_fsync_unopened", &fs, &g);
    if (!s) return;
    STM_ASSERT_EQ(p9werr_fsync(s, 10, 102), STM_9P_RLERROR);
    walk_to(s, 100, 103, "g");
    STM_ASSERT_EQ(p9werr_fsync(s, 11, 103), STM_9P_RFSYNC);  /* a made one */
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 300, "dropped!", 8));
    stm_fs_fail_drains_for_test(fs, STM_ECORRUPT);
    STM_ASSERT_OK(stm_fs_commit(fs));
    stm_fs_fail_drains_for_test(fs, STM_OK);
    STM_ASSERT_EQ(p9werr_fsync(s, 12, 103), STM_9P_RFSYNC);  /* an unmade one */
    STM_ASSERT_EQ(p9werr_fsync(s, 13, 102), STM_9P_RLERROR);
    STM_ASSERT_EQ(p9werr_fsync(s, 14, 102), STM_9P_RFSYNC);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

static pthread_mutex_t p9werr_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  p9werr_cv = PTHREAD_COND_INITIALIZER;
static bool p9werr_parked, p9werr_go;

static void p9werr_phase_b(uint8_t type, uint16_t tag, void *arg)
{
    (void)arg;
    if (type != STM_9P_TFSYNC || tag != 77u) return;
    pthread_mutex_lock(&p9werr_mu);
    p9werr_parked = true;
    pthread_cond_broadcast(&p9werr_cv);
    while (!p9werr_go) pthread_cond_wait(&p9werr_cv, &p9werr_mu);
    pthread_mutex_unlock(&p9werr_mu);
}

struct p9werr_job {
    stm_9p_server *s;
    uint8_t type;
};

static void *p9werr_run(void *p)
{
    struct p9werr_job *j = p;
    j->type = p9werr_fsync(j->s, 77, 102);
    return NULL;
}

/* Two Tfsyncs on one open fid: the first parked in its unlocked phase,
 * after it copied the fid's sample; the second run whole. The drop is
 * reported once, to the second; the first, let go, answers Rfsync, since
 * the report is decided under s->lock (Linux checks and advances under
 * f_lock). */
STM_TEST(p9_two_fsyncs_on_one_fid_report_a_drop_once) {
    stm_fs *fs = NULL;
    uint64_t g = 0;
    stm_9p_server *s = p9werr_setup("9p_fsync_twice", &fs, &g);
    if (!s) return;
    p9werr_parked = false;
    p9werr_go = false;
    stm_9p_server_set_test_hooks(p9werr_phase_b, NULL);
    struct p9werr_job j = { s, 0u };
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, p9werr_run, &j), 0);
    pthread_mutex_lock(&p9werr_mu);
    while (!p9werr_parked) pthread_cond_wait(&p9werr_cv, &p9werr_mu);
    pthread_mutex_unlock(&p9werr_mu);
    STM_ASSERT_EQ(p9werr_fsync(s, 78, 102), STM_9P_RLERROR);
    pthread_mutex_lock(&p9werr_mu);
    p9werr_go = true;
    pthread_cond_broadcast(&p9werr_cv);
    pthread_mutex_unlock(&p9werr_mu);
    pthread_join(th, NULL);
    stm_9p_server_set_test_hooks(NULL, NULL);
    STM_ASSERT_EQ(j.type, STM_9P_RFSYNC);
    STM_ASSERT_EQ(p9werr_fsync(s, 79, 102), STM_9P_RFSYNC);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}


/* A Tfsync whose commit fails pool-wide (a drain error that keeps its
 * run, here STM_ENOMEM) answers that error, on an open fid and on one
 * never opened, never Rfsync; once the drains succeed the next Tfsync
 * commits. */
STM_TEST(p9_fsync_answers_a_failed_commits_error_on_any_fid) {
    stm_fs *fs = NULL;
    uint64_t g = 0;
    stm_9p_server *s = p9werr_setup("o1p9_fsync_fail", &fs, &g);
    if (!s) return;
    STM_ASSERT_EQ(p9werr_fsync(s, 10, 102), STM_9P_RLERROR);   /* the report */
    walk_to(s, 100, 103, "g");
    STM_ASSERT_OK(stm_fs_write(fs, 1, g, 500, "kept....", 8));
    stm_fs_fail_drains_for_test(fs, STM_ENOMEM);
    const uint32_t fids[2] = { 102, 103 };
    for (unsigned i = 0; i < 2u; i++) {
        uint8_t req[64];
        uint8_t *resp = malloc(RBUF);
        STM_ASSERT(resp != NULL);
        if (!resp) break;
        uint32_t rlen = 0;
        uint32_t sz = build_tfsync(req, (uint16_t)(20u + i), fids[i], 0);
        STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
        fprintf(stderr, "  info: fid %u reply %u ecode %u\n",
                (unsigned)fids[i], (unsigned)resp[4],
                resp[4] == STM_9P_RLERROR ? (unsigned)load_u32(resp + 7) : 0u);
        STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
        if (resp[4] == STM_9P_RLERROR)
            STM_ASSERT_EQ(load_u32(resp + 7), STM_9P_ECODE_ENOMEM);
        free(resp);
    }
    stm_fs_fail_drains_for_test(fs, STM_OK);
    STM_ASSERT_EQ(p9werr_fsync(s, 30, 102), STM_9P_RFSYNC);
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* ── qid.path layout (votes 190, 191, 192) ──────────────────────────── */

/* Walks `n` names from `src` to `newfid` and stores each qid's path.
 * Returns the reply type; *ecode is the Rlerror ecode, else 0. */
static uint8_t qt_walk(stm_9p_server *s, uint32_t src, uint32_t newfid,
                       uint16_t n, const char **names, uint64_t *paths,
                       uint16_t *nwqid, uint32_t *ecode)
{
    uint8_t req[2048], resp[2048];
    uint32_t rlen = 0;
    uint32_t sz = build_twalk(req, 7, src, newfid, n, names);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    *nwqid = 0;
    *ecode = 0;
    if (resp[4] == STM_9P_RLERROR) {
        *ecode = load_u32(resp + 7);
        return resp[4];
    }
    *nwqid = load_u16(resp + 7);
    for (uint16_t i = 0; i < *nwqid && i < n; i++)
        paths[i] = load_u64(resp + 9 + (size_t)i * 13u + 5u);
    return resp[4];
}

/* The qid.path Rgetattr gives for `fid`. */
static uint64_t qt_getattr_path(stm_9p_server *s, uint32_t fid)
{
    uint8_t req[256], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tgetattr(req, 8, fid, STM_9P_GETATTR_INO);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RGETATTR);
    return load_u64(resp + 7 + 8 + 1 + 4);
}

/* Attaches `fid` with `aname`; returns the root qid's path, or 0 with
 * *ecode set when the attach answers Rlerror. */
static uint64_t qt_attach(stm_9p_server *s, uint32_t fid, const char *aname,
                          uint32_t *ecode)
{
    uint8_t req[1024], resp[1024];
    uint32_t rlen = 0;
    uint32_t sz = build_tattach_with_aname(req, 9, fid, aname);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    *ecode = 0;
    if (resp[4] == STM_9P_RLERROR) {
        *ecode = load_u32(resp + 7);
        return 0;
    }
    STM_ASSERT_EQ(resp[4], STM_9P_RATTACH);
    return load_u64(resp + 12);
}

static stm_9p_server *qt_version(stm_fs *fs)
{
    stm_9p_server *s = make_server(fs);
    uint8_t req[256], resp[256];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    return s;
}

static stm_fs *qt_mount(const char *tag)
{
    make_tmp(tag);
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    stm_fs_mount_opts mopts = rw_mount_opts();
    stm_fs *fs = NULL;
    STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
    uint64_t root = 0;
    p9_alloc_root_dir(fs, &root);
    return fs;
}

static void qt_done(stm_9p_server *s, stm_fs *fs)
{
    stm_9p_server_destroy(s);
    STM_ASSERT_OK(stm_fs_unmount(fs));
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A dataset below STM_9P_QID_DS_FIXED is its own prefix and the ino keeps
 * 48 bits: an ino past 2^32 (refused before (de)) is created and keeps
 * its high bits, and the last ino a create issues fills the field. */
STM_TEST(p9_qid_path_is_the_dataset_and_a_48_bit_ino) {
    stm_fs *fs = qt_mount("9p_qid_layout");
    stm_inode_index *iidx = stm_sync_inode_index(stm_fs_sync(fs));
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(iidx, 1,
                                                  (UINT64_C(1) << 32) + 5u));
    STM_ASSERT_EQ(mk_file(fs, 1, "wide"), (UINT64_C(1) << 32) + 5u);
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(iidx, 1, STM_INODE_INO_MAX));
    STM_ASSERT_EQ(mk_file(fs, 1, "top"), STM_INODE_INO_MAX);

    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    STM_ASSERT_EQ(qt_attach(s, 100, "", &ec), UINT64_C(0x0001000000000001));
    const char *wide[] = { "wide" }, *top[] = { "top" };
    uint64_t p[2] = { 0, 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(s, 100, 101, 1, wide, p, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(n, 1u);
    STM_ASSERT_EQ(p[0], UINT64_C(0x0001000100000005));
    STM_ASSERT_EQ(qt_getattr_path(s, 101), p[0]);
    STM_ASSERT_EQ(qt_walk(s, 100, 102, 1, top, p, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(p[0], UINT64_C(0x0001FFFFFFFFFFFF));
    qt_done(s, fs);
}

/* A dataset id at or past STM_9P_QID_DS_FIXED takes a slot of the
 * connection, in attach order, and keeps it; another connection numbers
 * its own slots; a smaller id is the same prefix everywhere. */
STM_TEST(p9_qid_a_high_dataset_takes_a_slot_of_the_connection) {
    stm_fs *fs = qt_mount("9p_qid_slots");
    uint64_t lo = 0, hi1 = 0, hi2 = 0, r = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, "lo", &lo));
    STM_ASSERT_OK(stm_dataset_index_set_next_id(
        stm_sync_dataset_index(stm_fs_sync(fs)), STM_9P_QID_DS_FIXED));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, "hi1", &hi1));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, "hi2", &hi2));
    STM_ASSERT_EQ(hi1, (uint64_t)STM_9P_QID_DS_FIXED);
    STM_ASSERT_EQ(hi2, (uint64_t)STM_9P_QID_DS_FIXED + 1u);
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, lo, 0755u, 0, 0, &r));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, hi1, 0755u, 0, 0, &r));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, hi2, 0755u, 0, 0, &r));
    uint64_t f1 = 0;
    STM_ASSERT_OK(stm_fs_create_file(fs, hi1, 1u, (const uint8_t *)"f", 1u,
                                     0644u, 0, 0, &f1));

    stm_9p_server *a = qt_version(fs), *b = qt_version(fs);
    uint32_t ec = 0;
    STM_ASSERT_EQ(qt_attach(a, 100, "ds:hi2", &ec), UINT64_C(0xC000000000000001));
    STM_ASSERT_EQ(qt_attach(a, 200, "ds:hi1", &ec), UINT64_C(0xC001000000000001));
    STM_ASSERT_EQ(qt_attach(a, 300, "ds:hi2", &ec), UINT64_C(0xC000000000000001));
    STM_ASSERT_EQ(qt_attach(a, 400, "ds:lo", &ec), (lo << 48) | 1u);
    const char *f[] = { "f" };
    uint64_t p[1] = { 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(a, 200, 201, 1, f, p, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(p[0], UINT64_C(0xC001000000000000) | f1);
    STM_ASSERT_EQ(qt_getattr_path(a, 201), p[0]);

    STM_ASSERT_EQ(qt_attach(b, 100, "ds:hi1", &ec), UINT64_C(0xC000000000000001));
    STM_ASSERT_EQ(qt_attach(b, 200, "ds:lo", &ec), (lo << 48) | 1u);
    STM_ASSERT_EQ(qt_walk(b, 100, 101, 1, f, p, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(p[0], UINT64_C(0xC000000000000000) | f1);
    stm_9p_server_destroy(b);
    qt_done(a, fs);
}

/* Past its slots a connection refuses an attach to another high dataset
 * with ENFILE and keeps no fid for it; the datasets it already numbered
 * and the fixed ones still attach. */
STM_TEST(p9_qid_attach_past_the_slots_answers_enfile) {
    stm_fs *fs = qt_mount("9p_qid_enfile");
    uint64_t hi1 = 0, hi2 = 0, r = 0;
    STM_ASSERT_OK(stm_dataset_index_set_next_id(
        stm_sync_dataset_index(stm_fs_sync(fs)), STM_9P_QID_DS_FIXED));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, "hi1", &hi1));
    STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, "hi2", &hi2));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, hi1, 0755u, 0, 0, &r));
    STM_ASSERT_OK(stm_fs_init_dataset_root(fs, hi2, 0755u, 0, 0, &r));

    stm_9p_server_set_qid_slots_for_test(1u);
    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    STM_ASSERT_EQ(qt_attach(s, 100, "ds:hi1", &ec), UINT64_C(0xC000000000000001));
    STM_ASSERT_EQ(qt_attach(s, 200, "ds:hi2", &ec), (uint64_t)0);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_ENFILE);
    STM_ASSERT_EQ(qt_attach(s, 300, "ds:hi1", &ec), UINT64_C(0xC000000000000001));
    STM_ASSERT_EQ(qt_attach(s, 200, "", &ec), UINT64_C(0x0001000000000001));
    stm_9p_server_set_qid_slots_for_test(0u);
    qt_done(s, fs);
}

/* (di): a snapshot view's files have qid paths of their own, apart from
 * the live files and from every other snapshot of the dataset: top bits
 * 10, the snapshot id, the frozen ino. .snaps is its dataset's ino 0. A
 * readdir gives the walk's path. A snapshot id past STM_9P_QID_SNAP_ID_MAX
 * answers EOVERFLOW. */
STM_TEST(p9_qid_snapshot_views_have_paths_of_their_own) {
    stm_fs *fs = qt_mount("9p_qid_snaps");
    uint64_t fi = mk_file(fs, 1, "f");
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s1", 2, &s1));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s2", 2, &s2));
    STM_ASSERT(s1 != s2);

    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    STM_ASSERT_EQ(qt_attach(s, 100, "", &ec), UINT64_C(0x0001000000000001));
    const char *live[] = { "f" };
    const char *v1[] = { ".snaps", "s1", "f" }, *v2[] = { ".snaps", "s2", "f" };
    uint64_t pl[1] = { 0 }, p1[3] = { 0, 0, 0 }, p2[3] = { 0, 0, 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(s, 100, 101, 1, live, pl, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(pl[0], UINT64_C(0x0001000000000000) | fi);
    STM_ASSERT_EQ(qt_walk(s, 100, 102, 3, v1, p1, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(n, 3u);
    STM_ASSERT_EQ(qt_walk(s, 100, 103, 3, v2, p2, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(n, 3u);
    STM_ASSERT_EQ(p1[0], UINT64_C(0x0001000000000000));
    STM_ASSERT_EQ(p1[1], STM_9P_QID_SNAP_TAG | (s1 << 32) | 1u);
    STM_ASSERT_EQ(p1[2], STM_9P_QID_SNAP_TAG | (s1 << 32) | fi);
    STM_ASSERT_EQ(p2[1], STM_9P_QID_SNAP_TAG | (s2 << 32) | 1u);
    STM_ASSERT_EQ(p2[2], STM_9P_QID_SNAP_TAG | (s2 << 32) | fi);
    STM_ASSERT(p1[2] != pl[0] && p2[2] != pl[0] && p1[2] != p2[2]);
    STM_ASSERT(p1[1] != UINT64_C(0x0001000000000001));
    STM_ASSERT_EQ(qt_getattr_path(s, 102), p1[2]);

    /* The view root's listing names f with the walk's path. */
    const char *r1[] = { ".snaps", "s1" };
    uint64_t pr[2] = { 0, 0 };
    STM_ASSERT_EQ(qt_walk(s, 100, 104, 2, r1, pr, &n, &ec), STM_9P_RWALK);
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 10, 104, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    sz = build_treaddir(req, 11, 104, 0, 8192);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RREADDIR);
    uint32_t cnt = load_u32(resp + 7);
    const uint8_t *q = resp + 11, *end = q + cnt;
    bool seen_f = false;
    while (end - q >= 13 + 8 + 1 + 2) {
        const uint8_t *np = q + 13 + 8 + 1;
        uint16_t nl = load_u16(np);
        if (nl == 1 && np[2] == 'f') {
            STM_ASSERT_EQ(load_u64(q + 5), p1[2]);
            seen_f = true;
        }
        q = np + 2 + nl;
    }
    STM_ASSERT_TRUE(seen_f);

    /* The last snapshot id with a qid, then the first without: the walk
     * into it refuses. */
    STM_ASSERT_OK(stm_snapshot_index_set_next_id(
        stm_sync_snapshot_index(stm_fs_sync(fs)), STM_9P_QID_SNAP_ID_MAX));
    uint64_t edge = 0, big = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "edge", 4, &edge));
    STM_ASSERT_EQ(edge, STM_9P_QID_SNAP_ID_MAX);
    const char *ve[] = { ".snaps", "edge" };
    uint64_t pe[2] = { 0, 0 };
    STM_ASSERT_EQ(qt_walk(s, 100, 106, 2, ve, pe, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(n, 2u);
    STM_ASSERT_EQ(pe[1], UINT64_C(0xBFFFFFFF00000001));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "big", 3, &big));
    STM_ASSERT_EQ(big, STM_9P_QID_SNAP_ID_MAX + 1u);
    const char *vb[] = { ".snaps", "big" };
    uint64_t pb[2] = { 0, 0 };
    STM_ASSERT_EQ(qt_walk(s, 100, 105, 2, vb, pb, &n, &ec), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_EOVERFLOW);
    free(req);
    free(resp);
    qt_done(s, fs);
}

/* Reads one Treaddir page of `fid` from `offset` into names (a '\n'
 * separated list), the last entry's cookie and the entries' qid paths by
 * name. Returns the reply type; *ecode on Rlerror. */
static uint8_t qt_readdir(stm_9p_server *s, uint32_t fid, uint64_t offset,
                          char *names, size_t names_cap, uint64_t *last_cookie,
                          uint32_t *nent, uint32_t *ecode,
                          const char *want, uint64_t *want_path,
                          uint8_t *want_type)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t rlen = 0;
    uint32_t sz = build_treaddir(req, 12, fid, offset, 8192);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    uint8_t type = resp[4];
    *nent = 0;
    *ecode = 0;
    names[0] = '\0';
    if (type == STM_9P_RLERROR) {
        *ecode = load_u32(resp + 7);
    } else {
        uint32_t cnt = load_u32(resp + 7);
        const uint8_t *q = resp + 11, *end = q + cnt;
        size_t used = 0;
        while (end - q >= 13 + 8 + 1 + 2) {
            const uint8_t *np = q + 13 + 8 + 1;
            uint16_t nl = load_u16(np);
            *last_cookie = load_u64(q + 13);
            if (want && strlen(want) == nl && memcmp(np + 2, want, nl) == 0) {
                *want_path = load_u64(q + 5);
                *want_type = q[13 + 8];
            }
            if (used + nl + 2u < names_cap) {
                memcpy(names + used, np + 2, nl);
                used += nl;
                names[used++] = '\n';
                names[used] = '\0';
            }
            (*nent)++;
            q = np + 2 + nl;
        }
    }
    free(req);
    free(resp);
    return type;
}

/* The Rlerror a Tlopen of `fid` answers, 0 for an Rlopen. */
static uint32_t lopen_ecode(stm_9p_server *s, uint32_t fid, uint32_t flags)
{
    uint8_t req[64], resp[256];
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 3, fid, flags);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    if (resp[4] == STM_9P_RLOPEN) return 0;
    STM_ASSERT_EQ(resp[4], STM_9P_RLERROR);
    return load_u32(resp + 7);
}

/* An open for writing answers EROFS where no write can reach the file: on
 * a read-only mount, and in a snapshot's view on any. A read opens, and a
 * directory keeps its own answer. The same opens on a writable mount are
 * the control. */
STM_TEST(p9_lopen_for_writing_where_nothing_is_written_is_erofs) {
    static const uint32_t writes[] = {
        STM_9P_O_WRONLY, STM_9P_O_RDWR, STM_9P_O_WRONLY | STM_9P_O_TRUNC,
        STM_9P_O_RDWR | STM_9P_O_APPEND,
    };
    make_tmp("9p_lopen_erofs");
    stm_fs_format_opts fopts = default_format_opts();
    STM_ASSERT_OK(stm_fs_format(g_tmp_path, &fopts));
    for (int ro = 0; ro < 2; ro++) {
        stm_fs_mount_opts mopts = rw_mount_opts();
        mopts.read_only = ro != 0;
        stm_fs *fs = NULL;
        STM_ASSERT_OK(stm_fs_mount(g_tmp_path, &mopts, &fs));
        if (!ro) {
            uint64_t root = 0, snap = 0;
            p9_alloc_root_dir(fs, &root);
            (void)mk_file(fs, root, "f");
            STM_ASSERT_OK(stm_fs_commit(fs));
            STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));
        }
        stm_9p_server *s = make_server(fs);
        do_version_attach(s, 100);
        for (uint32_t k = 0; k < sizeof writes / sizeof writes[0]; k++) {
            walk_to(s, 100, 110 + k, "f");
            STM_ASSERT_EQ(lopen_ecode(s, 110 + k, writes[k]),
                          ro ? STM_9P_ECODE_EROFS : 0u);
        }
        walk_to(s, 100, 120, "f");
        STM_ASSERT_EQ(lopen_ecode(s, 120, STM_9P_O_RDONLY), 0u);
        STM_ASSERT_EQ(lopen_ecode(s, 100, STM_9P_O_WRONLY),
                      STM_9P_ECODE_EISDIR);

        const char *v[] = { ".snaps", "s", "f" };
        uint64_t p[3] = { 0, 0, 0 };
        uint16_t n = 0;
        uint32_t ec = 0;
        STM_ASSERT_EQ(qt_walk(s, 100, 130, 3, v, p, &n, &ec), STM_9P_RWALK);
        STM_ASSERT_EQ(qt_walk(s, 100, 131, 3, v, p, &n, &ec), STM_9P_RWALK);
        STM_ASSERT_EQ(lopen_ecode(s, 130, STM_9P_O_WRONLY),
                      STM_9P_ECODE_EROFS);
        STM_ASSERT_EQ(lopen_ecode(s, 131, STM_9P_O_RDONLY), 0u);
        stm_9p_server_destroy(s);
        STM_ASSERT_OK(stm_fs_unmount(fs));
    }
    unlink(g_tmp_path);
    unlink(g_key_path);
}

/* A frozen ino of 2^32 or more has no snapshot-view qid: a walk to it
 * answers EOVERFLOW, and a listing gives the entries before it, then
 * answers EOVERFLOW at it, never a listing that silently leaves it out. */
STM_TEST(p9_qid_a_snapshot_of_a_wide_file_answers_an_error_at_it) {
    stm_fs *fs = qt_mount("9p_qid_wide_snap");
    (void)mk_file(fs, 1, "a");
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(
        stm_sync_inode_index(stm_fs_sync(fs)), 1, (UINT64_C(1) << 32) + 5u));
    STM_ASSERT_EQ(mk_file(fs, 1, "w"), (UINT64_C(1) << 32) + 5u);
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));

    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    (void)qt_attach(s, 100, "", &ec);
    const char *vw[] = { ".snaps", "s", "w" }, *va[] = { ".snaps", "s", "a" };
    uint64_t p[3] = { 0, 0, 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(s, 100, 101, 3, vw, p, &n, &ec), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_EOVERFLOW);
    STM_ASSERT_EQ(qt_walk(s, 100, 102, 3, va, p, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(n, 3u);

    const char *vr[] = { ".snaps", "s" };
    STM_ASSERT_EQ(qt_walk(s, 100, 103, 2, vr, p, &n, &ec), STM_9P_RWALK);
    uint8_t req[256], resp[256];
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 13, 103, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    /* A listing runs in FNV-1a order of names: "a" comes before "w", so
     * the first page holds the dots and "a", and the next answers. */
    STM_ASSERT(stm_dirent_fnv1a64_for_test((const uint8_t *)"a", 1) <
               stm_dirent_fnv1a64_for_test((const uint8_t *)"w", 1));
    char names[512];
    uint64_t cookie = 0, wp = 0;
    uint32_t nent = 0;
    uint8_t wt = 0;
    STM_ASSERT_EQ(qt_readdir(s, 103, 0, names, sizeof names, &cookie, &nent,
                             &ec, "w", &wp, &wt), STM_9P_RREADDIR);
    STM_ASSERT_EQ(strcmp(names, ".\n..\na\n"), 0);
    STM_ASSERT_EQ(wp, (uint64_t)0);
    STM_ASSERT_EQ(qt_readdir(s, 103, cookie, names, sizeof names, &cookie,
                             &nent, &ec, "w", &wp, &wt), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_EOVERFLOW);
    qt_done(s, fs);
}

/* `name`'s index in ds 1 root's listing, "." and ".." counted (as
 * Treaddir lists it); names[] gets the names ahead of it. -1 if absent. */
static int qt_root_pos(stm_fs *fs, const char *name, char names[][16],
                       int names_cap)
{
    stm_fs_dirent_entry out[16];
    uint64_t cursor = 0;
    size_t got = 0;
    int idx = 0;
    for (;;) {
        STM_ASSERT_OK(stm_fs_readdir(fs, 1, 1, 1, 0, &cursor, out, 16, &got));
        if (got == 0) return -1;
        for (size_t k = 0; k < got; k++, idx++) {
            if (strlen(name) == out[k].name_len &&
                memcmp(out[k].name, name, out[k].name_len) == 0)
                return idx;
            if (idx < names_cap) {
                memcpy(names[idx], out[k].name, out[k].name_len);
                names[idx][out[k].name_len] = '\0';
            }
        }
    }
}

/* A wide file that a fetch batch would start at ends the page before it:
 * the page holds the H_READDIR_BATCH (32) entries ahead of it, and the
 * next Treaddir answers EOVERFLOW. The file is renamed and narrow names
 * ahead of it unlinked until 32 entries precede it, whatever the order
 * of names is. */
STM_TEST(p9_qid_a_wide_file_at_a_batch_edge_ends_the_page_before_it) {
    stm_fs *fs = qt_mount("9p_qid_wide_edge");
    enum { QT_NARROW = 64, QT_EDGE = 32 };
    char nm[16];
    for (int i = 0; i < QT_NARROW; i++) {
        snprintf(nm, sizeof nm, "n%02d", i);
        (void)mk_file(fs, 1, nm);
    }
    STM_ASSERT_OK(stm_inode_set_next_ino_for_test(
        stm_sync_inode_index(stm_fs_sync(fs)), 1, (UINT64_C(1) << 32) + 5u));
    STM_ASSERT_EQ(mk_file(fs, 1, "w"), (UINT64_C(1) << 32) + 5u);
    static char ahead[QT_NARROW + 2][16];
    char wn[16] = "w";
    int pos = qt_root_pos(fs, wn, ahead, QT_NARROW + 2);
    for (int t = 0; pos < QT_EDGE && t < 1000; t++) {
        char to[16];
        snprintf(to, sizeof to, "w%d", t);
        STM_ASSERT_OK(stm_fs_rename(fs, 1, 1, (const uint8_t *)wn,
                                    (uint8_t)strlen(wn), 1,
                                    (const uint8_t *)to, (uint8_t)strlen(to),
                                    0));
        memcpy(wn, to, sizeof wn);
        pos = qt_root_pos(fs, wn, ahead, QT_NARROW + 2);
    }
    STM_ASSERT_TRUE(pos >= QT_EDGE);
    for (int i = pos - 1; i >= QT_EDGE; i--)
        STM_ASSERT_OK(stm_fs_unlink(fs, 1, 1, (const uint8_t *)ahead[i],
                                    (uint8_t)strlen(ahead[i])));
    STM_ASSERT_EQ(qt_root_pos(fs, wn, ahead, QT_NARROW + 2), QT_EDGE);
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "s", 1, &snap));

    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    (void)qt_attach(s, 100, "", &ec);
    const char *vr[] = { ".snaps", "s" };
    uint64_t p[2] = { 0, 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(s, 100, 101, 2, vr, p, &n, &ec), STM_9P_RWALK);
    uint8_t req[256], resp[256];
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 13, 101, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    static char names[4096];
    uint64_t cookie = 0, wp = 0;
    uint32_t nent = 0;
    uint8_t wt = 0;
    STM_ASSERT_EQ(qt_readdir(s, 101, 0, names, sizeof names, &cookie, &nent,
                             &ec, wn, &wp, &wt), STM_9P_RREADDIR);
    STM_ASSERT_EQ(nent, (uint32_t)QT_EDGE);
    STM_ASSERT_EQ(wp, (uint64_t)0);
    STM_ASSERT_EQ(qt_readdir(s, 101, cookie, names, sizeof names, &cookie,
                             &nent, &ec, wn, &wp, &wt), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_EOVERFLOW);
    qt_done(s, fs);
}

/* A .snaps listing that meets a snapshot id with no qid (2^30 or more)
 * ends its page before it, and the next Treaddir answers EOVERFLOW. */
STM_TEST(p9_qid_a_snaps_listing_ends_its_page_before_a_snapshot_with_no_qid) {
    stm_fs *fs = qt_mount("9p_qid_snaps_edge");
    STM_ASSERT_OK(stm_fs_commit(fs));
    uint64_t lo = 0, big = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "lo", 2, &lo));
    STM_ASSERT_OK(stm_snapshot_index_set_next_id(
        stm_sync_snapshot_index(stm_fs_sync(fs)), STM_9P_QID_SNAP_ID_MAX + 1u));
    STM_ASSERT_OK(stm_fs_create_snapshot(fs, 1, "big", 3, &big));
    STM_ASSERT_EQ(big, STM_9P_QID_SNAP_ID_MAX + 1u);

    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    (void)qt_attach(s, 100, "", &ec);
    const char *sn[] = { ".snaps" };
    uint64_t p[1] = { 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(s, 100, 101, 1, sn, p, &n, &ec), STM_9P_RWALK);
    uint8_t req[256], resp[256];
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 13, 101, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    char names[512];
    uint64_t cookie = 0, lp = 0;
    uint32_t nent = 0;
    uint8_t lt = 0;
    STM_ASSERT_EQ(qt_readdir(s, 101, 0, names, sizeof names, &cookie, &nent,
                             &ec, "lo", &lp, &lt), STM_9P_RREADDIR);
    STM_ASSERT_EQ(nent, 3u);                    /* ".", "..", "lo" */
    STM_ASSERT_EQ(lp, STM_9P_QID_SNAP_TAG | (lo << 32) | 1u);
    STM_ASSERT_EQ(strcmp(names, ".\n..\nlo\n"), 0);
    STM_ASSERT_EQ(qt_readdir(s, 101, cookie, names, sizeof names, &cookie,
                             &nent, &ec, "lo", &lp, &lt), STM_9P_RLERROR);
    STM_ASSERT_EQ(ec, STM_9P_ECODE_EOVERFLOW);
    qt_done(s, fs);
}

/* Slots are given in attach order whatever the order of the ids (the
 * table grows past its first allocation), and survive a Tversion, which
 * clears the fids; a high dataset's .snaps is its slot's ino 0. */
STM_TEST(p9_qid_slots_grow_and_outlive_tversion) {
    stm_fs *fs = qt_mount("9p_qid_grow");
    STM_ASSERT_OK(stm_dataset_index_set_next_id(
        stm_sync_dataset_index(stm_fs_sync(fs)), STM_9P_QID_DS_FIXED));
    uint64_t ids[6], r = 0;
    char nm[8];
    for (int i = 0; i < 6; i++) {
        snprintf(nm, sizeof nm, "h%d", i);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, nm, &ids[i]));
        STM_ASSERT_EQ(ids[i], (uint64_t)STM_9P_QID_DS_FIXED + (uint64_t)i);
        STM_ASSERT_OK(stm_fs_init_dataset_root(fs, ids[i], 0755u, 0, 0, &r));
    }
    static const int order[6] = { 3, 0, 5, 1, 4, 2 };
    char an[16];
    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    for (int k = 0; k < 6; k++) {
        snprintf(an, sizeof an, "ds:h%d", order[k]);
        STM_ASSERT_EQ(qt_attach(s, 100u + (uint32_t)k, an, &ec),
                      ((uint64_t)(STM_9P_QID_SLOT_BASE + (unsigned)k) << 48) | 1u);
    }
    const char *snaps[] = { ".snaps" };
    uint64_t p[1] = { 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(s, 100, 200, 1, snaps, p, &n, &ec), STM_9P_RWALK);
    STM_ASSERT_EQ(p[0], UINT64_C(0xC000000000000000));

    uint8_t req[256], resp[256];
    uint32_t rlen = 0;
    uint32_t sz = build_tversion(req, STM_9P_MSIZE_DEFAULT, "9P2000.L");
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RVERSION);
    STM_ASSERT_EQ(qt_attach(s, 100, "ds:h2", &ec), UINT64_C(0xC005000000000001));
    STM_ASSERT_EQ(qt_attach(s, 101, "ds:h3", &ec), UINT64_C(0xC000000000000001));
    qt_done(s, fs);
}

/* A whiteout entry has no inode: it lists with STM_9P_QID_WHITEOUT,
 * which no file and no .snaps directory has. */
STM_TEST(p9_qid_a_whiteout_lists_with_its_own_path) {
    stm_fs *fs = qt_mount("9p_qid_whiteout");
    (void)mk_file(fs, 1, "old");
    STM_ASSERT_OK(stm_fs_rename(fs, 1, 1, (const uint8_t *)"old", 3,
                                1, (const uint8_t *)"new", 3,
                                STM_FS_RENAME_WHITEOUT));
    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    (void)qt_attach(s, 100, "", &ec);
    const char *snaps[] = { ".snaps" };
    uint64_t p[1] = { 0 };
    uint16_t n = 0;
    STM_ASSERT_EQ(qt_walk(s, 100, 101, 1, snaps, p, &n, &ec), STM_9P_RWALK);
    uint8_t req[256], resp[256];
    uint32_t rlen = 0;
    uint32_t sz = build_tlopen(req, 13, 100, STM_9P_O_RDONLY);
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, sizeof resp, &rlen));
    STM_ASSERT_EQ(resp[4], STM_9P_RLOPEN);
    char names[512];
    uint64_t cookie = 0, wpath = 0;
    uint32_t nent = 0;
    uint8_t wtype = 0;
    STM_ASSERT_EQ(qt_readdir(s, 100, 0, names, sizeof names, &cookie, &nent,
                             &ec, "old", &wpath, &wtype), STM_9P_RREADDIR);
    STM_ASSERT_EQ(wtype, (uint8_t)STM_DT_WHITEOUT);
    STM_ASSERT_EQ(wpath, STM_9P_QID_WHITEOUT);
    STM_ASSERT(wpath != p[0]);
    qt_done(s, fs);
}

/* Attaches that grow the slot table race walks that read it from the
 * unlocked fast path; the walked file's qid never changes. Two walkers
 * run from before the first attach until after the last. The walked
 * dataset has the highest id and every later attach a lower one, so each
 * insert moves its entry. TSan reports a missing lock; without TSan only
 * a read that tears shows, as a wrong qid. (A pool's key schema holds
 * about a hundred datasets.) */
enum { QT_RACE_DS = 96, QT_RACE_WALKERS = 2, QT_RACE_MIN_WALKS = 50 };
struct qt_race {
    stm_9p_server *s;
    uint64_t       want;
    uint32_t       newfid;
    int            bad;
    atomic_int    *started;
    atomic_int    *done;
};
static void *qt_race_walker(void *arg)
{
    struct qt_race *r = arg;
    const char *f[] = { "f" };
    atomic_fetch_add(r->started, 1);
    for (int i = 0; i < QT_RACE_MIN_WALKS || !atomic_load(r->done); i++) {
        uint64_t p[1] = { 0 };
        uint16_t n = 0;
        uint32_t ec = 0;
        if (qt_walk(r->s, 100, r->newfid, 1, f, p, &n, &ec) != STM_9P_RWALK ||
            p[0] != r->want)
            r->bad++;
        uint8_t req[64], resp[64];
        uint32_t rlen = 0;
        uint32_t sz = build_tclunk(req, 14, r->newfid);
        if (stm_9p_server_handle(r->s, req, sz, resp, sizeof resp, &rlen) !=
                STM_OK || resp[4] != STM_9P_RCLUNK)
            r->bad++;
    }
    return NULL;
}
STM_TEST(p9_qid_attach_and_walk_race_on_the_slots) {
    stm_fs *fs = qt_mount("9p_qid_race");
    STM_ASSERT_OK(stm_dataset_index_set_next_id(
        stm_sync_dataset_index(stm_fs_sync(fs)), STM_9P_QID_DS_FIXED));
    uint64_t r = 0, f = 0, id = 0;
    char nm[16];
    for (int i = 0; i < QT_RACE_DS; i++) {
        snprintf(nm, sizeof nm, "r%d", i);
        STM_ASSERT_OK(stm_fs_create_dataset(fs, 1u, nm, &id));
        STM_ASSERT_OK(stm_fs_init_dataset_root(fs, id, 0755u, 0, 0, &r));
        if (i == QT_RACE_DS - 1)
            STM_ASSERT_OK(stm_fs_create_file(fs, id, 1u, (const uint8_t *)"f",
                                             1u, 0644u, 0, 0, &f));
    }
    stm_9p_server *s = qt_version(fs);
    uint32_t ec = 0;
    char an[16];
    snprintf(an, sizeof an, "ds:r%d", QT_RACE_DS - 1);
    STM_ASSERT_EQ(qt_attach(s, 100, an, &ec), UINT64_C(0xC000000000000001));
    atomic_int started = 0, done = 0;
    struct qt_race race[QT_RACE_WALKERS];
    pthread_t th[QT_RACE_WALKERS];
    for (int w = 0; w < QT_RACE_WALKERS; w++) {
        race[w] = (struct qt_race){ s, UINT64_C(0xC000000000000000) | f,
                                    900u + (uint32_t)w, 0, &started, &done };
        STM_ASSERT_EQ(pthread_create(&th[w], NULL, qt_race_walker, &race[w]),
                      0);
    }
    while (atomic_load(&started) < QT_RACE_WALKERS) sched_yield();
    for (int k = 1; k < QT_RACE_DS; k++) {
        snprintf(an, sizeof an, "ds:r%d", QT_RACE_DS - 1 - k);
        STM_ASSERT_EQ(qt_attach(s, 100u + (uint32_t)k, an, &ec),
                      ((uint64_t)(STM_9P_QID_SLOT_BASE + (unsigned)k) << 48) | 1u);
    }
    atomic_store(&done, 1);
    for (int w = 0; w < QT_RACE_WALKERS; w++) {
        STM_ASSERT_EQ(pthread_join(th[w], NULL), 0);
        STM_ASSERT_EQ(race[w].bad, 0);
    }
    qt_done(s, fs);
}

/* ── an open fid's file outlives its last name (T0.28) ──────────────── */

/* Sends the request in `req` on `s`; the reply's type. */
static uint8_t oc_do(stm_9p_server *s, uint8_t *req, uint32_t sz,
                     uint8_t *resp)
{
    uint32_t rlen = 0;
    STM_ASSERT_OK(stm_9p_server_handle(s, req, sz, resp, RBUF, &rlen));
    return resp[4];
}

static uint32_t oc_ecode(const uint8_t *resp)
{
    return resp[4] == STM_9P_RLERROR ? load_u32(resp + 7) : 0u;
}

static void oc_clunk(stm_9p_server *s, uint32_t fid)
{
    uint8_t req[64], *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(s, req, build_tclunk(req, 60, fid), resp),
                  STM_9P_RCLUNK);
    free(resp);
}

static uint8_t oc_lopen(stm_9p_server *s, uint32_t fid, uint32_t flags,
                        uint32_t *ecode)
{
    uint8_t req[64], *resp = malloc(RBUF);
    uint8_t t = oc_do(s, req, build_tlopen(req, 61, fid, flags), resp);
    if (ecode) *ecode = oc_ecode(resp);
    free(resp);
    return t;
}

/* A clone of `fid`, as `newfid`. */
static uint8_t oc_clone(stm_9p_server *s, uint32_t fid, uint32_t newfid)
{
    uint8_t req[64], *resp = malloc(RBUF);
    uint8_t t = oc_do(s, req, build_twalk(req, 62, fid, newfid, 0, NULL), resp);
    free(resp);
    return t;
}

/* `fid` writes `data` at `off` and reads it back. */
static void oc_write_read(stm_9p_server *s, uint32_t fid, uint64_t off,
                          const char *data)
{
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    uint32_t n = (uint32_t)strlen(data);
    STM_ASSERT_EQ(oc_do(s, req, build_twrite(req, 63, fid, off, data, n), resp),
                  STM_9P_RWRITE);
    STM_ASSERT_EQ(oc_do(s, req, build_tread(req, 64, fid, off, n), resp),
                  STM_9P_RREAD);
    STM_ASSERT_EQ(load_u32(resp + 7), n);
    STM_ASSERT_MEM_EQ(resp + 11, data, n);
    free(req); free(resp);
}

/* 0: freed; 1: named; 2: an orphan. */
static int oc_state(const gap_fix *gf, uint64_t ino)
{
    struct stm_inode_value iv = {0};
    stm_status s = stm_fs_stat(gf->fs, 1, ino, &iv);
    if (s == STM_ENOENT) return 0;
    STM_ASSERT_OK(s);
    return (stm_load_le32(iv.si_flags) & STM_INO_FLAG_ORPHAN) ? 2 : 1;
}

/* Session 2 removes the file session 1 has open: every op a fid of an
 * open file has goes on, and session 1's clunk frees it. */
STM_TEST(p9_a_file_another_session_unlinks_works_until_its_clunk) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_two");
    oc_write_read(gf.s1, 101, 0, "before");
    gap_unlink_x(&gf);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 2);
    oc_write_read(gf.s1, 101, 0, "after!");
    oc_write_read(gf.s1, 101, 200000, "far past inline");

    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tgetattr(req, 70, 101,
                                                   STM_9P_GETATTR_ALL), resp),
                  STM_9P_RGETATTR);
    /* valid[8] qid[13] mode[4] uid[4] gid[4] nlink[8] */
    STM_ASSERT_EQ(load_u64(resp + 7 + 8 + 13 + 12), (uint64_t)0);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tfsync(req, 71, 101, 0), resp),
                  STM_9P_RFSYNC);
    STM_ASSERT_EQ(oc_do(gf.s1, req,
                        build_tsetattr(req, 72, 101, STM_9P_SETATTR_SIZE, 0, 0,
                                       0, 3, 0, 0, 0, 0), resp),
                  STM_9P_RSETATTR);
    STM_ASSERT_EQ(gap_size(&gf, gf.ino_x), 3u);
    /* No new name for it: Linux's answer. */
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tlink(req, 73, 100, 101, "again"),
                        resp), STM_9P_RLERROR);
    STM_ASSERT_EQ(oc_ecode(resp), STM_9P_ECODE_ENOENT);
    free(req); free(resp);

    oc_clunk(gf.s1, 101);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    gap_fix_down(&gf);
}

/* The count is the pool's, not the session's: the file goes with the last
 * of the opens, whichever session's. */
STM_TEST(p9_the_last_clunk_of_any_session_frees_the_file) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_last");
    walk_to(gf.s2, 100, 201, "x");
    STM_ASSERT_EQ(oc_lopen(gf.s2, 201, STM_9P_O_RDWR, NULL), STM_9P_RLOPEN);
    gap_unlink_x(&gf);
    oc_clunk(gf.s1, 101);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 2);
    oc_write_read(gf.s2, 201, 0, "still");
    oc_clunk(gf.s2, 201);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    gap_fix_down(&gf);
}

/* A fid only walked to holds nothing (vote 69), and neither does a clone
 * of an open one; but it opens the unlinked file while another has it. */
STM_TEST(p9_a_walked_fid_holds_nothing_until_it_opens) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_walked");
    walk_to(gf.s2, 100, 201, "x");
    STM_ASSERT_EQ(oc_clone(gf.s1, 101, 102), STM_9P_RWALK);
    STM_ASSERT_EQ(oc_clone(gf.s1, 101, 103), STM_9P_RWALK);
    gap_unlink_x(&gf);
    STM_ASSERT_EQ(oc_lopen(gf.s1, 102, STM_9P_O_RDWR, NULL), STM_9P_RLOPEN);
    oc_clunk(gf.s1, 101);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 2);      /* 102's */
    oc_write_read(gf.s1, 102, 0, "reopened");
    oc_clunk(gf.s1, 102);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);      /* 103, 201: nothing */
    uint32_t e1 = 0, e2 = 0;
    STM_ASSERT_EQ(oc_lopen(gf.s1, 103, STM_9P_O_RDWR, &e1), STM_9P_RLERROR);
    STM_ASSERT_EQ(oc_lopen(gf.s2, 201, STM_9P_O_RDWR, &e2), STM_9P_RLERROR);
    STM_ASSERT_EQ(e1, STM_9P_ECODE_ENOENT);
    STM_ASSERT_EQ(e2, STM_9P_ECODE_ENOENT);
    gap_fix_down(&gf);
}

/* An open that is refused after it was counted holds nothing. */
STM_TEST(p9_a_refused_open_holds_nothing) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_refused");
    oc_clunk(gf.s1, 101);
    walk_to(gf.s1, 100, 101, "x");
    uint32_t e = 0;
    STM_ASSERT_EQ(oc_lopen(gf.s1, 101, STM_9P_O_RDONLY | STM_9P_O_TRUNC, &e),
                  STM_9P_RLERROR);
    STM_ASSERT_EQ(e, STM_9P_ECODE_EACCES);
    STM_ASSERT_EQ(oc_lopen(gf.s1, 101, STM_9P_O_RDONLY | STM_9P_O_DIRECTORY,
                           &e), STM_9P_RLERROR);
    STM_ASSERT_EQ(e, STM_9P_ECODE_ENOTDIR);
    STM_ASSERT_OK(stm_fs_write(gf.fs, 1, gf.ino_x, 0, "some", 4));
    STM_ASSERT_OK(stm_fs_add_seals(gf.fs, 1, gf.ino_x, STM_FS_SEAL_SHRINK |
                                                       STM_FS_SEAL_WRITE));
    STM_ASSERT_EQ(oc_lopen(gf.s1, 101, STM_9P_O_RDWR | STM_9P_O_TRUNC, &e),
                  STM_9P_RLERROR);
    gap_unlink_x(&gf);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    gap_fix_down(&gf);
}

/* Unlinked between Tlcreate's create and its reply. */
static void oc_unlink_new(gap_fix *gf)
{
    uint8_t req[64], *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(gf->s2, req, build_tunlinkat(req, 80, 100, "n", 0),
                        resp), STM_9P_RUNLINKAT);
    free(resp);
}

/* "x" is unlinked in the gap after Tlopen counted its open and before the
 * fid has it: the open succeeds, on the file it named. */
STM_TEST(p9_a_file_unlinked_as_it_opens_is_open) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_gap");
    oc_clunk(gf.s1, 101);
    walk_to(gf.s1, 100, 103, "x");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlopen(op->req, 4, 103, STM_9P_O_RDWR | STM_9P_O_TRUNC);
    gap_run_at(&gf, op, gf.ino_x, GAP_AT_FRESH, gap_unlink_x, NULL);
    STM_ASSERT_OK(op->rc);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RLOPEN);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 2);
    oc_write_read(gf.s1, 103, 0, "mine");
    oc_clunk(gf.s1, 103);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    free(op);
    gap_fix_down(&gf);
}

/* Two Tlopens of one fid at once, a client's protocol error: whichever
 * the fid keeps, it holds one open, and the other's ends. */
static pthread_mutex_t oc_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  oc_cv = PTHREAD_COND_INITIALIZER;
static bool    oc_parked, oc_go, oc_ended;
static uint8_t oc_type;

static void oc_phase_b(uint8_t type, uint16_t tag, void *arg)
{
    (void)arg;
    if (type != oc_type || tag != 77u) return;
    pthread_mutex_lock(&oc_mu);
    oc_parked = true;
    pthread_cond_broadcast(&oc_cv);
    while (!oc_go) pthread_cond_wait(&oc_cv, &oc_mu);
    pthread_mutex_unlock(&oc_mu);
}

/* An op that never lets the session go parks nowhere: 5 s, then false. */
static bool oc_parks(void)
{
    struct timespec by;
    clock_gettime(CLOCK_REALTIME, &by);
    by.tv_sec += 5;
    pthread_mutex_lock(&oc_mu);
    int e = 0;
    while (!oc_parked && e == 0) e = pthread_cond_timedwait(&oc_cv, &oc_mu, &by);
    const bool parked = oc_parked;
    pthread_mutex_unlock(&oc_mu);
    return parked;
}

/* Runs `op` (its tag 77) on session 1, parked in its unlocked phase while
 * fid 103 is opened. */
static void oc_open_under(gap_fix *gf, gap_op *op, uint32_t flags)
{
    oc_parked = false;
    oc_go = false;
    oc_type = op->req[4];
    op->s = gf->s1;
    stm_9p_server_set_test_hooks(oc_phase_b, NULL);
    pthread_t th;
    STM_ASSERT_EQ(pthread_create(&th, NULL, gap_op_run, op), 0);
    STM_ASSERT_TRUE(oc_parks());
    STM_ASSERT_EQ(oc_lopen(gf->s1, 103, flags, NULL), STM_9P_RLOPEN);
    pthread_mutex_lock(&oc_mu);
    oc_go = true;
    pthread_cond_broadcast(&oc_cv);
    pthread_mutex_unlock(&oc_mu);
    pthread_join(th, NULL);
    stm_9p_server_set_test_hooks(NULL, NULL);
    STM_ASSERT_OK(op->rc);
}

STM_TEST(p9_two_opens_of_one_fid_hold_one) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_twice");
    oc_clunk(gf.s1, 101);
    walk_to(gf.s1, 100, 103, "x");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlopen(op->req, 77, 103, STM_9P_O_RDWR);
    oc_open_under(&gf, op, STM_9P_O_RDWR);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RLOPEN);
    gap_unlink_x(&gf);
    oc_write_read(gf.s1, 103, 0, "once");
    oc_clunk(gf.s1, 103);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    free(op);
    gap_fix_down(&gf);
}

/* What a second handling would do over: a close that writes an attribute, and
 * a request that sets more than one thing. */
STM_TEST(p9_what_has_one_try) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_one_try");
    (void)mk_file(gf.fs, 1, "f");
    walk_to(gf.s1, 100, 103, "f");
    walk_to(gf.s1, 100, 104, "f");
    uint8_t req[256], *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_txattrcreate(req, 5, 104, "user.b", 4,
                                                       0), resp),
                  STM_9P_RXATTRCREATE);
    uint32_t sz = build_tclunk(req, 5, 104);
    STM_ASSERT_TRUE(stm_9p_server_one_try(gf.s1, req, sz));
    STM_ASSERT_FALSE(stm_9p_server_one_try(gf.s1, req, sz - 1u));
    STM_ASSERT_FALSE(stm_9p_server_one_try(NULL, req, sz));
    sz = build_tclunk(req, 5, 103);
    STM_ASSERT_FALSE(stm_9p_server_one_try(gf.s1, req, sz));
    sz = build_twrite(req, 5, 104, 0, "here", 4);
    STM_ASSERT_FALSE(stm_9p_server_one_try(gf.s1, req, sz));

    /* Each set by one fs call. */
    static const uint32_t one[] = {
        STM_9P_SETATTR_SIZE, STM_9P_SETATTR_MODE,
        STM_9P_SETATTR_UID | STM_9P_SETATTR_GID,
        STM_9P_SETATTR_ATIME | STM_9P_SETATTR_ATIME_SET |
        STM_9P_SETATTR_MTIME | STM_9P_SETATTR_MTIME_SET,
    };
    enum { N = sizeof one / sizeof one[0] };
    for (unsigned a = 0; a < N; a++)
        for (uint32_t bit = 1u; bit <= STM_9P_SETATTR_MTIME_SET; bit <<= 1)
            for (unsigned b = 0; b < N; b++) {
                const uint32_t v = (one[a] & bit) ? bit : one[a];
                /* A _SET bit alone sets nothing. */
                const bool sets = (v & ~(uint32_t)(STM_9P_SETATTR_ATIME_SET |
                                                   STM_9P_SETATTR_MTIME_SET)) != 0u;
                sz = build_tsetattr(req, 5, 103, v | (a == b ? 0u : one[b]),
                                    0600u, 0, 0, 0, 0, 0, 0, 0);
                STM_ASSERT_EQ(stm_9p_server_one_try(gf.s1, req, sz),
                              sets && a != b);
            }
    sz = build_tsetattr(req, 5, 103, STM_9P_SETATTR_SIZE | STM_9P_SETATTR_MODE,
                        0600u, 0, 0, 0, 0, 0, 0, 0);
    STM_ASSERT_TRUE(stm_9p_server_one_try(gf.s1, req, 7u + 8u));
    STM_ASSERT_FALSE(stm_9p_server_one_try(gf.s1, req, 7u + 7u));
    free(resp);
    gap_fix_down(&gf);
}

/* An op the pool has no room for frees orphans first, which can take long: a
 * session goes on with other fids beside a reflink, a fallocate, and the clunk
 * that writes an attribute. */
STM_TEST(p9_an_op_that_may_free_orphans_leaves_its_session_free) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_free");
    static const uint8_t data[8192] = { 7 };
    const uint64_t src = mk_file(gf.fs, 1, "src"), dst = mk_file(gf.fs, 1, "dst");
    STM_ASSERT_OK(stm_fs_write(gf.fs, 1, src, 0, data, sizeof data));
    walk_to(gf.s1, 100, 103, "src");
    walk_to(gf.s1, 100, 104, "src");
    walk_to(gf.s1, 100, 105, "dst");
    gap_op *op = calloc(1, sizeof *op);
    struct stm_inode_value v;

    op->sz = build_treflink(op->req, 77, 104, 105);
    oc_open_under(&gf, op, STM_9P_O_RDONLY);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RREFLINK);
    STM_ASSERT_OK(stm_fs_stat(gf.fs, 1, dst, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_size), (uint64_t)sizeof data);
    STM_ASSERT_EQ(load_u32(op->resp + 8), stm_load_le32(v.si_cvers));

    oc_clunk(gf.s1, 103);
    walk_to(gf.s1, 100, 103, "src");
    op->sz = build_tfallocate(op->req, 77, 105, 0, 0, UINT64_C(1) << 20);
    oc_open_under(&gf, op, STM_9P_O_RDONLY);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RFALLOCATE);
    STM_ASSERT_OK(stm_fs_stat(gf.fs, 1, dst, &v));
    STM_ASSERT_EQ(stm_load_le64(v.si_size), UINT64_C(1) << 20);

    /* A fid that is not open, the usual Txattrcreate. */
    uint8_t req[256], *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_txattrcreate(req, 5, 104, "user.b", 4,
                                                       0), resp),
                  STM_9P_RXATTRCREATE);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_twrite(req, 6, 104, 0, "here", 4),
                        resp), STM_9P_RWRITE);
    oc_clunk(gf.s1, 103);
    walk_to(gf.s1, 100, 103, "src");
    op->sz = build_tclunk(op->req, 77, 104);
    oc_open_under(&gf, op, STM_9P_O_RDONLY);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RCLUNK);
    uint8_t val[8];
    uint32_t vn = 0;
    STM_ASSERT_OK(stm_fs_getxattr(gf.fs, 1, src, (const uint8_t *)"user.b", 6,
                                  val, sizeof val, &vn));
    STM_ASSERT_EQ(vn, 4u);
    STM_ASSERT_EQ(memcmp(val, "here", 4), 0);

    /* An unlinked file's attribute: its open ends only after it is written,
     * or there is no file to write it to. */
    gap_unlink_x(&gf);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_txattrcreate(req, 5, 101, "user.a", 4,
                                                       0), resp),
                  STM_9P_RXATTRCREATE);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_twrite(req, 6, 101, 0, "once", 4),
                        resp), STM_9P_RWRITE);
    oc_clunk(gf.s1, 103);
    walk_to(gf.s1, 100, 103, "src");
    op->sz = build_tclunk(op->req, 77, 101);
    oc_open_under(&gf, op, STM_9P_O_RDONLY);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RCLUNK);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    oc_clunk(gf.s1, 103);
    free(resp);
    free(op);
    gap_fix_down(&gf);
}

static void *oc_late_clunk(void *arg)
{
    gap_op *op = arg;
    (void)gap_op_run(op);
    pthread_mutex_lock(&oc_mu);
    oc_ended = true;
    pthread_cond_broadcast(&oc_cv);
    pthread_mutex_unlock(&oc_mu);
    return NULL;
}

/* `op` (its tag 77) parked in its unlocked phase, and a Tclunk of `fid`: it
 * is answered once the op has let the fid go, not before. */
static void oc_clunk_under(gap_fix *gf, gap_op *op, uint32_t fid)
{
    oc_parked = false;
    oc_go = false;
    oc_ended = false;
    oc_type = op->req[4];
    op->s = gf->s1;
    gap_op *cl = calloc(1, sizeof *cl);
    cl->s = gf->s1;
    cl->sz = build_tclunk(cl->req, 78, fid);
    stm_9p_server_set_test_hooks(oc_phase_b, NULL);
    pthread_t th, tc;
    STM_ASSERT_EQ(pthread_create(&th, NULL, gap_op_run, op), 0);
    STM_ASSERT_TRUE(oc_parks());
    STM_ASSERT_EQ(pthread_create(&tc, NULL, oc_late_clunk, cl), 0);
    struct timespec by;
    clock_gettime(CLOCK_REALTIME, &by);
    by.tv_nsec += 200000000;
    if (by.tv_nsec >= 1000000000) { by.tv_nsec -= 1000000000; by.tv_sec++; }
    pthread_mutex_lock(&oc_mu);
    int e = 0;
    while (!oc_ended && e == 0) e = pthread_cond_timedwait(&oc_cv, &oc_mu, &by);
    const bool early = oc_ended;
    oc_go = true;
    pthread_cond_broadcast(&oc_cv);
    pthread_mutex_unlock(&oc_mu);
    pthread_join(th, NULL);
    pthread_join(tc, NULL);
    stm_9p_server_set_test_hooks(NULL, NULL);
    STM_ASSERT_FALSE(early);
    STM_ASSERT_OK(op->rc);
    STM_ASSERT_OK(cl->rc);
    STM_ASSERT_EQ(cl->resp[4], STM_9P_RCLUNK);
    free(cl);
}

/* A reflink holds both its fids and a fallocate its one, as every op with an
 * unlocked phase does: a client's Tclunk of one waits. */
STM_TEST(p9_a_clunk_waits_for_a_reflink_and_a_fallocate) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_pins");
    static const uint8_t data[8192] = { 7 };
    const uint64_t src = mk_file(gf.fs, 1, "src");
    STM_ASSERT_OK(stm_fs_write(gf.fs, 1, src, 0, data, sizeof data));
    (void)mk_file(gf.fs, 1, "dst");
    (void)mk_file(gf.fs, 1, "dst2");
    gap_op *op = calloc(1, sizeof *op);
    for (uint32_t fid = 104; fid <= 105u; fid++) {
        walk_to(gf.s1, 100, 104, "src");
        walk_to(gf.s1, 100, 105, fid == 104u ? "dst" : "dst2");
        op->sz = build_treflink(op->req, 77, 104, 105);
        oc_clunk_under(&gf, op, fid);
        STM_ASSERT_EQ(op->resp[4], STM_9P_RREFLINK);
        oc_clunk(gf.s1, 104u + 105u - fid);
    }
    walk_to(gf.s1, 100, 105, "dst");
    op->sz = build_tfallocate(op->req, 77, 105, 0, 0, UINT64_C(1) << 20);
    oc_clunk_under(&gf, op, 105);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RFALLOCATE);
    free(op);
    gap_fix_down(&gf);
}

/* A Tlcreate whose fid a Tlopen opened meanwhile, as the directory it is:
 * the file is made, and no fid holds it. */
STM_TEST(p9_a_create_whose_fid_was_opened_under_it_holds_nothing) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_create");
    STM_ASSERT_EQ(oc_clone(gf.s1, 100, 103), STM_9P_RWALK);
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_tlcreate(op->req, 77, 103, "n", STM_9P_O_RDWR, 0644, 0);
    oc_open_under(&gf, op, STM_9P_O_RDONLY);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RLCREATE);
    uint64_t n = qid_ino(op->resp + 7);
    STM_ASSERT_EQ(oc_state(&gf, n), 1);
    oc_unlink_new(&gf);
    STM_ASSERT_EQ(oc_state(&gf, n), 0);
    oc_clunk(gf.s1, 103);
    free(op);
    gap_fix_down(&gf);
}

/* A walk that would rebind a fid a Tlopen has just opened is refused: it
 * would lose the open. */
STM_TEST(p9_a_walk_never_rebinds_a_fid_opened_under_it) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_rebind");
    oc_clunk(gf.s1, 101);
    uint8_t req[256], *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tmkdir(req, 5, 100, "d", 0755, 0),
                        resp), STM_9P_RMKDIR);
    uint64_t d = qid_ino(resp + 7);
    const char *path[] = { "e" };
    walk_to(gf.s1, 100, 104, "d");
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tmkdir(req, 6, 104, "e", 0755, 0),
                        resp), STM_9P_RMKDIR);
    walk_to(gf.s1, 100, 103, "d");
    gap_op *op = calloc(1, sizeof *op);
    op->sz = build_twalk(op->req, 77, 103, 103, 1, path);
    oc_open_under(&gf, op, STM_9P_O_RDONLY);
    STM_ASSERT_EQ(op->resp[4], STM_9P_RLERROR);
    STM_ASSERT_EQ(oc_ecode(op->resp), STM_9P_ECODE_EINVAL);

    /* The open is still the fid's: "d", removed, goes with its clunk. */
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tunlinkat(req, 7, 104, "e", 0x200u),
                        resp), STM_9P_RUNLINKAT);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tunlinkat(req, 8, 100, "d", 0x200u),
                        resp), STM_9P_RUNLINKAT);
    STM_ASSERT_EQ(oc_state(&gf, d), 2);
    oc_clunk(gf.s1, 103);
    STM_ASSERT_EQ(oc_state(&gf, d), 0);
    free(op); free(resp);
    gap_fix_down(&gf);
}

/* The gap in which fid 103, parked in a walk of "../d" at the root, goes
 * on to the "d" made since on the same ino. */
static gap_ctl oc_step;
static gap_op *oc_walk;

static void oc_rewalk_to_new_d(gap_fix *gf)
{
    uint64_t d = 0;
    pthread_t th;
    pthread_mutex_init(&oc_step.mu, NULL);
    pthread_cond_init(&oc_step.cv, NULL);
    oc_step.ino = 1;                            /* the root: "..", done */
    oc_step.armed = true;
    oc_step.parked = oc_step.released = false;
    stm_9p_server_set_step_hook(gap_fresh, &oc_step);
    const char *path[] = { "..", "d" };
    oc_walk->s = gf->s1;
    oc_walk->sz = build_twalk(oc_walk->req, 91, 103, 103, 2, path);
    STM_ASSERT_EQ(pthread_create(&th, NULL, gap_op_run, oc_walk), 0);
    STM_ASSERT_TRUE(gap_await_parked(&oc_step));
    STM_ASSERT_OK(stm_fs_rollback_snapshot(gf->fs, 1, gf->snap, false));
    STM_ASSERT_OK(stm_fs_mkdir(gf->fs, 1, 1, (const uint8_t *)"d", 1, 0755u,
                               0, 0, &d));
    STM_ASSERT_EQ(d, gf->ino_tgt);
    pthread_mutex_lock(&oc_step.mu);
    oc_step.released = true;
    oc_step.armed = false;
    pthread_cond_broadcast(&oc_step.cv);
    pthread_mutex_unlock(&oc_step.mu);
    pthread_join(th, NULL);
    stm_9p_server_set_step_hook(NULL, NULL);
    pthread_cond_destroy(&oc_step.cv);
    pthread_mutex_destroy(&oc_step.mu);
    STM_ASSERT_OK(oc_walk->rc);
    STM_ASSERT_EQ(oc_walk->resp[4], STM_9P_RWALK);
}

/* An open of one incarnation is not put on a fid that names the next. */
STM_TEST(p9_an_open_never_lands_on_a_fid_walked_to_another_incarnation) {
    gap_fix gf;
    gap_fix_base(&gf, "9p_oc_incarnation");
    gap_snap(&gf);
    gap_fix_dir(&gf);
    walk_to(gf.s1, 100, 103, "d");
    gap_op *op = calloc(1, sizeof *op);
    oc_walk = calloc(1, sizeof *oc_walk);
    op->sz = build_tlopen(op->req, 4, 103, STM_9P_O_RDONLY);
    gap_run_at(&gf, op, gf.ino_tgt, GAP_AT_FRESH, oc_rewalk_to_new_d, NULL);
    STM_ASSERT_OK(op->rc);
    for (uint64_t gen = 0; gen < 3u; gen++)
        STM_ASSERT_FALSE(stm_inode_is_held(
            stm_sync_inode_index(stm_fs_sync(gf.fs)), 1, gf.ino_tgt, gen));
    STM_ASSERT_EQ(oc_lopen(gf.s1, 103, STM_9P_O_RDONLY, NULL), STM_9P_RLOPEN);
    free(op);
    free(oc_walk);
    gap_fix_down(&gf);
}

/* A session that ends, by a new Tversion or its connection's close, drops
 * its opens. */
STM_TEST(p9_a_session_that_ends_closes_its_files) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_end");
    uint64_t n = gap_open_new(&gf, 105, "n", 'N');
    gap_unlink_x(&gf);
    oc_unlink_new(&gf);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 2);
    STM_ASSERT_EQ(oc_state(&gf, n), 2);
    do_version_attach(gf.s1, 100);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    STM_ASSERT_EQ(oc_state(&gf, n), 0);

    n = gap_open_new(&gf, 105, "n", 'N');
    oc_unlink_new(&gf);
    STM_ASSERT_EQ(oc_state(&gf, n), 2);
    stm_9p_server_destroy(gf.s1);
    STM_ASSERT_EQ(oc_state(&gf, n), 0);
    gf.s1 = make_server(gf.fs);
    gap_fix_down(&gf);
}

/* An open fid that Txattrcreate turned into an xattr's keeps the open to
 * its clunk. */
STM_TEST(p9_an_open_fid_made_an_xattrs_keeps_the_file) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_xattr");
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(gf.s1, req,
                        build_txattrcreate(req, 5, 101, "user.k", 3, 0), resp),
                  STM_9P_RXATTRCREATE);
    gap_unlink_x(&gf);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 2);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_twrite(req, 6, 101, 0, "val", 3),
                        resp), STM_9P_RWRITE);
    oc_clunk(gf.s1, 101);
    STM_ASSERT_EQ(oc_state(&gf, gf.ino_x), 0);
    free(req); free(resp);
    gap_fix_down(&gf);
}

/* A directory removed while a fid has it open lists nothing and takes
 * nothing; its attributes stay until the clunk. */
STM_TEST(p9_a_directory_removed_while_open_answers_enoent) {
    gap_fix gf;
    gap_fix_up(&gf, "9p_oc_dir");
    uint8_t *req = malloc(RBUF), *resp = malloc(RBUF);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tmkdir(req, 5, 100, "d", 0755, 0),
                        resp), STM_9P_RMKDIR);
    uint64_t d = qid_ino(resp + 7);
    walk_to(gf.s1, 100, 103, "d");
    walk_to(gf.s1, 100, 104, "d");
    STM_ASSERT_EQ(oc_lopen(gf.s1, 103, STM_9P_O_RDONLY, NULL), STM_9P_RLOPEN);
    STM_ASSERT_EQ(oc_do(gf.s2, req, build_tunlinkat(req, 6, 100, "d", 0x200u),
                        resp), STM_9P_RUNLINKAT);
    STM_ASSERT_EQ(oc_state(&gf, d), 2);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tgetattr(req, 7, 103,
                                                   STM_9P_GETATTR_ALL), resp),
                  STM_9P_RGETATTR);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_treaddir(req, 8, 103, 0, 4096),
                        resp), STM_9P_RLERROR);
    STM_ASSERT_EQ(oc_ecode(resp), STM_9P_ECODE_ENOENT);
    STM_ASSERT_EQ(oc_do(gf.s1, req, build_tmkdir(req, 9, 104, "in", 0755, 0),
                        resp), STM_9P_RLERROR);
    STM_ASSERT_EQ(oc_ecode(resp), STM_9P_ECODE_ENOENT);
    oc_clunk(gf.s1, 103);
    STM_ASSERT_EQ(oc_state(&gf, d), 0);
    free(req); free(resp);
    gap_fix_down(&gf);
}
